"""Yer Kontrol İstasyonu: UDP'den gelen şifreli videoyu doğrular, çözer, gösterir/kaydeder.

  python scripts/udp_receiver.py --port 5600 --show
  python scripts/udp_receiver.py --save results/received.mp4 --delivery verified --max-age-ms 500
"""
import argparse
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402

from uavsec.keystore import load_material  # noqa: E402
from uavsec.transport.udp import UdpReceiver  # noqa: E402
from uavsec.video import klv  # noqa: E402
from uavsec.video.codec import AutoDecoder  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5600)
    ap.add_argument("--keys", default="keys")
    ap.add_argument("--alg", default="aes-gcm", choices=["aes-gcm", "chacha20"])
    ap.add_argument("--show", action="store_true", help="pencerede göster (q: çıkış)")
    ap.add_argument("--save", default=None)
    ap.add_argument("--idle", type=float, default=5.0, help="bu kadar saniye veri gelmezse dur")
    ap.add_argument("--delivery", default="immediate", choices=["immediate", "verified"],
                    help="verified: yalnız İHA imzası doğrulanmış kareleri göster (adli mod, ≈1 sn gecikme)")
    ap.add_argument("--max-age-ms", type=float, default=None,
                    help="el sıkışmadakinin üzerine bu kadar ms'den fazla gecikmiş kareyi gösterme (gecikme saldırısı)")
    ap.add_argument("--allow-classic", action="store_true", help="ML-KEM'siz (klasik) el sıkışmayı kabul et")
    ap.add_argument("--no-cookie", action="store_true",
                    help="durumsuz çerez adımını kapat (adres kanıtı istemeden M1 işle; yalnız deney için)")
    a = ap.parse_args()

    m = load_material(a.keys, "gcs")
    r = UdpReceiver(m.identity, m.trust, a.port, a.host, a.alg, delivery=a.delivery, cert=m.cert,
                    require_pq=not a.allow_classic, max_age_ms=a.max_age_ms, pq_identity=m.pq_identity,
                    cookie=not a.no_cookie)
    print(f"{a.host}:{r.port} dinleniyor ({a.delivery} teslim, güven={m.mode}"
          f"{f', iptal edilen {m.revoked}' if m.mode == 'ca' else ''}), İHA bekleniyor ...")
    res = r.handshake(on_reject=lambda src, err: print(f"  REDDEDİLDİ {src[0]}:{src[1]} — {err}"))
    print(f"Oturum kuruldu: {res.keys.session_id.hex()}  İHA={r.peer[0]}:{r.peer[1]}  "
          f"anahtar değişimi={'X25519+ML-KEM-768' if res.pq else 'X25519'}  "
          f"kimlik + GOP imzası={'Ed25519 + ML-DSA-65 (zorunlu)' if res.peer_pq_identity else 'Ed25519'}"
          f"{f'  çerez gönderildi={r.cookies_sent}' if r.cookies_sent else ''}")

    writer, n = None, 0
    dec = AutoDecoder()                       # JPEG / H.264 otomatik algılanır
    for data in r.frames(a.idle):
        n += 1
        img = dec.decode(data)
        if img is None:                       # H.264: kayıp sonrası I-kare beklenirken
            continue
        if a.save:
            if writer is None:
                Path(a.save).parent.mkdir(parents=True, exist_ok=True)
                h, w = img.shape[:2]
                writer = cv2.VideoWriter(a.save, cv2.VideoWriter_fourcc(*"mp4v"), 30, (w, h))
            writer.write(img)
        if a.show:
            cv2.imshow("YKI - dogrulanmis video", img)
            if cv2.waitKey(1) & 0xFF == ord("q"):
                break
        if n % 60 == 0:
            print(f"  {n} kare doğrulandı")
    if writer:
        writer.release()
    if a.show:
        cv2.destroyAllWindows()

    s = r.rx.stats
    lat = r.latencies_ms
    print("\n--- Özet ---")
    print(f"kabul edilen kare : {s.frames_ok}")
    print(f"tamamlanamayan    : {r.reasm.expired} (parça kaybı)   FEC ile kurtarılan parça: {r.reasm.fec_recovered}")
    print(f"geç gelen kopya/parite: {r.reasm.duplicates}   MAC'i geçersiz parça: {r.reasm.bad_mac}")
    if dec.errors:
        print(f"çözülemeyen kare  : {dec.errors} (H.264 hata yayılımı)")
    print(f"reddedilen        : AEAD={s.rejected_tag} replay={s.rejected_replay} format={s.rejected_format}"
          f" sıçrama={s.rejected_jump} gecikmiş={s.frames_stale}")
    print(f"GOP imzası        : tam={s.gop_ok} kısmi={s.gop_partial} GEÇERSİZ={s.gop_fail}")
    print(f"imzayla doğrulanan: {s.frames_signed}/{s.frames_ok + s.meta_ok} paket (kare + üst veri)")
    print(f"imza alarmı       : {s.sig_alarms} (seçici düşürme şüphesi: {s.sig_alarms_selective}, imzasız kalan kare: {s.frames_unsigned})")
    print(f"sahte kare        : {s.frames_forged}")
    if a.delivery == "verified":
        print(f"teslim edilen     : {s.frames_released} (tutulan: {s.frames_withheld})")
    if r.metadata:
        last = klv.decode(r.metadata[-1][1])
        print(f"KLV telemetri     : {len(r.metadata)} paket; son konum {last['lat']:.5f}, {last['lon']:.5f}, "
              f"{last['alt_m']:.0f} m, yön {last['heading']:.0f}° (SENTETİK)")
    print(f"el sıkışma        : reddedilen={r.rejected_handshakes} hız sınırına takılan={r.rate_limited}")
    print(f"oturum BYE ile mi : {'evet' if r.rx.closed else 'hayır (zaman aşımı)'}")
    if lat:
        p95 = sorted(lat)[int(len(lat) * 0.95) - 1]
        print(f"uçtan uca gecikme : ort {statistics.mean(lat):.2f} ms, p95 {p95:.2f} ms "
              "(aynı makinede anlamlı; farklı makinelerde saat senkronu gerekir)")
    for e in s.events[:10]:
        print("  -", e)


if __name__ == "__main__":
    main()
