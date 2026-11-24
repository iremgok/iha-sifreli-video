"""Uçtan uca demo: el sıkışma -> kodlama -> şifreleme -> kanal (saldırı) -> doğrulama -> çözme.

Örnekler:
  python scripts/demo.py                                   # sentetik video, saldırı yok
  python scripts/demo.py --video data/processed/sample.mp4 --attack all
  python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack forge --delivery verified
  python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --klv --attack forgemeta
  python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack delay --max-age-ms 500
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

from uavsec.crypto.aead import FrameCipher  # noqa: E402
from uavsec.crypto.handshake import local_handshake  # noqa: E402
from uavsec.crypto.keys import new_identity  # noqa: E402
from uavsec.crypto.pki import PinnedTrust  # noqa: E402
from uavsec.experiments import attacks  # noqa: E402
from uavsec.pipeline import Receiver, Sender  # noqa: E402
from uavsec.transport.packet import FLAG_META, Header  # noqa: E402
from uavsec.video import klv  # noqa: E402
from uavsec.video.codec import AutoDecoder, make_encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402

ATTACKS = ["none", "bitflip", "header", "replay", "drop", "reorder", "all", "forge", "dropsig",
           "forgemeta", "delay"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--frames", type=int, default=150)
    ap.add_argument("--codec", default="jpeg", choices=["jpeg", "h264"])
    ap.add_argument("--crf", type=int, default=23, help="H.264 kalite (düşük = daha iyi/büyük)")
    ap.add_argument("--alg", default="aes-gcm", choices=["aes-gcm", "chacha20"])
    ap.add_argument("--encrypt", default="all", choices=["all", "key", "slicehdr", "none"],
                    help="seçici şifreleme politikası (her durumda tamamı doğrulanır)")
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--attack", default="none", choices=ATTACKS,
                    help="all = dış saldırgan (bitflip+header+replay+drop+reorder); "
                         "forge = içeriden sahte kare; dropsig = imza paketlerini sil; "
                         "forgemeta = içeriden sahte konum (--klv); delay = 10 paketi 1 sn geciktir")
    ap.add_argument("--delivery", default="immediate", choices=["immediate", "verified"],
                    help="verified: yalnız İHA imzası doğrulanmış kareleri teslim et (adli mod)")
    ap.add_argument("--klv", action="store_true", help="her kareyle SENTETİK KLV telemetri (imzalı)")
    ap.add_argument("--pad", type=int, default=None, help="kareleri bu boyutun katına dolgula")
    ap.add_argument("--max-age-ms", type=float, default=None, help="gecikmiş paketleri reddet")
    ap.add_argument("--no-pq", action="store_true", help="klasik (X25519) el sıkışma")
    ap.add_argument("--no-pq-sign", action="store_true", help="yalnız Ed25519 kimlik ve GOP imzası (ML-DSA yok)")
    ap.add_argument("--save", default=None)
    a = ap.parse_args()

    # 1) Kimlikler (gerçekte sertifikayla dağıtılır; bkz. scripts/gen_keys.py) ve el sıkışma v2
    drone_id, gcs_id = new_identity(), new_identity()
    drone_pq = None if a.no_pq_sign else MLDSA65PrivateKey.generate()
    rd, rg = local_handshake(drone_id, gcs_id, pq=not a.no_pq, drone_pq_id=drone_pq,
                             gcs_trust=PinnedTrust(drone_id.public_key(),
                                                   drone_pq.public_key() if drone_pq else None))
    assert rd.keys == rg.keys
    print(f"[el sıkışma] v2 oturum={rd.keys.session_id.hex()}  anahtar değişimi="
          f"{'X25519+ML-KEM-768' if rd.pq else 'X25519'}  imza={'Ed25519+ML-DSA-65' if drone_pq else 'Ed25519'}"
          f"  alg={a.alg}  codec={a.codec}")

    # 2) İHA tarafı: kodla + şifrele + imzala (+ KLV)
    enc = make_encoder(a.codec, gop=a.gop, crf=a.crf)
    tx = Sender(rd.keys, drone_id, a.alg, a.gop, a.encrypt, pq_identity=drone_pq, pad_to=a.pad)
    channel, raw_bytes, n = [], 0, 0
    t0 = time.perf_counter()

    def send(packets):
        nonlocal raw_bytes, n, channel
        for data, key in packets:
            raw_bytes += len(data)
            channel += tx.send_frame(data, key)
            if a.klv:
                channel += tx.send_metadata(klv.synthetic_track(n))
            n += 1

    for img in frames(a.video, limit=a.frames):
        send(enc.encode(img))
    send(enc.flush())
    sig = tx.flush()
    if sig is not None:
        channel.append(sig)
    t_enc = time.perf_counter() - t0
    wire = sum(len(p) for p in channel)

    # 3) Saldırgan
    att = a.attack
    delayed = []
    if att in ("bitflip", "all"):
        channel = attacks.bit_flip(channel, 5)
    if att in ("header", "all"):
        channel = attacks.header_tamper(channel, 12)
    if att in ("replay", "all"):
        channel = attacks.replay(channel, 3)
    if att in ("drop", "all"):
        channel = attacks.drop(channel, 0.02, seed=1)
    if att in ("reorder", "all"):
        channel = attacks.reorder(channel)
    if att == "forge":
        channel = attacks.forge_insider(channel, rd.keys, a.alg, index=7)
    if att == "dropsig":
        channel = attacks.drop_signatures(channel)
    if att == "forgemeta":
        metas = [i for i, p in enumerate(channel) if p[3] & FLAG_META]
        if not metas:
            sys.exit("forgemeta için --klv gerekli")
        i = metas[min(5, len(metas) - 1)]
        h = Header.unpack(channel[i])
        fake = klv.encode(h.ts_us, 41.0, 29.0, 500.0, 0.0)          # sahte konum
        channel[i] = FrameCipher(rd.keys, a.alg).seal(h.seq, h.ts_us, h.flags, fake)
    if att == "delay":
        delayed, channel = channel[40:50], channel[:40] + channel[50:]

    # 4) Yer istasyonu: doğrula + çöz
    rx = Receiver(rg.keys, drone_id.public_key(), a.alg, delivery=a.delivery,
                  drone_pq_pub=drone_pq.public_key() if drone_pq else None,
                  max_age_ms=a.max_age_ms, clock_offset_us=0)
    dec = AutoDecoder()
    writer = None
    delivered = 0
    metas_out = []

    def show(pt):
        nonlocal writer, delivered
        delivered += 1
        if not a.save:
            return
        img = dec.decode(pt)
        if img is None:
            return
        if writer is None:
            Path(a.save).parent.mkdir(parents=True, exist_ok=True)
            h, w = img.shape[:2]
            writer = cv2.VideoWriter(a.save, cv2.VideoWriter_fourcc(*"mp4v"), 30, (w, h))
        writer.write(img)

    def feed(pkts):
        for pkt in pkts:
            pt = rx.receive(pkt)
            if pt is not None:
                show(pt)
            for _, f in rx.pop_ready():
                show(f)
            metas_out.extend(rx.pop_meta())

    # Tazelik referansı: gerçek UDP'de el sıkışmada ölçülen saat farkı. Bu demoda kareler önce toplu
    # kodlandığı için referans olarak ilk paketin bu andaki yaşı alınır (oturum başındaki gecikme).
    if a.max_age_ms is not None and channel:
        rx.clock_offset_us = time.time_ns() // 1000 - Header.unpack(channel[0]).ts_us
    t0 = time.perf_counter()
    feed(channel)
    if delayed:
        time.sleep(1.0)                      # saldırgan 10 paketi 1 sn bekletip sonra iletir
        feed(delayed)
    rx.flush()
    for _, f in rx.pop_ready():
        show(f)
    metas_out.extend(rx.pop_meta())
    t_dec = time.perf_counter() - t0
    if writer:
        writer.release()

    s = rx.stats
    print(f"[gönderici] {n} kare, {n / t_enc:.0f} FPS (kodlama+şifreleme+imza)")
    print(f"[boyut]     ort. {raw_bytes / n / 1024:.1f} KB/kare  ({raw_bytes * 8 * 30 / n / 1e6:.2f} Mbit/s @30 FPS)")
    print(f"[alıcı]     {s.frames_ok} kare kabul, {len(channel) / t_dec:.0f} paket/s")
    print(f"[ek yük]    %{(wire - raw_bytes) / raw_bytes * 100:.2f}  ({wire - raw_bytes} bayt)")
    print(f"[ret]       AEAD={s.rejected_tag}  replay={s.rejected_replay}  format={s.rejected_format}"
          f"  gecikmiş={s.frames_stale}")
    print(f"[GOP imza]  tam={s.gop_ok}  kısmi={s.gop_partial}  GEÇERSİZ={s.gop_fail}"
          f"  (imzayla doğrulanan paket: {s.frames_signed}/{s.frames_ok + s.meta_ok})")
    print(f"[alarm]     imza alarmı={s.sig_alarms} (seçici düşürme şüphesi {s.sig_alarms_selective}, imzasız kare {s.frames_unsigned})  sahte kare={s.frames_forged}")
    print(f"[teslim]    {a.delivery}: {delivered} kare uygulamaya/ekrana verildi"
          + (f" (tutulan {s.frames_withheld})" if a.delivery == "verified" else ""))
    if a.klv:
        print(f"[KLV]       {len(metas_out)} telemetri paketi teslim edildi (SENTETİK konum)")
    for e in s.events[:10]:
        print("   -", e)


if __name__ == "__main__":
    main()
