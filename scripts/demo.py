"""Uçtan uca demo: el sıkışma -> kodlama -> şifreleme -> kanal (saldırı) -> doğrulama -> çözme.

Örnekler:
  python scripts/demo.py                                   # sentetik video, saldırı yok
  python scripts/demo.py --video data/processed/sample.mp4 --attack all
  python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack all
  python scripts/demo.py --alg chacha20 --save results/decrypted.mp4
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402

from uavsec.crypto.keys import derive_session, make_hello, new_identity  # noqa: E402
from uavsec.experiments import attacks  # noqa: E402
from uavsec.pipeline import Receiver, Sender  # noqa: E402
from uavsec.video.codec import AutoDecoder, make_encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402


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
    ap.add_argument("--attack", default="none",
                    choices=["none", "bitflip", "header", "replay", "drop", "reorder", "all",
                             "forge", "dropsig"],
                    help="all = dış saldırgan (bitflip+header+replay+drop+reorder); "
                         "forge = içeriden sahte kare (oturum anahtarlı); dropsig = imza paketlerini sil")
    ap.add_argument("--delivery", default="immediate", choices=["immediate", "verified"],
                    help="verified: yalnız Ed25519 imzası doğrulanmış kareleri teslim et (adli mod)")
    ap.add_argument("--save", default=None)
    a = ap.parse_args()

    # 1) Kimlikler (gerçekte önceden dağıtılır / sertifikayla)
    drone_id, gcs_id = new_identity(), new_identity()
    # 2) İmzalı efemeral ECDH el sıkışması
    hd, hg = make_hello(drone_id), make_hello(gcs_id)
    k_drone = derive_session(hd, hg.eph_public, hg.signature, gcs_id.public_key(), "drone")
    k_gcs = derive_session(hg, hd.eph_public, hd.signature, drone_id.public_key(), "gcs")
    assert k_drone == k_gcs
    print(f"[el sıkışma] oturum={k_drone.session_id.hex()}  alg={a.alg}  codec={a.codec}")

    # 3) İHA tarafı: kodla + şifrele + imzala
    enc = make_encoder(a.codec, gop=a.gop, crf=a.crf)
    tx = Sender(k_drone, drone_id, a.alg, a.gop, a.encrypt)
    channel, raw_bytes, n = [], 0, 0
    t0 = time.perf_counter()
    for img in frames(a.video, limit=a.frames):
        for data, key in enc.encode(img):
            raw_bytes += len(data)
            channel += tx.send_frame(data, key)
            n += 1
    for data, key in enc.flush():
        raw_bytes += len(data)
        channel += tx.send_frame(data, key)
        n += 1
    sig = tx.flush()
    if sig is not None:
        channel.append(sig)
    t_enc = time.perf_counter() - t0
    wire = sum(len(p) for p in channel)

    # 4) Saldırgan
    att = a.attack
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
        channel = attacks.forge_insider(channel, k_drone, a.alg, index=7)
    if att == "dropsig":
        channel = attacks.drop_signatures(channel)

    # 5) Yer istasyonu: doğrula + çöz
    rx = Receiver(k_gcs, drone_id.public_key(), a.alg, delivery=a.delivery)
    dec = AutoDecoder()
    writer = None
    delivered = 0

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

    t0 = time.perf_counter()
    for pkt in channel:
        pt = rx.receive(pkt)
        if pt is not None:
            show(pt)
        for _, f in rx.pop_ready():
            show(f)
    rx.flush()
    for _, f in rx.pop_ready():
        show(f)
    t_dec = time.perf_counter() - t0
    if writer:
        writer.release()

    s = rx.stats
    print(f"[gönderici] {n} kare, {n / t_enc:.0f} FPS (kodlama+şifreleme+imza)")
    print(f"[boyut]     ort. {raw_bytes / n / 1024:.1f} KB/kare  ({raw_bytes * 8 * 30 / n / 1e6:.2f} Mbit/s @30 FPS)")
    print(f"[alıcı]     {s.frames_ok} kare kabul, {len(channel) / t_dec:.0f} paket/s")
    print(f"[ek yük]    %{(wire - raw_bytes) / raw_bytes * 100:.2f}  ({wire - raw_bytes} bayt)")
    print(f"[ret]       AEAD={s.rejected_tag}  replay={s.rejected_replay}  format={s.rejected_format}")
    print(f"[GOP imza]  tam={s.gop_ok}  kısmi={s.gop_partial}  GEÇERSİZ={s.gop_fail}"
          f"  (imzayla doğrulanan kare: {s.frames_signed}/{s.frames_ok})")
    print(f"[alarm]     imza alarmı={s.sig_alarms} (imzasız kare {s.frames_unsigned})  sahte kare={s.frames_forged}")
    print(f"[teslim]    {a.delivery}: {delivered} kare uygulamaya/ekrana verildi"
          + (f" (tutulan {s.frames_withheld})" if a.delivery == "verified" else ""))
    for e in s.events[:10]:
        print("   -", e)


if __name__ == "__main__":
    main()
