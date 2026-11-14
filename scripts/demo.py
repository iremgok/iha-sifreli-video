"""Uçtan uca demo: el sıkışma -> şifreleme -> kanal (saldırı) -> doğrulama -> çözme.

Örnekler:
  python scripts/demo.py                                   # sentetik video, saldırı yok
  python scripts/demo.py --video data/processed/sample.mp4 --attack all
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
from uavsec.video.source import decode_jpeg, encode_jpeg, frames  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--frames", type=int, default=150)
    ap.add_argument("--alg", default="aes-gcm", choices=["aes-gcm", "chacha20"])
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--attack", default="none",
                    choices=["none", "bitflip", "header", "replay", "drop", "reorder", "all"])
    ap.add_argument("--save", default=None)
    a = ap.parse_args()

    # 1) Kimlikler (gerçekte önceden dağıtılır / sertifikayla)
    drone_id, gcs_id = new_identity(), new_identity()
    # 2) İmzalı efemeral ECDH el sıkışması
    hd, hg = make_hello(drone_id), make_hello(gcs_id)
    k_drone = derive_session(hd, hg.eph_public, hg.signature, gcs_id.public_key(), "drone")
    k_gcs = derive_session(hg, hd.eph_public, hd.signature, drone_id.public_key(), "gcs")
    assert k_drone == k_gcs
    print(f"[el sıkışma] oturum={k_drone.session_id.hex()}  alg={a.alg}")

    # 3) İHA tarafı: kodla + şifrele + imzala
    tx = Sender(k_drone, drone_id, a.alg, a.gop)
    channel, raw_bytes, n = [], 0, 0
    t0 = time.perf_counter()
    for img in frames(a.video, limit=a.frames):
        jpg = encode_jpeg(img)
        raw_bytes += len(jpg)
        channel += tx.send_frame(jpg)
        n += 1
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

    # 5) Yer istasyonu: doğrula + çöz
    rx = Receiver(k_gcs, drone_id.public_key(), a.alg)
    writer = None
    t0 = time.perf_counter()
    for pkt in channel:
        pt = rx.receive(pkt)
        if pt is not None and a.save:
            img = decode_jpeg(pt)
            if writer is None:
                Path(a.save).parent.mkdir(parents=True, exist_ok=True)
                h, w = img.shape[:2]
                writer = cv2.VideoWriter(a.save, cv2.VideoWriter_fourcc(*"mp4v"), 30, (w, h))
            writer.write(img)
    rx.flush()
    t_dec = time.perf_counter() - t0
    if writer:
        writer.release()

    s = rx.stats
    print(f"[gönderici] {n} kare, {n / t_enc:.0f} FPS (kodlama+şifreleme+imza)")
    print(f"[alıcı]     {s.frames_ok} kare kabul, {len(channel) / t_dec:.0f} paket/s")
    print(f"[ek yük]    %{(wire - raw_bytes) / raw_bytes * 100:.2f}  ({wire - raw_bytes} bayt)")
    print(f"[ret]       AEAD={s.rejected_tag}  replay={s.rejected_replay}  format={s.rejected_format}")
    print(f"[GOP imza]  tam={s.gop_ok}  kısmi={s.gop_partial}  GEÇERSİZ={s.gop_fail}"
          f"  (imzayla doğrulanan kare: {s.frames_signed}/{s.frames_ok})")
    for e in s.events[:10]:
        print("   -", e)


if __name__ == "__main__":
    main()
