"""İHA tarafı: videoyu şifreleyip UDP ile gönderir.

  python scripts/udp_sender.py --host 127.0.0.1 --port 5600
  python scripts/udp_sender.py --video data/processed/sample.mp4 --codec h264 --fps 30 --loss 0.02 --protect fec
  python scripts/udp_sender.py --video data/processed/sample.mp4 --codec h264 --klv --pad 4096

Varsayılanlar: el sıkışma v2 (X25519 + ML-KEM-768 hibrit, transcript imzası, anahtar onayı),
keys/ca.pub varsa sertifika + iptal listesi, keys/drone_mldsa.key varsa hibrit Ed25519 + ML-DSA-65
GOP imzası, parça MAC'i, her 2^16 pakette anahtar yenileme.
"""
import argparse
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uavsec.keystore import load_material  # noqa: E402
from uavsec.transport.udp import PROTECT, UdpSender  # noqa: E402
from uavsec.video import klv  # noqa: E402
from uavsec.video.codec import make_encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5600)
    ap.add_argument("--keys", default="keys")
    ap.add_argument("--video", default=None, help="boşsa sentetik video")
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--fps", type=float, default=30)
    ap.add_argument("--width", type=int, default=640)
    ap.add_argument("--height", type=int, default=360)
    ap.add_argument("--codec", default="jpeg", choices=["jpeg", "h264"])
    ap.add_argument("--quality", type=int, default=80, help="JPEG kalitesi")
    ap.add_argument("--crf", type=int, default=23, help="H.264 kalite (düşük = daha iyi/büyük)")
    ap.add_argument("--alg", default="aes-gcm", choices=["aes-gcm", "chacha20"])
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--loss", type=float, default=0.0, help="datagram kayıp oranı benzetimi (0-1)")
    ap.add_argument("--loss-model", default="bernoulli", choices=["bernoulli", "gilbert"],
                    help="gilbert: öbek (burst) kayıp")
    ap.add_argument("--burst", type=float, default=4.0, help="gilbert: ortalama öbek uzunluğu (datagram)")
    ap.add_argument("--protect", default="none", choices=list(PROTECT),
                    help="key: I-kare + imza 2 kez, all: her paket 2 kez, fec: 4 parçaya 1 XOR parite")
    ap.add_argument("--interleave", action="store_true", help="kopyaları zamana yay (öbek kayba karşı)")
    ap.add_argument("--encrypt", default="all", choices=["all", "key", "slicehdr", "none"],
                    help="seçici şifreleme politikası (her durumda tamamı doğrulanır)")
    ap.add_argument("--pad", type=int, default=None, help="kareleri bu boyutun katına dolgula (trafik analizi)")
    ap.add_argument("--klv", action="store_true", help="her kareyle SENTETİK KLV telemetri gönder (imzalı)")
    ap.add_argument("--no-pq", action="store_true", help="ML-KEM'siz klasik el sıkışma (YKİ reddeder)")
    ap.add_argument("--no-pq-sign", action="store_true", help="ML-DSA olmadan yalnız Ed25519 imza (YKİ sertifikada ML-DSA görürse el sıkışmayı reddeder)")
    a = ap.parse_args()

    m = load_material(a.keys, "drone")
    s = UdpSender((a.host, a.port), m.identity, m.trust, a.alg, a.gop, loss=a.loss, protect=a.protect,
                  encrypt=a.encrypt, cert=m.cert, pq=not a.no_pq,
                  pq_identity=None if a.no_pq_sign else m.pq_identity, pad_to=a.pad,
                  loss_model=a.loss_model, burst=a.burst, interleave=a.interleave)
    print(f"El sıkışma -> {a.host}:{a.port} ...")
    r = s.handshake()
    sign = "Ed25519 + ML-DSA-65" if (m.pq_identity is not None and not a.no_pq_sign) else "Ed25519"
    print(f"Oturum kuruldu: {r.keys.session_id.hex()}  anahtar değişimi={'X25519+ML-KEM-768' if r.pq else 'X25519'}"
          f"  güven={m.mode}  kimlik + GOP imzası={sign}")
    print(f"  alg={a.alg}  codec={a.codec}  koruma={a.protect}  şifreleme={a.encrypt}"
          f"  dolgu={a.pad or 'yok'}  KLV={'açık' if a.klv else 'kapalı'}")

    enc = make_encoder(a.codec, width=a.width, height=a.height, fps=int(a.fps), gop=a.gop,
                       quality=a.quality, crf=a.crf)
    period = 1.0 / a.fps
    t_next = t_start = time.perf_counter()
    seal_ms, n = [], 0
    t0_us = time.time_ns() // 1000

    def send(packets):
        nonlocal n
        for data, key in packets:
            t0 = time.perf_counter()
            s.send_frame(data, key)
            if a.klv:
                s.send_metadata(klv.synthetic_track(n, a.fps, t0_us))
            seal_ms.append((time.perf_counter() - t0) * 1000)
            n += 1

    for img in frames(a.video, a.width, a.height, limit=a.frames):
        send(enc.encode(img))
        t_next += period
        time.sleep(max(0.0, t_next - time.perf_counter()))
    send(enc.flush())
    dur = time.perf_counter() - t_start
    s.close()

    print(f"{n} kare / {dur:.1f} s  ({n / dur:.1f} FPS)")
    print(f"datagram: {s.datagrams}  benzetimle düşürülen: {s.dropped}")
    print(f"bant genişliği: {s.bytes_sent * 8 / dur / 1e6:.2f} Mbit/s")
    print(f"şifrele+imzala+gönder: ort {statistics.mean(seal_ms):.2f} ms, maks {max(seal_ms):.2f} ms")


if __name__ == "__main__":
    main()
