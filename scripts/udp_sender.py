"""İHA tarafı: videoyu şifreleyip UDP ile gönderir.

  python scripts/udp_sender.py --host 127.0.0.1 --port 5600
  python scripts/udp_sender.py --video data/processed/sample.mp4 --fps 30 --loss 0.02
"""
import argparse
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uavsec.crypto.keys import load_private, load_public  # noqa: E402
from uavsec.transport.udp import UdpSender  # noqa: E402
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
    ap.add_argument("--protect", default="none", choices=["none", "key", "all"],
                    help="key: I-kare + imza 2 kez, all: her paket 2 kez")
    ap.add_argument("--encrypt", default="all", choices=["all", "key", "slicehdr", "none"],
                    help="seçici şifreleme politikası (her durumda tamamı doğrulanır)")
    a = ap.parse_args()

    k = Path(a.keys)
    s = UdpSender((a.host, a.port), load_private(k / "drone.key"), load_public(k / "gcs.pub"),
                  a.alg, a.gop, loss=a.loss, protect=a.protect, encrypt=a.encrypt)
    print(f"El sıkışma -> {a.host}:{a.port} ...")
    keys = s.handshake()
    print(f"Oturum kuruldu: {keys.session_id.hex()}  alg={a.alg}  codec={a.codec}  "
          f"koruma={a.protect}  şifreleme={a.encrypt}")

    enc = make_encoder(a.codec, width=a.width, height=a.height, fps=int(a.fps), gop=a.gop,
                       quality=a.quality, crf=a.crf)
    period = 1.0 / a.fps
    t_next = t_start = time.perf_counter()
    seal_ms, n = [], 0

    def send(packets):
        nonlocal n
        for data, key in packets:
            t0 = time.perf_counter()
            s.send_frame(data, key)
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
