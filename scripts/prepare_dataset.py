"""VisDrone-VID / UAVDT / UAV123 gibi 'kare klasörü' biçimindeki dizileri MP4'e çevirir.

Kullanım:
  python scripts/prepare_dataset.py --seq-dir data/raw/VisDrone2019-VID-val/sequences/uav0000086_00000_v \
      --out data/processed/sample.mp4 --fps 30 --limit 300
"""
import argparse
from pathlib import Path

import cv2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seq-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--width", type=int, default=640)
    ap.add_argument("--height", type=int, default=360)
    ap.add_argument("--limit", type=int, default=None)
    a = ap.parse_args()

    imgs = sorted(p for p in Path(a.seq_dir).iterdir() if p.suffix.lower() in {".jpg", ".png"})
    if a.limit:
        imgs = imgs[:a.limit]
    if not imgs:
        raise SystemExit("kare bulunamadı")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    vw = cv2.VideoWriter(a.out, cv2.VideoWriter_fourcc(*"mp4v"), a.fps, (a.width, a.height))
    for p in imgs:
        vw.write(cv2.resize(cv2.imread(str(p)), (a.width, a.height)))
    vw.release()
    print(f"{len(imgs)} kare -> {a.out}")


if __name__ == "__main__":
    main()
