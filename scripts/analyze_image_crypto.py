"""Bir karede AES-CTR ve kaotik şifrelemeyi karşılaştırır: entropi, korelasyon, NPCR/UACI.

  python scripts/analyze_image_crypto.py --video data/processed/sample.mp4 --out results/
"""
import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402
import numpy as np  # noqa: E402

from uavsec.crypto import chaotic, perceptual  # noqa: E402
from uavsec.experiments import metrics as M  # noqa: E402
from uavsec.video.source import frames  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    img = next(frames(a.video, limit=1))
    img2 = img.copy()
    img2[0, 0, 0] ^= 1  # tek piksel farkı (diferansiyel analiz)
    key = os.urandom(32)

    methods = {
        "AES-CTR": lambda x: perceptual.ctr_full(x, key, 0),
        "Kaotik": chaotic.encrypt,
    }
    print(f"{'Yöntem':12s} {'Entropi':>8s} {'Korel(h)':>9s} {'NPCR%':>7s} {'UACI%':>7s}")
    print(f"{'Düz':12s} {M.entropy(img):8.4f} {M.adjacent_correlation(img):9.4f}")
    for name, enc in methods.items():
        c1, c2 = enc(img), enc(img2)
        npcr, uaci = M.npcr_uaci(c1, c2)
        print(f"{name:12s} {M.entropy(c1):8.4f} {M.adjacent_correlation(c1):9.4f} {npcr:7.2f} {uaci:7.2f}")
        cv2.imwrite(str(out / f"enc_{name.lower()}.png"), c1)
    cv2.imwrite(str(out / "roi.png"), perceptual.ctr_roi(img, key, 0, (200, 120, 200, 120)))
    cv2.imwrite(str(out / "plain.png"), img)
    assert np.array_equal(chaotic.decrypt(chaotic.encrypt(img)), img)
    print("\nNot: NPCR'nin ~0 çıkması, bu iki yöntemde yayılma (diffusion) olmadığını gösterir —")
    print("     raporda tartışın ve neden kare başına benzersiz nonce/AEAD kullandığınızı açıklayın.")
    print(f"Görseller: {out}/")


if __name__ == "__main__":
    main()
