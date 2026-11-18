"""Video kaynağı: dosya, kamera veya (veri seti yoksa) sentetik kareler."""
from __future__ import annotations
from collections.abc import Iterator



import cv2
import numpy as np


def frames(source: str | int | None, width: int = 640, height: int = 360,
           limit: int | None = None) -> Iterator[np.ndarray]:
    if source is None:
        yield from _synthetic(width, height, limit or 90)
        return
    cap = cv2.VideoCapture(source)
    if not cap.isOpened():
        raise FileNotFoundError(source)
    n = 0
    try:
        while limit is None or n < limit:
            ok, frame = cap.read()
            if not ok:
                break
            yield cv2.resize(frame, (width, height))
            n += 1
    finally:
        cap.release()


def _synthetic(w: int, h: int, n: int) -> Iterator[np.ndarray]:
    yy, xx = np.mgrid[0:h, 0:w]
    for i in range(n):
        img = np.zeros((h, w, 3), np.uint8)
        img[..., 1] = ((xx + i * 3) % 256).astype(np.uint8)
        img[..., 2] = ((yy * 2) % 256).astype(np.uint8)
        cv2.circle(img, ((40 + i * 6) % w, h // 2), 25, (255, 255, 255), -1)  # "hedef"
        cv2.putText(img, f"FRAME {i}", (10, 30), cv2.FONT_HERSHEY_SIMPLEX, 1, (255, 255, 255), 2)
        yield img


def encode_jpeg(img: np.ndarray, quality: int = 80) -> bytes:
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, quality])
    if not ok:
        raise RuntimeError("JPEG kodlama hatası")
    return buf.tobytes()


def decode_jpeg(data: bytes) -> np.ndarray:
    return cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
