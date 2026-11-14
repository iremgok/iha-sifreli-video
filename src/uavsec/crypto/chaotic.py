"""Lojistik harita tabanlı kaotik görüntü şifreleme (literatürdeki klasik yöntem).

Raporda AES ile KARŞILAŞTIRMA amaçlıdır. Kriptografik olarak standart değildir;
anahtar uzayı float hassasiyetiyle sınırlıdır ve bilinen-düz-metin saldırılarına açık varyantları vardır.
"""
import numpy as np


def _logistic(n: int, x0: float, r: float, burn: int = 1000) -> np.ndarray:
    x = x0
    for _ in range(burn):
        x = r * x * (1 - x)
    out = np.empty(n, dtype=np.float64)
    for i in range(n):
        x = r * x * (1 - x)
        out[i] = x
    return out


def _material(shape, x0, r):
    h, w = shape[:2]
    size = int(np.prod(shape))
    seq = _logistic(h + w + size, x0, r)
    rp = np.argsort(seq[:h])
    cp = np.argsort(seq[h:h + w])
    ks = (np.floor(seq[h + w:] * 1e14) % 256).astype(np.uint8).reshape(shape)
    return rp, cp, ks


def encrypt(img: np.ndarray, x0: float = 0.3141592653, r: float = 3.99) -> np.ndarray:
    rp, cp, ks = _material(img.shape, x0, r)
    return img[rp][:, cp] ^ ks          # karıştırma (permütasyon) + yayılma (XOR)


def decrypt(enc: np.ndarray, x0: float = 0.3141592653, r: float = 3.99) -> np.ndarray:
    rp, cp, ks = _material(enc.shape, x0, r)
    y = enc ^ ks
    out = np.empty_like(y)
    out[np.ix_(rp, cp)] = y
    return out
