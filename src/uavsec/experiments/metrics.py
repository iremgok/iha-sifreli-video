"""Görüntü şifreleme literatüründeki standart güvenlik/kalite metrikleri."""
import numpy as np


def entropy(img: np.ndarray) -> float:
    """Shannon entropisi. İdeal şifreli 8-bit görüntü için ~8.0."""
    hist = np.bincount(img.ravel(), minlength=256).astype(np.float64)
    p = hist[hist > 0] / hist.sum()
    return float(-(p * np.log2(p)).sum())


def adjacent_correlation(img: np.ndarray, direction: str = "h", n: int = 5000, seed: int = 0) -> float:
    """Komşu piksel korelasyonu. Düz görüntüde ~0.9+, iyi şifrelenmişte ~0."""
    g = img if img.ndim == 2 else img[..., 0]
    rng = np.random.default_rng(seed)
    h, w = g.shape
    dy, dx = {"h": (0, 1), "v": (1, 0), "d": (1, 1)}[direction]
    ys = rng.integers(0, h - dy, n)
    xs = rng.integers(0, w - dx, n)
    a = g[ys, xs].astype(np.float64)
    b = g[ys + dy, xs + dx].astype(np.float64)
    return float(np.corrcoef(a, b)[0, 1])


def npcr_uaci(c1: np.ndarray, c2: np.ndarray) -> tuple[float, float]:
    """Diferansiyel saldırı direnci: düz metinde 1 piksel farkla üretilen iki şifreli görüntü.
    İdeal: NPCR ~ %99.61, UACI ~ %33.46."""
    npcr = (c1 != c2).mean() * 100
    uaci = (np.abs(c1.astype(np.int16) - c2.astype(np.int16)) / 255).mean() * 100
    return float(npcr), float(uaci)


def psnr(a: np.ndarray, b: np.ndarray) -> float:
    mse = np.mean((a.astype(np.float64) - b.astype(np.float64)) ** 2)
    return float("inf") if mse == 0 else float(10 * np.log10(255 ** 2 / mse))


def ssim(a: np.ndarray, b: np.ndarray) -> float:
    from skimage.metrics import structural_similarity
    return float(structural_similarity(a, b, channel_axis=-1 if a.ndim == 3 else None))
