"""Şifreli İHA kareleri için gelişmiş kriptografik analizler.

1. Avalanche etkisi / anahtar hassasiyeti
     key_avalanche(): anahtarın TEK biti değişince şifreli çıktının bitlerinin yüzde kaçı değişir?
     İdeal ≈ %50 (her çıktı biti yazı-tura gibi bağımsız değişmeli).
     plaintext_avalanche(): aynı soru düz metnin tek biti için (diferansiyel analiz, NPCR'nin bit karşılığı).
2. Çok yönlü komşu piksel korelasyonu
     directional_correlation(): yatay, dikey, çapraz komşular; orijinal ve şifreli kare karşılaştırmalı.
     İdeal: orijinal ≈ 0,9+, şifreli ≈ 0.
3. Histogram
     plot_histograms(): orijinal ve şifreli karenin piksel yoğunluk histogramı yan yana
     (results/histogram.png). Şifreli histogram düz olmalı; ki-kare testi ile sınanır.

Hazır şifreleyiciler (hepsi encrypt(key: bytes, veri) -> bytes | ndarray imzalı):
  aes_ctr_image       AES-256-CTR, piksel alanında (format koruyan, görüntü çıkar)
  aes_gcm_bytes       AES-GCM (16 B anahtar => AES-128, 32 B => AES-256), bayt verisi
  chacha20_bytes      ChaCha20-Poly1305, bayt verisi
  chaotic_image       Lojistik harita; anahtar = struct("!dd", x0, r) (16 bayt)
Analiz şifreleyicileri sabit nonce kullanır: her (anahtar, nonce) çifti yalnızca bir kez kullanıldığı
için bu analizde güvenlidir; ASLA gerçek iletimde kullanmayın (iletim için crypto/aead.py).

Komut satırı:
  python -m uavsec.experiments.crypto_metrics --video data/processed/sample.mp4
  (src/ PYTHONPATH'te olmalı; ya da: python src/uavsec/experiments/crypto_metrics.py ...)
"""
from __future__ import annotations

import json
import struct
from collections.abc import Callable
from pathlib import Path

import numpy as np

Encryptor = Callable[[bytes, object], object]
FIXED_NONCE = bytes(12)
CHAOTIC_KEY = struct.pack("!dd", 0.3141592653, 3.99)
CHI2_CRITICAL_255 = 293.2478   # ki-kare kritik değeri, 255 serbestlik derecesi, α = 0,05


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------
def _as_bytes(x) -> np.ndarray:
    if isinstance(x, np.ndarray):
        return np.ascontiguousarray(x).view(np.uint8).ravel()
    return np.frombuffer(bytes(x), np.uint8)


def flip_bit(data: bytes, bit: int) -> bytes:
    """data'nın bit numaralı bitini (0 = ilk baytın en anlamlı biti) ters çevirir."""
    b = bytearray(data)
    b[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(b)


def _flip_bit_array(img: np.ndarray, bit: int) -> np.ndarray:
    flat = np.ascontiguousarray(img).copy().view(np.uint8).ravel()
    flat[bit // 8] ^= 0x80 >> (bit % 8)
    return flat.reshape(img.shape)


def bit_change_pct(a, b) -> float:
    """İki eşit uzunluklu çıktı arasındaki Hamming uzaklığı, toplam bit sayısına oranla (%)."""
    x, y = _as_bytes(a), _as_bytes(b)
    if x.size != y.size:
        raise ValueError(f"uzunluklar farklı: {x.size} != {y.size}")
    return float(np.unpackbits(x ^ y).sum() / (x.size * 8) * 100)


# ---------------------------------------------------------------------------
# Hazır şifreleyiciler
# ---------------------------------------------------------------------------
def aes_ctr_image(key: bytes, img: np.ndarray) -> np.ndarray:
    from uavsec.crypto.perceptual import ctr_full
    return ctr_full(img, key, 0)


def aes_gcm_bytes(key: bytes, data) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).encrypt(FIXED_NONCE, bytes(data), None)


def chacha20_bytes(key: bytes, data) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key).encrypt(FIXED_NONCE, bytes(data), None)


def chaotic_image(key: bytes, img: np.ndarray) -> np.ndarray:
    """Anahtar: 16 bayt = x0 (float64) || r (float64). Geçersiz anahtarda ValueError.
    Bit değişimi üs (exponent) bitlerine denk gelirse x0/r geçerli aralığın dışına çıkar:
    bu, kaotik şifrelemenin anahtar uzayının 128 bitin çok altında olduğunu gösterir."""
    from uavsec.crypto import chaotic
    x0, r = struct.unpack("!dd", key)
    if not (0.0 < x0 < 1.0 and 3.5699456 < r <= 4.0):
        raise ValueError("geçersiz kaotik anahtar (x0 ∉ (0,1) veya r kaotik bölgede değil)")
    return chaotic.encrypt(img, x0, r)


# ---------------------------------------------------------------------------
# 1. Avalanche etkisi
# ---------------------------------------------------------------------------
def _summary(vals: list[float], positions: list[int], invalid: int) -> dict:
    arr = np.array(vals) if vals else np.array([np.nan])
    return {
        "mean_pct": float(np.nanmean(arr)),
        "std_pct": float(np.nanstd(arr)),
        "min_pct": float(np.nanmin(arr)),
        "max_pct": float(np.nanmax(arr)),
        "trials": len(vals),
        "invalid_keys": invalid,
        "per_bit": [{"bit": int(p), "pct": float(v)} for p, v in zip(positions, vals)],
    }


def key_avalanche(encrypt: Encryptor, plaintext, key: bytes, trials: int = 32,
                  bits: list[int] | None = None, seed: int = 0) -> dict:
    """Anahtar hassasiyeti: rastgele seçilen `trials` anahtar biti tek tek çevrilir; her seferinde
    şifreli çıktının değişen bit yüzdesi ölçülür. İdeal ortalama ≈ %50, düşük std.
    Geçersiz anahtar üreten çevirmeler (ValueError) 'invalid_keys' olarak sayılır."""
    base = encrypt(key, plaintext)
    if bits is None:
        rng = np.random.default_rng(seed)
        bits = rng.choice(len(key) * 8, size=min(trials, len(key) * 8), replace=False).tolist()
    vals, pos, invalid = [], [], 0
    for b in bits:
        try:
            other = encrypt(flip_bit(key, b), plaintext)
        except ValueError:
            invalid += 1
            continue
        vals.append(bit_change_pct(base, other))
        pos.append(b)
    return _summary(vals, pos, invalid)


def plaintext_avalanche(encrypt: Encryptor, plaintext, key: bytes, trials: int = 32,
                        seed: int = 0) -> dict:
    """Düz metin hassasiyeti: düz metnin tek biti çevrilince şifreli çıktının yüzde kaçı değişir?
    Akış şifrelerinde (CTR, GCM, ChaCha20) yalnızca 1 bit değişir (≈ 0) — bu bir zayıflık DEĞİL,
    tasarımın gereğidir; güvenlik, her mesaja benzersiz nonce ile sağlanır. GCM/Poly1305
    etiketi ise ≈ %50 değişir (bütünlük)."""
    rng = np.random.default_rng(seed)
    n_bits = _as_bytes(plaintext).size * 8
    bits = rng.choice(n_bits, size=min(trials, n_bits), replace=False).tolist()
    base = encrypt(key, plaintext)
    vals = []
    for b in bits:
        p2 = _flip_bit_array(plaintext, b) if isinstance(plaintext, np.ndarray) else flip_bit(plaintext, b)
        vals.append(bit_change_pct(base, encrypt(key, p2)))
    return _summary(vals, bits, 0)


# ---------------------------------------------------------------------------
# 2. Çok yönlü korelasyon
# ---------------------------------------------------------------------------
DIRECTIONS = {"yatay": (0, 1), "dikey": (1, 0), "capraz": (1, 1)}


def _to_plane(img: np.ndarray, channel: str | int) -> np.ndarray:
    if img.ndim == 2:
        return img.astype(np.float64)
    if channel == "gray":
        import cv2
        return cv2.cvtColor(img, cv2.COLOR_BGR2GRAY).astype(np.float64)
    return img[..., int(channel)].astype(np.float64)


def adjacent_corr(img: np.ndarray, direction: str, channel: str | int = "gray") -> float:
    """Tüm komşu piksel çiftleri üzerinden Pearson korelasyonu (örnekleme yok, deterministik)."""
    g = _to_plane(img, channel)
    dy, dx = DIRECTIONS[direction]
    h, w = g.shape
    a, b = g[:h - dy, :w - dx].ravel(), g[dy:, dx:].ravel()
    if a.std() == 0 or b.std() == 0:
        return 0.0
    return float(np.corrcoef(a, b)[0, 1])


def directional_correlation(original: np.ndarray, encrypted: np.ndarray,
                            channel: str | int = "gray") -> dict:
    """{'yatay': {'orijinal': r, 'sifreli': r, 'azalma_pct': ...}, 'dikey': ..., 'capraz': ...}"""
    out = {}
    for d in DIRECTIONS:
        ro, re_ = adjacent_corr(original, d, channel), adjacent_corr(encrypted, d, channel)
        out[d] = {
            "orijinal": ro,
            "sifreli": re_,
            "azalma_pct": (1 - abs(re_) / abs(ro)) * 100 if ro else float("nan"),
        }
    return out


def correlation_report(result: dict, title: str = "Komşu piksel korelasyonu") -> str:
    lines = [title, f"{'Yön':8s} {'Orijinal':>9s} {'Şifreli':>9s} {'Azalma':>8s}", "-" * 37]
    for d, r in result.items():
        lines.append(f"{d:8s} {r['orijinal']:9.4f} {r['sifreli']:9.4f} {r['azalma_pct']:7.2f}%")
    lines.append("İdeal: orijinal ≈ 0,9+, şifreli ≈ 0 (|r| < 0,01)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 3. Histogram
# ---------------------------------------------------------------------------
def histogram_stats(img: np.ndarray) -> dict:
    """Kanal başına ki-kare (düzgün dağılım testi) ve Shannon entropisi."""
    planes = [img] if img.ndim == 2 else [img[..., c] for c in range(img.shape[2])]
    names = ["gri"] if img.ndim == 2 else ["B", "G", "R"]
    out = {}
    for name, p in zip(names, planes):
        hist = np.bincount(p.ravel(), minlength=256).astype(np.float64)
        exp = hist.sum() / 256
        prob = hist[hist > 0] / hist.sum()
        chi2 = float(((hist - exp) ** 2 / exp).sum())
        out[name] = {
            "chi2": chi2,
            "uniform_at_0_05": chi2 < CHI2_CRITICAL_255,
            "entropy": float(-(prob * np.log2(prob)).sum()),
        }
    return out


def plot_histograms(original: np.ndarray, encrypted: np.ndarray, out: str | Path = "results/histogram.png",
                    labels: tuple[str, str] = ("Orijinal kare", "Şifreli kare"),
                    title: str = "Piksel yoğunluk histogramı") -> dict:
    """Üstte iki görüntü, altta histogramları yan yana. Renkli karede R/G/B kanalları ayrı çizilir.
    Dönüş: her iki görüntü için histogram_stats()."""
    import cv2
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    surface, ink, ink2, muted, grid = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
    chan_colors = {"R": "#e34948", "G": "#008300", "B": "#2a78d6", "gri": "#52514e"}  # doğrulanmış palet
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": muted,
                         "axes.labelcolor": ink2, "xtick.color": muted, "ytick.color": muted,
                         "axes.spines.top": False, "axes.spines.right": False})
    stats = {"orijinal": histogram_stats(original), "sifreli": histogram_stats(encrypted)}
    fig, axes = plt.subplots(2, 2, figsize=(12, 7.2), facecolor=surface,
                             gridspec_kw={"height_ratios": [1, 1.05]})
    for col, (img, label, key) in enumerate(((original, labels[0], "orijinal"),
                                             (encrypted, labels[1], "sifreli"))):
        ax = axes[0][col]
        shown = cv2.cvtColor(img, cv2.COLOR_BGR2RGB) if img.ndim == 3 else img
        ax.imshow(shown, cmap=None if img.ndim == 3 else "gray")
        ax.set_title(label, color=ink, fontsize=11)
        ax.axis("off")

        ax = axes[1][col]
        ax.set_facecolor(surface)
        ax.grid(axis="y", color=grid, linewidth=0.8)
        ax.set_axisbelow(True)
        planes = {"gri": img} if img.ndim == 2 else {"R": img[..., 2], "G": img[..., 1], "B": img[..., 0]}
        for name, p in planes.items():
            hist = np.bincount(p.ravel(), minlength=256)
            ax.plot(np.arange(256), hist, color=chan_colors[name], linewidth=1.4, label=name)
        s = stats[key]
        chi = ", ".join(f"{n} {v['chi2']:.0f}" for n, v in s.items())
        ent = statistics_mean([v["entropy"] for v in s.values()])
        ax.set_title(f"Entropi ort. {ent:.4f} bit · χ² {chi}", color=ink2, fontsize=9.5, loc="left")
        ax.set_xlim(0, 255)
        ax.set_ylim(bottom=0)
        ax.set_xlabel("Piksel yoğunluğu (0–255)")
        ax.set_ylabel("Piksel sayısı")
        if len(planes) > 1:   # şifreli histogram düz ve üstte => açıklama boş alt bölgeye
            ax.legend(frameon=False, fontsize=9, labelcolor=ink2, ncol=3,
                      loc="upper right" if key == "orijinal" else "lower center")
    fig.suptitle(title, x=0.01, ha="left", color=ink, fontsize=13, fontweight="bold")
    fig.text(0.01, 0.005, f"χ² < {CHI2_CRITICAL_255:.2f} (255 sd, α = 0,05) ise histogram düzgün dağılımdan "
             "ayırt edilemez. İdeal entropi 8 bit. Eksenler paneller arasında bağımsızdır.",
             color=muted, fontsize=8.5, va="bottom")
    fig.tight_layout(rect=(0, 0.03, 1, 0.95))
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=150, facecolor=surface)
    plt.close(fig)
    return stats


def statistics_mean(vals) -> float:
    return float(sum(vals) / len(vals))


# ---------------------------------------------------------------------------
# Komut satırı: tüm analizleri bir VisDrone karesinde çalıştır
# ---------------------------------------------------------------------------
def main(argv=None) -> dict:
    import argparse
    import os
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # src/
    import cv2

    from uavsec.crypto import chaotic as _chaotic  # noqa: F401  (içe aktarma hatasını erkenden göster)
    from uavsec.video.source import encode_jpeg, frames

    ap = argparse.ArgumentParser(description="Şifreli İHA kareleri için kriptografik analizler")
    ap.add_argument("--video", default="data/processed/sample.mp4" if Path("data/processed/sample.mp4").exists()
                    else None)
    ap.add_argument("--frame", type=int, default=0)
    ap.add_argument("--trials", type=int, default=32, help="AES/ChaCha avalanche deneme sayısı")
    ap.add_argument("--chaotic-trials", type=int, default=16)
    ap.add_argument("--chaotic-size", default="160x90", help="kaotik analiz için küçültülmüş kare (yavaş)")
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)

    out = Path(a.out)
    img = list(frames(a.video, limit=a.frame + 1))[a.frame]
    small = cv2.resize(img, tuple(int(v) for v in a.chaotic_size.split("x")))
    jpg = encode_jpeg(img)
    k128, k256 = os.urandom(16), os.urandom(32)

    print(f"Kare: {a.video or 'sentetik'} #{a.frame}, {img.shape[1]}×{img.shape[0]}, JPEG {len(jpg)} B\n")
    aval = {
        "AES-256-CTR (piksel)": (aes_ctr_image, img, k256, a.trials),
        "AES-128-GCM (JPEG)": (aes_gcm_bytes, jpg, k128, a.trials),
        "AES-256-GCM (JPEG)": (aes_gcm_bytes, jpg, k256, a.trials),
        "ChaCha20-Poly1305 (JPEG)": (chacha20_bytes, jpg, k256, a.trials),
        f"Kaotik lojistik ({a.chaotic_size})": (chaotic_image, small, CHAOTIC_KEY, a.chaotic_trials),
    }
    results = {"avalanche_key": {}, "avalanche_plaintext": {}}
    print("1) Avalanche etkisi (ideal ≈ %50)")
    print(f"{'Şifreleyici':34s} {'Anahtar biti':>14s} {'std':>6s} {'min–maks':>13s} {'geçersiz':>9s}"
          f" {'Düz metin biti':>15s}")
    for name, (fn, data, key, n) in aval.items():
        rk = key_avalanche(fn, data, key, trials=n)
        rp = plaintext_avalanche(fn, data, key, trials=min(n, 8))
        results["avalanche_key"][name] = rk
        results["avalanche_plaintext"][name] = rp
        print(f"{name:34s} {rk['mean_pct']:13.3f}% {rk['std_pct']:6.3f} "
              f"{rk['min_pct']:6.2f}–{rk['max_pct']:5.2f} {rk['invalid_keys']:4d}/{rk['trials'] + rk['invalid_keys']:<4d}"
              f" {rp['mean_pct']:14.4f}%")

    enc_aes = aes_ctr_image(k256, img)
    enc_chaos = chaotic_image(CHAOTIC_KEY, img)
    results["correlation"] = {"AES-256-CTR": directional_correlation(img, enc_aes),
                              "Kaotik": directional_correlation(img, enc_chaos)}
    print("\n2) " + correlation_report(results["correlation"]["AES-256-CTR"], "Korelasyon — AES-256-CTR"))
    print("\n   " + correlation_report(results["correlation"]["Kaotik"], "Korelasyon — Kaotik").replace("\n", "\n   "))

    results["histogram"] = {
        "AES-256-CTR": plot_histograms(img, enc_aes, out / "histogram.png",
                                       labels=("Orijinal kare", "Şifreli kare (AES-256-CTR)")),
        "Kaotik": plot_histograms(img, enc_chaos, out / "histogram_kaotik.png",
                                  labels=("Orijinal kare", "Şifreli kare (kaotik lojistik harita)")),
    }
    print("\n3) Histogram (χ² < 293,25 => düzgün)")
    for name, st in results["histogram"].items():
        for which in ("orijinal", "sifreli"):
            s = st[which]
            print(f"   {name:12s} {which:9s} " + "  ".join(
                f"{c}: χ²={v['chi2']:10.1f} {'düzgün' if v['uniform_at_0_05'] else 'düzgün değil':12s}"
                f" H={v['entropy']:.4f}" for c, v in s.items()))

    (out / "crypto_metrics.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nKaydedildi: {out / 'histogram.png'}, {out / 'histogram_kaotik.png'}, {out / 'crypto_metrics.json'}")
    return results


if __name__ == "__main__":
    main()
