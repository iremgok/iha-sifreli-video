"""
Akademik Kriptografi, Kuantum ve Ag Performansi Deney Motoru.

Bu script:
1. Orijinal kare ile AES-CTR ve Kademeli Gizlilik yontemlerini karsilastirir,
2. Shannon Entropisi ve 3 yonlu komsu piksel korelasyonunu olcer,
3. Histogram ve korelasyon sacilma (scatter) grafiklerini cizer,
4. FEC (Ileri Hata Duzeltme) basarim egrisini simule eder,
5. Sonuclari results/ klasorune gorsel ve CSV tablosu olarak kaydeder.
"""
from __future__ import annotations

import csv
import os
import sys
import time
from pathlib import Path

# Matplotlib cache dizinini proje icine yonlendir
os.environ["MPLCONFIGDIR"] = str(Path(__file__).resolve().parents[1] / "results" / ".mpl")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# src/ dizinini Python yoluna ekle
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uavsec.crypto.perceptual import ctr_full
from uavsec.crypto.two_tier import two_tier_protect
from uavsec.experiments import metrics as M
from uavsec.transport.fec import FecBlock, fec_encode_block
from uavsec.video.source import frames

# VisDrone 640x360 H.264 (CRF 23) ölçümü: kare başına ≈ 16 UDP parçası (README, loss_sweep.py)
FEC_FRAGS_PER_FRAME = 16


def frame_ok_plain(n: int, p: float, rng) -> bool:
    return not (rng.random(n) < p).any()


def frame_ok_copies(n: int, p: float, rng) -> bool:
    """Her parça iki kez gönderilir; parça ancak iki kopyası da kaybolursa kaybolur."""
    return not ((rng.random(n) < p) & (rng.random(n) < p)).any()


def frame_ok_fec(n: int, k: int, p: float, rng) -> bool:
    """Gerçek fec.FecBlock ile: k veri + 1 parite paketi gönderilir, her paket p olasılıkla kaybolur."""
    chunks = [bytes([i]) * (64 + i) for i in range(n)]
    for b in range(0, n, k):
        block = chunks[b:b + k]
        fb = FecBlock(msg_id=0, block_idx=b // k, k=len(block))
        for i, c in enumerate(block):
            if rng.random() >= p:
                fb.add_chunk(i, c)
        if rng.random() >= p:
            fb.set_parity(fec_encode_block(block), [len(c) for c in block])
        if len(fb.chunks) < len(block):
            if not fb.can_recover():
                return False
            idx, rec = fb.recover()
            if rec != block[idx]:
                raise AssertionError("FEC yanlış kurtardı")
    return True


def main():
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 65)
    print("   IHA SIFRELI VIDEO - KRIPTOGRAFIK & PERFORMANS DENEYLERI")
    print("=" * 65)

    # 1. Test karesi temin et (VisDrone videosu varsa ondan, yoksa sentetik)
    print("\n[1/5] Video karesi hazirlaniyor...")
    video = root / "data" / "processed" / "sample.mp4"
    img = next(frames(str(video) if video.exists() else None, limit=1))
    print(f"      Kaynak: {video.name if video.exists() else 'sentetik kare'}")
    key = os.urandom(32)                       # her calistirmada rastgele 256-bit test anahtari
    roi = (220, 130, 100, 80)                  # Ornek hedef koordinati

    # 2. Yontemleri uret
    print("[2/5] Kriptografik donusumler gerceklestiriliyor...")
    methods = (
        ("Orijinal (Plain)", None),
        ("Tam Sifreli (AES-CTR)", lambda: ctr_full(img, key, seq=1)),
        ("Kademeli (Two-Tier)", lambda: two_tier_protect(img, key, seq=1, rois=[roi], protect_bg=True)),
    )
    images = {}

    # 3. Metrikleri hesapla ve konsola bas
    print("[3/5] Entropi, korelasyon ve donusum hizi olculuyor...\n")
    results = []

    header = (f"{'Yontem':24s} {'Entropi':>8s} {'Korel(Yatay)':>13s} {'Korel(Dikey)':>13s} "
              f"{'Donusum (ms)':>13s} {'Donusum (FPS)':>14s}")
    print(header)
    print("-" * len(header))

    for name, transform in methods:
        data = img if transform is None else transform()
        images[name] = data
        ent = M.entropy(data)
        corr_h = M.adjacent_correlation(data, direction="h", n=5000)
        corr_v = M.adjacent_correlation(data, direction="v", n=5000)
        corr_d = M.adjacent_correlation(data, direction="d", n=5000)

        duration_ms = fps = ""
        if transform is not None:
            t0 = time.perf_counter()
            for _ in range(50):
                transform()
            duration = (time.perf_counter() - t0) / 50
            duration_ms = f"{duration * 1000:.2f}"
            fps = f"{1.0 / duration:.1f}"

        results.append({
            "Yontem": name,
            "Entropi": f"{ent:.4f}",
            "Korelasyon_Yatay": f"{corr_h:.4f}",
            "Korelasyon_Dikey": f"{corr_v:.4f}",
            "Korelasyon_Capraz": f"{corr_d:.4f}",
            "Donusum_ms": duration_ms,
            "Donusum_FPS": fps,
        })

        print(f"{name:24s} {ent:8.4f} {corr_h:13.4f} {corr_v:13.4f} "
              f"{duration_ms or '-':>13s} {fps or '-':>14s}")

    # CSV olarak kaydet
    csv_path = out_dir / "akademik_metrik_raporu.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print(f"\n[+] Tablo kaydedildi: {csv_path.name}")
    c_full = images["Tam Sifreli (AES-CTR)"]
    c_two_tier = images["Kademeli (Two-Tier)"]

    # 4. Gorsel Grafikler: Histogram
    print("[4/5] Histogram ve Korelasyon grafikleri ciziliyor...")
    fig, axes = plt.subplots(1, 3, figsize=(15, 4))
    axes[0].hist(img.ravel(), bins=64, color="royalblue", alpha=0.8)
    axes[0].set_title("Orijinal Piksel Histogrami")
    axes[0].set_xlabel("Piksel Degeri (0-255)")

    axes[1].hist(c_full.ravel(), bins=64, color="crimson", alpha=0.8)
    axes[1].set_title("AES-CTR Sifreli Histogram (Duz Dagilim)")
    axes[1].set_xlabel("Piksel Degeri (0-255)")

    axes[2].hist(c_two_tier.ravel(), bins=64, color="forestgreen", alpha=0.8)
    axes[2].set_title("Kademeli Korunmus Histogram")
    axes[2].set_xlabel("Piksel Degeri (0-255)")

    plt.tight_layout()
    plt.savefig(out_dir / "histogram_analizi.png", dpi=200)
    plt.close()

    # Korelasyon Sacilma Grafigi (Scatter Plot)
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.5))
    g_plain = img[..., 0]
    g_enc = c_full[..., 0]

    h, w = g_plain.shape
    rng = np.random.default_rng(42)
    ys = rng.integers(0, h, 2000)
    xs = rng.integers(0, w - 1, 2000)

    axes[0].scatter(g_plain[ys, xs], g_plain[ys, xs + 1], s=2, color="blue", alpha=0.4)
    axes[0].set_title(f"Orijinal Komsu Korelasyonu (r={float(results[0]['Korelasyon_Yatay']):.3f})")
    axes[0].set_xlabel("Piksel x(i)")
    axes[0].set_ylabel("Piksel x(i+1)")

    axes[1].scatter(g_enc[ys, xs], g_enc[ys, xs + 1], s=2, color="red", alpha=0.4)
    axes[1].set_title(f"Sifreli Komsu Korelasyonu (r={float(results[1]['Korelasyon_Yatay']):.3f})")
    axes[1].set_xlabel("Piksel x(i)")
    axes[1].set_ylabel("Piksel x(i+1)")

    plt.tight_layout()
    plt.savefig(out_dir / "korelasyon_analizi.png", dpi=200)
    plt.close()

    # 5. Paket Kaybi vs. Kare Kurtarma (FEC Etkisi) - fec.py ile Monte Carlo benzetimi
    print("[5/5] FEC Ag Dayaniklilik grafigi ciziliyor (Monte Carlo, fec.FecBlock ile)...")
    loss_rates = [0, 1, 2, 3, 5, 8, 10]  # yuzde kayip
    n_frags, k, trials = FEC_FRAGS_PER_FRAME, 4, 4000
    rng = np.random.default_rng(7)
    curves = {name: [] for name in ("none", "fec", "copy")}
    for p in loss_rates:
        ok = {name: 0 for name in curves}
        for _ in range(trials):
            ok["none"] += frame_ok_plain(n_frags, p / 100, rng)
            ok["fec"] += frame_ok_fec(n_frags, k, p / 100, rng)
            ok["copy"] += frame_ok_copies(n_frags, p / 100, rng)
        for name in curves:
            curves[name].append(ok[name] / trials * 100)

    styles = {  # dogrulanmis kategorik palet, sabit sira
        "none": ("#2a78d6", "o", "Korumasız (ek yük %0)"),
        "fec": ("#eb6834", "s", f"XOR-FEC, k={k} (ek yük %{100 // k})"),
        "copy": ("#1baf7a", "^", "Kopya ×2, --protect all (ek yük %100)"),
    }
    fig, ax = plt.subplots(figsize=(7.5, 4.8), facecolor="#fcfcfb")
    ax.set_facecolor("#fcfcfb")
    for name, (color, marker, label) in styles.items():
        ax.plot(loss_rates, curves[name], color=color, marker=marker, linewidth=2, markersize=6,
                markeredgecolor="#fcfcfb", markeredgewidth=1.5, label=label)
    ax.set_title(f"Paket kaybına karşı kare teslimi ({n_frags} parça/kare, {trials} deneme/nokta)",
                 loc="left", fontsize=11)
    ax.set_xlabel("Datagram kayıp oranı (%)")
    ax.set_ylabel("Eksiksiz teslim edilen kare (%)")
    ax.set_ylim(0, 105)
    ax.grid(axis="y", color="#e1e0d9", linewidth=0.8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(loc="lower left", frameon=False, fontsize=9)
    fig.text(0.01, 0.01, "Bağımsız kayıp modeli. FEC: her 4 veri parçasına 1 XOR parite; parite paketi de "
             "kaybolabilir.\nKare, tüm parçaları alınır veya kurtarılırsa teslim edilmiş sayılır.",
             fontsize=7.5, color="#898781")
    plt.tight_layout(rect=(0, 0.06, 1, 1))
    plt.savefig(out_dir / "paket_kaybi_fec_analizi.png", dpi=200, facecolor="#fcfcfb")
    plt.close()
    for p, a, b, c in zip(loss_rates, *curves.values()):
        print(f"      kayıp %{p:<3} korumasız %{a:5.1f}  XOR-FEC %{b:5.1f}  kopya×2 %{c:5.1f}")

    print("\n" + "=" * 65)
    print("   DENEYLER BASARIYLA TAMAMLANDI!")
    print(f"   Tum grafikler ve metrik tablosu '{out_dir.name}/' altina uretildi.")
    print("=" * 65)


if __name__ == "__main__":
    main()
