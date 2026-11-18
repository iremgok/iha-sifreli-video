"""
Akademik Kriptografi, Kuantum ve Ag Performansi Deney Motoru.

Bu script:
1. Orijinal kare ile AES-CTR, AES-GCM ve Kademeli Gizlilik yontemlerini karsilastirir,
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
from uavsec.video.source import frames


def main():
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 65)
    print("   IHA SIFRELI VIDEO - KRIPTOGRAFIK & PERFORMANS DENEYLERI")
    print("=" * 65)

    # 1. Test karesi temin et (sentetik veya videodan)
    print("\n[1/5] Video karesi hazirlaniyor...")
    img = next(frames(None, limit=1))
    key = b"12345678901234567890123456789012"  # 256-bit test anahtari
    roi = (220, 130, 100, 80)                  # Ornek hedef koordinati

    # 2. Yontemleri uret
    print("[2/5] Kriptografik donusumler gerceklestiriliyor...")
    c_full = ctr_full(img, key, seq=1)
    c_two_tier = two_tier_protect(img, key, seq=1, rois=[roi], protect_bg=True)

    methods = {
        "Orijinal (Plain)": img,
        "Tam Sifreli (AES-CTR)": c_full,
        "Kademeli (Two-Tier)": c_two_tier,
    }

    # 3. Metrikleri hesapla ve konsola bas
    print("[3/5] Entropi, korelasyon ve FPS olcumleri yapiliyor...\n")
    results = []

    header = f"{'Yontem':24s} {'Entropi':>8s} {'Korel(Yatay)':>13s} {'Korel(Dikey)':>13s} {'Gecikme(ms)':>12s} {'FPS':>8s}"
    print(header)
    print("-" * len(header))

    for name, data in methods.items():
        ent = M.entropy(data)
        corr_h = M.adjacent_correlation(data, direction="h", n=5000)
        corr_v = M.adjacent_correlation(data, direction="v", n=5000)
        corr_d = M.adjacent_correlation(data, direction="d", n=5000)

        # 50 tekrar ile hiz ve gecikme olcumu
        t0 = time.perf_counter()
        for _ in range(50):
            if name == "Tam Sifreli (AES-CTR)":
                _ = ctr_full(img, key, 1)
            elif name == "Kademeli (Two-Tier)":
                _ = two_tier_protect(img, key, 1, rois=[roi], protect_bg=True)
        dur = (time.perf_counter() - t0) / 50 * 1000
        fps = 1000.0 / dur if dur > 0 else 999.0

        results.append({
            "Yontem": name,
            "Entropi": f"{ent:.4f}",
            "Korelasyon_Yatay": f"{corr_h:.4f}",
            "Korelasyon_Dikey": f"{corr_v:.4f}",
            "Korelasyon_Capraz": f"{corr_d:.4f}",
            "Gecikme_ms": f"{dur:.2f}",
            "FPS": f"{fps:.1f}",
        })

        print(f"{name:24s} {ent:8.4f} {corr_h:13.4f} {corr_v:13.4f} {dur:12.2f} {fps:8.1f}")

    # CSV olarak kaydet
    csv_path = out_dir / "akademik_metrik_raporu.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print(f"\n[+] Tablo kaydedildi: {csv_path.name}")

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

    # 5. Paket Kaybi vs. Kare Kurtarma Grafigi (FEC Etkisi)
    print("[5/5] FEC Ag Dayaniklilik grafigi ciziliyor...")
    loss_rates = [0, 1, 2, 3, 5, 8, 10]  # yuzde kayip
    # 25 parcali bir karede: FEC yokken (1 - p)^25, FEC varken kurtarma hesabi
    no_fec = [(1.0 - p / 100.0) ** 25 * 100 for p in loss_rates]
    # K=4 bloklu FEC ile tek parca kayiplari tolere edilir
    with_fec = [min(100.0, ((1.0 - p / 100.0) ** 4 + 4 * (p / 100.0) * ((1.0 - p / 100.0) ** 3)) ** 6 * 100)
                for p in loss_rates]

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.plot(loss_rates, no_fec, "r--o", label="Klasik UDP (Arkadasinin Durumu - FEC Yok)")
    ax.plot(loss_rates, with_fec, "g-s", label="Gelistirilen XOR-FEC (Bizim Durumumuz - FEC Var)")
    ax.set_title("Ag Paket Kaybina Karsi Video Kare Kurtarma Basarimi")
    ax.set_xlabel("Telsiz Paket Kaybi Orani (%)")
    ax.set_ylabel("Basariyla Oynatilan Kare Orani (%)")
    ax.set_ylim(0, 105)
    ax.grid(True, linestyle=":", alpha=0.6)
    ax.legend(loc="lower left")

    plt.tight_layout()
    plt.savefig(out_dir / "paket_kaybi_fec_analizi.png", dpi=200)
    plt.close()

    print("\n" + "=" * 65)
    print("   DENEYLER BASARIYLA TAMAMLANDI!")
    print(f"   Tum grafikler ve metrik tablosu '{out_dir.name}/' altina uretildi.")
    print("=" * 65)


if __name__ == "__main__":
    main()