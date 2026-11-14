"""Deney: datagram kayıp oranı -> kare kaybı, imza doğrulama oranı, uçtan uca gecikme.

Her kayıp oranı için birkaç tohum (seed) ile UDP loopback üzerinden gerçek
UdpSender/UdpReceiver çalıştırılır. Çıktılar: results/loss_sweep.csv ve results/loss_sweep.png

  python scripts/loss_sweep.py
  python scripts/loss_sweep.py --video data/processed/sample.mp4 --frames 300 --seeds 5
"""
import argparse
import csv
import math
import statistics
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import numpy as np  # noqa: E402

from uavsec.crypto.aead import TAG_LEN  # noqa: E402
from uavsec.crypto.keys import new_identity  # noqa: E402
from uavsec.transport.packet import HDR  # noqa: E402
from uavsec.transport.udp import CHUNK, UdpReceiver, UdpSender  # noqa: E402
from uavsec.video.source import encode_jpeg, frames  # noqa: E402

# Grafik renkleri (doğrulanmış varsayılan palet, açık tema; bkz. dataviz palette.md)
BLUE, BLUE_LIGHT, ORANGE = "#2a78d6", "#86b6ef", "#eb6834"
SURFACE, INK, INK2, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"


def run_once(jpegs: list[bytes], loss: float, seed: int, gop: int, fps: float) -> dict:
    drone, gcs = new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    got = []

    def rx():
        r.handshake(timeout=10)
        got.extend(r.frames(idle_timeout=2))

    t = threading.Thread(target=rx)
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, gcs.public_key(), gop_size=gop, loss=loss, seed=seed)
    s.handshake()
    period, t_next = 1.0 / fps, time.perf_counter()
    for jpg in jpegs:
        s.send_frame(jpg)
        t_next += period
        time.sleep(max(0.0, t_next - time.perf_counter()))
    s.close()
    t.join(20)

    st, n = r.rx.stats, len(jpegs)
    lat = sorted(r.latencies_ms) or [float("nan")]
    return {
        "loss_pct": loss * 100,
        "seed": seed,
        "frame_loss_pct": (1 - st.frames_ok / n) * 100,
        # Eski tasarım (GOP için tek kök özet): yalnız TÜM kareleri gelen GOP doğrulanabilirdi
        "old_gop_verified_pct": st.gop_ok / (n // gop) * 100,
        # Mevcut tasarım (kare başı özet listesi): alınan karelerin imzayla doğrulanan payı
        "new_frames_signed_pct": st.frames_signed / max(st.frames_ok, 1) * 100,
        "lat_mean_ms": statistics.fmean(lat),
        "lat_p95_ms": lat[max(0, math.ceil(len(lat) * 0.95) - 1)],
        "aead_rejects": st.rejected_tag,
        "gop_invalid": st.gop_fail,
    }


def plot(rows: list[dict], theory: dict[float, float], frags: float, out: Path, title_note: str):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": MUTED,
        "axes.labelcolor": INK2, "xtick.color": MUTED, "ytick.color": MUTED,
        "axes.spines.top": False, "axes.spines.right": False,
    })
    losses = sorted({r["loss_pct"] for r in rows})

    def agg(key):
        vals = [[r[key] for r in rows if r["loss_pct"] == p] for p in losses]
        return (np.array([statistics.fmean(v) for v in vals]),
                np.array([min(v) for v in vals]), np.array([max(v) for v in vals]))

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.6), facecolor=SURFACE)
    for ax in axes:
        ax.set_facecolor(SURFACE)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.set_xlabel("Datagram kayıp oranı (%)")
        ax.set_xlim(-0.3, max(losses) + 0.3)

    def series(ax, key, color, label, marker="o", ls="-"):
        m, lo, hi = agg(key)
        ax.fill_between(losses, lo, hi, color=color, alpha=0.15, linewidth=0)
        ax.plot(losses, m, color=color, linewidth=2, linestyle=ls, marker=marker, markersize=6,
                markeredgecolor=SURFACE, markeredgewidth=1.5, label=label)
        return m

    # (a) Kare kaybı
    ax = axes[0]
    m = series(ax, "frame_loss_pct", BLUE, "Ölçülen")
    ax.plot(losses, [theory[p] for p in losses], color=MUTED, linewidth=1.5, linestyle="--",
            label=f"Teorik 1-(1-p)^k, k≈{frags:.1f} parça/kare")
    ax.set_ylabel("Kare kaybı (%)")
    ax.set_title("(a) Parçalama kaybı büyütür", loc="left", color=INK, fontsize=11)
    ax.annotate(f"%{m[-1]:.0f}", (losses[-1], m[-1]), textcoords="offset points", xytext=(-4, 8),
                ha="right", color=INK2, fontsize=9)
    ax.legend(frameon=False, loc="upper left", fontsize=9, labelcolor=INK2)

    # (b) İmza doğrulama: eski vs mevcut tasarım
    ax = axes[1]
    series(ax, "new_frames_signed_pct", BLUE, "Kare başı özet listesi (mevcut)")
    series(ax, "old_gop_verified_pct", ORANGE, "Tek kök özet (ilk tasarım)", marker="s")
    ax.set_ylim(-4, 104)
    ax.set_ylabel("İmzayla doğrulanabilen (%)")
    ax.set_title("(b) GOP imza tasarımı: kayba dayanıklılık", loc="left", color=INK, fontsize=11)
    ax.legend(frameon=False, loc="center right", fontsize=9, labelcolor=INK2)

    # (c) Gecikme
    ax = axes[2]
    series(ax, "lat_p95_ms", BLUE_LIGHT, "p95")
    series(ax, "lat_mean_ms", BLUE, "Ortalama")
    ax.set_ylim(bottom=0)
    ax.set_ylabel("Uçtan uca gecikme (ms)")
    ax.set_title("(c) Gecikme: tüm kayıp oranlarında düşük", loc="left", color=INK, fontsize=11)
    ax.legend(frameon=False, loc="upper left", fontsize=9, labelcolor=INK2)

    fig.suptitle("Kayıplı UDP kanalında şifreli İHA video iletimi", x=0.01, ha="left",
                 color=INK, fontsize=13, fontweight="bold")
    fig.text(0.01, 0.005, f"{title_note}. Çizgi: ortalama, bant: tohumlar arası min–maks.",
             color=MUTED, fontsize=8.5)
    fig.tight_layout(rect=(0, 0.03, 1, 0.95))
    fig.savefig(out, dpi=160, facecolor=SURFACE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--losses", default="0,0.5,1,2,3,5,7.5,10", help="yüzde olarak")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--fps", type=float, default=120)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    jpegs = [encode_jpeg(img) for img in frames(a.video, limit=a.frames)]
    per_frame_k = [math.ceil((len(j) + HDR.size + TAG_LEN) / CHUNK) for j in jpegs]
    frags = statistics.fmean(per_frame_k)
    losses = [float(x) for x in a.losses.split(",")]
    theory = {p: statistics.fmean(1 - (1 - p / 100) ** k for k in per_frame_k) * 100 for p in losses}

    rows = []
    for p in losses:
        for seed in range(a.seeds):
            row = run_once(jpegs, p / 100, seed, a.gop, a.fps)
            rows.append(row)
            print(f"kayıp %{p:<4} seed {seed}: kare kaybı %{row['frame_loss_pct']:5.1f}  "
                  f"eski %{row['old_gop_verified_pct']:5.1f}  yeni %{row['new_frames_signed_pct']:5.1f}  "
                  f"gecikme {row['lat_mean_ms']:.2f}/{row['lat_p95_ms']:.2f} ms")

    with open(out / "loss_sweep.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    src = Path(a.video).name if a.video else "sentetik video"
    note = (f"{src}, 640×360 JPEG, {a.frames} kare, {a.fps:g} FPS, GOP={a.gop}, "
            f"{a.seeds} tohum, AES-256-GCM, UDP loopback")
    plot(rows, theory, frags, out / "loss_sweep.png", note)
    bad = sum(r["aead_rejects"] + r["gop_invalid"] for r in rows)
    print(f"\nToplam AEAD reddi + geçersiz imza: {bad} (kayıp hiçbir zaman sahte kabul üretmemeli)")
    print(f"Kaydedildi: {out / 'loss_sweep.csv'}, {out / 'loss_sweep.png'}")


if __name__ == "__main__":
    main()
