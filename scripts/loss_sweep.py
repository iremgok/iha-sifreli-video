"""Deney: datagram kayıp oranı -> kare kaybı, hata yayılımı, imza doğrulama, bant genişliği.

Senaryo = codec + koruma politikası (bkz. transport/udp.py PROTECT):
  jpeg        JPEG, korumasız
  h264        H.264, korumasız
  h264+key    H.264, I-kareler ve GOP imzası 2 kez gönderilir
  h264+all    H.264, her paket 2 kez gönderilir

Her senaryo ve kayıp oranı için birkaç tohumla UDP loopback üzerinden gerçek
UdpSender/UdpReceiver çalıştırılır. Çıktılar (results/):
  loss_sweep.csv        tüm koşular
  loss_sweep.png        teslim edilen kare, bozulmadan izlenebilen kare, bant genişliği
  signature_design.png  ilk (tek kök) vs mevcut (kare başı özet) GOP imza tasarımı

  python scripts/loss_sweep.py --video data/processed/sample.mp4 --seeds 3
  python scripts/loss_sweep.py --scenarios jpeg,h264 --crf 28
"""
import argparse
import csv
import math
import statistics
import sys
import textwrap
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import numpy as np  # noqa: E402

from uavsec.crypto.aead import TAG_LEN  # noqa: E402
from uavsec.crypto.keys import new_identity  # noqa: E402
from uavsec.transport.packet import HDR  # noqa: E402
from uavsec.transport.udp import CHUNK, FRAG_OVERHEAD, PROTECT, UdpReceiver, UdpSender  # noqa: E402
from uavsec.video.codec import clean_frames, make_encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402

# Grafik renkleri: doğrulanmış varsayılan kategorik palet, sabit sırada (açık tema)
SURFACE, INK, INK2, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
STYLE = {  # senaryo: (renk, işaret, etiket)
    "jpeg": ("#2a78d6", "o", "JPEG"),
    "h264": ("#eb6834", "s", "H.264"),
    "h264+key": ("#1baf7a", "^", "H.264 + I-kare/imza ×2"),
    "h264+all": ("#eda100", "D", "H.264 + tümü ×2"),
    "h264+fec": ("#e87ba4", "v", "H.264 + XOR-FEC k=4"),
    "jpeg+key": ("#6250d6", "<", "JPEG + imza ×2"),
    "jpeg+all": ("#008300", "P", "JPEG + tümü ×2"),
}
SIG_LEN_EST = 17 + 30 * 32 + 64  # GOP imza yükü, Ed25519 (bant genişliği tahmini için)


def parse_scenario(s: str) -> tuple[str, str]:
    codec, _, protect = s.partition("+")
    return codec, protect or "none"


def encode_all(codec: str, imgs, gop: int, fps: int, quality: int, crf: int) -> list[tuple[bytes, bool]]:
    h, w = imgs[0].shape[:2]
    enc = make_encoder(codec, width=w, height=h, fps=fps, gop=gop, quality=quality, crf=crf)
    out = []
    for img in imgs:
        out += enc.encode(img)
    return out + enc.flush()


def run_once(encoded, loss: float, seed: int, gop: int, fps: float, protect: str,
             loss_model: str = "bernoulli", burst: float = 4.0, interleave: bool = False) -> dict:
    drone, gcs = new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    got = []

    def rx():
        r.handshake(timeout=10)
        got.extend(r.frames(idle_timeout=2))

    t = threading.Thread(target=rx)
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, gcs.public_key(), gop_size=gop, loss=loss,
                  seed=seed, protect=protect, loss_model=loss_model, burst=burst, interleave=interleave)
    s.handshake()
    period, t_next = 1.0 / fps, time.perf_counter()
    for data, key in encoded:
        s.send_frame(data, key)
        t_next += period
        time.sleep(max(0.0, t_next - time.perf_counter()))
    s.close()
    t.join(20)

    st, n = r.rx.stats, len(encoded)
    keys = [k for _, k in encoded]
    received = [seq in r.received_seqs for seq in s.frame_seqs]
    clean = clean_frames(keys, received)
    lat = sorted(r.latencies_ms) or [float("nan")]
    n_key = max(sum(keys), 1)
    return {
        "loss_pct": loss * 100,
        "seed": seed,
        "frame_loss_pct": (1 - sum(received) / n) * 100,
        "key_loss_pct": sum(k and not g for k, g in zip(keys, received)) / n_key * 100,
        # H.264: kayıp kareden sonraki P-kareler de bozulur; JPEG'de bu = frame_loss_pct
        "clean_loss_pct": (1 - sum(clean) / n) * 100,
        "old_gop_verified_pct": st.gop_ok / (n // gop) * 100,
        "new_frames_signed_pct": st.frames_signed / max(st.frames_ok, 1) * 100,
        "lat_mean_ms": statistics.fmean(lat),
        "lat_p95_ms": lat[max(0, math.ceil(len(lat) * 0.95) - 1)],
        "fec_recovered": r.reasm.fec_recovered,
        "aead_rejects": st.rejected_tag,
        "gop_invalid": st.gop_fail,
    }


def _frame_loss_theory(k: int, c: int, fec_k: int, p: float) -> float:
    """Bağımsız kayıpta bir karenin kaybolma olasılığı. Kopya: parça ancak c kopyasının hepsi
    kaybolursa kaybolur. FEC: m veri + 1 parite bloğunda en fazla 1 kayıp kurtarılır."""
    if fec_k:
        ok = 1.0
        for b in range(0, k, fec_k):
            m = min(fec_k, k - b)
            ok *= (1 - p) ** (m + 1) + (m + 1) * p * (1 - p) ** m
        return 1 - ok
    return 1 - (1 - p ** c) ** k


def scenario_info(encoded, protect: str, gop: int, losses) -> dict:
    p_c, k_c, s_c, fec_k = PROTECT[protect]
    sizes = [len(d) + HDR.size + TAG_LEN for d, _ in encoded]
    ks = [math.ceil(sz / CHUNK) for sz in sizes]
    cs = [k_c if key else p_c for _, key in encoded]
    par = [math.ceil(k / fec_k) if fec_k else 0 for k in ks]
    wire = sum((sz + k * FRAG_OVERHEAD) * c + q * (CHUNK + FRAG_OVERHEAD + 2)
               for sz, k, c, q in zip(sizes, ks, cs, par))
    wire += (len(encoded) // gop) * (SIG_LEN_EST + HDR.size + TAG_LEN + FRAG_OVERHEAD) * (2 if fec_k else s_c)
    return {
        "kb": statistics.fmean(sizes) / 1024,
        "dgrams": statistics.fmean(k * c + q for k, c, q in zip(ks, cs, par)),
        "mbps": wire * 8 * 30 / len(sizes) / 1e6,
        "theory": {p: statistics.fmean(_frame_loss_theory(k, c, fec_k, p / 100) for k, c in zip(ks, cs)) * 100
                   for p in losses},
    }


def _style():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": MUTED,
        "axes.labelcolor": INK2, "xtick.color": MUTED, "ytick.color": MUTED,
        "axes.spines.top": False, "axes.spines.right": False,
    })
    return plt


def _agg(rows, key, losses):
    vals = [[r[key] for r in rows if r["loss_pct"] == p] for p in losses]
    return (np.array([statistics.fmean(v) for v in vals]),
            np.array([min(v) for v in vals]), np.array([max(v) for v in vals]))


def _axes(plt, n, width=5.2):
    fig, axes = plt.subplots(1, n, figsize=(width * n, 4.8), facecolor=SURFACE)
    axes = np.atleast_1d(axes)
    for ax in axes:
        ax.set_facecolor(SURFACE)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
    return fig, axes


def _series(ax, losses, rows, key, color, marker, label):
    m, lo, hi = _agg(rows, key, losses)
    ax.fill_between(losses, lo, hi, color=color, alpha=0.15, linewidth=0)
    ax.plot(losses, m, color=color, linewidth=2, marker=marker, markersize=6,
            markeredgecolor=SURFACE, markeredgewidth=1.5, label=label)
    return m


def _finish(fig, title, note, out, top=0.95):
    lines = textwrap.wrap(note, int(fig.get_figwidth() * 14))
    fig.suptitle(title, x=0.01, ha="left", color=INK, fontsize=13, fontweight="bold")
    fig.text(0.01, 0.005, "\n".join(lines), color=MUTED, fontsize=8.5, va="bottom")
    fig.tight_layout(rect=(0, 0.035 * len(lines), 1, top))
    fig.savefig(out, dpi=160, facecolor=SURFACE)


def _style_of(sc):
    return STYLE.get(sc, (MUTED, "x", sc))


def plot_scenarios(rows, info, out, note):
    plt = _style()
    losses = sorted({r["loss_pct"] for r in rows})
    scen = list(info)
    fig, axes = _axes(plt, 3)

    for ax, key, ylabel, title in (
        (axes[0], "frame_loss_pct", "Teslim edilemeyen kare (%)", "(a) Teslim edilemeyen kare"),
        (axes[1], "clean_loss_pct", "Bozulmadan izlenemeyen kare (%)",
         "(b) Hata yayılımı dahil (izlenebilirlik)"),
    ):
        for sc in scen:
            color, mk, name = _style_of(sc)
            _series(ax, losses, [r for r in rows if r["scenario"] == sc], key, color, mk, name)
        ax.set_ylim(-3, 103)
        ax.set_xlabel("Datagram kayıp oranı (%)")
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", color=INK, fontsize=11)
    for sc in scen:
        axes[0].plot(losses, [info[sc]["theory"][p] for p in losses], color=MUTED, linewidth=1, linestyle=":")
    axes[0].plot([], [], color=MUTED, linewidth=1, linestyle=":", label="Teorik 1-(1-p^c)^k")
    handles, labels = axes[0].get_legend_handles_labels()   # tüm paneller için ortak tek açıklama
    fig.legend(handles, labels, loc="upper left", bbox_to_anchor=(0.01, 0.935), ncol=len(labels),
               frameon=False, fontsize=9, labelcolor=INK2, handlelength=2.5)

    ax = axes[2]
    x = np.arange(len(scen))
    vals = [info[sc]["mbps"] for sc in scen]
    ax.bar(x, vals, width=0.6, color=[_style_of(sc)[0] for sc in scen], edgecolor=SURFACE, linewidth=2)
    for xi, v, sc in zip(x, vals, scen):
        ax.annotate(f"{v:.1f}\n≈{info[sc]['dgrams']:.0f} dgram/kare", (xi, v), textcoords="offset points",
                    xytext=(0, 4), ha="center", va="bottom", color=INK2, fontsize=8.5)
    ax.set_xticks(x, [_style_of(sc)[2].replace(" + ", "\n+ ") for sc in scen], fontsize=7)
    ax.set_ylim(0, max(vals) * 1.25)
    ax.set_ylabel("Bant genişliği @30 FPS (Mbit/s)")
    ax.set_title("(c) Bedeli: bant genişliği", loc="left", color=INK, fontsize=11)

    _finish(fig, "Kayıplı UDP kanalında şifreli İHA videosu: codec ve koruma politikası", note, out, top=0.88)


def plot_signature(rows, out, note):
    plt = _style()
    losses = sorted({r["loss_pct"] for r in rows})
    fig, axes = _axes(plt, 1, width=7.5)
    ax = axes[0]
    _series(ax, losses, rows, "new_frames_signed_pct", "#2a78d6", "o", "Kare başı özet listesi (mevcut)")
    _series(ax, losses, rows, "old_gop_verified_pct", "#eb6834", "s", "Tek kök özet (ilk tasarım)")
    ax.set_ylim(-4, 104)
    ax.set_xlabel("Datagram kayıp oranı (%)")
    ax.set_ylabel("İmzayla doğrulanabilen (%)")
    ax.legend(frameon=False, loc="center right", fontsize=9, labelcolor=INK2)
    _finish(fig, "GOP imza tasarımı: kayba dayanıklılık", note, out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--scenarios", default="jpeg,h264,h264+key,h264+all,h264+fec")
    ap.add_argument("--loss-model", default="bernoulli", choices=["bernoulli", "gilbert"])
    ap.add_argument("--burst", type=float, default=4.0, help="gilbert: ortalama öbek uzunluğu")
    ap.add_argument("--interleave", action="store_true", help="kopyaları zamana yay")
    ap.add_argument("--losses", default="0,0.5,1,2,3,5,7.5,10", help="yüzde olarak")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--fps", type=float, default=120, help="gönderim hızı (ölçümü hızlandırmak için)")
    ap.add_argument("--quality", type=int, default=80, help="JPEG kalitesi")
    ap.add_argument("--crf", type=int, default=23, help="H.264 CRF")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    imgs = list(frames(a.video, limit=a.frames))
    losses = [float(x) for x in a.losses.split(",")]
    scenarios = a.scenarios.split(",")

    rows, info, cache = [], {}, {}
    for sc in scenarios:
        codec, protect = parse_scenario(sc)
        if codec not in cache:
            cache[codec] = encode_all(codec, imgs, a.gop, 30, a.quality, a.crf)
        encoded = cache[codec]
        info[sc] = scenario_info(encoded, protect, a.gop, losses)
        print(f"\n[{sc}] ort. {info[sc]['kb']:.1f} KB/kare, ≈{info[sc]['dgrams']:.1f} datagram/kare, "
              f"{info[sc]['mbps']:.2f} Mbit/s @30 FPS")
        for p in losses:
            for seed in range(a.seeds):
                row = {"scenario": sc, "codec": codec, "protect": protect,
                       **run_once(encoded, p / 100, seed, a.gop, a.fps, protect,
                                  a.loss_model, a.burst, a.interleave)}
                rows.append(row)
                print(f"  kayıp %{p:<4} seed {seed}: teslim edilemeyen %{row['frame_loss_pct']:5.1f}  "
                      f"I-kare kaybı %{row['key_loss_pct']:5.1f}  bozuk dahil %{row['clean_loss_pct']:5.1f}  "
                      f"imzalı %{row['new_frames_signed_pct']:5.1f}")

    with open(out / "loss_sweep.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    src = Path(a.video).name if a.video else "sentetik video"
    h, w_ = imgs[0].shape[:2]
    loss_desc = ("bağımsız kayıp" if a.loss_model == "bernoulli"
                 else f"öbek kayıp (Gilbert–Elliott, ort. öbek {a.burst:g} datagram)")
    note = (f"{src}, {w_}×{h}, {a.frames} kare, GOP={a.gop}, JPEG q={a.quality}, H.264 CRF={a.crf} "
            f"(ultrafast, zerolatency), {a.seeds} tohum, AES-256-GCM, UDP loopback, parça MAC'i, {loss_desc}"
            f"{', kopyalar zamana yayılmış' if a.interleave else ''}. Çizgi: ortalama, bant: min–maks. "
            "Bozulmadan izlenebilirlik, bir P-kare kaybını sonraki I-kareye kadar yayılmış sayan katı bir modeldir.")
    plot_scenarios(rows, info, out / "loss_sweep.png", note)
    plot_signature([r for r in rows if r["scenario"] == scenarios[0]], out / "signature_design.png",
                   f"{_style_of(scenarios[0])[2]}. " + note)
    bad = sum(r["aead_rejects"] + r["gop_invalid"] for r in rows)
    print(f"\nToplam AEAD reddi + geçersiz imza: {bad} (kayıp hiçbir zaman sahte kabul üretmemeli)")
    print(f"Kaydedildi: {out / 'loss_sweep.csv'}, {out / 'loss_sweep.png'}, {out / 'signature_design.png'}")


if __name__ == "__main__":
    main()
