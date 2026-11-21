"""Deney: seçici şifreleme — ne kadar şifreliyoruz, ne kadar hızlı, saldırgan ne görüyor?

Politikalar (crypto/selective.py): all, key (yalnız I-kare), slicehdr (her slice'ın ilk K baytı), none.
Her politikada tüm baytlar AEAD ile doğrulanır; yalnız gizlilik kapsamı değişir.

Çıktılar (results/):
  selective_encryption.csv   politika başına ölçümler
  selective_encryption.png   şifrelenen bayt %, şifreleme süresi, saldırgana sızan kenar bilgisi
  selective_leak.png         saldırganın gördüğü kare (orijinal + 4 politika)

  python scripts/selective_encryption.py --video data/processed/sample.mp4
"""
import argparse
import csv
import statistics
import sys
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402
import numpy as np  # noqa: E402

from uavsec.crypto.aead import FrameCipher  # noqa: E402
from uavsec.crypto.keys import derive_session, make_hello, new_identity  # noqa: E402
from uavsec.crypto.selective import POLICIES, regions_for  # noqa: E402
from uavsec.experiments.leakage import attacker_frames, edge_corr, make_gray_idr, ssim_gray  # noqa: E402
from uavsec.transport.packet import FLAG_KEYFRAME, FLAG_VIDEO  # noqa: E402
from uavsec.video.codec import make_encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402

SURFACE, INK, INK2, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
STYLE = {  # politika: (renk, etiket) — doğrulanmış kategorik palet, sabit sıra
    "all": ("#2a78d6", "Tümü şifreli"),
    "key": ("#eb6834", "Yalnız I-kare"),
    "slicehdr": ("#1baf7a", "Slice başı (K bayt)"),
    "none": ("#eda100", "Şifresiz\n(yalnız doğrulama)"),
}


def session():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    return derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")


def measure(policy, encoded, keys, alg, k, reps):
    tx, rx = FrameCipher(keys, alg), FrameCipher(keys, alg)
    regs = [regions_for(policy, d, key, k) for d, key in encoded]
    flags = [FLAG_VIDEO | (FLAG_KEYFRAME if key else 0) for _, key in encoded]
    total = sum(len(d) for d, _ in encoded)
    secret = sum(len(d) if r is None else sum(n for _, n in r) for (d, _), r in zip(encoded, regs))

    seal_t, open_t = [], []
    for _ in range(reps):
        t0 = time.perf_counter()
        pkts = [tx.seal(i, 0, f, d, r) for i, ((d, _), f, r) in enumerate(zip(encoded, flags, regs))]
        t1 = time.perf_counter()
        opened = [rx.open(p)[1] for p in pkts]
        t2 = time.perf_counter()
        seal_t.append((t1 - t0) / len(encoded) * 1e6)
        open_t.append((t2 - t1) / len(encoded) * 1e6)
    assert all(o == d for o, (d, _) in zip(opened, encoded)), "çözme hatası"
    return pkts, {
        "encrypted_pct": secret / total * 100,
        "overhead_bytes_per_frame": (sum(len(p) for p in pkts) - total) / len(encoded),
        "seal_us": min(seal_t),
        "open_us": min(open_t),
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


def _note(fig, note, top=0.9):
    lines = textwrap.wrap(note, int(fig.get_figwidth() * 14))
    fig.text(0.01, 0.005, "\n".join(lines), color=MUTED, fontsize=8.5, va="bottom")
    fig.tight_layout(rect=(0, 0.035 * len(lines), 1, top))


def plot_bars(rows, out, note, k):
    plt = _style()
    fig, axes = plt.subplots(1, 3, figsize=(15.5, 4.8), facecolor=SURFACE)
    pols = [r["policy"] for r in rows]
    x = np.arange(len(pols))
    colors = [STYLE[p][0] for p in pols]
    labels = [STYLE[p][1].replace("K bayt", f"{k} B") for p in pols]
    panels = [
        ("encrypted_pct", "Şifrelenen bayt (%)", "(a) Ne kadarı şifreleniyor", "{:.1f}%"),
        ("crypto_us", "Şifreleme + çözme (µs/kare)", "(b) Kriptografik maliyet", "{:.0f} µs"),
        ("edge_corr", "Kenar korelasyonu (0 = sızıntı yok)", "(c) Saldırgana sızan yapı", "{:.2f}"),
    ]
    for ax, (key, ylabel, title, fmt) in zip(axes, panels):
        ax.set_facecolor(SURFACE)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        vals = [r[key] for r in rows]
        ax.bar(x, vals, width=0.6, color=colors, edgecolor=SURFACE, linewidth=2)
        top = max(max(vals), 1e-9)
        for xi, v in zip(x, vals):
            ax.annotate(fmt.format(v), (xi, v), textcoords="offset points", xytext=(0, 4),
                        ha="center", va="bottom", color=INK2, fontsize=9)
        ax.set_xticks(x, labels, fontsize=8.5)
        ax.set_ylim(0, top * 1.18 if key != "edge_corr" else 1.05)
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", color=INK, fontsize=11)
    fig.suptitle("Seçici şifreleme: maliyet ve sızıntı (her durumda tüm baytlar doğrulanır)",
                 x=0.01, ha="left", color=INK, fontsize=13, fontweight="bold")
    _note(fig, note)
    fig.savefig(out, dpi=160, facecolor=SURFACE)


def plot_leak(orig, views, rows, idx, out, note, k):
    plt = _style()
    fig, axes = plt.subplots(1, len(views) + 1, figsize=(4.2 * (len(views) + 1), 3.4), facecolor=SURFACE)
    by = {r["policy"]: r for r in rows}
    items = [("Orijinal (kare %d)" % idx, orig)] + [
        (f"{STYLE[p][1].replace(chr(10), ' ').replace('K bayt', f'{k} B')}\n"
         f"şifreli %{by[p]['encrypted_pct']:.1f} · kenar {edge_corr(orig, v):.2f}", v)
        for p, v in views.items()]
    for ax, (title, img) in zip(axes, items):
        ax.imshow(cv2.cvtColor(img, cv2.COLOR_BGR2RGB))
        ax.set_title(title, color=INK, fontsize=9.5)
        ax.axis("off")
    fig.suptitle("Pasif saldırganın gördüğü (anahtar yok; şifreli I-kare yerine kendi gri I-karesi)",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    _note(fig, note, top=0.88)
    fig.savefig(out, dpi=140, facecolor=SURFACE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default=None)
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--crf", type=int, default=23)
    ap.add_argument("--preset", default="ultrafast",
                    help="x264 preset: ultrafast = CAVLC; superfast ve yavaşları = CABAC (slicehdr için daha güçlü)")
    ap.add_argument("--k", type=int, default=32, help="slicehdr: slice başına şifrelenen bayt")
    ap.add_argument("--alg", default="aes-gcm", choices=["aes-gcm", "chacha20"])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--show-frame", type=int, default=45, help="görsel karşılaştırma için kare (GOP ortası)")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    imgs = list(frames(a.video, limit=a.frames))
    h, w = imgs[0].shape[:2]
    enc = make_encoder("h264", width=w, height=h, gop=a.gop, crf=a.crf, preset=a.preset)
    encoded = []
    for img in imgs:
        encoded += enc.encode(img)
    encoded += enc.flush()
    gray_idr = make_gray_idr(w, h, a.gop, a.crf, a.preset)
    keys = session()
    gray = np.full_like(imgs[0], 128)
    base_ssim = statistics.fmean(ssim_gray(o, gray) for o in imgs)

    rows, views = [], {}
    for pol in POLICIES:
        pkts, m = measure(pol, encoded, keys, a.alg, a.k, a.reps)
        seen = attacker_frames(pkts, gray_idr, imgs[0].shape)
        m["edge_corr"] = statistics.fmean(edge_corr(o, s) for o, s in zip(imgs, seen))
        m["ssim"] = statistics.fmean(ssim_gray(o, s) for o, s in zip(imgs, seen))
        m["crypto_us"] = m["seal_us"] + m["open_us"]
        rows.append({"policy": pol, **m})
        views[pol] = seen[a.show_frame]
        print(f"{pol:9s} şifreli %{m['encrypted_pct']:5.1f}  ek yük {m['overhead_bytes_per_frame']:5.1f} B/kare  "
              f"mühürle {m['seal_us']:6.1f} µs  aç {m['open_us']:6.1f} µs  "
              f"saldırgan: SSIM {m['ssim']:.3f}  kenar {m['edge_corr']:.3f}")
    print(f"taban (düz gri görüntü): SSIM {base_ssim:.3f}  kenar 0.000")

    with open(out / "selective_encryption.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)

    src = Path(a.video).name if a.video else "sentetik video"
    note = (f"{src}, {w}×{h}, {a.frames} kare, H.264 CRF={a.crf} ({a.preset}), GOP={a.gop}, {a.alg.upper()}, "
            f"slicehdr K={a.k} B. Süre: {a.reps} tekrarın en iyisi, tek çekirdek, AES-NI. Kenar korelasyonu: "
            "orijinal ile saldırgan görüntüsünün Sobel kenar haritaları (tüm karelerin ortalaması). "
            f"SSIM tabanı (düz gri görüntü) {base_ssim:.2f}.")
    plot_bars(rows, out / "selective_encryption.png", note, a.k)
    plot_leak(imgs[a.show_frame], views, rows, a.show_frame, out / "selective_leak.png", note, a.k)
    print(f"Kaydedildi: {out / 'selective_encryption.csv'}, {out / 'selective_encryption.png'}, "
          f"{out / 'selective_leak.png'}")


if __name__ == "__main__":
    main()
