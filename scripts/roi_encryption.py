"""Deney: ROI (ilgi bölgesi) şifreleme — yalnız kişileri gizle, sahneyi açık bırak.

ROI = VisDrone etiketlerindeki kişiler (kategori 1 yaya, 2 insan). Yöntemler:
  all       Referans: tüm kare AEAD ile şifreli (sahne de gizli).
  pixel     Piksel alanında: ROI pikselleri AES-CTR ile karıştırılır, SONRA H.264 ile kodlanır.
            Klasik "görüntü şifreleme" yaklaşımı. Kayıplı kodlama şifreli metni bozar.
  slice5    Bit akışı alanında: x264'ün varsayılan 5 slice'ından ROI'ye değenler şifreli (kaba).
  slicerow  Bit akışı alanında: her MB satırı (16 piksel) ayrı slice; ROI satırları şifreli (ince).
Bit akışı yöntemlerinde tüm baytlar AEAD ile doğrulanır (seçici mod), yetkili alıcı birebir çözer.

Çıktılar (results/): roi_encryption.csv, roi_encryption.png, roi_view.png

  python scripts/roi_encryption.py --video data/processed/sample.mp4 \
      --ann data/raw/VisDrone2019-VID-val/annotations/uav0000086_00000_v.txt --orig-size 1344x756
"""
import argparse
import csv
import os
import statistics
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import cv2  # noqa: E402
import numpy as np  # noqa: E402

from uavsec.crypto.aead import FrameCipher  # noqa: E402
from uavsec.crypto.keys import derive_session, make_hello, new_identity  # noqa: E402
from uavsec.crypto.perceptual import ctr_mask  # noqa: E402
from uavsec.crypto.selective import roi_slice_regions  # noqa: E402
from uavsec.experiments.leakage import attacker_frames, edge_corr, make_gray_idr  # noqa: E402
from uavsec.experiments.roi import boxes_mask, load_visdrone_boxes, mask_rows  # noqa: E402
from uavsec.transport.packet import FLAG_KEYFRAME, FLAG_VIDEO  # noqa: E402
from uavsec.video.codec import AutoDecoder, H264Encoder  # noqa: E402
from uavsec.video.source import frames  # noqa: E402

SURFACE, INK, INK2, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
STYLE = {  # yöntem: (renk, kısa etiket, uzun etiket) — doğrulanmış kategorik palet, sabit sıra
    "all": ("#2a78d6", "Tümü", "Tümü şifreli"),
    "pixel": ("#eb6834", "Piksel", "Piksel-ROI (AES-CTR, kodlama öncesi)"),
    "slice5": ("#1baf7a", "Slice\n(5/kare)", "Slice-ROI (5 slice/kare)"),
    "slicerow": ("#eda100", "Slice\n(satır)", "Slice-ROI (her MB satırı)"),
}
METHODS = tuple(STYLE)


def session():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    return derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")


def encode(imgs, gop, crf, slice_mbs=None):
    h, w = imgs[0].shape[:2]
    enc = H264Encoder(width=w, height=h, gop=gop, crf=crf, slice_mbs=slice_mbs)
    out = []
    for img in imgs:
        out += enc.encode(img)
    return out + enc.flush()


def decode_all(encoded):
    dec = AutoDecoder()
    return [dec.decode(d) for d, _ in encoded]


def psnr_mask(a, b, mask):
    if not mask.any():
        return float("nan")
    d = (a.astype(np.float64) - b.astype(np.float64))[mask]
    mse = np.mean(d ** 2)
    return float("inf") if mse == 0 else float(10 * np.log10(255 ** 2 / mse))


def run_method(method, imgs, masks, keys, gop, crf):
    h, w = imgs[0].shape[:2]
    mbw, mbh = w // 16, (h + 15) // 16
    pix_key = os.urandom(32)
    if method == "pixel":
        src = [ctr_mask(img, pix_key, i, m) for i, (img, m) in enumerate(zip(imgs, masks))]
        encoded = encode(src, gop, crf)
        regs = [[] for _ in encoded]                # bit akışı açık (yalnız doğrulama)
    else:
        encoded = encode(imgs, gop, crf, slice_mbs=mbw if method == "slicerow" else None)
        if method == "all":
            regs = [None for _ in encoded]
        else:
            regs = [roi_slice_regions(d, mask_rows(m), mbw, mbh) for (d, _), m in zip(encoded, masks)]
    cipher = FrameCipher(keys)
    pkts = [cipher.seal(i, 0, FLAG_VIDEO | (FLAG_KEYFRAME if k else 0), d, r)
            for i, ((d, k), r) in enumerate(zip(encoded, regs))]
    # yetkili alıcı: AEAD aç (birebir), çöz; piksel yönteminde ROI'yi XOR ile geri çevir
    dec = AutoDecoder()
    auth = [dec.decode(cipher.open(p)[1]) for p in pkts]
    if method == "pixel":
        auth = [ctr_mask(a, pix_key, i, m) for i, (a, m) in enumerate(zip(auth, masks))]
    total = sum(len(d) for d, _ in encoded)
    secret = sum(len(d) if r is None else sum(n for _, n in r) for (d, _), r in zip(encoded, regs))
    return encoded, pkts, auth, {
        "mbps": total * 8 * 30 / len(encoded) / 1e6,
        "encrypted_pct": secret / total * 100,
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


def _note(fig, note, top=0.88, h_pad=1.0):
    lines = textwrap.wrap(note, int(fig.get_figwidth() * 14))
    fig.text(0.01, 0.005, "\n".join(lines), color=MUTED, fontsize=8.5, va="bottom")
    fig.tight_layout(rect=(0, 0.035 * len(lines), 1, top), h_pad=h_pad)


def plot_bars(rows, out, note):
    plt = _style()
    panels = [
        ("mbps", "Mbit/s @30 FPS", "(a) Bant genişliği", "{:.1f}", None),
        ("encrypted_pct", "Bit akışının %'si", "(b) Şifrelenen bayt", "{:.0f}%", None),
        ("att_roi_edge", "Kenar korelasyonu (0 = gizli)", "(c) Saldırgan: ROI içi", "{:.2f}", 1.05),
        ("att_bg_edge", "Kenar korelasyonu (1 = görünür)", "(d) Saldırgan: ROI dışı", "{:.2f}", 1.05),
        ("auth_roi_psnr", "PSNR (dB, yüksek = iyi)", "(e) Yetkili alıcı: ROI kalitesi", "{:.1f}", None),
    ]
    fig, axes = plt.subplots(1, len(panels), figsize=(3.6 * len(panels), 5.0), facecolor=SURFACE)
    x = np.arange(len(rows))
    for ax, (key, ylabel, title, fmt, ymax) in zip(axes, panels):
        ax.set_facecolor(SURFACE)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        vals = [r[key] for r in rows]
        shown = [max(v, 0.0) for v in vals]          # ≈0 olan küçük negatif korelasyonlar 0 çizilir
        ax.bar(x, shown, width=0.62, color=[STYLE[r["method"]][0] for r in rows], edgecolor=SURFACE, linewidth=2)
        for xi, v, s in zip(x, vals, shown):
            ax.annotate(fmt.format(v), (xi, s), textcoords="offset points", xytext=(0, 4),
                        ha="center", va="bottom", color=INK2, fontsize=9)
        ax.set_xticks(x, [STYLE[r["method"]][1] for r in rows], fontsize=8.5)
        ax.set_ylim(0, ymax or max(shown) * 1.2)
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", color=INK, fontsize=10.5)
    fig.suptitle("ROI şifreleme: hassas nesneleri gizle, sahneyi koru", x=0.01, ha="left",
                 color=INK, fontsize=13, fontweight="bold")
    key = "   ·   ".join(f"{STYLE[m][1].replace(chr(10), ' ')} = {STYLE[m][2]}" for m in STYLE)
    fig.text(0.01, 0.905, key, color=INK2, fontsize=9)
    _note(fig, note, top=0.87)
    fig.savefig(out, dpi=150, facecolor=SURFACE)


def plot_views(orig, mask, boxes, views, out, note, idx):
    plt = _style()
    fig, axes = plt.subplots(2, len(views) + 1, figsize=(3.9 * (len(views) + 1), 6.4), facecolor=SURFACE)
    shown = orig.copy()
    for x, y, w, h in boxes:
        cv2.rectangle(shown, (x, y), (x + w, y + h), (0, 255, 255), 1)
    overlay = orig.copy()
    overlay[mask] = (0.4 * overlay[mask] + 0.6 * np.array([0, 200, 255])).astype(np.uint8)
    cells = [[("Orijinal + ROI kutuları", shown)], [(f"ROI maskesi (kare {idx})", overlay)]]
    for m, (att, auth) in views.items():
        name = STYLE[m][2]
        cells[0].append((f"Saldırgan · {name}", att))
        cells[1].append((f"Yetkili alıcı · {name}", auth))
    for r in range(2):
        for c, (title, img) in enumerate(cells[r]):
            ax = axes[r][c]
            ax.imshow(cv2.cvtColor(img, cv2.COLOR_BGR2RGB))
            ax.set_title(textwrap.fill(title, 34), color=INK, fontsize=8.5)
            ax.axis("off")
    fig.suptitle("ROI şifreleme: saldırganın ve yetkili alıcının gördüğü", x=0.01, ha="left",
                 color=INK, fontsize=12, fontweight="bold")
    _note(fig, note, top=0.93, h_pad=4.5)
    fig.savefig(out, dpi=130, facecolor=SURFACE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--video", default="data/processed/sample.mp4")
    ap.add_argument("--ann", default="data/raw/VisDrone2019-VID-val/annotations/uav0000086_00000_v.txt")
    ap.add_argument("--orig-size", default="1344x756", help="etiketlerin ait olduğu orijinal çözünürlük")
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--margin", type=int, default=2, help="ROI kutularına eklenen kenar payı (piksel)")
    ap.add_argument("--cats", default="1,2", help="ROI kategorileri (1,2 kişiler; 3,10 bisiklet/motosiklet)")
    ap.add_argument("--tag", default="", help="çıktı dosya adı eki (ör. _araclar)")
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--crf", type=int, default=23)
    ap.add_argument("--show-frame", type=int, default=45)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    imgs = list(frames(a.video, limit=a.frames))
    h, w = imgs[0].shape[:2]
    ow, oh = map(int, a.orig_size.lower().split("x"))
    cats = tuple(int(c) for c in a.cats.split(","))
    boxes = load_visdrone_boxes(a.ann, w / ow, h / oh, cats)
    masks = [boxes_mask(boxes.get(i, []), imgs[0].shape, a.margin) for i in range(len(imgs))]
    roi_px = statistics.fmean(m.mean() for m in masks) * 100
    roi_rows = statistics.fmean(len(mask_rows(m)) / ((h + 15) // 16) for m in masks) * 100
    keys = session()
    gray_idr = make_gray_idr(w, h, a.gop, a.crf)
    print(f"ROI (kategori {a.cats}): piksellerin %{roi_px:.1f}'i, MB satırlarının %{roi_rows:.0f}'i; "
          f"kare başına ort. {statistics.fmean(len(boxes.get(i, [])) for i in range(len(imgs))):.1f} nesne")

    rows, views = [], {}
    for m in METHODS:
        encoded, pkts, auth, r = run_method(m, imgs, masks, keys, a.gop, a.crf)
        att = attacker_frames(pkts, gray_idr, imgs[0].shape)
        idx = [i for i, mk in enumerate(masks) if mk.any()]
        r["att_roi_edge"] = statistics.fmean(edge_corr(imgs[i], att[i], masks[i]) for i in idx)
        r["att_bg_edge"] = statistics.fmean(edge_corr(imgs[i], att[i], ~masks[i]) for i in idx)
        r["auth_roi_psnr"] = statistics.fmean(psnr_mask(imgs[i], auth[i], masks[i]) for i in idx)
        r["auth_bg_psnr"] = statistics.fmean(psnr_mask(imgs[i], auth[i], ~masks[i]) for i in idx)
        rows.append({"method": m, **r})
        views[m] = (att[a.show_frame], auth[a.show_frame])
        print(f"{m:9s} {r['mbps']:5.2f} Mbit/s  şifreli %{r['encrypted_pct']:5.1f}  "
              f"saldırgan ROI {r['att_roi_edge']:.2f} / dış {r['att_bg_edge']:.2f}  "
              f"yetkili ROI {r['auth_roi_psnr']:.1f} dB / dış {r['auth_bg_psnr']:.1f} dB")

    with open(out / f"roi_encryption{a.tag}.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)
    note = (f"{Path(a.video).name}, {w}×{h}, {a.frames} kare, H.264 CRF={a.crf}, GOP={a.gop}, AES-256-GCM. "
            f"ROI = VisDrone kategori {a.cats} (+{a.margin} px): piksellerin %{roi_px:.1f}'i, MB satırlarının "
            f"%{roi_rows:.0f}'i. Saldırgan: anahtarsız, şifreli NAL'leri atar, şifreli I-kare yerine gri I-kare koyar. "
            "Kenar korelasyonu ve PSNR yalnız ROI içi/dışı piksellerde, kişi içeren karelerin ortalaması.")
    plot_bars(rows, out / f"roi_encryption{a.tag}.png", note)
    i = a.show_frame
    plot_views(imgs[i], masks[i], boxes.get(i, []), views, out / f"roi_view{a.tag}.png", note, i)
    print(f"Kaydedildi: {out}/roi_encryption{a.tag}.csv, roi_encryption{a.tag}.png, roi_view{a.tag}.png")


if __name__ == "__main__":
    main()
