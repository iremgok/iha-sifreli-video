"""Master deney otomasyonu: VisDrone dizileri × codec × şifreleme algoritması.

Her dizi için kareler bir kez kodlanır (JPEG / H.264), sonra her algoritmayla kare kare
şifrelenip çözülür. Ölçülenler:
  - Ortalama şifreleme / çözme süresi (ms/kare) ve standart sapma
  - Throughput (MB/sn, MB = 10^6 bayt): kodlanmış kare baytı / toplam şifreleme süresi
  - Bant genişliği ek yükü (%):
      kripto  = paket başlığı (32 B) + AEAD etiketi (16 B)
      ağ      = kripto + UDP parça başlığı (14 B) + parça MAC'i (16 B) + IPv4/UDP başlığı (28 B), datagram başına
  - Doğrulama: çözülen her kare orijinaliyle birebir aynı mı

Çıktılar:
  results/master_metrics.csv          her (dizi, codec, algoritma) için bir satır
  results/master_metrics_meta.json    ölçüm ortamı (CPU, Python, OpenSSL, parametreler)

Kullanım:
  python run_experiments.py
  python run_experiments.py --sequences uav0000086,uav0000117,uav0000339 --frames 200
  python run_experiments.py --algs aes-128-gcm,aes-256-gcm,chacha20 --codecs h264

Varsayılan AES-256-GCM'dir: Grover algoritması AES-128'in kuantum güvenliğini ≈64 bite indirir;
kuantum sonrası hibrit anahtar değişimiyle tutarlı olmak için AES-256 (≈128 bit) kullanılır.

Notlar:
  - Süreler Python çağrı maliyetini de içerir; küçük karelerde (H.264 P-kare) bu baskındır.
  - Nonce tekrarı olmaması için tekrarlar boyunca seq sayacı sürekli artar (ölçümde bile).
  - Her kare için tekrarların medyanı alınır (işletim sistemi kesintilerine karşı dayanıklı).
"""
import argparse
import csv
import json
import math
import platform
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

import cv2  # noqa: E402

from uavsec.crypto.aead import ALGORITHMS, TAG_LEN, FrameCipher  # noqa: E402
from uavsec.crypto.keys import derive_session, make_hello, new_identity  # noqa: E402
from uavsec.transport.packet import FLAG_KEYFRAME, FLAG_VIDEO, HDR  # noqa: E402
from uavsec.transport.udp import CHUNK, FRAG_OVERHEAD  # noqa: E402
from uavsec.video.codec import make_encoder  # noqa: E402

IP_UDP_HDR = 28  # IPv4 (20) + UDP (8)


def find_sequences(root: Path, filters: list[str]) -> list[Path]:
    seqs = sorted(p for p in root.iterdir() if p.is_dir() and any(p.glob("*.jpg")))
    if filters:
        seqs = [p for p in seqs if any(f in p.name for f in filters)]
    return seqs


def load_frames(seq: Path, n: int, size: tuple[int, int] | None):
    files = sorted(seq.glob("*.jpg"))[:n]
    imgs = []
    for f in files:
        img = cv2.imread(str(f))
        if img is None:
            raise RuntimeError(f"okunamadı: {f}")
        imgs.append(cv2.resize(img, size) if size else img)
    return imgs


def encode(codec: str, imgs, fps: int, gop: int) -> list[tuple[bytes, bool]]:
    h, w = imgs[0].shape[:2]
    enc = make_encoder(codec, width=w, height=h, fps=fps, gop=gop)
    out = []
    for img in imgs:
        out += enc.encode(img)
    return out + enc.flush()


def new_session():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    return kd, kg


def benchmark(alg: str, encoded, reps: int, warmup: int) -> dict:
    kd, kg = new_session()
    tx, rx = FrameCipher(kd, alg), FrameCipher(kg, alg)
    flags = [FLAG_VIDEO | (FLAG_KEYFRAME if k else 0) for _, k in encoded]
    n = len(encoded)
    enc_ns = [[] for _ in range(n)]
    dec_ns = [[] for _ in range(n)]
    seq = 0
    pkts = []
    ok = True
    for r in range(warmup + reps):
        pkts = []
        for i, (data, _) in enumerate(encoded):
            t0 = time.perf_counter_ns()
            p = tx.seal(seq, 0, flags[i], data)
            t1 = time.perf_counter_ns()
            seq += 1
            pkts.append(p)
            if r >= warmup:
                enc_ns[i].append(t1 - t0)
        for i, p in enumerate(pkts):
            t0 = time.perf_counter_ns()
            _, pt = rx.open(p)
            t1 = time.perf_counter_ns()
            if r >= warmup:
                dec_ns[i].append(t1 - t0)
            ok &= pt == encoded[i][0]

    enc_med = [statistics.median(v) for v in enc_ns]
    dec_med = [statistics.median(v) for v in dec_ns]
    payload = sum(len(d) for d, _ in encoded)
    wire_crypto = sum(len(p) for p in pkts)
    frags = sum(math.ceil(len(p) / CHUNK) for p in pkts)
    wire_net = wire_crypto + frags * (FRAG_OVERHEAD + IP_UDP_HDR)
    return {
        "enc_ms_mean": statistics.fmean(enc_med) / 1e6,
        "enc_ms_std": statistics.pstdev(enc_med) / 1e6,
        "enc_ms_p95": sorted(enc_med)[max(0, math.ceil(0.95 * n) - 1)] / 1e6,
        "dec_ms_mean": statistics.fmean(dec_med) / 1e6,
        "enc_throughput_mbs": payload / (sum(enc_med) / 1e9) / 1e6,
        "dec_throughput_mbs": payload / (sum(dec_med) / 1e9) / 1e6,
        "overhead_crypto_bytes_per_frame": (wire_crypto - payload) / n,
        "overhead_crypto_pct": (wire_crypto - payload) / payload * 100,
        "overhead_net_pct": (wire_net - payload) / payload * 100,
        "datagrams_per_frame": frags / n,
        "verified": ok,
    }


def print_table(rows: list[dict], cols: list[tuple[str, str, str]], title: str) -> None:
    print(f"\n{title}")
    widths = [max(len(h), *(len(fmt.format(r[k])) for r in rows)) for k, h, fmt in cols]
    print("  ".join(h.rjust(w) for (_, h, _), w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(fmt.format(r[k]).rjust(w) for (k, _, fmt), w in zip(cols, widths)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default="data/raw/VisDrone2019-VID-val/sequences")
    ap.add_argument("--sequences", default="", help="virgülle ayrılmış isim parçaları (boş: hepsi)")
    ap.add_argument("--min-sequences", type=int, default=3)
    ap.add_argument("--algs", default="aes-256-gcm,chacha20", help=f"seçenekler: {','.join(ALGORITHMS)}")
    ap.add_argument("--codecs", default="jpeg,h264")
    ap.add_argument("--frames", type=int, default=150, help="dizi başına kare")
    ap.add_argument("--size", default="640x360", help="GENİŞLİKxYÜKSEKLİK veya 'native'")
    ap.add_argument("--fps", type=int, default=30, help="bant genişliği hesabı ve H.264 için")
    ap.add_argument("--gop", type=int, default=30)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--out", default="results/master_metrics.csv")
    a = ap.parse_args()

    root = (ROOT / a.root) if not Path(a.root).is_absolute() else Path(a.root)
    if not root.is_dir():
        sys.exit(f"Dizi klasörü bulunamadı: {root}")
    filters = [s.strip() for s in a.sequences.split(",") if s.strip()]
    seqs = find_sequences(root, filters)
    available = [p.name for p in find_sequences(root, [])]
    if filters:
        missing = [f for f in filters if not any(f in p.name for p in seqs)]
        if missing:
            print(f"UYARI: bulunamayan diziler: {', '.join(missing)}")
            print(f"       mevcut olanlar: {', '.join(available)}")
    if len(seqs) < a.min_sequences:
        sys.exit(f"En az {a.min_sequences} dizi gerekli, {len(seqs)} bulundu. Mevcut: {', '.join(available)}")
    algs = [x.strip() for x in a.algs.split(",")]
    unknown = [x for x in algs if x not in ALGORITHMS]
    if unknown:
        sys.exit(f"Bilinmeyen algoritma: {unknown}. Seçenekler: {', '.join(ALGORITHMS)}")
    codecs = [x.strip() for x in a.codecs.split(",")]
    size = None if a.size == "native" else tuple(int(v) for v in a.size.lower().split("x"))

    print(f"{len(seqs)} dizi × {len(codecs)} codec × {len(algs)} algoritma, "
          f"dizi başına {a.frames} kare, {a.reps} tekrar (+{a.warmup} ısınma)")
    rows = []
    t_start = time.perf_counter()
    for seq in seqs:
        imgs = load_frames(seq, a.frames, size)
        h, w = imgs[0].shape[:2]
        for codec in codecs:
            encoded = encode(codec, imgs, a.fps, a.gop)
            payload = sum(len(d) for d, _ in encoded)
            for alg in algs:
                m = benchmark(alg, encoded, a.reps, a.warmup)
                row = {
                    "sequence": seq.name,
                    "codec": codec,
                    "algorithm": alg,
                    "key_bits": ALGORITHMS[alg],
                    "frames": len(encoded),
                    "resolution": f"{w}x{h}",
                    "avg_frame_kb": payload / len(encoded) / 1024,
                    "bitrate_mbps": payload * 8 * a.fps / len(encoded) / 1e6,
                    **m,
                }
                rows.append(row)
                print(f"  {seq.name:20s} {codec:5s} {alg:12s} şifreleme {m['enc_ms_mean']:.4f} ms  "
                      f"{m['enc_throughput_mbs']:8.1f} MB/sn  ek yük %{m['overhead_crypto_pct']:.3f}  "
                      f"{'OK' if m['verified'] else 'HATA'}")

    out = ROOT / a.out if not Path(a.out).is_absolute() else Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        for r in rows:
            wr.writerow({k: (round(v, 6) if isinstance(v, float) else v) for k, v in r.items()})

    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        openssl = backend.openssl_version_text()
    except Exception:  # noqa: BLE001
        openssl = "bilinmiyor"
    import cryptography
    meta = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "cpu": platform.processor() or platform.machine(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "openssl": openssl,
        "params": vars(a),
        "sequences": [p.name for p in seqs],
        "duration_s": round(time.perf_counter() - t_start, 1),
    }
    out.with_name(out.stem + "_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                                                     encoding="utf-8")

    cols = [
        ("sequence", "Dizi", "{}"), ("codec", "Codec", "{}"), ("algorithm", "Algoritma", "{}"),
        ("avg_frame_kb", "Kare KB", "{:.1f}"), ("enc_ms_mean", "Şifr. ms", "{:.4f}"),
        ("dec_ms_mean", "Çözme ms", "{:.4f}"), ("enc_throughput_mbs", "Şifr. MB/sn", "{:.1f}"),
        ("dec_throughput_mbs", "Çözme MB/sn", "{:.1f}"), ("overhead_crypto_pct", "Kripto ek yük %", "{:.3f}"),
        ("overhead_net_pct", "Ağ dahil ek yük %", "{:.2f}"), ("verified", "Doğru", "{}"),
    ]
    print_table(rows, cols, "=== Tüm sonuçlar ===")

    agg = []
    for codec in codecs:
        for alg in algs:
            rs = [r for r in rows if r["codec"] == codec and r["algorithm"] == alg]
            agg.append({
                "codec": codec, "algorithm": alg, "n": len(rs),
                **{k: statistics.fmean(r[k] for r in rs) for k in
                   ("avg_frame_kb", "enc_ms_mean", "dec_ms_mean", "enc_throughput_mbs",
                    "dec_throughput_mbs", "overhead_crypto_pct", "overhead_net_pct")},
                "verified": all(r["verified"] for r in rs),
            })
    print_table(agg, [("codec", "Codec", "{}"), ("algorithm", "Algoritma", "{}"), ("n", "Dizi", "{}")]
                + cols[3:], f"=== Dizilerin ortalaması ({len(seqs)} dizi) ===")
    print(f"\nKaydedildi: {out.relative_to(ROOT)}  ({len(rows)} satır), "
          f"{out.with_name(out.stem + '_meta.json').relative_to(ROOT)}")
    print(f"Ortam: {meta['cpu']} | Python {meta['python']} | {openssl} | süre {meta['duration_s']} s")
    if not all(r["verified"] for r in rows):
        sys.exit("HATA: en az bir kare doğru çözülemedi")


if __name__ == "__main__":
    main()
