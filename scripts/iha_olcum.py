"""Video segmentlerinin şifreleme süresini, doğruluğunu ve bütünlüğünü ölçer."""

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from time import perf_counter

from cryptography.exceptions import InvalidTag

from iha_segment import digest, master_key, segment_context, split_video
from iha_video_sifrele import HEADER_SIZE, SALT_SIZE, TAG_SIZE, transform


def sample_metrics(path, offset, size):
    with path.open("rb") as stream:
        stream.seek(offset)
        sample = stream.read(min(size, 1024 * 1024))
    counts = Counter(sample)
    entropy = -sum((n / len(sample)) * math.log2(n / len(sample))
                   for n in counts.values())
    n = len(sample) - 1
    correlation = None
    if n > 0:
        left, right = sample[:-1], sample[1:]
        x, y = sum(left), sum(right)
        vx = n * sum(a * a for a in left) - x * x
        vy = n * sum(b * b for b in right) - y * y
        if vx and vy:
            correlation = (n * sum(a * b for a, b in zip(left, right)) - x * y) / math.sqrt(vx * vy)
    return {
        "sample_bytes": len(sample),
        "entropy_bits_per_byte": entropy,
        "adjacent_byte_correlation": correlation,
        "histogram": [counts[value] for value in range(256)],
    }


def rejected(source, destination, master, context):
    try:
        transform(source, destination, None, decrypt=True, master=master, context=context)
    except (InvalidTag, ValueError):
        return not destination.exists()
    return False


def measure(video, work, seconds):
    start = perf_counter()
    segments = split_video(video, work, seconds)
    split_seconds = perf_counter() - start
    result = measure_segments(segments, work)
    result.update({"input": video.name, "input_bytes": video.stat().st_size,
                   "target_segment_seconds": seconds, "segmentation_seconds": split_seconds})
    return result


def measure_segments(segments, work):
    """Segment başına şifreleme/çözme süresi, birebir dönüş ve bütünlük denemeleri."""
    password = secrets.token_urlsafe(32)
    salt = os.urandom(SALT_SIZE)
    start = perf_counter()
    master = master_key(password, salt)                 # scrypt: tüm klasör için bir kez
    kdf_seconds = perf_counter() - start
    rows = []
    checks, metrics = {}, {}
    for number, segment in enumerate(segments):
        ctx = segment_context(number)
        encrypted = work / "encrypted.enc"
        restored = work / "restored.mp4"
        size = segment.stat().st_size
        start = perf_counter()
        transform(segment, encrypted, None, decrypt=False, master=master, context=ctx)
        encrypt_seconds = perf_counter() - start
        start = perf_counter()
        transform(encrypted, restored, None, decrypt=True, master=master, context=ctx)
        decrypt_seconds = perf_counter() - start
        original_digest = digest(segment)
        restored_digest = digest(restored)
        if original_digest != restored_digest:
            raise ValueError(f"SHA-256 eşleşmedi: {segment.name}")
        overhead = encrypted.stat().st_size - size
        rows.append({
            "segment": segment.name, "bytes": size, "overhead_bytes": overhead,
            "encrypt_seconds": encrypt_seconds, "decrypt_seconds": decrypt_seconds,
            "before_sha256": original_digest, "after_sha256": restored_digest,
        })
        restored.unlink()
        if len(rows) == 1:
            metrics = {
                "segment": segment.name,
                "plaintext": sample_metrics(segment, 0, size),
                "ciphertext": sample_metrics(encrypted, HEADER_SIZE, size),
            }
            checks = {
                "changed_password_rejected": rejected(encrypted, restored,
                                                      master_key(password + "x", salt), ctx),
                "swapped_segment_rejected": rejected(encrypted, restored, master, segment_context(number + 1)),
            }
            with encrypted.open("r+b") as stream:
                stream.seek(HEADER_SIZE)
                byte = stream.read(1)
                stream.seek(HEADER_SIZE)
                stream.write(bytes([byte[0] ^ 1]))
            checks["changed_ciphertext_rejected"] = rejected(encrypted, restored, master, ctx)
            with encrypted.open("r+b") as stream:
                stream.seek(HEADER_SIZE)
                stream.write(byte)
                stream.truncate(HEADER_SIZE + size + TAG_SIZE - 1)
            checks["truncated_ciphertext_rejected"] = rejected(encrypted, restored, master, ctx)
            if not all(checks.values()):
                raise ValueError("Bütünlük kontrollerinden en az biri başarısız.")
        encrypted.unlink()
        segment.unlink()
    total_bytes = sum(row["bytes"] for row in rows)
    encrypt_total = sum(row["encrypt_seconds"] for row in rows)
    decrypt_total = sum(row["decrypt_seconds"] for row in rows)
    return {
        "segment_count": len(rows), "segment_total_bytes": total_bytes,
        "kdf_seconds": kdf_seconds,
        "encrypt_total_seconds": encrypt_total, "decrypt_total_seconds": decrypt_total,
        "encrypt_mib_per_second": total_bytes / (1024**2 * max(encrypt_total, 1e-9)),
        "decrypt_mib_per_second": total_bytes / (1024**2 * max(decrypt_total, 1e-9)),
        "segment_overhead_bytes": sum(row["overhead_bytes"] for row in rows),
        "scope": "Segment başına HKDF + AES-256-GCM + dosya G/Ç; scrypt (kdf_seconds) ve manifest hariç",
        "checks": checks, "first_segment_sample": metrics, "segments": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("video", type=Path)
    parser.add_argument("sonuc", type=Path, help="Yeni JSON dosyası")
    parser.add_argument("--saniye", type=float, default=5)
    args = parser.parse_args()
    if not args.video.is_file():
        parser.error("Video dosyası bulunamadı.")
    if args.sonuc.exists() or args.sonuc.is_symlink():
        parser.error("Sonuç dosyası zaten var.")
    if not math.isfinite(args.saniye) or args.saniye < 1:
        parser.error("Segment süresi en az 1 saniye olmalı.")
    with TemporaryDirectory(dir=args.sonuc.absolute().parent) as directory:
        result = measure(args.video, Path(directory), args.saniye)
    with args.sonuc.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
    print(f"Sonuç kaydedildi: {args.sonuc.absolute()}")


if __name__ == "__main__":
    main()
