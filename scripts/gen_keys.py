"""İHA ve Yer Kontrol İstasyonu için Ed25519 kimlik anahtarlarını üretir.

  python scripts/gen_keys.py --out keys

Gerçek dağıtımda: drone.key yalnızca İHA'da, gcs.key yalnızca YKİ'de bulunur;
karşı tarafın .pub dosyası önceden yüklenir (veya bir sertifika ile doğrulanır).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uavsec.crypto.keys import new_identity, public_bytes, save_identity  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="keys")
    a = ap.parse_args()
    for name in ("drone", "gcs"):
        key = new_identity()
        save_identity(key, Path(a.out) / name)
        print(f"{name:6s} açık anahtar: {public_bytes(key).hex()}")
    print(f"Anahtarlar: {a.out}/  (git'e EKLEMEYİN)")


if __name__ == "__main__":
    main()
