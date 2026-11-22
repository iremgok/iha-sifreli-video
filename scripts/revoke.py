"""Bir sertifikayı iptal eder (ör. düşürülen/ele geçirilen İHA): CA imzalı iptal listesine seri numarası ekler.

  python scripts/revoke.py --serial 1          # İHA-01'in sertifikasını iptal et
  python scripts/revoke.py --list

Yeni crl.bin, yer istasyonlarına dağıtılmalıdır; iptal edilen İHA ile el sıkışma reddedilir.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uavsec.crypto.keys import load_private, load_public  # noqa: E402
from uavsec.crypto.pki import issue_crl, parse_crl  # noqa: E402
from uavsec.keystore import passphrase  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", default="keys")
    ap.add_argument("--serial", type=int, action="append", default=[])
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    k = Path(a.keys)
    ca_pub = load_public(k / "ca.pub")
    revoked = parse_crl((k / "crl.bin").read_bytes(), ca_pub) if (k / "crl.bin").exists() else set()
    if a.serial:
        revoked |= set(a.serial)
        (k / "crl.bin").write_bytes(issue_crl(load_private(k / "ca.key", passphrase()), sorted(revoked)))
    print(f"İptal edilen seri numaraları: {sorted(revoked) or 'yok'}")


if __name__ == "__main__":
    main()
