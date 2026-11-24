"""Kök otorite (CA), İHA ve YKİ kimlik anahtarlarını, sertifikaları ve iptal listesini üretir.

  python scripts/gen_keys.py --out keys
  $env:UAVSEC_KEY_PASS = "uzun-bir-parola"; python scripts/gen_keys.py --out keys   (gizli anahtarlar parolalı)
  python scripts/gen_keys.py --out keys --no-ca      (eski sabitlenmiş anahtar modu)

Üretilenler: ca.key/.pub, drone.key/.pub, drone_mldsa.key/.pub, gcs_mldsa.key/.pub (ML-DSA-65), gcs.key/.pub,
drone.crt, gcs.crt (CA imzalı, --days geçerli), crl.bin (boş, CA imzalı iptal listesi).

Gerçek dağıtımda: drone.* yalnız İHA'da, gcs.* yalnız YKİ'de, ca.key yalnız yetkili (çevrimdışı)
makinede bulunur; iki taraf da ca.pub ve crl.bin'i taşır. İptal için: scripts/revoke.py.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

from uavsec.crypto.keys import new_identity, public_bytes, save_identity  # noqa: E402
from uavsec.crypto.pki import ROLE_DRONE, ROLE_GCS, issue_certificate, issue_crl  # noqa: E402
from uavsec.keystore import passphrase  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="keys")
    ap.add_argument("--days", type=float, default=365, help="sertifika geçerlilik süresi (gün)")
    ap.add_argument("--no-ca", action="store_true", help="CA/sertifika üretme (sabitlenmiş anahtar modu)")
    a = ap.parse_args()
    out = Path(a.out)
    pw = passphrase()

    drone, gcs = new_identity(), new_identity()
    drone_pq, gcs_pq = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    save_identity(drone, out / "drone", pw)
    save_identity(gcs, out / "gcs", pw)
    save_identity(drone_pq, out / "drone_mldsa", pw)
    save_identity(gcs_pq, out / "gcs_mldsa", pw)
    print(f"drone  Ed25519   : {public_bytes(drone).hex()}")
    print(f"gcs    Ed25519   : {public_bytes(gcs).hex()}")
    print(f"drone  ML-DSA-65 : {len(drone_pq.public_key().public_bytes_raw())} B açık anahtar")
    print(f"gcs    ML-DSA-65 : {len(gcs_pq.public_key().public_bytes_raw())} B açık anahtar")

    if a.no_ca:
        for f in ("ca.key", "ca.pub", "drone.crt", "gcs.crt", "crl.bin"):
            (out / f).unlink(missing_ok=True)
        print("Mod: sabitlenmiş açık anahtar (CA yok)")
    else:
        ca = new_identity()
        save_identity(ca, out / "ca", pw)
        (out / "drone.crt").write_bytes(issue_certificate(ca, ROLE_DRONE, "IHA-01", drone.public_key(), 1,
                                                          a.days, drone_pq.public_key()))
        (out / "gcs.crt").write_bytes(issue_certificate(ca, ROLE_GCS, "YKI-01", gcs.public_key(), 2,
                                                        a.days, gcs_pq.public_key()))
        (out / "crl.bin").write_bytes(issue_crl(ca, []))
        print(f"Mod: CA — sertifikalar {a.days:g} gün geçerli (İHA seri 1, YKİ seri 2), iptal listesi boş")
    print(f"Gizli anahtarlar: {'PAROLALI (PKCS#8)' if pw else 'parolasız — UAVSEC_KEY_PASS ile parola verin'}")
    print(f"Anahtarlar: {out}/  (git'e EKLEMEYİN)")


if __name__ == "__main__":
    main()
