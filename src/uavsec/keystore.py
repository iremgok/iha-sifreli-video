"""Anahtar deposu: kimlik anahtarlarını, sertifikaları ve güven modelini `keys/` klasöründen yükler.

Klasör düzeni (scripts/gen_keys.py üretir):
  ca.pub / ca.key           kök otorite (CA). ca.key İHA veya YKİ'ye KOPYALANMAZ (yalnız yetkili makinede)
  drone.key / drone.pub     İHA Ed25519 kimliği
  drone_mldsa.key / .pub    İHA ML-DSA-65 kimliği (hibrit el sıkışma + GOP imzası, kuantum sonrası)
  gcs_mldsa.key / .pub      YKİ ML-DSA-65 kimliği (hibrit el sıkışma imzası)
  gcs.key / gcs.pub         YKİ Ed25519 kimliği
  drone.crt / gcs.crt       CA imzalı sertifikalar
  crl.bin                   CA imzalı iptal listesi

ca.pub varsa CA modu (sertifika + iptal listesi), yoksa sabitlenmiş (pinned) açık anahtar modu kullanılır.
Gizli anahtarlar parolalıysa parola UAVSEC_KEY_PASS ortam değişkeninden okunur.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from uavsec.crypto.keys import load_private, load_public
from uavsec.crypto.pki import CaTrust, PinnedTrust, parse_crl


@dataclass
class Material:
    identity: object
    pq_identity: object | None
    cert: bytes
    trust: object
    mode: str                  # "ca" | "pinned"
    revoked: int = 0


def passphrase() -> bytes | None:
    p = os.environ.get("UAVSEC_KEY_PASS")
    return p.encode() if p else None


def load_material(keys_dir: str | Path, role: str) -> Material:
    """role: 'drone' | 'gcs'."""
    k = Path(keys_dir)
    pw = passphrase()
    identity = load_private(k / f"{role}.key", pw)
    pq = None
    if (k / f"{role}_mldsa.key").exists():
        pq = load_private(k / f"{role}_mldsa.key", pw, kind="mldsa65")
    peer = "gcs" if role == "drone" else "drone"
    if (k / "ca.pub").exists():
        ca = load_public(k / "ca.pub")
        revoked = parse_crl((k / "crl.bin").read_bytes(), ca) if (k / "crl.bin").exists() else set()
        return Material(identity, pq, (k / f"{role}.crt").read_bytes(), CaTrust(ca, revoked), "ca", len(revoked))
    peer_pq = load_public(k / f"{peer}_mldsa.pub", "mldsa65") if (k / f"{peer}_mldsa.pub").exists() else None
    return Material(identity, pq, b"", PinnedTrust(load_public(k / f"{peer}.pub"), peer_pq), "pinned")
