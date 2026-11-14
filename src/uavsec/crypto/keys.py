"""Kimlik anahtarları (Ed25519) + oturum anahtarı üretimi (X25519 ECDH + HKDF).

Akış (imzalı efemeral Diffie-Hellman):
  İHA:  eph_d, sig_d = Sign(ID_d, eph_d_pub)   --->  Yer istasyonu
  YKİ:  eph_g, sig_g = Sign(ID_g, eph_g_pub)   <---
  Her iki taraf: shared = X25519(eph_kendi, eph_karşı)
                 okm = HKDF-SHA256(shared, salt=eph_d_pub||eph_g_pub)
Efemeral anahtarlar => ileri gizlilik (forward secrecy); imzalar => MITM'e karşı kimlik doğrulama.
"""
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
INFO = b"uav-secure-video v1"


@dataclass(frozen=True)
class SessionKeys:
    enc_key: bytes     # 32 bayt AEAD anahtarı
    nonce_salt: bytes  # 4 bayt; nonce = salt || seq(8)
    session_id: bytes  # 8 bayt; her pakette taşınır


@dataclass
class Hello:
    eph_private: X25519PrivateKey
    eph_public: bytes
    signature: bytes


def new_identity() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_bytes(key) -> bytes:
    return key.public_key().public_bytes(**_RAW)


def save_identity(key: Ed25519PrivateKey, prefix: str | Path) -> None:
    """<prefix>.key (gizli, 32 B ham) ve <prefix>.pub (açık, 32 B ham) yazar.
    Not: gerçek sistemde gizli anahtar TPM / secure element'te veya parolalı PEM'de tutulur."""
    prefix = Path(prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    prefix.with_suffix(".key").write_bytes(priv)
    prefix.with_suffix(".pub").write_bytes(public_bytes(key))


def load_private(path: str | Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(Path(path).read_bytes())


def load_public(path: str | Path) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(Path(path).read_bytes())


def make_hello(identity: Ed25519PrivateKey) -> Hello:
    eph = X25519PrivateKey.generate()
    pub = public_bytes(eph)
    return Hello(eph, pub, identity.sign(pub))


def derive_session(mine: Hello, peer_pub: bytes, peer_sig: bytes,
                   peer_identity: Ed25519PublicKey, role: str) -> SessionKeys:
    """role: 'drone' veya 'gcs'. Karşı tarafın imzası geçersizse InvalidSignature fırlatır."""
    peer_identity.verify(peer_sig, peer_pub)
    shared = mine.eph_private.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    d, g = (mine.eph_public, peer_pub) if role == "drone" else (peer_pub, mine.eph_public)
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=d + g, info=INFO).derive(shared)
    return SessionKeys(okm[:32], okm[32:36], okm[36:44])
