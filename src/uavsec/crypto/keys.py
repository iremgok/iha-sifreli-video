"""Kimlik anahtarları (Ed25519) + oturum anahtarı üretimi (X25519 ECDH + HKDF).

Akış (imzalı efemeral Diffie-Hellman):
  İHA:  eph_d, sig_d = Sign(ID_d, eph_d_pub)   --->  Yer istasyonu
  YKİ:  eph_g, sig_g = Sign(ID_g, eph_g_pub)   <---
  Her iki taraf: shared = X25519(eph_kendi, eph_karşı)
                 okm = HKDF-SHA256(shared, salt=eph_d_pub||eph_g_pub)
Efemeral anahtarlar => ileri gizlilik (forward secrecy); imzalar => MITM'e karşı kimlik doğrulama.

Hibrit (kuantum sonrası) sürüm: make_hybrid_*_hello / derive_hybrid_session
  X25519 sırrı || ML-KEM-768 sırrı -> HKDF. Saldırganın oturum anahtarını bulması için İKİSİNİ de
  kırması gerekir (klasik + kuantum). Kapsül ve ML-KEM açık anahtarı imzalanır ve HKDF'e bağlanır.
"""
from __future__ import annotations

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

from .pqc import Kyber768, KyberKeyPair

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


def subkey(keys: SessionKeys, label: bytes, length: int = 32) -> bytes:
    """Oturum anahtarından etiketle ayrılmış alt anahtar (HKDF-Expand). Ör. parça MAC anahtarı.
    Aynı anahtarı iki farklı amaçla kullanmamak (anahtar ayrımı) için."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=keys.session_id,
                info=b"uavsec subkey " + label).derive(keys.enc_key)


def save_identity(key, prefix: str | Path, passphrase: bytes | None = None) -> None:
    """<prefix>.key (gizli) ve <prefix>.pub (açık, ham) yazar. Ed25519 ve ML-DSA anahtarlarını destekler.

    passphrase verilirse gizli anahtar PKCS#8 PEM olarak parolayla şifrelenir (scrypt/PBKDF2 + AES-256);
    verilmezse ham yazılır. Gerçek İHA'da gizli anahtar TPM / secure element / HSM içinde tutulmalı ve
    dışarı çıkarılamamalıdır; parolalı dosya, ele geçirilen diskten anahtar okunmasını zorlaştırır."""
    prefix = Path(prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    if passphrase:
        priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.BestAvailableEncryption(passphrase))
    else:
        priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
    prefix.with_suffix(".key").write_bytes(priv)
    prefix.with_suffix(".pub").write_bytes(public_bytes(key))


def load_private(path: str | Path, passphrase: bytes | None = None, kind: str = "ed25519"):
    """Ham veya parolalı PEM gizli anahtarı yükler. kind: 'ed25519' | 'mldsa65' (ham biçim için)."""
    data = Path(path).read_bytes()
    if data.startswith(b"-----BEGIN"):
        if not passphrase and b"ENCRYPTED" in data:
            raise ValueError(f"{path} parolayla şifreli; parola gerekli (UAVSEC_KEY_PASS)")
        return serialization.load_pem_private_key(data, password=passphrase or None)
    if kind == "mldsa65":
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        return MLDSA65PrivateKey.from_seed_bytes(data)
    return Ed25519PrivateKey.from_private_bytes(data)


def load_public(path: str | Path, kind: str = "ed25519"):
    data = Path(path).read_bytes()
    if kind == "mldsa65":
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        return MLDSA65PublicKey.from_public_bytes(data)
    return Ed25519PublicKey.from_public_bytes(data)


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


# ---------------------------------------------------------------------------
# Kuantum Sonrasi Hibrit El Sikisma (X25519 + ML-KEM/Kyber-768)
# ---------------------------------------------------------------------------
INFO_PQC = b"uav-secure-video-pqc v1"


@dataclass
class HybridHello:
    """Post-Quantum (X25519 + Kyber-768) Hibrit El Sikisma Nesnesi."""
    eph_private: X25519PrivateKey
    eph_public: bytes
    signature: bytes
    kyber_keypair: KyberKeyPair | None = None
    kyber_payload: bytes = b""   # Drone: Kyber PK (1184 B), GCS: Kyber Kapsul (1088 B)
    kyber_ss: bytes = b""        # GCS icin 32 B gecici ortak sir


def make_hybrid_drone_hello(identity: Ed25519PrivateKey) -> HybridHello:
    """IHA tarafinda hem klasik X25519 hem Kyber-768 acik anahtari uretir ve imzalar."""
    eph_x = X25519PrivateKey.generate()
    pub_x = public_bytes(eph_x)
    kyber_kp = Kyber768.keygen()

    # Hem klasik hem kuantum anahtarini MITM saldirilarina karsi imzala
    sig = identity.sign(pub_x + kyber_kp.public_key)
    return HybridHello(
        eph_private=eph_x,
        eph_public=pub_x,
        signature=sig,
        kyber_keypair=kyber_kp,
        kyber_payload=kyber_kp.public_key,
    )


def make_hybrid_gcs_hello(identity: Ed25519PrivateKey, drone_kyber_pk: bytes) -> HybridHello:
    """YKI tarafinda X25519 uretir ve IHA'nin Kyber anahtariyla 32 B ortak sir kapsuller."""
    eph_x = X25519PrivateKey.generate()
    pub_x = public_bytes(eph_x)

    encapped = Kyber768.encaps(drone_kyber_pk)
    sig = identity.sign(pub_x + encapped.ciphertext)

    return HybridHello(
        eph_private=eph_x,
        eph_public=pub_x,
        signature=sig,
        kyber_payload=encapped.ciphertext,
        kyber_ss=encapped.shared_secret,
    )


def derive_hybrid_session(mine: HybridHello, peer_x_pub: bytes, peer_sig: bytes,
                          peer_kyber_payload: bytes, peer_identity: Ed25519PublicKey,
                          role: str) -> SessionKeys:
    """Klasik X25519 sirri ile Kyber-768 sirrini birlestirerek kuantum dayanikli oturum anahtari turetir."""
    # 1. Karsi tarafin imzasini dogrula (MITM korumasi)
    peer_identity.verify(peer_sig, peer_x_pub + peer_kyber_payload)

    # 2. Klasik ortak sirri hesapla (X25519)
    shared_classical = mine.eph_private.exchange(X25519PublicKey.from_public_bytes(peer_x_pub))

    # 3. Kuantum ortak sirri hesapla (ML-KEM-768)
    if role == "drone":
        if mine.kyber_keypair is None:
            raise ValueError("İHA hello'sunda ML-KEM anahtar çifti yok")
        shared_pqc = Kyber768.decaps(mine.kyber_keypair.secret_key, peer_kyber_payload)
        mlkem_pk, mlkem_ct = mine.kyber_payload, peer_kyber_payload
    elif role == "gcs":
        shared_pqc = mine.kyber_ss
        mlkem_pk, mlkem_ct = peer_kyber_payload, mine.kyber_payload
    else:
        raise ValueError(role)

    # 4. Hibrit Birlesim: Klasik Sir || Kuantum Sirri (32 B + 32 B = 64 B)
    hybrid_shared = shared_classical + shared_pqc

    # 5. HKDF-SHA256 ile nihai AEAD oturum anahtarlarini turet. ML-KEM açık anahtarı ve kapsülü de
    #    bağlama (transcript) olarak info'ya girer: aynı sırlar farklı bir el sıkışmada yeniden kullanılamaz.
    d, g = (mine.eph_public, peer_x_pub) if role == "drone" else (peer_x_pub, mine.eph_public)
    h = hashes.Hash(hashes.SHA256())
    h.update(mlkem_pk + mlkem_ct)
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=d + g,
               info=INFO_PQC + h.finalize()).derive(hybrid_shared)

    return SessionKeys(enc_key=okm[:32], nonce_salt=okm[32:36], session_id=okm[36:44])