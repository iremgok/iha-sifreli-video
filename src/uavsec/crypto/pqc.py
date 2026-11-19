"""
Kuantum Sonrası Kriptografi (PQC) - ML-KEM-768 (NIST FIPS 203, eski adıyla Kyber-768)

İHA ile Yer Kontrol İstasyonu (YKİ) arasındaki klasik anahtar değişimini (X25519),
kuantum bilgisayar tehdidine (Shor algoritması; "şimdi kaydet, sonra çöz" saldırısı) karşı
hibrit hale getirmek için kullanılır (bkz. keys.derive_hybrid_session).

Gerçekleme: `cryptography` kütüphanesinin OpenSSL tabanlı ML-KEM-768'i (FIPS 203).
  - Açık anahtar (encapsulation key) : 1184 bayt
  - Gizli anahtar                    : 64 bayt tohum (d || z); FIPS 203 genişletilmiş biçimi 2400 bayttır
  - Kapsül (ciphertext)              : 1088 bayt
  - Paylaşılan sır                   : 32 bayt
  - Güvenlik kategorisi              : NIST 3 (≈ AES-192)
Bozuk kapsülde FIPS 203 "örtük ret" (implicit rejection) uygular: hata vermez, saldırgana bilgi
sızdırmayan sahte bir sır döndürür; böylece hibrit anahtar eşleşmez ve oturum AEAD'de başarısız olur.

Revizyon notu: Bu modülün ilk sürümü ML-KEM yerine Kyber boyutlarına doldurulmuş X448 ECDH
kullanıyordu. X448 de Shor algoritmasıyla kırılabildiği için kuantum sonrası güvenlik sağlamıyordu;
gerçek ML-KEM-768 ile değiştirildi (arayüz korundu).
"""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey

# NIST FIPS 203 ML-KEM-768 parametreleri
KYBER768_PUBLIC_KEY_SIZE = 1184
KYBER768_SECRET_KEY_SIZE = 2400      # FIPS 203 genişletilmiş biçim (bilgi amaçlı)
KYBER768_SEED_SIZE = 64              # bu modülün sakladığı gizli anahtar biçimi (d || z)
KYBER768_CIPHERTEXT_SIZE = 1088
KYBER768_SHARED_SECRET_SIZE = 32


@dataclass(frozen=True)
class KyberKeyPair:
    public_key: bytes   # 1184 bayt
    secret_key: bytes   # 64 bayt tohum


@dataclass(frozen=True)
class KyberEncapped:
    ciphertext: bytes     # 1088 bayt
    shared_secret: bytes  # 32 bayt


class Kyber768:
    """NIST ML-KEM-768 anahtar kapsülleme mekanizması (KeyGen, Encaps, Decaps)."""

    @staticmethod
    def keygen() -> KyberKeyPair:
        sk = MLKEM768PrivateKey.generate()
        return KyberKeyPair(public_key=sk.public_key().public_bytes_raw(), secret_key=sk.private_bytes_raw())

    @staticmethod
    def encaps(public_key: bytes) -> KyberEncapped:
        """Açık anahtarla 32 B paylaşılan sır ve 1088 B kapsül üretir."""
        if len(public_key) != KYBER768_PUBLIC_KEY_SIZE:
            raise ValueError(f"Geçersiz açık anahtar boyutu: {len(public_key)} != {KYBER768_PUBLIC_KEY_SIZE}")
        shared_secret, ciphertext = MLKEM768PublicKey.from_public_bytes(public_key).encapsulate()
        return KyberEncapped(ciphertext=ciphertext, shared_secret=shared_secret)

    @staticmethod
    def decaps(secret_key: bytes, ciphertext: bytes) -> bytes:
        """Kapsülü çözer. Bozuk kapsülde FIPS 203 örtük ret: sahte (ama deterministik) sır döner."""
        if len(secret_key) != KYBER768_SEED_SIZE:
            raise ValueError(f"Geçersiz gizli anahtar boyutu: {len(secret_key)} != {KYBER768_SEED_SIZE}")
        if len(ciphertext) != KYBER768_CIPHERTEXT_SIZE:
            raise ValueError(f"Geçersiz kapsül boyutu: {len(ciphertext)} != {KYBER768_CIPHERTEXT_SIZE}")
        return MLKEM768PrivateKey.from_seed_bytes(secret_key).decapsulate(ciphertext)


MLKEM768 = Kyber768  # standart adla takma ad
