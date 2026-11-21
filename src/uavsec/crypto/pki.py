"""Basit PKI: sertifika, iptal listesi (CRL) ve güven modelleri.

Önceki sürümde kimlik açık anahtarları iki tarafa elle "sabitleniyordu" (pinned) ve ele geçirilmiş bir
İHA anahtarını geçersiz kılmanın yolu yoktu. Bu modül, bir **kök otorite (CA)** ile:
  - İHA ve YKİ kimlik anahtarlarını, rolü, adı, geçerlilik süresini ve seri numarasını bağlayan
    CA imzalı sertifikalar üretir,
  - CA imzalı bir iptal listesiyle (CRL) ele geçirilen cihazların sertifikalarını geçersiz kılar,
  - İsteğe bağlı olarak İHA'nın kuantum sonrası imza anahtarını (ML-DSA-65) da sertifikaya bağlar.

Biçimler X.509 değil, ders için sade bir ikili biçimdir (gerçek sistemde X.509 / CRL / OCSP kullanılır):
  Sertifika: "C1" | rol(1) | not_before(8) | not_after(8) | seri(8) | ad_uz(1) | ad |
             ed25519_pub(32) | mldsa_uz(2) | mldsa_pub | CA_imzası(64)
  CRL      : "L1" | yayın_zamanı(8) | sayı(4) | seri(8)*sayı | CA_imzası(64)
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CERT_MAGIC, CRL_MAGIC = b"C1", b"L1"
ROLE_DRONE, ROLE_GCS = 0, 1
_CERT_HDR = struct.Struct("!2sBQQQB")


class CertificateError(Exception):
    """Sertifika geçersiz, süresi dolmuş, rolü yanlış veya iptal edilmiş."""


@dataclass(frozen=True)
class Certificate:
    role: int
    not_before: int
    not_after: int
    serial: int
    name: str
    ed25519_pub: bytes
    mldsa_pub: bytes

    def identity(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(self.ed25519_pub)

    def pq_identity(self):
        if not self.mldsa_pub:
            return None
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        return MLDSA65PublicKey.from_public_bytes(self.mldsa_pub)


def _raw(pub) -> bytes:
    return pub.public_bytes_raw()


def issue_certificate(ca: Ed25519PrivateKey, role: int, name: str, identity_pub: Ed25519PublicKey,
                      serial: int, valid_days: float = 365, mldsa_pub=None,
                      not_before: int | None = None) -> bytes:
    nb = int(time.time()) if not_before is None else not_before
    na = nb + int(valid_days * 86400)
    nm = name.encode()[:255]
    mp = _raw(mldsa_pub) if mldsa_pub is not None else b""
    body = (_CERT_HDR.pack(CERT_MAGIC, role, nb, na, serial, len(nm)) + nm + _raw(identity_pub)
            + struct.pack("!H", len(mp)) + mp)
    return body + ca.sign(body)


def parse_certificate(data: bytes) -> tuple[Certificate, bytes, bytes]:
    """(sertifika, imzalanan_gövde, imza). Biçim hatasında CertificateError."""
    try:
        magic, role, nb, na, serial, nlen = _CERT_HDR.unpack_from(data)
        if magic != CERT_MAGIC:
            raise CertificateError("sertifika biçimi tanınmadı")
        pos = _CERT_HDR.size
        name = data[pos:pos + nlen].decode()
        pos += nlen
        ed = data[pos:pos + 32]
        pos += 32
        (mlen,) = struct.unpack_from("!H", data, pos)
        pos += 2
        mp = data[pos:pos + mlen]
        pos += mlen
        body, sig = data[:pos], data[pos:pos + 64]
        if len(ed) != 32 or len(mp) != mlen or len(sig) != 64 or len(data) != pos + 64:
            raise CertificateError("sertifika uzunluğu hatalı")
    except (struct.error, UnicodeDecodeError) as e:
        raise CertificateError(f"sertifika ayrıştırılamadı: {e}") from e
    return Certificate(role, nb, na, serial, name, ed, mp), body, sig


def issue_crl(ca: Ed25519PrivateKey, serials: list[int], issued: int | None = None) -> bytes:
    issued = int(time.time()) if issued is None else issued
    body = CRL_MAGIC + struct.pack("!QI", issued, len(serials)) + b"".join(struct.pack("!Q", s) for s in serials)
    return body + ca.sign(body)


def parse_crl(data: bytes, ca_pub: Ed25519PublicKey) -> set[int]:
    if not data.startswith(CRL_MAGIC) or len(data) < 2 + 12 + 64:
        raise CertificateError("CRL biçimi tanınmadı")
    _, n = struct.unpack_from("!QI", data, 2)
    end = 14 + 8 * n
    if len(data) != end + 64:
        raise CertificateError("CRL uzunluğu hatalı")
    try:
        ca_pub.verify(data[end:], data[:end])
    except InvalidSignature as e:
        raise CertificateError("CRL imzası geçersiz") from e
    return {struct.unpack_from("!Q", data, 14 + 8 * i)[0] for i in range(n)}


class PinnedTrust:
    """Karşı tarafın açık anahtarı önceden bilinir (sertifikasız, eski davranış)."""

    def __init__(self, ed25519_pub: Ed25519PublicKey, mldsa_pub=None):
        self._ed, self._pq = ed25519_pub, mldsa_pub

    def check(self, cert: bytes, role: int):
        return self._ed, self._pq


class CaTrust:
    """Karşı tarafın sertifikası CA imzasıyla, rolüyle, süresiyle ve iptal listesiyle doğrulanır."""

    def __init__(self, ca_pub: Ed25519PublicKey, revoked: set[int] | None = None, clock=time.time):
        self._ca, self._revoked, self._clock = ca_pub, set(revoked or ()), clock

    def check(self, cert: bytes, role: int):
        if not cert:
            raise CertificateError("sertifika gönderilmedi")
        c, body, sig = parse_certificate(cert)
        try:
            self._ca.verify(sig, body)
        except InvalidSignature as e:
            raise CertificateError("sertifika CA tarafından imzalanmamış") from e
        if c.role != role:
            raise CertificateError("sertifika rolü uyuşmuyor")
        now = self._clock()
        if not (c.not_before - 300 <= now <= c.not_after):        # 5 dk saat kayması payı
            raise CertificateError("sertifika geçerlilik süresi dışında")
        if c.serial in self._revoked:
            raise CertificateError(f"sertifika iptal edilmiş (seri {c.serial})")
        return c.identity(), c.pq_identity()
