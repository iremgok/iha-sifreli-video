"""El sıkışma v2: transcript bağlamalı, anahtar onaylı, hibrit (X25519 + ML-KEM-768), sertifikalı.

Önceki (v1, keys.make_hello/derive_session) tasarımın eksikleri ve bu sürümdeki karşılıkları:
  - Her taraf yalnız KENDİ efemeral anahtarını imzalıyordu  -> imzalar tüm transcript'i (iki tarafın
    efemeral anahtarları, ML-KEM verileri, sertifikalar, bayraklar, rol, protokol sürümü) kapsar (SIGMA).
  - Anahtar onayı yoktu                                    -> M2 ve M3'te HKDF'ten türetilmiş ayrı
    onay anahtarlarıyla HMAC; YKİ oturumu ancak İHA anahtarı bildiğini kanıtlayınca açar.
  - Kuantum sonrası hibrit iletim hattına bağlı değildi     -> ML-KEM-768 varsayılan; "pq" bayrağı
    imzalanır ve require_pq ile düşürme (downgrade) saldırısı reddedilir.
  - PKI / iptal yoktu                                      -> pki.CaTrust (sertifika + CRL).
  - Tazelik kontrolü için ortak saat yoktu                 -> M1'deki imzalı İHA zamanı ile YKİ saat
    farkını (bir yönlü gecikme dahil) hesaplar; alıcı sonradan EKLENEN gecikmeyi ölçebilir.

Mesajlar (hepsi taşıma bağımsız bayt dizisi; UDP'de "HF" parçalarıyla taşınır):
  M1  İHA -> YKİ : "H2" 1 bayrak ts eph_d [ml-kem açık anahtarı] [sertifika]          | Sig_d(PROTO,"M1",gövde)
  M2  YKİ -> İHA : "H2" 2 bayrak eph_g [ml-kem kapsülü] [sertifika]                   | Sig_g(PROTO,"M2",th) | HMAC(kc_g, "M2",th)
  M3  İHA -> YKİ : "H2" 3                                                              | Sig_d(PROTO,"M3",th) | HMAC(kc_d, "M3",th)
  th = SHA-256(PROTO ‖ M1 ‖ M2_gövde)
  ikm = X25519(eph_d, eph_g) ‖ ML-KEM paylaşılan sırrı ;  HKDF-SHA256(ikm, salt = th)
      -> enc_key(32) ‖ nonce_salt(4) ‖ session_id(8) ‖ kc_g(32) ‖ kc_d(32)
"""
from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from uavsec.crypto.keys import SessionKeys, public_bytes
from uavsec.crypto.pki import ROLE_DRONE, ROLE_GCS, CertificateError
from uavsec.crypto.pqc import Kyber768

MAGIC = b"H2"
PROTO = b"uavsec-hs-v2"
T1, T2, T3 = 1, 2, 3
FLAG_PQ = 0x01
SIG_LEN, MAC_LEN = 64, 32
_H1 = struct.Struct("!2sBBQ32s")     # magic, tür, bayrak, ts_us, eph
_H2 = struct.Struct("!2sBB32s")      # magic, tür, bayrak, eph
_H3 = struct.Struct("!2sB")


class HandshakeError(ValueError):
    """İmza, sertifika, MAC, biçim veya politika hatası. Ayrıntı mesajdadır."""


@dataclass(frozen=True)
class HandshakeResult:
    keys: SessionKeys
    peer_identity: object          # Ed25519PublicKey
    peer_pq_identity: object       # MLDSA65PublicKey | None (yalnız sertifikada varsa)
    pq: bool                       # ML-KEM hibriti kullanıldı mı
    clock_offset_us: int           # YKİ: yki_saati - iha_zamanı (M1 anında; bir yönlü gecikme dahil)
    transcript_hash: bytes


def _lp(b: bytes) -> bytes:
    return struct.pack("!I", len(b)) + b


def _take_lp(data: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(data):
        raise HandshakeError("mesaj kısa")
    (n,) = struct.unpack_from("!I", data, pos)
    pos += 4
    if n > 64 * 1024 or pos + n > len(data):
        raise HandshakeError("alan uzunluğu hatalı")
    return data[pos:pos + n], pos + n


def _schedule(ikm: bytes, th: bytes, flags: int):
    okm = HKDF(algorithm=hashes.SHA256(), length=108, salt=th,
               info=PROTO + b" anahtarlar" + bytes([flags])).derive(ikm)
    keys = SessionKeys(okm[:32], okm[32:36], okm[36:44])
    return keys, okm[44:76], okm[76:108]          # kc_g, kc_d


def _mac(key: bytes, label: bytes, th: bytes) -> bytes:
    return hmac.new(key, PROTO + label + th, hashlib.sha256).digest()


def _verify_sig(pub, sig: bytes, msg: bytes, who: str) -> None:
    try:
        pub.verify(sig, msg)
    except InvalidSignature as e:
        raise HandshakeError(f"{who} imzası geçersiz (MITM veya yanlış anahtar)") from e


def _check_trust(trust, cert: bytes, role: int):
    try:
        return trust.check(cert, role)
    except CertificateError as e:
        raise HandshakeError(f"sertifika reddedildi: {e}") from e


class DroneHandshake:
    """İHA tarafı. message1() -> (M2 gelince) process_message2() -> (sonuç, M3)."""

    def __init__(self, identity, trust, cert: bytes = b"", pq: bool = True,
                 require_pq: bool | None = None, clock_ns=time.time_ns):
        self._id, self._trust, self._cert = identity, trust, cert
        self._pq = pq
        self._require_pq = pq if require_pq is None else require_pq
        self._eph = X25519PrivateKey.generate()
        self._kem = Kyber768.keygen() if pq else None
        flags = FLAG_PQ if pq else 0
        body = (_H1.pack(MAGIC, T1, flags, clock_ns() // 1000, public_bytes(self._eph))
                + _lp(self._kem.public_key if self._kem else b"") + _lp(cert))
        self._m1 = body + self._id.sign(PROTO + b"M1" + body)

    def message1(self) -> bytes:
        """Yeniden gönderimlerde AYNI M1 kullanılır (YKİ tekrarı tanır ve aynı M2'yi yollar)."""
        return self._m1

    def process_message2(self, m2: bytes) -> tuple[HandshakeResult, bytes]:
        try:
            magic, typ, flags, eph_g = _H2.unpack_from(m2)
        except struct.error as e:
            raise HandshakeError("M2 kısa") from e
        if magic != MAGIC or typ != T2:
            raise HandshakeError("M2 bekleniyordu")
        ct, pos = _take_lp(m2, _H2.size)
        cert, pos = _take_lp(m2, pos)
        if len(m2) != pos + SIG_LEN + MAC_LEN:
            raise HandshakeError("M2 uzunluğu hatalı")
        body, sig, mac = m2[:pos], m2[pos:pos + SIG_LEN], m2[pos + SIG_LEN:]
        pq = bool(flags & FLAG_PQ)
        if pq != self._pq or (self._require_pq and not pq):
            raise HandshakeError("kuantum sonrası mod uyuşmuyor (düşürme saldırısı?)")
        gcs_pub, _ = _check_trust(self._trust, cert, ROLE_GCS)
        th = hashlib.sha256(PROTO + self._m1 + body).digest()
        _verify_sig(gcs_pub, sig, PROTO + b"M2" + th, "YKİ")
        dh = self._eph.exchange(X25519PublicKey.from_public_bytes(eph_g))
        ss = b""
        if pq:
            if len(ct) != 1088:
                raise HandshakeError("ML-KEM kapsülü boyutu hatalı")
            ss = Kyber768.decaps(self._kem.secret_key, ct)
        keys, kc_g, kc_d = _schedule(dh + ss, th, flags)
        if not hmac.compare_digest(mac, _mac(kc_g, b"M2", th)):
            raise HandshakeError("YKİ anahtar onayı (MAC) geçersiz")
        m3 = _H3.pack(MAGIC, T3) + self._id.sign(PROTO + b"M3" + th) + _mac(kc_d, b"M3", th)
        self._eph = None                                  # efemeral gizli anahtarı unut (ileri gizlilik)
        return HandshakeResult(keys, gcs_pub, None, pq, 0, th), m3


class GcsHandshake:
    """YKİ tarafı. process_message1(M1) -> M2 ; process_message3(M3) -> sonuç."""

    def __init__(self, identity, trust, cert: bytes = b"", require_pq: bool = True,
                 clock_ns=time.time_ns):
        self._id, self._trust, self._cert = identity, trust, cert
        self._require_pq, self._clock = require_pq, clock_ns
        self._state = None
        self._m1_hash = None
        self._m2 = None

    def process_message1(self, m1: bytes) -> bytes:
        h = hashlib.sha256(m1).digest()
        if h == self._m1_hash:                            # İHA yanıtımızı alamadı, aynı M1'i yeniden yolladı
            return self._m2
        try:
            magic, typ, flags, ts, eph_d = _H1.unpack_from(m1)
        except struct.error as e:
            raise HandshakeError("M1 kısa") from e
        if magic != MAGIC or typ != T1:
            raise HandshakeError("M1 bekleniyordu")
        kem_pk, pos = _take_lp(m1, _H1.size)
        cert, pos = _take_lp(m1, pos)
        if len(m1) != pos + SIG_LEN:
            raise HandshakeError("M1 uzunluğu hatalı")
        pq = bool(flags & FLAG_PQ)
        if self._require_pq and not pq:
            raise HandshakeError("İHA kuantum sonrası modu kullanmıyor (politika: zorunlu)")
        drone_pub, drone_pq = _check_trust(self._trust, cert, ROLE_DRONE)
        _verify_sig(drone_pub, m1[pos:], PROTO + b"M1" + m1[:pos], "İHA")
        eph = X25519PrivateKey.generate()
        ct, ss = b"", b""
        if pq:
            if len(kem_pk) != 1184:
                raise HandshakeError("ML-KEM açık anahtarı boyutu hatalı")
            enc = Kyber768.encaps(kem_pk)
            ct, ss = enc.ciphertext, enc.shared_secret
        body = _H2.pack(MAGIC, T2, flags, public_bytes(eph)) + _lp(ct) + _lp(self._cert)
        th = hashlib.sha256(PROTO + m1 + body).digest()
        dh = eph.exchange(X25519PublicKey.from_public_bytes(eph_d))
        keys, kc_g, kc_d = _schedule(dh + ss, th, flags)
        m2 = body + self._id.sign(PROTO + b"M2" + th) + _mac(kc_g, b"M2", th)
        offset = self._clock() // 1000 - ts
        self._state = (keys, kc_d, th, drone_pub, drone_pq, pq, offset)
        self._m1_hash, self._m2 = h, m2
        return m2

    def process_message3(self, m3: bytes) -> HandshakeResult:
        if self._state is None:
            raise HandshakeError("M1 alınmadan M3 geldi")
        keys, kc_d, th, drone_pub, drone_pq, pq, offset = self._state
        if len(m3) != _H3.size + SIG_LEN + MAC_LEN or m3[:3] != _H3.pack(MAGIC, T3):
            raise HandshakeError("M3 biçimi hatalı")
        sig, mac = m3[3:3 + SIG_LEN], m3[3 + SIG_LEN:]
        if not hmac.compare_digest(mac, _mac(kc_d, b"M3", th)):
            raise HandshakeError("İHA anahtar onayı (MAC) geçersiz")
        _verify_sig(drone_pub, sig, PROTO + b"M3" + th, "İHA")
        return HandshakeResult(keys, drone_pub, drone_pq, pq, offset, th)


def message_type(msg: bytes) -> int | None:
    return msg[2] if len(msg) >= 3 and msg[:2] == MAGIC else None


def local_handshake(drone_id, gcs_id, pq: bool = True, drone_cert=b"", gcs_cert=b"",
                    drone_trust=None, gcs_trust=None):
    """Bellek içi tam el sıkışma (demo/test için). (iha_sonucu, yki_sonucu) döndürür."""
    from uavsec.crypto.pki import PinnedTrust
    drone_trust = drone_trust or PinnedTrust(gcs_id.public_key())
    gcs_trust = gcs_trust or PinnedTrust(drone_id.public_key())
    d = DroneHandshake(drone_id, drone_trust, drone_cert, pq=pq)
    g = GcsHandshake(gcs_id, gcs_trust, gcs_cert, require_pq=pq)
    rd, m3 = d.process_message2(g.process_message1(d.message1()))
    rg = g.process_message3(m3)
    return rd, rg
