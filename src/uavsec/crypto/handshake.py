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
  - Kimlik imzaları yalnız Ed25519'du                      -> tarafın ML-DSA-65 anahtarı varsa M1/M3
    (İHA) veya M2 (YKİ) ayrıca ML-DSA-65 ile imzalanır (FLAG_PQSIG). Karşı tarafın sertifikasında
    ML-DSA anahtarı varsa bu imza ZORUNLUDUR: bayrağı silmek Ed25519 imzasını bozar; Ed25519 kırılsa
    bile ML-DSA imzası taklit edilemez.

Mesajlar (hepsi taşıma bağımsız bayt dizisi; UDP'de "HF" parçalarıyla taşınır):
  M1  İHA -> YKİ : "H2" 1 bayrak ts eph_d [ml-kem açık anahtarı] [sertifika]          | Sig_d(PROTO,"M1",gövde) [| PQSig_d]
  M2  YKİ -> İHA : "H2" 2 bayrak eph_g [ml-kem kapsülü] [sertifika]                   | Sig_g(PROTO,"M2",th) | HMAC(kc_g, "M2",th) [| PQSig_g]
  M3  İHA -> YKİ : "H2" 3                                                              | Sig_d(PROTO,"M3",th) | HMAC(kc_d, "M3",th) [| PQSig_d]
  [PQSig] = uzunluk(4) ‖ aynı mesaj üzerinde ML-DSA-65 imzası; yalnız FLAG_PQSIG bayrağı varsa.
  Çerez (UDP katmanı, isteğe bağlı): YKİ ilk M1'e "H2" 4 ‖ çerez ile yanıt verir, İHA "H2" 5 ‖ çerez ‖ M1
  yollar. Çerez = HMAC(YKİ sırrı, kaynak adres ‖ zaman dilimi ‖ SHA-256(M1)); YKİ pahalı işi (imza,
  sertifika, ML-KEM) ancak adresi kanıtlanmış İHA için yapar (sahte kaynak adresli M1 seline karşı).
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
FLAG_PQSIG = 0x02          # gönderen kimlik imzasını ML-DSA-65 ile de atıyor
T_COOKIE, T1_COOKIE = 4, 5
COOKIE_LEN = 16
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
               info=PROTO + b" anahtarlar" + bytes([flags & FLAG_PQ])).derive(ikm)
    keys = SessionKeys(okm[:32], okm[32:36], okm[36:44])
    return keys, okm[44:76], okm[76:108]          # kc_g, kc_d


def _mac(key: bytes, label: bytes, th: bytes) -> bytes:
    return hmac.new(key, PROTO + label + th, hashlib.sha256).digest()


def _verify_sig(pub, sig: bytes, msg: bytes, who: str) -> None:
    try:
        pub.verify(sig, msg)
    except InvalidSignature as e:
        raise HandshakeError(f"{who} imzası geçersiz (MITM veya yanlış anahtar)") from e


def _pq_sign(pq_identity, msg: bytes) -> bytes:
    return _lp(pq_identity.sign(msg)) if pq_identity is not None else b""


def _check_pq_sig(peer_pq, flags: int, tail: bytes, msg: bytes, who: str) -> None:
    """tail: Ed25519 imzası (ve MAC) sonrası kalan baytlar. Karşı tarafın ML-DSA anahtarı biliniyorsa
    ML-DSA imzası zorunludur; bilinmiyorsa varsa yok sayılır (Ed25519 doğrulaması zaten yapıldı)."""
    if not flags & FLAG_PQSIG:
        if tail:
            raise HandshakeError(f"{who} mesajında fazladan veri")
        if peer_pq is not None:
            raise HandshakeError(f"{who} ML-DSA-65 imzası eksik (sertifika gerektiriyor; düşürme saldırısı?)")
        return
    sig, pos = _take_lp(tail, 0)
    if pos != len(tail):
        raise HandshakeError(f"{who} mesajı uzunluğu hatalı")
    if peer_pq is None:
        return
    try:
        peer_pq.verify(sig, msg)
    except InvalidSignature as e:
        raise HandshakeError(f"{who} ML-DSA-65 imzası geçersiz") from e


def make_cookie(secret: bytes, addr, m1: bytes, now: float | None = None, period: int = 30) -> bytes:
    """Durumsuz çerez: adres + zaman dilimi + M1 özeti. Sunucu hiçbir şey saklamaz."""
    slot = int((time.time() if now is None else now) // period)
    return _cookie(secret, addr, m1, slot)


def _cookie(secret: bytes, addr, m1: bytes, slot: int) -> bytes:
    a = f"{addr[0]}:{addr[1]}".encode()
    return hmac.new(secret, PROTO + b"cerez" + _lp(a) + struct.pack("!Q", slot)
                    + hashlib.sha256(m1).digest(), hashlib.sha256).digest()[:COOKIE_LEN]


def check_cookie(secret: bytes, addr, m1: bytes, cookie: bytes, now: float | None = None,
                 period: int = 30) -> bool:
    """Geçerli veya bir önceki zaman dilimine ait çerezi kabul eder (en fazla 2 x period yaş)."""
    slot = int((time.time() if now is None else now) // period)
    return any(hmac.compare_digest(cookie, _cookie(secret, addr, m1, s)) for s in (slot, slot - 1))


def cookie_message(cookie: bytes) -> bytes:
    return MAGIC + bytes([T_COOKIE]) + cookie


def m1_with_cookie(cookie: bytes, m1: bytes) -> bytes:
    return MAGIC + bytes([T1_COOKIE]) + cookie + m1


def split_m1_with_cookie(msg: bytes) -> tuple[bytes, bytes]:
    if len(msg) < 3 + COOKIE_LEN or msg[:3] != MAGIC + bytes([T1_COOKIE]):
        raise HandshakeError("çerezli M1 biçimi hatalı")
    return msg[3:3 + COOKIE_LEN], msg[3 + COOKIE_LEN:]


def _check_trust(trust, cert: bytes, role: int):
    try:
        return trust.check(cert, role)
    except CertificateError as e:
        raise HandshakeError(f"sertifika reddedildi: {e}") from e


class DroneHandshake:
    """İHA tarafı. message1() -> (M2 gelince) process_message2() -> (sonuç, M3)."""

    def __init__(self, identity, trust, cert: bytes = b"", pq: bool = True,
                 require_pq: bool | None = None, clock_ns=time.time_ns, pq_identity=None):
        self._id, self._trust, self._cert = identity, trust, cert
        self._pq_id = pq_identity
        self._pq = pq
        self._require_pq = pq if require_pq is None else require_pq
        self._eph = X25519PrivateKey.generate()
        self._kem = Kyber768.keygen() if pq else None
        flags = (FLAG_PQ if pq else 0) | (FLAG_PQSIG if pq_identity is not None else 0)
        body = (_H1.pack(MAGIC, T1, flags, clock_ns() // 1000, public_bytes(self._eph))
                + _lp(self._kem.public_key if self._kem else b"") + _lp(cert))
        msg = PROTO + b"M1" + body
        self._m1 = body + self._id.sign(msg) + _pq_sign(pq_identity, msg)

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
        if len(m2) < pos + SIG_LEN + MAC_LEN:
            raise HandshakeError("M2 uzunluğu hatalı")
        body, sig = m2[:pos], m2[pos:pos + SIG_LEN]
        mac, tail = m2[pos + SIG_LEN:pos + SIG_LEN + MAC_LEN], m2[pos + SIG_LEN + MAC_LEN:]
        pq = bool(flags & FLAG_PQ)
        if pq != self._pq or (self._require_pq and not pq):
            raise HandshakeError("kuantum sonrası mod uyuşmuyor (düşürme saldırısı?)")
        gcs_pub, gcs_pq = _check_trust(self._trust, cert, ROLE_GCS)
        th = hashlib.sha256(PROTO + self._m1 + body).digest()
        _verify_sig(gcs_pub, sig, PROTO + b"M2" + th, "YKİ")
        _check_pq_sig(gcs_pq, flags, tail, PROTO + b"M2" + th, "YKİ")
        dh = self._eph.exchange(X25519PublicKey.from_public_bytes(eph_g))
        ss = b""
        if pq:
            if len(ct) != 1088:
                raise HandshakeError("ML-KEM kapsülü boyutu hatalı")
            ss = Kyber768.decaps(self._kem.secret_key, ct)
        keys, kc_g, kc_d = _schedule(dh + ss, th, flags)
        if not hmac.compare_digest(mac, _mac(kc_g, b"M2", th)):
            raise HandshakeError("YKİ anahtar onayı (MAC) geçersiz")
        m3_msg = PROTO + b"M3" + th
        m3 = (_H3.pack(MAGIC, T3) + self._id.sign(m3_msg) + _mac(kc_d, b"M3", th)
              + _pq_sign(self._pq_id, m3_msg))
        self._eph = None                                  # efemeral gizli anahtarı unut (ileri gizlilik)
        return HandshakeResult(keys, gcs_pub, gcs_pq, pq, 0, th), m3


class GcsHandshake:
    """YKİ tarafı. process_message1(M1) -> M2 ; process_message3(M3) -> sonuç."""

    def __init__(self, identity, trust, cert: bytes = b"", require_pq: bool = True,
                 clock_ns=time.time_ns, pq_identity=None):
        self._id, self._trust, self._cert = identity, trust, cert
        self._pq_id = pq_identity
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
        if len(m1) < pos + SIG_LEN:
            raise HandshakeError("M1 uzunluğu hatalı")
        pq = bool(flags & FLAG_PQ)
        if self._require_pq and not pq:
            raise HandshakeError("İHA kuantum sonrası modu kullanmıyor (politika: zorunlu)")
        drone_pub, drone_pq = _check_trust(self._trust, cert, ROLE_DRONE)
        m1_msg = PROTO + b"M1" + m1[:pos]
        _verify_sig(drone_pub, m1[pos:pos + SIG_LEN], m1_msg, "İHA")
        _check_pq_sig(drone_pq, flags, m1[pos + SIG_LEN:], m1_msg, "İHA")
        eph = X25519PrivateKey.generate()
        ct, ss = b"", b""
        if pq:
            if len(kem_pk) != 1184:
                raise HandshakeError("ML-KEM açık anahtarı boyutu hatalı")
            enc = Kyber768.encaps(kem_pk)
            ct, ss = enc.ciphertext, enc.shared_secret
        flags2 = (flags & FLAG_PQ) | (FLAG_PQSIG if self._pq_id is not None else 0)
        body = _H2.pack(MAGIC, T2, flags2, public_bytes(eph)) + _lp(ct) + _lp(self._cert)
        th = hashlib.sha256(PROTO + m1 + body).digest()
        dh = eph.exchange(X25519PublicKey.from_public_bytes(eph_d))
        keys, kc_g, kc_d = _schedule(dh + ss, th, flags)
        m2_msg = PROTO + b"M2" + th
        m2 = body + self._id.sign(m2_msg) + _mac(kc_g, b"M2", th) + _pq_sign(self._pq_id, m2_msg)
        offset = self._clock() // 1000 - ts
        self._state = (keys, kc_d, th, drone_pub, drone_pq, pq, offset, flags & FLAG_PQSIG)
        self._m1_hash, self._m2 = h, m2
        return m2

    def process_message3(self, m3: bytes) -> HandshakeResult:
        if self._state is None:
            raise HandshakeError("M1 alınmadan M3 geldi")
        keys, kc_d, th, drone_pub, drone_pq, pq, offset, pqsig = self._state
        if len(m3) < _H3.size + SIG_LEN + MAC_LEN or m3[:3] != _H3.pack(MAGIC, T3):
            raise HandshakeError("M3 biçimi hatalı")
        sig, mac = m3[3:3 + SIG_LEN], m3[3 + SIG_LEN:3 + SIG_LEN + MAC_LEN]
        if not hmac.compare_digest(mac, _mac(kc_d, b"M3", th)):
            raise HandshakeError("İHA anahtar onayı (MAC) geçersiz")
        _verify_sig(drone_pub, sig, PROTO + b"M3" + th, "İHA")
        _check_pq_sig(drone_pq, pqsig, m3[3 + SIG_LEN + MAC_LEN:], PROTO + b"M3" + th, "İHA")
        return HandshakeResult(keys, drone_pub, drone_pq, pq, offset, th)


def message_type(msg: bytes) -> int | None:
    return msg[2] if len(msg) >= 3 and msg[:2] == MAGIC else None


def local_handshake(drone_id, gcs_id, pq: bool = True, drone_cert=b"", gcs_cert=b"",
                    drone_trust=None, gcs_trust=None, drone_pq_id=None, gcs_pq_id=None):
    """Bellek içi tam el sıkışma (demo/test için). (iha_sonucu, yki_sonucu) döndürür.
    drone_pq_id / gcs_pq_id: ML-DSA-65 gizli anahtarları (hibrit kimlik imzası)."""
    from uavsec.crypto.pki import PinnedTrust
    drone_trust = drone_trust or PinnedTrust(
        gcs_id.public_key(), gcs_pq_id.public_key() if gcs_pq_id is not None else None)
    gcs_trust = gcs_trust or PinnedTrust(
        drone_id.public_key(), drone_pq_id.public_key() if drone_pq_id is not None else None)
    d = DroneHandshake(drone_id, drone_trust, drone_cert, pq=pq, pq_identity=drone_pq_id)
    g = GcsHandshake(gcs_id, gcs_trust, gcs_cert, require_pq=pq, pq_identity=gcs_pq_id)
    rd, m3 = d.process_message2(g.process_message1(d.message1()))
    rg = g.process_message3(m3)
    return rd, rg
