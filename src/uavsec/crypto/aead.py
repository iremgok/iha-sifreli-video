"""Kare başına AEAD şifreleme (AES-256-GCM veya ChaCha20-Poly1305).

- Gizlilik + bütünlük + kaynak doğrulama (simetrik) tek adımda.
- Nonce = salt(4) || seq(8). seq asla tekrar etmediği sürece nonce tekrarı olmaz.
  (GCM'de nonce tekrarı felakettir: anahtar akışı ve kimlik doğrulama anahtarı sızar.)
"""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from uavsec.crypto.keys import SessionKeys
from uavsec.transport.packet import HDR, Header

TAG_LEN = 16


class FrameCipher:
    def __init__(self, keys: SessionKeys, alg: str = "aes-gcm"):
        if alg == "aes-gcm":
            self._aead = AESGCM(keys.enc_key)
        elif alg == "chacha20":
            self._aead = ChaCha20Poly1305(keys.enc_key)
        else:
            raise ValueError(alg)
        self._salt = keys.nonce_salt
        self._sid = keys.session_id

    def _nonce(self, seq: int) -> bytes:
        return self._salt + seq.to_bytes(8, "big")

    def seal(self, seq: int, ts_us: int, flags: int, plaintext: bytes) -> bytes:
        hdr = Header(flags, self._sid, seq, ts_us, len(plaintext) + TAG_LEN).pack()
        return hdr + self._aead.encrypt(self._nonce(seq), plaintext, hdr)

    def open(self, packet: bytes) -> tuple[Header, bytes]:
        """Değiştirilmiş pakette cryptography.exceptions.InvalidTag fırlatır."""
        hdr_bytes = packet[:HDR.size]
        h = Header.unpack(hdr_bytes)
        if h.session_id != self._sid:
            raise ValueError("yanlış oturum")
        if h.payload_len != len(packet) - HDR.size:
            raise ValueError("uzunluk uyuşmazlığı")
        return h, self._aead.decrypt(self._nonce(h.seq), packet[HDR.size:], hdr_bytes)
