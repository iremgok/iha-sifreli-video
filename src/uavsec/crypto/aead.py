"""Kare başına AEAD şifreleme (AES-256-GCM veya ChaCha20-Poly1305).

- Gizlilik + bütünlük + kaynak doğrulama (simetrik) tek adımda.
- Nonce = salt(4) || seq(8). seq asla tekrar etmediği sürece nonce tekrarı olmaz.
  (GCM'de nonce tekrarı felakettir: anahtar akışı ve kimlik doğrulama anahtarı sızar.)

İki mod:
  Tam      : hdr | AEAD(kare) | etiket                     (varsayılan)
  Seçici   : hdr | indeks | gövde | etiket                 (FLAG_PARTIAL)
             indeks = n(2) + n × (ofset(4), uzunluk(4))
             gövde  = kare ile aynı uzunlukta; indeksteki bölgeler şifreli metinle yer değiştirmiş,
                      gerisi açık. Yerinde şifreleme => format korunur (NAL başlıkları okunur kalır).
             AEAD: şifrelenen = bölgelerdeki baytlar, AAD = hdr + indeks + açık baytlar.
             Böylece açık kısımlar dahil HER BAYT doğrulanır; yalnız gizlilik seçicidir.
             Boş indeks => yalnız doğrulama (gizlilik yok), GMAC benzeri.
"""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from uavsec.crypto.keys import SessionKeys
from uavsec.transport.packet import FLAG_PARTIAL, HDR, Header

TAG_LEN = 16
_N = struct.Struct("!H")
_REG = struct.Struct("!II")

Regions = list[tuple[int, int]]


def _check(regions: Regions, size: int) -> None:
    end = 0
    for off, ln in regions:
        if off < end or ln <= 0 or off + ln > size:
            raise ValueError("geçersiz şifreleme bölgesi")
        end = off + ln


def _outside(data: bytes, regions: Regions) -> bytes:
    parts, pos = [], 0
    for off, ln in regions:
        parts.append(data[pos:off])
        pos = off + ln
    parts.append(data[pos:])
    return b"".join(parts)


def _inside(data: bytes, regions: Regions) -> bytes:
    return b"".join(data[o:o + n] for o, n in regions)


def _put(body: bytearray, regions: Regions, filler: bytes) -> None:
    pos = 0
    for off, ln in regions:
        body[off:off + ln] = filler[pos:pos + ln]
        pos += ln


ALGORITHMS = {  # ad: anahtar uzunluğu (bit)
    "aes-gcm": 256,        # geriye uyumlu ad = AES-256-GCM
    "aes-256-gcm": 256,
    "aes-128-gcm": 128,
    "chacha20": 256,       # ChaCha20-Poly1305
}


class FrameCipher:
    def __init__(self, keys: SessionKeys, alg: str = "aes-gcm"):
        """aes-128-gcm: HKDF çıktısının ilk 16 baytı kullanılır. HKDF çıktısının her bitinin
        bağımsız ve düzgün dağılımlı olması sayesinde bu kesme güvenlidir."""
        if alg in ("aes-gcm", "aes-256-gcm"):
            self._aead = AESGCM(keys.enc_key)
        elif alg == "aes-128-gcm":
            self._aead = AESGCM(keys.enc_key[:16])
        elif alg == "chacha20":
            self._aead = ChaCha20Poly1305(keys.enc_key)
        else:
            raise ValueError(alg)
        self._salt = keys.nonce_salt
        self._sid = keys.session_id

    def _nonce(self, seq: int) -> bytes:
        return self._salt + seq.to_bytes(8, "big")

    def seal(self, seq: int, ts_us: int, flags: int, plaintext: bytes,
             regions: Regions | None = None) -> bytes:
        """regions=None: tamamı şifreli. regions=[...]: yalnız o bölgeler şifreli (sıralı, çakışmasız)."""
        if regions is None:
            hdr = Header(flags, self._sid, seq, ts_us, len(plaintext) + TAG_LEN).pack()
            return hdr + self._aead.encrypt(self._nonce(seq), plaintext, hdr)
        _check(regions, len(plaintext))
        index = _N.pack(len(regions)) + b"".join(_REG.pack(o, n) for o, n in regions)
        hdr = Header(flags | FLAG_PARTIAL, self._sid, seq, ts_us,
                     len(index) + len(plaintext) + TAG_LEN).pack()
        ct_tag = self._aead.encrypt(self._nonce(seq), _inside(plaintext, regions),
                                    hdr + index + _outside(plaintext, regions))
        body = bytearray(plaintext)
        _put(body, regions, ct_tag[:-TAG_LEN])
        return hdr + index + bytes(body) + ct_tag[-TAG_LEN:]

    def open(self, packet: bytes) -> tuple[Header, bytes]:
        """Değiştirilmiş pakette cryptography.exceptions.InvalidTag fırlatır."""
        hdr_bytes = packet[:HDR.size]
        h = Header.unpack(hdr_bytes)
        if h.session_id != self._sid:
            raise ValueError("yanlış oturum")
        if h.payload_len != len(packet) - HDR.size:
            raise ValueError("uzunluk uyuşmazlığı")
        if not h.flags & FLAG_PARTIAL:
            return h, self._aead.decrypt(self._nonce(h.seq), packet[HDR.size:], hdr_bytes)
        regions, index, body, tag = parse_partial(packet)
        secret = self._aead.decrypt(self._nonce(h.seq), _inside(body, regions) + tag,
                                    hdr_bytes + index + _outside(body, regions))
        out = bytearray(body)
        _put(out, regions, secret)
        return h, bytes(out)


def parse_partial(packet: bytes) -> tuple[Regions, bytes, bytes, bytes]:
    """Seçici paketi (bölgeler, indeks, gövde, etiket) olarak ayrıştırır.
    Anahtar gerektirmez: saldırgan da bunu yapabilir (açık kısımları görür)."""
    p = packet[HDR.size:]
    if len(p) < _N.size + TAG_LEN:
        raise ValueError("seçici paket çok kısa")
    (n,) = _N.unpack_from(p)
    ilen = _N.size + n * _REG.size
    if len(p) < ilen + TAG_LEN:
        raise ValueError("seçici paket çok kısa")
    regions = [_REG.unpack_from(p, _N.size + i * _REG.size) for i in range(n)]
    body = p[ilen:-TAG_LEN]
    _check(regions, len(body))
    return regions, p[:ilen], body, p[-TAG_LEN:]
