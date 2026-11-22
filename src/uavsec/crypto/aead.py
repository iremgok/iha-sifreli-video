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
from uavsec.transport.packet import FLAG_PADDED, FLAG_PARTIAL, HDR, Header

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


REKEY_BITS = 16          # her 2^16 pakette bir anahtar yenilenir (30 FPS'te ≈ 35 dk)
MAX_EPOCH_AHEAD = 2      # alıcı en fazla bu kadar ileri dönemin anahtarını (geçici olarak) türetir


def _make_aead(alg: str, key: bytes):
    if alg in ("aes-gcm", "aes-256-gcm"):
        return AESGCM(key)
    if alg == "aes-128-gcm":
        return AESGCM(key[:16])
    if alg == "chacha20":
        return ChaCha20Poly1305(key)
    raise ValueError(alg)


def _next_epoch_key(key: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"uavsec rekey").derive(key)


def _pad(data: bytes, block: int) -> bytes:
    """ISO/IEC 7816-4 dolgusu: 0x80 ve ardından sıfırlar, toplam uzunluk block'un katı olur."""
    return data + b"\x80" + b"\x00" * ((-len(data) - 1) % block)


def _unpad(data: bytes) -> bytes:
    stripped = data.rstrip(b"\x00")
    if not stripped.endswith(b"\x80"):
        raise ValueError("dolgu hatalı")
    return stripped[:-1]


class FrameCipher:
    """Paket mühürleme / açma.

    Oturum içi anahtar yenileme (rekey): anahtar dönemi = seq >> rekey_bits. Her yeni dönemin anahtarı
    öncekinden tek yönlü HKDF ile türetilir (k_{e+1} = HKDF(k_e)) ve eski anahtarlar bellekten silinir.
    Böylece (1) uzun görevlerde tek anahtarla şifrelenen veri miktarı sınırlanır, (2) oturum İÇİNDE ileri
    gizlilik sağlanır: o anki anahtar ele geçse bile önceki dönemlerin paketleri çözülemez.
    Dönem başlıkta taşınmaz; doğrulanmış seq'ten türetilir. Alıcı sırasız paketler için bir önceki
    dönemin anahtarını saklar; ileri dönemi yalnız AEAD doğrulaması başarılı olursa kalıcılaştırır.
    rekey_bits=None anahtar yenilemeyi kapatır.
    """

    def __init__(self, keys: SessionKeys, alg: str = "aes-gcm", rekey_bits: int | None = REKEY_BITS):
        """aes-128-gcm: HKDF çıktısının ilk 16 baytı kullanılır. HKDF çıktısının her bitinin
        bağımsız ve düzgün dağılımlı olması sayesinde bu kesme güvenlidir."""
        _make_aead(alg, keys.enc_key)                       # algoritma adını erkenden doğrula
        self._alg = alg
        self._rekey_bits = rekey_bits
        self._salt = keys.nonce_salt
        self._sid = keys.session_id
        self.epoch = 0
        self._keys = {0: keys.enc_key}
        self._aeads = {0: _make_aead(alg, keys.enc_key)}

    def _nonce(self, seq: int) -> bytes:
        return self._salt + seq.to_bytes(8, "big")

    def _epoch_of(self, seq: int) -> int:
        return seq >> self._rekey_bits if self._rekey_bits else 0

    def _aead_for(self, epoch: int):
        """(aead, kalıcılaştırılacak_yeni_anahtarlar). Silinmiş/çok ileri dönemde ValueError."""
        if epoch in self._aeads:
            return self._aeads[epoch], {}
        if epoch < min(self._keys):
            raise ValueError("anahtar dönemi süresi dolmuş (anahtar silindi)")
        if epoch > self.epoch + MAX_EPOCH_AHEAD:
            raise ValueError("anahtar dönemi çok ileride")
        e = max(self._keys)
        k = self._keys[e]
        new = {}
        while e < epoch:
            k = _next_epoch_key(k)
            e += 1
            new[e] = k
        return _make_aead(self._alg, k), new

    def _commit(self, epoch: int, new: dict, aead) -> None:
        if new:
            self._keys.update(new)
            self._aeads[epoch] = aead
        if epoch > self.epoch:
            self.epoch = epoch
            for old in [x for x in self._keys if x < epoch - 1]:   # eski anahtarları sil
                del self._keys[old]
                self._aeads.pop(old, None)

    def seal(self, seq: int, ts_us: int, flags: int, plaintext: bytes,
             regions: Regions | None = None, pad_to: int | None = None) -> bytes:
        """regions=None: tamamı şifreli. regions=[...]: yalnız o bölgeler şifreli (sıralı, çakışmasız).
        pad_to: düz metni bu boyutun katına dolgula (yalnız tam şifrelemede; trafik analizine karşı)."""
        epoch = self._epoch_of(seq)
        aead, new = self._aead_for(epoch)
        self._commit(epoch, new, aead)
        if regions is None:
            if pad_to:
                plaintext, flags = _pad(plaintext, pad_to), flags | FLAG_PADDED
            hdr = Header(flags, self._sid, seq, ts_us, len(plaintext) + TAG_LEN).pack()
            return hdr + aead.encrypt(self._nonce(seq), plaintext, hdr)
        if pad_to:
            raise ValueError("dolgu yalnız tam şifrelemede kullanılabilir")
        _check(regions, len(plaintext))
        index = _N.pack(len(regions)) + b"".join(_REG.pack(o, n) for o, n in regions)
        hdr = Header(flags | FLAG_PARTIAL, self._sid, seq, ts_us,
                     len(index) + len(plaintext) + TAG_LEN).pack()
        ct_tag = aead.encrypt(self._nonce(seq), _inside(plaintext, regions),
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
        epoch = self._epoch_of(h.seq)
        aead, new = self._aead_for(epoch)
        if not h.flags & FLAG_PARTIAL:
            pt = aead.decrypt(self._nonce(h.seq), packet[HDR.size:], hdr_bytes)
            self._commit(epoch, new, aead)                  # yalnız doğrulama başarılıysa
            return h, (_unpad(pt) if h.flags & FLAG_PADDED else pt)
        if h.flags & FLAG_PADDED:
            raise ValueError("seçici pakette dolgu bayrağı olamaz")
        regions, index, body, tag = parse_partial(packet)
        secret = aead.decrypt(self._nonce(h.seq), _inside(body, regions) + tag,
                              hdr_bytes + index + _outside(body, regions))
        self._commit(epoch, new, aead)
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
