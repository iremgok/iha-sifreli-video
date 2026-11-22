"""GOP imzası: her N pakette bir, paketlerin özet LİSTESİ İHA'nın kimlik anahtarıyla imzalanır.

AEAD simetriktir: anahtarı bilen YKİ de sahte kare üretebilir. İHA'nın imzası ise
'bu görüntüyü GERÇEKTEN bu İHA üretti' (inkâr edilemezlik, adli delil) güvencesi verir.

Kare özeti = SHA-256("uavsec-gop-v2" ‖ SHA-256(şifreli paket) ‖ SHA-256(düz metin))
  - Şifreli paket özeti: imza ÇÖZMEDEN doğrulanabilir (encrypt-then-sign).
  - Düz metin özeti (v2'de eklendi): AES-GCM "anahtar bağlayıcı" değildir (invisible salamanders):
    kötü niyetli bir taraf aynı şifreli metni iki farklı anahtarla iki farklı içeriğe açtırabilir.
    İmza düz metni de bağladığı için adli incelemede "hangi içerik gerçekti?" sorusu tartışılamaz;
    üçüncü taraf, düz metnin özetini imzayla doğrudan karşılaştırabilir.

İmza algoritmaları (yük içindeki alg baytı ile belirtilir ve imzanın kapsamındadır):
  0 = Ed25519                       (64 B)
  1 = Ed25519 + ML-DSA-65 hibrit    (64 + 3309 B; NIST FIPS 204). Uzun süre saklanacak adli imzalar
      için: ileride kuantum bilgisayar Ed25519'u kırsa bile ML-DSA imzası geçerli kalır.
  Doğrulayıcıya İHA'nın ML-DSA açık anahtarı verilmişse hibrit imza ZORUNLUDUR (düşürme engellenir).

Neden tek bir kök özet değil de özet listesi?
  Kayıplı UDP'de tek kare kaybı, tek-kök tasarımında tüm GOP'u doğrulanamaz yapar
  (ölçüm: %1 datagram kaybında GOP'ların %100'ü başarısız). Listeyle, gelen kareler
  tek tek doğrulanır ("kısmi doğrulama"). Bedeli: GOP başına N*32 bayt (~%0.1 ek yük).
"""
from __future__ import annotations

import hashlib
import struct

from cryptography.exceptions import InvalidSignature

_HDR = struct.Struct("!QQB")  # first_seq, last_seq, alg
DIGEST_LEN = 32
SIG_LEN = 64                   # Ed25519
MLDSA65_SIG_LEN = 3309
ALG_ED25519, ALG_HYBRID = 0, 1
_PQ_CONTEXT = b"uavsec-gop"

OK, MISSING, INVALID = "ok", "missing", "invalid"


def frame_digest(packet: bytes, plaintext: bytes) -> bytes:
    return hashlib.sha256(b"uavsec-gop-v2" + hashlib.sha256(packet).digest()
                          + hashlib.sha256(plaintext).digest()).digest()


def signed_range(sig_payload: bytes) -> tuple[int, int]:
    """İmza yükünün kapsadığı (first_seq, last_seq) aralığı."""
    first, last, _ = _HDR.unpack_from(sig_payload)
    return first, last


class GopSigner:
    def __init__(self, identity, gop_size: int = 30, pq_identity=None):
        """identity: Ed25519 gizli anahtarı; pq_identity: isteğe bağlı ML-DSA-65 gizli anahtarı."""
        self._id = identity
        self._pq = pq_identity
        self._n = gop_size
        self._digests: list[bytes] = []
        self._first: int | None = None

    def add(self, seq: int, packet: bytes, plaintext: bytes) -> bytes | None:
        """Paket ekler; GOP dolduğunda imza yükünü döndürür: first|last|alg|özetler|imza(lar)."""
        if self._first is None:
            self._first = seq
        self._digests.append(frame_digest(packet, plaintext))
        if len(self._digests) < self._n:
            return None
        return self.flush(seq)

    def flush(self, last_seq: int) -> bytes | None:
        """Akış sonunda varsa son, eksik dolmuş grubun imzasını üretir."""
        if self._first is None:
            return None
        alg = ALG_HYBRID if self._pq is not None else ALG_ED25519
        msg = _HDR.pack(self._first, last_seq, alg) + b"".join(self._digests)
        self._digests, self._first = [], None
        out = msg + self._id.sign(msg)
        if self._pq is not None:
            out += self._pq.sign(msg, _PQ_CONTEXT)
        return out


class GopVerifier:
    def __init__(self, drone_identity, drone_pq_identity=None):
        self._pub = drone_identity
        self._pq = drone_pq_identity
        self._digests: dict[int, bytes] = {}

    def add(self, seq: int, packet: bytes, plaintext: bytes) -> None:
        self._digests[seq] = frame_digest(packet, plaintext)

    def _check_signature(self, sig_payload: bytes) -> bytes | None:
        """Geçerliyse imzalanan mesajı, değilse None döndürür."""
        if len(sig_payload) < _HDR.size + SIG_LEN:
            return None
        first, last, alg = _HDR.unpack_from(sig_payload)
        if alg == ALG_ED25519:
            if self._pq is not None:
                return None                                   # hibrit zorunlu: düşürme saldırısı
            msg, ed = sig_payload[:-SIG_LEN], sig_payload[-SIG_LEN:]
            pq_sig = None
        elif alg == ALG_HYBRID:
            if len(sig_payload) < _HDR.size + SIG_LEN + MLDSA65_SIG_LEN:
                return None
            msg = sig_payload[:-(SIG_LEN + MLDSA65_SIG_LEN)]
            ed = sig_payload[len(msg):len(msg) + SIG_LEN]
            pq_sig = sig_payload[len(msg) + SIG_LEN:]
        else:
            return None
        try:
            self._pub.verify(ed, msg)
            if pq_sig is not None and self._pq is not None:
                self._pq.verify(pq_sig, msg, _PQ_CONTEXT)
        except InvalidSignature:
            return None
        return msg

    def verify(self, sig_payload: bytes) -> tuple[str, list[int], list[int], list[int]]:
        """(durum, eksik_seq'ler, eşleşen_seq'ler, uyuşmayan_seq'ler).

        durum: OK (hepsi geldi ve eşleşti), MISSING (gelenler eşleşti, bazıları yok),
               INVALID (imza geçersiz VEYA en az bir kare imzalanan özetle uyuşmuyor).
        İmza geçerliyse her kare tek tek sınıflandırılır: uyuşmayan (sahte) kareler ayıklanıp
        geri kalan meşru kareler yine kullanılabilir. İmza geçersizse hiçbir kare eşleşmiş sayılmaz.
        """
        msg = self._check_signature(sig_payload)
        if msg is None:
            return INVALID, [], [], []
        first, last, _ = _HDR.unpack_from(msg)
        body = msg[_HDR.size:]
        if last < first or len(body) != (last - first + 1) * DIGEST_LEN:
            return INVALID, [], [], []
        missing, matched, bad = [], [], []
        for i, s in enumerate(range(first, last + 1)):
            have = self._digests.get(s)
            if have is None:
                missing.append(s)
            elif have == body[i * DIGEST_LEN:(i + 1) * DIGEST_LEN]:
                matched.append(s)
            else:
                bad.append(s)
        status = INVALID if bad else (MISSING if missing else OK)
        return status, missing, matched, bad

    def discard(self, first: int, last: int) -> None:
        """Sonuçlanan GOP'un özetlerini bellekten sil."""
        for s in range(first, last + 1):
            self._digests.pop(s, None)
