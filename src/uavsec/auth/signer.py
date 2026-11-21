"""GOP imzası: her N karede bir, şifreli paketlerin özet LİSTESİ Ed25519 ile imzalanır.

AEAD simetriktir: anahtarı bilen YKİ de sahte kare üretebilir. Ed25519 imzası ise
'bu görüntüyü GERÇEKTEN bu İHA üretti' (inkâr edilemezlik, adli delil) güvencesi verir.
Encrypt-then-sign: imza şifreli paket üzerindedir => çözmeden doğrulanabilir.

Neden tek bir kök özet değil de özet listesi?
  Kayıplı UDP'de tek kare kaybı, tek-kök tasarımında tüm GOP'u doğrulanamaz yapar
  (ölçüm: %1 datagram kaybında GOP'ların %100'ü başarısız). Listeyle, gelen kareler
  tek tek doğrulanır ("kısmi doğrulama"). Bedeli: GOP başına N*32 bayt (~%0.1 ek yük).
"""
import hashlib
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_HDR = struct.Struct("!QQ")  # first_seq, last_seq
DIGEST_LEN = 32
SIG_LEN = 64

OK, MISSING, INVALID = "ok", "missing", "invalid"


def signed_range(sig_payload: bytes) -> tuple[int, int]:
    """İmza yükünün kapsadığı (first_seq, last_seq) aralığı."""
    return _HDR.unpack_from(sig_payload)


class GopSigner:
    def __init__(self, identity: Ed25519PrivateKey, gop_size: int = 30):
        self._id = identity
        self._n = gop_size
        self._digests: list[bytes] = []
        self._first: int | None = None

    def add(self, seq: int, packet: bytes) -> bytes | None:
        """Paket ekler; GOP dolduğunda imza yükünü döndürür: first|last|özetler|imza."""
        if self._first is None:
            self._first = seq
        self._digests.append(hashlib.sha256(packet).digest())
        if len(self._digests) < self._n:
            return None
        return self.flush(seq)

    def flush(self, last_seq: int) -> bytes | None:
        """Akış sonunda varsa son, eksik dolmuş grubun imzasını üretir."""
        if self._first is None:
            return None
        msg = _HDR.pack(self._first, last_seq) + b"".join(self._digests)
        self._digests, self._first = [], None
        return msg + self._id.sign(msg)


class GopVerifier:
    def __init__(self, drone_identity: Ed25519PublicKey):
        self._pub = drone_identity
        self._digests: dict[int, bytes] = {}

    def add(self, seq: int, packet: bytes) -> None:
        self._digests[seq] = hashlib.sha256(packet).digest()

    def verify(self, sig_payload: bytes) -> tuple[str, list[int], list[int], list[int]]:
        """(durum, eksik_seq'ler, eşleşen_seq'ler, uyuşmayan_seq'ler).

        durum: OK (hepsi geldi ve eşleşti), MISSING (gelenler eşleşti, bazıları yok),
               INVALID (imza geçersiz VEYA en az bir kare imzalanan özetle uyuşmuyor).
        İmza geçerliyse her kare tek tek sınıflandırılır: uyuşmayan (sahte) kareler ayıklanıp
        geri kalan meşru kareler yine kullanılabilir. İmza geçersizse hiçbir kare eşleşmiş sayılmaz.
        Video paketlerinin seq'leri GOP içinde ardışıktır (imza paketi GOP'tan sonra gelir).
        """
        msg, sig = sig_payload[:-SIG_LEN], sig_payload[-SIG_LEN:]
        try:
            self._pub.verify(sig, msg)
        except InvalidSignature:
            return INVALID, [], [], []
        first, last = _HDR.unpack_from(msg)
        body = msg[_HDR.size:]
        if len(body) != (last - first + 1) * DIGEST_LEN:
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
