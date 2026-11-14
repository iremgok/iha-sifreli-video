"""Gönderici (İHA) ve alıcı (Yer Kontrol İstasyonu) uç noktaları.

Taşıma katmanından bağımsızdır: Sender bayt paketleri üretir, Receiver tüketir.
Bellek içi kanal (scripts/demo.py) veya UDP (transport/udp.py) ile kullanılır.
"""
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag

from uavsec.auth.replay import ReplayWindow
from uavsec.auth.signer import MISSING, OK, GopSigner, GopVerifier, signed_range
from uavsec.crypto.aead import FrameCipher
from uavsec.crypto.selective import POLICIES, regions_for
from uavsec.transport.packet import FLAG_BYE, FLAG_KEYFRAME, FLAG_SIG, FLAG_VIDEO, Header

# İmza paketi, kapsadığı karelerden önce gelirse bu kadar seq boyunca bekletilir.
SIG_GRACE = 64


class Sender:
    """encrypt: seçici şifreleme politikası (crypto/selective.py: all | key | slicehdr | none).
    Politika ne olursa olsun her bayt AEAD ile doğrulanır ve GOP imzasına girer."""

    def __init__(self, keys, identity, alg="aes-gcm", gop_size=30, encrypt="all"):
        if encrypt not in POLICIES:
            raise ValueError(encrypt)
        self.cipher = FrameCipher(keys, alg)
        self.signer = GopSigner(identity, gop_size)
        self.encrypt = encrypt
        self.seq = 0

    def _next(self) -> int:
        s = self.seq
        self.seq += 1
        return s

    def send_frame(self, frame_bytes: bytes, keyframe: bool = False,
                   regions: list[tuple[int, int]] | None | str = "policy") -> list[bytes]:
        """keyframe bayrağı başlıkta taşınır; başlık AAD olduğu için o da doğrulanır.
        regions: "policy" => self.encrypt politikası; aksi halde bu kare için açık bölge listesi
        (ör. selective.roi_slice_regions ile ROI şifreleme) ya da None (tamamı)."""
        ts = time.time_ns() // 1000
        seq = self._next()
        flags = FLAG_VIDEO | (FLAG_KEYFRAME if keyframe else 0)
        if isinstance(regions, str):
            regions = regions_for(self.encrypt, frame_bytes, keyframe)
        pkt = self.cipher.seal(seq, ts, flags, frame_bytes, regions)
        out = [pkt]
        sig = self.signer.add(seq, pkt)
        if sig is not None:
            out.append(self.cipher.seal(self._next(), ts, FLAG_SIG, sig))
        return out

    def bye(self) -> bytes:
        return self.cipher.seal(self._next(), time.time_ns() // 1000, FLAG_BYE, b"")


@dataclass
class Stats:
    frames_ok: int = 0
    rejected_tag: int = 0
    rejected_replay: int = 0
    rejected_format: int = 0
    gop_ok: int = 0          # GOP'un tüm kareleri geldi ve imzayla eşleşti
    gop_partial: int = 0     # bazı kareler kayıp; gelenlerin hepsi imzayla eşleşti
    gop_fail: int = 0        # imza geçersiz veya bir kare imzalananla uyuşmuyor (saldırı!)
    frames_signed: int = 0   # Ed25519 imzasıyla doğrulanmış kare sayısı
    events: list[str] = field(default_factory=list)


class Receiver:
    def __init__(self, keys, drone_identity_pub, alg="aes-gcm", window=1024):
        self.cipher = FrameCipher(keys, alg)
        self.verifier = GopVerifier(drone_identity_pub)
        self.window = ReplayWindow(window)
        self.stats = Stats()
        self.closed = False
        self.last_header: Header | None = None
        self._pending: list[bytes] = []

    def receive(self, packet: bytes) -> bytes | None:
        """Doğrulanmış kare baytlarını döndürür; reddedilen/kontrol paketlerinde None."""
        try:
            h, pt = self.cipher.open(packet)
        except InvalidTag:
            self.stats.rejected_tag += 1
            self.stats.events.append("AEAD etiketi geçersiz (değiştirilmiş paket)")
            return None
        except ValueError as e:
            self.stats.rejected_format += 1
            self.stats.events.append(f"format hatası: {e}")
            return None
        if not self.window.accept(h.seq):          # AEAD'den SONRA
            self.stats.rejected_replay += 1
            self.stats.events.append(f"tekrar saldırısı: seq={h.seq}")
            return None
        if h.flags & FLAG_BYE:
            self.closed = True
            return None
        if h.flags & FLAG_SIG:
            if not self._check_sig(pt):
                self._pending.append(pt)
            return None
        self.verifier.add(h.seq, packet)
        self.stats.frames_ok += 1
        self.last_header = h
        if self._pending:
            self._pending = [p for p in self._pending if not self._check_sig(p)]
        return pt

    def flush(self) -> None:
        """Akış bittiğinde hâlâ bekleyen imzaları sonuçlandır."""
        for p in self._pending:
            self._check_sig(p, final=True)
        self._pending = []

    def _check_sig(self, payload: bytes, final: bool = False) -> bool:
        """True: sonuçlandı. False: kareler eksik, (SIG_GRACE boyunca) beklemeye devam."""
        status, missing, matched = self.verifier.verify(payload)
        first, last = signed_range(payload)
        if status == MISSING and not final and self.window.top - last <= SIG_GRACE:
            return False
        self.verifier.discard(first, last)
        if status == OK:
            self.stats.gop_ok += 1
            self.stats.frames_signed += matched
        elif status == MISSING:
            self.stats.gop_partial += 1
            self.stats.frames_signed += matched
            more = "..." if len(missing) > 5 else ""
            self.stats.events.append(
                f"GOP {first}-{last} kısmen doğrulandı: {matched}/{last - first + 1} kare "
                f"(eksik seq: {missing[:5]}{more})")
        else:
            self.stats.gop_fail += 1
            self.stats.events.append(f"GOP {first}-{last}: imza/özet GEÇERSİZ (sahte veya değiştirilmiş)")
        return True
