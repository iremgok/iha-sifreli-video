"""Gönderici (İHA) ve alıcı (Yer Kontrol İstasyonu) uç noktaları.

Taşıma katmanından bağımsızdır: Sender bayt paketleri üretir, Receiver tüketir.
Bellek içi kanal (scripts/demo.py) veya UDP (transport/udp.py) ile kullanılır.
"""
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag

from uavsec.auth.replay import ReplayWindow
from uavsec.auth.signer import INVALID, MISSING, OK, GopSigner, GopVerifier, signed_range
from uavsec.crypto.aead import REKEY_BITS, FrameCipher
from uavsec.crypto.selective import POLICIES, regions_for
from uavsec.transport.packet import FLAG_BYE, FLAG_KEYFRAME, FLAG_META, FLAG_SIG, FLAG_VIDEO, Header

# İmza paketi, kapsadığı karelerden önce gelirse bu kadar seq boyunca bekletilir.
SIG_GRACE = 64
# Bir kare için bu kadar seq boyunca hiç imza paketi gelmezse alarm verilir
# (gözlenen GOP boyutunun iki katından küçük olamaz; bkz. Receiver._deadline).
SIG_DEADLINE = 64

DELIVERY_MODES = ("immediate", "verified")
# Tekrar penceresinin tepesinden bu kadar ileri seq'li paket (geçerli AEAD olsa bile) reddedilir; aynı
# yönde art arda RESYNC_RUN paket gelirse meşru bir kesinti sonrası yeniden senkron kabul edilir.
MAX_SEQ_JUMP = 1 << 15
RESYNC_RUN = 8


class Sender:
    """encrypt: seçici şifreleme politikası (crypto/selective.py: all | key | slicehdr | none).
    Politika ne olursa olsun her bayt AEAD ile doğrulanır ve GOP imzasına girer."""

    def __init__(self, keys, identity, alg="aes-gcm", gop_size=30, encrypt="all",
                 pq_identity=None, pad_to: int | None = None, rekey_bits: int | None = REKEY_BITS):
        """pq_identity: ML-DSA-65 gizli anahtarı verilirse GOP imzası hibrit (Ed25519 + ML-DSA) olur.
        pad_to: tam şifrelenen kareleri bu boyutun katına dolgula (trafik analizini zorlaştırır).
        rekey_bits: her 2^rekey_bits pakette oturum içi anahtar yenileme (None: kapalı)."""
        if encrypt not in POLICIES:
            raise ValueError(encrypt)
        self.cipher = FrameCipher(keys, alg, rekey_bits)
        self.signer = GopSigner(identity, gop_size, pq_identity)
        self.encrypt = encrypt
        self.pad_to = pad_to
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
        pkt = self.cipher.seal(seq, ts, flags, frame_bytes, regions,
                               pad_to=self.pad_to if regions is None else None)
        return self._signed(seq, ts, pkt, frame_bytes)

    def send_metadata(self, data: bytes) -> list[bytes]:
        """Üst veri (ör. KLV telemetri: konum, zaman, yönelim) paketi. Şifrelenir ve video kareleriyle
        aynı GOP imzasına girer: konum/zaman bilgisinin delil değeri korunur."""
        ts = time.time_ns() // 1000
        seq = self._next()
        pkt = self.cipher.seal(seq, ts, FLAG_META, data)
        return self._signed(seq, ts, pkt, data)

    def _signed(self, seq: int, ts: int, pkt: bytes, plaintext: bytes) -> list[bytes]:
        out = [pkt]
        sig = self.signer.add(seq, pkt, plaintext)
        if sig is not None:
            out.append(self.cipher.seal(self._next(), ts, FLAG_SIG, sig))
        return out

    def flush(self) -> bytes | None:
        """Kapanıştan önce, varsa son kare grubunun şifreli imza paketini döndürür."""
        sig = self.signer.flush(self.seq - 1)
        if sig is None:
            return None
        return self.cipher.seal(self._next(), time.time_ns() // 1000, FLAG_SIG, sig)

    def bye(self) -> bytes:
        return self.cipher.seal(self._next(), time.time_ns() // 1000, FLAG_BYE, b"")


@dataclass
class Stats:
    frames_ok: int = 0       # AEAD'den geçen (bütünlüğü doğrulanmış) video kareleri
    rejected_tag: int = 0
    rejected_replay: int = 0
    rejected_format: int = 0
    gop_ok: int = 0          # GOP'un tüm kareleri geldi ve imzayla eşleşti
    gop_partial: int = 0     # bazı kareler kayıp; gelenlerin hepsi imzayla eşleşti
    gop_fail: int = 0        # imza geçersiz veya bir kare imzalananla uyuşmuyor (saldırı!)
    frames_signed: int = 0   # Ed25519 imzasıyla doğrulanmış kare sayısı
    frames_forged: int = 0   # AEAD'den geçtiği halde imzayla uyuşmayan kare (içeriden sahte)
    sig_alarms: int = 0      # "imza gelmedi" alarmı sayısı
    sig_alarms_selective: int = 0  # alarm sırasında başka paket kaybı yok: imzalar SEÇİCİ düşürülmüş
    frames_unsigned: int = 0  # süresi içinde hiçbir imzayla kapsanmayan kare
    frames_released: int = 0  # verified modda imza doğrulandıktan sonra teslim edilen kare
    frames_withheld: int = 0  # verified modda teslim EDİLMEYEN kare (sahte / imzasız / imza geçersiz)
    frames_stale: int = 0    # tazelik sınırını aşan (gecikmeli) kare / üst veri
    rejected_jump: int = 0   # tekrar penceresinden çok ileri seq (içeriden pencere kaydırma girişimi)
    meta_ok: int = 0         # AEAD'den geçen üst veri paketi
    events: list[str] = field(default_factory=list)


class Receiver:
    """Yer istasyonu alıcısı.

    delivery:
      "immediate"  Kare AEAD doğrulamasından geçer geçmez döndürülür (düşük gecikme, canlı izleme).
                   İçeriden sahte kare GOP imzası gelince TESPİT edilir ama o ana dek gösterilmiş olur.
      "verified"   Adli / kayıt modu. Kareler tamponlanır ve yalnızca kendi Ed25519 imzası doğrulanınca
                   pop_ready() ile teslim edilir. Sahte, imzasız veya imzası geçersiz kare hiç teslim
                   edilmez. Bedeli: ≈ 1 GOP (30 FPS'te ≈ 1 sn) ek gecikme.
    Her iki modda da imza gelmeyen kareler için alarm üretilir (stats.sig_alarms).
    """

    def __init__(self, keys, drone_identity_pub, alg="aes-gcm", window=1024,
                 delivery: str = "immediate", sig_deadline: int = SIG_DEADLINE,
                 drone_pq_pub=None, max_age_ms: float | None = None, clock_offset_us: int = 0,
                 max_seq_jump: int = MAX_SEQ_JUMP, rekey_bits: int | None = REKEY_BITS):
        """drone_pq_pub: İHA'nın ML-DSA-65 açık anahtarı verilirse hibrit GOP imzası zorunlu olur.
        max_age_ms: kare/üst veri bu kadar ms'den eski ise (gecikme saldırısı) teslim edilmez.
          Yaş = şimdi − (paket_zamanı + clock_offset_us); clock_offset_us el sıkışmada ölçülür
          (handshake.HandshakeResult.clock_offset_us), böylece ortak saat gerekmez: el sıkışma
          anındaki gecikmenin ÜZERİNE eklenen gecikme ölçülür."""
        if delivery not in DELIVERY_MODES:
            raise ValueError(delivery)
        self.cipher = FrameCipher(keys, alg, rekey_bits)
        self.verifier = GopVerifier(drone_identity_pub, drone_pq_pub)
        self.max_age_ms = max_age_ms
        self.clock_offset_us = clock_offset_us
        self.max_seq_jump = max_seq_jump
        self._jump_run: list[int] = []
        self._meta_ready: list[tuple[Header, bytes]] = []
        self.window = ReplayWindow(window)
        self.stats = Stats()
        self.delivery = delivery
        self.sig_deadline = sig_deadline
        self.closed = False
        self.last_header: Header | None = None
        self._pending: list[bytes] = []          # kareleri eksik olduğu için bekletilen imzalar
        self._unsigned: set[int] = set()         # henüz hiçbir imza paketinin kapsamadığı kareler
        self._covered: set[int] = set()          # bir imza paketinin kapsadığı seq'ler (sırasız geliş için)
        self._resolved: set[int] = set()         # GOP'u sonuçlanmış seq'ler (çok geç gelen kare tespiti)
        self._buffer: dict[int, tuple[Header, bytes]] = {}   # verified mod tamponu
        self._ready: list[tuple[Header, bytes]] = []
        self._gop_seen = 0
        self._alarm: list[int] | None = None     # süren alarm olayı: [ilk_seq, son_seq, kare_sayısı]
        self._alarm_seqs: set[int] = set()       # alarm olayındaki imzasız (ama gelmiş) seq'ler
        self._last_signed = -1                   # geçerli imzanın kapsadığı en yüksek seq

    # ------------------------------------------------------------------ alım
    def receive(self, packet: bytes) -> bytes | None:
        """immediate modda doğrulanmış kare baytlarını döndürür. verified modda her zaman None
        döner; teslim edilmeye hazır kareler pop_ready() ile alınır."""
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
        if not self._jump_ok(h.seq):
            return None
        if not self.window.accept(h.seq):          # AEAD'den SONRA
            self.stats.rejected_replay += 1
            self.stats.events.append(f"tekrar saldırısı: seq={h.seq}")
            return None
        if h.flags & FLAG_BYE:
            self.closed = True
            return None
        if h.flags & FLAG_SIG:
            first, last = signed_range(pt)
            self._gop_seen = max(self._gop_seen, last - first + 1)
            rng = set(range(first, last + 1))
            self._unsigned -= rng                    # artık bir imza bu kareleri kapsıyor
            self._covered |= rng
            if not self._check_sig(pt):
                self._pending.append(pt)
            self._check_deadline()
            return None
        meta = bool(h.flags & FLAG_META)
        if self.max_age_ms is not None and not self._fresh(h):
            return None
        if meta:
            self.stats.meta_ok += 1
        else:
            self.stats.frames_ok += 1
            self.last_header = h
        if h.seq in self._resolved:
            # GOP'u (bekleme süresi dolduğu için) sonuçlandıktan SONRA gelen kare: artık imzayla
            # doğrulanamaz. Canlı modda gösterilir, verified modda tutulur.
            self.stats.events.append(f"kare seq={h.seq} imza grubu kapandıktan sonra geldi (doğrulanamadı)")
            if self.delivery == "verified":
                self.stats.frames_withheld += 1
                return None
            if meta:
                self._meta_ready.append((h, pt))
                return None
            return pt
        self.verifier.add(h.seq, packet, pt)
        if h.seq not in self._covered:
            self._unsigned.add(h.seq)
        if self.delivery == "verified":
            self._buffer[h.seq] = (h, pt)
        if self._pending:
            self._pending = [p for p in self._pending if not self._check_sig(p)]
        self._check_deadline()
        self._prune()
        if self.delivery == "immediate":
            if meta:
                self._meta_ready.append((h, pt))
                return None
            return pt
        return None

    def _jump_ok(self, seq: int) -> bool:
        """İçeriden saldırganın (oturum anahtarlı) tekrar penceresini çok ileri itmesini sınırlar."""
        if self.window.top < 0 or seq <= self.window.top + self.max_seq_jump:
            self._jump_run = []
            return True
        if self._jump_run and seq > self._jump_run[-1]:
            self._jump_run.append(seq)
        else:
            self._jump_run = [seq]
        if len(self._jump_run) >= RESYNC_RUN:
            self.stats.events.append(f"büyük seq sıçraması {RESYNC_RUN} ardışık paketle doğrulandı, "
                                     f"yeniden senkron (seq {seq})")
            self._jump_run = []
            return True
        self.stats.rejected_jump += 1
        if self.stats.rejected_jump <= 3:
            self.stats.events.append(f"seq sıçraması reddedildi: {seq} (pencere tepesi {self.window.top})")
        return False

    def _fresh(self, h: Header) -> bool:
        age_ms = (time.time_ns() // 1000 - (h.ts_us + self.clock_offset_us)) / 1000
        if age_ms <= self.max_age_ms:
            return True
        self.stats.frames_stale += 1
        if self.stats.frames_stale <= 3:
            self.stats.events.append(f"GECİKMİŞ paket (seq {h.seq}, {age_ms:.0f} ms > {self.max_age_ms:.0f} ms):"
                                     " gecikme saldırısı veya ağ tıkanıklığı")
        return False

    def pop_meta(self) -> list[tuple[Header, bytes]]:
        """Üst veri paketleri (immediate: AEAD sonrası; verified: imza doğrulandıktan sonra)."""
        out, self._meta_ready = self._meta_ready, []
        return out

    def _prune(self) -> None:
        """Takip kümelerini tekrar penceresiyle sınırlı tut (bellek). Pencere dışındaki seq'ler
        zaten tekrar penceresince reddedilir."""
        if len(self._covered) + len(self._resolved) > 4 * self.window.size:
            low = self.window.top - self.window.size
            self._covered = {s for s in self._covered if s > low}
            self._resolved = {s for s in self._resolved if s > low}

    def pop_ready(self) -> list[tuple[Header, bytes]]:
        """verified modda imzası doğrulanmış kareler (seq sırasıyla). immediate modda boş."""
        out, self._ready = self._ready, []
        return out

    def flush(self) -> None:
        """Akış bittiğinde bekleyen imzaları sonuçlandırır, imzasız kalan kareler için alarm verir."""
        for p in self._pending:
            self._check_sig(p, final=True)
        self._pending = []
        self._check_deadline(final=True)
        self._end_alarm("akış bitti, alarm sürüyordu")

    # ------------------------------------------------------------ iç işler
    def _deadline(self) -> int:
        return max(self.sig_deadline, 2 * self._gop_seen + 2)

    def _check_deadline(self, final: bool = False) -> None:
        """Süresi içinde hiçbir imza paketinin kapsamadığı kareler için alarm.
        Alarm olay bazlıdır: ilk imzasız karede bir kez başlar, sonraki imzasız kareler aynı olaya
        eklenir; geçerli bir imza gelince olay kapanır (operatörü alarm yağmuruna boğmamak için)."""
        if not self._unsigned:
            return
        limit = self.window.top - self._deadline()
        expired = [s for s in self._unsigned if final or s < limit]
        if not expired:
            return
        # Daha yeni bir GOP zaten imzalıysa, ondan eski imzasız karelerin imzası artık gelmeyecek:
        # hepsini aynı alarm olayına topla (olay parçalanmasın).
        expired = sorted(set(expired) | {s for s in self._unsigned if s < self._last_signed})
        self._unsigned -= set(expired)
        self.stats.frames_unsigned += len(expired)
        if self._alarm is None:
            self._alarm = [expired[0], expired[-1], 0]
            self.stats.sig_alarms += 1
            self.stats.events.append(
                f"ALARM: seq {expired[0]}'dan itibaren imza gelmiyor; kaynak doğrulanamıyor "
                "(imza paketleri silinmiş/kaybolmuş olabilir)")
        self._alarm[1] = expired[-1]
        self._alarm[2] += len(expired)
        self._alarm_seqs |= set(expired)
        self._withhold(expired, "imzasız")
        for s in expired:
            self.verifier.discard(s, s)

    def _end_alarm(self, why: str) -> None:
        if self._alarm is not None:
            a, b, n = self._alarm
            self.stats.events.append(f"ALARM kapandı ({why}): seq {a}–{b} arasında {n} kare imzasız; "
                                     + self._classify_alarm(a, b))
            self._alarm = None
            self._alarm_seqs = set()

    def _classify_alarm(self, a: int, b: int) -> str:
        """Kayıp mı saldırı mı? Alarm aralığında GELMEYEN seq'lere bakılır. İmza paketleri her GOP
        sonunda tek bir seq kaplar; yalnız onlar silinmişse eksik seq'ler düzenli aralıklıdır
        (her GOP'ta tam bir tane) ve başka kayıp yoktur: seçici düşürme (saldırı) şüphesi yüksektir.
        Düzensiz / fazladan eksikler kanal kaybına işaret eder. Bu bir sezgiseldir, kanıt değildir:
        saldırgan veri paketlerini de düşürerek kanal kaybı gibi görünebilir."""
        missing = [q for q in range(a, b + 1) if q not in self._alarm_seqs]
        gaps = {y - x for x, y in zip(missing, missing[1:])}
        if len(missing) <= 1 or (len(gaps) == 1 and min(gaps) >= 2):
            self.stats.sig_alarms_selective += 1
            return ("aralıkta başka paket kaybı YOK — imza paketleri seçici olarak düşürülmüş "
                    "(saldırı şüphesi yüksek)")
        return (f"aralıkta {len(missing)} seq eksik (≈ %{100 * len(missing) / (b - a + 1):.1f}) "
                "— kanal kaybı olabilir")

    def _withhold(self, seqs, reason: str) -> None:
        if self.delivery != "verified":
            return
        n = sum(1 for s in seqs if self._buffer.pop(s, None) is not None)
        self.stats.frames_withheld += n

    def _release(self, seqs) -> None:
        if self.delivery != "verified":
            return
        for s in sorted(seqs):
            item = self._buffer.pop(s, None)
            if item is None:
                continue
            if item[0].flags & FLAG_META:
                self._meta_ready.append(item)
            else:
                self._ready.append(item)
                self.stats.frames_released += 1

    def _check_sig(self, payload: bytes, final: bool = False) -> bool:
        """True: sonuçlandı. False: kareler eksik, (SIG_GRACE boyunca) beklemeye devam."""
        status, missing, matched, bad = self.verifier.verify(payload)
        first, last = signed_range(payload)
        if status == MISSING and not final and self.window.top - last <= SIG_GRACE:
            return False
        self.verifier.discard(first, last)
        self._resolved |= set(range(first, last + 1))
        self.stats.frames_signed += len(matched)
        self._release(matched)
        if matched:
            self._last_signed = max(self._last_signed, max(matched))
            if self._alarm is not None and self._last_signed > self._alarm[1]:
                self._end_alarm("geçerli imza yeniden alındı")
        if status == OK:
            self.stats.gop_ok += 1
        elif status == MISSING:
            self.stats.gop_partial += 1
            more = "..." if len(missing) > 5 else ""
            self.stats.events.append(
                f"GOP {first}-{last} kısmen doğrulandı: {len(matched)}/{last - first + 1} kare "
                f"(eksik seq: {missing[:5]}{more})")
        else:
            self.stats.gop_fail += 1
            if bad:
                self.stats.frames_forged += len(bad)
                shown = "gösterilmedi" if self.delivery == "verified" else "GÖSTERİLMİŞ OLABİLİR"
                self.stats.events.append(
                    f"GOP {first}-{last}: {len(bad)} kare İHA imzasıyla uyuşmuyor (sahte kare, "
                    f"seq {bad}) — {shown}")
                self._withhold(bad, "sahte")
            else:
                self.stats.events.append(f"GOP {first}-{last}: imza GEÇERSİZ (sahte imza paketi)")
                self._withhold(range(first, last + 1), "imza geçersiz")
        return True
