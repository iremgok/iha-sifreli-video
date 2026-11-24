"""UDP taşıma katmanı: el sıkışma (v2), parçalama/birleştirme, parça MAC'i, FEC, gönderici ve alıcı.

Datagram türleri (ilk 2 bayt):
  HF  el sıkışma parçası : magic(2) msg_id(8) idx(2) count(2) + parça        (anahtar henüz yok)
  FR  veri parçası       : magic(2) msg_id(8) idx(2) count(2) + parça + MAC(16)
  FP  FEC parite parçası : magic(2) msg_id(8) blok(2) count(2) son_uz(2) + parite + MAC(16)

Tasarım kararları:
  - "Önce mühürle, sonra parçala": kare tek bir AEAD paketi olarak şifrelenir, sonra parçalanır.
  - Parça MAC'i (v2): her FR/FP datagramı, oturum anahtarından türetilen AYRI bir anahtarla
    (keys.subkey(...,"frag")) BLAKE2s-128 ile doğrulanır. Önceki sürümde parça başlıkları korumasızdı:
    saldırgan bir paket numarası için tek parçalık sahte datagram (n=1) yollayınca birleştirici o numarayı
    "tamamlandı" sayıp gerçek karenin bütün parçalarını atıyordu (kare başına 1 datagramla hizmet engelleme).
    Artık sahte parçalar birleştiriciye hiç girmez. Kaynak IP filtresi güvenlik değildir (UDP adresi taklit edilir).
  - Birleştirici girdileri (msg_id, parça_sayısı) ile anahtarlanır: yanlış parça sayılı bir parça (ör. MAC'siz
    el sıkışma parçaları) meşru mesajı zehirleyemez.
  - XOR-FEC (fec.py): her k veri parçasına 1 parite; bloktaki herhangi 1 kayıp kurtarılır.
"""
from __future__ import annotations

import hashlib
import hmac
import random
import socket
import struct
import time

import os

from uavsec.crypto.handshake import (COOKIE_LEN, T1, T1_COOKIE, T2, T3, T_COOKIE, DroneHandshake,
                                     GcsHandshake, HandshakeError, check_cookie, cookie_message,
                                     m1_with_cookie, make_cookie, message_type, split_m1_with_cookie)
from uavsec.crypto.keys import subkey
from uavsec.crypto.pki import PinnedTrust
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.fec import fec_decode_missing, fec_encode_block

FRAG = struct.Struct("!2sQHH")
FEC_HDR = struct.Struct("!2sQHHH")
FRAG_MAGIC, PARITY_MAGIC, HS_MAGIC = b"FR", b"FP", b"HF"
MAC_LEN = 16
MAX_DGRAM = 1400                      # Ethernet MTU (1500) - IP/UDP başlıkları için pay
CHUNK = MAX_DGRAM - FRAG.size - MAC_LEN
FRAG_OVERHEAD = FRAG.size + MAC_LEN   # veri datagramı başına başlık + MAC


def _mac(key: bytes, data: bytes) -> bytes:
    return hashlib.blake2s(data, key=key, digest_size=MAC_LEN).digest()


def _chunks(packet: bytes) -> list[bytes]:
    chunks = [packet[i:i + CHUNK] for i in range(0, len(packet), CHUNK)] or [b""]
    if len(chunks) > 0xFFFF:
        raise ValueError("paket çok büyük")
    return chunks


def fragment(msg_id: int, packet: bytes, mac_key: bytes | None = None, magic: bytes = FRAG_MAGIC) -> list[bytes]:
    chunks = _chunks(packet)
    n = len(chunks)
    out = []
    for i, c in enumerate(chunks):
        d = FRAG.pack(magic, msg_id, i, n) + c
        out.append(d + _mac(mac_key, d) if mac_key else d)
    return out


def parity_datagrams(msg_id: int, packet: bytes, k: int, mac_key: bytes | None = None) -> list[bytes]:
    """Her k veri parçalık blok için 1 XOR parite datagramı."""
    chunks = _chunks(packet)
    n = len(chunks)
    out = []
    for b in range(0, n, k):
        par = fec_encode_block(chunks[b:b + k])
        d = FEC_HDR.pack(PARITY_MAGIC, msg_id, b // k, n, len(chunks[-1])) + par
        out.append(d + _mac(mac_key, d) if mac_key else d)
    return out


class Reassembler:
    """Parçaları birleştirir. Bellek sınırlı (max_pending) ve zaman aşımlı (DoS'a karşı).

    mac_key verilirse MAC'i tutmayan datagramlar sessizce atılır (bad_mac sayacı).
    Tekrar kopyası (koruma): kopyalar AYNI msg_id'yi taşır; hangi kopyadan gelirse gelsin her parça
    indeksinden biri yeterlidir; paket tamamlanınca o msg_id'nin geç gelen kopyaları atılır.
    FEC: FP datagramları blok paritesini taşır; bloktaki tek eksik parça kurtarılır (fec_recovered).
    """

    def __init__(self, timeout: float = 1.0, max_pending: int = 64, remember: int = 4096,
                 mac_key: bytes | None = None, magic: bytes = FRAG_MAGIC, fec_k: int = 4):
        self.timeout = timeout
        self.max_pending = max_pending
        self.mac_key = mac_key
        self.magic = magic
        self.fec_k = fec_k
        self._buf: dict[tuple[int, int], list] = {}     # (mid, n) -> [parçalar, zaman, pariteler]
        self._done: dict[int, None] = {}
        self._remember = remember
        self.completed = 0
        self.expired = 0
        self.duplicates = 0
        self.bad_mac = 0
        self.fec_recovered = 0

    def _mark_done(self, mid: int) -> None:
        self._done[mid] = None
        if len(self._done) > self._remember:
            del self._done[next(iter(self._done))]

    def _entry(self, key, now):
        e = self._buf.get(key)
        if e is None:
            if len(self._buf) >= self.max_pending:
                oldest = min(self._buf, key=lambda k: self._buf[k][1])
                del self._buf[oldest]
                self.expired += 1
            e = self._buf[key] = [{}, now, {}]
        return e

    def feed(self, dgram: bytes) -> bytes | None:
        if self.mac_key:
            if len(dgram) < MAC_LEN or not hmac.compare_digest(dgram[-MAC_LEN:], _mac(self.mac_key, dgram[:-MAC_LEN])):
                self.bad_mac += 1
                return None
            dgram = dgram[:-MAC_LEN]
        magic = dgram[:2]
        now = time.monotonic()
        self._gc(now)
        if magic == self.magic:
            if len(dgram) < FRAG.size:
                return None
            _, mid, idx, n = FRAG.unpack_from(dgram)
            if n == 0 or idx >= n:
                return None
            if mid in self._done:
                self.duplicates += 1
                return None
            e = self._entry((mid, n), now)
            e[0][idx] = dgram[FRAG.size:]
        elif magic == PARITY_MAGIC and self.magic == FRAG_MAGIC:
            if len(dgram) < FEC_HDR.size:
                return None
            _, mid, block, n, last_len = FEC_HDR.unpack_from(dgram)
            if n == 0 or block * self.fec_k >= n or last_len > CHUNK:
                return None
            if mid in self._done:
                self.duplicates += 1
                return None
            e = self._entry((mid, n), now)
            e[2][block] = (dgram[FEC_HDR.size:], last_len)
        else:
            return None
        return self._try_complete(mid, n, e)

    def _try_complete(self, mid: int, n: int, e) -> bytes | None:
        chunks, _, parities = e
        for block, (par, last_len) in parities.items():
            idxs = range(block * self.fec_k, min(n, (block + 1) * self.fec_k))
            missing = [i for i in idxs if i not in chunks]
            if len(missing) == 1:
                i = missing[0]
                ln = last_len if i == n - 1 else CHUNK
                chunks[i] = fec_decode_missing([chunks[j] for j in idxs if j != i], par, ln)
                self.fec_recovered += 1
        if len(chunks) < n:
            return None
        del self._buf[(mid, n)]
        self._mark_done(mid)
        self.completed += 1
        return b"".join(chunks[i] for i in range(n))

    def _gc(self, now: float) -> None:
        old = [k for k, e in self._buf.items() if now - e[1] > self.timeout]
        for k in old:
            del self._buf[k]
        self.expired += len(old)


class LossChannel:
    """Kayıplı kanal benzetimi. bernoulli: her datagram bağımsız p olasılıkla kaybolur.
    gilbert: Gilbert–Elliott öbek kayıp modeli; ortalama kayıp p, ortalama öbek uzunluğu `burst` datagram
    (iyi→kötü olasılığı p/(L(1−p)), kötü→iyi 1/L; kötü durumda datagram kaybolur). Telsiz kayıpları
    genellikle öbek halindedir; FEC ve art arda kopyalar bu durumda daha kötü performans gösterir."""

    def __init__(self, p: float = 0.0, model: str = "bernoulli", burst: float = 4.0, seed: int | None = None):
        if model not in ("bernoulli", "gilbert"):
            raise ValueError(model)
        self.p, self.model, self.burst = p, model, max(burst, 1.0)
        self._rng = random.Random(seed)
        self._bad = False

    def drop(self) -> bool:
        if self.p <= 0:
            return False
        if self.model == "bernoulli":
            return self._rng.random() < self.p
        if self._bad:
            self._bad = self._rng.random() >= 1 / self.burst
        else:
            self._bad = self._rng.random() < self.p / (self.burst * (1 - self.p))
        return self._bad


PROTECT = {
    # ad: (P-kare kopyası, I-kare kopyası, imza paketi kopyası, FEC k (0 = yok))
    "none": (1, 1, 1, 0),
    "key": (1, 2, 2, 0),     # yalnız I-kareler ve GOP imzası iki kez (≈ +%10 bant genişliği, H.264)
    "all": (2, 2, 2, 0),     # her şey iki kez (2x bant genişliği)
    "fec": (1, 1, 1, 4),     # her 4 parçaya 1 XOR parite (+%25), imza paketi doğal olarak ×2
}


def _as_trust(x):
    return x if hasattr(x, "check") else PinnedTrust(x)


class UdpSender:
    """İHA tarafı.

    trust: pki.PinnedTrust / pki.CaTrust ya da (geriye uyum) YKİ'nin Ed25519 açık anahtarı.
    protect: kopya/FEC politikası (bkz. PROTECT). interleave=True: kopyalar bir sonraki paketin
    ardından gönderilir (öbek kayıplara karşı zamana yayma).
    pq: ML-KEM-768 hibrit el sıkışma (varsayılan açık). pq_identity: ML-DSA-65 gizli anahtarı verilirse
    hem el sıkışma kimlik imzaları (M1/M3) hem GOP imzaları hibrit (Ed25519 + ML-DSA-65) olur.
    """

    def __init__(self, addr, identity, trust, alg="aes-gcm", gop_size=30,
                 loss: float = 0.0, seed: int | None = None, protect: str = "none",
                 encrypt: str = "all", cert: bytes = b"", pq: bool = True, pq_identity=None,
                 pad_to: int | None = None, loss_model: str = "bernoulli", burst: float = 4.0,
                 interleave: bool = False, rekey_bits: int | None = 16):
        self.p_copies, self.key_copies, self.sig_copies, self.fec_k = PROTECT[protect]
        self._encrypt = encrypt
        self.addr = addr
        self._id = identity
        self._trust = _as_trust(trust)
        self._cert = cert
        self._pq = pq
        self._pq_identity = pq_identity
        self._pad_to = pad_to
        self._rekey_bits = rekey_bits
        self._alg = alg
        self._gop = gop_size
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        self.channel = LossChannel(loss, loss_model, burst, seed)
        self.interleave = interleave
        self._delayed: list[bytes] = []
        self._mid = 0
        self.tx: Sender | None = None
        self.result = None
        self._frag_key = None
        self.datagrams = 0
        self.dropped = 0
        self.bytes_sent = 0
        self.frame_seqs: list[int] = []        # her video karesinin seq numarası (analiz için)

    def handshake(self, retries: int = 20, interval: float = 0.5):
        hs = DroneHandshake(self._id, self._trust, self._cert, pq=self._pq, pq_identity=self._pq_identity)
        m1 = fragment(0, hs.message1(), magic=HS_MAGIC)   # yeniden gönderimlerde AYNI M1
        cookie_mid = 100
        reasm = Reassembler(magic=HS_MAGIC)
        self.sock.settimeout(interval)
        for _ in range(retries):
            for d in m1:
                self.sock.sendto(d, self.addr)
            deadline = time.monotonic() + interval
            while time.monotonic() < deadline:
                try:
                    data, _ = self.sock.recvfrom(65535)
                except (TimeoutError, ConnectionResetError):   # Windows: ICMP port unreachable
                    break
                msg = reasm.feed(data)
                if msg is None:
                    continue
                if message_type(msg) == T_COOKIE and len(msg) == 3 + COOKIE_LEN:
                    # YKİ adres kanıtı istiyor: çerezi M1'e ekleyip hemen yeniden gönder
                    cookie_mid += 1
                    m1 = fragment(cookie_mid, m1_with_cookie(msg[3:], hs.message1()), magic=HS_MAGIC)
                    for d in m1:
                        self.sock.sendto(d, self.addr)
                    continue
                if message_type(msg) != T2:
                    continue
                self.result, m3 = hs.process_message2(msg)      # MITM / sertifika -> HandshakeError
                for copy in range(3):                            # M3 kaybolmasın diye 3 kopya
                    for d in fragment(1 + copy, m3, magic=HS_MAGIC):
                        self.sock.sendto(d, self.addr)
                keys = self.result.keys
                self._frag_key = subkey(keys, b"frag")
                self.tx = Sender(keys, self._id, self._alg, self._gop, self._encrypt,
                                 pq_identity=self._pq_identity, pad_to=self._pad_to,
                                 rekey_bits=self._rekey_bits)
                return self.result
        raise TimeoutError("yer istasyonu yanıt vermedi")

    def _send(self, dgram: bytes, lossy: bool = True) -> None:
        if lossy:
            self.datagrams += 1
            if self.channel.drop():
                self.dropped += 1
                return
        self.sock.sendto(dgram, self.addr)
        self.bytes_sent += len(dgram)

    def _emit(self, pkt: bytes, copies: int) -> None:
        dgrams = fragment(self._mid, pkt, self._frag_key)
        if self.fec_k:
            dgrams += parity_datagrams(self._mid, pkt, self.fec_k, self._frag_key)
        self._mid += 1
        delayed, self._delayed = self._delayed, []
        for d in dgrams:
            self._send(d)
        for d in delayed:                       # bir önceki paketin geciktirilmiş kopyaları
            self._send(d)
        extra = dgrams * (copies - 1)
        if self.interleave:
            self._delayed = extra
        else:
            for d in extra:
                self._send(d)

    def send_frame(self, frame_bytes: bytes, keyframe: bool = False) -> None:
        self.frame_seqs.append(self.tx.seq)
        for i, pkt in enumerate(self.tx.send_frame(frame_bytes, keyframe)):
            if i > 0:                              # kareden sonra gelen paket = GOP imzası
                self._emit(pkt, self.sig_copies)
            else:
                self._emit(pkt, self.key_copies if keyframe else self.p_copies)

    def send_metadata(self, data: bytes) -> None:
        for i, pkt in enumerate(self.tx.send_metadata(data)):
            self._emit(pkt, self.sig_copies if i > 0 else self.key_copies)

    def close(self) -> None:
        if self.tx is None:                    # el sıkışma hiç tamamlanmadı: gönderilecek oturum yok
            self.sock.close()
            return
        sig = self.tx.flush()
        if sig is not None:
            self._emit(sig, self.sig_copies)
        for d in self._delayed:
            self._send(d)
        self._delayed = []
        for _ in range(3):                     # BYE kaybolmasın diye 3 kez (her biri yeni seq)
            for d in fragment(self._mid, self.tx.bye(), self._frag_key):
                self._send(d, lossy=False)
            self._mid += 1
        self.sock.close()


class _TokenBucket:
    def __init__(self, rate: float, burst: int):
        self.rate, self.burst = rate, burst
        self.tokens, self.t = float(burst), time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class UdpReceiver:
    """Yer Kontrol İstasyonu tarafı.

    trust: pki.PinnedTrust / pki.CaTrust ya da (geriye uyum) İHA'nın Ed25519 açık anahtarı.
    delivery: "immediate" (canlı) veya "verified" (adli). require_pq: ML-KEM'siz el sıkışmayı reddet.
    max_age_ms: el sıkışmada ölçülen saat farkına göre gecikmiş kareleri teslim etme.
    hs_rate / hs_burst: saniyede işlenecek en fazla el sıkışma (imza doğrulama + ML-KEM) — sahte
    M1 seline karşı hız sınırı.
    cookie: True ise (varsayılan) ilk M1'e durumsuz bir çerezle yanıt verilir; pahalı iş ancak çerezi
    geri getiren (yani kaynak adresi gerçek olan) İHA için yapılır. pq_identity: YKİ'nin ML-DSA-65
    anahtarı (M2 kimlik imzası hibrit olur).
    """

    def __init__(self, identity, trust, port: int = 5600, host: str = "0.0.0.0", alg: str = "aes-gcm",
                 delivery: str = "immediate", cert: bytes = b"", require_pq: bool = True,
                 max_age_ms: float | None = None, hs_rate: float = 10.0, hs_burst: int = 20,
                 cookie: bool = True, pq_identity=None):
        self._id = identity
        self._pq_identity = pq_identity
        self._cookie_secret = os.urandom(32) if cookie else None
        self.cookies_sent = 0
        self._trust = _as_trust(trust)
        self._cert = cert
        self._require_pq = require_pq
        self._alg = alg
        self._delivery = delivery
        self._max_age_ms = max_age_ms
        self._bucket = _TokenBucket(hs_rate, hs_burst)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self.reasm: Reassembler | None = None
        self.rx: Receiver | None = None
        self.result = None
        self.peer = None
        self.rejected_handshakes = 0
        self.rate_limited = 0
        self.last_handshake_error = ""
        self.foreign_datagrams = 0
        self.latencies_ms: list[float] = []
        self.received_seqs: set[int] = set()   # uygulamaya teslim edilen video kareleri
        self.metadata: list[tuple[object, bytes]] = []
        self._early: list[bytes] = []          # M3'ten önce gelen veri datagramları

    def handshake(self, timeout: float = 60.0, on_reject=None):
        """on_reject(kaynak, hata_metni): reddedilen her el sıkışma için çağrılır (operatör günlüğü).
        Ret nedeni İHA'ya bildirilmez (saldırgana kehanet/ipucu vermemek için)."""
        self.sock.settimeout(0.5)
        deadline = time.monotonic() + timeout
        hs_reasm = Reassembler(magic=HS_MAGIC, max_pending=16)
        gcs = None
        pending_src = None
        while time.monotonic() < deadline:
            try:
                data, src = self.sock.recvfrom(65535)
            except (TimeoutError, ConnectionResetError):
                continue
            if data[:2] != HS_MAGIC:
                if src == pending_src and len(self._early) < 4096:
                    self._early.append(data)
                continue
            msg = hs_reasm.feed(data)
            if msg is None:
                continue
            typ = message_type(msg)
            try:
                if typ == T1 and self._cookie_secret is not None and not (gcs is not None and src == pending_src):
                    # Adres kanıtlanmadı: hiçbir durum tutmadan yalnız çerez yolla (tek HMAC maliyeti)
                    c = make_cookie(self._cookie_secret, src, msg)
                    self.cookies_sent += 1
                    for d in fragment(0xC0_0C1E, cookie_message(c), magic=HS_MAGIC):   # M2 (id 0) ile çakışmasın
                        self.sock.sendto(d, src)
                    continue
                if typ == T1_COOKIE:
                    cookie, msg = split_m1_with_cookie(msg)
                    if self._cookie_secret is None or not check_cookie(self._cookie_secret, src, msg, cookie):
                        raise HandshakeError("çerez geçersiz veya süresi dolmuş")
                    typ = T1
                if typ == T1:
                    if gcs is not None and src == pending_src:
                        m2 = gcs.process_message1(msg)            # aynı M1 ise önbellekten aynı M2
                    elif not self._bucket.take():
                        self.rate_limited += 1
                        if on_reject and self.rate_limited in (1, 10, 100, 1000):
                            on_reject(src, f"hız sınırı aşıldı ({self.rate_limited} el sıkışma atlandı)")
                        continue
                    else:
                        gcs = GcsHandshake(self._id, self._trust, self._cert, self._require_pq,
                                           pq_identity=self._pq_identity)
                        m2 = gcs.process_message1(msg)
                        pending_src = src
                    for d in fragment(0, m2, magic=HS_MAGIC):
                        self.sock.sendto(d, src)
                elif typ == T3 and gcs is not None and src == pending_src:
                    self.result = gcs.process_message3(msg)
                    self.peer = src
                    keys = self.result.keys
                    self.reasm = Reassembler(mac_key=subkey(keys, b"frag"))
                    self.rx = Receiver(keys, self.result.peer_identity, self._alg, delivery=self._delivery,
                                       drone_pq_pub=self.result.peer_pq_identity,
                                       max_age_ms=self._max_age_ms,
                                       clock_offset_us=self.result.clock_offset_us)
                    return self.result
            except HandshakeError as e:
                self.rejected_handshakes += 1
                self.last_handshake_error = str(e)
                if on_reject:
                    on_reject(src, str(e))
                if typ in (T1, T1_COOKIE) and src == pending_src:
                    gcs, pending_src = None, None
        raise TimeoutError("İHA'dan el sıkışma tamamlanmadı" +
                           (f" (son hata: {self.last_handshake_error})" if self.last_handshake_error else ""))

    def _deliver(self, h, frame):
        self.received_seqs.add(h.seq)
        # Ham gecikme (şimdi − gönderim zamanı): yalnız aynı saati paylaşan makinelerde anlamlıdır.
        # Tazelik kontrolü ise el sıkışmada ölçülen saat farkını kullanır (pipeline.Receiver._fresh).
        self.latencies_ms.append((time.time_ns() // 1000 - h.ts_us) / 1000)
        return frame

    def _process(self, data: bytes):
        pkt = self.reasm.feed(data)
        if pkt is None:
            return
        frame = self.rx.receive(pkt)
        if frame is not None:
            yield self._deliver(self.rx.last_header, frame)
        for h, f in self.rx.pop_ready():
            yield self._deliver(h, f)
        self.metadata += self.rx.pop_meta()

    def frames(self, idle_timeout: float = 5.0):
        """Doğrulanmış kare baytlarını üretir; BYE veya idle_timeout ile biter.
        verified modda yalnızca İHA imzası doğrulanmış kareler (≈1 GOP gecikmeyle) üretilir.
        Üst veri (KLV) self.metadata listesine eklenir."""
        early, self._early = self._early, []
        for d in early:
            yield from self._process(d)
        last = time.monotonic()
        while not self.rx.closed:
            try:
                data, src = self.sock.recvfrom(65535)
            except TimeoutError:
                if time.monotonic() - last > idle_timeout:
                    break
                continue
            except ConnectionResetError:
                continue
            if src != self.peer:                     # kolaylık filtresi; asıl güvenlik MAC + AEAD'de
                self.foreign_datagrams += 1
                continue
            last = time.monotonic()
            if data[:2] == HS_MAGIC:                 # gecikmiş M3 kopyaları
                continue
            yield from self._process(data)
        self.rx.flush()
        for h, f in self.rx.pop_ready():
            yield self._deliver(h, f)
        self.metadata += self.rx.pop_meta()
