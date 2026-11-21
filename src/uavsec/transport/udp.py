"""UDP taşıma katmanı: el sıkışma, parçalama/birleştirme, gönderici ve alıcı.

Datagram türleri (ilk 2 bayt):
  HS  el sıkışma : magic(2) rol(1) eph_pub(32) imza(64)
  FR  parça      : magic(2) msg_id(8) idx(2) count(2) + parça verisi

Tasarım kararı — "önce mühürle, sonra parçala":
  Kare tek bir AEAD paketi olarak şifrelenir, sonra ~1400 baytlık parçalara bölünür.
  Parça başlıkları korumasızdır ama önemi yoktur: değiştirilmiş/sahte bir parça,
  birleştirilen paketin AEAD doğrulamasını bozar ve kare reddedilir.
  Bedeli: tek parça kaybı = tüm kare kaybı (raporda tartışın; alternatif: parça başına AEAD / FEC).
"""
import random
import socket
import struct
import time

from cryptography.exceptions import InvalidSignature

from uavsec.crypto.keys import derive_session, make_hello
from uavsec.pipeline import Receiver, Sender

FRAG = struct.Struct("!2sQHH")
HS = struct.Struct("!2sB32s64s")
FRAG_MAGIC, HS_MAGIC = b"FR", b"HS"
ROLE_DRONE, ROLE_GCS = 0, 1
MAX_DGRAM = 1400                      # Ethernet MTU (1500) - IP/UDP başlıkları için pay
CHUNK = MAX_DGRAM - FRAG.size


def fragment(msg_id: int, packet: bytes) -> list[bytes]:
    chunks = [packet[i:i + CHUNK] for i in range(0, len(packet), CHUNK)]
    if len(chunks) > 0xFFFF:
        raise ValueError("paket çok büyük")
    n = len(chunks)
    return [FRAG.pack(FRAG_MAGIC, msg_id, i, n) + c for i, c in enumerate(chunks)]


class Reassembler:
    """Parçaları birleştirir. Bellek sınırlı (max_pending) ve zaman aşımlı (DoS'a karşı).

    Tekrar kopyası (koruma): gönderici kritik paketlerin parçalarını AYNI msg_id ile birden fazla
    kez yollayabilir. Hangi kopyadan gelirse gelsin her parça indeksinden biri yeterlidir;
    paket tamamlanınca o msg_id'nin geç gelen kopyaları sessizce atılır.
    """

    def __init__(self, timeout: float = 1.0, max_pending: int = 64, remember: int = 4096):
        self.timeout = timeout
        self.max_pending = max_pending
        self._buf: dict[int, tuple[int, dict[int, bytes], float]] = {}
        self._done: dict[int, None] = {}       # yakın zamanda tamamlanan msg_id'ler (sıralı)
        self._remember = remember
        self.completed = 0
        self.expired = 0
        self.duplicates = 0

    def _mark_done(self, mid: int) -> None:
        self._done[mid] = None
        if len(self._done) > self._remember:
            del self._done[next(iter(self._done))]

    def feed(self, dgram: bytes) -> bytes | None:
        if len(dgram) < FRAG.size:
            return None
        magic, mid, idx, n = FRAG.unpack_from(dgram)
        if magic != FRAG_MAGIC or n == 0 or idx >= n:
            return None
        if mid in self._done:
            self.duplicates += 1
            return None
        chunk = dgram[FRAG.size:]
        if n == 1:
            self._mark_done(mid)
            self.completed += 1
            return chunk
        now = time.monotonic()
        self._gc(now)
        entry = self._buf.get(mid)
        if entry is None:
            if len(self._buf) >= self.max_pending:
                oldest = min(self._buf, key=lambda k: self._buf[k][2])
                del self._buf[oldest]
                self.expired += 1
            entry = (n, {}, now)
            self._buf[mid] = entry
        if entry[0] != n:
            return None
        entry[1][idx] = chunk
        if len(entry[1]) < n:
            return None
        del self._buf[mid]
        self._mark_done(mid)
        self.completed += 1
        return b"".join(entry[1][i] for i in range(n))

    def _gc(self, now: float) -> None:
        old = [k for k, (_, _, t) in self._buf.items() if now - t > self.timeout]
        for k in old:
            del self._buf[k]
        self.expired += len(old)


def _hs_pack(role: int, hello) -> bytes:
    return HS.pack(HS_MAGIC, role, hello.eph_public, hello.signature)


def _hs_unpack(data: bytes):
    if len(data) != HS.size:
        return None
    magic, role, pub, sig = HS.unpack(data)
    return (role, pub, sig) if magic == HS_MAGIC else None


PROTECT = {
    # ad: (P-kare kopyası, I-kare kopyası, imza paketi kopyası)
    "none": (1, 1, 1),
    "key": (1, 2, 2),     # yalnız I-kareler ve GOP imzası iki kez (≈ +%10 bant genişliği, H.264)
    "all": (2, 2, 2),     # her şey iki kez (2x bant genişliği)
}


class UdpSender:
    """İHA tarafı.

    protect: kritik paketleri tekrar gönderme politikası (bkz. PROTECT). Kopyalar aynı msg_id'yi
    taşır; alıcı her parça indeksinden herhangi bir kopyayı kullanır => parça kayıp olasılığı p -> p^c.
    Kopyalar art arda gönderilir; gerçek telsiz kanalındaki ani (burst) kayıplara karşı
    kopyaları zamanda aralıklı göndermek (interleaving) daha iyi olur.
    """

    def __init__(self, addr, identity, gcs_identity_pub, alg="aes-gcm", gop_size=30,
                 loss: float = 0.0, seed: int | None = None, protect: str = "none",
                 encrypt: str = "all"):
        self.p_copies, self.key_copies, self.sig_copies = PROTECT[protect]
        self._encrypt = encrypt
        self.addr = addr
        self._id = identity
        self._gcs_pub = gcs_identity_pub
        self._alg = alg
        self._gop = gop_size
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        self.loss = loss                       # kayıplı kanal benzetimi (yalnız video parçaları)
        self._rng = random.Random(seed)
        self._mid = 0
        self.tx: Sender | None = None
        self.datagrams = 0
        self.dropped = 0
        self.bytes_sent = 0
        self.frame_seqs: list[int] = []        # her video karesinin seq numarası (analiz için)

    def handshake(self, retries: int = 20, interval: float = 0.5):
        hello = make_hello(self._id)           # tekrar denemelerinde AYNI hello kullanılır
        msg = _hs_pack(ROLE_DRONE, hello)
        self.sock.settimeout(interval)
        for _ in range(retries):
            self.sock.sendto(msg, self.addr)
            try:
                data, _ = self.sock.recvfrom(2048)
            except (TimeoutError, ConnectionResetError):   # Windows: ICMP port unreachable
                continue
            p = _hs_unpack(data)
            if p is None or p[0] != ROLE_GCS:
                continue
            keys = derive_session(hello, p[1], p[2], self._gcs_pub, "drone")  # MITM -> InvalidSignature
            self.tx = Sender(keys, self._id, self._alg, self._gop, self._encrypt)
            return keys
        raise TimeoutError("yer istasyonu yanıt vermedi")

    def _send(self, dgram: bytes) -> None:
        self.sock.sendto(dgram, self.addr)
        self.bytes_sent += len(dgram)

    def send_frame(self, frame_bytes: bytes, keyframe: bool = False) -> None:
        self.frame_seqs.append(self.tx.seq)
        for i, pkt in enumerate(self.tx.send_frame(frame_bytes, keyframe)):
            if i > 0:                              # kareden sonra gelen paket = GOP imzası
                copies = self.sig_copies
            else:
                copies = self.key_copies if keyframe else self.p_copies
            self._send_packet(pkt, copies)

    def _send_packet(self, pkt: bytes, copies: int) -> None:
        frags = fragment(self._mid, pkt)
        for _ in range(copies):
            for d in frags:
                self.datagrams += 1
                if self.loss and self._rng.random() < self.loss:
                    self.dropped += 1
                    continue
                self._send(d)
        self._mid += 1

    def close(self) -> None:
        sig = self.tx.flush()
        if sig is not None:
            self._send_packet(sig, self.sig_copies)
        for _ in range(3):                     # BYE kaybolmasın diye 3 kez (her biri yeni seq)
            for d in fragment(self._mid, self.tx.bye()):
                self._send(d)
            self._mid += 1
        self.sock.close()


class UdpReceiver:
    """Yer Kontrol İstasyonu tarafı."""

    def __init__(self, identity, drone_identity_pub, port: int = 5600,
                 host: str = "0.0.0.0", alg: str = "aes-gcm", delivery: str = "immediate"):
        """delivery: "immediate" (canlı, düşük gecikme) veya "verified" (adli: yalnız imzası
        doğrulanmış kareler, ≈1 GOP ek gecikme). Bkz. pipeline.Receiver."""
        self._id = identity
        self._drone_pub = drone_identity_pub
        self._alg = alg
        self._delivery = delivery
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self.reasm = Reassembler()
        self.rx: Receiver | None = None
        self.peer = None
        self._reply = None
        self._peer_eph = None
        self.rejected_handshakes = 0
        self.foreign_datagrams = 0
        self.latencies_ms: list[float] = []
        self.received_seqs: set[int] = set()   # uygulamaya teslim edilen video kareleri

    def handshake(self, timeout: float = 60.0):
        self.sock.settimeout(0.5)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, src = self.sock.recvfrom(65535)
            except (TimeoutError, ConnectionResetError):
                continue
            p = _hs_unpack(data)
            if p is None or p[0] != ROLE_DRONE:
                continue
            hello = make_hello(self._id)
            try:
                keys = derive_session(hello, p[1], p[2], self._drone_pub, "gcs")
            except InvalidSignature:
                self.rejected_handshakes += 1          # sahte İHA
                continue
            self._reply = _hs_pack(ROLE_GCS, hello)
            self._peer_eph, self.peer = p[1], src
            self.sock.sendto(self._reply, src)
            self.rx = Receiver(keys, self._drone_pub, self._alg, delivery=self._delivery)
            return keys
        raise TimeoutError("İHA'dan el sıkışma gelmedi")

    def _deliver(self, h, frame):
        self.received_seqs.add(h.seq)
        self.latencies_ms.append((time.time_ns() // 1000 - h.ts_us) / 1000)
        return frame

    def frames(self, idle_timeout: float = 5.0):
        """Doğrulanmış kare baytlarını üretir; BYE veya idle_timeout ile biter.
        verified modda yalnızca Ed25519 imzası doğrulanmış kareler (≈1 GOP gecikmeyle) üretilir."""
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
            if src != self.peer:                     # kolaylık filtresi; asıl güvenlik AEAD'de
                self.foreign_datagrams += 1
                continue
            last = time.monotonic()
            if data[:2] == HS_MAGIC:                 # yanıtımız kaybolduysa İHA tekrar dener
                p = _hs_unpack(data)
                if p and p[1] == self._peer_eph:
                    self.sock.sendto(self._reply, src)
                continue
            pkt = self.reasm.feed(data)
            if pkt is None:
                continue
            frame = self.rx.receive(pkt)
            if frame is not None:
                yield self._deliver(self.rx.last_header, frame)
            for h, f in self.rx.pop_ready():
                yield self._deliver(h, f)
        self.rx.flush()
        for h, f in self.rx.pop_ready():
            yield self._deliver(h, f)
