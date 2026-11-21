"""Paket başlığı. Başlığın tamamı AEAD'de AAD olarak doğrulanır (şifrelenmez ama değiştirilemez)."""
import struct
from dataclasses import dataclass

MAGIC = b"UV"
VERSION = 1
FLAG_VIDEO = 0x01
FLAG_SIG = 0x02
FLAG_KEYFRAME = 0x04
FLAG_BYE = 0x08      # kimliği doğrulanmış oturum sonu (sahte "kapat" mesajı engellenir)
FLAG_PARTIAL = 0x10  # seçici şifreleme: yalnız belirtilen bölgeler şifreli, tamamı doğrulanmış
FLAG_PADDED = 0x20   # düz metin sabit blok boyutuna dolgulanmış (trafik analizine karşı)
FLAG_META = 0x40     # video değil üst veri (KLV telemetri); GOP imzasına dahildir

# magic(2) ver(1) flags(1) session_id(8) seq(8) ts_us(8) payload_len(4) = 32 bayt
HDR = struct.Struct("!2sBB8sQQI")


@dataclass
class Header:
    flags: int
    session_id: bytes
    seq: int
    ts_us: int
    payload_len: int

    def pack(self) -> bytes:
        return HDR.pack(MAGIC, VERSION, self.flags, self.session_id,
                        self.seq, self.ts_us, self.payload_len)

    @staticmethod
    def unpack(data: bytes) -> "Header":
        if len(data) < HDR.size:
            raise ValueError("paket çok kısa")
        magic, ver, flags, sid, seq, ts, plen = HDR.unpack(data[:HDR.size])
        if magic != MAGIC or ver != VERSION:
            raise ValueError("geçersiz magic/sürüm")
        return Header(flags, sid, seq, ts, plen)
