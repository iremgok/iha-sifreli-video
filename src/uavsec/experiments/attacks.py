"""Kanal üzerindeki saldırgan (Dolev-Yao modeli) simülasyonu."""
import random


def bit_flip(packets: list[bytes], index: int, byte_pos: int = -20) -> list[bytes]:
    p = bytearray(packets[index])
    p[byte_pos] ^= 0x01
    return packets[:index] + [bytes(p)] + packets[index + 1:]


def header_tamper(packets: list[bytes], index: int) -> list[bytes]:
    """Zaman damgasını değiştir (başlık AAD olduğu için yakalanmalı)."""
    p = bytearray(packets[index])
    p[20] ^= 0xFF
    return packets[:index] + [bytes(p)] + packets[index + 1:]


def replay(packets: list[bytes], index: int, at: int | None = None) -> list[bytes]:
    at = len(packets) if at is None else at
    return packets[:at] + [packets[index]] + packets[at:]


def drop(packets: list[bytes], rate: float = 0.05, seed: int = 0) -> list[bytes]:
    rng = random.Random(seed)
    return [p for p in packets if rng.random() >= rate]


def reorder(packets: list[bytes], window: int = 4, seed: int = 0) -> list[bytes]:
    rng = random.Random(seed)
    out = list(packets)
    for i in range(0, len(out), window):
        chunk = out[i:i + window]
        rng.shuffle(chunk)
        out[i:i + window] = chunk
    return out


def drop_signatures(packets: list[bytes]) -> list[bytes]:
    """Yalnız GOP imza paketlerini siler (başlıktaki FLAG_SIG açık metin olarak görünür).
    Hedef: kareler AEAD'den geçmeye devam etsin ama inkâr edilemezlik kaybolsun."""
    from uavsec.transport.packet import FLAG_SIG
    return [p for p in packets if not p[3] & FLAG_SIG]


def forge_insider(packets: list[bytes], keys, alg: str = "aes-gcm", index: int = 7,
                  payload: bytes | None = None) -> list[bytes]:
    """İçeriden saldırgan (oturum anahtarını bilen, ör. ele geçirilmiş YKİ): index'teki video
    karesini AYNI seq ile, geçerli AEAD etiketli sahte içerikle değiştirir.
    AEAD bunu yakalayamaz; yalnız İHA'nın Ed25519 GOP imzası yakalar."""
    from uavsec.crypto.aead import FrameCipher
    from uavsec.transport.packet import FLAG_SIG, Header
    video = [i for i, p in enumerate(packets) if not p[3] & FLAG_SIG]
    i = video[min(index, len(video) - 1)]
    h = Header.unpack(packets[i])
    fake = payload if payload is not None else b"SAHTE KARE " * 200
    out = list(packets)
    out[i] = FrameCipher(keys, alg).seal(h.seq, h.ts_us, h.flags, fake)
    return out
