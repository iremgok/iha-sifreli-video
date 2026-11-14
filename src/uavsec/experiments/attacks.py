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
