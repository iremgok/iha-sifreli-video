"""
Ileri Hata Duzeltme (FEC - Forward Error Correction) Modulu.

RFC 5109 standart parite mantigi:
Her K adet veri parcasina (orn. K=4) 1 adet XOR Parite parcasi eklenir.
Telsiz/RF hattinda bu K parcadan herhangi 1 tanesi kaybolursa,
alici tarafinda kayip parca diger parcalar ve parite parcasi
kullanilarak aninda kurtarilir.

Ek veri yuku (overhead): Yalnizca %25 (kopya paket gonderimine kiyasla 4 kat daha verimli).
"""
from __future__ import annotations

import struct
from collections.abc import Iterable

# Parite paketi belirteci ve baslik yapisi
FEC_MAGIC = b"FC"
# magic(2s) msg_id(Q) block_idx(H) k_size(H) missing_len(H) = 16 bayt
FEC_HDR = struct.Struct("!2sQHHH")


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Iki bayt dizisini XOR'lar (uzunluklar esit olmalidir)."""
    return bytes(x ^ y for x, y in zip(a, b))


def fec_encode_block(chunks: list[bytes]) -> bytes:
    """Verilen parca listesini XOR'layarak tek bir parite blogu uretir."""
    if not chunks:
        raise ValueError("Bos blok FEC ile kodlanamaz")

    max_len = max(len(c) for c in chunks)
    # Tum parcalari en uzun parca boyutuna sifir ile doldur
    padded = [c.ljust(max_len, b"\x00") for c in chunks]

    parity = padded[0]
    for p in padded[1:]:
        parity = xor_bytes(parity, p)

    return parity


def fec_decode_missing(received_chunks: list[bytes], parity: bytes, missing_orig_len: int) -> bytes:
    """Kalan parcalar ve parite blogunu kullanarak kayip parcayi kurtarir."""
    max_len = len(parity)
    padded = [c.ljust(max_len, b"\x00") for c in received_chunks]

    recovered = parity
    for p in padded:
        recovered = xor_bytes(recovered, p)

    # Orijinal uzunluguna geri kirp
    return recovered[:missing_orig_len]


class FecBlock:
    """Bir mesajin K adet veri parcasini ve 1 adet parite parcasini yoneten blok."""

    def __init__(self, msg_id: int, block_idx: int, k: int = 4):
        self.msg_id = msg_id
        self.block_idx = block_idx
        self.k = k
        self.chunks: dict[int, bytes] = {}
        self.parity: bytes | None = None
        self.lengths: dict[int, int] = {}

    def add_chunk(self, idx_in_block: int, chunk: bytes) -> None:
        self.chunks[idx_in_block] = chunk
        self.lengths[idx_in_block] = len(chunk)

    def set_parity(self, parity: bytes, lengths: list[int]) -> None:
        self.parity = parity
        for i, ln in enumerate(lengths):
            self.lengths[i] = ln

    def can_recover(self) -> bool:
        """Eger yalnizca 1 parca eksikse ve parite elimizdeyse kurtarilabilir."""
        return len(self.chunks) == self.k - 1 and self.parity is not None

    def recover(self) -> tuple[int, bytes] | None:
        """Kayip parcayi kurtarir ve (idx_in_block, chunk) dondurur."""
        if not self.can_recover():
            return None

        # Eksik olan indeksi bul
        missing_idx = next(i for i in range(self.k) if i not in self.chunks)
        missing_len = self.lengths.get(missing_idx, len(self.parity))

        recovered_chunk = fec_decode_missing(
            received_chunks=list(self.chunks.values()),
            parity=self.parity,
            missing_orig_len=missing_len,
        )
        self.chunks[missing_idx] = recovered_chunk
        return missing_idx, recovered_chunk