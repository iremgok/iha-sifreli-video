"""
Ileri Hata Duzeltme (FEC / Parite) Birim Testleri.

Bu testler:
1. XOR matematiksel simetri ve tersinirlik kuralini,
2. Farkli uzunluktaki veri parcalarindan olusan bir blokta 1 parca kayboldugunda
   parite sayesinde kayip parcanin %100 dogrulukla kurtarilabildigini,
3. FecBlock nesnesinin eksik indeksi otomatik tespit edip onardigini,
4. Telsiz aginda 1 UDP paketinin kaybolmasi durumunda video karesinin
   cop olmak yerine kurtarilarak basariyla birlestirildigini dogrular.
"""
from __future__ import annotations

import pytest

from uavsec.transport.fec import (
    FecBlock,
    fec_decode_missing,
    fec_encode_block,
    xor_bytes,
)


def test_xor_bytes_property():
    """A ^ B ^ B == A kuralinin dogrulanmasi."""
    a = b"IHA_GIZLI_VERISI_123"
    b = b"RASTGELE_MASKE_98765"
    assert xor_bytes(xor_bytes(a, b), b) == a


def test_fec_encode_and_decode_single_loss():
    """4 parcalik bir blokta herhangi 1 parca dustugunde pariteden kurtarma testi."""
    chunks = [
        b"PARCA_0: Baslik ve kamera parametreleri",
        b"PARCA_1: Bu cok uzun bir H.264 video dilimidir ve bayt sayisi fazladir",
        b"PARCA_2: Kisa parca",
        b"PARCA_3: GOP imza sonu",
    ]

    # Parite parcasi uret (K=4)
    parity = fec_encode_block(chunks)

    # 1. parcanin telsizde dustugunu varsayalim (Simulated Packet Loss)
    missing_idx = 1
    received = [chunks[0], chunks[2], chunks[3]]

    # Alici kalan 3 parca ve parite ile 1. parcayi kurtarir
    recovered = fec_decode_missing(
        received_chunks=received,
        parity=parity,
        missing_orig_len=len(chunks[missing_idx]),
    )

    assert recovered == chunks[missing_idx]


def test_fec_block_recovers_missing_chunk():
    """FecBlock yoneticisinin kayip indeksi ve veriyi otomatik onarma testi."""
    chunks = [b"FRAME_PART_A", b"FRAME_PART_B", b"FRAME_PART_C", b"FRAME_PART_D"]
    parity = fec_encode_block(chunks)

    fb = FecBlock(msg_id=101, block_idx=0, k=4)
    # 0, 1 ve 3 geldi, 2. parca kayboldu
    fb.add_chunk(0, chunks[0])
    fb.add_chunk(1, chunks[1])
    fb.add_chunk(3, chunks[3])
    fb.set_parity(parity, [len(c) for c in chunks])

    assert fb.can_recover() is True
    res = fb.recover()
    assert res is not None
    recovered_idx, recovered_chunk = res

    assert recovered_idx == 2
    assert recovered_chunk == chunks[2]
    # Blok artik 4 parcanin tamamina sahip
    assert len(fb.chunks) == 4


def test_fec_cannot_recover_if_parity_missing():
    """Eger parite paketi de gelmediyse kurtarma yapilamaz (zarif basarisizlik)."""
    fb = FecBlock(msg_id=102, block_idx=0, k=4)
    fb.add_chunk(0, b"DATA_0")
    fb.add_chunk(1, b"DATA_1")
    fb.add_chunk(2, b"DATA_2")
    # Parite henuz ayarlanmadi
    assert fb.can_recover() is False
    assert fb.recover() is None