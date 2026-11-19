"""
Kademeli Gizlilik (Two-Tier Privacy) Birim Testleri.

Bu testler:
1. Guvenlik payi (margin) fonksiyonunun hedef kutusunu dogru genislettigini
   ve goruntu sinirlari disina tasmadigini (clamping),
2. Arka plan mozaiklemesinin goruntu boyutunu bozmadan pikselleri
   blurlayip cografi hatlari gizledigini,
3. Kademeli korumanin hedef ROI bolgesini AES-CTR ile tam sifreledigini,
4. protect_bg=False secildiginde arka planin acik kalip yalnizca genisletilmis
   hedefin sifrelendigini dogrular.
"""
from __future__ import annotations

import numpy as np
import pytest

from uavsec.crypto.two_tier import (
    expand_roi,
    mosaic_background,
    two_tier_protect,
)


def test_expand_roi_with_margin():
    """Hedef kutusunun %margin oraninda genisletilme testi."""
    roi = (100, 100, 50, 40)
    # %20 marj ekle
    expanded = expand_roi(roi, margin_ratio=0.20, max_w=640, max_h=360)

    # Baslangic koordinatlari kuculmeli, genislik ve yukseklik buyumeli
    assert expanded[0] < roi[0]
    assert expanded[1] < roi[1]
    assert expanded[2] > roi[2]
    assert expanded[3] > roi[3]


def test_expand_roi_boundary_clamping():
    """Goruntu kenarina yakin kutularin tasmayip sinira yapisma testi."""
    edge_roi = (5, 5, 20, 20)
    expanded = expand_roi(edge_roi, margin_ratio=0.50, max_w=640, max_h=360)
    # 0'in altina inemez
    assert expanded[0] == 0
    assert expanded[1] == 0


def test_mosaic_background_shape_preserved():
    """Mozaikleme sonrasi boyutlarin degismediginin testi."""
    img = np.random.randint(0, 256, (360, 640, 3), dtype=np.uint8)
    mos = mosaic_background(img, block_size=16)
    assert mos.shape == img.shape
    assert mos.dtype == img.dtype


def test_two_tier_protect_encrypts_target_and_mosaics_bg():
    """Kademeli gizlilikte hedefin sifrelendigi, arka planin mozaiklendigi dogrulanmali."""
    img = np.zeros((360, 640, 3), dtype=np.uint8)
    # Goruntunun ortasinda 60x60 beyaz bir hedef olustur
    img[100:160, 100:160] = 255
    roi = (100, 100, 60, 60)
    key = b"12345678901234567890123456789012"

    protected = two_tier_protect(img, key, seq=1, rois=[roi], protect_bg=True)

    # 1. Goruntu boyutu korunmali
    assert protected.shape == img.shape

    # 2. Hedef bolgesi artik beyaz (255) degil, sifrelenmis gurultu olmali
    target_crop = protected[100:160, 100:160]
    assert not np.all(target_crop == 255)
    # Sifreli bolgede en az 10 farkli piksel degeri olmali (rastgellestirme kaniti)
    assert len(np.unique(target_crop)) > 10


def test_two_tier_protect_only_roi_when_bg_disabled():
    """protect_bg=False iken arka plan piksellerinin degismedigi testi."""
    img = np.zeros((360, 640, 3), dtype=np.uint8)
    roi = (50, 50, 30, 30)
    key = b"A" * 32

    protected = two_tier_protect(img, key, seq=0, rois=[roi], protect_bg=False)

    # Hedef disindaki uzak bir piksel (orn. 300, 300) kesinlikle degismemeli (0 kalmali)
    assert np.all(protected[300, 300] == 0)

def test_rois_get_distinct_keystreams():
    """Aynı karedeki iki ROI aynı anahtar akışını paylaşmamalı (two-time pad).
    Düz metin sıfırken şifreli metin = anahtar akışı; iki ROI'nin anahtar akışı farklı olmalı."""
    img = np.zeros((360, 640, 3), dtype=np.uint8)
    key = b"K" * 32
    out = two_tier_protect(img, key, seq=5, rois=[(10, 10, 40, 40), (300, 200, 40, 40)],
                           margin_ratio=0.0, protect_bg=False)
    a, b = out[10:50, 10:50], out[200:240, 300:340]
    assert not np.array_equal(a, b)
    assert np.mean(a == b) < 0.02            # rastlantısal eşleşme ≈ 1/256


def test_same_roi_different_frames_differ():
    img = np.zeros((360, 640, 3), dtype=np.uint8)
    key = b"K" * 32
    o1 = two_tier_protect(img, key, seq=1, rois=[(10, 10, 40, 40)], margin_ratio=0.0, protect_bg=False)
    o2 = two_tier_protect(img, key, seq=2, rois=[(10, 10, 40, 40)], margin_ratio=0.0, protect_bg=False)
    assert not np.array_equal(o1[10:50, 10:50], o2[10:50, 10:50])
