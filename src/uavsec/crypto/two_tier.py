"""
Kademeli Gizlilik (Two-Tier Privacy) ve Guvenlik Payi (Margin) Modulu.

1. Bounding-Box Padding:
   Yapay zeka tespit kutularina %15 guvenlik marji ekleyerek
   hedefin kenarlarindan bilgi sizmasini onler.

2. Kademeli Koruma (Two-Tier):
   - Tier 1 (Kritik ROI): AES-CTR ile tam kriptografik rastgellestirme (Entropi ~8.0).
   - Tier 2 (Arka Plan): IHA islemcisini yormayan ve H.264 sikistirmasini bozmayan
     hafif piksel mozaikleme (cografi arazi gizliligi).

KAPSAM VE SINIRLAMALAR (ana hattaki ölçümlerle tutarlı):
   - Mozaikleme GERİ ALINAMAZ ve kriptografik değildir: yetkili YKİ de arka planı göremez.
     Bu modül "üçüncü taraflarla paylaşım / yayın için gizlilik filtresi" olarak kullanılmalıdır;
     yetkili alıcıya iletim için bit akışı seviyesinde selective.roi_slice_regions tercih edilir.
   - Piksel alanında AES-CTR, ardından kayıplı kodlama (H.264/JPEG) yapılırsa şifreli ROI
     bozulur ve yetkili alıcı da geri alamaz (ölçüm: ROI PSNR ≈ 10 dB, scripts/roi_encryption.py).
   - Her ROI'ye AYRI sayaç bloğu verilir (aşağıya bkz.). İlk sürümde tüm ROI'ler aynı (anahtar, seq)
     ile şifreleniyordu: aynı anahtar akışı => iki ROI'nin şifreli halleri XOR'lanınca düz metinlerin
     XOR'u sızıyordu (two-time pad).
"""
from __future__ import annotations

import cv2
import numpy as np

from uavsec.crypto.perceptual import ctr_full


def expand_roi(
    roi: tuple[int, int, int, int],
    margin_ratio: float = 0.15,
    max_w: int = 640,
    max_h: int = 360,
) -> tuple[int, int, int, int]:
    """Hedef kutusunun cevresine %margin_ratio oraninda guvenlik payi ekler."""
    x, y, w, h = roi
    mx = int(w * margin_ratio)
    my = int(h * margin_ratio)

    x1 = max(0, x - mx)
    y1 = max(0, y - my)
    x2 = min(max_w, x + w + mx)
    y2 = min(max_h, y + h + my)

    return (x1, y1, max(1, x2 - x1), max(1, y2 - y1))


def mosaic_background(img: np.ndarray, block_size: int = 16) -> np.ndarray:
    """Arka plan cografyasini gizlemek icin donanim dostu hafif mozaikleme uygular."""
    h, w = img.shape[:2]
    # Hizli ve optimize downsample/upsample ile mozaikleme
    small_h = max(1, h // block_size)
    small_w = max(1, w // block_size)

    small = cv2.resize(img, (small_w, small_h), interpolation=cv2.INTER_LINEAR)
    return cv2.resize(small, (w, h), interpolation=cv2.INTER_NEAREST)


def two_tier_protect(
    img: np.ndarray,
    key: bytes,
    seq: int,
    rois: list[tuple[int, int, int, int]],
    margin_ratio: float = 0.15,
    protect_bg: bool = True,
    block_size: int = 16,
) -> np.ndarray:
    """Kademeli gizlilik uygulayarak hem hedefleri hem arka plani korur."""
    h, w = img.shape[:2]

    # 1. Asama: Arka plani hafif mozaik ile perdele (cografi istihbarat sizmasini onle)
    out = mosaic_background(img, block_size) if protect_bg else img.copy()

    # 2. Asama: Hedef ROI'leri genisleterek AES-CTR ile kriptografik olarak sifrele
    if not 0 <= seq < 2 ** 64:
        raise ValueError("seq 64 bit olmalı")
    for i, roi in enumerate(rois):
        ex, ey, ew, eh = expand_roi(roi, margin_ratio, max_w=w, max_h=h)
        # Orijinal hedefin genisletilmis parcasini al
        original_target = np.ascontiguousarray(img[ey:ey + eh, ex:ex + ew])
        # AES-CTR ile sifrele (pikseller gurultuye donusur). Sayaç bloğu = seq(64) || roi_no(24) || blok(40):
        # her (kare, ROI) çifti ayrık bir anahtar akışı alır; ROI başına 2^40 blok (16 TB) yeterlidir.
        if i >= 2 ** 24:
            raise ValueError("kare başına en fazla 2^24 ROI")
        encrypted_target = ctr_full(original_target, key, (seq << 64) | (i << 40))
        # Mozaiklenmis arka planin uzerine sifreli hedefi yerlestir
        out[ey:ey + eh, ex:ex + ew] = encrypted_target

    return out