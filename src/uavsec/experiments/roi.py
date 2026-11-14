"""ROI (ilgi bölgesi) yardımcıları: VisDrone etiketlerinden maske ve MB satırı.

Senaryo: İHA kamu alanı üzerinde uçarken kişilerin görüntüsü (KVKK/GDPR) gizlenmeli, ama
saha/trafik/genel durum yer istasyonunda ve gerekirse yetkisiz izleyicide görünür kalabilir.
Ya da tersi: hassas bir tesis/hedef bölgesi gizlenir.

VisDrone-VID etiket satırı: frame,target_id,left,top,width,height,score,category,trunc,occl
Kategoriler: 1 yaya, 2 insan, 3 bisiklet, 4 araba, 5 minibüs, 6 kamyon, ..., 9 otobüs, 10 motosiklet
"""
from collections import defaultdict
from pathlib import Path

import numpy as np

PEOPLE = (1, 2)


def load_visdrone_boxes(path: str | Path, scale_x: float, scale_y: float,
                        categories=PEOPLE) -> dict[int, list[tuple[int, int, int, int]]]:
    """{kare_indeksi (0'dan): [(x, y, w, h), ...]} — ölçeklenmiş piksel koordinatları."""
    boxes = defaultdict(list)
    for line in Path(path).read_text().splitlines():
        p = line.strip().split(",")
        if len(p) < 8 or int(p[7]) not in categories:
            continue
        f, x, y, w, h = int(p[0]) - 1, *map(float, p[2:6])
        boxes[f].append((int(x * scale_x), int(y * scale_y),
                         max(1, round(w * scale_x)), max(1, round(h * scale_y))))
    return dict(boxes)


def boxes_mask(boxes, shape, margin: int = 2) -> np.ndarray:
    h, w = shape[:2]
    m = np.zeros((h, w), bool)
    for x, y, bw, bh in boxes:
        m[max(0, y - margin):min(h, y + bh + margin), max(0, x - margin):min(w, x + bw + margin)] = True
    return m


def mask_rows(mask: np.ndarray, mb: int = 16) -> set[int]:
    """Maskeye değen makroblok satırlarının indeksleri."""
    rows = np.flatnonzero(mask.any(axis=1))
    return {int(r) // mb for r in rows}
