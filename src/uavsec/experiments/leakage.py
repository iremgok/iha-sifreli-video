"""Pasif saldırgan (anahtarı yok) şifreli akıştan ne görebilir?

Saldırgan modeli (bilinen saldırı, ör. I-kare şifrelemeye karşı):
  - Paket başlığını ve seçici paketlerin açık kısımlarını okur (anahtar gerekmez).
  - Şifreli bir I-kare yerine, aynı ayarlarla KENDİ ürettiği gri bir I-kareyi koyar
    (libx264 ayarları standart ve tahmin edilebilir; SPS/PPS uyumlu olur).
  - Açık P-kareleri bu sahte referans üzerine çözer. P-karelerdeki fark (residual) ve
    intra bloklar; hareketli nesneleri, kenarları ve yazıları ortaya çıkarır.
  - Kısmen şifreli karelerde indeks açık olduğu için hangi baytların şifreli olduğunu bilir;
    şifreli bölgeye değen NAL birimlerini atar, kalan açık slice'ları çözer (çözücü eksik
    satırları gizler). Hiç slice kalmayan I-kare yerine yine kendi gri I-karesini koyar.
"""
import cv2
import numpy as np

from uavsec.crypto.aead import parse_partial
from uavsec.crypto.selective import nal_units
from uavsec.transport.packet import FLAG_KEYFRAME, FLAG_PARTIAL, Header


def _strip_encrypted(body: bytes, regions) -> tuple[bytes, bool]:
    """Şifreli bölgelere değen NAL birimlerini atar. (kalan_akış, slice_kaldı_mı)"""
    blank = bytearray(body)
    for o, n in regions:                      # şifreli metin sahte başlangıç kodu içerebilir
        blank[o:o + n] = b"\xff" * n
    keep, has_slice = [], False
    for s, e in nal_units(bytes(blank)):
        if any(o < e and s < o + n for o, n in regions):
            continue
        keep.append(b"\x00\x00\x00\x01" + body[s:e])
        has_slice |= body[s] & 0x1F in (1, 5)
    return b"".join(keep), has_slice


def make_gray_idr(width: int, height: int, gop: int = 30, crf: int = 23, preset: str = "ultrafast") -> bytes:
    from uavsec.video.codec import H264Encoder
    enc = H264Encoder(width=width, height=height, gop=gop, crf=crf, preset=preset)
    return enc.encode(np.full((height, width, 3), 128, np.uint8))[0][0]


def attacker_frames(packets: list[bytes], gray_idr: bytes, shape) -> list[np.ndarray]:
    """Video paketleri (sırayla) -> saldırganın her kare için ekranda göreceği görüntü."""
    import av
    dec = av.CodecContext.create("h264", "r")
    last = np.full(shape, 128, np.uint8)
    out = []
    for pkt in packets:
        h = Header.unpack(pkt)
        key = bool(h.flags & FLAG_KEYFRAME)
        data = None
        if h.flags & FLAG_PARTIAL:
            regions, _, body, _ = parse_partial(pkt)
            data, has_slice = _strip_encrypted(body, regions) if regions else (body, True)
            if key and not has_slice:
                data = gray_idr
            elif not has_slice:
                data = None
        elif key:
            data = gray_idr                    # tamamen şifreli I-kare
        if data is not None:                   # tamamen şifreli P-kare: kullanılamaz, atlanır
            try:
                frames = dec.decode(av.Packet(data))
                if frames:
                    last = frames[-1].to_ndarray(format="bgr24")
            except av.error.FFmpegError:
                pass
        out.append(last)
    return out


def _gray(img: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)


def edge_corr(a: np.ndarray, b: np.ndarray, mask: np.ndarray | None = None) -> float:
    """Sobel kenar haritaları arasındaki Pearson korelasyonu. 0: kenar bilgisi sızmıyor, 1: tamamı.
    mask verilirse yalnız o pikseller (ör. ROI içi / dışı) karşılaştırılır."""
    def mag(x):
        g = _gray(x).astype(np.float32)
        m = cv2.magnitude(cv2.Sobel(g, cv2.CV_32F, 1, 0), cv2.Sobel(g, cv2.CV_32F, 0, 1))
        return (m[mask] if mask is not None else m).ravel()
    ma, mb = mag(a), mag(b)
    if ma.size < 2:
        return 0.0
    if ma.std() == 0 or mb.std() == 0:
        return 0.0
    return float(np.corrcoef(ma, mb)[0, 1])


def ssim_gray(a: np.ndarray, b: np.ndarray) -> float:
    from skimage.metrics import structural_similarity
    return float(structural_similarity(_gray(a), _gray(b)))
