"""Video kodlayıcılar: JPEG (her kare bağımsız) ve H.264 (kareler arası sıkıştırma).

JPEG:  her kare ayrı resim. Büyük ama kayıp bir sonraki kareyi etkilemez.
H.264: I-kare (bağımsız, büyük) + P-kareler (öncekinden farkı, küçük).
       Küçük kareler = daha az UDP parçası = daha az kayıp, ANCAK bir P-kare kaybolursa
       sonraki I-kareye kadar olan tüm kareler bozuk çözülür (hata yayılımı).

H.264 ayarları gerçek zamanlı İHA yayınına göredir: B-kare yok, sıfır gecikme,
I-kare aralığı = GOP imza aralığı (her GOP bir I-kareyle başlar).
"""
from fractions import Fraction

import numpy as np

from uavsec.video.source import decode_jpeg, encode_jpeg

H264_START = b"\x00\x00\x00\x01"
JPEG_START = b"\xff\xd8"


class JpegEncoder:
    name = "jpeg"

    def __init__(self, quality: int = 80, **_):
        self.quality = quality

    def encode(self, img: np.ndarray) -> list[tuple[bytes, bool]]:
        """[(kare_baytları, anahtar_kare_mi)] döndürür. JPEG'de her kare bağımsızdır."""
        return [(encode_jpeg(img, self.quality), True)]

    def flush(self) -> list[tuple[bytes, bool]]:
        return []


class H264Encoder:
    name = "h264"

    def __init__(self, width: int = 640, height: int = 360, fps: int = 30, gop: int = 30,
                 crf: int = 23, preset: str = "ultrafast", slice_mbs: int | None = None, **_):
        """slice_mbs: slice başına en fazla makroblok. width/16 verilirse her MB satırı (16 piksel)
        ayrı bir slice olur => ROI şifreleme satır hassasiyetinde yapılabilir (ölçülen maliyet ≈ %1).
        Not: PyAV'da 'slices' seçeneği yok sayılıyor; x264-params ile verilmeli."""
        import av
        self._av = av
        self._ctx = av.CodecContext.create("libx264", "w")
        self._ctx.width, self._ctx.height, self._ctx.pix_fmt = width, height, "yuv420p"
        self._ctx.time_base = Fraction(1, fps)
        self._ctx.framerate = Fraction(fps, 1)
        self._ctx.options = {
            "preset": preset, "tune": "zerolatency", "crf": str(crf),
            "g": str(gop), "keyint_min": str(gop), "sc_threshold": "0", "bf": "0",
        }
        if slice_mbs:
            self._ctx.options = {**self._ctx.options, "x264-params": f"slice-max-mbs={slice_mbs}"}
        self._pts = 0

    def _packets(self, frame) -> list[tuple[bytes, bool]]:
        return [(bytes(p), bool(p.is_keyframe)) for p in self._ctx.encode(frame)]

    def encode(self, img: np.ndarray) -> list[tuple[bytes, bool]]:
        vf = self._av.VideoFrame.from_ndarray(img, format="bgr24").reformat(format="yuv420p")
        vf.pts = self._pts
        self._pts += 1
        return self._packets(vf)

    def flush(self) -> list[tuple[bytes, bool]]:
        return self._packets(None)


def make_encoder(codec: str, **kw):
    if codec == "jpeg":
        return JpegEncoder(**kw)
    if codec == "h264":
        return H264Encoder(**kw)
    raise ValueError(codec)


class AutoDecoder:
    """Gelen baytların türünü kendisi anlar (JPEG: FFD8, H.264 Annex-B: 00000001).

    H.264'te kayıp sonrası çözücü bozuk kare üretebilir veya hata verebilir;
    hata durumunda None döner ve bir sonraki I-kareyle toparlanır.
    """

    def __init__(self):
        self._h264 = None
        self.errors = 0

    def decode(self, data: bytes) -> np.ndarray | None:
        if data.startswith(JPEG_START):
            return decode_jpeg(data)
        if data.startswith(H264_START):
            import av
            if self._h264 is None:
                self._h264 = av.CodecContext.create("h264", "r")
            try:
                out = [f.to_ndarray(format="bgr24") for f in self._h264.decode(av.Packet(data))]
            except av.error.FFmpegError:
                self.errors += 1
                return None
            return out[-1] if out else None
        self.errors += 1
        return None


def clean_frames(keyframes: list[bool], received: list[bool]) -> list[bool]:
    """H.264 hata yayılımı modeli: bir kare, kendisi VE son I-kareden beri tüm kareler
    alındıysa 'temiz' çözülür. (B-kare yok, her P-kare yalnızca bir öncekine başvurur.)"""
    out, broken = [], False
    for key, got in zip(keyframes, received):
        if key:
            broken = False
        if not got:
            broken = True
        out.append(got and not broken)
    return out
