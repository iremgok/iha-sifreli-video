"""Format koruyan (piksel seviyesinde) şifreleme: AES-CTR ile tüm kare veya sadece ROI.

Sonuç yine bir görüntüdür => entropi/NPCR/UACI/histogram analizleri yapılabilir.
UYARI: CTR tek başına bütünlük sağlamaz; GOP imzası (auth/signer.py) ile birlikte kullanın.
"""
import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _keystream(key: bytes, seq: int, n: int) -> np.ndarray:
    enc = Cipher(algorithms.AES(key), modes.CTR(seq.to_bytes(16, "big"))).encryptor()
    return np.frombuffer(enc.update(bytes(n)), dtype=np.uint8)


def ctr_full(img: np.ndarray, key: bytes, seq: int) -> np.ndarray:
    """Şifreleme ve çözme aynı işlemdir (XOR)."""
    ks = _keystream(key, seq, img.size).reshape(img.shape)
    return img ^ ks


def ctr_mask(img: np.ndarray, key: bytes, seq: int, mask: np.ndarray) -> np.ndarray:
    """mask (H×W bool) içindeki pikselleri AES-CTR ile şifreler/çözer (XOR, simetrik).
    DİKKAT: Sonuç kayıplı kodlayıcıdan (JPEG/H.264) geçerse şifreli metin bozulur ve yetkili
    alıcı da orijinali geri alamaz; ayrıca gürültü sıkıştırılamadığı için bit hızı artar."""
    ks = _keystream(key, seq, img.size).reshape(img.shape)
    out = img.copy()
    out[mask] ^= ks[mask]
    return out


def ctr_roi(img: np.ndarray, key: bytes, seq: int, roi: tuple[int, int, int, int]) -> np.ndarray:
    """roi = (x, y, w, h). Sadece hassas bölge (ör. hedef, plaka, tesis) şifrelenir."""
    x, y, w, h = roi
    out = img.copy()
    out[y:y + h, x:x + w] = ctr_full(np.ascontiguousarray(img[y:y + h, x:x + w]), key, seq)
    return out
