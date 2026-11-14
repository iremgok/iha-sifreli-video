"""Seçici şifreleme politikaları: karenin HANGİ baytları şifrelenecek?

Tüm politikalarda karenin her baytı yine AEAD ile DOĞRULANIR (aead.py seçici mod);
politika yalnızca GİZLİLİĞİN kapsamını belirler.

  all       Her kare tamamen şifreli (referans).
  key       Yalnız I-kareler şifreli, P-kareler açık.
            Klasik "I-kare şifreleme" önerisi. Zayıflığı: saldırgan kendi gri I-karesini koyup
            açık P-kareleri çözerse hareket, kenar ve yazılar görünür (experiments/leakage.py).
  slicehdr  Her H.264 slice NAL biriminin ilk K baytı şifreli (slice başlığı + ilk makrobloklar).
            SPS/PPS/SEI ve NAL başlık baytı açık kalır => akış formatı korunur.
            Entropi kodlaması (bu projede x264 ultrafast => CAVLC; diğer ayarlarda CABAC)
            değişken uzunluklu ve slice başından sırayla çözülür; başı bilinmeyen slice'ı standart
            bir çözücü çözemez. Şifrelenen veri ~%1, ölçülen sızıntı ~0.
            SINIRLAMA: Bu, standart çözücü kullanan saldırgana karşı ölçülmüştür. CAVLC'de
            (CABAC'tan farklı olarak) kararlı bir saldırgan, şifreli bölgeden sonraki bit konumunu ve
            bağlamı deneme-yanılmayla yeniden senkronize etmeyi deneyebilir. Literatürde başlık-odaklı
            seçici şifreleme bu yüzden "algısal" (perceptual) koruma sayılır; tam gizlilik için "all".
            Not: JPEG gibi NAL içermeyen verilerde güvenli varsayılan = tamamını şifrele.
  none      Hiçbir şey şifreli değil, yalnız doğrulama (gizliliğin ölçüm tabanı).
"""

POLICIES = ("all", "key", "slicehdr", "none")
SLICE_TYPES = (1, 5)  # 1: P/B slice (IDR olmayan), 5: IDR slice


def nal_units(data: bytes) -> list[tuple[int, int]]:
    """Annex-B akışındaki NAL birimlerini (NAL başlık baytının ofseti, bitiş) olarak döndürür."""
    starts, i = [], 0
    while True:
        j = data.find(b"\x00\x00\x01", i)
        if j < 0:
            break
        starts.append(j + 3)
        i = j + 3
    out = []
    for n, s in enumerate(starts):
        if n + 1 < len(starts):
            e = starts[n + 1] - 3
            if e > s and data[e - 1] == 0:      # 4 baytlık başlangıç kodunun baştaki sıfırı
                e -= 1
        else:
            e = len(data)
        if e > s:
            out.append((s, e))
    return out


def is_annexb(frame: bytes) -> bool:
    return frame.startswith(b"\x00\x00\x01") or frame.startswith(b"\x00\x00\x00\x01")


def _first_mb(frame: bytes, s: int) -> int:
    """Slice başlığının ilk alanı first_mb_in_slice (ue(v), Exp-Golomb). s = NAL başlık baytı."""
    raw, zeros = bytearray(), 0
    for b in frame[s + 1:s + 16]:                 # öykünme önleme baytlarını (00 00 03) çıkar
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        raw.append(b)
        zeros = zeros + 1 if b == 0 else 0
    bits = "".join(f"{b:08b}" for b in raw)
    lz = len(bits) - len(bits.lstrip("0"))
    return int(bits[lz:2 * lz + 1], 2) - 1


def roi_slice_regions(frame: bytes, rows: set[int], mb_width: int, mb_height: int
                      ) -> list[tuple[int, int]] | None:
    """ROI satırlarına (MB satırı indeksleri) değen slice'ların TAMAMINI şifrelenecek bölge yapar.
    Diğer slice'lar ve SPS/PPS açık kalır. H.264 değilse None (tamamını şifrele)."""
    if not is_annexb(frame):
        return None
    slices = [(s, e) for s, e in nal_units(frame) if frame[s] & 0x1F in SLICE_TYPES and e - s > 1]
    if not slices:
        return None
    starts = [_first_mb(frame, s) for s, _ in slices] + [mb_width * mb_height]
    regs = []
    for i, (s, e) in enumerate(slices):
        r0, r1 = starts[i] // mb_width, (starts[i + 1] - 1) // mb_width
        if any(r0 <= r <= r1 for r in rows):
            regs.append((s + 1, e - s - 1))
    return regs


def regions_for(policy: str, frame: bytes, keyframe: bool, k: int = 32) -> list[tuple[int, int]] | None:
    """None = tamamını şifrele, [] = hiçbirini şifreleme, [(ofset, uzunluk), ...] = bu bölgeleri."""
    if policy == "all":
        return None
    if policy == "none":
        return []
    if policy == "key":
        return None if keyframe else []
    if policy == "slicehdr":
        # Annex-B akışı başlangıç koduyla başlar. Başlamıyorsa (ör. JPEG) içinde rastlantısal
        # 00 00 01 dizileri olabilir; NAL sanıp veriyi açık bırakmamak için tamamını şifrele.
        if not is_annexb(frame):
            return None
        units = nal_units(frame)
        regs = [(s + 1, min(k, e - s - 1)) for s, e in units
                if frame[s] & 0x1F in SLICE_TYPES and e - s > 1]
        return regs if regs else None
    raise ValueError(policy)
