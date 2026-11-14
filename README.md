# İHA'larda Şifreli Video İletimi ve Doğrulanması

İHA → Yer Kontrol İstasyonu (YKİ) video akışında **gizlilik, bütünlük, kaynak doğrulama,
tekrar saldırısı koruması ve inkâr edilemezlik** sağlayan, ölçülebilir bir prototip.

## 1. Tehdit modeli (raporun ilk bölümü)

| Tehdit | Gerçek örnek | Karşı önlem (bu projede) |
|---|---|---|
| Pasif dinleme | Şifresiz İHA video yayınlarının dinlenmesi (2009 SkyGrabber vakası) | AES-256-GCM / ChaCha20-Poly1305 |
| Kare değiştirme / enjeksiyon | Sahte görüntü ile operatörü yanıltma | AEAD etiketi (başlık AAD dahil) |
| Tekrar (replay) | Eski kayıtları canlıymış gibi yayınlama | Sıra numarası + kayan pencere |
| MITM / sahte YKİ | Anahtar değişiminde araya girme | İmzalı efemeral X25519 (Ed25519) |
| İnkâr / adli delil | "Bu görüntüyü İHA çekmedi" iddiası | GOP başına Ed25519 imzası |
| Anahtar ele geçirilmesi | İHA'nın düşürülüp ele geçirilmesi | Oturum anahtarı + ileri gizlilik |

Saldırgan modeli: **Dolev-Yao** (kanalı tamamen kontrol eder; okur, siler, değiştirir, tekrar gönderir).

## 2. Mimari

```
 İHA (Sender)                                                   YKİ (Receiver)
 ┌──────────┐  ┌────────┐  ┌──────────────────┐  ┌─────────┐      ┌──────────────┐
 │ Kamera / │→ │ JPEG / │→ │ AEAD seal        │→ │ GOP     │ ───→ │ AEAD open    │→ replay
 │ veri seti│  │ H.264  │  │ nonce=salt‖seq   │  │ imzası  │ UDP  │ (InvalidTag?)│  penceresi
 └──────────┘  └────────┘  │ AAD = başlık     │  │ Ed25519 │      └──────────────┘→ GOP doğrula
                           └──────────────────┘  └─────────┘                     → kod çöz
 El sıkışma: İHA ⇄ YKİ  imzalı X25519 → HKDF-SHA256 → (enc_key, nonce_salt, session_id)
```

Paket: `magic(2) ver(1) flags(1) session_id(8) seq(8) ts_us(8) len(4)` + şifreli yük + 16 B etiket.

## 3. Veri setleri

| Veri seti | İçerik | Neden uygun | Bağlantı |
|---|---|---|---|
| **VisDrone2019-VID** (önerilen) | 79 drone video dizisi, ~33 bin kare | En yaygın İHA video benchmark'ı; şehir/trafik sahneleri | github.com/VisDrone/VisDrone-Dataset |
| **UAVDT** | ~80 bin kare, farklı irtifa/hava koşulu | İrtifa ve gece/sis gibi koşulların sıkıştırma + şifreleme etkisi | sites.google.com/view/grli-uavdt |
| **UAV123** | 123 dizi, düşük irtifa takip | Kısa diziler, hızlı deneme; ROI (hedef kutusu) etiketi var | KAUST IVUL sitesi (UAV123) |
| **Stanford Drone Dataset** | Kampüs üstü kuşbakışı videolar | Hazır video formatı (dönüştürme gerekmez) | cvgl.stanford.edu/projects/uav_data |
| **AU-AIR** | Video + GPS/IMU/irtifa telemetri | Telemetri (metadata) de şifreleme/imzalama kapsamına alınabilir | bozcani.github.io/auairdataset |
| Xiph derf (yedek) | Standart kodek test videoları | Kodek karşılaştırmalarında referans | media.xiph.org/video/derf |

**Öneri:** VisDrone-VID *val* bölümünü (en küçüğü) indirin, 3–5 dizi seçin (gündüz/gece, yoğun/az hareket).
UAV123'teki hedef kutuları ROI şifreleme deneyi için kullanılabilir.

```bash
python scripts/prepare_dataset.py --seq-dir data/raw/VisDrone2019-VID-val/sequences/<dizi> --out data/processed/sample.mp4 --limit 300
```

## 4. Teknoloji

- **Python 3.11+**, `cryptography` (AES-GCM, ChaCha20-Poly1305, X25519, Ed25519, HKDF)
- **OpenCV** (video okuma/JPEG), **PyAV/FFmpeg** (H.264, NAL birimi seviyesinde seçici şifreleme – Faz 5)
- **NumPy / scikit-image / matplotlib** (metrikler ve grafikler), **pytest**
- İsteğe bağlı: Wireshark (paket yakalama ekran görüntüleri), Clumsy (Windows) / `tc netem` (Linux) ile kayıp-gecikme, Raspberry Pi (İHA bilgisayarı benzetimi)

## 5. Dosya yapısı

```
iha-sifreli-video/
├── config/default.yaml          # çözünürlük, algoritma, GOP boyutu
├── data/raw/ , data/processed/  # veri seti (git'e eklenmez)
├── src/uavsec/
│   ├── crypto/
│   │   ├── keys.py              # Ed25519 kimlik, X25519 ECDH, HKDF  ✅
│   │   ├── aead.py              # kare başına AES-GCM / ChaCha20     ✅
│   │   ├── perceptual.py        # AES-CTR tam kare / ROI şifreleme   ✅
│   │   └── chaotic.py           # lojistik harita (karşılaştırma)    ✅
│   ├── auth/
│   │   ├── signer.py            # GOP Ed25519 imzası                 ✅
│   │   └── replay.py            # kayan pencere                      ✅
│   ├── transport/
│   │   ├── packet.py            # başlık formatı                     ✅
│   │   └── udp.py               # el sıkışma, parçalama, UdpSender/UdpReceiver ✅
│   ├── video/source.py          # dosya/kamera/sentetik, JPEG        ✅
│   ├── video/codec.py           # JPEG / H.264 kodlayıcı, otomatik çözücü ✅
│   ├── experiments/
│   │   ├── metrics.py           # entropi, korelasyon, NPCR/UACI, PSNR/SSIM ✅
│   │   └── attacks.py           # bitflip, başlık, replay, drop, reorder    ✅
│   └── pipeline.py              # Sender / Receiver                  ✅
├── scripts/
│   ├── demo.py                  # uçtan uca demo + saldırılar        ✅
│   ├── gen_keys.py              # İHA / YKİ Ed25519 anahtarları      ✅
│   ├── udp_sender.py            # İHA: şifrele + gönder              ✅
│   ├── udp_receiver.py          # YKİ: doğrula + çöz + göster        ✅
│   ├── analyze_image_crypto.py  # AES vs kaotik görüntü analizi      ✅
│   └── prepare_dataset.py       # kare klasörü → MP4                 ✅
├── tests/                       # 19 test (güvenlik, UDP, codec, koruma) ✅
├── keys/                        # üretilen anahtarlar (git'e eklenmez)
├── notebooks/                   # grafikler / analiz
├── results/                     # çıktı görseller, CSV
└── docs/rapor/                  # rapor + sunum
```

## 6. Hızlı başlangıç

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q
python scripts/demo.py --attack all
python scripts/analyze_image_crypto.py --out results
```

### Ağ üzerinden (iki ayrı terminal veya iki bilgisayar)

```bash
python scripts/gen_keys.py --out keys
```
Terminal 1 — Yer Kontrol İstasyonu:
```bash
python scripts/udp_receiver.py --port 5600 --show --save results/received.mp4
```
Terminal 2 — İHA (`--loss 0.02` ile %2 datagram kaybı benzetimi):
```bash
python scripts/udp_sender.py --host 127.0.0.1 --port 5600 --video data/processed/sample.mp4 --fps 30 --loss 0.02
```
İki bilgisayarda: `--host` alıcının IP'si olur, `keys/` klasöründen İHA'ya `drone.key` + `gcs.pub`,
YKİ'ye `gcs.key` + `drone.pub` kopyalanır. Wireshark'ta UDP 5600'ü izleyip yükün okunamadığını gösterin.

**Örnek ölçüm (VisDrone, aynı makine, 640×360 JPEG, 30 FPS, %2 datagram kaybı):** 12,7 Mbit/s,
136/300 kare alındı, alınan karelerin **136/136'sı Ed25519 imzasıyla doğrulandı**, AEAD reddi 0.
(Gecikme ölçerken `--show` kullanmayın; pencere çizimi p95 değerini şişirir.)

### Codec seçimi: JPEG veya H.264

Tüm scriptler `--codec jpeg|h264` alır (alıcı türü kendisi algılar). H.264 ayarları gerçek zamanlı
İHA yayınına göredir: libx264 `ultrafast` + `zerolatency`, B-kare yok, I-kare aralığı = GOP imza aralığı.
Kare türü (I/P) paket başlığındaki `FLAG_KEYFRAME` ile taşınır ve AEAD ile doğrulanır.

```bash
python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack all
python scripts/udp_sender.py --video data/processed/sample.mp4 --codec h264 --loss 0.01
python scripts/udp_sender.py --video data/processed/sample.mp4 --codec h264 --loss 0.01 --protect all
```

**Koruma politikası (`--protect`):** Kritik paketlerin parçaları aynı `msg_id` ile iki kez gönderilir.
Alıcı her parça için hangi kopya gelirse onu kullanır ve paket tamamlanınca geç gelen kopyaları atar.
Böylece bir parçanın kayıp olasılığı p'den p²'ye düşer.

| Politika | Ne iki kez gider | Bant genişliği (H.264) |
|---|---|---|
| `none` | hiçbir şey | 5,2 Mbit/s |
| `key` | I-kareler + GOP imzası | 5,8 Mbit/s (+%10) |
| `all` | her paket | 10,5 Mbit/s (yine de JPEG'den az) |

VisDrone `uav0000086_00000_v`, 640×360, 300 kare:

| | JPEG (q=80) | H.264 (CRF=23) |
|---|---|---|
| Ortalama kare boyutu | 51,9 KB | 21,0 KB (I ≈ 69 KB, P ≈ 19 KB) |
| UDP parçası / kare | ≈ 39 | ≈ 16 |
| Bant genişliği @30 FPS | 12,9 Mbit/s | 5,2 Mbit/s |
| Kodlama + şifreleme + imza hızı | 270 FPS | 592 FPS |

### Deney: kayıp oranı taraması

```bash
python scripts/loss_sweep.py --video data/processed/sample.mp4 --seeds 5
```
Senaryolar (`--scenarios`): `jpeg`, `h264`, `h264+key`, `h264+all` (varsayılan: dördü birden).
Üretilenler: `results/loss_sweep.csv`, `results/loss_sweep.png` (3 panel: teslim, izlenebilirlik, bant genişliği),
`results/signature_design.png` (imza tasarımı karşılaştırması). VisDrone sonuçları (3 tohum ortalaması):

**Bozulmadan izlenemeyen kare (%)** — hata yayılımı dahil*:

| Datagram kaybı | JPEG (12,9 Mbit/s) | H.264 (5,2) | H.264 + I-kare/imza ×2 (5,8) | H.264 + tümü ×2 (10,5) |
|---|---|---|---|---|
| %0,5 | %18 | %70 | %59 | **%2** |
| %1 | %34 | %94 | %80 | **%2** |
| %2 | %57 | %96 | %87 | **%12** |
| %5 | %87 | %100 | %93 | **%37** |
| %10 | %98 | %100 | %97 | %83 |

**I-kare kaybı (%):** H.264'te %1 kayıpta %53, %5'te %100. `key` korumasıyla %5 kayba kadar **%0**, %10'da %30.

**İmzayla doğrulanan alınan kare (%):** H.264'te %1–%10 kayıpta %92–97. İmza 2 kez gönderilince
(`key`/`all`) %10 kayba kadar %98–100.

\* Hata yayılımı modeli: bir P-kare kaybolursa sonraki I-kareye kadar tüm kareler bozuk sayılır
(`video/codec.py: clean_frames`). Bu katı bir üst sınırdır; gerçek çözücüler hatayı kısmen gizler.
Kayıp benzetimi bağımsızdır (burst değil) ve kopyalar art arda gönderilir. Gerçek telsizde ani kayıplara
karşı kopyalar zamanda aralıklı gönderilmeli (interleaving). Uçtan uca gecikme tüm koşularda ort. 0,7–1,4 ms (loopback).

Yorumlar (raporun tartışma bölümü):
- **Ölçülen kayıp teorik `1-(1-p^c)^k` ile örtüşüyor** (k = parça sayısı, c = kopya sayısı).
- **H.264 ikilemi:** H.264 2,5 kat daha az bant genişliği kullanıyor ve yarı yarıya daha az kare kaybediyor.
  Ama P-kareler birbirine bağımlı olduğu için izlenebilir kare oranı JPEG'den **kötü**.
- **Yalnız I-kareyi korumak yetmiyor (ölçülmüş bulgu):** `key` koruması I-kare kaybını %5 kayba kadar sıfırlıyor
  ve maliyeti yalnızca +%10. Ama izlenebilirliği az iyileştiriyor (%1 kayıpta %94 → %80). Çünkü bozulmanın
  asıl kaynağı bir GOP'taki 29 P-kareden herhangi birinin kaybı. I-kare koruması bir sonraki GOP'un
  temiz başlamasını garanti ediyor; ancak GOP içindeki P-kare kaybı yine sonraki tüm kareleri bozuyor.
- **Her şeyi korumak (`all`) en iyi sonuç:** H.264 + tümü ×2, JPEG'den **daha az** bant genişliğiyle (10,5'e karşı
  12,9 Mbit/s) %1 kayıpta izlenemeyen kareyi %34'ten %2'ye indiriyor. Yani aynı bant bütçesinde
  "verimli sıkıştırma + tekrar" stratejisi, "sıkıştırmasız bağımsız kare" stratejisinden üstün.
- **Daha da iyi olabilir:** kısa GOP (ör. 10) / intra-refresh, kopya yerine XOR/Reed-Solomon FEC (daha az ek yük),
  NACK ile yeniden gönderim (gecikme pahasına).
- **İmza tasarımı:** Tek kök özet %0,5 kayıpta çöküyor. Kare başı özet listesi + imzanın 2 kez gönderilmesi
  %10 kayba kadar alınan karelerin ≥%98'ini imzayla doğruluyor.
- **Hiçbir koşuda (96 koşu) AEAD reddi veya geçersiz imza oluşmadı.** Kayıp, sahte bir karenin kabul edilmesine yol açmıyor.

### UDP protokolü
```
El sıkışma:  İHA ── HS(rol=0, eph_pub, Sign_drone(eph_pub)) ──▶ YKİ
             İHA ◀── HS(rol=1, eph_pub, Sign_gcs(eph_pub))  ── YKİ   (yanıt kaybolursa İHA aynı hello'yu tekrar yollar)
Veri:        AEAD paketi (≤ ~50 KB) → 1386 baytlık FR parçaları → UDP
Kapanış:     AEAD ile mühürlenmiş BYE (sahte "kapat" mesajı kabul edilmez)
```

## 7. Roadmap (≈10 hafta)

| Faz | Hafta | İş | Çıktı |
|---|---|---|---|
| **0. Literatür & tehdit modeli** | 1 | İHA video güvenliği, seçici şifreleme, MAVLink 2 imzalama, STANAG 4609 / MISB KLV; 5–8 makale | Tehdit modeli tablosu, ilgili çalışmalar |
| **1. Ortam & veri** | 2 | Ortam kurulumu, VisDrone/UAV123 indirme, MP4'e dönüştürme | `data/processed/*.mp4` |
| **2. Temel kriptografi** ✅ | 3 | AEAD kare şifreleme, imzalı ECDH, testler | iskelette hazır |
| **3. Doğrulama** ✅ | 4 | GOP imzası, replay penceresi, saldırı simülasyonu | `demo.py --attack all` |
| **4. Ağ katmanı** ✅ | 5–6 | UDP + parçalama, imza bekletme, kısmi GOP doğrulama, kayıp taraması | `udp_sender.py`, `udp_receiver.py`, `loss_sweep.py` |
| **5. Video kriptolojisi deneyleri** ◐ | 6–7 | ✅ H.264 desteği, JPEG karşılaştırması, I-kare/imza/tümü koruması (`--protect`). Kalan: (b) yalnız I-kare şifreleme, (c) ROI şifreleme ölçümü, kısa GOP / FEC denemesi | Karşılaştırma tablosu |
| **6. Ölçüm & analiz** | 8 | Entropi, histogram, korelasyon, NPCR/UACI, anahtar hassasiyeti; FPS, gecikme, ek yük, CPU; AES-GCM vs ChaCha20 | Grafikler (`notebooks/`) |
| **7. Rapor & sunum** | 9–10 | Rapor, canlı demo (saldırı yakalanırken), sınırlamalar | `docs/rapor/` |

### Raporda olması gereken deney tabloları
1. **Güvenlik analizi:** düz / AES-CTR / kaotik / AEAD için entropi, korelasyon (y/d/k), NPCR, UACI, histogram.
2. **Performans:** algoritma × çözünürlük (360p/720p/1080p) → FPS, kare başı gecikme (ms), ek yük (%).
3. **Saldırı matrisi:** bitflip, başlık değiştirme, replay, silme, sıra bozma, MITM → tespit edildi mi? (✓/✗)
4. **Seçici şifreleme ödünleşimi:** şifrelenen veri oranı vs. hız vs. görsel sızıntı (PSNR/SSIM).

### Bilinen sınırlamalar / tartışma konuları
- AES-CTR ve kaotik yöntemde NPCR ≈ 0: yayılma yok → her kare için benzersiz nonce şarttır.
- Kaotik şifreleme standart değildir; yalnız karşılaştırma için kullanılır.
- **GOP imza tasarımı (ölçülmüş bulgu):** İlk tasarım GOP için tek kök özet imzalıyordu; %1 datagram kaybında
  GOP'ların %100'ü doğrulanamadı. İmza yükü kare başı özet listesine çevrildi (GOP başına +960 B);
  artık gelen her kare ayrı ayrı doğrulanıyor. Daha küçük yük için alternatif: Merkle ağacı.
- Parçalama "önce mühürle, sonra parçala": tek parça kaybı = tüm kare kaybı
  (VisDrone 640×360: JPEG ≈ 39 parça/kare → %1 datagram kaybı ≈ %34 kare kaybı). Alternatif: FEC veya parça başına AEAD.
- Kaynak IP filtresi yalnızca kolaylık içindir; güvenlik AEAD ve imzadan gelir.
- Saldırgan İHA'nın eski hello mesajını tekrar yollayabilir, ancak efemeral gizli anahtarı bilmediği için oturum anahtarını elde edemez.
- Anahtar dağıtımı / sertifika (PKI) kapsam dışı; kimlik anahtarları önceden yüklenmiş varsayılıyor.
