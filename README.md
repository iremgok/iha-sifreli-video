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
├── tests/                       # 13 test (güvenlik + UDP loopback)  ✅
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

**Örnek ölçüm (aynı makine, 640×360, 60 FPS, %1 datagram kaybı):** 8,25 Mbit/s,
şifrele+imzala+gönder ort. 0,40 ms/kare, uçtan uca gecikme ort. 2,0 ms (p95 5,8 ms),
125/150 kare alındı, alınan karelerin **125/125'i Ed25519 imzasıyla doğrulandı**, AEAD reddi 0.

### Deney: kayıp oranı taraması

```bash
python scripts/loss_sweep.py --video data/processed/sample.mp4 --seeds 5
```
`results/loss_sweep.csv` ve `results/loss_sweep.png` üretir (3 panel). Sentetik videoyla ilk sonuçlar
(640×360, ≈13 parça/kare, GOP=30, 3 tohum):

| Datagram kaybı | Kare kaybı | Tek kök özet (ilk tasarım) | Kare başı özet (mevcut) | Gecikme ort / p95 |
|---|---|---|---|---|
| %0 | %0 | %100 | %100 | 0,3 / 0,9 ms |
| %1 | %13 | **%0** | %100 | 0,4 / 1,0 ms |
| %5 | %51 | %0 | %92 | 0,5 / 1,3 ms |
| %10 | %75 | %0 | %85 | 0,7 / 1,8 ms |

Yorumlar:
- (a) Ölçülen kare kaybı teorik `1-(1-p)^k` eğrisiyle örtüşüyor → kayıp, parça sayısıyla büyüyor.
  Çözüm yönleri: daha düşük çözünürlük/bit hızı, H.264 (daha küçük kareler), FEC.
- (b) Mevcut tasarımda %100'ün altına inilmesinin tek nedeni **imza paketinin kendisinin kaybolması**
  (o GOP'un kareleri şifreyle doğrulanır ama imzasız kalır). İyileştirme: imza paketini 2 kez göndermek.
- Hiçbir kayıp oranında AEAD reddi veya geçersiz imza oluşmadı: kayıp, sahte kabule yol açmıyor.
- Gecikme loopback üzerinde ölçüldü (yalnız işlem maliyeti); gerçek telsiz bağlantısında ağ gecikmesi eklenir.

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
| **4. Ağ katmanı** ✅ | 5–6 | UDP + parçalama, imza bekletme, kısmi GOP doğrulama. Kalan: kayıp oranı (%0–10) × kare kaybı / gecikme grafiği | `udp_sender.py`, `udp_receiver.py` |
| **5. Video kriptolojisi deneyleri** | 6–7 | (a) Tam kare AEAD, (b) yalnız I-kare (H.264 NAL) şifreleme, (c) ROI şifreleme, (d) kaotik yöntem | Karşılaştırma tablosu |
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
  (%1 datagram kaybı ≈ %13–17 kare kaybı, 640×360 JPEG ≈ 13 parça/kare). Alternatif: FEC veya parça başına AEAD.
- Kaynak IP filtresi yalnızca kolaylık içindir; güvenlik AEAD ve imzadan gelir.
- Saldırgan İHA'nın eski hello mesajını tekrar yollayabilir, ancak efemeral gizli anahtarı bilmediği için oturum anahtarını elde edemez.
- Anahtar dağıtımı / sertifika (PKI) kapsam dışı; kimlik anahtarları önceden yüklenmiş varsayılıyor.
