# İHA'larda Şifreli Video İletimi ve Doğrulanması

İHA → Yer Kontrol İstasyonu (YKİ) video akışında **gizlilik, bütünlük, kaynak doğrulama,
tekrar saldırısı koruması ve inkâr edilemezlik** sağlayan, ölçülebilir bir prototip.
Siber Güvenlik ve Kriptoloji dersi proje çalışması.

| Öğrenci no | Ad Soyad | Başlıca katkı |
|---|---|---|
| 230601033 | İrem GÖK | Protokol ve iletim hattı, el sıkışma, PKI, seçici/ROI şifreleme, deneyler |
| 230601007 | Büşra ALAKA | ML-KEM hibrit anahtar değişimi, XOR-FEC, kademeli gizlilik, kriptografik ölçümler |
| 230601050 | Yağmur ORMAN | Doğrulama düzeltmeleri (son GOP imzası), benchmark düzeltmeleri, kayıtlı video segment şifreleme |

Belgeler: rapor `docs/rapor/IHA_Sifreli_Video_Proje_Raporu.pdf`, güvenlik analizi
[docs/rapor/guvenlik_analizi.md](docs/rapor/guvenlik_analizi.md), canlı demo adımları
[demo_runbook.md](demo_runbook.md), kayıtlı (MP4/MOV) video şifreleme [docs/dogrudan_video.md](docs/dogrudan_video.md).

## 1. Tehdit modeli

| Tehdit | Gerçek örnek | Karşı önlem (bu projede) |
|---|---|---|
| Pasif dinleme | Şifresiz İHA video yayınlarının dinlenmesi (2009 SkyGrabber vakası) | AES-256-GCM / ChaCha20-Poly1305 |
| Kare değiştirme / enjeksiyon | Sahte görüntü ile operatörü yanıltma | AEAD etiketi (başlık AAD dahil) |
| Tekrar (replay) | Eski kayıtları canlıymış gibi yayınlama | Sıra numarası + kayan pencere |
| MITM / sahte YKİ | Anahtar değişiminde araya girme | Sertifikalı, transcript imzalı el sıkışma (Ed25519 + ML-DSA-65) |
| "Şimdi kaydet, sonra çöz" | Trafiğin kuantum bilgisayarla ileride çözülmesi | X25519 + ML-KEM-768 hibrit anahtar değişimi |
| İnkâr / adli delil | "Bu görüntüyü İHA çekmedi" iddiası | GOP başına Ed25519 + ML-DSA-65 imzası |
| Anahtar ele geçirilmesi | İHA'nın düşürülüp ele geçirilmesi | Oturum anahtarı + ileri gizlilik, CA iptal listesi, parolalı anahtar |
| Hizmet engelleme | Sahte el sıkışma / sahte UDP parçası seli | Durumsuz çerez, hız sınırı, parça başına MAC |

Saldırgan modeli: **Dolev-Yao** (kanalı tamamen kontrol eder; okur, siler, değiştirir, tekrar gönderir).

## 2. Mimari

```
 İHA (Sender)                                                   YKİ (Receiver)
 ┌──────────┐  ┌────────┐  ┌──────────────────┐  ┌─────────┐      ┌──────────────┐
 │ Kamera / │→ │ JPEG / │→ │ AEAD seal        │→ │ GOP     │ ───→ │ AEAD open    │→ replay
 │ veri seti│  │ H.264  │  │ nonce=salt‖seq   │  │ imzası  │ UDP  │ (InvalidTag?)│  penceresi
 └──────────┘  └────────┘  │ AAD = başlık     │  │ Ed25519 │      └──────────────┘→ GOP doğrula
                           └──────────────────┘  └─────────┘                     → kod çöz
 El sıkışma v2: İHA ⇄ YKİ  3 mesaj, X25519 + ML-KEM-768, transcript imzası (Ed25519 + ML-DSA-65),
               HMAC anahtar onayı → HKDF-SHA256 → (enc_key, nonce_salt, session_id)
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

**Kullanılan:** VisDrone2019-VID *val* bölümü (7 dizi). Performans ölçümleri 7 dizide; sızıntı, ROI ve kayıp
deneyleri `uav0000086_00000_v` dizisinde yapıldı. ROI deneyinde VisDrone kutu etiketleri kullanıldı.
Diğer veri setleri alternatif olarak listelenmiştir.

```bash
python scripts/prepare_dataset.py --seq-dir data/raw/VisDrone2019-VID-val/sequences/<dizi> --out data/processed/sample.mp4 --limit 300
```

## 4. Teknoloji

- **Python 3.11+**, `cryptography` (AES-GCM, ChaCha20-Poly1305, X25519, Ed25519, HKDF)
- **OpenCV** (video okuma/JPEG), **PyAV/FFmpeg** (H.264, NAL birimi seviyesinde seçici şifreleme),
  **imageio-ffmpeg** (kayıtlı videoyu segmentlere bölme)
- **NumPy / scikit-image / matplotlib** (metrikler ve grafikler), **pytest**
- İsteğe bağlı: Wireshark (paket yakalama ekran görüntüleri), Clumsy (Windows) / `tc netem` (Linux) ile kayıp-gecikme, Raspberry Pi (İHA bilgisayarı benzetimi)

## 5. Dosya yapısı

```
iha-sifreli-video/
├── data/raw/ , data/processed/  # veri seti (git'e eklenmez)
├── src/uavsec/
│   ├── crypto/
│   │   ├── keys.py              # Ed25519 kimlik, X25519 ECDH, HKDF, alt anahtar, parolalı anahtar ✅
│   │   ├── handshake.py         # el sıkışma v2: transcript imzası (+ML-DSA), anahtar onayı, ML-KEM, çerez ✅
│   │   ├── pki.py               # CA sertifikası, iptal listesi (CRL), güven modelleri ✅
│   │   ├── pqc.py               # ML-KEM-768 (NIST FIPS 203) — B. Alaka            ✅
│   │   ├── aead.py              # kare başına AES-GCM / ChaCha20, tam + seçici mod ✅
│   │   ├── selective.py         # seçici şifreleme politikaları (all/key/slicehdr/none) ✅
│   │   ├── perceptual.py        # AES-CTR tam kare / ROI şifreleme   ✅
│   │   ├── chaotic.py           # lojistik harita (karşılaştırma)    ✅
│   │   └── two_tier.py          # kademeli gizlilik filtresi (ROI AES-CTR + arka plan mozaik) — B. Alaka ✅
│   ├── auth/
│   │   ├── signer.py            # GOP Ed25519 imzası                 ✅
│   │   └── replay.py            # kayan pencere                      ✅
│   ├── transport/
│   │   ├── packet.py            # başlık formatı                     ✅
│   │   ├── udp.py               # el sıkışma v2, parça MAC'i, FEC, öbek kayıp kanalı, hız sınırı ✅
│   │   └── fec.py               # XOR ileri hata düzeltme (k veri + 1 parite) — B. Alaka ✅
│   ├── video/source.py          # dosya/kamera/sentetik, JPEG        ✅
│   ├── video/codec.py           # JPEG / H.264 kodlayıcı, otomatik çözücü ✅
│   ├── video/klv.py             # KLV telemetri (MISB ST 0601 alt kümesi) ✅
│   ├── keystore.py              # anahtar/sertifika/güven modelini keys/'ten yükler ✅
│   ├── experiments/
│   │   ├── metrics.py           # entropi, korelasyon, NPCR/UACI, PSNR/SSIM ✅
│   │   ├── attacks.py           # bitflip, başlık, replay, drop, reorder    ✅
│   │   ├── crypto_metrics.py    # avalanche, yönlü korelasyon, histogram + χ² ✅
│   │   ├── leakage.py           # pasif saldırgan: gri I-kare, şifreli NAL'leri atma ✅
│   │   └── roi.py               # VisDrone etiketlerinden ROI maskesi / MB satırları ✅
│   └── pipeline.py              # Sender / Receiver                  ✅
├── scripts/
│   ├── demo.py                  # uçtan uca demo + saldırılar        ✅
│   ├── gen_keys.py              # CA + İHA/YKİ (Ed25519, ML-DSA-65) + sertifikalar + CRL ✅
│   ├── revoke.py                # sertifika iptali (ele geçirilen İHA) ✅
│   ├── udp_sender.py            # İHA: şifrele + gönder              ✅
│   ├── udp_receiver.py          # YKİ: doğrula + çöz + göster        ✅
│   ├── analyze_image_crypto.py  # AES vs kaotik görüntü analizi      ✅
│   ├── loss_sweep.py            # kayıp × codec × koruma deneyi      ✅
│   ├── selective_encryption.py  # seçici şifreleme: maliyet + sızıntı ✅
│   ├── roi_encryption.py        # ROI şifreleme: piksel vs slice     ✅
│   ├── run_benchmarks.py        # entropi/korelasyon grafikleri, FEC Monte Carlo — B. Alaka ✅
│   ├── prepare_dataset.py       # kare klasörü → MP4                 ✅
│   ├── iha_video_sifrele.py     # kayıtlı video: tek dosya AES-256-GCM (parola) — Y. Orman ✅
│   ├── iha_segment.py           # kayıtlı video: segmentlere böl + şifrele / çöz — Y. Orman ✅
│   └── iha_olcum.py             # kayıtlı video: süre, ek yük, bütünlük ölçümü — Y. Orman ✅
├── run_experiments.py           # master deney: diziler × codec × algoritma → master_metrics.csv ✅
├── tests/                       # 127 test (güvenlik, UDP, sertleştirme, bulanıklaştırma, segment) ✅
├── keys/                        # üretilen anahtarlar (gen_keys.py; git'e eklenmez, paylaşılmaz)
├── results/                     # çıktı görseller, CSV (scriptlerle yeniden üretilir)
├── docs/dogrudan_video.md       # kayıtlı video segment şifreleme rehberi
└── docs/rapor/                  # rapor (PDF/DOCX) + güvenlik analizi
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
İki bilgisayarda: `--host` alıcının IP'si olur. `keys/` klasöründen İHA'ya `drone.key`, `drone.crt`,
`drone_mldsa.key`, `ca.pub`, `crl.bin`; YKİ'ye `gcs.key`, `gcs.crt`, `gcs_mldsa.key`, `ca.pub`, `crl.bin` kopyalanır.
`ca.key` hiçbir cihaza kopyalanmaz (yalnız sertifika/iptal işlemleri yapılan makinede kalır).
Wireshark'ta UDP 5600'ü izleyip yükün okunamadığını gösterin.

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

### Master deney: diziler × codec × algoritma (`run_experiments.py`)

```bash
python run_experiments.py                                                    # klasördeki tüm diziler
python run_experiments.py --sequences uav0000086,uav0000117,uav0000339 --frames 200
python run_experiments.py --algs aes-128-gcm,aes-256-gcm,chacha20 --codecs h264
```

`data/raw/VisDrone2019-VID-val/sequences` altındaki dizileri otomatik bulur (en az 3 dizi gerekir;
bulunamayan isimler için uyarı verip mevcut olanları listeler). Her dizinin karelerini bir kez kodlar,
sonra her algoritmayla kare kare şifreler ve çözer. Çıktılar:
`results/master_metrics.csv` (her dizi × codec × algoritma için bir satır) ve
`results/master_metrics_meta.json` (CPU, Python, OpenSSL sürümü, parametreler).

| Sütun | Anlamı |
|---|---|
| `enc_ms_mean` / `dec_ms_mean` | Kare başına ortalama şifreleme / çözme süresi (her kare için 5 tekrarın medyanı) |
| `enc_throughput_mbs` | Kodlanmış kare baytı / toplam şifreleme süresi (MB = 10⁶ bayt) |
| `overhead_crypto_pct` | Paket başlığı (32 B) + AEAD etiketi (16 B), kare boyutuna oranla |
| `overhead_net_pct` | Kripto ek yük + datagram başına parça başlığı (14 B) + parça MAC'i (16 B) + IPv4/UDP başlığı (28 B) |
| `verified` | Çözülen her kare orijinaliyle birebir aynı mı |

Varsayılan algoritmalar AES-256-GCM ve ChaCha20-Poly1305'tir. AES-128, Grover algoritması altında ≈64 bit
güvenlik verir; kuantum sonrası hibrit anahtar değişimiyle tutarlı olmak için AES-256 kullanılır.

VisDrone val setinin 7 dizisinin ortalaması (dizi başına 150 kare; 720p'de 100 kare; Intel, OpenSSL 4.0.2, AES-NI):

| Çözünürlük | Codec | Algoritma | Kare | Şifreleme | Çözme | Şifreleme throughput | Kripto ek yük | Ağ dahil ek yük |
|---|---|---|---|---|---|---|---|---|
| 640×360 | JPEG | AES-256-GCM | 51,4 KB | 0,017 ms | 0,013 ms | 3697 MB/sn | %0,10 | %4,39 |
| 640×360 | JPEG | ChaCha20-Poly1305 | 51,4 KB | 0,024 ms | 0,019 ms | 2373 MB/sn | %0,10 | %4,39 |
| 640×360 | H.264 | AES-256-GCM | 22,2 KB | 0,005 ms | 0,006 ms | 4077 MB/sn | %0,24 | %4,63 |
| 640×360 | H.264 | ChaCha20-Poly1305 | 22,2 KB | 0,009 ms | 0,010 ms | 2403 MB/sn | %0,24 | %4,63 |
| 1280×720 | H.264 | AES-256-GCM | 56,6 KB | 0,026 ms | 0,015 ms | 2246 MB/sn | %0,10 | %4,40 |
| 1280×720 | H.264 | ChaCha20-Poly1305 | 56,6 KB | 0,037 ms | 0,023 ms | 1596 MB/sn | %0,10 | %4,40 |

Yorumlar:
- **AES-NI olan işlemcide AES-256-GCM, ChaCha20'den ≈1,4–1,7 kat hızlı.** ChaCha20 donanım AES desteği
  olmayan işlemciler (ör. bazı ARM uçuş bilgisayarları) için tasarlandı; orada sıralama tersine dönebilir.
  Bu projede ölçülmedi.
- **İki algoritma da darboğaz değil.** 30 FPS'te kare başına 33 ms bütçe var; 720p'de bile şifreleme 0,03 ms
  (bütçenin ≈ %0,1'i). Asıl maliyet video kodlamada.
- **Kripto ek yükü kare başına sabit 48 bayt.** Asıl ağ ek yükü IP/UDP başlıkları ve parça MAC'lerinden geliyor (≈ %4,5).
- AES-128 de ölçülebilir: `--algs aes-128-gcm,aes-256-gcm,chacha20`. `--size 1280x720` ile 720p ölçümü:
  `results/master_metrics_720p.csv`.

### Gelişmiş kriptografik analiz (`experiments/crypto_metrics.py`)

```bash
python src/uavsec/experiments/crypto_metrics.py --video data/processed/sample.mp4 --frame 45
```

Modül üç analiz sunar; fonksiyonlar kendi kodunuzda da kullanılabilir:

| Fonksiyon | Ne yapar |
|---|---|
| `key_avalanche(encrypt, veri, anahtar, trials)` | Anahtarın tek biti çevrilince şifreli çıktının yüzde kaç biti değişir (ideal ≈ %50) |
| `plaintext_avalanche(...)` | Aynı ölçüm, düz metnin tek biti için |
| `directional_correlation(orijinal, şifreli)` | Yatay, dikey ve çapraz komşu piksel korelasyonu, karşılaştırmalı sözlük olarak; `correlation_report()` tablo metni üretir |
| `plot_histograms(orijinal, şifreli, out)` | Görüntüler ve RGB histogramları yan yana; ki-kare düzgünlük testi ve entropi ile birlikte |

Hazır şifreleyiciler: `aes_ctr_image`, `aes_gcm_bytes` (16 B anahtar → AES-128, 32 B → AES-256),
`chacha20_bytes`, `chaotic_image`. Çıktılar: `results/histogram.png`, `results/histogram_kaotik.png`,
`results/crypto_metrics.json`.

VisDrone `uav0000086`, kare 45, 640×360:

**1) Avalanche etkisi** (32 rastgele anahtar biti; kaotik yöntemde 16 bit, 160×90 kare):

| Şifreleyici | Anahtar biti → çıktı değişimi | std | min–maks | Geçersiz anahtar | Düz metin biti → çıktı |
|---|---|---|---|---|---|
| AES-256-CTR (piksel) | **%50,00** | 0,02 | 49,97–50,04 | 0/32 | %0,0000 (1 bit) |
| AES-128-GCM (JPEG) | **%50,01** | 0,08 | 49,83–50,18 | 0/32 | %0,015 (yalnız etiket) |
| AES-256-GCM (JPEG) | **%50,01** | 0,08 | 49,84–50,18 | 0/32 | %0,014 |
| ChaCha20-Poly1305 (JPEG) | **%50,00** | 0,06 | 49,87–50,12 | 0/32 | %0,015 |
| Kaotik lojistik harita | %46,16 | **13,3** | **0,00**–50,11 | **3/16** | %0,0003 |

**2) Komşu piksel korelasyonu** (gri ton, tüm piksel çiftleri):

| Yön | Orijinal | AES-256-CTR | Kaotik |
|---|---|---|---|
| Yatay | 0,888 | 0,003 | −0,005 |
| Dikey | 0,836 | −0,002 | 0,001 |
| Çapraz | 0,788 | 0,001 | 0,004 |

**3) Histogram** (χ² < 293,25 ise düzgün dağılımdan ayırt edilemez; 255 sd, α = 0,05):

| | Entropi (ort.) | χ² (B / G / R) |
|---|---|---|
| Orijinal | 7,12 bit | 275 917 / 649 334 / 300 141 (düzgün değil) |
| AES-256-CTR | 7,9992 bit | 259 / 206 / 258 (üçü de düzgün) |
| Kaotik | 7,9992 bit | **303** / 214 / 276 (B kanalı sınırı aşıyor) |

Yorumlar:
- **Standart algoritmalar ideal avalanche gösteriyor.** AES ve ChaCha20'de anahtarın her biti çıktının ≈%50'sini
  değiştiriyor ve sapma çok küçük (std < 0,1).
- **Kaotik şifrelemede eşdeğer anahtarlar var (ölçülmüş bulgu).** x0'ın sondan ikinci mantis biti
  çevrildiğinde şifreli çıktı **hiç değişmiyor** (%0). Sebebi kayan nokta yuvarlaması: iki farklı x0 değeri ilk
  iterasyonda aynı double sayıya düşüyor. Ayrıca 16 denemenin 3'ünde üs bitleri x0'ı veya r'yi geçerli aralığın
  dışına itiyor. Sonuç: 128 bitlik "anahtar"ın etkin uzayı çok daha küçük. Bu, kaotik şifrelemenin
  standart sayılmamasının somut bir kanıtı.
- **Düz metin hassasiyeti ≈ 0 bir zayıflık değil.** AES-CTR, GCM ve ChaCha20 akış şifreleri; düz metnin 1 biti
  şifreli metnin yalnız 1 bitini değiştirir. GCM ve Poly1305'te etiket ≈%50 değişir, bu yüzden değişiklik tespit
  edilir. Güvenlik, her karede benzersiz nonce kullanılmasıyla sağlanıyor. Görüntü şifreleme literatüründeki
  "NPCR ≈ %99,6 olmalı" ölçütü bu tür modern şifreler için uygun bir ölçüt değil.
- **Kaotik yöntemde B kanalının χ² testinde başarısız olması tek başına kesin bir kanıt değil.** α = 0,05 düzeyinde
  20 testten biri tesadüfen başarısız olabilir. Kesin sonuç için birden fazla karede tekrarlanmalı.

### Deney: kayıp oranı taraması

```bash
python scripts/loss_sweep.py --video data/processed/sample.mp4 --seeds 5
```
Senaryolar (`--scenarios`): `jpeg`, `h264`, `h264+key`, `h264+all`, `h264+fec` (varsayılan: beşi birden).
Kayıp modeli: `--loss-model bernoulli|gilbert --burst L`, kopyaları zamana yaymak için `--interleave`.
Üretilenler: `results/loss_sweep.csv`, `results/loss_sweep.png` (3 panel: teslim, izlenebilirlik, bant genişliği),
`results/signature_design.png` (imza tasarımı karşılaştırması). VisDrone sonuçları (3 tohum ortalaması):

**Bozulmadan izlenemeyen kare (%)** — hata yayılımı dahil*:

| Datagram kaybı | JPEG (13,1 Mbit/s) | H.264 (5,3) | H.264 + I-kare/imza ×2 (5,8) | H.264 + tümü ×2 (10,6) | H.264 + XOR-FEC (6,8) |
|---|---|---|---|---|---|
| %0,5 | %18 | %73 | %57 | %1 | **%0** |
| %1 | %34 | %93 | %79 | **%6** | %7 |
| %2 | %57 | %96 | %86 | **%13** | %31 |
| %5 | %86 | %99 | %94 | **%52** | %81 |
| %10 | %98 | %100 | %97 | %88 | %97 |

(Parça MAC'li ikinci tur ölçümü; 5 senaryo × 8 kayıp oranı × 3 tohum = 120 UDP oturumu.)

**I-kare kaybı (%):** H.264'te %1 kayıpta %57, %5'te %90. `key` korumasıyla %5'te %13, %10'da %43.

**İmzayla doğrulanan alınan kare (%):** H.264'te %1–%10 kayıpta %85–90 (imza paketi kaybolan GOP'lar imzasız kalır).
İmza 2 kez gönderilince (`key`/`all`) veya FEC ile %10 kayba kadar %100.

\* Hata yayılımı modeli: bir P-kare kaybolursa sonraki I-kareye kadar tüm kareler bozuk sayılır
(`video/codec.py: clean_frames`). Bu katı bir üst sınırdır; gerçek çözücüler hatayı kısmen gizler.
Bu tablo bağımsız kayıp modeliyledir; öbek kayıp ve zamana yayılmış kopya sonuçları
"Güvenlik sertleştirmeleri" bölümündeki tabloda (`results/gilbert*/`).

Yorumlar:
- **Ölçülen kayıp teorik `1-(1-p^c)^k` ile örtüşüyor** (k = parça sayısı, c = kopya sayısı).
- **H.264 ikilemi:** H.264 2,5 kat daha az bant genişliği kullanıyor ve yarı yarıya daha az kare kaybediyor.
  Ama P-kareler birbirine bağımlı olduğu için izlenebilir kare oranı JPEG'den **kötü**.
- **Yalnız I-kareyi korumak yetmiyor (ölçülmüş bulgu):** `key` koruması I-kare kaybını %5 kayba kadar sıfırlıyor
  ve maliyeti yalnızca +%10. Ama izlenebilirliği az iyileştiriyor (%1 kayıpta %93 → %79). Çünkü bozulmanın
  asıl kaynağı bir GOP'taki 29 P-kareden herhangi birinin kaybı. I-kare koruması bir sonraki GOP'un
  temiz başlamasını garanti ediyor; ancak GOP içindeki P-kare kaybı yine sonraki tüm kareleri bozuyor.
- **Her şeyi korumak (`all`) en iyi sonuç:** H.264 + tümü ×2, JPEG'den **daha az** bant genişliğiyle (10,6'ya karşı
  13,1 Mbit/s) %1 kayıpta izlenemeyen kareyi %34'ten %6'ya indiriyor. Yani aynı bant bütçesinde
  "verimli sıkıştırma + tekrar" stratejisi, "sıkıştırmasız bağımsız kare" stratejisinden üstün.
- **XOR-FEC dörtte bir maliyetle aynı noktaya yakın:** %1 kayıpta %7 (ek yük %28). Kayıp arttıkça bir bloğa
  iki kayıp düşme olasılığı artar ve FEC geride kalır (%5'te %81). Öbek kayıpta bu fark büyür.
- **Daha da iyi olabilir:** kısa GOP (ör. 10) / intra-refresh, Reed-Solomon FEC (blok başına birden fazla
  kayıp), NACK ile yeniden gönderim (gecikme pahasına).
- **İmza tasarımı:** Tek kök özet %0,5 kayıpta çöküyor. Kare başı özet listesi + imzanın 2 kez gönderilmesi
  %10 kayba kadar alınan karelerin ≥%98'ini imzayla doğruluyor.
- **Hiçbir koşuda (120 koşu) AEAD reddi veya geçersiz imza oluşmadı.** Kayıp, sahte bir karenin kabul edilmesine yol açmıyor.

### Deney: seçici şifreleme

```bash
python scripts/selective_encryption.py --video data/processed/sample.mp4
python scripts/udp_sender.py --video data/processed/sample.mp4 --codec h264 --encrypt slicehdr
```

Soru: H.264'te karenin yalnızca bir kısmını şifrelemek yeterli mi? Bütün politikalarda **her bayt yine
AEAD ile doğrulanır** (seçici mod: şifreli bölgeler yerinde, açık baytlar AAD'de) ve GOP imzasına girer.
Yani politika yalnızca gizliliğin kapsamını değiştirir.

Saldırgan modeli (`experiments/leakage.py`): Anahtarı olmayan pasif dinleyici. Şifreli I-kare yerine aynı
ayarlarla kendi ürettiği gri bir I-kareyi koyar ve açık kalan kısımları standart bir H.264 çözücüyle çözer.

VisDrone, 640×360, H.264 CRF=23, 300 kare, AES-256-GCM:

| Politika | Şifrelenen bayt | Mühürle + aç | Saldırgan SSIM | Saldırgan kenar korelasyonu |
|---|---|---|---|---|
| `all` (tümü) | %100 | 18 µs/kare | 0,42 (= gri taban) | 0,00 |
| `key` (yalnız I-kare) | %10 | 25 µs/kare | 0,57 | **0,62** |
| `slicehdr` (slice başına ilk 32 B) | **%0,7** | 44 µs/kare | 0,42 | **0,00** |
| `none` (yalnız doğrulama) | %0 | 32 µs/kare | 0,96 | 0,99 |

(Süreler ölçümden ölçüme ±%50 oynuyor; değişmeyen sonuç şu: tam şifreleme her zaman en hızlısı.)

Görsel karşılaştırma `results/selective_leak.png` dosyasında. Yalnız I-kare şifrelendiğinde saldırgan
oyuncuları, saha çizgilerini ve pankart yazısını okunur şekilde görüyor.

Yorumlar:
- **"Yalnız I-kareyi şifrele" yaklaşımı güvensiz.** Literatürde sık önerilen bu yöntem verinin %10'unu
  şifreliyor ama yapının büyük kısmını sızdırıyor (kenar korelasyonu 0,62). Sebep şu: P-kareler fark
  (residual) ve intra bloklar taşıyor, saldırgan bunları sahte bir referans üzerine çözebiliyor.
- **Ne kadar değil, NEYİ şifrelediğin önemli.** Her slice'ın yalnızca ilk 32 baytını şifrelemek (%0,7),
  standart çözücü kullanan saldırgana karşı tam şifrelemeyle aynı sonucu veriyor (kenar ≈ 0).
- **Hız kazancı yok (ölçülmüş bulgu).** AES-NI olan bir işlemcide tam AES-GCM kare başına ≈ 8 µs
  şifreleme + 9 µs çözme (≈ 2,5 GB/s), yani darboğaz değil. Seçici modlar Python'daki bölme ve birleştirme kopyaları yüzünden
  daha yavaş. Seçici şifrelemenin hız avantajı ancak donanım AES desteği olmayan zayıf işlemcilerde
  (ör. mikrodenetleyici) ortaya çıkabilir. Bu bir hipotez, bu projede ölçülmedi.
- **Sınırlama:** Bu proje x264 `ultrafast` kullanıyor, bu da CAVLC demek (`cabac=0`, kare başına 3 slice).
  Kararlı bir saldırgan, CAVLC'de şifreli bölgeden sonra bit hizasını deneme-yanılmayla yeniden yakalamayı
  deneyebilir. Bu yüzden `slicehdr` "algısal" koruma sayılmalı. Tam gizlilik gerekiyorsa `all` kullanılmalı.
  Maliyeti zaten ihmal edilebilir.
- **Mühendislik notu:** `slicehdr` ilk sürümde JPEG verisindeki rastlantısal `00 00 01` dizilerini
  NAL sanıyor ve kareyi neredeyse açık bırakıyordu. Bunu test yakaladı. Artık Annex-B başlangıç koduyla
  başlamayan veri tamamen şifreleniyor.

### Deney: ROI (ilgi bölgesi) şifreleme

```bash
python scripts/roi_encryption.py                                  # ROI = kişiler (VisDrone kategori 1,2)
python scripts/roi_encryption.py --cats 3,10 --tag _araclar       # ROI = bisiklet/motosiklet (seyrek)
```

Senaryo: İHA kamu alanı üzerinde uçarken yalnız kişilerin (KVKK/GDPR) ya da yalnız hassas nesnelerin
gizlenmesi, sahnenin geri kalanının açık kalması. ROI, VisDrone etiketlerinden gelir. Karşılaştırılan yöntemler:

| Yöntem | Nasıl |
|---|---|
| `all` | Referans: tüm kare AEAD ile şifreli |
| `pixel` | Klasik görüntü şifreleme: ROI pikselleri AES-CTR ile karıştırılır, **sonra** H.264 ile kodlanır |
| `slice5` | Bit akışında: x264'ün varsayılan 5 slice'ından ROI'ye değenler şifreli (`roi_slice_regions`) |
| `slicerow` | Bit akışında: her MB satırı ayrı slice (`slice-max-mbs=40`), ROI satırları şifreli |

Bit akışı yöntemlerinde bütün baytlar AEAD ile doğrulanır ve yetkili alıcı akışı birebir çözer.
Sonuçlar (VisDrone, 640×360, H.264 CRF=23, 300 kare):

| | Kişiler (piksellerin %12'si, satırların %85'i) | | | Bisiklet/motosiklet (piksellerin %0,7'si, satırların %20'si) | | |
|---|---|---|---|---|---|---|
| **Yöntem** | Şifreli bayt | Saldırgan: ROI dışı görünürlük | Yetkili ROI PSNR | Şifreli bayt | Saldırgan: ROI dışı görünürlük | Yetkili ROI PSNR |
| `all` | %100 | 0,00 | 31,5 dB | %100 | 0,00 | 31,8 dB |
| `pixel` | %0 (+%61 bant!) | 0,93 | **9,9 dB** | %0 (+%5 bant) | 0,99 | **9,8 dB** |
| `slice5` | %100 | 0,00 | 31,5 dB | %52 | 0,60 | 31,8 dB |
| `slicerow` | %82 | 0,25 | 31,5 dB | **%27** | **0,80** | 31,8 dB |

"Görünürlük", saldırgan görüntüsündeki ROI dışı kenarların orijinalle korelasyonu (1 = sahne tamamen görünür).
Tüm yöntemlerde saldırganın ROI içi kenar korelasyonu ≈ 0, yani ROI dört yöntemde de gizli.
Görseller: `results/roi_view.png`, `results/roi_view_araclar.png`.

Yorumlar:
- **Piksel alanında ROI şifreleme kayıplı sıkıştırmayla bağdaşmıyor (ölçülmüş bulgu).** Şifreli pikseller
  H.264'ten geçince bozuluyor ve **yetkili alıcı da ROI'yi geri alamıyor** (PSNR ≈ 10 dB, görüntüde gürültü
  olarak kalıyor). Ayrıca gürültü sıkıştırılamadığı için bant genişliği %61 artıyor. Klasik görüntü şifreleme
  makaleleri (kaotik/NPCR/UACI, `analyze_image_crypto.py`) bu sorunu genellikle görmezden geliyor.
- **Bit akışı alanında ROI şifreleme tersine çevrilebilir ve neredeyse bedava.** Satır başına slice
  kullanmanın bant genişliği maliyeti yalnızca %1 (5,16 → 5,21 Mbit/s). Yetkili alıcı kayıpsız çözüyor.
- **Hassasiyet, slice yapısıyla sınırlı.** H.264 slice'ları yatay şeritler. ROI tüm kareye dağılmışsa
  (42 kişi, satırların %85'i), satır hassasiyeti bile sahnenin çoğunu şifrelemek zorunda kalıyor
  (görünürlük 0,25). ROI seyrekse (2 nesne), şifreli veri %27'ye iniyor ve sahne büyük ölçüde görünür kalıyor (0,80).
  Dikdörtgen bölgeler için HEVC tile'ları veya H.264 FMO (x264 desteklemiyor) gerekir; bu gelecek çalışma.
- **Üst veri sızıntısı:** Seçici paket indeksi açık. Hangi satırların şifreli olduğu, yani kişilerin
  hangi yükseklikte bulunduğu, ve şifreli slice boyutları (hareket miktarı) saldırgana görünür.
  Piksel yönteminde ise ROI maskesinin alıcıya ayrıca iletilmesi gerekir.
- **ROI, etiketler (ya da nesne tespiti) kadar iyi olabilir.** Etiketlenmemiş kişiler (ör. kare 45'teki alt
  sıradaki oyuncular) her yöntemde açık kalıyor. Gerçek sistemde bu bir dedektör (ör. YOLO) gerektirir ve onun
  kaçırdıkları sızıntıdır.

### UDP protokolü
```
Çerez:       İHA ── M1 ──▶ YKİ ; İHA ◀── çerez = HMAC(sır, adres ‖ 30 sn dilim ‖ SHA-256(M1)) ── YKİ
             (YKİ hiçbir durum tutmaz, imza/ML-KEM işi yapmaz; sahte kaynak adresli sel çerezi alamaz)
El sıkışma:  İHA ── çerez ‖ M1 (eph X25519, ML-KEM açık anahtarı, sertifika, zaman, imza[lar]) ──▶ YKİ
             İHA ◀── M2 (eph X25519, ML-KEM kapsülü, sertifika, transcript imza[ları], HMAC onayı) ── YKİ
             İHA ── M3 (transcript imza[ları], HMAC onayı) ──▶ YKİ   (kayıpta aynı M1 tekrar; YKİ aynı M2'yi verir)
             imza[lar] = Ed25519 [+ ML-DSA-65, tarafın anahtarı varsa; sertifikada varsa zorunlu]
Veri:        AEAD paketi → MAC'li FR parçaları (+ isteğe bağlı FP parite) → UDP
Kapanış:     son eksik GOP'un imzası + AEAD ile mühürlenmiş BYE (sahte "kapat" kabul edilmez)
```

### Kuantum sonrası hibrit anahtar değişimi, FEC ve kademeli gizlilik (B. Alaka, `busra/analiz-ve-raporlama`)

```bash
python scripts/run_benchmarks.py
```

| Modül | Ne yapar | Durum |
|---|---|---|
| `crypto/pqc.py` + `keys.make_hybrid_*_hello` / `derive_hybrid_session` | X25519 sırrı ‖ **ML-KEM-768** (NIST FIPS 203) sırrı → HKDF. Saldırganın oturum anahtarını bulması için ikisini de kırması gerekir ("şimdi kaydet, sonra çöz" saldırısına karşı). İki taraf da anahtar/kapsülünü imzalar; ML-KEM açık anahtarı ve kapsülü HKDF'e bağlanır | 8 test. UDP el sıkışması v2'nin varsayılanı (el sıkışma mesajları parçalanarak taşınır) |
| `transport/fec.py` | Her k veri parçasına 1 XOR parite; bloktaki herhangi 1 kayıp kurtarılır | 4 test. `--protect fec` ile `UdpSender`'a bağlı |
| `crypto/two_tier.py` | ROI'ler AES-CTR ile karıştırılır (+%15 kenar payı), arka plan mozaiklenir | Kütüphane + 7 test. **Gizlilik filtresidir, şifreleme değil:** mozaik geri alınamaz; yetkili alıcıya iletim için `roi_slice_regions` kullanın |

FEC Monte Carlo sonucu (`fec.FecBlock` ile; 16 parça/kare = VisDrone H.264; bağımsız kayıp; 4000 deneme):

| Datagram kaybı | Korumasız | XOR-FEC k=4 (ek yük %25) | Kopya ×2 (ek yük %100) |
|---|---|---|---|
| %1 | %85,4 | **%99,7** | %99,8 |
| %3 | %60,3 | %96,7 | %98,5 |
| %5 | %43,8 | %91,0 | %96,5 |
| %10 | %19,1 | %71,0 | %85,7 |

XOR-FEC, düşük kayıpta kopya gönderiminin neredeyse aynısını **dörtte bir maliyetle** sağlıyor. Yüksek kayıpta
(bir blokta 2+ kayıp) geride kalıyor. FEC sonradan `--protect fec` seçeneği olarak UDP'ye bağlandı.

Merge sırasında yapılan düzeltmeler:
- **`pqc.py` gerçek ML-KEM-768 ile değiştirildi.** İlk sürüm, Kyber boyutlarına doldurulmuş X448 ECDH kullanıyordu.
  X448 de Shor algoritmasıyla kırılabildiği için kuantum sonrası güvenlik sağlamıyordu. Arayüz korundu; gerçek
  FIPS 203 gerçeklemesiyle birlikte çalışabilirlik testi eklendi.
- **`two_tier.py` anahtar akışı tekrarı düzeltildi.** Aynı karedeki tüm ROI'ler aynı (anahtar, sayaç) ile şifreleniyordu
  (two-time pad: iki ROI'nin XOR'u düz metinlerin XOR'unu sızdırıyordu). Artık her (kare, ROI) çifti ayrı bir sayaç bloğu alıyor.
- **`run_benchmarks.py`:** FEC eğrisi teorik formül yerine `FecBlock` ile Monte Carlo benzetimi oldu. Eski formül parite paketinin
  kaybını hesaba katmıyordu. Kopya ×2 karşılaştırması eklendi, VisDrone karesi ve rastgele anahtar kullanılıyor.
- Üretilmiş `results/*.png|csv` dosyaları ve bunları depoya alan `.gitignore` değişikliği merge'e alınmadı (scriptle yeniden üretilebilir).

### Güvenlik sertleştirmeleri (ikinci tur)

Proje içi güvenlik incelemesinde bulunan eksikler kod üzerinden kapatıldı.
Hepsi `tests/test_hardening.py` (26 test) ve `tests/test_fuzz.py` (6 test, 2.800'den fazla rastgele girdi) ile sınandı.

| Konu | Ne yapıldı | Nerede / nasıl kullanılır |
|---|---|---|
| El sıkışma | **v2:** 3 mesaj (SIGMA / TLS 1.3 tarzı). İmzalar tüm transcript'i kapsar, HMAC ile anahtar onayı var. Saat farkı ölçülür. Kimlik imzaları da Ed25519 + ML-DSA-65 hibrit (üçüncü tur) | `crypto/handshake.py`; UDP varsayılanı |
| Kuantum sonrası | X25519 + **ML-KEM-768** hibriti varsayılan. ML-KEM'siz el sıkışma reddedilir (düşürme koruması). GOP imzası **Ed25519 + ML-DSA-65** hibrit; hibrit zorunluyken yalnız Ed25519 imza reddedilir. | `--no-pq`, `--no-pq-sign`, `--allow-classic` |
| PKI | CA imzalı sertifikalar (rol, süre, seri, İHA'nın ML-DSA anahtarı) ve CA imzalı **iptal listesi** | `gen_keys.py`, `revoke.py --serial N` |
| Anahtar saklama | Gizli anahtarlar **parolalı PKCS#8** | `UAVSEC_KEY_PASS` ortam değişkeni |
| Anahtar yenileme | Her 2¹⁶ pakette tek yönlü HKDF ratchet; eski anahtarlar silinir (oturum içi ileri gizlilik) | `FrameCipher(rekey_bits=16)` |
| Parça bütünlüğü | Her UDP parçası, ayrı bir alt anahtarla **BLAKE2s-128 MAC** taşır. Tek sahte datagramla kare düşürme açığı kapandı | `transport/udp.py` |
| Anahtar bağlayıcılık | GOP imzası şifreli paketin yanında **düz metnin özetini** de bağlar (AES-GCM'in "invisible salamanders" zaafına karşı) | `auth/signer.py` |
| Tazelik | Gecikmiş kare/üst veri reddedilir. Referans, el sıkışmada ölçülen saat farkı | `--max-age-ms 500`, `demo.py --attack delay` |
| Telemetri | **KLV** (MISB ST 0601 alt kümesi: zaman, enlem, boylam, irtifa, yön) şifreli ve videoyla aynı imzada | `--klv`, `demo.py --attack forgemeta` |
| Hizmet engelleme | Durumsuz çerez (üçüncü tur), el sıkışma hız sınırı (jeton kovası). Seq sıçrama sınırı (2¹⁵) ve 8 ardışık paketle yeniden senkron | `UdpReceiver(hs_rate=…)`, `--no-cookie` |
| Trafik analizi | Tam şifrelemede kareleri sabit blok boyutuna **dolgulama** (bayrak AAD'de) | `--pad 4096` |
| Kayba dayanıklılık | **XOR-FEC** iletime bağlandı. Öbek kayıp modeli (Gilbert–Elliott) ve zamana yayılmış kopyalar eklendi | `--protect fec`, `--loss-model gilbert`, `--interleave` |
| Seçici şifreleme | CABAC'lı x264 ayarıyla ölçüm | `selective_encryption.py --preset superfast` |
| Bulanıklaştırma | Paket, seçici indeks, birleştirici, el sıkışma, sertifika ve KLV ayrıştırıcılarına mutasyonlu girdi | `tests/test_fuzz.py` |

Uçtan uca örnek (CA modu, %2 kayıp, FEC, KLV, adli teslim):
```bash
python scripts/gen_keys.py --out keys
python scripts/udp_receiver.py --port 5600 --delivery verified --max-age-ms 500
python scripts/udp_sender.py --port 5600 --video data/processed/sample.mp4 --codec h264 --loss 0.02 --protect fec --klv
```
Ölçülen: 293/300 kare teslim edildi, **FEC 95 parçayı kurtardı**, kare ve üst veri dahil 593/593 paket hibrit imzayla
doğrulandı, 300 KLV paketi geldi. İHA tarafında şifreleme + imzalama + gönderim kare başına ort. 2,7 ms
(ML-DSA imzası GOP başına ≈ 1,8 ms).

**Kayba dayanıklılık: bağımsız ve öbek kayıp** (VisDrone H.264, 300 kare, 3 tohum; "bozuk" = hata yayılımı dahil izlenemeyen kare):

| Senaryo | Bant | %1 bağımsız | %5 bağımsız | %1 öbek (L = 4) | %5 öbek (L = 4) |
|---|---|---|---|---|---|
| H.264 korumasız | 5,3 Mbit/s | %93 | %99 | %60 | %95 |
| H.264 + XOR-FEC k=4 | 6,8 Mbit/s | **%7** | %81 | %45 | %87 |
| H.264 + tümü ×2 | 10,6 Mbit/s | %6 | %52 | %4 | %37 |
| H.264 + tümü ×2, zamana yayılmış | 10,6 Mbit/s | — | — | **%0,8** | **%26** |

- **Bağımsız kayıpta** FEC, %1 kayıpta kopya ×2'nin neredeyse aynısını dörtte bir ek maliyetle sağlıyor.
- **Öbek kayıpta** (gerçek telsize daha yakın) FEC çöküyor, çünkü bir bloğa birden fazla kayıp düşüyor. Zamana
  yayılmış kopyalar en iyi sonucu veriyor.
- Sonuç: kanal modeli bilinmeden "en iyi koruma" seçilemez. Gerçek telsizde öbek uzunluğu ölçülmeli.
- Seçici şifreleme CABAC ile (`--preset superfast`): `slicehdr` verinin %1,3'ünü şifreliyor, kenar sızıntısı 0,000;
  yalnız I-kare 0,535. CABAC aritmetik kodlama olduğu için CAVLC'deki yeniden senkronizasyon kaygısı pratikte ortadan kalkıyor.

### Teslim modları: canlı ve adli (`--delivery`)

```bash
python scripts/udp_receiver.py --port 5600 --delivery verified --save results/delil.mp4
python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack forge --delivery verified
python scripts/demo.py --video data/processed/sample.mp4 --codec h264 --attack dropsig
```

| Mod | Davranış | Gecikme (UDP, 30 FPS, GOP 30) |
|---|---|---|
| `immediate` (varsayılan) | AEAD'den geçen kare hemen gösterilir. İçeriden sahte kare GOP imzası gelince sıra numarasıyla **tespit** edilir | ort. 0,96 ms |
| `verified` (adli) | Kareler tamponlanır, yalnızca İHA'nın Ed25519 imzası doğrulanınca teslim edilir. Sahte veya imzasız kare **hiç gösterilmez** | ort. 499 ms, p95 935 ms (≈ 1 GOP) |

Her iki modda da imza paketleri gelmezse **olay bazlı imza alarmı** verilir (`[alarm]` satırı, `stats.sig_alarms`).
Alarm kapanırken eksik seq deseni incelenir: yalnız imza paketleri eksikse "seçici düşürme (saldırı şüphesi)"
(`stats.sig_alarms_selective`), veri paketleri de eksikse "kanal kaybı olabilir" olarak etiketlenir.
Yeni saldırılar: `--attack forge` (oturum anahtarını bilen içeriden sahte kare) ve `--attack dropsig` (imza paketlerini silme).
`verified` modu kayıplı kanalda `--protect key` ile kullanın; imza paketi kaybolan GOP'un kareleri teslim edilmez.

**Güvenlik analizi:** Saldırı matrisi (her satır testlerle ve canlı çalıştırmayla doğrulandı), kapatılan açıklar,
bilinen sınırlamalar ve doğrulanmış kaynakça için bkz. [docs/rapor/guvenlik_analizi.md](docs/rapor/guvenlik_analizi.md).
Canlı demo adımları: [demo_runbook.md](demo_runbook.md).

### Üçüncü tur: hibrit kimlik imzası, çerez, alarm sınıflandırması, kayıtlı video

| Konu | Ne yapıldı | Kanıt |
|---|---|---|
| El sıkışma kimlik imzası | M1/M3 (İHA) ve M2 (YKİ) tarafın ML-DSA-65 anahtarı varsa ayrıca ML-DSA ile imzalanır. Sertifikada ML-DSA anahtarı varsa imza zorunludur; `FLAG_PQSIG` bayrağını silmek Ed25519 imzasını bozar. `gen_keys.py` YKİ için de ML-DSA anahtarı üretip sertifikaya bağlar | `tests/test_handshake_pq.py` |
| Durumsuz çerez | YKİ ilk M1'e yalnız bir HMAC çereziyle yanıt verir; pahalı iş (imza, sertifika, ML-KEM) ancak çerezi geri getiren adres için yapılır | `test_udp_spoofed_hello_flood_costs_no_signature_work` |
| Alarm sınıflandırması | Seçici imza düşürme ile kanal kaybı ayrılır | `test_alarm_classifies_selective_signature_drop` |
| Son GOP imzası (Y. Orman) | Akış 30'un katında bitmezse son grup da imzalanır; adli modda son kareler artık teslim ediliyor | `test_clean_shutdown_delivers_every_frame_in_verified_mode` |
| Benchmark (Y. Orman) | Ölçülmeyen AES-GCM satırı kaldırıldı, "Orijinal" satırına uydurma FPS yazılmıyor; `cryptography>=47` (ML-KEM için gerekli) | `scripts/run_benchmarks.py` |
| Kayıtlı video (Y. Orman) | MP4/MOV kaydını segmentlere bölüp AES-256-GCM ile şifreleme. Merge sırasında: scrypt klasör başına bir kez, segment anahtarı HKDF ile; segment numarası AAD'ye bağlandı (yer değiştirme saldırısı), eksik/fazla segment kontrolü ve testler eklendi | `tests/test_segment.py`, [docs/dogrudan_video.md](docs/dogrudan_video.md) |

## 7. Bilinen sınırlamalar

- **Donanım güvenliği yok:** gizli anahtarlar parolalı dosyada; TPM / secure element / HSM kullanılmıyor.
- **Üst veri sızıntısı:** paket zamanlaması, boyutlar (dolgu yalnız tam şifrelemede), I-kare periyodu ve seçici
  moddaki şifreli satır indeksi görünür; sabit bit hızı (CBR) uygulanmadı.
- **Tazelik referansı el sıkışmadaki gecikmedir:** el sıkışma anında gecikme ekleyen saldırgan referansı kaydırabilir.
  Kesin çözüm güvenilir zaman (GPS/PTP).
- **Alarm sınıflandırması sezgiseldir:** imzalarla birlikte veri paketlerini de düşüren saldırgan "kanal kaybı" gibi görünür
  (alarm yine verilir).
- **Biçimsel doğrulama yok:** el sıkışma Tamarin/ProVerif ile modellenmedi; SRTP/DTLS gibi standartların yerine geçmez.
- **Deney kapsamı:** loopback üzerinde ölçüldü; gerçek telsiz ve gömülü donanım testi yapılmadı. Sızıntı/ROI/kayıp
  deneyleri tek dizide.
- **Kapsam dışı:** MAVLink komut kanalı, GPS sahteleme, telsiz karıştırma, H.265/AV1.
- AES-CTR ve kaotik yöntemde NPCR ≈ 0: yayılma yok → her kare için benzersiz nonce şarttır.
  Kaotik şifreleme standart değildir; yalnız karşılaştırma için kullanılır.
- **GOP imza tasarımı (ölçülmüş bulgu):** İlk tasarım GOP için tek kök özet imzalıyordu; %1 datagram kaybında
  GOP'ların %100'ü doğrulanamadı. İmza yükü kare başı özet listesine çevrildi (GOP başına +960 B);
  artık gelen her kare ayrı ayrı doğrulanıyor. Daha küçük yük için alternatif: Merkle ağacı.
- Parçalama "önce mühürle, sonra parçala": tek parça kaybı = tüm kare kaybı. FEC (`--protect fec`) ve kopyalar
  (`--protect key|all`, `--interleave`) bunu azaltır.
- Kaynak IP filtresi yalnızca kolaylık içindir; güvenlik AEAD ve imzadan gelir.
- Eski bir M1'in tekrarı oturum açtırmaz: YKİ M2 üretir ama İHA'nın efemeral gizli anahtarı bilinmeden M3 (HMAC
  onayı) üretilemez.
