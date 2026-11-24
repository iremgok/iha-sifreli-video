# Canlı Demo Runbook — İHA'larda Şifreli Video İletimi

Sınav/jüri sunumunda adım adım takip edilecek. Bütün komutlar **PowerShell**'de ve **proje kök klasöründe**
(projenin açıldığı klasör, örn. `C:\iha-sifreli-video`) çalıştırılır. Aşağıdaki çıktılar geliştirme makinesinde gerçekten alındı.
Oturum kimliği, süreler (ms/µs) ve FPS her çalıştırmada biraz değişir; diğer sayılar aynı kalır.

| Bölüm | Ne gösteriliyor | Süre |
|---|---|---|
| 0. Hazırlık | Ortam, ön kontrol | sunumdan önce |
| 1. Kurulum kontrolü | Sanal ortam + 127 test | ~15 sn |
| Adım 1 | VisDrone kareleri + ROI maskeleme | ~45 sn |
| Adım 2 | H.264 slice tabanlı seçici şifreleme + bant genişliği | ~5 sn (+ isteğe bağlı 15 sn canlı UDP) |
| Adım 2c–2d (isteğe bağlı) | İçeriden sahte kare, sahte telemetri, gecikme, iptal | ~15 sn |
| Adım 3 | Saldırgan simülasyonu + sızıntı analizi | ~55 sn |
| Kapanış | 3 cümlelik özet | ~30 sn |

---

## 0. Sunumdan önce (bir gün önce / 30 dakika önce)

- [ ] Kurulum (internet gerekir, yalnızca bir kez, ~1,5 dk):
  ```powershell
  cd <proje-klasoru>
  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  ```
- [ ] Veri yerinde mi? Şu iki yol mevcut olmalı:
  ```powershell
  Test-Path data\raw\VisDrone2019-VID-val\sequences\uav0000086_00000_v
  Test-Path data\raw\VisDrone2019-VID-val\annotations\uav0000086_00000_v.txt
  ```
  İkisi de `True` yazmalı.
- [ ] Anahtarlar ve sertifikalar var mı? `keys\ca.pub`, `keys\drone.crt`, `keys\drone_mldsa.key` olmalı.
  Yoksa (veya eski biçimdeyse):
  ```powershell
  python scripts\gen_keys.py --out keys
  ```
  **Beklenen (son satırlar):**
  ```
  Mod: CA — sertifikalar 365 gün geçerli (İHA seri 1, YKİ seri 2), iptal listesi boş
  Gizli anahtarlar: parolasız — UAVSEC_KEY_PASS ile parola verin
  ```
- [ ] **B planı:** Canlı çalıştırma bozulursa göstermek için hazır görselleri yedekle:
  ```powershell
  Copy-Item results results_yedek -Recurse -Force
  ```
- [ ] Terminal yazı tipini büyüt (Ctrl + fare tekerleği), iki PowerShell penceresi aç (canlı UDP için).
- [ ] Bildirimleri kapat, gereksiz programları kapat (süre ölçümlerini etkiler).
- [ ] Sunum sırasında internet **gerekmez**.

---

## 1. Ortamın hazırlanması ve sanal ortamın aktifleştirilmesi

```powershell
cd <proje-klasoru>
```
```powershell
.\.venv\Scripts\Activate.ps1
```
Komut isteminin başında `(.venv)` görünmeli.

> **Activate.ps1 "betik çalıştırma devre dışı" hatası verirse** (yalnız bu pencere için geçerli, kalıcı değil):
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> ```
> sonra `.\.venv\Scripts\Activate.ps1` komutunu tekrarla.

Türkçe karakterler bozuk görünürse:
```powershell
$env:PYTHONIOENCODING = "utf-8"
```

Ön kontrol (testler):
```powershell
python -m pytest -q
```
**Beklenen çıktı:**
```
........................................................................ [ 67%]
..................................                                       [100%]
127 passed in 15.10s
```

**Jüriye söyle:**
- "Sistemin 106 otomatik testi var: anahtar değişimi, şifreleme, değiştirme/tekrar saldırıları, UDP iletimi, seçici ve ROI şifreleme, içeriden sahte kare, imza silme, sertifika iptali, kuantum sonrası el sıkışma ve 2.800'den fazla rastgele girdiyle bulanıklaştırma."
- "Hepsi geçiyor; şimdi canlı gösteriyorum."

---

## Adım 1 — VisDrone karelerinin okunması ve ROI maskeleme

### 1a. Kareleri videoya dönüştür (~4 sn)
```powershell
python scripts\prepare_dataset.py --seq-dir data\raw\VisDrone2019-VID-val\sequences\uav0000086_00000_v --out data\processed\sample.mp4 --limit 300
```
**Beklenen çıktı:**
```
300 kare -> data\processed\sample.mp4
```

**Jüriye söyle:**
- "VisDrone, en yaygın İHA video veri seti. Bu dizi bir basketbol sahası üzerinde uçuş; 1344×756 kareleri 640×360'a indiriyoruz."

### 1b. ROI maskeleme ve ROI şifreleme deneyi (~36 sn)
```powershell
python scripts\roi_encryption.py
```
**Beklenen çıktı:**
```
ROI (kategori 1,2): piksellerin %12.2'i, MB satırlarının %85'i; kare başına ort. 42.5 nesne
all        5.16 Mbit/s  şifreli %100.0  saldırgan ROI 0.00 / dış 0.00  yetkili ROI 31.5 dB / dış 33.8 dB
pixel      8.30 Mbit/s  şifreli %  0.0  saldırgan ROI -0.03 / dış 0.93  yetkili ROI 9.9 dB / dış 31.1 dB
slice5     5.16 Mbit/s  şifreli % 99.9  saldırgan ROI 0.00 / dış 0.00  yetkili ROI 31.5 dB / dış 33.8 dB
slicerow   5.21 Mbit/s  şifreli % 81.6  saldırgan ROI -0.00 / dış 0.25  yetkili ROI 31.5 dB / dış 33.8 dB
Kaydedildi: results/roi_encryption.csv, roi_encryption.png, roi_view.png
```
Beklerken (36 sn) konuş: "ROI'yi VisDrone'un kişi etiketlerinden çıkarıyoruz; kare başına ortalama 42 kişi var."

Görseli aç:
```powershell
start results\roi_view.png
```

**Jüriye söyle (görselde üst satır = saldırgan, alt satır = yetkili alıcı):**
- "Amaç: kişileri gizle (KVKK), sahneyi açık bırak."
- "**Piksel-ROI** (klasik görüntü şifreleme): saldırgan kişileri göremiyor AMA **yetkili alıcı da geri alamıyor** — 9,9 dB. Çünkü şifreli pikseller H.264'ün kayıplı sıkıştırmasında bozuluyor. Üstelik bant genişliği %61 artıyor (5,16 → 8,30 Mbit/s)."
- "**Slice-ROI** (bizim yöntem): şifrelemeyi sıkıştırmadan SONRA, bit akışında yapıyoruz. Yetkili alıcı birebir çözüyor (31,5 dB = sıkıştırma kalitesi), maliyet yalnızca %1."
- "Sınırlama: H.264 slice'ları yatay şerit. 42 kişi her yere dağılınca satırların %85'ini şifrelemek gerekiyor. Seyrek ROI'de (`--cats 3,10`) yalnızca %27'si şifreleniyor."

---

## Adım 2 — H.264 slice tabanlı seçici şifreleme ve bant genişliği

> `src/uavsec/crypto/selective.py` bir **kütüphane modülü**dür (politikalar: `all`, `key`, `slicehdr`, `none`);
> doğrudan çalıştırılmaz. Politika, gönderim scriptlerine `--encrypt` ile verilir.

### 2a. Seçici şifreleme + saldırılar (~1 sn)
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --encrypt slicehdr --attack all
```
**Beklenen çıktı:**
```
[el sıkışma] v2 oturum=607492db2669befb  anahtar değişimi=X25519+ML-KEM-768  imza=Ed25519+ML-DSA-65  alg=aes-gcm  codec=h264
[gönderici] 300 kare, 542 FPS (kodlama+şifreleme+imza)
[boyut]     ort. 21.0 KB/kare  (5.16 Mbit/s @30 FPS)
[alıcı]     289 kare kabul, 2099 paket/s
[ek yük]    %1.10  (70980 bayt)
[ret]       AEAD=2  replay=1  format=0  gecikmiş=0
[GOP imza]  tam=3  kısmi=7  GEÇERSİZ=0  (imzayla doğrulanan paket: 289/289)
[alarm]     imza alarmı=0 (imzasız kare 0)  sahte kare=0
[teslim]    immediate: 289 kare uygulamaya/ekrana verildi
   - AEAD etiketi geçersiz (değiştirilmiş paket)
   - AEAD etiketi geçersiz (değiştirilmiş paket)
   - GOP 0-29 kısmen doğrulandı: 27/30 kare (eksik seq: [5, 12, 13])
   ...
   - tekrar saldırısı: seq=3
```
(`oturum`, `FPS`, `paket/s` değişir; diğerleri aynı kalır.)

Karşılaştırma için tam şifreleme (aynı bant genişliği):
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --encrypt all
```
`[boyut]` satırı yine `5.16 Mbit/s` olmalı.

**Jüriye söyle:**
- "Önce el sıkışma: X25519 + ML-KEM-768 hibrit (kuantum sonrası), tüm transcript imzalı ve HMAC ile anahtar onaylı — ortadaki adam ve kuantum sonrası modu düşürme saldırıları reddedilir."
- "`slicehdr`: her H.264 slice'ının yalnızca **ilk 32 baytı** şifreleniyor — verinin **%0,7**'si. Ama paketin **her baytı** yine AES-GCM ile doğrulanıyor."
- "Bant genişliği: 5,16 Mbit/s — tam şifrelemeyle aynı. Toplam ek yük %1,1; bunun çoğu her 30 karede bir gönderilen 3,3 KB'lık ML-DSA (kuantum sonrası) imzası."
- "Saldırılar: değiştirilen 2 paket (`AEAD=2`) ve tekrar gönderilen 1 paket (`replay=1`) reddedildi; %2 kayıp yüzünden bazı GOP'lar 'kısmen' doğrulandı ama **gelen 289 karenin 289'u İHA'nın hibrit imzasıyla doğrulandı**, `GEÇERSİZ=0`."

### 2b. (İsteğe bağlı, etkileyici) Canlı UDP iletimi — iki terminal (~15 sn)
**Terminal 1** (Yer Kontrol İstasyonu — önce bu):
```powershell
python scripts\udp_receiver.py --port 5600 --show
```
Beklenen: `0.0.0.0:5600 dinleniyor (immediate teslim, güven=ca, iptal edilen 0), İHA bekleniyor ...`

**Terminal 2** (İHA):
```powershell
python scripts\udp_sender.py --port 5600 --video data\processed\sample.mp4 --codec h264 --encrypt slicehdr --fps 30
```
**Beklenen (Terminal 2):**
```
Oturum kuruldu: 297a660d2bada096  anahtar değişimi=X25519+ML-KEM-768  güven=ca  kimlik + GOP imzası=Ed25519 + ML-DSA-65
  alg=aes-gcm  codec=h264  koruma=none  şifreleme=slicehdr  dolgu=yok  KLV=kapalı
300 kare / 10.0 s  (30.0 FPS)
datagram: 4913  benzetimle düşürülen: 0
bant genişliği: 5.33 Mbit/s
```
**Beklenen (Terminal 1, video penceresi kapandıktan sonra):**
```
kabul edilen kare : 300
geç gelen kopya/parite: 0   MAC'i geçersiz parça: 0
reddedilen        : AEAD=0 replay=0 format=0 sıçrama=0 gecikmiş=0
GOP imzası        : tam=10 kısmi=0 GEÇERSİZ=0
imzayla doğrulanan: 300/300 paket (kare + üst veri)
el sıkışma        : reddedilen=0 hız sınırına takılan=0
oturum BYE ile mi : evet
```
**Jüriye söyle:** "İki taraf da CA imzalı sertifikasını gösterdi, iptal listesi kontrol edildi. Gerçek UDP üzerinden 30 FPS, 5,33 Mbit/s (IP/UDP başlıkları ve parça MAC'leri dahil); her UDP parçası ayrı bir anahtarla doğrulanıyor, sahte parça kareyi düşüremiyor. Pencerede gördüğünüz her kare şifre çözüldükten ve imzası doğrulandıktan sonra gösteriliyor. Oturum sonu (BYE) da kimliği doğrulanmış bir mesaj."

> Pencere `q` ile erken kapatılabilir. Port meşgulse her iki komutta `--port 5601` kullan.

---

### 2c. (İsteğe bağlı, güçlü) İçeriden saldırgan ve adli mod (~3 sn)

Oturum anahtarını bilen biri (ör. ele geçirilmiş yer istasyonu yazılımı) 7. kareyi sahtesiyle değiştiriyor.
Önce canlı mod:
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --attack forge
```
**Beklenen (son satırlar):**
```
[ret]       AEAD=0  replay=0  format=0  gecikmiş=0
[GOP imza]  tam=9  kısmi=0  GEÇERSİZ=1  (imzayla doğrulanan paket: 299/300)
[alarm]     imza alarmı=0 (imzasız kare 0)  sahte kare=1
[teslim]    immediate: 300 kare uygulamaya/ekrana verildi
   - GOP 0-29: 1 kare İHA imzasıyla uyuşmuyor (sahte kare, seq [7]) — GÖSTERİLMİŞ OLABİLİR
```
Sonra adli mod:
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --attack forge --delivery verified
```
**Beklenen:**
```
[teslim]    verified: 299 kare uygulamaya/ekrana verildi (tutulan 1)
   - GOP 0-29: 1 kare İHA imzasıyla uyuşmuyor (sahte kare, seq [7]) — gösterilmedi
```
İmza paketlerini silme saldırısı:
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --attack dropsig
```
**Beklenen:**
```
[alarm]     imza alarmı=1 (imzasız kare 300)  sahte kare=0
   - ALARM: seq 0'dan itibaren imza gelmiyor; kaynak doğrulanamıyor (imza paketleri silinmiş/kaybolmuş olabilir)
```

**Jüriye söyle:**
- "AES-GCM simetrik: anahtarı bilen yer istasyonu da 'geçerli' paket üretebilir. `AEAD=0` — şifre katmanı bunu yakalayamıyor."
- "Ama her 30 karede İHA kendi hibrit imzasını (Ed25519 + ML-DSA-65) gönderiyor; imza hem şifreli paketi hem düz metni bağlıyor ve **hangi karenin** sahte olduğunu söylüyor: seq 7."
- "Canlı modda kare 1 saniyeden kısa süre görünmüş olabilir. Adli modda kareler imza doğrulanana kadar bekletiliyor: sahte kare **hiç gösterilmedi**. Bedeli ≈ 1 GOP gecikme (UDP'de ortalama 0,5 sn)."
- "Saldırgan imzaları silerse sistem sessiz kalmıyor: tek bir alarm olayı açılıyor."
- "Bu iki açığı, kendi saldırı matrisimizi çalıştırırken bulduk ve kapattık."

### 2d. (İsteğe bağlı) Sahte telemetri, gecikme saldırısı ve iptal (~10 sn)

Sahte konum (KLV telemetri imzalı; içeriden biri 6. konum kaydını değiştiriyor):
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --klv --attack forgemeta --delivery verified
```
**Beklenen (son satırlar):**
```
[teslim]    verified: 300 kare uygulamaya/ekrana verildi (tutulan 1)
[KLV]       299 telemetri paketi teslim edildi (SENTETİK konum)
   - GOP 0-29: 1 kare İHA imzasıyla uyuşmuyor (sahte kare, seq [11]) — gösterilmedi
```
Gecikme saldırısı (saldırgan 10 paketi 1 sn bekletip iletiyor):
```powershell
python scripts\demo.py --video data\processed\sample.mp4 --frames 300 --codec h264 --attack delay --max-age-ms 500
```
**Beklenen:** `[ret] ... gecikmiş=10` ve `GECİKMİŞ paket (seq 40, ... ms > 500 ms)` satırları.

İptal (İHA düşürüldü varsayımı; anahtarların KOPYASI üzerinde):
```powershell
Copy-Item keys keys_demo -Recurse -Force
python scripts\revoke.py --keys keys_demo --serial 1
python scripts\udp_receiver.py --keys keys_demo --port 5601
```
İkinci terminalde `python scripts\udp_sender.py --keys keys_demo --port 5601 --frames 10`.
**Beklenen (Terminal 1):** `REDDEDİLDİ 127.0.0.1:... — sertifika reddedildi: sertifika iptal edilmiş (seri 1)`.
İHA tarafı `yer istasyonu yanıt vermedi` ile biter (ret nedeni saldırgana bildirilmez). Bitince `Ctrl+C`
ve `Remove-Item keys_demo -Recurse`.

**Jüriye söyle:**
- "Konum ve zaman bilgisi de videoyla aynı imzanın içinde: sahte koordinat adli modda hiç gösterilmedi."
- "Paketi geciktiren saldırganı, el sıkışmada ölçülen saat farkıyla yakalıyoruz; ortak saat gerekmiyor."
- "Düşürülen bir İHA'nın sertifikası iptal edilince yer istasyonu onunla hiç konuşmuyor."

---

## Adım 3 — Saldırgan simülasyonu ve sızıntı analizi (~50 sn)

```powershell
python scripts\selective_encryption.py --video data\processed\sample.mp4
```
**Beklenen çıktı:**
```
all       şifreli %100.0  ek yük  48.0 B/kare  mühürle    6.7 µs  aç    8.1 µs  saldırgan: SSIM 0.424  kenar 0.000
key       şifreli % 10.0  ek yük  49.9 B/kare  mühürle    9.9 µs  aç   10.6 µs  saldırgan: SSIM 0.572  kenar 0.618
slicehdr  şifreli %  0.7  ek yük  90.0 B/kare  mühürle   18.0 µs  aç   18.0 µs  saldırgan: SSIM 0.424  kenar 0.000
none      şifreli %  0.0  ek yük  50.0 B/kare  mühürle   10.9 µs  aç   11.1 µs  saldırgan: SSIM 0.959  kenar 0.990
taban (düz gri görüntü): SSIM 0.420  kenar 0.000
Kaydedildi: results\selective_encryption.csv, results\selective_encryption.png, results\selective_leak.png
```
(µs değerleri değişir; `şifreli %`, `SSIM` ve `kenar` aynı kalır.)

Beklerken (50 sn) konuş: "Saldırganın anahtarı yok. Şifreli I-karenin yerine kendi ürettiği gri bir I-kare koyuyor; şifreli slice'ları atıp açık kalanları standart bir H.264 çözücüyle çözüyor."

Görselleri aç:
```powershell
start results\selective_leak.png
```
```powershell
start results\selective_encryption.png
```

**Jüriye söyle:**
- "Kenar korelasyonu: saldırganın görüntüsünün orijinalle yapısal benzerliği. 0 = hiçbir şey görmüyor, 1 = her şeyi görüyor."
- "**Literatürde sık önerilen 'yalnız I-kareyi şifrele'** yöntemi verinin %10'unu şifreliyor ama **sızdırıyor: 0,62**. Görselde oyuncular, saha çizgileri, hatta pankart yazısı okunuyor — çünkü açık P-kareler fark bilgisini taşıyor."
- "**Bizim `slicehdr`** verinin yalnızca **%0,7**'sini şifreliyor ve sızıntı **0** — tam şifrelemeyle aynı. Ders: *ne kadar* değil, *neyi* şifrelediğin önemli."
- "Dürüst not: Hız kazancı yok — AES-NI'li işlemcide tam şifreleme zaten kare başına ~7 µs. Ayrıca `slicehdr` standart çözücüye karşı ölçüldü; CAVLC'de kararlı bir saldırgan yeniden senkronizasyon deneyebilir. Tam gizlilik için `all` öneriyoruz, maliyeti ihmal edilebilir."

---

## Kapanış (30 sn)

**Jüriye söyle:**
1. "Gizlilik, bütünlük, tekrar koruması ve inkâr edilemezlik birlikte sağlandı; hiçbir deneyde sahte kare kabul edilmedi."
2. "Ölçülmüş üç bulgu: yalnız I-kare şifreleme sızdırır; piksel alanında ROI şifreleme kayıplı sıkıştırmayla bozulur; kaotik şifrelemede eşdeğer anahtarlar var."
3. "Şifreleme maliyeti darboğaz değil (kare başına µs mertebesi); asıl mühendislik problemi kayıplı kanalda kayba dayanıklılık."

---

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| `Activate.ps1 ... betik çalıştırma devre dışı` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` (yalnız bu pencere) |
| `ModuleNotFoundError: av / cv2 / ...` | Sanal ortam aktif değil → komut isteminde `(.venv)` var mı? Yoksa `.\.venv\Scripts\Activate.ps1` |
| `FileNotFoundError ... annotations` veya `Dizi klasörü bulunamadı` | Yanlış klasördesin → proje kök klasörüne `cd` ile geç |
| `OSError ... address already in use` (UDP) | Önceki alıcı açık kalmış: pencereyi kapat ya da `--port 5601` |
| UDP alıcı `İHA bekleniyor ...`da kalıyor | Önce alıcıyı, sonra göndericiyi başlattın mı? Portlar aynı mı? |
| Türkçe karakterler `�` görünüyor | `$env:PYTHONIOENCODING = "utf-8"` |
| Bir script çok yavaş / zaman yok | `results_yedek\` içindeki hazır görselleri aç: `start results_yedek\selective_leak.png` |
| Görsel yeniden üretilemedi | Aynı: B planı görselleri `results_yedek\` içinde |

Daha kısa bekleme gerekiyorsa Adım 1b ve 3'e `--frames 150` eklenebilir (süre yaklaşık yarıya iner;
sayılar birkaç birim değişir, sonuçların yönü aynı kalır).

---

## Olası jüri soruları (kısa cevaplar)

| Soru | Cevap |
|---|---|
| Neden AES-GCM? | Tek adımda gizlilik + bütünlük (AEAD); AES-NI ile ≈ 4 GB/sn. ChaCha20 donanım AES'i olmayan işlemciler için alternatif (`run_experiments.py`). |
| Nonce tekrar ederse? | GCM'de felaket. Nonce = oturum tuzu ‖ 64-bit sıra numarası; her oturum yeni anahtar (efemeral ECDH), sayaç asla tekrar etmez. |
| İmza varken AEAD neden? / AEAD varken imza neden? | AEAD simetrik: anahtarı bilen yer istasyonu da sahte kare üretebilir. Ed25519 imzası "bu görüntüyü bu İHA çekti" der (inkâr edilemezlik); testte sahte kare imzayla yakalandı. |
| Paket kaybında ne oluyor? | Kare başı özet listesiyle gelen her kare ayrı doğrulanıyor; ilk tasarımda (tek kök) %0,5 kayıpta imzalar %0'a düşüyordu (`signature_design.png`). |
| Paket kaybına karşı ne yaptınız? | `--protect fec`: her 4 parçaya 1 XOR parite (+%28 bant). %1 bağımsız kayıpta bozulmadan izlenemeyen kare %93 → %7; kopya ×2 (+%100) %6. Öbek kayıpta FEC zayıflar (%45); zamana yayılmış kopyalar en iyisi (%0,8) (`loss_sweep.png`, `results/gilbert*`). |
| NPCR neden ~0? | AES-CTR/GCM akış şifresi; düz metnin 1 biti şifreli metnin 1 bitini değiştirir. Güvenlik benzersiz nonce'tan gelir; bu ölçüt modern şifreler için uygun değil. |
| Gerçek İHA'da çalışır mı? | Protokol taşıma bağımsız (UDP); loopback'te ölçüldü. Sertifika/iptal (sade bir PKI) var; iki bilgisayar/telsiz testi, gömülü donanım ve TPM/secure element kapsam dışı (`docs/rapor/guvenlik_analizi.md` 2.7). |
