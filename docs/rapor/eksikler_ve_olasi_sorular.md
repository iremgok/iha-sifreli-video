# Eksikler, Tutarsızlıklar ve Olası Hoca Soruları

Bu belge, sunumdan önce projenin **zayıf noktalarını dürüstçe** listeler ve her biri için öğretmenin
sorabileceği soruya hazır bir cevap verir. "Kanıt" sütunları, projede ilgili ölçüm veya kodun nerede olduğunu gösterir.

**Önem:** 🔴 Yüksek (sunumda mutlaka sorulur / iddiayı çürütebilir) · 🟠 Orta · 🟢 Düşük

---

## 0. Düzeltme durumu (ikinci tur)

Aşağıdaki bölümler, sorunların **ilk tespit edildiği hali** anlatır. Sonradan kodda yapılan düzeltmeler bu tabloda
özetlenmiştir; ayrıntı ve kanıtlar için `docs/rapor/guvenlik_analizi.md` 2.5–2.6 ve README'deki
"Güvenlik sertleştirmeleri" bölümüne bakın. **✅ Kapandı · ◐ Kısmen · ❌ Açık (kod dışı)**

| # | Konu | Durum | Ne yapıldı / ne kaldı |
|---|---|---|---|
| 1.1 | Özgün protokol | ◐ | El sıkışma SIGMA/TLS 1.3 kalıplarına yaklaştırıldı. Hâlâ özgün ve biçimsel olarak doğrulanmadı; SRTP/DTLS'in yerine geçmez (aşağıdaki karşılaştırma tablosu) |
| 1.2 | Transcript ve anahtar onayı | ✅ | El sıkışma v2: 3 mesaj, transcript imzası, HMAC anahtar onayı |
| 1.3 | Anahtar yaşam döngüsü | ◐ | ✅ Anahtar yenileme (2¹⁶ paket), parolalı anahtar, CA + iptal listesi · ❌ TPM / secure element (donanım) |
| 1.4 | İnkâr edilemezlik sınırları | ◐ | ✅ İmzaya düz metin özeti (anahtar bağlayıcılık), ML-DSA hibrit imza · ❌ Anahtar emaneti / kayıt politikası (kurumsal karar) |
| 1.5 | Kuantum sonrası | ◐ | ✅ ML-KEM UDP'de varsayılan + düşürme reddi, ML-DSA GOP imzası, AES-256 varsayılan · ❌ El sıkışma kimlik imzaları yalnız Ed25519 |
| 1.6 | `slicehdr` algısal koruma | ◐ | ✅ CABAC ile ölçüldü (sızıntı 0,000, aritmetik kodlamada yeniden senkron pratikte yok) · ❌ Şifreli satır indeksi üst veri olarak görünür |
| 2.1 | Parça enjeksiyonu DoS | ✅ | Parça başına BLAKE2s MAC |
| 2.2 | El sıkışma DoS | ◐ | ✅ Hız sınırı · ❌ Durumsuz çerez (sahte kaynaklı sel meşru İHA'yı geciktirebilir) |
| 2.3 | Gecikme saldırısı | ✅ | `--max-age-ms` + el sıkışmada saat farkı (referans: el sıkışmadaki gecikme) |
| 2.4 | İHA tehdit modelinin geri kalanı | ◐ | ✅ KLV telemetri imzalı · ❌ MAVLink, GPS sahteleme, jamming |
| 2.5 | Trafik analizi | ◐ | ✅ Boyut dolgusu (`--pad`) · ❌ Zamanlama / CBR |
| 2.6 | İçeriden pencere kaydırma | ◐ | ✅ Sıçrama sınırı + yeniden senkron · içeriden saldırgan sınır içinde hâlâ DoS yapabilir |
| 3.1 | Yalnız loopback | ❌ | İki bilgisayar + gerçek Wi-Fi/telsiz testi gerekiyor |
| 3.2 | Gömülü donanım | ❌ | Raspberry Pi / Jetson ölçümü yok |
| 3.3 | Yalnız 360p | ✅ | 720p ölçüldü (`master_metrics_720p.csv`); H.265/AV1 ❌ |
| 3.4 | Bağımsız kayıp modeli | ✅ | Gilbert–Elliott öbek kaybı ve zamana yayılmış kopyalar ölçüldü |
| 3.5 | Dar veri seti | ◐ | Master deney 7 dizi; diğer deneyler tek dizi |
| 3.6 | Güçlü (ML) saldırgan | ❌ | Kenar sızıntısından görüntü onaran saldırgan modellenmedi |
| 3.7 | İstatistik | ◐ | 3 tohum; güven aralıkları yalnız grafiklerde (min–maks) |
| 3.8 | Bulanıklaştırma | ✅ | `tests/test_fuzz.py` |

**SRTP / DTLS ile karşılaştırma (1.1 sorusuna hazırlık):**

| Özellik | SRTP + DTLS-SRTP (RFC 3711 / 5764) | Bu proje |
|---|---|---|
| Paket şifreleme + bütünlük | AES-GCM/CM + HMAC, paket başına | AES-GCM / ChaCha20-Poly1305, kare başına |
| Tekrar koruması | Kayan pencere | Kayan pencere + sıçrama sınırı |
| Anahtar değişimi | DTLS el sıkışması (X.509) | v2 el sıkışma, sade sertifika + CRL, **hibrit ML-KEM** |
| Kaynak doğrulama (inkâr edilemezlik) | Yok (simetrik) | **GOP imzası** (Ed25519 + ML-DSA, düz metin bağlamalı) |
| Seçici / ROI şifreleme | Yok | `slicehdr`, slice-ROI |
| Telemetri bağlama | Ayrı kanal | KLV aynı imzada |
| Olgunluk / biçimsel analiz | Yüksek (standart, yaygın) | Ders projesi, test edilmiş ama biçimsel doğrulanmamış |

---

## 1. Kriptografik tasarımda tartışmalı veya eksik noktalar

### 1.1 🔴 Kendi protokolümüzü yazdık ("roll your own crypto")
- **Durum:** El sıkışma, paket formatı, tekrar koruması ve parçalama özgün bir tasarım. Endüstride aynı işi
  **SRTP** (RFC 3711, RTP için AES-GCM + tekrar penceresi), **DTLS 1.3 / DTLS-SRTP** (anahtar değişimi),
  **QUIC**, **WireGuard** veya **IPsec** yapar. İHA dünyasında kontrol kanalı için **MAVLink 2 imzalama** vardır.
- **Risk:** Biçimsel olarak doğrulanmamış, kendi yazdığımız bir protokolün gözden kaçmış açıkları olabilir.
  Bu belgedeki 2.1 bulgusu bunun bir örneği.
- **Cevap:** "Amacımız ders kapsamında mekanizmaları **görünür ve ölçülebilir** kılmaktı. Temel bileşenler
  standart ve denetlenmiş (AES-GCM, X25519, Ed25519, HKDF, ML-KEM; `cryptography`/OpenSSL). Gerçek bir sistemde
  taşıma katmanında SRTP veya DTLS kullanılmalı; bizim katkımız bunun üstüne eklenebilecek parçalar:
  GOP imzası (inkâr edilemezlik), seçici/ROI şifreleme analizi ve kayıp altında doğrulama."
- **Eklenebilir:** Rapora SRTP ile karşılaştırma tablosu (neyi aynı yapıyoruz, neyi ek veriyoruz).

### 1.2 🔴 El sıkışmada transcript bağlama ve anahtar onayı yok
- **Durum:** Her taraf yalnızca **kendi** efemeral açık anahtarını imzalıyor (`keys.make_hello`). İmza; karşı
  tarafın anahtarını, rolü, oturum bağlamını veya protokol sürümünü kapsamıyor. Ayrıca **anahtar onayı**
  (TLS'teki *Finished* mesajı) yok: iki tarafın aynı anahtarı türettiği ancak ilk video paketinde anlaşılıyor.
- **Risk:** Ön-dağıtılmış kimlik anahtarları sayesinde bilinen pratik bir saldırı yok (MITM testleri geçiyor),
  ancak tasarım SIGMA / TLS 1.3 gibi kanıtlanmış yapılardan zayıf. "Bilinmeyen anahtar paylaşımı" ve
  sürüm düşürme gibi saldırılara karşı biçimsel güvence yok.
- **Eklenebilir:** İmzayı `Sign(rol ‖ sürüm ‖ eph_İHA ‖ eph_YKİ ‖ kimlik_İHA ‖ kimlik_YKİ)` üzerinden atmak ve
  HKDF'ten türetilen bir anahtarla MAC'lenmiş "onay" mesajı eklemek. İleri düzey: el sıkışmayı
  **Tamarin / ProVerif** ile modellemek.

### 1.3 🔴 Anahtar yaşam döngüsü: yenileme yok, kimlik anahtarları diskte açık
- **Oturum içi anahtar yenileme (rekey) yok.** Uzun bir görevde tek bir AES-GCM anahtarı kullanılıyor.
  Nonce tekrarı olmuyor (64 bit sayaç), ama iyi uygulama, belirli paket sayısı veya süre sonunda anahtarı
  yenilemektir; bu aynı zamanda oturum içinde ileri gizlilik sağlar.
- **Kimlik anahtarları şifresiz dosyada** (`keys/drone.key`). **İHA düşürülür/ele geçirilirse** anahtar okunur;
  saldırgan İHA kimliğine bürünüp sahte video imzalayabilir.
- **İptal (revocation) ve PKI yok:** ele geçirilmiş bir İHA anahtarını geçersiz kılmanın yolu yok.
- **Cevap:** "Kapsam dışı bıraktık ve raporda belirttik. Gerçek sistemde gizli anahtar TPM / secure element /
  HSM içinde tutulur (dışarı çıkarılamaz), sertifika ve iptal listesi (CRL/OCSP) kullanılır. İleri gizlilik
  sayesinde ele geçirme **geçmiş** oturumların gizliliğini bozmaz."

### 1.4 🔴 "İnkâr edilemezlik" iddiasının sınırları
- **Durum:** GOP imzası **şifreli paketlerin** özetini imzalıyor (encrypt-then-sign).
- **Sınır 1:** İmza "bu şifreli metni bu İHA üretti" der. İçeriği üçüncü bir tarafa (mahkeme) kanıtlamak için
  **oturum anahtarının da açıklanması** gerekir; anahtar emaneti / kayıt politikası tanımlanmadı.
- **Sınır 2 (ileri düzey):** AES-GCM **anahtar bağlayıcı (key-committing) değildir** ("invisible salamanders"
  saldırısı). Kötü niyetli bir taraf, aynı şifreli metnin iki **farklı anahtarla** iki **farklı içeriğe** açıldığı
  bir paket üretebilir. İmza şifreli metni bağladığı için, adli bir anlaşmazlıkta hangi içeriğin "gerçek" olduğu
  tartışmalı hale gelebilir.
- **Sınır 3:** İHA'nın imza anahtarı ele geçirilirse (1.3) imzalar sahtelenebilir.
- **Eklenebilir:** İmzaya düz metin özetini de katmak (`H(şifreli) ‖ H(düz metin)`) veya anahtar bağlayıcı bir yapı
  (anahtarın özetini AAD'ye eklemek).

### 1.5 🟠 Kuantum sonrası iddia yalnız kısmen geçerli
- **ML-KEM-768 hibrit el sıkışması kütüphanede var, ama UDP hattına bağlı değil.** Canlı demo hâlâ yalnız
  X25519 kullanıyor. "Sistemimiz kuantum dayanıklı" demek **yanlış**; doğrusu "hibrit anahtar değişimi
  gerçeklendi ve test edildi, iletim hattına entegrasyonu sonraki adım."
- **İmzalar klasik (Ed25519).** "Şimdi kaydet, sonra çöz" saldırısı yalnız gizliliği tehdit eder, bu yüzden
  el sıkışma kimlik doğrulaması için Ed25519 bugün yeterli. Ancak **uzun süre saklanacak adli imzalar** için
  kuantum bilgisayar gelecekte imza sahteleyebilir. Kurulu `cryptography` kütüphanesinde **ML-DSA (FIPS 204)**
  mevcut; GOP imzası için seçenek olarak eklenebilir.
- **Tutarsızlık:** `run_experiments.py` varsayılan olarak **AES-128-GCM** ölçüyor, iletim hattı ise AES-256 kullanıyor.
  Grover algoritması AES-128'in kuantum güvenliğini ≈ 64 bite indirir. PQC iddiasıyla tutarlı olmak için
  AES-256 önerilmeli ve ölçülmeli (`--algs aes-256-gcm,chacha20`).

### 1.6 🟠 Seçici şifreleme (`slicehdr`) yalnız "algısal" koruma
- Standart çözücü kullanan saldırgana karşı sızıntı 0 ölçüldü. Ancak x264 `ultrafast` **CAVLC** kullanıyor
  (`cabac=0`). Kararlı bir saldırgan, şifreli 32 bayttan sonra bit hizasını deneme-yanılmayla yeniden
  yakalayabilir. Ayrıca açık indeks, hangi slice'ların şifreli olduğunu gösterir (üst veri sızıntısı).
- **Cevap:** "Bu yüzden tam gizlilik için `all` öneriyoruz. Maliyeti zaten ihmal edilebilir (kare başına
  ≈ 7 µs). Seçici şifrelemenin ana dersi, 'yalnız I-kare' önerisinin güvensiz olduğunu göstermesi."

### 1.7 🟢 Kaotik şifreleme ve NPCR/UACI ölçütleri
- Kaotik yöntem yalnız karşılaştırma için var; eşdeğer ve geçersiz anahtarlar ölçüldü (`crypto_metrics.py`).
- NPCR ≈ 0 çıkması hata değil: AES-CTR/GCM ve ChaCha20 akış şifresidir, güvenlik benzersiz nonce'tan gelir.

---

## 2. Ağ ve sistem güvenliği eksikleri

### 2.1 🔴 Parça enjeksiyonuyla ucuz hizmet engelleme (bu inceleme sırasında doğrulandı)
- **Durum:** UDP parça başlıkları (`FR`) doğrulanmıyor. Birleştirici (`transport/udp.py: Reassembler`):
  - Saldırgan bir paket numarası için **tek parçalık sahte bir datagram** (n = 1) gönderirse, o numara
    "tamamlandı" sayılıyor ve **gerçek karenin bütün parçaları kopya diye atılıyor**.
  - Aynı numaraya **yanlış parça sayısıyla** önce gelen sahte bir parça da gerçek kareyi tamamlanamaz yapıyor.
- **Sonuç:** Kare başına **tek küçük datagram** ile yayın kesilebilir. Sahte kare kabul edilmez (AEAD reddeder);
  bu bir **kullanılabilirlik** açığıdır, gizlilik veya bütünlük açığı değil.
- **Neden kaynak IP filtresi kurtarmıyor:** UDP'de kaynak adres kolayca taklit edilir; filtre güvenlik değil, kolaylık.
- **Düzeltme:** Paketi AEAD başarılı olmadan "tamamlandı" saymamak, aynı parça indeksi için birden fazla adayı
  saklamak ya da parça başına kısa bir MAC eklemek.
- **Cevap:** "Kendi saldırı matrisimizi genişletirken bulduk. Bütünlüğü bozamıyor, ama hizmet engelleme mümkün."

### 2.2 🟠 El sıkışmaya karşı hizmet engelleme
- Her sahte "hello" mesajı YKİ'yi Ed25519 doğrulama + X25519 hesaplama yapmaya zorluyor. Çerez (DTLS
  `HelloVerifyRequest` benzeri) veya hız sınırı yok.

### 2.3 🟠 Tazelik (gecikme saldırısı) kontrolü yok
- Paket başlığında zaman damgası var ve AEAD ile doğrulanıyor, ama **alıcı kontrol etmiyor**. Kanalı kontrol eden
  saldırgan paketleri **geciktirebilir**: tekrar penceresi bunu yakalamaz, operatör eski görüntüyü canlı sanır.
- **Eklenebilir:** Saat senkronu (PTP/GPS zamanı) ile `şimdi − ts > eşik` olan kareleri işaretlemek veya reddetmek.

### 2.4 🟠 İHA tehdit modelinin geri kalanı kapsam dışı
- **Kontrol kanalı (MAVLink), telemetri ve GPS:** Gerçek İHA saldırılarının çoğu bunları hedefler
  (GPS sahteleme, komut enjeksiyonu). Projemiz yalnız video bağlantısını koruyor.
- **Video üst verisi:** Askeri/kamu İHA videosunda konum, zaman ve kamera açısı **KLV** (MISB ST 0601 /
  STANAG 4609) olarak videoya gömülür. Bunlar delil değeri taşır ama modellenmedi. İmza kapsamına alınmalı.
- **Telsiz karıştırma (jamming):** Kriptografiyle çözülemez; frekans atlamalı veya yayılı spektrum gerekir.

### 2.5 🟠 Trafik analizi
- H.264 değişken bit hızlıdır: paket boyutları sahnedeki hareketi, periyodik büyük paketler I-kareleri ele verir.
  ROI modunda şifreli satırlar kişilerin yüksekliğini gösterir. Sabit bit hızı veya dolgu uygulanmadı.

### 2.6 🟢 İçeriden saldırganın tekrar penceresini kaydırması
- Oturum anahtarını bilen biri çok yüksek sıra numaralı paketlerle pencereyi ileri itebilir (hizmet engelleme).
  Sahte kare kabulüne yol açmaz (imzasız kalır, alarm üretir). `guvenlik_analizi.md` 2.5'te yazılı.

---

## 3. Deney ve yöntem eksikleri

| # | Eksik | Neden önemli | Cevap / ne eklenebilir |
|---|---|---|---|
| 3.1 🔴 | **Tüm ağ ölçümleri loopback** (aynı bilgisayar) | Gecikme sayıları gerçek telsiz gecikmesini içermiyor | "İki bilgisayar + Wi-Fi testi" eklenmeli. En azından gecikmenin yalnız işlem maliyeti olduğu söylenmeli |
| 3.2 🔴 | **Gömülü donanım yok** (Raspberry Pi / Jetson) | Hız iddiaları AES-NI'li masaüstüne ait; İHA bilgisayarında ChaCha20 daha hızlı olabilir | "Hipotez" olarak sun; mümkünse Pi'de `run_experiments.py` |
| 3.3 🟠 | **Yalnız 640×360** | Gerçek İHA videosu 1080p/4K ve çoğunlukla **H.265** | `--size` ile 1280×720 ölçülebilir; H.265/AV1 için seçici şifreleme sonuçları geçerli olmayabilir |
| 3.4 🟠 | **Bağımsız kayıp modeli** | Telsiz kayıpları öbek (burst) halinde gelir; FEC ve kopya bu durumda daha kötü olur | Gilbert–Elliott modeli; kopyaları zamana yayma |
| 3.5 🟠 | **Veri seti dar** | Çoğu deney tek dizide (`uav0000086`), gündüz/şehir; ROI etiketlerden, dedektörden değil | `run_experiments.py` 7 diziyi kapsıyor; diğer deneyleri de çok diziye genişlet |
| 3.6 🟠 | **Saldırgan yalnız standart çözücü** | Sızan kenarlardan görüntü onaran (inpainting / derin öğrenme) bir saldırgan daha fazlasını görebilir | Sınırlama olarak yaz |
| 3.7 🟢 | **İstatistik** | 3 tohum, süreler ±%50 oynuyor | Tohum sayısını artır, güven aralığı ver; raporda tek koşunun sayılarını kullan |
| 3.8 🟢 | **Bulanıklaştırma (fuzzing) testi yok** | Paket/indeks/parça ayrıştırıcıları saldırgan girdisi işliyor (2.1 bulgusu buradan çıktı) | Hypothesis / atheris ile ayrıştırıcı testleri |

---

## 4. Proje içi tutarsızlıklar (sunumdan önce düzelt veya açıkla)

| Tutarsızlık | Ne yapmalı |
|---|---|
| "Kuantum dayanıklı" ifadesi ↔ PQC iletim hattına bağlı değil | "Gerçeklendi ve test edildi, entegrasyon sonraki adım" de |
| `run_experiments.py` AES-128 ↔ sistem AES-256 ↔ PQC iddiası | Ölçümü AES-256 ile tekrarla veya farkı açıkla |
| `two_tier.py` (piksel alanı) ↔ ROI deneyinin bulgusu (piksel alanı kayıplı kodlamayla bozulur) | "Gizlilik filtresi / yayın için maskeleme" olarak sun, şifreleme olarak değil |
| FEC ve iki katmanlı koruma kütüphanede ↔ canlı demoda yok | README'deki "Durum" sütununu göster |
| Git geçmişinde `bb128e7` mesajı "ML-KEM-768" diyor ama o commit'teki kod X448 taklidiydi | Sorulursa: "Merge sırasında tespit edip gerçek ML-KEM ile değiştirdik, merge commit'inde yazılı" |
| README'de bazı sayılar farklı koşulardan | Raporda tek bir koşunun CSV'sini kullan |
| "Inkâr edilemezlik" | 1.4'teki sınırlarla birlikte söyle |
| `verified` mod + kayıplı kanal | İmza paketi kaybolursa o GOP gösterilmez; `--protect key` ile kullanılmalı |

---

## 5. Eklenebilir iyileştirmeler (öncelik sırasıyla)

| # | İyileştirme | Çaba | Kazanç |
|---|---|---|---|
| 1 | Parça enjeksiyonu DoS düzeltmesi (2.1) | Küçük | Bulunan gerçek açığı kapatır |
| 2 | El sıkışmada transcript imzası + anahtar onayı (1.2) | Küçük | Tasarımı SIGMA/TLS 1.3 düzeyine yaklaştırır |
| 3 | Tazelik kontrolü: gecikmiş kareyi işaretle (2.3) | Küçük | Gecikme saldırısını görünür kılar |
| 4 | Oturum içi anahtar yenileme (1.3) | Küçük–orta | Uzun görevler, oturum içi ileri gizlilik |
| 5 | ML-KEM'i UDP el sıkışmasına bağlama (1.5) | Orta | "Kuantum sonrası" iddiasını gerçek kılar |
| 6 | FEC'i `--protect fec` olarak UDP'ye bağlama | Orta | %25 ek yükle kopya ×2'ye yakın dayanıklılık |
| 7 | ML-DSA ile GOP imzası seçeneği (1.5) | Küçük | Uzun süreli adli imzalar |
| 8 | Düz metin özetini imzaya katma (1.4) | Küçük | Adli kullanımda anahtar bağlayıcılık sorunu |
| 9 | KLV/telemetri üst verisini imzalama (2.4) | Orta | Konum/zamanın delil değeri |
| 10 | İki bilgisayar + gerçek Wi-Fi testi, Wireshark görüntüsü (3.1) | Donanım | En çok sorulacak eksik |
| 11 | Öbek kayıp modeli (3.4) | Küçük | Daha gerçekçi FEC karşılaştırması |
| 12 | SRTP karşılaştırma tablosu (1.1) | Literatür | "Neden kendi protokolünüz?" sorusuna hazırlık |

---

## 6. Olası hoca soruları ve kısa cevaplar

### Temel kriptografi
| Soru | Cevap | Kanıt |
|---|---|---|
| **Neden AES-GCM? Neden CBC veya ECB değil?** | GCM bir AEAD modudur: gizlilik + bütünlük tek adımda. ECB desen sızdırır (aynı blok → aynı şifreli blok). CBC tek başına bütünlük vermez, ayrıca HMAC gerekir ve dolgu kehaneti saldırılarına açıktır | `crypto/aead.py` |
| **Nonce tekrar ederse ne olur?** | GCM'de felaket: anahtar akışı ve doğrulama anahtarı (H) sızar, sahte paket üretilebilir. Bizde nonce = oturum tuzu ‖ 64-bit sıra no; her oturum yeni anahtar, sayaç asla tekrar etmez | `aead.py`, `pipeline.Sender` |
| **İleri gizlilik (forward secrecy) nedir, nasıl sağlanıyor?** | Uzun dönemli anahtar çalınsa bile geçmiş oturumlar çözülemez. Her oturumda yeni efemeral X25519 anahtarı üretilip atılıyor; Ed25519 yalnız kimlik doğrulama için | `keys.py` |
| **Neden HKDF?** | Diffie-Hellman çıktısı düzgün rastgele değildir; HKDF onu anahtar, tuz ve oturum kimliğine ayrıştırır ve ayırır | `keys.derive_session` |
| **Neden Ed25519, neden RSA değil?** | Daha küçük anahtar/imza (32/64 B), hızlı, deterministik (kötü rastgele sayıya karşı dayanıklı), yan kanal dirençli | `auth/signer.py` |
| **ChaCha20 ne zaman tercih edilir?** | Donanım AES desteği olmayan işlemcilerde. AES-NI'li işlemcide AES-GCM ≈ 1,8 kat hızlı ölçtük | `run_experiments.py` |
| **Avalanche etkisi neden %50 olmalı?** | Her çıktı biti yazı-tura gibi bağımsız değişmeli; ölçülen %49,97–50,01 | `crypto_metrics.py` |
| **NPCR neden ≈ 0? Hata değil mi?** | Akış şifrelerinde düz metnin 1 biti şifreli metnin 1 bitini değiştirir. Güvenlik benzersiz nonce'tan gelir; NPCR bu şifreler için uygun ölçüt değil. Değişiklik AEAD etiketiyle yakalanır | `crypto_metrics.py` |

### Protokol ve saldırılar
| Soru | Cevap | Kanıt |
|---|---|---|
| **Neden kendi protokolünüzü yazdınız, SRTP yetmez mi?** | 1.1 | — |
| **MITM nasıl engelleniyor? Açık anahtarlar nasıl dağıtılıyor?** | El sıkışma v2'de her imza tüm transcript'i (iki tarafın efemeral anahtarları, ML-KEM verisi, sertifikalar, rol, sürüm) kapsıyor; HMAC ile anahtar onayı var. Kimlikler CA imzalı sertifikalarla dağıtılıyor, iptal listesi (CRL) kontrol ediliyor (`gen_keys.py`, `revoke.py`). Gerçek X.509/OCSP değil, sade bir ikili biçim | `test_hardening.py`, `crypto/handshake.py`, `crypto/pki.py` |
| **Tekrar penceresi neden AEAD'den SONRA güncelleniyor?** | Önce güncellense saldırgan sahte yüksek sıra numarasıyla pencereyi kaydırıp meşru paketleri reddettirebilirdi | `pipeline.Receiver.receive` |
| **AEAD varken imza neden? İmza varken AEAD neden?** | AEAD simetrik: anahtarı bilen YKİ de sahte kare üretebilir. İmza "bunu İHA üretti" der ve sahte kareyi sıra numarasıyla buldu. AEAD ise her paketi anında ve ucuzca doğrular | `test_insider_forgery_*` |
| **Neden her kare değil de GOP başına imza?** | Ölçtük: Ed25519 imzası ≈ 77 µs, doğrulama ≈ 204 µs (bu makinede, 1 KB mesaj). Kare başına imza 30 FPS'te İHA'ya ≈ 2,3 ms/s, YKİ'ye ≈ 6 ms/s ve kare başına 64 B ekler; AES-GCM'den (≈ 7 µs) 10–30 kat pahalı. GOP başına özet listesi maliyeti 30'a böler ve kayıpta kare kare doğrulamayı korur. Bedeli: `verified` modda ≈ 1 GOP gecikme. Zayıf İHA işlemcisinde fark daha da büyür | `signature_design.png` |
| **İHA düşürülürse ne olur?** | (1) Gizli anahtarlar parolalı PKCS#8 olarak saklanabiliyor (`UAVSEC_KEY_PASS`). (2) Sertifika `revoke.py --serial 1` ile iptal edilir; YKİ el sıkışmayı reddeder ve nedenini günlüğe yazar. (3) Geçmiş oturumlar ileri gizlilikle, aynı oturumun önceki dönemleri anahtar yenilemeyle korunur. Hâlâ eksik: anahtarın TPM/secure element'te tutulması (donanım) | `test_revoked_drone_rejected`, `test_encrypted_private_key` |
| **Paketleri geciktirirlerse?** | `--max-age-ms` ile yakalanıyor. Ortak saat gerekmiyor: el sıkışmada İHA'nın imzalı zamanından saat farkı ölçülüyor, sonradan EKLENEN gecikme tespit ediliyor (demo: 1 sn geciktirilen 10 paketin 10'u reddedildi). Sınır: el sıkışma anındaki gecikme ve saat kayması referans alınıyor | `test_freshness_rejects_delayed`, `demo.py --attack delay` |
| **Biri sahte UDP parçaları gönderirse?** | Her parça oturumdan türetilen ayrı bir anahtarla BLAKE2s MAC taşıyor; sahte parça birleştiriciye hiç girmiyor. Önceki sürümde tek sahte datagram bir kareyi düşürebiliyordu; düzeltildi ve bulanıklaştırma testleriyle sınandı | `test_fragment_injection_dos_fixed`, `test_fuzz.py` |
| **Jamming?** | Kriptografinin kapsamı dışında; fiziksel katman önlemleri gerekir | — |

### Video şifreleme
| Soru | Cevap | Kanıt |
|---|---|---|
| **Önce sıkıştırma mı, önce şifreleme mi?** | Önce sıkıştırma. Şifreli veri rastgele görünür ve sıkıştırılamaz; piksel alanında şifreleme bant genişliğini %61 artırdı ve kayıplı kodlama şifreli metni bozdu (yetkili alıcı ROI'yi geri alamadı, ≈ 10 dB) | `roi_encryption.py` |
| **Yalnız I-kareleri şifrelemek yeterli mi?** | Hayır. Literatürde önerilir ama ölçtük: verinin %10'u şifreleniyor, saldırgan gri I-kare koyup oyuncuları, çizgileri, yazıyı görüyor (kenar korelasyonu 0,62) | `selective_leak.png`, Agi & Gong 1996 |
| **Seçici şifreleme neden yapılır, hız kazandırıyor mu?** | Zayıf işlemcilerde kazandırabilir; bizim masaüstü ölçümümüzde kazandırmadı (tam şifreleme kare başına ≈ 7 µs) | `selective_encryption.png` |
| **H.264'te paket kaybı neden bu kadar kötü?** | P-kareler öncekine bağlı: bir kayıp sonraki I-kareye kadar yayılır. %1 kayıpta izlenemeyen kare %94; tüm paketleri ×2 göndermek bunu %2'ye indirdi, FEC %25 ek yükle yaklaştı | `loss_sweep.png`, `paket_kaybi_fec_analizi.png` |
| **ROI şifrelemede kişiler tam gizli mi?** | Etiketlenmiş olanlar evet. Etiket veya dedektörün kaçırdığı kişiler açık kalır; şifreli satırlar kişilerin yüksekliğini ele verir | `roi_view.png` |
| **H.265 / AV1 için geçerli mi?** | Seçici şifreleme sonuçları codec'e özgü; tam şifreleme her codec için geçerli | — |

### Kuantum sonrası
| Soru | Cevap | Kanıt |
|---|---|---|
| **Sisteminiz kuantum bilgisayara dayanıklı mı?** | Anahtar değişimi evet: UDP el sıkışması varsayılan olarak X25519 + ML-KEM-768 hibrit, ML-KEM'siz el sıkışma reddediliyor (düşürme koruması). GOP imzaları Ed25519 + ML-DSA-65 hibrit (uzun süreli adli imzalar). Simetrik taraf AES-256. Eksik: el sıkışmadaki kimlik imzaları hâlâ yalnız Ed25519 (aktif kuantum saldırganı gerektirir, "şimdi kaydet sonra çöz" tehdidi değil) | `test_hardening.py`, `crypto/handshake.py` |
| **Neden hibrit, neden yalnız ML-KEM değil?** | ML-KEM yeni bir algoritma; bir açığı bulunursa X25519 hâlâ korur. Saldırganın ikisini de kırması gerekir | `keys.derive_hybrid_session` |
| **AES-256'yı kuantum kırar mı?** | Grover etkin güvenliği yarıya indirir: AES-256 → ≈ 128 bit (yeterli), AES-128 → ≈ 64 bit (yetersiz). Bu yüzden AES-256 kullanılmalı | 1.5 |

### Etik ve hukuk
| Soru | Cevap |
|---|---|
| **KVKK açısından?** | ROI şifreleme kişisel veriyi korumaya yönelik; ama etiketlerin kaçırdığı kişiler ve üst veri sızıntısı riski var. Kayıtların saklama süresi ve anahtar emaneti tanımlanmalı |
| **Veri seti lisansı?** | VisDrone akademik kullanım içindir; kaynak gösterilmeli |
