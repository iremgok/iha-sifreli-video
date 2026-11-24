# Güvenlik Analizi: Tehdit ve Saldırı Matrisi

## 1. Saldırgan modeli

Kanal **Dolev-Yao** modelindedir: saldırgan İHA ile Yer Kontrol İstasyonu (YKİ) arasındaki her paketi okuyabilir,
silebilir, değiştirebilir, geciktirebilir, sırasını bozabilir ve tekrar gönderebilir. Üç saldırgan sınıfı
ayrı ayrı değerlendirilmiştir:

| Sınıf | Neye sahip | Örnek |
|---|---|---|
| **D-P** Dış, pasif | Yalnız dinleme | Video yayınını izleyen alıcı |
| **D-A** Dış, aktif | Dinleme + paket enjeksiyonu/değiştirme, anahtar yok | Ortadaki adam, sahte yer istasyonu |
| **İç** | Oturum anahtarını bilir (AEAD), İHA'nın Ed25519 gizli anahtarını bilmez | Ele geçirilmiş YKİ yazılımı |

Korunan özellikler: **gizlilik** (AES-GCM / ChaCha20-Poly1305), **bütünlük ve simetrik kaynak doğrulama**
(AEAD etiketi; paket başlığı AAD olarak doğrulanır), **tazelik** (sıra numarası + kayan pencere),
**inkâr edilemezlik / adli delil** (GOP başına Ed25519 imzası), **karşılıklı kimlik doğrulama ve ileri gizlilik**
(imzalı efemeral X25519 + HKDF).

## 2. Saldırı matrisi

**Durum kodları:** **Engellendi** = paket reddedilir, ekrana/kayda ulaşmaz.
**Tespit edildi** = etkisi önlenemez ama sistem fark eder ve raporlar. **Tolere edildi** = saldırı zarar
veremez, sistem normal çalışır. **Kısmen / açık** = bilinen sınırlama.

Kanıt sütunundaki "Canlı" değerleri, 60 karelik (GOP = 10) bir akışa her saldırı ayrı ayrı uygulanarak elde
edildi. Referans koşu: 60/60 kare kabul, 6/6 GOP tam doğrulandı. Testler `tests/` klasöründedir (106 test, hepsi geçiyor).

### 2.1 İstenen saldırılar

| Saldırı Türü | Sistem Tepkisi | Tespit / Engellendi Durumu | Kanıt |
|---|---|---|---|
| **Bit Değiştirme** (şifreli yükte tek bit) | AEAD etiketi tutmaz (`InvalidTag`), paket çözülmeden atılır. Kare gösterilmez; o GOP "kısmen doğrulandı" olarak raporlanır. Seçici şifrelemede **açık** baytlar da AAD'de olduğu için aynı sonuç alınır. | **Engellendi** (D-A) | `test_bitflip_detected`, `test_partial_tamper_detected`, `test_auth_only_still_detects_tamper`. Canlı: AEAD reddi 1, kabul 59/60, GEÇERSİZ 0 |
| **Başlık Manipülasyonu** (zaman damgası, sıra no, oturum kimliği, uzunluk, seçici indeks) | Başlığın tamamı AAD olarak doğrulanır: zaman damgası veya sıra no değişirse `InvalidTag` (sıra no nonce'u da değiştirir). Oturum kimliği ve uzunluk tutarsızlığı biçim kontrolünde reddedilir. Seçici paketteki bölge indeksi de AAD'dedir. | **Engellendi** (D-A) | `test_header_tamper_detected`, `test_partial_tamper_detected[index]`. Canlı: zaman damgası → AEAD 1; sıra no → AEAD 1; kısaltılmış paket → biçim reddi 1 |
| **Tekrar / Replay** | 64-bit sıra numarası + 1024'lük kayan pencere. Pencere **yalnız AEAD doğrulaması başarılı olduktan sonra** güncellenir; böylece sahte yüksek sıra numarasıyla pencere kaydırılamaz. Eski oturumun paketleri yeni oturumda farklı anahtar ve oturum kimliği nedeniyle açılamaz. | **Engellendi** (D-A) | `test_replay_window`. Canlı: replay reddi 1, kabul 60/60. `demo.py --attack all`: "tekrar saldırısı: seq=3" |
| **Paket Kaybı** (seçici silme veya kayıplı kanal) | Kayıp fiziksel olarak önlenemez. Eksik sıra numaraları GOP imzasında tespit edilir; gelen kareler **tek tek** imzayla doğrulanır (kare başı özet listesi). Hiçbir koşuda kayıp sahte kabule yol açmadı. Kritik paketler `--protect key|all` ile çift gönderilerek kayıp azaltılabilir. | **Tespit edildi**, önlenemez, hafifletilir (D-A / kanal) | `test_udp_lossy`. Canlı (%10 kayıp): kabul 56/60, GOP 1 tam / 3 kısmi / **0 geçersiz**. 96 koşuluk kayıp taraması: 0 sahte kabul (`loss_sweep.png`) |
| **Sıra Bozma / Out-of-Order** | Her paket bağımsız doğrulanır (nonce = sıra no). Kapsadığı karelerden önce gelen imza paketi 64 sıra numarası boyunca bekletilir. Pencere içindeki sırasız paketler kabul edilir. | **Tolere edildi** (saldırı etkisiz) | `test_pipeline_gop_signature_with_reorder`, `test_fragment_roundtrip_out_of_order`. Canlı: kabul 60/60, GOP 6/6 tam |
| **MITM** (anahtar değişiminde araya girme, sahte YKİ) | El sıkışma v2 (`crypto/handshake.py`): her imza tüm transcript'i (iki tarafın efemeral anahtarları, ML-KEM verisi, sertifikalar, bayraklar, rol, sürüm) kapsar; HKDF'ten türetilen onay anahtarlarıyla HMAC (anahtar onayı); kimlikler CA sertifikası + iptal listesiyle doğrulanır; ML-KEM'siz el sıkışma reddedilir (düşürme koruması). Sahte/değiştirilmiş mesaj `HandshakeError` verir, oturum **kurulmaz**. | **Engellendi** (D-A) | `test_handshake_*`, `test_revoked_drone_rejected`, `test_udp_fake_gcs_rejected`, `test_fuzz_handshake_messages` |
| **Sahte Kare Enjeksiyonu** | **(a) Dışarıdan (anahtarsız):** oturum kimliği uyuşmazsa biçim reddi; açık başlıktan kopyalansa bile AEAD etiketi tutmaz. **(b) İçeriden (oturum anahtarını bilen):** AEAD geçer. GOP imzası her kareyi ayrı ayrı doğrular ve sahte kareyi **sıra numarasıyla** belirler; aynı GOP'taki meşru kareler yine doğrulanır. Canlı modda (`immediate`) kare imza gelene kadar gösterilmiş olur. **Adli modda** (`--delivery verified`) kareler imzası doğrulanana kadar tamponlanır ve sahte kare **hiç teslim edilmez**. | (a) **Engellendi**. (b) `verified`: **Engellendi**. `immediate`: **Tespit edildi** (≤ 1 GOP gecikmeyle) | (a) Canlı: biçim reddi 1; kopyalanmış oturum kimliği → `InvalidTag`. (b) `test_insider_forgery_never_shown_in_verified_mode`, `test_insider_forgery_shown_in_immediate_mode`. Canlı: sahte 1 (seq 7), imzalı 59/60, verified'da gösterilen 59, tutulan 1 |
| **I/P Bayrağı Değiştirme** (P-kareyi I-kare göstermek) | Kare türü bayrağı başlıkta taşınır ve AAD olarak doğrulanır; değiştirilirse `InvalidTag`. Böylece saldırgan çözücüyü yanlış kare türüyle yanıltamaz ve koruma/şifreleme politikasını kare türü üzerinden manipüle edemez. | **Engellendi** (D-A) | `test_keyframe_flag_is_authenticated`. Canlı: AEAD reddi 1 |

### 2.2 Ek saldırılar (analiz sırasında incelenen)

| Saldırı Türü | Sistem Tepkisi | Tespit / Engellendi Durumu | Kanıt |
|---|---|---|---|
| **Sahte oturum sonu (BYE)**, yayını kesme | BYE paketi de AEAD ile mühürlenir; anahtarsız BYE reddedilir ve oturum açık kalır. | **Engellendi** (D-A) | Canlı: biçim reddi 1, oturum kapanmadı |
| **Şifreleme modu düşürme** (`FLAG_PARTIAL` bayrağını çevirme) | Bayrak AAD'de; geçersiz seçici indeks biçim kontrolünde, geçerli görünen indeks AEAD'de reddedilir. | **Engellendi** (D-A) | Canlı: biçim reddi 1 |
| **İmza paketlerini silme** | Kareler AEAD ile doğrulanmaya devam eder (bütünlük korunur). Bir kare `max(64, 2×GOP)` sıra numarası boyunca hiçbir imzayla kapsanmazsa **imza alarmı** verilir. Alarm olay bazlıdır: bir kez başlar, imzasız kareleri sayar, geçerli imza gelince kapanır. `verified` modda imzasız kareler hiç teslim edilmez. | **Tespit edildi** (`immediate`), **Engellendi** (`verified`) (D-A) | `test_signature_drop_raises_alarm`, `test_alarm_clears_when_signatures_resume`. Canlı: alarm 1, imzasız 60/60; verified'da gösterilen 0 |
| **Pasif dinleme** (içerik) | AES-GCM / ChaCha20; anahtarın tek biti çıktının ≈%50'sini değiştirir; şifreli kare entropisi 7,9993 bit, komşu piksel korelasyonu ≈ 0. | **Engellendi** (D-P) | `crypto_metrics.py`: avalanche %49,97–50,01, χ² testi geçti |
| **Pasif dinleme** (seçici şifreleme, "yalnız I-kare") | Saldırgan gri I-kare koyup açık P-kareleri çözer: oyuncular, çizgiler ve yazı görünür. `slicehdr` politikası verinin %0,7'sini şifreleyerek sızıntıyı 0'a indirir. | `key`: **açık** (kenar korelasyonu 0,62). `slicehdr`/`all`: **engellendi** (0,00) | `selective_encryption.py`, `selective_leak.png` |
| **Trafik / üst veri analizi** | Tam şifrelemede `--pad N` kareleri N baytın katına dolgular (dolgu bayrağı AAD'de). Zamanlama, I-kare periyodu ve seçici moddaki şifreli satır indeksi hâlâ görünür. | **Kısmen** (D-P) | `test_padding_hides_length_and_is_authenticated` |
| **Parça enjeksiyonu / seli** (hizmet engelleme) | İlk sürümde tek sahte datagram (n = 1) bir kareyi düşürebiliyordu. Artık her parça oturumdan türetilen ayrı anahtarla BLAKE2s-128 MAC taşır; sahte parça birleştiriciye girmez. Birleştirici girdileri (msg_id, parça sayısı) ile anahtarlanır, bellek ve süre sınırlıdır. | **Engellendi** (D-A) | `test_fragment_injection_dos_fixed`, `test_fuzz_reassembler_with_mac` |
| **El sıkışma seli** (sahte M1 ile CPU tüketme) | Saniyede en fazla `hs_rate` el sıkışma işlenir (jeton kovası); aynı M1'in tekrarı önbellekten yanıtlanır. Sahte kaynak adresli sel meşru İHA'nın el sıkışmasını geciktirebilir (çerez yok). | **Hafifletildi** | `test_udp_handshake_rate_limit` |
| **Gecikme saldırısı** (paketleri tutup geç iletme) | `--max-age-ms`: el sıkışmada İHA'nın imzalı zamanından ölçülen saat farkına göre, sonradan eklenen gecikme tespit edilir; gecikmiş kare teslim edilmez. | **Engellendi** (sınır içinde) | `test_freshness_rejects_delayed`; demo: 1 sn geciktirilen 10/10 paket reddedildi |
| **Sahte telemetri** (KLV konum/zaman) | Üst veri paketleri şifrelenir ve video kareleriyle aynı GOP imzasına girer; içeriden sahte konum imzayla yakalanır, `verified` modda teslim edilmez. | **Engellendi** (`verified`) / **Tespit** (`immediate`) | `test_metadata_signed_and_forgery_detected` |
| **Aynı şifreli metni farklı içeriğe açtırma** (AES-GCM anahtar bağlayıcı değil) | GOP imzası şifreli paketin yanında düz metnin özetini de bağlar. | **Engellendi** | `test_signature_binds_plaintext` |

### 2.3 Özet

- 8 saldırının sonuçları:
  - **5'i tamamen engellendi:** bit değiştirme, başlık manipülasyonu, tekrar, MITM, I/P bayrağı.
  - **Sahte kare enjeksiyonu** dışarıdan engellendi. İçeriden: adli modda (`verified`) engellendi,
    canlı modda (`immediate`) ≤ 1 GOP gecikmeyle tespit edildi.
  - **Sıra bozma** tolere edildi.
  - **Paket kaybı** tespit edildi (fiziksel olarak önlenemez).

  Hiçbir senaryoda dış saldırganın ürettiği kare kabul edilmedi.

### 2.4 Kapatılan açıklar

İlk analizde bulunan iki açık kapatıldı. Testlerle (`tests/test_delivery.py`, 7 test) ve canlı çalıştırmayla doğrulandı:

| Açık | Önce | Sonra |
|---|---|---|
| İçeriden sahte kare gösteriliyordu | AEAD'den geçen sahte kare ekrana gidiyordu; GOP imzası "geçersiz" diyordu ama hangi kare olduğunu söylemiyordu, GOP'un tamamı reddediliyordu (imzalı 50/60) | İmza her kareyi ayrı doğruluyor: sahte kare sıra numarasıyla belirleniyor, meşru kareler kurtarılıyor (imzalı 59/60). `verified` modda sahte kare **hiç gösterilmiyor** |
| İmza silme sessizdi | İmzalı kare 0/60, hiçbir uyarı yok | Olay bazlı **imza alarmı** (1 alarm, 60 imzasız kare). `verified` modda imzasız kare gösterilmiyor |

**Teslim modlarının bedeli** (gerçek UDP, H.264, 30 FPS, GOP = 30, 300 kare):

| Mod | Uçtan uca gecikme (ort. / p95) | Ne zaman |
|---|---|---|
| `immediate` | 0,96 ms / 2,03 ms | Canlı pilotaj, düşük gecikme şart |
| `verified` | 499 ms / 935 ms (≈ 1 GOP) | Adli kayıt, delil niteliğinde arşiv, karar destek |

Önerilen işletim: canlı ekran `immediate`, kayıt cihazı `verified`. Aynı akış iki alıcıya birden verilebilir.

**Ödünleşim:** `verified` modda imza paketi kaybolan GOP'un kareleri (AEAD ile doğrulanmış olsalar da) teslim edilmez
(%10 kayıpta gösterilen 36/56). Bu yüzden `verified` mod `--protect key` (imzayı çift gönder) ile birlikte kullanılmalı.

### 2.5 İkinci tur sertleştirme (kapatılan açıklar)

| Önceki açık | Çözüm | Kanıt |
|---|---|---|
| Parça enjeksiyonuyla hizmet engelleme | Parça başına BLAKE2s MAC (ayrı alt anahtar) | `test_fragment_injection_dos_fixed` |
| El sıkışmada transcript bağlama ve anahtar onayı yok | El sıkışma v2 (SIGMA/TLS 1.3 tarzı, 3 mesaj) | `test_handshake_*` |
| PKI / iptal yok | CA sertifikası + imzalı iptal listesi (`gen_keys.py`, `revoke.py`) | `test_revoked_drone_rejected`, `test_cert_checks` |
| Kimlik anahtarları diskte açık | Parolalı PKCS#8 (`UAVSEC_KEY_PASS`) | `test_encrypted_private_key` |
| Oturum içi anahtar yenileme yok | Her 2^16 pakette tek yönlü HKDF ratchet; eski anahtarlar silinir | `test_rekey_*` |
| ML-KEM iletime bağlı değildi | UDP el sıkışması varsayılan olarak hibrit; düşürme reddi | `test_handshake_pq_downgrade_rejected` |
| İmzalar yalnız klasik | GOP imzası Ed25519 + ML-DSA-65 hibrit; hibrit zorunluyken Ed25519-tek imza reddedilir | `test_hybrid_mldsa_signature_and_downgrade` |
| AES-GCM anahtar bağlayıcı değil | İmzaya düz metin özeti | `test_signature_binds_plaintext` |
| Tazelik kontrolü yok | `--max-age-ms` + el sıkışmada saat farkı | `test_freshness_rejects_delayed` |
| Telemetri korunmuyordu | KLV (MISB ST 0601 alt kümesi) imzalı üst veri | `test_metadata_signed_and_forgery_detected` |
| El sıkışma seli | Jeton kovası hız sınırı | `test_udp_handshake_rate_limit` |
| İçeriden pencere kaydırma | Seq sıçrama sınırı (2^15) + 8 ardışık paketle yeniden senkron | `test_seq_jump_rejected_then_resync` |
| Trafik analizi (boyut) | `--pad` dolgusu | `test_padding_hides_length_and_is_authenticated` |
| FEC iletime bağlı değildi | `--protect fec` | `test_udp_fec_reduces_loss` |
| Ayrıştırıcılar sınanmamıştı | Bulanıklaştırma testleri (2.800+ rastgele girdi) | `test_fuzz.py` |

### 2.6 Üçüncü tur (kapatılan açıklar)

| Önceki açık | Çözüm | Kanıt |
|---|---|---|
| El sıkışma kimlik imzaları yalnız Ed25519 | M1/M3 (İHA) ve M2 (YKİ) tarafın ML-DSA-65 anahtarı varsa ayrıca ML-DSA ile imzalanır; sertifikada ML-DSA anahtarı varsa imza zorunlu, bayrağı silmek Ed25519 imzasını bozar | `test_hybrid_identity_both_sides`, `test_stripped_mldsa_signature_rejected`, `test_missing_mldsa_signature_rejected_when_key_known` |
| Durumsuz çerez yok | YKİ ilk M1'e HMAC çereziyle yanıt verir (adres ‖ 30 sn dilim ‖ M1 özeti); imza/sertifika/ML-KEM işi ancak çerezi geri getiren adres için yapılır | `test_udp_spoofed_hello_flood_costs_no_signature_work`, `test_cookie_binds_address_message_and_time` |
| İmza alarmı kayıpla saldırıyı ayırmıyordu | Alarm kapanırken eksik seq deseni incelenir: yalnız imza yuvaları eksikse "seçici düşürme (saldırı şüphesi)", başka kayıp varsa "kanal kaybı olabilir" | `test_alarm_classifies_selective_signature_drop`, `test_alarm_with_channel_loss_not_called_selective` |
| Akış sonundaki eksik GOP imzalanmıyordu (adli modda son kareler gösterilmiyordu) | `Sender.flush()` son grubun imzasını üretir; demo ve UDP kapanışta gönderir (Y. Orman) | `test_clean_shutdown_delivers_every_frame_in_verified_mode` |
| Kayıtlı video segmentlerinde sıra bağlı değildi | Segment numarası HKDF bilgisine ve AAD'ye girer; scrypt klasör başına bir kez | `tests/test_segment.py` |

### 2.7 Kalan sınırlamalar

1. **Donanım güvenliği yok:** gizli anahtarlar parolalı dosyada; TPM / secure element / HSM kullanılmıyor.
2. **Çerez yalnız adres kanıtı verir:** gerçek adresinden M1 seli yapan saldırgan (çerezi alabilen) hız sınırına
   takılır ama meşru İHA'nın el sıkışmasını geciktirebilir.
3. **Üst veri sızıntısı:** paket zamanlaması, I-kare periyodu, seçici moddaki şifreli satır indeksi görünür;
   sabit bit hızı (CBR) uygulanmadı.
4. **Tazelik kontrolü el sıkışmadaki gecikmeyi referans alır:** el sıkışma sırasında gecikme saldırısı yapan
   saldırgan referansı kaydırabilir; saat kayması uzun görevlerde birikir. Kesin çözüm: güvenilir zaman (GPS/PTP).
5. **İçeriden saldırgan (oturum anahtarlı)** sıçrama sınırı içinde hizmet engelleme yapabilir; sahte kare kabulü yoktur.
6. **Alarm sınıflandırması sezgiseldir:** imzaları düşürürken veri paketlerini de düşüren saldırgan kanal kaybı gibi
   görünebilir; alarm yine verilir, yalnız etiketi "kanal kaybı olabilir" olur.
7. **Biçimsel doğrulama yok:** el sıkışma Tamarin/ProVerif ile modellenmedi; protokol hâlâ özgün bir tasarım
   (SRTP/DTLS gibi standartların yerine geçmez).
8. **Deney kapsamı:** performans tablosu 7 dizide, sızıntı/ROI/kayıp deneyleri tek dizide (`uav0000086`) yapıldı.
9. **Kapsam dışı:** kontrol kanalı (MAVLink), GPS sahteleme, telsiz karıştırma, H.265/AV1, gerçek telsiz ve gömülü
   donanım testleri.

## 3. Kaynakça (IEEE biçimi)

Aşağıdaki kaynakların bibliyografik bilgileri (yazar, yıl, başlık, yayın yeri, cilt/sayfa, DOI) web üzerinden
doğrulanmıştır. Yalnızca doğrulanabilen alanlar yazılmıştır. Teslimden önce [5] numaralı kaynağın yazar adlarını
IEEE Xplore'dan bir kez daha kontrol edin.

**H.264 seçici şifreleme**

[1] T. Stütz and A. Uhl, "A survey of H.264 AVC/SVC encryption," *IEEE Transactions on Circuits and Systems for
Video Technology*, vol. 22, no. 3, pp. 325–339, Mar. 2012, doi: 10.1109/TCSVT.2011.2162290.

[2] Z. Shahid, M. Chaumont, and W. Puech, "Fast protection of H.264/AVC by selective encryption of CAVLC and CABAC
for I and P frames," *IEEE Transactions on Circuits and Systems for Video Technology*, vol. 21, no. 5,
pp. 565–576, May 2011.

[3] I. Agi and L. Gong, "An empirical study of secure MPEG video transmissions," in *Proc. Symposium on Network and
Distributed System Security (NDSS)*, San Diego, CA, USA, Feb. 1996, pp. 137–144, doi: 10.1109/NDSS.1996.492420.

**İHA (drone) video/görüntü güvenliği**

[4] D. Psilias, A. Milidonis, and I. Voyiatzis, "Secure video transmission system for UAV applications," in
*Proc. 25th Pan-Hellenic Conference on Informatics (PCI '21)*, ACM, 2021, doi: 10.1145/3503823.3503882.

[5] R. Bhargav, P. Singh, and P. V. Vardhan, "Lightweight 2D chaos-based encryption scheme for secure image
communication in UAV applications," in *Proc. 17th International Conference on COMmunication Systems & NETworkS
(COMSNETS)*, Bengaluru, India, Jan. 2025. (IEEE Xplore belge no. 10885568)

**Kaotik görüntü şifreleme**

[6] G. Alvarez and S. Li, "Some basic cryptographic requirements for chaos-based cryptosystems," *International
Journal of Bifurcation and Chaos*, vol. 16, no. 8, pp. 2129–2151, 2006, doi: 10.1142/S0218127406015970.

### Kaynakların bu projedeki bulgularla ilişkisi

| Kaynak | Raporda nerede atıf yapılır |
|---|---|
| [1] | H.264 şifreleme yöntemlerinin genel sınıflandırması (tam, seçici, format uyumlu); `slicehdr` ve slice-ROI'nin literatürdeki yeri |
| [2] | Entropi kodlama (CAVLC/CABAC) seviyesinde seçici şifreleme. Bizim `slicehdr` yaklaşımı aynı katmanı hedefliyor ama format uyumluluğu yerine "şifreli slice başı" kullanıyor; CAVLC'de yeniden senkronizasyon sınırlaması burada tartışılır |
| [3] | Yalnız I-kare şifrelemenin yetersizliğini gösteren öncü çalışma. Bizim ölçümümüz (yalnız I-kare → kenar korelasyonu 0,62, oyuncular ve yazı görünür) bu bulguyu H.264 ve İHA görüntüsünde doğruluyor |
| [4] | İHA video iletiminde şifreleme sistemlerine örnek; mimari karşılaştırma (giriş / ilgili çalışmalar) |
| [5] | İHA'ya özgü kaotik görüntü şifreleme; NPCR/UACI ile değerlendirme. NPCR ölçütünün modern akış şifreleri için uygun olmadığı tartışmasında karşılaştırma noktası |
| [6] | Kaotik şifrelemenin anahtar yönetimi ve anahtar uzayı gereksinimleri. Bizim ölçtüğümüz **eşdeğer anahtarlar** (x0'ın tek biti → %0 değişim) ve **geçersiz anahtarlar** (16 denemenin 3'ü) bu gereksinimlerin ihlaline somut örnek |

> **Terim notu:** "Visual cryptography" (görsel kriptografi, Naor–Shamir 1994) görüntüyü, üst üste konunca
> gözle okunabilen paylara bölen bir **gizli paylaşım** yöntemidir; görüntü/video *şifreleme* ile aynı şey değildir.
> Bu projenin konusu görsel kriptografi değil, görüntü/video şifrelemedir. Bu yüzden [4]–[5] İHA görüntü/video
> şifreleme çalışmaları olarak seçildi.
