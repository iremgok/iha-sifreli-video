# Kayıtlı İHA videosunda segment bazlı şifreleme

Canlı akış (`udp_sender.py` / `udp_receiver.py`) dışında, İHA'nın kartına kaydettiği MP4/MOV dosyalarını
**depolamada** korumak için üç betik vardır (Y. Orman):

| Betik | Ne yapar |
|---|---|
| `scripts/iha_video_sifrele.py` | Tek dosyayı parola ile AES-256-GCM şifreler / çözer |
| `scripts/iha_segment.py` | Videoyu ≈5 sn'lik bağımsız oynatılabilir MP4 parçalarına böler, her parçayı ayrı şifreler; tek parça da çözülebilir. `hazirla` komutu kaydı canlı demoya uygun H.264 MP4'e çevirir |
| `scripts/iha_olcum.py` | Süre, ek yük, birebir dönüş ve bütünlük denemelerini JSON'a yazar |

Örnek veri: Zenodo'daki KIOS arama-kurtarma tatbikatı veri setinden `DJI_0066.MP4`
(<https://zenodo.org/records/5500655>, ≈900 MB gerçek İHA kaydı). Bu veri seti isteğe bağlıdır; ana
deneyler VisDrone ile yapılmıştır. Herhangi bir MP4/MOV kaydı da kullanılabilir.

## Çalıştırma (PowerShell, depo kök klasörü)

```powershell
python -m pip install -r requirements.txt     # imageio-ffmpeg: sistemde FFmpeg yoksa
python scripts/iha_segment.py sifrele "C:\Videolar\DJI_0066.MP4" ".\sifreli" --saniye 5
python scripts/iha_segment.py coz ".\sifreli" ".\cozulmus"
python scripts/iha_segment.py coz ".\sifreli" ".\ilk_segment" --segment 0
python scripts/iha_olcum.py "C:\Videolar\DJI_0066.MP4" ".\olcum.json" --saniye 5
```

Parola terminalde sorulur. Çıktı klasörü önceden var olmamalıdır.

Canlı UDP demosu için kayıttan H.264 MP4 hazırlamak:

```powershell
python scripts/iha_segment.py hazirla "C:\Videolar\DJI_0066.MP4" "C:\Videolar\iha_demo.mp4"
python scripts/udp_sender.py --video "C:\Videolar\iha_demo.mp4" --codec h264
```

## Kriptografik tasarım

```
ana_anahtar      = scrypt(parola, tuz, N=2^17, r=8, p=1)          # klasör başına BİR kez (anahtar.salt)
segment_anahtarı = HKDF-SHA256(ana_anahtar, salt = dosya_tuzu, info = "segment|" ‖ sıra_no)
şifreli segment  = MAGIC ‖ dosya_tuzu ‖ nonce ‖ AES-256-GCM(segment, AAD = başlık ‖ "segment|" ‖ sıra_no) ‖ etiket
manifest.enc     = aynı yapı, info/AAD = "manifest"; içinde segment sayısı ve şifreli segmentlerin SHA-256 özetleri
```

| Saldırı | Sonuç |
|---|---|
| Yanlış parola | Etiket hatası, hiçbir çıktı yazılmaz |
| Tek bayt değiştirme / kırpma | Etiket hatası (ve manifest özeti uyuşmaz) |
| İki segmentin yerini değiştirme | Sıra numarası anahtara ve AAD'ye bağlı: etiket hatası; manifest de yakalar |
| Segment silme / sona segment ekleme | Manifestteki sayı ve özet listesiyle yakalanır |
| Doğrulanmamış açık metin sızması | Çözülen veri etiket doğrulanana dek geçici dosyada kalır; hata olursa silinir |

Parola tahminine karşı dayanım parolanın gücüne ve scrypt maliyetine bağlıdır. Segmentleme
aşamasında FFmpeg yeniden kodlama yaptığı için çözülen parçalar kaynak dosyanın baytlarıyla değil,
şifreleme öncesi üretilen MP4 parçalarıyla birebir aynıdır. `iha_olcum.py` scrypt süresini
(`kdf_seconds`) segment şifreleme süresinden ayrı raporlar; piksel tabanlı NPCR/UACI ölçütleri
şifreli MP4 baytları için anlamlı değildir, bu yüzden bayt düzeyinde entropi ve komşu bayt
korelasyonu verilir.

Testler: `tests/test_segment.py` (birebir dönüş, tek segment, yanlış parola, yer değiştirme,
bozma/kırpma, eksik/fazla segment, ölçüm denemeleri).
