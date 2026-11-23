# İHA videosunda segment bazlı şifreleme

Zenodo’daki [KIOS arama-kurtarma tatbikatı veri setinden](https://zenodo.org/records/5500655) **DJI_0066.MP4** dosyasını indir. Bu, İHA kamerasıyla çekilmiş 897,5 MB boyutunda gerçek bir kayıt. İlk deneme için tek dosya yeterli.

## Windows'ta çalıştırma

`iha_segment.py` ve `iha_video_sifrele.py` aynı klasörde olmalı. PowerShell'i deponun kök klasöründe aç. Python 3.11 veya üzeri gerekir.

```powershell
python -m pip install cryptography imageio-ffmpeg
python scripts/iha_segment.py sifrele "C:\Videolar\DJI_0066.MP4" ".\sifreli" --saniye 5
python scripts/iha_segment.py coz ".\sifreli" ".\cozulmus"
```

İndirdiğin dosyanın konumuna göre video yolunu değiştir. Program parolayı terminalde sorar. Çıktı klasörünü kendisi oluşturur.

## Mevcut UDP demosu için MP4 hazırlama

İndirilen MP4 veya MOV kaydından, H.264 MP4 üretmek için aşağıdaki komutu kullan.

```powershell
python scripts/iha_segment.py hazirla "C:\Videolar\DJI_0066.MP4" "C:\Videolar\iha_demo.mp4"
```

UDP alıcısı çalışırken hazırlanan dosyayı göndericiye ver.

```powershell
python scripts/udp_sender.py --video "C:\Videolar\iha_demo.mp4" --codec h264
```

Kaynak MP4 dosyan demoda zaten açılıyorsa onu doğrudan `--video` ile verebilirsin. Segmentli şifreleme için `sifrele` komutuna kaynak kaydı doğrudan ver.

## Tek segmenti çözme

Sadece ilk segmenti çözmek için şu komutu kullanabilirsin.

```powershell
python scripts/iha_segment.py coz ".\sifreli" ".\ilk_segment" --segment 0
```

## İşlem

FFmpeg ilk video akışını H.264 olarak ve varsa ilk ses akışını AAC olarak yeniden kodlar. Yaklaşık her 5 saniyede bir anahtar kare oluşturarak bağımsız oynatılabilir MP4 segmentleri üretir. Kesim, kare zamanlamasına bağlıdır.

Her segment kendi rastgele salt ve nonce değeriyle AES-256-GCM kullanılarak şifrelenir. Şifreli manifest, segmentlerin sırasını, sayısını ve SHA-256 özetlerini doğrulamak için kullanılır. Tek segment çözmek için şifreli manifest ve ilgili segment yeterlidir.

Çözme işlemi, şifreleme öncesi oluşturulan MP4 segmentlerini birebir geri verir. Segmentleme aşamasındaki yeniden kodlama, kaynak video dosyasının baytlarını değiştirir. İşlem sırasında geçici segmentler için çıktı sürücüsünde boş alan gerekir.

## Rubrik için deney

```powershell
python scripts/iha_olcum.py "C:\Videolar\deneme.mp4" ".\olcum.json" --saniye 5
```

Ölçüm aracı şifreleme öncesi ve çözme sonrası segment SHA-256 özetlerini karşılaştırır. Segmentleme süresini ayrı ölçer. Segmentlerin şifreleme ve çözme süreleri scrypt ve disk erişimini içerir. Şifreli manifest bu sürelerin dışındadır. İlk segmentten alınan en fazla 1 MiB örnekte histogram, entropi ve komşu bayt korelasyonu hesaplanır. Bunlar betimleyici ölçümlerdir. Ayrıca değiştirilmiş parola, tek baytlık bozulma ve kırpılmış şifreli veri denenir.

Rapor ve sunum için kendi doğruladığın sonuçları kullan:

1. Videonun kaynağını, formatını ve boyutunu belirt. Kaynağın İHA kaydı olup olmadığını açık yaz.
2. Korunan veriyi ve tehditleri tanımla. Bu araçta paylaşılmış parola ile gizlilik ve bütünlük hedeflenir.
3. Şifreleme ve çözme akışını çiz. [NIST GCM tanımı](https://csrc.nist.gov/pubs/sp/800/38/d/final) ve [scrypt tanımı](https://www.rfc-editor.org/rfc/rfc7914) yöntem bölümüne kaynak olabilir. Parola tahminine karşı dayanım, parolanın gücüne ve anahtar türetme maliyetine bağlıdır.
4. Birebir dönüşü, süreleri, ek yükü ve güvenlik testlerini tabloya koy. NPCR/UACI gibi piksel temelli ölçütlerin şifreli MP4 baytları için uygunluğunu tartış.
5. Literatürdeki ölçümlerle karşılaştırırken boyut, donanım ve ölçüme dahil edilen adımları belirt. Raporu 1–3 sayfada tut ve sunumda çalışan kodu göster.
