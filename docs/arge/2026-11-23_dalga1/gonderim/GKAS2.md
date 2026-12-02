# GKAS2 — GK-AS2: imza işleme ölçüm başlatıcısının onarımı, E kolunun yeniden üretimi, `void` engelinin onarımı (bayrak arkasında; A-41; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, S8 koşu düzeni), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-31, A-34, A-35, A-41, A-42), `docs/arge/2026-11-19_mythos/gerikurma/GK-AS1_ON_TASARIM.md`, **`gerikurma/GK-AS1.md` (tamamı; özellikle "K0'da geçip E'de düşen 155 dosyanın nedeni", "Sapmalar", "Öntanımda açma için eksik ölçümler")**, `gerikurma/GK-AS1_on_kayit.md`, `docs/arge/2026-11-23_dalga1/DURUM.md` "30 Kasım kapanışı" (GK-AS1'in kısmi doğrulaması), `gerikurma/GK-E2.md` ("`fark_var`'ların sınıflaması": `void` imzada kaybolan dönüş değeri), `karadul/ghidra/{imza_karari,imza_isleme}.py`, `scripts/arge/gerikurma/imza_isleme_olc.py`, `scripts/measurement/urun_kos.py`.

## Neden

GK-AS1 imza işleme geçişini köprüye bayrak arkasında koydu; ajanın sayısına göre S8'de derlenen dosya 1 705 → 1 978. Üç şey açık kaldı:

1. **Ölçüm başlatıcısı bozuk.** `imza_isleme_olc.py baslat` bayrağı `setattr(AnalysisConfig, alan, deger)` ile sınıf özniteliği olarak veriyor. `config.py`'ye alanlar dataclass alanı olarak eklenince (main `30af2fac`) her örnek kendi öntanımını (`kapali`) alıyor: bayrak **sessizce etkisiz**. Ana oturumun E kolu K koluyla birebir çıktı. Bugün main'de bu betikle bayraklı ölçüm yapılamıyor; ajanın S8 sayıları bağımsız doğrulanmadı.
2. **`derle` çıktısını sabit `GKAS1/` köküne yazıyor;** ana oturum ajanın `ozet/derle_E.json`'ının (S8 E kolu, ikili başına döküm) üstüne yazdı. Toplamlar belgede duruyor, döküm kayıp.
3. **`void` engeli 155 dosyayı düşürüyor.** Geçiş 1 işlevi `void` buluyor, bir çağıran dönüş yazmacını okuyor, dönüş işlenmiyor (`undefined` kalıyor); imza artık `ANALYSIS` kaynaklı olduğu için önsöz onu tanımla karşılaştırıp "çelişki" diyor, bildirimi yazmıyor, çağıran "undeclared function" ile düşüyor (E'de 342 işlev bu durumda). Aynı durum GK-E2'nin bulduğu tek gerçek decompile hatası sınıfının da kaynağı olabilir: özgün işlev değer döndürüyor, çıktı `void`.

## Ana oturumun hükümleri

1. **Başlatıcı onarımı.** Bayrak ürünün gerçekten okuduğu `Config` örneğine ulaşmalı. Ürün koduna ve `karadul/config.py`'ye dokunmadan, yalnız ölçüm betiğinde. Önce ürünün var olan ayar yolu (ayar dosyası / ortam değişkeni / CLI) var mı bak; varsa onu kullan, yoksa betikte örnek kurulduktan sonra alanı örneğe yaz. **Betik kendini denetler:** bayraklı her koşunun sonunda geçişin gerçekten koştuğuna dair kanıtı (geçişin yazdığı kayıt dosyası ve içindeki politika adı) arar; yoksa çıkış kodu ≠ 0 ve koşu `bayrak_uygulanmadi` diye işaretlenir. Aynı sessiz etkisizlik bir daha olamamalı; bunun Ghidra'sız testi yazılır (başlatıcının kurduğu örnekte alanlar beklenen değerde; uygulanmamış koşu reddediliyor).
2. **Çıktı kökü argüman.** `derle` ve dosya yazan öbür alt komutlar `--cikti <dizin>` alır (öntanım yok); var olan dosyanın üstüne `--uzerine-yaz` olmadan yazmaz. `GKAS1/` artık salt okunur.
3. **Yeniden üretim (A-42: önce küçük).** Önce `debian/coreutils/cat`: K ve E kolları; E ≠ K olmalı (decompile farkı > 0, geçiş kaydı var); sayıları `GKAS1/ozet/derle_cat_E.json` ve `GKAS1/ozet/dosya_fark_cat_K1_cat_E.json` ile karşılaştır. Sonra S8'in E kolu (8 ikili): `derle_E.json` ikili başına dökümüyle yeniden çıkarılır. Beklenen toplam (ajanın 30 Kasım sayısı): geçen 1 978, argüman sayısı hatalı dosya 1 317, K'da geçip düşen 155. Tutmazsa farkı ikili ikili yaz; uydurma yok. **K kolu için yeni S8 koşusu yapma:** bayrak kapalı ürün çıktısı `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/` (main `82595172`, bugün koşuldu; `BITTI` dosyası varsa hazır). Kendi dalında bayrak kapalıyken çıktının değişmediğini yalnız `cat`'te göster (H1).
4. **`void` engeli: önce ölç, sonra onar.**
   - **Ölçüm (kod yazmadan önce, ön kayıtla):** Debian 7 ikilide (`dbgsym`; GK-AS1'in `dogruluk` düzeni) E kolunda `void` engeline takılan işlevlerin **gerçek dönüş tipi** dağılımı: kaçında kaynak `void`, kaçında değer döndürüyor (boyuna göre). Bu sayı onarımın yönünü belirler.
   - **Onarım V1 (yeni politika seçeneği; öntanım değişmez):** geçiş 1 `void` bulduysa ve en az bir çağıran dönüş yazmacını okuyorsa dönüş, çağıranların okuduğu genişlikte `undefined<boy>` olarak işlenir (tip iddiası değil, boy). Böylece tanım değer döndürür, çağıranlar değeri kaybetmez, önsözde çelişki kalmaz. Çağıranlar farklı genişlik okuyorsa kuralını yaz (en geniş okuma) ve say. Ölçüm çoğunluğun gerçekten `void` olduğunu gösterirse V1'i YAZMA: DUR, sayıyı ve önerini yaz.
   - Önsöz tarafındaki seçenek (`void` ↔ `undefined` dönüşünü çelişki saymamak) bu pakette yok: `bildirim.py` GK-VT2'nin elinde.
5. **V1'in ölçümü (yeni kol `EV` = `kanit` + V1; S8):** GK-AS1 hüküm 7'nin (a), (b), (c), (e) ölçümleri E ↔ EV: geçen dosya, argüman hatalı dosya, K'da geçip düşen dosya (nedeniyle), ELF doğruluğu (çağrı noktası ve tanım; doğru → yanlış / yanlış → doğru) ve **dönüş tipi doğruluğu** (tanımın dönüşü: `void` mi değil mi; `dbgsym`'e karşı, E ↔ EV), işlev adı değişen. GK-E2'nin iki örneği (mac/tmux `FUN_100026c48`, debian/sort `FUN_0010d38c`): EV'de tanım değer döndürüyor mu (yalnız decompile metni; K2 koşusu bu pakette yok).
6. **Belirlenimcilik:** EV iki koşu bayt eşit (`cat`).
7. **Ad bağı kayma ölçümü bu pakette YOK** (sonraki paket). Tamsayı ↔ işaretçi dönüşümü yok. Öntanımı açmak yok.
8. **Ghidra kuyruğu:** her ürün koşusu `~/karadul_olcum/ghidra_kuyruk.sh GKAS2 <etiket> <komut>`; aynı anda en çok bir koşun. Ollama KOŞULMAZ. Hiçbir hedef ikili çalıştırılmaz.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AS2_on_kayit.md`)

Y1 `cat`'te E ≠ K ve geçiş kaydı var. Y2 S8 E toplamı 1 978 / 1 317 / 155 (± kaç fark "tuttu" sayılır, sen yaz). Y3 `void` engeli işlevlerinin gerçek dönüş dağılımı (beklentin sayıyla). Y4 EV'de K'da geçip düşen dosya (beklentin; E'de 155). Y5 EV'de geçen dosya (beklentin; E'de 1 978). Y6 EV'nin ELF çağrı noktası ve tanım doğruluğu E'den kötü değil; dönüş tipi doğruluğu artar. Y7 bayrak kapalıyken `cat` bayt eşit; EV belirlenimci. Y8 yeni mutant ≥ 6, hepsi ölür; GK-AS1'in 20 mutantı yine ölür.

## Yazabileceğin dosyalar

`scripts/arge/gerikurma/imza_isleme_olc.py`, `karadul/ghidra/imza_karari.py`, `karadul/ghidra/imza_isleme.py` (yalnız V1'in gerektirdiği yer), `tests/test_gk_as1_imza_karari.py` ve `tests/test_gk_as1_imza_isleme.py` (eklenen / bayatlayan), yeni `tests/test_gk_as2_*.py`, `scripts/measurement/mutation_specs_gk_as1.json` (bayatlayan metin), yeni `scripts/measurement/mutation_specs_gk_as2.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-AS2.md` (ilerleme dosyası) ve `GK-AS2_on_kayit.md`. `headless.py` ya da `config.py` değişmesi gerekiyorsa yama: `docs/arge/2026-11-23_dalga1/yamalar/GKAS2__<dosya>.patch` (uygulama; gerekçesi ilerleme dosyasında). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS2/`.

## Dokunma

`karadul/ghidra/headless.py`, `karadul/config.py`, `karadul/reconstruction/` (içe aktarılır), `scripts/arge/gerikurma/` altındaki öbür betikler (`urun_onsoz_olc.py` dahil: içe aktar, değiştirme), `GKAS1/`, `GKAS0/`, `ANA/` (salt okunur).

## Sıra

1. Başlatıcıyı oku; ürünün ayarı nereden okuduğunu ilerleme dosyana yaz. 2. Başlatıcı onarımı + `--cikti` + testleri → commit. 3. Ön kayıt → commit. 4. `cat` K / E (Y1, Y7). 5. S8 E kolu, `derle_E.json` (Y2). 6. `void` engeli işlevlerinin gerçek dönüş dağılımı (Y3). 7. V1 + testleri → commit. 8. `cat` EV, sonra S8 EV (Y4–Y6). 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de geçen dosya / argüman hatalı dosya / K'da geçip düşen dosya K → E (yeniden üretim) → EV. Sonra: başlatıcının nasıl onarıldığı ve kendini nasıl denetlediği, Y1–Y8, 30 Kasım sayılarıyla fark (varsa ikili ikili), `void` engeli işlevlerinin gerçek dönüş dağılımı, EV'nin doğruluk tablosu, GK-E2'nin iki örneği, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi` (oluşturduğun dizinler ve yaklaşık boyutları).
