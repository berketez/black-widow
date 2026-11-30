# GKVT1 — GK-VT1: veri simgesi tip dökümü (`static/ghidra_data.json`; A-41; Opus; Ghidra köprüsü zinciri)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, S8 koşu düzeni), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-31, A-34, A-35, A-38, A-41, A-42), `docs/arge/2026-11-19_mythos/gerikurma/GK-C.md` ("ÖL-3 için not": bu paketin kaynağı), `gerikurma/GK-KT.md` ("GK-M / ÖL-3" notu: neden şimdi), `gerikurma/ENGEL_SAYIMI.md`, `docs/arge/2026-11-19_mythos/olcek/OL2.md` ("ÖL-3 için notlar": köprüde adım yazma düzeni, bütçe ve denetçi), köprüye son dokunan paketlerin belgeleri (HZ-4a, OL4: `grep -l "headless.py" docs/arge/2026-11-23_dalga1/*.md docs/arge/2026-11-19_mythos/*/*.md | head`), `karadul/ghidra/headless.py` (`_extract_types`, `_extract_strings`, `_AdimDenetcisi`, dökümlerin çağrıldığı ve dosyaya yazıldığı yerler), `karadul/reconstruction/gerikurma/bildirim.py` (veri bildiriminin bugünkü kuralı; yalnız OKU).

## Neden

Geri kurulan kod veri simgelerine (`DAT_…`, `PTR_…`, adlı genel değişkenler) başvuruyor ama Ghidra dökümlerinin hiçbiri bu simgelerin **tipini** taşımıyor. Önsöz üreticisi bu yüzden hepsini `extern undefined1 AD[];` yazıyor. Sonuç iki yönlü kötü: S8'de 50 370 hatanın 9 533'ü bu biçimden doğuyor, ve bazı yanlış kullanımlar sessizce derleniyor (GK-KT: yeni "geçen" 80 dosyanın 78'i verinin değeri yerine adresini geçiriyor). Bilgi ikilide ve Ghidra'nın veritabanında var; yalnız dışarı yazılmıyor. Bu paket onu yazar. Önsözün bu dökümü kullanması SONRAKİ pakettir (GK-VT2); burada yalnız döküm ve onun doğruluğu var.

## Ana oturumun hükümleri

1. **Yeni döküm:** `static/ghidra_data.json`, şema adı `karadul-ghidra-data/1`. Kayıt kümesi: (a) programda tanımlı her veri öğesi; (b) koddan başvurulan ve Ghidra'nın öntanımlı ad verdiği (`DAT_`, `PTR_`, `s_`, `UNK_` …) her adres; (c) içe aktarılan veri simgeleri. Kayıt alanları: `ad` (decompile çıktısında geçen ad), `adres` (öbür dökümlerdeki yazımla), `boyut` (bayt; bilinmiyorsa `null`), `tip` (Ghidra'nın gösterimi), `tip_yolu` (kategori yolu), `tur` (`temel` / `isaretci` / `dizi` / `yapi` / `birlik` / `enum` / `dizgi` / `tanimsiz` / `islev_isaretcisi` / `diger`), dizide `oge_tipi` ve `oge_sayisi`, işaretçide `gosterilen_tip`, `blok` (bellek bloğunun adı), `yazilabilir`, `ilklenmis` (blok başlangıç değeri taşıyor mu), `basvuru_sayisi` (koddan). `tanimsiz` türünde ayrıca `erisim_genislikleri`: o adrese koddan yapılan okuma / yazma başvurularının genişlikleri (Ghidra'nın başvuru kaydından çıkarılabiliyorsa; çıkarılamıyorsa alan yok, uydurma yok).
2. **Ad, decompile çıktısındaki addır.** Bu dökümün tek tüketicisi çıktıdaki `.c` dosyalarıdır: bir kaydın `ad`'ı o dosyalarda geçen yazımla aynı değilse kayıt işe yaramaz. Bunu ölç (hüküm 6 b).
3. **Var olan dökümler değişmez.** `ghidra_functions.json`, `ghidra_types.json`, `symbols.json`, xref / dizgi / çağrı grafiği dökümleri ve decompile çıktısı tabanla bayt eşit kalır (S8'in eşitlik satırları). Yeni adım yalnız yeni dosya yazar.
4. **Köprü düzeni:** adım, öbür döküm adımlarıyla aynı kalıpta yazılır: `_AdimDenetcisi` ile bütçe ve ilerleme, süre kaydı (HZ-1 adım süreleri), tek geçiş (simge tablosunu ve başvuruları kayıt başına yeniden taramak YASAK; OL2 ve HZ-4a'nın dersleri), bütçe aşılırsa yarım dosya yazılmaz, durum alanı `kesildi` olur. Adım hata verirse analiz düşmez: dosya yazılmaz, hata kayda geçer.
5. **`config.py`'ye yazmazsın.** Adım öntanımda AÇIKTIR; kapatma bayrağı gerekiyorsa yamayla bırak (`yamalar/GKVT1__config.py.patch`) ve `getattr` ile oku.
6. **Ölçüm (ön kayıtlı):**
   - (a) **Süre:** yeni adımın süresi S8'in 8 ikilisinde, Ghidra adımlarının toplamına oranla ("yük altında", `uptime` künyeli; hüküm değil mertebe). Oran herhangi bir ikilide %5'i geçiyorsa nedenini ayır ve yaz.
   - (b) **Kapsam:** her ikilide, çıktıdaki `.c` dosyalarında geçen veri simgesi adlarının (önsöz üreticisinin "veri" saydığı adlar: `bildirim.py`'nin evren kurucusuyla) kaçı dökümde var, kaçının `tur`'u `tanimsiz` değil, kaçının boyutu biliniyor. Ad ama dökümde yok olanlar nedenleriyle listelenir.
   - (c) **Doğruluk (kaynağı elde olan ikili):** `~/karadul_olcum/kimlik_v1/x_tree/tree-2.2.1`'in kendi derlediğimiz simgeli ve simgesiz kopyaları (hiçbiri çalıştırılmaz): simgesiz kopyanın dökümündeki boyut ve `tur`, simgeli kopyanın hata ayıklama bilgisindeki (ya da simge tablosundaki boyut) gerçek değerle karşılaştırılır: boyut doğru / yanlış / bilinmiyor; işaretçi mi doğru / yanlış. Bu ölçüm olmadan "kapsam" tek başına sonuç sayılmaz.
   - (d) **Eşitlik:** S8'in 8 ikilisinde yeni ürün koşusunun var olan statik dökümleri ve ham decompile çıktısı tabanla (bugünkü main ürünüyle aynı gün, aynı kuyrukla üretilmiş A kolu; kendi koşunla üret) bayt eşit.
7. **A-42:** önce yalnız `debian/coreutils/cat` (süre, kapsam, eşitlik); sonra 8 ikili. Ollama bu pakette KOŞULMAZ (büyük ikilide süre ana oturumun ölçümü).
8. **Ghidra kuyruğu:** her ürün koşusu `~/karadul_olcum/ghidra_kuyruk.sh GKVT1 <etiket> <komut>` ile (ORTAK_D0'daki S8 koşu komutu örnektir). İki başka paket de kuyruğu kullanıyor; beklemeyi ilerleme dosyana yaz.
9. **Hiçbir hedef ikili çalıştırılmaz.**

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-VT1_on_kayit.md`)

Kendi beklentilerini sayıyla yaz (süre oranı, kapsam, `tanimsiz` payı, boyut doğruluğu). Ana oturumun TAHMİNİ (ölçüm değil): çıktıda geçen veri adlarının ≥ %90'ı dökümde; yarısından fazlası `tanimsiz` (Ghidra veri tipini çoğu yerde bilmez); süre oranı < %3. Kabul: H1 (hüküm 3 / 6 d) eşitlik 8 / 8; H2 adım belirlenimci (aynı ikili iki koşu, dosya bayt eşit); H3 kapsam ve doğruluk tabloları dolu; H4 bütçe aşımı ve hata yolu testle; H5 mutant ≥ 8, hepsi ölür.

## Yazabileceğin dosyalar

`karadul/ghidra/headless.py` (yalnız yeni döküm adımı, çağrıldığı yer ve dosyaya yazımı; var olan adımların gövdesi değişmez), yeni `tests/test_gk_vt1_veri_dokumu.py`, `scripts/measurement/mutation_specs_gk_vt1.json`, yeni ölçüm betiği `scripts/arge/gerikurma/veri_dokumu_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-VT1.md` (ilerleme) ve `GK-VT1_on_kayit.md`, gerekiyorsa `yamalar/GKVT1__config.py.patch`. Köprüye bakan eski mutasyon tanımlarını (`grep -l headless scripts/measurement/mutation_specs_*.json`) yeniden koş; bayatlayanı düzelt ve yaz. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT1/`.

## Dokunma

`headless.py`'nin var olan döküm, decompile ve BSim adımları; `karadul/ghidra/scripts/`; `karadul/reconstruction/` (önsözü bağlamak GK-VT2'nin); `karadul/config.py`; `scripts/arge/gerikurma/` altındaki var olan betikler; `ANA/` (salt okunur).

## Sıra

1. Köprüyü ve döküm adımlarını oku; şemayı ilerleme dosyana yaz. 2. Ön kayıt → commit. 3. Adım + testler (Ghidra'sız sınanabilen kısım ayrı işlevde) → commit. 4. Küçük sınama (cat). 5. S8'in 8 ikilisi (A kolu taban, B kolu yeni kod). 6. Doğruluk ölçümü (kendi derlediğimiz tree). 7. Mutasyon. 8. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de çıktıda geçen veri adlarının kaçı dökümde / kaçının tipi `tanimsiz` değil; adımın süre oranı (en yüksek ikili); eşitlik 8 / 8 mi. Sonra şema, H1–H5, kapsam tablosu (ikili başına), doğruluk tablosu, dökümde olmayan adların nedenleri, süreler, test / mutant sayıları, eski tanımların durumu, commit listesi, GK-VT2 (önsözün dökümü kullanması) için notlar ve öneri, koşu kökünün yolu ve boyutu.
