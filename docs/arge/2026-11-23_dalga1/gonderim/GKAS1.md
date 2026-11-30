# GKAS1 — GK-AS1: imza işleme geçişi Ghidra köprüsünde (bayrak arkasında, öntanım kapalı; A-41; Opus; köprü zinciri: GK-VT1'den SONRA)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, S8 koşu düzeni), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-31, A-34, A-35, A-41, A-42), **`docs/arge/2026-11-19_mythos/gerikurma/GK-AS1_ON_TASARIM.md` (tamamı; §3 kararları bağlayıcı)**, `gerikurma/GK-AS0.md` (tamamı; yoklamanın yöntemi ve sayıları), `gerikurma/GK-KT.md` (imza tablosu; "GK-G / ÖL" notu), `gerikurma/ENGEL_SAYIMI.md`, `gerikurma/GK-VT1.md` (köprüye en son dokunan paket), `scripts/arge/gerikurma/{imza_isle_ghidra,imza_isle_yokla}.py` (yoklamanın kodu; örnek, ürün kodu değil), `karadul/ghidra/headless.py` (`_analyze_pyghidra`, paralel decompile, döküm adımları), `karadul/reconstruction/gerikurma/imza_tablosu.py`.

## Neden

Ghidra her işlevi ayrı çözüyor; çağıranın gördüğü argüman sayısı ile çağrılanın gövdesinden çıkan parametre sayısı birbirini bağlamıyor. S8'de derlenmeyen dosyaların 664'ü yalnız buna, 1 943'ü buna ve tamsayı ↔ işaretçi dönüşümüne takılıyor. Yoklama (GK-AS0) çareyi gösterdi: bütün işlevlerin imzasını veritabanına işleyip yeniden decompile edince argüman hatalı dosya `cat`'te 22 → 1, `tree`'de 13 → 1'e iniyor; kaynağı elde olan ikilide çağrı noktası doğruluğu artıyor (%89,6 → %93,8). Bu paket geçişi ürünün köprüsüne **bayrak arkasında** koyar ve S8'de ürün kipinde ölçer. Öntanımda açma kararı bu paketin işi DEĞİLDİR.

## Ana oturumun hükümleri

1. **Bayrak:** `analysis.imza_isleme` = `"kapali"` (öntanım) | `"acik"`; ikinci bayrak `analysis.imza_tablosu_ghidra` (`False` öntanım): belgeli tablonun içe aktarılan işlevlere analizden önce uygulanması. `karadul/config.py`'ye YAZMAZSIN: yama `yamalar/GKAS1__config.py.patch`; kod `getattr` ile okur. **İki bayrak da kapalıyken ürün çıktısı (bütün dökümler, decompile, ad haritası) bugünküyle bayt eşit** (S8 8 / 8). Bu satır tutmuyorsa DUR.
2. **Geçişin düzeni (`GK-AS1_ON_TASARIM.md` §2.3):** geçiş 1 (bütün işlevler; var olan paralel decompile yolu; salt okur) → işlev başına imza kaydı çıkarılır (`HighFunction` tutulmaz) → karar işlevi → işleme adres sırasıyla, seri, tek işlemde → ikinci işleme (tip kilidi; GK-AS0'ın İ1b'si) → var olan döküm ve decompile adımları değişmeden aynı veritabanından koşar. Geçiş 1'de zaman aşımına uğrayan işlev seri olarak yeniden denenir; yine düşerse "işlenmedi" diye sayılır.
3. **Karar işlevi saf Python'dur ve Ghidra'sız sınanır.** İki politika yazılır ve seçilebilir: **`hepsi`** (yoklamanın ölçtüğü) ve **`kanit`** (ön tasarım §2.1 (e5); bayrak açıkken öntanım). Dönüşte `void`, yalnız hiçbir çağıran dönüş yazmacını okumuyorsa işlenir. Değişken argümanlı işlev genişletilmez. Sınama verisi: GK-AS0'ın kendi derlediğimiz tree kayıtları (`GKAS0/ham/tree_kendi/`); `kanit` için ön tasarımın benzetim sayılarını (253 doğru / 5 bozulan / 25 düzelen / 0 tutarsız) **yeniden üretmeyi dene; tutmazsa farkı yaz** (benzetim başka bir ajanın hesabıdır, doğrulanmadı).
4. **İşlenmeyenler:** thunk, dış işlev, yapıştırıcı blok ve imza kaynağı `ANALYSIS`'ten yüksek olan işlev atlanır. `USER_DEFINED` kullanılmaz. İşleme kaynağı `ANALYSIS`.
5. **Tablo kolu (ikinci bayrak):** `imza_tablosu`'nun kayıtları içe aktarılan işlevlere analizden ÖNCE `IMPORTED` kaynağıyla uygulanır (Mach-O'da simge → C adı eşlemesi tablonun kendi işleviyle). Dönmezlik bayrağı yalnız Ghidra'nın kendi dönmeyen işlevler listesinde de olan adlara konur; konan ad sayısı ve işlev gövdesi adres kümesi değişen işlev sayısı ölçülür. Tablonun andığı tip Ghidra'nın tip yöneticisinde yoksa kayıt uygulanmaz, sayılır (tip uydurma yok).
6. **Belirlenimcilik:** aynı ikili, bayrak açık, iki koşu → decompile çıktısı ve bütün dökümler bayt eşit; "işlenmedi" sayısı 0 değilse eşitlik iddia edilmez, sayı yazılır. Paralel ↔ seri geçiş 2 eşitliği `cat`'te ayrıca gösterilir.
7. **Ölçüm (ön kayıtlı; S8'in 8 ikilisi; dört kol: K = kapalı, H = `hepsi`, E = `kanit`, E+T = `kanit` + tablo):**
   - (a) ürün kipinde derlenebilirlik: GK-C2'nin K2 zinciriyle (`urun_onsoz_olc.py`) geçen dosya, argüman sayısı hatası taşıyan dosya, `-Wint-conversion` taşıyan dosya, K kolunda geçip öbür kolda düşen dosya (tek tek, nedeniyle);
   - (b) **doğruluk** (bu olmadan (a) iyileşme sayılmaz): kendi derlediğimiz tree (DWARF) ve Debian tree (`~/karadul_olcum/downloads/debian13/` altındaki `dbgsym`; ELF / GCC) üstünde tanım ve çağrı noktası düzeyinde doğru / fazla / eksik; doğru → yanlış ve yanlış → doğru geçişleri, kol kol;
   - (c) **ad hattına etkisi:** K ↔ E kollarında `naming_map.json` farkı: işlev adı değişen (0 beklenir), yerel ad kaydı değişen işlev sayısı. Ad bağı kayması ölçümü (aynı adın başka değişkene gitmesi) bu paketin dışında: yalnız "kaç işlevin yerel ad kümesi değişti" sayılır ve örneklerle yazılır;
   - (d) süre: geçişin Ghidra süresine oranı (yük altında; mertebe), bellek tepe değeri;
   - (e) işlenen / genişletilen / işlenmeyen (nedenine göre) işlev sayıları.
8. **A-42:** önce yalnız `debian/coreutils/cat` (dört kol); sonra 8 ikili. Ollama KOŞULMAZ.
9. **Ghidra kuyruğu:** her ürün koşusu `~/karadul_olcum/ghidra_kuyruk.sh GKAS1 <etiket> <komut>`; aynı anda en çok bir koşun.
10. **Hiçbir hedef ikili çalıştırılmaz. Tamsayı ↔ işaretçi dönüşümü bu pakette yok** (ayrı paket).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AS1_on_kayit.md`)

H1 bayraklar kapalıyken S8 8 / 8 bayt eşit. H2 belirlenimcilik (hüküm 6). H3 S8'de argüman sayısı hatası taşıyan dosya K → E en az %50 azalır (beklentini sayıyla yaz). H4 doğrulukta çağrı noktası "eksik + fazla" payı E kolunda K'dan kötü değil; tanım düzeyinde kötü değil; **E, H'den az çağrı bozar** (ön tasarımın benzetimi: 5'e karşı 14; ELF'te ölçülmedi). H5 K'da geçip E'de düşen dosya sayısı (beklentini yaz) ve nedenleri. H6 işlev adı değişen 0. H7 mutant ≥ 10 (karar işlevi, `void` engeli, kaynak bekçisi, sıra, zaman aşımı yolu), hepsi ölür. Ana oturumun TAHMİNİ (ölçüm değil): S8'de geçen dosya 1 705 → 2 000–2 400; süre oranı 1,3–2,0.

## Yazabileceğin dosyalar

`karadul/ghidra/headless.py` (yalnız geçişin çağrıldığı yer ve bayrak okuma; var olan adımların gövdesi değişmez), yeni `karadul/ghidra/imza_isleme.py` (kayıt çıkarma, işleme; PyGhidra'ya bağlı kısım) ve yeni `karadul/ghidra/imza_karari.py` (saf karar işlevi), yeni `tests/test_gk_as1_imza_karari.py`, `tests/test_gk_as1_imza_isleme.py` (PyGhidra yoksa atlanır), `scripts/measurement/mutation_specs_gk_as1.json`, yeni ölçüm betiği `scripts/arge/gerikurma/imza_isleme_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AS1.md` ve `GK-AS1_on_kayit.md`, yama `yamalar/GKAS1__config.py.patch`. Köprüye bakan eski mutasyon tanımlarını yeniden koş; bayatlayanı düzelt ve yaz. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS1/`.

## Dokunma

`headless.py`'nin var olan döküm, decompile ve BSim adımlarının gövdesi; `karadul/ghidra/scripts/`; `karadul/reconstruction/` (içe aktarılır); `karadul/config.py`; `scripts/arge/gerikurma/` altındaki var olan betikler; `ANA/`, `GKAS0/` (salt okunur).

## Sıra

1. Köprüyü oku; kayıt yapısını ve bağlanma noktasını ilerleme dosyana yaz. 2. Ön kayıt → commit. 3. Karar işlevi + testleri (benzetimin yeniden üretimi) → commit. 4. Kayıt çıkarma + işleme + ikinci işleme → commit. 5. Tablo kolu → commit. 6. Küçük sınama (`cat`, dört kol; H1, H2). 7. S8 (hüküm 7 a, c, d, e). 8. Doğruluk (hüküm 7 b). 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de geçen dosya ve argüman hatalı dosya K → H → E → E+T; doğrulukta çağrı noktası doğru / bozulan / düzelen (E ve H). Sonra H1–H7, hüküm 7'nin beş ölçümü kol kol, benzetimin yeniden üretimi (tuttu / tutmadı), K'da geçip düşen dosyaların nedenleri, ad hattı etkisi (sayı + üç örnek), süre ve bellek, tablo kolunun etkisi (`__stack_chk_fail` çağrılarında argüman uyuşmazlığı önce → sonra), test / mutant sayıları, commit listesi, öntanımda açma için eksik ölçümler, koşu kökünün yolu ve boyutu.
