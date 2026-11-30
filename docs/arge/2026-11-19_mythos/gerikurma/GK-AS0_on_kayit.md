# GK-AS0 — ön kayıt (ölçümden ÖNCE; ayrı commit)

**Yazıldı:** 2026-11-30 11:15, T kolunun tabanla eşitliği gösterildikten sonra, kolların clang ölçümünden ve işlev farkı sayımından ÖNCE. Bu dosyadaki beklentiler sonradan değiştirilmez; tutmayan silinmez. Sonuç `GK-AS0.md`'ye yazılır.

## Ön kayıttan önce yapılan (ölçüm değil)

- `debian/cat` tek Ghidra oturumunda koşuldu (`imza_isle_ghidra.py --kol T_I1`): geçiş 1 (= T), imza işleme, geçiş 2 (= İ1). Bakılan yalnız: geçiş 1'in tabanla eşitliği (296 / 296 işlev gövdesi aynı, `ozet/taban_esitlik_cat.json`), iki geçişte de decompile edilen işlev sayısı (296 / 296), işleme sayımı (işlenen 106, thunk 189, yapıştırıcı blok 1, işleme hatası 0) ve süreler (`analiz` 2,2 sn, `decompile_1` 1,0 sn, `isle` 0,01 sn, `decompile_2` 0,9 sn; yük altında). Geçiş 2'nin gövdelerine, parametre sayılarına ve clang sonucuna BAKILMADI.
- Kendi derlediğimiz tree (`tree-2.2.1`, koşu köküne kopyalanıp `/usr/bin/clang -O2 -g -std=c11 -DLARGEFILE_SOURCE -D_FILE_OFFSET_BITS=64 -c` ile derlendi, `clang` ile bağlandı; simgesiz kopya `/usr/bin/strip -o`; DWARF `dsymutil`; çalıştırma izni kaldırıldı, hiçbiri çalıştırılmadı). DWARF çıktısının biçimine bakıldı; sayım yapılmadı.

## Kollar ve yöntem

- **T:** ürünün bugünkü tek geçişi (geçiş 1). **İ1:** geçiş 1 → decompiler'ın bulduğu parametre + dönüş tipi `commitParamsToDatabase(hf, True, COMMIT, ANALYSIS)` ile veritabanına (thunk / dış / yapıştırıcı blok / imza kaynağı `DEFAULT`-`ANALYSIS` dışı işlenmez) → geçiş 2. **İ2:** "Decompiler Parameter ID" açık analiz, tek geçiş.
- Ölçüm zinciri (üç kolda aynı): ham decompile gövdeleri işlev başına bir dosya (thunk ve dış olmayan, gövdeli işlevler), GK-C önsözü (`onsoz_olc.py` `bildirimli` kolu: GK-0 önsöz kipi + birim önsözü; işlev listesi o kolun veritabanından, `symbols.json` S8 tabanından), `derlenebilirlik.dosyayi_olc` (`clang -fsyntax-only`, katı kip = bütün hatalar). Bu zincir ürünün yeniden kurma adımlarını (ad, yorum, gruplama, `types.h`) koşmaz: sayılar GK-C / GK-C2'nin ürün çıktısı sayılarıyla doğrudan karşılaştırılamaz, yalnız kollar arası karşılaştırılır.
- Hüküm 5 (doğruluk), kendi derlediğimiz tree'de iki düzeyde: (i) **tanım:** decompiler'ın işlev için bulduğu parametre sayısı (T: geçiş 1 prototipi; İ1: işlenen veritabanı imzası ve geçiş 2 prototipi; İ2: veritabanı ve geçiş prototipi) ↔ DWARF'taki kaynak parametre sayısı (adresle eşleme; simgeli ve simgesiz kopyanın `__text`'i bayt bayt aynı olmalı, betik denetler); (ii) **çağrı noktası:** gövdelerdeki doğrudan çağrılarda (iç işleve, varargs olmayan) yazılan argüman sayısı ↔ çağrılanın kaynak parametre sayısı. Doğru / fazla / eksik, ayrıca dış bağlantılı ve iç (static) işlevler ayrı (iç işlevlerde derleyici kullanılmayan parametreyi atabilir: kaynak sayısı ABI'yi yansıtmayabilir).

## Beklentiler (hepsi TAHMİN; ölçüm değil)

- **H1 (ana hüküm, karar kuralının ilk yarısı):** İ1'de argüman sayısı hatası ("too few / too many arguments") taşıyan dosya, T'ye göre en az yarıya iner: cat ve tree'de ayrı ayrı. TAHMİN: %80'den çok düşer (iç çağrıların hepsi çağrılanın kilitli prototipini görür; kalan yalnız işaretçi üstünden çağrı ve imzası bilinmeyen içe aktarılan işlev).
- **H2:** İ1'de geçen dosya (katı kip) T'den çok; cat ve tree'de ayrı ayrı en az +1. T'de geçip İ1'de geçmeyen dosya en çok 2 (her çıktıda). TAHMİN: artış küçük (T'nin geçen sayısının üstüne +1 … +10), çünkü argüman sayısı yalnız engellerden biri.
- **H3:** `-Wint-conversion` hatası taşıyan dosya İ1'de T'den çok değil (veri tipleri de işlendiği için azalabilir). TAHMİN: −%30 … +%5.
- **H4 (d):** parametre sayısı değişen işlev payı (T ↔ İ1, ortak birimler üstünde): TAHMİN %0–%10. Gerekçe: işleme, geçiş 1'in bulduğu sayıyı kilitler; tanımın sayısı ancak işlenemeyen ya da kilitlenince yeniden yorumlanan işlevde değişir. (Ana oturumun TAHMİNİ %10–%40'tı; benimki ondan düşük.) T ↔ İ2: TAHMİN %10–%40.
- **H5 (e, f):** dönüş tipi değişen işlev payı T ↔ İ1 %0–%15; gövdesi değişen işlev payı T ↔ İ1 %40–%90 (çağrı noktaları ve dönüş değerinin kullanımı değişir).
- **H6 (g):** İ1'in Ghidra süresi (analiz + geçiş 1 + işleme + geçiş 2) T'nin (analiz + geçiş 1) 1,2–1,8 katı (küçük ikilide analiz baskın). Süre hükmü değil, mertebe; yük altında.
- **H7 (hüküm 5, tanım):** tanım düzeyinde T'nin doğru payı %50–%80, fazla %5–%30, eksik %5–%30. İ1'in işlenen veritabanı sayısı yapım gereği T'ninkine eşit (betik içi denetim: işlenen her işlevde İ1 veritabanı = T prototipi; eşit değilse yazılır). İ2: T'den ±10 puan.
- **H8 (hüküm 5, çağrı noktası; karar kuralının ikinci yarısı için asıl sayı):** çağrı noktasında doğru pay İ1'de T'ninkinden en çok 5 puan düşük (yani "eksik + fazla" payı T'ninkinden 5 puandan çok kötü değil). TAHMİN yönü bilinmiyor: T'de çağıran kendi yazmaç kullanımından sayar (fazla eğilimli), İ1'de çağrılanın tanımı belirler.

## Karar kuralı (ana oturumun; burada yalnız sayı verilir)

İ1 argüman hatalı dosyayı ≥ %50 azaltıyor **ve** hüküm 5'teki doğruluk ölçümünde "eksik" + "fazla" payı tabanınkinden kötü değilse ürün paketi yazılır. Bu yoklama "kötü değil"i iki düzeyde verir (tanım, çağrı noktası); hükmü ana oturum verir. Büyük ikililere geçilmez (A-42; hüküm 1).

## Ölçülemezse

Bir kol Ghidra'da koşulamazsa ya da çözümleyici yoksa "ölçülemedi" ve nedeni yazılır; sayı uydurulmaz.
