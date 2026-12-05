# S-1 ön kayıt — `__stack_chk_fail`'e decompile'dan önce belgeli dönmez `void (void)` imza (bayrak `analysis.stack_chk_imzasi`)

Ölçümden ÖNCE yazıldı (5 Aralık 23:0x). Taban: main `a2bdba99`; S8 tabanı `ANA/s8_taban_46847c4f` (bayrak kapalı). Tutmayan beklenti silinmez; eşik sonradan değişmez.

## 0. Keşif (hüküm 1; kod değişmeden, ön kayıttan önce yapıldı — KEŞİF etiketli)

Komutlar: `stack_chk_olc.py kalip --kol taban=<T>`, `urun_onsoz_olc.py olc --kol K4P|K5P --hedef urun --s8-taban <T>` (22:17–22:2x; yük ≈ 4), `stack_chk_olc.py tek`. Özetler `S1/ozet/{kalip,tek}_taban.json`.

- Ölçüm kolu, bugünkü taban: **K4P 1 945, K5P 2 869** (ana oturumun sayılarıyla aynı).
- Ham decompile'da `__stack_chk_fail` çağrı deyimi (satırı adla başlayan): **ELF 1 179, argümanlı 1 166** (argümansız 13); **Mach-O (mac/tmux) 213, argümanlı 54** (argümansız 159). Toplam 1 392 / argümanlı 1 220 (GK-AS1'in K0 sayısıyla aynı). Ürün kodunda (`out/src`) aynı sayılar.
- ELF kalıpları (G = `__stack_chk_guard` / `___stack_chk_guard`, L = yerel, V = başka): `(&G,0,L - G)` 654, `(V,&G,0,L - G)` 392, `(&G,0,V)` 41, `(V,V,V)` 18, `(L - G,&G,0)` 17, `()` 13, `(&G,V,0,L - G)` 12, öbürleri ≤ 5. Mach-O: `(V)` 48, üç argümanlı 4, dört ve altı argümanlı 1'er.
- Taslakların üst verisi (döküm `ghidra_functions.json`): ELF `cat`'te üç thunk, `return_type` `undefined`, `calling_convention` `unknown`, `source` `DEFAULT`, parametre 0. Mach-O `tmux`'ta tek thunk, aynı tip bilgisi ama `source` `IMPORTED`. Çağrı yerinde "WARNING: Subroutine does not return" var (dönmez işareti analizden sonra zaten konmuş: Ghidra'nın listesi).
- Hata satırı (`too many arguments` + satırda `__stack_chk_fail(`): K4P ve K5P'de 1 197'şer.
- **Bütün hataları bu olan dosya: K4P 56, K5P 167; ilk hatası bu olan: K4P 65, K5P 179** (GK-KT2'nin K4 / K5 kolunda 45 / 129 ve 53 / 142'ydi; taban ve kol farklı: K4P / K5P = P-code işleç başlığı + ürün hedefi). Bu sayılar kazanç ÜST sınırı değil, kaba göstergedir: bütün hataları bu olan dosya, çağrı temizlenince geçmeli; ilk hatası bu olanın başka hatası da olabilir.

## 1. Hipotez (önceki ajanın okuması, burada sınanıyor)

H: "Ghidra çağrılanın imzasını bilmediği için dönüşten önce canlı yazmaçları argüman yazıyor; imza `void (void)` (kaynak `IMPORTED`) konunca çağrı metni `__stack_chk_fail();` olur." Sınama: dar kapı açık ↔ kapalı, aynı ürün, aynı ikili; ölçüt çağrı deyimlerindeki argüman sayısı.

## 2. Beklentiler (sayılar ölçümden önce)

| # | Beklenti | Ölçüt |
|---|---|---|
| B1 | **Küçük sınama (`cat`, `tree`):** argümanlı çağrı deyimi → 0 (iki ikilinin taban sayısı `kalip_taban.json`'da). Tutmazsa (kalan > %5) DUR, bulgu yazılır | `kalip` |
| B2 | Dar kapının raporu: ELF'te eşleşen dış işlev 1, uygulanan 1, `kaynak_yuksek` 0, `tip_yok` 0, hata 0; dönmez işareti analizden önce konur (`donmez_konan` 1; ÖNCE işaretli değil). Mach-O'da TAHMİN: uygulanan 1 (GK-AS1 E+T'de tablo kolu "kaynağı yüksek 0" verdi; analiz sonrası `IMPORTED` kaynağı analizden sonra geliyor olmalı) | kapı raporu |
| B3 | S8 argümanlı çağrı: ELF 1 166 → **0**; Mach-O 54 → **0 … 54** (TAHMİN: 0; tutmazsa nedeni yazılır) | `kalip` |
| B4 | **Ürünün kendi çıktısı (geri kurma adımı yeniden oynatması, ürünün komutları):** `onsoz` 1 945 → **1 990 … 2 010**; `donusum` 2 869 → **3 020 … 3 040** (TAHMİN; alt uç = bütün hataları bu olan dosyanın %80'i, üst uç = %100 + birkaç). Ölçüm kolu K4P / K5P aynı sayılar (kol ↔ ürün farkı 0) | `urun`, `kiyas` |
| B5 | Düşen dosya **0** (her düşen incelenir) | `kiyas` |
| B6 | `__stack_chk_fail` dışında decompile metni: işlev kümesi ve boy değişen 0; metni başka satırda değişen işlev **0 … 30** (TAHMİN; GK-AS1 E+T gövde değişen 0'dı; ama argüman yazmacının canlılığı değişince yerel değişken adları / numaraları kayabilir). Başka satırı değişen her işlevin sınıfı sayılır | `metin` |
| B7 | Ad hattı (`ad_bagi_olc.py islev_adi`, `yapisal`): değişen işlev adı **0**; yeni kanal ateşlemesi 0; doğru → yanlış 0 (B6 sıfır değilse yerel ad bağı kayabilir: sayılır) | `ad_bagi_olc.py` |
| B8 | Bayrak kapalı: ürün çıktısı tabanla gürültü maskesi dışında bayt eşit (`cat`, `tree` gerçek koşu); `ghidra_imza_isleme.json` iki kolda da YOK | `baglama_olc.py agac`, `kalip` |
| B9 | Süre: kapının kendisi ikili başına < 0,5 sn (yük altında) | kapı raporu `sure_sn` |
| B10 | Aynı kalıbı taşıyan başka dönmez içe aktarım (öneri sayımı): TAHMİN az (`abort`, `exit`, `__assert_fail` tip bilgisi Ghidra'da var) | yalnız sayı |

## 3. K2 (öykünme) koşulmuyor — gerekçe

Dönmez çağrının argümanı gözlenmez: çağrıdan sonra işlev dönmez, argüman yazmaçlarının değeri hiçbir gözlenebilir çıktıya ulaşmaz. Çağrıdan sonraki akışın değiştiği işlev çıkarsa (B6) sayısı ana oturuma verilir (K2 örneklemi ona göre).

## 4. Mutant listesi (≥ 8; `scripts/measurement/mutation_specs_s1.json`)

1. Bayrak kapısı: `== "acik"` → başka değer (kapı hiç açılmaz).
2. Bayrak öntanımı: `"kapali") == "acik"` → `"acik") != "x"` (alan yokken açılır).
3. Tek ad sınırı: `kayit.ad != STACK_CHK_ADI` koşulu düşer (bütün tablo uygulanır).
4. Ad sabiti: `"__stack_chk_fail"` → `"__stack_chk_failx"`.
5. Dönmez işareti: dar kapıda `donmez` sayımı / `setNoReturn` düşer.
6. İmzanın tablodan okunması: kayıt yerine sabit (`T.ara` atlanır, ad doğrudan karşılaştırılır).
7. Kaynak önceliği: `isHigherPriorityThan(SourceType.ANALYSIS)` → `IMPORTED` ile karşılaştırma.
8. İki bayrağın birlikteliği: tablo açıkken dar kapı da uygular (`if imza_tablosu_acik:` dalı tersine).
9. Rapor yeri: `STACK_CHK_RAPORU` → `imza_isleme.json` (c_namer tuzağı).
10. Biçim: `T.bicim_oku` yerine `None` (Mach-O'da `___stack_chk_fail` eşleşmez).
