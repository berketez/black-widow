# GK-AS0 — argüman sayısı tutarlılığı yoklaması: iki geçişli decompile (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKAS0.md`; koşullar `ORTAK_D1.md` §10 (30 Kasım eki); nedeni `gerikurma/ENGEL_SAYIMI.md`.
- Dal: `worktree-agent-a2972d2be7849c078`; açılış `98462fd7`, `git merge --ff-only 77045d01` → `77045d01` (11:05). `import karadul` → worktree (`…/agent-a2972d2be7849c078/karadul/__init__.py`).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS0/` (özet `ozet/`).
- Girdiler (salt okunur; S8 tabanının çalışma alanındaki `raw/` kopyalarından koşu köküne kopyalandı, sha256 `target_info.json` ile aynı): `debian/cat` `0d5a5dd5…1a71e`, `debian/tree` `62810aca…f00c0`. Taban çıktısı: `ANA/s8_taban_534e252b/<anahtar>/ws/workspaces/*/*/static/ghidra_output/decompiled/*.c` (ürün `534e252b`, Ghidra 12.1.2).
- Başlangıç 11:05; `uptime` 11:08 yük 4,39 / 4,97 / 5,82; disk kullanılan 796,6 GB, boş 170,7 GB.
- Sert son: 13:00.

## Kalemler

### Kalem 1 — ürünün Ghidra açılışı okundu; yoklama betiği (11:25)

Ürünün yolu (`karadul/ghidra/headless.py`, yalnız okundu): `_ensure_pyghidra_started` (JVM; yığın `analysis.ghidra_max_heap_mb`) → `pyghidra.open_program(analyze=False)` → `_run_auto_analysis` (Ghidra'nın öntanımlı çözümleyicileri; `ghidra_disabled_analyzers` boş; bekçi 600 / 15 sn; süre 7 200 sn) → GDT yok (`ghidra_data_type_archives` boş) → PDB yalnız `.pdb` varsa (ELF'te yok) → döküm adımları → decompile: iş parçacığı başına bir `DecompInterface`, `setOptions(DecompileOptions())` (öntanımlı seçenekler; programın seçeneklerinden okunmuyor), `decompileFunction(f, 30, ConsoleTaskMonitor)`, `getC()`; dosyaya başlık + C + çözümleme dökümü.

`scripts/arge/gerikurma/imza_isle_ghidra.py` (yeni): ürünün işlevlerini İÇE AKTARARAK aynı açılışı yapar (`_ensure_pyghidra_started`, `open_program(analyze=False)`, `GhidraHeadless._run_auto_analysis`, `GhidraHeadless._extract_functions`) ve aynı decompile çağrısını kullanır.

**Ürünle kalan seçenek farkları:**

1. Decompile tek `DecompInterface` ile adres sırasında, seri (ürün: 9 iş parçacığı, parça başına ayrı `DecompInterface`). Çıktı eşitliği T kolunda denetlenir.
2. Ürün decompile'dan önce dizgi, çağrı grafiği dökümlerini koşar (salt okur); bu betik koşmaz. Programı değiştiren bir adım olsaydı T eşitliği bozulurdu.
3. BSim, p-code dökümü, CFG, xref dökümü yok (decompile'dan sonra; çıktıyı etkilemez).
4. İ1'in işleme kuralı: thunk, dış işlev, dış yapıştırıcı blok (`EXTERNAL`, `.plt`, `__stub_helper`) ve imza kaynağı `DEFAULT` / `ANALYSIS` dışında olan işlev işlenmez (Ghidra'nın "Decompiler Parameter ID" çözümleyicisinin atladığı kümeyle aynı: `DecompilerParameterIdCmd.analyzeFunction` bayt kodundan okundu). Dönüş `ReturnCommitOption.COMMIT` (void dahil), veri tipleri işlenir, kaynak `ANALYSIS`. İşleme geçiş 1'in tamamı bittikten sonra tek işlemde yapılır; geçiş 1 = T.
5. İ2: "Decompiler Parameter ID" ELF'te öntanımda kapalı (Ghidra 12.1.2: yalnız 2 MB altı PE'de açık; `getDefaultEnablement` bayt kodundan okundu); bu kolda analizden önce açılır, seçenekleri öntanımlı (veri tipleri işlenir, void dönüş işlenmez, decompile süresi 60 sn).

`scripts/arge/gerikurma/imza_isle_yokla.py` (yeni): `taban` (T ↔ S8 tabanı), `olc` (clang zinciri), `islev` (işlev düzeyi farklar), `dogruluk` (kendi derlediğimiz tree). Yöntem betiğin başında yazılı.

### Kalem 1b — T kolu `debian/cat`, tabanla eşitlik (11:10–11:13)

- Ghidra koşusu (kuyruk `GKAS0 cat:T_I1`, 11:10, çıkış 0): `jvm` 1,5 sn, içe aktarma 1,4 sn, analiz 2,2 sn (`ok`), geçiş 1 1,0 sn, işleme 0,01 sn, geçiş 2 0,9 sn (yük altında; `uptime` 11:08 4,39 / 4,97 / 5,82).
- **T = taban: 296 / 296 işlevin C gövdesi S8 tabanının ham decompile dökümüyle (`ANA/s8_taban_534e252b/debian/coreutils/cat/ws/…/static/ghidra_output/decompiled/*.c`, başlık ve çözümleme dökümü atılarak) bayt bayt aynı;** yalnız tabanda 0, yalnız T'de 0, decompile hatası 0 (`ozet/taban_esitlik_cat.json`). Seri decompile ile ürünün paralel decompile'ı aynı gövdeyi veriyor.
- Kendi derlediğimiz tree hazırlandı (`GKAS0/tree_derleme/`: kaynak kopyası, `-O2 -g` nesneleri, `tree_simgeli`, `tree_simgesiz` (`/usr/bin/strip -o`), `tree_simgeli.dSYM`; çalıştırma izni kaldırıldı; hiçbiri çalıştırılmadı; derleme uyarısı 0).

### Kalem 2 — ön kayıt (11:15; commit `3556b384`, ölçümden önce)

`GK-AS0_on_kayit.md`: kollar, ölçüm zinciri, hüküm 5'in iki düzeyi, H1–H8 TAHMİN aralıkları. İ1'in `cat` ham verisi T ile aynı Ghidra oturumunda üretilmişti; ön kayıttan önce yalnız sayaçlarına bakıldı (ön kayıtta yazılı).

### Kalem 3–4 — Ghidra koşuları (11:14–11:16, kuyruk `GKAS0`, sırayla, hepsi çıkış 0)

`cat:I2`, `tree:T_I1`, `tree:I2`, `tree_kendi:T_I1`, `tree_kendi:I2`. T = taban `debian/tree`'de de: **250 / 250 gövde aynı** (`ozet/taban_esitlik_tum.json`). İ2'de "Decompiler Parameter ID" seçeneği programda var, önce kapalı, sonra açık; çözümleyici koştu (cat 3,25 sn, tree 3,69 sn; `analyzer_times`).

### Kalem 3–4 — clang zinciri ve işlev farkları (11:16–11:20)

İlk `olc` koşusu geçersizdi: betik GK-0 önsözünü `olcum/gk0_onsoz.h`'ye yazmış, `koku_olc` ise `olcum/<kol>/gk0_onsoz.h`'yi arıyordu: her dosyada tek hata "file not found" (`olcum_hatali_onsoz_yolu/`'na taşındı, silinmedi). Düzeltildi; betik artık önişlemci "dosya yok" hatasında durur. Yeniden koşu iki kez aynı sayıları verdi (önsöz küme özetleri aynı).

Ek sayaçlar ölçümden sonra eklendi (ön kayıtta yoktu, tanımları değiştirmez): önsözde yazılmayan çağrı çifti nedenleri, `eksik_bildirim_islev` taşıyan dosya, T'ye göre geriye giden / yeni geçen dosyalar (`dosya_fark`).

(sonuç tablosu "Sonuç" bölümünde)

### Kalem 5 — hüküm 5'in doğruluk ölçümü (kendi derlediğimiz tree; 11:17–11:21)

- Eşleme: simgeli ve simgesiz kopyanın `__TEXT,__text`'i bayt bayt aynı (sha256 `09eca7bf…`, adres `0x100000638`, 40 364 bayt; betik denetler). Gerçek: DWARF (`dsymutil` + `/usr/bin/dwarfdump --debug-info`), kod üreten (`low_pc`'li) 168 işlev; parametre sayısı soyut köken (`abstract_origin`) varsa ondan. Ghidra'nın 171 birim işlevinin 168'i DWARF'la eşleşti; DWARF'ta olup Ghidra'da birim olmayan 0.
- **Ölçümden sonra çıkan tanım sorunu (yazılır, gizlenmez):** 168'in 57'si derleyici üretimi (`*.cold.N`: sıcak / soğuk bölme; `OUTLINED_FUNCTION_N`: makine dışlayıcısı). Kaynakta karşılıkları yok; DWARF'taki parametre sayıları (hepsi 0) kaynak gerçeği değil (yazmaçtan girdi alıyorlar). Ana tablo bunları dışlar (111 kaynak işlevi); ön kayıttaki tanımla (168) sayılar da yanda. Kaynak işlevlerinin 111'i de dış bağlantılı (bu derlemede iç bağlantılı kaynak işlevi kod üretmiyor: hepsi satır içine alınmış).
- DWARF konumu "kullanılmayan parametre"yi ayırmadı (168 işlevin hepsinde her parametrenin konumu var); bu ayrım yapılamadı. Örnek "eksik": kaynakta `UNUSED(...)` ile işaretli parametreler: decompiler kullanılmayan parametreyi göremez.
- Çağrı noktası: gövdelerdeki doğrudan çağrılar (`ad(`; dizgi ve karakter sabitleri atlanır; işaretçi üstünden çağrı sayılmaz), çağrılan DWARF'ta kaynak işlevi ve varargs değil. Dışlanan: DWARF kaydı olmayan çağrılan (içe aktarılan işlevler) 654, derleyici üretimi çağrılan 160, işlev adı olmayan 23–24.
- Betik içi denetim: işlenen 171 işlevin hepsinde İ1'in veritabanı parametre sayısı = T'nin geçiş 1 prototipi (fark 0).

### Ek ölçümler (ön kayıtta YOK; ölçümden sonra eklendi, ana hükmü değiştirmez)

1. **Thunk birimi** (`olc --thunk-birimi`, `olcum_ek/`): ön kayıtlı zincir thunk gövdelerini birim yapmıyordu; `bildirim.py` projede tanımı olmayan adı `kaynak_yok` sayıp bildirmediği için içe aktarılan işlevlerin hepsi bildirimsiz kaldı (cat T'de 107 dosyanın 78'inde `eksik_bildirim_islev`). Ürün thunk'ları `import_thunks_partN.c` birimlerine yazıyor; ek ölçümde bütün thunk gövdeleri tek birimde (`src/thunks.c`, sayımın dışında; durumu ayrı). Geçen sayısı bu yüzden yükseliyor; kol farkının yönü aynı.
2. **İ1b** (`imza_isle_ghidra.py --kol I1b`): İ1'de cat'te 6 dosya geriye gitti. Neden: işlemeden sonra geçiş 2'de decompiler işlenmiş `undefined8` parametreleri yeniden tipliyor (Ghidra `undefined` tipli parametreyi tip-kilitli saymıyor); tanımın imzası (ör. `char *`) veritabanındakinden (`undefined8`) farklı → `bildirim.py` "çelişki" deyip bildirimi yazmıyor → çağıran "undeclared function". İşlenen imza ↔ geçiş 2 tanımı: cat 106'nın 97'si aynı, 9'unda yalnız parametre tipi, 1'inde dönüş tipi farklı; tree 118'in 104'ü aynı, 12 + 2 farklı. İ1b geçiş 2'nin prototiplerini bir kez daha işler, geçiş 3'ü ölçer. Parametre sayıları T ile aynı kalır (3 / 3 ikilide fark 0).
3. Belirlenimcilik (ayrı Ghidra oturumu): İ1b koşusunun geçiş 1 ve geçiş 2'si, T_I1 koşusununkiyle cat 296 / 296, tree 250 / 250, kendi tree 229 / 229 aynı.

## Sonuç

**İlk satır: argüman sayısı hatası ("too few / too many arguments") taşıyan dosya T → İ1 → İ2: cat 22 → 1 → 1 / 107, tree 13 → 1 → 1 / 119; geçen dosya (katı kip) T → İ1 → İ2: cat 17 → 16 → 25, tree 10 → 12 → 12.** Ek kol İ1b (ikinci işleme): argüman hatalı 1 / 1, geçen cat 25, tree 12, geriye giden 0.

### Hüküm 4 (a)–(c) — dosya düzeyi (ön kayıtlı zincir: işlev başına dosya, thunk'lar birim değil)

| | cat T | cat İ1 | cat İ2 | cat İ1b (ek) | tree T | tree İ1 | tree İ2 | tree İ1b (ek) |
|---|---|---|---|---|---|---|---|---|
| dosya | 107 | 107 | 107 | 107 | 119 | 119 | 119 | 119 |
| (a) argüman sayısı hatalı dosya (hata) | 22 (39) | **1** (1) | **1** (1) | 1 (1) | 13 (18) | **1** (1) | **1** (1) | 1 (1) |
| yalnız argüman sayısına takılan dosya | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| (b) geçen (katı kip) | 17 | **16** | **25** | 25 | 10 | **12** | **12** | 12 |
| T'de geçip kolda geçmeyen | — | 6 | 0 | 0 | — | 0 | 0 | 0 |
| T'de geçmeyip kolda geçen | — | 5 | 8 | 8 | — | 2 | 2 | 2 |
| (c) `-Wint-conversion` hatalı dosya | 47 | 40 | 42 | 40 | 48 | 43 | 41 | 43 |
| hata toplamı (katı) | 601 | 555 | 539 | 512 | 1 501 | 1 358 | 1 414 | 1 330 |
| `eksik_bildirim_islev` taşıyan dosya | 78 | 87 | 78 | 78 | 96 | 96 | 99 | 96 |
| önsözde "çelişki" yüzünden yazılmayan çağrı çifti | 0 | 34 | 81 | 22 | 0 | 28 | 120 | 0 |

Kalan tek argüman sayısı hatası: cat'te parametresi bulunamamış (`void`) bir sarmalayıcının içinde içe aktarılan `aligned_alloc`'a 0 argümanla çağrı (sarmalayıcının tanımı "eksik"); tree'de veri işaretçisi üstünden çağrı (`(*DAT_…)(…)`). İkisi de üç kolda aynı.

**Ek ölçüm (thunk birimi; ön kayıtta yok):** geçen T → İ1 → İ2 → İ1b: cat 34 → 35 → 42 → **44**, tree 15 → 18 → 18 → 18; argüman hatalı dosya cat 22 → 1 → 1 → 1, tree 13 → 1 → 1 → 1; `-Wint-conversion` cat 38 → 30 → 31 → 30, tree 44 → 39 → 37 → 39; geriye giden İ1 / İ2 / İ1b: cat 6 / 1 / 0, tree 0 / 0 / 0 (`ozet/olcum_ek_*.json`, `ozet/dosya_fark_ek_tum.json`).

### Hüküm 4 (d)–(f) — işlev düzeyi (ortak birimler; `ozet/islev_tum.json`)

| | cat T↔İ1 | cat T↔İ2 | cat T↔İ1b | tree T↔İ1 | tree T↔İ2 | tree T↔İ1b |
|---|---|---|---|---|---|---|
| ortak işlev | 107 | 107 | 107 | 119 | 119 | 119 |
| (d) parametre sayısı değişen | **0** | **14** (12 artan, 2 azalan; %13,1) | 0 | **0** | **0** | 0 |
| (e) dönüş tipi değişen | 1 | 5 | 1 | 2 | 2 | 2 |
| (f) gövdesi değişen | 47 (%43,9) | 49 | 49 | 39 (%32,8) | 34 | 39 |
| (f) tanımlayıcı kümesi değişen (ad haritasına etki adayı) | 47 | 49 | 49 | 36 | 31 | 36 |

İ1'de parametre sayısı hiçbir işlevde değişmiyor: işleme, geçiş 1'in bulduğu sayıyı kilitliyor; değişen yalnız çağrı noktalarının argüman sayısı (çağıran artık çağrılanın kilitli prototipini görüyor). İ2'nin sayıları cat'te 14 işlevde T'den farklı (Ghidra'nın çözümleyicisi çağrı grafiğini aşağıdan yukarı yürüyor ve kendi kipinde decompile ediyor).

### Hüküm 4 (g) — Ghidra süresi (sn; yük altında, süre hükmü değil, mertebe; JVM ve içe aktarma hariç)

| | T (analiz + geçiş 1) | İ1 (+ işleme + geçiş 2) | İ2 (analiz [Param ID dahil] + geçiş) | İ1b (ayrı oturum: analiz + 3 geçiş + 2 işleme) |
|---|---|---|---|---|
| cat | 2,25 + 1,01 = 3,26 | 4,21 (**1,29×**) | 5,95 [3,25] + 1,05 = 7,00 (**2,15×**) | 6,04 (aynı oturumun T'si 3,98 → 1,52×) |
| tree | 3,89 + 2,32 = 6,21 | 8,55 (**1,38×**) | 6,86 [3,69] + 2,17 = 9,03 (**1,45×**) | 11,43 (aynı oturumun T'si 6,97 → 1,64×) |
| kendi tree | 3,06 + 1,65 = 4,70 | 6,30 (1,34×) | 5,90 + 1,47 = 7,36 (1,57×) | 7,16 (aynı oturumun T'si 4,29 → 1,67×) |

`uptime`: 11:10 yük 3,88–4,12; 11:14–11:16 3,90–5,22; 11:23 6,84. Küçük ikilide analiz baskın; decompile'ın baskın olduğu büyük ikilide İ1 her ek geçiş için decompile süresi kadar ekler (TAHMİN: 1,5–2× / İ1b 2–3×; ölçülmedi).

### Hüküm 5 — doğruluk (kendi derlediğimiz tree; `ozet/dogruluk_tree_kendi.json`)

**Tanım düzeyi** (decompiler'ın işlev için bulduğu parametre sayısı ↔ kaynak):

| | doğru | fazla | eksik | ölçülen |
|---|---|---|---|---|
| T (geçiş 1 prototipi) | 86 (%77,5) | 3 (%2,7) | 22 (%19,8) | 111 kaynak işlevi |
| İ1 (işlenen veritabanı imzası = geçiş 2 prototipi) | 86 | 3 | 22 | 111 |
| İ2 (veritabanı = geçiş prototipi) | 85 | 4 | 22 | 111 |
| İ1b (ek) | 86 | 3 | 22 | 111 |
| ön kayıttaki tanımla (derleyici üretimi dahil, 168): T / İ1 / İ2 | 125 / 125 / 122 | 21 / 21 / 24 | 22 / 22 / 22 | 168 |

İ1'in işlediği sayı yapım gereği T'ninkidir: yanlış imza (25 / 111 = %22,5) olduğu gibi veritabanına işleniyor. Tanım düzeyinde ne iyileşme ne kötüleşme var.

**Çağrı noktası düzeyi** (gövdedeki doğrudan çağrının argüman sayısı ↔ çağrılanın kaynak parametre sayısı; "hata çağıranlara yayılır mı"):

| | doğru | fazla | eksik | ölçülen |
|---|---|---|---|---|
| T | 233 (%89,6) | 2 (%0,8) | 25 (%9,6) | 260 |
| İ1 | **244 (%93,8)** | 7 (%2,7) | 9 (%3,5) | 260 |
| İ2 | 244 | 7 | 9 | 260 |
| İ1b (ek) | 244 | 7 | 9 | 260 |
| derleyici üretimi çağrılan dahil (420): T / İ1 / İ2 | 374 / 376 / 374 | 21 / 35 / 37 | 25 / 9 / 9 | 420 |

Hizalı karşılaştırma (aynı çağıran, aynı çağrılan, aynı sıra; 260 / 260 çağrı iki kolda da var): T'de doğru olup İ1'de yanlışa dönen **14** (%5,4; çağrılanın yanlış tanımı çağırana yayıldı), T'de yanlış olup İ1'de doğruya dönen **25**, yanlıştan başka yanlışa 0. İ2 ve İ1b aynı (14 / 25 / 0).

**Karar kuralı için sayılar (hükmü ana oturum verir):** (1) argüman hatalı dosya azalması cat %95,5, tree %92,3 (eşik ≥ %50). (2) "eksik + fazla" payı: tanım düzeyinde İ1 = T (%22,5 = %22,5; derleyici üretimi dahil %25,6 = %25,6); çağrı noktasında T %10,4 → İ1 %6,2 (derleyici üretimi dahil %11,0 → %10,5). Yayılma ölçüldü: 14 / 260 çağrı noktası yeni yanlış, 25 / 260 yeni doğru.

### Ön kayıt hipotezleri

- **H1: TUTTU, 2 / 2** (cat −%95,5, tree −%92,3; TAHMİN ">%80 düşer" de tuttu).
- **H2: TUTMADI, 1 / 2.** tree 10 → 12, geriye giden 0 (tuttu); cat 17 → 16, geriye giden 6 (eşik 2) → tutmadı. Neden yukarıda (Ek 2): işlenen `undefined8` tipleri geçiş 2'de yeniden tipleniyor, `bildirim.py` "çelişki" diyor. İ1b bunu kaldırdı (cat 25, geriye giden 0), ama İ1b ön kayıtta yok.
- **H3: TUTTU, 2 / 2** (`-Wint-conversion` cat 47 → 40, −%14,9; tree 48 → 43, −%10,4; aralık −%30 … +%5).
- **H4:** T ↔ İ1 parametre sayısı değişen 0 / 107, 0 / 119 (TAHMİN %0–%10): **TUTTU**. T ↔ İ2 (TAHMİN %10–%40): cat %13,1 tuttu, tree %0 tutmadı → 1 / 2. Ana oturumun TAHMİNİ (%10–%40, T ↔ İ1) tutmadı: İ1 sayıyı değiştirmiyor.
- **H5:** dönüş tipi T ↔ İ1 cat %0,9, tree %1,7 (TAHMİN %0–%15): tuttu. Gövde T ↔ İ1 cat %43,9 tuttu, tree %32,8 tutmadı (TAHMİN %40–%90) → 1 / 2.
- **H6: TUTTU** (İ1 / T: cat 1,29×, tree 1,38×; aralık 1,2–1,8; yük altında). Ana oturumun TAHMİNİ (1,5–2,5×) küçük ikilide tutmadı (analiz baskın).
- **H7:** T doğru %77,5 (aralık %50–%80) tuttu; fazla %2,7 (aralık %5–%30) tutmadı (beklenenden az fazla); eksik %19,8 tuttu. Ön kayıttaki tanımla (168): %74,4 / %12,5 / %13,1, üçü de aralıkta. İ1 veritabanı = T: 171 / 171 tuttu. İ2 T'den ±10 puan: %76,6 tuttu.
- **H8: TUTTU** (çağrı noktası doğru İ1 %93,8 ≥ T %89,6 − 5; derleyici üretimi dahil %89,5 ≥ %89,0 − 5).

### Ürünle kalan seçenek farkları

Kalem 1'deki liste (seri decompile; dizgi / çağrı grafiği dökümü koşulmadı; İ1'in işleme kuralı; İ2'nin öntanımlı çözümleyici seçenekleri). T'nin tabanla bayt eşitliği (cat 296 / 296, tree 250 / 250) bu farkların T gövdesine etkisinin 0 olduğunu gösteriyor. Ölçüm zinciri ürünün yeniden kurma adımlarını (ad, yorum, gruplama, `types.h`) koşmuyor: geçen sayıları GK-C / GK-C2'nin ürün çıktısı sayılarıyla karşılaştırılamaz.

### Görülen yan etkiler

- **Ad:** işlev adları değişmez (işleme ad yazmaz). Yerel değişken ve parametre gövde adlarının kümesi İ1'de cat 47, tree 36 işlevde değişti (tipe bağlı Ghidra adları: `uVar1` → `iVar1` gibi). Ürünün ad hattı bu adların üstüne kuruluyor: S8'de ad ölçümüne etkisi ölçülmedi.
- **Tip:** işlenen parametre tipleri geçiş 2'de yeniden tipleniyor (cat 10 / 106, tree 14 / 118 işlevde veritabanı ≠ tanım). Önsöz kipinde bu "çelişki"ye ve bildirimsiz çağrıya dönüşüyor (İ1 cat'te 6 dosya geriye).
- **Gövde:** İ1'de cat %43,9, tree %32,8 işlevin gövdesi değişti (çağrı argümanları, dönüş değerinin kullanımı, tip dönüşümleri). İ2 cat'te 14 işlevin parametre sayısını değiştirdi.
- **Yayılma:** çağrı noktalarının %5,4'ü (14 / 260) çağrılanın yanlış tanımını aldığı için yanlışa döndü; %9,6'sı (25 / 260) doğruya döndü.

### Öneri (ürüne nasıl bağlanır; karar ana oturumun)

1. **Yer:** `karadul/ghidra/headless.py` `_analyze_pyghidra` (ÖL-3 / HZ-4a zinciri). Otomatik analizden SONRA, `functions.json` dökümünden ve var olan decompile adımından ÖNCE bir "imza geçişi": bütün işlevleri decompile et (dosya yazmadan, yalnız prototip), uygun işlevlerin imzasını tek işlemde `HighFunctionDBUtil.commitParamsToDatabase(hf, True, COMMIT, ANALYSIS)` ile işle (kural: thunk / dış / yapıştırıcı blok / imza kaynağı `DEFAULT`-`ANALYSIS` dışı atlanır). Sonra var olan adımlar değişmeden koşar: `functions.json` ve `decompiled/*.c` aynı veritabanı durumundan gelir. Bayrak `karadul/config.py`'de (A-19 yaması; öntanım kapalı).
2. **İki geçiş (İ1b) öner:** tek işleme (İ1) önsöz kipinde tip "çelişki"si doğuruyor (cat'te 6 dosya geriye). İkinci işleme cat'te geriye gidişi 0'a, tree'de çelişkiyi 0'a indirdi; parametre sayısı ve çağrı noktası doğruluğu aynı. Bedeli bir decompile geçişi daha.
3. **Seçenek İ2 (Ghidra'nın çözümleyicisi):** kod olarak en ucuzu (`_disable_analyzers`'ın tersi: bir çözümleyiciyi analizden önce açmak), argüman hatasında İ1 ile aynı, geçen dosyada cat'te İ1'den iyi (25), ama tanım düzeyinde T'den 1 işlev daha kötü, cat'te 14 işlevin parametre sayısını değiştiriyor ve önsözde en çok çelişkiyi (cat 81, tree 120) üretiyor; ek analiz süresi cat 3,3 sn, tree 3,7 sn (çözümleyici kendi süre sınırıyla, öntanım 60 sn / işlev).
4. **Önce:** A-42'nin küçük sınaması H1'de tuttu; büyük koşu KOŞULMADI. Sonraki adım (ana oturumun kararı): S8'in 8 çıktısında İ1b'nin ürün kipinde (GK-C2 K2 zinciri) ölçümü + büyük ikilide süre ve bellek (bütün `HighFunction`'ları bellekte tutmak Ollama ölçeğinde ölçülmedi; parça başına işleme seçeneği o zaman tartılır). Doğruluk ELF / GCC derlemesinde ölçülmedi (yalnız Mach-O / clang `-O2` tree); debian tree'nin `dbgsym` paketi `~/karadul_olcum/downloads/debian13/`'te duruyor (bu pakette kullanılmadı).

### Kalan ve doğrulanmayan

- Doğruluk yalnız kendi derlediğimiz Mach-O / clang `-O2` tree'de (111 kaynak işlevi, 260 çağrı noktası). Debian ikililerinde (ELF / GCC) doğruluk ölçülmedi.
- "Kullanılmayan parametre" ayrımı yapılamadı (DWARF konumu ayırmadı); "eksik"in bir kısmı kaynakta `UNUSED` parametre.
- İçe aktarılan işlevlere yapılan çağrıların (654) argüman sayısı doğruluğu ölçülmedi (gerçek SDK başlığından gelirdi).
- Derleyici üretimi işlevlerin (57) dışlanması ölçümden sonra karar verildi; iki sayı da yazıldı.
- Ek ölçümler (thunk birimi, İ1b) ön kayıtta yok.
- Süreler yük altında; büyük ikilide ölçülmedi.

### Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKAS0/`: 63 MB (`du -sh`, 11:24). Özet `ozet/` (taban eşitliği, ölçüm, dosya farkı, işlev farkı, doğruluk JSON'ları, kuyruk kaydı, Ghidra koşu günlükleri). Ara ürün: `ham/` (Ghidra ham JSON; üçüncü taraf gövdesi), `proje*/`, `olcum*/`, `gp/` (Ghidra projeleri), `tree_derleme/`, `girdi/` (ikili kopyaları). Depoya yalnız sayılar girdi.

## PAKET BİTTİ
