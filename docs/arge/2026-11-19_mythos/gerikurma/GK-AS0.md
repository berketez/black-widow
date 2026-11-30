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

(sonraki kalemler aşağıya eklenir)
