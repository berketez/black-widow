# GK-TK2 — prototipsiz `code`, işlev adresinin `code *` yuvasına yazımı — derlenebilirlik ve davranış (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK2.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki ve güncellemeleri), `ORTAK_D0.md`.
- Dal: `worktree-agent-a0b19ddd3e3a96bb9`; taban: `82595172`'den `git merge --ff-only b0a5d66c` (09:01, hızlı ileri sarma temiz). `import karadul` worktree'yi gösteriyor (`…/agent-a0b19ddd3e3a96bb9/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK2/` (özet `ozet/`).
- Girdiler (salt okunur): S8 ürün tabanı `ANA/s8_taban_82595172/` (`BITTI` var); K2 çiftleri için GK-E2'nin girdileri (`ANA/s8_taban_534e252b/`, `GKD/ana_dogrulama_gkd3/`, `GKD/gke2_aday/`); GK-A kapısının tabanı `ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json` (değiştirilmez).
- Başlangıç 09:01; `uptime` 09:04 yük 12,29 / 15,05 / 14,81; disk kullanılan 685,7 GB, boş 280,6 GB.
- Sert son: 2026-12-02 11:30.
- A-46: yalnız P-code yorumlama; hiçbir hedef ikili işlemcide çalıştırılmaz. K2 damga yazmaz (A-47).

## Kalemler

### Sıra 1 — sayımlar ve standardın yeri (09:04–09:12; ürün kodu değişmedi)

- `code_tipi_olc.py say` (GK-TK'nin aracı, girdi `ANA/s8_taban_82595172`; `ozet/say_s8_82595172.json`): GK-TK'nin sayısıyla aynı — `code` taşıyan dosya 412 / 7 127; `(code *)` 807, `(code **)` 490, `code *` bildirimi 228; **çıplak `(code)C` 1 geçiş / 1 dosya** (debian/sort `src/subsystem_concurrency/FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`).
- `code_tipi_olc.py cagri_say` (yeni; metin sayımı, tip bilgisi yok; `ozet/cagri_say_s8.json`): `code` üzerinden çağrı **871** (343 dosya): `(*(code *)X)(…)` 349, `(**(code **)X)(…)` 234, `code *` değişkenle `(*v)(…)` 288. **Argümanlı çağrı 622** (251 dosya; toplam 1 547 argüman). Bunlar `typedef void code(void);` ile "too many arguments" hatası verir (GK-TK'nin hata sayımı 322 hata / 143 dosya: dosya başına saklanan ilk 400 hata ve derleyicinin aynı ifadede tek tanı vermesi yüzünden metin sayımından küçük).
- Yükseltme sınıfı (`float` / dar tamsayı argümanlı `code` çağrısı) metinden güvenilir sayılamaz (argümanın tipi bildirime bağlı): derleyicinin sözdizim ağacından (prototipsiz kolun ürün kipi zinciriyle; `-Xclang -ast-dump=json`, yalnız `-fsyntax-only`) Sıra 6'dan sonra sayılır.
- **Standardın yeri** (`c_project_builder.py`): `-std=c11` dört üretim noktasında yazılıyor, **tek yerde değil**: (1) `_compile_flags()` (satır 362; Makefile `CFLAGS` ve `compile_commands.json` buradan), (2) CMake `set(CMAKE_C_STANDARD 11)` (uzantı kapatılmadığı için CMake bunu `-std=gnu11` yapar; yine C23 öncesi), (3) `.vscode` `cStandard: "c11"` (iki dosya), (4) `.clangd` `- -std=c11`. Hepsi C23 öncesi: `()` prototipsiz kalır. Bu paketin dosya listesi `c_project_builder.py`'de yalnız `code` satırına izin veriyor → standart tek yere toplanmadı; dört nokta testle sabitlenecek (Sıra 3). Ölçüm araçları da `-std=c11` (`derlenebilirlik.TEMEL_BAYRAKLAR`, `gk_derlenebilirlik.TEMEL_BAYRAKLAR` / `NESNE_BAYRAKLARI`, `k1_olc`, K2 derlemesi).
- Yan bulgu: `c_project_builder._declared_names()` işlev tipi typedef'ini tanımıyor: `typedef void    code(void);`'dan son tanımlayıcıyı (`void`) alıyor (GK-TK'nin `onsoz_olc` bulgusunun ürün tarafındaki eşi; `predeclared` / `ghidra_words` kümesi `repair_types_header`'a gidiyor). Prototipsiz satırda (`code()`) son tanımlayıcı yine `code`. Dosyanın o kısmı bu paketin değil; yeniden oynatmada (Sıra 6) `types.h` farkı yalnız `code` satırı olmalı.
- `onsoz_olc.onsoz_kipi_tipleri()` (GK-TK'nin yaması main'de) `code()`'u da tanıyor (kalıp `\([^()]*\)` boş listeyi kapsıyor): değişiklik gerekmedi; `test_gk_c_bildirim.py::test_onsoz_kipi_tipleri` yeni satırla geçti.

### Sıra 2 — ön kayıt (commit `f127aad6`, ölçümden ve kod değişikliğinden önce)

`GK-TK2_on_kayit.md`: bilinenler, yöntem, P1–P7, durma koşulları.

### Sıra 3 — ürün satırı (commit `4d6b7769`)

- `c_project_builder.py` `GHIDRA_TYPEDEF_LINES`: `typedef void    code(void);` → `typedef void    code();` + dayanak yorumu (Python yorumu; üretilen başlıkta yalnız o satır değişir).
- `tests/test_gk_b_types_h.py`: `_CODE_SATIRI` ve `_CODE_SINAMASI` güncellendi (üç argümanlı dolaylı çağrı eklendi; `_Static_assert` `void (*)()` ile); `test_uretilen_types_h_code_islev_tipi_derleyiciyle` sağlaması iki eski tanımla (`(*code)(void)`: iki `_Static_assert` düşer; `code(void)`: "too many arguments"). **+2 test:** `test_prototipsiz_code_c23_oncesi_standarda_bagli` (aynı dosya `-std=c23`'te "too many arguments" — standardın neden sabit kalması gerektiğinin sağlaması), `test_derleme_standardi_dort_noktada_c11` (`_compile_flags`, Makefile, `compile_commands.json`, CMake `C_STANDARD 11`, iki `.vscode` dosyası, `.clangd`; hiçbirinde `c2x` / `c23` / `gnu23` yok).
- Not: bu commit'te `test_gk0_onsozu_code_derleyiciyle` kırmızıydı (sınama metni argümanlı çağrı içeriyor, önsöz satırı bir sonraki commit'te değişti); `f4a8ef56`'da yeşil.

### Sıra 4 — GK-0 önsözü satırı (commit `f4a8ef56`)

- `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` `ONSOZ_METNI`: `typedef void code(void);` → `typedef void code();`; iki metin bayt bayt aynı. `test_gk0_onsozu_code_islev_tipi_ve_iki_arac_ayni` yeni satırla.
- `test_gk_b_types_h`, `test_gk_derlenebilirlik`, `test_gk_c_bildirim`, `test_gk_c2_tip_kumesi`: 141 geçti / 2 atlandı.

### Sıra 5 — `islev_adresi.py` (commit `c5acbd59`)

- Yeni `karadul/reconstruction/gerikurma/islev_adresi.py`: `islev_adreslerini_donustur(metin, islev_adlari) -> Sonuc(metin, donusumler)`; saf işlev (dosya okumaz / yazmaz), ürünün hiçbir yerinden çağrılmaz. Beş dal: `dolayli_yuva` (`*(code **)E = ad;`, `E` tek ayraç grubu ya da tanımlayıcı), `dolayli_degisken` (`*v = ad;`, `v` birimde yalnız `code **`), `degisken` (`v = ad;`, `v` birimde yalnız `code *`), `ilk_deger` (`code *v = ad;`), `parametre` (birimde görünen prototipte `code *` konumu). Sağ taraf yalnız `ad` ya da `&ad` (ad projenin işlev kümesinde, birimde gölgelenmemiş). Yorum / dizgi içi eşleşmez; çıktı girdiden yalnız eklenen `(code *)` ile ayrılır; tekrar uygulama değiştirmez.
- `tests/test_gk_tk2_islev_adresi.py` **26 test** (beş dalın her biri olumlu; 13 olumsuz satır + iki tipli ad, gölge, prototip dışı konum / `sizeof`, belirsiz prototip, boş küme / saflık, tekrar uygulama; derleyiciyle: aynı birim önce 5 öntanımlı hata — beşi de "incompatible function pointer", `-w` ile —, dönüşümden sonra 0).
- `code_tipi_olc.py donustur` (T2 ağacı; işlev kümesi projenin `.c` dosyalarındaki `// Function:` başlıkları; `ozet/donustur_T2.json`): S8'de **60 dosya / 168 dönüşüm** (`degisken` 86, `dolayli_yuva` 82; `ilk_deger` / `dolayli_degisken` / `parametre` 0). Sağlama: `grep` ile `*(code **)… = <ad>;` biçiminde 82 satır (81 `FUN_…` + `Action_follow`) = `dolayli_yuva` 82. Çıktı başına: sort 2 / 3, sqlite3 3 / 9, htop 3 / 66, debian/tmux 11 / 18, zstd 21 / 39, mac/tmux 20 / 33 (dosya / dönüşüm); cat ve tree 0.

### Sıra 6 — S8 T0 / T1 / T2 (sürüyor)

- Yeniden oynatma (Ghidra'sız; `oynat --klon`): T0 (worktree'nin `b0a5d66c` kodu, ürün satırı değişmeden önce, 09:06) 8 / 8 çıktıda `types.h` tabanınkinden yalnız satır 72'de ayrılıyor (`(*code)(void)` → `code(void)`; cat sha256 `1f9037c94d4d5bca…` = GK-TK'nin "sonra"sı); T1 (bu dalın kodu, 09:09) 8 / 8 yalnız satır 72 (`code()`). **Küçük sınama tuttu.** (`ozet/oynat_T0.json`, `ozet/oynat_T1.json`.)
- Derleme (`derlen --kol K2 --is 1`; yük altında): **T0 = 1 698** (09:09:30–09:14:03; yük 5,6 → 17,5) — GK-TK'nin sayısıyla çıktı çıktı aynı (cat 41, sort 93, tree 19, sqlite3 80, htop 140, debian/tmux 415, zstd 350, mac/tmux 560). **T1 = 1 747** (09:14:03–09:18:4x; `ozet/kiyas_T0_T1.json`): düşen **0**, yeni geçen **49** (sort 3, sqlite3 13, htop 7, debian/tmux 9, zstd 7, mac/tmux 10; cat / tree 0); hata K 50 641 → 50 223; işlev işaretçisi tanısı 270 (135 dosya) → 151 (55 dosya). GK-TK'nin keşfiyle aynı toplam (1 747).
- **T2 = 1 751** (09:18:46–09:22:41; yük 12,5 → 12,0; `ozet/kiyas_T1_T2.json`, `ozet/kiyas_T0_T2.json`): T1 → T2 düşen **0**, yeni geçen **4** — tam olarak öngörülen dört dosya: htop `Action_setBindings.c`, `Platform_setBindings.c`, debian/tmux `FUN_0016eea0.c`, mac/tmux `FUN_1000582e4.c` (GK-TK'de düşen 7'nin, prototipsiz tipte de düşen dördü). T0 → T2: düşen **0**, yeni geçen **53**; hata K 50 641 → 50 103; işlev işaretçisi tanısı 270 (135 dosya) → 31 (21 dosya).
- T2'de kalan 31 işlev işaretçisi tanısı (21 dosya; hiçbirinde tek engel değil): hepsi işlev adının, prototipi birim ÖNSÖZÜNDE (birimde değil) olan bir işlevin işlev işaretçisi parametresine geçmesi (`FUN_x(param_1, &ptr, FUN_y)`, `IncSet_handleKey(…, IncSet_getListItemValue, …)`, `MainPanel_foreachRow(…, Process_rowSendSignal, …)` …). `islev_adresi`'nin `parametre` dalı yalnız birimde görünen prototipe bakıyor (girdi birim metni + işlev kümesi); bunlar dokunulmadı. Hedef parametre `code *` değil de imzalı işlev işaretçisiyse `(code *)` dönüşümü zaten çözmez.
- **(a) seçeneği yalnız ölçüldü** (T1a = T1 + `-Wno-incompatible-function-pointer-types`, yalnız ölçüm sürecinde `derlenebilirlik.TEMEL_BAYRAKLAR`'a eklendi; `ozet/kiyas_T1_T1a.json`): **1 751** (T1'e göre yeni geçen 4 — T2'nin aynı dört dosyası —, düşen 0); işlev işaretçisi tanısı 151 → **0** (hepsi susturuldu, T2'de kalan 31 dahil); hata K 50 072 (T2 50 103; fark = T2'de kalan 31 tanı). Geçen dosya sayısı (a) ile (b) arasında bugün aynı; (a) B1'in tanımını gevşetir ve gerçekten uyumsuz işlev işaretçisi geçişlerini (yukarıdaki 31) de gizler. Karar ana oturumun.
- Çıplak `(code)C` (sort `FUN_00104020.c:1266`, `(*(code *)(array[0].rlim_cur + 1) == (code)0x0)`): T0'da da T1'de de dosya 769 hatayla düşüyor ("operand of type … where arithmetic or pointer type is required" sınıfı; çıplak `code` bunların biri).
- GK-A kapısı (Sıra 8) 09:09'dan beri arka planda (`kapi/kos.sh`, `--is 1`, dondurulmuş araç sha256 `4280d2e29003…` = commit `f4a8ef56`'daki dosya).
