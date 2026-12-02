# GK-TK2 — ön kayıt (ölçümden ve kod değişikliğinden ÖNCE)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK2.md`. Dal `worktree-agent-a0b19ddd3e3a96bb9`, taban `b0a5d66c`.
- Bu belge commit'lenmeden önce yalnız metin sayımları koşuldu (Sıra 1; ilerleme dosyası `GK-TK2.md`). Derleme, K1, K2, GK-A kapısı ve mutasyon bu commit'ten SONRA.
- Tutmayan beklenti silinmez; eşik sonradan değişmez.

## 1. Ölçümden önce bilinen

- S8 (`ANA/s8_taban_82595172`): `code` taşıyan dosya 412 / 7 127; çıplak `(code)C` 1 geçiş / 1 dosya; `code` üzerinden çağrı 871, **argümanlı 622** (251 dosya).
- GK-TK'nin sayıları (ürün kipi K2 zinciri): eski tip `(*code)(void)` 1 705 → `code(void)` 1 698 (düşen 7, hepsi `-Wincompatible-function-pointer-types`); keşif (yalnız ölçüm klonunda) `code()` 1 747 (düşen 0; tabana göre 4 düşen: htop `Action_setBindings`, `Platform_setBindings`, debian/tmux `FUN_0016eea0`, mac/tmux `FUN_1000582e4`; işlev işaretçisi tanısı 151 / 55 dosya).
- Standart: `-std=c11` ürünün dört üretim noktasında (Makefile / `compile_commands.json`, CMake `C_STANDARD 11`, `.vscode`, `.clangd`); hepsi C23 öncesi.

## 2. Yöntem

- **T1 (ürün satırı, commit a):** `c_project_builder.GHIDRA_TYPEDEF_LINES`: `typedef void    code(void);` → `typedef void    code();`. **Önsöz satırı (commit b):** `derlenebilirlik.py` ve `gk_derlenebilirlik.py` `ONSOZ_METNI`'nde `typedef void code(void);` → `typedef void code();` (iki metin bayt bayt aynı kalır).
- **T2 (commit c):** yeni `karadul/reconstruction/gerikurma/islev_adresi.py` (ürün dışı saf işlev; girdi birim metni + projenin işlev adları kümesi; çıktı metin + kayıt). Kural: sağ taraf **yalnız** projede tanımlı bir işlevin çıplak adı (ya da `&ad`) ve hedef `code *` tipli bir yuva: (i) `*(code **)E = ad;` (dolaylı yuva), (ii) birimde `code *` bildirilmiş değişkene atama `v = ad;`, (iii) `code *v = ad;` ilk değeri, (iv) birimde prototipi görünen işlevin `code *` parametresine geçen `ad`. Yazılan: `(code *)ad` / `(code *)&ad`. Başka hiçbir ifadeye dokunulmaz (sağ taraf ifade, zaten dönüşümlü, işlev kümesinde olmayan ad, `==` / bileşik atama, yapı alanı).
- **S8 derlenebilirliği:** ürün kipi K2 zinciri (`urun_onsoz_olc.koku_olc`, değiştirilmeden; kol `K2`; `--is 2`; dosya zaman aşımı 60 sn). Girdi: `ANA/s8_taban_82595172/<a>/out/src`'nin APFS klonu (`cp -c`) + bu dalın ürün koduyla yeniden oynatılan `types.h` (GK-TK'nin `oynat` yöntemi, Ghidra'sız). **T0** = main'in kodu (`code(void)`; `b0a5d66c`'deki sabit kopyadan), **T1** = bu dalın kodu (`code()`), **T2** = T1 + `islev_adresi` her `.c` dosyasına (işlev adları kümesi: projenin `.c` dosyalarındaki `// Function:` başlıkları). Küçük sınama (A-42): yeniden oynatılan `types.h` tabanınkinden yalnız `code` satırında ayrılmalı; ayrılmazsa DUR. (a) seçeneği yalnız ölçülür: T1 + `-Wno-incompatible-function-pointer-types` (yalnız ölçüm sürecinde `derlenebilirlik.TEMEL_BAYRAKLAR`'a eklenir; dosya değişmez).
- **Davranış (P3):** T2'de T0'a göre yeni geçen dosyaların bütün işlevleri + T0'da da T2'de de geçen ve `code` çağrısı taşıyan dosyaların işlevlerinden tohumlu örneklem (tohum `20261202`; toplam en az 100 ya da hepsi). Nesne: K2 profili (`k2_aday_olc.K2_PROFILI`), ürün kipi içerme düzeni (`-include types.h -include <K2 birim önsözü>`), hedef üçlüsü; yazma yalnız kendi kökümde, `cift_kumesi.derle`'nin korumalı düzeniyle. K2: `oykun.urun_cifti` (taban hâliyle; GK-E3 öncesi motor; Ghidra kuyruğundan `GKTK2 k2:*`); örneklem işlevlerinde T0 ve T2 nesnesi ikisi de. K1: `k1_olc.DERLEME_PROFILLERI` (beş profil) + `bayt_es_bagli`.
- **Dört çift (P4):** GK-TK'nin `k2_derle` / `k2_olc` düzeni (GK-E2 Ölçüm 2 örneklemi, `code` taşıyan birimler) üçüncü önsöz koluyla: `code(void)` ve `code()`.
- **Yükseltme sınıfı (P5):** T1'in ürün kipi zincirinde (`types.h` + K2 birim önsözü) argümanlı `code` çağrısı taşıyan dosyalar `clang -fsyntax-only -Xclang -ast-dump=json` ile; çağrılanın tipi `code` üzerinden olan `CallExpr`'lerde argümana derleyicinin eklediği örtük yükseltme (`FloatingCast` float → double; dar tamsayıdan `int`'e `IntegralCast`).
- **GK-A kapısı (P6):** GK-TK'nin `kos.sh` düzeni (önsöz kipi, kapının tabanının girdileri, dondurulmuş araç kopyası), yeni önsözle; `code_tipi_olc.py kapi`. Taban değiştirilmez.

## 3. Beklentiler

| | Beklenti | Eşik / hüküm |
|---|---|---|
| **P1** | S8 geçen dosya **T0 = 1 698** (GK-TK; bugünkü main'in `bildirim.py`'si GK-VT2 ile değişti ama değişiklik K4 kolunda: K2'ye etkisi beklenmiyor). **T1 = 1 747** (GK-TK keşfi). **T2:** T1 + `code *` yuvasına işlev adresi yüzünden düşen 4 dosya (dördü de atama kalıbı) + işlev işaretçisi tanısının tek engel olduğu birkaç dosya → TAHMİN **1 751–1 765**. | T0 ≠ 1 698 ise nedeni bulunmadan T1 / T2'ye hüküm verilmez; T0 ≤ T1 ≤ T2 |
| **P2** | Düşen dosya T0 → T1: **0**. T1 → T2: **0** (dönüşüm yalnız zaten hata olan satıra eklenir). T0 → T2 düşen: 0. | düşen 0 → tuttu; düşen varsa her biri nedeniyle yazılır |
| **P3** | T2'de yeni geçen dosyaların işlevlerinde **prototip ya da dönüşüm nedenli K2 `fark_var` 0**; başka nedenli (decompile çıktısının kendi kusuru) `fark_var` TAHMİN 0–5, her biri elle incelenip yazılır. Örneklemin T0'da da geçen işlevlerinde T0 ve T2 nesneleri **bayt eşit** (argümansız çağrı, `()` ile `(void)` AArch64'te aynı kodu üretir) → hüküm değişimi 0. K1 `geçti` yeni geçen işlevlerde: TAHMİN %0–15. | yeni `fark_var` çıkarsa DUR, incele (prototip / dönüşüm mü suçlu), yaz |
| **P4** | Dört çift (sqlite3 `FUN_0010c720`, `FUN_0010c6a0`, `FUN_0010c5a0`; debian/tmux `FUN_0016fdc0`): Ghidra çıktısında çağrı argümansız (`(**(code **)(…))();`) → prototipsiz tip argüman **eklemez**; hüküm **`fark_var_arayuz` (kanal b) kalır, 4 / 4**. Nesne `code(void)` koluyla bayt eşit. | 4 / 4 `fark_var_arayuz` ve nesne eşit → tuttu |
| **P5** | Argümanlı 622 çağrıdan derleyicinin yükseltme eklediği: `float` → `double` TAHMİN **0–10** çağrı; dar tamsayı (`char` / `short` / `bool` / `undefined1` / `undefined2` …) → `int` TAHMİN **10–120** çağrı. (AArch64'te `float` → `double` yazmaç içeriğini değiştirir: çağrılan `float` bekliyorsa davranış farkı; dar tamsayı yükseltmesi Apple ABI'sinin çağıranın genişletme kuralıyla aynı, Linux'ta üst bitler.) | yalnız sayı |
| **P6** | GK-A kapısı önsöz kipinde çıkış 2 (önsöz sha256'sı farklı); birim düzeyinde **geriye 0**, ilerleme TAHMİN 0–40 birim. | geriye 0 → tuttu |
| **P7** | Yeni mutant **≥ 8** (ürün `code` satırı ×2 — `(void)`'a dönüş ve başka prototip —, iki aracın önsöz satırı, standart sabiti, `islev_adresi`'nin her dalı), hepsi ölür. `gk_b`'nin 22 mutantı yine ölür: GK-TK'nin 6 tanımının `find` metni `code(void)` içeriyor → bayatlar, `find` / `replace` düzeltilir ve yazılır. Dokunulan dosyalara bakan eski tanımlar yeniden koşulur. | hepsi öldü |

## 4. Durma koşulları

- Yeniden oynatmada `types.h` farkı `code` satırından başka bir satırda çıkarsa DUR.
- Yeni geçen işlevlerde ya da örneklemde yeni K2 `fark_var` çıkarsa DUR, incele (prototip / dönüşüm mü), yaz.
- Disk: 5 GB'ı aşacak veri üretmeden önce DUR.
- Sert son 11:30.

## 5. Kapsam dışı

`c_project_builder.py`'nin geri kalanı (standardın tek yere toplanması dahil; öneri olarak yazılır), çıplak `(code)C`'nin çözümü (yalnız sayı ve öneri), (a) seçeneğinin ürüne yazılması (karar ana oturumun), `islev_adresi`'nin ürüne bağlanması (GK-M), tamsayı ↔ işaretçi dönüşümü (GK-DÖ1), `config.py`.
