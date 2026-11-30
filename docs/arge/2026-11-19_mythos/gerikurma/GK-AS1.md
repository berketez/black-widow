# GK-AS1 — imza işleme geçişi Ghidra köprüsünde (bayrak arkasında) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS1.md`. **Taban:** main `408def9f` (worktree `98462fd7`'den `--ff-only`). **Ön kayıt:** `GK-AS1_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS1/`. **Sert son:** 15:00. `import karadul` → worktree. Başlangıç 12:29; `uptime` 12:32 yük 2,65 / 3,86 / 5,76; disk boş 226 GB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 0 | Taban K0 (S8, bayraklar kapalı, köprüye dokunulmadan) | 12:33'te başladı (`s8_K0/`) |
| 1 | Köprüyü oku; kayıt yapısı ve bağlanma noktası | bitti (aşağıda) |
| 2 | Ön kayıt | bu commit |
| 3 | Karar işlevi + testler + benzetimin yeniden üretimi | — |
| 4 | Kayıt çıkarma + işleme + ikinci işleme (köprüye bağlama) | — |
| 5 | Tablo kolu | — |
| 6 | Küçük sınama (`cat`, dört kol; H1, H2) | — |
| 7 | S8 (hüküm 7 a, c, d, e) | — |
| 8 | Doğruluk (hüküm 7 b) | — |
| 9 | Mutasyon | — |
| 10 | Tam takım | — |

## Kalem 1 — köprünün düzeni ve bağlanma noktası

- `_analyze_pyghidra`: JVM → `open_program(analyze=False)` → `_run_auto_analysis` → GDT (ayar boşsa atlanır) → PDB → `functions` → `strings` → `call_graph` → `decompile` (paralel: `CPU_PERF_CORES` iş parçacığı, parça başına bir `DecompInterface` + öntanımlı `DecompileOptions()`, `decompileFunction(f, max_decompile_timeout_per_func, …)`) → `types` → `xref` → `data` → `pcode` → `cfg` → `function_id` → BSim → `combined`.
- **Geçişin yeri:** otomatik analizden (ve GDT / PDB'den) SONRA, `functions` dökümünden ÖNCE. Böylece bütün dökümler ve decompile işlenmiş veritabanından koşar (tasarım §3.4: ayrı "yalnız derleme birimi" kipi yok).
- **Tablo kolunun yeri:** `open_program`'dan sonra, otomatik analizden ÖNCE (dış işlevlere `IMPORTED`).
- **Bayrak okuma:** `getattr(config.analysis, "imza_isleme", "kapali")`, `getattr(config.analysis, "imza_tablosu_ghidra", False)`; `config.py`'ye yama (`yamalar/GKAS1__config.py.patch`). Bayrak kapalıyken köprüde tek fark iki `getattr` okumasıdır; adım listesi (`GHIDRA_ADIMLARI`) değişmez, yeni adım adı yalnız bayrak açıkken `adim_sureleri`'ne girer.
- **İşlev kaydı (HighFunction tutulmaz):** adres, işlenebilirlik (thunk / dış / yapıştırıcı blok / imza kaynağı), decompile durumu (tamam / hata / zaman aşımı), prototip: çağrı düzeni adı (Ghidra'nın `getPrototypeModelForCommit` kuralıyla), değişken argüman, parametre başına (ad, tip, depolama), dönüş tipi ve depolaması; doğrudan çağrı başına (hedef adres, argüman sayısı, dönüş yazmacı okundu mu). Tip ve depolama Java nesnesi olarak tutulur (küçük; `HighFunction`'a başvurmaz); karar işlevine yalnız sayılar gider.
- **İşleme:** Ghidra'nın `HighFunctionDBUtil.commitParamsToDatabase`'inin (Ghidra 12.1.2 kaynağından okundu) aynısı, kayıttan: `updateFunction(model, dönüş, parametreler, DYNAMIC_STORAGE_ALL_PARAMS, True, ANALYSIS)`; depolama decompiler'ınkini tutmazsa `CUSTOM_STORAGE` ile yeniden; değişken argüman bayrağı. Dönüş işlenmeyecekse işlevin var olan dönüşü korunur (`NO_COMMIT`'in karşılığı).
