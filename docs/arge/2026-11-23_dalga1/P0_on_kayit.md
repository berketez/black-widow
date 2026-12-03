# P0 — ön kayıt (ölçümden ÖNCE; 3 Aralık 08:2x)

Taban: main `2c6b9f57` (ürün kodu `716ae688`). Ayrıntı ve iz dosyaları: `docs/arge/2026-11-23_dalga1/P0.md`, `~/karadul_olcum/runs/dalga1-2026-11-23/P0/ozet/`.

## Onarımdan önceki sayılar (yeniden üretim; worktree ≠ ana depo; `debian/coreutils/cat`)

| Başlatıcı | Ürün süreci `sys.path`'inde ağaç kaydı | pyghidra'nın sildiği | Ürünün altındaki süreç | `karadul`'u ana depodan yükleyen | ağaçtan yükleyen |
|---|---|---|---|---|---|
| `urun_kos.py` (`python -m karadul analyze`) | 2 (cwd + `PYTHONPATH`) | 1 | 97 | **0** | 96 |
| `imza_isleme_olc.py kos --kol K` (`python <betik> baslat`) | 1 (`PYTHONPATH`) | 1 | 97 | **96** | 0 |

Gönderim metninin beklentisi (`urun_kos.py` ile işçi → ana depo) tutmadı; düzenek betik başlatıcısında yeniden üretildi. Aşağıdaki ölçütlerde **ayırt edici kol betik başlatıcısıdır**; `urun_kos.py` kolu "bozulmadı" denetimidir.

## Ölçütler (eşikler sonradan değişmez; tutmayan silinmez)

- **Ö1 — onarım (a) tek başına** (`_ensure_pyghidra_started` `sys.path`'i onarır): worktree'den `cat`, betik başlatıcısıyla: işçi süreçlerin ana depodan yüklediği **0**, ağaçtan yüklediği = işçi sayısı. `urun_kos.py` kolunda da ana depo 0.
- **Ö2 — onarım (c) tek başına** (a kapalıyken; `urun_kos.py` ürünü cwd = koşu dizini ile başlatır): `urun_kos.py` kolunda işçi kökü = worktree (önceden de öyleydi: bu kol AYIRT ETMEZ, yalnız bozulmadı denetimi). Ayırt edici sınama: `urun_kos`'un yeni işçi yoklaması (pyghidra'nın silmesini aynen uygulayıp `spawn` işçisinin kökünü okur) cwd = ağaç ile betik biçiminde başlatılınca ana depoyu, cwd = koşu kökü ile ağacı gösterir. Betik başlatıcısının (`imza_isleme_olc.py`) kendi `calistir`'i cwd = ağaç kullanır ve dosya benim listemde değil: (c) tek başına o kolu ONARMAZ (beklenen; yama `yamalar/P0__imza_isleme_olc.py.patch` olarak bırakılır).
- **Ö3 — onarım (b):** kök farklıyken işçi başlatıcısı açık hata verir (beklenen kök ve yüklenen kök iletide); işçide iş koşmaz (sessiz karışma 0). Ghidra'sız birim testinde gerçek `spawn` süreciyle gösterilir.
- **Ö4 — ana depo = ağaç kodu kolu, bayt eşitliği:** `cat` önce (taban kodu; `P0/yeniden_once` ve `ANA/s8_taban_716ae688`) ↔ sonra (dalın son hâli, `urun_kos.py`): `out/` ağacındaki dosya kümesi aynı; `naming_map.json` dahil bütün dosyalar bayt eşit, YALNIZ `README.md`, `report.json`, `report.html`, `src/compile_commands.json` şu maskeyle karşılaştırılır: koşu kökü yolu → `<KOK>`, ondalıklı sayılar (süreler) ve tarih / saat damgaları maskelenir (taban iki koşusu arasında da yalnız bunlar farklı: 08:1x'te ölçüldü, 4 dosya). Farklı dosya **0**.
- **Ö5 — `sort`:** betik başlatıcısıyla worktree'den `sort` (işçi sayısı > 1): onarımdan sonra ana depodan yükleyen 0; `urun_kos.py` kolunda `sort` çıktısı `ANA/s8_taban_716ae688` ile Ö4'ün maskesiyle farklı 0.
- **Ö6 — tam takım:** 12 966 + yeni testler geçti / 69 atlandı / 0 kaldı (ağa çıkan `test_source_matcher_core.py::…highlight_js` kırmızıya dönerse adı yazılır, sayılmaz).
- **Ö7 — mutasyon:** `scripts/measurement/mutation_specs_p0.json`'da en az 10 mutant; hepsi ölür.
