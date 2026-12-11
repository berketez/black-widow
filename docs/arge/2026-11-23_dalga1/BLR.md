# BLR — koşudan koşuya belirlenimsizlik (ilerleme)

Gönderim: `gonderim/BLR.md`. Taban: main `41adec3a`. Başlangıç 08:45; sert son 11:30.
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/BLR/` (özetler `ozet/`).

## Durum

| Kalem | Durum |
|---|---|
| 1. Okuma, ilerleme dosyası | bitti (08:50) |
| 2a. Keşif (1): kararsız sınama | bitti (08:50; aşağıda) |
| 2b. Keşif (2): aşağı akım yeniden oynatma N = 5 | bitti (08:58) |
| 2c. Keşif (2)+(3): zstd gerçek koşuları N = 4, sqlite3 N = 2 (kuyruk) | Z1–Z3 bitti, Z4 ve Q1–Q2 sürüyor |
| 3. Ön kayıt | `BLR_on_kayit.md` (bu commit) |
| 4. Onarımlar | kod yazıldı, commit'lenmedi (ön kayıttan sonra) |
| 5. Araç `belirlenim_olc.py` | ilk sürüm yazıldı (keşifte kullanıldı) |
| 6. Kabul ölçümleri | — |
| 7. Mutasyon, tam takım | — |
| 8. Kapanış | — |

## Keşif (kod değişmeden; hüküm 1)

### (1) Kararsız sınama `test_solve_parallel_deterministic`

Betikler `ozet/kesif1/` (`z3_secim.py`, `sinama_tekrar.py`, `sirali.py`); ham kayıtlar `*.jsonl`. Sınamanın gövdesi (iki `solve_parallel`, ad kıyası) doğrudan döngüde koşuldu; pytest başlatma maliyeti yok, gövde aynı.

| Koşul | Koşu | Kalan | Görülen seçimler (T, U, V) |
|---|---:|---:|---|
| 4 eşzamanlı süreç, işçi 2, `PYTHONHASHSEED=0`, yük 5 → 9,5 | 400 | **109** | (a2, a2, a8) 670; (a2, a8, a2) 85; (a2, a8, a1) 45 |
| tek süreç, işçi 2, `PYTHONHASHSEED=0` | 50 | 0 | (a2, a2, a8) 100 |
| tek süreç, işçi 2, `PYTHONHASHSEED` rastgele | 50 | 1 | (a2, a2, a8) 99; (a2, a8, a2) 1 |
| 4 eşzamanlı süreç, işçi 1 | 100 | 0 | (a2, a8, a1) 200 |

- **Ölçülen:** Z3, eş adaylar (`cand_direct_a{8,4,2,1}_s8`: aynı boy 8, aynı iki alan; amaç katkısı aynı) arasında süreçteki çözüm geçmişine göre seçiyor: aynı süreçte aynı bileşen art arda: a2 → a8 → a1 → a8 (`z3_secim.py 0,0,0,0`). Üç dağılım tam olarak işçi atamasına karşılık geliyor: iki taze işçi + üçüncü bileşen ikinci iş (a2, a2, a8); bir işçi 0 ve 1'i, öbürü 2'yi (a2, a8, a2); tek işçi üçünü (a2, a8, a1). İşçi 1'de 0 / 100.
- **Sıralı yol** (`solve_from_raw`, tek Z3 problemi): aynı süreçte de değişiyor (ilk T=a8, U=a4, V=a8; sonrakiler a1 / a4 / a2, a4 / a2 / a2) ve paralel yoldan farklı ad veriyor.
- `PYTHONHASHSEED` neden değil (sabitken yük altında 109 / 400). Bileşen zaman aşımı (60 sn) ile ilgisi yok (her çözüm ms düzeyi).
- Ürün öntanımında yapı çözücüsü kapalı (`enable_computation_struct_recovery = False`; `--maxsmt-struct` ile açılır): ürün çıktısına etkisi yalnız bayrak açıkken.

### (2) Algoritma etiketi ve sırası — yeniden oynatma (Ghidra'sız)

`belirlenim_olc.py oynat`: `ANA/s8_taban_0b27481e` zstd çalışma alanı (Ghidra dökümleri + decompile metni) klonlanıp deobfuscate + yeniden kurma koşuldu; 5 koşu (`oynat/once_{1..5}`; 90 sn / koşu, yük 9–10). `karsilastir` (`ozet/kesif2/oynat_once.{json,md}`):

- 17 132 dosya; farklı 7: `algorithms.json` ve `project/analysis/algorithms.md` **5 / 5 farklı sürüm** (yalnız sıra), künye 5 (`oynat_kunye.json`, `compile_commands.json`, `bsim_shadow.json`, `struct_recovery.json`'da mutlak yol; `call_traces.md`'de süre). Başka fark 0.
- Kaynak (kod okuması): `CAlgorithmIdentifier.identify` dosya sonuçlarını `as_completed` sırasıyla birleştiriyor; `_merge_matches` (ad, işlev adı) anahtarında ilk gelenin adresini tutuyor; sıralama yalnız güvene göre (kararlı).

### (2) + (3) Gerçek koşular (zstd, `urun-0b27481e`, kuyrukla; her koşu taze önbellek)

| Koşu | Saat | Yük (başta → sonda) |
|---|---|---|
| Z1 | 08:50–08:53 | 4,5 → 10,1 |
| Z2 | 08:53–08:57 | 10,1 → 20,0 (yük altında) |
| Z3 | 08:57–09:01 | 20,0 → 9,9 |

- Z1 ↔ Z2: farklı 31 dosya: künye 19, **algoritma 9** (`algorithms.json`, iki `algorithms.md`, `annotated/` ve `commented/` altında `inflate.c` ↔ `inflate_00105054.c`: `@algorithm zlib inflate` yer değiştirdi, `import_thunks_part2.c`'nin iki kopyası), **sıra 3** (`report.md`, `report.sarif.json`, `pipeline_result.json`). **Ghidra sınıfı 0, geçici ad 0.**
- Taban ↔ Z1: künye 14, BSim 7 (taze önbellek: sorgu atlandı), algoritma 3, sıra 3. Ghidra 0.
- (3) `FUN_001063c0` farkı şimdiye kadar **görülmedi**.
