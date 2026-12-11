# BLR — koşudan koşuya belirlenimsizlik (ilerleme)

Gönderim: `gonderim/BLR.md`. Taban: main `41adec3a`. Başlangıç 08:45; sert son 11:30.
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/BLR/` (özetler `ozet/`).

## Durum

| Kalem | Durum |
|---|---|
| 1. Okuma, ilerleme dosyası | bitti (08:50) |
| 2a. Keşif (1): kararsız sınama | bitti (08:50; aşağıda) |
| 2b. Keşif (2): aşağı akım yeniden oynatma N = 5 | bitti (08:58) |
| 2c. Keşif (2)+(3): zstd gerçek koşuları N = 4, sqlite3 N = 2 (kuyruk) | bitti (09:07) |
| 3. Ön kayıt | `92cead5b` |
| 4. Onarımlar | (1) `4f6452c1`, (2) `935aa45f` |
| 5. Araç `belirlenim_olc.py` + `s8_esitlik --gecici-ad-ayri` | `ab88f3bd`, `a9f6bb05`, `b16e7b0c` |
| 6. Kabul ölçümleri | bitti (09:36; aşağıda) |
| 7. Mutasyon, tam takım | mutasyon `blr` **16 / 16** (son kod `d0a1334f`); tam takım son kodla **14 546 / 126 / 0** |
| 8. Kapanış | bitti (10:01): ara ürünler silindi, `ozet/` 2,1 MB |
| Ek: bayrak `algoritma_adres_anahtari` | `c131636b` (ek ön kayıt), `d0a1334f`, yama `BLR__config.py.patch`; öntanım kapalı önerisi |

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

### Ölçüm notu: keşif (1)'in betikleri hangi kodu yükledi

`ozet/kesif1/*.py` koşu kökünden çalıştırıldı: `import karadul` düzenlenebilir kurulumdan **ana ağacı** (`/Users/apple/Black_Widow/karadul`) yükledi. Ana ağacın `solver.py`'si tabanla (`41adec3a`) bayt eşit (denetlendi): keşif sayıları taban kodunun sayılarıdır. Kabul koşularında `PYTHONPATH=<worktree>` verildi ve her kayıtta `karadul.__file__` worktree'yi gösteriyor (`ozet/kabul1/*.jsonl`). İlk kabul denemesi ana ağaçla koştu (`ozet/kabul1/gecersiz_ana_agac/`: 121 / 240 ve 42 / 60 kaldı, yük 9 → 14): onarım öncesinin ek ölçümü sayılır, kabul değil.

## Kabul (1): kararsız sınama, onarımdan sonra (`4f6452c1`; `ozet/kabul1/`)

| Koşul | Koşu | Kalan | Seçim |
|---|---:|---:|---|
| 4 eşzamanlı süreç, işçi 2, `PYTHONHASHSEED=0`, yük 11,7 → 17,2 | 240 | **0** | (a8, a8, a8) 480 / 480 |
| 4 eşzamanlı süreç, işçi 3, `PYTHONHASHSEED` rastgele, yük 17,2 → 20,7 | 60 | **0** | (a8, a8, a8) 120 / 120 |

Önce → sonra (yük altında, aynı gövde): **272 / 700 → 0 / 300**. Sıralı yol da aynı adları veriyor (`test_blr_yapi_kanonik.py::test_paralel_ve_sirali_ayni_adi_secer`, işçi 1 / 2 / 3).

## (3) Ghidra geçici değişken numarası: kaynak Ghidra'nın decompile çıktısı (ölçülen)

- V-İ'nin özgün koşuları diskte duruyor (`ANA/dogrulama/vi/s3_K`, `s3_A`; salt okundu). İki koşunun farkı yalnız `geri_kurma_isaret: kanit` (aşağı akım; Ghidra'ya dokunmaz). **Ghidra'nın kendi çıktısı** `static/ghidra_output/decompiled/FUN_001063c0.c` farklı: 5468–5469 satırlarında iki bağımsız atamanın sırası ve `iVar11` / `iVar12` numarası birlikte değişiyor (6 satır); çağrı argümanları tutarlı (anlam aynı).
- Aynı iki koşunun `static/` dökümleri (işlevler, tipler, çağrı çizgesi) **eşit**; farklı olanlar yalnız bu işlevin decompile metni, onu taşıyan `decompiled.json` ve `pcode.jsonl` (`ozet/kesif2/vi_s3_static.md`). Yani program veritabanının durumu (analiz, imzalar) aynı; fark decompiler'ın bu işlevdeki iç seçimi.
- Ürünün decompile yolu (`headless.py` paralel kol; okundu, değiştirilmedi): işlevler adres sırasıyla sabit parçalara bölünüyor, her parça kendi `DecompInterface`'inde sırayla; decompile sırasında programa yazan işlem yok; işlev başına süre sınırı 30 sn (aşılırsa çıktı **yok**, farklı çıktı değil); yeniden deneme yolu yok. Ürün tarafında onarılabilir neden bulunmadı → **hüküm: Ghidra kaynaklı, ürün dışı.**
- Sıklık (`~/karadul_olcum/runs` altındaki 48 zstd koşusunun Ghidra çıktısı, salt okuma; `ozet/kesif2/fun63_static_liste.txt`): 6 sürüm. Çoğunluk `ea00…` 38 koşu; `cbb9…` 2 koşu (`s3_A` ve 27 Kasım tabanı `s8_taban_ed28e36b`) — bu ikisi çoğunluktan **yalnız geçici ad / sıra** farklı (`gecici_ad_esit`). Öbür 4 sürüm (6 koşu) Ghidra'ya dokunan bayraklı kollar (EV, S-1 `acik`, S-2 `acik_donus`, ADK birleşik A; koşu adlarından, TAHMİN) ve geçici ad dışında da farklı. Bayrağı Ghidra'ya dokunmayan koşularda görülme oranı ≈ 2 / 40 (TAHMİN; koşuların bayrakları tek tek denetlenmedi).
- Bu paketin gerçek koşularında (Z1–Z4, S1–S3) görülmedi.
- **Öneri (bayt eşitlik kabulleri):** S8 eşitliğinde `.c` farkı `s8_esitlik.py --gecici-ad-ayri` ile ayrı sayılsın (öntanım kapalı; açıkken yalnız geçici ad / sıra farklı dosya `c_gecici_ad` listesine düşer, `c` farkı sayılmaz). Aşağı akım kıyaslarında `belirlenim_olc.py karsilastir` aynı sınıfı `gecici_ad` diye ayırır.

## Kabul (2): algoritma sırası ve etiket yeri, onarımdan sonra (`935aa45f`; `ozet/kabul2/`)

### Yeniden oynatma (Ghidra'sız, zstd, aynı döküm)

| | Koşu | Farklı dosya (künye dışı) | algoritma | sıra | diğer |
|---|---:|---:|---:|---:|---:|
| Önce (`oynat_once`) | 5 | 2 (5 / 5 farklı sürüm) | 2 | 0 | 0 |
| Sonra (`oynat_sonra_N10`) | 10 | **0** | **0** | 0 | 0 |

- **Ortam olayı (ölçüm kayıtta):** ilk sonra dizisinin (`sonra_01`–`10`) ortasında (09:08:54) worktree'ye çalışma verisi bağlarını kurdum (`urun_kos` için). Bağdan önce biten koşular imza veritabanını `~/.karadul/signatures.lmdb`'den (eski), sonrakiler bağdan okudu; n-gram ad veritabanı da bağla geldi (`naming_provenance.json`'da `ngram_locals`). Bu dizinin kıyası (`oynat_sonra.md`: `signature_matches.json` 4 koşu, `naming_provenance.json` 2 koşu farklı) ortam farkıdır, belirlenimsizlik değil (dosya zamanlarıyla eşleşti). Kabul N = 10, bağdan sonraki 6 koşu + 4 yeni koşu (`sonra_03–05, 08–14`): künye dışı **0 fark**. Önce dizisi (5 koşu) tümüyle bağsız ortamda (kendi içinde tutarlı).

### Gerçek koşular (kuyrukla; onarımlı ürün = bu worktree, bağlı; taze önbellek)

| İkili | Önce (urun-0b27481e) | Sonra (worktree `935aa45f`+) |
|---|---|---|
| zstd | Z1–Z4: algoritma **9**, sıra 3 (`report.md`, `report.sarif.json`, `pipeline_result.json`), Ghidra 0, geçici ad 0 | S1–S3: algoritma **0**, sıra 2 (`report.md`, `pipeline_result.json`), Ghidra 0, geçici ad 0 |
| sqlite3 | Q1–Q2: algoritma **7** (`inflate.c` ↔ `inflate_0010895c.c` yorumu, `algorithms.json`, `import_thunks_part1.c`), sıra 2 | T1–T3: algoritma **0**, sıra 2 (`report.md`, `pipeline_result.json`) |

Kalan "sıra" farkı (yeni bulgu, onarılmadı): `pipeline_result.json` / `report.md`'de `stages/reconstruct/stats` ve `artifacts` anahtarlarının sırası (ör. `param_name_propagation_*`, `compositions`, `trace_*`, `project_*`, `project_dir`). Kaynak (kod okuması): `karadul/pipeline/runner.py` paralel düzeyleri `as_completed` sırasıyla topluyor ve adımlar `ctx.stats`'a eşzamanlı yazıyor. Bu dosya listemde değil; değerler aynı, yalnız anahtar sırası. Yama bırakılmadı (adım başına istatistik sırası tasarım ister); iş listesine öneri.

### Tabanla fark (`ANA/s8_taban_0b27481e`; ön kayıt §3)

`belirlenim_olc.py karsilastir` iki kök; `--normal-yol` ile iki kolun ürün ağacı yolu künyeye iner.

| İkili | Kol | künye | BSim | algoritma | sıra | diğer | Not |
|---|---|---:|---:|---:|---:|---:|---|
| zstd | gerçek S1 | 16 | 7 | 3 | 3 | 2 | algoritma: `algorithms.json` + iki `algorithms.md` sırası; diğer: `naming_provenance.json` (src, src_iter1) |
| sqlite3 | gerçek T1 | 17 | 7 | 7 | 1 | 2 | algoritma: `uncompress.c` ↔ `uncompress_0010964c.c` yorumu (taban öbürüne koymuş), `algorithms.json`, `import_thunks_part5.c` |
| cat, sort, tree, htop | yeniden oynatma | 4 | 0 | 0 | 0 | 2 | — |
| tmux | yeniden oynatma | 5 | 0 | 0 | 0 | 2 | — |
| mac/tmux | yeniden oynatma | 4 | 0 | 0 | 0 | 2 | — |

- "diğer" 2 dosya her ikilide aynı: `naming_provenance.json`'a B2I'nin `cagri_yerleri` alanı (taban `0b27481e` B2I'den önce; ORTAK §6: beklenen fark). Bu paketin değişikliği değil.
- BSim 7: taze önbellek (ORTAK §5). Ghidra sınıfı her kıyasta 0; ad haritası farkı 0 (`naming_map.json` hiçbir listede yok).
- Ön kayıt §3: zstd 0 – 12 (ölçülen 6: algoritma 3 + sıra 3) **tuttu**; sqlite3 0 – 12 (8) **tuttu**; öbür altı ikili 0 – 3 (0) **tuttu**.

## Ad hattı kapısı (ORTAK §5)

Onarım (2) ad kanallarının girdisini (algoritma bulgusu) etkileyebilir. Taban ↔ onarımlı kıyasların hiçbirinde `naming_map.json` (üç yer: `out/`, `src/`, `src_iter1/`) fark listesinde yok: zstd ve sqlite3 gerçek koşu, öbür altı S8 ikilisi yeniden oynatma → **bayt eşit**; yani değişen işlev adı 0, yeni kanal ateşlemesi 0, doğru → yanlış 0 (`ad_bagi_olc.py` ayrıca koşulmadı; ad haritaları doğrudan eşit). Onarım (1) ürün öntanımında kapalı yolda (yapı çözücüsü).

## Tam takım

- `ab88f3bd`'den sonra, `--ayar` ve bayraktan önce (09:35–09:46, yük 10,3 → 4,1): **14 540 geçti / 126 atlandı / 0 kaldı** (161 seçilmedi; 682 sn).
- Atlanan fazlası (ORTAK'ın 78'ine göre +48): worktree'de `scripts/node_modules` bağı yok (ORTAK §2: node sınamaları 48). Toplanan 14 666; ORTAK tabanı (14 643) + PK-6c (20) + BLR (39) = 14 702 beklenirdi: 36'lık fark bu pakette uzlaştırılmadı (aynı ortamda taban koşusu yok; kalan 0).
- Son kodla (`d0a1334f`, 09:48–09:59, yük 5,2 → 8,5): **14 546 geçti / 126 atlandı / 0 kaldı** (161 seçilmedi; 657 sn). Kalan yok; değişiklikten kaynaklı kırılma yok.

## Riskler

- (1) eş yerleşim tanımı boy + alan listesi (tip ipucu dahil) eşitliği. Amaç katkısı aynı olup yerleşimi farklı adaylar arasındaki eşitlik (ör. farklı dolgu, aynı ağırlıklı toplam) bu onarımın dışında; ölçülen örnekte yok.
- (2) onarım bulguları dosya sırasıyla birleştiriyor; aynı adlı işlevlerde adres artık hep sıralı dosya listesinin ilkinden (`deflate.c` < `deflate_0010521c.c`). Taban bu seçimi rastgele yapıyordu: tabanla kıyasta yorumun bulunduğu dosya değişebilir (sqlite3'te `uncompress.c` ↔ `uncompress_0010964c.c`); bu bugünkü olası çıktılardan biri.
- (3) Ghidra kaynaklı; ürün tarafında onarım yok. Bayt eşitlik kabullerinde `--gecici-ad-ayri` açılmazsa ≈ %5 koşuda (TAHMİN) zstd `FUN_001063c0` farkı görülebilir.
- Rapor anahtar sırası (`pipeline_result.json`, `report.md`): onarılmadı (`runner.py` listemde değil). Bu iki dosyayı bayt eşit isteyen kabul (varsa) gürültü görür.
- Kabul (2)'nin gerçek koşu kolu worktree'den koşuldu (ürün ağacı `urun-…` kurulmadı): koşu süresince `karadul/` değişmedi (mutasyon ve bayrak değişikliği koşular bittikten sonra).

## Bayrak kolu: `algoritma_adres_anahtari` (`d0a1334f`; yama `BLR__config.py.patch`; ek ön kayıt `c131636b`)

Ghidra'sız yeniden oynatma, aynı döküm (`ANA/s8_taban_0b27481e`), kapalı ↔ açık (`oynat --ayar binary_reconstruction.algoritma_adres_anahtari=true`; `ozet/bayrak_{zstd,sqlite3}.{json,md}`):

| İkili | Bulgu kapalı → açık | Ek bulgular | Farklı dosya (künye dışı): algoritma / diğer | Ad haritası |
|---|---|---|---|---|
| zstd | 10 → **12** | `deflate@0x0010521c`, `inflate@0x00105054` | 8 / 5 | bayt eşit |
| sqlite3 | 7 → **10** | `deflate@0x001085e4`, `inflate@0x0010895c`, `uncompress@0x0010964c` | 10 / 7 | bayt eşit |

- Ek ön kayıt: bulgu sayısı zstd 12 – 14 **tuttu** (12), sqlite3 8 – 12 **tuttu** (10); ad haritası bayt eşit **tuttu**; "başka `.c` farkı 0" **tutmadı**: yeni yorum satırları `import_thunks` parçalarının bölünmesini kaydırıyor (zstd `import_thunks_part3.c`, sqlite3 `part2–4`: işlevler parça değiştiriyor; `function_index.json` buna göre), ayrıca `algorithm_compositions.json` / `compositions.md` / `engineering_analysis.json` aynı adı ikinci kez listeliyor ("detection only restates the function's own name" 2 → 4).
- **Öntanım önerisi: kapalı kalsın.** Ek bulguların hepsi thunk / dış tanımın kendi adını ("deflate" işlevi → "zlib deflate") tekrar ediyor: bilgi taşımıyor, kompozisyon kaydında çift sayım yaratıyor. Belirlenimlilik onarım (2) ile zaten sağlandı. Daha yararlı iş (öneri, bu pakette değil): adı algoritmanın API adıyla aynı olan thunk / dış tanımları algoritma bulgusundan çıkarmak.

## Mutasyon

`scripts/measurement/mutation_specs_blr.json`: ön kayıt §4'ün 11 mutantı + 2 araç mutantı (geçici ad eşitliği sıra duyarlı; s8 seçeneği öntanımda uygulanır) + 3 bayrak mutantı. Son kodla **16 / 16 öldü**; ilk koşuda `blr_m16` (adres boşsa ada düşülmez) yaşadı → sınama eklendi (adressiz iki ayrı işlev adı). `git diff` her koşudan sonra temiz. Eski tanımlarda `solver.py`, `c_algorithm_id.py`, `s8_esitlik.py`'ye bakan `find` metinlerinin hepsi hâlâ tekil (bayatlayan yok).

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/BLR/`: yalnız `ozet/` (2,1 MB: özet JSON / MD, keşif ve kabul betikleri, `*.jsonl` ham kayıtları, künyeler, tam takım günlükleri, mutasyon çıktısı, aracın donmuş kopyası `belirlenim_olc_kopya.py`). Silinen: `once/` (6 gerçek koşu), `sonra/` (6 gerçek koşu), `oynat/` (19 yeniden oynatma), `oynat_s8/` (6), `bayrak/` (4); toplam `du` ≈ 9 GB görünür (klonlar dahil). Disk (`diskutil`, makine geneli): başta 722,0 GB, en yüksek 727,8 GB, sonda 718,3 GB.
- Worktree'de çalışma verisi bağları (ana ağaca; `urun_kos` için, 09:08:54): `sigs`, `vendor`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb` (izlenmeyen; SİLİNMEDİ, ORTAK §2).
- Scratchpad: `/private/tmp/claude-501/s/725962429313/scratchpad/blr/` (yama üretimi için `config.py` kopyaları + taslak sınama; < 1 MB).

## PAKET BİTTİ
