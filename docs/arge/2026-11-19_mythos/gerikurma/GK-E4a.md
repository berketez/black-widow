# GK-E4a — K2'nin girdi üreteci ve kapsam kapısı (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE4A.md`; ön kayıt `GK-E4a_on_kayit.md`; bağlayıcı kararlar A-46, A-47, A-49. Sert son 2026-12-02 12:45.

## Künye

- Dal `worktree-agent-abe53933373d09c9d`; taban `82595172`'den `git merge --ff-only 9762df07` (hızlı ileri sarma). `import karadul` worktree'yi gösteriyor (betikler worktree kökünden; scratch betiklerde `PYTHONPATH=$PWD`).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE4A/` (tanık üretimi dahil; `GKZ1/` yalnız okundu). Python `/opt/anaconda3/bin/python`; derleyici `/usr/bin/clang`.
- Başlangıç 09:57. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Yük 09:57'de 8,38 / 9,53 / 9,31 (14 çekirdek; bütün süreler "yük altında").

## Sıra 1 — yazma kotası (09:58 – 10:06; commit `970122b8`)

`zemin_korumali.calistir`'a iki kota (aşan süreç ağacı `SIGKILL`; sonuç `kota_asimi` = `kok` / `cagri`):

- **Kök başına toplam** (`KOK_KOTASI_MB` = 4 096; 5 GB kuralının altında): kökün gerçek boyu (`st_blocks`; bağ izlenmez; APFS klonu tam boyuyla sayılır) çağrı başında ve koşu boyunca yoklanır. Ölçüm eşzamanlı çağrılar arasında paylaşılır (en çok 2 sn yaşında; ölçüm pahalıysa 10 × süresi). Hızlı yazan süreç yoklama aralığının arkasına saklanamaz: son ölçümden beri çağrının yazdığı bayt eklenince kota aşılıyorsa kök hemen yeniden ölçülür. Kök baştan kotanın üstündeyse süreç hiç başlatılmaz.
- **Çağrı başına mantıksal yazma** (`CAGRI_YAZMA_KOTASI_MB` = 1 024): süreç ağacının `proc_pid_rusage` (`ri_logical_writes`) toplamı, 50 ms'de bir (`ctypes`; süreç başlatmaz).
- **Kendi sınaması** (`zemin_korumali.py sina`, korumalı kabukta kendi yazdığımız C denemesi; `GKE4A/ozet/kabuk_sinama.json`): beş sınama **5 / 5 tuttu**. Yeni (5): (a) çağrı kotası 16 MB, 512 MB yazmak isteyen süreç 17,2 MB'de öldürüldü (diskte 20 MB); (b) kök kotası = kökün boyu + 32 MB: 34,1 MB'de öldürüldü (diskte 38 MB); (c) kotası dolu kökte süreç başlatılmadı (dosya oluşmadı); (d) olumlu denetim: kota altındaki 8 MB yazıldı. İlk denemede (b) tutmadı (512 MB 1,4 sn'de yazıldı, paylaşılan ölçüm 2 sn'lik aralıkta bayattı): "yazılan bayt eklenince aşılıyorsa hemen ölç" kuralı bunun üstüne eklendi.
- Testler (`tests/test_gk_z1_zemin.py`, 16 → 26; program çalıştırmaz): kota kararı, hızlı yazan, dizin boyu (bağ izlenmez), ölçüm paylaşımı ve zorlama, dolu kökte `Popen` çağrılmaz, öntanımlar 5 GB'ın altında, `kota_asimi` sınıfı, sıkı tanık tanımı, kök dışı silme reddi, koşu kökü `GKZ1` değil.
- Aynı commit'te tanık üretimi için: koşu kökü ortam değişkeninden (`KARADUL_ZEMIN_KOKU`; öntanım `GKE4A/`), **sıkı tanık tanımı** (öldüren kararlı testler üretim sırasında hemen ikinci kez koşar; `iki_kosu`), ara ürün silme (bağlı test ikilileri, test çalışma dizinleri, yaşayan mutantın nesneleri: kökte yalnız tanıkların −O1 / −O2 nesneleri kalır), sqlite3 test dosyası başına dosya boyu sınırı 256 MB, ilk üç dosyanın üçü de zaman aşımıysa kalanı koşulmaz, eşzamanlı iş 3.

## Sıra 2 — geliştirme tanıklarının yeniden üretimi (10:07 – sürüyor)

- **zstd (10:07 – 10:22; 860 sn, 3 işçi, yük 9–12):** kapsam 1 679 işlevin 853'ü, kapsanan + simgeli 482 (GK-Z1: 853 / 482, aynı). 320 işlev: öldü **80**, yaşadı 128, çökme 82, derlenmedi 17, bayt eşit 5, aday yok 8 — **GK-Z1'in sayımıyla birebir** (sınıfı farklı işlev 0 / 320, mutant kimliği farklı 0). Sıkı tanım: 80 / 80 ikinci koşuda aynı testle yine öldü (GK-Z1'in ayrı ikinci koşusunda 1 tanık çökmeye dönmüştü; burada dönmedi).
- **"Önce" ölçümü, zstd (10:25; adım `once` = GK-E3 motoru, 41,7 sn):** `fark_var` 10 / arayüz 17 / `fark_yok` 6 / `hükümsüz` 47; hüküm imzası `140515db9e5b889b…` — **GK-Z1'in imzasıyla birebir** (GK-E3 kuralları zstd tanıklarında hiçbir hükmü değiştirmedi).
- **sqlite3 (10:22 – sürüyor):** kapsam 2 011 / 1 444, kapsanan + simgeli 1 183 (GK-Z1: aynı).

## Sıra 3 — `hükümsüz` dökümü ("önce"; zstd)

zstd'de 160 hücrenin 98'i hükümsüz (GK-Z1'le aynı): yerleştirme "işlevden ayrılmış parça" **84**, küme dışı komut SIMD **11**, işlev simgesi yok **2**, adım bütçesi **1**.

- **Bu pakette kapanmadı: işlevden ayrılmış parça (84 hücre; zstd tanıklarının hükümsüzlüğünün ana nedeni).** İki yol tartıldı: (i) parçayı gövdeyle birlikte yerleştirmek (yerleştirici + öykünücünün "gövde" tanımı çok parçalı olur; `yerlestir.py` üreteç gerektirmediği için bu paketin izni dışında), (ii) parçaya dalı "olay" saymak. (ii) **kabul yönlüdür**: mutasyon soğuk parçanın İÇİNDEYSE (hata / assert yolu) iki tarafın sıcak gövdesi aynı kalır ve K2 `fark_yok` der; A-48 gereği ayrı ön kayıt + N1 ister. Yazılmadı; GK-E4b'den önce ayrı paket olarak önerilir (parça içeriği de karşılaştırılarak).
- SIMD (11) ve simge yok (2): motorun güvenilir kümesi ve derleyicinin satır içine alması; bu paketin işi değil.
- Üreteç yeni `hükümsüz` nedenleri ekler: `kapsam: …` (kapı) ve `tek taraf hükümsüz (ek girdi): …`; dökümleri Sıra 6'da.

## Sıra 4 — ön kayıt (10:22; commit `51f278a0`)

`GK-E4a_on_kayit.md`: yöntem, geliştirme / sınama ayrımı, sabitler, eşik seçim kuralı (ızgara + "Ölçüm 1'de geçen pay ≥ %60" kısıtı), G1–G10. Üretecin hiçbir "sonra" ölçümü görülmeden commit'lendi (o anda bilinen: GK-Z1'in sayıları, kota sınaması, zstd tanık sayımı).

## Sıra 5 — üreteç ve kapsam kapısı (kod: `80a5a83d`, `606e0e3a`, `d488f343`, `84a3eddf`)

Hepsi `karadul/reconstruction/gerikurma/oykun.py`'de; `yerlestir.py` ve `goruntu.py`'ye dokunulmadı (üreteç gerektirmedi).

**Tasarım kararları ve gerekçeleri:**

1. **Kaynak izleme = "girdi ↔ durum eşleşmesi"** (bulanık sınamadaki REDQUEEN fikrinin belirlenimci, bütçeli hâli). Karşılaştırma komutu yürütülmeden hemen önce işlenenleri okunur (`kiyas_coz`: `cmp` / `cmn` / `subs` / `adds` anlık ve yazmaç, `ccmp` / `ccmn`, `cbz` / `cbnz`, `tbz` / `tbnz`, `tst`). İşlenenin değeri o çalıştırmanın **yönlendirilebilir kaynaklarında** aranır: tembel bellekten taze yüklenen sözcük (en yakın yükleme önce), çağrı dönüşü, argüman yazmacı. Eşleşme birebir, işaret genişletmeli ya da işlevin kendi küçük sabitleriyle doğrusal (işlenen = kaynak ± c; `switch`'in `sub w8, w1, #100`'ü). Seçilmeyen yol: P-code düzeyinde leke izleme (öykünücünün aritmetiğini sarmak gerekir; yavaş ve bu paketin süresine sığmaz) ve simgesel yürütme (SMT yasak). Yanlış eşleşme yalnız bütçe harcar: üretilen girdi iki tarafa birebir aynı verilir, hüküm yine gözlem modelinden çıkar.
2. **Hedef = değer düzeyi kapsam** (G-8: eşitlik ve ±1), dal yönü değil. Her karşılaştırma noktası için görülen ilişki kümesi tutulur (`0`, `−1`, `+1`; `cbz` için sıfır / sıfır dışı; bit; maske); eksik hedef için kaynağa c, c − 1, c + 1 yazılır. Bu, dal yönü kapsamını içerir (iki yön de bu üç değerden biriyle görülür) ve "`<` → `<=`" sınıfını (yalnız eşitlikte ayrışır) doğrudan hedefler; karşılaştırmayı tüketen dalı bulmak için veri akışı gerekmez. Küçük aralık denetiminde (`x − c ≤ n`, n ≤ 64) 0 … n taranır: atlama tablolu `switch`'in kollarının kendi karşılaştırması yoktur.
3. **Yapılı bellek iki katman:** (a) kip (tembel belleğin tamamı için kural: sıfır, tek tip bayt, işaretçi, küçük alan, UTF-8, metin), 16 sabit girdi; (b) yönlendirme (tek sözcüğün baytları; girdinin `bellek` alanı; çağrı devrine bağlı). İşaretçi onarımı (c) bunların üstüne: tuzak adresine en yakın 64 bitlik kaynağa bölge işaretçisi.
4. **Taban girdileri değişmedi** (test: imza sabit). 64 taban girdisinde GK-E1'in kuralı aynen; ek girdiler ancak taban hükümsüz / kesin fark vermeden bittiyse koşar. Sonuç: tabanın `fark_var` ve `hükümsüz` hükümleri yapım gereği aynı kalır; değişebilen yalnız `fark_yok` / arayüz hükümleridir (→ `fark_var`, arayüz, `hükümsüz`).
5. **Ek girdide hükümsüz:** iki taraf aynı nedenle hükümsüzse girdi atlanır (yeni yol SIMD'ye / bütçeye vardı; çifti bütünüyle hükümsüz saymak üretecin her derinleşmesini cezalandırırdı). Tek taraf hükümsüzse taraflar ayrışmıştır: kalan girdiler yine koşar (karşı örnek çıkarsa hüküm odur), çıkmazsa çift `fark_yok` DEĞİL `hükümsüz`dür. İlk yazımda tek taraf hükümsüz döngüyü kesiyordu; zstd geliştirme kümesinde bir tanığın `fark_var`'ı bu yüzden `hükümsüz`e düştü (adım `kiyas` 14 → adım `tuzak` 13), düzeltildi (`84a3eddf`).
6. **Kapı ret yönlü ve basit:** iki tarafın küçüğünde komut kapsamı ve iki yönü görülen koşullu payı (koşullu seçim dahil; `kapsam_ozeti` GK-E2'den beri öyle sayıyor). "Farklı komutlar yürütüldü mü" ölçütü (GK-Z1'in yan sayısı) kapıya ALINMADI: ürün yolunda aday ile özgünün gövdeleri baştan sona farklıdır, hizalama anlamsızlaşır; yalnız tanık incelemesinde kayıt olarak kullanılır (`fark_komutu`).

**Testler** (`tests/test_gk_e4a_uretec.py`): saf 29 (komut çözümü ve bit maskesi, etiket, taban girdilerinin imzası, kipler, yapılı girdiler, çağrı dönüşü, yönlendirme, kaynak arama, üretecin hedef / geri besleme / deneme sınırı / bütçe / ikinci işlenen / sıfır / bit / maske dalları, işaretçi onarımı, kapı kararı, koşullu seçimin dal sayılması, adımların tek tanımı, sabitlerin tek yerde olması, A-46 durağan sınaması, çift döngüsü sahte öykünücüyle: ek girdiler, kapı, tek taraf / simetrik hükümsüz, anahtarlar), öykünücülü 9 (`KARADUL_OYKUN_TESTI=1`): GK-Z1'in altı yanlış kabul sınıfının yapay çiftleri (eşitlik sınırı, `switch` kolu, sıfır alanlar, bellekteki işaretçi, çağrı dönüşü, tek tip bayt dizisi: üreteç kapalıyken `fark_yok`, açıkken karşı örnekle yakalanır), aynı kodun iki derlemesi (yanlış alarm yok, kapıdan geçer), ulaşılamayan fark (kapısız `fark_yok`, kapılı `hükümsüz: kapsam`), iki koşu aynı hüküm.

## Sıra 6 — geliştirme kümesi: üretecin adım adım katkısı (10:25 – 10:44; Ghidra kuyruğu; `GKE4A/ozet/{zstd,sqlite3}_k2_ana_<adım>.json`, `rapor_ana.json`)

Aynı kod, anahtarlar adım adım açılarak (`zemin_olc.py k2 --adim`; adımların tanımı `oykun.URETEC_ADIMLARI`). Mutant düzeyi (iki hücrenin en kesini); yanlış kabul = `fark_yok` / hükümlü ve / bütün tanıklar; parantezde tek taraflı %95 üst sınır (Clopper–Pearson). "Önce" = bugünkü main'in motoru (GK-E3 kuralları açık).

| Adım | Program | Tanık | `fark_var` | arayüz | `fark_yok` | `hükümsüz` | yanlış kabul / hükümlü | / bütün tanıklar |
|---|---|---|---|---|---|---|---|---|
| **önce** | yalnız zstd | 80 | 10 | 17 | 6 | 47 | 6 / 33 = %18,2 (%32,8) | 6 / 80 = %7,5 (%14,3) |
| | sqlite3 | 44 | 22 | 8 | 8 | 6 | 8 / 38 = %21,1 (%34,8) | 8 / 44 = %18,2 (%30,4) |
| | **zstd + sqlite3** | 124 | 32 | 25 | **14** | 53 | **14 / 71 = %19,7 (%29,1)** | 14 / 124 = %11,3 (%17,1) |
| + yapılı bellek | yalnız zstd | 80 | 11 | 17 | 5 | 47 | 5 / 33 = %15,2 (%29,3) | %6,3 (%12,7) |
| | sqlite3 | 44 | 22 | 8 | 8 | 6 | 8 / 38 = %21,1 (%34,8) | %18,2 (%30,4) |
| | zstd + sqlite3 | 124 | 33 | 25 | 13 | 53 | 13 / 71 = %18,3 (%27,5) | %10,5 (%16,2) |
| + yönlendirilmiş sabit | yalnız zstd | 80 | 14 | 17 | 2 | 47 | 2 / 33 = %6,1 (%17,9) | %2,5 (%7,7) |
| | sqlite3 | 44 | 27 | 8 | 3 | 6 | 3 / 38 = %7,9 (%19,2) | %6,8 (%16,7) |
| | zstd + sqlite3 | 124 | 41 | 25 | 5 | 53 | 5 / 71 = %7,0 (%14,2) | %4,0 (%8,3) |
| + işaretçi onarımı | zstd + sqlite3 | 124 | 41 | 25 | 5 | 53 | 5 / 71 = %7,0 (%14,2) (değişmedi) | %4,0 (%8,3) |
| + kapı (yer tutucu eşik 0,5 / 0,25) | zstd + sqlite3 | 124 | 41 | 25 | 1 | 57 | 1 / 67 = %1,5 (%6,9) | %0,8 (%3,8) |
| **+ kapı (dondurulan eşik 0,3 / 0,75; dondurulmuş motor)** | yalnız zstd | 80 | 14 | 17 | **0** | 49 | **0 / 31 = %0 (%9,2)** | 0 / 80 (%3,7) |
| | sqlite3 | 44 | 27 | 8 | **0** | 9 | **0 / 35 = %0 (%8,2)** | 0 / 44 (%6,6) |
| | **zstd + sqlite3** | 124 | 41 | 25 | **0** | 58 | **0 / 66 = %0 (%4,4)** | 0 / 124 (%2,4) |

- **"Önce" sağlaması:** birleşik `fark_yok` 14, `hükümsüz` 53, hükümlülerde 14 / 71 = %19,7 — GK-Z1'in sayılarıyla aynı. zstd'nin hüküm imzası `140515db9e5b889b…` GK-Z1'inkiyle birebir. sqlite3'te tek fark GK-E3'ün bellek tuzağı kuralından: `sqlite3_stricmp` tanığı `fark_var` → arayüz (GK-Z1: 23 / 7; bugün 22 / 8). Aynı 14 `fark_yok` tanığı.
- **Katkılar:** yapılı bellek +1 tanık (zstd `ZSTD_CCtx_setParametersUsingCCtxParams`: sıfır bellekli ilk yapılı girdi); yönlendirilmiş sabit **+8** (zstd `getcBlockSize`, `ldm_skipRawSeqStoreBytes`, `DCtx_setParameter`; sqlite3 `PagerSharedLock`, `Utf8Read`, `FixInit`, `accessPayload` → `fark_var`; `ColumnIndex` → arayüz); işaretçi onarımı tek başına **+0** (onarım girdileri koşuyor — tanık başına 3–27 — ama mutant düzeyinde hüküm değiştirmedi; olası neden: 64 bitlik `cbz` hedefinin "sıfır dışı = geçerli işaretçi" önerisi aynı işi görüyor. Ölçülmedi: onarımın tek başına, yönlendirilmiş sabit olmadan katkısı); kapı kalan 5'in 4'ünü (yer tutucu eşikle) / 5'ini (dondurulan eşikle) `hükümsüz`e çevirir.
- **GK-Z1'in 14 `fark_yok` tanığı tek tek** (kapı kapalı, adım `tuzak`; kapsam = komut / koşullu, iki tarafın küçüğü, −O1 hücresi):

| # | İşlev | GK-Z1'in sınıfı | Sonuç | Karşı örnek girdi | Kapsam |
|---|---|---|---|---|---|
| 1 | zstd `ZSTD_getcBlockSize` | eşitlik sınırı `srcSize == 3` | **`fark_var`** (kanal a) | 82 (kıyas) | 0,79 / 0,67 |
| 2 | zstd `ZSTD_CCtx_setParametersUsingCCtxParams` | iki alan birden sıfır | **`fark_var`** (kanal c) | 64 (yapılı: sıfır bellek) | 0,80 / 0,67 |
| 3 | zstd `ZSTD_isRLE` | tek tip bayt dizisi + açılmış döngü sınırı | `fark_yok` kaldı → dondurulan kapıda `hükümsüz` (koşullu 0,71 < 0,75) | — (202 girdi; bütçe doldu) | 0,94 / 0,71 |
| 4 | zstd `ZSTD_ldm_skipRawSeqStoreBytes` | bellekteki işaretçi geçersiz | **`fark_var`** (kanal c; −O2 hücresi hükümsüz) | 98 (kıyas) | 0,94 / 0,57 |
| 5 | zstd `ZSTD_CCtxParams_setParameter` | `switch` kolu 1010 | `fark_yok` kaldı → kapıda `hükümsüz` | — (208 girdi; bütçe doldu) | 0,25 / 0,17 |
| 6 | zstd `ZSTD_DCtx_setParameter` | `switch` kolu 100 | **`fark_var`** (kanal c) | 141 (kıyas) | 0,80 / 0,49 |
| 7 | sqlite3 `sqlite3PagerSharedLock` | yol koşulmadı (`rc != SQLITE_OK`) | **`fark_var`** (kanal a) | 115 | 0,40 / 0,12 |
| 8 | sqlite3 `sqlite3Utf8Read` | UTF-8 devam baytı | **`fark_var`** (kanal a) | 87 | 0,72 / 0,17 |
| 9 | sqlite3 `sqlite3FixInit` | bellekteki işaretçi geçersiz | **`fark_var`** (kanal c) | 82 | 1,00 / 0,00 |
| 10 | sqlite3 `accessPayload` | yol koşulmadı | **`fark_var`** (kanal a) | 176 | 0,57 / 0,25 |
| 11 | sqlite3 `sqlite3ColumnIndex` | bellekteki işaretçi geçersiz | **arayüz** (kanal d) | 82 | 1,00 / 0,75 |
| 12 | sqlite3 `sqlite3ExprCodeTarget` | `switch` kolu koşulmadı | `fark_yok` kaldı → kapıda `hükümsüz` | — | 0,04 / 0,03 |
| 13 | sqlite3 `sqlite3Insert` | yol koşulmadı | `fark_yok` kaldı → kapıda `hükümsüz` | — | 0,06 / 0,04 |
| 14 | sqlite3 `whereLoopAddBtree` | yol koşulmadı | `fark_yok` kaldı → kapıda `hükümsüz` | — | 0,18 / 0,11 |

- **Kalan 5'in sınıfı (elle inceleme; `kalan.py` dökümü + `fark_komutu` kaydı): 5 / 5 üreteç.** (5), (12), (13), (14): büyük işlev (768 komut / 101 koşullu ve üstü); 128 girdilik bütçe ilk düzeylerde bitiyor (5'te 28 karşılaştırma noktasının 9'u tam), mutasyonun yolu hiç koşulmuyor. (3) `ZSTD_isRLE`: yol koşuyor (komut %94), ayıran durum üretilmiyor: mutant açılmış döngünün her turunda bir sözcük fazla okur; fark ancak "ilk 32 bayt tek tip, 33.–40. bayt başka" içeriğinde görünür. Üreteç bir karşılaştırma noktasının yalnız İLK yürütülüşündeki işleneni hedefliyor; döngünün sonraki turundaki sözcüğü ayrı hedeflemiyor (tek tip bellek kipinde her tur eşit; yönlendirme ilk sözcüğü bozuyor). `fark_komutu` kaydı: (3)'te −O1'de iki gövdenin tek farklı komutu iki tarafta da yürütüldü (yol koştu, ayıran içerik yok); (5)'te 155 farklı komutun 21'i yürütüldü (yerleşim kayması; mutasyonun kolu koşmadı). Gözlem modeli (b), çağrılanın içi (c), başka (d): **0**.
- **Süre (hücre başına, yük 8–12):** önce ortanca 0,01 sn / %95 0,6 sn; üreteçle ortanca 0,01 sn / %95 4,1 sn (ortanca hükümsüz hücrelerden; hükümlü hücrede 0,2–2 sn; en uzun `ZSTD_isRLE` 10 sn). 124 tanık × 2 hücre: 67 sn → 140 sn.

## Sıra 7 — geriye gitme denetimleri, dondurmadan önce (10:37 – 10:50)

- **Ölçüm 1 (K1'in bayt eşit dediği 200 işlev; `olc1_{once,tuzak}.json`):** önce `fark_yok` 192 / `hükümsüz` 8 (imza `dd8077ad7bf0225d…` = GK-E3'ün Ölçüm 1 imzası: adım `once` GK-E3 motorunu birebir veriyor). Üreteç açık, kapı kapalı: **`fark_var` 0 / 200**, `fark_yok` 192 → 192, `hükümsüz` 8 → 8 (aynı 8 çift: adım bütçesi 3, değişmez veri kopyası 3, SIMD 2); değişen çift 0. Süre çift başına ortanca 0,18 → 0,28 sn, %95 0,36 → 1,64 sn, en çok 7,3 sn (koşu 48 → 114 sn; yük 8–9).
- **N1 (GK-E2'nin `n1` kolu: GK-D küçük tree kümesinin ilk 100 işlevinin 90 mutantı × −O1 / −O2 = 180 hücre; `n1_e4a.json`; `--kural e4a`: kapalı = GK-E3 motoru, açık = üreteç + kapı; 10:44 – 10:50, 344 sn; dondurmadan önceki motor `84a3eddf`, kapı yer tutucu eşikle 0,5 / 0,25):** kapalı kol GK-E3'ün sayısını verdi (`fark_var` 73 / arayüz 23 / `fark_yok` 51 / `hükümsüz` 33). **`fark_var → fark_yok` geçişi 0** (`fark_var` 73 → 73 aynen). `fark_yok` 51 hücrenin 18'i `fark_var`, 8'i arayüz, 6'sı `hükümsüz` (kapsam), 19'u `fark_yok` kaldı; arayüz → `fark_var` 1. Yakalama: `fark_var` **73 → 92** hücre, `fark_var` + arayüz 96 → 122 / 180. GK-E1 küçük sınamasının (10 işlev) N1 hücreleri bu 180'in alt kümesidir (aynı küme dosyası, ilk 10 işlev: 18 hücre); P(c) / P(a) / P(b) kolları dondurmadan sonra (Sıra 10). **Dondurulan eşikle (0,3 / 0,75; aynı çıktının kapsam kaydından çevrimdışı):** `fark_yok` 51 hücre → `fark_var` 18, arayüz 8, `hükümsüz` (kapsam) 13, `fark_yok` 12; mutant düzeyinde (90 mutant) `fark_var` 37 → 47, arayüz 12 → 15, `fark_yok` 25 → 6, `hükümsüz` 16 → 22. Kalan 12 `fark_yok` hücresinin kapsamı yüksek (komut ≥ 0,99, koşullu ≥ 0,83): N1 mutantları testle öldürülmüş değil, aralarında gerçekten eşdeğer olan var (Ç-3); tek tek incelenmedi. Süre hücre başına ortanca 0,14 → 0,15 sn, %95 1,1 → 6,7 sn, en çok 15,1 sn.
- **Öykünücülü testler (dondurulan motorla, `oykun.py` sha256 `a3282ff7ac5577e8…`; 10:49 – 10:50, Ghidra kuyruğu):** GK-E1 44 + 12, GK-E2 24, GK-E3 25, GK-E4a 39 = **144 / 144 geçti** (S1–S6 beklentileri aynen; aynı kodun iki derlemesi dondurulan eşikle kapıdan geçiyor).

## Sıra 8 — eşik seçimi ve DONDURMA (10:43 – 10:51)

Ön kaydın kuralı geliştirme verisine uygulandı (`GKE4A/ozet/esik_sec.py` → `esik_secimi.json`; girdi: geliştirme tanıklarının kapısız K2'si + Ölçüm 1'in kapısız çıktısı):

| koşullu eşiği ↓ / komut eşiği → | 0,3 | 0,4 – 0,9 |
|---|---|---|
| 0 | 2 | 1 |
| 0,25 | 1 | 1 |
| 0,5 | 1 | 1 |
| **0,75** | **0** | 0 |

(hücre: geliştirme tanıklarında kalan `fark_yok`; Ölçüm 1'de kapıdan geçen pay her noktada 192 / 192 = %100.)

- **Seçilen: komut ≥ 0,3 ve koşullu ≥ 0,75** (kalan `fark_yok` 0; eşitlikte en gevşek nokta). `oykun.KAPSAM_KOMUT_ESIGI` = 0,3, `KAPSAM_DAL_ESIGI` = 0,75.
- **Bu seçimin zayıflığı (ön kayıt kuralı aynen uygulandı; yorum):** (1) Ölçüm 1 kısıtı hiç bağlayıcı olmadı: K1'in bayt eşit dediği işlevler küçük, kapsamları tam (192'sinin 192'sinde komut ve koşullu payı 1,0); kural kapının bedelini görmedi. (2) Koşullu eşiğini 0,5'ten 0,75'e çeken tek tanık `ZSTD_isRLE`'dir (koşullu payı 0,71). Yani eşik geliştirme kümesinin tek gözlemine oturuyor; gerçek bedeli Ölçüm 2'de ölçülür (Sıra 10) ve eşik ızgarasının tamamı orada ayrıca verilir (GK-E4b'nin kararı için).
- Dondurulan sabitler (test `test_dondurulmus_esikler`): `N_GIRDI` 64, `N_YAPILI` 16, `N_YONLU` 128, `HEDEF_DENEME` 2, `TUZAK_DENEME` 2, `ARALIK_SINIRI` 16, `ARALIK_UST` 64, `KAYNAK_ARAMA` 96, `IZ_NOKTA_SINIRI` 3, `YONLU_SURE_PAYI` 0,5, eşikler 0,3 / 0,75. Bütçe küçültülmedi (çift başına %95 < 10 sn).

(ölçümler aşağıya eklenecek)

## Üretecin bilinen sınırları (ölçülmüş ya da yapım gereği; sonraki pakete)

1. **Döngünün sonraki turları hedeflenmiyor:** hedef anahtarı (taraf, karşılaştırma noktası); nokta her çalıştırmada ilk yürütülüşündeki işlenenle hedeflenir. `ZSTD_isRLE` bu yüzden kaldı. Onarım: anahtara yürütülüş sırasını eklemek (bütçeyi büyütür; ayrı ön kayıt).
2. **Bütçe büyük işlevde ilk düzeylerde bitiyor** (`N_YONLU` 128; genişlik öncelikli kuyruk): 700+ komutluk `switch` gövdelerinde (zstd `CCtxParams_setParameter`, sqlite3 `ExprCodeTarget`, `Insert`, `whereLoopAddBtree`) kapsam %3–%26'da kalıyor; bunları kapı `hükümsüz` yapıyor (doğru davranış, ama hüküm yok).
3. **Çözülmeyen karşılaştırma biçimleri:** maskeden sonra karşılaştırma (`and` + `cmp`: işlenen = kaynak & maske; kaynak eşleşmez), kaydırmalı yazmaç işleneni, `tst` yazmaç, kayan nokta karşılaştırması (`fcmp`), koşullu seçimin koşulu bayraktan başka yerden geliyorsa. Yığından gelen argümanlar (9. argüman ve sonrası) yalnız tembel bellek üstünden yönlendirilir.
4. **Kaynak eşleşmesi değerle yapılır:** aynı değeri taşıyan iki kaynaktan yanlışı seçilebilir (yalnız bütçe kaybı). Hesaplanmış işlenenin (toplam, çarpım, karma) kaynağı bulunmaz.
5. **G-8'in "döngüde 0 / 1 / çok yineleme" raporu yazılmadı.** Değer düzeyi kapsam (`kapsam.uretec.kiyas_noktasi` / `kiyas_tam`) kayıtta; kapıya alınmadı.
6. **Gözlem modelinin bilinen açıkları üreteçle kapanmaz** (S1: çağrılanın okuduğu çerçeve içeriği, S3y: yığın argümanı; `tests/test_gk_e1_oykun.py` beklentileri aynen `fark_yok`): bu iki zeminde (GK-Z1 ve bu paket) öyle bir tanık çıkmadı, ama yapay çiftleri duruyor.

## A-49'un altı koşulu ve A-46 — nasıl sağlandı

1. **Yalnız kaynağından burada derlenen zstd 1.5.7 ve sqlite3 3.46.1** (`kimlik_v1/x_libzstd`, `x_sqlite3`; APFS klonu `GKE4A/` köküne, korumalı kabukta). tree'nin takımı yok (GK-Z1). redis'e ve başka programa dokunulmadı; indirilmiş / paketlenmiş hiçbir ikili çalıştırılmadı.
2. **Her süreç `zemin_korumali.calistir` → `sandbox-exec`** (ağ kapalı, yazma yalnız `GKE4A/` kökü, gizli dizin okunmaz; süre, bellek 8 192 MB, dosya boyu 2 048 MB — sqlite3 testlerinde 256 MB —, bu paketle kök ve çağrı yazma kotası). Kendi sınaması 5 / 5.
3. **Yalnız ölçüm:** ürün yolunda (analiz, geri kurma, kabul) hiçbir şey çalıştırılmadı. K2 / K1 hükmü nesne dosyaları üstünde Ghidra'nın yorumlayıcısında (A-46: yalnız P-code yorumlama; hiçbir nesne / ikili işlemcide koşmadı). Üreteç `oykun.py`'ye süreç başlatan ya da çeviren öykünücü içe aktaran hiçbir şey eklemedi (durağan test `test_a46_uretec_surec_baslatmaz`; GK-E1'in durağan testleri aynen geçiyor).
4. **Çalışan şey takımın kendisi:** zstd `fuzzer`, `zstreamtest` (iki kip; tohum + yineleme sayısı); sqlite3 `testfixture` + GK-Z1'in 15 `.test` dosyası. Ağ / kök / kurulum isteyen test görülmedi. sqlite3 takımının yorumlayıcısı yine anaconda Tcl 8.6 (GK-Z1'in yargısı; Berke'ye soruldu, cevap bekleniyor): **sqlite3 sayıları her tabloda ayrı satırda, her sonuç "yalnız zstd" ve "zstd + sqlite3" diye iki biçimde.**
5. **Paket kurulmadı, ağa çıkılmadı.** Eksik araç çıkmadı.
6. **Durağan sınama:** `zemin_olc.py` süreç başlatan modül içe aktarmıyor (ara ürünü `shutil.rmtree` ile kendi kökünde siler; kök dışı silme reddedilir, testli); `zemin_korumali.py`'de tek süreç başlatma noktası `subprocess.Popen(komut_dizisi(...))`. `tests/test_gk_z1_zemin.py` 26 / 26.
