# GK-E4a — K2'nin girdi üreteci ve kapsam kapısı (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE4A.md`; ön kayıt `GK-E4a_on_kayit.md`; bağlayıcı kararlar A-46, A-47, A-49. Sert son 2026-12-02 12:45.

## Sonuç (kapanış 11:50; ayrıntı aşağıdaki sıralarda)

- **Sınama kümesi (dondurulmuş motor, bir kez ölçüldü): yanlış kabul hükümlülerde 1 / 36 = %2,8 (tek taraflı %95 üst sınır %12,5); bütün tanıklarda 1 / 54 = %1,9 (üst %8,5). Yalnız zstd 0 / 10 (üst %25,9); 0 / 24 (üst %11,7).** Aynı kümede üreteçsiz motor 11 / 39 = %28,2.
- **Geliştirme kümesi: 14 / 71 = %19,7 → 0 / 66 (üst %4,4).** Üreteç tek başına 14 → 5; kalan 5'i kapı `hükümsüz` yaptı.
- Kalan tek sınama `fark_yok`'u (`rebuildPage`) üreteç sınıfı: mutasyonlu komut hiçbir girdide yürümedi. Üreteç dışı sınıf kalanlarda yok.
- Geriye gitme yok: Ölçüm 1 `fark_var` 0 / 200; N1 `fark_var → fark_yok` 0 / 180; Ölçüm 2'de `fark_var` kaybı 0.
- **Üç uyarı:** (1) G8 Ölçüm 2'de tutmadı — ek girdilerin süre payı duvar saatine bağlı, 1 / 200 çiftte koşulan girdi sayısı iki koşuda farklı (hüküm sınıfı aynı); onarılmadı (dondurma). (2) Üreteç eşdeğer çiftlerde `fark_var`'ı artırıyor (küçük sınama 15 / 60 → 20 / 60): bilinen yanlış ret sınıflarını daha çok açığa çıkarıyor. (3) zstd sınama kümesi üreteci sınamıyor (10 hükümlü tanığın 10'u tabanda yakalanıyor); iyileşmenin kanıtı sqlite3'te, o da Tcl 8.6 sorusuna bağlı.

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

## Sıra 2 — geliştirme tanıklarının yeniden üretimi (10:07 – 10:38)

- **zstd (10:07 – 10:22; 860 sn, 3 işçi, yük 9–12):** kapsam 1 679 işlevin 853'ü, kapsanan + simgeli 482 (GK-Z1: 853 / 482, aynı). 320 işlev: öldü **80**, yaşadı 128, çökme 82, derlenmedi 17, bayt eşit 5, aday yok 8 — **GK-Z1'in sayımıyla birebir** (sınıfı farklı işlev 0 / 320, mutant kimliği farklı 0). Sıkı tanım: 80 / 80 ikinci koşuda aynı testle yine öldü (GK-Z1'in ayrı ikinci koşusunda 1 tanık çökmeye dönmüştü; burada dönmedi).
- **"Önce" ölçümü, zstd (10:25; adım `once` = GK-E3 motoru, 41,7 sn):** `fark_var` 10 / arayüz 17 / `fark_yok` 6 / `hükümsüz` 47; hüküm imzası `140515db9e5b889b…` — **GK-Z1'in imzasıyla birebir** (GK-E3 kuralları zstd tanıklarında hiçbir hükmü değiştirmedi).
- **sqlite3 (10:22 – 10:38; üretim 909 sn, 3 işçi; GK-Z1'de 4 işçiyle 1 565 sn):** kapsam 2 011 / 1 444, kapsanan + simgeli 1 183 (GK-Z1: aynı); 15 test dosyası 16 912 test, taban 15 / 15 geçti (dosya başına en çok 3 MB yazma). 160 işlev: öldü **44**, yaşadı 70, çökme 24, zaman aşımı 2, derlenmedi 10, bayt eşit 7, aday yok 3 — **GK-Z1'in sayımıyla birebir** (sınıfı farklı işlev 0 / 160, mutant kimliği farklı 0). Sıkı tanım: 44 / 44. Kota aşımı 0; GK-Z1'de 12 GB yazan mutant (`sqlite3Insert`, `39abe73c0dfe`) yine öldü (`select1`, `trigger1`), yedi test dosyasında 256 MB dosya boyu sınırında kesildi (≈ 5 sn / dosya), çalışma dizinleri hemen silindi: koşu kökü ölçülen anlarda (10:33, 10:38) 0,62–0,63 GB'tı. "İlk üç dosya zaman aşımıysa kes" kuralı bir mutantta devreye girdi (sınıfı GK-Z1'deki gibi zaman aşımı).
- **"Önce" ölçümü, sqlite3 (10:40):** 22 / 8 / 8 / 6 (GK-Z1: 23 / 7 / 8 / 6; tek fark GK-E3'ün bellek tuzağı kuralı, Sıra 6).
- **Sağlama sonucu:** tanık sayımı iki programda GK-Z1'le aynı (80 + 44 = 124); "önce" K2'de `fark_yok` 14 ve `hükümsüz` 53 aynı; hükümlülerde 14 / 71 = %19,7 aynı.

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

**Testler** (`tests/test_gk_e4a_uretec.py`): saf 30 (komut çözümü ve bit maskesi, etiket, taban girdilerinin imzası, kipler, yapılı girdiler, çağrı dönüşü, yönlendirme, kaynak arama, üretecin hedef / geri besleme / deneme sınırı / bütçe / ikinci işlenen / sıfır / bit / maske dalları, işaretçi onarımı, kapı kararı, koşullu seçimin dal sayılması, adımların tek tanımı, sabitlerin tek yerde olması, A-46 durağan sınaması, çift döngüsü sahte öykünücüyle: ek girdiler, kapı, tek taraf / simetrik hükümsüz, anahtarlar), öykünücülü 9 (`KARADUL_OYKUN_TESTI=1`): GK-Z1'in altı yanlış kabul sınıfının yapay çiftleri (eşitlik sınırı, `switch` kolu, sıfır alanlar, bellekteki işaretçi, çağrı dönüşü, tek tip bayt dizisi: üreteç kapalıyken `fark_yok`, açıkken karşı örnekle yakalanır), aynı kodun iki derlemesi (yanlış alarm yok, kapıdan geçer), ulaşılamayan fark (kapısız `fark_yok`, kapılı `hükümsüz: kapsam`), iki koşu aynı hüküm.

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
- **`hükümsüz` dökümü önce → sonra (mutant düzeyi; 124 tanık):** önce 53 (%42,7) = işlevden ayrılmış parça 42 + SIMD 9 + işlev simgesi yok 2; sonra 58 (%46,8) = aynı 53 + **kapsam kapısı 5**. Bu pakette kapanan hükümsüz yok (Sıra 3); üreteç mutant düzeyinde yeni "tek taraf hükümsüz" üretmedi (hücre düzeyinde 1: `ZSTD_ldm_skipRawSeqStoreBytes` −O2, mutantın sonsuz döngüsü adım bütçesine takılıyor; −O1 hücresi `fark_var`).
- **Üretecin sayımı (kapı kapalı adım; 160 hücre, sayılan 9 821 girdi):** yapılı girdi 1 186, yönlendirilmiş girdi 3 132 (kıyas 2 198, aralık 348, işaretçi onarımı 586; önerilen 3 436 / 552 / 999); iki tarafta aynı nedenle hükümsüz olup atlanan girdi 44, tek taraf hükümsüz 12. Görülen karşılaştırma noktası 706 (taraf a), üç hedefi de görülen 300 (%42). **"Bellekteki işaretçi geçersiz → erken tuzak" sınıfı:** çalıştırmaların 3 573'ü (taraf a) bellek tuzağıyla bitti (sayılan girdinin ≈ %36'sı; taban girdileri dahil).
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

**Dondurma commit'i `6d606791` (10:50:39).** Dondurulan motor: `oykun.py` sha256 `a3282ff7ac5577e8…`. Bu commit'ten sonra `oykun.py`, `zemin_olc.py`, `zemin_korumali.py`, `k2_*.py` değişmedi.

## Sıra 9 — dondurulmuş motorla geriye gitme denetimleri (10:50 – 11:00)

- **Geliştirme kümesi (adım `kapi`; yukarıdaki tablonun son üç satırı):** 124 tanık → `fark_var` 41 / arayüz 25 / `fark_yok` **0** / `hükümsüz` 58; hükümlülerde 0 / 66.
- **Ölçüm 1 (`olc1_kapi.json`; 10:57 – 11:00, 140 sn, yük 14–17):** `fark_var` **0 / 200**; `fark_yok` 192 → 192 (kapı bayt eşit işlevlerde hiçbir çifti düşürmedi), `hükümsüz` 8 → 8. Hüküm imzası `02bace4a3caf069a…` = dondurmadan önceki kapısız koşunun imzası (iki koşu, aynı imza). Süre çift başına ortanca 0,18 → 0,32 sn, %95 0,36 → 1,74 sn, en çok 8,1 sn.
- **N1, dondurulmuş motorla yeniden (`n1_e4a_dondurulmus.json`; 11:42 – 11:47, 315 sn, yük 5–9):** `fark_var → fark_yok` geçişi **0 / 180**; kapalı kol aynen 73 / 23 / 51 / 33 (`fark_var` / arayüz / `fark_yok` / `hükümsüz`); açık kol **92 / 30 / 12 / 46**: `fark_yok` 51 hücrenin 18'i `fark_var`, 8'i arayüz, 13'ü kapıda `hükümsüz` oldu, 12'si kaldı; arayüz → `fark_var` 1. Dondurmadan önceki koşunun dondurulan eşikle çevrimdışı sayımıyla (kapsam 13, kalan 12) birebir.
- **Mutasyon (GK-E4a tanımları; dondurulmuş kod; 10:56 – 10:58):** `scripts/measurement/mutation_specs_gk_e4a.json` **53 / 53 öldü** (üreteç ve kapının dalları 39, dondurulmuş eşikler ve kayıt alanları 5, kota 6, sıkı tanık tanımı 2, adım tanımı 1). Ölçüm zinciri aynı anda koştuğu için worktree'ye dokunulmadı: sonda, worktree'nin koşu kökündeki APFS klonunda (`GKE4A/gecici/mutasyon_agaci`; `.git` yok; `oykun.py` sha256'sı aynı) koştu; yalnız saf testler (öykünücü gerekmez). İlk koşu (10:31, dondurmadan önce, worktree'de, başka koşu yokken) 47 / 48: `cift_yapili_anahtar` yaşadı (anahtarların hepsi kapalıyken o satıra ulaşılmıyordu); test güçlendirildi, yeniden öldü.

## Sıra 10 — SINAMA kümesi (dondurmadan sonra üretildi; bir kez ölçüldü)

**Üretim (10:50 – 11:11; `uret_sinama.sh`; tohum `GKE4A_SINAMA_TOHUMU` = 20261207; geliştirme tanık dosyalarında denenmiş her işlev sıradan çıkarıldı; 3 işçi; yük 12–20, aynı anda tam takım ve öykünme koşuyordu):**

- **zstd:** geliştirme örneklemi dışında kalan evrenin tamamı = **118 işlev** (ön kayıttaki "162" yanlıştı: seçim evreni "kapsanan + simgeli + belirsiz olmayan satırı olan" 438 işlevdir; ön kayıt eki 1, sınama K2'sinden önce commit `974261c9`). Öldü **24** (24'ü iki koşuda aynı testle), yaşadı 53, çökme 25, zaman aşımı 3, bayt eşit 3, aday yok 7, derlenmedi 3; 501 sn. Geliştirme örneklemiyle kesişim 0.
- **sqlite3 (ilk 100 işlev; 10:59 – 11:11, 741 sn):** öldü **30** (30'u iki koşuda aynı testle), yaşadı 46, çökme 14, derlenmedi 3, bayt eşit 4, aday yok 3. Geliştirme örneklemiyle kesişim 0.
- **Asıl sınama kümesi: 24 + 30 = 54 tanık.** Ek örneklem (sqlite3 sonraki 100 işlev; ön kayıt eki 1): 11:11 – 11:23, 680 sn: öldü **29** (29'u iki koşuda), yaşadı 43, çökme 17, zaman aşımı 1, derlenmedi 2, bayt eşit 4, aday yok 4; geliştirme ve asıl sınama örneklemiyle kesişim 0.

**K2 (dondurulmuş motor `a3282ff7ac5577e8…`; Ghidra kuyruğu; asıl ölçüm adım `kapi`, her program için BİR KEZ: zstd 11:06, sqlite3 11:13; `once` ve `tuzak` aynı dondurulmuş kodun anahtarlarıdır, kural değiştirmek için değil katkıyı ayırmak için koştu; `GKE4A/ozet/{zstd,sqlite3}_k2_sinama_<adım>.json`, `sinama_ozet.json`):**

| Küme | Adım | Tanık | `fark_var` | arayüz | `fark_yok` | `hükümsüz` | yanlış kabul / hükümlü (üst %95) | / bütün tanıklar (üst %95) |
|---|---|---|---|---|---|---|---|---|
| yalnız zstd | önce | 24 | 5 | 5 | 0 | 14 | 0 / 10 = %0 (%25,9) | 0 / 24 (%11,7) |
| | **sonra (asıl)** | 24 | 5 | 5 | **0** | 14 | **0 / 10 = %0 (%25,9)** | **0 / 24 = %0 (%11,7)** |
| sqlite3 (ilk 100 işlev) | önce | 30 | 14 | 4 | 11 | 1 | 11 / 29 = %37,9 (%54,9) | 11 / 30 = %36,7 (%53,3) |
| | üreteç, kapı kapalı | 30 | 20 | 5 | 3 | 2 | 3 / 28 = %10,7 (%25,4) | 3 / 30 = %10,0 (%23,9) |
| | **sonra (asıl)** | 30 | 20 | 5 | **1** | 4 | **1 / 26 = %3,8 (%17,0)** | **1 / 30 = %3,3 (%14,9)** |
| **zstd + sqlite3 (asıl küme)** | önce | 54 | 19 | 9 | 11 | 15 | 11 / 39 = %28,2 (%42,3) | 11 / 54 = %20,4 (%31,5) |
| | üreteç, kapı kapalı | 54 | 25 | 10 | 3 | 16 | 3 / 38 = %7,9 (%19,2) | 3 / 54 = %5,6 (%13,7) |
| | **sonra (asıl)** | 54 | 25 | 10 | **1** | 18 | **1 / 36 = %2,8 (%12,5)** | **1 / 54 = %1,9 (%8,5)** |
| sqlite3 ek örneklem (sonraki 100 işlev; ön kayıt eki 1; 11:28) | önce | 29 | 13 | 5 | 7 | 4 | 7 / 25 = %28,0 (%46,2) | 7 / 29 = %24,1 (%40,6) |
| | sonra | 29 | 18 | 5 | **0** | 6 | 0 / 23 = %0 (%12,2) | 0 / 29 (%9,8) |
| genişletilmiş küme (zstd 118 + sqlite3 200 işlev) | önce | 83 | 32 | 14 | 18 | 19 | 18 / 64 = %28,1 (%38,8) | 18 / 83 = %21,7 (%30,4) |
| | sonra | 83 | 43 | 15 | **1** | 24 | **1 / 59 = %1,7 (%7,8)** | 1 / 83 = %1,2 (%5,6) |

- **Asıl sonuç: sınama kümesinde yanlış kabul hükümlülerde 1 / 36 = %2,8 (tek taraflı %95 üst sınır %12,5); bütün tanıklarda 1 / 54 = %1,9 (üst %8,5). Yalnız zstd: 0 / 10 (üst %25,9); 0 / 24 (üst %11,7).** Aynı kümede bugünkü main'in motoru 11 / 39 = %28,2 veriyordu (geliştirme kümesindeki %19,7'den yüksek).
- **Ek örneklemle (ön kayıt eki 1; asıl sonuç değil, aynı dondurulmuş motor, bir kez):** sqlite3'ün sonraki 100 işlevinde 29 tanık, `fark_yok` 7 → **0** (0 / 23; kapıda 2). Genişletilmiş kümede hükümlülerde 18 / 64 = %28,1 → **1 / 59 = %1,7 (üst %7,8)**. Geliştirme + sınama birlikte (karışık okuma: geliştirme kümesi üretecin tasarlandığı kümedir) 1 / 125.
- **zstd sınama kümesi üreteci sınamıyor:** hükümlü 10 tanığın 10'u taban girdileriyle (girdi 0–39) yakalandı; "önce" de 0 / 10. zstd'de 24 tanığın 14'ü hükümsüz (işlevden ayrılmış parça 12, SIMD; önce = sonra). zstd için elde yalnız "kötüleşmedi" hükmü var; iyileşmenin ölçüldüğü yer sqlite3 (ve geliştirme kümesinin zstd'si).
- **"Önce"nin 11 `fark_yok` tanığı tek tek (hepsi sqlite3):**

| # | İşlev (dosya:satır) | Mutasyon | Sonra | Karşı örnek |
|---|---|---|---|---|
| 1 | `sqlite3VdbeHalt` | atama silme | **`fark_var`** (kanal c) | girdi 128, kıyas |
| 2 | `sqlite3PagerCommitPhaseOne` | koşul değili | **`fark_var`** (kanal a) | girdi 96, kıyas |
| 3 | `insertCell` | koşul değili | **`fark_var`** (kanal c) | girdi 116 / 112, kıyas |
| 4 | `sqlite3ColumnsFromExprList` | koşul değili | **`fark_var`** (kanal a) | girdi 111, kıyas |
| 5 | `sqlite3ClearStatTables` | koşul değili | **`fark_var`** (kanal a) | girdi 97, **işaretçi onarımı** |
| 6 | `sqlite3VdbeExplain` | atama silme | **`fark_var`** (kanal c) | girdi 82, kıyas |
| 7 | `sqlite3GetUInt32` | karşılaştırma | **arayüz** (kanal d) | girdi 64, yapılı bellek |
| 8 | `sqlite3WhereBegin` (where.c:6301) | `if( db->mallocFailed )` değili | `hükümsüz` (tek taraf: ek girdide bir taraf SIMD komutuna vardı) | — |
| 9 | `sqlite3Atoi64` (util.c:836) | `*zNum=='-'` değili | `fark_yok` kaldı → kapıda `hükümsüz` (koşullu 0,47 / 0,43) | — |
| 10 | `sqlite3ExprAssignVarNumber` (expr.c:1330) | `i<1` → `i<=1` | `fark_yok` kaldı → kapıda `hükümsüz` (koşullu 0,53) | — |
| 11 | **`rebuildPage` (btree.c:7603)** | `pPg->nOverflow = 0` → `= 1` | **`fark_yok` KALDI** (−O2 hücresi kapıdan geçti: komut 0,80 / koşullu 0,80; −O1 hücresi kapıda `hükümsüz`) | — |

  Üreteç 11'in 7'sini karşı örnekle yakaladı (6 `fark_var` + 1 arayüz); burada işaretçi onarımı tek başına bir tanık kazandırdı (geliştirme kümesinde 0'dı). Kapı 2'sini, tek taraf hükümsüz kuralı 1'ini `fark_yok`'tan çıkardı; 1 kaldı.

- **Kalan tek `fark_yok` tanığının elle incelemesi — `rebuildPage` (sqlite3 btree.c:7603; `pPg->nOverflow = 0` → `= 1`; öldüren `index.test`, altı dosyada çökme): sınıf (a) ÜRETEÇ, yol hiç koşulmadı.** Komut düzeyinde bakıldı (`GKE4A/ozet/incele_sqlite3_17f18813c5c7_O2.txt`: iki gövdenin farklı komutları ve bütün 204 girdide yürütülüp yürütülmedikleri): mutasyonun kendisi tek saklama komutudur (özgün `strb wzr, [x10, #0xc]`, mutant `mov w9, #1; strb w9, [x10, #0xc]`; ofset 448); **iki tarafta da hiçbir girdide yürütülmedi**. İşlevin kuyruğu (hücre kopyalama döngüsünün `i >= iEnd` çıkışından sonraki blok, ofset 408–472) hiç koşmadı: döngüden olağan çıkış için hücre dizisinin (`apCell`, `szCell`, `ixNx`) ve sayfa sınırlarının birbirini tutması gerekiyor; üreteç tek tek karşılaştırmaları yönlendirebiliyor ama bu tutarlı yapıyı kuramıyor (çalıştırmalar `SQLITE_CORRUPT` dönüşlerinde ve tuzakta bitiyor). `fark_komutu` kaydındaki "yürütülen 3 farklı komut" yalnız yerleşim kaymasıdır (dal ofsetleri). Gözlem modeli bu farka bakıyor (çerçeve dışı yazma, kanal c): komut yürüseydi görülürdü. **Kapı neden geçirdi:** toplam kapsam yüksek (komut 0,80, koşullu 0,80); eşik toplam paya bakıyor, farkın durduğu bloğa değil. "İki gövdenin farklı komutlarından en az biri yürütüldü mü" ölçütü (nesne ↔ nesne kipinde anlamlı; kapıya bilerek alınmadı, Sıra 5 karar 6) bu tanığı da yakalamazdı: kayan dal komutları yürütülmüş görünüyor; yalnız "farklı komutların HEPSİ yürütüldü mü" ölçütü yakalardı.
- **Üreteç dışı sınıf: kalan `fark_yok` tanıklarında YOK** (geliştirme 0 / 0, sınama 1 / 1 üreteç). **Kapının `hükümsüz`e çevirdiği tanıklarda bir tane kısmen var** (yanlış kabul değil, ama not): `sqlite3ExprAssignVarNumber`'da ayıran değer `i == 1`; `i` iki yoldan gelir: (i) `z[1] - '0'` (tek bayttan çıkarma: üretecin doğrusal eşleşmesi 16 bitten dar kaynağa uygulanmıyor → üreteç), (ii) çağrılanın (`sqlite3Atoi64`) çerçevedeki çıktı parametresine yazdığı değer: K2'nin çağrı modeli çağrılanın dışarı verilmiş çerçeve nesnesine yazmasını üretmiyor, o yolda `i` hep çağrı öncesi değerinde kalır → **çağrı modeli** (üreteçle kapanmaz; A-47'nin "dışarı verilmiş çerçeve nesnesi" maddesinin okuma yönü var, yazma yönü yok). `sqlite3Atoi64`: üreteç (işaret baytı ve boşluk döngüsü birlikte kurulamadı). `sqlite3WhereBegin`: bir tarafın SIMD komutuna varması (motorun güvenilir kümesi).
- **`hükümsüz` dökümü (sınama, mutant düzeyi; 54 tanık):** önce 15 (%27,8) = zstd 14 (işlevden ayrılmış parça 12, SIMD 3; bir mutantın iki hücresi ayrı nedenle) + sqlite3 1 (SIMD); sonra 18 (%33,3) = aynı 15 + kapsam kapısı 2 + tek taraf hükümsüz 1 (üçü de sqlite3).
- **İkinci koşu (imza):** `kapi` ve `kapi_2` hüküm imzaları aynı: zstd `c8b99c3cda4aa2ec…`, sqlite3 `8fbacd2aee562500…`.
- **Süre (sınama, adım `kapi`):** zstd 24 tanık 13 sn (hücre ortanca 0,01 sn / %95 0,5 sn; hükümlüler tabanda bitti); sqlite3 30 tanık 85 sn (hücre ortanca 0,19 sn / %95 3,4 sn / en çok 13,0 sn; yük 11–12).

## Sıra 11 — Ölçüm 2 (gerçek adaylar), kapının bedeli, küçük sınama, süre

**Kuyruk notu:** 11:00'dan sonra Ghidra kuyruğu kalabalıklaştı (KR2'nin ürün koşuları iki yuvayı tuttu; GKC3 ve GKMO1 de sırada). Adım adım kuyruğa giren zincir (`zincir23.sh`) 11:02'de durduruldu (koşan adım tamamlandı); kalan adımlar tek yuvada art arda koşan `paket.sh` ile yürüdü (yeniden sıraya girme beklemesini kaldırır; aynı anda yine tek koşu). Bu yüzden planlanan `olc2:tuzak` (kapı kapalı kol) ayrı koşulmadı: kapının bedeli kapılı çıktının kapsam kaydından çevrimdışı hesaplandı (kapı yalnız etiketi değiştirir).

**Ölçüm 2 — 200 gerçek aday (K1'in `geçmedi` dediği derlenebilen işlevler; aday nesne ↔ özgün ikili; `olc2_{once,kapi}.json`, geçiş `olc2_gecis.json`):**

"Önce" (11:02, 84 sn): mac/tmux `fark_var` 3 / arayüz 12 / `fark_yok` 76 (+ 3 iki taraf tuzak) / `hükümsüz` 6; Debian (7 ikili) 9 / 31 / 44 / 16; hüküm imzası `61ea4a3cfe60ad79…` = GK-E3'ün Ölçüm 2 imzası.

"Sonra" (dondurulmuş motor; 11:06 – 11:13, 403 sn; yük 11–14; imza `6994d279e80071f1…`):

| | `fark_var` | arayüz | `fark_yok` (+ iki taraf tuzak) | `hükümsüz` (kapsam / tek taraf / öbür) |
|---|---|---|---|---|
| mac/tmux önce | 3 | 12 | 76 (+3) | 6 (0 / 0 / 6) |
| mac/tmux sonra | **6** | 13 | 63 (+3) | 15 (**7** / 2 / 6) |
| Debian (7 ikili) önce | 9 | 31 | 44 | 16 (0 / 0 / 16) |
| Debian sonra | **12** | 37 | 32 | 19 (**2** / 1 / 16) |
| 200 çift önce | 12 | 43 | 120 (+3) | 22 |
| **200 çift sonra** | **18** | **50** | **95 (+3)** | **34 (9 / 3 / 22)** |

- **Geçişler:** `fark_var` 12 → 12 aynen (kayıp 0). `fark_yok` 120 çiftin 4'ü `fark_var`, 9'u arayüz, **9'u `hükümsüz` (kapsam kapısı)**, 3'ü `hükümsüz` (tek taraf), 95'i `fark_yok` kaldı; arayüz 43'ün 2'si `fark_var` oldu; `fark_yok:iki_taraf_tuzak` 3 → 3; `hükümsüz` 22 → 22.
- **Kapının bedeli (dondurulan eşik 0,3 / 0,75): 9 / 107 çift** (kapı olmasa `fark_yok` / `fark_yok:iki_taraf_tuzak` kalacak 107 çiftin %8,4'ü; mac 7, Debian 2). Ön kayıttaki 25–70 beklentisinin çok altında: gerçek adayların çoğu (K1'den geçmeyen ama derlenebilen işlevler) küçük, üreteç koşullularının iki yönünü görüyor. Eşik ızgarası (aynı çıktının kapsam kaydından çevrimdışı; seçim için KULLANILMADI): 

  | komut / koşullu eşiği | geliştirme tanıklarında kalan `fark_yok` (hükümlü) | sınama tanıklarında kalan (hükümlü) | Ölçüm 2'de kapıya takılan (107 çiftten) |
  |---|---|---|---|
  | kapı yok | 5 (71) | 3 (38) | 0 |
  | 0,3 / 0,25 | 1 (67) | 3 (38) | 1 |
  | 0,3 / 0,5 | 1 (67) | 2 (37) | 2 |
  | **0,3 / 0,75 (dondurulan)** | **0 (66)** | **1 (36)** | **9** |
  | 0,3 / 0,9 | 0 (66) | 0 (35) | 12 |
  | 0,9 / 0 | 1 (67) | 0 (35) | 8 |
  | 0,9 / 0,75 | 0 (66) | 0 (35) | 10 |
  | 0,9 / 0,9 | 0 (66) | 0 (35) | 13 |

  (`GKE4A/ozet/esik_duyarliligi.json`; sınama sütunu sonradan bakılan sayıdır: buna göre eşik DEĞİŞTİRİLMEDİ. Kapı sıkılaştıkça kalan yanlış kabul 0'a iniyor ama bu iki kümede tek tek tanıklara oturuyor; GK-E4b için daha büyük küme gerekir.)
- **Yeni `fark_var` 6 çift; 6'sı da incelendi** (görev metni "en az 10" diyordu; 6'dan fazlası çıkmadı). İnceleme düzeyi: çift yeniden öykünüp (aynı hüküm, aynı girdi: 6 / 6) karşı örnek girdide iki tarafın olay dizisi + girdinin kökeni + adayın C kaynağı (`GKE4A/ozet/olc2_yeni_fark_var.txt`); komut düzeyinde karşılaştırma YAPILMADI.

| # | Çift | Önce | Karşı örnek (köken) | Görülen | Hüküm |
|---|---|---|---|---|---|
| 1 | mac/tmux `FUN_100024bdc` | `fark_yok` | girdi 165 (işaretçi onarımı; bir alan 0) | özgün boş sayfadan okuyup tuzağa düşüyor, aday aynı adımda dönüyor (önceki 56 baytlık yazma aynı) | **girdi ön koşul dışı** (aşağıda) |
| 2 | mac/tmux `FUN_1000538ec` | `fark_yok` | girdi 201 (işaretçi onarımı) | özgün tuzak, aday `free` çağırıp dönüyor | aynı kalıp |
| 3 | debian/tmux `FUN_00142d0c` | `fark_yok` | girdi 90 (kıyas; bir alan 0) | özgün tuzak, aday dönüyor | aynı kalıp |
| 4 | debian/htop `FUN_00120060` | `fark_yok` | girdi 67 (yapılı: her sözcük geçerli işaretçi) | dolaylı çağrının hedefi farklı: özgün `[[[x0+0x170]]]+0x38`'i YÜKLEYİP çağırıyor, aday o adresi yüklemeden çağırıyor; `x0` (nesne) da kurulmuyor | **gerçek fark** (adayın çağrı hedefi bir yükleme eksik; taban girdilerinde iki taraf ilk geçersiz işaretçide aynı tuzağa düştüğü için görünmüyordu) |
| 5 | mac/tmux `FUN_100081490` | arayüz | girdi 139 (kıyas: bellek baytı `'3'` + çağrı dönüşü) | aynı ilk çağrıdan sonra özgün `…bbdc(…, 0xd2)`, aday ikinci kez `…a1f4(…, 0xd1)` çağırıyor | **gerçek fark adayı** (iki taraf farklı dallanıyor; girdi anlamlı; önce de argüman farkı vardı) |
| 6 | debian/sqlite3 `FUN_001177e0` | arayüz | girdi 94 (kıyas) | üçüncü olay özgünde `realloc`, adayda `memcpy` | **gerçek fark adayı** (önce de arayüz farkı vardı) |

  **(1)–(3) aynı kalıp, üç ayrı ikilide:** kırmızı-siyah ağaç silme işlevi (BSD `tree.h` `RB_REMOVE` açılımı). Karşı örnek girdide üreteç bir işaretçi alanını sıfırlamış (hedef "sıfır / sıfır dışı"); özgün o alandan okuyup boş sayfa tuzağına düşüyor, aday aynı noktada okumadan dönüyor. İki kod o girdide gerçekten farklı yükleme yapıyor; ama girdi ağacın değişmezini bozuyor (işlevin ön koşulunun dışı). **"Anlamsız girdinin belirtisi" sınıfına yazıyorum; kesin değil:** adayda ölü bir yüklemenin derleyicice silinmesi de (K2 profili `-fno-delete-null-pointer-checks` içermiyor) decompile çıktısındaki gerçek bir fark da aynı izi verir; ayırmak komut düzeyinde inceleme ister (yapılmadı). **Risk (GK-E4b ve GK-E3'ün tuzak kuralı için):** tuzak gözlenebilir olay sayıldığı ve üreteç artık işaretçi alanlarını bilerek 0 / geçerli yaptığı için "bir taraf tuzak, öbürü dönüş" ayrışması ürün yolunda yanlış alarm üretebilir; GK-E3'ün bellek tuzağı kuralı yalnız iki tarafın da tuzağa düştüğü durumu kapsıyor. Bayt eşit 200 işlevde (Ölçüm 1) bu kalıp 0.
- **Yeni arayüz 9 çift** (`fark_yok → fark_var_arayuz`): incelenmedi (arayüz kanalı kesin değil; sayıldı).
- **Süre (çift başına; yük 11–14):** ortanca 0,28 → **0,69 sn**; %95 0,83 → **8,1 sn**; en çok 30,7 sn (bir çift yönlendirilmiş girdilerin süre payına — 30 sn — takıldı); koşu 84 → 403 sn. Bayt eşit kümede (Ölçüm 1) ortanca 0,32 sn / %95 1,7 sn.
- **GK-E1 küçük sınaması (GK-D küçük tree kümesi, 10 işlev, 128 hücre; "önce" = GK-E3'ün `kucuk10_acik.json`'ı — adım `once`'ın o motoru birebir verdiği üç ayrı kümede imzayla görüldü —, "sonra" = dondurulmuş motor `kucuk10_kapi.json`; 11:19 – 11:27, 489 sn; geçiş `kucuk10_gecis.json`):**

  | Kol (çiftler gerçekte) | Hücre | `fark_var` | arayüz | `fark_yok` | `hükümsüz` (kapsam / öbür) |
  |---|---|---|---|---|---|
  | P(c) aynı derleme (aynı kod) | 50 | 0 → **0** | 0 → 0 | 43 → 36 | 7 → 14 (7 / 7) |
  | P(a) aynı derleyici, ayrı düzey (eşdeğer) | 40 | 7 → **10** | 1 → 2 | 24 → 18 | 8 → 10 (2 / 8) |
  | P(b) clang ↔ gcc (eşdeğer) | 20 | 8 → **10** | 6 → 6 | 2 → 0 | 4 → 4 |
  | N1 bozuk çift | 18 | 6 → **10** | 0 → 2 | 8 → 2 | 4 → 4 |

  - P(c): yeni üreteç aynı kodda yanlış alarm üretmiyor (0 → 0); kapı 43 `fark_yok`'un 7'sini düşürüyor (−O0 gövdelerinde koşullu payı < 0,75).
  - **Dikkat — eşdeğer çiftlerde `fark_var` arttı: P(a) 7 → 10 / 40, P(b) 8 → 10 / 20.** Yeni 5 hücrenin karşı örnekleri: `_filtercheck` ×3 (bir taraf `__sprintf_chk`, öbürü `strcpy` çağırıyor: derleyicinin kitaplık çağrısı dönüşümü; anlamca eşdeğer, olay dizisi farklı), `_nextpc` −O0 ↔ −O1 (kanal c, çerçeve dışı yazma içeriği), `_emit_tree` −O1 ↔ −O2 (bir taraf boş sayfa tuzağı, öbürü `lstat` çağrısı: değerlendirme sırası / silinmiş yükleme). Bunlar gözlem modelinin GK-E1'den beri bilinen yanlış alarm sınıfları (tabanda zaten 15 / 60); **üreteç onları yaratmıyor ama daha çok girdiyle daha çok açığa çıkarıyor (20 / 60).** Ürün yolundaki karşılığı Ölçüm 2'nin (1)–(3) çiftleri. Kabul yönlü değil (yanlış ret); ama "K2'nin `fark_var`'ı = aday bozuk" okuması bu oranla yapılamaz. GK-E4b'den önce ele alınması gereken ayrı iş: kitaplık çağrısı eşdeğerliği ve tek taraf tuzak için kural (ön kayıt + N1'le).
  - Süre: çift başına ortanca 0,47 → 0,91 sn, %95 1,3 → **13,2 sn**, en çok 18,2 sn (koşu 72 → 489 sn).

## Ön kaydın hükmü (G1–G10)

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| G1 | geliştirme: üreteçle (kapı kapalı) 14 `fark_yok`'un 6–10'u geçer, 4–8'i kalır; kapıyla kalan 0–3 (hükümlülerde %0–%5) | üreteçle 9 geçti, **5 kaldı** (5 / 71 = %7,0); kapıyla **0 kaldı** (0 / 66; üst %4,4) | **tuttu** (ikisi de aralıkta; "üreteç 14'ün hepsini çözmez" öngörüsü ve adını verdiğim üç sqlite3 işlevi de tuttu) |
| G2 | sınama: hükümlülerde nokta %6, aralık %2–%12, üst sınır %8–%22; hükümlü tanık 35–60; bütün tanıklarda %1–%6 | hükümlülerde **1 / 36 = %2,8** (üst %12,5); bütün tanıklarda 1 / 54 = %1,9 (üst %8,5); hükümlü tanık 36. Yalnız zstd 0 / 10 (üst %25,9). Kalan tek `fark_yok` üreteç sınıfı (Sıra 10) | **tuttu** (nokta, üst sınır, hükümlü tanık sayısı ve bütün tanıklardaki pay dört aralığın dördünde; hükümlü tanık alt sınırda: 36) |
| G3 | Ölçüm 1 `fark_var` 0 / 200 | **0 / 200** (kapısız ve kapılı iki koşu; değişen çift 0) | **tuttu** |
| G4 | N1 `fark_var → fark_yok` 0; `fark_yok → fark_var` / arayüz ≥ 5 hücre | geçiş **0 / 180** (dondurmadan önce ve dondurulmuş motorla iki koşu); `fark_yok → fark_var` 18 + arayüz 8 = 26 hücre | **tuttu** |
| G5 | geliştirme tanıklarında `hükümsüz` payı %45–%60 | 58 / 124 = **%46,8** (önce %42,7) | **tuttu** |
| G6 | Ölçüm 2: kapı yüzünden `fark_yok → hükümsüz` 25–70 çift; üreteç yüzünden `fark_yok → fark_var` / arayüz 5–25 çift | kapı yüzünden düşen **9 çift** (107'nin %8,4'ü); üreteç yüzünden `fark_yok → fark_var` 4 + arayüz 9 = **13 çift**; ayrıca tek taraf hükümsüz 3 | kapı: **tutmadı** (beklenenin altında: bedel küçük çıktı); üreteç: **tuttu** |
| G7 | süre, çift başına ortanca 0,5–2,0 sn; %95 ≤ 8 sn | Ölçüm 2 ilk koşu (yük 11–14): ortanca **0,69 sn**, %95 **8,1 sn**, en çok 30,7 sn; ikinci koşu (yük 5–9): ortanca 0,53 sn, %95 6,6 sn, en çok 26,8 sn. Ölçüm 1: ortanca 0,32 sn, %95 1,7 sn. N1: ortanca 0,15 sn, %95 6,7 sn. Tanıklar (hücre): ortanca 0,01–0,19 sn, %95 3,4–4,2 sn | ortanca: Ölçüm 2'de **tuttu**, Ölçüm 1 / N1'de aralığın altında (daha hızlı); %95: Ölçüm 2'nin ilk koşusunda **tutmadı** (8,1 > 8), ikinci koşusunda tuttu (yüke duyarlı); küçük sınamada **tutmadı** (13,2 sn); Ölçüm 1 / N1 / tanıklarda tuttu |
| G8 | iki koşu aynı hüküm imzası (geliştirme K2, Ölçüm 1, Ölçüm 2) | sınama `kapi` = `kapi_2` (zstd `c8b99c3cda4aa2ec…`, sqlite3 `8fbacd2aee562500…`); Ölçüm 1 kapısız (10:37) = kapılı (10:57) `02bace4a3caf069a…`; geliştirme: `yapili` ve `kiyas` adımları iki koşuda aynı (`bc640c58…`, `23cd5ea3…` zstd), adım `once` GK-Z1 / GK-E3 imzalarını verdi; **Ölçüm 2 ikinci koşusu (11:30 – 11:36, 332 sn, yük 5–9): imza FARKLI** (`6994d279…` ↔ `d266e91e…`): 200 çiftin 199'u birebir; 1 çiftte (mac/tmux `FUN_10009feec`) hüküm aynı (`fark_yok`) ama koşulan girdi sayısı 68 ↔ 93 — ek girdilerin süre payı (30 sn) duvar saatine bağlı: ilk koşuda (yük 11–14) taban girdileri payı doldurdu, çift 30,7 sn sürdü ve yönlendirilmiş girdi 0 koştu; ikinci koşuda (yük 5–9) 26,8 sn'de 23 yönlendirilmiş girdi koştu; dağılım iki koşuda aynı (18 / 50 / 95 + 3 / 34). Geliştirme `kapi` ikinci koşusu (11:36 – 11:39): **aynı** (zstd `5a295570c9971291…`, sqlite3 `b218d5fc467dd698…`; farklı hücre 0 / 248) | sınama, Ölçüm 1 ve geliştirmede **tuttu**; **Ölçüm 2'de tutmadı** (1 / 200 çift; hüküm sınıfı aynı, girdi sayısı farklı: süre payı belirlenimci değil — aşağıda "bilinen sınırlar" 0. madde) |
| G9 | kota testi geçer | `sina` 5 / 5; `tests/test_gk_z1_zemin.py` 26 / 26; canlı ortamda: GK-Z1'de 12 GB yazan mutant bu kez kökü büyütmedi (her test dosyası 256 MB'de kesildi, çalışma dizini silindi; koşu kökü ölçülen anlarda en çok 0,68 GB: 10:33, 10:38, 11:23, 11:32, 11:38) | **tuttu** |
| G10 | yeni mutant ≥ 15, hepsi ölür; GK-E1 / E2 / E3 mutantları yine ölür | yeni **53 / 53 öldü**; GK-E1 **17 / 17**, GK-E2 **19 / 19**, GK-E3 **21 / 21** öldü (dondurulmuş kod; öykünücülü testlerle; 11:39 – 11:42) | **tuttu** |

## GK-E4b için öneri

Hepsi öneridir; eşik ve damga bu paketin işi değil.

1. **Eşik (yanlış kabul üst sınırı):** 0 / n'nin tek taraflı %95 üst sınırı ≤ %1 için **n ≥ 299 hükümlü tanık** gerekir (n = 268'de sınır %1,11'dir; A-47'deki "268" ≤ %1,1 içindir). Bu paketin iki kümesi birlikte 102 (66 + 36) hükümlü tanık veriyor; program başına ayrı ayrı 299 ön kayıtla istenmeli. Eşik "hükümlülerde" tanımlanırsa kapının `hükümsüz`e çevirdikleri paydadan düşer; "bütün tanıklarda" payı da birlikte yazılmalı (kapı sıkılaştıkça ilki küçülür, hüküm verilen pay da küçülür).
2. **Kapının eşiği GK-E4b'nin ön kaydında yeniden seçilmeli.** Dondurulan 0,3 / 0,75 geliştirme kümesinin tek tanığına (`ZSTD_isRLE`) oturuyor ve seçim kuralının bedel kısıtı (Ölçüm 1) bağlayıcı değildi. Öneri: kısıtı Ölçüm 2'nin (gerçek adaylar) `fark_yok` çiftleri üstünden koymak; ızgaranın bedeli ve kazancı Sıra 11'deki tabloda.
3. **Önce işlevden ayrılmış parça.** zstd tanıklarının %52'si (42 / 80 geliştirme; sınamada 12 / 24) bu yüzden hükümsüz; zstd'de hükümlü tanık verimi işlev başına ≈ %10'da kalıyor. Parça yerleştirilirse (içeriği de karşılaştırılarak; ayrı ön kayıt + N1) aynı üretimden yaklaşık iki kat hükümlü tanık çıkar. Bu, tam ölçümden ÖNCE yapılmalı.
4. **Üçüncü program (K-3'ün "en az 3 program"ı):** A-49'un listesinde takımı koşan üçüncü program yok (tree'nin takımı yok; redis sorulmadan eklenmez). Berke'nin kararı. Seçim ölçütü önerisi: saf C, takımı korumalı kabukta ağsız koşan (zstd'nin `fuzzer`'ı gibi tohumlu ya da sqlite3'ün `.test` dosyaları gibi betikli), küçük / orta işlev ağırlıklı, assert'li derlemesi soğuk parça üretmeyen ya da (3) yapıldıktan sonra.
5. **Tam ölçümün süresi (TAHMİN; ölçülen hızlardan):** tanık üretimi 3 işçiyle zstd işlev-mutantı başına 2,7–4,3 sn, sqlite3 5,7–7,4 sn (yüke bağlı). Hükümlü tanık verimi işlev-mutantı başına (ölçülen) zstd %8,5–%9,7 (10 / 118; 31 / 320; parça yerleştirilirse TAHMİN %20), sqlite3 %22–%26 (35 / 160; 26 / 100; 23 / 100). Program başına 299 hükümlü tanık: zstd ≈ 3 000 işlev-mutantı (evren 438 işlev: işlev başına ≈ 7 mutant) ≈ 2,5–3,5 saat; sqlite3 ≈ 1 360 işlev-mutantı (evren 1 183: işlev başına 1–2 mutant) ≈ 2–3 saat. K2 tarafı tanık başına ≈ 1–2 sn (iki hücre): toplam < 20 dk. **İki program TAHMİN 4,5–6,5 saat** (3 işçi, yük altında; Ghidra kuyruğu payı küçük).
6. **Önce belirlenimcilik onarımı** ("bilinen sınırlar" 0. madde): süre payı yerine adım bütçesi. Yapılmadan alınan her K2 sayısı yüke bağlı kalır (bu pakette 1 / 200 çiftte girdi sayısı değişti; hüküm sınıfı değişmedi).
7. **Yanlış ret yönü ayrı ölçülmeli ve eşikle birlikte ön kayda girmeli.** Üreteçle eşdeğer çiftlerde `fark_var` 15 / 60 → 20 / 60 (küçük sınama, P(a) + P(b)); gerçek adaylarda 6 yeni `fark_var`'ın 3'ü tek taraf tuzak kalıbı. İki sınıf için kural gerekir (her biri ayrı ön kayıt + N1): kitaplık çağrısı dönüşümü (`__sprintf_chk` ↔ `strcpy` gibi derleyici eşlemeleri) ve "bir taraf tuzak, öbürü dönüş" (aday tarafında silinmiş ölü yükleme). Kabul yönlü hata değil; ama damga kararı `fark_var`'a da dayanacaksa bu oranla dayanamaz.
8. **zstd'nin işlev evreni bu paketle tükendi:** ölçüte uyan 438 işlevin 320'si geliştirme, 118'i sınama örnekleminde denendi. GK-E4b'de zstd'den yeni tanık ancak aynı işlevlerde başka mutasyonla çıkar (işlev düzeyinde bağımsız değil; üretecin gördüğü işlevler). sqlite3'te 1 183 işlevin 360'ı denendi, 823'ü duruyor. Bu, üçüncü programı (madde 4) daha da gerekli kılıyor.
9. **Kapıya "farkın durduğu yer" ölçütü yalnız tanık zemininde anlamlı:** kalan tek sınama tanığını (`rebuildPage`) ancak "iki gövdenin farklı komutlarının hepsi yürütüldü mü" ölçütü yakalardı; ürün yolunda (aday ↔ özgün, K1'in reddettiği çiftler) iki gövde baştan sona farklıdır, bu ölçüt orada tanımsız. Ürün yolu için karşılığı blok düzeyi kapsam olabilir ("hiç yürümemiş temel blok var mı"); bedeli bu pakette ölçülmedi.
10. **Üreteçte sıradaki iki iş** (bu paketin kalan `fark_yok` sınıflarından): döngünün sonraki turlarını hedeflemek; büyük işlevde bütçeyi "görülmemiş noktaya götüren girdi önce" diye sıralamak. İkisi de yeni ön kayıt ister (geliştirme / sınama ayrımıyla; bu paketin sınama kümesi artık görüldü, yenisi üretilmeli).

## Tam takım, mutasyon

- **Tam takım (dondurulmuş kod, commit `6d606791`; 10:50 – 11:04):** `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (geçici çalışma verisi bağlarıyla: `vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, `signatures_homebrew*.json`; sonra kaldırıldı) → **12 365 geçti / 69 atlandı / 0 kaldı** (826 sn, yük 8–20; aynı anda tanık üretimi ve öykünme koşuyordu). Beklenen birleşik taban 12 325 / 60 (ORTAK_D1 §11, 09:5x; "henüz koşulmadı") + bu paketin 40 saf testi (30 + 10) = 12 365; atlanan 60 + 9 öykünücülü = 69. Günlük `GKE4A/ozet/gunluk/tam_takim.log`. Dondurmadan sonra yalnız iki belge değişti (`git diff --stat 6d606791 HEAD`: bu dosya ve ön kayıt eki): sonuç son commit için de geçerli.
- **Öykünücülü testler** (`KARADUL_OYKUN_TESTI=1`, Ghidra kuyruğu; dondurulan motor): GK-E1 56, GK-E2 24, GK-E3 25, GK-E4a 39 = 144 / 144.
- **Mutasyon:** yeni tanımlar (`mutation_specs_gk_e4a.json`) **53 / 53 öldü** (Sıra 9). Eski tanımlar, dondurulmuş kodda, `KARADUL_OYKUN_TESTI=1` ile Ghidra kuyruğunun tek yuvasında art arda (11:39 – 11:42): GK-E3 **21 / 21**, GK-E2 **19 / 19**, GK-E1 **17 / 17** öldü (yaşayan 0, hata 0; eskimiş `find` metni çıkmadı). Dördü de worktree'de değil koşu kökündeki klonda koştu (eşzamanlı ölçüm süreçleri worktree'den kod yüklüyordu); klon koşulardan sonra worktree'yle bayt bayt aynı (`oykun.py`, `k2_aday_olc.py`, `k2_kucuk_olc.py`, `zemin_olc.py`, `zemin_korumali.py`: `cmp`), worktree'de `git diff` temiz. Günlükler `GKE4A/ozet/gunluk/mutasyon_{e1,e2,e3,e4a_dondurulmus}.log`.

## Üretecin bilinen sınırları (ölçülmüş ya da yapım gereği; sonraki pakete)

0. **KUSUR — süre payı belirlenimciliği bozuyor (Ölçüm 2'nin ikinci koşusunda görüldü).** Ek girdiler `SURE_BUTCESI_SN × YONLU_SURE_PAYI` = 30 sn duvar saatinde kesiliyor; o sınıra takılan çiftte koşulan girdi sayısı makinenin yüküne bağlı (bir çiftte 68 ↔ 93). Bu ölçümlerde hüküm sınıfı değişmedi ve tanık kümelerinde hiçbir hücre sınıra varmadı (en uzun hücre 13–15 sn; sınama ve Ölçüm 1 imzaları iki koşuda aynı); ama ilke olarak yük altında bir karşı örnek bulunup bulunmaması değişebilir. Gönderimin "belirlenimci" koşulu bu noktada TAM sağlanmıyor. Onarım: süre payı yerine çift başına toplam adım bütçesi (belirlenimci), duvar saati yalnız emniyet kesicisi ve aşılınca `hükümsüz`. Motor dondurulduğu için bu pakette DEĞİŞTİRİLMEDİ (değişirse sınama kümesi yeniden üretilmeli); sonraki paketin ilk işi.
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

## Sayının okunuşu

- Oran "programın kendi test takımının öldürebildiği (iki koşuda aynı testle), tek mutasyonlu mutantlar" üstündedir; tek derleyici (Apple clang), iki program, −O1 / −O2 hücreleri. Testin öldüremediği farklar (yaşayan mutantlar: sınamada 53 + 46 işlev) bu ölçümde hiç görünmez.
- Sınama kümesinde hükümlü tanık 36 (zstd 10, sqlite3 26); 1 / 36'nın tek taraflı %95 üst sınırı %12,5'tir: "yanlış kabul ≈ %3" değil "≤ %12,5" diye okunmalı. Genişletilmiş kümede (ön kayıt ekiyle; 59 hükümlü) üst sınır %7,8.
- zstd'de sonuç yalnız "kötüleşmedi"dir (10 hükümlü tanık, hepsi tabanda yakalanıyor; tanıkların %58'i işlevden ayrılmış parça yüzünden hükümsüz).
- sqlite3 sayıları takımın anaconda Tcl 8.6 ile koşmasına bağlıdır (A-49'a uygunluğu Berke'de): cevap olumsuzsa geriye kalan "yalnız zstd" satırlarıdır.
- Kapı `fark_yok`'u azaltır ama hükmü de azaltır: sınamada hükümlü tanık payı 39 / 54 → 36 / 54. K2 hâlâ damga yazmaz (A-47); eşik ve damga GK-E4b'nin işi.

## Kalan (paketin adımları tamam; bunlar açık bırakılanlar, sonraki pakete)

- Süre payının belirlenimci olmaması (yukarıda 0. madde): onarılmadı (dondurma).
- N1'de (GK-E2 `n1` kolu) kalan 12 `fark_yok` hücresi tek tek incelenmedi (N1 mutantları testle öldürülmüş değil; aralarında gerçekten eşdeğer olan var).
- Ölçüm 2'nin 9 yeni arayüz çifti ve küçük sınamanın 5 yeni `fark_var` hücresi komut düzeyinde incelenmedi (olay dizisi düzeyinde sınıflandı).
- `hükümsüz` kapatma (işlevden ayrılmış parça) bu pakette yapılmadı (Sıra 3).

## Commit'ler (bu dal, taban `9762df07`)

`970122b8` kota + sıkı tanık tanımı + koşu kökü · `51f278a0` **ön kayıt** · `80a5a83d` üreteç + kapsam kapısı + testleri · `606e0e3a` ölçüm betiklerinde adımlar · `d488f343` düzeltme (kaydırmalı anlık sabit) + ilerleme · `84a3eddf` düzeltme (tek taraf hükümsüz kesmesin) + saf çift testleri + mutant tanımları + rapor · **`6d606791` DONDURMA** (eşik 0,3 / 0,75; karşı örnek kaydı) · `25bcd686` belge · `974261c9` **ön kayıt eki 1** (sınama K2'sinden önce) · `de2c6f36`, `d2cb2de9`, `e7fa81aa`, `401306a7`, `0298b6e6` belge · bu kapanış commit'i. Dondurmadan sonra `karadul/`, `scripts/arge/gerikurma/` ve `tests/` altında hiçbir dosya değişmedi.

## Temizlik ve ayak izi

- **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKE4A/`. Paket bitişinde (11:43) `ozet/` dışındaki her şey silindi (`ozet/temizle.sh`: `zstd/` 157 MB, `sqlite3/` 484 MB, `gecici/` 33 MB — mutasyon klonu dahil —, `kabuk_sinama/`, `.kabuk/`): **680 MB → 5,6 MB; silinen ≈ 674 MB** (temizlikten sonra koşan N1 yinelemesiyle `ozet/` 5,9 MB; o koşu bu kökün ara ürünlerini kullanmaz, GK-D'nin küçük kümesini okur). Koşu kökü paket boyunca ölçülen anlarda 0,68 GB'ı geçmedi (5 GB sınırının altında).
- **Kalan `ozet/` (5,9 MB):** tanık dosyaları (`{zstd,sqlite3}_tanik_{ana,sinama}.json`, `sqlite3_tanik_sinama2.json`: mutasyonun dosyası / satırı / metni, öldüren testler, iki koşu), K2 kayıtları (`*_k2_<etiket>_<adım>.json`), `olc1_*`, `olc2_*`, `n1_e4a*.json`, `kucuk10_*`, `rapor_*.json`, `sinama_ozet.json`, `esik_secimi.json`, `esik_duyarliligi.json`, `olc2_gecis.json`, `kucuk10_gecis.json`, `olc2_yeni_fark_var.txt`, `incele_sqlite3_17f18813c5c7_O2.txt`, `kunye.json` (207 tanık nesnesinin ve özgün nesnelerin sha256'ları, motor / betik sha256'ları: nesneler silindi, yeniden üretilirse bununla karşılaştırılır), koşum betikleri (`uret_*.sh`, `paket*.sh`, `olcum.sh`, `*.py`), `gunluk/`.
- **Depoya giren:** yalnız kaynak, test, mutasyon tanımı ve iki belge; üçüncü taraf kaynağı, nesne, ikili, test çıktısı yok (sayı ve sha256).
- **Worktree:** `git status` temiz; tam takım için kurulan geçici bağlar kaldırıldı (kökte ve bir alt düzeyde simgesel bağ yok).
- **Süreç:** arka planda süreç bırakılmadı (derleme / test / öykünme / bekleme döngüsü yok).
- **Oturum scratchpad'i:** `…/scratchpad/gke4a/` 0,4 MB (yama betikleri, notlar); bilgi taşımıyor, silinebilir.
- **Başka kök:** `~/karadul_olcum/kimlik_v1/` yalnız okundu (APFS klonu kendi kökümüze); `GKZ1/`, `GKD/`, `GKE1/`, `GKE2/`, `GKE3/` yalnız okundu.

## PAKET BİTTİ
