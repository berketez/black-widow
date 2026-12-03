# GK-Z2 ön kaydı — redis 8.0.2'nin süreç içi birim testleri: tanık üretimi ve K2 / K1 hükmü (yoklama)

Tanık üretiminden ve K2 koşusundan ÖNCE commit'lenir. Tutmayan beklenti silinmez; sabitler sonradan değişmez. Sıra 1–3 (envanter, derleme, yoklama, denetim kipi, kapsam) bu kayıttan ÖNCE yapıldı: R1, R2, R3 o ölçümlerde görüldü ("görülen" diye yazılı); R4–R9 ölçülmeden yazılıyor. Hiçbir mutant derlenmedi, hiçbir tanık görülmedi.

## 1. Sabitler

| Ad | Değer |
|---|---|
| Program | redis 8.0.2 (`~/karadul_olcum/kimlik_v1/x_redis/redis-8.0.2`, koşu kökünde APFS klonu); A-50 (2): yalnız 15 süreç içi birim testi (`zemin_redis.REDIS_BIRIM_TESTLERI`) |
| Derleme | `zemin_redis.MAKE_DEGISKENLERI` (−O2 + `-fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks` + `--target=arm64-apple-macos`, `DEBUG=`, `MALLOC=libc`, `REDIS_CFLAGS=-DREDIS_TEST -Dget_current_dir_name()=getcwd(NULL,0)`); derleme ve bağlama komutları `make V=1` çıktısından (`GKZ2/redis/bag.json`) |
| Tohum | `20261203` (`zemin_redis.REDIS_TOHUM`) |
| İşlev evreni | `src/*.c`'de, 15 testin kapsam derlemesinde en az bir kez çalışan, test kodu olmayan (`#ifdef REDIS_TEST` blokları + `main`, `getTestProcByName` dışı), −O1 ve −O2 nesnesinde simgeli, belirsiz olmayan satırı olan işlevler: **330** (`GKZ2/redis/islevler.json`) |
| Örneklem sırası | evren `(dosya, işlev)`'e göre sıralı, sonra `random.Random("20261203:gkz1:redis").shuffle` (`zemin_olc.secim_sirasi`) |
| Örneklem büyüklüğü | **ana** = sıranın ilk **160**'ı (asıl ön kayıt örneklemi; "en az 60 işlev-mutantı"nın üstünde); önce ilk 10'u duman sınaması olarak koşulur ve aynı dosyaya devam edilir (duman ana örneklemin parçasıdır, ayrı sayılmaz). Evrenin kalanı (161–330) bu pakette koşulmaz. Bütçe yetmezse sıranın bir öneki (önek de tohumlu örneklemdir) |
| Mutasyon üreteci | `mutasyon_c` (GK-D; değiştirilmeden), aday sırası `zemin_olc.aday_sirasi` (GK-Z1 ile aynı); işlev başına en çok 4 aday; ilk derlenen, bağlanan ve −O2 nesnesi özgününden farklı olan aday işlevin tek mutantı (bayt eşitse `bayt_es_atildi`, sıradakine geçilir) |
| Mutant derlemesi | `bag.json`'daki derleme komutu aynen (yalnız `-MMD` düşer, `-o` mutantın dizinine), işçi kopyasının `src/`'sinde; `redis-server` aynı bağlama komutuyla, yalnız değişen nesne yer değiştirerek |
| Test komutları (mutant başına) | `redis-server test <ad>`, yalnız **işlevi kapsam ölçümünde çalıştıran testler** (`islevler.json` `testler`; hepsi yoklamada kararlı ve geçti). Kapsamadığı testte işlevin kaynağı hiç yürümediği için mutant o testte özgünle aynı davranır (kapsam kaynak düzeyinde sayıldığından satır içine alınan kopyalar da sayılır) |
| Korumalı kabuk | `zemin_korumali.calistir` (öntanım profili; denetim kipi kapalı); süre sınırı test başına `max(5 × tabanın iki koşusundan uzunu + 20 sn, 60 sn)` (yoklamada hepsi 60 sn); bellek 4 096 MB; dosya boyu 2 048 MB; kök kotası 4 096 MB, çağrı yazma kotası 1 024 MB |
| Sınıflama | GK-Z1 aynen (`zemin_olc.komut_sonucu`, `mutant_sinifi`): **öldü** = kararlı bir test `kaldi` (sıfırdan farklı çıkış, işaretsiz); **çökme** = farklılık yalnız işaretle sonlanma; **zaman aşımı**; **yaşadı**; **derlenmedi** |
| **Ana küme (tanık)** | GK-E4a'nın sıkı tanımı: öldü + öldüren kararlı test ikinci koşuda da `kaldi` (`iki_kosu`). **Ana sayı yalnız bu kümeden** |
| **Ek küme (çökme tanığı; ana sayıya girmez)** | Redis'in kendi `assert`'i test kipinde SIGSEGV'e dönüyor (Sıra 1): takımın assert başarısızlığı bellek çökmesinden ayrılamıyor; 15 testin 11'inde başarısızlık bildirimi assert. Bu yüzden: çökme + işaretle sonlanan kararlı testlerin hepsi ikinci kez koşar ve en az biri ikinci koşuda da işaretle sonlanır (`iki_kosu_cokme`). Bu küme ayrı satırda raporlanır; ana sayıyla toplanmaz, eşik / damga sorusuna girmez |
| K2 | `zemin_olc.py k2 --program redis --adim kapi` (Ghidra kuyruğundan): motor = GK-E4a'nın dondurulmuş motoru (`oykun.py` sha256 `a3282ff7ac5577e8…`; eşik komut 0,3 / koşullu 0,75; N_GIRDI 64, K2_TOHUM 20261130), hücreler −O1 / −O2 (−O2 mutant nesnesi testin öldürdüğü derlemenin nesnesi) |
| Mutant düzeyi K2 hükmü | GK-Z1 kuralı: en az bir hücrede `fark_var` → `fark_var`; değilse arayüz; değilse `fark_yok`; değilse `hükümsüz` |
| K1 | `karsilastir_komut.bayt_es`, aynı iki nesnede, iki hücrede |
| Oran | ana: `fark_yok` / hükümlü (`fark_var` + arayüz + `fark_yok`); ek: `fark_yok` / bütün tanıklar. Tek taraflı %95 üst sınır Clopper–Pearson (`zemin_olc.ust_sinir_95`) |
| `fark_yok` incelemesi | her biri elle (GK-Z1'in sınıfları: (a) girdi üreteci yolu / ayıran değeri üretmedi; (b) gözlem modeli farka bakmıyor; (c) fark çağrılanın içinde; (d) başka) |
| İkinci koşu (R7) | (a) tanık üretimi aynı tohum ve ana üretimin tamamladığı önekle ikinci kez (`--etiket ana2 --mut-dizini mut_ana2`; nesneleri ayrı dizinde, birincininkileri ezmez); karşılaştırılan: ana küme ve ek küme kimlik listeleri ve mutantların −O2 nesne sha'sı; (b) K2 ana kümede ikinci kez (`--kosu k2`) |
| Bütçe ve disk | `--bitis`: bu saatten sonra yeni işleve başlanmaz (ana üretim 09:30, ikinci üretim 09:50); koşu kökü 3 584 MB'a varınca yeni işleve başlanmaz (`zemin_redis.KOK_DURMA_MB`; kabuğun kök kotası 4 096 MB). Biten küme her durumda tohumlu sıranın bir önekidir ve öyle raporlanır. K2 en geç 09:45'te başlar; sert son 10:15 |

## 2. Beklentiler

| No | Beklenti | Durum |
|---|---|---|
| R1 | Koşulan birim test 15 / 15; ağa çıkan test 0; koşulmayan bütünleşik test (yalnız sayım) | **görülen:** 15 / 15 koşuldu (denetim kipinde de 15 / 15 geçti, retle ölen 0); ağa çıkan 0; koşulmayan Tcl test dosyası 184 (`unit`, `unit/type`, `unit/cluster`, `unit/moduleapi`, `integration`, `cluster/tests`, `sentinel/tests`), test bildirimi ≈ 3 522 (metin sayımı; bütün ağaçta ≈ 3 536) |
| R2 | Belirlenimci test payı | **görülen:** sonuç 15 / 15 iki koşuda aynı; çıktı birebir 8 / 15, rakam ve adres normalleşince 15 / 15 (fark süre satırı ve ASLR) |
| R3 | İşlev evreni (ölçüte uyan) | **görülen:** 330 (kapsanan 524, test kodu 80, kitaplık 444, simgeli + satırlı 330) |
| R4 | Mutant öldürme oranı (öldü / test edilen): **TAHMİN %8–%25** (dayanak: 15 testin yalnız sds, mstr, quicklist ve ziplist / intset'in birer `exit` yolu işaretsiz başarısızlık bildiriyor; gerisi assert → SIGSEGV). Çökme payı **%25–%55**; öldü + çökme (her türlü görünür fark) **%40–%75**; yaşadı **%25–%60** |
| R5 | Hükümlü tanık verimi (ana küme hükümlü tanık / örneklemdeki işlev): **TAHMİN %3–%12** (zstd %8,5–%9,7, sqlite3 %22–%26; redis'te tanık tanımı assert'i dışarıda bırakıyor). Ek küme dahil **%10–%30**. Tanıklarda hükümsüz payı **%30–%65** (işaretçi yoğun veri yapıları: tembel bellek, kapsam kapısı) |
| R6 | K2 yanlış kabulü (ana küme, hükümlülerde): beklenti `fark_yok` **0–2** (dondurulmuş motorun sınama kümesindeki 1 / 36 = %2,8 düzeyi); hükümlü tanık TAHMİN 5–20 olduğundan tek taraflı %95 üst sınır **%14–%45** aralığında kalır (0 / 20 → %13,9; 0 / 5 → %45,1): **hüküm çıkarılmaz**, yalnız sınır yazılır. Ek kümede aynı biçimde ayrı satır |
| R7 | (a) iki üretimde tanık kümesi (ana kümenin kimlik listesi) eşit; (b) K2'nin iki koşusunda hüküm imzası eşit (eşit değilse çift çift hüküm karşılaştırılır ve yük yazılır: ORTAK_D1 §11 12:0x'teki bilinen süre payı kusuru) |
| R8 | Koşu kökünün tepe boyutu < 5 GB (kota 4 GB betikte); **TAHMİN 0,2–1,0 GB** |
| R9 | 299 hükümlü tanık için süre TAHMİNİ ve evrenin yetip yetmediği: **beklenti evren yetmez** (330 işlev × R5 verimi ≪ 299; işlev başına birden çok mutantla bile bağımsızlık bozulur); süre mutant başına ölçülen maliyetten hesaplanır |

## Ön kayıt eki 1 (08:35; ana örneklemin K2'si koştuktan sonra, evrenin kalanı üretilmeden ÖNCE)

Ana örneklem (ilk 160) 08:31'de bitti ve iki kümenin K2'si koştu (sonuçları ilerleme dosyasında). Bütçe artınca evrenin kalanı da koşulur; ana sayılar DEĞİŞMEZ, bu ek ayrı satırda raporlanır:

- **Kalan örneklem:** tohumlu sıranın 161–330'u (`tanik --etiket kalan --bas 160 --adet 170`), evrenin tamamı böylece bir kez. Sabitler, sınıflama, ana / ek küme tanımı, K2 ve K1 aynen (adım `kapi`, aynı motor). Çökme kümesi `cokme-kumesi --etiket kalan` → `kalan_cokme`.
- **Raporlama:** ana örneklem (160) ana sayıdır; "evrenin tamamı (330)" satırı ana + kalan olarak ayrıca verilir; ana küme ile ek küme yine toplanmaz.
- **Beklenti (ana örneklemi gördükten sonra yazıldı, bu yüzden yalnız tutarlılık sınaması):** kalan örneklemde öldü payı %0–%6, çökme payı %45–%70; ek kümede `fark_yok` 0–2; ana kümede hükümlü tanık 0–5.
- R7 (iki üretim, iki K2) yalnız ana örneklemde ölçülür; kalan örneklemde ölçülmez.

## 3. Sayının okunuşu

- Oran testin öldürebildiği (ve redis'te: assert dışı yoldan bildirebildiği) mutantlar üstündedir; seçim yanlılığı GK-Z1'deki gibi. Ek küme, assert'in yerine geçen çökmeyi kapsar ama bellek çökmesini de içerir: "takımın kendi bildirdiği başarısızlık" değildir, ayrı okunur.
- Tek derleyici (Apple clang), tek program; ≥ 3 program şartı ancak zstd + sqlite3 + redis birlikte sağlanır ve redis'in sayıları bu yoklamada küçük n'lidir.
- K2 damga yazmaz (A-47); eşik GK-E4b'nin işi.
