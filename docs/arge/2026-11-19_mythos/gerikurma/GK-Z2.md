# GK-Z2 — K2'nin bağımsız zemininde üçüncü program: redis 8.0.2'nin süreç içi birim testleri (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKZ2.md`; bağlayıcı kararlar A-46, A-47, A-49 (altı koşul), A-50 (2). Ön kayıt `GK-Z2_on_kayit.md`. Sert son 2026-12-03 10:15.

## Sonuç (kapanış 08:52; ayrıntı aşağıdaki sıralarda)

- **Birim test 15 / 15 korumalı kabukta koştu; ağa çıkan test 0** (kaynakta ağ çağrısı 0; kabuğun yeni denetim kipinde ağ / kök dışı yazma girişimi süreci öldürüyor, 15 testte ölüm 0). Sunucu açan Tcl testleri koşulmadı, sayıldı (≈ 3 536 bildirim).
- **İşlev-mutantı 160** (ana örneklem; ek 1 ile evrenin tamamı 330). Öldürme oranı **%2,0** (3 / 150 test edilen); çökme %57,3. Redis'in assert'i test kipinde SIGSEGV'e döndüğü için takımın kendi bildirdiği başarısızlık yalnız quicklist testinde görünüyor.
- **Ana küme:** 3 tanık, 2 hükümlü (verim %1,25); **K2 yanlış kabulü 0 / 2, tek taraflı %95 üst sınır %77,6** (evrende 0 / 11, ≤ %23,8). Hüküm çıkmaz.
- **Ek küme (ön kayıtlı çökme tanığı, ayrı satır):** 86 tanık, 55 hükümlü (verim %34,4); **0 / 55, ≤ %5,3** (evrende 0 / 117, ≤ %2,5). Kapsam kapısı 6 olası yanlış kabulü `hükümsüz`'e çevirdi.
- R7 tuttu (iki üretim 160 / 160 aynı; iki K2 imzası aynı). Tepe kök 1,03 GB (< 5 GB). Evren 299 hükümlü tanığa ana tanımla hiçbir düzende yetmez; ek kümeyle işlev başına ≈ 2,6 mutant gerekir (bağımsız değil).

## Künye

- Dal `worktree-agent-a3a0c0f8eb16eb81a`; taban `716ae688`'den `git merge --ff-only 2c6b9f57` (hızlı ileri sarma; HEAD `2c6b9f57`). `import karadul` worktree'yi gösteriyor.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ2/`. Python `/opt/anaconda3/bin/python`; derleyici `/usr/bin/clang` (Apple, arm64 Mach-O); `make` `/usr/bin/make`.
- Kaynak `~/karadul_olcum/kimlik_v1/x_redis/redis-8.0.2` yalnız okundu (APFS klonu koşu köküne, korumalı kabukta).
- Motor: main'in `oykun.py`'si, sha256 `a3282ff7ac5577e8…` = GK-E4a'nın dondurulmuş motoru (eşik komut 0,3 / koşullu 0,75). Değiştirilmedi.
- Başlangıç 08:08. Yük 08:08'de 4,03 / 5,06 / 7,35 (14 çekirdek; dört ajan birlikte; bütün süreler "yük altında"). Disk "Volume Used" 08:11'de 677,1 GB.
- Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok.

## Sıra 1 — kaynaktan test envanteri (08:11 – 08:20)

Envanter betiği `GKZ2/ozet/envanter.py` (süreç başlatmaz; `#ifdef REDIS_TEST` bloklarını iç içe `#if` sayarak bulur, çağrıları sınıflar); çıktı `GKZ2/ozet/redis_envanter.json`.

- **Test tablosu** (`server.c` `redisTests[]`): ziplist, quicklist, intset, zipmap, **sha1test** (gönderimdeki "sha1"in kaynaktaki adı), util, endianconv, crc64, zmalloc, sds, mstr, dict, listpack, kvstore, ebuckets — 15. `redis-server test <ad>` `main()`'in başında, `initServerConfig` / sunucu kurulumundan ÖNCE dallanıyor: yalnız `monotonicInit()` çağrılıyor (dict testinin yeniden karma zaman ölçümü için); sunucu, olay döngüsü, soket, dinleyici açılmıyor.
- **Ağ:** 15 test bloğunun hiçbirinde soket / bağlantı / ad çözümleme çağrısı yok (0).
- **Dosya:** yalnız `util` testinin `test_reclaimFilePageCache`'i `/tmp/redis-reclaim-cache-test`'e yazıyor; o işlev `#if defined(__linux__)` içinde: **macOS derlemesinde yok**. Başka dosya açma / silme / yazma yok.
- **Süreç / zamanlayıcı:** `fork` / `exec` / `system` / `alarm` / `setitimer` / `signal` 0.
- **İş parçacığı:** test bloklarında `pthread_create` 0 (zmalloc ve dict testleri kitaplığın içindeki iş parçacığı kodunu çağırmıyor).
- **Rastgelelik:** `ziplist` (`srand(atoi(argv[3]))` yalnız 4. argüman verilirse; biz vermiyoruz → `rand()` tohumsuz = belirlenimci), `intset` (`srand(time(NULL))`: **zamana bağlı tohum**), `dict` (`srand(12345)`), `ebuckets` (`srand(0)`), `quicklist` / `listpack` / `mstr` (`rand()` tohumsuz).
- **Zaman ölçümü** (`gettimeofday`, `ustime`, `mstime`; yalnız süre satırı basmak için): ziplist, quicklist, intset, crc64, listpack, ebuckets.
- **Başarısızlık bildirimi (tanık tanımı için belirleyici):** `assert` (redis'in kendi `redisassert.h`'si) 11 testte baskın (util 112, listpack 159, dict 62, ziplist 52, quicklist 48, intset 46, ebuckets 42, kvstore 33, crc64 4, zmalloc 2); `test_cond` + `test_report` (başarısızlıkta `exit(1)`) yalnız **sds (50)** ve **mstr (9)**; `quicklist` kendi hata sayacını döndürüyor (`return err` → sıfırdan farklı çıkış); zipmap, sha1test, endianconv hiçbir şeyi denetlemiyor (yalnız basıyor). **Redis'in assert'i test kipinde SIGSEGV'e dönüyor:** `_serverAssert` → `serverLog` → `serverLogRaw` `server.logfile[0]`'ı okuyor; test kipinde sunucu yapısı kurulmadığı için `logfile` NULL (debug.c:1140, server.c:119). Yani takımın kendi assert başarısızlığı çökmeden ayrılamıyor (ön kayıtta ek küme bunun için).

## Sıra 2 — klon ve `REDIS_TEST` derlemesi (08:14 – 08:16)

Betik `scripts/arge/gerikurma/zemin_redis.py` (`klon`, `kur`); her dış komut `zemin_korumali.calistir` içinden.

- **Derleme profili** (GK-Z1 / GK-E4a ilkesi): `make -j4 CC=/usr/bin/clang CXX=/usr/bin/clang++ MALLOC=libc OPTIMIZATION="-O2 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks --target=arm64-apple-macos" DEBUG= REDIS_CFLAGS="-DREDIS_TEST …" BUILD_TLS=no V=1 redis-server` (`src/` içinde). Bayraklar `src/Makefile`'dan okundu: `OPTIMIZATION` komut satırından verilince Makefile'ın `-O3 -flto` ve `-fno-omit-frame-pointer` eklemeleri devreye girmiyor (işlev başına nesne gerekiyor; LTO yok); `DEBUG=` ile `-g -ggdb` kalkıyor (zstd derlemesi de hata ayıklama bilgisisizdi; nesne baytı yalnız koddan etkilenir); macOS'ta `MALLOC` zaten `libc` (jemalloc derlenmiyor). `-pedantic -std=gnu11 -Wall …` Makefile'ın kendi bayrakları, aynen.
- **Bağımlılıklar** ağaçla gelen `deps/`'tan derlendi (hiredis, linenoise, lua, hdr_histogram, fpconv, fast_float); hiçbir şey indirilmedi, kurulmadı. vector-sets modülü (`hnsw.c`, `vset.c`) Makefile'ın öntanımıyla bağlandı.
- **Engel (çözüldü, yargı):** ilk derleme 08:14'te `rdb.c:1538, 1613`'te durdu: redis 8.0.2 GNU'ya özgü `get_current_dir_name()`'i bildirimsiz çağırıyor, macOS'ta yok ve clang bildirimsiz çağrıyı hata sayıyor (redis 8.0.2 bu derleyiciyle macOS'ta olduğu gibi derlenmiyor). Kaynağa yazmadan derleme bayrağıyla POSIX eşdeğeri verildi: `-Dget_current_dir_name()=getcwd(NULL,0)` (macOS `getcwd(NULL, 0)` belleği kendisi ayırır; sözleşme aynı). Etkilediği tek yer `rdbSave`'in "geçici RDB dosyası açılamadı" günlük yolu; birim testlerin hiçbiri oraya girmez. **Bu bir yargıdır** (gönderimdeki "deps yeterli değilse DUR" bir bağımlılık eksikliği değil, kaynağın taşınabilirlik hatası); ana oturum aksini derse redis zemini bu bayraksız kurulamaz.
- İkinci derleme (08:15): `make` 6,3 sn, 0 hata; 104 redis kaynak dosyasının derleme komutu ve `redis-server`'ın bağlama komutu `make V=1` çıktısından `GKZ2/redis/bag.json`'a alındı. K2'nin özgün nesneleri: −O2 = make'in kendi nesnesi (kopya), −O1 = aynı komut yalnız düzey farklı (104 / 104 derlendi). **Sağlama:** değişmemiş `ziplist.c` işçi kopyasında aynı komutla yeniden derlenince make'in nesnesiyle bayt bayt aynı (mutantın "bayt eşit" denetimi doğru çalışır). `redis-server` sha256 `54a2a9e930ac5468…` (2,6 MB).

## Sıra 3 — korumalı kabukta yoklama (08:15 – 08:20)

`zemin_redis.py yoklama` (iki koşu, 4 eşzamanlı; `GKZ2/ozet/redis_yoklama.json`), `zemin_redis.py kapsam` (kapsam derlemesi + test başına `llvm-profdata` / `llvm-cov`; `redis_kapsam_ozet.json`, `redis_islevler.json`), `zemin_redis.py denetim` (aşağıda; `redis_denetim.json`).

| Test | Süre sn (1. / 2.; yük altında) | Sonuç (1. / 2.) | Çıktı iki koşuda aynı | Kapsadığı işlev (ölçülen; hepsi / evrende) | Denetim kipinde | Ağ / dosya davranışı |
|---|---|---|---|---|---|---|
| ziplist | 0,37 / 0,17 | geçti / geçti | adres ve rakam normalleşince aynı (çıktıda işaretçi) | 77 / 50 | geçti | yok / yok |
| quicklist | 1,49 / 1,29 | geçti / geçti | rakamsız aynı (süre satırları) | 120 / 88 | geçti | yok / yok |
| intset | 0,31 / 0,08 | geçti / geçti | rakamsız aynı (`srand(time)`; süre) | 31 / 11 | geçti | yok / yok |
| zipmap | 0,31 / 0,08 | geçti / geçti | birebir | 28 / 11 | geçti | yok / yok |
| sha1test | 0,15 / 0,08 | geçti / geçti | birebir | 9 / 5 | geçti | yok / yok |
| util | 0,15 / 0,08 | geçti / geçti | birebir | 20 / 10 | geçti | yok / yok (Linux'a özgü /tmp yazması derlenmedi) |
| endianconv | 0,11 / 0,08 | geçti / geçti | birebir | 8 / 4 | geçti | yok / yok |
| crc64 | 0,46 / 0,43 | geçti / geçti | rakamsız aynı (süre) | 28 / 14 | geçti | yok / yok |
| zmalloc | 0,16 / 0,09 | geçti / geçti | birebir | 16 / 7 | geçti | yok / yok |
| sds | 0,14 / 0,09 | geçti / geçti | birebir | 53 / 35 | geçti | yok / yok |
| mstr | 0,14 / 0,10 | geçti / geçti | adres ve rakam normalleşince aynı | 26 / 13 | geçti | yok / yok |
| dict | 0,15 / 0,09 | geçti / geçti | rakamsız aynı | 75 / 39 | geçti | yok / yok |
| listpack | 0,16 / 0,17 | geçti / geçti | rakamsız aynı (süre) | 97 / 63 | geçti | yok / yok |
| kvstore | 0,15 / 0,10 | geçti / geçti | birebir | 103 / 64 | geçti | yok / yok |
| ebuckets | 0,11 / 0,09 | geçti / geçti | birebir | 95 / 53 | geçti | yok / yok |

- **Kararlılık:** 15 / 15 test iki koşuda aynı sonuç (çıkış kodu 0). Çıktı birebir 8 / 15; rakamlar normalleşince 13 / 15; adres (`0x…`) de normalleşince 15 / 15 (fark yalnız süre ölçümü ve işaretçi değeri: ASLR). Yüke / süreye duyarlı test: **görülmedi** (hiçbir testin sonucu süreye bağlı değil; dict'in yeniden karma süre sınırı sonucu değiştirmedi). İşaretlenip çıkarılan test yok.
- **Dosya davranışı:** her testin çalışma dizininde test sonrası yeni dosya 0; kabuğun `HOME` ve `TMPDIR`'ine yazılan 0; çağrı başına mantıksal yazma ≤ 0,1 MB (yalnız stdout); arka planda kalan / öldürülen süreç 0; tepe bellek ≤ 55 MB (quicklist).
- **Ret kaydı:** gönderim "kabuğun ret kayıtlarından doğrula" diyor. Sistem günlüğünde (`log show`) yoklama penceresinde `redis-server` için sandbox reddi satırı 0; ama **olumlu denetimde de 0** (08:16 `zemin_korumali.py sina`: kök dışı yazma ve geri döngü bağlantısı reddedildiği hâlde günlükte satır yok). Günlük kanıt sayılmaz. Bunun yerine kabuğa **denetim kipi** eklendi (`zemin_korumali.profil(kok, denetim=True)`: ağ, kök dışı yazma ve gizli dizin okuma reddine `(with send-signal SIGKILL)`; öntanım kapalı, zstd / sqlite3 profili bayt bayt aynı): ret sessiz kalmaz, süreç ölür (çıkış −9).
- **Denetim kipi (08:19 – 08:21; `redis_denetim.json`):** olumlu denetimler: geri döngüye bağlanma (`nc -z 127.0.0.1 9`) **−9** (öldü), `/private/tmp`'ye yazma **−9** (öldü, dosya oluşmadı), kök içine yazma 0 (dosya oluştu). Sınır: kökün kardeşine (`/Users/…/GKZ2_DENETIM_DISARI_*`) yazma reddedildi (EPERM, dosya oluşmadı) ama işaret iletilmedi (çıkış 1): `/Users` altındaki retlerde profilin `cift_kumesi`'nden gelen süzgeçli kuralı öne geçiyor olabilir; neden ölçülmedi. Sonra 15 birim testi denetim kipinde: **15 / 15 geçti, retle ölen 0.** **Ağa çıkan test: 0** (kaynakta 0 çağrı; denetim kipinde ağ reddi = ölüm, 15 testte ölüm 0).
- **Koşulmayan bütünleşik testler (yalnız sayım; hepsi sunucu açar, yerel soket de ağdır):** `tests/` altında 211 `.tcl` dosyası; Tcl test bildirimi (`test {…` / `test "…"` satırı; metin sayımı, döngüyle çoğalanlar tek sayılır) toplam ≈ 3 536: `unit/` 45 dosya 1 376, `unit/type/` 11 dosya 842, `unit/cluster/` 14 dosya 63, `unit/moduleapi/` 43 dosya 497, `integration/` 27 dosya 392, `cluster/tests/` 28 dosya 279, `sentinel/tests/` 16 dosya 73. Hiçbiri koşulmadı.

### İşlev evreni (hüküm 4)

- `src/*.c`'de (deps/ ve modules/ hariç) llvm-cov'un gördüğü işlev 4 317; 15 birim testin en az birinin çalıştırdığı **524**; bunların 80'i test kodu (`#ifdef REDIS_TEST` blokları + `main`, `getTestProcByName`), **444** kitaplık işlevi; −O1 ve −O2 nesnesinde simgesi olan (satır içine alınıp kaybolmayan) ve belirsiz olmayan satırı olan: **330** (GK-Z1 / GK-E4a'nın seçim ölçütü). Dosya başına: quicklist 51, listpack 40, dict 37, ziplist 30, rax 28, kvstore 24, sds 24, ebuckets 19, zmalloc 11, adlist 10, mstr 10, util 8, zipmap 6, intset 6, crcspeed 5, sha1 4, endianconv 3, crccombine 3, crc64 3, monotonic 2, mt19937-64 2, lzf_c 1, lzf_d 1, siphash 1, strl 1.
- **Dürüst sınır (ilk okuma; tanık verimi ölçülünce kesinleşir):** 330 işlevlik evren, işlev başına tek mutantla 299 hükümlü tanık için %91 hükümlü tanık verimi ister: olanaksız (zstd %8,5–%9,7, sqlite3 %22–%26). 299'a ancak işlev başına birden çok mutantla (bağımsız olmayan tanıklar) yaklaşılır.

## Sıra 4 — ön kayıt (08:25; commit `ad81a068`) ve ek (08:35; commit `3eca0ffe`)

`GK-Z2_on_kayit.md`: sabitler, ana küme (sıkı tanım: öldü + öldüren test iki koşuda `kaldi`) ve **ek küme** (çökme tanığı: iki koşuda aynı testte işaret; redis'in assert'i test kipinde SIGSEGV'e döndüğü için; ana sayıya girmez), R1–R9. Hiçbir mutant derlenmeden commit'lendi. **Ek 1**, ana örneklemin K2'si koştuktan sonra ve evrenin kalanı üretilmeden önce: sıranın 161–330'u ayrı satırda ("evrenin tamamı"); ana sayılar değişmez.

## Sıra 5 — betik ve testler (commit `ad2bf21f`; düzeltme `9959f416`)

- `scripts/arge/gerikurma/zemin_redis.py`: `klon`, `kur`, `yoklama`, `denetim`, `kapsam`, `tanik`, `cokme-kumesi`. Ortak düzenek `zemin_olc` (sınıflama, tohumlu sıra, aday sırası, sıkı tanık tanımı) değiştirilmeden çağrılıyor; `zemin_olc.py`'ye yalnız `PROGRAMLAR = ("zstd", "sqlite3", "redis")` eklendi (k2 / incele / ozet redis'i tanısın; `A49_PROGRAMLARI` aynen). `zemin_korumali.py`'ye denetim kipi (öntanım kapalı; profil bayt bayt aynı).
- `tests/test_gk_z2_redis.py` 13 test (program çalıştırmaz): betik süreç başlatan modül içe aktarmıyor ve `Z.` üstünden yalnız `calistir` / `kok_boyu` çağırıyor; test listesi 15 ve kaynaktaki `redisTests[]` tablosuyla aynı; listede olmayan ad süreç başlatılmadan reddediliyor; derleme profili; make satırı ayrıştırma, `nesne_argv` / `baglama_argv`; iç içe `#if` sayımı; evren süzgeci; denetim kipinin profil metni ve öntanımın değişmediği. `tests/test_gk_z1_zemin.py` 26 / 26 aynen (bayat test çıkmadı, değiştirilmedi).
- **Düzeltme (duman koşusu, 08:27):** ilk duman koşusunda 10 / 10 işlev "derlenmedi" / "bayt eşit" çıktı; neden: mutant `redis-server`'ın bağlama çıktı dizini (`mut/<kimlik>/bin/`) açılmıyordu, bağlayıcı dizini kendisi açmaz. Bir satırlık düzeltme; o koşunun kaydı `ozet/gunluk/redis_tanik_ana_duman1_bagla_hatasi.json` olarak duruyor, ana dosya silinip yeniden üretildi. Ana ve kalan üretim düzeltilmiş kodla koştu.

## Sıra 6 — tanık üretimi (08:28 – 08:39; korumalı kabukta, 4 işçi; yük 5–13)

Tohum 20261203, işlev başına tek mutant (en çok 4 aday), mutant başına yalnız işlevi kapsayan testler (ortalama 1,4 test). Kayıtlar `ozet/redis_tanik_{ana,ana2,kalan}.json`, ek küme `redis_tanik_{ana,ana2,kalan}_cokme.json`.

| | ana (sıranın ilk 160'ı; ana sayı) | kalan (161–330; ek 1) | evrenin tamamı (330) |
|---|---|---|---|
| öldü | 3 | 11 | 14 |
| çökme | 86 | 91 | 177 |
| zaman aşımı (kota / bellek dahil) | 6 | 5 | 11 |
| yaşadı | 55 | 55 | 110 |
| derlenmedi (bütün adaylar) | 5 | 7 | 12 |
| bayt eşit (bütün adaylar) | 4 | 1 | 5 |
| aday yok | 1 | 0 | 1 |
| test edilen (öldü + çökme + zaman aşımı + yaşadı) | 150 | 162 | 312 |
| **öldürme oranı (öldü / test edilen)** | **%2,0** | %6,8 | %4,5 |
| çökme payı | %57,3 | %56,2 | %56,7 |
| görünür fark (öldü + çökme + zaman aşımı) | %63,3 | %66,0 | %64,7 |
| ana küme tanığı (iki koşuda `kaldi`) | 3 (3 / 3 iki koşuda) | 11 (11 / 11) | 14 |
| ek küme tanığı (iki koşuda aynı testte işaret) | 86 (86 / 86) | 91 (91 / 91) | 177 |
| mutant başına maliyet sn (ortanca / %90 / en çok) | 2,0 / 3,8 / 63,1 | 1,8 / 4,6 / 62,3 | 1,9 / 4,4 / 63,1 |
| duvar süresi (4 işçi) | 197 sn | 181 sn | 378 sn (işlev başına 1,15 sn) |

- **Ana kümenin kaynağı:** 14 tanığın 13'ünde öldüren test `quicklist` (kendi hata sayacını çıkış kodu olarak döndürüyor), 1'inde `ziplist`. sds ve mstr'nin `test_cond` yolu hiç tanık vermedi: o testlerin mutantları raporlamaya varmadan çöktü. Yani ana küme pratikte "quicklist testinin kendi bildirdiği başarısızlık".
- **Çökmelerin işareti** (test düzeyi, 330): SIGSEGV 171, SIGABRT 43, SIGBUS 11, SIGTRAP 8. Ek kümenin öldüren testleri: quicklist 42, ebuckets 35, listpack 35, kvstore 31, ziplist 24, dict 22, sds 12, mstr 7, intset 6, crc64 5, util 5, zipmap 4, zmalloc 4, sha1test 1.
- **Zaman aşımı sınıfının içi:** 11'in 6'sı süre sınırı (61 sn), 3'ü bellek sınırı (4 096 MB), **2'si çağrı yazma kotası** (iki ziplist mutantı sonsuz döngüde stdout'a yazdı; kabuk 1 024 MB'ta öldürdü). Kota mekanizması böylece canlı tetiklendi ve tuttu.
- **Kök boyu:** ana / ana2 üretiminde ölçülen tepe 174 MB; kalan üretiminde 1 026 MB (yukarıdaki iki kota öldürmesinin 1 GB'lık stdout'u, mutantın ara ürünüyle silindi). Ölçüm her testten sonra yapıldı; test içindeki anlık tepe çağrı kotasıyla sınırlı (≤ kök + 1 024 MB). 5 GB'a yaklaşılmadı.

## Sıra 7 — tanıklarda K2 (Ghidra kuyruğu; dondurulmuş motor, adım `kapi`)

`KARADUL_ZEMIN_KOKU=GKZ2 zemin_olc.py k2 --program redis --adim kapi` (`ozet/k2_kos.sh`); motor `oykun.py` sha256 `a3282ff7ac5577e8…` (kayıtlarda yazılı), `karadul` worktree'den yükleniyor (k2 tek süreç; Ghidra öykünücü kurulmadan önce bütün `karadul` modülleri içe aktarılmış: P0'ın işçi deliği burada yok). Kayıtlar `ozet/redis_k2_<etiket>_{k1,k2}.json`, döküm `ozet/redis_sonuc.json`.

| Mutant düzeyi | ana küme / ana (160) | ana küme / evren (330) | **ek küme** / ana (160) | ek küme / evren (330) |
|---|---|---|---|---|
| tanık | 3 | 14 | 86 | 177 |
| `fark_var` | 1 | 4 | 38 | 79 |
| `fark_var_arayuz` | 1 | 7 | 17 | 38 |
| **`fark_yok`** | **0** | **0** | **0** | **0** |
| `hükümsüz` | 1 | 3 | 31 | 60 |
| hükümlü | 2 | 11 | 55 | 117 |
| **yanlış kabul (hükümlülerde) ve tek taraflı %95 üst sınır** | **0 / 2; ≤ %77,6** | 0 / 11; ≤ %23,8 | **0 / 55; ≤ %5,3** | 0 / 117; ≤ %2,5 |
| bütün tanıklarda | 0 / 3; ≤ %63,2 | 0 / 14; ≤ %19,3 | 0 / 86; ≤ %3,4 | 0 / 177; ≤ %1,7 |
| hükümlü tanık verimi (hükümlü / örneklemdeki işlev) | %1,25 | %3,3 | %34,4 | %35,5 |
| K1 (`bayt_es`) geçen hücre | 0 | 0 | 0 | 0 |
| K2 süresi | 3,2 sn | 14 sn | 78 sn | 182 sn (tanık başına ≈ 1,0 sn; en uzun hücre 4,1 sn) |

- **`fark_yok` incelemesi:** hiçbir kümede `fark_yok` yok; elle sınıflanacak hücre çıkmadı (`incele` koşulmadı).
- **Kapının yakaladıkları (mutant düzeyinde `fark_yok` olacakken kapsam kapısı `hükümsüz` yaptı; hepsi ek kümede):** ana örneklemde 4 (`lpValidateIntegrity`, `ebAddToRax`, `raxRemove`, `string2ll`), kalanda 2 (`zipEntrySafe`, `ebGetMaxExpireTime`); ayrıca 3 mutantta bir hücre kapıya takıldı, öbür hücre `fark_var_arayuz` verdi (`lpCompare` −O2, `ebExpire` −O1, `dictFindPositionForInsert` −O2). Elle bakış: `lpValidateIntegrity`, `ebAddToRax` (−O1), `raxRemove`, `ebGetMaxExpireTime`'da iki gövdenin farklı komutlarından hiçbiri 64 + ek girdide yürütülmedi → sınıf (a) kesin. `lpCompare` −O2: tek farklı komut `csel w0, wzr, w9, ne ↔ eq`, yürütülüyor ama o yolda `w9 = 0` (dize sayıya çevrilemedi), iki seçenek de 0; ayıran yol (geçerli bir sayı dizesi) üretilmedi → (a). `string2ll` (`negative = 1;` silindi) ve `zipEntrySafe`: derleyici gövdeyi yeniden düzenlediği için "yürütülen farklı komut" sayısı belirleyici değil; ayıran girdi `'-'` ile başlayan rakam dizesi / sınır dışı ziplist girdisi, üreteç bunu kurmadı → büyük olasılıkla (a) (komut düzeyinde kanıtlanmadı). **Kapı olmasaydı** ek kümede yanlış kabul ana örneklemde 4 / 59, evrende 6 / 123 olacaktı: kapının bu programdaki değeri ölçülmüş oldu.
- **`hükümsüz` nedenleri (hücre düzeyi, evren, iki küme; toplam 133 hücre):** yerleştirme: işlevden ayrılmış parça **95** (%71); kapsam kapısı 14; bütçe: adım 10; küme dışı komut 8 (SIMD 4, ön getirme `prfm` 2, kayan nokta yuvarlama `frint` 2); yerleştirme: desteklenmeyen başvuru türü `tlv_sayfa21` (iş parçacığına yerel değişken sayfası) 6; kapsam kapısı dışında kalan yok.
- **Kanallar (`fark_var*` hücreleri, evren, iki küme):** a 125, b 62, c 39, d 23.

## Sıra 8 — ikinci koşu (R7; 08:32 – 08:36)

- **(a) İkinci üretim** (`--etiket ana2 --mut-dizini mut_ana2`, 3 işçi, ana ile aynı tohum ve önek): 160 / 160 işlevde sınıf, mutant kimliği, −O2 nesne sha'sı, iki koşu bayrakları **aynı**; ana küme 3 = 3, ek küme 86 = 86 (kimlik listeleri eşit). Duvar süresi 241 sn (3 işçi).
- **(b) İkinci K2** (`--kosu k2`): ana kümede hüküm imzası `d7561de1…` iki koşuda aynı; ek kümede `a0669c16…` aynı. En uzun hücre 4,1 sn (GK-E4a'nın süre payı kusurunun sınırı 30 sn; bu zeminde hiçbir hücre yaklaşmadı).

## Sıra 9 — tam takım ve mutasyon

- **Tam takım** (08:40 – 08:50, commit `3eca0ffe` + düzeltme `9959f416` dahil kod; geçici çalışma verisi bağlarıyla: `vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, `signatures_homebrew*.json`; sonra kaldırıldı): `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` → **12 979 geçti / 69 atlandı / 0 kaldı** (633 sn; yük 6–13, aynı anda K2 ve mutasyon sınaması koşuyordu). Taban 12 966 / 69 + bu paketin 13 testi = 12 979. Günlük `GKZ2/ozet/gunluk/tam_takim.log`. Tam takımdan sonra yalnız bu belge değişti.
- **Yeni testlerin mutasyon sınaması** (08:46; koşu kökündeki kopyada, worktree'ye dokunmadan; `ozet/mutasyon_kos.py`, `ozet/mutasyon_gkz2.json`): 21 elle mutant (denetim kipinin üç ret kuralı ve öntanımı, `komut_dizisi`'nin kipi iletmesi, test listesi denetimi / eksik ad / `sha1` adı, `DEBUG=`, `-DREDIS_TEST`, deps satırlarının ayıklanması, `-MMD`, düzey değişimi, ek bayrağın yeri, bağlamada nesne değişimi, iç içe `#if` sayımı, evrenin simge ve test kodu süzgeci, `subprocess` içe aktarma, içe aktarmada kök değişimi, `PROGRAMLAR`): **21 / 21 öldü**; geri yüklemeden sonra 13 / 13 geçti. Öykünücülü test koşulmadı (motor ve `karadul/` değişmedi).

## Ön kaydın hükmü (R1–R9 ve ek 1)

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| R1 | 15 / 15 koşulur; ağa çıkan 0; koşulmayan bütünleşik test sayılır | 15 / 15 (denetim kipinde de); ağa çıkan 0; Tcl: 184 dosyada ≈ 3 522 test bildirimi (bütün ağaçta 211 dosya, ≈ 3 536) | tuttu (ön kayıttan önce görülmüştü) |
| R2 | belirlenimci pay | sonuç 15 / 15; çıktı birebir 8 / 15, normalleşince 15 / 15 | tuttu (önceden görülen) |
| R3 | evren | 330 | tuttu (önceden görülen) |
| R4 | öldürme oranı %8–%25 | **%2,0** (ana); evrende %4,5 | **tutmadı** (beklenenden düşük: ana kümeyi yalnız quicklist testinin hata sayacı veriyor) |
| R4 | çökme payı %25–%55 | %57,3 | **tutmadı** (az farkla üstünde) |
| R4 | görünür fark %40–%75; yaşadı %25–%60 | %63,3; %36,7 | tuttu; tuttu |
| R5 | ana küme hükümlü tanık verimi %3–%12 | **%1,25** (2 / 160); evrende %3,3 | **tutmadı** (ana örneklemde) |
| R5 | ek küme dahil %10–%30 | %35,6 ((2 + 55) / 160) | **tutmadı** (üstünde) |
| R5 | tanıklarda hükümsüz payı %30–%65 | ana 1 / 3 (%33), ek 31 / 86 (%36) | tuttu |
| R6 | `fark_yok` 0–2; hükümlü tanık 5–20; üst sınır %14–%45; hüküm çıkarılmaz | `fark_yok` 0; hükümlü **2**; üst sınır **%77,6** | `fark_yok` tuttu; hükümlü sayısı ve sınır aralığı **tutmadı** (n beklenenden küçük); hüküm çıkarılmadı |
| R6 (ek) | ek kümede ayrı satır | 0 / 55; ≤ %5,3 | yazıldı |
| R7 | (a) iki üretimde tanık kümesi eşit; (b) iki K2'de imza eşit | (a) 160 / 160 aynı, ana 3 = 3, ek 86 = 86; (b) iki kümede de imza aynı | tuttu |
| R8 | tepe < 5 GB; TAHMİN 0,2–1,0 GB | ana / ana2: 174 MB; kalan dahil tepe 1 026 MB | < 5 GB tuttu; TAHMİN aralığı tutmadı: ana örneklemde altında (0,17 GB), kalan dahil az farkla üstünde (1,03 GB) |
| R9 | evren yetmez; süre TAHMİNİ | evren yetmez (aşağıda) | tuttu |
| Ek 1 | kalan: öldü payı %0–%6 | %6,8 | **tutmadı** (az farkla üstünde) |
| Ek 1 | kalan: çökme payı %45–%70 | %56,2 | tuttu |
| Ek 1 | kalan, ek küme `fark_yok` 0–2 | 0 | tuttu |
| Ek 1 | kalan, ana küme hükümlü 0–5 | 9 | **tutmadı** (üstünde) |

## 299 tanık sorusu (hüküm 4–5, R9)

- **Ana küme (ön kayıtlı birincil tanım):** evrende hükümlü tanık verimi %3,3 (11 / 330). 299 hükümlü tanık ≈ 9 000 işlev-mutantı ister; redis'in evreni 330 (birim testlerin çalıştırdığı kitaplık işlevi 444, `src/` toplamı 4 317). **redis tek başına ana tanımla 299'a hiçbir mutant düzeniyle yetmez.** Ana tanımla redis'in en çok katkısı bu ölçümdekidir: 11 hükümlü (14 tanık).
- **Ek küme (çökme tanığı):** verim %35,5 (117 / 330). İşlev başına tek mutantla evren en çok ≈ 117 hükümlü verir (bu ölçüm: 117). 299 için ≈ 843 mutant gerekir: işlev başına ortalama ≈ 2,6 mutant (en çok 4 aday var), tanıklar bağımsız olmaz. **TAHMİN süre** (bu ölçümün maliyetinden, 4 işçi, yük 5–13): üretim 843 × 1,15 sn ≈ 16 dk, K2 ≈ 460 tanık × 1,0 sn ≈ 8 dk, toplam ≈ 25 dk; R7 için iki katı ≈ 50 dk. Disk sorunu yok (tanık başına iki nesne, ≈ 0,1 MB).
- **Yorum:** 299'u (≤ %1 için) bağımsız tanıkla toplamanın yolu redis değil; redis ek kümeyle (çökme tanığı ayrı satırda kabul edilirse) büyük katkı verir, ana tanımla küçük. Dördüncü program (gnupg vb.) bu paketin işi değil.

## Motor için öneriler (GK-E5'in girdisi; motor DEĞİŞTİRİLMEDİ)

1. **`hükümsüz`'ün %71'i "işlevden ayrılmış parça"** (95 / 133 hücre; zstd'de de en büyük neden, GK-E4a %58). Redis'in tanıklarında en büyük kapatma noktası bu: yerleştiricinin ayrılmış parçayı (işlevin simge aralığı dışına dallanan gövde) işleve katması. Ölçüt: bu 95 hücre hükme dönerse ek kümede hükümlü 117 → ≈ 160+.
2. **`tlv_sayfa21` başvurusu** (iş parçacığına yerel değişken sayfası; 6 hücre): yerleştirici desteklemiyor. Tembel bellekle modellenebilir.
3. **Komut kümesi:** ön getirme (`prfm`) yan etkisiz sayılabilir (2 hücre); `frint` (2), SIMD (4).
4. **Adım bütçesi** 10 hücrede bitti (kalan örneklemde 8).
5. **Üretecin kör noktaları (kapının yakaladığı 6 mutant):** `'-'` ile başlayan rakam dizesi (`string2ll`), geçerli sayı dizesi (`lpCompare`), sınır dışı ziplist girdisi (`zipEntrySafe`), geri çağırma işaretçisi yolu (`lpValidateIntegrity`), rax / ebuckets iç yapıları. Kapı bunları `fark_yok` yerine `hükümsüz` yaptı (kapısız 6 / 123 = %4,9 yanlış kabul olacaktı); kapatmak için işaretçi argümanlarında yapılı bellek (dize karakter sınıfları, uzunluk alanı tutarlı tampon) gerekir.
6. **Süre payı kusuru** (GK-E4a 0. madde) bu zeminde tetiklenmedi (en uzun hücre 4,1 sn; iki K2 imzası aynı); onarım yine gerekli.
7. **Zemin için (motor değil):** redis'te takımın kendi başarısızlığı ancak quicklist'te işaretsiz görünüyor; assert'in SIGSEGV'e dönmesi ana tanımı neredeyse boşaltıyor. Ek küme bellek çökmesini de içeriyor. İkisini ayırmak için kaynak değiştirmeden bir yol bu pakette bulunmadı (hata ayıklayıcı yok; çıktıda assert izi çökmeden önce basılmıyor). GK-E4b'nin kararı: ek küme sayılır mı, sayılırsa ayrı satırda mı.

## A-49'un altı koşulu (ve A-50 (2)) — redis'te nasıl sağlandı

1. **Yalnız redis 8.0.2, kaynağından burada derlendi** (`kimlik_v1/x_redis`, APFS klonu `GKZ2/` köküne, korumalı kabukta); A-50 (2) redis'i ekledi. İndirilmiş / paketlenmiş hiçbir ikili çalışmadı; zstd ve sqlite3 bu pakette koşulmadı; başka hedef ikili yok.
2. **Her süreç `zemin_korumali.calistir` → `sandbox-exec`:** ağ kapalı, yazma yalnız `GKZ2/` kökü, gizli dizinler okunmaz, süre (test 60 sn, derleme 600 sn), bellek 4 096 MB, dosya boyu 2 048 MB, kök kotası 4 096 MB, çağrı yazma kotası 1 024 MB (iki mutantta canlı tetiklendi), betikte 3 584 MB'ta yeni işleve başlamama. Kabuğun kendi sınaması 5 / 5. **Denetim kipi** (yeni): ağ ve `/private/tmp` yazma girişimi süreci öldürüyor (olumlu denetim −9 / −9); 15 birim testi bu kipte geçti, retle ölen 0. Sınır: `/Users` altındaki kök dışı yazmada ret var ama işaret iletilmiyor (EPERM).
3. **Yalnız ölçüm:** ürün yolunda hiçbir şey çalışmadı. K2 / K1 nesne dosyaları üstünde, Ghidra'nın P-code yorumlayıcısında (A-46); hiçbir nesne / ikili işlemcide K2 için koşmadı.
4. **Çalışan şey programın kendi birim testi:** `redis-server test <ad>`, 15 ad (`zemin_redis.REDIS_BIRIM_TESTLERI`, listede olmayan ad süreç başlatılmadan reddedilir; testli), kendi derlediğimiz `redis-server` ve mutantları. Sunucu açan Tcl testleri koşulmadı, sayıldı (≈ 3 536 bildirim). Ağ / kök / kurulum isteyen birim test yok (kaynakta ağ çağrısı 0; denetim kipinde ölüm 0).
5. **Paket kurulmadı, ağa çıkılmadı.** Eksik araç çıkmadı (`make`, `clang`, `llvm-profdata` / `llvm-cov` Command Line Tools'tan; `nc` yalnız olumlu denetimde, geri döngüye, kabuğun içinde reddedildi). Tek yargı: `get_current_dir_name` derleme tanımı (Sıra 2).
6. **Durağan sınama:** `zemin_redis.py` süreç başlatan modül içe aktarmıyor; `Z.` üstünden yalnız `calistir` ve `kok_boyu`; `cift_kumesi`'ni doğrudan çağırmıyor (`test_redis_betigi_surec_baslatmaz`; mutasyonla sınandı). `zemin_korumali.py`'de tek süreç başlatma noktası yine `subprocess.Popen(komut_dizisi(...))` (`test_gk_z1_zemin.py` 26 / 26).

## Sayının okunuşu

- **Ana sayı:** redis'in kendi test takımının işaretsiz bildirdiği başarısızlıkla, iki koşuda ölen 3 tanık; 2 hükümlü; `fark_yok` 0 / 2, tek taraflı %95 üst sınır %77,6. Bu sayı K2 hakkında neredeyse hiçbir şey söylemez (n = 2). Evrenin tamamında 0 / 11, ≤ %23,8.
- **Ek küme** (ön kayıtlı, ayrı satır): iki koşuda aynı testte işaretle ölen 86 (evrende 177) tanık; `fark_yok` 0 / 55, ≤ %5,3 (evrende 0 / 117, ≤ %2,5). Bu tanıklar "takımın bildirdiği başarısızlık" değildir: assert'le birlikte bellek çökmesini de içerir; ama yine testin gördüğü, öykünücüden ve gözlem modelinden bağımsız bir davranış farkıdır. GK-E4b sayıp saymamaya karar verir; iki küme toplanmadı.
- Oran yalnız testin gördüğü farklar üstündedir: yaşayan 110 mutant bu ölçümde görünmez. Tek derleyici (Apple clang), −O1 / −O2 hücreleri, tek program. K2 damga yazmaz (A-47); eşik GK-E4b'nin işi.
- Kapsam kapısı redis'te ilk kez bağımsız bir programda sınandı: kapısız olsaydı ek kümede 6 / 123 yanlış kabul olacaktı; kapı hepsini `hükümsüz`'e çevirdi, hükmü kaybettiği doğru ret yok (kapıya takılan 3 hücrenin mutantı öbür hücrede `fark_var_arayuz` verdi).

## Kalan (paketin adımları tamam; açık bırakılanlar)

- Ek kümenin (çökme tanığı) sayıma girip girmeyeceği: GK-E4b / ana oturum kararı. Assert ile bellek çökmesini ayırmanın kaynak değiştirmeyen bir yolu bulunmadı.
- Kapının yakaladığı `string2ll` ve `zipEntrySafe` komut düzeyinde kanıtlanmadı ("büyük olasılıkla (a)").
- Denetim kipinde `/Users` altındaki kök dışı yazma retle durduruluyor ama işaret iletilmiyor; nedeni ölçülmedi (ret kendisi tutuyor).
- 299'a yaklaşmak için işlev başına birden çok mutant (bağımsız olmayan tanık) bu pakette denenmedi.

## Commit'ler (bu dal, taban `2c6b9f57`)

`bd5dfa85` ilerleme dosyası, Sıra 1–3 · `ad81a068` **ön kayıt** (mutant üretiminden önce) · `ad2bf21f` `zemin_redis.py` + denetim kipi + `PROGRAMLAR` + testler · `9959f416` düzeltme (bağlama çıktı dizini) · `3eca0ffe` **ön kayıt eki 1** (kalan örneklemden önce) · bu kapanış commit'i. Depoya giren: iki betik değişikliği, bir yeni betik, bir test dosyası, iki belge; redis kaynağı, mutant metni, nesne, ikili, test çıktısı yok (sayılar, sınıflar, sha256'lar).

## Temizlik ve ayak izi

- **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ2/`. Paket bitişinde (08:51) `ozet/` dışındaki her şey silindi: `redis/` (APFS klonu kaynak ve derleme ağacı, özgün −O1 / −O2 nesneleri, kapsam derlemesi, 191 tanığın nesneleri `mut/`, ikinci üretimin `mut_ana2/`, dört işçi klonu, yoklama çıktıları; `du` 167 MB), `mutasyon/` 0,9 MB, `denetim/`, `kabuk_sinama/`, `.kabuk/`. `du` ile 174 MB → 2,0 MB (APFS klonları yüzünden gerçek kazanç daha az; "Volume Used" öncesi 678,4 GB, sonrası 678,3 GB, aynı anda başka ajanlar yazıyor). Ölçülen tepe kök 1 026 MB (5 GB sınırının altında).
- **Kalan `ozet/` (2,0 MB):** tanık dosyaları (`redis_tanik_{ana,ana2,kalan}{,_cokme}.json`), K2 kayıtları (`redis_k2_*_{k1,k2}.json`), `redis_sonuc.json`, `redis_rapor_*.json`, `redis_{envanter,kur,yoklama,denetim,kapsam_ozet,islevler,islevler_secim,bag}.json`, `kabuk_sinama.json`, `mutasyon_gkz2.json`, `kunye.json` (191 tanık nesnesinin ve özgün nesnelerin sha256'ları, motor ve betik sha256'ları: nesneler silindi, yeniden üretilirse bununla karşılaştırılır), yardımcı betikler (`envanter.py`, `k2_kos.sh`, `k2_ozet.py`, `kunye.py`, `tablo.py`, `mutasyon_kos.py`), `gunluk/` (ilk duman koşusunun hatalı kaydı dahil).
- **Worktree:** tam takım için kurulan geçici bağlar kaldırıldı (hedefleri ana ağaçta duruyor); oturumun yazdığı `scripts/arge/gerikurma/__pycache__/` silindi; `git status` bu commit'ten sonra temiz.
- **Süreç:** arka planda süreç bırakılmadı (derleme / test / öykünme / bekleme döngüsü yok). Makinede koşan `/opt/homebrew/opt/redis/bin/redis-server` (PID 1490, 127.0.0.1:6379) bu paketin değil, sistemde önceden kurulu servis; dokunulmadı.
- **Başka kök:** `~/karadul_olcum/kimlik_v1/` yalnız okundu (APFS klonu kendi kökümüze); `GKZ1/`, `GKE4A/` yalnız okundu (GK-E4a'nın K2 süreleri karşılaştırma için); `ANA/`'ya dokunulmadı.
- **Oturum scratchpad'i:** bu pakette kullanılmadı.

## PAKET BİTTİ
