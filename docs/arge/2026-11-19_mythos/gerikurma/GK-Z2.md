# GK-Z2 — K2'nin bağımsız zemininde üçüncü program: redis 8.0.2'nin süreç içi birim testleri (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKZ2.md`; bağlayıcı kararlar A-46, A-47, A-49 (altı koşul), A-50 (2). Ön kayıt `GK-Z2_on_kayit.md`. Sert son 2026-12-03 10:15.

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
