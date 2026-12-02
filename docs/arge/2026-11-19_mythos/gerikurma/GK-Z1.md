# GK-Z1 — K2'nin bağımsız ölçüm zemini, ilk dilim (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKZ1.md`; bağlayıcı karar A-49 (altı koşul). Sert son 2026-12-02 11:30.

## Künye

- Dal: `worktree-agent-afd802999b3e5f8ec`; taban: `82595172`'den `git merge --ff-only 8f56f93c` (hızlı ileri sarma; HEAD `8f56f93c`). `import karadul` worktree'yi gösteriyor.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ1/`.
- Python `/opt/anaconda3/bin/python`; derleyici `/usr/bin/clang` (Apple, arm64 Mach-O).
- Başlangıç 08:20. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Motor: **GK-E3 öncesi motor** (`oykun.py` taban `8f56f93c` hâliyle içe aktarılır; GK-E3 aynı anda değiştiriyor).
- Yük: 08:23 `uptime` yük ortalaması 8,91 / 5,30 / 5,34 (beş ajan birlikte çalışıyor; bütün süreler "yük altında").

## Sıra 1 — korumalı kabuk sarmalayıcısı (08:22 – 08:27; commit `7cb25227`)

Betik: `scripts/arge/gerikurma/zemin_korumali.py` (tek giriş noktası `calistir`).

- **Profil:** `cift_kumesi.korumali(kök)`'ün profili aynen başta; ardından sıkılaştırma (SBPL'de sonraki kural öncekini geçer): `(deny network*)`, `(deny file-write*)` (GK-D profilinde açık kalan `/private/tmp`, `/private/var` dahil her yer), `(allow file-write* (subpath <kök>) + /dev/null, /dev/zero, /dev/random, /dev/urandom, /dev/dtracehelper, /dev/tty, /dev/stdout, /dev/stderr, /dev/fd/*, /dev/ttys*)`, `(deny file-read*)` gizli dizinler (`~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.gnupg`, `~/.codex`, `~/.claude`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.docker`, `~/.kube`).
- **Ortam:** `HOME` = `<kök>/.kabuk/ev` (boş), `TMPDIR` = `<kök>/.kabuk/tmp`, `PATH` = `/usr/bin:/bin:/usr/sbin:/sbin` (conda araçları dışarıda), `LC_ALL=C`; çağrıya özgü ek değişkenler (`CC`, `CFLAGS` …) verilebilir.
- **Süre:** süreç yeni oturumda başlar; süre dolunca (ya da bellek aşılınca, ya da süreç olağan biterken arka planda süreç bıraktıysa) ağaç `SIGKILL` ile öldürülür. Ağaç üç yoldan toplanır: süreç grubu; `libproc` `proc_listchildpids` ile alt ağaç (koşu boyunca 50 ms'de bir yoklanır, görülen her pid tutulur); ortama konan koşu işareti (`GKZ1_KOSU_ISARETI`, `KERN_PROCARGS2` ile okunur: `setsid` + çift `fork` ile yetim kalan süreç de bulunur). Bunlar `ctypes` çağrısıdır, süreç başlatmaz.
- **Bellek:** ağacın yerleşik bellek toplamı (`proc_pidinfo` `PROC_PIDTASKINFO`) 50 ms'de bir; sınırı aşınca ağaç öldürülür. Yumuşak sınırdır: yoklama aralığında aşım olur (sınamada 256 MB sınırda tepe 688 MB görüldü). `RLIMIT_FSIZE` 2 048 MB, `RLIMIT_CORE` 0.
- **Kendi sınaması** (`zemin_korumali.py sina`; kendi yazdığımız C denemesi `DENEME_C`, kabuğun içinde clang ile derlendi): sonuç `GKZ1/ozet/kabuk_sinama.json`.

| Sınama | Sonuç |
|---|---|
| (1) kök dışına yazma | 3 / 3 reddedildi (`errno=1` EPERM; dosya oluşmadı): kökün kardeşi `GKZ1/kabuk_sinama_DISARI_*`, `/private/tmp/…`, `/Users/Shared/…`. Olumlu denetim: kökün içine yazma başarılı. **tuttu** |
| (2) ağ soketi | 127.0.0.1'de bu süreçte dinleyen soket (olumlu denetim: kabuk dışından bağlantı kuruldu); kabuktaki deneme: TCP `connect errno=1`, UDP `sendto errno=1`; dinleyici bağlantı görmedi. Dışarı giden trafik denenmedi (yalnız geri döngü). **tuttu** |
| (3) süre sınırı süreç ağacını öldürür | 2 sn sınır; ağaç 5 süreç (ana, aynı gruptaki çocuk, `setsid`'li çocuk + torunu, çift `fork` ile yetim kalan `setsid`'li torun); 3,27 sn'de 6 pid öldürüldü (ara çocuk dahil), sonra canlı kalan 0. **tuttu** |
| (4) bellek sınırı (ek) | 256 MB sınır, 2 GB isteyen süreç 1,38 sn'de öldürüldü (tepe 688 MB), kalan süreç 0. **tuttu** |

- İlk denemede (4) tutmadı: C denemesindeki `malloc` + `memset` derleyicice silinmişti (sonuç kullanılmıyordu; tepe 1,7 MB). Ayrılan bellek genel bir diziye bağlandı, yeniden koşuldu: dört sınama da tuttu. Sınama koşusu silinmedi, `ozet/kabuk_sinama.json` ikinci koşunun.
- Durağan sınama ve profil testleri: `tests/test_gk_z1_zemin.py` (gerçek program çalıştırmaz): profilde ağ kapalı, genel yazma yasağı kök izninden önce, kök dışı tek yazma izni aygıtlar, gizli dizin okuma yasağı, profil `cift_kumesi.korumali`'den türüyor; sarmalayıcıda tek süreç başlatma noktası `subprocess.Popen(komut_dizisi(...))`, komutun ilk öğesi `SANDBOX_EXEC` sabiti; `cift_kumesi`'den yalnız `korumali` çağrılıyor; ölçüm betiği (yazılınca) `subprocess` / `os.system` / `os.exec*` / `os.spawn*` / `pty` / `multiprocessing` içe aktarmaz, `cift_kumesi`'ni içe aktarmaz, `zemin_korumali`'den yalnız `calistir` / `sina` / `profil` çağırır. 8 geçti, 1 atlandı (ölçüm betiği henüz yok).

## Sıra 2 — klon, derleme, yoklama (08:31 – 08:37)

Betik: `scripts/arge/gerikurma/zemin_olc.py` (`klon`, `kur`, `yoklama`, `kapsam`, `sqlite-yoklama`). Her dış komut (`cp -c -R`, clang, `make`, `configure`, llvm-profdata / llvm-cov, test takımı) `zemin_korumali.calistir` içinden; betik `subprocess` içe aktarmıyor (durağan test).

- **Klon:** üç kaynak ağacı `GKZ1/<program>/kaynak`'a APFS klonu (`cp -c -R`, kabukta; zstd 0,18 sn, tree 0,07 sn, sqlite3 0,93 sn). `~/karadul_olcum/kimlik_v1/` yalnız okundu.
- **zstd derlemesi (kendi sürücümüz; `tests/Makefile`'ın bayrakları):** `lib/{common,compress,decompress,legacy,dictBuilder}/*.c` (37 dosya; `huf_decompress_amd64.S` x86'ya özgü, dışarıda) + `programs/{util,timefn,datagen}.c` + test kaynakları; bayraklar `-O2 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks` (K2'nin −O2 profili) + `-DDEBUGLEVEL=2 -DZSTD_LEGACY_SUPPORT=5 -DZSTD_MULTITHREAD -DXXH_NAMESPACE=ZSTD_ -DZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY=1` (takımın kendi değerleri; `DEBUGLEVEL=2` = assert açık). Aynı nesnelerden üç küme: test (−O2), K2'nin −O1 nesneleri (yalnız kitaplık), kapsam derlemesi (`-fprofile-instr-generate -fcoverage-mapping`). 131 derleme işi, 0 hata, 14 sn (yük altında, 4 eşzamanlı). `decodecorpus` bağlanırken `zstd_compress.o` dışarıda (Makefile'daki gibi; ilk denemede çift simge hatası, düzeltildi).
- **Mutant başına tam ağaç kopyası yok:** işçi başına bir APFS klonu (4 işçi); mutant yalnız tek dosya yeniden derlenir, kitaplık nesneleriyle yeniden bağlanır.

### Yoklama tablosu (hüküm 3)

| Program | Takım var mı | Komut | Korumalı kabukta | Test / denetim | Süre (1. / 2. koşu; yük altında) | Kararlılık |
|---|---|---|---|---|---|---|
| tree 2.2.1 | **takım yok** (kaynakta `tests/` yok; `Makefile`'da `test` / `check` hedefi yok) | — | — | — | — | — |
| zstd 1.5.7 | var (`tests/`; `make test`) | `fuzzer -v -s20261202 -i60` | koşuyor | 212 birim testi satırı + 60 tohumlu bulanık sınama | 5,09 / 5,20 sn (tepe 2,4 GB) | aynı (geçti / geçti) |
| | | `zstreamtest -v -s20261202 -i60` | koşuyor | 84 birim testi satırı + 61 bulanık sınama | 5,20 / 5,02 sn (tepe 3,2 GB) | aynı |
| | | `zstreamtest -v --newapi -t1 -s20261202 -i60` | koşuyor | 60 bulanık sınama | 0,67 / 0,35 sn | aynı |
| | | `invalidDictionaries` | koşuyor | 1 program (sözlük reddi) | 0,40 / 0,08 sn | aynı |
| | | `decodecorpus -t -s20261202 -n200` | koşuyor | 200 sınama | 1,31 / 1,10 sn | aynı |
| | | `poolTests` | koşuyor | 1 program (iş parçacığı havuzu) | 0,88 / 0,51 sn | aynı |
| sqlite3 3.46.1 | var (`test/`, 1 231 dosya; Tcl) | `testfixture test/<ad>.test`, 15 dosya: select1, insert, update, delete, expr, func, where, index, join, trigger1, rollback, vacuum, types, collate1, limit | koşuyor | **16 912 test**, 0 hata | toplam 5,1 / 2,7 sn | 15 / 15 aynı |

- Yük künyesi: zstd yoklaması başında 8,10 / 8,65 / 7,28, sonunda 8,33 / 8,69 / 7,30; sqlite3 11,95 / 10,09 / 8,09 → 11,49 / 10,06 / 8,10.
- **Kararsız test payı:** zstd 0 / 6 komut, sqlite3 0 / 15 dosya.
- **İşlev kapsamı (zstd; llvm-profdata + llvm-cov, kabukta; `ozet/zstd_kapsam_ozet.json`):** `lib/*.c`'de tanımlı 1 679 işlevin **853'ü (%50,8)** üç tanık komutunca en az bir kez çalıştırıldı. Kapsanan ve K2'nin görebildiği (−O1 ve −O2 nesnesinde simgesi olan; satır içine alınıp kaybolmayan) işlev: **482**. Kapsanmayanın büyük kısmı eski biçim çözücüleri (`lib/legacy/zstd_v0*.c`) ve sözlük kurucu. sqlite3'te kapsam ölçülmedi (bu dilimde sqlite3 yalnız yoklama).
- **Koşulmayan testler ve nedenleri** (hiçbiri ağ / kök / kurulum istediği için değil; bu dilimde ağ / kök / kurulum isteyen test görülmedi):
  - zstd `test-zstd` (`playTests.sh`, CLI gidiş-dönüş) ve `test-cli-tests` (`cli-tests/run.py`): denenmedi (süre bütçesi; CLI ayrıca derlenmeli). `test-fullbench`: hız ölçümü, doğruluk denetimi değil. `test-legacy`: ayrı derleme yapılandırması ister (`ZSTD_LEGACY_SUPPORT=4`; bizim derleme 5). `*32` hedefleri: `-m32` arm64'te yok. `test-fuzzer` / `test-zstream`'in özgün biçimi süre tabanlı (`-T200s`, `-T90s`); burada aynı programlar tohum + yineleme sayısıyla koştu (sonuç makinenin hızına bağlı değil).
  - sqlite3: 1 231 test dosyasının 15'i dışındakiler denenmedi (süre bütçesi); `testrunner.tcl` / `make devtest` koşulmadı.
- **sqlite3 derlemesinde iki engel (ikisi de çözüldü, kayıt için):** (1) Sistemin Tcl 8.5.9'u (`/usr/bin/tclsh`) `exec`'in hata dosyasını `TMPDIR`'e bakmadan `/tmp`'de açıyor; korumalı kabuk reddetti (`couldn't create error file for command: not owner`; kabuğun doğru çalıştığının ek kanıtı). Takımın yorumlayıcısı olarak anaconda'nın Tcl 8.6'sı kullanıldı (`TCLSH_CMD=/opt/anaconda3/bin/tclsh8.6`, `--with-tcl=/opt/anaconda3/lib`). **Bu bir yargıdır:** Tcl hedef ikili değil, takımın yorumlayıcısıdır (zstd'nin `/bin/sh`'ı, bizim Python'umuz gibi bir araç); A-49'un "üçüncü taraf hedef ikili" yasağının kapsamında saymadım. Ana oturum aksini derse sqlite3 satırı düşer. (2) `Makefile`'daki `sed -i "/dependency_libs/…" libsqlite3.la` GNU `sed` sözdizimi; BSD `sed` hata verdi. Kitaplık o satırdan önce kurulmuştu; `make` ikinci kez koşunca `testfixture`'a geçti (kaynakta değişiklik yok). `configure --disable-shared --disable-amalgamation`, `CFLAGS=-O2 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks`; `make -j4 testfixture` ikinci geçiş 10,9 sn.
- **A-42 olasılık hükmü (tanık üretimi):** yüksek — zstd takımı kabukta koşuyor, kararlı, mutant başına TAHMİN 10–25 sn (tek dosya derleme + iki bağlama + üç komut ≈ 11 sn test), kapsanan işlev 482.

## Sıra 3 — ön kayıt (08:39; commit `6fdc544a`, ek `9d7210ce`)

`GK-Z1_on_kayit.md`. Duman (ilk 10 işlev, 08:39, 35 sn): öldü 3, çökme 2, yaşadı 5; mutant başına 7,6–12,3 sn. Öldü payı Z4'ün alt ucunda olduğu için örneklem ana ölçümden önce 160 → 320'ye genişletildi (ek commit; aynı tohumlu sıranın öneki; ana sayı ilk 160'ta ayrıca verilecek).

## Sıra 4–5 — tanık üretimi (08:41 – sürüyor)

- 08:41: `zemin_olc.py tanik --etiket ana --bas 0 --adet 320` arka planda (4 işçi; TAHMİN bitiş 09:00–09:10). Aynı anda Ghidra kuyruğunda K2 küçük sınaması (`k2 --kosu duman`; o anda dosyada olan tanıklar).
- K2 küçük sınaması (08:41, 9 tanık, 3,5 sn): mutant düzeyi `fark_var` 3, `fark_yok` 1 (`ZSTD_getcBlockSize`, `<` → `<=`), hükümsüz 5; hücre hükümsüzlerinin 10 / 12'si "yerleştirme: işlevden ayrılmış parça" (clang −O1 / −O2'de `.cold.N` parçaları), 2'si SIMD. K1 `geçti` 0. Yol çalışıyor.
- Nesne denetimi (saf Python, `karsilastir_komut.Nesne`): mutantın −O2 nesnesinde değişen işlevler mutasyonlu işlev ve onu satır içine alanlar; zstd'de kaynak yolu göreli verildiği için (`lib/…`, çalışma dizini kopyanın kökü) `__FILE__` dizgisi özgünle mutantta aynı (assert iletileri K2'de sahte fark üretmez). sqlite3'te yollar mutlak: mutant `-ffile-prefix-map=<işçi>=<kaynak>` ile derleniyor.
- 08:45: sqlite3 sürücüsü yazıldı, ön kayıt eki 2 commit'lendi (`6d38cdb9`) — sqlite3'te hiçbir mutant koşulmadan önce.

### zstd tanık üretimi bitti (08:39 – 08:52; `ozet/zstd_tanik_ana.json`)

| Örneklem | İşlev | öldü (tanık) | yaşadı | çökme | zaman aşımı | derlenmedi | bayt eşit (4 adayda) | aday yok | öldü payı (test edilen) | çökme + zaman aşımı payı |
|---|---|---|---|---|---|---|---|---|---|---|
| ilk 160 (asıl ön kayıt) | 160 | **43** | 63 | 41 | 0 | 8 | 1 | 4 | 43 / 147 = %29,3 | 41 / 147 = %27,9 |
| 320 (ek örneklemle) | 320 | **80** | 128 | 82 | 0 | 17 | 5 | 8 | 80 / 290 = %27,6 | 82 / 290 = %28,3 |

- Çökme işaretleri (komut düzeyi): SIGABRT 107 (çoğu `DEBUGLEVEL=2` assert'i), SIGSEGV 57, SIGBUS 4. Bu dilimde tanık sayılmadı (ön kayıt).
- Öldüren komut: yalnız `fuzzer` 33, `fuzzer` + `zstreamtest` 20, yalnız `zstreamtest` 12, üçü 10, öbür bileşimler 4. Tanıkların işleci: `kosul_degil` 20, `arguman_sirasi` 18, `atama_silme` 14, `sabit` 10, `karsilastirma` 9, `sinir` 9 (`isaret_genislik` 0).
- **Maliyet (yük altında, yük ortalaması 11–19):** mutant başına (derleme + iki bağlama + üç komut) ortanca 10,95 sn, %90'lık 14,5 sn, en çok 64,5 sn; tek dosya derlemesi ortanca 0,57 sn; işlev başına ortalama 1,18 aday. 320 işlev 702,6 sn duvar saati (4 işçi).

## Sıra 6 — zstd tanıklarında K2 ve K1 (08:55 – 08:56, Ghidra kuyruğu; GK-E3 öncesi motor)

`ozet/zstd_k2_ana_k1.json` (hüküm imzası `140515db9e5b…`), `ozet/zstd_rapor_ana.json`. Süre 80 tanık × 2 hücre ≈ 1 dk.

| Küme | Tanık | `fark_var` | `fark_var_arayuz` | `fark_yok` | hükümsüz | `fark_yok` / hükümlü | tek taraflı %95 üst | `fark_yok` / bütün tanıklar (üst) |
|---|---|---|---|---|---|---|---|---|
| ilk 160 (asıl ön kayıt) | 43 | 6 | 5 | 5 | 27 | 5 / 16 = %31,3 | %54,8 | 5 / 43 = %11,6 (%22,9) |
| 320 (ek örneklemle) | 80 | 10 | 17 | 6 | 47 | 6 / 33 = **%18,2** | **%32,8** | 6 / 80 = %7,5 (%14,3) |

- Hücre düzeyi (160 hücre): `fark_var` 18, arayüz 33, `fark_yok` 11, hükümsüz 98. Hükümsüz nedenleri: yerleştirme 86 (84'ü işlevden ayrılmış parça: clang'ın `.cold.N` parçaları, zstd'de assert / hata yolları soğuk parçaya ayrılıyor; 2'si işlev simgesi yok), güvenilir küme dışı komut 11 (SIMD), adım bütçesi 1. Kesin kanallar: a (olay dizisi / çağrı argümanı) 12, c (çerçeve dışı yazma) 6; arayüz: b (argüman yazmacı) 29, d (dönüş yazmacı) 4.
- **K1 (`bayt_eş`) tanıklarda `geçti`: 0 / 160 hücre** (Z6 tuttu).

### `fark_yok` tanıklarının elle incelemesi (zstd, 6 / 6)

Araç: `zemin_olc.py incele` (iki tarafın `objdump` dökümü kabukta, her komutun 64 girdinin kaçında yürütüldüğü — öykünme yeniden, Ghidra kuyruğundan — ve argüman yazmaçlarının küçük değerleri). Dökümler `ozet/incele/zstd_*.txt`.

| # | İşlev (dosya:satır) | Mutasyon | Öldüren | İnceleme | Sınıf |
|---|---|---|---|---|---|
| 1 | `ZSTD_getcBlockSize` (zstd_decompress_block.c:66) | `srcSize < ZSTD_blockHeaderSize` → `<=` (yalnız `srcSize == 3`'te ayrışır) | üç komut | Karşılaştırma ve dal iki tarafta 64 / 64 yürütüldü; 64 girdinin hiçbirinde `x1 == 3` yok (3 işlevin sabit kümesinde var; `x1 ≤ 3` olan 9 girdinin hepsi `< 3`) | **(a) girdi üreteci ayıran değeri üretmedi** (eşitlik sınırı; G-8'in "eşitlik ve ±1 kapsamı") |
| 2 | `ZSTD_CCtx_setParametersUsingCCtxParams` (zstd_compress.c:1188) | `cctx->requestedParams = *params;` silindi | `zstreamtest` | Özgünde yapı kopyası (`ldp q / stp q`, ofset 368–420) **0 / 64**: girdilerin 2 / 64'ü ilk denetimi (`streamStage == zcss_init`) geçti, hiçbiri ikinciyi (`cdict == NULL`) | **(a) yol hiç koşulmadı** (tembel bellekte iki alanın birden sıfır olması gerekiyor) |
| 3 | `ZSTD_isRLE` (zstd_compress.c:3587) | açılmış döngünün sınırı `u < unrollSize` → `<=` | `fuzzer` (+ `zstreamtest` çökme) | Açılmış döngü gövdesi ilk sözcükten sonra 0 / 64 (rastgele bellekte ilk 8 bayt hiç "hepsi aynı bayt" değil; −O1'de fark komutu hiç yürümedi) | **(a) yol hiç koşulmadı** (≥ 32 baytlık tek tip bayt dizisi gerekiyor) |
| 4 | `ZSTD_ldm_skipRawSeqStoreBytes` (zstd_ldm.c:670; yalnız −O1 hücresi, −O2 hükümsüz) | `rawSeqStore->pos++;` silindi | `fuzzer` | `pos++` bloğu 0 / 64: 10 / 64 girdi `seq[pos]` yüklemesine ulaştı, 9'u geçersiz işaretçide tuzağa düştü (iki tarafta aynı tuzak), kalan 1'inde `currPos < lit + match` | **(a) yol hiç koşulmadı** (bellekteki işaretçi alanının geçerli adres olması gerekiyor) |
| 5 | `ZSTD_CCtxParams_setParameter` (zstd_compress.c:978) | `BOUNDCHECK(ZSTD_c_splitAfterSequences, value)` argümanları yer değiştirdi | `fuzzer` | `switch` kolu `param == 1010` ister; 64 girdinin hiçbirinde `x1 == 1010` yok (1010 sabit kümesinde var) | **(a) girdi üreteci ayıran değeri üretmedi** (`switch` kolu) |
| 6 | `ZSTD_DCtx_setParameter` (zstd_decompress.c:1911) | `if (value == 0)` → `if (!(value == 0))` | `fuzzer`, `zstreamtest` | `switch` kolu `dParam == 100` (`ZSTD_d_windowLogMax`) ister; 64 girdinin hiçbirinde `x1 == 100` yok (100 sabit kümesinde var) | **(a) girdi üreteci ayıran değeri üretmedi** (`switch` kolu) |

- **Sonuç (zstd): 6 / 6 `fark_yok` sınıf (a), girdi üretecinin kusuru.** (b) gözlem modeli farka bakmıyor: 0; (c) fark çağrılanın içinde: 0; (d) başka: 0. Üç tanesi sabit kümesinde duran bir değerin (3, 100, 1010) ilgili argüman yazmacına hiç düşmemesi (her girdide argüman başına bağımsız karışım; `sabit` payı %14, 64 girdide belirli bir sabitin belirli bir yazmaca düşme olasılığı düşük); üç tanesi tembel belleğin yapısız rastgele içeriği (sıfır alan, geçerli işaretçi, tek tip bayt dizisi üretilemiyor). Bu, GK-E3'ün G-6 / G-8 işinin (üreteç, kapsam kapısı) doğrudan hedefi; kapsam kapısı (mutasyon bloğu yürütülmediyse `fark_yok` yerine `hükümsüz`) 6'nın 3'ünü (2, 3, 4) yakalardı, kalan 3'ü (1, 5, 6) yalnız değer düzeyinde kapsam (eşitlik / `switch` kolu) yakalar.

## sqlite3 tanık üretimi ve K2 / K1 (08:52 – 09:23; ön kayıt eki 2)

- **Kapsam** (`ozet/sqlite3_kapsam_ozet.json`): `testfixture`'ın bağlama komutunda yeniden derlenen `src/*.c` işlevleri 2 011; 15 test dosyası **1 444'ünü (%71,8)** çalıştırdı; kapsanan ve −O1 / −O2'de simgeli 1 183. Kapsam derlemesi + 15 dosya + llvm-cov 21 sn.
- **Üretim** (`ozet/sqlite3_tanik_ana.json`; tohumlu sıranın ilk 160 işlevi; 4 işçi, 1 565 sn duvar saati, yük 13–19): öldü **44**, yaşadı 70, çökme 24, zaman aşımı 2, derlenmedi 10, bayt eşit 7, aday yok 3. Test edilen 140: öldü payı **%31,4**, çökme + zaman aşımı %18,6. Mutant başına ortanca 16,4 sn (%90'lık 20,8; bağlama 142 dosyayı tek clang çağrısında yeniden derliyor ≈ 11,6 sn); işlev başına 1,5 aday. İki mutant her test dosyasında 60 sn sınıra takıldı (zaman aşımı; 15 dakikaya yakın işçi süresi). Çökme komutları SIGSEGV 210, SIGBUS 20, SIGABRT 7, SIGTRAP 2; zaman aşımına düşen komut 17. Öldüren dosya sayısı: tek dosya 15 tanık, 14–15 dosyanın hepsi 8 tanık. İşleç: `kosul_degil` 15, `atama_silme` 10, `karsilastirma` 9, `sabit` 7, `arguman_sirasi` 3.
- **K2 / K1** (09:21, `ozet/sqlite3_k2_ana_k1.json`, imza `9cd04a82b10c…`; ikinci koşu `…_k2.json` aynı imza): 44 tanık → `fark_var` **23**, arayüz **7**, `fark_yok` **8**, hükümsüz **6**. `fark_yok` / hükümlü **8 / 38 = %21,1** (tek taraflı %95 üst **%34,8**); bütün tanıklar 8 / 44 = %18,2 (üst %30,4). Hücre: `fark_var` 46, arayüz 14, `fark_yok` 16, hükümsüz 12 (güvenilir küme dışı komut 10, yerleştirme 2). Kanallar: a 42, c 4; arayüz b 6, d 8. **K1 `geçti` 0 / 88 hücre.**

### `fark_yok` tanıklarının elle incelemesi (sqlite3, 8 / 8)

Ek araç: `ozet/incele/hizala.py` (iki dökümü hizalar; yalnız yazmaç adı farkı olan blokları ayırır, "anlamlı fark" bloklarının en çok kaç girdide yürütüldüğünü basar).

| # | İşlev (dosya:satır) | Mutasyon | Öldüren (dosya) | İnceleme | Sınıf |
|---|---|---|---|---|---|
| 1 | `sqlite3PagerSharedLock` (pager.c:5256) | `if( rc!=SQLITE_OK )` değillendi | 9 dosya | anlamlı fark blokları 0 / 64 (−O1, −O2) | (a) yol hiç koşulmadı |
| 2 | `sqlite3Utf8Read` (utf.c:156) | `sqlite3Utf8Trans1[c-0xc0]` → `[c-0xc1]` | `func` | Tablo okuması 3 / 64'te yürüdü; üçünde de ardından devam baytı (0x80–0xBF) yok, `c < 0x80` → iki tarafta da `0xFFFD`. Ayıran girdi: geçerli çok baytlı UTF-8 dizisi; devam döngüsü 0 / 64 | (a) ayıran girdi üretilmedi (bellek içeriği) |
| 3 | `sqlite3FixInit` (attach.c:533) | `(iDb==1)` → `(iDb==2)` | 3 dosya | karşılaştırma 0 / 64 (önceki yükleme geçersiz işaretçide tuzak) | (a) yol hiç koşulmadı |
| 4 | `accessPayload` (btree.c:5135) | `aNew = sqlite3Realloc(…)` silindi | 4+ dosya | anlamlı fark 0 / 64 | (a) yol hiç koşulmadı |
| 5 | `sqlite3ColumnIndex` (select.c:325) | döngüdeki eşleşme koşulu değillendi | `join` | Döngüye 2 / 64 girdi girdi; ikisi de `pTab->aCol` geçersiz işaretçisinden `hName` okurken tuzağa düştü (iki tarafta aynı tuzak); koşul 0 / 64 | (a) yol hiç koşulmadı (bellekteki işaretçi alanı) |
| 6 | `sqlite3ExprCodeTarget` (expr.c:5182) | bir `case`'in `break;`'i silindi | `join` | anlamlı fark 0 / 64 (`switch` kolu koşulmadı) | (a) yol hiç koşulmadı |
| 7 | `sqlite3Insert` (insert.c:1169) | `srcTab = pParse->nTab++;` silindi | `select1` (+ 3 dosyada çökme) | anlamlı fark 0 / 64 | (a) yol hiç koşulmadı |
| 8 | `whereLoopAddBtree` (where.c:3979) | `szIdxRow<szTabRow` → `>` | `where` | anlamlı fark 0 / 64 | (a) yol hiç koşulmadı |

- **Sonuç (sqlite3): 8 / 8 sınıf (a).** (b), (c), (d): 0.

## Birleşik sonuç (zstd + sqlite3)

| | Tanık | `fark_var` | arayüz | `fark_yok` | hükümsüz | `fark_yok` / hükümlü (üst %95) | `fark_yok` / bütün tanıklar (üst %95) |
|---|---|---|---|---|---|---|---|
| asıl örneklemler (zstd ilk 160 + sqlite3 160) | 87 | 29 | 12 | 13 | 33 | 13 / 54 = %24,1 (%35,5) | 13 / 87 = %14,9 (%22,7) |
| hepsi (zstd 320 + sqlite3 160) | **124** | **33** | **24** | **14** | **53** | **14 / 71 = %19,7 (%29,1)** | 14 / 124 = %11,3 (%17,1) |

- **14 / 14 `fark_yok` sınıf (a):** girdi üreteci o yolu koşmadı (10) ya da yolu koşup ayıran değeri / içeriği üretmedi (4: eşitlik sınırı 3, `switch` kolları 100 / 1010, UTF-8 devam baytları). Gözlem modelinin baktığı yerde kalıp farkı görmediği tek bir örnek yok. (b) 0, (c) 0, (d) 0.
- Okunuş (hüküm 6): oran testin öldürebildiği mutantlar üstünde; tek derleyici, iki program; eşik değil. Bu dilimde K2'nin yanlış kabulü **gözlem modelinden değil üreteçten** geliyor.
- Ölçülen yan sayı (`hizala.py`): "iki gövdenin yazmaç adı dışındaki farklı komutlarından hiçbiri iki tarafta da yürütülmediyse hücre `hükümsüz`" kuralı, ürün yolunda da uygulanabilir (mutasyonun yerini bilmeyi gerektirmez); bu 14 tanığın **7'sini** (zstd `CCtxParams_setParameter`; sqlite3 `PagerSharedLock`, `Insert`, `ExprCodeTarget`, `FixInit`, `whereLoopAddBtree`, `accessPayload`) `fark_yok`'tan çıkarırdı. Kalan 7'de fark komutu yürütülüyor ama ayıran durum oluşmuyor: yerleşim değişikliği yüzünden "yürütüldü" görünen bloklar (zstd `setParametersUsingCCtxParams`, `DCtx_setParameter`, `isRLE` −O2, `ldm_skipRawSeqStoreBytes`), eşitlik sınırı (`getcBlockSize`), yapılı bellek (`ColumnIndex` geçersiz işaretçi, `Utf8Read` devam baytı). Bunlar için G-8'in değer düzeyi kapsamı (eşitlik / ±1, döngüde 0 / 1 / çok yineleme) ve yapılı bellek üreteci gerekir. GK-E3'e girdi.

## Sıra 7 — ikinci koşu (Z7)

- (b) zstd K2 ikinci koşusu (09:05, `ozet/zstd_k2_ana_k2.json`): hüküm imzası `140515db9e5b889b…` — birinci koşuyla **birebir aynı**; sayılar aynı (10 / 17 / 6 / 47).
- (a) zstd tanıklarının testleri yeniden (09:11 – 09:14, 3 işçi, bağlı ikililer aynen; `ozet/zstd_tekrar_ana.json`): **80 tanığın 79'u yine öldü**, 78'inin üç komut sonucu birebir aynı. İki sapma: `HIST_countFast_wksp` (`c4752b2f4b42`; `fuzzer` ilk koşuda `sinyal`, ikincide `kaldi`; yine öldü; K2'de hükümsüz) ve `ZSTD_decompressBlock_deprecated` (`fe3bf59c8f1d`; `fuzzer` ilk koşuda `kaldi`, ikincide `sinyal` → sınıf **öldü → çökme**; K2'de `fark_var`). Mutantlar kararsız davranıyor (büyük olasılıkla ilklenmemiş bellek okuması); taban takım iki koşuda kararlıydı. Ön kaydın "sınıfı değişen tanık 0" beklentisi **tutmadı (1 / 80)**. Bu tanık çıkarılırsa zstd: 79 tanık, `fark_var` 9 / arayüz 17 / `fark_yok` 6 / hükümsüz 47; `fark_yok` / hükümlü 6 / 32 = %18,75 (ana sayı değişmiyor sayılır: sapan tanık `fark_yok` değil).

## Ön kaydın hükmü (Z1–Z8)

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| Z1 | sarmalayıcının üç sınaması tutar | 3 / 3 (+ bellek) | tuttu (ön kayıttan önce görülmüştü) |
| Z2 | ≥ 2 programın takımı kabukta koşar (tree yok, zstd ve sqlite3 koşar) | zstd 6 komut, sqlite3 15 dosya; tree takım yok | tuttu (görülen) |
| Z3 | kararsız test payı | zstd 0 / 6, sqlite3 0 / 15 | görülen; mutant evresi Z7 (a)'da |
| Z4 | öldü payı %30–%65; çökme + zaman aşımı %5–%30; ilk 160'tan ≥ 50 tanık (zstd) | zstd ilk 160: öldü **%29,3**, çökme %27,9, tanık **43**; zstd 320: %27,6 / %28,3, 80 tanık. sqlite3 (ek 2, beklenti öldü %30–%70): **%31,4** | zstd öldü payı **tutmadı** (alt sınırın 0,7 ve 2,4 puan altı); çökme payı tuttu; ≥ 50 tanık ilk 160'ta **tutmadı** (43), ek örneklemle 80; sqlite3 öldü payı tuttu |
| Z5 | tanıklarda `fark_yok` / hükümlü: ana oturumun TAHMİNİ %5–%25; benimki %10–%40; hükümsüz %20–%60 | zstd 320: **%18,2** (6 / 33); zstd ilk 160: %31,3 (5 / 16); sqlite3: **%21,1** (8 / 38); birleşik: **%19,7** (14 / 71; üst %29,1). Hükümsüz: zstd %58,8 (47 / 80), sqlite3 %13,6 (6 / 44) | `fark_yok` payı iki aralıkta da tuttu (zstd ilk 160 ana oturumun aralığının dışında, benimkinin içinde); hükümsüz zstd'de tuttu, sqlite3'te **tutmadı** (alt sınırın altında) |
| Z6 | tanıklarda K1 `geçti` 0 | zstd 0 / 160 hücre, sqlite3 0 / 88 hücre | tuttu |
| Z7 | (a) tanık testleri yeniden: sınıfı değişen 0; (b) K2 ikinci koşusu aynı imza | (a) zstd 79 / 80 yine öldü, 1 tanık çökmeye döndü (sqlite3'te (a) koşulmadı: bağlı `testfixture`'lar boyutu yüzünden silinmişti); (b) zstd `140515db…`, sqlite3 `9cd04a82…` iki koşuda aynı | (a) **tutmadı** (1 / 80), (b) tuttu |
| Z8 | durağan sınama testi geçer | `tests/test_gk_z1_zemin.py` 16 / 16; tam takımda da | tuttu |

## Maliyet ve tam ölçüm (GK-E4) için TAHMİN

- Ölçülen (yük altında, 4 işçi): zstd işlev başına 2,2 sn duvar saati (mutant başına 10,95 sn ortanca), sqlite3 9,8 sn (mutant başına 16,4 sn ortanca; iki "her dosyada zaman aşımı" mutantı dahil). K2: 80 tanık ≈ 1 dk, 44 tanık < 1 dk.
- Hükümlü tanık verimi: zstd 33 / 320 işlev = %10,3; sqlite3 38 / 160 = %23,8.
- 0 / n'nin tek taraflı %95 üst sınırının ≤ %1 olması için program başına n ≥ 268 hükümlü tanık: zstd ≈ 2 600 işlev-mutantı (evrende 482 işlev var: işlev başına ≈ 5–6 mutant gerekir), sqlite3 ≈ 1 130 işlev (evren 1 183; sığıyor).
- **TAHMİN:** zstd 1,5–3 saat, sqlite3 2–4 saat (dosya başına zaman sınırı 60 → 20 sn indirilirse alt uca yakın); iki program 3,5–7 saat, Ghidra kuyruğu payı ihmal edilebilir. K-3'ün "en az 3 program" şartı için üçüncü takım gerekir: A-49'un listesinde tree'nin takımı yok (yeni program Berke'nin kararı).
- Bugünkü üreteçle oran ≈ %20: eşik (≤ %1) hangi n'de olursa olsun tutmaz; tam ölçüm, GK-E3'ün üreteç / kapsam işlerinden SONRA anlamlı.

## Tam takım (09:14 – 09:27)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (geçici çalışma verisi bağlarıyla; sonra kaldırıldı): **12 142 geçti / 55 atlandı / 0 kaldı** (764,65 sn, yük altında, başlangıçta yük 16,36 / 13,89 / 13,58). Taban 12 126 + bu paketin 16 testi = 12 142. Günlük `GKZ1/ozet/gunluk/tam_takim.log`.

## Olay: 5 GB sınırı aşıldı (sqlite3 üretimi; 09:26'da fark edildi ve silindi)

- Bir sqlite3 mutantı (`39abe73c0dfe`, `sqlite3Insert`, `srcTab = pParse->nTab++;` silindi) altı test dosyasında (`join`, `update`, `delete`, `rollback`, `limit`, `vacuum`) kendi `testdir/test.db`'sini 2 GB'a büyüttü: sarmalayıcının dosya boyu sınırı (`RLIMIT_FSIZE` 2 048 MB) her dosyayı kesti, ama kök başına toplam sınır yoktu. Toplam ≈ 12 GB gerçek veri (`diskutil` "Volume Used" 692,7 → 680,0 GB silmeden sonra). Gönderim metninin "5 GB'ı aşacak veri üretmeden önce dur ve bildir" kuralı **çiğnendi**: bu davranışı (mutantın sonsuz ekleme döngüsü) önceden görmedim; fark ettiğim anda kendi koşu kökümdeki o dizini sildim (ara ürün; paket bitişte zaten silinecekti).
- Sonraki dilim için önlem: dosya boyu sınırı takıma göre (sqlite3 test veritabanları için 256 MB yeter; yoklamadaki en büyük ölçülmedi) ve sarmalayıcıya kök başına toplam bayt kotası (koşu sırasında yoklanır, aşınca ağaç öldürülür). Bu pakette yazılmadı.

## A-49'un altı koşulu — nasıl sağlandı

1. **Yalnız kendi derlediğimiz üç program:** `zemin_olc.A49_PROGRAMLARI` = tree 2.2.1, zstd 1.5.7, sqlite3 3.46.1 (`kimlik_v1/x_*`; redis yok, testi var). Çalışan her ikili koşu kökünde, bu oturumda, bu makinenin clang'ıyla kaynaktan derlendi (zstd: kendi derleme sürücümüz; sqlite3: `configure` + `make testfixture`). İndirilmiş hazır ikili, Debian ikilisi, mac uygulaması çalıştırılmadı. Araç olarak kullanılanlar: clang, `make`, `/bin/sh`, `cp`, llvm-profdata / llvm-cov, `objdump`, sqlite3 takımının yorumlayıcısı anaconda Tcl 8.6 (Sıra 2'deki yargı).
2. **Korumalı kabuk:** her süreç `zemin_korumali.calistir` → `sandbox-exec` (ağ kapalı, yazma yalnız `GKZ1/` kökü, gizli dizin okunmaz); süre sınırında ağaç `SIGKILL`; bellek 8 192 MB; dosya boyu 2 048 MB. Kendi sınaması dört / dört tuttu; sqlite3 derlemesindeki Tcl 8.5 `/tmp` reddi kabuğun canlı ortamda da tuttuğunu gösterdi.
3. **Yalnız ölçüm:** ürün yolunda hiçbir şey çalıştırılmadı (Karadul analizi, geri kurma, kabul koşusu yok); `karadul/` altına bu paketten kod girmedi (`git diff --stat 8f56f93c` yalnız `scripts/arge/gerikurma/zemin_*.py`, `tests/test_gk_z1_zemin.py`, `docs/…/GK-Z1*.md`). K2 / K1 hükmü nesne dosyaları üstünde Ghidra'nın yorumlayıcısında (A-46'nın beş koşulu; nesneler işlemcide çalıştırılmadı).
4. **Çalışan şey takımın kendisi:** zstd'nin `tests/{fuzzer,zstreamtest,invalidDictionaries,decodecorpus,poolTests}.c`'si ve kitaplık (mutantı dahil); sqlite3'ün `testfixture`'ı ve 15 `.test` dosyası. Ağ / kök / kurulum isteyen test görülmedi; koşulmayan testler nedenleriyle Sıra 2'de.
5. **Paket kurulmadı, ağa çıkılmadı.** Eksik araç çıkmadı (Tcl sistemde ve anaconda'da kuruluydu).
6. **Durağan sınama:** `zemin_olc.py` `subprocess` / `os.system` / `os.exec*` / `os.spawn*` / `pty` / `multiprocessing` içe aktarmıyor, `cift_kumesi`'ni içe aktarmıyor; `zemin_korumali.py`'de tek süreç başlatma noktası `subprocess.Popen(komut_dizisi(...))`, ilk öğe `/usr/bin/sandbox-exec`. JVM ürünün yoluyla (`oykun._baslat` → `_ensure_pyghidra_started`, süreç içi). Testler: `tests/test_gk_z1_zemin.py::test_olcum_betigi_surec_baslatmaz`, `::test_sarmalayicida_tek_surec_baslatma_noktasi`, `::test_komut_dizisi_ilk_ogesi_sabit`.

## Temizlik ve ayak izi (09:30 – 09:39)

- `ozet/` dışındaki her şey silindi: klonlar (`zstd/kaynak`, `sqlite3/kaynak`, `tree/kaynak`, dört işçi kopyası × 2), nesneler, mutantlar (zstd 320, sqlite3 160 işlevin denemeleri), bağlı test ikilileri, `insa/` (sqlite3 derleme ağacı), kapsam ham verisi, test çalışma dizinleri, `.kabuk/`, `kabuk_sinama/`. Görünür boyut (`du`) ≈ 1,8 GB; `diskutil` "Volume Used" 680,9 → 678,8 GB (başka ajanlar da yazıyordu). Bundan önce 09:26'da 12 GB'lık mutant test veritabanları silinmişti (692,7 → 680,0 GB; yukarıdaki olay). Bir sqlite3 testi (`delete.test`) mutantın `test.db`'sine kullanıcı değişmezlik bayrağı (`uchg`) koymuştu; `chflags -R nouchg` ile kaldırılıp silindi (yalnız kendi kökümde).
- Kalan `GKZ1/ozet/` **4,9 MB**: tanık / K2 / rapor / yoklama / kapsam JSON'ları, işlev evrenleri (`*_islevler.json`), `sqlite3_bag.json` (bağlama komutu), `zstd_kur.json` (bayraklar), `kunye.json` (betik ve kaynak sha256'ları), `incele/` dökümleri + `hizala.py`, `kabuk_deneme.c`, `gunluk/` (bütün koşu günlükleri, tam takım dahil). Mutantlar tanık kayıtlarındaki (dosya, satır, sütun, işleç, eski, yeni) ve bayraklarla yeniden üretilir.
- Arka planda süreç yok (`ps` / `pgrep -P` denetlendi). Worktree'deki geçici çalışma verisi bağları kaldırıldı; `git status` temiz. Ana ağaca, `GKD/`, `GKE1/`, `GKE2/`, `ANA/`'ya ve `kimlik_v1/`'e yazılmadı.

## Kalan / sonraki dilime notlar

- sqlite3'te Z7 (a) (tanık testlerini yeniden koşmak) yapılmadı: bağlı `testfixture`'lar (her biri ≈ 10 MB) disk için test sonrası siliniyordu; yeniden bağlama ≈ 12 sn / tanık. K2 tarafı (Z7 b) iki programda da koşuldu.
- Sarmalayıcıya kök başına toplam bayt kotası eklenmeli (5 GB olayı); sqlite3 için dosya boyu sınırı 256 MB.
- zstd'de hükümsüz hücrelerin 84 / 98'i "işlevden ayrılmış parça" (`.cold.N`; kalanlar SIMD 11, işlev simgesi yok 2, adım bütçesi 1; sqlite3'te SIMD 10, simge yok 2): yerleştiricinin parçaları birlikte yerleştirmesi K2'nin zstd kapsamını en çok artıracak iş (assert'li derlemede belirgin).
- GK-E3'e girdi: 14 `fark_yok` tanığı (kimlik listesi `ozet/*_rapor_ana.json`, dökümler `ozet/incele/`).

## Commit'ler

`7cb25227` sarmalayıcı + kendi sınaması · `b86ff0db` yoklama · `6fdc544a` ön kayıt · `9d7210ce` ön kayıt eki (160 → 320) · `6a7d5f5b` ilerleme · `6d38cdb9` ön kayıt eki 2 (sqlite3) + sürücü · `9afe1a79` özet alt komutu · `51db6d75` ilerleme · `6da475d3` zstd üretimi · `c300a4e2` zstd K2 / K1 + inceleme · `851d7c26` Z7 (b), A-49 · `2fd4ef19` Z7 (a) · `857dab35` sqlite3 + birleşik · `99631b1f` Z1–Z8, GK-E4, tam takım · (bu commit) temizlik, kapanış.

## PAKET BİTTİ
