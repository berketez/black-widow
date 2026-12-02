# GK-Z1 ön kaydı — K2'nin bağımsız zeminde ilk ölçümü (tanık üretimi ve K2 / K1 hükmü)

Ölçümden (tanık üretimi, K2 koşusu) ÖNCE commit'lenir. Tutmayan beklenti silinmez; sabitler sonradan değişmez. Sıra 1 (sarmalayıcı) ve Sıra 2 (yoklama, kapsam) gönderim metnindeki sırayla bu kayıttan ÖNCE yapıldı: Z1, Z2, Z3'ün değerleri o ölçümlerde görüldü (aşağıda "görülen" diye yazılı); Z4–Z8 ölçülmeden yazılıyor.

## 1. Sabitler

| Ad | Değer |
|---|---|
| Program | zstd 1.5.7 (`~/karadul_olcum/kimlik_v1/x_libzstd/zstd-1.5.7`, koşu kökünde APFS klonu). tree: takım yok. sqlite3: bu dilimde yalnız yoklama (tanık üretimi yok; süre). |
| Tohum | `20261202` (`zemin_olc.GKZ1_TOHUM`) |
| İşlev evreni | `lib/*.c`'de tanımlı, üç tanık komutunun kapsam derlemesinde en az bir kez çalışan, −O1 ve −O2 nesnesinde simgesi olan ve kendine ait (başka işlevle paylaşılmayan) kod satırı bulunan işlevler: 482 (`GKZ1/zstd/islevler.json`) |
| Örneklem sırası | evren `(dosya, işlev)`'e göre sıralı, sonra `random.Random("20261202:gkz1:zstd").shuffle` |
| Örneklem büyüklüğü | sıranın ilk **160** işlevi. Önce ilk 10 (duman), sonra 10–160. Bütçe yetmezse sıranın bir **öneki**yle durulur (önek de tohumlu örneklemdir); yazılır |
| Mutasyon üreteci | `scripts/arge/gerikurma/mutasyon_c.py` (GK-D; değiştirilmeden içe aktarılır; sha256 `1fbfdd303640b580…`, commit `16a072e7`). Aday sırası `cift_kumesi.kur`'un `mutantlar` iç işleviyle aynı: satır başına bütün adaylar, `random.Random("20261202:n1:<dosya>:<işlev>")` ile işleç sırası ve işleç içi karışım, işleçler arasında sırayla. İşlev başına en çok **4** aday denenir; ilk derlenen ve −O2 nesnesi özgününden farklı olan aday işlevin tek mutantıdır (−O2 nesnesi bayt bayt aynıysa aday `bayt_es_atildi`, sıradakine geçilir) |
| Satırlar | işlevin llvm-cov kod bölgelerinin satırları (yalnız işlevin kendi dosyası; başka işlevle paylaşılan satır çıkarılır) |
| Test derlemesi | clang (Apple, `/usr/bin/clang`, `--target=arm64-apple-macos`) `-O2 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks` + `tests/Makefile`'ın bayrakları (`-DDEBUGLEVEL=2 -DZSTD_LEGACY_SUPPORT=5 -DZSTD_MULTITHREAD -DXXH_NAMESPACE=ZSTD_ -DZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY=1`, içerme dizinleri). Mutantta yalnız değişen dosya yeniden derlenir ve `fuzzer`, `zstreamtest` yeniden bağlanır |
| Test komutları (mutant başına) | `fuzzer -v -s20261202 -i60`; `zstreamtest -v -s20261202 -i60`; `zstreamtest -v --newapi -t1 -s20261202 -i60` (üçü de yoklamada kararlı) |
| Korumalı kabuk | `zemin_korumali.calistir`; süre sınırı komut başına `max(5 × tabanın iki koşusundan uzunu + 20 sn, 60 sn)`; bellek sınırı 8 192 MB (ağacın yerleşik bellek toplamı); dosya boyu 2 048 MB |
| Sınıflama | komut sonucu: `gecti` (çıkış 0) / `kaldi` (sıfırdan farklı çıkış: takımın kendi bildirdiği başarısızlık) / `sinyal` (işaretle sonlandı: assert, çökme) / `zaman_asimi` / `bellek_asimi`. Mutant: **öldü** = kararlı komutlardan en az biri `kaldi` (tabanda `gecti`) → **tanık**; **zaman aşımı / çökme** = farklılık yalnız `sinyal` / `zaman_asimi` / `bellek_asimi` (bu dilimde tanık sayılmaz, sayısı yazılır); **yaşadı** = üç komut da tabanla aynı; **derlenmedi** = 4 adayın hiçbiri derlenmedi ya da bağlanmadı |
| K2 profili | `k2_kucuk_olc.N1_PROFILLERI` = (−O1, −O2): özgün işlev ↔ mutant işlev, iki nesne aynı bayraklarla (yukarıdaki test derlemesinin bayrakları; yalnız düzey değişir). −O2 hücresinin mutant nesnesi testin öldürdüğü derlemenin nesnesiyle bayt bayt aynıdır |
| Motor | **GK-E3 öncesi motor**: taban `8f56f93c`'deki `karadul/reconstruction/gerikurma/oykun.py` (sha256 `aa52dba85ffe0e9a…`), `yerlestir.py` (`7645b897934cb3e9…`), `goruntu.py` (`4a58cc5f831a77a1…`); `O.nesne_cifti` (nesne ↔ nesne kipi, GK-E1 / GK-E2'nin yolu); N_GIRDI 64, K2_TOHUM 20261130, adım 5 000, sayfa 64, süre 60 sn / çift. Ghidra kuyruğundan (`ghidra_kuyruk.sh GKZ1 …`) |
| Mutant düzeyi K2 hükmü | iki hücreden: en az birinde `fark_var` → `fark_var`; değilse en az birinde `fark_var_arayuz` → arayüz; değilse en az birinde `fark_yok` → `fark_yok`; değilse `hükümsüz` (GK-E1'in `k2_kucuk_olc` kuralı) |
| K1 | `karsilastir_komut.bayt_es` (A-45 / A-48), aynı iki nesnede, iki hücrede |
| Oran | **ana:** tanıklarda `fark_yok` / (tanıklarda `fark_var` + arayüz + `fark_yok`) — hükümsüzler paydada yok; **ek:** `fark_yok` / bütün tanıklar. Tek taraflı %95 üst sınır: Clopper–Pearson (`zemin_olc.ust_sinir_95`) |
| `fark_yok` incelemesi | her biri elle; yardımcı kayıt: iki gövdenin 4 baytlık sözcük farkı (`difflib`) ve bu farklı komutlardan herhangi birinin 64 girdinin birinde öykünmede yürütülüp yürütülmediği. Sınıflar: (a) girdi üreteci o yolu hiç koşmadı (farklı komutların hiçbiri yürütülmedi); (b) gözlem modeli o farka bakmıyor; (c) fark çağrılanın içinde kalıyor (mutasyon yalnız çağrıya giden değeri / çağrı sonrası kullanılmayan yolu değiştiriyor ve fark çağrılana geçen bellek içeriğinde); (d) başka |
| Bütçe | tanık üretimi en geç 10:30'da durur; K2 koşusu en geç 10:50'de başlar |

## 2. Beklentiler

| No | Beklenti | Durum |
|---|---|---|
| Z1 | Sarmalayıcının üç sınaması tutar | **görülen** (Sıra 1): üçü de tuttu (+ bellek) |
| Z2 | En az iki programın takımı korumalı kabukta koşar. Program program beklenti: tree takım yok; zstd koşar; sqlite3 koşar (yorumlayıcı izin verilirse) | **görülen** (Sıra 2): zstd ve sqlite3 koşuyor; tree takım yok |
| Z3 | Kararsız test payı | **görülen** (Sıra 2): zstd 0 / 6 komut, sqlite3 0 / 15 dosya. Mutant evresi için beklenti: tanık tekrarında (Z7) sınıfı değişen tanık 0 |
| Z4 | Öldürülen mutant payı (öldü / derlenen ve bayt eşit olmayan mutantlar): **%30–%65** (TAHMİN; dayanak: kapsanan işlevler, assert'li derleme, birim + bulanık sınama). Zaman aşımı / çökme payı **%5–%30** (TAHMİN). Tanık sayısı ≥ 50 (160 işlevden) |
| Z5 | Tanıklarda K2 `fark_yok` payı (ana oran): **ana oturumun TAHMİNİ %5–%25** (ölçüm değil). Benim beklentim **%10–%40** (TAHMİN; dayanak: GK-E1'in N1'inde mutant düzeyi `fark_yok` 25 / 90 = %27,8, içinde eşdeğer mutant da var; zstd işlevleri tree'ninkinden büyük ve çağrısı çok, girdi üretecinin yolu koşma payı daha düşük olabilir). Ayrıca TAHMİN: tanıkların **%20–%60**'ı hükümsüz (zstd −O2'de SIMD / güvenilir küme dışı komut, bütçe) |
| Z6 | Tanıklarda K1 `geçti` sayısı **0** (iki hücrede). Bir tane bile görülürse DUR: ölçüm durur, ilerleme dosyasına yazılır |
| Z7 | İki koşu aynı hükmü verir: (a) bütün tanıkların test komutları yeniden koşulunca sınıfları ve komut sonuçları aynı; (b) K2 ikinci koşusunun hüküm imzası (`hukum_imzasi_sha256`) birincisiyle aynı |
| Z8 | Durağan sınama testi (`tests/test_gk_z1_zemin.py::test_olcum_betigi_surec_baslatmaz`, `test_sarmalayicida_tek_surec_baslatma_noktasi`) geçer |

## 3. Sayının okunuşu (hüküm 6)

- Oran **testin öldürebildiği mutantlar** üstündedir: test takımının göremediği fark burada da görünmez (seçim yanlılığı). Mutant dağılımı ürün adaylarının (decompiler çıktısı, model onarımı) dağılımı değildir; oran onlara taşınmaz.
- Küçük örneklemde tek taraflı %95 üst sınırıyla verilir; **eşik değildir**, damga açmaz (A-47).
- Tanık program düzeyindedir: işlevin özgünü ile mutantının işlev düzeyinde farklı davrandığı, kaynağın anlamının değiştiğinden ve testin programı farklı bulmasından çıkarılır. Mutasyon yalnız işlevin satır içine alındığı bir çağıranda etkili olabilir; K2 ise işlevin kendi simgesini karşılaştırır. `fark_yok` incelemesi bunu da sınar.
- Tek program (zstd) ve tek derleyici; ≥ 3 program şartı (A-14 / K-3) bu dilimde yok.

## 4. Ek (08:40; duman sonrası, ana ölçümden ÖNCE)

Duman (sıranın ilk 10 işlevi; 08:39): öldü 3, çökme 2, yaşadı 5 (bir adayda derlenmedi, sıradaki aday kullanıldı); mutant başına 7,6–12,3 sn (yük altında). Öldü payı 3 / 10 Z4'ün alt ucunda: 160 işlevle 50 tanık hedefine yetmeyebilir. **Örneklem 160 → 320 işleve genişletildi** (aynı tohumlu sıranın öneki; başka hiçbir sabit değişmedi). Ana sayı ilk 160'ta ayrıca verilir (asıl ön kaydın örneklemi); 320'nin tamamı "ek örneklemle" etiketli. Bütçe kuralı (10:30) aynen. Z4–Z8 değişmedi.

## 5. Ek 2 (08:45; sqlite3 tanık üretimi — sqlite3'te hiçbir mutant koşulmadan ÖNCE)

zstd üretimi beklenenden hızlı (mutant başına ≈ 9 sn, 4 işçi): sqlite3 de ikinci program olarak eklenir. §1'in kuralları aynen; farklar:

| Ad | Değer |
|---|---|
| İşlev evreni | `testfixture`'ın bağlama komutunda (`insa/make.out`) yeniden derlenen `src/*.c` dosyaları (`test*.c`, `tclsqlite.c` hariç; `parse.c` / `fts5.c` üretilmiş dosyalar hariç); 15 test dosyasının kapsam derlemesinde en az bir kez çalışan, −O1 ve −O2 nesnesinde simgesi olan, kendine ait kod satırı bulunan işlevler |
| Örneklem | `random.Random("20261202:gkz1:sqlite3").shuffle` ile sıranın ilk **160** işlevi; önce ilk 10 (duman) |
| Test derlemesi | `make testfixture`'ın bağlama komutu aynen (`-O2 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks` + takımın `-DSQLITE_TEST=1 …` bayrakları); mutantta yalnız değişen dosyanın yolu işçi kopyasınınkiyle değişir; `-ffile-prefix-map=<işçi>=<kaynak>` (`__FILE__` özgününkiyle aynı kalsın) |
| Test komutları | 15 dosya (`select1 … limit`; yoklamadaki küme), her biri `testfixture test/<ad>.test`; sonuç `kaldi` = sıfırdan farklı çıkış ya da "N errors" > 0 |
| K2 nesneleri | aynı bağlama komutunun derleme bayraklarıyla `clang -c`, −O1 ve −O2 (özgün: kaynak ağacından; mutant: işçi kopyasından, aynı yol haritasıyla) |
| Beklentiler | Z4 (sqlite3): öldü payı **%30–%70** (TAHMİN; Tcl takımı SQL sonuçlarını denetliyor); Z5 (sqlite3): `fark_yok` payı **%10–%40** (TAHMİN), hükümsüz **%20–%60**; Z6 0; Z7 K2 ikinci koşu aynı imza. Ana sayı program program ve birlikte verilir |
