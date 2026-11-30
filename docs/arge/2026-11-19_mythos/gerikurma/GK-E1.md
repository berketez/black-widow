# GK-E1 — öykünme motorunun ilk dilimi ve küçük sınama (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE1.md`; bağlayıcı tasarım `GK-E_ON_TASARIM.md` §9 (A-47); A-46'nın beş koşulu. Sert son 2026-11-30 13:15.

## Künye

- Dal: `worktree-agent-a37bbb7883d8e0f31`; taban: `98462fd7`'den `git merge --ff-only 748169ab` (hızlı ileri sarma; HEAD `748169ab`).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE1/` (`yoklama/` arayüz yoklaması).
- Python `/opt/anaconda3/bin/python`, pyghidra 3.0.0, JPype 1.6.0; Ghidra `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`.
- Başlangıç 10:45. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Hiçbir nesne ve ikili işlemcide çalıştırılmadı.

## Sıra 1 — öykünücü arayüzü yoklaması (10:46 – 10:51)

Betik: `GKE1/yoklama/yokla.py` (depoda değil; koşu kökünde). Elle yazılmış 4 komut (`add`, `lsl`, `ldr`, `add`) + `ret`, `clang -c` ile kodlandı, baytlar öykünücü belleğine yazıldı; program (Ghidra projesi) YOK.

- **Seçilen arayüz:** `ghidra.pcode.emu.PcodeEmulator(Language, PcodeEmulationCallbacks)` (Emulation modülü; `AbstractPcodeMachine<byte[]>`). Kaynağı (`Emulation-src.zip`) okundu: iş parçacığı `BytesPcodeThread`, yürütücü `PcodeExecutor` P-code işlemlerini tek tek yorumlar ("decode → p-code → executor"); JVM bayt koduna çeviren öykünücü ayrı sınıftır (`ghidra.pcode.emu.jit.JitPcodeEmulator`) ve kullanılmadı. Eski `EmulatorHelper` bir `Program` ister; bu arayüz yalnız dil (`AARCH64:LE:64:v8A`, `SleighLanguage`) ister.
- **Neden bu:** (1) program olmadan çalışıyor; (2) saf yorumlama; (3) `PcodeEmulationCallbacks` arayüzündeki `beforeLoad` / `beforeStore` geri çağrıları her bellek erişiminin adresini işlem yürümeden önce verir: tuzak (boş sayfa, eşlenmemiş adres) ve tembel bellek burada kurulur; (4) `stepInstruction` komut komut ilerler, her komuttan önce kodlamaya bakılabilir.
- **Ölçülen:** sonuç doğru (`x0 = ((5 + 7) << 1) + 0x1122334455667788`); `beforeLoad` geri çağrısı yüklemeyi gördü; geri çağrıda atılan istisna komutu yarıda keser (`x2` değişmedi; ardından `dropInstruction` gerekir); `ret` sonrası sayaç `x30`'a gitti; 9 000 komutluk döngü 1,20 sn (≈ 133 µs / komut, yük altında); öykünücü + iş parçacığı kurulumu ≈ 1,1 ms; yazmaç yazımı ≈ 10 µs; belleğe saklanan değerin bayt dizisi küçük uçlu.
- **Engel ve çözümü:** JPype 1.6'nın vekil nesnesi arayüzün `default` yöntemlerini çağıramıyor (`NoSuchMethodError … invokeSpecial`); arayüzün bütün yöntemleri Python tarafında açıkça yazıldı (`wrapFor` → `PcodeEmulationCallbacks$Wrapper`).
- Hüküm: saf yorumlama çalışıyor → sıra 2'ye geçildi.

## Sıra 2 — yerleştirici (10:51 – 10:53; commit `bd1b65ad`)

- `karadul/reconstruction/gerikurma/yerlestir.py` (saf Python): `yerlestir(nesne, işlev, taban, çözücü) → Yerlesim` (çözülmüş baytlar ya da `hukumsuz` nedeni). Başvurular: dal 26 bit, sayfa / sayfa içi (add ve yükleme / saklama ölçeği; hizasız → `hükümsüz`), GOT sayfa / sayfa içi (yuva çözücüde, hedef adresi anahtarlı; yuvanın içeriği hedefin adresi). Mach-O ve ELF (`karsilastir_komut.Nesne` üstünden; `Nesne` / `Hedef` / `Basvuru` alanlarına adla erişilir).
- Hedef çözücü bir arayüz (`HedefCozucu`); bu dilimde `NesneCozucu`: dış adlar (çağrılan işlev, genel veri) ada göre ortak yapay adrese (64 KB'lik yuva), birim içi yazılabilir veri ada göre, değişmez veri (dizgi, sabit havuzu, salt okunur `static`) **içeriğe** göre: aynı içerik iki tarafta aynı adrese, farklı içerik farklı adrese düşer. Ürün yolu (nesne ↔ bağlı ikili) aynı yerleştiriciyi başka bir çözücüyle kullanır (yazılmadı; sonraki dilim).
- `hükümsüz`: işlev simgesi yok, işlevden ayrılmış parçaya dal (`.cold`, `.part`, `OUTLINED_FUNCTION`), işlev dışına başvurusuz dal, desteklenmeyen tür (TLV, mutlak, çıkarma çifti …), eşlenemeyen ya da içeriği eksik hedef, menzil dışı.
- Bellek düzeni tek yerde (`yerlestir.py` başı); ön kayıt §1.
- Test: `tests/test_gk_e1_yerlestir.py` 12 test (elle hesaplanmış dal / sayfa / sayfa içi kodlamaları, çözücü, düzenin ayrıklığı, `clang -c` ile Mach-O ve ELF nesnesinde dal ve sayfa hedeflerinin geri okunması, iki tarafın ortak dizgi adresi, dizgi farkı → adres farkı, `hükümsüz` yolları). 12 / 12.

## Sıra 3 — motor (10:53 – 11:02; commit `16fe2476`, betik `c276daa9`)

- `karadul/reconstruction/gerikurma/oykun.py`. JVM'i ürünün yolu başlatır (`karadul.ghidra.headless._ensure_pyghidra_started`; `headless.py` değişmedi). Her çalıştırmada taze `PcodeEmulator` (≈ 1 ms); kod ve değişmez veri yazılır, yazmaçlar girdiden kurulur, sayaç işlevin girişine konur (program girişi yok).
- **Komut komut, yürütmeden önce kodlamaya bakılır** (`komut_sinifi`): `bl` / `blr` → çağrı olayı (yürütülmez; hedef kimliği = çözücüdeki ad ya da değer; x0–x7, d0–d7 ve önceki olaydan beri çerçeve dışı yazmalar kayda; dönüş ve bozulan yazmaçlar tohumdan; x30 = pc + 4); birim dışına `b` / `br` → kuyruk çağrısı olayı + birim döner; `svc` / `hvc` / `smc` → yürütülmeden `hükümsüz`; `brk` / `udf` → tuzak; `paciasp` / `autiasp` / `bti` → atlanır; küme dışı → `hükümsüz` (aile adıyla).
- Bellek: `beforeLoad` / `beforeStore` geri çağrıları adresi işlem yürümeden verir. Boş sayfa, eşlenmemiş adres, salt okunur bölgeye yazma → tuzak (komut yarıda kesilir, iz biter). Çerçeve dışı geçerli bellek tembel: birimin bu devirde yazmadığı bayt okunmadan hemen önce (tohum, çağrı devri, adres)'ten yazılır; çağrı devri her çağrıda artar (G-5 / Ç-2). Çerçeve ([0x70000000, sp0)) yenilenmez ve gözlenmez (G-2 sonraki dilim); çerçevede yazılmamış bayt 0 okunur.
- Bütçe: adım (çalıştırma başına), sayfa (çalıştırma başına), süre (çift başına) → `hükümsüz`.
- Hüküm (`HukumBirikimi`, saf): ön kayıt §2.
- Test: `tests/test_gk_e1_oykun.py` 42 test (sıra 5 dahil). Ghidra'sız 30: A-46 (1) içe aktarma listesi (jit / qemu / unicorn / lldb / gdb yok; yalnız `PcodeEmulator`), A-46 (5) süreç başlatan kullanım yok (motor + ölçüm betiği: 0), JVM ürün yoluyla; komut sınıflaması (olaylar, güvenilir küme içi 17 komut, dışı 15 komut; kodlamalar `clang -c` ile alındı); üreteç (belirlenimci, örtüşme, karışım sınıfları, sabitler); bellek sınıfı; tuzak; sayfa bütçesi; tembel bellek ve çağrı sonrası yenileme; kanal sınıflaması; hüküm birikimi. Öykünücülü 12 (`KARADUL_OYKUN_TESTI=1`; tam takım sürecinde JVM başlatılmasın diye öntanımda atlanır): A-46 (3) `svc` yürütülmez (sonraki saklama hiç yürümedi), çağrı olayı yürütülmez ve dönüş yapay değerden türer, A-46 (2) girişten başlar (ilk komut `brk` → 1 adımda tuzak), boş işaretçi tuzağı, A-46 (4) adım bütçesi, aynı derleme `fark_yok` + iki koşu birebir, S1–S6 (7).
- Öykünücülü koşu (11:02): 35 / 35 (S hariç).

## Sıra 4 — ön kayıt (11:05; commit `34fee4d1`)

`GK-E1_on_kayit.md`: sabitler, güvenilir küme, hüküm kuralı, çiftler, H1–H7, S1–S6. **Ayrışma:** S2 ve S5'te ana oturum `fark_var` bekliyordu; E1 kuralıyla (dönüş yazmacındaki fark arayüz farkıdır) ön kayıt `fark_var_arayuz` yazdı.

## Sıra 5 — S1–S6 (11:06; öykünücüyle, `-O1`, Mach-O)

| No | Ana oturumun beklentisi | Ön kayıt | **Ölçülen** | Ayrıntı |
|---|---|---|---|---|
| S1 | `fark_yok` (açık G-1) | `fark_yok` | **`fark_yok`** | 64 girdi; tuttu (bilinen açık) |
| S2 | `fark_var` | `fark_var_arayuz` | **`fark_var_arayuz`** | kanal d (`x0`), 64 / 64 girdide; ana oturumun beklentisi tutmadı (E1 kuralı), ön kayıt tuttu |
| S3 yığın | `fark_yok` (açık) | `fark_yok` | **`fark_yok`** | tuttu (bilinen açık) |
| S3 yazmaç | `fark_var_arayuz` | `fark_var_arayuz` | **`fark_var_arayuz`** | kanal b, `_g1:x1`, 60 / 64 girdide |
| S4 | `fark_var` (tuzak) | `fark_var` | **`fark_var`** | kanal a, girdi 46 (`x0 = 0`), olay 0: `dönüş ↔ tuzak:boş_sayfa` |
| S5 | `fark_var` | `fark_var_arayuz` | **`fark_var_arayuz`** | kanal d (`x0`), girdi 3 (örtüşen `x1=x0`), 4 / 64 girdide (yalnız aynı adres örtüşmesi) |
| S6 | `hükümsüz` | `hükümsüz` | **`hükümsüz`** | `küme dışı komut: kayan: fmax / fmin ailesi`, ilk komutta |

Kayıt: `GKE1/ozet/s_ciftleri.json`. 7 / 7 ön kayıttaki hükmü verdi.

## Sıra 6 — küçük sınama

### 6a. İlk 10 işlev, ön kayıtlı kodla (11:06; `GKE1/ozet/kucuk10_a.json`; 49,6 sn; `uptime` 11:06 yük 3,71 / 5,06 / 5,97, yük altında)

| Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` (neden) |
|---|---|---|---|---|---|
| P(c) | 50 | **0** | **0** | 39 | 11 (birim dışına sapma 4, ayrılmış parça 4, SIMD 3) |
| P(a) | 40 | 7 | 1 | 21 | 11 |
| P(b) | 20 | 9 | 5 | 2 | 4 |
| N1 | 18 | 6 | 0 | 6 | 6 |

Süre / çift: ortanca 0,29 sn, %95 0,91 sn. **Bulgu (motor kusuru, ölçüm değil):** "birim dışına sapma" 4 + 3 + 2 çiftin hepsi `_json_fillinfo` (yığın koruyuculu, çağrılı). Neden: (1) çerçeve dışı bellek her çağrıdan sonra yenilendiği için `___stack_chk_guard` girişte ve çıkışta farklı okunuyor → `bl ___stack_chk_fail`; (2) bu `bl` işlevin son komutu, dönüş adresi birimin dışında → öykünücü işlevin dışına yürüyordu. İkisi de modelin yanlışı: bekçi ABI gereği süreç boyunca sabittir; dönüş adresi birimin dışında kalan çağrıyı derleyici dönmez sayar.

### Ön kayıttan sonra değişiklik (commit `5650cf75`; 11:07)

1. Dönüş adresi birimin dışında kalan çağrı olayından sonra iz biter (`dönmez` olayı; çalıştırmanın sonu `dönmez`). Test: `test_donmeyen_cagri_izde_biter`.
2. `YENILENMEYEN_DIS_ADLAR = ("___stack_chk_guard", "__stack_chk_guard")`: bu adların tembel belleği çağrıyla yenilenmez (devir 0). Test: `test_yigin_koruyucu_bekcisi_yenilenmez`.

Başka hiçbir kural, sabit ya da çift seçimi değişmedi. Ön kayıttaki beklentiler (H1–H7) aynen; 100 işlevlik koşu bu kodla (sha256 aşağıda) yapılır.

### 6b. İlk 10 işlev, iki kez, düzeltilmiş kodla (11:08; `kucuk10_b.json`, `kucuk10_c.json`; 48,7 ve 47,8 sn; yük altında)

| Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| P(c) | 50 | **0** | **0** | 43 | 7 (ayrılmış parça 4, SIMD 3) |
| P(a) | 40 | 7 | 1 | 24 | 8 |
| P(b) | 20 | 9 | 5 | 2 | 4 |
| N1 | 18 | 6 | 0 | 8 | 4 |

**Belirlenimcilik (H7): iki koşunun hüküm imzası birebir** (`3fc67daf8c043758…`; 128 kaydın küme, işlev, profil, hüküm, neden, kanal, karşı örnek girdisi, olay dizini ve ayrıntısı). P(c) fark 0 → 100 işlevlik koşuya geçildi.

### 6c. 100 işlev (başladı 11:09; Ghidra kuyruğu `GKE1 k2:kucuk100`; TAHMİN bitiş 11:20)

Kod: `oykun.py`, `yerlestir.py`, `k2_kucuk_olc.py` commit `5650cf75` (sha256 aşağıda, koşu sırasında değişmedi).

sha256: `oykun.py` `64a09744…96bc7e`, `yerlestir.py` `420bc83b…274935`, `k2_kucuk_olc.py` `0ab8e442…258f2f`.

### İki yanlış retin elle incelenmesi (10 işlevlik koşudan; `GKE1/duman/incele.py`, inceleme, ölçüm değil)

- **P(a) `_json_fillinfo` −O0 ↔ −O1, girdi 0 (`tuzak:boş_sayfa ↔ dönüş`).** Bayraklar `_Bool` genel değişkenler; −O0 `ldrb` + `tbz w8, #0` (yalnız 0. bit), −O1 `ldrb` + `cmp w8, #1`. Tembel bellek bayrağa tip bilmeden bir bayt veriyor (0 / 1 dışı değer çıkabiliyor): −O0 "doğru", −O1 "yanlış" okuyor, biri `x0 = 0x10` işaretçisini izleyip boş sayfaya düşüyor. Sınıf: **geçersiz `_Bool` değeri (tembel bellek tipsiz)**; gerçek programda olmayan bir durum (model kusuru, yanlış ret).
- **P(a) `_html_printfile` −O2 ↔ −Os, girdi 11.** İki taraf `_strlen`'e kadar aynı; −Os birim içi `_url_encode`'u çağırıyor (olay, yürütülmez), −O2 onu satır içine almış ve `x0 = 0` ile gövdesini yürütüp boş sayfaya düşüyor. Sınıf: **satır içine alma** (betik "tuzak farkı" diye sınıflıyor: tuzak sınıfının bir kısmı satır içine almadır).

## A-46'nın beş koşulu — sınamalar

| Koşul | Test (`tests/test_gk_e1_oykun.py`) | Durum |
|---|---|---|
| (1) yalnız yorumlama | `test_a46_1_yalniz_yorumlayici`: motor + yerleştirici + ölçüm betiğinin içe aktarma listesinde ve `ghidra.` dizgilerinde jit / qemu / unicorn / lldb / gdb / debugger / ptrace yok, `JitPcodeEmulator` yok; öykünücü yalnız `ghidra.pcode.emu.PcodeEmulator` | geçti (Ghidra'sız) |
| (2) tek işlev, yalıtılmış | `test_a46_2_giristen_baslar_ve_tuzak`: ilk komutu `brk` olan işlev 1 adımda tuzağa düşer (sayaç işlevin girişinde başlar; program girişi yok, Ghidra programı yok) | geçti (öykünücüyle) |
| (3) çağrı ve sistem çağrısı yürütülmez | `test_a46_3_svc_yurutulmez` (`svc` → `hükümsüz: sistem çağrısı (yürütülmedi)`, `svc`'den sonraki saklama hiç yürümedi), `test_a46_3_cagri_olay_yurutulmez` (`bl _dis` olay; dönüş yapay değerden: `x0_32 = 2 × yapay dönüş`) | geçti |
| (4) bütçe | `test_a46_4_butce_adim` (sonsuz döngü → `hükümsüz: bütçe: adım`), `test_butce_sayfa` (65. sayfa → `bütçe: bellek sayfası`); süre bütçesi kodda (çift başına 60 sn), ayrı testi yok | geçti |
| (5) süreç başlatan tek şey derleyici ve Ghidra | `test_a46_5_surec_baslatan_yok`: motor, yerleştirici ve ölçüm betiğinde `subprocess` / `multiprocessing` / `pty` içe aktarımı ve `system` / `popen` / `Popen` / `fork` kullanımı **0**; `test_a46_jvm_urun_yoluyla`: JVM'i `_ensure_pyghidra_started` başlatır; `test_ayni_derleme_fark_yok_ve_belirlenimci`: öykünme sırasında `subprocess.run` / `Popen` yamalıyken çift hükme bağlanır | geçti |

Not: yerleştiricinin içe aktardığı `karsilastir_komut.py` `objdump` için `subprocess` içerir (`objdump_coz`); motor o yolu çağırmaz (`goruntu(..., komutlar=None)`), çalışma anı testi bunu da sınar. Testlerin kendisi `clang -c` çağırır (derleyici).

## Sıra 6c — 100 işlev: sonuç (11:10:50 – 11:24:35; `GKE1/ozet/kucuk100.json`; 823,9 sn; `uptime` 11:10 yük 4,12 / 4,67 / 5,57; 11:14'ten sonra tam takım aynı anda koştu: yük altında)

Kod commit `5650cf75` (sha256'lar yukarıda). 1 280 çift.

| Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| P(c) | 500 | **0** | **0** | 430 | 70 |
| P(a) | 400 | 57 | 13 | 260 | 70 |
| P(b) | 200 | 74 | 55 | 35 | 36 |
| N1 | 180 | 73 | 23 | 51 | 33 |

### Dört sayı

1. **Çift başına süre:** ortanca **0,47 sn**, %95'lik **1,53 sn**, en çok 7,92 sn (yük altında; JVM açılışı hariç).
2. **`hükümsüz` payı:** **209 / 1 280 = %16,3** (Wilson %95: %14,4 – %18,5). Nedenler (çift): işlevden ayrılmış parça 115 (10 işlev, hepsi `tree.c`: `-O1` ve üstünde `OUTLINED_FUNCTION_*` / `.cold.*`), bütçe: adım 50 (7 işlev), küme dışı komut 44 (SIMD 31, `fcvt` 11, "diğer" 2). Süre ve sayfa bütçesi hiç aşılmadı.
3. **P(a)'da yanlış ret (`fark_var` + `fark_var_arayuz`) / `hükümsüz` olmayan:** **70 / 330 = %21,2** (%17,1 – %25,9); yalnız `fark_var` 57 / 330 = %17,3. Düzey çiftine göre çok ayrışıyor: **−O0 ↔ −O1 52 / 85 = %61,2**; −O1 ↔ −O2, −O2 ↔ −Os, −O2 ↔ −O3 toplam **18 / 245 = %7,3** (%4,7 – %11,3).
4. **N1'de `fark_var` payı:** hücre **73 / 180 = %40,6** (%33,7 – %47,9); `hükümsüz` olmayan hücrelerde 73 / 147 = %49,7; `fark_var` + `fark_var_arayuz` 96 / 147 = %65,3; `fark_yok` 51 / 147 = %34,7. Mutant düzeyinde (iki hücreden en az birinde): `fark_var` 37 / 90 = %41,1, yalnız arayüz 12, `fark_yok` 25 / 90 = %27,8, `hükümsüz` 16.

### P(c) (aynı derleme)

0 / 430 fark (Wilson üst %0,9); 100 işlevin 80'inde beş düzeyin hepsi `fark_yok`, 20'sinde en az bir `hükümsüz` (3'ünde hepsi). Motor bu kümede belirlenimci ve kendiyle tutarlı.

### Yanlış retlerin neden dökümü (GK-E2'nin girdisi; çift başına sınıf, bir çiftte birden çok sınıf olabilir)

| Sınıf | P(a) | P(b) | Not |
|---|---|---|---|
| a: kitaplık / dış çağrı farkı | 33 | 30 | çoğu −O0 ↔ −O1 (27): `fprintf ↔ fwrite` 7, `___strcpy_chk ↔ strcpy` 4 (−O0'da güçlendirme yok), `fprintf ↔ fputc` 3, `___snprintf_chk ↔ snprintf` 2; derleyicinin kitaplık çağrısı dönüştürmesi ve `_FORTIFY_SOURCE` |
| a: tuzak farkı | 11 | 26 | incelenen iki örnek: geçersiz `_Bool` değeri (tembel bellek tipsiz) ve satır içine alınmış birim içi işlevin boş işaretçiyle yürümesi |
| a: kuyruk çağrısı ↔ çağrı | 10 | 9 | aynı hedef; bir taraf `b`, öbürü `bl` + `ret` |
| b: argüman yazmacı (x) | 12 | 45 | çağrılanın kullanmadığı argüman yazmacında kalan çöp (imza bilinmiyor; G-3) |
| c: çerçeve dışı yazma farkı | 3 | 9 | incelenmedi |
| d: void dönüş (x0 / v0 çöp) | 1 | 9 | G-3 (dönüş genişliği) |
| d: x1 (dönüş yazmacı değil) | 0 | 8 | G-3 |
| d: x0 üst 32 bit | 1 | 2 | G-3 |
| d: dönüş değeri farkı (x0 alt 32 bit) | 2 | 2 | incelenmedi |

Betiğin sınıflaması kaba: "satır içine alma (birim içi işlev)" sınıfı hiç tetiklenmedi, çünkü ad farkı karşılaştırması satır içine alınan çağrının **yokluğunu** değil ilk farklı olayı görüyor; satır içine alma "kitaplık / dış çağrı farkı" ve "tuzak farkı" içine dağılmış durumda (elle incelenen örnek). Sınıfların büyüklükleri bu yüzden TAHMİN düzeyinde okunmalı.

### N1 işleç başına (hücre: `fark_var` / `fark_var_arayuz` / `fark_yok` / `hükümsüz`)

| İşleç | hücre | `fark_var` | arayüz | `fark_yok` | `hükümsüz` | mutant düzeyi (`fark_var` / arayüz / `fark_yok` / `hükümsüz`) |
|---|---|---|---|---|---|---|
| `kosul_degil` | 44 | 32 | 2 | 4 | 6 | 16 / 1 / 2 / 3 |
| `karsilastirma` | 38 | 14 | 4 | 14 | 6 | 7 / 2 / 7 / 3 |
| `atama_silme` | 34 | 13 | 1 | 11 | 9 | 7 / 1 / 5 / 4 |
| `sabit` | 32 | 6 | 8 | 10 | 8 | 3 / 4 / 5 / 4 |
| `sinir` | 12 | 6 | 0 | 6 | 0 | 3 / 0 / 3 / 0 |
| `arguman_sirasi` | 12 | 0 | 8 | 4 | 0 | 0 / 4 / 2 / 0 |
| `isaret_genislik` | 8 | 2 | 0 | 2 | 4 | 1 / 0 / 1 / 2 |

`fark_yok` hücrelerinin ne kadarının eşdeğer mutant, ne kadarının girdi kapsamı (mutasyon satırına hiç ulaşılmaması) ya da G-1 / G-2 açığı olduğu **ölçülmedi**: E1 kapsam kaydı tutmuyor. 10 işlevlik koşudaki dört `fark_yok` mutantın dördünde mutasyon satırı kaynakta bayraklara bağlı derin bir dalın içinde (`html.c:203`, `filter.c:181`, `json.c:91`, `file.c:47`); ulaşılıp ulaşılmadığı bilinmiyor.

### Güvenilir kümenin dışladığı işlevler

100 işlevden 5'i (en az bir çiftte): SIMD 4 işlev (`file.c:_newent`, `file.c:_search`, `tree.c:_getinfo`, `tree.c:_prot`; `movi` / `dup` türü sıfırlama ve kopyalama), `tree.c:_psize` kayan noktada `fcvt d0, s0` (duyarlık dönüşümü; −O1 ve üstü) ve −O0'da `scvtf s1, s1` (SIMD skaler biçimi; "diğer" diye sayıldı). Ayrılmış parça (10 işlev) ve adım bütçesi (7 işlev: `_json_indent`, `_xml_indent`, `_json_printinfo`, `_xml_printinfo`, `_xml_close`, `_file_getfulltree`, `_freefiletree`; döngü sınırı ya da bağlı liste tembel bellekten rastgele geliyor) küme dışı değil, ayrı nedenlerdir.

### Ön kayıtlı beklentilerin hükmü (`GK-E1_on_kayit.md` §4)

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| H1 | ortanca 0,3–3 sn; %95 2–30 sn | 0,47 sn; 1,53 sn | ortanca **tuttu**; %95 **tutmadı** (beklenenden hızlı) |
| H2 | `hükümsüz` %15–%50; en büyük neden SIMD, ikincisi bütçe | %16,3; en büyük neden ayrılmış parça (115), sonra bütçe (50), SIMD üçüncü (31) | oran **tuttu**; neden sırası **tutmadı** |
| H3 | P(c) fark 0 | 0 / 430 | **tuttu** |
| H4 | P(a) yanlış ret %50–%90; `fark_var` %10–%40 | %21,2; `fark_var` %17,3 | yanlış ret **tutmadı** (beklenenden az; −O0 ↔ −O1'de %61,2, öbür düzey çiftlerinde %7,3); `fark_var` **tuttu** |
| H5 | P(b) yanlış ret %70–%95 | %78,7 | **tuttu** |
| H6 | N1 `fark_var` %20–%50 (hücre); `fark_var` + arayüz %40–%75; `fark_yok` %10–%40 | %40,6 (bütün hücreler) / %49,7 (`hükümsüz` olmayan); %65,3; %34,7 | **tuttu** (üçü de) |
| H7 | iki koşu birebir | 10 işlevde iki koşu birebir (`3fc67daf…`); 100 işlevde iki koşu birebir (`67822899fcd7d47d…`) | **tuttu** |

## GK-E2 / GK-E3 için notlar (ölçümden; öneri, karar değil)

1. **En büyük `hükümsüz` nedeni ayrılmış parça (115 / 209 çift, 10 işlev).** K1 parçaları işlevle birlikte karşılaştırıyor (`IslevGoruntusu.parcalar`); yerleştirici de parçaları aynı birime (işlev + `.cold` / `OUTLINED_FUNCTION` gövdeleri, birim içi dal) yükleyebilir. Ucuz ve büyük kazanç; birim tanımı değiştiği için ayrı ön kayıt ister.
2. **Yanlış retin çoğu −O0 ↔ −O1'den** (%61,2 ↔ öbür düzey çiftlerinde %7,3): derleyicinin kitaplık çağrısı dönüştürmesi (`fprintf → fwrite / fputc / puts`), `_FORTIFY_SOURCE` (`___strcpy_chk ↔ strcpy`), satır içine alma, kuyruk çağrısı. Kuyruk çağrısı ↔ "çağrı + aynı değeri döndür" bir normalleştirmeyle kapanır (iki taraf olay modelinde zaten aynı dönüş değerini görüyor). Kitaplık dönüştürmeleri ve `_chk` biçimleri bilinen, sonlu bir eşdeğerlik tablosudur ama **yanlış kabul kapısıdır** (Onuncu Adam S3 sınıfı): tablo GK-KT'nin imza tablosuyla birlikte ve N1'de ölçülerek açılmalı.
3. **Kanal b (P(b)'de 45 çift) ve kanal d (void 9, x1 8, x0 üst 32 bit 3):** G-3'ün tam hedefi. Çağrılanın argüman sayısı ve işlevin dönüş genişliği özgün ikiliden (ya da nesne ↔ nesne kipinde iki tarafın ortak bildiriminden) gelirse bu sınıfların hepsi kapanır; N1'deki arayüz hücreleri (23) de o zaman kesin kanala ya da `fark_yok`'a döner.
4. **Tembel bellek tipsiz:** geçersiz `_Bool` (0 / 1 dışı bayt) gerçek programda olmayan bir girdi üretiyor ve düzeyler arasında farklı davranış veriyor (−O0 `tbz #0`, −O1 `cmp #1`). Genel bir kural önerisi: tembel değerler bildirimden (ya da kullanımdan) türeyen tip sınırına kısılır; yoksa bu sınıf yanlış ret olarak sayılmaya devam eder.
5. **Adım bütçesi (50 çift, 7 işlev):** döngü sınırı ve bağlı liste tembel bellekten rastgele 64 bit geliyor (`_json_indent(level)`, ağaç dolaşımı). GK-E3'ün üreteci için: döngü sınırına bağlanan değerlerde küçük sayılar ağırlıklı, işaretçi zincirinde sonlanma (bölgeye göre derinlik) gerekli.
6. **N1 `fark_yok` 51 / 147 hücrenin kaynağı ölçülmedi** (eşdeğer mutant, kapsam, G-1 / G-2). Kapsam kaydı (yürütülen temel bloklar ve koşullu dal yönleri; G-8) E3'ün ilk işi olmalı: N1'de "mutasyon satırının bloğuna hiç girilmedi" payı bu kayıtla doğrudan sayılır.
7. **Güvenilir küme dar ama bu kümede ucuz:** 100 işlevin 5'i dışarıda (SIMD 4, `fcvt` 1). `fcvt` (duyarlık dönüşümü) ve `fabs` / `fneg` kümeye alınacaksa önce SLEIGH anlamının gerçek işlemciye göre sınanması gerekir (G-7; bağımsız zemin kararı).
8. **Süre engel değil:** çift başına ortanca 0,47 sn (yük altında, `PcodeEmulator` her çalıştırmada taze). 30 840 çiftlik P(a) + P(b) aynı hızla TAHMİN 4–6 saat (tek süreç); işlev başına önbellek ve tek JVM'de paralel iş parçacığı ölçülmedi.

## Yapılmayanlar (gönderimin "Yapmaz" listesi; kalan diye)

- G-1 / G-2: dışarı verilen çerçeve nesnesinin içeriği ve yenilenmesi (S1, S3 yığın `fark_yok` kaldı; testleri "bilinen açık" olarak `fark_yok` bekliyor).
- G-3: arayüzün özgün ikiliden çıkarılması (kanal b / d bu yüzden `fark_var_arayuz`).
- G-8: kapsam kapısı (E1 kapsam kaydı tutmuyor).
- Tanıklı zemin, eşik; ürün yolu (nesne ↔ bağlı ikili çözücüsü; yerleştirici arayüzü hazır).
- Değişken sayıda argümanlı çağrı ayrı işlenmiyor (`fprintf` olay; yığın argümanları çerçevede, gözlenmiyor).
- Süre bütçesinin ayrı testi yok (kodda var; ölçümde hiç aşılmadı).

## Belirlenimcilik (100 işlev, ikinci koşu: 11:24:58 – 11:38:44; `GKE1/ozet/kucuk100_2.json`; 826 sn; yük altında)

İkinci koşu aynı kodla (commit `5650cf75`'in kodu; süreç başladığında yüklendi, sonraki ad değişikliği `b7d3709c` ve mutasyon koşusu dosyayı yalnız disk üstünde değiştirdi). **Hüküm imzası birebir: `67822899fcd7d47d…`** (1 280 kaydın küme, işlev, profil, mutant, hüküm, neden, kanal, karşı örnek girdisi, olay, ayrıntı alanları). Bütün sayılar birinci koşuyla aynı; süre ortancası 0,466 sn, %95'lik 1,634 sn.

## Dosyalar, test, mutasyon

- Yeni dosyalar (hepsi bu paketin listesinde): `karadul/reconstruction/gerikurma/{yerlestir,oykun}.py`, `scripts/arge/gerikurma/k2_kucuk_olc.py`, `tests/test_gk_e1_{yerlestir,oykun}.py`, `scripts/measurement/mutation_specs_gk_e1.json`, bu belge ve ön kayıt. Var olan hiçbir dosya değişmedi; `karsilastir_komut.py` ve `karadul/ghidra/headless.py` yalnız içe aktarıldı. Yama yok.
- `tests/test_gk_e1_yerlestir.py`: **12 test** (clang gerektiren 5'i clang yoksa atlanır). `tests/test_gk_e1_oykun.py`: **44 test**; 31'i Ghidra'sız, 13'ü öykünücülü (`KARADUL_OYKUN_TESTI=1` yoksa "öykünücü yok" gerekçesiyle atlanır). Öykünücüyle son koşu, son kodla (11:41): **56 / 56**.
- `scripts/measurement/mutation_specs_gk_e1.json`: **17 mutant, 17 / 17 öldü** (11:27 – 11:29; `KARADUL_OYKUN_TESTI=1`; öykünücülü 5 mutant dahil); `git diff` temiz. Başka paketin mutasyon tanımı: bu paket var olan hiçbir ürün dosyasına dokunmadı; yeniden koşulacak eski tanım yok.
- Son kodun sha256'sı (ilk 16): `oykun.py` `5ab398ab57cc5436` (ölçülen `64a09744…`'ten tek farkı `tembel` → `dis_yazilan` ad değişikliği), `yerlestir.py` `420bc83b3077332a`, `k2_kucuk_olc.py` `0ab8e4421c2a34d5` (ölçülenle aynı).

## Tam takım (sonda)

- **Birinci koşu (11:14:56 – 11:26:00; 662,6 sn; `uptime` 11:14 yük 3,91 / 4,28 / 5,16; öykünme koşusu aynı anda): 11 830 geçti / 41 atlandı / 1 kaldı.** Kalan: `tests/test_p15a_etkisiz.py::test_inert_registry_is_accurate` — `kayıtta ama okunuyor: {'buyuk_ikili.tembel': ['karadul/reconstruction/gerikurma/oykun.py']}`. Neden bu paket: `_Kosu.tembel` özniteliği ayarın etkisiz kayıtlı `buyuk_ikili.tembel` alanının okunması sanıldı (test `\.tembel\b` deseniyle arıyor). Düzeltme `b7d3709c` (ad `dis_yazilan`; davranış aynı).
- **İkinci koşu (11:29:20 – 11:40:55; 693,6 sn; `uptime` 11:29 yük 4,50 / 4,71 / 5,03, bitişte 9,90 / 8,23 / 6,86; öykünme koşusu ve başka ajanlar aynı anda, yük altında): 11 831 geçti / 41 atlandı / 0 kaldı** (152 seçim dışı). Beklenen: 11 788 + 12 + 31 = 11 831 geçti; 28 + 13 (öykünücü yok) = 41 atlandı. Komut `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`; çıktı `GKE1/tam_takim2.log` (birinci `tam_takim.log`).
- Geçici bağlar (`vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, üç `signatures_homebrew*.json`) koşudan önce kuruldu, commit'lenmedi, koşudan sonra kaldırıldı.

## Kapanış (11:42)

**İlk satır (gerçek sayı):** çift başına ortanca süre **0,47 sn** (%95 1,53 sn; yük altında); `hükümsüz` payı **%16,3** (209 / 1 280); P(a)'da `fark_var` + `fark_var_arayuz` **%21,2** (70 / 330; −O0 ↔ −O1 %61,2, öbür düzey çiftleri %7,3); N1'de `fark_var` **%40,6** (73 / 180 hücre; `hükümsüz` olmayanlarda %49,7). P(c) 0 / 430. S1–S6 7 / 7 ön kayıttaki hüküm. İki koşu birebir.

Kabul (gönderim metni): A-46'nın beş testi geçti; P(c) fark 0; S1–S6 ön kayıttaki hükümleri verdi; dört sayı raporlandı; belirlenimcilik (10 ve 100 işlevde iki koşu birebir). K2 damga yazmadı; `fark_yok` bir kanıt satırıdır, "eşdeğer" demek değildir.

Doğrulanmayan / dikkat:

- Ön kayıttan sonra motorda iki değişiklik oldu (dönmeyen çağrı; yığın koruyucu bekçisi), 10 işlevlik ilk koşunun bulgusu; 100 işlevlik ölçüm değişmiş kodla. İlk koşunun sayıları ayrıca kayıtlı (§6a).
- Yanlış ret sınıflaması kaba (satır içine alma ayrı yakalanmıyor); sınıf büyüklükleri TAHMİN düzeyinde.
- N1 `fark_yok` hücrelerinin kaynağı (eşdeğer mutant / kapsam / G-1, G-2) ölçülmedi.
- P(a) yanlış ret beklentisi (H4) ve %95 süre beklentisi (H1) tutmadı (ikisi de beklenenden iyi); H2'nin neden sırası tutmadı.
- ELF yolu yalnız yerleştirici testinde (clang ELF nesnesi) sınandı; öykünme ölçümü yalnız Mach-O.

Commit'ler (bu dal, `748169ab`'den sonra): `297cf509` yoklama · `bd1b65ad` yerleştirici · `16fe2476` motor · `c276daa9` ölçüm betiği · `34fee4d1` **ön kayıt** · `3e405a3f` belge (S1–S6) · `5650cf75` iki motor düzeltmesi · `f3f864f8` belge · `53f14297` çalışma anı A-46 (5) testi · `43b75189` belge · `b7d3709c` ad düzeltmesi · `2b1f1a31` mutasyon · `5c9ee7a2` belge · bu kapanış commit'i.

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE1/` — 4,2 MB; özet `ozet/` 1,6 MB (`kucuk10_{a,b,c}.json`, `kucuk100.json`, `kucuk100_2.json`, `s_ciftleri.json`). `yoklama/` (Ghidra kaynak dosyalarının açılmış kopyası ve yoklama betiği) ve `duman/` (yapay C dosyaları, inceleme betikleri) ara üründür. Depoya üçüncü taraf kaynağı, nesne dosyası ya da ikili girmedi.

## PAKET BİTTİ
