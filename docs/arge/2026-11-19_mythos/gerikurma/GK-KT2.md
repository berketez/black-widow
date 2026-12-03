# GK-KT2 — imza tablosunun ikinci dilimi: temel kitaplık işlevleri ve `__stack_chk_guard` satırları (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKKT2.md`; koşullar `ORTAK_D1.md` §12 (3 Aralık eki); önceki dilim `GK-KT.md`, `GK-KT_on_kayit.md`; veri kayıtları `GK-VT3.md`.
- Dal: `worktree-agent-a2c7180a8f4839822`; worktree `716ae688`'den açıldı, `git merge --ff-only 2c6b9f57` → `2c6b9f57` (08:08). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONHASHSEED=0`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT2/` (özet `ozet/`). Önce kolu için ikinci ağaç: `GKKT2/taban_716ae688` (`git worktree add --detach … 716ae688`; paket bitişte kaldırılır).
- Girdi (salt okunur): `ANA/s8_taban_716ae688` (08:04'te başladı; 08:10'da htop'a kadar bitmişti, sonra BITTI).
- Ön kayıt: `GK-KT2_on_kayit.md` (`9b2cc853`, "sonra" kolunun ilk ölçümünden önce; tablo commit'leri ondan sonra).
- Sert son: 2026-12-03 09:45.

## Kalemler

| Kalem | Durum |
|---|---|
| Envanter (a) (b) (c), taban kodu | bitti (§1) |
| Ön kayıt | bitti (`9b2cc853`) |
| Tablo kayıtları, aile aile + `sdk` sınaması | bitti (§2; beş commit) |
| S8 ölçümü (K4, K5) önce → sonra; düşen dosyalar | bitti (§3) |
| Ek kol: Ollama K3 önce → sonra | bitti (§4) |
| Ghidra çaprazı; çağrı yeri arite sınıfları (hüküm 3) | bitti (§5) |
| `__stack_chk_guard` sınıf tablosu ve öneri (hüküm 4) | bitti (§6; çare yazılmadı, öneri) |
| Ürün çıktısı = kol (T7), bayrak kapalı (T8), `src/` bayt eşit | bitti (§7; T7 dosya farkı 1, bu paketten değil) |
| K2 örneklemi | bitti (§8; S8 boş, Ollama 9 işlev) |
| Mutasyon | bitti (§9) |
| Tam takım | bitti (§9) |
| Disk temizliği | bitti (§13) |

## 1. Envanter (taban kodu `716ae688`; ayrıntı ön kayıt §1)

- Komut: `temel_kitaplik_olc.py envanter --s8-taban ANA/s8_taban_716ae688 --olcum GKKT2/once` (taban ağacından); çıktı `ozet/envanter_once.json`.
- Önce kolları (taban ağacı, `urun_onsoz_olc.py olc --s8-taban`): S8 K4 **1 914** / 7 127, K5 **2 826** / 7 127.
- (a) S8'de içe aktarılan işlev adı 647; bildirimin bugünkü kaynağı (ikili × ad): Ghidra imzası 730, `imza_bilinmiyor` 357, `kaynak_yok` 218, tablo 94 (+ tablo `tip_eksik` 15), Ghidra imzası `tip_eksik` 13. İçe aktarılan ada bağlı K4 hata satırı 6 948.
- İlk hatası `cagri_tip` olan dosya K4 3 291, K5 2 225; satırda içe aktarılan bir kitaplık adı olan yalnız ≈ 180 / ≈ 195 (en çok `__stack_chk_fail` 59 / 154). Kalanı programın kendi işlevleri (F-1).
- (b) Tabloda olmayan, ISO C / POSIX / BSD'de imzası yazılı ad 170; bağlı K4 hata satırı 1 003. **Bunların S8'de hiçbiri `imza_bilinmiyor` değil** (Ghidra'nın tip arşivi imzayı biliyor; `ozet/kesif_kaynak_yok.json`). Bağlanma noktası tabloya yalnız `imza_bilinmiyor` taslakta sorduğu için tablo S8 önsözünü değiştirmez (ön kayıtta yapı gereği öngörüldü, §3'te ölçüldü).
- Tablonun etkili olduğu yer: Ollama (Mach-O; tip arşivi uygulanmamış): `imza_bilinmiyor` çağrı çifti 1 472, yeni tablo adlarına düşen 806 (%54,8; 71 ad). `ozet/kesif_ollama.json`.
- (c) `__stack_chk_guard` satırları: §6.

## 2. Tablo (`karadul/reconstruction/gerikurma/imza_tablosu.py`)

191 yeni kayıt, beş yeni aile (`KT2_AILELERI`); hepsi `sdk` (SDK başlıklarından sonra adı parantezli yeniden bildirim hatasız); hiçbiri dönmez (`DONMEYEN_ADLAR` 12 ad, değişmedi; K1 / K2'nin okuduğu tek tablo bilgisi bu küme). Her kaydın `kaynak` alanı belge ve bölüm adı.

| Aile | Kayıt | Kaynak | Commit |
|---|---|---|---|
| (f) `iso_string` | 30 | ISO/IEC 9899:2011 §7.24 + POSIX.1-2017 (`strdup`, `strndup`, `strnlen`, `stpcpy`, `strtok_r`, `strsignal`, `strcasecmp`, `strncasecmp`) | `8d6a0464` |
| (g) `iso_stdlib` | 36 | §7.22 + POSIX (`setenv`, `unsetenv`, `mkstemp`, `mkdtemp`, `realpath`, `posix_memalign`) | `ce97fc94` |
| (h) `iso_stdio` | 51 | §7.21 + POSIX (`fileno`, `fdopen`, `popen`, `pclose`, `getline`, `getdelim`, `fseeko`, `ftello`, `flockfile`, `funlockfile`, `getc_unlocked`, `putc_unlocked`) | `6b4c5633` |
| (i) `posix_sistem` | 72 | POSIX.1-2017 unistd, fcntl, sys/stat, sys/wait, signal, time, sys/time, dirent (+ ISO C `raise`, `time`, `mktime`, `difftime`, `localtime`, `gmtime`, `strftime`) | `d9cc1d24` |
| (j) `bsd_bellek` | 2 | `bzero(3)` 4.3BSD / POSIX.1-2001 `<strings.h>`; `strsep(3)` 4.4BSD | `fac7ffbd` |

- Değişken argümanlı (`...`): `fprintf`, `fscanf`, `printf`, `scanf`, `snprintf`, `sprintf`, `sscanf`, `open`, `fcntl`.
- `sdk` sınaması: aile başına commit'ten önce `ozet/sdk_yokla.py` (30 / 36 / 51 / 72 / 2; toplam 191 / 191; yeniden bildirim hatası 0; etiket ↔ görünürlük tutarsızlığı 0) ve testte (`test_sdk_yeniden_bildirim_gecer`; sınamanın yanlış kaydı yakaladığı da test edildi: `bzero` → `int`, `memcpy` iki parametre, `open` `...`'sız, `strlen` → `int` dördü de "conflicting types").
- Eski takımın SDK sınamaları (`tests/test_gk_kt_imza_tablosu.py`) yeni ailelerin POSIX başlıkları (`strings.h`, `fcntl.h`, `sys/types.h`, `sys/stat.h`, `sys/wait.h`, `sys/time.h`, `signal.h`, `dirent.h`) eklenince yeniden geçti (bayatlayan; eski 74 kaydın görünürlüğü değişmedi).
- **Girmeyenler ve nedeni:** `signal` (işlev işaretçisi döndüren bildirim, kayıt biçimiyle yazılamaz; S8'de 40 hata satırı); `ioctl` (POSIX `int` ↔ BSD / glibc `unsigned long` istek parametresi); `strerror_r` (POSIX `int` ↔ GNU `char *`); `usleep` (POSIX.1-2008'de kaldırıldı); GNU `fputs_unlocked` / `fwrite_unlocked` (belge yalnız glibc kılavuzu); ctype (`isalnum` …: macOS SDK'da satır içi tanım, yeniden bildirim sınaması "static ↔ non-static" verir; S8'de hata taşımıyor); soket, `pthread_*`, `exec[l]p`, `tcgetattr`, `uname`, `mmap` … (bu dilimin ailelerinde değil; S8'de ≈ 75 satır; sonraki dilim). Kitaplığa özel API'ler (sqlite3, libevent, ncurses …) kapsam dışı.

## 3. S8 ölçümü (K4, K5; önce → sonra)

- Sonra kolları: bu dal (`fac7ffbd` + ölçüm betiği), `ozet/kos_kol.sh <dal> sonra` (08:27:02 – 08:30:07; yük 6,7 → 16,1). Kıyas: `temel_kitaplik_olc.py kiyas --once GKKT2/once --sonra GKKT2/sonra` → `ozet/kiyas_s8.json`.

| Kol | Önce | Sonra | Yeni geçen | Düşen | Hata (önce = sonra) | İlk hatası `cagri_tip` | Önsöz sha'sı değişen birim |
|---|---|---|---|---|---|---|---|
| K4 | 1 914 | **1 914** | 0 | 0 | 43 641 | 3 291 → 3 291 | 0 / 7 127 |
| K5 | 2 826 | **2 826** | 0 | 0 | 25 949 | 2 225 → 2 225 | 0 / 7 127 |

İkili başına (K4 / K5, önce = sonra): cat 46 / 57, sort 101 / 123, tree 31 / 68, sqlite3 105 / 118, htop 156 / 220, tmux 442 / 629, zstd 417 / 514, mac/tmux 616 / 1 097.

**Düşen dosya yok** (sınıflanacak dosya 0). Sonuç ön kayıttaki yapı gerekçesiyle aynı: yeni adların S8'deki bildirimi Ghidra'nın tip arşivinden geliyor; tablo yalnız `imza_bilinmiyor` taslakta okunur. Gönderimin "Ghidra imzası yanlış / eksik" öncülü S8'de desteklenmedi (§5: Ghidra imzası ↔ tablo 461 / 467 eşit, kalan 6'sı yalnız `...` farkı).

## 4. Ek kol: Ollama K3 (Ghidra'nın tip arşivini uygulamadığı Mach-O)

- Önce: taban ağacı, `ozet/kos_ollama.sh <taban> ollama_once` (08:22:20 – 08:26:50; yük 9,0 → 7,4). Sonra: bu dal, `kos_ollama.sh <dal> ollama_sonra` (08:30:07 – 08:36:10; yük 16,1 → 8,9). Kıyas `kiyas --ana ANA --yalniz mac/Ollama --kol K3` → `ozet/kiyas_ollama.json`; ayrıntı `ozet/ollama_fark.json`, `ozet/ollama_fark2.json`.

| | Önce | Sonra |
|---|---|---|
| Geçen dosya (13 159) | 1 109 | **1 118** (+9, düşen 0) |
| Önsözü değişen birim | | 473 |
| `imza_bilinmiyor` çağrı çifti | 1 472 | **666** (−806; ön kayıttaki 806 ile aynı) |
| Tablo cevabı `tip_eksik` çağrı çifti | 2 | 53 (`fprintf` 9, `getpid` 8, `kill` 3 …: `FILE`, `pid_t`, `time_t`, `ssize_t` Ollama'nın `types.h`'ında yok; bildirim yazılmadı, tip kuralı GK-KT'deki gibi) |
| Hata toplamı | 397 689 | 397 954 (+265) |
| İlk hatası `cagri_tip` olan dosya | 1 698 | 1 816 (+118) |

Önsözü değişen birimlerde hata sınıfı kayması (önce → sonra): "bildirimsiz çağrı" (`eksik_bildirim_islev`) −979; `cagri_tip` +1 196; `tip_celiskisi_bildirim` +63; öbürleri ±35 içinde.
- **Yeni `cagri_tip` hatalarının sınıfı (hüküm 3; tablo ↔ çağrı yeri, satırdaki tablo adıyla):** argüman sayısı uyumlu, tip uyuşmazlığı 1 020 (çoğu "incompatible integer to pointer conversion passing": Ghidra'nın tamsayı yazdığı değer `void *` / `const char *` parametreye gidiyor; K5'in tamsayı ↔ işaretçi dönüşümünün konusu), satırda okunamayan 59, **eksik argüman 86** (`strlen` 32, `memmove` 20, `memcpy` 15, `strerror` 5, `free` 3, `memcmp` 3, `strcmp` 2, `bzero` 2, `memset` 2, `atoi`, `open`, `execve`, `pipe` 1'er), **fazla argüman 6** (`strlen` 5, `bzero` 1), değişken argümanlıda sabitten az 1, tablo adı olmayan satır 8. Bunlar decompile'ın çağrı yerinde düşürdüğü / fazladan yazdığı argümanlar; önce "bildirimsiz çağrı" hatasının arkasında görünmüyordu. Tablo bükülmedi.
- **Yeni `conflicting types` 63'ün hepsi `import_thunks/` taslak birimlerinde:** Ghidra'nın bilgisiz taslak tanımı (`void _access(void)`, `void _bzero(void)` …) ↔ tablonun belgeli bildirimi. Derleyici taslağın yanlış imzasını yakalıyor; taslak birimler önce de derlenmiyordu (geçen / düşen sayısını etkilemedi).
- Yeni geçen 9 dosyanın her biri tek işlev; davranış denetimi §8.

## 5. Ghidra çaprazı ve çağrı yeri arite sınıfları (hüküm 3)

- **Çapraz** (`temel_kitaplik_olc.py capraz`; `ozet/capraz_s8.json`): S8'de taslağı Ghidra imzalı olan ve tabloda bulunan adlar. Yeni kayıtlar: 141 ad, 467 ikili × ad çifti; **parametre sayısı farkı 0, `void` dönüş farkı 0**; `...` farkı 6 (yalnız mac/tmux: `fcntl`, `fprintf`, `open`, `printf`, `snprintf`, `sscanf`: Ghidra'nın Mach-O taslağında `...` düşmüş; ELF'te `int fcntl(int __fd,int __cmd,...)` gibi var). Eski kayıtlar 23 ad, 68 çift, hepsi eşit. Bağımsız kaynak (Ghidra'nın tip arşivi) tablo olgularını doğruladı.
- Bu 6 adın mac/tmux'taki etkisi (`ozet/kesif_degisken.json`): bağlı K4 hata satırı 7 (hepsi `cagri_tip`, argüman tipi: "incompatible pointer to integer conversion passing …"), K5'te 0; bütün hataları bu adlara bağlı dosya 0. Tablonun Ghidra imzasının önüne geçmesi (GK-KT'nin reddettiği yol) burada da kazanç getirmezdi.
- **Arite** (`temel_kitaplik_olc.py arite`; `ozet/arite_s8.json`; taslak dışı birimlerde tablo adına giden her çağrı, argüman sayısı ↔ tablo kaydı; dizgi argümanı sayımı `0ed609d3`'te onarıldı, ilk koşu `getenv("TERM")`'ü sıfır argüman sayıyordu):

| Bildirimin kaynağı | uyumlu | eksik argüman | fazla argüman | değişken: sabitten az |
|---|---|---|---|---|
| Ghidra imzası | 14 101 | 0 | 0 | 0 |
| tablo | 3 176 | 24 | 1 228 | 0 |

  - Yeni (KT2) adlar: 140 ad, 10 651 çağrı yeri, **hepsi uyumlu**: tablo ↔ çağrı yeri arite çatışması yok; gizlenecek ya da bükülecek bir şey çıkmadı.
  - Çatışmaların hepsi eski kayıtlarda: fazla `__stack_chk_fail` 1 220 (§6), `strlcat` 6, `__vasprintf_chk` 2; eksik `__libc_start_main` 7, `reallocarray` 4, `dlclose` 3, `__vfprintf_chk` 2, `getpwuid` 2, `__vsnprintf_chk` 2, `aligned_alloc` 1, `__explicit_bzero_chk` 1, `getgrgid` 1, `__vasprintf_chk` 1. Bunlar çağrı yerinin (decompile) artığı; tablo değişmedi.
  - F-1'in girdisi: ilk hatası `cagri_tip` olan dosyaların ≈ %95'i programın kendi işlevlerine giden çağrılarda (§1); kitaplık tarafında arite çatışması neredeyse yalnız `__stack_chk_fail`.

## 6. `__stack_chk_guard` satırları (hüküm 4)

Sınıf tablosu (K4 önce = sonra; `ozet/envanter_once.json` `guard`; satırında `__stack_chk_guard` geçen hata):

| Sınıf | ELF | Mach-O |
|---|---|---|
| `arguman_fazlasi`: `__stack_chk_fail(…)`'e belgeli `void (void)`'den fazla argüman | 1 131 | 0 |
| `baska_cagrida_arite`: koruma değeri / adresi başka bir çağrının argümanı, o çağrı hatalı | 83 | 0 |
| `bildirimsiz_cagri` | 26 | 0 |
| `veri_tipi` | 5 | 0 |
| `adres_alma` (`&…guard` ifadesinde değer tipi hatası) | 0 | 0 |
| **toplam** | **1 245** | **0** |

- GK-VT3'ün 2 317'si bu tabanda yeniden üretilmedi (sayım tanımı ve taban farklı); bu tabloda K4 kolunun hata dökümü (dosya başına en çok 400 hata) sayıldı.
- Çağrı metni kalıbı (ELF, S8): `__stack_chk_fail(&__stack_chk_guard,0,L - ___stack_chk_guard);` 595, `__stack_chk_fail(V,&__stack_chk_guard,0,L - ___stack_chk_guard);` 160, … (argümansız `__stack_chk_fail();` yalnız 13). Mach-O'da (mac/tmux) `__stack_chk_fail();` 159, tek argümanlı 40, üç argümanlı 4.
- Etki üst sınırı (`ozet/kesif_guard_tek.json`): bütün hataları `__stack_chk_fail` argüman fazlası olan dosya **K4 45, K5 129**; ilk hatası bu olan K4 53, K5 142.
- **Yapılmadı: bildirimi gevşetmek** (`void __stack_chk_fail()` ya da `...`). Gerekçe: belgeli imza `void __stack_chk_fail(void)` (LSB Core 5.0); gevşetmek derleyicinin bu çağrıdaki yanlışlığı görmesini kapatır ve aynı tabloyu okuyan K1 / K2 bildirimini bozar. Test `test_stack_chk_fail_gevsetilmedi` ve mutant `gkkt2_stack_chk_fail_gevser` bunu korur.
- **Öneri (ayrı paket, sayılı):** fazla argüman AArch64 GCC kalıbının artığı: dönüşten önce koruma adresi / farkı `x0` … `x3`'te kalıyor; Ghidra çağrılanın imzasını bilmediği için canlı yazmaçları argüman yazıyor. Mach-O'da imza tip arşivinden bilinince metin çoğunlukla temiz (159 / 203). İki çare, ikisi de bu paketin dışında:
  1. Ghidra tarafı: decompile'dan önce `__stack_chk_fail`'e belgeli dönmez `void (void)` imzayı uygulamak (var olan `karadul/ghidra/imza_isleme.py` yolu, bayrak `analysis.imza_tablosu_ghidra`; tek ada daraltılmış sınama). Çağrı metni kaynağında temizlenir; K2'de davranış değişmez (dönmez çağrı, argümanı gözlenmez).
  2. Önsöz sonrası metin: dönmez ve `void (void)` belgeli çağrıda argüman listesini boşaltmak. Çağrı metnini değiştirdiği için K2 sınaması ister.
  Beklenen kazanç üst sınırı yukarıdaki K4 45 / K5 129 dosya; ölçülmedi (TAHMİN değil, üst sınır).

## 7. Ürün çıktısı = ölçüm kolu (T7), bayrak kapalı (T8)

- **Ürün** (GK-M1'in yolu: `temel_kitaplik_olc.py urun`; tabanın `out/src`'si `cp -c -R` ile APFS klonuna, `birim.yaz(proje, birim.girdi_oku(proje, statik))` Ghidra'sız, sonra ürünün `geri_kurma/compile_commands.json`'u `baglama_olc.derle` ile; 08:36:51 – 08:37:47; yük 9,3 → 8,7; `ozet/urun_s8.json`): S8 ürün **1 913** / 7 127; ölçüm kolu K4 1 914. Önsöz bayt farkı **0 / 7 127**, önsöz kümesi sha'sı 8 / 8 eşit.
- **Dosya farkı 1** (yalnız K4'te geçen `debian/zstd src/subsystem_memory/FUN_001eb660.c`): iki `qsort` çağrısı, `qsort` önsözde yok (Ghidra imzası `__compar_fn_t` ile, `tip_eksik`). Ürün komutu ELF birimini `--target=aarch64-unknown-linux-gnu` ile derliyor, ölçüm kolu (`derlenebilirlik._clang`) hedefsiz, yani konak hedefiyle (`arm64-apple-macos`). Clang Darwin hedefinde bildirimsiz `qsort` çağrısını hatasız geçiriyor, Linux hedefinde "call to undeclared function" veriyor (iki satırlık sınamayla doğrulandı: aynı dosyada `foo` iki hedefte de hata, `qsort` yalnız Linux'ta). **Fark bu paketten önce de var:** taban kodu (`716ae688`) ile aynı yeniden oynatma (taban ağacından, `--k4 GKKT2/once`; 08:48 – 08:49; `ozet/urun_s8_taban.json`) S8 ürün **1 913** / K4 1 914, aynı tek dosya, önsöz farkı 0. Yani ürünün kendi çıktısı **1 913 → 1 913**, ölçüm kolu K4 1 914 → 1 914.
- Bulgu (GK-M1'e / ölçüm koluna): K kolları ELF birimlerini konak hedefiyle derliyor; ürün doğru hedefle. Bu tabanda tek dosyada fark ediyor; Darwin'in bildiği kitaplık işlevleri bildirimsiz kaldıkça kol ürünü bir dosya kadar iyimser sayar.
- **`src/` bayt eşit (hüküm 7):** ürün adımından sonra klonun `geri_kurma/` dışı ağacı tabanın `out/src`'siyle 8 / 8 çıktıda `diff -rq` farksız (`ozet/src_esit.sh`, `ozet/src_esit.log`).
- **Bayrak kapalı (T8):** tablonun ürün yolundaki okuyucuları: `birim.evren_kur` → `imza_tablosu.Arayici` (yalnız `analysis.geri_kurma: onsoz`), `karadul/ghidra/imza_isleme.py` + `headless.py` (yalnız `analysis.imza_tablosu_ghidra`, öntanım `False`), `oykun._belgeli_yazmaclar` ve `karsilastir_komut` (yalnız `DONMEYEN_ADLAR`'daki dönmez adlar; küme değişmedi, test `test_donmeyen_adlar_degismedi`), `c_project_builder.plan_import_renames` (yalnız `c_adi` / `bicim_oku`; kayıt kümesine bakmaz). Bayrak kapalı ürün yolu yeni kayıtları okumaz; ayrıca S8 önsöz kümesi önce = sonra (§3, önsöz sha'sı değişen birim 0). Bayrak kapalı tam ürün koşusu yapılmadı (Ghidra gerektirir); hüküm kod yolundan.

## 8. K2 örneklemi (T6; hüküm 5)

- S8'de yeni geçen dosya 0 → S8 örneklemi boş.
- Ollama'da yeni geçen 9 dosyanın **9 işlevinin hepsi** (dosya başına bir işlev), GK-DÖ1'in yöntemiyle (`donusum_olc.birimi_derle` K2 profili, `oykun.urun_cifti`; `Cikti` S8'e bağlı olduğu için Ollama girdisi `ozet/k2_ollama.py`'de elle kuruldu: özgün ikili `ANA/ollama_ba_kapali/.../raw/Ollama`, önsöz `ollama_sonra/K3`). Ghidra kuyruğu: `ghidra_kuyruk.sh GKKT2 k2:ollama` (08:41:17 – 08:41:50; 32,8 sn). K2 damga yazmadı. `ozet/k2_ollama.json`.
- Aynı 9 birim tablosuz (önce) önsözle K2 profilinde derlenmedi (9 / 9): yeni geçişin tek nedeni tablo.

| İşlev | K2 hükmü | Elle inceleme (kaynak + özgünün dökümü) |
|---|---|---|
| `FUN_100473d04` | `fark_yok` (iki taraf tuzak) | |
| `_sqlite3_filename_journal`, `_sqlite3_filename_wal` | `fark_yok` | |
| `FUN_100416bd4` | **`fark_var`** (kanal c: 4 ↔ 8 bayt yazma) | özgün `str x8,[x19]` 8 bayt yazıyor; decompile `int *buf` parametresiyle `*buf = …` 4 bayt yazıyor; ayrıca `tv_usec` yerine ilklenmemiş `in_w20` okunuyor. Neden Ghidra'nın parametre / yığın değişkeni tipi; tablonun `gettimeofday(struct timeval *, void *)` bildirimi yazma genişliğini etkilemez. **Tablodan değil.** |
| `FUN_100416b54` | `fark_var_arayuz` (kanal b, `_nanosleep:x0`) | x0 yığındaki `timespec`'in adresi; iki tarafın yığın yerleşimi farklı (beklenen). Ayrıca decompile alanları `int` yazıyor, özgün 8 bayt (Ghidra tipi). Tablodan değil. |
| `runtime_raise_trampoline` | `fark_var_arayuz` (kanal b, `_raise:x0`) | özgün `ldrsw x0,[x0]` (4 bayt, işaret genişletmeli); decompile `sdword *buf`'tan 8 bayt okuyup `(int)` kesiyor: x0'ın üst yarısı farklı olabilir, alt 32 bit aynı. Tablonun `int raise(int)` bildirimi özgünle uyumlu. Tablodan değil. |
| `FUN_1005130d0` | `hükümsüz` (adım bütçesi) | |
| `runtime_fcntl_trampoline`, `FUN_100439734` | `hükümsüz` (içe aktarılan ad eşlenemedi; GK-DÖ1'in bildirdiği kör nokta) | **`runtime_fcntl_trampoline` yanlış geçiş:** özgün üçüncü (değişken) argümanı yığına yazıyor (`ldrsw x2,[x19,#0x8]; str w2,[sp]; bl _fcntl`), decompile `_fcntl((int)*ctx,(int)ctx[1])` iki argümanla çağırıyor. Tablonun belgeli `int fcntl(int, int, ...)` bildirimi eksik değişken argümanı yakalayamaz; K2 hüküm veremedi. Düşen argüman Ghidra'nın Mach-O taslağında `...`'nın düşmesinden (§5 çapraz: `fcntl` 6 farktan biri); GK-VA1'in konusu. |

- **T6 (tablodan kaynaklanan `fark_var` 0): tuttu** (K2 `fark_var` 1, nedeni decompile tipi). Ama dürüst not: 9 yeni geçişin en az 1'i (`runtime_fcntl_trampoline`) elle incelemede davranışça yanlış; K2 onu göremedi. Değişken argümanlı kayıt, çağrı yerinde düşmüş değişken argümanı derleyiciye yakalatmaz.

## 9. Mutasyon ve tam takım

- `scripts/measurement/mutation_specs_gk_kt2.json` (`02208e75`): **21 mutant, 21 öldü** (tabloda 13: `memcpy` parametresi, `bzero` / `strlen` dönüşü, `open` `...`, `qsort` karşılaştırıcısı, `free` dönmez, `read` `ssize_t` → `long` (Apple arm64'te SDK eşdeğer sayar; tip eksiği kuralı yakalar), `fstat` yapı etiketi, `usleep`, doğrulama `belge`, boş kaynak, aile kümesi, `__stack_chk_fail` gevşetme; betikte 8). `mutation_specs_gk_kt.json`: **17 / 17 öldü**, bayat `find` yok (GK-M1'in bildirdiği bayatlık bu tabanda yok; dosya değişmedi). Günlük `ozet/mutasyon.log` (08:40:12 – 08:40:49, sıralı; o sırada aynı worktree'de başka koşu yoktu).
- Testler: yeni `tests/test_gk_kt2_temel_kitaplik.py` 19 test; `tests/test_gk_kt_imza_tablosu.py` 26 (başlık kümesi genişletildi); ikisi 45 / 45 geçti.
- **Tam takım** (gönderimin komutu, bu dal `02208e75`; 08:41 – 08:48:08; 417 sn; yük 9,9 → 7,6; `ozet/tam_takim.log`): **12 873 geçti / 139 atlandı / 152 seçilmedi / 7 kaldı.** Gönderimin tabanı (12 966 / 69 / 0) ana çalışma kopyasında ölçülmüş; worktree ortamında karşılaştırmak için aynı komut taban ağacında (`716ae688`; `2c6b9f57` ile `tests/`, `karadul/`, `scripts/` farkı yok) koştu (08:49:42 – 08:57:35; `ozet/tam_takim_taban.log`): **12 853 / 139 / 152 / 8 kaldı.** Fark: +19 yeni test, +1 `test_macho_measure::test_default_data_dir_is_repo_workspace_and_env_overridable` (taban ağacı depo dizininin dışında olduğu için orada kalıyor). Kalan 7'si iki ağaçta aynı ve ortamdan: worktree'de `node_modules` yok (`@babel/parser`: `test_deobfuscator` ×2, `test_pipeline::test_identify_and_static`, `test_project_reconstructor`), upstream kaynak dizinleri yok (`test_ps3b_*` ×3). Bu dalın getirdiği kırık 0.

## 10. Ön kayıt sonuçları (T1–T10)

| | Beklenti (ön kayıt) | Ölçülen | Sonuç |
|---|---|---|---|
| T1 | 191 ad; S8 887 / 1 003 (%88,4); Ollama 806 / 1 472 | 191 ad (S8'de 141); sonra kolunda tablo dışı belgeli ada bağlı satır 1 003 → 116 (34 ad; `ozet/envanter_sonra.json`); Ollama `imza_bilinmiyor` çifti 1 472 → 666 (−806) | tuttu |
| T2 | S8 K4 1 914 → 1 914, K5 2 826 → 2 826; 0 / 0; önsöz sha'sı değişen 0. Ollama: `imza_bilinmiyor` ≤ 700; geçen TAHMİN +0 … +60; düşen 0 | S8 aynen (0 / 0; 0 / 7 127). Ollama 666; +9; düşen 0 | tuttu |
| T3 | S8 3 291 / 2 225 değişmez; Ollama artar (TAHMİN +50 … +300) | S8 3 291 → 3 291, 2 225 → 2 225; Ollama 1 698 → 1 816 (+118) | tuttu |
| T4 | düşen 0 (olursa hepsi "yanlış çağrıyı derleyici yakaladı") | S8 0, Ollama 0 | tuttu |
| T5 | 191 / 191 `sdk` | 191 / 191 | tuttu |
| T6 | K2'de tablodan kaynaklanan `fark_var` 0 | S8 örneklemi boş; Ollama 9 işlev: `fark_var` 1 (decompile tipi), tablodan 0. Elle incelemede 1 yanlış geçiş (`fcntl`'in düşmüş değişken argümanı; K2 `hükümsüz`) | tuttu (not: §8) |
| T7 | ürün = K4, dosya dosya fark 0, önsöz bayt farkı 0 | ürün 1 913 / K4 1 914 (önce de 1 913 / 1 914); **dosya farkı 1** (derleme hedefi farkı, taban kodunda da var); önsöz bayt farkı 0; `src/` 8 / 8 bayt eşit | **tutmadı** (dosya farkı 1; neden bu paketten değil, §7) |
| T8 | bayrak kapalı bayt eşit | kod yolu: bayrak kapalı yol yeni kayıtları okumaz; S8 önsöz kümesi önce = sonra | tuttu (tam ürün koşusu yok) |
| T9 | ≥ 12 mutant hepsi ölür; `gk_kt` yine ölür | 21 / 21; 17 / 17 | tuttu |
| T10 | ELF 1 245 / Mach-O 0 değişmez | sonra kolunda ELF 1 245 (1 131 / 83 / 26 / 5), Mach-O 0 (`ozet/envanter_sonra.json`) | tuttu |

## 11. Commit'ler (bu dal, `2c6b9f57`'den sonra)

- `e4df9303` Belge: GK-KT2 ilerleme dosyası (künye, girdiler)
- `c020e2dd` Ölçüm: GK-KT2 temel kitaplık ölçüm betiği (envanter, kıyas, arite, ürün = kol)
- `9b2cc853` Belge: GK-KT2 ön kayıt (ölçümden önce)
- `8d6a0464` (f) ISO C `<string.h>` ve POSIX dize ekleri
- `ce97fc94` (g) ISO C `<stdlib.h>` ve POSIX ekleri
- `6b4c5633` (h) ISO C `<stdio.h>` ve POSIX ekleri
- `d9cc1d24` (i) POSIX sistem arayüzleri
- `fac7ffbd` (j) BSD `bzero` / `strsep` ve sınamalar
- `f72836d0` Ölçüm: Ghidra çaprazı
- `0ed609d3` Ölçüm: arite sayımında dizgi argümanı onarımı, kıyasta ilk hata sınıfı ve ANA girdisi
- `02208e75` Ölçüm: mutasyon tanımı (21 mutant)
- (bu dosyanın son hâli ayrı commit)

## 12. Kalan / sonraki paketlere

- `__stack_chk_fail` çağrı metni (§6 öneri 1 ya da 2): üst sınır K4 +45 / K5 +129 dosya; ayrı paket, K2 sınamasıyla.
- K kollarının derleme hedefi (§7): ELF birimleri konak hedefiyle derleniyor; ürünle eşitlemek ölçüm kolunun işi (`urun_onsoz_olc.py` / `derlenebilirlik.py`, bu paketin dışında).
- Ollama'da tablo cevabı `tip_eksik` 53 çift (`FILE`, `pid_t`, `time_t`, `ssize_t` Ollama'nın `types.h`'ında yok): tip tabanı işi.
- Değişken argümanlı kitaplık çağrılarında düşmüş argüman (`fcntl` örneği): derleyici yakalayamaz; GK-VA1'in çağrı yeri kuralına girdi.
- `qsort` (`__compar_fn_t`, S8'de 16 `tip_eksik` çift): Ghidra imzası tip eksiği verdiğinde tabloya düşmek `bildirim.py` değişikliği ister; Clang 16+ işlev işaretçisi uyuşmazlığını hata saydığı için kazancı belirsiz; yama yazılmadı.

## 13. Disk ve ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT2/` ölçüm sonunda `du -sk` 843 880 KB (≈ 824 MB; `klon/` ve `urun_taban/` APFS klonu olduğu için `du` gerçek kullanımı abartır). 08:57'de `ozet/` dışı silindi: `once/` 133 264 KB, `sonra/` 133 264, `ollama_once/` 152 292, `ollama_sonra/` 152 284 (K3 / K4 / K5 `dosyalar.jsonl` + önsözler + gölge), `klon/` 100 636 ve `urun_taban/` 100 724 (ürün yeniden oynatma klonları), `kesif/` 252, `k2/` 36 (aday nesneler), `urun_s8.json` (kopyası `ozet/`'te). İkinci ağaç `taban_716ae688` (70 332 KB) `git worktree remove` ile kaldırıldı (önce içine kopyalanan izlenmeyen betik silindi). **Kalan: `ozet/` 852 KB** (39 dosya: JSON özetleri, günlükler, keşif ve koşu betikleri).
- Oturum scratchpad'indeki `GKKT2/` (68 KB: tablonun tam sürümü, aile sürümü yazıcı, tek dosya derleyici) silindi.
- 5 GB sınırına yaklaşılmadı. Arka planda bekleyen döngü ya da süreç yok (bu paketin koşuları bitti; `pgrep` ile görülen `mutation_probe` / `pytest` süreçleri GK-G1'in `mutation_specs_gk_g1.json` / `test_gk_g1_*` koşuları, bu pakete ait değil).

## PAKET BİTTİ
