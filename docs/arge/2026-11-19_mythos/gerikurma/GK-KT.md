# GK-KT — kitaplık imza tablosu, ilk dilim (çalışma zamanı ve libc ailesi) (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKKT.md`; koşullar `ORTAK_D1.md` §10 (30 Kasım eki); önceki paketler `GK-C.md`, `GK-C2.md`; `K1_INCELEME.md` ("İ-3'ün arkasındaki asıl mesele").
- Dal: `worktree-agent-af60afcc3e16c059a`; worktree `98462fd7`'den açıldı, `git merge --ff-only 0b2fb503` → `0b2fb503` (10:33). `import karadul` worktree'yi gösteriyor (`…/agent-af60afcc3e16c059a/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT/` (özet `ozet/`).
- Girdiler (salt okunur): GK-C2'nin girdileri (`ANA/dogrulama/gkb/s8/<anahtar>/out/src`, `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`; statik dökümler `ANA/s8_taban_534e252b/<anahtar>/ws/…/static`, `ANA/ollama_ba_kapali/ws/…/static`); yoklama `ANA/dogrulama/imza_yoklama/ad_siklik.json`.
- Başlangıç 10:33; `uptime` 10:35 yük 5,65 / 3,77 / 2,85; disk boş 162 GiB (`df`).
- Derleyici: Apple clang 21.0.0 (`/usr/bin/clang`); SDK `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`.
- Sert son: 2026-11-30 12:30.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — var olan kolları yeniden üret (10:37–10:5x; arka planda)

- `GKKT/kos_yeniden.sh`: S8 (8 çıktı) ve Ollama için K0 / K1 / K2, bu worktree'nin `urun_onsoz_olc.py`'siyle. Beklenen: S8 877 / 1 631 / 1 705, Ollama 887 / 1 106 / 1 106.
- **S8 TUTTU: 877 / 1 631 / 1 705** (10:37–10:39:52; çıktı başına GK-C2'nin tablosuyla aynı). Ollama K0 887, K1 1 106 tuttu; K2 sürüyor. Not: Ollama K2 koşusu 10:49'da başladı, `bildirim.py`'nin bağlanma noktası commit'inden (`f9c3860c`) SONRA: tablo kapalı yeni kodla koştu (H6 bunu ayrıca sınar).

### Kalem 2 — ön kayıt (10:5x; commit `819f9e7c`, ölçümden önce)

- `GK-KT_on_kayit.md`. Ön kayıttan önce yalnız envanter (ad kapsamı; clang yok, tip süzmesi yok): S8'in 4 766 `imza_bilinmiyor` çağrı çiftinin 2 264'ü (%47,5) tablodaki bir ada düşüyor; Ollama 206 / 1 678 (%12,3).

### Kalem 3 — tablo + SDK denetimi (aile başına commit)

- `karadul/reconstruction/gerikurma/imza_tablosu.py`: 74 kayıt (39 `sdk`, 35 `belge`), `DONMEYEN_ADLAR` 12 ad. Commit'ler: (a) `d8e547c4`, (b) `0f339bac`, (c) `27c53152`, (d) `6bc8463f`, (e) gettext + sınamalar `a43980f9`.
- SDK yoklaması ilk etiketleri düzeltti (ön kayıtta yazılı): `__sprintf_chk` / `__snprintf_chk` / `__vsnprintf_chk` SDK'da bildiriliyor → `sdk`; `reallocarray` bu SDK'nın C kipinde görünmüyor → `belge`.
- **H4 TUTTU: 39 / 39** `sdk` kaydı SDK başlığından sonra yeniden bildirildi, geçti; etiket ↔ görünürlük 74 / 74 tutarlı; yöntem sağlaması (yanlış dönüş / eksik `...`) "conflicting types" verdi; `__isoc*` 8 / 8 temel işlevle `__typeof__` uyumlu.

### Kalem 4 — bağlanma noktası + sınamalar (commit `f9c3860c`) ve K3 kolu (commit `a546fef1`)

- `bildirim.py`: `KAYNAK_IMZA_TABLOSU`; `evren_kur(…, imza_tablosu=None)`; yalnız taslak + Ghidra imzası bilgisiz noktada sorulur. 24 sınama (`tests/test_gk_kt_imza_tablosu.py`); GK-C (36) / GK-C2 (25) sınamaları değişmeden geçti.
- **H6 TUTTU: 9 / 9** (`GKKT/ozet/h6_bayt_esit.json`): bu dalın koduyla tablo kapalıyken (öntanım ve açıkça `None`) üretilen K2 önsöz kümesi özeti eski kodun koşusuyla aynı (S8: kalem 1'in K2'si; Ollama: GK-C2'nin K2'si).
- Kalem 1'in Ollama yarısı da TUTTU (10:54): K0 / K1 / K2 = **887 / 1 106 / 1 106**, K2'nin hata K'si 397 886 (GK-C2 ile aynı).
- `bilinen_tipler`'de K3 satırı ayrı yazıldı (commit `9d25aee8`): ilk biçim `mutation_specs_gk_c2.json`'daki `gkc2_k2_tip_kumesi_yok` mutantının `find` metnini bayatlatıyordu (dosya bu paketin listesinde değil; kod tarafında giderildi, davranış aynı). K3 kolunun iki sınaması commit `129a3d83`.

### Kalem 5 — S0 küçük sınama (debian/cat, K3; 10:54:39, 0,8 sn)

**TUTTU** (ön kayıt §3): `imza_bilinmiyor` çağrı çifti 81 → **23** (tabloya düşen 58'in 54'ü yazıldı, 4'ü `tip_eksik`: `va_list` 2, `char32_t` 2); geçen 41 → **41**; K2'de geçip K3'te düşen 0. Hata K 509 → 543: taslak dışı birimlerde `eksik_bildirim_islev` −50, `deger_tip_uyusmazligi` +31, `cagri_tip` +26; taslak birimlerinde `tip_celiskisi_bildirim` +20 (taslağın `void f(void)` tanımı ↔ tablo bildirimi), `cagri_tip` +13, `yeniden_tanim` −7. Büyük ölçüme geçildi.

### Kalem 7 (önce koşuldu; Ghidra'sız, clang'sız) — çapraz denetimler

- **Hüküm 4 (Ghidra ile çapraz), H5: TUTTU — açıklanamayan uyuşmazlık 0.** S8 + Ollama dökümlerinde 74 tablo adının 23'ünün Ghidra'ca bilinen imzası var (Ghidra'nın tip arşivi `_chk`, `__isoc*`, `err` ailesi, gettext, `__stack_chk_fail`, `__libc_start_main`, `__cxa_*` için imza bilmiyor); 23 / 23 adda parametre sayısı ve dönüş `void` mi tablo ile aynı, uyuşmayan kayıt 0 (`ozet/capraz_ghidra.json`). Değişken argüman bu 23 adın hiçbirinde söz konusu değil (hepsi sabit parametreli; dökümde değişken argüman alanı yok, karşılaştırma projedeki taslak tanımının `...`'sından yapılır). Ek (hükmün dışında, bilgi): 119'luk setin statik dökümlerinde 25 ad, uyuşmaz 0 (`ozet/capraz_ghidra_119.json`).
- **Hüküm 5 (çağrı noktası; S8, taslak birimlerindeki kendine çağrı hariç):** değişken argümanlı olmayan kayıtlar + değişken argümanlılarda "sabit parametreden az" sayımı: 7 885 çağrının 1 254'ü uyuşmuyor (`ozet/cagri_noktasi.json`, `ozet/cagri_ayrisim.json`). **1 220'si `__stack_chk_fail`** (1 379 çağrının %88,5'i; hepsi fazla argüman). Örnek: `__stack_chk_fail(uVar1,&__stack_chk_guard,0,local_18 - ___stack_chk_guard)`. Hüküm: **decompile hatası**, kayıt doğru (LSB `void (void)`; ayrıca mac/tmux'taki 159 çağrı `___stack_chk_fail()` biçiminde 0 argümanlı): Ghidra imzayı bilmediği için kanarya karşılaştırmasının yazmaçlarını argüman sanıyor. Kalan 34 uyuşmazlık: `strlcat` 6 / 133 fazla (yine kanarya yazmaçları: `strlcat(…,0x2000,len,&__stack_chk_guard,0)`), `__libc_start_main` 7 / 8 eksik (Ghidra 6 argüman yazıyor; düşen büyük olasılıkla `stack_end` — yorum, doğrulanmadı), `reallocarray` 4 / 4, `__vasprintf_chk` 3 / 6, `__vfprintf_chk` 2 / 5, `__vsnprintf_chk` 2 / 5, `dlclose` 3 / 6, `getpwuid` 2 / 19, `warnx` 2 / 2 (0 argüman), `aligned_alloc` 1 / 1, `getgrgid` 1 / 2, `__explicit_bzero_chk` 1 / 3. Hepsi aynı örüntü (imza bilinmeyince argüman sayısı yazmaç canlılığından tahmin ediliyor: sıfır, eksik ya da fazla); kayıtların belgedeki sayısıyla çelişen bir kanıt değil. S8'de çağrı noktası olan 65 adın 52'sinde uyuşmayan çağrı 0 (taslak birimlerindeki kendine çağrılar — `void f(void) { f(); }`, 0 argüman — ayrı sayıldı, ölçüme girmedi); örnekler: `__fprintf_chk` 2 083 çağrı, `__errno_location` / `__error`, `exit`, `abort`, `_exit`, `regcomp` / `regexec` / `regfree`, `setlocale`, `nl_langinfo`, `fnmatch`, `strtonum`, `clock_gettime`, `dcgettext` …

### Kalem 6 — S8 + Ollama, K3 (10:55:09–11:01:12; `GKKT/kos_k3.sh`)

- Süre (yük altında; süre hükmü yok): S8'in 8 çıktısı 10:55:09–10:56:08; Ollama 279,2 sn (önsöz üretimi hariç). `uptime` 10:56 yük 6,15 / 7,19 / 6,57; 11:01 6,71 / 7,71 / 7,04. Künye: her `ozet_K3_*.json`'da (`imza_tablosu_sha256` dahil); Git HEAD `9d25aee8`.
- Kıyas: `GKKT/ozet/gkc2_kiyas_gkkt.{md,json}` (K0 / K1 / K2 kalem 1'in koşusu, K3 bu kalem; aynı kök `GKKT/yeniden/`).

| Çıktı | `imza_bilinmiyor` çağrı K2 → K3 | `tip_eksik` çağrı K2 → K3 | geçen K2 → K3 | yeni geçenin E1-iii'si | hata K2 → K3 | önsözde hata | K2'de geçip K3'te düşen |
|---|---|---|---|---|---|---|---|
| debian/cat | 81 → **23** | 0 → 4 | 41 → **41** | — | 509 → 543 | 4 → 4 | 0 |
| debian/sort | 155 → **24** | 7 → 11 | 93 → **93** | — | 2 016 → 2 065 | 6 → 6 | 0 |
| debian/tree | 119 → **7** | 4 → 4 | 19 → **38** | 19 / 19 | 1 242 → 1 110 | 4 → 4 | 0 |
| debian/htop | 394 → **168** | 5 → 11 | 142 → **143** | 1 / 1 | 4 144 → 4 038 | 10 → 10 | 0 |
| debian/sqlite3 | 1 355 → **1 222** | 2 → 6 | 80 → **80** | — | 4 437 → 4 350 | 6 → 6 | 0 |
| debian/zstd | 755 → **97** | 14 → 14 | 350 → **396** | 46 / 46 | 12 092 → 10 403 | 42 → 42 | 0 |
| debian/tmux | 1 036 → **435** | 8 → 17 | 418 → **418** | — | 13 005 → 12 488 | 10 → 10 | 0 |
| mac/tmux | 871 → **526** | 0 → 25 | 562 → **576** | 12 / 14 | 12 925 → 12 612 | 22 → 22 | 0 |
| **S8 toplam** | **4 766 → 2 502 (−%47,5)** | 40 → 92 | **1 705 → 1 785** (%23,9 → %25,0) | 78 / 80 | 50 370 → 47 609 | 104 → 104 | 0 |
| mac/Ollama | 1 678 → **1 472** (−%12,3) | 0 → 2 | **1 106 → 1 109** (%8,4 → %8,4) | 2 / 3 | 397 886 → 397 689 | 26 893 → 26 893 | 0 |

**Uyarı (bu ölçümün en önemli bulgusu):** S8'de K3'te yeni geçen 80 dosyanın **78'i** tipi bilinmeyen veri simgesini değer olarak kullanıyor (GK-C'nin E1-iii sınıfı; `GKKT/kesif/yeni_gecen.json`). Debian'daki 66'sının hepsinde yeni yazılan bildirim `__fprintf_chk` ve ilk argümanı tipi bilinmeyen bir veri simgesi (`_stderr` 51 dosyada; tree'de 15 dosyada programın `FILE *` tutan bir `DAT_…` genel değişkeni — `__fprintf_chk(DAT_…, …)` 124 çağrı). Bu simgeler önsözde `extern undefined1 AD[];` diye yazılıyor; çağrıda dizi işaretçiye bozunuyor ve `FILE *` parametresine yalnız uyarıyla geçiyor. Yani derleme **değişkenin değerini değil adresini** geçiriyor: kod derleniyor ama anlamı yanlış. mac/tmux'un 9'u ve Ollama'nın 2'si yığın kanaryası (`PTR____stack_chk_guard_…` değer olarak; hüküm 11'in deyimi). E1-iii düşülünce geçen dosya S8 1 640 → **1 642**, Ollama 1 039 → **1 040**. Tablonun bildirimleri doğru (H4, H5); yeni geçişlerin anlamını bozan veri simgesi biçimidir (GK-C kalem 4; ÖL-3 önerisi).

- **Tablodan yazılan çağrı çifti, aile başına (S8; toplam 2 212):** çalışma zamanı 1 384 (`__stack_chk_fail` 1 349, `__libc_start_main` 15, `__cxa_finalize` 14 …), glibc `_chk` 570 (`__fprintf_chk` 454 …), glibc `__isoc*` 79, ISO C / POSIX 62, BSD 74 (`strtonum` 32, `strlcat` 21 …), gettext 43. Ollama 204: çalışma zamanı 172, `_chk` 16, ISO C / POSIX 16.
- **Tablo yüzünden `tip_eksik` (çağrı çifti; S8 52, Ollama 2):** `va_list` 23 (`__vfprintf_chk`, `__vsnprintf_chk`, `__vasprintf_chk`; Debian `types.h`'lerinde `va_list` yok), `regex_t` 18 / `regmatch_t` 6 (mac/tmux), `char32_t` 4, `clockid_t` 3 (+ Ollama 2), `nl_item` 2, `nfds_t` 2. Tip uydurulmadı.
- **Tamamlanmamış etiket bildirimi (`struct X;`):** S8'de 15 bildirim (birim × ad; hepsi mac/tmux: `struct passwd` 11, `struct group` 4); Ollama 0.
- **Toplam bildirim (birim × ad, K3):** S8 `imza_tablosu` 2 310, Ollama 205 (çağrılmayıp yalnız anılanlar dahil).

#### H3 — tablo bildirimlerinin doğurduğu hata sınıfları (K3 − K2; `ozet/h3_siniflar.json`)

| | S8 | Ollama |
|---|---|---|
| taslak dışı birimler: `eksik_bildirim_islev` | −3 714 | −255 |
| taslak dışı birimler: `cagri_tip` (çağrı noktası ↔ belgeli imza: argüman sayısı / tipi) | +492 | +45 |
| taslak dışı birimler: `deger_tip_uyusmazligi` (dönüş değeri: ör. `char *` → `undefined8` atama) | +167 | +3 |
| **taslağın kendi tanımıyla çelişki** (taslak birimleri: `tip_celiskisi_bildirim`, clang "conflicting types": tablo bildirimi ↔ taslağın `void f(void)` tanımı) | **+234** | **+12** |
| taslak birimleri: `cagri_tip` (taslağın kendine `f()` çağrısı ↔ parametreli bildirim) | +137 | 0 |
| taslak birimleri: `yeniden_tanim` | −77 | −1 |
| önsözde doğan hata (tablo bildiriminin kendisi) | 0 | 0 |
| toplam (hata K) | −2 761 | −197 |

`cagri_tip`'in 1 220 `__stack_chk_fail` uyuşmazlığına göre küçük kalmasının nedeni: o çağrıların 4. argümanı (`local_x - ___stack_chk_guard`) zaten geçersiz ifade; clang geçersiz argümanlı çağrıda sayı denetimini atlıyor (debian/sort `FUN_0010dc88.c` 120. satırda görüldü).

#### Tablo dışı kalan çağrı çiftleri (K3; `ozet/tablo_disi.json`; ad dökümü depoya girmez)

| Sınıf | S8 | Ollama |
|---|---|---|
| kitaplık (sqlite3, libevent, ncurses, readline, zlib, lzma, LZ4, systemd, utf8proc, jemalloc …; Ollama'da ObjC / dispatch / Block / Authorization) | 2 304 | 348 |
| emin değil (`__gmon_start__`, `_ITM_*TMCloneTable`, `__fdelt_chk`, Darwin `…_DARWIN_EXTSN` simge türevleri, `__chkstk_darwin`) | 44 | 0 |
| kapsam dışı libc / OS eki (`getopt_long`, `bindtextdomain` / `textdomain` / `dcngettext`, `__freading` / `__fpending` / `__fpurge`, `backtrace*`, `closefrom`, `copy_file_range`, `getrandom`, `fcntl64`, `flock`, `forkpty`, `malloc_trim`, `__b64_*`) | 61 | 5 |
| SDK'da bildirilen ISO C / POSIX / Darwin libc işlevi ama S8 yoklama listesinde yok (kapsam (c) yalnız yoklama listesi) | 0 | **962** (`memcpy` 251, `strlen` 176, `bzero` 119, `memcmp`, `memmove`, `strcmp`, `fprintf`, `malloc` / `free`, `pthread_*`, soket / dosya çağrıları …) |
| Ghidra adı ya da programın kendi işlevi (`thunk_FUN_*`, `_INIT_0`, `main`, `entry`, htop iç adları, Go `runtime_*`) | 93 | 112 |
| sınıflanmadı (C++ çalışma zamanı `__cxa_*` / `_Unwind_Resume`, Darwin `malloc_zone_*` / `statfs` / `proc_pidinfo`, cgo adları) | 0 | 45 |
| **toplam** | **2 502** | **1 472** |

#### Belirlenimcilik

`urun_onsoz_olc.py belirlenimci` (tip kümesi ve K1 / K2 / K3 önsöz kümeleri iki ayrı üretimde; 11:03–11:06, clang'sız): **9 / 9 eşit** (`GKKT/belirlenimcilik/belirlenimcilik_tum.json`).
