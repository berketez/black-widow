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

### Kalem 8 — mutasyon (11:02–11:03)

- `scripts/measurement/mutation_specs_gk_kt.json`: **17 / 17 öldü** (`imza_tablosu.py` 11, `bildirim.py` 4, `urun_onsoz_olc.py` 2; tablo olgularını bozan mutantlar SDK / türetme / etiket sınamalarıyla öldü). Commit `6dc312fb`.
- Eski tanımlar yeniden koşuldu: `mutation_specs_gk_c.json` (`bildirim.py`'ye bakan) **18 / 18**, `mutation_specs_gk_c2.json` (`urun_onsoz_olc.py`'ye bakan) **16 / 16**; bayatlayan `find` yok (GK-C2'ninkini bayatlatacak ilk biçim kod tarafında düzeltilmişti, kalem 4). `git status` her koşudan sonra temiz.

## Hipotezler (ön kayıt `819f9e7c`; eşikler değişmedi)

| | Hüküm | Ayrıntı |
|---|---|---|
| S0 (cat) | **TUTTU** | 81 → 23; geçen 41 → 41; gerileme 0 |
| H1 (S8 `imza_bilinmiyor` çağrı çifti en az %40 azalır) | **TUTTU** | 4 766 → 2 502 = **−%47,5** (2 212 tablodan yazıldı, 52 `tip_eksik`'e geçti). Ana oturumun TAHMİNİ ≈ %44 (gerçek üstünde); benim TAHMİNİM %42–%47,5 (üst sınırda tuttu: tablo adına düşen her çift ya yazıldı ya `tip_eksik`) |
| H2 (geçen dosya; eşik yok) | yazıldı | S8 1 705 → **1 785** (TAHMİN 1 850–2 300: **TUTMADI**, düşük); Ollama 1 106 → **1 109** (TAHMİN 1 106–1 160: tuttu). Yeni geçenlerin 78 / 80'i (S8) ve 2 / 3'ü (Ollama) E1-iii: düşülünce 1 640 → 1 642, 1 039 → 1 040 |
| H3 (yeni hata, sınıf sınıf) | yazıldı | yukarıdaki tablo; taslağın kendi tanımıyla çelişki S8 +234, Ollama +12, yalnız taslak birimlerinde (TAHMİN tuttu); `cagri_tip` taslak dışı +492 / +45 (TAHMİN yönü tuttu); önsözde doğan hata 0 |
| H4 (SDK) | **TUTTU** | 39 / 39; etiket ↔ görünürlük 74 / 74 |
| H5 (Ghidra çapraz) | **TUTTU** | açıklanamayan uyuşmazlık 0 (23 ad; 51 adın Ghidra'ca bilinen imzası yok: denetlenemedi). 119'luk sette ek: 25 ad, 0 |
| H6 (tablo kapalı → bayt eşit) | **TUTTU** | 9 / 9 |
| H7 (mutant ≥ 8, hepsi ölür) | **TUTTU** | 17 / 17 |

Sayım: tablo 74 kayıt (39 `sdk`, 35 `belge`); aile başına kapanan çift ve tablo dışı sınıflar yukarıda. `DONMEYEN_ADLAR` (12): `_Exit`, `__assert_fail`, `__assert_rtn`, `__stack_chk_fail`, `_exit`, `abort`, `err`, `errx`, `exit`, `longjmp`, `verr`, `verrx`.

## GK-G, GK-H, GK-M için notlar

1. **(GK-M / ÖL-3; en önemli) Tabloyu ürüne bağlamak tek başına "derleniyor" sayısını anlamca yanlış kodla şişirir.** K3'ün S8'deki +80 dosyasının 78'i, `FILE *` bekleyen `__fprintf_chk`'ya tipi bilinmeyen `extern undefined1 AD[];` veri simgesini (`stderr`, programın `FILE *` genel değişkeni) geçirerek derleniyor: derlenen kod değişkenin adresini geçiriyor. Bağlama ya ÖL-3'ün veri tipi dökümüyle birlikte yapılmalı ya da B1 sütunu E1-iii'yi ayrı göstermeli (GK-C notu 8 artık ölçülmüş bir zorunluluk).
2. **(GK-G / ÖL) Çağrı noktaları imza bilinmeden kurulmuş.** S8'de 7 885 gerçek çağrının 1 254'ü belgedeki argüman sayısını tutmuyor; 1 220'si `__stack_chk_fail`'e kanarya yazmaçlarının argüman diye geçirilmesi. Kalıcı çözüm bildirim değil: tablonun imzaları Ghidra'ya decompile'dan ÖNCE uygulanırsa (taslak / dış işlev tanımları) çağrı noktaları doğru kurulur, `deger_tip_uyusmazligi` (+167; ör. `char *` dönüşün `undefined8`'e atanması) da düşer. Bu, `karadul/ghidra/` tarafında ayrı bir paket (ölçülmedi).
3. **(GK-G; hüküm 11) Yığın koruması deyimi:** Debian'da `local_x - ___stack_chk_guard` (veri simgesi dizi biçiminde: "invalid operands"), Mach-O'da `PTR____stack_chk_guard_…` değer olarak (11 yeni geçiş buna dayanıyor). `__stack_chk_fail` bildirimi birimi derlenir kılıyor ama kanarya karşılaştırmasının adaydaki karşılığı (çift koruma, bayt eşitliği) çözülmedi; düzeltilmedi.
4. **(GK-H) Mach-O simge adı:** önsöz bildirimi koddaki simge biçimli adla yazıyor (`_Noreturn void ___stack_chk_fail(void);`); derlenince `____stack_chk_fail` simgesine bağlanır, yani yanlış işleve. `imza_tablosu.c_adi` C adını veriyor; `__asm__("___stack_chk_fail")` etiketi ya da adın C biçimine çevrilmesi GK-H'nin kalemi (K1_INCELEME "İ-3'ün arkasındaki asıl mesele").
5. **(GK-H / GK-M) Taslak birimleri:** `src/import_thunks/`'taki `void f(void)` taslak tanımları tablo bildirimiyle çelişiyor (S8 +234, Ollama +12 "conflicting types") ve kendine `f()` çağrısı parametreli bildirime uymuyor (+137). Taslaklar ya derleme biriminden çıkarılmalı ya tablonun imzasıyla yeniden üretilmeli (B2 / bağlama).
6. **(GK-B / types.h) `va_list`:** Debian `types.h`'lerinde yok (23 çift `tip_eksik`); `va_list` derleyicinin yerleşik tipi (`__builtin_va_list`) olduğundan `types.h`'ye eklenip eklenmeyeceği GK-B zincirinin kararı; burada uydurulmadı. Aynı biçimde mac/tmux'ta `regex_t` / `regmatch_t` (24 çift).
7. **(Sonraki dilimler)** (i) Mach-O'da ISO C / POSIX temel işlevleri: Ollama'da 962 çift (`memcpy`, `strlen`, `bzero` …) Ghidra'nın tip arşivinin bu ikiliye uygulanmamasından ve bu dilimin (c) kapsamının S8 yoklamasıyla sınırlanmasından tablo dışı kaldı; SDK denetimiyle doğrulanabilir sınıf. (ii) Kapsam dışı libc ekleri S8 61 çift. (iii) Kitaplık başlıkları S8 2 304 çift (sqlite3 1 216 …): ayrı karar.
8. `DONMEYEN_ADLAR` K1 / K2'ye bağlanmadı (hüküm 6); kümenin sınırı tablonun kayıtlarıdır (`quick_exit`, `siglongjmp`, `pthread_exit`, `__longjmp_chk`, `__fortify_fail` gibi öbür dönmez işlevler bu dilimde yok).
9. Ürün davranışı değişmedi: `imza_tablosu.py` ürünün hiçbir yerinden içe aktarılmıyor; `bildirim.py`'de öntanım kapalı (H6).

## Doğrulanmayan / sınırlar

- `belge` etiketli 35 kaydın imzası bellekten (ağ yok); makinece denetlenebilen kısmı: 8 `__isoc*` kaydının temel işlevle `__typeof__` uyumu, 5 kaydın Ghidra çaprazı (`__assert_fail`, `__errno_location`, `__ctype_b_loc`, `__ctype_tolower_loc`, `__ctype_toupper_loc`; çaprazdaki öbür 18 ad `sdk`), çağrı noktası sayısı. Ghidra'nın bilmediği ve SDK'da olmayan `_chk` / çalışma zamanı kayıtlarının tek kanıtı belge + çağrı noktası; örn. `__libc_start_main`'in `init` parametre tipi LSB ile glibc kaynağı arasında farklı (kaynak alanında yazılı).
- Çapraz denetimde değişken argüman hiçbir Ghidra kaydında sınanamadı (Ghidra'nın bildiği 23 adın hepsi sabit parametreli).
- `tablo_disi` sınıflaması adla yapılan elle bir sınıflamadır (keşif betiği `ozet/kesif/tablo_disi.py`); "SDK'da bildirilen" sınıfı makinece (genişletilmiş başlık kümesinin önişlenmiş metni).
- Yalnız ana makine üçlüsüyle (arm64 macOS) ölçüldü; hedef üçlüsü + `-ffreestanding` kolu koşulmadı.

## Tam takım (11:06:17 – 11:16:56)

- Önce ORTAK_D1 §6'daki geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`: **11 814 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi), 632,0 sn, yük altında (`uptime` 11:06 3,47 / 5,06 / 5,98; 11:16 7,00 / 5,29 / 5,44; aynı sırada başka ajanların pytest'i de koşuyordu). Taban 11 788 / 28 / 0 (ORTAK_D1 §10) + bu paketin 26 testi = 11 814: beklenenle aynı. Günlük `GKKT/ozet/tam_takim.log`.

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKKT/` — 713 MB (`du -sh`, 11:19): `yeniden/` (K0 / K1 / K2 / K3 kollarının `dosyalar.jsonl`'leri ve K1 / K2 / K3 önsöz dosyaları; üçüncü taraf adı içerir, depoya girmez), `belirlenimcilik/`, `kesif/` (keşif ve ek ölçüm betikleri), `kos_yeniden.sh`, `kos_k3.sh` ve günlükleri; özet `ozet/` 796 KB (kıyas `gkc2_kiyas_gkkt.{md,json}`, `h6_bayt_esit.json`, `capraz_ghidra{,_119}.json`, `cagri_noktasi.json`, `cagri_ayrisim.json`, `h3_siniflar.json`, `tablo_ozet.json`, `tablo_disi.json`, `yeni_gecen.json`, `envanter_k2.json`, `belirlenimcilik_tum.json`, `olcum_ozetleri/`, `kesif/` betik kopyaları, koşu betikleri ve günlükleri, `tam_takim.log`). `ozet/` dışı ara üründür (A-35). Disk 11:19'da kullanılan 742 GiB, boş 159 GiB (`df`).

## Commit'ler (dal `worktree-agent-af60afcc3e16c059a`)

- `7e52b54c` Belge: GK-KT ilerleme dosyası (künye, girdiler, kalem 1 başladı)
- `819f9e7c` Belge: GK-KT ön kayıt (ölçümden önce)
- `d8e547c4` Ölçüm: imza tablosu modülü ve (a) çalışma zamanı ailesi
- `0f339bac` Ölçüm: (b) glibc denetimli ve takma adlı işlevler
- `27c53152` Ölçüm: (c) ISO C ve POSIX
- `6bc8463f` Ölçüm: (d) BSD ekleri
- `a43980f9` Ölçüm: (e) gettext ailesi ve tablo sınamaları
- `f9c3860c` Ölçüm: bağlanma noktası (öntanım kapalı)
- `a546fef1` Ölçüm: K3 kolu
- `cc8bcc13` Belge: ilerleme (kalem 1–4)
- `9d25aee8` Ölçüm: K3 tip kümesi K2'ninkine yönlendirilir (GK-C2 mutantının `find` metni bayatlamasın)
- `129a3d83` Test: K3 kolu sınamaları
- `5dd58bc3` Belge: ilerleme (Ollama yeniden üretimi, S0, çapraz denetimler)
- `6dc312fb` Test: mutasyon tanımları (17 / 17)
- `e0e5638f` Belge: sonuçlar
- `c0d91275` Belge: mutasyon, hipotezler, notlar, sınırlar
- (bu commit) Belge: tam takım, koşu kökü, kapanış

## PAKET BİTTİ
