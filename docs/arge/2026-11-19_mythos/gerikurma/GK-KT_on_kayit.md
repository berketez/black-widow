# GK-KT ön kayıt — kitaplık imza tablosu, ilk dilim (ölçümden ÖNCE)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKKT.md`; ilerleme `GK-KT.md`. Bu dosya K3 kolunun ilk ölçümünden önce commit'lenir; tutmayan beklenti silinmez, eşik değişmez.

## 1. Ölçümden önce yapılan ve görülen

- **Kalem 1 (var olan kolların yeniden üretimi), S8: TUTTU.** Bu worktree'nin kodu (HEAD `7e52b54c`, `urun_onsoz_olc.py` değiştirilmeden) K0 / K1 / K2 = **877 / 1 631 / 1 705** (çıktı başına GK-C2'nin tablosuyla aynı: cat 5 / 34 / 41 … mac/tmux 299 / 546 / 562). Ollama koşusu bu commit sırasında sürüyor; sonucu ilerleme dosyasına yazılır (tutmazsa DUR).
- **Envanter (clang yok, tip kümesi süzmesi yok):** K2 evreninde `imza_bilinmiyor` yüzünden yazılmayan ÇAĞRI çifti S8 4 766 (GK-C2 ile aynı), Ollama 1 678. Bu çiftlerin adı, biçim kuralıyla (Mach-O'da baştaki tek `_` atılır), tablodaki bir C adına düşen payı: **S8 2 264 / 4 766 (%47,5)**, Ollama 206 / 1 678 (%12,3). Aile başına (S8): çalışma zamanı 1 384, glibc `_chk` 593, glibc `__isoc*` 79, ISO C / POSIX 91, BSD 74, gettext 43; tablo dışı 2 502. (Keşif betiği ve dökümü koşu kökünde `kesif/envanter_k2.{py,json}`; ad dökümü depoya girmez.)
- **SDK yoklaması (`kesif/sdk_yokla.py`):** 74 kaydın 39'u SDK'da bildiriliyor ve yeniden bildirimi geçiyor; `strlcpy` / `strlcat` SDK'da işlev benzeri makro (güçlendirme), sınamada ad ayraç içine alınarak (`size_t (strlcpy)(…)`) makro açılımı engellenir. Yoklama ilk etiketleri düzeltti: `__sprintf_chk`, `__snprintf_chk`, `__vsnprintf_chk` SDK'da bildiriliyor (`belge` → `sdk`), `reallocarray` bu SDK'nın C kipinde görünmüyor (`sdk` → `belge`), `mbrtoc32` (SDK'da `uchar.h` yok) `belge`.

## 2. Tablo (dondurulan tanım)

- Modül `karadul/reconstruction/gerikurma/imza_tablosu.py`; kayıt alanları: C adı, dönüş tipi, adsız parametre tipleri, `degisken`, `donmez`, `aile`, `kaynak` (belge + bölüm), `dogrulama` (`sdk` / `belge`), isteğe bağlı `temel` (takma adın temel işlevi).
- **Aileler (yalnız bunlar; 74 kayıt: 39 `sdk`, 35 `belge`):**
  - (a) `calisma_zamani` (11): `__stack_chk_fail`, `__libc_start_main`, `__cxa_finalize`, `__cxa_atexit`, `__assert_fail`, `__assert_rtn`, `__errno_location`, `__error`, `__ctype_b_loc`, `__ctype_tolower_loc`, `__ctype_toupper_loc`. `__gmon_start__` GİRMEDİ: imzası yayımlanmış belgelerin hiçbirinde yazılı değil ("emin değil").
  - (b) `glibc_chk` (16): `__fprintf_chk`, `__printf_chk`, `__sprintf_chk`, `__snprintf_chk`, `__vfprintf_chk`, `__vsnprintf_chk`, `__vasprintf_chk`, `__memcpy_chk`, `__memset_chk`, `__strcpy_chk`, `__stpcpy_chk`, `__strncat_chk`, `__realpath_chk`, `__explicit_bzero_chk`, `__strlcpy_chk`, `__strlcat_chk` (son dördünün ve `__vasprintf_chk`'nın imzası LSB'nin `_chk` türetme kuralıyla; `kaynak` alanı bunu söyler). `__fdelt_chk` GİRMEDİ (türetme kuralına uymuyor, belgesi yok).
  - (b) `glibc_isoc` (8): `__isoc99_sscanf`, `__isoc23_{sscanf,fscanf,strtol,strtoll,strtoul,strtoull,strtoumax}`; her birinin `temel` alanı var.
  - (c) `iso_posix` (25): yoklama listesinden `_exit`, `fnmatch`, `getpwuid`, `getpwnam`, `getgrgid`, `getgrnam`, `regcomp`, `regexec`, `regfree`, `nl_langinfo`, `poll`, `setlocale`, `clock_gettime`, `fmod`, `dlopen`, `dlsym`, `dlclose`, `dlerror`, `aligned_alloc`, `mbrtoc32`, `reallocarray`; hüküm 6'nın adını andığı dönmez işlevler `abort`, `exit`, `_Exit`, `longjmp`.
  - (d) `bsd` (11): `err`, `errx`, `verr`, `verrx`, `warn`, `warnx`, `vwarn`, `vwarnx`, `strlcpy`, `strlcat`, `strtonum`.
  - (e) `gettext` (3): `gettext`, `dgettext`, `dcgettext` (`bindtextdomain`, `textdomain`, `dcngettext` kapsam listesinde yok: GİRMEDİ).
- **`DONMEYEN_ADLAR` (12):** `_Exit`, `__assert_fail`, `__assert_rtn`, `__stack_chk_fail`, `_exit`, `abort`, `err`, `errx`, `exit`, `longjmp`, `verr`, `verrx`. Bildirimleri `_Noreturn` ile yazılır.
- **Tip kuralı:** bildirimin andığı typedef adı (`FILE`, `size_t`, `va_list`, `uid_t`, `int32_t` …) birimin bilinen tip kümesinde (K2'nin kümesi: o çıktının `types.h`'si) yoksa bildirim yazılmaz, neden `tip_eksik`, kaynak `imza_tablosu`. Yapı etiketi (`struct passwd` …) kümede yoksa bildirimin önüne `struct X;` yazılır ve sayılır.
- **Bağlanma noktası:** `bildirim.py` `_islev_karari`'nda yalnız `imza_bilinmiyor` kararı (taslak, Ghidra imzası bilgisiz). Tablo bu noktada `evren_kur(…, imza_tablosu=…)` parametresiyle verilir (öntanım `None` = kapalı). Ghidra'nın bildiği imzanın önüne geçmez; projede tanımı olmayan ad (`kaynak_yok`) tablodan bildirim almaz.
- **Biçim:** `ghidra_combined_results.json` → `program_info.executable_format` (S8'de 7 ELF + 1 Mach-O, Ollama Mach-O); addan tahmin yok.

## 3. Ölçüm (K3)

- K3 = K2 + imza tablosu: K2 ile aynı evren girdileri (o çıktının `types.h` tip kümesi), yalnız `imza_tablosu=Arayici(biçim)`. Ölçüm aracı ve derleme bayrakları K2'ninkiyle aynı (`derlenebilirlik.dosyayi_olc`, `-include types.h -include <önsöz>`).
- **S0 (A-42 küçük sınama, debian/cat):** K3'te `imza_bilinmiyor` çağrı çifti 81'den azalır (envanterde tabloya düşen 58); geçen dosya ≥ 41 (K2); K2'de geçip K3'te düşen dosya 0. Tutmazsa S8 / Ollama koşulmaz.

## 4. Hipotezler

| | Tanım | Eşik / beklenti |
|---|---|---|
| **H1** | S8'de `imza_bilinmiyor` ÇAĞRI çifti K2 → K3 (yazılmayan, çağrılan; birim × ad) | eşik: en az %40 azalır. Ana oturumun TAHMİNİ ≈ %44. **Benim TAHMİNİM: tutar, %42–%47,5** (üst sınır envanterdeki ad kapsamı %47,5; düşüş tip kümesinde olmayan typedef'lerden gelir — ana adaylar `int32_t` (`__ctype_*_loc`), `uintmax_t`, `uid_t` / `gid_t`, `nl_item`, `nfds_t`, `clockid_t`, `mbstate_t` / `char32_t`, `jmp_buf`, `regex_t`, `va_list`). Bu çiftler K3'te `tip_eksik`e geçer ve ayrıca yazılır |
| **H2** | Geçen dosya K2 → K3, S8 ve Ollama | eşik yok. TAHMİN: S8 1 705 → 1 850–2 300; Ollama 1 106 → 1 106–1 160 |
| **H3** | Tablo bildirimlerinin doğurduğu yeni hata, sınıf sınıf (K3 − K2, `sinif_tam`); taslağın kendi tanımıyla çelişki (`void f(void)` taslak tanımı ↔ tablo bildirimi: "conflicting types") ayrı satır | TAHMİN: çelişki sınıfı (`yeniden_tanim` / `tip_celiskisi`) yalnız `import_thunks` birimlerinde, en çok her taslak birimi × tablo adı kadar; `cagri_tip` artar (çağrı noktasının argüman sayısı / tipi tablodan farklı: örtük bildirim bunu gizliyordu) |
| **H4** | SDK denetimi: `sdk` etiketli kayıtların hepsi geçer; ayrıca `sdk` kaydın adı SDK'da görünür, `belge` kaydınki görünmez | 39 / 39 |
| **H5** | Ghidra çapraz denetimi (hüküm 4): S8 ve Ollama dökümlerinde aynı adın Ghidra'ca bilinen imzası (başka ya da aynı ikilide) ↔ tablo: parametre sayısı, değişken argüman, dönüş `void` mi | açıklanamayan uyuşmazlık 0 |
| **H6** | Tablo kapalıyken (öntanım) üretilen önsöz bugünküyle bayt eşit | 9 / 9 çıktı (K2 önsöz kümesi özeti kalem 1'deki koşuyla aynı) |
| **H7** | Mutant (`mutation_specs_gk_kt.json`) | ≥ 8, hepsi ölür |

Ayrıca yazılacak (eşiksiz): hüküm 5'in çağrı noktası denetimi (değişken argümanlı olmayan her kayıt için S8 çağrı noktalarında argüman sayısı uyuşmayan çağrı oranı, ad başına; yüksek oran → şüpheli kayıt mı decompile hatası mı); `struct X;` yazılan bildirim sayısı; aile başına kapanan çift; tablo dışı kalan çiftler dört sınıfta: `kitaplık` (kitaplığa özel API), `emin değil` (kapsam ailelerinde ama imzası belgede yok ya da ad eşlemesi belirsiz: `__gmon_start__`, `_ITM_*`, `__fdelt_chk`, Darwin `…_DARWIN_EXTSN` simge türevleri), `kapsam dışı libc` (libc / işletim sistemi eki ama bu dilimin ailelerinde değil: `getopt_long`, `backtrace`, `__freading` …), `Ghidra adı` (`thunk_FUN_*`, `_INIT_0`, programın kendi adları). Sınıflama koşu kökündeki keşif betiğinde yapılır; ad listesi depoya girmez.

## 5. Ürün

Ürün davranışı değişmez: `imza_tablosu.py` ürünün hiçbir yerinden içe aktarılmaz; `bildirim.py`'de öntanım kapalı (H6).
