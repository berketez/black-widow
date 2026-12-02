# GK-VT3 — ön kayıt (ölçümden ÖNCE; 2026-12-02)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT3.md`. Bu belgedeki kural, tablo kayıtları ve beklentiler ölçümden sonra değişmez; tutmayan beklenti silinmez.

## 0. Ön kayıttan önce yapılan tek şey: sayım (hüküm 1; kod değiştirilmeden)

Araç `scripts/arge/gerikurma/veri_tablosu_olc.py sayim`; girdi bugünkü S8 tabanı `ANA/s8_taban_9f346e41` (main `9f346e41`'in ürünü, GK-MÖ1 dahil; bayrak kapalı). Önsöz: bugünkü main'in K4 evreni (`types.h` tip kümesi + işlev imza tablosu + veri dökümü). Çıktı `GKVT3/ozet/sayim_taban9f.json` (adsız özet) ve `sayim_taban9f_ayrinti.json` (koşu kökünde, commit'lenmez).

**İçe aktarılan veri simgesi** = `symbols.json`'da `U` türü + Ghidra işlev listesinde yok + veri dökümünde `EXTERNAL` blokta başvurusu olan kayıt. S8'de: cat 6, sort 8, tree 4, sqlite3 5, htop 10, Debian tmux 7, zstd 4, mac/tmux 9 (toplam 53 çıktı × ad).

**Yazımlar ve anlamları** (koddaki belirteç → simge):

| Yazım | Örnek | Anlam | S8 başvuru | birim |
|---|---|---|---|---|
| `dogrudan` (yazım = simge) | ELF `stderr`, `&optind` | nesnenin kendisi (değer; `&AD` nesnenin adresi) | 1 348 | 1 141 |
| `onek` (`_` + simge; ELF) | `_stderr`, `_optarg` | nesnenin kendisi (Ghidra'nın örtüşme / erişim öneki; GK-VT2 `ESLESME_ONEK`, GK-H0 "vi diğer") | 8 602 | 1 709 |
| `c_adi` (Mach-O; simgeden baştaki `_` atılmış) | — | nesnenin kendisi | 0 | 0 |
| `yuva` (`PTR_<simge>_<adres>`) | `PTR_stderr_0011ff98`, `PTR____stderrp_1000f0a78` | GOT / `__got` yuvası: programın kendi verisi; değeri simgenin ADRESİ | 483 | 229 |

Kanıt: `_stderr` çağrıda `FILE *` argümanı yerinde (`__fprintf_chk(_stderr,1,…)`), dökümde `stderr` kaydının erişimi okuma 8 bayt; `&stderr` / `&optind` adres alma (yerel işaretçiye atanıyor). Mach-O'da (mac/tmux) bu adlar kodda yalnız yuva yazımıyla geçiyor (`PTR____stderrp_…`).

**Ad başına (tablo adayları; başvuru / birim):**

| C adı | çıktı | `dogrudan` | `onek` | `yuva` | bugünkü K4 bildirimi (birim) |
|---|---|---|---|---|---|
| `stderr` | 7 | 25 / 12 (17 adres alma) | 4 371 / 443 | — | `extern undefined8 AD;` (kural 4, `dokum_erisim`) 455 |
| `stdout` | 7 | — | 233 / 43 | — | `undefined8` (4) 43 |
| `stdin` | 5 | — | 21 / 14 | — | `undefined8` (4) 14 |
| `optarg` | 2 | 2 / 1 | 39 / 2 | — | `undefined8` (4) 3 |
| `optind` | 3 | 2 / 1 (1 adres alma) | 24 / 3 | — | `undefined4` (4) 2; yazılmadı (kural 7) 2 |
| `environ` | 2 | — | 5 / 3 | 4 / 3 | `onek` `undefined8` (4) 3; `yuva` `undefined *` (2) 3 |
| `program_invocation_name` | 2 | — | 2 / 2 | — | `undefined8` (4) 2 |
| `program_invocation_short_name` | 3 | — | 5 / 5 | — | `undefined8` (4) 5 |
| `__stderrp` (Mach-O) | 1 | — | — | 12 / 5 | `undefined *` (2) 5 |
| `__stdoutp` (Mach-O) | 1 | — | — | 3 / 2 | `undefined *` (2) 2 |
| `__mb_cur_max` (Mach-O) | 1 | — | — | 1 / 1 | `undefined *` (2) 1 |
| `__stack_chk_guard` | 8 | 1 319 / 1 127 (1 308 adres alma) | 3 539 / 1 136 | 456 / 213 | `undefined8` (4) 1 935; `undefined1 AD[]` (6) 328; yuva `undefined *` 213 |
| tablo dışı (ncurses / readline / Mach adları; 11 çıktı × ad) | | — | 363 / 58 | 7 / 5 | `undefined4` / `undefined8` (4) 58; yuva 5 |

K4'te bu adlara bağlı hata ve K5'te bu adlara yazılan dönüşüm sayısı "önce" ölçümünden (aynı main kodu, aynı kök) çıkar ve ilerleme dosyasına yazılır (bu ön kayıttan sonra; sayı beklentiyi değiştirmez).

**GK-VT2'nin `_` öneki kuralıyla ilişkisi:** GK-VT2 `_AD`'yi dökümde `AD`'ye eşliyor (`ESLESME_ONEK`), kayıt `tanimsiz` + tek erişim genişliği N ise `extern undefinedN _AD;` (kural 4) yazıyor: genişlik doğru, tip tamsayı. Bu paket aynı eşlemeyi (`_` + içe aktarılan simge) kullanır, tipi tablodan alır; ad (`_stderr`) değişmez. **Ad bağlama bu paketin işi değil** (GK-KT kuralı: "bildirim koddaki adla yazılır; simgeye bağlama GK-H'nin"): `extern FILE *_stderr;` derlenir, nesnede `_stderr` simgesine başvurur.

## 1. Tablo (olgu tablosu; GK-KT kuralları)

Yer: `imza_tablosu.py`'de işlev kayıtlarından ayrı kayıt türü `VeriKaydi` (`ad`, `tip`, `aile`, `kaynak`, `dogrulama`), `VERI_TABLOSU`, `TABLOYA_GIRMEYEN_VERI` (ad → neden), `Arayici.veri(yazim, simge, bilinen_tipler)`. Tablo C adıyla anahtarlı; Mach-O'da simgenin baştaki tek `_`'si atılır (`c_adi`; `___stderrp` → `__stderrp`).

| C adı | tip | kaynak | doğrulama |
|---|---|---|---|
| `stdin`, `stdout`, `stderr` | `FILE *` | ISO/IEC 9899:2011 §7.21.1 (`FILE *` tipli ifadeler); glibc kılavuzu §12.2 Standard Streams (`FILE * stdin` … değişken) | `belge` (SDK'da makro: `__stdinp` …) |
| `__stdinp`, `__stdoutp`, `__stderrp` | `FILE *` | Apple Libc / macOS SDK `_stdio.h` | `sdk` |
| `optarg` | `char *` | POSIX.1-2017 getopt; macOS SDK `unistd.h` | `sdk` |
| `optind`, `opterr`, `optopt` | `int` | POSIX.1-2017 getopt; macOS SDK `unistd.h` | `sdk` |
| `environ` | `char **` | POSIX.1-2017 XSH exec (`extern char **environ;`) | `belge` (SDK C başlıklarında bildirilmiyor) |
| `program_invocation_name`, `program_invocation_short_name` | `char *` | glibc kılavuzu §2.3 Error Messages | `belge` |
| `__mb_cur_max` | `int` | Apple Libc / macOS SDK `_stdlib.h` | `sdk` |

**Girmeyenler (tipinden emin olunmayan ya da kapsam dışı; listelenir):** `__stack_chk_guard` (tipi yayımlanmış bir başlıkta / standartta yok: glibc'de iç başlık, macOS SDK'da bildirilmiyor; bugünkü `undefined8` genişliği zaten doğru), `errno` (makro; gerçek simge işlev: `__errno_location` / `__error`, işlev tablosunda), `_DefaultRuneLocale` (tipi `_RuneLocale` kip tip kümesinde yok), `timezone` (POSIX'te `long` veri, macOS'ta işlev: biçime göre ayrım bu dilimde yok), `tzname`, `sys_errlist`, `sys_nerr`, `sys_signame` (dizi tipli ya da kaldırılmış; eksik boyutlu dizi bu dilimde yok), `h_errno` (makro), `__progname` (belge yok), ncurses / readline / Mach adları (kitaplığa özel API; GK-KT'deki gibi kapsam dışı).

## 2. Kural (tam metin)

1. Kural yalnız `ust_veri` kaynaklı veri adlarında (önsözün `_veri_adi_mi` dalı: `symbols.json`'daki ad ya da `_` + o ad) çalışır; Ghidra'nın adresli adları (`DAT_` / `PTR_` / `s_` …) kural dışıdır.
2. Yazım bir **içe aktarılan** simgeye eşlenmeli: simge `symbols.json`'da `U` türünde, `U` dışı türde (programın kendi tanımı) aynı ad yok, yazımın kendisi programın tanımlı simgesi değil. Eşleme: yazım = simge; ya da yazım = `_` + simge (ELF örtüşme öneki); ya da (Mach-O) yazım = simge[1:] (C adı). Mach-O'da `_` + ham simge yazımı kural dışıdır (gözlenmedi).
3. Simgenin C adı tabloda varsa ve tablodaki tipin andığı adlar kipin tip kümesinde ise bildirim `extern <tip> <yazım>;`, kaynak `imza_tablosu`; birimdeki kullanım biçimi (değer / adres / dizinleme) satırı değiştirmez. Tip adı kümede yoksa bildirim bugünkü kurala düşer (sayılır: `tip_eksik`).
4. `PTR_<simge>_<adres>` (yuva) yazımı kural dışıdır: programın kendi verisi, bugünkü kural aynen (hüküm 3: "uydurma yok").
5. Tablo kapalıyken (`imza_tablosu=None` ya da çağıranın aracı veri arayüzü taşımıyorsa) önsöz bugünküyle bayt eşittir. Kural veri dökümünden bağımsızdır: K3 (döküm yok) ve K4'te aynı satır.

## 3. Ölçüm ve kollar

- **Kökler:** (a) bayrak kapalı taban `ANA/s8_taban_9f346e41` (bugünkü ürün, GK-MÖ1 dahil); (b) `GKAS2/s8_E` ve (c) `GKAS2/s8_EV2` (imza işleme açık; GK-AS2 ürünü, GK-MÖ1'den ÖNCE). Gönderimdeki "taban 1 807 / EV2 3 021 (K4), 2 765 / 3 795 (K5), 22 137 dönüşüm" sayıları `s8_taban_82595172` ve GK-DÖ1 / ana oturum ölçümleridir; ben "önce"yi aynı köklerde bugünkü main'in koduyla (`b8513c67`, `GKVT3/once_kod` dondurulmuş kopyası) yeniden ölçerim, "sonra"yı bu paketin koduyla. Kıyas aynı kök, aynı araç (`urun_onsoz_olc.py olc --kol K4 / K5`), `--is 2`.
- A-42: önce `debian/cat` + `debian/tree` (küçük sınama), tutarsa 8 çıktı.

## 4. Beklentiler

| No | Ölçüt | Beklenti |
|---|---|---|
| V1 | K4 geçen dosya önce → sonra (taban; E; EV2) | artar; TAHMİN tabanda +80 … +300 (`_stderr` ailesi tek hatası olan birimler); düşen **0** |
| V2 | K5 geçen dosya önce → sonra | düşmez; TAHMİN 0 … +30 (dönüşümle zaten geçiyorlardı); düşen **0** |
| V3 | K5'te yazılan dönüşüm önce → sonra | azalır; "veri simgesinin değeri" sınıfında tablo adlarına yazılan dönüşüm büyük ölçüde (≥ %80) kalkar; TAHMİN toplam −2 000 … −5 000 |
| V4 | K2 `hükümsüz` payı, dönüşümü kalkan işlevlerin örnekleminde önce → sonra | **azalmaz** (TAHMİN aynı ± 5 puan): "içe aktarılan ad eşlenemedi" nedeni adın kendisi (`_stderr` simgesi), tip değil; bu paket adı değiştirmez. Azalırsa bulgu, azalmazsa nedeni K2 motorunda / ad bağlamada yazılır |
| V5 | yeni `fark_var` | 0 |
| V6 | `sdk` kayıtlarının SDK sınaması (başlıklardan sonra yeniden bildirim `clang -fsyntax-only` hatasız; uyumsuz tip yakalanır) | hepsi geçer |
| V7 | belirlenimcilik (iki üretimde önsöz kümesi özeti) | eşit |
| V8 | yeni mutant ≥ 10, hepsi ölür; GK-KT / GK-VT2 / GK-C3 tanımları yine ölür | evet |
