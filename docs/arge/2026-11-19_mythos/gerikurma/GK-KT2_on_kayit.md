# GK-KT2 ön kayıt — imza tablosunun ikinci dilimi: temel kitaplık işlevleri ve `__stack_chk_guard` satırları (ölçümden ÖNCE)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKKT2.md`; ilerleme `GK-KT2.md`. Bu dosya "sonra" kolunun ilk ölçümünden önce commit'lenir; tutmayan beklenti silinmez, eşik değişmez.

## 1. Ölçümden önce yapılan ve görülen (envanter; taban kodu `716ae688`)

- **Önce kolları** (`GKKT2/once`; taban ağacı `GKKT2/taban_716ae688`, `urun_onsoz_olc.py olc --s8-taban ANA/s8_taban_716ae688`; 08:17–08:19, yük 3,2 → 8,8): S8 K4 **1 914** / 7 127, K5 **2 826** / 7 127 (cat 46 / 57, sort 101 / 123, tree 31 / 68, sqlite3 105 / 118, htop 156 / 220, tmux 442 / 629, zstd 417 / 514, mac/tmux 616 / 1 097).
- **Envanter (a)** (`temel_kitaplik_olc.py envanter`, taban ağacından; `ozet/envanter_once.json`): S8'de içe aktarılan işlev adı 647. Bildirimin bugünkü kaynağı (ikili × ad): Ghidra imzası 730, `imza_bilinmiyor` 357, `kaynak_yok` 218, tablo 94 (+ tablo `tip_eksik` 15), Ghidra imzası `tip_eksik` 13. İçe aktarılan bir ada bağlı K4 hata satırı 6 948 (satır → ad bağı: hatanın satırında çağrı biçiminde geçen içe aktarılan ad).
- **K4'te ilk hatası "çağrıda argüman sayısı / tipi" (`cagri_tip`) olan dosya 3 291 (K5 2 225); bunun yalnız ≈ 180'inde (K5 ≈ 195) satırdaki çağrılan içe aktarılan bir kitaplık adı** (en çok `__stack_chk_fail` 59 / 154, `__fprintf_chk` 58 / 11); geri kalan ≈ 3 100'ünde (K5 2 030) programın kendi işlevleri. Ana oturumun "1 187" sayısı bu tabanda yeniden üretilmedi (başka kol / taban; F-1'in girdisi programın kendi işlevleridir).
- **Envanter (b):** tabloda olmayan ve imzası ISO C / POSIX / BSD kılavuzunda yazılı (betikteki katalog) ad 170; bunlara bağlı K4 hata satırı 1 003. **Ama bu adların S8'de HİÇBİRİ `imza_bilinmiyor` değil:** bildirimleri Ghidra'nın tip arşivinden (ELF'te ve Mach-O'da: `_free` → `void (1)`, `_memcpy` → `void * (3)`), çağrı çifti olan `kaynak_yok` yok (`ozet/kesif_kaynak_yok.json`). Bağlanma noktası (GK-KT; `bildirim._islev_karari`) tabloya yalnız `imza_bilinmiyor` taslakta sorduğu için **ikinci dilim S8'in önsözünü değiştirmez.** Bu adlara bağlı hata satırları çağrı yerinin hatasıdır (argüman sayısı / tipi, `sigaction` adı ↔ yapı etiketi …), bildirimin değil.
- **Tablonun etkili olduğu yer: Ghidra'nın tip arşivini uygulamadığı ikili.** Ollama (Mach-O; `ANA/ollama_ba_kapali`, K3 kolu, taban kodu; `ozet/kesif_ollama.json`): K3 evreninde `imza_bilinmiyor` çağrı çifti 1 472; yeni tablo adlarına düşen **806 (%54,8; 71 ad: `memcpy` 251, `strlen` 176, `bzero` 119, `memcmp` 38, `memmove` 37, `strcmp` 33 …)**.
- **Envanter (c)** (`__stack_chk_guard` satırları, K4 önce): ELF **1 245** hata (`arguman_fazlasi` 1 131: `__stack_chk_fail(…)`'e belgeli `void (void)`'den fazla argüman; `baska_cagrida_arite` 83: koruma değeri / adresi başka bir çağrının argümanı ve o çağrı hatalı; `bildirimsiz_cagri` 26; `veri_tipi` 5); **Mach-O 0** (mac/tmux'ta `PTR____stack_chk_guard_…` 456 yazım, hiçbir hata satırında değil). GK-VT3'ün 2 317'si bu tabanda yeniden üretilmedi (sayım tanımı ve taban farklı). `__stack_chk_fail`'e bağlı K4 hata satırı 1 230 (1 180 dosya), ilk hatası bu olan dosya K4 59 / K5 154; **bütün hataları `__stack_chk_fail` argüman fazlası olan dosya K4 45, K5 129** (`ozet/kesif_guard_tek.json`: çağrı metni düzeltilirse geçecek dosyanın üst sınırı).
- **SDK yoklaması** (`ozet/sdk_yokla.py`, ön kayıttan önce, 191 yeni kayıt): yeniden bildirim hatası 0; etiket ↔ görünürlük tutarsızlığı 0. Eski 74 kaydın görünürlüğü genişletilmiş başlık kümesinde değişmedi.

## 2. Tablo (dondurulan tanım)

- 191 yeni kayıt, beş yeni aile (`KT2_AILELERI`), hepsi `sdk`, hiçbiri dönmez (`DONMEYEN_ADLAR` 12 ad, değişmez): (f) `iso_string` 30 (ISO C §7.24 + POSIX `strdup`, `strndup`, `strnlen`, `stpcpy`, `strtok_r`, `strsignal`, `strcasecmp`, `strncasecmp`), (g) `iso_stdlib` 36 (§7.22 + POSIX `setenv`, `unsetenv`, `mkstemp`, `mkdtemp`, `realpath`, `posix_memalign`), (h) `iso_stdio` 51 (§7.21 + POSIX `fileno`, `fdopen`, `popen`, `pclose`, `getline`, `getdelim`, `fseeko`, `ftello`, `flockfile`, `funlockfile`, `getc_unlocked`, `putc_unlocked`), (i) `posix_sistem` 72 (unistd, fcntl, sys/stat, sys/wait, signal, time, sys/time, dirent), (j) `bsd_bellek` 2 (`bzero`, `strsep`). Değişken argümanlı: `fprintf`, `fscanf`, `printf`, `scanf`, `snprintf`, `sprintf`, `sscanf`, `open`, `fcntl`.
- **Girmeyenler ve nedeni:** `signal` (işlev işaretçisi döndüren bildirim kayıt biçimiyle yazılamaz; S8'de 40 hata satırı), `ioctl` (POSIX `int` ↔ BSD / glibc `unsigned long` istek), `strerror_r` (POSIX `int` ↔ GNU `char *`), `usleep` (POSIX.1-2008'de kaldırıldı), GNU `fputs_unlocked` / `fwrite_unlocked` (belge yalnız glibc kılavuzu), soket / `pthread_*` / `exec[l]p` / `tcgetattr` / `uname` / `mmap` … (S8'de toplam ≈ 75 satır; bu dilimin ailelerinde değil, sonraki dilim). ctype (`isalnum` …) girmedi: macOS SDK'da satır içi tanım, yeniden bildirim sınaması C'de "static ↔ non-static" hatası verir; S8'de içe aktarılan ctype adı hata taşımıyor.
- **T1 hedef kuralı:** "en az 60 yeni ad ya da hata satırlarının %90'ı (hangisi önce)": 60 ad ölçütü önce geldi; dondurulan küme 191 ad (S8'de geçen 141; 50'si S8'de yok, bir kısmı Ollama'da). S8'deki belgeli tablo dışı adlara bağlı 1 003 satırın 887'si (%88,4; 136 ad) yeni kayıtların adlarına bağlı.
- Bağlanma noktası, `bildirim.py`, ölçüm kolları DEĞİŞMEZ.

## 3. Hipotezler

| | Tanım | Eşik / beklenti |
|---|---|---|
| **T1** | eklenen ad ve kapsadığı hata satırı payı | 191 ad; S8 887 / 1 003 (%88,4); Ollama 806 / 1 472 `imza_bilinmiyor` çifti (%54,8) |
| **T2** | S8 derlenen dosya, K4 ve K5, önce → sonra | **K4 1 914 → 1 914, K5 2 826 → 2 826; yeni geçen 0, düşen 0; önsöz sha'sı değişen birim 0** (yapı gereği: yeni adların hiçbiri S8'de `imza_bilinmiyor` değil). Ek kol (eşiksiz): Ollama K3 önce (koşuyor) → sonra: `imza_bilinmiyor` çifti 1 472 → ≤ 700; geçen dosya TAHMİN +0 … +60; düşen 0 |
| **T3** | ilk hata sınıfı `cagri_tip` | S8 K4 3 291 → 3 291, K5 2 225 → 2 225 (değişmez). Ollama: artar (TAHMİN +50 … +300): bildirimsiz çağrının yerine çağrı yerinin gerçek argüman uyuşmazlığı görünür (hüküm 3) |
| **T4** | düşen dosyaların sınıfı | düşen 0 beklenir (`imza_bilinmiyor` adı çağıran dosya önce de bildirimsiz çağrı hatası veriyordu); düşen olursa hepsi "yanlış çağrıyı derleyici yakaladı", başka sınıf 0 |
| **T5** | `sdk` doğrulaması | 191 / 191 geçer (test `tests/test_gk_kt2_temel_kitaplik.py`; eski takımın SDK sınamaları genişletilmiş başlık kümesiyle de geçer) |
| **T6** | K2 örnekleminde tablodan kaynaklanan `fark_var` | 0. S8'de yeni geçen dosya beklenmediği için örneklem boş olabilir; K2'nin tabloyu okuduğu tek yer dönmez kayıtlar (`oykun._belgeli_yazmaclar`, `DONMEYEN_ADLAR`) ve bu dilim dönmez kayıt eklemez |
| **T7** | ürünün kendi çıktısı (bayrak `onsoz`; `birim.yaz` tabanın APFS klonunda Ghidra'sız) = ölçüm kolu K4 | S8 1 914 = 1 914, dosya dosya fark 0, önsöz bayt farkı 0 |
| **T8** | bayrak kapalı bayt eşit | tablo ürün yolunda yalnız `analysis.geri_kurma=onsoz` ve `analysis.imza_tablosu_ghidra` (öntanım kapalı) arkasında: bayrak kapalı çıktı değişmez (kod yolu + S8 önsöz kümesi önce = sonra) |
| **T9** | mutasyon | `mutation_specs_gk_kt2.json` ≥ 12 mutant, hepsi ölür; `mutation_specs_gk_kt.json` (GK-M1'in bildirdiği bayat `find` onarılarak) hepsi ölür |
| **T10** | `__stack_chk_guard` sınıf tablosu | §1'deki sayım; çare yazılmadığı için sonra kolunda ELF 1 245 / Mach-O 0 değişmez |

Ayrıca yazılacak (eşiksiz): Ghidra çaprazı (yeni kayıtların parametre sayısı ve `void` dönüşü ↔ S8 dökümlerinde Ghidra'nın tip arşivinden gelen imza; açıklanamayan uyuşmazlık 0 beklenir); tablo adlarının çağrı yerlerinde arite sınıfları (uyumlu / eksik / fazla / değişken argümanlıda sabitten az), bildirimin kaynağına göre (F-1'in girdisi).

## 4. Ürün

Bayrak kapalı ürün davranışı değişmez (T8). Bayrak `onsoz` açık ürün aynı tabloyu `birim.evren_kur` → `imza_tablosu.Arayici` üstünden görür (T7).
