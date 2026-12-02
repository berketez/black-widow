# GK-TK — `code` tipinin onarımı (`types.h` ve GK-0 önsözü) + "ölü kod" yorumunun yoklaması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki), `ORTAK_D0.md`.
- Dal: `worktree-agent-a907545285874747a`; taban: `82595172`'den `git merge --ff-only dd2dda14` (HEAD `dd2dda14`, 08:09). `import karadul` worktree'yi gösteriyor (`…/agent-a907545285874747a/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK/` (özet `ozet/`).
- Girdiler (salt okunur): S8 ürün tabanı `ANA/s8_taban_82595172/` (main `82595172`; 08:02'de başladı); K2 çiftleri için `ANA/s8_taban_534e252b/` + `GKD/ana_dogrulama_gkd3/` + `GKD/gke2_aday/` (GK-E2'nin girdileri); GK-A kapısının tabanı `ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json` (değiştirilmez).
- Başlangıç 08:09; `uptime` 08:12 yük 5,41 / 5,82 / 5,76; disk kullanılan 672,4 GB, boş 293,8 GB.
- Sert son: 2026-12-02 10:30.
- A-46: yalnız P-code yorumlama; hiçbir hedef ikili işlemcide çalıştırılmaz. K2 damga yazmaz (A-47).

## Kalemler

### Sıra 1 — sayım (hüküm 1) ve Ghidra'nın tanımı (08:16–08:20; kod değişmedi)

- Araç `scripts/arge/gerikurma/code_tipi_olc.py say` (yeni; yorum / dizgi dışı belirteç sınıflaması). Girdi `ANA/s8_taban_82595172` (`BITTI` 08:16:21). Özet `GKTK/ozet/say_s8_82595172.json`.
- `code` taşıyan dosya **412 / 7 127**; geçişler: `(code *)` dönüşümü 807 (247 dosya), `(code **)` dönüşümü 490 (224), `code *` bildirimi 228 (170), **çıplak `code` 1 geçiş / 1 dosya** (debian/sort `FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`; Ghidra `code`'u 1 baytlık değer gibi karşılaştırıyor). `code **` bildirimi, çıplak değişken / alan / parametre / dönüş tipi / `sizeof(code)`: 0. Ham `grep -w code` 2 645 eşleşme veriyor; farkı yorumlardaki İngilizce "code" sözcüğü (sınıflayıcı her yorum dışı belirteci tam bir kez sayar).
- Ghidra'nın tanımı (kaynaktan; ağa çıkılmadı): `ghidra_12.1.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/ghidra_arch.cc:345` `types->setCoreType("code",1,TYPE_CODE,false);` (aynısı `sleigh_arch.cc:233`); `type.hh:87` `TYPE_CODE = 11, ///< Data is actual executable code`; `type.hh:758–761` `TypeCode`: "Datatype object representing executable code. Sometimes, this holds the "function" being pointed to by a function pointer"; `type.cc:4109–4110` "core "code" Datatype … has no prototype attached to it and is appropriate for anonymous function pointers". → `code` işlevin kendisidir (boyut 1), işlev işaretçisi `code *`.
- Keşif (ölçüm değil; yapay dosya `GKTK/ozet/kesif/t.c`): yeni tipte `code *p; p = FUN_1;` (dönüşümsüz işlev ataması) clang 21'de `-Wincompatible-function-pointer-types` **hatası** (öntanımlı hata, `-w` ile de); eski tipte aynı satır yalnız uyarıydı. `(*(code *)x)(1, 2)` iki tipte de "too many arguments" hatası (`(void)` prototipi).

### Sıra 2 — ön kayıt (commit `b09a5b19`, ölçümden ve kod değişikliğinden önce)

`GK-TK_on_kayit.md`: sayım, Ghidra'nın tanımı, yöntem, T1–T6, durma koşulları.

### Sıra 3 — ürün satırı (commit `2e9b8150`)

- `karadul/reconstruction/c_project_builder.py` `GHIDRA_TYPEDEF_LINES`: `typedef void    (*code)(void);` → `typedef void    code(void);` + üstte dayanak yorumu (Python yorumu; üretilen başlıkta yalnız o satır değişir).
- `tests/test_gk_b_types_h.py` +2 test: `test_code_satiri_islev_tipi` (satır biçimi, `(*code)` yok), `test_uretilen_types_h_code_islev_tipi_derleyiciyle` (kurucunun ürettiği `types.h` ile `_Static_assert(__builtin_types_compatible_p(code *, void (*)(void)))` ve `code` işaretçi değil; Ghidra'nın üç yazımı — `(**(code **)(p + 0x98))()`, `(*(code *)adres)()`, yapı alanı `code *` — derlenir; sağlama: aynı dosya eski satırla en az 2 hata). `code` satırını sabitleyen başka test yoktu (`grep`: `test_gk_c2_tip_kumesi.py` satırı yalnız tip kümesinde arıyor, yeni satırla da geçti).

### Sıra 4 — GK-0 önsözü satırı (commit `85c4bb46`) ve yan bulgu

- `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` `ONSOZ_METNI`: `typedef void (*code)(void);` → `typedef void code(void);`; iki metin bayt bayt aynı (`test_gk_derlenebilirlik.py::…ONSOZ_METNI == …` ve yeni test). +2 test (`test_gk0_onsozu_code_islev_tipi_ve_iki_arac_ayni`, `test_gk0_onsozu_code_derleyiciyle`).
- **Yan bulgu (kırmızı test):** `scripts/arge/gerikurma/onsoz_olc.py` `onsoz_kipi_tipleri()` önsözün typedef adlarını "`(*ad)` ya da son tanımlayıcı" kuralıyla çıkarıyor; `typedef void code(void);`'da son tanımlayıcı `void` → küme `code`'u kaybediyor, `void` kazanıyor. Sonuç: `tests/test_gk_c_bildirim.py::test_onsoz_kipi_tipleri` kırmızı; GK-C'nin önsöz kipinde (K1 kolu, `k1_olc` / `imza_isle_yokla`'nın birim önsözleri) `code` taşıyan imzalar `tip_eksik` sayılır. `onsoz_olc.py` bu paketin dosyası değil (ORTAK_D1 §9: kimse değiştirmez) → **yama** `docs/arge/2026-11-23_dalga1/yamalar/GKTK__onsoz_olc.py.patch` (işlev tipi typedef'inde ad parametre listesinden önceki tanımlayıcı; `git apply --check` temiz; geçici uygulanınca `test_gk_c_bildirim.py` 36 / 36; dosya geri alındı). Bu yama main'e alınmadan önsöz satırı main'e girerse K1 kolu ölçümleri `code`'u bilinmeyen tip sayar. Bu paketin K2 ölçümü etkilenmez (birim önsözleri GKD'den hazır okunur, yeniden üretilmez; ürün kipi K2 kolu tip kümesini `types.h`'den alır).

### Sıra 5 — `cat` küçük sınaması ve S8 derlenebilirliği (T1, T2)

- **Sabit ürün ağacı** `~/karadul_olcum/urun-2e9b8150` (`git worktree add --detach`, altı çalışma verisi bağı; ana oturum siler). `cat` Ghidra kuyruğundan (`GKTK S8:debian/coreutils/cat`, 08:23:3x–08:24:18; 40,4 sn, yük altında: başta 5,5 / 4,5 / 5,1), kendi önbellek dizini.
- **Küçük sınama tuttu** (`GKTK/ozet/cat_agac_kiyas.json`): `out/` 144 / 144 dosya, ortak `.c` / `.h` 127, bayt eşit 126; tek farklı kaynak dosyası `src/include/types.h`, tek satır (72: `typedef void    (*code)(void);` → `typedef void    code(void);`). Öbür farklar kaynak ağacı dışı ya da yol: `src/compile_commands.json` (mutlak `directory`), `README.md` / `report.html` (zaman, süre), `report.json` (63 alan: zaman / süre alanları + 6 yol alanı — ürün ağacının yolu `urun-82595172` → `urun-2e9b8150`).
- **Yeniden oynatma (Ghidra'sız, GK-B'nin yöntemi; `code_tipi_olc.py oynat`):** taban ürün koduyla (`urun-82595172`) 8 / 8 çıktıda yeniden oynatılan `types.h` tabanınkiyle **bayt eşit** (`ozet/oynat_once.json`); bu dalın koduyla 8 / 8 çıktıda **yalnız satır 72** farklı (`ozet/oynat_sonra.json`); cat'te yeniden oynatılan başlık Ghidra koşusunun başlığıyla aynı (sha256 `1f9037c94d4d5bca…`). "Sonra" kolu: taban `out/src`'nin APFS klonu (`cp -c`) + yeniden oynatılan `types.h` (8 çıktı; klon 66 MB).
- **Ölçüm** (`urun_onsoz_olc.koku_olc`, kol K2, `--is 4`; önce 08:21:05–08:22:05, sonra 08:25:26–08:26:36; yük altında 5–6): `ozet/kiyas_s8.json`.

| Çıktı | `.c` | geçen önce → sonra | düşen | yeni geçen | hata K önce → sonra | işlev işaretçisi tanısı önce → sonra (dosya) |
|---|---|---|---|---|---|---|
| debian/cat | 109 | 41 → 41 | 0 | 0 | 509 → 509 | 0 → 0 |
| debian/sort | 247 | 93 → 93 | 0 | 0 | 2 016 → 2 022 | 0 → 5 (5) |
| debian/tree | 120 | 19 → 19 | 0 | 0 | 1 242 → 1 242 | 0 → 0 |
| debian/sqlite3 | 434 | 80 → 80 | 0 | 0 | 4 437 → 4 446 | 0 → 9 (9) |
| debian/htop | 613 | 142 → **140** | 2 | 0 | 4 144 → 4 232 | 0 → 88 (17) |
| debian/tmux | 1 925 | 418 → **415** | 3 | 0 | 13 005 → 13 066 | 0 → 61 (41) |
| debian/zstd | 1 089 | 350 → 350 | 0 | 0 | 12 092 → 12 131 | 0 → 39 (17) |
| mac/tmux | 2 590 | 562 → **560** | 2 | 0 | 12 925 → 12 993 | 0 → 68 (46) |
| **S8** | 7 127 | **1 705 → 1 698** | **7** | **0** | 50 370 → 50 641 | **0 → 270 (135 dosya)** |

- "Önce" sayıları GK-C2'nin K2 sayılarıyla çıktı çıktı aynı (1 705; aynı ürün davranışı).
- Hata farkının tamamı açıklandı (dosya dosya): 136 dosyada hata sayısı arttı, azalan 0; 135'inde artış = yeni işlev işaretçisi tanısı sayısı; kalan 1 dosya çıplak `code`'lu sort dosyası (+1; "önce" de geçmiyordu: 768 hata).
- **Düşen 7 dosyanın hepsi tek nedenden: `-Wincompatible-function-pointer-types`** (clang'ın öntanımlı hatası):
  - htop `Action_setBindings.c` (59 tanı), `Platform_setBindings.c` (5): `*(code **)(ctx + 0x60) = FUN_00113420;` — işlev adresi `code *` yuvasına dönüşümsüz yazılıyor (yöntem / tuş tablosu kurulumu).
  - debian/tmux `FUN_0016eea0.c` (2), mac/tmux `FUN_1000582e4.c` (2): aynı kalıp, atama.
  - debian/tmux `FUN_0014b5a0.c`, `FUN_001a8690.c`, mac/tmux `FUN_1000948f4.c` (1'er): `code *` değer, imzası bilinen işlev işaretçisi parametresine geçiriliyor (ya da tersi).
  - Eski tipte bu satırlar `void (**)(void)` ↔ işlev işaretçisi olduğu için yalnız `-Wincompatible-pointer-types` uyarısıydı (hata sayılmıyordu): dosya derleniyordu ama yanlış tiple.
- **T1:** çıplak `code` taşıyan dosya 1 (sort `FUN_00104020.c`); "önce"de geçmiyordu → düşen sayısına katkısı 0 (+1 hata). **Tuttu.**
- **T2:** düşen 7 ≤ 20 ve 7'sinin de nedeni yeni tipten (b); başka nedenle düşen 0; yeni geçen 0 (TAHMİN 0–5 içinde); işlev işaretçisi tanısı önce 0 (TAHMİN 0–50 içinde), sonra 270 (TAHMİN 20–400 içinde). **Tuttu.**

### Sıra 6 — K2 (davranış; T3, T4) ve K1 kaydı (08:29–08:33)

- **Örneklem:** GK-E2'nin Ölçüm 2'si (`k2_aday_olc.orneklem`, tohum 20261130, `gecmedi`, `--n 100`; 200 çift). `code` belirteci (yorum / dizgi dışı) `.c` dosyasında ya da GKD birim önsözünde: **7 çift / 7 birim** (hepsinde `.c`'de; birim önsözlerinde 0). Ön kayıttaki TAHMİN 10–40 **tutmadı** (7).
- **Derleme** (`code_tipi_olc.py k2_derle`; `cift_kumesi.derle`, korumalı düzen, yazma yalnız `GKTK/k2/`; `ozet/k2_derle.json`): "önce" = GKD'nin `gk0_onsoz.h`'si (4 / 4 çıktıda eski metinle bayt eşit) → 7 / 7 derlendi ve **7 / 7 GK-E2'nin `GKD/gke2_aday/` nesnesiyle bayt eşit** (yöntemin sağlaması). "Sonra" = yeni önsöz → **5 / 7 derlendi**; derlenmeyen 2: mac/tmux `FUN_1000582e4`, htop `Action_setBindings` (S8'de düşen dosyalar; `-Wincompatible-function-pointer-types`: `code *` ↔ `void (long)` / `uint64_t (void)` ataması).
- **Öykünme** (`k2_olc`; Ghidra kuyruğundan `GKTK k2:code_ciftleri`, 08:29:26–08:31:17, yük altında 8,1 → 10,9; `ozet/k2_olc.json`; yalnız P-code yorumlama, hiçbir ikili ya da nesne işlemcide çalıştırılmadı; K2 damga yazmadı):

| Çift | önce | sonra | ayrıntı (sonra) |
|---|---|---|---|
| sqlite3 `FUN_0010c720` | `fark_var` (a) | **`fark_var_arayuz` (b)** | kuyruk hedefi artık özgünle aynı (`0x301800b8`); fark argüman yazmaçlarında: `x0`, `x2` |
| sqlite3 `FUN_0010c6a0` | `fark_var` (a; aday boş sayfa tuzağı) | **`fark_var_arayuz` (b)** | `x0`, `x2` |
| sqlite3 `FUN_0010c5a0` | `fark_var` (a) | **`fark_var_arayuz` (b)** | `x0`, `x4` |
| debian/tmux `FUN_0016fdc0` | `fark_var` (a) | **`fark_var_arayuz` (b)** | `x1` |
| htop `FUN_00120060` | `fark_yok` | `fark_yok` | değişmedi |
| mac/tmux `FUN_1000582e4` | `fark_var_arayuz` | `hükümsüz` | aday nesnesi yok (yeni derleme hatası) |
| htop `Action_setBindings` | `fark_var_arayuz` | `hükümsüz` | aday nesnesi yok (yeni derleme hatası) |

- **İnceleme (sqlite3 `FUN_0010c720`, nesne dökümü):** özgün `ldr x0,[x0,#0x20]; ldr x2,[x0,#0x98]; mov x16,x2; br x16`; aday önce `ldr x8,[x0,#0x20]; ldr x8,[x8,#0x98]; ldr x16,[x8]; br x16` (bir kat fazla okuma), sonra `ldr x8,[x0,#0x20]; ldr x16,[x8,#0x98]; br x16` (okuma zinciri özgünle aynı). Kalan fark: özgün yöntem tablosundaki işleve `x0 = *(buf+0x20)` (nesne) geçiriyor; Ghidra çıktısı `(**(code **)(*(long *)(buf + 0x20) + 0x98))();` argümansız ("Treating indirect jump as call"), aday `x0`'ı değiştirmiyor. Bu, decompile çıktısının argüman kaybıdır (GK-E2'nin "ilk argüman da aktarılmıyor" notu): `code` tipinin onarımı kapsamaz; K2 bunu arayüz farkı olarak ayırıyor (çağrılanın argümanı kullanıp kullanmadığını bilmiyor). G-3'ün (arayüzün özgün ikiliden çıkarılması) alanı.
- **T3:** dört çiftte kesin `fark_var` **4 → 0** (gönderimin beklentisi "fark_var kalkar": kalktı); ön kayıttaki eşik "`fark_yok` ya da K1 `geçti`, 4 / 4" **TUTMADI: 0 / 4** — dördü de `fark_var_arayuz` (kanal b, argüman yazmacı). Eşik değiştirilmedi.
- **T4:** `code` taşıyan öbür 3 çiftte yeni `fark_var` **0** (DUR koşulu oluşmadı); hüküm değişimi 2 çiftte `fark_var_arayuz` → `hükümsüz` (yeni derleme hatası; ön kayıtta öngörülen yol). **Tuttu.**
- **K1 (hüküm 6, yalnız kayıt; `code_tipi_olc.py k1_dort`, `ozet/k1_dort.json`):** dört işlev yeni önsöz + GKD birim önsözüyle beş profilde derlendi, `bayt_es_bagli`: **0 / 4 `geçti`** (beş profilin hepsinde "boyut farklı"; örnek `FUN_0010c720`: özgün 5 komut, K2 profilindeki aday 4 — özgünün `mov x16,x2`'si yok, nesne yazmacı farklı).

### Sıra 7 — GK-A kapısı (T5; 08:30:12–08:51:20, yük altında 8,7 → 19,2)

- Ölçüm: GK-A'nın kendi aracı (`scripts/measurement/gk_derlenebilirlik.py`, yeni önsözle; dondurulmuş kopya `ozet/kapi/arac/`, sha256 `27f56f8ff817…` = commit `85c4bb46`'daki dosya), kapının tabanının önsöz kipi girdileriyle: `s8_taban_534e252b` 8 çıktı + `ollama_ba_kapali` (13 159 dosya); önsöz kipi ana + hedef üçlüsü (sözdizimi) ve hedef üçlüsü nesne kipi; `--is 3`. Betik `ozet/kapi/kos.sh`. (İlk başlatma 1 dakika içinde durdurulup dondurulmuş kopyayla yeniden başlatıldı: mutasyon koşusu depodaki aracı değiştireceği için.)
- **Kapının kendi `karsilastir`'ı: çıkış 2** ("KOŞUL FARKLI (karşılaştırılamaz)"; koşulun tek farklı alanı `onsoz_sha256`: `54beeb58…` → `38e56f51…`). Taban (`ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json`) değiştirilmedi.
- **Birim düzeyinde** (`code_tipi_olc.py kapi`: koşulun öbür alanları eşit doğrulandıktan sonra aracın kendi `karsilastir_birimler` işleviyle; `ozet/kapi/kapi_onsoz.json` / `.txt`): **27 / 27 önsöz anahtarında geriye 0, kayıp 0, ilerleme 0, yeni birim 0**; basamak sayımları (B0 / B1 / yok) ve geçen dosya her anahtarda aynı (cat 5, sort 32, tree 8, htop 69, sqlite3 57, zstd 164, debian/tmux 243, mac/tmux 299, Ollama 852).
- Neden değişmedi: önsöz kipinde birim önsözü yok; `code *` yuvasına işlev adresi yazan dosyalar (S8'de düşen 7'nin kalıbı) bu kipte zaten bildirimsiz `FUN_…` yüzünden geçmiyor; ürün kipinde düşenler (Sıra 5) burada görünmez.
- **T5 tuttu** (çıkış 2 öngörüldüğü gibi; birim düzeyinde geriye giden 0, TAHMİN 0–30 içinde). Ürün kipi anahtarları bu pakette koşulmadı: kapının ürün kipi girdisi (`ANA/dogrulama/gkb/s8`) eski `types.h`'li yeniden oynatmadır; ürün kipindeki etki Sıra 5'te (K2 zinciri) ölçüldü. Tabanı ana oturum yeniler.

### Sıra 8 — yoklama: "OPAQUE_PRED … DEAD CODE" yorumu (salt okunur; kod değişmedi)

Araç `code_tipi_olc.py yokla` (ürünün kalıpları `OpaquePredicateDetector.ALWAYS_*_PATTERNS` yalnız okunur); girdi `ANA/s8_taban_82595172`; `ozet/yoklama_olu_kod.json`.

- **Sayı:** S8'in 8 çıktısında `OPAQUE_PRED` yorumu **1 213**: "always-false … DEAD CODE" **535** (355 dosya; `self_inequality` 512, `different_constants` 23; çıktı başına cat 6, sort 16, tree 12, sqlite3 51, htop 23, debian/tmux 119, zstd 164, mac/tmux 144) ve "always-true … simplified" 678 (`self_equality`).
- **Üreten kural:** `karadul/deobfuscators/opaque_predicate.py` `ALWAYS_FALSE_PATTERNS` (çağıran `binary_deobfuscator.py:99`, `simplify`): `self_inequality` = `(\w+)\s*!=\s*\1\b`, `different_constants` = `\b(\d+)\s*==\s*(?!\1\b)(\d+)\b`. Yorum satıra eklenir, koşul değişmez.
- **Kök neden (kalıbın kendisi):** `self_inequality`'nin solunda sözcük sınırı yok: `DAT_00221c80 != 0` içinde `0 != 0`'ı, `iVar1 != 1` içinde `1 != 1`'i "kendisiyle eşitsizlik" sayıyor (tanımlayıcının son rakamı ↔ aynı sabit). `different_constants` daha öncelikli işlecin sabit işlenenini koşulun kendisi sanıyor (`bVar2 >> 4 == 3` → `4 == 3`; `iVar3 + -1 == 0` → `1 == 0`).
- **535'in dökümü:** bugünkü koşul metninde kalıp **hiç eşleşmiyor 363** (kural yeniden adlandırmadan ÖNCE koştu; `iVar1 != 1` → `status != 1` olunca yorum kaldı, kanıtı gitti); eşleşen 172'nin **148'i tanımlayıcı ortasında** (sol tarafın tam belirteci: veri simgesi `DAT_` / `PTR_` 90, yerel / parametre / yazmaç 35, dolaylı / dönüşümlü 17, adlı 6), 23'ü `different_constants` (koşulun tamamı sabit == sabit olan **0 / 23**), 1'i tam belirteç ama `*buf != buf[1]` (`buf != buf` diye eşleşmiş; `buf[0]` ile `buf[1]` karşılaştırılıyor). Sözcük sınırlı kalıpla (`(?<!\w)(\w+)\s*!=\s*\1\b`) gerçek `x != x`: **0 / 512** (tek eşleşme yukarıdaki `*buf != buf[1]`).
- **Kanıtsız olanlar:** 535'in **535'i** — hiçbirinde koşul sabit değil. Bir veri simgesinin değerine bağlı olduğu metinden doğrudan görülen: **en az 90** (`DAT_…` / `PTR_…`; eşleşmesiz 363'ün tanımlayıcısı yeniden adlandırıldığı için veri / yerel ayrımı yapılamadı).
- **Elle sınıflanan 20 örnek** (tohum 20261202, `ozet/yoklama_olu_kod.json` `orneklem_20`): 20 / 20 yanlış iddia. Dayandığı değer: veri simgesi 4 (debian/tmux `FUN_0012df20` `DAT_00221c80 != 0`, sort `FUN_00104020` `DAT_00130610 != 0`, zstd `FUN_001f0a20` `DAT_002517e0 != 0` — GK-E2'nin tmux `FUN_0018d270`'iyle aynı kalıp —, mac/tmux `FUN_10005d33c` `accumulator_8 - DAT_1000f8590 != 0`); yeniden adlandırılmış yerel / dönüş değeri 13 (`status != 1` ×3, `status_3 != 0` ×2, `idx_2 != 0` ×2, `status != 0`, `status_2 != 0`, `next_ptr != 0`, `pStmt != 0`, `accumulator_4 != 0`, `accumulator != 0`; koşulda kalıp artık eşleşmiyor); yığın değişkeni 1 (zstd `(int)pcStack_1860 != 0`); kaydırma işleneni 2 (`different_constants`: zstd `bVar2 >> 4 == 3`, mac/tmux `idx >> 7 == 0`). Gerçek opak yüklem: 0.
- **Öneri (ayrı paket; bu pakette kod değişmedi):** (1) iki kalıba sol sözcük sınırı ve işlenen bütünlüğü: `(?<![\w.>\]])(\w+)\s*!=\s*\1(?![\w\[(])` ve `different_constants` yalnız koşulun bütünü iki sabitse; (2) yorum ad değişikliğinden sonra yeniden doğrulanmalı ya da kural adlandırmadan sonra koşmalı; (3) bu iddia analisti yanıltıyor ("DEAD CODE" diyor, kod canlı): ONARIM_BRIF'in ölçütüyle en ağır sınıf; düzeltme ön kayıt + masum set (S8'in 535 satırı) + gerçek pozitif set (yapay `x != x`) ile. `always-true … simplified` 678 yorumu aynı kalıp ailesinden (`self_equality`): sözcük sınırlı kalıpla gerçek `x == x` 11 / 678; bu 11 elle incelenmedi.

### Sıra 9 — mutasyon (08:33:40–08:37:37; `GKTK/ozet/mutasyon/`)

- `scripts/measurement/mutation_specs_gk_b.json` +6 tanım (commit `0600bcb7`): ürün satırı eski hâline (iki ayrı testle: derleyicili ve satır biçimi), ürün satırı farklı prototipe (`code(int)`), iki aracın önsöz satırı eski hâline (satır testi; derleyici testi). **gk_b 22 / 22 öldü** (GK-B'nin 16'sı + 6 yeni). `find` metinleri tekil, `replace` farklı uzunlukta.
- Dokunulan dosyalara bakan eski tanımlar (`grep -l` üç dosya yolu): gk_a 13 / 13, p18 13 / 13, ca_b 14 / 14, ca_c 15 / 15, project_builder 39 / 39, yerlesim 69 / 69 öldü; bayatlayan tanım yok. **Toplam 185 / 185**, 0 hayatta, 0 hata; bitişte `git diff` temiz.
- **T6 tuttu** (mutant 6 ≥ 3, hepsi öldü; GK-B'nin 16'sı yine öldü).

### Düşen dosyaların kalıpları ve öneriler (bu pakette yazılmadı)

1. **`code *` yuvasına dönüşümsüz işlev adresi** (S8'de düşen 7 dosyanın 7'si; 270 tanı / 135 dosya, çoğu başka hatalarla birlikte): `*(code **)(ctx + 0x60) = FUN_00113420;` ya da `code *` değerin imzalı işlev işaretçisi parametresine geçmesi. Ghidra yuvanın prototipini bilmiyor (`code` prototipsiz); yazılan değer doğru adres. Eski tipte satır yanlış tiple ama uyarıyla derleniyordu. Öneri (ucuzdan pahalıya): (a) ürünün derleme bayraklarına `-Wno-incompatible-function-pointer-types` (clang'ın öntanımlı hatası; `-w` bunu susturmuyor; K-6 türü bir karar, ana oturumun); (b) kurucu, işlev adının `code *` değerine atandığı / geçtiği yerde açık `(code *)` dönüşümü yazar (kod metnine dokunur; H3 bayt eşitliği bozulur). Ölçülmedi.
2. **Çıplak `(code)C` dönüşümü** (1 geçiş, sort `FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`): Ghidra `code`'u 1 baytlık DEĞER olarak okuyup karşılaştırıyor (Ghidra'da `code`'un boyutu 1). Anlamı açık karşılığı `*(uint8_t *)(… + 1) == 0` (1 baytlık okuma). Dosya "önce" de derlenmiyordu (768 hata); tek örnek.
3. **Prototipsiz `code`** (Ghidra: "no prototype attached"): bugünkü `(void)` prototipiyle `(*(code *)X)(a, b)` "too many arguments … expected 0" hatası veriyor (eski tipte de). Sayım (`derlen/sonra/K2` hata kayıtları, satırında `(code *)` / `(code **)` dönüşümü olan): **322 hata / 143 dosya; 33 dosyada tek engel bu** (TAHMİN: `typedef void code();` ile `-std=c11`'de bu 33 dosyanın bir kısmı geçer; derlenerek sınanmadı; C23'te `()` = `(void)`). Prototipsiz tip K2'de argüman aktarımını değiştirmez (dört çiftte Ghidra çağrıyı argümansız yazmış).
4. **Dört çiftin kalan farkı** (argümansız dolaylı kuyruk çağrısı, "Treating indirect jump as call"): `code` tipinin değil decompile çıktısının kusuru; G-3 (çağrılanın arayüzü özgün ikiliden) ya da çıktıda argüman yazmaçlarının korunması.
5. **`onsoz_olc.onsoz_kipi_tipleri`** işlev tipi typedef'ini tanımıyor: yama `yamalar/GKTK__onsoz_olc.py.patch` (Sıra 4).

### Keşif — prototipsiz `code` (öneri 3'ün derlenebilirlik sınaması; ürün değil, 08:54)

Sıra 5'in "sonra" klonlarının kopyasında (`cp -c`) `types.h`'nin satırı elle `typedef void    code();` yapıldı (ürün kodu değişmedi; yalnız ölçüm), aynı K2 zinciri (`ozet/kesif_prototipsiz/`, `ozet/kesif_prototipsiz_kiyas*.json`):

- S8 geçen dosya: `code(void)` 1 698 → `code()` **1 747** (+49, düşen 0); tabana (eski tip, 1 705) göre +46 yeni geçen, 4 düşen (htop `Action_setBindings`, `Platform_setBindings`, debian/tmux `FUN_0016eea0`, mac/tmux `FUN_1000582e4`: dönüş tipi farklı işlev ataması prototipsizde de uyumsuz). İşlev işaretçisi tanısı 270 → 151 (55 dosya). Çıktı başına yeni geçen: sort 3, sqlite3 13, htop 7, debian/tmux 7, zstd 7, mac/tmux 9.
- **Davranış ölçülmedi** (K2 bu 46 dosyada koşulmadı); prototipsiz çağrıda argümanlar varsayılan yükseltmeyle geçer (tamsayı / işaretçi argümanında AArch64'te aynı yazmaçlar; `float` → `double` farkı olası). C23'te `()` = `(void)`; ürün `-std=c11` yazıyor. Karar ve ölçüm ayrı paketin (ön kayıt + K2).

### Sıra 10 — tam takım (08:38:03–08:53:23)

- Geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, üç `signatures_homebrew*.json`, `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç) koşudan önce kuruldu, commit'lenmedi, sonra kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rfs`: **12 129 geçti / 55 atlandı / 1 kaldı** (152 seçilmedi), 911,5 sn, yük altında (başta 11,56 / 10,48 / 8,52; sonda 11,85 / 15,49 / 13,59; GK-A kapısı ölçümüyle eşzamanlı). Günlük `ozet/tam_takim.log`, künye `ozet/tam_takim_kunye.txt`.
- Taban (ORTAK_D1 §11, `30af2fac`) 12 126 / 55 / 0 + bu paketin 4 testi = 12 130 test: 12 129 + 1 = 12 130, atlanan aynı (55).
- **Kalan 1: `tests/test_gk_c_bildirim.py::test_onsoz_kipi_tipleri`** — bu paketin önsöz satırının yan etkisi (Sıra 4): `onsoz_olc.onsoz_kipi_tipleri()` `typedef void code(void);`'dan `code`'u çıkaramıyor. Dosya bu paketin değil; yama `docs/arge/2026-11-23_dalga1/yamalar/GKTK__onsoz_olc.py.patch` (`git apply --check` temiz; geçici uygulanınca `test_gk_c_bildirim.py` 36 / 36). Ana oturum yamayı önsöz commit'iyle (`85c4bb46`) birlikte almalı.

## Kapanış

**İlk satır (gerçek sayı):** dört çiftin K2 hükmü `fark_var` ×4 → `fark_var_arayuz` ×4 (kesin fark 4 → 0; okuma zinciri özgünle aynı, kalan fark Ghidra çıktısının düşürdüğü argüman); S8'de ürün kipinde (K2 zinciri) geçen dosya **1 705 → 1 698** (düşen 7, yeni geçen 0; düşenlerin 7'si de `-Wincompatible-function-pointer-types`).

| | Hüküm |
|---|---|
| T1 (çıplak `code` dosyası 1) | **tuttu** (1; "önce" de geçmiyordu, düşene katkı 0) |
| T2 (düşen ≤ 20, başka neden 0) | **tuttu** (7, hepsi işlev işaretçisi uyumsuzluğu) |
| T3 (dört çift `fark_yok` / K1 `geçti` 4 / 4) | **tutmadı: 0 / 4** — kesin `fark_var` 4 → 0, dördü `fark_var_arayuz` (kanal b); K1 0 / 4 |
| T4 (`code` taşıyan öbür çiftlerde yeni `fark_var` 0) | **tuttu** (0; 2 çift yeni derleme hatasıyla `hükümsüz`); `code` taşıyan çift TAHMİN 10–40 tutmadı (7) |
| T5 (kapı çıkış 2; birim düzeyinde geriye gidenler T2 nedenli) | **tuttu** (çıkış 2; 27 / 27 anahtarda geriye 0) |
| T6 (mutant ≥ 3, hepsi ölür; GK-B'ninkiler yine ölür) | **tuttu** (6 yeni + 16 GK-B = 22 / 22; eski tanımlarla 185 / 185) |

Doğrulanmayan / dikkat:

- Tam takımda 1 kırmızı (yan etki; yama bekliyor). Yama uygulanmadan önsöz satırı main'e girerse GK-C önsöz kipi (K1 kolu) `code`'lu imzaları `tip_eksik` sayar.
- İşlev işaretçisi tanısı sayımı dosya başına saklanan ilk 400 hata kaydından; hata farkı dosya dosya bu sayımla açıklandı (artış = tanı, 135 / 136 dosya; kalan 1 çıplak `code`).
- Dört çiftin `fark_var_arayuz`'u decompile çıktısının argüman kaybı; `code` onarımı bunu kapatamaz.
- Ürün kipi GK-A anahtarları ve 119 / Ollama ürün kipi bu pakette ölçülmedi.
- Prototipsiz `code` keşfi yalnız derlenebilirlik; davranışı ölçülmedi.

Commit'ler (dal `worktree-agent-a907545285874747a`, `dd2dda14`'ten sonra): `cd28d047` sayım aracı + ilerleme · `b09a5b19` **ön kayıt** · `2e9b8150` ürün satırı + 2 test · `85c4bb46` GK-0 önsözü + 2 test + yama · `41cbb371` S8 ölçümü · `e48b4956` K2 / K1 · `0600bcb7` mutantlar · `5bbc3690` yoklama · `d86d30dd` öneriler + kapı alt komutu · `935d2073` mutasyon sonucu · bu kapanış commit'i.

Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK/`: ara ürün silindi (≈ 698 MB `du`; APFS klonları iki kez sayılır), kalan yalnız `ozet/` 1,3 MB (özet JSON'ları, günlükler, kapı betiği ve dondurulmuş araç, mutasyon günlükleri, tam takım günlüğü). Sabit ürün ağacı `~/karadul_olcum/urun-2e9b8150` (66 MB, `git worktree`; ORTAK_D0 §3 gereği silinmedi, ana oturum siler). `GKD/` altına yazılmadı (aday derlemesi kendi kökümde). Disk 08:56'da kullanılan 677,8 GB, boş 288,5 GB. Ana ağaca yazılmadı; push yapılmadı.

## PAKET BİTTİ
