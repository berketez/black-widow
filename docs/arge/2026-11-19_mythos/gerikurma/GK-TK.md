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
- Keşif (ölçüm değil; yapay dosya `GKTK/kesif/t.c`): yeni tipte `code *p; p = FUN_1;` (dönüşümsüz işlev ataması) clang 21'de `-Wincompatible-function-pointer-types` **hatası** (öntanımlı hata, `-w` ile de); eski tipte aynı satır yalnız uyarıydı. `(*(code *)x)(1, 2)` iki tipte de "too many arguments" hatası (`(void)` prototipi).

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
