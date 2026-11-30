# GK-AS1 — imza işleme geçişi Ghidra köprüsünde (bayrak arkasında) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS1.md`. **Taban:** main `408def9f` (worktree `98462fd7`'den `--ff-only`). **Ön kayıt:** `GK-AS1_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS1/`. **Sert son:** 15:00. `import karadul` → worktree. Başlangıç 12:29; `uptime` 12:32 yük 2,65 / 3,86 / 5,76; disk boş 226 GB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 0 | Taban K0 (S8, bayraklar kapalı, köprüye dokunulmadan) | bitti 12:33–12:45, 8 / 8 çıkış 0 (`s8_K0/`) |
| 1 | Köprüyü oku; kayıt yapısı ve bağlanma noktası | bitti (aşağıda) |
| 2 | Ön kayıt | bitti, `78c21dbb` |
| 3 | Karar işlevi + testler + benzetimin yeniden üretimi | bitti, `73db2611` (benzetim TUTTU, aşağıda) |
| 4 | Kayıt çıkarma + işleme + ikinci işleme (köprüye bağlama) | bitti, `c4563493` (kalem 5 ile aynı commit: ikisi aynı yeni dosyada) |
| 5 | Tablo kolu | bitti, `c4563493` |
| 6 | Küçük sınama (`cat`, dört kol; H1, H2) | bitti 12:46–12:52 (aşağıda): H1 ve H2 tuttu → S8'e geçildi |
| 7 | S8 (hüküm 7 a, c, d, e) | bitti: E 12:52–13:05, K1 13:05–13:17, H 13:18–13:31, E+T 13:31–13:45 (32 / 32 çıkış 0) |
| 8 | Doğruluk (hüküm 7 b) | bitti: kendi tree (K / E / H) + Debian 7 ikili (K / E / H / E+T) |
| 9 | Mutasyon | bitti: yeni 20 / 20, eski köprü tanımları 213 / 213 |
| 10 | Tam takım | bitti: 12 093 geçti / 48 atlandı / 0 kaldı |
| 11 | Koşu kökü temizliği | bitti: `ozet/` dışı silindi (aşağıda "Koşu kökü") |

## Kalem 1 — köprünün düzeni ve bağlanma noktası

- `_analyze_pyghidra`: JVM → `open_program(analyze=False)` → `_run_auto_analysis` → GDT (ayar boşsa atlanır) → PDB → `functions` → `strings` → `call_graph` → `decompile` (paralel: `CPU_PERF_CORES` iş parçacığı, parça başına bir `DecompInterface` + öntanımlı `DecompileOptions()`, `decompileFunction(f, max_decompile_timeout_per_func, …)`) → `types` → `xref` → `data` → `pcode` → `cfg` → `function_id` → BSim → `combined`.
- **Geçişin yeri:** otomatik analizden (ve GDT / PDB'den) SONRA, `functions` dökümünden ÖNCE. Böylece bütün dökümler ve decompile işlenmiş veritabanından koşar (tasarım §3.4: ayrı "yalnız derleme birimi" kipi yok).
- **Tablo kolunun yeri:** `open_program`'dan sonra, otomatik analizden ÖNCE (dış işlevlere `IMPORTED`).
- **Bayrak okuma:** `getattr(config.analysis, "imza_isleme", "kapali")`, `getattr(config.analysis, "imza_tablosu_ghidra", False)`; `config.py`'ye yama (`yamalar/GKAS1__config.py.patch`). Bayrak kapalıyken köprüde tek fark iki `getattr` okumasıdır; adım listesi (`GHIDRA_ADIMLARI`) değişmez ve yeni adım adı eklenmez (adım listesini sabitleyen üç test dosyası yamasız geçer). Geçişin süresi `adim_sureleri`'ne değil, kendi raporuna (`ghidra_output/imza_isleme.json` → `static/ghidra_imza_isleme.json`; yalnız bayrak açıkken yazılır) girer. Ölçüm düğmesi `analysis.imza_isleme_gecis2_seri` (H2'nin paralel ↔ seri sınaması; yamada yok, `getattr`).
- **İşlev kaydı (HighFunction tutulmaz):** adres, işlenebilirlik (thunk / dış / yapıştırıcı blok / imza kaynağı), decompile durumu (tamam / hata / zaman aşımı), prototip: çağrı düzeni adı (Ghidra'nın `getPrototypeModelForCommit` kuralıyla), değişken argüman, parametre başına (ad, tip, depolama), dönüş tipi ve depolaması; doğrudan çağrı başına (hedef adres, argüman sayısı, dönüş yazmacı okundu mu). Tip ve depolama Java nesnesi olarak tutulur (küçük; `HighFunction`'a başvurmaz); karar işlevine yalnız sayılar gider.
- **İşleme:** Ghidra'nın `HighFunctionDBUtil.commitParamsToDatabase`'inin (Ghidra 12.1.2 kaynağından okundu) aynısı, kayıttan: `updateFunction(model, dönüş, parametreler, DYNAMIC_STORAGE_ALL_PARAMS, True, ANALYSIS)`; depolama decompiler'ınkini tutmazsa `CUSTOM_STORAGE` ile yeniden; değişken argüman bayrağı. Dönüş işlenmeyecekse işlevin var olan dönüşü korunur (`NO_COMMIT`'in karşılığı).

## Kalem 3 — karar işlevi ve benzetimin yeniden üretimi

- `karadul/ghidra/imza_karari.py` (saf): `IslevOzeti` (adres, geçiş 1 parametre sayısı, değişken argüman, `void` dönüş, işlenebilirlik nedeni, doğrudan çağrılar) → `Karar` (işle / genişlet / işlenmez, sayı, dönüş işlenir mi, neden). Politikalar `hepsi` ve `kanit`; bayrak açıkken öntanım `kanit`. Politika `analysis.imza_isleme_politikasi` alanından (yamada; bilinmeyen değer hata).
- **`void` engeli iki politikada da uygulanır** (tasarım §3.1 "zorunlu"). Bu yüzden `hepsi`, GK-AS0'ın İ1'inden tek noktada ayrılır: `void` dönüşlü ve dönüşü okunan işlevde dönüş işlenmez.
- **Benzetim TUTTU** (`imza_isleme_olc.py benzetim`; ürünün karar işleviyle, GK-AS0'ın kendi tree kayıtlarında, 260 çağrı noktası / 56 çağrılan; `ozet/benzetim_tree_kendi.json`): T 233 / 0 / 0 / 39; `hepsi` 244 / 14 / 25 / 0; `kanit` **253 / 5 / 25 / 0** (doğru / bozulan / düzelen / tutarsız kalan). Ön tasarımın tablosuyla birebir. `kanit`'in kararları bu veride: 251 çağrı noktası "işle" kararlı çağrılana, 9'u "genişlet" kararlı çağrılana gidiyor; "işlenmez" 0.
- Test: `tests/test_gk_as1_imza_karari.py` 37 (politika, işlenebilirlik, `kanit`'in dört dalı, değişken argüman, `void` engeli, sıra bağımsızlığı, sayım, benzetim küçük veri + GK-AS0 verisi varsa ön tasarımın sayıları).

## Kalem 6 — küçük sınama (`debian/coreutils/cat`; 12:46–12:52, yük altında: `uptime` 12:32 2,65 / 3,86 / 5,76)

| | K1 (kapalı) | E (`kanit`) | H (`hepsi`) | E+T |
|---|---|---|---|---|
| dosya / geçen (K2 zinciri, katı) | 109 / 41 | 109 / 41 | 109 / 41 | 109 / **43** |
| argüman sayısı hatalı dosya (hata) | 26 (45) | **13** (20) | **1** (1) | 13 (20) |
| `-Wint-conversion` dosyası | 38 | 36 | 29 | 37 |
| K1'de geçip kolda düşen / kolda yeni geçen | — | 6 / 6 | 6 / 6 | 6 / 8 |
| işlenen (genişletilen) / tutarsız / `void` engeli | — | 104 (5) / 2 / 8 | 106 (0) / — / 8 | 104 (5) / 2 / 8 |
| geçişin süresi / Ghidra adımları (oran) | — | 1,83 / 11,25 sn (1,16) | 1,84 / 12,46 (1,15) | 1,71 / 12,05 (1,14) |
| JVM bellek (geçiş sonlarında, MB) | — | 315 / 166 | 183 / 309 | 324 / 235 |

- **H1 (cat): TUTTU.** K0 (köprüye dokunulmadan) ↔ K1 (bağlandıktan sonra, bayraklar kapalı): 322 dosya (`static/ghidra_*.json`, `symbols.json`, `ghidra_output/*.json`, `decompiled/*.c`), fark 0; ad haritası eşit (`ozet/esitlik_H1_cat.json`).
- **H2 (cat): TUTTU.** E ↔ E (ikinci koşu): 324 dosya fark 0, ad haritası eşit; geçişin kendi raporu yalnız süre / bellek alanlarında farklı (`RAPOR_HARIC`). Geçiş 2 paralel ↔ seri (`ES` kolu): fark 0. "İşlenmedi" (zaman aşımı) 0, seri yeniden deneme 0.
- E'de kalan 13 argüman hatalı dosyanın 6'sı tek "tutarsız" işleve (çağıranlar 0, 1, 3 argümanla çağırıyor; `kanit` bilerek işlemiyor), 1'i içe aktarılan `error`'a (`hepsi` ile aynı). H bunları tanımın sayısına zorluyor (1 dosya kalıyor) ama doğruluğu düşürüyor (aşağıda).
- K1'de geçip E'de düşen 6 dosyanın 6'sı `cagri_tip` (tamsayı → işaretçi argüman): ikinci işleme parametreyi işaretçi tipine kilitliyor, çağıran `undefined8` geçiriyor. H'de aynı 6 dosya `eksik_bildirim_islev`'e düşüyor (önsözde "çelişki"; H'de 106 işlevin tipleri). Ayrıntı S8'de.
- Tablo kolu (cat, ELF): 63 dış işlev; tabloda 17; uygulanan 10, tip yöneticisinde olmayan tip yüzünden uygulanmayan 7 (`size_t` 4, `void (*)(void)` 3, `FILE *` 2, …; tip uydurulmadı); "dönmez" konan 4 (`__stack_chk_fail`, `_exit`, `abort`, `exit`; hepsi Ghidra'nın kendi listesinde de var).
- **A-42 kararı:** H1, H2 tuttu; argüman hatası E'de −%50,0 (sınırda), H'de −%96. 8 ikiliye geçildi.

## Kalem 8a — doğruluk, kendi derlediğimiz tree (Mach-O / clang `-O2`; GK-AS0'ın `tree_simgesiz` + `.dSYM`'i; ürün kipinde, 12:50–12:52)

Tanım = ham decompile'daki tanım satırının parametre sayısı; çağrı noktası = GK-AS0'ın kuralı (`cagri_noktalari`), çağrılan DWARF'ta kaynak işlevi ve değişken argümanlı değil (`ozet/dogruluk_tree_kendi.json`).

| | tanım doğru / fazla / eksik (111) | çağrı noktası doğru / fazla / eksik (260) | K'ya göre çağrı doğru → yanlış | yanlış → doğru | tanım yanlış → doğru |
|---|---|---|---|---|---|
| K | 86 / 3 / 22 | 233 / 2 / 25 | — | — | — |
| E | **89** / 3 / 19 | **253** / 7 / 0 | **5** | 25 | 3 |
| H | 86 / 3 / 22 | 244 / 7 / 9 | **14** | 25 | 0 |

Benzetim ürün kipinde de tuttu: E 253 / 5 / 25, H 244 / 14 / 25. E'nin genişletmesi 3 tanımı doğruya çekti, hiçbirini bozmadı.

## Kalem 7 — S8, E kolu (ara kayıt; 12:52–13:05, yük altında: `uptime` 12:55 4,88 / 5,44 / 5,76)

- **Derlenebilirlik (K2 zinciri, katı kip; `ozet/derle_K0.json`, `ozet/derle_E.json`):** dosya 7 127. Geçen K0 **1 705** → E **1 978** (+273; ENGEL_SAYIMI'nın tabanıyla aynı 1 705, yalnız argüman sayısına takılan 664 da aynı). Argüman sayısı hatalı dosya **2 746 → 1 317 (−%52,0)**; hata 6 960 → 3 376. `-Wint-conversion` dosyası 3 767 → 2 390. Yalnız argüman sayısına takılan 664 → 238.
- **K0'da geçip E'de düşen 155, E'de yeni geçen 428** (`ozet/dosya_fark_K0_E.json`). Düşenlerin nedeni (dosyanın E'deki hata sınıfları): yalnız `eksik_bildirim_islev` 123 (önsöz tanımı yazmıyor: işlenen tip geçiş 2'de değişince `bildirim.py` "çelişki" diyor ya da işlevin bildirimi düşüyor), yalnız `cagri_tip` 24 (tamsayı → işaretçi argüman: ikinci işleme parametreyi işaretçiye kilitliyor, çağıran tamsayı geçiriyor), `eksik_bildirim_tanimlayici` 5, öbür 3. İlk tanıya göre: "undeclared function" 125, tamsayı → işaretçi argüman 15, "too few arguments" 9 (tutarsız bırakılan işlevler), "undeclared identifier" 5.
- **Ad hattı (K0 ↔ E; `ozet/ad_K0_E.json`):** işlev adı değişen **3** (debian/tmux 2 kazanıldı: `hook_session_name`, `copy_cursor_hyperlink`; mac/tmux 1 kaybedildi: `previous_mode`; üçü de `string_context/oz_ad` kanalı: gövde değişince dizgi bağlamı değişiyor; var olan bir ad başka ada dönmedi). Yerel ad kaydı (`param_naming_map.json`) değişen işlev 952; ham decompile'da gövdesi değişen 4 169 / 10 316 (%40,4), tanımlayıcı kümesi değişen 3 650 (%35,4).
- **Geçiş sayımları (E):** işlenen + genişletilen / tutarsız / `void` engeli: cat 99 + 5 / 2 / 8; sort 232 + 6 / 5 / 34; tree 117 + 0 / 1 / 7; sqlite3 404 + 12 / 12 / 21; htop 559 + 26 / 23 / 39; debian/tmux 1 750 + 50 / 119 / 126; zstd 1 029 + 30 / 26 / 140; mac/tmux 2 478 + 77 / 33 / 136. İşleme hatası: debian/tmux 1 (`InvalidInputException`), zstd 3 (genişletmede ilk parametrelerin depolaması çağrı düzenini tutmadı: genişletilmedi). İkinci işlemede sayı değişen 0. "İşlenmedi" (zaman aşımı) 0 / 8 ikili.
- **Süre (yük altında; geçiş / köprünün Ghidra adımları toplamı, oran):** cat 2,0 / 11,2 (1,18), sort 4,8 / 14,9 (1,32), tree 3,5 / 12,4 (1,28), sqlite3 13,4 / 30,8 (1,43), htop 3,7 / 21,2 (1,18), debian/tmux 8,5 / 60,6 (1,14), zstd 17,8 / 85,8 (1,21), mac/tmux 9,5 / 60,4 (1,16) sn.
- **`__stack_chk_fail` (ham decompile, S8 toplamı):** K0 1 392 çağrının 1 220'si argüman sayısı uyuşmaz; E 1 216 (thunk işlenmediği için beklenen; tablo kolu E+T'de).
- **Doğruluk, Debian tree (ELF / GCC, dbgsym DWARF, Ghidra tabanı +0x100000; `ozet/dogruluk_debian_tree_KE.json`):** tanım 97 / 1 / 11 (109) K = E; çağrı noktası K 230 / 5 / 16 → E **246 / 5 / 0** (251); doğru → yanlış **0**, yanlış → doğru 16.
- **Doğruluk, Debian'ın 7 ikilisi (ELF / GCC; dbgsym DWARF, build-id ile eşlendi: `ozet/dbgsym_esleme.json`; derleyici klonları (`.part` / `.constprop` / `.isra` / `.cold`, dbgsym simge tablosundan) ve değişken argümanlı çağrılan dışarıda; `ozet/dogruluk_elf_KE_toplam.json`):**

  | | tanım doğru / fazla / eksik (4 127) | çağrı noktası doğru / fazla / eksik (14 052) | çağrı doğru → yanlış | yanlış → doğru | tanım doğru → yanlış | yanlış → doğru |
  |---|---|---|---|---|---|---|
  | K0 | 3 733 / 43 / 351 (%90,5) | 12 153 / 423 / 1 476 (%86,5) | — | — | — | — |
  | E | 3 802 / 90 / 235 (%92,1) | 13 039 / 574 / 439 (%92,8) | **201** | 1 087 | 46 | 115 |

  İkili başına: cat çağrı 93 → 106 (bozulan 0), sort 360 → 394 (0), tree 230 → 246 (0), sqlite3 617 → 657 (0), htop 1 570 → 1 702 (0), debian/tmux 7 104 → 7 376 (176), zstd 2 179 → 2 558 (25). Bozulanların hepsi tmux ve zstd'de; tanım düzeyinde "fazla" 43 → 90 (genişletme: çağıranların ortak sayısı kaynağınkinden büyükse tanım fazlaya çekiliyor).

## Kalem 7 — S8, K1 kolu: H1 (13:05–13:17)

- **H1 (S8): TUTTU, 8 / 8.** K0 (köprüye dokunulmadan, 12:33–12:45) ↔ K1 (bağlandıktan sonra, bayraklar kapalı): `static/ghidra_*.json` (`ghidra_status.json` hariç: süre alanları), `symbols.json`, `ghidra_output/*.json` ve bütün `decompiled/*.c`: cat 322, sort 651, tree 276, sqlite3 1 170, htop 1 174, debian/tmux 2 614, zstd 1 470, mac/tmux 2 847 dosya; **bayt farkı 0** (JSON'larda `s8_esitlik.HARIC_ALANLAR`'daki zaman / mutlak yol alanları hariç); ad haritası (`out/naming_map.json`) 8 / 8 eşit (`ozet/esitlik_H1_S8.json`).

## Kalem 9 — mutasyon (13:13–13:17; çalışma ağacının kopyasında, S8 koşuları worktree'nin kodunu okurken dosyayı değiştirmemek için: `GKAS1/mut_harness/`)

- Yeni tanım `mutation_specs_gk_as1.json`: **20 / 20 öldü** (karar işlevi 7, `void` engeli 3, kaynak bekçisi 2, zaman aşımı yolu 3, sıra 1, ikinci işleme 1, bayrak 3; `ozet/mutasyon_gk_as1.txt`).
- `headless.py`'ye bakan eski tanımlar yeniden koşuldu (gk_vt1, hz1, hz4, ol1, ol2, p16a, p16d, p16e, p13a, p16c): **213 / 213 öldü**, hayatta kalan 0, hata 0 (`ozet/mutasyon_eski_kopru.txt`). Bayatlayan `find` 0 (p16e'nin iki tanımındaki iki eşleşme önceden de vardı; `occurrence` alanıyla seçiliyor).

## K0'da geçip E'de düşen 155 dosyanın nedeni (ek inceleme; ön kayıtta yok)

- Düşen dosyalarda önsözün yazmadığı çağrı çiftlerinin nedeni **yalnız "çelişki"** (237 çift; K0'da aynı dosyalarda 0): `bildirim.py` işlevin veritabanı imzası ile tanımın decompile'ı farklıysa bildirimi yazmıyor, çağıran "undeclared function" ile düşüyor.
- Örnek (sort `FUN_00110ea8.c` → `FUN_00113a44`): veritabanı dönüşü `undefined`, tanım `void FUN_00113a44(void *param_1, size_t param_2)`. Bu, **`void` engelinin** ürettiği durum: geçiş 1 `void` buldu, bir çağıran dönüş yazmacını okuyor, dönüş işlenmedi (var olan `undefined` korundu); ama imza artık `ANALYSIS` kaynaklı olduğu için önsöz onu "bilinen imza" sayıp tanımla karşılaştırıyor.
- Sayım (ham decompile ↔ `ghidra_functions.json`, thunk / dış olmayan 7 102 işlev; `ozet/celiski_sinif.py`): E'de veritabanı dönüşü `undefined` + tanım `void` olan işlev **342** (E'nin `void` engeline takılan 511 işlevinin çoğu). Düşen 155'in kaçının bu sınıftan geldiği işlev işlev eşlenmedi (doğrulanmadı); örnek ve sınıfın büyüklüğü baskın neden olduğunu gösteriyor.
- İkinci sınıf (24 dosya, `cagri_tip`): ikinci işleme (tip kilidi) parametreyi işaretçi tipine kilitliyor, çağıran tamsayı tipli değeri geçiriyor (tamsayı → işaretçi argüman hatası). GK-DÖ'nün (tamsayı ↔ işaretçi) alanı.
- **Sonraki paket için öneri (karar ana oturumun):** `void` engelinde dönüşü korumak yerine çağıranların okuduğu yazmaçta `undefined<boy>` olarak işlemek (tanım `void` yazmaz, çağıranlar değeri kaybetmez) ya da önsözde `void` ↔ `undefined` dönüşünü çelişki saymamak. İkisi de bu pakette denenmedi.

## Kalem 7 — S8, H kolu (13:18–13:31) ve tam takım (13:18–13:29)

- **H (`hepsi`):** geçen **2 036**; argüman sayısı hatalı dosya **251** (−%90,9); `-Wint-conversion` 2 075; K0'da geçip düşen 168, yeni geçen 499; E'ye göre düşen 22, yeni geçen 80 (`ozet/derle_H.json`, `ozet/dosya_fark_K0_H.json`, `ozet/dosya_fark_E_H.json`). İşlev adı değişen 4, yerel ad kaydı değişen işlev 944, gövde değişen 4 592 / 10 316 (`ozet/ad_K0_H.json`).
- **Doğruluk, Debian 7 ikili (`ozet/dogruluk_elf_KEH_toplam.json`):** H tanım 3 756 / 43 / 328 (genişletme yok: tanım bozulan 0, düzelen 23); çağrı noktası **13 359 / 259 / 434 (%95,1)**, doğru → yanlış **548**, yanlış → doğru 1 754. E'ye göre: H daha çok çağrı noktasını doğruya çekiyor (+320) ama 2,7 kat fazla bozuyor (548 ↔ 201); E tanımda daha iyi (3 802 ↔ 3 756) ama genişletmeyle 46 tanımı bozuyor.
- **Geçiş toplamları (8 ikili):** E işle 6 668 + genişlet 203 (karar 206; zstd'de 3'ü depolama tutmadığı için genişletilmedi), tutarsız 221, `void` engeli 511, işleme hatası 4, zaman aşımı 0; H işle 7 095, `void` engeli 547, işleme hatası 1. Süre (geçiş / Ghidra adımları toplamı): E 63,2 / 297,2 sn (oran 1,21; ikili başına 1,14–1,43), H 65,0 / 303,8 (1,21; 1,14–1,40). JVM'in geçiş sonlarındaki kullanılan belleği en çok E 672 MB (debian/tmux), H 491 MB (örneklem; tepe değil).
- **Tam takım (bir kez; worktree, geçici bağlar `sigs`, `vendor`, `signatures*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`; `config.py` yamasız):** **12 093 geçti / 48 atlandı / 0 kaldı** (152 seçilmedi; 640 sn, yük altında: `uptime` 13:18 6,53 / 6,51 / 6,13; `ozet/tam_takim.log`). Bu paketin testleri 73 (37 + 36); `DURUM.md`'nin son ara kaydında `408def9f` için birleşik sayı yok (son yazılı: `42a6124a` 11 905 / 28 / 0, GK-E1 dahil beklenen 11 948 / 41 / 0).

## Kalem 7 — S8, E+T kolu (13:31–13:47)

- **Derlenebilirlik:** geçen **1 978** (E ile aynı); argüman hatalı dosya 1 322 (E 1 317); `-Wint-conversion` 2 394. E'ye göre düşen 36, yeni geçen 36 (`ozet/dosya_fark_E_ET.json`); K0'a göre 156 / 429.
- **Tablonun uygulanması (8 ikili; `ozet/sayim_ET.json`):** dış işlev 1 225, tabloda 184; uygulanan **97**; tip yöneticisinde olmayan tip yüzünden uygulanmayan **87** (tip uydurulmadı: `size_t` 58, `void (*)(void)` 21, `FILE *` 11, `struct passwd *` 8, `int (*)(int, char **, char **)` 7, `va_list` 7, …); kaynağı yüksek 0, hata 0. "Dönmez" konan ad ikili başına 3–6, toplam 33 (farklı ad 7: `__stack_chk_fail` 8, `abort` 8, `exit` 8, `_exit` 5, `__assert_fail` 2, `__assert_rtn` 1, `errx` 1); hepsi Ghidra'nın kendi listesinde de var. İşlev kümesi ve gövde boyu E ↔ E+T değişen işlev **0** (8 / 8; `ozet/govde_E_ET.json`; gövdenin adres kümesi dökümde yok, boyla ölçüldü).
- **`__stack_chk_fail` çağrılarında argüman sayısı uyuşmazlığı (ham decompile, S8):** K0 **1 220 / 1 392** → E 1 216 → **E+T 0 / 1 392**.
- **Doğruluk, Debian 7 ikili (`ozet/dogruluk_elf_KEET_toplam.json`):** çağrı noktası 12 986 / 622 / 444 (E 13 039 / 574 / 439); K'ya göre bozulan 248 (E 201), düzelen 1 081; tanım 3 798 / 93 / 236. Tablo kolu bu ölçümde E'den iyi değil (çağrı noktası −53).
- Ad hattı (K0 ↔ E+T): işlev adı değişen 3, yerel ad kaydı değişen işlev 1 010. Süre oranı 1,15–1,46.

## Sonuç

**İlk satır: S8'de geçen dosya K → H → E → E+T: 1 705 → 2 036 → 1 978 → 1 978 (7 127); argüman sayısı hatalı dosya 2 746 → 251 → 1 317 → 1 322. Doğrulukta (Debian 7 ikili, dbgsym) çağrı noktası doğru K 12 153 → E 13 039 (bozulan 201, düzelen 1 087) / H 13 359 (bozulan 548, düzelen 1 754) / 14 052; kendi derlediğimiz tree'de K 233 → E 253 (bozulan 5, düzelen 25) / H 244 (14 / 25) / 260.**

### Hüküm 7, kol kol (S8, ürün kipi; `ozet/`)

| | K (K0 = K1) | H (`hepsi`) | E (`kanit`) | E+T |
|---|---|---|---|---|
| (a) geçen (K2 zinciri, katı) | 1 705 | 2 036 | 1 978 | 1 978 |
| (a) argüman sayısı hatalı dosya (hata) | 2 746 (6 960) | 251 (619) | 1 317 (3 376) | 1 322 (3 386) |
| (a) `-Wint-conversion` dosyası | 3 767 | 2 075 | 2 390 | 2 394 |
| (a) K'da geçip kolda düşen / yeni geçen | — | 168 / 499 | 155 / 428 | 156 / 429 |
| (b) ELF çağrı noktası doğru / fazla / eksik (14 052) | 12 153 / 423 / 1 476 | 13 359 / 259 / 434 | 13 039 / 574 / 439 | 12 986 / 622 / 444 |
| (b) ELF çağrı noktası doğru → yanlış / yanlış → doğru | — | 548 / 1 754 | 201 / 1 087 | 248 / 1 081 |
| (b) ELF tanım doğru / fazla / eksik (4 127) | 3 733 / 43 / 351 | 3 756 / 43 / 328 | 3 802 / 90 / 235 | 3 798 / 93 / 236 |
| (b) ELF tanım doğru → yanlış / yanlış → doğru | — | 0 / 23 | 46 / 115 | 49 / 114 |
| (b) kendi tree çağrı noktası (260) / tanım (111) doğru | 233 / 86 | 244 / 86 | 253 / 89 | ölçülmedi |
| (c) işlev adı değişen / yerel ad kaydı değişen işlev | — | 4 / 944 | 3 / 952 | 3 / 1 010 |
| (c) ham decompile gövdesi değişen (10 316) | — | 4 592 | 4 169 | 4 664 |
| (d) geçiş süresi / Ghidra adımları (oran; yük altında) | — | 65,0 / 303,8 (1,21) | 63,2 / 297,2 (1,21) | 63,9 / 288,1 (1,22; ikili başına 1,15–1,46) |
| (d) JVM kullanılan bellek, geçiş sonlarında en çok | — | 491 MB | 672 MB | 510 MB |
| (e) işlenen / genişletilen / tutarsız / `void` engeli | — | 7 095 / 0 / 0 / 547 | 6 668 / 203 / 221 / 511 | E ile aynı karar |
| (e) işleme hatası / zaman aşımı (işlenmedi) | — | 1 / 0 | 4 / 0 | — |

### Ön kaydın hükmü

- **H1: TUTTU.** cat 1 / 1, S8 **8 / 8** bayt eşit (10 524 dosya, ad haritası dahil).
- **H2: TUTTU** (cat): E iki koşu bütün dökümler ve decompile bayt eşit; geçiş 2 paralel ↔ seri eşit; "işlenmedi" 0 (S8'in 32 bayraklı koşusunda da 0).
- **H3: TUTTU (eşik), beklentim TUTMADI.** E'de argüman hatalı dosya −%52,0 (eşik ≥ %50); beklentim −%60 … −%90'dı. H −%90,9 (beklenti −%70 … −%95: tuttu).
- **H4: TUTTU, üçü de.** (a) çağrı noktasında eksik + fazla E ≤ K: ELF 1 013 ≤ 1 899, kendi tree 7 ≤ 27. (b) tanımda yanlış E ≤ K: ELF 325 ≤ 394, kendi tree 22 ≤ 25. (c) E, H'den az bozar: ELF 201 < 548, kendi tree 5 < 14. **Ama:** ELF'te H'nin doğru çağrı noktası E'ninkinden fazla (13 359 ↔ 13 039): E'nin işlemediği "tutarsız" işlevlerde tanım çoğunlukla doğru, çağıranlar yanlış; kendi tree'de (Mach-O) tersi (E 253 ↔ H 244).
- **H5: TUTMADI.** K'da geçip E'de düşen 155 (beklenti 0 … 60). Neden: önsözde yalnız "çelişki" (237 çağrı çifti); baskın sınıf `void` engeli (veritabanı dönüşü `undefined`, tanım `void`; 342 işlev); 24 dosya tamsayı → işaretçi argüman (tip kilidi). Ayrıntı yukarıda.
- **H6: TUTMADI.** İşlev adı değişen 3 (beklenti 0): 2 ad kazanıldı (debian/tmux `hook_session_name`, `copy_cursor_hyperlink`), 1 ad kayboldu (mac/tmux `previous_mode`); üçü de `string_context/oz_ad` kanalı; bir adın başka ada dönmesi 0.
- **H7: TUTTU.** 20 mutant, 20 öldü (karar işlevi, `void` engeli, kaynak bekçisi, sıra, zaman aşımı yolu, ikinci işleme, bayrak).
- Ek beklentiler: benzetim **tuttu** (253 / 5 / 25 / 0, 244 / 14 / 25 / 0; ürün kipinde de); `__stack_chk_fail` uyuşmazlığı E+T'de ≤ 50 **tuttu** (0); "dönmez" konan ad ikili başına 4–6 → 3–6 (6 / 8 ikilide aralıkta); gövde değişen 0–5 → 0 **tuttu**; ad hattında tanımlayıcı kümesi değişen işlev %20–%50 → %35,4 **tuttu**. Ana oturumun TAHMİNİ: geçen 2 000–2 400 → E 1 978 tutmadı (az farkla), H 2 036 tuttu; süre oranı 1,3–2,0 → E toplamda 1,21 (ikili başına 1,14–1,43): çoğu ikilide aralığın altında.

### Ad hattı örnekleri (K0 ↔ E)

1. cat `FUN_00104000`: K'da `param_1 → name`, E'de yerel ad kaydı yok (parametre tipi değişince sezgisel kural düşmüş).
2. cat `FUN_00104080`: K'da `param_2 → status`, E'de kayıt yok.
3. cat `error`: K'da kayıt yok, E'de `param_3 → dcgettext_ret` (işlenen imzayla çağrı noktası değişti).

### Öntanımda açma için eksik ölçümler (karar ana oturumun; bu paket bayrağı açmaz)

1. **Ad bağı kayma ölçümü** (tasarım §2.5; kabul: 0 kayan bağ): yapılmadı. Bu pakette yalnız sayım var (yerel ad kaydı değişen 952 işlev, gövde değişen %40,4, işlev adı 3).
2. **Düşen 155 dosyanın onarımı:** `void` engeli ↔ önsöz çelişkisi (öneri yukarıda) ve tip kilidinin tamsayı → işaretçi argüman hatası (GK-DÖ). Denenmedi.
3. **Büyük ikilide süre ve bellek** (Ollama ölçeği; boş makine, HZ-9): yapılmadı. S8'de yük altında oran 1,14–1,46; bellek yalnız geçiş sonlarında örneklendi (tepe değil).
4. **Politika seçimi:** ELF'te H çağrı noktasında daha doğru ama 2,7 kat fazla bozuyor; Mach-O'da (tek ikili) E daha iyi. Mach-O'da dbgsym'li ikinci bir ölçüm yok (mac/tmux için DWARF yok).
5. **Tablo kolu:** derlenebilirliğe katkısı 0 (1 978 = 1 978), doğrulukta E'den 53 çağrı noktası geri; `__stack_chk_fail` uyuşmazlığını 1 216 → 0 indiriyor. 87 / 184 kayıt tip yöneticisinde olmayan tip yüzünden uygulanmadı (GDT yok); tip arşivi bağlanmadan tablo kolunun etkisi sınırlı.
6. Go / Ollama ölçülmedi.

### Test, mutasyon, tam takım

- Test: `tests/test_gk_as1_imza_karari.py` 37, `tests/test_gk_as1_imza_isleme.py` 36 (köprü sahtesi, bayrak, dönmez listesi, sahte Ghidra sınıflarıyla kaynak bekçisi / çağrı kaydı / zaman aşımı / sıra / ikinci işleme). Gerçek Ghidra ile sınama ölçüm koşularında (PyGhidra'ya bağlı test yok).
- Mutasyon: yeni 20 / 20; köprüye bakan eski tanımlar 213 / 213; bayat `find` 0.
- Tam takım: 12 093 geçti / 48 atlandı / 0 kaldı (640 sn, yük altında). Adım listesini sabitleyen testler yamasız geçti: test yaması yok.
- `config.py` yaması: `docs/arge/2026-11-23_dalga1/yamalar/GKAS1__config.py.patch` (üç alan: `imza_isleme` "kapali", `imza_isleme_politikasi` "kanit", `imza_tablosu_ghidra` False; `git apply --check` geçiyor; uygulanmadı). Ölçüm düğmesi `imza_isleme_gecis2_seri` yamada yok.

### Sapmalar

- Kalem 4 ile 5 tek commit (`c4563493`): ikisi aynı yeni dosyada.
- Tablo kolu ve H'nin doğruluğu kendi tree'de ölçülmedi (yalnız K / E / H; E+T değil).
- Mutasyon S8 koşuları sürerken worktree'nin kopyasında (`mut_harness/`) koşuldu (koşuların okuduğu dosyayı değiştirmemek için); tam takım worktree'de, S8 koşularıyla eşzamanlı (dosya değiştirmez).
- Bayraklı koşular `config.py`'ye yazılmadan, ölçüm betiğinin başlatıcısında `AnalysisConfig` sınıf özniteliğiyle verildi (`imza_isleme_olc.py baslat`); ürün komutu `urun_kos.py`'ninkiyle aynı.
- Ön kayıtta "yerel ad kümesi değişen işlev" için ad haritası anıldı; `naming_map.json` yalnız işlev adı taşıyor, yerel ad kaydı `reconstructed/param_naming_map.json`'dan sayıldı.

### Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKAS1/`: en çok ≈ 2,7 GB (aynı anda en çok iki tam kol); her kol ölçüldükten sonra inceltildi (`ozet/betikler/incelt.sh`; toplam 6 285 604 KB silindi, `ozet/incelt.log`). Paket sonunda `ozet/` dışı silindi (591 460 KB: inceltilmiş kollar, `olcum/` derleme ara ürünleri 181 MB, `mut_harness/`). **Kalan: yalnız `ozet/`, 1,8 MB** (özet JSON'lar, günlükler, koşu künyeleri `ozet/kosu/`, betikler `ozet/betikler/`, mutasyon ve tam takım çıktıları). Worktree'deki geçici veri bağları kaldırıldı.

## PAKET BİTTİ
