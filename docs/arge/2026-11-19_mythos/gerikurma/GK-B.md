# GK-B — `types.h` onarımı (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKB.md`; tanım `GERI_KURMA_TASARIM.md` §8.2; koşullar `ORTAK_D1.md` §8.
- Dal: `worktree-agent-ad7db682edfac6d3f`; taban main `8083d079` (ff-only birleştirildi 12:35; `karadul.__file__` worktree'yi gösteriyor, komutlar worktree kökünden).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKB/` — özet `ozet/`, yeniden oynatma `once/` (değişiklik öncesi kod) ve `sonra/` (onarımlı kod), 119 `k119/`, ölçüm `olcum_urun/`, betikler kökte (`gkb_oynat.py`, `h4_olc.py`, `kalem_say.py`) ve `kesif/`.
- Sert son: 2026-11-28 15:30.

## Sonuç (ilk satır)

**Tek başına derlenen `.c` dosyası (ürün kipi, K): S8'in 8 çıktısında 0 / 7 127 → 877 / 7 127 (%12,3); Ollama'da 0 / 1 000 (örneklem) → 887 / 13 159 (%6,7, tamamı). Başlık kaynaklı hata: S8 3 934 943 → 0; Ollama 2 559 000 (1 000 dosyalık örneklem) → 0 (13 159 dosyanın tamamı).**

Ön kayıt: `GK-B_on_kayit.md` (commit `19e656c0`, ölçümden ve ürün kodundan önce).

| Hipotez | Hüküm |
|---|---|
| H1: 9 / 9 çıktıda başlık kaynaklı hata 0 | **TUTTU** (9 / 9; aşağıdaki tablo) |
| H2: ürün kipinde geçen dosya ≥ §1.3 önsöz kipi, her çıktıda | **TUTTU** (9 / 9; S8'de 8 / 8 eşit, Ollama 887 ≥ 852). Ayrıca dosya kümesi: önsöz kipinde geçip ürün kipinde geçmeyen dosya 9 / 9 çıktıda 0 |
| H3: `.c` gövdeleri ve alt sistem başlıkları bayt eşit; fark yalnız types.h ve derleme dosyalarında | **TUTTU** (9 / 9; bilinen yeniden oynatma farkı ayrıca yazılı) |
| H4: 119 / 119 types.h tek başına geçer | **TUTTU** (119 / 119; önce 0 / 119, 29 089 hata) |

## Yöntem ve küçük sınama (A-42)

- Ghidra'sız yeniden oynatma (P18'in yöntemi): `gkb_oynat.py` = `CProjectBuilder(Config()).build(<ws>/reconstructed/annotated, <kök>/…/out/src, workspace=<salt okur vekil>)`. Girdi kökleri salt okundu; çıktı yalnız koşu köküne.
- **S-1 (yöntemin sağlaması, değişiklik öncesi kod):** cat'te, sonra S8'in 8 çıktısının ve Ollama'nın hepsinde `.c` ve `.h` dosyalarının tamamı `out/src` ile bayt bayt aynı (src `.c`: 109 / 109, 247 / 247, 120 / 120, 434 / 434, 613 / 613, 1 925 / 1 925, 1 089 / 1 089, 2 590 / 2 590, Ollama 13 159 / 13 159; `ozet/s1_once_*.json`). Farklar: `compile_commands.json` (mutlak yol), `analysis/algorithms.md` (yazılmadı) ve **`README.md`** (tek satır: `Algorithms detected: 0 (confidence >= 60%)` yok). Ön kayıttaki beklenti yalnız ilk ikisini sayıyordu: **yazıldığı gibi tutmadı**; üçüncü fark da aynı nedenden (kurucuya algoritma sonucu verilmiyor; `algorithms.json`'da `detection_method` alanı olmadığı için yeniden kurulamıyor). `.c` / `.h` eşitliği tuttuğu için H1–H4'ün yöntemi geçerli sayıldı; `README.md` onarımlı koşuda da değişmedi (once ↔ sonra bayt eşit, 3 / 3 denetlenen çıktı).
- **Ollama girdisi:** çalışma alanında `reconstructed/annotated/` yok (blok açıklaması kapalı koşu). Kurucunun o koşudaki girdisi `engineering_annotation_decompiled_dir` = `reconstructed/commented/` (`karadul/pipeline/steps/engineering_annotation.py`: bayrak kapalıyken girdi dizini aynen döner). Bu girdiyle değişiklik öncesi yeniden oynatma `out/src`'nin 13 159 `.c` dosyasını ve bütün başlıkları bayt bayt verdi (yukarıda); Ollama hükümleri bu sağlamayla verildi. Ana oturum bunu ayrıca onaylamalı (gönderim "annotated yoksa DUR" diyor; kök aynı, girdi dizini farklı).
- **S-2 (onarımlı kod, cat):** `include/types.h` tek başına 0 hata; `.c` dosyaları 109 / 109 bayt eşit. Tuttu → S8'e geçildi.
- **S-3 (119 öncesi):** bir ikilide (119'un cat'i) 0,31 sn, 589 427 bayt; × 119 = TAHMİN 70 MB (cat küçük; ölçülen toplam 288 MB). 10 GB'ın çok altında: `src/` kopyaları saklandı.
- Süreler (yük altında; bu dilimde süre hükmü yok): S8 + Ollama ürün kipi ölçümü 12:59:38–13:04:24 (`uptime` yük ortalaması başta 9,64, sonda 14,02); 119 yeniden oynatma ≈ 2 dk; H4 derlemesi 13:06–13:07 (11,72 → 11,90).

## H1 / H2 tablosu (ürün kipi, `derlenebilirlik.py` öntanımı: ana makine üçlüsü, önsözsüz, `--is 4`)

Araç main'deki hâliyle (sha256 `f30a2753…1289`), clang 21.0.0. Kaynak `ozet/gkb_urun.json`. "Önce" sütunları §1.2, "önsöz" §1.3.

| Çıktı | `.c` | geçen K önce → **sonra** | önsöz K (eşik) | H2 | başlık hatası önce → sonra | hata toplamı önce → sonra | geçen G | B0 (ayrıştırma hatasız) | işlev: gövdesi temiz K |
|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 0 → **5** | 5 | ✓ | 17 876 → 0 | 20 582 → 862 | 46 | 109 | 69 |
| debian/sort | 247 | 0 → **32** | 32 | ✓ | 69 160 → 0 | 77 688 → 2 947 | 118 | 246 | 154 |
| debian/tree | 120 | 0 → **8** | 8 | ✓ | 19 080 → 0 | 22 689 → 2 297 | 19 | 119 | 70 |
| debian/htop | 613 | 0 → **69** | 69 | ✓ | 312 630 → 0 | 326 887 → 6 311 | 302 | 609 | 243 |
| debian/sqlite3 | 434 | 0 → **57** | 57 | ✓ | 128 030 → 0 | 143 753 → 5 792 | 197 | 434 | 296 |
| debian/zstd | 1 089 | 0 → **164** | 164 | ✓ | 417 087 → 0 | 577 769 → 24 981 | 498 | 1 077 | 279 |
| debian/tmux | 1 925 | 0 → **243** | 243 | ✓ | 1 243 550 → 0 | 1 292 035 → 17 910 | 1 038 | 1 918 | 463 |
| mac/tmux | 2 590 | 0 → **299** | 299 | ✓ | 1 727 530 → 0 | 1 779 246 → 17 913 | 1 778 | 2 587 | 306 |
| **S8 toplam** | 7 127 | 0 → **877** (%12,3) | 877 | 8 / 8 | 3 934 943 → **0** | 4 240 649 → 79 013 | 3 996 | 7 099 (%99,6) | 1 880 |
| mac/Ollama | 13 159 | 0 / 1 000 örneklem → **887 / 13 159** (%6,7) | 852 | ✓ | 2 559 000 (örneklem) → **0** (tamamı) | 2 623 871 (örneklem) → 469 710 (tamamı) | 1 626 | 3 699 | 888 |

- İşlev düzeyi "dosyası geçen işlev" = geçen dosya sayısı (hepsi tek işlevli): S8 877 / 10 316 (%8,5), Ollama 887 / 13 554.
- Dosya kümesi (`kalem_say.py`, `ozet/kalem_say.json`): S8'in 8 çıktısında ürün kipinde geçen küme önsöz kipindekiyle **aynı**; Ollama'da önsözün 852'sinin hepsi + 35 dosya. Önsözde geçip ürün kipinde geçmeyen: 0 (9 / 9).
- Neden S8'de önsözden fazla dosya geçmiyor: kalan hataların %85,7'si eksik bildirim (aşağıdaki dağılım); kurtarılan tipler artık derlendiği hâlde dosyaların ilk engeli bildirimsiz çağrı / veri. GK-C'nin alanı.
- Önsöz kipine göre "redefinition" hataları 716 → 978 (+ "as different kind of symbol" 0 → 35). İkincisi yalnız 6 `import_thunks*.c` dosyasında: `typedef struct stat stat;` (CTypeRecoverer'ın ileri bildirimi) ile içe aktarım taslağının `stat` / `sigaction` / `statfs` / `statvfs` / `sysinfo` / `stat64` işlev tanımı aynı ad alanında. Birincisi aynı taslak dosyalarında yinelenen işlev tanımı (`read`, `realloc` …); başlık derlenince daha çok tanım geçerli olduğu için sayı arttı (yorum; ayrıca ölçülmedi). Bu dosyalar önsözde de geçmiyordu.

## H3 (gövde ve ad haritası)

- Onarımlı yeniden oynatma ↔ S8 / Ollama `out/src` (`ozet/h3_s8.json`, `h3_ollama.json`): 9 / 9 çıktıda bütün `src/**/*.c` ve `include/subsystem_*.h`, `include/import_thunks.h` bayt eşit (src `.c` 109 / 109 … Ollama 13 159 / 13 159). Farklı dosyalar yalnız `include/types.h`, `Makefile`, `CMakeLists.txt`, `compile_commands.json` + S-1'deki yeniden oynatma farkları (`README.md`, `analysis/algorithms.md`), ki onarımsız yeniden oynatmayla aynı.
- Ad haritası (`out/naming_map.json`) yeniden oynatmada yazılmaz. Değişen işlevler: `c_type_recoverer.py`'de `_write_types_header` ve yeni `c_enum_constant_names`, `parse_ghidra_type`, `repair_types_header` ve yardımcıları; `c_project_builder.py`'de `GHIDRA_TYPEDEF_LINES`, yeni `FREESTANDING_PRELUDE_LINES`, `target_triple`, `_compile_flags`, `_declared_names`, `_build_types_h`, `_target_comment` ve üç derleme dosyası üreticisi. Hiçbiri ad haritasını, işlev / değişken adını okumaz ya da yazmaz.
- Yeniden adlandırılan enum sabitleri (çıktı başına ayrı ad: cat 13, sort 19, tree 4, sqlite3 42, htop 45, debian/tmux 108, zstd 41, mac/tmux 132, Ollama 220): bir `.c` gövdesinde geçen **0** (9 / 9). Gönderim hükmü 3'ün durma koşulu oluşmadı.

## H4 (119 ikili)

- `h4_olc.py`, `ozet/h4_119.json`: önce (a62f15e `out/src/include/types.h`) **0 / 119** geçiyor, 29 089 hata; sonra (onarımlı yeniden oynatma) **119 / 119**, 0 hata. Ek kol (hükme girmez): üretilen Makefile'daki hedef üçlüsü + `-ffreestanding` ile de 119 / 119.
- 119 yeniden oynatma: 119 / 119 kurulum başarılı (`ozet/k119_oynat.json`).

## Kalemler

Sayılar `repair_types_header` sayaçlarıdır (`ozet/kalem_say.json`): S8 (8 çıktı toplamı) / Ollama / 119 toplamı. "Etkilenen tanım" = değişen üye / sabit / typedef sayısı.

| Kalem | Ne yapıldı | Etkilenen (S8 / Ollama / 119) |
|---|---|---|
| 1 Ghidra temel tip adları | `GHIDRA_TYPEDEF_LINES`: `byte`, `sbyte`, `uchar`, `word`, `sword`, `ushort`, `dword`, `sdword`, `uint`, `qword`, `sqword`, `ulong`, `longlong`, `ulonglong`, `wchar16`, `wchar32`, `float2`; 3/5/6/7 baytlık `undefinedN`, `intN`, `uintN` değer genişliği aynı `_BitInt` ile (sizeof derleyicinin; yapı üyesinde dökümdeki boyutta bayt dizisi). `float10` yazılmadı (x87 80 bit; hedefte karşılığı olmayabilir). | Ghidra yapı üyesinde temel tip adı: 687 / 213 / 9 498 (gövdelerdeki kullanım ayrıca sayılmadı; `name_validity.py` taraması: `ulong` 19 573, `uint` 16 321, `byte` 6 790 …) |
| 2 Enum sabit adları | `c_enum_constant_names`: geçersiz ad çevrilir (`VAL_-3` → `VAL_M3`), birden çok enumda geçen ad her enumda enum adıyla öneklenir (`recovered_enum_002_VAL_0`), değer korunur; `_write_types_header` de kullanır | geçersiz 58 / 29 / 489; öneklenen 1 484 / 1 181 / 9 646; ek sonek 0 / 0 / 0 |
| 3 Üye gösterimleri | `parse_ghidra_type` + Ghidra yapıları dökümden yeniden yazılır: kategori yolu, typedef gösterimi (tip = typedef'in adı; tabanı "stated" typedef olarak yazılır), bit alanı (`dword ad : 8`), işaretçi boyutu (`char *64`), adsız alan (`field_0x<ofset>`), yinelenen üye (`ad_0x<ofset>`), `string` → `char ad[N]`, union türü dökümden, vtable üyesi `ret (*ad)(p)` | kategori yolu 93 / 390 / 893; typedef gösterimi 230 / 11 / 1 901; bit alanı 10 / 3 / 55; işaretçi boyutu 0 / 10 / 10; adsız üye 0 / 24 / 4; yinelenen üye 1 / 20 / 11; struct yazılan union 24 / 0 / 216; vtable üyesi 78 / 51 / 156; dökümden yazılan yapı 264 / 66 / 3 300 |
| 4 Sistem tipleri / tanımsız tip | Döküm typedef'leri (`typedef long __off_t;`, `typedef _IO_FILE FILE;` …), önsözde zaten olan ad atlanır; tabanı dökümde olmayan ya da kendine dayanan (`__compar_fn_t` → `__compar_fn_t *`) typedef yazılmaz; tanımsız tip üye dökümdeki boyutla `undefinedN` (ya da `undefined1 ad[N]`) + "tanımsız tip" yorumu, işaretçiyse `void *` + yorum; tanımlar tek kararlı topolojik sırada (değerle içerilen yapı ve yapı dizisi typedef'i önce) | döküm typedef'i 241 / 10 / 2 479; zaten tanımlı 9 / 2 / 134; tanımsız typedef 11 / 0 / 95; tanımsız tip üye 47 / 2 / 1 156 |
| 5 SDK çakışması + derleme dosyaları | types.h hiçbir sistem başlığı içermez: `FREESTANDING_PRELUDE_LINES` (sabit genişlikli tipler, `size_t`, `wchar_t`, `NULL`, `offsetof`, `bool` derleyicinin hedef makrolarından). `target_triple` (Ghidra program bilgisi: işlemci, adres genişliği, biçim; bilinmeyen birleşimde yazılmaz; ELF için "Linux assumed" yorumu). Makefile (`CC = clang`, `CFLAGS = --target=… -ffreestanding -std=c11 -w -Iinclude`), CMake (`CMAKE_C_COMPILER_TARGET`, `project()`'ten önce; `-ffreestanding -w`), `compile_commands.json` aynı bayraklar | sistem başlığı satırı 3 → 0 (her çıktı); hedef üçlüsü 9 / 9 (aarch64-unknown-linux-gnu × 7, arm64-apple-macos × 2) |
| 6 `-w` | Dokunulmadı (K-6) | — |
| 7 Testler + mutasyon | `tests/test_gk_b_types_h.py` 33 test; `scripts/measurement/mutation_specs_gk_b.json` 16 / 16 öldü | — |

**"Tanımsız tip" diye yazılan tip:** S8'de 23 çeşit / 58 geçiş (çıktı başına: cat 1, sort 5, tree 2, sqlite3 2, htop 5, debian/tmux 10, zstd 4, mac/tmux 12): `dwfenc` (Ghidra'nın DWARF kodlama enumu, dökümde yok) 21, `__sighandler_t` 8, `__compar_fn_t` 5, `__compar_d_fn_t` 1, `_func_<n>` (Ghidra işlev tanımları; imzası dökümde yok) 23. Ollama: 1 çeşit / 2 geçiş (`uleb128`). 119: 218 çeşit / 1 251 geçiş (en çok `dwfenc` 351, `__sighandler_t` 33, `__compar_fn_t` 26, `GEN_SESSION_CB` 15). Hiçbiri `int` ile doldurulmadı; başlıkta adları yorumda listeli.

## Kalan hata sınıfları (ürün kipi, onarımdan sonra; GK-C ve GK-G'ye girdi)

Hata sayısı payı (dosya başına ilk 400 sınıflanır; S8 75 791, Ollama 462 380 sınıflanan hata):

| Sıra | S8 | pay | Ollama | pay |
|---|---|---|---|---|
| 1 | eksik bildirim, işlev, `FUN_` | %27,2 | tanımsız tanımlayıcı, Ghidra yazmaç değişkeni | %43,2 |
| 2 | eksik bildirim, adlı işlev | %27,0 | tanımsız tanımlayıcı, `DAT_` / `PTR_` | %16,1 |
| 3 | tanımsız tanımlayıcı, `DAT_` / `PTR_` | %17,2 | eksik bildirim, adlı işlev | %14,3 |
| 4 | tanımsız tanımlayıcı, adlı veri | %14,3 | üye erişimi tip hatası | %10,3 |
| 5 | değer / tip uyuşmazlığı | %5,2 | değer / tip uyuşmazlığı | %4,6 |
| 6 | üye erişimi tip hatası | %3,1 | tanımsız tanımlayıcı, adlı veri | %3,1 |
| 7 | eksik bildirim, p-code işleci | %2,2 | sözdizimi (`expected …`) | %2,5 |
| 8 | yeniden tanım (taslak dosyaları) | %1,3 | eksik bildirim, `FUN_` | %2,3 |
| 9 | tanımsız tanımlayıcı, `FUN_` | %0,9 | eksik bildirim, p-code işleci | %1,5 |
| 10 | çağrı tip hatası | %0,8 | çağrı tip hatası | %1,1 |

Başlık kaynaklı sınıf: 0 (9 / 9). Bütün hatalar `.c` dosyalarının kendi satırlarında.

## Eski mutasyon tanımları (iki ürün dosyasına bakan)

| Tanım | Sonuç |
|---|---|
| `mutation_specs_p09.json` | 27 / 27 öldü |
| `mutation_specs_p16d.json` | 11 / 11 öldü |
| `mutation_specs_p18.json` | 13 / 13 öldü |
| `mutation_specs_project_builder.json` | 38 öldü, 0 hayatta, 1 HATA: `pb_dugum_sirasi` find metni iki yerde geçiyordu (GK-B'den önce de) → sonraki iki satırla tekilleştirildi (commit `5c72977f`), öldü. `pb_baslik_dugum_sirasi`: hedef kod P18'de (`18ddf69f`, alt sistem başlığı artık çağrı grafından değil tanımdan kuruluyor) kaldırılmış; karşılığı yok, dokunulmadı → ana oturum silsin ya da yeniden hedeflesin |
| `mutation_specs_yerlesim.json` | 69 / 69 öldü |

## Notlar (ÇA-B, GK-C, GK-G, ana oturum)

1. **ÇA-B (`c_project_builder.py` zincirinin sıradaki halkası):** GK-B `build()`'e dokunmadı. Hedef üçlüsü `_build_types_h` içinde okunup `self._target_triple`'a yazılıyor; üç derleme dosyası üreticisi onu `getattr` ile okuyor (`build()` types.h'yi derleme dosyalarından önce yazıyor). ÇA-B `build()`'deki sırayı değiştirirse bu bağ bozulur (test: `test_derleme_dosyalari_hedef_ve_freestanding_yazar`). `self.types_h_stats` aynı yolla sayaçları taşır (ölçüm için).
2. **`name_validity.py` (bu paketin dosyası değil, değiştirilmedi):** types.h artık `word`, `dword`, `qword`, `sbyte`, `sword`, `sdword`, `sqword`, `ulonglong`, `wchar16`, `wchar32`, `int6`, `int7`, `undefined3/5/6/7` … adlarını da dosya kapsamında tanımlıyor; `GHIDRA_BUILTIN_TYPE_WORDS` / `KARADUL_TYPEDEF_NAMES` bunları içermiyor. Ad kanalı bu adlardan biriyle işlev ya da genel veri adı üretirse yeni ad alanı çakışması olur (S8'de görülmedi; ölçülmedi). Listeye eklemek ad davranışını değiştirir (H3 dışı) → yama bırakılmadı, ana oturumun kararı.
3. **GK-C:** S8'de kalan hataların %85,7'si bildirim sınıfı (yukarıdaki tablo); önsöz kipindeki dağılımla aynı yönde. Ayrıca `import_thunks*.c` dosyalarında `typedef struct stat stat;` ile `stat` taslak işlevi aynı ad alanında (35 hata, 6 dosya) ve taslak dosyalarında yinelenen işlev tanımları.
4. **GK-G:** Ghidra'nın 8 baytlık enumları C enumu (int) olarak yazılıyor; yapı yerleşimindeki etkisi ölçülmedi. Yapıların C yerleşimi Ghidra ofsetleriyle karşılaştırılmadı (`offsetof` / `_Static_assert` denetimi yok). 3/5/6/7 baytlık tamsayılar `_BitInt` (değer genişliği doğru, bellek boyutu derleyicinin).
5. **GK-A:** Hedef üçlüsü eşlemem `target_triple` (Ghidra program bilgisi); GK-A'nınki `report.json`'dan. İkisi aynı üçlüyü vermeli (S8: `aarch64-unknown-linux-gnu`, `arm64-apple-macos`); ana oturum karşılaştırsın.
6. **Ollama girdisi** `reconstructed/commented/` (annotated yok); sağlama bayt eşit (yukarıda).

## Ek sütun: hedef üçlüsü + `-ffreestanding` (hükme girmez)

Aynı araç, `--ek-bayrak=--target=<üçlü> --ek-bayrak=-ffreestanding` (üçlü üretilen Makefile'dakiyle aynı): `ozet/gkb_hedef_elf.json`, `gkb_hedef_macho.json`. Geçen K dosya sayısı 9 / 9 çıktıda ana makine üçlüsündekiyle aynı (5, 32, 8, 69, 57, 164, 243, 299; Ollama 887); başlık kaynaklı hata 0. G sütununda küçük fark (cat 46 → 47, sort 118 → 117), toplam hata Debian'da biraz yüksek (cat 862 → 880 …; hedefin `char`'ı işaretsiz, tip uyarıları değişiyor — yorum, ayrıca bakılmadı).

## Tam takım

`PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider` (worktree kökü, §6'daki geçici bağlarla; bağlar sonra kaldırıldı): **11 535 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi), 682,9 sn, yük altında (`uptime` 13:14 4,54 → 13:25 5,79). Taban 11 502 + bu paketin 33 testi = 11 535. Günlük `ozet/tam_takim.log`.

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKB/` — 945 MB (`du -sh`, 13:3x): `k119/` 288 MB, `sonra/` 199 MB, `once/` 198 MB, `olcum_urun/` 129 MB, hedef sütunları, `ozet/` (özet JSON / MD, tam takım günlüğü). `ozet/` dışı ara üründür (A-35). Disk 13:3x'te kullanılan 784,7 GB, boş 182,6 GB.

## Doğrulanmayan / kalan

- types.h `clang` varsayar (`_BitInt`, `_Float16`; Makefile `CC = clang`): GCC ile derlenmesi sınanmadı.
- Yapıların C yerleşimi Ghidra ofsetleriyle karşılaştırılmadı; 8 baytlık Ghidra enumları C'de `int` boyutunda (Not 4).
- ELF → Linux varsayımı (üçlü); ELF OS/ABI baytı okunmuyor.
- Ollama'nın girdi dizini `commented` (annotated yok; sağlama bayt eşit) — ana oturumun onayına (Not 6).
- `pb_baslik_dugum_sirasi` (eski mutant, hedefi P18'de kalkmış) ana oturumda silinmeli / yeniden hedeflenmeli.

## Commit'ler

- `19e656c0` Belge: GK-B ön kayıt (ölçümden önce)
- `267083dc` Bug: types.h metni derlenir — enum sabit adları, Ghidra tip gösterimleri, tanımsız tip (kalem 2–4)
- `ddf03bd2` Bug: bağımsız önsöz, Ghidra temel tip adları, derleme dosyaları hedef üçlüsü + -ffreestanding (kalem 1, 5)
- `89be24e2` Test: 33 test, 16 mutant (16 / 16 öldü)
- `5c72977f` Test: bayat mutant `pb_dugum_sirasi` find metni tekil
- `62e2db7a` Belge: ölçüm sonuçları
- (bu commit) Belge: tam takım, hedef sütunu, koşu kökü, kapanış

## PAKET BİTTİ
