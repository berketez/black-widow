# GK-G1 — P-code işleçleri için başlık (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKG1.md`; koşullar `ORTAK_D1.md` §12 (3 Aralık eki). Model: Opus.
- Dal: `worktree-agent-a174489ddb5b2fba4`; `git merge --ff-only 2c6b9f57` → `2c6b9f57` (08:08). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKG1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_716ae688/` (S8; bayrak kapalı ürün çıktısı; `BITTI` 08:17'de var), Go ağırlıklı kök `ANA/ollama_ba_kapali/` (yalnız sayım).
- Başlangıç 08:08; `uptime` 08:08 yük 4,03 / 5,06 / 7,35 (14 çekirdek; dört paket birlikte). Ölçümler 08:19–08:43 arasında yük 6–14 altında. Sert son 09:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Envanter (S8 + Go kökü) | bitti 08:18 (ön kayıt §1; `ozet/envanter/`, `ozet/envanter_ollama/`) |
| 2 | Anlam kaynakları | bitti 08:24 (aşağıda) |
| 3 | Ön kayıt | `c9083e7e` (08:24; taban kolları K4 / K5 08:19–08:22'de ölçülmüştü, başlıklı kol ölçülmemişti) |
| 4 | Başvuru gerçeklemesi + sınama tablosu | `c2b37141` |
| 5 | `pcode_baslik.py` + anlam sınaması | `28b8ce7f` (1 756 / 1 756) |
| 6 | Ölçüm kolu → S8 (A-42: önce cat, sort) | `fc78cb69`; küçük sınama tuttu (08:28), S8 K4P / K5P 08:28–08:32 |
| 7 | `birim.py` bağlaması → ürün çıktısı = kol | `2b2b7b30`; ürün komutlarıyla 1 945 = K4P 1 946 − 1 (hedef üçlüsü; aşağıda) |
| 8 | K2 örneklemi | `323bd7de` (örneklem aracı); K2 08:38–08:40; 21 fark çiftinin hepsi incelendi |
| 9 | Mutasyon | `e0aa1862`; 26 / 26 öldü; eski tanımlardan 30 / 30 |
| 10 | Tam takım | 12 985 / 69 / 0 (08:50) |

## Anlam kaynakları (kurulu Ghidra 12.1.2; ağ kapalı, bellekten alınmadı)

Kök `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC/`. C++ kaynakları `Ghidra/Features/Decompiler/src/decompile/cpp/`.

sha256:
- `typeop.cc` `fe420fa6…1d8`
- `opbehavior.cc` `b8a1363a…10e`
- `printc.cc` `1b492992…f807`
- `docs/languages/html/pcodedescription.html` `be654242…9c9b`

| İşleç | Ad + genişlik eki (`typeop.cc`) | Anlam (`opbehavior.cc`) | Biçimsel tanım (`pcodedescription.html`) | Çıktı / girdi metatipi (`typeop.cc`) |
|---|---|---|---|---|
| CONCAT*xy* (PIECE) | `TypeOpPiece::getOperatorName` 2050: `CONCAT` + boy(in0) + boy(in1) | `OpBehaviorPiece::evaluateBinary` 753: `in1 << 8·boy(in2) \| in2` (in0 en anlamlı) | PIECE 535–583 | `TypeOpPiece::getOutputToken` 2065–2073: düğüm int / uint ise o, değilse `TYPE_UINT` |
| SUB*xy* (SUBPIECE) | `TypeOpSubpiece::getOperatorName` 2129: `SUB` + boy(in) + boy(out); ikinci argüman bayt kaydırma sabiti | `OpBehaviorSubpiece::evaluateBinary` 760: `(in1 >> 8·in2) & maske(out)`; `in2 ≥ 8` ise 0 (64 bit modeli) | SUBPIECE 584–634 | `TypeOpSubpiece::getOutputToken` 2144–2160: alan / düğüm tipi biliniyorsa o, tipsiz düğümde `TYPE_INT` |
| ZEXT*xy* | `TypeOpIntZext::getOperatorName` 1124: girdi + çıktı boyu | `OpBehaviorIntZext::evaluateUnary` 252: değer aynen | INT_ZEXT 1012–1055 (çıktı girdiden büyük) | 1118: çıktı `TYPE_UINT`, girdi `TYPE_UINT` |
| SEXT*xy* | `TypeOpIntSext::getOperatorName` 1150 | `OpBehaviorIntSext::evaluateUnary` 267: `sign_extend(in, 8·boy(in)−1)` | INT_SEXT 1056–1100 | 1144: çıktı `TYPE_INT`, girdi `TYPE_INT` |
| CARRY*x* | `TypeOpIntCarry::getOperatorName` 1342: girdi boyu | `OpBehaviorIntCarry::evaluateBinary` 324: `in1 > ((in1 + in2) & maske)` (işaretsiz taşma) | INT_CARRY 1203–1251 | 1335: çıktı `TYPE_BOOL`, girdi `TYPE_UINT` |
| SCARRY*x* | `TypeOpIntScarry::getOperatorName` 1358 | `OpBehaviorIntScarry::evaluateBinary` 331: aynı işaretli iki girdinin toplamının işareti farklıysa 1 | INT_SCARRY 1252–1300 | 1351: çıktı `TYPE_BOOL`, girdi `TYPE_INT` |
| SBORROW*x* | `TypeOpIntSborrow::getOperatorName` 1374 | `OpBehaviorIntSborrow::evaluateBinary` 347: işaretleri farklı iki girdinin farkının işareti in1'inkinden farklıysa 1 | INT_SBORROW 1301–1351 | 1367: çıktı `TYPE_BOOL`, girdi `TYPE_INT` |
| LZCOUNT | eksiz (`TypeOpLzcount` 2618–2619) | `OpBehaviorLzcount::evaluateUnary` 789: `count_leading_zeros(in) − 8·(8 − boy(in))`; `address.cc` 1029 `count_leading_zeros` (0 → 64) | LZCOUNT 679–721 | 2619: çıktı `TYPE_INT`, girdi `TYPE_UNKNOWN` |
| POPCOUNT | eksiz (2612) | `OpBehaviorPopcount` 783 | POPCOUNT 635–678 | yazılmadı: S8'de çağrı yok (K2 ile sınanamaz) |
| NAN / ABS / … | kayan nokta | — | — | yazılmadı; `printc.cc` 1464: `NAN` ayrıca NaN sabiti olarak da basılır |

Basım (`printc.cc` / `cast.cc`): SUB ofset 0 ve basit tipte işlev değil dönüşüm olarak basılır (`cast.cc` `isSubpieceCast` 411); ZEXT / SEXT de `isZextCast` / `isSextCast` tutunca dönüşüm. Yani işlev biçimi daha çok ofset ≠ 0, 16 baytlık ya da yapı / dizi düğümlerinde görünür.

İşaret seçimi: CONCAT / SUB'un çıktı tipi adda yazmaz. Başlık Ghidra'nın tipsiz düğüm öntanımını kullanır: CONCAT işaretsiz, SUB işaretli. Kalan risk ön kayıt §3'te; K2 örnekleminde ölçüldü: 21 fark biriminin hiçbirinde işaret seçimi derlenen kodu değiştirmiyor (aşağıda).

## Başlık (`karadul/reconstruction/gerikurma/pcode_baslik.py`)

- **Biçim:** anlam `static inline __attribute__((always_inline, unused))` işlevde, ad ince bir işlev biçimli makroda (`#define CONCAT44(a, b) __gkg1_CONCAT44(__GKG1_TAM(a), __GKG1_TAM(b))`).
  - Neden işlev: parametre sabit genişlikli İŞARETSİZ tip (≤ 8 bayt `unsigned long long`, üstü `unsigned __int128`). Değer düğüm genişliğine maskelenir (işaretli argümanın dönüşümü modulo 2^n: tanımlı). Kaydırmalar tip genişliğinin altında kalır (SUB'da ofset ≥ girdi boyu ise 0). Yani tanımsız davranış yok: anlam sınaması UBSan açıkken temiz.
  - Neden makro da: tek başına işlev, kayan nokta argümanı sessizce keser. `__GKG1_TAM` süzgeci `_Generic` ile `float` / `double` / `long double` argümanı derleme hatası yapar. İşaretçi / dizi / yapı argümanı derleyicinin kendi hatasıdır.
  - Neden `always_inline`: K2 profili `-fno-inline`. Gömülmezse nesnede yardımcı çağrısı kalır ve öykünmede özgün ikiliyle eşleşmeyen bir çağrı olayı doğar.
- **Yazılan:** CONCAT*xy* (x + y ≤ 16), SUB*xy* (y < x ≤ 16), ZEXT / SEXT*xy* (x < y ≤ 16), CARRY / SCARRY / SBORROW*x* (x ≤ 16), LZCOUNT (girdi boyu `sizeof`'tan; yalnız 4 / 8, başkası derleme hatası).
  - 8 baytı aşan genişlik yalnız hedefte `__int128` varsa yazılır (Ghidra adres genişliği 64).
  - Ek, birden çok geçerli bölünüşe çözülürse (`CONCAT112`) yazılmaz: "belirsiz ek".
- **Dönüş tipi:**

  | İşleç | Dönüş tipi |
  |---|---|
  | ZEXT | çıktı boyunun işaretsiz tipi |
  | SEXT | işaretli |
  | CONCAT | işaretsiz |
  | SUB | işaretli (y bayttan işaretle genişletilir) |
  | CARRY / SCARRY / SBORROW | `_Bool` |
  | LZCOUNT | `int` |

  1 / 2 / 4 / 8 / 16 dışındaki boylar bir üst C tipinde taşınır (değer aynı).
- Başlık yalnız birim önsözünün `pcode_isleci` dediği çağrılar için, önsözün SONUNA eklenir. Bunlar `bildirim.birim_onsozu`'nun programın kendi işlevi olmadığını belirlediği adlardır. Sıra ada göredir; yinelenen ad bir kez yazılır.

## Sonuçlar

İlk satır sayıları (S8, 7 127 dosya):

| Ölçüm | önce | sonra |
|---|---|---|
| Ürünün kendi çıktısı, bayrak kapalı (K0; 08:42 ölçüldü) | 906 | aynı (adım koşmaz; `src/` bayt eşit) |
| Ürünün kendi çıktısı, bayrak `onsoz` | 1 913 (çıkarım) | **1 945** (ölçüldü) |
| Ölçüm kolu K4 → K4P | 1 914 | **1 946** |
| Ölçüm kolu K5 → K5P | 2 826 | **2 870** |

- **Bayrak `onsoz`, "sonra" (ölçüldü):** ürün komutlarıyla derlendi; `compile_commands.json`'daki `-c` → `-fsyntax-only`, hedef üçlüsü komutta.
- **Bayrak `onsoz`, "önce" (çıkarım, ölçülmedi):** 1 913 = K4 1 914 − 1. Gerekçe:
  - K4'te geçen her dosyanın önsözü başlıksızdır (işleç çağıran dosya başlıksız derlenmiyor).
  - Ürün ile K4P arasındaki tek fark aşağıdaki hedef üçlüsü dosyası. O dosya K4'te de geçiyor ve başlıksız.

### Ön kayıt ölçütleri

| Kod | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| G1 | ilk hatası işleç: K4 94 → ≤ 10; K5 122 → ≤ 10 | K4 94 → **2**; K5 122 → **3** (kalan hepsi `NAN`) | tuttu |
| G2 | herhangi bir işleç hatası: 450 → ≤ 10 | 450 → **13** (K4P ve K5P) | **tutmadı** |
| G3 | K4 → TAHMİN 1 934–1 947; K5 → TAHMİN 2 850–2 871 | K4 1 914 → **1 946** (+32); K5 2 826 → **2 870** (+44) | tuttu |
| G4 | düşen 0 | K4 → K4P **0**; K5 → K5P **0** | tuttu |
| G5 | ürün = K4P, dosya dosya fark 0; önsözler bayt eşit | ürün 1 945, K4P 1 946: **1 dosya fark**; önsöz farkı **0 / 7 127**, küme özeti 8 / 8 eşit | **tutmadı** (fark başlıktan değil) |
| G6 | bayrak kapalı bayt eşit | adım değişmedi; `src/` ağaç özeti yazmadan önce = sonra = ANA tabanı, 8 / 8 | tuttu |
| G7 | anlam sınaması kalan 0 | **1 756 / 1 756**, kalan 0 (aile dağılımı aşağıda) | tuttu |
| G8 | başlıktan kaynaklanan `fark_var` 0 | **0** (6 `fark_var` + 15 `fark_var_arayuz` tek tek incelendi) | tuttu |
| G9 | ≥ 15 mutant, her aileye anlam mutantı, hepsi ölür | **26 / 26** öldü | tuttu |
| G10 | iki üretim bayt eşit | `geri_kurma/` ağaç özeti iki ayrı süreçte 8 / 8 eşit | tuttu |

- **G2 neden tutmadı:** kalan 13 dosyanın 12'si `NAN`, 1'i `ABS` taşıyor (dosya metninden doğrulandı). Ön kayıtta yalnız `NAN` / `ABS` ÇAĞIRAN dosyaları saymıştım (5). `NAN`'ın kayan nokta sabiti olarak çağrısız geçtiği 8 htop dosyasını atlamıştım. Bu dosyalar `eksik_bildirim_tanimlayici[ghidra_pcode_isleci]` sınıfında. Eşik yanlış konmuştu; yazılan işleçlerden hata kalmadı.
- **G5 neden tutmadı:** fark `debian/zstd` `src/subsystem_memory/FUN_001eb660.c`.
  - Bu dosya işleç çağırmıyor, önsözü başlıksız ve üç önsözde (K4, K4P, ürün) bayt eşit.
  - Ürün komutunda `--target=aarch64-unknown-linux-gnu` var; o hedefte `qsort` bildirimsiz kalıyor. Üçlüsüz derleme geçiyor (`fark_uclusuz_gecti: true`).
  - Yani fark ölçüm kolunun üçlüsüz derlemesinden. Bu paketten önce de vardı (çıkarım; yukarıda).
- **G7 aile dağılımı (geçen / toplam):** CONCAT 462 / 462, SUB 376 / 376, ZEXT 64 / 64, SEXT 64 / 64, CARRY 250 / 250, SCARRY 250 / 250, SBORROW 250 / 250, LZCOUNT 40 / 40.
  - Ayrıca 6 derleme hatası sınaması geçti: kayan nokta ×3, işaretçi, LZCOUNT 2 / 1 bayt.
  - Başlık `-Wall -Wextra` ile uyarısız derleniyor.
- **Ön kayıt §1'de bir sayım düzeltmesi (ölçüt değil):** "Ollama'da 16 baytı aşan genişlikli ad 22" yanlış. `cozumle` kuralıyla **36 ad / 1 877 çağrı** "genişlik desteklenmiyor".
  - Ollama'nın 81 adı: 42 yazılır (12 135 çağrı), 36 genişlik, 3 aile yazılmadı (POPCOUNT, NAN, ABS; 217 çağrı).

### Envanter (S8; tam tablo `ozet/envanter/envanter.md`)

- İşleç çağıran dosya 445 / 7 127; 2 945 çağrı; 39 ad.
- Aile başına çağrı:

  | Aile | Çağrı |
  |---|---|
  | CONCAT | 1 939 (21 ad) |
  | LZCOUNT | 800 |
  | ZEXT | 67 |
  | SUB | 57 |
  | SBORROW | 30 |
  | CARRY | 21 |
  | SCARRY | 10 |
  | SEXT | 10 |
  | NAN | 9 |
  | ABS | 2 |

- Çakışma (adı desene uyan program işlevi / proje tanımı): 0.
- Ürün önsözünde başlık alan birim **441**; yazılan (ad, birim) 917; yazılan ad 37.
  - Yazılmayan (ad, birim) 5, hepsi "aile yazılmadı": `NAN` 4, `ABS` 1.

### K4P'de hata sayısının artışı (düşen yok)

`hata_K` toplamı K4 43 641 → K4P 48 137. Artışın tamamı zstd'den (9 494 → 14 388; öbür yedi çıktıda azaldı). Kaynağı `uye_erisimi_tip` +5 903.

- Örnek: `FUN_0015fc20.c` 41 → 778 hata. Ghidra'nın kısmi erişim sözdizimi `NEON_sri_ret._14_2_` (`uint8_t[16]` üstünde üye erişimi) `CONCAT17(...)` argümanında geçiyor.
- Önce: `CONCAT17` bildirimsizdi ve clang argümanları denetlemiyordu.
- Sonra: argümanlar denetleniyor, önceden gizli hatalar görünüyor.
- O dosyalar önce de derlenmiyordu. Başlık yeni hata türetmiyor, gizli olanı açıyor.

### K2 örneklemi (A-46 düzeni; A-47: damga yok, yalnız rapor)

- **Havuz:** K4P'de yeni geçen 32 dosya + K5P'de yeni geçip K4P'de geçmeyen 12 dosya = 44 işlev / 44 dosya. "En az 30 ya da hepsi" kuralıyla hepsi alındı.
  - Aile başına işlev: LZCOUNT 23, CARRY 7, CONCAT 6, SBORROW 6, SEXT 2, SUB 2, SCARRY 2.
  - ZEXT'in yeni geçen işlevi yok: ZEXT taşıyan 17 dosya başka hatalarla hâlâ derlenmiyor.
- **Derleme:** GK-DÖ1'in korumalı düzeni (`donusum_olc.birimi_derle`, K2 profili `-O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline`, hedef üçlüsü). Önsöz K4P'ninki; K5P kümesinde kaynak dönüşümlü gölge metni. 44 / 44 derlendi.
- **Öykünme:** `donusum_olc.py k2` (Ghidra kuyruğu, `GKG1 k2:s8:pcode`, 08:38:51 başladı, 78 sn). Hüküm imzası `22d93348eeddcba8`.

  | Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | hükümsüz |
  |---|---|---|---|---|---|
  | k4p_yeni | 32 | 3 | 13 | 1 | 15 |
  | k5p_yeni | 12 | 3 | 2 | 0 | 7 |

  Hükümsüz nedenleri: yerleştirme 6, adım bütçesi 3, kapsam 6, "değişmez veri kopyası gözlenebilire ulaştı" 7.

- **Başlık seçimleri sınaması** (`ozet/k2_varyant.json`): fark veren 21 birimin her biri dört başlıkla yeniden derlendi:
  - V0: olduğu gibi;
  - V1: SUB işaretsiz;
  - V2: CONCAT işaretli;
  - V3: LZCOUNT boyu hep 8.

  Sonuç:
  - V0 nesnesi aday nesnesiyle 21 / 21 bayt eşit.
  - V1 ve V2 **21 / 21 birimde nesneyi değiştirmiyor**: işaret seçimi bu farkların hiçbirine giremez.
  - V3 LZCOUNT taşıyan 8 birimde nesneyi değiştiriyor (beklenen; aşağıda).
- **`fark_var` (6) tek tek:**
  - **cat `FUN_00107410` (CARRY8), cat `FUN_001074e8` (SCARRY8 / SEXT816 / SUB168), sort `FUN_001137f0` / `FUN_001138c8` (aynı gnulib kodu).**
    - İki taraf da aynı girdiyle aynı adrese (`0x107780` / `0x113b60` = `xalloc_die`) ulaşıyor. Özgün kuyruk dalıyla, aday çağrıyla gidiyor (`kuyruk:değer ↔ çağrı:değer`).
    - İşleç sonucu dalı belirliyor ve iki taraf aynı dala giriyor. Fark çağrının biçiminde (dönmeyen işleve kuyruk dalı / `bl`). **Başlık değil.**
  - **zstd `FUN_001a2c60` (LZCOUNT).**
    - Özgün, `len_2 == 0` erken dönüşünden ÖNCE `ldrb w13,[x4,#0x2]` ile okuyor ve rastgele işaretçide boş sayfaya düşüyor.
    - Aday (clang -O1) yükü erken dönüşün arkasına taşımış, `-72` dönüyor. C anlamında bu okumanın tuzağı korunmaz.
    - LZCOUNT bu yolda yok. Özgün `clz w7,w7`, aday `clz x8,x8` + 32 düzeltmesi: 0 dışı girdide değer aynı, 0'da 32 = `clz w(0)`. **Başlık değil.**
  - **mac/tmux `screen_resize_cursor` (CONCAT44).**
    - Aday ilk günlük çağrısını (`FUN_10004cb14("%s: new size …")`) yapıyor. Özgün, aynı çağrının argümanlarını (bağlamdan işaretçi okumaları) hazırlarken boş sayfaya düşüyor.
    - Ghidra çağrının değişken argümanlarını yitirmiş.
    - CONCAT44 bu noktadan çok sonra (satır 97). **Başlık değil.**
- **`fark_var_arayuz` (15):**
  - Kanal d (8): dönüş yazmacı `x1` / `x1_32` farkı. 64 bit dönen işlevlerde `x1` artık değer.
  - Kanal b (7): çağrı anında argüman yazmacı farkı.
    - `__errno_location` / `___error` (argümansız; 4 birim): yazmaçlar artık değer.
    - `FUN_00184a10` tek argümanlı, fark `x1,x2`.
    - `FUN_00171b4c` Ghidra imzasıyla `void(void)`, fark `x0,x2`.
  - Hiçbirinde denetim akışı ayrışmıyor. Başlığın işareti nesneyi değiştirmiyor (V1 / V2). **Başlık değil.**

### Sahte değişkenler (madde 7; bildirim yazılmadı, yalnız sayıldı; `ozet/sahte_degisken.json`)

| Önek | geçiş | dosya | işleç çağıran dosyada |
|---|---|---|---|
| `extraout_` | 900 | 79 | 39 |
| `unaff_` | 228 | 17 | 3 |
| `in_` | 221 | 59 | 6 |
| `register0x` | 101 | 51 | 0 |

`ghidra_yazmac_degiskeni` hatası taşıyan dosya: K4P'de 51 (44'ünde ilk hata), K5P'de 51 (46'sında).

### Ürün bağlaması ve işçi süreç

- `birim.pcode_basligi_ekle` tek tanım. Ürün (`birim.onsozler`) ve ölçüm kolları K4P / K5P (`urun_onsoz_olc.pcode_uret`) onu çağırıyor.
- Kayda `pcode_baslik` sayacı yazılıyor: başlıklı birim, yazılan / yazılmayan işleç. `BIRIM_SURUMU` `gk-m1/2`.
- **İşçi süreç:** bu paketin kodu yalnız `GeriKurmaStep.run` → `birim.yaz` içinde, ana süreçte koşuyor. `steps/geri_kurma.py`, `birim.py` ve `pcode_baslik.py`'de süreç havuzu / `multiprocessing` / `subprocess` yok.
- **Ad hattı kapısı:** decompile metni değişmedi. Yeniden oynatmada `geri_kurma/` dışındaki proje ağacının özeti yazmadan önce = sonra = ANA tabanı (8 / 8). `src/`, `include/` ve ad haritaları bayt eşit.
- **Ölçüm kolu ile commit eşitliği:** K4P / K5P koşusu (08:28–08:32) commit'lenmeden önceki çalışma ağacıyla yapıldı. `birim.py` ve `urun_onsoz_olc.py` o andan sonra değişmedi; koşu `fc78cb69`'un koduyla aynı.

### Testler ve mutasyon

- `tests/test_gk_g1_pcode_baslik.py`: 19 sınama (anlam sınaması dahil). `tests/test_gk_m1_birim.py`'de bayat bir beklenti düzeltildi (modül sürümleri kümesine `pcode_baslik.py`).
- `mutation_specs_gk_g1.json`: 26 / 26 öldü. Her aileye en az bir anlam mutantı var:

  | Aile | Mutantlar |
  |---|---|
  | CONCAT | bit sırası, kaydırma genişliği, işaret |
  | SUB | işaretle genişletme, bit ofseti, ofset sınırı |
  | ZEXT | maske genişliği, işaret |
  | SEXT | işaret biti, işaret |
  | CARRY | `<=` |
  | SCARRY | işaret koşulu |
  | SBORROW | işlenen sırası |
  | LZCOUNT | genişlik, sıfır, boy kapısı |

  Ayrıca kayan nokta süzgeci, çözümleme (16 bayt sınırı, belirsiz ek, int128), ürün (başlık başta, başlıksız, sayaç) ve kol (başlıksız, K5P tabanı) mutantları.
- Eski tanımlardan `birim.py` / `urun_onsoz_olc.py`'ye dokunanlar: gk_m1 14 / 14, gk_c2 7 / 7, gk_kt 2 / 2, gk_do1 4 / 4, gk_vt2 3 / 3 öldü. Bayat `find` metni yok.
- Tam takım (08:39–08:50, yük 5,9 → 5,5): **12 985 geçti / 69 atlandı / 0 kaldı**. Taban 12 966 + bu paketin 19 sınaması. Veri dizinleri (`vendor`, `sigs`, `signatures*.json`, `signatures.lmdb`, `scripts/node_modules`) koşu süresince ana depodan geçici bağla alındı, sonra kaldırıldı.

## Sonraki adım için notlar (bu pakette yapılmadı)

- Kalan işleç hatası yalnız `NAN` (12 dosya, htop) ve `ABS` (1). Kayan nokta aileleri ayrı bir paket ister (`NAN` sabit olarak da basılıyor, `printc.cc` 1464).
- ZEXT taşıyan 17 dosya ve zstd'nin SIMD dosyaları başlıktan sonra da Ghidra'nın kısmi erişim sözdizimiyle (`x._14_2_`) derlenmiyor. Bu, işleç başlığından büyük bir sınıf (zstd'de +5 903 görünür hata).
- Ölçüm kolu üçlüsüz derliyor, ürün üçlüyle: `qsort` örneği (zstd) iki sayıyı 1 dosya ayırıyor.
- Başlıktaki yardımcı adlar (`__gkg1_*`, `__GKG1_TAM`) C'de uygulamaya ayrılmış ad biçiminde. Pratikte çakışmaz, `-Wall -Wextra` uyarı vermez; istenirse ayrılmamış bir öneke çevrilebilir.

## Disk ve kapanış

- Koşu kökünde `ozet/` dışı silindi: `olcum/` (284 MB), `urun/` (APFS klonları, `du` 513 MB), `k2aday/`, `varyant/`, `deneme/`, `k4p_gorunum/`. Kalan `ozet/` 2,0 MB.
- Arka planda açık iş yok.

## PAKET BİTTİ