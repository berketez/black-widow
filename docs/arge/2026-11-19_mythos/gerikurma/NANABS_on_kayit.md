# NANABS — ön kayıt (ölçümden ÖNCE; 9 Aralık 2026, ~13:00)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/NANABS.md`. İlerleme `gerikurma/NANABS.md`. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/NANABS/`.

## 1. Sayım (keşif; kod değişmeden, ön kayıttan önce yapıldı)

Taban `ANA/s8_taban_e5205d18` (bayrak kapalı ürün çıktısı, 7 127 `.c`). Ölçüm kolu bugünkü main koduyla (`31a95d8a`'nın APFS klonu `NANABS/kod_once/`), `urun_onsoz_olc.py olc --hedef urun`, 12:41–12:44 (yük 7–10).

| Ölçüm | K4P | K5P |
|---|---|---|
| Derlenen dosya (önce) | **1 945** | **2 869** |
| İlk hatası işleç sınıfı (`ghidra_pcode_isleci`) | **2** (`FUN_00116d00` çıplak `NAN`; `compareRealNumbers` `NAN(…)`) | **3** (+ `FUN_0013c468` çıplak `NAN`) |
| Herhangi bir işleç hatası taşıyan dosya | 13 (htop 12, Debian tmux 1) | 13 |
| İşleç hatası | 25 (htop 23, tmux 2) | 25 |

Kayan nokta geçişleri (decompile metni; `pcode_isleci_olc.py envanter` + metin taraması):

| Belirteç | Biçim | Geçiş | Dosya | İkili | Argüman / bağlam tipi |
|---|---|---|---|---|---|
| `NAN(x)` | işleç (FLOAT_NAN) | 9 | 4 | htop | hepsi `double` (`len`, `len_2`, `dVar18`, `*__src`, `__src[1]`, `count`, `dval`) |
| `NAN` | sabit (`printc.cc` push_float) | 15 | 9 (8'i yalnız sabit) | htop | `double` / `float` hedefe atama |
| `ABS(x)` | işleç (FLOAT_ABS) | 2 | 1 | Debian tmux | `double` (`__x - __y`) |
| `INFINITY` | sabit (`-INFINITY`) | 1 | 1 (`NAN`'lı dosya) | htop | `double` |
| `SQRT`, `CEIL`, `FLOOR`, `ROUND`, `POPCOUNT`, `-NAN` | — | 0 | 0 | — | — |

Çakışma (adı desene uyan program işlevi): 0. İşleç hatası taşıyan 13 dosyanın 11'inde ilk hata başka sınıf (`cagri_tip`, `deger_tip_uyusmazligi`, `uye_erisimi_tip` …): başlık bu dosyaları derlenir kılmaz.

**Yapısal engel (keşif):** `bildirim.birim_onsozu` işleç adını yalnız ÇAĞRILIYORSA `pcode_isleci` olarak işaretliyor; çıplak `NAN` / `INFINITY` hiçbir listeye girmiyor. `pcode_baslik` yalnız bu listeyi görüyor. Yalnız sabit `NAN` taşıyan 8 dosya bu yüzden benim dosyamla çözülemez: `bildirim.py`'ye yama gerekir (KE3'ün dosyası; dokunmuyorum): `docs/arge/2026-11-23_dalga1/yamalar/NANABS__bildirim.py.patch` (çağrısız `NAN` / `INFINITY` da `pcode_isleci`). İki kol ölçülür:
- **S (dal):** yalnız `pcode_baslik.py` (main'e girecek olan);
- **SY (dal + yama):** yamanın koşu kökündeki kod klonuna uygulandığı kol (worktree'ye uygulanmaz).

## 2. Anlam (kaynaktan; kurulu Ghidra 12.1.2, sha256'lar ilerleme dosyasında)

| Belirteç | Kaynak | Anlam | Başlıktaki karşılık |
|---|---|---|---|
| `NAN(x)` | `typeop.cc` 1777–1783 (`TypeOpFloatNan`: ad `NAN`, çıktı `TYPE_BOOL`, girdi `TYPE_FLOAT`); `opbehavior.cc` 610–618 → `float.cc` 521–528 `opNan` (`getHostFloat` 228–254: üs en büyük ve kesir ≠ 0 → NaN); `pcodedescription.html` FLOAT_NAN 2847–2884 (çıktı 1 bayt, girdi her boy) | x NaN ise 1 | `_Bool` dönen `__builtin_isnan`, `_Generic` ile `float` / `double` / `long double` |
| `ABS(x)` | `typeop.cc` 1825–1831 (`TypeOpFloatAbs`); `opbehavior.cc` 670–678 → `float.cc` 590–596 `opAbs` (`fabs`); `pcodedescription.html` FLOAT_ABS 2622–2660 (girdi = çıktı boyu; NaN → NaN) | mutlak değer | `__builtin_fabs{f,,l}`, dönüş tipi girdinin tipi |
| `NAN` / `-NAN` | `printc.cc` 1443–1487 `push_float` (1460–1465: NaN sınıfı → `NAN`, işaret biti 1 → `-NAN`; yük ve sessiz / sinyalli ayrımı basılmaz) | bir NaN değeri | `static const float NAN = __builtin_nanf("")` (sessiz NaN, işaret 0; `<math.h>`'taki tip) |
| `INFINITY` / `-INFINITY` | `printc.cc` 1454–1459 (üs en büyük, kesir 0) | ±∞ | `static const float INFINITY = __builtin_inff()` |
| Basım biçimi | `printc.hh` 320 / 326 (`opFloatNan` / `opFloatAbs` → `opFunc`: işlev sözdizimi); 327, 331–333 (`SQRT`, `CEIL`, `FLOOR`, `ROUND` → `opFunc`); 328–330 (`INT2FLOAT`, `FLOAT2FLOAT`, `TRUNC` → tip dönüşümü) | | |

Başlığa girmeyen: `SQRT` / `CEIL` / `FLOOR` (anlam kaynakta açık ama S8'de 0 geçiş: K2 ile sınanamaz), `ROUND` (eşitlikte yuvarlama yönü kaynakta doğrulanmadı), `TRUNC` / `INT2FLOAT` / `FLOAT2FLOAT` (C çıktısında işlev olarak basılmaz), `POPCOUNT` (S8'de 0).

Bilinen kalan risk: (a) NaN yükü: Ghidra basımda yükü siliyor, başlık varsayılan sessiz NaN yazıyor (özgün sabit başka yüklü NaN ise bit düzeyinde fark; davranışta NaN sınıfı aynı); (b) `ABS` NaN girdide: Ghidra'nın öykünmesi (`float.cc` `getHostFloat` → `fabs` → `getEncoding`) yükü kanonikleştirir, donanım `fabs` yükü korur; ikisinde de çıktı işareti 0 olan NaN.

## 3. Beklentiler (TAHMİN; aralıklı)

| Kod | Ölçüt | Beklenti |
|---|---|---|
| N1 | İlk hatası işleç olan dosya (ölçüm kolu) | **S:** K4P 2 → 1, K5P 3 → 2 (yalnız sabit `NAN` dosyaları kalır). **SY:** K4P 2 → **0**, K5P 3 → **0** |
| N2 | Herhangi bir işleç hatası taşıyan dosya | **S:** 13 → 8 (aralık 7–9). **SY:** 13 → **0** |
| N3 | Derlenen (ölçüm kolu) | K4P 1 945 → TAHMİN 1 946 (1 945–1 948); K5P 2 869 → TAHMİN 2 870 (2 869–2 872); S ve SY aynı (yalnız sabit `NAN` taşıyan dosyaların hepsinde başka hata var) |
| N4 | Düşen dosya | **0** (S ve SY; K4P ve K5P) |
| N5 | Ürünün kendi çıktısı (Ghidra'sız yeniden oynatma, ürün komutlarıyla `-fsyntax-only`), `onsoz` ve `donusum` | ölçüm koluyla dosya dosya aynı (K4P ↔ `onsoz`, K5P ↔ `donusum`); önce → sonra aynı artış |
| N6 | Önsöz değişimi | yalnız `NAN` / `ABS` / `INFINITY` geçen birimlerde (S: htop 4 + tmux 1 = 5 birim; SY: 13); öbür 7 114 birimin önsözü ve 6 ikilinin önsöz kümesi özeti bayt eşit; var olan makroların metni bayt eşit (altın özet) |
| N7 | Bayrak kapalı | ürün çıktısı bayt eşit (adım koşmaz; `pcode_baslik` yalnız `geri_kurma` adımında) |
| N8 | Anlam sınaması (kendi C programımız, UBSan; bağımsız Python başvurusu) | `NAN` / `ABS` / sabitler: geçen / toplam, kalan **0**; NaN, ±0, ±∞, alt normaller, en büyük, sinyalli NaN dahil; tamsayı / işaretçi argüman derleme hatası |
| N9 | K2 (yeni geçen işlevlerin hepsi; TAHMİN 1–3 işlev) | başlıktan kaynaklanan yeni `fark_var` **0** |
| N10 | Mutasyon | ≥ 6 (planlanan 10: `isnan` tersi, NaN sabiti değeri, NaN sabiti yok, INFINITY işareti, `fabs` işareti, tip sonek takası, `_Generic` öntanımlı (süzgeç yok), `NAN` dönüşü `int`, `ABS` dönüşü `double`, ad deseninde `INFINITY` yok); hepsi ölür |
| N11 | Ad hattı | decompile metni değişmez (yalnız önsöz): `src/` bayt eşit |
