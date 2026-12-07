# T-3 tasarımı — `c_type_recoverer`'ın küresel `undefined` eşlemesi

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T3.md` + `T3_opus.md`. **İlerleme:** `gerikurma/T-3.md`. **Ön kayıt:** `gerikurma/T-3_on_kayit.md` (bu belgeden sonra, ölçümden önce). Aşağıdaki bütün sayılar keşif sayımıdır (hüküm 1; S8 tabanı `ANA/s8_taban_21583a47`, ürün kodu bugünkü main'le aynı; Ghidra'sız; araç `scripts/arge/gerikurma/tip_esleme_olc.py say | davranis | isabet`, döküm `T3/ozet/olcum/`).

## 1. Sorun (koddan)

`_UNDEFINED_DEFAULTS` (beş satır) `_propagate_types_v2`'de `global_replacements`'ın tamamıdır; işçi (`_apply_types_to_text`) onu `_UNDEFINED_DEFAULTS`'un üstüne yazar ve işlev başına değişimden (`"undefined8 v"` kalıpları) SONRA dosyanın bütün kod sözcüklerine tip konumunda uygular. Projenin kendi `types.h`'si (`c_project_builder.py`; S8'in sekiz çıktısında da var) `typedef uint8_t undefined;` ve `typedef uint32_t undefined4;` diyor: eşleme iki satırda başlıkla çelişiyor.

## 2. Sayım (hüküm 1; keşif)

| Satır | Hedef | S8 geçiş (`src` → `typed`) | Dosya | Genişliği değiştiren | İşareti `types.h`'den farklı | DWARF (Debian 7, yerel bildirim) |
|---|---|---|---|---|---|---|
| `undefined1` | `uint8_t` | 3 521 | 1 111 | 0 | 0 | 22 yargı: sınıf 16, tam 15 |
| `undefined2` | `uint16_t` | 843 (+1 başka adım) | 210 | 0 | 0 | 9 yargı: sınıf 2 |
| `undefined4` | `int32_t` | 10 971 (+52 başka adım) | 2 323 | 0 | **10 971** | 176 yargı: sınıf 150; DWARF tamsayıların 110'u `4:u`, 39'u `4:s` → `int32_t` tam 39, `uint32_t` olsa 110 |
| `undefined8` | `uint64_t` | 27 366 (+15 başka adım) | 4 960 | 0 | 0 | 574 yargı: **sınıf 70** (DWARF işaretçi 339, yapı 126, dizi 36, tamsayı 70, kayan 3) |
| `undefined` | `uint64_t` | **980** | 303 | **980** | 0 | `undefined *` → `uint64_t *` 20 yargı: işaretçi 12 (gösterilen 1 bayt 5, 8 bayt 1); `undefined **` 14 yargı: işaretçi 12 |

Düz `undefined`'ın 980 geçişi (bağlam : yıldız): dönüşüm `(undefined *)` 293, `(undefined **)` 168; yerel `undefined *v` 212, `undefined **v` 164; bellek erişimi `*(undefined **)` 58, `*(undefined ***)` 43, **`*(undefined *)` 4** (zstd `FUN_00120040` satır 235 / 240, `FUN_00120768` satır 50 / 55); dönüş tipi 33; parametre 4; yerel dizi 1 (`mac/tmux FUN_10000bc04`, `undefined auStack_1a8[N]`: dizi boyu 1 → 8 kat).

**Davranışa ulaşan aday (metin düzeyi; `davranis`):** 50 geçiş — yerel `undefined *` üstünde adım (`v ± k`, `v[i]`, `v++`, `v += k`) 41; `undefined **` üstünde ikinci deref / indis 4; erişim genişliği 4; dizi boyu 1. (Düzeltme 12:55, ön kayıttan sonra, yalnız keşif sayımı: ilk sürüm `(undefined *)x[i]`'yi "dönüşüm sonrası adım" sayıp 60 geçiş / 46 dosya vermişti; sonek indis dönüşümden önce bağlanır, adım değildir; `dddb5273`.) Kalan 930 geçiş yalnız aktarım / dönüşüm / işaretçi yüklemesi (gösterilen tür değişir, üretilen kod değişmemeli; hüküm 2'de nesne koduyla sınanır). (T-1'in 35'i `typed` üstünde ve yalnız tek yıldızlı 206 bildirimde sayılmıştı; bu sayım `src` üstünde ve bütün bağlamlarda.)

**Derlenebilirlik kesişimi (taban K4P / K5P; ölçüm kolu, `--hedef urun`; taban 1 945 / 2 869 aynen yeniden üretildi):** etkilenen 303 dosyanın K4P'de 30'u, K5P'de 53'ü geçiyor; aday 46 dosyanın K4P'de yalnız 4'ü (cat `FUN_001034e0`, `FUN_00106050`; sort `FUN_00111190`; mac/tmux `FUN_100062e50`), K5P'de 7'si (+ Debian tmux `FUN_0018c980`, zstd `FUN_00117d80`, mac/tmux `FUN_100075768`). **Dört `*(undefined *)` erişiminin iki dosyası da derlenmiyor** (K4P ve K5P): K2 onlarda hükümsüz kalır (derlenmeyen birim); kanıt yalnız metin ve tip anlamıdır.

## 3. Adaylar

| Aday | Kural | Genişlik | Derlenebilirlik (öngörü) | K2 (öngörü) | İsabet (öngörü) | Yan etki |
|---|---|---|---|---|---|---|
| **G** | `undefined` → `uint8_t` | 980 → 0 | düşen beklenmez: tür `types.h`'nin `undefined`'ıyla aynı genişlikte; önsözdeki Ghidra imzası (`undefined *`) ile tanım artık aynı tür → az sayıda kazanılan olabilir | adım / genişlik farkı olan derlenebilen işlevlerde önce `fark_var` → sonra azalır; aktarım işlevlerinde nesne bayt eşit | `undefined *` gösterilen genişlik doğru 1 / 12 → 5 / 12 | XTRIDE'ın üstüne yazma kuralı `uint8_t` ile `uint64_t`'yi aynı sayıyor (ikisi de "özgül"): T-2'nin adımına giden girdi sınıfı değişmez |
| **Ç** | düz `undefined` eşlemeden çıkar (Ghidra tipi kalır) | 980 → 0 (`types.h`: `uint8_t`) | G ile aynı (aynı typedef) | G ile aynı (aynı kod) | yargılanmaz (bilgisiz sınıf kalır) | XTRIDE `undefined`'ı "özgül değil" sayıp ÜSTÜNE YAZAR (`xtride_typer._non_specific`; kendi `undefined → char *` / `bool` tablosu): 376 yerel bildirim T-2'nin alanına açılır; ad kanallarının girdisi değişir |
| **G+İ** | G + `undefined4` → `uint32_t` | 980 → 0 | işaret değişimi 10 971 geçişte karşılaştırma / kaydırma / genişletmeyi değiştirebilir: öngörülemez | yeni `fark_var` olası | DWARF tam 39 → 110 / 176 | ayrı pakette, K2 ile |
| **S** (`undefined8`) | kalsın / eşlemeden çıksın / bağlama göre | — | — | — | sınıf 70 / 574 | aşağıda |

**Seçim: G.** Gerekçe ölçümden: (1) G ve Ç aynı kodu üretir (projenin `types.h`'si `undefined`'ı `uint8_t` tanımlıyor; S8'in sekiz `types.h`'sinde de var) — ikisinin farkı yalnız metin ve sonraki adımların girdisi; (2) Ç, 376 yerel bildirimi XTRIDE'ın üstüne yazma kuralına açar (T-2'nin adımı; bu paketin kapsamı dışı ve ölçülmemiş bir değişiklik), G açmaz; (3) G'nin yazdığı tür projenin başlığıyla aynı genişlik ve işarette. İşaret satırı (`undefined4`) ve `undefined8` satırı bu paketin uygulamasına girmez (gönderim hüküm 6: bu paketin uygulaması genişlik hatasıdır).

## 4. `undefined8` satırı (S) — tasarım hükmü: bağlama göre; uygulama ayrı pakette

- **Kalsın** (bugün): sınıf 70 / 574 doğru; kod değişmez.
- **Eşlemeden çıksın** (`undefined8` kalır; `types.h`: `uint64_t`): üretilen kod aynı, metin dürüst; ama XTRIDE `undefined8`'i özgül saymaz → 27 366 geçişin bildirim olanları T-2'nin üstüne yazma alanına açılır. T-2 kapanmadan ölçülemez.
- **Bağlama göre (öneri):** yalnız `*(T *)(v + k)` / `*(T *)v` biçiminde taban olarak kullanılan ve tamsayı işlemine (çarpma, bölme, kaydırma, karşılaştırma sabitle) girmeyen `undefined8 v` → `uint8_t *`; gerekçe: `uint8_t *` üstünde `v + k` adımı tamsayı toplamasıyla aynı (1 bayt), yani davranış korunur ve sınıf (işaretçi) DWARF'ın çoğunluğuyla (339 / 574) uyuşur. Gösterilen tür yine yanlış olabilir (DWARF'ta çoğu yapı); bu, K-1'in (yapı bağlama) işidir. Ölçüm: aynı `say` / `isabet` + K4P / K5P + K2 (davranış korunmalı: `v + k`'nın adımı ve `*(T *)` erişimi değişmez). Ayrı paket, ayrı ön kayıt.

## 5. Uygulama (G)

- Yeni alan `binary_reconstruction.tip_esleme = "eski" | "genislik"` (öntanım `eski`; yama `docs/arge/2026-11-23_dalga1/yamalar/T3__config.py.patch`; `config.py`'ye dokunulmaz).
- `c_type_recoverer.tip_eslemesi(kip)` kipin eşlemesini verir; `tip_esleme_kipi(config)` alanı `getattr` ile okur (alan yoksa ya da geçersizse `eski`, geçersizde uyarı). `_propagate_types_v2` `global_replacements`'ı `tip_eslemesi(tip_esleme_kipi(self.config))`'ten kurar; işçi bu sözlüğü `_UNDEFINED_DEFAULTS`'un üstüne yazdığından kip işçiye argümanla taşınır (işçinin imzası değişmez; önceki ajanın "kip işçiye argümanla taşınmalı" notu bu yolla karşılanır).
- `eski`'de `global_replacements` aynı sözlüktür → çıktı bayt eşit (S8 sekiz ikili, `s8_esitlik.py`).
- Dokunulmayan ayrı bulgu (kapsam dışı): `_TYPE_SIZES["undefined"] = 8` (`_same_width` için) düz `undefined`'ı 8 bayt sayıyor; 2a katmanı düz `undefined` bildirimine 8 baytlık tür yazabilir. S8'de bu yol hiç ateşlemedi (`typed`'da düz `undefined`'ın 980 geçişinin 980'i eşlemenin `uint64_t`'si; "başka adım" 0): bugün etkisiz, ayrı satır.

## 6. Ölçüm planı (ön kayıtta sayılarla)

1. Yeniden oynatma (`tip_esleme_olc.py oynat --kip genislik`): son çıktıda (`out/src`) eşlemenin yazdığı `uint64_t`'ler, `src`'deki düz `undefined` belirtecine hizalananlar, `uint8_t` olur; gölge kök `T3/oynat_genislik/`. Ardından K4P / K5P (`derle_olc.sh`).
2. Nesne kodu: K4P / K5P'de iki kolda da geçen etkilenen dosyalar K2 profiliyle iki kez derlenir (taban ↔ G); işlev baytları karşılaştırılır; farklı olanlarda yükleme / saklama komutunun boyu (`ldrb` ↔ `ldr`) ve adım sabiti.
3. K2 (main'in `oykun.py`'si; `donusum_olc.py k2` yolu): derlenen aday işlevler + tohumlu 30 "kullanım yok" işlevi, taban ve G nesnesi ↔ özgün ikili.
4. Ürün koşusu S8 (`genislik` kipi; zaman kalırsa): K4P / K5P, genişliği değişen geçiş, ad hattı kapısı (`ad_bagi_olc.py`), oynatmanın ürünle eşitliği (`tip_esleme_olc.py kiyasla`).
