# V-İ ön kaydı — `dokum_boylu` veri bildiriminin işareti

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/VI.md`; ilerleme `gerikurma/V-I.md`. Bu dosya kuralın etkisini ölçen hiçbir koşudan (K2, S8 derleme, bayt eşitlik, DWARF) ÖNCE commit'lenir. §0 keşiftir (hüküm 1; ürün kodu değişmeden, S8 tabanı `ANA/s8_taban_46847c4f`; araç `scripts/arge/gerikurma/isaret_olc.py say`, çıktı `VI/ozet/say_taban_46847c4f.json`).

## 0. Keşif (ön kayıttan önce yapıldı; etiket: KEŞİF)

- **(i) GK-E5'in izi yeniden üretildi:** `GKE5/ozet/vt3_isaret.py` saklı `vt3_k2_ab.json` üzerinde (imza `55659189d0b35b63`): `fark_var` 27, sıkı iz **23**, gevşek iz 24 (GK-E5'le aynı; `VI/ozet/i_iz_yeniden.json`). 23 sıkı izli çiftin karşılaştırdığı veri altı ad: zstd `DAT_00250010` (13 çift), `DAT_00250098` (6), `DAT_002517d8`, `DAT_00250d08`, `DAT_00250d40` (1'er), tree `DAT_001306f0` (1); hepsi `undefined4`, hepsi `dokum_boylu`.
- **(ii) Bilgi dökümde nerede:**
  - P-code dökümü (`static/ghidra_output/pcode.jsonl`) karşılaştırma işlemlerini HİÇ taşımıyor: `analysis.pcode_selective_ops` (`karadul/config.py` 708–714) yalnız `COPY, LOAD, STORE, CALL, CALLIND, RETURN, INT_ADD, INT_SUB, INT_MULT, INT_DIV, INT_AND, INT_OR, INT_XOR, INT_LEFT, INT_RIGHT, FLOAT_*, CBRANCH, PTRADD`. `INT_SLESS` / `INT_LESS` / `INT_SLESSEQUAL` / `INT_LESSEQUAL`, `INT_SRIGHT`, `INT_SDIV`, `INT_SREM`, `INT_SEXT` / `INT_ZEXT` dökülmüyor (S8'in sekiz dökümünün `mnemonic_distribution`'ında yoklar). `CBRANCH`'ın koşul işleneni bir `unique` düğüm; onu üreten karşılaştırma yok.
  - Dökümün `vars` alanı yalnız yerel / parametre simgeleri taşıyor; genel verinin işlevdeki çıkarılmış tipi (Ghidra'nın HighVariable'ı) dökülmüyor.
  - C metni: Ghidra'nın çözücüsü tipi kilitsiz (`undefinedN`) genel veriye işlev başına tip çıkarıyor; işlevde verinin bütün işarete duyarlı kullanımları işaretliyse tip `int` olur ve işaretli karşılaştırma **dönüşümsüz** (`3 < DAT_00250010`) yazılır. Ghidra'nın tip sırası işaretsizi işaretliden "özgül" saydığı için karışık işlevde tip `uint` olur ve işaretli kullanım `(int)DAT_…` dönüşümüyle yazılır. S8 sayımı (C'deki karşılaştırma biçimi × verinin yazmaç izi kararı): çıplak karşılaştırma 3 020 (işaretli kanıtlı veride 2 924, işaretsiz kanıtlıda 62, kanıtsız 26, karışık 8); `(int)` dönüşümlü 154 (152'si işaretli kanıtlı veride); `(uint)` dönüşümlü 0. Yani çıplak yazım iki işareti de taşıyabiliyor; işaret C metninden okunamaz.
  - **Ürün çıktısında bilginin kaldığı tek yer:** her `.c` birimin sonundaki özgün komut dökümü (`// --- DISASSEMBLY`, S8'de 8 / 8 ikilide bütün birimlerde var). Oradan yazmaç iziyle (adres kurulumu `adrp` / `add`, GOT yuvasından işaretçi, yüklenen değer → `cmp` ardından koşullu komut / işaret biti sınaması / işaretle genişleten yükleme / işaretli işlem) veri başına işaret kanıtı çıkarılabiliyor (`bildirim.isaret_kanitlari`; GOT yuvaları özgün ikiliden `veri_birimi.ikili_oku`).
- **(iii) Kapsam (S8; ikili başına bildirilen ad):** `dokum_boylu` tekil 748 (`undefined1` 127, `undefined2` 2, `undefined4` 205, `undefined8` 414), dizi (`[]`) 80; `dokum_erisim` 34. C'de işarete duyarlı kullanımı (karşılaştırma, `>>`, `/` `%`, genişleten dönüşüm) olan `dokum_boylu` tekil ad **113**: yazmaç izi hepsi işaretli **28**, hepsi işaretsiz **36**, karışık **2**, kanıtsız **47**. Duyarlı kullanımı olmayan tekil 635 (işaretsiz kanıtlı 96, kanıtsız 539). Kullanım sayısı (C): karşılaştırma 3 174, sağa kaydırma 20, bölme 2, genişleten dönüşüm 70 (örtük genişletme ÖLÇÜLMEDİ).
- **(iv) Yerel değişken ve parametre:** ürün `undefinedN` yerelleri ve parametreleri C'de `uintN_t` / `intN_t` olarak yazıyor (örnek: zstd `FUN_0012d928`'de P-code `undefined4 param_2` → C `int32_t param_2`); `undefinedN` bildirimli yerel / parametre S8 C metninde 0 (betik sayımı). Aynı kaybın yerel / parametrede sayımı §5'te ayrıca yapılacak (yalnız sayım; T-3'ün alanı).

## 1. Kural seçimi (karar tablosu)

Aday kurallar (gönderim hüküm 2):

- **(a) veri başına kanıt:** verinin yazmaç izindeki işarete duyarlı kullanımlarının hepsi işaretliyse bildirim işaretli, hepsi işaretsizse işaretsiz (bugünkü), karışıksa ya da kanıt yoksa bugünkü yazım kalır ve sayılır.
- **(b) küresel öntanım:** Ghidra'nın yazıcısının varsaydığı işaret bütün `dokum_boylu` bildirimlerine uygulanır.

**Seçim ölçütü (ölçümle; eşik):** (b) ancak S8'de C'de duyarlı kullanımı olan tekil `dokum_boylu` bildirimlerinden (b)'nin yanlış yöne çevireceği (yazmaç izi hepsi karşı işaretli) ad sayısı **0** ise seçilir; değilse (a). Ghidra'nın belgeli varsayımı (`TYPE_UNKNOWN` "işaretsiz tamsayı gibi") bugünkü yazımdır ve 28 adı yanlış bırakır; "çıplak = işaretli" varsayımı 36 adı yanlış çevirir (§0 (iii)). Keşif sayısıyla ölçüt (b)'yi eler → **(a) seçildi.** Bu seçim keşif verisiyle yapıldı (etiketli); kabul aşağıdaki §3'tedir.

**Karar tablosu (a)** — yalnız kural 3 (`dokum_boylu`, değer olarak kullanılan tekil bildirim, birebir eşleşme):

| yazmaç izi (projenin bütün birimleri) | yazım | kaynak / kural |
|---|---|---|
| ≥ 1 işaretli, 0 işaretsiz | `extern intN_t AD;` (N = 8 · bayt; tip kipte tanımlı değilse bugünkü) | `dokum_boylu_isaretli` / `3i` |
| ≥ 1 işaretsiz, 0 işaretli | bugünkü (`undefinedN`) | `dokum_boylu` / `3` |
| ikisi de | bugünkü; karışık sayılır | `dokum_boylu` / `3` |
| kanıt yok | bugünkü; sayılır | `dokum_boylu` / `3` |

Kapsam dışı: kural 5 (yalnız adres alınan `[]` bildirim; değer kullanımı yok), kural 4 (`dokum_erisim`; duyarlı kullanımı 3 ad, hepsi kanıtsız), yerel / parametre (T-3), karışık kullanım için dönüşüm (decompile metnine dokunmak). Eşik sabit: karşı yönde TEK kanıt kuralı durdurur; sonradan değişmez.

## 2. Bayrak

`analysis.geri_kurma_isaret = "kapali" | "kanit"`, öntanım `kapali` (yama `docs/arge/2026-11-23_dalga1/yamalar/VI__config.py.patch`; kod alanı `getattr(…, "kapali")` ile okur). `kanit`'ta `geri_kurma` adımı veri dökümüne `bildirim.ISARET_ANAHTARI` girdisini (kip + özgün ikilinin program içi GOT yuvaları) ekler; `birim.py` değişmez.

## 3. Beklentiler (ölçümden önce)

| # | ölçüm | beklenti | eşik / not |
|---|---|---|---|
| E1 | İşareti değişen bildirim (S8, ürün yolu; ikili başına ad) | **28** (TAHMİN aralığı 24–32) | keşifteki "C'de duyarlı + hepsi işaretli" sayısı; kural C duyarlılığına değil kural 3'e bakar |
| E2 | K2, GK-VT3 örneklemi (131 kimlik, `KARADUL_K2_E5=a,b`): 23 sıkı izli çiftin kaçı `fark_yok` | **15** (TAHMİN aralığı 8–23); 23'ün hepsi önsözde `int32_t` görür | kalan çiftler başka ayrışma (`arayuz`, başka `fark_var`) taşıyabilir |
| E3 | K2 N1: bayrak kapalıyken `fark_yok` olan çiftlerden bayrak açıkken `fark_var` olan | **0** | sert; 1 bile kabulü düşürür |
| E4 | 27 `fark_var`'ın bayrak açıkken `fark_var` kalanı | ≤ **8** (TAHMİN) | |
| E5 | S8 derlenen dosya, ürünün kendi çıktısı (yeniden oynatma), `onsoz` / `donusum` | 1 945 → **1 945**, 2 869 → **2 869**; düşen **0** | düşen her dosya incelenir |
| E6 | Bayrak kapalı ↔ bugünkü main, önsöz + `compile_commands.json` + kayıt, S8 | **8 / 8 bayt eşit** (`onsoz` ve `donusum`) | |
| E7 | Ad hattı: `src/`, ad haritaları, decompile metni | fark **0** (önsöz yalnız `geri_kurma/`'ya yazılır) | 0 ise `ad_bagi_olc.py` koşulmaz |
| E8 | DWARF (Debian 7): işareti çevrilen bildirimlerde kaynak tipi işaretli | yargılanabilenlerin **≥ %90**'ı (TAHMİN) | yargılanabilen pay ayrı yazılır |
| E9 | Mutasyon | ≥ 8 mutant, hepsi öldürülür | aşağıdaki liste |

## 4. Mutant listesi (`scripts/measurement/mutation_specs_vi.json`)

1. `isaret_karari`: karışık → işaretli (`if i and u` koşulu bozulur).
2. `kosul_sinifi`: `gt` işaretsiz kümeye kayar.
3. `blok_kanitlari`: GOT yuvası çözümü atlanır.
4. `blok_kanitlari`: çağrı sonrası yazmaç silme atlanır.
5. `isaret_uygula`: kural 3 denetimi kalkar (kural 5'e de uygulanır).
6. `isaret_uygula`: `tipler` denetimi kalkar.
7. `isaret_girdisi`: kip denetimi kalkar (kapalıyken de uygular).
8. `geri_kurma.isaret_bayragi`: öntanım `kanit` olur.
9. `blok_kanitlari`: işaretle genişleten yükleme işaretsiz sayılır.
10. `ISARETLI_KARSILIK`: `undefined4` → `uint32_t`.

## 5. Ek sayım (yalnız sayım; kabul ölçütü değil)

Yerel değişken / parametre: P-code dökümünde `undefinedN` tipli yerel / parametrenin C'deki tipi (`uintN_t` / `intN_t`) ve özgün komut dökümünde aynı sabitle işaretli dal izi — T-3 için sayı.
