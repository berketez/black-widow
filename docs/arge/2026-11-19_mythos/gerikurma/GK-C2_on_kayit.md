# GK-C2 ön kaydı — ürün kipinde birleşik ölçüm (onarılmış `types.h` + birim önsözü)

Yazıldı: 2026-11-28 19:0x, ölçümden ÖNCE (bu dosyanın commit'i hiçbir K0 / K0i / K1 / K2 clang koşusundan ve tip kümesinin derleyici sağlamasından önce). Hükümler `docs/arge/2026-11-23_dalga1/gonderim/GKC2.md`; koşullar `ORTAK_D1.md` §9. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Künye

- Kod (commit `2c823ac4`; sha256): `karadul/reconstruction/gerikurma/tip_kumesi.py` `3a3ffed2…1015c`, `scripts/arge/gerikurma/urun_onsoz_olc.py` `f27541f0…fb20`. İçe aktarılan, değiştirilmeyen: `bildirim.py`, `onsoz_olc.py`, `derlenebilirlik.py` (`f30a2753…d1289`; GK-0 / GK-B / GK-C ile aynı ölçüm aracı). GK-A'nın `scripts/measurement/gk_derlenebilirlik.py`'si kullanılmaz: K0 ve K1'in sağlaması GK-B / GK-C'nin `derlenebilirlik.py` ile ölçtüğü sayılara karşıdır; aynı sınıflama kuralını göstermenin en kısa yolu aynı aracı kullanmak.
- Derleyici: `/usr/bin/clang` = Apple clang 21.0.0, ana makine üçlüsü (`arm64-apple-darwin27.2.0`); yalnız `-fsyntax-only`; eşzamanlı 4; dosya zaman aşımı 60 sn. GK-B'nin H1 / H2 sayıları da ana makine üçlüsüyle ölçüldü (hedef üçlüsü sütunu GK-B'de ek sütundu; aynı geçen K).
- Girdiler (salt okunur): proje = onarımlı yeniden oynatma `ANA/dogrulama/gkb/s8/<anahtar>/out/src` (8 çıktı) ve `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`; bildirim kaynakları (`ghidra_functions.json`, `symbols.json`) özgün çalışma alanlarından `ANA/s8_taban_534e252b/<anahtar>/ws/workspaces/*/*/static` ve `ANA/ollama_ba_kapali/ws/workspaces/*/*/static`. Kıyas kökleri: GK-B `GKB/olcum_urun/<etiket>/dosyalar.jsonl`, GK-C `GKC/ozet/` (salt okunur).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKC2/`.

## 2. Kollar (donduruldu)

Üçü de ürün kipi: projenin `include/types.h`'si ETKİN, GK-0 önsözü YOK, `-D_TYPES_H_` YOK.

| Kol | Dosya başına ek bayrak | Bilinen tip kümesi |
|---|---|---|
| K0 (sağlama) | yok (`.c` dosyası olduğu gibi; GK-B'nin ölçümü) | — |
| K0i (denetim) | `-include <proje>/include/types.h` | — |
| K1 | `-include types.h -include <birim önsözü>` | GK-C'deki gibi: `onsoz_olc.onsoz_kipi_tipleri()` |
| K2 | `-include types.h -include <birim önsözü>` | `tip_kumesi(types.h metni)` (o çıktının) |

- Önsöz GK-C'nin `bildirim.evren_kur` + `birim_onsozu`'yla, GK-C'deki girdilerle (birim metinleri + `ghidra_functions.json` + `symbols.json`) üretilir; kural değiştirilmez. `types.h`'nin `-include` ile önce verilmesinin nedeni: önsöz bildirimleri `types.h`'nin tiplerini anar; `.c`'nin kendi `#include "types.h"` satırı başlık korumasıyla boşa düşer. K0i bunun etkisiz olduğunu gösterir.
- **Tip kümesi kuralı** (`tip_kumesi.py`): typedef adları (eksik yapıyı gösterse de); yalnız C tip sözcüklerinden oluşan nesne benzeri makro (`#define bool _Bool`); dosya kapsamında tanımlı (`etiket_tam`) ya da yalnız anılan / ileri bildirilen (`etiket_eksik`) `struct X` / `union X` / `enum X`, GK-C'nin yazımıyla. Yorum ve dizgi atılır (GK-B'nin "tanımsız tip" yorumundaki adlar girmez); enum sabiti, makro, üye adı, işlev / nesne adı girmez. Parametre listesinde anılan etiket (prototip kapsamı) girmez.
- **Çakışma sayımı** (gönderim hüküm 5; hiçbiri giderilmez): (a) *yazılan*: önsözde yazılan bildirimin adı `types.h`'de sıradan bir ad (tip / enum sabiti / makro / nesne) — sınıf `<islev|veri>~<sınıf>`; (b) *sessiz*: bildirim.py'nin tip kümesi yüzünden yazmadığı bildirim (aynı ad hem tip hem işlev / veri; GK-B'nin `stat` örneği) — aynı evrenle, yalnız iki atlama (`birim_onsozu`'nun tip adı atlaması, `evren_kur`'un veri süzmesi) kapalıyken üretilen ikinci önsözle farkı sayılır (ikinci önsöz ölçülmez). Ayrıca derleyicinin önsözde ve `types.h`'de verdiği hata sınıfla sayılır.

## 3. Ölçümden önce bilinen (yalnız ayrıştırıcı; clang yok, önsöz üretilmedi)

`GKC2/kesif/tip_envanter.py` → `tip_envanter.json` (9 `types.h`, 19:0x):

| Çıktı | küme | typedef | tip makrosu | etiket tam / eksik | enum sabiti | makro | nesne | GK-C'nin en sık 12 eksik tipinden kapsanan |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 140 | 118 | 1 | 21 / 0 | 224 | 22 | 0 | 5 |
| debian/sort | 205 | 160 | 1 | 44 / 0 | 291 | 22 | 0 | 6 |
| debian/tree | 141 | 118 | 1 | 21 / 1 | 146 | 22 | 0 | 7 |
| debian/sqlite3 | 169 | 146 | 1 | 21 / 1 | 373 | 22 | 0 | 7 |
| debian/htop | 220 | 176 | 1 | 42 / 1 | 352 | 22 | 0 | 9 |
| debian/tmux | 237 | 194 | 1 | 42 / 0 | 686 | 22 | 0 | 9 |
| debian/zstd | 195 | 165 | 1 | 28 / 1 | 469 | 22 | 0 | 5 |
| mac/tmux | 262 | 215 | 1 | 45 / 1 | 586 | 22 | 0 | 6 |
| mac/Ollama | 320 | 247 | 1 | 66 / 6 | 1 408 | 22 | 0 | 2 (`ID`, `SEL`) |

- Testler ve mutasyon (gönderim sırası 1) ön kayıttan önce koşuldu: 25 test geçti; mutasyon 15 / 15 öldü (H7'nin sonucu bu yüzden ölçümden önce biliniyor; aşağıda yine yazılı).
- K2'nin `tip_eksik` sayımı (H3) ölçümden önce HESAPLANMADI (önsöz üretimi ölçüm koşusunun parçası).

## 4. Hipotezler

Taban sayılar: GK-B (`GK-B.md` H1 / H2 tablosu; ürün kipi geçen K) cat 5, sort 32, tree 8, htop 69, sqlite3 57, zstd 164, debian/tmux 243, mac/tmux 299 (S8 877), Ollama 887. GK-C (`GK-C.md` sonuç tablosu; önsöz kipi bildirimli geçen K) cat 34, sort 86, tree 15, htop 132, sqlite3 75, zstd 329, debian/tmux 414, mac/tmux 546 (S8 1 631), Ollama 1 047; `tip_eksik` yazılmayan çağrı çifti S8 2 177, Ollama 145.

- **S0 (A-42 küçük sınama, debian/cat; dört kol):** K0 geçen 5 ve başlık kaynaklı hata 0; K0i dosya dosya K0'a eşit; K1'in önsöz kümesi özeti GK-C'nin cat özetine eşit (`5111f60b…`); K1 ≥ K0 ve K2 ≥ K0 (birleşik kol sağlama kolunun altına düşmez). Biri tutmazsa S8'in kalanı ve Ollama KOŞULMAZ; neden ayrılır ve yazılır.
- **M1 (K1 sağlaması, eşiksiz değil):** K1'in önsöz kümesi özeti 9 / 9 çıktıda GK-C'ninkine eşit ve K1'in yazılmayan çağrı sayımları GK-C'nin E2'siyle aynı (aynı birimler + aynı dökümler + aynı tip kümesi → aynı önsöz). Tutmazsa fark nedeniyle yazılır; K1 o çıktıda "GK-C'nin önsözü" diye okunmaz.
- **H1 (sağlama):** K0, 9 / 9 çıktıda GK-B'nin geçen K sayısını verir ve başlık kaynaklı hata 0. Ek: dosya başına `hata_K` GK-B'nin `olcum_urun` kaydıyla 9 / 9 eşit. K0i = K0 (9 / 9, dosya dosya). **TAHMİN:** tutar.
- **H2:** K2'de geçen K her çıktıda GK-C'nin bildirimli sayısına eşit ya da fazla; tutmayan çıktı nedeniyle yazılır. **TAHMİN:** 9 / 9 tutar (olasılık yüksek, dayanak: GK-B'de ürün kipinde geçen küme önsöz kipindekinin üst kümesi; K2'nin önsözü GK-C'ninkinin üst kümesine yakın). Risk: önsöz bildirimi ↔ `types.h` adı çakışması ve K1'in önsöz kümesinde olup `types.h`'de olmayan tip adları.
- **H3:** K2'de `tip_eksik` yüzünden yazılmayan çağrı çifti S8 toplamında ≤ 217 (2 177'nin %10'u), Ollama'da ≤ 14 (145'in %10'u). **TAHMİN:** S8'de TUTMAZ (TAHMİN 150–600 çift, %7–%28: GK-B'nin tanımsız bıraktığı tipler — `__sighandler_t`, `__compar_fn_t`, Ghidra'nın `_func_<n>` işlev tipleri — ve mac/tmux'un `types.h`'sinde olmayan ObjC `ID` / `SEL`); Ollama'da tutar (TAHMİN 0–20; `ID` / `SEL` Ollama'nın `types.h`'sinde var).
- **H4:** geriye gitme 0 — K0'da geçip K1 ya da K2'de düşen dosya yok (varsa çakışma sınıfıyla tek tek). **TAHMİN:** 0 / 0 (K0'da geçen birim bildirimsiz derlendiğine göre önsözü yalnız kendi tanımının kopyasını taşır; risk: veri simgesi ↔ enum sabiti adı).
- **H5:** tip kümesinin her adı derleyici sağlamasından geçer, 9 / 9 çıktıda hepsi: typedef adı / tip makrosu için `typedef AD __gkc2_sina;`, etiket için aynı satırda `-Wvisibility` hataya yükseltilmiş `void __gkc2_sina(struct X *);` (etiket dosya kapsamında görünmüyorsa hata). Tek satırlık dosya `-include types.h` ile, `-fsyntax-only -std=c11`. Eşiksiz ek: etiket_tam için `sizeof` geçer, etiket_eksik için geçmez; geri çağırma — başlıkta geçen, kümede olmayan her ad ve etiket toplu dosyada tip olarak sınanır, geçen ("kümede olmayan ama tip") sayılır (derleyicinin öntanımlı `__…__` makroları ayrı). **TAHMİN:** 9 / 9; geri çağırmada kaçan 0.
- **H6 (belirlenimcilik):** iki ayrı üretimde (ayrı okuma, ayrı evren) tip kümesi, K1 ve K2 önsöz kümelerinin özetleri eşit, 9 / 9. **TAHMİN:** tutar.
- **H7:** mutant ≥ 8, hepsi ölür. (Ön kayıttan önce koşuldu: 15 / 15.)

**Beklenen büyüklükler (TAHMİN; ölçüm değil):** geçen K — K1: S8 1 600–1 660, Ollama 1 040–1 100; K2: S8 1 650–1 900, Ollama 1 047–1 100. İşlev düzeyi "dosyası geçen işlev" geçen dosya sayısına eşit (S8'de hepsi tek işlevli; GK-0 / GK-B). Yazılan çakışma (K2, birim × ad): S8 0–50; sessiz çakışma (K2): S8 5–60 (`stat` ailesi), Ollama 0–20.

## 5. Ek rapor (eşiksiz, önceden tanımlı)

- **E1** (GK-C'nin ayrımı, K1 ve K2): geçen dosyalar (i) tipi bilinmeyen veri bildirimi kullanmayan, (ii) yalnız `&AD`, (iii) en az bir dizin ya da değer kullanımı. (iii) ayrı yazılır; ilk satırdaki sayının yanında durur.
- **Çakışmalar:** yazılan / sessiz, sınıfla; önsözde ve `types.h`'de doğan hata sınıfla; çakışmalı birim sayısı.
- **`tip_eksik`'ten kalanlar:** K2'de eksik kalan tip adlarının sayımı ve nedeni: `types.h`'de yalnız yorumda ("tanımsız tip"), `types.h`'de hiç geçmiyor, ya da K1 kümesinde olup `types.h`'de yok.
- Bildirim sayıları kaynak başına, yazılmayan çağrılar neden başına (K1, K2); tipi bilinmeyen veriye atfedilen hata (GK-C'nin yaklaşık atfı); kalan hata sınıfları (K2, S8 havuzu ve Ollama ayrı; GK-G, GK-H, GK-M'e girdi).
- Süre ve `uptime` künyesi yük altında; süre hükmü yok.

## 6. Sıra

`tipler` (H5) → cat: K0, K0i, K1, K2 (S0) → hüküm → S8'in kalan 7 çıktısı (dört kol) → Ollama (dört kol) → `belirlenimci` (H6) → `kiyas` → tam takım. Sert son 21:30.
