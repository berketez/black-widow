# GK-VT2 — ön kayıt (ölçümden ÖNCE; 2026-12-02)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT2.md`. Bu belgedeki karar tablosu ve eşikler ölçümden sonra değişmez; tutmayan beklenti silinmez.

## 0. Ön kayıttan önce yapılan tek şey: envanter (sıra 1; clang yok, önsöz derlenmedi)

`GKVT2/kesif/envanter.py` (koşu kökünde), bugünkü önsözün (K3 evreni: `types.h` tip kümesi + imza tablosu) S8'in 7 Debian çıktısında (mac/tmux o sırada tabanda bitmemişti) yazdığı her veri bildirimini (birim × ad) dökümle eşledi. 6 819 veri bildirimi; büyük sınıflar (kullanım | eşleşme | kaydın türü | boyu | erişim genişliği):

| Sınıf | birim × ad |
|---|---|
| değer, `_` önekiyle, `tanimsiz`, boyutsuz, erişim tek 8 bayt (`_stderr`, `_DAT_…`) | 1 677 |
| yalnız adres, birebir, `tanimsiz`, boyutsuz, erişim tek 8 | 1 276 |
| değer, birebir, `tanimsiz` `undefined8` | 964 |
| yalnız adres, birebir, `tanimsiz`, boyutsuz, erişim yok | 822 |
| değer, birebir, `undefined4` | 665 |
| değer, birebir, `undefined1` | 239 |
| değer, birebir, `isaretci` | 207 |
| yalnız adres, birebir, `isaretci` | 202 |
| değer, dökümde yok (`uRam…`, `UNK_…`) | 95 |
| değer, birebir, boyutsuz, erişim yok | 49 |
| değer, `_` önekiyle, kayıt tanımlı (`undefined4` …): önek "erişim genişliği tanımlı tipten farklı" demek | 26 |
| değer, `_` önekiyle, erişim tek 16 bayt | 22 |
| değer, birebir, `tanimsiz` boyu 32–4 320 (htop `*_class` `undefined1[N]`, `Process_fields`) | 83 |

Okuma: (i) tipi bilinen (`isaretci`) ad azınlık; (ii) değer kullanımının çoğu `tanimsiz` ama boylu (`undefinedN` tanımlı) ya da erişim genişliği tek; (iii) `_` önekli ad, kayıt tanımlıysa (ör. `_DAT_00120270` ↔ `undefined4`, kullanımı `>> 0x20`) kaydın tipiyle ERİŞİLMİYOR: o tip kullanılamaz. Birimler arası "bir birimde değer, öbüründe yalnız adres" ad: cat 0, sort 2, tree 4, sqlite3 4, htop 8, debian/tmux 11, zstd 3.

## 1. Kollar

- `K3`: bugünkü önsöz (GK-KT): `types.h` tip kümesi + imza tablosu; veri bildirimi `extern undefined1 AD[];`.
- `K4` = K3 + veri dökümü (`static/ghidra_data.json`): veri bildirimi aşağıdaki karar tablosuyla.
- İkisi de bugünkü S8 tabanında (`ANA/s8_taban_82595172`, main `82595172`; 8 çıktı) yeniden koşulur. GK-KT'nin 1 785'i eski girdide (`ANA/dogrulama/gkb/s8` + `s8_taban_534e252b` dökümleri) ölçülmüştü; tabanda ürün değiştiği (ÇA-B / ÇA-C dizin düzeni, GK-VT1 …) için K3 burada yeniden ölçülür, K3 → K4 aynı girdide karşılaştırılır. Ölçüm aracı değişmez (`derlenebilirlik.py`, `dosyayi_olc`; dosya başına `-include types.h -include <önsöz>`).

## 2. Karar tablosu (hüküm 3; `bildirim.py`)

**Eşleme.** Önsöz adı dökümde önce birebir (`ad`), yoksa ad `_` ile başlıyorsa `_` atılarak aranır (önek eşleşmesi). Aynı `ad`'a birden çok kayıt düşer ve (tür, boyut, tip, erişim) farklıysa kayıt yok sayılır (`cok_kayit`). Döküm `durum: kesildi` ise bütün adlar bugünkü biçim (`extern undefined1 AD[];`), ayrı sayılır. **Döküm verilmemişse kod yolu bugünküyle aynı: önsöz bayt eşit.**

**Kullanım (proje düzeyinde).** Bir adın projedeki bütün birimlerdeki kullanımı toplanır (`_veri_kullanimi`: adres alma / dizinleme / değer). "Değer isteyen kullanım": `değer > 0`; ya da kayıt var, dizi tipli değil ve `dizin > 0` (C'de `p[i]` ≡ `*(p+i)`: işaretçinin ya da skalerin değeri okunur). Kayıt yoksa dizinleme adres kullanımı sayılır (çerçevenin "tip yoksa bugünkü `undefined1`" maddesi).

**Karar (ad başına, proje düzeyinde; yazılan satır bütün birimlerde aynı):**

| # | Kayıt | Projede değer isteyen kullanım | Biçim | Satır | Kaynak |
|---|---|---|---|---|---|
| 1 | birebir; dizi tipli (`tur` `dizi` / `dizgi`, ya da `tip` `X[N]`); öğe tipi kipte çözülür (`dizgi` → `char`) | fark etmez (dizinin adı C'de adrese bozunur; Ghidra da öyle yazar) | dizi | `extern E AD[];` | `dokum_tipli` |
| 1b | birebir; dizi tipli; öğe tipi kipte çözülmez | fark etmez | dizi | `extern undefined1 AD[];` | eski |
| 2 | birebir; tanımlı, `tanimsiz` değil; tipi kipte C tipine çözülür (`pointer` → `undefined *`; adlar `types.h` tip kümesinde ya da C sözcüğü) | var | tekil | `extern T AD;` | `dokum_tipli` |
| 3 | birebir; `tanimsiz`, `tip` = `undefinedN`, N ∈ {1, 2, 4, 8} | var | tekil | `extern undefinedN AD;` | `dokum_boylu` |
| 4 | birebir ya da önek; `tanimsiz`, boyutsuz; erişim genişlikleri (okuma ∪ yazma) tek değer N ∈ {1, 2, 4, 8} | var | tekil | `extern undefinedN AD;` | `dokum_erisim` |
| 5 | 2 ya da 3'ün kaydı | yok | dizi | `extern T AD[];` | `dokum_tipli` / `dokum_boylu` |
| 6 | öbürleri: kayıt yok; önek + tanımlı kayıt (önek "erişim tanımlı tipten farklı" demek); boyutsuz ve erişimsiz / çok genişlikli / 16 bayt; gösterdiği tip kipte olmayan işaretçi; `cok_kayit`; ya da 4'ün kaydı ama değer kullanımı yok | yok | dizi | `extern undefined1 AD[];` | eski (`ghidra_veri_adi` / `ust_veri`) |
| 7 | 6'nın kaydı | var | — | değer isteyen birimde **yazılmaz**, `veri_bicimi_belirsiz` diye sayılır (dosya derlenmez: dürüst kayıp); yalnız adres alan birimde 6'nın satırı | — |

- **Birimler arası tutarlılık:** biçim ad başına proje düzeyinde seçilir; bir birimde değer, öbüründe yalnız adres kullanılan ad bütün birimlerde tekil bildirilir (2–4) ya da değer isteyen birimlerde hiç bildirilmez (7). Böylece aynı ad için iki farklı bildirim satırı yazılmaz. Sayılır: karışık kullanımlı ad, ve "farklı satırla yazılan ad" (beklenen 0).
- `undefinedN` yalnız {1, 2, 4, 8}: 16 bayt erişim (SIMD) için `types.h`'de tip yok; uydurulmaz.
- İşaretçinin gösterdiği tip kipte yoksa `undefined8`'e indirilmez: `AD + 1` gibi işaretçi aritmetiği tamsayı aritmetiğine döner (sessiz anlam farkı). Değer kullanımında yazılmaz (7).
- Veri imza tablosu (`stderr` → `FILE *`) bu pakette YOK; ELF'te `_stderr` kural 4'le `undefined8` olur (`FILE *` parametresine geçerse derlenmez: dürüst kayıp). Yararlanacak ad sayısı ayrıca sayılır.
- `bildirim.py` saf kalır; döküm `evren_kur(…, veri_dokumu=…)`'a çağıranın verdiği sözlüktür. İşlev bildirimi kısmı değişmez.
- Bilinen sınır (değiştirilmedi): `_veri_kullanimi` `(T *)&AD` biçimini değer sayar (S8'de birkaç düzine); bu ad ya tekil yazılır (anlam doğru) ya yazılmaz (kayıp), yanlış davranış doğurmaz.

## 3. Beklentiler (V1–V8) ve TAHMİNLER

- **V1** — dizi bildirilip değer isteyen kullanımı olan ad geçişi (birim × ad; kayıt dizi tipli değil), K3 → K4: **K4'te 0** (her çıktıda). Ayrıca GK-KT'nin sınıfı: geçen dosyalardan böyle bir geçişi olan ("adres değer yerine geçiyor"), K3 → K4: **K4'te 0**. TAHMİN K3: S8'de 3 500–5 000 geçiş; geçen dosyada 80–250.
- **V2** — geçen dosya K3 → K4 (S8, 8 çıktı): eşik yok, yazılır. TAHMİN: K4 = K3 − 40 … K3 − 250 (düşüş); yeni geçen 0–60. Beklenti: K3'te geçip K4'te düşen dosyaların **≥ %70'i K3'te V1 geçişi taşıyan** dosyadır (yanlış davranan aday); kalan düşüşler nedenleriyle yazılır.
- **V3** — K4'te yazılan veri bildirimlerinin (birim × ad) kaynak dağılımı: `dokum_tipli` TAHMİN %8–%25; `dokum_boylu` + `dokum_erisim` TAHMİN %40–%65; eski TAHMİN %20–%45; yazılmayan (`veri_bicimi_belirsiz`, birim × ad, K4'te yazılmayan / K3'te yazılan) TAHMİN %2–%10.
- **V4** — doğruluk (kendi derlediğimiz tree, Mach-O; GK-VT1'in `tree_simgesiz_B` çıktısı + `.dSYM`): K4'ün yazdığı bildirimlerden adresi DWARF değişkenine düşenler. Biçim doğru: tekil ↔ DWARF tipi dizi değil; dizi ↔ DWARF tipi dizi. **Eşik: biçim doğru ≥ %70** (yargılanan bildirimlerde). Tip: `dokum_tipli` işaretçi ↔ DWARF işaretçi ya da başındaki öğe işaretçi: ≥ %80. `undefinedN` kuralı ayrı satır: N = DWARF boyutu (skaler) ya da başındaki öğenin boyu; TAHMİN ≥ %70. Örnek sayısı küçükse (< 20) hüküm "yön gösterici" yazılır.
- **V5** — debian/tmux `FUN_0018d270` K2: önce `fark_var` (GK-E2). Beklenti: `DAT_00222a00` kural 3 ile `extern undefined8 DAT_00222a00;` olur, birim derlenir ve **`fark_var` kalkar** (TAHMİN `fark_yok`). Ölçüm 2'nin 200 çiftinden önsözü değişen birimler yeniden derlenip ölçülür: **yeni `fark_var` 0** (çıkarsa DUR). A-46 aynen; K2 damga yazmaz (A-47).
- **V6** — döküm verilmeyince önsöz bayt eşit: 8 / 8 çıktıda (bu dalın kodu döküm yokken ↔ taban kodu `dd2dda14`, aynı girdi, K3 önsöz kümesi özeti).
- **V7** — belirlenimcilik: K4 önsöz kümesi iki ayrı üretimde eşit, 8 / 8.
- **V8** — yeni mutant ≥ 10, hepsi ölür; `mutation_specs_gk_c.json` ve `mutation_specs_gk_kt.json` yine hepsi ölür (bayatlayan `find` düzeltilir).
- **Ana oturumun TAHMİNİ (ölçüm değil):** geçen dosya 1 785'ten 1 700–1 780'e düşer; düşenlerin çoğu bugün yanlış davranan adaydır.
- **A-42 küçük sınama (cat, K3 ve K4):** beklenti: K4'te V1 = 0, önsöz üretimi hatasız, K4 geçen ≤ K3 geçen + 5. Tutmazsa S8 koşulmaz.
