# T-3b ön kaydı — `undefined4` işareti (kalem 3) ve `undefined8` bağlama göre (kalem 4)

Ölçümden ÖNCE commit'lenir; tutmayan beklenti silinmez, eşik sonradan değişmez. İlerleme `gerikurma/T-3b.md`; gönderim `docs/arge/2026-11-23_dalga1/gonderim/T3b.md`. Kalem 1 (bilinmeyen kip hatası) ve kalem 2 (`_TYPE_SIZES["undefined"]`) bu kayıttan önce bitti; kalem 2'nin S8 sayımı (ateşleme 0) keşiftir. Bütün beklentiler **TAHMİN**'dir. Dayanak: T-3'ün ön kayıt dışı keşfi (`T-3.md` "`undefined8` ve `undefined4` satırları"; taban `21583a47`, öbür dört satır `eski`): `undefined4` → `uint32_t` 10 971 geçiş, K4P / K5P değişmedi, 28 işlevde nesne farkı, K2'de `fark_var_arayuz` → `fark_yok` 10, kötüleşen 0.

## Kalem 3 — `undefined4` → `uint32_t` (yalnız `genislik` ailesinde)

**Seçim:** yeni değer `binary_reconstruction.tip_esleme = "genislik_isaret"` (= `genislik` + `undefined4` → `uint32_t`); `genislik`'in içeriği değişmez. Gerekçe: (1) ana oturum `genislik`'i birleşik ağaçta bu sabah S8'de ölçtü ve öntanım kararı o ölçüme dayanıyor; `genislik`'in içine katmak o ölçümü bayatlatır ve iki bağımsız kararı (genişlik hatası onarımı ↔ işaret seçimi) birbirine bağlar; (2) işaret değişimi nesne kodunu genişlik onarımından daha çok işlevde değiştiriyor (keşif: 28 ↔ 6), riski ayrı; (3) `tip_kapisi`'nin `olculmus` → `tutarli` düzeni gibi üst küme kip: öntanım `eski` → `genislik` → `genislik_isaret` adım adım açılabilir. Kalem 2'nin 1 baytlık tablosu bu kipte de geçerli.

**Kollar:** önce = `genislik` (ürünün kendi çıktısı: ana oturumun `ANA/dogrulama/t3_genislik/s8_A`'sı; derleme `ANA_olc/t3_genislik_1209/derle_A`, K4P **1 945**, K5P **2 869**); sonra = aynı kökün `genislik_isaret` kipiyle Ghidra'sız yeniden oynatılmış hâli (`T3b/oynat_isaret/`). Zaman kalırsa ürün koşusu (bu dalın ürünü, `genislik_isaret`; S8 ya da bitebilen ikililer).

| # | Nicelik | Önce (`genislik`) | Beklenti (`genislik_isaret`; TAHMİN) |
|---|---|---|---|
| C1 | `undefined4` geçişinin son çıktıda `int32_t` → `uint32_t` olanı (oynatma) | 0 | 10 700 – 10 971 (hizalanamayan / başka adım 0 – 300) |
| C2 | K4P geçen | 1 945 | 1 943 – 1 950; **düşen 0** |
| C3 | K5P geçen | 2 869 | 2 867 – 2 875; **düşen 0** |
| C4 | Nesne kodu farkı olan işlev (K2 profili; iki kolda derlenen, `undefined4` geçen dosyalar) | — | 20 – 36; `undefined4` geçen dosyaların ≥ %90'ı bayt eşit |
| C5 | K2 (nesnesi farklı işlevler, önce ↔ sonra, ikisi de özgüne karşı) | — | `fark_yok` artışı 6 – 14; **`fark_var` artışı 0; kötüleşen hüküm 0** |
| C6 | Ad hattı kapısı (ürün koşusu yapılırsa; `ad_bagi_olc.py`) | — | değişen işlev adı 0 – 5; doğru → yanlış 0 – 2 |
| C7 | `eski` ve `genislik` kipinin eşlemesi | — | değişmez (sınama; `tip_eslemesi("eski")` ve `("genislik")` sözlükleri bayt bayt eskisi) |
| C8 | İsabet (Debian 7; T-3'ün DWARF yargıları; yeniden ölçülmez, T-3'ün sayımı) | `int32_t` tam 39 / 176 | `uint32_t` tam 110 / 176 (sayım T-3'ündür; bu paket yalnız kipe bağlar) |

**Karar ölçütü (gönderimden; değişmez):** kabul ⇔ K2'de kötüleşen hüküm 0 **ve** derlenebilirlik düşüşü 0 (K4P ve K5P'de düşen dosya 0). "Kötüleşen": önce ↔ sonra işlev işlev `fark_yok` → `fark_var_arayuz` / `fark_var`, `fark_var_arayuz` → `fark_var`, ya da hükümlü → hükümsüz.

## Kalem 4 — `undefined8` bağlama göre (zaman kalırsa; 10:45'ten sonra başlanmaz)

Kural: yalnız `*(T *)(v + k)` / `*(T *)v` tabanı olarak kullanılan ve tamsayı işlemine girmeyen `undefined8 v` → `uint8_t *`.

| # | Nicelik | Önce | Beklenti (TAHMİN) |
|---|---|---|---|
| D1 | İsabet (Debian 7, DWARF; sınıf doğru) | 70 / 574 | 150 – 320 / 574 |
| D2 | K4P / K5P düşen | — | 0 – 5 (davranış korunur: `uint8_t *` üstünde `v + k` adımı 1 bayt) |
| D3 | `tip_kapisi = tutarli` kolunda XTRIDE üstüne yazma alanı | — | değişen bildirim 0 – 50 (`uint8_t *` özgül sayılır) |

İsabet ve derlenebilirlik ayrı raporlanır.

## Bayt eşitliği

| # | Nicelik | Beklenti |
|---|---|---|
| E1 | `eski` kipte ürün çıktısı | bayt eşit (kalem 1–3 `eski` yolunu değiştirmez: eşleme ve boy tablosu eskisi; S8'de kalem 2'nin ateşlemesi 0). Ürün koşusu yapılmazsa sınamayla gösterilir ve "S8'de ölçülmedi" yazılır |
| E2 | `genislik` kipinin S8 çıktısı kalem 2 ile | değişmez (ateşleme 0) |

## Mutasyon (`scripts/measurement/mutation_specs_t3b.json`; ≥ 6, hepsi öldürülür)

- M1 `tip_esleme_kipi` bilinmeyen dizgide `eski` döner (hata kalkar).
- M2 dizgi olmayan değer denetimi kalkar (`Mock` ayar hata verir).
- M3 `_TYPE_SIZES["undefined"]` yeniden 8.
- M4 `_ESKI_BOYUT_DUZELTMESI` boş (`eski` kipte 1).
- M5 `_merge_parse_result` kipin tablosunu geçmez (`_get_type_size(c_type)`).
- M6 `_load_ghidra_types` kipin tablosu yerine `_TYPE_SIZES`.
- M7 `_ISARET_DUZELTMESI`'nin hedefi `int32_t`.
- M8 `genislik_isaret` işaret düzeltmesini uygulamaz.
- M9 `genislik` işaret düzeltmesini de uygular (sızma).
- M10 kip listesinden `genislik_isaret` düşer.
