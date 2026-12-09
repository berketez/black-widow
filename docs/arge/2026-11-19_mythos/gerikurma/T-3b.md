# T-3b — T-3'ün kalanları: bilinmeyen kip hatası, `_TYPE_SIZES["undefined"]`, `undefined4` işareti, `undefined8` bağlama göre — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T3b.md` (Opus). **Taban:** main `88d47bc6` (`--ff-only`; ürün kodu `b1a76c34` ile aynı). **Sert son:** 11:45 (kalem 4'e 10:45'ten sonra başlanmaz). Başlangıç 10:08; `uptime` 10:11 yük 3,39 / 5,81 / 7,94. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/T3b/`. K kolu `ANA/s8_taban_b1a76c34`; `genislik` kolu ana oturumun `ANA/dogrulama/t3_genislik/s8_A`'sı (analiz `ANA_olc/t3_genislik_1209/`; yeniden koşulmadı).

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti (10:12) |
| 2 | Kalem 1: bilinmeyen kip hatası | bitti, `06ef4244` (10:20) |
| 3 | Kalem 2: `_TYPE_SIZES["undefined"]` | bitti (10:22; commit aşağıda) |
| 4 | Ön kayıt | bekliyor |
| 5 | Kalem 3: `undefined4` → `uint32_t` | bekliyor |
| 6 | Kalem 4: `undefined8` bağlama göre | bekliyor (10:45'ten sonra başlanmaz) |
| 7 | Mutasyon | bekliyor |
| 8 | Tam takım | bekliyor |
| 9 | Kapanış ve temizlik | bekliyor |

## Kalem 2 — önce say (keşif; Ghidra'sız; kod değişmeden)

`_TYPE_SIZES`'ı okuyan yerler (`c_type_recoverer.py`, `88d47bc6`):

| Yer | `"undefined"` değerini okur mu | Not |
|---|---|---|
| `_same_width` | **hayır** | eski taraf kendi tablosundan (`"undefined": 1`), yeni taraf `new == "undefined"` dalında 1; `_TYPE_SIZES.get` bu değere hiç ulaşmaz. T-3'ün "2a katmanı düz `undefined`'a 8 baytlık tip yazabilir" notu bugünkü kodda tutmuyor: `_same_width("undefined", "uint64_t")` False |
| `_offset_scale` | hayır | `undefined` `_BYTE_POINTEES` kümesinde: tabloya ulaşmadan 1 döner (sonraki `pointee != "undefined"` koşulu ölü kod) |
| `_get_type_size` ← `_merge_parse_result` | **evet** | `*(undefined *)(taban + N)` erişiminin alan boyu (yapı adayı; çakışma işareti) |
| `_load_ghidra_types` | **evet** | Ghidra yapı üyesinin tipi `undefined` ve `size <= 0` ise |
| 2b çağrı çizgesi (`undefined4` parametresi) | okur, sonucu etkilemez | yalnız `== 4` sınanıyor; 8 de 1 de 4 değil |

S8 ateşleme (`ANA/s8_taban_b1a76c34`; betik `T3b/ozet/undefined_boyut_say.py`, döküm `T3b/ozet/olcum/undefined_boyut_say_K.json`): ayrıştırılan 33 057 alan erişiminin **0**'ı `*(undefined *)(taban + N)`; Ghidra'nın 1 596 yapı üyesinin **0**'ı düz `undefined`. Metinle sağlama: `src`'de `*(undefined *)(x + N)` biçimi 0. **S8'de ateşleme 0** (T-3'ün "0" sayısı tuttu; okuyan yol sayısı 2).

## Kalem 1 — bilinmeyen kip hatası (bitti, `06ef4244`)

`tip_esleme_kipi` artık `xtride_typer.tip_kapisi_kipi` ile aynı sözleşmede: alan yoksa ya da değer dizgi değilse (yamasız ağaç, `Mock` ayar) `eski`; bilinmeyen dizgi `ValueError("binary_reconstruction.tip_esleme: bilinmeyen değer …")`. Önce: uyarı + `eski`. Sınama `tests/test_t3b_kip_hatasi.py` (12; ürün yolu `_propagate_types_v2`'de hata dahil). Bayatlayan: `tests/test_t3_tip_esleme.py::test_kip_okuyucu_gecersiz_degerde_eski_ve_uyari` → `test_kip_okuyucu_gecersiz_degerde_hata`.

## Kalem 2 — `_TYPE_SIZES["undefined"]` 8 → 1, `eski` kipe bağlı (bitti)

- Tablo `types.h` ile tutarlı: `_TYPE_SIZES["undefined"] = 1`. Değeri okuyan iki yol (`_get_type_size` ← `_merge_parse_result`; `_load_ghidra_types`) kipin tablosunu kullanır: `tip_boyutlari(kip)`; `eski`'de `_ESKI_BOYUT_DUZELTMESI = {"undefined": 8}` geri yazılır, öbür kiplerde 1.
- **Neden kipe bağlı:** iki yol da yapı tarafında (alan erişiminin boyu ve aynı ofsette farklı genişlik → çakışma işareti; Ghidra yapı üyesinin boyu). S8'de ateşleme 0, ama başka girdide `*(undefined *)(p + N)` ya da boyu verilmemiş `undefined` üye yapı adayı dosyasını değiştirebilir: bayrak kapalıyken bayt eşitlik her girdide tutsun diye `eski`'de eski değer.
- **Hangi kipte etkili:** `genislik` (ve kalem 3'ün yeni kipi). Gerekçe: aynı kip düz `undefined`'ı kod metninde `uint8_t` (1 bayt) yazıyor; yapı tarafının aynı belirteci 8 bayt sayması o kipte kendi içinde çelişki olur.
- **Etki (S8):** iki yolun ateşlemesi 0 → `genislik` kipinin S8 çıktısı bu kalemle değişmez (ölçüm: sayım; ürün koşusu gerekmez). `eski` kipte tablo bayt bayt eskisi (sınama).
- Sınama `tests/test_t3b_tip_boyutu.py` (14): tablo, kip tabloları, `_get_type_size`, alan erişimi boyu ve çakışma kipe göre, Ghidra yapı üyesi kipe göre, `_same_width` / `_offset_scale` değişmez.
