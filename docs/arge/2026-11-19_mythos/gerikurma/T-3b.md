# T-3b — T-3'ün kalanları: bilinmeyen kip hatası, `_TYPE_SIZES["undefined"]`, `undefined4` işareti, `undefined8` bağlama göre — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T3b.md` (Opus). **Taban:** main `88d47bc6` (`--ff-only`; ürün kodu `b1a76c34` ile aynı). **Sert son:** 11:45 (kalem 4'e 10:45'ten sonra başlanmaz). Başlangıç 10:08; `uptime` 10:11 yük 3,39 / 5,81 / 7,94. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/T3b/`. K kolu `ANA/s8_taban_b1a76c34`; `genislik` kolu ana oturumun `ANA/dogrulama/t3_genislik/s8_A`'sı (analiz `ANA_olc/t3_genislik_1209/`; yeniden koşulmadı).

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti (10:12) |
| 2 | Kalem 1: bilinmeyen kip hatası | sürüyor |
| 3 | Kalem 2: `_TYPE_SIZES["undefined"]` | bekliyor (sayım bitti, aşağıda) |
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
| `_offset_scale` | hayır | `pointee != "undefined"` ile açıkça dışlanıyor (öğe boyu bilinmiyor → kanıt değil) |
| `_get_type_size` ← `_merge_parse_result` | **evet** | `*(undefined *)(taban + N)` erişiminin alan boyu (yapı adayı; çakışma işareti) |
| `_load_ghidra_types` | **evet** | Ghidra yapı üyesinin tipi `undefined` ve `size <= 0` ise |
| 2b çağrı çizgesi (`undefined4` parametresi) | okur, sonucu etkilemez | yalnız `== 4` sınanıyor; 8 de 1 de 4 değil |

S8 ateşleme (`ANA/s8_taban_b1a76c34`; betik `T3b/ozet/undefined_boyut_say.py`, döküm `T3b/ozet/olcum/undefined_boyut_say_K.json`): ayrıştırılan 33 057 alan erişiminin **0**'ı `*(undefined *)(taban + N)`; Ghidra'nın 1 596 yapı üyesinin **0**'ı düz `undefined`. Metinle sağlama: `src`'de `*(undefined *)(x + N)` biçimi 0. **S8'de ateşleme 0** (T-3'ün "0" sayısı tuttu; okuyan yol sayısı 2).
