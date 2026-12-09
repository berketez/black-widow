# T3b — T-3'ün kalanları: `undefined8` bağlama göre, `undefined4` işareti, düz `undefined`'ın genişliği, bilinmeyen kip hatası (ad / analiz; Opus; küçük-orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/T3.md`, `docs/arge/2026-11-19_mythos/gerikurma/T-3.md` (tamamı; özellikle "`undefined8` ve `undefined4` satırları", "Ayrı bulgu" ve öntanım önerisi), `gerikurma/T-3_TASARIM.md`, `gerikurma/T-2.md` (XTRIDE'ın üstüne yazma alanı), `karadul/reconstruction/c_type_recoverer.py` (`_UNDEFINED_DEFAULTS`, `_GENISLIK_DUZELTMESI`, `tip_eslemesi`, `tip_esleme_kipi`, `_TYPE_SIZES`, `_same_width`), `scripts/arge/gerikurma/{tip_esleme_olc,tip_adimi_olc}.py`.

## Neden

T-3 düz `undefined`'ın 8 bayta yazılması hatasını (`tip_esleme = genislik`) onardı. K2'de `fark_var` 4 → 0 oldu, derlenebilirlik ve ad hattı değişmedi. Öntanım kararı ana oturumda; birleşik ağaçtaki S8 ölçümü 9 Aralık sabahı koşuyor. Tasarımda dört kalem kaldı:
- `undefined8` bağlama göre: S8'de isabet 70 / 574.
- `undefined4` işareti: `types.h` `uint32_t` diyor, eşleme `int32_t` diyor. Keşifte `uint32_t` derlenebilirliği değiştirmedi, K2'de 10 işlev `fark_var_arayuz` → `fark_yok` oldu, kötüleşen 0.
- `_TYPE_SIZES["undefined"] = 8`.
- Bilinmeyen `tip_esleme` değerinde hata yok.

## Ana oturumun hükümleri (öncelik sırasıyla)

1. **Bilinmeyen kip hatası:** `tip_esleme_kipi` bilinmeyen değerde hata verir, öbür bayraklar gibi (ör. `xtride_typer.tip_kapisi_kipi`). Sınama ile göster.
2. **`_TYPE_SIZES["undefined"]`:** projenin `types.h`'siyle tutarlı olmalı (`typedef uint8_t undefined;` → 1).
   - Önce say: `_same_width`'in bu değeri okuduğu her yer ve S8'de ateşleme sayısı (T-3: 0).
   - Sonra düzelt. Hangi kipte etkili olduğunu gerekçesiyle yaz; `eski` kipte bayt eşitliği korunmalıysa kipe bağla.
3. **`undefined4` → `uint32_t`:** yalnız `genislik` kipinde; yeni değer ya da `genislik`'in içinde (gerekçeyle seç).
   - Ölçüm: K4P / K5P (düşen 0), K2'de önce → sonra (`fark_var` artışı 0), nesne kodu farkı olan işlevler.
   - Karar ön kayıtta sabittir: kötüleşen K2 hükmü 0 ve derlenebilirlik düşüşü 0 ise kabul.
4. **`undefined8` bağlama göre** (zaman kalırsa; 10:45'ten sonra başlama): yalnız `*(T *)(v + k)` / `*(T *)v` tabanı olarak kullanılan ve tamsayı işlemine girmeyen `undefined8 v` → `uint8_t *`.
   - T-2'nin XTRIDE üstüne yazma alanıyla etkileşimi `tip_kapisi = tutarli` kolunda da ölçülür.
   - İsabet (DWARF) ve derlenebilirlik ayrı raporlanır.

Ölçümler önce Ghidra'sız yeniden oynatmayla (T-3'ün `tip_adimi_olc` düzeni) yapılır. Gerçek ürün koşusu yalnız kabul edilen kalem için; `urun-b1a76c34` ve kendi dalının ürünü.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/T-3b_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- `eski` kipte bayt eşitlik;
- kalem 3'te K4P / K5P düşen 0 ve K2 kötüleşen 0;
- kalem 4'te isabet 70 / 574 → ?;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/c_type_recoverer.py` (yalnız eşleme tabloları, `tip_eslemesi`, `tip_esleme_kipi`, `_TYPE_SIZES` ve `_same_width`'in bu kalemlerle ilgili kısmı; öbür tip çıkarım yollarına dokunma);
- `tests/test_t3_tip_esleme.py`, `tests/test_c_type_recoverer_bloat.py`, `tests/test_type_recovery_parity.py`, `tests/test_step_type_recovery_consumer.py` (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `tests/test_t3b_*.py`;
- `scripts/arge/gerikurma/tip_esleme_olc.py`;
- `scripts/measurement/mutation_specs_t3.json` (yalnız bayatlayan `find`) ve yeni `mutation_specs_t3b.json`;
- yeni `docs/arge/2026-11-19_mythos/gerikurma/T-3b.md` ve `T-3b_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/T3b__config.py.patch` (yeni değer ya da açıklama gerekirse).

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/T3b/`. İlerleme dosyan `T-3b.md`.

## Dokunma

- `karadul/config.py` (yama).
- `xtride_typer.py`, `_feedback_typing_extras.py`, `c_namer.py`, `semantic_namer.py`.
- `karadul/ghidra/`, `karadul/reconstruction/gerikurma/`, `karadul/reconstruction/kimlik/`, `ANA/`.

## Sıra

1. Okuma.
2. Kalem 1.
3. Kalem 2.
4. Ön kayıt (commit).
5. Kalem 3: kod, sınama, oynatma, K2.
6. Kalem 4 (zaman kalırsa).
7. Mutasyon.
8. Tam takım.
9. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla (ya da yeniden oynatmayla; hangisi olduğunu yaz) K4P / K5P önce → sonra ve K2'de değişen hükümler. Sonra ORTAK §8'deki kalemler, kalem başına kabul / ret ve `## Ayak izi`.
