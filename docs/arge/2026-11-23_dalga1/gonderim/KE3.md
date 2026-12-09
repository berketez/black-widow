# KE3 — K-E'nin kalanları: dizi dönen işlev bildirimi, SIMD dizi ataması, kalan 105 geçiş (geri kurma; Opus; orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/KE.md` ve `KE_devam.md`, `docs/arge/2026-11-19_mythos/gerikurma/K-E.md` (tamamı; "Devam (oturum 13)" bölümü ve kalanlar), `docs/arge/2026-11-23_dalga1/DURUM.md` "KE2" bölümü, `karadul/reconstruction/gerikurma/{kismi_erisim,donusum,bildirim,birim}.py`, `scripts/arge/gerikurma/kismi_erisim_olc.py`.

## Neden

`analysis.geri_kurma_kismi` (K-E; öntanım `kapali`) S8'de `donusum` 2 869 → 2 873 kazandırıyor. Ama çeviri içeren 258 dosyanın yalnız 4'ü derleniyor, bu yüzden davranış kanıtı (K2) 4 işlevde kaldı. Geçişli dosyaların ilk hataları başka sınıflardan:
- önsözde dizi dönen işlev bildirimi: `uint8_t [16] FUN_…()`, geçerli C değil; 33 dosya, 8 işlev, hiçbiri derlenmiyor;
- SIMD dosyalarında dizi ataması;
- `cagri_tip`, `deger_tip_uyusmazligi`.

Ayrıca S ∉ {1, 2, 4, 8, 16} olan 105 geçiş çevrilmiyor. Bu paket bu engelleri kaldırır ve K2 örneklemini büyütür.

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, `ANA/s8_taban_e5205d18`; `geri_kurma = donusum` + `geri_kurma_kismi = acik` kolunun ürün çıktısı; yeniden oynatma varsa onunla):
   - dizi dönen bildirim ve tanım sayısı (önsöz ve gövde);
   - SIMD dizi ataması geçişleri;
   - 105 geçişin S dağılımı;
   - her sınıfın ilk hata olduğu dosya sayısı (kazancın üst sınırı).
2. **Dizi dönüşü:** Ghidra'nın `undefined1 [16]` dönüşü AArch64'te x0:x1 çiftidir.
   - Öneri: ABI'si aynı tamsayı tipi (`__uint128_t`), ya da tek üyeli yapı. Seçimi ve ABI gerekçesini AAPCS64 kaynağından yaz; varsayımla yazma.
   - Nesne koduyla göster: dönüş yazmaçları özgün ikilideki çağıran ↔ çağrılan kullanımıyla eşleşmeli.
   - Yalnız dönüşüm katmanında (`geri_kurma/birim/`); `out/src` değişmez.
3. **SIMD dizi ataması:** geçerli C'ye çeviri (ör. `memcpy`). Anlam kaynaklı yazılır.
4. **S ∉ {1, 2, 4, 8, 16}:** bayt dizisi görünümü (`memcpy`) ile çeviri; kısmi erişimin anlamı K-E'nin kaynak künyesindeki gibi.
5. **Bayrak:** yeni davranış `geri_kurma_kismi = acik` değerinin içinde ya da yeni değerde. Hangisini seçtiğini gerekçele: KE2'nin ölçümünü bayatlatmamak için yeni değer tercih edilir (ör. `acik2`). Öntanım `kapali`; kapalıyken çıktı bayt eşit. Config yaması `yamalar/KE3__config.py.patch`.
6. **Ölçüm** (S8 gerçek ürün koşusu, iki kol: KE2 kolu ↔ bu paketin kolu):
   - K5P / K4P (`--hedef urun`) ve kazanılan / düşen dosya;
   - sınıf başına hata önce → sonra;
   - ad hattı (`ad_bagi_olc`; 0 beklenir).
7. **K2:** çeviri içeren ve derlenen işlevlerden tohumlu örneklem, hedef ≥ 30.
   - Çeviriye bağlı yeni `fark_var` 0 beklenir.
   - K2'nin göremediği yerde nesne kodu karşılaştırması: yükleme / saklama ofseti ve boyu ↔ özgün.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/K-E3_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler TAHMİN ve aralıklı yazılır:
- K5P kazancı;
- düşen 0;
- K2 örneklemi ≥ 30 ve çeviriye bağlı `fark_var` 0;
- ad hattı 0;
- mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- `karadul/reconstruction/gerikurma/kismi_erisim.py` ve `donusum.py`;
- `karadul/reconstruction/gerikurma/bildirim.py` (YALNIZ dizi dönen bildirimin yazımı; GK-C3 ve öbür kurallara dokunma);
- `karadul/reconstruction/gerikurma/birim.py` (yalnız bayrak / ayar geçişi);
- `karadul/pipeline/steps/geri_kurma.py` (yalnız bayrak okuması);
- `tests/test_ke_kismi_erisim.py`, yeni `tests/test_ke3_*.py`, ilgili var olan testler (yalnız bayatlayan sınamalar; adlarını listele);
- `scripts/arge/gerikurma/kismi_erisim_olc.py`;
- `scripts/measurement/mutation_specs_ke.json`, yeni `mutation_specs_ke3.json`, `mutation_specs_gk_*.json` (yalnız bayatlayan `find`);
- yeni `docs/arge/2026-11-19_mythos/gerikurma/K-E3.md` ve `K-E3_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/KE3__config.py.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/KE3/`. İlerleme dosyan `K-E3.md`.

## Dokunma

- `karadul/config.py` (yama).
- `c_project_builder.py`, `gerikurma/{saplama,imza_tablosu}.py` (EOE1 paketi çalışıyor).
- `xtride_typer.py`, `_feedback_typing_extras.py` (T2B), `_feedback_naming_*.py` ve `karadul/analyzers/` (PK5).
- `karadul/ghidra/`, `c_namer.py`, `semantic_namer.py`, `c_type_recoverer.py`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Hüküm 2, 3 ve 4 (her biri sınamayla, ayrı commit).
5. Küçük sınama (zstd + cat).
6. S8 iki kol.
7. K2 ve nesne kodu.
8. Ad hattı.
9. Mutasyon.
10. Tam takım.
11. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8 K5P (ve K4P), KE2 kolu → bu paketin kolu, ve ölçüm kolu; ardından K2 örneklem boyu ve çeviriye bağlı yeni `fark_var`. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
