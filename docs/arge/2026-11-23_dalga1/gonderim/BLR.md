# BLR — koşudan koşuya belirlenimsizlik: yapı çözücüsünde eş aday, algoritma etiketi ve sırası, Ghidra geçici değişken numarası (ölçüm bütünlüğü; Opus; orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-42, A-50), `docs/arge/2026-11-23_dalga1/DURUM.md` "Ölçüm bütünlüğü bulgusu" (7 Aralık) ve `IS_LISTESI.md` §1, `docs/arge/2026-11-23_dalga1/KR-2.md` ("Görünürlük" ve "Ne değişti": algoritma etiketinin adresle bağlanması), `docs/arge/2026-11-19_mythos/gerikurma/B2I.md` "Riskler" (algoritma bulgu sırası), `karadul/computation/struct_recovery/{solver,encoder,candidate_synthesizer}.py`, `tests/test_struct_parallel_solve.py`, `karadul/reconstruction/c_algorithm_id.py`, `karadul/pipeline/steps/{algorithm_id,parallel_algo_eng}.py`, `scripts/arge/hiz/s8_esitlik.py`.

## Neden

Projenin kabul ölçütlerinin çoğu "bayrak kapalıyken çıktı bayt eşit" ve "tam takım 0 kalan" üzerine kurulu. Üç yerde aynı kod aynı girdiyle farklı sonuç veriyor; her biri bu kabullerde gürültü:

1. **Kararsız sınama:** `tests/test_struct_parallel_solve.py::test_solve_parallel_deterministic` yük altındaki tam takımda ara sıra kalıyor (9 Aralık'ta üç ayrı ajanın koşusunda; tek başına 3 / 3, 4 / 4 geçiyor). Kayıtlı hata: iki koşu aynı boydaki iki eş adaydan farklısını seçiyor (`cand_direct_a2_s8` ↔ `cand_direct_a8_s8`). Ana oturumun okuması (kod; ölçülmedi): bileşen zaman aşımı 60 sn, yani yük kaynaklı zaman aşımı olası görünmüyor; eşitlik bozucu yok.
2. **Algoritma etiketi ve sırası (zstd, sqlite3):** `@algorithm zlib deflate` açıklaması aynı adlı işlevlerden birinden öbürüne geçiyor (kanal `api`); `analysis/algorithms.md` satır sırası ve `algorithms.json`'da eşit güvenli bulguların sırası koşudan koşuya değişiyor.
3. **Ghidra geçici değişken numarası (zstd `FUN_001063c0`, ≈ 5 900 satır):** `iVar11` ↔ `iVar12`; decompile metni koşudan koşuya farklı. Her koşuda çıkmıyor.

7 Aralık'ın örnek koşuları (`ANA/dogrulama/vi/`) silindi: yeniden üretmen gerekir.

## Ana oturumun hükümleri

1. **Önce yeniden üret ve ayır (kod değişmeden; keşif):**
   - (1) için: sınama dosyasını art arda ve eşzamanlı yük altında çok kez koş (≥ 100 koşu; kalan sayısı). Seçimin neye bağlı olduğunu ayır: süreç başına karma tohumu (`PYTHONHASHSEED` sabit ↔ rastgele), kısıt / aday sırası, Z3'ün kendi seçimi, işçi sayısı. Sıralı yol (`solve_from_raw`) aynı eşitlikte ne seçiyor?
   - (2) ve (3) için: farkın **Ghidra'da mı aşağı akımda mı** olduğunu ayır. Aynı Ghidra dökümünden (kayıtlı `static/` + decompile çıktısı) aşağı akımı N kez yeniden oynat (Ghidra'sız; N ≥ 5): (2) burada çıkıyor mu? Sonra aynı ağaçla (`~/karadul_olcum/urun-0b27481e`) zstd'nin gerçek koşusunu N = 4 kez (kuyrukla; biri yük altında, biri sakin ise etiketle): Ghidra JSON'u ve decompile metni koşudan koşuya eşit mi; fark hangi dosya ve alanlarda. sqlite3'te aynı adlı taslak (`deflate` / `inflate`) örneği bugün hâlâ var mı.
   - Her farkı sınıfla: kaynağı (Python tarafında sırasız küme / sözlük, süreç havuzunun tamamlanma sırası, dosya sistemi sırası, Ghidra'nın kendi çıktısı), görüldüğü koşu sayısı.
2. **Onarım (yalnız Python tarafındaki belirlenimsizlik):**
   - (1): eş amaç değerinde kanonik seçim (aday sırası ve eşitlik bozucu belirlenimli; yeni aday üretilmez, seçilen aday bugünkü olası sonuçlardan biridir). Sıralı ve paralel yol aynı adayı seçmeli.
   - (2): etiketin adla değil adresle bağlanması (KR-2 bir kısmını yaptı: kalanı bul), aynı adlı tanımlarda belirlenimli sıra, `algorithms.md` / `algorithms.json` yazımında kararlı sıralama anahtarı.
   - Belirlenimsizliğin onarımı bayrak istemez, şu koşulla: onarılmış çıktı bugünkü olası çıktılardan biridir ve `ANA/s8_taban_0b27481e` ile fark yalnız bilinen belirlenimsiz satırlardadır (say, dosya dosya yaz). Bunun dışına çıkan her değişiklik bayrak arkasına (A-50 madde 3) ya da yamaya.
3. **(3) Ghidra tarafı:** Ghidra'nın decompile algoritmasına müdahale yok. Neden ölçülür: ürünün decompile çağrısındaki süre sınırı, eşzamanlı decompile, yük altında yeniden deneme yolu var mı; fark süre sınırına yakın işlevlerde mi. Ürün tarafında onarılabilir bir neden çıkarsa (`karadul/ghidra/` listende değil) yama + ölçüm; çıkmazsa "Ghidra kaynaklı, ürün dışı" hükmü ve bayt eşitlik kabulleri için öneri (ör. karşılaştırmada bu sınıfın ayrı sayılması; `s8_esitlik.py`'ye seçenek).
4. **Kalıcı araç:** `scripts/arge/hiz/belirlenim_olc.py`: aynı girdiyle N koşunun çıktısını karşılaştırır, farkları sınıflar (yukarıdaki sınıflar), özet JSON yazar. Sınamalı.
5. **Kabul:** kararsız sınama onarımdan sonra ≥ 200 koşuda 0 kalan (yük altında); aşağı akım yeniden oynatmada N = 10 bayt eşit; zstd + sqlite3 gerçek koşuda N = 3 için (2) sınıfı fark 0; (3) sınıfı ayrı sayılır.

## Ön kayıt (onarımın ölçümünden ÖNCE ayrı commit: `docs/arge/2026-11-23_dalga1/BLR_on_kayit.md`)

Hüküm 1 keşiftir. Ön kayıtta: her sınıfın kaynağı için hipotez, onarımdan sonra beklenen sayılar (hüküm 5), tabanla beklenen fark (dosya sayısı; TAHMİN), mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- `karadul/computation/struct_recovery/{solver,encoder,candidate_synthesizer,aliasing}.py` (yalnız sıra / eşitlik bozucu);
- `karadul/reconstruction/c_algorithm_id.py`, `karadul/pipeline/steps/algorithm_id.py`, `karadul/pipeline/steps/parallel_algo_eng.py` (yalnız sıra ve etiket bağlama);
- `tests/test_struct_parallel_solve.py`, yeni `tests/test_blr_*.py`; ilgili var olan testlerde yalnız bayatlayan sınamalar (adlarını listele);
- yeni `scripts/arge/hiz/belirlenim_olc.py`; `scripts/arge/hiz/s8_esitlik.py` (yalnız yeni seçenek; var olan davranış değişmez);
- yeni `scripts/measurement/mutation_specs_blr.json`; eski tanımlarda yalnız bu dosyalara bakan ve bayatlayan `find`;
- yeni `docs/arge/2026-11-23_dalga1/BLR.md` (ilerleme) ve `BLR_on_kayit.md`;
- yamalar `docs/arge/2026-11-23_dalga1/yamalar/BLR__*.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/BLR/`.

## Dokunma

- `karadul/config.py` (yama).
- `karadul/reconstruction/c_namer.py`, `engineering/semantic_namer.py`, `c_comment_generator.py` (B2I2 paketi çalışıyor; algoritma yorumunun yazımı bu dosyadaysa yama bırak).
- `karadul/reconstruction/gerikurma/`, `karadul/pipeline/steps/geri_kurma.py` (F1 paketi çalışıyor).
- `karadul/ghidra/` ve Ghidra betikleri (yama), `karadul/stages.py`, `karadul/core/output_formatter.py`, `ANA/`, kilitli setler.

## Sıra

1. Okuma, ilerleme dosyası.
2. Hüküm 1: önce (1) (Ghidra istemez), sonra aşağı akım yeniden oynatma, sonra zstd gerçek koşuları (kuyruk).
3. Ön kayıt (commit).
4. Onarımlar (her biri sınamayla, ayrı commit).
5. Araç (hüküm 4).
6. Kabul ölçümleri (hüküm 5).
7. Mutasyon, tam takım.
8. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: kararsız sınama önce → sonra (kalan / koşu), ve ürünün kendi çıktısında aynı girdiyle N koşuda farklı dosya sayısı önce → sonra (sınıf (2) ve (3) ayrı); ölçüm kolu: aşağı akım yeniden oynatmada aynı sayı. Sonra ORTAK §8'deki kalemler, her sınıfın kaynağı (ölçülen ↔ çıkarsanan ayrı), tabanla fark dökümü ve `## Ayak izi`.
