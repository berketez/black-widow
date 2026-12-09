# ADK — S-2d'nin ad hattı kalemi: c_namer'da işlev başına GK-AD1 kapısı (ad / analiz; Opus; küçük)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/gerikurma/S-2c.md` ("Ad hattı" bölümü ve "(AD) Ad hattı onarımının tasarımı": düzenek, onarılamaz kısım, önerilen kod, beklenen etki), `gerikurma/GK-AD1.md` (kapının kendisi), `karadul/reconstruction/c_namer.py` (`analyze` içindeki GK-AD1 kapısı, `type_based` ve `dataflow` parametre dalları, `_imza_param_kanit_ana_surec`), `scripts/arge/gerikurma/ad_bagi_olc.py`.

## Neden

`analysis.stack_chk_imzasi = acik_donus` (A5) açılınca ad hattında 17 gevşek ve 3 tam "doğru → yanlış" çıkıyor. Bu, bayrağın açılamama nedenlerinden biri. Gevşeklerin 12'si daraltılan işlevin kendi parametresinde (`type_based` 7, `dataflow` 5). Düzenek şöyle işliyor:
- Daraltma geçişi bu işlevlerin parametre tiplerini işliyor.
- c_namer işlenmiş tipten ad üretiyor (`value_3`, `raw_value_3`).
- Bu adlar otomatik ad olmadığı için R1'in yayılımı (K'da doğru adı veren kanal) o parametreyi atlıyor.

GK-AD1'in kapısı bu iki dalda ad yerine kanıt satırı yazar. Ama yalnız `static/ghidra_imza_isleme.json` varken ve bütün işlevlere açılıyor. Daraltma raporu ise bilerek `ghidra_output/stack_chk_donus.json`'a yazılıyor; kapı onu görmüyor.

## Ana oturumun hükümleri

1. **Önce say** (A5'in S8 çıktısı; kod değişmeden):
   - daraltılan işlevler (`stack_chk_donus.json`'da `neden` `daralt*`);
   - bu işlevlerin parametrelerinde `type_based` / `dataflow` adları ve R1'in atladığı parametreler.
   - A5 S8 çıktısı yoksa: K kolu `ANA/s8_taban_6e0d919d`; A5 kolunu `urun-b1a76c34` ile `analysis.stack_chk_imzasi: acik_donus` vererek koş (ikili başına `karadul.yaml`; örnek `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/s1_s8/kos_A.sh`). Önce `cat` + `tree`, sonra S8.
2. **Kural (S-2c'nin tasarımı):** c_namer `analyze` içinde, GK-AD1 kapısının hemen ardından `stack_chk_donus.json`'u okur. `daralt*` nedenli işlevlerde parametre üst verisi imza işlemesinden gelmiş sayılır: işlev başına kapı açılır (bu işlevlerde kanıt satırı, öbürlerinde ad).
   - Ana süreç ve işçi kapısı aynı kararı verir.
   - Rapor yokken ve `imza_isleme` açıkken davranış bugünküyle aynıdır (sınama ile göster).
   - Bayrak `kapali` iken çıktı bayt eşittir (rapor zaten yok).
3. **Ölçüm:** S8'de K ↔ A5 ↔ A5 + kapı ile `ad_bagi_olc.py dogruluk` karşılaştırması.
   - "doğru → yanlış" gevşek 17 → ? ve tam 3 → ?.
   - Değişen işlev adı 0 olmalı.
   - Yeni kanal ateşlemesi.
   - Kalan 3 + 2'yi (P-b2'nin bıraktığı `001243e4`'ün `body_param`'ı, iki aday olmayan işlev, yerel `local_var`) tek tek sınıfla; onarma, yaz.
   - Derlenebilirlik değişmemeli (kanıt satırı yorumdur): K4P / K5P'yi A5 ↔ A5 + kapı olarak `urun_onsoz_olc.py … --hedef urun` ile ölç.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/ADK_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- gevşek doğru → yanlış 17 → ≤ 5;
- tam 3 → ≤ 1;
- değişen işlev adı 0;
- derlenebilirlik farkı 0;
- `kapali` bayt eşit;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/c_namer.py` (YALNIZ GK-AD1 kapısının çevresi ve yeni yardımcı; öbür kanalların davranışına dokunma);
- GK-AD1'in testleri ve c_namer'ın var olan testleri (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `tests/test_adk_islev_kapisi.py`;
- yeni `scripts/measurement/mutation_specs_adk.json` ve `scripts/measurement/mutation_specs_gk_ad1.json` (yalnız bayatlayan `find`);
- yeni `docs/arge/2026-11-19_mythos/gerikurma/ADK.md` ve `ADK_on_kayit.md`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/ADK/`. İlerleme dosyan `ADK.md`.

## Dokunma

- `karadul/config.py`.
- `karadul/ghidra/` (`imza_isleme.py`, `headless.py`; S2d paketi çalışıyor), `semantic_namer.py` (R1K2 paketi çalışıyor).
- `karadul/reconstruction/gerikurma/`, `karadul/pipeline/steps/geri_kurma.py`.
- `c_type_recoverer.py`, `xtride_typer.py`, `karadul/reconstruction/kimlik/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Kural + sınama (commit).
5. Küçük sınama.
6. S8 ölçümü.
7. Mutasyon.
8. Tam takım.
9. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8'de ad hattı "doğru → yanlış" gevşek / tam, K ↔ A5 ↔ A5 + kapı; ölçüm kolu olarak derlenebilirlik farkı. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
