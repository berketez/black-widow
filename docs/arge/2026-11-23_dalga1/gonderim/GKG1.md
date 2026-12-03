# GKG1 — GK-G1: P-code işleçleri için başlık (`CONCATxy`, `SUBxy`, `ZEXT`, `SEXT`, `CARRY`, `SBORROW` …) (PLAN F-5; A-41, A-42, A-50; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-41, A-42, A-46, A-47, A-50), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (§0, A, **F**), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (§1'in E satırı, D3, GK-G satırları, §3.6 ve "uydurma" riski), `gerikurma/GK-M1.md` (ürün adımı; `birim.py`), `gerikurma/GK-DO1.md` (K5 kolu, davranış denetimi yöntemi), `karadul/reconstruction/gerikurma/{birim,bildirim}.py`, `karadul/pipeline/steps/geri_kurma.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py`.

## Neden

En üst basamakta derlenmeyen 3 268 dosyanın 161'inde ilk hata, 448'inde herhangi bir hata Ghidra'nın P-code işleç çağrılarıdır (`CONCAT44`, `SUB81`, `ZEXT48`, `SEXT`, `CARRY8`, `SBORROW4`, `SCARRY`, `POPCOUNT`, `LZCOUNT` …). Bunların anlamı Ghidra'da tanımlıdır; C başlığı olarak yazılabilir. Tasarımda (GK-G) var, hiç yazılmadı.

**Risk (tasarımın uyardığı):** yanlış tanımlanan bir işleç dosyayı derlenir kılar ama davranışı sessizce bozar. Bu yüzden asıl kabul derleme sayısı değil, her işlecin anlamının sınanmasıdır.

## Ana oturumun hükümleri

1. **Önce say (kod yazmadan; ön kayıtla):** bugünkü S8 tabanında (`ANA/s8_taban_716ae688`; hazır değilse bekle) decompile metninde geçen P-code işleç adlarının tam envanteri: ad, genişlik eki, kaç çağrı, kaç dosya, hangi ikililer. Hedef setinden bir Go ağırlıklı kökte de say (yalnız sayım; `ANA/ollama_*` kökleri duruyor). Adı desene uyan ama işleç olmayan (programın kendi işlevi) çakışma var mı: göster.
2. **Anlam kaynağı:** her işleç için tanımı kurulu Ghidra'nın kendi kaynağından / belgelerinden çıkar (`~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC` altında decompiler belgeleri ve `Ghidra/Features/Decompiler` kaynak / veri dosyaları; ağ kapalı; bellekten yazma). Kaynağını (dosya, satır) ilerleme dosyasına yaz. Anlamını kaynaktan doğrulayamadığın işleç başlığa GİRMEZ, sayılır.
3. **Başlık saf modülde:** yeni `karadul/reconstruction/gerikurma/pcode_baslik.py` başlık metnini üretir (yalnız o birimde geçen işleçler; sabit sırada; `static inline` işlev ya da makro: seçimini gerekçelendir — tip genişliği, işaret, tanımsız davranış (kaydırma ≥ genişlik, işaretli taşma) açısından). 128 bit gereken genişlikler (`CONCAT88` …) için `__int128`; hedef üçlüsü desteklemiyorsa o işleç yazılmaz, sayılır.
4. **Anlam sınaması (asıl kabul):** her işleç ailesi için sınır değerli girdilerle (0, 1, en büyük, işaret biti, genişlik sınırı) beklenen sonuç tablosu; başlık kendi yazdığın bir C sınama programına konur, `clang` ile derlenir ve ÇALIŞTIRILIR (bu bizim programımızdır, hedef ikili değildir; test `clang` yoksa atlanır). Beklenen değerler Python'da bağımsız yazılmış başvuru gerçeklemesinden gelir (başlıktan türetilmez).
5. **Ürüne bağla (PLAN §0):** `birim.py`: bayrak `analysis.geri_kurma=onsoz` iken birim önsözüne başlık eklenir; bayrak kapalı çıktı bayt eşit. Ayrı bayrak açma. Ölçüm kolu: `urun_onsoz_olc.py`'ye yeni kol (K4 + başlık; K5'in tabanı olarak da: adlandırmayı sen seç, eski kolların sayıları değişmemeli).
6. **Davranış denetimi:** yeni geçen dosyalardaki işlevlerden örneklem (en az 30 işlev ya da hepsi; işleç ailesi başına en az 2) K2 öykünmesiyle özgün ikiliye karşı (GK-DÖ1'in yöntemi; Ghidra kuyruğu). `fark_var` çıkan her çift tek tek incelenir: başlık mı yanlış, başka neden mi. K2 damga yazmaz (A-47): yalnız rapor.
7. **Sahte değişkenler kapsam dışı:** `in_`, `unaff_`, `extraout_`, `register0x…` bildirimle SUSTURULMAZ; bu pakette yalnız sayılır.
8. **Ad hattı kapısı:** bu paket decompile metnini değiştirmez (yalnız önsöz); `src/` ağacının bayt eşit kaldığını göster.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-G1_on_kayit.md`)

Envanter tablosu yazıldıktan sonra: G1 S8'de "P-code işleci" sınıfı ilk hata olan dosya 161 → beklentin (hedef 0; başlığa girmeyen işleçler hariç, sayısıyla). G2 herhangi bir işleç hatası taşıyan dosya 448 → beklentin. G3 derlenen dosya: K4 kolu ve K5 kolu, önce → sonra (tahminini yaz; ilk hatası işleç olan dosyanın ikinci hatası olabilir). G4 düşen dosya 0. G5 ürünün kendi çıktısıyla (bayrak `onsoz`) derlenen = ölçüm kolu, dosya dosya. G6 bayrak kapalı bayt eşit. G7 anlam sınaması: aile başına geçen / toplam; kalan 0. G8 K2 örnekleminde başlıktan kaynaklanan `fark_var` 0. G9 mutant ≥ 15 (her aile için en az bir anlam mutantı: işaret, genişlik, bit sırası), hepsi ölür. G10 belirlenimcilik (iki üretim bayt eşit).

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/gerikurma/pcode_baslik.py`; `karadul/reconstruction/gerikurma/birim.py` (yalnız başlığın önsöze eklendiği yer ve sayaç); `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız yeni kol); yeni `scripts/arge/gerikurma/pcode_isleci_olc.py` (envanter, kıyas); yeni `tests/test_gk_g1_pcode_baslik.py`; `tests/test_gk_m1_*.py` (yalnız bayatlayan); yeni `scripts/measurement/mutation_specs_gk_g1.json`, bayatlayan `mutation_specs_gk_m1.json`; yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-G1.md` (ilerleme) ve `GK-G1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKG1/`.

## Dokunma

`karadul/reconstruction/gerikurma/{bildirim,imza_tablosu,donusum}.py` (GK-KT2 `imza_tablosu.py`'de çalışıyor), `karadul/pipeline/steps/geri_kurma.py` (GK-M2'nin dosyası: değişiklik gerekiyorsa yama + bildir), `karadul/reconstruction/c_project_builder.py` (ürünün `types.h`'si: başlık oraya DEĞİL önsöze girer), `karadul/config.py`, `karadul/ghidra/`, `ANA/`.

## Sıra

1. Envanter (S8 + Go kökü). 2. Anlam kaynakları. 3. Ön kayıt → commit. 4. Başvuru gerçeklemesi + sınama tablosu → commit. 5. `pcode_baslik.py` + anlam sınaması → commit. 6. Ölçüm kolu → S8 (A-42: önce `cat`, `sort`). 7. `birim.py` bağlaması → ürün çıktısı = kol. 8. K2 örneklemi. 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır İKİ sayı: S8'de derlenen dosya, **ürünün kendi çıktısıyla** (bayrak kapalı → `onsoz`) ve ölçüm koluyla (K4 ve K5; önce → sonra). Sonra: envanter (işleç, çağrı, dosya), başlığa giren / girmeyen işleçler ve anlam kaynakları, G1–G10, K2 örneklemi (hüküm dağılımı; incelenen `fark_var` çiftleri), sahte değişken sayımı, düşen dosya (olmamalı), test / mutant sayıları, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
