# T2B — T-2 kuralının genişlemesi (`t2/2`): çağrı dönüş tipi ve dışarı verilen yerel (ad / analiz; Opus; orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/T2.md` ve `T2_devam.md`, `docs/arge/2026-11-19_mythos/gerikurma/T-2.md` (tamamı; özellikle kalanlar §297–298 ve B14), `gerikurma/T-2_TASARIM.md`, `karadul/reconstruction/xtride_typer.py` (`tip_kapisi_kipi`, `tutarli` kuralı), `karadul/pipeline/steps/_feedback_typing_extras.py`, `scripts/arge/gerikurma/tip_tutarlilik_olc.py`.

## Neden

T-2'nin `tip_kapisi = tutarli` kipi, XTRIDE'ın kullanımla tutarsız tipini koda yazmıyor, öneri kaydına indiriyor. Derlenebilirlik korunuyor (`a14` + `tutarli` K4P 1 962), ama bildirimde doğru tip azınlıkta: öntanımda 17 / 250, `a14`'te 23 / 4 105. T-2'nin önerdiği genişleme (`t2/2`):
- çağrı sonucu atamasında çağrılanın dönüş tipi işaretçiyse kabul (88 + örnek);
- `&v` ile dışarı verilen yerel.

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, `tutarli` kolu; Ghidra'sız yeniden oynatma varsa onunla): iki genişleme sınıfının geçiş sayısı ve DWARF'a göre isabet adayları (T-1'in yargı düzeni).
2. **Kural t2/2-a (çağrı dönüş tipi):** çağrı sonucunun atandığı değişkende çağrılanın bilinen dönüş tipi (imza / Ghidra) işaretçiyse XTRIDE'ın işaretçi tipi kullanımla tutarlı sayılır. Kaynak gösterilir.
3. **Kural t2/2-b (`&v`):** adresi dışarı verilen yerelin tipi, çağrılanın parametre tipiyle tutarlıysa kabul.
4. **Bayrak:** yeni değer (ör. `tip_kapisi = tutarli2`). `tutarli`'nın ölçümü bayatlamasın; `tutarli` ve `eski` değişmez. Öntanım `eski`. Config açıklama yaması `yamalar/T2B__config.py.patch`.
5. **Ölçüm** (S8 gerçek ürün koşusu; `a14` + `tutarli` ↔ `a14` + `tutarli2` ve öntanım + `tutarli2`):
   - bildirimde kalan tip sayısı;
   - isabet (DWARF; kesinlik ve Wilson alt);
   - derlenebilirlik K4P (`--hedef urun`; düşen 0);
   - ad hattı (`ad_bagi_olc`; n-gram aday kaydı farkını ayrı say, T-2 B14);
   - K2 (değişen işlevlerden örneklem; yeni `fark_var` 0).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/T-2b_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler TAHMİN ve aralıklı yazılır:
- bildirimde kalan doğru tip;
- isabet;
- K4P düşen 0;
- ad hattı;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/xtride_typer.py` (yalnız tip kapısı ve yeni kip);
- `karadul/pipeline/steps/_feedback_typing_extras.py` (YALNIZ kip seçimi; `c_type_recoverer` çağrısına dokunma);
- `tests/test_t2_kullanim_tutarliligi.py`, `tests/test_xtride_typer.py`, `tests/test_t1_tip_kapisi.py` (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `tests/test_t2b_*.py`;
- `scripts/arge/gerikurma/tip_tutarlilik_olc.py`;
- `scripts/measurement/mutation_specs_t2.json` (yalnız bayatlayan `find`) ve yeni `mutation_specs_t2b.json`;
- yeni `docs/arge/2026-11-19_mythos/gerikurma/T-2b.md` ve `T-2b_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/T2B__config.py.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/T2B/`. İlerleme dosyan `T-2b.md`.

## Dokunma

- `karadul/config.py` (yama).
- `c_type_recoverer.py`, `c_namer.py`, `semantic_namer.py`.
- `karadul/reconstruction/gerikurma/` ve `c_project_builder.py` (KE3, EOE1), `_feedback_naming_*.py` ve `karadul/analyzers/` (PK5).
- `karadul/ghidra/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Kurallar ve sınamalar (commit).
5. Küçük sınama.
6. S8 kolları.
7. Ölçüm ve K2.
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8'de bildirimde kalan doğru tip ve isabet (`tutarli` → `tutarli2`) ve ölçüm kolu olarak K4P. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
