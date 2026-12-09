# S2d — S-2d: dönüş daraltmasında kalan sınıflar, A6'nın tek ağaçtan temiz koşusu ve P-a2'nin tip bedeli (geri kurma; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/S2c.md`, `docs/arge/2026-11-19_mythos/gerikurma/S-2c.md` (tamamı; özellikle "Öntanım önerisi ve bayrağın açılması için kalanlar", Q / G+ / W / Z1 / Z2 kuralları ve "İkili başına koşu künyeleri kayıp" maddesi), `gerikurma/S-2b.md`, `karadul/ghidra/imza_isleme.py` (S-2 / S-2b / S-2c bölümleri), `karadul/reconstruction/gerikurma/bildirim.py` (GK-C3 kuralı), `scripts/arge/gerikurma/{stack_chk_olc,donus_genisligi_olc}.py`.

## Neden

Derlenebilirlikte en iyi kol `analysis.stack_chk_imzasi = acik_donus` (A5): S8 `donusum` 3 107. Ama açılamıyor, çünkü S-2c'nin hüküm 3'ünde dört satır tutmadı. Bu paket iki satırı kural olarak kapatır: dar boy ve sort q0. Ayrıca bu kurallarla A6'yı tek ağaçtan temiz koşar ve parametre tipi bedelini (P-a2) ölçüp onarır. Ad hattı onarımı (c_namer'da işlev başına kapı) ayrı pakettir; burada yapılmaz. zstd'nin P-b2 sınıfı (19 işlev, kural adayı yok) da bu paketin konusu değildir.

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, A5; kod değişmeden; Ghidra'sız yeniden oynatma yolu varsa onunla):
   - dar boy sınıfı: dönüş yollarında x0'a 64 bitlik yazım varken boyu 8'in altına inen işlevler (htop `00128e40`, tmux `00121ba0` ve öbürleri);
   - sort'un q0'lı `[16]` işlevleri;
   - P-a2'nin işaretçi parametreyi tamsayı (`ulonglong`) yaptığı işlevler (S-2c: 187 / 264; tip isabeti %60 → %18).
2. **Kural D (dar boy):** bütün dönüş yollarında x0'a son yazan 64 bitlik bir yazımsa boy 8'in altına inmez (W'nin tersi). DWARF denetimi: düzelen ve bozulan işlevler.
3. **Kural Q' (q0, "okuyan yok" uzantısı):** q0'lı işlevde gövde kanıtı aranır. Her dönüş yolunda v0'a son yazan `d0` / `s0` skaler yazımı ise dönüş skalerdir (d0: 8 bayt, s0: 4 bayt). DWARF ile denetle; tip ailesinin (`double` / `float` ↔ tamsayı) nasıl yazıldığını ve gerekçesini raporla.
4. **A6 = A5 + D + Q', tek ağaçtan temiz S8 koşusu.**
   - Tek ürün ağacı ve tek kök kullan.
   - İkili başına künye (`kosu_kunyesi.json`) koşu biter bitmez `ozet/kunye/<ikili>/`'ye KOPYALANIR. S-2c'nin künyeleri zsh'in eşleşmeyen glob hatasıyla kayboldu: kopyayı Python ile ya da `setopt null_glob` ile yaz.
   - Bayrak ikili başına `karadul.yaml` ile verilir (örnek `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/s1_s8/kos_A.sh`).
   - Önce küçük sınama: `cat` ve sort (A-42).
   - Ölçülecekler:
     - K → A5 → A6 için `onsoz` / `donusum` kazanılan ve düşen dosya (düşen her dosya incelenir);
     - kalan `[16]` işlev; dar boy ve q0 hata sayıları;
     - DWARF doğru boy;
     - ad hattı (`ad_bagi_olc.py`; c_namer kapısı yokken, bilgi olarak).
   - K kolu: `ANA/s8_taban_6e0d919d` (bayrak kapalı).
   - A5 kolu bu koşuda yeniden üretilir; S-2c'nin dört kökten birleşmiş sayısına dayanma.
5. **P-a2'nin tip bedeli:** P-a2 işaretçi parametreyi `ulonglong` yaptığı için tip isabeti düşüyor.
   - Öneri (S-2c): önsözde işaretçi ↔ tamsayı çelişkisini GK-C3 kuralında (`bildirim.py`) tanıyıp işaretçiyi korumak. Alternatif yol da sende.
   - İki ölçüt ayrı tutulur (ORTAK §5): derlenebilirlik düşmeden tip isabeti geri gelmeli. İkisini ayrı ayrı raporla.
   - 10:30'da bu kaleme başlamadıysan yalnız sayım ve tasarım notu yaz; kural yazma.
6. **K2 için listeler:** K2 örneklemini ana oturum koşar. Sen S-2c biçiminde listeleri üret: daraltılan, `void` → değer, D ve Q' ile değişen, P-a2'nin tipi değişen işlevler.

Yeni kurallar `acik_donus`'un içindedir (A5 → A6; değer adı değişmez). Config açıklaması değişecekse yama `yamalar/S2d__config.py.patch`.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/S-2d_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler TAHMİN ve aralıklı yazılır:
- `donusum` 3 107 → ? ve düşen 0;
- `[16]` kalan 44 → ?;
- dar boy hatası → 0, sort q0 → 0;
- DWARF doğru boy;
- P-a2 tip isabeti %18 → ?;
- ad hattı;
- mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- `karadul/ghidra/imza_isleme.py` (yalnız S-2 / S-2b / S-2c bölümleri ve yeni yardımcılar; GK-AS geçişlerinin davranışına dokunma);
- `karadul/ghidra/headless.py` (YALNIZ imza bayraklarının bloğu);
- `karadul/reconstruction/gerikurma/bildirim.py` (yalnız GK-C3 kuralı, yalnız hüküm 5 için);
- `tests/test_s2_donus_daraltma.py`, `tests/test_s2b_donus_yan_etki.py`, `tests/test_s2c_*.py`, `tests/test_s1_stack_chk_imzasi.py` (yalnız bayrak değeriyle ilgili), `tests/test_gk_c3_celiski.py` ve `tests/test_gk_c_bildirim.py` (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `tests/test_s2d_*.py`;
- `scripts/arge/gerikurma/{donus_genisligi_olc,stack_chk_olc}.py`;
- `scripts/measurement/mutation_specs_{s2,s2b,s2c,s1,gk_as1,gk_as2,gk_c3}.json` (yalnız bayatlayan `find`) ve yeni `mutation_specs_s2d.json`;
- yeni `docs/arge/2026-11-19_mythos/gerikurma/S-2d.md` ve `S-2d_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/S2d__config.py.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/S2d/`. İlerleme dosyan `S-2d.md`.

## Dokunma

- `karadul/config.py` (yama).
- `c_namer.py` ve ad kanalları (c_namer kapısı ayrı paket), `semantic_namer.py`.
- `karadul/reconstruction/gerikurma/{birim,donusum,kismi_erisim,pcode_baslik,oykun,yerlestir,goruntu,saplama,veri_birimi}.py`, `karadul/pipeline/steps/geri_kurma.py`.
- `c_type_recoverer.py`, `xtride_typer.py`, `karadul/reconstruction/kimlik/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Kural D, sonra kural Q' (testler, commit).
5. Küçük sınama, ardından A6'nın S8 koşusu (künyeler).
6. Ölçüm ve K2 listeleri.
7. Hüküm 5.
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8 `donusum` K → A5 → A6 ve ölçüm kolu. Hemen ardından:
- dar boy, q0 ve `[16]` kalan;
- düşen dosya;
- P-a2 tip isabeti önce → sonra.

Sonra ORTAK §8'deki kalemler, bayrağın açılması için kalanlar (S-2c listesinin güncel hâli), öntanım önerin ve `## Ayak izi`.
