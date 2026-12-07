# S2b — S-2b: dönüş daraltmasının yan etkileri (parametre yayılımı, çağıransız işlev) — `stack_chk_imzasi` bayrağının açılma önkoşulu (geri kurma; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-19, A-42, A-50), **`docs/arge/2026-11-19_mythos/gerikurma/S-2.md` (tamamı) ve `S-2_on_kayit.md`**, `gerikurma/S-1.md`, `gerikurma/GK-AS2.md` (V1 düzeneği), `gerikurma/GK-C3.md` (önsözde `undefined8` ↔ işaretçi çelişkisi kuralı), `gerikurma/GK-AD1.md` (imza işlemenin ad kanallarına etkisi), `karadul/ghidra/imza_isleme.py` (S-2'nin bölümü: `daraltma_karari`, `cagri_okumalari`, `donus_daraltma_gecisi`; `_isle_v1_yedekli`, `imzayi_isle`), `karadul/ghidra/headless.py` (yalnız imza bayraklarının bloğu), `scripts/arge/gerikurma/{donus_genisligi_olc,stack_chk_olc,urun_onsoz_olc,ad_bagi_olc}.py`. S-2'nin özetleri: `~/karadul_olcum/runs/dalga1-2026-11-23/S2/ozet/` (salt okunur). Ana oturumun kolları: K = `ANA/s8_taban_21583a47`, A (`acik`) = `ANA/dogrulama/s1_s8/s8_A`, A2 (`acik_donus`, bugünkü main) = `ANA/dogrulama/s2_s8/s8_A2` (kökünde sekiz ikilinin `kosu_kunyesi.json`'ı varsa hazırdır; yoksa bekle ya da kendin koş).

## Neden

S-2 (`acik_donus`) işini yapıyor: S8'de `donusum` 2 869 → 3 049 (`acik`) → 3 092; önsözünde `[16]` bildirimi olan işlev 225 → 84; `[16]` yüzünden düşen dosya 34 → 6; DWARF'a göre yanlış 16 bayt olan 149 işlevin 89'u doğru boya indi; 321 doğru `void` → değer korundu. Ama **taban → A2 düşen dosya 27** (beklenti 0–10 tutmadı):

- `[16]` bildirimi: 6 dosya (kalan 84 işlev: çağıransız 55, okuyan yok 9, üst yarıyı okuyan çağıran 9, parametre kanıtı tutarsız 6, `q0` deposu 5).
- **Yeni sınıf, tip uyuşmazlığı (yalnız `onsoz`, 15 dosya):** V1 düzeneği dönüşle birlikte parametreleri de işliyor (Ghidra imza kaynağı DEFAULT'tan çıkınca girdileri `void` diye kilitliyor: `voidinputlock`; yalnız dönüş daraltılamıyor); işlenen tipli parametre (`char *`) çağıranın decompile'ına geçiyor, onu çağıran işlev tamsayı geçiriyor.
- **Yeni sınıf, argüman sayısı (yalnız `donusum`, 6 dosya, hepsi Debian tmux):** kilitlenen 8 parametre çağıranı 3 parametreden 8'e çıkarıyor.
- Ad hattı: doğru → yanlış gevşek ölçütte 19 (10'u `type_based`); S-1'de 5 idi.

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden; S-2'nin özetlerinden ve A2 kolundan):** 27 düşen dosyanın her birinde hatayı üreten işlev çifti ve mekanizma (S-2'nin sınıflaması hipotezdir: yeniden üret); daraltılan 141 işlevde parametre sayısı / tipi geçiş 1'e göre kaç işlevde değişti; `type_based` kanalının yeni ateşlediği 10 yanlış adın hangi parametre tipinden geldiği.
2. **Kural adayları (her biri AYRI ölçülür; ön kayıtta karar tablosu):**
   - (P) **parametre yayılımını kes:** daraltılan işlevin parametrelerini (a) yansız `undefined<n>` olarak işle, ya da (b) parametre sayısını ancak bütün çağıranlar aynı sayıda argüman geçiriyorsa kilitle, değilse o işlevi daraltma. (a)'da GK-C3'ün `undefined8` ↔ işaretçi çelişkisi kazancı geri alabilir (S-2 ajanının TAHMİNİ): ölç.
   - (G) **çağıransız 55 işlev için gövde kanıtı:** bütün dönüş yollarında `x1`'e son yazan komut koruma sıfırlaması (`mov x1,#0x0`) ise dönüş 8 bayta iner. S-2'nin keşfinde meşru 16 baytlık dönüşlerin hiçbirinde bu yok: S8'in tamamında ve DWARF'a karşı yeniden ölç (yanlış daraltma 0 olmalı). Kanıt P-code / komut düzeyinde nereden okunuyor: yaz.
   - (Q) `q0` deposu (5 işlev): yalnız say ve öner; kural yazma.
3. **Kabul (ön kayıtta; kol A3 = yeni davranış):** taban → A3 düşen dosya: `[16]`, tip uyuşmazlığı ve argüman sayısı sınıflarında **0** (her düşen incelenir); `donusum` ≥ 3 092 ve `onsoz` ≥ 2 011 (S-2'nin altına inmez); DWARF: doğru boya inen ≥ 89, **321 korunur**, meşru 16 baytlık 4 / 4 korunur, yeni yanlış sınıf yok; ad hattı doğru → yanlış gevşek ≤ 5 (S-1 düzeyi), tam 0; değişen işlev adı 0.
4. **Bayrak:** `kapali` ve `acik` bayt eşit kalır. `acik_donus`'un davranışını değiştirebilirsin (henüz öntanım değil), ama S-2'nin ölçülen davranışı bir anahtarla yeniden üretilebilir kalsın (önerin ön kayıtta; `config.py`'ye dokunma, gerekiyorsa yama `yamalar/S2b__config.py.patch`).
5. **Ölçüm (S8; Ghidra kuyruğu; kendi worktree'nden ürün koşusu):** hüküm 3'ün bütün satırları; ürünün kendi çıktısı = ölçüm kolu (`--hedef urun`); A2 ↔ A3 decompile metni farkı (işlev sayısı ve sınıfı); süre (S-2: ikili başına 2,2 – 23,8 sn, fazladan tam bir decompile geçişi: büyük ikilide bedeli TAHMİN et, ölçme).
6. **K2 koşma** (ana oturumun işi); S-2'nin dört K2 listesinin A3 karşılıklarını `ozet/`'e bırak.
7. Bilinmeyen bayrak değeri bugün sessizce `kapali` sayılıyor (`getattr … == "acik_donus"`): bilinmeyen değerde açık hata ver (V-İ'nin `isaret_bayragi` düzeni), sınamasıyla.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/S-2b_on_kayit.md`)

Hüküm 1 keşiftir. Kural başına karar tablosu; hüküm 3'ün satırları için beklenti (TAHMİN, aralıklı); mutant listesi.

## Yazabileceğin dosyalar

`karadul/ghidra/imza_isleme.py` (yalnız S-2'nin bölümü ve yeni yardımcılar; GK-AS geçişlerinin davranışına dokunma), `karadul/ghidra/headless.py` (YALNIZ imza bayraklarının bloğu), `tests/test_s2_donus_daraltma.py`, `tests/test_s1_stack_chk_imzasi.py` (yalnız bayrak değeri denetimiyle ilgili ek), yeni `tests/test_s2b_*.py`, `scripts/arge/gerikurma/donus_genisligi_olc.py`, `scripts/measurement/mutation_specs_{s2,s1,gk_as1,gk_as2}.json` (yalnız bayatlayan `find`), yeni `mutation_specs_s2b.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/S-2b.md` ve `S-2b_on_kayit.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/S2b__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/`.

## Dokunma

`karadul/config.py` (yama), `karadul/reconstruction/gerikurma/` (hepsi; GK-E5b çalışıyor), `karadul/pipeline/steps/`, `xtride_typer.py`, `_feedback_typing_extras.py` (T-2), `_feedback_naming_bindiff.py` (PK-4c), `c_namer.py` ve ad kanalları, `karadul/reconstruction/kimlik/`, `ANA/`, `S1/`, `S2/`.

## Sıra

1. Okuma. 2. Hüküm 1. 3. Ön kayıt → commit. 4. (P) → testler → küçük sınama (`cat`, `tree`, Debian tmux) → commit. 5. (G) → aynı. 6. S8 A3. 7. Bayt eşitliği (`kapali`, `acik`). 8. Mutasyon (≥ 10). 9. Tam takım.

## Dönüş mesajı

İlk satır: **ürünün kendi çıktısıyla** S8'de derlenen dosya K → A → A2 → A3 (`onsoz`, `donusum`) ve ölçüm kolu; hemen ardından taban → A3 düşen dosya (sınıf sınıf). Sonra ORTAK §8'deki kalemler + hüküm 3'ün her satırı (tuttu / tutmadı), kural başına etki, kalan `[16]` işlevlerin dağılımı, K2 listeleri, bayrağın açılması için kalanlar.
