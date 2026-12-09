# ADK — ön kayıt (c_namer'da işlev başına GK-AD1 kapısı)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/ADK.md`. **Taban:** main `ddd6d717` (ürün kodu `b1a76c34` ile aynı). **Yazıldığı an:** 9 Aralık 2026, ~10:20, ölçümden (A5 + kapı ürün koşusundan) ÖNCE. Bu dosyadaki sayılar ya keşif sayımıdır (§0, kod değişmeden) ya da TAHMİN'dir (§2).

## 0. Keşif sayımı (hüküm 1; kod değişmeden; ölçüm, TAHMİN değil)

Kollar: K = `ANA/s8_taban_b1a76c34` (bayraklar öntanımda), A5 = S2d'nin `s8_A5`'i (ürün ağacı `urun-b1a76c34`, ikili başına `karadul.yaml` ile `analysis.stack_chk_imzasi: acik_donus`; 9 Aralık 08:39–09:38), ADK koşu kökünde APFS klonu `s8_A5`. Araç: `scripts/arge/gerikurma/ad_bagi_olc.py dogruluk` (Debian 7 ikili) + `ozet/betikler/siniflama.py` (koşu kökünde).

- Ad hattı K → A5 (S-2c'nin sayıları birebir yeniden üretildi): gevşek doğru **597 → 580**, **doğru → yanlış 17**, yanlış → doğru 5, doğru → yok 8, yok → doğru 3; tam 230 → 228, **doğru → yanlış 3**.
- Daraltılan işlev (`stack_chk_donus.json`, `neden` `daralt*`): **181** (Debian 7; raporda aday 224). mac/tmux'ta raporda 1 işlev, daraltılan 0.
- Daraltılan işlevlerin parametrelerinde A5'teki R2 bağları: `type_based` **185**, `dataflow` **112** (toplam 297; gevşek doğru 1, yanlış 247, gerisi yargılanamayan), `body_param` 317, `api_param` 11, `passthrough` 1. K'da bu işlevlerin parametrelerinde `type_based` / `dataflow` bağı **0**.
- R1 bağı daraltılan işlevlerin parametrelerinde: K **63** → A5 **10**. A5'te `type_based` / `dataflow` adı alan ve K'da R1 bağı olan (R1'in atladığı) parametre: **56**.
- 17 gevşek doğru → yanlışın yeri:
  - daraltılan işlevin parametresi, A5 kanalı `type_based` **7**, `dataflow` **5** (K'daki kanal: R1 `call_graph_propagation` 8, `body_param` 2, `passthrough` 2);
  - P-b2'nin bıraktığı zstd `001243e4` (`param_sayisi_farkli`), `body_param` → `body_param` **1**;
  - aday olmayan işlev: sqlite3 `00118660` R1 → R1 (parametre), zstd `00126ba0` `passthrough` → R1 (parametre), tmux `0012da48` `local_var` → `api_param` (parametre), zstd `001bb0a0` R1 → `local_var` (yerel) — **4**.
- 3 tam doğru → yanlış: tmux `001b3780` parametre (`body_param` → `dataflow`), zstd `001a7a60` parametre (R1 → `type_based`), zstd `001bcfa4` **yerel** (`api_param` → `local_var`; daraltılan işlevde).

## 1. Kural (S-2c'nin (AD) tasarımı)

c_namer `analyze` içinde, GK-AD1 kapısının hemen ardından: `ghidra_imza_isleme.json` YOKSA `static/ghidra_output/stack_chk_donus.json` okunur; `neden`'i `daralt` önekli işlevlerin `_FunctionInfo.imza_isleme`'si True olur (işçi kapısı), en az bir işlev eşleşirse `_imza_isleme_acik` True olur (ana süreç kapısı; `_imza_param_kanit_ana_surec` işlev başına alana bakar). Köken kaydına `imza_param_kapi_daraltma` (kapının açıldığı işlev sayısı) girer. `ghidra_imza_isleme.json` varsa davranış bugünkü (bütün işlevler). Bayrak yok: kural yalnız `acik_donus` koşusunun raporu varken çalışır; `kapali` koşuda rapor yok.

## 2. Beklentiler (TAHMİN; aralıklı)

| No | Ölçü | Beklenti |
|---|---|---|
| ADK1 | ad hattı gevşek doğru → yanlış, K → A5 + kapı (S8 Debian 7) | 17 → **2 – 5** (kabul ölçütü ≤ 5): daraltılan parametrelerdeki 12'nin 10 – 12'si kalkar (K'daki kanal geri gelir: R1 yayılımı, `body_param`, `passthrough`); aday olmayan 4 + `001243e4` 1 büyük ölçüde kalır (0 – 2'si R1'in çağıran adı değişince düzelebilir) |
| ADK2 | ad hattı tam doğru → yanlış | 3 → **0 – 1** (kabul ≤ 1; `001bcfa4`'ün yereli kapının dışında, kalması beklenir) |
| ADK3 | yeni doğru → yanlış (A5'te doğru olup A5 + kapıda yanlış) | 0 – 2 (A5'te daraltılan parametrede `dataflow`'un tek doğru adı kanıt satırına iner) |
| ADK4 | değişen işlev adı (K ↔ A5 + kapı ve A5 ↔ A5 + kapı) | **0** |
| ADK5 | R1 bağı daraltılan parametrelerde | A5 10 → **45 – 70** (K 63) |
| ADK6 | daraltılan parametrelerde `type_based` / `dataflow` bağı | 297 → **0**; köken kaydında `imza_param_kapi_daraltma` = ikili başına daraltılan işlev sayısı (Debian 7 toplam 181) |
| ADK7 | yeni kanal ateşlemesi (A5 ↔ A5 + kapı, kanal kümesi) | yeni kanal **yok**; kanıt satırı (`imza_param_kanit`) yalnız daraltılan işlevlerde |
| ADK8 | derlenebilirlik (K4P `onsoz` / K5P `donusum`, `urun_onsoz_olc.py --hedef urun`, A5 ↔ A5 + kapı) | fark **0** (değişen yalnız parametre adı) |
| ADK9 | `kapali` çıktısı | **bayt eşit** (rapor yok: kural hiç girmez; sınama + c_namer yeniden oynatması; S8 `kapali` ürün koşusu bu pakette koşulmayabilir: süre) |
| ADK10 | rapor yokken ve `imza_isleme` açıkken davranış | bugünkü ile aynı (sınama) |

## 3. Mutant listesi (`scripts/measurement/mutation_specs_adk.json`; ≥ 6, hepsinin ölmesi beklenir)

1. rapor yolu değişir (`stack_chk_donus.json` → başka ad);
2. `neden` öneki koşulu `== "daralt"` olur (`daralt_govde` / `daralt_okuyansiz` / `daralt_tutarsiz_kanit` dışarıda kalır);
3. işlev başına süzgeç kalkar (rapor varken bütün işlevlerde kapı);
4. ana süreç kapısı açılmaz (`_imza_isleme_acik` False kalır);
5. `not self._imza_isleme_acik` koruması kalkar (imza raporu varken dar raporu karara girer);
6. adres anahtarı normalleştirmesi bozulur (`0x` / baştaki sıfır);
7. okunamayan rapor hata fırlatır (boş küme yerine);
8. köken kaydı alanı yazılmaz / bayrak kapalıyken de yazılır.

## 4. Ölçüm sırası

Sınama → c_namer yeniden oynatması (cat / tmux A5 çalışma alanı; K çalışma alanında `kapali` bayt eşitliği) → `cat` ürün küçük sınaması → S8 A5 + kapı (worktree'den; Debian 7 + mac/tmux) → `ad_bagi_olc dogruluk` K / A5 / A5K, `islev_adi` → `urun_onsoz_olc` A5 ↔ A5K. Sert son 11:45; 11:00'den sonra yeni ölçüm kalemi başlatılmaz.
