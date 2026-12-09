# T-2b ön kaydı — T-2 kuralının `t2/2` genişlemesi (`tip_kapisi = "tutarli2"`)

**Tarih:** 2026-12-09, 11:4x (ürün koşusu ölçümlerinden önce; ayrı commit). **Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2B.md`. **Dayanak:** `gerikurma/T-2.md` (§5 kalan; B14), `T-2_TASARIM.md` §5. **İlerleme:** `T-2b.md`.

## 0. Bu ön kayıttan ÖNCE görülenler (keşif; beklenti sayılmaz)

Ghidra'sız; ürünün dosya işlevi `typed` metninde yeniden oynatıldı (`tip_tutarlilik_olc.py hakem` + `kural`; `--taban-kip` ile `tutarli` kökünden aday = yazılan ∪ öneri kaydı). Kayıtlar `T2B/ozet/kesif/`.

- **Öntanım** (`ANA/s8_taban_e5205d18`, 250 değişiklik): hakem 18 tutarlı / 232 tutarsız (T-2'yle aynı). `tutarli` 17 yazıyor; **`tutarli2` de 17** (artış 0). Hakemin tutarlı bulup kuralın indirdiği tek değişiklik (Debian tmux `lVar = FUN_…(lVar, …)`) çağrılanın tanımında dönüş tipi işaretçi değil: `t2/2` onu da kabul etmiyor.
- **`a14` + `tutarli` taban kolu** (bu paketin ürün koşusu `T2B/s8_a14_tutarli`, sabit ürün ağacı `urun-e5205d18`; mac/tmux bu ön kayıt yazılırken bitmemişti, GÖRÜLMEDİ): yedi ikilide değişiklik 2 441; hakem tutarlı 80 (cat 1, sort 1, tree 2, sqlite3 9, htop 12, Debian tmux 35, zstd 20; T-2'nin sayılarıyla aynı). `tutarli` bildirime yazılan 20 (Debian tmux 3, zstd 16, cat 0 …), **`tutarli2` 24** (cat + 1, Debian tmux + 3). Kural tutarlı ∧ hakem tutarsız **0** (iki kipte).
- **Neden az (keşif; htop, cat, sort, tree, sqlite3; 401 kullanım önerisi):** çağrı sonucu ataması içeren adayların çağrılanı, ürünün bildiği imzaya göre çoğunlukla işaretçi DÖNDÜRMÜYOR: aday sayısıyla `tanim`'da işaretçi değil 93, tabloda işaretçi değil 7, imza yok 52, işaretçi ve uyumlu 8. `&v` argümanı içeren adayların hiçbirinde parametre tipi bilinmiyor (imza yok 7, parametre listesinin dışında / değişken argüman 11). Hakemin tutarlı bulduğu 25 değişikliğin **25'i de tabanı zaten derlenmeyen birimde** (T-2'nin uyarısı: çağrı satırındaki argüman sayısı hatası atama hatasını örtüyor): T-2'nin "88 çağrı sonucu ataması" sınıfının çoğu kuralın körlüğü değil, hakemin zayıf tanıklığı.
- **Kuralın biçimi bu keşifle seçildi:** gönderimin iki genişlemesine (a, b) ikisi eklendi (c, d), çünkü işaretçi dönen çağrının sonucu ardından neredeyse her zaman boşla karşılaştırılıyor (`lVar1 = aligned_alloc(); if (lVar1 != 0)`) ya da bir çağrıya argüman veriliyor; bu kullanımlar t2/1'de tutarsızdı ve (a) tek başına keşifte 0 değişiklik kazandırıyordu. Dört biçimin katkısı ölçümde AYRI sayılır (kanıt alanı `bicim`), ana oturum (c) ve (d)'yi ayrı kapatabilir.

## 1. Kural `t2/2` (`xtride_typer.kullanim_tutarliligi`, `cagri_imzalari` verilince)

`t2/1`'in kabul ettiği her kullanım (dönüşümlü toplam tabanı, doğrudan dönüşüm, sıfır ataması) + yalnız C'de örtük ve tanısız olan dört biçim:

| | Biçim | Kabul koşulu | Kaynak |
|---|---|---|---|
| a | `v = f(…);` (sağ yan TAM olarak tek çağrı) | `f`'nin bilinen dönüş tipi işaretçi ve `yeni_tip`'e örtük atanabilir: aynı tip, ya da biri `void *` ve kaynakta `const` / `volatile` yok | gönderim hüküm 2 |
| b | `f(…, &v, …)` (`&v` tam argüman) | `f`'nin o konumdaki bilinen parametresi `yeni_tip *`'i örtük alır (`void *` ya da tam `yeni_tip *`); `long *` / `undefined8 *` kabul değil | gönderim hüküm 3 |
| c | `f(…, v, …)` (`v` tam argüman) | o konumdaki parametre `yeni_tip`'i örtük alır (aynı kural) | keşif (ek) |
| d | `v == 0` / `v != 0` (`0`, `0x0`, `NULL`) | `v` sol işlenenin tamamı (önünde ikili aritmetik yok), ardından mantık / ayraç / bitiş | keşif (ek) |

**İmzanın kaynağı** (`cagri_imzalari_kur`; ürünün adımı `_feedback_typing_extras.xtride_cagri_imzalari`): önce belgeli kitaplık tablosu (`gerikurma.imza_tablosu`; Mach-O'da koddaki ad `_` önekli), sonra aynı dizindeki işlev dosyalarının tanım başlığı (Ghidra'nın decompile imzası; farklı imzalı iki tanım varsa ad bilinmez sayılır). Değişken argümanlı konum ve imzası bilinmeyen çağrılan (işlev işaretçisi dahil) kabul DEĞİL. Kabulün dayanağı öneri kaydına yazılır (`kanitli_dosyalar`: çağrılan, tip, kaynak).

## 2. Beklentiler (TAHMİN; aralıklı)

| No | Nicelik | Beklenti |
|---|---|---|
| B1 | Öntanım + `tutarli2`, ürün koşusu: bildirimde kalan / öneri (ilk yineleme) | 17 – 19 / 231 – 233 |
| B2 | **`a14` + `tutarli2`, ürün koşusu, S8: bildirimde kalan** (taban `a14` + `tutarli`: TAHMİN 23 ± 3) | **26 – 45** (yedi ikilide + 4 görüldü; mac/tmux görülmedi: + 0 – 15) |
| B3 | Kalanların isabeti (DWARF, Debian 7; T-1'in yargısıyla; sınıf düzeyi) | yargılanan `tutarli`'da 1 – 3, `tutarli2`'de 1 – 6; yeni yazılanlarda yanlış 0 – 1; Wilson alt 0,909'u GEÇMEZ (veri yok denecek kadar az) |
| B4 | **K4P (`--hedef urun`), `a14` + `tutarli` → `a14` + `tutarli2`** | **düşen 0**; kazanılan 0 – 2 (yeni yazılanların hepsi hakemde tutarlı ve tabanı zaten kırık birimde) |
| B5 | K4P, öntanım (taban `s8_taban_e5205d18`) → öntanım + `tutarli2` | 1 962 ± 2 (T-2'nin `tutarli`'sı 1 962); öntanıma göre düşen 0 |
| B6 | K5P iki çiftte | düşen 0 |
| B7 | Kural tutarlı ∧ hakem tutarsız (`tutarli2`, S8 `a14`, mac/tmux dahil) | 0 – 2 |
| B8 | Kanıt biçimleri (`a14` + `tutarli2`, yeni yazılanlar): `d` (boş karşılaştırma) en sık; `a` ≤ 10; `b` 0 – 2; `c` 0 – 8 | — |
| B9 | Ad hattı (`ad_bagi_olc.py` + ad kayıt dosyaları kıyası): değişen işlev adı / doğru → yanlış | 0 / 0; n-gram ADAY kaydı farkı (T-2 B14 sınıfı) `a14`'te 0 – 20 kayıt, öntanımda 0 – 2; koda yazılan n-gram adı 0 |
| B10 | Bayt eşitliği: `eski` ve `tutarli` kiplerinin dosya işlevi çıktısı bu dalın koduyla (öntanım S8 `typed` yeniden oynatması) | 10 316 / 10 316 dosya eşit |
| B11 | K2: değişen işlevlerden örneklem; yeni `fark_var` | 0 (yalnız bildirim tipi değişiyor; `void *` adımı 1 bayt) |

## 3. Karar ölçütü

`tutarli2` `tutarli`'nın yerine önerilebilir ⇔ **`a14` + `tutarli2` K4P düşen 0 ve K5P düşen 0** (ürünün kendi çıktısıyla, S8) **ve** bildirimde kalan tip artıyor (B2 alt ucu: + 3) **ve** kural tutarlı ∧ hakem tutarsız 0. Artış + 3'ün altındaysa bulgu "genişleme etkisiz" diye yazılır; bayrak yine eklenir (kapalı), öneri `tutarli` kalır.

Öntanım bu paketten değişmez: `tip_kapisi` öntanımı `"eski"`; `eski` ve `tutarli` kiplerinin çıktısı değişmez.

## 4. Mutant listesi (≥ 6; `scripts/measurement/mutation_specs_t2b.json`)

1. `tutarli2` dalında imzalar verilmiyor (kural `t2/1`'e düşer).
2. `isaretci_atanabilir`: `const` denetimi kalkar.
3. `isaretci_atanabilir`: her işaretçi çifti uyumlu.
4. `cagri_donusu_kaniti`: kapanış ayracı sonda değilse de kabul (`f(a) + 8`).
5. `_arguman_konumu`: `&&` denetimi kalkar (`x && &v`).
6. `adres_argumani_kaniti`: parametre listesinin dışındaki konum kabul.
7. `bos_karsilastirma`: önündeki ikili aritmetik denetimi kalkar (`x + v == 0`).
8. `cagri_imzalari_kur`: tanım tabloyu ezer (öncelik ters).
9. `cagri_imzalari_kur`: çelişkili iki tanım düşürülmez.
10. `tip_normu`: işlev işaretçisi denetimi kalkar.
11. `xtride_tablo_imzalari`: Mach-O öneki yok.
12. Öneri kaydında kural sürümü `tutarli2`'de `t2/1` yazılır.
13. `deger_argumani_kaniti`: yön ters (`isaretci_atanabilir(p, yeni_tip)`).
