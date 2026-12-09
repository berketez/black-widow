# B2I — ön kayıt (ölçümden ÖNCE; 9 Aralık 2026, ~13:05)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/B2I.md`. Taban: main `edf29d62`. K kolu `ANA/s8_taban_e5205d18` (bayrak kapalı, ürün kodu `e5205d18`). Bu dosya kurallar yazılmadan ve ürün koşusu yapılmadan önce commit'lenir; tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Keşif sayımı (hüküm 1; kod değişmeden; K kolu; KEŞİF, ön kayıttan önce yapıldı)

Araç `scripts/arge/gerikurma/b2i_olc.py say` (ad / DWARF eşlemesi `ad_bagi_olc.py`, aday listesi ve çağrı yeri adları `ad_uzlasma_olc.py`; gevşek ölçüt `match_lenient`). Çıktı `B2I/ozet/b2i_kesif_K2.json` (25 sn).

| Durum | Sayı (S8; mac/tmux DWARF'sız) | Eşlenen (Debian 7) | Gevşek doğru | İsabet |
|---|---|---|---|---|
| B-2 çelişki: `api_param` ≠ `body_param` (R2 bağı; hepsi parametre, kazanan hep `api_param`) | 700 (mac 189) | 444 | 54 | %12,2 |
| B-2 aynı ad (`api_param` = `body_param`) | 8 | 7 | 7 | — (dokunulmaz) |
| B-2b: kazanan `api_param`, çağrı yerleri tutarsız (k2t) — parametre | 90 (mac 18) | 62 | 3 | %4,8 |
| aynı — yerel | 76 (mac 21) | 16 | 1 | %6,3 |
| I-1: `string_context/oz_ad`, kanıt dizgisi ≥ 2 işlevde (`coklu`) | 40 (mac 14) | 25 | 9 | %36 |
| I-1: kanıt dizgisi yalnız çağıranda (`cagiran`) | 1 (debian/tmux `FUN_00164a80` → `screen_reflow`, gerçek: günlükleme işlevi) | 1 | 0 | %0 |
| (karşılaştırma) `oz_ad`, dizgi yalnız işlevin kendisinde (`oz`) | 130 (mac 50) | 80 | 49 | %61 |
| I-3: çağrıda geçip tanımı / bildirimi olmayan ürün adı | **1** (debian/tmux `screen_reflow`, 121 dosyada çağrı; kanal `string_context/oz_ad`; son haritada `candidates`, `not_in_code`) | — | — | — |

**I-3'ün kökü (keşif, dosyadan):** ikinci yinelemede (`src_iter1`, yalnız 164 değişen dosya işlenir) c_namer'ın gövde ayırıcısı, tanımı işlenen dosyalarda olmayan `FUN_00164a80`'in gövdesi diye `FUN_00179360.c`'deki çok satırlı bir ÇAĞRIYI alıyor (satır `)` ile bitiyor, `;` sonraki satırda); çağrının `"screen_reflow"` argümanı öz ad kanıtı oluyor (`evidence_origin: body_literal`); genel ad değiştirici yalnız işlenen 121 dosyadaki çağrıları yeniden adlandırıyor, tanım dosyası (işlenmeyen) ve bildirim eski adda kalıyor. Aynı örnek hem I-1 hem I-3. Öbür "tanım dosyası işlenmeyen genel ad"lar (`_start`, `__do_global_dtors_aux`, her Debian ikilisinde 2) kodda hiç geçmiyor (I-3 sayacına girmiyor).

## 2. Kurallar (bayrak `binary_reconstruction.b2i_kurallari`, liste; öntanım boş = hepsi kapalı)

- **b2a:** yerel anahtarda strateji başına ilk adaylar arasında `api_param` ve `body_param` farklı ad veriyorsa hiçbir ad koda girmez; öneri dosyasına (`yerel_ad_onerileri.json`) ve köken kaydına (`yazim: oneri`, `b2i_kural: b2a`) iner.
- **b2b:** kazanan `api_param` ve çağrı yerlerinin önerdiği adlar (aynı değişkenin bilinen API çağrılarındaki parametre adları, gövde sırasıyla) birden çok ve farklıysa ad koda girmez; öneriye iner (`b2i_kural: b2b`).
- **b2c (kayıt; öntanımda çalışır):** `api_param` adayının köken kaydına `cagri_yerleri` = [çağrılan, argüman sırası, önerilen ad] listesi. Ad haritası ve `.c` bayt eşit.
- **i1:** `string_context` adayının alt kanalı `oz_ad` ve kanıt dizgisi S, adlandırılan işlevden BAŞKA bir işlevde de geçiyorsa (dizgi dökümündeki başvuranlar ∪ c_namer'ın gövdelerindeki `"S"` literali) aday atılır (çağıran tarafı için kural yazılmadı: yalnız çağrılan tarafı).
- **i3:** genel bir işlev adı (anahtar bir işlevin adı) yalnız işlevin tanım dosyası bu koşuda işlenen dosyalar arasındaysa yazılır; tanımı işlenmiyor ama adı işlenen dosyalarda geçiyorsa ad hiçbir yere yazılmaz (köken kaydında `eliminated_keys.i3_tanim_islenmiyor`). Düzeltme c_namer'da (c_project_builder'a dokunulmaz).

## 3. Beklentiler (TAHMİN, aralıklı; kapalı → açık = dört kural birden; S8 ürün koşusu)

| | Ölçü | TAHMİN |
|---|---|---|
| E1 | Yerel / parametre (Debian 7, DIE başına, gevşek; `ad_bagi_olc dogruluk`): doğru → yok | 35 – 60 |
| E2 | aynı: yanlış → yok | 280 – 470 |
| E3 | aynı: doğru → yanlış | 0 – 3 (yalnız çakışma eki kayması) |
| E4 | aynı: yanlış → doğru | 0 – 3 |
| E5 | B-2a'nın tek başına payı (köken kaydı `b2i_kural: b2a` öneri sayısı, S8) | 600 – 720 |
| E6 | B-2b'nin payı (`b2i_kural: b2b`, S8; B-2a'dan sonra kalan) | 60 – 170 |
| E7 | İşlev adı (Debian 7, `out/naming_map.json` `mappings`, DWARF işlev adı, gevşek): doğru → yok | 4 – 10 |
| E8 | aynı: yanlış → yok | 10 – 20 |
| E9 | aynı: doğru → yanlış | 0 – 2 |
| E10 | I-3 sayacı (S8) | 1 → **0** |
| E11 | K4P (`urun_onsoz_olc.py --hedef urun`): düşen dosya | **0**; debian/tmux'ta kazanılan 0 – 121 |
| E12 | `kapali` kolu ↔ `s8_taban_e5205d18`: `naming_map.json` (üç yer) ve Ghidra çıktısı `s8_esitlik.py`'de 8 / 8 eşit; `out/src` `.c` 8 / 8 bayt eşit; değişen yalnız `naming_provenance.json` (b2c alanı) | 8 / 8 |
| E13 | Mutant sayısı; hepsi ölür | ≥ 8; hepsi |

Kural ölçüm verisine bakılarak KURULMADI: dört kural gönderimin hükmünden ve GK-AD2 §9'dan; eşik yok (yarı / yarı bölme gerekmiyor). I-1'in "başka işlevde de geçen dizgi" tanımı keşif sayımına bakılarak seçildi (gönderimin "birden çok ayrı çağıran"ı + GK-VA1'in tek çağıranlı örneği); bunun bedeli E7'de.

## 4. Mutant listesi (plan; ≥ 8)

1. b2a koşulu tersine (`!=` → `==`); 2. b2a öneri yerine kod; 3. b2b tutarsızlık sınaması (`len(set) > 1` → `> 2`); 4. b2b'de tek çağrı yeri de tutarsız sayılır; 5. b2c kaydı yazılmaz; 6. b2c argüman sırası kayar; 7. i1 "başka işlev" sınaması kendini de sayar; 8. i1 alt kanal sınaması düşer; 9. i3 tanım sınaması düşer; 10. i3 başvuru sınaması düşer (başvurusuz ad da düşer); 11. bayrak okuyucu bilinmeyen kuralı sessizce yutar.
