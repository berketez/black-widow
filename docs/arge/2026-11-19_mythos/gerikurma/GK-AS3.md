# GK-AS3 — ad bağı kayma ölçümü: imza işleme açılınca kurtarılan adlar yanlış değişkene gidiyor mu — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS3.md`. **Taban:** main `76a1fc6b` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-AS3_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS3/`. **Sert son:** 13:00. `import karadul` → worktree. Başlangıç 10:32; `uptime` 10:37 yük 11,38 / 10,39 / 10,17; disk boş 266 GiB.

Bu paket ölçümdür: ürün koduna dokunmaz, ürün koşusu yapmaz, Ghidra kuyruğuna girmez. Girdiler salt okunur: K = `ANA/s8_taban_82595172` (bayrak kapalı), E = `GKAS2/s8_E` (`kanit`), EV2 = `GKAS2/s8_EV2` (`kanit_v1`, son biçim).

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Girdilerin ad hattı dışı farkı; yerel ad kaydını üreten kod; yüksek değişken dökümünün alanları | bitti (aşağıda) |
| 2 | Ön kayıt | bitti, `0d566bff` |
| 3 | Betik + testler | bitti (aşağıda): test 21, mutant 17 / 17 öldü |
| 4 | A-42 küçük sınama: `cat`, `sort` | bitti 10:43–10:47 (aşağıda): elle sağlamada çelişki 0 → S8'e geçildi |
| 5 | S8 yapısal sayım | — |
| 6 | Debian 7 ikilide doğruluk | — |
| 7 | "Kaydı" örneklerinin elle incelemesi | — |
| 8 | Karar tablosu | — |
| 9 | İkinci koşu, mutasyon | — |
| 10 | Tam takım | — |
| 11 | Koşu kökü temizliği | — |

## Kalem 1 — girdiler, kayıtlar, döküm alanları

### 1a. Ad hattı dışı fark (hüküm 1)

- Koşu künyeleri: K `82595172` (kirli yok), E `e53efe20`, EV2 `f77d5104` (`kosu_kunyesi.json`).
- Ürün kodu farkı (`git diff --stat 82595172 <c> -- karadul/`): **yalnız `karadul/ghidra/imza_isleme.py` ve `karadul/ghidra/imza_karari.py`** (E: +28 / −1; EV2: +142 / −15). İkisi de yalnız `analysis.imza_isleme` açıkken çağrılan geçişin dosyaları (ölçüm kaydı `void_engeli_islevler`, `Cagri.donus_boy`; EV2'de V1). Adlandırıcılara (`semantic_namer.py`, `c_namer.py`, ad birleştirici), yeniden kurmaya ve önsöze dokunan fark **yok**.
- GK-AS2'nin kendi K koşusu (`cat_K`, bu dalın ürünü bayraklar kapalı) ↔ `ANA/s8_taban_82595172` `cat`: 322 dosya fark 0, ad haritası eşit (`GKAS2/ozet/esitlik_Y7a_cat_ANA_K.json`). `cat_K`'nın kendisi silinmiş; yalnız özeti duruyor.
- Sonuç: K ↔ E ↔ EV2 arasındaki ad farkı yalnız bayrağın (geçişin) etkisidir; ad hattı dışı bir ürün farkı ölçüme girmiyor.

### 1b. Yerel ad kaydını üreten kod (iki kayıt)

| Kayıt | Dosya (çalışma alanında) | Yazan kod | Anahtar | Kanal alanı |
|---|---|---|---|---|
| R1 | `reconstructed/param_naming_map.json` → `functions[f].renames` | `SemanticParameterNamer` (`karadul/reconstruction/engineering/semantic_namer.py`, "7. param_naming_map.json kaydet") | (işlev adı, Ghidra adı) → ad; S8'de anahtarların hepsi `param_N` | `functions[f].names[g].source` (`call_graph_propagation`, `type_heuristic`, `signature_based`, `call_context`) |
| R2 | `reconstructed/src/naming_map.json` → `per_function[f]` | c_namer + ad birleştirici (yerel ve parametre; `_strategy_local_var_naming`, `_strategy_dataflow` …) | (işlev adı, Ghidra adı) → ad; `param_N`, `uVarN`, `local_XX`, `pcVarN` … | `reconstructed/src/naming_provenance.json` → `per_function[f][g].strategy` (`local_var`, `api_param`, `body_param`, `dataflow`, `passthrough`, `type_based`) |

- GK-AS1 / GK-AS2'nin "yerel ad kaydı değişen işlev" sayısı yalnız R1'den sayılmıştı. R2, gönderimin asıl riskini (Ghidra'nın yerel adları `uVar1` …) taşıyan kayıttır; bu paket ikisini ayrı ayrı ölçer.
- Ölçümden önce görülen tek sayı (yapı denetimi): R1'de bağ K 1 423 (1 007 işlev) / E 303 (223) / EV2 303 (223); kanal dağılımı K `call_graph_propagation` 1 301, `type_heuristic` 87, `signature_based` 28, `call_context` 7. Kayma sayılmadı.

### 1c. Yüksek değişken dökümü (`static/ghidra_output/pcode.jsonl`)

- Satır başına işlev: `n` (ad), `a` (giriş adresi), `ops`, `vars`. `vars` öğesi: `name`, `type`, `size`, `storage` = `str(HighVariable.getRepresentative())` (`karadul/ghidra/headless.py`, decompile adımı, "Selective P-Code extraction"; `high_var_sort_key` ile sıralı).
- Döküm aynı decompile'dan (E / EV2'de geçişten sonraki decompile): C metnindeki Ghidra adı ile `vars[].name` aynı yüksek simgedir.
- **Dökümde ilk tanım / kullanım adresi YOK** (temsilci varnode'un yalnız alan / ofset / boyu yazılıyor; `getPCAddress` dökülmüyor). Vekil ve kör noktası ön kayıtta.
- `cat` K'da (yapı denetimi): `vars` 914 öğe; alan `register` 721 (parametre 196), `stack` 132, `unique` 54, `unknown` 7. Aynı yazmacı paylaşan değişken var (ör. `FUN_001021e8`: `iVar2` ve `param_1` ikisi de `(register, 0x4000, 4)`).

## Kalem 3 — betik ve testler

- `scripts/arge/gerikurma/ad_bagi_olc.py`: alt komutlar `yapisal` (K ↔ kol sınıfları; `ozet/yapisal_<ad>.json`, `kayan_<ad>.json`, bağ dökümü `bag_<ad>.json`), `dogruluk` (Debian, dbgsym; `ozet/dogruluk_<ad>.json`, bağ başına yargı `dogruluk_<ad>_bag.json`), `islev_adi` (hüküm 5). Sabitler (`S8`, `S8_DEBIAN`, `DBGSYM_ESLEME`, dwz ek dosyası, klon simgeleri) GK-AS2'nin `imza_isleme_olc.py`'sinden içe aktarılır; ad ölçütleri `function_f1.match_lenient` ve `ad_bicimi.harf_tam`'dan. Girdi kökleri (`ANA`, `GKAS0`, `GKAS1`, `GKAS2`) yazılmaz.
- DWARF okuyucu: `dwarfdump --debug-info -v` (konum listeleri çok satırlı okunur; GK-AS2'nin okuyucusu yalnız ilk satırı alıyordu), dwz ek dosyasının DIE'leri ve `--debug-str` dizgi tablosu (`DW_FORM_GNU_strp_alt` adları; düz `dwarfdump` bunları `()` basıyor: `cat`'te 862 addan 524'ü).
- Ölçümle ön kayda eklenen alt sütun (sınıf değil, bilgi): "belirsiz" bağın iki koldaki temsilci varnode metni aynı mı (`ayni_temsilci` / `farkli_temsilci` / `temsilci_yok`). Gerekçe: küçük sınamada belirsiz 481 / 1 334; kaymanın görünmeyen payı için zayıf ipucu.
- Test `tests/test_gk_as3_ad_bagi.py` **21** (depolama, tür, kimlik: param / yerel aynı yazmaçta ayrı, paylaşılan yazmaç belirsiz, boy kimliğe girmez; bağ kurma iki kayıt + kanal + çoklu adres; sınıflar: korundu, kaydı, adı değişti, düştü + eklendi, anahtar değişti, belirsiz, kayıtlar ayrı, K'da anahtarı olan kol bağının başka K bağına eşlenmemesi; sayım ve alt sütun; Ghidra yeri, DWARF yeri, giriş yeri; eşleme; DWARF metni + dwz ad zinciri; DIE geçişleri; ad ölçütleri; işlev adı farkı; çıktı kökü). Mutasyon `mutation_specs_gk_as3.json` **17 / 17 öldü** (ilk koşuda 3 hayatta kaldı: `dustu`'da eşlenen kol bağı, K anahtarlı kol bağının ikinci eşlemesi, çoklu param adayı; üç test eklendi).

## Kalem 4 — A-42 küçük sınama (`cat`, `sort`; 10:43–10:47, yük altında: `uptime` 10:43 8,41 / 9,08 / 9,59)

- **Yapısal (K ↔ EV2, iki ikili):** K bağı 1 334 (R1 + R2), kimliği kurulan 825 (%61,8); kaydı **0**; korundu 592, anahtar değişti (ad değişkenle gitti) 31, adı değişti 126, düştü 104, belirsiz 481, eklendi 398.
- **Elle sağlama (her sınıftan bir örnek, `tmp/elle_bak.py`; iki kolun `pcode.jsonl` `vars`'ı ve ham decompile'ı yan yana):** korundu (`FUN_00106bc0` `pcVar4`, iki kolda x1, gövde aynı), anahtar değişti (`FUN_001025e0` `uVar28` → EV2'de `sVar31`, ikisi de x28; aynı ad değişkenle gitti: adın Ghidra anahtarına değil değişkene bağlı kaldığının örneği), adı değişti (`FUN_00105eb0` `param_5`, x4, iki kolda aynı yer, ad farklı), düştü (R1 `FUN_00104080` `param_2`, gövde aynı; çağıran tarafındaki yayılım kayboldu), belirsiz (`FUN_001025e0` `ppuVar22`: K'da x20, EV2'de x19, ikisi de paylaşılan yazmaç; ad da farklı), eklendi (`FUN_00103b20` `param_4`, gövde aynı, yalnız EV2'de ad). **Betiğin hükmüyle çelişen 0 / 6.**
- **DWARF eşlemesi (cat, elle; dbgsym dökümünde DIE'yi açarak):** `FUN_001041c8` `param_1` x0 → girişte `DW_OP_reg0` olan 1. parametre; `param_3` x2 → girişte `DW_OP_reg2` olan parametre; `param_8` x7 → girişte `DW_OP_reg7` olan parametre; `FUN_001025e0` `param_2` x1 → girişte `DW_OP_reg1` olan parametre; `local_13c` `(stack, −0x13c)` → `DW_OP_fbreg -316` olan değişken. **5 / 5 doğru eşlendi.** Taban +0x100000 (GK-AS2 ile aynı).
- **Doğruluk küçük sınaması (cat; K / E / EV2; gevşek ölçüt):** eşlenen bağ K 107 / E 191 / EV2 192; doğru 13 / 12 / 12. DIE geçişi K → EV2: doğru → yanlış 3, yanlış → doğru 0, yok → yanlış 80, yok → doğru 2. Artışın kaynağı: E / EV2'de parametrelere tip işlendiği için R2'nin `type_based` kanalı 69 parametreye ad veriyor (K'da 0).
- Hüküm: ön kaydın A-42 beklentisi tuttu (uçtan uca koşu, 6 bağ + 5 eşleme elle, çelişki 0) → S8.
