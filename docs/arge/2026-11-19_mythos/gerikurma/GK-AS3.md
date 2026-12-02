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
| 5 | S8 yapısal sayım | bitti 10:48–10:49 (aşağıda): K ↔ EV2 kaydı **58** / 14 208; K ↔ E 61 |
| 6 | Debian 7 ikilide doğruluk | bitti 10:51–10:52 (aşağıda): DIE başına doğru → yanlış 96, yanlış → doğru 24 (gevşek) |
| 7 | "Kaydı" örneklerinin elle incelemesi | bitti (aşağıda): 58 / 58 incelendi; gerçekten başka değişken 49 |
| 8 | Karar tablosu | bitti (aşağıda): kabul ölçütü (0 kayan bağ) tutmuyor; asıl ad maliyeti kanal değişimi |
| 9 | İkinci koşu, mutasyon | bitti: ikinci koşu 10 / 10 bayt eşit; son kodda mutasyon 17 / 17 |
| 10 | Tam takım | bitti: 12 635 geçti / 60 atlandı / 0 kaldı (879 sn) |
| 11 | Koşu kökü temizliği | bitti: `ozet/` dışı silindi (117 916 KB); kalan `ozet/` 464 KB |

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

## Kalem 5 — S8 yapısal sayım (10:48–10:49, yük altında: `uptime` 10:48 9,18 / 8,72 / 9,10; çıktı `kosu1/ozet/yapisal_K_{E,EV2}.json`)

**Bağ sayısı:** K 38 635 (R1 1 423 + R2 37 212; aynı (işlev, anahtar) iki kayıtta 4), E 44 116, EV2 44 405.

| K bağı başına sınıf (8 ikili) | K ↔ E | K ↔ EV2 |
|---|---|---|
| korundu (aynı anahtar, aynı ad, aynı kimlik) | 14 319 | 14 150 |
| korundu, anahtar değişti (aynı kimlik, aynı ad, başka Ghidra adı) | 1 267 | 1 307 |
| **kaydı** (aynı anahtar, aynı ad, kimlik farklı) | **61** | **58** |
| adı değişti (aynı kimlik, başka ad) | 4 696 | 4 736 |
| düştü | 4 277 | 4 389 |
| belirsiz (kimlik bir tarafta kurulamıyor) | 14 015 | 13 995 |
| toplam K bağı | 38 635 | 38 635 |
| eklendi (kol bağı; payda kol bağları) | 9 802 / 44 116 | 10 203 / 44 405 |

- **Kayan bağ payı (B1'in paydası = kimliği iki kolda da kurulan aynı anahtarlı aynı adlı bağ = korundu + kaydı):** K ↔ EV2 **58 / 14 208 (%0,41)**; K ↔ E 61 / 14 380 (%0,42). Kimliği K'da kurulan bütün bağa göre 58 / 23 135.
- **Kayıt ve tür (K ↔ EV2):** R1 (parametre) kaydı **0** (korundu 142, adı değişti 79, düştü 1 193, belirsiz 9; eklendi 73); R2 kaydı 58 (korundu 14 008, anahtar değişti 1 307, adı değişti 4 657, düştü 3 196, belirsiz 13 986; eklendi 10 130). Parametre: kaydı **0** (korundu 6 651, adı değişti 3 485, düştü 1 210, belirsiz 17; eklendi 5 923). Yerel: kaydı **58** (korundu 7 499, anahtar değişti 1 307, adı değişti 1 251, düştü 3 179, belirsiz 13 978; eklendi 4 280).
- **Kanal (K ↔ EV2'de kayanlar):** R2 `local_var` 57, R2 `dataflow` 1; 58'in 58'inde iki kolun köken gerekçesi ve stratejisi **aynı** (`naming_provenance.json` `reason` / `strategy`; ör. "Usage pattern: <desen>" iki tarafta aynı desen). Depolama: yazmaç → yazmaç 57, yığın → yığın 1. İkili: debian/tmux 26, mac/tmux 17, zstd 10, sqlite3 4, htop 1; cat, sort, tree 0.
- **Kimliği kurulabilen bağ payı (B4; K tarafı):** **23 135 / 38 635 (%59,9)**. Parametre 11 296 / 11 363 (%99,4; kurulamayan: depolama çözülemedi 42, işlev adı çok adresli 13, işlev dökümde yok 12). Yerel 11 839 / 27 272 (%43,4; kurulamayan: paylaşılan yazmaç 11 257, `unique` 4 077, depolama çözülemedi 77, `VARIABLE` 16, çok adresli 6). Kol tarafı EV2 28 096 / 44 405 (%63,3).
- **Belirsizin alt sütunu (K ↔ EV2, 13 995):** iki kolda temsilci varnode'u aynı 9 703, farklı 942, temsilci yok 3 350. "Aynı anahtar, aynı ad, farklı temsilci" alt kümesi kaymanın görünmeyen payının üst sınırına ipucu verir; kimlik kurulamadığı için sayılmadı.
- **İşlev adları (hüküm 5; `islev_adi_K_{E,EV2}.json`):** K ↔ E **3**, K ↔ EV2 **3**, aynı üçü: debian/tmux 2 kazanıldı, mac/tmux 1 kaybedildi; üçü de `string_context/oz_ad` kanalı (GK-AS1 / GK-AS2 ile aynı; E ↔ EV2 0).

## Kalem 7 — "kaydı" örneklerinin elle incelemesi (K ↔ EV2, 58 / 58; `tmp/kayan_incele.py`: iki kolun köken gerekçesi, anahtarın tanım satırları, K'nın depolamasını kolda taşıyan anahtar ve onun tanım satırı)

Ölçüt: aynı Ghidra anahtarının iki koldaki **tanım ifadeleri** (`anahtar = …` satırları; öbür değişken adları normalleştirilerek okundu). Ayrıca K'daki depolamayı EV2'de hangi anahtarın taşıdığı ve onun tanımı.

| Elle sınıf | Sayı | Örnek (Ghidra adlarıyla) |
|---|---|---|
| **gerçekten başka değişken** (aynı anahtar EV2'de başka değeri taşıyor; K'daki değer EV2'de başka anahtarda) | **49** | tmux `FUN_001a4160`: K'da `lVar3 = *(long *)(param_1 + 0x18)`, EV2'de bu tanım `lVar4`'te, `lVar3` artık `*(long *)(lVar5 + 0x18)`; tmux `FUN_00180460` `uVar3` … `uVar9`: yedi alan yüklemesi EV2'de birer kaydı (yeni bir değişken numaralandırmayı kaydırdı); tmux `FUN_0019e720`: `uVar6` ↔ `uVar7` yer değiştirdi |
| bölme / birleştirme, ad aynı değerde kaldı | 3 | sqlite3 `FUN_0011a820` `uVar5` (EV2'de sayaçla başka bir tanım birleşti; sayaç hâlâ bu değişkende), tmux `FUN_0016994c` `puVar3` (K'da birleşik, EV2'de yalnız ayırma sonucu), mac/tmux `FUN_10008ab58` `lVar16` (iki tanımdan biri ortak) |
| aynı değişken, yalnız temsilci varnode'u farklı | 5 | sqlite3 `FUN_0012e084` `iVar1`, mac/tmux `FUN_100048074` `lVar1`, `FUN_10007dba8` `uVar3`, `FUN_100093254` `uVar16` (tanımlar iki kolda birebir), tmux `FUN_0012f800` `local_458` (aynı dizi; temsilci dizinin başka bir öğesi, dizi tipi büyüdü) |
| elle karar verilemeyen | 1 | mac/tmux `FUN_10008ab58` `lVar17` (EV2'de tanım satırı yok) |

- **Gerçekten başka değişkene giden pay: 49 / 58 (%84,5).** Kaymanın düzeneği: R2'nin `local_var` / `dataflow` kanalları adı **her kolda o kolun decompile'ından yeniden** türetiyor (gerekçe iki kolda aynı kullanım deseni: alan işaretçisi, sonraki işaretçi, toplayıcı, durum, sıra numarası …); aynı desene uyan birkaç değişkene çakışma ekiyle (`_2`, `_3`) verilen adlar Ghidra anahtarının sırasını izliyor. İmza işleme bir değişken ekleyince / çıkarınca numaralandırma kayıyor ve ekli ad komşu değişkene geçiyor. Eski koldan taşınan (bayat) bir ad yok: 58'in 58'inde gerekçe EV2'nin kendi değişkeni için de doğru.
- **Kayan bağların doğruluğu (Debian'daki 41'i; `tmp/kayan_dog.py`):** K'da yanlış 14 / yargılanamayan 27 / doğru 0; EV2'de yanlış 10 / yargılanamayan 31 / doğru 0. Kayma, kaynakta doğru olan bir adı yanlış değişkene taşımadı (ölçülebilen kısımda).

## Kalem 6 — Debian 7 ikilide doğruluk (10:51–10:52, yük altında: `uptime` 10:51 12,36 / 9,51 / 9,27; `kosu1/ozet/dogruluk_KEEV2.json`)

Ölçüt (ön kayıt §4): birincil **gevşek** (`function_f1.match_lenient`), ikincil **tam + biçim** (`ad_bicimi.harf_tam`); ayrıca birebir. Taban +0x100000 (7 / 7). Okuyucu düzeltmesi (ölçümden önce, ilk koşu hatayla durdu): `dwarfdump` `DW_OP_regx`'i yazmaç adıyla basıyor (`B15` = v15); ayrıştırıcı ve testi düzeltildi.

**Bağ başına (7 ikili; payda = kolun bağları):**

| | K | E | EV2 |
|---|---|---|---|
| bağ | 25 790 | 29 340 | 29 534 |
| eşlenen (yargılanan) | 8 432 | 10 979 | 11 018 |
| gevşek doğru / yanlış | **597** / 7 835 (%7,1) | 582 / 10 397 (%5,3) | **582** / 10 436 (%5,3) |
| tam + biçim doğru | 230 | 214 | 214 |
| birebir doğru | 202 | 193 | 193 |
| yargılanamayan | 17 358 | 18 361 | 18 516 |
| satır: parametre eşlenen / gevşek doğru | 5 895 / 522 | 8 357 / 505 | 8 357 / 505 |
| satır: yığındaki yerel | 707 / 54 | 737 / 53 | 747 / 53 |
| satır: yazmaçtaki yerel (zayıf vekil) | 1 830 / 21 | 1 885 / 24 | 1 914 / 24 |

Yargılanamayanın nedenleri (K): paylaşılan yazmaç 6 809, GCC klonu 3 062, `unique` 2 443, yerel adayların adı birden çok 2 383, yerel adayı yok 1 566, DWARF adı yok 449, param adayı yok 243, yer yok 238, öbür 165.

**Kaynak değişkeni (DIE) başına geçişler, K → EV2:**

| | gevşek | tam + biçim |
|---|---|---|
| doğru kaldı | 497 | 201 |
| **doğru → yanlış** | **96** | **26** |
| **yanlış → doğru** | **24** | **4** |
| doğru → yok | 3 | 3 |
| yok → doğru | 59 | 9 |
| yanlış → yok | 117 | 117 |
| **yok → yanlış** | **2 490** | 2 540 |
| yanlış kaldı | 7 274 | 7 660 |
| doğru DIE K → EV2 | **596 → 580 (−16)** | 230 → 214 (−16) |
| yanlış DIE K → EV2 | 7 415 → 9 860 (+2 445) | 7 781 → 10 226 |

K → E aynı tablo: gevşek doğru → yanlış 96, yanlış → doğru 24, yok → yanlış 2 475, doğru DIE 596 → 580.

**Kanal kanal (gevşek, K → EV2; geçişin kanalı = EV2'de DIE'ye eşlenen bağın kanalı):**

| kanal | doğru → yanlış | yanlış → doğru | yok → doğru | yok → yanlış | doğru kaldı |
|---|---|---|---|---|---|
| R2 `dataflow` | 40 | 5 | 1 | 405 | 17 |
| R2 `type_based` | 36 | 4 | 26 | 1 560 | 0 |
| R2 `body_param` | 12 | 9 | 17 | 336 | 289 |
| R2 `local_var` | 8 | 4 | 2 | 144 | 27 |
| R1 `call_graph_propagation` | 0 | 2 | 0 | 32 | 7 |
| R2 `passthrough` | 0 | 0 | 12 | 12 | 20 |
| R2 `api_param` | 0 | 0 | 1 | 1 | 136 |

- **Doğru → yanlış 96'nın nedeni (K'daki doğru bağın yapısal sınıfı; `tmp/dy_bak.py`):** K'daki doğru bağ **düştü** 53 (yerine EV2'de `type_based` 32, `body_param` 9, `dataflow` 8 + 3, `local_var` 1), **adı değişti** 43 (EV2'de `dataflow` 29 + 3, `type_based` 4 + 2, `body_param` 2 + 1, `local_var` 2). **Kayan bağdan gelen 0.** Örnek biçim (Ghidra adlarıyla): cat `FUN_00103e20` `param_1`: K'da `passthrough` kanalının adı kaynaktakiyle aynı; EV2'de parametre tipi işlenince `type_based` kanalı aynı parametreye tipinden türeyen genel bir ad veriyor ve öbürünü eziyor.
- **Yanlış adın asıl artışı kaymadan değil, yeni bağlardan:** yok → yanlış 2 490 DIE, 1 560'ı `type_based` (K'da bu kanal 0 parametreye ad veriyordu: parametre tipleri `undefined8` iken tip deseni yok; imza işlenince 2 023 bağ, gevşek doğru 30).

## Kalem 9a — ikinci koşu (B5; 10:54, yük altında: `uptime` 10:54 14,67 / 11,29 / 10,00)

Aynı üç komut ayrı süreçte, ayrı köke (`kosu2/`): **10 / 10 özet dosyası bayt eşit** (`yapisal_K_{E,EV2}`, `kayan_K_{E,EV2}`, `bag_K_{E,EV2}`, `islev_adi_K_{E,EV2}`, `dogruluk_KEEV2`, `dogruluk_KEEV2_bag`). Betik zaman alanı yazmıyor; JSON `sort_keys` ile.

## Ek — belirsizin içinde görünmeyen kaymanın üst sınırı (zayıf; sınıf değil; `tmp/belirsiz_bak.py`)

K ↔ EV2 belirsiz 13 995'in, kolda aynı anahtarlı eşi olan 10 665'inde: aynı ad + aynı temsilci 8 382; aynı ad + aynı yer, başka boy 7; **aynı ad + başka yer 290** (`local_var` 280, `dataflow` 9, `api_param` 1); ad ya da anahtar farklı 1 969; depolama yok 17. Kimlik kurulamadığı için bu 290 kayan sayılmadı; görünmeyen kaymanın kaba üst sınırıdır (TAHMİN: kayan + görünmeyen ≤ 58 + 290 = 348).

## Kalem 8 — karar tablosu: imza işleme (`kanit_v1`, EV2) öntanımda açılırsa ad hattında ne olur

| Soru | Ölçülen (K → EV2) | Hüküm |
|---|---|---|
| Kayan bağ (kabul ölçütü 0; GK-AS1 ön tasarımı §3 karar 4) | **58 / 14 208** (%0,41); görünmeyen pay için zayıf üst sınır +290 | **kabul ölçütü TUTMUYOR** |
| Kayan bağın içeriği | 58'in 58'i R2 yereli (`local_var` 57, `dataflow` 1); parametre **0**; elle 49 gerçekten başka değişken; bayat ad 0 (gerekçe iki kolda aynı) | düzenek: her kolda yeniden türetilen genel desen adının çakışma eki Ghidra anahtarının sırasını izliyor; numaralandırma kayınca ek komşu değişkene geçiyor |
| Kaymanın doğruluğa etkisi | Debian'daki 41 kayan bağda doğru ad K 0 / EV2 0; doğru → yanlış 96'nın **0**'ı kaymadan | ölçülebilen kısımda kayma doğru ad kaybettirmiyor |
| Doğrulukta net değişim (DIE, gevşek; tam + biçim) | doğru 596 → **580 (−16)**; 230 → 214 (−16). Doğru → yanlış **96**, yanlış → doğru **24** (tam + biçim 26 / 4) | küçük net kayıp; B3 tutmadı |
| Yanlış ad gürültüsü | yanlış DIE 7 415 → **9 860 (+2 445)**; yok → yanlış 2 490; bağ başına gevşek doğru %7,1 → %5,3 | analiste gösterilen yanlış ad belirgin artar |
| Etkilenen kanallar | `type_based` (K'da 0 bağ → 2 023; doğru 30; yok → yanlış 1 560; doğru → yanlış 36), `dataflow` (eşlenen 281 → 2 153; doğru → yanlış 40), `body_param` (12), `local_var` (kaymanın 57'si; doğru → yanlış 8). R1 parametre kanalı: bağ 1 423 → 303. **Kaybedilen 99 doğru adın (doğru → yanlış 96 + doğru → yok 3) K'daki kanalı:** R1 `call_graph_propagation` 51, R2 `body_param` 28, `passthrough` 11, `api_param` 5, R1 `type_heuristic` 2, `dataflow` 1, `local_var` 1 | asıl ad maliyeti kayma değil kanal değişimi: K'nın doğru adlarını en çok R1'in çağrı grafı yayılımının düşmesi kaybettiriyor |
| İşlev adları | 3 (2 kazanıldı, 1 kaybedildi; `string_context/oz_ad`) | değişmedi (GK-AS1 / GK-AS2 ile aynı) |
| Derlenebilirlik (bilgi; bu paketin ölçümü değil) | S8 1 705 → 2 068 (GK-AS2), K4 zinciri 2 180 (ana oturum) | kazanç büyük |

**Önerim (yalnız öneri; karar ana oturumun ve Berke'nin):**

1. Bugünkü ölçütle ("0 kayan bağ") bayrak öntanımda **açılamaz**: 58 kayan bağ var.
2. Kaymanın kendisi ucuz ve onarılabilir: hepsi R2'nin yerel kanallarında, parametrede yok, doğru adı yanlış değişkene taşıdığı ölçülmedi. **Kaymayı önlemenin yolu:** (a) R2'nin `local_var` / `dataflow` adlarında çakışma ekini (`_2`, `_3`) Ghidra anahtarının sırasıyla değil depolama kimliğinin (işlev adresi, alan, ofset; eşitlikte ilk tanım adresi) sırasıyla vermek; (b) ad kayıtlarını (R1, R2) Ghidra adı yerine depolama kimliğiyle anahtarlamak; bunun için yüksek değişken dökümüne temsilci varnode'un tanım adresi (`getPCAddress`) eklenmeli (`karadul/ghidra/headless.py`, döküm alanı; bugün yok; ayrıca bu paketin yerel kimlik kör noktasını da kapatır: yerelin %56,6'sı bugün belirsiz).
3. Asıl ad maliyeti kanal değişiminde: (i) R1'in çağrı grafı yayılımı (`call_graph_propagation`) 1 301 → 236 bağa düşüyor ve K'nın 51 doğru adını götürüyor (neden ölçülmedi; TAHMİN: çağrı yerlerindeki argüman ifadeleri işlenen tiplerle değişince yayılımın aradığı adlı argüman kalmıyor); (ii) parametre tipi bilgilendiği için `type_based` kanalı 2 023 parametreye tipten türeyen genel ad veriyor (gevşek doğru 30) ve `dataflow` daha önce doğru olan adları eziyor. "Ad kanalı susturulmaz, düzeltilir" gereği: yayılımın düşüşünün nedeni ölçülmeli; `type_based` ve `dataflow`'un kanıt eşiği, imza kaynağı `ANALYSIS` olan (imza işlemesinden gelen) tiplerde yeniden ölçülmeli.
4. Ölçütün kendisi için öneri: kabul ölçütü "kayan bağ 0" yerine "kayan bağdan doğru ad kaybı 0 **ve** doğru → yanlış ≤ yanlış → doğru (DIE, gevşek)" olabilir. Bugünkü veride ilki tutuyor (0), ikincisi tutmuyor (96 > 24). Yani (a) + (3) yapılmadan bayrağın ad hattına net etkisi olumsuz (derlenebilirliğe etkisi olumlu). Betik hazır: onarımdan sonra ölçüm yeniden koşulabilir (ikili başına saniyeler; ürün koşusu gerekir).

## Ön kaydın hükmü

- **B1: beklenti TUTTU; kabul ölçütü TUTMADI.** K ↔ EV2 kaydı 58 (TAHMİN 5 – 150 içinde; R1 parametre 0, TAHMİN 0 – 5 içinde). Kabul ölçütü 0 → tutmuyor (beklentim "tutmaz" idi).
- **B2: TUTMADI.** Elle incelenen 58'in 49'u (%84,5) gerçekten başka değişken (beklenti %30 – %70; üstünde). Ama 58'in 58'inde ad, gittiği değişken için de aynı gerekçeyle türetilmiş; kayan bağların hiçbiri kaynakta doğru değildi.
- **B3: TUTMADI.** Doğru → yanlış 96 > yanlış → doğru 24 (gevşek; tam + biçim 26 > 4). TAHMİN doğru → yanlış 0 – 40 tutmadı, yanlış → doğru 0 – 60 tuttu. Doğru → yok 3 (TAHMİN 100 – 600 tutmadı: R1'in düşen bağlarının DIE'lerine R2 de ad veriyor).
- **B4: kısmen.** Parametre %99,4 (≥ %90 tuttu), yerel %43,4 (%40 – %80 tuttu, alt sınırda), toplam %59,9 (%60 – %90 tutmadı, sınırda). %50'nin üstünde: ölçüm "zayıf" eşiğinin altında değil; ama yerellerin yarısından çoğunda kayma görünmüyor (üst sınır yukarıda).
- **B5: TUTTU.** İkinci koşu 10 / 10 özet bayt eşit.
- **B6: TUTTU.** Test 21 (≥ 12), mutant 17 / 17 öldü (≥ 8).
- **A-42 küçük sınaması: TUTTU** (kalem 4).

## Ek — K ↔ EV2 kayan bağların tamamı (58; kanal, iki depolama, elle sınıf)

Kurtarılan ad depoya yazılmaz (`ozet/kosu1/kayan_K_EV2.json`'da). Depolama: alan, ofset / boy (Ghidra AArch64: x0 = 0x4000, adım 8; v0 = 0x5000, adım 0x20). Hepsi R2 kaydı; `debian/*` ikilileri kısaltılmış. Elle sınıf sayımı: başka değişken 49, bölme / birleştirme 3, temsilci farkı 5, karar yok 1.

| # | ikili | işlev | anahtar | kanal | K | EV2 | elle |
|---|---|---|---|---|---|---|---|
| 0 | sqlite3 | `FUN_0011a820` | `uVar5` | local_var | reg 0x4098/8 | reg 0x4018/8 | bölme / birleştirme |
| 1 | sqlite3 | `FUN_0011bee0` | `pcVar12` | local_var | reg 0x40c0/8 | reg 0x4028/8 | başka değişken |
| 2 | sqlite3 | `FUN_0011eb60` | `uVar12` | local_var | reg 0x53e4/4 | reg 0x53e0/4 | başka değişken |
| 3 | sqlite3 | `FUN_0012e084` | `iVar1` | local_var | reg 0x4000/4 | reg 0x4008/4 | temsilci farkı |
| 4 | htop | `FUN_001214ac` | `uVar8` | local_var | reg 0x4098/8 | reg 0x40a8/8 | başka değişken |
| 5 | tmux | `FUN_0012a460` | `uVar23` | local_var | reg 0x53c8/8 | reg 0x40e0/4 | başka değişken |
| 6 | tmux | `FUN_0012a460` | `uVar24` | local_var | reg 0x53e0/8 | reg 0x53c8/8 | başka değişken |
| 7 | tmux | `FUN_0012a460` | `uVar25` | local_var | reg 0x53e8/8 | reg 0x53e0/8 | başka değişken |
| 8 | tmux | `FUN_0012f800` | `local_458` | dataflow | sta 0xfffffffffffffba8/1 | sta 0xffffffffffffffa0/8 | temsilci farkı |
| 9 | tmux | `FUN_00163640` | `puVar11` | local_var | reg 0x40e0/8 | reg 0x40d0/8 | başka değişken |
| 10 | tmux | `FUN_00163640` | `puVar4` | local_var | reg 0x40a8/8 | reg 0x4098/8 | başka değişken |
| 11 | tmux | `FUN_00163640` | `puVar6` | local_var | reg 0x40b8/8 | reg 0x40a8/8 | başka değişken |
| 12 | tmux | `FUN_00163640` | `puVar8` | local_var | reg 0x40c8/8 | reg 0x40b8/8 | başka değişken |
| 13 | tmux | `FUN_0016994c` | `puVar3` | local_var | reg 0x4018/8 | reg 0x4000/8 | bölme / birleştirme |
| 14 | tmux | `FUN_00180460` | `uVar3` | local_var | reg 0x5360/8 | reg 0x5380/8 | başka değişken |
| 15 | tmux | `FUN_00180460` | `uVar4` | local_var | reg 0x5380/8 | reg 0x5388/8 | başka değişken |
| 16 | tmux | `FUN_00180460` | `uVar5` | local_var | reg 0x5388/8 | reg 0x53a0/8 | başka değişken |
| 17 | tmux | `FUN_00180460` | `uVar6` | local_var | reg 0x53a0/8 | reg 0x53a8/8 | başka değişken |
| 18 | tmux | `FUN_00180460` | `uVar7` | local_var | reg 0x53a8/8 | reg 0x53c0/8 | başka değişken |
| 19 | tmux | `FUN_00180460` | `uVar8` | local_var | reg 0x53c0/8 | reg 0x53c8/8 | başka değişken |
| 20 | tmux | `FUN_00180460` | `uVar9` | local_var | reg 0x53c8/8 | reg 0x53e0/8 | başka değişken |
| 21 | tmux | `FUN_0019e720` | `uVar6` | local_var | reg 0x4008/4 | reg 0x4098/4 | başka değişken |
| 22 | tmux | `FUN_0019e720` | `uVar7` | local_var | reg 0x4098/4 | reg 0x40d0/4 | başka değişken |
| 23 | tmux | `FUN_001a4160` | `lVar3` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 24 | tmux | `FUN_001a4160` | `lVar4` | local_var | reg 0x40c0/8 | reg 0x4098/8 | başka değişken |
| 25 | tmux | `FUN_001a4864` | `lVar3` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 26 | tmux | `FUN_001a4864` | `lVar4` | local_var | reg 0x40c8/8 | reg 0x4098/8 | başka değişken |
| 27 | tmux | `FUN_001a4a2c` | `lVar4` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 28 | tmux | `FUN_001a4a2c` | `lVar5` | local_var | reg 0x40c0/8 | reg 0x4098/8 | başka değişken |
| 29 | tmux | `FUN_001a4bc8` | `lVar4` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 30 | tmux | `FUN_001a4bc8` | `lVar5` | local_var | reg 0x40c0/8 | reg 0x4098/8 | başka değişken |
| 31 | zstd | `FUN_00126f48` | `psVar12` | local_var | reg 0x40d0/8 | reg 0x40d8/8 | başka değişken |
| 32 | zstd | `FUN_0012ae2c` | `uVar28` | local_var | reg 0x4070/4 | reg 0x4068/4 | başka değişken |
| 33 | zstd | `FUN_0012ba88` | `iVar17` | local_var | reg 0x40a0/4 | reg 0x4098/4 | başka değişken |
| 34 | zstd | `FUN_0012ba88` | `iVar18` | local_var | reg 0x40a8/4 | reg 0x40a0/4 | başka değişken |
| 35 | zstd | `FUN_0012ba88` | `iVar19` | local_var | reg 0x40b0/4 | reg 0x40a8/4 | başka değişken |
| 36 | zstd | `FUN_001552e0` | `lVar16` | local_var | reg 0x4048/8 | reg 0x4050/8 | başka değişken |
| 37 | zstd | `FUN_00156900` | `puVar11` | local_var | reg 0x4008/8 | reg 0x4000/8 | başka değişken |
| 38 | zstd | `FUN_00156d40` | `puVar11` | local_var | reg 0x4008/8 | reg 0x4000/8 | başka değişken |
| 39 | zstd | `FUN_001bb2b0` | `uVar20` | local_var | reg 0x40a0/8 | reg 0x40a8/8 | başka değişken |
| 40 | zstd | `FUN_001c37a0` | `uVar15` | local_var | reg 0x40b0/4 | reg 0x40b8/4 | başka değişken |
| 41 | mac/tmux | `FUN_100010350` | `pvVar15` | local_var | reg 0x40a8/8 | reg 0x4098/8 | başka değişken |
| 42 | mac/tmux | `FUN_100048074` | `lVar1` | local_var | reg 0x40a0/8 | reg 0x4040/8 | temsilci farkı |
| 43 | mac/tmux | `FUN_100048518` | `puVar11` | local_var | reg 0x40a0/8 | reg 0x4048/8 | başka değişken |
| 44 | mac/tmux | `FUN_10007dba8` | `uVar3` | local_var | reg 0x4098/4 | reg 0x4010/4 | temsilci farkı |
| 45 | mac/tmux | `FUN_10008ab58` | `lVar16` | local_var | reg 0x40b0/8 | reg 0x40b8/8 | bölme / birleştirme |
| 46 | mac/tmux | `FUN_10008ab58` | `lVar17` | local_var | reg 0x40b8/8 | reg 0x40c0/8 | karar yok |
| 47 | mac/tmux | `FUN_10008b0a4` | `lVar6` | local_var | reg 0x40b8/8 | reg 0x40b0/8 | başka değişken |
| 48 | mac/tmux | `FUN_10008b570` | `lVar3` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 49 | mac/tmux | `FUN_10008ba58` | `lVar4` | local_var | reg 0x4098/8 | reg 0x4008/8 | başka değişken |
| 50 | mac/tmux | `FUN_10008cfa8` | `lVar4` | local_var | reg 0x4098/8 | reg 0x4040/8 | başka değişken |
| 51 | mac/tmux | `FUN_10008f02c` | `lVar4` | local_var | reg 0x40b0/8 | reg 0x4008/8 | başka değişken |
| 52 | mac/tmux | `FUN_10008f02c` | `lVar5` | local_var | reg 0x40b8/8 | reg 0x40b0/8 | başka değişken |
| 53 | mac/tmux | `FUN_10008f178` | `lVar4` | local_var | reg 0x40b0/8 | reg 0x4008/8 | başka değişken |
| 54 | mac/tmux | `FUN_10008f178` | `lVar5` | local_var | reg 0x40b8/8 | reg 0x40b0/8 | başka değişken |
| 55 | mac/tmux | `FUN_10008f6a4` | `lVar3` | local_var | reg 0x40b8/8 | reg 0x4008/8 | başka değişken |
| 56 | mac/tmux | `FUN_10008f6a4` | `lVar4` | local_var | reg 0x40c0/8 | reg 0x40b8/8 | başka değişken |
| 57 | mac/tmux | `FUN_100093254` | `uVar16` | local_var | reg 0x4098/4 | reg 0x40b8/4 | temsilci farkı |

## Test, mutasyon, tam takım

- Test `tests/test_gk_as3_ad_bagi.py` **21** (kalem 3). Mutasyon `scripts/measurement/mutation_specs_gk_as3.json` son kodda **17 / 17 öldü** (`ozet/mutasyon_son.txt`; 11:14). Var olan hiçbir dosyaya dokunulmadı: eski mutasyon tanımlarını yeniden koşmak gerekmedi (betik `imza_isleme_olc.py`, `function_f1.py`, `ad_bicimi.py`'yi yalnız içe aktarıyor).
- **Tam takım** (worktree, geçici veri bağları `sigs`, `vendor`, `signatures_homebrew*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`; bitince kaldırıldı): **12 635 geçti / 60 atlandı / 0 kaldı** (152 seçilmedi; 879 sn, 10:55–11:10, yük altında: `uptime` 10:55 14,89 / 11,95 / 10,33; `ozet/tam_takim.log`). Ağa çıkan `test_source_matcher_core.py::TestIntegration::test_resolve_and_fingerprint_highlight_js` bu koşuda geçti.

## Sapmalar

- Ön kayda ölçümden sonra eklenen yalnız bilgi sütunu: "belirsiz"in alt sütunu (iki kolda temsilci aynı mı) ve görünmeyen kaymanın zayıf üst sınırı (290). Sınıf tanımları değişmedi.
- DWARF okuyucusu S8 doğruluk koşusunun ilk denemesinde `DW_OP_regx B<n>` biçimiyle durdu (sayı bekliyordu); düzeltildi, test güncellendi, koşu baştan yapıldı (`cat` küçük sınamasında `regx` yoktu: küçük sınamanın sayıları etkilenmedi).
- Elle inceleme 30 yerine 58'in tamamı. Elle sınıf yalnız tanım ifadelerinin karşılaştırmasına dayanıyor (gövdenin bütünü okunmadı); "karar yok" 1.
- K ↔ E için kanal kanal geçiş tablosu belgeye yazılmadı (özet JSON'da var; toplamları K ↔ EV2 ile neredeyse aynı).

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKAS3/` — en çok ≈ 115 MB. Paket sonunda silinen ara ürün **117 916 KB (≈ 115 MB)**: `kosu1/`, `kosu2/` (bağ başına dökümler; kurtarılan ve DWARF adları), `kucuk/` (A-42), `tmp/` (DWARF metin dökümleri, yama betikleri). **Kalan yalnız `ozet/`, 464 KB** (özetler `ozet/kosu1/`, betikler `ozet/betikler/`, künye `ozet/KUNYE.md`, mutasyon ve tam takım çıktıları, kayan bağ tablosu). Worktree'deki geçici veri bağları kaldırıldı; arka planda süreç yok. Yeni ürün ağacı açılmadı; Ghidra kuyruğuna girilmedi.

## Commit'ler

- `0d566bff` Belge: GK-AS3 ön kaydı
- `a72b08aa` Ölçüm: betik, testler, mutasyon tanımı; A-42 küçük sınaması
- `3fc19142` Ölçüm: S8 yapısal sayım, Debian 7 ikili doğruluk, kayan bağların elle incelemesi
- `c62319c6` Belge: karar tablosu, ikinci koşu, ön kaydın hükmü
- `af7a1e45` Belge: kayan bağların tamamı
- (bu commit) Belge: test, mutasyon, tam takım, koşu kökü; paket bitti

## PAKET BİTTİ
