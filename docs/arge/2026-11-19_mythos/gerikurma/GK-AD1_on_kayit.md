# GK-AD1 ön kaydı — imza işleme açıkken yerel / parametre ad kanalları (ölçümden ÖNCE yazıldı)

**Tarih:** 2026-12-02 12:4x. **Taban:** main `b8513c67`. **Girdiler (salt okunur):** K = `ANA/s8_taban_82595172` (bayrak kapalı), EV2 = `GKAS2/s8_EV2` (`kanit_v1`). **Ölçüm betikleri:** `ad_bagi_olc.py dogruluk` (GK-AS3; içe aktarılır, değişmez) → `ad_kanal_olc.py` (bu paket; `tablo`, `sinif`). **Ölçüt:** tek mod gevşek (`function_f1.match_lenient`). Bu ön kayıttan önce görülen sayılar yalnız aşağıdaki "önce" tablosu ve teşhistir (kod değişmeden, var olan kolların yeniden okunması); değişiklikten sonraki hiçbir sayı görülmedi.

## 1. Önce: kanal tablosu (Debian 7 ikili, bağ düzeyi; payda eşlenen bağ; Wilson %95 alt sınırı)

`ad_bagi_olc.py dogruluk --kol K --kol EV2` GK-AS3'ün sayılarını birebir yeniden üretti (DIE: doğru 596 → 580, yanlış 7 415 → 9 860; doğru → yanlış 96, yanlış → doğru 24).

| kanal | tür | K eşlenen / doğru (kesinlik; Wilson alt) | EV2 eşlenen / doğru (kesinlik; Wilson alt) |
|---|---|---|---|
| R2 `type_based` | param | 0 / 0 (2 bağ, ikisi yargılanamayan) | 2 023 / 30 (%1,5; %1,0) |
| R2 `dataflow` | param | — (kanal ateşlenmiyor) | 1 844 / 7 (%0,4; %0,2) |
| R2 `dataflow` | yerel | 281 / 18 (%6,4; %4,1) | 309 / 18 (%5,8; %3,7) |
| R2 `body_param` | param | 4 510 / 317 (%7,0; %6,3) | 3 708 / 315 (%8,5; %7,6) |
| R2 `local_var` | yerel | 2 079 / 28 (%1,3; %0,9) | 2 174 / 33 (%1,5; %1,1) |
| R2 `api_param` | param | 555 / 112 (%20,2; %17,1) | 553 / 111 (%20,1; %17,0) |
| R2 `api_param` | yerel | 177 / 29 (%16,4; %11,7) | 178 / 26 (%14,6; %10,2) |
| R2 `passthrough` | param | 208 / 31 (%14,9; %10,7) | 93 / 32 (%34,4; %25,5) |
| R1 `call_graph_propagation` | param | 578 / 59 (%10,2; %8,0) | 115 / 9 (%7,8; %4,2) |
| R1 `type_heuristic` | param | 40 / 3 (%7,5; %2,6) | 21 / 1 (%4,8; %0,9) |
| R1 `call_context` | param | 4 / 0 | — |

DIE düzeyi (tekil kaynak değişkeni) aynı sayıları verir (her bağ ayrı DIE'ye eşleniyor; `local_var` 2 079 bağ → 2 060 DIE). `type_based` ad kökü başına (EV2): `raw_value` 25 / 1 225, `value` 1 / 533, `result` 3 / 248, `file_handle` 1 / 14; hiçbir kök %2'yi geçmiyor.

## 2. `type_based`'in yalnız EV2'de ateşlenmesinin teşhisi

- **Kod:** `_strategy_type_based`'in parametre döngüsü (ve `_strategy_dataflow`'un parametre döngüsü) yalnız `func_info.params` üstünde döner; `params` `_load_functions`'ta `ghidra_functions.json`'un `parameters` alanından gelir. Gövdedeki imzadan parametre okuyan tek kanal `body_param`'dır.
- **Veri (Debian 7 ikili, thunk / dış olmayan işlev):** K'da 4 514 işlevin **0**'ında `parameters` dolu; EV2'de 4 514'ün **3 951**'inde dolu (otomatik adlı parametre 10 200; tipi `undefinedN` 1 767, öbürü 8 433). Bayrak kapalıyken Ghidra üst verisi parametre listesi yazmıyor; imza işleme imzayı veritabanına işleyince liste doluyor ve hiç ölçülmemiş iki dal (`type_based` parametre, `dataflow` parametre) ilk kez ateşleniyor.
- Bu iki dal **A-14 anlamında yeni kanal**: hiç ölçülmemiş, Wilson alt sınırı ≥ 0,909 şartından çok uzak (%1,0 ve %0,2).

## 3. Yanlış ad sınıfları (EV2, gevşek; hepsi sayıldı, örnek seçimi yok; sınıf tanımı `ad_kanal_olc.yanlis_sinif`)

`tip_genel` = ad `_TYPE_NAMING`'in önerdiği tipten türeyen genel ad (anlam taşımıyor); `yakin_rol` = kaynaktaki adla ortak sözcük ya da eşanlam kümesi (gevşek ölçütün kaçırdığı olası doğru rol); `yanlis_rol` = öbürü.

| kanal | tür | yanlış | tip_genel | yakın_rol | yanlış_rol |
|---|---|---|---|---|---|
| `type_based` | param | 1 993 | **1 993** | 0 | 0 |
| `dataflow` | param | 1 837 | 1 | 119 | 1 717 |
| `dataflow` | yerel | 291 | 4 | 10 | 277 |
| `body_param` | param | 3 393 | 0 | 147 | 3 246 |
| `local_var` | yerel | 2 141 | 394 | 123 | 1 624 |
| R1 `call_graph_propagation` | param | 106 | 23 | 0 | 83 |

## 4. Kanal başına seçilen yol (hüküm 2) ve gerekçesi

| kanal (dal) | yol | gerekçe |
|---|---|---|
| `type_based` parametre dalı, imza işlemesinden gelen parametre | **(b) kanıt satırı** (köken kaydında `imza_param_kanit`; ad yazmaz) | (a) denendi, sayıyla: ad yalnız tipin işlevi, rol bilgisi taşımıyor (yanlışların 1 993 / 1 993'ü tip_genel); hiçbir tip kökü %2'yi geçmiyor, ek koşulla güçlendirilecek bir alt dal görünmüyor. A-14: yeni kanal, Wilson alt %1,0 ≪ 0,909. (c) değil: tip bilgisi analiste kanıt olarak değerli |
| `dataflow` parametre dalı, imza işlemesinden gelen parametre | **(b) kanıt satırı** | Wilson alt %0,2; aynı parametreleri bayrak kapalıyken adlandıran `body_param`'ın (%6,3) çok altında ve onu eziyor (GK-AS3: doğru → yanlış 40'ın kanalı). Yerel dal (K'da da çalışan) değişmez |
| `type_based` dönüş tipi dalı (işlev adı) | dokunulmaz | işlev adı kanalı; kapsam dışı |
| `body_param`, `local_var`, `dataflow` yerel, `api_param`, `passthrough` | değişmez; yalnız rapor | K'da da çalışan kanallar; K → EV2 farkları başka kanalların ezmesinden. Bayrak kapalı kolda A-14 eşiği altında olanlar §7'de raporlanır (karar Berke'nin) |
| R1 `call_graph_propagation` | ölçüm + öneri (hüküm 4); dar düzeltme bulunursa ayrı commit | düşüş nedeni bu ön kayıttan sonra ölçülecek |

**Kapı:** imza işlemesinden gelen parametre = koşunun `static/ghidra_imza_isleme.json` raporu var (bayrak kapalı kolda yok: GK-AS2'nin kendi denetimi). Bayrak kapalı kolda iki dalın davranışı yapı gereği aynı.

## 5. Çakışma eki (hüküm 3)

Yerel anahtarda aynı işlevde aynı adı isteyen anahtarlar (en iyi aday adı aynı) grubun kendi konumlarında yüksek değişken dökümünün depolama kimliğine (alan, ofset; GK-AS3 tanımı: yalnız `register` / `stack`, paylaşılan yazmaç ve aynı adın iki depolaması kimliksiz) göre sıralanır; kimliksizler bugünkü sırayla sonra. Öbür anahtarların sırası değişmez. **Bu değişiklik bayrak kapalı kolu da etkiler.**

## 6. Beklentiler (TAHMİN; kabul ölçütleri gönderimin hüküm 5'i)

- **AD1** EV2 yanlış DIE 9 860 → **TAHMİN 7 700 – 8 800** (type_based'in yok → yanlış 1 560'ı ve dataflow parametrenin 405'i çoğunlukla gider; yerlerine `body_param` adı gelen DIE'ler yanlış kalır). Ölçüt: ≤ 7 415 + pay; payım: **+600** (EV2'nin K'da adı olmayan yeni parametreleri: `body_param` yine ad veriyor).
- **AD2** doğru DIE 580 → **TAHMİN 590 – 615**; hedef ≥ 596.
- **AD3** doğru → yanlış ≤ yanlış → doğru: **TAHMİN TUTMAZ.** Doğru → yanlış 96 → TAHMİN 45 – 70 (R1 çağrı grafı yayılımının kaybettirdiği 51 doğru adın çoğu kalır; ancak hüküm 4 düzelirse iner); yanlış → doğru 24 → TAHMİN 20 – 30.
- **AD4** bayrak kapalı kolda ad haritası: değişen kayıt **TAHMİN 200 – 2 500** (yalnız çakışma grupları); doğru ad kaybı **0** (TAHMİN; çakışan genel desen adlarının doğruluğu ≈ 0).
- **AD5** kayan bağ 58 → **TAHMİN 10 – 45** (kimliksiz yerellerde ve küme değişen gruplarda kalır).
- **AD6** S8 derlenebilirlik (EV2 + K4 3 021): ad değişikliği bildirime girmiyor; TAHMİN değişmez (ölçülemezse "kalan").
- **AD7** belirlenimcilik: ölçüm betiklerinin ikinci koşusu bayt eşit; ürünün ad haritası iki koşuda eşit (ölçülebilirse).
- **AD8** mutant ≥ 12, hepsi ölür; `c_namer.py`'ye bakan eski mutasyon tanımları yine ölür (listesi ilerleme dosyasında).

## 7. Ölçüm yolu

Ad adımlarını kayıtlı çalışma alanı üstünde Ghidra'sız birebir oynatmak için c_namer'ın ön ad künyesi, Faz 1 adayları ve ad birleştiricinin girdileri gerekir; bunlar çalışma alanında tam saklanmıyor → Debian 7 ikili iki kolda (K ve EV) Ghidra kuyruğundan, bu dalın sabit ürün ağacıyla koşulur; `cat` ve `sort` önce (A-42).
