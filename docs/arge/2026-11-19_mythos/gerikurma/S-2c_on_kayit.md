# S-2c ön kayıt (ölçümden ÖNCE; 2026-12-07)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/S2c.md`; ilerleme `S-2c.md`. Bu dosya kural kodundan, küçük sınamalardan ve S8 A5 ölçümünden önce commit'lenir. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 0. Hüküm 1 — KEŞİF (kod değişmeden; Ghidra'sız; S-2b'nin A4 kayıtları + K'nın ham çıktısı)

Kaynaklar: `S2b/ozet/` (`rapor_tam/k_p2/*.json`, `gkanit_A4.json`, `dogruluk_K_A4_bag.json`), K = `ANA/s8_taban_46847c4f` (çıktı `.c`'leri, Ghidra CFG'si `static/ghidra_output/cfg.json`, ham ikilinin `llvm-objdump -d` sökümü; ikili çalıştırılmadı). Betikler ve çıktılar `S2c/ozet/betikler/h1{a,b,c,d}_*.py`, `S2c/ozet/kesif/`.

- **(a) zstd'nin A4'te `[16]` yüzünden düşen 5 dosyası** (`kesif/h1a_zstd.json`; dosyanın çağırdığı ve A4'te `[16]` kalan işlev):
  - `FUN_00126ba0.c`, `FUN_00126c50.c` → `FUN_001243e4`: **P-b2'nin bıraktığı** (`param_n` 7, çağrı argüman sayıları {0, 7}; 0 argümanlı çağıran `FUN_001292e8` 3 parametreli, kilit onu büyütür). `x1` kanıtı tutuyor.
  - `FUN_001ab22c.c` → `FUN_001aa960`: **üst yarı okunuyor** (10 çağrı, 9 okuyan), `x1` kanıtı tutuyor.
  - `FUN_001dd9e4.c`, `FUN_001f24d0.c` → `FUN_001f2160`: **parametre kanıtı tutarsız** (argüman {1, 2}; 13 çağrı, hepsi okuyor), `x1` kanıtı tutuyor.
  - Hiçbiri "okuyan yok" ya da `q0` değil. Üçünün de `x1` kanıtı tutuyor: ortak mekanik sınıf **"dönüş yolunda x1 sıfırlanıyor ama kural dalı başka nedenle durdu"**.
- **(b) okuyan yok 9 işlev** (`kesif/h1b_okuyan_yok.json`): G'nin kanıtı 8'inde tutuyor (sqlite3 `001232c0`'da yol `kuyruk` + `sifir`: kanıt yok). Kanıtlıların DWARF boyu: 7'si 4 bayt (sqlite3 1, tmux 6), 1'i **24 bayt: zstd `001aaf90`**. **x8 girdisi** (gövdede x8 / w8 yazılmadan önce kaynak işlenen; doğrusal söküm): yalnız `001aaf90`'da VAR; S8'in Debian 7 ikilisindeki bütün 220 x0:x1 adayında öbür 219'unda YOK (DWARF'ta 16 / 12 / 24 baytlık 6 işlevin yalnız 24 baytlığı x8 okuyor). Yani x8 girdisi 24 baytlık yapı dönüşünü tek başına ayırıyor, yanlış ateşleme 0.
- **(c) dönüş yollarında x0 / w0'a son yazan komut** (`kesif/h1c_x0.json`; CFG'de her `ret` bloğundan geriye, komut düzeyi; 220 aday):
  - "Daraltıldı ama boy yanlış (8 ↔ 4)": `daralt` 10, `daralt_govde` 29 → **39 / 39 hep `w0`** (32 bit yazım). "8 ↔ 1": 3 / 3 hep `w0`.
  - Doğru boyda 8 baytlık daraltılanlar: `daralt` 110 hep `x0` + 1 (`cagri` + `x0`), `daralt_govde` 20 hep `x0` → **hep `w0` olan 8 baytlık 0**.
  - Okuyan yok kanıtlı 7 (4 bayt) hep `w0`; 24 baytlık `x0`.
  - Bütün adaylarda: hep `w0` olan 53 işlevin DWARF boyu 4 ya da 1 (8 / 16 yok). **W kuralı sayıyla destekleniyor.** Ancak `daralt`'ın 10'unda çağıranların okuduğu boy 8 (W'nin "okunan ≤ 4" koşulunu geçmez); W'nin gönderimdeki koşuluyla yalnız G (29) ve G+ (7) 4 bayta iner.
- **(d) ad hattı doğru → yanlış (K ↔ A4)** (`kesif/h1d_ad_K_A4.json`): gevşek 15 + tam 3 kayıt bu betikle eşlendi (S-2b'nin anahtarıyla 17 / 3; fark eşleme anahtarı (`adres`, `die`, `g`)). Gevşeğin 12'si **daraltılan işlevin kendi parametresi** (`type_based` 7, `dataflow` 5; biri G'nin daralttığı sqlite3 `FUN_0011b90c`); 1'i P-b2'nin bıraktığı (daraltılmayan) `001243e4`'ün parametresi (`body_param`); 2'si aday olmayan işlevde (`call_graph_propagation`; zstd `FUN_00126ba0`, sqlite3 `FUN_00118660`). Tam 3'ün 3'ü daraltılan işlevde (`type_based`, `dataflow` parametre; `local_var` yerel).
  - **Neden:** K'da bu parametrelerin adı R1 `call_graph_propagation` / `passthrough` / `body_param`'dan geliyordu (`len`, `buf_3`, `src`, `count`); A4'te R2 `type_based` (`value_3`, `raw_value_3`) ve `dataflow` (`base_ptr`, `status_2`) veriyor. Daraltma geçişi parametre tiplerini veritabanına işliyor (V1; Ghidra'da dönüş tek başına kilitlenemiyor); c_namer'ın GK-AD1 kapısı (`type_based` / `dataflow` parametre dalında ad yerine kanıt satırı) yalnız `static/ghidra_imza_isleme.json` varken ve **bütün işlevlere** açılıyor; daraltma geçişinin raporu bilerek `stack_chk_donus.json`'a yazılıyor (kapı açılmıyor). P-a2'nin işaretçi → `ulonglong`'u neden DEĞİL: yanlış adların K tipleri `long` / `uint64_t` / `int *` karışık; `raw_value` `undefined8`'den de geliyor (yansız tip de ad üretiyor).
  - **Sonuç:** onarım imza işlemede yapılamıyor (tip işlenmeden dönüş daraltılamıyor; yansız tip de `type_based` adı alıyor). Onarım c_namer'da: GK-AD1 kapısının işlev başına, `stack_chk_donus.json`'daki daraltılan adreslere de açılması (tasarım `S-2c.md`'de; kod bu paketin değil).
- **(e) P-a2'nin işlediği parametrelerde tip isabeti:** A4'ün decompile çıktısı silinmiş; A5'te ölçülür (P-a2 A5'te de var).

## 1. Kurallar ve bayrak (`analysis.stack_chk_imzasi`; `config.py`'ye dokunulmaz)

### Ana oturumun G bulgusu (G'; P2'nin parçası)

`x1_son_yazanlar` yürüyüşü üç durumda yolu sessizce düşürüyordu (kanıtı tutturabilecek yönde): (1) giriş olmayan bloğa gövde dışından gelen akış, (2) hedefi çözülmemiş ya da gövde dışına giden hesaplanan atlama (`br xN`), (3) giriş olmayan ve gövde içinde kaynağı olmayan blok. **G'**: (1) ve (3) → yeni sınıf `dis_akis`, (2) → `kuyruk` (ikisi de kanıtı bozar). Yürüyüş genelleşir (aynı yürüyüş x0 için W'de kullanılır). Eski yürüyüş yalnız S-2b'nin kollarını yeniden üretmek için `g_s2b` belirteciyle kalır.

### Değerler

| Değer | Kurallar |
|---|---|
| `kapali` (öntanım; alan yokken de) | yok (değişmez) |
| `acik` | yalnız S-1'in kapısı (değişmez) |
| `acik_donus` | **A5 = karar tablosunun seçtiği kurallar** (P2 + G' tabanı; §2) |
| `acik_donus_s2` | S-2 (boş küme; değişmez) |
| `acik_donus_s2b` | S-2b'nin A3'ü: P-b + `g_s2b` (eski yürüyüş) |
| `acik_donus_p2` | S-2b'nin A4'ü: P-a2 + P-b2 + `g_s2b` (eski yürüyüş) |
| `acik_donus_olcum:<belirteç>+<belirteç>…` | yalnız ölçüm: istenen kural kümesi (belirteçler: `pa`, `pb`, `pa2`, `pb2`, `g`, `g_s2b`, `q`, `g_arti`, `w`, `z_ust`, `z_tutarsiz`); bilinmeyen belirteç ya da boş küme `ValueError` |
| başka her değer | `ValueError` (S-2b hüküm 7) |

S-2b'nin `acik_donus_pa`, `_pb`, `_p`, `_g`, `_hepsi` değerleri kalkar (her biri `acik_donus_olcum:` ile yeniden üretilir; ör. `acik_donus_olcum:pa+pb+g_s2b` = eski `_hepsi`). Öneri gerekçesi: ölçüm değerleri kural sayısıyla çarpılarak çoğalıyordu; tek ölçüm sözdizimi + iki adlı yeniden üretim yeter.

### Kurallar (her biri ayrı belirteç)

- **(P2)** P-a2 + P-b2 + G' (S-2b'nin A4'ü, yürüyüş düzeltilmiş).
- **(Q) `q`:** dönüş 16 bayt, deposu tek yazmaç `q0` (16 bayt), en az bir çağıran okuyor ve hiçbir çağıranın okuması 8 baytı aşmıyor (`okunan_ust_sinir` ≤ 8; okuma CALL çıkışının — `q0` varnode'u — `SUBPIECE(0, 8)`'i: `d0`) → dönüş `double`, depo çağrı düzeninin `double` için verdiği (`d0`). Parametreler daraltılanlar gibi (P-a2, P-b2).
- **(G+) `g_arti`:** neden `okuyan_yok` (çağıran var, dönüşü okuyan yok) **ve** G' kanıtı tutuyor **ve** x8 girdisi yok → 8 bayt. Parametreler daraltılanlar gibi (P-a2, P-b2). x8 girdisi: gövde komutları adres sırasıyla, x8 (taban yazmacı) yazılmadan önce bir komutun girdi nesnesi ise var (doğrusal; keşifteki ölçümün aynısı).
- **(W) `w`:** daraltılan işlevde (her neden) bütün dönüş yollarında x0'a son yazan komut 32 bitlik yazım (ilk işlenen `w0`) **ve** çağıranların okuduğu en geniş boy ≤ 4 (okuyanı olmayan G / G+'da 0) → dönüş 4 bayt. Yol sınıfları x1 yürüyüşüyle aynı (`cagri`, `giris`, `kuyruk`, `dis_akis`, `sinir` W'yi bozar).
- **(Z) iki belirteç:** (Z1) `z_ust`: neden `ust_yari_okunuyor` ve G' kanıtı tutuyor → 8 bayt (parametreler daraltılanlar gibi). (Z2) `z_tutarsiz`: daraltılacakken parametre kararı `tutarsiz` ve G' kanıtı tutuyor → parametre sayısı işlevin kendi (geçiş 1) sayısı, ancak P-b2'nin "çağıran büyümez" koşulu bu sayıyla tutuyorsa. P-b2'nin bıraktığı sınıfa (zstd `001243e4`) **kural yok** (kilit 0 argümanlı çağıranı büyütür).
- **(AD)** imza işlemede kural yok (§0 (d)); tasarım c_namer için.

## 2. Karar tablosu (küçük sınama: cat, sort, Debian tmux, zstd; sonradan değişmez)

Süre yüzünden kurallar küçük sınamada **tek koşuda birlikte** açılır (`acik_donus_olcum:pa2+pb2+g+q+g_arti+w+z_ust+z_tutarsiz` = A5 adayı) ve her kuralın etkisi raporun işlev başına nedeninden (`neden`, `boy`) ve düşen / kazanılan dosyanın çağırdığı daraltılan işlevden ayrılır (S-2b'de olduğu gibi kural başına ayrı koşu YOK: sapma, gerekçe süre). Bir kural tutmazsa A5'ten çıkarılır ve dört küçük ikili A5 değeriyle yeniden koşulur.

| Kural | A5'e girer, eğer (dört küçük ikilide) | Girmezse |
|---|---|---|
| G' | G'nin daralttığı işlevlerde DWARF 16+ bayt 0 | yürüyüş düzeltmesi yine girer (tutucu yön); bulgu yazılır |
| Q | sort'un `FUN_0010ed8c.c`'si iki kipte derleniyor **ve** Q'nun daralttığı işlevi çağıran hiçbir dosya taban'da geçip kolda düşmüyor **ve** Q'nun daralttıkları DWARF'ta 8 bayt | A5'e girmez, "tutmadı" |
| G+ | x8 girdili zstd `001aaf90` daraltılmıyor **ve** G+'nın daralttıkları DWARF'ta 16+ bayt değil **ve** G+'nın daralttığı işlevi çağıran dosyada taban → kol düşen 0 | aynı |
| W | W'nin 4 bayta indirdiklerinin DWARF'ta 8+ bayt olanı 0 **ve** W'li işlevlerin dosyalarında taban → kol düşen 0 | aynı |
| Z1 | zstd `FUN_001ab22c.c` iki kipte derleniyor **ve** Z1'in daralttıkları DWARF'ta 16+ değil **ve** Z1'li işlevin çağıranlarında taban → kol düşen 0 | aynı |
| Z2 | zstd `FUN_001dd9e4.c` ve `FUN_001f24d0.c` derleniyor **ve** Z2'nin daralttıkları DWARF'ta 16+ değil **ve** argüman sayısı sınıfında düşen 0 | aynı |

Ortak koşul: dört küçük ikilide taban → kol düşen dosya (tip, argüman, eksik bildirim) 0 ve `donusum` / `onsoz` her ikilide A4'ünkinin en çok 2 altı. Tutmazsa sorumlu kural (düşen dosyanın hatasındaki işlevin daraltma nedeni) çıkarılır.

## 3. Beklentiler (S8; K = `ANA/s8_taban_6e0d919d` (= `21583a47` = `46847c4f` bayt eşit), A = `ANA/dogrulama/s1_s8/s8_A`, A2 = S-2, A4 = S-2b'nin P2'si, A5 = bu dal)

| | Beklenti (TAHMİN aralıklı; kabul satırları gönderimin hüküm 3'ü) |
|---|---|
| C1 | **Kabul:** taban → A5 düşen `[16]` **0** — TAHMİN 2 (zstd `FUN_00126ba0.c` / `FUN_00126c50.c`, `donusum`; P-b2'nin bıraktığı `001243e4`'e kural yok) → **büyük olasılıkla TUTMAZ**; aralık 0 … 4. Tip 0, argüman 0, eksik bildirim 0 (TAHMİN 0 … 2) |
| C2 | **Kabul:** `donusum` ≥ 3 092 (TAHMİN 3 092 … 3 110), `onsoz` ≥ 2 011 (TAHMİN 2 028 … 2 045); kol = ürün (fark 0) |
| C3 | **Kabul (DWARF, Debian 7):** doğru boya inen ≥ 89 (TAHMİN 130 … 145: A4'ün 102'si + W'nin G / G+ 4 baytlıkları + Q'nun 5'i + Z'ler); `void` → değer 321 / 321; meşru 16 bayt zstd 4 / 4, K'nın 10'u 10 / 10; kanıtlı daraltma ↔ kaynakta 16+ bayt **0**; yeni yanlış sınıf yok |
| C4 | **Kabul (ad hattı, K ↔ A5):** gevşek doğru → yanlış ≤ 5, tam 0, değişen işlev adı 0. TAHMİN gevşek 15 … 25, tam 2 … 5 → **TUTMAZ** (onarım c_namer'da; §0 (d)); işlev adı 0 tutar |
| C5 | G': A4'ün 49 gövde daraltmasından değişen 0 … 3 (TAHMİN; S-2b'nin DWARF denetimi yanlış yok dedi) |
| C6 | Q: S8'de 5 işlev (sort 2, htop 3) `double`; DWARF 5 / 5 8 bayt; sort `FUN_0010ed8c.c` iki kipte derleniyor |
| C7 | G+: S8'de 7 işlev (sqlite3 1, tmux 6) daraltılır, zstd `001aaf90` x8 yüzünden dışlanır; DWARF'ta kanıtlı ve 16+ (ya da x8'li) daraltılan 0 |
| C8 | W: G / G+'nın 4 baytlıkları 36'nın 33 … 36'sı 4 bayt; W'nin 4'e indirdiği DWARF 8+ bayt 0 |
| C9 | Kalan `[16]` bildirimli işlev: A4 52 → A5 30 … 42 (Q 5, G+ 7, Z1 ≈ 3, Z2 ≈ 6 kadar azalır; P-b2'nin bıraktıkları, kanıtsızlar ve meşrular kalır) |
| C10 | Decompile metni A4 ↔ A5: işlev kümesi / boy farkı 0; değişen 50 … 250 |
| C11 | Bayt eşitliği: `kapali` S8'in sekiz ikilisinde `s8_taban_6e0d919d` ile (bilinen gürültü dışında) eşit; `acik` üç ikilide ana oturumun A koluyla eşit (`sure_sn`, BSim dışında) |
| C12 | Parametre tipi isabeti (P-a2'nin `ulonglong` yaptığı işaretçi parametreler, DWARF): K'da işaretçi olarak doğru olanların A5'te tamsayı görünmesi → isabet düşer (TAHMİN: P-a2 parametrelerinde K ↔ A5 sınıf isabeti 10 … 30 puan düşer) |

## 4. Mutasyon listesi (≥ 10; `scripts/measurement/mutation_specs_s2c.json`)

G': giriş dışı blokta gövde dışı kaynak (`dis_akis`); kaynaksız giriş dışı blok; hesaplanan atlamanın hedefsiz / gövde dışı hedefi (`kuyruk`); eski yürüyüş belirteci (`g_s2b`) düzeltmeyi kapatıyor. Q: `q0` deposu (yazmaç adı, boy 16, tek varnode); okuma sınırı 8; en az bir okuyan; dönüş tipi `double`. G+: yalnız `okuyan_yok`; kanıt şartı; x8 dışlaması (girdi / önce yazım). W: hep `w0`; okuma sınırı 4; boy 4. Z1: yalnız `ust_yari_okunuyor` + kanıt. Z2: yalnız `tutarsiz` + kanıt; P-b2 koşulu; sayı = işlevin kendi sayısı. Bayrak: `acik_donus_olcum:` ayrıştırma (bilinmeyen belirteç, boş küme), `acik_donus` = A5 kümesi, `acik_donus_s2b` / `_p2` kümeleri.
