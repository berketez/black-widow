# GK-AD2 — yerel / parametre ad kanallarının isabeti ve kanal uzlaşması (ölçüm) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD2.md`. **Taban:** main `4d3eaf14` (worktree `716ae688`'den `--ff-only`). **Ön kayıt:** `GK-AD2_on_kayit.md` (`13acc8cf`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD2/`. **Sert son:** 10:45. Başlangıç 09:01; `uptime` 09:03 yük 4,38 / 6,06 / 7,17. Ürün kodu değişmedi; bütün sayılar **ürünün kendi çıktısından** (bayrak kapalı, öntanım; ölçüm kolu yok). Ad hattı kapısı (I-2): ürün kodu değişmediği için değişen işlev adı 0, yeni kanal ateşlemesi 0, doğru → yanlış 0.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Zemin (Debian 7 + hedef / ek program) | bitti: hedef setinde gerçek **0 / 5**; ek program redis (kendi derlememiz, DWARF) |
| 2 | Adayların görünürlüğü | bitti: köken kaydı yetiyor (kesik 7 / 45 490 R2 kaydı: Debian 4 / 24 918, redis 3 / 20 572); yeniden oynatma gerekmedi |
| 3 | Ön kayıt | bitti, `13acc8cf` |
| 4 | Betik + testler | bitti: `ad_uzlasma_olc.py` (`5e5a5765`, onarımlar `23748a97`, (k2t) `c3f2f695`), 22 test |
| 5 | Debian ölçümü (A-42: önce `cat`) | bitti; U1 birebir |
| 6 | redis ürün koşusu | bitti: `urun-4432fcae`, 09:05:57–09:13:17 (438 sn, yük altında: 3,45 → 8,60) |
| 7 | Uzlaşma, ek koşul, sınıflar, hüküm | bitti (aşağıda) |
| 8 | Mutasyon | bitti: **24 / 24** öldü (ilk koşuda 21 / 22; bir test eklendi; (k2t) için +2) |
| 9 | Testler | kendi 22 + `tests/test_gk_ad1_kanallar.py` 17 = **39 geçti**. Tam takım koşulmadı: dal yalnız yeni dosya ekliyor (gönderimin hükmü) |
| 10 | Ürünün ikinci koşusu (belirlenimcilik) | bitti: ad dosyaları ve sayım bayt eşit (§10) |
| 11 | Temizlik | bitti: `ozet/` dışı silindi (≈ 1,36 GiB); `ozet/` 560 KB |

## 1. Zemin

- **Debian 7 ikili** (gerçek: dbgsym + dwz ek dosyası; ürün çıktısı `ANA/s8_taban_716ae688`, bayrak kapalı): 6 bağımsız program (coreutils `cat` + `sort` tek program sayılır), DWARF parametre + yerel 103 869, ürün bağı 25 789 (R1 871, R2 24 918), DWARF'la eşlenen bağ **8 431** (gönderimin "≈ 8 400"ü).
- **Hedef seti:** 5 programın **0**'ında yerel / parametre gerçeği var (terminal-notifier, docker-cli, docker-compose, iTerm2, llama-server: gerçek yalnız simge tablosu). Hiçbir şey indirilmedi.
- **Ek program:** `kimlik_v1/x_redis/redis-8.0.2` → `redis-server` (`clang -O2 --target=arm64-apple-macos -g`, `MALLOC=libc`; `-DREDIS_TEST` yok), `dsymutil` → dSYM (DWARF 5), `/usr/bin/strip` ile soyulmuş kopya ürüne girdi. sha256: soyulmuş `5a58f061…`, `-g` ikili `579fe6a2…`, dSYM DWARF `820fe8b4…`. Ürün bağı 21 447, eşlenen **6 945**; DWARF işlevi 5 200 (çerçeve tabanı x29 4 171, SP 1 029). Hedef ikili çalıştırılmadı.
- **gnupg:** `kimlik_v1/gnupg` boş (kaynak yok) → 0.
- **Toplam:** 7 bağımsız program (Debian 6 + redis), eşlenen bağ 15 376.
- **Mach-O yığın kuralının sınaması (ön kayıt §1b):** `fbreg − 16` ile eşlenen bağ 6 945, kaydırmasız 6 940; doğru DIE ikisinde de 397 (yanlış 6 109 / 6 104). Yığındaki yerel redis'te sonucu taşımıyor (kural değiştirilmedi).
- **Ürün koşusu künyesi:** `isci_koku` = `{cwd: <koşu kökü>/kos, ana: ~/karadul_olcum/urun-4432fcae/karadul/__init__.py, işçi: ~/karadul_olcum/urun-4432fcae/karadul/__init__.py, silinen: null}` (P0: işçi ürün ağacının kodunu yükledi); commit `4432fcae…`, durum `tamam`.

## 2. Adayların görünürlüğü

- Köken kaydı kazananı ve en çok 3 kaybedeni tutuyor. Kesik (aday > 4) kayıt: Debian 4, redis 3. Köken kaydının kazanan adı ↔ `naming_map.json` adı: **uyuşmayan 0** (bütün R2 bağlarında). Yeniden oynatma gerekmedi.
- Yapı gereği uzlaşma eşi olmayan kanallar (ölçüldü): `passthrough` 537 eşlenen değişkenin **537**'sinde tek aday; R1 ile R2'nin aynı kaynak değişkenine (DIE) ad verdiği durum Debian 28, redis 41 (aynı ad **0**, aynı rol 6 / 5); `ngram_locals` adaylarının (ürün yazmıyor) 4 453'ünün **0**'ı R2'nin adlandırdığı değişkende (`ozet/ngram_bak.txt`).
- Aynı ada ya da role inen kanal **üçlüsü: 0** (bütün uzlaşmalar çift).

## 3. Kanal tablosu (bağ düzeyi; eşlenen / gevşek doğru (Wilson alt %); tekil kaynak değişkeni = DIE düzeyi yalnız farklıysa)

**U1: Debian sayıları GK-AD1'in bayrak kapalı (KY) sayılarını birebir yeniden üretti** (DIE başına doğru 596, yanlış 7 414; tam + biçim 230).

| kanal | tür | Debian 7 | redis | birleşik (7 program) |
|---|---|---|---|---|
| R2 `api_param` | param | 112 / 555 (17,1) | 44 / 277 (12,0) | **156 / 832 (16,2)** |
| R2 `api_param` | yerel | 29 / 177 (11,7) | 2 / 13 (4,3) | 31 / 190 (11,7) |
| R2 `passthrough` | param | 31 / 208 (10,7) | 54 / 329 (12,8) | 85 / 537 (13,0) |
| R1 `call_graph_propagation` | param | 59 / 577 (8,0) | 15 / 558 (1,6) | 74 / 1 135 (5,2) |
| R2 `body_param` | param | 317 / 4 510 (6,3) | 248 / 3 915 (5,6) | 565 / 8 425 (6,2) |
| R2 `dataflow` | yerel | 18 / 281 (4,1) | 4 / 126 (1,2) | 22 / 407 (3,6) |
| R1 `type_heuristic` | param | 3 / 40 (2,6) | 2 / 30 (1,8) | 5 / 70 (3,1) |
| R2 `local_var` | yerel | 28 / 2 079 (0,9); DIE 28 / 2 060 | 29 / 1 695 (1,2) | 57 / 3 774 (1,2); DIE 56 / 3 743 |
| R1 `call_context` | param | 0 / 4 | 0 / 2 | 0 / 6 |
| R2 `type_based` / R1 `signature_based` | param | bağ 2 / 0, eşlenen 0 | bağ 123 / 40, eşlenen 0 | yargılanamıyor |

**Aday düzeyi** (kanalın verdiği her aday, kazansın kaybetsin; birleşik): `api_param` param 156 / 832 (16,2), `body_param` 645 / 9 110 (6,6; kaybeden olarak 50 / 451 Debian'da), `dataflow` yerel 37 / 2 729 (1,0; kaybeden olarak 13 / 1 436 Debian'da), `local_var` 57 / 3 804 (1,2).

**Program başına** (eşlenen bağ, doğru / eşlenen (Wilson alt %); `ozet/matris_tam1.md`):

| ikili | `api_param` param | `api_param` yerel | `passthrough` | R1 yayılım | `body_param` | `dataflow` yerel | `local_var` |
|---|---|---|---|---|---|---|---|
| cat | 9 / 33 (15,1) | 0 / 2 | 1 / 7 (2,6) | 0 / 1 | 1 / 32 (0,5) | 0 / 7 | 1 / 23 (0,8) |
| sort | 13 / 59 (13,4) | 1 / 3 | 3 / 12 (8,9) | 0 / 17 | 7 / 142 (2,4) | 0 / 8 | 3 / 72 (1,4) |
| tree | 6 / 27 (10,6) | 0 / 4 | 0 / 3 | 2 / 17 (3,3) | 2 / 86 (0,6) | 0 / 6 | 1 / 62 (0,3) |
| sqlite3 | 22 / 54 (28,7) | **23 / 30 (59,1)** | 1 / 3 | 4 / 34 (4,7) | 6 / 392 (0,7) | 0 / 20 | 2 / 164 (0,3) |
| htop | 16 / 67 (15,3) | 0 / 13 | 0 / 5 | 14 / 94 (9,1) | 15 / 555 (1,6) | 0 / 37 | 7 / 271 (1,3) |
| tmux | 19 / 173 (7,1) | 3 / 115 (0,9) | 3 / 117 (0,9) | 9 / 262 (1,8) | 98 / 2 091 (3,9) | 0 / 109 | 12 / 1 119 (0,6) |
| zstd | 27 / 142 (13,4) | 2 / 10 | **23 / 61 (26,6)** | **30 / 152 (14,2)** | **188 / 1 212 (13,6)** | **18 / 94 (12,5)** | 2 / 368 (0,1) |
| redis | 44 / 277 (12,0) | 2 / 13 | 54 / 329 (12,8) | 15 / 558 (1,6) | 248 / 3 915 (5,6) | 4 / 126 (1,2) | 29 / 1 695 (1,2) |

Tabloyu sürükleyen programlar: **zstd** Debian'daki `body_param` doğrularının 188 / 317'si, `dataflow` yerelin 18 / 18'i, `passthrough`'un 23 / 31'i; **sqlite3** `api_param` yerelin 23 / 29'u. zstd çıkınca Debian'da `body_param` 129 / 3 298 (%3,9), `dataflow` yerel 0 / 187; sqlite3 çıkınca `api_param` yerel 6 / 147.

## 4. Uzlaşma tablosu (paketin asıl çıktısı; değişken = eşlenen R2 bağı; birleşik 7 program, 14 165 değişken)

İsabet: uzlaşılan ad, gevşek ölçüt; "prog" bağımsız program sayısı. Kesik kayıt bu değişkenlerin hiçbirinde yok.

| tür | sınıf | kanallar | doğru / n (Wilson alt %) | prog | Debian 7 | redis |
|---|---|---|---|---|---|---|
| param | **aynı ad** | `api_param` + `body_param` | **9 / 9 (70,1)** | 4 | 7 / 7 (64,6) | 2 / 2 (34,2) |
| param | aynı rol | `api_param` + `body_param` | 4 / 5 (37,5) | 1 | — | 4 / 5 |
| param | çelişki | `api_param` + `body_param` | 69 / 671 (8,2) | 7 | 54 / 444 (9,4) | 15 / 227 (4,0) |
| param | tek | `api_param` | **74 / 147 (42,4)** | 7 | 51 / 104 (39,6) | 23 / 43 (38,9) |
| param | tek | `passthrough` | 85 / 537 (13,0) | 7 | 31 / 208 | 54 / 329 |
| param | tek | `body_param` | 565 / 8 425 (6,2) | 7 | 317 / 4 510 | 248 / 3 915 |
| yerel | aynı ad | `api_param` + `dataflow` | 2 / 7 (8,2) | 4 | 1 / 5 | 1 / 2 |
| yerel | aynı ad | `dataflow` + `local_var` | 0 / 4 | 2 | 0 / 4 | — |
| yerel | aynı rol | `api_param` + `dataflow` | 2 / 2 (34,2) | 1 | 2 / 2 | — |
| yerel | aynı rol | `dataflow` + `local_var` | 1 / 351 (0,1) | 6 | 1 / 271 | 0 / 80 |
| yerel | çelişki | `api_param` + `dataflow` | 9 / 150 (3,2) | 7 | 9 / 144 | 0 / 6 |
| yerel | çelişki | `dataflow` + `local_var` | 23 / 1 838 (0,8) | 7 | 10 / 1 036 | 13 / 802 |
| yerel | tek | `api_param` | 18 / 31 (40,8) | 6 | 17 / 26 (46,2) | 1 / 5 |
| yerel | tek | `dataflow` | 22 / 377 (3,9) | 7 | 18 / 255 | 4 / 122 |
| yerel | tek | `local_var` | 33 / 1 611 (1,5) | 7 | 17 / 794 | 16 / 817 |

Sınıf toplamları (birleşik): aynı ad **20** değişken (%0,14), aynı rol 358, çelişki 2 659, tek 11 128.

**Çelişkide kim kazanıyor** (`ozet/celiski_tam1.txt`): `api_param` + `body_param` çelişkisinin 671'inde de `api_param` kazanıyor (güven 0,7); kazanan doğru 69, kaybeden `body_param` doğru 67 — ikisi de ≈ %10. `dataflow` + `local_var`: `local_var` 1 816 / 1 838 kez kazanıyor, kazanan doğru 23, kaybeden doğru 7.

**Okuma:** (1) Bağımsız iki kanalın aynı adı vermesi gerçekten güçlü bir işaret (9 / 9), ama kapsama çok küçük (eşlenen 14 165 değişkenin 9'u). (2) `dataflow` ile `local_var` bağımsız değil: aynı tip / kullanım kalıbından türüyorlar; "aynı rol" uzlaşmaları 351'de 1 doğru — uzlaşma bu çiftte kanıt değil. (3) **Asıl sinyal çelişkinin yokluğu:** `api_param`'a rakip aday yoksa isabet %50,3, `body_param` rakipse %10,3. Bu sınıf ön kayıtta tanımlı bir boyuttu (veriden icat edilmedi); yine de geliştirme / sınama yarılarında ayrı ölçüldü: geliştirme (cat, tree, htop, zstd) 20 / 38 (Wilson 37,3), sınama (sort, sqlite3, tmux, redis) 54 / 109 (40,3) — iki yarıda aynı düzey.

## 5. Ek koşul taraması (B-2'nin girdisi; kazanan ad, birleşik)

| kanal / tür | koşul | değer | doğru / n (Wilson alt %) |
|---|---|---|---|
| `api_param` param | k1 çağrılan belgeli imza tablosunda | tabloda | 122 / 692 (15,0) |
| | | tabloda değil | 34 / 140 (17,9) |
| | k1 + k3 (tablo parametre tipi ↔ değişken tipi, işaretçilik) | tabloda + uyumlu | 120 / 682 (14,9) |
| | k2 çağrı yeri sayısı (tam argüman) | ≥ 2 | 70 / 423 (13,3) |
| | | 1 | 86 / 409 (17,4) |
| | **k2t api_param adının çağrı yerleri arasında tutarlılığı** | ≥ 2 yerde aynı ad | **27 / 97 (19,9)** |
| | | ≥ 2 yerde farklı ad | 4 / 76 (2,1) |
| | | tek çağrı yeri | 125 / 659 (16,2) |
| | k4 atama | 0 / 1 / ≥ 2 | 138 / 731 (16,2) · 13 / 62 (12,7) · 5 / 39 (5,6) |
| `api_param` yerel | k1 | tabloda / değil | 5 / 84 (2,6) · 26 / 106 (17,3) |
| | k2t | tutarlı / tutarsız / tek | 22 / 62 (24,7) · 1 / 16 (1,1) · 8 / 112 (3,7) |
| | k4 | 1 atama | 15 / 51 (18,7) (0: 11 / 96; ≥ 2: 5 / 43) |
| `passthrough` param | k1 | tabloda | 0 / 2 (çağrılan iç işlev; uygulanamaz) |
| | k2 | ≥ 2 / 1 | 27 / 187 (10,1) · 58 / 350 (13,0) |
| | k4 | 0 / 1 | 79 / 510 (12,6) · 6 / 19 (15,4) |
| `api_param` param | (§4) rakip aday yok | tek | **74 / 147 (42,4)**; geliştirme 37,3 / sınama 40,3 |

- Tanımlar ön kayıt §3'te; çağrılan = Ghidra'nın ham decompile gövdesinde (imza satırı atılarak) anahtarın tam argüman olduğu ilk çağrı; tablo `imza_tablosu.ara`. Belgeli imza tablosunda parametre ADI yok (yalnız tip), yani "tablodaki parametre adı" diye bir koşul bugün kurulamaz.
- **(k2t) nasıl ölçüldü:** köken kaydı `api_param`'ın çağrı yeri başına önerdiği adı tutmuyor (yalnız "API parameter propagation (forward)" gerekçesi; ürün yalnız İLK çağrı yerinin adını yazar). Ölçüm tarafında ürünün kendi veritabanı (`APIParamDB`) ve ayrıştırmasıyla (aynı desen, basit virgül bölmesi) yeniden üretildi; **birebirlik: ilk çağrı yerinin adı = köken kaydındaki `api_param` adı, 1 022 / 1 022 eşlenen bağda** (`api_param_ilk_ad_esit`; farklı 0).
- **Sonuç:** k1, k3, k4 isabeti yükseltmiyor (tablo koşulu düşürüyor bile: 17,9 → 15,0). Tek işe yarayan gözlenebilir koşullar: **(k2t) tutarsızlık güçlü olumsuz işaret** (çağrı yerleri farklı ad veriyorsa 4 / 76, %5) ve tutarlılık hafif olumlu (27 / 97, %28); ve §4'teki **rakip adayın yokluğu** (74 / 147, %50). Hiçbiri eşiğe yaklaşmıyor. Sınır çağrılanın kimliğinde değil, API parametre adının çağıranın değişken adı olmamasında.

## 6. Yanlış adların sınıfı (hepsi; `ad_kanal_olc.yanlis_sinif`)

| kanal / tür | yanlış | tip_genel | yakın rol | yanlış rol | yakın rol doğru sayılsa (Wilson alt %; ölçüt DEĞİŞMEDİ) |
|---|---|---|---|---|---|
| `api_param` param | 676 | 33 | 90 (%13,3) | 553 | 16,2 → 26,6 |
| `api_param` yerel | 159 | 4 | 15 | 140 | 11,7 → 18,7 |
| `passthrough` | 452 | 4 | 17 | 431 | 13,0 → 15,9 |
| R1 yayılım | 1 061 | 106 | 25 | 930 | — |
| `body_param` | 7 860 | 0 | 289 (%3,7) | 7 571 | 6,2 → 9,5 |
| `dataflow` yerel | 385 | 7 | 13 | 365 | 3,6 → 6,3 |
| `local_var` | 3 717 | 551 | 146 | 3 020 | 1,2 → 4,7 |

Yakın rol payı yalnız `api_param`'da kayda değer (%13); ölçütün kaçırdığı adlar sayılsa bile hiçbir kanal eşiğe yaklaşmıyor. Baskın sınıf her kanalda "yanlış rol".

## 7. Hüküm tablosu (A-14: Wilson alt ≥ 0,909 ve ≥ 3 program)

**Eşiği geçen bileşim: YOK** (Debian'da, redis'te, birleşikte). En yakın üç (birleşik, ≥ 3 program):

| bileşim | doğru / n | Wilson alt | program | eşiğe fark | B-3'te koda yazılan (bütün bağ) |
|---|---|---|---|---|---|
| param, aynı ad `api_param` + `body_param` | 9 / 9 | 0,701 | 4 | 0,208 | 9 (Debian 7) |
| param, tek `api_param` | 74 / 147 | 0,424 | 7 | 0,486 | 175 (Debian 124) |
| yerel, tek `api_param` | 18 / 31 | 0,408 | 6 | 0,501 | 161 (Debian 93) |

- Debian yalnız: aynı ad 7 / 7 (0,646; 3 program; fark 0,263), yerel tek `api_param` 17 / 26 (0,462), param tek `api_param` 51 / 104 (0,396).
- %100 isabetle bile eşiği geçmek için en az **39** eşlenen örnek gerekiyor (Wilson(38, 38) < 0,909 ≤ Wilson(39, 39)); en iyi bileşimin bugün 9 örneği var.
- **B-3'ün etkisi:** A-14 eşiğiyle uygulanırsa koda yazılan yerel / parametre adı Debian'da **25 789 bağdan 0'a** (eşlenen 8 431 → 0; param 7 279, yerel 18 510), birleşikte 47 236 → 0. Hepsi öneri satırına iner. Eşik altında kalınacaksa bileşim başına sayılar yukarıdaki son sütunda.

## 8. Ön kayıt beklentileri (U1–U7)

| | Ölçülen | Beklenti (TAHMİN) | Hüküm |
|---|---|---|---|
| U1 | Debian kanal tablosu ve DIE toplamı GK-AD1 KY ile birebir (596 / 7 414; 230) | birebir | **TUTTU** |
| U2 | redis: `api_param` 12,0, `body_param` 5,6, `local_var` 1,2 (aralıklarda); sıra: `passthrough` 12,8 ≥ `api_param` 12,0 (Debian'da tersi); düzey ±%50: `api_param`, `passthrough`, `body_param`, `local_var` içinde, `dataflow` yerel (4,1 → 1,2) ve R1 yayılım (8,0 → 1,6) dışında | aynı sıra, ±%50 | **KISMEN** (aralıklar tuttu; sıra ve iki kanalın düzeyi tutmadı) |
| U3 | {`dataflow`, `local_var`} aynı ad 4 / 2 193 eşlenen (%0,2), isabet 0 / 4; aynı rol 351 (1 doğru). {`api_param`, `body_param`} aynı ad 9 / 685 (%1,3), isabet 9 / 9. Çelişkide kazananın isabeti (`api_param` %10,3) tek kanalınkinden (%18,8) düşük | %15–50 / %1–10; %10–40 / %25–55; çelişkide düşük | **TUTMADI** (kapsama tahmininin çok altında; `api_param` + `body_param` isabeti üstünde); çelişki kısmı **TUTTU** |
| U4 | geçen yok; en yakını {`api_param`, `body_param`} aynı ad; fark 0,208 (Debian 0,263) | hayır; o bileşim; fark ≥ 0,4 | **TUTTU** (fark tahmini tutmadı: 0,2 – 0,26) |
| U5 | (k1) tabloda: Wilson 15,0, kapsama 692 / 832 = %83; (k2) çağrı yeri sayısı kazanç yok, (k2t) tutarlı ad 19,9 (kapsama 97 / 832), tutarsız 2,1; (k3), (k4) kazanç yok; `passthrough`'ta k1 uygulanamaz (2 / 537). Ön kayıttaki "köken kaydında veri yoksa ölçülmedi" yerine (k2t) yeniden üretimle ölçüldü (birebirlik 1 022 / 1 022) | %20–40, kapsama %30–80 | **TUTMADI** (`passthrough` kısmı tuttu) |
| U6 | ölçüm iki kez: `uzlasma_tam{1,2}.json` bayt eşit (sha256 `20c9e8b1…`); ek olarak ürünün ikinci redis koşusu: ad dosyaları ve sayım bayt eşit (§10) | bayt eşit | **TUTTU** |
| U7 | 22 birim testi; 24 mutant, 24 öldü | ≥ 12; ≥ 8 hepsi ölür | **TUTTU** |

## 9. B-2 / B-4 için öneriler (ölçümden; karar ana oturumun / Berke'nin)

1. **B-2 (`api_param`):** gözlenebilir güçlendirmeler "rakip aday yok" (Wilson 0,42; iki yarıda aynı) ve "çağrı yerleri farklı ad vermiyor" (tutarsızda %5). `api_param` ile `body_param` çelişiyorsa ikisi de ≈ %10: o değişkende hiçbir ad koda girmemeli. İkisinin birleşimi (rakipsiz + tutarsız değil) bu pakette ölçülmedi: veriden çıkan bileşik kural olduğu için GK-AD3'te ayrı ön kayıtla, programların yarısında kurulup öbür yarısında ölçülmeli. Gönderimin önerdiği tablo / çağrı yeri / tip / tek atama koşulları kazanç getirmiyor; "belgeli imza tablosundaki parametre adı" için tabloda ad yok — ad kaynağı gerekiyorsa ayrı veri (ör. başlık dosyalarından parametre adları) ve kendi ölçümü.
2. **B-2 (`body_param`'da yalnız uzlaşmalı ad):** isabet yüksek (9 / 9) ama kapsama 9 / 8 425; bugünkü aday üretimiyle bu kural `body_param`'ı fiilen kapatır. {`dataflow`, `local_var`} uzlaşması kanıt değil (bağımlı kanallar).
3. **B-3:** hiçbir bileşim A-14'ü geçmediği için bayrak açıkken yerel / parametre adlarının hepsi öneri satırına iner (Debian 25 789 bağ). Eşiğe en yakın bileşim için bile ≥ 39 örnek gerekir; hedef setinde DWARF'lı program olmadığı için A-14'ün "≥ 3 program"ı yerel adlarda bugün yalnız Debian + kendi derlediğimiz programlarla sağlanabiliyor.
4. **Köken kaydı (ürün; B-2'nin ön işi, bu paket yazmadı):** `api_param` adayının çağrılanını, argüman sırasını ve bütün çağrı yerlerinin önerdiği adları (`evidence` / `rule` alanları bugün boş) yazmak; bu paket (k2t)'yi ölçüm tarafında yeniden üretmek zorunda kaldı. R1 (`semantic_namer`) yalnız kazananı yazıyor.
5. **B-4 (depolama kimliği):** yargılanamayan bağ payı Debian %67 (25 789 − 8 431), redis %68: ölçümün de darboğazı. Kimlik kapsaması artınca bu tablo yeniden koşulmalı (betik hazır).
6. **R1 yayılım** redis'te %2,7 (Debian %10,2): B-2 listesine eklenmeli.
7. **Program sürüklemesi:** `body_param` / `dataflow` / `passthrough`'un Debian doğrularının çoğu zstd'den, `api_param` yerelin çoğu sqlite3'ten; kanal kuralı tek programda ayarlanırsa genellemez.

## 10. Belirlenimcilik (ürünün ikinci koşusu)

- Ürün redis'i ikinci kez koştu (`kos2`, 09:20:00–09:26:56, 417 sn; aynı ürün ağacı ve imza veritabanı; `isci_koku.isci` = `~/karadul_olcum/urun-4432fcae/karadul/__init__.py`, `silinen: null`).
- `naming_map.json`, `naming_provenance.json`, `param_naming_map.json`, `pcode.jsonl`: iki koşuda **bayt eşit** (`ozet/redis_iki_kosu_sha.txt`).
- Uzlaşma sayımı: `uzlasma_redis.json` ↔ `uzlasma_redis_k2.json` bayt eşit (sha256 `a32130d2…`).
- Ölçümün iki kez koşusu (bütün 8 ikili): `uzlasma_tam{1,2}.json` bayt eşit (sha256 `20c9e8b1…`; (k2t) eklenmeden önceki sürümde `ca7e8c15…`, o da eşitti).

## Mutasyon ve testler

- `scripts/measurement/mutation_specs_gk_ad2.json`: **24 / 24 öldü** (`ozet/mutasyon_gkad2.txt`). İlk koşuda (22 mutant) `gkad2_imza_govdede` hayatta kaldı (sol taraf denetimi imzadaki `long param_1`'i zaten eliyordu); gövdenin imzasız başladığını sınayan satır eklendi. (k2t) için iki mutant eklendi (tutarlılık kümesi, argüman eşitliği).
- `tests/test_gk_ad2_uzlasma.py` 22 + `tests/test_gk_ad1_kanallar.py` 17 = **39 geçti**. Tam takım koşulmadı (dal yalnız yeni dosya ekliyor; ana oturum birleşik main'de koşar).

## Commit'ler

- `13acc8cf` Belge: ön kayıt
- `5e5a5765` Ölçüm: `ad_uzlasma_olc.py`
- `23748a97` Test: birim testleri + betikte üç onarım (imza satırı, DWARF 5 adresi, DIE toplamı)
- `9bd199b5` Test: mutasyon tanımı (22 / 22)
- `31f35c27` Belge: ölçüm, hüküm, öneriler
- `c3f2f695` Ölçüm: (k2) tutarlı ad (`api_param`'ın çağrı yeri başına adı), +1 test, +2 mutant
- (bu commit) Belge: (k2t), ürünün ikinci koşusu, temizlik, kapanış

## Koşu kökü ve temizlik

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD2/ozet/` (**560 KB**): betikler (`redis_insa.sh`, `redis_kos.sh`, `redis_kos2.sh`, `olc_tam.sh`, `olc_zemin.sh`, `olc_redis2.sh`, `tablo.py`, `matris.py`, `celiski_bak.py`, `ngram_bak.py`); yalnız sayı içeren sayım JSON'ları (`tam1/ tam2/ debian/ redis/ redis_k2/ redis_kayma0/`); künyeler (`redis_kosu_kunyesi.json`, `redis_kosu2_kunyesi.json`, `redis_sha256.txt`, `redis_derleme.txt`, `redis_iki_kosu_sha.txt`); günlükler; `matris_tam1.md`, `celiski_tam1.txt`, `ngram_bak.txt`, `mutasyon_gkad2.txt`.
- **Silinen ara ürün (09:28): 1 421 748 KB ≈ 1,36 GiB** (`du -sk`): `kos` 683 944, `kos2` 684 084 (ürün çalışma alanları), `redis` 43 988 (kaynak kopyası, derleme, ikililer, dSYM), `olc` 7 560 (adlı dökümler), `girdi` 2 140, `deneme` 32. Koşu kökünde yalnız `ozet/` kaldı. redis ikilisi `ozet/redis_insa.sh` ile yeniden üretilir (sha256'lar `redis_sha256.txt`'te).

## Kalan

- Yok (gönderimin bütün kalemleri bitti). Sonraki paket için öneri: "rakipsiz + çağrı yerlerinde tutarsız değil" bileşik kuralı ayrı ön kayıt ve program yarılarıyla (§9.1).

## PAKET BİTTİ
