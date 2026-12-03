# GK-AD2 — ön kayıt: yerel / parametre ad kanallarının isabeti ve kanal uzlaşması (ölçümden ÖNCE)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD2.md`. **Taban:** main `4d3eaf14` (worktree `716ae688`'den `--ff-only`). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD2/`. Ürün kodu değişmez; yalnız ölçüm. Yazıldığı saat 09:1x (3 Aralık); bu commit'e kadar hiçbir kanal / uzlaşma isabeti hesaplanmadı (yalnız sayım: bağ sayısı, köken kaydının aday sayısı, DWARF değişken sayısı).

## 1. Zemin

### (a) Debian 7 ikili (gerçek: dbgsym, dwz ek dosyası dahil; ürün çıktısı `ANA/s8_taban_716ae688`, bayrak kapalı)

| ikili | DWARF işlev (low_pc'li) | DWARF parametre | DWARF parametre + yerel | ürün bağı (R1 + R2) | R1 | R2 |
|---|---|---|---|---|---|---|
| cat | 101 | 239 | 935 | 318 | 5 | 313 |
| sort | 235 | 536 | 2 629 | 1 015 | 37 | 978 |
| tree | 110 | 208 | 1 257 | 502 | 18 | 484 |
| sqlite3 (kabuk) | 418 | 993 | 6 500 | 2 325 | 83 | 2 242 |
| htop | 608 | 1 112 | 5 843 | 2 726 | 120 | 2 606 |
| tmux | 1 911 | 4 211 | 19 904 | 9 252 | 346 | 8 906 |
| zstd | 1 079 | 3 610 | 66 801 | 9 651 | 262 | 9 389 |
| **toplam** | 4 462 | 10 909 | 103 869 | **25 789** | 871 | 24 918 |

Bağımsız program sayısı 6 (cat ile sort aynı projeden: coreutils). Program ayrımı tablolarda ikili başına satırla yapılır; A-14'ün "≥ 3 program" sayımında coreutils tek program sayılır.

### (b) Hedef seti ve ek program

- **Hedef seti (`~/karadul_olcum/ustveri_set/manifest.json`): 5 programın 0'ında yerel değişken / parametre gerçeği var.** terminal-notifier, docker-cli, docker-compose, iTerm2, llama-server: gerçek yalnız simge tablosu (işlev adresi / adı, ObjC / Swift / C++ ad türü); DWARF ya da dSYM yok. Hiçbir şey indirilmedi.
- **Ek program (Debian 7'de olmayan, kendi derlediğimiz):** `~/karadul_olcum/kimlik_v1/x_redis/redis-8.0.2` (koşu köküne APFS klonu) → `redis-server`, `clang -O2 --target=arm64-apple-macos -g`, `MALLOC=libc`, GK-Z2'nin tarifi (`zemin_redis.py`) ama `-DREDIS_TEST` ve tanımsız davranış bayrakları yok; `dsymutil` → dSYM (gerçek); `/usr/bin/strip` ile soyulmuş kopya ürüne girdi (sha256 `5a58f061…`). Derleme 09:04–09:05; hedef ikili çalıştırılmadı. DWARF'ta 11 832 `DW_TAG_subprogram` ve 56 003 değişken / parametre DIE'si (bildirimler dahil, ham sayım).
- **gnupg:** `kimlik_v1/gnupg` dizini boş (kaynak yok) → yapılamaz (0).
- **Sonuç:** hedef setinde gerçeği olan program **0 / 5**; boşluk 1 programla (redis) doldurulabiliyor. Toplam bağımsız program: Debian 6 + redis 1 = 7.
- **Mach-O DWARF eşlemesi (Debian'dan tek fark, ölçümden önce yazılıyor):** `ad_bagi_olc.dwarf_esle` aynen kullanılır; yalnız yığın yeri dönüştürülür. Apple arm64'te çerçeve kaydı (x29, x30) çerçevenin tepesinde: `DW_AT_frame_base = DW_OP_reg29` olan işlevde `x29 = SP_giriş − 16`, yani Ghidra yığın ofseti = `fbreg − 16`. `DW_OP_reg31` (SP) çerçeve tabanlı işlevde yığın yerinin girişe göre ofseti çerçeve boyuna bağlı (bilinmiyor): o işlevin yığın yerleri yargılanmaz (`yargilanamayan:yer_yok`). Yazmaç yerleri (`x`, `v`) dönüşümsüz. Derleyici klonu süzgeci (ELF `.cold` / `.isra` simgeleri) Mach-O'da uygulanmaz (boş küme). Bu kuralın doğruluğu ölçümde sınanır: `fbreg − 16` ile `fbreg` (kaydırmasız) arasında eşlenen yığın yerelinin sayısı yan yana yazılır; kural veriye bakarak DEĞİŞTİRİLMEZ.

## 2. Adayların görünürlüğü (ölçümden önce, yalnız sayım)

- Köken kaydı (`naming_provenance.json` → `per_function[f][g]`) kazananı ve **en çok 3 kaybedeni** (`runners_up`) tutuyor; `n_candidates` toplam aday sayısı. Debian 7'de R2'nin 24 918 kaydında birden çok adaylı kayıt 9 191; **kesik (aday > 4) 4 kayıt**; aynı stratejinin iki adayı 13 kayıtta (strateji başına en güvenli aday alınır). Yerel anahtarlarda "eşik altında elenen" kayıt yok (`eliminated_keys`'in hepsi genel anahtar).
- Yani yeniden oynatma GEREKMİYOR: kaybeden adaylar 24 918 kaydın 24 914'ünde eksiksiz kayıtta. Kesik 4 kayıt uzlaşma tablosuna "kesik" diye ayrı sayılır. Birebirlik denetimi: köken kaydının kazanan adı (çakışma eki dahil) ↔ `naming_map.json`'daki ad, bağ bağ; uyuşmayan sayısı yazılır.
- Yapı gereği uzlaşma eşi OLMAYAN kanallar (koddan): `passthrough` yalnız adayı olmayan `param_N`'e miras verir (`_propagate_passthrough_params`); R1 `call_graph_propagation` / `type_heuristic` yalnız adı hâlâ otomatik olan parametreye yazar (GK-AD1 kalem 1b); `ngram_locals` adayları (ürün yazmıyor, `measured_precision_below_threshold`) `sort`'ta 115 adayın 0'ı R2'nin adlandırdığı değişkende. Bu üç kanalın uzlaşma kapsamı ölçümde sayılır (beklenti ≈ 0).
- Uzlaşma sayımı öncesi bileşim kapsamı (değişken = R2 kaydı, Debian 7): {`dataflow`, `local_var`} 8 275, {`api_param`, `body_param`} 518, {`api_param`, `dataflow`} 387, {`body_param`, `dataflow`} 2.

## 3. Tanımlar (betik: `scripts/arge/gerikurma/ad_uzlasma_olc.py`)

- **Ölçüt:** `ad_bagi_olc.ad_olcutleri()` (gevşek = `function_f1.match_lenient`; tam + biçim = `ad_bicimi.harf_tam`); bağ ↔ DWARF eşlemesi `ad_bagi_olc.baglari_kur` + `kol_yargilari` (yeni ölçüt yazılmaz).
- **Kanal tablosu:** `ad_kanal_olc.tablo` (bağ düzeyi + tekil kaynak değişkeni = DIE düzeyi); program başına ayrı, birleşik ayrı. Ayrıca **aday düzeyi**: her kanalın (kazansın kaybetsin) verdiği aday adın isabeti, kazanan bağın DWARF eşlemesiyle.
- **Uzlaşma:** değişken = eşlenen R2 bağı; aday kümesi = kazanan (ham ad: `proposed_name` varsa o) + kaybedenler, strateji başına en güvenlisi. İki kanal **aynı ad**: ham adlar eşit. **Aynı rol**: adlar eşit değil ama gevşek ölçüt bir yönde eş sayıyor (`gevsek(a, [b]) or gevsek(b, [a])`). **Çelişki**: hiçbir kanal çifti aynı ad / rol vermiyor. Değişkenin sınıfı en güçlüsü (aynı ad > aynı rol > çelişki); bileşim = uzlaşan kanalların kümesi. İsabet: uzlaşılan ad (uzlaşan çiftin güveni yüksek olanının adı) DWARF adıyla gevşek ölçütte; ayrıca koda yazılan adın (kazanan) isabeti.
- **Wilson:** `karadul.reconstruction.tarif.baglama.wilson` (%95 alt sınır). **Eşik:** A-13 / A-14: Wilson alt ≥ 0,909 (`naming_labels`) ve ≥ 3 programda eşlenen bağ.
- **Ek koşullar** (gönderimin listesi; veriye bakarak icat edilmedi, geliştirme / sınama ayrımı gerekmez): (k1) çağrılanın belgeli imza tablosunda olması — çağrılan, değişkenin Ghidra anahtarının tam argüman olarak geçtiği ilk çağrı (`c_namer._enclosing_call`, Ghidra'nın ham decompile metninde), tablo `gerikurma.imza_tablosu.ara`; (k2) aynı argümanın birden çok çağrı yerinde tutarlı adı; (k3) değişken tipi ↔ tablo parametre tipi; (k4) tek atama. Köken kaydında veri yoksa "ölçülmedi" yazılır, uydurulmaz. Veriye bakarak yeni koşul çıkarsa programların yarısında (cat, tree, htop, zstd) bulunur, öbür yarısında (sort, sqlite3, tmux + redis) ölçülür.
- **Yanlış ad sınıfları:** `ad_kanal_olc.yanlis_sinif` (tip_genel / yakın rol / yanlış rol); kanal başına hepsi.

## 4. Beklentiler (TAHMİN)

| | Beklenti |
|---|---|
| **U1** | Debian kanal tablosu GK-AD1'in bayrak kapalı (KY) sayılarını **birebir** yeniden üretir (bağ düzeyi, eşlenen / doğru): R1 `call_graph_propagation` 577 / 59, `body_param` 4 510 / 317, `local_var` 2 079 / 28, `dataflow` yerel 281 / 18, `passthrough` 208 / 31, `api_param` param 555 / 112; DIE düzeyi doğru 596, yanlış 7 414. Taban `716ae688`, GK-AD1'in KY'si `urun-99d76b80`: bayrak kapalı kolda aradaki ürün farkı ad hattına girmiyor (GK-M1 / GK-VT3 / GK-VA1 yalnız `geri_kurma` ya da imza işleme açıkken). Fark çıkarsa nedeni yazılır. |
| **U2** | redis'te kanal isabeti Debian'dakiyle aynı sırada, düzeyi ±%50 içinde: `api_param` en yüksek (Wilson alt %8 – %30), `body_param` %2 – %12, `local_var` < %5. Kapsama farklı (clang, Mach-O). |
| **U3** | Aynı ad: {`dataflow`, `local_var`} 8 275 değişkenin %15 – %50'si, isabeti %1 – %10 (iki zayıf kanal aynı tip / kullanım kalıbından türüyor: bağımsız değiller); {`api_param`, `body_param`} 518'in %10 – %40'ı, isabeti `api_param`'ınkinden yüksek (%25 – %55). Çelişkide kazananın isabeti tek kanalınkinden düşük. |
| **U4** | Eşiği geçen bileşim: **hayır** (TAHMİN). En yakını {`api_param`, `body_param`} aynı ad; arada ≥ 0,4 fark. |
| **U5** | (k1) belgeli imza tablosunda olan çağrılan: `api_param` isabeti %20 – %40 (Wilson alt), kapsama %30 – %80; (k2) – (k4) köken kaydında veri yoksa "ölçülmedi". `passthrough`'ta (k1) uygulanamaz (çağrılan iç işlev). |
| **U6** | Belirlenimcilik: ölçüm iki kez koşulur, çıktı JSON'ları bayt eşit. Ürünün ikinci koşusu (redis) yapılmaz (süre). |
| **U7** | Yeni betiğin birim testleri ≥ 12; mutant ≥ 8 (Wilson girişi, uzlaşma eşleştirmesi, aynı ad / aynı rol ayrımı, strateji başına tekilleştirme, program ayrımı, Mach-O yığın dönüşümü), hepsi ölür. |

## 5. Hüküm biçimi

"Hangi bileşim A-14 eşiğini geçiyor" tablosu (Wilson alt ≥ 0,909 ve ≥ 3 program); geçen yoksa en yakın üçü ve fark. B-3 uygulanırsa koda yazılan yerel / parametre adı: bugünkü bağ sayısı (25 789; eşlenen ≈ 8 400) → bileşim başına kalan.
