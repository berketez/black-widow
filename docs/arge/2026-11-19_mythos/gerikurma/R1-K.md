# R1-K — `a14`'te R1 yayılımının kaynağı (çağıranın öneri adı) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/R1K.md`. **Taban:** main `5cb98f17` (worktree'de `--ff-only`; ürün kodu `6e0d919d` ile aynı + T-2). **Ön kayıt:** `R1-K_on_kayit.md` (`2e8a9f91`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/R1K/`. **Sert son:** 16:00. Başlangıç 12:54; `uptime` 12:54 yük 7,83 / 7,24 / 6,73. Disk 12:55: 691,0 GB dolu.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1: kaybolan 50 yayılım adının sayımı (kod değişmeden) | bitti (§7; A kolunda, ön kayıttan sonra): 58 kaybın 57'sinde argüman Ghidra adlı ve R2 önerisi var |
| 3 | Ön kayıt | bitti, `2e8a9f91` (hüküm 1'den önce yazıldı: §0) |
| 4 | Kural + testler | bitti: kod `c62b52af`, sınamalar `ee42b02f` + `060b359e` (27) |
| 5 | Küçük sınama (`cat`, `tree`, htop) | bitti, tuttu (§6) |
| 6 | S8 kollar | bitti: A (`a14`, `urun-6e0d919d`) 8 / 8 13:05–14:30; B (`a14` + R1-K) 8 / 8 13:19–14:38; C (kapalı + R1-K) 8 / 8 13:20–14:43; hepsi çıkış 0; B / C ürün ağacı `~/karadul_olcum/urun-ee42b02f` (ürün kodu dalın ucuyla aynı) |
| 7 | Y4, yayılım, isabet, ad hattı kapısı, bayt eşitliği | bitti (§8–§11): Y4 538 → 596 / 596; yayılım 283 → 2 751; KOD farkı 0; C ↔ K 8 / 8; K4P / K5P A = B |
| 8 | Mutasyon | bitti (§2): yeni 15 / 15; eski 77 / 77 (dokunulan iki dosyaya bakanlar); GK-AD4 takımı 28 / 28; `p05c_k3` tanımı düzeltildi ve öldü (`c959b665`) |
| 9 | Tam takım | bitti (§3): **13 878 geçti / 73 atlandı / 0 kaldı** (152 seçim dışı; 725 sn, yük altında) |
| 10 | Kapanış ve temizlik | bitti (§14) |

## 0. Sıra notu

Gönderimdeki sıra "hüküm 1 → ön kayıt". GK-AD4'ün `a14` ağaçları diskte yok (`GKAD4/` altında yalnız `ozet/`); hüküm 1 ancak A kolu koşunca sayılabiliyor, kuyruk kalabalık (12:57'de beş paket + ana oturum). Ön kayıt bu yüzden hüküm 1'den önce yazıldı ve commit'lendi; hüküm 1 ön kayıttan sonra yapılan keşif olarak etiketlenir. Kurala dair tasarım soruları ön kayıtta cevaplandı (kod okumasıyla); keşif kuralı değiştirirse bu dosyada ayrıca yazılır.

B / C kolları mutasyon takımından önce kuyruğa girdi (ORTAK §6 "kuyruğa kod, test ve mutasyon bittikten sonra gir"): B / C ayrı bir ürün ağacından (`urun-ee42b02f`) koşar, mutasyon worktree'de; yeni 15 mutant kuyruğa girmeden hemen sonra 15 / 15 öldü, kod değişmedi.

## 1. Kural (kod)

- `karadul/core/yerel_ad_olcumu.py`: yeni `r2_oneri_haritasi(reconstructed_dir)` — c_namer'ın öneri kayıtları, dosya adı → Ghidra adı → kayıt; `onerileri_topla`'nın yineleme kuralı; R1 dosyası okunmaz; yalnız okur. Var olan işlevler değişmedi.
- `karadul/reconstruction/engineering/semantic_namer.py`:
  - `rename`: `a14`'te haritayı ve işlev → dosya adı eşlemesini (`func_stem`) kurar; öbür kipte boş; her koşuda köken sıfırlanır.
  - `_propagate_from_callers`, katman 3: koddaki ad koşulu aynen; yoksa (`elif`) argüman bildirilmiş ve Ghidra / jenerik adlıysa `_kaynak_onerisi` (dosya adı + Ghidra adı; kaydın adı koddaki adın süzgecinden geçer). Güven 0,675, ilk görülen. Gerekçe eki ` (R2 suggestion '<ad>', channel <kanal>)`. Kazanan bu seçenekse köken `_r1k_koken`'e.
  - `_yerel_ad_kapisi`: R1 öneri kaydına `kaynak_oneri` alanı (gerekçe eşleşirse).
- Kapalı kipte harita boş: `elif` hiç ateşlemez, gerekçe eki boş; davranış ve çıktı aynı (sınama: `test_rename_kapali_oneri_dosyasi_okunmaz_cikti_ayni`, alan yokken `test_rename_alan_yokken_yedek_ontanim_kapali`).
- Bayatlayan eski sınama: yok (GK-AD4, P05, P05b, P05c, `semantic_naming` adımı: 151 / 151 değişmeden yeşil). GK-AD4 mutant tanımlarında bayatlayan `find` yok (`find`'ler dosyada aynen; takım yeniden koşulacak).

## 2. Mutasyon (13:06–13:17; worktree'de sıralı, ürün koşuları ayrı ağaçtan)

- **Yeni:** `scripts/measurement/mutation_specs_r1k.json`, 15 mutant (kapalı kipte harita kurulur; öneri kolu hiç ateşlemez; bildirim şartı yok; ilk görülen kuralı bozulur; dosya adı yerine işlev adıyla arama; rename işlev → dosya adı eşlemesini vermez; Ghidra biçimi süzgeci yok; uzunluk süzgeci yok; köken alanı yazılmaz; köken gerekçe eşlemesi yok; köken kazanmayan seçenekte de yazılır; gerekçe eki yok; köken sıfırlanmaz; yardımcıda ilk yineleme kazanır; yardımcıda son kayıt kazanır). **15 / 15 öldü**, ilk koşuda (iki mutant için önce sınama eklendi: `060b359e`; ölçüm sırasında değil, tanım yazılırken). Günlük `R1K/ozet/mutasyon_r1k.log`.
- **Eski tanımlar (dokunulan iki dosyaya bakanlar, `--id` ile):** `gk_ad4` 19, `p05` 18, `p05b` 24, `p05c` 16 → **77 / 77 öldü**, 0 hata (`R1K/ozet/eski_mutasyon/`). GK-AD4 takımının tamamı (c_namer ve belge bloğu dahil) ayrıca: **28 / 28**.
- **`p05c_k3_bitisik_isaretci_yok`:** `replace` `find` ile aynı uzunluktaydı (37 / 37); `\s+` → `\s\s*` (aynı anlam, 39 karakter); yeniden koşuda öldü (`c959b665`).
- Her koşudan sonra `git status`: izlenen dosyada değişiklik yok.

## 3. Tam takım (13:17–13:29)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, worktree `21ef8b42` (ürün kodu ve sınamalar `060b359e`'den beri aynı): **13 878 geçti / 73 atlandı / 0 kaldı**, 152 seçim dışı, 725 sn; `uptime` başta 7,52 / 9,50 / 9,47, sonda 6,07 / 7,19 / 8,08 (yük altında; süre kabulü yok). Beklenen: T-2 kapanışı (bugünkü main) 13 851 / 73 / 0 + R1-K'nın 27 sınaması = 13 878. Günlük `R1K/ozet/tam_takim.log`. Yamasız (config yaması yok).

## 4. Ghidra'sız yeniden oynatma (13:28–13:35; ön kayıttan sonra)

`R1K/ozet/oynat_r1.py` + `oynat.sh`: R1'i (`semantic_namer.rename`) hazır çalışma alanının girdisiyle (`struct_recovered`, `ghidra_functions.json`, `ghidra_call_graph.json`; algoritma ve imza eşleşmeleri verilmez, çıktı ürününkiyle aynı değildir) eski (`urun-6e0d919d`) ve yeni (`urun-ee42b02f`) kodla oynatır; yazma yalnız koşu kökünde (c_namer öneri dizinleri bağla gösterilir).

- **Bayrak kapalı, K'nın girdisi, S8 8 / 8:** R1 çıktı kodu (`semantic_named`), `param_naming_map.json` ve köken bölümü eski ↔ yeni **eşit**; R1 öneri dosyası iki kolda da yok. (Hüküm 4'ün R1 düzeyindeki gösterimi; ürün düzeyi C kolunda.)
- **`a14`, A'nın girdisi (`cat`, `tree`):** kod eşit; `param_naming_map.json` yalnız kapı sayaçlarında farklı (`gate.rejected` / `unnamed`: tip sezgisinin adsız kalan parametresi azalıyor, çünkü yayılım artık o parametrelere öneri veriyor; `functions` eşit); R1 öneri dosyasında `kaynak_oneri`'li yayılım kaydı `cat` 11, `tree` 31 (eski kodda 0).
- İlk denemede oynatma betiği büyük ikilide (süreç havuzu, spawn) `__main__` korumasızdı ve sqlite3'te takıldı; durduruldu, betik düzeltildi, yeniden koşuldu (ürün kodu değil).

## 5. Ara durum (13:37)

- S8 kuyruğu yavaş (kuyrukta 13–14 bilet; başka paketlerin işleri 3–5 dk). Bitenler: A `cat`, `tree`, `tmux`; B `cat`; C `cat`. Tahmini bitiş ~14:45–15:00.
- B `cat` (küçük sınamanın ilk ikilisi): çıkış 0; KOD A ile eşit (`out/` 134 dosya bayt eşit, 6 dosya yalnız `@oneri` satırı, 4 rapor yalnız yol / zaman); `kaynak_oneri`'li yayılım kaydı 11 (A'da yayılım 1); `isci_koku` `urun-ee42b02f`.
- C `cat`: K ile `out/` 140 dosya bayt eşit, raporlar yalnız yol / zaman / satır sırası; ad kayıtları bayt eşit (köken yalnız yol).
- Keşif (ara; `cat`, `tree`, Debian tmux): K'da doğru olup A'da kaybolan (yok ya da yanlış) yayılım adı 11; hepsinin K gerekçesi "çağıranın değişkeni"; 11'in 11'inde A'da argüman Ghidra adlı ve çağıranın R2 önerisi var; 9'unda önerinin adı K'nın (doğru) adıyla aynı, 2'sinde farklı (ikisinde de K'nın adı çakışma ekli: `<ad>_2`; öneri eksiz ad).

## 6. Küçük sınama (R11; B kolu `cat`, `tree`, htop; 13:19–13:54)

- Çıkış 3 / 3 sıfır; `isci_koku` `urun-ee42b02f`.
- `kaynak_oneri`'li yayılım kaydı: `cat` 11, `tree` 31, htop 317 (A'da yayılım kaydı `cat` 1, `tree` 8).
- KOD metni A ↔ B (`cat`, `tree`): `.c` / `.h` içerik farkı 0; `out/`'ta yalnız `@oneri` satırı farklı dosya 6 + 26, rapor / derleme komutları yalnız yol / zaman. htop'un A kolu henüz koşmadı (S8 kıyasında).
- `cat` + `tree` ölçümü (`r1k_olc olc`): K'daki 24 doğru adın öneride kalanı A 22 → **B 24**; yayılım bağı K 19, A 9, B 50; A → B geçişi (gevşek, öneri kolu) `yok → doğru` 1, `yanlış → doğru` 3, `doğru → yanlış` 1, `yok → yanlış` 11.
- **Hüküm: tuttu** (çıkış 0, kayıt > 0, kod eşit). Büyük ölçüm sürüyor (kollar zaten kuyruktaydı).

## 7. Hüküm 1 — keşif (A kolu, Debian 7; 14:22; ön kayıttan sonra)

`r1k_olc.py kesif --k ANA/s8_taban_6e0d919d --a R1K/s8_A` (çıktı `R1K/ozet/kesif/`; ad içeren ayrıntı yalnız orada).

- **A kolu GK-AD4'ü birebir yeniden üretti:** K'daki 596 doğru adın (DIE, gevşek) öneride kalanı 538; `doğru → yok` 50, `doğru → yanlış` 8; yayılım bağı 798 → 283 (GK-AD4 §3 ile aynı sayılar; `urun-6e0d919d` + T-2'siz kod).
- **K'da doğru adı yayılımdan gelen DIE'ler:** 59; A'da doğru kalan 1, kaybolan **58** (`yok` 50, `yanlış` 8). İkili başına: zstd 29, htop 14, tmux 9, sqlite3 4, tree 2.
- **K'daki gerekçe:** 57'si "çağıranın değişkeni" (katman 3), 1'i iki adımlı.
- **A'da çağıranın argümanı:** 57'nin 57'sinde argüman düz, çağıranda bildirilmiş ve **Ghidra adlı** (29 `param_N`, 29 yerel `xVarN` / `local_…`; çağrı yeri sayısı 1: 48, 2: 7, 3: 2).
- **R2 öneri kaydı:** 57'nin 57'sinde o Ghidra adına **tam bir** öneri var (çağıranın dosya adıyla; yinelemeli birleşik kayıt). Kaydın uzlaşma sınıfı: `tek` 45, `ayni_ad` 6, `celiski` 6. Önerinin adı K'nın (doğru) yayılım adıyla aynı: 33; farklı: 24 — **24'ünün hepsinde fark yalnız K'nın çakışma eki** (`<ad>_2`: K'da ad callee'de çakıştığı için ek almış; öneri eksiz kök ad). Yani 57'nin kaynağı öneride hazır.
- **İki adımlı kayıp (1):** K'da kaynak R1'in o koşuda verdiği ad; A'da çağıranın aynı argümanına R1 önerisi yok.
- **İki adımlı kolun `a14`'te okuduğu:** `known_names` = R1'in bu koşudaki bütün kararları (öneriye inenler dahil; GK-AD4'ten beri `all_names` öneri adlarını sonuna kadar taşır). A'nın köken kaydında yayılım gerekçeleri (hepsi `yazim: oneri`): çağıranın değişkeni 218 (koddaki ad: R2 dışı kanalların yazdığı adlar), iki adımlı 65 (kaynak R1'in kendi önerisi). K'da: çağıranın değişkeni 781, iki adımlı 17.
- **Sonuç:** kural (ön kayıt §1–§2) kayıpların 57 / 58'ini hedefliyor; kalan 1 iki adımlı kolun kaynağı (R1-K'nın kapsamı dışı). Ön kayıttaki kural değişmedi.

## 8. Hüküm 3 — S8 ürün koşusu, Debian 7 (A ↔ B; 14:35)

Kollar: K `ANA/s8_taban_6e0d919d`; A `R1K/s8_A` (`a14`, `urun-6e0d919d`); B `R1K/s8_B` (`a14` + R1-K, `urun-ee42b02f`, `isci_koku` künyede). Betik `r1k_olc.py olc` (Y4 ve bağlar `yerel_ad_esigi_olc.py` → `ad_bagi_olc.py`; gevşek = `match_lenient`, tam = `harf_tam`); çıktı `R1K/ozet/olcum/olcum.json`.

| Nicelik (Debian 7) | K | A (`a14`) | B (`a14` + R1-K) |
|---|---|---|---|
| **Y4: K'nın 596 doğru adı (DIE, gevşek) öneride** | 596 (kodda) | 538 | **596** |
| Y4 belge bloğunda (sınır 24) | – | 536 | 594 (2'si sınırla kesildi) |
| Y4 tam ölçüt (K'nın 230'u) öneride | 230 | 219 | **230** |
| Yayılım bağı (`R1:call_graph_propagation`, öneri kolu) | 798 (kodda) | 283 | **2 751** |
| … bunlardan `kaynak_oneri`'li | – | 0 | 2 578 |
| R1 `type_heuristic` / `call_context` bağı (öneri) | 69 / 4 | 2 415 / 612 | 1 599 / 414 |
| Öneri toplamı (R2 + R1) / belge bloğu satırı | – | 28 228 / 25 733 | 29 682 / 27 048 |
| Çelişkili (`rakip_ad`'lı) öneri kaydı | – | 9 135 | 9 135 |
| Aynı değişkende aynı (Ghidra adı, ad) çifti iki kanaldan | – | 635 | 947 |

İkili başına Y4 (A → B): cat 13 → 13, sort 28 → 28, tree 9 → 11, sqlite3 54 → 58, htop 38 → 52, tmux 136 → 145, zstd 260 → 289 (her ikilide K'nınkine eşit; `doğru → yok` ve `doğru → yanlış` B'de 0).

**İsabet (DIE'ye eşlenen bağ; gevşek / tam):**

| Küme | n (eşlenen) | gevşek doğru | tam doğru |
|---|---|---|---|
| K'nın yayılımı | 577 | 59 (%10,2) | 11 (%1,9) |
| A'nın yayılımı | 213 | 21 (%9,9) | 16 (%7,5) |
| B'nin yayılımı | 2 177 | 167 (%7,7) | 48 (%2,2) |
| B'de yeni (A'da olmayan bağ) | 1 964 | 150 (%7,6) | 40 (%2,0) |
| B'de adı değişen | 85 | 6 | 0 |
| `kaynak_oneri`'li | 2 040 | 156 (%7,6) | 41 (%2,0) |
| … kaynak kaydı çelişkisiz (`tek` / `ayni_ad`) | 1 312 | 137 (%10,4) | 29 (%2,2) |
| … kaynak kaydı çelişkili (`celiski`) | 728 | 19 (%2,6) | 12 (%1,6) |
| … callee'de aynı değişkene R2 önerisi yok | 526 | 57 (%10,8) | 11 |
| … R2 önerisi var, ad aynı | 409 | 58 (%14,2) | 20 |
| … R2 önerisi var, ad farklı | 1 105 | 41 (%3,7) | 10 |

**A → B geçişi (öneri kolu, DIE başına):** gevşek `yok → doğru` 50, `yanlış → doğru` 30, `doğru → yanlış` 15, `doğru → yok` 0, `yok → yanlış` 410; tam `yok → doğru` 10, `yanlış → doğru` 10, `doğru → yanlış` 11, `yok → yanlış` 450.

**Çelişkili kaynak:** `kaynak_oneri.sinif = celiski` 886 / 2 578 (%34,4); isabeti çelişkisiz kaynaklının dörtte biri (%2,6 ↔ %10,4).

**Gözlem (ön kayıtta öngörülmedi):** yayılım K'nın üç katından fazla ateşliyor. Nedeni: K'da R1 yalnız adı koddaki hâliyle hâlâ Ghidra / jenerik olan parametreye bakıyordu (R2'nin adlandırdığı parametreyi atlıyordu); `a14`'te kodda bütün parametreler Ghidra adında, R1 hepsine bakıyor. Yeni kayıtların 1 853 / 2 578'i (%72) callee'de R2'nin de öneri verdiği bir değişkende; bunların 1 339'unda ad farklı ve isabet %3,7. Bu, belge bloğunda aynı değişkene iki farklı öneri demek (R1 kaydı `rakip_ad` taşımadığı için "çelişkili" işareti basılmaz).

## 9. KOD metni A ↔ B (S8 8 / 8) ve ad hattı kapısı (hüküm 3 ve 5)

`r1k_olc.py kod` (çıktı `R1K/ozet/kod/`): `out/` dosya dosya; `@oneri` satırları (ve yalnız onları taşıyan boş blok) çıkarılınca eşit olan "yalnız öneri satırı"; raporlar yol / zaman / süre / satır sırası maskeli.

| | dosya | bayt eşit | yalnız `@oneri` satırı | yalnız yol / zaman / sıra | içerik farklı |
|---|---|---|---|---|---|
| Debian 7 | 4 813 | 3 284 | 1 499 | 20 | 10 |
| mac/tmux | 2 639 | 1 631 | 1 004 | 4 | 0 |

- **İçerik farklı 10:** 8'i rapor (`report.json` / `report.html`; süre ve yol dışında tek fark `bsim_shadow_functions` / `bsim_shadow_total` sayaçları: ORTAK §5'teki koşu sırasına bağlı BSim önbelleği), 2'si zstd'nin bilinen gürültüsü: `analysis/algorithms.md` (`@algorithm` adayının sırası: xxHash32 ↔ xxHash64) ve bir `.c` dosyasında geçici değişken numarası (`iVar11` ↔ `iVar12` yer değiştiriyor; Ghidra çıktısında iki kolda aynı, sonraki adımda değişiyor; c_namer'ın öneri kaydı da bu yüzden o işlevde farklı). R1-K'nın değiştirdiği bir `.c` / `.h` satırı yok → **KOD metni farkı 0 (8 / 8)**.
- Ad kayıtları A ↔ B: `naming_map.json` (src, src_iter1) 8 / 8 bayt eşit; `param_naming_map.json` yalnız `gate` sayaçlarında farklı (`functions` eşit: R1 koda ad yazmıyor); R2 öneri dosyası 7 / 8 bayt eşit (zstd: yukarıdaki geçici değişken numarası); R1 öneri dosyası farklı (paketin işi).
- **Ad hattı kapısı (`ad_bagi_olc.py`; `R1K/ozet/kapi/`):** `islev_adi` A → B **0**; K → B 1 = K → A 1 (mac/tmux; GK-AD4 §4'teki aynı imza kimlik kaydı, `kazanildi`). `yapisal` A → B: bütün sınıflar 0 (iki kolda da koda yazılan yerel ad yok); K → B `dustu` 38 632 = K → A. `dogruluk` K / A / B (Debian 7): A ve B'de koda yazılan yargılanacak bağ yok; K → A ve K → B geçişleri aynı (gevşek `doğru → yok` 596, `yanlış → yok` 7 414). Kodda yeni kanal ateşlemesi 0. Öneri düzeyindeki ad etkisi §8'de.

## 10. Bayrak kapalı bayt eşitliği C ↔ K (hüküm 4; S8)

C = bayrak kapalı + R1-K (`urun-ee42b02f`), K = `ANA/s8_taban_6e0d919d`.

- **`out/` (`r1k_olc.py kod`):** Debian 7: 4 813 dosyanın 4 783'ü bayt eşit, 21 yalnız yol / zaman, 7 yalnız yol / zaman / satır sırası (`report.html`), 2 içerik farklı — ikisi de zstd'nin bilinen `@algorithm` gürültüsü (`analysis/algorithms.md`; `import_thunks_part2.c`'de `@algorithm zlib inflate` açıklamasının iki aynı adlı saplamadan hangisine düştüğü; GK-AD4 Y1 ve T-2 §8'de aynı fark, iki eski taban arasında da). mac/tmux: 2 639'un 2 635'i bayt eşit, 4 yalnız yol / zaman.
- **Ad kayıtları:** `naming_map.json` (src, src_iter1) ve `param_naming_map.json` 8 / 8 bayt eşit; köken kaydı yalnız yol; öneri dosyaları iki kolda da yok.
- **`scripts/arge/hiz/s8_esitlik.py --once K --sonra C`:** 8 / 8 "fark yok" (Ghidra çıktıları, decompile `.c`, ad haritaları; H3 / H4 8 / 8). `R1K/ozet/esitlik_K_C.md`.
- R1 düzeyinde ayrıca Ghidra'sız oynatma (§4): eski ↔ yeni kod 8 / 8 eşit.
- **Hüküm: 8 / 8 bayt eşit** (bilinen gürültü dışında).

## 11. Derlenebilirlik K4P / K5P (S8; `urun_onsoz_olc.py --hedef urun`, `--is 4`)

| Kol | K4P | K5P |
|---|---|---|
| A (`a14`) | 1 603 / 7 127 | 2 835 / 7 127 |
| B (`a14` + R1-K) | **1 603 / 7 127** | **2 835 / 7 127** |

İkili başına geçen dosya ve hata sayıları A ↔ B birebir aynı (`R1K/derle_A`, `derle_B` → özetler `R1K/ozet/derle/`). A'nın sayısı T-2'nin "`a14` tek başına 1 603" ölçümüyle aynı. `a14` + `tutarli` + R1-K kolu koşulmadı: R1-K kodu değiştirmediği için T-2'nin `a14` + `tutarli` sayısı (K4P 1 962, K5P 2 871) beklenir — **TAHMİN, ölçülmedi**.

## 12. Ön kayıtla kıyas (R1–R11)

| No | Ölçüt | Beklenen | Ölçülen | Hüküm |
|---|---|---|---|---|
| R1 | Y4 öneride / blokta | ≥ 585 / 596; blokta ≥ 575 | **596 / 596**; blokta 594 (A: 538 / 536) | tuttu |
| R2 | Yayılım bağı A → B | 600 – 900 | 283 → **2 751** | **tutmadı** (yön doğru, büyüklük 3 kat: `a14`'te R1 her parametreye bakıyor, §8 gözlem) |
| R3 | Yeni yayılım önerilerinin isabeti | K'nın yayılımının ±4 puanı | gevşek %7,6 ↔ K %10,2 (−2,6; GK-AD2 %6,5'e göre +1,1); tam %2,0 ↔ %1,9 | tuttu |
| R4 | A → B geçişi | kazanç ≥ 40; kayıp ≤ 15 | kazanç 80 (`yok → doğru` 50 + `yanlış → doğru` 30); kayıp 15 (`doğru → yanlış` 15, `doğru → yok` 0) | tuttu (kayıp sınırda) |
| R5 | Çelişkili kaynaklı pay | %15 – %45 | %34,4 (886 / 2 578); isabeti %2,6 | tuttu |
| R6 | KOD metni A ↔ B | fark 0, 8 / 8 | 0, 8 / 8 (yalnız `@oneri` satırları; bilinen zstd / BSim gürültüsü) | tuttu |
| R7 | K4P / K5P A ↔ B | eşit | 1 603 / 2 835 iki kolda | tuttu |
| R8 | Bayrak kapalı C ↔ K | 8 / 8 | 8 / 8 (bilinen zstd `@algorithm` gürültüsü dışında) | tuttu |
| R9 | Ad hattı kapısı | işlev adı A ↔ B 0; K ↔ B'de ek 0; kodda yeni kanal 0 | 0; K ↔ B 1 = K ↔ A 1; 0 | tuttu |
| R10 | Mutasyon | hepsi ölür | yeni 15 / 15; eski 77 / 77; GK-AD4 28 / 28 | tuttu |
| R11 | Küçük sınama | çıkış 0, kayıt > 0, kod eşit | 3 / 3, 11 / 31 / 317, eşit | tuttu |

## 13. Öneri, riskler, kalan

**Öntanım:** `a14`'ün öntanımı bu paketin kararı değil (A-50 madde 3). R1-K yeni ayar getirmedi; davranış `a14` kipinin içinde, kapalı kipte çıktı bayt eşit.

**`a14` + `tutarli` + R1-K açılmaya hazır mı:** iki teknik önkoşul karşılandı — derlenebilirlik (T-2: `tutarli` ile K4P 1 962, düşen 0) ve yayılımın kaynağı (bu paket: K'nın 596 doğru adının 596'sı öneride, tam ölçütte 230 / 230; kodda değişiklik yok). **Açmadan önce kalan (önerim):**

1. **R1'in `a14`'teki hedef kümesi (yeni paket, R1-K2 adayı; ön kayıtla):** K'da R1 yalnız kodda adı hâlâ Ghidra / jenerik olan parametreye bakıyordu; `a14`'te kodda bütün parametreler Ghidra adında, R1 R2'nin de öneri verdiği değişkenlere öneri üretiyor. Bu paketin ölçümünde yayılımın 1 853 / 2 578 kaydı (%72) callee'de R2 önerisi olan değişkende; 1 339'unda ad farklı ve isabet %3,7 (R2 önerisi olmayan değişkende %10,8). GK-AD4'te `type_heuristic` 69 → 2 415, `call_context` 4 → 612 aynı nedenden. Öneri: `a14`'te R1, callee'nin o değişkenine R2 önerisi varsa (K'da "R2 adı koddaysa") hiçbir kanaldan öneri üretmesin; beklenen: belge bloğunda aynı değişkene iki öneri (947 çift) azalır, Y4 değişmez (Y4'ün kaynağı çağıranın R2 önerisi, callee'ninki değil). Ölçülmeden açılmamalı.
2. **Çelişkili kaynak:** çelişkili R2 kaydından yayılan önerinin isabeti %2,6 (çelişkisiz %10,4). "Çelişkili kaynakta yayılma" kaldırılırsa 886 öneri düşer; keşifteki 57 kurtarılabilir adın 6'sı çelişkili kaynaklı → Y4 TAHMİN 590 / 596. Karar ana oturumun (ön kayıt kazananı seçti; bu ölçüm sonradan görüldü, kural değiştirilmedi).
3. Hedef seti ölçümü ve Berke'nin kararı (A-50 madde 3); ölçüm betiklerinin `yazim: oneri` ayrımı (GK-AD4 §1) hâlâ açık.

**Riskler ve sınırlar:**

- Belge bloğu büyür: öneri 28 228 → 29 682, blok satırı 25 733 → 27 048, sınıra (24) takılan işlev 203 → 210. Yayılım önerisi satırı "ölçülen isabet %6,5 (74 / 1 135)" gösterir (GK-AD2'nin K'daki yayılım satırı); bu paketin ölçtüğü yeni önerilerin isabeti %7,6 — satırın sayısı yanıltıcı değil.
- K'nın 24 doğru adı çakışma ekliydi (`<ad>_2`); B'de aynı adlar callee'deki çakışma çözümüyle yine ek alabilir. Gevşek ölçüt bunu doğru sayıyor; tam ölçüt 230 / 230.
- Keşifteki tek iki adımlı kayıp R1-K'nın kapsamı dışıydı; B'de o DIE de doğru (Y4 596 / 596). Hangi bağın doğru adı verdiği ayrıca incelenmedi.
- Bilinen gürültü (bu paketin dışı): zstd'de geçici değişken numarası (`iVar11` ↔ `iVar12`; c_namer'ın öneri kaydı da o işlevde farklı) ve `@algorithm` açıklamasının yeri; raporlarda BSim gölge sayaçları.
- Sıra sapmaları: ön kayıt hüküm 1'den önce (§0); B / C kolları mutasyon takımı bitmeden kuyruğa girdi (ayrı ürün ağacı; mutasyon sonrası kod değişmedi).

**Kalan:** R1-K2 (yukarıda 1); çelişkili kaynak kararı (2); `a14` + `tutarli` + R1-K'nın S8 ve hedef seti koşusu (K4P beklenen 1 962, ölçülmedi).

## 14. Temizlik ve ayak izi (14:46)

- Koşu kökünden silinen ara ürün (`du -sk`, tek denemede): `s8_A` 1 303 816 KB, `s8_B` 1 310 416 KB, `s8_C` 1 272 596 KB, `derle_A` 151 836 KB, `derle_B` 151 960 KB, `oynat` 142 040 KB; toplam ≈ 4,33 GB (`ozet/silinen_boyut_kb.txt`). `diskutil` dolu alan 696,5 → 690,5 GB (makinede başka işler de sürüyor).
- Kalan: `R1K/ozet/` ≈ 26 MB (25 MB'ı ad hattı kapısının bağ dökümleri `kapi/ozet/bag_*.json`; ölçüm özetleri, keşif, künyeler `kunye/s8_{A,B,C}/`, derleme özetleri `derle/`, mutasyon ve tam takım günlükleri, betikler `kos_a14.sh`, `olcum.sh`, `derle.sh`, `oynat.sh`, `oynat_r1.py`, `eski_mutasyon.sh`). `derle/olc_K4P.log` ve `olc_K5P.log` (eksiz adlı) B'ninkilerin kopyası.
- Ürün ağacı `~/karadul_olcum/urun-ee42b02f` (bu dalın `ee42b02f`'si, ayrık worktree, ≈ 73 MB + altı veri bağı) duruyor (ORTAK §6: silinmez).
- Worktree'deki çalışma zamanı bağları (`vendor`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`) izlenmeyen dosya olarak duruyor; commit'lenmedi.
- Arka planda süreç yok (`pgrep` 14:46).

## PAKET BİTTİ
