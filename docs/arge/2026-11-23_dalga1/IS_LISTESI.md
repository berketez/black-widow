# İş listesi (güncel; 2026-12-11, oturum 14)

Açık işlerin TEK listesi. Kapanan iş satırı silinir, sonucu `DURUM.md`'ye ve paketin raporuna yazılır. Gerekçelerin uzun metni (2 Aralık planı ve 3 / 5 Aralık durum blokları) `arsiv/PLAN_KOTU_HABERLER.md`'dedir; orası okunmadan bu liste yeter.

**9 Aralık düzeltmesi:** 7 Aralık'ta bu liste yazılırken 3 Aralık sayımındaki büyük hatlar (MCP, KaradulLM'in `onar` görevi, C dışı diller, ölçek, hız, ölçü, öz kod, çıktı ağacının kalanı, küçük onarımlar) buraya taşınmamıştı; §9'a eklendi. Berke (9 Aralık): önce küçük ve orta işler; büyük kalemler ve Berke'den beklenen kararlar sonra; gece koşusu bir süre daha bekler.

Rapor yerleri: geri kurma ve tip `docs/arge/2026-11-19_mythos/gerikurma/`, kimlik `…/kimlik/`. Karar A-51: yuvalar ad / analiz doğruluğu, kimlik ve geri kurma arasında paylaşılır.

## 1. Ana oturumun işleri (ajan değil)

| İş | Not |
|---|---|
| K2 örneklemleri | T-1'in `undefined *` listesi (`T1/ozet/olcum/isaretci_T0_s8_liste.json`; aritmetikli 35); S-1'in dönüşü değişen işlevleri (`void` → değer; 16 bayt) |
| BLR'nin kalanları (BLR main'de, 11 Aralık: algoritma sırası / etiket yeri onarıldı, zstd 9 → 0, sqlite3 7 → 0 farklı dosya; kararsız sınama 272 / 700 → 0 / 300; Ghidra geçici değişken numarası ürün dışı) | (1) `pipeline_result.json` / `report.md`'de `stages/reconstruct/stats` ve `artifacts` anahtar sırası koşudan koşuya değişiyor (`karadul/pipeline/runner.py`: paralel adımlar `as_completed`, `ctx.stats`'a eşzamanlı yazım; değerler aynı) → kararlı sıralama; (2) yeni S8 tabanı (BLR'den sonra zstd / sqlite3'te algoritma dosyaları `s8_taban_0b27481e`'den farklı: beklenen); (3) bayt eşitlik kabullerinde `s8_esitlik.py --gecici-ad-ayri` |
| Tam takımda sayı farkı | 5 Aralık: beklenen 13 597, ölçülen 13 595; bakılmadı. 11 Aralık: bağsız worktree'de toplanan sınama sayısı main'dekinden 36 az (F1, BLR; TAHMİN: veri bağına dayalı parametreli sınamalar); bakılmadı |
| `tip_esleme = genislik` / `genislik_isaret` öntanımı | 9 Aralık: birleşik ağaçta S8 ölçüldü (K4P / K5P aynı, ad hattı farkı 0); kalan 119'luk sette geriye gitme yok ölçümü (iki kol ≈ 3,5 saat Ghidra; Berke'ye soruldu) |

## 2. Geri kurma (ana amaç; iki yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| S-2d'nin kalanları (S2d main'de, 9 Aralık: `acik_donus` = A5 + Q', `donusum` 3 109, `onsoz` 2 039, A5'e göre düşen 0) | (1) zstd'nin P-b2 sınıfı (3 dosya; 0 / 1 argümanlı çağıranın büyümesi; kural adayı yok); (2) ad hattı: ADK main'de (9 Aralık; doğru → yanlış gevşek 17 → 4, tam 3 → 1); kalan tam 1 daraltılan işlevin yereli (kapı yalnız parametre dallarında), doğru → yok +3, raporda olup daraltılmayan 43 işlevde R1 bağı 29 → 0 (`semantic_namer`'da `undefined1 [16]` imzası; tahmin); birleşik ağaçta yeniden ölçüldü (9 Aralık: aynı, 4 / 1); (3) hüküm 5'in S8 ölçümü: A6q + P-a + E (küçük kolda tip isabeti 10 → 28 / 33, `onsoz`'da 2 dosya `-Wint-conversion`); (4) D için geçiş 3 (daraltılanların çağıranları yeniden decompile; tmux `00121ba0`); (5) K2 örneklemi (ana oturum; listeler `S2d/ozet/k2_*`) | — | Opus |
| GK-E5b'nin kalanları | (c-i) ve b-1 anahtarlarının öntanım kararı (N1 0, elle 13 / 13 temiz); b-2'nin V2 / V3 varsayımlarının ölçümü; K2 kör noktaları: `window_pane_add_ref` (GK-E3'ün iki taraf tuzak kuralı gerçek farkı örtüyor), `void` dönüşte tesadüfen eşit x0, kanal d, b-3, sqlite3 / redis N1 | GK-E5b main'de (7 Aralık), anahtarlar kapalı | Opus |
| K-E'nin kalanları (KE2 + KE3 main'de, 9 Aralık; `geri_kurma_kismi` öntanım `kapali`; `acik2`: `donusum` 2 877) | (a) geçişli dosyaların ilk hatası artık `cagri_tip` (111), `deger_tip_uyusmazligi` (88), bildirimsiz NEON işleçleri; (b) q0'da dönen dizi işlevleri için vektör tipi (önce K-E'nin kayan noktalı sağ yanı bit kopyası olmalı); (c) kalan 81 dizi atamasında `*(T (*)[16])(…) = …` biçimi; (d) K2 örneklemi 8 (çeviri içerip derlenen işlevin hepsi); (e) **paket adayı: yapı bölünmesi** (Ghidra tek yığın yapısını ayrı yerellere bölüyor) | bayrak açılması (a)–(d)'ye bağlı | Opus |
| A-3 | GK-VT3 / GK-C3 kurallarının adımda görünmesi + imza işleme açık kolda ürün = ölçüm kolu | merdivenin 3 918 basamağı bugün yalnız ölçüm kolunda | Opus |
| D-2 = GK-E6 | İşlevden ayrılmış parçanın yerleştirilmesi (zstd tanıklarının %58'i `hükümsüz`) | — | Mythos |
| D-4 = GK-E4b | K2 tam ölçümü: program başına ≥ 299 hükümlü tanık | üçüncü program sorusu açık (redis tek başına yetmiyor) | ana oturum |
| E-4 | `bool` dönüş, çağıran-kaydeden yazmaç, ifade sırası | tasarım | Mythos |
| F hattı | Derlenmeyen dosyaların ilk hata sınıfları. **F-1 ilk dilim main'de (F1, 11 Aralık: `geri_kurma_cagri`; `fazla` K5P 2 870 → 3 069, `fazla_tablo` 3 037, düşen 0; tasarım `gerikurma/F-1_TASARIM.md`).** F-1'in kalanı: S-D (az argüman, eksik yazmaç çağıranın kendi parametresi; makine kanıtıyla parametre adı; TAHMİN 150 – 300 dosya), S-C (çağrılan fazla yazmacı tüketiyor, Ghidra tanımı kısa: 1 338 çağrı yeri; tanıma parametre ekleme), P8 riski (atılan ifade son kullanımsa bellek okuması kayar: zstd `FUN_001d9480`); S-E (değer çağıranda hesaplanıyor) imza işleme hattının, S-F (değişken argümanlı) GK-VA2'nin işi. Sınıfın bugünkü boyu: ilk hatası `cagri_tip` 2 270 dosya, yalnız arite kalan 1 580. F-2 kalan "çelişki" (308 ad) ve `imza_bilinmiyor`, F-3 değer tipi uyuşmazlığı (önce sayım), F-4 `thunk_FUN_…` taslak bildirimi, F-6 yapı kurtarma ↔ `types.h`; saplamada kalan 1 267 işlevin gerçek tanımı | sınıf sayımı `arsiv/PLAN_KOTU_HABERLER.md` §F; sıra F-1 S-D → F-4 → F-2 → F-3 / F-6 (F-5 = GK-G1 kapandı; NAN / ABS / INFINITY: NANABS main'de) | Opus |
| E-1'in devamı: GK-VA2 | Değişken argümanlı işlevler: tanıma, imza, çağrı yerinde argüman (GK-DÖ1'in 13 farkının 8'i); Ghidra'nın "Variadic Function Signature Override" çözümleyicisi üründe çalışmıyor; önsöz `...`'ı taşımıyor (debian/tmux'ta 10 dosya) | GK-VA1 (envanter) main'de; 9 Aralık'ta listeye eklendi | Opus |
| GK-EÖ1'in kalanı (EOE1 main'de, 9 Aralık: bayrak `elf_ice_veri_adi`, `c_adi`'de 8 604 → 0 geçiş, bağlama sınıfı 13 / 77 → 0) | Öntanım kararı (119 + Berke); açılırsa GK-E5'in geçici D-1(b) dalı kaldırılır; `_` + içe aktarılan işlev 7 geçiş (`_fileno`, `_kill`) kapsam dışı | — | Opus, küçük |
| G hattı | ELF'te bağlama denemesi; 64 MiB veri eşiği; `-dead_strip` son bağlamada | `ld.lld` kurulumu Berke'de | Opus |
| R1-K2'nin kalanları (R1K2 main'de, 9 Aralık) | Belge bloğundaki yayılım satırının isabet değeri (%6,5) `a14` + R1-K2 ölçümüyle (%13,0) yenilenmeli; öneri bloğu boyunun dosya bölme sınırını kaydırması (bayt eşitlik kıyasları); ölçüm betiklerinin `yazim: oneri` ayrımı (GK-AD4 §1) doğrulanmadı | `a14` için teknik önkoşul kalmadı; kalan hedef seti + Berke (§6) | Opus, küçük |

## 3. Ad / analiz doğruluğu (bir yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| T-2'nin adayları (T2B main'de, 9 Aralık: `tutarli2`, `a14`'te bildirimde kalan tip 23 → 57, K4P aynı) | (B) tipi koruyup tutarsız kullanıma dönüşüm (`donusum.py`; GK-DÖ1 kuralıyla); hakemin tutarlı bulduğu 95 değişiklik için çağrılanın dönüş tipini gövdeden çıkaran kural; `eski` kipte 1 bayt adımlı olmayan işaretçide `v + k` (K2 sorusu); `tutarli2`'nin bayrak açık K2'si (öykünmeyle) | `tip_kapisi` öntanımı `eski`; `a14` açılırsa `tutarli2` | Opus |
| T-3'ün kalanları (T3b main'de, 9 Aralık: bilinmeyen kip hatası, `undefined` boyu 1, yeni değer `genislik_isaret`) | (1) **`genislik` / `genislik_isaret` öntanımı**: 119'luk sette geriye gitme yok ölçümü (tek koşuda `genislik_isaret` ile; Berke'ye soruldu); (2) `undefined8` bağlama göre kuralı S8'de hiç ateşlemiyor (7 308 bildirimin 0'ı taban): işaretçi kanıtı çağrılanın imzasında, ayrı tasarım | S8'de ölçüldü (K4P / K5P aynı, K2 kötüleşen 0) | ana oturum |
| B2I2'nin kalanları (B2I2 main'de, 11 Aralık: `semantic_namer` ve `c_comment_generator` yamaları kodda, `govde` değeri, `yorum_penceresi_yorumsuz`; açık kolda doğru → yanlış 0, doğru → yok 59, yanlış → yok 413, K4P düşen 0) | (1) **ikinci yinelemede gövde yok**: `src_iter1`'in 492 dosyasında gövde ayırıcısı gerçek tanım bulmuyor (imza yeni adı taşıyor, ad listesi Ghidra adları) → gövdeye bakan R2 stratejileri ikinci yinelemede çalışmıyor; öneri: tanımı dosya başlığındaki `// Address:` ile Ghidra adına eşlemek (ad haritasını değiştirir: ön kayıt, S8, 119); (2) öntanım kararları: `govde` aç, `i3` aç, `b2a` + `b2b` aday (bedel doğru → yok 59 / 472), `yorum_penceresi_yorumsuz` aç, `i1` açılmasın; hedef seti ölçümü yok | Berke (A-50) | Opus |
| B-4 | Ad kayıtlarının depolama kimliğiyle anahtarlanması (yargılanamayan bağ payı %67–68) | tasarım | Mythos |
| C-2, C-3 | İmza işleme: K ↔ EV ad ölçümünün yenilenmesi; büyük ikilide süre ve bellek | C-4'ün (öntanım) önkoşulları | ana oturum / Opus |
| H hattı (kripto) | KR-3 tablo veride, bağımsız küme ölçümü, KR-4 yapıyla tanıma | kapsama %15 | Opus / Mythos |

## 4. Kimlik (bir yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| PK-6c'nin kalanları (PK6c main'de, 11 Aralık: platform farklı havuz 0,937, zayıf yön alt 0,924, eşik üstü 4 / 7; A-14 program koşulu sağlandı) | (1) **derleyici ailesi satırları**: kesinliği düşüren platform değil GCC ↔ clang (aynı sürümde 0,993 ↔ 0,954); ürün aileyi ikiliden okuyamıyor → okuma yolu (ör. kod kalıbı) ya da "aynı aile / farklı aile" satırlarının ayrı ölçümü; (2) kanal yaması: platform ilişkisini ayıran güven satırı seçimi + `yamalar/PK6c__naming_labels.py.patch` (aynı platform satırları; bugün okunmuyor); `basvuru_esli:*` (0,996) platform farklı clang başvuruda ≈ 4 puan fazla yazıyor; (3) platform farklı satır önerisi (`tutucu_v2`, 7 program): dizgi 2 115 / 2 206 = 0,950, yayılım 4 495 / 4 789 = 0,931; (4) LTO: GCC −2,7, clang −8,7 puan, kapsam −6 / −18; ürünün LTO'yu tanıması yok; (5) sürüm okunamayan programlar (sqlite3, redis-cli, Homebrew tmux) | PK-6c main'de; bayrak önerisi: kapalı kalsın | Opus |
| PK-9b'nin kalanları (PK9b main'de, 9 Aralık: bayt girdisinde 48 → 444 / 0 yanlış; ürün girdisinde 12 → 116) | Kurallar ölçülen dört programın dizgilerine bakarak yazıldı: örneklem dışı ölçüm (hedef seti) gerekli; Y-G (`GNU <ad>`) yalnız coreutils'te sınandı; K0 `c_dizgileri` öntanımını değiştirdi: PK-6b'nin `merdiven_olc.py` ve ÖZ KOD'un `ek_kurali.py` sayıları yeniden koşulursa değişir; Homebrew tmux / redis-cli `belirsiz` sınıfı | PK-4 bayrağının önkoşullarından | Opus, küçük |
| Eski `BinaryDiffer` yolu: Mach-O ← Mach-O üçüncü program (PK4d main'de, 9 Aralık) | `bindiff_yon_kapisi` (öntanım `kapali`) için Mach-O ← Mach-O yönünün üçüncü bağımsız programı (`kimlik_v1` kaynaklarından indirmesiz clang ↔ GCC Mac derlemesi); fat Mach-O başvuru `bilinmiyor` okunuyor (kapıya girmiyor); ELF ← ELF yönü ölçülmedi; c_comment_generator'da öneri satırı gösterimi | açık kip kararı Berke'de (§6) | Opus, küçük |
| PK-4b kök yaması | `cikti_agaci.karar_kaydi` (yama `yamalar/PK4b__cikti_agaci.py.patch`); iki ÇA sınamasını kırıyor | ÇA hattıyla birlikte | Opus |
| PK-7, PK-8, PK-10 | tanıklı alt kanal; koddan alınan adresler; başvuru çalışma alanı | `kimlik/PLAN.md` | Opus |
| PK-5'in kalanları (PK5 main'de, 9 Aralık: `dwarf_ayrik` kanalı, bayrak açık kapsam %2,3 → %99,5, 1 yanlış) | Öntanım kararı ("dizin verildiyse aç" önerisi; Berke); B3 birleştiricide aynı derlemenin adı c_namer tahmininin önüne geçmeli; B1 `DwarfExtractor` dwz ortak dosyası; B2 süre sınırı akış kipinde; B4 kanal sayaçları yineleme başına birikiyor; ad çakışma eki `_2` (tree) | — | Opus, küçük |


## 5. Küçük altyapı

| İş | Not |
|---|---|
| 2 Aralık planının küçük bulguları (9 Aralık'ta listeye eklendi; 11 Aralık: OP-1 penceresi B2I2'de bayrak arkasında, `algorithms.md` satır sırası BLR'de onarıldı) | GK-MÖ1'in Mac ad dönüşümü işlev ile veriyi ayırmıyor (bugün etkisiz); GK-VT3'ün düşürdüğü 3 dosya (Ghidra'nın dönüş tipi tamsayı; F-3 ile). Kaynak `arsiv/PLAN_KOTU_HABERLER.md` "Ayrıca" |
| ALT'ın önerileri (9 Aralık) | node betikleri için paket kökü ayarı (ürün; bağsız worktree'de 48 node sınaması atlanıyor); CI'a isteğe bağlı `-m network` adımı; KR-1 gerçek koşusunun önek düzeltmesiyle yenilenmesi |

## 6. Öntanım kararları (hiçbiri hazır değil)

| Bayrak | Öntanım | Açılması neye bağlı |
|---|---|---|
| K2'nin "sınandı" damgası (D-5; A-47'nin kaldırılması) | kapalı | D-4 (GK-E4b) tutarsa; Berke |
| `analysis.geri_kurma` | `kapali` (`onsoz` 1 945, `donusum` 2 869 dosya) | A-3, süre ölçümü, 119'luk sette geriye gitme yok; Berke |
| `analysis.geri_kurma_veri` | `kapali` | 64 MiB eşiği, ELF bağlama |
| `analysis.geri_kurma_isaret` | `kapali` | `geri_kurma` öntanımıyla birlikte (A-4); izin doğrusal olması ve ikili boy sınırı (V-İ riskleri) |
| `analysis.stack_chk_imzasi` | `kapali`; `acik_donus` (A5 + Q': `donusum` 3 109) AÇILAMAZ | S-2d'nin kalanları (§2): P-b2 sınıfı, ad hattı (ADK), hüküm 5, K2 örneklemi |
| `analysis.imza_isleme` | `kapali` | C-2, C-3; yanlış ad 7 415 → 9 860 sorunu |
| `binary_reconstruction.tip_kapisi` | `eski`; `tutarli`, `tutarli2` (9 Aralık) | `tutarli` (T-2: `a14` + `tutarli` K4P 1 962, düşen 0) ve `tutarli2` (T-2b: bildirimde 23 → 57, K4P aynı); `a14` ile birlikte açılır |
| `binary_reconstruction.tip_esleme` | `eski`; `genislik`, `genislik_isaret` (9 Aralık) | Birleşik ağaçta S8: `genislik` K4P / K5P aynı, ad hattı farkı 0; `genislik_isaret` K2'de 10 işlev iyileşir, kötüleşen 0. Kalan: 119'luk sette geriye gitme yok ölçümü (uzun Ghidra koşusu; Berke'ye soruldu) |
| `yerel_ad_esigi` | `kapali`; `a14` | **9 Aralık: R1-K2 main'de**: `a14` + `tutarli` kolunda yayılım 2 751 → 583, isabet %7,7 → %13,0, Y4 590 / 596, K4P 1 962; teknik önkoşul kalmadı. Kalan: hedef seti ölçümü ve Berke'nin kararı (A-50 madde 3) |
| Üst veri okuyucuları: `binary_reconstruction.enable_{go,objc,swift}_metadata_recovery`, `enable_rtti_recovery`, `enable_objc_metadata_naming`, `enable_macho_entry_main`, `enable_go_metadata_integrity` (7 bayrak; 9 Aralık'ta listeye eklendi) | hepsi `False` | açılış ölçümü (A-14; P-ÜV9 kalem 3; §9 Üst veri). BA-1'in Ollama kabul koşusundaki 10 626 üst veri adının hangi yoldan geldiği ayrıca doğrulanacak |
| `analysis.geri_kurma_kismi` (K-E, K-E3; 9 Aralık) | `kapali`; `acik`, `acik2` | `acik2`: `donusum` 2 869 → 2 877 (düşen 0), K2 8 işlevde çeviriye bağlı `fark_var` 0; açılırsa `acik2`; kalan engeller §2 K-E'nin kalanları |
| `analysis.geri_kurma_cagri` (F-1; 11 Aralık) | `kapali`; `fazla_tablo`, `fazla` | `fazla_tablo` (belgeli imza): K5P 2 870 → 3 037, düşen 0; `fazla` (+ makine kanıtı): 3 069. K2'de 62 işlevde 1 `fark_var` (P8: atılan argüman gerçek dönüş değeri). Ajan önerisi: `fazla_tablo` `geri_kurma = donusum` ile birlikte açılabilir; `stack_chk_imzasi` açılırsa kazanç oraya geçer (toplanmaz); `fazla` için hedef seti. Berke |
| `binary_reconstruction.bindiff_yon_kapisi` (PK-4d; 9 Aralık) | `kapali` | `acik`: A-14'ü sağlamayan yönde eski `BinaryDiffer` yolunun adı kanıt satırına (ELF ← Mach-O 113 / 119, alt 0,894; Mach-O ← Mach-O 337 / 344, 2 program). Bedeli beş hedefte 450 doğru / 13 yanlış ad. Karar Berke'nin; önce çapalı kanalın (aşağıda) ve Mach-O ← Mach-O üçüncü programın ölçümü |
| `binary_reconstruction.elf_ice_veri_adi` (GK-EÖ1; 9 Aralık) | `kapali` | `c_adi`: kayıpsız (K4P / K5P aynı, bağlama sınıfı 13 / 77 → 0, ad hattı 0); 119 ve Berke |
| `binary_reconstruction.enable_separate_debug_naming` (PK-5; 9 Aralık) | `False` | açık kipte kapsam %2,3 → %99,5 (1 / 434 yanlış); "dizin verildiyse aç" önerisi; B1–B4 bulguları; Berke |
| `binary_reconstruction.b2i_kurallari` (B2I; B2I2, 11 Aralık) | boş (hepsi kapalı) | `b2a` + `b2b` + `i3`: doğru → yanlış 0, doğru → yok 59, yanlış → yok 413, K4P düşen 0 (R1 dolgusu kapısı kodda); `govde`: sahte tanım 16 → 0, ad hattı 0; `i1` açılmasın; hedef seti / 119 ve Berke |
| `binary_reconstruction.yorum_penceresi_yorumsuz` (B2I2; 11 Aralık) | `False` | K'de 2 yorum satırı değişir, kod satırı 0; düşük risk; Berke |
| `binary_reconstruction.algoritma_adres_anahtari` (BLR; 11 Aralık) | `False` | açıkken bulgu zstd 10 → 12, sqlite3 7 → 10; ek bulgular API adıyla aynı adlı taslak / dış tanım (çift sayım). Ajan önerisi: açılmasın |
| `binary_reconstruction.enable_anchored_reference_matching` | kapalı | PK-6c (platform farklı merdiven, LTO, güven satırları), bayrak açık ürün ölçümü (üç program). Sürüm uzaklığı kapısı PK-6b'yle zayıfladı (ρ +0,39) |

## 7. Berke'den bekleyen kararlar

1. Geri kurulmuş programın korumalı kabukta çalıştırılması (GK-V0 §9) ve ELF bağlayıcısı (`ld.lld`) kurulumu.
2. Çöp defterinde bekleyen kalemler.
3. IDA kıyası: Berke (7 Aralık) "IDA Free paralıya benzer sonuç verirse mantıklı, vermezse gerek yok" → vermiyor (IDA Free ARM64 decompile etmiyor, IDAPython ve başsız çalışma yok): **IDA kurulmuyor.** Açık seçenek (karar Berke'nin, acelesi yok): Hex-Rays sonuçlarını içeren açık kaynak DecompileBench'te Karadul'u aynı ölçütle (RSR / CER) ölçmek; x86-64 + Linux ortamı ve kendi derlediğimiz programların çalıştırılmasını ister. Sayılar: `docs/arge/2026-10-15_makale/tersine_derleme_sinirlari.md` §4.6b.

## 8. Kapanış (A-52; Berke, 7 Aralık)

Ara kurulum yok: uygulama tam çalışır hâlde bir kez kurulur, ardından Karadul kapanır. Sıra:

1. **Kalan planlar** (§2–§5 ve §9): her bayrak (§6) ölçümle açılır ya da açıkça kapalı kalma kararı alır; karar bayrak başına tek satır. §9'un kalemleri de ya yapılır ya da Berke'nin açık kararıyla kapsam dışı yazılır (kapsam küçültülmez kuralı: sessizce düşmez).
2. **Geri kurmanın uçtan ucu:** en az bir küçük programın (ör. `cat`, `tree`) bütün dosyaları derlenir, bağlanır, davranışı denetlenir (K2; §7.1'in kararına göre korumalı kabuk).
3. **Hata avı (ayrı aşama):** uygulamanın bütünü gerçek programlarda: arayüz, komut satırı, boru hattı, KaradulLM, birkaç GB'lık ikili. Bulunan her hata kayda girer ve kapanır.
4. **Paketleme sınaması** (kurulum değil; ayrı dizinde; son derleme 22 Temmuz, sürüm 1.20-pre, 3,6 GB) → **kurulum** Berke'nin Mac'ine → büyük gerçek uygulamada uçtan uca deneme.
5. **Kapanış:** README ve son belgeler, arşiv, çöp defteri.


## 9. Sonraya kalan büyük kalemler (Berke, 9 Aralık: "büyük kısımlar sonra")

7 Aralık'ta listeye taşınmamış hatlar. Kaynak: 3 Aralık kalan iş sayımı (`arsiv/DURUM_2026-11-23_2026-12-05.md`, "Kalan iş sayımı"; paket adları aynı dosyanın 23 Kasım tablosunda), bitiş çizgisi (A-7; `docs/arge/2026-11-19_mythos/SONRAKI_OTURUM.md` §7) ve geri kurma tasarımının paket tablosu (`docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md`). `git log` (9 Aralık): bu hatlarda 3 Aralık'tan beri commit yok. Bir kısmı §2–§5'teki kalemlerle örtüşebilir; ayrıştırma hatta geçilirken yapılır. Paket sayıları TAHMİN.

| Hat | Kalan (3 Aralık sayımı) | Not |
|---|---|---|
| **MCP sunucusu** (P24) | 1 | Kod yok; yalnız paket metni (`docs/arge/2026-11-18_onarim/gonderim/P24.md`, 19 Kasım). Berke'nin bitiş çizgisi şartı (A-6, A-7) |
| **KaradulLM** | GK-J (`onar` görevi; `karadul/lm/onar.py` yok), GK-K (modelli ölçüm), Y7 (duman listelerinin tamamı) | Çekirdek ve panel main'de; gerçek modelle kısa koşu geçti (Qwen 27B). GK-J, K2'nin damga basacak güvene gelmesini bekliyor (A-51). Bitiş çizgisi şartı |
| **Geri kurmanın kalan temaları** | GK-F (SMT), GK-H (bağlama; §2'deki G hattıyla örtüşür), GK-I (şema), **GK-L (C dışı diller: C++ / ObjC / Go / Swift)**, GK-M'in CLI / arayüz / MCP görünümü, GK-N (kapanış) | Tasarımın paket tablosu |
| **Çıktı ağacı** | ÇA-E … ÇA-H (4) | ÇA-0 … ÇA-D main'de; PK-4b kök yaması (§4) bu hatla |
| **Ölçek** | ≈ 20: ÖLÇ-1, ÖLÇ-2, ÖL-3, ÖL-3b, ÖL-5a, ÖL-5b, ÖL-6 … ÖL-9, ÖL-11; ÖL-10'un B … J'si | "Birkaç GB'lık yazılımda çalışsın" şartı (A-7: 100 MB üstü tek ikili ve çok GB'lık paket, ön kayıtlı süre / bellek / disk sınırıyla). Gece koşusu (ÖLÇ-1 + HZ-0) 20 Kasım'da ertelendi (A-26); Berke 9 Aralık: bir süre daha bekler |
| **Hız** | ≈ 11: HZ-0, HZ-3, HZ-4b (koşullu), HZ-4c, HZ-5, HZ-6, HZ-7b / c / d, HZ-8 (koşullu), HZ-9 | HZ-2, HZ-4a, HZ-7a main'de |
| **Ölçü** | 6: P-Ö2, P-Ö3′, P-Ö5, P-Ö6, P-Ö7, P-Ö8 | — |
| **Öz kod** | 4: ÖK-2, ÖK-4a, ÖK-7, ÖK-1b (A-37) | OK1 (P12d + ÖK-1) main'de |
| **Üst veri** | 2: açılış ölçümü (A-14; P-ÜV9 kalem 3), P-ÜV8 kalem 4 | Okuyucular main'de, bayrakları öntanımda kapalı |
| **Küçükler ve onarım** | ≈ 14: P16f, MUTBAKIM-2, OKUMA envanteri, D1, D2, D4, D5, D7, G7, P18, P10b, P08b, P03b, P23 | Bekletilen katmanlar (P10b, P08b, P03b) bitiş çizgisi maddesi. Durumları 3 Aralık'tan; tek tek doğrulanmadı |
| **Kapanış** | 119 birleşik + hedef seti ölçümü, bayrak kararları, Y8 (derle + kur), Y7, Y6, sürüm + kılavuz | §8 ile örtüşür; masum ikili kapısının bugünkü durumu (A-7 maddesi) ayrıca denetlenecek |
