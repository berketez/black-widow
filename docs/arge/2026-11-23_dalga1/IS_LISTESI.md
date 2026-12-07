# İş listesi (güncel; 2026-12-07)

Açık işlerin TEK listesi. Kapanan iş satırı silinir, sonucu `DURUM.md`'ye ve paketin raporuna yazılır. Gerekçelerin uzun metni (2 Aralık planı ve 3 / 5 Aralık durum blokları) `arsiv/PLAN_KOTU_HABERLER.md`'dedir; orası okunmadan bu liste yeter.

Rapor yerleri: geri kurma ve tip `docs/arge/2026-11-19_mythos/gerikurma/`, kimlik `…/kimlik/`. Karar A-51: yuvalar ad / analiz doğruluğu, kimlik ve geri kurma arasında paylaşılır.

## 1. Ana oturumun işleri (ajan değil)

| İş | Not |
|---|---|
| S-1'in S8 sayılarının yeniden üretimi | bayrak açık S8 ürün koşusu + sayım (`donusum` 2 869 → 3 049, düşen 34) + dönüş tipi tablosu (`void` → değer 321 / 324; → 16 bayt 0 / 149) |
| Yeni sabit taban `ANA/s8_taban_21583a47` | bugünkü main; `s8_taban_46847c4f` ile fark beklenmiyor (PK-4b `out/` haritasını birleştirici kararı yokken değiştirmemeli: ölç) |
| K2 örneklemleri | T-1'in `undefined *` listesi (`T1/ozet/olcum/isaretci_T0_s8_liste.json`; aritmetikli 35); S-1'in dönüşü değişen işlevleri (`void` → değer; 16 bayt) |
| PK-4'ün açık sorusu | `out/`'ta koşudan koşuya değişen zlib yorumu ↔ `s8_esitlik.py` "fark 0" |
| Tam takımda sayı farkı 2 | 5 Aralık: beklenen 13 597, ölçülen 13 595; bakılmadı |

## 2. Geri kurma (ana amaç; iki yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| **S-2** | 16 baytlık dönüş genişlemesi: `stack_chk_imzasi` açıkken 149 işlevde dönüş yanlışlıkla x0:x1 çiftine genişliyor (0 doğru), 34 dosya düşüyor | S-1'in açılma önkoşulu; + 180 dosyalık kazancın kapısı | Opus |
| **V-İ** | Önsözde işaret kaybı: `dokum_boylu` veri bildirimi `undefined4` → işaretsiz yazılıyor, özgün işaretli karşılaştırıyor (GK-E5: 27 yeni `fark_var`'ın 23'ü) | derlenen ama yanlış davranan kod | Opus |
| GK-E5b | K2'nin (c-i) yerel dönmez çıkarımı, (c-ii) tek taraf tuzak, (d) kanal b / d | sayım ve taslak GK-E5 ön kaydında; (c-ii)'de gerçek fark var: ilk N1 sınaması `screen_resize_cursor` | Mythos |
| K-E | Ghidra'nın kısmi erişim yazımı (`x._14_2_`) → kaydırma + maske | zstd'de + 5 903 hata; ad hattı kapısı | Mythos |
| A-3 | GK-VT3 / GK-C3 kurallarının adımda görünmesi + imza işleme açık kolda ürün = ölçüm kolu | merdivenin 3 918 basamağı bugün yalnız ölçüm kolunda | Opus |
| D-2 = GK-E6 | İşlevden ayrılmış parçanın yerleştirilmesi (zstd tanıklarının %58'i `hükümsüz`) | — | Mythos |
| D-4 = GK-E4b | K2 tam ölçümü: program başına ≥ 299 hükümlü tanık | üçüncü program sorusu açık (redis tek başına yetmiyor) | ana oturum |
| E-4 | `bool` dönüş, çağıran-kaydeden yazmaç, ifade sırası | tasarım | Mythos |
| F hattı | Derlenmeyen dosyaların ilk hata sınıfları; kalan `NAN` / `ABS` (kayan nokta aileleri); saplamada kalan 1 267 işlevin gerçek tanımı | sınıf sayımı `arsiv/PLAN_KOTU_HABERLER.md` §F | Opus |
| G hattı | ELF'te bağlama denemesi; 64 MiB veri eşiği; `-dead_strip` son bağlamada | `ld.lld` kurulumu Berke'de | Opus |
| R1 yayılımının kaynağı | yayılım öneri adlarını da kaynak okusun | `a14`'ün ikinci önkoşulu | Opus |

## 3. Ad / analiz doğruluğu (bir yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| **T-2** | XTRIDE'da kullanım tutarlılığı: tip yalnız gövdedeki kullanımlar tutarlıysa bildirime; değilse öneriye (ya da tip korunup kullanımlara dönüşüm) | `a14`'ün önkoşulu (342 dosya); öntanımda da + 17 dosya | Mythos |
| **T-3** | `c_type_recoverer` küresel eşlemesi: `undefined8` → `uint64_t` isabeti 70 / 574; düz `undefined` → `uint64_t` gösterilen genişliği 1 → 8 yapıyor (206 bildirim) | K1 / K2 ile | Mythos → Opus |
| B-2 kalanı | çelişkili / çağrı yerleri tutarsız değişkene ad yazmama; köken kaydına `api_param`'ın çağrılanı | küçük | Opus |
| B-4 | Ad kayıtlarının depolama kimliğiyle anahtarlanması (yargılanamayan bağ payı %67–68) | tasarım | Mythos |
| C-2, C-3 | İmza işleme: K ↔ EV ad ölçümünün yenilenmesi; büyük ikilide süre ve bellek | C-4'ün (öntanım) önkoşulları | ana oturum / Opus |
| I-1, I-3 | `__func__` kalıbı çağrılana ad kanıtı sayılmasın; bildirimi olmayan ad çağrı yerine yazılmasın | durumları 3 Aralık bloğunda anılmıyor: göndermeden önce koddan doğrula | Opus |
| H hattı (kripto) | KR-3 tablo veride, bağımsız küme ölçümü, KR-4 yapıyla tanıma | kapsama %15 | Opus / Mythos |

## 4. Kimlik (bir yuva)

| Paket | İş | Durum / önkoşul | Model |
|---|---|---|---|
| **PK-9** | Başvuru seçici: program ve sürüm tanıma (`kimlik/surum.py`) | PK-4 bayrağının açılma önkoşulu (sürüm farkında kanal 0,826: eşik altı) | Opus |
| Eski `BinaryDiffer` yolunun `_` öneki | Mach-O başvuruyla ELF hedefe `_foo` yazıyor (tmux + 100 yanlış ad) | bugünkü öntanımda yanlış ad kaynağı | Opus, küçük |
| PK-4b kök yaması | `cikti_agaci.karar_kaydi` (yama `yamalar/PK4b__cikti_agaci.py.patch`); iki ÇA sınamasını kırıyor | ÇA hattıyla birlikte | Opus |
| `olc()` öntanımı | `taban_dok.py`, `catisma.py`, `olgu_tablosu.py`, `ustveri_*` hâlâ `ilk` haritayı okuyor | küçük | Opus |
| PK-5, PK-7, PK-8, PK-10 | build-id ile ayrık hata ayıklama dosyası; tanıklı alt kanal; koddan alınan adresler; başvuru çalışma alanı | `kimlik/PLAN.md` | Opus |
| `BinaryDiffer` / `ReferenceDiffer` tohum bağımlılığı | küme / sözlük sırasına bağlı yöntemler | belirlenimcilik kusuru | Opus, küçük |

## 5. Küçük altyapı

| İş | Not |
|---|---|
| Testlerin veri bağları | testler imza verisini ortam değişkeniyle bulsun; ajanlar worktree'ye bağ açmak zorunda kalmasın |
| `urun_onsoz_olc.py --hedef` öntanımı `urun` | karar verildi, kodda değil |

## 6. Öntanım kararları (hiçbiri hazır değil)

| Bayrak | Öntanım | Açılması neye bağlı |
|---|---|---|
| `analysis.geri_kurma` | `kapali` (`onsoz` 1 945, `donusum` 2 869 dosya) | A-3, süre ölçümü, 119'luk sette geriye gitme yok; Berke |
| `analysis.geri_kurma_veri` | `kapali` | 64 MiB eşiği, ELF bağlama |
| `analysis.stack_chk_imzasi` | `kapali`, AÇILAMAZ | S-2 + K2 örneklemi |
| `analysis.imza_isleme` | `kapali` | C-2, C-3; yanlış ad 7 415 → 9 860 sorunu |
| `binary_reconstruction.tip_kapisi` | `eski` | T-2 (kapı derlenebilirliği çözmüyor) |
| `yerel_ad_esigi` | `a14` AÇILAMAZ | T-2, R1 yayılımı |
| `binary_reconstruction.enable_anchored_reference_matching` | kapalı | PK-9, güven satırlarının ikinci programı |

## 7. Berke'den bekleyen kararlar

1. Geri kurulmuş programın korumalı kabukta çalıştırılması (GK-V0 §9) ve ELF bağlayıcısı (`ld.lld`) kurulumu.
2. Uygulamanın bir kez derlenip Mac'e kurulması önerisi (3 Aralık'tan beri).
3. Çöp defterinde bekleyen kalemler.
