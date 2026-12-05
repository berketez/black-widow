# Kötü haberler için plan (2 Aralık 2026, uygulama oturumu 8'in kapanışı)

Berke'nin isteği (13:1x): "kötü çıkan haberleri önlemek için planı sen yap". Bu belge 2 Aralık'ta ölçülen altı kötü haberin her biri için nedeni, çareyi, paket sırasını ve kabul ölçütünü yazar. Sayıların kaynağı `DURUM.md` "2 Aralık" bölümüdür; burada yeni ölçüm yok. Sonraki oturumun iş listesi bu belgeden çıkar.

Özet sıra (yarının ilk dalgası, aynı anda en çok 7 ajan): **B-1, C-1, E-1, D-1** hemen; **A-2, F-1, G-1** onların ardından. Her paketin gönderim metni ayrıca yazılır.

## 5 Aralık güncellemesi (uygulama oturumu 10'un kapanışı; ayrıntı `DURUM.md` "5 Aralık")

Çelişkide bu blok, sonra 3 Aralık bloğu geçerli.

| Madde | Durum (5 Aralık) |
|---|---|
| Ertelenen ana oturum işleri (3 Aralık kapanışı) | KAPANDI: birleşik tam takım, beş mutasyon takımı, S8 tabanı bayt eşit, GK-E5, merdivenin imza işleme basamağı (3 918; ölçüm kolu). |
| Kimlik hattı: **PK-4** | KAPANDI (main'de; bayrak kapalı). Başvurulu soyulmuş ikilide ad kapsamı %7 → %64 – 87, kesinlik eşiğin üstünde; sürüm farkında (sort) altında. Açılma önkoşulları: PK-9 (sürüm uzaklığı), güven satırlarının ikinci programı, PK-4b. |
| **T-1** (tip adımı) | KAPANDI, konusu genişleyerek: tip değiştiren asıl adım `c_type_recoverer` (isabet 0,41; yargılanabilen %11'de); XTRIDE'ın tipleri doğru ama yalnız bildirime yazıldığı için derlemeyi kırıyor (`a14`'ün düşüşünün tek nedeni: 342 / 342). Kapı (`tip_kapisi`) main'de ama derlenebilirliği çözmüyor. |
| **GK-V2** (G-3) | YARIM: kod, test, mutant dalında (incelenmedi); S8 ölçümü kaldı. Sonraki oturumun ilk işi. |
| S-1, V-İ, GK-E5b, K-E | gönderilmedi (S-1'in metni hazır). |

**Akşam dilimi (22:11 – 23:3x) eki:** GK-V2 KAPANDI (main'de; S8 `onsoz`'da çözülmeyen ad 674 → 432 saplamalı, adresli veri adı 193 → 0; ana oturumca yeniden üretildi). **PK-4b** KAPANDI (ölçüm aracı ve `out/` haritası birleştiricinin adlarını görüyor; kök yama uygulanmadı). **S-1** KAPANDI, bayrak AÇILAMAZ: argümanlı çağrı 1 220 → 0 ve `donusum` 2 869 → 3 049, ama 149 işlevde yanlış 16 baytlık dönüş (34 dosya düşüyor). T-1'in `a14` sayıları ana oturumca yeniden üretildi (1 603 → 1 962). Yeni iş: **S-2 = 16 baytlık dönüş genişlemesi** (S-1'in açılma önkoşulu; dönüşü çağıranların okuduğu boya indiren kural; K2 örneklemiyle; Opus). Aşağıdaki tablodaki PK-4b satırı kapandı.

**Bugün ortaya çıkan yeni işler:**

| Yeni paket | İş | Neden önemli | Model |
|---|---|---|---|
| **T-2: XTRIDE'da kullanım tutarlılığı** | tip yalnız gövdedeki kullanımlar tutarlıysa bildirime; değilse öneriye (ya da tip korunup kullanımlara dönüşüm) | `a14`'ün önkoşulu (T-1'in kapısı çözmedi); öntanımda da + 17 dosya | Mythos (tasarım + ön kayıt) |
| **T-3: `c_type_recoverer` küresel eşlemesi** | `undefined8` → `uint64_t` isabeti 70 / 574; düz `undefined` → `uint64_t` gösterilen genişliği 1 → 8 yapıyor (206 bildirim; 35'inde aritmetik; zstd'de 4 bellek erişimi) | yanlış tip + davranış riski; K1 / K2 ile | Mythos (tasarım) → Opus |
| **PK-4b: birleştiricinin adları ölçümde ve çıktıda görünsün** | `urun_olc` koddaki / son yinelemedeki adı okusun; `out/naming_map.json` ve `function_index.json` birleştiricinin adlarını yazsın | bugün başvuru / BinDiff adları ölçümde ve kullanıcının haritasında görünmüyor (dosya adı `FUN_…`, tanım yeni adla) | Opus |
| Eski `BinaryDiffer` yolunun `_` önekli adları | başvuru verilip bayrak kapalıyken yalnız yanlış ad ekliyor (tmux + 100) | bugünkü öntanımda yanlış ad kaynağı | Opus, küçük |
| Testlerin veri bağları | testler imza verisini ortam değişkeniyle bulsun; ajanlar worktree'ye bağ açıp silmek zorunda kalmasın | bugün iki ajan silme onayında takıldı | Opus, küçük |

## 3 Aralık güncellemesi (uygulama oturumu 9'un kapanışı; ayrıntı `DURUM.md` "3 Aralık")

Bu planın paketlerinden bugün kapananlar ve sırası değişenler. Aşağıdaki bölümlerin metni 2 Aralık'taki hâliyle duruyor; çelişkide bu blok geçerli.

| Plan maddesi | Durum (3 Aralık) |
|---|---|
| **P0** | KAPANDI. Delik yalnız betik başlatıcısındaydı (`imza_isleme_olc.py`); `urun_kos.py` etkilenmemiş; geçmişte yeniden ölçüm gerekmedi. |
| **A-2** (GK-M2) | KAPANDI. Ürünün kendi çıktısı: bayrak kapalı 906, `onsoz` 1 945, `donusum` 2 869 (= ölçüm kolu, ürün hedefiyle). A-3 (imza işleme açık kolda aynı eşitlik) ve A-4 (öntanım) duruyor. |
| **B-1** (GK-AD2) | KAPANDI. Hiçbir kanal / bileşim A-14 eşiğini geçmiyor (en iyi: aynı ad 9 / 9 ama 9 değişken; rakipsiz `api_param` %42). |
| **B-2** (GK-AD3) | KÜÇÜLDÜ. Plandaki dört güçlendirme koşulu kazanç getirmedi. Kalan: çelişkili / çağrı yerleri tutarsız değişkene ad yazmama; köken kaydına `api_param`'ın çağrılanı ve çağrı yeri adları. Yerel adlarda asıl kazanç yeni kaynak ister (ayrı tasarım sorusu). |
| **B-3** (GK-AD4) | KOD MAIN'DE, bayrak `yerel_ad_esigi=a14` AÇILAMAZ: (i) R1 yayılımı kaynağını koddan okuyor (doğru adların %10'u öneride de kayboluyor); (ii) **tip adımı jenerik adlı değişkenleri yanlış yeniden tipliyor: `a14` ile derlenen dosya K4P 1 946 → 1 604.** |
| **B-4** | duruyor (Mythos tasarım turu): yargılanamayan bağ payı %67–68. |
| **D-1** (GK-E5) | YARI: (a) belirlenimcilik ve (b) veri adı eşlemesi main'de; (c-i), (c-ii), (d) → **GK-E5b** (sayım ve taslak hazır; (c-ii)'de gerçek fark var). |
| **D-3** (GK-Z2) | KAPANDI, kötü haberle: redis'in takımı ana tanık tanımıyla zayıf (öldürme %2); çökme tanığı ayrı sınıf. Üçüncü program sorusu AÇIK (redis tek başına yetmiyor). |
| **E-3** (GK-KT2) | KAPANDI, S8'de etkisiz (Ghidra bu imzaları biliyor); Ollama'da +9 dosya. |
| **F-5** (GK-G1) | KAPANDI. K4 1 914 → 1 946, K5 2 826 → 2 870; kalan `NAN` / `ABS` (kayan nokta aileleri). |
| **G-1** (GK-V0) | KAPANDI: tasarım + sınama (bayt 724 879 / 724 879, işaretçi 13 481 / 13 481). **G-2 = GK-V1** de KAPANDI (saf modül main'de). Sıradaki G-3 = GK-V2 (ürüne bağlama + saplama birimi; taslak `gonderim/taslak_GKV2.md`). |
| Kimlik hattı (A-51; bu planın dışındaydı) | PK-2 ve PK-3 KAPANDI. Sıradaki **PK-4** (metni hazır: `gonderim/PK4.md`): beklenti soyulmuş S8'de kapsam %60–68, kesinlik 0,94. |

**Bugün ortaya çıkan yeni işler (öncelik sırasıyla; hiçbiri 2 Aralık planında yoktu):**

| Yeni paket | İş | Neden önemli | Model |
|---|---|---|---|
| **T-1: tip adımının jenerik ad kapısı** | c_namer'dan sonraki tip adımı (`xtride_typer`'ın jenerik ad kapısı) adı jenerik kalan değişkeni yeniden tipliyor; önce isabetini ölç (Debian dbgsym tipleri), sonra onar (Ghidra tipi somutsa dokunma ya da eşik) | `a14`'ün önkoşulu; ayrıca bugün de adsız kalan her değişken bu adımdan geçiyor: bayraktan bağımsız derlenebilirlik sorusu | Opus (ölçüm) → Opus |
| **V-İ: önsözde işaret kaybı** | `dokum_boylu` veri bildirimi `undefined4` (işaretsiz) yazılıyor; özgün işaretli karşılaştırıyor (GK-E5: 27 yeni `fark_var`'ın 23'ü) | derlenen ama yanlış davranan kod; K2 yakalıyor | Opus (GK-VT2'nin sahası) |
| **S-1: `__stack_chk_fail` çağrısındaki artık argümanlar** | decompile'dan önce Ghidra'da dönmez `void (void)` imzası (`imza_isleme` yolu) | ELF'te 1 131 hata satırı; üst sınır K4 +45, K5 +129 dosya (ölçülmedi) | Opus |
| **K-E: Ghidra'nın kısmi erişim yazımı** (`x._14_2_`) | kaydırma + maske ifadesine mekanik çeviri (tasarım §1 F satırı) | GK-G1 görünür kıldı: zstd'de +5 903 hata; ZEXT taşıyan 17 dosya | Mythos (decompile metnine dokunur; ad hattı kapısı) |
| R1 yayılımının kaynağı | yayılım öneri adlarını da kaynak olarak okusun (yalnız öneriye) | `a14`'ün ikinci önkoşulu | Opus |
| Ölçüm kolu hedef öntanımı `urun` | `urun_onsoz_olc.py --hedef` öntanımı | kol ↔ ürün farkı 0 (karar verildi; kod sıradaki pakette) | — |
| `BinaryDiffer` / `ReferenceDiffer` tohum bağımlılığı | küme / sözlük sırasına bağlı yöntemler | belirlenimcilik kusuru (PK-3 buldu) | Opus, küçük |

**Sonraki oturumun önerilen ilk dalgası (aynı anda 4; A-51 paylaşımı):** PK-4 (kimlik) · T-1 ölçümü (ad / analiz doğruluğu) · GK-V2 ve S-1 (geri kurma). Ardından V-İ, GK-E5b, K-E. Ondan önce ana oturumun ertelenen işleri: birleşik main'in tam takımı ve yük kısıtı yüzünden yapılmayan bağımsız doğrulamalar (`DURUM.md` "3 Aralık kapanışı").

## 0. Süreç dersi (bütün paketleri bağlar)

**Ölçüm kolundaki kazanç ürünün kazancı değildir.** Üç oturum boyunca "derlenen dosya" sayısı ölçüm aracının dışarıdan verdiği önsözle raporlandı; ürünün kendi çıktısı 877'de kaldı ve bu ancak 2 Aralık öğlen fark edildi.

- Bundan sonra geri kurma paketlerinin dönüş mesajında ilk satır iki sayı taşır: **ürünün kendi çıktısıyla** (bayrak kapalı ve paketin bayrağı açık) ve ölçüm koluyla.
- `DURUM.md`'de merdiven her oturum sonunda bugünkü ürünle yeniden ölçülür (taban koşusu ≈ 13 dk).
- Bir kural "main'de" sayılmak için iki şey ister: saf modül + ürüne bağlanması (ya da bağlamanın hangi pakette yapılacağı yazılı).

## P0. Ölçüm bütünlüğü: işçi süreçler ana deponun kodunu çalıştırıyor (yarının İLK işi; her şeyden önce)

**Bulgu (2 Aralık 14:0x; `DURUM.md`):** sabit ürün ağacından yapılan ürün koşusunda `c_namer`'ın `ProcessPoolExecutor` işçileri ürün ağacının değil ana deponun (`/Users/apple/Black_Widow`, düzenlenebilir kurulum) `c_namer.py`'sini çalıştırıyor. Aynı ağaç + aynı betikle kanıt satırı, ana depoda kural yokken 0, varken 226. Yalın yoklamada (Ghidra aşaması yok) işçi doğru dosyayı yüklüyor; düzenek bilinmiyor.

**Düzenek bulundu (2 Aralık 14:1x; ana oturum, iz sürücüyle):** `pyghidra/launcher.py:435` — `_setup_java` JVM'i başlattıktan sonra `sys.path.remove(os.getcwd())` yapıyor. `urun_kos.py` ürünü `cwd = ağaç`, `PYTHONPATH = ağaç` ile başlattığı için silinen kayıt ağacı gösteren tek kayıt; Ghidra'dan sonra `spawn` ile açılan süreçler eksik `sys.path`'i devralıyor ve `karadul`'u düzenlenebilir kurulumdan (ana depo) yüklüyor. P0-1'in teşhis kısmı bitti; kalan: öbür süreç havuzlarının listesi.

**Onarım (üçü birden):** (1) `urun_kos.py`: `cwd` ağaçtan farklı (koşu kökü); (2) `ghidra/headless._ensure_pyghidra_started`: `launcher.start()`'tan sonra paketin kökü `sys.path`'e geri konur; (3) işçi başlatıcıları `karadul.__file__` kökünü ana süreçle karşılaştırır, farklıysa hata.

| Adım | İş | Kabul |
|---|---|---|
| P0-1 (Opus; teşhis) | İşçi havuzu açılmadan hemen önce ana sürecin `sys.path`, `sys.meta_path` ve `karadul.__file__`'ını, işçide `c_namer.__file__`'ı köken kaydına yaz; `cat`'te ana depo ≠ ürün ağacı iken koş. Öbür işçi havuzlarını listele (hangi adımlar süreç açıyor) | düzenek tek cümleyle yazılır; etkilenen adımların listesi |
| P0-2 (Opus; onarım) | İşçi başlatıcısı paketin yolunu açıkça taşır (ana sürecin `karadul.__file__` kökü işçinin `sys.path`'inin başına); işçi başka kökten yüklediyse koşu hata verir (sessiz karışma yok) | ana depo ≠ ürün ağacı iken işçi ürün ağacının kodunu çalıştırır; `urun_kos` künyesi işçiyi de denetler |
| P0-3 (ana oturum) | Geçmiş ölçümlerin denetimi: işçide koşan kodu değiştirip yalnız worktree / ürün ağacı koşusuyla ölçülmüş, ana oturumca main'de yeniden ölçülmemiş sayılar (ad kanalı paketleri) listelenir; gerekenler yeniden ölçülür | liste + yeniden ölçüm kararı |

Bu onarılana kadar: işçide koşan kodu değiştiren paketler ürün ölçümünü ana oturumun main'e aldıktan SONRA yaptığı koşuyla kesinleştirir; ajanın ürün ağacı sayıları "ön sayı" etiketiyle yazılır.

## A. Yazılan kurallar ürüne bağlı değil (ürün 906, ölçüm kolu 3 859)

**Neden:** önsöz, veri bildirimi, dönüşüm saf modül; ürün adımı yoktu.

| Paket | İş | Bağımlılık | Kabul |
|---|---|---|---|
| A-1 = GK-M1 (çalışıyor) | Ürün `geri_kurma/` ağacına önsözü ve derleme komutlarını yazar (bayrak `analysis.geri_kurma=onsoz`) | — | ürünün komutlarıyla derlenen = K4 kolu, dosya dosya; bayrak kapalı bayt eşit |
| A-2 = GK-M2 (Opus) | Açık dönüşümün (`donusum.py`) adıma bağlanması: adım `clang -fsyntax-only` çağırır, dönüşümlü birimi `geri_kurma/birim/`'e yazar | A-1; K-5 (Berke onayladı) | ürünün çıktısı = K5 kolu; `clang` yoksa "atlandı: derleyici yok"; süre ayrı satır |
| A-3 (Opus) | GK-VT3 ve GK-C3 kurallarının adımda görünmesi + imza işleme açık kolda aynı eşitlik | A-1, GK-VT3 | EV kolunda ürün çıktısı = ölçüm kolu |
| A-4 (ana oturum + Berke) | `geri_kurma` bayrağının öntanımda açılması | A-1…A-3; süre ölçümü; 119'luk sette geriye gitme yok | Berke'nin kararı; README'deki derleme iddiası ölçülen orana bağlanır |

**Hedef:** A-2 bitince ürünün kendi çıktısıyla derlenen dosya 906 → ≈ 2 800 (bayrak açık, imza işleme kapalı).

## B. Yerel değişken / parametre adlarının isabeti %7 (eşik %91)

**Ölçüm (GK-AD1 ön kaydı; Debian 7 ikili, gevşek ölçüt, bayrak kapalı):** `api_param` %20, `passthrough` %15, çağrı grafı yayılımı %10, `body_param` %7, `local_var` %1,3. Hiçbir kanal A-14'ün eşiğine yakın değil. Ürün bugün bu adları koda yazıyor: okuyan 10 adın 9'unda yanlış yönlendiriliyor.

**Karar (Berke kararı ana oturuma bıraktı; iki kural birlikte uygulanır: "ad kanalı susturulmaz, düzeltilir" ve A-14):**

1. **Ad silinmez, yeri değişir.** Eşiği sağlamayan kanalın adı koda yazılmaz; işlevin belge bloğuna **öneri satırı** olarak yazılır (kanal, ölçülen isabet). Kodda Ghidra'nın yansız adı kalır. Böylece bilgi kaybolmaz, yanlış ad da koda girmez.
2. **Önce düzeltme denenir, sonra indirilir.** Sıra aşağıda; indirme öntanımı ancak ölçümden sonra ve bayrak arkasında başlar.

| Paket | İş | Kabul |
|---|---|---|
| B-1 = GK-AD2 (Opus; ölçüm) | Kanal kanal ve **kanal uzlaşması** (iki bağımsız kanal aynı adı / aynı rolü veriyorsa) isabeti; Debian 7 ikili + hedef setinden GT'li en az 3 program (A-14); yanlış adların sınıfı (genel ad / yanlış rol / yakın rol) | her kanal ve uzlaşma bileşimi için Wilson alt sınırı; "hangi bileşim eşiği geçiyor" tablosu |
| B-2 = GK-AD3 (Opus) | Güçlendirme: en iyi iki kanalda (`api_param`, `passthrough`) kanıt koşulu (belgeli imza tablosundaki parametre adı; çağrı yerinde aynı argümanın tutarlılığı); `body_param`'da yalnız uzlaşmalı ad | kanal isabeti önce → sonra; doğru ad kaybı 0 |
| B-3 = GK-AD4 (Opus) | Öneri satırı düzeneği (bayrak `yerel_ad_esigi`): eşik altı ad koda değil belge bloğuna | bayrak kapalı bayt eşit; bayrak açık: koddaki yerel adların isabeti ≥ eşik; öneri satırı sayısı |
| B-4 (Mythos; tasarım) | Ad kayıtlarının Ghidra adı yerine **depolama kimliğiyle** anahtarlanması (yüksek değişken dökümüne tanım adresi) | GK-AS3'ün kör noktası kapanır: yerelde kimlik %43 → hedef ≥ %90 |
| B-5 (ana oturum + Berke) | Bayrağın öntanımda açılması | B-1…B-3; hedef setinde ölçüm |

**Dürüst beklenti:** B-3'ten sonra koda yazılan yerel ad sayısı çok düşer (bugünkü ≈ 8 400 bağın büyük kısmı öneriye iner). Bu bir kayıp değil, bugünkü yanlışın görünür olmasıdır; asıl kazanç B-2 ve B-4'ten gelir.

## C. İmza işleme öntanımda açılamıyor (derlenebilirlik +%, yanlış ad 7 415 → 9 860)

**Neden (GK-AS3, GK-AD1):** bayrak açılınca hiç ölçülmemiş iki dal ilk kez ateşliyor (`type_based` ve `dataflow` parametre dalları) ve yayılım kanalının adlarını eziyor; çakışma eki Ghidra sırasını izliyor.

| Paket | İş | Kabul |
|---|---|---|
| C-1 = GK-AD1 (çalışıyor) | İki dal kanıt satırına; çakışma eki depolama kimliğinden | EV'de doğru ≥ 596, yanlış ≤ 7 415 + pay; kayan bağların taşıdığı doğru ad kaybı 0 |
| C-2 (ana oturum) | GK-AD1 main'e girince bugünkü ürünle K ↔ EV ad ölçümünün yenilenmesi (`ad_bagi_olc.py`) | doğru → yanlış ≤ yanlış → doğru |
| C-3 (Opus) | Büyük ikilide süre ve bellek (imza işleme ≈ 1,3 kat; hedef setinden en büyük iki ikili) | süre oranı ve tepe bellek kayıtta |
| C-4 (ana oturum + Berke) | `analysis.imza_isleme` öntanımı `acik`, politika `kanit_v1` (GK-VA1 tutarsa `kanit_v2`) | C-1…C-3; 119'luk sette ad kaybı 0 |

## D. Öykünme (K2): belirlenimci değil, tanık az, kör noktalar

| Paket | İş | Kabul |
|---|---|---|
| D-1 = GK-E5 (Mythos) | (a) süre payı yerine **adım bütçesi** (belirlenimcilik); (b) Linux'ta `_X` ↔ `X` içe aktarılan veri adı eşlemesi (GK-VT3'ün bulduğu körlük: 131 / 131 `hükümsüz`); (c) yanlış ret sınıfları için kural (kitaplık çağrısı dönüşümü, tek taraf boş sayfa tuzağı); (d) arayüz kanalı b'nin (çağrıda argüman yazmacı) imzası bilinen çağrılanda kesin sayılması | iki koşu hüküm imzası eşit; Ölçüm 1'de `fark_var` 0 / 200; N1 geçiş 0; GK-VT3 örnekleminde `hükümsüz` %100 → ölçülen |
| D-2 = GK-E6 (Mythos) | İşlevden ayrılmış parçanın yerleştirilmesi (zstd tanıklarının %58'i bu yüzden `hükümsüz`) | geliştirme kümesinde `hükümsüz` %47 → ölçülen; N1 geçiş 0 |
| D-3 = GK-Z2 (Opus) | **Üçüncü program: redis'in süreç içi birim testleri** (aşağıdaki karar); tanık üretimi | yoklama: mutant öldürme oranı ve hükümlü tanık verimi; ağa çıkan test 0 |
| D-4 = GK-E4b (ana oturum koşar) | Tam ölçüm: program başına ≥ 299 hükümlü tanık, yeni tohum; eşik yeniden seçilir | yanlış kabulün tek taraflı %95 üst sınırı ≤ %1, üç programda ayrı ayrı |
| D-5 (Berke) | "Sınandı" damgasının açılması (A-47'nin kaldırılması) | D-4 tutarsa |

**Üçüncü program kararı (Berke kararı ana oturuma bıraktı; A-49'un altı koşulu aynen):** aday `~/karadul_olcum/kimlik_v1/x_redis` (redis 8.0.2; kaynağı elimizde, kendi derlediğimiz). Yalnız **süreç içi birim testleri** koşulur (`REDIS_TEST` ile derleme, `redis-server test <ad>`: ziplist, quicklist, intset, zipmap, sha1, util, endianconv, crc64, zmalloc, sds, mstr, dict, listpack, kvstore, ebuckets). Tcl ile sunucu açan bütünleşik testler **koşulmaz, sayılır** (ağ kapalı kuralı: yerel soket de ağdır). Sınır: işlev evreni veri yapısı modülleriyle sınırlı; yetmezse dördüncü aday gnupg'nin `t-*` birim testleri (bağımlılıkları kurulu değilse yapılmaz; paket kurulmaz).

## E. "Derleniyor ama aynı davranmıyor" sınıfları

| Paket | İş | Kabul |
|---|---|---|
| E-1 = GK-VA1 (çalışıyor) / GK-VA2 | Değişken argümanlı işlevler: tanıma, imza, çağrı yerinde argüman (GK-DÖ1'in 13 farkının 8'i) | 8 çiftte `fark_var` kalkar; yeni `fark_var` 0 |
| E-2 = GK-EÖ1 (Opus) | Linux'ta `_` + içe aktarılan veri adının C adıyla yazılması (GK-MÖ1'in Linux dalı; 8 604 geçiş, en çok zstd) | derlenen dosya düşmez; bağlamada "adresli / önekli veri" sınıfı azalır; D-1(b) ile birlikte K2 körlüğü |
| E-3 (Opus) | Temel kitaplık işlevlerinin imza tablosuna eklenmesi (`bzero`, `memcpy`, `memset`, `strlen` … ; Mach-O ve ELF) + `__stack_chk_guard` (2 317 hata satırı; tabloya girmedi: nedeni GK-VT3 raporundan) | arayüz farkı azalır; yeni hata 0 |
| E-4 (Mythos; tasarım) | `bool` dönüş, çağıran-kaydeden yazmaç (ipa-ra), ifade sırası: decompile hatalarının ürün tarafında onarılabilir olanları | sınıf başına sayım + onarım kuralı ya da "model katmanına" hükmü |

## F. Derlenmeyen %46 (en üst basamakta 3 268 dosya; ilk hata sınıfı, ana oturumun sayımı)

| Sınıf | İlk hata olduğu dosya | Çare |
|---|---|---|
| Çağrıda argüman sayısı / tipi (`too few / too many arguments`) | 1 187 (%36) | F-1: bildirim ↔ çağrı yeri arite uzlaşması (imza işlemenin çağrı yerlerine yansımayan kısmı; değişken argüman E-1 ile kesişir) — Mythos tasarım turu |
| Bildirimi yazılamayan işlev (öbür adlar) | 658 (%20) | F-2: kalan "çelişki" (308 ad: `long` / `size_t` boyu → hedefin veri modeli önsöze; tamsayı ↔ işaretçi derinliği) ve `imza_bilinmiyor` — Opus |
| Değer tipi uyuşmazlığı | 499 (%15) | F-3: sınıfla (atama / dönüş / yapı ↔ skaler); dönüşüm kuralının reddettikleri ve yapı dönüşleri — Opus, önce sayım |
| Taslak işlev bildirimi (`thunk_FUN_…`) | 261 (%8) | F-4: taslakların bildirimi hedefinden (GK-H0 önerisi 3 ile birlikte: taslaklar bağlama kümesinden çıkar) — Opus |
| P-code işleçleri (`CONCAT`, `SUB`, `ZEXT` …) | 161 (%5; 448 dosyada geçiyor) | F-5 = GK-G: anlamı tanımlı işleçler için başlık (tasarımda var; hiç yazılmadı) — Opus, küçük |
| Tamamlanmamış tip, üye erişimi | 232 (%7) | F-6: yapı kurtarmanın çıktısıyla `types.h` uzlaşması — Opus, önce sayım |
| Çözülmemiş yazmaç / yığın değişkeni | 91 (%3) | model katmanı ya da imza onarımı; şimdilik sayılır |

Sıra: F-5 (küçük, kesin) → F-4 → F-2 → F-1 (tasarım) → F-3 / F-6.

## G. Bağlama ve çalıştırma: veri yok

Bugün çıktı yalnız kod içeriyor; programın verisi (`.data`, `.rodata`, dizgiler, işlev işaretçisi tabloları) taşınmıyor. Bu yapılmadan B2 ("projeyle bağlanır") ve sonrası olmaz.

| Paket | İş | Kabul |
|---|---|---|
| G-1 = GK-V0 (Mythos; tasarım turu, kod yok) | Veri bölümlerinin taşınması: baytların C dizisi olarak yazımı, veri içindeki işaretçilerin simgeye çevrilmesi (yeniden yerleştirme kayıtları), sabit dizgiler, BSS; hangi ölçümle doğrulanacağı | adım adım uygulanabilir plan + küçük sınama (`cat`) |
| G-2 … | Uygulama dilimleri (G-1'in planına göre) | bağlanabilir çekirdek (bugün 1 210 birim) ve "adresli veri" sınıfı (183 ad) |

## H. Kripto tanıma kapsaması %15

| Paket | İş | Kabul |
|---|---|---|
| H-1 = KR-3 (Opus) | Tablo veride: sabit tablosunun `ghidra_data.json`'dan okunması; ölü FindCrypt bayt kolunun aynı yoldan bağlanması | Debian +2, libcrypto +16 işlev (KR-2'nin sayımı); kriptosuz yanlış alarm 0 |
| H-2 (Opus; ölçüm) | **Bağımsız küme:** KR-2'nin dört ek kaydı ölçüm kümesine bakılarak yapıldı; hiç bakılmamış en az 5 kripto + 5 kriptosuz ikilide yeniden ölçüm | isabet ve yanlış alarm, KR-2'nin sayılarıyla yan yana |
| H-3 = KR-4 (Mythos; tasarım + ilk dilim) | Yapıyla tanıma: sabit taşımayan çekirdekler (kaçan 300 işlevin 292'si): tur yapısı, döndürme miktarları, permütasyon dizinleri, durum genişliği (P-code üstünde) | aile başına kesinlik ≥ eşik; kapsama önce → sonra |

## I. Geri kurma düzeltmeleri ad hattını kırıyor (2 Aralık'ta üç kez görüldü)

Kalıp: decompile çıktısını iyileştiren bir değişiklik, ad kanallarının girdisini değiştiriyor ve hiç ölçülmemiş bir yol ateşleniyor. (1) İmza işleme → `type_based` / `dataflow` parametre dalları (GK-AS3, GK-AD1). (2) İmza işleme → çakışma eklerinin kayması (58 bağ). (3) Değişken argümanlı çağrıya argümanların geri gelmesi (GK-VA1) → çağrıya `__func__` dizgileri geliyor, `string_context/oz_ad` kanalı günlükleme işlevine yeni ve yanlış bir işlev adı veriyor; adın bildirimi olmadığı için geçtiği 165 dosyanın 0'ı derleniyor (mac/tmux). GK-VA1'in örnekleminde adayını kaybeden 11 işlevin 11'i bu yüzden.

| Paket | İş | Kabul |
|---|---|---|
| I-1 (Opus; küçük) | `string_context/oz_ad`: bir dizgi birçok ayrı çağıranda geçiyorsa (çağrılanın değil çağıranın adı: `__func__` kalıbı) çağrılana ad kanıtı sayılmaz; kanıt çağıranın adı için kullanılır | GK-VA1'in `kanit_v2` kolunda 165 dosyanın derlenmesi geri gelir; 119'luk sette işlev adı kaybı 0 |
| I-2 (ana oturum; kalıcı kapı) | **Ad hattı kapısı:** decompile metnini değiştiren her paket, K ↔ kol `ad_bagi_olc.py` sayımını (değişen işlev adı, yeni kanal ateşlemesi, doğru → yanlış) dönüş mesajında verir; yeni ateşleyen kanal A-14 anlamında yeni kanaldır | ORTAK brifine madde olarak girer |
| I-3 (Opus) | Ürün, bildirimi olmayan bir adı çağrı yerine yazmaz: yeni işlev adı adayı verildiğinde tanım ve bütün başvurular birlikte yeniden adlandırılır ya da hiçbiri (GK-VA1'de aday yalnız çağrı yerlerine yazılmış) | "çağrıda geçen ama tanımı / bildirimi olmayan ad" sayısı 0 |

## Açık küçük kusurlar (2 Aralık'ta bulundu; paket bekliyor)

- Bayrak açıkken README'nin dosya sayısı önsöz dosyalarını da sayıyor (GK-M1; ÇA-D'nin dosyası).
- zstd'de `analysis/algorithms.md` satır sırası koşudan koşuya değişiyor (belirlenimcilik; GK-M1 buldu).
- `tests/test_source_matcher_core.py::…highlight_js` ağa çıkıyor (bugün hiç kırmızıya dönmedi; işaretlenmeli).
- sqlite3 test takımında yüke / süreye duyarlı en az bir test var (aynı mutant bir koşuda yaşadı, öbüründe öldü; GK-E4b tanık sayımını oynatır).
- **Belirlenimcilik (KR-2 sonrası; ana oturum buldu):** aynı adlı iki taslak işlevden hangisinin `ALGORITHM:` yorumunu aldığı koşudan koşuya değişiyor (sqlite3 `deflate` / `inflate`; API kanalının etiketi adla eşleniyor). Çare: etiketi adresle eşlemek (KR-2'nin sabit kanalında yaptığı gibi) ve aynı adlı tanımlarda belirlenimli sıra.
- Ghidra'nın "Variadic Function Signature Override" çözümleyicisi kurulumda var, ürünün çözümlemesinde çalışmıyor (GK-VA1 envanteri); `printf` / `scanf` ailesi için açılıp ölçülmeli (E-1'in devamı).
- Önsöz bildirimi değişken argüman işaretini (`...`) taşımıyor (GK-VA1: debian/tmux'ta 10 dosya düşüyor) — `kanit_v2`'nin açılma engellerinden biri.
- GK-MÖ1'in Mac ad dönüşümü işlev ile veriyi ayırmıyor (bugün etkisiz; GK-VT3 buldu).
- GK-VT3'ün düşürdüğü 3 dosya: bildirim doğru (`char *`), Ghidra'nın işlev dönüş tipi tamsayı (dönüş tipi onarımı: F-3 ile).
- `c_comment_generator`'ın `if (...)` sonrası satır sonu penceresi (OP-1 buldu); `-std` sabitinin tek yere toplanması; KR-1'in `kripto_tanima_olc.py`'sinde Mach-O önek varsayımı.

## Bu planın kapsamadıkları (bilerek)

C dışındaki diller (GK-L), model katmanı (GK-J / GK-K), çıktı ağacının kalan paketleri (ÇA-E … ÇA-H), MCP ve paketleme. Sıraları `gerikurma/GERI_KURMA_TASARIM.md` ve `SONRAKI_OTURUM.md`'de; bu plan onların önüne geçmez, yalnız 2 Aralık'ta ölçülen açıkları kapatır.
