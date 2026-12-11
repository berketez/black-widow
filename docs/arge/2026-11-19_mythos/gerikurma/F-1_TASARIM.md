# F-1 tasarım — bildirim ↔ çağrı yeri arite / tip uzlaşması

Paket F1 (oturum 14, 11 Aralık 2026). Sayım: `F-1.md` "Hüküm 1" (keşif; U kolu = ürünün kendi çıktısı, `geri_kurma = donusum`, S8, 7 127 dosya). Bu belge her alt sınıf için kural adayını, kanıtını, yazım yerini, yanlış kabul riskini ve sınamasını ya da "dönüşüm katmanında onarılamaz" hükmünü yazar. Sayılar ölçümdür; tahminler "TAHMİN" etiketlidir.

## 1. Sorunun biçimi (ölçülen)

- Sınıf "argüman sayısı"dır. U'da derlenmeyen 4 257 dosyanın 2 270'inde (%53) ilk hata bu sınıftan; arite hatası 3 060 dosyada geçiyor; **1 580 dosyada kalan TEK hata türü arite**. Argüman tipi (tamsayı ↔ işaretçi dışında) 46 hata / 17 dosya.
- Uyuşmazlık iki bağımsız tahminden doğuyor (gönderimin hipotezi doğrulandı): tanımın başlığı çağrılanın çözümlemesinden, çağrı yerindeki liste çağıranın çözümlemesinden. Önsöz bildirimi başlığın kopyası.
- **Hangi taraf yanlış** (423 çağrı yeri; DWARF + özgün makine kodu): az argümanda sabit ariteli çağrılanların %87'sinde tanım doğru (çağrı yeri argüman düşürmüş); çok argümanda yarı yarıya (22 tanım doğru, 21 çağrı doğru, 6 ikisi de yanlış). Örneklemin %32'si (134) değişken argümanlı çağrılan.
- Çağrı yerleri kendi aralarında: uyuşmayan 1 426 program işlevinin 548'inde bütün çağrı yerleri tek aritede, 878'inde değil. "Çağrı yerlerinin uzlaştığı arite" çoğu çağrılanda yoktur.

## 2. İlkeler (bağlayıcı)

1. **Uydurma yok.** Kanıtsız argüman eklenmez, kanıtsız argüman atılmaz. Her uzlaşma bir iddiadır ve kayda girer: yer (birim, satır, sütun), çağrılan, önce (argüman sayısı), sonra, kanıt türü, atılan ifadelerin metni.
2. **Yazım yeri dönüşüm katmanıdır:** `geri_kurma/birim/<birim>` kopyası. `out/src`, ad haritası ve Ghidra'nın decompile algoritması değişmez (tasarım §4 ilke 3, 4). Ad kanallarının girdisine dokunulmaz.
3. **Bayrak kapalıyken çıktı bayt eşit;** bayrak açıkken hiçbir dosya düşemez (yapım gereği: kural yalnız derleyicinin "too many arguments" hatası verdiği birime dokunur; o birim bayrak kapalıyken zaten derlenmiyordu).
4. **B1 ≠ B3.** Uzlaşmayla derlenen birim "derleniyor"dur; "aynı davranıyor" hükmünü K1 / K2 verir. Uzlaşmalı birim etiket satırı taşır.
5. Değişken argümanlı çağrılana kural yazılmaz (GK-VA2). Tamsayı ↔ işaretçi argüman tipi GK-DÖ1'indir.

## 3. Seçenekler ve AAPCS64'teki anlamları

Kaynak: Ghidra 12.1.2 `AARCH64.cspec` `__cdecl` (`<input>`: tamsayı sınıfı x0 … x7, ardından yığın; kayan nokta q0 … q7 ayrı sayaç; `<killedbycall>` x0 … x18) ve yerel clang çıktısı (`F1/ozet/abi/`). AAPCS64 belgesinin kendisi çevrimdışı yok: okunmadı.

| Seçenek | Makine anlamı | Hüküm |
|---|---|---|
| (i) Bildirimi çağrı yerlerinin aritesine çekmek | Fazla parametre: çağrılan o yazmacı okumuyorsa zararsız; ama tanımın başlığı da değişmeli (önsöz kendi biriminde tanımla çelişir) ve parametrenin tipi uydurulur. Eksik parametre: çağrılan okuyorsa çağrılanın gövdesi yanlış derlenir. | Yalnız "tanım yanlış, çağrılan yazmacı OKUYOR" alt sınıfında (S-C) anlamlı; ilk dilim değil. Çağrı yerleri çoğu çağrılanda uzlaşmıyor (878 / 1 426). |
| (ii) Çağrı yerini bildirime uydurmak: fazlayı atmak | Çağıran `x_k`'ye yazmaz; çağrılan `x_k`'yi tüketmiyorsa (okumuyor ve tüketen bir iç çağrıya geçirmiyor) davranış aynı. Yığın, çerçeve, dönüş etkilenmez. | **Seçildi** (fazla argüman; kanıt çağrılanın imzasından ya da makine kodundan). |
| (ii') Çağrı yerini bildirime uydurmak: eksiğe kaynak bulmak | Değer çağıranda hesaplanıyorsa (örneklemde 68 / 102) ifadesi metinde yok: decompile işi. Çağıranın kendi parametresi aynen geçiyorsa (34 / 102) ifade çağıranın parametre adıdır. | Geçiş alt sınıfı (S-D) sonraki dilim; kalanı dönüşüm katmanında onarılamaz (S-E). |
| (iii) İşlev işaretçisi dönüşümüyle çağırmak (`((T (*)(…))f)(…)`) | Fazla argümanda özgünün yazmaç yazmalarını aynen korur (çağrılan yok sayar). Eksik argümanda çağıran yazmaca yazmaz: özgün yazıyorduysa DAVRANIŞ DEĞİŞİR; derlenir kılmak için uydurmadır. C'de tanımsız davranış; okunabilirlik düşer. | Reddedildi. Eksikte yanlış; fazlada (ii) aynı davranışı daha yalın verir. |
| (iv) Dokunmamak | — | Kanıtı olmayan her çağrı yeri (sayılır). |

## 4. Alt sınıflar

Sayılar U kolu (hata / geçtiği dosya / yalnız bu kalksa geçen dosya).

| No | Alt sınıf | Büyüklük | Kural ya da hüküm | Kanıt | Tahmini iş |
|---|---|---|---|---|---|
| **S-A** | Çok argüman → kitaplık tablosundaki sabit ariteli işlev (1 203'ü `__stack_chk_fail`) | 1 209 / 1 166 / **167** | Bildirimdeki D parametreden sonraki argümanlar atılır | Belgeli imza (`imza_tablosu`: her kaydın kaynağı yazılı; GK-KT2 çaprazı: Ghidra arşiviyle parametre sayısı farkı 0) | **İlk dilim** |
| **S-B** | Çok argüman → program tanımı (sabit), çağrılan fazladan yazmacı TÜKETMİYOR | 1 397 / 856 / 172 (S-C ile birlikte; ayrım ilk dilimin sayacından) | Aynı: D'den sonrası atılır | Çağrılanın makine kodu (birimin `DISASSEMBLY` dökümü): giriş değeriyle okunan yazmaçlar + iç çağrılara geçenlerin çağrı çizgesinde en küçük sabit noktası; `x_k` (k ≥ D) ve v0 … v7 tüketilmiyor | **İlk dilim** (ikinci kanıt katmanı; ayrı bayrak değeri) |
| S-C | Çok argüman → program tanımı, çağrılan o yazmacı TÜKETİYOR (Ghidra başlığı eksik) | **ölçüldü (ilk dilimin sayacı, §7): 1 651 çağrı yerinin 1 338'i** — 598'inde çağrılan doğrudan okuyor, 698'inde tüketen bir iç çağrıya geçiriyor, 42'sinde hedef bilinmiyor (tasarım anındaki TAHMİN %20–35 idi: TUTMADI, sınıf çok daha büyük) | (i): tanımın kopyasına ve bildirime parametre eklemek | Makine kodu okuması + bütün çağrı yerlerinin ≥ o sayıda argüman vermesi | Opus, orta; tip `undefined8`; GK-VA2 ile kesişir (Apple'da değişken argümana geçen parametre); S-E ile aynı kökten (iç çağrı yerinde düşen argüman dıştaki tanımı kısaltıyor) |
| S-D | Az argüman → program tanımı (sabit), eksik yazmaç çağıranın kendi parametresi (girişten beri yazılmamış) | TAHMİN 2 827'nin ≈ üçte biri (örneklem 34 / 102) | (ii'): çağıranın o sıradaki parametre adı eklenir | Çağıranın makine kodu: o çağrılana giden BÜTÜN çağrılarda yazmaç yalnız giriş değerinde; çağıranın başlığında o sırada parametre var | Mythos / Opus, orta-büyük; çağıranın başlığı da eksikse zincirleme (çağıran S-C'ye düşer) |
| S-E | Az argüman → program tanımı (sabit), değer çağıranda hesaplanıyor | TAHMİN 2 827'nin ≈ üçte ikisi | **Dönüşüm katmanında onarılamaz.** İfade metinde yok. Ait olduğu yer imza işleme (GK-AS: çağrılanın imzası Ghidra'da kilitlenince çağrı yeri yeniden decompile edilir) | EV kolunda az → program 2 827 → 1 562 (yön gösterici) | imza işleme hattı (PLAN §C); F-1'in işi değil |
| S-F | Değişken argümanlı çağrılan (tanınan): az 1 949, çok 254 | 2 203 / 605 + 125 / 154 | Kural yazılmaz | — | GK-VA2 (GK-VA1 §11 adım 1b, 2, 8) |
| S-G | Az argüman → kitaplık tablosu (`__libc_start_main`, `__cxa_finalize`, `dlclose` …) | 100 (+ 46 değişken) / 17 / 3 | Yalnız sayılır: decompile artığı (ör. kuyruk çağrısında argüman düşmüş) | — | küçük; S-E ile aynı yere ait |
| S-H | Argüman tipi (yapı / kayan nokta), işlev işaretçisi uyuşmazlığı, çağrılan nesne, dolaylı çağrı | 46 + 31 + 0 + 3 hata | Yalnız sayılır | — | F-3 (değer tipi) ile birlikte |
| S-I | Tamsayı ↔ işaretçi argümanı (GK-DÖ1'in reddettikleri) | 144 / 56 | GK-DÖ1'in işi: ayrıldı | — | — |
| S-J | "Az argüman, çağrı doğru" ve "ikisi de yanlış" (tanımda fazla parametre; örneklemde 22 / 171) | TAHMİN 2 827'nin %10–15'i | Hüküm yok: tanımın parametresini atmak gövdeyi bozar | — | model katmanı / imza işleme |

Tanımı saplamada kalan işlevler arite hatası vermez (bildirimi yok: `eksik_bildirim_islev`, F-2).

## 5. İlk dilim: fazla argümanın atılması (S-A + S-B)

Saf modül `karadul/reconstruction/gerikurma/cagri_uzlasma.py`; bağlama `birim.py` dönüşüm kipi; ayar `analysis.geri_kurma_cagri`:

| Değer | Anlam |
|---|---|
| `kapali` (öntanım) | Adım yok; çıktı bugünküyle bayt eşit. |
| `fazla_tablo` | Yalnız S-A (kanıt: belgeli imza tablosu). |
| `fazla` | S-A + S-B (kanıt: tablo ya da makine kodu). |

### 5.1 Çağrılan düzeyinde kabul

- **Tablo (S-A):** bildirimin kaynağı `imza_tablosu`, `...` yok, parametre listesi ayrıştırılıyor → sınır D.
- **Makine (S-B):** bildirimin kaynağı tanım; `...` yok; bildirilen parametrelerin hepsi tamsayı sınıfı (işaretçi ya da tamsayı; kayan nokta, yapı, dizi, 16 baytlık tip yok); program `AARCH64`; çağrılanın dökümü var, ilk komutu tanımın adresinde, içinde çözülmemiş birim (`??`) yok; gövdesinde giriş yığını izi (`stack0x`) yok; **tüketim kümesi** x'te {0 … D−1}'in alt kümesi ve v'de boş.
- **Tüketim kümesi** (program düzeyinde bir kez): her işlev için ileri "olabilir" akışıyla (a) giriş değeri taşırken okunan x0–x7 / v0–v7, (b) her çağrıda (`bl`, kuyruk `b`, dolaylı `blr` / `br`) hâlâ giriş değeri taşıyanlar. Kapanış: `T(f) = okunan(f) ∪ ⋃ (geçiş(f, c) ∩ T(hedef(c)))`, en küçük sabit nokta (özyinelemede hiç okunmayan yazmaç tüketilmiş sayılmaz). Hedefi bilinmeyen çağrı (dolaylı, döküm dışı adres) geçen her şeyi tüketir. İçe aktarım taslağı (dolaylı dalla biten taslak): bildirimi güvenilir kaynaktansa (Ghidra imzası / tablo), `...`'sız ve parametreleri yalın ise ilk D tamsayı yazmacı; kayan parametre varsa v'nin tamamı; değilse hepsi.
- Komut modeli güvenli yöne yuvarlar: **yazma eksik, okuma fazla** sayılır (tanınmayan komut: bütün yazmaç işlenenleri okunur, hiçbiri yazılmaz; yazarak geri alma / sonradan artırma taban yazmacı yazılmış sayılmaz). Böylece hata yalnız "tüketiyor" yönünde olabilir (kural susar).

### 5.2 Çağrı yeri düzeyinde kabul

1. Derleyici o çağrı için "too many arguments to function call" hatası vermiş (tanının konumu çağrının parantezleri içinde; en içteki çağrı).
2. Argüman sayısı C > D; makine kanıtında C ≤ 8 (hepsi yazmaçta).
3. Atılacak argümanlar yan etkisiz: çağrı, atama, `++` / `--` içermiyor. (Bellek okuması içerebilir: özgünde o okuma zaten yapılmıştı; kayıtta görünür.)
4. D ≥ 1 ise kalan ilk D argümanın hiçbiri kayan noktalı olamaz (sözdizimsel kanıt: sabit, dizgi, adres, açık dönüşüm ya da bildirimi kayan nokta anmayan yerel / parametre / önsöz adı; üye erişimi ve çağrı reddedilir). Gerekçe: Ghidra kilitlenmemiş çağrıda kayan noktalı yazmaçları parametre sırasında öne alabilir (`AARCH64.cspec`'te `q0`–`q7` girdileri x0–x7'den önce); öyle bir argüman varken "ilk D argüman = x0 … x(D−1)" eşlemesi tutmaz. D = 0'da (`__stack_chk_fail`) hizalama sorusu yok.

Reddedilen her çağrı yeri nedeniyle sayılır (`degisken`, `kanit_yok`, `tuketiyor`, `saf_degil`, `hizalama`, `yigin`, `tani_yok`).

### 5.3 Yazım ve birimin kabulü

- Metinde D. argümandan sonraki virgülden kapanış parantezine kadar silinir (satır sonları korunur: satır numaraları kaymaz); D = 0'da parantez içi boşalır.
- Sıra: uzlaşma GK-DÖ1 dönüşümünden ÖNCE uygulanır (arite hatası kalkınca derleyici aynı çağrının argüman tiplerini denetler; açığa çıkan tamsayı ↔ işaretçi geçişleri dönüşüm kuralına girer).
- Birim kabulü: uzlaşmalı metinle dönüşüm turu geri alınmadan bitmeli ve dönüşüm dışı hata sayısı özgün metninkinden KÜÇÜK olmalı; değilse uzlaşma geri alınır (sayılır) ve birim bugünkü yoldan (uzlaşmasız) işlenir. Böylece bayrak açıkken birim bayrak kapalıdakinden kötü olamaz.
- Kopyanın sonuna ikinci etiket satırı: `/* karadul-cagri: fazla argüman atıldı (N) */`.

### 5.4 Yanlış kabul riskleri

| Risk | Koruma | Kalan |
|---|---|---|
| Çağrılan yazmacı tüketiyor ama model görmüyor | Güvenli yöne yuvarlama; dolaylı / bilinmeyen hedef her şeyi tüketir; ölçüm kolunda Capstone ile bağımsız çapraz (ön kayıt) | Çağrılanın yığından okuduğu argüman (C ≤ 8 şartı); atlama tablosu hedefleri (dolaylı dal anında giriş değerindeki her yazmaç tüketilmiş sayılır) |
| Tablo kaydı yanlış | Tablo belgeli; GK-KT2 çaprazı | Ghidra'nın adı yanlış eşlediği taslak (ad ↔ içe aktarım eşlemesi GK-KT'nin kuralı) |
| Hizalama (kayan argüman öne geçmiş) | Koşul 4 | Sözdizimsel kanıt tip çıkarımı değildir: `typedef`'i kayan olan ad `types.h`'te ise görülmez (ad listesi `types.h`'ten alınır: uygulama notu) |
| Değişken argümanlı çağrılan tanınmamış (Apple: değişkenler yığında) | AAPCS64'te saklama alanı x0–x7'yi okur (tüketim tam); Apple'da `stack0x` izi | Ölçülür: uzlaşma yazılan çağrılanlar ↔ makine / DWARF değişken listesi (beklenti 0) |
| Atılan ifadenin yan etkisi | Koşul 3 | `volatile` bellek okuması (S8'de aranmadı) |
| K2'nin arayüz gürültüsü: özgün çağıran fazladan yazmacı gerçekten yazıyordu, aday yazmıyor | Davranış aynı (çağrılan tüketmiyor); K2 çağrılan imzasını bilmiyorsa tam yazmaç karşılaştırır | "arayüz farkı" olarak görünebilir; `fark_var` sayımında ayrı tutulur |

### 5.5 K2 ve nesne kodu sınaması

- Örneklem: uzlaşma yazılan VE derlenen işlevler (tohumlu, ≥ 30; azsa hepsi). Beklenti: kurala bağlı yeni `fark_var` 0.
- Nesne kodu: aday birim `-c` ile derlenir (çalıştırılmaz); uzlaşma yazılan çağrıda adayın çağrıdan önce yazdığı argüman yazmaçları ↔ özgünün o çağrıdan önce yazdıkları. S-A'da (`__stack_chk_fail`) özgün de aday da argüman kurmaz; S-B'de özgünün yazdığı fazla yazmaç adayda yoktur (beklenen fark; çağrılan tüketmiyor).
- Negatif kontrol: bir argüman FAZLA atılmış mutant (D − 1) K2'de `fark_var` ya da nesne kodunda eksik yazmaç olarak yakalanmalı.

## 6. Sıradaki paket adayları (boyut tahminiyle)

| Sıra | Paket | Kapattığı | Üst sınır (U; yalnız bu kalksa geçen) | Not |
|---|---|---|---|---|
| 1 | **F-1b = S-D** (geçiş: çağıranın kendi parametresi) | az → program'ın ≈ üçte biri (TAHMİN) | TAHMİN 150–300 dosya | Ön koşul: çağrı yeri ↔ makine çağrısı eşlemesi gerekmez ("bütün çağrılarda aynı durum" koşulu); çağıranın başlığı eksikse S-C ile zincir |
| 2 | **F-1c = S-C** (tanıma parametre eklemek) | çok → program'ın kalanı | TAHMİN 40–80 dosya | Tanımın kopyası da değişir; tip iddiası `undefined8`; GK-VA2 ile sıra |
| 3 | GK-VA2 (S-F) | 2 203 hata | 154 dosya (tek başına); S-A ile 360 | GK-VA1 §11'de adım adım plan var |
| 4 | imza işleme (S-E, S-G, S-J) | az → program'ın üçte ikisi | 726'nın kalanı | PLAN §C'nin kapısı (yanlış ad 7 415 → 9 860) çözülmeden öntanıma giremez |
| 5 | F-3 ile birlikte S-H | 80 hata | < 20 dosya | küçük |

"Çok argüman" iki katmanla (S-A + S-B) tümüyle kapansa üst sınır +408 dosya; "az argüman" tarafının dönüşüm katmanında kapanabilen kısmı yalnız S-D'dir. **Sınıfın büyük yarısı (S-E + S-F) F-1'in değil, imza işleme ve GK-VA2'nin işidir.**

## 7. İlk dilimin ölçümünden sonra (ön kayıttan SONRA eklenen bölüm; yukarıdaki metin değişmedi, yalnız S-C satırının büyüklüğü ölçümle dolduruldu)

- Uygulamada tasarıma göre iki inceltme (ikisi de güvenli yönde ya da kapsam içinde; `cagri_uzlasma.py`): (1) §5.2 koşul 4: kalan argümandaki çağrı, çağrılanın önsöz bildirimi kayan sözcük anmıyorsa kabul edilir (bildirimi görülmeyen çağrı reddedilir); (2) §5.1 akış: sistem çağrısı (`svc`) argüman yazmaçlarını örtük okur, bilinmeyen hedefli çağrı sayılır.
- S-A beklendiği gibi kapandı: 1 209 hatanın 1 199'una uzlaşma yazıldı; yalnız bu hata kalan 167 dosyanın 167'si derleniyor.
- **S-B küçük, S-C büyük çıktı.** "Çok → program" 1 651 çağrı yerinin (değişken argümanlılar dahil) yalnız 264'ünde çağrılan fazladan yazmacı tüketmiyor (237'sine uzlaşma yazıldı); 1 338'inde çağrılan o yazmacı tüketiyor: yani Ghidra'nın TANIMI kısa. Kanıtsız "fazlayı at" kuralı bu 1 338 çağrıda gerçek bir argümanı atardı: makine kanıtı şartı sınıfın beşte dördünde kuralı durduruyor.
- Sonuç: "çok argüman → program" büyük ölçüde "az argüman"ın (S-E) yansımasıdır: iç çağrı yerinde argüman düşünce dıştaki işlevin parametresi kullanılmıyor görünüyor ve başlıktan çıkıyor. İkisinin ortak çaresi çağrılan imzasının Ghidra'da kilitlenmesi (imza işleme); EV kolunda (yön gösterici) çok → program (sabit) 1 397 → 315, az → program (sabit) 2 827 → 1 562.
- Paket sırası güncellendi: S-C (tanıma parametre eklemek) TAHMİN 40–80 dosyadan büyük olabilir (yalnız "çok → program (sabit)" kalan dosya 209); ama S-C tek başına tanımın GÖVDESİNİ onarmaz (gövdede o parametrenin kullanımı yok): derlenir, davranış kanıtı K2'de düşer. Öncelik imza işleme hattının kapısında (PLAN §C).
