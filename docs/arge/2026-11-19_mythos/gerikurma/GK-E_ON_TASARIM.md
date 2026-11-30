# GK-E ön tasarımı — K2 (öykünme) neyi, hangi zeminde, hangi birimle ölçer

**Tarih:** 2026-11-30 (ana oturum). **Durum:** v1 + Onuncu Adam turu (2026-11-30) → **A-47 ile bağlandı**; v1'in §1.3 eşik formülü ve §2.2–§3 kuralları aşağıdaki "§9 Onuncu Adam sonrası" bölümüyle DEĞİŞTİ (v1 metni kayıt için duruyor). **Dayanak:** A-46 (Berke: öykünme beş koşulla serbest), A-43 Ç-2 / Ç-3, A-45, `KAYNAK_TARAMASI.md` B-2 / B-4, `GK-D.md` "GK-E için notlar", `K1_INCELEME.md`. **Kapsam:** `DURUM.md` "28 Kasım kapanışı"nın 1 numaralı işi (GK-E'den önce iki tasarım sorusu). Bu belgedeki hiçbir oran ölçülmedi; hepsi GK-E'nin ön kayıtlı ölçümüdür.

## 0. Berke için (sade anlatım)

- **Sorun.** Yeniden derlediğimiz işlevin özgünle "aynı davrandığını" bugün yalnız bayt eşitliğiyle söyleyebiliyoruz: mac'te işlevlerin %9,0'ı, Debian'da %2,5'i. Derleyici ya da ayarı tutmayınca baytlar tutmaz; kod doğru olsa bile.
- **Öykünme ne yapar.** İki işlevi (özgün ve yeniden derlenen) Ghidra'nın yorumlayıcısında aynı girdilerle adım adım hesaplatır ve gözlenebilen her şeyi karşılaştırır: döndürdüğü değer, belleğe yazdıkları, hangi işlevi hangi argümanla çağırdığı. Bir girdide fark çıkarsa o girdi somut karşı örnektir: "eşdeğer değil" hükmü kesindir.
- **Zayıf yanı.** "Fark görmedim" ispat değildir; sınamadır. İki terazi gibi düşün: aynı yüz ağırlığı iki teraziye koyup aynı sonucu görmek, terazilerin her ağırlıkta aynı tartacağını göstermez.
- **Bu belgenin üç kararı.**
  1. Çıktıda iki ayrı damga olacak: **"kanıtlı eşdeğer"** (bayt eşit ya da matematiksel ispat) ve **"sınandı, fark bulunamadı"** (öykünme). İkisi hiçbir sayıda toplanmaz. Okuyan neye güvendiğini bilir.
  2. Öykünmenin ne sıklıkta yanıldığını, **bilerek bozduğumuz** işlevlerle ölçeriz. Bozulan işlevlerin bir kısmı aslında bozulmamıştır (değişiklik davranışı etkilemez); bunları "yakalanamadı" diye saymak teraziyi haksız yere suçlar. Çözüm: bozuk olduğu **tanıkla gösterilmiş** (fark veren bir girdisi bulunmuş) işlevler üstünde ölçmek; kalanı ayrı sayıp örnekleyerek incelemek.
  3. Öykünme "geçti" demeden önce işlevin **her köşesine girmiş** olmalı (her kod bloğu en az bir kez koşmuş, her koşul iki yöne de gitmiş). Giremediyse "hükümsüz" der.
- **Risk.** Kapsam küçük çıkabilir (çok işlev "hükümsüz" kalır). Bunu ilk yüz işlevlik küçük sınama gösterir; büyük ölçüm ondan sonra.

## 1. Soru (a): K-3 eşiği K2 için hangi zeminde ölçülür

### 1.1 Sorun (B-4, Ç-3)

N1 kümesi tek noktadan bozulmuş işlevlerden kurulu; ayıklama yalnız "bir derleme düzeyinde bayt eşit çıkan" mutantları atıyor. Yazına göre geriye bütün mutantların onda biri mertebesinde **gerçekten eşdeğer** mutant kalır (TAHMİN; iki ayrı çalışmanın sayılarından kaba çıkarım). Davranışa bakan kusursuz bir denetleyici bunları kabul eder. "N1'de yanlış kabulün Wilson üst sınırı ≤ %1" koşulu bu yüzden doğru bir K2 için bile sağlanamaz; sağlanamayan eşik de bir şey ölçmez. K1 bundan etkilenmiyordu (farklı kod → ret).

### 1.2 Karar önerisi 1 — B3 iki katmana ayrılır

| Katman | Kanıt türü | Çıktıdaki damga | Dayandığı şey |
|---|---|---|---|
| **B3-K (kanıtlı)** | `bayt_eş` (K1), `smt` (K3) | "kanıtlı eşdeğer" + kanıtın koşulları (`K1_INCELEME.md` beş varsayım) | yapım gereği / ispat |
| **B3-S (sınanmış)** | `öykünme` (K2) | "sınandı: N girdi, tam kapsam, fark bulunamadı" + ölçülmüş kaçırma sınırı | ölçülmüş olasılık |

Raporlar iki sütunu ayrı verir; "eşdeğer" diye tek toplam yazılmaz. Tasarım §3.1'in "B3 bir olasılık hükmüdür" notu böylece adını alır.

### 1.3 Karar önerisi 2 — K2'nin yanlış kabulü dört ayrı zeminde ölçülür

| Zemin | Nasıl kurulur | Gerçek etiket | Neyi ölçer |
|---|---|---|---|
| **Z-T (tanıklı)** | N1'in her mutantı için **başvuru araması**: K2'nin motoru, en az 100 kat girdi, ayrı tohum ailesi, farkın bulunduğu komutlara yönlendirilmiş (özgün ↔ mutant nesne kodunun farkı fark yerini verir). Fark veren girdi bulunursa mutant "tanıklı": girdi kayda yazılır, yeniden koşularak doğrulanır | eşdeğer değil (kesin; tanık var) | K2'nin **girdi kapsamı** yüzünden kaçırdığı |
| **Z-Y (yapım gereği)** | İşlev girişine eklenen ve her çağrıda etkili olan fark: (i) kanal mutantları (her dönüşte dönüş değeri bozulur); (ii) **tuzak kapısı** mutantları: `if (koşul(param)) dönüş bozulur`, zorluk dereceli: d0 `param == SABİT`, d1 `a * param + b == SABİT`, d2 iki parametrenin ilişkisi, d3 işaretçi parametrenin gösterdiği değer | eşdeğer değil (yapım gereği; koşul girişte ve sağlanabilir) | gözlem modelinin kanalları; "çoğu girdide aynı, özel girdide farklı" kodu (tasarım §9.2 risk 3'ün ölçüsü) |
| **N2 (yabancı)** | GK-D'deki küme (özgün komut dizileri aynı olanlar dışlanmış) | eşdeğer değil (ayrı işlev) | kolay yanlış kabul |
| **Z-K (kesin)** | K3'ün karar verebildiği çiftler (GK-F geldiğinde) | ispatla eşdeğer / karşı örnekle değil | küçük, döngüsüz işlevlerde K2'nin tam hata oranı |

**Belirsiz kalan (B kümesi):** K2'nin kabul ettiği, başvuru aramasının tanık bulamadığı mutantlar. Kapsam kapısı (§3) gereği hepsinde fark yeri koşulmuştur; yani "fark yerine ulaşıldı, gözlenebilir fark çıkmadı". Bunlar ya gerçekten eşdeğerdir ya da özel değer ister. Tohumlu örneklem (m = 100) tek tek hükme bağlanır: mutasyonu bilen (beyaz kutu) bir inceleme ya tanık girdi üretir (makine doğrular → kesin yanlış kabul) ya eşdeğerlik gerekçesi yazar ("model hükmü" etiketli; A-1) ya da "karar verilemedi" der.

**Eşik formülü (ön kayda girecek):** K2'nin karar verdiği mutantlar içinde `geçmedi` = R, tanıklı kabul = W, belirsiz kabul = U; örneklemde tanık bulunan w, karar verilemeyen k.

> yanlış kabul üst sınırı = [ W + U × Wilson_üst(w + k, m) ] / ( R + W )

- Etiket koşulu: bu sınır ≤ K-3 eşiği (öneri 0,01) **ve** Z-Y'nin d0–d1 derecelerinde ve N2'de kabulün Wilson üst sınırı ≤ eşik **ve** en az 3 program. Z-Y d2–d3 raporlanır (eşik yok: bilinen kör nokta büyüklüğü).
- **Sıkı okuma da her raporda yazılır:** (W + U) / (R + W + U); yani belirsizlerin hepsi yanlış kabul sayılırsa. Ç-3'ün "sayı üst sınır diye okunur" cümlesi bu satırdır; eşik gevşetilmez, zemini tanımlanır.
- Z-K geldiğinde aynı koşul ona da uygulanır; tutmazsa B3-S damgası geri alınır.
- Koşul sağlanmazsa K2 damga yazmaz, **kanıt satırı** yazar (A-14 düzeni).
- İşlev büyüklüğü kovaları (≤ 8, 9–32, > 32 komut) ayrı satır: büyük işlevde kaçırma daha olası.

### 1.4 Bu zeminin kendi kör noktası (yazılı sınır)

Başvuru araması K2 ile **aynı gözlem modelini** kullanır. Gözlem modelinin hiç bakmadığı bir fark (ör. karşılaştırılmayan bir bellek sınıfı) tanık üretmez; o mutant Z-T'ye girmez, B'ye düşer. Yani Z-T yalnız girdi kapsamını ölçer; gözlem modelini Z-Y'nin kanal mutantları, işleç başına tanık oranı (bir mutasyon işlecinde B payı olağan dışı yüksekse model incelenir) ve B örnekleminin beyaz kutu incelemesi sınar.

## 2. Soru (b): K2'nin birimi ve çağrı modeli

### 2.1 Birim

- **Aday taraf:** tek bir K2 derleme profili (ön kayıtta; öneri `-O1` + tanımsız davranış bayrakları + işlev bölmeyi ve dışarı çıkarmayı kapatan bayraklar). K2 derleyiciden bağımsızdır; çok profil yalnız yanlış kabul fırsatını çoğaltır. Nesnede işlevden başka metin simgesi varsa (derleyici yine de böldüyse) `hükümsüz`. Adayın baytları öykünücü belleğinde boş bir adrese yazılır; başvuruları özgün ikilinin adreslerine çözülür (K1'in okuyucusu ve hedef eşlemesi yeniden kullanılır; çözülemeyen başvuru → `hükümsüz`).
- **Özgün taraf:** özgün bellek görüntüsü olduğu gibi durur; öykünücü işlevin girişinden başlar ve **gövdenin dışına çıkan doğrudan dalı izlemeye devam eder** (soğuk parça, paylaşılan kuyruk). Özgün kodu olduğu gibi yürütmek her zaman sağlamdır; yaklaşıklık yalnız çağrıyı olaya çevirirken girer.
- **Çağrı olayı:** `bl` / `blr` her zaman olaydır (hedef + argümanlar ize yazılır, yürütülmez). Gövde dışına `b`: hedef, adayın da başvurduğu bir çağrılanın girişiyse **kuyruk çağrısı olayı**; değilse yürütmeye devam.
- **Çağrı düzenine uymayan çağrılan:** çağrılanın çıktıdaki gövdesi Ghidra'nın sahte giriş değişkenlerini (`unaff_…`, `in_…`) taşıyorsa o "işlev" aslında bir parçadır (çağıranın yazmaçlarını ve çerçevesini kullanır); onu olay saymak iki tarafı sahte biçimde eşitler. Böyle bir çağrılanı çağıran işlev `hükümsüz: çağrılan çağrı düzenine uymuyor`.

### 2.2 Çağrının etkisi (Ç-2)

- Çağrı yürütülmez; dönüş değeri (tohum, çağrı sırası)'ndan türetilir, tam genişlikte (64 bit) ve sınır değerleri karışımından; çağrıda korunmayan öbür yazmaçlar rastgele bozulur.
- **Bellek yenileme:** her çağrıdan sonra, birimin kendi çerçevesi dışındaki bellek "bilinmiyor" olur: sonraki okuma (tohum, çağrı sırası, adres)'ten türetilen değeri görür (çağrıdan sonra birim kendisi yazmadıysa). İki taraf aynı adresleri paylaştığı için değerler aynıdır.
- **Dışarı verilen çerçeve adresi:** bir çağrıya, birimin çerçevesini gösteren bir işaretçi geçtiyse (çıkış parametresi), o işaretçinin gösterdiği bölge de yenilenir. İki tarafın çerçeve yerleşimi farklı olduğundan anahtar adres olamaz: (çağrı sırası, argüman sırası, işaretçiye göre ofset) kullanılır. Nesnenin boyu bilinmez; ilk sürümde bölge, işaretçiden çerçevedeki sıradaki dışarı verilmiş adrese ya da çerçeve tepesine kadardır. Bu kural doğru adayları yanlış reddedebilir: P kümelerinde nedeniyle sayılır.
- **N1'e yeni işleç:** "çağrı ötesi değer taşıma" (çağrıdan sonra yeniden okunan değer yerine çağrı öncesi kopyanın kullanılması).

### 2.3 Gözlenebilirler

1. **Dönüş değeri:** adayın C imzasındaki dönüş tipinin genişliği kadar (`void` → yok; ≤ 32 bit tip → alt bitler; kayan nokta → `v0`; küçük yapı → `x0`, `x1`; büyük yapı → `x8` üstünden bellek yazması).
2. **Bellek yazmaları:** birimin çerçevesi dışına yapılan yazmaların her çağrı olayındaki ve dönüşteki durumu (adres → değer). İki olay arasındaki yazma sırası gözlenebilir değildir (eşzamanlılık ve `volatile` modellenmez: yazılı sınır).
3. **Çağrı izi:** hedef + argüman yazmaçları. Çağrılanın imzası biliniyorsa (program işlevinin tanımı, kitaplık imza tablosu) imzanın kullandığı yazmaçlar; **bilinmiyorsa `x0`–`x7` ve `v0`–`v7`'nin tamamı** (yanlış ret üretir, yanlış kabul üretmez). Değişken sayıda argümanlı çağrı ilk sürümde `hükümsüz`.
4. **Korunan yazmaçlar:** `x19`–`x28`, `sp` dönüşte girişteki değerlerinde olmalı.
5. Değişmez veriye bakan işaretçi değerleri: adayın değişmez verisi özgün görüntüde aynı içerikle tek yerde bulunuyorsa o adrese çözülür (işaretçiler iki tarafta eşit olur); bulunmuyorsa ya da birden çok yerdeyse işaretçi içerikle kanonikleştirilir, o da olmuyorsa `hükümsüz`.

**Arayüz sınırı (etikete yazılır):** K2 işlevi **bildirilen arayüzüyle** sınar. Dönüş tipi ya da parametre sayısı yanlış bildirilmişse fark işlevin içinde görünmeyebilir; çağıranın sınamasında (çağrı dönüşü tam genişlikte rastgele olduğu için) ya da B2'nin imza tutarlılığında görünür. D-Helix'in kaçırdıklarının hepsi bu sınıftandı (B-2).

## 3. Kapsam kapısı ve girdi üreteci

- **Kapı:** K2 ancak şu koşulda `geçti` der: iki tarafın her temel bloğu en az bir girdide koşmuş **ve** her koşullu dal iki yöne de gitmiş **ve** hiçbir girdide gözlenebilir fark yok. Kapsam eksikse `hükümsüz: kapsam` (hangi blok / dal eksik, kayıtta).
- **Üreteç:** girdi yalnız argüman yazmaçları değildir; **çağrı dönüş değerleri ve tembel belleğin içeriği de girdidir** ve aynı karışımdan çekilir: 0, 1, −1, küçük sayılar, tip sınırları, iki tarafın kodundaki anlık sabitler ve ±1 komşuları, ayrılmış bir bölgeyi gösteren işaretçi benzeri değerler. Kapsam artıran girdi saklanır ve bozularak yenileri türetilir (belirlenimci; tohum ön kayıtta). Girdi bütçesi ve adım bütçesi ön kayıtta; aşım `hükümsüz`.
- Model, onarım döngüsünde girdileri ve tohumu görmez (tasarım §9.2 risk 3); kabulde kullanılan tohum döngüdekinden ayrıdır.

## 4. Yanlış ret

P(a) (aynı derleyici, ayrı düzey) ve P(b) (clang ↔ gcc) K2'nin hazır pozitif kümesidir (30 840 çift; K1 bunların %70,5 ve %96,5'ini reddediyor). K2'nin değeri burada ölçülür: `geçti` / `geçmedi` / `hükümsüz` payları, `geçmedi`'lerin (gerçekte eşdeğer çiftin reddi = model hatası) nedene göre dökümü. P'de `geçmedi` eşik taşımaz ama her sınıfı bir model kusurudur ve listelenir.

## 5. A-46 koşullarının mekanik karşılığı

| Koşul | Sınama |
|---|---|
| (1) yalnız yorumlama | Betik Ghidra'nın P-code yorumlayıcısını kullanır; yerel koda çeviren öykünücü (QEMU, Unicorn) içe aktarılmaz: durağan test (içe aktarma listesi) |
| (2) tek işlev, yalıtılmış | Öykünücü yalnız işlevin girişinden başlatılır; program girişi hiç yürütülmez |
| (3) dış çağrı / sistem çağrısı yürütülmez | `bl` / `blr` / `svc` olaydır; test: içinde `svc` olan yapay işlev `hükümsüz` verir ve yorumlayıcı o komutu yürütmez |
| (4) bütçe | adım, bellek sayfası ve süre sınırı; aşım `hükümsüz`; test |
| (5) süreç başlatan tek çağrı derleyici ve Ghidra | durağan test: denetleyici kodunda `subprocess` kullanımlarının tam listesi |

Aynı koşullar bizim derlediğimiz aday nesnelerin öykünmesinde de geçerlidir.

## 6. GK-E'nin ilk işi (A-42 küçük sınama)

Olasılık hükmü (ana oturum): **bilinmiyor** — Ghidra'nın yorumlayıcısıyla işlev çifti öykünmesi bu projede hiç denenmedi. Bu yüzden başka hiçbir şeyden önce: tek program (tree), tohumlu 100 işlev; P(c) (aynı derleme: K2 %100 `geçti` ya da `hükümsüz: kapsam` vermeli, `geçmedi` 0), o işlevlerin N1 mutantları ve P(a) çiftleri. Çıkacak dört sayı büyük ölçümün yapılıp yapılmayacağını söyler: işlev başına süre, `hükümsüz` payı ve nedenleri, P(a)'da `geçti` payı, N1'de kabul.

## 7. Onuncu Adam'a sorulanlar

1. İki katmanlı B3 (§1.2) eşiği gevşetmenin süslü bir yolu mu? Ç-3'ün sıkı okumasıyla (belirsizlerin hepsi yanlış kabul) K2 hiçbir zaman damga yazamayacaksa doğru karar "K2 yalnız kanıt satırı yazar" mı?
2. Z-T (§1.3) döngüsel mi: tanığı K2'nin kendi motoru buluyor. §1.4'teki sınır yeterince dürüst mü; gözlem modelinin kör noktasını ölçecek daha iyi bir zemin var mı?
3. Eşik formülü (§1.3) nerede iyimser? Paydası, örneklem büyüklüğü, "model hükmü" payı.
4. Kapsam kapısı (§3) yanlış güven veriyor mu (blok kapsamı ≠ değer kapsamı)? Yerine ya da yanına ne konmalı?
5. Çağrı modeli (§2.2) ve "dışarı verilen çerçeve adresi" kuralı hangi durumda yanlış **kabul** üretir?
6. Bu tasarımın hiç görmediği, bizi en çok yanıltacak şey ne?

## 8. Karar durumu

A-47 (`KARARLAR.md`): K2 şimdilik damga yazmaz. Bağlayıcı metin §9'dur.

## 9. Onuncu Adam sonrası (bağlayıcı; v1'in önüne geçer)

Tur: Astra `xhigh`, iki çağrı, ikisi de bitti; ajan codex'in dışında üç senaryo ekledi (S4–S6) ve S6'yı Ghidra'nın tanım dosyasından doğruladı; ana oturum S6'yı ayrıca doğruladı (`ghidra_12.1.2_PUBLIC/Ghidra/Processors/AARCH64/data/languages/AARCH64neon.sinc`: `fmax` ve `fmaxnm` gövdeleri aynı; gerçek işlemcide NaN ve ±0'da ayrışırlar).

### 9.1 Hüküm

1. **K2 damga yazmaz.** Çıktıları: `fark_var` (karşı örnek girdiyle; kesin ret), `fark_yok` (kanıt satırı), `hükümsüz`. "Sınanmış" damgası, gözlem modelinden bağımsız bir zeminde ölçüm yapılana kadar kapalıdır (§9.4).
2. v1'in iki katmanlı adlandırması (§1.2) durur; eşik formülü (§1.3) **yürürlükte değildir**: yeniden yazılacak (§9.3).
3. v1 §2.3'teki "arayüz sınırı" savı yanlıştı: çağrılanın dönüş genişliği hatası çağıranın sınamasında görünmez (çağrı dönüşü iki tarafa aynı yapay değer olarak verilir). Arayüz, adayın bildiriminden alınamaz.

### 9.2 Gözlem ve çağrı modelinde zorunlu değişiklikler

| No | Değişiklik | Kapattığı senaryo |
|---|---|---|
| G-1 | Her çağrı olayında, çağrılanın **okuyabildiği** bellek de karşılaştırılır: argüman yazmaçlarının gösterdiği çerçeve nesnesinin içeriği, giden yığın argüman alanı, `x8`'in gösterdiği sonuç alanı. Çerçeve nesnesinin sınırı adayın derleme bilgisinden (hata ayıklama kaydı) alınır; alınamıyorsa `hükümsüz` | S1, S3 |
| G-2 | Çağrı sonrası yenileme yalnız dışarı verilmiş **nesnenin** baytlarını yeniler; "çerçeve tepesine kadar" kuralı kalktı | S2 |
| G-3 | Çağrılanın argüman yazmaçları ve işlevin dönüş genişliği **özgün ikiliden** çıkar: çağrılanın girişte tanımlamadan okuduğu yazmaçlar; çağıranların çağrıdan sonra `x0` / `x1` / `v0`'ı okuyup okumadığı. İçe aktarılan işlevde belgeli imza tablosu (GK-KT). Hiçbiri yoksa `x0`–`x7`, `v0`–`v7` ve tam `x0` / `x1` / `v0` karşılaştırılır | S3 |
| G-4 | Korunan yazmaçlara `x29` ve `d8`–`d15` eklenir | — |
| G-5 | **Tuzak gözlenebilir olaydır:** boş sayfa ve eşlenmemiş adres erişimi iz üstünde son olaydır; tembel bellek yalnız üretecin ayırdığı bölgelerde ve özgün görüntüde geçerlidir | S4 |
| G-6 | Üreteç **örtüşen** işaretçi girdileri de üretir (iki işaretçi argümanı aynı ya da kesişen bölge) | S5 |
| G-7 | **Güvenilir komut kümesi:** P-code anlamı gerçek işlemciyle sınanmamış komut ailesi (ilk sürümde: kayan nokta en büyük / en küçük ve yuvarlama ailesi, SIMD, atomik ve özel erişimli yükleme / saklama, bellek bariyeri, sistem komutları) iki taraftan birinde varsa `hükümsüz`. Küme ön kayıtta listelenir; genişletmek ayrı ölçüm ister | S6 |
| G-8 | Kapsam kapısı koşullu seçim komutlarını (`csel`, `csinc`, `cset`, `ccmp`, `fcsel` …) dal sayar: iki sonuç da görülmeli. Karşılaştırmalarda eşitlik ve ±1 kapsamı, döngüde 0 / 1 / çok yineleme raporlanır | dalsız tuzaklar |

### 9.3 İstatistik (eşik yeniden yazılırken uyulacaklar)

Tek taraflı %95 (ön kayıtta yazılı); işlev boyu kovası başına ayrı eşik; R yalnız **tanıklı** ret (karşı örnek, değişmemiş kaynağın ikinci derlemesine karşı fark vermiyor); ispatı makinece doğrulanmamış "eşdeğer" gerekçesi kaçan sayılır; yabancı ve yapım gereği kümelerin her derecesinde en az 268 örnek (0 / n'nin tek taraflı üst sınırı ≤ 0,01 olsun diye); hem kaçırma oranı hem "kabul edilenler içinde yanlış payı" raporlanır. Taban oran uyarısı etikete yazılır: mutantlardaki oran ürün adaylarına taşınmaz (decompiler hataları ve model onarımları başka dağılımdır; onarım döngüsü K2'ye karşı seçer).

### 9.4 Bağımsız zemin (Berke'nin kararı; A-47 c)

| Aday | Ne verir | Engel |
|---|---|---|
| (i) Kendi derlediğimiz açık kaynak programların test takımını korumalı kabukta çalıştırmak (yalnız ölçüm) | Testin öldürdüğü mutant = öykünücüden ve gözlem modelinden bağımsız tanık; mutasyon sınamasının olağan yolu | A-23'e istisna |
| (ii) Kaynak / ara gösterim düzeyinde ispat aracı (CBMC, alive2) | Belirsiz mutantların "eşdeğer mi" etiketini makinece verir | paket kurma izni; döngüler sınırlı açılır |
| (iii) İkinci saf yorumlayıcıyla çapraz denetim | SLEIGH sadakatini sınar | A-46 Ghidra için yazıldı; yeni karar |

### 9.5 GK-E'nin dilimleri

| Dilim | İş | Durum |
|---|---|---|
| **GK-E1** | Öykünme motoru (yükleme, başvuru çözme, olay modeli, tuzak, bütçe), G-4 / G-5 / G-7 ve "tam yazmaç" gözlemi; küçük sınama (tree, 100 işlev: P(c), P(a), N1) + S1–S6 yapay çiftleri; A-46 sınamaları | gönderim `GKE1.md` |
| GK-E2 | G-1 / G-2 (çerçeve nesnesi) ve G-3 (özgün ikiliden arayüz) | E1'in yanlış ret dökümünden sonra |
| GK-E3 | Üreteç (G-6), kapsam kapısı (G-8), tanıklı zemin | E2'den sonra |
| GK-E4 | Tam ölçüm ve yeniden yazılmış eşik | bağımsız zemin kararından sonra |
