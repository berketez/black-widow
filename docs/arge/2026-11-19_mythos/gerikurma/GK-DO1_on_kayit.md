# GK-DÖ1 — ön kayıt (tamsayı ↔ işaretçi dönüşümü)

**Tarih:** 2026-12-02 09:2x (K5 ölçümünden, K1 / K2 denetiminden ÖNCE). Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md`. Taban `ff29706c`. Bu belgedeki eşikler sonradan değişmez; tutmayan beklenti silinmez.

## 0. Sınıflama (ölçülmüş; S8, K4; kuraldan ÖNCE)

- Girdi `ANA/s8_taban_82595172` (8 ikili, 7 127 dosya). K4 bu dalda yeniden ölçüldü (`GKDO1/olcum/K4`, 09:04–09:06, `--is 2`): **geçen 1 807** (GK-VT2'nin sayısıyla aynı; çıktı başına da aynı).
- Araç: `scripts/arge/gerikurma/donusum_olc.py sinifla` (09:12–09:15; yük altında: `uptime` 18,3 / 13,3 / 13,4 → 14,9 / 13,8 / 13,6). K4'te geçmeyen her dosya ölçüm aracının bayraklarıyla + `-fdiagnostics-print-source-range-info` yeniden derlenir; hata sayısı K4 kaydıyla 5 320 / 5 320 dosyada aynı. Çıktı `GKDO1/ozet/sinifla_s8.{md,json}` (sınıflamayı yapan `donusum.py` sha256 `797a454f…`).
- **Yöntem.** Yer, yön ve iki tip derleyicinin iletisinden (`passing … to parameter of type …`, `assigning to … from …`, `initializing … with an expression of type …`, `returning … from a function with result type …`). Genişlik: iletideki kurallı (`aka`) tip adından, hedefin veri modeliyle (`donusum.veri_modeli`: Ghidra program bilgisindeki `address_size` ve yürütülebilir biçim; S8'in sekizi de AArch64 ELF / Mach-O → LP64; tablo `donusum._TAMSAYI_TIPLERI`). Kaynak ifadenin türü: iletinin tek kaynak aralığındaki metnin belirteçlerinden (bütünü saran ayraçlar ve baştaki açık dönüşümler soyulur; üst düzeyde ikili işleç → aritmetik; `*e`, `e[i]`, `e->a` → bellek okuması; `&e` → adres alma; `f(…)` → çağrı sonucu; tek ad → işlevin parametre / yerel bildirimlerinden, önsözün veri bildirimlerinden, bildirim evreninin işlev adlarından). Çağrılanın türü: argümanı saran çağrının adı → bildirim evrenindeki kaynağı (`tanimdan` / `imza_tablosu` / `ghidra_imzasi`).
- **Kör noktalar.** (1) Yerel adlar gövdedeki bildirim satırlarından düzenli ifadeyle toplanır; satır başı bildirim biçiminde olmayan bildirim kaçar (kaçan ad `diger` olur → ret; dar yanda). (2) Ayraç içi tek tanımlayıcı bilinmeyen bir değişkense `(a) * b` açık dönüşüm sanılır (Ghidra çıktısında tek adı ayraca almak görülmedi). (3) Makro açılımındaki aralık açılım noktasını verir (S8'de dönüşüm tanısı taşıyan makro çağrısı ayrıca sayılmadı). (4) "Yalnız bu sınıf kalkarsa" üst sınırdır (derleyici `-ferror-limit=0` ile koşuyor; yine de dönüşümden sonra yeni tanı çıkabilir: iki tur kuralı bunun için).

| | Sayı |
|---|---|
| `-Wint-conversion` geçişi | **22 283** (3 559 dosyada; K4'te geçmeyen 5 320 dosyanın %66,9'u) |
| Bütün hataları dönüşüm olan dosya (üst sınır: hepsi kalkarsa geçer) | **960** (30 Kasım sayımında, K2 kolunda 804) |
| … hepsi aşağıdaki kuralın kabul ettiği | **958** |

| Eksen | Değer: geçiş (dosya) |
|---|---|
| Yer | çağrı argümanı 18 404 (3 260); atama 3 852 (1 142); dönüş 27 (18); ilkleme 0 |
| Yön | tamsayı → işaretçi 12 253 (2 533); işaretçi → tamsayı 10 030 (2 325) |
| Genişlik | aynı 22 203 (3 548); dar → geniş 47 (28); geniş → dar 33 (19); bilinmiyor 0 |
| Kaynak ifade | yerel / parametre 8 894; tekil bildirilmiş veri simgesinin değeri 5 374; dizgi sabiti 2 567; çağrı sonucu 1 258; aritmetik 1 234; bellek okuması 1 191; yerel dizinin adı 741; adres alma (`&x`) 646; işlev adı 198; sabit 0 72; **dizi biçimli veri simgesinin adı 63**; **0 dışı sabit 45** |
| Çağrılan (argümanda) | programın işlevi (tanımdan) 13 632; içe aktarılan, Ghidra imzasından 2 744; içe aktarılan, tablodan 2 028 |

En büyük sınıflar (yer / yön / kaynak / çağrılan: geçiş, dosya, yalnız bu sınıf kalkarsa geçecek dosya): argüman, tamsayı → işaretçi, yerel, program 4 680 / 1 574 / 196; argüman, işaretçi → tamsayı, yerel, program 2 832 / 933 / 39; argüman, tamsayı → işaretçi, veri değeri, içe aktarılan (Ghidra) 2 743 / 458 / 15 (çoğu `fwrite(…, _stderr)`); argüman, işaretçi → tamsayı, dizgi sabiti, program 2 549 / 1 001 / 132; argüman, tamsayı → işaretçi, veri değeri, içe aktarılan (tablo) 1 734 / 407 / 31; atama, işaretçi → tamsayı, çağrı sonucu 1 241 / 596 / 11. Tam tablo `sinifla_s8.md`.

Genişliği farklı 80 geçiş: 0 dışı sabit 42 (tamamı dar → geniş; `1`, `0xffffffff` gibi nöbetçi değerler: `signal(…, 1)`, `p = 0xffffffff`); sabit olmayan dar → geniş 5 (kaynak `int`: işaretli); geniş → dar 33 (işaretçi → `int`; 15'i 16 baytlık yerel dizinin `int` döndürülmesi).

Akraba tanılar (hata değil, uyarı; dönüştürülmez): uyumsuz işaretçi tipleri 4 363 (1 388 dosya); var olan dönüşümde işaretçi → dar tamsayı 1 062 (178); işaretçi ↔ tamsayı karşılaştırması 219 (110); var olan dönüşümde dar tamsayı → işaretçi 214 (120). Uyumsuz işlev işaretçisi ve koşullu ifade uyuşmazlığı: 0.

## 1. Kuralın tam metni (`donusum.karar_ver`; sürüm `gkdo1-1`)

Kapsam: yalnız `-Wint-conversion` HATA tanısı. Dönüşüm `(HEDEF)(ifade)` biçiminde, iletinin kaynak aralığına yazılır; HEDEF iletideki hedef tip adıdır (uydurulmaz). Aşağıdaki sırayla ilk tutan dal geçerlidir:

| Dal | Koşul | Karar |
|---|---|---|
| R6 | iletide tek kaynak aralığı yok / ileti çözülemiyor / aralıkta ayraç dengesi bozuk | ret |
| R5 | hedef tip yazılamıyor (adsız yapı, dizi tipi) | ret |
| **R1** | kaynak, **dizi biçiminde bildirilmiş veri simgesinin adı** (bildirimi görülmeyen Ghidra veri adı ve aritmetik ifadede adres olarak geçen dizi adı dahil) | **ret** |
| **R2** | kaynak **0 dışı sayısal sabit** (iki yönde; açık dönüşümle sarılı sabit dahil) | **ret** |
| R3 | kaynak ya da hedef tipin genişliği veri modelinden bilinmiyor | ret |
| **A1** | genişlikler farklı (sabit dışı) | **ayrı karar** (yazılmaz, sayılır, örneklenir) |
| K3 | kaynak sabit 0 (boş işaretçi) | kabul |
| **K1** | aynı genişlik; kaynak **yazmaç değeri**: yerel / parametre, çağrı sonucu, bellek okuması, bunların aritmetiği, tekil bildirilmiş veri simgesinin değeri | **kabul** (iki yön) |
| **K2** | aynı genişlik; yön işaretçi → tamsayı; kaynak **simgesel adres**: `&x`, dizgi sabiti, işlev adı, yerel dizinin adı | **kabul** |
| R4 | öbürleri (türü çıkarılamayan ifade) | ret |

Gönderimin başlangıç önerisinden farklar ve gerekçe:

1. **K2 eklendi (4 137 geçiş, 1 350 dosya; yalnız işaretçi → tamsayı).** Bu ifadelerde adresi Ghidra açıkça yazmış (`&`, dizgi, işlev adı, dizi tipli yerel): "değer mi adres mi" belirsizliği yok; simge bağlamada yeniden konumlanır (sayısal sabit adres değildir); dönüşüm bit değiştirmez. Ayrı dal tutuldu: Ölçüm 2'de dönüşümün suçlu olduğu çift bu daldan çıkarsa dal kapatılır.
2. **"Veri simgesinin adı" bildirim biçimine göre ikiye ayrıldı.** Tekil bildirilmiş ad (GK-VT2 kural 2–5: Ghidra'nın çıplak adla yazdığı değer okuması; `extern undefined8 _stderr;`) bellekten okunan yazmaç değeridir → K1. Dizi biçimli ad R1'de kalır. GK-VT2'den sonra R1 63 geçiş (46 dosya); bakılan örnekler dökümde dizi tipli kayıt (htop `*_class` …; tek tek denetlenmedi).
3. **R2 iki yöne genişletildi** (`(T *)0x1234` → tamsayı da sabit adrestir).
4. **Geniş → dar da A1'de** (kesme; genişletme türü sorusu yok ama Ghidra'nın 32 bit tipi yanlışsa değer kaybolur).

**Etiket:** dönüşüm yazılan birimin SON satırı `/* karadul-donusum: açık dönüşümle (N) */` (satır numaraları kaymaz). **Tur:** en çok 2. **Yakınsama:** son derlemede kuralın kabul ettiği dönüşüm tanısı kalmaması VE birimin dönüşüm dışı hata sayısının ilk derlemedekini aşmaması; yakınsamayan birim özgün metnine geri alınır (`yakinsamadi` / `yeni_hata`) ve sayılır. Reddedilen geçiş taşıyan birimde kabul edilen geçişler yine yazılır (birim derlenmez kalır; kalan hata azalır).

## 2. Ölçüm düzeni ve sabitler

- **K5** = K4 + dönüşüm (`urun_onsoz_olc.py olc --kol K5`): dönüşüm yalnız K4'te `-Wint-conversion` hatası veren birimde denenir; birim `--cikti` altındaki gölge projeye yazılır (girdi köküne yazılmaz); dönüşüm yazılmayan birimin K4 kaydı aynen alınır. B1'in tanımı ve bayraklar değişmez. A-42: önce `debian/cat` ve `debian/tree`.
- **Ölçüm 2 örneklemi:** tohum `20261202`; K5'te YENİ geçen dosyalardaki işlevlerden 200 (sekiz çıktıya havuzla orantılı, en büyük kalan; havuz 200'den küçükse hepsi); taban: K4'te zaten geçen dosyalardaki işlevlerden aynı çıktı başına adetle (o çıktının taban havuzu yetmezse hepsi). Aday derlemesi `cift_kumesi.korumali` düzeniyle kendi kökümde, ürün kipinin önsözüyle (`-include types.h -include <K4 önsözü>`; dönüşümlü birim gölgeden): K1 için `karsilastir_komut.DERLEME_PROFILLERI`'nin beş düzeyi, K2 için `k2_aday_olc.K2_PROFILI`.
- **K1:** `bayt_es_bagli` (GK-D4'ün ürün yolu; herhangi bir düzeyde geçen `geçti`). **K2:** `oykun.urun_cifti`, taban motor (GK-E3 ÖNCESİ; `oykun.py` bu dalda değişmedi), sabitleri (`N_GIRDI`, `K2_TOHUM`, bütçeler) olduğu gibi. Ghidra kuyruğu `GKDO1 …`.
- **Hüküm 7 (zorla):** kuralın R1 / R2 / A1 ile reddettiği geçişler `zorla` ile yazılır. **Sınıflamadan bilinen sınır:** bu geçişleri taşıyan dosyaların (R1 46, R2 27, A1 24) yalnız **2'si** zorla dönüşümle derlenebilir (öbürlerinde dönüşüm dışı sert hata var): gönderimin "≥ 20" örneklemi S8'de bu yolla SAĞLANAMAZ; var olan hepsi (2 dosyanın işlevleri) ölçülür. **Ek (Z2), R1'in ana sınıfı için:** "değer isteyen yerde dizi bildirimli ad" — K5'te yeni geçen ve dönüşümü `veri_simgesi_degeri` türünde olan dosyalar K3'ün önsözüyle (veri adı `extern undefined1 AD[];`: adres geçer; GK-VT2'nin "düşen 110 dosya"sının ailesi) derlenebiliyorsa aynı işlevler iki nesneyle K2'ye girer (adres geçiren ↔ değeri dönüştüren); en çok 40 işlev, aynı tohum.

## 3. Beklentiler

| | Beklenti |
|---|---|
| S0 (A-42; cat, tree) | K4'te geçip K5'te düşen 0; cat 46 → 55–57, tree 26 → 64–68 (üst sınır 57 ve 68); tutmazsa S8 koşulmaz |
| **D1** | S8 K4 1 807 → **K5 2 700–2 765** (üst sınır 1 807 + 958; ana oturumun TAHMİNİ 2 300–2 700) |
| **D2** | K4'te geçip K5'te düşen dosya **0** |
| D2b | geri alınan birim ≤ 20 (TAHMİN); ikinci tura giren birim ≤ 100 (TAHMİN) |
| **D3** | yeni geçen dosyalardaki işlevlerde K1 `geçti` payı TAHMİN %0–%8; tabanda TAHMİN %3–%20 (K1'in bütün işlevlerdeki kapsamı mac %9,0 / Debian %2,5 idi; dönüşüm isteyen işlev çağrı ve işaretçi taşır, bayt eşitliği daha seyrektir) |
| **D4** | K2 `fark_var` payı (kesin kanal; arayüz ayrı sütun): **dönüşümlü ≤ taban + 10 puan** (toplamda). Aşarsa kural reddedilir ve daraltılır (yeni ön kayıt ekiyle). TAHMİN: taban %10–%25, dönüşümlü %12–%30 (dönüşüm isteyen işlev daha karmaşık; fark dönüşümden değil gövdenin öbür kusurlarından) |
| **D5** | dönüşümün suçlu olduğu `fark_var` **0** (elle inceleme: en az 15 ya da hepsi; 0 değilse her biri daliyla yazılır) |
| **D6** | zorla örnekleminde `fark_var` payı kabul edilenlerinkinden yüksek. **Beklentim: Z1'de TUTMAZ / hükümsüz** (2 dosya; R1'in kalan üyeleri dökümde dizi tipli — adres anlamı doğru; R2'nin üyeleri küçük nöbetçi sabitler ve K2 özgün yükleme adresinde öykündüğü için konum bağımlılığını göremez). **Z2'de TUTAR** (TAHMİN: adres geçiren nesnede `fark_var` + arayüz payı, değeri dönüştüren nesnedekinden yüksek; GK-VT2 V5'te 15 çiftte 9 → 2). R1 / R2'nin gerekçesi bu durumda ölçüm değil yapıdır; sonuç ne çıkarsa yazılır |
| **D7** | belirlenimcilik: K5 iki koşu (cat + tree + bir büyük çıktı) → dönüşümlü metinler ve dönüşüm kayıtları bayt eşit |
| **D8** | mutant ≥ 12 (kuralın her dalı, ret sınıfları, tur sınırı, geri alma, etiket, veri modeli), hepsi ölür; `urun_onsoz_olc.py`'ye bakan eski tanımlar (GK-C2, GK-KT, GK-VT2) yine ölür |

## 4. Yapılmayacaklar

Kural ürüne bağlanmaz (GK-M); bayrak gevşetilmez; imza işleme (GK-AS) koşulmaz; `oykun.py` ve K1 / K2 ölçüm betikleri değiştirilmez; hiçbir ikili ya da nesne işlemcide çalıştırılmaz (A-46); K2 damga yazmaz (A-47).
