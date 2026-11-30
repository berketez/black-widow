# GK-E ön tasarımı v1 — Onuncu Adam raporu (özet kayıt)

**Tarih:** 2026-11-30. **Kim:** tenth-man ajanı (Astra GPT-6.2, `xhigh`; iki codex çağrısı, ikisi de çıkış 0, ≈ 5 dk; ajan S4, S5, S6'yı ve istatistik maddelerinin bir kısmını codex'in dışında ekledi). **Karşı çıkılan:** `GK-E_ON_TASARIM.md` v1 (commit `3108c7fd`). **Bu dosya** ajanın dönüş raporunun ana oturumca yazılmış özetidir (ham çıktılar `/tmp`'deydi, kalıcı değil). Ana oturumun hükmü: A-47; kabul edilen değişiklikler `GK-E_ON_TASARIM.md` §9.

## Hüküm (ajanın)

Bugünkü hâliyle K2 damga yazmamalı, yalnız kanıt satırı yazmalı. v1'in "ölçülmüş kaçırma sınırı"nı üç bacak ölçüyor (tanıklı mutant, yapım gereği mutant, belirsiz örneklemi); üçü de aynı gözlem modelini paylaşıyor. En pahalı yanlış kabul sınıfları bu yüzden hiçbir zeminde görünmüyor.

## Altı soruya karşı savlar (kısaltılmış)

1. **Gevşetme formülde.** İki damgayı ayırmak dürüst; ama A-43 Ç-3 "eşik gevşetilmez, sayı üst sınır diye okunur" derken v1 sıkı okumayı yalnız raporlanan satıra indiriyor ve kapıyı model incelemesiyle düzeltilmiş sayıya bağlıyor. Eşdeğer mutantlar ≈ %10 ise sıkı okuma hiçbir zaman ≤ 0,01 olmaz: doğru sonuç "K2 kanıt satırı yazar"dır. "Sınandı" damgası analistin okumasını bıraktırıyorsa iki katman görüntüden ibarettir; bıraktırmıyorsa damga zaten kanıt satırıdır.
2. **Tanıklı zemin döngüsel.** Yüz kat bütçe yalnız girdi uzayını büyütür, gözlem modelini değiştirmez. Belirsiz örnekleminde bulunan tanığı da aynı motor doğrular. Yapım gereği mutantlar yalnız tasarımcının düşündüğü kanalı (dönüş değeri) sınar.
3. **Formül iyimser** (aşağıda).
4. **Kapsam kapısı değere kör ve yapım gereği kümeyi kendi kendini doğrular kılıyor:** tuzak `if` dal olarak kalırsa kapı iki yönü de ister; tetiklenirse `geçmedi`, tetiklenmezse `hükümsüz`; yanlış kabul yapı gereği 0 çıkar, yani küme kapıyı ölçer. Gerçek açık dalsız kodda: `cset`, `csel`, `cinc`, `ccmp`, `fcsel` dal sayılmıyor.
5. **Çağrı modeli** çağrılanın okuduğu çerçeve içeriğini karşılaştırmıyor, yenileme komşu yereli siliyor, yığın argümanları görünmüyor, çağrılan imzası decompiler tahmininden geliyor. v1 yenileme kuralının yalnız yanlış ret yönünü yazmış.
6. **Hiç görülmeyen:** (a) taban oran ve onarım döngüsü: mutant ölçümü P(geçti | bozuk) verir; damganın anlamı P(bozuk | geçti, ürün adayı). Model onarımı "geçmedi + karşı örnek" geri bildirimiyle K2'ye karşı seçilir; decompiler hataları sistematiktir. (b) "Arayüz sınırı" savı yanlış: çağrılanın dönüş genişliği hatası çağıranın sınamasında görünmez. (c) "Özgün kodu yürütmek her zaman sağlamdır" cümlesi gerçek işlemciye göre değil, yalnız SLEIGH'e göre doğru.

## Somut yanlış kabul senaryoları

| No | Özgün ↔ aday | Kaçtığı kural |
|---|---|---|
| S1 | Yerel `buf`'a "ab" ↔ "ac" yazılır; ikisi de `write(fd, buf, 2)` çağırır | Çerçeve içi yazmalar gözlenmiyor; çağrıda yalnız yazmaçlar karşılaştırılıyor. 16 bayttan büyük yapının değerle geçirilmesi de aynı sınıf |
| S2 | `y = 7` ↔ `y = 9`; ikisi de `h(&x)` çağırır, sonra `y`'yi döndürür (`x` ve `y` komşu) | "Çerçeve tepesine kadar yenile" `y`'yi de yeniler; iki taraf aynı yapay değeri okur |
| S3 | Dokuzuncu (yığındaki) argüman 7 ↔ 9; ya da çağrılan imzası tahmini tek argüman derken özgün `x1`'i de kullanıyor; ya da `size_t` dönüş `int` diye bildirilmiş | Giden yığın argümanı gözlenmiyor; imzaya göre maskeleme |
| S4 | `if (!p) return -1; n = p->len;` ↔ `n = p->len; if (!p) return -1;` | Tembel bellek 0 adresinden değer döndürür; gerçekte aday çöker |
| S5 | `*p = 1; *q = 2; return *p;` ↔ `…; return 1;` | İşaretçi argümanlar hep ayrı bölgeleri gösteriyor; `p == q` hiç denenmiyor |
| S6 | `fmaxnm` ↔ `fmax` | Ghidra 12.1.2 `AARCH64neon.sinc`'te iki komutun P-code gövdesi aynı (ajan ve ana oturum ayrı ayrı doğruladı); gerçek işlemcide NaN ve ±0'da ayrışırlar. K3 de aynı P-code'u kullanır |

Ek: `volatile` / atomik / bariyer komutları (`ldar`, `stlr`, `ldxr`, `dmb`) içeren işlevler `hükümsüz` olmalı.

## Eşik formülüne itirazlar

- Formül kaçırma oranını sınırlar; damganın anlamı kabul edilenler içindeki yanlış payıdır. Kolay öldürülen mutant eklemek R'yi büyütüp oranı düşürür, damganın yanlış payını değiştirmez.
- R model hatasıyla şişebilir (eşdeğer mutantın yanlış reddi R'ye yazılır): R "tanıklı ret" olmalı.
- "Model hükmü: eşdeğer" hatasız sayılıyor; inceleme hatası %10 ise w + k = 1 olan örneklem gerçekte ≈ 11 / 100'dür.
- m = 100 sınırda ve sonuç güven düzeyi / taraf seçimine bağlı (örnek R = 800, W = 1, U = 200: tek taraflı %95'te w + k = 0 → %0,78, 1 → %1,21; çift taraflıda 0 bile → %1,05; sıkı okuma %20,1).
- Tabakalama yok (program × boy kovası × işleç); sonlu küme için hipergeometrik sınır; aynı işlevin mutantları bağımsız değil.
- N2 = 218 ile koşul sağlanamaz: 0 / n'nin Wilson üst sınırı ≤ 0,01 için tek taraflıda n ≥ 268, çift taraflıda n ≥ 381.

## Bağımsız zemin

Bugün uygulanmış bağımsız bir arm64 tanık zemini yok (K3 de aynı P-code'u paylaşır). Adaylar: (a) kaynak / ara gösterim düzeyinde SMT ile mutant etiketi (CBMC, alive-tv; kurulum gerekir); (b) ikinci saf yorumlayıcıyla çapraz denetim (A-46 Ghidra için yazıldı); (c) yalnız ölçüm için kaynağı elde olan mutantların korumalı kabukta yerel çalıştırılması (A-23'e aykırı; Berke'nin açık istisnası gerekir).

## Karşı tez ve bedeli

"K2 damga yazmaz; damga yalnız `bayt_eş` ve SMT'nin." En güçlü hâli: ölçülemeyen yanlış kabul sınıfı varken damgaya rakam eklemek, ölçümün görmediği hatayı ölçülmüş güvenle sunmaktır; K2'nin sağlam tarafı karşı örnektir. **Bedeli:** damga kapsamı mac %9,0 / Debian %2,5'te kalır; tasarım §3.6 gereği B3 alamayan model onarımı çıktıya girmediği için kural değişmezse model onarım yolu fiilen kapanır.

## Değişmesi şart denenler (öncelik sırasıyla)

1. Gözlenebilirlere çağrılanın okuyabildiği her şey; çerçeve işaretçisi kanonikleştirmesi; nesne sınırı bilinmiyorsa `hükümsüz`.
2. İmza ve kuyruk dalı sınırı adaydan ve decompiler tahmininden bağımsız.
3. Kapsam kapısı değer ve tuzak duyarlı; tembel bellek tuzak modeller; `volatile` / atomik `hükümsüz`.
4. Eşik niceliği ve istatistiği yeniden yazılır.
5. Bağımsız zemin gelene kadar K2 yalnız kanıt satırı; küçük sınamaya S1–S6 için yapay çiftler eklenir.

## Ana oturumun değerlendirmesi

Beş maddenin beşi kabul edildi (A-47; `GK-E_ON_TASARIM.md` §9). Kabul edilmeyen tek ayrıntı: "dönüş, imzaya bakılmadan tam `x0` karşılaştırılsın" kuralı `void` işlevlerin hepsini yanlış reddeder; yerine dönüş genişliğinin **özgün ikilideki çağıranlardan** çıkarılması (G-3) kondu, çıkarılamıyorsa tam karşılaştırma. GK-E1 önce tam karşılaştırmayla ölçer; yanlış ret dökümü G-3'ün ne kadar gerektiğini gösterir.
