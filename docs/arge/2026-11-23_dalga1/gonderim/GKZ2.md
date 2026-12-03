# GKZ2 — GK-Z2: K2'nin bağımsız zemininde üçüncü program — redis'in süreç içi birim testleri (PLAN D-3; A-46, A-47, A-49, A-50; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (**A-46, A-47, A-49'un altı koşulu, A-50'nin (2) maddesi**), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (**D** ve "Üçüncü program kararı"), `docs/arge/2026-11-19_mythos/gerikurma/GK-Z1.md` ve `GK-Z1_on_kayit.md` (korumalı kabuk, yoklama tablosu, tanık üretimi, **5 GB olayı**), `gerikurma/GK-E4a.md` (özellikle "GK-E4b için öneri", "Üretecin bilinen sınırları", "A-49'un altı koşulu … nasıl sağlandı", "Temizlik ve ayak izi"), `scripts/arge/gerikurma/{zemin_korumali,zemin_olc}.py`, `tests/test_gk_z1_zemin.py`.

## Neden

"Sınandı" damgasının açılması (D-4, D-5) üç programda ayrı ayrı ≥ 299 hükümlü tanık ister. Bugün iki program var (zstd, sqlite3); zstd'nin işlev evreni tükendi. Berke üçüncü program kararını ana oturuma bıraktı: **redis 8.0.2** (`~/karadul_olcum/kimlik_v1/x_redis/redis-8.0.2`; kaynağı elimizde, kendimiz derliyoruz), yalnız **süreç içi birim testleri** (`REDIS_TEST` ile derleme; `redis-server test <ad>`: ziplist, quicklist, intset, zipmap, sha1, util, endianconv, crc64, zmalloc, sds, mstr, dict, listpack, kvstore, ebuckets). Tcl ile sunucu açan bütünleşik testler **koşulmaz, sayılır** (yerel soket de ağdır).

Bu paket YOKLAMADIR (GK-Z1'in redis karşılığı): zemin kurulur, tanık verimi ve K2 hükmü küçük örneklemde ölçülür. Tam ölçüm (299 tanık) GK-E4b'nin işi.

## Ana oturumun hükümleri

1. **A-49'un altı koşulu aynen** (korumalı kabuk; ağ kapalı; yazma yalnız koşu kökünde; yalnız kendi derlediğimiz program; yalnız ölçüm; kayıt). Her koşulu redis için nasıl sağladığını ilerleme dosyasına yaz (GK-E4a'nın bölümü örnek). `redis-server test <ad>` alt komutunun ağ / soket / dosya açıp açmadığını ÖNCE kaynaktan oku (her test için: açtığı dosyalar, `fork`, zamanlayıcı, rastgelelik tohumu), sonra korumalı kabukta koşup kabuğun ret kayıtlarından doğrula. Ağa ya da koşu kökü dışına yazmaya uzanan test listeden çıkar ve sayılır. **Ağa çıkan test 0** kabul ölçütüdür.
2. **Derleme:** kaynak ağacına YAZMA: `cp -c` (APFS klonu) ile koşu köküne kopyala, orada derle. `REDIS_TEST` derlemesi için gereken bayrakları `Makefile`'dan oku (bellekten yazma). Bağımlılık indirilmez, paket kurulmaz; ağaçla gelen `deps/` yeterli değilse DUR ve bildir. Derleme profili GK-Z1 / GK-E4a'nın zstd ve sqlite3 için kullandığıyla aynı ilkede (en iyileme düzeyi, hedef üçlüsü; ne seçtiğini ve nedenini yaz). Derleme işleri eşzamanlı en çok 4.
3. **Yoklama tablosu (GK-Z1 hüküm 3'ün karşılığı):** test adı başına: süre, geçti / kaldı, belirlenimci mi (iki koşu aynı çıktı), kapsadığı işlev sayısı (kaynak dosyadan TAHMİN değil: mümkünse kapsam ölçümüyle; değilse "ölçülmedi" yaz), ağ / dosya davranışı. Yüke / süreye duyarlı test (sqlite3'te görüldü) işaretlenir ve tanık üretiminden çıkarılır.
4. **İşlev evreni:** birim testlerin gerçekten çalıştırdığı kaynak dosyalardaki işlevler (veri yapısı modülleri). Evrenin büyüklüğünü ve GK-E4a'nın seçim ölçütüne uyan işlev sayısını yaz. **Dürüst sınır:** evren küçükse (299 hükümlü tanığa yetmeyecekse) bunu sayıyla söyle; dördüncü aday (gnupg `t-*`) bu paketin işi DEĞİL.
5. **Tanık üretimi (küçük; A-42):** GK-Z1 / GK-E4a'nın düzeneğiyle (`zemin_olc.py`; redis için gereken uyarlama yeni `zemin_redis.py`'de) en az 60 işlev-mutantı; mutant öldürme oranı (test takımı farkı görüyor mu), hükümlü tanık verimi. Üretim hızını (işlev-mutantı başına sn) ve 299 hükümlü tanık için süre TAHMİNİNİ yaz. **Disk:** her mutantın nesnesi iş bitince silinir; koşu kökü hiçbir anda 5 GB'ı geçmez (GK-Z1 olayı: sqlite3 üretimi sınırı aşmıştı; kotayı betikte uygula, GK-E4a'nın yazma kotası örnek).
6. **Tanıklarda K2:** bugünkü motorla (main; GK-E4a'nın dondurulmuş eşiği) hüküm dağılımı: `fark_var` (doğru ret), `fark_yok` (yanlış kabul: her biri elle incelenir ve sınıflanır), `hükümsüz` (nedeniyle). Ghidra kuyruğundan. K2 damga yazmaz (A-47). Motoru DEĞİŞTİRME: bulduğun kusur öneri olarak yazılır (GK-E5'in girdisi).
7. Depoya redis kaynağı, mutant metni ya da nesne girmez: yalnız betik, sayı ve sınıf.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-Z2_on_kayit.md`)

Yoklama tablosu yazıldıktan sonra: R1 koşulan birim test sayısı / listedeki 15; ağa çıkan 0; koşulmayan bütünleşik test sayısı (yalnız sayım). R2 belirlenimci test payı. R3 işlev evreni (ölçüte uyan işlev). R4 mutant öldürme oranı beklentin. R5 hükümlü tanık verimi beklentin (zstd %8,5–%9,7; sqlite3 %22–%26). R6 K2 yanlış kabulü: beklentin ve tek taraflı %95 üst sınırı (n küçük: sınırı yaz, hüküm çıkarma). R7 iki koşuda tanık kümesi ve hüküm imzası eşit. R8 koşu kökünün tepe boyutu < 5 GB. R9 299 hükümlü tanık için süre tahmini ve evrenin yetip yetmediği.

## Yazabileceğin dosyalar

`scripts/arge/gerikurma/zemin_olc.py` ve `zemin_korumali.py` (yalnız redis için gereken genelleme; zstd / sqlite3 davranışı değişmemeli: GK-Z1 ve GK-E4a testleri yine geçer); yeni `scripts/arge/gerikurma/zemin_redis.py`; `tests/test_gk_z1_zemin.py` (bayatlayan), yeni `tests/test_gk_z2_redis.py`; yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-Z2.md` (ilerleme) ve `GK-Z2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ2/`.

## Dokunma

`karadul/reconstruction/gerikurma/` (öykünme motoru dahil: yalnız çağır), `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc}.py` (GK-E5'in dosyaları), `~/karadul_olcum/kimlik_v1/` (salt okunur kaynak), `GKZ1/`, `GKE4A/`, `ANA/`.

## Sıra

1. Kaynaktan test envanteri (ağ / dosya davranışı). 2. Klon + `REDIS_TEST` derlemesi. 3. Korumalı kabukta yoklama tablosu (iki koşu). 4. Ön kayıt → commit. 5. `zemin_redis.py` + testler → commit. 6. Tanık üretimi (kotalı). 7. K2 (Ghidra kuyruğu) + `fark_yok` incelemesi. 8. İkinci koşu (R7). 9. Tam takım. 10. Temizlik.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır: koşulan birim test / 15, ağa çıkan test (0 olmalı), işlev-mutantı sayısı, mutant öldürme oranı, hükümlü tanık sayısı ve verimi, K2 yanlış kabulü (k / n ve üst sınır). Sonra: yoklama tablosu, A-49'un altı koşulunun redis'te nasıl sağlandığı, işlev evreni ve 299 tanığa yetip yetmediği, R1–R9, `fark_yok` tanıklarının sınıfları, `hükümsüz` nedenleri, motor için öneriler (GK-E5), süre tahmini, test sayıları, commit listesi, koşu kökü, tepe disk boyutu, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
