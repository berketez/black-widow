# GKE4A — GK-E4a: K2'nin girdi üreteci ve kapsam kapısı — bağımsız zeminde ölçülen yanlış kabulü düşürmek (A-41, A-46, A-47, A-48, A-49; **Mythos**)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-45, **A-46, A-47, A-48, A-49: altı koşul bağlayıcı**), `docs/arge/2026-11-19_mythos/gerikurma/GK-E_ON_TASARIM.md` (§1.3, §1.4, §9; G-6 üreteç, G-8 kapsam kapısı), `gerikurma/GK-E_ONUNCU_ADAM.md`, `gerikurma/GK-E1.md`, `gerikurma/GK-E2.md`, **`gerikurma/GK-E3.md` (bugün main'e girdi: dönmez çağrı ve bellek tuzağı kuralları; "girdi düzeyinde zayıflık")**, **`gerikurma/GK-Z1.md` ve `GK-Z1_on_kayit.md` (tamamı: bağımsız zemin, 14 `fark_yok` tanığının tek tek incelemesi, hükümsüz nedenleri, 5 GB olayı, Tcl notu)**, `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu,karsilastir_komut}.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc,zemin_olc,zemin_korumali}.py`.

## Neden

Bugün K2'nin (P-code öykünmesi) yanlış kabulü ilk kez öykünücüden **bağımsız** bir zeminde ölçüldü (GK-Z1; ajanın sayıları, ana oturumun küçük yeniden koşusu sürüyor): programın kendi test takımının öldürdüğü 124 mutant (zstd 80, sqlite3 44) "gerçekten farklı davranan çift"tir. K2 bunlara: `fark_var` 33, arayüz 24, **`fark_yok` 14**, `hükümsüz` 53. Hükümlü tanıklarda yanlış kabul **14 / 71 = %19,7** (tek taraflı %95 üst sınır %29,1). Bu oranla K2 damga yazamaz (A-47).

İyi haber: 14 yanlış kabulün **14'ü de girdi üreteci kusuru**; gözlem modelinin baktığı yerde kaçırdığı fark yok. 10'unda değişen yol hiç koşulmamış; 4'ünde yol koşmuş ama farkı açığa çıkaracak değer hiç üretilmemiş (eşitlik sınırı `x1 == 3`, `switch` kolları 100 ve 1010, UTF-8 devam baytı; bu sabitler işlevin kendi sabit kümesinde duruyor ama 64 girdinin hiçbirinde ilgili yazmaca düşmemiş). Ayrıca tanıkların %43'ü `hükümsüz`.

Bu paket üreteci ve kapsam kapısını yazar ve aynı zeminde yeniden ölçer. Mythos'a verildi: tasarımı açık, ölçümü kolayca kendini kandırabilir (geliştirme kümesine uydurma).

## Ana oturumun hükümleri

1. **Geliştirme / sınama ayrımı (bu paketin omurgası):**
   - **Geliştirme tanıkları:** GK-Z1'in kümesi (aynı tohum `GKZ1_TOHUM`, aynı örneklem; nesneleri silindi: `zemin_olc.py` ile yeniden üret, sayım GK-Z1'inkiyle aynı çıkmalı; çıkmazsa farkı yaz). Üreteci bunlara bakarak geliştirirsin.
   - **Sınama tanıkları:** YENİ tohumla, GK-Z1'in örneklemine girmemiş işlevlerden; **yalnız üreteç ve kapı dondurulduktan sonra** (dondurma commit'i yazılı) üretilir ve **bir kez** ölçülür. Sınama kümesine bakıp kural değiştirmek yok; değiştirirsen o küme geliştirme kümesi olur, yenisi üretilir ve bu yazılır.
   - Tanık tanımı sıkılaşır: mutant **iki koşunun ikisinde de** aynı kararlı testle ölmeli (GK-Z1'de 80 tanığın biri ikinci koşuda çökmeye döndü). Çökme / zaman aşımı yine tanık sayılmaz.
2. **Girdi üreteci (G-6).** Tasarım senin; bağlayıcı çerçeve:
   - İşlevin kendi sabitleri (karşılaştırma ivedileri, `switch` kolları, maskeler) **yönlendirilmiş** biçimde kullanılır: sabitin karşılaştırıldığı değerin kaynağı (hangi argüman yazmacı, hangi bellek sözcüğü) öykünme sırasında izlenir ve sonraki girdiler o kaynağa sabiti ve komşularını (c − 1, c, c + 1) yazar. Rastgele karışıma bırakmak bugünkü kusurdur.
   - Koşullu dallarda / koşullu seçimlerde görülmemiş yön için hedefli girdi (kapsam geri beslemeli; basit, belirlenimci; SMT yok, yeni bağımlılık yok).
   - Yapılı bellek: işaretçi argümanının gösterdiği bölgenin içeriği de yönlendirilir (tek tip bayt dizisi, sınır uzunlukları, geçerli iç işaretçi). "Bellekteki işaretçi geçersiz → erken tuzak" sınıfı ayrıca sayılır.
   - **Belirlenimci** (tohumlu), bütçeli (çift başına süre ve girdi sayısı sınırı ön kayıtta), A-46'nın beş koşulu aynen (yalnız P-code yorumlama).
3. **Kapsam kapısı (G-8).** `fark_yok` ancak ön kayıtta sabitlenen kapsam ölçütü tutuyorsa yazılır; tutmuyorsa `hükümsüz:kapsam`. Ölçüt iki tarafta komut kapsamı ve koşulluların (koşullu seçimler dahil; A-47) iki yönünün görülmesi üstünden; eşiği geliştirme kümesinde seç, gerekçesini yaz. Bu **ret / hükümsüz yönlüdür** (kabul yönlü değil); yine de bedeli ölçülür: gerçek adaylarda `fark_yok`'tan `hükümsüz`'e düşen çift sayısı.
4. **`hükümsüz` dökümü:** tanıklardaki 53 `hükümsüz`ün nedenleri (bütçe / SIMD / ayrılmış parça / çözülemeyen başvuru …) ve hangilerinin bu pakette kapanabileceği; kapananı kapat, kalanını say.
5. **Ölçümler (önce → sonra; "önce" = bugünkü main'in motoru, GK-E3 kuralları açık):**
   - **Z-geliştirme** ve **Z-sınama:** tanıklarda `fark_var` / arayüz / `fark_yok` / `hükümsüz`; yanlış kabul payı hükümlülerde ve bütün tanıklarda, tek taraflı %95 üst sınırla, program program. Kalan her `fark_yok` tanığı elle incelenir ve sınıflanır (üreteç / gözlem modeli / çağrılanın içi / başka): **üreteç dışı bir sınıf çıkarsa bu en önemli bulgudur**, öne yaz.
   - **Ölçüm 1** (K1'in bayt eşit dediği 200 işlev): `fark_var` **0 kalmalı** (yeni üreteç yanlış alarm üretmemeli). Bir tane bile çıkarsa DUR.
   - **Ölçüm 2** (200 gerçek aday): dağılım önce → sonra. Yeni çıkan `fark_var`'lardan en az 10'u elle incelenir (gerçek fark mı, üretecin ürettiği anlamsız girdinin belirtisi mi).
   - **N1** (bilinen bozuk çiftler; GK-E1 küçük sınaması ve GK-E2 `n1` kolu): `fark_var → fark_yok` geçişi 0; yakalama payı artmalı.
   - **Süre:** çift başına ortanca ve %95 (yük altında, künyeli).
   - İki koşu aynı hüküm imzası.
6. **Korumalı kabuğa kök başına yazma kotası:** GK-Z1'de tek mutant 12 GB yazdı (dosya boyu sınırı vardı, toplam kota yoktu). `zemin_korumali.py`'ye kota ekle (aşan süreç ağacı öldürülür, sonuç "kota" sınıfı), testini yaz, **tanık üretiminden önce**. Öbür altı A-49 koşulu aynen: yalnız kaynağından derlediğimiz zstd ve sqlite3, her şey sarmalayıcıdan, ağ kapalı, yalnız ölçüm.
7. **sqlite3 ve Tcl:** GK-Z1 sqlite3 takımını anaconda'nın Tcl 8.6 yorumlayıcısıyla koşturdu (sistemin 8.5'i kabukta çalışmadı). Bunun A-49'a uygunluğu Berke'ye soruldu; cevap gelene kadar sqlite3 sayılarını **ayrı sütunda** ver, bütün sonuçları "yalnız zstd" ve "zstd + sqlite3" diye iki biçimde yaz.
8. **Sayının okunuşu yazılır:** oran "test takımının öldürebildiği mutantlar" üstündedir; küçük örneklemde üst sınırla; eşik ve damga bu paketin işi DEĞİL (GK-E4b; üçüncü program kararı Berke'de).
9. **Ghidra kuyruğu:** öykünme koşuları `~/karadul_olcum/ghidra_kuyruk.sh GKE4A <etiket> <komut>`; aynı anda en çok bir koşun. Derleme / test işleri kuyruğa girmez; eşzamanlı en çok 3.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-E4a_on_kayit.md`; dondurma commit'i ayrıca)

Sabitler (tohumlar, bütçeler, kapsam eşiği: geliştirme kümesinde seçildikten sonra, sınama kümesi üretilmeden önce dondurulur). G1 geliştirme kümesinde yanlış kabul %19,7 → beklentin. G2 **sınama kümesinde** yanlış kabul (beklentin, sayıyla ve üst sınırla; ana oturumun TAHMİNİ, ölçüm değil: hükümlülerde %3–%10). G3 Ölçüm 1 `fark_var` 0 / 200. G4 N1 geçiş 0. G5 tanıklarda `hükümsüz` payı (beklentin; bugün %43). G6 Ölçüm 2'de `fark_yok` → `hükümsüz:kapsam` düşen çift sayısı (beklentin). G7 süre: çift başına ortanca (beklentin; bugün ≈ 0,2–0,5 sn). G8 iki koşu aynı imza. G9 kota testi geçer. G10 yeni mutant ≥ 15 (üretecin ve kapının her dalı), hepsi ölür; GK-E1 / E2 / E3 mutantları yine ölür (bayatlayan düzeltilir, yazılır).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/oykun.py` (üreteç, kaynak izleme, kapsam kapısı, yeni `hükümsüz` nedeni), `yerlestir.py` / `goruntu.py` (yalnız üreteç gerektiriyorsa; gerekçesini yaz), `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc,zemin_olc,zemin_korumali}.py`, `tests/test_gk_e1_oykun.py`, `tests/test_gk_e2_urun_yolu.py`, `tests/test_gk_e3_kurallar.py`, `tests/test_gk_z1_zemin.py` (bayatlayan / eklenen), yeni `tests/test_gk_e4a_uretec.py`, `scripts/measurement/mutation_specs_gk_e{1,2,3}.json` (bayatlayan), yeni `scripts/measurement/mutation_specs_gk_e4a.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-E4a.md` (ilerleme dosyası) ve `GK-E4a_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKE4A/` (tanık üretimi dahil: `zemin_olc.py`'nin sabit kökünü argüman yap; `GKZ1/` salt okunur).

## Dokunma

`karadul/reconstruction/gerikurma/{karsilastir_komut,bildirim,tip_kumesi,imza_tablosu,donusum,islev_adresi,__init__}.py` (yalnız içe aktar), `karadul/reconstruction/c_project_builder.py`, `karadul/ghidra/`, `karadul/deobfuscators/`, `karadul/config.py`, `scripts/arge/gerikurma/` altındaki öbür betikler (`code_tipi_olc.py`, `donusum_olc.py`, `urun_onsoz_olc.py`: başka paketlerin elinde), `~/karadul_olcum/kimlik_v1/` (salt okunur), `GKZ1/`, `GKD/`, `GKE1/`, `GKE2/`, `GKE3/`, `ANA/`.

## Sıra

1. Kota + testi → commit. 2. Geliştirme tanıklarının yeniden üretimi ("önce" ölçümü: GK-Z1'in sayılarıyla sağlama). 3. `hükümsüz` dökümü. 4. Ön kayıt → commit. 5. Üreteç (kaynak izleme → yönlendirilmiş sabit → kapsam geri beslemesi → yapılı bellek; her adımdan sonra geliştirme kümesinde ölç, tablo tut) + testleri → commit'ler. 6. Kapsam kapısı + testleri → commit. 7. Ölçüm 1, N1 (geriye gitme denetimi). 8. **Dondurma commit'i.** 9. Sınama tanıkları: üret, bir kez ölç. 10. Ölçüm 2, süre, ikinci koşu. 11. Mutasyon. 12. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: **sınama** tanıklarında yanlış kabul (hükümlülerde ve bütün tanıklarda; tek taraflı %95 üst sınır; yalnız zstd / zstd + sqlite3) ve geliştirme tanıklarında önce → sonra. Sonra: kalan `fark_yok` tanıklarının sınıfları (tek tek), üretecin adım adım katkı tablosu, kapsam kapısının eşiği ve bedeli, `hükümsüz` dökümü önce → sonra, Ölçüm 1 / N1 / Ölçüm 2, süre, G1–G10, incelenen yeni `fark_var`'lar, GK-E4b için öneri (eşik, üçüncü program, tam ölçümün süresi: TAHMİN, etiketli), test / mutant sayıları, commit listesi (dondurma commit'i işaretli), koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
