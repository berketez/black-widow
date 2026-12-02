# GKE3 — GK-E3: K2'de dönmez çağrı ve bellek tuzağı kuralları (kabul yönlü; ayrı ön kayıt + N1; A-41, A-46, A-47, A-48; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-45, **A-46, A-47, A-48**), `docs/arge/2026-11-19_mythos/gerikurma/GK-E_ON_TASARIM.md` (§9 bağlayıcı; G-5), `gerikurma/GK-E_ONUNCU_ADAM.md`, `gerikurma/GK-E1.md`, **`gerikurma/GK-E2.md` (tamamı; "`fark_var`'ların sınıflaması", "GK-E3 için notlar" 1–2)**, `gerikurma/GK-D4.md` (K1'de belgeli dönmez hedef kabulü: liste ve gerekçesi), `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu,karsilastir_komut}.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc}.py`.

## Neden

K2 gerçek adaylarda 200 çiftin 32'sinde karşı örnekli fark buldu. Ajanın sınıflamasına göre (13'ü elle, 19'u kalıpla: TAHMİN) yalnız 7'si adayın gerçekten farklı davrandığı satır; **25'i davranışça aynı olup modelin ayırdığı satır**:

- **15 dönmez çağrı:** özgünün derleyicisi çağrılanı dönmez saymış (`bl X` gövdenin son komutu, ya da `bl X`'ten sonra ilgisiz blok); adayın bildirimi bunu taşımadığı için aday `b X` (kuyruk) yazıyor ya da çağrıdan sonra sürüyor. Motor çağrıyı yürütmediği (yapay dönüş) için iki taraf ayrışıyor.
- **10 bellek tuzağı sınıfı:** iki taraf da ilk komutlarda geçersiz belleğe erişip duruyor, ama C'nin belirsiz değerlendirme sırası yüzünden ilk erişim farklı işaretçiden: biri boş sayfa, öbürü eşlenmemiş adres. Motor tuzak sınıfını gözlenebilir saydığı için fark diyor.

Bu yanlış retler K2'nin sinyalini boğuyor (32'de 7). Bu paket iki kuralı yazar. İkisi de **kabul yönlüdür** (bir `fark_var`'ı kaldırır): A-48 gereği ayrı ön kayıt ve yanlış kabul ölçümü (N1) olmadan girmez.

## Ana oturumun hükümleri

1. **Önce doğrula (kod yazmadan):** 32 `fark_var`'ın kalıpla sınıflanan 19'unu elle incele (GK-E2'nin aracı `GKE2/incele/incele.py`); sınıf sayılarını düzelt. Kurallar bu düzeltilmiş sayıma göre yazılır. 7 gerçek fark listesi (çıktı, işlev, girdi) ön kayda girer: **bu çiftler kurallardan sonra da `fark_var` kalmalıdır.**
2. **Dönmez çağrı kuralı — dar yaz, her dalını test et:**
   - **D-son (yapısal):** özgün tarafta `bl X` gövdenin son komutuysa (motor bugün `dönmez` olayı üretiyor) ve aday aynı noktada **aynı hedefe aynı gözlenebilir argümanlarla** `b X` ya da `bl X` yazıyorsa, karşılaştırma o çağrıda biter; adayın çağrıdan sonraki davranışı karşılaştırılmaz.
   - **D-tablo (belgeli):** X belgeli dönmez içe aktarımsa (GK-D4'ün listesi; **tek tanım**: `karsilastir_komut.py`'den içe aktar, kopyalama) iki tarafta da X çağrısından sonrası karşılaştırılmaz; çağrıya kadar olan olaylar ve çağrının argümanları eşit olmalı.
   - **Yerel dönmez işlevler** (`xalloc_die`, htop `fail` gibi; gövde ortasında): kural YAZMA. Kaç çiftin bu sınıfta kaldığını say ve özgün ikiliden çıkarım yolunu öner (bütün yolları dönmez çağrıyla biten işlev).
   - Kural yalnız **aynı hedef + aynı argüman** eşitken uygulanır. Hedef farklıysa, argüman farklıysa, çağrıdan ÖNCE fark varsa `fark_var` kalır.
3. **Bellek tuzağı kuralı:** iki taraf da **bellek erişim tuzağıyla** (boş sayfa ya da eşlenmemiş adres; okuma ya da yazma) bitiyorsa ve tuzağa kadarki gözlenebilir olaylar eşitse tuzak sınıfı farkı `fark_var` sayılmaz. Korunacaklar: bir taraf tuzak, öbürü dönüş / çağrı → `fark_var` (G-5; S4 ön kayıttaki hükmünü vermeye devam eder); `brk` / `udf` tuzağı ↔ bellek tuzağı → `fark_var`; salt okunur belleğe yazma ayrı sınıf kalır (gerekçesini yaz). Bu kuralla kapanan satırın etiketi `fark_yok` değil **ayrı bir kanıt satırı** olmalı (ör. `fark_yok:iki_taraf_tuzak`): iki tarafın da hemen tuzağa düştüğü girdi zayıf kanıttır, raporda ayrı sayılır.
4. **N1 — yanlış kabul ölçümü (zorunlu; iki katman):**
   - (a) **Var olan bozuk çiftler:** GK-E1'in küçük sınaması (`k2_kucuk_olc.py`; N1, P(a), P(b)) ve GK-E2'nin `n1` kolu kurallardan önce → sonra, çift çift. `fark_var → fark_yok` geçişi **0 beklenir**; her geçiş tek tek incelenir ve yazılır. İncelemede gerçek fark çıkan tek geçiş kuralı düşürür: DUR.
   - (b) **Kurala özgü yapay çiftler** (GK-D4'ün dürüst sınırını tekrarlamamak için: kuralın belirleyici olduğu N1 hücresi 0 olmamalı). En az: aynı son-çağrı ama farklı hedef; aynı hedef farklı argüman; çağrıdan önce farklı yan etki (bellek yazması / başka çağrı); özgün tuzak ↔ aday dönüş; `brk` ↔ bellek tuzağı; tuzaktan önce farklı çağrı; D-tablo dışı (dönen) içe aktarımdan sonra farklı davranış. Hepsi `fark_var` kalmalı. Olumlu eşleri de yaz (kuralın kabul etmesi gereken biçimler).
5. **Ölçüm (GK-E2'nin iki ölçümü, aynı tohum, aynı nesneler: `GKD/gke2_aday/`; yeniden derleme yok):** Ölçüm 1 (K1'in bayt eşit dediği 200 işlev): `fark_var` 0 kalır. Ölçüm 2 (200 gerçek aday): `fark_var` 32 → beklentin; **7 gerçek fark `fark_var` kalır** (hüküm 1'in düzeltilmiş listesi); hüküm değişen her çift, hangi kuralla değiştiği yazılır. İki koşu birebir (belirlenimcilik).
6. **A-46 aynen:** yalnız P-code yorumlama; hiçbir hedef ikili çalıştırılmaz. **A-47 aynen:** K2 damga yazmaz; bu kurallar yalnız `fark_var`'ı daraltır.
7. **Ghidra kuyruğu:** öykünme koşuları `~/karadul_olcum/ghidra_kuyruk.sh GKE3 <etiket> <komut>`; aynı anda en çok bir koşun.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-E3_on_kayit.md`)

Kuralların tam metni (dalları), sabitler, düzeltilmiş sınıf sayımı ve 7 (ya da düzeltilmiş sayıda) gerçek fark listesi. R1 Ölçüm 1 `fark_var` 0 / 200. R2 Ölçüm 2 `fark_var` 32 → beklentin (kural kural). R3 gerçek fark çiftlerinin hepsi `fark_var` kalır. R4 N1 (a): `fark_var → fark_yok` geçişi 0. R5 N1 (b): yapay olumsuz çiftlerin hepsi `fark_var`, olumlu çiftlerin hepsi kabul. R6 S1–S6 ön kayıtlı hükümlerini korur. R7 iki koşu birebir. R8 yeni mutant ≥ 10 (her kural dalı), hepsi ölür; GK-E1 (17) ve GK-E2 (19) mutantları yine ölür.

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/oykun.py` (iki kural ve yeni kanıt satırı), `yerlestir.py` / `goruntu.py` (yalnız kural gerektiriyorsa; gerekçesini yaz), `scripts/arge/gerikurma/k2_aday_olc.py` ve `k2_kucuk_olc.py` (yeni sütunlar, önce / sonra kıyası), `tests/test_gk_e1_oykun.py` ve `tests/test_gk_e2_urun_yolu.py` (bayatlayan), yeni `tests/test_gk_e3_kurallar.py`, `scripts/measurement/mutation_specs_gk_e1.json` ve `mutation_specs_gk_e2.json` (bayatlayan metin), yeni `scripts/measurement/mutation_specs_gk_e3.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-E3.md` (ilerleme dosyası) ve `GK-E3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKE3/`.

## Dokunma

`karadul/reconstruction/gerikurma/{karsilastir_komut,bildirim,tip_kumesi,imza_tablosu,__init__}.py` (yalnız içe aktar; `bildirim.py` GK-VT2'nin elinde), `karadul/reconstruction/c_project_builder.py`, `karadul/ghidra/`, `karadul/config.py`, `scripts/arge/gerikurma/` altındaki öbür betikler, `GKD/`, `GKE1/`, `GKE2/`, `ANA/` altındaki var olan dosyalar.

## Sıra

1. 19 çiftin elle incelemesi; düzeltilmiş sınıf sayımı. 2. Ön kayıt → commit. 3. Dönmez çağrı kuralı + testleri + yapay çiftleri → commit. 4. Bellek tuzağı kuralı + testleri + yapay çiftleri → commit. 5. N1 (a), (b). 6. Ölçüm 1, Ölçüm 2 (iki koşu). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: Ölçüm 2'de `fark_var` / arayüz / `fark_yok` (alt satırıyla: iki taraf tuzak) / `hükümsüz` önce → sonra (mac, Debian); Ölçüm 1'de `fark_var`; N1'de `fark_var → fark_yok` geçişi. Sonra: düzeltilmiş sınıf sayımı (elle incelenen 32), R1–R8, kuralların son metni, hüküm değişen çiftlerin listesi (kural kural), yerel dönmez sınıfında kalan çift sayısı ve önerin, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
