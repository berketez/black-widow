# GKE5b — GK-E5b: K2 (P-code öykünmesi) — üç yanlış ret sınıfı: (c-i) yerel dönmez / çağrı biçimi, (c-ii) tek taraf tuzak, (d) arayüz kanalı b (A-46, A-47, A-48, A-49; **Mythos**)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (**A-46'nın beş koşulu, A-47, A-48 (yeni kabul kuralı ayrı ön kayıt + N1 ister), A-49**), **`docs/arge/2026-11-19_mythos/gerikurma/GK-E5.md` (tamamı) ve `GK-E5_on_kayit.md` (§0.3 sayım; §3–§5 TASLAK: bu paketin başlangıcı; §6 ortak beklentiler)**, `gerikurma/GK-E_ON_TASARIM.md`, `GK-E_ONUNCU_ADAM.md`, `GK-E1.md` … `GK-E3.md` (gözlem modeli, kanallar, N1 düzeni; GK-E3 önerisi 1: yerel dönmez çıkarımı), `GK-E4a.md` (üretecin sınırları; `RB_REMOVE` kalıbı), `GK-G1.md` (K2 örneklemi; `screen_resize_cursor`: GERÇEK fark), `GK-DO1.md` (13 fark), **`gerikurma/V-I.md` (bugün main'e girdi: "K2 kabulü" bölümü — işaret onarımından sonra 11 çift arayüz kanalında duruyor)**, `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu}.py`, `scripts/arge/gerikurma/{donusum_olc,k2_aday_olc,k2_kucuk_olc}.py`. Saklı kayıtlar: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/ozet/` ve `VI/ozet/` (salt okunur).

## Neden

K2 (özgün ↔ yeniden derlenen işlevin öykünmeyle karşılaştırılması) "aynı davranıyor" hükmünün tek mekanik denetçisi; "sınandı" damgası (A-47) ona bağlı. Bugün üç sınıf doğru adayı reddediyor ya da hükmü arayüzde bırakıyor; GK-E5 bunları yalnız saydı ve taslakladı:

- **(c-i) çağrı biçimi:** gerçek aday kümelerinde sınıf "kuyruk X ↔ çağrı X" (11 çift; incelenen 5 / 5 fark değil, hepsi YEREL dönmez işlev: `xalloc_die`, htop `fail`). `_chk` dönüşümü gerçek adaylarda 0 çift.
- **(c-ii) tek taraf tuzak:** dört kümede 29 `fark_var`. Elle incelenen 5 çiftin 1'i GERÇEK FARK (mac/tmux `screen_resize_cursor`), 3'ü kesin değil. Sınıf olduğu gibi kurala bağlanamaz.
- **(d) arayüz kanalı b / d:** üç gerçek aday kümesinde kanal b içeren arayüz çifti 57, kanal d 94. V-İ açıkken 23 işaret izli çiftin 11'i bu kanala geçiyor.

Bu paketin tehlikesi kabul yönlü olması: yanlış yazılan kural gerçek farkı gizler ve "sınandı" damgasını değersizleştirir. Bu yüzden her kural ayrı ön kayıt, ayrı anahtar ve ayrı N1 ister (A-48).

## Ana oturumun hükümleri

1. **Sıra ve bağımsızlık:** üç sınıf üç ayrı kural, üç ayrı anahtar (GK-E5'in `KARADUL_K2_E5=a,b` düzenini sürdür; önerin ön kayıtta), üç ayrı ölçüm. Sıra: (c-i) → (d) → (c-ii). Biri tutmazsa öbürü yine teslim edilir; tutmayan kuralın kodu main'e önerilmez (taslağı ve bulgusu yazılır).
2. **Her kural için ÖNCE N1 düzeneği, sonra kural:** kuralın kabul ETMEMESİ gereken bilinen gerçek farklar listesi önce kurulur ve bugünkü motorla `fark_var` verdikleri gösterilir: `screen_resize_cursor` (c-ii'nin ilk N1 sınaması), GK-DÖ1'in 13 farkı, V-İ kapalıyken 23 işaret izli çift (işaret farkı gerçek kaynak farkıdır: hiçbir kural onu kabul etmemeli), GK-Z1 / GK-Z2 mutant tanıkları (öldürülen mutant sayısı düşmemeli). Kural açıkken bunlardan `fark_yok`'a geçen 0 olmalı; 1 bile geçerse kural reddedilir.
3. **(c-i):** öncelik yerel dönmez çıkarımı (aday tarafında çağrıdan sonra tuzak / dönüş yok, özgün tarafta kuyruk çağrısı aynı hedefe); `_chk` tablosu YAZMA (gerçek adaylarda 0 çift; kazancı ürün yolunda sayılamıyor). Kanıt koşulunu yaz: "aynı hedef" nasıl gösteriliyor (adres / ad eşlemesi), hedefin dönmezliği nereden (Ghidra'nın dönmez listesi, imza tablosu, çıkarım).
4. **(d):** kanal b / d'nin gözlem modelindeki anlamını `GK-E1.md`'den yaz; arayüz farkının hangi alt sınıfı davranış farkı DEĞİL (ör. çağıranın okumadığı yazmaç; okunmayan dönüş üst yarısı) ve bunun kanıtı çağıranlardan mı gelir. Çağıran kanıtı yoksa hüküm `fark_var_arayuz` kalır. V-İ açıkken arayüze geçen 11 çift ek örneklemdir (`VI/ozet/`; V-İ açık adayları yeniden derlemen gerekir: `analysis.geri_kurma_isaret = kanit`).
5. **(c-ii):** kural ancak "kesin değil" sınıfını gerçek farktan ayıran mekanik bir kanıt bulursan yazılır (ör. tuzağa giden yolun girdi ön koşulu özgünde de ulaşılamaz: bunu öykünmeyle değil yapısal olarak göster). Bulamazsan: sınıfı alt sınıflara ayır, say, "kural yok" de. Bu geçerli bir sonuçtur.
6. **Ölçüm kümeleri:** GK-E5'in kullandığı gerçek aday kümeleri ve GK-VT3 örneklemi (131 çift; saklı adaylar "önce" kolu için), GK-G1 örneklemi (44; GK-E5'te yeniden üretilmedi: üret). Her kural için hüküm geçiş tablosu (`fark_var` / `fark_var_arayuz` / `hükümsüz` / `fark_yok` önce → sonra) ve geçen her çiftin sınıfı; `fark_yok`'a geçen çiftlerden tohumlu en az 10'u (ya da hepsi) ELLE okunur: özgün komutlar ↔ aday kaynak, gerçekten eşdeğer mi.
7. **Belirlenimcilik:** her ölçüm iki kez; hüküm imzaları eşit (GK-E5'in düzeni). Anahtarlar kapalıyken hükümler GK-E5'in kayıtlarıyla bayt eşit.
8. **Ürün yolu:** K2 bugün ölçüm betiğinden koşuluyor; kuralların ürüne bağlanması bu paketin dışı. Dönüş mesajının ilk satırı bu yüzden ölçüm kümesi sayılarıdır (ürün sayısı yok: açıkça yaz).
9. Hiçbir hedef ikili çalıştırılmaz (A-49 istisnası yalnız tanık üretimi içindi; bu pakette yeni tanık üretme, var olanları kullan).

## Ön kayıt (her kural için ölçümden ÖNCE ayrı commit: `gerikurma/GK-E5b_on_kayit.md`, bölüm bölüm)

Kural başına: kanıt koşulu ve karar tablosu; N1 listesi ve "geçiş 0" ölçütü; beklenen geçiş sayıları (TAHMİN, aralıklı); elle okunacak örneklemin tohumu; mutant listesi. Keşif sayımı ön kayıttan önce yapılabilir (öyle etiketle).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu}.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc}.py`, yeni `scripts/arge/gerikurma/k2_e5b_olc.py`, `tests/test_gk_e{1_oykun,5_butce,5_veri_adi}.py` (yalnız bayatlayan), yeni `tests/test_gk_e5b_*.py`, `scripts/measurement/mutation_specs_gk_e{1,2,3,4a,5}.json` (yalnız bayatlayan `find`), yeni `mutation_specs_gk_e5b.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-E5b.md` ve `GK-E5b_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5b/`.

## Dokunma

`karadul/config.py`, `karadul/reconstruction/gerikurma/{bildirim,birim,donusum,saplama,veri_birimi}.py` (önsöze ve dönüşüme dokunma: K2 ürünü düzeltmez, yalnız yargılar), `karadul/pipeline/steps/`, `karadul/ghidra/` (S-2'nin), `xtride_typer.py`, `_feedback_typing_extras.py` (T-2'nin), `_feedback_naming_bindiff.py`, `scripts/measurement/urun_olc.py` (PK-4c'nin), `karadul/reconstruction/kimlik/`, `ANA/`, `GKE5/`, `VI/`.

## Sıra

1. Okuma. 2. N1 düzeneği (hüküm 2) ve bugünkü hükümleri. 3. (c-i): ön kayıt → kural → ölçüm → elle okuma. 4. (d): aynı. 5. (c-ii): keşif → kural ya da "kural yok". 6. Belirlenimcilik ve anahtar kapalı eşitliği. 7. Mutasyon (kural başına ≥ 5). 8. Tam takım.

## Dönüş mesajı

İlk satır: kural başına ölçüm kümesinde hüküm geçişi (`fark_var` / arayüz → `fark_yok`) ve **N1 geçişi (0 olmalı)**; ürün sayısı yok (hüküm 8). Sonra ORTAK §8'deki kalemler + kural başına: kanıt koşulu, geçiş tablosu, elle okunan çiftlerin hükmü, reddedilen / yazılmayan kural ve nedeni, anahtarların öntanımı için önerin, K2'nin kalan kör noktaları.
