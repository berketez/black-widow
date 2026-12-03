# GK-E5 — ön kayıt (ölçümden ÖNCE; kural başına ayrı bölüm)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5.md`. Bağlayıcı kararlar A-46, A-47, A-48, A-49. Yazıldığı an: 2026-12-03 10:2x; taban main `bcd54d8d`; motor `oykun.py` sha256 `a3282ff7ac5577e8…` (GK-E4a'nın dondurduğu motorla aynı), `yerlestir.py` `7645b897934cb3e9…`, `goruntu.py` `4a58cc5f831a77a1…`.

**Kapsam (ana oturumun 10:1x iletisi; Berke'nin yük kısıtı):** bu pakette kural KODU yalnız (a) ve (b) için yazılır. (c-i), (c-ii) ve (d) için yalnız "önce say" tablosu ve ön kayıt TASLAĞI yazılır (kod sonraki paket GK-E5b). Eşzamanlı ağır iş en çok 2, Ghidra kuyruğunda tek koşu; belirlenimcilik ölçümünün yük kolu 2 meşgul çekirdekle; tanık yeniden üretimi yalnız zstd; tam takım koşulmaz (ana oturum koşar); sert son 11:45.

Bu commit'ten önce görülen veri: yalnız ÖNCEKİ paketlerin kayıtları (`GKE4A/ozet`, `GKG1/ozet`, `GKDO1/ozet`, `GKVT3/ozet`) ve S8 ikililerinin simge tabloları (okuma). Bu paketin motoruyla hiçbir "sonra" ölçümü yapılmadı.

## 0. Önce say (var olan kayıtlardan; betikler `GKE5/ozet/say_*.py`, çıktılar `say_*.json`)

### 0.1 Süre payına varan hücre (a)

| Küme (GK-E4a / GK-G1 kaydı) | hücre | süresi ≥ 25 sn (pay 30 sn) | en uzun |
|---|---|---|---|
| Ölçüm 2, ilk koşu (yük 11–14) | 200 | 1 (`FUN_10009feec`, 30,7 sn, yönlendirilmiş girdi 0) | 30,7 sn |
| Ölçüm 2, ikinci koşu (yük 5–9) | 200 | 1 (aynı çift, 26,8 sn, yönlendirilmiş girdi 23; kuyruk kendiliğinden bitti) | 26,8 sn |
| Ölçüm 1 | 200 | 0 | 8,1 sn |
| N1 (GK-E2 `n1` kolu, açık) | 180 | 0 | 13,9 sn |
| küçük sınama | 128 | 0 | 18,2 sn |
| zstd tanıkları (geliştirme) | 160 | 0 | 9,0 sn |
| sqlite3 tanıkları (geliştirme) | 88 | 0 | 6,7 sn |
| GK-G1 örneklemi | 44 | 1 (`FUN_0010e044`, 30,0 sn, yönlendirilmiş girdi 92) | 30,0 sn |

Süreyi kayıtlı `adim` açıklamıyor (pay'a varan çiftte kayıtlı adım 2 658): kayıt, iki tarafta aynı nedenle hükümsüz olup ATLANAN ek girdilerin adımını saymıyor (her biri en çok 2 × 5 000 adım; o çiftte 8–10 girdi). Maliyetin birimi "yürütülen adım"dır (atlananlar dahil).

### 0.2 İçe aktarılan veri adı (b)

- GK-VT3 örneklemi (131 çift, Debian; zstd 113): `hükümsüz` 131 / 131; 129'u "yerleştirme: içe aktarılan ad eşlenemedi".
- S8'in yedi ELF ikilisinde (dinamik simge tablosu; `say_veri_adi.json`): tanımsız + `STT_OBJECT` (içe aktarılan veri) simge sayısı cat 8, sort 10, tree 4, htop 10, sqlite3 6, zstd 4, tmux 9; `stderr` yedisinde de tanımsız veri ve GOT yuvası var; aynı ikilide `_X` adında başka simge bulunan içe aktarılan veri: **0 / 51**.
- GK-E4a Ölçüm 2'nin Debian grubunda (100 çift) "içe aktarılan ad eşlenemedi" nedeni: 0 çift (mac'te 1; Mach-O, kuralın dışı).

### 0.3 (c-i), (c-ii), (d) — sınıflar (kaydın `ayrinti` alanından mekanik; elle inceleme DEĞİL)

| Küme | çift | `fark_var` | c-i: kuyruk X ↔ çağrı X | c-i: `_chk` ailesi | c-ii: tek taraf bellek tuzağı | iki taraf tuzak, sınıf farklı | farklı hedef / başka | kanal c |
|---|---|---|---|---|---|---|---|---|
| GK-E4a Ölçüm 2 (gerçek aday) | 200 | 18 | 1 | 0 | 6 | 4 | 7 | 0 |
| GK-G1 örneklemi | 44 | 6 | 4 | 0 | 2 | 0 | 0 | 0 |
| GK-DÖ1 Ölçüm 2 eki | 400 | 31 | 6 | 0 | 14 | 4 | 3 | 4 |
| küçük sınama P(a) + P(b) (gerçekte eşdeğer) | 60 | 20 | 0 | 3 | 7 | 0 | 7 | 3 |
| küçük sınama P(c) (aynı kod) | 50 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Arayüz (`fark_var_arayuz` hükümlü çiftlerde, kaydın ilk 8 satırında kanal b / d görülen): Ölçüm 2 19 / 38 (50 çift), GK-G1 6 / 13 (15 çift; GK-G1'in tam kayıtla sayımı b 7, d 8 "ilk kanal"), GK-DÖ1 32 / 43 (72 çift), küçük sınama eşdeğer 8 / 2 (8 çift).

**Elle doğrulanmış olanlar (önceki paketlerin incelemesi; bu pakette yeni inceleme yapılmadı):**

- c-i kuyruk ↔ çağrı: GK-G1'in 4'ü (cat / sort `xalloc_die`: aynı hedef, aynı dal; "fark değil"), Ölçüm 2'nin 1'i (htop `String_split` → htop `fail`; GK-E3: yerel dönmez, gövde ortası). İncelenen 5 / 5 "fark değil". GK-DÖ1'in 6'sı incelenmedi.
- c-i `_chk`: küçük sınamanın 3'ü (`_filtercheck`: `__sprintf_chk` ↔ `strcpy`; GK-E4a: "anlamca eşdeğer, olay dizisi farklı"; komut düzeyinde incelenmedi). Gerçek aday kümelerinde bu sınıf 0.
- c-ii tek taraf tuzak: GK-E4a'nın 3'ü (`RB_REMOVE` kalıbı: "girdi ön koşul dışı; KESİN DEĞİL"), GK-G1'in 2'si: zstd `FUN_001a2c60` (yük erken dönüşün arkasına taşınmış: fark değil), **mac/tmux `screen_resize_cursor`: GERÇEK FARK** (Ghidra çağrının değişken argümanlarını yitirmiş; özgün o argümanları hazırlarken tuzağa düşüyor, aday hiç yüklemiyor). İncelenen 5'in 1'i gerçek fark, 3'ü kesin değil.

## 1. Kural (a) — belirlenimci bütçe (anahtar `oykun.ADIM_BUTCELI`; öntanım açık)

**Kural.** Ek girdiler (yapılı bellek + yönlendirilmiş) duvar saatiyle DEĞİL sayılarla kesilir:

- çalıştırma başına adım `ADIM_BUTCESI` = 5 000 (değişmedi); yapılı girdi `N_YAPILI` = 16, yönlendirilmiş girdi `N_YONLU` = 128 (değişmedi);
- **yeni: `CIFT_ADIM_BUTCESI`** = ek girdilerde iki tarafın YÜRÜTTÜĞÜ toplam adım (atlanan ve tek taraf hükümsüz girdiler dahil). Yeni ek girdi ancak sayaç bütçenin altındaysa başlar. Taban girdileri (64) bütçeye sayılmaz ve eskisi gibi hepsi koşar.
- Duvar saati (`SURE_BUTCESI_SN`) yalnız askıda kalma emniyetidir: tetiklenirse (taban ya da ek girdide) hüküm `hükümsüz` "bütçe: süre"dir; kısaltılmış bir `fark_yok` / arayüz hükmü ASLA dönmez. Tek istisna: emniyetten ÖNCE bulunmuş kesin karşı örnek (`fark_var`; karşı örnek girdisiyle birlikte geçerlidir).
- Anahtar kapalıyken eski davranış (30 sn'lik süre payı) aynen kalır: önce → sonra kıyası aynı kodla yapılır.

**Bütçenin seçim kuralı (veriden; `GKE5/ozet/butce_sec.py` → `butce_secimi.json`).** GK-E4a ve GK-G1 kayıtlarında süre payına takılmadan biten (kayıtlı süre < 25 sn) her çift için ek girdi adımının üst sınır kestirimi M = kayıtlı `adim` + (atlanan + tek taraf) × 2 × 5 000. Bütçe = en büyük M × 1,5, 50 000'in katına yukarı yuvarlanır. Uygulama: en büyük M = 168 362 (sqlite3 geliştirme tanığı hücresi) → **`CIFT_ADIM_BUTCESI` = 300 000**. Pay'a varan üç kaydın M'si: 82 658, 103 303 (`FUN_10009feec`), 262 967 (`FUN_0010e044`): üçü de bütçenin altında.

**Emniyetin seçim kuralı.** Kayıtlardaki en düşük yürütme hızı ≈ 2 700 adım / sn (`FUN_10009feec`, yük 11–14; M / süre). En kötü çift (taban 64 × 2 × 5 000 = 640 000 + ek 300 000 + son girdinin taşması 10 000 adım) ≈ 350 sn. Emniyet = bunun üstündeki ilk 300'ün katı: **`SURE_BUTCESI_SN` = 600 sn**. Değer veriye bakılıp sonradan oynatılmaz.

**Beklentiler.**

- **E1 (belirlenimcilik):** Ölçüm 2'nin iki koşusunda (biri arka planda 2 meşgul çekirdekle — ana oturumun kısıtı; 8 çekirdek kolu "kalan") hüküm imzası EŞİT ve çift başına `girdi_sayisi` 200 / 200 EŞİT. `hükümsüz` "bütçe: süre" payı: **0 / 200** (iki koşuda da). Eşit değilse kural tutmamıştır; yazılır.
- **E2 (bütçe değişikliğinin geriye gitmesi):** N1 (GK-E2 `n1` kolu, 180 hücre; yeniden üretilen zstd tanıkları): `fark_var → fark_yok` geçişi **0**. Ölçüm 1 (200) ve Ölçüm 2'de (200) anahtar kapalı ↔ açık hüküm SINIFI değişen çift: **0** (hedef). Bilinen belirsizlik: `FUN_10009feec` (kapalı kolda yüke bağlı; açık kolda TAHMİN 93 girdi, `fark_yok`). Değişen her çift tek tek yazılır. Bütçeye (300 000) varan çift: Ölçüm 1 / 2 / N1 / zstd tanıklarında **0** (TAHMİN; seçim kuralının sonucu).
- **E8 (süre):** çift başına ortanca değişmez (Ölçüm 2: 0,5–0,9 sn; yük altında TAHMİN 2 katına kadar); en uzun çift 30 sn sınırı kalktığı için uzayabilir: TAHMİN en çok 40–120 sn (yüke bağlı). Toplam Ölçüm 2 koşusu TAHMİN 330–700 sn.

**Çürütme sınaması (kendi kurduğum karşı durum).** Bütçe, yük ne olursa olsun aynı girdide kesmeli: saf test, sahte saatle (her çağrıda farklı hızda ilerleyen `time.monotonic`) iki koşunun girdi dizisinin ve hükmünün eşit olduğunu; emniyet tetiklenince hükmün `hükümsüz: bütçe: süre` olduğunu; bütçe dolunca döngünün belirlenimci noktada durduğunu gösterir.

## 2. Kural (b) — ELF'te içe aktarılan veri adı eşlemesi (anahtar `yerlestir.VERI_ADI_ESLEME`; öntanım açık)

**Kural (dar).** Ürün yolunda (`UrunCozucu.dis_adres`) aday nesnenin başvurduğu ad `_X`, program adı olarak çözülemiyorsa (adres taşıyan ad değil, ad haritasında yok) ve özgünün içe aktarılan adı da değilse, `X`'e eşlenir — YALNIZ şu koşulların hepsi tutuyorsa:

1. özgün ikili ELF (Mach-O'da ham simge zaten önekli; kural uygulanmaz);
2. `X`, özgünün dinamik simge tablosunda TANIMSIZ ve türü VERİ (`STT_OBJECT`) ve yeniden yerleştirmeyle bağlanmış (yapay adresi var);
3. özgün ikilide `_X` adında hiçbir simge yok (tanımlı ya da tanımsız; simge tabloları + dinamik simgeler);
4. `X` işlev saplaması taşımıyor.

Koşullardan biri tutmazsa eşleme yok: `hükümsüz` "içe aktarılan ad eşlenemedi" kalır. Yalnız TEK alt çizgi soyulur. İşlev adlarına dokunulmaz. Eşleme çözüm sayımında ayrı satırdır ("içe aktarılan veri adı (_X → X)").

**Geçicilik.** Bu kural, ürünün yazdığı addaki kusurun (PLAN E-2: `_` önekli içe aktarılan veri adı C adıyla yazılmalı) K2 tarafındaki karşılığıdır. E-2 main'e girince aday nesneler `X`'e başvurur, kural hiç ateşlemez (sayım satırı 0); o zaman anahtar kapatılıp `dis_adres`'teki dal ve `Goruntu.ice_veri_adlari` silinir.

**Beklentiler.**

- **E3:** GK-VT3 örnekleminde (131 çift; aday nesneleri bugünkü main'in önsözüyle YENİDEN derlenir: GK-VT3'ün nesneleri silinmişti, kimlikler aynı) `hükümsüz` **131 → TAHMİN 40–100**; "içe aktarılan ad eşlenemedi" **129 → 0–10**; yeni hükümler TAHMİN `fark_var` 3–30, arayüz 15–60, `fark_yok` 3–40. Yeni `fark_var`'ların sınıfı (0.3'teki mekanik sınıflama) yazılır; tek tek elle inceleme bu pakette yapılabildiği kadar (kalan "kalan"a).
- **N1 (b):** kural yalnız ürün yolunda ve yalnız önceden `hükümsüz` olan çiftte ateşler; nesne ↔ nesne kümelerinde (GK-E1 / GK-E2 N1, tanıklar) yapım gereği etkisizdir. Ölçülen: Ölçüm 2 (200) anahtar kapalı ↔ açık: değişen çift **0** (Debian'da o nedenle hükümsüz çift yok); `fark_var → fark_yok` **0**. zstd tanıklarında anahtar kapalı ↔ açık hüküm imzası eşit.
- **Yapay olumsuz çiftler (kuralı çürütmeye çalışan):** (i) `_stdout`'u okuyan aday ↔ `stderr`'i okuyan aday: gözlemler FARKLI kalmalı (eşleme adı ayırt ediyor); (ii) özgünde `_X` adında simge varsa eşleme yok; (iii) `X` içe aktarılan İŞLEV ise eşleme yok; (iv) `X` özgünde tanımlı (içe aktarılmamış) veri ise eşleme yok; (v) Mach-O'da eşleme yok; (vi) `__X` (iki alt çizgi) `X`'e eşlenmez.

## 3. TASLAK — (c-i) çağrı biçimi (kod bu pakette YOK; GK-E5b'nin ön kaydına girdi)

- Kural önerisi (dar): (1) yerel dönmez: özgün ikiliden sabit nokta çıkarımıyla (GK-E3 önerisi 1) "dönmez" kümesi; X kümedeyse `kuyruk X ↔ çağrı X` ve çağrı sonrası fark sayılmaz, 16 argüman yazmacı ve yazmalar eşitse. (2) `_chk`: yalnız `imza_tablosu`'ndaki `glibc_chk` kayıtları (temel işlev + sondaki denetim argümanları); temel işlevin belgeli argümanları eşitse.
- Sayım (0.3): kuyruk ↔ çağrı 11 çift (1 + 4 + 6); `_chk` gerçek adaylarda 0, eşdeğer küçük sınamada 3.
- Beklenti taslağı E4: GK-G1'in 4'ü ve Ölçüm 2'nin 1'i kapanır (sabit nokta `xalloc_die` ve htop `fail`'i dönmez bulursa: TAHMİN, gövdeleri incelenmedi); N1 geçiş 0; yapay olumsuzlar: farklı hedefe kuyruk dalı, çağrıdan sonra DÖNEN yerel işlev, `_chk` eşlemesinde farklı argüman → `fark_var` kalır.

## 4. TASLAK — (c-ii) tek taraf tuzak (kod bu pakette YOK)

- Sayım (0.3): 29 `fark_var` (6 + 2 + 14 + 7). Elle incelenen 5'in 1'i GERÇEK FARK (`screen_resize_cursor`).
- **Hüküm 4'ün koşulu ("elle incelemede gerçek fark çıkan sınıf için kural yazılmaz") bu sınıfta TUTMUYOR görünüyor:** sınıf olduğu gibi kurala bağlanamaz. Öneri: önce alt sınıf ayrımı — "tuzağa düşen yüklemenin sonucu, tuzağa düşmeyen tarafta hiç kullanılmıyor mu (ölü yük)" ölçütü komut düzeyinde elle inceleme ister (29 çiftin en az 15'i); kural ancak gerçek farkı dışarıda bırakan mekanik bir alt sınıf bulunursa yazılır. Girdi atma kuralı `screen_resize_cursor`'ı gizler mi: GK-E5b'nin ilk N1 sınaması.
- Beklenti taslağı E5: bu pakette verilmez (sınıf kurala hazır değil).

## 5. TASLAK — (d) arayüz kanalı b (kod bu pakette YOK)

- Sayım (0.3): kanal b içeren arayüz çifti 19 + 6 + 32 = 57 (üç gerçek aday kümesi).
- Kural önerisi: çağrılanın imzası `imza_tablosu`'ndan (belgeli; yüksek güven) ya da özgünün Ghidra imzasından (çıkarım; düşük güven: yalnız "argüman sayısının ötesi" yarısında kullanılmaz, önce ölçülür) biliniyorsa argüman sayısının ötesindeki yazmaçlar gözlemden çıkar (kabul yönlü); argüman yazmacındaki fark `fark_var` olur (ret yönlü). Değişken argümanlıda uygulanmaz. Kanal d yalnız sayılır: Ölçüm 2'de 38, GK-G1'de 13, GK-DÖ1'de 43 çift.
- Beklenti taslağı E6: GK-G1'in 7'sinin 4'ü (`__errno_location` / `___error`: belgeli, argümansız) kapanır; kalan 3 Ghidra imzasına bağlı.

## 6. Ortak beklentiler

- **E7:** Ölçüm 1 `fark_var` **0 / 200** (her anahtar durumunda).
- **E9:** yeni mutant ≥ 10 (kural başına ≥ 4; gönderimin "≥ 25"i beş kural içindi, iki kural yazılıyor), hepsi ölür; `mutation_specs_gk_e{1,2,3,4a}.json` yine ölür (bayatlayan `find` adıyla yazılır).
- **E10:** öykünücülü testler (`KARADUL_OYKUN_TESTI=1`): eski 144 + yeniler; kalan 0.
- Tam takım bu pakette koşulmaz (ana oturumun kararı); dönüş mesajında açıkça yazılır.
