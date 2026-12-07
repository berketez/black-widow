# GK-E5b — ön kayıt (kural başına ayrı bölüm; her bölüm kendi ölçümünden ÖNCE ayrı commit)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5b.md`. Bağlayıcı kararlar A-46, A-47, A-48, A-49. Taban main `4ed34de3` (2026-12-07). Sert son 12:15.

Bu belgenin bölümleri sırayla commit'lenir: §0–§2 (N1 düzeneği + (c-i)) ilk commit; §3 ((d)) ve §4 ((c-ii)) kendi ölçümlerinden önce ayrı commit'lerle eklenir. Bir bölüm commit'lendikten sonra eşiği ve beklentisi değişmez; tutmayan beklenti silinmez.

## 0. Keşif (ön kayıttan ÖNCE yapıldı; öykünme yok, "sonra" ölçümü yok)

Görülen veri: önceki paketlerin saklı kayıtları (`GKE5/ozet`, `VI/ozet`, `GKG1/ozet`, `GKDO1/ozet`) ve S8'in sekiz özgün ikilisinin kod bölümleri (durağan okuma). Betikler koşu kökünde: `GKE5b/ozet/say_donmez.py`, `say_arayuz.py`.

### 0.1 (c-i) — yerel dönmez çıkarımı, durağan (09:35; `say_donmez.json`)

- Saklı kayıtlardaki "kuyruk X ↔ çağrı X" (X yerel adres) `fark_var` çifti: Ölçüm 2'de 1, GK-G1'de 4, GK-DÖ1 ekinde 5 (+ 1 çift `___assert_rtn`: içe aktarılan, D-tablo'nun sahası; o kayıt GK-E3 öncesi motorun). **10 / 10 çiftin hedefi çıkarımla dönmez bulundu** (altı ayrı hedef: htop `0x131920`, cat `0x107780`, sort `0x113b60`, tree `0x106124`, zstd `0x106054`, mac/tmux `0x1000a73e4`).
- Nüfus (çıktının ad haritasındaki işlev girişleri): 7 138 girişin **106'sı** dönmez bulundu (mac/tmux 20 / 2 598, cat 3 / 110, sort 11 / 248, tree 2 / 120, htop 5 / 614, sqlite3 3 / 431, zstd 56 / 1 095, Debian tmux 6 / 1 922).
- Elle okunan 3 gövde (`objdump`): htop `0x131920` (`bl CRT_done; bl abort@plt`; `ret` yok), cat `0x107780` (gnulib `xalloc_die`: `error` + `abort`), cat `0x103340` (`_start`: `bl __libc_start_main; bl abort`). Üçü de gerçekten dönmüyor. Kalan 103 giriş elle okunmadı.

### 0.2 (d) — arayüz kayıtlarının alt sınıfları (09:31; `say_arayuz.json`; §3'te kullanılır)

Dört saklı kayıtta 187 arayüz hükümlü çift (Ölçüm 2: 50, kaydı ilk 8 satırla kesik 43; GK-VT3 V-İ kapalı 25; V-İ `kanit` 40; GK-DÖ1 eki 72). Kanal b kaydının çağrılanı: yerel işlev, belgeli içe aktarılan (imza tablosunda; değişken argümansız), değişken argümanlı, belgesiz. **Belgeli, değişken argümansız içe aktarılana çağrıda farkın bir ARGÜMAN yazmacında olduğu kayıt: 0** (dört kümede; farklar hep argüman sayısının ötesindeki yazmaçlarda). Yalnız "belgeli içe aktarılan, argüman dışı yazmaç" kayıtları silinince tümüyle temizlenen çift üst sınırı: 2 + 3 + 7 + 4 = 16 / 187; kanal d'nin "yalnız x1" kayıtları da silinse 76; yerel çağrılanın kanal b kayıtları da silinse 127.

## 1. N1 düzeneği (bütün kurallar için ortak; kuraldan ÖNCE kurulur)

"Kuralın kabul ETMEMESİ gereken bilinen gerçek farklar". Her kural açıkken şu kümelerde **`fark_var` → `fark_yok` (ya da `fark_yok:iki_taraf_tuzak`) geçişi 0** olmalı; 1 bile olursa kural reddedilir (kodu main'e önerilmez).

| Ad | Küme | Kip | Bugünkü hüküm (kaynak) |
|---|---|---|---|
| N1-a | mac/tmux `screen_resize_cursor` (GK-G1: gerçek fark, elle doğrulanmış) | ürün yolu; GK-G1 örneklemi bu pakette yeniden üretilir (taban `ANA/s8_taban_9f346e41`; GK-G1'in özgün tabanı artık yok) | GK-G1 kaydı: `fark_var` (tek taraf tuzak); bugünkü motorla kapalı kolda yeniden gösterilir |
| N1-b | GK-DÖ1'in dönüşümlü kümesindeki 13 `fark_var` (hepsi elle incelenmiş; 8'i eksik değişken argüman) | ürün yolu; 13 kimlik K5 gölgesinden yeniden derlenir (aynı taban) | GK-DÖ1 kaydı: 13 `fark_var` (GK-E3 öncesi motor); bugünkü motorla kapalı kolda yeniden gösterilir |
| N1-c | GK-VT3 örnekleminde V-İ KAPALI iken sıkı işaret izi taşıyan 23 çift (`GKE5/ozet/vt3_isaret.json`) | ürün yolu; GK-E5'in saklı aday nesneleri | GK-E5 kaydı: 23 / 23 `fark_var` |
| N1-d | GK-Z1 tanıkları: zstd geliştirme kümesi, testin öldürdüğü 80 mutant × (−O1, −O2) = 160 hücre (`GKE5/ozet/tanik`) | nesne ↔ nesne | GK-E5 kaydı: 25 `fark_var` / 33 arayüz / 0 `fark_yok` / 102 `hükümsüz`; imza `5a295570c9971291` |
| N1-e | GK-E2 `n1` kolu: tree, 90 mutant × 2 = 180 hücre (`GKD/kucuk/tree/kume.json`) | nesne ↔ nesne | GK-E5 kaydı: 92 / 30 / 12 / 46 |
| N1-f | yapay olumsuz çiftler (saf ve öykünücülü testler; kural başına aşağıda) | — | — |

- sqlite3 ve redis tanıkları (GK-Z1 / GK-Z2) saklı değil (GK-E5'te üretilmedi) ve bu pakette yeni tanık üretilmez: **o tanıklarda N1 ölçülmez** (kalan).
- **Tanıklı kümede (N1-d) ek ölçüt:** öldürülen mutant gerçek farktır; hükümlü bir hücrenin (`fark_var` YA DA `fark_var_arayuz`) `fark_yok`'a geçmesi ihlal sayılır ("öldürülen mutant sayısı düşmemeli": `fark_yok` 0 / 160 kalmalı).
- N1-b'nin kimlikleri bugünkü önsözle yeniden derlenir (GK-DÖ1'in nesneleri silinmiş); kapalı kolda `fark_var` vermeyen kimlik N1'den düşmez, ayrı yazılır ("bugün `fark_var` değil").
- N1-a / N1-b / N1-c'de `fark_var` → `fark_var_arayuz` ya da `hükümsüz` geçişi ihlal sayılmaz ama tek tek yazılır.

## 2. Kural (c-i) — yerel dönmez (anahtar `oykun.YEREL_DONMEZ_KURALI`; ölçüm betiğinde `c1`; öntanım KAPALI)

**Kural.** Ürün yolunda (özgün görüntü varken) bir tarafın çağrısının (`bl` / `blr`) ya da işlev dışına dalının (`b` / `br`; kuyruk çağrısı) hedefi X, özgün görüntüde **yapısal olarak dönmez** bulunan YEREL bir işlevse, iz o olayda biter: olay iki tarafta da `çağrı X` + `dönmez` olarak yazılır (kuyruk dalı ile çağrı aynı olaydır, çünkü X dönmez; sonrası yürütülmez). Çağrı anındaki 16 argüman yazmacı (kanal b) ve çerçeve dışı yazmalar (kanal c) eskisi gibi karşılaştırılır.

**Kanıt koşulu.**

1. *Aynı hedef:* iki tarafın olayının hedefi aynı özgün ADRES. Adayın başvurusu `UrunCozucu.dis_adres` ile özgün adrese çözülür (adres taşıyan ad ya da çıktının ad haritası; çakışan ad haritadan önceden düşer); özgün tarafta hedef komutun kendisinden okunur. Ad eşlemesi yok: kimlik `değer:<adres>` eşitliğidir.
2. *Hedef yerel:* adres özgünün kod bölgesinde ve bir içe aktarım saplaması değil (içe aktarılan dönmezler D-tablo'nun sahası; değişmedi).
3. *Dönmezlik (çıkarım; `goruntu.donmez_tara`, saf, öykünmesiz):* X'in girişinden erişilebilen bütün komutlar taranır. Bir yol yalnız şunlarla biter: belgeli dönmez içe aktarıma çağrı ya da dal (`kk.belgeli_donmez_ad`: GK-D4'ün listesi, D-tablo'yla tek tanım), aynı çıkarımla dönmez bulunan yerel işleve `bl`, tuzak (`brk` / `udf`). Şunlardan biri görülürse X "döner" sayılır (kural ateşlemez): `ret` / `br` ailesinin her üyesi, `svc`, dal / sistem öbeğinin tanınmayan komutu, kod bölgesinin dışına taşma, çözülemeyen sayfa, dönen içe aktarılana kuyruk dalı, 4 096 komut sınırı. `blr` ve dönmezliği gösterilemeyen işleve `bl` dönüyor sayılır ve tarama çağrının ardından sürer (fazla yol yalnız reddettirir). İç içe tarama derinliği 4; derinlik sınırı ya da özyineleme "döner" varsayımıdır.
4. Çıkarım yalnız ÖZGÜN ikiliden yapılır; adayın kodu, bildirimi ya da decompiler'ın "dönmez" bilgisi kullanılmaz.

**Karar tablosu.**

| Durum | Sonuç |
|---|---|
| iki taraf X'e çağrı / kuyruk; X yerel dönmez; yazmalar eşit, argümanlar eşit | olay eşit; iz biter (sonrası karşılaştırılmaz) |
| aynı, argüman yazmacı farklı | kanal b (arayüz) kaydı; iz biter |
| aynı, çerçeve dışı yazma farklı | kanal c: `fark_var` |
| taraflardan biri X'i, öbürü başka hedefi çağırıyor / hiç çağırmıyor | kanal a: `fark_var` (değişmedi) |
| X dönmez bulunamadı (çağrıdan sonra dönen yerel işlev dahil) | kural yok (GK-E5 davranışı) |
| nesne ↔ nesne kipi (özgün görüntü yok) | kural yok (yapım gereği) |

**N1 (§1) ve yapay olumsuzlar (N1-f).** Saf testler: gövdesinde `ret` olan işlev; koşullu dalın bir yolu `ret`'e varan işlev; dönen içe aktarılana kuyruk dalı; `br` / `svc` / tanınmayan dal öbeği komutu; kod dışına taşma; komut sınırı; özyineleme; `blr`'den sonra `ret`. Öykünücülü test: çağrıdan sonra DÖNEN yerel işlevde iz kesilmez; farklı hedefe kuyruk dalı `fark_var` kalır; anahtar kapalıyken iz kesilmez.

**Beklentiler.**

- **E-c1.1 (N1):** N1-a … N1-e'de `fark_var` → `fark_yok` **0**; N1-d'de `fark_yok` 0 / 160 ve imza `5a295570c9971291` (nesne ↔ nesne: kural yapım gereği ateşlemez; ateşleme sayısı 0); N1-e'de 180 / 180 hücre birebir.
- **E-c1.2 (geçiş; TAHMİN, aralıklı):** kuralın ateşlediği çift — Ölçüm 2 (200): 3–20; GK-VT3 V-İ kapalı (131): 2–20; GK-G1 (yeniden üretilen; ≈ 44): 2–8; GK-DÖ1'in 31 `fark_var` kimliği: 3–8. `fark_var`'dan çıkan çift (→ `fark_yok` / arayüz / `hükümsüz`): Ölçüm 2'de 1 (htop `String_split`; 0–2), GK-G1'de 0–4 (dört `xalloc_die` çifti bugünkü motorda D-son'la zaten kapanmış olabilir: kapalı kol gösterir), GK-DÖ1 kimliklerinde 2–6. `hükümsüz` → hükümlü: toplamda 0–10.
- **E-c1.3 (Ölçüm 1):** `fark_var` **0 / 200**; sınıfı değişen çift 0–5 (yalnız `hükümsüz` ↔ `fark_yok` yönünde).
- **E-c1.4 (anahtar kapalı):** Ölçüm 2 imzası `d266e91e8d1eda5d`, Ölçüm 1 `02bace4a3caf069a`, GK-VT3 (V-İ kapalı) `55659189d0b35b63` (GK-E5'in kayıtları).
- **E-c1.5 (elle okuma):** `fark_var` / arayüz / `hükümsüz` → `fark_yok` geçen çiftlerden tohum `20261207` ile en az 10'u (10'dan azsa hepsi): özgün komutlar ↔ aday kaynak; "eşdeğer değil" çıkan 1 çift kuralı reddettirir.
- **Mutantlar (≥ 5):** `ret`'in "bilinmiyor" sayılması; koşullu dalın alınan yolunun taranması; dönen içe aktarılana kuyruk dalında red; komut sınırı; özyinelemede "döner" varsayımı; saplamanın yerel sayılmaması; anahtar kapalıyken ateşlememe; kuyruk dalında kural.

## 3. Kural (d) — arayüz kanalı b, belgeli içe aktarılan (anahtar `oykun.ARAYUZ_B_KURALI`; ölçüm betiğinde `d`; öntanım KAPALI)

Bu bölüm (c-i)'nin ölçümü sürerken, (d)'nin hiçbir "sonra" ölçümü yapılmadan yazıldı (09:4x). Görülen veri: §0.2'nin keşif sayımı.

**Gözlem modelinde kanal b ve d (`GK-E1.md`; `oykun._farklar`).** Kanal b: bir çağrı / kuyruk olayında, olayın türü ve hedefi iki tarafta eşitken, çağrı anındaki 16 argüman yazmacından (x0–x7, d0–d7) en az biri farklı. Kanal d: iki taraf da döndüğünde dönüş yazmaçlarından (x0, x1, v0 ve alt yarıları) en az biri farklı. İkisi de KESİN değildir (`fark_var_arayuz`): K2 çağrılanın imzasını ve işlevin dönüş tipini bilmez; farklı yazmaç gerçek bir argüman / dönüş değeri olabilir de, kullanılmayan artık değer de.

**Hangi alt sınıf davranış farkı değildir ve kanıtı nereden gelir (tasarım):**

| Alt sınıf | Davranış farkı olmamasının koşulu | Kanıtın kaynağı | Bu pakette |
|---|---|---|---|
| b-1: belgeli, değişken argümansız İÇE AKTARILAN çağrılan; fark argüman sayısının ötesindeki yazmaçta | çağrılan o yazmacı okumaz (ABI + belgeli imza) | **imza tablosu** (`imza_tablosu`; D-tablo'nun kullandığı kayıtlar); çağıran kanıtı gerekmez | **kural yazılır** |
| b-2: YEREL çağrılan; fark çağrılanın okumadığı yazmaçta | çağrılanın girişinden her yolda yazmaç okunmadan önce yazılır ya da hiç okunmaz (çağrılanın çağırdıkları dahil) | **çağrılanın özgün kodu** (canlılık çözümlemesi); çağırandan gelmez | yazılmaz: kullanım / tanım çözümlemesi ister (kalan) |
| b-3: değişken argümanlı ya da belgesiz içe aktarılan | — | kanıt yok | `fark_var_arayuz` kalır |
| d-1: dönüşte yalnız x1 (ya da `void` işlevde x0, tamsayı dönen işlevde v0) farklı | işlevin HİÇBİR çağıranı dönüşten sonra o yazmacı yazmadan okumaz | **çağıranlar** (özgün ikilide bütün çağrı yerleri + dönüş sonrası canlılık; adresi alınan, dışa verilen ya da kuyruk dalıyla ulaşılan işlevde çağıranlar bilinemez) | yazılmaz: çağıran kanıtı kurulmadı; **hüküm `fark_var_arayuz` kalır** (gönderim hükmü 4) |

**Kural (b-1; dar).** Bir çağrı / kuyruk olayında (tür ve hedef iki tarafta eşit) hedef, belgeli bir içe aktarılan işlevse farkın yalnız ARGÜMAN yazmaçlarındaki kısmı kanal b kaydı olur; argüman dışı yazmaçlardaki fark kayda girmez. Koşulların hepsi:

1. çiftin nesne biçimi biliniyor (ELF / Mach-O); hedef adı iki nesnenin birinde TANIMLI değil (nesne ↔ nesne kipi; D-tablo'nun koşulu). Ürün yolunda adlı hedef yalnız içe aktarılandır (yerel işlev `değer:<adres>` olarak görünür);
2. ad imza tablosunda (`IT.ara`; Mach-O'da `_` + C adı); kayıt değişken argümanlı DEĞİL, takma ad DEĞİL, parametre sayısı ≤ 8, kayan noktalı parametresi yok (`oykun._belgeli_yazmaclar`: D-tablo'yla tek tanım);
3. her parametre tek tamsayı yazmacına sığan tipte: işaretçi ya da beyaz listedeki tamsayı / tek yazmaçlık tip (`TEK_YAZMAC_TIPLERI`); listede olmayan tip adı kuralı kapatır.

Argüman yazmaçları x0 … x(n−1); x(n) … x7 ve d0 … d7 argüman dışıdır. Argüman yazmacındaki fark `fark_var`'a ÇEVRİLMEZ (çerçeve yerleşimi farkı yığın işaretçisi argümanını değiştirebilir; ret yönlü değişiklik bu paketin dışı).

**N1 (§1) ve yapay olumsuzlar.** Saf testler: argüman yazmacında fark kalır; değişken argümanlı (`printf` ailesi), belgesiz, takma ad, kayan parametreli, beyaz liste dışı tipli ve nesnede tanımlı ad kuralı kapatır; biçim bilinmiyorsa kural yok; kanal d'ye dokunulmaz; anahtar kapalıyken kayıt değişmez.

**Beklentiler.**

- **E-d.1 (N1):** N1-a … N1-e'de `fark_var` → `fark_yok` **0**. N1-d'de (tanıklı) `fark_yok` **0 / 160** (arayüz → `fark_yok` da ihlal sayılır). N1-e'de arayüz → `fark_yok` geçişi varsa hepsi elle okunur.
- **E-d.2 (geçiş; TAHMİN):** `fark_var_arayuz`'dan çıkan çift (→ `fark_yok` ya da kapsam kapısıyla `hükümsüz`) — Ölçüm 2: 0–5; GK-VT3 V-İ kapalı: 0–4; V-İ `kanit`: 2–8; GK-G1: 2–6 (`__errno_location` / `___error` çiftleri); toplam 6–20. Keşifteki üst sınır 16 / 187'ydi (kanal d kayıtları ve yerel çağrılanlar çiftin çoğunu arayüzde tutar).
- **E-d.3:** kuralın sildiği kayıtlarda argüman yazmacı farkı taşıyan belgeli içe aktarılan çağrısı: TAHMİN 0–5 kayıt (keşifte 0).
- **E-d.4 (Ölçüm 1):** `fark_var` 0 / 200; `fark_var_arayuz` 0 / 200 kalır.
- **E-d.5 (elle okuma):** `fark_yok`'a geçen çiftlerden tohum `20261207` ile en az 10'u (azsa hepsi).
- **Mutantlar (≥ 5):** argüman yazmacının da silinmesi; değişken argümanlıda uygulanması; tanımlı adda uygulanması; beyaz listenin atlanması; anahtar kapalıyken uygulanması; kayan parametrelide uygulanması.
