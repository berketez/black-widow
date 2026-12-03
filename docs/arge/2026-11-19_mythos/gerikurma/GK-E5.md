# GK-E5 — K2: belirlenimci bütçe (a) ve ELF içe aktarılan veri adı eşlemesi (b) (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5.md`; ön kayıt `GK-E5_on_kayit.md` (commit `b38a701a`, 10:17). Bağlayıcı kararlar A-46, A-47, A-48, A-49.

## Sonuç (kapanış 11:1x; ayrıntı aşağıdaki sıralarda)

- **Belirlenimcilik (a):** Ölçüm 2'nin iki koşusu (doğal yük 29–43 ↔ yük 15–18 + 2 meşgul çekirdek) **hüküm imzası eşit (`d266e91e8d1eda5d`), 200 / 200 çiftte girdi sayısı ve ek adım eşit**; süre nedenli `hükümsüz` 0; bütçeye varan çift 0. GK-E4a'da yüke göre 68 ↔ 93 girdi koşan çift (`FUN_10009feec`) yük 30–43 altında 93 girdi koştu.
- **N1 (kural kural; `fark_var → fark_yok`):** (a) 0 / 180 (GK-E2 `n1` kolu) + 0 / 160 (yeniden üretilen zstd tanıkları, 80 tanık) + 0 / 200 (Ölçüm 2) + 0 / 200 (Ölçüm 1); (b) 0 / 200 (Ölçüm 2, `a` ↔ `a,b` birebir) + 0 / 160 (zstd tanıkları); nesne ↔ nesne kipinde (b) yapım gereği yok (testli).
- **Ölçüm 1 `fark_var`: 0 / 200 → 0 / 200** (imza GK-E4a'nınkiyle aynı).
- **GK-VT3 örnekleminde `hükümsüz`: 131 / 131 (%100) → 70 / 131 (%53,4)**; "içe aktarılan ad eşlenemedi" 129 → 0; yeni hükümler `fark_var` 27, arayüz 25, `fark_yok` 9.
- **Yeni bulgu (ürün tarafı):** GK-VT3 örnekleminin yeni 27 `fark_var`'ının 23'ü aynı izi taşıyor: önsöz genel veriyi işaretsiz bildiriyor (`extern undefined4 DAT_…; /* dokum_boylu */`), özgün aynı karşılaştırmada işaretli dal kullanıyor (1 çift elle okundu; 22'si mekanik iz, TAHMİN). K2 bunu doğru reddediyor; kök önsözün işaret kaybı.
- **Yazılmayan kurallar:** (c-i), (c-ii), (d) — ana oturumun kapsam kararı; yalnız sayım ve taslak. (c-ii) sınıfında elle doğrulanmış gerçek fark var: sınıf olduğu gibi kurala bağlanamaz.
- **Koşulmayanlar:** tam takım (ana oturum koşacak), 8 çekirdekli yük kolu, sqlite3 / redis tanıkları.

## Künye

- Dal `worktree-agent-ab8babae9d622fe96`; taban `716ae688`'den `git merge --ff-only bcd54d8d` (hızlı ileri sarma). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/`. Başlangıç 10:08. Ana depoya yazılmadı; model CLI'ı ve alt ajan yok.
- **Kapsam daraltması (ana oturumun 10:1x iletisi; Berke'nin yük kısıtı):** kural kodu yalnız (a) ve (b); (c-i), (c-ii), (d) için yalnız "önce say" ve ön kayıt taslağı (ön kayıt §0.3, §3–§5; kod GK-E5b'de). Eşzamanlı ağır iş en çok 2, Ghidra kuyruğunda tek koşu; yük kolu 2 meşgul çekirdek; tanık yalnız zstd; tam takım koşulmadı; sert son 12:30 → 11:45.
- Yük (14 çekirdek): 10:08'de 2,3; 10:13'te 62,6 (makinede başka proje + bu paketin o an koşan iki arka plan işi); ölçümler boyunca 15–50. Bütün süreler "yük altında".
- Ölçüm süreçleri worktree'den değil dondurulmuş kod kopyalarından koştu (`GKE5/gecici/kod_a` = commit `516829f8`, `kod_b` = `e896f875`, `kod_son` = `473f015b`, `kod_son3` = `9e406dda`'nın içeriği; `git archive`): worktree'de yazım sürerken ölçülen kod değişmedi.

## Sıra 1 — okuma, önce say, arka plan üretimleri (10:08 – 10:17)

- Motor GK-E4a'nın dondurduğu motorla aynıydı (`oykun.py` sha256 `a3282ff7ac5577e8…`): "önce" sayıları için GK-E4a'nın kayıtları (`GKE4A/ozet/olc1_kapi.json`, `olc2_kapi{,_2}.json`, `n1_e4a_dondurulmus.json`, `zstd_k2_ana_kapi.json`) aynı motorun çıktısıdır.
- **Önce say:** ön kayıt §0 (üç tablo; betikler `GKE5/ozet/say_adim.py`, `say_veri_adi.py`, `say_siniflar.py`, `butce_sec.py`).
- **Tanık yeniden üretimi (A-49; 10:09 – 10:30):** `GKE5/ozet/uret_tanik.sh` = GK-E4a'nın `uret_gelistirme.sh`'ı (`zemin_olc.py` olduğu gibi; `KARADUL_ZEMIN_KOKU=GKE5`; korumalı kabuk; 3 işçi — kısıt iletisinden önce başlamıştı, yarıda kesilmedi). Kısıt iletisi geldiğinde (10:13) zstd tanık adımı koşuyordu; sarmalayıcı durduruldu, sqlite3 adımları BAŞLAMADI. Seçilen alt küme: **zstd geliştirme kümesi (320 işlev)**; neden: en ucuz program, künyede sha256'ları var, GK-E4a'nın K2 imzası kayıtlı.
  - Sayım: öldü **80**, yaşadı 128, çökme 82, derlenmedi 17, bayt eşit 5, aday yok 8 — GK-Z1 / GK-E4a'nın sayımıyla birebir.
  - **Künye karşılaştırması (`ozet/kunye_kiyas.json`): 80 / 80 tanığın −O1 ve −O2 nesnelerinin sha256'ı GK-E4a künyesiyle EŞİT; özgün nesnelerin birleşik sha256'ı iki düzeyde eşit** (−O1 37 dosya `6e8b89cd…`, −O2 47 dosya `7495c65d…`).
  - sqlite3 ve redis tanıkları üretilmedi (ana oturumun kısıtı): "kalan".
- **GK-VT3 örneklemi (131 kimlik):** aday nesneleri silinmişti. `urun_onsoz_olc.py olc --kol K4` (8 çıktı) ve `--kol K5` (örneklemin altı çıktısı; `--is 1`), taban `ANA/s8_taban_9f346e41`, bugünkü main'in kodu → `GKE5/vt3_olcum`. Kimlikler `GKVT3/ozet/aday_150.json`'ın `sonra_tablolu` kümesinden; kaynak seçimi GK-VT3'ün kuralı (K5'te dönüşüm uygulandıysa gölge, yoksa ürünün dosyası); derleme `donusum_olc.birimi_derle` (K2 profili). **130 / 131 birim derlendi** (GK-VT3: 130 / 131). Önsöz bugünkü main'in (GK-G1 / GK-KT2 sonrası): nesneler GK-VT3'ünkilerle bayt eşit olmak zorunda değil; kimlikler aynı.
- GK-G1 örnekleminin yeniden üretimi kısıt iletisiyle başlamadan durduruldu ((c) / (d) kapsam dışı; sayım GK-G1'in kaydından).

## Sıra 2 — kural (a): belirlenimci bütçe (commit `516829f8`, 10:21)

`oykun.cift_hukmu`:

- **`CIFT_ADIM_BUTCESI` = 300 000** (ön kaydın seçim kuralı; `ozet/butce_secimi.json`): ek girdilerde (yapılı + yönlendirilmiş) iki tarafın YÜRÜTTÜĞÜ toplam adım; atlanan ve tek taraf hükümsüz girdiler dahil. Yeni ek girdi ancak sayaç bütçenin altındaysa başlar. Taban girdileri (64) bütçeye sayılmaz.
- **Duvar saati yalnız emniyet** (`SURE_BUTCESI_SN` = 600 sn): döngü başında ya da `calistir` içinde tetiklenirse hüküm `hükümsüz` "bütçe: süre (emniyet kesicisi; N girdi)"; kısaltılmış `fark_yok` / arayüz dönmez.
- **Anahtar `oykun.ADIM_BUTCELI`** (öntanım açık). Kapalıyken GK-E4a'nın yolu aynen (`ESKI_SURE_BUTCESI_SN` 60 × `YONLU_SURE_PAYI` 0,5 = 30 sn'lik pay; süre nedenli gözlemde sessiz kesme).
- Kayıt: `kapsam.uretec.ek_adim`, `kapsam.uretec.butce_doldu`. Hükmün `neden` metni değişmedi (imzalar eski kayıtlarla karşılaştırılabilir).
- `k2_aday_olc.py`: `--e5 <a,b | a | b | kapali>` (olc1 / olc2), `n1 --kural e5a | e5b`, ortam değişkeni `KARADUL_K2_E5` (bu betiği içe aktaran `donusum_olc.py k2` için); çıktıda `girdi_imzasi_sha256`, `sure_nedenli_hukumsuz`, `butce_dolan_cift`.
- Maliyetin neden "yürütülen adım" olduğu: süre payına varan çiftte (`FUN_10009feec`) kayıtlı adım 2 658'di; süreyi iki tarafta aynı nedenle hükümsüz olup atlanan 8–10 ek girdi (her biri 2 × 5 000 adım) harcıyordu. Bu paketin ölçümünde o çiftin ek adımı 100 839 çıktı (ön kayıttaki üst sınır kestirimi 103 303); en büyük ek adım 101 411 (`FUN_00165940`; kestirim 104 799).

**Testler (`tests/test_gk_e5_butce.py`, 15):** saf 14 — sabitler ve tek tanım; sahte saatle biri 10 000 kat yavaş iki "makinede" aynı girdi dizisi ve hüküm; anahtar kapalıyken aynı iki makinenin FARKLI sayıda girdi koştuğu (onarılan kusurun kendisi); bütçe sınırı (eşitlikte yeni girdi yok); taban girdilerinin bütçeye sayılmaması; atlanan girdinin adımının sayılması; emniyet tetiklenince `hükümsüz` (döngü başı, arayüz hükmü, `calistir` içi, taban girdisi); emniyetten önce bulunan kesin farkın kalması; emniyet süresinin anahtara göre seçimi; ölçüm betiğinin anahtarları. Öykünücülü 1 — gerçek döngülü çift, gerçek saat ↔ hızlı akan saat (ikinci koşuda saat ≈ 90 sn gösterir: eski 30 sn'lik pay aşılır, emniyet aşılmaz): hüküm, girdi sayısı, ek adım eşit; anahtar kapalıyken aynı saatte girdi sayısı azalır.

## Sıra 3 — kural (b): ELF'te içe aktarılan veri adı eşlemesi (commit `e896f875`, 10:24)

- `goruntu.elf_simge_adlari` (saf): ELF simge tablolarından (`.symtab` + `.dynsym`) içe aktarılan VERİ adları (tanımsız + `STT_OBJECT`) ve ikilideki bütün simge adları → `Goruntu.ice_veri_adlari`, `Goruntu.simge_adlari` (Mach-O'da boş).
- `yerlestir.UrunCozucu.veri_adi_esle(ad)`: `_X` → `X` yalnız ön kayıt §2'nin dört koşulu tutuyorsa; `dis_adres`'te EN SON yol (adres taşıyan ad → ad haritası → ham içe aktarım eşitliği → veri adı eşlemesi → `hükümsüz`). Çözüm sayımında ayrı satır: "içe aktarılan veri adı (_X → X)". GOT üstünden erişim özgünün `X` yuvasına gider (var olan `got_yuvasi` yolu).
- **Anahtar `yerlestir.VERI_ADI_ESLEME`** (öntanım açık); `k2_aday_olc.py --e5 b`.
- **Geçicilik ve kaldırma:** ürün ELF'te içe aktarılan veri adını C adıyla yazınca (PLAN E-2 = GK-EÖ1) aday nesneler `X`'e başvurur; ölçüm kayıtlarının `cozum` alanında "içe aktarılan veri adı (_X → X)" satırı 0'a iner. O zaman: anahtarı kapat, bir ölçümle hükümlerin değişmediğini göster, sonra `veri_adi_esle`, `VERI_ADI_ESLEME`, `VERI_ADI_YOLU`, `Goruntu.ice_veri_adlari` / `simge_adlari`, `elf_simge_adlari` ve `tests/test_gk_e5_veri_adi.py` silinir.
- Neden anlamca doğru: Ghidra'nın `_stderr`'i "`stderr` simgesinin adresindeki değer"dir; önsöz onu işaretçi boyunda nesne olarak bildirir (GK-VT3). Aday `_stderr`'i okurken özgünün `stderr` değişkeninin adresinden okur; özgün de GOT üstünden aynı adrese varır. Eşleme yanlışsa (ad başka bir nesneyi gösteriyorsa) iki taraf FARKLI bellek okur: sonuç yanlış kabul değil yanlış ret olur.

**Testler (`tests/test_gk_e5_veri_adi.py`, 20):** saf / gerçek görüntü 18 — simge tablosu ayrıştırma (tanımsız veri; işlev, tanımlı veri, tipsiz simge dışarıda; `.symtab` da okunur); olumlu eşleme ve adın ayırt edilmesi; **on olumsuz koşul** (özgünde `_X` var; X'in saplaması var; X içe aktarılan işlev — saplamalı ve saplamasız —; X tanımlı veri; X yok; iki alt çizgi; alt çizgisiz; Mach-O; yapay adresi olmayan veri); önekli çözücü ve kapalı anahtar; çözüm sırası (program adı ve ham eşitlik önce); GOT yuvası; nesne ↔ nesne çözücüsünde dal yok; S8 `debian/cat` görüntüsünde `stderr` / `stdout` / `optind` içe aktarılan veri, işlev adına dokunulmaz; Mach-O görüntüde küme boş. Öykünücülü 2 — `_stderr`'i okuyan aday `stderr`'i okuyanla aynı gözlem, `_stdout`'u okuyan FARKLI; çift düzeyinde `_stdout` ↔ `stderr` `fark_yok` olamaz.

## Sıra 4 — ölçümler

Hepsi Ghidra kuyruğunda, art arda, tek koşu (`ozet/zincir_a.sh`, `zincir_b.sh`, `surucu.sh`; günlükler `ozet/gunluk/`). Kıyas aracı `ozet/kiyas_e5.py` (çift çift: imza, girdi sayısı, ek adım, sınıf geçişi, süre).

### 4.1 Belirlenimcilik (E1): Ölçüm 2, iki koşu, anahtar açık

| Koşu | Kod / anahtar | Saat | Yük (baş → son) | Koşu süresi | Hüküm imzası | Girdi imzası | `fark_var` / arayüz / `fark_yok` (+ iki taraf tuzak) / `hükümsüz` | süre nedenli `hükümsüz` | bütçesi dolan |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `516829f8`, `--e5 a` | 10:22 – 10:31 | 29,5 → 37,3 (doğal: başka proje + tanık üretimi) | 537,5 sn | `d266e91e8d1eda5d` | `e7013513982ec4d2` | 18 / 50 / 95 (+3) / 34 | 0 | 0 |
| 2 | `e896f875`, `--e5 a,b`, **yapay yük: 2 meşgul çekirdek** | 10:42 – 10:49 | 15,0 → 17,9 | 399,7 sn | `d266e91e8d1eda5d` | `e7013513982ec4d2` | 18 / 50 / 95 (+3) / 34 | 0 | 0 |

- **200 / 200 çiftte hüküm imzası, `girdi_sayisi` ve ek adım EŞİT** (`ozet/kiyas_olc2_a1_abyuk.json`). Girdi imzası = (çıktı, dosya, işlev, girdi sayısı) dizisinin sha256'ı.
- İki koşunun yükü farklıydı ama beklenen yönde değil: doğal yük koşu 1'de daha yüksekti (30–43), yapay yüklü koşu 2'de 15–18. İddia şudur: yük 15–18 (+ 2 meşgul çekirdek) ↔ 30–43 arasında hüküm ve girdi sayısı değişmedi. **8 meşgul çekirdekli kol koşulmadı (ana oturumun kısıtı): "kalan".**
- GK-E4a'nın kaydıyla (aynı motor, süre paylı): imza GK-E4a'nın İKİNCİ Ölçüm 2 koşusununkiyle aynı (`d266e91e…`); ilk koşusundan tek fark `FUN_10009feec`'in girdi sayısı 68 → 93 (GK-E4a'da yüke göre 68 ↔ 93 oynayan çift; bugün yük 30–43 altında da 93). Hüküm sınıfı değişen çift 0 / 200 (`ozet/kiyas_olc2_gke4a_a1.json`).
- Emniyet (600 sn) hiç tetiklenmedi; bütçeye (300 000) varan çift yok; en büyük ek adım 101 411.

### 4.2 (a)'nın N1'i ve geriye gitme (E2)

| Küme | hücre / çift | anahtar kapalı | anahtar açık | `fark_var → fark_yok` | sınıfı değişen | imzası / girdi sayısı değişen | en büyük ek adım |
|---|---|---|---|---|---|---|---|
| N1: GK-E2 `n1` kolu (90 mutant × −O1 / −O2; `n1 --kural e5a`; 10:31 – 10:42, 654 sn) | 180 | 92 / 30 / 12 / 46 | 92 / 30 / 12 / 46 | **0** | 0 | 0 / 0 | 69 764 |
| zstd tanıkları, yeniden üretilen (80 tanık; anahtarlar kapalı ↔ `a,b`; 10:51 – 10:55) | 160 | 25 / 33 / 0 / 102 | 25 / 33 / 0 / 102 | **0** | 0 | 0 / 0 | 66 875 |
| Ölçüm 2 (GK-E4a kaydı ↔ koşu 1) | 200 | 18 / 50 / 95 (+3) / 34 | 18 / 50 / 95 (+3) / 34 | **0** | 0 | 1 / 1 (`FUN_10009feec`) | 101 411 |
| Ölçüm 1 (GK-E4a kaydı ↔ bugün `a,b`; 10:56 – 10:58, 124 sn, yük 15,6) | 200 | 0 / 0 / 192 / 8 | 0 / 0 / 192 / 8 | **0** (`fark_var` 0 / 200) | 0 | 0 / 0 | 71 908 |

(sütunlar `fark_var` / arayüz / `fark_yok` / `hükümsüz`.)

- N1'in kapalı kolu GK-E4a'nın kaydıyla (`n1_e4a_dondurulmus.json`, açık kol) 180 / 180 hücrede imza eşit: **anahtar kapalıyken motor GK-E4a'nın motorudur** (önce → sonra kıyası aynı kodla yapılabiliyor).
- zstd tanıkları: mutant düzeyi 14 / 17 / 0 / 49, hükümlülerde `fark_yok` 0 / 31; hüküm imzası üç kayıtta aynı (`5a295570c9971291`: GK-E4a'nın kaydı, bugün anahtarlar kapalı, bugün `a,b` açık). GK-E1 küçük sınamasının N1 hücreleri (18) `n1` kolunun 180'inin alt kümesidir.
- sqlite3 ve redis tanıklarında N1 ÖLÇÜLMEDİ (üretilmedi): "kalan".

### 4.3 (b): GK-VT3 örneklemi (E3) ve N1

| GK-VT3 örneklemi (131 kimlik; aday nesneleri yeniden derlendi, 130 / 131) | `fark_var` | arayüz | `fark_yok` | `hükümsüz` | "içe aktarılan ad eşlenemedi" |
|---|---|---|---|---|---|
| GK-VT3'ün kaydı (2 Aralık) | 0 | 0 | 0 | 131 | 129 |
| bugün, (b) kapalı (`KARADUL_K2_E5=a`) | 0 | 0 | 0 | **131** | 129 (+ aday nesnesi yok 1, hedef içeriği çıkarılamadı 1) |
| bugün, (b) açık (`a,b`; 10:49 – 10:51, 99,6 sn) | **27** | **25** | **9** | **70** | **0** |

- `hükümsüz` %100 → **%53,4 (70 / 131)**. Kalan `hükümsüz`ün nedenleri: değişmez veri kopyası gözlenebilire ulaştı 38, kapsam kapısı 18, SIMD 7, adım bütçesi 4, tek taraf hükümsüz 1, aday nesnesi yok 1, hedef içeriği çıkarılamadı 1. En büyük neden artık dizgi kopyası (adayın `fprintf` biçim dizgisi özgünde tek yerde bulunamıyor): GK-E6'nın yanında ayrı bir kalem.
- (b) kapalı kolun ilk kaydı bir özet betiğimin hatasıyla ezildi (betik çıktısını girdi dosyasının üstüne yazdı); kol yeniden koşuldu, ilk koşunun günlüğü `ozet/gunluk/vt3_k2_a_ilk_kosu.log`'da (imza `b4eec86ce916fd83`).
- **Yeni `fark_var` 27 çift; mekanik sınıf (`ozet/vt3_isaret.json`; elle inceleme değil):** kanal a 24 — aday günlük çağrısı yapıyor (`fwrite` / `fputc` / `__fprintf_chk`), özgün dönüyor ya da başka çağrı yapıyor 15; başka olay ayrışması 6 (2'si `dönüş ↔ dönmez`, 2'si günlük yolundaki yerel çağrı ↔ dönüş); tek taraf bellek tuzağı 2; `çağrı:putc ↔ kuyruk:putc` 1 — ve kanal c 3.
  - **27'nin 23'ü aynı izi taşıyor (sıkı ölçüt), 24'ü gevşek ölçütle (kanal a'nın tamamı):** önsöz genel veriyi İŞARETSİZ bildiriyor (`extern undefined4 DAT_00250010; /* dokum_boylu */`), aday kaynağı onu bir sabitle karşılaştırıyor (`2 < DAT_00250010`), özgünün komut dökümünde AYNI sabitle `cmp wN,#K` ve hemen ardından İŞARETLİ dal (`b.gt` / `b.le` / `b.lt` / `b.ge`) var. Günlük çağrısı ayrışan 15 çiftin 14'ü sıkı izi taşıyor (sıkı izi taşımayan dört çift: üç kanal c ve `FUN_001bbc80`). Değişkenler zstd'nin günlük düzeyleri (`int`).
  - Elle okunan 1 çift: zstd `FUN_0012d928` — özgün `cmp w2,#0x3; b.gt` (işaretli), aday `3 < DAT_00250010` (önsözde `undefined4`: işaretsiz). İlk çağrıdan sonra o veri tembel bellekten rastgele sözcük olur; en üst biti doluysa özgün günlüğü atlar, aday yazar: karşı örneğin biçimi (`çağrı:fputc ↔ dönüş:`, girdi 2) bununla uyumlu. Karşı örnek öykünmeyle adım adım İZLENMEDİ; öbür 22 çift yalnız mekanik iz (TAHMİN: aynı neden).
  - Bu, K2'nin doğru gördüğü bir KAYNAK farkıdır (gözlem modeline göre gerçek fark; gerçekçi girdide — düzey ≥ 0 — görünmez). Kök neden önsözün `dokum_boylu` bildiriminin işareti yitirmesi (GK-VT2'nin sahası): **ürün tarafı için yeni bulgu.** K2'ye kural önerilmez (kabul yönlü olur ve gerçek bir tip hatasını gizler).
  - Kalan 3 çift (kanal c: tree `FUN_00107010` "8 ↔ 0 bayt", zstd `FUN_001f1140`, `util_issamefilestat` "4 ↔ 0 bayt": aday çerçeve dışına yazıyor, özgün yazmıyor) incelenmedi.
- **Eşlemenin kendisi fark üretiyor mu:** ölçüldü, üretmiyor. (b) açık kolun 1 093 kanal b kaydında akış alan belgeli çağrılar (`fileno` 192, `__fprintf_chk` 98, `fputs` 60) var; **akış argümanının yazmacında (x0 / x1) fark kaydı 0** (`ozet/vt3_akis.json`): bu çağrılardaki farklar argüman olmayan yazmaçlarda (`fileno:x1,x2`) ya da değişken argümanda (`__fprintf_chk:x4`). Eşleme yanlış adrese gitseydi aday başka `FILE *` okur, fark akış argümanında görünürdü.
- **N1 (b):** kural yalnız ürün yolunda ve yalnız önceden `hükümsüz` olan çiftte ateşler. Ölçüm 2 (200): `a` ↔ `a,b` 200 / 200 çift birebir (4.1'in iki koşusu; "içe aktarılan veri adı" çözüm satırı 0 çiftte). zstd tanıkları (160 hücre): kapalı ↔ açık birebir (4.2). GK-VT3 örnekleminde `fark_var → fark_yok` geçişi tanımsız (önce 131 / 131 `hükümsüz`). Nesne ↔ nesne çözücüsünde dalın olmadığı testle sabit (`test_nesne_nesne_kipinde_kural_yok`). Yapay olumsuz çiftler: Sıra 3'ün on olumsuz koşulu + öykünücülü iki test (`_stdout` ↔ `stderr` ayrışır).
- **Bu örneklemde (b)'nin yanlış kabulü ÖLÇÜLMEDİ:** yeni 9 `fark_yok` için bağımsız zemin yok (gerçek adaylar; tanıklı değil). A-47 aynen: `fark_yok` kanıt satırıdır.

### 4.4 Süre (E8; hepsi yük altında)

| Ölçüm 2 (200 çift) | yük | çift başına ortanca | %90 | %95 | en uzun | koşu |
|---|---|---|---|---|---|---|
| GK-E4a kaydı (süre paylı, ilk koşu) | 11–14 | 0,68 sn | 6,2 sn | 8,1 sn | 30,7 sn | 403 sn |
| koşu 1 (adım bütçeli) | 30–43 | 0,79 sn | 7,2 sn | 9,4 sn | 40,4 sn | 538 sn |
| koşu 2 (adım bütçeli, + 2 meşgul çekirdek) | 15–18 | 0,66 sn | 5,8 sn | 7,6 sn | 32,5 sn | 400 sn |

- En uzun çift artık 30 sn'de kesilmiyor (`FUN_10009feec`: 40,4 / 32,5 sn; ek adımı 100 839). Bütçe dolsaydı en kötü hâl TAHMİN 300 000 / 2 500 adım / sn ≈ 120 sn.
- N1 (180 hücre): hücre başına ortanca 0,18 → 0,19 sn, %95 8,4 → 8,4 sn, en uzun 16,9 → 17,7 sn (aynı koşunun iki kolu). zstd tanıkları: koşu 133 sn (kapalı) / 122 sn (açık).

## Ön kaydın hükmü

| No | Beklenti (ön kayıt) | Ölçülen | Hüküm |
|---|---|---|---|
| E1 | Ölçüm 2'nin iki koşusunda (biri 2 meşgul çekirdekle) hüküm imzası ve girdi sayısı 200 / 200 eşit; `hükümsüz` "bütçe: süre" 0 / 200 | imza `d266e91e8d1eda5d` = `d266e91e8d1eda5d`; girdi imzası eşit; ek adım 200 / 200 eşit; süre nedenli hükümsüz 0 / 0 | **tuttu** (yük kolu 2 çekirdek; 8 çekirdek "kalan") |
| E2 | N1 `fark_var → fark_yok` 0; Ölçüm 1 / 2'de sınıfı değişen çift 0; `FUN_10009feec` TAHMİN 93 girdi, `fark_yok`; bütçeye varan çift 0 | N1 0 / 180 (hücrelerin 180'i birebir); zstd tanıkları 0 / 160; Ölçüm 1 0 / 200; Ölçüm 2 0 / 200; `FUN_10009feec` 93 girdi, `fark_yok`; bütçeye varan 0 (en büyük ek adım 101 411 / 300 000) | **tuttu** (sqlite3 / redis tanıklarında ölçülmedi) |
| E3 | GK-VT3 örnekleminde `hükümsüz` 131 → TAHMİN 40–100; "eşlenemedi" 129 → 0–10; `fark_var` 3–30, arayüz 15–60, `fark_yok` 3–40; N1: Ölçüm 2'de değişen çift 0, zstd tanıklarında imza eşit; yapay olumsuzlar `fark_var` / eşlemesiz kalır | `hükümsüz` **70**; "eşlenemedi" **0**; `fark_var` 27, arayüz 25, `fark_yok` 9; Ölçüm 2 `a` ↔ `a,b` 200 / 200 birebir; zstd imzası eşit; on olumsuz koşul + iki öykünücülü test geçti | **tuttu** (beş aralığın beşi; `fark_var` üst sınıra yakın: 27 / 30) |
| E4 | (c-i) | kod yazılmadı (ana oturumun kapsam kararı); sayım ön kayıt §0.3 | **ölçülmedi** |
| E5 | (c-ii) | kod yazılmadı; sınıfta elle doğrulanmış gerçek fark var (kural için hazır değil) | **ölçülmedi** |
| E6 | (d) | kod yazılmadı; sayım ön kayıt §0.3 | **ölçülmedi** |
| E7 | Ölçüm 1 `fark_var` 0 / 200 | **0 / 200** (`a,b` açık; imza GK-E4a'nın Ölçüm 1 imzası `02bace4a3caf069a`) | **tuttu** |
| E8 | çift başına ortanca değişmez (0,5–0,9 sn; yük altında 2 katına kadar); en uzun çift TAHMİN 40–120 sn; koşu 330–700 sn | ortanca 0,79 / 0,66 sn; en uzun 40,4 / 32,5 sn; koşu 538 / 400 sn | ortanca ve koşu **tuttu**; en uzun çift koşu 1'de tuttu, koşu 2'de aralığın ALTINDA (32,5 sn: beklenenden kısa) |
| E9 | yeni mutant ≥ 10 (kural başına ≥ 4), hepsi ölür; eski tanımlar yine ölür | yeni **26 / 26** öldü (a 13, b 13); eski GK-E1 17 / 17, GK-E2 19 / 19, GK-E3 21 / 21, GK-E4a 53 / 53 öldü; bayatlayan `find` yok | **tuttu** |
| E10 | öykünücülü testler: eski 144 + yeniler; kalan 0 | 179 / 179 (eski 144 + yeni 35); atlanan 0, kalan 0 | **tuttu** (ilk koşuda yeni bir test kendini atlamıştı: test kusuru, düzeltildi) |

## (c-i), (c-ii), (d): yazılmadı — neden ve GK-E5b için

- Ana oturumun 10:1x kararıyla bu pakette kod yok. Sayım ön kayıt §0.3'te, taslak §3–§5'te.
- **(c-ii) için uyarı (hüküm 4'ün koşulu):** önceki paketlerin elle incelediği 5 "tek taraf tuzak" çiftinin 1'i GERÇEK FARK (GK-G1: mac/tmux `screen_resize_cursor`; Ghidra değişken argümanları yitirmiş), 3'ü "kesin değil" (GK-E4a'nın `RB_REMOVE` kalıbı). Sınıf olduğu gibi kurala bağlanırsa gerçek farkı gizler; "girdi atma" kuralının `screen_resize_cursor`'ı hâlâ `fark_var` bırakıp bırakmadığı GK-E5b'nin İLK N1 sınaması olmalı. Sınıf büyük: dört kümede 29 `fark_var` (gerçek aday kümelerinde 22 / 55).
- **(c-i):** gerçek aday kümelerinde sınıf "kuyruk X ↔ çağrı X"tir (11 çift; incelenen 5 / 5 fark değil, hepsi YEREL dönmez işlev: `xalloc_die`, htop `fail`). `_chk` dönüşümü gerçek adaylarda 0 çift (TAHMİN: K2 profili `-fno-builtin` olduğu için); yalnız eşdeğer küçük sınamada 3 hücre. Öncelik yerel dönmez çıkarımında (GK-E3 önerisi 1), `_chk` tablosu ikinci.
- **(d):** kanal b içeren arayüz çifti üç gerçek aday kümesinde 57; kanal d 94 (yalnız sayıldı).

## GK-E6 / GK-E4b için öneriler (bu paketin dışı; dokunulmadı)

1. **Bütçeyi atlanan girdiler yiyor (üreteç; yeni ön kayıt ister).** `FUN_10009feec`'te ek adımın 100 839'unun ≈ 100 000'i iki tarafta atlanan 10 girdiden (her biri en çok 2 × 5 000 adım). Üreteç aynı sonsuz döngüye götüren önerileri ayırt etmiyor. Öneri: bir hedefin önerisi iki tarafta adım bütçesine vardıysa o (taraf, karşılaştırma noktası) için yeni öneri üretme. Kayıtta artık `ek_adim` var: "bütçe nereye gitti" sorusu çift başına sayılabilir.
2. **Kitaplık çağrısı dönüşümü sınıfı `_chk`'ten geniş (eşdeğer çiftlerde):** küçük sınamanın P(a) + P(b) hücrelerinde `__sprintf_chk ↔ strcpy` 3, `fprintf ↔ fwrite` 3, `fprintf ↔ fputc` 1. Gerçek aday kümelerinde (K2 profili `-fno-builtin`) bu sınıf 0: TAHMİN, profil dönüşümü kapattığı için. GK-E5b'nin `_chk` tablosu ürün yolunda sayılamayan bir kazanca yazılmış olur; önce ürün yolunda sayılmalı.
3. **"Tek taraf tuzak" eşdeğer kodda da çıkıyor:** aynı kaynağın iki derlemesinde (küçük sınama) 7 hücre. Sınıfın içinde hem kesin yanlış ret (bunlar) hem gerçek fark (`screen_resize_cursor`) var: ayrım tuzağa düşen yüklemenin öbür tarafta kullanılıp kullanılmadığına bakmadan yapılamaz.
4. **İki taraf tuzak, sınıf farklı:** GK-E3'ün kuralının bıraktığı 4 + 4 çift (Ölçüm 2, GK-DÖ1) duruyor (GK-E3 önerileri 2–3: tuzak adresinin kökeni).
5. **GK-E6 (işlevden ayrılmış parça) hâlâ zstd tanıklarının ana hükümsüz nedeni**; bu paket ona dokunmadı. TLV sayfa başvurusu, `prfm` / `frint` / SIMD için bu pakette yeni gözlem yok.
6. **GK-E4b:** K2 sayıları artık yükten bağımsız alınabilir (belirlenimcilik ölçümü yukarıda). Tam yük kolu (8 meşgul çekirdek) koşulmadı: GK-E4b'nin ilk koşusu aynı zamanda o kol olabilir (iki koşu, imza + girdi imzası).
7. **Ürün tarafı (PLAN E-2):** (b) geçicidir; E-2 main'e girince "içe aktarılan veri adı (_X → X)" sayımı 0'a inmeli. İnmezse E-2 eksik demektir: sayım E-2'nin kabul ölçütü olarak kullanılabilir.

## Mutasyon ve testler

- **Tam takım KOŞULMADI** (ana oturumun 10:1x kararı; ana oturum koşacak). Bu paketin dokunduğu testler ve K2 takımı koşuldu.
- **Saf testler (worktree, son commit):** GK-E1 … GK-E5 + zemin: `tests/test_gk_e{1_oykun,1_yerlestir,2_urun_yolu,3_kurallar,4a_uretec,5_butce,5_veri_adi}.py`, `test_gk_z1_zemin.py`, `test_gk_z2_redis.py` — **175 geçti / 43 atlandı** (atlananlar öykünücülü testler; 2,96 sn).
- **Öykünücülü testler (`KARADUL_OYKUN_TESTI=1`, Ghidra kuyruğu):** GK-E1 44 + 12, GK-E2 24, GK-E3 25, GK-E4a 39 (= eski 144) + GK-E5 35 (bütçe 15, veri adı 20) = **179 / 179 geçti, atlanan 0, kalan 0** (11:04 – 11:05, kod `9e406dda`'nın içeriği; günlük `ozet/gunluk/oyk_testleri.log`). İlk koşuda (10:55, kod `473f015b`) 177 geçti / 1 atlandı: atlanan, bu paketin öykünücülü belirlenimcilik testiydi (hızlı saat 600 sn'lik emniyeti aşıyor, test kendini atlıyordu: TEST kusuru, motor değil); düzeltildi (`9e406dda`).
- **Mutasyon — yeni (`scripts/measurement/mutation_specs_gk_e5.json`): 26 / 26 öldü** (a 13, b 13; saf testlerle; worktree'de, o sırada worktree'den kod yükleyen ölçüm yoktu). Günlük `ozet/gunluk/mutasyon_e5.log`.
- **Mutasyon — eski tanımlar (dokunulan dosyalara bakanlar):** GK-E4a **53 / 53** (saf; `mutasyon_e4a.log`). Öykünücülü testlerle, kuyrukta, kod kopyasında (`kod_son3`; 11:05 – 11:08): GK-E1 **17 / 17**, GK-E2 **19 / 19**, GK-E3 **21 / 21** öldü (yaşayan 0, hata 0). Bayatlayan `find` metni yok (dört eski tanımda `find` hâlâ tekil).
- **Emniyetin yan etkisi (bulundu, onarıldı):** `gke1_butce_adim` mutantı (adım bütçesi denetlenmez) sonsuz döngüyü artık 600 sn'lik emniyete bırakıyordu (eskiden 60 sn) ve `mutation_probe`'un 600 sn'lik test zaman aşımına dayanıyordu. İlk zincir bu mutantta durduruldu (11:04); `tests/test_gk_e1_oykun.py::test_a46_4_butce_adim` emniyeti kendi içinde 20 sn'ye çekecek biçimde düzeltildi (adım bütçesi sağlamken emniyet hiç devreye girmez; testin iddiası aynı). `zemin_olc.py`'nin inceleme koşuları da `O.SURE_BUTCESI_SN` okuyor (satır 684, 1066): orada süre sınırı 60 → 600 sn oldu (dosyaya dokunulmadı; bilgi).

## Anahtarlar ve yeniden ölçüm (ana oturumun doğrulaması için)

| Kural | Anahtar (öntanım açık) | Ölçüm betiğinde |
|---|---|---|
| (a) belirlenimci bütçe | `oykun.ADIM_BUTCELI` (bütçe `oykun.CIFT_ADIM_BUTCESI` = 300 000; emniyet `oykun.SURE_BUTCESI_SN` = 600) | `k2_aday_olc.py olc1/olc2 --e5 a`; `n1 --kural e5a` |
| (b) veri adı eşlemesi | `yerlestir.VERI_ADI_ESLEME` | `--e5 b` / `--e5 a,b`; `n1 --kural e5b` |
| ikisi kapalı (GK-E4a'nın motoru) | — | `--e5 kapali`; öbür betiklerde ortam değişkeni `KARADUL_K2_E5=kapali` (ya da `a`, `b`, `a,b`) |

Komutlar (worktree kökünden; `Q=~/karadul_olcum/ghidra_kuyruk.sh`, `PY=/opt/anaconda3/bin/python`, `O=~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/ozet`; ortam `PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 GHIDRA_INSTALL_DIR=…`):

- **(a) belirlenimcilik:** `$Q ANA olc2 $PY scripts/arge/gerikurma/k2_aday_olc.py olc2 --n 100 --uretec kapi --e5 a --cikti <A.json>` iki kez (ikincisinde yük); beklenen `hukum_imzasi_sha256` `d266e91e8d1eda5d…`, `girdi_imzasi_sha256` `e7013513982ec4d2…`. Çift çift kıyas: `$PY $O/kiyas_e5.py <A.json> <B.json>`.
- **(a) N1:** `$Q ANA n1 $PY scripts/arge/gerikurma/k2_aday_olc.py n1 --kume ~/karadul_olcum/runs/dalga1-2026-11-23/GKD/kucuk/tree/kume.json --islev 100 --kural e5a --cikti <N.json>`; özet `$PY $O/n1_ozet.py <N.json>` (beklenen: iki kol 92 / 30 / 12 / 46, `fark_var_kabul` 0).
- **(a) + (b), zstd tanıkları (SAKLANAN nesnelerle; yeniden üretim gerekmez):** `KARADUL_ZEMIN_KOKU=$O/tanik $Q ANA zstd $PY $O/zemin_k2_anahtar.py <kapali | a | a,b> k2 --program zstd --etiket ana --kosu <ad> --adim kapi` → `$O/tanik/ozet/zstd_k2_ana_<ad>.json`; beklenen imza `5a295570c9971291…` (üç anahtar durumunda da).
- **(b) GK-VT3 örneklemi (SAKLANAN aday nesneleriyle):** `KARADUL_K2_E5=a $Q ANA vt3 $PY scripts/arge/gerikurma/donusum_olc.py k2 --girdi $O/vt3_aday_saklanan.json --s8-taban ~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_9f346e41 --cikti <V_a.json>` (beklenen 131 `hükümsüz`, imza `b4eec86ce916fd83…`) ve `KARADUL_K2_E5=a,b …` (beklenen 27 / 25 / 9 / 70, imza `55659189d0b35b63…`); özet `$PY $O/vt3_ozet.py <V_a.json> <V_ab.json> <özet.json>`, işaret izi `$PY $O/vt3_isaret.py <V_ab.json>` (131 birimin önsözü ve gölge kaynağı `ozet/tanik/vt3_kaynak/`'ta saklı; beklenen sıkı iz 23 / 27).
- **Ölçüm 1:** `… k2_aday_olc.py olc1 --n 100 --uretec kapi --e5 a,b --cikti <json>`; beklenen imza `02bace4a3caf069a…`, `fark_var` 0.
- **Testler:** `KARADUL_OYKUN_TESTI=1 $Q ANA oyk $PY -m pytest -q -p no:cacheprovider tests/test_gk_e1_oykun.py tests/test_gk_e1_yerlestir.py tests/test_gk_e2_urun_yolu.py tests/test_gk_e3_kurallar.py tests/test_gk_e4a_uretec.py tests/test_gk_e5_butce.py tests/test_gk_e5_veri_adi.py` (beklenen 179 geçti). Mutasyon: `$PY scripts/mutation_probe.py --spec scripts/measurement/mutation_specs_gk_e5.json` (26 / 26; saf).

## Kalan

- **(c-i), (c-ii), (d): kod yazılmadı** (ana oturumun kapsam kararı; GK-E5b). Sayım ve taslak ön kayıtta.
- **Belirlenimciliğin tam yük kolu (8 meşgul çekirdek) koşulmadı** (yük kısıtı; 2 çekirdekle ve doğal yük 15–43 arasında ölçüldü).
- **sqlite3 ve redis tanıkları üretilmedi**; (a)'nın N1'i o tanıklarda ölçülmedi. GK-Z1 / GK-E4a'nın sınama kümeleri de üretilmedi (yalnız zstd geliştirme kümesi).
- **GK-G1 örneklemi (44) yeniden üretilmedi / ölçülmedi** ((c) / (d) kapsam dışı).
- **Tam takım koşulmadı** (ana oturum koşacak).
- GK-VT3 örnekleminin yeni 27 `fark_var`'ı: 1'i elle okundu, 23'ü mekanik izle sınıflandı, 3 kanal c çifti incelenmedi; yeni 25 arayüz ve 9 `fark_yok` çifti incelenmedi.
- GK-E1 küçük sınaması (128 hücre) ve GK-DÖ1 örneklemi yeni motorla yeniden koşulmadı (N1 hücreleri `n1` kolunda ölçüldü).
- Emniyetin (600 sn) gerçekten tetiklendiği bir çift ölçümlerde çıkmadı; davranışı yalnız saf testlerle (sahte saat) sınandı.

## Commit'ler (bu dal, taban `bcd54d8d`)

`b38a701a` **ön kayıt** · `516829f8` **kural (a)**: belirlenimci bütçe + testleri + `k2_aday_olc.py` anahtarları · `e896f875` **kural (b)**: veri adı eşlemesi + testleri · `d76d66a8` belge (ilk ilerleme) · `473f015b` mutasyon tanımları (26) + bir olumsuz koşul · `d2bd7886` test: nesne ↔ nesne kipinde dal yok · `9e406dda` test düzeltmeleri (öykünücülü belirlenimcilik testi; A-46 adım bütçesi testinde emniyet 20 sn) · bu kapanış commit'i (belge). Kural başına ayrı commit: (a) `516829f8`, (b) `e896f875`. `Co-Authored-By` satırı yok; push / merge yok.

## Temizlik ve ayak izi

- **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/`. Paket boyunca en çok ≈ 0,46 GB (5 GB sınırının altında). Bitişte (11:11) `ozet/` dışı silindi (`ozet/temizle.sh`; günlük `ozet/gunluk/temizle.log`): `zstd/` 147 MB (kaynak klonu, kapsam ve test ikilileri, mutant nesneleri), `vt3_olcum/` 82 MB, `vt3_aday/` 0,6 MB, `gecici/` 164 MB (dört kod kopyası), `.kabuk/`. **462 MB → 69 MB; silinen ≈ 393 MB; kalan `ozet/` 69 MB.**
- **Saklanan tanık kümesi: `GKE5/ozet/tanik/` (66 MB ≤ 300 MB), kendi başına geçerli bir zemin köküdür** (`KARADUL_ZEMIN_KOKU=…/GKE5/ozet/tanik`):
  - `zstd/mut/` (80 tanığın −O1 / −O2 nesneleri + üretimin bıraktığı öbür mutant nesneleri), `zstd/nesne/O1` (37) ve `O2` (47) özgün nesneler, `zstd/islevler.json`, `ozet/zstd_tanik_ana.json` (+ kur / yoklama / kapsam özetleri, `kunye.json`, `kunye_kiyas.json`); toplam 463 nesne dosyası, 64 MB.
  - **sha256 eşleşmesi:** 80 / 80 tanığın iki nesnesi ve özgün nesnelerin birleşik sha256'ı GK-E4a künyesiyle eşit (`ozet/kunye_kiyas.json`). Saklanan kökle K2 yeniden koşuldu (11:08 – 11:10): imza `5a295570c9971291` (aynı).
  - `vt3_aday/` (GK-VT3 örnekleminin 130 aday nesnesi; 0,6 MB; yolları `ozet/vt3_aday_saklanan.json`'da; ilk 20 kayıt saklanan nesnelerle yeniden koşuldu: 20 / 20 birebir), `vt3_kaynak/` (131 birimin önsözü ve gölge kaynağı; 1,1 MB).
- **Kalan `ozet/` (tanık dışında ≈ 3 MB):** ön sayım betikleri ve çıktıları (`say_*.py/json`, `butce_sec.py`, `butce_secimi.json`), ölçüm kayıtları (`olc2_a_1.json`, `olc2_ab_yuk.json`, `olc1_ab.json`, `n1_e5a.json` + özet, `zstd_k2_ana_e5_{kapali,ab}.json`, `vt3_k2_{a,ab}.json`, `vt3_ozet.json`, `vt3_isaret.json`, `vt3_akis.json`, `kiyas_*.json`), zincir betikleri (`uret_tanik.sh`, `uret_orneklem.sh`, `zincir_{a,b}.sh`, `surucu{,2,3}.sh`, `sakla_dogrula.sh`, `temizle.sh`, `zemin_k2_anahtar.py`, `vt3_aday.py`, `kiyas_e5.py`, `n1_ozet.py`), `gunluk/`.
- **Depoya giren:** yalnız kaynak, test, mutasyon tanımı ve iki belge; üçüncü taraf kaynağı, nesne, ikili, mutant metni, ad dökümü yok (sayı, sınıf, sha256; belgede adı geçen işlevler zstd / htop / gnulib'in açık kaynak adları ve Ghidra'nın adres adlarıdır).
- **Worktree:** tam takım koşulmadığı için geçici bağ KURULMADI; `git status` temiz.
- **Ghidra kuyruğu:** `ghidra_kuyruk.log`'da `GKE5 mut:e1` için 10:58'de `basladi` satırı var, `bitti` satırı YOK (zincir 11:04'te benim tarafımdan durduruldu; kilit bırakıldı, sonraki koşular aynı yuvada başladı).
- **Süreç:** arka planda süreç bırakılmadı (derleme / tanık / öykünme / bekleme döngüsü / yapay yük yok; `pgrep` ile denetlendi).
- **Oturum scratchpad'i:** kullanılmadı.
- **Başka kök:** `ANA/`, `GKD/`, `GKE4A/`, `GKZ1/`, `GKZ2/`, `GKG1/`, `GKVT3/`, `GKDO1/`, `kimlik_v1/` yalnız okundu.

## PAKET BİTTİ
