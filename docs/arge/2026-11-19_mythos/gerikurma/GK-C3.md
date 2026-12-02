# GK-C3 — önsözün "çelişki" kuralı: Ghidra imzasındaki `undefined…` konumları bilgisiz — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKC3.md`. **Taban:** main `df8fa8f4` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-C3_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/`. **Sert son:** 12:45. `import karadul` → worktree. Başlangıç 10:30; `uptime` 10:30 yük 7,71 / 8,69 / 10,02; disk boş 266 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sayım ve sınıflama (E, EV2, taban; kod değişmeden) | bitti 10:31–10:37 (ön kayıt §1) |
| 2 | Ön kayıt | bitti, `7d34a740` (sınıflama betiği `402a366b`) |
| 3 | Kural + testler | bitti, `4bb9f392` |
| 4 | Bayrak kapalı taban (C1) | bitti 10:44–10:46: TUTTU |
| 5 | `cat`, `sort`, sonra 8 ikili: E ve EV2 (C2–C4) | bitti 10:46–10:48 |
| 6 | Davranış (C5, C6) | bitti 10:48–10:58: C5, C6 TUTTU |
| 7 | Mutasyon (C8) | bitti: 17 / 17 + eski 54 / 54 |
| 8 | Tam takım | bitti 10:58–11:11: 12 554 geçti / 60 atlandı / 0 kaldı |
| 9 | Koşu kökü temizliği | bitti 11:14 |

## Kalem 1 — sayım ve sınıflama (10:31–10:37, yük altında: `uptime` 10:36 12,99)

- K4 "önce" (main'in koduyla; `~/karadul_olcum/urun-68a8de17`, ilgili dosyalar `df8fa8f4` ile bayt eşit): taban **1 807**, E 2 076, EV2 **2 180** / 7 127 (EV2 sayısı ana oturumun birleşik ölçümüyle aynı). Bayrak kapalıda geçip bu kolda düşen (K4): E 168, EV2 177. Betik `ozet/betikler/once_k4.sh`, özet `olcum_once_*/ozet_K4_once_*.json`.
- GK-AS2'nin `celiski_sinifi.txt`'si kendi betiğiyle birebir yeniden üretildi (`ozet/gkas2_celiski_sinifi_yeniden.txt`).
- **İki sayımın farkı açıklandı** (`ozet/betikler/gkas2_fark.py`): EV2'de bu paketin 3 778 çelişki adının 10'u taslak (GK-AS2 thunk'ları dışlıyor), 272'si projede yeniden adlandırılmış işlev (Ghidra listesinde o adla kayıt yok; GK-AS2 adla aradığı için atlıyor, önsöz adresle buluyor): 3 778 − 10 − 272 = 3 496 ≈ GK-AS2'nin 3 503'ü (kalan 7: GK-AS2 aynı adın birden çok tanımını ayrı sayıyor). E: 3 897 − 12 − 274 = 3 611 ≈ 3 618.
- Bu paketin sınıflaması (`celiski_olc.py sinifla`; `ozet/sinif_once_{taban,E,EV2}.json`): evrende `celiski` adı taban 2 / E 3 897 / EV2 3 778; tanım ↔ Ghidra farkının %92'si (EV2 3 470 / 3 778) yalnız bilgisiz konumlardan; gerçek çelişki (iki taraf bilgili; parametre sayısı) 0. Tablo ön kayıt §1'de.

## Kalem 3 — kural ve testler (`4bb9f392`)

- `karadul/reconstruction/gerikurma/bildirim.py`: `tip_parcalari`, `tip_boyu` (`TIP_BOYLARI`), `konum_karsilastir`, `imza_uyumu`; `_islev_karari`'da tek değişen yer tanım ↔ Ghidra karşılaştırması (Ghidra kayıtları kendi aralarında farklıysa ve tanım ↔ tanım farkı eskisi gibi çelişki). Taslakta çelişki bu kuralla kalktıysa kaynak `tanimdan`. Sayaç `IslevKarari.bilgisiz_konumlar`. Veri bildirimi kısmına dokunulmadı.
- **Ön kayıttan sapma (daraltma, iki koşul):** tanım tarafı dizi (`uint8_t a[16]` ↔ `undefined1`) ve boş tanım tipi çelişki sayılır; ön kayıt metni yalnız Ghidra tarafı diziyi yazıyordu. Bağımsız sınıflayıcıya da aynı iki koşul eklendi. Etkisi ölçümde: sonra kolunda sınıflayıcının "kalır" sayısı ön kayıttaki 308 / 709 ile karşılaştırılır.
- Test: yeni `tests/test_gk_c3_celiski.py` 56 (bilgisiz konumlar, 18 çelişki kalır durumu, kaynak seçimi, değişmeyenler, birim tablosu); `test_gk_c_bildirim.py` değişmeden geçiyor (bayatlayan yok). İlgili beş dosya 178 geçti.

## Kalem 4 — C1: bayrak kapalı taban (10:44–10:46, yük altında)

- `sinifla` (sonra kodu) `ANA/s8_taban_82595172`: 8 / 8 ikilide önsöz kümesi (`onsoz_kume_sha256`) ve evren karar sayacı önce ile **eşit**; evrende çelişki 2 → 2 (tanım ↔ tanım).
- K4 sonra (`olcum_sonra_taban`): geçen **1 807 → 1 807**, 7 127 dosyanın önsöz sha'sı değişen **0**, çelişki çağrı çifti 5 → 5 (`ozet/kiyas_C1_taban.json`). **C1 TUTTU.**

## Kalem 5 — küçük sınama (`cat`, `sort`; A-42)

- EV2: `cat` 46 → 50, `sort` 102 → 115; E: `cat` 46 → 49, `sort` 101 → 112 (K4, önce → sonra). Yön beklentiyle aynı → 8 ikili koşuldu.

## Kalem 5 — S8 EV2, 8 ikili (K4 sonra 10:46–10:47, yük altında; `ozet/kiyas_EV2.json`)

| ikili | geçen önce → sonra | yeni geçen | düşen | tabanda geçip düşen önce → sonra | çelişki çağrı çifti önce → sonra |
|---|---|---|---|---|---|
| debian/cat | 46 → 50 | 4 | 0 | 6 → 6 | 75 → 1 |
| debian/sort | 102 → 115 | 13 | 0 | 7 → 6 | 219 → 20 |
| debian/tree | 28 → 29 | 1 | 0 | 1 → 1 | 95 → 0 |
| debian/sqlite3 | 95 → 103 | 8 | 0 | 0 → 0 | 539 → 9 |
| debian/htop | 226 → 280 | 54 | 0 | 8 → 0 | 669 → 44 |
| debian/tmux | 469 → 623 | 154 | 0 | 48 → 17 | 3 566 → 247 |
| debian/zstd | 380 → 459 | 79 | 0 | 25 → 2 | 1 312 → 71 |
| mac/tmux | 834 → 1 362 | 528 | 0 | 82 → 10 | 5 371 → 593 |
| **toplam (7 127)** | **2 180 → 3 021** | **841** | **0** | **177 → 42** | **11 846 → 985** |

- Önsözü değişen dosya 4 866; tabanda geçip EV2'de düşen 177'nin 135'i geri geldi, sonra kolunda yeni düşen 0.
- C2: 3 021 beklenti aralığının (2 450 – 2 800) **üstünde** (yön tuttu, aralık TUTMADI). C3: 42 ≤ 60 TUTTU. C4: 985 = öngörü, **birebir** TUTTU.

## Kalem 5 — S8 E, 8 ikili (K4 sonra 10:47–10:48; `ozet/kiyas_E.json`)

| ikili | geçen önce → sonra | yeni geçen | tabanda geçip düşen önce → sonra | çelişki çağrı çifti önce → sonra |
|---|---|---|---|---|
| debian/cat | 46 → 49 | 3 | 6 → 6 | 80 → 16 |
| debian/sort | 101 → 112 | 11 | 8 → 7 | 253 → 100 |
| debian/tree | 29 → 30 | 1 | 0 → 0 | 107 → 23 |
| debian/sqlite3 | 95 → 103 | 8 | 0 → 0 | 553 → 94 |
| debian/htop | 216 → 266 | 50 | 8 → 0 | 776 → 210 |
| debian/tmux | 469 → 586 | 117 | 45 → 12 | 3 627 → 811 |
| debian/zstd | 360 → 421 | 61 | 25 → 3 | 1 493 → 413 |
| mac/tmux | 760 → 1 094 | 334 | 76 → 6 | 6 036 → 1 877 |
| **toplam** | **2 076 → 2 661** | **585** | **168 → 34** | **12 925 → 3 544** |

- Düşen 0; önsözü değişen dosya 4 538; tabanda geçip düşenlerden geri gelen 134. E'de 2 661 beklenti aralığının (2 300 – 2 650) az **üstünde**; 34 ≤ 110 TUTTU; 3 544 = öngörü, birebir.

## Kalan çelişkilerin sınıfı (sonra kolu; `ozet/sinif_sonra_{E,EV2}.json`)

- Evrende çelişki: EV2 3 778 → **308**, E 3 897 → **709**, taban 2 → 2 — üçü de ön kayıttaki öngörüyle birebir (iki daraltmanın sayıya etkisi 0). Evrenin kümesi bağımsız sınıflayıcının "kalır" kümesine 8 / 8 ikilide eşit.
- EV2 kalan konumlar: parametre `derinlik_t_fazla` 131, dönüş `derinlik_t_fazla` 79 (`undefined8` ↔ `char *` / `long *` …), parametre `boy_bilinmiyor` 97 + dönüş 19 (`undefined8` ↔ `long` / `ulong` / `size_t`), `dizi` 18, dönüş `void_deger` 5. Ad düzeyinde: `derinlik_t_fazla` 189, `boy_bilinmiyor` 89, `dizi` 14, ikisi birden 11, `void_deger` 5.
- E kalan: ek olarak dönüş `void_deger` 440 (GK-AS2'nin `void` engeli sınıfı; V1'in EV2'de kapattığı).

## C7 — belirlenimcilik (10:52–10:53)

- `sinifla` EV2 iki koşu: 8 / 8 ikilide bütün alanlar ve önsöz kümesi eşit. `urun_onsoz_olc.py belirlenimci` (EV2, K1–K4 iki üretim): 8 / 8 `True` (`ozet/belirlenimcilik_EV2.json`). **C7 TUTTU.**

## Kalem 6 — davranış küçük sınaması (A-42; 10:48–10:50)

- 20 yeni geçen + 20 taban işlev (EV2; havuz: yeni geçen dosyalarda 841 işlev, önce kolunda geçen dosyalarda 2 180). K1 `geçti` 4 / 20 ve 4 / 20. K2: yeni `fark_var` 2 / 20, taban 2 / 20 (`ozet/k2_kucuk.json`). Beklentiyle çelişmiyor → n = 150 koşusu 10:51'de başladı.

## Kalem 6 — davranış, n = 150 (EV2; derleme + K1 10:51–10:53, K2 10:53–10:55 Ghidra kuyruğunda `GKC3 k2:EV2`; yük altında: `uptime` 10:51 9,47, 10:55 13,45)

- **Örneklem:** yeni geçen dosyalardaki 841 işlevden 150 (tohum `20261202`, ikililere orantılı, en büyük kalan); taban: önce kolunda (EV2) geçen 2 180 işlevden ikili başına aynı adette 150. Her işlevin birimi K4 kipiyle (projenin `types.h`'si + o kolun K4 önsözü; yeni geçende "sonra", tabanda "önce" önsözü), hedef üçlüsüyle, `cift_kumesi.derle`'nin korumalı düzeniyle (`sandbox-exec`, yazma yalnız `GKC3/`) derlendi: 300 birimin 300'ü altı profilde de derlendi. A-46: yalnız P-code yorumlama; hiçbir ikili çalıştırılmadı. K2 damga yazmadı (A-47). Çıktı `ozet/davranis_EV2.json` (örneklem + K1), `ozet/k2_EV2.json` (K2).

  | | n | K1 `geçti` | K2 `fark_var` | `fark_var_arayuz` | `fark_yok` | `fark_yok:iki_taraf_tuzak` | `hükümsüz` |
  |---|---|---|---|---|---|---|---|
  | **yeni geçen** | 150 | 28 (%18,7) | **6 (%4,0; Wilson %1,9 – %8,5)** | 28 (b 20, d 8) | 93 | 0 | 23 |
  | taban | 150 | 47 (%31,3) | **8 (%5,3; Wilson %2,7 – %10,2)** | 24 (b 6, d 18) | 100 | 3 | 15 |

- **C5 TUTTU:** yeni geçenlerde `fark_var` payı %4,0 ≤ taban %5,3 + 5 puan. Pay tabandan yüksek değil: ön kaydın "en az 10 elle inceleme" koşulu tetiklenmedi; yine de yeni geçenlerin **6 `fark_var`'ının hepsi** incelendi (C6).
- **C6 — kuralın suçlu olduğu `fark_var`: 0 (TUTTU).** Ön ayırma `ozet/betikler/fark_incele.py` (`ozet/fark_incele_EV2.json`), sonra elle:
  1. debian/zstd `FUN_001a89a0` (kanal a: `FUN_001a7a60` ↔ `FUN_001a7fa0` çağrısı): iki hedef de kuralın çelişkisini kaldırdığı işlevler, ama ayrım ondan ÖNCE: `flag = FUN_001a8660(…)` (`bool`; imzası Ghidra ile birebir, kuraldan etkilenmiyor) dalı ters gidiyor. Başka kusur (`bool` dönüşünün sınanışı).
  2. mac/tmux `FUN_10003bbfc` (kanal a: aday `çağrı`, özgün `kuyruk` aynı hedefe `FUN_100051e3c`): gövdede `uint uVar1 = FUN_100051e3c(…); return (ulong)uVar1;` — sıfır genişletme decompile gövdesinden; çağrılanın bildirimi (`int32_t`, Ghidra `undefined4`, boy eşit) bunu değiştirmez. Başka kusur (dönüş boyu; GK-AS2 V1'in alanı).
  3. debian/tmux `FUN_00182a60` (kanal a: farklı çağrı hedefi `0x18200c` ↔ `0x182980`, ikisi de kuralın dokunduğu işlev değil): başka kusur (denetim akışı).
  4. debian/tmux `FUN_0019d500` (kanal a: aday döner, özgün `tuzak:boş_sayfa`): bellek modeli; kuralla ilgisiz.
  5. debian/tmux `FUN_00150660` (kanal a: `tuzak:eşlenmemiş` ↔ `tuzak:boş_sayfa`): iki taraf tuzak, sınıf farkı; kuralla ilgisiz.
  6. mac/tmux `tty_clear_area` (kanal a: aday çağırıyor, özgün `tuzak:boş_sayfa`): bellek modeli; kuralla ilgisiz.
- **Bulgu (ön kayıtta yok; hüküm değil):** `fark_var_arayuz` b kanalı (çağrıda argüman yazmacı farkı; K2'nin kesin saymadığı kanal) yeni geçenlerde 20, tabanda 6; 16'sında farklı çağrı kuralın çelişkisini kaldırdığı bir işleve. Yazmacın çağrılanın tanımdaki parametre sayısının içinde kaldığı kayıt yeni 13 / taban 1 (`ozet/betikler/arayuz_b.py`). Nedeni ayrılmadı: yazmacın yalnız üst 32 biti mi farklı (32 bitlik parametrede anlamsız) yoksa değer mi, bu çıktıdan okunamıyor. K2'nin arayüz kanalını kesinleştirecek paket (GK-E serisi) için not.
- K1 `geçti` yeni %18,7 / taban %31,3: kabul ölçütü değil; yeni geçenler tanım gereği çağrı içeren (bildirimi eksik olan işlevi çağıran) işlevler, çağrılı işlevlerde bayt eşliği daha zor (TAHMİN; ayrılmadı).

## Kalem 6b — davranış, E kolu (aynı yöntem; derleme 10:59–11:03, `--is 2` çünkü tam takım koşuyordu; K2 11:03–11:06 `GKC3 k2:E`; yük altında: `uptime` 10:59 16,96, 11:06 12,02)

| | n | K1 `geçti` | K2 `fark_var` | `fark_var_arayuz` | `fark_yok` | `fark_yok:iki_taraf_tuzak` | `hükümsüz` |
|---|---|---|---|---|---|---|---|
| **yeni geçen** (havuz 585) | 150 | 29 | **2 (%1,3; Wilson %0,4 – %4,7)** | 40 (b 26, d 14) | 92 | 1 | 15 |
| taban (havuz 2 076) | 150 | 53 | **4 (%2,7; Wilson %1,0 – %6,7)** | 21 (b 6, d 15) | 108 | 1 | 16 |

- E'de de yeni geçenlerin `fark_var` payı tabandan düşük. İki `fark_var` incelendi, **kuralın suçlu olduğu 0**: debian/tmux `FUN_0018d300` (aday döner, özgün `FUN_001908a0`'ı çağırır; ayrım `status = FUN_0019050c(…)` sınamasında, o işlevin bildirimi kuraldan etkilenmiyor); mac/tmux `FUN_10001a3dc` (farklı çağrı hedefi, ikisi de kuralın dokunduğu işlev değil). b-kanalı arayüz farkı yine yeni geçenlerde fazla (26 / 6).

## Kalem 7 — mutasyon (C8; 10:53–10:58)

- Yeni `mutation_specs_gk_c3.json` **17 / 17 öldü** (genişlik eşitliği, boy bilinmiyor, derinlik iki yön, parametre sayısı, `void` iki yön, dizi, çıplak `undefined`, kaynak seçimi, niteleyici, kip denetimi, işlev işaretçisi, Ghidra ↔ Ghidra, uyum denetimi, boy tablosu, sayaç; `ozet/mutasyon_gk_c3.txt`).
- Eski tanımlar (bildirim.py'ye bakan üç dosya): GK-C **18 / 18**, GK-KT **17 / 17**, GK-VT2 **19 / 19**. Bayatlayan 1: `gkc_celiski_ghidra`'nın `find`'ı (karşılaştırma satırı ikiye bölündü) yeni satıra taşındı, anlamı aynı (`d29d5e88`). Bitince `git diff` temiz. **C8 TUTTU.**

## Sonuç

**İlk satır: EV2'de K4 geçen dosya 2 180 → 3 021 / 7 127 (+841, düşen 0); bayrak kapalıda geçip EV2'de düşen 177 → 42; yeni geçen işlevlerde (n = 150) K1 `geçti` 28, K2 `fark_var` 6 / `fark_var_arayuz` 28 / `fark_yok` 93 / `hükümsüz` 23 — taban örneklemi (n = 150) K1 47, K2 8 / 24 / 100 (+3 tuzak) / 15; kuralın suçlu olduğu `fark_var` 0.**

### Hüküm tablosu (K4, S8, 7 127 dosya)

| | taban (bayrak kapalı) | E | EV2 |
|---|---|---|---|
| geçen önce → sonra | 1 807 → 1 807 | 2 076 → 2 661 | **2 180 → 3 021** |
| yeni geçen / düşen | 0 / 0 | 585 / 0 | 841 / 0 |
| bayrak kapalıda geçip bu kolda düşen | — | 168 → 34 | **177 → 42** |
| evrende çelişki adı | 2 → 2 | 3 897 → 709 | 3 778 → 308 |
| çelişki yüzünden yazılmayan çağrı çifti | 5 → 5 | 12 925 → 3 544 | 11 846 → 985 |
| önsözü değişen dosya | 0 | 4 538 | 4 866 |
| K2 `fark_var` yeni / taban (n = 150) | — | 2 / 4 | 6 / 8 |

### Ön kaydın hükmü

- **C1 TUTTU:** 1 807 → 1 807; 8 / 8 önsöz kümesi ve 7 127 dosyanın önsözü bayt eşit.
- **C2: yön TUTTU, aralık TUTMADI (üstünde).** EV2 3 021 (beklenti 2 450 – 2 800; ana oturumun TAHMİNİ 2 300 – 2 430); E 2 661 (beklenti 2 300 – 2 650). Beklentim önsözdeki yeni bildirimlerin argüman tipi hatası doğuracağı payı fazla tahmin etmişti.
- **C3 TUTTU:** EV2 42 ≤ 60, E 34 ≤ 110. (GK-AS2'nin `derle` ölçümündeki "E 155, EV2 168" başka araç; K4 karşılığı 168 / 177.)
- **C4 TUTTU, birebir:** EV2 985, E 3 544, taban 5; evrende çelişki 308 / 709 / 2 — bağımsız sınıflayıcının öngörüsüyle aynı.
- **C5 TUTTU:** EV2 yeni %4,0 ≤ taban %5,3 + 5; E yeni %1,3 ≤ taban %2,7 + 5.
- **C6 TUTTU:** kuralın suçlu olduğu `fark_var` 0 (EV2'de 6 / 6, E'de 2 / 2 incelendi). Kural daraltılmadı; ek ön kayıt yok.
- **C7 TUTTU:** `sinifla` iki koşu eşit; `urun_onsoz_olc.py belirlenimci` EV2 8 / 8.
- **C8 TUTTU:** yeni 17 / 17; GK-C 18 / 18, GK-KT 17 / 17, GK-VT2 19 / 19.

### Kalan çelişkiler (EV2 308 ad) ve sonraki adım önerisi (karar ana oturumun)

- `derinlik_t_fazla` 189 (+11): Ghidra `undefined8`, tanım işaretçi (`char *` 113, `long *` 32 …). GK-DÖ1'in tamsayı ↔ işaretçi sınıfına komşu; boy eşit ama derinlik iddiası farklı.
- `boy_bilinmiyor` 89 (+11): `undefined8` ↔ `long` / `ulong` / `size_t`. Boy veri modeline bağlı; önsöze hedefin veri modeli (LP64) verilirse kuralın aynı dalıyla kalkar (TAHMİN: +100 ad; ölçülmedi).
- `dizi` 14 (`undefined1[16]` dönüşü; C'de dizi döndürülemez), `void_deger` 5.

### Sapmalar

- Ön kayıttan sonra kurala iki daraltma eklendi (tanım tarafı dizi, boş tip); sayılara etkisi 0 (kalan 308 / 709 ön kayıttakiyle aynı).
- Davranış ölçümü yalnız EV2 için ön kayıtlıydı; E kolu aynı yöntemle ayrıca ölçüldü (tam takımla eşzamanlı olduğu için `--is 2`).
- K1 / K2 adayları K4'ün kipiyle (`types.h` + K4 önsözü) derlendi; GK-D / GK-E2'nin ürün yolu GK-0 önsözünü kullanıyor. Seçim: dosyanın "geçtiği" kip budur.

### Test, mutasyon, tam takım

- Yeni test `tests/test_gk_c3_celiski.py` **56**; bayatlayan test yok (`test_gk_c_bildirim.py` değişmeden geçiyor).
- Mutasyon: yeni 17 / 17; GK-C 18 / 18 (bayatlayan 1 `find` düzeltildi), GK-KT 17 / 17, GK-VT2 19 / 19 (`ozet/mutasyon_gk_*.txt`).
- **Tam takım** (son kod `213ae0af`'ın kodu = `4bb9f392` + betik / belge; geçici veri bağlarıyla: `vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules`; `config.py` yamasız): **12 554 geçti / 60 atlandı / 0 kaldı** (152 seçim dışı; 806 sn, yük altında: `uptime` 10:58 19,84, 11:11 10,64; `ozet/tam_takim.log`). Ağa çıkan `test_source_matcher_core.py::TestIntegration::test_resolve_and_fingerprint_highlight_js` bu koşuda geçti. Tabanın (`df8fa8f4`) kendi sayısını koşmadım; ana oturumun `dfce9f57` beklentisi 12 448 / 60 / 0 idi, bu paketin eklediği 56 ile 12 504 beklenirdi — 50'lik fark `dfce9f57`'den sonra main'e giren testlerden olmalı (doğrulanmadı). Bağlar koşudan sonra kaldırıldı.

### Koşu kökü ve ayak izi

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/` en çok ≈ 305 MB (11:13). Silinen ara ürün **299 180 KB (≈ 292 MB)**: `olcum_once_{taban,E,EV2}`, `olcum_sonra_{taban,E,EV2,kucuk_E,kucuk_EV2}` (K4 dosya kayıtları ve önsözler), `davranis`, `davranis_E`, `davranis_kucuk` (nesne dosyaları), `belirlenimcilik`. **Kalan `ozet/` 12 716 KB (≈ 12,4 MB):** sınıflama özetleri ve ad düzeyindeki ayrıntı (`sinif_*`), kıyaslar (`kiyas_*`), K4 ölçüm özetleri (`olcum_ozetleri/`, 60 dosya), davranış (`davranis_*.json`, `k2_*.json`, `fark_incele_*.json`), belirlenimcilik, mutasyon ve tam takım çıktıları, koşu künyeleri (`kosu/`), betikler (`betikler/`).
- Girdi kökleri (`ANA/`, `GKAS2/`) yalnız okundu; `GKD/` altına yazılmadı. Ürün ağacı açılmadı (`urun-68a8de17` var olanı, yalnız okundu). Arka planda süreç kalmadı.

## PAKET BİTTİ
