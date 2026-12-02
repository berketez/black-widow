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
| 6 | Davranış (C5, C6) | küçük sınama bitti; n = 150 koşuyor (10:51) |
| 7 | Mutasyon (C8) | sırada |
| 8 | Tam takım | sırada |

## Kalem 1 — sayım ve sınıflama (10:31–10:37, yük altında: `uptime` 10:36 12,99)

- K4 "önce" (main'in koduyla; `~/karadul_olcum/urun-68a8de17`, ilgili dosyalar `df8fa8f4` ile bayt eşit): taban **1 807**, E 2 076, EV2 **2 180** / 7 127 (EV2 sayısı ana oturumun birleşik ölçümüyle aynı). Bayrak kapalıda geçip bu kolda düşen (K4): E 168, EV2 177. Betik `ozet/betikler/once_k4.sh`, özet `olcum_once_*/ozet_K4_once_*.json`.
- GK-AS2'nin `celiski_sinifi.txt`'si kendi betiğiyle birebir yeniden üretildi (`ozet/gkas2_celiski_sinifi_yeniden.txt`).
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

- `sinifla` EV2 iki koşu: 8 / 8 ikilide bütün alanlar ve önsöz kümesi eşit. `urun_onsoz_olc.py belirlenimci` (EV2, K1–K4 iki üretim): 8 / 8 `True` (`belirlenimcilik/belirlenimcilik_EV2.json`). **C7 TUTTU.**

## Kalem 6 — davranış küçük sınaması (A-42; 10:48–10:50)

- 20 yeni geçen + 20 taban işlev (EV2; havuz: yeni geçen dosyalarda 841 işlev, önce kolunda geçen dosyalarda 2 180). K1 `geçti` 4 / 20 ve 4 / 20. K2: yeni `fark_var` 2 / 20, taban 2 / 20 (`ozet/k2_kucuk.json`). Beklentiyle çelişmiyor → n = 150 koşusu 10:51'de başladı (derleme + K1, ardından Ghidra kuyruğunda K2; TAHMİN bitiş 11:05).
