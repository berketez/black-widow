# GK-C3 — önsözün "çelişki" kuralı: Ghidra imzasındaki `undefined…` konumları bilgisiz — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKC3.md`. **Taban:** main `df8fa8f4` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-C3_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/`. **Sert son:** 12:45. `import karadul` → worktree. Başlangıç 10:30; `uptime` 10:30 yük 7,71 / 8,69 / 10,02; disk boş 266 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sayım ve sınıflama (E, EV2, taban; kod değişmeden) | bitti 10:31–10:37 (ön kayıt §1) |
| 2 | Ön kayıt | bitti, `7d34a740` (sınıflama betiği `402a366b`) |
| 3 | Kural + testler | bitti, `4bb9f392` |
| 4 | Bayrak kapalı taban (C1) | bitti 10:44–10:46: TUTTU |
| 5 | `cat`, `sort`, sonra 8 ikili: E ve EV2 (C2–C4) | küçük sınama bitti; 8 ikili koşuyor (10:46) |
| 6 | Davranış (C5, C6) | sırada |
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
