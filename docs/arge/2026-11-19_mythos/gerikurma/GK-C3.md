# GK-C3 — önsözün "çelişki" kuralı: Ghidra imzasındaki `undefined…` konumları bilgisiz — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKC3.md`. **Taban:** main `df8fa8f4` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-C3_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/`. **Sert son:** 12:45. `import karadul` → worktree. Başlangıç 10:30; `uptime` 10:30 yük 7,71 / 8,69 / 10,02; disk boş 266 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sayım ve sınıflama (E, EV2, taban; kod değişmeden) | bitti 10:31–10:37 (ön kayıt §1) |
| 2 | Ön kayıt | commit'leniyor |
| 3 | Kural + testler | sırada |
| 4 | Bayrak kapalı taban (C1) | sırada |
| 5 | `cat`, `sort`, sonra 8 ikili: E ve EV2 (C2–C4) | sırada |
| 6 | Davranış (C5, C6) | sırada |
| 7 | Mutasyon (C8) | sırada |
| 8 | Tam takım | sırada |

## Kalem 1 — sayım ve sınıflama (10:31–10:37, yük altında: `uptime` 10:36 12,99)

- K4 "önce" (main'in koduyla; `~/karadul_olcum/urun-68a8de17`, ilgili dosyalar `df8fa8f4` ile bayt eşit): taban **1 807**, E 2 076, EV2 **2 180** / 7 127 (EV2 sayısı ana oturumun birleşik ölçümüyle aynı). Bayrak kapalıda geçip bu kolda düşen (K4): E 168, EV2 177. Betik `ozet/betikler/once_k4.sh`, özet `olcum_once_*/ozet_K4_once_*.json`.
- GK-AS2'nin `celiski_sinifi.txt`'si kendi betiğiyle birebir yeniden üretildi (`ozet/gkas2_celiski_sinifi_yeniden.txt`).
- Bu paketin sınıflaması (`celiski_olc.py sinifla`; `ozet/sinif_once_{taban,E,EV2}.json`): evrende `celiski` adı taban 2 / E 3 897 / EV2 3 778; tanım ↔ Ghidra farkının %92'si (EV2 3 470 / 3 778) yalnız bilgisiz konumlardan; gerçek çelişki (iki taraf bilgili; parametre sayısı) 0. Tablo ön kayıt §1'de.
