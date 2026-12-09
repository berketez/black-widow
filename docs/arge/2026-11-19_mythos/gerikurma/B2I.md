# B2I — B-2'nin kalanı, I-1, I-3: c_namer'da yanlış ad yazan üç durum — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/B2I.md`. **Taban:** main `edf29d62` (worktree `--ff-only`). **K kolu:** `ANA/s8_taban_e5205d18`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/B2I/`. **Sert son:** 15:00 (14:15'ten sonra yeni ölçüm kalemi yok). Başlangıç 12:33; `uptime` 12:34 yük 10,41 / 9,84 / 11,39 (yük altında).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1 (önce say) | bitti (ön kayıt §1; `b2i_olc.py say`, 25 sn) |
| 3 | Ön kayıt | bitti, `0c943dde` |
| 4 | B-2c, B-2a / B-2b, I-1, I-3 | bitti, `00638ebc` (tek commit: zaman; gönderim "her biri ayrı commit" diyordu, sapma), `dbd24b48` (mutasyon tanımı + davranışı aynı satır düzeni) |
| 5 | Küçük sınama | bitti: açık kol `cat` 44 sn, köken kaydında `b2i` bölümü var (b2a 15 = hüküm 1'in cat sayısı, b2b 4); bayrak ürüne ulaşıyor |
| 6 | S8 iki kol | sürüyor (12:51'den; kapalı `urun-00638ebc`, açık `urun-00638ebc-b2i` = aynı commit + config yaması, künyede `kirli: M karadul/config.py`); **beklenen bitiş 13:20 – 13:35** (kuyruğa bağlı) |
| 7 | Ölçüm | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
| 10 | Kapanış | bekliyor |
