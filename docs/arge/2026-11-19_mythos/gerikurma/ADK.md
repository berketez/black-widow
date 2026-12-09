# ADK — c_namer'da işlev başına GK-AD1 kapısı (S-2d'nin ad hattı kalemi) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/ADK.md`. **Kurallar:** `ORTAK.md` (2026-12-09). **Taban:** main `ddd6d717` (`--ff-only`; ürün kodu `b1a76c34`). **Dal:** `worktree-agent-a5b2c992fd146f1ad`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/ADK/`. **Sert son:** 11:45 (9 Aralık). Başlangıç 10:04; `uptime` 10:06 yük 7,89 / 8,63 / 9,44; dolu 703,1 GB. `import karadul` → worktree.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1 (önce say) | bitti (keşif; ön kayıt §0) |
| 3 | Ön kayıt | bu commit |
| 4 | Kural + sınama | sürüyor |
| 5 | Küçük sınama | — |
| 6 | S8 ölçümü | — |
| 7 | Mutasyon | — |
| 8 | Tam takım | — |
| 9 | Kapanış ve temizlik | — |

## Hüküm 1 — önce say (K ↔ A5; kod değişmeden)

Ayrıntı ön kayıt §0'da. Kısaca: K → A5 gevşek doğru → yanlış **17** (12'si daraltılan işlevin kendi parametresinde, A5 kanalı `type_based` 7 / `dataflow` 5), tam **3**. Daraltılan işlev 181 (Debian 7); parametrelerinde A5'te `type_based` 185 + `dataflow` 112 bağ (K'da 0); R1 bağı K 63 → A5 10; R1'in atladığı parametre 56. A5 kolu S2d'nin `s8_A5`'inden (ürün ağacı `urun-b1a76c34`, `acik_donus`), ADK kökünde APFS klonu; sayılar S-2c'ninkilerle birebir.
