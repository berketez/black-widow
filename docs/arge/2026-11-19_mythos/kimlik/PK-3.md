# PK-3 — ortak ölçüm aracı `kimlik_olc` (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK3.md`. Plan: `kimlik/PLAN.md` §3 "PK-3". Ajan: Opus 5.5.
Başlangıç 2026-12-03 09:26 (taban main `d44078ce`, `git merge --ff-only` ile). Sert son 11:15.

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK3/` (özetler `ozet/`; yalnız sayı, ad listesi yok).
Ortak girdi kökü (kalıcı, PK-4 ve sonrası): `~/karadul_olcum/kimlik_girdi_v2/`.

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 girdi envanteri (alt komut başına) | bitti (ön kayıtta) | ön kayıt |
| 2 ön kayıt | bitti (ölçümden önce) | (bu commit) |
| 3 ortak girdi `kimlik_girdi_v2` | sürüyor (derleme → GT → 8 Ghidra koşusu; tahmini bitiş 09:45) | — |
| 4 `kimlik_veri.py`, `kimlik_ciftler.py` | sırada | — |
| 5 `kimlik_olc.py` alt komutları + yeniden üretim | sırada | — |
| 6 birim testleri | sırada | — |
| 7 hüküm 6 tablosu | sırada | — |
| 8 mutasyon | sırada | — |
| 9 testler (kendi + PK-2 + PK-1) | sırada | — |
