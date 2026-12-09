# T-2b — T-2 kuralının `t2/2` genişlemesi (`tip_kapisi = "tutarli2"`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2B.md`. **Ajan:** Opus. **Worktree:** `agent-a6e6ca012499dbcc2`. **Taban:** main `0555341b` (`--ff-only`; ürün kodu `urun-e5205d18` ile aynı). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/T2B/`. **Sert son:** 14:00. Başlangıç 11:25; `uptime` 11:27 yük 6,13 / 3,55 / 4,30.

**Ön kayıt:** `e7da6d6d` (`T-2b_on_kayit.md`).

## Durum

| Sıra (T2B.md) | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:30 |
| 2 | Hüküm 1 (keşif) | bitti 11:42 (öntanım + `a14` yedi ikili; mac/tmux sonra) |
| 3 | Ön kayıt | bitti 11:44 (`e7da6d6d`) |
| 4 | Kural ve sınamalar | sürüyor |
| 5 | Küçük sınama | bekliyor |
| 6 | S8 kolları | `a14` + `tutarli` (taban) 11:27'de başladı (sabit ürün ağacı `urun-e5205d18`); öteki iki kol kuraldan sonra |
| 7 | Ölçüm ve K2 | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
| 10 | Kapanış ve temizlik | bekliyor |

**Sıra sapması (gerekçeli):** `a14` + `tutarli` taban kolu kod yazılmadan kuyruğa verildi (ORTAK §6 "kuyruğa kod bittikten sonra"). Neden: kol bu paketin kodunu kullanmıyor (sabit ürün ağacı `urun-e5205d18`), `a14`'ün gövdeleri diskte yok (T-2 ağaçlarını sildi) ve hüküm 1'in `a14` sayımı bu koşunun `typed` ağacı olmadan yapılamaz; sert son 14:00.

## 1. Hüküm 1 (keşif; Ghidra'sız; ölçüldü)

Ayrıntı ve sayılar: `T-2b_on_kayit.md` §0. Kayıtlar `T2B/ozet/kesif/` (günlükler, `kullanim_dok.py`), ara JSON'lar `T2B/kesif_is/`.
