# S-2b — dönüş daraltmasının yan etkileri (parametre yayılımı, çağıransız işlev) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2b.md`. **Kurallar:** `ORTAK.md` (2026-12-07). **Taban:** main `5e2d5583` (worktree `304b8b04`'ten `--ff-only`; ürün kodu S-2'nin `9f548faf` + V-İ + PK-9). **Dal:** `worktree-agent-aba7240979972e3c8`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/`. **Sert son:** 12:30 (7 Aralık). Başlangıç 09:30; `uptime` 09:36 yük 11,17 / 12,41 / 13,06; dolu 692,8 GB.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 09:30–09:40 |
| 2 | Hüküm 1 (keşif; kod değişmeden) | cat / sort bitti (ön kayıt §0); tmux / zstd ana oturumun A2'si bitince |
| 3 | Ön kayıt | bitti, `cb9b812b` |
| 4 | (P-a, P-b) + testler | bitti, `054c5988` (G ile aynı commit; yeni test 38) |
| 5 | (G) + testler | bitti, `054c5988` |
| 4b / 5b | Küçük sınamalar (`acik_donus_pa`: cat, tree, tmux; `_pb`: tmux; `_g`: tree, tmux) | 09:47'de kuyruğa girdi (önde dört iş); bekliyorum, TAHMİNİ bitiş 10:30 |
| 6 | S8 A3 | — (karar tablosu küçük sınamadan sonra) |
| 7 | Bayt eşitliği (`kapali`, `acik`) | — |
| 8 | Mutasyon | tanım hazır `c4cfeb36` (23); koşu ürün koşuları bitince (aynı worktree) |
| 9 | Tam takım | — |
