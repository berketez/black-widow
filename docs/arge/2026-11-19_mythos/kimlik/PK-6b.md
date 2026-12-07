# PK-6b — sürüm merdiveninde çapalı kanalın kesinliği (ilerleme)

- Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK6b.md`. Ortak brif: `docs/arge/2026-11-23_dalga1/ORTAK.md`.
- Ajan: Opus 5.5. Başlangıç 2026-12-07 12:30. Dal `worktree-agent-ad7bac5c71c9fbc2f`; taban main `b7a95977`
  (`git merge --ff-only main`; ürün kodu `6e0d919d` ile aynı).
- Sert son **15:45**. Kip: yalnız ölçüm; ürün koduna (`karadul/`) dokunulmaz.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK6b/` (Ghidra koşuları `kosu/`, ölçüm `olcum/`, özetler `ozet/`).
  Dalga 0'ın kökü (`runs/dalga0-2026-11-20/KIMLIK/`) ve `n2_tabaka/` salt okunur.
- Ürün ağacı: `~/karadul_olcum/urun-6e0d919d` (bugünkü main'in ürün kodu), `--stage static`, capa kapalı ayar
  (Dalga 0'ın `capa_kapali.yaml`'ı; içerik `binary_reconstruction: {enable_capa: false}`).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 0 Okuma, ilerleme dosyası | bitti (12:45) | (bu commit) |
| 1 Ön kayıt `PK-6b_on_kayit.md` | sürüyor | — |
| 2 Sürücü kök / paket parametresi (`d0_veri`, `d0_kos`) | bekliyor | — |
| 3 Hüküm 1: küçük sınama (`tabB12/tree/tree` yeniden koşu, Dalga 0 ile eşitlik) | bekliyor | — |
| 4 Eksik koşular (33 + 2) ve Dalga 0'ın 5 çiftinin bugünkü ağaçla yeniden koşusu | bekliyor | — |
| 5 Hüküm 3: grup hükümleri (`derleyici_surumu`, `mimari`) | bekliyor | — |
| 6 Hüküm 4: sürüm uzaklığı ↔ kesinlik, `surum.py` okuma kapsamı (`merdiven_olc.py`) | bekliyor | — |
| 7 Hüküm 5: güven satırları önerisi | bekliyor | — |
| 8 Sınamalar, mutasyon, tam takım | bekliyor | — |
