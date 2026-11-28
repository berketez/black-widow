# ÇA-A — çıktı ağacının saf çekirdeği (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAA.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.1; bugünün koşulları `ORTAK_D1.md` §9. Sert son 2026-11-28 21:30.

## Ortam

- Dal `worktree-agent-a813ddc14d7a0070f`; başlangıçta `git merge --ff-only main` → `e1f8d2c4` (09acb413'ten ileri sarıldı).
- `/opt/anaconda3/bin/python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si (ana ağaç değil). Betikler yine de worktree kökünden `PYTHONPATH=.` ile koşulur.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAA/` (oluşturuldu). Ghidra yok, ikili çalıştırılmaz.
- Girdi kökleri 18:5x'te yerinde (yedisi de: `out/naming_map.json` + `out/src/src/`).

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 1 | Ön kayıt (`on_kayit_CA_A.md`) | yazıldı | (bu commit) |
| 2 | Çekirdek `karadul/reconstruction/cikti_agaci.py` + testler + mutasyon | başlamadı | |
| 3 | `scripts/measurement/agac_olc.py` + küçük sınama + Ollama + kalanlar | başlamadı | |
| 4 | Tam takım | başlamadı | |
