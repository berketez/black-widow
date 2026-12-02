# GK-H0 — bağlama (B2) yoklaması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKH0.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki), `ORTAK_D0.md`.
- Dal: `worktree-agent-a989e0b00b3702491`; `git merge --ff-only 4bbcc8c3` → `4bbcc8c3` (09:30). `import karadul` worktree'yi gösteriyor (`…/agent-a989e0b00b3702491/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKH0/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (`BITTI` var).
- Başlangıç 09:30; `uptime` 09:39 yük 5,42 / 7,65 / 10,21. Sert son: 2026-12-02 11:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Araç envanteri | bitti (ön kayıt §0) |
| 2 | Ön kayıt | bitti (commit aşağıda) |
| 3 | Sayım betiği + testler | sürüyor |
| 4 | cat, tree (H1–H4) | bekliyor |
| 5 | S8 | bekliyor |
| 6 | `ld -r` mac/tmux (H5) | bekliyor |
| 7 | Çekirdek, üst sınır (H6) | bekliyor |
| 8 | İkinci koşu (H7), mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
