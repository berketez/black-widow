# GK-C — birim önsözü: bildirim üretimi (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKC.md`; teknik tanım `GERI_KURMA_TASARIM.md` §8.3; bugünün koşulları `ORTAK_D1.md` §8. Sert son 2026-11-28 15:30.

## Künye

- Dal: `worktree-agent-aa0d2c60650ad04b0`; ilk iş `git merge --ff-only main` → `8083d079`.
- `import karadul` → worktree (`…/agent-aa0d2c60650ad04b0/karadul/__init__.py`); komutlar worktree kökünden.
- Ölçüm aracı: `scripts/arge/gerikurma/derlenebilirlik.py` (main'de; sha256 `f30a2753…d1289`, GK-0 koşusundakiyle aynı; değiştirilmedi). GK-A'nın `scripts/measurement/gk_derlenebilirlik.py`'si bu dalda yok, kullanılmadı.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKC/`.
- Girdiler (salt okunur; 12:39'da yerinde görüldü): `ANA/s8_taban_534e252b/` 8 çıktı + çalışma alanları, `ANA/ollama_ba_kapali/` çıktı + çalışma alanı.
- Başlangıç: 12:35; `uptime` 12:39 yük 8,38 / 6,42 / 4,92 (üç ajan birlikte); boş alan 174 GiB.

## Kalemler

(her kalem bitince aşağıya eklenir)
