# GK-KT — kitaplık imza tablosu, ilk dilim (çalışma zamanı ve libc ailesi) (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKKT.md`; koşullar `ORTAK_D1.md` §10 (30 Kasım eki); önceki paketler `GK-C.md`, `GK-C2.md`; `K1_INCELEME.md` ("İ-3'ün arkasındaki asıl mesele").
- Dal: `worktree-agent-af60afcc3e16c059a`; worktree `98462fd7`'den açıldı, `git merge --ff-only 0b2fb503` → `0b2fb503` (10:33). `import karadul` worktree'yi gösteriyor (`…/agent-af60afcc3e16c059a/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT/` (özet `ozet/`).
- Girdiler (salt okunur): GK-C2'nin girdileri (`ANA/dogrulama/gkb/s8/<anahtar>/out/src`, `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`; statik dökümler `ANA/s8_taban_534e252b/<anahtar>/ws/…/static`, `ANA/ollama_ba_kapali/ws/…/static`); yoklama `ANA/dogrulama/imza_yoklama/ad_siklik.json`.
- Başlangıç 10:33; `uptime` 10:35 yük 5,65 / 3,77 / 2,85; disk boş 162 GiB (`df`).
- Derleyici: Apple clang 21.0.0 (`/usr/bin/clang`); SDK `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`.
- Sert son: 2026-11-30 12:30.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — var olan kolları yeniden üret (başladı 10:37; arka planda)

- `GKKT/kos_yeniden.sh`: S8 (8 çıktı) ve Ollama için K0 / K1 / K2, bu worktree'nin `urun_onsoz_olc.py`'siyle (değiştirilmeden önce). Beklenen: S8 877 / 1 631 / 1 705, Ollama 887 / 1 106 / 1 106. Tutmazsa DUR.
