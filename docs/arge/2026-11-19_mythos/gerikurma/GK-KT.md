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

### Kalem 1 — var olan kolları yeniden üret (10:37–10:5x; arka planda)

- `GKKT/kos_yeniden.sh`: S8 (8 çıktı) ve Ollama için K0 / K1 / K2, bu worktree'nin `urun_onsoz_olc.py`'siyle. Beklenen: S8 877 / 1 631 / 1 705, Ollama 887 / 1 106 / 1 106.
- **S8 TUTTU: 877 / 1 631 / 1 705** (10:37–10:39:52; çıktı başına GK-C2'nin tablosuyla aynı). Ollama K0 887, K1 1 106 tuttu; K2 sürüyor. Not: Ollama K2 koşusu 10:49'da başladı, `bildirim.py`'nin bağlanma noktası commit'inden (`f9c3860c`) SONRA: tablo kapalı yeni kodla koştu (H6 bunu ayrıca sınar).

### Kalem 2 — ön kayıt (10:5x; commit `819f9e7c`, ölçümden önce)

- `GK-KT_on_kayit.md`. Ön kayıttan önce yalnız envanter (ad kapsamı; clang yok, tip süzmesi yok): S8'in 4 766 `imza_bilinmiyor` çağrı çiftinin 2 264'ü (%47,5) tablodaki bir ada düşüyor; Ollama 206 / 1 678 (%12,3).

### Kalem 3 — tablo + SDK denetimi (aile başına commit)

- `karadul/reconstruction/gerikurma/imza_tablosu.py`: 74 kayıt (39 `sdk`, 35 `belge`), `DONMEYEN_ADLAR` 12 ad. Commit'ler: (a) `d8e547c4`, (b) `0f339bac`, (c) `27c53152`, (d) `6bc8463f`, (e) gettext + sınamalar `a43980f9`.
- SDK yoklaması ilk etiketleri düzeltti (ön kayıtta yazılı): `__sprintf_chk` / `__snprintf_chk` / `__vsnprintf_chk` SDK'da bildiriliyor → `sdk`; `reallocarray` bu SDK'nın C kipinde görünmüyor → `belge`.
- **H4 TUTTU: 39 / 39** `sdk` kaydı SDK başlığından sonra yeniden bildirildi, geçti; etiket ↔ görünürlük 74 / 74 tutarlı; yöntem sağlaması (yanlış dönüş / eksik `...`) "conflicting types" verdi; `__isoc*` 8 / 8 temel işlevle `__typeof__` uyumlu.

### Kalem 4 — bağlanma noktası + sınamalar (commit `f9c3860c`) ve K3 kolu (commit `a546fef1`)

- `bildirim.py`: `KAYNAK_IMZA_TABLOSU`; `evren_kur(…, imza_tablosu=None)`; yalnız taslak + Ghidra imzası bilgisiz noktada sorulur. 24 sınama (`tests/test_gk_kt_imza_tablosu.py`); GK-C (36) / GK-C2 (25) sınamaları değişmeden geçti.
- **H6 TUTTU: 9 / 9** (`GKKT/ozet/h6_bayt_esit.json`): bu dalın koduyla tablo kapalıyken (öntanım ve açıkça `None`) üretilen K2 önsöz kümesi özeti eski kodun koşusuyla aynı (S8: kalem 1'in K2'si; Ollama: GK-C2'nin K2'si).
