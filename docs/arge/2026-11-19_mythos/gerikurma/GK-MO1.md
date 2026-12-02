# GK-MÖ1 — Mach-O çıktısında içe aktarılan adın C adıyla yazılması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKMO1.md`; koşullar `ORTAK_D1.md` §11, `ORTAK_D0.md`.
- Dal: `worktree-agent-a17ec10f1c77b602c`; `git merge --ff-only df8fa8f4` → `df8fa8f4` (10:30). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONPATH=.`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKMO1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (`BITTI` var).
- Başlangıç 10:30; `uptime` 10:30 yük 7,71 / 8,69 / 10,02. Sert son: 2026-12-02 12:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sayım + üretildiği yerler + dönüşüm noktası | bitti (ön kayıt §1, §3) |
| 2 | Ön kayıt | bu commit |
| 3 | Kural + testler | sürüyor |
| 4 | mac/tmux "sonra"; ELF bayt eşitliği (M6) | bekliyor |
| 5 | Derlenebilirlik, bağlama (M1–M3) | bekliyor |
| 6 | K1 / K2 (M4, M5), ad hattı (M7) | bekliyor |
| 7 | Mutasyon (M8) | bekliyor |
| 8 | Tam takım | bekliyor |

## Kalem 1 — sayım ve dönüşüm noktası

Sayım tablosu, kural ve dönüşüm noktasının gerekçesi `GK-MO1_on_kayit.md`'de. Dönüşüm noktası: `karadul/reconstruction/c_project_builder.py`, `CProjectBuilder.build` (birimler okunduktan hemen sonra) + `function_index.json`'a `c_adi` alanı; dosyanın yalnız bu yerleri değişir.

Sayımda görülen ve ön kayda giren risk: K4 aracının imza tablosu araması (`imza_tablosu.Arayici`) Mach-O'da koddaki adın başındaki `_`'yi atarak arıyor; çıktı C adını yazınca tabloya dayanan 23 içe aktarılan adın bildirimi yazılmaz. Bu, ürünün değil ölçüm aracının (önsöz, `gerikurma/`) varsayımı; o dosyalar bu paketin "Dokunma" listesinde: yama bırakılır.
