# TS-1 — dış koşu köküne bağlı testlerin örneklerini kalıcı yere taşı (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/TS1.md`. Ajan: Opus (developer). Taban: main `f435c234` (ürün kodu ve testler `30af2fac`'taki gibi; tam takım 12 126 geçti / 55 atlandı / 0 kaldı, ORTAK_D1 §11). Sert son 10:45.

- Kalıcı örnek kökü: `~/karadul_olcum/test_ornekleri/` (ortam değişkeni `KARADUL_TEST_ORNEKLERI` ile değiştirilir; tek tanım `tests/_dis_ornek.py`).
- Geçici kök: `~/karadul_olcum/runs/dalga1-2026-11-23/TS1/` (`ozet/` dışı paket bitişte silinir).
- 08:52: worktree `f435c234`'e ileri sarıldı; `karadul.__file__` worktree'yi gösteriyor. Yük 15,2 / 14 çekirdek.
- 08:56: P02b için coreutils `timeout`'un Ghidra koşusu kuyruğa girdi (`TS1 p02b:debian/coreutils/timeout`, sabit ağaç `urun-82595172`; betik `TS1/ozet/kos_p02b_timeout.sh`; TAHMİN bitiş 09:05).

## Kalemler

(her kalem bitince aşağıya eklenir)
