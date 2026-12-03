# GK-M2 — açık dönüşümün ürün adımına bağlanması (ilerleme)

- Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKM2.md`; taban main `4d3eaf14` (worktree `716ae688`'den `--ff-only` ile geldi, 09:02).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKM2/`; girdi (salt okunur) `ANA/s8_taban_716ae688/`.
- Sert son 10:45.

## Kalemler

1. **Okuma** (09:02–09:06): gönderim, ORTAK_D1 §10–§12, ORTAK_D0, A-50, `geri_kurma.py`, `birim.py`, `donusum.py`, `safe_subprocess.py`, `urun_onsoz_olc.py` (K5 / K5P yolu), `baglama_olc.py`, GK-G1 / GK-M1 ilerleme dosyaları ve GK-G1'in yeniden oynatma betiği.
2. **`--hedef urun|konak`** (`urun_onsoz_olc.py`; öntanım `konak`, özeti bugünküyle aynı): `urun` seçilince her derlemeye ürünün hedef bayrağı (`birim.hedef_bayraklari(birim.hedef_uclusu_bilgiden(program_info))`) eklenir; K5P'nin taban kaydı yalnız aynı hedefle ölçülmüş K4P'den alınır. Ölçüm 09:07–09:13 (yük 5–9 / 14 çekirdek): sonuç aşağıda "Hedef üçlüsü".
