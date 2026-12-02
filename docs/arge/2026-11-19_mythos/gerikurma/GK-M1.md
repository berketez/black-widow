# GK-M1 — ilerleme

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKM1.md`; taban main `b8513c67`; sert son 14:00.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKM1/`.

## Kalemler

1. K4 kolunun önsözü okundu; çıktı biçimi ve ortak arayüz ön kayıtta (`GK-M1_on_kayit.md`).
2. Ön kayıt commit'i `e93d0d1d`.
3. `karadul/reconstruction/gerikurma/birim.py` (`2447c39e`): ANA S8 tabanının `cat` ve `tree` çıktısında birim.py önsözü = `urun_onsoz_olc.uret("K4")` önsözü (109 / 109 ve 120 / 120 birim, küme özeti eşit; Ghidra'sız ön sınama).
4. Adım `karadul/pipeline/steps/geri_kurma.py` + üç yama (`c3bb08c9`): `yamalar/GKM1__config.py.patch` (alan `analysis.geri_kurma = "kapali"`), `yamalar/GKM1__stages.py.patch` (Faz 3 listesine yalnız bayrak açıkken `geri_kurma`), `yamalar/GKM1__steps__init__.py.patch` (içe aktarım = kayıt). Üçü de `git apply --check` ile uygulanabilir. Testler `tests/test_gk_m1_birim.py`: 22 geçti.
   - Ön kayıttan sapma: `sure_sn` `geri_kurma.json`'a YAZILMAZ (iki koşu bayt eşit olsun diye); süre adımın `timing_geri_kurma` sayacında ve `birim.yaz`'ın dönüş değerinde.
5. Ürün koşuları (12:40'ta başladı; sabit ürün ağacı `~/karadul_olcum/urun-c3bb08c9`, üç yama `patch -p1` ile uygulanmış; bayrak açık kolda ağaçta geçici `karadul.yaml`): kapalı `cat, sort, tree`, açık S8 (ANA sırası). Beklenen bitiş TAHMİN 13:05–13:15.
