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
6. Ölçüm betiği `scripts/arge/gerikurma/baglama_olc.py` + mutasyon tanımı (`63070d75`); `yamalar/GKM1__output_formatter.py.patch` (`c282ab44`, aşağıda "bayat `directory`").
7. **A-42 küçük sınama (cat, sort, tree; 12:40–12:47, yük 4–11 / 14 çekirdek):**
   - M1: bayrak kapalı ürün çıktısı (`GKM1/kapali`) ↔ `ANA/s8_taban_9f346e41`: `out/` ağacında bayt farklı 4 dosya (README.md, report.html, report.json, src/compile_commands.json); kök yolu, ürün ağacı adı (`urun-<hash>`), çalışma alanı zaman damgası dizini, süreler maskelenince **fark 0** (report.html'de ayrıca istatistik tablosunun satır sırası: paralel adımların bitiş sırası). `src/`, `include/`, `naming_map.json`, `function_index.json` bayt eşit.
   - M2: ürünün `geri_kurma/compile_commands.json` komutlarıyla (`-c` → `-fsyntax-only`) geçen = K4 (`urun_onsoz_olc.py olc --kol K4 --s8-taban GKM1/acik`): cat 46 = 46 / 109, sort 101 = 101 / 247, tree 26 = 26 / 120; **dosya dosya fark 0** (üçlülü komutla).
   - M3: önsözler K4'ünkilerle bayt eşit (476 / 476), küme özeti eşit.
   - M4: açık ↔ kapalı: `src/`, `include/`, ad hattı bayt eşit; fark yalnız `geri_kurma/` (111 / 249 / 122 dosya), `report.json`'da dört `geri_kurma_*` sayacı ve `timing_geri_kurma`, `README.md` (ağaç dökümünde `geri_kurma/` satırı ve "Source Files" sayısı önsöz dosyalarını da sayıyor), `report.html` (aynı sayaçlar).
   - M6: Ghidra'sız yeniden üretim (ayrı süreç, APFS klonu): `geri_kurma/` ürünle bayt eşit, tek fark `compile_commands.json`'ın `directory` alanı (kopyanın kökü); onun dışında eşit.
   - M7a: döküm yokken önsöz = K3 kolu (cat, sort, tree eşit).
   - Bulgu (bayat `directory`): ürün `directory`'ye ara ağacı (`ws/…/reconstructed/project`) yazıyor; çıktı biçimleyici yalnız kökteki `compile_commands.json`'ı çeviriyor. `GKM1__output_formatter.py.patch` aynı kuralı `geri_kurma/compile_commands.json`'a da uygular; yamalı kopyayla `acik/cat` klonunda sınandı (uyarı yok, `directory` = kopyanın `src/`'si, `file` / `arguments` aynı; betik `GKM1/ozet/yama_dene.py`).
8. Mutasyon: `mutation_specs_gk_m1.json` 18 / 18 öldü.
