# GK-AS1 — ön kayıt (ölçümden ÖNCE; 2026-11-30 12:5x)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKAS1.md`. Tasarım: `GK-AS1_ON_TASARIM.md` §3. Taban main `408def9f`. Bu dosya ölçümden önce ayrı commit'tir; tutmayan beklenti silinmez, eşik sonradan değişmez.

## Kollar

- **K**: iki bayrak kapalı (öntanım). `K0` = köprüye dokunulmadan önceki ürün (taban, 12:33'te başladı); `K1` = değişiklikten sonra bayraklar kapalı.
- **H**: `analysis.imza_isleme = "acik"`, politika `hepsi` (her işlenebilir işlev geçiş 1'in sayısıyla işlenir; `void` engeli uygulanır).
- **E**: `analysis.imza_isleme = "acik"`, politika `kanit` (ön tasarım §2.1 e5).
- **E+T**: E + `analysis.imza_tablosu_ghidra = True` (belgeli tablo dış işlevlere analizden önce, `IMPORTED`).
- Ölçüm koşularında bayraklar `config.py`'ye yazılmadan, ölçüm betiğinin başlatıcısında `AnalysisConfig` sınıf özniteliği olarak verilir (köprü `getattr` ile okur); ürün komutu `urun_kos.py`'ninkiyle aynıdır.

## Hipotezler

- **H1** Bayraklar kapalıyken çıktı bugünküyle bayt eşit: S8 8 / 8 ikilide `static/ghidra_*.json`, `static/symbols.json`, `ghidra_output/*.json`, `decompiled/*.c` ve ad haritası (`naming_map.json`) K0 ↔ K1 bayt eşit (`s8_esitlik.HARIC_ALANLAR`'daki zaman / mutlak yol alanları hariç). Önce `cat`'te, sonra 8 ikilide. Tutmazsa DUR.
- **H2** Belirlenimcilik: `cat`, E kolu, iki koşu → decompile çıktısı ve bütün dökümler bayt eşit (aynı hariç alanlarla). "İşlenmedi" (geçiş 1'de seri yeniden denemede de düşen) sayısı 0 değilse eşitlik iddia edilmez, sayı yazılır. Ek: geçiş 2 paralel ↔ seri eşitliği `cat`'te ayrıca gösterilir. Beklenti: eşit, "işlenmedi" 0.
- **H3** S8'de argüman sayısı hatası ("too few / too many arguments") taşıyan dosya K → E en az %50 azalır. **Beklentim (TAHMİN):** E −%60 … −%90; H −%70 … −%95 (H, E'den fazla düşürür: E tutarsız işlevleri işlemez).
- **H4** Doğruluk (kendi derlediğimiz tree DWARF; Debian tree dbgsym):
  - (a) çağrı noktasında "eksik + fazla" payı E ≤ K;
  - (b) tanım düzeyinde yanlış (eksik + fazla) E ≤ K;
  - (c) **E, H'den az çağrı noktası bozar** (doğru → yanlış: E < H). Ön tasarımın benzetimi (kendi tree): E 5, H 14. ELF'te ölçülmedi; TAHMİN: Debian tree'de de E < H.
- **H5** K'da geçip E'de düşen dosya (S8). **Beklentim (TAHMİN):** 0 … 60 (7 127 dosyada); nedenler: işlenen tipin geçiş 2'de yeniden tiplenmesi (önsözde "çelişki"), `void` dönüşün çağıranda değer kaybı, gövdede değişen tipler. İkinci işleme (tip kilidi) bunu azaltır.
- **H6** K ↔ E işlev adı değişen 0 (`naming_map.json`'da işlev adı alanı).
- **H7** Mutasyon: ≥ 10 mutant (karar işlevi, `void` engeli, kaynak bekçisi, sıra, zaman aşımı yolu), hepsi ölür.

## Ek beklentiler (ön kayıtlı, kabul ölçütü değil)

- **Benzetimin yeniden üretimi** (GK-AS0'ın kendi tree kayıtları, `GKAS0/ozet/dogruluk_tree_kendi.json`): `kanit` → 253 doğru / 5 bozulan / 25 düzelen / 0 tutarsız; `hepsi` → 244 / 14 / 25 / 0. Tutmazsa fark yazılır.
- **Tablo kolu:** S8'de `__stack_chk_fail` çağrılarında argüman sayısı uyuşmazlığı (GK-KT: 1 220 / 1 379) E+T'de **TAHMİN ≤ 50**; tablonun 12 "dönmez" adından Ghidra'nın listesinde de olan ad sayısı TAHMİN 4–6; gövde adres kümesi değişen işlev TAHMİN 0–5 / ikili.
- **Ad hattı:** K ↔ E yerel ad kümesi değişen işlev TAHMİN %20 – %50 (GK-AS0'da gövde değişen %33 – %44).
- **Ana oturumun TAHMİNİ (ölçüm değil):** S8'de geçen dosya 1 705 → 2 000 – 2 400; süre oranı (geçişin Ghidra süresine eklediği) 1,3 – 2,0.

## Ölçüm zinciri

- Derlenebilirlik: GK-C2'nin K2 zinciri (`scripts/arge/gerikurma/urun_onsoz_olc.py`; ürün çıktısı + birim önsözü + tip kümesi; katı kip), kol başına `dosyalar.jsonl`; argüman sayısı hatası = tanı metninde `too few arguments` / `too many arguments`; `-Wint-conversion` aynı biçimde.
- Doğruluk: tanım = ürünün `functions.json`'ındaki işlev parametre sayısı ↔ DWARF; çağrı noktası = ham decompile gövdesindeki doğrudan çağrının argüman sayısı ↔ çağrılanın DWARF parametre sayısı (GK-AS0'ın `cagri_noktalari` kuralı); hizalı geçiş (çağıran, çağrılan, sıra) K ↔ kol.
- Süre: köprünün `adim_sureleri`'nden geçişin süresi / Ghidra adımlarının toplamı (yük altında; `uptime` künyeli); bellek tepe değeri JVM'in `Runtime` okumasından (geçiş sonunda).
