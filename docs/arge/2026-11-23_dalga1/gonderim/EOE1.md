# EOE1 — GK-EÖ1: Linux'ta `_` önekli / içe aktarılan veri adının C adıyla yazılması (geri kurma; Opus; orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/GKMO1.md`, `docs/arge/2026-11-19_mythos/gerikurma/GK-MO1.md` (Mac dalı: `_free` → `free`; dönüşüm noktası), `gerikurma/GK-H0.md` (bağlama B2: "Mach-O öneki", "adresli veri", "ELF'te `_` + içe aktarılan veri adı" sınıfları), `gerikurma/GK-E5.md` (D-1(b): Linux'ta `_X` ↔ `X` içe aktarılan veri adı eşlemesi), `arsiv/PLAN_KOTU_HABERLER.md` (E-2 satırı), `karadul/reconstruction/c_project_builder.py`, `karadul/reconstruction/gerikurma/{saplama,imza_tablosu}.py`.

## Neden

GK-MÖ1, Mach-O çıktısında içe aktarılan `_X` simgesini kodda C adıyla yazdı (`_free` → `free`); Linux dalı yapılmadı. 2 Aralık planı (E-2): Linux'ta `_` + içe aktarılan veri adı 8 604 geçişte C adıyla yazılmıyor (en çok zstd). Bu, bağlamada "adresli / önekli veri" sınıfını ve K2'nin veri adı eşlemesini (D-1(b)) etkiliyor.

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, `ANA/s8_taban_e5205d18`; kod değişmeden):
   - Linux ikililerinde `_` önekli ad geçişleri: işlev ↔ veri, içe aktarılan ↔ yerel, Ghidra'nın hangi yazımı (kopya yer değiştirmeli veri, `PTR__…`, `__libc_…` vb.);
   - derleme / bağlamada ilk hatası bu sınıf olan dosya sayısı;
   - 8 604 geçiş bugünkü kodda yeniden üretilir mi.
   - Gerçek C adı içe aktarım tablosundan / dinamik simgelerden okunur, varsayılmaz.
2. **Kural:** içe aktarılan veri (ve gerekiyorsa işlev) simgesi kodda C adıyla yazılır. Yanlış eşleme riski: yerel `_x` adlı statik değişkene dokunma; ayrımı simge tablosundan göster.
3. **Davranış bayrak arkasında** (ORTAK §5; KARARLAR A-50 madde 3). Seçenekler:
   - (a) yalnız `analysis.geri_kurma != kapali` iken dönüşüm / önsöz katmanında (`out/src` değişmez);
   - (b) yeni ayar alanı (yama `yamalar/EOE1__config.py.patch`).
   - Hangisi olduğunu gerekçele. Öntanımda ürün çıktısı bayt eşit (S8 `s8_esitlik`).
4. **Ölçüm** (S8 gerçek ürün koşusu, bayrak kapalı ↔ açık):
   - K4P / K5P (`--hedef urun`) ve kazanılan / düşen dosya;
   - bağlamada çözülmeyen ad sınıfları önce → sonra (GK-H0 sayımı);
   - ad hattı (`ad_bagi_olc`).
5. **K2** (D-1(b) ile): değişen işlevlerden küçük örneklem; yeni `fark_var` 0.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-EO1_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- geçiş sayısı;
- K4P / K5P kazancı ve düşen 0;
- bağlama sınıfı azalışı;
- ad hattı 0;
- `kapali` bayt eşit;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/c_project_builder.py` (YALNIZ içe aktarım adlarının yazıldığı yer, GK-MÖ1'in dönüşüm noktasının Linux dalı);
- `karadul/reconstruction/gerikurma/saplama.py` ve `imza_tablosu.py` (yalnız bu kuralın gerektirdiği yer);
- yeni `tests/test_gk_eo1_*.py`, ilgili var olan testler (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `scripts/arge/gerikurma/linux_onek_olc.py` (gerekirse; `macho_onek_olc.py`'yi içe aktarır);
- yeni `scripts/measurement/mutation_specs_gk_eo1.json` ve `mutation_specs_gk_mo1.json` (yalnız bayatlayan `find`);
- yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-EO1.md` ve `GK-EO1_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/EOE1__config.py.patch` (gerekirse).

Başka bir ürün dosyasına dokunman gerekiyorsa DUR, yama bırak (`yamalar/EOE1__<dosya>.patch`). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/EOE1/`. İlerleme dosyan `GK-EO1.md`.

## Dokunma

- `karadul/config.py` (yama).
- `gerikurma/{kismi_erisim,donusum,bildirim,birim}.py`, `karadul/pipeline/steps/geri_kurma.py` (KE3 paketi çalışıyor).
- `xtride_typer.py`, `_feedback_typing_extras.py` (T2B), `_feedback_naming_*.py` ve `karadul/analyzers/` (PK5).
- `karadul/ghidra/`, `c_namer.py`, `semantic_namer.py`, `c_type_recoverer.py`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Kural ve sınama (commit).
5. Küçük sınama (`cat` + zstd).
6. S8 iki kol.
7. Ölçüm ve K2.
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8 K4P / K5P bayrak kapalı → açık ve ölçüm kolu; ardından geçiş sayısı ve bağlama sınıfı önce → sonra. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
