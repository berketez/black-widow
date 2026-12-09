# PK4d — eski `BinaryDiffer` yolu: tohum bağımlılığı, ölçüm aracının öntanımı ve eşik altı adın kapısı (kimlik; Opus; küçük kalemler)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/PK4c.md`, `docs/arge/2026-11-19_mythos/kimlik/PK-4c.md` (tamamı; özellikle "Öneriler"), `kimlik/PK-3.md` (tohum bağımlılığı bulgusu, §94 civarı), `kimlik/PK-1.md` (başvuru yöntem kapısı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-50 madde 3), `karadul/pipeline/steps/_feedback_naming_bindiff.py`, `karadul/analyzers/bindiff.py`, `karadul/reconstruction/reference_differ.py`, `scripts/measurement/urun_olc.py`.

## Neden

Başvuru (aynı programın başka bir derlemesi) verildiğinde bugünkü öntanımda eski `BinaryDiffer` yolu koda ad yazıyor. PK-4c bu yolu ölçtü:
- **ELF hedef ← Mach-O başvuru** yönünde A-14 eşiğinin altında: 113 / 119, Wilson alt 0,894 < 0,909.
- **Mach-O ← Mach-O** yönünde 281 / 285 (0,965), ama tek programdan.
- Yol, Ghidra'nın adlı bulduğu işlevleri de yeniden adlandırabiliyor (htop'ta 8).
- Ayrıca `bindiff.py` ve `reference_differ.py`'de bazı yöntemler küme / sözlük sırasına bağlı. PK-3 iki tohumda farklı eşleşme sayıları gördü; yeri aranmadı.
- Ölçüm aracının `olc()` öntanımı hâlâ `ilk` (ad kaynağı: ilk harita); doğrusu `son` (çıktı ağacının son haritası).

## Ana oturumun hükümleri (öncelik sırasıyla)

1. **Tohum bağımlılığı:**
   - `bindiff.py` ve `reference_differ.py`'de sıraya bağlı noktaları bul: küme yinelemesi, eşitlikte seçim, sözlük sırası.
   - Bunları belirlenimci sıraya çevir; kararlı anahtar adres (gerekirse ad).
   - Sınama: alt süreçte iki farklı `PYTHONHASHSEED` ile aynı çıktı.
   - Bulunan her noktayı raporla. Eşleşme sayıları değişebilir: PK-3'ün sınama çiftinde önce → sonra yaz.
2. **`urun_olc.olc()` öntanımı `son`:**
   - `tests/test_urun_olc.py`'nin sentetik köklerine `out/` dizini ya da açık `harita=ilk` ver; `tests/test_olcum_araci_d0.py`'yi (1 sınama) güncelle.
   - `olc(` çağıran betikleri listele. Eski davranışa dayananlara açık `harita=` yaz; çağıran kendi kararını taşısın.
3. **Eşik altı adın kapısı (A-14, A-50 madde 3).** Başvurulu koşuda eski yolun eşiği sağlamayan yönündeki adı koda değil, belge bloğundaki öneri / kanıt satırına yazılır (PK-1 kapısındaki yöne bakan satır).
   - Kapıya giren yönler: ELF hedef ← Mach-O başvuru. Mach-O ← Mach-O yönü de iki program daha ölçülene dek aynı kapıdadır.
   - Ad haritasındaki köken kaydı korunur.
   - Bu, başvuru verilince öntanım davranışını değiştirir. Yalnız bu yolun eşik altı adları etkilenir; başvurusuz S8'de çıktı bayt eşit kalmalı.
   - Ölçüm: PK-4c'nin çiftlerinde (aynı düzen, `scripts/arge/kimlik/onek_olc.py` ve `urun_olc` `son`) yazılan ad, doğru ve yanlış önce → sonra.
4. **Ghidra adlı işlevin yeniden adlandırılması:**
   - Önce say: htop'taki 8 ve öbür çiftler.
   - Sonra kural: eski yol, Ghidra'nın adlı bulduğu işlevi (adı jenerik `FUN_…` değil) yeniden adlandırmaz. Bu, çapalı kanalın "sorgunun adı jenerik değilse ad yazılmaz" kuralıdır.
5. **Zaman kalırsa:** Mach-O ← Mach-O yönünde iki program daha ölç. Yalnız diskte Mac derlemesi bulunan programlarla (PK-4c / PK-6b verisi); yoksa yaz, indirme yok. Wilson alt ≥ 0,909 tutarsa bu yön kapıdan çıkabilir: kararı ana oturuma öneri olarak yaz.

Ad kanalının kendisini (çapalı kanal, `karadul/reconstruction/kimlik/`) değiştirmen gerekirse yama bırak.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-4d_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- tohum: iki tohumda fark 0;
- kapının etkisi: ELF ← Mach-O yönünde kodda kalan adların Wilson altı ≥ 0,909 ya da koda yazılan ad 0;
- htop'ta yeniden adlandırılan Ghidra adlı işlev 8 → 0;
- başvurusuz S8 bayt eşit;
- mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- `karadul/pipeline/steps/_feedback_naming_bindiff.py` (yalnız `BinaryDiffer` yolunun ad yazdığı yer ve kapı; çapalı kanalın dalına dokunma);
- `karadul/analyzers/bindiff.py` ve `karadul/reconstruction/reference_differ.py` (yalnız sıra belirlenimciliği; eşleşme mantığını değiştirme);
- `scripts/measurement/urun_olc.py` ve hüküm 2'nin çağıran betikleri (yalnız açık `harita=`);
- `tests/test_urun_olc.py`, `tests/test_olcum_araci_d0.py`, `tests/test_pk4c_onek.py`, `tests/test_pk4b_son_ad.py`, `tests/test_bindiff.py`, `tests/test_p04b_refdiff.py`, `tests/test_pk1_basvuru_yontem_kapisi.py` (yalnız bayatlayan sınamalar; adlarını listele);
- yeni `tests/test_pk4d_*.py`;
- `scripts/arge/kimlik/onek_olc.py` ve yeni `scripts/arge/kimlik/pk4d_olc.py`;
- yeni `scripts/measurement/mutation_specs_pk4d.json` ve `mutation_specs_{pk1,pk4,pk4b,pk4c}.json` (yalnız bayatlayan `find`);
- yeni `docs/arge/2026-11-19_mythos/kimlik/PK-4d.md` ve `PK-4d_on_kayit.md`;
- gerekirse yamalar `docs/arge/2026-11-23_dalga1/yamalar/PK4d__<dosya>.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK4d/`. İlerleme dosyan `PK-4d.md`.

## Dokunma

- `karadul/config.py` (yama).
- `karadul/reconstruction/kimlik/` (çapalı kanal, `kanal.py`, `surum.py`: yama).
- `c_namer.py`, `semantic_namer.py`, `karadul/ghidra/`, `karadul/reconstruction/gerikurma/`, `karadul/pipeline/steps/geri_kurma.py`.
- `c_type_recoverer.py`, `xtride_typer.py`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1 (kod, sınama, commit).
3. Hüküm 2 (commit).
4. Ön kayıt (commit).
5. Hüküm 3 ve 4: önce say, sonra kural ve sınama (commit).
6. Ölçüm (PK-4c çiftleri; önce en küçük çift).
7. Hüküm 5 (zaman kalırsa).
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: başvurulu koşuda eski yolun koda yazdığı ad (doğru / yanlış, Wilson alt) önce → sonra ve tohum farkı (iki tohum). Sonra ORTAK §8'deki kalemler, bulunan sıra noktaları, `olc(` çağıranlarının listesi, öntanım ve kapı önerin ve `## Ayak izi`.
