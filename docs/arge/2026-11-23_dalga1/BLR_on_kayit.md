# BLR ön kaydı (onarımın ölçümünden ÖNCE; 2026-12-11 ≈ 09:05)

Taban: main `41adec3a` (ürün kodu `bf55d3e7`). Keşif sayıları (hüküm 1) kod değişmeden ölçüldü; ayrıntısı `BLR.md` "Keşif". Bu dosya keşiften sonra, onarımın kabul ölçümlerinden önce yazıldı; onarım kodu bu commit'te yok.

## 1. Sınıf başına kaynak hipotezi

| Sınıf | Hipotez (kaynak) | Keşifte ölçülen | Durum |
|---|---|---|---|
| (1) yapı çözücüsü eş aday | **Z3'ün süreç içi bağlam geçmişi:** aynı süreçte kaçıncı çözüm olduğu eş adaylar (`cand_direct_a{8,4,2,1}_s8`: aynı boy, aynı alanlar, aynı amaç katkısı) arasında seçimi değiştiriyor; `solve_parallel`'da hangi işçinin hangi bileşeni (kaçıncı iş olarak) aldığı yük altında değişiyor. `PYTHONHASHSEED`, aday sırası, eşitlik bozucu eksikliği (yok) ikincil. | aynı süreçte art arda `_solve_component_in_worker`: a2 → a8 → a1 → a8; 4 eşzamanlı yük altında sınama gövdesi **109 / 400 kaldı** (`PYTHONHASHSEED=0`); yüksüz 0 / 50 (`=0`), 1 / 50 (rastgele); işçi 1: 0 / 100; sıralı yol (`solve_from_raw`) aynı süreçte de değişiyor (ilk çözüm T=a8, U=a4, V=a8; sonra a1 / a4 / a2) ve paralel yoldan farklı | ölçülen |
| (2) algoritma etiketi / sırası | **Python tarafı: `CAlgorithmIdentifier.identify`'ın `ThreadPoolExecutor` + `as_completed` birleştirmesi** (iş parçacığı bitiş sırası). `_merge_matches` anahtarı (ad, işlev adı): aynı adlı işlevlerde (zstd'de `deflate` / `inflate` üçer tanım; sqlite3'te `deflate` dahil) ilk gelenin adresi kalıyor → yorum adresle bağlandığı için başka işleve geçiyor; eşit güvenli bulgular kararlı sıralamada geliş sırasını koruyor → `algorithms.json` / `algorithms.md` sırası. Ghidra ve dosya sistemi sırası değil (`_collect_c_files` sıralı). | Ghidra'sız yeniden oynatma (aynı döküm, 5 koşu): `algorithms.json` ve `algorithms.md` **5 / 5 farklı sürüm**, başka sınıf fark 0 (künye dışı); gerçek koşu Z1 ↔ Z2: `@algorithm zlib inflate` `inflate.c` ↔ `inflate_00105054.c` (9 algoritma dosyası, 3 sıra dosyası: `report.md`, `report.sarif.json`, `import_thunks_part2.c`'de yorum yer değiştirmesi) | ölçülen (kaynak: kod okuması + yeniden oynatmada Ghidra yokken üremesi) |
| (3) Ghidra geçici değişken no. | **Ghidra kaynaklı, ürün dışı** (TAHMİN): ürünün decompile'ı paralel (`headless.py` iş parçacığı havuzu, parça başına `DecompInterface`, işlev başına 30 sn); fark yük altında, büyük işlevde. Ürün tarafında onarılabilir neden beklenmiyor. Ölçülecek: fark `static/ghidra_output/decompiled/` (Ghidra'nın kendisi) mi `out/src` (aşağı akım) mı. | Z1 ↔ Z2 (+ taban ↔ Z1): `FUN_001063c0` farkı **görülmedi** (2 + 1 kıyas); Z3, Z4 bekleniyor | üretilemedi (şimdilik) |

## 2. Onarımdan sonra beklenen sayılar (hüküm 5)

- (1) kararsız sınamanın gövdesi, 4 eşzamanlı yük altında **≥ 200 koşuda 0 kalan**; sıralı ve paralel yol aynı adları verir (işçi 1, 2, 3).
- (2) aşağı akım yeniden oynatma (zstd, aynı döküm) **N = 10'da bayt eşit** (künye dışı fark 0; `algoritma` ve `sira` sınıfı 0).
- (2) gerçek koşu: zstd + sqlite3, onarımlı ürün ağacıyla **N = 3'te `algoritma` sınıfı fark 0**; (3) sınıfı ayrı sayılır (beklenen 0 – 1 dosya, TAHMİN).
- Ürün öntanımında yapı çözücüsü kapalı (`enable_computation_struct_recovery = False`): (1)'in onarımı ürün çıktısını değiştirmez (S8'de bayt eşit beklenir).

## 3. Tabanla beklenen fark (`ANA/s8_taban_0b27481e`; TAHMİN)

Onarılmış çıktı bugünkü olası çıktılardan biridir (birleştirme sırası = dosya sırası, bitiş sırasının olası bir değeri). Tabanla fark yalnız algoritma bulgu sırası ve aynı adlı işlevin adresinde: **zstd 0 – 12 dosya** (`algorithms.json`, iki `algorithms.md`, `report.md`, `report.sarif.json`, `pipeline_result.json` sırası, `import_thunks_part*.c` ve `annotated/` / `commented/` altında `deflate*` / `inflate*` dosyaları), **sqlite3 0 – 12 dosya** (aynı sınıflar), öbür altı S8 ikilisinde **0 – 3 dosya** (eşit güvenli bulgu varsa). Ad haritası ve Ghidra çıktısı (S8 eşitliğinin konusu) **0 fark**. Bu sınıfların dışında fark çıkarsa onarım bayrak arkasına ya da yamaya alınır (gönderim hüküm 2).

## 4. Mutantlar (≥ 8; `scripts/measurement/mutation_specs_blr.json`)

1. `kanonik_aday_indeksi` seçileni döndürür (indirgeme yok).
2. Eşlik denetiminde boy karşılaştırması düşer.
3. Eşlik denetiminde alan listesi karşılaştırması düşer.
4. İşçi gövdesi (`_solve_component_in_worker`) indirgemeyi kullanmaz.
5. Sıralı çözümün `_decode`'u indirgemeyi kullanmaz.
6. `identify` bitiş sırasıyla birleştirir (eski davranış).
7. `identify` dosya sonuçlarını ters dosya sırasıyla birleştirir.
8. `belirlenim_olc.sinifla`: künye normalleştirmesi devre dışı.
9. `belirlenim_olc.sinifla`: algoritma izi konumlu değil çoklu küme farkıyla aranır (yer değiştiren yorum kaçar).
10. `belirlenim_olc.gecici_ad_normal`: geçici ad deseni numarayı içermez.
11. `belirlenim_olc.sinifla`: BSim sınıfı öncelik sırasında Ghidra'nın arkasına düşer.

Mutasyon eşiği: hepsi öldürülür (kalan mutant varsa sınama eklenir, ön kayıt değişmez).

## Ek ön kayıt (≈ 09:40; bayrak kolu ölçülmeden önce): `algoritma_adres_anahtari`

Gönderim hüküm 2 (2): "etiketin adla değil adresle bağlanması (KR-2 bir kısmını yaptı: kalanı bul)". Kalan: `CAlgorithmIdentifier._merge_matches`'in anahtarı (ad, **işlev adı**). Onarım (2) sırayı belirlenimli yaptı ama aynı adlı ayrı işlevler hâlâ tek bulguya iniyor (adres sıralı ilk dosyanınki). Adresle anahtarlama çıktıyı değiştirir (bulgu sayısı, yorum yeri) → bayrak arkasında, öntanım kapalı (alan `BLR__config.py.patch`; kod `getattr(…, False)`).

Beklenen (bayrak açık ↔ kapalı, Ghidra'sız yeniden oynatma, aynı döküm; TAHMİN):
- zstd `algorithms.json` toplamı 10 → **12 – 14** (`deflate`, `inflate` üçer tanım; dış tanımın gövdesi varsa üçü de); sqlite3 7 → **8 – 12** (`deflate`, `inflate`, `uncompress` …).
- Yeni `@algorithm` / `ALGORITHM:` yorumu yalnız aynı adlı thunk / dış tanım dosyalarında (`import_thunks_part*.c`, `annotated/` ve `commented/` altındaki `deflate*`, `inflate*`, `uncompress*`); başka `.c` farkı 0.
- Ad haritası (`naming_map.json`, üç yer) **bayt eşit** (işlevlerin adı zaten var; algoritma adı yalnız `FUN_` işlevlere ad önerir). Eşit değilse ad hattı kapısı sayımı (`ad_bagi_olc.py`) yapılır.
- Öntanım önerisi bu ölçümden sonra; bu pakette öntanım değişmez.
