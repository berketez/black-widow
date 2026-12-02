# GK-H0 — bağlama (B2) yoklaması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKH0.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki), `ORTAK_D0.md`.
- Dal: `worktree-agent-a989e0b00b3702491`; `git merge --ff-only 4bbcc8c3` → `4bbcc8c3` (09:30). `import karadul` worktree'yi gösteriyor (`…/agent-a989e0b00b3702491/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKH0/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (`BITTI` var).
- Başlangıç 09:30; `uptime` 09:39 yük 5,42 / 7,65 / 10,21. Sert son: 2026-12-02 11:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Araç envanteri | bitti (ön kayıt §0) |
| 2 | Ön kayıt | bitti, `986501da` |
| 3 | Sayım betiği + testler | bitti, `ce370c44` (21 test, 15 mutant tanımı) |
| 4 | cat, tree (H1–H4; A-42 küçük sınama) | bitti (aşağıda) |
| 5 | S8 | bitti (koşu 1, 09:52–09:55; aşağıda) |
| 6 | `ld -r` mac/tmux (H5) | bitti (aşağıda) |
| 7 | Çekirdek, üst sınır (H6) | bitti (aşağıda) |
| 8 | İkinci koşu (H7), mutasyon | bitti: 8 / 8 program sha256 eşit; mutasyon 15 / 15 öldü |
| 9 | Tam takım | bitti: 12 206 geçti / 60 atlandı / 0 kaldı (beklenenle aynı) |

## Kalem 1–3 — araçlar, ön kayıt, betik

- Araç envanteri ön kayıt §0'da: `/usr/bin/nm` llvm-nm (ELF'i de okuyor), `/usr/bin/ld` yalnız Mach-O; `llvm-nm` / `readelf` PATH'te yok ve gerekmedi; ELF çapraz bağlayıcısı yok (kurulmadı): ELF'te `ld -r` ölçülmedi.
- `scripts/arge/gerikurma/baglama_yokla.py` (yalnız yeni dosya). `urun_onsoz_olc.py` (K4 kolu: `koku_olc`, `uret`, `girdiler`, `bicim`) ve `cift_kumesi.py` (`korumali`) main `4bbcc8c3`'teki hâlleriyle `importlib` ile yüklenir, değiştirilmez. Bildirim evreni `karadul.reconstruction.gerikurma.bildirim`'den (`birim_tanimlari`, `imza_ayristir`, `_VERI_ADI_RE`, `_PCODE_RE`).
- Ad düzeyindeki ayrıntı (üçüncü taraf adları) yalnız koşu kökünde (`kosuN/ayrinti/`); depoya ve `ozet/`'in sayım dosyalarına yalnız sayı ve sha256 girer.
- `tests/test_gk_h0_baglama_yokla.py`: 21 test (nm ayrıştırma, içe aktarım kümesi, çift tanım / ortak simge, çözülmeyen kümesi, sınıf sırası, Mach-O öneki yalnız Mach-O'da, `_X` ↔ `X` çifti, çekirdeğin sabit noktası, imza farkı sınıfları, en kötü sınıf, veri satırı farkı, önsöz tanımı, `ld` stderr ayrıştırma, üst sınır, hata kalıbı, sha; bir bütünleşik test kendi yazdığım iki satırlık C birimlerini korumalı düzende ELF nesnesine derler).
- Test sırasında yakalanan tek hata: `importlib` ile yüklenen modül `sys.modules`'a yazılmadan `dataclass` çöküyordu; yüklemede düzeltildi.

## Kalem 4 — cat, tree (A-42 küçük sınama; 09:45, yük 4,28 / 5,92 / 8,57)

`kucuk/` koşusu (sonra silindi; sayılar koşu 1'le aynı): cat K4 46 → nesne 46 (düşen 0), çift tanım 0, çözülmeyen 42 ad / 89 başvuru, imza tutarsız 1, çekirdek 13; tree K4 26 → nesne 26, çift 0, çözülmeyen 38 / 45, imza tutarsız 1, çekirdek 10. K4 sayıları GK-VT2'nin S8 tablosuyla birebir (cat 46, tree 26). Beklentiyi bozan bir şey yok → S8'e geçildi. Süre: program başına 2–3 sn (K4 + derleme), yani S8 TAHMİN 3–5 dk.

Not (dürüstlük): betik commit'lenmeden önce (`ce370c44`'ten önce, ön kayıttan sonra) aynı betik içeriğiyle bir ön S8 koşusu yapıldı (`on/`, 09:48–09:50; amaç mac/tmux'ta çökme olup olmadığını görmek). Sayıları koşu 1 ve 2'yle aynıydı; silindi. Ön kayıttaki hiçbir sabit ya da beklenti ondan sonra değişmedi.

## Kalem 5 — S8 (koşu 1: 09:52–09:55, `uptime` 8,82 / 8,21 / 8,66 → 11,57 / 10,41 / 9,55; yük altında)

Komut: `baglama_yokla.py olc --s8-taban ANA/s8_taban_82595172 --kosu GKH0/kosu1` (commit `ce370c44`; betik sha256 `8fd99069…`, `urun_onsoz_olc.py` sha256 `9ea8d26b…`, `bildirim.py` sha256 `cf9c7b8d…`; Apple clang 21.0.0; `-O0`). Toplam süre ≈ 3 dk (program başına K4 1,5–33 sn, derleme 0,7–6,7 sn). Tablo `ozet/tablo_s8.md`, sayım `ozet/sayim_s8.json`, ek döküm `ozet/ek_dokum_kosu1.json`.

| Çıktı | `.c` | K4 geçen | nesne | `-c`'de düşen | çift tanım | içe aktarımı gölgeleyen tanım | çözülmeyen ad / başvuru | imza tutarsız ad | çekirdek birim | çekirdek işlev / programın işlevi |
|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 46 | 46 | 0 | 0 | 0 | 42 / 89 | 1 | 13 | 13 / 296 (%4,4) |
| debian/sort | 247 | 98 | 98 | 0 | 0 | 0 | 63 / 130 | 1 | 51 | 51 / 625 (%8,2) |
| debian/tree | 120 | 26 | 26 | 0 | 0 | 0 | 38 / 45 | 1 | 10 | 10 / 250 (%4,0) |
| debian/sqlite3 | 434 | 91 | 91 | 0 | 0 | 0 | 28 / 64 | 1 | 68 | 68 / 1 144 (%5,9) |
| debian/htop | 613 | 150 | 150 | 0 | 0 | 0 | 86 / 127 | 1 | 113 | 113 / 1 148 (%9,8) |
| debian/tmux | 1 925 | 437 | 437 | 0 | 0 | 0 | 128 / 275 | 2 | 306 | 306 / 2 588 (%11,8) |
| debian/zstd | 1 089 | 350 | 350 | 0 | 0 | 0 | 46 / 222 | 1 | 327 | 327 / 1 444 (%22,6) |
| mac/tmux | 2 590 | 609 | 609 | 0 | 0 | 0 | 222 / 488 | 4 | 322 | 322 / 2 821 (%11,4) |
| **S8 toplam** | 7 127 | 1 807 | **1 807** | **0** | **0** | 0 | **653 / 1 440** | **12** | **1 210** | 1 210 / 10 316 (%11,7) |

- K4 sayıları GK-VT2'nin tablosuyla birebir (1 807; çıktı başına da aynı): sağlama tuttu.
- Derlenen 1 807 birimin her biri tek işlev taşıyor (birim = işlev). Çok işlevli birimler (`import_thunks/`, `main.c` …) K4'te geçmiyor; bu yüzden içe aktarım taslağı derlenen kümede yok ve "içe aktarımı gölgeleyen tanım" 0.
- `ld_tanimli` (mac/tmux birleşik nesnesinin dış tanımlı simgesi) 609 = birim sayısı.
- **Simge okuyucusunun çapraz denetimi (10:04):** her nesnenin dış tanımlı / tanımsız ad kümesi `/usr/bin/nm -P` ile ve bağımsız okuyucu `karsilastir_komut.Nesne` ile ayrı ayrı çıkarıldı: **1 807 / 1 807 nesnede eşit** (ELF 1 198, Mach-O 609; `ozet/nm_capraz.json`, betik `ozet/nm_capraz.py`). ELF'te sayım bu yüzden tek okuyucuya dayanmıyor.

### Çözülmeyen başvuru, sınıf sınıf (ayrı ad; parantezde birim × ad)

| Çıktı | i içe aktarım | i-b Mach-O öneki | ii eksik birim | iii veri (adresli) | iv çift ad | v Ghidra artığı | vi derleyici | vi diğer |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 17 (37) | 0 | 3 (20) | 21 (31) | 0 | 0 | 0 | 1 (1) |
| debian/sort | 27 (61) | 0 | 11 (30) | 24 (38) | 0 | 0 | 0 | 1 (1) |
| debian/tree | 13 (16) | 0 | 2 (2) | 23 (27) | 0 | 0 | 0 | 0 |
| debian/sqlite3 | 14 (25) | 0 | 2 (3) | 10 (34) | 0 | 0 | 0 | 2 (2) |
| debian/htop | 40 (74) | 0 | 41 (45) | 3 (6) | 0 | 0 | 0 | 2 (2) |
| debian/tmux | 26 (96) | 0 | 69 (123) | 32 (55) | 0 | 0 | 0 | 1 (1) |
| debian/zstd | 21 (195) | 0 | 17 (19) | 8 (8) | 0 | 0 | 0 | 0 |
| mac/tmux | 3 (22) | 51 (195) | 106 (168) | 62 (103) | 0 | 0 | 0 | 0 |
| **S8 ayrı ad** | **161 (%24,7)** | **51 (%7,8)** | **251 (%38,4)** | **183 (%28,0)** | 0 | 0 | 0 | 7 (%1,1) |
| **S8 birim × ad** | 526 (%36,5) | 195 (%13,5) | 410 (%28,5) | 302 (%21,0) | 0 | 0 | 0 | 7 (%0,5) |

- **iii**'nin 183 adı: `DAT_…` 147, `PTR_…` 36 (mac/tmux'un 16 `PTR_…` adının 4'ü içe aktarılan bir simgenin yuvası: `PTR_` + içe aktarım tablosundaki ad + adres; öbürleri program içi işaretçi). Derlenen kümede `_` önekli veri adı hiç yok: **iv = 0, `_X` ↔ `X` çifti 0** (GK-VT2'nin 1 889 önek eşleşmesi derlenmeyen birimlerde kalıyor).
- **v = 0:** p-code işleci, `xRam…`, `UNK_…` taşıyan birim K4'te geçmiyor; bunlar bugün B1 engeli, B2'ye ulaşmıyor.
- **vi diğer 7 adın 7'si** ELF'te `_` + içe aktarılan veri adı (`_` + `program_invocation_short_name` biçimi; Ghidra'nın örtüşme öneki içe aktarılan veride). Ön kayıttaki sıraya göre iv'e girmiyor (iv yalnız adresli veri adı için); "aynı nesnenin iki adı"nın içe aktarım yanı.
- mac/tmux'un 3 içe aktarım adı: derleyicinin eklediği yığın koruması iki simgesi (Apple clang Mach-O'da öntanımlı açık; ikilinin de içe aktarım tablosunda) ve `_exit` (C adı `_exit` hem `__exit`'in C adı hem `exit`'in Mach-O adı; sınıflama ilkini seçti, belirsiz).
- B2 (b) ölçütünün (çözülmeyen ⊆ içe aktarım ∪ adresli veri) DIŞINDA kalan ad: ii 251 + i-b 51 + vi 7 = **309 / 653**.

### Çekirdek dışında kalan birimlerin nedeni (birimin içe aktarım dışındaki çözülmeyen sınıfları; S8)

eksik birim 241 · veri 149 · Mach-O öneki 87 · eksik + veri 33 · önek + eksik 28 · dolaylı (yalnız çekirdek dışı birimin tanımına bağlı) 26 · önek + veri 18 · önek + eksik + veri 10 · diğer 5. Toplam 597 = 1 807 − 1 210.

## Kalem 6 — `ld -r` (mac/tmux; 09:58, yük 10,22 / 9,86 / 9,43)

`/usr/bin/ld -r -arch arm64 -o kosu1/ldr/mac__tmux_birlesik.o -filelist …` korumalı düzende, 609 nesne: **çıkış 0, stderr boş, 0,24 sn**; çıktı `Mach-O 64-bit object arm64` (çalıştırılabilir değil). Bağlayıcının çift tanımı 0 = sayımın 0'ı; birleşik nesnenin tanımsız dış simgesi **222 = sayımın çözülmeyen 222'si, simetrik fark 0**. (`ld -r` tanımsız simgeyi hata saymaz; karşılaştırma birleşik nesnenin simge tablosuyla yapıldı.) ELF'te çapraz bağlayıcı yok: **ölçülmedi**. Çift tanım kolu gerçek veride sınanamadı (0 çift); `ld`'nin çift tanım iletisi envanterde kendi oyuncak nesnemle görüldü, ayrıştırıcısı testli.

## Kalem 7 — çekirdek ve üst sınır (S8 toplamı; sınıf "çözülür" sayılırsa)

| Senaryo | ayrı ad azalır | kalan | birim × ad azalır | kalan | çekirdek birim (bugün 1 210) |
|---|---|---|---|---|---|
| ii eksik birim | 251 | 402 | 410 | 1 030 | 1 455 (+245) |
| iii + iv veri bölümleri (D8) | 183 | 470 | 302 | 1 138 | 1 362 (+152) |
| iv çift ad | 0 | 653 | 0 | 1 440 | 1 210 (+0) |
| v Ghidra artığı | 0 | 653 | 0 | 1 440 | 1 210 (+0) |
| i-b Mach-O öneki | 51 | 602 | 195 | 1 245 | 1 299 (+89; yalnız mac/tmux: 322 → 411) |
| hepsi (ii + iii + iv + v + i-b) | 485 | 168 | 907 | 533 | 1 801 / 1 807 |

- Üst sınırdır: eksik birim derlenince kendi başvurularını getirir (çekirdek senaryosu bunu hesaba katmaz). "Hepsi"nde kalan 168 ad = 161 içe aktarım (beklenen) + 7 vi diğer; çekirdek dışında kalan 6 birimin hepsi vi diğer'e (`_` + içe aktarılan veri) takılıyor.

## Kalem 8 — ikinci koşu ve mutasyon

- Koşu 2 (09:55–09:58, aynı komut, ayrı kök `kosu2/`): 8 programın sayım özetinin sha256'sı koşu 1'le **8 / 8 eşit** (`ozet/h7_esitlik.json`).
- Mutasyon: `PYTHONDONTWRITEBYTECODE=1 python scripts/mutation_probe.py --spec scripts/measurement/mutation_specs_gk_h0.json` → **15 killed / 0 survived / 0 error** (`ozet/mutasyon.log`); `git diff` temiz. Tanım dosyası koşu kökündeki `ozet/mutasyon_uret.py`'yle üretildi (find tekil, replace farklı uzunlukta denetlenir). Eski mutasyon tanımlarına dokunulmadı: bu paket var olan hiçbir dosyayı değiştirmedi.

## Ön kaydın hükmü (H1–H8)

| | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| H1 | `-c`'de düşen ≤ 18 / 1 807 | 0 / 1 807 (hedef üçlüsü ELF aarch64 / Mach-O arm64, `-ffreestanding`, `-O0`) | **tuttu** |
| H2 | çift tanım program başına 0–5, S8 ≤ 20 | her programda 0, S8 0; içe aktarımı gölgeleyen tanım 0 (taslak birimleri derlenmiyor) | **tuttu** |
| H3 (ana oturumun TAHMİNİ) | en büyük ii, ikincisi veri (iii + iv) | ayrı adla ii %38,4 > iii + iv %28,0 > i %24,7 | **tuttu** (ayrı adla). Birim × ad ağırlığıyla sıra farklı: i %36,5 > ii %28,5 > iii %21,0 > i-b %13,5 |
| H3 (benim aralıklarım) | ii %40–70; iii + iv %20–45; i %5–25; v < %5; iv < %5; i-b yalnız mac/tmux, orada i ≈ 0 | ii %38,4; iii + iv %28,0; i %24,7; v %0; iv %0; i-b yalnız mac/tmux (51), mac/tmux'ta i 3 | ii **tutmadı** (1,6 puan altında); öbür beşi **tuttu** |
| H4 | imza tutarsız ad S8 ≤ 20; çoğu `parametre_tipi` / `donus` | 12 ad: `parametre_sayisi` 7, `donus` 5 (biri yalnız `_Noreturn` belirteci), `parametre_tipi` 0; birimler arası farklı satırlı veri adı 0 | sayı **tuttu**; sınıf beklentisi **tutmadı** (`parametre_tipi` yok, en büyük sınıf `parametre_sayisi`) |
| H5 | `ld -r` sayımla uyuşur | çift 0 = 0; tanımsız 222 = 222, simetrik fark 0 | **tuttu** (yalnız Mach-O; ELF ölçülmedi) |
| H6 | çekirdek: cat 0–10, sort 0–20, tree 0–8, htop 0–30, sqlite3 0–20, zstd 20–120, tmux 10–80, mac/tmux 0–60; işlev payı < %10 | 13, 51, 10, 113, 68, 327, 306, 322; pay %4,4 / 8,2 / 4,0 / 9,8 / 5,9 / 22,6 / 11,8 / 11,4 | **tutmadı**: birim aralıklarının 8'i de aşıldı, pay 3 programda %10'u geçti. Neden: K4'te geçen birimlerin çoğu yaprak işlev; dış başvurusu ya yok ya içe aktarım. Derlenen birimlerin %67'si (1 210 / 1 807) bugün bağlanabilir çekirdekte |
| H7 | iki koşu aynı | 8 / 8 sha256 eşit | **tuttu** |
| H8 | test ≥ 10, mutant ≥ 8, hepsi ölür | 21 test, 15 / 15 öldü | **tuttu** |

### İmza tutarsızlığının 12 adı (S8)

Hepsi aynı kalıp: önsöz bildirimi **imza tablosundan** (GK-KT; `kaynak = imza_tablosu`), karşılaştırılan "tanım" ise Ghidra'nın **içe aktarım taslağı** (`import_thunks/`, imzasız `void f(void)`). Yani tutarsız olan taraf tanım değil taslaktır: 7 Debian programının her birinde `__cxa_finalize` (tablo bir işaretçi parametresi, taslak parametresiz: `parametre_sayisi`), debian/tmux'ta 1 ve mac/tmux'ta 4 ad `donus` (tablonun dönüş tipi ↔ taslağın `void`'i; mac/tmux'taki birinde fark yalnız `_Noreturn` belirteci). Bildirim (birim × ad) düzeyinde: aynı 3 118, `donus` 27, `parametre_sayisi` 7. Kalan 2 249 adın bildirimi tanımla aynı (P18: bildirim tanımdan kopya; çelişen tanımda bildirim yazılmıyor).

## Sıra önerisi (karar ana oturumun)

1. **Mach-O öneki (i-b; en ucuz, belirlenimci):** Mach-O çıktısında içe aktarılan işlevler Mach-O simge adıyla (`_free`) yazılıyor; C adına çevrilmeli (`free`; `imza_tablosu.c_adi` zaten var). mac/tmux'ta 51 ad / 195 başvuru; çekirdek 322 → 411 (üst sınır). Aynı sınıf Mach-O hedef setinde (Ollama vb.) de beklenir: **ölçülmedi**. ELF'teki 7 "`_` + içe aktarılan veri" adı (vi diğer) aynı türden bir ad onarımı.
2. **Veri bölümleri (D8; iii):** 183 ad / 302 başvuru; çekirdek +152. GK-VT1'in veri dökümü adres ve boyu veriyor; eksik olan veri tanımının (bayt + içindeki işaretçilerin simgeye çevrilmesi) yazılması. Orta büyüklükte iş.
3. **İçe aktarım taslakları bağlama kümesinden çıkarılmalı:** bugün derlenmedikleri için zararsız (gölge 0), ama derlenir hâle gelirlerse içe aktarılan adı tanımlayıp kitaplığı gölgeler ve H4'ün 12 imza farkı gerçek tanım çelişkisi olur. Öneri: taslak birimleri "bağlama dışı" işaretlensin, imza karşılaştırması tabloya karşı yapılsın.
4. **Eksik birim (ii):** ayrı adla en büyük sınıf, ama bu B1'in kendisi (S8'de 7 127 dosyanın 1 807'si derleniyor); ayrı bir B2 paketi değil, B1 paketleriyle (GK-DÖ1 …) iner. Çekirdek senaryosu (+245) üst sınırdır.
5. **Çift ad (iv) ve Ghidra artığı (v):** derlenen kümede 0; bugün B1 engeli (GK-G'nin işi), B2 sırasına girmez.

Ayrıca: sayım (nm) Mach-O'da bağlayıcının gördüğünü birebir öngördü (H5); ELF için çapraz bağlayıcı olmadan da sayım güvenilir öngörücü kabul edilebilir, ama ELF'te bu **sınanmadı**.

## Kullanılamayan araçlar

- ELF çapraz bağlayıcısı (`ld.lld`, `aarch64-linux-gnu-ld`): yok, kurulmadı → ELF'te `ld -r` ölçülmedi.
- `llvm-nm`, `llvm-readelf`, `readelf` (PATH): yok; gerekmedi (`/usr/bin/nm` ELF'i okuyor).

## Kalem 9 — tam takım (09:59:52–10:12:54; yük altında: `uptime` 11,43 / 10,15 / 9,58 → 11,30 / 12,47 / 11,78)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider -rs` (worktree kökünden; çalışma verisi bağları geçici symlink, sonra kaldırıldı, commit'lenmedi): **12 206 geçti / 60 atlandı / 0 kaldı** (152 seçilmedi), 779,8 sn. Beklenen: ORTAK_D1 §11 09:3x'in birleşik sayısı 12 185 / 60 / 0 + bu paketin 21 testi = 12 206 / 60 / 0: **aynı.** Günlük `ozet/tam_takim.log`.

## Kapanış

- Commit'ler (dal `worktree-agent-a989e0b00b3702491`): `986501da` ön kayıt; `ce370c44` betik + 21 test + 15 mutant tanımı; `27c6d437` ilerleme (küçük sınama); `91b6b185` ölçüm, H1–H8 hükmü, sıra önerisi; `78b08a38` nm ↔ `Nesne` çapraz denetimi; bu commit kapanış.
- Var olan hiçbir dosya değişmedi (`karadul/`, var olan betikler ve testler dahil); yama yok.
- Bilinen kusur: betikte kullanılmayan bir yardımcı (`_ozetler`) kaldı; ölçülen betiğin sha256'sı künyede yazılı olduğu için ölçümden sonra değiştirilmedi.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKH0/`: ara ürünler silindi (koşu 1 ve 2'nin nesne / K4 önsözü / ayrıntı / `ld -r` dizinleri 54,4 + 54,1 MB, araç denemesi 12 KB; daha önce silinen ön koşu `on/` ve küçük sınama `kucuk/`'un boyutu ölçülmedi, TAHMİN ≈ 55 MB ve ≈ 5 MB). Kalan yalnız `ozet/` (192 KB): sayım tablosu ve JSON'ları, künyeler, günlükler, mutasyon ve tam takım günlükleri, yeniden üretme yardımcıları (`mutasyon_uret.py`, `ek_dokum.py`, `nm_capraz.py`). Ad düzeyindeki ayrıntı silindi; yeniden üretmek ≈ 3 dk (`baglama_yokla.py olc`).
- Arka planda süreç yok (`pgrep -P` boş).

## PAKET BİTTİ
