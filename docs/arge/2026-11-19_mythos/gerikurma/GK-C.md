# GK-C — birim önsözü: bildirim üretimi (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKC.md`; teknik tanım `GERI_KURMA_TASARIM.md` §8.3; bugünün koşulları `ORTAK_D1.md` §8. Sert son 2026-11-28 15:30.

## Künye

- Dal: `worktree-agent-aa0d2c60650ad04b0`; ilk iş `git merge --ff-only main` → `8083d079`.
- `import karadul` → worktree (`…/agent-aa0d2c60650ad04b0/karadul/__init__.py`); komutlar worktree kökünden.
- Ölçüm aracı: `scripts/arge/gerikurma/derlenebilirlik.py` (main'de; sha256 `f30a2753…d1289`, GK-0 koşusundakiyle aynı; değiştirilmedi). GK-A'nın `scripts/measurement/gk_derlenebilirlik.py`'si bu dalda yok, kullanılmadı.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKC/`.
- Girdiler (salt okunur; 12:39'da yerinde görüldü): `ANA/s8_taban_534e252b/` 8 çıktı + çalışma alanları, `ANA/ollama_ba_kapali/` çıktı + çalışma alanı.
- Başlangıç: 12:35; `uptime` 12:39 yük 8,38 / 6,42 / 4,92 (üç ajan birlikte); boş alan 174 GiB.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — envanter (12:50; ölçümden önce)

- Gerçek çalışma alanlarında sayıldı (`onsoz_olc.py envanter`, 9 çıktı, 19,5 sn); tablolar ön kayıtta (§3). Ham çıktı `GKC/envanter/envanter.json`.
- Bulgular: veri simgelerinin hiçbirinin tipi dökümlerde yok (`DAT_00120270` cat'in hiçbir JSON dökümünde geçmiyor); `symbols.json` yalnız ad + tür harfi (U/B/T…) veriyor. Taslakların (thunk) önemli kısmında Ghidra imzası bilgisiz (dönüş `undefined`, parametre yok): bunlar yazılmıyor. Önsöz kipinde `FILE`, `ssize_t`, `ID`, `SEL` … tanımlı değil: bu tipleri anan bildirimler yazılmıyor (`tip_eksik`).
- Ölçümden önce kendi sınama dosyamla (`GKC/kesif/t1.c`) görüldü: `extern undefined1 AD[];` biçiminde `&AD + n` hata, `AD == 0` yalnız uyarı, `*(long *)AD` hatasız → tasarım kalem 4'ün "değer olarak kullanım derlenmez" cümlesi her bağlamda doğru değil. Ön kayıtta E1 ayrımı bunun için.
- Keşif açıklaması: cat'in bildirimsiz kolu bir kez elle derlendi (987 hata = §1.3), ad iletileri okundu; bildirimli kol koşulmadı.

### Kalem 2–4, 6 — saf işlev, çelişki kuralı, veri biçimi, testler, mutasyon (12:55; başlıkta önce "13:05" yazılmıştı, saat yanlış okunmuştu)

- `karadul/reconstruction/gerikurma/bildirim.py` (yeni; saf, hiçbir yerden çağrılmıyor): `evren_kur(birimler, ghidra_islevleri, semboller, bilinen_tipler)` → `Evren`; `birim_onsozu(metin, evren)` → `BirimOnsozu` (önsöz metni, kaynaklı bildirimler, yazılmayanlar + neden, veri kullanım biçimleri, çağrılan adlar). Kurallar ön kayıt §2'deki gibi; `definition_signatures` `c_project_builder.py`'den içe aktarıldı (değiştirilmedi).
- Birimin kendi tanımı da bildirilir (çok işlevli birimde ileri başvuru için; tanımın kopyası olduğundan çelişmez).
- Ön kayıttan sonra kodda tek değişiklik: belirteç ayırıcıda sayılar tek belirteç (`[16]` → `[ 16 ]`; karşılaştırma anahtarı, iki taraf aynı yoldan geçtiği için karar değişmez). Envanter yeniden koşuldu: 9 / 9 çıktıda envanter JSON'u bayt bayt aynı (`GKC/envanter_2/`). Ölçümün kod künyesi: `bildirim.py` `da7ff470…5b39`, `onsoz_olc.py` `9dbc98b6…f1362`.
- `scripts/arge/gerikurma/onsoz_olc.py` (yeni): `envanter`, `olc --kol bildirimsiz|bildirimli`, `belirlenimci`. Her dosya `derlenebilirlik.dosyayi_olc` ile ölçülür (betik değiştirilmedi, `importlib` ile yüklenir); yalnız dosya başına `-include` eklenir. Ham tanı metni ek atıf için `_clang` sarmalayıcısıyla saklanır (hüküm ve sınıflama yine `dosyayi_olc`'nin). Eşzamanlı clang üst sınırı 4 (betikte denetleniyor).
- `tests/test_gk_c_bildirim.py`: 36 test (kaynak, iki tür çelişki, bilgisiz taslak, `...`, tip eksik, nitelikli ad, Ghidra'da olup tanımı olmayan ad, p-code, üye adı / yorum / dizgi dışlama, sıra, veri biçimi ve kaynakları, kullanım biçimleri, yardımcılar, clang ile uçtan uca: önsözle derleniyor, bilgisiz taslak çağrısı derlenmiyor).
- Mutasyon `scripts/measurement/mutation_specs_gk_c.json`: 18 / 18 öldü; `git status` yalnız yeni dosyalar (mutasyon sonrası testler yeniden yeşil, sha256 aynı).
- Başka paketin mutasyon tanımı: bu paket var olan hiçbir ürün dosyasına dokunmadığı için yeniden koşulacak eski tanım yok.

### Kalem 5 — ölçüm (12:57:41 – 13:08:24)

- Koşu: `GKC/kos.sh` (cat iki kol + S0 denetimi → S8 kalan 7 çıktı iki kol → Ollama iki kol → H4). Başlıktaki ilk not "başladı 13:08" yanlıştı (saat yanlış okunmuştu); gerçek başlangıç 12:57:41 (`kos.log`, `BASLADI`).
- Künye (her `ozet_*.json`'da): `onsoz_olc.py` `9dbc98b6…`, `bildirim.py` `da7ff470…`, `derlenebilirlik.py` `f30a2753…` (değiştirilmedi), `karadul` worktree'den, Apple clang 21.0.0, eşzamanlı 4, dosya zaman aşımı 60 sn (zaman aşımı 0). Git HEAD koşu sırasında `aa81a0c0` / `68a4bbfe` (aradaki commit yalnız belge).
- Süre (yük altında; süre hükmü yok): Ollama bildirimsiz 238,9 sn, bildirimli 214,2 sn; S8'in her çıktısı 0,7–19,5 sn. `uptime` 12:57 7,54 / 8,36 / 7,36; 12:59 10,37 / 9,21 / 7,85; 13:08 8,74 / 10,88 / 9,68.
- Ön deneme (12:51, ön kayıt commit'inden sonra, sayı ayırıcı düzeltmesinden önceki kodla) ve resmî S0 (12:57) aynı sayıları verdi.

#### Sonuç (özet `GKC/ozet/gkc_kiyas.md`, `gkc_kiyas.json`)

**İlk satır: önsöz kipinde K ile derlenen dosya, bildirimsiz → bildirimli: S8 877 → 1 631 (%12,3 → %22,9); Ollama 852 → 1 047 (%6,5 → %8,0).** Bunların içinde tipi bilinmeyen veriyi dizin ya da değer olarak kullanan (E1-iii; derleniyor ama dizi bozunumu yüzünden anlamı yanlış olabilir): S8 44, Ollama 44. Bu ayrım düşülünce: S8 1 587, Ollama 1 003.

| Çıktı | dosya | geçer K: bildirimsiz → bildirimli | bunun: veri yok / yalnız `&AD` / dizin-değer | geçer G → | işlev: dosyası geçer K → | işlev: gövdesi temiz K → | hata K → | geriye giden |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 5 → **34** (%31,2) | 21 / 13 / 0 | 39 → 52 | 5 → 34 | 49 → 79 | 987 → 673 | 0 |
| debian/sort | 247 | 32 → **86** (%34,8) | 68 / 15 / 3 | 108 → 112 | 32 → 86 | 104 → 159 | 3 592 → 2 759 | 0 |
| debian/tree | 120 | 8 → **15** (%12,5) | 12 / 2 / 1 | 19 → 45 | 8 → 15 | 49 → 57 | 2 527 → 1 579 | 0 |
| debian/htop | 613 | 69 → **132** (%21,5) | 128 / 0 / 4 | 290 → 211 | 69 → 132 | 191 → 256 | 7 368 → 5 425 | 0 |
| debian/sqlite3 | 434 | 57 → **75** (%17,3) | 72 / 1 / 2 | 186 → 196 | 57 → 75 | 268 → 287 | 6 530 → 5 314 | 0 |
| debian/zstd | 1 089 | 164 → **329** (%30,2) | 329 / 0 / 0 | 477 → 469 | 164 → 329 | 238 → 404 | 28 437 → 16 639 | 0 |
| debian/tmux | 1 925 | 243 → **414** (%21,5) | 389 / 7 / 18 | 1 027 → 660 | 243 → 414 | 397 → 569 | 19 406 → 14 729 | 0 |
| mac/tmux | 2 590 | 299 → **546** (%21,1) | 516 / 14 / 16 | 1 754 → 1 144 | 299 → 546 | 306 → 629 | 18 958 → 14 186 | 0 |
| **S8 toplam** | 7 127 | 877 → **1 631** (%22,9) | 1 535 / 52 / 44 | 3 900 → 2 889 | 877 → 1 631 (%15,8 / 10 316) | 1 602 → 2 440 (%23,7) | 87 805 → 61 304 | 0 |
| mac/Ollama | 13 159 | 852 → **1 047** (%8,0) | 986 / 17 / 44 | 1 589 → 1 556 | 852 → 1 047 (%7,7) | 853 → 1 325 (%9,8) | 470 819 → 398 837 | 0 |

#### Hipotezler

- **M0 (yöntem sağlaması): TUTTU, 9 / 9.** `bildirimsiz` kol §1.3'ü birebir verdi: dosya geçer K, G, hata K, `ebi` ve kesilmemiş sınıf sayımının tamamı GK-0'ın `onsoz/<etiket>/dosyalar.jsonl`'iyle eşit. Yani sınıflama kuralları arge betiğindekiyle aynı (her dosya `dosyayi_olc` ile ölçüldü).
- **S0 (A-42 küçük sınama, cat): TUTTU.** `ebi` 389 → 184, K 5 → 34. Büyük ölçüm bunun üstüne koşuldu.
- **H1 (`ebi` ≤ tabanın %10'u): TUTMADI, 0 / 9.** Oranlar: cat %47,3, sort %43,4, tree %53,0, htop %34,9, sqlite3 %64,9, zstd %48,0, debian/tmux %17,1, mac/tmux %10,5, Ollama %14,9 (S8 toplam 44 605 → 13 251, %29,7). Ön kayıttaki TAHMİN yönü doğru (tutmaz), büyüklüğü 8 / 9 çıktıda düşük kaldı (sqlite3 +21, tree +21, zstd +29 puan). Nedeni ölçümden sonra bulundu: C99'da örtük bildirim blok kapsamlı, yani clang aynı tanımsız ad için **her blokta** ayrı hata veriyor (sqlite3'te `halt_baddata` 40 dosyada 241 kez); envanter birim × ad çiftini saydığı için ön kayıttaki "üst sınır" cümlesi yanlış, sayım alt sınırdı. Kalan `ebi`'nin kaynağı (yazılmayan çağrı çifti; S8 / Ollama): imza bilinmiyor 4 766 / 1 678, tip eksik 2 177 / 145, p-code işleci 922 / 4 202, kaynak yok 323 / 2 676, çelişki + nitelikli ad 11 / 44. Hepsi bu paketin bilerek yazmadığı bildirimler (kural 4–6).
- **H2 (K oranı ≥ §1.3 G oranı): TUTMADI, 0 / 9** (TAHMİN: 0 / 9). K oranı bildirimli ↔ G taban: cat %31,2 ↔ %35,8; sort %34,8 ↔ %43,7; tree %12,5 ↔ %15,8; htop %21,5 ↔ %47,3; sqlite3 %17,3 ↔ %42,9; zstd %30,2 ↔ %43,8; debian/tmux %21,5 ↔ %53,4; mac/tmux %21,1 ↔ %67,7; Ollama %8,0 ↔ %12,1. Ölçülen ek bulgu: bildirim gelince **G'nin kendisi 9 çıktının 5'inde düştü** (htop 290 → 211, debian/tmux 1 027 → 660, mac/tmux 1 754 → 1 144, zstd 477 → 469, Ollama 1 589 → 1 556). G'nin "bildirim gelince geçecek" dediği dosyaların önemli kısmı, bildirimin ortaya çıkardığı parametre sayısı / tip farkıyla düşüyor: tasarım §2.2'nin uyarısı (G yanıltıcı iyimser) ölçümle doğrulandı. S8 K'nin TAHMİN aralığı (1 300–2 600) ve Ollama'nınki (900–2 000) tuttu.
- **H3 (yeni `tip_celiskisi_bildirim`): 0, 9 / 9 çıktıda** (TAHMİN 0–100). Bildirim tanımın kopyası olduğundan çelişki doğmuyor. Ama bildirimler başka sınıflarda hata doğurdu (S8 havuzu, bildirimli − bildirimsiz): `cagri_tip` +20 061, `deger_tip_uyusmazligi` +8 845, `tamamlanmamis_tip` +712; Ollama: `cagri_tip` +33 861, `deger_tip_uyusmazligi` +16 824 (+13 444 önsözde), `tamamlanmamis_tip` +1 201. Ayrışım:
  - `cagri_tip` (dosya başına ilk 400 kayıttan; S8): işaretçi ↔ tamsayı parametre 13 327, az argüman 4 623, çok argüman 2 156. Bunlar bildirimin hatası değil: çağrı noktasının ve tanımın imzası (ikisi de decompile çıktısı) birbirini tutmuyor; bildirimsiz kolda örtük bildirim bunu gizliyordu. GK-H'nin "imza tutarlılığı" girdisi.
  - Tipi bilinmeyen veriye atfedilen hata (yaklaşık): S8 9 515, Ollama 38 178 (değer olarak okuma / yazma, `&AD + n`, `(*AD)()` biçiminde çağrı). Kalem 4 biçiminin bedeli.
  - Önsözde doğan hata (TAHMİN 0 idi; **tutmadı**): S8 98, Ollama 26 893. Ollama'nın 26 888'i ve S8'in 76'sı **dizi döndüren işlev** tanımlarının (`undefined1 [16] f(…)`, C'de geçersiz; §2.1 G sınıfı) önsöze kopyalanmış bildirimi (her biri iki ileti: "function cannot return array type", "brackets are not allowed here"); S8'in 22'si Ghidra'nın `void main(int, uint64_t *)` imzası. Tanımların kendisi zaten derlenmiyor; bildirim yalnız hatanın yerini çağıran birime taşıyor.
- **H4 (belirlenimcilik): TUTTU, 9 / 9** — iki ayrı üretimin küme özetleri eşit (`ozet/belirlenimcilik.json`).
- **Geriye gitme:** bildirimsiz kolda geçip bildirimli kolda düşen dosya 0 (9 / 9).

#### E2 — bildirim sayıları (birim × ad)

| | işlev: tanımdan | işlev: Ghidra imzası | veri: Ghidra veri adı | veri: üst veri | tipi bilinmeyen veri simgesi | çelişki yüzünden yazılmayan (ad / çağrı çifti) |
|---|---|---|---|---|---|---|
| S8 | 26 669 | 4 626 | 5 300 | 3 039 | 8 339 | 2 ad (htop) / 5 |
| Ollama | 67 360 | 73 | 41 254 | 49 | 41 303 | 18 ad / 19 |

Çıktı başına sayılar `ozet/gkc_kiyas.md`'de. Birimin kendi tanımı dahil (ileri başvuru bildirimi).

#### E3 — kalan hata sınıfları (bildirimli; GK-G'ye girdi)

- S8 havuzu (61 304 hata): `cagri_tip` %33,7, `eksik_bildirim_islev` %21,6, `deger_tip_uyusmazligi` %20,6, `eksik_bildirim_tanimlayici` %10,8, `uye_erisimi_tip` %6,6, `bilinmeyen_tip_adi` %2,2, `sozdizimi_beklenen` %1,9, `tamamlanmamis_tip` %1,2, `yeniden_tanim` %1,2.
- Ollama (398 837 hata): `eksik_bildirim_tanimlayici` %53,8 (214 618 hatanın 201 018'i Ghidra yazmaç değişkeni: GK-G / GK-L; `DAT_` / `PTR_` ailesinden kalan 14), `uye_erisimi_tip` %12,6, `cagri_tip` %9,8, `deger_tip_uyusmazligi` %9,8, önsözdeki dizi döndüren bildirim %6,7, `eksik_bildirim_islev` %3,2, `sozdizimi_beklenen` %3,0.
- "Kaynak yok" diye yazılmayan çağrılar (keşif dökümü, ad listesi commit'lenmedi): Ollama'da 2 676 çiftin neredeyse tamamı Ghidra'nın AArch64 iç işlevleri (`ExclusiveMonitorPass`, `ExclusiveMonitorsStatus`, `LOAcquire`, `LORelease`, `NEON_*`, `DataMemoryBarrier`, `SoftwareBreakpoint` …) → p-code işleçleri gibi GK-G'nin kalemi. S8'de 323 çiftin 24'ü `halt_baddata`; debian/tmux'ta **121 birim, projede hiç tanımı olmayan tek bir ada** çağrı yapıyor (çağrı noktası yeniden adlandırılmış, tanım başka adla duruyor olmalı): ad hattında çağıran ↔ tanım tutarsızlığı adayı (bu pakette denetlenmedi; ad hattına bildirilir).

### ÖL-3 için not (veri simgesi dökümü önerisi; `headless.py`'ye dokunulmadı)

- Bugün çalışma alanının hiçbir dökümü veri simgesinin tipini taşımıyor (`DAT_…` adı dökümlerde 0 kez; `symbols.json` yalnız ad + nm tür harfi). Bu yüzden GK-C her veri simgesini `extern undefined1 AD[];` yazıyor ve bu biçim hem gereksiz hata üretiyor (`&AD + n`, değer olarak okuma) hem de bazı yanlış kullanımları sessizce derliyor (`*(long *)AD`, `AD == 0`).
- Öneri: Ghidra dökümüne `ghidra_data.json` (ya da var olan tek geçişli döküme bir alan): her tanımlı veri öğesi ve her başvurulan `DAT_` / `PTR_` adresi için `{ad, adres, boyut, tip (gösterim + kategori yolu), dizi mi / öğe tipi / öğe sayısı, işaretçi mi / gösterdiği tip, bellek bloğu, salt okunur mu}`; `undefined` tipli öğelerde Ghidra'nın o adrese yaptığı erişim genişlikleri (başvurulardan). Bu alanlar gelince GK-C'nin veri kuralı `extern <tip> AD;` yazar, kaynak `ghidra_veri_tipi` olur; tipi yine bilinmeyenler kalem 4'ün biçiminde kalır.
- Karar ana oturumun (ÖL-3 zinciri). Etkinin büyüklüğü için bu paketin sayıları: tipi bilinmeyen veriye atfedilen hata S8 9 515, Ollama 38 178 (yaklaşık atıf); tipi bilinmeyen veriyi dizin ya da değer olarak kullanıp yine de geçen dosya S8 44, Ollama 44 (tip gelince bunlar ya düşer ya doğrulanır). Tip dökümünün geçen dosya sayısına etkisi ölçülmedi.

### GK-M için notlar

1. Modül saf; girdisi bellekteki birim metinleri + `ghidra_functions.json` + `symbols.json` + **kipte tanımlı tip kümesi**. Ürüne bağlanınca tip kümesi GK-B'nin onardığı `types.h`'den gelmeli (tanımladığı typedef / struct / enum adları); aksi hâlde `tip_eksik` bildirimleri boşuna düşer.
2. Önsöz, analistin okuduğu `.c` dosyasına gömülmemeli (tasarım §4 ilke 4): ayrı başlık (`include/gk/<birim>.h` gibi) ve derleme birimi `-include` ile.
3. `main` bildirimi: Ghidra'nın `void main(int, uint64_t *)` tanımı C'de geçersiz; bildirimi önsöze yazılınca hata önsözde de çıkıyor (S8'de 22 ileti). Tanımın kendisi zaten derlenmiyor; GK-G'nin kalemi.
4. Bilgisiz taslak imzası (`imza_bilinmiyor`) en büyük yazılmayan sınıflardan biri: içe aktarılan işlevin prototipi Ghidra'nın tip arşivinde yoksa ikilide de yok. Kaynağı olabilecek tek belirlenimci yol, bilinen kitaplık başlıklarından (libc / libintl / Darwin SDK) imza tablosu; bu bir **kaynak** eklemesidir, ayrı ön kayıtla. Model önerisi ise `tip_oner` görevine girer (tasarım §5.1).
5. Yeni `cagri_tip` hataları (çağrı noktası ↔ tanım parametre sayısı / tipi farkı) bildirimin yanlışı değil, decompile çıktısındaki imza tutarsızlığının ilk kez görünmesi: GK-H'nin "imza tutarlılığı" denetiminin hazır girdisi.
6. Birimin kendi tanımı da bildiriliyor (ileri başvuru için); rapor sayılarında bu dahil.
7. Dizi döndüren işlev (`undefined1 [16] f(…)`): tanım C'de geçersiz, kopyası önsözde her çağıran birimde 2 ileti doğuruyor (Ollama 26 888, S8 76). K sayısını değiştirmez (çağıran zaten derlenmiyor), ama hata sayımını şişirir. GK-M ya da GK-G bu tanımları "geçersiz tanım" diye ayrı saymalı (bu pakette kural ön kayıtta dondurulduğu için değiştirilmedi).
8. E1: kalem 4 biçimiyle geçen dosyaların bir kısmı (S8 44, Ollama 44) tipi bilinmeyen veriyi dizin ya da değer olarak kullanıyor. Rapor sütunu B1'i bunlardan ayırmalı; yoksa "derleniyor" sayısı anlamı denetlenmemiş geçişleri içerir.

### Tam takım (13:14 – 13:25)

- Önce ORTAK_D1 §6'daki geçici bağlar kuruldu (`vendor`, `sigs`, `signatures_homebrew*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`: **11 538 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi; 670 sn, yük altında: `uptime` 13:14 4,95 / 6,82 / 8,10; 13:25 5,79 / 5,92 / 6,88). Taban 11 502 / 28 / 0 + bu paketin 36 testi = 11 538: beklenenle aynı.

### Kabul (tasarım §8.3: "H1, H4 tutar; H2, H3 yazılır; ürün davranışı değişmez")

- **H1 TUTMADI (0 / 9) → tasarımın kabul ölçütü karşılanmadı.** Eşik değiştirilmedi. Kalan eksik bildirimin çoğu bu paketin kuralları gereği bilerek yazılmayan bildirim (bilgisiz taslak imzası; önsöz kipinde tanımsız tip; p-code ve AArch64 iç işlevleri). Bunları yazmanın tek yolu kaynak eklemek: GK-B'nin onarılmış `types.h`'si (`tip_eksik`), kitaplık başlıklarından imza tablosu (`imza_bilinmiyor`; ayrı ön kayıtla), GK-G (p-code / iç işlevler). Uydurmayla H1'i tutturmak bu paketin başarısızlığı olurdu; yapılmadı.
- H4 tuttu (9 / 9). H2 yazıldı (0 / 9 tuttu). H3 yazıldı (yeni `tip_celiskisi_bildirim` 0; başka sınıflarda doğan hatalar ayrıştırıldı).
- Ürün davranışı değişmedi: `karadul/reconstruction/gerikurma/` ürünün hiçbir yerinden içe aktarılmıyor (`grep`: kendi dosyaları dışında 0 eşleşme); başka ürün dosyasına dokunulmadı.
- Tutmayan ön kayıt beklentileri silinmedi: H1 büyüklük TAHMİNİ (8 / 9 çıktıda düşük; "sayım çifti üst sınırdır" cümlesi yanlıştı, alt sınırmış), "önsözde doğan hata TAHMİN 0" (S8 98, Ollama 26 893).

### Kalan ve doğrulanmayan

- Ürün kipinde (GK-B'nin `types.h`'siyle) ölçülmedi: GK-B main'e girince bilinen tip kümesi o başlıktan kurulup aynı ölçüm yinelenmeli (`tip_eksik` çağrıları S8'de 2 177, Ollama'da 145).
- Kalem 4 biçiminin seçenekleri (`extern undefined1 AD;`, eksik yapı tipi) ölçülmedi; hüküm gereği yalnız kalem 4 biçimi kullanıldı.
- "Tipi bilinmeyen veriye atfedilen hata" yaklaşık bir atıftır (iletide `undefined1[]` ya da simge adı, ya da satırda simge + sınıf eksik bildirim değil); elle doğrulanmadı.
- `cagri_tip` ayrışımı dosya başına ilk 400 hata kaydından (kesik liste); sınıf toplamları kesilmemiş sayımdan.
- debian/tmux'taki çağıran ↔ tanım ad tutarsızlığı adayı (121 birim, tek ad) denetlenmedi; ad hattına bildirilir.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKC/`: 328 MB (`du -sh`, 13:25); özet `GKC/ozet/` (kıyas JSON / MD, envanter, belirlenimcilik, künyeler, `kos.sh`, `kos.log`, yük künyeleri). Önsöz dosyaları (20 287 başlık) ve `dosyalar.jsonl`'ler ara üründür; üçüncü taraf adı içerdikleri için depoya girmez.

## PAKET BİTTİ
