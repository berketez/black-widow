# GK-MÖ1 — Mach-O çıktısında içe aktarılan adın C adıyla yazılması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKMO1.md`; koşullar `ORTAK_D1.md` §11, `ORTAK_D0.md`.
- Dal: `worktree-agent-a17ec10f1c77b602c`; `git merge --ff-only df8fa8f4` → `df8fa8f4` (10:30). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONPATH=.`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKMO1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (`BITTI` var).
- Başlangıç 10:30; `uptime` 10:30 yük 7,71 / 8,69 / 10,02. Sert son: 2026-12-02 12:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sayım + üretildiği yerler + dönüşüm noktası | bitti (ön kayıt §1, §3) |
| 2 | Ön kayıt | bitti, `48050f44` (10:39) |
| 3 | Kural + testler | bitti, `ae5db4b2` (30 test; sabit nokta testiyle 31) |
| 4 | mac/tmux "sonra"; ELF bayt eşitliği (M6) | bitti (aşağıda): ELF 7 / 7 bayt eşit |
| 5 | Derlenebilirlik, bağlama (M1–M3) | bitti (aşağıda); tüketici yaması `yamalar/GKMO1__{imza_tablosu,urun_onsoz_olc}.py.patch` |
| 6 | K1 / K2 (M4, M5), ad hattı (M7) | bitti (aşağıda); K2'de yeni `fark_var_arayuz` 1 incelendi |
| 7 | Mutasyon (M8) | bitti: 14 / 14, eski 134 / 134 |
| 8 | Tam takım | bitti: 12 529 / 60 / 0 |

## Kalem 1 — sayım ve dönüşüm noktası

Sayım tablosu, kural ve dönüşüm noktasının gerekçesi `GK-MO1_on_kayit.md`'de. Dönüşüm noktası: `karadul/reconstruction/c_project_builder.py`, `CProjectBuilder.build` (birimler okunduktan hemen sonra) + `function_index.json`'a `c_adi` alanı; dosyanın yalnız bu yerleri değişir.

Sayımda görülen ve ön kayda giren risk: K4 aracının imza tablosu araması (`imza_tablosu.Arayici`) Mach-O'da koddaki adın başındaki `_`'yi atarak arıyor; çıktı C adını yazınca tabloya dayanan 23 içe aktarılan adın bildirimi yazılmaz. Bu, ürünün değil ölçüm aracının (önsöz, `gerikurma/`) varsayımı; o dosyalar bu paketin "Dokunma" listesinde: yama bırakılır.

## Kalem 3 — kural ve testler (`ae5db4b2`)

- `c_project_builder.py`: modül düzeyinde saf kural (`code_identifiers`, `import_symbols`, `plan_import_renames`, `rename_identifiers`, `ImportRenamePlan`) + `build`'de birimler okunur okunmaz tek çağrı (`_plan_import_renames`) + dizine kayıt (`_with_import_renames`: dönüşen taslağa `c_adi`, `sayim.macho_ice_aktarim_adi`). `types.h` içeriği dönüşümden önce bir kez kurulur (çakışma denetimi onun adlarını ister; 3. adım aynı metni yazar). Dosyanın başka yeri değişmedi (`GHIDRA_TYPEDEF_LINES`, çıktı ağacı düzeni dahil).
- Çakışma kümesi: C anahtar sözcükleri (`bildirim.C_ANAHTAR_SOZCUKLER`), `types.h`'ta kod belirteci olarak geçen her ad (yapı alanları dahil; ihtiyatlı), Ghidra'nın taslak olmayan işlev adları, kodda kendisi dönüşmeyen her ad (sabit nokta).
- `tests/test_gk_mo1_macho_onek.py`: 30 test (belirteç: yorum / dizgi / önişlemci / üye / etiket; tablo yalnız `U`; plan: Mach-O, ELF / bilinmeyen / `pe` boş, tablo boş, programın kendi adı, kodda geçmeyen tablo adı, üç çakışma dalı, `c_adi` yok, zincir birlikte dönüşür, zincir sabit noktada düşer, `c_adi` tek tanım; metin: yalnız kod belirteci, boş plan aynı nesne, satır sayısı; kurucu uçtan uca: çağrı + taslak + başlık C adıyla, `// Function:` başlığı Ghidra adıyla, çakışan ad dönüşmez, dizin `birim` / `c_adi` / sayım, ELF ve bilinmeyen biçimde bayt eşit, `symbols.json` yokken değişmez, `T` türü dönüşmez, `types.h` bir kez kurulur). Eski kodda yeni adlar yok: dosya içe aktarmada kırmızı.
- Kurucuya bakan 21 test dosyası: 792 geçti / 2 atlandı.

## Kalem 4 — "sonra" çıktısı ve ELF bayt eşitliği (10:46; yük 7,72 / 7,87 / 8,91)

Yol: kurucunun Ghidra'sız yeniden oynatması (`macho_onek_olc.py oynat`; girdi `ANA/s8_taban_82595172/<program>/ws` + `reconstructed/annotated`), iki kol AYNI çalışma yolunda kurulup taşınır: **önce** = taban `df8fa8f4`'in kodu (`git archive df8fa8f4 karadul` → `GKMO1/taban_kod`), **sonra** = bu dal. Ghidra açılmadı (kuyruğa girilmedi). Betik `ozet/oynat_hepsi.sh`; program başına ≈ 2–3 sn.

- **Yeniden oynatmanın doğruluğu:** önce kolu ↔ S8 tabanının `out/src`'si (mac/tmux): 2 633 dosyanın bütün `.c`'leri ve `types.h` dışındaki başlıkları bayt eşit; farklı: `types.h` (`code` satırı; GK-TK / GK-TK2 tabandan sonra girdi), `README.md` ve `compile_commands.json` (çıktı biçimleyicisinin kopyalama sonrası düzeltmesi), tabanda fazladan 1 dosya.
- **M6: ELF 7 / 7 bayt eşit** (cat, sort, tree, sqlite3, htop, tmux, zstd: bütün proje ağacı, `function_index.json` dahil).
- **mac/tmux önce → sonra:** 2 633 dosyanın 1 062'si değişti (1 060 `.c`, `include/import_thunks.h`, `function_index.json`); değişen `.c` satırı 3 923. Plan: **216 ad C adıyla**, **3 çakışma** (2 `types.h` / tip adı, 1 kodda ad). Zincir (`_exit` → `exit`, `__exit` → `_exit`) dönüştü. Dizin: 217 kayda `c_adi` (iki taslağı olan 1 ad), `c_adi` dışında değişen kayıt 0, `sayim`'da yalnız yeni alan.

## Kalem 5 — derlenebilirlik ve bağlama (mac/tmux; 10:47–10:54, yük 8,37 → 15,12; yük altında)

Araç: `baglama_yokla.py olc` (K4 + `-c` + `nm`; değiştirilmedi), iki kol (önce / sonra yeniden oynatma kökleri). Ölçüm iki biçimde:
(R) **değiştirilmemiş araçlarla**; (Y) **tüketici yaması uygulanmış ölçüm kopyasıyla** (`GKMO1/yamali`: dalın `karadul/` + `scripts/` APFS klonu; iki dosyaya `ozet/yama_uret.py` uygulandı; depodaki yamalar aynı farkın `diff -u`'su, `git apply --check` ikisinde de temiz).

| mac/tmux | S8 tabanı (GK-H0) | önce (yeniden oynatma) | sonra (R) | sonra (Y) |
|---|---|---|---|---|
| K4'te geçen dosya | 609 | 616 | **603** (düşen 13, yeni 0) | **616** (düşen 0, yeni 0) |
| `-c`'de düşen | 0 | 0 | 0 | 0 |
| çözülmeyen ad / başvuru | 222 / 488 | 221 / 491 | 206 / 424 | 220 / 482 |
| i içe aktarım | 3 (22) | 3 (22) | 44 (173) | 53 (211) |
| **i-b Mach-O öneki** | **51 (195)** | **51 (198)** | **0** | **0** |
| ii eksik birim | 106 (168) | 105 (168) | 106 (163) | 105 (168) |
| iii veri | 62 (103) | 62 (103) | 56 (88) | 62 (103) |
| imza tutarsız ad | 4 | 4 | 0 | 4 |
| **bağlanabilir çekirdek** | **322** | **325** (Mach-O öneki senaryosu 417) | **416** | **417** |
| `ld -r` (birleşik nesne) | çıkış 0 | çıkış 0; tanımsız 221 = sayım | çıkış 0; tanımsız 206 = sayım | çıkış 0; tanımsız 220 = sayım; simetrik fark 0 |

- Önce kolu S8 tabanından 7 dosya fazla geçiyor: tabandan sonra main'e giren `code` tipi değişikliği (GK-TK / GK-TK2); kıyas önce ↔ sonra aynı kodla yapıldı.
- **(R)'de düşen 13 dosyanın 13'ü** "call to undeclared function" (`eksik_bildirim_islev`): K4 aracının imza tablosu araması (`imza_tablosu.Arayici`, Mach-O'da koddaki adın başındaki `_`'yi atar) C adıyla yazılmış adı bulamıyor; tabloya dayanan 23 içe aktarılan adın bildirimi yazılmıyor. (R)'de imza tutarsızlığının 4 → 0 inmesi de aynı nedenden (tablodan bildirim yazılmadığı için karşılaştırılacak bildirim yok): iyileşme değil.
- **(Y) tüketici yaması:** `imza_tablosu.ara_cikti` / `Arayici(bicim, c_adlari)` + `cikti_c_adlari(dizin)`; `urun_onsoz_olc.c_adlari(g)` adları projenin `function_index.json`'ındaki `c_adi` alanından okur, aramaya ve tablo özetine verir. Eski çıktıda (`c_adi` yok) davranış aynı: önce kolu (Y) = önce kolu (R), sayılar birebir. Yama `veri_bildirimi_olc.py`'nin (GK-VT2) `Arayici` çağrısını kapsamıyor: o araç Mach-O çıktısında aynı yamayı ister (bildirildi, yazılmadı).

## Kalem 6 — K1, ad hattı (mac/tmux; 10:56–10:59, yük 13,66 → 17,30; yük altında)

**K1 (`bayt_eş`, A kümesi):** `macho_onek_olc.py k1` = `k1_olc.aday_koku` (değiştirilmeden; GK-C önsözü, beş düzey, özgün ikili salt okunur) + başvuru çözüm yolu sayacı (`BagliCozucu.esle` sarıldı, hüküm asıl yöntemden) + eşzamanlı derleme 3 (aracın öntanımı 4) + korumalı yazma kökü bu koşunun kökü (`cift_kumesi.KOK` öntanımı `GKD/`: dokunulmadı). Özgün ikili çalıştırılmadı.

| mac/tmux | önce (yeniden oynatma) | sonra |
|---|---|---|
| işlev / derlenebilen | 2 821 / 554 | 2 821 / 554 |
| `geçti` / `geçmedi` / `hükümsüz` | 259 / 295 / 0 | **261** / 293 / 0 |
| hüküm geçişi (işlev işlev) | | `geçmedi → geçti` 2; **geriye giden 0** |
| başvuru çözüm yolu | ad haritası 224 eş, addan adres 205 eş, içerik 63 eş, **İ-3 ham yuva 4 farklı** | ad haritası 20 eş, addan adres 205 eş, içerik 63 eş, **İ-3 ham yuva 214 eş** |

- GK-D3'ün 253'ü `s8_taban_534e252b` ürünüyle ölçülmüştü; bugünkü ürün (`82595172`) + taban kodu (`df8fa8f4`) ile önce kolu 259. Kıyas önce ↔ sonra aynı girdiyle.
- **İçe aktarılan ad yolu artık kullanılıyor:** önce mac/tmux'ta içe aktarılan işlev ya ad haritası üstünden saplama adresine çözülüyordu (çıktının `import_thunks` başlıkları) ya da İ-3'ün ham eşitliğinde `farklı` çıkıyordu (4 başvuru: aday `__X` simgesine bağlıydı); sonra 214 başvuru özgün ikilinin içe aktarım yuvasına HAM simge eşitliğiyle (`_X` = `_X`) `eş`. Ad haritasının payı 224 → 20.
- Yeni `geçti` 2: ikisi de önce `geçmedi` (biri "hedef farklı": İ-3'ün `_bzero` çağıranı, öbürü "boyut farklı"); sonra aday, özgünün çağırdığı simgeyi çağırıyor. Yeni bir kabul kuralı yok; kabul yolu var olan ham eşitlik.

**M7 — ad hattı:** dönüşüm kurucuda; `naming_map.json` (ad hattı, çıktının kökünde) kurucudan önce yazılıyor ve değişmiyor: **değişen kayıt 0** (yapım gereği; yeniden oynatma onu üretmiyor, ürün koşusuyla ayrıca ölçülmedi). Çıktıdaki işlev tanım adları (mac/tmux, `ozet/m7_mac__tmux.json`): giden 216 adın 216'sı içe aktarım tablosunda, gelen 216 adın 216'sı onların C adı; **içe aktarılan dışında değişen tanım adı 0**. `function_index.json`: `c_adi` dışında değişen kayıt 0.

## Hüküm 4 — `import_thunks/` birimleri (sayım ve öneri)

- mac/tmux: 233 taslak birimi (Ghidra `is_thunk`); 219 içe aktarım adının 219'u yalnız taslakta tanımlı (taslak dışında tanım 0); 3'ü `$DARWIN_EXTSN` ekli içe aktarım; kalanlar program içi atlama (`thunk_FUN_…`). Dönüşümden sonra 216 adın taslak tanımı C adıyla (`void free(void *p) { (*(code *)PTR__free_…)(p); }`); 3 çakışmalı ad ve `$` ekli 3 ad Ghidra adıyla kaldı.
- **Taslak adları neden düzeltildi:** K4 / bağlama önsözü bildirimi tanımın adıyla anahtarlıyor (`bildirim.evren_kur`: Ghidra imzası bilinen taslaktan bildirim). Taslak `_free` kalsaydı, çağrı `free(` bildirimsiz kalır, birim K4'te düşerdi; başlık (`import_thunks.h`) da çağrıyla tutarsız olurdu.
- **Gölgeleme:** bugün iki kolda da `ithali_golgeleyen_tanim` 0 (taslak birimleri çok işlevli; K4'te geçmiyor, bağlama kümesinde yok). Ama artık taslak derlenirse `_free` simgesini TANIMLAR ve kitaplığın `free`'sini gölgeler (önce `__free` tanımlıyordu: kitaplıkla çakışmıyor ama programın `_free(` çağrılarını kendine bağlıyordu; iki durumda da taslak gövdesi `PTR__free_…` üstünden boş bir yuvaya atlar). Proje dosyaları (`Makefile`, `CMakeLists.txt`, `compile_commands.json`) `src/import_thunks/`'u bugün derleme listesine alıyor.
- **Öneri (karar ayrı; bu pakette yapılmadı):** (1) `src/import_thunks/` derleme ve bağlama kümesinden çıkarılsın (üç derleme dosyası üreticisinde dizin dışlanır; birimler belge / bildirim kaynağı olarak kalır); (2) önsöz, içe aktarılan işlevin bildirimini taslağın gövdeli tanımından değil imza tablosundan ya da Ghidra imzasından yazsın, taslak "bağlama dışı" işaretlensin (GK-H0 öneri 3); (3) H4'teki imza farkı (taslak `void f(void)` ↔ tablo) o zaman tanım çelişkisi sayılmaz.

## Hüküm 6 — ELF'teki `_` + içe aktarılan ad (sayım ve öneri; yazılmadı)

- Sayım (bütün birimler; ayrı ad / geçiş): cat 6 / 105, sort 8 / 264, tree 4 / 100, sqlite3 6 / 388, htop 10 / 809, tmux 7 / 1 592, zstd 4 / 5 346. GK-H0'ın derlenen birimlerdeki 7 adı (vi diğer) bunların içinde. ELF'te içe aktarım tablosunda `_` önekli ad 0: önek Ghidra'nın örtüşme öneki, simgenin parçası değil.
- Bugün önsöz (GK-VT2 `_veri_adi_mi` örtüşme dalı) bu adı `_X` adıyla VERİ olarak bildiriyor: derlenir, ama nesne `_X` simgesine başvurur; kitaplıkta `X` var: bağlanmaz.
- **Öneri:** aynı kurucu noktasında ikinci, ayrı bir dal: biçim ELF, `X` içe aktarım tablosunda (`U`), `_X` tabloda YOK ve projede tanımlı değil, `_X` yalnız veri başvurusu (çağrı değil) → `_X` → `X`; çakışma kuralları ve sabit nokta aynı; dizine `c_adi`. Bu, ELF'te bayt eşitliği bilerek bozar: ayrı ön kayıt (ELF 7 program önce → sonra, vi diğer 7 → 0) ister. Alternatif (önsöz tarafı): `_veri_adi_mi`'nin örtüşme dalı bildirimi `extern T X;` + kodda `#define _X X` biçiminde yazsın; ürün metni değişmez ama önsöz ad eşlemesi taşır (GK-VT2'nin alanı).

## Öntanımda değişen ürün davranışı (tam liste)

1. **Mach-O çıktısı:** içe aktarım tablosundaki (`static/symbols.json`, `U`) `_X` adları bütün `.c` birimlerinde (çağrı, başvuru, taslak tanımı) `X` (`imza_tablosu.c_adi`) diye yazılır; çakışan ad (anahtar sözcük, `types.h`'ta geçen ad, Ghidra'nın taslak olmayan işlev adı, kodda dönüşmeyen ad; sabit nokta) Ghidra adıyla kalır. Yorum, dizgi, önişlemci satırı, `// Function:` başlığı, üye adı ve etiket değişmez; satır sayısı değişmez.
2. Alt sistem başlıkları (bildirimler tanımdan kopya): taslakların bildirimi C adıyla (`include/import_thunks.h`).
3. `function_index.json`: dönüşen taslak kaydına `c_adi` alanı (`birim` Ghidra adıyla kalır); `sayim.macho_ice_aktarim_adi` = {`c_adiyla_yazilan`, `cakisan`, `cakisma_nedeni`}. Yalnız plan boş değilken (Mach-O + tablo + kodda geçen ad) yazılır.
4. Kurucu günlüğüne bir INFO satırı (dönüşen / çakışan sayısı).
5. ELF, PE, bilinmeyen biçim ya da `symbols.json` yokken: değişiklik yok (S8'in 7 ELF programında bütün proje ağacı bayt eşit).
6. `types.h` aynı metin; yalnız kurulma sırası öne alındı (bir kez kuruluyor).
7. Değişmeyen: `naming_map.json`, köken kayıtları, `README.md`, derleme dosyaları, dosya adları ve yerleşim (birim anahtarı Ghidra adı).

**Bu değişikliğe uyum isteyen tüketiciler** (ölçüm araçları; "Dokunma" listesinde): `urun_onsoz_olc.py` K3 / K4 kolları ve `imza_tablosu.Arayici` (yama bırakıldı; yamasız K4 mac/tmux'ta 13 dosya düşürür); `veri_bildirimi_olc.py` (`Arayici` çağrısı; aynı yama gerekir, bırakılmadı: bildirilir). `k1_olc.py` / `k2_aday_olc.py` / `baglama_yokla.py` değişmeden çalışıyor (içe aktarılan ad artık İ-3 ham yuvadan çözülüyor).

## Kalem 7 — mutasyon (M8; 11:03–11:11, yük altında)

- `scripts/measurement/mutation_specs_gk_mo1.json`: **14 / 14 öldü** (tablo koşulu, `U` türü, biçim koşulu, ayrılmış ad, Ghidra işlev adı, kodda ad, sabit nokta, `c_adi` tek tanım, yorum / dizgi koruması, üye koruması, etiket koruması, dizindeki `c_adi`, kurucunun planı uygulaması, `types.h` adlarının ayrılmışlığı). `git diff` temiz.
- `c_project_builder.py`'ye bakan **eski** tanımlar (yalnız o dosyanın mutantları, `--id` ile): `ca_b` 10, `ca_c` 15, `gk_b` 8, `gk_tk2` 4, `p18` 9, `project_builder` 39, `yerlesim` 49 → **134 / 134 öldü** (`ozet/eski_mutasyon.log`). Bayatlayan `find` metni 0 (taramayla da denetlendi: hepsi dosyada tekil).
- Not: K2 küçük sınamasının önce kolu (11:06:25) eski mutasyon koşusu sürerken başladı. K2 yolu kurucuyu yalnız içe aktarıyor (`bildirim` → `definition_signatures`), çağırmıyor (hazır proje ağacını ve K1'in önsöz dosyalarını okuyor); sonuca etkisi yok. 100 çiftlik ölçüm mutasyon bittikten sonra.

## Kalem 6b — K2 (mac grubu; Ghidra kuyruğundan)

`macho_onek_olc.py k2` = `k2_aday_olc`'un `Cikti` / `orneklem` / K2 profiliyle derleme / `oykun.urun_cifti` yolu, değiştirilmeden; yalnız kökler bu koşuya yönlendirildi (S8 → önce / sonra yeniden oynatma kökü, A kümesi → `k1_<kol>`, aday nesneleri → `GKMO1/k2/aday_<kol>`; `GKD/`'ye yazılmadı). Örneklem önce kolunun K1 `geçmedi` havuzundan (tohum 20261130); sonra kolu AYNI (dosya, işlev, adres) çiftleriyle. GK-E3 kuralları açık (öntanım). Özgün ikili ve aday nesneler yalnız okundu; işlevler P-code yorumlayıcısında yürüdü (A-46); K2 damga yazmadı (A-47). Kuyruk: `ghidra_kuyruk.sh GKMO1 k2…`.

- **A-42 küçük sınama (5 çift; önce 11:06, sonra 11:14; kuyrukta 8 dk bekleme):** önce `fark_yok` 4 / `hükümsüz` 1 ("yerleştirme: içe aktarılan ad eşlenemedi") → sonra `fark_yok` 5; geçiş `hükümsüz → fark_yok` 1; **yeni `fark_var` 0**. Çözüm yolları: önce ad haritası 2, sonra **içe aktarılan ad 4** (ham eşitlik; aday artık özgünün simgesine başvuruyor). Beklenti tuttu → 100 çifte geçildi (11:15'te kuyruğa girdi).

## Kalem 8 — tam takım (11:11:30–11:23:38; yük altında: `uptime` 10,63 / 14,36 / 13,58 → 10,71 / 13,33 / 13,42)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider -rs` (worktree kökünden, HEAD `83f09243`; çalışma verisi bağları geçici symlink, sonra kaldırıldı, commit'lenmedi): **12 529 geçti / 60 atlandı / 0 kaldı** (152 seçilmedi), 726,5 sn. Beklenen: ana oturumun `dfce9f57` koşusu 12 457 / 60 / 0 (`dogrulama/tam_takim_dfce9f57.txt`) + KR-1'in 41 testi (`dfce9f57`'den sonra girdi) + bu paketin 31 testi = 12 529: **aynı.** Ağa çıkan `test_source_matcher_core…highlight_js` bu koşuda geçti. Günlük `ozet/tam_takim.log`.

**K2 100 çift:** 11:15:04'ten beri kuyrukta bekliyor (iki yuva KR2 `libcrypto` ve GKE4A `paketA` uzun koşularında; 11:25'te 10 dakikayı geçti). Bekleniyor; bekletme dosyası konmadı.

**K2 100 çift (önce 11:27:38–11:28:17, sonra 11:33:21–11:34:04; kuyrukta 12 + 5 dk bekleme; yük 5,73 → 4,99, yük altında):** 100 / 100 birim derlendi (iki kolda).

| mac (100 çift, aynı çiftler) | önce | sonra |
|---|---|---|
| `fark_yok` | 71 | 72 |
| `fark_yok:iki_taraf_tuzak` | 4 | 4 |
| `fark_var` | 6 | 6 |
| `fark_var_arayuz` | 9 | **10** |
| `hükümsüz` | 10 (içe aktarılan ad eşlenemedi 3, adım bütçesi 3, SIMD 3, değişmez veri kopyası 1) | 8 (adım bütçesi 4, SIMD 3, değişmez veri kopyası 1) |
| başvuru çözüm yolu | adres taşıyan ad 68, ad haritası 51, değişmez veri 8 | adres taşıyan ad 68, **içe aktarılan ad 43**, ad haritası 12, değişmez veri 8 |

- Değişen çift 2 (98 çiftin hükmü birebir aynı): ikisi de önce `hükümsüz: yerleştirme: içe aktarılan ad eşlenemedi` (aday `__X` simgesine bağlıydı). Biri → `fark_yok`, öbürü → **`fark_var_arayuz`** (yeni; "kanal b", ayrıntı `_bzero:d1`). Saf `fark_var` 6 → 6 (aynı çiftler).
- **DUR ve inceleme (yeni `fark_var_arayuz`):** işlev `FUN_100082bc8` (`src/subsystem_group_0/`; K1 `geçmedi`). Özgün 32 baytı `ldp q0, q1, [x1]` / `stp q0, q1, [x0]` ile kopyalayıp `bl _bzero` çağırıyor: çağrı anında `d1` (q1'in alt yarısı) kopyalanan veriyi taşıyor; aday (`-O1 -fno-builtin`) kopyayı başka yazmaçla yapıyor. `bzero` GK-KT imza tablosunda YOK (`TABLO.get("bzero")` None; GK-KT'nin "Mach-O'da ISO C / POSIX temel işlevleri tablo dışı" kalemi): K2 A-47 gereği çağrılan imzası bilinmeyince **tam yazmaç karşılaştırması** yapıyor ve `d1`'i fark sayıyor. `bzero(void *, size_t)` `d1`'i okumaz: bu gözlenebilir bir davranış farkı DEĞİL, K2'nin imzasız içe aktarım için ihtiyatlı arayüz modelinin sonucu. Dönüşümün payı: çift önce ad eşlenemediği için hiç sınanmıyordu; şimdi sınanıyor ve modelin ihtiyatlı yönünde (aday reddedilir, yanlış kabul değil) hüküm veriyor. Yanlış ad yazımından gelen bir fark değil. Öneri: `bzero` / `memcpy` / `memset` / `strlen` … Mach-O için tabloya (GK-KT sonraki dilim i); o zaman `_bzero` çağrısında yalnız `x0`, `x1` karşılaştırılır. Ürün koduna dokunulmadı.
- K2 damga yazmadı (A-47); özgün ikili ve aday nesneler yalnız okundu, işlevler P-code yorumlayıcısında yürüdü (A-46).

## Ön kaydın hükmü (M1–M8)

| | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| M1 | Mach-O öneki mac/tmux 51 → ≤ 3 | 51 → **0** (R ve Y); çakışan 3 ad derlenen birimlerde yok | **tuttu** |
| M2 | çekirdek 322 → 385–411 | önce kolu 325 (tabandan sonraki `code` değişikliği); sonra **417** (Y) / 416 (R) = GK-H0'ın aynı kökteki üst sınırı 417 | **tutmadı** (aralığın üstünde; aralık 322 tabanına göre yazılmıştı, önce kolunun üst sınırı 417 ölçümden sonra görüldü) |
| M3 | K4 ≥ 609, düşen 0 (tüketici yamasıyla); yamasız araçta TAHMİN 5–120 düşer | (Y) 616 → **616**, düşen 0, yeni 0; (R) 616 → 603, düşen **13** (hepsi bildirimsiz çağrı) | **tuttu** (iki kol da) |
| M4 | K1 `geçti` ≥ 253, geriye giden 0; İ-3 ham yol > 0 | önce 259 → sonra **261**; geriye giden **0**; İ-3 ham yuva 4 `farklı` → **214 `eş`** | **tuttu** |
| M5 | K2 mac 100 çift: yeni `fark_var` 0 | saf `fark_var` 6 → 6 (yeni 0); **yeni `fark_var_arayuz` 1** (önce `hükümsüz`; imzasız `_bzero` çağrısında `d1`) | **tutmadı** (harfiyen; yeni arayüz farkı 1). İnceleme yukarıda: K2 modelinin ihtiyatlı yönü, ad yazımından değil |
| M6 | ELF 7 / 7 bayt eşit | **7 / 7** (bütün proje ağacı) | **tuttu** |
| M7 | `naming_map.json` değişen 0; değişen tanım adının hepsi içe aktarılan | `naming_map.json` kurucunun dışında (değişmez; ürün koşusuyla ölçülmedi); tanım adı giden 216 / 216 içe aktarılan, gelen 216 / 216 C adı; öbür kayıt 0; dizinde `c_adi` dışında değişen 0 | **tuttu** |
| M8 | mutant ≥ 8, hepsi ölür; eski tanımlar ölür | **14 / 14**; eski 134 / 134 | **tuttu** |

## Kapanış

- Commit'ler (dal `worktree-agent-a17ec10f1c77b602c`): `48050f44` ön kayıt; `ae5db4b2` kural + 30 test + ölçüm betiği; `5ec22c6f` ELF / bağlama ölçümü + iki tüketici yaması; `e21bc3e5` K1, ad hattı, mutasyon tanımı, sabit nokta testi; `83f09243` hüküm 4 / 6, davranış listesi, mutasyon; `2851479f` K2 küçük sınama; `465d31fe` tam takım; bu commit K2 ve kapanış.
- Yamalar (uygulanmadı; `git apply --check` temiz): `docs/arge/2026-11-23_dalga1/yamalar/GKMO1__imza_tablosu.py.patch`, `GKMO1__urun_onsoz_olc.py.patch`. Main'e alınırken ikisi birlikte uygulanmalı; uygulanmadan ürün değişikliği main'e girerse K4 / K3 ölçümü mac/tmux'ta 13 dosya düşük gösterir.
- Ürün koşusu yapılmadı (Ghidra'lı `analyze` yok): "sonra" çıktısı kurucunun yeniden oynatması; sabit ürün ağacı (`urun-<hash>`) açılmadı. Ghidra kuyruğuna yalnız K2 öykünmesi için girildi (4 koşu).
- Bilinen sınırlar: (1) `veri_bildirimi_olc.py` (GK-VT2) ve KR-1'in `kripto_tanima_olc.py`'si Mach-O adlarını `_` önekli varsayıyor olabilir: C adıyla yazılan çıktıda **ölçülmedi**; (2) Mach-O hedef setinde (Ollama vb.) etki **ölçülmedi**; (3) `naming_map.json` yalnız yapım gereğiyle (kurucu yazmıyor) değişmez sayıldı.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKMO1/`: ara ürünler silindi (11:35): yeniden oynatma ağaçları `once/` 66 MB + `sonra/` 66 MB, bağlama koşuları 4 × ≈ 19 MB (75 MB), K1 koşuları 2 × 22 MB, K2 nesneleri 1,0 MB, ölçüm kopyası `yamali/` 24 MB, taban kodu `taban_kod/` 11 MB, boş `_oynat/`; toplam ≈ 285 MB. Ad düzeyindeki ayrıntı (`ozet/ayrinti_*.json`, 88 KB) da silindi. Kalan yalnız `ozet/` (332 KB): sayım, kıyas, bağlama / K1 / K2 özetleri, mutasyon ve tam takım günlükleri, yeniden üretme betikleri (`oynat_hepsi.sh`, `yama_uret.py`, `yama_yaz.sh`, `k2_kos.sh`, `eski_mutasyon.sh`, `baglama_kiyas.py`, `k2_kiyas.py`, `m7_olc.py`, …). Girdi kökü `ANA/s8_taban_82595172` değişmedi (yeniden oynatma köklerindeki `ws` bağları yalnız bağ olarak silindi).
- Worktree'deki geçici veri bağları (8) tam takımdan sonra kaldırıldı; `git status` temiz. Arka planda bu paketin süreci yok (`pgrep -P` boş; makinede görünen `mutation_specs_kr2` ve `dogrulama-d1` süreçleri başka paketlerin).

## PAKET BİTTİ
