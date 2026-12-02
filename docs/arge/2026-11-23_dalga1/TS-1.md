# TS-1 — dış koşu köküne bağlı testlerin örneklerini kalıcı yere taşı (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/TS1.md`. Ajan: Opus (developer). Taban: main `f435c234` (ürün kodu ve testler `30af2fac`'taki gibi; tam takım 12 126 geçti / 55 atlandı / 0 kaldı, ORTAK_D1 §11). Sert son 10:45.

- Kalıcı örnek kökü: `~/karadul_olcum/test_ornekleri/` (ortam değişkeni `KARADUL_TEST_ORNEKLERI` ile değiştirilir; tek tanım `tests/_dis_ornek.py`).
- Geçici kök: `~/karadul_olcum/runs/dalga1-2026-11-23/TS1/` (`ozet/` dışı paket bitişte silinir).
- 08:52: worktree `f435c234`'e ileri sarıldı; `karadul.__file__` worktree'yi gösteriyor. Yük 15,2 / 14 çekirdek.
- 08:56: P02b için coreutils `timeout`'un Ghidra koşusu kuyruğa girdi (`TS1 p02b:debian/coreutils/timeout`, sabit ağaç `urun-82595172`; betik `TS1/ozet/kos_p02b_timeout.sh`; TAHMİN bitiş 09:05).

## Kalemler

### 0. Tek kök tanımı — `tests/_dis_ornek.py` (yeni)

- `kok()` = `KARADUL_TEST_ORNEKLERI` varsa o, yoksa `~/karadul_olcum/test_ornekleri`; `ornek(*parçalar)`; `yok_iletisi(ne, yol)` atlama iletisini kurar ("… yok: <yol> (kurmak için: bash scripts/measurement/test_ornekleri_kur.sh; kök KARADUL_TEST_ORNEKLERI ile değişir)"). Kabuk betikleri kökü `python -m tests._dis_ornek <parçalar>` ile buradan okur: varsayılan yol depoda tek yerde yazılı.
- Var olan bir test yardımcı modülü yoktu (`tests/` altında `_*.py` yok; `tests/__init__.py` boş, testler `from tests.… import` kullanabiliyor).

### 1. P02 pozitif seti (2 test) — yeniden koşuyor

- `uret.sh`: yalnız çıktı yolu (+ başlık yorumu) değişti: `CIKTI` artık `python -m tests._dis_ornek p02 pozitif` = `~/karadul_olcum/test_ornekleri/p02/pozitif`. sha256 günlüğü betiğin eski düzeniyle `$CIKTI/../pozitif_sha256.txt` = `test_ornekleri/p02/pozitif_sha256.txt`.
- Üretim (09:01, yük 19,7): `bash scripts/measurement/test_ornekleri_kur.sh p02` (betik `uret.sh`'yi `PATH=/usr/bin:/bin:$PATH` ile çağırır: PATH'te önce gelen `/opt/anaconda3/bin/lipo` yerine Apple `lipo`). Araçlar: Apple clang 21.0.0 (clang-2100.4.1.1), `/opt/homebrew/bin/upx` 5.3.1 (P02'nin 18 Kasım'daki UPX sürümü kayıtlı değil; 1 Aralık 22:27'de kurulmuş bir sürüm), `/opt/anaconda3/bin/python` (sentetik PE). **Hiçbir ikili çalıştırılmadı**; UPX yalnız masum özgünlerin kopyalarını paketledi.
- 11 / 11 dosya üretildi (eksik araç / özgün yok; `pnpm` altındaki `fastlist-0.3.0-x64.exe` duruyor). sha256'lar `test_ornekleri/p02/pozitif_sha256.txt` ve `p02/kaynak.json`'da:

| dosya | boyut (B) | kaynak | sha256 |
|---|---|---|---|
| `ad_macos_x86_64` / `ad_macos_arm64` / `ad_macos_evrensel` | 8 784 / 33 840 / 50 224 | `antidebug_macos.c` (clang, lipo) | `2ba079a2…` / `eb19e11e…` / `9c431264…` |
| `ad_linux_x86_64.o` / `ad_linux_aarch64.o` | 1 952 / 2 040 | `antidebug_linux.c` (clang `-c`) | `4bcec8f5…` / `04331511…` |
| `ad_pe_x64.exe` / `ad_pe_x86.exe` | 1 536 / 1 536 | `pe_sentetik.py` | `26d13e55…` / `83a180d1…` |
| `upx_w32.exe` | 57 344 | pip distlib `w32.exe` kopyası, UPX | `97d480e5…` |
| `upx_fastlist_x64.exe` | 131 072 | pnpm `fastlist-0.3.0-x64.exe` kopyası, UPX | `32fc8d64…` |
| `upx_t64_arm.exe` | 93 184 | pip distlib `t64-arm.exe` kopyası, UPX | `393bf7b4…` |
| `upx_pwd_aarch64` | 22 104 | `n1_debian13` coreutils `pwd` kopyası, UPX | `17b09891…` |

- Testler: `test_p02_anti_debug_mimari.py` + `test_p02_packer_giris.py` 54 / 54 geçti; `test_gercek_pozitif_evrensel_macos` ve `TestKatmanSayaci::test_farkli_katmanlar_sayilir` **geçti** (UPX 5.3.1 çıktısında da üç katman, güven ≥ 0,95). Kök yokken (`KARADUL_TEST_ORNEKLERI=/nonexistent_ts1`) ikisi de yeni iletiyle atlanıyor, 52 geçti. Testlerde yalnız yol (`ornek(…)`) ve atlama iletisi (`yok_iletisi(…)`) değişti; iddialar aynen.

### 2. P02b çağrı yeri (2 test) — yeniden koşuyor

- Girdiler: ikililer `~/karadul_olcum/n1_debian13/` altında duruyor (test onları oradan okur; sha256 timeout `bd653cdd…`, tmux `0ad19f45…`). Testin Ghidra çıktısından okuduğu: `static/ghidra_output/call_graph.json` + detektörün metnini istediği decompile dosyaları.
- **timeout:** bugünkü ürünle Ghidra kuyruğundan koşuldu (`TS1 p02b:debian/coreutils/timeout`, sabit ağaç `urun-82595172` = main `82595172`, Karadul 1.24.1; 08:56:47 → 08:57:43, 56 sn, çıkış 0; yük 18,3 → 18,4, yük altında). Komut `TS1/ozet/kos_p02b_timeout.sh` (ORTAK_D0 §6'daki S8 komutunun tek ikilisi).
- **tmux:** Ghidra koşusu gerekmedi: bugünkü S8 tabanı (`ANA/s8_taban_82595172/debian/tmux/tmux`, aynı ürün ağacı) aynı ikilinin (sha256 eşit: `0ad19f45…`) çıktısını taşıyor; oradan salt okunarak klonlandı.
- Okuma kümesi kurulurken ölçüldü (`GhidraCallSites.function_text` sarılarak, testin yaptığı tarama): timeout `FUN_001029a0`, tmux `FUN_001b5820`. Kalıcı köke yalnız `call_graph.json` + bu iki decompile dosyası girdi (urun_kos düzeninde, böylece testin `_gd` yardımcısı değişmedi). sha256: timeout `call_graph.json` `c2d59617…`, `FUN_001029a0.c` `8c623578…`; tmux `call_graph.json` `9c933396…`, `FUN_001b5820.c` `f99ba115…` (tamamı `p02b/kaynak.json`'da). Boyut 3,2 MB (tmux çizgesi 3,0 MB).
- **Beklenen değerler bugünkü üründe tuttu** (testi değiştirmeden): timeout `prctl_set_dumpable` güven 0,30, kanıtta `FUN_001029a0` (`prctl(4,0)`), çağrı yeri katmanı `calisti`; tmux'ta `prctl*` bulgusu yok. `tests/test_p02b_cagri_yeri.py` 17 / 17 geçti; kök yokken iki test yeni iletiyle atlanıyor.
- Risk (yazılı): kalıcı köke decompile dizininin tamamı değil okuma kümesi girdi. Detektör ileride başka bir işlevin metnini isterse o metin bulunmaz; kurma betiği okuma kümesini her kurulumda yeniden ölçer, ama eski kök bayatlar. Çare: `bash scripts/measurement/test_ornekleri_kur.sh p02b` (kaynak koşu yoksa `P02B_GHIDRA=1`).

### 3. Sağlamlık denetimi, gerçek koşu (1 test) — yeniden koşuyor

- **Kök vardı; 18 Kasım akşamı silindi:** `runs/genel-tarama-2026-11-18` (HEAD 1.23.1'in 14 ikili çıktısı, 2,0 GB) genel taramada üretildi; test `ddf8b190`'da (2026-11-18 10:04, P00 İş 3) yazıldı; kök aynı akşam Berke'nin onayıyla silindi (`docs/arge/2026-11-18_onarim/DURUM.md` K-9; `~/.claude-mem/archive/registry.md` 2026-11-18 akşam). **Test 18 Kasım akşamından beri atlanıyor** (en çok birkaç saat koştu). Eski tam takım çıktıları: atlama nedenini yazan (`-rs`) ilk günlük `ANA/dogrulama/tam_takim_e33c0a02_rs.txt` (28 Kasım 12:46) "HEAD koşusu yok" diyor; 20 Kasım'ın tam takım günlükleri `-q` olduğu için atlama nedenini yazmıyor (DURUM 28 Kasım: "Kalan 11 atlama: … HEAD koşusu yok 1"). Yani 30 Kasım silmesiyle ilgisi yok; sekizin içinde en eski atlama bu.
- Bugünkü S8 tabanı (`ANA/s8_taban_82595172/debian/tree/tree`, main `82595172`; urun_kos düzeni: `ws/`, `out/`, `kosu.log`, `BITTI`) testin iddiasını karşılıyor: denetim kusurları `fonksiyon_anahtari_ghidrada_yok` 2, `eski_fonksiyon_adi_yorumda_kalan` 3, `out_proje_agacindan_farkli` 1; testin yasakladığı beş kalemin (`bitmedi`, `log_yok`, `out_harita_ws_haritadan_farkli`, `readme_yapi_uyusmuyor`, `denetci_hatasi`) hiçbiri yok; `log_*` sayıları eşit.
- Okuma kümesi kurulurken ölçüldü (`sys.addaudithook`: açılan dosyalar + listelenen dizinler; `TS1/ozet/saglamlik_iz.py`): denetim 1 561 dosya açıyor, 76 dizin listeliyor. Kalıcı köke açılan dosyalar + listelenen dizinlerin dosyaları + kökün `kosu_kunyesi.json`'ı klonlandı (`cp -c`): 3 126 / 3 128 dosya, 29 MB (`saglamlik/kaynak.json`). Kopyada denetim kaynaktakiyle aynı kusur sözlüğünü ve aynı 1 561 açılışı veriyor.
- `tests/test_saglamlik_denetle.py` 13 / 13 geçti (`test_gercek_kosu_tree` geçti); kök yokken yeni iletiyle atlanıyor. Yalnız yol ve atlama iletisi değişti. Not: testin kaynağı 1.23.1'in "HEAD koşusu"ndan bugünkü ürünün (1.24.1) S8 koşusuna geçti; iddia (beş kusur yok + günlük sayıları eşit) aynen.

### 4. P20 Fiddle (1 test) — yeniden koşuyor (gönderim metninden sapma; gerekçe aşağıda)

- **Kaynak (P20 / P19 belgeleri + `dogrulama_native/MANIFEST.json`):** Electron Fiddle 0.39.0, darwin-arm64; URL `https://github.com/electron/fiddle/releases/download/v0.39.0/Electron.Fiddle-darwin-arm64-0.39.0.zip`; yerel kopya `~/karadul_olcum/dogrulama_native/electron/Electron.Fiddle-darwin-arm64-0.39.0/Electron.Fiddle-darwin-arm64-0.39.0.zip` (117 759 874 B, 18 Kasım 09:32); sha256 `98206b1b49729c0bb011c3302f06bc84c1b79bd8805c908f43a8dc196eaf7fda` = manifestteki değer. P20 örneği (`onarim-2026-11-18/P20/ornek/fiddle_app/`) bu zip'in `app.asar`'ı P19'un Python açıcısıyla (`extract_asar`) açılarak kurulmuştu (P20.md satır 21; P19.md satır 71).
- **Sapma:** gönderim metni "ağa çıkma, indirme … test atlanır kalır" diyor; bu, örneğin yeniden indirilmesi gerektiği varsayımına dayanıyor. Zip yerelde ve bozulmamış durduğu için **indirme gerekmedi**: kurma betiği zip'i sha256 denetimiyle kendi boş geçici dizininde açtı (`unzip`, yalnız `app.asar` + `app.asar.unpacked/`), `app.asar`'ı ürünün `extract_asar`'ıyla açtı (durum `calisti`, 104 dosya, 2 unpacked: P19'un 104 / 104'üyle aynı) ve yalnız testin okuduğu `.webpack/main/index.js`'i (2,8 MB, sha256 `a527905e…`) kalıcı köke koydu; geçici dizin silindi. Ağ yok, indirme yok, hiçbir şey çalıştırılmadı (node yalnız bizim `smart-webpack-unpack.mjs` / `p20b_webpack_say.mjs` betiklerimizi Fiddle'ın JS'i VERİ olarak üstünde koşuyor; test eskiden de böyleydi). Ana oturum bunu istemezse: `rm -rf ~/karadul_olcum/test_ornekleri/p20` ve test eski iletisiyle değil yeni iletiyle atlanır.
- Test: `tests/test_p20b_webpack_harita.py` 8 / 8 geçti; `test_real_fiddle_main_matches_independent_count` **geçti** (bağımsız sayım 915 = çıkarılan 915, ayrışan 915, uydurma 0; 3,2 sn; yük 13,3). Worktree'de `scripts/node_modules` yoktu: geçici bağ kuruldu (ana ağaçtaki aynı ada; commit'lenmedi, paket bitişte kaldırılır). Kök yokken test yeni iletiyle atlanıyor. Yalnız yol ve atlama iletisi değişti.

### 5. GK derlenebilirlik (2 kol) — atlanır kaldı (neden testin iletisinde)

- `GK0/ozet/` altında `dosyalar.jsonl` kopyası **yok** (yalnız özet JSON / MD'ler, havuz sayıları, yoklama JSON'ları: dosya düzeyi kayıt değil). Hüküm gereği test atlanır bıraktı. Yeni ileti: "GK-0'nun 24 Kasım dosya kayıtları silindi (30 Kasım; GK0/ozet'te kopyası yok); aynı clang ile yeniden üretmek kendisiyle karşılaştırma olur (TS-1): <yol>".
- Yollar kalıcı köke taşındı (eski `runs/…` yolu testten kalktı): girdi `gk0/cat_src` (S8 tabanı `534e252b`'nin `debian/coreutils/cat/out/src`'sinin klonu, 109 C dosyası; 924 KB), referans `gk0/{onsoz,urun_s8}/debian__cat/dosyalar.jsonl` (kurulmaz: kayıt yok).
- **Ana oturum için bulgu (karar onun):** GK-A'nın K0 küçük sınaması (28 Kasım 12:45; `GK-A.md` "K0") GK-0'nun **betiğiyle** (`scripts/arge/gerikurma/derlenebilirlik.py`, ölçülen araçtan ayrı bir uygulama) cat'i yeniden ölçmüş ve bu kayıtların 24 Kasım kayıtlarıyla **109 / 109 dosyada bütün sayım alanlarında aynı** olduğunu yazmış: `runs/dalga1-2026-11-23/GKA/k0/eski_{onsoz,urun}/debian__cat/dosyalar.jsonl` (hâlâ duruyor; GK-A.md bunları "ara ürün, silinebilir" sayıyor). Bunlar ölçülen aracın kendi çıktısı değil; ama 24 Kasım kaydı da değil. Kurma betiği onları testin okumadığı bir yere klonladı (`gk0/aday_gka_k0/{onsoz,urun}/debian__cat/`), silinmesinler diye. Sınama (testi değiştirmeden, `KARADUL_TEST_ORNEKLERI` geçici bir köke çevrilip aday testin okuduğu yere konunca): **iki kol da geçti** (109 / 109, 13 alanda fark 0; `TS1/ozet/gk_aday_denetle.py` ile ayrıca aynı sonuç). Adayı kabul etmek tek komut: `cp -c` ile `gk0/aday_gka_k0/onsoz/…` → `gk0/onsoz/…`, `…/urun/…` → `gk0/urun_s8/…`.
- **Bu yüzden adayı kendim bağlamadım (iki neden):** (1) gönderim metninin hükmü açık ("GK0/ozet'te yoksa atlanır bırak"); (2) GK-TK bugün GK-0 önsözündeki `code` satırını `gk_derlenebilirlik.py`'de değiştiriyor: o main'e girince önsöz kolunun 24 / 28 Kasım kayıtlarıyla eşitliği `code` kullanan dosyalarda bozulabilir. Testi şimdi canlandırmak, GK-TK birleşince açıklaması başka pakette olan bir kırmızı üretebilirdi. Referansın ne olacağı (eski kayıt mı, GK-TK sonrası yeni taban mı) ana oturumun kararı.
- `tests/test_gk_derlenebilirlik.py`: 41 geçti / 2 atlandı (iki kol, yeni iletiyle). Dosyada yalnız örnek yolu (+ `ornek` içe aktarımı) ve atlama iletisi satırları değişti.

### 6. OL2 girdisi — yalnız kayıt (`OL2.md`'ye dokunulmadı)

- Silinen girdi: `~/karadul_olcum/runs/gosteri-2026-11-19/ollama/girdi/Ollama` (Ollama 0.40.3, evrensel Mach-O x86_64 + arm64, 54 300 560 B; `olcek/PLAN.md` T25, `HAT_USTVERI.md` satır 30; 19 Kasım gösterisi: "Ollama.app 0.40.3 ana ikilisi", günlük `~/.claude-mem/archive/daily/2026-11-19.md`).
- **Kaynağı: bu makinede kurulu uygulamanın ana ikilisi** `/Applications/Ollama.app/Contents/MacOS/Ollama` (19 Ekim 19:03; `CFBundleShortVersionString` 0.40.3; 54 300 560 B, boyut T25 kaydıyla aynı; sha256 `233793c7cab5afa483834906c06abfd2c5b13366f93be3686e8595ad1a814448`). Doğrulama: uygulamanın arm64 dilimi (`/usr/bin/lipo -thin arm64`, geçici dosya, sonra silindi; hiçbir şey çalıştırılmadı) sha256 `7d5b1e847e1b1e9310eb2a82287fd182f325597d027b5aaf7d11287f8b13ddda`, 26 627 984 B = ana oturumun üç Ollama koşusunun (`ANA/ollama_kabul`, `ollama_ba_kapali`, `ollama_ustveri`) `raw/Ollama` dosyası (üçü de bu karma; `target_info.json`'larındaki `path` silinen girdi yolu).
- Yeniden kurma (ana oturumun işi): `cp -c /Applications/Ollama.app/Contents/MacOS/Ollama <yeni girdi yolu>` (uygulama güncellenmediyse aynı sha256); uygulama güncellenirse aynı dilim `ANA/ollama_kabul/ws/workspaces/*/*/raw/Ollama`'da (yalnız arm64 dilimi) duruyor.

## Kalıcı kök: içerik ve boyut (09:10)

`~/karadul_olcum/test_ornekleri/` — 3 290 dosya, `du` 41 MB (dosyaların çoğu APFS klonu: kaynak kökler durdukça fiziksel alan paylaşılıyor; kaynaklar silinince ≈ 41 MB'a kadar kendi alanını tutar). Her bölümün `kaynak.json`'ı kaynak yolları ve kopyalanan dosyaların sha256'larını taşır. Sıfırdan kurulum: `bash scripts/measurement/test_ornekleri_kur.sh` (28 sn; iki kurulum bayt bayt aynı).

| bölüm | dosya | `du` | kaynağı | okuyan test |
|---|---|---|---|---|
| `p02/` | 13 (11 örnek + `pozitif_sha256.txt` + `kaynak.json`) | 424 KB | `uret.sh`: kendi C kaynaklarımız (clang), `pe_sentetik.py`, masum özgünlerin UPX'li kopyaları (pip distlib `w32.exe` / `t64-arm.exe`, pnpm `fastlist-0.3.0-x64.exe`, `n1_debian13` coreutils `pwd`) | `test_p02_anti_debug_mimari`, `test_p02_packer_giris` |
| `p02b/` | 5 | 3,2 MB | timeout: TS-1'in Ghidra koşusu (`urun-82595172`); tmux: `ANA/s8_taban_82595172`; yalnız `call_graph.json` + okunan decompile dosyası | `test_p02b_cagri_yeri` |
| `p20/` | 2 | 2,8 MB | `dogrulama_native/…/Electron.Fiddle-darwin-arm64-0.39.0.zip` (sha256 `98206b1b…`) → `app.asar` → `.webpack/main/index.js` | `test_p20b_webpack_harita` |
| `saglamlik/` | 3 128 | 29 MB | `ANA/s8_taban_82595172/debian/tree/tree` (denetimin açtığı / listelediği 3 126 dosya + `kosu_kunyesi.json`) | `test_saglamlik_denetle` |
| `gk0/` | 142 | 5,1 MB | `cat_src/` = `ANA/s8_taban_534e252b/debian/coreutils/cat/out/src` (109 C dosyası + başlık / derleme dosyaları); `aday_gka_k0/` = `GKA/k0/eski_{onsoz,urun}` (testin OKUMADIĞI aday referans); `sha256.txt` | `test_gk_derlenebilirlik` (atlanıyor) |

Depoya giren: yalnız betikler (`tests/_dis_ornek.py`, `scripts/measurement/test_ornekleri_kur.sh`, `uret.sh`'nin yolu) ve bu belge. Üçüncü taraf ikili, Ghidra çıktısı, çıkarılmış paket, ölçüm kaydı depoya girmedi.

## Sonuç: sekiz testin önce → sonra durumu

| Test | Önce (taban `30af2fac`, 12 126 / 55 / 0) | Sonra |
|---|---|---|
| `test_p02_anti_debug_mimari.py::test_gercek_pozitif_evrensel_macos` | atlandı ("P02 pozitif seti üretilmemiş") | **geçti** |
| `test_p02_packer_giris.py::TestKatmanSayaci::test_farkli_katmanlar_sayilir` | atlandı | **geçti** |
| `test_p02b_cagri_yeri.py::TestGercekGhidraCiktisi::test_coreutils_timeout_set_dumpable_zayif` | atlandı ("urun-yeni2-f30ac9a yok") | **geçti** (bugünkü ürünün Ghidra çıktısıyla) |
| `test_p02b_cagri_yeri.py::TestGercekGhidraCiktisi::test_tmux_prctl_set_name_iddia_yok` | atlandı | **geçti** |
| `test_gk_derlenebilirlik.py::test_gercek_cat_gk0_ile_dosya_dosya_ayni[onsoz]` | atlandı ("ölçüm kökü yok") | atlandı: GK-0'nun 24 Kasım dosya kayıtları silindi, GK0/ozet'te kopyası yok; aynı clang ile yeniden üretmek kendisiyle karşılaştırma olur (aday referans kalem 5'te, karar ana oturumun) |
| `test_gk_derlenebilirlik.py::test_gercek_cat_gk0_ile_dosya_dosya_ayni[urun]` | atlandı | atlandı (aynı neden) |
| `test_p20b_webpack_harita.py::test_real_fiddle_main_matches_independent_count` | atlandı ("Fiddle örneği yok") | **geçti** (yerel zip'ten; sapma kalem 4'te) |
| `test_saglamlik_denetle.py::test_gercek_kosu_tree` | atlandı ("HEAD koşusu yok"; 18 Kasım akşamından beri) | **geçti** (bugünkü S8 tabanının tree koşusuyla) |

**6 / 8 yeniden koşuyor, 2 / 8 (GK-0 kolları) nedenli atlanıyor.** Altı test dosyası birlikte: 133 geçti / 2 atlandı / 0 kaldı.

## Tam takım (sonda bir kez)

- 09:10:11 → 09:23:12, 778 sn (yük altında: 9,21 → 12,46 / 14 çekirdek), commit `cda12df3`, worktree'de geçici veri bağlarıyla (`vendor`, `sigs`, `signatures*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`; commit'lenmedi, sonra kaldırıldı). Çıktı `TS1/ozet/tam_takim.log` (`-rs`).
- **12 132 geçti / 49 atlandı / 0 kaldı** = taban 12 126 + 6, 55 − 6. Kalan 49 atlamanın dökümü: `test_bayrak_on_paketi` 17 (tasarım gereği), `test_gk_e1_oykun` 13 + `test_gk_e2_urun_yolu` 7 (`KARADUL_OYKUN_TESTI` yok), `test_python_pipeline_hardening` 4 + `test_pyz_archive` 1 (`/private/tmp/pycdc_e2e` ikilisi yok), TypeForge 3, `test_gk_derlenebilirlik` 2 (bu paket), Faz 2 1, binaryninja 1.

## Riskler / ana oturuma notlar

1. **P20 sapması:** gönderim "atlanır kalır" diyordu; zip yerelde olduğu için indirmeden kuruldu ve test koşuyor. İstenmezse `rm -rf ~/karadul_olcum/test_ornekleri/p20`.
2. **GK-0 aday referansı** (`GKA/k0/eski_*`, kalıcı kökte `gk0/aday_gka_k0/`): bağlanırsa iki kol bugün geçiyor; GK-TK'nin önsöz `code` değişikliği main'e girdikten sonra önsöz kolu yeniden değerlendirilmeli.
3. **Okuma kümesi kopyaları** (p02b, saglamlik): ürün / denetçi ileride başka dosya okursa kök bayatlar; `test_ornekleri_kur.sh` okuma kümesini her kurulumda yeniden ölçer. p02b'nin timeout kaynağı (TS-1'in koşu kökü) silindi: yeniden kurulumda `P02B_GHIDRA=1` gerekir (tmux kaynağı `ANA/s8_taban_82595172` durdukça oradan).
4. `uret.sh` bare `lipo` çağırıyor; PATH'te önce conda `lipo` var. Dosyada yalnız çıktı yolunu değiştirme iznim vardı: kurma betiği `uret.sh`'yi `PATH=/usr/bin:/bin:$PATH` ile çağırıyor; `uret.sh`'yi doğrudan koşan bunu bilmeli.
5. UPX 5.3.1 ile üretilen pozitifler P02'nin 18 Kasım setinden (UPX sürümü kayıtsız) farklı olabilir; test iddiası (üç katman, güven ≥ 0,95) bu sürümde tutuyor.
6. Mutasyon koşulmadı: bu paket ürün kodu ve test iddiası değiştirmedi (yalnız yol ve atlama iletisi); canlanan testlerin iddiaları yazıldıkları paketlerde mutasyonla sınanmıştı.

## Ayak izi

- Kalıcı kök `~/karadul_olcum/test_ornekleri/` (yeni, silinmez): 3 290 dosya, `du` 41 MB (çoğu APFS klonu).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/TS1/`: paket bitişinde ara ürünler silindi (`p02b_timeout/` 23 MB: Ghidra çalışma alanı + önbellek; `gk_aday/` 4,2 MB; `gk_sinama_kok/` 5,1 MB; toplam ≈ 32 MB); kalan yalnız `ozet/` 408 KB (betikler, günlükler, künyeler, tam takım çıktısı).
- Geçici dizinler: P20 zip açma dizini (`test_ornekleri/p20/.acik.*`, betik içinde silindi), Ollama arm64 dilimi (`TS1/ol2_dilim/`, silindi).
- Worktree'deki geçici bağlar (yedi veri bağı + `scripts/node_modules`) kaldırıldı; `git status` temiz. Arka planda süreç yok.
- Disk: dolu 692,8 GB (09:25; başta ölçülmedi, 09:10'da 690,9 GB; fark başka ajanların da işini içerir).

## PAKET BİTTİ
