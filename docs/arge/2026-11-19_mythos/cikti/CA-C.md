# ÇA-C — `ad` düzeni bayrak arkasında (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAC.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.3; bağlayan notlar `cikti/CA-B.md` "ÇA-C için notlar", `cikti/CA-A.md` notları 6–7; bugünün koşulları `ORTAK_D1.md` §10. Sert son 2026-11-30 13:30.

## Ortam

- Dal `worktree-agent-ad44ffd6ec5f209c6`; başlangıçta HEAD `98462fd7` idi, `git merge --ff-only 9f8b49c6` ile tabana gelindi.
- `PYTHONPATH=$PWD python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si. Bütün koşular worktree kökünden `PYTHONPATH=$PWD`, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAC/`. Ghidra yok, ikili çalıştırılmadı, ağ yok, model çağrısı yok, alt ajan yok.

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 0 | Taban kolu (kod yazılmadan önce, 11:26) + çekirdeğin öngörüsü (`agac_olc.py`, 11:29) | bitti | — (koşu kökünde) |
| 1 | Ön kayıt (`on_kayit_CA_C.md`) | yazıldı | `428deacd` |
| 2 | Hüküm 8 — tek tanım | bitti; cat'te `kume` = taban | `a44ca5d6` |
| 3–4 | `kume_yolu` ayrı + bayrak okuma + `ad` yerleşimi + başlık + harita / README + düşüş | bitti | `da2f1575`, `06e0de2c` |
| 4b | Testler (`tests/test_ca_c_ad_duzeni.py`, 18) | bitti | `3cf0cc6e` |
| 4c | `config.py` yaması | bitti (`git apply --check` geçiyor; uygulanmadı) | `a68dc489` |
| 5 | Küçük sınama (cat, terminal-notifier) | bitti: tuttu | (belge commit'i) |
| 6 | Bütün girdiler (H1–H5, H-ek-1, H-ek-2) | bitti: 14 / 14 girdide hepsi tuttu | (belge commit'i) |
| 7 | Mutasyon (ÇA-C + yedi eski tanım) | bitti: ÇA-C 15 / 15; eski tanımlarda dört bayat metin düzeltildi, hepsi öldü | `8142b68b`, `8dd5f805` |
| 8 | Tam takım | bitti: 11 923 geçti / 28 atlandı / 0 kaldı | (bu commit) |

Kalem 3 ile 4 tek commit'te: ikisi de `build`'in aynı bölümünü (yazımdan önce `kume` yolları → `ad` planı → yazım) değiştiriyor; ayrı commit ancak etkileşimli parçalı stage ile olurdu (bu ortamda yok).

## Taban (kod yazılmadan önce; 11:26–11:27)

`ozet/taban_kos.sh`: `dizin_olc.py oynat --kol taban`, taban commit'in (`9f8b49c6`, ürün dosyalarında `git status` temiz) koduyla, 14 girdide (S8'in 8'i + Ollama kabul + ÇA-A'nın öbür beşi). 14 / 14 kurulum başarılı; `functions_total` = `index_functions` (cat 296, sort 625, tree 250, sqlite3 1 144, htop 1 148, debian/tmux 2 588, zstd 1 444, mac/tmux 2 821, Ollama kabul 13 688, `ollama_ba_kapali` 13 554, terminal-notifier ×2 394, Rectangle 3 091, tmux (PUV5) 2 821). `files_written` ÇA-B'nin `sonra` koluyla aynı (cat 138 … Ollama 13 254). Süre (yük altında, `uptime` 4,65 → 4,51): Ollama 15,5 sn. Çıktı `CAC/taban/`, `ozet/oynat_taban*.json`.

**Çekirdeğin öngörüsü** (`ozet/agac_kos.sh`; `agac_olc.py --dizin-yaz`, ANA çıktı ağacı + ad haritası, salt okur): 14 girdinin `ad` düzeni dizin dosyası `ozet/agac/indeks/`. Ollama kabul: dizin 290, en kalabalık `go/standart/runtime` 1 485, adı addan gelen 11 469 / 13 157, çakışma 115 / 232, kısaltma 68, en uzun yol 180, yolu değişen 10 602, kurucu adı 2 (ÇA-A tablosuyla aynı). Birleşik dosyadan çıkan (öngörülen dizinde `birlesik` ve yolu değişen kayıt) 14 girdide 0.

## Kalem 5 — küçük sınama (A-42; 11:3x)

Önce `debian/coreutils/cat`: `kume` kolu taban ile bayt eşit (138 / 138 dosya, `function_index.json` dahil; tek tanım commit'inden sonra ve yerleşim commit'inden sonra iki kez); `ad` kolu kuruldu (başarılı, hata 0), yolu değişen 0, ağaç `kume` koluyla `function_index.json` dışında bayt eşit (137 / 137). Sonra terminal-notifier (üst veri açık): `ad` kolu başarılı, yolu değişen 32, dizin 10 → 12, çekirdeğin öngörüsüyle yolu farklı adres 0, sayım farkı 0, adrese göre içerik farkı 0. Beklentinin hepsi tuttu; büyük ölçüme geçildi.

## Kalem 6 — tam ölçüm (11:43–11:47; ölçülen kod `a68dc489` = ürün `06e0de2c`; yük altında: `uptime` 6,81 → 8,08)

Komut `ozet/tam_kos.sh`: `oynat --kol kume` (öntanım, tohum 0), `oynat --kol ad --duzen ad` (tohum 0), `oynat --kol ad2 --duzen ad` (tohum 12345), 14 girdi; sonra `agac_esit.py taban kume` (H1), `agac_esit.py kume ad --haric function_index.json` (H-ek-1), `cac_kiyas.py` (H2–H5, H-ek-2). Özetler `ozet/cac_kiyas_*.json`, `ozet/*.log`, `ozet/ozetle.txt`.

**Not (ilk koşu geçersiz):** 11:37'deki ilk tam koşu sürerken ürün dosyasında başlık koruma makrosu düzeltildi (`06e0de2c`); kollar karışık kodla kurulmuş olabileceği için o koşunun özetleri `ozet/ilk_kosu_kod_degisirken/`'e taşındı, hüküm vermedi. Bütün sayılar 11:43'teki ikinci koşudan.

| Girdi | H1 `kume` ↔ taban | `ad`: başarı / ihlal | H2 öngörüyle yolu farklı / sayım farkı | yolu değişen (öngörü) | dizin | en kalabalık dizin | adı addan gelen dosya | çakışma grup / üye | kısaltma | en uzun yol | H3 içerik farkı | H4 `ad` ↔ `ad2` | H5 birleşikten çıkan | başlık `kume` → `ad` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | eşit (138) | evet / 0 | 0 / yok | 0 (0) | 18 | 29 | 6 | 0 / 0 | 0 | 39 | 0 / 296 | eşit | 0 | 18 → 18 |
| debian/sort | eşit (295) | evet / 0 | 0 / yok | 0 (0) | 37 | 34 | 6 | 0 / 0 | 0 | 40 | 0 / 625 | eşit | 0 | 37 → 37 |
| debian/tree | eşit (145) | evet / 0 | 0 / yok | 0 (0) | 14 | 38 | 4 | 0 / 0 | 0 | 36 | 0 / 250 | eşit | 0 | 14 → 14 |
| debian/sqlite3 | eşit (458) | evet / 0 | 0 / yok | 0 (0) | 13 | 275 | 4 | 0 / 0 | 0 | 39 | 0 / 1 144 | eşit | 0 | 13 → 13 |
| debian/htop | eşit (661) | evet / 0 | 0 / yok | 0 (0) | 37 | 190 | 369 | 0 / 0 | 0 | 65 | 0 / 1 148 | eşit | 0 | 37 → 37 |
| debian/tmux | eşit (1 955) | evet / 0 | 0 / yok | 96 (96) | 19 | 1 221 | 4 → 100 | 0 / 0 | 0 | 61 | 0 / 2 588 | eşit | 0 | 19 → 19 |
| debian/zstd | eşit (1 119) | evet / 0 | 0 / yok | 0 (0) | 19 | 395 | 10 | 0 / 0 | 0 | 40 | 0 / 1 444 | eşit | 0 | 19 → 19 |
| mac/tmux | eşit (2 633) | evet / 0 | 0 / yok | 148 (148) | 32 | 1 698 | 1 → 149 | 0 / 0 | 0 | 66 | 0 / 2 821 | eşit | 0 | 32 → 32 |
| **Ollama kabul** | eşit (13 254) | evet / 0 | 0 / yok | **10 602 (10 602)** | **290** | **1 485** (`go/standart/runtime`) | **1 015 → 11 469 / 13 157** | **115 / 232** | **68** | **180** | 0 / 13 688 | eşit | 0 | 86 → 290 |
| `ollama_ba_kapali` | eşit (13 267) | evet / 0 | 0 / yok | 10 602 (10 602) | 305 | 1 485 | 670 → 11 124 | 115 / 232 | 68 | 180 | 0 / 13 554 | eşit | 0 | 97 → 305 |
| terminal-notifier (üst veri açık) | eşit (287) | evet / 0 | 0 / yok | 32 (32) | 12 | 104 | 204 → 205 | 0 / 0 | 0 | 98 | 0 / 394 | eşit | 0 | 10 → 12 |
| terminal-notifier (PUV5) | eşit (287) | evet / 0 | 0 / yok | 0 (0) | 10 | 125 | 204 | 0 / 0 | 0 | 98 | 0 / 394 | eşit | 0 | 10 → 10 |
| Rectangle (üst veri açık) | eşit (2 347) | evet / 0 | 0 / yok | 306 (306) | 39 | 1 014 | 613 → 793 | 0 / 0 | 0 | 114 | 0 / 3 091 | eşit | 0 | 35 → 39 |
| tmux (PUV5) | eşit (2 633) | evet / 0 | 0 / yok | 148 (148) | 32 | 1 698 | 1 → 149 | 0 / 0 | 0 | 66 | 0 / 2 821 | eşit | 0 | 32 → 32 |

- **H1 tuttu (14 / 14):** bayrak kapalıyken `kume` kolu taban (ÇA-B) koluyla bütün ağaçta bayt eşit, `function_index.json` dahil; değişen 0, yalnız bir kolda dosya 0.
- **H2 tuttu (14 / 14):** `ad` kolunda kurulum başarılı, hata listesi boş (`_check_placement`'ın eksik / çift / başıboş / dizin denetimlerinin hiçbiri yazmadı); dizin dosyasının adres → `dosya` eşlemesi çekirdeğin öngörüsüyle (`ozet/agac/indeks/`) adres adres aynı (yolu farklı 0), `sayim`'ın fonksiyon, dosya, dizin, adı addan gelen, çakışma eki, kısaltma, en uzun yol, en kalabalık dizin, yolu değişen, yol kaynağı, dönüşüm, çakışma alanları öngörüyle aynı. `dizin_olc.indeks_denetle`: her `dosya` diskte ve o adresin başlığını taşıyor (diskte yok 0, başlık tutmuyor 0), `agac_oku` ↔ dizin yolu farklı adres 0, tekrarlanan adres 0, liste adres sırasında. Kurucu adı dalı Ollama'da 2 (ÇA-A'daki gibi), çözümden sonra çakışan yol 0.
- **H2-b tuttu:** yolu değişen işlev 14 / 14 öngörüyle aynı (tablo). Ollama kabulün dizin 290, en kalabalık 1 485, adı addan gelen 11 469 / 13 157 → **gönderimin ve ÇA-A'nın sayılarıyla aynı.**
- **H3 tuttu (14 / 14):** `kume` ↔ `ad` adrese göre içerik özeti farkı 0 (Ollama 13 688 / 13 688 adres). İstisna listesi boş: birleşik dosyadan çıkan olmadığı için birleşik dosyalar da aynı; kaynaklar kendi yolunu ya da komşu başlığı anmıyor.
- **H4 tuttu (14 / 14):** `ad` (tohum 0) ↔ `ad2` (tohum 12345) bütün ağaç bayt eşit (dizin dahil).
- **H5 tuttu (14 / 14):** birleşik dosyadan çıkan işlev 0 (dizinde `sayim.birlesik_dosyadan_cikan` 0). Birim testinde 1 (yapay girdi).
- **H-ek-1 tuttu (7 / 7):** yolu değişen 0 olan yedi girdide (cat, sort, tree, sqlite3, htop, zstd, terminal-notifier PUV5) `ad` ağacı `kume` ile `function_index.json` dışında bayt eşit (başlıklar, harita, README dahil). Yolu değişen girdilerde fark beklenen dosyalarda: README, `analysis/subsystem_map.md`, `compile_commands.json` (kaynak listesi), üyesi çıkan küme başlıkları, yeni dil dizini başlıkları; C adlarının yalnız dosya adı değiştiği tmux'ta (iki girdi) başlıklar aynı (bildirim tanımdan kopyalanıyor, tanım değişmedi).
- **H-ek-2 tuttu (14 / 14):** `Makefile` ve `CMakeLists.txt` iki kolda bayt eşit; `compile_commands.json`'ın kaynak listesi diskteki `src/**/*.c` ile aynı.
- `files_written`: `kume` = taban (14 / 14); `ad` kolunda yalnız dil dizini başlıkları kadar artar (Ollama 13 254 → 13 458: başlık 86 → 290; Rectangle +4; terminal-notifier +2). `project_named_files` (dizinin `adi_addan_gelen_dosya`'sı) Ollama 1 015 → 11 469.
- Kurulum süresi (yük altında, tek ölçüm; süre hükmü yok): Ollama `kume` 15,7 sn, `ad` 19,0 / 13,9 sn.
- Dizin dosyası boyutu `ad` düzeninde: Ollama kabul 8 493 896 bayt (ÇA-B'nin `kume` dizini 8 159 935; fark `donusum` ve `cakisma` alanları).
- `dosya: null` kayıt Ollama kabul 5, `ollama_ba_kapali` 5 (ÇA-A / ÇA-B ile aynı), öbürleri 0.

**Ölçülmeyen:** sınıf dizini doğruluğu (tasarım §9.3'ün son cümlesi; docker-compose'un sembollü kopyası ve kayıtlı çalışma alanı bu pakette yok, sınama ikilisi; hüküm ÇA-H'de); ObjC kategorisi, dizin adı harf çakışması, yol sınırı ve Windows adları gerçek girdide yine 0 örnekli (yalnız çekirdeğin birim testleri); düşüş gerçek girdide tetiklenmedi (yalnız birim testi; H6); `config.py` yaması uygulanmış hâlde tam takım koşulmadı (yama uygulanmadı, A-19).

## Kalem 7 — mutasyon (11:48–11:52)

`scripts/measurement/mutation_specs_ca_c.json`, 15 mutant, **15 / 15 öldü** (`ozet/mutant_ca_c.log`): bayrağın öntanımı, bilinmeyen değerin sessiz geçmesi, `ad` planına `kume` yollarının verilmemesi, çekilen birimin birleşik dosyada da kalması, taşınanın yazılmaması, `dusus_nedeni`'nin yazılmaması, çekirdeğin göremediği çakışmanın denetlenmemesi, taşınabilir küme denetiminin yalnız baştan yapılması, başlık adında `__`, başlık adı çakışma eki, boş küme dizininin açılması, README'nin "Layout" bölümü, haritanın dizinden üretilmesi, `functions_merged` sayacı, tek tanım. Mutasyondan sonra ürün dosyalarında `git diff` temiz.

**Eski tanımlar** (kurucuya ya da çekirdeğe bakan; ORTAK_D1 §6; `ozet/mutant_<ad>.log`, `ozet/mutant_kos.sh`):

| Tanım | Sonuç |
|---|---|
| `mutation_specs_ca_a.json` | 22 / 22 öldü |
| `mutation_specs_ca_b.json` | 13 öldü, 1 HATA: `cab_yol_defterden` bu paketle bayatladı (`placed[-1]` → `path`); find metni düzeltildi → 1 / 1 öldü |
| `mutation_specs_gk_b.json` | 16 / 16 öldü |
| `mutation_specs_p18.json` | 13 / 13 öldü |
| `mutation_specs_project_builder.json` | 38 öldü, 1 HATA: `pb_defter_birlesik_birimler` bu paketle bayatladı (`tuple(part)` → `tuple(kept)`) → 1 / 1 öldü. `pb_baslik_dugum_sirasi` (GK-B'den beri bayat; gönderim bunu da istedi) bu koşudan önce düzeltildi ve öldü: özgün hedefi (başlık bildiriminin çağrı grafı düğümünden kurulması) P18'de kalktı, başlıkta düğüm sırasına bağlı satır yok; düğüm sırasının başlığa kalan tek etkisi bildirimin hangi küme başlığına gireceği (aynı adlı düğümlerin birleşimi). Yeni metin: `func_subsystem[name] = subsys` → `func_subsystem.setdefault(name, subsys)` (son gelen yerine ilk gelen; aynı test öldürüyor). `pb_dugum_sirasi` döngü sırasını, bu mutant birleşim kuralını bozuyor |
| `mutation_specs_ps1.json` | 34 / 34 öldü |
| `mutation_specs_yerlesim.json` | 68 öldü, 1 HATA: `yr_harita_eski_bicimde` bu paketle bayatladı (`if by_address:` → `elif by_address:`) → 1 / 1 öldü |

Düzeltilen dördün yeniden koşusu `ozet/mutant_duzeltilen.log` (4 / 4 öldü). Yalnız `find` / `replace` metni değişti (kimlik, açıklama, test aynı).

## Ön kaydın hükümleri (`428deacd`)

| No | Hüküm |
|---|---|
| Kabul cümlesi (§9.3) | tuttu: yeniden oynatmada (Ollama kabul, terminal-notifier, Rectangle, tmux, zstd + öbür dokuzu) `ad` dizini öngörüyle birebir, ihlal 0, içerik özeti eşit, bayrak kapalıyken ağaç ÇA-B'ninkiyle bayt eşit. Son cümle (docker-compose'da sınıf dizini doğruluğu) **ölçülmedi** |
| H1 | tuttu (14 / 14) |
| H2 | tuttu (14 / 14; Ollama kabul 290 / 1 485 / 11 469 / 13 157 / 115 / 232 / 68 / 180) |
| H2-b | tuttu (14 / 14) |
| H3 | tuttu (14 / 14; istisna listesi boş) |
| H4 | tuttu (14 / 14) |
| H5 | tuttu (14 / 14; 0) |
| H6 | tuttu: `TestDusus` iki test — (a) çekirdek `ad` düzeninde hata verince (yapay hata) ağaç `kume` ağacıyla dizin dışında bayt eşit, dizin `duzen: "kume"` + `dusus_nedeni: "ad_plani_kurulamadi:RuntimeError…"`, hata listesinde satır, kurulum başarılı; (b) gerçek girdi: adressiz birimin dosyası (`src/subsystem_misc/kesin_ad.c`) ile addan türemiş yol çakışıyor (çekirdek adressiz birimi göremez) → `ValueError` → `kume`, adressiz birimin dosyası yerinde. Bilinmeyen bayrak değeri ayrıca (`TestBayrak`) |
| H7 | tuttu: mutant 15 ≥ 8, 15 / 15 öldü; `test_p18_cikti_agaci.py`, `test_c_project_builder_saglamlik.py`, `test_ca_b_dizin.py` değişmeden geçiyor; `test_ca_a_yol.py`'de yalnız `test_kurucu_sabitleriyle_esit` değişti |
| H-ek-1 | tuttu (7 / 7) |
| H-ek-2 | tuttu (14 / 14) |

Tutmayan beklenti yok.

## Uygulama (ne yazıldı, nerede)

- **Tek tanım (hüküm 8):** `c_project_builder.py` çekirdeği modül başında içe aktarıyor (`from karadul.reconstruction import cikti_agaci as _ca`); `_ENTRY_FILE_STEM`, `_MERGED_FILE_STEM`, `_RESERVED_FILE_STEM_RE`, `_THUNK_DIR`, `_THUNK_FILE_STEM`, `_UNSAFE_FILENAME_RE` çekirdeğin nesnelerinin kendisi (`_ca.GIRIS_GOVDESI` …). Çekirdek kurucuyu içe aktarmıyor (alt süreçte `sys.modules` denetimi). İçe aktarma zinciri sınandı: kurucu, `gerikurma.bildirim`, `pipeline.steps`, `output_formatter` ayrı ayrı yükleniyor. `test_kurucu_sabitleriyle_esit` artık kimlik (`is`) ve "kurucu kaynağında yeniden tanım yok" denetliyor. Çekirdekteki "Tek tanıma indirmek ÇA-C'nin kalemi" yorumu güncellendi; yol kuralı değişmedi.
- **Bayrak (hüküm 4):** `CProjectBuilder._tree_layout()` `getattr(config.binary_reconstruction, "cikti_agaci_duzeni", "kume")`; bilinmeyen değer → `kume` + `errors` satırı + dizinde `dusus_nedeni: "bilinmeyen_duzen:'<değer>'"`. `config.py`'ye yazılmadı: `docs/arge/2026-11-23_dalga1/yamalar/CAC__config.py.patch` (alan + açıklama; `git apply --check` geçiyor; uygulanmadı).
- **`kume_yolu` ayrı (hüküm 5):** `_kume_paths(...)` her birimin `kume` yolunu yazımdan önce, `build`'in `kume` yazımıyla aynı kuralla hesaplar (giriş, küme dizini + `_assign_file_stems`, birleşik dosyanın parçaları `_merged_parts` ile, thunk dizini). `_write_merged_files` parçalamayı `_merged_parts`'a ayırdı (davranış aynı). `_build_function_index(..., kume_paths=, duzen=)`: `ad` düzeninde çekirdeğin `kume_yollari` girdisi bu yollar; `kume` düzeninde ÇA-B'nin yolu (defter) aynen.
- **`ad` yerleşimi (kalem 3):** `ad` düzeninde dizin yazımdan ÖNCE kurulur (`dizin_kur(..., duzen="ad")`), `_moved_units` dizinden "birim → addan türemiş yol" çıkarır ve planın yazılabilirliğini denetler (çekirdeğin göremediği adressiz / aynı adresli birimin dosyasına inen yol, taşınabilir küme dışı parça, `..`, dosya ↔ dizin ve dizin harf çakışması → `ValueError`). Küme dizinine yalnız kalan birimler yazılır; birleşik dosyanın parçalanması `kume`'deki gibi bütün birimlerle yapılır, çekilen birim parçasından düşülür (kalan birimin dosyası iki düzende aynı); bütün birimleri çekilen küme dizini açılmaz. Taşınan birimler `src/...` altında kendi dosyalarına (içerik birimin kendisi).
- **Düşüş (hüküm 7):** plan ya da dizin kurulurken istisna → hiçbir dosya yazılmadan `kume` düzeni; `errors`'a "cikti_agaci_duzeni=ad uygulanamadı, kume düzenine düşüldü: …"; dizin `duzen: "kume"` + `dusus_nedeni: "ad_plani_kurulamadi:<tür>: <ileti>"` (`duzen`'in hemen arkasında).
- **Başlık (hüküm 9):** `ad` düzeninde `_directory_headers(final_paths)` son yerleşimden dizin başına bir başlık: `src/subsystem_<k>` → `include/subsystem_<k>.h` (etiket ve metin bugünkü gibi), `src/import_thunks` → `include/import_thunks.h`, öbür dizinler `include/<grup, / → __>.h`; adı (harf duyarsız) başka başlıkla ya da `types.h` ile çakışan dil dizini başlığı `-<sha1(grup)[:4]>` eki alır (çakışanların hepsi). Dil dizini başlığında koruma makrosu başlığın dosya adından, C tanımlayıcısına arındırılmış (`_SUBSYSTEM_GO__STANDART__RUNTIME_H_`); açıklama satırı `// Forward declarations for directory: src/<grup>`. Bildirim kuralı (P18) değişmedi; `src/` kökü (giriş) başlık almaz; hiçbir kaynak başlık içermez.
- **Harita ve README (hüküm 10):** `ad` düzeninde en az bir işlev taşındıysa `analysis/subsystem_map.md` dizin dosyasından (`_build_index_map`: dizin başına koddaki adlar, en çok 50; özet tablosu: işlev, dosya, yol kaynağı) ve README'ye "Layout" bölümü (dizin `sayim`'ından) + dil ağaçlarının dizin satırları (yalnız diskte olanlar). Taşınan yoksa iki metin `kume`'ninkiyle bayt eşit (dizin dosyasının söylediği ağaç `kume` ağacıdır). README'nin "Subsystems" listesi ve sonuçtaki `subsystems_found` diskte kalan küme dizinleri.
- **Birleşikten çıkan (hüküm 11):** `ad` dizininin `sayim`'ına `birlesik_dosyadan_cikan`; `functions_merged` kalan küçük işlev sayısı.
- **Derleme dosyaları (hüküm 12):** üreticilere dokunulmadı. `_collect_source_paths` diski özyinelemeli taradığı için `compile_commands.json` yeni yolları kendiliğinden listeliyor; `Makefile` ve `CMakeLists.txt` kaynakları özyinelemeli bulduğu için metinleri iki düzende aynı.
- **Ölçüm aracı:** `dizin_olc.py oynat --duzen {kume,ad}` (yapılandırmada alanı `setattr` ile verir; yama uygulanmamış olsa da çalışır; `sonuc.json`'a `duzen`).

## Sonraki paketler için notlar

**ÇA-D (biçimleyici, raporlar):**
1. `OutputFormatter._copy_project_tree` ağacı olduğu gibi kopyalıyor: `ad` düzeninde `out/src/src/` altında `go/`, `objc/`, `swift/` üst dizinleri ve `include/go__….h` başlıkları görünür. `_output_tree_lines` iki düzeyli döküm yaptığı için Ollama'da `go/` tek satırda kalır (alt dizinler 221); metin buna göre yazılmalı.
2. `report.json` `output_tree` bölümünün kaynağı dizin dosyasının `sayim`'ı: `ad` düzeninde ek alan `birlesik_dosyadan_cikan`; `kume`'ye düşüşte ya da bilinmeyen bayrak değerinde üst düzeyde `dusus_nedeni` (bu alan varsa raporda görünmeli: istenen düzen uygulanmadı).
3. Kurulumun `errors` listesi düşüşü ve bilinmeyen değeri yazıyor; `success` bunlardan etkilenmiyor (ÇA-B'nin "dizin yazılamadı" satırıyla aynı ilke).

**ÇA-E (ölçüm araçları):**
1. `harita_olc.py` (T29) modülü ilk dizinden alıyor: `ad` düzeninde Ollama'da `go`. Dizin dosyasının `grup` alanı ya da `kume` alanı (iki düzende de kümenin dizini) okunmalı; `kume` alanı eski ölçümün tam karşılığıdır.
2. `s8_esitlik.py` için adrese göre içerik özetinin bir uygulaması bu paketin koşu kökünde: `ozet/cac_kiyas.py` `icerik()` (dizindeki her `dosya`'nın sha256'sı adrese).

**ÇA-F / ÇA-G:** dizin dosyasında `dosya`, `grup`, `ozgun_ad`, `kume_yolu` iki düzende de var; arayüz "çıktıdaki yol"u `dosya`'dan, eski yolu `kume_yolu`'ndan gösterebilir. `dusus_nedeni` varsa istenen düzen uygulanmamıştır.

**GK (GK-H, GK-I, GK-M):**
1. Birim bulma adres + `dosya` üzerinden iki düzende aynı; `ad` düzeninde birim içerikleri `kume`'dekiyle bayt eşit (H3), GK ölçümleri düzenden etkilenmemeli (§8 ölçüt 5'in ön koşulu).
2. `ad` düzeninde bildirim başlıklarının adı değişti (`include/go__standart__runtime.h` …); hiçbir kaynak bunları içermiyor. GK-M kaynaklara başlık içermesi eklerse `include/`'a göre ad yazmalı (`#include "go__standart__runtime.h"`); göreli `../` kullanılmamalı.
3. Derleme dosyalarının üreticileri değişmedi; `compile_commands.json` yeni yolları diskten listeliyor (`directory` alanının bayatlığı A-43 Ç-4 ile ÇA-D'de).
4. Birleşik dosyalar: ölçülen 14 girdide uygun adlı işlev birleşik dosyadan çıkmadı; çıksaydı birleşik dosyanın içeriği değişirdi (yalnız o dosya; birim düzeyindeki içerik aynı kalır). Birleşik dosyalardaki yeniden tanım (K-10 g) bu pakette ele alınmadı.

**Hüküm 6 (çakışma eki):** ek çekirdekteki gibi sayısal adresin baş sıfırsız onaltılık yazımıdır (`_<adres:x>`); dizin dosyasındaki `adres` alanı `// Address:` başlığındaki yazımdır (ELF'te baş sıfırlı, `00103340`). İkisi metin olarak eşit olmak zorunda değildir; eşleme sayısal değerledir. Çekirdeğin kuralı ve ÇA-A'nın ölçülmüş sayıları değişmedi. Aynı cümle `_build_function_index`'in belgesinde (dizin şemasının kurucu tarafındaki notu) yazılı.

## Kalem 8 — tam takım (11:53:12–12:04:35)

`ozet/tam_takim.sh`: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`, worktree kökünden, ORTAK_D1 §6'nın geçici bağlarıyla (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` ×3, `sigs_macos_system.json`, `scripts/node_modules`; commit'lenmedi, koşudan sonra kaldırıldı, kaldırıldığı denetlendi). Ölçülen commit `8dd5f805` (ürün kodu ve testler; sonrası yalnız belge). `config.py` yaması uygulanmadan.

**11 923 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi; 681,4 sn; yük altında: `uptime` başta 6,52 / 6,08 / 6,32, sonda 7,96 / 8,45 / 7,54). **Taban: beklenen** 11 905 / 28 / 0 (birleşik main'in tam takımı `DURUM.md`'ye henüz yazılmamıştı; ORTAK_D1 §10 11:2x güncellemesinin beklenen sayısı: 11 788 + ÇA-B 25 + GK-D3 66 + GK-KT 26). Fark +18 = bu paketin yeni testleri (`tests/test_ca_c_ad_duzeni.py`); `test_ca_a_yol.py`'nin test sayısı değişmedi (bir test değişti). Günlük `ozet/tam_takim.log`.

## Kapanış

- **İlk satır:** bayrak kapalıyken taban (ÇA-B) koluna göre değişen dosya **0** (14 / 14 girdi, `function_index.json` dahil); `ad` kolunda Ollama kabul dizin **290** / en kalabalık dizin **1 485** (`go/standart/runtime`) / adı addan gelen dosya **11 469 / 13 157** — çekirdeğin öngörüsü 290 / 1 485 / 11 469 / 13 157 (adres adres yolu farklı 0).
- **Ön kayıt** `428deacd`: H1–H7, H2-b, H-ek-1, H-ek-2 tuttu; tutmayan yok. Kabul cümlesinin docker-compose kısmı ölçülmedi.
- **Yolu değişen işlev (`kume` → `ad`):** cat 0, sort 0, tree 0, sqlite3 0, htop 0, debian/tmux 96, zstd 0, mac/tmux 148, Ollama kabul 10 602, `ollama_ba_kapali` 10 602, terminal-notifier (üst veri açık) 32, terminal-notifier (PUV5) 0, Rectangle 306, tmux (PUV5) 148.
- **Birleşik dosyadan çıkan:** 14 girdide 0. **İçerik özeti istisnası:** yok (14 / 14 eşit).
- **Düşüş:** iki birim testiyle gösterildi (yapay çekirdek hatası; çekirdeğin göremediği gerçek çakışma); gerçek girdide tetiklenmedi.
- **Derleme dosyaları (hüküm 12):** üreticilere dokunulmadı; `Makefile` / `CMakeLists.txt` iki düzende bayt eşit, `compile_commands.json` yeni yolları listeliyor (14 / 14).
- **Ölçülmeyen / doğrulanmayan:** sınıf dizini doğruluğu (docker-compose; ÇA-H); ObjC kategorisi, dizin harf çakışması, yol sınırı, Windows adları gerçek girdide 0 örnekli; düşüşün gerçek girdide tetiklenmesi; yamalı `config.py` ile tam takım (yama uygulanmadı); kurulum süresine etki (tek ölçüm, yük altında; hüküm yok); Ollama'daki 5 dosyasız uygun kaydın nedeni (ÇA-A'dan beri incelenmedi).
- **Koşu kökü** `~/karadul_olcum/runs/dalga1-2026-11-23/CAC/`, **1,6 GB** (`taban/` 392 MB, `kume/` 392 MB, `ad/` 395 MB, `ad2/` 395 MB ara üründür, A-35; `ozet/` 63 MB: kıyas / sayım JSON'ları, günlükler, yardımcı betikler, çekirdeğin öngördüğü 14 dizin `ozet/agac/indeks/`, ürünün 14 + 14 dizini `ozet/indeks_ad/`, `ozet/indeks_kume/`; `yama/` 192 KB yamanın kaynak kopyaları). Dizin dosyaları ad taşır: depoya girmez.
- **Commit'ler:** `428deacd` ön kayıt; `a44ca5d6` tek tanım; `da2f1575` `ad` düzeni (bayrak, `kume` yolları, yerleşim, başlık, harita / README, düşüş; `dizin_olc --duzen`); `06e0de2c` başlık koruma makrosu; `3cf0cc6e` testler; `a68dc489` `config.py` yaması; `a98cf692` ölçüm belgesi; `8142b68b` mutasyon tanımı; `8dd5f805` eski tanımların bayat metni; son commit bu kalem.

## PAKET BİTTİ
