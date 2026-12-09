# ALT — test ve ölçüm altyapısının küçük işleri (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/ALT.md`. Ortak brif: `docs/arge/2026-11-23_dalga1/ORTAK.md`.
Taban: main `7ebd3aea` (ff-only birleşti). Worktree: `.claude/worktrees/agent-a6a04c61e5d5f4eec` (veri bağı YOK; bilerek kurulmadı, kurulmayacak).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/ALT/` (`ozet/` altında günlükler ve yeniden üretme betikleri).
Sert son: 9 Aralık 2026 15:00.

## Durum

| Kalem | Durum |
|---|---|
| 1. Testlerin veri bağları | bitti (`b97bfc84`, `2337e537`); bağsız tam takım **7 → 0 kalan** |
| 2. `urun_onsoz_olc.py --hedef` öntanımı `urun` | bitti (`edb87cdb`) |
| 3. `mutation_specs_p05b.json` tekil `find` | bitti (`74f08b60`); 25 / 25 |
| 4. Ağ isteyen sınamalar | bitti (`1e6137f3`) |
| 5. `-std` sabiti tek tanım | bitti (`bfc82b44`, `e530058f`; ürün kısmı 4 yama) |
| 6. `kripto_tanima_olc.py` Mach-O öneki | bitti (`f8a16581`; sınama yaması) |

## Kalem 1 — önce say (kod değişmeden, bağsız worktree)

Komut: `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider -m "not integration and not benchmark and not network" -rfEs` (12:43–12:51, 508 sn; yük 12,3 / 10,2 / 10,8 — yük altında). Ağ sınamaları seçimden çıkarıldı: ağa çıkmak yasak (kalem 4). Günlük: `ozet/tam_takim_once.log`.

**Sonuç: 7 kaldı / 14 304 geçti / 148 atlandı / 161 seçilmedi.**

| Veri | Kalan (fail) | Atlanan (skip) | Sınamalar |
|---|---|---|---|
| `scripts/node_modules` | 4 | 44 | kalan: `test_deobfuscator.py::TestExtractModules` ×2, `test_pipeline.py::TestPipelineExecution::test_identify_and_static`, `test_project_reconstructor.py::TestReconstructIntegration::test_reconstruct_with_explicit_modules_dir` (ürün `scripts/*.mjs`'i koşar, `@babel/parser` bulunamaz) |
| `vendor/gnulib-ref` | 3 | 5 | kalan: `test_ps3b_full_write.py::test_dislanan_cagri_upstream_kaynakta_yok`, `test_ps3b_gnulib_varlik.py::test_yeni_isaretler_upstream_kaynakta_ve_glibc_isaretli`, `test_ps3b_ic_ad.py::test_ic_adlar_upstream_kaynakta_tanimli` (`FileNotFoundError`) |
| `sigs/ngram_name_db` | 0 | 17 | `test_ngram_db_v2_smoke.py` |
| `vendor/pycdc` | 0 | 3 | `test_pyc_decompiler.py` ×2, `test_python_pipeline_hardening.py` ×1 |
| `signatures*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `sigs/` (öbür) | 0 | 0 | kalan / atlama yok; ürün bu veriyi bulamayınca sessizce az veriyle çalışıyor (sayılmadı) |
| veriyle ilgisiz | 0 | 79 | öykünücü (KARADUL_OYKUN_TESTI), bayrak kilidi, TypeForge, TRex derlemesi, gerçek ikili yok … |

Bağlantı yüzünden toplam: **7 kalan + 69 atlama.**

## Kalem 1 — onarım (`b97bfc84`, düzeltme `2337e537`)

- `tests/conftest.py`: test modülleri içe aktarılmadan önce `_veri_koku_yedegi()` koşar. Bu ağaçta veri öğelerinden biri (`sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`, `vendor`) eksikse ve `KARADUL_SIG_DATA_DIR` verilmemişse değişken ana çalışma ağacına (`git rev-parse --path-format=absolute --git-common-dir`'in üstü) ayarlanır; ana ağaç veriyi taşımıyorsa ya da ağaç kendisiyse dokunulmaz. Değişken ürünün var olan çözücüsünün (`resolve_data_root`, `resolve_sig_lmdb_path`) okuduğu tek değişken: ürün imza verisini ana depodan okur. Oturum başlığına `veri kökü: … (bu ağaçta veri bağı yok)` satırı yazılır.
  - Denetlenen durumlar: bağsız worktree → `/Users/apple/Black_Widow`; ana ağaç → dokunulmaz; değişken dışarıdan verilmiş → dokunulmaz; git deposu değil → dokunulmaz. CI (tek ağaç, veri yok) → ana ağaç kendisi → dokunulmaz.
- Testlerin veri yolları ürünün çözücüsünden (`resolve_data_root()[0]`): `tests/test_ps3b_full_write.py`, `tests/test_ps3b_gnulib_varlik.py`, `tests/test_ps3b_ic_ad.py`, `tests/test_ps3_gnulib_kanit.py`, `tests/test_gnulib_fingerprints.py` (`vendor/gnulib-ref`), `tests/test_pyc_decompiler.py`, `tests/test_python_pipeline_hardening.py` (`vendor/pycdc`). Yalnız yol satırı + içe aktarım.
- `tests/test_ngram_db_v2_smoke.py` önce aynı biçimde çözücüye bağlandı, sonra **geri alındı** (`2337e537`): `test_surum_oncesi_hatalar::TestNgramDumanTestiVeriYokken` duman testini geçici bir depo köküne kopyalayıp verinin dosyanın kendi konumuna göre arandığını sınıyor (atlama gerekçesi; boş dizinde düşme; mutantlar `so7_*`). Çözücüden okuyan kopya ana depodaki veriyi bulur, atlamaz. Bu tam takımın ilk koşusunda yakalanmadan önce fark edildi (koşu kesildi, `ozet/tam_takim_sonra_kesildi.log`). Bağsız worktree'de 17 n-gram sınaması atlanır (kalmaz).
- `scripts/node_modules` değişkenle verilemez: Node ESM paketleri betiğin kendi dizininden yukarı arar, `NODE_PATH` okunmaz; ürünün davranışını değiştirmeden çözüm yok. Ana depodaki `scripts/`'i koşmak (betik ana ağaçtan) yanlış koddu (A-17 tuzağı). Projedeki kalıp (44 sınama zaten öyle): node betiği koşan dört kalan sınamaya `node ya da scripts/node_modules yok` atlaması eklendi (`tests/test_deobfuscator.py`, `tests/test_pipeline.py`, `tests/test_project_reconstructor.py`). Bağsız worktree'de 48 node sınaması atlanır; ana ağaçta ve bağlı worktree'de koşar.
- Ürün kodu değişmedi.
- Hedefli doğrulama (bağsız worktree, 15 dosya; n-gram geri alınmadan önce): **286 geçti / 8 atlandı / 0 kaldı** (gnulib ve pycdc sınamaları artık koşuyor; atlananlar 4 node + 4 "gerçek ikili yok"). Geri almadan sonra `test_surum_oncesi_hatalar` + `test_ngram_db_v2_smoke` 35 geçti / 17 atlandı / 0 kaldı.

## Kalem 2 — `--hedef` öntanımı `urun` (`edb87cdb`)

- `urun_onsoz_olc.py`: `HEDEF_ONTANIM = HEDEF_URUN`; komut satırı öntanımı ve `hedef` alanı olmayan ad alanının yedeği bu. Eski özetlerde alan yoksa konak sayılır (taban karşılaştırması aynı).
- Çağıranlar (depoda): komut satırıyla `isaret_olc.py` (zaten `--hedef urun`); içe aktarıp `koku_olc`'u ad alanıyla çağıran `baglama_yokla.py` (GK-H0), `code_tipi_olc.py` (GK-TK), `imza_isleme_olc.py` (GK-AS1): üçü de konak hedefli ölçümdü, `hedef=HEDEF_KONAK` açıkça verildi. Sınamalar (`test_gk_do1_donusum`, `test_gk_c2_tip_kumesi`) yeni öntanımla geçiyor, değiştirilmedi. Depoda `--hedef`'siz kabuk çağıranı yok.
- Doğrulama: altı sınama dosyası 257 / 0.

## Kalem 3 — `p05b_k2_macho_onek_yok` tekil `find` (`74f08b60`)

`semantic_namer.py`'de `if positions is None and fname.startswith("_"):` iki kez geçiyor (`_has_string_evidence` ve `_known_call_arg`). `find` / `replace` bir sonraki satırı (`positions = _STRING_ARG_FUNCS.get(fname[1:])`) da kapsıyor: yalnız ilki eşleşir, niyet aynı. Tanım dosyasının 25 mutantının 25'i tekil, uzunluklar farklı.

Takım: `mutation_probe --spec mutation_specs_p05b.json` → **25 öldü / 0 yaşadı / 0 hata**; `git diff` temiz (`ozet/mutasyon_p05b.log`).

## Kalem 4 — ağ isteyen sınamalar (`1e6137f3`)

- `tests/test_source_matcher_core.py`'nin dokuz sınaması (`TestSourceResolver` ×7, `TestIntegration` ×2; ikisi `highlight_js`) zaten `@pytest.mark.network` işaretliydi; ama `pyproject.toml`'un `addopts`'u yalnız `integration` / `benchmark`'ı dışarıda bırakıyordu → tam takım unpkg.com'a çıkıyordu.
- Projedeki kalıp (`integration`, `benchmark`): `addopts` `-m 'not integration and not benchmark and not network'`; işaret açıklaması "-m network ile koşar". Test dosyası değişmedi. Depoda işaretli başka dosya yok.
- Doğrulama: `--collect-only tests/test_source_matcher_core.py` 17 / 26 (9 seçilmedi); `-m network` 9 / 26.
- Not (yazmadım, listemde değil): `.github/workflows/ci.yml`'nin yorumu "Default selection from pyproject.toml: not integration, not benchmark" artık eksik; CI ağ sınamalarını koşmaz. İstenirse CI'a ayrı `-m network` adımı.

## Kalem 5 — `-std` sabiti tek tanım (`bfc82b44`)

Önce say: ürünün C standardı altı yerde ayrı yazılı — `c_project_builder.py` `_compile_flags` (Makefile + `compile_commands.json`), CMake `set(CMAKE_C_STANDARD 11)`, `.vscode/settings.json` ve `c_cpp_properties.json` `"c11"`, `.clangd` `- -std=c11`; `gerikurma/birim.py` `DIL_BAYRAGI = "-std=c11"` (`geri_kurma/compile_commands.json`). Ölçüm betiklerinde ürünün komutunu taklit eden 15 yazım (8 betik + `code_tipi_olc.py` 6 + iki bağımsız araç).

İkisi de başka paketin dosyası (`c_project_builder.py` EOE1, `birim.py` KE3) → **yama**:

| Yama | İçerik |
|---|---|
| `yamalar/ALT__c_project_builder.py.patch` | `C_STANDARD_YEAR = "11"`, `C_STANDARD = f"c{…}"`, `C_STANDARD_FLAG = f"-std={…}"`; beş üretim noktası bunları kullanır |
| `yamalar/ALT__birim.py.patch` | `from karadul.reconstruction.c_project_builder import C_STANDARD_FLAG`; `DIL_BAYRAGI = C_STANDARD_FLAG` (döngü yok: `bildirim` kurucuyu zaten modül başında yüklüyor) |
| `yamalar/ALT__mutation_specs_gk_b.json.patch` | yamayla bayatlayan `gkb_freestanding_yok` `find` / `replace` (niyet aynı) |
| `yamalar/ALT__mutation_specs_gk_tk2.json.patch` | yamayla bayatlayan iki `find`: `gktk2_standart_c23_bayrak` (yalnız `_compile_flags` C23'e kayar) ve `gktk2_standart_cmake_23` (yalnız CMake 23'e kayar); niyet aynı |

Dördü `git apply --check` temiz; yama sırası önemsiz. Kendi dalımda ölçüm betikleri (listemdeki "sabiti kullanan dosyalar") dizgi yerine `birim.DIL_BAYRAGI`'yı içe aktarır: `baglama_yokla.py`, `linux_onek_olc.py` (2), `k2_aday_olc.py`, `k1_olc.py`, `macho_onek_olc.py`, `celiski_olc.py`, `veri_bildirimi_olc.py`, `donusum_olc.py` (ad yamadan önce de sonra da var). Dokunulmayanlar ve gerekçe: `derlenebilirlik.py` / `gk_derlenebilirlik.py` (ürünü içe aktarmayan bağımsız ölçüm araçları; `derlenebilirlik.TEMEL_BAYRAKLAR` ↔ `birim.DIL_BAYRAGI` eşitliğini `test_gk_m2` sınıyor), `code_tipi_olc.py` (karadul'u sonradan başka ağaçtan yüklüyor; modül başında içe aktarım o kipi bozar), `cift_kumesi.py` / `kimlik/d0_derle.py` (özgün kaynağın derlemesi; ürünün standardı değil).

**Ürün çıktısı bayt eşitliği (Ghidra'sız yeniden oynatma, S8 tabanı `ANA/s8_taban_e5205d18`):** `ozet/k5_oynat.py` her ikilide kurucuyu (`CProjectBuilder.build`, `macho_onek_olc.oynat` düzeni) ve `geri_kurma.agaci_yaz`'ı (önsöz kipi + veri / saplama birimi; iki derleme komutu işlevi de koşar) aynı iş yolunda koşar. Yamasız kol `PYTHONPATH=<worktree>`, yamalı kol `PYTHONPATH=k5_yamali` (worktree'nin `karadul/`'unun APFS klonu + iki ürün yaması; künyede `karadul.__file__` doğrulandı). Kıyas `ozet/k5_esitlik.py` → `ozet/k5_esitlik.json`:

- 8 ikili, **14 571 dosyanın 14 563'ü bayt eşit**; yalnız bir kolda olan dosya 0.
- Farklı 8 dosya: ikili başına `geri_kurma/geri_kurma.json`, her birinde tek satır — `modul_surumleri["birim.py"]` (birim.py'nin kendi kaynağının sha256'sı; birim.py'ye dokunan her yamada yapı gereği değişir). Başka satır 0.
- `geri_kurma/compile_commands.json` 8 / 8 bayt eşit; kurucu dosyaları (`Makefile`, `CMakeLists.txt`, `.clangd`, `.vscode/settings.json`, `.vscode/c_cpp_properties.json`) yeniden oynatmada S8 ürün çıktısıyla (`out/src`) 8 / 8 bayt eşit; `compile_commands.json` `directory` alanı dışında eşit.
- Bayrak kapalı S8 ürün çıktısında `geri_kurma/` yok: kapalı kipte ürün çıktısı bayt eşit (kurucunun dosyaları).
- Süre: 8 ikili kol başına ≈ 20 sn (yük 14 civarı, yük altında).

Sınama: ilgili 12 sınama dosyası (worktree) 535 geçti / 31 atlandı / 0 kaldı; yamalı kopyada (`k5_mut`: worktree'nin `karadul`, `tests`, `scripts` klonu + dört yama) 7 dosya 290 / 0. Yamalı kopyada mutasyon: `gk_b` **22 / 22**, `gk_tk2` **16 / 16** (ilk koşuda `gktk2_standart_cmake_23` bayat çıktı → yamaya eklendi, yeniden koşuldu). Yama-yamasız kıyasında kurucu / birim'e bakan 216 mutantın `find`'ı denetlendi: yalnız bu üçü değişiyor. Tek tanımın kendisi de sınanıyor (el mutantı, yamalı kopyada): `C_STANDARD_YEAR = "23"` → `test_derleme_standardi_dort_noktada_c11` öldürür; `DIL_BAYRAGI = "-std=gnu23"` → `test_gk_m2_donusum_adimi.py` öldürür (`ozet/k5_mutasyon_*.log`). Öneri: ana oturum yamayı uygularken bu iki mutantı `mutation_specs_gk_tk2.json`'a ekleyebilir.

## Kalem 6 — `kripto_tanima_olc.py` Mach-O öneki (`f8a16581`)

- Sorun: ELF'te de Mach-O varsayımı. `_ayni` (gerçek ad görünürlüğü) Ghidra'nın `_ad`'ını gerçek `ad` ile aynı sayıyordu; nm kolu ve `ad_eslesmesinden_taban` biçime bakmadan baştaki `_`'yi atıyordu (ELF'te `_start`, `__libc_csu_init` adın kendisi).
- Onarım: `macho_mi(ikili)` (ilk dört bayt: Mach-O 32 / 64, iki bayt sırası, fat); `olc` biçimi bir kez belirler, `nm_islev_simgeleri` / `ad_eslesmesinden_taban`'a `onek_soy=macho` verir, `_ayni` öneki yalnız Mach-O'da eşler; kayda `onek_soyuldu` alanı. İşlevlerin öntanımı (`onek_soy=True`) eski çağrıları korur.
- Doğrulama: `test_kr1` + `test_kr2` 120 / 0; küçük sınama `ozet/k6_sinama.py`: S8 `cat` (ELF) → değil, `mac/tmux` ve `/bin/ls` → Mach-O; ELF'te `_start` korunur.
- Sınama dosyası listemde yok → yeni sınama **yama**: `yamalar/ALT__test_kr1_kripto_olcum.py.patch` (`test_onek_yalniz_macho_da_soyulur`; `git apply --check` temiz; yamalı kopyada 42 / 0; iki el mutantını öldürüyor: nm'de koşulsuz soyma, `macho_mi` = "ELF değil").
- Gerçek KR-1 koşusu yeniden yapılmadı (ölçüm sonucu değişir mi: ölçülmedi; ELF ikililerde yalnız `gercek_ad_gorunen` sayacı etkilenebilir).

## Sapmalar (gönderim metnine göre)

- Kalem 1: listede "veri bağı yüzünden **kalan** sınamaların dosyaları" yazıyor; yalnız atlanan (kalmayan) `test_gnulib_fingerprints.py`, `test_ps3_gnulib_kanit.py` (aynı `GNULIB_LIB` sabiti), `test_pyc_decompiler.py`, `test_python_pipeline_hardening.py`'nin de yalnız veri yolu satırını çözücüye bağladım (atlama → koşma). `test_ngram_db_v2_smoke.py` geri alındı (yukarıda).
- Kalem 1: `node_modules` için "ana depodaki veriye düş" yapılamadı (ESM çözümlemesi; ürün değişmeden yol yok). Dört kalan sınama atlamaya çevrildi; bağsız worktree'de 48 node sınaması koşmaz.
- Kalem 6: yeni sınama listemdeki bir dosyaya düşmüyor → yama (`ALT__test_kr1_kripto_olcum.py.patch`), kendi dalımda uygulanmadı.
- Kalem 5: ürün kısmı (iki dosya) ve iki eski mutasyon tanımı yama; dalımdaki ürün kodu değişmedi.

## Tam takım (son; bağsız worktree, HEAD `2337e537`, yamasız)

Komut: `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider -rfEs` (öntanım seçimi; kalem 4'ten sonra ağ sınamaları zaten dışarıda: "önce" koşusuyla aynı seçim). 13:09–13:20, 684 sn; yük 12,6 → 6,3 (yük altında). Günlük `ozet/tam_takim_sonra.log`; kesilen ilk koşu `ozet/tam_takim_sonra_kesildi.log`.

| | Önce (`7ebd3aea`) | Sonra (`2337e537`) |
|---|---|---|
| kaldı | **7** | **0** |
| geçti | 14 304 | 14 315 |
| atlandı | 148 | 144 |
| seçilmedi | 161 | 161 |
| atlama: `scripts/node_modules` | 44 | 48 (+4: kalan dört sınama atlamaya) |
| atlama: `vendor/gnulib-ref` | 5 | 0 (koşuyor) |
| atlama: `vendor/pycdc` | 3 | 0 (koşuyor) |
| atlama: `sigs/ngram_name_db` | 17 | 17 |
| atlama: veriyle ilgisiz | 79 | 79 |

Toplam seçilen 14 459 iki koşuda aynı. Geçen +11 = gnulib kalan 3 + gnulib atlanan 5 + pycdc atlanan 3.

## Mutasyon

- `mutation_specs_p05b.json` (worktree): 25 / 25.
- Yamalı kopyada: `gk_b` 22 / 22, `gk_tk2` 16 / 16 (yama sonrası); tek tanıma iki el mutantı 2 / 2.
- Dalımda değişen dosyalara bakan 52 eski mutantın `find`'ı tekil (bayat 0); koşulmadı (yalnız `find` denetimi).

## Öneriler

- Ana oturum dört ürün / tanım yamasını birlikte uygular (`ALT__c_project_builder.py`, `ALT__birim.py`, `ALT__mutation_specs_gk_b.json`, `ALT__mutation_specs_gk_tk2.json`) ve sınama yamasını (`ALT__test_kr1_kripto_olcum.py`). Tek tanımın iki el mutantı (`C_STANDARD_YEAR = "23"`, `DIL_BAYRAGI = "-std=gnu23"`) `mutation_specs_gk_tk2.json`'a eklenebilir.
- Ajan gönderimlerinden "yedi veri bağını kur" maddesi kalkabilir; isteyen yalnız `scripts/node_modules` bağını kurarak 48 node sınamasını da koşar. Kalıcı çözüm ürün düzeyinde (node betiklerinin paket kökü ayarı) — ürün davranışı olduğu için bu pakette yapılmadı.
- `.github/workflows/ci.yml` yorumu ve isteğe bağlı ayrı `-m network` adımı (listemde değil).

## Riskler

- Bağsız worktree'de ürün başvuru verisini ana çalışma ağacından okur: bağlarla aynı içerik; ana ağacın verisi değişirse worktree testleri de onu görür (bağlarda da öyleydi).
- Kısmi bağ (bazı öğeler var, bazıları yok) → bütün veri ana ağaçtan okunur (tek değişken).
- CI artık ağ sınamalarını koşmuyor (öntanım seçimi değişti).
- KR-1'in gerçek ölçümü yeniden koşulmadı: ELF ikililerde `gercek_ad_gorunen` sayacı değişebilir (ölçülmedi).

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/ALT/`: ara ürünler silindi (`k5_once`, `k5_sonra` ≈ 104 MB'er, `k5_mut` 35 MB, `k5_yamali` 12 MB, `k5_is`, `k6`); kalan yalnız `ozet/` ≈ 304 KB (günlükler, `k5_oynat.py`, `k5_esitlik.py`/`.json`, `k5_betik_duzelt.py`, `k5_betik_yukle.py`, `k6_sinama.py`). Volume Used 703,6 → 703,4 GB.
- Worktree'de veri bağı YOK (kurulmadı). Ürün ağacı kurulmadı. Ghidra koşusu yok.

## PAKET BİTTİ
