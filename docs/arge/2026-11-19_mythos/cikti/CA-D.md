# ÇA-D — biçimleyici ve raporlar çıktı ağacını tanır (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAD.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.4; bağlayan notlar `cikti/CA-C.md` "ÇA-D için notlar"; bugünün koşulları `ORTAK_D1.md` §10 (12:3x güncellemesi: disk). Sert son 2026-11-30 14:30.

## Ortam

- Dal `worktree-agent-a0541f49309701195`; başlangıçta HEAD `98462fd7` idi, `git merge --ff-only 9d183b94` ile tabana gelindi.
- `PYTHONPATH=$PWD python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si. Bütün koşular worktree kökünden `PYTHONPATH=$PWD`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONHASHSEED=0`, `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAD/`. Ghidra yok, ikili çalıştırılmadı, ağ yok, model çağrısı yok, alt ajan yok.
- **Dosya yolu:** gönderimdeki `karadul/reconstruction/{output_formatter,report_generator}.py` depoda `karadul/core/` altında; yazılan dosyalar onlar (`reconstruction/` altında bu adlarla dosya yok).

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 1 | Okuma + yeniden oynatma yöntemi | bitti (ön kayıtta) | — |
| 2 | Ön kayıt (`on_kayit_CA_D.md`) | yazıldı | `dcdc9fb3` |
| 0 | Taban kolu (kod yazılmadan önce, 12:41–12:45) | bitti | — (koşu kökünde) |
| 3 | `report.json` `output_tree` + `report.html` "Output Tree" kartı | bitti | `ebc0e095` |
| 4 | README "Output Tree Layout" | bitti | `dd70592f` |
| 5 | `compile_commands.json` `directory` (A-43 Ç-4) | bitti | `3b9537b8` |
| 5b | Testler (16) + ölçüm betiği + `test_ca_a_yol` yaması | bitti | `952fc5e8` |
| 6 | Küçük sınama (cat, iki düzen + eski) | bitti: tuttu | (bu belge) |
| 7 | S8 + Ollama, iki düzen (H1–H5) | bitti: H1–H4 tuttu; H5'in eksiksizlik hükmü tuttu, kayıt sayısı beklentisi TUTMADI (ön kayıttaki aritmetik yanlış) | `e5bcba9e` (belge) |
| 8 | Mutasyon | bitti: ÇA-D 18 / 18; altı eski tanım 115 / 115, bayat metin yok | `98472a66`, `0793cf81` |
| 7b | README dil ağacı açıklaması düzeltildi (Go sınıf düzeyi, ObjC kategorisi); ölçüm son kodla yeniden koşuldu (13:11–13:14), sayılar aynı | bitti | `69c88a7a` |
| 9 | Tam takım | bitti: son kod `0793cf81`'de 12 036 geçti / 48 atlandı / 0 kaldı (yamalı kopyayla); yamasız `test_ca_a_yol.py` 65 geçti / 1 kaldı | (bu commit) |

## Yeniden oynatma yöntemi (`scripts/measurement/rapor_agac_olc.py`)

1. **Proje:** `dizin_olc.oynat` (değiştirilmeden içe aktarıldı) her girdinin kayıtlı `reconstructed/annotated`'ından `CProjectBuilder`'ı iki düzende kurar → `CAD/proje/{kume,ad}/<anahtar>/proje`. Kurucunun çalışma yolu iki düzende de `CAD/oynat/<anahtar>/proje` (bu yüzden kurucunun yazdığı `directory` bu yoldur: "eski kök").
2. **Gölge çalışma alanı** `CAD/golge/<düzen>/<anahtar>/ws`: kayıtlı çalışma alanının aşama dizinleri sembolik bağ; `reconstructed/` gerçek dizin, içindeki dosyalar kopya (`Workspace.load_artifact` çözülen yolun aşama dizininde kalmasını şart koşuyor: bağ "Path traversal" hatası verdi), alt dizinler bağ; kurulan proje biçimlemenin süresince `reconstructed/project`'e taşınır (gerçek dizin), sonra geri. Neden: Python 3.12'de `Path.rglob` bağlı alt dizine inmiyor; biçimleyicinin dil / "yalnız C" sınaması (`_detect_language` "unknown" → `rglob("*.c")`, `_reconstructed_is_c_only`) yalnız `project`'i görmeli. İlk denemede `project` de bağdı ve biçimleyici genel dala düştü (5 dosya; düzeltildi, o koşu atıldı). Kayıtlı koşuda da karar C dalıydı; her koşunun `src_files` sayısı proje dosya sayısına eşit (aşağıda "proje → out/src").
3. `PipelineResult.from_dict(reports/pipeline_result.json)` + `Workspace(workspace_dir=gölge)` + `OutputFormatter.format_output(CAD/kollar/<kol>/<düzen>/<anahtar>/out)`. Özet `CAD/ozet/<kol>/<düzen>/<anahtar>/`: her dosyanın sha256'sı, izinli dört dosyanın kopyası, `sonuc.json` (H4 bayat yol taraması, H5 `dizin_olc.indeks_denetle(out/src)`, proje ↔ `out/src` dosya dosya kıyas, dil ağacı diskte / dizinde). `out/` özetten sonra silinir (diskte aynı anda en çok iki proje kolu + bir `out/`).
4. Her koşudan sonra ANA girdi kökünde koşudan yeni dosya yok mu: `find <girdi kökü> -newer <işaret>` (her koşunun `sonuc.json`'ında `girdi_kokunde_yeni_dosya`; 58 / 58 koşuda 0).
5. **Kollar:** `taban` (taban `9d183b94`'ün biçimleyicisi, ürün dosyalarında `git status` temizken; 12:41–12:45), `taban2` (A/A, cat), `sonra` (ilk ölçülen ürün kodu `3b9537b8`, 12:49–12:52, özetleri `ozet/ilk_olcum_3b9537b8/`; son kod `0793cf81` ile 13:11–13:14 yeniden, `ozet/sonra/` ve `ozet/kiyas_*.json` bunun), `eski` düzeni (ANA cat'in kendi dizinsiz projesi; H3'ün gerçek girdisi). İki `sonra` koşusunun her sayısı aynı (yalnız Ollama `ad` README'sinde dil ağacı açıklamasının metni değişti). Yük altında: `uptime` 12:39 7,56 / 6,08 / 6,08; 12:49 6,62; 12:52 6,70; 13:11 6,41; 13:14 6,91. Biçimleme süresi (tek ölçüm, hüküm yok): Ollama taban `kume` 23,4 sn / sonra 21,5 sn; `ad` 21,3 / 18,7 sn.
6. **Kıyas (`kiyas`):** izinli dört dosya dışında sha256 farkı; `report.json` `generated_at` dışında JSON anahtar kıyası; `report.html` zaman damgası maskelenip satır farkı (difflib; yalnız ekleme mi); README `Generated by …` satırı dışında satır farkı; `compile_commands.json` kayıt kayıt (`directory` dışı alanlar) + bayt düzeyi (yeni kök eskisiyle değiştirilince metin tabanla aynı mı).

**Yeniden oynatmanın sadakati (bilgi):** taban kolunun cat `out/` dosya listesi ANA'nın gerçek `out/`'uyla iki dosya dışında aynı: ANA'da `src/analysis/algorithms.md` var (kayıtlı yeniden oynatma algoritma sonucunu vermiyor; ÇA-B'nin bilinen farkı), yeniden oynatmada `src/function_index.json` var (ANA ÇA-B'den önce).

## Kalem 6 — küçük sınama (A-42; cat, 12:47–12:49)

(a) taban A/A: `report.json` anahtar farkı 0, HTML ve README eklenen satır 0, öbür dosyalar bayt eşit (yalnız zaman damgası). (b) taban ↔ sonra (`kume` ve `ad`): değişen tam olarak izinli dört dosya; `report.json` yalnız `output_tree` anahtarı; HTML 1 satır, README 17 (`kume`) / 18 (`ad`) satır tek blokta eklendi; `compile_commands.json` 109 / 109 kayıtta yalnız `directory`. (c) `output_tree.sayim` = dizin `sayim` (iki düzen). (d) `directory` = `out/src`, bayat yollu dosya 1 → 0. (e) `eski`: üç raporda da bölüm yok; fark yalnız `compile_commands.json` `directory`. Hepsi tuttu; büyük ölçüme geçildi.

## Kalem 7 — tam ölçüm (S8'in 8'i + Ollama kabul, iki düzen; `ozet/tam_kos.sh`; `ozet/kiyas_taban_sonra_{kume,ad,eski}.json`)

| Girdi | `out/` dosya (`kume` / `ad`) | H1 izinli dışı değişen (`kume` / `ad`) | README eklenen satır (`kume` / `ad`) | `compile_commands` kayıt: `directory` değişen / öbür alan | H4 bayat yollu dosya önce → sonra | H5 kayıt / dosyalı / diskte yok / başlık tutmuyor | proje → `out/src` eksik / farklı |
|---|---|---|---|---|---|---|---|
| debian/cat | 143 / 143 | 0 / 0 | 17 / 18 | 109: 109 / 0 | 1 → 0 | 296 / 296 / 0 / 0 | 0 / `compile_commands.json` |
| debian/sort | 300 / 300 | 0 / 0 | 17 / 18 | 247: 247 / 0 | 1 → 0 | 625 / 625 / 0 / 0 | 0 / aynı |
| debian/tree | 150 / 150 | 0 / 0 | 17 / 18 | 120: 120 / 0 | 1 → 0 | 250 / 250 / 0 / 0 | 0 / aynı |
| debian/sqlite3 | 463 / 463 | 0 / 0 | 17 / 18 | 434: 434 / 0 | 1 → 0 | 1 144 / 1 144 / 0 / 0 | 0 / aynı |
| debian/htop | 666 / 666 | 0 / 0 | 17 / 18 | 613: 613 / 0 | 1 → 0 | 1 148 / 1 148 / 0 / 0 | 0 / aynı |
| debian/tmux | 1 960 / 1 960 | 0 / 0 | 17 / 18 | 1 925: 1 925 / 0 | 1 → 0 | 2 588 / 2 588 / 0 / 0 | 0 / aynı |
| debian/zstd | 1 124 / 1 124 | 0 / 0 | 17 / 18 | 1 089: 1 089 / 0 | 1 → 0 | 1 444 / 1 444 / 0 / 0 | 0 / aynı |
| mac/tmux | 2 638 / 2 638 | 0 / 0 | 17 / 18 | 2 590: 2 590 / 0 | 1 → 0 | 2 821 / 2 821 / 0 / 0 | 0 / aynı |
| **mac/Ollama** | 13 259 / 13 463 | 0 / 0 | 17 / 23 | 13 157: 13 157 / 0 | 1 → 0 | **13 693 / 13 688 / 0 / 0** (+ `dosya: null` 5) | 0 / aynı (proje dosyası `kume` 13 254, `ad` 13 458) |

- **H1 tuttu (8 / 8 S8 `kume`; ek: Ollama `kume` ve 9 girdinin `ad` kolu, 18 / 18):** taban ↔ sonra değişen dosya her girdide tam olarak `README.md`, `report.html`, `report.json`, `src/compile_commands.json`; izinli dışı değişen **0**, yalnız bir kolda dosya 0. `report.json`: yeni anahtar yalnız `output_tree`, giden 0, değişen 0 (`generated_at` dışında). `report.html`: tek eklenen satır (tek blok), silinen / değişen satır 0. README: eklenen satırlar tek blokta (`kume` 17, `ad` S8 18, Ollama `ad` 23: dil ağacı satırları), silinen / değişen 0. `compile_commands.json`: her kayıtta yalnız `directory`; yeni kökü eskisiyle değiştirince metin tabanla **bayt eşit** (18 / 18; biçimleyicinin yeniden yazımı kurucunun biçimini koruyor). Kaynaklar, başlıklar, `function_index.json`, `naming_map.json`, `dependency_graph.json` bayt eşit.
- **H2 tuttu (18 / 18):** `report.json` `output_tree.sayim` her girdide dizinin `sayim`'ındaki seçili alanlarla eşit; `duzen` eşit; `dizin_dosyasi` `src/function_index.json`; HTML kartındaki ve README tablosundaki her değer aynı; fazladan alan yok. Değerler ön kayıttaki tabloyla birebir (ör. Ollama `ad`: 13 688, 13 157, 290, 11 469, 232, 68, 180, 0, 0; `kume`: 13 688, 13 157, 86, 1 015, 0, 0, 126, 0). `dusus_nedeni` 18 / 18'de yok (beklenen).
- **H3 tuttu:** birim testleri (dizinsiz, okunamayan, tanınmayan şema: bölüm yok, son ikisinde uyarı) + gerçek eski çalışma alanı (ANA cat'in ÇA-B'den önceki projesi): `report.json`'da anahtar yok, HTML'de kart yok, README'de bölüm yok; bu kolda taban ↔ sonra farkı yalnız `compile_commands.json` `directory` (109 / 109) ve zaman damgaları.
- **H4 tuttu:** sonra kolunda `directory` = `out/src`'nin mutlak yolu 19 / 19 (S8 8 + Ollama, iki düzen + eski); `out/src` altında eski kökün metnini taşıyan dosya **önce 1 (her girdide `compile_commands.json`) → sonra 0**. Başka kopyalanmış dosyada mutlak yol yok (ön kayıttaki ANA taraması: `.vscode/*.json` ve `.clangd` `${workspaceFolder}` / göreli; düzeltilemeyen dosya 0).
- **H5:** eksiksizlik hükmü **tuttu**: Ollama `ad` dizinin dosyalı 13 688 kaydının her biri `out/src`'de var ve o adresin `// Address:` başlığını taşıyor (diskte yok 0, başlık tutmuyor 0, `agac_oku` ↔ dizin yolu farklı adres 0); projenin 13 458 dosyasının hepsi `out/src`'de (eksik 0), farklı yalnız `compile_commands.json` (H4). `include/`'da 290 dosya, 227'si dil dizini başlığı (`<grup>__….h`); dil ağaçları dizin kayıtlarından ve diskten aynı: `go/` 10 452 dosya / 221 dizin, `objc/` 150 / 6. S8'in 8'i aynı kuralla (eksik 0, diskte yok 0). **Kayıt sayısı beklentisi TUTMADI:** ön kayıtta "kayıt 13 688, `dosya` dolu 13 683, `null` 5" yazdım; ölçülen kayıt **13 693** = dosyalı **13 688** + `null` 5. Hata ön kaydın aritmetiğinde (gönderimdeki "13 688 kayıt" `sayim.fonksiyon`'dur, yani dosyalı kayıt; ÇA-B tablosu da "`dosya: null` 5"i ayrıca sayar). Ürünle ilgisi yok; beklenti silinmedi.
- `out/` dosya sayısı iki kolda aynı (yeni dosya yok); biçimleyicinin uyarı listesi 19 / 19'da boş.

### README'nin yeni satırları (örnek; `ozet/sonra/<düzen>/<anahtar>/README.md`)

`kume` (debian/cat) — yapı dökümünün arkasına eklenen 17 satır:

```
## Output Tree Layout

| Field | Value |
|-------|-------|
| Layout (`duzen`) | `kume` |
| Function index | `src/function_index.json` |
| Functions (`fonksiyon`) | 296 |
| Files (`dosya`) | 109 |
| Directories (`dizin`) | 18 |
| Files named from a recovered name (`adi_addan_gelen_dosya`) | 6 |
| Collision suffixes (`cakisma_eki`) | 0 |
| Shortened names (`kisaltma`) | 0 |
| Longest path (characters) (`en_uzun_yol`) | 39 |
| Index names not found in code (`ad_kodda_yok`) | 2 |

Find a function by its address: `src/function_index.json` maps each address (`adres`) to its file (`dosya`).
```

`ad` (Ollama) — aynı tablo (`dizin` 290, `adi_addan_gelen_dosya` 11469, `cakisma_eki` 232, `kisaltma` 68, `en_uzun_yol` 180, ek satır `Functions moved out of merged files (birlesik_dosyadan_cikan) | 0`) ve dil ağaçları:

```
Language trees (directories from the recovered names):

- `src/src/go/` — Go: directory = package class, then the Go package path; file = function: 10452 files in 221 directories
- `src/src/objc/` — Objective-C: directory = class (a category in `cat-<category>/`), file = method: 150 files in 6 directories
```

(İlk sürümde Go satırı "directory = Go package path" diyordu; Ollama'nın dizini `go/<sınıf>/<paket yolu>` (`go_sinif_dizini: true`) olduğu için eksik anlatıyordu: `69c88a7a` sınıf düzeyini dizin dosyasının `go_sinif_dizini` alanına bağladı.)

İki düzeyli döküm (`_output_tree_lines`) değişmedi: `go/` üçüncü düzeyde (`out/src/src/go`) olduğu için dökümde hiç görünmüyordu; sayısı yeni bölümde.

### `dusus_nedeni`'nin görünüşü (birim testi `test_dusus_nedeni_uc_yerde_gorunur`; gerçek girdide düşüş yok)

- `report.json`: `"output_tree": {"duzen": "kume", "dizin_dosyasi": "src/function_index.json", "sayim": {…}, "dusus_nedeni": "ad_plani_kurulamadi:RuntimeError: deneme"}`.
- `report.html`: kartın başında `<p class="fail">The requested layout was not applied: the tree uses layout <code>kume</code>.</p>` ve tabloda `Layout fallback (dusus_nedeni)` satırı.
- README: `| Layout fallback (`dusus_nedeni`) | `ad_plani_kurulamadi:RuntimeError: deneme` |` satırı ve tablonun altında `**The requested layout was not applied** (`dusus_nedeni` above): the tree uses layout `kume`.`

## Kalem 8 — mutasyon (12:55–12:57)

`scripts/measurement/mutation_specs_ca_d.json`, 18 mutant, **18 / 18 öldü** (ilk 17'si 12:55'te `ozet/mutant_ca_d.log`; Go sınıf düzeyi mutantı eklendikten sonra 18'i son kodla `ozet/mutant_ca_d_son.log`): `dusus_nedeni`'nin bölüme girmemesi, Go sınıf düzeyinin dizin söylemese de anılması, dizinde olmayan alanın 0 yazılması (sahte sayı), şema denetimi, dizinsizken boş bölüm, dizin dosyası yolu, HTML kartının her zaman basılması, HTML / README'de `dusus_nedeni`, README bölümünün çağrılmaması, adres satırı, dil ağacı dizin sayısı, dil ağacının `kume`'de de yazılması, `directory`'nin çevrilmemesi, düzeltmenin yanlış dizinde aranması, kanıt denetimi (dosya yok), iki farklı `directory`, `arguments`. Mutasyondan sonra ürün dosyalarında `git diff` temiz.

**Eski tanımlar** (`karadul/core/output_formatter.py` ya da `report_generator.py`'ye bakan; `ozet/mutant_eski.sh`, `ozet/mutant_<ad>.log`):

| Tanım | Sonuç |
|---|---|
| `mutation_specs_adim3_bicimlendirici.json` | 8 / 8 öldü |
| `mutation_specs_cikti_kucuk_hatalar.json` | 27 / 27 öldü |
| `mutation_specs_p07.json` | 22 / 22 öldü |
| `mutation_specs_p18.json` | 13 / 13 öldü |
| `mutation_specs_puv6a.json` | 20 / 20 öldü |
| `mutation_specs_temiz_harita.json` | 25 / 25 öldü |

Bayatlayan `find` metni yok (bu paket var olan satırları değiştirmedi; yalnız ekleme ve iki çağrıya isteğe bağlı argüman).

## Uygulama (ne yazıldı, nerede)

- `karadul/core/output_formatter.py`:
  - Sabitler `OUTPUT_TREE_COUNT_FIELDS` (rapora giden `sayim` alanları; ölçüm betiği de bunları içe aktarıp ön kayıttaki listeyle eşitliğini denetliyor), `OUTPUT_TREE_COUNT_LABELS`, `_COMPILE_COMMANDS_FILE`, `_COMPILE_COMMANDS_TEXT_FIELDS`. Dizin dosyasının adı kurucunun `FUNCTION_INDEX_NAME`'inden, şema / düzen / dil dizini adları çekirdekten (`SEMA`, `DUZEN_AD`, `DIL_GO/OBJC/SWIFT`, `KAYNAK_KOKU`) içe aktarılıyor (işlev içinden; yeniden tanım yok).
  - `_read_output_tree(src_dir)`: kopyalanan `function_index.json` → `{"section", "language_trees"}` ya da `None`; okunamazsa / şema tanınmazsa uyarı, bölüm yok.
  - `_format_clean`: bölüm bir kez okunur; `report.json`'a (`_build_report_json(output_tree=…)`, en sona), `ReportGenerator(…, output_tree=…)`'a ve `_build_readme(…, output_tree=…)`'e verilir. Üçünde de argüman isteğe bağlı; verilmezse çıktı eskisiyle aynı.
  - `_output_tree_readme_lines`: README bölümü (yapı dökümünün arkasında, aday dosyaları bölümünün önünde).
  - `_copy_project_tree` → `_rebase_compile_commands(src_dir)`: kural ve kanıt koşulu yukarıda (H4); kanıt yoksa dokunmaz, uyarı yazar (`FormatResult.warnings`).
- `karadul/core/report_generator.py`: `ReportGenerator.__init__`'e anahtar sözcüklü `output_tree`; `generate_html` istatistik kutularının arkasına `_output_tree_section()` (yalnız bölüm varken; yoksa satır da eklenmez).
- Çalışma alanının raporları (`ReportStage` → `reports/report.{json,md,html}`, `karadul/reporting/`) **değişmedi**: `out/` altında `report.md` yok (9 / 9), hüküm 3'ün `out/` karşılığı yalnız `report.html`; tasarım §9.4 de yalnız `report.json` + `report.html` diyor. Çalışma alanı raporlarına aynı bölüm gerekiyorsa (arayüz o raporları gösteriyorsa) ayrı kalem: `ReportStage` biçimleyiciden önce koştuğu için dizini `reconstructed/project/function_index.json`'dan okumalı ve yol çalışma alanına göre yazılmalı.
- `--format raw` dalına dokunulmadı (bütün çalışma alanını kopyalıyor; oradaki `compile_commands.json` çalışma alanının kendi projesini gösteriyor).

## Yama (uygulanmadı)

`docs/arge/2026-11-23_dalga1/yamalar/CAD__test_ca_a_yol.py.patch`: `TestSaflik::test_cekirdek_urunden_cagrilmiyor` çekirdek modülün adının yalnız `cikti_agaci.py` ve `c_project_builder.py`'de geçmesine izin veriyor; biçimleyici dizin dosyasını okurken çekirdeğin sabitlerini içe aktarıyor (sabitleri kopyalamak tek tanım kuralını bozardı). Yama izinli kümeye `output_formatter.py`'yi ekler (açıklama satırıyla). `git apply --check` geçiyor. Tam takım yamalı kopyayla koşuldu (aşağıda); yamasız dosyanın tek kırmızısı bu test.

## Sonraki paketler için notlar

**ÇA-E (ölçüm araçları):**
1. Biçimleyiciyi yeniden oynatacak her araç için iki tuzak: (a) çalışma alanı bağlarla kurulursa `Workspace.load_artifact` "Path traversal" verir (çözülen yol aşama dizininin dışına düşüyor) → aşama dizinindeki dosyaları kopyala; (b) Python 3.12'de `Path.rglob` bağlı alt dizine inmez → biçimleyicinin "yalnız C" sınaması `reconstructed/project` gerçek dizin değilse genel dala düşer (sessizce 5 dosyalık çıktı). `rapor_agac_olc.golge_kur` + `bicimle` ikisini de çözüyor.
2. `s8_esitlik.py` temiz çıktıyı kıyaslıyorsa: `report.json`'da yeni `output_tree` anahtarı, README'de yeni bölüm, `report.html`'de yeni kart; `compile_commands.json`'un `directory`'si artık `out/src`'nin mutlak yolu (önceden çalışma alanının `reconstructed/project`'i); iki durumda da koşu köküne bağlı, kök öneki eşitlenerek kıyaslanmalı (ÇA-C doğrulamasındaki gibi).
3. Rapor sayılarının dizinle eşitliği `rapor_agac_olc.h2_denetle` ile her koşuda denetlenebilir (README / HTML ayrıştırıcıları betikte).

**ÇA-F (arayüz):**
1. Düzen ve sayım için tek kaynak `out/report.json` → `output_tree` (alan adları dizin dosyasındakiyle aynı) ya da doğrudan `out/src/function_index.json`. `dusus_nedeni` varsa istenen düzen uygulanmamıştır: arayüz bunu görünür yazmalı (rapor ve README yazıyor).
2. Arayüz çalışma alanının `reports/report.html`'ini gösteriyorsa yeni kart orada YOK (bu paket yalnız temiz çıktının raporlarını bağladı; yukarıdaki not).
3. Dil ağacı sayıları `sayim`'da yok; README dizin kayıtlarından sayıyor (`_read_output_tree` → `language_trees`). Arayüz aynı sayıyı gösterecekse aynı işlevi kullanmalı.

## Kalem 9 — tam takım

`ozet/tam_takim.sh`: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider --ignore=tests/test_ca_a_yol.py`, worktree kökünden, ORTAK_D1 §6'nın geçici bağlarıyla (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` ×3, `sigs_macos_system.json`, `scripts/node_modules`; commit'lenmedi, koşudan sonra kaldırıldı, kaldırıldığı denetlendi). `test_ca_a_yol.py`'nin yerine yamalı kopyası (`tests/test_cad_yamali_ca_a_yol.py`, yama `patch` ile kopyaya uygulandı; koşudan sonra silindi) koşuldu; yamasız dosya ayrıca tek başına koşuldu.

| Koşu | Ölçülen commit | Sonuç | Süre / yük |
|---|---|---|---|
| ilk (kalem 7b'den önce) | `98472a66` | 12 036 geçti / 48 atlandı / 0 kaldı (152 seçilmedi); yamasız `test_ca_a_yol.py` 65 / 1 kaldı | 645,6 sn; `uptime` 4,65 → 5,60 (yük altında) |
| **son** | **`0793cf81`** | **12 036 geçti / 48 atlandı / 0 kaldı** (152 seçilmedi); yamasız `test_ca_a_yol.py` **65 geçti / 1 kaldı** (`TestSaflik::test_cekirdek_urunden_cagrilmiyor`) | 656,5 sn (13:14:48–13:25:46); `uptime` 6,24 → 6,92 (yük altında; başka ajanların tam takımı da koşuyordu) |

- Yamasız tam takımın karşılığı: 12 035 geçti / 48 atlandı / **1 kaldı** (beklenen tek kırmızı: yamanın düzelttiği saflık testi). Yama uygulanınca 12 036 / 48 / 0.
- **Taban: beklenen.** `DURUM.md`'de `9d183b94`'ün birleşik tam takımı yazılı değil (son yazılı sayı `42a6124a`'nın 11 905 / 28 / 0'ı; ondan sonra GK-E1, ÇA-C, GK-D4, GK-VT1 … main'e girdi). Bu paketin yeni testleri **16** (`tests/test_ca_d_rapor.py`; 3'ü parametreli tek test); var olan testlerin sayısı değişmedi. Buna göre taban 12 036 − 16 = 12 020 geçti / 48 atlandı olmalı (benim koşumdan çıkarılmış sayı; bağımsız ölçüm değil).
- Ölçümden sonra (`ozet/tam_takim_git_status.txt`) worktree'de yalnız bu ilerleme dosyası değişmişti.

## Kapanış

- **İlk satır:** S8'in 8 çıktısında `kume` düzeninde sayılan dört dosyanın (README, `report.json`, `report.html`, `compile_commands.json`) dışında değişen dosya **0** (8 / 8; Ollama ve `ad` kolu dahil 18 / 18); rapor sayıları = dizin `sayim`'ı **18 / 18** (iki düzen, S8 + Ollama; `report.json`, HTML ve README'de); bayat yol taşıyan kopyalanmış dosya **1 → 0** (her girdide `compile_commands.json`; 19 / 19 kol).
- **Ön kayıt** `dcdc9fb3`. Tuttu: H1 (8 / 8 + 10 ek), H2 (18 / 18), H3 (birim testleri + gerçek eski çalışma alanı), H4 (19 / 19; başka bayat dosya 0), H5'in eksiksizlik hükmü (Ollama `ad`: diskte yok 0, başlık tutmuyor 0, projede olup `out/src`'de olmayan 0), H6 (18 / 18; eski altı tanım 115 / 115), küçük sınama (a)–(e). **Tutmadı:** H5'in kayıt sayısı satırı (beklenen "kayıt 13 688, dosyalı 13 683, `null` 5"; ölçülen kayıt 13 693 = dosyalı 13 688 + `null` 5; hata ön kaydın aritmetiğinde, ürünle ilgisi yok).
- **Yeniden oynatma:** gölge çalışma alanı + `PipelineResult.from_dict` + `OutputFormatter.format_output`; proje `dizin_olc.oynat` ile (yöntem yukarıda). Kurulan 18 dizin dosyası ÇA-C'nin `ozet/indeks_{kume,ad}/`'deki dizinleriyle bayt eşit (18 / 18; H2'nin beklenen değerlerinin kaynağı).
- **Ölçülmeyen / doğrulanmayan:** gerçek girdide düşüş (`dusus_nedeni`) yok: görünüşü yalnız birim testiyle; Swift dil ağacı gerçek girdide 0 örnekli; ObjC kategorisi gerçek girdide 0 örnekli (açıklama satırı çekirdeğin kuralından); çalışma alanı raporları (`reports/report.{json,md,html}`) bağlanmadı; `--format raw` dalı; Windows yolları (`os.sep` kullanıldı, sınanmadı); süreye etki (tek ölçüm, yük altında; hüküm yok).
- **Koşu kökü** `~/karadul_olcum/runs/dalga1-2026-11-23/CAD/`: ara ürünler silindi — `proje/` 422 MB, `golge/` 11 MB (ANA'ya bağlar + kopya küçük dosyalar; bağlar silindi, hedefleri değil), `kollar/` 4 KB, `oynat/` 0 B: toplam ≈ 433 MB. Kalan yalnız `ozet/` **79 MB** (kıyas / sayım JSON'ları, günlükler, betikler `tam_kos.sh` / `mutant_eski.sh` / `tam_takim.sh`, her kolun dosya özetleri ve izinli dört dosyanın kopyaları, 18 dizin dosyası `indeks_{kume,ad}/`, ilk ölçüm `ilk_olcum_3b9537b8/`, ilk tam takım `ilk_tam_takim_98472a66/`). Dizin dosyaları ve README kopyaları ad taşır: depoya girmez. Boş alan 13:26'da 271 GB.
- **Commit'ler:** `dcdc9fb3` ön kayıt; `ebc0e095` `report.json` + HTML; `dd70592f` README; `3b9537b8` `directory`; `952fc5e8` testler + ölçüm betiği + yama; `e5bcba9e` ölçüm belgesi; `98472a66` mutasyon tanımı; `69c88a7a` dil ağacı açıklaması; `0793cf81` mutant; son commit bu kalem.

## PAKET BİTTİ
