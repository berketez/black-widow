# ÇA-B — dizin dosyası her düzende (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAB.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.2; girdi sözleşmesi `cikti/CA-A.md` "ÇA-B için notlar"; bugünün koşulları `ORTAK_D1.md` §10. Sert son 2026-11-30 12:20.

## Ortam

- Dal `worktree-agent-a2e563e2bb4c3ad4e`; başlangıçta HEAD `98462fd7` idi, `git merge --ff-only 1d90a683` ile tabana gelindi.
- `PYTHONPATH=$PWD python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si. Bütün koşular worktree kökünden `PYTHONPATH=$PWD`, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAB/`. Ghidra yok, ikili çalıştırılmadı, ağ yok, model çağrısı yok.

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 1 | Ön kayıt (`on_kayit_CA_B.md`) | yazıldı | `f12caeff` |
| 2a | Okuyucu: `cikti_agaci.koken_kayitlari_kur` (saf) + `c_project_builder._read_name_records` (dosya okuma) | bitti | `1e8aa80f` (çekirdek), `3a9b2806` (kurucu) |
| 2b | Dizin yazımı (`_build_function_index`), `_check_placement` dizin denetimi, iki sayaç | bitti | `3a9b2806` |
| 2c | Testler (`tests/test_ca_b_dizin.py`, 23) + ölçüm betiği (`scripts/measurement/dizin_olc.py`) + CA-A saflık testi yaması | bitti | `e5930fda` |
| 3 | Küçük sınama (cat) | bitti: H1 / H2 / H4 tuttu; H5 TAHMİN'i TUTMADI (2; neden ayrıldı, aşağıda) | `cdb307bd` |
| 4 | 8 + Ollama (H1–H5) + okuyucu kıyası + ÇA-A'nın öbür beş girdisi | bitti: H1–H4 9 / 9 tuttu; H5 TUTMADI (S8'de 14, hepsi `doğrulanmadı`; uygun etiketli 0); H-ek-1 14 / 14 kök fark 0 | (bu commit) |
| 5 | Mutasyon | bitti: 14 / 14 öldü; eski tanımlar aşağıda | (bu commit) |
| 6 | Tam takım | bitti: 11 812 geçti / 28 atlandı / 1 kaldı (beklenen tek kırmızı: yamalı test) | (bu commit) |

## Taban yeniden oynatması (kod değişmeden önce; 10:34)

`dizin_olc.py oynat --kol taban` taban commit'inin (`1d90a683`) ürün koduyla (ürün dosyalarında `git status` temizken) koşuldu: dokuz girdinin dokuzunda kurulum başarılı, `functions_total` = ANA raporundaki `project_functions_total` (cat 296, sort 625, tree 250, sqlite3 1 144, htop 1 148, debian/tmux 2 588, zstd 1 444, mac/tmux 2 821, Ollama 13 688). Süre: Ollama 14,9 sn, S8 toplam ≈ 10 sn (yük altında: `uptime` 5,11 → 5,95). Çıktı `CAB/taban/<anahtar>/proje`, sonuçlar `CAB/ozet/oynat_taban.json`.

Yöntem notu: iki kol da AYNI çalışma yoluna (`CAB/oynat/<anahtar>/proje`) kurulup kendi dizinine taşınıyor; böylece mutlak yol taşıyan `compile_commands.json` ve `.vscode/c_cpp_properties.json` kollar arasında aynı ve "bilinen fark" listesi gerekmiyor.

## Kalem 3 — küçük sınama (A-42; `debian/coreutils/cat`, 10:3x)

| Beklenti (ön kayıt) | Ölçülen | Hüküm |
|---|---|---|
| taban ↔ sonra yalnız `function_index.json` farkı | 137 ↔ 138 dosya; değişen 0, yalnız tabanda 0, yalnız sonrada `function_index.json` | tuttu |
| dizinde işlev 296 = `functions_total` | 296 = 296; `dosya` dolu 296, `null` 0 | tuttu |
| her kaydın dosyası diskte, başlık tutuyor | diskte olmayan 0, başlığı tutmayan 0 | tuttu |
| çekirdekle çapraz denetim | `agac_oku` 296 adres; yolu farklı 0; sayım farkı yok | tuttu |
| `ad_kodda_yok` 0 (TAHMİN) | **2** (uygun etiketli 0) | **TUTMADI** |

**`ad_kodda_yok` = 2'nin nedeni (ayrıldı):** iki kayıt da c_namer'ın `doğrulanmadı` etiketli, `on_ad:elf_onyuk` kanallı adı: `00103340` → `_start` (birimin kodundaki tanım `entry`, `src/main.c`) ve `0010340c` → `__do_global_dtors_aux` (koddaki tanım `_FINI_0`). Ghidra bu iki işleve decompile anında ad vermiş; c_namer'ın `FUN_<adres>` anahtarlı kaydı koda hiç uygulanmamış. Ürünün biçimleyicisi de aynı iki kaydı `out/naming_map.json` `candidates`'e `not_in_code` gerekçesiyle koyuyor. Yani denetim doğru çalışıyor; ön kayıttaki TAHMİN uygun olmayan (eşik altı / `doğrulanmadı`) kayıtları hesaba katmamıştı (ÇA-A'nın köken kıyası yalnız uygun kümeyi karşılaştırmıştı). Uygun etiketli kayıtlarda `ad_kodda_yok` 0. Beklenti silinmedi.

**Büyük ölçüme geçme kararı:** H1–H4'ün küçük sınaması tuttu; H5'in sapması kuraldan değil tahminden ve nedeni ölçümle gösterildi (biçimleyiciyle aynı iki adres). Büyük ölçüm H5'i sayı olarak ölçecek; ek olarak her girdide `ad_kodda_yok` adresleri biçimleyicinin `not_in_code` adresleriyle karşılaştırılıyor (`dizin_olc.py` `bicimleyici_kiyasi`).

## Kalem 4 — tam ölçüm (10:42–10:46; ölçülen kod `e5930fda`; yük altında: `uptime` 9,34 → 10,62)

Komutlar: `dizin_olc.py oynat --kol sonra` (`PYTHONHASHSEED=0`), `oynat --kol sonra2` (`PYTHONHASHSEED=12345`), `kiyas --taban taban --sonra sonra --ikinci sonra2`. Çıktı `CAB/ozet/kiyas.json` (+ `.log`), `oynat_sonra*.json`. Kurulum süresi (yük altında): Ollama 21,0 sn (taban 14,9 sn), S8'in sekizi toplam ≈ 16 sn. Süre hükmü yok.

| Girdi | H1 değişen / yalnız-sonra | işlev (dizin) = `functions_total` | `dosya: null` | diskte yok / başlık tutmuyor | H3 (tohum 0 ↔ 12345) | H4 yolu farklı adres / sayım farkı | `ad_kodda_yok` (uygun) | biçimleyicide de `not_in_code` | dizin baytı | `project_named_files` |
|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 0 / `function_index.json` | 296 = 296 | 0 | 0 / 0 | eşit | 0 / yok | 2 (0) | 2 / 2 | 90 377 | 6 |
| debian/sort | 0 / aynı | 625 = 625 | 0 | 0 / 0 | eşit | 0 / yok | 2 (0) | 2 / 2 | 189 011 | 6 |
| debian/tree | 0 / aynı | 250 = 250 | 0 | 0 / 0 | eşit | 0 / yok | 2 (0) | 2 / 2 | 73 933 | 4 |
| debian/sqlite3 | 0 / aynı | 1 144 = 1 144 | 0 | 0 / 0 | eşit | 0 / yok | 2 (0) | 2 / 2 | 347 805 | 4 |
| debian/htop | 0 / aynı | 1 148 = 1 148 | 0 | 0 / 0 | eşit | 0 / yok | 1 (0) | 1 / 1 | 349 661 | 369 |
| debian/tmux | 0 / aynı | 2 588 = 2 588 | 0 | 0 / 0 | eşit | 0 / yok | 3 (0) | 3 / 3 | 789 415 | 4 |
| debian/zstd | 0 / aynı | 1 444 = 1 444 | 0 | 0 / 0 | eşit | 0 / yok | 2 (0) | 2 / 2 | 438 555 | 10 |
| mac/tmux | 0 / aynı | 2 821 = 2 821 | 0 | 0 / 0 | eşit | 0 / yok | 0 (0) | — | 873 657 | 1 |
| mac/Ollama (kabul) | 0 / aynı | 13 688 = 13 688 | 5 (`agacta_adres_basligi_yok`) | 0 / 0 | eşit | 0 / yok | 0 (0) | — | 8 159 935 | 1 015 |

- **H1 tuttu (9 / 9):** taban ile sonra arasında `function_index.json` dışında değişen dosya 0, yalnız tabanda dosya 0; yalnız sonrada tam olarak `function_index.json`. Karşılaştırılan dosya sayısı (taban) cat 137 … Ollama 13 253 (bütün proje ağacı: kaynak, başlık, derleme dosyaları, `.vscode`, `.clangd`, `README.md`, `analysis/`).
- **H2 tuttu (9 / 9):** `sayim.fonksiyon` = `dosya` dolu kayıt sayısı = `functions_total`; her kaydın dosyası diskte, o adresin `// Address:` başlığını taşıyor; tekrarlanan adres 0; liste adres sırasında.
- **H3 tuttu (9 / 9):** iki koşuda (tohum 0 ve 12345) dizin dosyası sha256 eşit.
- **H4 tuttu (9 / 9):** `agac_olc.agac_oku` (ağaçtaki adres başlıklarından) ile dizinin adres → `dosya` eşlemesi adres adres aynı; `sayim`'ın fonksiyon / dosya / dizin / adı addan gelen / birleşik / en uzun yol alanları çekirdeğin `agac_sayimi`'yle aynı. Ollama kabul: işlev 13 688, dosya 13 157, dizin 86, adı addan gelen 1 015, en uzun yol 126 (ÇA-A tablosunun "bugün" sütunuyla aynı).
- **H5 TUTMADI** (TAHMİN 0): S8'in sekiz çıktısında toplam 14 (cat 2, sort 2, tree 2, sqlite3 2, htop 1, debian/tmux 3, zstd 2, mac/tmux 0), Ollama 0. On dördünün de etiketi `doğrulanmadı` (uygun etiketli `ad_kodda_yok` 0 / 9); on dördü de ürün biçimleyicisinin `out/naming_map.json` `candidates`'inde `not_in_code` (14 / 14; biçimleyicide başka gerekçeli 0). Neden küçük sınamada yazılı: Ghidra'nın decompile anında adlandırdığı işlevlere (`entry`, `_FINI_0` …) c_namer'ın `FUN_` anahtarlı `on_ad:elf_onyuk` kaydı koda uygulanmamış.
- **H-ek-2 tuttu:** `dosya: null` Ollama kabul 5 (`agacta_adres_basligi_yok`), S8 0; tembel kip kaydı 0 (girdilerin hiçbirinde `static/tembel_durum.json` yok; dal yalnız birim testiyle sınandı).
- **H-ek-3 (bilgi):** dizin Ollama kabul 8 159 935 bayt (TAHMİN 6–10 MB içinde), S8 çıktıları 73 933 – 873 657 bayt (< 2 MB).
- Adressiz birim 0, aynı adresli ikinci birim 0 (dokuz girdide).
- **Ürün çıktısıyla ek kıyas (bilgi; `ozet/urun_kiyas.py`):** sonra kolunun `src/**/*.c` ve `include/` başlıkları (types.h hariç: ANA kökleri GK-B'den önceki ürün) ANA koşusunun kendi `reconstructed/project` ağacıyla dokuz girdide bayt eşit (cat 126 / 126 … Ollama 13 242 / 13 242; farklı 0).
- `files_written` / `project_files` her girdide tam 1 arttı (cat 137 → 138 … Ollama 13 253 → 13 254); ön kayıtta yazılı.

### Okuyucu kıyası (H-ek-1; 10:44)

`dizin_olc.py okuyucu`: ürün okuyucusu (`c_project_builder._read_name_records`) ile `agac_olc.koken_kayitlari` 14 koşu kökünde (ÇA-A'nın yedisi + S8'in öbür yedisi; zstd ve Ollama kabul iki listede ortak) adres başına karşılaştırıldı: **farklı adres 0 / 14** (kayıt sayıları: Ollama kabul 10 644, `ollama_ba_kapali` 10 643, terminal-notifier üst veri açık 32, PUV5 0, Rectangle 310, tmux PUV5 236 … ; `ozet/okuyucu.json`).

### ÇA-A'nın öbür beş girdisi (H5'in "yedi girdi" kısmı; 10:46)

`ek_kos.sh`: `oynat --kol ek` + `denetle` (taban kıyası yok; H2 / H4 / H5). `ollama_ba_kapali`'de `annotated` yok: girdi `commented` (GK-B notu 6 ile aynı). Beşinde de kurulum başarılı; dizinde işlev = `functions_total` (13 554, 394, 394, 3 091, 2 821); diskte yok / başlık tutmuyor 0; H4 farkı 0; `ad_kodda_yok` 0; `dosya: null` `ollama_ba_kapali` 5. Yani ÇA-A'nın yedi girdisinde `ad_kodda_yok`: zstd 2 (`doğrulanmadı`), öbür altısı 0. `ozet/denetle_ek.json`.

## Kalem 5 — mutasyon (10:47)

`scripts/measurement/mutation_specs_ca_b.json`, 14 mutant, **14 / 14 öldü**: kodda-uygulanmış denetimi, adres yazımı, yolun defterden alınması, `src_iter` sayısal sırası, birleştirici kararları, dizin değişmezinin üç dalı (eksik, yanlış dosya, tekrar), `build`'in dizini denetime vermesi, tembel kipte decompile edilmiş satır, adım sayacı, çekirdek birleştiricinin üç kuralı (sonraki kazanır, yer tutucu satır, kararın adres alanı). İlk yazımda tembel mutantı mevcut testte sağ kalırdı (decompile edilmiş satır bir sonraki satırla eziliyordu): teste gövdesi ağaçta olmayan decompile edilmiş satır eklendi.

**Eski tanımlar** (kurucuya, adıma ya da çekirdeğe bakan; `ozet/mutant_<ad>.log`):

| Tanım | Sonuç |
|---|---|
| `mutation_specs_ca_a.json` | 22 / 22 öldü |
| `mutation_specs_gk_b.json` | 16 / 16 öldü |
| `mutation_specs_p18.json` | 13 / 13 öldü |
| `mutation_specs_project_builder.json` | 37 öldü, 2 HATA: `pb_defter_harf_katlama` bu paketin değişikliğiyle bayatladı (`_BuildLedger.write`'a `encoding` girdi) → `find` / `replace` metni güncellendi, yeniden koşuldu (aşağıda); `pb_baslik_dugum_sirasi` GK-B'den beri bayat (hedefi P18'de kalktı; GK-B notu), dokunulmadı |
| `mutation_specs_ps1.json` | 34 / 34 öldü |
| `mutation_specs_yerlesim.json` | 69 / 69 öldü |

`pb_defter_harf_katlama` düzeltilmiş metinle yeniden: **1 / 1 öldü**. Mutasyonlardan sonra ürün dosyalarında `git diff` temiz (yalnız bu paketin commit'lenmemiş belge / test / tanım değişiklikleri).

## Uygulama özeti (ne yazıldı, nerede)

- `karadul/reconstruction/cikti_agaci.py`: yeni saf işlev `koken_kayitlari_kur(c_namer_katmanlari, karar_bolumleri)` + alan sabitleri (`KOKEN_BIRLESTIRICI`, `KOKEN_KARARLAR`, `KARAR_ADRES`, `C_NAMER_YER_TUTUCU_ONEKLERI`, `ADRESLI_ANAHTAR_ONEKI`); modül belgesindeki "ürüne bağlı değildir" satırı güncellendi. Var olan işlevlere dokunulmadı.
- `karadul/reconstruction/c_project_builder.py`:
  - `_read_name_records(reconstructed)`: köken kaydını OKUYAN tek yardımcı (dosya bulma `output_formatter` / `agac_olc` ile aynı: `src`, `src_iter<N>` sayısal sıra, kardeş `naming_provenance.json`, `name_merger_provenance*.json`); kural çekirdekte. `global` ve dosya adı `naming_labels.PROVENANCE_GLOBAL` / `NAMING_PROVENANCE_FILE`'dan. `naming_labels`'ta `name_merger` / `decisions` / `adres` için sabit yok (biçimleyici de düz yazıyor): çekirdekte tek yerde.
  - `_read_lazy_states(static_dir)`, `_build_function_index(...)`, `_header_address_text`, `_check_function_index` (yeni yardımcılar); `build` 7b adımı (README'den sonra, değişmez denetiminden önce; GK-B'nin `build` sırasına dokunulmadı); `_check_placement`'a isteğe bağlı `index` (eski üç argümanlı çağrı aynen çalışır); `_BuildLedger.write`'a isteğe bağlı `encoding` (dizin UTF-8; öbür dosyalar eskisi gibi).
  - `CProjectBuildResult`'a iki alan (`index_functions`, `named_files`): sayaçları adıma taşımanın tek yolu (gönderimdeki işlev listesinin dışında kalan tek ek; yalnız alan tanımı).
  - Dizin yazılamazsa (istisna) ağaç yine durur, neden `errors`'a yazılır, sayaçlar `None` (0 yazılmaz).
- `karadul/pipeline/steps/project_build.py`: `_BUILD_COUNTERS`'a iki satır (`project_index_functions`, `project_named_files`).
- Yeni: `tests/test_ca_b_dizin.py` (25 test), `scripts/measurement/dizin_olc.py`, `scripts/measurement/mutation_specs_ca_b.json`; yama `docs/arge/2026-11-23_dalga1/yamalar/CAB__test_ca_a_yol.py.patch` (uygulanmadı; `git apply --check` geçiyor).

## Dizin dosyasının şeması: bu paketin okumaları ve ekleri (`karadul-function-index/1`; tasarım §6'ya dokunulmadı)

Gönderim hükmü 5'in onayladığı dört okuma (ÇA-A notu 7; çekirdekte zaten böyle, `kume` düzeninde yalnız sonuncusu görünür):

1. Kurucunun ayrılmış adına (`main`, `thunks_and_stubs[_partN]`) inen addan türemiş gövde her dizinde adres eki alır (`kurucu_adi`).
2. Dizin adı harf çakışmasında bugünkü ağaçta da olan dizin eksiz kalır.
3. Yol sınırı (200) çakışma ekinden sonra ölçülür.
4. `kume` alanı kümenin dizinidir (`subsystem_<küme>`; giriş için `.`, taslak için `import_thunks`), `grup` `src/`'ye göre ve kökü `.`; ek alan `guven`.

Bu paketin ekledikleri (kurucu yazar; şema sürümü değişmedi):

- `adres`: dosyası olan kayıtta birimin `// Address:` başlığındaki yazım (küçük harf, `0x`'siz; **ELF'te baş sıfırlar korunur**: `00103340`), hüküm 8 / K-10 d. Çekirdeğin `dizin_kur`'u baş sıfırsız yazıyor (`103340`); kurucu başlıktaki yazımla değiştiriyor. Dosyası olmayan kayıtta (başlık yok) baş sıfırsız onaltılık. Liste her durumda sayısal adres sırasında.
- `ad_yazilmadi: "ad_kodda_yok"`: köken kaydının adı o birimin kodunda tanımlanan işlevin adı değil (`definition_signatures`); `ad` / `etiket` / `guven` / `kanal` / `ozgun_ad` alanları yazılmaz ve kayıt yol kararına da girmez (ÇA-C'de de yerinde kalır).
- `neden` (dosyası olmayan kayıtta): `agacta_adres_basligi_yok` (çekirdek) ya da ÖL-10'un sıra dosyasındaki durum (`ertelendi:secilmedi`, `ertelendi:butce`, `ertelendi:istek_bekliyor`, `basarisiz`).
- `sayim` ekleri: `ad_kodda_yok`, `ad_kodda_yok_uygun` (bunların uygun etiketli olanı), `tembel_dosyasiz`, `adressiz_birim`, `ayni_adresli_birim` (dizine giremeyen birimler; ikisi de dokuz girdide 0).

**Tembel kip alan eşlemesi (hüküm 7; OL10_TASARIM §4.1):** `static/tembel_durum.json` varsa sıra dosyası `sira_dosyasi` alanından (yoksa `tembel_sira.jsonl`); satır `{"a": adres, "b": basamak, "s": sınıf, "d": durum}`. Dizin: `adres` ← `a` (onaltılık dizgi ya da tamsayı), `neden` ← `d`; `d = decompile_edildi` olan satır dizine dosyasız girmez; gövdesi ağaçta olan adres zaten dosyalı kayıttır. `b` / `s` dizine yazılmadı (yola ve GK'ye girdi değil; gerekirse ÇA-G). `tembel_durum.py` bugün ürün kodunda yok (OL10-E yazılmadı): dal yalnız birim testiyle sınandı; gerçek tembel koşu **ölçülmedi**.

## Hüküm 6 (tek tanım ÇA-C'nin)

Kurucu sabitleri taşınmadı. `tests/test_ca_a_yol.py::TestSaflik::test_kurucu_sabitleriyle_esit` geçiyor (kurucu değişikliğinden sonra koşulan dosya koşusunda ve tam takımda). Kurucu çekirdeği yalnız işlev içinden (tembel) içe aktarıyor: çekirdek yüklenirken kurucu yüklenmiyor, döngü yok.

## Ana oturuma: hüküm 9 ile çelişki (`project_files`)

`function_index.json` kurulum defterinden yazıldığı için `files_written` ve rapordaki `project_files` 1 artıyor (dokuz girdide ölçüldü). Bunu bilerek yaptım: `tests/test_c_project_builder_saglamlik.py` (`files_written == diskteki dosya sayısı`, değişmeden geçmesi gereken dosya) ve `scripts/measurement/saglamlik_denetle.py` (`proje_dosya`: rapor = disk) bu eşitliği bekliyor; dizini sayaç dışı bırakmak rapor ile diski ayırırdı (yalan sayaç). Var olan başka rapor alanı değişmedi. Biçimleyicinin `out/` dosya sayımı da (kopyalama) aynı nedenle 1 artar (biçimleyiciye dokunulmadı).

## Yama (uygulanmadı)

`docs/arge/2026-11-23_dalga1/yamalar/CAB__test_ca_a_yol.py.patch`: `TestSaflik::test_cekirdek_urunden_cagrilmiyor` ÇA-A'nın "çekirdek üründen çağrılmaz" durumunu kilitliyordu; ÇA-B'nin işi tam olarak bağlamak. Yama izinli listeye `c_project_builder.py`'yi ekler (başka ürün dosyası çağıramaz kuralı sürer). Tam takım yamasız koşuldu: beklenen tek kırmızı bu test.

## ÇA-C için notlar

1. **Tek giriş noktası `_build_function_index`.** Bugün `kume_yollari`'nı yerleşim defterinden (`ledger.placements[birim][-1]`) alıyor; `ad` düzeninde defter yeni yolları tutacağı için `kume_yolu` ayrıca (yazımdan önce, kümeleme bütün işlevlerde hesaplandıktan sonra) tutulmalı ve `dizin_kur(..., duzen="ad")`'a o verilmeli; `dosya` alanı defterle `_check_function_index` üstünden denetlenmeye devam eder (denetim düzen bilmiyor: "dizindeki dosya = birimin yazıldığı dosya").
2. **Adres yazımı** kurucuda düzeltiliyor (çekirdek baş sıfırsız yazar). `ad` düzeninde çakışma eki `_<adres>` çekirdekte `f"{adres:x}"` (baş sıfırsız): dizindeki `adres` alanıyla (başlık yazımı) ELF'te aynı metin değil. Karar ÇA-C'nin: ya ek de başlık yazımını alır ya da belge "ek = sayısal adres" der.
3. **`ad_kodda_yok`** kayıtları kayıt sözlüğünden çıkarılıyor: `ad` düzeninde de yolu belirlemezler. S8'de 14 kayıt (hepsi `doğrulanmadı`), uygun etiketli 0: bugün yol planını etkilemiyor.
4. Tek tanım (ÇA-A notu 6) yapılmadı; kurucu çekirdeği işlev içinden içe aktarıyor. Modül üstüne taşınabilir (çekirdek kurucuyu içe aktarmıyor). Taşınınca `CAB__test_ca_a_yol.py.patch`'in yaptığı izin satırı yeterli.
5. Dizin yazılamazsa ağaç durur (bilinçli): `ad` düzeninde dizin yolun kaynağı olacağı için bu ilke yeniden düşünülmeli (dizin yoksa `ad` düzeni `kume`'ye mi düşer, kurulum mu başarısız?).
6. Ölçüm aracı hazır: `dizin_olc.py oynat / kiyas / denetle` aynı yolda kurup taşıyor; ÇA-C'nin "bayrak kapalıyken ağaç ÇA-B'ninkiyle bayt eşit" satırı `kiyas --taban sonra --sonra <ÇA-C kolu>` ile verilebilir (taban kolu = bu paketin `CAB/sonra/`'sı; A-35 silinmediyse).

## GK hattı (GK-H, GK-I) için notlar

1. `function_index.json` proje kökünde (`reconstructed/project/`, kopyası `out/src/`); adres başına tam bir kayıt; `adres` = `// Address:` başlığındaki yazım (ELF'te `00103340`). `geri_kurma.json` aynı yazımı kullanırsa iki dosya metin eşitliğiyle birleşir.
2. `dosya: null` kayıtlar (Ollama kabul 5) birimsizdir; GK birim listesinde atlanmalı. `birlesik: true` kayıtların dosyası birden çok işlev taşır (`import_thunks*`, `thunks_and_stubs*`): GK'nin "dosya başına bir işlev" değişmezinin dışındadır (S8'de taslak 3 213 işlev, Ollama 535; `sayim.yol_kaynagi`).
3. Bağlama denetimi (GK-H) için: kayıtta `ad` varsa o birimin kodunda tanımlanan işlevin adıdır (ÇA-B denetliyor); `ad` yoksa koddaki ad Ghidra adıdır (`birim`'in son parçası). Yani dizin, simge adı → adres eşlemesini bütün dosyalı kayıtlar için verir.
4. `ad_yazilmadi: ad_kodda_yok` olan kayıtlar (S8'de 14) koddaki adla köken kaydının adı arasındaki farkın kaydıdır; biçimleyicinin `not_in_code` adaylarıyla 14 / 14 aynı adres.

## Kalem 6 — tam takım (10:52:14–11:03:29)

`PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`, worktree kökünden, ORTAK_D1 §6'nın geçici bağlarıyla (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` ×3, `sigs_macos_system.json`, `scripts/node_modules`; commit'lenmedi, koşudan sonra kaldırıldı, kaldırıldığı denetlendi). Ölçülen kod `48b20905` (ürün + testler; sonraki commit'ler yalnız belge). **11 812 geçti / 28 atlandı / 1 kaldı** (152 seçilmedi; 672,6 sn; yük altında: `uptime` başta 5,67 / 6,83 / 6,20, sonda 4,54 / 6,25 / 6,53; başka ajanlar da koşuyor olabilir). Taban 11 788 / 28 / 0 + bu paketin 25 testi = 11 813: geçen + kalan = 11 813, atlanan aynı. Kalan tek test `tests/test_ca_a_yol.py::TestSaflik::test_cekirdek_urunden_cagrilmiyor`: ÇA-A'nın "çekirdek üründen çağrılmaz" kilidi, bu paketin bağlamasıyla bilerek bozuldu; yaması `docs/arge/2026-11-23_dalga1/yamalar/CAB__test_ca_a_yol.py.patch` (uygulanmadı; `git apply --check` geçiyor). Yama uygulanınca beklenen 11 813 / 28 / 0. `test_p18_cikti_agaci.py`, `test_c_project_builder_saglamlik.py` ve `test_ca_a_yol.py::TestSaflik::test_kurucu_sabitleriyle_esit` değişmeden geçti. Günlük `ozet/tam_takim.log`.

## Kapanış

- **İlk satır:** dokuz girdide `function_index.json` dışında değişen dosya **0**; dizindeki işlev = `project_functions_total`: cat 296 / 296, sort 625 / 625, tree 250 / 250, sqlite3 1 144 / 1 144, htop 1 148 / 1 148, debian/tmux 2 588 / 2 588, zstd 1 444 / 1 444, mac/tmux 2 821 / 2 821, Ollama kabul 13 688 / 13 688.
- **Ön kayıt** `f12caeff`. Tuttu: H1, H2, H3, H4 (9 / 9), H6 (14 / 14; korunan iki test dosyası değişmeden geçti), H-ek-1 (14 kök, fark 0), H-ek-2 (Ollama 5, S8 0, tembel 0). **Tutmadı:** H5 (`ad_kodda_yok` TAHMİN 0; ölçülen S8 toplam 14, ÇA-A'nın yedi girdisinde zstd 2; hepsi `doğrulanmadı`, uygun etiketli 0; 14 / 14 biçimleyicinin `not_in_code` adayı) ve küçük sınamanın aynı satırı (cat 2).
- **Ölçülmeyen / doğrulanmayan:** tembel kip gerçek koşuda (`tembel_durum.py` ürün kodunda yok; yalnız birim testi); aynı adresli iki birim ve adressiz birim gerçek girdide 0 (yalnız birim testi / sayım); Windows; Ollama'daki 5 dosyasız uygun kaydın nedeni (ÇA-A'dan beri incelenmedi); kurulum süresine etkisi (yük altında Ollama 14,9 → 21,0 sn tek ölçüm; süre hükmü yok).
- **Koşu kökü** `~/karadul_olcum/runs/dalga1-2026-11-23/CAB/`, **823 MB** (`taban/` 200 MB, `sonra/` 210 MB, `sonra2/` 210 MB, `ek/` 182 MB ara üründür, A-35; `ozet/` 21 MB: kıyas / sayım JSON'ları, günlükler, yardımcı betikler, 14 dizin dosyası `ozet/indeks/`). Dizin dosyaları ad taşır: depoya girmez.
- **Commit'ler:** `f12caeff` ön kayıt; `1e8aa80f` çekirdek birleştirici; `3a9b2806` kurucu (dizin, denetim, sayaçlar); `e5930fda` testler + ölçüm betiği + yama; `cdb307bd` küçük sınama; `121c507b` mutasyon tanımı + bayat tanım; `da99683d` ölçüm sonuçları; `48b20905` betik testleri; `d14b035d` notlar; son commit bu kalem.

## PAKET BİTTİ
