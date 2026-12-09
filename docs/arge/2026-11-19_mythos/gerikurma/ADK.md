# ADK — c_namer'da işlev başına GK-AD1 kapısı (S-2d'nin ad hattı kalemi) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/ADK.md`. **Kurallar:** `ORTAK.md` (2026-12-09). **Taban:** main `ddd6d717` (`--ff-only`; ürün kodu `b1a76c34`). **Dal:** `worktree-agent-a5b2c992fd146f1ad`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/ADK/`. **Sert son:** 11:45 (9 Aralık). Başlangıç 10:04; `uptime` 10:06 yük 7,89 / 8,63 / 9,44; dolu 703,1 GB. `import karadul` → worktree.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1 (önce say) | bitti (keşif; ön kayıt §0) |
| 3 | Ön kayıt | bitti, `25e74c7f` |
| 4 | Kural + sınama | bitti, `234795a0` (23 sınama) |
| 5 | Küçük sınama | bitti: `cat` ürün koşusu + c_namer yeniden oynatması (8 / 8 bayt eşit) |
| 6 | S8 ölçümü | bitti: A5 + kapı (`s8_A5K`, `urun-234795a0`, 10:12–10:33) |
| 7 | Mutasyon | bitti: ADK 12 / 12, GK-AD1 20 / 20 (`ozet/mutasyon.txt`) |
| 8 | Tam takım | bitti: 14 121 geçti / 76 atlandı / 0 kaldı |
| 9 | Kapanış ve temizlik | bitti (10:57; aşağıda) |
| 10 | ADK9 ürün düzeyinde: S8 `kapali` (yeni kod, `s8_KY`, `urun-234795a0`) ↔ `ANA/s8_taban_b1a76c34` | bitti: **8 / 8 ikilide fark yok** |

## İlk satır

**Ürünün kendi çıktısıyla S8'de (Debian 7, `ad_bagi_olc dogruluk`) ad hattı doğru → yanlış, K → A5 / K → A5 + kapı: gevşek 17 → 4, tam 3 → 1; ölçüm kolu (K4P / K5P `--hedef urun`) A5 ↔ A5 + kapı: `onsoz` 2 037 → 2 037, `donusum` 3 107 → 3 107, kazanılan 0, düşen 0.**

## Hüküm 1 — önce say (K ↔ A5; kod değişmeden)

Ayrıntı ön kayıt §0'da. Kısaca: K → A5 gevşek doğru → yanlış **17** (12'si daraltılan işlevin kendi parametresinde, A5 kanalı `type_based` 7 / `dataflow` 5), tam **3**. Daraltılan işlev 181 (Debian 7); parametrelerinde A5'te `type_based` 185 + `dataflow` 112 bağ (K'da 0); R1 bağı K 63 → A5 10; R1'in atladığı parametre 56. A5 kolu S2d'nin `s8_A5`'inden (ürün ağacı `urun-b1a76c34`, `acik_donus`), ADK kökünde APFS klonu; sayılar S-2c'ninkilerle birebir.

## Kural (`234795a0`)

`karadul/reconstruction/c_namer.py`:
- `DONUS_DARALTMA_YOLU = ("ghidra_output", "stack_chk_donus.json")` (dosya adı `imza_isleme.DONUS_DARALTMA_RAPORU`; içe aktarılmıyor çünkü `karadul.ghidra` paketi `headless`'ı yüklüyor; eşitliği sınama denetliyor), `DARALTMA_NEDEN_ONEKI = "daralt"`.
- `_adres_anahtari` (onaltılık sayıya çevirip yazar: `0x` / baştaki sıfır / büyük harf farkı yok sayılır), `_daraltilan_islevler(rapor)` (okunamayan / biçimsiz rapor → boş küme, uyarı).
- `analyze`: GK-AD1 kapısının hemen ardından, `_imza_isleme_acik` False ise rapordaki `daralt*` işlevlerin `imza_isleme`'si True (işçi kapısı; `_FunctionInfo` işçiye bu alanla gider), en az biri eşleşirse `_imza_isleme_acik` True (ana süreç kapısı işlev başına alana bakıyor). `_donus_daraltma_islev` sayacı köken kaydına `imza_param_kapi_daraltma` olarak girer (yalnız kapı rapordan açıldıysa).
- Bayrak yok: kural yalnız `acik_donus` koşusunun raporu varken çalışır.

Sınama `tests/test_adk_islev_kapisi.py` (23): sabitlerin `imza_isleme` ile eşitliği ve `NEDEN_DARALT*` önekleri; rapor okuma (neden süzgeci, bozuk rapor, rapor yok, adres biçimleri); uçtan uca işlev başına kapı (daraltılan işlevde kanıt satırı, raporda olup daraltılmayan işlevde ad); rapor yok ↔ daraltılan yok ↔ bozuk rapor çıktıları bayt eşit; `imza_isleme` açıkken daraltma raporu olsun olmasın çıktı bayt eşit; ana süreç kapısı yalnız daraltılan işlevde çevirir; işçi kapısı alanı okur; aynı namer'ın ikinci koşusunda alanlar sıfırlanır. c_namer'ın ilgili sekiz test dosyası 97 geçti.

Bayatlayan mutant: `mutation_specs_gk_ad1.json` `gkad1_islev_bayragi_yok` (`find` "                info.imza_isleme = True" yeni satırın içinde de geçiyordu: 1 → 2 eşleşme). `find` / `replace` önceki satırla tekilleştirildi, niyet aynı. Öbür `c_namer.py` tanımlarında eşleşme sayısı değişmedi (main ↔ dal, bütün `mutation_specs_*.json`).

## Küçük sınama (A-42)

- **Ürün, `cat` (A5 + kapı; `urun-234795a0`, kuyruk 10:12:07–10:12:48, 41 sn, yük 4,4):** köken kaydında `imza_param_kapi_daraltma` **2** (cat'in daraltılan iki işlevi `001041c8`, `00107c60`), kanıt satırlı anahtar 6, yalnız bu iki işlevde; `imza_param_kanit_ana_surec` **0** (işçiler kapıyı uyguladı). Künye: `agac.commit` `234795a0`, `isci_koku.isci` = `urun-234795a0/karadul/__init__.py`, `kirli` boş, `agac_degisti` False. Ad hattı K / A5 / A5K (cat): gevşek 13 / 13 / 13, doğru → yanlış 0; A5 ↔ A5K işlev adı değişen **0**. Cat'te K → A5'te de doğru → yanlış yoktu: küçük sınama düzeneği doğruluyor, etkiyi değil.
- **`kapali` bayt eşitliği, c_namer yeniden oynatması** (`ozet/betikler/cnamer_oynat.py`, `ozet/oynat_K.sh`; Ghidra'sız; aynı girdi — S8 K çalışma alanı — eski ağaç `urun-b1a76c34` ↔ yeni ağaç `urun-234795a0`): **S8'in 8 / 8 ikilisinde fark 0** (dosya: cat 298, sort 627, tree 252, sqlite3 1 146, htop 1 150, Debian tmux 2 590, zstd 1 446, mac/tmux 2 823; `ozet/oynat_K.json`; 10:13–10:17, yük altında 6 – 22). Yeni kodda `kapi_islev` 0, `imza_acik` False. S8 K kökünün 8 / 8 ikilisinde `stack_chk_donus.json` ve `ghidra_imza_isleme.json` YOK (kural girmez).

## S8 A5 + kapı koşusu (`s8_A5K`)

Ürün ağacı `~/karadul_olcum/urun-234795a0` (bu dalın `234795a0`'ı, `git worktree add --detach` + altı veri bağı; mutasyon worktree'de koşarken ürün kodu değişmesin diye ayrı). İkili başına `karadul.yaml`: `analysis.stack_chk_imzasi: acik_donus`. Kuyruk 10:12:07–10:33:11 (yük altında, kuyruk künyesi yük 4,4 – 22,4); ürün süreleri cat 38,5 sn, sort 48,9, tree 40,4, sqlite3 140,2, htop 117,5, Debian tmux 234,6, zstd 278,1, mac/tmux 222,0. Künye (8 / 8, `ozet/kunye/A5K/`): `agac.commit` `234795a0`, `kirli` boş, `isci_koku.isci` = `urun-234795a0/karadul/__init__.py`, `agac_degisti` False, durum `tamam`.

**Kapının ürün koşusunda ateşlemesi** (`ozet/kapi_A5K.json`): `imza_param_kapi_daraltma` toplam **181** = daraltılan işlev 181 (cat 2, sort 7, tree 6, sqlite3 10, htop 13, Debian tmux 69, zstd 74, mac/tmux 0); kanıt satırlı anahtar 495 (170 işlevde), **daraltılan işlev dışında kanıt satırı 0**; `imza_param_kanit_ana_surec` her ikilide **0** (işçiler kapıyı uyguladı; GK-AD1'in işçi bulgusu bu koşuda görülmedi). mac/tmux'ta daraltılan işlev yok: A5 ↔ A5K ad haritaları (`naming_map.json`, `param_naming_map.json`) ve 2 590 `.c` bayt eşit; köken kaydında tek fark `ngram_locals.db_dir`'in ürün ağacı yolu.

## Ad hattı (Debian 7; `ozet/dogruluk_K_A5_A5K.json`, `ozet/dogruluk_A5_A5K.json`, `ozet/sinif_K_A5K.json`, `ozet/sinif_A5_A5K.json`)

DIE başına (gevşek; tam parantezde):

| | K | A5 | **A5 + kapı** |
|---|---|---|---|
| doğru adlandırılan değişken | 596 (230) | 579 (228) | **587 (230)** |
| yanlış adlandırılan değişken | 7 414 (7 780) | 7 555 (7 906) | **7 389 (7 746)** |

Geçişler K → kol (gevşek): doğru → yanlış **17 → 4**, doğru → yok 8 → **11**, yanlış → doğru 5 → 3, yok → doğru 3 → 3, yok → yanlış 179 → **40**, yanlış → yok 50 → 66. Tam: doğru → yanlış **3 → 1**, yok → yanlış 181 → 42.

A5 → A5 + kapı (gevşek): doğru → yanlış **2**, yanlış → doğru **10**, yanlış → yok 158, doğru → yok 0; tam: yanlış → doğru 2, doğru → yanlış 0.

Daraltılan işlevlerin parametreleri (K / A5 / A5K): R2 `type_based` + `dataflow` bağı 0 / 297 / **0**; R1 bağı 63 / 10 / **69**; `body_param` — / 317 / 383. Bağ sayıları kanal kanal (Debian 7, K / A5 / A5K): R1 `call_graph_propagation` 798 / 722 / 750, R1 `type_heuristic` 69 / 63 / 65, R2 `type_based` 2 / 187 / 2, R2 `dataflow` 1 542 / 1 643 / 1 531, R2 `body_param` 5 475 / 5 413 / 5 479, R2 `local_var` 16 488 / 16 700 / 16 700, R2 `api_param` 1 122 / 1 092 / 1 092, R2 `passthrough` 289 / 276 / 276, R1 `call_context` 4 / 4 / 4. **Yeni kanal ateşlemesi: yok** (üç kolun kanal kümesi aynı; `ozet/kanal_K_A5_A5K.json`).

**Değişen işlev adı:** K ↔ A5K **0**, A5 ↔ A5K **0**, K ↔ A5 0 (S8'in 8 ikilisi; `ozet/islev_adi_*.json`).

### Kalan doğru → yanlış (K → A5K), tek tek (onarılmadı)

Daraltılan işlevin parametresindeki 12'nin **12'si de** doğru → yanlış olmaktan çıktı: 9'u doğruya döndü, 3'ü (tmux `0013c840` `param_2` ve zstd `00123404` `param_7`: K'da `passthrough`; zstd `001364c0` `param_3`: K'da R1) **doğru → yok** oldu (yanlış ad kalktı, K'nın doğru adı gelmedi). Örnek tmux `0013c840`: K'da imza `int *param_1, int param_2, …` ve `param_2`'yi `passthrough` adlandırıyor; A5'te P-a2 `param_1`'i `ulonglong` yaptı ve imzanın kapanış ayracı alt satıra kaydı; A5K'da `param_2`'nin tek önerisi kanıt satırında (`dataflow` `status_2`, `type_based` `result_2`), `passthrough` öneri vermedi. Nedeni (imza biçimi mi, çağrılanın değişen imzası mı) ayrılmadı. Kalan 4 gevşek + 1 tam, hepsi kapının dışında ve A5'tekiyle aynı:

| ikili | işlev | değişken | sınıf | K → A5K kanal | not |
|---|---|---|---|---|---|
| zstd | `001243e4` | `param_3` | P-b2'nin bıraktığı (`param_sayisi_farkli`) | `body_param` → `body_param` | işlev daraltılmadı ama S-1'in imzası gövdeyi değiştirdi (K `ulong param_3`, A5 `undefined8 *param_3`, dönüş `undefined1 [16]`); `body_param` K'da da çalışan kanal (GK-AD1'in AD3 kalanıyla aynı sınıf) |
| tmux | `0012da48` | `param_3` | aday olmayan işlev | `local_var` → `api_param` | decompile K ↔ A5 değişti (42 satır); A5 ↔ A5K aynı |
| zstd | `00126ba0` | `param_3` | aday olmayan işlev | `passthrough` → R1 | decompile K = A5 = A5K; ad çağrı bağlamından (çağıranların adı A5'te değişti — TAHMİN, ayrılmadı) |
| zstd | `001bb0a0` | yerel `lVar1` | aday olmayan işlev, yerel | R1 → `local_var` | decompile K = A5 = A5K; aynı TAHMİN |
| zstd (tam) | `001bcfa4` | yerel `local_c0` | daraltılan işlevin YERELİ | `api_param` → `local_var` | kapı yalnız parametre dallarında; decompile K ↔ A5 değişti (92 satır) |

Önceden kalan sayılan sqlite3 `00118660` (aday olmayan, R1 → R1) kapıyla **düzeldi** (decompile aynı; çağıran tarafındaki ad değişince R1 doğru adı yaydı — TAHMİN).

A5 → A5K'nın 2 yeni doğru → yanlışı: zstd `0016e160` `param_4` (daraltılan; A5'te `dataflow`'un daraltılan parametrelerdeki tek doğru adı, A5K'da kanıt satırına indi ve `body_param` yanlış ad verdi — ön kayıtta öngörülen) ve zstd `0010e5c4` `param_4` (aday olmayan; R1 → R1, çağıranın adı değişti). İkisi de K'da doğru değildi (K → A5K'da doğru → yanlış sayılmıyor).

**Ayrı bulgu (onarılmadı; `semantic_namer.py` R1K2'nin dosyası):** raporda olup daraltılmayan 43 işlevin parametrelerinde R1 bağı K **29** (`call_graph_propagation` 27, `type_heuristic` 2) → A5 **0** → A5K **0**; R2 kanalları aynı (`body_param` 89 → 90). K → A5K doğru → yok'un 2'si buradan (zstd `001c6ac0`, `001c4860`). Olası neden (TAHMİN, doğrulanmadı): bu işlevlerin dönüşü S-1'le `undefined1 [16]` (iki satırlı imza), R1 imzayı ayrıştıramıyor. Kapının kapsamı dışında.

## Derlenebilirlik (ölçüm kolu; `ozet/derle_A5_A5K.json`, `olcum/<kol>/ozet_*.json`)

`urun_onsoz_olc.py olc --kol K4P|K5P --s8-taban <kök> --hedef urun --is 4` (araç main'deki gibi; 10:16–10:21 A5, 10:33–10:36 A5K; yük altında 7 – 22):

| | A5 | A5 + kapı | kazanılan / düşen dosya |
|---|---|---|---|
| K4P `onsoz` | 2 037 | **2 037** | 0 / 0 |
| K5P `donusum` | 3 107 | **3 107** | 0 / 0 |

İkili başına sayılar birebir aynı (cat 50 / 61, sort 109 / 133, tree 31 / 72, sqlite3 106 / 119, htop 169 / 244, Debian tmux 473 / 711, zstd 474 / 641, mac/tmux 625 / 1 126; S-2c'nin A5'iyle de aynı), dosya kümeleri aynı.

## Ön kayıt karşılaştırması (`25e74c7f`)

| No | Ölçü | Beklenti (TAHMİN) | Ölçülen | Hüküm |
|---|---|---|---|---|
| ADK1 | gevşek doğru → yanlış K → A5K | 2 – 5 (≤ 5) | **4** | TUTTU |
| ADK2 | tam doğru → yanlış | 0 – 1 (≤ 1) | **1** (`001bcfa4` yereli, öngörülen) | TUTTU |
| ADK3 | A5 → A5K yeni doğru → yanlış | 0 – 2 | **2** | TUTTU (üst sınırda) |
| ADK4 | değişen işlev adı | 0 | **0 / 0** | TUTTU |
| ADK5 | R1 bağı daraltılan parametrelerde | 45 – 70 | **69** | TUTTU |
| ADK6 | `type_based` / `dataflow` daraltılan parametrelerde; `imza_param_kapi_daraltma` | 0; 181 | **0; 181** | TUTTU |
| ADK7 | yeni kanal; kanıt satırı yeri | yok; yalnız daraltılan | **yok; dışarıda 0** | TUTTU |
| ADK8 | derlenebilirlik farkı | 0 | **0 / 0** | TUTTU |
| ADK9 | `kapali` bayt eşit | eşit | S8 `kapali` ürün koşusu ↔ `s8_taban_b1a76c34`: **8 / 8 fark yok** (`s8_esitlik`); köken kaydı ve R1 haritası da eşit; c_namer yeniden oynatması 8 / 8 fark 0 | TUTTU |
| ADK10 | rapor yokken / `imza_isleme` açıkken davranış | aynı | sınama ile aynı | TUTTU |

Ön kayıtta yazılmayan, ölçülen: K → A5K **doğru → yok 8 → 11** (+3; yukarıda: daraltılan parametrede yanlış ad kalktı, K'nın `passthrough` / R1 adı gelmedi).

## Testler, mutasyon, tam takım

- `tests/test_adk_islev_kapisi.py` **23** (yeni). Bayatlayan test yok; değiştirilen var olan test yok.
- Mutasyon: `mutation_specs_adk.json` **12 / 12** öldü (ön kaydın sekizi + dört ek); `mutation_specs_gk_ad1.json` **20 / 20** (bayatlayan `gkad1_islev_bayragi_yok` tazelendi). Öbür `c_namer.py` tanımları koşulmadı: `find` eşleşme sayıları main ↔ dal aynı (yalnız `gkad1_islev_bayragi_yok` değişti). Bitince `git diff` temiz.
- Tam takım (`5bedc9dd`'deki kod; 10:15–10:31, 936,6 sn, yük altında 7 – 22): **14 121 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi; `ozet/tam_takim.log`). Taban `b1a76c34` 14 097 / 77 / 0: +23 bu paketin sınamaları, bir test atlanmaktan geçmeye döndü (geçen + atlanan toplamı 14 174 → 14 197 = +23).

## Öntanım önerisi

Kuralın kendi bayrağı yok, olmamalı: yalnız `acik_donus` koşusunun raporu varken çalışıyor ve bayrak kapalıyken ürün çıktısı S8'in 8 / 8 ikilisinde bayt eşit. `acik_donus`'un açılma koşullarından ad hattı satırı bu kuralla S-2c'nin eşiğine indi: gevşek 17 → 4 (eşik ≤ 5: **tutuyor**); tam 3 → 1 (S-2c'nin eşiği 0: **hâlâ tutmuyor**; kalan tek ad daraltılan işlevin yereli, parametre kapısının dışında). Derlenebilirliğe etkisi 0.

## Riskler

- A5 kolu S2d'nin koşusunun klonu (aynı ürün ağacı `urun-b1a76c34`, aynı gün); A5 ↔ A5K iki ayrı Ghidra koşusu. Decompile metni koşudan koşuya değişebilir; mac/tmux'ta A5 ↔ A5K `.c` 2 590 / 2 590 eşit, Debian'da incelenen işlevlerin decompile'ı A5 = A5K.
- doğru → yok +3: kapı yanlış adı kaldırıyor ama K'daki `passthrough` / R1 adını her zaman geri getirmiyor.
- R1'in rapordaki daraltılmayan 43 işlevde hiç bağ kurmaması (29 → 0) bu kapının dışında; S-1'in imza değişikliğinden (TAHMİN).

## ADK9 — S8 `kapali`, yeni kodla (`s8_KY`)

Ürün ağacı `urun-234795a0`, `karadul.yaml` yok (bayraklar öntanımda). Kuyruk 10:38:45–10:56:16 (yük altında, kuyruk künyesi yük 8,5 – 12,4); ürün süreleri cat 40,2 sn, sort 56,5, tree 44,5, sqlite3 85,4, htop 83,6, Debian tmux 175,9, zstd 190,7, mac/tmux 209,2. Künye 8 / 8 (`ozet/kunye/KY/`): `agac.commit` `234795a0`, `kirli` boş, `isci_koku.isci` = `urun-234795a0/karadul/__init__.py`, `agac_degisti` False.

- `scripts/arge/hiz/s8_esitlik.py --once ANA/s8_taban_b1a76c34 --sonra ADK/s8_KY`: **8 / 8 ikilide fark yok** (JSON, `.c`, ad haritaları, `ghidra_status`; H3 8 / 8, H4 8 / 8; `ozet/esit_K_KY.{json,md}`).
- `s8_esitlik`'in bakmadığı `reconstructed/src/naming_provenance.json` ve `reconstructed/param_naming_map.json` (`ozet/betikler/koken_esit.py`): 8 / 8 eşit (köken kaydında hariç tutulan tek alan `ngram_locals.db_dir`, ürün ağacının yolu); yeni alanlar (`imza_param_kanit`, `imza_param_kapi_daraltma`) yok.

## Kapanış

### Commit'ler (bu dal, `ddd6d717..`)

- `25e74c7f` Belge: ADK ön kayıt ve ilerleme dosyası
- `234795a0` Düzeltme: c_namer'da işlev başına GK-AD1 kapısı (dönüş daraltma raporu)
- `5bedc9dd` Ölçüm: ADK mutasyon tanımı (12) ve GK-AD1'in bayatlayan find'ı
- `a6cd1838` Belge: ADK ilerleme — kapali yeniden oynatması S8'in 8 / 8 ikilisinde bayt eşit
- `684e35fd` Ölçüm: ADK S8 — ad hattı gevşek doğru → yanlış 17 → 4, tam 3 → 1; işlev adı 0; derlenebilirlik 2 037 / 3 107 aynı
- `1d20cd62` Belge: ADK ilerleme — S8 kapali ürün koşusu (ADK9) bekleniyor
- (bu commit) Belge: ADK9 ürün düzeyinde, kapanış

Yama yok (`config.py`'ye alan gerekmedi). Dokunulmayan: `karadul/ghidra/`, `semantic_namer.py`, `_feedback_naming_bindiff.py`, `config.py`.

### Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/ADK/`: 10:57'de `ozet/` dışı silindi (tek deneme, çıkış 0): `s8_A5` (S2d'nin `s8_A5`'inin APFS klonu, `du` 1,3 GB, gerçek yer paylaşılan bloklar), `s8_A5K` (1,2 GB), `s8_KY` (≈ 1,2 GB), `olcum/` (261 MB), `yeniden/` (160 MB), boş `kunye/`; `ozet/`'teki bağ başına ham dökümler (`dogruluk_*_bag.json`, ≈ 70 MB; DWARF kaynak adlarını taşıyordu). `diskutil` "Volume Used" 703,1 GB (10:06) → 702,8 GB (silmeden önce) → 698,3 GB (sonra; öbür paketlerin koşuları da sürüyor). **Kalan: `ozet/` ≈ 0,9 MB** (özet JSON'lar, günlükler, betikler, künyeler).
- Ürün ağacı (git worktree, silinmedi; ORTAK §6): `~/karadul_olcum/urun-234795a0` (bu dalın `234795a0`'ı; ≈ 73 MB + altı veri bağı).
- Worktree'deki izlenmeyen veri bağları (silinmedi): `vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules`.
- Oturum scratchpad'i (`/private/tmp/claude-501/s/923723814309/scratchpad/`): `c_namer_main.py` ve iki belge betiği, < 1 MB.
- Arka planda süreç: yok.

## PAKET BİTTİ
