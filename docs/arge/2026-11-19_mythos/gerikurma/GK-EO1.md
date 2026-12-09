# GK-EÖ1 — Linux'ta `_` önekli içe aktarılan veri adının C adıyla yazılması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/EOE1.md`; koşullar `ORTAK.md`.
- Dal: `worktree-agent-a6165e5629c2f509c`; `git merge --ff-only main` → `0555341b` (11:26). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/EOE1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_e5205d18/` (`BITTI` var).
- Başlangıç 11:25; `uptime` 11:30 yük 11,52 / 7,20 / 5,69 (yük altında). Disk: 698,1 GB dolu. Sert son: 2026-12-09 14:00 (13:15'ten sonra yeni ölçüm kalemi yok).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti (11:35) |
| 2 | Hüküm 1: önce say | bitti (ön kayıt §1; 8 604 birebir yeniden üretildi) |
| 3 | Ön kayıt | bitti, `9a86ec47` |
| 4 | Kural + sınama | bitti, `c97ccd76` (34 test; kurucuya bakan 24 dosya 862 geçti / 2 atlandı) |
| 5 | Küçük sınama (cat + zstd) | bitti (aşağıda): tuttu, düşen 0 |
| 6 | S8 iki kol | bitti: 8 / 8 iki kolda çıkış 0; zstd kapali yinelemesi (`s8_K2`) |
| 7 | Ölçüm + K2 | bitti (7a–7e) |
| 8 | Mutasyon | bitti: 16 / 16; eski 148 / 148 |
| 9 | Tam takım | bitti: 14 378 / 76 / 0 |
| 10 | Kapanış | bitti (aşağıda) |

## Kalem 2–3 — önce say ve ön kayıt (`9a86ec47`)

Sayım, kural ve beklentiler `GK-EO1_on_kayit.md`'de. Özet: S8'in 7 ELF'inde `_` + içe aktarılan VERİ **45 ad / 8 604 geçiş / 1 414 dosya** (GK-MÖ1 hüküm 6'nın program başına sayılarıyla birebir); geçişlerin hepsi birim `.c`'lerinde, hiçbiri çağrı değil; Ghidra aynı nesnenin adresini `&X`, değerini `_X` diye yazıyor. 45 adın 45'i ikilide tanımsız `STT_OBJECT` (kopya yer değiştirme yok); `_X` adlarının hiçbiri ikilide simge değil.

## Kalem 4 — kural ve sınama (`c97ccd76`)

- `c_project_builder.py`: modül düzeyinde saf kural (`elf_import_data_names`, `plan_elf_data_renames`, `_address_only_names`) + `build`'de Mach-O planından hemen sonra tek çağrı (`_plan_elf_data_renames`; dönüşüm `rename_identifiers` ile, GK-MÖ1'in aynı yolu) + dizine sayım (`_with_elf_data_renames`: `sayim.elf_ice_veri_adi`; kayıtlar değişmez). Ayar okuma `_elf_data_name_mode` (`getattr`, alan yoksa `kapali`; bilinmeyen değer `ValueError`). Dosyanın başka yeri değişmedi.
- Seçenek (b): yeni ayar alanı `binary_reconstruction.elf_ice_veri_adi`; yama `docs/arge/2026-11-23_dalga1/yamalar/EOE1__config.py.patch` (`git apply --check` temiz; worktree'ye uygulanmadı). Gerekçe ön kayıt §2.
- `tests/test_gk_eo1_elf_veri_adi.py`: 34 test (plan: olumlu, `&X` aynı nesne, ELF dışı / boş veri / tablo dışı / işlev, program adı ve tablonun kendisi, ayrılmış ad, beş adres dışı kullanım biçimi, tek alt çizgi, yorum / dizgi / üye, kodda geçmeyen ad; veri kümesi; biçim sabiti tek tanımla eşit; satır sayısı; kurucu: açık ELF dönüşür (dizgi / yorum / başlık / işlev adı / içe aktarılan işlev / programın kendi verisi aynen), dizin sayımı, yalnız bir `.c` + dizin değişir, dört biçimde kapalı = bayt eşit, gerçek `Config()` kapalı, Mach-O'da açık ayar etkisiz, veri dökümü yokken plan boş, bilinmeyen değer hata).
- `scripts/arge/gerikurma/linux_onek_olc.py` (`say`, `oynat --kip`, `kiyas`; `macho_onek_olc`'u içe aktarır).

## Kalem 5 — küçük sınama (A-42; Ghidra'sız yeniden oynatma; 11:35–11:37, yük 11,5 → 10,4, yük altında)

Yol: `linux_onek_olc.py oynat` (girdi `ANA/s8_taban_e5205d18/<program>/ws` + `reconstructed/annotated`; iki kol aynı çalışma yolunda kurulup taşınır), `kapali` ↔ `c_adi`. Betikler `ozet/oynat_kucuk.sh`, `ozet/derle_kucuk.sh`.

- `kapali` kol ↔ S8 tabanının `out/src`'si: bütün `.c` / `.h` dosyaları bayt eşit; farklı yalnız `README.md` ve `compile_commands.json` (çıktı biçimleyicisinin kopyalama sonrası düzeltmesi; GK-MÖ1'de de aynı) ve tabanda fazladan 1 dosya. Sonra 7 ELF'in hepsinde aynı (`ozet/kiyas/taban_kapali_*.json`).
- `c_adi` kol: değişen `.c` cat 34, zstd 505 (= sayımdaki dosya sayısı) + `function_index.json` (yalnız `sayim.elf_ice_veri_adi`); değişen tanım adı 0.
- **K4P / K5P (`urun_onsoz_olc … --hedef urun`): cat K4P 47 → 47, K5P 59 → 59; zstd K4P 434 → 434, K5P 538 → 538; K hata sayısı iki kolda aynı (cat 431 / 310, zstd 14 391 / 12 054).** Düşen 0 (sayı ve hata sayısı eşit; dosya düzeyi kıyas S8'de). Beklenti (düşen 0) tuttu → S8'e geçildi.

## Kalem 6 — S8 iki kol (gerçek ürün koşusu)

- Ölçüm ağacı `~/karadul_olcum/urun-c97ccd76` (`git worktree add --detach`, bu dalın `c97ccd76`'sı; altı bağ; config yaması `patch -p1` ile YALNIZ bu ölçüm ağacına uygulandı, worktree'ye değil). `kapali` kolu = yamalı ağaç, ayar yok (öntanım); `c_adi` kolu = aynı ağaç + her ikilinin koşu dizininde `karadul.yaml` (`binary_reconstruction: elf_ice_veri_adi: c_adi`). Yamalı ağacın `karadul.yaml`'ı katı yüklediği ve alanı okuduğu önceden denendi.
- Betikler `ozet/kos_K.sh`, `ozet/kos_A.sh`; kökler `EOE1/s8_K`, `EOE1/s8_A`; kuyruk `ghidra_kuyruk.sh EOE1 S8K:… / S8A:…` (11:39'da girdi; ilk ikili 11:41'de başladı).
- Yeniden oynatma kollarının 7 ELF'i (S8 beklenirken): `c_adi`'de `_` + içe aktarılan veri **8 604 → 0** (7 / 7 programda 0; `ozet/say_oynat_cadi/`), içe aktarılan işlev 7 → 7 (kapsam dışı); değişen `.c` 1 414 (= sayımın dosya sayısı); değişen tanım adı 0; dizinde `sayim` dışında değişen kayıt 0.

## Kalem 7a — bağlama sınıfı (GK-H0 sayımı; yeniden oynatma kolları, 7 ELF; 11:41–11:45, yük 10,6 → 14,1, yük altında)

Araç `baglama_yokla.py olc` (değiştirilmedi; K4 + `-c` + `nm`; eşzamanlı derleme 3, aracın üst sınırı). Betik `ozet/baglama.sh`; tablolar `ozet/baglama_{kapali,c_adi}/`.

| 7 ELF (S8) | kapali | c_adi |
|---|---|---|
| `.c` / K4 geçen / nesne / `-c`'de düşen | 4 537 / 1 298 / 1 297 / 1 | 4 537 / 1 298 / 1 297 / 1 |
| çözülmeyen ad / başvuru | 457 / 1 318 | 457 / 1 318 |
| i içe aktarım (kitaplıkta çözülür) | 192 (741) | **205 (818)** |
| **vi diğer (`_` + içe aktarılan veri)** | **13 (77)** | **0 (0)** |
| ii eksik birim / iii veri (adresli) | 122 (222) / 130 (278) | 122 (222) / 130 (278) |
| imza tutarsız ad | 11 | 11 |
| **bağlanabilir çekirdek birim** | **923** | **932** (+9) |

- "vi diğer"in 13 adının 13'ü sınıf i'ye geçti (+13 ad, +77 başvuru): artık kitaplıktaki `X` simgesine başvuruyor. Çözülmeyen toplamı değişmiyor (içe aktarım da "çözülmeyen" sayılır; sınıf i bağlayıcının kitaplıkla çözdüğü sınıftır). Program başına: cat 1, sort 1, tree 2 (6), sqlite3 3, htop 3, tmux 0, zstd 3 (63) → hepsi 0.
- K4 geçen / nesne / `-c`'de düşen iki kolda aynı (1 298 / 1 297 / 1): derlenebilirlik değişmedi.

## Kalem 8 — mutasyon (11:47–11:50)

- `scripts/measurement/mutation_specs_gk_eo1.json`: **16 / 16 öldü** (ön kayıt E7'nin m1–m12'si + onekli tablo, kip denetimi, bilinmeyen değer, veri dökümü şartı). `git diff` temiz. Günlük `ozet/mutasyon_gk_eo1.log`.
- `c_project_builder.py`'ye bakan **eski** tanımlar (yalnız o dosyanın mutantları, `--id` ile; 11:53–12:00, yük altında): `gk_mo1` 14, `ca_b` 10, `ca_c` 15, `gk_b` 8, `gk_tk2` 4, `p18` 9, `project_builder` 39, `yerlesim` 49 → **148 / 148 öldü** (`ozet/eski_mutasyon.log`, betik `ozet/eski_mutasyon.sh`). Bayatlayan `find` 0.
- Tekillik taraması: `c_project_builder.py`'ye bakan bütün mutasyon tanımlarında `find` tekil. İlk taramada `gkmo1_types_h_ayrilmis_degil`'in `find`'ı ELF planındaki aynı iki satır yüzünden iki kez geçiyordu; eski tanıma dokunulmadı, ELF dalındaki aynı değer farklı yazıldı (`a201e905`; davranış aynı, ölçüm ağacı `c97ccd76` bu yüzden geçerli).

## Kalem 7b — K1 ve K2 (D-1(b))

**K1 (`bayt_eş`, A kümesi; `linux_onek_olc.py k1` = `macho_onek_olc.k1` = `k1_olc.aday_koku` değiştirilmeden; yeniden oynatma kolları; 11:49–11:52, yük altında):** cat, tree, sort, htop, zstd; iki kolda derlenebilen (34 / 15 / 88 / 137 / 334) ve `geçti` (1 / 4 / 11 / 16 / 90) birebir, çözüm yolları birebir (cat, tree, sort); **hüküm geçişi 0** (`ozet/k1_kiyas_*.json`).

**Bulgu (K2 örneklemini etkiliyor):** K1'in önsözü (GK-C / GK-0 yolu) dönüşümün değiştirdiği dosyaların HİÇBİRİNİ derlemiyor (zstd 505 / 505, htop 164 / 164, cat / tree / sort hepsi `derlenebilen: false`, iki kolda da). K2'nin olağan örneklem havuzu (K1 `geçmedi` ∩ değişen dosya) bu yüzden BOŞ: o yoldan K2 verisi yok. K2 bu yüzden ürünün K4P önsözüyle derlenen adaylarla koşuldu (`k2p`: dönüşümün değiştirdiği ve K4P'de iki kolda da geçen dosyalar; zstd'de 66 dosya; tohumlu 20; aday birim K2 profiliyle o kolun K4P önsözünden `-include types.h -include <önsöz>` ile `-c`). Sonuç aşağıda.

**K2 (`k2p`, zstd; önce 11:58:40–11:58:58, sonra 12:03:56–12:04:18, kuyrukta 5 + 10 dk bekleme; yük 16–17, yük altında; betik `ozet/k2.sh`, kıyas `ozet/k2_kiyas.py` → `ozet/k2_kiyas_zstd.json`):** örneklem dönüşümün değiştirdiği ve K4P'de iki kolda da geçen 66 zstd dosyasından tohumlu 20 (tohum `k2_aday_olc.ORNEK_TOHUM`; `ozet/k2_ornek_zstd.json`), iki kolda AYNI çiftler; 20 / 20 birim iki kolda derlendi. GK-E3 kuralları açık (öntanım), D-1(b) (`yerlestir.VERI_ADI_ESLEME`) öntanımda açık. Özgün ikili ve aday nesneler yalnız okundu; işlevler P-code yorumlayıcısında yürüdü (A-46); K2 damga yazmadı (A-47).

| zstd (20 çift, aynı çiftler) | önce (kapali) | sonra (c_adi) |
|---|---|---|
| `fark_var` / `fark_var_arayuz` / `hükümsüz` / `fark_yok` | 3 / 4 / 13 / 0 | 3 / 4 / 13 / 0 |
| hüküm geçişi; aynı hükümde neden / kanal değişen | | **0**; 0 |
| **yeni `fark_var`** | | **0** |
| çözüm: "içe aktarılan veri adı (_X → X)" (D-1(b)) | **66** | **0** |
| çözüm: "içe aktarılan ad" (ham eşitlik) | 125 | **191** (+66) |
| çözüm: adres taşıyan ad / değişmez veri tek yer / kopya / ad haritası | 77 / 83 / 12 / 1 | 77 / 83 / 12 / 1 |

- D-1(b)'nin 66 başvurusunun 66'sı artık ham içe aktarım eşitliğinden çözülüyor (aday `X`'e başvuruyor); hükümler birebir. GK-E5 §7'nin kabul ölçütü ("içe aktarılan veri adı" satırı 0'a iner) bu örneklemde tuttu: kural öntanımda açılırsa D-1(b) dalı ölçümle kaldırılabilir (`veri_adi_esle`, `VERI_ADI_ESLEME`, …; bu pakette yapılmadı).
- Örneklemde `fark_yok` yok: hükümsüzlerin nedeni değişmez veri kopyası (4), SIMD (3), kapsam (6); bu sınıf K2'nin genel sınırları, dönüşümle ilgisiz (iki kolda aynı).

## Kalem 9 — tam takım (12:00:45–12:15:16; yük altında: `uptime` 17,65 / 16,75 / 14,47 → 11,94 / 13,45 / 14,24)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider -rs` (worktree kökünden, HEAD `6799f9bf`; çalışma verisi bağları kurulu, commit'lenmedi; koşu sırasında yalnız belge commit'lendi): **14 378 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi), 867,8 sn. Beklenen: son main tam takımı 14 344 / 76 / 0 (`f90f941d`, DURUM) + bu paketin 34 testi = 14 378: **aynı.** Günlük `ozet/tam_takim.log`, künye `ozet/tam_takim.kunye`.

## Kalem 6 (sürer) — S8 gerçek ürün koşusu: sayım ve metin farkı (7 ELF; `olc/say_{K,A}/`, `olc/kiyas_K_A_*.json`)

- 7 ELF iki kolda çıkış 0 (K 11:41–12:05, A 11:42–12:09; kuyrukta bekleme dahil, yük 9–17, yük altında). Künye: ağaç `urun-c97ccd76`, `kirli: M karadul/config.py` (yalnız yama), `isci_koku` ölçüm ağacını gösteriyor.
- **`_` + içe aktarılan veri: K 8 604 → A 0** (7 / 7 programda 0). Plan (K çıktısında) 45 ad, çakışma 0; planın veri kümesi 7 / 7 programda ikilinin simge tablosuyla eşit.
- K ↔ A değişen dosya: `.c` 1 414 (= sayımın dosya sayısı; program başına 34 / 66 / 28 / 109 / 164 / 508 / 505) + `function_index.json` (yalnız `sayim.elf_ice_veri_adi`) + `compile_commands.json` (yalnız kök yolu: `s8_K` ↔ `s8_A`; kolların kök adı); değişen tanım adı 0; dizinde `sayim` dışında değişen kayıt 0.
- **Dönüşüm dışı fark (`ozet/artik_fark.py`):** K'ya `_X` → `X` uygulanınca A'ya eşit olmayan `.c` 1 / 1 414: zstd `FUN_001063c0.c`'de iki yerel değişken bildiriminin sırası (`iVar11` ↔ `iVar12`); aynı dosya K ↔ S8 tabanında da TERS yönde farklı (bayrak kapalı iki koşu arasında). Ayrıca zstd `analysis/algorithms.md`'de bir bölümün yeri (xxHash32, K'da var, A'da başka sırada). İkisi de kurucudan önceki aşamalarda (decompile / algoritma tanıma) koşudan koşuya gürültü; bayrak kapalıyken kod yolu boş plan döndürür (dönüşüm yapılmaz). Bayt eşitliği hükmü `s8_esitlik`'te (aşağıda).

## Kalem 7c — derlenebilirlik, S8 gerçek ürün koşusu (ürünün kendi çıktısı; `urun_onsoz_olc olc --hedef urun`, `--is 4`; 12:15–12:20, yük 11–15, yük altında; dosya düzeyi kıyas `linux_onek_olc.py derle-kiyas` → `olc/derle_kiyas_K{4,5}P.json`)

| 7 ELF | K4P K → A | K5P K → A |
|---|---|---|
| cat | 47 → 47 | 59 → 59 |
| sort | 102 → 102 | 125 → 125 |
| tree | 31 → 31 | 68 → 68 |
| sqlite3 | 105 → 105 | 118 → 118 |
| htop | 157 → 157 | 221 → 221 |
| tmux | 447 → 447 | 636 → 636 |
| zstd | 434 → 434 | 538 → 538 |
| **toplam** | **1 323 → 1 323** (düşen 0, kazanılan 0) | **1 765 → 1 765** (düşen 0, kazanılan 0) |

- K hata sayısı iki kolda aynı (K4P 36 044, K5P 25 969); hata sayısı değişen dosya 0. Dönüşüm derlenebilirliği ne bozdu ne iyileştirdi: bu sınıf derlemeyi değil bağlamayı kırıyordu (önsöz `_X`'i de veri olarak bildiriyordu).
- mac/tmux (bayrak Mach-O'ya dokunmaz) A kolu kuyrukta; 8 / 8 toplam ve bayt eşitliği `s8_olc_tam.sh` ile.

**Bayrak kapalı ↔ S8 tabanı (`s8_esitlik`, `olc/esit_T_K.md`): 7 / 8 bayt eşit** (JSON, `.c`, ad haritası). zstd'de 1 `.c` (`FUN_001063c0.c`) + `ghidra_decompiled.json`'da o işlevin `pcode_ops`'u + ad haritası farklı: Ghidra'nın decompile çıktısı bu koşuda farklı çıktı (kurucudan önceki aşama; bu paketin kodu oraya ulaşmıyor). Aynı dosya beş S8 tabanında (`21583a47`, `46847c4f`, `6e0d919d`, `b1a76c34`, `e5205d18`) ve KE3'ün altı koşusunda aynı md5; aynı ağaçtan koşulan A kolunda da tabanınki (A'nın dosyası = tabanın yeniden oynatılmış `c_adi` çıktısı, md5 eşit). Hüküm için kapali kolunun zstd'si ayrı kökte yinelendi (`s8_K2`, aşağıda).

## Kalem 7d — S8 tam (8 program; `ozet/s8_olc_tam.sh`, `ozet/kiyas_T_K.py`; 12:22–12:27, yük altında)

- **Derlenebilirlik, ürünün kendi çıktısı (8 program): K4P 1 945 → 1 945, K5P 2 869 → 2 869; düşen 0, kazanılan 0** (7 ELF 1 323 / 1 765 + mac/tmux 622 / 1 104; mac/tmux K ↔ A hata sayısı da aynı). DURUM'daki taban sayısıyla (K4P 1 945, K5P 2 869) aynı.
- **Bağlama (S8 gerçek kollar, 7 ELF; `olc/baglama_{K,A}/`):** yeniden oynatmayla birebir: "vi diğer" **13 ad (77) → 0 (0)**; sınıf i 192 (741) → 205 (818); bağlanabilir çekirdek **923 → 932**; K4 geçen / nesne / `-c`'de düşen 1 298 / 1 297 / 1 iki kolda aynı.
- **Ad hattı (`ad_bagi_olc`, K ↔ A, 8 program):** işlev adı değişen **0**; yapısal korundu 23 132, düşen / kayan / adı değişen **0**; doğruluk iki kolda aynı (gevşek 597, tam 230), doğru → yanlış **0**. (`ad_bagi_olc` ad haritasını okur; ad haritası kurucudan önce yazılıyor: kural ona dokunmuyor.)
- **`s8_esitlik` K ↔ A:** 7 / 8 eşit; zstd'deki fark K kolunun yukarıdaki Ghidra decompile farkı (aynı işlev). Bu araç kurucudan önceki çıktıyı (Ghidra JSON'ları, `reconstructed` `.c`'leri, ad haritası) karşılaştırır: kuralın değiştirdiği `out/src` onun kapsamı dışında; `out/src` farkı `kiyas` ile yukarıda.
- **Proje ağacı, S8 tabanı ↔ K (`out/src`, 8 program; `olc/kiyas_T_K/`):** 7 / 8 programda yalnız `compile_commands.json` farklı (içinde koşu kökünün mutlak yolu: `ANA/s8_taban_e5205d18` ↔ `EOE1/s8_K`); zstd'de ek olarak `FUN_001063c0.c` ve `analysis/algorithms.md` (Ghidra decompile / algoritma tanıma gürültüsü, yukarıda). mac/tmux K ↔ A: yalnız `compile_commands.json` (kök yolu).

## Bayrak açıkken (`binary_reconstruction.elf_ice_veri_adi: c_adi`) değişen ürün davranışı (tam liste)

1. **ELF çıktısı:** `out/src`'nin `.c` birimlerinde `_X` kod belirteci `X` diye yazılır; koşullar: `X` içe aktarım tablosunda (`static/symbols.json`, `U`) ve Ghidra'nın işlev adı değil (veri), `_X` programın kendi adı değil (`symbols.json`'daki her ad, Ghidra işlev adları, `ghidra_data.json`'daki `ad` / `ghidra_adi`), `X` ayrılmış ad değil (C anahtar sözcüğü, `types.h` belirteci), `X` kodda yalnız `&X` biçiminde geçiyor. Tek alt çizgi soyulur (`___stack_chk_guard` → `__stack_chk_guard`). Yorum, dizgi, önişlemci satırı, `// Function:` başlığı, üye adı ve etiket değişmez; satır sayısı değişmez; işlev tanım adı değişmez.
2. `function_index.json`: yalnız plan boş değilken `sayim.elf_ice_veri_adi` = {`c_adiyla_yazilan`, `cakisan`, `cakisma_nedeni`}; kayıtlar değişmez.
3. Kurucu günlüğüne bir INFO satırı (dönüşen / çakışan sayısı).
4. Mach-O, PE, bilinmeyen biçim; `symbols.json`, işlev listesi ya da veri dökümü yoksa: değişiklik yok. Bilinmeyen ayar değeri: `ValueError` (kurulum durur).
5. Değişmeyen: `naming_map.json` ve ad hattı, köken kayıtları, README, derleme dosyaları, dosya adları ve yerleşim, `reconstructed/` (Ghidra'nın ve ad hattının çıktıları).

**Bayrak kapalıyken (öntanım):** plan kurulmaz, metin ve dizin değişmez (S8'de ölçüm yukarıda; testlerde dört ayar biçiminde bayt eşit).

## Öntanım için öneri

Açılmaya aday: ölçülen her ölçütte kayıp yok (K4P / K5P düşen 0, ad hattı 0, K2 hüküm değişimi 0), kazanç bağlamada (S8 7 ELF'te "vi diğer" 13 → 0, çekirdek +9) ve K2'de (D-1(b) yamasına gerek kalmıyor: çözüm satırı 66 → 0). Açılmadan önce (A-50): 119'luk sette geriye gitme yok ölçümü (uzun Ghidra koşusu; ölçülmedi) ve Berke. Açılınca GK-E5'in geçici D-1(b) dalı (`yerlestir.veri_adi_esle`, `VERI_ADI_ESLEME`, `Goruntu.ice_veri_adlari` …) GK-E5 §"Geçicilik"teki sırayla kaldırılabilir (bu pakette yapılmadı).

## Riskler ve sınırlar

- Veri / işlev ayrımı Ghidra'nın işlev listesinden: Ghidra'nın listelemediği (saplaması da dış kaydı da olmayan) içe aktarılan bir işlev veri sayılır. S8'de planın veri kümesi 7 / 7 programda ikilinin simge tablosuyla (tanımsız `STT_OBJECT`) eşit; başka ikililerde **ölçülmedi**.
- Veri dökümü (`ghidra_data.json`) yoksa plan boş (ihtiyatlı); eski çalışma alanlarında kural etkisiz.
- `&X` denetimi ham metinde `&`'nin hemen önünü arar: `&` ile `X` arasında yorum varsa kullanım "adres dışı" sayılır ve ad dönüşmez (ihtiyatlı yön).
- Önsöz aynı nesnenin değer (`_X`) ve adres (`&X`) kullanımlarını artık tek adla bildiriyor: S8'de derlenebilirlik değişmedi; hedef setinde **ölçülmedi**.
- K2'nin olağan (K1 A kümesi) havuzu dönüşen dosyalarda boş; K2 yalnız K4P önsözüyle derlenen 20 zstd çiftinde ölçüldü (küçük örneklem; `fark_yok` 0 olduğu için kabul yönlü değişim gözlenemezdi; hüküm ve çözüm yolu birebir).
- `_` + içe aktarılan İŞLEV (7 geçiş: `_fileno`, `_kill`) kapsam dışı bırakıldı.
- Ölçüm ağacı (`urun-c97ccd76`) bu dalın `c97ccd76`'sı + config yaması; sonraki `a201e905` yalnız aynı değerin yazımını değiştirdi (davranış aynı; testler ve mutasyonlar sonraki uçta koşuldu).

## Kalem 7e — kapali kolunun zstd yinelemesi (`s8_K2`; kuyrukta 12:19–12:26 bekleme, koşu 12:26:44–12:30:15) ve ölçüm kolu

- `FUN_001063c0.c` beş tabanla aynı md5'e döndü. `s8_esitlik` taban ↔ `s8_K2` (zstd): **`.c` 0 / 1 444, ad haritası 0 / 3**; JSON farkı yalnız BSim (`ghidra_bsim.json`, `bsim_matches.json`, `bsim_shadow.json`, `combined_results.summary.bsim_matches`): taze `KARADUL_CACHE_DIR` ile koşulan ilk ikilide BSim sorgusu atlanır (ORTAK §5; bu paketin değişikliği değil). `out/src`: yalnız `compile_commands.json` (kök yolu) ve `analysis/algorithms.md`'de aynı güvenli (70 %) iki bölümün sırası (her koşu çiftinde görülen sıra gürültüsü: taban ↔ K, K ↔ A, taban ↔ K2).
- **Ölçüm kolu (yeniden oynatma, 7 ELF; `ozet/derle_oynat.sh`, 12:25–12:30): K4P 1 323 → 1 323, K5P 1 765 → 1 765; düşen 0, kazanılan 0, K hata sayısı aynı** — ürün koşusuyla her alan eşit.

## Ön kaydın hükmü (E1–E8)

| | Beklenti (TAHMİN) | Ölçülen | Hüküm |
|---|---|---|---|
| E1 | açıkken `_` + içe aktarılan veri 8 604 → 0–50; dönüşen ad 40–45; kapalıyken 8 604 | **8 604 → 0** (S8 gerçek koşu ve yeniden oynatma); dönüşen ad **45**; kapalı 8 604 | **tuttu** |
| E2 | K4P / K5P kazanç 0–20, düşen 0 | K4P 1 945 → 1 945, K5P 2 869 → 2 869; kazanç **0**, düşen **0** | **tuttu** (alt sınırda) |
| E3 | "vi diğer" önce 5–45 ad → sonra 0–2 | **13 ad (77) → 0 (0)**; sınıf i +13 (+77); çekirdek 923 → 932 | **tuttu** |
| E4 | ad hattı: değişen işlev adı 0, doğru → yanlış 0 | işlev adı değişen **0**; yapısal düşen / kayan / adı değişen 0; doğru → yanlış **0** | **tuttu** |
| E5 | `kapali` S8 `s8_esitlik` 8 / 8; mac/tmux açık kolda bayt eşit | ilk koşu **7 / 8** (zstd'de 1 işlevin Ghidra decompile çıktısı farklı); zstd yinelemesinde `.c` 1 444 / 1 444 ve ad haritası eşit, JSON farkı yalnız BSim (taze önbellek); mac/tmux K ↔ A yalnız `compile_commands.json` kök yolu | **harfiyen tutmadı** (ilk koşu 7 / 8); fark kurucudan önceki aşamada, yinelemeyle gürültü olduğu gösterildi |
| E6 | K2 yeni `fark_var` 0; "içe aktarılan veri adı" çözümü → 0 | 20 / 20 çift hüküm birebir, yeni `fark_var` **0**; çözüm satırı **66 → 0** | **tuttu** (olağan K1 havuzu boş olduğu için K4P önsözüyle; bkz. bulgu) |
| E7 | ≥ 6 mutant, hepsi ölür | **16 / 16**; eski tanımlar 148 / 148 | **tuttu** |
| E8 | tam takım 0 kalan | **14 378 / 76 / 0** | **tuttu** |

## Kapanış

- Commit'ler (dal `worktree-agent-a6165e5629c2f509c`): `9a86ec47` ön kayıt; `c97ccd76` kural + 34 test + ölçüm aracı + config yaması; `075a72ba` küçük sınama + mutasyon tanımı; `a201e905` eski mutant `find` tekilliği + ölçüm aracına k1 / k2 / derle-kiyas; `6799f9bf` bağlama + mutasyon + k2p; `6c6dbca3` K1 bulgusu + eski mutasyon; `7c9122fc` K2; `20f58a65` kuyruk notu; `0ca01a91` tam takım; `c2a52baa` S8 7 ELF; `d75443f1` S8 tam + kapanış bölümleri; bu commit (zstd yinelemesi, ön kayıt hükmü, kapanış).
- Yama (uygulanmadı; `git apply --check` temiz): `docs/arge/2026-11-23_dalga1/yamalar/EOE1__config.py.patch` (`BinaryReconstructionConfig.elf_ice_veri_adi: str = "kapali"`). Yamasız kod alanı `getattr` ile okur (öntanım kapalı); `karadul.yaml` ile açmak için yama gerekir (katı yükleyici bilinmeyen anahtarı reddeder).
- Dokunulan ürün dosyası yalnız `karadul/reconstruction/c_project_builder.py`; `saplama.py` / `imza_tablosu.py` gerekmedi (ELF'te `imza_tablosu.Arayici.veri` hem `X` hem `_X` yazımını zaten karşılıyor). Bayatlayan test 0; eski mutasyon tanımlarında değişiklik 0.
- Ölçüm ağacı `~/karadul_olcum/urun-c97ccd76` (yamalı; ORTAK §6 gereği silinmedi).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/EOE1/`: ara ürünlerin silinmesi aşağıda (Ayak izi).

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/EOE1/`: ara ürünler 12:32'de silindi (S8 kolları `s8_K` 1,2 GB + `s8_A` 1,2 GB + `s8_K2`, yeniden oynatma ağaçları `oynat/` 96 MB, bağlama koşuları 2 × 70 MB, derleme ölçümleri `olc/` 293 MB + `derle_kucuk/` 60 MB + `derle_oynat/` 18 MB, K1 `k1/` 43 MB, K2 nesneleri, boş `_oynat/`, `yaml_sina/`; toplam ≈ 3,1 GB). Kalan yalnız `ozet/` (2,5 MB): sayımlar, kıyaslar, bağlama tabloları, ad hattı kapısı, derleme özetleri, K1 / K2 özetleri, mutasyon ve tam takım günlükleri, koşu künyeleri, yeniden üretme betikleri. Girdi kökü `ANA/s8_taban_e5205d18` değişmedi (yeniden oynatma köklerindeki `ws` bağları yalnız bağ olarak silindi).
- Ölçüm ağacı `~/karadul_olcum/urun-c97ccd76` (≈ 73 MB; `git worktree add --detach`, config yaması `patch -p1` ile; altı veri bağı): ORTAK §6 gereği bırakıldı.
- Worktree'deki veri bağları (7: `vendor`, `sigs`, `scripts/node_modules`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`): izlenmeyen dosya olarak bırakıldı, commit'lenmedi.
- Disk (`diskutil`, makinenin tamamı; başka paketler de koşuyordu): 698,1 GB (11:30) → 710,2 GB (12:31, silmeden önce) → 706,4 GB (12:32).
- Arka planda bu paketin süreci yok.

## PAKET BİTTİ
