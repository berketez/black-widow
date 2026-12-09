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
| 3 | Ön kayıt | bitti (bu commit) |
| 4 | Kural + sınama | bitti, `c97ccd76` (34 test; kurucuya bakan 24 dosya 862 geçti / 2 atlandı) |
| 5 | Küçük sınama (cat + zstd) | bitti (aşağıda): tuttu, düşen 0 |
| 6 | S8 iki kol | sürüyor: 7 ELF iki kolda bitti (K 12:05, A 12:09; hepsi çıkış 0); mac/tmux kuyrukta (K 12:05'ten, A 12:09'dan beri bekliyor; kuyrukta dört paket daha var); bekleniyor, TAHMİN bitiş 12:30 |
| 7 | Ölçüm + K2 | bekliyor |
| 8 | Mutasyon | bitti: 16 / 16; eski 148 / 148 |
| 9 | Tam takım | bitti: 14 378 / 76 / 0 |
| 10 | Kapanış | bekliyor |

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
