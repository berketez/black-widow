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
| 6 | S8 iki kol | sürüyor (11:39'da kuyruğa girdi; bekleniyor: iki kol ≈ 40–50 dk, TAHMİN bitiş 12:35) |
| 7 | Ölçüm + K2 | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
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
- Tekillik taraması: `c_project_builder.py`'ye bakan bütün mutasyon tanımlarında `find` tekil. İlk taramada `gkmo1_types_h_ayrilmis_degil`'in `find`'ı ELF planındaki aynı iki satır yüzünden iki kez geçiyordu; eski tanıma dokunulmadı, ELF dalındaki aynı değer farklı yazıldı (`a201e905`; davranış aynı, ölçüm ağacı `c97ccd76` bu yüzden geçerli).
