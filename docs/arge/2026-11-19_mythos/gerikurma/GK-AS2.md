# GK-AS2 — imza işleme ölçüm başlatıcısının onarımı, E kolunun yeniden üretimi, `void` engelinin onarımı — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS2.md`. **Taban:** main `dd2dda14` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-AS2_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS2/`. **Sert son:** 11:00. `import karadul` → worktree. Başlangıç 08:09; `uptime` 08:13 yük 5,42 / 5,74 / 5,73; disk boş 274 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Başlatıcıyı oku; ürünün ayarı nereden okuduğu | bitti (aşağıda) |
| 2 | Başlatıcı onarımı + `--cikti` + testler | bitti (aşağıda), commit "Ölçüm: GK-AS2 başlatıcı …" |
| 3 | Ön kayıt | bitti, `e53efe20` |
| 4 | `cat` K / E (Y1, Y7a) | bitti 08:22–08:24: Y1 ve Y7a TUTTU (aşağıda) |
| 5 | S8 E kolu, `derle_E.json` (Y2) | S8 E koşusu 08:24'te başladı (TAHMİN bitiş 08:45); K'nın derlenebilirliği bitti (aşağıda) |
| 6 | `void` engeli işlevlerinin gerçek dönüş dağılımı (Y3) | bitti 08:37: 375 işlevin 349'u (%93,1) kaynakta değer döndürüyor; klon olmayan 327'nin 315'i (%96,3) → V1 yazıldı |
| 7 | V1 + testler | bitti (aşağıda) |
| 8 | `cat` EV, S8 EV (Y4–Y6) | — |
| 9 | Mutasyon | — |
| 10 | Tam takım | — |

## Kalem 1 — ürün ayarı nereden okuyor, başlatıcı neden etkisiz

- **Ürünün okuduğu yer:** köprü (`karadul/ghidra/headless.py` 1125–1127) `getattr(self.config.analysis, "imza_isleme", "kapali")` ve `imza_tablosu_ghidra`'yı, geçiş (`imza_isleme.kopru_gecisi` → `bayraklari_oku`) `imza_isleme_politikasi`'nı ve `imza_isleme_gecis2_seri`'yi **`Config` örneğinden** okur. Örnek `karadul analyze` içinde `cli._load_config(config_path)` → `Config.load(path)` ile kurulur: `--config <yaml>` verilmişse YAML'dan (`Config._from_dict`: bilinmeyen anahtar hata, tip denetimi, `yaml_keys`), verilmemişse çalışma dizinindeki `karadul.yaml`'dan, o da yoksa `Config()` (öntanım).
- **Neden etkisizdi:** 30 Kasım'dan beri (`30af2fac`) üç alan `AnalysisConfig`'in dataclass alanı. Dataclass `__init__`'i öntanımı sınıf yaratılırken yakalar; `setattr(AnalysisConfig, alan, deger)` sınıf özniteliğini değiştirir ama `AnalysisConfig()` örneği `"kapali"` alır. GK-AS1'in ölçümleri yamasız `config.py` ile yapıldı (alan yoktu; sınıf özniteliği `getattr`'a görünüyordu): o koşularda bayrak uygulanmıştı, `30af2fac`'tan sonra uygulanmıyor.
- **Ürünün var olan ayar yolu var:** `analyze --config <yaml>` (ayar dosyası; ortam değişkeni yok). Üç dataclass alanı bu yoldan verilir. Dataclass alanı olmayan ölçüm düğmesi (`imza_isleme_gecis2_seri`; yalnız `ES` kolu) YAML'da "bilinmeyen anahtar" hatası verir: o, `Config.load`'ın döndürdüğü **örneğe** yazılır.

## Kalem 2 — başlatıcı onarımı, kendi denetimi, `--cikti` (08:20–08:45)

- **Onarım (`scripts/arge/gerikurma/imza_isleme_olc.py`; ürün koduna ve `config.py`'ye dokunulmadı):** `baslat` kolun dataclass alanlarını ürünün ayar dosyası biçiminde (`analysis:` bölümü) koşu dizinine yazar (`gkas2_ayar.yaml`) ve `analyze --config <yaml>` ile koşar; dataclass alanı olmayan `imza_isleme_gecis2_seri` (`ES` kolu) `Config.load`'ın kurduğu **örneğe** yazılır (yükleyici sarılır; sınıfa dokunulmaz). Koşmadan önce ürünün kuracağı örnek aynı yoldan kurulur (`ornek_kur`) ve kolun her alanı denetlenir (`ornek_denetle`); sapma varsa ürün koşulmaz, çıkış kodu 4 (`bayrak_uygulanmadi`).
- **Kendi denetimi:** `kos` her koşunun sonunda (`kosu_sonu`) geçişin raporunu (`static/ghidra_imza_isleme.json`, yoksa `ghidra_output/imza_isleme.json`) arar: açık kolda `gecis` bölümü ve içindeki politika adı kolunkiyle aynı olmalı (`ES`'te `gecis_2_seri` de), tablo kolunda `tablo` bölümü olmalı; **bayrak kapalı kolda (`K`) rapor OLMAMALI.** Tutmazsa durum `bayrak_uygulanmadi`, `BITTI` yazılmaz, kanıt `bayrak_kaniti.json`'a yazılır, `urun_kos.main` koşuyu bitmeyen sayar (çıkış kodu 1). Yeni kol `K` (bayraklar kapalı, ayar dosyası yok) aynı betikle koşulabilir.
- **Çıktı kökü:** dosya yazan 11 alt komutun hepsi `--cikti <dizin>` ister (öntanım yok); özetler `<dizin>/ozet/`, `derle`'nin K2 ara ürünü `<dizin>/olcum/<ad>/`. Var olan dosya ya da ölçüm dizini `--uzerine-yaz` olmadan yazılmaz. `GKAS1/`, `GKAS0/`, `ANA/` salt okunur (`SALT_OKUNUR_KOKLER`; içine yazma isteği hata).
- **Ölçüm kaydı (ürün; kararı değiştirmez):** `imza_karari.Cagri`'ya `donus_boy` (CALL çıkışının bayt sayısı; okunmuyorsa 0), `imza_karari.void_engeli_islevleri` ve geçiş raporuna `void_engeli_islevler` (adres, eylem, okuyan / bütün çağıran, okunan boylar). Y3'ün işlev kümesi ve V1'in "çağıranların okuduğu genişlik"i buradan. Gerekçe: GK-AS1'in raporu yalnız sayı taşıyordu; `void` engeli işlevlerinin hangileri olduğu çıktıdan kesin çıkarılamıyor.
- **Yeni ölçüm alt komutları:** `void_donus` (Y3: `void` engeli işlevleri ↔ dbgsym dönüşü) ve `dogruluk`'ta dönüş düzeyi (`donus`: tanım satırının dönüşü `void` mu ↔ DWARF'ta dönüş tipi var mı; `fazla` = tanım değer döndürüyor, kaynak `void`; `eksik` = tanım `void`, kaynak değer döndürüyor) + `--karsi A:B` (E ↔ EV geçişleri).
- **Test:** yeni `tests/test_gk_as2_baslatici.py` 50 (eski hatanın kendisi: sınıf özniteliği örneğe ulaşmıyor; kurulan örnekte alanlar beklenen değerde, 4 açık kol; ayar dosyası ürünün katı yükleyicisinden geçiyor; ek alan örneğe yazılıyor sınıfa değil; öntanımlı örnek reddediliyor; sapmada ürün koşulmuyor; kanıt denetiminin 11 durumu; uygulanmamış koşu `bayrak_uygulanmadi` + `BITTI` yok; 11 yazan alt komut `--cikti` istiyor; salt okunur kök; üstüne yazmama; void engeli kaydı; dönüş ayrıştırması; DWARF dönüşü; Y3 sınıfları). `tests/test_gk_as1_imza_isleme.py`: sahte varnode'a `getSize`, çağrı kaydı testinde boy beklentisi (bayatlayan). Üç dosya: 123 geçti.

## Kalem 4 — `cat` K / E (08:22–08:24, yük altında: `uptime` 08:13 5,42 / 5,74 / 5,73)

- **Ürün ağacı:** `~/karadul_olcum/urun-e53efe20` (bu dalın `e53efe20`'ı, `git worktree add --detach` + altı veri bağı; worktree'de kod yazılırken koşu etkilenmesin diye). Koşu betiği `ozet/betikler/kos.sh` (bütün kollar onarılmış başlatıcıyla: `imza_isleme_olc.py kos --kol …`).
- **Kendi denetimi:** `cat_K/…/bayrak_kaniti.json` `tamam` (rapor yok, beklenen); `cat_E/…/bayrak_kaniti.json` `tamam`, `politika: kanit`, rapor `static/ghidra_imza_isleme.json`.
- **Y7a: TUTTU.** Bu dalın ürünü, bayraklar kapalı (`cat_K`) ↔ `ANA/s8_taban_82595172` `cat`: 322 dosya (`static/ghidra_*.json`, `symbols.json`, `ghidra_output/*.json`, `decompiled/*.c`), **fark 0**, ad haritası eşit (`ozet/esitlik_Y7a_cat_ANA_K.json`).
- **Y1: TUTTU.** K ↔ E: 322 ortak dosyanın 37'si farklı (`ghidra_functions.json`, `ghidra_decompiled.json`, 33 decompile dosyası …), E'de geçiş raporu var (`ozet/esitlik_Y1_cat_K_E.json`). E'nin derlenebilirliği GK-AS1'in `derle_cat_E.json`'ıyla **birebir**: dosya 109, geçen 41, argüman hatalı dosya 13 (hata 20), `-Wint-conversion` 36, yalnız argüman sayısına takılan 2. K'da geçip E'de düşen 6 / yeni geçen 6; düşen dosyaların listesi GK-AS1'inkiyle aynı (`ozet/dosya_fark_cat_K_cat_E.json`; altısı `cagri_tip`).
- **K (taban `ANA/s8_taban_82595172`, S8) derlenebilirliği** (`ozet/derle_K.json`, 08:15–08:20, yük altında): dosya 7 127, geçen **1 705**, argüman hatalı dosya **2 746** (hata 6 960), `-Wint-conversion` 3 767, yalnız argüman sayısına takılan 664 — GK-AS1'in K0'ıyla (`408def9f`) birebir.

## Kalem 6a — Y3 küçük sınama (`cat`, E kolu; A-42)

- `void_donus` (`ozet/void_donus_cat_E.json`): `void` engeline takılan ve işlenen 8 işlevin **7'si kaynakta değer döndürüyor** (boy 8: 6, boy 4: 1), 1'i kaynakta `void`. Değer döndüren 7'nin hepsinde çağıranların okuduğu boy kaynağın boyuna eşit (`oku8_kaynak8` 6, `oku4_kaynak4` 1).
- **Ayrıştırma düzeltmesi:** Debian dbgsym'leri dwz'li; tip ve ad başvuruları ek dosyada (`usr/lib/debug/.dwz/aarch64-linux-gnu/<paket>.debug`, `<alt 0x…>`). DWARF okuyucu ek dosyayı da okuyor (`dwz_ek_dosyasi`); zincir ek dosyada koparsa dönüş `void` sayılmaz (`dwarf_zinciri_kopuk`). Doğrulama: cat'te 101 kod üreten işlev, 25'i `void`, 76'sı değer (8 bayt 62, 4 bayt 13, 1 bayt 1); örnek DIE'ler elle okundu (`0x3480`: `system.h:750`, `DW_AT_type` yok; `0x62d0`: `quotearg.c:956`, `DW_AT_type` ek dosyada).

## Kalem 6 — Y3: `void` engeli işlevlerinin kaynaktaki gerçek dönüşü (Debian 7 ikili, E kolu; 08:37)

`void_donus --kok s8_E` (`ozet/void_donus_E.json`): geçiş raporunun `void_engeli_islevler` listesi (işlenmeyenler hariç) ↔ dbgsym DWARF (dwz ek dosyası dahil; Ghidra tabanı +0x100000). İşlev sayısı GK-AS1'in sayımıyla birebir (cat 8, sort 34, tree 7, sqlite3 21, htop 39, tmux 126, zstd 140 = **375**).

| | cat | sort | tree | sqlite3 | htop | tmux | zstd | toplam |
|---|---|---|---|---|---|---|---|---|
| kaynakta değer döndürüyor | 7 | 31 | 7 | 19 | 35 | 120 | 96 | **315** |
| kaynakta `void` | 1 | 3 | 0 | 2 | 2 | 2 | 2 | **12** |
| GCC klonu, değer / `void` | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 2 / 0 | 4 / 0 | 28 / 14 | **34 / 14** |
| DWARF'ta yok | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

- **Klon olmayan 327 işlevin 315'i (%96,3) kaynakta değer döndürüyor; 12'si (%3,7) `void`.** Klonlar dahil 375'in 349'u (%93,1). Klon (`.part` / `.constprop` / `.isra`) dönüşü kaynağınkinden farklı olabilir (GCC kullanılmayan dönüşü atabilir): ayrı sayıldı.
- Değer döndürenlerin kaynak boyu: 8 bayt 219, 4 bayt 87, 1 bayt 8, 12 bayt 1.
- **Okunan boy ↔ kaynak boyu (315):** eşit 291 (`8↔8` 217, `4↔4` 73, `1↔1` 1); çağıran kaynaktan geniş okuyor 22 (`8↔4` 14, `8↔1` 7, `16↔12` 1); dar okuyor 2 (`4↔8`).
- Okuyan çağıranların okuduğu boy kümesi (375): `{8}` 258, `{4}` 79, `{16}` 21, `{4, 8}` 11, `{8, 16}` 3, `{1}` 1, `{12}` 1, `{4, 16}` 1. **Farklı boy okunan işlev 15 / 375 (%4,0)** (en geniş okuma kuralı bunlarda devreye giriyor).
- **Karar:** kaynakta `void` olan pay %3,7 (≤ %50) → V1 yazıldı. Ön kayıttaki beklenti %70 – %95'ti: ölçülen %96,3 aralığın **üstünde** (beklenti tutmadı, yön tuttu).

## Kalem 7 — V1 (bayrak arkasında yeni politika seçeneği; öntanım değişmez)

- **`karadul/ghidra/imza_karari.py`:** yeni politika `kanit_v1` (`POLITIKA_KANIT_V1`; `POLITIKALAR`'a eklendi; `OLAGAN_POLITIKA` `kanit` kaldı). `kanit`'in aynısı; tek fark `void` engelinde: geçiş 1 `void` bulduysa ve en az bir çağıran dönüş yazmacını okuyorsa dönüş işlenir, boyu okuyan çağıranların **en geniş** okuması (`Karar.donus_boy`); okuyanlar farklı boy okuyorsa `Karar.okuma_farkli`. Okunan boy bilinmiyorsa (0) engel kalır. Sayım: `void_engeli.v1_boyla_islenen` (boya göre) ve `v1_okuma_farkli` (yalnız V1 kararı varsa; `kanit` / `hepsi` raporu değişmez).
- **`karadul/ghidra/imza_isleme.py`:** `v1_donusu` dönüşü `Undefined.getUndefinedDataType(boy)` + çağrı düzeninin o boy için dönüş deposu (`getStorageLocations`'ın ilk öğesi; genişletmedeki yolun aynısı) ile kurar; depo yoksa `ValueError("v1_donus…")`. `_isle_v1_yedekli` iki işlemede de kullanılır: V1 deposu bulunamazsa işlev engelle (dönüş korunarak) işlenir ve `hata.v1_donus_engel_geri` sayılır; başka hata eskisi gibi işlevi düşürür.
- **Ölçüm betiği:** yeni kol `EV` (`imza_isleme: acik`, politika `kanit_v1`); kendi denetimi politika adını `kanit_v1` arar.
- **`config.py`:** alanın yorumu politika listesini sayıyor (`"kanit" | "hepsi"`); `kanit_v1`'i ekleyen yorum yaması `docs/arge/2026-11-23_dalga1/yamalar/GKAS2__config.py.patch` (`git apply --check` geçiyor; uygulanmadı). Davranış için gerekmiyor (alan `str`, doğrulama `imza_karari.POLITIKALAR`'dan).
- **Test:** yeni `tests/test_gk_as2_v1.py` 14 (en geniş okuma + işaret, boy bilinmezken engel, `kanit` aynı girdide engeli koruyor, engel yokken V1 = `kanit`, genişletmede de, tutarsızda işlenmez, sayım ve `kanit` raporunun değişmemesi, bayraktan okunması; sahte Ghidra ile `v1_donusu`'nun deposu, depo yokken hata, yedekli işlemenin boyu geçirmesi ve engeli geri koyması, başka hatayı yutmaması). `tests/test_gk_as1_imza_karari.py`: `POLITIKALAR` beklentisi üç öğe (bayatlayan). Dört dosya 147 geçti.
- **Mutasyon:** `mutation_specs_gk_as2.json` **23 / 23 öldü** (başlatıcı ve kendi denetimi 11, ölçüm kaydı 2, dönüş ölçümü 2, V1 8; `ozet/mutasyon_gk_as2.txt`). GK-AS1'in 20 tanımı bu dalda **20 / 20 öldü** (`ozet/mutasyon_gk_as1_tekrar.txt`; bayat `find` 0).
