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
| 6 | `void` engeli işlevlerinin gerçek dönüş dağılımı (Y3) | küçük sınama (`cat`) bitti: 8 işlevin 7'si kaynakta değer döndürüyor; Debian 7 ikili S8 E'yi bekliyor |
| 7 | V1 + testler | — |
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
