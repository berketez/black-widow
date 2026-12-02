# GK-AS2 — imza işleme ölçüm başlatıcısının onarımı, E kolunun yeniden üretimi, `void` engelinin onarımı — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS2.md`. **Taban:** main `dd2dda14` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-AS2_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS2/`. **Sert son:** 11:00. `import karadul` → worktree. Başlangıç 08:09; `uptime` 08:13 yük 5,42 / 5,74 / 5,73; disk boş 274 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Başlatıcıyı oku; ürünün ayarı nereden okuduğu | bitti (aşağıda) |
| 2 | Başlatıcı onarımı + `--cikti` + testler | bitti (aşağıda), commit "Ölçüm: GK-AS2 başlatıcı …" |
| 3 | Ön kayıt | — |
| 4 | `cat` K / E (Y1, Y7) | — |
| 5 | S8 E kolu, `derle_E.json` (Y2) | — |
| 6 | `void` engeli işlevlerinin gerçek dönüş dağılımı (Y3) | — |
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
