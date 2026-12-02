# GK-AS2 — imza işleme ölçüm başlatıcısının onarımı, E kolunun yeniden üretimi, `void` engelinin onarımı — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAS2.md`. **Taban:** main `dd2dda14` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-AS2_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS2/`. **Sert son:** 11:00. `import karadul` → worktree. Başlangıç 08:09; `uptime` 08:13 yük 5,42 / 5,74 / 5,73; disk boş 274 GiB.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Başlatıcıyı oku; ürünün ayarı nereden okuduğu | bitti (aşağıda) |
| 2 | Başlatıcı onarımı + `--cikti` + testler | bitti (aşağıda), commit "Ölçüm: GK-AS2 başlatıcı …" |
| 3 | Ön kayıt | bitti, `e53efe20` |
| 4 | `cat` K / E (Y1, Y7a) | bitti 08:22–08:24: Y1 ve Y7a TUTTU (aşağıda) |
| 5 | S8 E kolu, `derle_E.json` (Y2) | bitti 08:24–08:41 (koşu), 08:41–08:44 (derleme): Y2 TUTTU, birebir |
| 6 | `void` engeli işlevlerinin gerçek dönüş dağılımı (Y3) | bitti 08:37: 375 işlevin 349'u (%93,1) kaynakta değer döndürüyor; klon olmayan 327'nin 315'i (%96,3) → V1 yazıldı |
| 7 | V1 + testler | bitti (aşağıda) |
| 8 | `cat` EV, S8 EV / EV2 (Y4–Y6) | bitti: EV 08:44–09:06, EV2 09:23–09:41 (aşağıda) |
| 9 | Mutasyon | bitti: yeni 26 / 26, GK-AS1'in 20'si 20 / 20 (son kodda) |
| 10 | Tam takım | bitti: `9d2f7095` 12 202 / 55 / 0; son kod `16aa3a5e` 12 206 geçti / 55 atlandı / 1 kaldı (ağa bağlı test, aşağıda) |
| 11 | Koşu kökü temizliği | bitti (aşağıda) |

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

## Kalem 5 — S8 E kolu: Y2 (koşu 08:24–08:41, derleme 08:41–08:44; yük altında: `uptime` 08:29 8,31 / 7,58 / 6,47)

- **Kendi denetimi 8 / 8 `tamam`, politika `kanit`** (`s8_E/*/bayrak_kaniti.json`).
- **Y2: TUTTU, birebir.** `ozet/derle_E.json` (ikili başına döküm yeniden çıkarıldı): dosya 7 127, geçen **1 978**, argüman hatalı dosya **1 317** (hata 3 376), `-Wint-conversion` 2 390, yalnız argüman sayısına takılan 238. K'da (ANA tabanı) geçip E'de düşen **155**, yeni geçen 428 (`ozet/dosya_fark_K_E.json`); düşen dosya listesi GK-AS1'in `dosya_fark_K0_E.json`'ıyla ikili ikili **aynı** (cat 6, sort 8, tree 0, sqlite3 0, htop 7, debian/tmux 42, zstd 25, mac/tmux 67; yeni geçen de ikili ikili aynı).

  | ikili | dosya | geçen K → E | argüman hatalı dosya K → E |
  |---|---|---|---|
  | debian/cat | 109 | 41 → 41 | 26 → 13 |
  | debian/sort | 247 | 93 → 94 | 72 → 44 |
  | debian/tree | 120 | 19 → 22 | 15 → 4 |
  | debian/sqlite3 | 434 | 80 → 84 | 133 → 43 |
  | debian/htop | 613 | 142 → 207 | 257 → 133 |
  | debian/tmux | 1 925 | 418 → 451 | 967 → 792 |
  | debian/zstd | 1 089 | 350 → 369 | 313 → 96 |
  | mac/tmux | 2 590 | 562 → 710 | 963 → 192 |
  | **toplam** | **7 127** | **1 705 → 1 978** | **2 746 → 1 317** |

- Geçiş sayımları (`ozet/sayim_E.json`): işle 6 668, genişlet (karar) 206, tutarsız 221, `void` engeli 511 — GK-AS1'inkiyle aynı. Ad hattı K ↔ E (`ozet/ad_K_E.json`): işlev adı değişen 3, yerel ad kaydı değişen işlev 952, gövde değişen 4 169 / 10 316, tanımlayıcı kümesi değişen 3 650 — GK-AS1'inkiyle aynı.
- **Sonuç:** GK-AS1'in S8 E sayıları bağımsız olarak (onarılmış başlatıcı, kendini denetleyen koşu, bu dalın ürün ağacı) yeniden üretildi; 30 Kasım'da kaybolan ikili başına döküm yeniden yazıldı.

## Kalem 8a — `cat` EV (08:41–08:43)

- Kendi denetimi `tamam`, politika `kanit_v1`. Geçiş: işle 99 + genişlet 5, tutarsız 2; **`void` engelinde işlenmeyen 0; V1 ile boyla işlenen 8 (8 bayt 7, 4 bayt 1); farklı boy okunan 0; işleme hatası 0.**
- Tanım örnekleri (E → EV): `FUN_001062d0` `void` → `undefined8`, `FUN_00107980` `void` → `int` (geçiş 2'nin decompile'ı `undefined4`'ü kullanımdan `int` yazıyor), `FUN_00103480` `void` → `undefined *` (Y3'te kaynakta `void` çıkan tek işlev: V1'in yanlış "değer döndürüyor" dediği sınıf).
- **Y7b: TUTTU.** EV iki koşu: 324 dosya fark 0, ad haritası eşit (`ozet/esitlik_Y7b_cat_EV_EV2.json`).
- Derlenebilirlik `cat`: EV = E (41 / 13; E ↔ EV düşen 0, yeni 0): `cat`'te düşen 6 dosyanın 6'sı `cagri_tip`, `void` sınıfı yok.
- **GK-E2'nin iki örneği E'nin `void` engeli listesinde YOK:** mac/tmux `FUN_100026c48` ve debian/sort `FUN_0010d38c`'nin doğrudan çağıranı yok (decompile başlığında `Callers: 0`; dolaylı çağrılıyorlar). Geçiş 1 `void` buluyor, dönüşü okuyan CALL yok → `void` işleniyor. V1 bu sınıfa dokunamaz (sinyal yok); EV'deki tanımları S8 EV'den.

## Kalem 8b — doğruluk küçük sınaması (`cat`; K = ANA tabanı, E = S8 E, EV = `cat_EV`; `ozet/dogruluk_kucuk_cat.json`)

| | tanım doğru / fazla / eksik (96) | çağrı noktası doğru / fazla / eksik (120) | dönüş doğru / fazla / eksik (99) |
|---|---|---|---|
| K | 81 / 0 / 15 | 93 / 4 / 23 | 43 / 4 / 52 |
| E | 84 / 1 / 11 | 106 / 3 / 11 | 44 / 4 / 51 |
| EV | 84 / 1 / 11 | 106 / 3 / 11 | **50** / 5 / **44** |

- E → EV: çağrı noktası ve tanım değişmedi (geçiş 0 / 0); dönüşte yanlış → doğru 7, doğru → yanlış 1 (`FUN_00103480`, kaynakta `void`).
- **Bulgu:** K'da bile `cat`'in 99 işlevinin 52'si kaynakta değer döndürüyor ama decompile'da `void` ("eksik"). V1 yalnız dönüşü bir çağıranca okunanlara dokunur (`cat`'te 8); öbür "eksik"lerin çağıranı dönüşü okumuyor ya da doğrudan çağıranı yok. Y6'nın "eksik en az %50 azalır" beklentisi `cat`'te tutmuyor (51 → 44, −%14); S8 hükmü aşağıda.

## Ana oturumun ek hükmü (09:0x)

S8'in **E ve EV kollarının ürün çıktıları silinmez** (8 ikili; `out/src` ve `ws/workspaces/*/*/static/`, `ghidra_data.json` dahil): ana oturum bu iki kökte önsözün K4 kolunu ölçecek. Yalnız bunların dışı (Ghidra proje dizinleri, önbellek, K2 ara ürünü) silinebilir. (Bilgi: GK-VT2 ve GK-TK main'e girdi, main `24382d82`; bu paketin tabanı ve dosya kümesi değişmiyor.)

## Kalem 8c — S8 EV (V1'in ilk biçimi, `9d2f7095`; koşu 08:44–09:06, yük altında: `uptime` 08:51 19,18 / 17,83 / 14,03)

- Kendi denetimi 8 / 8 `tamam`, politika `kanit_v1`. V1 ile boyla işlenen **511** (8 bayt 365, 4 bayt 117, 16 bayt 27, 12 bayt 1, 1 bayt 1); farklı boy okunan 21; `void` engelinde işlenmeyen 0; işleme hatası debian/tmux 1 (`InvalidInputException`), zstd 3 (genişletme; E ile aynı); V1 deposu bulunamayan 0 (`ozet/sayim_EV.json`).
- **Derlenebilirlik (`ozet/derle_EV.json`): geçen 1 978 → 1 938 (−40), argüman hatalı dosya 1 317 → 1 317, `-Wint-conversion` 2 390 → 2 417.** K'da geçip EV'de düşen **194** (E 155), yeni geçen 427 (`ozet/dosya_fark_K_EV.json`). E ↔ EV: düşen 40, yeni geçen **0** (`ozet/dosya_fark_E_EV.json`).
  - E'de geçip EV'de düşen 40'ın sınıfı: `undefined1[16]` / `[12]` dönüşü ("brackets are not allowed here", "function cannot return array type") 23 (hepsi zstd); "incompatible pointer to integer conversion returning" (tanım `undefined8`, gövde işaretçi döndürüyor) 14; `eksik_bildirim_islev` 2; üye erişimi 1. İkili başına: debian/tmux 7, zstd 24, mac/tmux 9.
  - **K'da geçip düşenlerin `eksik_bildirim_islev` sınıfı kalkmadı:** "yalnız `eksik_bildirim_islev`" E 123 → EV 119. Nedeni (örnek sort `FUN_00113a44`): veritabanı dönüşü artık `undefined8`, ama ikinci işlemeden sonraki decompile dönüşü kullanımdan `void *` yazıyor; `bildirim.py` veritabanı imzası ↔ tanım metnini birebir karşılaştırdığı için ("esas") yine "çelişki". V1'in ilk biçimi ikinci işlemede (tip kilidi) dönüşü yine `undefined<boy>` işliyordu: parametrelerdeki tip kilidinin dönüşte karşılığı yoktu.
- **Doğruluk (Debian 7 ikili, dbgsym; `ozet/dogruluk_elf_KEEV_toplam.json`):**

  | | tanım doğru / fazla / eksik | çağrı noktası doğru / fazla / eksik | dönüş doğru / fazla / eksik |
  |---|---|---|---|
  | K | 3 733 / 43 / 351 (4 127) | 12 153 / 423 / 1 476 (14 052) | 3 292 / 45 / 779 (4 116) |
  | E | 3 802 / 90 / 235 | 13 039 / 574 / 439 | 3 316 / 45 / 757 (4 118) |
  | EV | 3 802 / 90 / 235 | 13 039 / 574 / 439 | **3 592** / 57 / **444** (4 093) |

  E → EV: tanım ve çağrı noktası geçişi 0 / 0 (birebir aynı); **dönüş yanlış → doğru 288, doğru → yanlış 12.** K'nın ve E'nin tanım / çağrı noktası sayıları GK-AS1'inkiyle birebir. Dönüş ölçülen işlev sayısı EV'de 25 az (tanım satırı ayrıştırılamayan dizi dönüşleri).
- Ad hattı E ↔ EV (`ozet/ad_E_EV.json`): işlev adı değişen **0**, yerel ad kaydı değişen işlev 3, gövde değişen 591 / 10 316, tanımlayıcı kümesi değişen 501.
- GK-E2'nin iki örneği EV'de de `void` (`FUN_100026c48`, `FUN_0010d38c`): doğrudan çağıranları yok, V1'in sinyali yok (kalem 8a).
- **Hüküm (ön kayıt):** Y4 TUTMADI (194; beklenti 20 – 70), Y5 TUTMADI (1 938; beklenti 2 050 – 2 200; argüman hatalı 1 317 ≤ 1 330 tuttu), Y6: çağrı noktası / tanım E'ye eşit (tuttu), dönüş doğrusu arttı (3 316 → 3 592, tuttu), "eksik" 757 → 444 (−%41; "en az %50" TUTMADI), `fazla` +12 = Y3'teki kaynakta `void` 12 (tuttu, sınırda).
- **Sonraki adım (ek ön kayıt `03276715`):** V1'in son biçimi (`f77d5104`): ikinci işlemede dönüş geçiş 2'nin tipiyle (boy aynıysa), 8 bayttan geniş okumada engel. Kol **EV2**.

## Kalem 8d — V1'in son biçimi (`f77d5104`; ek ön kayıt `03276715`) ve küçük sınaması (`sort`, 09:15–09:22)

- **Değişiklik:** `imza_karari`: V1 yalnız okunan en geniş boy 1 … 8 bayt ise (`V1_EN_BUYUK_BOY`); daha genişte `void` engeli kalır. `imza_isleme`: ikinci işlemede V1 işlevinin dönüşü, geçiş 2'nin dönüşü `void` değil ve boyu V1 boyuna eşitse geçiş 2'nin tipiyle işlenir (`v1_tip_kilidi_mi`; raporda `isleme_2.v1_tip_kilidi`). Test `tests/test_gk_as2_v1.py` 14 → 21; dört dosya 154 geçti. Mutasyon `mutation_specs_gk_as2.json` 23 → **26 / 26** (yeni: geniş okuma, tip kilidi yalnız ikinci işlemede, boy eşitliği; iki tanımın `find`'ı yeni satıra taşındı). V1 GK-AS1'in iki mutant `find`'ını bayatlattı (`void` engeli satırı): düzeltildi, **20 / 20**.
- **Küçük sınama (`sort`; A-42):** kendi denetimi `tamam`. V1 ile işlenen 33 (8 bayt 26, 4 bayt 6, 1 bayt 1), 16 bayt okunan 1 işlevde engel kaldı (`donus_islenmedi` 1), **ikinci işlemede tip kilidi 33 / 33**. GK-AS1'in örneği `FUN_00113a44`: veritabanı `void *`, tanım `void *` (EV'de `undefined8` ↔ `void *`: çelişki kalktı). Derlenebilirlik `sort`: geçen K 93 / E 94 / **EV2 95**; K'da geçip düşen E 8 → EV2 7, yeni geçen 9 (`ozet/derle_sort_EV2.json`, `ozet/dosya_fark_K_sort_EV2.json`). İki koşu: decompile ve dökümler eşit, yalnız BSim dosyaları (5) farklı (ikinci koşu taze önbellekle: OL2'nin "boş depoda sorgu atla" davranışı; bu paketle ilgisiz); `cat` ile ayrı belirlenimcilik koşusu S8 EV2'den sonra.
- **Koşu dizini notu:** küçük sınamanın ilk koşusu yanlışlıkla `cat_EV2/` köküne yazıldı (orada EV'nin ikinci `cat` koşusu da duruyor; `cat`'in `BITTI`'si olduğu için yeniden koşulmadı, kökün `kosu_kunyesi.json`'ı EV2'ninkiyle değişti). İkinci koşu `cat_EV2b/`.
- **S8 EV2** 09:23'te başladı (TAHMİN bitiş 09:45, yük altında); ardından taze kökte bir `cat` EV2 (Y7'). Tam takım `16aa3a5e`'nin koduyla yeniden koşuluyor.

## Kalem 8e — S8 EV2 (V1'in son biçimi, `f77d5104`; koşu 09:23–09:41, derleme 09:41–09:44; yük altında: `uptime` 09:25 16,60 / 14,06 / 13,57)

- Kendi denetimi 8 / 8 `tamam`, politika `kanit_v1`. V1 ile işlenen **483** (8 bayt 365, 4 bayt 117, 1 bayt 1); 8 bayttan geniş okunan 28 işlevde engel kaldı; **ikinci işlemede tip kilidi 483 / 483**; farklı boy okunan 17; işleme hatası E ile aynı (debian/tmux 1, zstd 3) (`ozet/sayim_EV2.json`).
- **Derlenebilirlik (`ozet/derle_EV2.json`): geçen 2 068** (E 1 978: +90), argüman hatalı dosya 1 317, `-Wint-conversion` 2 447 (E 2 390). K'da geçip düşen **168**, yeni geçen 531 (`ozet/dosya_fark_K_EV2.json`). E ↔ EV2: düşen 16, yeni geçen **106** (`ozet/dosya_fark_E_EV2.json`).

  | ikili | geçen K / E / EV / EV2 |
  |---|---|
  | debian/cat | 41 / 41 / 41 / 41 |
  | debian/sort | 93 / 94 / 94 / 95 |
  | debian/tree | 19 / 22 / 22 / 22 |
  | debian/sqlite3 | 80 / 84 / 84 / 84 |
  | debian/htop | 142 / 207 / 207 / 217 |
  | debian/tmux | 418 / 451 / 444 / 448 |
  | debian/zstd | 350 / 369 / 345 / 384 |
  | mac/tmux | 562 / 710 / 701 / 777 |
  | **toplam (7 127)** | **1 705 / 1 978 / 1 938 / 2 068** |

  - E'de geçip EV2'de düşen 16: "incompatible pointer to integer conversion returning" / atama 14 (tanımın dönüşü tamsayı, gövde işaretçi döndürüyor: geçiş 2'nin dönüş tipi gövdeyle uyuşmuyor), üye erişimi 1, `eksik_bildirim_islev` 1.
- **Doğruluk (Debian 7 ikili, dbgsym; `ozet/dogruluk_elf_KEEV2_toplam.json`):** tanım ve çağrı noktası EV2 = E (geçiş 0 / 0). **Dönüş: doğru 3 598 / fazla 55 / eksik 445 (4 098); E → EV2 yanlış → doğru 291, doğru → yanlış 10.**
- Ad hattı E ↔ EV2 (`ozet/ad_E_EV2.json`): işlev adı değişen **0**, yerel ad kaydı değişen işlev 1, gövde değişen 1 050 / 10 316, tanımlayıcı kümesi değişen 680.
- **Y7': TUTTU.** `cat` EV2, iki taze kök (`s8_EV2` ve `cat_EV2c`): 324 dosya fark 0, ad haritası eşit (`ozet/esitlik_Y7_cat_EV2_iki.json`).
- GK-E2'nin iki örneği EV2'de de `void` (doğrudan çağıranları yok).

## Bulgu — "çelişki"nin asıl sınıfı (ön kayıtta yok; bilgi; `ozet/celiski_sinifi.txt`, betik `ozet/betikler/celiski_sinifi.py`)

EV2'de bile K'da geçip düşen 168 dosyanın 116'sı "yalnız `eksik_bildirim_islev`". Örnek (sort `FUN_0010a040.c` → `FUN_00109f44`): veritabanı `ulong FUN_00109f44(undefined8 *, undefined8 *)` = ham decompile; ama ürün projesindeki tanım (`out/src`) `ulong FUN_00109f44(uint64_t *array, uint64_t *array_2)`: yeniden kurma `undefined8 *` → `uint64_t *` yazıyor, `bildirim.py` veritabanı imzası ↔ proje tanımını birebir karşılaştırıyor → "çelişki", bildirim yazılmıyor. K'da veritabanı imzası bilgisiz (`undefined`, parametre yok) olduğu için karşılaştırma hiç yapılmıyor.

Ürün projesindeki tanımlar ↔ bilgili Ghidra imzası (`bildirim`'in kendi ayrıştırıcısıyla; thunk olmayan işlevler):

| kol | bilgili imzalı tanım | çelişki | yalnız `undefined…` tipi yeniden kurmada değişmiş | dönüş `undefined` ↔ tanım `void` | öteki |
|---|---|---|---|---|---|
| K | 0 | 0 | 0 | 0 | 0 |
| E | 6 338 | 3 618 | **3 370** | 242 | 6 |
| EV | 6 396 | 3 676 | 3 670 | 0 | 6 |
| EV2 | 6 379 | 3 503 | **3 495** | 2 | 6 |

- **GK-AS1'in "baskın sınıf `void` engeli" yorumu yanlıştı:** E'de çelişkili tanımların %6,7'si (242 / 3 618) `void` ↔ `undefined`; %93'ü yeniden kurmanın `undefined…` tiplerini değiştirmesi. V1 `void` sınıfını kapattı (242 → 2) ve E'de de K'da da geçmeyen 106 dosyayı geçirdi; K'da geçip düşenlerin asıl nedeni önsöz tarafında.
- **Öneri (karar ana oturumun; bu paketin dosyası değil):** önsöz (`bildirim.py`) Ghidra imzasındaki `undefined…` konumlarını "bilgisiz" saysın (tanımın o konumdaki tipi geçerli) ya da karşılaştırmayı ürün projesinin yeniden yazdığı imzayla yapsın. Bu, K'da geçip E / EV2'de düşen dosyaların çoğunu geri getirmeli (TAHMİN; ölçülmedi).

## Sonuç

**İlk satır: S8'de geçen dosya / argüman hatalı dosya / K'da geçip düşen dosya — K 1 705 / 2 746 / — → E (yeniden üretim) 1 978 / 1 317 / 155 → EV (V1 ilk biçim) 1 938 / 1 317 / 194 → EV2 (V1 son biçim) 2 068 / 1 317 / 168 (7 127 dosya).**

### Hüküm tablosu (S8, ürün kipi)

| | K | E | EV | EV2 |
|---|---|---|---|---|
| geçen | 1 705 | 1 978 | 1 938 | **2 068** |
| argüman hatalı dosya (hata) | 2 746 (6 960) | 1 317 (3 376) | 1 317 (3 376) | 1 317 (3 376) |
| `-Wint-conversion` dosyası | 3 767 | 2 390 | 2 417 | 2 447 |
| K'da geçip düşen / yeni geçen | — | 155 / 428 | 194 / 427 | 168 / 531 |
| ELF tanım doğru / fazla / eksik (4 127) | 3 733 / 43 / 351 | 3 802 / 90 / 235 | = E | = E |
| ELF çağrı noktası doğru / fazla / eksik (14 052) | 12 153 / 423 / 1 476 | 13 039 / 574 / 439 | = E | = E |
| ELF dönüş doğru / fazla / eksik | 3 292 / 45 / 779 (4 116) | 3 316 / 45 / 757 (4 118) | 3 592 / 57 / 444 (4 093) | **3 598 / 55 / 445** (4 098) |
| E'ye göre dönüş yanlış → doğru / doğru → yanlış | — | — | 288 / 12 | 291 / 10 |
| işlev adı değişen (E'ye göre) | — | — | 0 | 0 |
| V1 ile işlenen / engel kalan | — | — (511 engel) | 511 / 0 | 483 / 28 |

### Ön kaydın hükmü

- **Y1: TUTTU.** `cat` E ≠ K (37 dosya, geçiş raporu var); E'nin sayıları GK-AS1'inkiyle birebir.
- **Y2: TUTTU, birebir.** 1 978 / 1 317 / 155 (fark 0); düşen ve yeni geçen dosyalar ikili ikili aynı; K 1 705 de birebir.
- **Y3: yön TUTTU, aralık TUTMADI.** Klon olmayan 327 işlevin %96,3'ü kaynakta değer döndürüyor (beklenti %70 – %95; üstünde). Kural (`void` payı ≤ %50) → V1 yazıldı.
- **Y4: TUTMADI.** EV 194, EV2 168 (beklenti 20 – 70; ek ön kayıttaki Y4' de tutmadı). Neden: düşenlerin asıl sınıfı `void` değil, önsözün `undefined…` ↔ yeniden kurma tipi karşılaştırması (yukarıda).
- **Y5: EV TUTMADI (1 938), EV2 TUTTU (2 068; Y5' 2 050 – 2 200).** Argüman hatalı dosya 1 317 ≤ 1 330: üç kolda da tuttu.
- **Y6:** çağrı noktası ve tanım E'ye eşit (EV, EV2: geçiş 0) — TUTTU; dönüş doğrusu arttı (3 316 → 3 592 / 3 598) — TUTTU; "eksik en az %50 azalır" — **TUTMADI** (757 → 444 / 445, −%41); `fazla` artışı ≤ Y3'ün kaynakta `void` sayısı (12): EV +12, EV2 +10 — TUTTU. Y6' (EV2 dönüş doğru ≥ 3 572): TUTTU.
- **Y7: TUTTU.** (a) bu dalın bayraksız `cat`'i ANA tabanıyla bayt eşit (322 dosya); (b) EV iki koşu `cat` bayt eşit (324); Y7' EV2 iki koşu `cat` bayt eşit (324).
- **Y8: TUTTU.** Yeni tanım 26 / 26 (≥ 6); GK-AS1'in 20 tanımı 20 / 20 (V1'in bayatlattığı iki `find` düzeltildi).
- Ek: GK-E2'nin iki örneği E'nin `void` engeli listesinde değil (doğrudan çağıranı yok; V1 dokunmadı, EV / EV2'de tanım `void`) — beklenti tuttu. Farklı boy okunan `void` engeli işlevi Debian'da 15 / 375 (%4,0; TAHMİN %0 – %10 tuttu); S8 EV2'de 17. İşlev adı değişen E ↔ EV / EV2: 0 (TAHMİN 0 – 5 tuttu).

### Test, mutasyon, tam takım

- Yeni test: `tests/test_gk_as2_baslatici.py` 51, `tests/test_gk_as2_v1.py` 21 (toplam 72). Bayatlayan: `tests/test_gk_as1_imza_isleme.py` (sahte varnode boyu, çağrı kaydı beklentisi), `tests/test_gk_as1_imza_karari.py` (`POLITIKALAR`).
- Mutasyon: `mutation_specs_gk_as2.json` **26 / 26 öldü** (`ozet/mutasyon_gk_as2_son.txt`); `mutation_specs_gk_as1.json` **20 / 20** (`ozet/mutasyon_gk_as1_son.txt`). Dokunulan dosyalara bakan başka tanım dosyası yok (yalnız `gk_as1` ve `gk_as2`).
- Tam takım (geçici veri bağlarıyla; `config.py` yamasız): `9d2f7095` (V1 ilk biçim) **12 202 geçti / 55 atlandı / 0 kaldı** (928 sn, yük altında: `uptime` 08:44 16,75); son kod `16aa3a5e` **12 206 geçti / 55 atlandı / 1 kaldı** (754 sn, yük altında: `uptime` 09:25 16,60). Kalan tek test `tests/test_source_matcher_core.py::TestIntegration::test_resolve_and_fingerprint_highlight_js`: ağdan `unpkg.com`'u okuyor, "read operation timed out" — ağa bağlı, ilk koşuda geçti, bu paketin dosyalarıyla ilgisi yok (yeniden koşulmadı: ağa çıkıyor). Beklenen toplam 12 126 + 72 yeni + 9 (`POLITIKALAR`'a eklenen `kanit_v1` ile parametreli GK-AS1 testleri) = 12 207.
- Yama: `docs/arge/2026-11-23_dalga1/yamalar/GKAS2__config.py.patch` (yalnız yorum: politika listesine `kanit_v1`; uygulanabilirlik denetimi geçiyor; uygulanmadı).

### Sapmalar

- **V1 iki biçimde ölçüldü.** Gönderimdeki V1 (EV, `9d2f7095`) geçeni düşürdü; ikinci işlemede dönüş tip kilidi ve 8 bayt sınırı eklenen son biçim (EV2, `f77d5104`) ek ön kayıtla (`03276715`, EV'den sonra, EV2'den önce) ölçüldü. Son biçimde ikinci işleme geçiş 2'nin dönüş tipini işliyor: bu, gönderimdeki "tip iddiası değil, boy" ilkesinden sapmadır (dönüşte de parametrelerdeki tip kilidinin aynısı; tip decompile'ın kendi kullanım çıkarımı). Ürün kodunda yalnız son biçim var.
- Ölçüm kaydı (`void_engeli_islevler`, `Cagri.donus_boy`) ürün koduna, ölçümden önce, V1'den ayrı commit'te girdi (kararı değiştirmez; Y3'ün işlev kümesi için).
- Küçük sınamanın ilk `sort` koşusu yanlışlıkla `cat_EV2/` köküne yazıldı (kalem 8d).
- Tam takım iki kez koşuldu (V1'in son biçiminden sonra kod değişti).
- S8 EV2'nin ürün çıktısı da silinmedi (ana oturumun E / EV istisnasına ek; V1'in son biçimi olduğu için K4 ölçümünde gerekebilir). Gerekmiyorsa ana oturum siler.
- Ad bağı kayma ölçümü bu pakette yok (gönderim hükmü 7).

### Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKAS2/` — en çok ≈ 4,1 GB (09:50). Paket sonunda silinen ara ürün **407 244 KB (≈ 398 MB)**: `cat_K`, `cat_E`, `cat_EV`, `cat_EV2`, `cat_EV2b`, `cat_EV2c` (küçük sınama koşuları), `olcum/` (K2 derleme ara ürünü, 183 MB), `tmp/`. **Kalan (≈ 3,7 GB):**

- `ozet/` **1,1 MB** (özet JSON'lar, günlükler, mutasyon ve tam takım çıktıları, betikler `ozet/betikler/`, koşu künyeleri ve kendi denetim kayıtları `ozet/kosu/`).
- `s8_E/` **1,23 GB** ve `s8_EV/` **1,23 GB** — ana oturumun hükmüyle silinmedi (K4 ölçümü; 8 ikili, `out/src` + `ws/workspaces/*/*/static/` dahil, inceltilmedi).
- `s8_EV2/` **1,24 GB** — V1'in son biçimi; ana oturumun istisnasında adı yok ama K4'te gerekebilir diye silinmedi (gerekmiyorsa tek dizin).

Ürün ağaçları (ORTAK_D0 §3; ana oturum siler): `~/karadul_olcum/urun-e53efe20`, `~/karadul_olcum/urun-9d2f7095`, `~/karadul_olcum/urun-f77d5104` (her biri ≈ 66 MB, altı veri bağı). Worktree'deki geçici veri bağları kaldırıldı. Arka planda bırakılan süreç yok.

## PAKET BİTTİ
