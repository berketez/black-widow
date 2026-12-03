# GK-M2 — açık dönüşümün ürün adımına bağlanması (ilerleme)

- Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKM2.md`; taban main `4d3eaf14` (worktree `716ae688`'den `--ff-only` ile geldi, 09:02).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKM2/`; girdi (salt okunur) `ANA/s8_taban_716ae688/`.
- Sert son 10:45.

## Tasarım kararları (kısa)

- **Tek giriş:** `birim.yaz(proje, girdi, donusum=None | DonusumAyari)`. `None` = bayrak `onsoz` (GK-M1 / GK-G1 yolu; kod değişmedi). Adım bayrak `donusum`'da `DonusumAyari(derleyici=birim.derleyici_bul(tools.clang))` verir.
- **Tanı derlemesi = ürünün komutu:** `tani_argumanlari` `derleme_argumanlari`'nın gövdesini alır (hedef, `-std=c11`, `-Iinclude`, iki `-include`), `-c` yerine `-fsyntax-only` + ölçüm aracının tanı bayrakları (`-ferror-limit=0` dahil; yoksa 20 hatadan sonrası kaybolur ve K5P'den ayrılır) + `-fdiagnostics-print-source-range-info`. Bayrakların ölçüm aracıyla eşitliğini test denetler (`derlenebilirlik.py` değiştirilemediği için tek tanım yerine eşitlik sınaması).
- **İlk tanı `src/`'de, sonraki turlar kopyada:** ilk derleme `src/<birim>` üstünde (okunan metin diskteki baytlarla aynıysa; değilse kopyada). Kendi satırında `-Wint-conversion` yoksa birim denenmez (kopya yazılmaz). Varsa `turlu_donustur` aynı ham tanıyı ilk tur için alır (ikinci derleme yok), ara metinler `geri_kurma/birim/<birim>`'de derlenir. Tanı yolu birim yoluyla biter (`src/x.c` ve `geri_kurma/birim/src/x.c`); önsöz `….c.h` ile bittiği için eşleşmez.
- **Süre:** birim başına 60 sn, birimin bütün derlemeleri birlikte (her çağrı kalan süreyle). K5P her çağrıya 60 sn verir ve zaman aşımında boş tanı döndürür (yakınsamış sayılır); ürün bunun yerine birimi "atlandı: süre" sayar ve kopyayı siler (doğrulanmamış dönüşüm yazılmaz). S8'de iki taraf da zaman aşımı görmedi.
- **Güvenlik (A-50):** `clang_kos` derleyici adını (`clang` / `clang-<sürüm>`), `-fsyntax-only`'yi, `-c` / `-o` yokluğunu ve son argümanın `src/**.c` ya da `geri_kurma/birim/**.c` olduğunu denetler; `Popen` listeyle, `shell=False`, `env=safe_env()` (DYLD / LD_* yok), stdin / stdout kapalı, stderr 32 MiB'de kesilir (süreç öldürülür).
- **Eşzamanlılık:** iş parçacığı havuzu (`min(ayar, 4, çekirdek)`); `havuz.map` sırası = birim sırası; kopya dizini oluşturma / silme tek kilitle.

## Kalemler

1. **Okuma** (09:02–09:06): gönderim, ORTAK_D1 §10–§12, ORTAK_D0, A-50, `geri_kurma.py`, `birim.py`, `donusum.py`, `safe_subprocess.py`, `urun_onsoz_olc.py` (K5 / K5P yolu), `baglama_olc.py`, GK-G1 / GK-M1 ilerleme dosyaları ve GK-G1'in yeniden oynatma betiği.
2. **`--hedef urun|konak`** (`urun_onsoz_olc.py`; öntanım `konak`, özeti bugünküyle aynı): `urun` seçilince her derlemeye ürünün hedef bayrağı (`birim.hedef_bayraklari(birim.hedef_uclusu_bilgiden(program_info))`) eklenir; K5P'nin taban kaydı yalnız aynı hedefle ölçülmüş K4P'den alınır. Ölçüm 09:07–09:13 (yük 5–9 / 14 çekirdek): sonuç aşağıda "Hedef üçlüsü".
3. **Ön kayıt** `GK-M2_on_kayit.md` → `fec05dca` (09:16; ürün çıktısı ölçülmeden önce).
4. **Adım + `birim.py` (kip `donusum`)** → `b476d673`. **Derleyici yok / süre / çıktı yolları** aynı commit'te (kod tek dosyada; sınamaları `tests/test_gk_m2_donusum_adimi.py`'de ayrı bölüm). Ölçüm betikleri (`--hedef`, `baglama_olc.py` kopya izi) → `c7656679`. Yama `yamalar/GKM2__config.py.patch` (`tools.clang` alanı + `geri_kurma` yorumu; `git apply --check` geçiyor; testler yamasız geçer: adım alanı `getattr` ile okur).
5. **A-42 küçük sınama** (`cat`, `sort`; yeniden oynatma 09:16): ürünün kopyası 103 = K5P'nin dönüşüm yazdığı 103, metin 103 / 103 bayt eşit, birim kaydı farkı 0, dönüşüm 121 + 383 = K5P'ninki.
6. **Gerçek ürün koşusu** (`cat`, `sort`; 09:16–09:17; kendi worktree'mden `urun_kos.py`, Ghidra kuyruğu `GKM2`; bayrak koşu dizinindeki `karadul.yaml`'dan): ikisi `tamam` (32,3 sn / 43,2 sn); künyede `karadul_dosyasi` ve **`isci_koku.isci` = worktree** (`…/agent-a44479861b1b3b605/karadul/__init__.py`), `silinen` None; kirli yalnız iki mutasyon tanımı (o an düzenleniyordu; ürün kodu değil). Adım günlüğü `reconstruct.geri_kurma bitti gecen_sn=1.665` (cat); raporda `geri_kurma_donusum: calisti`, `geri_kurma_donusum_birim` 27 / 76, `_toplam` 121 / 383, `_atlanan` 0, `timing_geri_kurma` 1,7 / 4,5 sn.
7. **S8 yeniden oynatma** (09:18–09:23; `GKM2/ozet/yeniden_kos.sh`, `betikler/yeniden_m2.py`: S8 tabanının APFS klonunda `birim.derleyici_bul` + `birim.yaz`; kipler `donusum` iki kez (d1, d2), `onsoz` (o1), `donusum` derleyici PATH'ten gizli (y1, `cat`)). Kıyaslar 09:23–09:28 (`karsilastir_m2.py`, `baglama_olc.py derle`, `agac_kiyas_m2.py`, `onsoz_eski_kiyas.py`). Sonuçlar aşağıda.
8. **Mutasyon** (09:28–09:33, sırayla, aynı worktree'de tek koşu): `mutation_specs_gk_m2.json` 24 killed / 0 survived; bayatlayan GK-M1 (4 mutant) ve GK-DÖ1 (1 mutant) tanımları yeni metne çekildi → `b6e92389` (aynı commit'te `test_is_parcacigi_havuzu_en_cok_dort`). Eski tanımlar yeniden: `gk_m1` 18 / 18, `gk_g1` 26 / 26, `gk_do1` 23 / 23 killed. Her koşudan sonra `git status` temiz (mutant geri yüklendi). Yama commit'i `a0a45479`; yama uygulanmış ağaçta config / bayrak / adım testleri 218 passed / 17 skipped (09:33; sonra `git apply -R`).
9. **Bayrak kapalı gerçek ürün koşusu** (`cat`, `sort`; 09:34–09:35; `ozet/kapali_kos.sh`, `karadul.yaml` yok): ikisi `tamam` (29,9 / 42,2 sn; `uptime` 4,6 → 9,0); künye `commit a0a45479`, `isci_koku.isci` worktree, `silinen` None, kirli yalnız bu ilerleme dosyası. Sonuç M4 satırında.

## Sonuçlar (ön kayıt M1–M11)

**İlk satır:** S8'de derlenen dosya, ürünün kendi çıktısıyla — bayrak kapalı **906** (K0; GK-G1'in bugünkü tabanda 08:42'de ölçtüğü sayı, `GKG1/ozet/olcum_ozetleri/ozet_K0_taban.json`; kapalı yolda kod değişmedi, ayrıca ölçülmedi), `onsoz` **1 945**, `donusum` **2 869** — ölçüm koluyla K5P **2 870** (`--hedef konak`) / **2 869** (`--hedef urun`).

| No | Ölçüt | Sonuç | Hüküm |
|---|---|---|---|
| M1 | ürün (`donusum`) derlenen | **2 869 / 7 127** (`baglama_olc.py derle`, ürünün komutlarıyla; `derle_d1_k5p_urun.json`) | tuttu |
| M2 | ürün ↔ K5P dosya dosya | `--hedef urun`: **fark 0** (8 / 8 ikili); `--hedef konak`: fark 1 (zstd `FUN_001eb660.c`; üçlüsüz derlemede ürün komutu da geçiyor) | tuttu |
| M3 | dönüşümlü metin ↔ K5P gölge metni | **3 400 / 3 400 bayt eşit**; kopya kümesi = K5P'nin dönüşüm yazdığı küme (fark 0); birim kaydı farkı 0; dönüşüm toplamı 17 602 = 17 602; denenen birim 3 421 = 3 421 | tuttu |
| M4 | `onsoz` ↔ GK-M2 öncesi kod (main `4d3eaf14`'ün `birim.py`'si, aynı klonda) | 8 / 8: `onsoz/**` bayt eşit, `compile_commands.json` `directory` dışında eşit, `geri_kurma.json`'da yalnız `modul_surumleri`'nin `birim.py` kaydı farklı (betikte eski modülün dosya adı `birim_4d3eaf14.py`); ürün komutlarıyla 1 945 (K4P ürün hedefi 1 945, fark 0; konak 1 946, fark 1 = aynı zstd dosyası). Bayrak kapalı: gerçek ürün koşusu (`cat`, `sort`, öntanım bayrak, 09:34–09:35, `a0a45479`, `isci_koku` worktree): `geri_kurma/` yok, raporda `geri_kurma*` anahtarı 0; `out/src` 139 / 296 dosya `donusum` koşusunun `geri_kurma/` dışı ağacıyla ve S8 tabanıyla bayt eşit (üst `compile_commands.json` yalnız `directory`'de farklı) (`ozet/m4_kapali_kos.json`) | tuttu |
| M4b | `donusum` ↔ `onsoz` | `onsoz/**` 8 / 8 bayt eşit; fark yalnız `geri_kurma/birim/**` (3 400 kopya), `compile_commands.json` (kopyaların `file` alanı), `geri_kurma.json` (`donusum` bölümü); `src/`, `include/`, ad haritaları üç kipte bayt eşit (`src_taban_esit` 8 / 8; gerçek koşu ↔ S8 tabanı `okunan_cikti_esit`) | tuttu |
| M5 | derleyici yok | test (`test_derleyici_yok_atlanir_onsoz_yazilir`, `test_adim_derleyici_yokken_calisti_ve_atlandi_der`) + `cat` yeniden oynatması `env PATH=/yok`: günlükte ve kayıtta tam olarak "atlandı: derleyici yok"; `onsoz/**` ve `compile_commands.json` (`directory` dışında) `onsoz` kipiyle eşit; `geri_kurma/birim/` yok; ürün komutlarıyla 47 = K4P 47 | tuttu |
| M6 | süre / bellek | aşağıdaki tablo: S8 toplamı `donusum` **100,0 sn** (ikinci koşu 102,9), `onsoz` 7,7 sn; mac/tmux **36,6 sn**; en yüksek bellek 226,9 MB (`onsoz` 162,5 MB; +64 MB). Ön kayıttaki TAHMİN (3–6 dk; mac/tmux 60–150 sn) **tutmadı** — gerçek süre tahminin altında; bellek tahmini (< 200 MB ek) tuttu | süre tahmini tutmadı (daha hızlı) |
| M7 | belirlenimcilik | d1 ↔ d2 (iki ayrı süreç): `geri_kurma/` 8 / 8 bayt eşit (`compile_commands.json` yalnız `directory`) | tuttu |
| M8 | hedef üçlüsü | K4P 1 946 → 1 945, K5P 2 870 → 2 869 (`konak` → `urun`); fark 1 dosya | tuttu |
| M10 | gerçek ürün koşusu ↔ yeniden oynatma | `cat`, `sort`: gerçek koşunun `geri_kurma/` ağacı kendi çıktısı üstündeki yeniden oynatmayla 138 / 138 ve 325 / 325 bayt eşit (`compile_commands.json` yalnız `directory`); S8 tabanı üstündeki yeniden oynatmayla da eşit; `isci_koku` worktree | tuttu |
| M9 | mutasyon | `gk_m2` 24 / 24 killed (ön kayıt ≥ 15; kip kapısı, bayrak değeri, derleyici yok yolu, `which`, derleyici adı, `-fsyntax-only` zorunluluğu, izinli dosya, süre, çıktı sınırı, güvenli ortam, `file` alanı, kopya yolu, kopya silme (iki yol), `-Wint-conversion` kapısı, sayaçlar (üç), `-ferror-limit=0`, aralık bayrağı, iş parçacığı sınırı, `onsoz` kaydına sızma, kopyadan birim, `--hedef`); `gk_m1` 18 / 18, `gk_g1` 26 / 26, `gk_do1` 23 / 23 | tuttu |
| M11 | davranış denetimi | M3 tuttuğu için K2 yinelenmedi (hüküm 7: dönüşümlü metin K5P ile bayt eşit) | — |

### Tam takım

- 09:34–09:45 (`uptime` 4,6 → 9,0 başta; bayrak kapalı ürün koşusuyla aynı anda; çalışma anı verisi bağları worktree'de): **13 079 passed / 69 skipped / 1 failed** (152 deselected; 667,6 sn). Taban 13 046 + bu paketin 33 yeni sınaması = 13 079.
- Tek kırmızı `tests/test_gk_do1_donusum.py::test_donusum_modulu_saf`: "ürünün hiçbir modülü `donusum`'u içe aktarmaz (bağlama GK-M'in işi)" diyordu; GK-M2 tam bunu bağladı (`birim.py`). Dosya bu paketin kümesinde olmadığı için yama: `yamalar/GKM2__test_gk_do1_donusum.py.patch` → `3ea43e7c` (beklenen liste `["karadul/reconstruction/gerikurma/birim.py"]`; `donusum.py`'nin kendi saflık denetimi değişmedi). Yama uygulanınca `test_gk_do1_donusum.py` 116 passed. Tam takım yamalı koşulmadı; hesapla 13 080 passed / 69 / 0 beklenir (yama yalnız bu sınamayı değiştiriyor).
- Ağ sınaması `test_resolve_and_fingerprint_highlight_js` bu koşuda kırmızı olmadı.

### Ad hattı kapısı ve öntanım davranışı

- `src/`, `include/`, `naming_map.json`, `function_index.json`: üç bayrak değerinde bayt eşit (yeniden oynatmada `src_taban_esit` d1 / d2 / o1 / y1 hepsi doğru; gerçek ürün koşusunda `okunan_cikti_esit` S8 tabanıyla). Paket decompile metnini ve ad kanallarının girdisini değiştirmiyor; `ad_bagi_olc.py` sayımı gerekmiyor (değişen işlev adı 0, kod yolu ad hattına girmiyor).
- **Öntanımda değişen ürün davranışı: yok.** `analysis.geri_kurma` öntanımı `kapali`; adım listeye girmez, `GeriKurmaStep.run` `birim`'i içe aktarmadan döner. `birim.py`'nin yeni içe aktarımları (`safe_subprocess`, `donusum`) yalnız adım açıkken yüklenir. Bayrak `onsoz` çıktısı GK-M2 öncesi kodla bayt eşit (M4; tek fark `modul_surumleri`'nde `birim.py`'nin sha256'sı, her `birim.py` değişikliğinde olduğu gibi).

### Süre tablosu (yeniden oynatma, ikili başına ayrı süreç; yük altında: `uptime` 4,3–7,4 / 14 çekirdek)

| İkili | birim | `onsoz` sn | `donusum` sn (d1 / d2) | bellek MB (`onsoz` / `donusum`) | denenen | dönüşümlü birim | dönüşüm | geri alınan |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 0,11 | 1,12 / 1,38 | 101,9 / 100,8 | 27 | 27 | 121 | 0 |
| debian/sort | 247 | 0,26 | 2,76 / 3,11 | 107,3 / 113,5 | 76 | 76 | 383 | 0 |
| debian/tree | 120 | 0,16 | 1,77 / 2,34 | 102,3 / 110,5 | 77 | 77 | 529 | 0 |
| debian/sqlite3 | 434 | 0,56 | 6,68 / 8,57 | 121,5 / 141,9 | 126 | 122 | 537 | 1 (yakınsamadı) |
| debian/htop | 613 | 0,61 | 7,37 / 8,47 | 122,0 / 135,1 | 273 | 269 | 1 228 | 0 |
| debian/tmux | 1 925 | 1,74 | 24,78 / 24,46 | 160,3 / 205,8 | 917 | 914 | 4 940 | 0 |
| debian/zstd | 1 089 | 2,16 | 18,89 / 20,14 | 147,3 / 206,4 | 460 | 451 | 2 337 | 3 (yakınsamadı) |
| mac/tmux | 2 590 | 2,07 | 36,63 / 34,40 | 162,5 / 226,9 | 1 465 | 1 464 | 7 527 | 0 |
| **Toplam** | 7 127 | 7,7 | **100,0 / 102,9** | — | 3 421 | 3 400 | 17 602 | 4 |

- Atlanan birim (süre / çıktı boyu) 0. Gerçek ürün koşusunda adım süresi `cat` 1,7 sn, `sort` 4,5 sn (Ghidra dahil koşu 32 / 43 sn).
- Bellek: yeniden oynatma sürecinin `ru_maxrss`'ı (girdi okuma + önsöz + dönüşüm; Ghidra yok).

### Hedef üçlüsü önerisi

- Fark tek dosya ve sınıfı tek: debian/zstd `src/subsystem_memory/FUN_001eb660.c`, `eksik_bildirim_islev` (`-Wimplicit-function-declaration`). Ürünün komutuyla (`--target=aarch64-unknown-linux-gnu`) 54. ve 70. satırda "call to undeclared function 'qsort'" hatası; aynı komut hedefsiz (konak, Apple clang 21.0.0) `qsort` için hiç tanı vermiyor (09:35 elle denendi; Darwin'de bildirimin nereden geldiği araştırılmadı). Yani konakta geçen dosya ürünün kendi komutuyla geçmiyor: konak kolu ürünün kazanmadığı 1 dosyayı sayıyor. Dönüşüm kümesi iki hedefte aynı (3 400 birim, 17 602 dönüşüm).
- **Öneri: öntanım `urun` olsun.** Gerekçe: ölçüm kolunun amacı ürünün komutunu ölçmek; `urun` ile kol ↔ ürün farkı S8'de 0'a iniyor (M2), bir sonraki bağlama paketinde "kol ↔ ürün" kıyası açıklama gerektirmeden fark 0 olmalı. Maliyet: eski sayılar (GK-C2 … GK-G1, hepsi konak) 1 dosya kayar; eski kıyaslar için `--hedef konak` duruyor. Karar ana oturumun.

### Derleyici yok, süre, çıktı sınırı (davranış)

- Derleyici yok (`shutil.which` bulamaz): adım hata vermez; `geri_kurma_donusum = "atlandı: derleyici yok"`, günlükte `geri_kurma: dönüşüm atlandı: derleyici yok` (uyarı); önsöz ve `compile_commands.json` bayrak `onsoz`'daki gibi yazılır; `geri_kurma/birim/` oluşmaz.
- `tools.clang` ayarı `clang` / `clang-<sürüm>` dışında bir ad verirse adım `hata` (ValueError; `ctx.errors`'a geçer, hat durmaz).
- Birim süresi (60 sn) aşılırsa o birim "atlandı: süre": kopya silinir, `file` alanı `src/`'yi gösterir; çıktı 32 MiB'yi aşarsa "atlandı: çıktı boyu", aynı davranış. Kayıtta `atlanan` sayacı; S8'de 0.
- Derlenen hiçbir şey çalıştırılmaz (`-fsyntax-only`; `-c` / `-o` reddedilir); hedef ikili çalıştırılmaz.

## Commit'ler (taban `4d3eaf14`)

1. `fec05dca` Belge: ön kayıt
2. `b476d673` Ürün: adım + `birim.py` (kip `donusum`)
3. `c7656679` Ölçüm: `--hedef`, `baglama_olc.py` kopya izi
4. `b6e92389` Test: mutasyon tanımları (yeni + bayatlayan), iş parçacığı sınaması
5. `a0a45479` Yama: `GKM2__config.py.patch`
6. `3ea43e7c` Yama: `GKM2__test_gk_do1_donusum.py.patch`
7. (bu dosya) Belge: ilerleme ve sonuçlar

`donusum.py` değişmedi (arayüz eki gerekmedi). `src/`, `include/` hiçbir kipte değişmedi.

## Kalan

- **Ana oturumun kararı / işi:** (1) iki yamayı uygula (`GKM2__config.py.patch`: `tools.clang` alanı; `GKM2__test_gk_do1_donusum.py.patch`: tam takımın tek kırmızısı); (2) `urun_onsoz_olc.py --hedef` öntanımı (öneri `urun`); (3) yamalı tam takım (beklenen 13 080 / 69 / 0; koşulmadı).
- Ürün ile K5P'nin zaman aşımı davranışı farklı (ürün "atlandı: süre", K5P boş tanı = yakınsadı); S8'de zaman aşımı olmadığı için ölçülmedi.
- Bayrak `donusum`'un S8 tamamında gerçek ürün koşusu yapılmadı (hüküm 8 gereği yalnız `cat`, `sort`); S8 tamamı yeniden oynatmayla ölçüldü (M10 iki yolun eşitliğini `cat` / `sort`'ta gösteriyor).

## Ayak izi

- Koşu kökü `GKM2/`: yalnız `ozet/` kaldı, **1,6 MB** (özet JSON'ları, ölçüm özetleri, ürün koşusu künyeleri, betikler, günlükler). Silinen ara ürün (09:50): `olcum_konak`, `olcum_urun`, `yeniden_{d1,d2,o1,y1,m10}`, `onsoz_eski`, `urun`, `kapali`, `kol_*` — `du` 2,1 GB (APFS klonları çift sayılıyor); `diskutil` "Volume Used" 680,5 → 679,8 GB.
- Worktree'deki çalışma anı verisi bağları (`sigs`, `vendor`, `signatures.lmdb`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules`) kaldırıldı; hiçbiri commit'lenmedi.
- Oturum scratchpad'i `GKM2/`: 108 KB (dört küçük betik; `deneme/` silindi).
- Açık arka plan işi yok.

## PAKET BİTTİ
