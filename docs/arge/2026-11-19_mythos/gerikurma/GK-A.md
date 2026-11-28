# GK-A — derlenebilirlik ölçüm aracı, taban ve "geriye gitme yok" kapısı (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKA.md`; tanım `GERI_KURMA_TASARIM.md` §8.1; koşullar `ORTAK_D1.md` §8. Sert son 2026-11-28 15:30.

## Özet (14:0x)

- **Bugün derlenen dosya (ürün kipi, `out/src` olduğu gibi): 0.** S8'in 8 çıktısında 7 127 / 7 127 dosyanın 0'ı, Ollama örnekleminde 1 000 / 13 159 dosyanın 0'ı; ana makine üçlüsünde de hedef üçlüsünde de (B0 da 0). §1.2 / §1.3 tablolarıyla fark **0** (190 / 190 hücre; 28 413 / 28 413 dosya kaydı).
- **H1 tuttu** (birebir yeniden üretim, 9 / 9) · **H2 tuttu** (7 / 7 ELF çıktısında hedef üçlüsünde SDK çakışması 0; ürün ve önsöz kipinde) · **H3 tuttu** (işlev sayısı farkı en çok %0,01; 8 / 8 S8 çıktısında 0) · **H4 tuttu** (13 mutant, 13 öldü). Yan beklentiler Y1 (iki S8 tabanı aynı), Y2 (nesne kipi = sözdizimi kipi, 1 729 / 1 729 simge), Y3 (salt okunur kopyada koşu, önce = sonra) tuttu.
- Kabul: H1–H4 tuttu; tam takım 11 545 / 28 / 0; araç girdiye yazmadı (Y3 + test). Kapı tam takıma bağlanmadı (sözleşme aşağıda).

## Ortam

- Dal `worktree-agent-a7ca15b7c981d156c`; `git merge --ff-only main` → `8083d079` (12:35).
- `python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si (komutlar worktree kökünden).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKA/` (özet `ozet/`).
- `uptime` 12:40: yük ortalaması 5,76 / 6,01 / 4,85 (GK-B ve GK-C de çalışıyor: bütün süreler "yük altında"). Disk boş 174 GiB.

## Ön kayıt

- `GK-A_on_kayit.md`, commit `205e4ef9` (ölçümden önce).

## Kalem 1–6: araç (`scripts/measurement/gk_derlenebilirlik.py`, commit `2a19aef3`, sha256 `180069b7ae39c360…`)

- (1) GK-0 betiğinin ölçüm çekirdeği (tanı ayrıştırma, sınıflar, ad aileleri, işlev sezgiseli, özet alanları) kopyalandı; arge betiği değişmedi, içe aktarılmıyor. `read_text`'in evrensel satır sonu çevirisi aynen korundu.
- (2) `--uclu ana|hedef` (yan yana, aynı koşuda): hedef üçlüsü `report.json`'dan. **Bulgu:** `report.json`'da yapılandırılmış mimari alanı yok. Biçim `identify.stats.target_type`'tan; mimari evrensel ikilide `static.stats.universal_slice`'tan, öbürlerinde yalnız anti-debug özet metnindeki `(elf/arm64:` künyesinden çıkıyor (serbest metin; kırılgan). `--hedef ETİKET=ÜÇLÜ` elle verilebilir; ikisi de yoksa o kip "hedef bilinmiyor" der, sayı üretmez. GK-I için not: rapora yapılandırılmış `mimari` alanı.
- (3) `--nesne`: `-c -o <koşu kökü>/nesne/…`; B1 = hata 0 + nesne üretildi + dosyadaki her tanımın simgesi `/usr/bin/nm --defined-only`'de `T`/`t` (Mach-O'da `_` önekli).
- (4) Adres anahtarı: `// Address:` satırları (küçük harf, baş sıfırsız onaltılık); adres satırı olmayan dosya `yol:<göreli yol>`. Dosya kaydında ayrıca dosyanın sha256'sı.
- (5) `definition_signatures` (worktree'nin `karadul.reconstruction.c_project_builder`'ı; yalnız içe aktarılır) ile dosya başına işlev sayısı; içe aktarılamazsa "ölçülmedi" (None).
- (6) `taban` (`gk_taban.json`: (çıktı | kip | üçlü kipi | sözdizimi/nesne) → adres → basamak + koşul künyesi) ve `karsilastir` (geriye gitme / kayıp birim; çıkış kodu sözleşmesi ön kayıtta).
- Derleyici yoksa `olc` ve `karsilastir` "derleyici yok" der, 3 döner, hiçbir özet yazmaz.

## K0 — küçük sınama (A-42), 12:45

debian/cat (109 dosya), ana makine üçlüsü, yeni araç ↔ GK-0 betiği (bugün yeniden koşuldu) ↔ GK-0'nun 24 Kasım çıktısı (`GK0/urun_s8`, `GK0/onsoz`):

| Kip | dosya kümesi / sırası | bütün sayım alanları aynı | saklanan hata kayıtları (ilk 400) aynı |
|---|---|---|---|
| ürün, yeni ↔ eski betik | aynı / aynı | 109 / 109 | 109 / 109 |
| önsöz, yeni ↔ eski betik | aynı / aynı | 109 / 109 | 109 / 109 |
| ürün, yeni ↔ 24 Kasım | aynı / aynı | 109 / 109 | 109 / 109 |
| önsöz, yeni ↔ 24 Kasım | aynı / aynı | 109 / 109 | 109 / 109 |

Süre: her koşu 1–4 sn (yük 6,8–7,0). Beklenti tuttu → büyük ölçüme geçildi. Aynı sınamada hedef üçlüsü cat'te: ürün kipinde SDK çakışması 218 → 0 hata, önsöz kipinde 6 → 0; nesne kipinde 5 / 5 dosya nesne verdi, 5 / 5 simge tanımlı (ELF aarch64 yeniden yerleştirilebilir nesne).

## Büyük ölçüm (12:47'de arka planda başladı, 13:55'te bitti; 6 / 6 adım çıkış 0)

`GKA/kos_h1.sh`: dondurulmuş kopya `GKA/arac/gk_derlenebilirlik.py` (sha256 depodakiyle aynı: `180069b7…`; mutasyon koşusu depodaki dosyayı değiştirdiğinde ölçüm etkilenmesin diye). Sıra: önsöz 9 çıktı (ana + hedef) → ürün S8 8 çıktı (ana + hedef) → ürün Ollama örneklemi 1 000 (ana + hedef) → nesne kipi önsöz 9 çıktı (hedef) → `s8_taban_ed28e36b` önsöz (ana + hedef) ve ürün (ana). TAHMİN bitiş 14:15–14:30 (yük altında; GK-0'nun ölçümü ürün S8 ≈ 17 dk, Ollama örneklemi ≈ 8 dk sürmüştü, burada iki üçlü).

## Kalem 7: testler ve mutasyon (commit `32b564cf`)

- `tests/test_gk_derlenebilirlik.py`: 43 test, 8,9 sn (yük altında). Çekirdeğin GK-0 betiğiyle aynılığı (önsöz metni, bayraklar, sınıf ve ad ailesi kalıpları, işlev sezgiselinin `c_project_builder.py` üstünde aynı çıktısı, örneklem karıştırması); 15 yapay C dosyası (her hata sınıfına bir örnek + başlıktan gelen hata + geçen dosya); G kipi; B0; hedef üçlüsü ve `-ffreestanding`; hedef bilinmiyorsa sayı yok; nesne kipi + `nm` simge denetimi (ELF ve Mach-O); salt okunur kılınmış kopyada koşu (sha256 önce = sonra); taban + `karsilastir` çıkış kodları 0 / 1 / 2 / 3; derleyici yokken 3 ve özet yazılmaz; gerçek cat çıktısında GK-0'nun 24 Kasım kayıtlarıyla dosya dosya eşitlik (ürün + önsöz; kök yoksa atlanır). clang yoksa derleyici isteyen testler `derleyici yok` gerekçesiyle atlanır.
- `scripts/measurement/mutation_specs_gk_a.json`: 13 mutant, **13 öldü**, 0 sağ, 0 hata (`GKA/mutasyon.log`); `git diff` temiz, araç sha256 değişmedi. Bu paket var olan ürün dosyasına dokunmadığı için eski mutasyon tanımı yeniden koşulmadı.

## H1 — §1.2 ve §1.3'ün birebir yeniden üretimi (`GKA/ozet/h1.md`, `h1.json`)

Girdi: tasarım §1.1'in kökleri (`ANA/s8_taban_534e252b` 8 çıktı, `ANA/ollama_ba_kapali/out`), salt okundu. Araç: dondurulmuş kopya, sha256 `180069b7…` (= commit `2a19aef3`'teki dosya). Derleyici Apple clang 21.0.0 (clang-2100.4.1.1), ana makine üçlüsü `arm64-apple-darwin27.2.0`. Üç yönlü karşılaştırma: tasarım belgesindeki tablo hücresi = GK-0'nun özet JSON'u = yeni ölçüm.

| Tablo | çıktı satırı (+ S8 toplamı) | hücre | belge = GK-0 JSON = yeni |
|---|---|---|---|
| §1.2 ürün kipi (`.c` ölçülen / toplam, işlev, dosya geçer K, işlev: dosyası geçer, hata toplam, başlıkta, kendi satırlarında hatasız, kendi satırlarında ayrıştırma hatasız) | 9 + 1 | 9 × 10 = 90 | **90 / 90** |
| §1.3 önsöz kipi (`.c` ölçülen / toplam, işlev, dosya geçer K, G, B0, işlev: dosyası geçer K, gövdesi temiz K, G, hata K) | 9 + 1 | 10 × 10 = 100 | **100 / 100** |

Dosya düzeyi (GK-0'nun `dosyalar.jsonl` kayıtları ↔ yeni; 13 sayım alanının hepsi: durum, satır, işlev, hata K / G, kendi K / G, başlık K / G, ayrıştırma hatası, kendi ayrıştırma hatası, gövdesi temiz işlev K / G): ürün kipinde 8 S8 çıktısının 7 127 dosyası + Ollama örnekleminin 1 000 dosyası, önsöz kipinde 9 çıktının 20 286 dosyası — **28 413 / 28 413 dosya kaydı aynı**, 0 farklı.

Ollama ürün kipi örneklemi (tohum 20261124, `Random("20261124:mac/Ollama")`, sıralı listenin karıştırmasının ilk 1 000'i): GK-0'nun kaydıyla küme olarak ve sıra olarak aynı (ayrıca derleyicisiz denetimle de: `GKA/yardimci/orneklem_denetle.py`).

**H1 tuttu** (9 / 9 çıktı; fark yok, ayrılacak dosya yok).

Süreler (yük altında; `kos.log`'da `uptime` künyeleri): önsöz kipi 9 çıktı × 2 üçlü 7 dk 38 sn (12:47 → 12:54; yük 5,61 → 11,56); bunun içinde Ollama 13 159 dosya ana üçlü 181,8 sn, hedef 167,6 sn. GK-0'nun 464 sn'lik önsöz koşusu her dosyayı `-w` doğrulaması için iki kez derliyordu (`--dogrula-w`); bu koşuda o doğrulama yok, yani süreler karşılaştırılamaz. Ürün kipi S8 8 çıktı × 2 üçlü 26 dk 25 sn (12:54 → 13:21; yük 11,56 → 5,37); Ollama örneklemi 1 000 dosya ana 383,2 sn, hedef 534,1 sn (13:21 → 13:36; yük 5,37 → 15,57).

### Dönüşün ilk satırı (ürün kipi = bugünkü `out/src` olduğu gibi)

| Çıktı | `.c` ölçülen | derlenen dosya (K), ana makine üçlüsü | derlenen dosya (K), hedef üçlüsü | B0, ana / hedef |
|---|---|---|---|---|
| S8 8 çıktı | 7 127 / 7 127 | **0** | **0** | 0 / 0 |
| mac/Ollama (örneklem) | 1 000 / 13 159 | **0** | **0** | 0 / 0 |

Önsöz kipinde (karşı olgu; ürün değil): K ile S8 877, Ollama 852, iki üçlüde de aynı.

## H3 — işlev sayısı (önsöz koşusu, 9 çıktının bütün dosyaları; `GKA/ozet/h3.md`)

| Çıktı | dosya | sezgisel | `definition_signatures` | fark | oran | sayısı farklı dosya |
|---|---|---|---|---|---|---|
| debian/cat | 109 | 296 | 296 | 0 | %0,00 | 0 |
| debian/sort | 247 | 625 | 625 | 0 | %0,00 | 0 |
| debian/tree | 120 | 250 | 250 | 0 | %0,00 | 0 |
| debian/htop | 613 | 1 148 | 1 148 | 0 | %0,00 | 0 |
| debian/sqlite3 | 434 | 1 144 | 1 144 | 0 | %0,00 | 0 |
| debian/zstd | 1 089 | 1 444 | 1 444 | 0 | %0,00 | 0 |
| debian/tmux | 1 925 | 2 588 | 2 588 | 0 | %0,00 | 0 |
| mac/tmux | 2 590 | 2 821 | 2 821 | 0 | %0,00 | 0 |
| mac/Ollama | 13 159 | 13 554 | 13 553 | +1 | %0,01 | 1 |

**H3 tuttu** (≤ %2, 9 / 9). Tek fark Ollama'da bir içe aktarım taslağı dosyasında (`src/import_thunks/import_thunks_part3.c`, 79 ↔ 78): sezgisel bir gövde fazla sayıyor; nedeni ayrılmadı (iki ayrıştırıcının dizgi / karakter sabiti işleyişi farklı; TAHMİN). §1.4'teki "`#include` satırı sayısı = sezgisel sayım (9 / 9)" bulgusuyla birlikte: S8'in 8 çıktısında üç sayım birebir aynı.

## H2 — hedef üçlüsünde SDK çakışması (`GKA/ozet/h2.md`, `h2.json`)

Hedef üçlüleri `report.json`'dan: 7 Debian çıktısı `aarch64-unknown-linux-gnu` (biçim `elf_binary`, mimari anti-debug künyesinden `arm64`), mac/tmux `arm64-apple-macos` (biçim `macho_binary`, aynı yol), Ollama `arm64-apple-macos` (`universal_binary`, `universal_slice = arm64`). Ek bayrak `--target=<üçlü> -ffreestanding`.

`+sdk_cakismasi` sınıfı (dosya başına kesilmeyen sayım), ana makine → hedef üçlüsü:

| Çıktı | ürün kipi: hata (dosya) | önsöz kipi: hata (dosya) |
|---|---|---|
| debian/cat | 218 (109) → **0** | 6 (2) → **0** |
| debian/sort | 497 (247) → **0** | 7 (2) → **0** |
| debian/tree | 371 (120) → **0** | 13 (4) → **0** |
| debian/htop | 1 851 (613) → **0** | 15 (4) → **0** |
| debian/sqlite3 | 1 303 (434) → **0** | 1 (1) → **0** |
| debian/zstd | 2 178 (1 089) → **0** | 0 → 0 |
| debian/tmux | 3 850 (1 925) → **0** | 0 → 0 |
| mac/tmux (Mach-O; H2'nin dışında) | 0 → 0 | 0 → 0 |

**H2 tuttu** (7 / 7 ELF çıktısı, iki kipte de 0). "Önce" sayıları GK-0'nun kayıtlarındaki kesilmeyen `sayim` alanından ayrıca sayıldı: ürün kipinde 7 / 7 aynı (218, 497, 371, 1 851, 1 303, 2 178, 3 850; ELF'in **bütün** 4 537 dosyasında; §1.4'teki "969 dosyada ilk hata" bunun alt kümesi).

Hedef üçlüsünün değiştirdiği sınıflar (S8 havuzu, hata sayısı farkı hedef − ana; dosya düzeyi hüküm aşağıda):

| Kip | sınıf | fark | yorum |
|---|---|---|---|
| ürün | `proje_basligi:bilinmeyen_tip_adi[diger_ad]` | +45 532 | 8 / 8 çıktıda artıyor; en büyüğü mac/tmux (+36 260). Barındırılan `<stdint.h>` ana makinede SDK başlıklarını çekiyor ve `types.h`'nin kullandığı bazı adlar (ör. `__int64_t` ailesi) oradan **kazara** tanımlı geliyordu; `-ffreestanding` ile gelmiyor. GK-B için: hedef üçlüsünde `types.h` bu adları kendisi tanımlamalı (ölçüldü; hangi adlar olduğu ayrılmadı) |
| ürün | `proje_basligi:gecersiz_bildirim` | −12 861 | 7 / 8 çıktıda 0'a iniyor, htop'ta 2 452 → 1 839 |
| ürün | `proje_basligi:bilinmeyen_tip_adi+sdk_cakismasi` / `tip_celiskisi_bildirim+sdk_cakismasi` | −9 272 / −969 | H2'nin kendisi |
| ürün | `proje_basligi:sozdizimi_beklenen` | −4 537 | ELF dosyası başına tam 1 (4 537 dosya) |
| ürün ve önsöz | `kendi:eksik_bildirim_islev[diger_ad]` | +1 131 / +1 132 | `-ffreestanding` `-fno-builtin`'i içerir: kitaplık işlevi yerleşik sayılmaz, örtük bildirimi blok kapsamlı olur ve aynı dosyada her işlevde yeniden hata verir (ana makinede dosya başına bir kez). Küçük bir dosyayla sınandı: iki işlevde `strlen` çağrısı ana makinede 1, hedefte 2 hata (`GKA/deneme/d.c`) |
| ürün ve önsöz | `kendi:deger_tip_uyusmazligi` | +413 / +530 | aynı nedenle: örtük bildirim `int` döndürür, işaretçiye atama tamsayı → işaretçi hatası olur (`GKA/deneme/c.c`) |

Dosya düzeyi hüküm hedef üçlüsüyle çok az değişiyor: ürün kipinde S8'in 8 / 8 çıktısında geçen 0 → 0, B0 0 → 0 (Ollama ürün kipi aşağıda); önsöz kipinde geçen K 9 / 9 çıktıda aynı (877 S8 + 852 Ollama), G'de sort 108 → 107, debian/tmux 1 027 → 1 025, mac/tmux 1 754 → 1 742, cat 39 → 40 (Ollama 1 589 → 1 589); B0'da yalnız mac/tmux 2 522 → 2 521. Ollama önsöz kipinde ana ve hedef bütün sayılarda aynı (hata 470 819 ↔ 470 819).

## Y2 — nesne kipi (B1'in tam tanımı; önsöz kipi, hedef üçlüsü; `GKA/ozet/y2.md`)

| Çıktı | geçen `-fsyntax-only` | geçen `-c` (hata 0) | nesne üretilen | B1 (simgeler tanımlı) | simge tanımlı / beklenen | geçme kümesi aynı |
|---|---|---|---|---|---|---|
| debian/cat | 5 | 5 | 5 | 5 | 5 / 5 | evet |
| debian/sort | 32 | 32 | 32 | 32 | 32 / 32 | evet |
| debian/tree | 8 | 8 | 8 | 8 | 8 / 8 | evet |
| debian/htop | 69 | 69 | 69 | 69 | 69 / 69 | evet |
| debian/sqlite3 | 57 | 57 | 57 | 57 | 57 / 57 | evet |
| debian/zstd | 164 | 164 | 164 | 164 | 164 / 164 | evet |
| debian/tmux | 243 | 243 | 243 | 243 | 243 / 243 | evet |
| mac/tmux | 299 | 299 | 299 | 299 | 299 / 299 | evet |
| mac/Ollama | 852 | 852 | 852 | 852 | 852 / 852 | evet |

**Y2 tuttu:** 1 729 nesne (ELF aarch64 ve Mach-O arm64 yeniden yerleştirilebilir), hepsi koşu kökünde (`GKA/nesne_onsoz_534e/nesne/`, 6,8 MB); hiçbiri bağlanmadı, çalıştırılmadı, depoya girmedi. Arka uç `-fsyntax-only`'nin geçirdiği hiçbir dosyayı düşürmedi. Süre 5 dk 1 sn (13:36 → 13:41; yük 15,57 → 7,95).

## Y3 — salt okunur girdi kopyası (kabul sınaması; `GKA/salt_okunur/`)

Gerçek cat çıktısının (`s8_taban_534e252b/debian/coreutils/cat/out/src` + `report.json`) kopyası `chmod -R a-w` ile salt okunur kılındı (gerçek köklerin izinlerine dokunulmadı). Araç kopyada üç kez koştu: ürün kipi (ana + hedef), önsöz + nesne kipi (ana + hedef), çıktı dizini girdinin içinde (beklenen ret). Sonuç: ilk ikisi 0 ile bitti (109 / 109 dosya; nesne kipinde iki üçlüde de 5 nesne, 5 / 5 simge), üçüncüsü 2 ile reddetti; kopyanın 139 dosyasının sha256'sı ve 163 girdinin dosya listesi + izinleri önce = sonra. **Y3 tuttu.**

## Taban dosyası (kalem 6)

`~/karadul_olcum/runs/dalga1-2026-11-23/GKA/ozet/gk_taban.json` (depoya girmez: adres ve göreli dosya yolu içerir). sha256 `0f9c51349c99c3a80ced6d403ccbe1356ee306174d07f180b0052b457d9dad28`, 2 538 401 bayt, araç sha256 `180069b7…`. Kaynak ölçümler: `h1_onsoz_534e`, `h1_urun_s8_534e`, `h1_urun_ollama`, `nesne_onsoz_534e` (girdi `s8_taban_534e252b` + `ollama_ba_kapali`).

45 ölçüm = (9 çıktı × önsöz × {ana, hedef}) + (8 S8 × ürün × {ana, hedef}) + (Ollama örneklemi × ürün × {ana, hedef}) + (9 çıktı × önsöz × hedef × nesne). Birim = işlev adresi; yinelenen adres 0, adressiz dosya 0 (45 / 45 ölçümde).

| Kip · üçlü · tür | birim (adres) | B1 | B0 (B1 değil) | yok |
|---|---|---|---|---|
| ürün · ana · sözdizimi | 11 316 (S8 10 316 + Ollama örneklemi 1 000) | 0 | 0 | 11 316 |
| ürün · hedef · sözdizimi | 11 316 | 0 | 0 | 11 316 |
| önsöz · ana · sözdizimi | 23 870 (S8 10 316 + Ollama 13 554) | 1 729 | 11 119 | 11 022 |
| önsöz · hedef · sözdizimi | 23 870 | 1 729 | 11 118 | 11 023 |
| önsöz · hedef · nesne | 23 870 | 1 729 | 11 118 | 11 023 |

Kapının kendi tabanına karşı koşusu (aynı dört ölçüm): **çıkış 0**, 45 / 45 ölçümde geriye 0, kayıp 0, ilerleme 0, yeni birim 0 (`GKA/ozet/kapi_kendisi.{txt,json}`).

## Y1 — iki S8 tabanı yan yana (`s8_taban_534e252b` ↔ `s8_taban_ed28e36b`; `GKA/ozet/y1.md`, `y1_sha256.json`)

Önce dosyalar: 8 çıktının `out/src` altındaki `.c` ve `include/*.h` dosyaları (7 316 dosya) sha256 ile karşılaştırıldı: küme 8 / 8 aynı, içerik farkı **1 dosya**: debian/zstd `src/subsystem_memory/FUN_001063c0.c` (iki yerel değişkenin Ghidra adı yer değiştirmiş: `iVar11` ↔ `iVar12`; satır sayısı aynı). Bu, DURUM.md'de 27 Kasım'da yazılan "zstd'de bilinen decompiler takası"dır (P16e'nin bulduğu belirlenimsizlik). Başlıklar 8 / 8 bayt eşit.

Ölçüm (ana makine üçlüsü; önsöz kipinde ayrıca hedef üçlüsü). Bütün özet alanları (dosya geçer K / G, B0, işlev sayımları, hata K, başlıkta, kendi satırlarında hatasız, SDK çakışması) ve dosya düzeyinde 13 sayım alanı:

| Çıktı | ürün · ana: geçen K (534e / ed28) | hata K (534e / ed28) | önsöz · ana: geçen K | G | B0 | hata K | önsöz · hedef: geçen K | hata K | alan farkı | dosya düzeyi aynı (3 ölçüm) |
|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 0 / 0 | 20 582 / 20 582 | 5 / 5 | 39 / 39 | 104 / 104 | 987 / 987 | 5 / 5 | 1 014 / 1 014 | yok | 327 / 327 |
| debian/sort | 0 / 0 | 77 688 / 77 688 | 32 / 32 | 108 / 108 | 227 / 227 | 3 592 / 3 592 | 32 / 32 | 3 697 / 3 697 | yok | 741 / 741 |
| debian/tree | 0 / 0 | 22 689 / 22 689 | 8 / 8 | 19 / 19 | 107 / 107 | 2 527 / 2 527 | 8 / 8 | 2 674 / 2 674 | yok | 360 / 360 |
| debian/htop | 0 / 0 | 326 887 / 326 887 | 69 / 69 | 290 / 290 | 560 / 560 | 7 368 / 7 368 | 69 / 69 | 7 498 / 7 498 | yok | 1 839 / 1 839 |
| debian/sqlite3 | 0 / 0 | 143 753 / 143 753 | 57 / 57 | 186 / 186 | 391 / 391 | 6 530 / 6 530 | 57 / 57 | 6 674 / 6 674 | yok | 1 302 / 1 302 |
| debian/zstd | 0 / 0 | 577 769 / 577 769 | 164 / 164 | 477 / 477 | 1 011 / 1 011 | 28 437 / 28 437 | 164 / 164 | 28 904 / 28 904 | yok | 3 267 / 3 267 |
| debian/tmux | 0 / 0 | 1 292 035 / 1 292 035 | 243 / 243 | 1 027 / 1 027 | 1 851 / 1 851 | 19 406 / 19 406 | 243 / 243 | 20 170 / 20 170 | yok | 5 775 / 5 775 |
| mac/tmux | 0 / 0 | 1 779 246 / 1 779 246 | 299 / 299 | 1 754 / 1 754 | 2 522 / 2 522 | 18 958 / 18 958 | 299 / 299 | 19 034 / 19 034 | yok | 7 770 / 7 770 |

**Y1 tuttu:** iki S8 tabanı bütün sayılarda aynı (zstd'nin farklı dosyası da aynı hükmü ve aynı hata sayısını veriyor). Yeni tabanın hedef üçlüsünde ürün kipi bu pakette ölçülmedi (süre; ana makine üçlüsü ve önsöz kipinin iki üçlüsü ölçüldü).

Taban dosyası (yeni S8 tabanı): `GKA/ozet/gk_taban_ed28e36b.json`, sha256 `e4b25f42e05808b7623c019e5f82355f9aa40649122b5f4e1cb20a90aa33b497`, 807 282 bayt, 24 ölçüm (8 çıktı × {önsöz ana, önsöz hedef, ürün ana}). Kapı iki yönde: ed28 ölçümleri ↔ `gk_taban.json` (24 ortak anahtar, `--yalniz`) **çıkış 0**; 534e ölçümleri ↔ `gk_taban_ed28e36b.json` **çıkış 0** (`GKA/ozet/kapi_ed28.*`, `kapi_534e_ed28taban.*`). Süre: önsöz 1 dk 39 sn (13:41 → 13:43), ürün 11 dk 54 sn (13:43 → 13:55; yük 6,38 → 3,49).

## Tam takım

- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`, worktree kökünden, HEAD `7fa21a7d` (araç, testler ve mutasyon tanımı commit'li; sonrasında yalnız belge), ORTAK_D1 §6'daki geçici bağlarla (`vendor`, `sigs`, `scripts/node_modules`, `signatures_homebrew*.json`, `sigs_macos_system.json`, `signatures.lmdb`; commit'lenmedi, sonda kaldırıldı).
- **11 545 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi; 712 sn, **yük altında**: başta 6,88 / 8,57 / 7,31, sonda 10,41 / 11,40 / 9,81; ölçüm koşusu ve iki ajan eşzamanlı). Beklenen 11 502 + bu paketin 43 testi = 11 545: birebir. Atlanan sayısı tabanla aynı (28): bu paketin testlerinin hiçbiri atlanmadı (clang var).
- Günlük `GKA/tam_takim.log`, künye `GKA/tam_takim_kunye.txt`.

## Kapı (kalem 6'nın karşılaştırma kipi): komut ve çıkış kodu sözleşmesi

Bu pakette tam takıma **bağlanmadı** (gönderim hüküm 6; taban GK-B ile değişecek). Bağlama GK-B main'e girdikten sonra ana oturumun işi.

1. Yeni ürün çıktısını (ya da yeniden oynatmayı) aynı 9 kökle ölç (bu paketin `GKA/kos_h1.sh`'sindeki `olc` çağrıları; kök yolları yeni çıktınınkiler):
   `python scripts/measurement/gk_derlenebilirlik.py olc --kok <etiket>=<…/out/src> … --cikti <kök> [--onsoz] --uclu ana --uclu hedef --is 4 --ad <ad>`
2. Karşılaştır:
   `python scripts/measurement/gk_derlenebilirlik.py karsilastir --taban ~/karadul_olcum/runs/dalga1-2026-11-23/GKA/ozet/gk_taban.json --olcum <kök>/ozet/<ad>.json [--olcum …] [--yalniz '<etiket>|<kip>|<üçlü kipi>|<sozdizimi|nesne>' …] [--rapor <json>]`
3. Çıkış kodu: **0** geriye gitme yok (tabanda B0 / B1 olan her birim yeni ölçümde aynı ya da üst basamakta) · **1** geriye gitme var (birim adresiyle ve `eski → yeni` basamakla basılır; tabanda B0 / B1 olup yeni ölçümde hiç bulunmayan adres de "kayıp" olarak geriye gitmedir) · **2** kullanım ya da girdi hatası (taban okunamadı; tabandaki bir (çıktı, kip, üçlü) yeni ölçümde yok; derleyici sürümü, temel / tanı bayrakları, ek bayraklar, önsöz metni ya da üçlü tabanınkinden farklı → karşılaştırılamaz) · **3** derleyici yok (hiçbir sayı üretilmez).
4. Birim anahtarı adrestir (`adr:<onaltılık>`); ÇA dosya adlarını değiştirince taban bozulmaz. Adres satırı olmayan dosya `yol:` anahtarıyla girer (bugün 45 / 45 ölçümde 0 dosya; "Taban dosyası" bölümü).
5. Kip / üçlü anahtarın parçasıdır: GK-C'nin `-include` önsözüyle yapılan ölçüm (ek bayrak farklı) bu tabana karşı 2 döner; kendi tabanı gerekir.

## GK-B / GK-C / GK-I ve ana oturum için notlar

- **GK-B (H1 "başlık kaynaklı hata 0", H2 "K ile geçen ≥ önsöz kipi"):** ölçümü bu araçla ve bu tabanla yapın; `--uclu ana --uclu hedef` ikisini yan yana verir. Hedef üçlüsünde (`-ffreestanding`) `types.h`'nin bugün **ana makine SDK'sından kazara** aldığı adlar tanımsız kalıyor: ürün kipinde `proje_basligi:bilinmeyen_tip_adi` S8'de +45 532 hata (mac/tmux +36 260). GK-B'nin kalem 5'i (`types.h` barındırılan başlıkları çekmesin) bu adları kendisi tanımlamazsa hedef üçlüsünde yeni "tanımsız tip" çıkar. Tersine, başlıktaki `gecersiz_bildirim` (−12 861) ve SDK çakışması (başlıkta −10 241, gövdede −27) hedef üçlüsünde zaten kalkıyor.
- **GK-B için ölçüm tuzağı:** önsöz kipi `-D_TYPES_H_` ile `types.h`'yi devre dışı bırakır; GK-B'nin `types.h` başlık koruması adını değiştirirse önsöz kipi sessizce bozulur (önsöz + yeni `types.h` birlikte girer). Koruma adı `_TYPES_H_` kalmalı ya da araçtaki `TYPES_H_KORUMASI` birlikte güncellenmeli (bu pakette değil; ana oturumun kararı). 14:0x'te bakıldı (`git show main:…`): main'e giren GK-B (`abcedcfd`) korumayı `_TYPES_H_` olarak tutuyor.
- **Hedef üçlüsünün iki kaynağı:** GK-B derleme dosyalarına üçlüyü Ghidra program bilgisinden (işlemci, adres genişliği, biçim) yazıyor; bu araç `report.json`'dan çıkarıyor. Bugün ikisi aynı 9 üçlüyü veriyor (7 × `aarch64-unknown-linux-gnu`, 2 × `arm64-apple-macos`; GK-B.md'deki sayımla). İleride ayrışmasınlar diye araç, çıktıda `compile_commands.json` / `Makefile`'daki `--target=` değerini birinci kaynak olarak okuyabilir (GK-B'den sonraki çıktılarda var; bu pakette yazılmadı).
- **Kapı ve GK-B:** GK-B'den sonra ürün kipinde birimler `yok`'tan B0 / B1'e çıkacak (kapı "ilerleme" sayar, 0 döner); önsöz kipi değişmemeli (`types.h` devre dışı). Kapı 1 dönerse geriye giden adres listesi basılır. Taban GK-B main'e girince yenilenecek (gönderim hüküm 6); yeni taban aynı `taban` komutuyla, eskisi silinmeden.
- **GK-C:** `-include <önsöz>` ile yapılan ölçüm ek bayrak farkı yüzünden bu tabana karşı 2 döner (koşul farklı); `karsilastir` kendi tabanıyla kullanılmalı. Araçta `--ek-bayrak=-include --ek-bayrak=<yol>` biçimi çalışır (`=` gerekli: değer `-` ile başlıyor). Hedef üçlüsünde `-ffreestanding` kitaplık işlevlerini yerleşik saymadığı için `eksik_bildirim_islev` ana makinedekinden +1 131 fazla (aynı dosyada her işlevde yeniden sayılıyor): GK-C H1'in "§1.3'teki değerin ≤ %10'u" karşılaştırması ana makine üçlüsüyle yapılmalı ya da hedef üçlüsünün kendi tabanıyla.
- **GK-I (rapor şeması):** `report.json`'da yapılandırılmış mimari alanı yok. Araç biçimi `identify.stats.target_type`'tan, mimariyi evrensel ikilide `static.stats.universal_slice`'tan, öbürlerinde anti-debug özetinin serbest metninden (`(elf/arm64:`) çıkarıyor; bu metin değişirse hedef üçlüsü "hedef bilinmiyor" der (sayı üretmez, uydurmaz). Öneri: `identify.stats.arch` (ya da `target.arch`) alanı.
- **Hedef üçlüsünün arama yolu:** `--target=aarch64-unknown-linux-gnu` ile clang'ın `#include <…>` yolu clang'ın kendi başlık dizini + `/usr/local/include`'dur (bu makinede orada yalnız `fuse` başlıkları var). `types.h` yalnız `stdint.h` / `stddef.h` / `stdbool.h` istediği için ilk dizinden çözülüyor; yine de tam yalıtım için ileride `-nostdinc -isystem <clang başlık dizini>` düşünülebilir (bu pakette değiştirilmedi: tasarım `--target` + `-ffreestanding` diyor).
- **Örneklemli ölçüm ve kapı:** Ollama ürün kipi 1 000 dosyalık örneklemdir; dosya adları değişirse (ÇA) örneklem başka dosyaları seçer. Tabanda bu birimlerin hepsi `yok` olduğundan bugün yanlış alarm üretmez; ilk B0 / B1 birim çıktığında örneklem değişimi "kayıp" diye görünür → kapıyı ya tam ölçümle kurun ya da Ollama ürün kipini `--yalniz` ile dışarıda bırakın.

Sıra notu: gönderimdeki sıra "araç + testler + mutasyon → H1". Süre yüzünden H1 koşusu testlerle eşzamanlı başlatıldı; koşu dondurulmuş araçla ve K0'dan sonra. Testler (43) ve mutasyon (13 / 13) araçta sayıyı değiştiren bir kusur bulmadı; araç H1 koşusundan sonra değişmedi (depodaki dosyanın sha256'sı ölçümden önce ve sonra `180069b7…`) → H1 yeniden koşulmadı.

## Koşu kökü

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKA/`: **2,1 GB** (`du -sh`, 13:59); `ozet/` 4,3 MB. Disk boş 167 GiB (13:59).
- `ozet/` altına toplananlar (A-35: kalanı ara üründür): `gk_taban.json`, `gk_taban_ed28e36b.json`; `h1`, `h2`, `h3`, `y1`, `y2` (`.md` + `.json`), `y1_sha256.json`; kapı çıktıları (`kapi_kendisi`, `kapi_ed28`, `kapi_534e_ed28taban`; `.txt` + `.json`); `olcum/` (altı ölçümün ve K0'ın özet JSON / md'leri, künyeler dahil); `betikler/` (`kos_h1.sh`, `kos_salt_okunur.sh`, `kos_kapi_ed28.sh`, `kos_taban.sh` — koşulmadı, yerine komutlar elle verildi —, `yardimci/*.py`, sınama dosyaları `c.c`, `d.c`); `gunluk/` (`kos.log` + adım günlükleri, `mutasyon.log`, `tam_takim.log` + künye, salt okunur sınamanın günlüğü).
- Ara ürün (silinebilir; ana oturumun kararı): adım dizinlerindeki `dosyalar.jsonl`'ler (≈ 2 GB), `nesne_onsoz_534e/nesne/` (1 729 nesne, 6,8 MB), `salt_okunur/kopya` (cat kopyası), `k0/`, `arac/` (depodaki aracın kopyası).

## Doğrulanmayan / kalan

- Yeni S8 tabanında (`ed28e36b`) **ürün kipi hedef üçlüsü ölçülmedi** (süre önceliği; ana makine üçlüsü ürün + önsöz, hedef üçlüsü önsöz ölçüldü). `gk_taban_ed28e36b.json` bu yüzden 24 ölçüm.
- Nesne kipi gerçek veride yalnız hedef üçlüsünde (9 çıktı) ve salt okunur cat kopyasında iki üçlüde koşuldu; 9 çıktının ana makine üçlüsü nesne kipi ölçülmedi.
- H3'teki tek farkın (Ollama, 1 dosya, 1 işlev) nedeni ayrılmadı (TAHMİN: iki ayrıştırıcının dizgi / karakter sabiti işleyişi).
- Hedef üçlüsünde `types.h`'nin ana makine SDK'sından kazara aldığı adların hangileri olduğu ad ad ayrılmadı (sayısı ölçüldü).
- Kapı tam takıma bağlanmadı (gönderim hüküm 6; ana oturumun işi, GK-B'den sonra).

## Commit listesi (dal `worktree-agent-a7ca15b7c981d156c`, taban `8083d079`)

- `205e4ef9` Belge: ön kayıt (ölçümden önce)
- `2a19aef3` Ölçüm: araç (`scripts/measurement/gk_derlenebilirlik.py`)
- `32b564cf` Test: 43 test + mutasyon tanımı (13 / 13)
- `3f237552`, `7fa21a7d`, `d520ef0f`, `2f879183`, `0fe9fd85`, `184b1a46`, `b7deb978`, `46812e5a`, `31032e79`, `6e8d6e11` ve bu dosyanın son commit'i: Belge (ilerleme)

Dalda yalnız beş yeni dosya var (`git diff --stat 8083d079..HEAD`): bu dosya, ön kayıt, araç, test, mutasyon tanımı. Ürün kodu (`karadul/`), `config.py` ve arge betiği değişmedi (arge betiğinin sha256'sı `f30a2753…`, GK-0 künyesiyle aynı). Main bu arada ilerledi (GK-B ve GK-C main'de, `fad97f4e`); dal ona birleştirilmedi (kural); dosya kesişimi yok.

## PAKET BİTTİ
