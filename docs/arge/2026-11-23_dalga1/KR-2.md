# KR-2 — kripto tanımanın onarımı, ilk dilim (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KR2.md`. Taban main `8134566a` (ff tamam, 10:33). `import karadul` → worktree.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KR2/`. Sert son 13:00.
- 10:34 `uptime`: yük 10,75 / 9,13 / 9,75 (14 çekirdek). Ölçümler boyunca yük 6–20 ("yük altında").

## Kalemler

| # | Kalem | Durum |
|---|---|---|
| 1 | KR-1 "önce" sayılarının yeniden üretimi | bitti. S8'e dayanan yedi ikili 7 / 7 birebir (KR-1 `ozet/olc` ile etiket ve işlev tabloları aynı). cksum, redis-cli, redis-check-rdb, kendi derleme ve libcrypto `urun-82595172` ile yeniden koşuldu (`ozet/once_kos.sh`, 10:35–11:06); yeniden oynatma ürün kaydıyla 12 / 12 tutarlı; Debian özeti KR-1'inkiyle aynı (K1 5, 11 yanlış alarm, isabet 0,312, görünürlük 6 / 8), libcrypto aynı (K1 21, 5 yanlış aile, isabet 0,808, görünürlük 17 / 31) |
| 2 | Ön kayıt | `KR-2_on_kayit.md` — `f7723a35`; ek kayıt 1–2 (ölçümden sonra, bağımsız değil) `b8bb6b92` |
| 3–6 | Görünürlük, yanlış aile + iddia düzeyi, gövde kesmesi, eksik aileler | `0e414d8d` (aynı işlevlere dokunduğu için tek commit), ek kayıt 1–2 `b8bb6b92`, ek kayıt 3 (başlık deseni) `375cd001`, 3b (iç içe ayraçlı parametre) `9e2e43ce` |
| 7 | Ölçüm önce → sonra | yeniden oynatma bitti (aşağıda); ürün koşuları: sqlite3, redis-check-rdb, kendi derleme bitti; libcrypto "sonra" ürün koşusu sürüyor (11:14'te başladı, TAHMİN 11:40) |
| 8 | S8 öntanım farkı | bitti (aşağıda) |
| 9 | Mutasyon | bitti: `mutation_specs_kr2.json` 32 / 32 (ilk koşuda 30'un 3'ü yaşadı, testler eklendi); eski `mutation_specs_kripto.json` 21 / 21 (`kripto_ortak_ad_dusmez` baskınlık kuralıyla yaşıyordu: bir test liste karşılaştırmasına çevrildi), `mutation_specs_p06.json` 19 / 19 — `e2348d2b`, `78823a40` (son kodla yeniden koşuldu) |
| 10 | Tam takım | bitti, son ürün koduyla: `2c8609fb` ağacında 11:57–12:09, **12 694 geçti / 60 atlandı / 0 kaldı** (680 sn, yük 5–12). Önceki koşular: `e2348d2b` 12 693 / 60 / 0 (729 sn), `78823a40` 12 694 / 60 / 0 (645 sn). Çalışma verisi bağları geçici symlink olarak kuruldu (izin verildi), her koşudan sonra kaldırıldı. Ağa çıkan `test_source_matcher_core.py::…highlight_js` hiçbir koşuda kırmızıya dönmedi. Bu paketin testleri: `test_kr2_kripto_onarim.py` 78 (yeni), `test_c_algorithm_id_sabit.py` 94 (13 beklenti güncellendi, 1 liste karşılaştırmasına çevrildi), `test_step_algorithm_id.py` 6 (+1) |

## Ne değişti (ürün)

- **İddia düzeyi** (`CONST_GROUP_CLAIM`, tek tablo; ön kayıt §1): sabit eşleşmesi `claim = core` ("X'in çekirdeği": tur sabiti / tablo / polinom / MT matrisi) ya da `uses` ("X kullanır / başlatır": yalnız başlangıç değerleri, anahtar kurulum, kenetleme, tohum). `uses` adı ` (initialization)` ekiyle yazılır: ad kanalı (`SemanticParameterNamer` algoritma şablonu) yalnız tam aile adını tanır. Yorum metni iddiayı taşır (`describe_algorithm`): `ALGORITHM: SHA-256 core (…)`, `ALGORITHM: uses/initializes RIPEMD-160 or SHA-1 (initial values only; shared constants) (…)`.
- **Ortak sabit sahipleri + baskınlık:** BLAKE2s (= SHA-256 H), RIPEMD-160 (= SHA-1 H0–H4; sol / sağ K), MD4 (= MD5 init; K = SHA-1 K0–K1). "BLAKE2" kaydının adı "BLAKE2b". Ayırt edici sabit yoksa ortak ad; eşleşen kümesi başkasınınkinin öz alt kümesi olan aday düşer.
- **Yeni aileler:** SM3 (IV + 48 döndürülmüş T), SipHash, xxHash32 / xxHash64, CRC-32C, CRC-64 (Jones + ECMA-182), MT19937 / MT19937-64 (+ ek kayıt 2: derlenmiş kaydırılmış karıştırma maskeleri). Her tablo testte tanımından yeniden hesaplanıyor: SM3 standart örneği ("abc"), MT C++ [rand.predef] 10 000'inci çıktısı (32 ve 64 bit), CRC-32C / CRC-64/XZ / redis CRC-64 denetim değerleri, RIPEMD-160 / MD4 tam sayı kökler, SipHash ASCII, xxHash asallık.
- **Gövde:** `_extract_body` tam gövde (yorum / dizgi / karakter sabitindeki ayraç sayılmaz); sabit taraması tam gövdede, yapı / API taramaları ilk `STRUCT_API_BODY_MAX_CHARS` (5 000) karakterde (davranışları aynı).
- **Görünürlük:** `c_algorithm_id` adresi dosya başlığından (`// Address:`), sonra `ghidra_functions.json` tekil adlarından, sonra `FUN_` adından alır; `c_comment_generator` algoritmayı önce işlevin kendi başlık adresiyle bağlar (adla eşleme yalnız ad bu işleve aitse ve adres çelişmiyorsa). Dönüş tipi deseni tek tanım (`FUNC_RETURN_TYPE_PATTERN`; herhangi bir tanımlayıcı, anahtar sözcük hariç); yorum üreticisi ayrı satırdaki dönüş tipini ve satırlara bölünmüş parametre listesini tanır; algoritma yorumu imzanın son satırının altına (tek satırlık imzada eski yer).
- `algorithms.json`: kayıtlara `address`, `claim`, `candidates` eklendi (eski alanlar aynen; geriye uyumlu).

## Sonuçlar (yeniden oynatma: aynı kayıtlı ayrıştırılmış C, önce `urun-82595172` kodu + KR-1 aracı, sonra KR-2 dalı)

Debian kümesi (5 kripto ikilisi, 331 aile işlevi) — "ön kayıt kuralı" = ek kayıtlar öncesi kural (`0e414d8d`), "sonra" = ek kayıt 1–2 (`b8bb6b92`).

| | Önce | Sonra (ön kayıt kuralı) | Sonra |
|---|---:|---:|---:|
| K1 doğru (kapsama) | 5 (%1,5) | 29 | **29 (%8,8)** |
| K1 etiket | 16 | 44 | 40 |
| K1 `core` etiket / yanlış alarm | — | 22 / **4** (zstd PRNG) | **18 / 0** |
| K1 `uses` etiket / aile işlevinde / aile dışında | — | 22 / 11 / 11 | 22 / 11 / 11 |
| `uses` doğrulanan (kendi ya da doğrudan çağırdığının gerçek ailesi) | — | 22 / 22 | **22 / 22** |
| K1 yanlış alarm (iddia ayrımı olmadan, KR-1 tanımı) | 11 | 15 | 11 (hepsi `uses`) |
| K1 isabet (KR-1 tanımı; yalnız `core`) | 0,312 | 0,659; 0,82 | 0,725; **1,00** |
| Ad sızıntısız (K1 + K2-adsız) | 7 (%2,1) | 31 | **31 (%9,4)** |
| Birleşik (K1–K5, K9) | 27 (%8,2) | 51 | **51 (%15,4)** |

Aile × K1 (sonra): SipHash 4, xxHash 8, CRC 6 (CRC-64), SM3 3, BLAKE2 2, SHA-1 3, SHA-256 1, MT 2. İkili başına K1 doğru önce → sonra: cksum 2 → 5, sqlite3 0 → 0, zstd 0 → 8, redis-cli 0 → 6, redis-check-rdb 3 → 10.

Ad sızıntısız kolda kaçan 300'ün nedeni (sonra): sabit yok / sarmalayıcı 292, sabit gövdede eşik altı 5 (üç xxHash32 işlevi — sıfırlama ve güncelleme ek kayıt 1'in bedeli, özet tek asallı — ve iki MT tohumlama işlevi: yalnız LCG çarpanı), tablo veride 2 (SHA-256 dönüşümü, cksum CRC tablosu: KR-3), katman bilmiyor 1.

Kriptosuz beş ikili (cat, sort, tree, htop, tmux): **K1 0 → 0**, K2 0, K3 0 (iki kuralda da).

Kendi derleme (redis dokuz kripto dosyası, Mach-O, 35 aile işlevi): K1 **2 → 9** (isabet 1,00; `core` 5, `uses` 4, `uses` doğrulanan 4 / 4); ön kayıt kuralıyla 8.

libcrypto (3 500 aile işlevi; ad sızıntılı, yalnız K1 anlamlı): K1 **21 → 35**; **yanlış aile 5 → 0** (MD4_Init, RIPEMD160_Init, üç BLAKE2s işlevi artık ortak adla ve doğru); `core` 14 (13 doğru; 1 "yanlış alarm" `ossl_hwsm3_block_data_order`: gerçekten SM3 blok işlevi, aile eşlemesindeki `sm3` kalıbı `hwsm3`'ü almıyor — eşleme açığı, eşleme değiştirilmedi), `uses` 22 (22 doğru, 22 doğrulandı). İsabet 0,808 → 0,972. Aile: BLAKE2 6, ChaCha 5 (kesik gövdeler), MD4/RIPEMD 4, SM3 2, SipHash 1.

## Görünürlük (gerçek ürün koşusu, KR-2 dalı: `urun-0e414d8d`; kendi derleme ayrıca `urun-e2348d2b`, libcrypto ayrıca `urun-375cd001` ve `urun-9e2e43ce`)

| İkili | Önce (KR-1 / `urun-82595172`) | Sonra |
|---|---|---|
| sqlite3 | 1 / 2 doğru K1–K3 tespiti çıktıda | **2 / 2** |
| redis-check-rdb | 3 / 3 (K1 etiketlerinin 14 / 14'ü yorumda, 11'i yanlış alarm) | 9 / 10 doğru tespit; ürünün kendi K1 etiketlerinin **20 / 20**'si yorumda. Görünmeyen 1: ek kayıt 2'nin MT19937-64 tespiti — ürün ağacı `0e414d8d` ek kayıttan önce |
| kendi derleme | 2 / 2 | `urun-0e414d8d`: 8 / 9 (görünmeyen 1 aynı nedenle, MT); `urun-e2348d2b` (ek kayıt 1–2'li ürün): **9 / 9**, ürün kaydı yeniden oynatmayla tutarlı |
| libcrypto | 17 / 31 (14 hiçbir yerde) | `urun-0e414d8d` (11:14–11:33): 41 / 44; görünmeyen 3 iki Ghidra imza biçimi → ek kayıt 3 (`375cd001`): 43 / 44 (11:35–11:52); kalan 1 iç içe ayraçlı parametre → ek kayıt 3b (`9e2e43ce`): **44 / 44** (11:55–12:12; K1 etiketlerinin 36 / 36'sı yorumda, ürün kaydı yeniden oynatmayla tutarlı) |

## S8 öntanım davranışı farkı (Q7) ve süre (Q6)

Yorum üreticisi yeniden oynatması: S8'in 8 çıktısı + redis-check-rdb; ürünün yorum adımı girdisi (`reconstructed/semantic_named`), her kolun kendi `identify()` sonucu. Kod satırı değişikliği 0 (yalnız yorumlar).

| | S8 (8 çıktı) önce → sonra | redis-check-rdb |
|---|---|---|
| Değişen dosya | 2 200 | 1 229 |
| Belge bloğu (`/** … */`) | 8 121 → 10 310 (**+2 189**, kalkan 0; blokların içindeki 18 444 yorum satırı eklendi, kalkan 0): dönüş tipi deseni genişledi (sqlite3 +135, tmux +618, mac/tmux +881, htop +138, zstd +323, sort +54, tree +24, cat +16) | 4 490 → 5 689 (+1 199; blok içi yorum satırı +9 475, −2) |
| `ALGORITHM:` yorumu / `@algorithm` satırı | 3 → 17 (**+14**, kalkan 0, metni değişen 0): sqlite3 +4 (görünürlük), zstd +10 (xxHash) | 28 → 48 (+34 eklenen, 14 kalkan = metni değişen: SHA-1 → "uses/initializes RIPEMD-160 or SHA-1 …") |
| Sabit eşleşmesi (`core` / `uses`) | 0 → 8 (8 / 0) | 14 → 21 (5 / 16) |
| Ad kanalı: algoritma şablonuna eşlenen sabit eşleşmesi (işlev) | 0 → 0 | **3 → 0** (satır içi SHA-256 başlatmalı üç kullanıcı işlevi artık SHA-256 parametre şablonu almıyor) |
| `identify()` süresi (yük altında, tek tek) | son kod (11:57, tam takımla eşzamanlı) 7,06 → 7,01 sn; 11:37 (yük ≈ 7) 6,89 → 7,07 sn (+%2,6); 11:05 (yük 12–19) 8,80 → 9,28 sn (+%5): **ölçülebilir artış yok, en çok +%5** | 4,85 → 4,75 sn (önceki koşular 4,90 → 4,97; 10,39 → 9,07) |
| Süreç bellek tepesi | 61–90 MB → 62–90 MB (fark gürültü düzeyinde) | 112,0 → 111,8 MB |

Ürün davranışı listesi (öntanımda): (1) sabit kökenli her `ALGORITHM:` / `@algorithm` metni iddiayı taşır; (2) yalnız başlangıç sabitli etiketlerin adı ` (initialization)` ekli; (3) SHA-1 başlatması "RIPEMD-160/SHA-1 (initialization)", SHA-256 H "BLAKE2s/SHA-256 (initialization)", SHA-512 H "BLAKE2b/SHA-512 (initialization)", MD5 init "MD4/MD5/RIPEMD-160/SHA-1 (initialization)"; Blowfish P dizisi, ChaCha sigma ve Poly1305 maskeleri artık `uses`; (4) yeni aile etiketleri (SM3, SipHash, xxHash32/64, CRC-32C, CRC-64, MT19937/-64); (5) tip kurtarma sonrası dönüş tipli, ayrı satırda tipli ve bölünmüş imzalı işlevlere belge bloğu ve algoritma yorumu yazılır (S8'de +2 189 belge bloğu); (6) algoritma yorumu bölünmüş imzada imzanın son satırının altına; (7) `algorithms.json` kayıtlarına `address`, `claim`, `candidates`; (8) ad kanalına `uses` eşleşmeleri gitmez (redis-check-rdb'de 3 → 0).

## Q1–Q8 (ön kayıt `f7723a35`)

| Beklenti | Ön kayıt | Ölçülen | Hüküm |
|---|---|---|---|
| Q1 görünürlük | doğru K1–K3 tespitlerinin %100'ü çıktıda | sqlite3 2 / 2; redis-check-rdb ürünün kendi tespitlerinin 9 / 9'u (K1 etiketlerinin 20 / 20'si; ek kayıt 2'nin MT tespiti o ürün ağacında yok); kendi derleme 9 / 9; libcrypto 41 / 44 → ek kayıt 3–3b ile **44 / 44** | ilk ürün koşusunda libcrypto'da **tutmadı** (3 imza biçimi); ek kayıt 3–3b (bağımsız değil) sonrası dört ikilinin hepsinde %100 |
| Q2 yanlış aile (libcrypto K1) | 5 → 0 | 5 → 0 | tuttu |
| Q3 `core` yanlış alarm (Debian K1) | 11 → 0 | ön kayıt kuralıyla 11 → **4** (zstd PRNG çifti); ek kayıt 1 ile 0 | ön kayıt kuralıyla **tutmadı**; ek kayıtla (bağımsız değil) 0 |
| Q3 `uses` doğruluğu | ≥ %80 doğrulanır; redis-check-rdb'de 9–13 `uses` | 22 / 22 doğrulandı (Debian); redis-check-rdb'de 16 `uses` (11'i aile dışı işlevde, hepsi doğrulandı) | doğruluk tuttu; redis-check-rdb sayısı aralığın üstünde |
| Q4 K1 kapsaması Debian | 5 → 15–28 | 5 → 29 (ön kayıt kuralıyla da 29) | aralığın 1 üstünde: **tutmadı** (yukarı) |
| Q4 libcrypto | 21 → 26–35 | 21 → 35 | tuttu |
| Q4 kendi derleme | 2 → 5–9 | 2 → 9 (ön kayıt kuralıyla 8) | tuttu |
| Q4 isabet (`core`) | Debian ≥ 0,9; libcrypto ≥ 0,95 | Debian 1,00 (ön kayıt kuralıyla 0,82); libcrypto 13 / 14 = 0,93 (tek "yanlış" gerçekte SM3: eşleme açığı) | Debian ek kayıtla tuttu, ön kayıt kuralıyla tutmadı; libcrypto **tutmadı** (eşleme açığı) |
| Q5 kriptosuz yanlış alarm | K1 0 | 0 (iki kuralda da); K2 0, K3 0 | tuttu |
| Q6 süre | +%0–25 | S8 `identify()` üç koşuda −%0,7 / +%2,6 / +%5 (yük altında); bellek değişmedi | tuttu |
| Q7 S8 öntanım farkı | yeni etiket 0–15; belge bloğu +500–3 000; ad önerisi 0–5 kalkar | `ALGORITHM:` +14; belge bloğu +2 189; ad kanalı S8 0 → 0, redis-check-rdb 3 → 0 | tuttu |
| Q8 mutasyon | ≥ 15, hepsi ölür; eskiler ölür | 32 / 32 (ilk koşuda 30'un 3'ü yaşadı → test eklendi); kripto 21 / 21 (bir test düzeltildi), p06 19 / 19 | ilk koşuda **tutmadı**, düzeltmeden sonra tuttu |

## KR-3 ve yapı dilimi için notlar

- **Veri tablosu (KR-3):** sabit taşıyıp tablosu `.rodata`'da kalan işlevler — Debian 2 (redis SHA-256 dönüşümü K tablosu, cksum CRC tablosu), kendi derleme 1 (SHA-256 K tablosu), libcrypto 16 (KR-1). xxHash32 özeti tek asal taşıyor; MT tohumlama yalnız LCG çarpanı: ikisi de tablo / bağlam kanıtı ister. `ghidra_data.json`'dan tablonun ilk sözcükleri okunursa bu kümenin hepsi ve redis CRC-64 `crcspeed` tabloları görünür. Ölü FindCrypt kolu aynı yoldan bağlanabilir (KR-1 önerisi 4).
- **Yapıyla tanıma:** Debian'da ad sızıntısız kolda kaçan 300'ün 292'si sabit taşımıyor (sarmalayıcı / akış / ARX / LZ / Huffman); KR-1'in yapısal alt dökümü geçerli.
- **Eşleme açığı:** aile kalıbı `sm3` libcrypto'nun `hwsm3` adını almıyor (1 "yanlış alarm" aslında doğru). Eşleme değiştirilmedi.
- **İddia düzeyi sınırı:** BLAKE2b / BLAKE2s sıkıştırma işlevleri IV'yi de taşıdığı için `uses` iddiası alıyor (çekirdek kanıtı olarak σ permütasyonu ya da döndürme miktarları yapı kanıtıdır: yapı dilimi). ChaCha sigma ve SipHash başlatması da `uses`.
- **Dokunulmayan bulgu:** `identify()`'daki BLAS ad süzgeci `ghidra_functions.json`'ın üst anahtarlarını (`total`, `functions`) geziyor (KR-1); ad dizini artık kuruluyor ama süzgece bağlanmadı (davranış değişirdi).
- Kendi derleme dylib'inin sha256'sı KR-1'inkinden farklı (`-g` hata ayıklama bilgisi derleme dizininin yolunu taşıyor: `KR1/derleme` ↔ `KR2/derleme`); işlev kümesi aynı (39 gerçek ad, 35 aile işlevi), simgesiz kopyada 0 simge.

## Koşu kökü ve disk

`~/karadul_olcum/runs/dalga1-2026-11-23/KR2/`. **Temizlik (12:13):** `ozet/` dışındaki ara ürünler silindi: `once/` 2,1 GB (cksum / redis ürün koşuları, kendi derlemenin ve libcrypto'nun "önce" koşuları, libcrypto girdi kopyası ve nm dökümü), `sonra/` 0,77 GB + önceden `sonra/libcrypto` 1,3 GB, `sonra3/` 1,3 GB, `sonra4/` 1,3 GB, `sonra2/` 11 MB, `derleme/` 9 MB (kaynak klonu, dylib'ler, nm dökümleri), `davranis/` üç kez ≈ 0,2 GB (yorumlanmış çıktılar). `du` toplamı ≈ 7,5 GB (libcrypto girdisi APFS klonu); son silmede `diskutil` "Volume Used" 687,9 → 683,1 GB. Kalan `ozet/` 17 MB (içerik `ozet/OKU.md`). Sabit ürün ağaçları (silinmedi, ana oturum siler; her biri ≈ 68 MB): `~/karadul_olcum/urun-0e414d8d`, `urun-e2348d2b`, `urun-375cd001`, `urun-9e2e43ce`. Arka planda süreç kalmadı.

## Commit'ler (kendi dalında; push / merge yok)

`f7723a35` ön kayıt + ilerleme · `0e414d8d` ürün onarımı (görünürlük, ortak sahipler, iddia düzeyi, tam gövde, yeni aileler) · `b8bb6b92` ek kayıt 1–2 · `8492c0cc` ölçüm aracı · `e2348d2b` mutasyon + test delikleri · `1ddde08a`, `b5b4a708` ilerleme · `375cd001` ek kayıt 3 · `78823a40` mutasyon · `d325f053` ilerleme · `9e2e43ce` ek kayıt 3b · `2c8609fb` mutasyon · `d835674b` ilerleme · (bu commit) kapanış.

## Ölçülemeyen / not

- Ek kayıt 1–3 ölçüm kümesine bakılarak yapıldı: "sonra" sütunu bu kümede bağımsız değil; ön kayıt kuralıyla sayılar yanında. Ek kayıt 3 (başlık deseni) K1 yeniden oynatma sayılarını değiştirmedi (Debian, kendi derleme, libcrypto birebir aynı; `ozet/olc_sonra_b8bb6b92` ↔ `ozet/olc_sonra`).
- S8 öntanım farkı ve süre son ürün koduyla (`9e2e43ce`) yeniden koşuldu (`ozet/davranis/`; önceki koşular `ozet/davranis_e2348d2b/`, `ozet/davranis_375cd001/`). Kod satırı değişikliği her koşuda 0.
- Ek kayıt 3b'den sonra K1 yeniden oynatması yinelenmedi (değişiklik yalnız işlev başlığı ayrıştırmasında; ek kayıt 3'te sayılar birebir kalmıştı). sqlite3 ve redis-check-rdb'nin görünürlüğü `urun-0e414d8d` ile ölçüldü (son ürünle yeniden koşulmadı).

## PAKET BİTTİ
