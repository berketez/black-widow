# KR-1 — kripto / algoritma tanımanın ilk gerçek ölçümü (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KR1.md`. Taban main `c9dfdec1` (ff tamam, 09:24). `import karadul` → worktree.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KR1/`. Sert son 12:00.
- 09:24 `uptime`: yük 18,23 / 14,07 / 13,56 (14 çekirdek). 09:44: 3,78 / 6,08 / 8,75.

## Kalemler

| # | Kalem | Durum |
|---|---|---|
| 1 | Envanter | bitti (aşağıda) — `cc48e157` |
| 2 | Küme + aile eşlemesi + ön kayıt | `KR-1_on_kayit.md` — `6c8ab543`; ek kayıt 1 (zlib kalıbı, payda 333 → 331) `5a55da0e` |
| 3 | Ölçüm betiği + testler | `e917da9f`, `9def156b` (41 test) |
| 4 | A-42 tek ikili | bitti: sqlite3 yeniden oynatması ürün kaydını birebir verdi (7 / 7) → büyük ölçüm koşuldu |
| 5 | Kümenin kalanı | bitti (Debian 5 ikili, 331 aile işlevi); libcrypto koşusu 09:59 başladı (TAHMİN 20–35 dk, sert sınır 30 dk) |
| 6 | Yanlış alarm kolu | bitti (5 kriptosuz ikili) |
| 7 | Sonuç tablosu + öneri | aşağıda |
| 8 | Tam takım | 10:13'te başladı (çalışma verisi bağları yok: bağ kurma izin sınıflayıcısınca reddedildi) |

## Envanter (hüküm 1; kod okuyarak, ölçümden önce)

| Katman | Dosya | Kanıt türü | Çıktı | Üründe görünen yer | Bayrak | Ürün yolunda |
|---|---|---|---|---|---|---|
| K1 sabit | `karadul/reconstruction/c_algorithm_id.py` `_scan_constants` (20 aile: AES, SHA-1/256/512, MD5, CRC32, CRC16, DES, ChaCha/Salsa, Blowfish, Twofish, Poly1305, GOST, Keccak, BLAKE2, Whirlpool, CAST5, IDEA, TEA, Camellia) | **sabit / tablo** (tam belirteç, en az 2 ayırt edici sabit; küçük tablolar yalnız kesintisiz sıralı dizi) | `reconstructed/algorithms.json` (adım `algorithm_id`) | `out/src/*.c` işlev gövdesinin ilk satırında `/* ALGORITHM: … */` yorumu (`c_comment_generator`, işlev ADIYLA eşler); SARIF `KRDL001` (`sarif_report.py`) | `binary_reconstruction.enable_algorithm_id` (açık), `enable_comment_generation` (açık), `max_algo_matches` (0) | çağrılıyor |
| K2 yapı | aynı dosya `_scan_structural` (13 desen) | **yapı** (döndürme, seçim fonksiyonu, bayt tablosu okuma, XOR, indirgeme polinomu …); ama `pbkdf_loop` ve `elliptic_curve` **çağrılan işlevin adına**, `feistel_network` ve `block_cipher_mode` **tanımlayıcı sözcüğü** bağlam koşuluna, `base64_encoding` **dizgiye** dayanır | aynı | aynı | aynı | çağrılıyor |
| K3 API | aynı dosya `_scan_apis` (≈130 ad) | **API / simge adı** (gövdede çağrılan işlevin adı) | aynı | aynı | aynı | çağrılıyor; etiketi ÇAĞIRAN işleve yazar ("kullanır"), gerçekleme iddiası değil |
| K4 mühendislik | `karadul/reconstruction/engineering/{analyzer,constants,patterns}.py` (adım `parallel_algo_eng`) | IEEE-754 sabit + yapı; kripto kayıtları "algorithm database v1.2.2"den üretilmiş: AES S-kutusu baytları **double** olarak (99.0, 124.0 …) | `reconstructed/engineering_algorithms.json` | yorum / adlandırma adımları (`engineering_annotation`, `semantic_naming`) | `enable_engineering_analysis` (açık) | çağrılıyor |
| K5 imza veritabanı | `karadul/analyzers/signature_db.py` `match_all` (+ `sigdb_builtin/crypto.py`: openssl / boringssl / libsodium / mbedtls / wincrypto / modern) | **simge adı / dizgi / çağrı kalıbı** | `reconstructed/signature_matches.json` | ad kanalları (son ad) | — | çağrılıyor |
| K6 YARA | `karadul/analyzers/yara_scanner.py` (yerleşik 38 kural; kripto: `AES_SBox`, `SHA256_Init_Constants`, `SHA256_Round_Constants`, `RSA_Public_Key_Constants`, `String_Encryption_RC4`, `OpenSSL/wolfSSL/mbedTLS/libsodium_Library`, `Zlib/LZ4/Zstd_Library`) | **bayt / dizgi**, dosya düzeyi | `pipeline_result.json` `stages.static.stats.yara_hits` | rapor; işleve bağlanmaz | — | çağrılıyor (yara-python) |
| K7 capa | `karadul/analyzers/capa_scanner.py` | kural (davranış) | `static/capa_scan.json` | yorum (code feed kapalı) | `enable_capa` (açık), `enable_capa_code_feed` (kapalı) | çağrılıyor ama ARM64 ELF / Mach-O'da `desteklenmiyor` ("vivisect yalnız i386/amd64"): bu kümenin hiçbir ikilisinde çalışmaz |
| K8 FindCrypt bayt sabitleri | `signature_db.py` `_load_findcrypt_constants` + `_match_by_bytes` (126 kalıp: AES S-kutusu, SHA sabitleri, CRC32 tablosu …) | **bayt imzası** | — | — | — | **ÖLÜ:** `match_all` her işlev için `func_bytes=None` geçiriyor (satır 3222, "byte extraction ayrı bir adım gerektirir"); ayrıca `_match_by_bytes` kalıbı yalnız işlevin İLK baytlarında arıyor (`start_pos != 0` atlanır): veri tablosu (S-kutusu) işlev başında hiç bulunmaz. Bağlansa bile tasarım gereği tutmaz |
| Veri: `crypto_algorithm_database.json` (141 kayıt) | kök | — | — | — | — | **KULLANILMIYOR** (`grep -rn` boş; `kulvar_MUH.md` K-MUH-2 ile aynı bulgu). İçeriği K4'ün "v1.2.2" şablonlarına gömülü |
| Veri: `new_engineering_algorithms.json` (141 kayıt) | kök | — | — | — | — | **KULLANILMIYOR** (aynı) |

K1–K3 ortak ayrıntılar (kaçanların nedenine doğrudan bağlı):
- `_extract_functions` işlev başını bir dönüş tipi listesiyle (`void|int|uint|long|ulong|char|…|undefined\d?|\w+\s*\*+`) tanıyor: `ulonglong`, `longlong`, `uint32_t`, yapı döndüren işlevler ayıklanmaz → hiçbir katman o işleve bakmaz.
- `_extract_body` gövdeyi **5 000 karakterde keser**: açılmış (unrolled) SHA / BLAKE2 dönüşümlerinde sabitlerin çoğu kesilen kısımda kalabilir.
- Tarama yalnız ayrıştırılmış C METNİNE bakar: `.rodata`'daki tablo (CRC tablosu, SHA-256 K dizisi, S-kutusu) yalnız `DAT_…` başvurusu olarak görünür; tablonun içeriğine (`static/ghidra_data.json`) bakılmaz.
- `functions_json` olarak verilen `ghidra_functions.json` `{"total", "functions", …}` sözlüğü: `func_meta` anahtarları işlev adı değil → adlı işlevlerin adresi `unknown`, BLAS ad süzgeci (`BLAS_ML_INDICATORS`) adlarda hiç çalışmaz (yalnız dizgi süzgeci çalışır).
- Yorum işlev ADIYLA eşleniyor (`_index_algorithms`): tespit ile yorum arasında işlev yeniden adlandırılırsa yorum düşer (ölçümde görünürlük kolunda sayılır).

## Sonuçlar — Debian kümesi (ürün `urun-82595172`)

**Kripto / algoritma kolu: 331 aile işlevi (5 ikili). Bütün katmanların birleşimi 27 doğru (%8,2). Katman katman doğru (kapsama; isabet): K1 sabit 5 (%1,5; 0,31), K2 yapı 2 (%0,6; 1,00), K3 API 1 (%0,3; 1,00, ama 70 etiketin 29'u "çağıran", 40'ı gerçek adsız PLT kökü), K4 mühendislik 0 (0 etiket), K5 imza veritabanı 11 (%3,3; 0,79), K9 son ad 9 (%2,7; 0,90). Ad sızıntısız kol (K1 + K2-adsız): 7 (%2,1).**

Yöntem notları:
- K1–K3 ürünün kayıtlı ayrıştırılmış C'si (`deobfuscated/decompiled`) üstünde katman katman yeniden oynatıldı. Tutarlılık: 10 ikilinin 10'unda yeniden oynatmanın `identify()` sonucu ürünün `reconstructed/algorithms.json`'ıyla (ad, işlev) çiftleri birebir aynı (cksum 5, sqlite3 7, zstd 2, redis-cli 12, redis-check-rdb 41, kriptosuz beşi 0).
- Ürün çıktıları: sqlite3, zstd, cat, sort, tree, htop, tmux için `ANA/s8_taban_82595172` (aynı ürün ağacı; salt okunur); cksum, redis-cli, redis-check-rdb için `KR1/urun` (09:45–09:55; redis-check-rdb 479 sn, yük ≈ 10–12, "yük altında").
- Ölçüm süresi: on ikilinin hepsi 40 sn (Ghidra'sız).
- A-42: sqlite3 küçük sınaması tuttu (yeniden oynatma 7 / 7 birebir) → büyük ölçüm koşuldu.

### Küme × katman (doğru etiket alan aile işlevi sayısı)

| İkili | Aile işlevi | K1 | K2 | K2-adsız | K3 | K4 | K5 | K9 | Ad sızıntısız | Birleşim | Gerçek adı ürüne görünen aile işlevi |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cksum | 66 | 2 | 1 | 1 | 0 | 0 | 9 | 0 | 3 | 12 | 1 |
| sqlite3 | 9 | 0 | 1 | 1 | 1 | 0 | 1 | 0 | 1 | 2 | 0 |
| zstd | 191 | 0 | 0 | 0 | 0 | 0 | 1 | 9 | 0 | 10 | 0 |
| redis-cli | 26 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 26 |
| redis-check-rdb | 39 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 | 39 |
| **Toplam** | **331** | **5** | **2** | **2** | **1** | **0** | **11** | **9** | **7** | **27** | 66 |

### Aile × katman

| Aile | Aile işlevi | K1 | K2 | K3 | K5 | K9 | Ad sızıntısız | En sık kaçma nedeni (sayı) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| BLAKE2 | 11 | 2 | 0 | 0 | 0 | 0 | 2 | sabit yok / sarmalayıcı (9) |
| Base64 | 9 | 0 | 1 | 0 | 0 | 0 | 1 | sabit yok / sarmalayıcı (8) |
| Büyük sayı | 1 | 0 | 0 | 0 | 0 | 0 | 0 | sabit yok (1) |
| CRC | 43 | 0 | 0 | 0 | 1 | 0 | 0 | sabit yok / sarmalayıcı (36); ürünün bilmediği alt tür, sabit gövdede (6: CRC64 / CRC16 tablo kurucuları) |
| Murmur | 1 | 0 | 0 | 0 | 0 | 0 | 0 | katman bilmiyor (1) |
| Huffman/FSE | 68 | 0 | 0 | 0 | 0 | 5 | 0 | sabit yok, yapı deseni iz bulmuyor (68) |
| LZ ailesi | 103 | 0 | 0 | 0 | 1 | 4 | 0 | sabit yok, yapı deseni iz bulmuyor (103) |
| MD5 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | sarmalayıcı (gövde libcrypto'da) (2) |
| PRNG (MT) | 12 | 0 | 0 | 0 | 0 | 0 | 0 | katman bilmiyor (8 sabitsiz, 4 sabit gövdede) |
| SHA-1 | 7 | 2 | 0 | 0 | 0 | 0 | 2 | sabit yok / sarmalayıcı (4); dönüşüm gövdesi 5 000 karakterde kesik, K sabitleri kesilen kısımda (1) |
| SHA-256 | 18 | 1 | 0 | 0 | 4 | 0 | 1 | sarmalayıcı (16); dönüşümün K tablosu veride, tarayıcı bakmıyor (1) |
| SHA-3/Keccak | 6 | 0 | 1 | 0 | 0 | 0 | 1 | sarmalayıcı (5) |
| SHA-512 | 14 | 0 | 0 | 0 | 4 | 0 | 0 | sarmalayıcı (gövde libcrypto'da) (14) |
| SM3 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | katman bilmiyor (7 sabitsiz, 1 sabit gövdede); blok işlevi kesik (1) |
| SipHash | 4 | 0 | 0 | 0 | 0 | 0 | 0 | katman bilmiyor, sabit gövdede (4) |
| xxHash | 22 | 0 | 0 | 0 | 0 | 0 | 0 | katman bilmiyor (11 sabit gövdede, 11 sabitsiz) |
| zlib/deflate | 1 | 0 | 0 | 1 | 1 | 0 | 0 | — (K3 / K5 adla buldu) |

### Etiketlerin sınıfı (isabet)

| Katman | Etiket | Doğru | Doğru (genel) | Yanlış aile | Yanlış alarm | Çağıran | Gerçek adsız | İsabet | Yanlış olup çıktıda görünen |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| K1 sabit | 16 | 5 | 0 | 0 | 11 | — | 0 | 0,31 | 11 |
| K2 yapı | 2 | 1 | 1 | 0 | 0 | — | 0 | 1,00 | 0 |
| K3 API | 70 | 1 | 0 | 0 | — | 29 | 40 | 1,00 (1 / 1) | — |
| K4 mühendislik | 0 | — | — | — | — | — | — | — | — |
| K5 imza veritabanı | 176 | 11 | 0 | 0 | 3 | — | 162 | 0,79 | (ad kanalı) |
| K9 son ad | 10 | 9 | 0 | 0 | 1 | — | 0 | 0,90 | (ad) |

- **K1'in 11 yanlış alarmı** (hepsi redis-check-rdb, hepsi çıktıda `/* ALGORITHM: SHA-1 … */` yorumuyla görünüyor): gerçek adları aile kalıbına girmeyen, SHA-1 ya da SHA-256 başlatmasını **satır içine almış kullanan işlevler** (veri kümesi / anahtar özeti, modül özet API'si, ACL parola özeti, rastgele bayt üretimi). Ön kayda göre yanlış alarm; sonradan döküm (ön kayıtta yok): 11'in 11'i gerçekten SHA-1 / SHA-256 hesaplıyor, etiketin iddia düzeyi yanlış ("bu işlev SHA-1" değil "bu işlev SHA-1 kullanıyor").
- **K5'in 3 yanlış alarmı:** sort ana işlevine `md5_hash` (dizgi başvurusu), cksum kullanım iletisi işlevine `sha256_digest` (dizgi başvurusu), sqlite3'te zlib çağıran bir sütun işlevine `zlib_decompress_pipeline` (çağrı kalıbı). Bunlardan sort'unki kriptosuz kolda (aşağıda) da sayılır. Hiçbiri son ada geçmedi.
- **K9'un 1 yanlış alarmı:** zstd blok çözücüsüne komşu bir LZ işlevinin adı verilmiş (adın kaynağı `string_context/oz_ad`); gerçek ad aile kalıbımıza girmiyor (kalıp açığı: ad, zstd blok çözücüsü; sonradan not, eşleme değiştirilmedi).
- K3'ün 29 "çağıran" etiketi: zlib / OpenSSL / CRC API'lerini çağıran uygulama işlevleri ("kullanır" iddiası); 40 etiket gerçek adı olmayan PLT köklerinde.

### Kaçanların neden sınıfları (ad sızıntısız kolda kaçan 324 işlev)

| Neden | Sayı | Pay |
|---|---:|---:|
| Sabit yok: sarmalayıcı / akış / sonlandırma işlevi ya da yalnız yapı (aileyi ürün biliyor) | 267 | %82,4 |
| Katman aileyi (ya da alt türünü) bilmiyor, sabit yok | 27 | %8,3 |
| Katman aileyi (ya da alt türünü) bilmiyor, sabit gövdede var (SipHash 4, xxHash 11, CRC64 / CRC16 6, MT 4, SM3 1) | 26 | %8,0 |
| Gövde 5 000 karakterde kesik, ailenin sabitleri kesilen kısımda (SHA-1 dönüşümü, SM3 blok işlevi) | 2 | %0,6 |
| Sabit veride (tablo `.rodata`'da, gövde `UNK_/DAT_` ile başvuruyor), tarayıcı bakmıyor (SHA-256 dönüşümü; bir CRC tablosu alt tür bilinmiyor) | 2 | %0,6 |
| Katman işlevi ayıklamıyor (dönüş tipi deseni) | 0 | — |
| Ghidra işlevi yok (parçalanmış / birleşmiş) | 0 | — |

Yapısal alt döküm (aynı 324, sonradan): ailenin yapısal deseni var ama gövdede hiç kanıt türü yok 241; ailenin yapısal deseni yok 42; desen eşik altı (en az bir kanıt türü, eşik tutmuyor) 37; tür / eşleşme eşiği tutuyor, başka koşul (zorunlu tür ya da bağlam sözcüğü) tutmuyor 4.

**Sabit taşıyan işlevler (sonradan döküm, ön kayıtta yok):** gövdesinde ailenin ayırt edici sabiti olan ya da ailenin tablosuna başvuran 36 aile işlevi var; K1 bunların 5'ini (%14), ad sızıntısız kol 6'sını buluyor. Kaçan 31'in nedeni: ürünün bilmediği aile / alt tür (SipHash, xxHash, CRC64 / CRC16, MT, SM3) ve kesik gövde / veride tablo.

Önemli bağlam: Debian `cksum`'da SHA-1 / SHA-256 / SHA-512 / MD5 gövdeleri **libcrypto'da** (dinamik): ikilideki `sha*_process_block` adlı işlevler 0x1c baytlık sarmalayıcı. Aile işlevi paydasının büyük kısmı (zstd'nin 171 LZ / Huffman / FSE işlevi dahil) sabit taşımayan yardımcı işlevlerden oluşuyor; "kapsama %8" bu yüzden "ürün kriptoyu %8 tanıyor" anlamına gelmez, ama sabit taşıyan çekirdeklerde de kapsama %14.

### Kriptosuz kol (yanlış alarm; cat, sort, tree, htop, tmux)

| Katman | Etiket | Yanlış alarm |
|---|---:|---:|
| K1 sabit | 0 | 0 |
| K2 yapı | 0 | 0 |
| K3 API | 0 | 0 (çağıran da 0) |
| K4 mühendislik | 0 | 0 |
| K5 imza veritabanı | 7 | 1 (sort ana işlevi → `md5_hash`, dizgi başvurusu; 6 etiket gerçek adsız PLT kökünde) |
| K9 son ad | 0 | 0 |
| YARA | 0 kural | 0 |

### Ürün çıktısına ulaşma (görünürlük)

Doğru K1–K3 tespiti 8 işlevde. 6'sı son çıktıda işlevin içinde `/* ALGORITHM: … */` yorumu ve başlık belgesinde `@algorithm` etiketiyle görünüyor; **2'si hiçbir yerde görünmüyor** (son adda 0): yorum üreticisinin işlev başı deseni (`c_comment_generator._FUNC_SIG_RE`, c_algorithm_id ile aynı dönüş tipi listesi) `uint64_t` / `uint8_t` dönüş tipini tanımıyor; tip kurtarma Ghidra'nın `undefined8`'ini bu adlara çevirdikten sonra yorum adımı işlevi bulamıyor (biri cksum BLAKE2 başlatması, biri sqlite3'ün zlib sıkıştırma işlevi). Buna karşılık K1'in 11 yanlış alarmının 11'i çıktıda görünüyor.

### Öbür katmanlar

- **K6 YARA (dosya düzeyi):** zstd `Zlib_Library`, `LZ4_Library`, `Zstd_Library`; sqlite3 `Zlib_Library`; redis-cli ve redis-check-rdb `OpenSSL_Library`. redis-check-rdb'de 72 SHA-256 sabiti ikilide dururken `SHA256_Round_Constants` / `SHA256_Init_Constants` kuralları tutmadı (neden incelenmedi). Kriptosuz kolda 0. İşleve bağlanmıyor.
- **K7 capa:** 10 / 10 ikilide `desteklenmiyor` (ARM64).
- **K8 FindCrypt bayt kolu:** 10 ikilinin bütün imza eşleşmelerinde yöntem `symbol` 4 289, `string_ref` 161, `call_pattern` 84, `byte_pattern` **0** (envanterdeki ölü kol ölçümle doğrulandı).
- **K4 mühendislik:** 10 / 10 ikilide `engineering_algorithms.json` 0 kayıt (hiçbir kategori).

### Ön kayıttan sapma: ad sızıntısı

Ön kayıt "koşulan ikililer simgesiz; ad sızıntısı yok" dedi. Bu **yanlıştı:** ürünün Ghidra'dan aldığı ad gerçek adla aynı olan işlev sayısı redis-check-rdb 3 834 / 4 758, redis-cli 453 / 650, htop 373 / 617 (`.dynsym` dışa aktarımı); redis'in 65 aile işlevinin 65'i adıyla görünüyor. K1 ve K2-adsız ad okumadığı için ad sızıntısız kolun sayıları etkilenmez. K3, K5, K9 bu iki ikilide adlar görünürken de aile işlevi bulmadı (K9 0: ad zaten gerçek, yeniden adlandırma yok; kullanıcı aileyi ürün sayesinde değil dışa aktarılan ad sayesinde görüyor). Bulaşma: kendi derlediğimiz ikili yok; zstd'nin K9 adları imza veritabanından değil `string_context/oz_ad` kanalından (ikilideki dizgilerde işlevin kendi adı).

### E1–E5 (ön kayıt `6c8ab543`)

| Beklenti | Ön kayıt | Ölçülen | Hüküm |
|---|---|---|---|
| E1 birleşik kapsama < %30 (ana oturum) | < %30 | %8,2 (27 / 331) | tuttu |
| E1 K1 kapsama / isabet | 5–20 / ≥ 0,8 | 5 / 0,31 | kapsama sınırda tuttu; isabet **tutmadı** (11 satır içi başlatma) |
| E1 K2 | 5–25 / 0,2–0,6 | 2 / 1,00 | **tutmadı** (az etiket, hepsi doğru) |
| E1 K3 | 0–5, çoğu çağıran | 1, 29 çağıran | tuttu |
| E1 K4 | 0–2 | 0 | tuttu |
| E1 K5 | 0–40 | 11 | tuttu |
| E1 K9 | 0–60 | 9 | tuttu |
| E2 doğru K1–K3'te sabit / yapı payı ≥ %70 | ≥ %70 | 7 / 8 = %87,5 | tuttu |
| E3 kriptosuz K1 = 0, K2 ≤ 5, K3 = 0 | | 0 / 0 / 0 | tuttu (K5'te 1 yanlış alarm, E3 kapsamı dışında) |
| E4 görünürlük ≥ %50 | ≥ %50 | 6 / 8 = %75 | tuttu |
| E5 ad sızıntısız ≤ birleşiğin %50'si | ≤ %50 | 7 / 27 = %26 | tuttu |
| Kaçanların sırası | 1. bilmiyor 2. sabit yok 3. veride | 1. sabit yok (%82) 2. bilmiyor (%16) 3. kesik / veride (%1) | **tutmadı** (1 ile 2 yer değiştirdi) |
| A-42 sqlite3 | yeniden oynatma 7 / 7 | 7 / 7 | tuttu |
