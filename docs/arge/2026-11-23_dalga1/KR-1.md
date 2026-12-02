# KR-1 — kripto / algoritma tanımanın ilk gerçek ölçümü (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KR1.md`. Taban main `c9dfdec1` (ff tamam, 09:24). `import karadul` → worktree.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KR1/`. Sert son 12:00.
- 09:24 `uptime`: yük 18,23 / 14,07 / 13,56 (14 çekirdek). 09:44: 3,78 / 6,08 / 8,75.

## Kalemler

| # | Kalem | Durum |
|---|---|---|
| 1 | Envanter | bitti (aşağıda) |
| 2 | Küme + aile eşlemesi + ön kayıt | `KR-1_on_kayit.md` |
| 3 | Ölçüm betiği + testler | sürüyor |
| 4 | A-42 tek ikili | bekliyor |
| 5 | Kümenin kalanı | üç ürün koşusu bitti (cksum 09:46, redis-cli 09:47, redis-check-rdb 09:55, 479 sn, yük ≈ 10); libcrypto koşusu 09:59 başladı: TAHMİN 20–35 dk (13 504 tanımlı işlev simgesi; redis-server 4 758 işlevde 8 dk), sert sınır 30 dk, aşarsa ölçülmedi |
| 6 | Yanlış alarm kolu | bekliyor |
| 7 | Sonuç tablosu + öneri | bekliyor |
| 8 | Tam takım | bekliyor |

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
