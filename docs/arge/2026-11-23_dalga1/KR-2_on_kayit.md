# KR-2 ön kaydı — kripto tanımanın onarımı, ilk dilim

Ölçümden ÖNCE commit'lenir; tutmayan beklenti silinmez, eşik sonradan değişmez. Gönderim: `gonderim/KR2.md`. Taban main `8134566a`. "Önce" sayıları KR-1'inkiler (ürün `urun-82595172`; KR-2 kökünde yeniden üretiliyor, S8'e dayanan yedi ikilide KR-1 ile birebir aynı çıktı: `ozet/olc_once/`). Ölçüm aracı KR-1'inki (`scripts/measurement/kripto_tanima_olc.py`); aile eşlemesi değişmez, yalnız yeni ürün etiketlerini aileye çeviren etiket kalıpları ek kayıtla eklenir.

## 1. İddia tablosu (kanıt → iddia)

Sabit katmanı (`c_algorithm_id._scan_constants`) her eşleşmeye bir iddia düzeyi yazar (yeni alan `claim`):

- **`core` — "X'in çekirdeği":** eşleşen sabitlerden en az biri bir **çekirdek grubundan** (tur sabiti, sıkıştırma / tur tablosu, S-kutusu / permütasyon dizisi, CRC polinomu ya da tablo başı, MT üreteç matrisi / karıştırma maskeleri).
- **`uses` — "X kullanır / başlatır":** eşleşen sabitlerin hepsi **başlangıç grubundan** (başlangıç değerleri / IV, anahtar kurulum sabiti, kenetleme maskesi, tohumlama çarpanı).
- Birden çok aday aile ortak etikette (aşağıda §2) iddia `core` ancak her adayın eşleşmesinde çekirdek grubu varsa; yoksa `uses`.

| Aile (ürün adı) | Grup | İddia |
|---|---|---|
| SHA-256 | `k_constants` | core |
| SHA-256 | `h_init` | uses |
| SHA-512 | `k_constants` | core |
| SHA-512 | `h_init` | uses |
| SHA-1 | `k_constants` | core |
| SHA-1 | `h_init` | uses |
| MD5 | `t_values` | core |
| MD5 | `init` | uses |
| MD4 (yeni, ortak sahip) | `k_constants` | core |
| MD4 | `init` | uses |
| RIPEMD-160 (yeni, ortak sahip) | `k_left`, `k_right` | core |
| RIPEMD-160 | `h_init` | uses |
| BLAKE2b (eski adı "BLAKE2") | `iv` | uses |
| BLAKE2s (yeni, ortak sahip) | `iv` | uses |
| Keccak/SHA-3 | `round_constants` | core |
| Whirlpool | `sbox` | core |
| SM3 (yeni) | `t_rotated` | core |
| SM3 | `iv` | uses |
| AES | `sbox`, `inv_sbox`, `rcon` | core |
| DES | `ip_table` | core |
| GOST | `sbox1` | core |
| CAST5 | `sbox1_start` | core |
| Camellia | `sigma1`, `sigma64` | core |
| Serpent/TEA/XTEA | `golden_ratio`, `decrypt_sum` | core |
| Twofish | `mds_poly`, `rs_poly` | core (zayıf; etiket veremez) |
| IDEA | `mul_mod` | core (zayıf; etiket veremez) |
| Blowfish | `p_array_start` | uses (P dizisinin ilk değerleri anahtar kurulumunda yüklenir) |
| ChaCha20/Salsa20 | `sigma`, `tau` | uses (durum başlatma sabiti) |
| Poly1305 | `clamp`, `donna_masks` | uses (anahtar kenetleme, `poly1305_init`) |
| CRC32 | `polynomial`, `table_start` | core |
| CRC16-CCITT | `polynomial` | core (zayıf; etiket veremez) |
| CRC-32C (yeni) | `polynomial`, `table_start` | core |
| CRC-64 (yeni; Jones ve ECMA-182) | `polynomial` | core |
| xxHash32 (yeni) | `primes` | core |
| xxHash64 (yeni) | `primes` | core |
| SipHash (yeni) | `init` | uses (`v0..v3` başlatma sabitleri; tur işlevi sabitsiz) |
| MT19937 (yeni) | `matrix_tempering` | core |
| MT19937 | `seed_multiplier` | uses |
| MT19937-64 (yeni) | `matrix_tempering` | core |
| MT19937-64 | `seed_multiplier` | uses |

Yorum metni iddiayı taşır (`c_comment_generator`): `ALGORITHM: SHA-256 core (…)`, `ALGORITHM: uses/initializes SHA-1 (initial values only) (…)`; ortak etiket `BLAKE2s or SHA-256 (shared constants …)`. Ürün etiketinin adı (`name`) çekirdek iddiasında aile adıdır (eskisi gibi); `uses` iddiasında adın sonuna ` (initialization)` eklenir. Ad kanalı (`SemanticParameterNamer` algoritma şablonu, `_normalize_algo_name`) yalnız tam aile adını tanır: **ad kanalına giden öneri yalnız `core` iddiasından çıkar** (`uses` adı şablona eşlenmez; ortak etiket zaten eşlenmiyordu). Yapı (K2) ve API (K3) katmanlarında iddia alanı boş kalır, yorum metinleri değişmez.

## 2. Yanlış aile: ortak sabit sahipleri ve ayırt edici kanıt

- Ortak sahip eklenir: BLAKE2s IV = SHA-256 H; RIPEMD-160 başlangıcı = SHA-1 H0–H4 (`0xC3D2E1F0` dahil); MD4 başlangıcı = MD5 başlangıcı = SHA-1 H0–H3; SHA-1 K0–K2 = RIPEMD-160 sol K1–K3 = MD4 K (ilk ikisi).
- Kural (var olanın genişlemesi): bir ailenin kendine özgü sabiti eşleşirse etiket o ailedir (ayırt edici ikinci kanıt: SHA-256 K, SHA-1 `0xCA62C1D6`, RIPEMD-160 `0xA953FD4E` / sağ K, MD5 T, SHA-512 K). Yoksa etiket ortak addır ("BLAKE2s/SHA-256"); **yeni: baskınlık** — eşleşen sabit kümesi başka bir adayınkinin öz alt kümesi olan aday düşer (SHA-1 başlangıcında beş sabitin dördünü açıklayan MD5 / MD4 adaylığı düşer: "RIPEMD-160/SHA-1"). Tek aile uydurulmaz.

## 3. Eklenen aileler ve sabitlerin kaynağı

Her kayıt, sabiti tanımından yeniden hesaplayan testle girer (`tests/test_kr2_kripto_onarim.py`):

| Aile | Sabitler | Kaynak / test |
|---|---|---|
| BLAKE2s IV | SHA-256 H | RFC 7693 §2.6; test: `isqrt(p << 64)` ilk 8 asal |
| RIPEMD-160 | H = SHA-1 H0–H4; sol K = ⌊2³⁰·√{2,3,5,7}⌋; sağ K' = ⌊2³⁰·∛{2,3,5,7}⌋ | Dobbertin–Bosselaers–Preneel 1996; test: tam sayı kök |
| MD4 | başlangıç = MD5; K = ⌊2³⁰·√2⌋, ⌊2³⁰·√3⌋ | RFC 1320 §3.4; test: tam sayı kök |
| SM3 | IV (8 sözcük); T₀ = `0x79CC4519`, T₁ = `0x7A879D8A`; `t_rotated` = T_j ⋘ (j mod 32), j = 0…63 | GB/T 32905-2016 §4.1–4.2; test: SM3 gerçeklemesi standart örneği ("abc" → `66c7f0f4…8f4ba8e0`) verir, döndürülmüş tablo T'den formülle |
| SipHash | "somepseudorandomlygeneratedbytes" 8'er baytlık büyük sonlu dört sözcük | Aumasson–Bernstein 2012 §2; test: ASCII'den |
| xxHash32 / xxHash64 | PRIME32_1…5, PRIME64_1…5 | xxHash belirtimi (`xxhash_spec.md`, "Prime constants"); formülle üretilemez: test asallığı (Miller–Rabin, deterministik tabanlar) ve yerel kaynakla (`kimlik_v1/x_libzstd/…/xxhash.h` satır 2841–2845, 3361–3365) birebirliği bu belgede kayıtlı |
| CRC-32C | polinom `0x1EDC6F41` / yansıtılmış `0x82F63B78`; tablo başı T[1..3] | RFC 3720 §B.4; test: tablo polinomdan |
| CRC-64 | Jones `0xAD93D23594C935A9` / yansıtılmış `0x95AC9329AC4BC9B5` (redis `crc64.c`); ECMA-182 `0x42F0E1EBA9EA3693` / yansıtılmış `0xC96C5795D7870F42` | ECMA-182 Ek B; test: yansıtma ve CRC-64/XZ ile CRC-64/Jones denetim değerleri ("123456789") |
| MT19937 | A `0x9908B0DF`, B `0x9D2C5680`, C `0xEFC60000`; f = 1812433253 | Matsumoto–Nishimura 1998; test: üreteç gerçeklemesi C++ [rand.predef]'in 10 000'inci çıktısını verir (4123659995) |
| MT19937-64 | A `0xB5026F5AA96619E9`, b `0x71D67FFFEDA60000`, c `0xFFF7EEE000000000`; f = 6364136223846793005 | Nishimura 2000; test: 10 000'inci çıktı 9981545732273789042 |

Eklenmeyenler: CRC-16 / XMODEM (polinom `0x1021` zayıf: tek başına kanıt olamaz), HalfSipHash, MurmurHash / FNV (kapsam dışı: brif listesinde yok), CRC-64/ISO (yansıtılmış `0xD800000000000000` seyrek bitli; yanlış alarm riski), SM4 / RC4 (yalnız sıralı tablo kuralı; brif listesinde yok).

Yeni ailelerde en az ayırt edici sabit sayısı: CRC-32C ve CRC-64 1 (CRC32 gibi: bit bit gerçeklemenin tek sabiti polinom), öbürleri 2.

## 4. Görünürlük ve gövde kesmesi

- Eşleme adresle: `c_algorithm_id` adresi önce dosyanın `// Address:` başlığından (imza ile başlık arasında yalnız yorum / boş / önişlemci satırı), sonra `ghidra_functions.json`'ın `functions` listesinden (tekil adlar), sonra `FUN_` adından alır. `c_comment_generator` algoritma dizinini adrese göre de kurar; işlevin kendi başlık adresi dizinde varsa adres eşlemesi, yoksa eskisi gibi (ad yalnız bu işleve aitse) ad eşlemesi.
- İşlev başlığı deseni: dönüş tipi herhangi bir tanımlayıcı (niteleyici ve `*` ile; anahtar sözcükler hariç); yorum üreticisinde ayrı satırdaki dönüş tipi ve birden çok satıra bölünmüş parametre listesi. Algoritma yorumu imzanın son satırından sonra yazılır (tek satırlık imzada eskisiyle aynı yer).
- Gövde kesmesi: `_extract_body` gövdenin tamamını döndürür; **sabit taraması tam gövdede**, yapı ve API taramaları eskisi gibi ilk 5 000 karakterde (davranışları değişmesin; sınır tek sabitte).

## 5. Beklentiler (TAHMİN; ölçüm değil)

- **Q1 görünürlük:** doğru K1–K3 tespitlerinin çıktıya (yorum / `@algorithm` / son ad) ulaşma payı %100 (Debian 6 / 8 → hepsi; kendi derleme 2 / 2 → hepsi; libcrypto 17 / 31 → hepsi, libcrypto "sonra" ürün koşusu yapılabilirse).
- **Q2 yanlış aile (K1, libcrypto):** 5 → 0.
- **Q3 `core` iddiasında yanlış alarm (Debian K1):** 11 → 0. `uses` iddiaları ayrı sütun: redis-check-rdb'de ≈ 11 (TAHMİN 9–13); doğruluk ölçütü: iddia edilen aile, işlevin kendi gerçek ailesinde ya da Ghidra çağrı grafiğindeki doğrudan çağırdıklarının gerçek ailelerinde var. Beklenti: ≥ %80 doğrulanır.
- **Q4 sabit katmanının kapsaması (K1 doğru, iki iddia birlikte; aile eşleşmesine göre):** Debian 5 → TAHMİN 15–28 (SipHash, xxHash, CRC-64, MT, SM3 ve kesik gövdeler; tavan KR-1'e göre 28); libcrypto 21 → TAHMİN 26–35 (5 yanlış aile doğruya döner, ChaCha kesik gövdeler, SM3 / SipHash); kendi derleme 2 → TAHMİN 5–9. İsabet (yalnız `core`): Debian ≥ 0,9; libcrypto ≥ 0,95.
- **Q5 kriptosuz beş ikilide yanlış alarm:** K1 0 (iki iddia birlikte); K2 / K3 değişmez (0).
- **Q6 süre:** gövde kesmesi kalkınca `identify()` süresi S8 toplamında TAHMİN +%0–25 (yük altında; bellek etkisi önemsiz, en büyük işlev gövdesi kadar).
- **Q7 S8 öntanım farkı:** `ALGORITHM:` yorumlarının metni sabit kökenli her etikette değişir (iddia); yeni aile etiketleri TAHMİN 0–15; başlık deseni genişlediği için eklenen belge blokları (`/** @brief … */`) S8 toplamında TAHMİN 500–3 000 (sqlite3'te tip kurtarma sonrası 1 144 işlevin 135'i desenden kaçıyor); ad kanalı önerisi: `uses` iddialı SHA-256 şablon eşleşmeleri kalkar (TAHMİN 0–5 parametre adı).
- **Q8 mutasyon:** ≥ 15 mutant (her iddia dalı, baskınlık, her yeni aile, adres eşlemesi, başlık deseni, gövde kesmesi), hepsi ölür; eski `mutation_specs_kripto.json` ve `mutation_specs_p06.json` yine hepsi ölür (bayatlayan `find` metni düzeltilir, adı yazılır).

## 6. Ölçüm planı

Önce: KR-1 aracı + ürün kodu `urun-82595172` (S8 yedi ikili + KR-2 kökünde yeniden üretilen cksum, redis-cli, redis-check-rdb, kendi derleme, libcrypto). Sonra: aynı kayıtlı ayrıştırılmış C üstünde KR-2 dalının kodu ve aracı (yeniden oynatma); görünürlük için KR-2 dalının sabit ürün ağacıyla gerçek ürün koşusu (sqlite3, redis-check-rdb, kendi derleme; zaman kalırsa libcrypto, 30 dk sınırı).

## Ek kayıt 1 ve 2 (11:00–11:04; Debian kümesinin "sonra" yeniden oynatması ölçüldükten SONRA — bağımsız değil)

Ön kayıttaki kuralla ölçülen "sonra" sayıları silinmez, ayrı tutulur (`ozet/olc_sonra_onkayit_kurali/`, `ozet_*_sonra_onkayit_kurali.json`): Debian K1 doğru 29, **`core` iddiasında 4 yanlış alarm** (hepsi zstd: `xxHash32` etiketi, zstd'nin kendi sözde rastgele üreteçleri `RDG_rand` / `LOREM_rand` / `DiB_rand` PRIME32_1 + PRIME32_2 çarpanını kullanıyor). Ölçüm kümesine bakılarak iki kural değişikliği yapıldı; sonuç tablolarında iki kural ayrı satırda yazılır:

1. **xxHash32 için en az 3 farklı asal** (`CONST_MIN_DISTINCT_OVERRIDES["xxHash32"] = 3`). PRIME32_1 + PRIME32_2 çifti tek başına xxHash değildir. Bedeli: yalnız bu iki asalı taşıyan iki gerçek xxHash32 işlevi (sıfırlama ve güncelleme) kaybedilir.
2. **MT karıştırma maskelerinin derlenmiş biçimi** (`tempering_shifted`, çekirdek): derleyici `(y << s) & M` işlemini `(y & (M >> s)) << s` yazar; redis `genrand64_int64`'ün Ghidra çıktısında `0x38eb3ffff6d3` (= b >> 17) ve `0x7ffbf77` (= c >> 37) görünüyor. Değerler tanımdan kaydırmayla üretilir (test).

## Ek kayıt 3 (11:35; libcrypto "sonra" ürün koşusunun görünürlüğü ölçüldükten SONRA — bağımsız değil)

KR-2 ürününün libcrypto koşusunda doğru tespitlerin 41 / 44'ü çıktıya ulaştı. Kalan üçü iki Ghidra imza biçimi: `uint8_t  [16]` (dizi dönüşü) ve adından sonra `(` alt satırda açılan parametre listesi. `FUNC_RETURN_TYPE_PATTERN` dizi sonekini, yorum üreticisinin çok satırlı imza deseni ad ile `(` arasında satır sonunu kabul eder (`375cd001`). K1 yeniden oynatma sayıları değişmedi.

## Ek kayıt 3b (11:55; ek kayıt 3'lü ürünün libcrypto koşusu ölçüldükten SONRA — bağımsız değil)

Ek kayıt 3'lü ürünle libcrypto'da görünürlük 43 / 44. Kalan ChaCha20 SVE çekirdeğinin parametre listesinde iç içe ayraç var (`uint8_t (*ctx) [16]`): eski `[^)]*` ilk `)`de durup imzanın sonunu yanlış satırda buluyordu. Parametre deseni tek tanım `FUNC_PARAMS_PATTERN` (bir düzey iç içe ayraç) (`9e2e43ce`).
