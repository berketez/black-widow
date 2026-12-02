# KR-1 ön kaydı — kripto / algoritma tanımanın ilk gerçek ölçümü

Ölçümden ÖNCE commit'lenir; tutmayan beklenti silinmez, eşik sonradan değişmez. Gönderim: `gonderim/KR1.md`. Envanter (hüküm 1) `KR-1.md`'de.

Ürün: sabit ürün ağacı `~/karadul_olcum/urun-82595172` (main `82595172`; `karadul/` main `c9dfdec1`'e göre ölçülen katmanlarda aynı: `82595172..c9dfdec1` arasında değişen ürün dosyaları yalnız `c_project_builder.py`, `gerikurma/{bildirim,oykun}.py`).

## 1. Küme

Gerçek ad kaynağı: Debian 13 `dbgsym` paketlerindeki `.debug` dosyalarının `.symtab` FUNC simgeleri (`build-id` ile eşlenir; `~/karadul_olcum/downloads/debian13/x_*-dbgsym_*`). Adres = simge değeri + Ghidra yükleme tabanı (`_DT_INIT` farkıyla bulunur; bulunamazsa 0x100000). Koşulan ikililer simgesiz Debian ikilileridir (ürün `FUN_…` görür); ad sızıntısı yok, sızıntı denetimi gerekmez (`/usr/bin/nm` ile değil, ELF'te `.symtab` yokluğuyla; ölçüm betiği gerçek adı yalnız `.debug`'dan okur).

| Anahtar | sha256 (koşulan ikili) | İşlev (.symtab) | Aile işlevi | Aileler (gerçek ada göre) | Ürün çıktısı |
|---|---|---:|---:|---|---|
| debian/coreutils/cksum | `9afa16517b9a1212f5c583e31f1b693688265ccb1f959e7ef39e256d8af99309` | 205 | 66 | BLAKE2 11, Base64 7, CRC 7, MD5 2, SHA-1 2, SHA-256 14, SHA-512 14, SM3 9, zlib/deflate 1 | yeni koşu (KR1/urun) |
| debian/sqlite3/sqlite3 | `9d3aa02b5acd6dbc7c34cf95d3904f6bb5e6669f1134c7d3c41e70df967a987d` | 431 | 9 | Base64 2, SHA-3/Keccak 6, zlib/deflate 1 | `ANA/s8_taban_82595172` (aynı ürün ağacı) |
| debian/zstd/zstd | `d1c353e40c4df2f11cf35c244980bf6e105764093da60ed0f0f2b388c1317c3e` | 1 111 | 193 | Huffman/FSE 68, LZ ailesi 101, xxHash 22, zlib/deflate 2 | `ANA/s8_taban_82595172` |
| debian/redis-tools/redis-cli | `9202a178d416da94340f6d0c82c11a7ca553f90d0c0960399725289eb26f595b` | 650 | 26 | CRC 18, PRNG 6, SipHash 2 | yeni koşu |
| debian/redis-tools/redis-check-rdb (redis-server ikilisi) | `65846e52d7bbebe852b033fd567680bb7640ad49fb6890c6f0ce3ae055d1012d` | 4 758 | 39 | Büyük sayı 1, CRC 18, Murmur 1, LZ 2, PRNG 6, SHA-1 5, SHA-256 4, SipHash 2, zlib 1 | yeni koşu |
| **Toplam (kripto / algoritma kolu)** | | 7 155 | **333** | | |
| debian/coreutils/cat | `0d5a5dd543ed8d31220320eb513e4680ab303e48cb22a5edbf27a5a91561a71e` | 110 | 0 | — | S8 |
| debian/coreutils/sort | `5cce41d5c496065cae95bae390c0798b53928156c8487258ffbe0d795886d381` | 248 | 0 | — | S8 |
| debian/tree/tree | `62810aca29543a765fa72b0d159e5bc61c21f3b6bedd79967d53a0db949f00c0` | 119 | 0 | — | S8 |
| debian/htop/htop | `9b61e8bec98fbab6b9d8bf8103573018f9ece4d476c21e312a9c81130e8cc767` | 617 | 0 | — | S8 |
| debian/tmux/tmux | `0ad19f45a67c8b35b98dd5a7171e939b93b2879990d4ec04393f8131965650a4` | 1 921 | 0 | — | S8 |

Kriptosuz kol (yanlış alarm): son beş satır (gerçek adlarında aile kalıbına giren işlev 0). `sort` rastgele sıralamada MD5'i libcrypto'dan (dinamik) alıyor olabilir: ikilide MD5 gövdesi gerçek adlarda yok.

Kümeden çıkarılanlar ve nedeni:
- `md5sum`, `sha256sum`, `b2sum`, `base64`: `cksum`'un alt kümesi (aynı gnulib gövdeleri); tekrar.
- `openssl` (CLI): kripto gövdeleri `libcrypto`'da (dinamik); gerçek adlarda aileye düşen 20 işlev komut ve hız ölçüm döngüleri (`*_main`, `*_loop`), gerçekleme değil. Gerçekleme kümesine girmez.
- Kendi derlediğimiz redis / sqlite3 / zstd (A-23): aynı sürümlerin Debian ikilileri kümede (redis 8.0.2, sqlite3 3.46.1, zstd 1.5.7); Mach-O / clang kolu bu pakette **ölçülmedi** (sert son; derleme + üç Ghidra koşusu TAHMİN 60–90 dk). Zaman kalırsa sqlite3 kabuğu eklenir ve ayrı satır olarak yazılır.
- `libcrypto` (yalnız analiz): **koşul**: üç yeni koşu ve ölçüm bittiğinde 11:00'den önceyse süre TAHMİNİ (4,7 MB, TAHMİN 20–45 dk yük altında) yazılır ve koşulur; aksi hâlde ölçülmedi.

## 2. Aile eşlemesi

Dosya: `scripts/measurement/kripto_aile_esleme.json` (bu commit'le donar). Gerçek ad küçük harfe çevrilir, `ad_kaliplari` ile `re.search`; bir işlev birden çok aileye girebilir. Ürün etiketi `etiket_kaliplari` ile aile kümesine çevrilir. Sınıflar:

- **doğru**: etiketin ailesi işlevin gerçek ailelerinden biri ve etiket kesin aile adı (ör. `SHA-256`).
- **doğru (genel)**: etiket genel sınıf (`Hash function rounds`, `LZ-family compression`, `Huffman coding` …) ve kümesi gerçek aileyi kapsıyor.
- **yanlış aile**: işlev aile işlevi, etiketin ailesi başka.
- **yanlış alarm**: işlevin gerçek adı hiçbir aileye girmiyor (K1, K2, K4, K5, K9).
- **çağıran** (yalnız K3): aile dışı işlev, aile API'sini çağırıyor ("kullanır" iddiası); yanlış alarm sayılmaz, ayrı yazılır.
- **gt yok**: işlevin gerçek adı yok (PLT kökü vb.); payda dışı.

Kapsama = aile işlevlerinden doğru / doğru (genel) etiket alanların payı (payda 333). İsabet = katmanın değerlendirilebilen etiketlerinde doğru + doğru (genel) payı (`gt yok` ve `çağıran` hariç).

Eşleme düzeltmeleri (ön kayıttan ÖNCE, gerçek adlar dökülerek; ürün etiketine bakmadan): `sha384` SHA-3'e düşüyordu (`sha_?3(?![0-9])`), redis olay döngüsü `ae…` adları AES'e (`aes` sonrası harf yasak), `zlibc_free` zlib'e, `dictStringHash` GHASH'e, redis `…BigNumber` yanıt işlevleri büyük sayıya, `base16` ayrıştırıcı Base-N'ye düşüyordu.

## 3. Katmanlar (envanter `KR-1.md` §Envanter)

| Kod | Katman | Kanıt türü | Ölçüm biçimi |
|---|---|---|---|
| K1 | `c_algorithm_id._scan_constants` | sabit / tablo | ürün C'si üstünde işlev işlev yeniden oynatma |
| K2 | `c_algorithm_id._scan_structural` | yapı; `pbkdf_loop` ve `elliptic_curve` çağrılan ad, `feistel_network` ve `block_cipher_mode` tanımlayıcı sözcük koşulu, `base64_encoding` dizgi | aynı; K2-adsız = ad kullanan dört desen hariç |
| K3 | `c_algorithm_id._scan_apis` | API / simge adı | aynı |
| K4 | `EngineeringAlgorithmAnalyzer` (kripto / sıkıştırma kategorileri) | IEEE-754 sabit + yapı | `engineering_algorithms.json` |
| K5 | `SignatureDB.match_all` | simge adı / dizgi / çağrı kalıbı | `signature_matches.json` (eşleşen ad ailelere çevrilir) |
| K6 | YARA (yerleşik 38 kural) | bayt / dizgi, dosya düzeyi | `pipeline_result.json` `yara_hits`; işlev düzeyi yok |
| K7 | capa | — | ARM64'te `desteklenmiyor` (ölçülemez) |
| K8 | FindCrypt bayt sabitleri (`_FINDCRYPT_CONSTANTS`) | bayt imzası | `match_all` `func_bytes=None` geçiriyor: ölü (koşuda 0 beklenir, sayılır) |
| K9 | son işlev adı (`out/naming_map.json`) | bütün ad kanalları | son ad ailelere çevrilir |

Ürün kaydıyla tutarlılık: yeniden oynatma `identify()`'ı da koşar; ürünün `reconstructed/algorithms.json`'ıyla (ad, işlev) çiftleri birebir aynı olmalı. Değilse o ikilinin K1–K3 sayıları "yeniden oynatma tutarsız" etiketlenir.

Ad sızıntısız kol: K1 + K2-adsız (yalnız sabit / yapı kanıtı). Kendi derlediğimiz ikili olmadığı için imza veritabanı bulaşma denetimi bu kümede: Debian ikililerinin adları veritabanında olabilir (K5 / K9'da görünür); K1 / K2 ad okumaz.

## 4. Beklentiler (TAHMİN; ölçüm değil)

- **E1 (kapsama, isabet; ana oturumun tahmini: işlev düzeyinde kapsama %30'un altında, yanlış alarm düşük).** Benim sayılarım: K1 kapsama 333'te 5–20 (%1,5–6), isabet ≥ 0,8; K2 kapsama 5–25, isabet 0,2–0,6; K3 kapsama 0–5 (aile işlevi aile API'si çağırırsa), etiketlerinin çoğu "çağıran"; K4 kapsama 0–2; K5 kapsama 0–40 (zstd adları veritabanında olabilir); K9 kapsama 0–60. Bütün katmanların birleşimi < %30 (tutma eşiği).
- **E2 (doğru tespitlerde sabit / yapı payı):** K1–K3 doğru tespitlerinin ≥ %70'i K1 ya da K2-adsız.
- **E3 (kriptosuz ikililerde yanlış alarm):** K1 = 0 (beş ikilinin toplamı); K2 toplam ≤ 5; K3 yanlış alarm tanımı gereği 0 (yalnız "çağıran").
- **E4 (görünürlük):** doğru K1–K3 tespitlerinin ≥ %50'si son çıktıda işlevin içinde `ALGORITHM:` yorumu ya da aileyi taşıyan son ad olarak görünür.
- **E5 (ad sızıntısız kolda düşüş):** K1 + K2-adsız kapsaması, bütün katmanların (K1–K5, K9) birleşik kapsamasının ≤ %50'si.
- **Kaçanların neden sıralaması (TAHMİN):** 1. katman aileyi bilmiyor (LZ / Huffman / FSE / xxHash / SipHash / SM3 / CRC64), 2. sabit yok (sarmalayıcı, akış işlevleri), 3. sabit veride (tablo `.rodata`'da; tarayıcı yalnız C metnine bakıyor).
- **A-42 küçük sınama (sqlite3, S8 çıktısı üstünde yeniden oynatma):** yeniden oynatma ürün kaydını birebir verir (7 kayıt); SHA-3 işlevlerinde K1 doğru ≥ 1 belirsiz (tur sabitlerinin satır içi mi dizide mi olduğu bilinmiyor). Tutarlılık tutmazsa büyük ölçüm koşulmaz.

## Ek kayıt 1 (09:55; büyük ölçümden önce, yalnız A-42 sqlite3 ölçülmüştü)

Aile eşlemesi `surum` 2: zlib kalıbı `(?<![a-z])(un)?compress2?$` → `^(un)?compress2?$`. Eski kalıp `blake2b_compress`, `lzf_compress` ve zstd'nin iki `…_compress` işlevini zlib ailesine de düşürüyordu (ölçüm aracının birim testi yakaladı; ürün etiketine bakılmadan). Etkisi: cksum zlib 1 → 0, redis-check-rdb zlib 1 → 0 (iki işlev başka ailede kalıyor, aile işlevi sayısı aynı), zstd aile işlevi 193 → 191 (iki işlev yalnız zlib'e düşüyordu). **Kripto / algoritma kolunun paydası 333 → 331.** sqlite3'ün A-42 sayıları değişmez (`zipfileDeflate` zlib'de kalır). Beklentiler ve eşikler aynen.
