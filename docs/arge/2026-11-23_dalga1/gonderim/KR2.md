# KR2 — KR-2: kripto tanımanın onarımı, ilk dilim — görünürlük, yanlış aile, iddia düzeyi, gövde kesmesi, eksik sabit aileleri (Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, ürün koşusu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-27, A-34, A-35, A-42; "kapsam küçültülmez": var olan katman onarılır; "ad kanalı susturulmaz, düzeltilir"), **`docs/arge/2026-11-23_dalga1/KR-1.md` ve `KR-1_on_kayit.md` (tamamı: envanter, aile × katman tablosu, kaçanların neden sınıfları, yanlış alarmlar, onarım sırası önerisi)**, `karadul/reconstruction/c_algorithm_id.py` (tamamı), `karadul/reconstruction/c_comment_generator.py` (`_FUNC_SIG_RE` ve algoritma yorumunun işleve bağlandığı yer), `karadul/pipeline/steps/algorithm_id.py`, `scripts/measurement/{kripto_tanima_olc.py,kripto_aile_esleme.json}`, `tests/test_c_algorithm_id_sabit.py`, `tests/test_step_algorithm_id.py`.

## Neden

Berke (2 Aralık): Karadul kriptografiyi tanımalı; sabitler ve yapı hesaplamayla tanınır. KR-1'in ölçümü: Debian kümesinde 331 kripto / algoritma işlevinin yalnız 27'si doğru etiketli (%8,2); ad ve imza kullanmayan kolda 7 (%2,1); makinedeki `libcrypto`'da 3 500 işlevden 21. Kaçanların %82'si sabit taşımıyor (yapıyla tanıma ister: bu paketin işi DEĞİL, ayrı ve zor dilim). Bu paket **ucuz ve kesin** onarımları yapar: var olan sabit katmanının (`c_algorithm_id.py`) bulduğunu doğru söylemesi, gösterebilmesi ve tablosundaki açık eksikler.

## Ana oturumun hükümleri

1. **Görünürlük.** Doğru tespit çıktıya ulaşmıyor (libcrypto'da 31 doğru tespitin 14'ü): algoritma yorumu işleve **adla** eşleniyor; tip kurtarma dönüş tipini `uint64_t` / `uint8_t` yapınca işlev başlığı deseni (`_FUNC_SIG_RE`, `_FUNC_RE`) işlevi bulamıyor. Eşlemeyi sağlamlaştır (tercih: adres; ürün her dosyaya adres başlığı yazıyor: doğrula) ve başlık desenini genişlet. Ölçüt: doğru tespitlerin çıktıya (yorum / `@algorithm` etiketi / rapor) ulaşma payı %100.
2. **Yanlış aile.** BLAKE2s → "SHA-256", RIPEMD-160 → "SHA-1", MD4 → "MD5/SHA-1" (ortak başlangıç sabitleri). Tabloya ortak sabit sahiplerini ekle ve **ayırt edici kanıt** iste: sabit kümesi birden çok aileye uyuyorsa etiket ya ayırt eden ikinci kanıtla (o aileye özgü tur sabitleri, tur sayısı, permütasyon tablosu) verilir ya da "SHA-256 **ya da** BLAKE2s (ortak başlangıç sabitleri)" diye belirsizliğiyle yazılır. Tek aileyi uydurmak yok.
3. **İddia düzeyi.** SHA başlatmasını satır içine almış kullanıcı işlevine "SHA-1" deniyor (redis'te 11 yanlış alarm, hepsi çıktıda yorum). İki ayrı iddia olsun: "**X'in çekirdeği**" (tur sabitleri / sıkıştırma gövdesi kanıtı) ve "**X kullanır / başlatır**" (yalnız başlangıç sabitleri). Hangi kanıtın hangi iddiayı verdiği tek tabloda; yorum metni iddiayı taşır. Ad kanalına giden öneri yalnız "çekirdek" iddiasından çıkar.
4. **Gövde kesmesi.** `_extract_body` gövdeyi 5 000 karakterde kesiyor; sabit taraması kesik gövdede kaçırıyor (KR-1: 10 işlev). Sınırı sabit taramasından kaldır ya da gövdenin tamamını tarayacak biçimde değiştir; büyük dosyada süre ve bellek etkisini ölç (S8 + redis-check-rdb).
5. **Eksik sabit aileleri (var olan tabloya kayıt; yeni katman değil):** SipHash, xxHash (32 / 64), CRC-64 ve CRC-32C, Mersenne Twister, SM3 (KR-1: tavan 37 işlev). **Sabit ezberden yazılmaz:** her yeni kayıt için test, sabiti tanımından yeniden hesaplar (CRC tablosu polinomdan, MT katsayıları tanımdan, SM3 / SipHash / xxHash sabitleri belgeli değerlerinden ve mümkünse üretici formülden) ve tablodaki değerle karşılaştırır. Formülle üretilemeyen sabit için kaynağı (standart belgesinin adı ve bölümü) yorumda yaz; emin olmadığın sabiti EKLEME, listele.
6. **Dokunulmayanlar (yalnız say, öner):** veri tablosunun `ghidra_data.json`'dan okunması ve ölü FindCrypt bayt kolunun bağlanması (KR-3), yapıyla tanıma (ayrı, zor dilim), API kanalının yorumu, kökteki iki kullanılmayan JSON, capa / YARA.
7. **Ölçüm (KR-1'in aracıyla, aynı küme, aynı aile eşlemesi; önce → sonra):** Debian kümesi (5 kripto + 5 kriptosuz ikili), kendi derlediğimiz redis kripto dylib'i, `libcrypto`. Sabit katmanı ürünün kayıtlı decompile çıktısı üstünde yeniden oynatılabiliyor (KR-1 böyle ölçtü: Ghidra gerekmez); görünürlük için en az üç ikilide (sqlite3, redis-check-rdb ve kendi derleme) gerçek ürün koşusu (Ghidra kuyruğu). KR-1'in silinen girdilerini (`KR1/ozet/` altındaki yeniden üretme betikleriyle) kendi kökünde yeniden üret; `KR1/` salt okunur. Çıktı: kapsama ve isabet katman katman; yanlış aile (5 → 0 beklenir); "kullanır" ↔ "çekirdek" ayrımından sonra yanlış alarm (11 → 0 beklenir; "kullanır" iddiaları ayrı sütunda ve doğruluğu ayrı ölçülür); **kriptosuz ikililerde yanlış alarm 0 kalmalı**; görünürlük; süre.
8. **Öntanımda değişen ürün davranışı** tam listelenir: değişen / eklenen / kalkan yorum ve etiket sayısı (S8'de önce → sonra), ad kanalına giden öneri değişimi, `algorithms.json` biçimi (alan eklenirse geriye uyum).
9. Hiçbir ikili çalıştırılmaz (yalnız durağan analiz; A-49 istisnası bu paket için geçerli değil).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `docs/arge/2026-11-23_dalga1/KR-2_on_kayit.md`)

İddia tablosu (kanıt → iddia), eklenecek ailelerin listesi ve her sabitin kaynağı. Q1 görünürlük %100. Q2 yanlış aile 5 → 0. Q3 "çekirdek" iddiasında yanlış alarm 11 → 0; "kullanır" iddialarının doğruluğu (beklentin). Q4 sabit katmanının kapsaması: Debian 5 → beklentin; libcrypto 21 → beklentin; kendi derleme 2 → beklentin. Q5 kriptosuz ikililerde yanlış alarm 0. Q6 gövde kesmesi kalkınca süre artışı (beklentin; S8 toplamı). Q7 S8'de değişen yorum / etiket sayısı (beklentin). Q8 mutant ≥ 15 (her iddia dalı, ayırt edici kanıt, her yeni aile, görünürlük eşlemesi), hepsi ölür; `c_algorithm_id.py` ve `c_comment_generator.py`'ye bakan eski mutasyon tanımları yine ölür.

## Yazabileceğin dosyalar

`karadul/reconstruction/c_algorithm_id.py`, `karadul/reconstruction/c_comment_generator.py` (yalnız işlev başlığı deseni ve algoritma yorumunun işleve bağlandığı yer), `karadul/pipeline/steps/algorithm_id.py` (yalnız yeni alanın taşınması gerekiyorsa), `tests/test_c_algorithm_id_sabit.py` ve `tests/test_step_algorithm_id.py` (bayatlayan / eklenen), yeni `tests/test_kr2_kripto_onarim.py`, `scripts/measurement/kripto_tanima_olc.py` ve `kripto_aile_esleme.json` (yalnız yeni sütun / iddia düzeyi; aile eşlemesi DEĞİŞMEZ: eksik kalıp ek kayıtla, ölçülmüş sayılar silinmeden), yeni `scripts/measurement/mutation_specs_kr2.json`, bayatlayan eski mutasyon tanımı (adını yaz), yeni `docs/arge/2026-11-23_dalga1/KR-2.md` (ilerleme dosyası) ve `KR-2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/KR2/`.

## Dokunma

`c_comment_generator.py`'nin geri kalanı (özellikle `if (...)` sonrası pencere mantığı: OP-1'in bulduğu ayrı kusur), `karadul/analyzers/` (capa, YARA, imza veritabanı), `karadul/reconstruction/engineering/`, `karadul/reconstruction/gerikurma/`, `karadul/deobfuscators/`, `karadul/ghidra/`, `karadul/config.py`, kökteki JSON dosyaları, `KR1/`, `ANA/`.

## Sıra

1. KR-1'in "önce" sayılarını kendi kökünde yeniden üret (sağlama). 2. Ön kayıt (iddia tablosu, sabit kaynakları) → commit. 3. Görünürlük + testleri → commit. 4. Yanlış aile ve iddia düzeyi + testleri → commit. 5. Gövde kesmesi + süre ölçümü → commit. 6. Eksik aileler (her biri sabiti yeniden hesaplayan testle) → commit'ler. 7. Ölçüm önce → sonra (yeniden oynatma + üç ürün koşusu). 8. S8'de öntanım davranışı farkı. 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: Debian kümesinde sabit katmanının doğru etiketlediği işlev ve isabeti önce → sonra; birleşik kapsama önce → sonra; libcrypto'da yanlış aile ve çıktıya ulaşmayan doğru tespit önce → sonra; kriptosuz ikililerde yanlış alarm. Sonra: iddia tablosu, eklenen aileler ve her sabitin kaynağı (eklenmeyenler ve nedeni), Q1–Q8, öntanımda değişen ürün davranışının tam listesi, süre etkisi, KR-3 ve yapı dilimi için notlar, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
