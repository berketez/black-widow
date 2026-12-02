# KR1 — KR-1: kripto / algoritma tanımanın ilk gerçek ölçümü — var olan katmanlar neyi doğru, neyi yanlış buluyor (Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, ürün koşusu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-4, A-17, A-19, A-23, A-27, A-34, A-35, A-42; "kapsam küçültülmez": ölçülmemiş eski katman silinmez, onarılır; yeni özellik yok), `karadul/reconstruction/c_algorithm_id.py` (tamamı), `karadul/pipeline/steps/{algorithm_id,parallel_algo_eng}.py`, `karadul/analyzers/{capa_scanner,yara_scanner,signature_db}.py` (kripto ile ilgili kısımlar), `karadul/reconstruction/engineering/` (algoritma kalıpları), kökteki `crypto_algorithm_database.json`, `scripts/measurement/urun_kos.py`.

## Neden

Berke (2 Aralık): tersine mühendislik aracı kriptografiyi **tanımalı** ("bu işlev AES", "bu tablo SHA-256 sabitleri", "bu anahtar genişletme döngüsü"); kırmak değil. Bu, "adı hesaplamayla bul" yaklaşımına en uygun alan: sabitler ve yapı matematiksel olarak tanınır, tahmin edilmez.

Depoda parçalar var: `c_algorithm_id.py` (1 595 satır; boru hattı adımı `algorithm_id`), capa ve YARA tarayıcıları, imza veritabanı, kökte 141 kayıtlı `crypto_algorithm_database.json` (ana oturum ürün kodunda ona başvuru BULAMADI: doğrula). **Hiçbirinin isabeti ölçülmedi.** Bugünkü S8 ürün çıktısında (`ANA/s8_taban_82595172`) `reconstructed/algorithms.json` kayıt sayısı: sqlite3 7 (6'sı zlib, 1'i "Hash function rounds (SHA, MD5)"), zstd 2 (zlib), öbür altı ikilide 0. Bunun doğru mu eksik mi olduğunu bilmiyoruz (ör. `sort` rastgele sıralama için MD5 taşıyor olabilir).

Bu paket **ölçümdür**: ürün koduna dokunmaz, yeni tanıma kuralı yazmaz. Çıktısı, onarım paketlerinin neyi hangi sırayla ele alacağını söyleyen tablodur.

## Ana oturumun hükümleri

1. **Envanter (kod okuyarak; ölçümden önce):** kripto / algoritma tanıyan her katman: hangi dosya, hangi kanıt türüyle karar veriyor (**sabit** / tablo, **yapı** (döngü, tur sayısı, komut kalıbı), **API ya da simge adı**, **dizgi**, **bayt imzası**), çıktısı nereye yazılıyor, ürün çıktısının (`out/`) neresinde görünüyor, hangi bayrakla açılıp kapanıyor, hangisi ürün yolunda hiç çağrılmıyor (ölü). `crypto_algorithm_database.json` ve `new_engineering_algorithms.json` kullanılıyor mu.
2. **Ölçüm kümesi (gerçek adı bilinen, kaynağı ya da hata ayıklama simgesi elde olan ikililer; A-42: önce biri):**
   - **Kendi derlediğimiz** (A-23; ağ kapalı, korumalı derleme; `~/karadul_olcum/kimlik_v1/x_{redis,sqlite3,libzstd}/`): redis (SHA-1, SHA-256, CRC, SipHash, LZF …), sqlite3 kabuğu (SHA-3, SHA-1), zstd (xxHash, Huffman / FSE). Simgesiz kopya `/usr/bin/strip` ile (PATH'teki conda `strip` DEĞİL; hafızadaki bilinen tuzak) ve simge sızıntısı denetlenir; gerçek adlar DWARF'tan. **Derlenen hiçbir şey çalıştırılmaz** (A-49 istisnası yalnız GK-Z1 içindir).
   - **Debian ikilileri** (`~/karadul_olcum/n1_debian13/`: coreutils'in özet araçları ve `sort`, redis-tools, sqlite3, zstd, openssl; gerçek adlar `~/karadul_olcum/downloads/debian13/` altındaki `dbgsym`'den, varsa). Kilitli setlere ve sınama ikililerine dokunma (ORTAK_D1 §3).
   - **Kitaplık (yalnız analiz):** makinede duran bir `libcrypto` (`/opt/homebrew/opt/openssl@3/lib/` ya da `/opt/anaconda3/lib/` altında; varsa): ARMv8 kripto komutlarıyla (donanım AES / SHA) yazılmış gerçek gövdeler. Dışa aktarılan adlar gerçek ad kaynağıdır ama **üründe ad sızıntısıdır**: bu ikilide yalnız "ad kullanmayan katmanların" isabeti ölçülür (aşağıda hüküm 4). Kopyası koşu kökünde; özgün dosyaya dokunma.
   - Her ikili için: yol, sha256, gerçek ad kaynağı, kripto / algoritma işlevi sayısı (aile aile).
3. **Gerçek ad → aile eşlemesi ön kayıtta dondurulur:** aile listesi (AES, DES / 3DES, ChaCha, RC4, SHA-1, SHA-2 (256 / 512 ayrı), SHA-3 / Keccak, MD5, BLAKE2, SM3, Poly1305, GHASH / GCM, HMAC, büyük sayı / Montgomery (RSA / DH tabanı), eliptik eğri, CRC, SipHash, xxHash, Base64, zlib / deflate, LZ ailesi, Huffman / FSE …) ve her ailenin ad kalıpları. Eşleme ölçümden önce commit'lenir; sonradan değişmez (eksik çıkan kalıp ek kayıtla, ölçülmüş sayılar silinmeden).
4. **Ölçüm (her ikili, her katman ayrı; ürün `python -m karadul analyze` ile, Ghidra kuyruğundan):**
   - **İşlev düzeyi:** doğru aile / yanlış aile / kripto olmayan işleve kripto etiketi (yanlış alarm) / kaçan kripto işlevi → katman katman isabet ve kapsama. "Kripto var" demek yetmez: etiket **hangi işleve** düştü.
   - **Kanıt türüne göre döküm:** doğru tespitlerin kaçı sabit / yapı kanıtıyla, kaçı ad / dizgi / bayt imzasıyla. **Ad sızıntısız kol:** imza veritabanı ve ad kullanan kanallar kapalıyken (ya da yalnız sabit / yapı kanıtlı tespitler sayılarak) aynı tablo. Kendi derlediğimiz ikililer imza veritabanında var mı (bulaşma) denetlenir ve yazılır.
   - **Kaçanların sınıflaması (en değerli çıktı):** kaçan her aile için neden: sabit ikilide var ama tarayıcı bakmıyor / sabit yok, yalnız yapı var (donanım komutlu AES, ARX şifreler) / derleyici tabloyu dağıtmış / işlev parçalanmış / katman bu aileyi hiç bilmiyor.
   - **Ürün çıktısında görünürlük:** doğru tespit işlevin adına, yorumuna ya da raporuna ulaşıyor mu; ulaşmayan doğru tespit sayısı (tespit var, kullanıcı görmüyor).
5. **Yanlış alarmlar gerçek programlarda:** kriptosuz olduğu kaynaktan bilinen ikililerde (kendi derlediğimiz tree; Debian `cat`, `tree`, `htop`) her katmanın ürettiği kripto etiketi sayısı (0 beklenir; her biri yazılır).
6. **Sonuç tablosu ve öneri (karar ana oturumun):** aile × katman × (kapsama, isabet); "en çok kaçıran üç neden"; onarım paketleri için sıra önerisi (var olanı onarma; yeni katman önerme, yalnız eksik sabit / kalıp sınıflarını say). Ölü ya da kullanılmayan veri dosyası varsa: silme önerme, bağlanması için ne gerektiğini yaz.
7. **Sahte veri yok:** `dbgsym` ya da kaynak yoksa o ikili "gerçek ad yok" diye kümeden çıkar; tahminle etiketleme yok.
8. **Ghidra kuyruğu:** her ürün koşusu `~/karadul_olcum/ghidra_kuyruk.sh KR1 <etiket> <komut>`; aynı anda en çok bir koşun; sabit ürün ağacı `~/karadul_olcum/urun-82595172` (bugünkü main'in ürün kodu; ürün kodu değişmediği için kendi dalını koşmana gerek yok). Büyük ikili (`libcrypto`) 30 dakikayı aşacaksa önce süresini TAHMİN et ve yaz; aşarsa o ikiliyi "ölçülmedi" bırak.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `docs/arge/2026-11-23_dalga1/KR-1_on_kayit.md`)

Küme (yol, sha256, gerçek ad kaynağı), aile eşlemesi, katman listesi. E1 katman katman kapsama ve isabet beklentin (sayıyla; ana oturumun TAHMİNİ, ölçüm değil: işlev düzeyinde kapsama %30'un altında, yanlış alarm düşük). E2 doğru tespitlerde sabit / yapı kanıtının payı. E3 kriptosuz ikililerde yanlış alarm 0. E4 doğru tespitlerin ürün çıktısına ulaşma payı. E5 ad sızıntısız kolda kapsamanın düşüşü.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/measurement/kripto_tanima_olc.py`, `scripts/measurement/kripto_aile_esleme.json` (aile → ad kalıpları; yalnız genel algoritma adları, üçüncü taraf ad listesi değil), `tests/test_kr1_kripto_olcum.py` (eşleme ve sayım işlevleri; ikili gerektirmez), `docs/arge/2026-11-23_dalga1/KR-1.md` (ilerleme dosyası) ve `KR-1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/KR1/`. Depoya ikili, çıkarılmış ad listesi, gerçek ad dökümü girmez (yalnız sayı, aile adı, sha256).

## Dokunma

`karadul/` (hiçbir dosya), kökteki veri dosyaları, var olan testler ve betikler, `~/karadul_olcum/{kimlik_v1,n1_debian13,downloads}/` (salt okunur), `ANA/`.

## Sıra

1. Envanter (hüküm 1). 2. Küme + gerçek ad kaynakları + aile eşlemesi → ön kayıt commit'i. 3. Ölçüm betiği + testleri → commit. 4. A-42: tek ikili (kendi derlediğimiz redis'in bir aracı ya da sqlite3 kabuğu), uçtan uca. 5. Kümenin kalanı. 6. Yanlış alarm kolu. 7. Sonuç tablosu ve öneri. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: kümedeki kripto / algoritma işlevi sayısı ve katman katman doğru etiketlenen işlev (kapsama, isabet); ad sızıntısız kolda aynı sayı. Sonra: envanter (ölü / kullanılmayan parçalarla), küme tablosu, aile × katman tablosu, kaçanların neden sınıfları, yanlış alarmlar (tek tek), ürün çıktısına ulaşmayan doğru tespit sayısı, E1–E5, onarım sırası önerisi, ölçülemeyenler, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
