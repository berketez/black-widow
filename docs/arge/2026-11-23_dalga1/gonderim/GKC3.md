# GKC3 — GK-C3: önsözün "çelişki" kuralı — Ghidra imzasındaki `undefined…` konumları bilgisiz sayılır (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47, A-48), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §8.3 ve §9.2, `gerikurma/GK-C.md` (birim önsözü; çelişki kuralının gerekçesi), **`gerikurma/GK-AS2.md` (tamamı; özellikle "Ana bulgu: düşen dosyaların asıl nedeni `void` değil" ve `GKAS2/ozet/celiski_sinifi.txt`)**, `gerikurma/GK-AS1.md`, `gerikurma/GK-VT2.md`, `gerikurma/GK-E2.md` ve `GK-D4.md` (K2 / K1'in ürün yolu), `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,imza_isleme_olc,k2_aday_olc,k1_olc,cift_kumesi}.py`, `tests/test_gk_c_bildirim.py`.

## Neden

İmza işleme geçişi (GK-AS1 / GK-AS2; bayrak arkasında) S8'de derlenen dosyayı 1 705'ten 2 068'e çıkarıyor (EV2 kolu), ama bayrak açılınca **168 dosya düşüyor**. GK-AS2 nedenini saydı (ajanın sayısı): önsözün "çelişki" dediği 3 618 tanımın **3 370'i (%93)** tek sınıf: Ghidra'nın veritabanı imzasında tip `undefined…` (ör. `undefined8 *`), projedeki tanımda yeniden kurma onu somut tipe çevirmiş (ör. `uint64_t *`). `bildirim.py` iki imzayı birebir karşılaştırdığı için "iki kaynak farklı imza söylüyor" deyip bildirimi yazmıyor; çağıran "undeclared function" ile düşüyor. Bayrak kapalıyken bu görünmüyordu, çünkü Ghidra imzası bilgisiz sayılıp karşılaştırma hiç yapılmıyordu.

`undefinedN` bir tip iddiası değildir; "N bayt, türü bilinmiyor" demektir. Onunla somut bir tipin farkı çelişki değildir.

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** GK-AS2'nin sayımını yeniden üret (E ve EV2 köklerinde çelişkili tanım sayısı ve sınıfları; `celiski_sinifi.txt` ile karşılaştır). Çelişkiyi konum konum sınıfla: dönüş / parametre; Ghidra tarafı `undefined` ailesi mi (çıplak `undefined`, `undefinedN`, bunlara işaretçi, dizi), genişlik uyuyor mu, işaretçi derinliği uyuyor mu; **gerçek çelişki** (iki taraf da bilgili ve farklı; parametre SAYISI farkı) kaç.
2. **Kural (dar; ön kayıtta tam metni):** tanım ↔ Ghidra imzası karşılaştırmasında bir konum, Ghidra tarafında `undefined` ailesindense **bilgisizdir** ve çelişki üretmez; şu koşullarla:
   - **genişlik biliniyorsa uymalı:** `undefinedN` N bayt söyler; tanımın tipi kipin tip kümesinden boyu çıkarılabiliyorsa ve N'den farklıysa çelişki KALIR (boy bilgidir). Boy çıkarılamıyorsa: kararını ön kayda yaz (öneri: çelişki kalır, sayılır);
   - **işaretçi derinliği uymalı:** `undefined8 *` ↔ `uint64_t *` bilgisiz; `undefined8 *` ↔ `uint64_t` (işaretçi ↔ tamsayı) için kararını ön kayda yaz ve ayrı say (bu, GK-DÖ1'in tamsayı ↔ işaretçi sınıfına komşu);
   - **parametre sayısı farkı her zaman çelişkidir;** `void` dönüş ↔ değer dönüşü çelişkidir (GK-AS2'nin V1'i o sınıfı ayrıca ele alıyor);
   - çelişki kalkınca bildirimin kaynağı **tanımdır** (P18: bildirim tanımın başlığının kopyası); Ghidra imzasından tip alınmaz, uydurulmaz.
3. **Bayrak kapalı zeminde değişiklik olmamalı:** `ANA/s8_taban_82595172` üstünde K4 önce → sonra geçen dosya **1 807 → 1 807** ve önsözler bayt eşit beklenir (orada karşılaştırma yapılmıyordu). Tutmazsa nedenini bul ve yaz (DUR değil; ama fark açıklanmadan geçme).
4. **Ölçüm (A-42: önce `debian/coreutils/cat` ve `sort`, sonra 8 ikili; girdi kökleri salt okunur):** `GKAS2/s8_E` ve `GKAS2/s8_EV2` (imza işleme açık ürün çıktıları; ana oturum sakladı) üstünde `urun_onsoz_olc.py`'nin **K4** kolu (betiği DEĞİŞTİRME: GK-DÖ1'in elinde; kendi dalındaki `bildirim.py` ile koşmak "sonra", main'deki ile koşmak "önce"dir). Önce → sonra: geçen dosya; `celiski` nedeniyle yazılmayan çağrı çifti; bayrak kapalı tabanda geçip bu kolda düşen dosya (bugün E 155, EV2 168: asıl hedef bu sayı); yeni geçen; kalan çelişkilerin sınıfı.
5. **Davranış (asıl kabul):** "sonra" kolunda **yeni geçen** dosyalardaki işlevlerden tohumlu örneklem (en az 150 işlev ya da hepsi; mac/tmux ve Debian'dan orantılı) K1 (`bayt_eş`) ve K2 (P-code öykünmesi; bugünkü main'in motoru, GK-E3 kuralları açık) ile özgün ikiliye karşı. Karşılaştırma tabanı: "önce" kolunda zaten geçen dosyalardan aynı büyüklükte örneklem. Çıktı: K1 `geçti`; K2 `fark_var` / arayüz / `fark_yok` / `hükümsüz`, iki örneklem yan yana. Yeni geçenlerde `fark_var` payı tabandan anlamlı yüksekse en az 10 `fark_var` elle incelenir: suçlu kalkan çelişki mi (tanımın imzası yanlış, Ghidra'nınki doğruydu) yoksa dosyadaki başka bir kusur mu. **Kuralın suçlu olduğu çift varsa hangi konum sınıfından geçtiği yazılır ve kural o sınıfta daraltılır** (ek ön kayıtla; ilk sayılar silinmez).
6. **A-46 aynen** (yalnız P-code yorumlama; hiçbir hedef ikili çalıştırılmaz); K2 damga yazmaz (A-47). Aday derlemesi `cift_kumesi`'nin korumalı düzeniyle, çıktın kendi kökünde. Ghidra kuyruğu: `~/karadul_olcum/ghidra_kuyruk.sh GKC3 <etiket> <komut>`; aynı anda en çok bir koşun. Yeni ürün koşusu YOK (girdiler hazır).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-C3_on_kayit.md`)

Sınıflama tablosu ve kuralın tam metni. C1 bayrak kapalı tabanda 1 807 → 1 807, önsözler bayt eşit. C2 EV2'de geçen dosya 2 068 (K2 zinciri) / K4'teki "önce" sayısı (ölç) → "sonra" (beklentin; ana oturumun TAHMİNİ, ölçüm değil: + 120–250 dosya). C3 bayrak kapalıda geçip EV2'de düşen dosya 168 → beklentin. C4 çelişki nedeniyle yazılmayan çağrı çifti önce → sonra (beklentin). C5 yeni geçen işlevlerde K2 `fark_var` payı ≤ tabanınki + senin yazacağın pay. C6 kuralın suçlu olduğu `fark_var` 0 (beklentin). C7 belirlenimcilik. C8 mutant ≥ 10 (kuralın her dalı: genişlik, işaretçi derinliği, parametre sayısı, `void`, kaynak seçimi), hepsi ölür; GK-C / GK-KT / GK-VT2 mutantları yine ölür (bayatlayan düzeltilir).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/bildirim.py` (yalnız işlev bildiriminin çelişki kuralı ve sayaçları), `tests/test_gk_c_bildirim.py` (bayatlayan), yeni `tests/test_gk_c3_celiski.py`, `scripts/measurement/mutation_specs_gk_{c,kt,vt2}.json` (bayatlayan metin), yeni `scripts/measurement/mutation_specs_gk_c3.json`, yeni `scripts/arge/gerikurma/celiski_olc.py` (sınıflama, önce → sonra kıyası, davranış ölçümü), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-C3.md` (ilerleme dosyası) ve `GK-C3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/`.

## Dokunma

`bildirim.py`'nin veri bildirimi kısmı (GK-VT2), `karadul/reconstruction/gerikurma/` altındaki öbür dosyalar, `scripts/arge/gerikurma/{urun_onsoz_olc,donusum_olc,code_tipi_olc,imza_isleme_olc,k2_aday_olc,k2_kucuk_olc,zemin_olc}.py` (başka paketlerin elinde; içe aktar), `karadul/ghidra/`, `karadul/config.py`, `GKAS2/`, `ANA/`, `GKD/`.

## Sıra

1. Sayım ve sınıflama (E, EV2). 2. Ön kayıt → commit. 3. Kural + testleri → commit. 4. Bayrak kapalı taban (C1). 5. `cat`, `sort`, sonra 8 ikili: E ve EV2 (C2–C4). 6. Davranış (C5, C6). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: EV2'de K4 geçen dosya önce → sonra; bayrak kapalıda geçip düşen dosya önce → sonra; yeni geçen işlevlerde K1 `geçti` ve K2 dörtlüsü (yanında taban örneklemi). Sonra: çelişki sınıflama tablosu, kuralın son metni, kalan çelişkilerin sınıfı, C1–C8, kuralın suçlu olduğu çiftler (tek tek), E kolunun aynı sayıları, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
