# GK-V0 — küçük sınamanın ön kaydı (ölçümden ÖNCE; 2026-12-03 09:0x)

Bu belge `cat` sınaması koşulmadan yazıldı. Betik `scripts/arge/gerikurma/veri_tasima_yokla.py` (`c9f2dd29`): `envanter` kolu koşuldu, `uret` / `dogrula` / `baglama` kolları hiç koşulmadı. Tutmayan beklenti silinmez; eşik sonradan değişmez. Betikte ön kayıttan sonra yapılan her düzeltme ayrı commit'tir ve ilerleme dosyasına yazılır.

## 0. Ön kayıttan önce bilinenler (envanterden; `ozet/envanter.json`)

`debian/coreutils/cat` (ELF, PIE, aarch64; sha256 `0d5a5dd5…`):

| Olgu | Sayı |
|---|---|
| Koddaki adresli veri adı / ayrı adres | 65 / 64 |
| Adreslerin bölümü | `.data` 27, `.bss` 19, `.rodata` 17, `.data.rel.ro` 1 |
| Taşınacak bölüm (bayt) | `.rodata` 3 487, `.data.rel.ro` 408, `.data` 272, `.got` 664, `.bss` 416 (sıfır) |
| Yeniden yerleştirme yuvası (taşınan bölümlerde) | 116 (`.data.rel.ro` 19, `.data` 18, `.got` 79); ayrıca kurucu dizilerinde 2 |
| Yuva hedefleri | program içi veri 41, işlev başı 2, içe aktarılan simge 73 |
| Desteklenmeyen yeniden yerleştirme türü | 0 |

## 1. Sınanan temsil (tasarımın ilk taslağı)

**Karar adayı:** taşınan her bölüm TEK C nesnesidir. Nesne paketlenmiş bir yapıdır: bayt koşuları (`unsigned char b[N]`) ile işaretçi yuvaları (`const void *p`) özgün sırayla dizilir. Yuvanın ilk değeri simge ifadesidir: `(const char *)&<bölüm nesnesi> + ofset`, `(const void *)<işlev>`, ya da içe aktarılan simgenin etiketi. Koddaki adresli adlar (`DAT_x`, `_DAT_x`, `PTR_…_x`) bu nesnenin içine birleştirici takma adıyla bağlanır: `.set DAT_x, <bölüm nesnesi> + ofset`. Sıfır bölüm (`.bss`) aynı boyda sıfır dizidir. `.got` yuvaları da işaretçi nesnesi olarak taşınır (kod onlara adla başvurabiliyor).

**Neden bu aday:** envanterde koddaki adreslerin %67'sinin (1 651 / 2 455) dökümdeki tipi `tanimsiz`; boyu yazılı olanda da boy nesnenin değil ilk öğenin boyu (GK-VT1 notu 2). Nesne sınırı bilinmeden ad başına ayrı dizi yazmak, komşuya taşan `DAT_x + ofset` erişimini bozar. Bölüm nesnesi sınır bilgisi istemez.

**Çürütme ölçütü:** B1, B2 ya da B4 %100 değilse temsil bu hâliyle çürümüştür; tasarım değişir ve yazılır. B3 %95'in altındaysa işaretçi çevirme kuralı değişir.

## 2. Beklentiler (`cat`)

Derleme: `clang -c --target=aarch64-unknown-linux-gnu -ffreestanding -O0 -w kv.c` (çalıştırma yok). Karşılaştırma: derlenen nesne (`lief` ile okunur) ↔ özgün ikili.

| | Ölçüt | Beklenti |
|---|---|---|
| B0 | Veri birimi derlenir | çıkış 0. İlk denemede derlenme olasılığı TAHMİN %70 (riskler: yapı içinde işlev adresi ilk değeri, `weak` + `__asm__` etiketi, `.set` ile genel simgeye ofsetli takma ad) |
| B1 | Yuva dışı bayt eşitliği: özgün bölüm baytı ↔ nesnedeki bayt | 3 903 / 3 903 (= 3 487 + 408 + 272 + 664 − 8 × 116) |
| B2 | Bölüm nesnesi: 5 nesne tanımlı; boyları özgün boyla eşit; `.bss` nesnesi sıfır dolu (NOBITS) bölümde; her nesnenin adresi özgün hizalamaya uyuyor | 5 / 5, 5 / 5, evet, 5 / 5 |
| B3 | İşaretçi sözcüğü: nesnedeki yeniden yerleştirme kaydının hedefi (simge + ek, özgün adrese geri çevrilerek) ↔ özgün yuvanın hedefi | 116 / 116; taşınmayan hedefli yuva 0. En az 110 / 116 (altı sapmaya kadar "kural eksik" sayılır, sınıfı yazılır) |
| B4 | Takma ad: koddaki 65 adın 65'i nesnede tanımlı ve (ad − bölüm nesnesi) ofseti özgün (adres − bölüm başı) ile eşit | 65 / 65 |
| B5 | Belirlenimcilik: `uret` iki kez → `kv.c` sha256 eşit | eşit |
| B6 | Bağlama (b): `cat`'in derlenen birimlerinde (K4 kolu, `baglama_yokla.py olc --yalniz debian/coreutils/cat`) çözülmeyen adresli veri adı, veri nesnesi eklenmeden → eklenince | önce TAHMİN 18–25 (GK-H0 eski tabanda 21 ölçtü); sonra 0 |
| B7 | Veri nesnesinin getirdiği yeni tanımsız simge (birimlerin ne tanımladığı ne başvurduğu ad) | TAHMİN 40–75: çoğu içe aktarılan simge (`.got` yuvaları 73 kayıt), 0–2'si derlenmeyen birimde kalan işlev |

## 3. Yan sınama (zorunlu değil; süre kalırsa): `mac/tmux` (Mach-O)

Aynı betikle `uret` + derleme (`--target=arm64-apple-macos`). Mach-O'da ölçüt dardır: yalnız takma ad ofsetleri (`/usr/bin/nm`); bayt ve yuva karşılaştırması bu pakette YOK.

| | Ölçüt | Beklenti |
|---|---|---|
| M1 | Derlenir | TAHMİN %50 (risk: sıfır dolu bölüme `.set` ile takma ad; `.alt_entry`) |
| M2 | Takma ad ofseti eşit | derlenirse hepsi eşit |

Tutmazsa Mach-O için takma ad düzeneği tasarımda "açık soru, şu dilimde" diye yazılır; ELF hükmü bundan etkilenmez.

## 4. Bu sınamanın ÖLÇMEDİĞİ (dürüstlük)

- Bağlı programın çalışması: ELF bağlayıcısı makinede yok; hedef ikili ve ondan üretilen program çalıştırılmaz.
- Kodun veriyi doğru okuması (K2'nin adayın kendi verisiyle koşması): tasarımda doğrulayıcı (c), bu pakette yok.
- Dizgi sabitlerinin kod tarafındaki kopyaları, yerleşim sadakati, iş parçacığı yerel verisi, kurucu dizileri: tasarımda karar olarak yazılır, burada ölçülmez.

## 5. Ek ön kayıt — S8'in tamamı (2026-12-03 09:1x; `cat` ve `mac/tmux` ölçüldükten SONRA, öbür altı ikili ölçülmeden ÖNCE)

`cat` sınaması tuttu (B1–B5; sonuçlar ilerleme dosyasında), bu yüzden A-42 gereği aynı ölçüm S8'in tamamında koşulur. Bu bölüm yazılırken bilinen: `cat` (ELF) ve `mac/tmux` (Mach-O) sonuçları; öbür altı ikilide (`sort`, `tree`, `sqlite3`, `htop`, `tmux`, `zstd`) `uret` / `dogrula` hiç koşulmadı. Temsilde ön kayıttan sonra iki değişiklik var (ilerleme dosyasında gerekçeli): sıfır bölüm nesnesi açık ilk değerle; yuva bölümü yalnız başvuruluyorsa taşınır (`--yuva basvurulan`).

| | Ölçüt (8 ikili, `--yuva basvurulan`) | Beklenti |
|---|---|---|
| E1 | Veri birimi derlenir | 8 / 8 |
| E2 | Yuva dışı bayt eşitliği | her ikilide %100 |
| E3 | İşaretçi sözcüğü eşitliği (taşınan yuvalarda) | her ikilide %100; taşınmayan hedefli yuva S8 toplamı TAHMİN 0–20 (envanterde hedefi kod içi / bölüm dışı olan yuva görülmedi; risk: işlev adı C belirteci değilse hedef "işlev" sayılmaz) |
| E4 | Takma ad ofseti eşit | taşınan bölümdeki adların %100'ü; taşınan bölüm dışında kalan ad S8 toplamı 3 (envanter: kod 2, bölüm dışı 1) |
| E5 | Bağlama (b): derlenen birimlerde çözülmeyen adresli veri adı, S8 toplamı (ikili başına ayrı ad) | önce TAHMİN 180–260 (GK-H0 eski tabanda 183); sonra ≤ 3 |
| E6 | Veri nesnelerinin getirdiği yeni tanımsız simge, S8 toplamı | TAHMİN 1 000–2 200 (çoğu henüz derlenmeyen işlevin adresi; S8'de işlev başını gösteren yuva 1 705) |
