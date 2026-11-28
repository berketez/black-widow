# GK-D — etiketli çift kümesi ve K1 karşılaştırıcısı (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKD.md`; tasarım `GERI_KURMA_TASARIM.md` §3.1–§3.5, §1.5, §4 D6, §8.4; çekinceler `KARARLAR.md` A-43 (Ç-1, Ç-3); bugünün koşulları `ORTAK_D1.md` §9. Sert son 2026-11-28 22:00.

## Künye

- Dal: `worktree-agent-ac14c086360dd8a20`; ilk iş `git merge --ff-only main` → `e1f8d2c4`.
- `import karadul` → worktree (`…/agent-ac14c086360dd8a20/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/` (`kucuk/` küçük sınama, `tam/` tam küme, `aday/` A kümesi, `ozet/` özetler, `deneme/` ve `duman*/` betiklerin kendi sınaması).
- Araçlar: `/usr/bin/clang` (Apple clang 21.0.0), `/opt/homebrew/bin/gcc-16` (yalnız P(b)), `/usr/bin/objdump`, `/usr/bin/nm`, `/usr/bin/dwarfdump`. Derlemeler `sandbox-exec` altında (ağ kapalı; yazma yalnız koşu köküne). Hiçbir derleme çıktısı ve hiçbir hedef ikili çalıştırılmadı; programların derleme düzenekleri (configure / make) koşturulmadı.
- Başlangıç 18:48; ana ağaca yazılmadı; Ghidra koşusu yok; model CLI'ı ve alt ajan yok.

## Kalem 1 — karşılaştırıcı ve betikler (18:55 – 19:07)

- `karadul/reconstruction/gerikurma/karsilastir_komut.py` (yeni; ürüne bağlı değil): Mach-O 64 / ELF64 AArch64 nesne dosyası ve bağlı ikili okuyucusu (`Nesne`; yalnız `struct`, dış bağımlılık yok), işlev görüntüsü (baytlar + başvuru kayıtları + hedef tanımları + objdump metni), `bayt_es`, `komut_es`, nesne ↔ bağlı ikili için `bayt_es_bagli`, `komut_es_bagli`, `BagliCozucu`. Profil kümesi ve tanımsız davranış bayrakları tek yerde: `DERLEME_PROFILLERI`, `TANIMSIZ_DAVRANIS_BAYRAKLARI`.
- `scripts/arge/gerikurma/mutasyon_c.py`: yedi işleç (aşağıda). `cift_kumesi.py`: programı koşu köküne kopyalar, derler, P / N1 / N2 kümelerini kurar, `kume.json`'u dondurur. `k1_olc.py`: `cift` (etiketli küme) ve `aday` (A kümesi) ölçümü.
- Betiklerin çalıştığı, küme dışı iki yapay C dosyasıyla görüldü (`GKD/duman_kaynak/`, 10 işlev, tohum 1).

### Hedef eşleme (hüküm 1)

Bir başvurunun (yeniden yerleştirme kaydının) hedefi üç sınıftan biridir; iki nesne dosyası arasında şöyle eşlenir:

| Sınıf | Ne | "Eş" ölçütü |
|---|---|---|
| adlı genel | dış bağlantılı ad (tanımsız, ortak ya da tanımlı): çağrı hedefi, genel değişken | ad + ek (ofset) aynı |
| yerel | birim içi adlı simge (`static` işlev / değişken, işlev içi `static`) | ad + ek aynı; veri ise **içeriği** de aynı (sıradaki simgeye kadar; içindeki işaretçi başvuruları özyinelemeli, derinlik 4) |
| özel | derleyicinin özel etiketi (sabit havuzu `lCPI…`, dizgi `l_.str…`, arama çizelgesi) | ad önemsiz; bölüm türü + **içerik** aynı (dizgi: sıfıra kadar; 4 / 8 / 16 baytlık sabit: öğe; öbürü: sıradaki simgeye kadar) |
| metin içi özel etiket | atlama çizelgesi, işlev içi etiket | (kapsayan işlevin adı, işlev başına göre ofset) aynı |

Eşlenemeyen hedef (kapsayan işlevi bulunamayan etiket, içeriği çıkarılamayan ya da derinlik sınırını aşan veri, bölüm numaralı kod başvurusu) ve desteklenmeyen başvuru türü `hükümsüz` verir. Kesin bir fark (bayt, yerleşim, hedef) varsa hüküm `geçmedi`dir: `hükümsüz` yalnız "fark bulunamadı ama eşlik de gösterilemedi" demektir.

Nesne ↔ bağlı ikili (A kümesi): aday nesne dosyasının başvuru alanları iki tarafta da maskelenir; özgün ikilinin o konumdaki komutundan hedef **adresi** hesaplanır (`bl`: dal hedefi; `adrp` + `add` / `ldr`: sayfa + sayfa içi) ve adayın hedefiyle eşlenir: adres taşıyan ad (`FUN_…`, `DAT_…`, `PTR_…_<adres>`) → adres; programın adlı işlevi → çıktının kendi `// Address` başlığı; içe aktarılan ad → özgün ikilinin saplama / GOT yuvasının bağlı olduğu ad (Mach-O dolaylı simge çizelgesi; ELF'te PLT girdisi çözülerek `JUMP_SLOT` / `GLOB_DAT` kaydı); sabit havuzu / dizgi → özgün ikilide o adresteki baytlar (yalnız yazılamayan bölümde). Kalan her durum `hükümsüz`.

### `komut_eş`'in kuralları (hüküm 2, Ç-1) — tam liste

`komut_eş` = `bayt_eş` + aşağıdaki iki kural. Başka hiçbir fark eşit sayılmaz.

| Kod | Kural | Sınır |
|---|---|---|
| K0 | Başvuru alanı maskesi + hedef eşleme (`bayt_eş`'in kendisi) | maske yalnız başvurunun yazdığı bitler: dal 26 bit; sayfa `immlo` + `immhi`; sayfa içi `imm12` |
| K4 | Geçici tamsayı yazmaçları **x9–x15** (ve `w` biçimleri) işlev boyunca **tutarlı bire bir** eşlemeyle yeniden adlandırılabilir | aşağıdaki üç koşul |
| K5 | Geçici vektör / kayan yazmaçlar **v16–v31** (`b/h/s/d/q` biçimleri dahil) aynı koşulla | aynı |

K4 / K5'in ortak koşulları:

1. **Gözlenebilir yazmaçlar yeniden adlandırılamaz:** x0–x7 (argüman / dönüş), x8 (dolaylı sonuç), x16–x18 (bağlayıcı ve platform), x19–x28 (çağrıda korunan), x29, x30, `sp`; v0–v7 (argüman / dönüş), v8–v15 (çağrıda korunan). Bunlarda en küçük fark `geçmedi`.
2. **Çağrı içeren işlevde kural uygulanmaz** (`bl`, `blr`, `br`, kimlik doğrulamalı biçimleri, `svc`, kuyruk çağrısı başvurusu). Gerekçe: çağrının ötesinde yaşayan bir geçici yazmacın değeri çağrılanın bozma kümesine bağlıdır; derleyiciler arası çözümleme (ör. GCC `-fipa-ra`) açıkken x9 yerine x10 kullanmak aynı davranış değildir. Bu, Ç-1'in istediğinden dar bir kuraldır (bilerek).
3. **Kodlama çapraz denetimi:** metin (objdump) eşlemesi kodlamayla doğrulanır: iki komut sözcüğü yalnız 5 bitlik yazmaç alanlarında (`[4:0]`, `[9:5]`, `[14:10]`, `[20:16]`) ve yalnız o komuttaki eşleme çiftleriyle ayrışabilir; yeniden adlandırılan yazmaç taşımayan komut bayt eşit olmak zorundadır; çözülemeyen sözcük (veri, atlama çizelgesi) bayt eşit olmak zorundadır.

Bilinen sınır (kural dışı bırakılmadı, yazılı uyarı): K4 / K5 işlevin bozduğu geçici yazmaç **kümesini** değiştirebilir. Özgün ikili, çağıranın çağrılanın gerçek bozma kümesine güvendiği bir derleyici ayarıyla derlendiyse (GCC `-fipa-ra`), `komut_eş` alan işlev özgün ikilide **yerinde** değiştirilemez; programın tamamı yeniden derlendiğinde sorun yoktur. `bayt_eş`'te bu sınır yoktur.

**"Eşdeğer komut seçimi" kuralı yok.** İki taraf aynı çözücüyle çözülür ve karşılaştırma kodlama üstündedir: aynı baytların iki yazımı (takma ad) zaten aynı metni verir; baytı farklı olan çift, anlamca eşdeğer olsa da eşit sayılmaz (K3'ün işi). Bağlayıcının yaptığı dönüşümler de (ör. `adrp` + `add` → `adr` + `nop`) eşit sayılmaz.

### B-5'teki akraba çalışmayla (Echo, arXiv 2609.18706; `KAYNAK_TARAMASI.md`'deki özetine göre) yan yana

| Konu | Akraba çalışma (özetteki kadarıyla) | Bu paket | Farkın gerekçesi |
|---|---|---|---|
| Çağrı hedefi | soyut simge | hedef **kimliği** karşılaştırılır (ad; bağlı ikilide adres ya da içe aktarım yuvası) | "farklı işlevi çağıran aynı kod" eşit sayılmasın (N2'de ve çağrı hedefi mutantında ölçüldü); hüküm 1 |
| Sabit bölge başvurusu | değeri korunarak soyutlanır | adres / etiket soyutlanır, **içerik** bayt bayt karşılaştırılır | aynı ilke; içerik karşılaştırması kod baytı aynı kalıp yalnız sabiti değişen mutantı yakalar |
| Komut kodu, anlık sabit, akış ilişkisi | karşılaştırmada kalır | kalır (kodlama düzeyinde; dal ofsetleri PC'ye göreli olduğundan bayt eşitliği akış eşitliğidir) | aynı |
| Veri başvurusu | karşılaştırmada kalır | kalır: adlı veri ad + ek ile, birim içi veri ayrıca içerikle | aynı |
| Yazmaç adı | özette yok (x86; bilinmiyor) | K4 / K5 (yalnız geçici yazmaç, yalnız çağrısız işlev, bire bir) | Ç-1; ölçülen katkısı aşağıda |
| Derleyici yapılandırması | GCC 3–16, Clang 7–21, 29 bayrak yapılandırması aranır | tek clang sürümü, 5 düzey (K-4) | hüküm 7; kapsam farkı A kümesinde ölçülüyor |

Akraba çalışmanın tam metni okunmadı (paket ağa çıkmıyor); karşılaştırma `KAYNAK_TARAMASI.md` B-5'teki özete dayanır.

### Mutasyon işleçleri (tasarım §3.4)

| İşleç | Ne yapar |
|---|---|
| `karsilastirma` | `==` ↔ `!=`, `<` ↔ `>`, `<=` ↔ `>=` |
| `sinir` | `<` ↔ `<=`, `>` ↔ `>=` |
| `sabit` | tamsayı sabiti ±1 (onluk / onaltılık) |
| `arguman_sirasi` | çağrının ilk iki yalın argümanı yer değiştirir |
| `isaret_genislik` | tip adında işaret / genişlik (`unsigned int` → `int`, `size_t` → `int`, `int` → `unsigned`, `long` → `int`, `uintN_t` → `intN_t` …) |
| `atama_silme` | bir atama / artırma deyimi `;` ile değiştirilir |
| `kosul_degil` | `if (…)` / `while (…)` koşulu değillenir |

Mutasyon yalnız, `-O0 -g` derlemesinde o işlevde kod üreten ve başka hiçbir işleve düşmeyen kaynak satırlarına uygulanır; dizgi / karakter sabiti ve açıklama içine, önişlemci ve devam satırlarına dokunulmaz. Her mutant tek satırda tek değişikliktir.

### Mutant ayıklaması (Ç-3) ve bağımsızlığı

Mutant atılır: derlenmezse; işlevin simgesi bir düzeyde yoksa; **beş düzeyin herhangi birinde** işlevin kodu bozulmamış hâliyle aynıysa. "Aynı" hükmünü karşılaştırıcı vermez: `cift_kumesi.parmak_izi` ayrı bir yoldan (`nm` + `objdump -d -r` + `objdump -s` metni; işlev başına göre sözcükler, başvuru kayıtları, birim içi hedeflerin içerik özeti) verir. Böylece N1'deki "kabul 0" beklentisi karşılaştırıcının kendi hatasını (yanlış maske, yanlış sınır, yanlış hedef eşleme) görebilir; aynı kodla hem ayıklayıp hem ölçmek beklentiyi yapım gereği doğru kılardı.

## Kalem 2 — küçük sınama (A-42; 19:07 – 19:11)

Ön kayıt `GK-D_on_kayit_kucuk.md` (commit `cadfde56`; tur 2 `30b97f3b`). Küme: `GKD/kucuk/tree/kume.json` (sha256 `de820eec…dc46c`): tree 2.2.1, 12 / 12 dosya derlendi, işlev evreni 111, tohumla 100 işlev, N1 90 mutant, N2 57 çift.

| | Tur 1 (19:08) | Tur 2 (19:10) |
|---|---|---|
| **S1** P(c) `bayt_eş` | **499 / 500, 1 `hükümsüz` → TUTMADI** | **500 / 500 → tuttu** |
| **S2** N1 kabul (`bayt_eş` / K4 / K5 / K4 + K5) | 0 / 90 her birinde → tuttu | 0 / 90 her birinde → tuttu |
| **S3** `komut_eş` yanlış ret | P(a) 692 / 1 000 (%69,2); P(b) 2 464 / 2 500 (%98,6); P(b) aynı düzey 492 / 500 | aynı |
| **S4** süre | 30,9 sn kurulum + 39,8 sn ölçüm → tuttu | ölçüm 5,0 sn (hedef önbelleğiyle) |
| N2 kabul (rapor) | 0 / 57 | 0 / 57 |

- **Tur 1'de nedenin ayrılması:** sınıf karşılaştırıcı. Tek çift (`tree.c` `_main`, `-O0`): iki derlemenin baytları aynı; `switch`'in atlama çizelgesi metin bölümünde özel etiket (`lJTI7_0`) ve karşılaştırıcı metin içi özel etiketi eşleyemiyordu. Düzeltme (`08e1d49f`): (kapsayan işlev, ofset) olarak eşlenir. Mutasyon ayıklaması ve derleme belirlenimsizliği kaynaklı fark görülmedi (`geçmedi` 0).
- İşleç başına (küçük sınama; denenen / derlenmedi / bayt eş diye atılan / kalan): `karsilastirma` 19 / 0 / 0 / 19; `sinir` 7 / 0 / 1 / 6; `sabit` 16 / 0 / 0 / 16; `arguman_sirasi` 11 / 5 / 0 / 6; `isaret_genislik` 12 / 2 / 6 / 4; `atama_silme` 18 / 0 / 1 / 17; `kosul_degil` 22 / 0 / 0 / 22. Simgesi olmayan 0.
- K4 / K5 küçük sınamada hiçbir çiftte devreye girmedi (P'de 0, N'de 0).
- **Hüküm:** iki turda tuttu → tam kümeye geçildi. Küçük sınama tam ölçümün yerine geçmez.

## Kalem 3 — karşılaştırıcı testleri ve mutasyon (19:11 – 19:18)

- `tests/test_gk_d_k1.py`: 77 test. Yapay (elle kurulmuş AArch64 sözcükleri; derleyici gerekmez): `bayt_eş` (maske sınırları, hedef adı / eki / içeriği / sınıfı, iç başvuru, `hükümsüz` koşulları, yerleşim), `komut_eş` (tutarlı / tutarsız / bire bir olmayan eşleme, gözlenebilir yazmaçlar, kural kapalı, vektör, çağrı içeren işlev, anlık sabit, kodlama çapraz denetimi, çözülmemiş sözcük), bağlı ikili (adres, içerik, ad haritası + adres farkı, saplama, yazılabilir bölüm), mutasyon işleçleri, yardımcılar. clang ile (`/usr/bin/clang -c`; yoksa atlanır): iki ayrı derleme bayt eş; yalnız dizgisi / sabit havuzu / birim içi tablosu / çağrı hedefi değişen işlev `geçmedi` (kod baytları aynıyken); atlama çizelgesi etiketi (tur 1'in bulgusu); ELF nesnesi; bağımsız parmak izi yolu.
- `scripts/measurement/mutation_specs_gk_d.json`: 27 mutant (maske, hedef adı / eki / içeriği / sınıfı, `hükümsüz` → `geçti` üç yol, yerleşim, yaprak koşulu, bire birlik, tutarlılık, gözlenebilir yazmaç kümesi, kodlama denetimi iki yol, kural seçimi, çözülmemiş sözcük, `ret`, bağlı ikili beş yol, atlama ofseti, içerik çıkarma). İlk koşu (19:17): **27 / 27 öldü**; `git status` temiz.

## Kalem 4 — tam küme, geliştirme programları (19:19 – 19:33)

Ön kayıt `GK-D_on_kayit.md` (commit `164e1920`). Kümeler `GKD/tam/<program>/kume.json`; ölçüm `GKD/tam/olcum_gelistirme.json`.

| Program | dosya (derlenen / toplam) | işlev evreni | seçilen | N1 mutant | N2 çift | `kume.json` sha256 | kurulum süresi (yük altında) |
|---|---|---|---|---|---|---|---|
| tree | 12 / 12 (gcc 12) | 111 | 111 | 356 (98 işlev) | 65 | `ddad5845…e4e132` | 71 sn (`uptime` 19:20 yük 9,57 / 6,84 / 5,56) |
| libzstd | 30 / 30 (gcc 30) | 456 | 220 | 351 (189 işlev) | 77 | `bdf57c43…21d340` | 368 sn (`uptime` 19:27 yük 9,48 / 9,65 / 7,45) |

İşlev evreni = beş düzeyin hepsinde simgesi olan ve `-O0 -g`'de kod üreten satırı bilinen işlevler (libzstd'de `static` ve satır içine alınan işlevlerin çoğu bu yüzden evrende yok). N2'de eşi olmayan işlev: tree 46, libzstd 143 (aynı DWARF imzalı başka işlev yok ya da ilk 5 adayın hepsi dışlandı); komut dizisi aynı olduğu için dışlanan aday: tree 3, libzstd 23.

Sonuç (geliştirme; dört kural bileşimi — `bayt_eş`, `komut_eş[K4]`, `komut_eş[K5]`, `komut_eş` — bütün satırlarda aynı sayıyı verdi):

| Küme | örnek | `geçti` | `geçmedi` | `hükümsüz` | işlev | not |
|---|---|---|---|---|---|---|
| P(c) | 1 655 | **1 655 (%100; Wilson alt %99,8)** | 0 | 0 | 331 / 331 hepsi geçti | H1 geliştirmede tuttu |
| P(a) | 3 310 | 952 (%28,8 [27,2–30,3]) | 2 358 | 0 | 229 / 331'de en az bir düzey çifti geçti | yanlış ret %71,2 |
| P(b) (25 hücre) | 8 275 | 265 (%3,2 [2,8–3,6]) | 7 815 | 195 | 22 / 331'de en az bir hücre | yanlış ret %96,8 (`hükümsüz` dahil) |
| P(b) aynı düzey | 1 655 | 63 (%3,8 [3,0–4,8]) | 1 553 | 39 | 22 / 331 | |
| **N1** | 707 mutant | **0** (Wilson üst %0,5) | 707 | 0 | 0 / 287 | H2 geliştirmede tuttu |
| **N2** | 142 çift | **0** (Wilson üst %2,6) | 142 | 0 | 0 / 142 | |

- `hükümsüz`'ün tek nedeni (195 hücre, 39 işlev × 5, hepsi libzstd P(b)): gcc tarafında işlevin simgesi yok (gcc `static` işlevi satır içine alıyor ya da başka adla özelleştiriyor).
- `geçmedi` nedenleri — P(a): boyut farklı 2 282, bayt farklı 43, başvuru yerleşimi farklı 31, hedef farklı 2. N1: bayt farklı 495, boyut farklı 201, başvuru yerleşimi farklı 11. N2: boyut farklı 117, **hedef farklı 13** (kod baytları aynı, çağrı / veri hedefi farklı: hedef eşlemesinin yakaladığı çiftler), bayt farklı 12.
- **K4 / K5 hiçbir çiftte devreye girmedi** (P'de 0 / 13 240 çift; N'de 0). Yani bu iki programda `komut_eş` = `bayt_eş`.
- İşleç başına (denenen / derlenmedi / simge yok / bayt eş diye atılan / kalan):

| İşleç | tree | libzstd |
|---|---|---|
| `karsilastirma` | 68 / 0 / 0 / 0 / 68 | 66 / 0 / 2 / 1 / 63 |
| `sinir` | 33 / 0 / 0 / 3 / 30 | 33 / 0 / 0 / 5 / 28 |
| `sabit` | 67 / 1 / 0 / 1 / 65 | 111 / 3 / 0 / 22 / 86 |
| `arguman_sirasi` | 49 / 17 / 0 / 0 / 32 | 103 / 35 / 0 / 2 / 66 |
| `isaret_genislik` | 30 / 5 / 0 / 13 / 12 | 65 / 19 / 0 / 27 / 19 |
| `atama_silme` | 64 / 1 / 0 / 2 / 61 | 67 / 17 / 1 / 3 / 46 |
| `kosul_degil` | 88 / 0 / 0 / 0 / 88 | 47 / 0 / 1 / 3 / 43 |

- Ölçüm süresi: ilk koşu (19:27) 3 dakikada bitmedi ve durduruldu (her mutantın beş nesne dosyası baştan sona çözülüyor ve bellekte tutuluyordu); ölçüm betiği düzeltildi (komut metni yalnız çağrısız işlevde ve yalnız işlevin adres aralığında çözülür; mutantın nesneleri işi bitince bellekten atılır). Hüküm mantığı değişmedi. İkinci koşu 114,4 sn. Durdurulan koşunun çıktısı yok.
- Geliştirme programlarının gösterdiği karşılaştırıcı / işleç kusuru: yok (küçük sınamanın tur 1 bulgusu dışında). A kümesi betiği en küçük çıktıda (debian/tree, 250 işlev) bir kez duman için koşuldu (`GKD/aday_duman/`; betik çalışıyor; sayı A kümesi kaleminde yeniden üretilir).

## Dondurma (19:34)

Bu commit'ten sonra normalleştirme kuralı, hedef eşleme, mutasyon işleci ve ayıklama değişmez. Dondurulan dosyaların sha256'sı:

- `karadul/reconstruction/gerikurma/karsilastir_komut.py` `ddc2a80333d1de8d28aed043a5fb504d0ee027406470a76c3963944078508149`
- `scripts/arge/gerikurma/mutasyon_c.py` `1fbfdd303640b580197d2036a4434c3b07a18e682b7c9427ff72b3a3ad75ac78`
- `scripts/arge/gerikurma/cift_kumesi.py` `ff2ee684a08978e8890850bb13b602a021e64b131205301d90f5599a60815263`
- `scripts/arge/gerikurma/k1_olc.py` `7954a0349b58d8bfc11c4bbdf1faffbbfcd31f301ef740c1b16894460f5c196d` (ölçüm betiği; kural içermez)

H5 dondurulan kodla (19:33): **27 / 27 mutant öldü**, `git status` temiz. Test: 78 / 78.
