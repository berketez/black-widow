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

## Kalem 5 — sınama programları, dondurulmuş kodla, bir kez (19:34 – 19:45)

Koşu `GKD/kos_sinama.sh` (HEAD `06b41927`); kümeler `GKD/tam/{sqlite3,redis}/kume.json`; ölçüm `GKD/tam/olcum_sinama.json`.

| Program | dosya (derlenen / denenen) | işlev evreni | seçilen | N1 mutant | N2 çift | `kume.json` sha256 | kurulum (yük altında) |
|---|---|---|---|---|---|---|---|
| sqlite3 | 59 / 60 (gcc 59) | 1 482 | 220 | 378 (200 işlev) | 124 | `f9c1934a…57db51` | 197 sn (`uptime` 19:37 yük 5,19 / 6,79 / 6,88) |
| redis | 26 / 60 (gcc 26) | 513 | 220 | 362 (200 işlev) | 94 | `673c3565…8f6a81` | 111 sn (`uptime` 19:39 yük 5,61 / 6,67 / 6,83) |

- **Derlenmeyen dosyalar** (kaynak doğrudan `clang -c` ile derlendi; hiçbir üreteç ya da derleme düzeneği koşmadı): sqlite3'te 1 (`ext/misc/pcachetrace.c`: tek başına derlenmiyor). redis'te 34: 27'si `lua.h` (ön kayıt gereği `deps/lua` başlıkları verilmedi; `server.h` onu içeriyor), 1 `openssl/ssl.h`, 1 `release.h` (üretilen başlık; üreteç çalıştırılmadı), 3 hiredis / redis `sds.h` çakışması (ikisinin başlık dizini birlikte verildi), 1 `ae_kqueue.c` (başka dosyaya gömülen parça), 1 `linenoise/example.c`.
- sqlite3'ün dört üretilmiş başlığı PK-6'nın 20 Kasım ağacından salt okunur kopyalandı (sha256: `sqlite3.h` `f319f664…`, `opcodes.h` `1b0b2ad8…`, `parse.h` `6298fcbf…`, `keywordhash.h` `a29a36eb…`; tamamı küme kaydında).
- **Küme büyüklüğü koşulu tuttu:** 4 program; seçilen işlev 771; P = 771 × 40 = 30 840 çift (P(c) 3 855, P(a) 7 710, P(b) 19 275); N1 = 356 + 351 + 378 + 362 = **1 447 mutant**; N2 360 çift. Mutant üretimi (dört program): denenen 1 932, derlenmedi 315, simge yok 11, bayt eş diye atılan 159, kalan 1 447.

Sonuç (sınama programları, **dondurulmuş kod**; dört kural bileşimi bütün satırlarda aynı sayıyı verdi):

| Küme | örnek | `geçti` | `geçmedi` | `hükümsüz` | işlev düzeyi | hüküm |
|---|---|---|---|---|---|---|
| P(c) | 2 200 | **2 200 (%100; Wilson alt %99,8)** | 0 | 0 | 440 / 440 hepsi geçti | H1 dondurulmuş kodla tuttu (aşağıdaki kusur 2'ye bak) |
| P(a) | 4 400 | 1 344 (%30,6 [29,2–31,9]) | 3 056 | 0 | 346 / 440'ta en az bir düzey çifti | yanlış ret %69,4 |
| P(b) (25 hücre) | 11 000 | 385 (%3,5 [3,2–3,9]) | 10 395 | 220 | 39 / 440 | yanlış ret %96,5 |
| P(b) aynı düzey | 2 200 | 98 (%4,5 [3,7–5,4]) | 2 058 | 44 | 39 / 440 | |
| **N1** | 740 mutant | **0** (Wilson üst %0,5) | 740 | 0 | 0 / 400 | H2 dondurulmuş kodla tuttu (kör noktasıyla; aşağıda) |
| **N2** | 218 çift | **0** (Wilson üst %1,7) | 218 | 0 | 0 / 218 | |

Program başına: sqlite3 P(c) 1 100 / 1 100, N1 0 / 378, N2 0 / 124; redis P(c) 1 100 / 1 100, N1 0 / 362, N2 0 / 94. `hükümsüz` yalnız P(b)'de ve tek nedenle: gcc tarafında işlev simgesi yok (sqlite3 185, redis 35 hücre). K4 / K5 hiçbir çiftte devreye girmedi.

İşleç başına (denenen / derlenmedi / simge yok / bayt eş diye atılan / kalan):

| İşleç | sqlite3 | redis |
|---|---|---|
| `karsilastirma` | 71 / 0 / 1 / 0 / 70 | 64 / 0 / 0 / 0 / 64 |
| `sinir` | 33 / 0 / 0 / 1 / 32 | 28 / 0 / 0 / 4 / 24 |
| `sabit` | 74 / 8 / 1 / 1 / 64 | 81 / 0 / 0 / 11 / 70 |
| `arguman_sirasi` | 57 / 26 / 0 / 0 / 31 | 88 / 53 / 0 / 2 / 33 |
| `isaret_genislik` | 78 / 48 / 0 / 26 / 4 | 103 / 56 / 0 / 31 / 16 |
| `atama_silme` | 120 / 19 / 4 / 0 / 97 | 97 / 7 / 0 / 1 / 89 |
| `kosul_degil` | 81 / 0 / 1 / 0 / 80 | 66 / 0 / 0 / 0 / 66 |

Kabul edilen mutant / çift: 0 (liste boş; `olcum_sinama.json` `kabul_edilen`).

## Dondurma sonrası değişiklikler (19:45 – 20:00; hüküm 6 gereği ayrı)

Dondurulmuş kodla sınama ölçümü bittikten sonra, karşılaştırıcının kabul yolları satır satır yeniden okundu ("N1'de 0" bir kusurun yokluğunu göstermez; yalnız N1'in gördüğü yollarda kusur olmadığını gösterir). Üç kusur bulundu; üçü de kabul yönünde.

**Kusur 1 — K4 / K5'te dal hedefi (kod okumasıyla; ölçümde görünmedi).** `komut_eş` komut metnini iskelete çevirirken çıplak adres işlenenini (dal hedefi) atıyor, eşitliğini kodlama çapraz denetimine bırakıyordu. Dal ofsetinin bitleri 5 bitlik yazmaç alanlarıyla çakışır: `cbz x9, +0x24` ↔ `cbz x10, +0x28` çiftinde ofsetin düşük 5 biti (9 ↔ 10) yazmaç eşlemesiyle aynıdır ve denetim geçer. Yani çağrısız bir işlevde farklı yere dallanan iki kod "komut eş" sayılabilirdi. N1 göstermedi: K4 / K5 dört programın 30 840 P çiftinde ve 1 447 mutantında bir kez bile kabul vermedi. Düzeltme (`9dbe3840`): dal hedefi komutun kendi adresine göre bağıl yazılıp iskelette kalır; başvuru kaydı taşıyan komutta `@B` olur (hedefi başvuru eşlemesi denetler). Aynı commit: başvuru kaydı taşımayan ve işlevin bayt aralığının dışına çıkan doğrudan dal → `hükümsüz` (hedefteki kod karşılaştırılamaz).

**Kusur 2 — `bayt_eş`te işlevin ayrılmış parçası (ölçümle doğrulandı).** Apple clang `-O2` ve üstünde işlevin seyrek yolunu ayrı simgeye taşıyor (`<işlev>.cold.N`; redis'in `-O2` nesnelerinde 197 simge), `-Os`'ta ortak komut dizilerini dışarı çıkarıyor (`OUTLINED_FUNCTION_N`). Dondurulmuş karşılaştırıcı o simgeye dalı "aynı adlı çağrı hedefi" sayıyor, taşınan kodu hiç karşılaştırmıyordu. Seçilen 771 işlevin 68'inde (tree 10, libzstd 5, sqlite3 7, redis 46) en az bir düzeyde kendi adını taşıyan ayrılmış parça var.

**Kusur 3 — ayıklamanın aynı kör noktası.** Ç-3 ayıklaması karşılaştırıcıdan bağımsız bir araç yolundan çalışıyordu ama **aynı işlev sınırı tanımını** kullanıyordu (simgeden sıradaki simgeye). Farkı bir düzeyde yalnız ayrılmış parçada kalan mutant o düzeyde "bayt eş" görünüp ATILDI. Sayımı (`GKD/deneme/kor_nokta.py`, `GKD/ozet/kor_nokta.json`; atılan mutantların kimliği yeniden hesaplanarak): dizini duran 170 atılmış mutantın 154'ü en az bir düzeyde gerçekten aynı (parçalar dahil), 11'i "simge yok", **5'i (hepsi redis; `arguman_sirasi` 2, `sabit` 1, `sinir` 1, `atama_silme` 1) her düzeyde farklı**. Bu 5 mutantın her birinde tam bir hücre (özgün düzey × mutant düzeyi) var ki işlevin kendi baytları aynı, ayrılmış parçası farklı: **dondurulmuş `bayt_eş` bu 5 mutantı kabul ederdi.** Yani dondurulmuş kodun gerçek N1 sayısı "0 / 740" değil, kör nokta kapatılsaydı "5 / 745" olurdu (redis'te 5 / 367; Wilson üst sınırı %3,2). "`bayt_eş` yapım gereği yanlış kabulsüzdür" cümlesi (tasarım §3.5, A-43 Ç-1) ancak **işlevin bütün parçaları karşılaştırılıyorsa** doğrudur.

Düzeltmeler ve ara ölçümler (kümeler aynı; yalnız karşılaştırıcı değişti):

| Sürüm | commit | `karsilastir_komut.py` sha256 | sınama P(c) `geçti` / `hükümsüz` | sınama N1 kabul | sınama N2 kabul | geliştirme P(c) | geliştirme N1 |
|---|---|---|---|---|---|---|---|
| dondurulmuş | `06b41927` | `ddc2a803…` | 2 200 / 0 | 0 / 740 | 0 / 218 | 1 655 / 0 | 0 / 707 |
| düzeltme 1 (dal hedefi; dışarı dal; `.cold` → `hükümsüz`) | `9dbe3840` | `a89420ba…` | 2 007 / 193 | 0 / 740 | 0 / 218 | 1 603 / 52 | 0 / 707 |
| düzeltme 2 (her ayrılmış parça → `hükümsüz`) | `bd27b2ac` | `19e5edcd…` | 2 000 / 200 | 0 / 740 | 0 / 218 | 1 603 / 52 | 0 / 707 |
| düzeltme 3 (parça işlevle birlikte karşılaştırılır) | `213efbeb` | `0dead860…` | aşağıda (Kalem 7) | | | | |

- Düzeltme 3'te ayıklamanın parmak izi de parçayı görür (`cift_kumesi.py` sha256 `95b230e2…`); mutasyon işleçleri (`mutasyon_c.py`) hiç değişmedi.
- Kör noktadaki 5 mutant son karşılaştırıcıyla ayrıca ölçüldü: 5 / 5'i 25 hücrenin hepsinde `geçmedi`; her birinde tam 1 hücrenin nedeni "ayrılmış parça farklı" (dondurulmuş kodun kabul edeceği hücre).
- Her düzeltmeyle birlikte test ve mutant eklendi: 78 → 81 → 83 test; 27 → 30 → 34 mutant; her sürümde hepsi öldü.
- Ölçüm süresi notu: dondurulmuş kodla sınama ölçümü 332 sn, aynı kümelerde sonraki ölçümler 11–16 sn sürdü. Hüküm sayıları (geçmedi sütunları dahil) birebir aynı; farkın nedeni ayrılmadı (o sırada makine yük altındaydı: `uptime` 19:39 yük 5,6; betikte o aralıkta değişiklik yok). Süre hükmü yok.

## Kalem 6 — A kümesi: S8'in 8 çıktısında K1 (19:45 – 20:02)

Koşu `GKD/kos_aday.sh`; üç kez koşuldu ve üçü de aynı hüküm sayılarını verdi: dondurulmuş kodla (`GKD/aday_dondurulmus/`, 19:45), düzeltme 1 ve 2 ile (`aday_duzeltme1/`, `aday_duzeltme2/`), son karşılaştırıcıyla (`GKD/aday/`, 20:00; aşağıdaki tablo). Süre 8 çıktı için ≈ 120 sn (`uptime` 20:02 yük 8,14 / 6,71 / 6,34; yük altında). Girdi `ANA/s8_taban_534e252b`; birim önsözü main'deki `bildirim.py` (değiştirilmedi); derleme `-std=c11`, hedef üçlüsü, beş düzey + tanımsız davranış bayrakları, ELF'te `-ffreestanding -mbranch-protection=standard`, `-w` yok. Özgün ikililer çalıştırılmadı.

| Çıktı | işlev | derlenebilen (yapay bildirimli) | `bayt_eş` `geçti` | `komut_eş` `geçti` | `geçmedi` | `hükümsüz` | geçti / derlenebilen | geçti / bütün işlevler | ≤ 8 komut | 9–32 | > 32 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mac/tmux (Mach-O) | 2 821 | 546 (30) | 254 | **254** | 292 | 0 | %46,5 [42,4–50,7] | %9,0 | 174 / 210 | 76 / 264 | 4 / 72 |
| debian/cat | 296 | 34 (13) | 1 | **1** | 33 | 0 | %2,9 | %0,3 | 1 / 12 | 0 / 20 | 0 / 2 |
| debian/sort | 625 | 86 (18) | 11 | **11** | 75 | 0 | %12,8 | %1,8 | 11 / 29 | 0 / 37 | 0 / 20 |
| debian/tree | 250 | 15 (3) | 4 | **4** | 11 | 0 | %26,7 | %1,6 | 4 / 7 | 0 / 6 | 0 / 2 |
| debian/htop | 1 148 | 132 (4) | 16 | **16** | 116 | 0 | %12,1 | %1,4 | 16 / 42 | 0 / 69 | 0 / 21 |
| debian/sqlite3 | 1 144 | 75 (3) | 6 | **6** | 69 | 0 | %8,0 | %0,5 | 6 / 42 | 0 / 12 | 0 / 21 |
| debian/zstd | 1 444 | 329 (0) | 90 | **90** | 239 | 0 | %27,4 | %6,2 | 90 / 143 | 0 / 127 | 0 / 59 |
| debian/tmux | 2 588 | 414 (25) | 56 | **56** | 357 | 1 | %13,5 | %2,2 | 56 / 138 | 0 / 189 | 0 / 87 |
| **Debian 7 ikili (ELF)** | 7 495 | 1 085 (66) | 184 | **184** | 900 | 1 | %17,0 [14,8–19,3] | %2,5 | 184 / 413 | **0 / 460** | **0 / 212** |

- Derlenebilen birim sayıları GK-C'nin bildirimli kolundaki "K ile geçen dosya" sayılarıyla birebir aynı (mac/tmux 546, Debian toplam 1 085).
- **"Yapay bildirimli" sütunu:** önsözünde tipi bilinmeyen veri bildirimi (`extern undefined1 AD[];`) olan birimler. Bunlardan `geçti` alan işlev: mac 0 / 30, Debian 0 / 66.
- **K4 / K5 hiçbir işlevde devreye girmedi**: `bayt_eş` = `komut_eş` (fark 0).
- **`hükümsüz`:** 1 işlev (debian/tmux; hedef eşlenemedi). Payın küçük olmasının nedeni: baytı tutan işlevlerin başvuruları eşlenebilen türden (adres taşıyan ad, çıktının adlı işlevi, içe aktarım saplaması, dizgi içeriği); baytı tutmayan işlev zaten `geçmedi`.
- **Hedef eşlemesinin boş olmadığının denetimi** (`GKD/deneme/aday_denetim.py`; teşhis): mac/tmux'ta `geçti` alan 254 işlevin 178'i başvurusuz, 75'inde başvuru var (123 çağrı, 18 dizgi çifti). Adres haritası 4 bayt kaydırılınca başvurulu 75 işlevin 74'ü `geçmedi`ye döndü; kalan 1'in başvuruları yalnız dizgi içeriği. debian/zstd: 90 `geçti`, 21'i başvurulu; kaydırınca 20'si `geçmedi`, 1'i yalnız içerik hedefli.
- **`geçmedi` nedenleri:** mac/tmux — boyut farklı 193, bayt farklı 43, komut farklı 41, gözlenebilir yazmaç farklı 12, öbür 3. Debian — boyut farklı 603, gözlenebilir yazmaç farklı 135, bayt farklı 121, komut farklı 40, öbür 1. Geçmeyenlerden adayında GOT üstünden veri erişimi olan: mac 31, Debian 65 (önsöz veriyi `extern` bildirdiği için derleyici dolaylı erişim üretiyor; özgün ikili doğrudan erişiyor — K1'in bu profil kümesiyle tutamayacağı bir sınıf).

### Derleyici profili yakınsaması (hüküm 9, D6)

| | `-O0` | `-O1` | `-O2` | `-Os` | `-O3` | geçen düzey kümeleri |
|---|---|---|---|---|---|---|
| mac/tmux (254 `geçti`) | 3 | 240 | 239 | **254** | 234 | `-O1 -O2 -Os -O3` 231; yalnız `-Os` 14; `-O1 -O2 -Os` 5; beşi 3; `-O1 -Os` 1 |
| Debian 7 ikili (184 `geçti`) | 35 | 162 | 162 | 162 | 162 | `-O1 -O2 -Os -O3` 149; yalnız `-O0` 22; beşi 13 |

- **mac/tmux tek profile yakınsıyor:** geçen 254 işlevin hepsi `-Os`'ta geçiyor; 14'ü yalnız `-Os`'ta. Öbür düzeylerin hiçbiri `-Os`'un geçmediği bir işlevi geçirmiyor. Bu ikili için "önce `-Os` dene" ölçülmüş bir sıradır (§1.5'in işareti doğrulandı).
- **Debian'da yakınsama yok:** `-O1`, `-O2`, `-Os`, `-O3` aynı 162 işlevi geçiriyor (≤ 8 komutluk işlevlerde düzeyler ayrışmıyor); 22 işlev yalnız `-O0`'da geçiyor. Tek ikili düzeyinde de aynı.

### Beklentiyle (H4, `GK-D_on_kayit.md` §4) karşılaştırma

| Beklenti | Ölçülen | Tuttu mu |
|---|---|---|
| mac/tmux `geçti` 120–200 | 254 | **tutmadı (üstünde)** |
| mac/tmux geçti / derlenebilen %25–%45 | %46,5 | tutmadı (üstünde, sınırda) |
| mac/tmux `hükümsüz` payı %5–%30 | %0 | **tutmadı (altında)** |
| Debian `geçti` 100–180 | 184 | tutmadı (üstünde, sınırda) |
| Debian geçti / derlenebilen %8–%20 | %17,0 | tuttu |
| Debian 9 komut ve üstünde `geçti` ≤ 5 | 0 / 672 | tuttu |
| K4 / K5'in kazandırdığı işlev ≤ 5 | 0 | tuttu |
| mac/tmux'ta en çok geçen düzey `-Os`; Debian'da `-O1 … -O3` yakın, `-O0` az | öyle | tuttu |
| bütün işlevlere oran: mac ≤ %8, Debian ≤ %3 | %9,0; %2,5 | mac tutmadı, Debian tuttu |

§1.5'in keşfiyle yan yana: önsözsüz derlenen 299 mac/tmux işlevinde 178 "komut eş adayı" vardı; bugün başvurusuz geçen işlev sayısı da 178. GK-C'nin önsözüyle derlenebilir hâle gelen 247 işlevden 76'sı (çağrı ve dizgi başvurulu) hedefleri de doğrulanarak geçti. Debian'da 146 → 184; 9 komut ve üstünde yine sıfır (keşifte 0 / 274, bugün 0 / 672).

## Kalem 7 — son ölçüm ve ek küme (ek ön kayıt `215e652d`; 19:59 – 20:08)

Koşu `GKD/kos_son.sh` (HEAD `215e652d`; `karsilastir_komut.py` `0dead860…220b25`, `cift_kumesi.py` `95b230e2…7cf951b`); günlük `GKD/kos_son2.log`; `uptime` 20:07 yük 8,01 / 8,12 / 7,16 (yük altında).

**(a) Dondurulmuş dört küme, son karşılaştırıcıyla** (`tam/olcum_{sinama,gelistirme}_son.json`; dört kural bileşimi yine aynı sayıları verdi):

| Küme | sınama (sqlite3 + redis) | geliştirme (tree + libzstd) |
|---|---|---|
| P(c) `geçti` / örnek | **2 200 / 2 200** (Wilson alt %99,8); işlev 440 / 440 | **1 655 / 1 655**; işlev 331 / 331 |
| P(a) `geçti` / örnek | 1 297 / 4 400 (%29,5 [28,2–30,8]) → **yanlış ret %70,5**; işlev: en az bir çift 337 / 440 | 946 / 3 310 (%28,6 [27,1–30,1]) → yanlış ret %71,4; 229 / 331 |
| P(b) (25 hücre) `geçti` / örnek | 385 / 11 000 (%3,5 [3,2–3,9]) → **yanlış ret %96,5** (`hükümsüz` 220 dahil); işlev 39 / 440 | 265 / 8 275 (%3,2) → %96,8; 22 / 331 |
| P(b) aynı düzey | 98 / 2 200 (%4,5 [3,7–5,4]) | 63 / 1 655 (%3,8) |
| **N1 kabul** | **0 / 740** (Wilson üst %0,52); işlev 0 / 400 | 0 / 707 (üst %0,54); 0 / 287 |
| **N2 kabul** | **0 / 218** (Wilson üst %1,73) | 0 / 142 (üst %2,63) |

- Dondurulmuş koda göre tek fark P(a)'da: sınamada 47, geliştirmede 6 çift `geçti` → `geçmedi` ("ayrılmış parça farklı": iki düzeyde işlevin kendi baytları aynı, soğuk parçası farklı). Dondurulmuş kod bunları bayt eş sayıyordu.
- K4 / K5 son ölçümde de hiçbir çiftte devreye girmedi (P'de 0 / 30 840, N1'de 0 / 1 447, N2'de 0 / 360).

**(b) Ek küme** (`GKD/ek/`; ayıklama parça farkında; parametreler ve tohum aynı; `kume.json` sha256: tree `8fa95579…`, sqlite3 `7bd2e7a2…`, redis `2f1dc675…`; ölçüm `ek/olcum_ek.json`):

| Program | seçilen işlev | P(c) `geçti` | N1 mutant → kabul | N2 çift → kabul | not |
|---|---|---|---|---|---|
| tree | 111 | 555 / 555 | 356 → 0 | 65 → 0 | dondurulmuş kümeyle aynı mutant sayısı |
| sqlite3 | 220 | 1 100 / 1 100 | 378 → 0 | 124 → 0 | aynı |
| redis | 220 | 1 100 / 1 100 | **364** → 0 (dondurulmuşta 362) | 94 → 0 | bayt eş diye atılan 49 → 43; 3 mutantın birer hücresi "ayrılmış parça farklı" nedeniyle reddedildi (dondurulmuş kümede böyle mutant 0: atılmışlardı) |
| **toplam** | 551 | **2 755 / 2 755** | **1 098 → 0** (Wilson üst %0,35) | **283 → 0** (üst %1,34) | sınama programları (sqlite3 + redis): N1 0 / 742 (üst %0,52), N2 0 / 218 |

**(c) A kümesi** son karşılaştırıcıyla: Kalem 6'daki tablo (dondurulmuş kodla aynı hüküm sayıları).

Ek ön kaydın beklentileri: **E1 tuttu** (P(c) (a)'da 3 855 / 3 855, (b)'de 2 755 / 2 755; `hükümsüz` 0). **E2 tuttu** (N1 ve N2'de dört kural bileşiminde kabul 0). **E3 tuttu** (redis N1 362 → 364; parça nedeniyle reddedilen hücresi olan mutant 3). **E4 tuttu** (A kümesi aynı).

## Hipotezlerin hükmü

| | Beklenti | Sonuç |
|---|---|---|
| S1 (küçük sınama) | P(c) `bayt_eş` %100 | tur 1 TUTMADI (499 / 500, 1 `hükümsüz`); tur 2 tuttu (500 / 500) |
| S2 | N1 kabul 0 | iki turda tuttu (0 / 90) |
| S3 | yanlış ret yazılır | P(a) %69,2; P(b) %98,6 |
| S4 | ≤ 15 dk | tuttu (≈ 71 sn) |
| **H1** | P(c) `bayt_eş` %100 | **dondurulmuş kodla tuttu** (sınama 2 200 / 2 200, geliştirme 1 655 / 1 655) — ama o kod işlevin ayrılmış parçasını karşılaştırmıyordu (sınamada 200 çift, 54 işlev). **Son kodla da tuttu** (aynı sayılar; parçalar dahil). Arada: düzeltme 1 ve 2 ile 2 007 ve 2 000 `geçti` (parçalı işlevler `hükümsüz`; `geçmedi` hiç olmadı) |
| **H2** | N1 ∪ N2 kabul 0; kurallar ayrı ayrı | **dondurulmuş kodla ölçülen: N1 0 / 740, N2 0 / 218 (tuttu) — ama ayıklamanın kör noktası yüzünden eksik:** kör nokta kapatılınca dondurulmuş `bayt_eş` 5 mutantı kabul ederdi (5 / 745, Wilson üst %1,6; redis 5 / 367, üst %3,2). **Son kodla: dondurulmuş kümede N1 0 / 740, N2 0 / 218; ek kümede (kör noktasız) sınama programlarında N1 0 / 742, N2 0 / 218; kör noktadaki 5 mutantın 5'i reddedildi.** K4, K5, K4 + K5 ayrı ayrı 0 |
| **H3** | yanlış ret (eşik yok) | son kod, sınama: P(a) %70,5 [69,2–71,9] çift; işlev düzeyinde 103 / 440 işlev hiçbir düzey çiftinde geçmiyor. P(b) %96,5 [96,1–96,8]; işlev düzeyinde 401 / 440 işlev hiçbir hücrede geçmiyor. TAHMİN aralıkları (P(a) %60–%85, P(b) ≥ %95) içinde |
| **H4** | A kümesi beklentisi | Kalem 6: dokuz maddenin beşi tuttu, dördü tutmadı (mac/tmux'ta kapsam beklenenden yüksek, `hükümsüz` payı beklenenden düşük) |
| **H5** | mutant ≥ 10, hepsi ölür | dondurulmuş kod 27 / 27; son kod **34 / 34**; `git status` temiz |
| Küme büyüklüğü | ≥ 3 program, P ≥ 300, N1 ≥ 1 000 | tuttu: 4 program, P 30 840, N1 1 447 (ek kümede ayrıca 1 098) |
| Ek TAHMİN | K4 / K5'in devreye girdiği P çifti ≤ 20 | 0 |

**Kabul edilen mutantların sınıflaması (hüküm 4):** ölçülen kümelerde karşılaştırıcının kabul ettiği mutant ve yabancı çift yok (liste boş). Ölçümün dışında kalan ve dondurulmuş kodun kabul edeceği 5 mutant (redis; ayıklamanın attıkları): sınıf "karşılaştırıcı hatası" (ayrılmış parça karşılaştırılmıyordu), eşdeğer mutant değil; düzeltildi, yeni ön kayıtla (ek) yeniden ölçüldü. Eşik gevşetilmedi.

## `komut_eş` kural listesinin son hâli (hüküm 2)

| Kod | Kural | N1'de kabul (sınama; dondurulmuş küme / ek küme) | Kuralın kazandırdığı çift |
|---|---|---|---|
| K0 (`bayt_eş`) | başvuru alanı maskesi (dal 26 bit; sayfa `immlo` + `immhi`; sayfa içi `imm12`; mutlak başvuruda alanın tamamı) + hedef eşleme (ad + ek; birim içi veride ve özel etikette içerik; metin içi etikette kapsayan işlev + ofset) + **ayrılmış parçalar** (`<işlev>.cold.N`, `.part.N`, `OUTLINED_FUNCTION_N` işlevle birlikte, özyinelemeli) + işlev dışına başvurusuz dal → `hükümsüz` | 0 / 740; 0 / 742 | — (taban) |
| K4 | x9–x15 tutarlı bire bir yeniden adlandırma; yalnız çağrısız işlevde; gözlenebilir yazmaçlar sabit; kodlama çapraz denetimi; **dal hedefi iskelette kalır** | 0 / 740; 0 / 742 | P'de 0 / 30 840; A kümesinde 0 |
| K5 | v16–v31 için aynısı | 0 / 740; 0 / 742 | 0; 0 |
| K4 + K5 | | 0 / 740; 0 / 742 | 0; 0 |

**Ölçülen sonuç: bu veri üstünde `komut_eş` = `bayt_eş`.** K4 / K5 dört programda, beş düzeyde, iki derleyicide ve A kümesinin 1 631 derlenebilen işlevinde tek bir çift bile kazandırmadı; buna karşılık paketin bulduğu üç kusurdan biri bu kuraldaydı. Öneri (karar ana oturumun): K4 / K5 kanıt türü olarak etiket yazmasın (kapalı kalsın ya da kaldırılsın); B3 için K1'in tek kanıtı `bayt_eş` olsun. Derleyici farkını yazmaç adı kapatmıyor (sınama P(b)'de `geçti` almayan 10 615 hücrenin 9 386'sı, %88'i, boyut farkı).

## `hükümsüz` payı ve nedenleri

| Küme | `hükümsüz` | neden |
|---|---|---|
| P(c), P(a), N1, N2 (son kod; dört program + ek küme) | 0 | — |
| P(b) | sınama 220 / 11 000 (%2,0); geliştirme 195 / 8 275 (%2,4) | gcc tarafında işlev simgesi yok (satır içine alınmış ya da başka adla özelleştirilmiş `static` işlev) |
| A kümesi | mac 0 / 546; Debian 1 / 1 085 | hedef eşlenemedi (1) |
| ara sürümler (düzeltme 1–2) | sınama P(c) 193–200 / 2 200 | ayrılmış parça karşılaştırılmıyordu (son kodda karşılaştırılıyor) |

## Bilinen sınırlar (ölçülmedi ya da yalnız yazıyla)

1. **Nesne ↔ nesne kipinde aynı adlı `static` çağrılan aynı sayılır.** Derleyici, bir işlevdeki değişikliğin etkisini birim içi başka bir işleve taşıyabilir (işlevler arası sabit yayılımı). Böyle bir mutant ayıklamada "bayt eş" görünür. Dört dondurulmuş kümede arandı: atılan 154 "gerçekten aynı" mutantın hepsinde en az bir düzeyde **birimin bütün işlevleri** aynı; etkisi yalnız başka işlevde kalan mutant 0. Ürün yolunda (nesne ↔ bağlı ikili) bu sınır yok: çağrılan, özgün ikilideki adresle eşlenir.
2. **Nesne ↔ bağlı ikili kipinde ayrılmış parça karşılaştırılmaz** (`hükümsüz`): adayın soğuk parçasının özgün ikilideki karşılığı adres + boyutla bulunmalı; yazılmadı. A kümesinde bu nedenle `hükümsüz` alan işlev 0 (baytı tutan parçalı işlev çıkmadı).
3. **Bağlayıcının dönüşümleri** (`adrp` + `add` → `adr` + `nop` gibi) ve **GOT üstünden veri erişimi** (aday `extern` veriyi dolaylı okuyor, özgün doğrudan) eşit sayılmaz: hüküm 2 gereği. A kümesinde geçmeyenlerin mac 31, Debian 65'inde adayda GOT erişimi var; bağlayıcı dönüşümü ayrıca sayılmadı.
4. **K4 / K5 ve GCC `-fipa-ra`:** yukarıda (Kalem 1). Kural hiç devreye girmediği için ölçülmüş etkisi yok.
5. **ELF'te P(b) ölçülemedi** (GCC çapraz derleyicisi yok); etiketli küme yalnız Mach-O. ELF nesne okuyucusu ve ELF bağlı ikili yolu yalnız A kümesinde ve bir testte kullanıldı; ELF'te etiketli hata oranı **ölçülmedi**.
6. **Mutasyon satırı seçimi `-O0` satır tablosuna dayanır**; makro içinden ya da birden çok işleve düşen satırdan mutant üretilmez. `isaret_genislik` işleci kalan mutantların yalnız %3,5'ini veriyor (51 / 1 447; çoğu derlenmiyor ya da bayt eş): bu sınıfta N1'in gücü düşük.
7. redis'te 60 dosyanın 34'ü derlenmedi (27'si `lua.h`); sqlite3 ve redis dosyaların tohumlu 60'lık alt kümesiyle ölçüldü. Kümenin tamamı **ölçülmedi**.
8. Derleme düzeni PK-6'dakinden sıkı yazıldı (ağ kapalı + yazma yalnız koşu köküne); ama `sandbox-exec` kuralının ajanın kendi korumalı kabuğu içinde gerçekten uygulandığı ayrıca **doğrulanmadı** (komut hata vermeden çalıştı; engellenmesi beklenen bir yazma denenmedi).
9. "N1'de 0" bir kusurun yokluğunu göstermedi: bu pakette bulunan üç kusurun ikisi kod okumasıyla, biri okumayla bulunup ölçümle doğrulandı. Kalan okunmamış yol olabilir; karşılaştırıcı etiket yazmadan önce bağımsız bir gözün (ana oturum ya da ayrı bir inceleme paketi) kabul yollarını yeniden okuması önerilir.

## GK-E için notlar

- **K1'in tuttuğu yer küçük ve derleyiciye bağlı:** mac/tmux'ta derlenebilen 546 işlevin 254'ü (%46,5), Debian'ın 7 ikilisinde 1 085'in 184'ü (%17,0). Bütün işlevlere oranla %9,0 ve %2,5. Debian'da 9 komut ve üstünde yine sıfır (0 / 672).
- **Öykünmeye kalan yük (derlenebilen işlevler içinde):** mac/tmux 292 işlev = 38 940 / 47 256 bayt (%82,4); Debian 901 işlev = 112 916 / 115 424 bayt (%97,8). İşlev sayısıyla %53,5 ve %83,0; bayt ağırlığıyla çok daha fazlası: K1 küçük işlevleri alıyor.
- **K1'in tutmadığı işlevlerin boyut dağılımı (özgün komut sayısı):** mac/tmux ≤ 8: 36, 9–32: 188, > 32: 68. Debian ≤ 8: 229, 9–32: 460, > 32: 212.
- **Aynı kaynağın başka düzeyi K1'den geçmez:** P(a) yanlış ret %70,5, P(b) %96,5. Özgün derleyici ve düzeyi tutturulmadıkça K1 susar; bu, "doğru kaynak" için bile öyledir. K2'nin değeri tam burada ölçülmeli: P(a) ve P(b) K2 için hazır pozitif kümedir (30 840 çift, `kume.json`'larda; nesneler koşu kökünde).
- **N1 kümeleri K2 için de kullanılabilir** (1 447 + ek 1 098 mutant; işleç, satır, sütun kayıtlı). Dikkat: (i) Ç-3 ayıklaması bayt eşitliğiyle yapıldı, **eşdeğer mutantlar duruyor** (B-4: K2 bunları haklı olarak kabul eder; eşik zemini GK-E'den önce tanımlanmalı). (ii) Dondurulmuş `tam/redis` kümesinde 5 mutant kör nokta yüzünden eksik; `ek/` kümesi parça farkında.
- **Ayrılmış parça K2'yi de ilgilendirir:** Apple clang `-O2`'de işlevlerin önemli kısmını böler (redis'te seçilen 220 işlevin 46'sı). Öykünücü yalnız işlevin adres aralığını yüklerse soğuk yol görünmez; çağrı izi "aynı adlı parça" diye eşit çıkar. K2'nin birimi "işlev + ayrılmış parçaları" olmalı.
- **Profil sırası:** Mach-O'da önce `-Os` (mac/tmux'ta 254 / 254); ELF'te düzeyler ayrışmıyor, GCC profili yok (K-4'ün sorusu açık: ELF'te K1'in %17'si GCC çapraz derleyicisiyle kaça çıkar — **ölçülmedi**).
- **Ucuz kapsam adayları (ölçülmedi; karar gerektirir):** (a) önsözde veriyi doğrudan erişilir bildirmek ya da `-fdirect-access-external-data` profili (GOT farkı); (b) bağlayıcı dönüşümlerinin tersini normalleştirmek. İkisi de hüküm 2'nin dışında: ayrı ön kayıt ve N1 ölçümü ister.

## Dosyalar, test, mutasyon

- Yeni dosyalar (hepsi bu paketin listesinde): `karadul/reconstruction/gerikurma/karsilastir_komut.py`, `scripts/arge/gerikurma/{cift_kumesi,mutasyon_c,k1_olc}.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, bu belge ve iki ön kayıt. Var olan hiçbir dosya değişmedi; `__init__.py`, `bildirim.py`, `onsoz_olc.py`, `derlenebilirlik.py` yalnız içe aktarıldı.
- `tests/test_gk_d_k1.py`: **83 test** (73'ü derleyicisiz; clang gerektiren 10'u clang yoksa atlanır).
- `scripts/measurement/mutation_specs_gk_d.json`: **34 mutant, 34 / 34 öldü** (son kod; 19:55). Başka paketin mutasyon tanımı: bu paket var olan hiçbir ürün dosyasına dokunmadı; yeniden koşulacak eski tanım yok.
- Son kodun sha256'sı: `karsilastir_komut.py` `0dead860b5138bf4d4b30e78e2d7fbe164e3034158a8f88e77413c3383220b25`; `cift_kumesi.py` `95b230e2f040663ec399a51fc2b049f248f8a2bade95fec180aa15f5d7cf951b`; `mutasyon_c.py` `1fbfdd30…75ac78` (dondurmadan beri aynı); `k1_olc.py` `7954a034…5c196d` (dondurmadan beri aynı).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/` — 2,1 GB; özet `ozet/` 2,9 MB (22 dosya: bütün ölçüm JSON'ları sürüm sürüm, küme kayıtları, A kümesi, `kor_nokta.json`). Kaynak kopyaları, nesne dosyaları ve mutant dizinleri (`kucuk/`, `tam/`, `ek/`, `aday*/`) ara üründür. Depoya üçüncü taraf kaynağı, nesne dosyası, ikili ya da ad listesi girmedi (yalnız sayı ve sha256).

## Tam takım (20:08 – 20:19; bir kez, sonda)

- Taban (`DURUM.md`; birleşik main `e1f8d2c4`): 11 614 geçti / 28 atlandı / 0 kaldı. Bu dalda beklenen: 11 614 + 83 = 11 697.
- **Sonuç: 11 697 geçti / 28 atlandı / 0 kaldı** (152 seçim dışı; 627 sn; `uptime` 20:19 yük 6,84 / 5,65 / 6,02; yük altında). Komut: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`. Çıktı `GKD/tam_takim.log`.
- Geçici bağlar (`vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, üç `signatures_homebrew*.json`) koşudan önce kuruldu, commit'lenmedi, koşudan sonra kaldırıldı; `git status` temiz.
- Tam takımdan sonra (20:20) son commit'teki kodla: K1 testleri 83 / 83, mutasyon 34 / 34, `karsilastir_komut.py` sha256 aynı.

## Kapanış (20:21)

**İlk satır (gerçek sayı):** sınama programlarında (sqlite3, redis) N1 üstünde `bayt_eş` / `komut_eş` kabulü **0 / 740** (Wilson üst %0,52; kör noktasız ek kümede 0 / 742), N2 üstünde **0 / 218** (üst %1,73) — son karşılaştırıcıyla; dondurulmuş karşılaştırıcı aynı kümelerde 0 / 740 ölçtü ama ayıklamanın attığı 5 mutantı kabul ederdi. A kümesinde K1'den `geçti` alan işlev: **mac/tmux 254 / 546 derlenebilen / 2 821 işlev; Debian'ın 7 ikilisi 184 / 1 085 / 7 495** (`bayt_eş` = `komut_eş`).

Doğrulanmayan / kalan (hepsi yukarıda ayrıntılı):

- Dondurmadan sonra karşılaştırıcı üç kez değişti (hüküm 6: sınama sayıları "dondurulmuş" ve "dondurma sonrası" diye ayrı yazıldı). Son kodun sınama programlarındaki sayısı, dondurulmuş kümelerin yeniden ölçümü ve dondurmadan sonra kurulan ek kümedir; "kural dondurulduktan sonra hiç görülmemiş programda tek ölçüm" koşulunu yalnız dondurulmuş kodun ölçümü sağlar.
- ELF'te etiketli hata oranı ve GCC profili: ölçülmedi. Bağlı ikilide ayrılmış parçanın karşılaştırılması: yazılmadı (`hükümsüz`).
- `sandbox-exec` yazma kısıtının fiilen uygulandığı: doğrulanmadı.
- libzstd ek kümeye alınmadı; sqlite3 ve redis 60'ar dosyalık alt kümeyle ölçüldü.
- Karşılaştırıcının kabul yollarının bağımsız bir gözle yeniden okunması: yapılmadı (öneri).
- Ana oturuma karar: K4 / K5 kapatılsın mı (ölçülen kazanç 0; bulunan kusurlardan biri buradaydı); A-43 Ç-1'deki "`bayt_eş` yapım gereği yanlış kabulsüzdür" cümlesine "işlevin ayrılmış parçaları dahil karşılaştırılıyorsa" kaydı.

Commit'ler (bu dal, `e1f8d2c4`'ten sonra; sırayla): `52fd24f7` ilk sürüm · `cadfde56` küçük sınama ön kaydı · `08e1d49f` atlama çizelgesi etiketi · `30b97f3b` tur 2 ön kaydı · `2d310fd9` testler + mutasyon · `e34e4b77` küme betiği seçenekleri · `164e1920` tam küme ön kaydı · `72f8c03c` A kümesi kipi · `a530b548` belge · `58300b2c` bağlı ikili eşleme + ölçüm hızı · **`06b41927` dondurma** · `9dbe3840` düzeltme 1 · `bd27b2ac` düzeltme 2 · `213efbeb` düzeltme 3 · `215e652d` ek ön kayıt · `dda62e06`, `d9574a08` belge · bu kapanış commit'i.

## PAKET BİTTİ
