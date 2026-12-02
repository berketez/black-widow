# GK-C3 — ön kayıt: önsözün "çelişki" kuralında Ghidra imzasındaki `undefined…` konumları bilgisiz

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKC3.md`. **Taban:** main `df8fa8f4`. Bu belge `sonra` kolunun hiçbir ölçümünden ÖNCE commit'lenir; kalem 1'in sayımı (kod değişmeden, main'in koduyla) bu belgeden önce yapıldı ve aşağıda "ölçüldü" diye yazılıdır. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKC3/`. Girdi kökleri (salt okunur): `ANA/s8_taban_82595172` (bayrak kapalı taban), `GKAS2/s8_E` (politika `kanit`), `GKAS2/s8_EV2` (politika `kanit_v1`).

## 1. Kalem 1 — sayım ve sınıflama (ölçüldü, kod değişmeden)

Araç: `scripts/arge/gerikurma/celiski_olc.py sinifla` (bu dalda; `urun_onsoz_olc.py`'nin K4 girdilerini içe aktarır, ad düzeyinde `bildirim.evren_kur`'un kararını sayar, ve **koddan bağımsız** bir sınıflayıcıyla her çelişkili adın tanım ↔ Ghidra imzası farkını konum konum sınıflar). Tutarlılık: üç kökte de evrenin `celiski` adı kümesi = sınıflayıcının bulduğu farklı-imzalı ad kümesi (8 / 8 ikili, birebir).

**GK-AS2'nin sayımı yeniden üretildi** (onun betiği `GKAS2/ozet/betikler/celiski_sinifi.py`, bu dalın koduyla): E `{bilgili_tanim 6 338, celiski 3 618, yalniz_undefined_tip 3 370, donus_void_undefined 242, oteki 6}`, EV2 `{6 379, 3 503, 3 495, 2, 6}` — `celiski_sinifi.txt` ile **birebir**. Onun birimi "thunk olmayan tanım; Ghidra kaydı ADLA (aynı adlı son kayıt)", bu paketinki "önsöz evrenindeki ad; Ghidra kaydı ADRESLE (`_islev_karari`'nın yolu)". Önsözün gerçek davranışı ikincisidir; sayılar bu yüzden farklı (E 3 897, EV2 3 778).

| kök | evrende `celiski` adı | kökeni | kuralla kalkan (bilgisiz) | kalan | çelişki yüzünden yazılmayan çağrı çifti |
|---|---|---|---|---|---|
| taban (bayrak kapalı) | 2 | tanım ↔ tanım 2 | 0 | 2 | 5 |
| E | 3 897 | tanım ↔ Ghidra 3 897 | 3 188 | 709 | 12 925 |
| EV2 | 3 778 | tanım ↔ Ghidra 3 778 | 3 470 | 308 | 11 846 |

Konum sınıfları (farklı konum sayısı; `g` = Ghidra tipi, `t` = tanım tipi):

| konum sınıfı | E | EV2 | örnek (`g` ↔ `t`) | kural |
|---|---|---|---|---|
| parametre `bilgisiz_boy_esit` | 4 003 | 4 006 | `undefined8 *` ↔ `uint64_t *` | bilgisiz |
| dönüş `bilgisiz_boy_esit` | 1 616 | 1 845 | `undefined8` ↔ `uint64_t` | bilgisiz |
| `bilgisiz_boysuz` (çıplak `undefined`, derinlik eşit) parametre / dönüş | 35 / 38 | 35 / 37 | `undefined *` ↔ `char *` | bilgisiz |
| dönüş `void_deger` | 440 | 5 | `undefined` ↔ `void` | çelişki kalır |
| `derinlik_t_fazla` parametre / dönüş | 131 / 71 | 131 / 79 | `undefined8` ↔ `char *` (113), `long *` (32) … | çelişki kalır |
| `derinlik_g_fazla` | 0 | 0 | (`undefined8 *` ↔ `uint64_t`) | çelişki kalır |
| `boy_bilinmiyor:deger` parametre / dönüş | 100 / 1 | 97 / 19 | `undefined8` ↔ `long` (86), `ulong` (28), `size_t` (2) | çelişki kalır |
| `boy_farki` | 0 | 0 | | çelişki kalır |
| `dizi` parametre / dönüş | 9 / 9 | 9 / 9 | `undefined1[16]` ↔ `uint8_t[16]` | çelişki kalır |
| `bilgili_fark` | 0 | 0 | | çelişki kalır |
| ad düzeyinde `parametre_sayisi` | 0 | 0 | | çelişki kalır |

Ad düzeyinde kalan (EV2): `derinlik_t_fazla` 189, `boy_bilinmiyor:deger` 89, `dizi` 14, `boy_bilinmiyor+derinlik` 11, `void_deger` 5. **Gerçek çelişki (iki taraf da bilgili ve farklı; parametre sayısı farkı): 0** — üç kökte de.

K4 "önce" (main'in koduyla; sabit ürün ağacı `~/karadul_olcum/urun-68a8de17`, `bildirim.py` / `tip_kumesi.py` / `imza_tablosu.py` / `urun_onsoz_olc.py` / `onsoz_olc.py` `df8fa8f4` ile bayt eşit; `c_project_builder.py`'nin tek farkı `code` satırı, K4'te kullanılmıyor), 10:31–10:36, yük altında (`uptime` 10:31 7,25; 10:36 12,99):

| kök | geçen (7 127) | bayrak kapalı tabanda geçip bu kolda düşen (K4) |
|---|---|---|
| taban | **1 807** | — |
| E | 2 076 | 168 |
| EV2 | **2 180** | **177** |

(Gönderimdeki "E 155, EV2 168" GK-AS2'nin `derle` ölçümündendir, başka araç; bu paketin hükümleri K4 sayılarıyla verilir, ikisi de yazılır.)

## 2. Kural (tam metin; `bildirim._islev_karari`, yalnız tanım ↔ Ghidra imzası karşılaştırması)

Tanımın imzası `t`, Ghidra'nın bilgili imzası `g` (`ghidra_imzasi_bilgili`). Eski kural: `t.esas != g.esas` ⇒ çelişki. Yeni kural: `t` ile `g` **uyumlu** değilse çelişki. Uyumlu ⇔ aşağıdakilerin hepsi:

1. **Parametre sayısı eşit.** Farklıysa her zaman çelişki.
2. Her konum (dönüş, parametre 1 … n) ya metin olarak eşit ya da **bilgisiz**. Bir konum yalnız şu durumda bilgisizdir:
   - `g`'nin temel tipi (niteleyiciler `const` / `volatile` / `restrict` atılarak, işaretçi yıldızları sayılarak) `undefined` ailesindendir: çıplak `undefined` ya da `undefinedN`;
   - `g` dizi değildir (`[N]` içeren `g` → çelişki; ör. `undefined1[16]` ↔ `uint8_t[16]`);
   - `t` işlev işaretçisi değildir (`(` içeren `t` → çelişki);
   - **dönüşte `void` kuralı:** `t` `void` ise (işaretçisiz) konum çelişkidir — `g` çıplak `undefined` olsa da (GK-AS2'nin `void` engeli sınıfı: çağıranlar dönüşü okuyor, kaynakta %96 değer döndürüyor); `g` `void` (aile dışı) ve `t` değer ise de çelişkidir (aile dışı her fark çelişki);
   - **işaretçi derinliği eşittir** (`g`'nin ve `t`'nin `*` sayısı aynı). Farklıysa çelişki — iki yön de: `undefined8 *` ↔ `uint64_t` (`derinlik_g_fazla`; Ghidra'nın işaretçi iddiası bilgidir) ve `undefined8` ↔ `char *` (`derinlik_t_fazla`; GK-DÖ1'in tamsayı ↔ işaretçi sınıfına komşu). İki yön ayrı sayılır;
   - **genişlik:** `g` `undefinedN` ise (derinlik eşitken işaretçide gösterilen tipin, değilse değerin) tanımdaki temel tipin boyu çıkarılabiliyorsa N'ye eşit olmalıdır; farklıysa çelişki (`boy_farki`). **Boy çıkarılamıyorsa çelişki kalır ve sayılır** (`boy_bilinmiyor`). Çıplak `undefined` genişlik iddiası taşımaz (Ghidra'nın öntanım tipi; `undefined *` = gösterdiği bilinmeyen işaretçi): derinlik eşitse bilgisizdir.
   - **Boy tablosu** (`bildirim.TIP_BOYLARI`): yalnız veri modelinden (ILP32 / LP64 / LLP64) bağımsız adlar: 1 bayt `char` ailesi, `int8_t` / `uint8_t`, `_Bool` / `bool`, `byte` / `sbyte` / `uchar`, `undefined1`; 2 bayt `short` ailesi, `int16_t` / `uint16_t`, `word` / `sword` / `ushort` / `wchar16`, `undefined2`; 4 bayt `int` / `unsigned` ailesi, `int32_t` / `uint32_t`, `dword` / `sdword` / `uint` / `wchar32`, `float`, `undefined4`; 8 bayt `long long` ailesi, `int64_t` / `uint64_t`, `qword` / `sqword` / `longlong` / `ulonglong`, `double`, `undefined8`; 16 bayt `__int128`; `int_leastN_t` / `uint_leastN_t`. Tablonun dışındakiler (`long`, `ulong`, `size_t`, `intptr_t`, işaretçi, `struct` / `union` / `enum`, `void`, `wchar_t`, `long double`, `int_fastN_t`, `undefined3/5/6/7`): boy çıkarılamaz. Adın kipte tanımlı olması da gerekir (C tip sözcüğü ya da bilinen tip kümesinde); değilse boy çıkarılamaz.
3. Değişmeyenler: projede farklı imzalı iki tanım (P18) çelişkidir; bir adın bilgili Ghidra kayıtları kendi aralarında farklıysa çelişkidir (eski kural, dokunulmadı); değişken parametre (`...`) eskisi gibi; tip eksikliği denetimi (`tip_eksik`) çelişkiden sonra, eskisi gibi.
4. **Kaynak:** çelişki bu kuralla kalkınca bildirim satırı tanımın başlığının kopyasıdır (P18; eskisi gibi `tanimlar[0].imza`), kaynağı `tanimdan` — taslak (thunk) işlevde de (birebir eşleşen taslak eskisi gibi `ghidra_imzasi`). Ghidra imzasından tip alınmaz.
5. Sayaç: `IslevKarari.bilgisiz_konumlar` (kuralın bilgisiz saydığı konumların sınıfları; öntanım boş) yalnız sayım içindir; önsöz metnini değiştirmez.

## 3. Hükümler ve beklentiler (ölçümden önce)

- **C1 — bayrak kapalı tabanda değişiklik yok.** `ANA/s8_taban_82595172` K4: geçen **1 807 → 1 807**, 8 / 8 ikilide önsöz kümesi (`onsoz_kume_sha256`) bayt eşit, evren kararları sayacı eşit. Gerekçe: tabanda tanım ↔ Ghidra çelişkisi 0 (yalnız 2 tanım ↔ tanım).
- **C2 — EV2'de geçen.** K2 zinciri (GK-AS2 `derle`) 2 068; K4 önce **2 180 (ölçüldü)** → sonra **TAHMİN 2 450 – 2 800**. Ana oturumun TAHMİNİ (ölçüm değil): + 120 – 250 (2 300 – 2 430). Benim aralığımın dayanağı: önce kolunda yalnız `eksik_bildirim_islev` hatasıyla kalan ve önsözde yazılmayan çağrısı yalnız `celiski` olan dosya EV2'de 1 009 (üst sınır); bunların bir kısmı bildirim gelince argüman tipi hatasına düşer. E: 2 076 → TAHMİN 2 300 – 2 650.
- **C3 — bayrak kapalıda geçip bu kolda düşen (K4).** EV2 **177 → ≤ 60** (TAHMİN 20 – 60). E 168 → ≤ 110 (E'de `void` sınıfı 427 ad kalıyor; TAHMİN 50 – 110).
- **C4 — çelişki yüzünden yazılmayan çağrı çifti.** EV2 11 846 → **985**, E 12 925 → **3 544**, taban 5 → 5 (sınıflayıcının öngörüsü: kalan sınıfların çifti; tam eşitlik beklenir). Evrende `celiski` adı EV2 3 778 → 308, E 3 897 → 709, taban 2 → 2; kalanların sınıfı yukarıdaki "kalan" satırları.
- **C5 — davranış.** "Sonra" kolunda (EV2) **yeni geçen** dosyalardaki işlevlerden tohumlu örneklem: en az 150 işlev ya da hepsi, mac/tmux ve Debian'dan orantılı (en büyük kalan; tohum `20261202`). Taban örneklemi: "önce" kolunda (EV2) zaten geçen dosyalardaki işlevlerden aynı büyüklükte, aynı orantıda. Her işlevin birimi K4'ün kipiyle (projenin `types.h`'si + o kolun K4 önsözü), hedef üçlüsüyle (`aarch64-unknown-linux-gnu` / `arm64-apple-macos`), `cift_kumesi.derle`'nin korumalı düzeniyle (yazma yalnız `GKC3/` altına) derlenir. K1: `bayt_eş`, beş profil (`DERLEME_PROFILLERI`), `geçti` = bir profilde geçti. K2: main'in motoru (`oykun.urun_cifti`, GK-E3 kuralları açık), K2 profili (`k2_aday_olc.K2_PROFILI`); Ghidra kuyruğundan; yalnız P-code yorumlama (A-46), damga yok (A-47). Beklenti: **yeni geçenlerde `fark_var` payı ≤ taban payı + 5 yüzde puanı.** Aşarsa en az 10 `fark_var` (azsa hepsi) elle incelenir.
- **C6 — kuralın suçlu olduğu `fark_var`: 0** (TAHMİN 0 – 2). "Suçlu": farkın kanalı, kuralın çelişkisini kaldırdığı bir işlevin çağrısı / dönüşü üstünden geçiyor ve tanımın o konumdaki tipi yanlış (Ghidra'nınki doğru). Suçlu çift çıkarsa konum sınıfı yazılır ve kural o sınıfta ek ön kayıtla daraltılır; ilk sayılar silinmez.
- **C7 — belirlenimcilik.** `urun_onsoz_olc.py belirlenimci` (EV2, K4 dahil) iki üretimde eşit; `celiski_olc.py sinifla` iki koşuda aynı sayılar.
- **C8 — mutasyon.** Yeni tanım dosyası `mutation_specs_gk_c3.json` ≥ 10 mutant: genişlik eşitliği, boy bilinmiyor, derinlik (iki yön), parametre sayısı, `void` dönüş, dizi, çıplak `undefined`, kaynak seçimi, niteleyici atma, kuralın yalnız tanım ↔ Ghidra'da uygulanması; hepsi ölür. GK-C / GK-KT / GK-VT2 mutantları yine ölür (bayatlayan `find` düzeltilir).
