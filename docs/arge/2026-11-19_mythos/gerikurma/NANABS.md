# NANABS — P-code başlığında kayan nokta işleçleri (`NAN`, `ABS` …) (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/NANABS.md`; ortak brif `ORTAK.md` (9 Aralık). Model: Opus. Hat F.
- Dal: `worktree-agent-a6c89e611cd221da0`; `git merge --ff-only main` → `f5a4b8b8` (12:36), main ilerleyince ikinci kez → `31a95d8a` (12:42; yalnız belge + `config.py` yaması). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/NANABS/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_e5205d18/` (S8; bayrak kapalı ürün çıktısı).
- Başlangıç 12:35; `uptime` 12:40 yük 7,46 / 9,16 / 10,64 (14 çekirdek); ölçümler 12:41–13:10 arasında yük 10–15 altında (B2I ve KE3 de koşuyor). Sert son 15:00; 14:15'ten sonra yeni ölçüm kalemi yok.
- Disk başta (`diskutil`, Volume Used): 704,4 GB.
- Ön kayıt: **`77e8b841`** (`gerikurma/NANABS_on_kayit.md`; ölçümden önce).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 12:45 |
| 2 | Hüküm 1: sayım | bitti 12:46 (ön kayıt §1; ölçüm kolu "önce" 12:41–12:44, kod `NANABS/kod_once/` = `31a95d8a`'nın APFS klonu) |
| 3 | Hüküm 2 + ön kayıt | `77e8b841` |
| 4 | Başlık + sınamalar + yama | `a9eb9ff3` (`pcode_baslik.py`, `test_nanabs_kayan.py` 18, `test_gk_g1_pcode_baslik.py` bayat 8 satır, `mutation_specs_nanabs.json`, `yamalar/NANABS__bildirim.py.patch`) |
| 5 | Anlam sınaması | bitti: **237 / 237**, kalan 0 |
| 6 | S8 ölçümü (yeniden oynatma + ölçüm kolu) | bitti 13:10: ölçüm kolu S / SY 12:47–12:55; ürün `onsoz` 12:53–12:59, `donusum` 12:59–13:10 (üç kod × 8 ikili); bayrak kapalı gerçek ürün koşusu (htop) 13:05–13:07; kıyas betiği `e4e25b64` |
| 7 | K2 | bitti 12:59 (havuz 1 işlev; `fark_var` 0) |
| 8 | Mutasyon | nanabs **13 / 13**; gk_g1 **26 / 26** (bayat `find` yok) |
| 9 | Tam takım | **14 427 geçti / 78 atlandı / 0 kaldı** (13:02–13:16, 823 sn, yük 14,7 → 5,9; yamasız; `821c04c5` kodu) |
| 10 | Kapanış ve temizlik | bitti 13:18 (aşağıda) |

## Anlam kaynakları (kurulu Ghidra 12.1.2; ağ kapalı, bellekten alınmadı)

Kök `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC/`; C++ `Ghidra/Features/Decompiler/src/decompile/cpp/`. sha256 (ilk 12): `typeop.cc` `fe420fa6547f`, `opbehavior.cc` `b8a1363a9cc0`, `float.cc` `359a2a813c7d`, `printc.cc` `1b4929923f73`, `printc.hh` `c6d19c098f99`, `docs/languages/html/pcodedescription.html` `be6542424562`.

| Belirteç | Ad / tip (`typeop.cc`) | Anlam | Biçimsel (`pcodedescription.html`) | Basım |
|---|---|---|---|---|
| `NAN(x)` | 1777–1783 `TypeOpFloatNan`: `"NAN"`, çıktı `TYPE_BOOL`, girdi `TYPE_FLOAT` | `opbehavior.cc` 610–618 → `float.cc` 521–528 `opNan`: `getHostFloat` (228–254) sınıfı `nan` ise 1 (üs en büyük, kesir ≠ 0) | FLOAT_NAN 2847–2884: çıktı 1 bayt, girdi her boy | `printc.hh` 320 → `opFunc` (işlev sözdizimi) |
| `ABS(x)` | 1825–1831 `TypeOpFloatAbs`: çıktı ve girdi `TYPE_FLOAT` | `opbehavior.cc` 670–678 → `float.cc` 590–596 `opAbs`: `fabs` | FLOAT_ABS 2622–2660: girdi = çıktı boyu; NaN → NaN | `printc.hh` 326 → `opFunc` |
| `NAN`, `-NAN` (sabit) | — | `printc.cc` 1443–1487 `push_float`: NaN sınıfındaki her kodlama `NAN` (1460–1465; işaret biti 1 → `-NAN`); yük ve sessiz / sinyalli ayrımı basılmaz | — | sabit belirteç |
| `INFINITY`, `-INFINITY` | — | `printc.cc` 1454–1459: üs en büyük, kesir 0 | — | sabit belirteç |

Başlığa girmeyen: `SQRT` / `CEIL` / `FLOOR` (`printc.hh` 327, 331–332: işlev sözdizimi; anlam açık ama S8'de 0 geçiş, K2 ile sınanamaz), `ROUND` (333; eşitlik kuralı kaynaktan doğrulanmadı), `INT2FLOAT` / `FLOAT2FLOAT` / `TRUNC` (328–330: tip dönüşümü olarak basılır, C çıktısında işlev değil), `POPCOUNT` (S8'de 0).

## Başlık (`karadul/reconstruction/gerikurma/pcode_baslik.py`; `BASLIK_SURUMU` `gk-g1/2`)

- `NAN` iki biçimde birlikte yazılır:
  - `static const float NAN __attribute__((unused)) = __builtin_nanf("");` (çıplak `NAN`: sessiz NaN, işaret 0; `<math.h>`'taki gibi `float` tipli, dönüşüm değeri korur);
  - `#define NAN(x) _Generic((x), float: __gkg1_NAN_f, double: __gkg1_NAN_d, long double: __gkg1_NAN_l)(x)`: işlev biçimli makro yalnız ardından `(` gelince açılır; `_Bool` döner (`__builtin_isnan`).
- `ABS`: aynı `_Generic` seçicisiyle `__builtin_fabsf` / `__builtin_fabs` / `__builtin_fabsl`; dönüş tipi girdinin tipi.
- `INFINITY`: `static const float INFINITY … = __builtin_inff();`.
- Seçicide öntanımlı dal YOK: tamsayı / işaretçi argüman derleme hatası ("not compatible with any generic association"). Gövdeler `always_inline` (K2'nin `-fno-inline`'ında da gömülür); `__builtin_*` `-fno-builtin`'den etkilenmez.
- Var olan makrolar: S8'in 37 tamsayı işleci için başlık metni değişiklik öncesi kodla bayt eşit (altın özet, int128 var / yok; sınamada).

### Bildirim yaması (`docs/arge/2026-11-23_dalga1/yamalar/NANABS__bildirim.py.patch`)

- **Neden:** `bildirim.birim_onsozu` işleç adını yalnız çağrılıyorsa `pcode_isleci` sayıyor. Çıplak `NAN` / `INFINITY` hiçbir listeye girmiyor, `pcode_baslik` onları göremiyor. Bu yüzden yalnız sabit `NAN` taşıyan 8 htop dosyası benim dosyamla çözülemez.
- **Yama:** `_PCODE_SABIT_RE = ^(NAN|INFINITY)$`; çağrılmayan bu adlar da `NEDEN_PCODE`. 6 satır, `git apply --check` geçti; worktree'ye uygulanmadı. `bildirim.py` KE3'ün dosyası.
- Sınamalar iki durumda da geçiyor: yamasız worktree'de ve yamalı klonda (`NANABS/kod_yama/`) 37 / 37.

## Sonuçlar

### Ölçüm kolu (`urun_onsoz_olc.py olc --hedef urun`; S8, 7 127 dosya)

Kollar: **önce** = `31a95d8a` kodu; **S** = dal (`pcode_baslik` yeni; main'e girecek olan); **SY** = dal + bildirim yaması (koşu kökündeki klonda).

| Ölçüt | K4P önce → S → SY | K5P önce → S → SY |
|---|---|---|
| Derlenen | 1 945 → **1 946** → **1 946** | 2 869 → **2 870** → **2 870** |
| Yeni geçen | — / 1 / 1 (htop `compareRealNumbers`) | — / 1 / 1 (aynı dosya) |
| Düşen | — / **0** / **0** | — / **0** / **0** |
| İlk hatası işleç | 2 → 1 → **0** | 3 → 2 → **0** |
| İşleç hatası taşıyan dosya | 13 → 8 → **0** | 13 → 8 → **0** |
| İşleç hatası | 25 → 11 → 0 | 25 → 11 → 0 |
| `hata_K` toplamı | 48 151 → 48 137 → 48 123 | 30 549 → 30 535 → 30 521 |

- İlk hatası işleç olan dosyaların SY'deki ilk hatası:
  - K4P: `compareRealNumbers` geçti; `FUN_00116d00` → `cagri_tip`.
  - K5P: ayrıca `FUN_0013c468` → `deger_tip_uyusmazligi`.
- Önsöz değişimi (`nanabs_olc.py onsoz`, K4P ve K5P aynı):
  - S: htop 4, tmux 1 = **5 birim**; öbür 6 ikilinin önsöz kümesi özeti eşit.
  - SY: htop 12, Debian tmux 1, **sqlite3 1** = 14 birim; 5 ikili eşit.
  - sqlite3'teki birim `FUN_001232c0`: `dval == INFINITY` / `!= -INFINITY` taşıyor; yine derlenmiyor.
- **Ön kayıt §1'de sayım düzeltmesi (ölçüt değil):** `INFINITY` 1 geçiş / 1 dosya değil, **3 geçiş / 2 dosya** (htop `LibSensors_getCPUTemperatures` 1, sqlite3 `FUN_001232c0` 2). Taramayı `head` ile kesmiştim. `INFINITY` hatası işleç sınıfında sayılmadığı için N1 / N2'yi etkilemiyor.

### Ürünün kendi çıktısı (Ghidra'sız yeniden oynatma; ürünün `compile_commands.json` komutlarıyla `-fsyntax-only`)

- Yöntem:
  - GK-M2'nin `yeniden_m2.py`'si; kod kökü = kol klonu, aynı `out/src` + `static`.
  - Derleme `kismi_erisim_olc.py derle` ile.
  - Ürün adımı ↔ gerçek koşu eşitliği GK-M2 M10'dan.
- `onsoz`: önce 1 945 → S **1 946**, SY **1 946**; yeni 1, düşen 0.
  - Ölçüm kolu K4P ile dosya dosya geçti / kaldı farkı **0** (üç kodda da).
  - Ürünün önsöz kümesi özeti = K4P'ninki, **8 / 8** (üç kodda).
- `src/` (geri_kurma dışı) taban ile bayt eşit: 24 / 24 yeniden oynatmada (`src_taban_esit`). Decompile metni değişmiyor, yani ad hattına girdi yok.
- `donusum`: önce 2 869 → S **2 870**, SY **2 870**; yeni 1, düşen 0.
  - Ölçüm kolu K5P ile dosya dosya farkı **0** (üç kodda da).
  - `src/` 48 / 48 yeniden oynatmada (iki kip × üç kod × 8 ikili) taban ile bayt eşit.
- İşleç taşıyan 13 dosyanın ilk hatası, ürünün kendi çıktısında (`ozet/urun_ilk_hata_{onsoz,donusum}.json`):

  | Kip | İlk hatası işleç sınıfında: önce → S → SY |
  |---|---|
  | `onsoz` | 2 → 1 → **0** |
  | `donusum` | 3 → 2 → **0** |

  Ölçüm kolu K4P / K5P ile aynı. Kalanlar S'de yalnız sabit `NAN` taşıyan `FUN_00116d00` (ve `donusum`'da `FUN_0013c468`). SY'de bunların ilk hatası `cagri_tip` / `deger_tip_uyusmazligi`.

### Bayrak kapalı (N7)

- **Yapısal:** `pcode_baslik` yalnız `gerikurma/birim.py` (ve `donusum.py`, yalnız `INT128_ADRES_GENISLIGI` sabiti için; değişmedi) içinden yükleniyor. `birim` yalnız `pipeline/steps/geri_kurma.py`'de, işlev içinde yükleniyor; adım `if not acik_mi(pc.config)` ile (satır 253) bayrak kapalıyken hiçbir şey yazmıyor.
- **Gerçek ürün koşusu:** bu dalın kodu (`isci_koku` = worktree, `821c04c5`), htop, bayrak öntanımda; kuyruk `NANABS S8K:debian/htop/htop`, 13:05:16–13:06:50. `ANA/s8_taban_e5205d18` ile kıyas (`s8_esitlik.py`):
  - `.c` 0 / 1 148 farklı; `naming_map` 0 / 3; `ghidra_status` eski alan farkı 0.
  - JSON 5 / 25 dosyada fark, hepsi `ghidra_bsim.json`: taze önbellekte BSim sorgusu atlandı (bilinen; ORTAK §5).
  - `out/` ağacında `geri_kurma/` yok. `src/` bayt eşit; `compile_commands.json` yalnız mutlak kök yolunda farklı, yol normalleşince eşit.
  - `README.md` / `report.*` yalnız zaman, süre, çalışma alanı zaman damgası ve imza veritabanı yolunda farklı.
- Öbür 7 ikili gerçek koşuyla sınanmadı. Yapısal gerekçe aynı; ayrıca bu kod `isci_koku` olarak yalnız htop'ta koşuldu.

### Anlam sınaması (N8; `tests/test_nanabs_kayan.py`)

- Kendi C programımız: `/usr/bin/clang` (Apple clang 21.0.0), `-std=c11 -O1 -Wall -fsanitize=undefined -fno-sanitize-recover=all`, derlenip çalıştırıldı (arm64).
- Beklenen değerler bağımsız Python başvurusundan, bit düzeyinde IEEE 754.
- Sonuç **237 / 237**, kalan 0:
  - `NAN` 100: float ve double 20'şer desen, sonuç ve `sizeof == 1`, long double;
  - `ABS` 120: sonuç bitleri, NaN'da sınıf + işaret 0, `sizeof` = girdi;
  - sabit / bileşik 17: `NAN` / `-NAN` sessiz NaN işaret 0 / 1; `±INFINITY` bitleri; `NAN(NAN)`, `NAN(INFINITY - INFINITY)`, `NAN == NAN` …
- Desenler: ±0, ±1, en küçük / en büyük alt normal, en küçük normal, ±en büyük, ±∞, sessiz NaN (iki işaret), sinyalli NaN, farklı yüklü NaN, π.
- Derleme hatası sınamaları 7 / 7 (`NAN(1)`, `NAN(1ULL)`, `NAN((char)1)`, `NAN((double *)0)`, `ABS(1)`, `ABS(-1LL)`, `ABS((float *)0)`).
- Başlık `-Wall -Wextra` ile uyarısız; üç hedef: aarch64-linux, arm64-macos, x86_64-linux.
- **Sınır:** bu makinede `long double` = `double`. 128 bitlik dörtlü kesinlik çalıştırılarak sınanmadı; yalnız aarch64-linux için sözdizimi denetlendi.

### K2 (N9)

- **Havuz:** iki kolda (S, SY) yeni geçen tek dosya, tek işlev: htop `compareRealNumbers` (`NAN` ×2, `double`). Örneklem = havuz.
- **Yöntem:** `pcode_isleci_olc.py aday` (K2 profili `-O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline`, önsöz S'nin K4P'si). Ardından `donusum_olc.py k2` (Ghidra kuyruğu `NANABS k2:s8:nan`, 3,8 sn, imza `5718e14d93df2080`).
- **Hüküm:** `fark_var_arayuz` kanal d (`x1,x1_32`), `fark_var` **0**.
  - Fark `x1`'de: özgün `cset w1,…` artığını bırakıyor, aday `w9` / `w11` kullanıyor. `int` dönen işlevde `x1` ölü yazmaç: GK-G1'in kanal d sınıfı.
  - Dönüş değeri (`w0`) 8 girdinin hepsinde eşit.
- **Nesne kodu:**
  - Özgün: `fcmp d0,d0; cset w0,vc` / `fcmp d1,d1; cset w1,vc; sub`.
  - Aday: `fcmp d0,d0; cset w10,vc` / `fcmp d1,d1; cset w11,vc; sub`.
  - `!NAN(x)` = `vc` (sıralı) ikisinde aynı komutla. Başlık değil.
- **Sınır:** K2'nin rastgele girdileri NaN'a pek düşmez. NaN yolları anlam sınamasında sınandı.
- **Başlığın K2 profilinde nesnesi** (kendi sınama birimimiz; `--target=aarch64-unknown-linux-gnu -O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline`; `ozet/k2_profili_nesne.txt`):
  - `NAN(double)` → `fcmp d0,d0; cset w0,vs`; `NAN(float)` → `fcmp s0,s0; cset w0,vs`;
  - `ABS` → `fabs d0,d0` / `fabs s0,s0`;
  - `-NAN` → `0xfff8000000000000`, `-INFINITY` → `0xfff0000000000000` (sabit yükleme);
  - yardımcı işlev çağrısı kalmıyor (`always_inline`).

### Mutasyon (N10)

`mutation_specs_nanabs.json` **13 / 13** öldü:

| Mutant | Değişen |
|---|---|
| `isnan` tersi | NaN sınaması |
| NaN sabiti +∞ | sabit değeri |
| NaN sabiti işaretli | sabit işareti |
| NaN sabiti sinyalli | sessiz / sinyalli |
| NaN sabiti yok | sabit biçimi |
| `INFINITY` −∞ | sabit işareti |
| `fabs` eksi | mutlak değer |
| double → float daralma | tip genişliği |
| `_Generic` öntanımlı dal | tip süzgeci |
| `NAN` dönüşü `int` | çıktı boyu |
| `ABS` dönüşü `double` | çıktı boyu |
| desende `INFINITY` yok | çözümleme |
| kayan aile çözülmez | çözümleme |

`mutation_specs_gk_g1.json` **26 / 26** öldü (bayat `find` yok; değişen satırlar GK-G1 mutantlarının metnine dokunmuyor). Her koşudan sonra `git status` temiz.

### Ön kayıt ölçütleri (`77e8b841`)

| Kod | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| N1 | İlk hatası işleç: S K4P 2 → 1, K5P 3 → 2; SY → 0 / 0 | S **1 / 2**; SY **0 / 0** (ölçüm kolu ve ürün `onsoz` / `donusum` aynı) | tuttu |
| N2 | İşleç hatalı dosya: S 13 → 8 (7–9); SY → 0 | S **8**; SY **0** | tuttu |
| N3 | K4P 1 945 → 1 946 (1 945–1 948); K5P 2 869 → 2 870 (2 869–2 872); S = SY | K4P **1 946**, K5P **2 870**; S = SY | tuttu |
| N4 | Düşen 0 | **0** (S, SY; K4P, K5P; ürün iki kip) | tuttu |
| N5 | Ürün = ölçüm kolu, dosya dosya | `onsoz` ↔ K4P fark 0, `donusum` ↔ K5P fark 0 (üç kod); önsöz kümesi 8 / 8 eşit | tuttu |
| N6 | Önsöz değişimi yalnız işleç geçen birimlerde (S 5; SY 13); 6 ikili eşit; var olan makrolar bayt eşit | S **5** birim, 6 ikili eşit; SY **14** birim (sqlite3'te `INFINITY`'li 1 birim; sayım düzeltmesi yukarıda), 5 ikili eşit; altın özet eşit | **kısmen tuttu**: SY'de 13 değil 14 birim, 6 değil 5 ikili (ön kayıttaki `INFINITY` sayımı eksikti) |
| N7 | Bayrak kapalı bayt eşit | yapısal + htop gerçek koşusu: `.c` / ad haritası / `src/` eşit | tuttu (yalnız htop gerçek koşuyla) |
| N8 | Anlam sınaması kalan 0 | **237 / 237**; derleme hatası 7 / 7; uyarısız 3 hedef | tuttu |
| N9 | K2 yeni `fark_var` 0 | **0** (1 / 1 işlev: `fark_var_arayuz` kanal d, ölü `x1`) | tuttu (örneklem 1) |
| N10 | ≥ 6 mutant, hepsi ölür | **13 / 13**; gk_g1 26 / 26 | tuttu |
| N11 | `src/` bayt eşit | 48 / 48 yeniden oynatmada `src_taban_esit` | tuttu |

## Riskler ve sınırlar

- **Yararın küçüklüğü:** derlenebilirlik kazancı 1 dosya (`compareRealNumbers`). Kalan 12 dosyanın her birinde işleç dışı hata var (`cagri_tip` en çok). Paket bir engel sınıfını sıfırlıyor (SY'de işleç hatası 25 → 0), dosya sayısını pek değiştirmiyor.
- **Bildirim yaması şart:** yama uygulanmazsa yalnız sabit `NAN` taşıyan 8 dosya ve `INFINITY`'li birimler başlıksız kalır.
  - Yama KE3'ün dosyasına (`bildirim.py`) dokunuyor; 6 satır.
  - Yama uygulandığında bu dalın sınamaları da geçiyor: `test_nanabs_kayan` yama varsa öbür dalı sınıyor. Yamalı klonda geri kurma alt takımı 1 704 geçti / 48 atlandı / 0 kaldı.
- **NaN yükü:** Ghidra her NaN'ı `NAN` basıyor (yük, sessiz / sinyalli ayrımı yok). Başlık varsayılan sessiz NaN yazıyor. Özgün sabit başka yüklü bir NaN ise bit düzeyinde fark olur; NaN sınıfı aynı kalır.
- **`ABS` NaN girdide:** Ghidra'nın öykünmesi (`getHostFloat` → `fabs` → `getEncoding` → `getNaNEncoding`) yükü kanonikleştirir. Donanım `fabs` yükü korur. İkisinde de çıktı işareti 0 olan NaN; sınama yalnız bunu denetliyor.
- **Sabit ifade değil:** `NAN` / `INFINITY` `static const float`; dosya kapsamında başka bir statik ilk değerde kullanılırsa derleme hatası verir. S8'de böyle bir kullanım yok: Ghidra birimleri işlev gövdesi.
- **`<math.h>` çakışması:** bir birim `<math.h>`'ı içerirse `NAN` makrosu yeniden tanımlanır. Bugün ürün birimleri yalnız `types.h`'yi içeriyor.
- **`long double`:** bu makinede `double`'la aynı; 128 bitlik dörtlü kesinlik çalıştırılarak sınanmadı.
- **K2 örneklemi 1 işlev;** NaN girdisi K2'de neredeyse hiç üretilmiyor.

## Öntanım önerisi

Yeni bayrak yok: başlık `analysis.geri_kurma` açıkken (`onsoz` / `donusum`) yazılıyor, öntanım `kapali` değişmiyor. Öneri: dal main'e alınsın ve `yamalar/NANABS__bildirim.py.patch` uygulansın; ikisi birlikte S8'deki işleç sınıfı hatayı sıfırlıyor (SY). Yama uygulanmadan dalın kendisi zararsız: S'de düşen 0, işleç hatası 25 → 11.

## Tam takım

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (worktree, yamasız; veri bağları ana ağaca): **14 427 geçti / 78 atlandı / 0 kaldı**, 823 sn, yük altında (13:02 yük 14,7; 13:16 yük 5,9). Bu dalın yeni sınamaları 18 (`test_nanabs_kayan.py`). Ayrıca yamalı klonda geri kurma alt takımı (`test_gk_*`, `test_nanabs_kayan`, `test_ke_kismi_erisim`, `test_s2*`, `test_t3*`): 1 704 geçti / 48 atlandı / 0 kaldı.

## Disk ve kapanış

- Koşu kökünde `ozet/` dışı silindi (13:17, tek komut, çıkış 0):
  - kod klonları `kod_{once,sonra,yama}/`;
  - ölçüm kolu ağaçları `derle_{once,sonra,yama}/` (önsöz dizinleri, K5P gölgeleri);
  - yeniden oynatma ağaçları `yeniden_{once,sonra,yama}_{onsoz,donusum}/` (APFS klonları);
  - bayrak kapalı htop koşusu `s8_kapali/` (Ghidra çalışma alanı);
  - K2 aday nesneleri `k2aday/`, `k2olcum/` (bağlar), `deneme/`, `yama/`.
- Kalan `ozet/` **19 MB**: özet JSON / MD, günlükler, betikler, künyeler; htop'un K4P / K5P dosya kayıtları; yeniden oynatma derleme kayıtları.
- Disk (`diskutil`, Volume Used): başta 704,4 GB, silmeden önce 704,5 GB, sonda 703,9 GB. Klonlar yüzünden paketin net etkisi küçük; öbür paketler de koşuyor.
- Arka planda açık iş yok.
- Worktree'deki veri bağları (`vendor`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`) izlenmeyen dosya olarak bırakıldı.

## PAKET BİTTİ
