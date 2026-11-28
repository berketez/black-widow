# GK-D — tam kümenin ön kaydı

**Yazıldı:** 2026-11-28 19:2x, tam küme kurulmadan ve ölçülmeden ÖNCE (ayrı commit). Küçük sınama iki turda tuttu (`GK-D_on_kayit_kucuk.md`; tur 2: S1 500 / 500, S2 0 / 90). Buradaki beklentiler sonradan değiştirilmez; tutmayan silinmez; eşik gevşetilmez.

## 1. Çift kümesi

Derleme düzeni küçük sınamadakiyle aynı: Mach-O arm64 (`--target=arm64-apple-macos`), `/usr/bin/clang` (Apple clang 21.0.0), P(b) için `/opt/homebrew/bin/gcc-16`; profil kümesi `-O0`, `-O1`, `-O2`, `-Os`, `-O3` + `-fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks`; yalnız `-c`; `sandbox-exec` (ağ kapalı, yazma yalnız koşu köküne); programların derleme düzenekleri koşturulmaz; hiçbir çıktı çalıştırılmaz. ELF için GCC çapraz derleyicisi yok: etiketli küme yalnız Mach-O'dur; **ELF'te P(b) ölçülemedi**.

| Program | Rol | Komut satırı parametreleri (`cift_kumesi.py kur`, tohum 20261128) |
|---|---|---|
| tree 2.2.1 | geliştirme | `--etiket tam --islev 111 --mutant 4 --deneme 10` |
| libzstd 1.5.7 (`lib/{common,compress,decompress,dictBuilder}`) | geliştirme | `--etiket tam --islev 220 --mutant 2 --deneme 5 --dosya-siniri 20 --mutant-butcesi 10` |
| sqlite3 3.46.1 (`src/*.c`, `ext/misc/*.c`; `src/test*`, `src/tcl*` dışarıda) | sınama | `--etiket tam --dosya 60 --islev 220 --mutant 2 --deneme 5 --dosya-siniri 20 --mutant-butcesi 10` |
| redis 8.0.2 (`src/*.c`, `deps/hiredis/*.c`, `deps/linenoise/*.c`; `deps/lua` dışarıda, başlıkları da verilmez) | sınama | aynı (`--dosya 60 …`) |

- `--dosya 60`: süre bütçesi için kaynak dosyalarının tohumlu alt kümesi. `--dosya-siniri`: `-O2` derlemesi 20 sn'yi aşan dosya atılır. `--mutant-butcesi`: beş düzeyin toplam derleme süresi 10 sn'yi aşan dosyanın işlevlerine mutant üretilmez (P ve N2'ye girerler). Atılan / derlenmeyen her dosya adıyla ve nedeniyle küme kaydına yazılır.
- **sqlite3'ün üretilmiş başlıkları:** `sqlite3.h`, `opcodes.h`, `parse.h`, `keywordhash.h` üreteçle (tclsh betiği, `lemon`, `mkkeywordhash`) üretilir. Bu pakette üreteç ÇALIŞTIRILMAZ; dört başlık PK-6'nın 20 Kasım'daki izinli derleme ağacından (`…/dalga0-2026-11-20/KIMLIK/v1/src/clang/sqlite3/`) salt okunur kopyalanır (sha256'ları küme kaydında). Başlıklar olmadan derlenebilen dosya kalmazsa sqlite3 "derlenemedi" yazılır.
- Küme büyüklüğü koşulu (tasarım §8.4): ≥ 3 program; P ≥ 300 çift; N1 ≥ 1 000 mutant. TAHMİN: işlev ≈ 770, P ≈ 30 000 çift, N1 1 000–1 500 mutant. **N1 1 000'in altında kalırsa koşul tutmadı diye yazılır**; sonradan mutant eklenmez (küme dondurulmuş olur).
- Dondurma: her programın `kume.json`'u kurulduğu anda yazılır ve değişmez; sha256'ları ilerleme dosyasına yazılır. `cift_kumesi.py` var olan `kume.json`'un üstüne yazmayı reddeder.
- Kümelerin tanımı, mutant ayıklaması (Ç-3: beş düzeyin herhangi birinde bozulmamış hâliyle aynı olan mutant atılır; hüküm karşılaştırıcıdan bağımsız `parmak_izi` yolundan) ve "N1'de kabul = 25 hücrenin herhangi birinde `geçti`" kuralı küçük sınamanın ön kaydındaki gibidir. N2: aynı DWARF imzalı başka işlev; beş düzeyin herhangi birinde komut dizisi (bağımsız yoldan) aynı olan çift dışlanır; kabul = 25 hücrenin herhangi birinde `geçti`.

## 2. Geliştirme / sınama ayrımı ve dondurma

1. tree ve libzstd kurulur ve ölçülür. Karşılaştırıcıda ya da mutasyon işleçlerinde bu iki programın gösterdiği bir kusur varsa düzeltilir (her düzeltme ilerleme dosyasında).
2. **Dondurma commit'i** yazılır: `karsilastir_komut.py`, `mutasyon_c.py`, `cift_kumesi.py`'nin sha256'ları ilerleme dosyasında.
3. sqlite3 ve redis dondurulmuş kodla BİR KEZ kurulur ve ölçülür. Dondurmadan sonra kural (normalleştirme kuralı, hedef eşleme, mutasyon işleci, ayıklama) değişirse sınama programlarının sayısı "dondurma sonrası değişiklik" diye ayrı yazılır.

## 3. Hipotezler

- **H1:** P(c) üstünde `bayt_eş` %100 (dört programın her birinde; `hükümsüz` tutmama sayılır).
- **H2:** N1 üstünde `bayt_eş` kabulü 0 ve `komut_eş` kabulü 0; N2 üstünde ikisi de 0. N1 ve N2 ayrı satır. `komut_eş` kuralları ayrı ayrı: yalnız K4, yalnız K5, K4 + K5; her birinde 0. Hüküm sınama programlarının (sqlite3, redis) sayısıyla verilir; geliştirme programları ayrı satırda.
- **H3:** P(a) ve P(b) üstünde yanlış ret oranı (eşik yok; Wilson aralığıyla; örnek ve işlev düzeyi). TAHMİN: P(a) çift düzeyi %60–%85; P(b) ≥ %95.
- **H4 (A kümesi; yalnız rapor):** aşağıda §4.
- **H5:** karşılaştırıcının kendi mutasyon testi: mutant ≥ 10, hepsi ölür. (Bu ön kayıttan önce bir kez koşuldu: 27 / 27 öldü; dondurma commit'inden sonra yeniden koşulur, hüküm o koşuyla verilir.)
- Sayım A-14 düzeniyle: örnek (çift / mutant) ve tekil kaynak işlevi. Kabul edilen her N1 mutantı ve N2 çifti koşu kökünde listelenir ve tek tek incelenir: ya kural hatasıdır (kural düzeltilir, ön kayıt yenilenir) ya da gerçekten eşdeğerdir (elle gösterilemiyorsa yanlış kabul sayılır).
- Ek TAHMİN (hüküm değil): K4 / K5'in devreye girdiği P çifti, bütün programlarda toplam ≤ 20 (kural yalnız çağrısız işlevlerde uygulanıyor; küçük sınamada 0).

## 4. A kümesi (hüküm 8; §1.5'in sınamalı tekrarı)

- **Girdi (salt okunur):** `ANA/s8_taban_534e252b/` altındaki 8 çıktının `out/src`'si, çalışma alanındaki `static/` dökümleri ve `raw/` altındaki özgün ikili. Özgün ikili çalıştırılmaz; baytları okunur, komut metni `/usr/bin/objdump` ile çözülür.
- **Birim ve önsöz:** her `.c` dosyası; GK-0'ın temel tip önsözü + GK-C'nin birim önsözü (`bildirim.py`, main'deki hâliyle; `onsoz_olc.py`'nin işlevleri içe aktarılır, hiçbiri değiştirilmez), `types.h` devre dışı (`-D_TYPES_H_`).
- **Derleme:** `clang -c -std=c11 --target=<arm64-apple-macos | aarch64-unknown-linux-gnu>` + profil + tanımsız davranış bayrakları; ELF'te ek olarak `-ffreestanding -mbranch-protection=standard` (§1.5'teki gibi). `-w` yok. **Derlenebilen birim:** beş düzeyin hepsinde hatasız nesne dosyası veren birim.
- **Hüküm:** işlev başına (`// Function / Address / Size` başlığı; özgün baytlar adres + boyuttan) `bayt_eş` ve `komut_eş`. Beş düzeyden biri `geçti` ise `geçti`; yoksa biri `hükümsüz` ise `hükümsüz`; yoksa `geçmedi`. Hedef eşleme: `FUN_…` / `DAT_…` gibi adres taşıyan adlar adresle; programın adlı işlevleri çıktının kendi başlıklarındaki adres ile; içe aktarılan adlar özgün ikilinin saplama / GOT yuvası ile; adayın sabit havuzu ve dizgileri özgün ikilide aynı adresteki içerikle (yalnız yazılamayan bölümde). Eşlenemeyen her hedef `hükümsüz`.
- **Raporlanan:** çıktı başına bütün işlevler / derlenebilen / `geçti` / `geçmedi` / `hükümsüz` (nedeniyle); özgün komut sayısı kovaları (≤ 8, 9–32, > 32); geçen profilin dağılımı (D6); önsözünde tipi bilinmeyen veri bildirimi olan birimler ayrı sütunda ("yapay bildirimli"); `geçmedi` alan işlevlerin boyut dağılımı (GK-E için).
- **Beklenti (TAHMİN; §1.5'in keşif sayıları: mac/tmux 178 / 299, Debian 146 / 578, 9 komut ve üstü Debian 0 / 274):**
  - mac/tmux: `komut_eş` `geçti` 120–200 işlev; derlenebilenlere oranı %25–%45 (payda GK-C ile ≈ 546'ya büyüdü; eklenen işlevler çağrı ve veri başvurusu içeriyor). `hükümsüz` payı %5–%30.
  - Debian'ın 7 ikilisi: `geçti` 100–180 işlev; derlenebilenlere oranı %8–%20; 9 komut ve üstünde `geçti` ≤ 5.
  - `bayt_eş` ile `komut_eş` arasındaki fark (K4 / K5'in kazandırdığı işlev) toplam ≤ 5.
  - Profil: mac/tmux'ta en çok geçen düzey `-Os`; Debian'da `-O1`, `-O2`, `-Os`, `-O3` birbirine yakın, `-O0` belirgin az.
  - Bütün işlevlere oran: mac/tmux ≤ %8, Debian ≤ %3.

## 5. Sıra ve kapsam bütçesi

Geliştirme programları → dondurma → sınama programları → A kümesi → tam takım. Sert son 22:00. Yetişmeyen kalem "kalan" yazılır; yarım ölçüm tam diye yazılmaz. Dondurma commit'inden sonra kural değiştirilmez.

---

# Ek ön kayıt — dondurma sonrası düzeltmeler ve ek küme (2026-11-28 20:00; ölçümden ÖNCE, ayrı commit)

Yukarıdaki ön kayıt ve dondurulmuş kümeler olduğu gibi durur. Bu ek, dondurma commit'inden (`06b41927`) SONRA bulunan üç kusuru ve onların ölçümünü kaydeder; hüküm 6 gereği sınama programlarının sayıları "dondurulmuş kod" ve "dondurma sonrası değişiklik" diye ayrı yazılır.

## Dondurmadan sonra olanlar (ölçülmüş; ayrıntı `GK-D.md`)

1. **Dondurulmuş kodla sınama ölçümü (bir kez, 19:34 – 19:45):** P(c) `bayt_eş` 2 200 / 2 200; N1 kabul 0 / 740 (dört kural bileşimi); N2 kabul 0 / 218. Ön kayıttaki H1 ve H2 bu ölçümde tuttu.
2. **Kod okumasıyla bulunan kusur 1 (K4 / K5):** dal hedefi komut iskeletinden çıkarılıyor, eşitliği yalnız kodlama denetimine bırakılıyordu; dal ofsetinin bitleri yazmaç alanlarıyla çakıştığı için `cbz x9, +0x24` ↔ `cbz x10, +0x28` eşit sayılabiliyordu. N1 bunu göstermedi (K4 / K5 hiçbir çiftte devreye girmedi). Düzeltme `9dbe3840`.
3. **Kusur 2 (`bayt_eş`; ölçümle doğrulandı):** Apple clang `-O2` ve üstünde işlevin seyrek yolunu ayrı simgeye taşıyor (`<işlev>.cold.N`; `-Os`'ta ayrıca `OUTLINED_FUNCTION_N`). Dondurulmuş karşılaştırıcı o simgeye dalı "aynı adlı çağrı hedefi" sayıyor, taşınan kodu karşılaştırmıyordu. Ayıklama (Ç-3) da aynı işlev sınırını kullandığı için, farkı yalnız ayrılmış parçada kalan mutantlar "bayt eş" diye ATILDI: dondurulmuş dört kümede atılan 170 mutantın 5'i (hepsi redis) böyle. **Dondurulmuş `bayt_eş` bu 5 mutantı kabul ederdi**; N1'deki 0 bu kör noktayı içermiyordu.
4. Düzeltmeler: `9dbe3840` (dal hedefi; işlev dışına başvurusuz dal `hükümsüz`), `bd27b2ac` (ayrılmış parça `hükümsüz`), `213efbeb` (ayrılmış parça işlevle birlikte karşılaştırılır; ayıklamanın parmak izi de parçayı görür). Mutasyon işleçleri değişmedi.

## Bu ekten sonra ölçülecekler

**(a) Dondurulmuş dört küme, son karşılaştırıcıyla** (`karsilastir_komut.py` sha256 `0dead860…220b25`; kümeler aynı): çıktı `tam/olcum_{gelistirme,sinama}_son.json`.

**(b) Ek küme (`--etiket ek`):** tree (geliştirme), sqlite3 ve redis (sınama); parametreler ve tohum dondurulmuş kümelerle aynı; fark yalnız ayıklamanın parça farkında parmak izi (`cift_kumesi.py` sha256 `95b230e2…7cf951b`). libzstd ek kümeye alınmadı (kurulumu ≈ 6 dk; dondurulmuş kümesinde kör noktaya düşen mutant 0). Çıktı `ek/olcum_ek.json`.

**(c) A kümesi, son karşılaştırıcıyla:** çıktı `aday/`.

## Beklentiler

- **E1:** (a) ve (b)'de P(c) `bayt_eş` %100 (`hükümsüz` tutmama sayılır).
- **E2:** (a) ve (b)'de N1 kabulü 0 (dört kural bileşimi ayrı ayrı), N2 kabulü 0.
- **E3:** (b)'de redis'in N1'i dondurulmuş kümeden büyük (362 → TAHMİN 363–372: kör noktadaki mutantlar artık atılmıyor) ve "ayrılmış parça farklı" nedeniyle reddedilen hücresi olan mutant ≥ 1.
- **E4:** (c) dondurulmuş kodun A kümesi sayılarıyla aynı (mac/tmux 254 / 546, Debian 184 / 1 085): düzeltmeler nesne ↔ bağlı ikili yolunda yalnız `hükümsüz` yönünde etki edebilir.
- Karar: E1 ya da E2 tutmazsa neden ayrılır ve yazılır; yeni düzeltme yapılırsa bu ekin sayıları geçersiz sayılmaz, "son" ölçüm ayrıca yazılır. Eşik gevşetilmez.
