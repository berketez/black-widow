# T-2 tasarımı — XTRIDE'da kullanım tutarlılığı

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2.md`. **Dayanak:** `gerikurma/T-1.md` §3, §6; bu belgenin §2'sindeki keşif sayımı (öntanım, S8, Ghidra'sız; 2026-12-07). **Durum:** tasarım; ön kayıt `T-2_on_kayit.md`; ilerleme `T-2.md`.

## 1. Sorun

XTRIDE adı jenerik kalan değişkenin bildirimini yeniden tipliyor (`long` / `ulong` → işaretçi; T-1: bütün değişiklikler bu biçimde). Tip yalnız BİLDİRİME yazılıyor; gövdeyi Ghidra, değişken `long` iken üretmiş. Ghidra'nın çıktısı kendi tipleriyle tutarlı olduğundan, `long v` için gövdede tipik olarak şunlar bulunur:

- `v = *(long *)(ctx + 8);` — tamsayı değerli atama: `v` işaretçi olunca tamsayı → işaretçi örtük dönüşümü (clang'de öntanımda hata);
- `x = (long)buf - v;`, `f(v + k, …)`, `x = v;` — işaretçinin tamsayı bekleyen yerde kullanımı;
- `*(T *)(v + k)` — XTRIDE'ın tipi çıkardığı kullanım; işaretçi tiple de geçerli.

Yani tipin DOĞRU olması (T-1: `a14`'te sınıf kesinliği 0,94) derlenebilirliği korumaz: `a14` açıkken K4P 1 945 → 1 603 (342 dosya), öntanımda 17 dosya.

## 2. Keşif sayımı (hüküm 1; öntanım kolu; ölçüldü)

Girdi: `ANA/s8_taban_46847c4f` (S8'in 8 ikilisi, bayraklar öntanımda). Betik `scripts/arge/gerikurma/tip_tutarlilik_olc.py`; kayıtlar `T2/ozet/kesif/`. `a14` kolunun gövdeleri diskte olmadığı için (T-1 ağaçları silinmiş; `T-2.md` §0) `a14`'ün 4 105 değişikliği bu aşamada SAYILAMADI; aşağıdaki `a14` sayıları TAHMİN'dir ve ön kayda beklenti olarak girer.

**Değişiklikler:** `src` → `typed` arasında `long` / `ulong`'dan işaretçiye dönen bildirim 250 (T-1'in sayısı); 163 dosya; geri alınmış metinde ürünün dosya işlevi `typed`'ı 163 / 163 dosyada bayt bayt verdi.

**Tutarlılığın ölçütü.** Bir değişiklik *tutarlıdır* ⇔ yalnız o değişkenin bildirimi yeni tipe çevrildiğinde derleme biriminde, bildirim eski tipteyken olmayan hiçbir hata doğmuyor. İki bağımsız yol:

1. **Derleyici hakem** (`hakem`): ürünün son çıktısındaki birim (`out/src/src/**/<işlev>.c`), ölçüm kolunun önsözü ve bayraklarıyla (K4P, `--hedef urun`) üç biçimde derlenir: `taban` (dosyadaki bütün XTRIDE bildirimleri geri alınmış), `tek` (yalnız o değişken yeni tipte), `hepsi` (ürünün yazdığı). Hüküm hata KÜMESİNİN farkından verilir ((yer, satır, sınıf) çoklu kümesi): toplam hata sayısı yanıltıcıdır, çünkü tip değişikliği bir hatayı giderip bir başkasını doğurabiliyor (ilk sayımda 12 değişiklik bu yüzden yanlışlıkla "tutarlı" görünmüştü).
2. **Sözdizimsel kural** (`kural`; ürünün saf işlevi `xtride_typer.kullanim_tutarliligi`): `typed` aşamasının metninde, yani ürünün kararı verdiği yerde, derleyici ve önsöz olmadan. §4.

**Sonuç (öntanım, 250 değişiklik; ölçüldü):**

| | Sayı |
|---|---|
| Hakem: tutarlı / tutarsız | **18 / 232** (%7,2 tutarlı) |
| Tutarsız değişikliğin doğurduğu yeni hata (toplam; değişken başına 1: 111, 2: 64, 3: 20, 4: 12, ≥ 5: 25) | 553 |
| Yeni hatanın sınıfı (değişiklik sayısı) | `deger_tip_uyusmazligi` 229, `cagri_tip` 14 |
| Aynı zamanda hata GİDEREN değişiklik (giderilen hata) | 44 (60) |
| Dosya: taban geçer → ürünün yazdığı kalır | **17** (T-1'in öntanımda XTRIDE'ın kırdığı 17 dosya) |
| Dosya: taban da kalır (başka nedenle) | 146 |
| Taban geçen 17 dosyadaki değişiklik: hakem tutarsız | 17 / 17 |
| Hakemin tutarlı bulduğu 18 değişiklik: tabanı geçen dosyada | 0 |

**Kural ↔ hakem (kullanım ölçütüne giren 223 değişiklik; 27 `ulong` → işaretçi T-1'in isabet tablosunda elenir):**

| | hakem tutarlı | hakem tutarsız |
|---|---|---|
| kural tutarlı | 17 | **0** |
| kural tutarsız | 1 | 205 |

Uyuşma 222 / 223 = **0,9955**. Tek ayrışma tutucu yönde (kural öneriye indiriyor, hakem geçiriyor): Debian tmux'ta `lVar = 0; lVar = FUN_…(lVar, …);` biçimi (çağrının dönüş tipi kuralın göremediği önsözden işaretçi çıkıyor). Kuralın tutarsız bulduklarında neden: atama 188, başka kullanım 18.

Tutarlı 18 değişikliğin ortak biçimi: değişken işlevde hiç atanmıyor (`in_x4`, `extraout_x18`, `local_170`: giriş yazmacı ya da ilklenmemiş yığın yeri) ve yalnız `*(T *)(v + k)` tabanı olarak kullanılıyor. Atanan her `long` yerelin en az bir tamsayı ataması var; bu yüzden tutarlı pay küçük ve küçük kalması bekleniyor.

## 3. Adaylar

**(A) Tutarlıysa bildirime, değilse öneriye.** Kuralın tutarlı bulduğu tip bildirime yazılır; öbürü `xtride_tip_onerileri*.json`'a öneri olarak iner (T-1'in düzeneği; neden alanı `kullanim`). Decompile gövdesine dokunulmaz.

**(B) Tipi koru, tutarsız kullanıma dönüşüm ekle.** Bildirim işaretçi kalır; her tutarsız kullanıma açık dönüşüm yazılır (`v = (void *)(*(long *)(ctx + 8));`, `x = (long)buf - (long)v;`). Decompile gövdesine dokunur.

**(K) XTRIDE'ı kapat** (bugünkü tek çare; kıyas tabanı).

| | (A) | (B) | (K) |
|---|---|---|---|
| Bildirimde kalan tip, öntanım (250) | 17 (ölçüldü: kural) | 250'ye kadar | 0 |
| Öneri kaydına inen, öntanım | 233 (206 kullanım + 27 isabet tablosu) | 0 | kayıt yok (bilgi kaybolur) |
| Gövdeye yazılan dönüşüm, öntanım | 0 | ≥ 553 yer (ölçüldü: yeni hata sayısı; alt sınır) | 0 |
| K4P, öntanım (taban 1 945) | **1 962** (öngörü: 17 dosyanın 17'si; kural tutarlı ∧ hakem tutarsız = 0) | ≤ 1 962 (her yeni hata dönüşümle kapanırsa; TAHMİN) | 1 962 (T-1 ölçtü) |
| K5P, öntanım (taban 2 869) | 2 871 (öngörü) | ≤ 2 871 (TAHMİN) | 2 871 (T-1 ölçtü) |
| Bildirimde kalan tip, `a14` (4 105) | TAHMİN 120 – 600 (%3 – %15) | 4 105'e kadar | 0 |
| Gövdeye yazılan dönüşüm, `a14` | 0 | TAHMİN 7 000 – 12 000 yer (4 105 × ~2,4) | 0 |
| K4P, `a14` (taban 1 603) | TAHMİN 1 945 – 1 962 | ≤ 1 962 (TAHMİN) | 1 962 (T-1 ölçtü) |
| Korunan DOĞRU tip (bildirimde), `a14` | TAHMİN: 4 105'in %3 – %15'i × isabet | TAHMİN ≈ 4 105 × 0,94 | 0 |
| Decompile gövdesi değişir mi | hayır | evet (binlerce yer) | hayır |
| Ad hattı kapısı / K2 riski | yok (yalnız bildirim; `eski`'nin alt kümesi) | var: gövde metni ad kanallarının girdisi; her dönüşüm K2'nin kıyasladığı metni değiştirir | yok |

(B) hakkında ek olgu (ölçüldü, T-1 §3): (B)'nin dar bir biçimi ölçüm kolunda zaten var. K5 kolu (GK-DÖ1, `gerikurma/donusum`) derleyicinin `-Wint-conversion` tanısından yola çıkıp dar kuralın kabul ettiği tamsayı ↔ işaretçi geçişlerine açık dönüşüm yazıyor; `a14`'te K5P'nin düşüşü 34 dosya, K4P'ninki 342. Yani (B)'nin derlenebilirlik etkisinin çoğu K5 kolunda bugün de alınıyor; kalan 34 dosya dar kuralın kabul etmediği geçişler. Ama `a14`'ün önkoşulu K4P ile (dönüşümsüz kol) yazılı ve (B) K4P'yi ancak dönüşümü ürünün gövdesine yazarak onarır.

## 4. Seçim: (A)

Gerekçe:

1. **Önkoşul K4P'de ölçülüyor ve (A) onu gövdeye dokunmadan karşılıyor.** Öntanımda öngörü 17 / 17 dosya; kuralın "tutarlı" deyip hakemin "tutarsız" dediği değişiklik 0.
2. **(A) `eski` kipin alt kümesidir:** yazdığı her bildirim `eski` kipin de yazdığı bildirimdir, gövde aynıdır. Ad hattı ve K2 için yeni metin üretmez; geri alınması tek ayardır.
3. **Bilgi kaybolmaz:** öneriye inen tip köken kaydında, nedeni ve kuralın sürümüyle durur. (B) ileride yazılırsa girdisi bu kayıttır.
4. **(B)'nin kazancı sanıldığından küçük:** tip bildirimde `void *` olarak durur ama her atama ve tamsayı kullanımına dönüşüm yazılır; okura giden bilgi Ghidra'nın `long` bildirimi + `*(T *)(v + k)` dönüşümleriyle aynıdır ("bu değer adres olarak kullanılıyor"). Buna karşılık ≥ 553 (öntanım) / TAHMİN ~10 000 (`a14`) yerde gövde değişir.
5. **İki ölçüt ayrı kalır:** isabet (T-1'in tablosu) ve derlenebilirlik (kullanım tutarlılığı) ayrı kapılardır; yeni kip ikisini de ister.

Dürüst sınır: (A)'da bildirimde kalan tip payı küçüktür (öntanımda 17 / 250). (A), pratikte, jenerik adlı değişkenlerdeki XTRIDE tiplerinin büyük çoğunluğunu koddan öneri kaydına taşır. (K)'ye göre farkı: tutarlı azınlık bildirimde kalır ve öbür tipler kayıpsız kayda iner. "Bildirimde çok sayıda doğru tip" hedefi (A) ile karşılanmaz; o hedef (B)'nin, ayrı paketin işidir.

**Uygulama koşulu (gönderim hükmü 3):** hüküm 1, öntanımda XTRIDE'ın kırdığı 17 dosyanın 17'sinin (%100) geri geleceğini öngörüyor. `a14`'ün 342 dosyası için aynı düzenek geçerli (T-1: 342'sinin ilk hatası `deger_tip_uyusmazligi`, 4 105 değişikliğin hepsi `long` / `ulong` → işaretçi, yalnız XTRIDE kapatılınca 342 / 342 geri geliyor): öngörü ≥ %80 (TAHMİN %95 – %100; `a14` gövdeleri sayılmadan verilmiştir, ön kayıtta beklenti olarak durur). Koşul sağlanmış sayıldı; uygulama yapılır.

## 5. Kural (`xtride_typer.kullanim_tutarliligi`; sürüm `t2/1`)

Girdi: işlev dosyasının o anki metni (önce kabul edilen bildirimler yazılmış), değişkenin adı, yeni tip. Yorum ve dizgi içi örtülür; bildirim satırı kullanım değildir. Değişken tutarlıdır ⇔ en az bir kullanımı var ve HER kullanımı şu üç biçimden biri:

1. **Dönüşümlü toplamın tabanı:** `(T *)(v)`, `(T *)(v ± t₁ ± t₂ …)` ya da `(tamsayı tipi)(v ± …)`; parantezin üst düzeyi saf toplam (karşılaştırma, bit, kaydırma, atama, virgül yok), `v` ilk terim, öbür her terim kesinlikle tamsayı: sayı; tamsayı tipiyle bildirilmiş yerel / parametre; tamsayı dönüşümü (`(ulong)x`); çarpım (`i * 8`); bit işlemli parantez (`(n & 0xff)`); terimleri tamsayı olan parantez; gösterilen tipi tamsayı olan `*(long *)(…)`. Bilinmeyen terim (çağrı, dizi öğesi, bildirimi görülmeyen ad, işaretçi bildirimli ad) tutarsızdır (işaretçi + işaretçi geçersiz).
2. **Doğrudan dönüşüm:** `(T *)v`, `(ulong)v`.
3. **Sıfır ataması:** `v = 0;`.

Öbür her kullanım tutarsızdır: tamsayı ataması, çağrı sonucu ataması, karşılaştırma, çağrı argümanı, çıplak aritmetik, `return v`.

**Adım ölçeği (kuralın önlemi; davranış farkı ADAYI, sayısı ölçülmedi):** yeni tip 1 bayt adımlı değilse (`sqlite3_stmt *`, `sqlite3 *`; T-1: `a14`'te 25 değişiklik bu tiplerde) `v + k`'nin anlamı değişir: `long`'da `k` bayt ilerler, `T *`'da `k × sizeof(T)`; tip tamsa birim derlenir ama gösterilen adres farklıdır, tip eksikse derleme hatası verir. Kural bu tipte terimli toplamı tutarsız sayar (`adim_olcegi`). 1 bayt adımlı sayılanlar: `void *` (GNU uzantısı), `char *`, `uchar *`, `byte *`, `uint8_t *` ve `const` biçimleri; typedef çözülmez (`Bytef *` gerçekte 1 bayt adımlıdır ama tutarsız sayılır: tutucu). `eski` kip bugün böyle bir değişikliği kapısız yazar; kaç değişiklikte terimli toplam bulunduğu `a14` koşusunda sayılır (`kullanim_nedeni:adim_olcegi`).

**Sıra bağımlılığı:** dosyadaki adaylar XTRIDE'ın çıkarım sırasıyla tek tek karara bağlanır; kabul edilen bildirim metne yazılır, sonraki aday metnin o hâlini görür (kabul edilmiş değişken artık tamsayı terimi sayılmaz). Bir değişken başkasının toplamında taban olmayan terimse kendisi kural 1'den geçemez; bu yüzden iki kabulün birbirini bozduğu durum kurulamaz.

**Bilinen kör noktalar (tutucu yönde değil; ölçümle izlenir):** kural terimin tamsayı olduğunu bildirimden okur; aynı adın iç blokta farklı tiple yeniden bildirilmesi (Ghidra üretmez) görülmez. Makro yoktur. Kuralın "tutarlı" deyip derleyicinin kırdığı her örnek ön kayıtta sayılır.

## 6. Kip ve öneri kaydı

- `binary_reconstruction.tip_kapisi = "tutarli"` (yeni değer). Öntanım `"eski"` kalır; `eski` ve `olculmus` kiplerinin çıktısı bayt eşit (yeni dal yalnız `tutarli`'da çalışır).
- `tutarli` = `olculmus` ∧ kullanım tutarlılığı. Önce T-1'in isabet tablosu (`ulong->isaretci` geçmiyor: öneri, neden `olcum`), sonra kullanım kuralı (geçmeyen: öneri, neden `kullanim`, kuralın hükmü ve sürümü kayıtta).
- Öneri dosyası T-1'inkiyle aynı (`reconstructed/xtride_tip_onerileri[_iterN].json`, şema `t1_xtride_tip_onerisi/1`); `tutarli` kipte üç ek alan: `kullanim_kurali`, `kullanim_onerisi`, `bildirime_yazilan`. `olculmus` kipin kaydı değişmez.
- GK-AD4'ün ad önerisi satırları ayrı dosyadadır (belge bloğu); tip önerisi kaydı ad önerisiyle aynı kayıtta çakışmaz (test: hüküm 7).
- `karadul/config.py` alanın değerini denetlemiyor (denetim `tip_kapisi_kipi`): yama gerekmiyor.

## 7. Ölçüm planı

1. Yeniden oynatma (Ghidra'sız): öntanım tabanından gölge kökler (`oynat`: son çıktıda öneriye inen bildirimler geri alınır) → K4P / K5P. Öykünmenin sağlaması: `kapali` gölgesi T-1'in gerçek XTRIDE-kapalı koşusunun sayılarını (1 962 / 2 871) vermeli.
2. Küçük sınama: htop ve cat ürün koşusu (`a14` ve `a14` + `tutarli`).
3. S8 ürün koşusu, dört kol: öntanım (`ANA/s8_taban_46847c4f`) ↔ öntanım + `tutarli`; `a14` (yeniden koşulur: T-1'in ağacı silinmiş) ↔ `a14` + `tutarli`.
4. `a14` tabanında hakem + kural (4 105 değişiklik): tutarlı pay, uyuşma, "doğru ama kırıyor" 79 değişikliğin sınıfı (T-1'in DWARF yargısıyla ad eşlemesi).
5. Kalanların isabeti (DWARF, Debian 7), ad hattı kapısı, bayt eşitliği, mutasyon, tam takım.
