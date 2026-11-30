# K1 karşılaştırıcısının bağımsız incelemesi (A-45 madde 3)

**Tarih:** 2026-11-30 (ana oturum). **İncelenen:** `karadul/reconstruction/gerikurma/karsilastir_komut.py`, main `98462fd7` (sha256 `0dead860…`; GK-D'nin son sürümü). **Neden:** A-45: "N1'de 0" bir kusurun yokluğunu göstermez; K1 hiçbir çıktıya etiket yazmadan önce kabul yolları bağımsız bir incelemeden geçer.

## Yöntem

İki ayrı model ailesi, birbirinin sonucunu görmeden:

1. **Ana oturum (Mythos):** dosyanın 1 144 satırı baştan sona okundu; şüpheli üç yolun A kümesinde kaç kabulü taşıdığı ölçüldü (aşağıda).
2. **Astra (GPT-6.2, `high`; codex-consultant ajanı, salt okur):** üç parça hâlinde okudu; üç yanlış kabul yolunu kendi yazdığı küçük C dosyalarından derlenen nesnelerle gösterdi.

Astra'nın gösterdiği sekiz durum ana oturumca yeniden üretildi (`zsh /tmp/codex-28364-1796022419-deneme/yeniden_uret.sh`; yalnız derler, bağlar ve okur; hiçbir çıktı çalıştırılmaz): sekizi de `Hukum(hukum='geçti', neden='bayt eşit')`. `/tmp` kalıcı değildir; kaynaklar aşağıda yazılıdır ve GK-D3 bunları teste çevirir.

## Hüküm

**K1'in bugünkü sürümü etiket yazamaz.** Davranışı farklı iki işlev için `geçti` veren üç yol gösterildi; ikisi ürün yolunda (`bayt_es_bagli`) da geçiyor. Bugünkü ölçülmüş sayılar ise sağlam: A kümesinde `geçti` alan 438 işlevin hiçbiri bu yollardan geçmiyor (aşağıda). Onarım paketi: **GK-D3** (`2026-11-23_dalga1/gonderim/GKD3.md`).

## Gösterilen yanlış kabul yolları

| No | Yol | Örnek (ikisi de `geçti` alıyor) | Kip |
|---|---|---|---|
| **İ-1** | Veri hedefinin içeriği başvurunun gösterdiği noktadan başlıyor; nesnenin **önü** karşılaştırılmıyor (`_icerik` 420–452; OZEL'de ek 0'a çekiliyor 474–475, 486–491; `esle` 995–1004) | `static const int tab[4] = {1,2,3,4}` ↔ `{9,9,3,4}`, işlev `return &tab[2]`; `"abcdef" + 2` ↔ `"XYcdef" + 2`. Derleyici eki başvuruya katlıyor; karşılaştırılan içerik iki tarafta aynı kuyruk | nesne ↔ nesne (Mach-O, ELF) **ve** nesne ↔ bağlı ikili |
| **İ-2** | ELF'te geniş dizgi bölümleri (`.rodata.str2.2`, `.rodata.str4.4`) ilk sıfır **baytında** kesiliyor (332–333, 428–432) | `L"AB"` ↔ `L"AC"`, `u"AB"` ↔ `u"AC"`: içerik iki tarafta `41 00` | nesne ↔ nesne (ELF); bağlı kipte aynı kısa içerik kullanılıyor (okumayla; bağlı ELF üretilemedi) |
| **İ-3** | İçe aktarılan ad eşlemesi `_X` ile `X`'i aynı sayıyor (`_yuva_es` 949: `yuva == ad or yuva == onek + ad`) | aday `_exit(3)` ↔ özgün `exit(3)`; aday `_tolower(c)` ↔ özgün `tolower(c)` | nesne ↔ bağlı ikili (Mach-O; **ürün yolu**) |

İ-1 ve İ-3'ü ana oturum da okumayla bulmuştu; İ-2 yalnız Astra'nın bulgusu.

## Okumayla bulunan, nesneyle gösterilmeyen yollar

Çoğu derleyici çıktısında beklenmez (el yazımı derleme dili, öntanım dışı bayrak); yine de kabul yönündedir.

| No | Yol | Kaynak |
|---|---|---|
| İ-4 | ELF'te yalnız `SHT_RELA` okunuyor (346); `SHT_REL`, `SHT_CREL`, `SHT_RELR` sessizce atlanıyor: başvurular maskelenmez, hedefleri karşılaştırılmaz | Astra |
| İ-5 | İşlev sonunda sonlandırıcı denetimi yok: son komutu `ret` / `b` / `br` / `brk` olmayan işlev sıradaki koda düşer ve o kod karşılaştırılmaz. Ürün yolunda ek biçimi: Ghidra bir çağrıyı "dönmez" sayıp gövdeyi orada kesmişse aday da orada biter | ikisi de |
| İ-6 | `disari_dal` (753–778) yalnız `b` / `bl` / `b.koşul` / `cbz` / `tbz` ailesine bakıyor; başvuru kaydı taşımayan `adr` ve `ldr` (değişmez havuzu) işlev dışını gösterebilir | ikisi de |
| İ-7 | Bağlı kipte sayfa ↔ sayfa içi eşleşmesi hedef / ad eşitliğiyle kuruluyor (1033–1069); `add` / `ldr`'nin taban yazmacının eşleşen `adrp`'nin hedef yazmacı olduğu ve sayfanın beklenen adresin sayfası olduğu ayrıca denetlenmiyor | Astra |
| İ-8 | `_elf_yuvalar` (389–393) `GLOB_DAT` / `JUMP_SLOT` ekini atıyor; saplama taraması (961–972) `br`'den sonra durmuyor, `ldr` tabanını denetlemiyor | Astra |
| İ-9 | Yazılabilirlik: `Hedef` yazılabilirlik taşımıyor; yalnız içerikle eşlenen (OZEL, `sifir`) yazılabilir iki ayrı nesne "eş" çıkar. Mach-O'da yazılabilirlik kesim adıyla belirleniyor (243): `__AUTH` ve özel kesimler salt okunur sayılıyor | ikisi de |
| İ-10 | `komut_eş` (A-45 gereği kapalı): objdump bölüm tabanı ada göre ilk eşleşmeden (584); komut metni yokken bayt eşitliği yetiyor (861–864); SVE / `ld64b` yazmaç kullanımları görünmüyor | Astra |

İ-10 onarılmaz, kayıtta kalır: `komut_eş` bir gün açılırsa önce bu üç madde kapatılır.

## Bugünkü sayılar etkileniyor mu? (ana oturumun ölçümü)

Betik: `scripts/arge/gerikurma/k1_kabul_yollari.py` (çıktı `ANA/dogrulama/k1_inceleme/kabul_yollari.json`; salt okur; `GKD/ana_dogrulama_aday`'ın nesnelerini ve özgün ikilileri yeniden karşılaştırır, her başvurunun hangi kabul yolundan geçtiğini sayar). Girdi: A kümesinin `geçti` alan bütün işlevleri.

| | mac/tmux | Debian (7 ikili) |
|---|---|---|
| `geçti` (yeniden karşılaştırmada aynı) | 254 / 254 | 184 / 184 |
| İ-1: ekli özel veri hedefi taşıyan başvuru | 0 | 0 |
| İ-3: `yuva == önek + ad` dalından geçen başvuru | 0 | 0 (ELF'te önek boş; iki dal aynı) |
| `yuva == ad` dalından geçen işlev | 1 (`_bzero`) | 10 (`strcmp`, `free`, `malloc`, `mkstemp`) |
| İ-5: son komutu `ret` / `b` olmayan işlev | 0 (`ret` 194, `b` 60) | 0 (`ret` 154, `b` 30) |
| Başvuruların kabul yolu | ad haritası 71, addan adres 53, dizgi içeriği 18, yuva 1 | addan adres 26, ad haritası 3, yuva 10, dizgi içeriği 1 |

**Sonuç:** 28 Kasım'ın K1 sayıları (mac 254, Debian 184) gösterilen üç yolun hiçbirine dayanmıyor. Tek etkilenen işlev mac/tmux'taki `_bzero` çağıranıdır ve nedeni İ-3'ün düzeltmesidir (aşağıda).

## İ-3'ün arkasındaki asıl mesele: içe aktarılan adların yazımı

Mach-O çıktısında ürün içe aktarılan işlevleri **simge adıyla** yazıyor (`_printf(…)`, `___error()`; `src/import_thunks/`). C'de `_bzero` tanımlayıcısı derlenince `__bzero` simgesine bağlanır; özgün ikili `_bzero` simgesini çağırır. Yani aday, yeniden derlendiğinde özgünün çağırdığı işlevi **çağırmaz**. K1 bunu `yuva == ad` dalıyla "çıktının kendi ad düzeninde eş" sayıyordu; çoğu adda zararsız görünür ama `_exit` / `exit`, `_tolower` / `tolower`, `_setjmp` / `setjmp` gibi iki biçimi de kitaplıkta bulunan adlarda yanlış kabuldür.

- **K1'de (GK-D3):** ham simge adı karşılaştırılır (`yuva == hedef.ad`); iki yönlü kabul kalkar. Beklenen etki: mac/tmux 254 → 253.
- **Üründe (GK-H'nin girdisi; bu pakette yapılmaz):** önsöz, Mach-O'da içe aktarılan adı simgeye bağlayan bildirim üretmelidir (`__asm__("_bzero")` etiketi ya da adın C biçimine çevrilmesi). Dikkat: çıktı aynı adla taslak işlev de **tanımlıyor** (`import_thunks`); etiket tanımın simgesini de değiştirir ve bağlamada kitaplık simgesiyle çakışır. Çözüm B2'nin (bağlama ve simge mutabakatı) tasarım kalemidir.

## K1'in `geçti` hükmünün dayandığı varsayımlar (etikete yazılacak)

Bayt eşitliği şu koşullar altında "aynı davranış" demektir; hiçbiri bugün belgede tek yerde yazılı değildi:

1. **Ad haritası:** adayın başvurduğu her ad, çıktının ad haritasının o ada verdiği özgün adresi gösterir. Aynı adı taşıyan iki işlev varsa ad haritadan düşer (`k1_olc.py` 289–296; ölçüldü: mac 1, Debian ikili başına 63–239 çakışan ad).
2. **Çağrılan:** çağrılan işlevin kendisi karşılaştırılmaz; hüküm "çağrılanlar aynı davranıyorsa bu işlev aynıdır" hükmüdür (işlev içi eşdeğerlik).
3. **İşlev sınırı:** özgün işlevin boyutu Ghidra'nın işlev gövdesinden gelir; gövde eksik kesilmişse karşılaştırılan yalnız o kesittir (İ-5 bunun için).
4. **Genel verinin ilk değeri:** adla / adresle eşlenen veri simgesinin içeriği karşılaştırılmaz (ürün yolunda aday veriyi tanımlamaz, yalnız bildirir).
5. **Profil çokluğu:** beş derleme düzeyinden biri geçerse işlev geçer; ölçülen hata oranı bu kümeyle birlikte geçerlidir.

## Kararlar (ana oturum; A-18, A-40)

1. K1, GK-D3 main'e girip dondurulmuş kümeler ve A kümesi yeniden ölçülene kadar hiçbir çıktıya etiket yazmaz (A-45'in devamı).
2. GK-D3'ün kalemleri İ-1 … İ-9; İ-10 kayıtta kalır.
3. İçe aktarılan adların simgeye bağlanması GK-H'nin gönderim metnine kalem olarak girer.
4. Yukarıdaki beş varsayım GK-I'nin etiket şemasına "kanıtın koşulları" alanı olarak girer.

## Yeniden üretme kaynakları (GK-D3 teste çevirir)

```c
/* İ-1 */  static const int tab[4] = {1, 2, 3, 4};      /* öbür taraf: {9, 9, 3, 4} */
           const int *f(void) { return &tab[2]; }
           const char *s(void) { return "abcdef" + 2; }   /* öbür taraf: "XYcdef" + 2 */
/* İ-2 */  const int *w(void) { return (const int *)L"AB"; }            /* öbür taraf: L"AC" */
           const unsigned short *u(void) { return (const unsigned short *)u"AB"; }   /* u"AC" */
/* İ-3 */  _Noreturn void exit(int); int tolower(int);     /* özgün (dylib olarak bağlanır) */
           void g(void) { exit(3); }  int t(int c) { return tolower(c); }
           _Noreturn void _exit(int); int _tolower(int);   /* aday (nesne) */
           void g(void) { _exit(3); } int t(int c) { return _tolower(c); }
```

Derleme: `clang -c -O2 -std=c11 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks` + `--target=arm64-apple-macos` ya da `--target=aarch64-unknown-linux-gnu -ffreestanding -mbranch-protection=standard`; özgün taraf `-dynamiclib` ile bağlanır. Hiçbiri çalıştırılmaz.

## Sonuç: GK-D3 (2026-11-30; main `d594a21f`; karşılaştırıcı sha256 `8b7c656d…`)

Onarım paketi GK-D3 dokuz kalemi (İ-1 … İ-9) kapattı; ana oturumca bağımsız doğrulandı (`ANA/dogrulama/gkd3/`, `GKD/ana_dogrulama_gkd3/`):

| Denetim | Sonuç |
|---|---|
| Astra'nın özgün sekiz nesnesi (ajanın testlerinden bağımsız; `/tmp/codex-28364-…-deneme`) | 8 / 8 `geçmedi`; aynı nesne kendisiyle `geçti` |
| `tests/test_gk_d_k1.py` | 149 geçti (83 → 149) |
| Mutasyon (`mutation_specs_gk_d.json`) | 65 / 65 öldü (34 eski + 31 yeni) |
| Sınama kümesi (sqlite3, redis) | N1 0 / 740, N2 0 / 218; P(c) 1 895 / 2 200 |
| Geliştirme kümesi (tree, libzstd) | N1 0 / 707, N2 0 / 142; P(c) 1 510 / 1 655 |
| Ek küme (kör noktasız) | N1 0 / 1 098, N2 0 / 283; P(c) 2 364 / 2 755 |
| A kümesi (10 316 kayıt, önceki koşuyla işlev işlev) | mac 254 → 253, Debian 184 → 184; değişen tek işlev mac/tmux `FUN_1000a3da8` (`_bzero` çağıranı; İ-3); **yeni `geçti` 0** |

**Bedel:** "işlev sonlandırıcıyla bitmeli" kuralı (İ-5) aynı derlemenin çiftlerinde `geçti`'yi düşürüyor: sınama 297 / 2 200 (%13,5), geliştirme 145 / 1 655 (%8,8), ek 383 / 2 755 (%13,9). Hepsi dönmez bir çağrıyla biten işlev ya da soğuk parça. A kümesinde etkisi 0 (bugün geçen işlevlerin hepsi `ret` ya da `b` ile bitiyor). Kural gevşetilmedi.

**Açık kalanlar (küçük ek paket; etiketten önce):**

1. İ-5 için "belgeli dönmez hedef" kabulü: son komut `bl` ise ve hedefi GK-KT'nin `DONMEYEN_ADLAR` kümesindeki bir içe aktarımsa işlev sonlandırıcıyla bitmiş sayılır. Yeni bir kabul kuralıdır: ayrı ön kayıt ve N1 ölçümü ister.
2. arm64e saplamaları (`adrp` + `add` + `ldr`): saplama çözücüsü aradaki `add`'i hesaba katmıyor (GK-D3'ün okurken gördüğü yol). Mach-O'da saplama adı önce dolaylı simge çizelgesinden geldiği için bugün tetiklenmiyor; çözücü, `adrp` ile `ldr` arasında sayfa yazmacını değiştiren komut görürse `None` dönmeli.
3. İ-10 (`komut_eş`): kapalı; açılırsa önce kapatılır.

**Karar (A-48):** K1'in inceleme kapısı geçildi. `bayt_eş` kanıtı, yukarıdaki beş varsayım "kanıtın koşulları" olarak etikete yazılmak kaydıyla etiket yazabilir; etiketin kendisi GK-I'nin şemasıyla gelir (bugün hiçbir çıktıya etiket yazan kod yok).
