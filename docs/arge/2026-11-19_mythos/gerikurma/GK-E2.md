# GK-E2 — öykünmenin ürün yolu ve gerçek adaylarda ilk ölçüm (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE2.md`; bağlayıcı tasarım `GK-E_ON_TASARIM.md` §9 (A-46, A-47). Sert son 2026-11-30 14:15. K2 damga yazmaz: `fark_yok` bir kanıt satırıdır, "eşdeğer" demek DEĞİLDİR.

## Künye

- Dal: `worktree-agent-a2a852106d18261f6`; taban: `98462fd7`'den `git merge --ff-only 848aefa4` (HEAD `848aefa4`).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE2/` (+ aday derlemesi `GKD/gke2_aday/`).
- Python `/opt/anaconda3/bin/python`, pyghidra 3.0.0; Ghidra `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`; `PYTHONDONTWRITEBYTECODE=1`. `karadul.__file__` worktree'nin kodu.
- Başlangıç 11:46. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. **Hiçbir ikili ya da nesne işlemcide çalıştırılmadı:** özgün ikili yalnız okundu (`Nesne`), yüklenmedi, hata ayıklayıcıya bağlanmadı; işlevler yalnız `PcodeEmulator`'da yorumlandı. Öykünme koşuları Ghidra kuyruğundan (`GKE2 …`).

## Sıra 1 — özgün görüntünün yüklenmesi (commit `ef430ed6`)

`karadul/reconstruction/gerikurma/goruntu.py` (saf Python; ikili yalnız okunur).

- **Adres:** öykünücü adresi = Ghidra adresi (ELF PIE: sanal adres + 0x100000; Mach-O: sanal adres). Çıktının `// Address` başlıkları ve `FUN_…` adları doğrudan öykünücü adresidir.
- **Sınıflar:** kod (metin + saplama), salt okunur (Mach-O `__TEXT` verisi + `__DATA_CONST`; ELF salt okunur + RELRO `.got`, `.data.rel.ro`, `.dynamic`, `.init_array`, `.fini_array`), yazılabilir veri (`__DATA`, `.data`, `.bss`; sıfır dolu sıfır). Kod ve salt okunura yazma tuzak. Sayfa ilk erişimde yazılır (komut çekimi için de).
- **Yeniden yerleştirme — seçilen yol:** ELF'te `.rela.dyn` + `.rela.plt` uygulanır (RELATIVE → ek + fark; GLOB_DAT / JUMP_SLOT / ABS64 → tanımlı simgede adres + ek, tanımsızda içe aktarılan adın ortak yapay adresi + ek; başka tür → yuva çözülemeyen). **Mach-O'da zincirli düzeltmeler çözüldü** (`LC_DYLD_CHAINED_FIXUPS`; `DYLD_CHAINED_PTR_64` ve `_64_OFFSET`, içe aktarma biçimi 1–3; ≈ 15 dakika, 40 dakikalık sınırın içinde). arm64e biçimleri ve eski `LC_DYLD_INFO` bağlama kodları çözülmüyor: o sayfalardan okuma `hükümsüz` ("yeniden yerleştirme gerektiren veri").
- **Pay (ölçüm köklerindeki sekiz ikili):** çözülemeyen yuva **0**, sayfa **0**. mac/tmux 6 225 düzeltme (5 993 yeniden konumlama, 232 bağlama; yeniden konumlamaların hepsinin hedefi görüntünün içinde), debian/cat 118, debian/zstd 612.
- Saplama girişi: `adrp` ile ya da `bti c` + `adrp` ile başlayan sözcük (ELF PLT'de ara sözcükler giriş sayılmaz).

## Sıra 2 — ürün yolu çözücüsü (commit `46778198`) ve motor (commit `b1da4f2f`)

- `UrunCozucu` (`yerlestir.py`): program adı adres taşıyan addan (`kk.addan_adres`) ya da ad haritasından (çakışan ad düşer); içe aktarılan ad HAM simge eşitliğiyle (İ-3) özgünün saplamasına (çağrı), GOT yuvasına (GOT üstünden erişim; içeriği adın yapay adresi) ya da yapay adrese (veri); eşlenemeyen → `hükümsüz: yerleştirme: içe aktarılan ad eşlenemedi`. Değişmez veri özgünün salt okunur veri bölgelerinde tek yerdeyse oraya; değilse kopya (kopyanın adresi gözlenebilire ulaşırsa `hükümsüz`).
- Motor (`oykun.py`): özgün görüntü belleği; özgün tarafta gövde dışına doğrudan dal, adayın da başvurduğu çağrılan girişi değilse görüntüde sürer; yazılabilir görüntü verisi devir 0'da ilk değer, çağrıdan sonra tembel; kuyruk çağrısı kuralı (`KUYRUK_CAGRI_KURALI`; dar, ön kayıt §2); kapsam kaydı (`CiftHukmu.kapsam`).
- Test: `tests/test_gk_e2_urun_yolu.py` (commit `11d41d6a`). Ölçüm betiği `scripts/arge/gerikurma/k2_aday_olc.py` (commit `eba66376`; derleme `cift_kumesi.derle` üstünden, betik süreç başlatmaz).

## Sıra 3 — ön kayıt (commit `981ceda2`)

`GK-E2_on_kayit.md`: sabitler, K2 profili ve bayraklarının ölçümü, kurallar, E1–E7.

## Sıra 4 — Ölçüm 1: iç tutarlılık (12:06 – 12:09; `GKE2/ozet/olc1_{10,100,100_2}.json`)

Kod: ön kayıttaki commit'ler (değişmedi). K1'in `geçti` verdiği işlevler, K1'in geçtiği ilk profilin GK-D nesnesiyle.

| Grup | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` (neden) |
|---|---|---|---|---|---|
| ilk 10 — mac | 10 | 0 | 0 | 10 | 0 |
| ilk 10 — Debian | 10 | 0 | 0 | 10 | 0 |
| **100 — mac/tmux** | 100 | **0** | **0** | 94 | 6 (bütçe: adım 3, değişmez veri kopyası 2, SIMD 1) |
| **100 — Debian (7 ikili)** | 100 | **0** | **0** | 98 | 2 (SIMD 1, değişmez veri kopyası 1) |

- **E1 tuttu (`fark_var` 0 / 200), E2 tuttu (`fark_var_arayuz` 0), E3 tuttu** (mac %6, Debian %2; ama en büyük neden mac'te bütçe: adım 3, kopya 2 — "en büyük neden kopya" kısmı **tutmadı**), **E4 tuttu:** iki koşunun hüküm imzası birebir (`dd8077ad7bf0225d…`).
- Süre / çift: ortanca 0,17 sn, %95 0,34 sn, en çok 1,58 sn (yük altında: `getloadavg` 6,4 / 7,7 / 7,4; ikinci koşu 7,7 / 7,8 / 7,4). Toplam 51,5 sn ve 46,6 sn (JVM açılışı dahil).
- Çözüm yolları (başvuru sayısı): mac ad haritası 32, adres taşıyan ad 20, değişmez veri kopya 9 (hepsi "özgünde birden çok"), tek yer 3; Debian adres taşıyan ad 11, içe aktarılan ad 3, ad haritası 2, kopya 1. Debian'ın K1 kümesi çoğunlukla ≤ 8 komutluk, başvurusuz işlevler: Ölçüm 1 içe aktarılan ad yolunu Debian'da yalnız 3 başvuruyla sınadı.
- `fark_yok`'larda kapsam (iki taraf aynı; aday = özgün baytları): mac komut ortanca 1,0 (79 / 94 tam, en az 0,32); koşullu dal / seçim içeren 31 işlevde iki yön ortanca 0,5 (14 / 31 tam). Debian 98 / 98 komut tam; koşullu içeren 14 işlevin 14'ünde iki yön görüldü.
- Hüküm: Ölçüm 2'ye geçilir.

## Sıra 5 — kuyruk çağrısı kuralı ve kapsam kaydı

Sıra notu: kural ve kapsam kaydı motorla birlikte, ön kayıttan ÖNCE yazıldı (commit `b1da4f2f`) ve ön kayıtta tanımlandı (§2); Ölçüm 1 ve 2 bu kodla koşuldu. Gönderimin sırasından (5 Ölçüm 1'den sonra) bu kadar sapıldı; ölçülen kod ön kayıttakidir.

- **Kural (dar):** `i`. olay bir izde `kuyruk X`, öbüründe `çağrı X`; iki izde de ardından yalnız `dönüş`; çağrı tarafında aradaki çerçeve dışı yazma yok ve dönüş yazmaçları (x0, x1, v0) çağrının yapay dönüşüyle aynı → olay türü eş. Her dalının testi `test_kuyruk_cagri_kurali_dar` (eş; farklı hedef; aradaki yazma; dönüş değeri farklı; araya olay; ikisi de çağrı / kuyruk değil; kural kapalı) ve motorda `test_kuyruk_cagri_kurali_motorda` (−O1 `b _g` ↔ −O0 `bl _g` + dönüş: açık `fark_yok`, kapalı kanal a).
- **N1'e etkisi (12:12 – 12:14; `GKE2/ozet/n1_kural.json`; GK-E1'in tree kümesi, 90 mutant × −O1 / −O2 = 180 hücre):** kapalı `fark_var` 73 / arayüz 23 / `fark_yok` 51 / `hükümsüz` 33; açık **birebir aynı**; değişen hücre **0**. **E5 tuttu.** Kapalı sayılar GK-E1'in 100 işlevlik ölçümünün N1 satırıyla aynı: motor değişiklikleri nesne ↔ nesne kipinde N1'in hükmünü değiştirmedi.
- **Kapsam kaydı:** `CiftHukmu.kapsam` = iki tarafın `komut` (gövdede yürütülen komut payı) ve `dal` (koşullu dal / seçimlerden iki yönü görülen pay; koşullu yoksa boş). Seçimlerin yönü komut yürümeden NZCV'den (`kosul_degeri`), dalların yönü sonraki sayaçtan. Hükmü değiştirmez.

## Sıra 6 — Ölçüm 2: gerçek adaylar (12:09 – 12:12; `GKE2/ozet/olc2_{10,100,100_2}.json`)

Aday derlemesi (12:03; `GKE2/derle_k2.json`): örneklemin 200 birimi K2 profiliyle, 200 / 200 derlendi, fazla metin simgesi 0; nesneler `GKD/gke2_aday/<çıktı>/obj/` (12,5 sn).

| Grup | çift | `fark_var` (kesin kanal) | `fark_var_arayuz` | `fark_yok` | `hükümsüz` (neden) |
|---|---|---|---|---|---|
| ilk 10 — mac | 10 | 1 | 1 | 8 | 0 |
| ilk 10 — Debian | 10 | 4 | 1 | 4 | 1 |
| **100 — mac/tmux** | 100 | **7** (a 7) | **12** (b 7, d 5) | **75** | **6** (bütçe: adım 3, SIMD 2, içe aktarılan ad eşlenemedi 1) |
| **100 — Debian (7 ikili)** | 100 | **25** (a 25) | **28** (d 18, b 10) | **34** | **13** (bütçe: adım 5, SIMD 5, değişmez veri kopyası 3) |

- Wilson %95: mac `fark_var` %3,4–%13,8, `fark_yok` %65,7–%82,5; Debian `fark_var` %17,6–%34,3, `fark_yok` %25,5–%43,7.
- **Belirlenimcilik (E7 tuttu):** iki koşunun hüküm imzası birebir (`2761679643a5cfec…`).
- Süre / çift: mac ortanca 0,22 sn (%95 0,56), Debian 0,18 sn (%95 0,71; en çok 1,43); toplam 53,1 ve 51,3 sn (yük altında: 5,2 / 6,8 / 7,1).
- Çözüm yolları (başvuru): mac adres taşıyan ad 77, ad haritası 58, değişmez veri tek yer 6; Debian adres taşıyan ad 119, içe aktarılan ad (ham eşitlik) 70, değişmez veri tek yer 39, ad haritası 9, kopya 3. **mac'te içe aktarılan ad yolu hiç kullanılmadı:** çıktının `import_thunks` birimleri içe aktarılan işlevleri saplama adresiyle başlık olarak yazıyor (`___assert_rtn` → `1000a74a0`), ad haritası onları saplamaya çözüyor (K1'in `BagliCozucu.esle`'siyle aynı sıra: ad haritası yuvadan önce). İ-3'ün ham eşitlik kolu mac'te bu örneklemde yalnız bir `hükümsüz` üretti.
- **`fark_yok`'larda kapsam** (özgün taraf; aday tarafı yakın): mac komut ortanca 0,93 (çeyrekler 0,50 / 1,0; 34 / 75 tam; en az 0,06), iki yönlü koşullu ortanca 0,60 (23 / 69 tam); Debian komut ortanca 1,0 (çeyrekler 0,56 / 1,0; 18 / 34 tam), iki yönlü ortanca 0,40 (7 / 22 tam). İki grupta toplam 25 `fark_yok` çiftinde komut kapsamı < 0,5: bu satırlar zayıf kanıttır (G-8 kapısı yok; yalnız kayıt).
- `fark_var_arayuz` (40): kanal d çoğunlukla `x1` (dönüş yazmacı olmayan; 15), `x0` üst / tam (7), `v0` (2); kanal b çağrılanın kullanmadığı argüman yazmacı (17). G-3 (arayüzün özgün ikiliden çıkarılması) bu sınıfın hedefi; bu pakette yok.

### `fark_var`'ların sınıflaması (32 çiftin hepsi; 13'ü elle incelendi)

İnceleme aracı `GKE2/incele/incele.py` (koşu kökünde; iki tarafın izi + çıktının C kodu + iki tarafın `objdump` dökümü, yalnız okuma); çıktısı `GKE2/incele/incele1.txt`. Elle incelenmeyenler aynı ayrıntı kalıbına göre sınıflandı (TAHMİN; aşağıda "kalıpla").

| Sınıf | Sayı (elle / kalıpla) | Örnek ve karşı örnek |
|---|---|---|
| **Gerçek decompile hatası** — dönüş değeri kayboldu (`void` imza), derleyici yan etkisiz döngüyü sildi | 2 (2 / 0) | mac `FUN_100026c48` (ikili ağaçta arama; özgün bulunan düğümü x0'da döndürüyor, çıktı `void`, aday tek `ret`). Girdi 0: x0 = 0x10, x1 = 0x7fa3e5554e06ebcf → özgün `ldr x0,[x0]` boş sayfa tuzağı, aday dönüş. Öbürü sort `FUN_0010d38c` (en uzun zincir sayısı dönüşü kayıp; girdi 2). |
| **Ürün / önsöz hatası** — `code` tipi işlev işaretçisi tanımlı (`typedef void (*code)(void)`: `out/src/include/types.h:16` ve GK-0 önsözü); Ghidra'nın `(**(code **)X)()` yazımı bir kat fazla çözülüyor, ilk argüman da aktarılmıyor | 4 (3 / 1) | sqlite3 `FUN_0010c720`: özgün `x0 = *(buf+0x20); br *(x0+0x98)`; aday `br **(*(buf+0x20)+0x98)`. Girdi 3 (x0 = x1 = 0x30080000): özgün kuyruk hedefi 0x301800b8 (x0 = 0x30580138), aday 0x30380030. Öbürleri sqlite3 `FUN_0010c6a0` (aday boş sayfa tuzağı ↔ özgün kuyruk), `FUN_0010c5a0`, tmux `FUN_0016fdc0`. |
| **Ürün / önsöz hatası** — GK-C önsözü veri adını dizi bildiriyor (`extern undefined1 DAT_00222a00[]`), çıktı onu skaler değer gibi kullanıyor (`DAT_00222a00 != 0`): dizinin adresi karşılaştırılıyor, hep doğru | 1 (1 / 0) | tmux `FUN_0018d270`: aday tek `ret`; özgün 8 bayt okuyup 0 ise `FUN_0018cb40`'a kuyruk dalı (adayın başvurmadığı hedef: özgün görüntüde sürdü, `getenv` çağırdı). Girdi 0. Çıktıdaki "OPAQUE_PRED: always-false — DEAD CODE" yorumu da yanlış. |
| **Derleme farkı** — yükleme sırası (C'de belirsiz değerlendirme sırası); iki taraf da tuzağa düşüyor, tuzak sınıfı farklı (boş sayfa ↔ eşlenmemiş) | 10 (2 / 8) | mac `FUN_1000a5d80`: girdi 0 (x0 = 0x10, x1 = 0x7fa3…): aday önce `[x0+0x10]` (boş sayfa), özgün önce `[x1+0x10]` (eşlenmemiş); ikisi de ilk komutta tuzak. Öbürü elle: sqlite3 `FUN_0010e7cc`. Motorun tuzak sınıfını gözlenebilir sayması (G-5) bunu kesin fark yapıyor. |
| **Motor modeli: dönmez çağrı** — özgünün derleyicisi çağrılanı dönmez saydı (`xalloc_die`, `__assert_fail`, `___assert_rtn`, `abort`, htop `fail`), çıktının bildirimi bunu taşımıyor; aday `b X` (kuyruk) ya da çağrıdan sonra devam ediyor | 15 (5 / 10) | debian/cat `FUN_001075e8`: özgün `bl 0x107780` gövdenin son komutu (`dönmez`), aday `b xalloc_die` (kuyruk + dönüş); girdi 3 (calloc'un yapay dönüşü 0). Gövde ortasında: zstd `FUN_0018af00` (özgün ilk `__assert_fail`'den sonra sıradaki bloğa, ikinci assert'e düşüyor; aday dönüş yolunda sürüp tuzağa düşüyor; girdi 7), htop `String_split`. Öbür elle: zstd `FUN_00105d2c`, mac `FUN_1000a736c`. |
| **Motor / çözücü hatası** (yükleyici, çözücü, yerleştirici kusuru) | **0** | 13 elle incelenen çiftin hiçbirinde iki tarafın komut ya da adres çözümü yanlış değildi. |

- **Sonuç:** 32 `fark_var`'ın 7'si adayın gerçekten farklı davrandığı satır (2 decompile, 5 ürün / önsöz); 25'i davranışça aynı olup modelin ayırdığı satır (10 yükleme sırası + tuzak sınıfı, 15 dönmez çağrı). Motor ya da çözücü hatası bulunmadı; ölçüm yenilenmedi.
- **"Dönmez çağrı" neden bu pakette düzeltilmedi:** düzeltme ya belgeli dönmez hedef tablosudur ya da "özgünün `bl X`'i gövdenin son komutuysa adayın `b X`'i eş" kuralıdır; ikisi de yeni KABUL kuralıdır (A-48: ayrı ön kayıt + N1). Ön kayıttaki dar kural bilerek bunu kapsamıyor.
