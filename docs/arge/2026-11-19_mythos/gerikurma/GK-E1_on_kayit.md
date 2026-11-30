# GK-E1 ön kaydı — K2 (öykünme) ilk dilimi: küçük sınama ve S1–S6

**Tarih:** 2026-11-30, ölçümden ÖNCE (bu commit). **Paket:** `docs/arge/2026-11-23_dalga1/gonderim/GKE1.md`. **Kod:** `karadul/reconstruction/gerikurma/{yerlestir,oykun}.py` (commit `16fe2476`, `c276daa9`), betik `scripts/arge/gerikurma/k2_kucuk_olc.py`. **Ana oturumun olasılık hükmü:** bilinmiyor (bu yol projede hiç denenmedi). Aşağıdaki beklentiler ajanın TAHMİN'idir; tutmayan silinmez, sonradan değişmez.

K2 bu pakette damga yazmaz (A-47). `fark_yok` bir kanıt satırıdır; "eşdeğer" ya da "sınandı" demek DEĞİLDİR.

## 1. Sabitler (kodda tek yer: `oykun.py` başı, `yerlestir.py` bellek düzeni)

| Ad | Değer |
|---|---|
| Girdi sayısı N | 64 (çift başına; iki taraf birebir aynı girdiyi alır) |
| Tohum | `K2_TOHUM = 20261130` (girdi tohumu `blake2b(tohum, "girdi", i)`) |
| Adım bütçesi | çalıştırma başına 5 000 yürütülen komut |
| Bellek bütçesi | çalıştırma başına 64 sayfa (4 KB; kod ve değişmez veri dışında dokunulan) |
| Süre bütçesi | çift başına 60 sn (duvar saati) |
| Örtüşme (G-6) | her 4 girdiden biri (`i % 4 == 3`): (x0, x1), (x0, x2), (x1, x2), (x2, x3) çiftlerinden biri aynı adresi (sırayla bir aynı adres, bir +8 kaydırılmış) gösterir |
| Karışım (x0–x7, çağrı dönüşü, tembel bellek sözcüğü) | 0: %8; 1: %8; −1: %6; küçük ±(2–16): %14; sınır değeri (0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 2^32, 2^63−1, 2^63, 2^64−1): %14; iki tarafın kodundaki anlık sabitler ±1: %14 (sabit yoksa işaretçi); üretecin 8 bölgesinden birini gösteren işaretçi: %26; 64 bit rastgele: %10 |
| v0–v7 | çift ya da tek duyarlıklı kayan değer (0, −0, 1, −1, 0,5, 2, 3, −2,5, 100, 1e−300, 1e300, ±∞, NaN, en küçük alt normal; dörtte biri koddaki sabitten); üst bitler sıfır |
| Öbür yazmaçlar | x8–x29 ve v8–v31 tohumdan 64 / 128 bit; x30 = dönüş adresi `0x7E000000`; sp = `0x70100000` |
| Çağrı etkisi | dönüş x0, x1 (karışım), v0 (kayan karışım) (girdi tohumu, çağrı sırası)'ndan; x2–x17, v1–v7, v16–v31 ve v8–v15'in üst 64 biti bozulur; x18 dokunulmaz; çerçeve dışı bellek "bilinmiyor" olur (sonraki okuma (tohum, çağrı devri, adres)'ten; birimin bu devirde yazdığı geçerli); çerçeveye dokunulmaz |
| Bellek düzeni | boş sayfa < 0x10000; kod 0x100000; dış adlar 0x4000000 (ad başına 64 KB); değişmez veri 0x8000000 (içerik anahtarlı); GOT 0xC000000; yazılabilir birim içi veri 0x20000000 (ad anahtarlı); üretecin bölgeleri 0x30000000 (8 × 1 MB, işaretçi bölge ortasına); çerçeve [0x70000000, 0x70100000); çağıranın alanı [0x70100000, +4 KB). Bunların dışı: tuzak (eşlenmemiş). Kod, değişmez veri ve GOT'a yazma: tuzak |

**Güvenilir komut kümesi (G-7; `GUVENILIR_KUME`, kodlama maskeleriyle tek yerde):** adr/adrp; toplama / çıkarma (anlık, kaydırmalı, genişletmeli, eldeli); mantık (anlık, yazmaç); geniş taşıma; bit alanı; extr; çarpma (3 kaynak: madd, msub, smulh, umulh, smaddl …); bölme (udiv, sdiv); değişken kaydırma; rbit / rev / clz / cls; koşullu seçim (csel ailesi); koşullu karşılaştırma (ccmp / ccmn); b, bl, b.koşul, cbz/cbnz, tbz/tbnz, br, blr, ret; nop; tamsayı ve kayan yazmaçlı yükleme / saklama (işaretsiz ofset, ölçeksiz, önce / sonra artırmalı, yazmaç ofsetli, değişmez, çiftli); kayan noktada (tek ve çift duyarlık) fmov (yazmaç, anlık, genel yazmaçla), fadd, fsub, fmul, fdiv, fcmp / fcmpe, fccmp, fcsel, fcvtzs / fcvtzu, scvtf / ucvtf. `paciasp`, `autiasp`, `bti` işlemsiz sayılır (yürütülmez, atlanır). **Dışarıda:** SIMD (vektör) işlemlerinin hepsi (`movi`, `dup`, vektör aritmetiği, ld1 / st1 …), fmax / fmin / fmaxnm / fminnm, frint, fcvt (duyarlık dönüşümü), fabs / fneg / fsqrt, fnmul, fma ailesi (fmadd …), yuvarlamalı ve sabit noktalı dönüşümler, atomik ve özel erişimli komutlar (ldxr / stxr, ldar / stlr, LSE), bariyerler, sistem komutları (mrs / msr, ipuçları), öbür işaretçi doğrulama komutları ve doğrulamalı dallar, ön getirme (prfm).

**Küme dışı komut kuralı (yorum):** komut, yürütülmeden önce sınıflanır; yürütülecek komut küme dışıysa çalıştırma `hükümsüz` olur ve çift `hükümsüz` olur. Yani "iki taraftan birinde küme dışı komut" **yürütülen** komut anlamında okundu: işlev gövdesinin tamamı durağan taranmadı, çünkü metin bölümündeki atlama çizelgeleri (bayt / yarım sözcük ofsetler) komut gibi çözülürse yanlış `hükümsüz` üretir. Bu okumada hiç yürütülmeyen bir küme dışı komut hükmü etkilemez (o kod gözlenmedi).

## 2. Hüküm kuralı

- Kanallar: (a) olay türü ve hedef kimliği dizisi (çağrı, kuyruk çağrısı, tuzak, dönüş); (b) çağrıdaki x0–x7, d0–d7 (yazmaç başına); (c) çerçeve dışı yazmalar (her olayda o olaydan önceki kesit; adres → bayt); (d) dönüşte x0, x0 alt 32, x1, x1 alt 32, v0 (128), v0 alt 64, v0 alt 32; (e) dönüşte x19–x29, sp, d8–d15.
- Girdiler sırayla (0 … 63) yürütülür; her girdide önce A, sonra B. **İlk `hükümsüz` çalıştırma ya da ilk (a) / (c) / (e) farkı hükmü verir** (`hükümsüz` ya da `fark_var` + karşı örnek girdinin dizini + ilk olay). Hiç biri yoksa: (b) ya da (d)'de fark → `fark_var_arayuz` (hangi yazmaç kayıtta), yoksa `fark_yok`.
- Yerleştirme hatası (simge yok, ayrılmış parça, desteklenmeyen başvuru, eşlenemeyen hedef) → `hükümsüz`.
- Tuzak (boş sayfa, eşlenmemiş adres, salt okunur yazma, `brk`, `udf`) gözlenebilir olaydır: iz orada biter ve karşılaştırılır.

## 3. Küme ve çiftler (A-42 küçük sınama; büyük ölçüm KOŞULMAZ)

Küme `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/kucuk/tree/kume.json` (= `GKD/ozet/kume_kucuk_tree.json`, birebir aynı): tree 2.2.1, tohumla seçilmiş 100 işlev, 90 mutant. İşlevler kümenin sırasıyla.

| Küme | Çift | 100 işlevde |
|---|---|---|
| P(c) | A/p ↔ B/p, p ∈ {O0, O1, O2, Os, O3} | 500 |
| P(a) | A/O0 ↔ A/O1, A/O1 ↔ A/O2, A/O2 ↔ A/Os, A/O2 ↔ A/O3 | 400 |
| P(b) | A/p ↔ G/p (clang ↔ gcc-16), p ∈ {O1, O2} | 200 |
| N1 | A/p ↔ mutant/p, p ∈ {O1, O2} | 180 (90 mutant) |

Sıra: önce ilk 10 işlev (ve onların mutantları) iki kez (belirlenimcilik: hüküm imzasının sha256'sı birebir), sonra 100 işlev bir kez. Koşular Ghidra kuyruğundan (`ghidra_kuyruk.sh GKE1 …`). P(a) / P(b)'de her `fark_var` ve `fark_var_arayuz` bir **yanlış ret**tir (çiftler gerçekte eşdeğer); betik bunları kanal ve sınıfla döker (satır içine alma, kitaplık / dış çağrı farkı, kuyruk çağrısı ↔ çağrı, tuzak farkı, çerçeve dışı yazma, korunan yazmaç, void dönüş, x0 üst 32 bit, x1, v0, argüman yazmacı x / d).

**Durma koşulu:** P(c)'de `fark_var` + `fark_var_arayuz` > 0 → motor belirlenimsiz ya da hatalı: DUR, nedeni ayır, 100'lük koşuya geçme.

## 4. Beklentiler (TAHMİN; ajanın)

Dayanak: duman sınamasında (küme dışı iki yapay C dosyası) çift başına 0,15–0,55 sn; tree işlevleri daha büyük ve çağrı yoğun.

| No | Sayı | Beklenti (TAHMİN, aralık) |
|---|---|---|
| H1 | Çift başına süre | ortanca 0,3–3 sn; %95'lik 2–30 sn (yük altında) |
| H2 | `hükümsüz` payı (bütün çiftler) | %15–%50; en büyük neden SIMD (küme dışı; -O2/-O3'te sıfırlama ve kopyalama), ikincisi bütçe |
| H3 | P(c) `fark_var` + `fark_var_arayuz` | **0** (kabul koşulu) |
| H4 | P(a) yanlış ret (`fark_var` + `fark_var_arayuz`) / hükümsüz olmayan | %50–%90; `fark_var` (kesin kanal) %10–%40 (satır içine alma, kitaplık çağrısı farkı); `fark_var_arayuz`'un çoğu (b) kullanılmayan argüman yazmacı ve (d) void dönüş |
| H5 | P(b) yanlış ret / hükümsüz olmayan | %70–%95 |
| H6 | N1 `fark_var` payı (hücre) | %20–%50; `fark_var` + `fark_var_arayuz` %40–%75; `fark_yok` %10–%40 (eşdeğer mutantlar + girdi kapsamı + G-1 / G-2 açıkları) |
| H7 | Belirlenimcilik | 10 işlevlik iki koşunun hüküm imzası birebir aynı |

## 5. S1–S6 yapay çiftleri (`tests/test_gk_e1_oykun.py::test_s_ciftleri`; clang -O1, Mach-O)

| No | Özgün ↔ aday | Ana oturumun beklentisi | **Bu ön kaydın beklentisi (E1)** | Gerekçe |
|---|---|---|---|---|
| S1 | yerel `buf`'a "ab" ↔ "ac", ikisi de `write(fd, buf, 2)` | `fark_yok` (bilinen açık; G-1) | `fark_yok` | çerçeve içeriği gözlenmiyor; `x1` çerçeve adresi iki tarafta aynı |
| S2 | `y = 7` ↔ `y = 9`; `h(&x)`; `return y` | `fark_var` | **`fark_var_arayuz`** (kanal d) | E1 çerçeveyi yenilemiyor (G-2 yok), `y` korunur; fark yalnız dönüş `x0`'ında. E1 kuralı (gönderim 5. kalem) dönüş yazmacındaki farkı arayüz farkı sayar. Ana oturumun beklentisi bu kuralla tutmaz |
| S3 (yığın) | 9. argüman 7 ↔ 9 | `fark_yok` (bilinen açık) | `fark_yok` | giden yığın argüman alanı çerçevede; gözlenmiyor |
| S3 (yazmaç) | özgün çağrılana iki argüman verir (`x1 = 5`) ↔ aday tek argüman (imza tahmini tek argüman; `x1`'de girdinin `b`'si kalır) | `fark_var_arayuz` | `fark_var_arayuz` (kanal b, `x1`) | çağrı argüman yazmacı |
| S4 | `if (!p) return -1; n = p->len;` ↔ sırası ters | `fark_var` (tuzak) | `fark_var` (kanal a, tuzak) | `p == 0` girdisinde aday boş sayfayı okur |
| S5 | `*p = 1; *q = 2; return *p;` ↔ `return 1;` | `fark_var` (örtüşen girdi) | **`fark_var_arayuz`** (kanal d; örtüşen girdide) | yazmalar iki tarafta aynı; fark yalnız dönüş `x0`'ında (S2 ile aynı kural) |
| S6 | `fmaxnm` ↔ `fmax` | `hükümsüz` (küme dışı) | `hükümsüz` | ikisi de güvenilir kümenin dışında |

S1 ve S3 (yığın) testleri "bilinen açık" olarak `fark_yok` bekler: açık kapanınca test kırmızıya döner ve beklenti güncellenir.

## 6. Kabul (gönderim metni)

A-46'nın beş testi geçer (`test_a46_*`; motor commit'inde geçti: 35 / 35, öykünücüyle); P(c)'de fark 0; S1–S6 §5'teki **bu ön kaydın** hükümlerini verir; dört sayı raporlanır (süre, `hükümsüz` payı, P(a) yanlış ret, N1 `fark_var`); belirlenimcilik (iki koşu birebir).
