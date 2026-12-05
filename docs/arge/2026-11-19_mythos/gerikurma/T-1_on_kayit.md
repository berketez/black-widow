# T-1 ön kayıt — tip adımının (XTRIDE) isabeti, derlenebilirliğe etkisi, onarım kuralı

**Yazıldığı an:** 2026-12-05 13:1x, S8 isabet ve derlenebilirlik ölçümünden ÖNCE. Tutmayan beklenti silinmez; eşik sonradan değişmez.

## 0. Keşif (ön kayıttan önce yapıldı; öyle etiketli)

Hüküm 1'in küçük sayımı, kod değişmeden (`scripts/arge/gerikurma/tip_adimi_olc.py degisim`; T0 = `ANA/s8_taban_46847c4f`, T1 = tip adımı kapalı ürün koşusu `T1/s8_T1`, bayraklar öntanımda), ilk yineleme (`src` → `typed`):

| İkili | Değişen yerel bildirim | `c_type_recoverer` | XTRIDE | ikisi | XTRIDE'ın yeniden oynatılması `typed`'ı bayt bayt verdi |
|---|---|---|---|---|---|
| cat | 141 | 141 | 0 | 0 | 296 / 296 dosya |
| htop | 926 | 891 | 35 | 0 | 1 148 / 1 148 dosya |

XTRIDE'ın 35 değişikliğinin hepsi `long` / `ulong` → `void *`, kaynak `cast` ("base pointer in cast dereference"), hepsi jenerik ad. htop'ta DWARF'la yargılanan 3 (32'si yargılanamadı: 18 derleyici klonu, 7 aday yok, 4 `unique` depolama, 2 işlev adresi, 1 paylaşılan depolama); sınıf düzeyinde 1 doğru / 3. `c_type_recoverer`'ın değişikliği `undefinedN` → `uintN_t` / `int32_t` ağırlıklı; ayrıca `undefined *` → `uint64_t *` (32) ve `undefined **` → `uint64_t **` (24): Ghidra'nın düz `undefined`'ı 1 bayt, `uint64_t` 8 bayt — gösterilen tipin genişliği değişiyor (işaretçi aritmetiğinin adımı 1 → 8). Bu bulgu XTRIDE'ın değil; hüküm 6'nın sayımında ayrı satır.

Keşif sonucu: bayraklar öntanımdayken XTRIDE az bildirim değiştiriyor (c_namer çoğu yereli adlandırdığı için jenerik kapıdan geçmiyorlar); GK-AD4'ün teşhisi `a14`'e özgü olabilir. Hükmü `a14` kolları verir.

## 1. Ölçüm tanımları (değişmez)

- **Değişen bildirim:** ilk yinelemede `src` → `typed` arasında tipi farklı yerel bildirim; adıma bağlama S / R / X kuralıyla (`tip_adimi_olc.adim_bagla`). Ayrıca son aşamada (`annotated`) iki kol arasında tipi farklı bildirim sayısı (yinelemeler ve dolaylı etkiler dahil).
- **İsabet:** Debian 7 ikili (cat, sort, tree, sqlite3, htop, tmux, zstd; dbgsym); değişken depolamadan eşlenir (`ad_bagi_olc.degisken_kimligi` + `dwarf_esle`); tip `DW_AT_type` zinciri (typedef / const açılır). Düzeyler: sınıf; genişlik + işaret; tam tip. Dört göz eski (Ghidra) × yeni (adım). `undefinedN` hiçbir sınıfa doğru sayılmaz (bilgisiz). Kesinlik = (yanlış → doğru + doğru → doğru) / yargılanan; Wilson %95 alt sınırı; A-14: alt ≥ 0,909 ve ≥ 3 bağımsız program (`yerel_ad_olcumu.satir_gecer`).
- **Derlenebilirlik:** `urun_onsoz_olc.py olc --kol K4P` ve `--kol K5P`, `--hedef urun`, S8 sekiz ikili; derlenen dosya sayısı; düşen / kazanılan dosyaların ilk hata sınıfı.

## 2. Beklentiler (TAHMİN; aralıklı)

| No | Ölçüt | Beklenti |
|---|---|---|
| B1 | S8'de XTRIDE'ın değiştirdiği bildirim (ilk yineleme), bayraklar öntanımda | TAHMİN 150 – 900 |
| B2 | Aynısı `a14` açıkken | TAHMİN 4 000 – 20 000 |
| B3 | XTRIDE değişikliklerinde `long`/`ulong` → işaretçi payı (öntanım) | TAHMİN ≥ %80 |
| B4 | Yargılanamayan pay (öntanım ve `a14`) | TAHMİN %55 – %90 |
| B5 | XTRIDE sınıf düzeyi kesinliği (bütün değişiklikler) | TAHMİN 0,30 – 0,75; Wilson alt < 0,909 (A-14'ü geçmez) |
| B6 | A-14'ü geçen (eski tip → yeni sınıf) satırı | TAHMİN hiçbiri |
| B7 | Genişliği ya da işareti değişen XTRIDE bildirimi | 0 (`xtride_replacement_ok` genişliği koruyor; `long` → işaretçi 8 → 8) |
| B8 | K4P / K5P, T0 (öntanım) | GK-G1 / GK-AD4 sayısının ±10'u: 1 946 / 2 870 (hedef `urun`: zstd'de 1 dosya fark olabilir) |
| B9 | K4P, T1 (adım kapalı, öntanım) | T0'dan +0 – +40 dosya (değişiklik az) |
| B10 | K4P, T0 `a14` | 1 604 ± 10 (GK-AD4'ün sayısı yeniden üretilir) |
| B11 | K4P, T1 `a14` | 1 850 – 1 960: düşen 342'nin en az %80'i geri gelir (teşhis tutarsa) |
| B12 | "doğru ama kırıyor" (sınıfı doğru, T1'de derlenip T0'da düşen dosyada) | TAHMİN öntanımda 0 – 20; `a14`'te 50 – 400 |
| B13 | Ad hattı kapısı T0 ↔ T2 (`ad_bagi_olc.py`): değişen işlev adı | 0; yeni kanal ateşlemesi küçük (TAHMİN < 50 bağ) |

**Teşhis ölçütü (GK-AD4):** "tuttu" = T1 `a14` kolunda düşen 342 dosyanın en az %80'i geri gelir VE `a14`'te XTRIDE'ın değiştirdiği bildirim öntanımdakinin en az 5 katı. "Kısmen" = %30–80. "Tutmadı" = < %30 (suçlu başka adım: o adım ölçülür).

## 3. Onarım kuralı ve onu seçtirecek sayılar (ÖNCEDEN)

Yeni alan `binary_reconstruction.xtride_tip_kapisi` (yama `yamalar/T1__config.py.patch`): `"eski"` (öntanım; bugünkü davranış, çıktı bayt eşit) | `"olculmus"`.

**`"olculmus"` kuralı (sınıf başına eşik; A-14 ve A-50'nin yerel ad kuralıyla aynı mantık):** XTRIDE'ın bir bildirimi değiştirmesi ancak (eski Ghidra tipi → yeni tip sınıfı) satırı ölçülmüş tabloda A-14'ü sağlıyorsa (sınıf düzeyi kesinliğin Wilson alt ≥ 0,909 ve ≥ 3 bağımsız Debian programı) koda yazılır. Sağlamayan çıkarım silinmez: `reconstructed/xtride_tip_onerileri[_iterN].json` kaydına öneri olarak yazılır (işlev dosyası, değişken, eski tip, önerilen tip, kaynak, güven, satırın ölçülen isabeti). Tablo kodda sayılarla durur (doğru, n, program); karar `satir_gecer` ile hesaplanır. Tablo satır sayımı: öntanım ve `a14` kollarının XTRIDE değişikliklerinin birleşimi (aynı ikili / işlev / değişken / eski / yeni bir kez).

**Karar tablosu (hangi sayı neyi seçtirir):**

| Ölçülen | Karar |
|---|---|
| Hiçbir satır A-14'ü geçmiyor (B6 tutarsa) | `"olculmus"` = koda tip yazılmaz, hepsi öneri; T2 derlemesi T1'e eşit beklenir (ayrıca ölçülür) |
| Bazı satırlar geçiyor | yalnız o satırlar koda; T2 ayrıca ölçülür |
| Öntanım önerisi | `"olculmus"`a çevirmeyi öner ⇔ T2 K4P ≥ T0 K4P (öntanımda) VE T2 `a14` K4P ≥ T0 `a14` K4P; değilse önerme. Karar ana oturumun (119 yeniden oynatması) |

İsabet ile derlenebilirlik ayrı raporlanır: kural yalnız isabetle seçilir; A-14'ü geçen ama derlemeyi kıran satır ("doğru ama kırıyor") ayrı satır olarak yazılır, kuralı değiştirmez.

**Yedek (süre yetmezse):** `"olculmus"` yerine yazılmaz; yalnız ölçüm raporlanır, onarım "kalan" diye yazılır.

## 4. Mutantlar (en az 10; `scripts/measurement/mutation_specs_t1.json`)

1. Kip kapısı: `"eski"` dalı `"olculmus"` gibi davranır.
2. Kip kapısı ters: `"olculmus"` dalı eski davranış.
3. Eşik karşılaştırması (`satir_gecer` yerine `n > 0`).
4. Tablo anahtarı: eski tip yerine yalnız yeni sınıf.
5. Yeni sınıfın hesaplanması (işaretçi → tamsayı).
6. Öneri kaydı yazılmaz.
7. Öneri kaydının alanı (önerilen tip) yanlış.
8. Bilinmeyen kip sessizce `"eski"`ye düşer (açık hata olmalı).
9. `xtride_replacement_ok`: `long` / `ulong` için işaretçi koşulu kalkar (genişlik koruması).
10. `xtride_replacement_ok`: `undefinedN` genişlik denetimi kalkar.
11. Güven eşiği 0,50 değişir.
12. Bildirim deseni bulunduğu konumda değil ilk geçişte değiştirilir.
13. Yineleme sonekli öneri dosyası adı (`_iterN`) yanlış.

## 13:2x eki (ana oturumun kapsam kararından sonra; 2026-12-05 13:26; yukarıdaki metin silinmedi)

Ana oturum hüküm 1 tablosunu okuyunca (öntanımda 9 037 değişikliğin 8 814'ü `c_type_recoverer`) üç karar verdi; bu ek onları ön kayda bağlar.

**Dürüstlük notu (ekten önce hesaplanan sayı):** `c_type_recoverer`'ın öntanım kolundaki isabeti ekten ÖNCE bir kez hesaplandı (13:22; `isabet --adim c_type_recoverer`): 8 814 değişikliğin 616'sı yargılandı, sınıf düzeyinde 263 doğru. O sayım kusurlu: c_namer'ın adını verdiği değişken (`src`'deki ad) Ghidra'nın `pcode.jsonl` adıyla eşlenmiyordu (`kimlik_anahtar_yok` 2 183). Betik ad eşlemesini (`src/naming_map.json` `per_function`: Ghidra adı → ad) tersine çevirerek onarılır; ölçüm sayısı onarımdan SONRAKİ sayımdır, 616 / 263 keşif olarak yazılır.

**1. Alan adı:** `xtride_tip_kapisi` yerine `binary_reconstruction.tip_kapisi = "eski"` (öntanım) | `"olculmus"`; iki adımı kapsar. `"eski"` bayt eşitliği koşulu aynen (§5).

**2. `c_type_recoverer` için beklentiler (TAHMİN; Debian 7, ad eşlemesi onarılmış):**

| No | Satır (eski → yeni sınıf) | Beklenti |
|---|---|---|
| E1 | bilgisiz → tamsayı (`undefinedN` → `uintN_t` / `int32_t`; 6 189) | yargılanan TAHMİN 800 – 3 000; sınıf düzeyi kesinlik TAHMİN 0,45 – 0,80; A-14'ü geçmez |
| E2 | işaretçi → işaretçi (`undefinedN *` → `uintN_t *`; 1 844) | sınıf düzeyi ≥ 0,95 (Ghidra zaten işaretçi; sınıf değişmiyor); tam tip (gösterilen tip) kesinliği TAHMİN 0,05 – 0,40 |
| E3 | dizi → dizi (769) | sınıf düzeyi TAHMİN 0,4 – 0,9 (yığın tamponları DWARF'ta dizi ya da yapı); tam tip ölçülemeyebilir |
| E4 | eski (Ghidra) tip sınıf düzeyinde doğru payı | bilgisiz satırlarda tanım gereği 0 (dört gözde "yanlış → ?") |

**3. `undefined *` → `uint64_t *` ayrı bulgu (177 bildirim; adım 1 → 8):** sayılacaklar: işlev ve ikili sayısı; o değişken üstünde işaretçi aritmetiği / indisleme yapılan yer sayısı (`v + k`, `v - k`, `v[i]`, `v++`, `v += k`; yapılmıyorsa "zararsız" ayrı sınıf); DWARF'a göre gerçek gösterilen genişlik dağılımı. Beklenti: aritmetik / indisleme görülen değişken payı TAHMİN %30 – %70; DWARF'ta gösterilen genişlik 1 (char / uint8_t) olan pay TAHMİN ≥ %50. İşlev listesi yalnız koşu kökünde (`ozet/`), depoya girmez.

**4. Karar tablosunun `c_type_recoverer`'a uygulanışı:** aynı A-14 kuralı (eski tip → yeni sınıf satırı, Wilson alt ≥ 0,909, ≥ 3 program). Ancak `c_type_recoverer`'ın değişikliklerinin çoğu bildirim başına değil, dosyanın bütün kod sözcüklerine uygulanan küresel bir eşlemeden geliyor (`_UNDEFINED_DEFAULTS`, `_replace_type_words`; tip dönüşümleri ve işaretçi tipleri dahil). Satır başına kapı bu küresel eşlemeye tek bir dar kapı olarak bağlanamıyorsa (bildirimi değiştirmeyip aynı sözcüğün dönüşümdeki geçişini değiştirmek tutarsızlık yaratır) bu bir tasarım sorusudur: `c_type_recoverer.py`'ye yazılmaz, ölçüm + sayılı öneri teslim edilir, onarım "kalan"a gider. XTRIDE tarafının kuralı §3'teki gibi.

**5. `a14` kolunda adım başına pay:** değişen bildirim ve düşen dosya S / R / X ayrımıyla adım başına verilir; "GK-AD4'ün teşhisi `a14`'te tuttu / tutmadı" tek cümle (ölçüt §2'deki gibi; ek: düşen dosyaların kaçında yalnız XTRIDE değişikliği, kaçında yalnız `c_type_recoverer` değişikliği var).

## 5. Önce / sonra eşitliği

`"eski"` ile ürün çıktısı bugünküyle bayt eşit: S8 sekiz ikili, rapor dışı her dosya (`out/`, `reconstructed/typed`); gürültü maskesi GK-AD4 Y1'deki gibi (zaman, süre, yol, zstd'nin bilinen sıra farkı).
