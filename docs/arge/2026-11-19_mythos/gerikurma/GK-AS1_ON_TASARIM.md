# GK-AS1 ön tasarımı — imza işleme geçişi (Ghidra köprüsünde, bayrak arkasında)

**Tarih:** 2026-11-30 (ana oturum). **Dayanak:** `ENGEL_SAYIMI.md` (S8'de derlenmeyen 5 422 dosyanın 2 685'i yalnız bildirim / dönüşüm / argüman sayısına takılıyor), `GK-AS0.md` (yoklama: argüman hatalı dosya `cat` 22 → 1, `tree` 13 → 1; karar kuralı tuttu), `GK-KT.md` (tablo decompile'dan önce Ghidra'ya verilmeli), danışma turu (aşağıda). **Durum:** ana oturumun kararları §3'te; gönderim metni `2026-11-23_dalga1/gonderim/GKAS1.md`.

## 1. Danışma turunun künyesi (kim ne dedi)

Danışma codex-consultant ajanıyla istendi (Astra GPT-6.2). **İlk codex çağrısı (sorular 1–3) kotaya takıldı** ("usage limit"; yanıt boş; kota 14:28'de açılıyor). Bu yüzden:

- **Soru 1–3'ün cevapları Astra'nın DEĞİL, sarmalayıcı Opus ajanının analizidir.** Dayanakları: Ghidra 12.1.2'nin kaynak kodu (`*-src.zip`) ve `javap` çıktısı; GK-AS0'ın ölçülmüş çağrı kayıtları üstünde politika benzetimi (kendi derlediğimiz tree: 260 çağrı noktası, 56 çağrılan).
- **Soru 4–5'in cevapları Astra'nın** (çıkış 0), ajanın değerlendirmesiyle.
- Ham çıktılar `/tmp/codex-62874-…`'te kaldı (kalıcı değil); bu belge özettir.

## 2. Bulgular

### 2.1 İşleme politikası (Opus analizi; benzetim)

Tanımın geçiş 1'deki parametre sayısı D, çağıranların geçirdiği sayılar c_i.

| Politika | Doğru çağrı (260'ta) | Doğru → yanlış | Yanlış → doğru | Tutarsız kalan çağrı |
|---|---|---|---|---|
| T (işleme yok) | 233 | 0 | 0 | 39 |
| (a) hepsini işle (GK-AS0'ın ölçtüğü) | 244 | 14 | 25 | 0 |
| (b) çağıranların çoğunluğu | 239 | 0 | 6 | 33 |
| (c) yalnız D ≥ max c_i ise işle | 253 | 5 | 25 | 9 |
| **(e5) kanıt birleşimi** | **253 (%97,3)** | **5** | **25** | **0** |

**(e5):** D ≥ max c_i ise D işlenir. D < max c_i ise ve bütün c_i eşitse ve işlev değişken argümanlı değilse tanım c'ye genişletilir (eklenen parametre `undefined8`); bunların dışındaki işlev işlenmez, tutarsızlık hata olarak kalır ve sayılır. Dönüş: `void` yalnız hiçbir çağıran dönüş yazmacını okumuyorsa işlenir.

Gerekçe (ölçülen asimetri): T'deki 25 çağrı noktası hatasının hepsi "çağıran eksik saymış, tanım doğru"; (a)'nın bozduğu 14'ün 9'u "tanım eksik", 5'i "tanım fazla". Çoğunluk kuralı doğru tanımı az sayan çağıranlara kurban eder.

**Sınırı:** tek ikili, 111 işlev; kuralın bu veriye uyarlanmış olma riski gerçek. Genişletmenin çağrı noktalarını gerçekten o sayıya çıkaracağı benzetimde varsayımdır. ELF / GCC'de ölçülmedi.

### 2.2 Kaynak sırası (Opus analizi; Ghidra kaynağından doğrulanan olgular)

- `commitParamsToDatabase` kaynak önceliğini denetlemez. `ApplyDataArchiveAnalyzer` imzaları `IMPORTED` ve `alwaysReplace=false` ile uygular. Öncelik: `USER_DEFINED` > `IMPORTED` > `ANALYSIS` > `DEFAULT`.
- Sıra: (1) belgeli tablo, içe aktarmadan sonra ve analizden önce, dış işlevlere `IMPORTED`; (2) Ghidra'nın arşivi analizde (eşit öncelik: tabloyu ezmez); (3) decompiler çıkarımı `ANALYSIS`, yalnız imza kaynağı ≤ `ANALYSIS` olan işlevlere; thunk, dış işlev ve yapıştırıcı blok atlanır. `USER_DEFINED` kullanılmaz (analiste ayrılır).
- **Düzeltme:** Ghidra'nın "dönmeyen işlevler" listelerinde `stack_chk_fail` zaten var; GK-KT'deki %88,5'lik uyuşmazlığın nedeni dönmezlik değil, parametre sayısının (`void(void)`) bilinmemesi. Tablonun dönmezlik bayrağı büyük olasılıkla bir şey değiştirmez; yanlış "dönmez" işareti ise işlev sınırını kısaltır. Bu yüzden dönmezlik yalnız tablonun 12 adı ∩ Ghidra'nın kendi listesi için işaretlenir.

### 2.3 Belirlenimcilik (Opus analizi)

Geçiş 1 paralel ve salt okur; işleme adres sırasıyla, seri, tek işlemde; geçiş 2 paralel. (e5) yalnız geçiş 1'in verisini kullandığı için işleme sırası sonucu değiştirmez. **Asıl delik decompile zaman aşımı:** yük altında bir işlev bir koşuda işlenir, öbüründe işlenmez. Önlem: geçiş 1'de zaman aşımına uğrayan işlev seri ve daha uzun süreyle yeniden denenir; yine düşerse "işlenmedi" diye sayılır. `HighFunction` nesnelerini tutmamak için işlev başına yeten veri: çağrı düzeni, değişken argüman bayrağı, parametre başına (ad, tip, depolama), dönüş tipi ve depolaması, doğrudan çağrı başına (hedef, argüman sayısı, dönüş yazmacı okundu mu).

### 2.4 Tamsayı ↔ işaretçi dönüşümü (Astra + ajan)

Öneri: derleme biriminde **açık dönüşüm**, yalnız özgün veri akışı gerekçelendiriyorsa. Bayrak değişmez (B1'in tanımı bozulmaz); her dönüşüm bir iddiadır ve birim "açık dönüşümle (N)" etiketi taşır. Yalnız uyarıyı hata saymayan ayrı sütun (B1-d) tanı sütunu olabilir, B1 sayılmaz. **Dönüşümün gizleyebileceği gerçek hata "değer yerine adres"tir:** argüman p-code'da simgeden okunan değerse dönüşüm doğrudur; sabit adresse yanlıştır ve reddedilir (GK-KT'nin "anlamı yanlış derlenen 78 dosya"sı aynı aile). 32 bit → işaretçi: yalnız genişletmenin türü (sıfır / işaret) p-code'da görülüyorsa. Ayrı paket.

### 2.5 En büyük risk (Astra + ajan)

**Ad hattının sessizce kayması.** Adlandırıcıların çoğu Ghidra'nın yerel adlarına (`uVar1` …) bağlanıyor; işlemeden sonra aynı ad başka bir değeri gösterebilir ve kurtarılan ad yanlış değişkene gider. "Ad haritası bayt eşit" ölçütü bunu yakalamaz (anahtar aynı kalır). İkinci risk: `void` dönüşün işlenmesi çağıranlarda dönüş değerinin düşmesine yol açar.

## 3. Ana oturumun kararları

1. **Politika:** paket (a) ve (e5)'i yan yana ölçer; öntanım (bayrak açıkken) (e5). Dönüşte `void` engeli zorunlu.
2. **Kaynak sırası** §2.2'deki gibi; tablo uygulaması ayrı bayrak kolu (ölçümde ayrı sütun).
3. **Belirlenimcilik** §2.3'teki gibi; kabul ölçütü: aynı ikili iki koşu → decompile çıktısı ve bütün dökümler bayt eşit; "işlenmedi" sayısı 0 değilse eşitlik iddia edilmez.
4. **Bayrak ve kapsam:** `analysis.imza_isleme` = `kapali` (öntanım) | `acik`. Kapalıyken çıktı bugünküyle bayt eşit. Açıkken işlenmiş veritabanı bütün adımları besler (ayrı "yalnız derleme birimi" kipi YAZILMAZ: iki ayrı gövde, tasarım §4 ilke 4 ile çelişir ve karmaşıklığı ikiye katlar). **Öntanımda açma kararı bu paketin işi değildir:** ad bağı kayma ölçümü (§2.5; kabul 0 kayan bağ) ve büyük ikilide süre ölçümü yapılmadan bayrak açılmaz.
5. **Tamsayı ↔ işaretçi dönüşümü** ayrı pakettir (GK-DÖ); bu pakette yok.
6. Astra'nın 1–3'e görüşü alınamadı; kota açılınca (14:28) aynı sorular yeniden sorulabilir. Bu tasarım o görüşü beklemez: politikaların ikisi de ölçülecek.
