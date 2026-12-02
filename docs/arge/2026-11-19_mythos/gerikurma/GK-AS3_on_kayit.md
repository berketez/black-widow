# GK-AS3 ön kaydı — ad bağı kayma ölçümü (ölçümden ÖNCE yazıldı)

**Tarih:** 2026-12-02 10:4x. **Girdiler (salt okunur):** K = `ANA/s8_taban_82595172` (bayrak kapalı), E = `GKAS2/s8_E` (`kanit`), EV2 = `GKAS2/s8_EV2` (`kanit_v1`). **Betik:** `scripts/arge/gerikurma/ad_bagi_olc.py` (bu ön kayıttan sonra yazılacak). Ölçümden önce görülen tek sayı: R1'deki bağ sayıları (`GK-AS3.md` kalem 1b); kayma, doğruluk ve kimlik payı sayılmadı.

## 1. Bağ (ölçülen birim)

Bağ = (kayıt, işlev adı, Ghidra anahtarı) → kurtarılan ad. Kayıtlar:

- **R1** `reconstructed/param_naming_map.json` `functions[f].renames` (`SemanticParameterNamer`); kanal = `names[g].source`.
- **R2** `reconstructed/src/naming_map.json` `per_function[f]` (c_namer + ad birleştirici; yerel ve parametre); kanal = `naming_provenance.json` `per_function[f][g].strategy` (yoksa `bilinmiyor`).

İki kayıt ayrı ayrı sayılır; toplam satırı iki kaydın toplamıdır (aynı (işlev, anahtar)'ın iki kayıtta da bulunduğu bağ sayısı ayrıca yazılır).

## 2. Değişken kimliği (depolamadan; Ghidra adından değil)

Bir kolda bağın değişken kimliği = **(işlev giriş adresi, tür, alan, ofset)**:

- **İşlev adresi:** işlev adı o kolun `static/ghidra_output/pcode.jsonl` dökümünde (`n` → `a`) tek adrese gidiyorsa o adres; birden çok adrese gidiyorsa ya da yoksa → **belirsiz**.
- **Değişken:** Ghidra anahtarı o işlevin `vars` listesinde adıyla bulunur; yoksa → **belirsiz**. `storage` = yüksek değişkenin temsilci varnode'u.
- **Tür:** `param` (anahtar `param_N`) ya da `yerel` (öbürü).
- **Alan / ofset:** yalnız `register` ve `stack`. `unique`, `ram`, `const`, `unknown` → **belirsiz** (`unique` ofseti decompile'a özgüdür; iki decompile arasında anlamı yok).
- **Boy kimliğe girmez** (x0 / w0 aynı yer; tip değişince boy değişir); ayrıca kaydedilir.
- **Teklik:** aynı işlevin `vars` listesinde aynı (tür, alan, ofset)'te birden çok yüksek değişken varsa hepsi → **belirsiz** (iki yerel aynı yazmaçta yaşıyorsa ayırt edilemez).

**İlk tanım / kullanım adresi dökümde yok** (gönderimin istediği üçüncü bileşen). Vekil:
- `param` için tanım noktası tanım gereği işlev girişidir; (adres, giriş depolaması) tam kimliktir.
- `yerel` için canlılık aralığı yerine teklik koşulu kullanılır. **Kör noktalar:** (a) aynı yazmaçta iki yerel → belirsiz sayılır; kayma orada görünmez. (b) Temsilci varnode'u decompiler seçer: aynı değişkenin temsilcisi iki kolda farklı seçilirse sahte "kaydı" (elle incelemede ayrılır). (c) Tek yerel aynı yazmaçta ama iki kolda farklı değeri taşıyorsa "korundu" görünür (yanlış negatif). Bu yüzden `yerel` + `register` satırı **zayıf vekil** etiketiyle ayrı yazılır.

## 3. Sınıflar (K ↔ kol; kayıt kayıt, işlev işlev)

Her K bağı (f, g → n, kimlik k):

1. Kolda aynı (kayıt, f, g) aynı adla varsa: iki kimlik de kuruluysa eşitse **korundu**, farklıysa **kaydı**; biri kurulamıyorsa **belirsiz**.
2. Kolda aynı (kayıt, f, g) başka adla (n') varsa: iki kimlik kurulu ve eşitse **adı değişti**; kurulu ve farklıysa K tarafında **düştü** (kolun bağı kendi tarafında **eklendi**); biri kurulamıyorsa **belirsiz**.
3. (f, g) kolda yoksa: K kimliği kuruluysa ve kolda aynı kimlikte (başka anahtarla) bir bağ varsa: adı n ise **korundu (anahtar değişti)**, değilse **adı değişti**; yoksa **düştü**. K kimliği kurulamıyorsa: kolun f'sinde aynı ad n başka anahtarda varsa **belirsiz**, yoksa **düştü**.

Kolun K'da karşılığı (1–3'te eşlenen) olmayan bağı **eklendi**. Payda: K bağları (korundu + kaydı + adı değişti + düştü + belirsiz) ve kol bağları (eşlenen + eklendi).

**Kayan bağ** = "kaydı" sınıfı. Her örnek için kanal ve iki kolun depolaması yazılır. **Kabul ölçütü (GK-AS1 ön tasarımı §3 karar 4): 0 kayan bağ.**

## 4. Doğruluk (Debian 7 ikili, dbgsym; dwz ek dosyası dahil)

- **DWARF okuması:** `dwarfdump --debug-info -v` (dbgsym + `.dwz` ek dosyası); ad `DW_FORM_GNU_strp_alt` ise ek dosyanın `.debug_str`'inden; yoksa `DW_AT_abstract_origin` zincirinden. İşlev = `DW_AT_low_pc`'li `DW_TAG_subprogram`; Ghidra adresi = low_pc + taban (0 ya da 0x100000; GK-AS2'nin seçimi: çok eşleşen).
- **Eşleme (depolamadan):**
  - `param` bağı: işlevin doğrudan `DW_TAG_formal_parameter`'larından, konumu **işlev girişinde** (low_pc'yi kapsayan konum listesi girdisi ya da tek ifade) Ghidra depolamasıyla aynı olan: `DW_OP_regN` ↔ Ghidra yazmacı xN / wN (ofset 0x4000 + 8N), `DW_OP_reg(64+N)` ↔ vN (ofset 0x5000 + 16N; dökümle doğrulanacak), `DW_OP_fbreg o` ↔ `(stack, o)`. Tek aday → yargılanır; aday yok / birden çok → **yargılanamayan**.
  - `yerel` bağı: işlevin alt ağacındaki (sözcüksel blok ve satır içi açılmış dahil; iç içe subprogram hariç) değişken ve parametrelerden, konum listesinin HERHANGİ bir parçası aynı depolamayı kullananlar. Adayların adı tek ise yargılanır; aday yok ya da birden çok farklı ad → **yargılanamayan**. Yazmaçtaki yerel **zayıf vekil** (canlılık aralığı yok) ayrı satır; yığındaki yerel ayrı satır.
  - DWARF adı boş / çözülemezse → **yargılanamayan**. GCC klonları (`.part` / `.constprop` / `.isra` / `.cold`) dışarıda.
- **Ad ölçütü** (projenin var olanları; içe aktarılır, kopyalanmaz):
  - **birincil "gevşek" (tek mod):** `scripts/measurement/function_f1.py` `match_lenient` = `tests/benchmark/metrics.py` `AccuracyCalculator.compare_name` exact / semantic / partial;
  - **ikincil "tam + biçim":** `scripts/measurement/ad_bicimi.py` `harf_tam` (A-3; harf dizisi eşitliği).
- **Sınıflar (bağ başına):** doğru / yanlış / yargılanamayan.
- **Geçişler (kaynak değişkeni başına; DWARF DIE'sine hizalı):** her kolda DIE'nin durumu: `dogru` (ona eşlenen bağlardan biri doğru), `yanlis` (eşlenen var, hiçbiri doğru değil), `yok` (eşlenen bağ yok). K → kol: **doğru → yanlış**, **yanlış → doğru**, doğru → yok, yok → doğru, yanlış → yok, yok → yanlış. Kanal kanal (geçişin kanalı = hedef koldaki bağın kanalı; doğru → yok'ta K'daki bağın kanalı).

## 5. Beklentiler (sayıyla; tutmayan silinmez)

- **B1 — K ↔ EV2'de "kaydı" (iki kayıt toplamı; payda kimliği iki kolda da kurulan aynı anahtarlı-aynı adlı bağ):** kabul ölçütü 0. **Beklentim: tutmaz; TAHMİN 5 – 150** (R1 parametre: 0 – 5, çünkü parametrenin yeri çağrı düzeninden gelir; R2 yerel: gövdesi değişen işlevlerde `uVarN` numaralandırması kayıyor ve tip / kullanım deseni aynı adı başka değişkene verebilir).
- **B2 — elle incelenen "kaydı" örneklerinde gerçekten yanlış değişkene giden pay:** TAHMİN %30 – %70 (geri kalan: temsilci seçimi / bölme / birleştirme; ad doğru yerde).
- **B3 — doğrulukta (Debian 7 ikili, birincil ölçüt, K → EV2) doğru → yanlış ≤ yanlış → doğru:** beklentim tutar; TAHMİN doğru → yanlış 0 – 40, yanlış → doğru 0 – 60. Ayrıca: R1'in bağ sayısı K → E'de %79 düştüğü için **doğru → yok** büyük olacak (TAHMİN 100 – 600); bu B3'e girmez ama karar tablosuna girer.
- **B4 — kimliği kurulabilen bağ payı (K tarafı, iki kayıt):** `param` ≥ %90; `yerel` %40 – %80; toplam %60 – %90. %50'nin altındaysa ölçüm zayıftır; yazılır.
- **B5 — iki koşu (aynı girdi, ayrı süreç) aynı sayıları verir:** özet JSON'ları bayt eşit (zaman alanları hariç).
- **B6 — betiğin saf işlevleri:** test ≥ 12, mutant ≥ 8, hepsi ölür.
- **A-42 küçük sınama (`cat`, `sort`):** betik uçtan uca koşar; elle sağlamada en az 5 bağ (kimlik + sınıf) ve en az 5 DWARF eşlemesi elle doğrulanır; betiğin hükmüyle çelişen 0. Çelişki çıkarsa S8 koşulmaz, düzeltilir.

## 6. Kapsam dışı

- Mac / tmux'ta DWARF yok: doğruluk yalnız Debian 7 ikili; yapısal sayım 8 ikili.
- Ürün koşusu, Ghidra, yeni kol yok. İşlev adları (hüküm 5) GK-AS2'nin `ad_*.json`'ından ve `naming_map.json`'dan yeniden sayılır.
