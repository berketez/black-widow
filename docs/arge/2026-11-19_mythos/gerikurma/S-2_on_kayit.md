# S-2 ön kayıt (ölçümden ÖNCE; 2026-12-07)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/S2.md`; ilerleme `S-2.md`. Bu dosya S8 ölçümünden (kol A2) ve küçük sınamadan önce commit'lenir. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 0. Hüküm 1 — KEŞİF (kod değişmeden; ön kayıttan önce yapıldı, keşif olarak etiketli)

Araç: `scripts/arge/gerikurma/donus_genisligi_olc.py kesif` (pyghidra; ürünün açılışı + S-1'in kapısı `stack_chk_imzasini_uygula` analizden önce = kol A; sonra bütün işlevler öntanımlı `DecompileOptions()` ile decompile). Çıktı `S2/kesif/A_<ikili>.json`, özet `S2/kesif/ozet_A_<ikili>.json`. Ürün kodu taban `21583a47`'deki gibi (keşif yalnız var olan `stack_chk_imzasini_uygula`'yı çağırdı).

| | cat | tree | zstd |
|---|---|---|---|
| decompile edilen işlev | 107 | 119 | 1 086 |
| 16 baytlık dönüşlü (A) | 2 | 6 | 91 |
| (i) dönüş deposu `x1:8,x0:8` | 2 / 2 | 6 / 6 | 91 / 91 |
| (ii) yalnız alt yarıyı okuyan çağıranlar | 2 | 5 | 65 |
| (ii) üst yarıyı (x1) okuyan en az bir çağıran | 0 | 0 | 7 |
| (ii) doğrudan çağıranı yok | 0 | 1 | 18 |
| (ii) çağıran var, dönüşü okuyan yok | 0 | 0 | 1 |
| (iii) `ret`'ten geriye x1'e son yazan `mov x1,#0x0` | 2 / 2 | 6 / 6 | 84 / 91 |

Debian tmux ve htop keşfi kuyrukta (ön kayıt commit'inden sonra biterse sonucu `S-2.md`'de; keşiftir, beklenti değildir).

- **(i) Depo:** 16 baytlık dönüşün hepsi Ghidra'nın x0:x1 birleşimi (`x1:8,x0:8`). Decompile bunu `auVarN._8_8_ = 0; … return auVarN;` diye yazıyor.
- **(ii) Çağıranlar:** "yalnız alt yarı" sınıfındaki işlevlerin bütün okuyan çağıranlarında CALL çıkışı **8 bayt** (çağıranın decompile'ı çağrılanın dönüşünü kendi kullanımından 8 bayt çıkarıyor: veritabanı imzası `DEFAULT`, kilit yok). Yani bu işlevlerde hiçbir çağıran x1'i okumuyor.
- **(iii) Nedeni:** x1'e dönüşten önce son yazan komut 92 / 99 işlevde `mov x1,#0x0`: GCC'nin yığın koruması sonunda koruma değerini taşıyan geçici yazmacı sıfırlaması (koruma denetiminin artığı, gerçek değer değil). Kapı `__stack_chk_fail`'i `void (void)` yapınca bu sıfır x1, decompile'ın dönüş değeri kurtarmasında "dönüşte yazılmış yazmaç" olarak çıkışa giriyor. S-1 ajanının TAHMİNİ ("eskiden sahte argüman sayılan x1 artık dönüşte canlı") yönüyle tuttu; canlı olan x1'in içeriği koruma sıfırlaması. Kalan 7'de x1'e gerçek değer yazılıyor (`bfm`, `mov x1,x21`, `ldp x0,x1,[x0]`, `bfxil`, `add`, `ldr w1`): bunlar meşru 16 baytlık dönüş adayları.
- **(iv) Bayrak kapalıyken (taban `ANA/s8_taban_46847c4f`) 16 bayt dönen 10 işlev ↔ DWARF:** Debian'da 9: zstd 4'ü **kaynakta 16 bayt** (meşru: `ZSTDMT_getBuffer`, `BMK_extract_runTime` ve iki adsız yapı dönüşü); htop 2'si kaynakta `double` (8 bayt), Debian tmux 3'ü kaynakta işaretçi (`*_RB_NFIND`, 8 bayt); mac/tmux 1 (DWARF yok). Meşru 4'ün kol A'daki durumu: 3'ünde en az bir çağıran üst yarıyı okuyor (çıkış 16 bayt), 1'inin (`0x1b05a0`) doğrudan çağıranı yok. Kural bu dördüne dokunmamalı.

## 1. Kural (çare b) ve bayrak

- **Bayrak:** `analysis.stack_chk_imzasi = "acik_donus"` = S-1'in kapısı (aynen) + otomatik analizden SONRA, dökümlerden ÖNCE daraltma geçişi (`imza_isleme.donus_daraltma_gecisi`). `acik` yalnız S-1'in kapısı (değişmez; S-1'in ölçümleri yeniden üretilebilir). `kapali` ve alan yokken hiçbiri. Yeni alan yok; `config.py`'ye yalnız açıklama yaması (`yamalar/S2__config.py.patch`). İmza işleme (`imza_isleme = acik`) ya da tablo kolu açıkken daraltma atlanır (rapor `durum: atlandi`; birliktelik ölçülmedi).
- **Kanıt koşulu (işlev başına; hepsi birden):** (K1) işlenebilir (`atlama_nedeni` None: thunk, dış, yapıştırıcı blok, `ANALYSIS`'ten yüksek imza kaynağı değil); (K2) geçiş 1'in decompile dönüşü **16 bayt** ve deposu tam olarak **x0 + x1** (8'er bayt; SIMD `q0` ya da yığın dönüşü değil); (K3) en az bir **doğrudan çağıran**; (K4) **hiçbir çağıran 8. baytın ötesini okumuyor** (CALL çıkışının kullanımları: `SUBPIECE` ofset + boy ≤ 8; başka kullanım çıkışın bütünü sayılır, çıkış 8 bayttan genişse üst yarı okunmuş sayılır); (K5) en az bir çağıran dönüşü okuyor; (K6) parametre kararı `kanit` politikasınınki (`imza_karari.karar_ver`) işlenmez değil.
- **Eylem:** dönüş `undefined<boy>`, **boy = okuyan çağıranların en geniş okuması** (1 … 8; V1'in kuralı); GK-AS2'nin V1 düzeneği (`_isle_v1_yedekli` → `imzayi_isle(donus_boy=…)` → `v1_donusu`; parametreler geçiş 1'inki ya da `kanit`'in genişletmesi, kaynak `ANALYSIS`); geçiş 2 + işleme 2 yalnız daraltılanlarda (V1'in tip kilidi).

| Durum | Karar |
|---|---|
| dönüş 16 bayt değil / depo x0:x1 değil | dokunulmaz (`genis_degil`, `depo_x0x1_degil`) |
| çağıranı yok (yalnız adresi alınan) | **dokunulmaz** (`cagiran_yok`) — tutucu: kanıt yok; meşru 16 baytlık yapı dönüşü dolaylı çağrılan işlevde de var (zstd `0x1b05a0`, DWARF 16 bayt) |
| bir çağıran x1'i okuyor | dokunulmaz (`ust_yari_okunuyor`; meşru yapı dönüşü) |
| çağıran var, hiçbiri dönüşü okumuyor | dokunulmaz (`okuyan_yok`; boy kanıtı yok) |
| parametre kanıtı tutarsız | dokunulmaz (`param_<neden>`) |
| öbürü | daraltılır, boy = en geniş okuma |

- Çare (a) (önsöz) bu pakette yok (`bildirim.py` V-İ'nin). Kuraldan sonra kalan `[16]` bildirimleri sayılır.

## 2. Beklentiler (S8; kol K = taban, A = `acik`, A2 = `acik_donus`; aynı ikili sırası)

| | Beklenti |
|---|---|
| B1 | Küçük sınama (`cat`, `tree`): daraltılan cat 2, tree 5; kalan 16 baytlık tree 1 (çağıransız); `__stack_chk_fail` argümanlı çağrı 0 (A ile aynı) |
| B2 | S8'de 16 baytlık dönüşlü işlev K 10 → A 225 → **A2 40 … 85** (TAHMİN); meşru 4 (zstd) A2'de 16 bayt kalır (4 / 4) |
| B3 | Debian 149 (A'da yanlış 16 bayt): A2'de DWARF'a göre **doğru boya inen 85 … 125** (TAHMİN); 16 bayt kalan 20 … 55 (TAHMİN); yanlış boya (16 değil, kaynak boyu değil) inen 0 … 20 (TAHMİN) |
| B4 | K → A2'de `void` → değer doğru olan **≥ 316** (A'da 321; TAHMİN 316 … 321); K → A2 yeni yanlış (A'da olmayan yanlış sınıf) 0 … 5 (TAHMİN) |
| B5 | Ürünün kendi çıktısı (yeniden oynatma, ürünün komutları): `donusum` A → A2 **+15 … +40** (TAHMİN); `onsoz` A → A2 +2 … +10 (TAHMİN); ölçüm kolu (K4P / K5P `--hedef urun`) = ürün, dosya dosya fark 0 |
| B6 | Taban → A2'de DÜŞEN dosya: A'da 34 (5 + 29) → A2'de **0 … 10** (TAHMİN; kalanlar çağıransız / üst yarı okunan işlevlerin bildirimi); her düşen incelenir |
| B7 | Decompile metni A ↔ A2: değişen işlev = daraltılan işlevler + çağıranlarının bir kısmı; **daraltılanların dışında değişen işlev 0 … 300** (TAHMİN; çağrı satırı ve argüman sayısı kilitlenen imzadan); işlev kümesi / boy farkı 0 |
| B8 | Ad hattı K ↔ A2: değişen işlev adı **0 … 3**; yeni kanal ateşlemesi 0; doğru → yanlış (tam DIE ölçütü) 0 … 3 (TAHMİN) |
| B9 | Bayrak kapalı ve `acik`: kod yolu değişmiyor (yalnız `acik_donus` dalı eklendi); `cat`, `tree`'de ürün çıktısı bayt eşit (kapalı ↔ taban, `acik` ↔ ana oturumun A kolu; gürültü maskeli, bilinen BSim sırası farkı dışında) |
| B10 | Daraltma geçişinin süresi ikili başına 1 … 60 sn (TAHMİN; yük altında; bir tam decompile geçişi + daraltılanlarda ikinci geçiş) |

## 3. Mutasyon listesi (≥ 8; `scripts/measurement/mutation_specs_s2.json`)

Bayrak kapısı (`acik_donus` değeri), `acik`'ın S-1 davranışının değişmemesi (kapı `acik`'ta açık, daraltma kapalı), alan yokken kapalı, kanıt koşulunun iki yarısı (x0:x1 deposu; üst yarı okunmuyor), 16 bayt koşulu, çağıransız işlevde tutucu davranış, okuyan yokken dokunmama, boy seçimi (en geniş okuma), `SUBPIECE` ofsetinin sayılması, `tam:` kullanımda çıkış boyu, depo denetiminin iki yazmacı birlikte istemesi, parametre kanıtı tutarsızken dokunmama, işlenemeyen (thunk) işlevin atlanması, imza işleme açıkken atlama, rapor dosyasının `ghidra_imza_isleme.json` olmaması (GK-AD1).
