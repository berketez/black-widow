# GK-D4 ön kaydı (ölçümden ÖNCE; 2026-11-30 11:4x)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD4.md`. Taban main `2f06699b` (karşılaştırıcı sha256 `8b7c656d…`, GK-D3'ün son sürümü). Bu kayıt, kod yazılmadan ve hiçbir küme bu paketin koduyla koşulmadan yazıldı. Tutmayan beklenti silinmez; eşik sonradan değişmez.

## Kuralın ölçümdeki tanımı (dondurulan metin)

- **Dönmez çağrıyla biter (nesne kipi):** görüntünün (işlev ya da ayrılmış parçası) son sözcüğü `bl` (`w & 0xFC000000 == 0x94000000`); o sözcükte tek bir başvuru var, türü `dal26`; hedefi `adlı_genel`, eki 0; hedef simgesi nesnede **tanımsız** (Mach-O `N_UNDF`, değer 0; ELF `SHN_UNDEF`); `imza_tablosu.c_adi(ham ad, nesnenin biçimi)` `imza_tablosu.DONMEYEN_ADLAR`'da. Biçim `Nesne.bicim`'den okunur.
- **Bağlı kip:** aday tarafı yukarıdaki koşulu sağlar VE özgün ikilide aynı son `bl`'nin hedef adresi `BagliCozucu.yuva_adi` ile çözüldüğünde aday hedefinin **ham** simge adını verir (`_yuva_es`). Ad haritasından (`ad_adresi`, `addan_adres`) gelen eşleşme bu kuralda kanıt sayılmaz. Hedef eşlemesi (`esle`) ayrıca ve değişmeden geçerli.
- **Kabul edilmeyenler:** `blr`; program içi (tanımlı, `static` ya da genel) işleve `bl`; tabloda olmayan içe aktarım; ekli hedef; çıktının ad haritasından gelen ad; aynı birimde tanımlı `abort` adlı işlev.

## Beklentiler

| No | Beklenti | Eşik |
|---|---|---|
| **H1** | N1 ve N2 kabulü 0 kalır: sınama 0 / 740 ve 0 / 218; geliştirme 0 / 707 ve 0 / 142; ek 0 / 1 098 ve 0 / 283 (küçük 0 / 90, 0 / 57). Biri bile `geçti` alırsa kural geri alınır, bulgu yazılır. | tam 0 |
| **H2** | P(c)'de `hükümsüz` → `geçti` geri kazanılan hücre (GK-D3'te İ-5'in maliyeti sınama 297, geliştirme 145, ek 383; küçük 86). TAHMİN (dağılımı ölçülmedi; tetiklenen hedeflerin adları GK-D3'te sayılmadı): **sınama 60–240, geliştirme 40–140, ek 80–320, küçük 20–86**. Hâlâ `hükümsüz` kalanların beklenen nedenleri: program içi dönmez çağrı (redis `_serverPanic` / `_serverAssert` türü, tree / sqlite3'ün kendi hata işlevleri), soğuk parçanın program içi hedefe `bl`'si, tabloda olmayan içe aktarım (ör. `___assert_rtn` dışındaki varyantlar, `_longjmp`'un `_siglongjmp` gibi kardeşleri). `blr` ile biten 0 (GK-D3: son sözcük hepsi `bl`). | aralık |
| **H3** | P(c)'de `geçmedi` 0 kalır (dört kümede). | tam 0 |
| **H4** | A kümesi: mac 253, Debian 184 değişmez; `hükümsüz` → `geçti` olan işlev 0 (GK-D3: A kümesinde sonlandırıcısız biten aday hiçbir düzeyde yok). Olursa tek tek listelenir. | tam |
| **H5a** | N1'de kuralın sınandığı hücre: A tarafı görüntüsü (işlev ya da bir parçası) dönmez çağrıyla biten N1 hücresi sayısı (küme başına; 25 hücre / mutant). TAHMİN: N1 mutantlarının %3–15'i (sınama 20–110 mutant, geliştirme 20–100, ek 30–160). Bunlardan GK-D3'te `hükümsüz (sonlandırıcı)` olan hücre sayısı ayrıca yazılır (kuralın hükmü gerçekten belirlediği hücre); TAHMİN: çok küçük (0–30 hücre), çünkü mutant işlevin baytını çoğunlukla değiştirir ve `geçmedi` sonlandırıcı denetiminden önce verilir. Bu sayı küçükse "N1'de 0"ın gücü de küçüktür. | sayım + 0 kabul |
| **H5b** | Hedefli sınama: dönmez çağrıyla biten işlevlerde, çağrıdan ÖNCEKİ kodu bozan (A ile mutant nesnesinin son sözcükten önceki baytları farklı) en az 30 N1 mutantı var olan kümelerden seçilir ve ayrıca sayılır. Kabul 0. Yeterli mutant yoksa (< 30) sayı olduğu gibi yazılır, yeni küme kurulmaz. | ≥ 30 mutant, 0 kabul |
| **H6** | Her kalem için mutant (kalem 1 en az 6: bl denetimi, tanımsızlık, ek, tablo üyeliği, biçim / ad eşlemesi, bağlı kipte yuva denetimi; kalem 4 en az 1); hepsi ölür; eski 65 mutant yine ölür (bayatlayan `find` düzeltilir ve yazılır). | hepsi ölür |
| **H7** | `tests/test_gk_d_k1.py` yeşil (149 + yeni); tam takım: `DURUM.md`'deki birleşik sayı + yeni testler / 28 atlandı / 0 kaldı (DURUM.md'de birleşik sayı yazılmamışsa beklenen 11 905 + yeni testler). | 0 kaldı |
| **Y** (yön) | Kalem 4: yalnız `geçti` → `hükümsüz` / `geçmedi` → `hükümsüz` yönünde geçiş (gerçek ikililerde değişen hüküm beklenmez: 0). Kalem 1: yalnız `hükümsüz ("işlev sonlandırıcıyla bitmiyor")` ve `hükümsüz ("ayrılmış parça hükümsüz: işlev sonlandırıcıyla bitmiyor")` hücreleri değişebilir; başka hiçbir hücre değişmez; `geçmedi` → `geçti` 0. Önceki sürümle hücre hücre ölçülür. | tam |
| **S** (saplama) | Kalem 4'ün A kümesindeki etkisi 0 (mac/tmux `__auth_stubs` yok; ELF PLT'de `adrp` ile `ldr` arasında komut yok). | 0 |

## Ölçüm yolu (dondurulan)

- Dondurulmuş kümeler `GKD/{tam,ek,kucuk}/<program>/kume.json`; `scripts/arge/gerikurma/k1_olc.py cift` (resmî sayılar) ve hücre hücre geçiş için GK-D3'ün `gecis_olc.py`'sinin kopyası (`GKD4/gecis_olc.py`; sürümler: `2f06699b` taban, kalem 4 commit'i, kalem 1 commit'i).
- A kümesi `k1_olc.py aday`, çıktı `GKD/gkd4_aday/`; önce küçük sınama: `kume_kucuk_tree` ve `debian/cat` (A-42).
- Önceki sürümün hücre kayıtları (`ANA/dogrulama/gkd3/`, `GKD/ana_dogrulama_gkd3/`) salt okunur; geçiş ölçümü taban sürümle bu kayıtların sayılarını vermelidir (vermezse önce o fark açıklanır).
