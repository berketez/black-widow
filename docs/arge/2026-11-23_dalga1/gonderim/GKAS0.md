# GKAS0 — GK-AS0: argüman sayısı tutarlılığı yoklaması (iki geçişli decompile; A-42 küçük sınama; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu: `~/karadul_olcum/ghidra_kuyruk.sh`, iki yuva), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-31, A-34, A-35, A-41, A-42), **`docs/arge/2026-11-19_mythos/gerikurma/ENGEL_SAYIMI.md` (tamamı; bu paketin nedeni)**, `gerikurma/GK-C.md` (H3'ün ayrışımı: `cagri_tip`), `gerikurma/GK-C2.md` (ürün kipi ölçümü, K2 kolu), `karadul/ghidra/headless.py` (decompile yolu; yalnız OKU), `karadul/ghidra/scripts/decompile_all.py` (yalnız OKU), `scripts/arge/gerikurma/{onsoz_olc,urun_onsoz_olc,engel_sayimi}.py`.

## Neden

S8'de derlenmeyen dosyaların 664'ü **yalnız** argüman sayısı hatasına takılıyor ("too few / too many arguments"), 1 943'ü yalnız argüman sayısı + tamsayı ↔ işaretçi dönüşümüne. Neden: Ghidra her işlevi ayrı çözüyor; çağıranın gördüğü argüman sayısı ile çağrılanın gövdesinden çıkan parametre sayısı birbirini bağlamıyor. Kökten çözümün adayı Ghidra tarafında: bütün işlevlerin decompiler'ca bulunan imzasını program veritabanına işle, sonra yeniden decompile et; ikinci geçişte çağıran, çağrılanın imzasını görür. Bunun işe yarayıp yaramadığı, yan etkisi ve süresi **hiç ölçülmedi**. Bu paket yalnız onu ölçer: ürün koduna dokunmaz.

## Ana oturumun hükümleri

1. **Bu bir yoklamadır (A-42):** yalnız `debian/cat` (109 dosya) ve `debian/tree` (120 dosya). Sonuç iyi çıksa bile büyüğünü KOŞMA; karar ana oturumun.
2. **Ürün koduna dokunulmaz.** `karadul/ghidra/headless.py` ve `decompile_all.py` değişmez (ÖL-3 / HZ-4a zinciri). Yoklama, ürünün Ghidra'yı açış biçimini (analiz seçenekleri, decompile seçenekleri) olabildiğince aynen kullanan ayrı bir arge betiğidir; ürünle fark kalan her seçenek ilerleme dosyana yazılır.
3. **Üç kol, aynı ikili, aynı Ghidra sürümü:**
   - **T (taban):** bugünkü tek geçiş. Önce bunun, S8 tabanındaki kayıtlı çıktıyla (`ANA/s8_taban_534e252b/debian/…/ws/…/reconstructed` ya da ham decompile dökümü) işlev işlev aynı gövdeyi verdiğini göster; vermiyorsa farkı say ve yaz (yoklamanın tabanı ürünle aynı değilse sonuç ürüne taşınamaz).
   - **İ1 (imza işle + yeniden decompile):** birinci geçişte her işlev için decompiler'ın bulduğu parametreleri ve dönüş tipini veritabanına işle (`HighFunctionDBUtil.commitParamsToDatabase` ve dönüş için karşılığı; kaynak türü çözümleme), sonra bütün işlevleri yeniden decompile et.
   - **İ2 (Ghidra'nın kendi çözümleyicisi):** "Decompiler Parameter ID" çözümleyicisi açık, tek decompile geçişi. (Kullanılamıyorsa nedenini yaz; kol "ölçülemedi" olur.)
4. **Ölçülen (ön kayıtlı):** her kolda aynı ölçüm zinciri: gövdeleri ürünün yaptığı gibi dosyalara koy (ürünün yeniden kurma adımlarını koşmak ağırsa: ham decompile gövdelerini işlev başına bir dosya yap, önsözü `bildirim.py` ile üret; kollar arasında yöntem AYNI olsun ve yöntemi yaz) → `clang -fsyntax-only` → (a) "too few / too many arguments" hatası taşıyan dosya ve hata sayısı, (b) geçen dosya sayısı (katı kip), (c) `-Wint-conversion` hatası taşıyan dosya, (d) işlev başına parametre sayısı değişen işlev sayısı (T ↔ İ1, T ↔ İ2), (e) dönüş tipi değişen işlev sayısı, (f) gövdesi değişen işlev sayısı ve ad haritasına etkisi (adlar bu yoklamanın konusu değil; yalnız say), (g) Ghidra süresi (çözümleme + decompile; "yük altında", `uptime` künyeli; süre HÜKMÜ değil, mertebe).
5. **Yanlış imza riski:** decompiler'ın bulduğu parametre sayısı yanlış olabilir (kullanılmayan yazmaç, yanlış çağrı düzeni); işlenince hata çağıranlara yayılır. Bunu ölç: İ1'de **kaynağı elde olan** ikili kullan (`~/karadul_olcum/kimlik_v1/x_tree/tree-2.2.1`: kendi derlediğimiz, simgeli ve simgesiz kopyalar; hiçbiri çalıştırılmaz) ve işlenen parametre sayısını kaynak işlevinin gerçek parametre sayısıyla karşılaştır (işlev eşlemesi simgeli kopyadan). Doğru / fazla / eksik sayıları yaz. Bu sayı olmadan "argüman hatası azaldı" bir iyileşme sayılmaz: hataları susturmak ile imzayı düzeltmek ayrı şeylerdir.
6. **Ghidra kuyruğu:** her Ghidra koşusu `~/karadul_olcum/ghidra_kuyruk.sh GKAS0 <etiket> <komut>` ile. Aynı anda en çok bir koşun olsun. Hedef ikili ÇALIŞTIRILMAZ; yalnız Ghidra'nın durağan çözümlemesi ve decompile.
7. **Sahte veri yok; uydurma yok.** Ölçülemeyen kol "ölçülemedi" diye yazılır.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AS0_on_kayit.md`)

Kendi beklentini sayıyla yaz. Ana oturumun TAHMİNİ (ölçüm değil): İ1'de argüman sayısı hatası taşıyan dosya en az yarıya iner; geçen dosya artar; parametre sayısı değişen işlev payı %10–%40; İ1'in Ghidra süresi T'nin 1,5–2,5 katı. Karar kuralı (ana oturumun kullanacağı; sen yalnız sayıları ver): İ1 argüman hatalı dosyayı ≥ %50 azaltıyor **ve** hüküm 5'teki doğruluk ölçümünde "eksik" + "fazla" payı tabanınkinden kötü değilse ürün paketi yazılır.

## Yazabileceğin dosyalar

Yeni `scripts/arge/gerikurma/imza_isle_yokla.py` (+ gerekiyorsa aynı dizinde tek amaçlı Ghidra betiği `imza_isle_ghidra.py`), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-AS0.md` (ilerleme) ve `GK-AS0_on_kayit.md`. Test ve mutasyon bu pakette yok (ürün kodu yok); betiğin kendi tutarlılık denetimleri (T kolunun tabanla eşitliği) betiğin içinde. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS0/` (Ghidra projeleri dahil; 10 GB sınırı).

## Dokunma

`karadul/` altındaki her dosya (yalnız okunur ve içe aktarılır); `scripts/arge/gerikurma/` altındaki var olan betikler; `ANA/` (salt okunur girdi).

## Sıra

1. Ürünün Ghidra açılışını oku, yoklama betiğini yaz, T kolunu `cat`'te koş ve tabanla eşitliğini göster. 2. Ön kayıt → commit. 3. İ1 ve İ2, `cat`. 4. Üç kol, `tree`. 5. Hüküm 5'in doğruluk ölçümü (kendi derlediğimiz tree). 6. Sonuç tablosu.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: `cat` ve `tree`'de argüman sayısı hatası taşıyan dosya T → İ1 → İ2 ve geçen dosya T → İ1 → İ2. Sonra T'nin tabanla eşitliği, hüküm 4'ün (a)–(g) sayıları kol kol, hüküm 5'in doğruluk tablosu (doğru / fazla / eksik; T ve İ1), ürünle kalan seçenek farkları, gördüğün yan etkiler (ad, tip, gövde), süreler, öneri (ürüne nasıl bağlanır; hangi dosya, hangi zincir), koşu kökünün yolu ve boyutu.
