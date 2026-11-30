# GKD4 — GK-D4: K1'de belgeli dönmez hedef kabulü ve arm64e saplama çözücüsü (A-45, A-48; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-17, A-19, A-23, A-34, A-35, A-42, A-45, **A-48**), **`docs/arge/2026-11-19_mythos/gerikurma/K1_INCELEME.md` (tamamı; "Sonuç: GK-D3" ve "Açık kalanlar")**, `gerikurma/GK-D3.md` (tamamı; kalem 5'in maliyeti, yön kuralı, ölçüm yolu), `gerikurma/GK-KT.md` (`DONMEYEN_ADLAR`), `karadul/reconstruction/gerikurma/{karsilastir_komut,imza_tablosu}.py`, `tests/test_gk_d_k1.py`, `scripts/arge/gerikurma/k1_olc.py`.

## Neden

GK-D3'ün "işlev sonlandırıcıyla bitmeli" kuralı (İ-5) doğru ama pahalı: aynı derlemenin çiftlerinde `geçti`'nin %8,8–%13,9'unu `hükümsüz` yapıyor. Hepsi dönmeyen bir çağrıyla (`abort`, `__stack_chk_fail`, `err` …) biten işlev. Bugün A kümesinde etkisi 0; ama yığın korumalı işlevler derlenmeye başlayınca (GK-KT, GK-VT) hepsi bu kurala takılacak. Bu paket, **belgeli** dönmez işlevle biten işlevi sonlandırıcıyla bitmiş sayar. Bu yeni bir KABUL kuralıdır: GK-D3'ün yön kuralının tersine `hükümsüz` → `geçti` üretir; bu yüzden kendi ön kaydı ve N1 ölçümü var. İkinci kalem küçük bir güvenlik düzeltmesi.

## Ana oturumun hükümleri

1. **Kural (iki kipte):** işlevin (ya da ayrılmış parçasının) son sözcüğü `bl` ise ve o `bl`'nin başvuru hedefi **dışa bağlı, adı `imza_tablosu.DONMEYEN_ADLAR`'daki bir C adına karşılık gelen** simgeyse işlev sonlandırıcıyla bitmiş sayılır. Ad eşlemesi tablonun kendi işleviyle (`c_adi`; Mach-O'da simge = `_` + C adı; biçim nesneden okunur, addan tahmin edilmez). Bağlı kipte ek koşul: özgün ikilide o `bl`'nin gittiği yuva / saplama aynı ham simgeye bağlı olmalı (İ-3'ün kuralı; zaten hedef eşlemesi bunu denetliyor: ikisi birlikte geçerli olmalı).
2. **Kabul edilmeyenler (hükümsüz kalır):** `blr` (dolaylı çağrı); program içi işleve `bl` (adı ne olursa olsun: `FUN_…`, kurtarılmış ad, `static`); tabloda olmayan içe aktarım; ekli hedef (`sym + n`); çıktının ad haritasından gelen ad (çıktı bir işleve `abort` adını vermiş olabilir: yalnız özgün ikilinin içe aktarım yuvası kanıttır). Nesne ↔ nesne kipinde hedef simgesi tanımsız (içe aktarılan) olmalı; aynı birimde tanımlı `abort` adlı işlev kabul edilmez.
3. **`DONMEYEN_ADLAR` değişmez.** Küme GK-KT'nin belgeli kümesidir (12 ad); ekleme bu paketin işi değil. Kümeyi içe aktar, kopyalama.
4. **arm64e saplama çözücüsü:** `BagliCozucu.yuva_adi`'nin saplama taraması, `adrp` ile `ldr` arasında sayfa yazmacına yazan bir komut (`add` dahil) görürse `None` döner (bugün aradaki `add`'i yok sayıp sayfanın ilk yuvasını okuyor). Yapay saplamayla test; gerçek ikililerde değişen hüküm beklenmez (ölç).
5. **Yön kuralı bu pakette şöyle:** kalem 4 yalnız güvenli yöne gider. Kalem 1 yalnız `hükümsüz ("işlev sonlandırıcıyla bitmiyor")` → başka hüküm geçişi üretebilir; başka hiçbir hücre değişemez; `geçmedi` → `geçti` OLAMAZ. Ölçümle göster (hücre hücre, önceki sürümle).
6. **Başka hiçbir şeye dokunma:** `komut_eş`, maskeler, hedef eşleme, parça karşılaştırması aynen.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-D4_on_kayit.md`)

- **H1 (asıl hüküm):** N1 ve N2'de kabul 0 kalır: sınama 0 / 740 ve 0 / 218, geliştirme 0 / 707 ve 0 / 142, ek 0 / 1 098 ve 0 / 283. Biri bile `geçti` alırsa kural geri alınır, bulgu yazılır.
- **H2:** P(c)'de geri kazanılan hücre sayısı (beklentini kümeler başına sayıyla yaz; GK-D3'ün İ-5 maliyeti 297 / 145 / 383) ve hâlâ `hükümsüz` kalanların nedeni (program içi dönmez çağrı, `blr`, soğuk parça …).
- **H3:** P(c)'de `geçmedi` 0 kalır.
- **H4 (A kümesi):** mac 253, Debian 184 değişmez (bugün geçenlerin hiçbiri `bl` ile bitmiyor); `hükümsüz` → `geçti` olan işlev varsa tek tek listelenir.
- **H5:** yeni kuralın N1'de **sınandığını** göster: N1 mutantlarından kaçı dönmez çağrıyla biten bir işlevde (kural devredeyken karşılaştırılan hücre sayısı). Bu sayı küçükse "N1'de 0"ın gücü de küçüktür: dürüstçe yaz. Ek olarak hedefli sınama: dönmez çağrıyla biten işlevlerde, çağrıdan ÖNCEKİ kodu bozan en az 30 mutantı (var olan N1 kümelerinden seçerek; yeni küme kurma) ayrıca say.
- **H6:** her kalem için mutant; hepsi ölür; eski 65 mutant yine ölür.
- **H7:** `tests/test_gk_d_k1.py` yeşil; tam takım: `DURUM.md`'deki birleşik sayı + yeni testlerin / 28 atlandı / 0 kaldı.

## Ölçüm yolu

GK-D3'ünkiyle aynı (`GK-D3.md` "Ölçüm"): dondurulmuş kümeler `GKD/{tam,ek,kucuk}/<program>/kume.json`, A kümesi `k1_olc.py aday` (çıktı yalnız `GKD/gkd4_aday/` altına; derleme düzeni oraya yazabiliyor). Önce `kume_kucuk_tree` ve `debian/cat` (A-42). Önceki sürümün hücre kayıtları: `ANA/dogrulama/gkd3/{sinama,gelistirme,ek}.json` ve `GKD/ana_dogrulama_gkd3/` (ana oturumun doğrulama koşusu; okunur).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/karsilastir_komut.py` (yalnız `sonlandiriciyla_biter` çevresi ve `yuva_adi`'nin saplama taraması), `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-D4.md` ve `GK-D4_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKD4/` (+ `GKD/gkd4_aday/`).

## Dokunma

`karadul/reconstruction/gerikurma/{imza_tablosu,bildirim,tip_kumesi,yerlestir,oykun}.py`, `scripts/arge/gerikurma/` altındaki betikler (`k1_olc.py` dahil; gerekirse DUR ve yaz), `GKD/` ve `ANA/` altındaki var olan dosyalar.

## Sıra

1. Ön kayıt → commit. 2. Kalem 4 (saplama) + test + mutant → commit. 3. Kalem 1 + testler (kabul edilen ve edilmeyen her durum için ayrı test) + mutantlar → commit. 4. Küçük sınama. 5. Dondurulmuş kümeler (H1–H3, H5), hücre hücre karşılaştırma. 6. A kümesi (H4). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: N1 / N2 kabulü (üç küme); P(c)'de geri kazanılan hücre (üç küme); A kümesi mac / Debian. Sonra H1–H7, H5'in iki sayısı (kural devredeyken sınanan N1 hücresi; hedefli 30 mutant), hâlâ `hükümsüz` kalanların dökümü, hücre geçiş tablosu (önceki sürüm ↔ bu sürüm), saplama düzeltmesinin etkisi, test / mutant sayıları, commit listesi, karşılaştırıcının yeni sha256'sı, koşu köklerinin yolu ve boyutu.
