# GKVT2 — GK-VT2: önsözde veri bildirimi veri dökümünden ve kullanım biçiminden (A-41; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §8.3, **`gerikurma/GK-VT1.md` (tamamı; "GK-VT2 için notlar ve öneri" bağlayıcı girdidir)**, `gerikurma/GK-C.md`, `gerikurma/GK-C2.md`, `gerikurma/GK-KT.md` ("dürüst okuma": 80 yeni dosyanın 78'i), `gerikurma/GK-E2.md` ("`fark_var`'ların sınıflaması": `DAT_` dizi bildirimi), `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,onsoz_olc,k2_aday_olc,cift_kumesi}.py`, `tests/test_gk_c_bildirim.py`.

## Neden

Önsöz bugün tipi bilinmeyen her veri simgesini tek biçimde bildiriyor: `extern undefined1 AD[];`. İki sonucu ölçüldü:

- Çıktı adı **skaler değer** gibi kullanıyorsa (`DAT_00222a00 != 0`) dizinin adresi karşılaştırılıyor: hep doğru. debian/tmux `FUN_0018d270`'te aday tek `ret`'e derleniyor; özgün 8 bayt okuyup dallanıyor (K2'nin karşı örneğiyle gösterildi). Derleniyor ama yanlış davranıyor.
- GK-KT'nin kazandırdığı 80 dosyanın 78'i veri simgesinin değeri yerine **adresini** geçirerek derleniyor (`stderr` gibi).

GK-VT1 veri simgelerinin tipini ve boyunu `static/ghidra_data.json`'a döküyor (öntanımda açık); önsöz onu henüz okumuyor.

## Ana oturumun hükümleri

1. **Uydurma yok** (tasarım §9.2): bildirimin tipi ya dökümden gelir ya da yazılmaz. Dökümün `boyut` alanı nesne boyutu DEĞİLDİR (GK-VT1 notu 2): adresteki ilk öğenin boyudur.
2. **Eşleme:** önsöz adı dökümde önce birebir, bulunmazsa `_` öneki atılarak aranır (GK-VT1 notu 1). `durum: kesildi` ise bugünkü davranışa düşülür ve ayrı sayılır (notu 7). Döküm dosyası yoksa bugünkü davranış bayt eşit korunur (eski çıktılar).
3. **Biçim, kullanım biçimine göre** (GK-VT1 notu 2; `bildirim.py`'nin `_veri_kullanimi` sayımı: adres alma / dizinleme / değer). Kararı sen tasarla ve ön kayda yaz; bağlayıcı çerçeve:
   - tipi dökümde bilinen (işaretçi vb.) ve birimde **değer** olarak kullanılan ad → tekil bildirim (`extern T AD;`);
   - yalnız adresi alınan / dizinlenen ad → eksik boyutlu dizi (`extern T AD[];`), tip dökümden; tip yoksa bugünkü `undefined1`;
   - **tipi bilinmeyen ve değer olarak kullanılan ad:** bugünkü dizi bildirimi YAZILMAZ (yanlış davranan aday üretiyor). Dökümde boyu varsa (`undefined1/2/4/8`) ya da erişim genişliği tek ve belliyse `extern undefinedN AD;` yazılabilir mi: bunu ölç (aşağıda), ön kayıtta kuralını sabitle; ikisi de yoksa bildirim yazılmaz ve `veri_bicimi_belirsiz` diye sayılır (dosya derlenmez: dürüst kayıp);
   - aynı ad aynı projede bir birimde değer, öbüründe dizi gibi kullanılıyorsa: birimler arası tutarlılık kuralını yaz (bağlama aşamasında tek tanım olacak; çelişen iki bildirim B2'yi bozar) ve say.
4. **Birimler arası tek bildirim:** aynı adın projedeki bütün birim önsözlerinde aynı bildirimi alması hedeftir; tutmadığı ad sayısı ölçülür (0 değilse nedenleriyle).
5. **Ölçüm (S8 ürün kipi; girdi `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/`, main `82595172`, bugün koşuldu; `BITTI` dosyası varsa hazır; A-42: önce `debian/coreutils/cat`):** `urun_onsoz_olc.py`'ye yeni kol **`K4`** (= K3 + veri dökümü). K3 → K4:
   - (a) geçen dosya; K3'te geçip K4'te düşen (nedeniyle: çoğu "dürüst kayıp" olmalı) ve yeni geçen;
   - (b) **yanlış davranış adayı sayısı:** dizi bildirilip değer olarak kullanılan ad geçişi, önce → sonra (sonra 0 olmalı); veri simgesinin adresini değer yerine geçiren çağrı (GK-KT'nin 78 dosyası) önce → sonra;
   - (c) bildirim kaynağı dağılımı: dökümden tipli / dökümden boylu / eski biçim / yazılmayan (nedeniyle);
   - (d) **doğruluk** (kaynağı elde olan ikili; GK-VT1'in `GKVT1/ozet` düzeni ve kendi derlediğimiz tree): yazılan bildirimin biçimi (tekil / dizi) ve tipi gerçek tanıma karşı doğru / yanlış; `undefinedN` kuralının doğruluğu ayrı satır.
6. **Davranış denetimi (K2):** debian/tmux `FUN_0018d270` K2 ile önce → sonra (aday GK-E2'deki gibi derlenir; birim önsözü senin dalından; `k2_aday_olc.py`'nin işlevlerini içe aktar, betiği değiştirme; derleme çıktın kendi kökünde, `cift_kumesi.derle` kökü reddederse `GKD/gkvt2_aday/`). Beklenti: `fark_var` kalkar ya da birim artık derlenmez (dürüst kayıp); hangisi olduğunu yaz. Ayrıca Ölçüm 2'nin 200 çiftinden önsözü değişen birimler yeniden derlenip ölçülür: hüküm değişen her çift yazılır (yeni `fark_var` çıkarsa DUR). **A-46 aynen;** K2 damga yazmaz (A-47).
7. **`bildirim.py` saf kalır** (dosya okumaz); döküm çağıranın verdiği girdidir. Ürünün hiçbir yerinden çağrılmıyor; bu paket de bağlamaz.
8. **Veri imza tablosu** (`stderr` → `FILE *`; GK-VT1 notu 3) bu pakette YOK: yalnız kaç adın bundan yararlanacağını say.
9. **Ghidra kuyruğu:** yalnız K2 koşuları; `~/karadul_olcum/ghidra_kuyruk.sh GKVT2 <etiket> <komut>`; aynı anda en çok bir koşun.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-VT2_on_kayit.md`)

Karar tablosu (hüküm 3) sabitlenmiş hâliyle. V1 dizi bildirilip değer kullanılan ad geçişi K3 → K4: sonra 0. V2 geçen dosya K3 1 785 → K4 (beklentin; düşebilir). V3 dökümden tipli bildirim payı (beklentin). V4 doğrulukta tekil / dizi biçimi doğru payı (beklentin; eşik sen yaz). V5 `FUN_0018d270` hükmü. V6 döküm yokken çıktı bayt eşit (8 / 8). V7 belirlenimcilik. V8 mutant ≥ 10, hepsi ölür; GK-C ve GK-KT'nin mutantları yine ölür. Ana oturumun TAHMİNİ (ölçüm değil): geçen dosya 1 785'ten 1 700–1 780'e düşer; düşenlerin çoğu bugün yanlış davranan adaydır.

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/bildirim.py` (veri bildirimi: evrenin veri kısmı, `birim_onsozu`'nun veri satırı, `_veri_kullanimi`, yeni neden / kaynak adları), `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K4 kolu ve sayımları), `tests/test_gk_c_bildirim.py` (bayatlayan), yeni `tests/test_gk_vt2_veri_bildirimi.py`, `scripts/measurement/mutation_specs_gk_c.json` ve `mutation_specs_gk_kt.json` (bayatlayan metin), yeni `scripts/measurement/mutation_specs_gk_vt2.json`, yeni `scripts/arge/gerikurma/veri_bildirimi_olc.py` (doğruluk ve K2 denetimi), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-VT2.md` (ilerleme dosyası) ve `GK-VT2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT2/`.

## Dokunma

`bildirim.py`'nin işlev bildirimi kısmı (çelişki kuralı dahil), `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu,karsilastir_komut,imza_tablosu,tip_kumesi}.py`, `karadul/reconstruction/c_project_builder.py` (GK-TK'nin elinde), `karadul/ghidra/`, `karadul/config.py`, `scripts/arge/gerikurma/{k2_aday_olc,derlenebilirlik,imza_isleme_olc}.py`, `ANA/`, `GKD/`, `GKVT1/`, `GKE2/` altındaki var olan dosyalar.

## Sıra

1. Dökümün alanlarını ve önsözün veri yolunu oku; sayım: S8'de değer olarak kullanılan ad geçişi (tipli / boylu / hiçbiri). 2. Ön kayıt (karar tablosuyla) → commit. 3. Karar + testleri → commit. 4. K4 kolu → commit. 5. `cat`, sonra S8 (V1–V3, V6, V7). 6. Doğruluk (V4). 7. K2 denetimi (V5). 8. Mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de geçen dosya K3 → K4; dizi bildirilip değer kullanılan ad geçişi önce → sonra; `FUN_0018d270`'in K2 hükmü önce → sonra. Sonra: karar tablosu, V1–V8, düşen dosyaların nedenleri, bildirim kaynağı dağılımı, doğruluk tablosu, birimler arası tutarsız ad sayısı, veri imza tablosundan yararlanacak ad sayısı, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
