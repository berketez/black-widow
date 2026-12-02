# GKAD1 — GK-AD1: imza işleme açıkken yerel / parametre ad kanalları — tip kanalı, veri akışı kanalı, çakışma eki (A-13, A-14, A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, sabit ürün ağacı), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-14, A-17, A-19, A-27, A-34, A-35, A-42; **"ad kanalı susturulmaz, düzeltilir"; tek mod gevşek ölçüt**), **`docs/arge/2026-11-19_mythos/gerikurma/GK-AS3.md` ve `GK-AS3_on_kayit.md` (tamamı: değişken kimliği, sınıf tablosu, kanal kanal doğruluk, 58 kayan bağın düzeneği, öneriler)**, `gerikurma/GK-AS2.md` (kollar K / E / EV2), `karadul/reconstruction/c_namer.py` (özellikle `_strategy_type_based`, `_strategy_dataflow`, gövde tabanlı parametre adlandırma notu: "`func_info.params` boş → tip ve veri akışı kanallarının parametre döngüsü hiç ateşlenmiyor", çakışma eki: `unique_name` ve yerel kapsam), `karadul/reconstruction/engineering/semantic_namer.py` (`call_graph_propagation`), `scripts/arge/gerikurma/ad_bagi_olc.py`, `tests/test_c_namer_*.py`.

## Neden

İmza işleme derlenebilirliği çok artırıyor (S8, ölçüm kolu: 2 765 → 3 795 dosya) ama öntanımda açılamıyor: GK-AS3'ün ölçümü (ana oturum yeniden üretti; çıktılar bayt eşit) ad hattında net kayıp gösterdi. Debian 7 ikilide (dbgsym, gevşek ölçüt, K → EV2): doğru adlandırılan değişken 596 → 580, **yanlış adlandırılan 7 415 → 9 860**. Artışın kaynağı:

- **`type_based`:** bayrak kapalıyken 0 bağ, açıkken 2 023 bağ, 30'u doğru (≈ %1,5). Olası neden (doğrula): bayrak kapalıyken Ghidra parametre üst verisi boş olduğu için kanalın parametre döngüsü hiç çalışmıyor; imza işleme parametreleri doldurunca hiç ölçülmemiş bir kanal ilk kez ateşleniyor.
- **`dataflow`:** yok → yanlış 405, doğru → yanlış 40. **`body_param`:** 336 / 12. **`local_var`:** 144 / 8.
- **Çağrı grafı yayılımı (R1):** bağ 1 301 → 236; kaybedilen 99 doğru adın 51'i buradan.
- **Çakışma eki:** aynı desene uyan değişkenlere verilen `_2`, `_3` Ghidra anahtarının sırasını izliyor; imza işleme bir değişken ekleyince ek komşu değişkene kayıyor (58 kayan bağın düzeneği).

## Ana oturumun hükümleri

1. **Önce ölç (kod değiştirmeden; ön kayıtla):** kanal kanal isabet tablosu, iki kolda (K ve EV2), yerel ve parametre ayrı, örnek ve tekil kaynak değişkeni düzeyinde (A-14), Wilson alt sınırıyla. `type_based`'in neden yalnız EV2'de ateşlendiğini koddan ve veriden göster. Yanlış adları sınıfla (en az 100 örnek ya da hepsi; depoya yalnız sınıf ve sayı): tipten türeyen genel ad mı (anlam taşımıyor), yanlış role mi işaret ediyor, doğru role yakın ama ölçütün kaçırdığı ad mı. Çağrı grafı yayılımının düşüş nedenini ölç (hangi adımda kaç bağ düşüyor).
2. **Düzelt, susturma (K-2 feedback):** her kanal için sırayla dene: (a) kanıtı güçlendir (kanal hangi ek koşulda doğru çıkıyor: tip + kullanım biçimi, çağrılan API'nin belgeli parametre adı vb.); (b) ad yerine **kanıt satırı** (A-14: eşiği sağlamayan kanal ad yazmaz, yorum / kanıt yazar); (c) hiçbir koşulda bilgi taşımıyorsa kanalın o dalı imza işlemeden gelen parametrelerde ad yazmaz, sayılır. Seçimi kanal başına sayıyla gerekçelendir. **Bayrak kapalıyken davranış değişmemeli** (bu paketin kapsamı imza işleme açıkken ortaya çıkan fark); kapalı kolda da eşik altı çıkan kanalları yalnız RAPORLA (karar Berke'nin).
3. **Çakışma eki:** ek sırası Ghidra anahtarının sırasından değil değişkenin **depolama kimliğinden** (GK-AS3'ün tanımı; kimliği kurulamayanda bugünkü sıra) türesin; bayrak kapalı kolda ad haritası değişiyorsa değişen kayıt sayısını ve doğruluk etkisini yaz (değişiklik ancak doğru ad kaybı 0 ise kabul).
4. **Çağrı grafı yayılımı:** nedeni bulunursa ve düzeltmesi dar ise yaz; değilse ölçümü ve öneriyi bırak (ayrı paket).
5. **Kabul (ön kayıtlı; `ad_bagi_olc.py` ile, aynı Debian 7 ikili):** EV2'de doğru → yanlış ≤ yanlış → doğru; doğru değişken ≥ 596 (K'nın sayısı); yanlış değişken ≤ 7 415 + senin yazacağın pay; kayan bağların taşıdığı doğru ad kaybı 0; bayrak kapalı kolda doğru ad kaybı 0. İşlev adları: değişen 0 (ya da tek tek gerekçeli). Tutmayan ölçüt silinmez, yazılır.
6. **Ölçüm yolu:** adlandırma adımları kayıtlı çalışma alanı üstünde yeniden oynatılabiliyorsa onu kullan (Ghidra gerekmez; birebirliğini `cat`'te göster); oynatılamıyorsa Debian 7 ikiliyi iki bayrakla Ghidra kuyruğundan koş (`~/karadul_olcum/ghidra_kuyruk.sh GKAD1 <etiket> <komut>`; sabit ürün ağacı). A-42: önce `cat` ve `sort`.
7. Depoya gerçek ad dökümü girmez (dbgsym adları, kurtarılan ad listeleri): yalnız sayı ve sınıf.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AD1_on_kayit.md`)

Kanal tablosu (önce), yanlış ad sınıfları, kanal başına seçilen yol ve gerekçesi. AD1 EV2'de yanlış değişken 9 860 → beklentin. AD2 doğru değişken 580 → beklentin (≥ 596 hedef). AD3 doğru → yanlış ≤ yanlış → doğru. AD4 bayrak kapalı kolda ad haritası: değişen kayıt (beklentin) ve doğru ad kaybı 0. AD5 kayan bağ 58 → beklentin. AD6 S8'de derlenebilirlik (EV2, K4 kolu 3 021) değişmez ya da artar. AD7 belirlenimcilik. AD8 mutant ≥ 12, hepsi ölür; `c_namer.py`'ye bakan eski mutasyon tanımları (`mutation_specs_adim3_c_namer.json` ve öbürleri: listele) yine ölür.

## Yazabileceğin dosyalar

`karadul/reconstruction/c_namer.py` (yalnız yerel / parametre kanalları ve çakışma eki), `karadul/reconstruction/engineering/semantic_namer.py` (yalnız hüküm 4 dar düzeltme çıkarsa), `tests/test_c_namer_*.py` (bayatlayan), yeni `tests/test_gk_ad1_kanallar.py`, yeni `scripts/measurement/mutation_specs_gk_ad1.json`, bayatlayan eski mutasyon tanımı (adını yaz), yeni `scripts/arge/gerikurma/ad_kanal_olc.py` (kanal tablosu, yanlış ad sınıflaması), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-AD1.md` (ilerleme dosyası) ve `GK-AD1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD1/`.

## Dokunma

İşlev adı kanalları (`c_namer.py`'nin işlev adı stratejileri, ad birleştirici), `karadul/ghidra/` (yüksek değişken dökümüne tanım adresi eklemek ayrı paket: yalnız öner), `karadul/reconstruction/gerikurma/`, `scripts/arge/gerikurma/ad_bagi_olc.py` (içe aktar), `karadul/config.py`, `ANA/`, `GKAS2/`, `GKAS3/`.

## Sıra

1. Kanal tablosu, `type_based` teşhisi, yanlış ad sınıfları, yayılım düşüşü. 2. Ön kayıt → commit. 3. Kanal düzeltmeleri (kanal başına ayrı commit + test). 4. Çakışma eki → commit. 5. `cat`, `sort`; sonra Debian 7 ikili iki kolda (AD1–AD5). 6. S8 derlenebilirlik (AD6). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: EV2'de doğru / yanlış adlandırılan değişken önce → sonra; doğru → yanlış ve yanlış → doğru; kayan bağ; bayrak kapalı kolda değişen ad kaydı ve doğru ad kaybı. Sonra: kanal tablosu (önce → sonra, iki kol), `type_based` teşhisi, kanal başına seçilen yol, yanlış ad sınıfları, yayılım bulgusu, AD1–AD8, bayrak kapalı kolda eşik altı kanalların raporu, öntanımda değişen ürün davranışı (varsa), test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
