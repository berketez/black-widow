# GKAD2 — GK-AD2: yerel değişken / parametre ad kanallarının isabeti — kanal kanal ve kanal uzlaşması (ölçüm; PLAN B-1; A-13, A-14, A-17, A-50; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (**A-13, A-14, A-17, A-19, A-27, A-50; "ad kanalı susturulmaz, düzeltilir"; tek mod gevşek ölçüt**), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (**B**, C, I), `docs/arge/2026-11-19_mythos/gerikurma/GK-AD1.md` ve `GK-AD1_on_kayit.md` (kanal tablosu, yanlış ad sınıfları, yayılım bulgusu), `gerikurma/GK-AS3.md` (değişken kimliği: depolama kimliği; yerelde kimlik %43), `scripts/arge/gerikurma/{ad_kanal_olc,ad_bagi_olc}.py`, `karadul/reconstruction/c_namer.py` (yerel / parametre kanalları: `api_param`, `passthrough`, `body_param`, `local_var`, `type_based`, `dataflow`), `karadul/reconstruction/engineering/semantic_namer.py` (`call_graph_propagation`).

## Neden

Ürün bugün yerel değişken ve parametre adlarını koda yazıyor; ölçülen isabet (GK-AD1; Debian 7 ikili, gevşek ölçüt, bayrak kapalı; Wilson alt sınırı): `api_param` %17,1, `passthrough` %10,7, çağrı grafı yayılımı %8,0, `body_param` %6,3, `dataflow` yerel %4,1, `local_var` %0,9. A-14'ün eşiği %90,9. Karar (A-50): eşik altı ad koda değil öneri satırına iner (B-3), ama ÖNCE düzeltme denenir (B-2). İkisinin de girdisi bu paketin tablosu: **hangi kanal, hangi ek koşulda, hangi kanalla uzlaşınca doğru çıkıyor?**

Bu paket KOD DEĞİŞTİRMEZ (ürün kodu); yalnız ölçer.

## Ana oturumun hükümleri

1. **Zemin:** (a) Debian 7 ikili (dbgsym; bugünkü S8 tabanı `ANA/s8_taban_<hash>`: hash gönderim iletisinde; yeni ürün koşusu gerekmez); (b) **A-14 / A-17: en az 3 bağımsız program ve hedef seti.** Hedef setinde yerel değişken / parametre gerçeği (DWARF / dSYM) taşıyan programları sıra 1'de belirle (hedef seti belgeleri: `docs/arge/2026-11-20_dalga0/`, `~/karadul_olcum/ustveri_set`, P-ÜV8 kayıtları); uygun olanlardan en az 3'ünü ürünle koş (Ghidra kuyruğu; sabit ürün ağacı gönderim iletisinde). Hedef setinde yerel değişken gerçeği olan program 3'ten azsa bunu SAYIYLA yaz ve kalan boşluğu kendi derlediğimiz, Debian 7'de OLMAYAN programla doldur (`~/karadul_olcum/kimlik_v1`: redis, gnupg; DWARF'lı derleme varsa). Hiçbir şey indirme.
2. **Kanal tablosu (her zeminde ayrı + birleşik):** kanal × {yerel, parametre} × {örnek, tekil kaynak değişkeni} için doğru / yanlış / Wilson alt sınırı; program başına ayrı satır (bir programın tabloyu sürüklediği görülsün).
3. **Uzlaşma tablosu (paketin asıl çıktısı):** aynı değişkene birden çok kanal aday veriyorsa: (i) aynı adı veren kanal çifti / üçlüsü; (ii) aynı ROLÜ veren (gevşek ölçütün eş saydığı; ölçütün tanımını `ad_bagi_olc.py`'den al, yenisini yazma) kanal çifti; (iii) çelişen kanallar. Her bileşim için kapsama (kaç değişken) ve isabet (Wilson alt). **Bugünkü köken kaydı kaybeden adayları tutuyor mu?** Tutmuyorsa (yalnız kazanan yazılıyorsa) uzlaşma ölçümü için adayların hepsini görmenin yolunu bul: yeniden oynatma (adlandırma adımını kayıtlı çalışma alanı üstünde, adayları döken ÖLÇÜM betiğiyle; ürün koduna dokunmadan) — birebirliğini `cat`'te göster.
4. **Ek koşul taraması (B-2'nin girdisi):** en iyi iki kanalda (`api_param`, `passthrough`) isabeti yükselten gözlenebilir koşullar: çağrılanın belgeli imza tablosunda (`gerikurma/imza_tablosu.py`) olması; aynı argümanın birden çok çağrı yerinde tutarlı adı; değişkenin tipiyle parametre tipinin uyumu; tek atama. Her koşul için kapsama × isabet. Koşulu veriye bakarak icat ediyorsan geliştirme / sınama ayrımı yap (programların yarısında bul, öbür yarısında ölç) ve bunu yaz.
5. **Yanlış adların sınıfı** (GK-AD1'in üç sınıfı: tipten türeyen genel ad / yanlış rol / yakın rol; kanal başına en az 100 örnek ya da hepsi). "Yakın rol" payı yüksekse ölçütün kaçırdığı doğru adları ayrı say (ölçütü DEĞİŞTİRME; yalnız raporla).
6. **Hüküm tablosu:** "hangi bileşim A-14 eşiğini (Wilson alt ≥ 0,909; ≥ 3 program) geçiyor"; geçen yoksa en yakın üçü ve aradaki fark. B-3 uygulanırsa koda yazılan yerel ad sayısı bugünkü ≈ 8 400 bağdan kaça iner (bileşim başına).
7. Depoya gerçek ad dökümü girmez (dbgsym / DWARF adları, kurtarılan ad listeleri): yalnız sayı ve sınıf.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AD2_on_kayit.md`)

Zemin listesi (program, gerçek kaynağı, değişken sayısı) yazıldıktan sonra: U1 Debian'da kanal tablosu GK-AD1'in bayrak kapalı sayılarını yeniden üretir (fark varsa nedeni: taban değişti — GK-AD1 çakışma eklerini değiştirdi). U2 hedef / ek programlarda kanal isabeti beklentin (Debian'dakine göre). U3 iki kanal aynı adı verdiğinde isabet beklentin; kapsaması. U4 eşiği geçen bileşim var mı (evet / hayır tahmini ve hangisi). U5 ek koşullarla `api_param` ve `passthrough` beklentin. U6 belirlenimcilik (iki ölçüm aynı). U7 yeni betiğin birim testleri; mutant ≥ 8 (sayım mantığı: Wilson, uzlaşma eşleştirmesi, program ayrımı).

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/arge/gerikurma/ad_uzlasma_olc.py` (+ gerekiyorsa `ad_aday_dok.py`: adayları döken ölçüm betiği), `tests/test_gk_ad2_uzlasma.py`, `scripts/measurement/mutation_specs_gk_ad2.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AD2.md` (ilerleme) ve `GK-AD2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD2/`.

## Dokunma

Ürün kodunun tamamı (`karadul/`): değişiklik gerekiyorsa (ör. köken kaydına kaybeden adayların yazılması) YAZMA, öner (B-2 / B-4'ün işi). `scripts/arge/gerikurma/{ad_kanal_olc,ad_bagi_olc}.py` (içe aktar). `ANA/`.

## Sıra

1. Zemin: Debian tabanı + hedef / ek program seçimi (gerçek kaynağı). 2. Adayların görünürlüğü (köken kaydı mı, yeniden oynatma mı). 3. Ön kayıt → commit. 4. Betik + testler → commit. 5. Debian (A-42: önce `cat`, `sort`). 6. Hedef / ek programların ürün koşusu ve ölçümü. 7. Uzlaşma, ek koşul, sınıflar, hüküm tablosu. 8. Mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: en iyi tek kanalın ve en iyi uzlaşma bileşiminin isabeti (Wilson alt) ve kapsaması, kaç programda; eşiği geçen bileşim var mı. Sonra: zemin listesi, kanal tablosu (program başına + birleşik), uzlaşma tablosu, ek koşul tablosu, yanlış ad sınıfları, hüküm tablosu ve B-3'ün etkisi (koda yazılan yerel ad sayısı), U1–U7, B-2 / B-4 için öneriler, test / mutant sayıları, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
