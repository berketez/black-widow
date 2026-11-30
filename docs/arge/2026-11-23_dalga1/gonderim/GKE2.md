# GKE2 — GK-E2: öykünmenin ürün yolu (aday nesnesi ↔ özgün ikili) ve gerçek adaylarda ilk ölçüm (K2; A-41, A-46, A-47; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-45, **A-46, A-47**, A-48), `docs/arge/2026-11-19_mythos/gerikurma/GK-E_ON_TASARIM.md` (bağlayıcı bölüm §9), `gerikurma/GK-E_ONUNCU_ADAM.md`, **`gerikurma/GK-E1.md` (tamamı; motorun bugünkü hâli, yanlış ret dökümü, "GK-E2 / E3 için notlar")**, `gerikurma/GK-D.md` ("Hedef eşleme", A kümesi), `gerikurma/K1_INCELEME.md` (K1'in beş varsayımı; İ-3), `karadul/reconstruction/gerikurma/{oykun,yerlestir,karsilastir_komut}.py`, `scripts/arge/gerikurma/{k1_olc,k2_kucuk_olc}.py`.

## Neden

GK-E1 motoru iki nesne dosyası arasında çalıştırdı ve yolun açık olduğunu gösterdi (çift başına ortanca 0,47 sn; aynı derlemede fark 0 / 430; belirlenimci). Ama ürünün sorusu başka: **decompile edilmiş ve yeniden derlenmiş aday, özgün ikilideki işlevle aynı mı davranıyor?** Bugün bunu yalnız bayt eşitliği söylüyor (mac'te derlenebilen 546 işlevin 253'ü, Debian'da 1 085'in 184'ü). Kalan 293 + 901 işlev hakkında hiçbir şey bilmiyoruz. Bu paket motoru ürün yoluna taşır ve o işlevlerde ilk ölçümü yapar: kaçında somut karşı örnekle fark çıkıyor (decompile hatası ya da derleme farkı), kaçında fark bulunamıyor, kaçı hükümsüz. **K2 damga yazmaz (A-47):** `fark_yok` "eşdeğer" demek değildir.

## A-46 ve A-23

GK-E1'deki beş koşul ve testleri aynen geçerli; bu pakette **özgün ikilinin kodu da yorumlanır** (işlemcide ÇALIŞTIRILMAZ): yalnız P-code yorumlayıcısı, tek işlev, çağrı ve sistem çağrısı yürütülmez, bütçe, süreç başlatma yok. Özgün ikiliyi işlemcide koşturan, yükleyen (`dlopen`), hata ayıklayıcıya bağlayan her yol yasak. Emin olmadığın her durumda DUR.

## Kalemler

1. **Özgün görüntünün yüklenmesi.** `Nesne` (bağlı ikili) bölümleri öykünücü belleğine kendi adreslerinde yazılır (salt okunur ve yazılabilir bölümler; sıfır dolu bölümler sıfır). **Yeniden yerleştirme gerektiren veri:** ELF'te `R_AARCH64_RELATIVE` kayıtları uygulanır; içe aktarılan simge yuvaları (GOT) ada göre ortak yapay adrese çözülür. Mach-O'da zincirli düzeltmeler (`LC_DYLD_CHAINED_FIXUPS`) ya da eski biçim: çözebiliyorsan çöz (testle), çözemiyorsan o sayfalardan okuma **tuzak değil `hükümsüz`** ("yeniden yerleştirme gerektiren veri") olur. Hangi yolu seçtiğini ve payını yaz.
2. **Ürün yolu çözücüsü.** Adayın başvuruları özgün adreslere çözülür: program işlevi ve veri simgesi çıktının ad haritasından (`k1_olc.py` `aday_koku`'ndaki kural: çakışan ad haritadan düşer) ve adres taşıyan adlardan (`addan_adres`); içe aktarılan işlev / veri özgün ikilinin yuvasına (İ-3: **ham simge eşitliği**; çıktı `_bzero` yazıyorsa ve özgün `_bzero` simgesini çağırıyorsa aday `__bzero`'ya bağlanır: bu durum `hükümsüz: içe aktarılan ad eşlenemedi` olur, eşit sayılmaz). Adayın kendi değişmez verisi (dizgi, sabit) özgün görüntüde aynı içerikle **tek** yerde varsa o adrese çözülür; yoksa ya da birden çok yerdeyse ayrılan bölgeye konur ve o işaretçinin bir gözlenebilire (çağrı argümanı, dönüş, yazma) ulaştığı çift `hükümsüz` olur (kanonikleştirme sonraki dilim).
3. **Birim sınırı (özgün taraf):** özgün işlev Ghidra'nın verdiği adres + boyutla başlar; gövdenin dışına çıkan doğrudan dal, hedef adayın da başvurduğu bir çağrılanın girişiyse kuyruk çağrısı olayıdır; değilse yürütme özgün görüntüde SÜRER (soğuk parça, paylaşılan kuyruk). Çağrı olayının hedefi adrestir; iki tarafta aynı adres aynı çağrılandır.
4. **Ayrılmış parçalar (aday taraf):** GK-E1'de `hükümsüz`ün en büyük nedeni (115 / 209). Bu pakette aday tek bir K2 profiliyle derlenir: bölmeyi ve dışarı çıkarmayı kapatan bayraklarla (hangi bayrakların gerçekten kapattığını ölç: nesnede işlevden başka metin simgesi kalıyor mu). Yine de parça çıkarsa `hükümsüz`.
5. **Kuyruk çağrısı ↔ çağrı + dönüş (GK-E1 notu 2):** bir tarafta `b çağrılan`, öbüründe `bl çağrılan` + hemen dönüş (araya gözlenebilir bir şey girmeden, dönüş değeri çağrınınki) aynı sayılır. Kuralı dar yaz, her dalını test et; N1'de (GK-E1'in kümesi) yeni `fark_yok` üretip üretmediğini ölç.
6. **Kapsam kaydı (G-8'in ölçüm yarısı; kapı DEĞİL):** her çift için iki tarafta koşulan komut adreslerinin işlevin komutlarına oranı ve koşullu dallardan / koşullu seçimlerden iki yönü de görülenlerin oranı kayda yazılır. Hükmü değiştirmez; `fark_yok`'un yanında raporlanır.
7. **Ölçüm 1 — iç tutarlılık (BAŞKA HİÇBİR ŞEYDEN ÖNCE):** K1'in `geçti` verdiği işlevler (mac/tmux 253, Debian 184; liste `GKD/ana_dogrulama_gkd3/*/islevler.jsonl`) bayt eşit koddur: K2 bunlarda `fark_var` VEREMEZ. Tohumlu 100'er işlev (mac, Debian). Bir tane bile `fark_var` çıkarsa yükleyici / çözücü hatalıdır: DUR, ayır, düzelt. `hükümsüz` payı nedenleriyle yazılır.
8. **Ölçüm 2 — gerçek adaylar (A-42: küçük):** K1'in `geçmedi` verdiği derlenebilen işlevlerden tohumlu 100'er (mac/tmux, Debian'ın 7 ikilisinden orantılı). Çıkacak sayılar: `fark_var` (kesin kanal) / `fark_var_arayuz` / `fark_yok` / `hükümsüz`, kanal ve neden dökümüyle; `fark_yok`'larda kapsam dağılımı. **En az 10 `fark_var` elle incelenir** (karşı örnek girdi + iki tarafın izi): gerçek decompile hatası mı (yanlış genişlik, kaybolan yan etki, yanlış dal), derleme farkı mı (kitaplık çağrısı dönüştürmesi), motor / çözücü hatası mı. Sınıf sayıları yazılır; motor hatası çıkarsa düzeltilir ve ölçüm yenilenir (ilk sayılar silinmez).
9. **Testler ve mutasyon:** görüntü yükleyici, çözücü, kuyruk çağrısı kuralı ve kapsam kaydı için; öykünücülü testler GK-E1'deki gibi `KARADUL_OYKUN_TESTI=1` ile. Mutant ≥ 10; GK-E1'in 17 mutantı yine ölür.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-E2_on_kayit.md`)

Sabitler (K2 profili, N, tohum, bütçeler, örneklem tohumu) ve kendi beklentilerin sayıyla. Ana oturumun hükmü: Ölçüm 1'de `fark_var` 0 (zorunlu); Ölçüm 2'nin dağılımı **bilinmiyor**, TAHMİN yok. Kabul: Ölçüm 1'de `fark_var` 0; iki koşu birebir (belirlenimci); A-46 testleri; on incelenen `fark_var`'ın sınıflaması yazılı.

## Ghidra kuyruğu

Ölçüm koşuları (JVM) `~/karadul_olcum/ghidra_kuyruk.sh GKE2 <etiket> <komut>` ile; aynı anda en çok bir koşu. Aday derlemesi GK-D'nin korumalı düzeniyle (çıktı yalnız `GKD/gke2_aday/` altına yazılabiliyor: derleme çıktını oraya, başka her şeyi kendi köküne yaz).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/oykun.py` ve `yerlestir.py` (GK-E1'in dosyaları; ürün yolu, kuyruk çağrısı kuralı, kapsam kaydı), yeni `karadul/reconstruction/gerikurma/goruntu.py` (özgün görüntünün yüklenmesi), yeni `scripts/arge/gerikurma/k2_aday_olc.py`, `tests/test_gk_e1_{oykun,yerlestir}.py` (eklenen testler), yeni `tests/test_gk_e2_urun_yolu.py`, `scripts/measurement/{mutation_specs_gk_e1.json (bayatlayan metin), mutation_specs_gk_e2.json}`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-E2.md` ve `GK-E2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKE2/` (+ `GKD/gke2_aday/`).

## Dokunma

`karadul/reconstruction/gerikurma/{karsilastir_komut,bildirim,tip_kumesi,imza_tablosu,__init__}.py` (GK-D4 `karsilastir_komut.py`'yi değiştiriyor: yalnız içe aktar, alanlara adla eriş), `scripts/arge/gerikurma/` altındaki var olan betikler, `karadul/ghidra/`, `karadul/config.py`, `GKD/` ve `ANA/` altındaki var olan dosyalar.

## Sıra

1. Görüntü yükleyici + testleri. 2. Çözücü + testleri. 3. Ön kayıt → commit. 4. Ölçüm 1 (önce 10 işlev, sonra 100'er). 5. Kuyruk çağrısı kuralı + kapsam kaydı. 6. Ölçüm 2 (önce 10, sonra 100'er) + elle inceleme. 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: Ölçüm 1'de `fark_var` (0 olmalı) ve `hükümsüz` payı; Ölçüm 2'de `fark_var` / `fark_var_arayuz` / `fark_yok` / `hükümsüz` (mac ve Debian ayrı). Sonra görüntü yükleme yolu ve yeniden yerleştirme çözümü, `hükümsüz` nedenleri, incelenen `fark_var`'ların sınıflaması (gerçek decompile hatası / derleme farkı / motor hatası; her sınıftan bir örnek, karşı örnek girdisiyle), kapsam dağılımı, kuyruk çağrısı kuralının N1'e etkisi, belirlenimcilik, süre, test / mutant sayıları, commit listesi, GK-E3 için notlar, koşu köklerinin yolu ve boyutu.
