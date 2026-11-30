# GKE1 — GK-E1: öykünme motorunun ilk dilimi ve küçük sınama (K2; A-41, A-46, A-47; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-14, A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-43, A-45, **A-46, A-47**), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §3 (denetleyici; K2'nin ilk tarifi §3.3), **`gerikurma/GK-E_ON_TASARIM.md` (tamamı; bağlayıcı bölüm §9; v1 metni §1.3 ve §2–§3'te §9 ile değişen yerler geçersiz)**, `gerikurma/GK-E_ONUNCU_ADAM.md` (S1–S6 senaryoları), `gerikurma/GK-D.md` ("Hedef eşleme", "GK-E için notlar", kümelerin yeri), `gerikurma/K1_INCELEME.md`, `karadul/reconstruction/gerikurma/karsilastir_komut.py` (nesne okuyucusu `Nesne`; içe aktarırsın), `scripts/arge/gerikurma/{cift_kumesi,k1_olc}.py`, `karadul/ghidra/headless.py` içinde PyGhidra'nın başlatılışı (`_ensure_pyghidra_started`; yalnız OKU).

## Neden

Yeniden derlenen işlevin özgünle "aynı davrandığını" bugün yalnız bayt eşitliği söylüyor (mac %9,0, Debian %2,5). Berke öykünmeye izin verdi (A-46). Öykünme iki işlevi Ghidra'nın P-code **yorumlayıcısında** aynı girdilerle yürütür ve gözlenebilirleri karşılaştırır. Bu yol projede hiç denenmedi: işlev başına süresi, `hükümsüz` payı, doğru çiftleri yanlış reddetme payı ve bozuk çiftleri yakalama payı **bilinmiyor**. Bu paket motorun ilk dilimini yazar ve dört sayıyı küçük bir kümede ölçer. **K2 bu pakette damga yazmaz (A-47):** çıktıları `fark_var` (karşı örnek girdiyle), `fark_yok` (kanıt satırı; "eşdeğer" demek DEĞİLDİR) ve `hükümsüz`.

## A-46'nın beş koşulu (her biri test olur)

1. **Yalnız yorumlama.** Ghidra'nın P-code yorumlayıcısı; yerel koda ya da JVM bayt koduna çeviren öykünücü (Ghidra'nın `jit` öykünücüsü dahil), QEMU / Unicorn, hata ayıklayıcı YASAK. Durağan test: motor kaynağında bu adların içe aktarımı yok.
2. **Tek işlev, yalıtılmış:** öykünme yalnız işlevin girişinden başlar; program girişi yürütülmez.
3. **Çağrı ve sistem çağrısı yürütülmez:** `bl` / `blr` ve birim dışına `b` olaydır; `svc` / `hvc` / `smc` görülünce komut yürütülmeden `hükümsüz`. Test: içinde `svc` olan yapay işlev.
4. **Bütçe:** çalıştırma başına adım sınırı, bellek sayfası sınırı, çift başına süre sınırı; aşım `hükümsüz`.
5. **Süreç başlatan tek şey derleyici ve Ghidra:** durağan test, motor ve ölçüm betiğindeki `subprocess` kullanımlarını sayar.

Derlediğin hiçbir nesne ve hiçbir ikili işlemcide ÇALIŞTIRILMAZ (A-23); yalnız okunur ve yorumlanır.

## Kapsam: bu dilim ne yapar, ne yapmaz

**Yapar (nesne ↔ nesne kipi):** iki taraf da bizim derlediğimiz nesne dosyasındaki işlevdir (GK-D'nin kümeleri). Ürün yolu (nesne ↔ bağlı ikili) sonraki dilimdir; ama yükleyiciyi ona genişletilebilir yaz (hedef çözücü bir arayüz olsun).

**Yapmaz (sonraki dilimler; yazma, kalan diye not et):** dışarı verilen çerçeve nesnesinin içeriği ve yenilenmesi (G-1, G-2), arayüzün özgün ikiliden çıkarılması (G-3), kapsam kapısı (G-8), tanıklı zemin, eşik. Bu açıkların E1'de `fark_yok`'a yol açması beklenir ve aşağıda ön kayıtla sayılır.

## Kalemler

1. **Yerleştirici (saf Python; Ghidra'sız sınanır).** Girdi: `Nesne`, işlev adı, yükleme adresi, hedef çözücü. Çıktı: yerleştirilmiş baytlar + işlevin kendi değişmez verisi (dizgi, sabit havuzu) için ayrılan bölge + (GOT başvurusu için) üretilen yuvalar. Desteklenen başvurular: dal (26 bit), sayfa / sayfa içi, GOT sayfa / sayfa içi; Mach-O ve ELF. Desteklenmeyen tür, eşlenemeyen hedef, işlevden ayrılmış parça (`.cold`, `OUTLINED_FUNCTION`) → `hükümsüz`. Dış simgeler (çağrılan işlev, genel veri) iki tarafta **aynı** yapay adrese çözülür (ada göre; çözücü ortak). Test: bilinen küçük nesnelerde alanların beklenen değeri (elle hesap), `clang -c` ile üretilen nesnede dal ve sayfa hedeflerinin geri okunması.
2. **Motor.** PyGhidra ile (`/opt/anaconda3/bin/python`, pyghidra 3.0.0; Ghidra `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`; ürünün başlatma yolunu örnek al, `headless.py`'yi değiştirme). İlk iş küçük bir yoklama: Ghidra'nın hangi öykünücü arayüzü program olmadan (yalnız dil + bayt) saf yorumlamayla çalışıyor; bulduğunu ve neden onu seçtiğini ilerleme dosyana yaz. Komut komut adımlar; her komuttan ÖNCE kodlamaya bakıp olayları ayırır.
3. **Olay ve bellek modeli (E1 sürümü):**
   - `bl` / `blr` / birim dışına `b`: olay = (hedef kimliği ya da değeri, `x0`–`x7`, `v0`–`v7`). Çağrı yürütülmez; dönüş `x0`, `x1`, `v0` (tohum, çağrı sırası)'ndan türeyen tam genişlikte değer; çağrıda korunmayan öbür yazmaçlar aynı kaynaktan bozulur; yürütme dönüş adresinden sürer (kuyruk çağrısında birim döner).
   - Çağrıdan sonra birimin çerçevesi dışındaki bellek (genel veri, üretecin bölgeleri) "bilinmiyor" olur: sonraki okuma (tohum, çağrı sırası, adres)'ten türer; birim yazdıysa yazdığı geçerlidir. Çerçevenin içine DOKUNULMAZ (G-2 sonraki dilim).
   - **Tuzak (G-5):** boş sayfa (adres < 0x10000) ve eşlenmemiş adres erişimi, `brk`, `udf` → "tuzak" olayı; çalıştırma orada biter; iz karşılaştırılır. Geçerli bellek: yerleştirilen bölgeler, yığın, üretecin ayırdığı bölgeler.
   - **Güvenilir komut kümesi (G-7):** iki taraftan birinde küme dışı komut varsa çift `hükümsüz`. İlk küme: tamsayı aritmetiği / mantık / kaydırma / bit alanı, yükleme ve saklama (çiftli dahil), dal ailesi, koşullu seçim, `adr` / `adrp`, kayan noktada yalnız taşıma, yükleme / saklama, toplama / çıkarma / çarpma / bölme, karşılaştırma ve tamsayı ↔ kayan nokta dönüşümü. Dışarıda: `fmax` / `fmin` ailesi ve yuvarlama, SIMD (vektör) işlemleri, atomik ve özel erişimli komutlar, bariyerler, sistem komutları, işaretçi doğrulama komutlarından `paciasp` / `autiasp` / `bti` dışındakiler (bu üçü işlemsiz sayılır). Kümeyi kodlama maskeleriyle tek yerde tanımla; kaç işlevin hangi komut yüzünden dışarıda kaldığını say.
4. **Üreteç (E1 sürümü; belirlenimci, tohumlu):** çift başına N = 64 girdi. Her girdi: `x0`–`x7` için karışımdan değer (0, 1, −1, küçük sayılar, 8 / 16 / 32 / 64 bit sınırları, iki tarafın kodundaki anlık sabitler ve ±1 komşuları, üretecin bölgelerini gösteren işaretçi); `v0`–`v7` için kayan nokta karşılıkları; öbür yazmaçlar tohumdan. Bölgelerin içeriği tembel ve aynı karışımdan (adres anahtarlı). **Örtüşme (G-6):** girdilerin bir kısmında iki işaretçi argümanı aynı bölgeyi (aynı adres ve kaydırılmış adres) gösterir. İki taraf birebir aynı girdiyi alır.
5. **Gözlem ve hüküm (E1: imzasız, kanal kanal).** Karşılaştırılan kanallar: (a) çağrı / tuzak izi (olay türü, hedef, sıra); (b) çağrı argüman yazmaçları (yazmaç başına); (c) birimin çerçevesi dışına yazmalar (her olayda ve dönüşte; adres → değer); (d) dönüşte `x0`, `x1`, `v0` (ayrı ayrı; tam genişlik ve alt 32 bit ayrı kaydedilir); (e) korunan yazmaçlar (`x19`–`x29`, `sp`, `d8`–`d15`). Hüküm: herhangi bir girdide (a), (c) ya da (e) kanalında fark → **`fark_var`** (kesin kanal). Yalnız (b) ya da (d)'de fark → **`fark_var_arayuz`** (arayüz bilinmeden kesin değil; ayrı sayılır, hangi yazmaç olduğu kayıtta). Hiç fark yok → `fark_yok`. Bütçe, tuzak dışı öykünücü hatası, küme dışı komut, yerleştirme hatası → `hükümsüz` (nedeniyle). Her `fark_var` için karşı örnek girdinin dizini ve farkın ilk görüldüğü olay kayda yazılır.
6. **Küçük sınama (A-42; BU PAKETİN ÖLÇÜMÜ BUDUR, büyüğünü koşma).** Küme: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/ozet/kume_kucuk_tree.json` (tree, tohumlu 100 işlev; P(c), P(a), P(b), N1; nesneler `GKD/kucuk/` altında, salt okunur). Çıkacak sayılar: çift başına süre (ortanca, %95); `hükümsüz` payı nedene göre; P(c)'de (aynı derleme) `fark_var` + `fark_var_arayuz` (ikisi de 0 olmalı; değilse motor belirlenimsiz ya da hatalıdır: DUR, ayır); P(a) ve P(b)'de (gerçekte eşdeğer çiftler) `fark_var` ve `fark_var_arayuz` payı **kanal ve neden dökümüyle** (her biri bir yanlış rettir; satır içine alma, kitaplık işlevinin açılması, `void` dönüş, kullanılmayan argüman yazmacı … diye sınıfla); N1'de (bozuk) `fark_var` / `fark_var_arayuz` / `fark_yok` / `hükümsüz` payı işleç başına.
7. **S1–S6 yapay çiftleri** (`GK-E_ONUNCU_ADAM.md` tablosu; her biri iki küçük C dosyası, testin içinde, geçici dizinde derlenir). Ön kayıtta her biri için E1'in vermesi beklenen hükmü yaz; ana oturumun beklentisi: S1 `fark_yok` (bilinen açık; G-1), S2 `fark_var`, S3 yığın argümanı `fark_yok` (bilinen açık) ve fazladan yazmaç argümanı `fark_var_arayuz`, S4 `fark_var` (tuzak), S5 `fark_var` (örtüşen girdi), S6 `hükümsüz` (küme dışı komut). Bilinen açıklar "beklenen başarısızlık" testi olarak yazılır (kapanınca test kırmızıya döner ve güncellenir).
8. **Testler ve mutasyon:** yerleştirici ve hüküm mantığı Ghidra'sız sınanır; motor testleri PyGhidra / Ghidra yoksa "öykünücü yok" gerekçesiyle atlanır (uydurma sonuç yok). Mutant ≥ 10 (olay ayrımı, tuzak, bütçe, kanal sınıflaması, küme dışı komut, belirlenimcilik); hepsi ölür.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-E1_on_kayit.md`)

Kendi beklentilerini sayıyla yaz (süre, `hükümsüz` payı, P(a)'da yanlış ret, N1'de yakalama). Ana oturumun hükmü: **bilinmiyor**; TAHMİN yok. Sabitler (N, tohum, adım / bellek / süre bütçeleri, güvenilir küme, karışım oranları) ön kayıtta. Kabul: A-46'nın beş testi geçer; P(c)'de fark 0; S1–S6 ön kayıttaki hükümleri verir; dört sayı raporlanır; belirlenimcilik (aynı küme iki koşu, hükümler ve karşı örnekler birebir).

## Ghidra kuyruğu

Motorun ölçüm koşuları (JVM) `~/karadul_olcum/ghidra_kuyruk.sh GKE1 <etiket> <komut>` ile, aynı anda en çok bir koşu. Testler kuyruğa girmez (kısa).

## Yazabileceğin dosyalar

Yeni: `karadul/reconstruction/gerikurma/yerlestir.py`, `karadul/reconstruction/gerikurma/oykun.py`, `scripts/arge/gerikurma/k2_kucuk_olc.py`, `tests/test_gk_e1_yerlestir.py`, `tests/test_gk_e1_oykun.py`, `scripts/measurement/mutation_specs_gk_e1.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-E1.md` (ilerleme), `GK-E1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKE1/`. Derleme gerekiyorsa GK-D'nin korumalı düzeniyle (`cift_kumesi.py`'deki `korumali`) ve kendi kökünde.

## Dokunma

`karadul/reconstruction/gerikurma/{karsilastir_komut,bildirim,tip_kumesi,__init__}.py` (GK-D3 `karsilastir_komut.py`'yi, GK-KT `bildirim.py`'yi aynı anda değiştiriyor: `Nesne` / `Hedef` / `Basvuru` alanlarına adla eriş, konumla değil), `karadul/ghidra/` (yalnız okunur), `karadul/config.py`, `GKD/` altındaki her dosya (yalnız okunur), `ANA/`.

## Sıra

1. Öykünücü arayüzü yoklaması (tek işlev, elle yazılmış 4 komut; saf yorumlama çalışıyor mu). 2. Yerleştirici + testleri. 3. Motor + olay / tuzak / bütçe + A-46 testleri. 4. Ön kayıt → commit. 5. S1–S6. 6. Küçük sınama (önce 10 işlev, sonra 100). 7. Mutasyon. 8. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: çift başına ortanca süre; `hükümsüz` payı; P(a)'da `fark_var` + `fark_var_arayuz` payı; N1'de `fark_var` payı. Sonra seçilen öykünücü arayüzü ve nedeni, A-46 testleri, P(c) sonucu, yanlış retlerin neden dökümü (GK-E2'nin girdisi), N1'in işleç başına dökümü, S1–S6 tablosu (beklenen ↔ ölçülen), güvenilir kümenin dışladığı işlev sayısı ve komutları, belirlenimcilik, test / mutant sayıları, commit listesi, GK-E2 / E3 için notlar, koşu kökünün yolu ve boyutu.
