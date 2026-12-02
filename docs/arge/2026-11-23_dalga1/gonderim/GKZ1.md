# GKZ1 — GK-Z1: K2'nin bağımsız ölçüm zemini, ilk dilim: korumalı kabuk, test takımı yoklaması, küçük tanık kümesi (A-41, A-42, A-47, **A-49**; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-4, A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-46, A-47, A-48, **A-49: altı koşul bağlayıcıdır**), `docs/arge/2026-11-19_mythos/gerikurma/GK-E_ON_TASARIM.md` (§1.3, §1.4, §9; özellikle §9.4), `gerikurma/GK-E_ONUNCU_ADAM.md`, `gerikurma/GK-E1.md` (motor, küçük sınama, S1–S6), `gerikurma/GK-E2.md`, `gerikurma/GK-D.md` (çift kümesi: N1 mutasyon üreteci, korumalı derleme), `scripts/arge/gerikurma/{cift_kumesi,k2_kucuk_olc,k1_olc}.py`, `karadul/reconstruction/gerikurma/{oykun,yerlestir,karsilastir_komut}.py`.

## Neden

K2 (P-code öykünmesi) bugün damga yazamıyor (A-47): yanlış kabulünü ölçtüğümüz bütün zeminler K2'nin kendi gözlem modelini paylaşıyor; modelin bakmadığı bir fark hiçbirinde görünmez. Berke 2 Aralık'ta bağımsız zemini onayladı (A-49): **kaynağından kendi derlediğimiz** açık kaynak programların kendi test takımları korumalı kabukta çalıştırılabilir. Bir işleve tek mutasyon konur; programın test takımı mutantı **öldürüyorsa** (test gerçek çalıştırmada başka sonuç veriyorsa) o işlevin özgünü ile mutantı gerçekten farklı davranıyor demektir. Bu tanık öykünücüden bağımsızdır. K2 aynı çifte `fark_yok` diyorsa bu, bağımsız zeminde görülmüş bir **yanlış kabuldür**.

Bu paket ilk dilimdir (A-42: önce küçük): yol açık mı, ne kadar sürüyor, ilk oran ne. Eşik yazmaz, damga açmaz.

## A-49'un altı koşulu (özet; karar metni bağlayıcı)

(1) yalnız kaynağından bu makinede kendi derlediğimiz programlar: **tree 2.2.1, zstd 1.5.7, sqlite3 3.46.1** (`~/karadul_olcum/kimlik_v1/x_{tree,libzstd,sqlite3}/`); redis YOK; indirilmiş hazır ikili, Debian ikilisi, mac uygulaması ve her üçüncü taraf hedef ikili HİÇBİR ZAMAN çalıştırılmaz; (2) korumalı kabuk: `sandbox-exec`, ağ kapalı, yazma yalnız koşu köküne, süre ve bellek sınırı; (3) yalnız ölçüm; ürün yolunda hiçbir şey çalıştırılmaz, `karadul/` altına bu paketten kod girmez; (4) çalışan şey programın kendi test takımı ve onun çağırdığı kendi derlediğimiz ikili (mutantı dahil); ağ, kök yetkisi ya da kurulum isteyen test koşulmaz, sayılır; (5) paket kurma ve ağa çıkma yok: eksik araç varsa DUR, yaz; (6) durağan sınama: ölçüm betiğinde süreç başlatan çağrılar derleyici / derleme aracı, Ghidra ve korumalı kabuk sarmalayıcısıdır. **Emin olmadığın her durumda DUR.**

## Ana oturumun hükümleri

1. **Korumalı kabuk sarmalayıcısı (ilk iş; başka hiçbir şey ondan önce çalışmaz).** Tek giriş noktası; `cift_kumesi.korumali`'nin profilinden türet (ağ kapalı, yazma yalnız verilen kök; geçici dizin kökün içinde; `HOME` kökün içinde boş bir dizin). Her çağrıda süre sınırı (süreç grubuyla öldürme) ve bellek sınırı. **Sarmalayıcının kendisini sına** (kendi yazdığın küçük C denemesiyle): kök dışına yazma reddedilir, ağ soketi bağlanamaz, süre sınırı süreç ağacını öldürür. Bu üç sınama tutmadan hiçbir test takımı koşulmaz.
2. **Kaynak ağacına yazma yok:** her program koşu köküne APFS klonuyla (`cp -c -R`) alınır; derleme ve testler klonun içinde, korumalı kabukta, bu makinenin derleyicisiyle (arm64 Mach-O).
3. **Yoklama (program başına tablo):** test takımı var mı; hangi komutla koşuyor; korumalı kabukta koşuyor mu; kaç test / denetim; süre (yük altında, `uptime` künyesiyle); ağ / kök / kurulum / eksik araç isteyen kısım (koşulmaz, sayılır); **kararlılık:** değişmemiş programda takım iki kez koşar, sonucu değişen test dışarıda. **İşlev kapsamı:** takımın en az bir kez çalıştırdığı işlevlerin payı (derleyicinin kapsam ölçümü makinede varsa; yoksa "ölçülmedi"). Takımı olmayan program (tree büyük olasılıkla) "takım yok" diye yazılır; kendi testini UYDURMA.
4. **Tanık üretimi (küçük küme; ön kayıtlı tohum):** kapsanan işlevlerden tohumlu örneklem; işlev başına tek mutasyon (var olan üreteç: `cift_kumesi`'nin N1 mutasyonu; içe aktar, değiştirme). Mutant derlenir; takım (ya da o işlevi kapsadığı ölçülmüş alt küme) korumalı kabukta koşar. Dört sonuç: **öldü** (kararlı bir test başka sonuç verdi: tanık), **yaşadı** (hiçbir tarafa sayılmaz: eşdeğer olabilir), **zaman aşımı / çökme** (ayrı sınıf; bu dilimde tanık sayılmaz, sayısı yazılır), **derlenmedi**. Hedef **en az 50 tanık**; bütçe yetmezse eldeki sayıyla dur ve yaz. Mutant başına maliyeti (derleme + test) ölç; tam ölçümün (GK-E4) süresini bu sayıdan TAHMİN et (etiketli, aralıklı).
5. **K2'nin tanıklardaki hükmü (paketin sorusu):** her tanık için özgün işlev ↔ mutant işlev, aynı K2 profiliyle derlenmiş iki nesne (GK-E1'in nesne çifti yolu; motor **taban hâliyle**: GK-E3 aynı anda `oykun.py`'yi değiştiriyor, sen dokunmazsın ve raporda "GK-E3 öncesi motor" diye yazarsın). Çıktı: `fark_var` / `fark_var_arayuz` / `fark_yok` / `hükümsüz`, kapsam değerleriyle. **Tanıkta `fark_yok` = bağımsız zeminde yanlış kabul:** her biri elle incelenir ve nedeni sınıflanır (girdi üreteci o yolu hiç koşmadı / gözlem modeli o farka bakmıyor / çağrılanın içinde kalan fark / başka). Sağlama: K1 (`bayt_eş`) tanıklarda `geçti` veremez; verirse DUR. Öykünme koşuları A-46'nın beş koşuluyla (bu kısımda hiçbir şey işlemcide çalışmaz).
6. **Sayının okunuşu yazılır:** bu oran "testin öldürebildiği mutantlar" üstündedir (seçim yanlılığı: test takımının göremediği fark burada da görünmez); küçük örneklemde tek taraflı %95 üst sınırıyla verilir; eşik değildir.
7. **Ghidra kuyruğu:** öykünme koşuları `~/karadul_olcum/ghidra_kuyruk.sh GKZ1 <etiket> <komut>`; aynı anda en çok bir koşun. Derleme ve test koşuları kuyruğa girmez; eşzamanlı derleme / test işi en çok 4.
8. **Disk:** derleme ağaçları ve mutant nesneleri 5 GB'ı aşacaksa dur ve bildir. Mutant başına tam ağaç kopyalama yok (tek dosya yeniden derlenir, yeniden bağlanır).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-Z1_on_kayit.md`)

Sabitler (tohum, örneklem büyüklüğü, süre ve bellek sınırları, K2 profili, mutasyon üretecinin sürümü). Z1 sarmalayıcının üç sınaması tutar. Z2 en az iki programın takımı korumalı kabukta koşar (beklentin program program). Z3 kararsız test payı (beklentin). Z4 öldürülen mutant payı (beklentin). Z5 **tanıklarda K2 `fark_yok` payı (beklentin, sayıyla; ana oturumun TAHMİNİ, ölçüm değil: %5–%25)**. Z6 tanıklarda K1 `geçti` 0. Z7 iki koşu aynı hükmü verir (tanık kümesi ve K2 hükümleri). Z8 durağan sınama testi (koşul 6) geçer.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/arge/gerikurma/zemin_korumali.py` (sarmalayıcı), `scripts/arge/gerikurma/zemin_olc.py` (yoklama, tanık üretimi, K2 hükmü), `tests/test_gk_z1_zemin.py` (sarmalayıcının profili, durağan sınama, sonuç sınıflaması; test gerçek program çalıştırmaz), `docs/arge/2026-11-19_mythos/gerikurma/GK-Z1.md` (ilerleme dosyası) ve `GK-Z1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ1/`. Depoya üçüncü taraf kaynağı, yama, nesne, ikili ve test çıktısı GİRMEZ (yalnız sayı ve sha256).

## Dokunma

`karadul/` (hiçbir dosya), `scripts/arge/gerikurma/` altındaki var olan betikler (içe aktar), `~/karadul_olcum/kimlik_v1/` (salt okunur), `GKD/`, `GKE1/`, `GKE2/`, `ANA/`.

## Sıra

1. Sarmalayıcı + üç sınaması + durağan sınama testi → commit. 2. Üç programın klonu, derleme, yoklama tablosu (hüküm 3). 3. Ön kayıt → commit. 4. Kapsam ve örneklem. 5. Tanık üretimi (önce 10 mutantla duman; sonra hedef). 6. K2 ve K1 hükümleri; `fark_yok`'ların elle incelemesi. 7. İkinci koşu (Z7; en azından tanıkların bir alt kümesinde). 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: tanık sayısı (program program) ve tanıklarda K2 hükmü `fark_var` / arayüz / `fark_yok` / `hükümsüz`; `fark_yok` payı ve tek taraflı %95 üst sınırı. Sonra: sarmalayıcının profili ve üç sınamasının sonucu, yoklama tablosu, koşulmayan testler ve nedenleri, mutant sonuç dağılımı, mutant başına maliyet ve tam ölçüm için TAHMİN, `fark_yok` tanıklarının sınıflaması (tek tek), Z1–Z8, A-49'un altı koşulunun her biri için tek satır "nasıl sağlandı", commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
