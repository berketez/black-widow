# GKDO1 — GK-DÖ1: tamsayı ↔ işaretçi dönüşümü — sınıflama, kural, küçük uygulama ve davranış denetimi (A-41, A-42; **Mythos**)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-45, A-46, A-47, A-48), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (§3 B1 / B3 tanımları, §8.3, §9.2), **`gerikurma/ENGEL_SAYIMI.md` (tamamı)**, **`gerikurma/GK-AS1_ON_TASARIM.md` §2.4 (bağlayıcı çerçeve) ve §2.5**, `gerikurma/GK-AS1.md` ("düşen 155 dosya": tip kilidinin ürettiği tamsayı → işaretçi argüman hatası), `gerikurma/GK-KT.md` ("dürüst okuma"), **`gerikurma/GK-VT2.md` (bugün main'e girdi: veri bildirimi; düşen 105 dosyanın çoğu `-Wint-conversion`)**, `gerikurma/GK-C2.md`, `gerikurma/GK-D4.md` ve `gerikurma/GK-E2.md` (K1 ve K2'nin ürün yolu), `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi,karsilastir_komut,oykun}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,derlenebilirlik,engel_sayimi,k1_olc,k2_aday_olc,cift_kumesi}.py`.

## Neden

S8'de derlenmeyen dosyaları en çok tutan tek şey tamsayı ↔ işaretçi dönüşümü: yalnız buna takılan 804 dosya, bildirimle birlikte 1 290, argüman sayısıyla birlikte 1 943 (30 Kasım sayımı; bugünkü zincirde yeniden sayılacak). Derleyici `long` ile `char *`'ı birbirinin yerine kabul etmiyor; makine için ikisi aynı 8 bayt.

Açık dönüşüm (`(char *)x`) derlemeyi açar ama **her dönüşüm bir iddiadır**. İddia çoğu yerde yapım gereği doğrudur (aynı genişlikte yazmaç değeri); ama bazı yerde gerçek bir hatayı gizler: değer yerine adres geçirmek (GK-KT'nin 78 dosyası), 32 bitlik değerin yanlış türde genişletilmesi, bağlamada değişecek sabit adres. Bu paketin işi hangisinin hangisi olduğunu **ölçerek** ayırmak, dar bir kural yazmak ve kuralın açtığı dosyalarda **davranışı K1 / K2 ile denetlemek**. Derlenen dosya sayısı tek başına başarı değildir (A-41: derlenebilir VE aynı davranan).

Bu paket Mythos'a verildi: tasarımı açık, yanlış davranışı gizleme riski taşıyor. Kararları sen ver, gerekçesini yaz; emin olmadığın yerde dar kal.

## Ana oturumun hükümleri

1. **Zemin:** bugünkü main'in en ileri önsöz kolu `K4` (`urun_onsoz_olc.py`; GK-VT2), girdi `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/` (S8 = 8 ikili, 7 127 dosya; K4'te geçen 1 807). İmza işleme (GK-AS) bayrak arkasında ve bugün başka bir paketin elinde: bu pakette KOŞULMAZ; yalnız GK-AS1'in yazılı sayıları anılır.
2. **Sınıflama (kod yazmadan önce; ön kayıtla):** K4'te `-Wint-conversion` ve akrabası tanıların (işaretçi ↔ tamsayı, uyumsuz işaretçi tipleri ayrı sütun) her geçişi şu eksenlerde sayılır: **yer** (çağrı argümanı / atama / ilkleme / dönüş / karşılaştırma), **yön** (tamsayı → işaretçi / işaretçi → tamsayı), **genişlik** (kaynak ve hedef tipin boyu: hedefin veri modelinden; aynı / dar → geniş / geniş → dar), **kaynak ifadenin türü** (yerel ya da parametre / çağrı sonucu / bellek okuması / veri simgesinin adı / işlev adı / sayısal sabit: 0 ve 0 dışı ayrı / aritmetik), çağrı argümanında **çağrılanın türü** (programın işlevi: tanımdan / içe aktarılan: tablodan ya da Ghidra imzasından). İfade türünü derleyicinin iletisindeki kaynak aralığından ve belirteçlerden çıkar; yöntemi ve kör noktasını yaz. Çıktı: sınıf × dosya tablosu ve "yalnız bu sınıf kalkarsa geçecek dosya" üst sınırı (`engel_sayimi.py`'nin yöntemi).
3. **Kural (dar; ön kayıtta tam metni):** çerçeve `GK-AS1_ON_TASARIM.md` §2.4'tür. Başlangıç önerisi (değiştirebilirsin, gerekçesiyle):
   - **Kabul:** hedefin veri modelinde **aynı genişlikte** tamsayı ↔ işaretçi, kaynak ifade bir yazmaç değeri taşıyorsa (yerel, parametre, çağrı sonucu, bellek okuması, bunların aritmetiği). Gerekçe: makine kodunda bu bir yazmaç taşımasıdır; dönüşüm bit değiştirmez.
   - **Ret (dönüşüm yazılmaz, dosya derlenmez kalır, sayılır):** kaynak bir **veri simgesinin adı** ve bildirimi dizi biçimindeyse (değer yerine adres riski; GK-VT2'den sonra kalan sınıf); kaynak **0 dışı sayısal sabit** ve hedef işaretçiyse (sabit adres: bağlamada değişir); genişlik farklıysa ve genişletmenin türü (sıfır / işaret) kaynaktan kanıtlanamıyorsa.
   - **Ayrı karar iste:** genişlik farklı ama Ghidra'nın tipi genişletmenin türünü söylüyorsa (ör. `uint` → işaretçi). Bunu kural dışında tut, yalnız say ve örnekle; kabul önerini yaz.
   - Veri modeli (işaretçi ve `long` genişliği) ikiliden okunur; koda sabit yazılmaz (tek tanım).
4. **Uygulama (ürün DIŞI; saf modül):** yeni `karadul/reconstruction/gerikurma/donusum.py`: girdi birim metni + derleyici tanıları (çağıranın verdiği) + bildirim evreni; çıktı dönüşümleri eklenmiş birim metni ve **dönüşüm kaydı** (dosya, satır, yer, yön, kaynak ifade türü, hedef tip, kural). Dosya okumaz, süreç başlatmaz; ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi). Dönüşüm hedef tipi derleyicinin iletisinden ya da bildirimden gelir, uydurulmaz. Yeniden derlemede yeni tanı çıkarsa en çok **iki tur**; yakınsamayan dosya geri alınır (özgün metin) ve sayılır. Belirlenimci.
5. **Ölçüm 1 — derlenebilirlik (A-42: önce `debian/coreutils/cat` ve `debian/tree`, sonra S8):** yeni kol `K5` = K4 + dönüşüm. K4 → K5: geçen dosya; yeni geçen; K4'te geçip K5'te düşen (0 olmalı: dönüşüm yalnız hata veren dosyaya uygulanır); dosya başına dönüşüm sayısı dağılımı; reddedilen geçişlerin sınıf dağılımı; "açık dönüşümle (N)" etiketi taşıyan dosya sayısı. B1'in tanımı değişmez (bayrak gevşetilmez): K5 ayrı kol olarak raporlanır.
6. **Ölçüm 2 — davranış (asıl kabul; bu olmadan Ölçüm 1 iyileşme sayılmaz):** K5'te **yeni geçen** dosyalardaki işlevler K1 (`bayt_eş`; GK-D4'ün ürün yolu) ve K2 (P-code öykünmesi; GK-E2'nin ürün yolu, **taban hâliyle**: GK-E3 `oykun.py`'yi değiştiriyor, sen dokunmazsın) ile özgün ikiliye karşı denetlenir. Tohumlu örneklem (mac/tmux ve Debian'dan orantılı; en az 200 işlev ya da hepsi). Çıktı: K1 `geçti` sayısı; K2 `fark_var` / arayüz / `fark_yok` / `hükümsüz`. **Karşılaştırma tabanı:** aynı ölçüm K4'te zaten geçen dosyalardan aynı büyüklükte örneklemde (dönüşümsüz adayların `fark_var` payı). Dönüşümlü adaylarda `fark_var` payı tabandan anlamlı yüksekse kural fazla gevşektir: nedenini `fark_var`'ları elle inceleyerek (en az 15, ya da hepsi) sınıfla: dönüşümün kendisi mi suçlu, yoksa dosyada zaten olan başka bir kusur mu. Dönüşümün suçlu olduğu her çift kuralın hangi dalından geçtiğiyle yazılır.
7. **Reddedilen sınıfların sağlaması:** kuralın reddettiği "veri simgesi adı" ve "0 dışı sabit" sınıflarından küçük bir örneklemde (≥ 20) dönüşüm ZORLA uygulanıp K2 ile ölçülür: gerçekten daha çok `fark_var` veriyor mu? (Ret kararının ölçülmüş gerekçesi; sonuç tersse yaz.)
8. **A-46 aynen** (yalnız P-code yorumlama; hiçbir hedef ikili çalıştırılmaz); K2 damga yazmaz (A-47). Aday derlemesi `cift_kumesi`'nin korumalı düzeniyle, çıktın kendi kökünde.
9. **Ghidra kuyruğu:** öykünme koşuları `~/karadul_olcum/ghidra_kuyruk.sh GKDO1 <etiket> <komut>`; aynı anda en çok bir koşun.
10. **Sonunda bir öneri yaz (karar ana oturumun):** kural ürüne hangi biçimde girmeli (decompile sonrası metin geçişi mi, derleme birimi katmanı mı), GK-AS (imza işleme) açıldığında bu sınıfın ne kadarı kendiliğinden kalkar (GK-AS1'in sayılarından TAHMİN, etiketli), sıradaki dilim ne olmalı.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-DO1_on_kayit.md`)

Sınıflama tablosu (ölçülmüş; kural ondan sonra yazılır), kuralın tam metni, sabitler (tohum, örneklem, tur sayısı). D1 K4 → K5 geçen dosya (beklentin, sayıyla; ana oturumun TAHMİNİ, ölçüm değil: 1 807 → 2 300–2 700). D2 K4'te geçip K5'te düşen 0. D3 yeni geçen dosyalardaki işlevlerde K1 `geçti` payı (beklentin). D4 K2 `fark_var` payı: dönüşümlü ≤ tabanın (dönüşümsüz) payı + senin yazacağın pay; aşarsa kural reddedilir ve daraltılır (daraltma yeni ön kayıt ekiyle). D5 dönüşümün suçlu olduğu `fark_var` 0 (beklentin; 0 değilse her biri yazılır). D6 reddedilen sınıfların zorla uygulanmış örnekleminde `fark_var` payı kabul edilenlerinkinden yüksek. D7 belirlenimcilik (iki koşu bayt eşit; dönüşüm kaydı dahil). D8 mutant ≥ 12 (kuralın her dalı, ret sınıfları, tur sınırı, geri alma), hepsi ölür.

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/gerikurma/donusum.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K5 kolu ve sayımları), yeni `scripts/arge/gerikurma/donusum_olc.py` (sınıflama, Ölçüm 2, hüküm 7), yeni `tests/test_gk_do1_donusum.py`, yeni `scripts/measurement/mutation_specs_gk_do1.json`, `scripts/measurement/mutation_specs_gk_{c2,vt2}.json` (yalnız `urun_onsoz_olc.py`'deki değişiklikle bayatlayan metin), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-DO1.md` (ilerleme dosyası) ve `GK-DO1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKDO1/`.

## Dokunma

`karadul/reconstruction/gerikurma/{bildirim,tip_kumesi,imza_tablosu,karsilastir_komut,oykun,yerlestir,goruntu}.py` (içe aktarılır), `karadul/reconstruction/c_project_builder.py`, `karadul/ghidra/`, `karadul/deobfuscators/`, `karadul/config.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc,k1_olc,derlenebilirlik,imza_isleme_olc,veri_bildirimi_olc}.py`, `ANA/`, `GKD/`, `GKE2/`, `GKVT2/` altındaki var olan dosyalar.

## Sıra

1. Sınıflama aracı ve tablosu (S8, K4). 2. Ön kayıt (tablo + kural) → commit. 3. `donusum.py` + testleri → commit. 4. K5 kolu → commit. 5. `cat` ve `tree`, sonra S8 (D1, D2, D7). 6. Ölçüm 2 (D3–D5) ve elle inceleme. 7. Hüküm 7 (D6). 8. Mutasyon. 9. Tam takım. 10. Öneri (hüküm 10).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de geçen dosya K4 → K5; yeni geçen dosyalardaki işlevlerde K1 `geçti` ve K2 `fark_var` / arayüz / `fark_yok` / `hükümsüz` (yanında dönüşümsüz taban örnekleminin aynı dörtlüsü). Sonra: sınıflama tablosu, kuralın son metni, reddedilen sınıflar ve sayıları, dönüşümün suçlu olduğu `fark_var`'lar (tek tek), hüküm 7'nin sonucu, D1–D8, "ayrı karar iste" sınıfının sayısı ve önerin, hüküm 10'un önerisi, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
