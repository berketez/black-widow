# GK-E4a — ön kayıt (ölçümden önce)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE4A.md`. Bu dosya üretecin ve kapsam kapısının hiçbir "sonra" ölçümü görülmeden yazıldı ve ayrı commit'lendi. Yazıldığı anda bilinenler: GK-Z1'in sayıları (`GK-Z1.md`), kota sınaması (5 / 5) ve zstd geliştirme tanıklarının yeniden üretiminin ara sayımı (sınıf dağılımı; K2 hükmü yok). Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Yöntem (bağlayıcı çerçevenin uygulaması)

Üreteç üç parçadır; üçü de belirlenimci (tohumlu), SMT'siz, yeni bağımlılıksız. Her yeni girdi iki tarafa birebir aynı verilir; gözlem modeli (kanallar, GK-E3 kuralları) değişmez. A-46'nın beş koşulu aynen: yalnız P-code yorumlama.

1. **Yapılı bellek** (`YAPILI_BELLEK`): 64 taban girdisinden sonra 16 girdi; tembel belleğin kipi (hepsi sıfır, tek tip bayt `0x41` / `0xFF`, her sözcük geçerli bölge işaretçisi, küçük 32 bitlik alanlar, geçerli çok baytlı UTF-8, metin, karışım) × yazmaç düzeni (sekiz argüman sekiz ayrı bölge; iki işaretçi + küçük tamsayılar).
2. **Yönlendirilmiş sabit** (`YONLU_KIYAS`): öykünme sırasında gövdedeki her karşılaştırmanın (`cmp` / `cmn` / `subs` / `adds`, `ccmp` / `ccmn`, `cbz` / `cbnz`, `tbz` / `tbnz`, `tst`) işlenenleri okunur. İşlenenin değeri o çalıştırmanın kaynaklarında aranır: tembel bellekten yüklenen sözcük (en yakın yükleme önce), çağrı dönüşü, argüman yazmacı; birebir, işaret genişletmeli ya da işlevin küçük sabitleriyle doğrusal (kaynak ± c). Bulunan kaynağa öbür işlenen ve komşuları (c − 1, c, c + 1) yazılır; `cbz` için 0 / sıfır dışı (64 bitte geçerli işaretçi), bit sınaması için bitin tersi, maske için 0 / dolu. Küçük aralık denetiminde (`x − c ≤ n`, n ≤ 64) 0 … n taranır (`switch` tablosu). Nokta başına hedef başına en çok 2 girdi. Hedefler değer düzeyi kapsamdır (G-8: eşitlik ve ±1); görülen hedefe girdi üretilmez (kapsam geri beslemesi). Yeni girdi yeni noktalara varırsa onlar da hedef olur (genişlik öncelikli kuyruk).
3. **İşaretçi onarımı** (`TUZAK_ONARIMI`): çalıştırma bellek tuzağıyla biterse tuzak adresine en yakın 64 bitlik kaynağa (adres − değer ∈ [−256, 4096)) geçerli bölge işaretçisi yazılır; kaynak başına en çok 2 girdi. "Bellekteki işaretçi geçersiz → erken tuzak" sınıfı ayrıca sayılır (`kapsam.uretec.sayim`).

**Hükümsüz kuralı (ek girdiler):** 64 taban girdisinde GK-E1'in kuralı aynen (ilk hükümsüz ya da ilk kesin fark hükmü verir): tabanın `fark_var` / `hükümsüz` hükümleri yapım gereği değişmez. Ek girdide iki taraf da aynı nedenle hükümsüzse girdi atlanır; tek taraf hükümsüzse ve arayüz farkı görülmemişse çift `hükümsüz` ("tek taraf hükümsüz").

**Kapsam kapısı** (`KAPSAM_KAPISI`): `fark_yok` (ve `fark_yok:iki_taraf_tuzak`) ancak iki tarafın küçüğünde komut kapsamı ≥ `KAPSAM_KOMUT_ESIGI` ve iki yönü görülen koşullu (dal + koşullu seçim / karşılaştırma; A-47) payı ≥ `KAPSAM_DAL_ESIGI` ise yazılır; değilse `hükümsüz` ("kapsam: …"). Ret / hükümsüz yönlüdür.

**Eşik seçim kuralı (geliştirme kümesinde uygulanır, dondurma commit'inde sabitlenir):** ızgara komut ∈ {0,3; 0,4; 0,5; 0,6; 0,7; 0,8; 0,9}, dal ∈ {0; 0,25; 0,5; 0,75}. Kısıt: Ölçüm 1'de (K1'in bayt eşit dediği 200 işlev; kapı kapalıyken `fark_yok`) kapıdan geçen pay ≥ %60 (kapının doğru kabuldeki bedeli ≤ %40). Kısıtı sağlayan noktalardan geliştirme tanıklarında en az `fark_yok` bırakan; eşitlikte en gevşek (küçük eşikli) nokta. Hiçbir nokta kısıtı sağlamıyorsa en gevşek nokta ve bu yazılır. Sınama kümesine bakılmaz.

## 2. Geliştirme / sınama ayrımı

- **Geliştirme tanıkları:** GK-Z1'in kümesi (`GKZ1_TOHUM` = 20261202; zstd ilk 320, sqlite3 ilk 160 işlev), `GKE4A/` kökünde yeniden üretilir. Sıkı tanık tanımı: mutant iki koşuda aynı kararlı testle ölmeli (ikinci koşu üretim sırasında hemen; sqlite3'te öldüren dosyaların ilk ikisi). GK-Z1'le sağlama ilk koşunun sınıfı üstünden; sıkı tanımın düşürdüğü tanık ayrıca sayılır.
- **Sınama tanıkları:** tohum `GKE4A_SINAMA_TOHUMU` = 20261207; sıra aynı evrenden (kapsanan + simgeli işlevler), geliştirme tanık dosyalarında denenmiş her işlev çıkarılır (`--disla`); zstd'de kalan evrenin tamamı (482 − 320 = 162 işlev), sqlite3'te ilk 100 işlev (süre bütçesi; 12:45 sert sonu yetmezse ilk k ve k yazılır). Üretim yalnız dondurma commit'inden sonra; K2 bir kez ölçülür. Sınama sonucuna bakılıp kural değişmez.
- Tanık üretiminde sqlite3 için iki önlem (sınıflamayı değiştirmez; GK-Z1 kaydında denetlendi: etkilenen tek mutant zaten `zaman_aşımı`): ilk üç test dosyasının üçü de zaman aşımıysa kalan dosyalar koşulmaz; test dosyası başına dosya boyu sınırı 256 MB. Eşzamanlı iş 3 (GK-Z1'de 4).

## 3. Sabitler

| Sabit | Değer | Yer |
|---|---|---|
| taban girdisi `N_GIRDI`, tohum `K2_TOHUM` | 64, 20261130 (GK-E1; değişmez) | `oykun.py` |
| `N_YAPILI` | 16 | `oykun.py` |
| `N_YONLU` (çift başına yönlendirilmiş girdi üst sınırı) | 128 | `oykun.py` |
| `HEDEF_DENEME`, `TUZAK_DENEME` | 2, 2 | `oykun.py` |
| `ARALIK_SINIRI`, `ARALIK_UST` | 16, 64 | `oykun.py` |
| `KAYNAK_ARAMA`, `IZ_NOKTA_SINIRI`, `IZ_SINIRI` | 96, 3, 512 | `oykun.py` |
| `ADIM_BUTCESI`, `SAYFA_BUTCESI`, `SURE_BUTCESI_SN` | 5 000, 64, 60 sn (GK-E1; değişmez) | `oykun.py` |
| `YONLU_SURE_PAYI` (ek girdiler süre bütçesinin bu payında durur) | 0,5 | `oykun.py` |
| `KAPSAM_KOMUT_ESIGI`, `KAPSAM_DAL_ESIGI` | §1'deki kuralla geliştirme kümesinde seçilir; dondurma commit'inde yazılır (kod bugün 0,5 / 0,25 yer tutucusuyla duruyor) | `oykun.py` |
| `GKZ1_TOHUM`, `GKE4A_SINAMA_TOHUMU` | 20261202, 20261207 | `zemin_olc.py` |
| `KOK_KOTASI_MB`, `CAGRI_YAZMA_KOTASI_MB` | 4 096, 1 024 | `zemin_korumali.py` |
| `SQLITE_DOSYA_MB`, `SQLITE_ERKEN_KES`, `ZEMIN_ES_ZAMANLI` | 256, 3, 3 | `zemin_olc.py` |

Bütçeler geliştirme kümesinde süre ölçülünce (çift başına %95 > 10 sn çıkarsa) yalnız küçültülebilir; değişirse dondurma commit'inden ÖNCE ve gerekçesiyle yazılır.

## 4. Beklentiler

| No | Beklenti |
|---|---|
| G1 | **Geliştirme kümesi**, yanlış kabul (hükümlülerde): bugün 14 / 71 = %19,7 (GK-Z1; GK-E3 kurallarıyla yeniden ölçülecek). Üreteç açık, kapı kapalı: 14 `fark_yok` tanığından **6–10'u** `fark_var` / arayüze geçer, 4–8'i kalır. Kapı açık: kalan `fark_yok` **0–3** (hükümlülerde %0–%5). Üretecin tek başına 14'ün hepsini çözmesini beklemiyorum (büyük işlevlerde derin yol: `sqlite3Insert`, `sqlite3ExprCodeTarget`, `whereLoopAddBtree`). |
| G2 | **Sınama kümesi**, yanlış kabul (hükümlülerde; zstd + sqlite3): nokta TAHMİN **%6**, aralık **%2–%12**; tek taraflı %95 üst sınır **%8–%22** (hükümlü tanık TAHMİN 35–60). Ana oturumun TAHMİNİ %3–%10. Bütün tanıklarda: %1–%6. Sınama kümesinde kalan her `fark_yok` elle sınıflanır; üreteç dışı sınıf (gözlem modeli, çağrılanın içi) çıkarsa öne yazılır. |
| G3 | Ölçüm 1 (bayt eşit 200 işlev): `fark_var` **0 / 200** (yeni üreteç yanlış alarm üretmez). Bir tane bile çıkarsa DUR. |
| G4 | N1 (GK-E1 küçük sınaması 10 işlev + GK-E2 `n1` kolu 100 işlev): `fark_var → fark_yok` geçişi **0** (yapım gereği: taban girdileri aynı); `fark_yok → fark_var` / arayüz geçişi **≥ 5 hücre** (yakalama payı artar). |
| G5 | Tanıklarda `hükümsüz` payı (geliştirme; bugün 53 / 124 = %43): **%45–%60** (kapı `fark_yok`'ları hükümsüze çevirir, ek girdide tek taraf hükümsüz eklenir; işlevden ayrılmış parça bu pakette kapanmazsa pay düşmez). |
| G6 | Ölçüm 2 (200 gerçek aday; bugün `fark_yok` 76 + 3 + 44 = 123): kapı yüzünden `fark_yok → hükümsüz` düşen çift **25–70** (TAHMİN; eşik seçilmeden yazıldı). Üreteç yüzünden `fark_yok → fark_var` / arayüz: 5–25 çift. |
| G7 | Süre, çift başına (yük altında): ortanca **0,5–2,0 sn** (bugün ≈ 0,2–0,5 sn), %95 **≤ 8 sn**. |
| G8 | İki koşu aynı hüküm imzası (geliştirme K2, Ölçüm 1, Ölçüm 2). |
| G9 | Kota testi geçer (`zemin_korumali.py sina` beş sınama; `tests/test_gk_z1_zemin.py`). Yazıldığı anda görüldü: 5 / 5, 26 test. |
| G10 | Yeni mutant ≥ 15 (üretecin ve kapının her dalı), hepsi ölür; GK-E1 / E2 / E3 mutantları yine ölür (bayatlayan düzeltilir, yazılır). |

## 5. Sayının okunuşu

Oran "test takımının öldürebildiği mutantlar" üstündedir (tek derleyici, iki program, tek mutasyonlu değişiklik); küçük örneklemde üst sınırla okunur. Eşik ve damga bu paketin işi değildir (GK-E4b). sqlite3 sayıları, takımın anaconda Tcl 8.6 ile koşması Berke'ye sorulduğu için ayrı sütunda verilir; her sonuç "yalnız zstd" ve "zstd + sqlite3" diye iki biçimde yazılır.

## Ek 1 (2026-12-02 11:00; sınama tanıklarında hiçbir K2 hükmü görülmeden yazıldı)

Dondurma commit'i `6d606791` (10:50). zstd sınama tanıklarının üretimi 10:59'da bitti; sqlite3'ün ilk 100 işlevi sürüyor; sınama kümesinde K2 henüz koşmadı.

- **Düzeltme (zstd evreni):** §2'deki "482 − 320 = 162 işlev" yanlıştı. Seçim sırası GK-Z1'deki gibi "kapsanan + simgeli + en az bir belirsiz olmayan satırı olan" işlevlerden kurulur; bu evren 438 işlevdir, geliştirme örneklemi dışında kalan **118** işlevin tamamı denendi: öldü 24 (24'ü iki koşuda), yaşadı 53, çökme 25, zaman aşımı 3, bayt eşit 3, aday yok 7, derlenmedi 3. zstd'de sınama tanığı 24'tür; artırılamaz (evren bitti).
- **Ek örneklem (sqlite3):** zstd'nin verimi beklenenden düşük olduğu için (hükümlü tanık TAHMİN 35–60 yerine ≈ 30) sqlite3 sınama örneklemi aynı tohumlu sıranın sonraki 100 işleviyle genişletilir (`--etiket sinama2 --bas 100 --adet 100`; ayrı dosya). **Asıl sonuç ön kayıttaki kümedir** (zstd 118 + sqlite3 ilk 100); genişletilmiş küme (sqlite3 200) ayrı satırda verilir. İkisi de bir kez, aynı dondurulmuş motorla ölçülür. Süre yetmezse ek örneklem "ölçülmedi" yazılır.
- G2'nin hükümlü tanık TAHMİNİ (35–60) asıl kümede büyük olasılıkla tutmayacak (zstd 24 tanığın ≈ %40'ı hükümlü); beklenti silinmedi.
