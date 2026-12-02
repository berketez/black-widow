# GK-E3 — ön kayıt (ölçümden ÖNCE; 2026-12-02 08:3x)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE3.md`. Bu belge kurallar yazılmadan ve hiçbir ölçüm (N1, Ölçüm 1, Ölçüm 2) koşulmadan önce commit'lenir. Ölçümden sonra değişen her şey `GK-E3.md`'de ayrıca yazılır; tutmayan beklenti silinmez, eşik sonradan değişmez. İki kural da **kabul yönlüdür** (bir `fark_var`'ı kaldırır; A-48): bu ön kayıt + N1 olmadan girmez. K2 damga yazmaz (A-47); kurallar yalnız `fark_var`'ı daraltır. A-46 aynen: yalnız P-code yorumlama.

## 1. Elle inceleme ve düzeltilmiş sınıf sayımı (32 `fark_var`'ın hepsi)

Araç: `GKE3/incele/incele3.py` (koşu kökünde; GK-E2'nin `incele.py`'sinin kısa biçimi: karşı örnek girdide iki tarafın izi, olaydaki argüman yazmaçlarının eşitliği, iki tarafın `objdump` dökümü, çıktının C kaynağı; yalnız okuma). Çıktı `GKE3/incele/incele3.txt` (32 çift; Ghidra kuyruğundan, `GKE3 incele3`, 08:1x). GK-E2'nin kalıpla sınıfladığı 19 çiftin hepsine ve elle incelediği 13'ün izlerine yeniden bakıldı.

**Düzeltme (GK-E2'nin kalıpla "tuzak sınıfı" dediği 8 çiftin 3'ü gerçek fark):** mac/tmux `FUN_100071694`, debian/tmux `FUN_0019b9d0`, debian/tmux `FUN_001abea0`. Üçünde de çıktı `int_array = DAT_X; status = *DAT_X;` yazıyor (`DAT_X` bir işaretçi değişkeni); GK-C önsözü onu `extern undefined1 DAT_X[];` diye bildiriyor (`GKD/ana_dogrulama_gkd3/*/onsoz/*.h`). Aday `adrp + ldr` ile `&DAT_X`'i alıp **işaretçinin kendi ilk baytını** okuyor (`ldrb w8, [x19]`), özgün işaretçiyi yükleyip **gösterdiği int'i** okuyor (`ldr x19, [DAT_X]; ldr w0, [x19]`). Dal o değere bağlı: iki taraf farklı yoldan farklı girdi işaretçisini çözüp tuzağa düşüyor. Bu, `FUN_0018d270`'teki (GK-E2: "veri adı dizi bildirilmiş") önsöz hatasının aynısıdır; tuzak yalnız belirtisidir. Kalan 5 kalıp çifti (`FUN_1000a5db8`, `FUN_10004805c`, `FUN_10003cf50`, `FUN_00140e28`, `FUN_00112bc0`) dökümde aynı yüklemeleri farklı sırayla yapıyor (değerlendirme ya da deyim sırası; dal yok ya da aynı yönde).

Dönmez çağrı sınıfının kalıpla sınıflanan 10 çiftinin hepsi doğrulandı (özgünün son sözcüğü `bl X`; adayda `b X` ya da gövde ortası). `code` sınıfının kalıp çifti (sqlite3 `FUN_0010c6a0` / `FUN_0010c5a0` / tmux `FUN_0016fdc0`'tan biri) doğrulandı: hedef ya da tuzak farklı, kaynakta `(**(code **)X)()`.

| Sınıf (düzeltilmiş) | Sayı | Çiftler (çıktı `işlev`, karşı örnek girdi) | Kural |
|---|---|---|---|
| **Gerçek fark — `void` imza** | 2 | mac `FUN_100026c48` (0), sort `FUN_0010d38c` (2) | yok; `fark_var` kalır |
| **Gerçek fark — `code` tipi** | 4 | sqlite3 `FUN_0010c6a0` (3), `FUN_0010c720` (3), `FUN_0010c5a0` (3), debian/tmux `FUN_0016fdc0` (0) | yok |
| **Gerçek fark — veri adı dizi bildirilmiş** | **4** (GK-E2: 1) | debian/tmux `FUN_0018d270` (0), **mac `FUN_100071694` (55), debian/tmux `FUN_0019b9d0` (55), `FUN_001abea0` (38)** | yok; bellek tuzağı kuralının okuma kümesi koşulu (§2.3) bunlar için yazıldı |
| **Tuzak sınıfı (aynı yüklemeler, farklı sıra)** | **7** (GK-E2: 10) | mac `FUN_1000a5d80` (0), `FUN_1000a5db8` (0), `FUN_10004805c` (0), `FUN_10003cf50` (0); sqlite3 `FUN_0010e7cc` (0); debian/tmux `FUN_00140e28` (39); zstd `FUN_00112bc0` (0) | T |
| **Dönmez — son sözcük `bl X`, argümanlar eşit** | 12 | mac `FUN_1000a736c` (`___assert_rtn`); cat `FUN_001075e8`, `FUN_001075c0`, `FUN_00107640` (yerel `0x107780` = `xalloc_die`); sort `FUN_00113688`, `FUN_001139f0` (yerel `0x113b60`); zstd `FUN_00105d2c`, `FUN_00105bdc`, `FUN_00106054`, `FUN_00105dec` (`__assert_fail`), `FUN_0019bbac`, `FUN_0019bb20` (yerel `0x106054`) | D-son (belgeli adlarda D-tablo da) |
| **Dönmez — son sözcük `bl abort`, olayda kullanılmayan `x3` farklı** | 1 | sort `FUN_00110fac` (2) | D-tablo (belgeli parametre sayısı 0); D-son değil (16 yazmaç eşit değil) |
| **Dönmez — gövde ortasında belgeli içe aktarım** | 1 | zstd `FUN_0018af00` (7; özgün ilk `__assert_fail`'den sonra ikinci assert'e düşüyor, aday tuzak) | D-tablo |
| **Dönmez — gövde ortasında yerel işlev** | 1 | htop `String_split` (5; `0x131920` = htop `fail`; özgün çağrıdan sonra sıradaki bloğa düşüp tuzak) | **kural yok** (hüküm 2) |
| Motor / çözücü hatası | 0 | — | — |

**Toplam:** gerçek fark **10** (GK-E2: 7), davranışça aynı **22** (GK-E2: 25): tuzak sınıfı 7 + dönmez 15. Grup grup: mac 7 = gerçek 2 (`FUN_100026c48`, `FUN_100071694`) + T 4 + D 1; Debian 25 = gerçek 8 + yerel dönmez 1 + T 3 + D 13.

**Gerçek fark listesi (R3; kurallardan sonra da `fark_var` kalmalı):** mac/tmux `FUN_100026c48`, `FUN_100071694`; debian/sort `FUN_0010d38c`; debian/sqlite3 `FUN_0010c6a0`, `FUN_0010c720`, `FUN_0010c5a0`; debian/tmux `FUN_0016fdc0`, `FUN_0018d270`, `FUN_0019b9d0`, `FUN_001abea0`. Ayrıca kural kapsamı dışında `fark_var` kalması beklenen: htop `String_split` (yerel dönmez, gövde ortası).

## 2. Kurallar (ölçülecek metin)

Kurallar `gozlem_karsilastir`'da (saf) uygulanır; bir girdinin iki gözlemini karşılaştırır. Bir kural yalnız **karar verici** olduğu girdide sayılır (kuralsız karşılaştırma o girdide en az bir fark verirdi). Hükmü değişen her girdi `CiftHukmu.kural`'da kuralın adıyla sayılır.

### 2.1 D-tablo (belgeli dönmez içe aktarım) — `dönmez_tablo`

`i`. olayda: iki tarafın olay türü {`çağrı`, `kuyruk`} içinde ve hedef aynı ad X; X belgeli dönmez (`karsilastir_komut.belgeli_donmez_ad(X, biçim)`; tek tanım: GK-D4'ün listesi `imza_tablosu.DONMEYEN_ADLAR`; biçim nesneden); nesne ↔ nesne kipinde X iki nesnenin hiçbirinde tanımlı simge değil (içe aktarım), ürün yolunda X özgünün saplama adı; önceki olaylar (tür, hedef, çerçeve dışı yazma) eşit; `i`. olayın çerçeve dışı yazmaları eşit; X'in **belgeli parametreleri** eşit: kaydın parametre sayısı n (`imza_tablosu.ara(X).parametre_sayisi`) → `x0`…`x(n−1)`; kayıt değişken argümanlıysa ya da kayan noktalı parametresi varsa 16 argüman yazmacının (`x0`–`x7`, `d0`–`d7`) hepsi. → `i`. olay ve sonrası karşılaştırılmaz (`i`. olaydaki kullanılmayan yazmaç farkı da kayda girmez). İki taraf simetrik.

### 2.2 D-son (yapısal) — `dönmez_son`

Bir tarafın (S) izi `i`. olayda `çağrı X`, `i+1`. olayda `dönmez` ile biter (doğrudan `bl`, gövdenin son sözcüğü; `blr` değil: motor `dönmez` olayına hedef `blr` yazar); S ürün yolunda **özgün taraftır** (nesne ↔ nesne kipinde iki taraf da S olabilir; adayın `dönmez`i ürün yolunda güvenilmez); öbür taraf (T) `i`. olayda `çağrı X` ya da `kuyruk X`; X aynı kimlik ve `öz+` ile başlamıyor; önceki olaylar eşit; `i`. olayın **16 argüman yazmacı** ve çerçeve dışı yazmaları birebir eşit. → `i`. olaydan sonrası karşılaştırılmaz. D-tablo önce denenir.

**Kural YAZILMAYAN:** yerel dönmez işlevin gövde ortasındaki çağrısı (`xalloc_die`, htop `fail`). Ölçüm 2'de bu sınıfta kalan çift sayılır ve özgün ikiliden çıkarım yolu önerilir.

**Korunanlar:** hedef farklı → `fark_var`; argüman (D-son'da herhangi biri, D-tablo'da belgeli olanlar) farklı → `fark_var`; çağrıdan ÖNCE fark (olay, yazma) → `fark_var`; tablo dışı (dönen) içe aktarımdan sonra fark → `fark_var`.

### 2.3 Bellek tuzağı (T) — `iki_taraf_tuzak`

İki iz de `i`. olayda tuzakla biter (son = `tuzak`, olay sayısı `i+1`); iki tuzak da **bellek erişim tuzağı** (`boş_sayfa` ya da `eşlenmemiş`; okuma ya da yazma) ve sınıfları farklı; önceki olaylar eşit; tuzak olayının çerçeve dışı yazmaları eşit; **okuma kümesi koşulu:** her tarafın tuzaktan önce okuduğu tembel / görüntü verisi sözcükleri (8 bayt hizalı; çerçeve, kod ve salt okunur hariç) öbür tarafın okuduğu sözcüklerle öbür tarafın tuzak sözcüğünün birleşiminin alt kümesidir. → o girdi kapanır; çift başka bir girdide fark vermezse hükmü **`fark_yok:iki_taraf_tuzak`** (`FARK_YOK_TUZAK`; `fark_yok` değil, ayrı kanıt satırı). `fark_var_arayuz` kaydı varsa hüküm arayüz kalır; kural sayımı yine yazılır.

- Okuma kümesi koşulunun gerekçesi (§1): değerlendirme sırası farkı iki tarafın **aynı** sözcükleri farklı sırayla okumasıdır; bir taraf öbürünün okumadığı (ve tuzağa düşmediği) bir sözcüğü okuduysa iki taraf farklı veri üstünden farklı yol izlemiştir (veri adı dizi bildirilmiş üç çift).
- Korunanlar: bir taraf tuzak, öbürü dönüş / çağrı / kuyruk / dönmez → `fark_var` (G-5; S4); `brk` / `udf` ↔ bellek tuzağı → `fark_var`; **salt okunur belleğe yazma** (`salt_okunur`) ↔ bellek tuzağı → `fark_var`. Gerekçe: salt okunur yazmanın adresi geçerli bir görüntü adresidir (programın kendi kodu / sabiti); değerlendirme sırası iki geçersiz girdi işaretçisinden hangisinin önce çözüldüğünü değiştirir, geçerli bir adrese yazıp yazmamayı değiştirmez.
- Aynı sınıflı iki tuzak bugün de eşit sayılıyor (değişmez, etiketi `fark_yok` kalır).

### 2.4 Sabitler

| Ad | Değer | Yer |
|---|---|---|
| `DONMEZ_CAGRI_KURALI` | açık (D-tablo + D-son) | `oykun.py` |
| `BELLEK_TUZAGI_KURALI` | açık | `oykun.py` |
| `FARK_YOK_TUZAK` | `"fark_yok:iki_taraf_tuzak"` | `oykun.py` |
| `BELLEK_TUZAKLARI` | {`boş_sayfa`, `eşlenmemiş`} | `oykun.py` |
| Girdi, tohum, bütçeler, örneklem, K2 profili, nesneler | GK-E2 ön kaydındaki gibi (değişmez); Ölçüm 2 nesneleri `GKD/gke2_aday/` (yeniden derleme yok) | `oykun.py`, `k2_aday_olc.py` |

Kurallar kapalıyken (`DONMEZ_CAGRI_KURALI = BELLEK_TUZAGI_KURALI = False`) motor GK-E2'nin davranışını birebir verir: Ölçüm 2'nin kuralsız koşusu GK-E2'nin hüküm imzasını (`2761679643a5cfec…`) yeniden üretmelidir (R7'nin ön koşulu).

## 3. Beklentiler (R1–R8)

| No | Beklenti | Eşik |
|---|---|---|
| R1 | Ölçüm 1 (K1 bayt eşit 200 işlev) `fark_var` | **0 / 200** |
| R2 | Ölçüm 2 `fark_var` 32 → **11** (mac 7 → 2, Debian 25 → 9); TAHMİN aralığı mac 2–4, Debian 9–14 (kural kapanan 21 çiftin bazıları sonraki girdilerde başka fark verebilir: o girdiler GK-E2'de hiç koşulmadı). Kural kural: D-son 12, D-tablo 2 (+ D-son'la örtüşen belgeli adlar), T 7. `fark_yok:iki_taraf_tuzak` en çok 7 (mac ≤ 4, Debian ≤ 3) | kapanan çiftlerin her biri kuralıyla yazılır |
| R3 | §1'in 10 gerçek fark çifti kurallardan sonra `fark_var` | **10 / 10** |
| R4 | N1 (a): GK-E1 küçük sınamasının N1'i (90 mutant, −O1 / −O2) ve GK-E2'nin `n1` kolu kurallardan önce → sonra; `fark_var → fark_yok` (ve `→ fark_yok:iki_taraf_tuzak`) geçişi | **0**; her geçiş tek tek incelenir; gerçek fark çıkan tek geçiş kuralı düşürür (DUR) |
| R5 | N1 (b): yapay olumsuz çiftlerin hepsi `fark_var` (kural açık ve kapalı); olumlu çiftlerin hepsi kural kapalıyken `fark_var`, açıkken kabul (`fark_yok` / `fark_yok:iki_taraf_tuzak`) | olumsuz 0 kaçak; olumlu hepsi kabul |
| R6 | S1–S6 (`test_s_ciftleri`) GK-E1 ön kaydının hükümleri | 7 / 7 |
| R7 | Ölçüm 1 ve Ölçüm 2 iki koşu birebir (hüküm imzası) | birebir |
| R8 | Yeni mutant ≥ 10 (her kural dalı), hepsi ölür; GK-E1 (17) ve GK-E2 (19) mutantları yine ölür | 100 % |

**N1 (b) yapay çiftleri (kural açık; clang −O1, Mach-O, nesne ↔ nesne; ayrıca saf gözlem testleri):**

- Olumsuz (hepsi `fark_var`): Y1 aynı son çağrı farklı hedef (`die1` ↔ `die2`, ikisi de dönmez); Y2 aynı hedef farklı argüman (D-son: `die(1)` ↔ `die(2)`; D-tablo: `__assert_rtn` satır 1 ↔ 2); Y3 çağrıdan önce farklı bellek yazması; Y4 çağrıdan önce başka çağrı; Y5 özgün tuzak ↔ aday dönüş (S4); Y6 `brk` ↔ bellek tuzağı; Y7 tuzaktan önce farklı çağrı; Y8 tablo dışı (dönen) içe aktarımdan sonra farklı yazma; Y9 okuma kümesi farklı iki bellek tuzağı (veri adı dizi kalıbı); Y10 ürün yolunda yalnız adayın `dönmez`i (saf); Y11 salt okunur yazma ↔ bellek tuzağı (saf).
- Olumlu (kural açıkken kabul): P1 D-son (`die` dönmez bildirilmiş ↔ bildirilmemiş: `bl die` son sözcük ↔ `b die`); P2 D-tablo (gövde ortasında `abort` bildirimli ↔ bildirimsiz: biri durur, öbürü yapay dönüşten sonra sürer); P3 T (`volatile` iki yükleme sırası ters: boş sayfa ↔ eşlenmemiş).

## 4. Koşu

- Öykünme koşuları Ghidra kuyruğundan (`~/karadul_olcum/ghidra_kuyruk.sh GKE3 <etiket> …`), aynı anda en çok bir koşu. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE3/`.
- Önce → sonra: aynı süreçte kurallar kapalı ve açık (`--kurallar kapali|acik`).
