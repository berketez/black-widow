# GK-E3 — K2'de dönmez çağrı ve bellek tuzağı kuralları (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE3.md`; ortak kurallar `ORTAK_D1.md` §11. Sert son 2026-12-02 11:00. İki kural da kabul yönlü (A-48): ön kayıt `GK-E3_on_kayit.md` + N1. K2 damga yazmaz (A-47); `fark_yok` bir kanıt satırıdır, "eşdeğer" demek DEĞİLDİR.

## Künye

- Dal: `worktree-agent-a96a8b024b7353ffa`; taban `82595172`'den `git merge --ff-only dd2dda14` (HEAD `dd2dda14`). `karadul.__file__` worktree'nin kodu.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE3/`. Python `/opt/anaconda3/bin/python`; `PYTHONDONTWRITEBYTECODE=1`. Öykünme koşuları Ghidra kuyruğundan (`GKE3 …`).
- Başlangıç 08:09. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. **Hiçbir ikili ya da nesne işlemcide çalıştırılmadı:** özgün ikili ve aday nesneler yalnız okundu (`objdump -d` dahil), işlevler yalnız `PcodeEmulator`'da yorumlandı.

## Sıra 1 — 32 `fark_var`'ın elle incelemesi (08:10 – 08:30)

Araç `GKE3/ozet/incele/incele3.py` (koşu kökünde; kapanışta `incele/`den `ozet/incele/`e taşındı), çıktı `GKE3/ozet/incele/incele3.txt` (Ghidra kuyruğu `GKE3 incele3`, rc 0). Düzeltilmiş sayım ve çift listesi ön kayıtta (`GK-E3_on_kayit.md` §1).

- **Düzeltme:** GK-E2'nin kalıpla "tuzak sınıfı" dediği 8 çiftin 3'ü (mac `FUN_100071694`, debian/tmux `FUN_0019b9d0`, `FUN_001abea0`) gerçek fark: önsöz `DAT_X`'i `undefined1[]` bildiriyor, aday işaretçinin kendi baytını, özgün gösterdiği int'i okuyor; yol ayrışıyor, tuzak belirti. Gerçek fark 7 → **10**, tuzak sınıfı 10 → **7**, dönmez 15 (doğrulandı; 12'si son sözcük `bl X` + argümanlar eşit, 1'i `bl abort` + kullanılmayan `x3` farklı, 1'i gövde ortasında belgeli `__assert_fail`, 1'i gövde ortasında yerel `fail`).
- Bu düzeltme bellek tuzağı kuralına **okuma kümesi koşulunu** ekletti (ön kayıt §2.3): brifteki metin ("tuzağa kadarki gözlenebilir olaylar eşit") bu üç çiftin karşı örnek girdisini de kapatırdı (iki tarafın da tuzaktan önce olayı yok).

## Sıra 2 — ön kayıt (commit `2ad2871f`, 08:3x)

`GK-E3_on_kayit.md`: düzeltilmiş sayım, 10 gerçek fark listesi, kuralların tam metni, sabitler, R1–R8, N1 (b) yapay çiftleri. Ölçümden önce commit'lendi.

## Sıra 3–4 — kurallar, testler (commit `7f86aa8b` motor, `1c65e620` test, `af7d63be` ölçüm betikleri)

Sıra notu: gönderim iki kuralı ayrı commit'lerde istiyordu; ikisi de `gozlem_karsilastir`'ın aynı yerine bağlandığı için motor tek commit'te girdi (kural başına ayrı sabit: `DONMEZ_CAGRI_KURALI`, `BELLEK_TUZAGI_KURALI`). Testler ve ölçüm betikleri ayrı commit.

- **Motor (`oykun.py`):** `gozlem_karsilastir(a, b, baglam, kurallar)`: D-tablo → D-son (yalnız karar vericiyse; noktadan önceki farklar kalır) → bellek tuzağı (son olayda). `KuralBaglami` (biçim; nesne ↔ nesne kipinde iki nesnede tanımlı adlar); ürün yolunda biçim özgün ikiliden. Belgeli dönmez listesi `kk.belgeli_donmez_ad` (tek tanım; `oykun.py` ad yazmaz — testle denetlenir), belgeli parametre sayısı `imza_tablosu.ara`. Gözleme dört alan: `ozgun`, `donmez_dolayli` (`blr`), `okunan` (tembel / görüntü verisi sözcükleri), `tuzak_sozcugu`. `CiftHukmu.kural` (kural → karar verdiği girdi sayısı). Yeni hüküm `fark_yok:iki_taraf_tuzak`. `yerlestir.py` / `goruntu.py` değişmedi (kural gerektirmedi).
- **Testler (`tests/test_gk_e3_kurallar.py`, 25):** saf 14 (D-son olumlu / olumsuz / özgün güveni / karar verici; D-tablo tek tanım + parametreler, olumlu, olumsuz; tuzak olumlu + kanıt satırı, olumsuz, arayüz; okuma kümesi kaydı; bağlam ×2; kıyas), öykünücülü 11 (N1 (b): olumsuz Y1, Y2 ×2, Y3, Y4, Y6, Y7, Y8 — kural açık ve kapalı `fark_var`; olumlu P1 D-son, P2 D-tablo, P3 tuzak — kapalıyken `fark_var`, açıkken kabul). Y5 (S4), Y9, Y10, Y11 saf testlerde. Öykünücüyle E1 + E2 + E3 **93 / 93** (08:27; S1–S6 dahil: R6 tuttu).
- **Ölçüm betikleri:** `--kurallar kapali|acik` (olc1, olc2, `k2_kucuk_olc`), `n1 --kural e3`, `kiyas` (önce → sonra çift çift), `fark_yok:iki_taraf_tuzak` sütunu, `kural_cift` özeti.

## Sıra 5 — N1 (a): GK-E2'nin `n1` kolu (08:28 – 08:31; `GKE3/ozet/n1_e3.json`)

GK-E1'in tree kümesi, 90 mutant × −O1 / −O2 = 180 hücre; aynı süreçte kurallar kapalı ve açık. Kapalı `fark_var` 73 / arayüz 23 / `fark_yok` 51 / `hükümsüz` 33 (GK-E2'ninkiyle aynı); açık **birebir aynı**; değişen hücre **0**, `fark_var → fark_yok` **0**. Kurallar 2 hücrede bir girdiyi kapattı (ikisi de `iki_taraf_tuzak`); ikisi de başka girdide `fark_var` kaldı. Süre 173 sn (yük altında).

## Sıra 6 — Ölçüm 2: gerçek adaylar (08:31 – 08:35; `GKE3/ozet/olc2_{kapali,acik,acik_2}.json`, kıyas `olc2_kiyas.json`)

Aynı tohum, aynı 200 çift, aynı nesneler (`GKD/gke2_aday/`; yeniden derleme yok). **Kurallar kapalı koşu GK-E2'nin hüküm imzasını birebir verdi** (`2761679643a5cfec…`): kurallar kapalıyken motor değişmedi.

| Grup | `fark_var` | `fark_var_arayuz` | `fark_yok` | `fark_yok:iki_taraf_tuzak` | `hükümsüz` |
|---|---|---|---|---|---|
| mac/tmux önce → sonra | 7 → **3** | 12 → 12 | 75 → 76 | 0 → **3** | 6 → 6 |
| Debian (7 ikili) önce → sonra | 25 → **9** | 28 → 31 | 34 → 44 | 0 → 0 | 13 → 16 |

- İki açık koşu birebir (imza `61ea4a3cfe60ad79…`). Süre 66–69 sn / koşu.
- **R3 tuttu:** 10 gerçek fark çiftinin 10'u `fark_var`. Kalan 12 `fark_var` = 10 gerçek + htop `String_split` (yerel dönmez, gövde ortası; kural yok) + mac `FUN_10003cf50` (tuzak sınıfı; okuma kümesi koşulu girdi 2'de tutmadı: TAHMİN, girdi 2 ayrıca dökülmedi: iki taraf tuzaktan önce farklı geçerli sözcük okudu — `ldr x8,[x1,#0x10]` ↔ `ldr x0,[x0,#0x10]` — koşul bu durumda temkinli reddediyor).
- **R2:** 32 → 12; ön kayıttaki nokta beklenti 11 (mac 2, Debian 9) **1 farkla tutmadı** (mac 3: `FUN_10003cf50`); TAHMİN aralıkları (mac 2–4, Debian 9–14) tuttu.

Hüküm değişen 20 çift (kural, karar verdiği girdi sayısı):

| Kural | Sonra | Çiftler |
|---|---|---|
| D-tablo | `fark_yok` (6) | mac `FUN_1000a736c` (`___assert_rtn`, 64); zstd `FUN_00105d2c`, `FUN_00105bdc`, `FUN_00106054`, `FUN_00105dec` (`__assert_fail`, 64'er), `FUN_0018af00` (gövde ortası, 4) |
| D-tablo | `fark_var_arayuz` (1) | sort `FUN_00110fac` (`abort`, 4; girdi 46'da kanal d `x0`: işlev `void`) |
| D-son | `fark_yok` (5) | cat `FUN_001075e8` (4), `FUN_001075c0` (4), `FUN_00107640` (5); sort `FUN_00113688` (5), `FUN_001139f0` (5) |
| D-son | `hükümsüz` (2) | zstd `FUN_0019bbac`, `FUN_0019bb20` (2'şer; girdi 7'de bütçe: adım) |
| bellek tuzağı | `fark_yok:iki_taraf_tuzak` (3) | mac `FUN_1000a5d80`, `FUN_1000a5db8`, `FUN_10004805c` (5'er girdi) |
| bellek tuzağı | `fark_var_arayuz` (2) | sqlite3 `FUN_0010e7cc` (10; girdi 3'te kanal b `memcmp:x3`), debian/tmux `FUN_00140e28` (1; girdi 19'da kanal d `x0`) |
| bellek tuzağı | `hükümsüz` (1) | zstd `FUN_00112bc0` (1; girdi 7'de bütçe: adım) |

- **Girdi düzeyinde dikkat (kural zayıflığı, çift düzeyinde etkisiz):** bellek tuzağı kuralı iki gerçek fark çiftinde girdi kapattı: debian/tmux `FUN_0019b9d0` girdi 55 (karşı örnek 55 → 59'a kaydı) ve `FUN_001abea0` girdi 38 ve 39 (38 → 55). `FUN_001abea0`'nın iki girdisi gerçekten değerlendirme sırası (iki taraf da `[x0]`'ı okuyup farklı girdi işaretçisinde tuzağa düşüyor). **`FUN_0019b9d0` girdi 55 değil:** özgün, görüntüde ilk değeri 0 olan `DAT_00227fb0` işaretçisini çözüp `0x0`'da tuzağa düşüyor; aday o işaretçiyi hiç çözmüyor (baytını okuyor), girdi işaretçisinde tuzağa düşüyor. İki tarafın okuma kümeleri aynı (`0x227fb0`, iki girdi sözcüğü), koşul tutuyor. Çift başka girdide (59) `fark_var` kaldı. Okuma kümesi koşulu "tuzak adresi görüntü verisinden türemiş" durumu ayırmıyor; daraltma önerisi aşağıda (yapılmadı: ölçümden sonra kural değişmez). Ayrıntı `GKE3/ozet/incele/okuma.txt` (araç `okuma.py`).

## Sıra 6 (devam) — Ölçüm 1: K1 bayt eşit 200 işlev (08:36 – 08:39; `GKE3/ozet/olc1_{kapali,acik,acik_2}.json`, kıyas `olc1_kiyas.json`)

| Grup | `fark_var` | `fark_var_arayuz` | `fark_yok` | `fark_yok:iki_taraf_tuzak` | `hükümsüz` |
|---|---|---|---|---|---|
| mac/tmux önce → sonra | 0 → **0** | 0 → 0 | 94 → 94 | 0 → 0 | 6 → 6 |
| Debian (7 ikili) önce → sonra | 0 → **0** | 0 → 0 | 98 → 98 | 0 → 0 | 2 → 2 |

- **R1 tuttu** (`fark_var` 0 / 200). Kapalı, açık ve ikinci açık koşu aynı hüküm imzası `dd8077ad7bf0225d…` = GK-E2'nin Ölçüm 1 imzası: **R7 tuttu** (Ölçüm 1 ve 2'de iki koşu birebir). Değişen çift 0. Süre 50–61 sn / koşu (yük 10–12).

## Sıra 7 — mutasyon (08:39 – 08:43; `GKE3/ozet/mutasyon_{e3,e3_2,e2,e1}.log`; `KARADUL_OYKUN_TESTI=1`, Ghidra kuyruğu)

- **GK-E3: 21 mutant** (`scripts/measurement/mutation_specs_gk_e3.json`; D-son 4, karar verici / kesim 2, D-tablo 4, bellek tuzağı 4, kanıt satırı 1, okuma kümesi / tuzak adresi kaydı 2, nesne bağlamı 1, öykünmedeki iki alan 2, kıyas 1). İlk koşu 20 / 21: `gke3_tuzak_ayni_sinif` yaşadı (aynı sınıflı tuzaklar `_farklar`'da `tuzak_es`'e hiç ulaşmıyor; denetim savunma amaçlı). `tuzak_es`'in sözleşmesini doğrudan sınayan iki satır eklendi (commit `215a5f40`); ikinci koşu **21 / 21 öldü**.
- **GK-E2: 19 / 19 öldü**, **GK-E1: 17 / 17 öldü**. Bayatlayan tanım yok (`find` metinlerinin hepsi tekil kaldı). `oykun.py` / `k2_*`'e bakan başka tanım dosyası yok. Her koşudan sonra `git diff` temiz.

## Sıra 5 (devam) — N1 (a): GK-E1'in küçük sınaması, önce → sonra

- **Küçük sınama (A-42; 10 işlev, 08:43 – 08:46; `GKE3/ozet/kucuk10_{kapali,acik}.json`, kıyas `kucuk10_kiyas.json`):** P(c) 50, P(a) 40, P(b) 20, N1 18 hücre; kapalı ve açık hüküm imzası aynı (`d033dc8ceaa2fb37`), değişen hücre 0. Beklentiyle uyumlu; büyüğü koşuldu.

- **Büyük (100 işlev; `GKE3/ozet/kucuk100_{kapali,acik}.json`, kıyas `kucuk100_kiyas.json`):** kapalı koşu 08:46 – 09:04 (1 085 sn; yük 12–18): P(c) 500 hücre 0 / 0 / 430 / 70; P(a) 400 hücre 55 / 13 / 262 / 70; P(b) 200 hücre 67 / 61 / 36 / 36; N1 180 hücre 73 / 23 / 51 / 33 (`fark_var` / arayüz / `fark_yok` / `hükümsüz`). P(a) ve P(b)'nin GK-E1 kaydından (57 / 13 / 260 / 70; 74 / 55 / 35 / 36) farkı GK-E2'nin motor değişikliklerinden (kuyruk kuralı vb.); bu koşu bugünkü kodun "önce"sidir. Açık koşu 09:05 – 09:21 (946 sn; yük 12–15).

| Küme | hücre | değişen | geçiş (önce → sonra) |
|---|---|---|---|
| P(c) aynı derleme | 500 | 0 | — |
| P(a) aynı derleyici, ayrı düzey | 400 | 0 | — |
| P(b) clang ↔ gcc | 200 | **8** | `fark_var → fark_yok:iki_taraf_tuzak` 6 (`_dirsfirst`, `_filesfirst`, `_ctimesort`, `_mtimesort`, `_fsizesort`, `_strverscmp`; −O2), `fark_var → fark_yok` 2 (`_usage` −O1 / −O2; D-tablo, `exit`) |
| **N1 (bozuk çiftler)** | **180** | **0** | — |

- **R4 tuttu:** N1'de `fark_var → fark_yok` (ve `→ fark_yok:iki_taraf_tuzak`) geçişi **0** (GK-E1 küçük sınaması 180 hücre + GK-E2 `n1` kolu 180 hücre). İncelenecek geçiş yok.
- P(b)'nin 8 geçişi aynı kaynağın iki derleyiciyle derlenmesi (gerçekte eşdeğer): yanlış retin azalması, yanlış kabul değil. P(b) `fark_var` 67 → 59. Kapanan girdiler sıralama karşılaştırıcılarında (`_*sort`, `_*first`, `_strverscmp`) iki taraf bellek tuzağı; dökümleri bu pakette incelenmedi (aynı kaynak olduğu için gerçekte eşdeğer; yükleme sırası farkı olduğu TAHMİN).

## Sıra 8 — tam takım (08:46:47 – 09:01:58; 900 sn; yük 17,9 / 15,9 / 12,1 → 17,9 / 17,2 / 15,4; yük altında, aynı anda K2 küçük sınaması kuyrukta)

- Komut `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rs`; çıktı `GKE3/ozet/tam_takim.log`.
- **12 140 geçti / 66 atlandı / 0 kaldı** (152 seçim dışı). Beklenen: taban 12 126 / 55 + yeni dosyanın 14 saf testi (geçer) ve 11 öykünücülü testi (`KARADUL_OYKUN_TESTI` yokken atlanır) = 12 140 / 66. **Tuttu.**
- Geçici bağlar (`vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, üç `signatures_homebrew*.json`) koşudan önce kuruldu, commit'lenmedi, koşudan sonra kaldırıldı.

## Yerel dönmez sınıfı ve öneriler (ölçümden; öneri, karar değil)

1. **Yerel dönmez, gövde ortası: Ölçüm 2'de 1 çift kaldı** (htop `String_split`; `0x131920` = htop `fail`). Gövdenin SONUNDAKİ yerel dönmez çağrılar (cat / sort `xalloc_die`, zstd `0x106054`; 7 çift) D-son'la karar buldu (5 `fark_yok`, 2 sonraki girdide `hükümsüz`). **Çıkarım yolu (özgün ikiliden):** her program işlevi için "dönmez" kümesini sabit nokta olarak kur: işlevin Ghidra sınırları içinde, girişten erişilebilen hiçbir yol `ret` ailesine ya da gövde dışına dönen bir `b` / `br`'ye varmıyorsa ve her yaprak ya belgeli dönmez içe aktarıma (`kk.belgeli_donmez_ad`) ya da kümede olan bir işleve `bl` ile bitiyorsa (çağrıdan sonra akış gövde dışına düşüyor ya da yine dönmez bir çağrıya gidiyor) işlev dönmezdir; küme değişmeyene kadar yinele. TAHMİN: `xalloc_die` (gnulib'de `error` + `abort`) ve htop `fail` bu yolla çıkar (iki işlevin özgündeki gövdesi bu pakette incelenmedi). Sonra D-tablo'nun yerel eşi: X kümedeyse iki tarafta X çağrısından sonrası karşılaştırılmaz; argümanlar imza bilinmediği için 16 yazmacın hepsi (G-3 gelince çıkarılan parametreler). Kabul yönlü: ayrı ön kayıt + N1 (yapay çift: çağrıdan sonra dönen yerel işlev).
2. **Bellek tuzağı kuralının daraltılması (girdi düzeyindeki zayıflık):** tuzak adresinin kökenini izle: adres girdi yazmaçlarından ya da tembel bellekten (üretecin değerleri) türemişse kural uygulanır; görüntü verisinden (ilk değer) türemişse uygulanmaz. Bu `FUN_0019b9d0` girdi 55'i dışarıda bırakır, `FUN_001abea0` 38 / 39'u bırakmaz. Uygulama: yükleme geri çağrısında "değer görüntü verisinden okundu" işaretini yazmaçlara taşımak P-code düzeyinde iz sürme ister; daha ucuz yol: tuzak adresi, okunan görüntü verisi sözcüklerinden birinin İÇERİĞİ (ya da içerik + küçük ofset) ise uygulanmaz.
3. **Okuma kümesi koşulu temkinli reddediyor** (mac `FUN_10003cf50`: TAHMİN: iki taraf tuzaktan önce farklı geçerli sözcük okuyup onları çözerken tuzağa düşüyor; girdi 2 dökülmedi). Çözüm 2. maddeyle birlikte düşünülmeli: koşul gevşetilirse 2. maddedeki köken denetimi şart.
4. **Gerçek fark 10 çiftin 4'ü önsözün veri adı dizi bildirimi** (GK-C / GK-VT2'nin sahası): `extern undefined1 DAT_X[];` işaretçi değişkeninde yanlış; aday işaretçinin baytını okuyor. GK-E2'nin saydığı 1 değil 4.

## Kapanış (09:2x)

**İlk satır (gerçek sayı):** Ölçüm 2 (`fark_var` / arayüz / `fark_yok` (+ `fark_yok:iki_taraf_tuzak`) / `hükümsüz`) önce → sonra: mac/tmux **7 / 12 / 75 (+0) / 6 → 3 / 12 / 76 (+3) / 6**, Debian (7 ikili) **25 / 28 / 34 (+0) / 13 → 9 / 31 / 44 (+0) / 16**; Ölçüm 1 `fark_var` **0 / 200 → 0 / 200**; N1'de `fark_var → fark_yok` geçişi **0 / 360** (GK-E1 küçük sınaması 180 + GK-E2 `n1` kolu 180).

| No | Beklenti (ön kayıt) | Sonuç |
|---|---|---|
| R1 | Ölçüm 1 `fark_var` 0 / 200 | **tuttu** (0 / 200; değişen çift 0) |
| R2 | Ölçüm 2 `fark_var` 32 → 11 (mac 2, Debian 9); TAHMİN mac 2–4, Debian 9–14 | nokta beklenti **1 farkla tutmadı** (32 → 12; mac 3: `FUN_10003cf50`, okuma kümesi koşulu temkinli); aralıklar **tuttu**. `fark_yok:iki_taraf_tuzak` mac 3, Debian 0 (≤ 4 / ≤ 3: tuttu) |
| R3 | 10 gerçek fark çifti `fark_var` | **tuttu** (10 / 10). Girdi düzeyinde bir zayıflık: tuzak kuralı `FUN_0019b9d0`'ın girdi 55'ini kapattı (çift girdi 59'da `fark_var`) |
| R4 | N1 (a) `fark_var → fark_yok` 0 | **tuttu** (0 / 360; P(c) ve P(a) değişmedi; P(b)'de 8 gerçekte eşdeğer hücre kabule geçti) |
| R5 | N1 (b) olumsuz hepsi `fark_var`, olumlu hepsi kabul | **tuttu** (öykünücülü 8 olumsuz × kural açık / kapalı `fark_var`; 3 olumlu kapalıyken `fark_var`, açıkken `fark_yok` / `fark_yok` / `fark_yok:iki_taraf_tuzak`; saf testlerde Y5, Y9, Y10, Y11 ve her dalın olumsuzu) |
| R6 | S1–S6 ön kayıtlı hükümler | **tuttu** (7 / 7, öykünücüyle) |
| R7 | iki koşu birebir | **tuttu** (Ölçüm 1 `dd8077ad…` = GK-E2; Ölçüm 2 açık `61ea4a3c…` iki kez; kapalı koşu GK-E2'nin `27616796…`'sını verdi) |
| R8 | yeni mutant ≥ 10, hepsi ölür; E1 17, E2 19 ölür | **tuttu** (21 / 21 — ilk koşuda 1 yaşayan, test eklendi —; 19 / 19; 17 / 17) |

- **Kuralların son metni:** ön kayıt §2 (değişmedi). Kod: `oykun.py` `donmez_tablo_es`, `donmez_son_es`, `_donmez_noktasi`, `tuzak_es`, `gozlem_karsilastir`.
- **Test:** `tests/test_gk_e3_kurallar.py` 25 (saf 14 + öykünücülü 11); öykünücüyle E1 + E2 + E3 93 / 93. Tam takım 12 140 geçti / 66 atlandı / 0 kaldı.
- K2 damga yazmadı (A-47); hiçbir ikili ya da nesne işlemcide çalıştırılmadı (A-46). `yerlestir.py` / `goruntu.py` değişmedi. Ana ağaca yazılmadı; push yapılmadı; `config.py`'ye dokunulmadı.

Commit'ler (bu dal, `dd2dda14`'ten sonra): `2ad2871f` **ön kayıt** · `23595e39` ilerleme (sıra 1) · `7f86aa8b` motor (kurallar) · `1c65e620` testler · `af7d63be` ölçüm betikleri · `c99d4df0` mutasyon tanımları · `4c3703e3` belge (Ölçüm 2) · `215a5f40` test (yaşayan mutant) · `f52aba36` belge (Ölçüm 1, mutasyon, tam takım) · bu kapanış commit'i.

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE3/` — 3,8 MB, hepsi `ozet/` altında (ölçüm JSON / günlükleri, kıyaslar, mutasyon ve tam takım günlükleri, `incele/` araçları + çıktıları). Silinen ara ürün: `yama/` (tek seferlik düzenleme betiği, 12 KB); ürün ağacı, Ghidra projesi, nesne üretilmedi. `GKD/`'ye yazılmadı (Ölçüm 2 nesneleri GK-E2'nin `GKD/gke2_aday/`'ı, salt okunur).

## PAKET BİTTİ
