# GK-VT3 — kitaplık verileri için imza tablosu (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT3.md`. Taban: main `b8513c67` (`git merge --ff-only` 12:32; `karadul.__file__` worktree'yi gösteriyor). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT3/`. Sert son 14:00.

## Kalem 1 — sayım (12:39; kod değiştirilmeden)

- Araç: yeni `scripts/arge/gerikurma/veri_tablosu_olc.py sayim`; girdi `ANA/s8_taban_9f346e41` (`BITTI` var; bugünkü ürün, GK-MÖ1 dahil, bayrak kapalı). Önsöz bugünkü main'in K4 evreni. Süre 11 sn (`uptime` 12:39 yük 4,14).
- Sonuç ön kayıt §0'da (yazımlar, anlamları, ad başına başvuru / birim, bugünkü K4 bildirimi). Özet `GKVT3/ozet/sayim_taban9f.json`.
- GK-MÖ1 veri adlarına dokunuyor mu (koddan, `c_project_builder.plan_import_renames`): aday kümesi `symbols.json`'daki BÜTÜN `U` simgeleri ∩ koddaki belirteçler; işlev / veri ayrımı yok. Yani Mach-O'da çıplak `___stderrp` belirteci olsaydı `__stderrp`'ye dönerdi. S8 mac/tmux'ta tablo adayı veri adları kodda yalnız yuva yazımının (`PTR____stderrp_1000f0a78`) parçası: belirteç `___stderrp` değil, dönüşmüyor. Sonuç: S8'de veri adında Mach-O öneki dönüşümü yok; kural yine de Mach-O C adı yazımını (`__stderrp`) kapsıyor (ön kayıt §2 madde 2).
- "Önce" ölçümleri için main'in kodu dondurulmuş kopyada: `GKVT3/once_kod` (`git archive b8513c67 karadul scripts`; `PYTHONPATH` ile, `karadul.__file__` oradan; bu paketin değişikliği önce kolunu etkilemez).

## Kalem 2 — ön kayıt

- `c2f06e7d` (sayım aracı `d88acf1f`'te). Ön kayıttan sonra hiçbir eşik değişmedi.

## Kalem 3 — tablo + SDK sınaması (`188d04f3`)

- `imza_tablosu.py`: işlev kayıtlarından ayrı `VeriKaydi` türü; `VERI_TABLOSU` 14 kayıt (`stdin` / `stdout` / `stderr` `belge`; `__stdinp` / `__stdoutp` / `__stderrp` `sdk`; `optarg` / `optind` / `opterr` / `optopt` `sdk`; `environ` `belge`; `program_invocation_name` / `_short_name` `belge`; `__mb_cur_max` `sdk`); `TABLOYA_GIRMEYEN_VERI` 10 ad (nedenleriyle); `veri_ara`, `veri_bildirim_metni`, `veri_cevap`, `yazim_eslemesi`; `Arayici.veri(yazim, simge, bilinen_tipler)`. İşlev arayüzü (`Arayici.__call__`) aynen.
- SDK sınaması (V6): 8 `sdk` kaydı macOS SDK başlıklarından (`stdio.h`, `stdlib.h`, `unistd.h`, `time.h`, `errno.h`) sonra yeniden bildirildiğinde `clang -fsyntax-only` hatasız; `sdk` etiketi ↔ SDK'nın `extern` bildirimi birebir tutarlı (6 `belge` kaydı SDK'da bildirilmiyor: `stderr` vb. makro, `environ` yok); uyumsuz tip (`extern long __stderrp;`, `extern char *optind;`) yakalanıyor. **V6 tuttu.**

## Kalem 4 — önsöz kuralı (`be4d09ed`, düzeltme `4d2a6937`)

- `bildirim.py`: `veri_tablosu_kur` (evren_kur içinde; yalnız `U` simgeleri, `U` dışı türle de var olan simge ve programın tanımlı yazımı kural dışı; yazım adayları simge / `_` + simge / simge[1:], eşlemeyi `Arayici.veri` biçime göre verir; bir yazım birden çok kayda eşlenirse yazılmaz); `birim_onsozu`'nun `ust_veri` dalında tablo cevabı varsa satır tablodan, döküm verildiyse biçim kaydı kural `tablo`. Araç `veri` arayüzü taşımıyorsa (`imza_tablosu=None` ya da düz işlev) önsöz bayt eşit.
- **Ön kayıttan bir sapma (adı):** satırın kaynak etiketi `imza_tablosu` değil `veri_tablosu` (`KAYNAK_VERI_TABLOSU`). Neden: cat / tree küçük sınamasında `urun_onsoz_olc.tablo_ozeti` (dokunma listesinde) `imza_tablosu` kaynaklı her önsöz satırını işlev kaydı sayıp `AttributeError` verdi; `donusum._cagrilan` da bu etiketi "çağrılan tablodan" diye okuyor. Ayrı etiketle işlev tablosunu okuyan araçlar değişmeden çalışıyor. Kural metni (ne yazılır) aynı.
- Testler: yeni `tests/test_gk_vt3_veri_tablosu.py` 23 test (tablo yapısı, olgular, girmeyenler, metin, biçime göre arama, yazım eşlemesi, `Arayici.veri` tip kuralı, SDK 4 test, önsöz dalı: kapalıyken bayt eşit, düz işlev aracı tabloyu açmaz, ELF önek + doğrudan yazım, programın kendi verisi, yuva kural dışı, tip eksikse eski kural, Mach-O ham + C adı, döküm verilse de aynı satır ve kural `tablo`, belirlenimcilik, programın tanımlı yazımı, uçtan uca `-Werror=int-conversion`: önce kalır, sonra geçer). Eski test dosyalarında bayatlayan yok (GK-KT / GK-VT2 / GK-C / GK-C3 / GK-DÖ1 / GK-C2 / GK-MÖ1 / GK-H0 dosyaları geçti).
- Ölçüm "önce" ve "sonra" kolları dondurulmuş kod kopyalarıyla: `GKVT3/once_kod` (main `b8513c67`), `GKVT3/sonra_kod` (`4d2a6937`). Böylece mutasyon koşusu ölçümü etkilemiyor.

## Kalem 5 — ölçüm (K4 / K5; üç kök) — sürüyor

- Komutlar: `GKVT3/ozet/kos_once.sh` (12:41–, `--is 2`, dondurulmuş main kodu) ve `kos_sonra.sh` (12:47–, `--is 1`, dondurulmuş `4d2a6937`). Yük altında: `uptime` 12:41 5,5 → 12:53 17,8 (başka ajanların Ghidra ve derleme koşuları).
- A-42 küçük sınama (cat + tree, 12:47): K4 cat 46 → 46, tree 26 → 31; K5 cat 57 → 57, tree 68 → 68. Beklentiyle çelişmedi, büyük ölçüme geçildi.
- **Ara bulgu (taban kökü K4; 12:53):** geçen 1 847 → 1 914 (+67); **düşen 3** (cat, sort, Debian tmux: üçü de aynı biçim `uint64_t FUN_…(void) { return _program_invocation_short_name; }`). Önce `extern undefined8 …;` (tamsayı) dönüş tipiyle uyuşuyordu; sonra `extern char *…;` (glibc'nin belgelediği tip) Ghidra'nın işleve verdiği `uint64_t` dönüş tipiyle `-Wint-conversion` hatası veriyor. Yanlış olan bildirim değil, işlevin dönüş tipi (özgün işlev `char *` döndürüyor). Üçü de sonra K5'te dönüşümle (1 dönüşüm: dönüş yerinde `veri_simgesi_degeri`) geçiyor. Ön kayıttaki "düşen 0" beklentisi K4'te TUTMADI; kural değiştirilmedi.

### Taban kökü (`ANA/s8_taban_9f346e41`, bugünkü ürün, bayrak kapalı) — önce 12:41–12:47 (`--is 2`), sonra 12:47–12:58 (`--is 1`)

Araç `veri_tablosu_olc.py kiyas` → `GKVT3/ozet/kiyas_taban9f.json`.

| Çıktı | K4 önce → sonra (düşen) | K5 önce → sonra (düşen) | K5 dönüşüm önce → sonra |
|---|---|---|---|
| cat | 46 → 46 (1) | 57 → 57 (0) | 138 → 121 |
| sort | 101 → 101 (1) | 123 → 123 (0) | 418 → 383 |
| tree | 26 → 31 (0) | 68 → 68 (0) | 565 → 529 |
| sqlite3 | 104 → 105 (0) | 118 → 118 (0) | 591 → 568 |
| htop | 155 → 156 (0) | 220 → 220 (0) | 1 248 → 1 228 |
| Debian tmux | 443 → 442 (1) | 629 → 629 (0) | 4 953 → 4 940 |
| zstd | 356 → 417 (0) | 514 → 514 (0) | 6 698 → 2 397 |
| mac/tmux | 616 → 616 (0) | 1 097 → 1 097 (0) | 7 526 → 7 526 |
| **Toplam** | **1 847 → 1 914** (+67; düşen 3) | **2 826 → 2 826** (düşen 0, yeni 0) | **22 137 → 17 692** (−4 445) |

- "Önce" sayıları gönderimdekilerle: dönüşüm 22 137 birebir aynı; K4 1 807 / K5 2 765 ise `s8_taban_82595172` içindi, bugünkü tabanda (GK-MÖ1, KR-2, OP-1 … sonrası ürün) 1 847 / 2 826.
- K5 dönüşüm ifade türüne göre: `veri_simgesi_degeri` **5 374 → 932**; öbür türler aynı (± 5). `veri_simgesi_degeri` dönüşümünün yazıldığı ad (özgün birimde dönüşüm konumundaki belirteç): önce stderr 4 268 / stdout 183 / stdin 17 / optarg 6 / environ 2 (tablo adları toplam **4 476**), içe aktarılan olmayan (programın `_DAT_…` vb.) 898; sonra tablo adları **34** (stderr 20, stdout 7, optarg 4, program_invocation_short_name 3), içe aktarılmayan 898. Tablo adlarına yazılan dönüşümün **%99,2'si** kalktı.
- K4'te satırında içe aktarılan veri yazımı geçen hata: stderr 4 298 → 100, stdout 222 → 40, stdin 19 → 2, optarg 11 → 3, environ 5 → 2, program_invocation_name 2 → 0, program_invocation_short_name 2 → 3, optind 1 → 0; tablo dışı `__stack_chk_guard` 2 317 → 2 317 ve öbür tablo dışı 152 → 152 (değişmedi).
- mac/tmux hiç değişmedi: tablo adları orada yalnız yuva yazımıyla geçiyor (kural dışı).
- K4 kazancının küçüklüğü (+67, beklenti +80 … +300): `_stderr` geçen birimlerin çoğunda başka hata da var (K5'te o birimler zaten dönüşümle geçiyordu; K5 geçen sayısı değişmedi). Kazancın 61'i zstd'de.

## Kalem 6 — K1 / K2 örneklemi (V4, V5) ve bağlama

- Örneklem aracı `veri_tablosu_olc.py aday` (`654550fb`): havuz = taban kökünde önce ve sonra K5'te geçen, dönüşüm sayısı azalan dosyaların işlevleri ("dönüşümü kalkan"). Her işlev iki nesneyle: **önce** = main'in K5 gölgesi (dönüşümlü metin) + main'in K4 önsözü; **sonra** = bu paketin K4 önsözü + özgün metin (dönüşüm kalmadıysa) ya da bu paketin K5 gölgesi. Tohum 20261202.
- **Havuz 131 işlev (131 dosya: zstd 113, tree 8, cat 3, sort 3, sqlite3 3, htop 1; Debian tmux ve mac/tmux 0): gönderimin "≥ 150" örneklemi taban kökünde sağlanamadı; örneklem havuzun tamamı (131).** Dosya başına önce → sonra dönüşüm: çoğu 1–5 → 0, 13 dosyada 5 → 3.
- Derleme (12:58:22–12:59:33, 70,9 sn, `--is 1`, yük 13,4): 262 birim, her kolda 130 / 131 derlendi (1 birim iki kolda da derlenmedi).
- **K1 (`bayt_eş`):** önce `geçmedi` 130 / `hükümsüz` 1 → sonra `geçmedi` 130 / `hükümsüz` 1 (neden: "boyut farklı" 124, "bayt farklı" 6; iki kolda aynı). K1'de kazanç yok, kayıp yok.
- K2: `donusum_olc.py k2` (değiştirilmeden), Ghidra kuyruğunda `GKVT3 k2:orneklem` (12:59:35'te kuyruğa girdi; önde GKM1 / GKAS2 / GKAD1 / GKVA1 koşuları). Sonuç aşağıda.

## Kalem 7 — mutasyon (V8)

- Yeni `scripts/measurement/mutation_specs_gk_vt3.json`: **15 mutant, 15 öldü** (`ozet/mutasyon_gk_vt3.log`). İlk koşuda `gkvt3_tanimli_yazim_dislanmaz` yaşadı → yeni test (`test_yazim_programin_tanimli_simgesiyse_tablo_yok`) eklendi, ikinci koşuda öldü. Tasarlanan 16. mutant (bir yazımın birden çok kayda eşlenmesi) bugünkü tabloda ulaşılamaz (eşdeğer mutant): tanımdan çıkarıldı.
- Eski tanımlar (dokunduğum iki dosyaya bakanlar; `ozet/mutasyon_eski.log`): `gk_vt2` 19 / 19, `gk_c3` 17 / 17, `gk_c` 18 / 18 öldü; `gk_kt` 16 öldü + **1 HATA**: `gkkt_k3_tablosuz` (modül `scripts/arge/gerikurma/urun_onsoz_olc.py`, `find` metni `I.Arayici(bicim(g))` artık dosyada yok: GK-MÖ1 satırı `I.Arayici(bicim(g), c_adlari(g))` yaptı). Bu paketin dosyası değil (ORTAK_D1 §7 kuralı: başka paketin dosyasına bakan mutanta dokunulmaz): **bildirildi, düzeltilmedi.** Bayatlayan kendi dosyama bakan `find` metni 0.

## V6 / V7

- V6 (SDK sınaması): kalem 3'te; **tuttu.**
- V7 (belirlenimcilik): `urun_onsoz_olc.py belirlenimci` (cat, zstd, mac/tmux; K1–K4 önsöz kümesi özeti iki bağımsız üretimde): üçünde de eşit (`ozet/belirlenimcilik_v7.json`). **Tuttu.**

### İmza işleme açık kökler (`GKAS2/s8_E`, `GKAS2/s8_EV2`; GK-AS2'nin ürünü, GK-MÖ1'den ÖNCE) — önce 12:47–12:58 (`--is 2`), sonra 12:57–13:06 (`--is 2`; `kos_sonra2.sh`)

| Kök | K4 önce → sonra (düşen) | K5 önce → sonra (düşen / yeni) | K5 dönüşüm önce → sonra | `veri_simgesi_degeri` önce → sonra | tablo adlarına yazılan |
|---|---|---|---|---|---|
| taban (`9f346e41`, bayrak kapalı) | 1 847 → **1 914** (3) | 2 826 → **2 826** (0 / 0) | 22 137 → **17 692** | 5 374 → 932 | 4 476 → 34 |
| E (`kanit`) | 2 661 → **2 782** (3) | 3 234 → **3 234** (0 / 0) | 13 264 → **8 774** | 5 486 → 1 001 | 4 507 → 22 |
| EV2 (`kanit_v1`) | 3 021 → **3 149** (3) | 3 795 → **3 796** (0 / 1) | 14 527 → **10 038** | 5 495 → 1 011 | 4 507 → 23 |

- EV2'nin "önce"si gönderimdeki sayılarla birebir (K4 3 021, K5 3 795).
- Üç kökte de K4'te düşen aynı 3 dosya (`return _program_invocation_short_name;` + Ghidra'nın `uint64_t` dönüş tipi); üçü de K5'te geçiyor.
- Kazancın çoğu zstd'de (taban +61, E +115, EV2 +121); mac/tmux değişmiyor (yuva yazımı).
- Tablo adlarına kalan dönüşümler (taban 34): 15 + 1 + 1 `uVar = _stderr;` (Ghidra'nın tamsayı yereline atama: işaretçi → tamsayı), 2 çağrı argümanı (tamsayı parametreli işleve `_stderr`), 1 `return _program_invocation_short_name;` (`GKVT3/kesif/kalan_donusum.py`). Hepsi Ghidra'nın yerel / parametre / dönüş tipinden: bildirim doğru, karşı taraf tamsayı.

### K2 (öykünme; kuyruk `GKVT3 k2:orneklem`, 12:59:35 kuyruğa girdi, 13:04:2x başladı, 8,6 sn; yük 13,9 / 13,2 / 11,3; motor bugünkü main `b8513c67`, GK-E4a dahil; hüküm imzası `6a915f4c…`; `ozet/k2_150.json`, `ozet/k2_kiyas_150.json`)

| | çift | `fark_var` | arayüz | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| önce (main'in K5 gölgesi + önsözü) | 131 | 0 | 0 | 0 | **131** (içe aktarılan ad eşlenemedi 129, hedef içeriği çıkarılamadı 1, aday nesnesi yok 1) |
| sonra (bu paketin önsözü) | 131 | 0 | 0 | 0 | **131** (aynı dağılım) |

- Çift çift: 131 / 131 `hükümsüz → hükümsüz`; **yeni `fark_var` 0** (V5 tuttu). `hükümsüz` payı %100 → %100 (V4: "azalmaz" beklentisi tuttu; kazanç yok).
- **K2 körlüğünün nedeni koddan doğrulandı:** örnek aday nesnesi (`debian/zstd` `FUN_001e1c80`, sonra kolu) `/usr/bin/nm -u`: `U _stderr`; özgün ikilinin `symbols.json`'ında `stderr` var, `_stderr` yok. Bu paket bildirimin TİPİNİ düzeltti, ADI değil: aday nesne hâlâ `_stderr` simgesine başvuruyor ve K2'nin yerleştiricisi bu adı özgünün içe aktarımıyla eşleyemiyor. Önce kolunda da aynı (dönüşüm de adı değiştirmez). Çare bu pakette değil: (a) ürün tarafında ad bağlama (ELF'te Ghidra'nın `_` örtüşme önekli içe aktarılan veri adı → C adı; GK-MÖ1'in Mach-O dalına benzer bir ELF dalı ya da önsözde `extern FILE *_stderr __asm__("stderr");`), ya da (b) K2 yerleştiricisinde `_X` → `X` eşlemesi (ELF, `X` içe aktarılan veri). `oykun.py` / `yerlestir.py`'ye dokunulmadı.
- Örneklem havuzu 131 (zstd 113): gönderimin "≥ 150"si sağlanamadı. Havuzun yapısı gereği (dönüşümü azalan dosyaların neredeyse hepsi `_stderr`'li) bu örneklemde K2'nin dönüşüm öncesi / sonrası davranış farkını gösterebileceği tek bir çift yok.

### Bağlama yoklaması (`baglama_yokla.py`, GK-H0 aracı değiştirilmeden; cat + tree + zstd; taban kökü; önce main kodu, sonra bu paketin kodu; 13:07–13:10, `--is-sayisi 1`, yük 15,2 → 12,3; `ozet/baglama_{once,sonra}/`)

| | K4 geçen → nesne | çözülmeyen ad / başvuru | i içe aktarım | iii veri adresli | ii eksik birim | **vi diğer (`_` + içe aktarılan veri)** | imza tutarsız ad |
|---|---|---|---|---|---|---|---|
| önce | 428 → 428 | 126 / 362 | 51 / 254 | 52 / 66 | 22 / 41 | **1 / 1** | 3 |
| sonra | 494 → 493 | 164 / 723 | 71 / 461 | 61 / 145 | 26 / 47 | **6 / 70** | 5 |

- Çözülmeyen başvurunun artması derlenen birim sayısının artmasından (zstd +61 dosya). Bu paketin sınıfı `vi diğer`: `_stderr` ve ailesi artık daha çok birimde derleniyor ve bağlamada çözülmüyor (1 → 6 ad, 1 → 70 başvuru). K2'deki körlükle aynı kök: ad `_stderr`, kitaplıktaki simge `stderr`.
- zstd'de 1 dosya K4'te (konak, `-fsyntax-only`) geçip hedef üçlüsüyle `-c`'de düşüyor: "call to undeclared function '_'" (hedefle sözdizimi de geçmiyor). K4 ile hedefli derleme arasındaki bilinen fark; bu paketin kuralından değil, dosya bu pakette yeni geçtiği için görünür oldu. İncelenmedi.
- İmza tutarlılığında yeni `donus` sınıfı (birim × bildirim 55, ad 2): yeni derlenen birimlerin işlev bildirimlerinden; veri bildirimi değil ("birimler arası farklı satırla bildirilen veri adı: 0" iki kolda da). İncelenmedi.

## Ön kaydın hükmü

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| V1 | K4 artar (taban +80 … +300), düşen 0 | taban 1 847 → 1 914 (+67), E 2 661 → 2 782 (+121), EV2 3 021 → 3 149 (+128); **düşen 3** (her kökte aynı 3 dosya) | **tutmadı** (artış tabanda eşiğin altında; düşen 3) |
| V2 | K5 düşmez (0 … +30), düşen 0 | taban 2 826 → 2 826, E 3 234 → 3 234, EV2 3 795 → 3 796; düşen 0 | **tuttu** |
| V3 | dönüşüm azalır; tablo adlarına yazılan ≥ %80 kalkar; toplam −2 000 … −5 000 | taban 22 137 → 17 692 (−4 445), E 13 264 → 8 774 (−4 490), EV2 14 527 → 10 038 (−4 489); tablo adlarına yazılan %99,2 / %99,5 / %99,5 kalktı | **tuttu** |
| V4 | `hükümsüz` payı azalmaz (± 5 puan) | %100 → %100 (131 / 131, örneklem 131 < 150) | **tuttu** (kazanç yok; neden: ad bağlama) |
| V5 | yeni `fark_var` 0 | 0 | **tuttu** |
| V6 | `sdk` sınaması hepsi geçer | 8 / 8 | **tuttu** |
| V7 | belirlenimcilik | eşit (3 çıktı) | **tuttu** |
| V8 | yeni mutant ≥ 10 hepsi ölür; eski tanımlar ölür | 15 / 15; eski 70 öldü + 1 HATA (`gkkt_k3_tablosuz`, GK-MÖ1'in bayatlattığı başka paketin satırı) | **tuttu** (eski tanımdaki hata bu paketten değil) |

## Kalem 8 — tam takım

- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rs`, worktree kökünden, HEAD `2a31e760` (ürün ve test kodu son durumla aynı; sonraki commit'ler yalnız belge ve ölçüm betiği): **12 865 geçti / 69 atlandı / 0 kaldı** (152 seçilmedi), 806,8 sn, yük altında (`uptime` 12:59 11,56 / 12,32 / 10,19 → 13:13 10,41 / 13,06 / 12,29; başka ajanların Ghidra ve derleme koşuları da sürüyordu). Bu paketin eklediği test 23 (`tests/test_gk_vt3_veri_tablosu.py`); öbür test dosyalarında değişiklik yok. Tabanın (`b8513c67`) kendi tam takımını koşmadım: beklenen sayı burada doğrulanmadı (12 865 − 23 = 12 842 tabanın sayısı olmalı; doğrulanmadı). Ağa çıkan `test_source_matcher_core.py::TestIntegration::test_resolve_and_fingerprint_highlight_js` kırmızı değil. Günlük `GKVT3/ozet/tam_takim.log`.
- Çalışma verisi bağları (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules`) geçici symlink olarak kuruldu, koşudan sonra kaldırıldı, commit'lenmedi.

## Kuralın son metni

İçe aktarılan kitaplık verisinin (`symbols.json`'da `U`, aynı ad `U` dışı türde yok, Ghidra işlev adı değil) koddaki yazımı — ELF: simge ya da `_` + simge; Mach-O: ham simge ya da baştaki `_`'si atılmış C adı; yazım programın tanımlı simgesi değil ve önsözün `ust_veri` dalında görülüyor — simgenin C adı `imza_tablosu.VERI_TABLOSU`'nda ise ve tablodaki tipin andığı adlar kipin tip kümesindeyse önsöz satırı `extern <tip> <yazım>;` (kaynak etiketi `veri_tablosu`; döküm verildiyse biçim kaydı kural `tablo`). Bir yazım birden çok farklı kayda eşlenirse ya da tip adı kümede yoksa bugünkü kural (GK-VT2 karar tablosu / `extern undefined1 AD[];`). Yuva yazımı (`PTR_<simge>_<adres>`) ve programın kendi verisi kural dışı. Çağıranın aracı `veri` arayüzü taşımıyorsa (`imza_tablosu=None`) önsöz bayt eşit. Ad değişmez (bağlama GK-H'nin işi).

## Sonraki adım için not (K2 körlüğü ve bağlama)

- Tip artık doğru (`_stderr` için 4 476 dönüşümün 4 442'si gereksizleşti) ama ad yanlış kaldı: K2'nin 131 / 131 `hükümsüz`ü ve bağlamanın `vi diğer` sınıfı (1 → 6 ad / 70 başvuru) aynı nedene, ELF'te Ghidra'nın `_` örtüşme önekiyle yazdığı içe aktarılan veri adına (`_stderr` ↔ kitaplıkta `stderr`) dayanıyor. İki yol: ürün tarafında ad onarımı (GK-MÖ1'in Mach-O dalına benzer bir ELF dalı: `_X` → `X`, `X` içe aktarılan veri, `_X` programda tanımlı değil) ya da önsözde `__asm__("stderr")` etiketi. İkisi de bu paketin kapsamı dışında; ölçüm aracı (`veri_tablosu_olc.py aday` + `donusum_olc.py k2`) aynı örneklemi yeniden koşmaya hazır.
- `__stack_chk_guard` satırlarındaki 2 317 K4 hatası veri tipinden değil: çoğu `__stack_chk_fail(&__stack_chk_guard,0,…)` çağrısında işlev imzasının (`void (void)`) argüman sayısıyla çatışması (GK-KT tablosu / Ghidra artığı).

## Koşu kökü ve temizlik

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT3/`: ara ürünler silindi (≈ 799 MB: `once_{taban9f,E,EV2}`, `sonra_{taban9f,E,EV2}`, `once_kod`, `sonra_kod`, `aday`, `baglama_{once,sonra}`, `kucuk_sonra`, `kesif`); kalan yalnız `ozet/` (616 KB: sayım, kıyas, K1 / K2 özetleri, bağlama tabloları, mutasyon ve tam takım günlükleri, koşu betikleri `kos_*.sh` ve günlükleri, küçük keşif betikleri `ozet/kesif/`). `*_ayrinti.json` dosyaları üçüncü taraf adları taşır: yalnız koşu kökünde, commit'lenmedi.
- Arka planda süreç yok (`pgrep` ile denetlendi). Disk: kullanılan 689,0 GB (13:13).

## Commit'ler

`d88acf1f` sayım aracı + ilerleme · `c2f06e7d` ön kayıt · `188d04f3` tablo + SDK sınaması · `be4d09ed` önsöz kuralı · `4d2a6937` kaynak etiketi düzeltmesi · `528cc43a` mutasyon tanımı + test · `61bdb59f` / `654550fb` / `8919437b` / `5ef8f652` ölçüm aracı · `2a31e760` / `bd303a88` / `3f050326` / `5008f56d` ve bu commit: ilerleme.

## PAKET BİTTİ
