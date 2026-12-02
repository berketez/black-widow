# GK-DÖ1 — tamsayı ↔ işaretçi dönüşümü: sınıflama, kural, küçük uygulama, davranış denetimi (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki, 08:5x güncellemesi). Model: Mythos.
- Dal: `worktree-agent-a8c8c86d6e70b0104`; `git merge --ff-only ff29706c` → `ff29706c` (08:55). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKDO1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (S8; `BITTI` var).
- Başlangıç 08:55; `uptime` 08:55 yük 17,6 / 16,5 / 14,3 (14 çekirdek; altı paket birlikte). Sert son 11:45.
- K2 motoru: taban hâli (**GK-E3 öncesi motor**; `oykun.py` bu dalda değişmedi; sha256 `aa52dba8…`).
- **A-46:** hiçbir ikili ya da nesne işlemcide çalıştırılmadı. Derleme `clang -fsyntax-only` / `clang -c` (korumalı düzen: ağ kapalı, yazma yalnız koşu köküme); özgün ikililer yalnız okundu (`Nesne`, `objdump -d`); işlevler yalnız Ghidra'nın P-code yorumlayıcısında yürüdü. K2 damga yazmadı (A-47).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sınıflama aracı ve tablosu (S8, K4) | bitti (ön kayıt §0) |
| 2 | Ön kayıt | bitti, `2dd79841` (09:18; ölçümden önce) |
| 3 | `donusum.py` + testleri | bitti, `e91752cb` + `12e35914` (115 test) |
| 4 | K5 kolu | bitti, `dee099fd` |
| 5 | cat, tree, S8 (D1, D2, D7) | bitti (aşağıda) |
| 6 | Ölçüm 2 (D3–D5) ve elle inceleme | bitti (aşağıda; + arayüz kanalı eki, `906dbc93`) |
| 7 | Hüküm 7 (D6) | bitti; "≥ 20" doğrudan sağlanamadı (aşağıda) |
| 8 | Mutasyon | bitti, `8be760db` (23 / 23; eski 16 / 16, 17 / 17, 19 / 19) |
| 9 | Tam takım | bitti: 12 277 geçti / 55 atlandı / 0 kaldı (aşağıda) |
| 10 | Öneri | bitti (aşağıda) |

## İlk satır

**S8'de geçen dosya K4 → K5: 1 807 → 2 765 (+958; düşen 0; geri alınan 0).** Yeni geçen dosyalardaki işlevlerde (200'lük tohumlu örneklem) K1 `geçti` 21; K2 `fark_var` 13 / arayüz 32 / `fark_yok` 78 / `hükümsüz` 77. Dönüşümsüz taban örnekleminde (200) K1 `geçti` 61; K2 18 / 40 / 122 / 20. **Dönüşümün suçlu olduğu `fark_var`: 0 / 13** (hepsi elle incelendi); arayüz kanalında (çağrıdaki argüman yazmacı) dönüşüm yazılmış 479 argümanın yazmacında fark: **0**. K2 dönüşümlü işlevlerin %38,5'inde hüküm veremedi (en çok `_stderr` ailesi ve dizgi sabitleri): kabul bu kapsamla sınırlı.

## Kalem 1 — sınıflama (09:04–09:15)

- K4 bu dalda yeniden ölçüldü (`GKDO1/olcum/K4`; `--is 2`; 09:04–09:06): S8 geçen **1 807** (GK-VT2 ile aynı).
- `donusum_olc.py sinifla`: 22 283 `-Wint-conversion` geçişi, 3 559 dosya; bütün hataları dönüşüm olan dosya 960; kuralın kabul ettiği 958. Tablo ve yöntem ön kayıt §0'da; tam tablo `GKDO1/ozet/sinifla_s8.md`.
- Bulgu: reddedilen sınıflar küçük (R1 63 geçiş / 46 dosya, R2 45 / 27) ve bu dosyaların yalnız 2'si zorla dönüşümle derlenebilir: hüküm 7'nin "≥ 20" örneklemi S8'de doğrudan sağlanamıyor (ön kayıt §2: Z1 hepsi + Z2 eki).
- Not (hook): `check-consistency.sh` `OLLAMA` sabitini `dizin_olc.py`'deki aynı adlı yolla karşılaştırıp her düzenlemede uyarıyor (GK-VT2'nin notuyla aynı; ikisi farklı kavram, dokunulmadı). Aynı nedenle bu paketin sabitleri tekil adlarla yazıldı (`DONUSUM_KURAL_SURUMU`, `DO1_…`).

## Kalem 3–4 — modül, K5 kolu, ölçüm betiği

- `karadul/reconstruction/gerikurma/donusum.py` (saf; ürünün hiçbir yerinden çağrılmıyor: test `test_donusum_modulu_saf`): `veri_modeli` (program bilgisinden), `tanilari_coz` (aralıklı ham tanı → `Tani`), `gecisleri_cikar` (eksenler + karar), `karar_ver` (kural, ön kayıt §1), `donustur` (tek tur; `(HEDEF)(ifade)`; iç içe aralıklar), `turlu_donustur` (en çok 2 tur; yakınsama; geri alma; etiket), `DonusumKaydi`. Derleme çağıranın `derle(metin)` işleviyle.
- `urun_onsoz_olc.py`: kol `K5` (`DONUSUMLU_KOLLAR`; önsözü K4'ünkü: `DONUSUM_TABAN_KOLU`), `veri_modeli_oku`, `aralikli_derle`, gölge proje (`--cikti` altında; `include` özgün dizine bağ), dosya başına `donusum` kaydı, kol düzeyinde `donusum` sayımları. `ONSOZLU_KOLLAR` / `TABLOLU_KOLLAR` / `VERILI_KOLLAR` DEĞİŞMEDİ (GK-VT2'nin testi `VERILI_KOLLAR == ("K4",)` diyor; K5 önsözü `okol` ile K4'ten alıyor).
- `donusum_olc.py`: `sinifla`, `sinifla-ozet`, `kiyas`, `aday` (örneklem + korumalı derleme + K1), `zorla` (hüküm 7), `k2` (öykünme; kuyruktan).
- `tests/test_gk_do1_donusum.py`: 115 test (kuralın her dalı ve sırası, 44 ifade türü örneği, veri modeli, tanı çözümü, iç içe aralık, bayt sütunu, tur sınırı, iki geri alma nedeni, zorla, belirlenimcilik, modülün saflığı, clang ile uçtan uca 2, K5 kolu 4, sınıflama özeti, orantılı adet, K4 → K5 kıyası).

## Kalem 5 — Ölçüm 1: derlenebilirlik (K4 → K5)

**A-42 küçük sınama (09:23):** cat 46 → **57**, tree 26 → **68** (üst sınırlar 57 ve 68); düşen 0; geri alınan 0 → TUTTU, S8'e geçildi.

**S8 (09:23–09:27; `--is 2`; yük altında: `uptime` 12,5 / 12,6 / 13,1 → 14,1 / 14,2 / 13,7).** Kıyas `ozet/do1_kiyas_s8.{md,json}`.

| Çıktı | `.c` | geçen K4 → **K5** | yeni geçen | düşen | etiketli dosya (geçen) | dönüşüm | hata K4 → K5 |
|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 46 → **57** | 11 | 0 | 29 (11) | 138 | 463 → 325 |
| debian/sort | 247 | 98 → **119** | 21 | 0 | 79 (21) | 418 | 1 890 → 1 472 |
| debian/tree | 120 | 26 → **68** | 42 | 0 | 82 (42) | 565 | 965 → 400 |
| debian/htop | 613 | 150 → **213** | 63 | 0 | 271 (63) | 1 248 | 3 617 → 2 369 |
| debian/sqlite3 | 434 | 91 → **105** | 14 | 0 | 129 (14) | 591 | 4 063 → 3 472 |
| debian/zstd | 1 089 | 350 → **501** | 151 | 0 | 578 (151) | 6 698 | 13 803 → 7 105 |
| debian/tmux | 1 925 | 437 → **621** | 184 | 0 | 913 (184) | 4 953 | 11 207 → 6 254 |
| mac/tmux | 2 590 | 609 → **1 081** | 472 | 0 | 1 464 (472) | 7 526 | 12 233 → 4 707 |
| **S8** | 7 127 | **1 807 → 2 765** | **958** | **0** | 3 545 (958) | 22 137 | 48 241 → 26 104 |

- İkinci tura giren birim 0; geri alınan birim 0 (yakınsamadı 0, yeni hata 0). Dönüşüm yazılmadan yeni geçen dosya 0.
- Yazılan 22 137 dönüşümün dalı: K1 (yazmaç değeri) 17 928; K2 (simgesel adres) 4 137; K3 (sabit 0) 72.
- Yazılmayan 146 geçiş: R1 (dizi biçimli veri simgesinin adı) 63; R2 (0 dışı sabit) 45; A1 (genişliği farklı; ayrı karar) 38. Kalan hataları yalnız bunlar olan dosya 2.
- "Açık dönüşümle (N)" etiketi taşıyan dosya 3 545; bunların geçeni 958, kalanı başka hata yüzünden derlenmiyor (hataları azaldı: 48 241 → 26 104).
- Dosya başına dönüşüm (yeni geçen 958 dosya): 1 → 455; 2 → 212; 3–5 → 178; 6–10 → 74; > 10 → 39. Etiketli bütün dosyalarda: 1 155 / 602 / 803 / 514 / 471.
- B1'in tanımı değişmedi (bayrak aynı); K5 ayrı koldur. Girdi köküne yazılmadı.

**D7 belirlenimcilik (09:28–09:30):** cat + tree + zstd ikinci bağımsız koşu (`olcum_ikinci`; K4 taban kaydı OLMADAN, yani her dosya denenerek): dönüşümlü metinler 29 / 29, 82 / 82, 578 / 578 bayt eşit; dönüşüm kayıtları ve hata sayıları 109 / 109, 120 / 120, 1 089 / 1 089 eşit (`ozet/d7_belirlenimcilik.json`). Taban kaydını kullanan ve kullanmayan yol aynı sonucu verdi.

## Kalem 6 — Ölçüm 2: davranış (asıl kabul)

**Örneklem** (`ozet/aday_200.json`; tohum 20261202): yeni geçen 958 dosyanın 958 işlevinden 200 (cat 2, sort 4, tree 9, htop 13, sqlite3 3, zstd 32, Debian tmux 38, mac/tmux 99); taban: K4'te geçen 1 807 dosyanın işlevlerinden aynı adetlerle 200. **Derleme** (09:28–09:30; 142,5 sn; yük 11,1 → 8,8): 400 birim × (beş K1 düzeyi + K2 profili) = 2 400 nesne, hepsi derlendi; ürün kipinin önsözüyle (`-include types.h -include <K4 önsözü>`), dönüşümlü birimler gölgeden.

**K1 (`bayt_eş`; herhangi bir düzeyde):**

| | `geçti` | `geçmedi` | `hükümsüz` |
|---|---|---|---|
| dönüşümlü (200) | **21** (%10,5; mac 19 / 99, Debian 2 / 101) | 176 (boyut farklı 146, bayt farklı 30) | 3 (özgün baytlar okunamadı) |
| taban (200) | **61** (%30,5; mac 46 / 99, Debian 15 / 101) | 139 (boyut farklı 96, bayt farklı 43) | 0 |

**K2 (öykünme; 09:33–09:35; kuyruk `GKDO1 k2:olcum2`, 120 sn; yük 7,6 → 8,2; hüküm imzası `fe191e5e…`; `ozet/k2_olcum2.json`):**

| | çift | `fark_var` | arayüz | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| **dönüşümlü** | 200 | **13** (%6,5; Wilson %3,8–%10,8) | 32 | 78 | **77** |
| mac/tmux | 99 | 9 | 7 | 51 | 32 |
| Debian (7 ikili) | 101 | 4 | 25 | 27 | 45 |
| **taban (dönüşümsüz)** | 200 | **18** (%9,0; Wilson %5,8–%13,8) | 40 | 122 | 20 |
| mac/tmux | 99 | 4 | 11 | 77 | 7 |
| Debian (7 ikili) | 101 | 14 | 29 | 45 | 13 |

- Hüküm verilenlerde `fark_var`: dönüşümlü 13 / 123 (%10,6), taban 18 / 180 (%10,0).
- K1 ↔ K2 tutarlılığı: K1 `geçti` 82 işlevin K2 hükmü `fark_yok` 79, `hükümsüz` 3, `fark_var` 0.
- **K2'nin kör noktası (dönüşümlü kümede `hükümsüz` %38,5; tabanda %10):** "içe aktarılan ad eşlenemedi" 32 (çoğu `_stderr` gibi önekli veri adı: aday nesnenin simgesi özgünün dinamik simgesiyle ham eşleşmiyor), "değişmez veri kopyası gözlenebilire ulaştı" 27 (dizgi sabiti çağrılana geçiyor), bütçe (adım) 8, SIMD 7, özgün baytlar okunamadı 3. Sonuç: **K2, "veri simgesinin değeri" dönüşümlerini (22 283 geçişin 5 374'ü) büyük ölçüde yargılayamıyor** (bu türü taşıyan 40 işlev: `hükümsüz` 29, `fark_yok` 5, arayüz 6, `fark_var` 0; K1 `geçti` 0); dizgi sabitli 63 işlevin 30'u `hükümsüz`.
- Dal bazında (işlev birden çok dal taşıyabilir): K1 dalı taşıyan 165 işlev → `fark_var` 7; K2 dalı taşıyan 67 → `fark_var` 10; K3 2 → `hükümsüz` 2. Tür bazında: yerel / parametre 108 işlev (`fark_var` 6, K1 `geçti` 15); dizgi sabiti 63 (10; 3); bellek okuması 24 (2; 2); çağrı sonucu 20 (0; 1); aritmetik 14 (0; 3); adres alma 5 (1; 0); işlev adı 2 (0; 0).

**Elle inceleme (13 `fark_var`'ın hepsi; dönüşümlü kaynak + karşı örnek + özgünün `objdump` dökümü; ayrıntı `ozet/elle_inceleme.md`, depoya girmez):**

| Neden | Çift | Çıktı / adres |
|---|---|---|
| Değişken argümanlı çağrıda eksik argüman: özgün, çağrıdan önce argüman için bellek okuyup yığına yazıyor; decompile çağrıyı yalnız biçim dizgisiyle yazmış | **8** | mac/tmux `1000791c8`, `10007b740`, `10009d348`, `100082e48`, `10002d594`, `10000b350`, `10009da68`, `10002323c` |
| Çağrılanın dönüş tipi `bool` (önsöz, tanımdan): aday yalnız bit 0'ı sınıyor (`tbz w0,#0`), özgün `w0`'ın tamamını (`cbnz w0`); K2'nin yapay dönüş değeri 0 / 1 aralığında değil | 2 | debian/tmux `1950e0`, `19390c` |
| Dönmez çağrı: özgün `bl` ile bitiyor, aday kuyruk çağrısı (GK-E2'nin sınıfı) | 1 | mac/tmux `1000a1d94` |
| Özgün, çağrıdan sonra çağıran-kaydeden yazmacı (x4) kullanıyor (GCC ipa-ra); K2'nin çağrı modeli korumuyor | 1 | debian/tmux `163580` |
| Decompile'ın ifade sırası: 8 baytlık yazma komşu alanı ezdikten SONRA o alan okunuyor; özgün önce okuyor | 1 | debian/htop `131420` |
| **Dönüşüm suçlu** | **0** | — |

- 8 "eksik değişken argüman" çiftinin 6'sında ayrılan çağrı, dönüşümün yazıldığı çağrıdır (biçim dizgisi tamsayı tipli parametreye geçiyor). Dönüşen değer doğrudur (özgün de x0'a aynı dizginin adresini koyuyor); eksik olan çağrının öbür argümanlarıdır. **"Dizgi sabiti → tamsayı parametre, programın işlevi" sınıfı (2 549 geçiş) imzası bozuk — değişken argümanlı — çağrılanın işaretidir:** dönüşüm bu dosyaları derletir, davranış yine eksik kalır; K2 bunu yakalıyor.

**Ek — kesin kanallar argüman DEĞERİNİ görmez (10:03–10:10; ön kayıtta yoktu, inceleme sırasında fark edildi).** K2'nin kesin kanalları olay türü / hedefi (a), bellek yazmaları (c) ve korunan yazmaçlardır (e); çağrıdaki argüman yazmacı farkı **kanal b**'dir ve `fark_var_arayuz` sayılır. Yanlış değer geçiren bir dönüşüm (ör. değer yerine adres) dala ya da belleğe yansımadıkça `fark_var` DEĞİL arayüz farkı olarak görünür: yalnız 13 `fark_var`'a bakmak dönüşümü aklamaya yetmez. Bu yüzden:

- K2 aynı örneklemde bütün arayüz kayıtları saklanarak yeniden koşuldu (kuyruk `GKDO1 k2:olcum2_tekrar`, 146 sn; hüküm imzası yine `fe191e5e…`: K2 iki koşuda birebir) ve `donusum_olc.py arayuz` ile eşlendi (`ozet/arayuz_donusen_arguman.json`): dönüşümlü 200 işlevin 183'ünde toplam **479 dönüşüm yazılmış çağrı argümanı** var; kanal b kaydı olan işlev 22; **farklı yazmacın, dönüşüm yazılan argümanın yazmacı olduğu kayıt 0** (eşleme: çağrılan adı ↔ olayın hedefi, i. argüman ↔ `x<i>`; örnekle doğrulandı: `__fprintf_chk`'de fark x3 / x4'te, dönüşen `_stderr` x0'da ve eşit).
- Kanal d (dönüş yazmacı) hükümlü 13 çiftin atama dönüşümü taşıyan 7'sine bakıldı: 4'ünde fark yalnız x1'de (dönüş değeri değil), 3'ünde işlev `void` ve fark x0'da (dönüş tipi arayüzü); dönüşümle ilgisi yok. Örneklemde dönüş yerinde dönüşüm yok (604 dönüşüm: argüman 479, atama 125).
- Sınırı: karşılaştırma yalnız öykünmede ULAŞILAN çağrılarda yapılır ve `hükümsüz` 77 işlevde hiç yapılmaz; kayan noktalı argümanı olan çağrıda `x<i>` eşlemesi kayar. Öbür arayüz farkları (kanal b'nin 22 işlevi: çağrılanın kullanmadığı / değişken argüman yazmaçları) ve `hükümsüz`ler tek tek incelenmedi.

## Kalem 7 — hüküm 7: reddedilen sınıfların sağlaması (`ozet/zorla.json`, `ozet/k2_zorla.json`; kuyruk `GKDO1 k2:zorla`, 20 sn)

- **Z1 (doğrudan zorla):** R1 / R2 / A1 geçişi taşıyan 95 aday dosyanın (çıktı başına: htop 47, zstd 29, mac/tmux 7, Debian tmux 6, sqlite3 5, sort 1) yalnız **2'si** zorla dönüşümle derlendi (öbürlerinde dönüşüm dışı hata var). 2 işlev: R1 zorlanan (htop) → `hükümsüz` (içe aktarılan ad eşlenemedi); R2 + A1 zorlanan (mac/tmux) → `fark_yok`. **Gönderimin "≥ 20" örneklemi sağlanamadı; bu iki işlevden hüküm çıkmaz.** R2'nin gerekçesi ölçülmedi (K2 özgün yükleme adresinde öykünür: konuma bağımlı sabiti göremez).
- **Z2 (R1'in ana sınıfı: değer isteyen yerde dizi bildirimli ad):** K5'te yeni geçen ve "veri simgesinin değeri" dönüşümü taşıyan 192 dosyanın 153'ü K3'ün önsözüyle (veri adı `extern undefined1 AD[];`: adres geçer) de derlendi; 40 işlev (tohumlu) iki nesneyle ölçüldü:

| Nesne | çift | `fark_var` | arayüz | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| adres geçiren (K3 önsözü) | 40 | **4** | 6 | 1 | 29 |
| değeri dönüştüren (K5) | 40 | **0** | 7 | 4 | 29 |

  Hüküm verilen 11 çiftin 6'sında adres geçiren nesnenin hükmü daha kötü (`fark_var` → arayüz 3, `fark_var` → `fark_yok` 1, arayüz → `fark_yok` 2), 5'inde aynı, hiçbirinde daha iyi değil. **"Değer yerine adres" gerçekten daha çok fark veriyor** (4 / 11 ↔ 0 / 11); örneklem küçük (29 / 40 `hükümsüz`: aynı `_stderr` körlüğü).
  **Z2'nin ne olduğu:** 40 işlevin 39'unda zorla yazılmış dönüşüm YOK — dizi bildirimli ad işaretçi parametresine yalnız uyarıyla (uyumsuz işaretçi tipleri) geçiyor, adres örtük geçiyor; 1'inde R1 zorla yazıldı (o çift `hükümsüz`). Yani Z2, R1'in var oluş nedenini (dizi bildirimi + değer isteyen kullanım = yanlış davranış) ölçer; "R1'in bugün reddettiği 63 geçiş zorla yazılırsa ne olur" sorusunu DEĞİL. O soru S8'de ölçülemedi (Z1: 1 işlev, `hükümsüz`).

## Kalem 8 — mutasyon (09:51–09:55)

- `scripts/measurement/mutation_specs_gk_do1.json`: **23 / 23 öldü** (`donusum.py` 19: R1, R2, R3, A1, K2'nin yönü, K1'in veri değeri üyesi, K3, R5, R6, derleyicinin gördüğü dizi, aritmetikteki dizi adı, tur sınırı, iki geri alma nedeni, etiket, reddedilenin yazılması, veri modeli, işlev tipi, başlık tanısı; `urun_onsoz_olc.py` 4: K5'in dönüşümlü metni ölçmesi, taban kaydı denetimi, veri modelinin koda sabit yazılması, K5'in önsöz kolu).
- `urun_onsoz_olc.py`'ye bakan eski tanımlar yeniden: `gk_c2` **16 / 16**, `gk_kt` **17 / 17**, `gk_vt2` **19 / 19**; bayatlayan `find` 0 (bu iki dosyada düzeltme gerekmedi). Her koşudan sonra `git status` temiz. Günlükler `GKDO1/ozet/mutasyon_*.log`.

## Ön kaydın hükmü (`2dd79841`; eşikler değişmedi)

| | Beklenti | Sonuç | Hüküm |
|---|---|---|---|
| S0 | düşen 0; cat 55–57, tree 64–68 | 0; 57; 68 | **tuttu** |
| D1 | K5 2 700–2 765 | **2 765** | **tuttu** (üst sınırın tamamı) |
| D1 (ana oturumun TAHMİNİ) | 2 300–2 700 | 2 765 | **tutmadı** (65 dosya üstünde) |
| D2 | K4'te geçip K5'te düşen 0 | **0** | **tuttu** |
| D2b TAHMİN | geri alınan ≤ 20; ikinci tur ≤ 100 | 0; 0 | tuttu |
| D3 TAHMİN | K1 `geçti`: dönüşümlü %0–%8; taban %3–%20 | %10,5 (21 / 200); %30,5 (61 / 200) | ikisi de **tutmadı** (üstünde) |
| D4 | K2 `fark_var`: dönüşümlü ≤ taban + 10 puan | %6,5 ≤ %9,0 + 10 | **tuttu** |
| D4 TAHMİN | taban %10–%25; dönüşümlü %12–%30 | %9,0; %6,5 | ikisi de **tutmadı** (altında) |
| D5 | dönüşümün suçlu olduğu `fark_var` 0 | **0 / 13** (hepsi incelendi); ek: kanal b'de dönüşen argümanın yazmacında fark 0 / 479 | **tuttu** (ön kayıt yalnız kesin kanalı sayıyordu; arayüz kanalı sonradan eklendi) |
| D6 Z1 | tutmaz / hükümsüz (2 dosya) | 2 işlev: `fark_yok` 1, `hükümsüz` 1 | beklendiği gibi **hüküm yok**; "≥ 20" sağlanamadı |
| D6 Z2 TAHMİN | adres geçiren nesnede fark payı daha yüksek | `fark_var` 4 ↔ 0 (hüküm verilen 11 çift); herhangi fark 10 / 11 ↔ 7 / 11 | **tuttu** (örneklem küçük; R1'in ana sınıfını ölçer, bugün reddedilen 63 geçişi değil) |
| D7 | iki koşu bayt eşit | 3 / 3 çıktı (689 metin, 1 318 kayıt) | **tuttu** |
| D8 | mutant ≥ 12 hepsi ölür; eski tanımlar ölür | 23 / 23; 16 / 16, 17 / 17, 19 / 19 | **tuttu** |

## Dürüst okuma

1. **Derleme tarafı tam:** kural, bütün hataları dönüşüm olan 960 dosyanın 958'ini açtı; iki tur gerekmedi, geri alma olmadı. Kuralın reddettiği sınıflar S8'de zaten çok küçük (146 geçiş): bu veri kümesinde "dar kural" ile "hepsini dönüştür" arasındaki fark 2 dosya. Kuralın darlığı S8'de sınanmadı sayılır; R1 / R2'nin değeri GK-VT2 öncesi biçimde (Z2) ve başka ikililerde ortaya çıkar.
2. **Davranış tarafı:** dönüşümlü işlevlerde K2'nin kesin fark payı tabanınkinden yüksek değil (%6,5 ↔ %9,0; hüküm verilenlerde %10,6 ↔ %10,0) ve 13 farkın hiçbiri dönüşümden gelmiyor. K1'in 21 `geçti`'si en güçlü kanıt: o işlevlerde dönüşümlü kaynak özgünle bayt eşit koda derleniyor.
3. **Ama denetimin kapsamı eksik:** K2, dönüşümlü işlevlerin %38,5'inde hüküm veremedi ve hüküm veremediği yer rastgele değil: en büyük ikinci dönüşüm türü (`_stderr` ailesi: veri simgesinin değeri → `FILE *`) neredeyse hiç yargılanamadı; dizgi sabitlerinin yarısı da öyle. Bu sınıfların doğruluğu bu pakette yalnız dolaylı kanıtla (Z2: adres geçiren biçim daha kötü; hüküm verilen işlevlerde dönüşen argümanın yazmacı özgünle eşit; GK-VT2 V4: tekil bildirimin biçimi %96 doğru) duruyor.
4. **"Derlenen ama aynı davranmayan" dosya var ve dönüşüm onu görünür kılıyor:** yeni geçen 958 dosyanın bir kısmı (örneklemde 200'de 13 kesin, 32 arayüz farkı) özgünle aynı davranmıyor; nedenleri dönüşüm değil (eksik değişken argüman, `bool` dönüş, ifade sırası). K5'in +958'i B1 için kazançtır, B3 için değil: B3'ü K1 / K2 söyler.
5. **Zemin dar:** S8 (C; AArch64; LP64). Ollama / Go, x86-64, PE (LLP64) ölçülmedi; veri modeli kodu PE için yazıldı ama gerçek ikilide sınanmadı.

## "Ayrı karar iste" sınıfı (A1: genişliği farklı; 38 geçiş, 24 dosya; yalnız sayıldı)

- Geniş → dar 33: işaretçi → 32 bitlik tamsayı (15'i 16 baytlık yerel dizinin `int` döndürülmesi; 14'ü işaretçi tipli yerelin 32 bitlik parametreye geçmesi; 4 öbür). Dar → geniş 5: `int` (işaretli) çağrı sonucu / yerel → işaretçi.
- **Önerim: kabul edilmesin.** İki alt sınıfta da genişlik farkı, iki tipten birinin yanlış olduğunun işaretidir: işaretçi 32 bitlik parametreye geçiyorsa çağrılanın parametresi büyük olasılıkla işaretçidir (dönüşüm 64 bitlik adresi keser); `int` dönüşlü çağrının sonucu işaretçiye atanıyorsa çağrılan büyük olasılıkla işaretçi döndürür (dönüşüm `w0`'ı işaretle genişletir, üst 32 bit kaybolur). Doğru onarım dönüşüm değil imzadır (GK-AS). Dizi döndüren 15 geçiş decompile artığıdır (yapının yazmaçla dönüşü). Ölçülmedi: bu sınıf tek başına hiçbir dosyayı açmıyor.

## Öneri (hüküm 10; karar ana oturumun)

1. **Ürüne giriş biçimi: derleme birimi katmanı (GK-M), decompile sonrası kör metin geçişi değil.** Dönüşümün yeri ve hedef tipi derleyicinin tip denetiminden geliyor (22 283 geçişin hepsinde tek kaynak aralığı vardı; R5 / R6 hiç çıkmadı); uyuşmazlığı üreten şey gövdenin yerel tipleri ile önsözün bildirimleri arasındaki ayrılık, yani birim + önsöz birlikte belli olunca ortaya çıkıyor. Geçiş: birim + önsöz → derleyici tanısı → `donusum.turlu_donustur` → dönüşümlü birim + kayıt + etiket. Bayrak arkasında, öntanım kapalı; makinede derleyici yoksa geçiş atlanır ve sayılır. K5 raporda ayrı sütun kalır (B1 değişmez); etiket ve kayıt birimle birlikte taşınır, K1 / K2 damgasının yerine geçmez.
2. **GK-AS açıldığında bu sınıfın ne kadarı kendiliğinden kalkar (TAHMİN):** GK-AS1'in ölçümü dosya düzeyinde: `-Wint-conversion` taşıyan dosya 3 767 → 2 390 (E; −%37) / 2 075 (H; −%45). Bu paketin sınıflamasıyla: geçişlerin %61'i (13 632) programın kendi işlevine argüman — imza işleme + yeniden decompile bunların TAHMİN %40–%70'ini kaldırır (Ghidra dönüşümü kendi yazar); içe aktarılanlara giden 4 772 geçişin 4 477'si veri simgesinin değeri (`_stderr` ailesi): imza işlemeyle DEĞİL, veri imza tablosuyla (GK-VT2 notu 1) kalkar; atamalardaki 3 852 geçiş ölçülmedi. Toplam TAHMİN: GK-AS (E) + veri imza tablosu açıkken geçişlerin %45–%70'i dönüşümsüz kalkar; kalanı için bu kural gerekir. Ters yön: GK-AS1'in tip kilidinin düşürdüğü 24 dosya (tamsayı → işaretçi argüman) K1 dalının tam içinde; K5 onları geri getirmeli (TAHMİN; ölçülmedi).
3. **Sıradaki dilim (önem sırasıyla):**
   - **Değişken argümanlı çağrılanların imzası** (Mach-O arm64'te değişken argümanlar yığında; Ghidra düşürüyor). K2'nin dönüşümlü örneklemde bulduğu 13 farkın 8'i. "Dizgi sabiti → tamsayı parametre" geçişi (2 549) bunun ucuz işareti: çağrılan başına sayılıp imza kurtarmaya (GK-AS / G-3) aday listesi olarak verilebilir.
   - **Veri imza tablosu** (`stderr`, `stdout`, `optarg` …): 4 477 geçiş dönüşümsüz kalkar ve tip doğru olur (`FILE *`).
   - **K2'nin bu sınıftaki körlükleri (GK-E3'e not):** önekli veri adının (`_stderr`) dinamik simgeye eşlenmesi (32 / 200 `hükümsüz`), çağrılana geçen dizgi sabitinin kopyası (27 / 200), `bool` dönüşlü çağrılanın yapay dönüş değeri (2 yanlış alarm; tabanda da olmalı, sayılmadı), çağıran-kaydeden yazmacın çağrıdan sonra kullanımı (1).
   - **Dönüşüm kaydına argüman sırası ve K2'de dönüşüm odaklı kanal:** kesin kanallar argüman değerini görmüyor; "dönüşen argümanın yazmacı özgünle eşit mi" sorusu bu pakette betikle (`arayuz`) soruldu. Ürüne bağlanırken `DonusumKaydi`'na argüman sırası eklenmeli ve K2 bu yazmaçları arayüz gürültüsünden ayrı raporlamalı (G-3'e girdi).
   - **R1'in "dökümde dizi tipli + birebir eşleşme" alt sınıfı** (63 geçiş) kabul adayıdır (dizinin adı zaten adrestir) ama bu pakette yargılanamadı; kazancı küçük (yalnız bu yüzden geçmeyen 1 dosya). Ayrı ön kayıtla.
   - Ollama / Go'da ve x86-64'te aynı sınıflama (ölçülmedi).

## Tam takım

- Önce ORTAK_D1 §6'daki geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rs`, **son kod durumunda** (`906dbc93`; 10:15:39 – 10:27:24): **12 277 geçti / 55 atlandı / 0 kaldı** (152 seçilmedi), 703,2 sn, yük altında (`uptime` 10,3 / 11,6 / 11,5 → 8,6 / 9,5 / 10,5). Taban 12 161 (GK-VT2 main'de) + bu paketin 116 testi = 12 277: **beklenenle aynı.** Günlük `GKDO1/ozet/tam_takim.log`.
- Not: tam takım iki kez koştu. İlki `8be760db`'de (09:54 – 10:06; 12 276 / 55 / 0; 750,4 sn; günlük `tam_takim_ilk_8be760db.log`); ardından `arayuz` komutu ve bir test eklendiği için (`906dbc93`) son durumda yinelendi. Atlanan 55 tabandakiyle aynı sayıda.

## Koşu kökü ve disk

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKDO1/`: ölçüm sonunda 196,4 MB (`du -sk` 201 140 KB). Paket bitişinde `ozet/` dışı silindi (≈ 179,5 MB: `olcum/` K4 / K5 `dosyalar.jsonl` + önsözler + gölge proje, `olcum_ikinci/`, `aday/` 2 400 nesne, `aday_deneme/`, `zorla/`, kopyası `ozet/kesif/`'e alınan keşif betikleri). **Kalan `ozet/` 17 MB** (`du -sk` 17 360 KB): sınıflama (`sinifla_s8.{md,json}`, taslağı, çıktı başına `sinifla/*.jsonl`), kıyas (`do1_kiyas_s8.{md,json}`), çıktı başına K4 / K5 `ozet.json` (`olcum_ozetleri/`), dönüşüm kayıtları (`donusum_kayitlari/*.jsonl`: 22 137 kayıt; üçüncü taraf adı içerir, depoya girmez), Ölçüm 2 (`aday_200.json`, `k2_olcum2.json`, `k2_olcum2_tekrar.json`, `arayuz_donusen_arguman.json`), hüküm 7 (`zorla.json`, `k2_zorla.json`), `d7_belirlenimcilik.json`, `elle_inceleme.md`, mutasyon ve tam takım günlükleri, koşu günlükleri ve yük künyeleri, yeniden üretme betiği `kos.sh`.
- `GKD/` ve başka hiçbir köke yazılmadı (aday derlemesi `cift_kumesi.korumali` düzeniyle kendi kökümde). Ortak scratchpad'e yazılmadı. Boş alan 10:29'da 265 GiB (`df`).
- Arka planda süreç kalmadı (`pgrep -P`); bekleme döngüsü bırakılmadı.

## Commit'ler (dal `worktree-agent-a8c8c86d6e70b0104`, taban `ff29706c`)

- `2dd79841` Belge: GK-DÖ1 ön kayıt (sınıflama tablosu, kuralın tam metni, D1–D8; ölçümden önce) ve ilerleme dosyası
- `e91752cb` Özellik: gerikurma/donusum.py — tamsayı ↔ işaretçi açık dönüşümü (saf modül, ürüne bağlı değil)
- `dee099fd` Ölçüm: urun_onsoz_olc.py K5 kolu (K4 + açık dönüşüm)
- `41d9c3df` Ölçüm: donusum_olc.py — S8 K4 dönüşüm tanılarının sınıflaması
- `12e35914` Test: GK-DÖ1 — kural, ifade türleri, tur sınırı ve geri alma, K5 kolu, sınıflama özeti
- `0b7230f9` Ölçüm: donusum_olc.py — K4 → K5 kıyası, Ölçüm 2 (K1, K2), hüküm 7
- `8be760db` Test: GK-DÖ1 mutasyon tanımı (23 / 23)
- `906dbc93` Ölçüm: donusum_olc.py arayuz komutu (K2 kanal b'de dönüşen argümanın yazmacı) + testi
- `a7b5a014` Belge: GK-DÖ1 — sonuçlar, ön kaydın hükmü, öneri
- (bu commit) Belge: GK-DÖ1 tam takım, koşu kökü, kapanış

Yama yok (`config.py`'ye ve "Dokunma" listesindeki dosyalara dokunulmadı; `mutation_specs_gk_{c2,vt2}.json` değişmedi: bayatlayan `find` yok).

## Doğrulanmayan / sınırlar

- K2 dönüşümlü işlevlerin %38,5'inde `hükümsüz`; "veri simgesinin değeri" ve "dizgi sabiti" dönüşümlerinin doğruluğu bu pakette doğrudan ölçülmedi (yukarıda).
- Taban örneklemindeki 18 `fark_var` ve 40 arayüz farkı incelenmedi; "tabanda da aynı nedenler" bir çıkarımdır, ölçüm değil. Dönüşümlü kümenin arayüz farklarından yalnız dönüşümle ilgili olabilecekler (kanal b'de dönüşen argüman; kanal d'de atama dönüşümlü 7 çift) denetlendi.
- Elle incelemede neden, özgünün ve (iki çiftte) adayın dökümü okunarak verildi; karşı örnek girdiyle adım adım izlenmedi. Bir çiftte (`163580`) tuzağın x4 okumasından geldiği, çağrı ile sonraki çağrı arasındaki tek bellek erişimi o olduğu için çıkarıldı.
- Hüküm 7 Z1 iki işlevle kaldı; R2'nin (0 dışı sabit) reddi ölçümle değil gerekçeyle duruyor.
- Sınıflamadaki kaynak ifade türü belirteçlerden çıkarıldı (kör noktalar ön kayıt §0); gözle bakılan örnek ≈ 95 geçiş (dört çıktıdan; yanlış sınıflanan görülmedi), sistematik doğruluk ölçümü yok.
- İkinci tur ve geri alma S8'de hiç tetiklenmedi: bu yollar yalnız testlerle (kayıtlı tanılar) sınandı.

## PAKET BİTTİ
