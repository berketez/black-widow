# GK-E5b — K2: üç yanlış ret sınıfı ((c-i) yerel dönmez, (d) arayüz kanalı, (c-ii) tek taraf tuzak) (ilerleme dosyası)

## Devam (oturum 12; Opus; 2026-12-07)

Önceki ajan (Mythos) 10:2x'te 529 ile düştü. Devam metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5b_devam.md`. Sert son 15:45. Bu bölümün altındaki eski bölümler önceki ajanındır (commit hash'leri onun dalındaki hâlidir; bu dalda karşılıkları aşağıda).

### Künye ve başlangıç (12:30 – 12:40)

- Dal `worktree-agent-a8a28b9887bb864d8`. `git merge --ff-only main` → `b7a95977` (hızlı ileri sarma); `git cherry-pick 4ed34de3..worktree-agent-aaffb4b7e9738d5cb`: 16 commit, çakışmasız. Eski hash → bu dal: `83127c8f`→`ae28a532` (ön kayıt §0–§2), `3421804d`→`924809d2`, `0e4aa0fc`→`6d56a095`, `dbeb6719`→`7f063e56` (ön kayıt §3), `b907cafb`→`06a1a54e`, `c776cea8`→`383d22f3` (ön kayıt §4), `dc601825`→`1fa7c197`, `2f2dcc87`→`cc702ecd`, `6da65f4e`→`d9870e7d` (ön kayıt §3.1), `c4a986d1`→`15f50e0d`, `c7bd8d30`→`537141bf`, `1e62882d`→`55099182`, `2c7a7ea1`→`6e9c66b5`, `9d145656`→`8bb9ada8`, `7831469f`→`1afbb7a8`, `aff305ca`→`dde232fb`.
- `import karadul` worktree'yi gösteriyor; veri bağları (ORTAK §2) kuruldu. Yük 12:30'da 5,5 (14 çekirdek).
- Ölçümler dondurulmuş kopyadan: `GKE5b/gecici/kod_f` (`git archive HEAD`, `dde232fb`). Sürücü `GKE5b/ozet/surucu_devam.sh` (her kalem AYRI kuyruk çağrısı; anahtarlar `c1,d,d2` tek geçişte). Koşu adları: **D** (bu oturumun ilk geçişi), **E** (ikinci geçiş). A / B / C kayıtları önceki ajanındır.

### Kalem 1 — doğrulama (12:30 – 12:45)

- **Kod kopyası farkı:** önceki ajanın üç kopyası ile bu dal (K2 dosyaları: `oykun.py`, `goruntu.py`, `yerlestir.py`, `k2_e5b_olc.py`, `k2_aday_olc.py`, `k2_kucuk_olc.py`): `kod_e` beşinde de **bayt eşit**; `kod_d2` `oykun.py` ve `k2_e5b_olc.py`'de farklı (ipucu komutu onarımı `1afbb7a8` ve tek kol kısıtı `dde232fb` öncesi); `kod_c1` dördünde farklı (yalnız (c-i)). `kod_e` ↔ `kod_f` tüm `karadul/` farkı yalnız `config.py` (S-2'nin yorum satırı), `ghidra/headless.py`, `ghidra/imza_isleme.py`, `_feedback_naming_bindiff.py`: K2 hükmü bunları içe aktarmıyor (decompile / ad yolu). **Sonuç:** C kayıtları (`C_g1`, `C_do31`; `kod_e`) ve B4 paketinin `zstd` kaydı (künyesindeki `oykun.py` sha `e5a6929b…` = `kod_e`) bu dalın koduyla geçerli; `B_g1` (`kod_d2`: b-2 ipucu komutlarında hiç ateşlemiyordu) GEÇERSİZ, yerine `C_g1` + `D_g1`; A kayıtları yalnız (c-i) için ve eski kodla (bilgi; hüküm C/D/E'den). `C_vi` 10:27'de JVM kapanınca yarım kaldı (kayıt yok): yeniden koşuluyor. `tuzak_*` (B4, `a,b` motoru) geçerli: `a,b` yolu üç kopyada aynı.
- **Testler (bu dal, saf):** K2 takımı + yeni testler (`test_gk_e1_oykun`, `e1_yerlestir`, `e2_urun_yolu`, `e3_kurallar`, `e4a_uretec`, `e5_butce`, `e5_veri_adi`, `e5b_*`): **218 geçti / 46 atlandı** (atlananlar öykünücülü). Öykünücülü koşu (kuyrukta, `KARADUL_OYKUN_TESTI=1`, `kod_f`; `ozet/gunluk/D_oyk.log`): `test_gk_e5b_*` + `e1_oykun` + `e5_butce` + `e5_veri_adi` **158 / 158 geçti** (önceki ajanın B1 koşusunda düşen `test_oykunucu_kullanim_pcodedan` ipucu komutu onarımıyla geçiyor).
- **Mutasyon (bu dal):** `mutation_specs_gk_e5b.json` **34 / 34 öldü**. Eski tanımlar (saf koşu): `gk_e1` 13 / 17, `gk_e2` 15 / 19, `gk_e3` 19 / 21 öldü, `gk_e4a` 53 / 53, `gk_e5` 26 / 26; yaşayan 10 mutantın HEPSİ öykünücülü testte "skipped" (bayat `find` yok: altı tanımda hata 0; `find` metinlerinin hiçbiri düzeltme istemedi). Yaşayan 10'u `KARADUL_OYKUN_TESTI=1` ile kuyrukta ayrıca koşuluyor (`ozet/gunluk/devam_mutasyon_oyk_*.log`). Mutasyon sonrası `git status` temiz.

- **Mutasyon (öykünücülü kısım, kuyruktan, `KARADUL_OYKUN_TESTI=1`):** eski tanımların yaşayan 10 mutantı **10 / 10 öldü** (`gk_e1` 4, `gk_e2` 4, `gk_e3` 2). Ön kayıt §2'nin listesinde olup tanımda bulunmayan iki (c-i) mutantı eklendi (`d2a61f8c`: kuyruk dalında kural, anahtar kapalıyken ateşleme) → **2 / 2 öldü**. Toplam: `gk_e5b` 36 / 36; eski beş tanım 136 / 136.
- **Tam takım** (`d2a61f8c`, 12:55 – 13:09, yük 7,3 → 9,1): **13 839 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi; 835 sn). Önceki ajanın koşusu (eski taban `4ed34de3` üstünde): 13 784 / 76 / 0.

### Kalem 2 — ölçümler (12:33 – 14:03; hepsi bitti)

- **Bekliyorum (12:41):** D geçişi (`oyk`, `do31`, `zstd`, `g1`, `vt3` tam kapalı, `vi`, `olc1`, `n1e`, `olc2`) ve onunla eşzamanlı E geçişi (`g1`, `vt3`, `vi` tam kapalı, `olc1` tam kapalı, `n1e`, `olc2` tam kapalı); her kalem ayrı kuyruk çağrısı. Tahmini bitiş 13:20 (kuyrukta ANA, PK6b ve öbür paketler var). **Gerçekleşen:** D 12:33 – 13:35, E 12:39 – 13:59, (c-ii) ikinci geçişi 13:06 – 14:03; kuyruk beklemesi kalem başına 0 – 16 dk (en uzun: `D:tuzak:g1` 13:37 → 13:53). Bütün süreler yük altında (yük 4 – 14).
- Biten (bu oturum): `D_oyk` 158 / 158; `D_do31` (22 sn) imzaları `C_do31` ile beş kolda eşit (`89ef5b0a…`; açık = kapalı: hiçbir kural hüküm değiştirmedi); `D_zstd` (N1-d, 146 sn) hücre 25 / 33 / 0 / 102, imza `5a295570…` = GK-E5 = B4 kaydı; `D_g1` (181 sn, yük 9,6) beş kolun imzası `C_g1` ile eşit (`daf8b0b2…` açık, `ad29501f…` kapalı, `e48f6599…` tek:c1, `5cf6b415…` tek:d2); `E_g1` (178 sn) aynı beş imza (GK-G1 üç koşuda birebir). `D_vt3` (GK-VT3 V-İ kapalı, 131, `--tam-kapali`, 224 sn, yük 5,9 → 7,2): **kapalı kol imzası `55659189…` = GK-E5'in `vt3_k2_ab` kaydı** (E-c1.4 tuttu); kapalı 27 / 25 / 9 / 70 (`fark_var` / arayüz / `fark_yok` / `hükümsüz`) → açık 27 / 20 / 10 / 74; geçiş: arayüz → `fark_yok` 1 (zstd `FUN_001f0660`, (d) b-1 tek başına: `fputs:x3`), arayüz → `hükümsüz` 4 (kapsam kapısı 3, "değişmez veri kopyası" 1); **`fark_var`'dan çıkan 0; N1-c 23 / 23 `fark_var` beş kolda da `fark_var`**. Kural ateşleyen çift: b-1 14, b-2 8, (c-i) 3. `E_vt3` (tam kapalısız, 148 sn) beş imza `D_vt3` ile eşit (kapalı kol yapım gereği eşitliği ölçümle de tuttu).
- `D_vi` (V-İ `kanit`, 131 kimlik / 130 derlenmiş; 438 sn, yük 7,2 → 7,1): kapalı 10 / 40 / 11 / 70 → açık 8 / 31 / 15 / 77. Geçiş: `fark_var` → `fark_yok` 2 (zstd `FUN_001af66c`, `FUN_001b0220`: (c-i) + b-2), arayüz → `fark_yok` 2 (zstd `FUN_001f0660`, `FUN_001f00c0`: b-1 tek başına), arayüz → `hükümsüz` 7 (kapsam kapısı / değişmez veri kopyası). Kural başına: tek:c1 `fark_var` → arayüz 2; tek:d arayüz → `fark_yok` 2, → `hükümsüz` 5; tek:d2 arayüz → `hükümsüz` 1. V-İ'nin 23 izli çifti (bu kümede işaretleri onarılmış aday: ek örneklem, N1 değil): kapalı 7 / 11 / 2 / 3 → açık 5 / 9 / 5 / 4; `fark_yok`'a geçen 3'ü (`FUN_001af66c`, `FUN_001b0220`, `FUN_001f00c0`) elle okundu. `E_vi` (`--tam-kapali`, 545 sn) beş imza `D_vi` ile eşit.
- `D_olc1` (Ölçüm 1, 200; 164 sn, yük 14): 192 `fark_yok` / 8 `hükümsüz`; **hiçbir kural ateşlemedi**; beş kolun imzası `02bace4a…` = GK-E5'in `olc1_ab` kaydı (E-c1.3, E-d.4, E-c1.4 tuttu). `E_olc1` (`--tam-kapali`, 256 sn) aynı imza.
- `D_olc2` (Ölçüm 2, 200; 889 sn, yük 7,6 → ~9; kuyrukta 13:20 – 13:35): **kapalı kol imzası `d266e91e…` = GK-E5'in `olc2_ab_yuk` / `olc2_a_1` kaydı** (E-c1.4 tuttu); kapalı 18 / 50 / 95 (+3 iki taraf tuzak) / 34 → açık 16 / 48 / 98 (+3) / 35. Geçiş: `fark_var` → `fark_yok` 1 (htop `String_split`: (c-i) TEK BAŞINA), `fark_var` → arayüz 1 (sqlite3 `FUN_001177e0`: (c-i); kapalıdaki `çağrı:memcpy ↔ çağrı:realloc` ayrışması yerel dönmez çağrının ardındaki ölü koddaydı — elle sağlandı: tek yerel çağrı 0x117020 = `bl 0x116f60; exit(1)`, dönmüyor —; açıkta dönüş yazmacı farkıyla arayüzde), arayüz → `fark_yok` 2 (htop `FunctionBar_delete`: b-1 tek başına `free:x1`; Debian tmux `FUN_00184850`: b-1 + b-2 birlikte), arayüz → `hükümsüz` 1 (b-1; kapsam kapısı). Ateşleyen çift: (c-i) 9, b-1 12, b-2 8. Bu örneklemde N1 kimliği yok. `E_olc2` (`--tam-kapali`, 1 251 sn): beş imza `D_olc2` ile eşit (kapalı `d266e91e…` her çiftte ölçülerek).

### Kalem 4 — elle okuma (ayrıntı `GKE5b/ozet/elle_devam.md`, depoya girmez)

`fark_yok`'a geçen her çift okundu (her kümede 10'dan az; toplam 13, tohumlu seçim gerekmedi): özgünün `objdump` dökümü ↔ aday kaynak (V-İ adayında önsözdeki tip dahil) + kuralın sildiği kaydın çağrılanının gövdesi.

| # | Küme | Çift | Geçiş | Kural(lar) | Hüküm |
|---|---|---|---|---|---|
| 1 | GK-G1 | debian/cat `FUN_00107410` (gnulib `x2nrealloc`) | `fark_var` → `fark_yok` | (c-i) + b-2 (`xalloc_die` x1'i okumadan yazıyor) | eşdeğer |
| 2 | GK-G1 | debian/sort `FUN_001137f0` (1 ile aynı kod) | `fark_var` → `fark_yok` | (c-i) + b-2 | eşdeğer |
| 3 | GK-G1 | debian/cat `FUN_001074e8` (gnulib `xpalloc`) | `fark_var` → `fark_yok` | (c-i) + b-1 (`realloc:x5,x6`) + b-2 | eşdeğer |
| 4 | GK-G1 | debian/sort `FUN_001138c8` (3 ile aynı kod) | `fark_var` → `fark_yok` | (c-i) + b-1 + b-2 | eşdeğer |
| 5 | GK-G1 | debian/tmux `FUN_00129480` (RB ağacında seçim döngüsü) | arayüz → `fark_yok` | b-2 (`RB_NEXT` benzeri yalnız x0 okuyor) | eşdeğer |
| 6 | GK-VT3 | debian/zstd `FUN_001f0660` (`UTIL_requireUserConfirmation`) | arayüz → `fark_yok` | b-1 (`fputs:x3`) | eşdeğer |
| 7 | V-İ | debian/zstd `FUN_001f0660` (6'nın V-İ adayı) | arayüz → `fark_yok` | b-1 | eşdeğer |
| 8 | V-İ | debian/zstd `FUN_001f00c0` (`mallocAndJoin2Dir`) | arayüz → `fark_yok` | b-1 (`memcpy:x3`) | eşdeğer |
| 9 | V-İ | debian/zstd `FUN_001af66c` (`ZSTD_initDStream_usingDict`) | `fark_var` → `fark_yok` | (c-i) (`__assert_fail` saplaması) + b-2 | eşdeğer |
| 10 | V-İ | debian/zstd `FUN_001b0220` (`ZSTD_initDStream_usingDDict`) | `fark_var` → `fark_yok` | (c-i) + b-2 | eşdeğer |
| 11 | Ölçüm 2 | debian/htop `String_split` | `fark_var` → `fark_yok` | (c-i) tek başına (`fail` = `CRT_done` + `abort`; özgün `bl`, aday kuyruk dalı) | eşdeğer |
| 12 | Ölçüm 2 | debian/htop `FunctionBar_delete` | arayüz → `fark_yok` | b-1 (`free:x1`) | eşdeğer |
| 13 | Ölçüm 2 | debian/tmux `FUN_00184850` (`RB_INSERT`) | arayüz → `fark_yok` | b-1 (`strcmp:x2`) + b-2 (`RB_INSERT_COLOR` x2'yi okumadan yazıyor) | eşdeğer |

- **13 / 13 eşdeğer.** 1–4 ve 11'de aday kaynağın dönüş tipi `void` (özgün yeni işaretçiyi döndürüyor); derlenmiş nesnede x0 dönüşte aynı değeri taşıdığı için K2 kanal d kaydı üretmiyor. Bu kaynak düzeyinde bir imza kusurudur (başka derleyici / seçenekle x0 bozulabilir); K2 nesneyi yargıladığı için göremez: **kör nokta** olarak aşağıya yazıldı.
- 9 ve 10 V-İ kapalıyken (N1-c) `fark_var` kaldı; V-İ `kanit` önsözünde `DAT_00250010` `int32_t` (kapalıda `undefined4`), işaretli karşılaştırma özgünle aynı.

### Kalem 5 — (c-ii) tek taraf tuzak: alt sınıf sayımı → **kural yok** (ön kayıt §4, `383d22f3`)

Kayıtlar önceki ajanın keşif koşusundan (`ozet/olcum/tuzak_{olc2,g1,do31,vt3}.json`, B4 paketi, `a,b` motoru; geçerli: `a,b` yolu kod kopyalarında aynı). Etiketli özet bu oturumda `ozet/tuzak_ozet.py` ile (`ozet/olcum/tuzak_ozet.json`).

| Küme | `fark_var` (kanal a) | tek taraf tuzak | E-c2.1 tahmini |
|---|---|---|---|
| Ölçüm 2 | 18 | 8 | 6 (TUTMADI: 8) |
| GK-G1 | 7 | 1 (+1, aşağıda) | 2 (aracın sayımıyla TUTMADI: 1; ayrıntıyla 2) |
| GK-DÖ1 kimlikleri | 12 | 8 | 8–16 (tuttu) |
| GK-VT3 V-İ kapalı | 24 | 3 | 2–5 (tuttu) |

- Toplam 20 çift (+ `screen_resize_cursor`): taraf özgün 17 / aday 3; köken bellekten yüklenen değer 9, argüman yazmacı 5, çağrı dönüşü 3, türetilmiş / bilinmiyor 3; etiket gerçek fark 6, fark değil 1, K2 yanlış alarmı 1, etiketsiz 12; 20 / 20 yeniden üretildi.
- **Ölçüt (1) ≥ 5 çift + (2) gerçek fark etiketli çift yok + (3) yapısal kanıt:** ≥ 5 çiftlik tek kaba alt sınıf (özgün tuzağa düşer, adres bellekten yüklenen değer: 7 çift) **3 gerçek fark** taşıyor (GK-DÖ1'in eksik değişken argüman çiftleri); ince alt sınıfların (taraf × köken × öbür olay) hiçbiri 5 çifte ulaşmıyor (en büyüğü 3). Ölçüt (2) hiçbir ≥ 5'lik sınıfta tutmuyor → **kural yok** (E-c2.2 ve E-c2.3 tuttu). (c-ii) için kod yazılmadı, anahtar yok.
- **Aracın kusuru (bulgu):** `tuzak` alt komutu tek taraf tuzağı son karşı örnekten (`O.SON_KARSI_ORNEK`) okuyor; N1-a `screen_resize_cursor`'ın hükmü `çağrı:değer:0x10004cb14 ↔ tuzak:boş_sayfa` (tek taraf tuzak) olduğu hâlde son karşı örnekten tam bir bellek tuzaklı taraf okunamadı (`len(tuzakli) != 1`; nedeni incelenmedi: hüküm ile son karşı örnek aynı girdiden gelmiyor olabilir) ve çift "tek taraf tuzak değil" sayıldı. Sonuç değişmez (çift gerçek fark: sınıfa eklenince ölçüt (2) yine tutmaz); sayım 1 eksik.

### Kalem 6 — belirlenimcilik ve anahtar kapalı eşitliği

| Küme | Koşular (kod) | Hüküm imzaları koşular arasında | Anahtar kapalı ↔ GK-E5 |
|---|---|---|---|
| GK-G1 (44) | C (`kod_e`), D, E (`kod_f`) | beş kolda eşit | — (GK-E5'te yok; bu pakette üretildi) |
| GK-DÖ1 31 kimlik | C, D | beş kolda eşit | — |
| GK-VT3 V-İ kapalı (131) | D (tam kapalı), E | beş kolda eşit | `55659189…` = `vt3_k2_ab` |
| V-İ `kanit` (131) | D, E (tam kapalı) | beş kolda eşit | — |
| Ölçüm 1 (200) | D, E (tam kapalı) | beş kolda eşit | `02bace4a…` = `olc1_ab` |
| Ölçüm 2 (200) | D, E (tam kapalı) | beş kolda eşit | `d266e91e…` = `olc2_ab_yuk` / `olc2_a_1` |
| N1-d zstd (160 hücre) | B4 (`kod_e`), D | eşit | `5a295570…` = `zstd_k2_ana_e5_ab` |
| N1-e tree (180 hücre) | B, D, E | eşit | `7764cf51…` = `n1_e5a` (aynı formülle) |
| (c-ii) keşif (`a,b`) | önceki ajan (B4), D | dört kümede kayıt kayıt eşit | — |

`--tam-kapali` koşuları, kural ateşlemeyen çiftte kapalı kolun açık koldan kopyalanmasının (yapım gereği eşitlik) ölçümle de tuttuğunu gösteriyor: tam kapalılı ve tam kapalısız koşuların kapalı imzaları eşit.

**Kayıtların kökeni.** Önceki ajanın (Mythos): `A_g1`, `A_do31` (yalnız (c-i), eski kod: bilgi), `B_g1` (GEÇERSİZ), `B_n1e`, `B_zstd` (`tanik/ozet/zstd_k2_ana_e5b_B.json`'dan `ozet/olcum/`'a kopyalandı), `C_g1`, `C_do31`, `tuzak_{olc2,g1,do31,vt3}.json`, keşif sayımları (`say_*.json`), aday listeleri (`g1_aday.json`, `do31_aday.json`, `vi_aday_kanit.json`), `probe_pcode.log`, `mutasyon_e5b_{1,2}.log`, `tam_takim.log`. Bu oturumun (Opus): `D_*`, `E_*`, `tuzak_*_D.json`, `tuzak_ozet.json`, `devam_ozet.json`, `elle_devam.md`, `surucu_devam.sh`, `surucu_tuzak.sh`, `devam_ozet.py`, `devam_mutasyon_*.log`, `devam_tam_takim.log`.

### Kalem 7 — temizlik

- `GKE5b/` altında `ozet/` dışındakiler bir kez silindi (14:05; çıkış 0): `g1_olcum/` (262 MB), `gecici/` (önceki ajanın `kod_c1`, `kod_d2`, `kod_e` ve bu oturumun `kod_f` kopyaları + tar'lar; ~180 MB), `tanik/` (66 MB), `vi_aday/`, `vi_hazirla/`, `g1_aday/`, `do31_aday/` (birlikte ~1,5 MB). `gecici/`'deki küçük betik ve notlar önce `ozet/onceki_gecici_betikler/`'e kopyalandı. Önce ~525 MB → sonra `ozet/` 17 MB.
- Worktree veri bağları (7) izlenmeyen dosya olarak bırakıldı (silinmedi).

### Kapanış — kural başına (Kalem 3, 4, 6; ölçüm kümesi sayıları, ürün sayısı YOK: K2 ölçüm betiğinden koşuyor, gönderim hükmü 8)

Kümeler ve kayıtlar: GK-G1 (44; `C/D/E_g1`), GK-DÖ1'in 31 kimliği (`C/D_do31`), GK-VT3 V-İ kapalı (131; `D/E_vt3`), V-İ `kanit` (131 / 130 derlenmiş; `D/E_vi`), Ölçüm 1 (200; `D/E_olc1`), Ölçüm 2 (200; `D/E_olc2`), N1-d zstd tanıkları (160 hücre; B4 + `D_zstd`), N1-e tree mutantları (180 hücre; `B_n1e` + `D/E_n1e`). Hepsi `ozet/olcum/`; özet `ozet/devam_ozet.json` (`ozet/devam_ozet.py`).

**Toplam hüküm geçişi (altı kümede, 737 çift; N1-d / N1-e hücreleri hariç; kapalı → kol):**

| Kol | `fark_var` → `fark_yok` | `fark_var` → arayüz | arayüz → `fark_yok` | arayüz → `hükümsüz` | N1 geçişi |
|---|---|---|---|---|---|
| (c-i) tek | 1 | 8 | 0 | 0 | 0 |
| b-1 tek | 0 | 0 | 4 | 8 | 0 |
| b-2 tek | 0 | 0 | 1 | 2 | 0 |
| üçü birlikte | 7 | 2 | 6 | 12 | 0 |

`fark_yok`'a geçen 13 çiftin 13'ü elle okundu: eşdeğer. Hiçbir kolda `hükümsüz` → hükümlü ya da hükümlü → `fark_var` geçişi yok.

#### (c-i) yerel dönmez — anahtar `oykun.YEREL_DONMEZ_KURALI` (ölçümde `c1`)

- **Kanıt koşulu** (ön kayıt §2, değişmedi): aynı hedef = iki tarafta aynı özgün ADRES (`değer:<adres>`; aday başvurusu `UrunCozucu.dis_adres` ile özgün adrese çözülür, ad eşlemesi yok); hedef özgünün kod bölgesinde ve saplama değil; dönmezlik yalnız ÖZGÜN ikiliden, öykünmesiz `goruntu.donmez_tara` ile (her yol belgeli dönmez içe aktarıma, dönmez yerel işleve ya da `brk` / `udf`'e varır; `ret` / `br` ailesi / `svc` / tanınmayan / kod dışı / 4 096 komut / derinlik 4 / özyineleme → "döner"; `blr` ve dönmezliği gösterilemeyen çağrı dönüyor sayılır). Decompiler'ın "dönmez" bilgisi kullanılmaz.
- **Geçiş (tek:c1 kolu, kapalı → açık):** GK-G1 `fark_var` → arayüz 5; GK-DÖ1 31: değişim 0 (5 çiftte ateşledi; o çiftler bugünkü motorda D-son'la zaten kapanmış); VT3: 0 (3 çiftte ateşledi); V-İ: `fark_var` → arayüz 2; Ölçüm 1: ateşleme 0; Ölçüm 2: `fark_var` → `fark_yok` 1, → arayüz 1 (9 çiftte ateşledi); N1-d / N1-e: ateşleme 0 (nesne ↔ nesne, yapım gereği). **(c-i) tek başına yalnız 1 çifti `fark_yok`'a taşıdı** (htop `String_split`: `fail(void)` çağrısında argüman yazmaçları iki tarafta eşitti; elle okundu: eşdeğer); öbür ateşlemelerde kestiği iz yerel dönmez çağrının kendisindeki artık yazmaç (kanal b) yüzünden arayüzde kaldı, kabule b-2 (ve iki çiftte b-1) ile birlikte vardı (elle okunan 1–4, 9, 10).
- **N1:** N1-a `screen_resize_cursor` `fark_var` kaldı (beş kolda); N1-b 13 kimlik: değişim 0 (11 `fark_var`, 1 `fark_yok` D-son, 1 `fark_yok:iki_taraf_tuzak`: aşağıda kör nokta); N1-c 23 / 23 `fark_var` kaldı; N1-d 0 / 160 `fark_yok`, imza `5a295570…` = GK-E5; N1-e 180 / 180 hücre birebir (92 / 30 / 12 / 46), imza `7764cf51…` = GK-E5'in tree N1 kaydı (aynı formülle), üç koşuda (`B`, `D`, `E`). **Geçiş 0.**
- **Mutant:** 9 saf + 2 öykünücülü = **11 / 11 öldü**.

#### (d) b-1 belgeli içe aktarılanın argüman dışı yazmaçları — anahtar `oykun.ARAYUZ_B_KURALI` (`d`)

- **Kanıt koşulu** (ön kayıt §3): çağrılanın belgeli imzası (imza tablosu, D-tablo'yla tek tanım); değişken argümanlı, takma ad, kayan parametreli, > 8 parametreli, tek yazmaçlık listesi dışında tipli ya da nesnede tanımlı ad kuralı kapatır; yalnız x(n)…x7 ve d0…d7 silinir; argüman yazmacındaki fark kayıtta kalır.
- **Geçiş (tek:d):** GK-G1 0; DÖ1 0; VT3 arayüz → `fark_yok` 1, → `hükümsüz` 2; V-İ arayüz → `fark_yok` 2, → `hükümsüz` 5; Ölçüm 1 ateşleme 0; Ölçüm 2 arayüz → `fark_yok` 1, → `hükümsüz` 1; N1-d 11 ateşleme, hüküm değişimi 0 (imza eşit). `hükümsüz`'e geçişler kapsam kapısıdır (kayıt silinince hüküm `fark_yok` olacaktı ama dal kapsamı < 0,75: kabul yönünde değil).
- **N1:** N1-a … N1-e geçiş 0 (yukarıdaki gibi; N1-e'de b-1 hiç ateşlemedi).
- **Elle:** tek başına geçen 4 çift (6, 7, 8, 12) + birlikte geçen 3 (3, 4, 13): hepsi eşdeğer; silinen her kayıt argüman sayısının ötesindeki yazmaçta.
- **Mutant:** **8 / 8 öldü**.

#### (d) b-2 yerel çağrılanın okumadığı yazmaç — anahtar `oykun.ARAYUZ_YEREL_KURALI` (`d2`)

- **Kanıt koşulu** (ön kayıt §3.1): çağrılanın özgün kodunda (çağırdıkları dahil) yazmacın girişteki değeri hiçbir yoldan okunmuyor (`goruntu.canlilik_tara`; komutun kullanım / tanım kümesi Ghidra P-code'undan, komut yalnız ÇÖZÜLÜR); temkinli yön "okur". Varsayımlar V1–V4 (ön kayıt) yazılı.
- **Geçiş (tek:d2):** GK-G1 arayüz → `fark_yok` 1; DÖ1 0; VT3 arayüz → `hükümsüz` 1; V-İ arayüz → `hükümsüz` 1; Ölçüm 1 ateşleme 0; Ölçüm 2 değişim 0 (8 çiftte ateşledi; `FUN_00184850`'yi b-1 ile birlikte taşıdı); `fark_var`'ı tek başına değiştirdiği çift 0 (E-d2.3 tuttu).
- **N1:** N1-a … N1-c geçiş 0; N1-d / N1-e yapım gereği ateşleme 0 (b-2 yalnız ürün yolunda bağlanır; `D_zstd` sayacında `arayüz_b_yerel` yok).
- **Elle:** tek başına 1 (5) + birlikte 7 (1–4, 9, 10, 13): silinen her yazmacın çağrılanda okunmadan yazıldığı dökümde görüldü.
- **Mutant:** 10 çekirdek + 7 bağlama = **17 / 17 öldü**.
- **Hata onarımı (önceki ajanın, `1afbb7a8`):** P-code'u boş ipucu komutları (`nop`, `bti`, `paciasp`) "çözülemedi" sayılıyordu; bu yüzden B kayıtlarında b-2 hiç ateşlemiyordu (`B_g1` geçersiz).

#### Ön kayıt beklentileri: tuttu / tutmadı (eşikler değişmedi; tutmayan silinmedi)

| Beklenti | Önceden (TAHMİN) | Ölçülen | Sonuç |
|---|---|---|---|
| E-c1.1 / E-d.1 / E-d2.1 (N1 geçişi) | 0 | N1-a … N1-e: 0 | tuttu |
| E-c1.2 ateşlediği çift | Ölçüm 2: 3–20; VT3: 2–20; G1: 2–8; DÖ1: 3–8 | Ölçüm 2 9; VT3 3; G1 5; DÖ1 5 | tuttu |
| E-c1.2 `fark_var`'dan çıkan (tek:c1) | Ölçüm 2: 0–2; G1: 0–4; DÖ1: 2–6 | Ölçüm 2 2 (öngörülen htop `String_split` dahil); G1 **5**; DÖ1 **0** | Ölçüm 2 tuttu; G1 ve DÖ1 TUTMADI (G1'de dört `xalloc_die` çifti bugünkü motorda kapanmamıştı; DÖ1'de ateşlenen 5 çift D-son'la zaten kapalı) |
| E-c1.2 `hükümsüz` → hükümlü | 0–10 | 0 | tuttu |
| E-c1.3 Ölçüm 1 | `fark_var` 0 / 200; değişen 0–5 | 0 / 200; değişen 0 | tuttu |
| E-c1.4 / anahtar kapalı imzaları | olc2 `d266e91e`, olc1 `02bace4a`, VT3 `55659189` | üçü de eşit | tuttu |
| E-c1.5 / E-d.5 / E-d2.4 elle okuma | "eşdeğer değil" 0 | 13 / 13 eşdeğer | tuttu |
| E-d.2 arayüzden çıkan (tek:d) | Ölçüm 2: 0–5; VT3: 0–4; V-İ: 2–8; G1: 2–6; toplam 6–20 | Ölçüm 2 2; VT3 3; V-İ 7; G1 **0**; toplam 12 | Ölçüm 2, VT3, V-İ, toplam tuttu; G1 TUTMADI (b-1 G1'de 10 çiftte ateşledi ama hiçbirinde çiftin bütün arayüz kayıtlarını silmedi: kanal d ya da yerel çağrılanın kanal b kaydı kaldı; tek tek incelenmedi) |
| E-d.3 silinen kayıtta argüman yazmacı farkı | 0–5 | yapım gereği 0 (saf test + mutant `gke5b_d_arguman_da_silinir`); kayıt düzeyinde ayrıca sayılmadı | — |
| E-d.4 Ölçüm 1 | `fark_var` 0, arayüz 0 | 0, 0 | tuttu |
| E-d2.2 arayüzden çıkan (üç anahtar; (c-i)'nin arayüze taşıdıkları dahil) | G1: 4–10; Ölçüm 2: 4–15; VT3: 2–8; V-İ: 4–14 | G1 5; VT3 5; V-İ 11; Ölçüm 2 **3** | G1, VT3, V-İ tuttu; Ölçüm 2 TUTMADI (açık kolda kalan 48 arayüz çiftinin 39'unda kanal d kaydı var — kuralı yok —; kanal b'si kalan 12 çiftin bütün b kayıtları yerel çağrılanda: b-2 "okumaz"ı gösteremedi) |
| E-d2.3 `d2` tek başına `fark_var` değişimi | 0 | 0 | tuttu |
| E-c2.1 tek taraf tuzak | Ölçüm 2: 6; G1: 2; DÖ1: 8–16; VT3: 2–5 | 8; 1 (araç) / 2 (ayrıntı); 8; 3 | Ölçüm 2 TUTMADI, G1 araçla TUTMADI; DÖ1, VT3 tuttu |
| E-c2.2 / E-c2.3 | kural yok | kural yok | tuttu |

#### Kanal d (dönüş yazmacı) — kural YOK

Çağıran kanıtı (işlevin bütün çağrı yerlerinde dönüş sonrası canlılık) kurulmadı; hüküm `fark_var_arayuz` kalır (gönderim hükmü 4). Örnek: zstd `FUN_0018afe0` (c-i)'yle `fark_var`'dan çıkıp `x1,x1_32` dönüş farkıyla arayüzde durdu.

#### Anahtarların öntanımı için öneri

- **(c-i) `YEREL_DONMEZ_KURALI`: AÇIK önerilir.** Kanıt tümüyle özgünden ve yapısal; N1 geçişi 0; ateşlediği her yerde elle okunan çift eşdeğer; tek başına yalnız 1 kabul üretti (htop `String_split`, eşdeğer); çoğunlukla kanal a'daki "kuyruk ↔ çağrı / dönüş ↔ dönmez" yanlış alarmını arayüze indiriyor.
- **(d) b-1 `ARAYUZ_B_KURALI`: AÇIK önerilir.** Dar (imza tablosunun kayıtlarıyla, D-tablo'yla tek tanım); N1 geçişi 0; tek başına geçen 4 çift eşdeğer. Varsayımı V1 (belgeli işlev belgeli parametrelerinin ötesini okumaz) libc için güvenli.
- **(d) b-2 `ARAYUZ_YEREL_KURALI`: AÇIK önerilir, varsayımları künyeye yazılarak.** N1 geçişi 0; okunan 8 çiftte silinen yazmaç çağrılanda okunmadan yazılıyor. Geçerliliği V2'ye (dış çağrıdan sonra çağıran-kaydeden yazmaç giriş değerini taşımaz: elle yazılmış çevirici kodunda tutmayabilir) ve V3'e (P-code işlenen kümesi doğru) bağlı; ikisi de bu pakette ölçülmedi.
- Öneri ana oturumundur; K2 ürüne bağlı değil (gönderim hükmü 8): anahtarlar açılsa bile ürün çıktısı değişmez, yalnız ölçüm betiklerinin K2 hükmü değişir. Açık iki kural sonrası ölçümler (K2 imzaları) yeni tabandır; GK-E5'in imzalarıyla karşılaştırma kapalı kolla yapılır.

#### K2'nin kalan kör noktaları (bu paketten sonra)

1. **mac/tmux `window_pane_add_ref` (N1-b):** GK-DÖ1'in elle incelemesinde gerçek fark (eksik değişken argüman), bugünkü motor anahtarlar KAPALIYKEN `fark_yok:iki_taraf_tuzak` veriyor (GK-E3'ün iki taraf bellek tuzağı kuralı: tuzak sınıfı farkı fark sayılmıyor). Bu paketin kurallarından bağımsız; GK-E3 kuralının N1'i bu çifti kapsamıyordu. Önerilen iş: iki taraf tuzakta tuzaktan ÖNCEKİ çağrı argümanlarının (değişken argümanlı çağrı) ayrıca karşılaştırılması.
2. **Kaynak sözleşmesi farkı nesnede görünmüyor:** elle okunan 1–4'te aday kaynağın dönüş tipi `void`, özgün işaretçi döndürüyor; derlenmiş adayda x0 tesadüfen aynı değeri taşıdığı için K2 `fark_yok` diyor. K2 nesneyi yargılar; başka derleyici / seçenekle bozulabilecek kaynak düzeyi kusuru göremez.
3. **(c-ii) tek taraf tuzak:** 20 (+1) çift `fark_var`; "kesin değil" sınıfını gerçek farktan ayıran mekanik kanıt yok (kural yok).
4. **Kanal d ve b-3** (dönüş yazmacı; değişken argümanlı / belgesiz içe aktarılanın argüman dışı yazmaçları): hüküm arayüzde kalır.
5. **Kapsam kapısı:** kuralların sildiği kayıtlardan sonra arayüz hükümlü çiftlerin bir kısmı `fark_yok` yerine `hükümsüz`'e geçti (çoğu dal kapsamı < 0,75, birkaçı değişmez veri kopyası; üç anahtar açık: VT3 4, V-İ 7, Ölçüm 2 1): kabul yönünde güvenli, ama bu çiftler için K2 hüküm vermiyor.
6. **N1 ölçülmeyen tanıklar:** sqlite3 ve redis (GK-Z1 / GK-Z2) tanıkları saklı değil; bu pakette yeni tanık üretilmedi: N1 o tanıklarda ölçülmedi (kalan).
7. **Keşif aracı:** `k2_e5b_olc.py tuzak` son karşı örneğe dayanıyor; hükmün ayrıntısıyla tutarsız olabiliyor (`screen_resize_cursor`).

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5b.md`; ön kayıt `GK-E5b_on_kayit.md` (bölüm bölüm; commit'leri aşağıda). Bağlayıcı kararlar A-46, A-47, A-48, A-49.

## Künye

- Dal `worktree-agent-aaffb4b7e9738d5cb`; taban main `4ed34de3` (`git merge --ff-only main`: hızlı ileri sarma). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5b/`. Başlangıç 09:26; sert son 12:15. Ana depoya yazılmadı; model CLI'ı ve alt ajan yok; hiçbir hedef ikili çalıştırılmadı; yeni tanık üretilmedi.
- Yük (14 çekirdek): 09:26'da 14,1; 09:37'de 11,2. Bütün süreler "yük altında".

## Sıra 1 — okuma, keşif, N1 düzeneği (09:26 – 09:46)

- Keşif sayımları ön kayıt §0'da (`GKE5b/ozet/say_donmez.py`, `say_arayuz.py`; öykünme yok).
- N1 düzeneği ön kayıt §1'de. Üretilen girdiler (hepsi taban `ANA/s8_taban_9f346e41`, bugünkü kodun önsözü; Ghidra yok, yalnız derleme):
  - **GK-G1 örneklemi (44):** `GKE5b/ozet/uret_g1.sh` (K4, K4P, K5, K5P + `pcode_isleci_olc.py aday --n 44`; 09:28 – 09:41). **44 / 44 kimlik GK-G1'in kaydıyla aynı**, 44 / 44 birim derlendi (`ozet/g1_aday.json`, `g1_kiyas.py`).
  - **GK-DÖ1'in 31 `fark_var` kimliği** (dönüşümlü 13 = N1-b; taban 18): `ozet/do31_aday.py` → 31 / 31 derlendi (13'ü K5 gölgesinden).
  - **GK-VT3 örneklemi, V-İ `kanit` (131):** `isaret_olc.py k2hazirla` → 130 / 131 derlendi; bayrak kapalı önsöz 131 / 131 birimde GK-E5'in saklı önsözüyle eşit; önsözü değişen 107 (V-İ'nin kaydıyla aynı sayılar).
  - GK-VT3 V-İ kapalı (131) ve Ölçüm 1 / 2 (200 + 200): GK-E5'in / GK-D'nin saklı nesneleri.
- Ölçümler dondurulmuş kod kopyasından koşuyor (`GKE5b/gecici/kod_*`; `git archive`), Ghidra kuyruğunda, küme başına ayrı çağrı (`ozet/surucu.sh`). Kuyruk dolu (ANA, S-2, T-2, PK-4c): küme başına 3–6 dakika bekleme.

## Sıra 2 — kural (c-i): yerel dönmez (ön kayıt `83127c8f`; kod `3421804d`)

- `goruntu.donmez_tara` (saf, durağan) + `Goruntu.yerel_donmez`; `oykun.calistir`: anahtar açıkken yerel dönmez X'e çağrı / kuyruk dalı iki tarafta `çağrı X` + `dönmez`, iz biter. Anahtar `oykun.YEREL_DONMEZ_KURALI` (öntanım KAPALI); ölçümde `c1`.
- Ölçüm aracı `scripts/arge/gerikurma/k2_e5b_olc.py` (`0e4aa0fc`): kol başına hüküm (kapalı = `a,b`; açık = `a,b` + anahtarlar; anahtar başına tek kol), kural ateşlemeyen çiftte kapalı kol yapım gereği aynı.
- **İlk sonuç — GK-G1 kümesi (44; 09:47 – 09:49, 110 sn, yük 9,8 → 8,5):** kapalı `fark_var` 7 / arayüz 15 / `fark_yok` 1 / `hükümsüz` 21 → açık **2 / 20 / 1 / 21**; kural 5 çiftte ateşledi; **`fark_var` → `fark_var_arayuz` 5** (dört `xalloc_die` çifti + zstd `FUN_0018afe0`); `fark_var` → `fark_yok` **0**. Kalan iki `fark_var`: **`screen_resize_cursor` (N1-a: `fark_var` KALDI)** ve zstd `FUN_001a2c60` (tek taraf tuzak).
  - Beş çift `fark_yok`'a değil arayüze geçti: kalan kayıtlar yerel dönmez çağrının kendisindeki artık yazmaç (`değer:0x107780:x1`) ve `realloc:x5,x6` (belgeli içe aktarılan, argüman dışı). (d)'nin konusu.
- **GK-DÖ1'in 31 kimliği (c1 tek başına; 09:58, kuyruk):** kapalı `fark_var` 17 / arayüz 4 / `fark_yok` 6 (+ 2 iki taraf tuzak) / `hükümsüz` 2 → açık AYNI (imza eşit); kural 5 çiftte ateşledi, hüküm değiştirmedi (o çiftler bugünkü motorda D-son'la zaten `fark_yok` / `hükümsüz`). N1-b (dönüşümlü 13): bugünkü motorda kapalı kolda 11 `fark_var`, 2'si `fark_var` değil — mac/tmux `FUN_1000a1d94` (`fark_yok`: kuyruk ↔ çağrı, D-son) ve **mac/tmux `window_pane_add_ref` (`fark_yok:iki_taraf_tuzak`: GK-E3'ün bellek tuzağı kuralı; GK-DÖ1'in elle incelemesinde "eksik değişken argüman" = gerçek fark)**. İkincisi bu paketin kurallarından bağımsız (anahtarlar kapalıyken): K2'nin kalan kör noktası olarak yazılacak.
- Kuyruk tıkandığı için (küme başına 5–9 dakika bekleme) kalan (c-i) geçişi iptal edildi (10:00); bütün kümeler ÜÇ anahtarla (`c1,d,d2`) tek geçişte ölçülüyor, kural başına katkı anahtar başına `tek` kolundan okunuyor (kural ateşleyen her çift dört kolda yeniden koşulur).

## Sıra 3 — kural (d): arayüz kanalı (ön kayıt `dbeb6719` + ek `6da65f4e`; kod `b907cafb`, `dc601825`, `c4a986d1`)

- **b-1** (belgeli içe aktarılanın argüman dışı yazmaçları): `oykun.belgeli_arguman_yazmaclari` + `_farklar`; anahtar `oykun.ARAYUZ_B_KURALI` (öntanım KAPALI); ölçümde `d`.
- **b-2** (yerel çağrılanın okumadığı yazmaç): `goruntu.canlilik_tara` (saf, durağan) + `Oykunucu.kullanim` (komutun kullanım / tanım kümesi P-code'dan; ayrı yorumlayıcıda yalnız ÇÖZME, yürütme yok) + `oykun.canlilik_bagla`; anahtar `oykun.ARAYUZ_YEREL_KURALI` (öntanım KAPALI); ölçümde `d2`. P-code yoklaması (09:59, kuyruk; `ozet/gunluk/probe_pcode.log`): elle yazılmış 15 komutun 15'inde girdi / çıktı değişkenleri beklenen yazmaçlar (`mov w1,#5` 64 bit yazıyor; `csel` komut içi dallı).
- **kanal d** (dönüş yazmacı): kural YOK; çağıran kanıtı kurulmadı, hüküm `fark_var_arayuz` kalır (ön kayıt §3).

## Sıra 4 — (c-ii): ön kayıt `c776cea8` (alt sınıf sayımı + kural ölçütü); keşif koşusu kuyrukta

## Sıra 5 — mutasyon ve testler (ara durum, 10:04)

- Mutasyon (`scripts/measurement/mutation_specs_gk_e5b.json`): **34 / 34 öldü** ((c-i) 9, (d) b-1 8, (d) b-2 17; saf testlerle; `ozet/gunluk/mutasyon_e5b_2.log`).
- K2 saf takımı + yeni testler: 257 geçti / 46 atlandı (atlananlar öykünücülü). Yeni test dosyaları: `test_gk_e5b_donmez.py` (27), `test_gk_e5b_arayuz.py` (26), `test_gk_e5b_canlilik.py` (26), `test_gk_e5b_olcum.py` (6).
- Tam takım 10:04'te başladı (kod `1e62882d`; arka planda; tahmini bitiş 10:20).

## Bekleyen (10:07)

Ghidra kuyruğunda bekleyen paketlerim (hepsi `c1,d,d2`): B1 (öykünücülü testler + GK-G1 + GK-DÖ1 kimlikleri; 10:01'den beri), B2 (GK-VT3 V-İ `kanit` + V-İ kapalı, `--tam-kapali`), B3 (Ölçüm 2), B4 (zstd tanıkları N1-d + tek taraf tuzak keşfi), C1 (belirlenimcilik tekrarı + Ölçüm 1), N1-e (tree mutantları). Kuyruk dolu (S-2, ANA, T-2, PK-4c); tahmini ilk sonuç 10:15, son paket 11:15.

## Commit'ler

`83127c8f` ön kayıt §0–§2 · `3421804d` kural (c-i) + testleri · `0e4aa0fc` ölçüm aracı · `dbeb6719` ön kayıt §3 (d) · `b907cafb` kural (d) b-1 + testleri · `c776cea8` ön kayıt §4 (c-ii) + `tuzak` keşif komutu · `dc601825` (d) b-2 çekirdeği · `2f2dcc87` mutasyon tanımları · `6da65f4e` ön kayıt §3.1 (b-2) · `c4a986d1` (d) b-2 bağlaması · `c7bd8d30` ölçüm betiği testleri · `1e62882d` b-2 mutantları

Devam oturumunun commit'leri (bu dalda; cherry-pick edilen 16'nın eşlemesi "Künye ve başlangıç"ta): `aede1d72` başlangıç ve doğrulama · `9b88060d` mutasyon ve bekleyen ölçümler · `168d6f35` (c-ii) kural yok · `5208a3ce` G1 belirlenimcilik, VT3 · `d2a61f8c` iki öykünücülü (c-i) mutantı · `422da518` V-İ ve elle okuma (10) · `4e7de0ba` Ölçüm 1 · `c2436845` kural başına kapanış taslağı · `76172fce` beklenti tablosu · `e6a44c69` öneri ve kör noktalar · `c6d773ae` tam takım · `ef1ca99d` N1-e · `f2ce6e66` Ölçüm 2 · `8de0d516` toplam geçiş tablosu · `e151464e` sqlite3 sağlaması · son commit: belirlenimcilik tablosu, temizlik ve kapanış.

## PAKET BİTTİ
