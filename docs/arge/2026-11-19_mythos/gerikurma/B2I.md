# B2I — B-2'nin kalanı, I-1, I-3: c_namer'da yanlış ad yazan üç durum — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/B2I.md`. **Taban:** main `edf29d62` (worktree `--ff-only`). **K kolu:** `ANA/s8_taban_e5205d18`. **Ön kayıt:** `B2I_on_kayit.md` (`0c943dde`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/B2I/`. **Sert son:** 15:00 (14:15'ten sonra yeni ölçüm kalemi yok). Başlangıç 12:33; `uptime` 12:34 yük 10,41 / 9,84 / 11,39 (yük altında).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1 (önce say) | bitti (ön kayıt §1; `b2i_olc.py say`, 25 sn) |
| 3 | Ön kayıt | bitti, `0c943dde` |
| 4 | B-2c, B-2a / B-2b, I-1, I-3 | bitti, `00638ebc` (tek commit: zaman; gönderim "her biri ayrı commit" diyordu, sapma), `dbd24b48` (mutasyon tanımı + davranışı aynı satır düzeni) |
| 5 | Küçük sınama | bitti: açık kol `cat` 44 sn, köken kaydında `b2i` bölümü var (b2a 15 = hüküm 1'in cat sayısı, b2b 4); bayrak ürüne ulaşıyor |
| 6 | S8 kolları | bitti: kapalı 12:51 – 13:09:47, açık 12:51 – 13:10, açık + R1 yaması 13:14 – 13:28:46 (8 / 8 çıkış 0 her kolda; yük altında 5 – 17) |
| 7 | Ölçüm | bitti (aşağıda; 13:11 – 13:31) |
| 8 | Mutasyon | bitti: **17 / 17 öldü** (ilk koşu 16 / 17: `b2i_b2b_kazanan_sinamasi_yok` hayatta; sınama eklendi `33d43584`, yeniden koşuda öldü). GK-AD4'ün tanımı yeniden koşuldu: 28 / 28 (c_namer'a dokunan eski tanımlarda bayatlayan `find` yok; `gkad4_rakip_secimi`'nin metni benim satırımla çakışıyordu, benim satırım değiştirildi) |
| 9 | Tam takım | bitti: **14 412 geçti / 76 atlandı / 0 kaldı** (871 sn; kod `014d35a7`, yamasız; yük altında 14,7 → 8,0) |
| 10 | Kapanış | bitti: `ozet/` dışı silindi (S8 kolları, K4P çıktıları, ad dökümü, bağ düzeyi ad dosyaları ≈ 3,8 GB; `Volume Used` 705,5 → 701,2 GB, öbür koşular da yazıyor); `ozet/` 1,1 MB |

**Dönüş satırı (ürünün kendi çıktısı, S8 Debian 7, DIE başına gevşek, kapalı → açık):** dört kural, yamasız: doğru → yanlış **18**, yanlış → doğru 9, doğru → yok 5 (R1 boşluğu dolduruyor; yeni kanal ateşlemesi R1 `call_context` 4 → 284); dört kural + `B2I__semantic_namer.py.patch`: doğru → yanlış **0**, yanlış → doğru 0, doğru → yok 59, yanlış → yok 413. İşlev adı doğru → yok 9 / yanlış → yok 16 (hepsi i1). **I-3 sayacı 1 → 0.** Ölçüm kolu K4P 1 945 → 1 945 (düşen 0, kazanılan 0). Kapalı kol K ile ad haritası / Ghidra / c_namer `.c` 8 / 8 eşit.

## Kurallar (kod `00638ebc`; `karadul/reconstruction/c_namer.py`)

Bayrak `binary_reconstruction.b2i_kurallari` (liste; öntanım boş = hepsi kapalı). Alan `config.py`'de yok: yama `docs/arge/2026-11-23_dalga1/yamalar/B2I__config.py.patch` (`git apply --check` geçiyor; ağaca uygulanmadı). Okuyucu `c_namer.b2i_kurallari(config)`: alan yoksa / liste değilse (sınama taklidi) boş; dizgi ve bilinmeyen kural `ValueError`.

- **B-2c (kayıt; öntanımda çalışır):** `api_param` adayı `cagri_yerleri` = [[çağrılan, argüman sırası (0'dan), önerilen ad], …] taşır (gövde sırasıyla; ayrıştırma `APIParamDB.propagate_params` ile aynı desen ve virgül bölmesi). İlk öğe adı doğuran çağrıdır. Köken kaydında kazanan ve kaybeden aday girdilerine yazılır. Ad seçimine katılmaz.
- **b2a:** yerel anahtarda strateji başına ilk adaylarda `api_param` ve `body_param` farklı ad veriyorsa ad koda girmez; öneri dosyasına (`yerel_ad_onerileri.json`, GK-AD4 düzeni + `b2i_kural`, `rakip_ad` / `rakip_kanal`) ve köken kaydına (`yazim: oneri`, `yazim_olcum_satiri: b2i:b2a`, `b2i_kural`) iner.
- **b2b:** kazanan `api_param` ve `cagri_yerleri` ≥ 2 yer, ≥ 2 farklı ad → öneriye iner (öneri kaydı çağrı yerlerini taşır). b2a önce sınanır.
- **i1:** genel anahtarlarda `string_context` / alt kanal `oz_ad` adayının kanıt dizgisi S, adlandırılan işlevden başka bir işlevde de geçiyorsa (dizgi dökümündeki başvuranlar ∪ c_namer gövdelerinde `"S"` literali) aday atılır; sonraki dizgiye geçilmez (susturma gibi). Çağıran tarafına ad kuralı yazılmadı ("kural yazılıysa; yoksa yalnız çağrılan tarafı").
- **i3:** genel bir işlev anahtarının (ad `ghidra_functions.json`'da) tanım dosyası (`<ad>.c`) bu c_namer koşusunda işlenmiyor ama ad işlenen dosyalardan birinde geçiyorsa ad hiçbir yere yazılmaz (aday ve ön ad). Başvurusu olmayan tanımsız işlev (ör. `_start`) dokunulmaz. Düzeltme c_namer'da: `c_project_builder.py`'ye dokunulmadı, yama gerekmedi.
- **Belge bloğu:** öneri satırlarını `c_comment_generator` yalnız `yerel_ad_esigi = a14`'te okuyor; b2a / b2b tek başına açıkken öneri belge bloğunda görünmez (öneri dosyasında ve köken kaydında var). Yama `yamalar/B2I__c_comment_generator.py.patch` (`5bc164c1`; uygulanmadı). Ölçümde yama yok.

### I-3'ün kökü (hüküm 1'de bulundu; dosyadan)

debian/tmux, `src_iter1` (geri besleme yinelemesi yalnız değişen 164 dosyayı işler): c_namer'ın gövde ayırıcısı (`_extract_function_bodies`) tanım dosyası işlenmeyen `FUN_00164a80`'in (gerçek: günlükleme işlevi, 260 çağıran) gövdesi diye `FUN_00179360.c`'deki çok satırlı bir ÇAĞRIYI alıyor: satır `…,uStack_6c)` ile bitiyor, `;` bir sonraki satırda, imza deseni (`_SIG_TAIL_DEF`) bunu tanım sanıyor. Çağrının `"screen_reflow"` argümanı `oz_ad` kanıtı (`evidence_origin: body_literal`) olup `FUN_00164a80`'e `screen_reflow` adını veriyor; genel ad değiştirici yalnız işlenen dosyalardaki 121 çağrıyı yeniden adlandırıyor, tanım dosyası ve başlıktaki bildirim `FUN_00164a80` kalıyor; ad birleştirici adı `candidates`'e `not_in_code` ile koyuyor. Aynı örnek hem I-1 (çağıranın `__func__`'ı) hem I-3. Gövde ayırıcısının kendisi bu paketin üç kuralının dışında (onarılmadı; § Riskler).

## Ölçüm — iki kol (kapalı `s8_kapali` ↔ açık `s8_acik`, dört kural; ürünün kendi çıktısı)

Araçlar: `b2i_olc.py say` (B-2 / I-1 / I-3 sayımı, işlev adı geçişi; `ozet/b2i_K_kapali_acik.json`), `ad_bagi_olc.py dogruluk` (yerel / parametre adı, DIE başına; `ozet/dogruluk_kapali_acik.json`, `dogruluk_K_kapali.json`), `ad_bagi_olc.py islev_adi`, `s8_esitlik.py`, `ozet/esit_kapali.py`, K4P `urun_onsoz_olc.py olc --kol K4P --hedef urun --is 4` (`ozet/derle_kapali_acik.json`). Sürücü `ozet/olc.sh` (13:11 – 13:13, yük altında).

### Kapalı kol = K (bayt eşitliği; E12)

- `s8_esitlik.py` (`s8_taban_e5205d18` ↔ `s8_kapali`): Ghidra JSON 0 / 25 farklı, `.c` 0 farklı, `naming_map.json` (out, src, src_iter1) 0 / 3 farklı — **8 / 8**.
- c_namer'ın `.c` çıktısı (`src`, `src_iter1`) 8 / 8 bayt eşit. Köken kaydında fark yalnız B-2c alanı (`cagri_yerleri`) ve ürün ağacının yolu (`ngram_locals.db_dir`).
- `out/` ağacı: 7 / 8'de fark yalnız `README.md`, `report.{html,json}`, `compile_commands.json` (koşu kökü ve süre). **debian/zstd'de** ek olarak `src/analysis/algorithms.md` ve `import_thunks_part1.c`'de iki algoritma yorumu yer değiştiriyor: `reconstructed/algorithms.json`'da aynı 10 bulgu farklı sırada (eşit güvenli `xxHash64` / `xxHash32`). Bu dosya c_namer'dan önce yazılıyor (13:03:18; c_namer 13:03:44) ve kapalı ↔ açık arasında da aynı biçimde farklı: algoritma bulgu sırasının belirlenimsizliği, bu paketin değişikliği değil (ANA'nın iki tabanı `b1a76c34` ↔ `e5205d18`'de görülmemiş; ayrıca bildirilir).
- Ad doğruluğu K → kapalı: DIE başına doğru 596 kaldı, yanlış 7 414 kaldı, geçiş 0; işlev adı farkı 0.

### Ürün sayaçları (açık kol, köken kaydı `b2i.sayim`, S8, `src`)

| kural | S8 | Debian 7 | hüküm 1 (K) |
|---|---|---|---|
| b2a (öneriye inen) | 700 | 511 | 700 çelişki |
| b2b (öneriye inen; b2a'dan sonra) | 85 | 63 | 166 tutarsız (b2a ile kesişen dahil) |
| i1 (atılan aday) | 41 (`src_iter1` 42) | 27 | 41 |
| i3 sayacı (çağrıda geçip tanımı / bildirimi olmayan ürün adı, son çıktı) | **1 → 0** | 1 → 0 (debian/tmux `screen_reflow`) | 1 |

### Yerel / parametre adı (Debian 7, DIE başına, `ad_bagi_olc dogruluk`, kapalı → açık)

| | gevşek | tam |
|---|---|---|
| doğru → yanlış | **18** | 19 |
| yanlış → doğru | 9 | 2 |
| doğru → yok | 5 | 4 |
| yanlış → yok | 44 | 45 |
| yok → yanlış | 11 | 11 |
| eşlenen DIE | 8 431 → 8 391 | |

Kanal (bağ düzeyi, eşlenen / gevşek doğru): R2 `api_param` 732 / 141 (%19,3) → **267 / 86 (%32,2)**; R1 `call_context` **4 → 284** (32 doğru), R1 `call_graph_propagation` 577 / 59 → 722 / 68. Öbür R2 kanalları değişmedi.

**Okuma:** b2a / b2b R2'nin 465 eşlenen bağını (55 doğru, %12) koddan çıkarıyor, ama **R1 (`semantic_namer`) aynı parametreleri dolduruyor** (R1 eşlenen 621 → 1 046): DIE çoğu "yanlış kaldı", 18'i doğru → yanlış (R1'in yanlış adı R2'nin doğru adının yerine). Kural "hiçbir ad koda girmez" uçtan uca tutmuyor. R1-K2 K2a'nın kuralı (R2 önerisi olan parametrede R1 adayı düşer) bugün yalnız `a14`'te. Yama `yamalar/B2I__semantic_namer.py.patch` (`5d4f747c`): a14 kapalıyken yalnız `b2i_kural` taşıyan önerilerde aynı kural. Üçüncü kol bu yamayla ölçülüyor.

### İşlev adı (Debian 7, `out/naming_map.json` `mappings`, DWARF işlev adı, gevşek; K → açık)

doğru → yok **9**, yanlış → yok **16**, doğru → yanlış 0, yanlış → doğru 0 (işlev adı değişen 40, S8). İkili başına: debian/tmux doğru → yok 7 / yanlış → yok 3, debian/zstd 2 / 8, sqlite3 0 / 5, öbürleri 0. Hepsi i1 (i3'ün tek örneği `screen_reflow` son haritada zaten `candidates`'te).

**Yarı / yarı (GK-AD2 §9.1; i1'in tanımı keşif verisine bakılarak seçildi):** {coreutils, tree, htop, sqlite3}: doğru → yok 0, yanlış → yok 5; {tmux, zstd}: 9 / 11. İki yarı aynı yönü göstermiyor: tmux'ta `coklu` sınıfının çoğu satır içi kopya (`window_update_focus` ↔ `window_update_focus_2`: biri gerçek sahip, biri kopya) ve kural ikisini birden düşürüyor. i1 bu tanımla öntanım adayı DEĞİL.

### Derlenebilirlik (ölçüm kolu, K4P `--hedef urun`)

kapalı 1 945 → açık **1 945**; kazanılan 0, **düşen 0**; ikili başına sayılar ve dosya kümeleri aynı (cat 47, sort 102, tree 31, sqlite3 105, htop 157, Debian tmux 447, zstd 434, mac/tmux 622). debian/tmux'ta `screen_reflow(` geçen 121 dosya açık kolda `FUN_00164a80(` ile yazılıyor ama K4P'de kazanılan yok: o dosyalar başka hatalarla da düşüyor (tek tek incelenmedi).

## Ölçüm — üçüncü kol (`s8_acik_r1`: açık + `B2I__semantic_namer.py.patch`; ürün ağacı `urun-00638ebc-b2i-r1`, künyede config + semantic_namer yaması "kirli"; 13:14 – 13:28, 8 / 8 çıkış 0, yük 5 – 8)

Yerel / parametre adı (Debian 7, DIE başına, kapalı → açık + R1 yaması; `ozet/dogruluk_kapali_acik_r1.json`):

| | gevşek | tam |
|---|---|---|
| doğru → yanlış | **0** | 0 |
| yanlış → doğru | 0 | 0 |
| doğru → yok | **59** (R2 `api_param` 55, R1 yayılım 4) | 46 |
| yanlış → yok | **413** (R2 `api_param` 399, R1 yayılım 14) | 426 |
| yok → yanlış | 11 (R1 `call_graph_propagation`) | 11 |
| eşlenen DIE | 8 431 → 7 958 | |

Bağ düzeyi: R1 eşlenen 621 / 62 doğru → 613 / 58 (`call_context` 4 → 4); R2 7 810 / 535 → 7 345 / 480. İkili başına doğru → yok / yanlış → yok: cat 1 / 12, sort 7 / 31, tree 4 / 22, sqlite3 4 / 29, htop 6 / 50, tmux 12 / 151, zstd 25 / 118 (her ikilide aynı yön). İşlev adı (K → açık + R1): doğru → yok 9, yanlış → yok 16 (açık kolla aynı; açık ↔ açık + R1 işlev adı farkı 0). I-3 sayacı 0. K4P kapalı 1 945 → **1 945** (kazanılan 0, düşen 0).

Yamayla b2a / b2b "ad koda girmez"i uçtan uca sağlıyor: kaldırılan 472 DIE'nin 59'u doğruydu (%12,5; hüküm 1'in %12'siyle aynı). Kalan küçük yan etki: `yok → yanlış` 11 (R1 yayılımı, kaynağı değişen işlevlerde; tek tek incelenmedi).

## Ön kayıt karşılaştırması (`0c943dde`)

Ön kaydın "açık" kolu dört kural, ürün kodu `00638ebc` (yamasız). R1 yaması ön kayıttan SONRA, açık kolun ölçümü üzerine yazıldı; üçüncü kolun sayıları ayrı sütunda, hüküm yamasız kola göre.

| No | Ölçü | TAHMİN | açık (yamasız) | açık + R1 yaması | Hüküm |
|---|---|---|---|---|---|
| E1 | yerel doğru → yok | 35 – 60 | 5 | 59 | **TUTMADI** (R1 dolduruyor; yamayla 59) |
| E2 | yerel yanlış → yok | 280 – 470 | 44 | 413 | **TUTMADI** (yamayla 413) |
| E3 | yerel doğru → yanlış | 0 – 3 | **18** | 0 | **TUTMADI** (yamayla 0) |
| E4 | yerel yanlış → doğru | 0 – 3 | 9 | 0 | **TUTMADI** (yamayla 0) |
| E5 | b2a öneri sayısı (S8) | 600 – 720 | 700 | 700 | TUTTU |
| E6 | b2b öneri sayısı (S8) | 60 – 170 | 85 | 85 | TUTTU |
| E7 | işlev adı doğru → yok | 4 – 10 | 9 | 9 | TUTTU |
| E8 | işlev adı yanlış → yok | 10 – 20 | 16 | 16 | TUTTU |
| E9 | işlev adı doğru → yanlış | 0 – 2 | 0 | 0 | TUTTU |
| E10 | I-3 sayacı | 1 → 0 | 0 | 0 | TUTTU |
| E11 | K4P düşen; debian/tmux kazanılan | 0; 0 – 121 | 0; 0 | 0; 0 | TUTTU |
| E12 | kapalı ↔ K bayt eşit | 8 / 8 | ad haritası, Ghidra JSON, c_namer `.c` 8 / 8; `out/` `.c` 7 / 8 (zstd: c_namer'dan önceki algoritma bulgu sırası) | — | **KISMEN** (fark bu paketin dışında; § Kapalı kol) |
| E13 | mutant ≥ 8, hepsi ölür | ≥ 8 | 17 / 17 (ilk koşu 16 / 17) | — | TUTTU (ilk koşuda bir delik) |

## Öntanım önerisi (karar ana oturumun / Berke'nin)

- **i3: aç** (öntanım adayı). Tutarsızlık onarımı: tek örneği yanlış ad (`screen_reflow` = günlükleme işlevi), doğru → yok 0, K4P düşen 0. Bugün sayaç 1 → 0.
- **b2a + b2b: R1 yamasıyla birlikte aç** (yamasız açılmamalı: R1 boşluğu doldurup doğru → yanlış 18 üretiyor). Yamayla: 472 DIE'den ad kalkıyor, 59'u doğru (%12,5), doğru → yanlış 0. A-50 madde 3'ün yönüyle uyumlu (eşiğin altındaki ad öneri satırına); öneri satırının belge bloğunda görünmesi için `B2I__c_comment_generator.py.patch` da gerekir. Hedef seti ölçümü yapılmadı (A-50: öntanım değişikliği hedef setinden sonra Berke'ye).
- **b2c:** öntanımda çalışıyor (kayıt; ad / `.c` eşit).
- **i1: AÇMA.** Bu tanımla iki yarı aynı yönü göstermiyor; tmux'ta satır içi kopyalar nedeniyle doğru adın sahibini de düşürüyor (Debian doğru → yok 9 / yanlış → yok 16). Gerekirse "sahip ↔ kopya" ayrımı (ör. dizgi işlevin `__func__` konumunda mı, satır içi gövde sınırı) ayrı ön kayıtla. GK-VA1'in örneği (`screen_reflow`) i3 tarafından zaten kapanıyor.

## Yamalar (uygulanmadı; `git apply --check` geçiyor)

- `docs/arge/2026-11-23_dalga1/yamalar/B2I__config.py.patch` — `binary_reconstruction.b2i_kurallari: list[str]` (öntanım boş).
- `B2I__semantic_namer.py.patch` (`5d4f747c`) — a14 kapalıyken b2a / b2b önerisi olan parametrede R1 aday üretmez. Yamalı ağaçta R1-K / R1-K2 / GK-AD4 / B2I sınamaları 100 geçti; yama için kendi sınaması YOK (uygulanınca eklenmeli: b2i açık + a14 kapalı + R2 önerisi olan parametre → R1 adayı düşer, `r2_onceligi` sayacı).
- `B2I__c_comment_generator.py.patch` (`5bc164c1`) — belge bloğu b2a / b2b önerilerini de okur. Ölçülmedi.
- `c_project_builder.py` yaması gerekmedi (I-3 c_namer'da çözüldü).

## Riskler ve açık noktalar

- **Gövde ayırıcısı kusuru onarılmadı:** `_extract_function_bodies` tanımı işlenmeyen işlev için çok satırlı bir çağrıyı tanım sanıyor (I-3'ün kökü). i3 adın yalnız çağrılara yazılmasını engelliyor ama yanlış gövde öbür stratejilere de girdi olabilir. Ayrı paket önerisi: `_SIG_TAIL_DEF` sonraki satırda `;` görürse tanım değildir.
- **R1 dolgusu genel bir desen:** R2'nin adını kaldıran her kural (B-3, GK-AD4 dışı) R1'in o parametreyi doldurmasına yol açar; ad hattı kapısı R1 + R2 birlikte ölçülmeli (bu paket ilk kolda bunu kaçırdı, ölçüm yakaladı).
- **Algoritma bulgu sırası belirlenimsiz** (debian/zstd; `algorithms.json` eşit güvenli bulgular): ANA'nın iki tabanında görülmemiş, bu koşuların ikisinde de var. Bayt eşitlik kabullerini etkileyebilir; ayrı bildirilir.
- b2b'nin ürün tanımı (c_namer gövdesi, imza satırı dahil) ölçümünkinden (Ghidra ham gövdesi, `{` sonrası) farklı olabilir: hüküm 1'de 166 tutarsız, ürün 85'ini (b2a'dan sonra kalanı) indirdi; kesişim ayrıca sayılmadı.
- Kod commit'leri gönderimin istediği gibi kural başına ayrı değil (tek commit `00638ebc`).
- Sınama ağaçları künyede "kirli" (config ve semantic_namer yaması çalışma ağacında); ürün kodu commit `00638ebc` (sonraki kod commit'leri `dbd24b48` davranışı aynı satır düzeni, `33d43584` / `014d35a7` sınama ve ölçüm).

## Mutasyon ve testler

- `scripts/measurement/mutation_specs_b2i.json`: 17 mutant, **17 / 17 öldü** (ilk koşu 16 / 17; `b2i_b2b_kazanan_sinamasi_yok` hayatta kaldı, sınama eklendi `33d43584`, yeniden koşuda öldü). Bitince `git status` temiz. `mutation_specs_gk_ad4.json` yeniden: 28 / 28.
- Eski tanımlarda c_namer'a bakan `find`'lar: hepsi tekil (benim satırım `gkad4_rakip_secimi` ile çakışıyordu; benim satırım değiştirildi). `mutation_specs_p05b.json` `p05b_k2_macho_onek_yok` (semantic_namer; bu paketin dosyası değil) `find` main'de de 2 kez geçiyor — dokunulmadı, bildirilir.
- Yeni sınamalar: `tests/test_b2i_kurallar.py` 31, `tests/test_b2i_olc.py` 3. Bayatlayan: `tests/test_c_namer_provenance.py::test_provenance_file_schema` (izinli alanlara `cagri_yerleri`) ve aynı dosyadaki `_entry` yardımcısı (runners_up kıyası).
- İlgili sınamalar (c_namer / köken kaydı anan 97 dosya): 2 729 geçti. **Tam takım** (kod `014d35a7`, yamasız): **14 412 geçti / 76 atlandı / 0 kaldı** (871 sn, yük altında).

## Commit'ler

`a92f9339` ilerleme açıldı · `0c943dde` ön kayıt + `b2i_olc.py` · `00638ebc` kurallar + B-2c + sınamalar + config yaması · `dbd24b48` mutasyon tanımı · `a180cfff` ilerleme · `5bc164c1` c_comment_generator yaması · `33d43584` b2b sınaması · `014d35a7` ölçüm betiği + sınamaları · `53b4828a` ilerleme · `5d4f747c` semantic_namer yaması · `5dc2135f`, `c8a0dcbd` ilerleme / iki kol ölçümü · (bu bölüm ayrı commit).

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/B2I/`: `s8_kapali`, `s8_acik`, `s8_acik_r1` (S8 kolları), `olcum/` (K4P), `olc/` (ad dökümü), `ozet/` (özetler, günlükler, betikler: `kos_urun.sh`, `olc.sh`, `olc_r1.sh`, `derle.sh`, `derle_kiyas.py`, `esit_kapali.py`; künyeler `ozet/kunye/`). Ürün ağaçları `~/karadul_olcum/urun-00638ebc` (kapalı), `urun-00638ebc-b2i` (+ config yaması), `urun-00638ebc-b2i-r1` (+ config + semantic_namer yaması).

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/B2I/`: yalnız `ozet/` kaldı (1,1 MB); en çok ≈ 3,8 GB'a çıkmıştı (silindi).
- Ürün ağaçları (silinmedi; her biri ≈ 73 MB, bağlar dahil değil): `~/karadul_olcum/urun-00638ebc`, `urun-00638ebc-b2i` (config yaması uygulanmış), `urun-00638ebc-b2i-r1` (config + semantic_namer yaması uygulanmış); üçünde de altı veri bağı. `git worktree` kaydı ana depoda.
- Worktree'deki veri bağları (izlenmeyen, silinmedi): `vendor`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`.
- Scratchpad: `b2i_*` küçük betikler ve iki yama çalışma kopyası (< 2 MB).

## PAKET BİTTİ
