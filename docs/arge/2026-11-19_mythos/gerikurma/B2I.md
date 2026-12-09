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
| 6 | S8 iki kol | bitti: kapalı 12:51 – 13:09:47, açık 12:51 – 13:10 (8 / 8 çıkış 0; yük altında 8 – 17). Üçüncü kol `acik_r1` (açık + `semantic_namer` yaması) 13:20'de başladı, **beklenen bitiş 13:40 – 13:50** |
| 7 | Ölçüm | iki kol bitti (aşağıda); üçüncü kol bekleniyor |
| 8 | Mutasyon | bitti: **17 / 17 öldü** (ilk koşu 16 / 17: `b2i_b2b_kazanan_sinamasi_yok` hayatta; sınama eklendi `33d43584`, yeniden koşuda öldü). GK-AD4'ün tanımı yeniden koşuldu: 28 / 28 (c_namer'a dokunan eski tanımlarda bayatlayan `find` yok; `gkad4_rakip_secimi`'nin metni benim satırımla çakışıyordu, benim satırım değiştirildi) |
| 9 | Tam takım | bitti: **14 412 geçti / 76 atlandı / 0 kaldı** (871 sn; kod `014d35a7`, yamasız; yük altında 14,7 → 8,0) |
| 10 | Kapanış | bekliyor |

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
