# T-3b — T-3'ün kalanları: bilinmeyen kip hatası, `_TYPE_SIZES["undefined"]`, `undefined4` işareti, `undefined8` bağlama göre — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T3b.md` (Opus). **Taban:** main `88d47bc6` (`--ff-only`; ürün kodu `b1a76c34` ile aynı). **Sert son:** 11:45 (kalem 4'e 10:45'ten sonra başlanmaz). Başlangıç 10:08; `uptime` 10:11 yük 3,39 / 5,81 / 7,94. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/T3b/`. K kolu `ANA/s8_taban_b1a76c34`; `genislik` kolu ana oturumun `ANA/dogrulama/t3_genislik/s8_A`'sı (analiz `ANA_olc/t3_genislik_1209/`; yeniden koşulmadı).

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti (10:12) |
| 2 | Kalem 1: bilinmeyen kip hatası | bitti, `06ef4244` (10:20) |
| 3 | Kalem 2: `_TYPE_SIZES["undefined"]` | bitti, `e23a7c6f` (10:19) |
| 4 | Ön kayıt | bitti, **`0b177867`** (10:20; ölçümden önce) |
| 5 | Kalem 3: `undefined4` → `uint32_t` | bitti, **kabul** (kod `28919ad9`; oynatma, derleme, nesne, K2, S8 ürün koşusu, ad hattı kapısı) |
| 6 | Kalem 4: `undefined8` bağlama göre | uygulanmadı; yalnız önce say (keşif, 10:31): kural S8'de **0** bildirimde ateşlerdi (aşağıda) |
| 7 | Mutasyon | bitti (10:42): `mutation_specs_t3b.json` **10 / 10** öldü; `mutation_specs_t3.json` (iki `find` güncellendi) **10 / 10**; `git diff` temiz |
| 8 | Tam takım | bitti (10:40): **14 181 geçti / 76 atlandı / 1 kaldı** (823,5 sn; `4426e83e`, yamasız; yük altında: başta 24,9 / 18,1 / 14,2, sonda 12,4 / 11,3 / 12,4); kalan 1 bu paketle ilgisiz (aşağıda) |
| 9 | Kapanış ve temizlik | bitti (11:06) |

## Kalem 2 — önce say (keşif; Ghidra'sız; kod değişmeden)

`_TYPE_SIZES`'ı okuyan yerler (`c_type_recoverer.py`, `88d47bc6`):

| Yer | `"undefined"` değerini okur mu | Not |
|---|---|---|
| `_same_width` | **hayır** | eski taraf kendi tablosundan (`"undefined": 1`), yeni taraf `new == "undefined"` dalında 1; `_TYPE_SIZES.get` bu değere hiç ulaşmaz. T-3'ün "2a katmanı düz `undefined`'a 8 baytlık tip yazabilir" notu bugünkü kodda tutmuyor: `_same_width("undefined", "uint64_t")` False |
| `_offset_scale` | hayır | `undefined` `_BYTE_POINTEES` kümesinde: tabloya ulaşmadan 1 döner (sonraki `pointee != "undefined"` koşulu ölü kod) |
| `_get_type_size` ← `_merge_parse_result` | **evet** | `*(undefined *)(taban + N)` erişiminin alan boyu (yapı adayı; çakışma işareti) |
| `_load_ghidra_types` | **evet** | Ghidra yapı üyesinin tipi `undefined` ve `size <= 0` ise |
| 2b çağrı çizgesi (`undefined4` parametresi) | okur, sonucu etkilemez | yalnız `== 4` sınanıyor; 8 de 1 de 4 değil |

S8 ateşleme (`ANA/s8_taban_b1a76c34`; betik `T3b/ozet/undefined_boyut_say.py`, döküm `T3b/ozet/olcum/undefined_boyut_say_K.json`): ayrıştırılan 33 057 alan erişiminin **0**'ı `*(undefined *)(taban + N)`; Ghidra'nın 1 596 yapı üyesinin **0**'ı düz `undefined`. Metinle sağlama: `src`'de `*(undefined *)(x + N)` biçimi 0. **S8'de ateşleme 0** (T-3'ün "0" sayısı tuttu; okuyan yol sayısı 2).

## Kalem 1 — bilinmeyen kip hatası (bitti, `06ef4244`)

`tip_esleme_kipi` artık `xtride_typer.tip_kapisi_kipi` ile aynı sözleşmede: alan yoksa ya da değer dizgi değilse (yamasız ağaç, `Mock` ayar) `eski`; bilinmeyen dizgi `ValueError("binary_reconstruction.tip_esleme: bilinmeyen değer …")`. Önce: uyarı + `eski`. Sınama `tests/test_t3b_kip_hatasi.py` (12; ürün yolu `_propagate_types_v2`'de hata dahil). Bayatlayan: `tests/test_t3_tip_esleme.py::test_kip_okuyucu_gecersiz_degerde_eski_ve_uyari` → `test_kip_okuyucu_gecersiz_degerde_hata`.

## Kalem 2 — `_TYPE_SIZES["undefined"]` 8 → 1, `eski` kipe bağlı (bitti)

- Tablo `types.h` ile tutarlı: `_TYPE_SIZES["undefined"] = 1`. Değeri okuyan iki yol (`_get_type_size` ← `_merge_parse_result`; `_load_ghidra_types`) kipin tablosunu kullanır: `tip_boyutlari(kip)`; `eski`'de `_ESKI_BOYUT_DUZELTMESI = {"undefined": 8}` geri yazılır, öbür kiplerde 1.
- **Neden kipe bağlı:** iki yol da yapı tarafında (alan erişiminin boyu ve aynı ofsette farklı genişlik → çakışma işareti; Ghidra yapı üyesinin boyu). S8'de ateşleme 0, ama başka girdide `*(undefined *)(p + N)` ya da boyu verilmemiş `undefined` üye yapı adayı dosyasını değiştirebilir: bayrak kapalıyken bayt eşitlik her girdide tutsun diye `eski`'de eski değer.
- **Hangi kipte etkili:** `genislik` (ve kalem 3'ün yeni kipi). Gerekçe: aynı kip düz `undefined`'ı kod metninde `uint8_t` (1 bayt) yazıyor; yapı tarafının aynı belirteci 8 bayt sayması o kipte kendi içinde çelişki olur.
- **Etki (S8):** iki yolun ateşlemesi 0 → `genislik` kipinin S8 çıktısı bu kalemle değişmez (ölçüm: sayım; ürün koşusu gerekmez). `eski` kipte tablo bayt bayt eskisi (sınama).
- Sınama `tests/test_t3b_tip_boyutu.py` (13): tablo, kip tabloları, `_get_type_size`, alan erişimi boyu ve çakışma kipe göre, Ghidra yapı üyesi kipe göre, `_same_width` / `_offset_scale` değişmez.

## Kalem 3 — `genislik_isaret` (sürüyor)

**Kod (`28919ad9`):** yeni kip `genislik_isaret` = `genislik` + `_ISARET_DUZELTMESI = {"undefined4": "uint32_t"}`; `eski` ve `genislik`'in eşlemesi değişmez (seçimin gerekçesi ön kayıtta). Sınama `tests/test_t3b_isaret.py` (9). Bayatlayan `tests/test_t3_tip_esleme.py::test_kipler_ve_ontanim` (kip listesi üçe çıktı). Yama `docs/arge/2026-11-23_dalga1/yamalar/T3b__config.py.patch` (yalnız açıklama; alan var), `git apply --check` geçti. Bayatlayan mutant `find`'ları (`mutation_specs_t3.json`): `t3_gecersiz_denetimi_yok` (kalem 1: uyarı → hata), `t3_kip_listesi_eksik` (kip listesi üç; eski `find` yeni satırın öneki kaldığı için mutant sözdizimi hatasıyla "ölürdü").

**Oynatma (10:23; Ghidra'sız; kök `ANA/dogrulama/t3_genislik/s8_A` = ürünün kendi `genislik` çıktısı; gölge `T3b/oynat_isaret/`; günlük `T3b/ozet/oynat_isaret.log`):** `undefined4` geçişinin `typed`'da 10 971'i, son çıktıda **10 970'i** `int32_t` → `uint32_t` (hizalanamayan 1; 2 322 dosya). "Başka adım" 1 045 = düz `undefined`'ın 980'i (bu kökte zaten `uint8_t`) + başka adımın yazdığı tipler.

**Derlenebilirlik (ölçüm kolu, `--hedef urun`; 10:28; `--is 3`, yük 14 – 20):** önce `ANA_olc/t3_genislik_1209/derle_A` (ürünün `genislik` çıktısı), sonra `T3b/derle_isaret_oynat/`. **K4P 1 945 → 1 945, K5P 2 869 → 2 869; düşen 0, kazanılan 0**; sekiz ikilinin sekizinde ikili başına sayı aynı (`T3b/ozet/olcum/derle_kiyas_isaret_oynat.json`).

**Nesne kodu (K2 profili; 10:30; `undefined4` geçen ve iki kolda derlenen dosyalar, `say` kaydından):** K4P 377 işlevin 369'u bayt eşit, **8 farklı**; yalnız K5P'de derlenen 232 işlevin 212'si bayt eşit, **20 farklı** → **28 işlev** (%95,4 bayt eşit). Komut farkı (`nesne_komut_farki.py`): `ldrsw` → `ldr` 25, `sxtw` → `mov` 4, `sxtw` → yok 3, yok → `mov` 2, `ldpsw` → `ldp` 1, `ldpsw ldrsw` → `ldp sxtw ldr` 1, **`cmp; b.lt` → `cmn; b.hi` 1** (işaretli karşılaştırma işaretsize döndü). Sayılar T-3'ün keşfiyle (taban `21583a47`, düz `undefined` eski) birebir aynı: işaret farkı düz `undefined`'ın genişlik onarımından bağımsız.

**K2 (main'in `oykun.py`'si, `donusum_olc.py k2`, kuyruktan; 10:32 – 10:37, 307 sn, yük altında; imza `d0b156a695c67539`; `T3b/ozet/olcum/k2_isaret_oynat.json`):** nesnesi farklı 28 işlev, önce (`genislik` nesnesi ↔ özgün) ve sonra (`genislik_isaret` nesnesi ↔ özgün). Toplam: `fark_yok` **1 → 11**, `fark_var_arayuz` 25 → 16, `fark_var` **1 → 1**, hükümsüz 1 → 0. İşlev işlev: `fark_var_arayuz` → `fark_yok` **10**, `fark_var_arayuz` → `fark_var_arayuz` 15, hükümsüz → `fark_var_arayuz` 1 (zstd `FUN_001888d0`; önce "değişmez veri kopyası gözlenebilire ulaştı"), `fark_yok` → `fark_yok` 1, `fark_var` → `fark_var` 1 (mac/tmux `tty_clear_line`, kanal a; iki kolda aynı). **Kötüleşen 0; `fark_var` artışı 0.** Kanal: önce b 23 / d 2 / a 1, sonra b 12 / d 4 / a 1. Hüküm imzası T-3'ün ön kayıt dışı keşfininkiyle (`k2_isaret`, taban `21583a47`) aynı: işaret değişiminin K2 etkisi düz `undefined` satırından bağımsız ve iki koşuda birebir.

**İsabet (DWARF; T-1'in yargıları, yeniden sayıldı 10:33):** `undefined4` yargısı 176 (sınıf: tamsayı 150, yapı 15, işaretçi 9, dizi 2); DWARF tamsayıları 4:u **110**, 4:s 39, 8:s 1. `int32_t` tam doğru 39 / 176; `uint32_t` ile tam doğru **110 / 176** (çıkarsanan: aynı yargılar, tip `uint32_t`; ürün koşusundan yeniden yargılanmadı).

**Ürün koşusu (küçük sınama):** `urun-28919ad9` (bu dalın `28919ad9`'u; altı bağ; künyede `kirli: []`, `isci_koku` = `urun-28919ad9`), `karadul.yaml` ile `tip_esleme: genislik_isaret`. cat 10:23'te bitti: `typed`'da `uint32_t` 53, `int32_t` 0 (kip ürüne ulaşıyor). Öbür yedi ikili kuyrukta (yük 14 – 20). **Bekleniyor:** derleme ~10:35; nesne + K2 ~10:50; ürün koşusu (kuyruğa bağlı) 11:30 civarı — bitmeyen ikililer kapanışta "ölçülmedi".

## Kalem 4 — `undefined8` bağlama göre: önce say (keşif; kural uygulanmadı)

Betik `T3b/ozet/u8_taban_say.py` (S8 `src`, `ANA/s8_taban_b1a76c34`; T-1'in DWARF yargıları `T1/ozet/olcum/isabet_T0_debian_v2_yargi.json`), döküm `T3b/ozet/olcum/u8_taban_say_K.json`. Sınıflayıcı yapay satırlarda sınandı (`*(int *)(v + 8)`, `*(undefined8 *)v` → taban; `v = …` → tanım; `f(v)` → başka).

- S8'de `undefined8` bildirimi **7 308** (yerel 5 076, parametre 2 232). `*(T *)(v + k)` / `*(T *)v` tabanı olarak kullanılan: **0**. Sınıf: taban değil 6 841, kullanım yok 467 (parametre).
- Neden (örnekler): Ghidra taban olarak kullandığı değişkeni zaten `long` / `T *` yazıyor (`*(long *)(lVar4 + …)`, `*(…)(param_1 + …)`); `undefined8` kalan değişkenler çağrı dönüşünü bir sonraki çağrıya taşıyor (`uVar4 = FUN_0010cdc0(); __fprintf_chk(…, uVar4);`).
- DWARF (Debian 7; `undefined8` yargısı 576, sınıf doğru 70): bugünkü S8 `src`'yle (ikili, işlev, ad) eşleşen 474'ün **474'ü "taban değil"** (DWARF işaretçi 305, yapı 87, tamsayı 58, dizi 23, kayan 1); eşleşmeyen 102 (T0 ile bugünkü ad farkı).
- **Hüküm (çıkarsanan):** tanımlanan kural S8'de hiçbir bildirime dokunmaz → isabet 70 / 574 değişmez; ön kayıttaki D1 aralığı (150 – 320) bu kuralla ulaşılamaz. DWARF işaretçilerin çoğu çağrı argümanı / dönüşü olarak taşınıyor: bunları işaretçiye çevirmek çağrılan işlevin imzasından gelen kanıt ister (bildirim ↔ imza; S-2 / GK-V2 alanı), bağlam kuralından değil. Kural uygulanmadı (saat ve bu sayım); D1 – D3 ölçülmedi.

## Tam takım ve mutasyon

- **Tam takım** (`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, `4426e83e` = son ürün kodu, config yaması uygulanmadan; günlük `T3b/ozet/tam_takim.log`): **14 181 geçti, 76 atlandı, 152 seçilmedi, 1 kaldı** (823,5 sn, yük altında). Kalan: `tests/test_struct_parallel_solve.py::test_solve_parallel_deterministic` (`cand_direct_a8_s8` ≠ `cand_direct_a2_s8`: paralel çözümde aday adı). Bu paketle ilgisiz: sınama `karadul.computation.struct_recovery`'yi kullanıyor, `c_type_recoverer`'a ve `tip_esleme`'ye dokunmuyor; tek başına dosya 15 / 15, sınama 4 / 4 koşuda geçti → yük altında paralel belirlenimsizlik. (Taban sayısı `b1a76c34`'te 14 097 / 77 / 0; main o günden beri K-E, R1-K2 sınamalarıyla büyüdü.)
- **Mutasyon:** `scripts/measurement/mutation_specs_t3b.json` M1 – M10 hepsi öldü (`T3b/ozet/mutasyon_t3b.log`); T-3'ün takımı bayatlayan iki `find` düzeltildikten sonra 10 / 10 (`mutasyon_t3.log`). T-3'ün `t3_isci_ustune_yazmaz` mutantında `find` ile `replace` aynı uzunlukta (T-3'ten kalma; dokunulmadı, `PYTHONDONTWRITEBYTECODE=1` ile koşuldu).

## Bekleme (10:44)

- S8 ürün koşusu `genislik_isaret` (`T3b/s8_isaret/`): 6 / 8 bitti (cat 10:23 … Debian tmux 10:41), zstd sürüyor, sonra mac/tmux; **tahmini bitiş 10:55**. Ardından `T3b/ozet/urun_olc.sh` (eşitlik, `say`, `kol_fark`, oynatma ↔ ürün, ad hattı kapısı, K4P / K5P; ~12 dk).
- S8 ürün koşusu `eski` (bayt eşitlik kolu; aynı ürün ağacı `urun-28919ad9`; `T3b/s8_eski/`) 10:43'te kuyruğa girdi; **tahmini bitiş 11:15 – 11:25** (kuyruğa bağlı). Ardından `s8_esitlik.py` (`ANA/s8_taban_b1a76c34` ↔ `T3b/s8_eski`). 11:35'te bitmeyen ikililer "ölçülmedi" yazılır.

## Kalem 3 — ürün koşusu (S8, `genislik_isaret`; `urun-28919ad9`; 10:23 – 10:49, 8 / 8 çıkış 0; yük altında)

Önce = ana oturumun `ANA/dogrulama/t3_genislik/s8_A`'sı (`urun-b1a76c34`, `genislik`). Betik `T3b/ozet/urun_olc.sh`, günlük `urun_olc.log`.

- **Ghidra çıktısı ve ad haritaları (`s8_esitlik`, `s8_A` ↔ `s8_isaret`):** 8 / 8 ikilide JSON 0, decompile `.c` 0, `naming_map` 0 fark (bu kez zstd `FUN_001063c0` belirlenimsizliği de yok).
- **`undefined4` (ürünün kendi çıktısı, `say`):** `src` 11 023 geçiş; `typed`'da önce `int32_t` 10 971 + başka adım `uint32_t` 50 + `int` 1 + `uint` 1 → sonra **`uint32_t` 11 021**, `int` 1, `uint` 1, `int32_t` **0**. `types.h`'den işareti farklı geçiş **10 971 → 0**. Düz `undefined` satırı değişmedi (980 / 980 `uint8_t`).
- **Belirteç düzeyi fark (`kol_fark`):** `src` 10 316 / 10 316 eşit; `typed` 2 323 dosya, fark türü **yalnız `int32_t → uint32_t`** (10 972); son çıktı 2 395 dosya, `int32_t → uint32_t` 11 783 (başlık bildirimleri dahil) + 1 dosyada yalnız boşluk / kod dışı fark (araç ayrıntı dökmüyor; doğrulanmadı).
- **Oynatma ↔ ürün (`kiyasla`, `typed`):** 10 315 / 10 316 dosya bayt eşit; tek fark zstd `FUN_001063c0` `local_160` (oynatmanın hizalayamadığı 1 geçiş; ürün orada da `uint32_t` yazıyor). Oynatmanın derleme / nesne / K2 sonuçları bu tek belirteç dışında ürüne aynen geçer.
- **Ad hattı kapısı (`ad_bagi_olc.py`, `s8_A` ↔ `s8_isaret`):** `yapisal` korundu 23 132, belirsiz 15 500, kaydı / adı değişti / düştü / eklendi **0**; `islev_adi` değişen işlev adı **0**; `dogruluk` (Debian 7) K ve E birebir aynı (8 431 eşlenen; gevşek doğru 597, tam 230; geçiş yalnız `dogru_kaldi` / `yanlis_kaldi`) → **doğru → yanlış 0**.
- **Derlenebilirlik (ürünün kendi çıktısı, `--hedef urun`; 10:55 – 10:57; `T3b/derle_urun_isaret/`):** **K4P 1 945 → 1 945, K5P 2 869 → 2 869; düşen 0, kazanılan 0**; sekiz ikilinin sekizinde ikili başına aynı (`derle_kiyas_urun_isaret.json`). Oynatmanın hizalayamadığı tek belirtecin dosyası (zstd `FUN_001063c0`) iki kolda da derlenmiyor (K hatası K4P 1 919, K5P 1 796): nesne ve K2 sonuçları ürüne aynen geçer.

### Ön kayıtla kıyas (`0b177867`)

| # | Beklenti (TAHMİN) | Ölçülen | Hüküm |
|---|---|---|---|
| C1 | `undefined4` → `uint32_t` 10 700 – 10 971 | oynatma: son çıktı 10 970 (hizalanamayan 1); ürün: `typed` 10 971 (`int32_t` 10 971 → 0) | **tuttu** |
| C2 | K4P 1 943 – 1 950; düşen 0 | ürün ve oynatma: 1 945 → 1 945; düşen 0, kazanılan 0 | **tuttu** |
| C3 | K5P 2 867 – 2 875; düşen 0 | ürün ve oynatma: 2 869 → 2 869; düşen 0, kazanılan 0 | **tuttu** |
| C4 | nesne farkı 20 – 36 işlev; ≥ %90 bayt eşit | 28 işlev (K4P 8, K5P 20); 581 / 609 = %95,4 bayt eşit | tuttu |
| C5 | `fark_yok` artışı 6 – 14; `fark_var` artışı 0; kötüleşen 0 | `fark_yok` 1 → 11 (+10); `fark_var` 1 → 1; kötüleşen 0 | **tuttu** |
| C6 | değişen işlev adı 0 – 5; doğru → yanlış 0 – 2 | 0; 0 (`yapisal` değişim 0) | tuttu |
| C7 | `eski` / `genislik` eşlemesi değişmez | sınama (`test_eski_ve_genislik_degismez`; mutant M9 öldü) | tuttu |
| C8 | `uint32_t` tam 110 / 176 (T-3 sayımı) | yeniden sayıldı: 110 / 176 (çıkarsanan; ürün koşusundan yeniden yargılanmadı) | tuttu |

**Karar ölçütü:** K2'de kötüleşen 0 ✓, K4P / K5P düşen 0 ✓ (ürünün kendi çıktısında ve oynatmada) → **kalem 3 kabul** (bayrak arkasında, öntanım `eski`).

## Bayt eşitliği (E1, E2)

- **E1 — `eski` kip (bu dalın ürünü `urun-28919ad9`, `tip_esleme: eski`; S8 10:43 – 11:03, 8 / 8 çıkış 0; `T3b/ozet/eski_olc.sh`):** `ANA/s8_taban_b1a76c34` ↔ `T3b/s8_eski`: `s8_esitlik` 8 / 8 ikilide JSON, decompile `.c`, `naming_map` 0 fark; `src` **10 316 / 10 316**, `typed` **10 316 / 10 316**, son çıktı (`out`, `.c` / `.h`) **7 316 / 7 316** bayt eşit; yapı adayı dosyaları (`types_candidates.txt`) 11 / 11 eşit. **Tuttu.**
- **E2 — kalem 2 `genislik` ailesinde:** `genislik_isaret` ürün koşusu (1 baytlık tabloyla) ↔ `s8_A` farkı yalnız `int32_t → uint32_t` (`kol_fark`): kalem 2 S8 çıktısını değiştirmedi. **Tuttu.**

## Kapanış

**İlk satır:** ürünün kendi çıktısıyla (S8, `urun-28919ad9`, `genislik` → `genislik_isaret`) K4P **1 945 → 1 945**, K5P **2 869 → 2 869** (düşen 0, kazanılan 0); yeniden oynatmayla aynı. K2 (nesnesi değişen 28 işlev): `fark_var_arayuz` → `fark_yok` **10**, kötüleşen **0**, `fark_var` 1 → 1.

| Kalem | Hüküm | Commit |
|---|---|---|
| 1 bilinmeyen kip hatası | **kabul** (sınamayla gösterildi) | `06ef4244` |
| 2 `_TYPE_SIZES["undefined"]` 8 → 1, `eski`'de 8 | **kabul** (S8 ateşleme 0; `eski` bayt eşit, aşağıda) | `e23a7c6f` |
| 3 `genislik_isaret` (`undefined4` → `uint32_t`) | **kabul** (ön kayıt ölçütü: kötüleşen 0, düşen 0) | `28919ad9` |
| 4 `undefined8` bağlama göre | **uygulanmadı**: önce say kuralın S8'de 0 bildirime dokunacağını gösterdi; DWARF işaretçilerin kanıtı çağrı imzasında | — |

**Öntanım önerisi:** `tip_esleme` öntanımı ana oturumun kararı. Ölçüme göre `genislik_isaret`, `genislik`in üstüne yalnız işaret değişimini ekliyor ve hiçbir ölçütte geriye gitmiyor (derlenebilirlik aynı, K2 kötüleşen 0 / iyileşen 10, ad hattı 0, DWARF tam isabeti 39 → 110 / 176). `genislik` öntanımda açılırsa `genislik_isaret`in de açılmasını öneririm; ayrı adım isteniyorsa önce `genislik`, sonra `genislik_isaret`.

**Riskler / doğrulanmayan:**
- İşaret değişimi 28 işlevde nesne kodunu değiştiriyor; birinde karşılaştırma işaretli → işaretsiz döndü (`cmp; b.lt` → `cmn; b.hi`). K2 bu 28 işlevin 15'inde arayüz kanalında (`fark_var_arayuz`, b / d) kalıyor: arayüz bilinmeden kesin değil. 1 işlev (zstd `FUN_001888d0`) önce hükümsüzdü, sonra `fark_var_arayuz`.
- İsabet (39 → 110 / 176) T-1'in DWARF yargılarından çıkarsandı; ürün çıktısı ayrıca yargılanmadı.
- Kalem 1: geçersiz `tip_esleme` değeri artık tip adımını hatayla durdurur (önce sessizce `eski`). `karadul.yaml`'da yazım hatası olan bir kullanıcı bunu görür; istenen davranış bu (öbür bayraklar gibi).
- Kalem 2'nin iki okuma yolu S8'de hiç ateşlemedi: 1 baytlık değerin yapı adayı üzerindeki etkisi ölçülmedi (yalnız sınamayla).
- Tam takımda 1 kalan (`test_struct_parallel_solve::test_solve_parallel_deterministic`) bu paketle ilgisiz; yük altında paralel belirlenimsizlik. Ayrıca bakılmalı.
- T-3'ün `t3_isci_ustune_yazmaz` mutantında `find` / `replace` aynı uzunlukta (T-3'ten kalma).
- `check-consistency` kancası `STRUCT_CANDIDATES_FILENAME` için `c_type_recoverer.py` ↔ `struct_recovery.py` tutarsızlığı bildiriyor (eskiden kalma, bu paketin dosya listesi dışında; dokunulmadı).

**Commit'ler:** `3cd6f200` (ilerleme), `06ef4244` (kalem 1), `e23a7c6f` (kalem 2), **`0b177867` (ön kayıt)**, `28919ad9` (kalem 3 + yama), `4426e83e` (mutant tanımları), `fba3df62`, `070fcf6f`, `89dc94a6`, `0006397c`, `609121e6`, `5bde0651`, `d96b1289` ve bu kapanış (belge).

**Yama:** `docs/arge/2026-11-23_dalga1/yamalar/T3b__config.py.patch` (yalnız `tip_esleme` açıklaması; yeni alan yok; `git apply --check` geçti). Kod alanı `getattr` ile okuyor; sınamalar yamasız ağaçta geçti.

**Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/T3b/`. **Temizlik (11:05):** `ozet/` dışındaki ara ürünler tek komutla silindi (iki S8 ürün koşusu `s8_isaret` ≈ 1,2 GB ve `s8_eski` ≈ 0,6 GB, oynatma kökü `oynat_isaret` 135 MB, iki derleme kökü ≈ 253 MB, nesne kökü 5 MB; `diskutil` dolu alan 699,9 → 696,8 GB, öbür ajanlar aynı anda yazıyor). Kalan `ozet/` ≈ 42 MB: `olcum/` (özet ve döküm JSON'ları), `kunye/` (iki ürün koşusunun `kosu_kunyesi.json`'ı, ilerleme, yük, derleme özetleri, oynatma özeti), günlükler, betikler (`kos_s8_isaret.sh`, `kos_s8_eski.sh`, `derle_olc.sh`, `isaret_olc.sh`, `urun_olc.sh`, `eski_olc.sh`, `undefined_boyut_say.py`, `u8_taban_say.py`, `nesne_komut_farki.py`, `k2_gecis.py`). Ürün ağacı `~/karadul_olcum/urun-28919ad9` (≈ 72 MB; altı bağ; temiz) bırakıldı (ORTAK §6: ağaçlar silinmez).

## PAKET BİTTİ
