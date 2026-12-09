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
