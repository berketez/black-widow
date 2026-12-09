# S-2d — dönüş daraltmasında kalan sınıflar (dar boy, sort q0), A6'nın tek ağaçtan temiz koşusu ve P-a2'nin tip bedeli — ilerleme

## Devam (ana oturum kararı: acik_donus = A5 + Q')

**Karar (koordinatörün iletisi, 10:12):** `acik_donus` = A5 + Q' (A6q); D ayrı değere (`acik_donus_d` = A5 + Q' + D; ölçüm ve geçiş 3 için); `acik_donus_s2c` = A5 aynen; bilinmeyen değer hatası korunur. A6q'nun tek ağaçtan, tek kökten S8 koşusu (K = `ANA/s8_taban_b1a76c34`); önce küçük sınama (cat + htop); `kapali` bayt eşitliği koşulmaz (ana oturum gün sonunda). Sert son 11:30.

| Sıra | Kalem | Durum |
|---|---|---|
| D1 | Değer düzeni + sınamalar + config yaması | bitti, `129c3de0` (10:13) |
| D2 | Mutasyon (s2d, s2c, s2, s2b, s1) + tam takım | mutasyon bitti 10:14–10:21: **106 / 106 öldü** (s2d 23 / 23, s2c 25 / 25, s2 20 / 20, s2b 26 / 26, s1 12 / 12; sonra `git status` temiz; gk_as1 / gk_as2 / gk_c3'ün dosya satırlarına dokunulmadı, bayat `find` yok: yeniden koşulmadı). Tam takım (yamasız, kod `129c3de0`) 10:21–10:34: **14 150 geçti / 76 atlandı / 0 kaldı** (801,8 sn, yük altında 19 → 11; `ozet/tam_takim_devam.log`) |
| D3 | A6q S8 (ürün ağacı `~/karadul_olcum/urun-129c3de0`, kök `S2d/s8_A6q`) | koşu 10:14–10:37 (8 / 8 çıkış 0; cat, htop önce — küçük sınama tuttu), ölçüm `ozet/analiz_devam.sh` 10:37–10:46; K2 listeleri 10:46; ara ürün silindi 10:46 |
| D4 | K'nın (b1a76c34) ürün yeniden oynatması | bitti 10:15–10:21: `onsoz` 1 945, `donusum` 2 869; S-2'nin `6e0d919d` tabanının yeniden oynatmasıyla dosya dosya fark **0** (`ozet/urun_Kb1a_{onsoz,donusum}.json`) |

- **Değer düzeni (`129c3de0`):** `STACK_CHK_DONUS_KURALLARI` = A5 + `q_govde`; yeni `STACK_CHK_DONUS_D_KURALLARI` (= + `d`) `acik_donus_d` değerinde.
- **Bayatlayan sınamalar:** `test_s2_donus_daraltma.py::test_bayrak_degerleri` (kapı değerlerine `acik_donus_d`), `::test_bayrak_degeri` (`acik_donus_d` satırı); `test_s2d_dar_boy_q_govde.py::test_bayrak_a6` (yeni düzen + `acik_donus_d` + bilinmeyen değer), `::test_acik_donus_a6` (A6 artık `acik_donus_d`, `acik_donus` D'siz). İlgili 14 dosya 472 geçti.
- **Bayat `find`:** s2d'de 1 (`s2d_acik_donus_kume`); yeni mutant 3 (`s2d_acik_donus_d_icinde`, `s2d_acik_donus_d_kume`, `s2d_acik_donus_d_deger`); s2c, s2, s2b, s1, gk_as1, gk_as2, gk_c3'te bayat `find` yok.
- **Config yaması** `S2d__config.py.patch` yeni düzene göre yeniden üretildi; `git apply --check` geçiyor.
- **Küçük sınama (cat + htop, 10:17) — TUTTU:** A5 → A6q cat 50 / 61 → 50 / 61 (düşen 0), htop 169 / 244 → **170 / 245** (kazanılan `sumPositiveValues.c`, düşen 0). htop raporu: kurallar `g, g_arti, pa2, pb2, q_govde, w, z_tutarsiz` (D yok); `00128e40` 4 bayt kaldı; Q' `001323e0`, `0013c140` `double`; `0013cb80` P-b2'ye takılı. İşleme hatası 0. Kalan altı ikili sürüyor.
- **A6q S8 sonucu (tek ağaç `urun-129c3de0`, tek kök; künyeler 8 / 8 `ozet/kunye/A6q/`: `agac.commit` `129c3de0`, `isci_koku` `urun-129c3de0`, `kirli` boş):**
  - Ürünün kendi çıktısı K → A5 → A6q: `donusum` **2 869 → 3 107 → 3 109**, `onsoz` **1 945 → 2 037 → 2 039**; ölçüm kolu K5P 3 109 / K4P 2 039, ürün ↔ kol dosya dosya fark **0**.
  - A5 → A6q: kazanılan 2 / 2 (sort `FUN_0010ed8c.c`, htop `sumPositiveValues.c`; iki kipte), **düşen 0 / 0**. K → A6q: `onsoz` düşen 0; `donusum` düşen **3** (zstd `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c`; `[16]`, P-b2'nin bıraktığı sınıf — A5'te de vardı, incelendi: değişmedi).
  - Kalan `[16]` bildirimli işlev 44 → **40** (dosya 156 → 148, bildirim 171 → 161). Dar boy **2** (D yok: htop `00128e40`, tmux `00121ba0`; `acik_donus_d` ile 1). sort q0 hatası 2 kip → **0**. Q' 4 işlev `double` (sort 2, htop 2), 1'i P-b2'ye takılı; 5'inin de DWARF'ı kayan nokta 8 bayt.
  - DWARF doğru boy (A'da yanlış 16 bayt olan 149'dan) 130 → **133**; kanıtlı daraltma ↔ kaynakta 16+ bayt 0; `void` → değer doğru 321 → **324**; meşru 16 bayt 9 / 10 (1'i htop `001323e0`: K'nın 16'sı yanlıştı, Q' ile `double`, DWARF kayan 8).
  - Ad hattı K ↔ A6q (bilgi için): değişen işlev adı **0**; gevşek doğru → yanlış **17**, tam **3** (A5 ile aynı).
  - P-a2 tip isabeti: 81 / 442 (değişmedi; K 267 / 442).
  - K2 listeleri: `k2_16_daraltilan_rapor_A6q.json`, `k2_void_deger_K_A_A6q.json`, `k2_16_daraltilan_K_A_A6q.json`, `k2_16_kalan_K_A_A6q.json`, `k2_D_Q_degisen_A6q.json` (Q' 4), `k2_pa2_tip_A6q.json` (205).
- **Ayak izi (devam):** `ozet/` dışı 10:46'da silindi (tek deneme, çıkış 0): `yeniden` 2 292 164 KB, `s8_A6q` 1 277 284 KB, `olcum` 133 728 KB (`du`); `diskutil` 702,2 → 700,4 GB (başka paketler de yazıyor). Kalan `ozet/` ≈ 51 MB. Yeni ürün ağacı `~/karadul_olcum/urun-129c3de0` (git worktree, ≈ 73 MB + altı bağ) silinmedi; `urun-d8abeeb7` de duruyor. Arka planda süreç yok.
- Önceki teşhis kolunun (htop) künyesi ve raporu `ozet/kunye/A6q_teshis/`, `ozet/rapor_tam/A6q_teshis/` adına taşındı (yeni A6q onları ezmesin).

## İlk satır

**Ürünün kendi çıktısıyla S8 `donusum` (7 127 birim) K → A5 → A6: 2 869 → 3 107 → 3 102 (`onsoz` 1 945 → 2 037 → 2 037); ölçüm kolu (K5P / K4P `--hedef urun`) A5 3 107 / 2 037, A6 3 102 / 2 037, ürün ↔ kol dosya dosya fark 0. Teşhis kolu A6q = A5 + Q' (D'siz; htop yeniden koşuldu, öbür yedi ikili A6'nınki): `donusum` 3 109, `onsoz` 2 039.**

- Dar boy 2 → **1** (htop `00128e40` D ile 8; tmux `00121ba0` katı D'nin dışında); sort q0 hatası 2 kip → **0**; kalan `[16]` bildirimli işlev 44 → **43** (Q' 4 kapattı, D'nin htop'ta yarattığı zincir 3 açtı; A6q'da 40).
- Düşen dosya A5 → A6: `onsoz` **2**, `donusum` **7** — hepsi htop, `[16]`: D `FUN_00128e40`'ın dönüşünü 4 → 8 yapınca onu çağıran `RichString_appendWide` / `_appendnWide` / `_writeWide`'ın decompile dönüşü 16 bayta (x0:x1) çıkıyor (geçiş 1'de aday değillerdi). A5 → A6q düşen **0**. K → A6 düşen `donusum` 7 (zstd'nin P-b2 sınıfı 3 + htop zinciri 4), `onsoz` 0.
- P-a2 tip isabeti (çağıranlı daraltılanların `param_N` sınıfı, Debian 7): A5 79 / 439 (%18,0) → A6 81 / 442 (%18,3). Hüküm 5'in küçük kolu A6p (P-a + E; cat, sort, tree): A6 10 / 33 → **A6p 28 / 33** (= K), `donusum` düşen 0, `onsoz` düşen 2.

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2d.md`. **Kurallar:** `ORTAK.md` (2026-12-09). **Taban:** main `551be063` (`--ff-only`; ürün kodu `b1a76c34`). **Dal:** `worktree-agent-a5eed4be2a9f1648c`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2d/`. **Sert son:** 11:30 (9 Aralık); hüküm 5'e 10:30'da başlanmadıysa yalnız sayım + tasarım notu. Başlangıç 08:34; `uptime` 08:37 yük 8,61 / 4,54 / 3,86; dolu 691,6 GB.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 08:34–08:37 |
| 2 | Hüküm 1 (keşif, Ghidra'sız) | bitti 08:38 (aşağıda) |
| 3 | Ön kayıt | bitti, `81969d8a` (08:40) |
| 4 | Kural D, kural Q' + testler | bitti, `d8abeeb7` (08:44; tek commit: aynı karar döngüsü); mutasyon tanımı `33196766` |
| 5 | Küçük sınama (cat, sort) → A6 S8 | küçük sınama **TUTTU** (09:03); A6 S8 koşusu 08:53–09:58 (tek ağaç, tek kök, 8 / 8 çıkış 0); teşhis kolu A6q (htop) 10:05–10:06 |
| 6 | Ölçüm + K2 listeleri | bitti: A5 09:38–09:47, A6 09:58–10:07 (`ozet/analiz.sh`), K2 listeleri 10:08 |
| 7 | Hüküm 5 (P-a2) | 08:53'te başladı: ön kayıt eki `dae023dd`; E (GK-C3) `e5bdf61f`; küçük kol A6p (P-a + E; cat, sort, tree) 08:59'da kuyrukta |
| 8 | Mutasyon | bitti 08:47–08:58: **163 / 163 öldü** — s2d 20 / 20 (D + Q' 14, E 6), s2c 25 / 25 (bayat sınama düzeltildikten sonra; ilk koşu 24 / 25), s2 20 / 20, s2b 26 / 26, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26, gk_c3 17 / 17; sonra `git status` temiz |
| 9 | Tam takım | bitti 08:59–09:12 (kod `bf7d64dc` + yalnız belge `f7640f71`; yük altında, `uptime` 11,7 → 12,8): **14 149 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi; 759,9 sn; `ozet/tam_takim.log`). main `b1a76c34`: 14 097 / 77 / 0 |
| 10 | Kapanış | bitti 10:09–10:12 (aşağıda "Ayak izi") |

**A5 kolu (yeniden üretim):** ürün kodu main'deki `acik_donus` (= S-2c'nin A5'i) olduğu için kuyruk kalabalığından önce 08:37'de sabit ürün ağacı `~/karadul_olcum/urun-b1a76c34`'ten (bu dalın tabanıyla `imza_isleme.py` bayt eşit) tek köke (`S2d/s8_A5`) kuyruğa girdi; bu paketin kodu bu kolu etkilemez. Künyeler ikili başına `ozet/kunye/A5/<ikili>/` (Python ile, glob yok).

## Hüküm 1 — keşif (kod değişmeden, Ghidra'sız; S-2c'nin A5 kayıtlarından: `S2c/ozet/{gkanit_A5,h1e_param_tip_K_A5}.json`, `rapor_tam/A5/`; betik `ozet/betikler/h1_say.py`, çıktı `ozet/kesif/h1_A5_S2c.json`)

Main'in `acik_donus`'u S-2c'nin A5'iyle aynı kural kümesi ve aynı ürün kodu (S-2c'nin A5 koşuları `urun-bd96febe`'den `acik_donus_olcum:` değeriyle; `68dccfe4` aynı kümeyi adlı değere bağladı). Bu yüzden sayım S-2c'nin kaydından; A5'in bu paketteki yeniden üretimi ayrıca karşılaştırılacak.

- **Dar boy sınıfı** (daraltılan, boyu 8'in altında, en az bir dönüş yolunda x0'a son yazan 64 bitlik yazım): **2 işlev**, ikisi de DWARF'a göre 8 bayt:
  - htop `00128e40` (Z2, boy 4; x0 sınıfları yalnız `x0`): gönderimin kuralı D (bütün yollar 64 bit) bunu düzeltir;
  - tmux `00121ba0` (`daralt`, boy 4; x0 sınıfları `cagri` + `x0`: bir yolda x0 çağrının dönüşü): D'nin katı biçimi buna DOKUNMAZ; "hiçbir yol 32 bit değil + en az bir yol 64 bit" (D-geniş) dokunur.
  - Daraltılan 181'in x0 sınıfı × boy × DWARF: hep `x0` boy 8 → kaynak 8: 127; hep `w0` boy 4 → 4: 39; hep `w0` boy 8 → kaynak 1: 3, kaynak 4: 3 (çağıranlar 8 okuyor; W dışı); x0 + yazmayan (çağrı / kuyruk) boy 8 → 8: 6; **hep `x0` boy 4 → kaynak 8: 1 (htop)**; **x0 + çağrı boy 4 → kaynak 8: 1 (tmux)**; w0 + kuyruk boy 4 → 4: 1. Hep `x0` olup kaynakta 8'den dar işlev: **0** (D'nin bozacağı aday yok).
- **q0'lı işlevler:** 5 (sort `0010eba0` 3 çağıran / 3 okuyan, **`0010ec80` 1 çağıran / 0 okuyan** — sort'un `[16]` dosyası `FUN_0010ed8c.c` bunda; htop `001323e0` 2 / 2, `0013c140` 1 / 1, `0013cb80` 1 / 1). Hepsi A5'te `depo_x0x1_degil` (Q A5'te yok). S-2c'ye göre DWARF beşi de `double`. v0'a son yazan komutun sınıfı kayıtlarda yok (Ghidra gerekir): küçük sınamada (sort) ölçülecek.
- **P-a2'nin tip bedeli** (S-2c `h1e_param_tip_K_A5.json`; Debian 7, çağıranlı daraltılanların `param_N`'leri): yargılanan 439; sınıf doğru K 264 → A5 **79** (%60,1 → %18,0); işaretçi → tamsayı 189 (kaynakta 187'si işaretçi, 2'si tamsayı).

## Kural kodu (`d8abeeb7`)

- **D (`d`):** `d_boyu(boy, x0)` — x0 sınıf kümesi tam `{x0}` ve boy < 8 ise 8. x0 yürüyüşü artık W ya da D açıkken (`_w_uygula(…, kurallar)`: önce W, sonra D; D'nin büyüttüğü işlevde rapora `d_once`). Q / Q''ya uygulanmaz.
- **Q' (`q_govde`):** `depo_q0_mi` + `q_govde_karari(gelen, v0)`: çağıran yoksa `cagiran_yok`; v0 sınıf kümesi tam `{d0}` → 8 / `{s0}` → 4, değilse `q0_kanit_yok`; bir okuma kanıtın boyunu aşıyorsa `q0_ust_okunuyor`; yoksa `daralt_q_govde`. Yürüyüş `v0_son_yazanlar` (S-2c'nin genel `son_yazanlar`'ı, yeni `yaziyor` yüklemiyle: sonuç nesnesinin adı ya da taban yazmacının adı `b0/h0/s0/d0/q0/v0/z0`), sınıf ilk işlenenden (`v0_sinifi`). İşleme: `_q_govde_kaydi` (dönüş `double` / `float`, depo çağrı düzeninin verdiği; V1'in `undefined<n>` yolu yok, `donus_boy=None`). Q ile ikisi açıksa önce Q', tutmazsa Q (yalnız ölçüm).
- **Bayrak:** `acik_donus` = A6 = A5 + `d` + `q_govde`; A5 `acik_donus_s2c` adlı değeriyle (ve `acik_donus_olcum:pa2+pb2+g+g_arti+w+z_tutarsiz`) yeniden üretilir.
- **Sınamalar:** yeni `tests/test_s2d_dar_boy_q_govde.py` (25). Bayatlayan: `test_s2_donus_daraltma.py::test_bayrak_degerleri` (kapı değerleri listesine `acik_donus_s2c`), `::test_bayrak_degeri` (iki değer eklendi), `test_s2c_kalan_siniflar.py::test_olcum_degeri_ve_bayrak` ve `::test_acik_donus_a5_hepsi_birlikte` (A5 artık `acik_donus_s2c`). İmza işlemeyle ilgili 12 sınama dosyası 391 geçti.
- **Mutasyon tanımı (`33196766`):** yeni `mutation_specs_s2d.json` 14 mutant; s2c'nin bayatlayan üç `find`'ı (`s2c_q_donus_boy`, `s2c_q_kural_kapisi` — sınaması S-2d'nin `test_q_govde_kanit_yok_ve_q_yedegi`'ne taşındı, `s2c_w_kural_kapisi`), niyet aynı. `donus_genisligi_olc.py gkanit` listesine `v0`, `d_once`, q0 adayında DWARF tipi.
- s2d mutasyonu: **14 / 14 öldü** (08:47–08:48; `ozet/mutasyon_s2d.log`).
- s2c'nin `s2c_acik_donus_a5` mutantı ilk koşuda hayatta kaldı: sınaması (`test_olcum_degeri_ve_bayrak`) S-2d'den beri A5'i `acik_donus_s2c`'de denetliyor. Sınama alanı S-2d'nin `test_bayrak_a6`'sına taşındı (`b68b589b`; `find` aynı); yeniden koşu 25 / 25.

## Hüküm 5 — P-a2'nin tip bedeli (başladı 08:53)

- **Keşif (Ghidra'sız; `ozet/betikler/c3_say.py`, `ozet/kesif/c3_K.json`):** önsöz evreni kurulurken GK-C3'ün imza karşılaştırması K'nın sekiz ikilisinde **hiç çağrılmıyor** (her tanım başlığı Ghidra kaydıyla birebir aynı); A5'in cat / sort / tree'sinde 10 çağrı, 10'u uyumlu. Yani GK-C3'e eklenen bir sınıf bayrak kapalıyken S8'de önsözü değiştiremez.
- **Kural (ön kayıt eki §6, `dae023dd`; kod `e5bdf61f`):** H5 = P-a (çağıranlı daraltılanın parametreleri yansız `undefined<n>`; imza işlemede yeni kod yok, `pa` belirteci) + **E** (`bildirim.py` GK-C3): Ghidra konumu tam olarak `undefined8` iken tanımda tek düzeyli işaretçi (E1, `bilgisiz_isaretci`) ya da `long` / `size_t` … (E2, `bilgisiz_lp64`) bilgisiz; bildirim tanımın başlığı, işaretçi korunur. Ghidra'da işaretçi ↔ tanımda tamsayı ve öbür sınıflar çelişki kalır.
- **Sınamalar:** yeni `tests/test_s2d_gk_c3_e.py` (23). Bayatlayan (`tests/test_gk_c3_celiski.py`): `TestCeliskiKalir::test_celiski`'nin `long` / `ulong` / `size_t` ↔ `undefined8` ve `char *` ↔ `undefined8` satırları (E'nin sınırına çekildi: `long` ↔ `undefined4`, `char **` ↔ `undefined8`, `char *` ↔ `undefined4`), `test_konum_karsilastir`'in `long` / `char *` ↔ `undefined8` satırları (yeni sınıflar + `undefined4` karşılıkları). GK-C ile ilgili 7 dosya 225 geçti.
- **Küçük kol A6p** = `acik_donus_olcum:pa+pb2+g+g_arti+w+z_tutarsiz+d+q_govde` (ürün ağacı `urun-d8abeeb7`; önsöz yeniden oynatması bu dalın `bildirim.py`'siyle, yani E ile), cat / sort / tree; ölçüt D5a (A6 → A6p düşen 0) ve D5b (tip isabeti A6'dan yüksek) ayrı.

## Küçük sınama — A5'in yeniden üretimi (cat, sort; `ozet/kucuk.sh`)

A5 (`urun-b1a76c34`, `acik_donus`): cat `onsoz` / `donusum` 50 / 61, sort 109 / 133 — S-2c'nin A5'iyle aynı; K'ya göre düşen cat 0, sort 1 (`FUN_0010ed8c.c`, iki kipte; S-2c'deki gibi).

## Küçük sınama — A6 (cat, sort; `ozet/kucuk.sh`, `ozet/kucuk/`) — TUTTU (09:03)

| ikili | kip | K | A5 | **A6** | A5 → A6 düşen | K → A6 düşen |
|---|---|---|---|---|---|---|
| cat | `onsoz` | 47 | 50 | **50** | 0 | 0 |
| cat | `donusum` | 59 | 61 | **61** | 0 | 0 |
| sort | `onsoz` | 102 | 109 | **110** | 0 | **0** (A5'te `FUN_0010ed8c.c` `[16]`) |
| sort | `donusum` | 125 | 133 | **134** | 0 | **0** |

- **Q'** (sort): q0'lı iki işlevin ikisi de `daralt_q_govde`, v0 sınıfı `[d0]` (her dönüş yolunda `d0` yazımı), boy 8 → `double`; **okuyanı olmayan `0010ec80` dahil** (S-2c'de Q'nun dışında kalan). DWARF dönüş tipi (T-1'in `dwarf_sinif`'i, `ozet/betikler/q0_aile.py`): ikisi de **kayan nokta, 8 bayt**. Gerçek Ghidra'da v0 yürüyüşü çalışıyor (d0 yazımının sonuç nesnesi tanındı). sort'un `[16]` dosyası `FUN_0010ed8c.c` iki kipte derleniyor.
- **D:** cat ve sort'ta dokunduğu işlev yok (`d_once` 0; hep 64 bitlik yazıp 8'in altına inen yok).
- Ön kayıt §2'nin üç koşulu tuttu (düşen 0; Q' `0010ec80`'i `double` yaptı; işleme hatası 0). **A6 = A5 + D + Q' S8'e girer** (kod değişmedi).
- Künye (cat): `agac.commit` `d8abeeb7`, `isci_koku` `urun-d8abeeb7/karadul/__init__.py`, `kirli` boş.

## Hüküm 5 — küçük kol A6p (P-a + E), ilk sonuç: cat (09:08)

| ölçüt | A6 (P-a2) | **A6p (P-a + E)** |
|---|---|---|
| cat `onsoz` | 50 | **49 — düşen 1** (`FUN_00105eb0.c`: tip uyuşmazlığı; çağıran `uint64_t` argümanı işaretçi parametreye geçiriyor, `-Wint-conversion`) |
| cat `donusum` | 61 | **61** (düşen 0: dönüşüm açık tamsayı ↔ işaretçi dönüşümü ekliyor) |
| çağıranlı daraltılanların `param_N` sınıf isabeti (DWARF) | 1 / 6 | **4 / 6** (K: 4 / 6; işaretçi → tamsayı 3 → 0) |
| E'nin ateşlediği konum (GK-C3, `c3_say`) | 0 (A6'da E etkisiz: cat, sort) | 2 imzada `bilgisiz_isaretci` 4, `bilgisiz_lp64` 3 |

Okuma: E bildirimi yazdırıyor (S-2b'nin P-a'sındaki eksik bildirim yok) ve tip isabeti K'ya dönüyor; ama P-a işaretçi tipini çağıranlara yaymadığı için çağıranın argümanı tamsayı kalıyor ve `onsoz` kipinde tamsayı → işaretçi örtük dönüşümü hata veriyor. sort ve tree kuyrukta.

### sort (09:19)

| ölçüt | A6 | **A6p** |
|---|---|---|
| sort `onsoz` | 110 | **109 — düşen 1** (`FUN_00110ff0.c`: aynı sınıf, `uint64_t` → `uint8_t *` `-Wint-conversion`) |
| sort `donusum` | 134 | **134** (düşen 0) |
| çağıranlı daraltılanların `param_N` sınıf isabeti | 4 / 12 | **10 / 12** (K: 10 / 12; işaretçi → tamsayı 6 → 0) |

### tree (09:28) ve hüküm 5'in küçük sınama sonucu

| ölçüt (cat + sort + tree) | K | A6 (P-a2) | **A6p (P-a + E)** |
|---|---|---|---|
| `onsoz` | 180 | 191 | **189 — düşen 2** (cat `FUN_00105eb0.c`, sort `FUN_00110ff0.c`; ikisi de `-Wint-conversion`: çağıranın `uint64_t` argümanı işaretçi parametreye) |
| `donusum` | 252 | 267 | **267 — düşen 0** |
| çağıranlı daraltılanların `param_N` sınıf isabeti (DWARF) | 28 / 33 | 10 / 33 | **28 / 33** (işaretçi → tamsayı 18 → 0) |
| E'nin ateşlediği (GK-C3) | GK-C3 hiç çağrılmıyor | 0 (A6'da E etkisiz) | 15 imza: `bilgisiz_isaretci` 19 konum, `bilgisiz_lp64` 7; E dışında kalan çelişki 1 (tree, `boy_bilinmiyor`: E2 tablosu dışı tip) |

**Ön kayıt §6 karar ölçütleri:** D5a (A6 → A6p düşen 0) **TUTMADI** — `onsoz`'da 2 dosya düşüyor, `donusum`'da 0 (TAHMİN `onsoz` 0 … 3, `donusum` 0 … 1: içinde). D5b (tip isabeti A6'dan yüksek) **TUTTU** — 10 / 33 → 28 / 33, K'nın değerine eşit (TAHMİN aralığı S8 oranıyla yazılmıştı: A6 %15 … %25 → A6p %45 … %60; bu üç ikilide K'nın kendisi %85, A6 %30, A6p %85: aralık dışı, örneklem küçük). Kural gereği `acik_donus` DEĞİŞMEDİ (P-a2 kalır); E `bildirim.py`'de duruyor ve A6'da etkisiz (çelişki yok).

**Neden ve tasarım notu (P-a2'nin tip bedeli):**
- P-a2 tip bedelini derlenebilirlik için ödüyor: işaretçi parametre `ulonglong` kilitlenince çağıranların decompile'ı da tamsayı görüyor, tanım ↔ bildirim ↔ çağrı tutarlı. P-a (yansız `undefined8`) işaretçiyi tanımda geri getiriyor (decompiler kilitli `undefined8` yuvasını yine `char *` gösteriyor), E bildirimi yazdırıyor; ama P-a işaretçi tipini çağıranlara yaymadığı için çağıranın argümanı tamsayı kalıyor. `donusum` kipi bu tamsayı → işaretçi geçişine açık dönüşüm ekliyor (düşen 0), `onsoz` kipi eklemiyor (düşen 2).
- Öneri (sonraki paket): `acik_donus`'ta `pa2` → `pa` + E, ölçütü `donusum` (en iyi kolun kipi) olan bir S8 ölçümüyle; `onsoz` için iki yol: (a) kabul (`onsoz` tanı kipi; düşen dosyanın nedeni tek sınıf), (b) `onsoz`'da da yalnız daraltılan işlevin çağrı yerlerine dönüşümün tamsayı → işaretçi kuralını uygulamak (`birim.py` / `donusum.py`; bu paketin dosyası değil). K2 bu parametrelerin okunabilirliğini A6 ↔ A6p olarak görmeli (`k2_pa2_tip_A6.json`).
- E'nin güvenliği: K'nın sekiz ikilisinde GK-C3 hiç çağrılmıyor (bayrak kapalıyken önsöz değişmez); E yalnız imza işleme / daraltma kollarında ateşler. İmza işlemenin öbür kolları (GK-AS*) E'yle ölçülmedi: o kollar açılırsa önsöz sayıları değişebilir (bilgi).

## A6 S8 koşusu — ara gözlem (htop, 09:33)

- htop raporu: D `00128e40`'ı (Z2, x0 sınıfları `[x0]`) **4 → 8** yaptı (`d_once` 4). Q' q0'lı üç işlevden ikisini `double` yaptı (`001323e0`, `0013c140`; v0 `[d0]`); üçüncüsü `0013cb80` P-b2'ye takıldı (`param_sayisi_farkli`: tek çağıran 0 argüman geçiriyor, `param_n` 2). İşleme hatası 0.
- Koşu sırası (kuyruk kalabalık; ikili başına yük altında 45 – 111 sn): A6 cat, sort, tree, sqlite3, htop bitti; tmux, zstd, mac/tmux kuyrukta. A5: mac/tmux kuyrukta.

## A5'in yeniden üretimi — S8 (tek ağaç `urun-b1a76c34`, tek kök `S2d/s8_A5`, `acik_donus`; koşu 08:37–09:38, ölçüm `ozet/analiz.sh A5` 09:38–09:47, yük altında 9 – 14)

- Ürünün kendi çıktısı: **`onsoz` 2 037, `donusum` 3 107**; ölçüm kolu K4P 2 037 / K5P 3 107, dosya dosya fark **0** (`ozet/urun_kol_esit_A5.json`). S-2c'nin dört kökten birleşik sayısıyla aynı.
- K → A5 düşen: `onsoz` 1, `donusum` 4 — hepsi `[16]` (sort `FUN_0010ed8c.c` iki kipte; zstd `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c` `donusum`'da). Tip, argüman, eksik bildirim 0.
- Daraltılan 181 (`daralt` 124, `daralt_govde` 48, G+ 5, Z2 4); DWARF doğru boy 130 / 149; `void` → değer 321; meşru 16 bayt K'nın 10'u 10 / 10; kanıtlı daraltma ↔ kaynakta 16+ bayt 0; boyu yanlış: 8 ↔ 1: 3, 8 ↔ 4: 3, **4 ↔ 8: 2** (dar boy: htop `00128e40`, tmux `00121ba0`). Kalan `[16]` bildirimli işlev 44 (`onsoz` bildirim 171, dosya 156).
- Ad hattı K ↔ A5: değişen işlev adı 0; gevşek doğru → yanlış 17, tam 3 (S-2c ile aynı).
- P-a2 tip isabeti (çağıranlı daraltılanların `param_N`'leri, Debian 7): K 264 / 439 → A5 79 / 439; işaretçi → tamsayı 189.
- Hüküm 1'in sayımı bu kökten yeniden: aynı (`ozet/kesif/h1_A5_S2d.json`).
- Künyeler 8 / 8 `ozet/kunye/A5/<ikili>/kosu_kunyesi.json` (`agac.commit` `b1a76c34`, `isci_koku` `urun-b1a76c34`).

## A6 — S8 (tek ağaç `urun-d8abeeb7`, tek kök `S2d/s8_A6`, `acik_donus` = A5 + D + Q'; koşu 08:53–09:58, ölçüm `ozet/analiz.sh A6` 09:58–10:07, yük altında 6 – 12)

- Ürünün kendi çıktısı: `onsoz` **2 037**, `donusum` **3 102**; ölçüm kolu K4P 2 037 / K5P 3 102, dosya dosya fark **0** (`ozet/urun_kol_esit_A6.json`).
- İkili başına A5 → A6 (`onsoz` / `donusum`): sort 109 → 110 / 133 → 134 (Q': `FUN_0010ed8c.c`); htop 169 → 168 / 244 → 238 (Q' +1: `sumPositiveValues.c`; D zinciri −2 / −7); öbür altısı aynı. Düşen dosyalar `ozet/dusen_A5_A6_{onsoz,donusum}.json`.
- **D'nin zinciri (teşhis):** A6'da htop'ta `RichString_appendWide` (`00129400`), `RichString_appendnWide` (`00129584`), `RichString_writeWide` (`001296f0`) `uint8_t [16]` dönüşlü; A5'te ve K'da `int`. Üçü de `FUN_00128e40`'ı çağırıyor; D o işlevin kilitli dönüşünü 4 → 8 yaptı (DWARF'a göre doğru: K'da da `long`). Kilitli 8 baytlık dönüş, çağıranın dönüş çıkarımını x0:x1'e taşıyor (kilitli 4 baytta ve kilitsiz `long`'da taşımıyordu). Daraltma geçiş 1'i daraltmadan önceki durumu decompile ettiği için bu çağıranlar aday listesinde yok; ikinci dereceden etki. **A6q** (A5 + Q', D'siz) htop: `onsoz` 170, `donusum` 245 (A5'e göre +1 / +1, düşen 0) → düşüşün tamamı D'den.
- Daraltılan **185** (`daralt` 124, `daralt_govde` 48, G+ 5, Z2 4, **Q' 4**); işleme hatası 0. D 1 işlev (htop `00128e40` 4 → 8, DWARF 8). Q' q0'lı 5 işlevden 4'ü (sort 2, htop 2; v0 hep `[d0]`), htop `0013cb80` P-b2'ye takıldı; 5'inin de DWARF dönüş tipi **kayan nokta, 8 bayt** (`ozet/q0_aile_A6.json`; doğru tip ailesi 4 / 4 daraltılan, yanlış 0).
- DWARF: A'da yanlış 16 bayt olan 149'dan doğru boy **134** (A5 130); boyu yanlış: 8 ↔ 1: 3, 8 ↔ 4: 3, 4 ↔ 8: **1** (tmux `00121ba0`); kanıtlı daraltma ↔ kaynakta 16+ bayt 0; `void` → değer doğru 321 → **324**. Meşru 16 bayt (K'da 16 bayt dönen 10): 9 korunur, 1'i (htop `001323e0`, `sumPositiveValues`) Q' ile `double` — DWARF'a göre kayan 8 bayt, yani K'nın 16'sı yanlıştı.
- Kalan `[16]`: bildirimli işlev 43 (dosya 165, bildirim 179); A6q'da htop 3 → 1, toplam 40 (çıkarsanan: A6'nın yedi ikilisi + A6q htop).
- Decompile metni A5 ↔ A6 (`ozet/metin_A5_A6.json`): işlev kümesi / boy farkı 0; ortak 10 316'nın 14'ü değişti (8'inde dönüş + tanım satırı).
- Ad hattı K ↔ A6: değişen işlev adı **0**; gevşek doğru → yanlış **17**, tam **3** (A5 ile aynı; c_namer kapısı yok, bilgi).
- P-a2 tip isabeti: K 267 / 442 → A6 81 / 442; işaretçi → tamsayı 190 (Q''nun daralttığı iki işlevin parametreleri de P-a2'den geçiyor).
- E A6'da etkisiz: önsöz evreninde GK-C3 119 imzada çağrılıyor, 119'u uyumlu, E sınıfı 0 (`ozet/c3_A6.json`; A5 aynı). Bu yüzden bu dalın `bildirim.py`'siyle (E'li) yeniden oynatma ürünün (`d8abeeb7`) önsözüyle aynı.
- Künyeler 8 / 8 `ozet/kunye/A6/<ikili>/` (`agac.commit` `d8abeeb7`, `isci_koku` `urun-d8abeeb7/karadul/__init__.py`, `kirli` boş, `agac_degisti` False).

## Ön kayıt beklentileri (C1 … C15, `81969d8a`)

| | Beklenti (TAHMİN) | Ölçülen | Sonuç |
|---|---|---|---|
| C1 | A5 yeniden üretimi 2 037 / 3 107 (± 3) | 2 037 / 3 107 | tuttu |
| C2 | A6 `donusum` 3 108 … 3 112 | **3 102** (A6q 3 109) | **tutmadı** (D zinciri −7) |
| C3 | A6 `onsoz` 2 038 … 2 041 | **2 037** (A6q 2 039) | **tutmadı** (D zinciri −2) |
| C4 | A5 → A6 düşen 0 | `onsoz` 2, `donusum` 7 (`[16]`, htop) | **tutmadı** |
| C5 | K → A6 düşen `[16]` 3 … 4 | `donusum` 7, `onsoz` 0 (A6q: 3 / 0) | **tutmadı** |
| C6 | kalan `[16]` işlev 39 … 42 | 43 (A6q 40) | **tutmadı** |
| C7 | dar boy 2 → 1 (0 … 1) | 1 | tuttu |
| C8 | sort q0 → 0 | 0 | tuttu |
| C9 | Q' 3 … 5 işlev, DWARF kayan ve doğru | 4 (+1 P-b2'ye takıldı), 4 / 4 kayan 8 | tuttu |
| C10 | doğru boy 131 … 132 | 134 | aralık üstü (yön tuttu) |
| C11 | D 1 işlev, DWARF bozulan 0 | 1, 0 | tuttu (ama derlenebilirlikte zincir: C2–C6) |
| C12 | `void` → değer 321, meşru 16, kanıtlı 16+ 0 | 324; 9 / 10 (1'i DWARF'a göre düzeltme); 0 | tuttu (meşru 16'nın 1'i bilerek değişti) |
| C13 | P-a2 tip isabeti %18 (± 1) | %18,3 | tuttu |
| C14 | ad hattı 15 … 20 / 2 … 4 / 0 | 17 / 3 / 0 | tuttu |
| C15 | kol = ürün | fark 0 | tuttu |

## K2 listeleri (`ozet/`; S-2c'nin adlarıyla + yeni ikisi; ad / tip metni yok)

`k2_16_daraltilan_rapor_A6.json` (185; `neden` ile), `k2_void_deger_K_A_A6.json`, `k2_16_daraltilan_K_A_A6.json`, `k2_16_kalan_K_A_A6.json`; yeni **`k2_D_Q_degisen_A6.json`** (5: D 1 + Q' 4; A5'teki neden / boy ile) ve **`k2_pa2_tip_A6.json`** (205 parametre: K ↔ A6 sınıfı farklı, DWARF sınıfıyla). Öncelik önerisi: Q''nun `double` yaptığı 4 işlev, P-a2'nin işaretçi → `ulonglong` yaptığı parametreler (A6 ↔ A6p yan yana: `ozet/kucuk/h1e_*`), D'nin `00128e40`'ı ve zinciri.

## Öntanım önerisi ve bayrağın açılması için kalanlar

**`stack_chk_imzasi` öntanımı `kapali` kalsın.** Önerim: **`acik_donus`'tan D çıkarılsın** (A6q = A5 + Q': `donusum` 3 109, `onsoz` 2 039, A5'e göre düşen 0, sort'un q0 dosyası derleniyor); bu paket `acik_donus`'u ön kayıttaki tanımıyla (A6) bıraktı, karar ana oturumun.

1. `[16]` (K → kol): zstd'nin P-b2 sınıfı 3 dosya (`001243e4`, `001aa960`; ayrı paket); sort'unki kapandı (Q'). htop `0013cb80` q0 P-b2'ye takılı (dosya düşürmüyor).
2. Dar boy: htop'u D kapattı ama zincir yarattı; tmux `00121ba0` (bir yolda x0 çağrının dönüşü) D-geniş ister. Öneri: D, daraltılan işlevin çağıranlarını yeniden decompile eden bir **geçiş 3** ile birlikte (çağıranın dönüşü yeni x0:x1 16 bayt olursa aynı kurallarla karar) ölçülsün; tek başına `acik_donus`'a girmesin.
3. Ad hattı 17 / 3: c_namer'da işlev başına kapı (ayrı paket).
4. Parametre tipi: hüküm 5 — P-a + E tip isabetini K'ya döndürüyor (küçük kol: 10 → 28 / 33), `donusum`'da düşen 0, `onsoz`'da 2 (`-Wint-conversion`). Öneri: S8'de A6q'nun P-a + E'lisi (`pa` + `q_govde` + …) ölçülsün; karar `donusum`'a göre verilirse P-a2 yerine P-a + E.
5. Bayt eşitliği bu paketin koduyla ölçülmedi: `kapali` yolunda kod değişmedi (bayrak kapalıyken daraltma geçişine girilmez; S-1 / S-2 / S-2c sınamaları yeşil), E'nin K'da hiç ateşlemediği ölçüldü (GK-C3 K'da çağrılmıyor). Ana oturumun `s8_esitlik`'i önerilir.

## Testler, mutasyon, tam takım

- Yeni sınamalar **48**: `tests/test_s2d_dar_boy_q_govde.py` 25 (D, Q', v0 yürüyüşü, `_q_govde_kaydi`, geçişe bağlanma, A6 bileşimi), `tests/test_s2d_gk_c3_e.py` 23 (E).
- Bayatlayan ve güncellenen sınamalar: `test_s2_donus_daraltma.py::test_bayrak_degerleri`, `::test_bayrak_degeri`; `test_s2c_kalan_siniflar.py::test_olcum_degeri_ve_bayrak`, `::test_acik_donus_a5_hepsi_birlikte`; `test_gk_c3_celiski.py::TestCeliskiKalir::test_celiski` (4 satır), `::test_konum_karsilastir` (2 satır + 2 yeni). `test_gk_c_bildirim.py` değişmedi.
- Mutasyon **163 / 163** öldü: s2d 20 / 20, s2c 25 / 25, s2 20 / 20, s2b 26 / 26, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26, gk_c3 17 / 17; her takımdan sonra `git status` temiz.
- Tam takım: **14 149 geçti / 76 atlandı / 0 kaldı** (kod `bf7d64dc`; 759,9 sn, yük altında 11,7 – 12,8). main `b1a76c34`: 14 097 / 77 / 0.

## Yama

`docs/arge/2026-11-23_dalga1/yamalar/S2d__config.py.patch` (uygulanmadı; `git apply --check` geçiyor): yalnız `stack_chk_imzasi` açıklaması (A6, `acik_donus_s2c`, `d`, `q_govde`). S2c'nin yaması main'de uygulanmış; bu onun üstüne.

## Riskler

- **D derlenebilirliği düşürüyor** (htop zinciri; yukarıda): `acik_donus` ön kayıttaki A6 tanımıyla bırakıldı; öneri D'yi çıkarmak (A6q).
- A6q (A5 + Q') ön kayıt dışı teşhis koludur ve iki kökten birleşiktir (yedi ikili A6'dan, htop A6q'dan): D yalnız htop'ta ateşledi (öbür yedi raporda `d_once` yok), ama birleşim varsayımı ölçülmedi.
- Q' yalnız S8'in Debian ikililerinde (sort, htop) ateşledi; `s0` (float) dalı gerçek veride hiç ateşlemedi (yalnız sınamalarla denetli).
- Hüküm 5'in A6p'si yalnız üç küçük ikilide; E imza işlemenin öbür kollarında (GK-AS*) ölçülmedi.
- `kapali` bayt eşitliği bu paketin koduyla koşulmadı (kod yolu değişmedi; E'nin K'da ateşlemediği ölçüldü).
- Tam takım E mutantlarının commit'inden önce, aynı ürün koduyla koşuldu (sonrası yalnız belge ve yama).

## Commit'ler (`551be063..`)

`81969d8a` ön kayıt · `d8abeeb7` D + Q' · `33196766` mutasyon tanımı + gkanit alanları · `4a50931e` ilerleme · `b68b589b` s2c mutantının sınaması · `dae023dd` ön kayıt eki (hüküm 5) · `e5bdf61f` GK-C3 E · `bf7d64dc` E mutantları · `f7640f71` config yaması · `7f2f4436`, `74e7c6ac`, `ab1a10e2`, `a1e1d5ba`, `d92c1eaa`, `d0b49de9`, `bf4a4a86` ilerleme · `fc2912eb` ön kayıt eki §7 (A6q) · `a718bca3` A6 sonucu · (bu dosyanın son hâli ayrı commit).

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/S2d/`: 10:09'da `ozet/` dışı silindi (tek deneme, çıkış 0; `ozet/temizle.sh`, `ozet/temizlik.txt`): `yeniden` 2 649 152 KB, `s8_A6` 1 278 440 KB, `s8_A5` 1 274 808 KB, `olcum` 267 500 KB, `s8_A6p` 103 556 KB, `s8_A6q` 98 636 KB (`du`; APFS klonları abartır). `diskutil` "Volume Used" 698,5 → 696,3 GB. **Kalan: `ozet/` ≈ 34 MB.**
- Ürün ağacı (git worktree, silinmedi; ORTAK §6): `~/karadul_olcum/urun-d8abeeb7` (≈ 73 MB + altı veri bağı). `urun-b1a76c34` ana oturumundur (yalnız okundu).
- Worktree'deki izlenmeyen veri bağları (silinmedi): `vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules`.
- Arka planda süreç: yok.

(İlk bölüm 10:11'de bitti; devam başta.)

## PAKET BİTTİ
