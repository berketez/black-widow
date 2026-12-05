# PK-4 — ürün bağlantısı: çapalı başvuru eşleme kanalı (bayrak arkasında, kapalı) (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4.md`. Plan: `kimlik/PLAN.md` §3 "PK-4". Ajan: Opus 5.5.
Başlangıç 2026-12-05 12:59 (taban main `bf54afaf`, `git merge --ff-only main`; ürün kodu `46847c4f`). Sert son 15:45.
Ön kayıt: `kimlik/PK-4_on_kayit.md` (`fb67256b`, ölçümden önce).

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4/` (özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma; girdiler; `pk4_on_s8` yeniden üretimi | bitti: PK-3'ün çıktısıyla satır satır aynı | — |
| 2 ön kayıt | bitti (ölçümden önce) | `fb67256b` |
| 3 güven satırları (`naming_labels`, `test_p12a`) | bitti | `3b9e2409` |
| 4 `kanal.py` | bitti | `bac87ea6` |
| 5 `_feedback_naming_bindiff.py` bağlantısı + testler + iki yama | bitti; ilk ürün koşusunda bulunan kusur `0935fa1b`'de onarıldı | `1ad10202`, `0935fa1b` |
| 6 mutasyon | bitti: 15 / 15 öldü | `ca047db4`, `0b7adcb1` |
| 7 ürün ölçümü (dört hedef, iki kol) | aşağıda | — |
| 8 bayrak kapalı bayt eşitliği | aşağıda | — |
| 9 ad hattı kapısı, K4P / K5P | aşağıda | — |
| 10 tam takım | aşağıda | — |

## Ne yapıldı (kod)

- **`karadul/reconstruction/kimlik/kanal.py` (yeni):** `basvuru_esle(hedef_static, hedef_ikili, basvuru_static,
  basvuru_ikili, nokta=TUTUCU_V2, …) -> KanalSonucu`. İki tarafın olgusu (`olgu.calisma_alanindan`) → `esleyici.esle`
  → aşama başına yöntem (`basvuru_dizgi`, `basvuru_yayilim`; sürüm eşliyse `basvuru_esli_*`). Ad çapası (`ad` aşaması)
  ad yazmaz (sorgu zaten adlı). Sorgunun Ghidra adı jenerik değilse (`olgu.jenerik_ad`) ad yazılmaz; başvuru adı
  jenerikse aktarılmaz. Karar kuralı aşama başına: ölçülmüş Wilson alt (yuvarlamasız) ≥ `AD_ESIGI` → ad, değilse
  `esik_alti` kanıt satırı. Aile (≥ 2 üye), tek aday ve kapıda kalan en iyi aday yalnız kanıt satırı. Tablo yuvası
  okunamazsa `TUTUCU`'ya iner, künyede `tablo_kaniti: arac_yok | desteklenmiyor: …` (sessiz değil). Sürüm:
  `esli` yalnız çağıran doğrularsa (PK-9 yok → bugün hiç); iki dizgi farklıysa `farkli`, yoksa `bilinmiyor`;
  `basvuru_surumu_farkli_olabilir = (durum != esli)`. `basvuru_konumu(reference_binary)`: `raw/<ad>` → `../static`,
  değilse yanındaki JSON'lar; eksik dosya → neden.
- **`_feedback_naming_bindiff.py`:** bayrak (`anchored_enabled`: yalnız gerçek `True`) açıksa kaynak (a)'da
  `BinaryDiffer` yerine `_anchored_source`: `bindiff_confidence_map[anahtar] = (ad, güven, yöntem)`, güven
  `naming_labels` satırı; korunan ön adlar `update_unprotected` ile aynen korunur; ad kayıtları köken kaydının
  yeni `reference_names` bölümüne (adres, ad, aşama, yöntem, güven, başvuru, `surum_durumu`,
  `basvuru_surumu_farkli_olabilir`), kanıt satırları `reference_evidence`'a (kaynak `basvuru`). Sayaçlar
  `stats["anchored_reference"]` (durum, neden, aşama sayıları, `urun_bilinen_farki`, nokta, tablo kanıtı, sürüm).
  Kaynak (b) (`ref_db`) ve `ReferenceDiffer` değişmedi. Sürüm dizgisi `VersionDetector`'dan (kitaplık sürümü; yalnız
  künye ve "farklı" etiketi). `write_reference_evidence`'a `section` parametresi (öntanım eski bölüm, sayaç adı aynı).
- **`naming_labels.py`:** dört ölçülmüş satır (`basvuru:dizgi` 737 / 791, `basvuru:yayilim` 1 683 / 1 781,
  `basvuru_esli:dizgi` 1 085 / 1 085, `basvuru_esli:yayilim` 3 085 / 3 111; alt sınır `baglama.wilson`, 3 basamak),
  `MEASURED_REFERENCE_SOURCE`, `MEASURED_REFERENCE_CHANNELS`. Not: `basvuru_esli:dizgi` alt sınırı `baglama.wilson`
  ile 0,9965 → tabloda 0,996; `kimlik_olc` çıktısı aynı sayım için 0,997 yazıyor (aracın Wilson yazımı). Ön kayıtta
  0,997 yazılı kaldı; karar etkilenmiyor (ikisi de eşiğin üstünde).
- **Yamalar** (`docs/arge/2026-11-23_dalga1/yamalar/`; kendi ağacıma UYGULANMADI, `git apply --check` geçti):
  - `PK4__config.py.patch`: INERT satırını siler, alan yorumundaki `# ETKİSİZ`'i kaldırır (öntanım kapalı kalır).
  - **`PK4__yontem_kapisi.py.patch` (gönderim listesinde yoktu; gerekçe):** PK-1'in `_add_bindiff`'i
    (`_feedback_naming_candidates.py`, dokunma listesinde) adayı birleştiriciye yalnız yöntemi `yontem_kapisi`
    tablosunda ölçülmüşse ekler. Başvuru yöntemleri o tabloda yok → **yama olmadan bayrak açıkken kanalın adları
    birleştiriciye aday olarak GİRMEZ** (yalnız ön ad sözlüğüne girer; sonraki yinelemede c_namer ön ad olarak
    kullanır). Denetlendi: yamasız ağaçta `_add_bindiff({…'basvuru_dizgi'…})` aday vermiyor, yamalı ağaçta
    `bindiff_basvuru_dizgi` adayı 0,912 güvenle. Yama `_sayim`'ı `kanal.YONTEM_KANALI` → `naming_labels` satırına
    genişletir; `ad_veren_yontemler()` değişmez (PK-1 testleri yamalı ağaçta da geçer: aşağıda).

## Ölçüm ağacı

- Ürün kolları kendi dalımın ürünüyle: `git archive <commit> | tar -x` → `~/karadul_olcum/urun-<commit>-pk4yama`,
  `patch -p1 < yamalar/PK4__yontem_kapisi.py.patch`, imza verisi bağları `urun-46847c4f`'deki gibi. Ağaçlar:
  `urun-1ad10202-pk4yama` (ilk; bayrak kapalı kollar) ve `urun-0935fa1b-pk4yama` (onarım sonrası; bayrak açık kollar
  ve başvurusuz kollar). İki ağacın farkı yalnız bayrak açık yol (`_target_static_dir`); bayrak kapalı davranış aynı.
- Koşu: `python -m karadul analyze <girdi> --skip-dynamic --config <kol>/karadul.yaml` (urun_kos ile aynı biçim;
  `urun_kos.py` ayar dosyası / başvuru vermeyi desteklemiyor), cwd = koşu dizini, `PYTHONPATH` = ölçüm ağacı,
  `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, `ghidra_kuyruk.sh PK4`. Betik `ozet/betik/urun_kollari{,2}.sh`.
- Başvurular "yanındaki JSON'lar" düzeninde (`ozet/betik/hazirla_basvuru.sh`: `basvuru/duz/<ad>/` = ikili + `static/`
  dosyalarına bağ). Böylece iki kol aynı `reference_binary` ile koşulur ve bayrak kapalı kolda eski yol
  (`BinaryDiffer`, PK-1 kapılı) gerçekten çalışır (`raw/<ad>` yolunda eski yol JSON bulamaz, sessizce koşmaz).
- Sembollü başvuru analizleri (`--stage static`, `urun-46847c4f`): GCC 16 htop 3.5.3 özgün ikilisi (103 sn), Homebrew
  `gsort` 9.12 özgün ikilisi (140 sn, kuyruk beklemesi dahil). Mac tmux 3.8 sembollü analizi kalıcı girdi kökünden.

## Hüküm 3 — "bilinen ad" iki tanımı

Kanal sorgunun bilinen kümesini ölçüm tanımıyla (`olgu.jenerik_ad`) kurar; ürünün `_is_unnamed`'iyle (yalnız `FUN_`,
`sub_`, `thunk_`, `_unnamed_` jenerik) farkı kanalın ad verdiği anahtarlarda sayılır (`anchored_reference.urun_bilinen_farki`;
birleştirme yapılmadı). Ürün koşularındaki sayı aşağıdaki hedef tablosunda.

## Hüküm 4 — başvuru adları Ghidra'dan ↔ GT'den

`ozet/betik/basvuru_adi_olc.py` (`ozet/basvuru_adi.json`; eşleyici `TUTUCU_V2`, `kimlik_veri` GT'si):

- `macsym/tmux` 2 579 işlev: Ghidra adı ↔ GT aynı 2 560, farklı 0, yalnız Ghidra'da adlı 1 (`_` önekli, GT'de yok),
  yalnız GT'de adlı 1 (Ghidra adı `entry`: ölçüm tanımında jenerik), ikisinde de yok 17.
- Kesinliğe etkisi (nüfus içi, aynı eşleyici): GCC tmux → macsym GT adlı 2 055 / 11, Ghidra adlı **2 055 / 11**
  (eşleme farkı 0); Debian tmux → macsym GT adlı 1 192 / 74 / adsız 2, Ghidra adlı **1 191 / 74 / adsız 3** (bir
  doğru ad `entry` yüzünden adsız; eşleme farkı 0). Yani ürün yolunun Ghidra adlı başvurusu araştırma sayısını en
  çok 1 ad değiştiriyor.

## Hüküm 5 — eski yollar ve tohum

- Ölçümde `PYTHONHASHSEED=0`. Bayrak açıkken yapılandırma kaynaklı `BinaryDiffer` hiç çağrılmıyor (kodda `return`).
  `ref_db` (`~/.cache/karadul/ref_db`) bu makinede boş: kaynak (b) iki kolda da eşleşme üretmedi. `ReferenceDiffer`
  hiçbir hedefte tespit vermedi (`timing_reference_differ_iter0` 0,0; `VersionDetector` sonuçsuz). Yani iki kol
  arasındaki eski yol farkı yalnız `BinaryDiffer` (kaynak a).
- Bayrak kapalı + başvurulu kolda `BinaryDiffer` (PK-1 kapılı): htop 82 eşleşme, kapıdan geçen 22 (`string_refs`),
  kanıt satırı 60 (`cfg_fingerprint` 17, `size_params` 43); sort 48 / 5 / 43. `string_refs` tohumdan bağımsız
  (PK-3 notu 1); boyut / CFG yöntemleri tohuma bağlı ama ad yazmıyor (kanıt satırı). Kusur onarılmadı; yeri PK-3'te
  yazılı (küme / sözlük sırası, `bindiff.py` / `reference_differ.py`).
- **Eski yolun ürün çıktısındaki adları yanlış biçimde:** htop'ta birleştiricinin uyguladığı 20 `BinaryDiffer` adından
  FUN_ anahtarlı 12'si kodda Mach-O öneki `_` ile duruyor (başvuru GCC'nin Mach-O derlemesi; `_` soyulmuyor) →
  Debian ELF'te tam eşitlikte yanlış (kod düzeyi ölçüm: K htop 17 ad, 2 doğru, nüfus içi doğru 0). Kanal bu öneki
  `olgu.ad_normal` ile soyuyor.

## Ürün ölçümü (asıl kabul; hüküm 7) — ürünün kendi çıktısı, bayrak kapalı (K) ↔ açık (A)

### Ölçüm aracı bulgusu: `urun_olc` bu kanalı göremiyor

`urun_olc olc` adları `reconstructed/src/naming_map.json`'dan okur; o dosya Faz 2'nin İLK yinelemesinde c_namer'ın
haritasıdır. BinDiff / başvuru adları c_namer'dan SONRA birleştiricide uygulanır (`name_merger.decisions`, koda
giriyor) ve sonraki yinelemelerde ön ad olarak `src_iter<N>/naming_map.json`'a geçer; ilk haritada yoklar. Sonuç:
`urun_olc` K ve A kollarında **aynı** sayıyı veriyor (`ozet/olcum/urun_olc_{K,A}.json`: Debian tmux 166 ad / 148
doğru / nüfus içi 136; GCC tmux 225 / 183 / 178; htop 4 / 3 / 0; sort 12 / 11 / 7; iki kolda birebir). Ürünün kullanıcıya
verdiği `out/naming_map.json` ve `out/src/function_index.json`'ın `birim`'i de birleştiricinin uyguladığı adları
göstermiyor (dosya adı `FUN_…c` kalıyor, dosyanın içindeki tanım yeni adla). Bu bir ürün tutarsızlığı ve ölçüm
aracının kör noktası; S8 tabanında birleştiricinin uyguladığı karar 0 olduğu için bugüne dek görünmedi
(denetlendi: `s8_taban_46847c4f`'te dört ikilide uygulanan karar 0). Onarım bu paketin işi değil (öneri aşağıda).

Bu yüzden ölçüm **kodun kendisinden**: `ozet/betik/kod_adi_olc.py` her işlevin son çıktıdaki dosyasında tanım adını
okur (`out/src/function_index.json` adres → dosya; çok satırlı imza birleştirilir; ayrıştırılamayan dosya tmux'ta
3 / 5) ve hükmü `urun_olc.degerlendir_elf` ile verir (aynı GT, aynı nüfus, aynı atlama kuralları). Denetim: kod
ölçüsü bayrak kapalı kolda `urun_olc` ile aynı nüfus içi doğruyu veriyor (Debian tmux 136, GCC tmux 178, sort 7,
htop 0). Kanal: köken kaydının `reference_names` satırındaki ad = koddaki ad → `basvuru`.

### Hedef tablosu (tam koşu, `PYTHONHASHSEED=0`, yük 9–18 / 14 çekirdek, `ozet/olcum/kod_{K,A}.json`)

Tam ad kapsamı = nüfusta doğru / nüfus (`urun_olc` tanımı). Kanal kesinliği = kanalın koddaki adlarından doğru /
ad verilen (bütün adlar, `urun_olc`'un kesinlik paydası); parantezde nüfus içi.

| Hedef → başvuru | Nüfus | Tam ad kapsamı K → A | Kapsam K → A | Kanal: doğru / ad [Wilson alt] | Nüfus içi kanal doğru (H2 aralığı) | Toplam yanlış ad K → A |
|---|---|---|---|---|---|---|
| (i) GCC tmux 3.8 → Mac tmux 3.8 (sembollü) | 2 335 | **%7,6 → %86,5** (178 → 2 019) | %20,6 → %88,5 | **2 084 / 2 104 [0,985]** (nüfus içi 2 016 / 2 027 [0,990]) | 2 016 (1 952–2 158) | 317 → 64 |
| (ii) Debian tmux 3.5a → Mac tmux 3.8 | 1 851 | **%7,3 → %64,3** (136 → 1 190) | %13,5 → %69,0 | **1 217 / 1 290 [0,929]** (1 179 / 1 249 [0,930]) | 1 179 (1 132–1 252) | 118 → 91 |
| (iii) Debian htop 3.4.1 → GCC htop 3.5.3 (sembollü) | 222 | **%0,0 → %66,2** (0 → 147) | %5,9 → %67,6 | **151 / 153 [0,954]** (147 / 149 [0,952]) | 147 (134–148) | 15 → 3 |
| (iv) Debian sort 9.7 → Homebrew gsort 9.12 (karşı örnek) | 226 | **%3,1 → %39,4** (7 → 89) | %5,8 → %44,2 | **90 / 100 [0,826]** (86 / 96 [0,819]) | 86 (84–92) | 6 → 11 |

- Başvurusuz bugünkü ürün (S8 tabanı `46847c4f`, kod ölçüsü `ozet/olcum/kod_S8taban.json`): Debian tmux 136 / 1 851,
  htop 0 / 222, sort 7 / 226 — bayrak kapalı başvurulu kolla nüfus içi doğruda aynı. Yani bugünkü başvuru yolu
  (`BinaryDiffer`, PK-1 kapılı) kapsama hiçbir doğru ad eklemiyor, yalnız yanlış ad ekliyor (tmux +100, htop +14,
  sort +5; nedeni aşağıda: Mach-O `_` öneki).
- Kanalın kendi sayaçları (`stats.anchored_reference`; dört hedefte de `durum tamam`, nokta `tutucu_v2`, tablo kanıtı
  `tamam`, sürüm `bilinmiyor`): ad verilen (i) 2 145, (ii) 1 309, (iii) 154, (iv) 102; kanıt satırı (aile / tek aday /
  kapıda kalan) (i) 93 / 67 / 130, (ii) 98 / 61 / 369, (iii) 4 / 7 / 55, (iv) 26 / 16 / 59; eşik altı 0; jenerik
  başvuru adı (aktarılmadı) 10 / 3 / 2 / 1; bilinen sorgu (ad yazılmadı) 0 / 0 / 1 / 0; `urun_bilinen_farki` 0 / 0 / 0 / 0.
- Kanalın adı koda ulaştı mı (`ozet/olcum/kanal_kayip.json`): (i) 2 104 / 2 145 (birleştiriciye girmeyen 35, kodda başka
  ad 6), (ii) 1 290 / 1 309 (18 / 1), (iii) 153 / 154 (1 birleştiricide `collides_with_existing_function`), (iv) 100 / 102
  (2 birleştiriciye girmedi). "Birleştiriciye girmedi" = `_add_bindiff`'in anahtar / ad süzgeci ya da korunan ön ad
  (ayrı sayılmadı).
- Öbür kanallar (kabul c; `ozet/olcum/kod_K_A_fark.json`, adres adres ad özeti): K'de ad taşıyıp A'da adı değişen
  anahtarların hepsi bu kanalın adına geçti ve hepsi K'de YANLIŞ olan eski `BinaryDiffer` adları: (i) 272 (271 yanlış →
  doğru, 1 yanlış → yanlış), (ii) 100 (96 → doğru, 4 → yanlış), (iii) 14 → doğru, (iv) 5 → doğru. Başka kanalın adı
  değişmedi; GCC tmux'ta ayrıca 1 başka-kanal adı değişti, 2'si kayboldu, 1 yeni geldi (hepsi yanlıştan yanlışa / yanlış).
  Yeni yanlış adlar: bu kanaldan (i) 19 + 1, (ii) 69 + 4, (iii) 2, (iv) 10; başka kanaldan yalnız (i)'de 1
  (kabul (c)'nin "yeni yanlış yalnız bu kanaldan" şartı (i)'de 1 adla tutmadı; nedeni incelenmedi).
- **H5 (korunan ön ad / doğru ad kaybı):** dört hedefte K'nin nüfus içi doğru adlarından A'da kaybedilen **0**
  (Debian tmux 136 → 1 190; planın 136'sı bugün de 136).

### Hipotezler

| | Ön kayıt | Sonuç |
|---|---|---|
| H1 | (i) alt ≥ 0,95; (ii) ≥ 0,909; (iii) ≥ 0,909; (iv) < 0,909 beklenir | **tuttu**: (i) 0,985; (ii) 0,929; (iii) 0,954; (iv) 0,826 (eşiğin altı, beklendiği gibi) |
| H2 | nüfus içi doğru ±%5: (i) 1 952–2 158, (ii) 1 132–1 252, (iii) 134–148, (iv) 84–92 | **tuttu**: 2 016; 1 179; 147; 86. Araştırmayla fark −39 / −13 / +6 / −2: kanalın adı koda ulaşmayan 41 / 19 / 1 / 2 (yukarıda) ve nüfus tanımı (`ks1` ↔ `kimlik_olc`) |
| H3 | bayrak kapalı kolda fark 0 | aşağıda ("Bayt eşitliği") |
| H4 | yanlış sınıfları (ii) tek taraflı, (i) satır içi + komşu | **ürün çıktısında ölçülmedi** (sınıflayıcı araştırma aracında; ürün adlarına bağlanmadı). Aynı girdinin araştırma sınıfları PK-3'te (tutucu_v2 havuzu 138 / 8 / 39 / 45 / 4) |
| H5 | taban doğru adı azalmaz | **tuttu** (kayıp 0) |

Kapsam beklentisi (TAHMİN; ön kayıt): (i) önce %2–10 → %7,6 (içinde), sonra %80–90 → %86,5 (içinde); (ii) ≈ %7 → %7,3,
%62–72 → %64,3 (içinde); (iii) önce %5–25 → **%0,0 (tutmadı, altında)**, artış 55–65 puan → **66,2 (tutmadı, az
üstünde)**; (iv) önce %5–25 → **%3,1 (tutmadı)**, artış 30–40 → 36,3 (içinde), yanlış 10–15 artar → **+5 (tutmadı)**.

### Karşı örnek (iv) ve sürüm etiketi (hüküm 9)

coreutils 9.7 ↔ 9.12'de kanalın Wilson alt sınırı 0,826 < 0,909: ölçülmüş satır (`basvuru:*`, tmux'tan) bu koşulda
geçerli değil. Ürün bunu ayırt edemiyor: sürüm `bilinmiyor` (`VersionDetector` dört hedefte de tespit vermedi), kanal
**ad yazdı** (tutucu güven 0,912 / 0,933 ve `basvuru_surumu_farkli_olabilir: true` ile). Karar kuralı gereği bu
koşulda kanal kanıt satırına inmeli → **bayrak kapalı kalır**; ayırt edici (sürüm uzaklığı) PK-9'un işi. Yazılan
güven (0,912 / 0,933) bu hedefte ölçülenden (0,826) yüksek: tek programdan (tmux) gelen satırın genellenmediğinin
ürün içi kanıtı.

## Hüküm 8 — ad hattı kapısı (I-2) ve geri kurma K4P / K5P (Debian tmux, başvurulu, K ↔ A)

Betik `ozet/betik/ad_hatti_kos.sh`; çıktılar `ozet/ad_hatti/`, `onsoz/{K,A}/`, `ad_bagi/ozet/`.

- **K4P / K5P** (`urun_onsoz_olc.py olc --s8-taban <kol> --yalniz debian/tmux --hedef urun --is 4`; 1 925 dosya, zaman
  aşımı 0): katı geçen dosya **K4P 447 → 447, K5P 636 → 636 (düşen yok)**. Gevşek geçen (`G`: seçenekle kapanabilen
  hata sayılmaz) ise 699 → 658 (**−41**; kazanılan 0). Düşen 41 dosyanın 71 hatasının hepsi "too few arguments to
  function call": K'de çağrılan işlev `FUN_…` ve bildirimsizdi (örtük bildirim, seçenekle kapanır), A'da çağrılan
  işlev artık adlı ve bildirimli, çağrı yerindeki argüman sayısı bildirimle uyuşmuyor. Ad yanlışlığı değil, çağrı /
  imza uyuşmazlığının görünür olması (ayrıntı incelenmedi; geri kurma hattına not).
- **`ad_bagi_olc.py islev_adi`**: `out/naming_map.json`'ın işlev adı kaydı 162 → 1 314; değişen 1 168 (1 160 kazanıldı,
  kanal `binary_extract` = kanalın adı sonraki yinelemede ön ad olarak; 8 `string_context/oz_ad` kaydı A'da yok).
- **`yapisal`** (yerel / parametre bağları): kaydı (yanlış değişkene giden) **0**, korundu 5 417, adı değişti 2,
  eklendi 14, düştü 250 (239'u `R1:call_graph_propagation`: çağrı grafiği üstünden yayılan parametre adı, çağrılan
  işlevin adı değişince düşüyor), belirsiz 3 535.
- **`dogruluk`** (dbgsym'e karşı, tam eşitlik): eşlenen bağ 3 960 → 3 763; doğru 101 → 96, yanlış 3 859 → 3 667.
  Geçiş tablosu (K'de yargılanan bağlar): doğru kaldı 96, **doğru → yok 5**, yanlış kaldı 3 404, yanlış → yok 183;
  **doğru → yanlış satırı yok (0)**. A'nın 3 667 yanlışından 263'ü K'de yargılanmamış bağlar (eşlenen kümeler farklı);
  bunların K'deki durumu bu tablodan okunmuyor (ölçülmedi). Gevşekte doğru 143 → 135.
- Yorum: yeni işlev adları yerel ad kanallarında doğruyu yanlışa çevirmiyor (gözlenen 0); çağrı grafiği yayılımının
  bir kısmını düşürüyor (5 doğru, 183 yanlış bağ düştü).

## Sınamalar, mutasyon, tam takım

- `tests/test_pk4_basvuru_kanali.py` 24 sınama (plan (a)–(f) + jenerik başvuru adı, bilinen sorgu, aile / tek aday,
  eşik altı, tablo düşüşü, sürüm etiketi, başvuru konumu, `veri_yok`, eşleyici hatası, hedef `static/` ve
  `deobfuscated` kopyası). `tests/test_p12a_on_ad_guveni.py`: beklenen tablo dört satırla; yeni sınama ön kayıt
  tablosuyla eşitliği ve eşik üstünü denetler. `test_pk1_basvuru_yontem_kapisi.py` bayatlamadı (değişmedi; 24 / 24).
- Yamalı ölçüm ağacında (`urun-0935fa1b-pk4yama`, yöntem kapısı yaması uygulanmış): PK-1 + PK-2 + PK-4 + P12a
  279 / 279 geçti; iki yama birlikte uygulanmış klonda (`yama_dogrula/`) `test_p15a_etkisiz` + PK-1 + PK-4 + P12a
  63 / 63 geçti.
- Mutasyon `scripts/measurement/mutation_specs_pk4.json`: **15 / 15 öldü** (plan m1–m5 + 10 ek: bilinen sorgu kapısı,
  karar kuralı, sürüm dizgisi, tablo düşüşü, `raw/` → `static/`, kanıt yazımı, sürüm etiketi, çağrı yerindeki bayrak,
  tek aday, hedef `static/` dizini); `git diff` temiz. Eski tanımlarda bayatlayan yok (`_feedback_naming_bindiff.py`,
  `naming_labels.py`, `kimlik/__init__.py`, `test_p12a`'ya bakan bütün `find` metinleri tekil kaldı).
- **Tam takım** (yamasız, ORTAK_D1 §2 gereği; worktree `0b7adcb1`; geçici veri bağlarıyla, koşudan sonra kaldırıldı;
  13:26–13:41, 873,7 sn, yük 11–13, yanında Ghidra koşuları): **13 491 geçti / 72 atlandı / 1 kaldı**. Kalan tek test
  beklenen: `tests/test_p15a_etkisiz.py::test_inert_registry_is_accurate` — "kayıtta ama okunuyor:
  binary_reconstruction.enable_anchored_reference_matching" (config yaması uygulanınca geçiyor; yukarıda). Taban
  13 466 / 73 / 0; fark +25 geçen = 24 (PK-4) + 1 (P12a). Atlanan 73 → 72: nedeni ayrılmadı (ölçülmedi).
  Günlük `ozet/tam_takim.log`.

## Açılma kararı için öneri

- PLAN'ın açılma koşulu: H1 tuttu **ve** PK-6'da en az iki başka programda sürümü eşli çiftlerde Wilson alt ≥ 0,909.
  H1 dört hedefte de ön kayıtla tuttu (üç hedefte eşiğin üstü, karşı örnekte altı). Öneri: **bayrak kapalı kalsın**.
  Nedenler: (1) ürün sürüm uzaklığını ayırt edemiyor ve coreutils'te kanal ölçülmüş satırdan çok daha kötü (0,826)
  ad yazıyor — PK-9 olmadan bayrak açılırsa eşik altı koşulda ad yazılır; (2) güven satırları tek programdan (tmux);
  (3) `yontem_kapisi` yaması olmadan kanalın adları birleştiriciye girmez (main'e alınırken iki yama birlikte).
- Açılmadan önce ayrıca: `urun_olc`'un okuduğu haritayı son yinelemenin / kodun adlarına bağlamak (bugün bu kanalı ve
  bütün birleştirici adlarını göremiyor) ve `out/naming_map.json` + `function_index.json`'ın birleştiricinin uyguladığı
  adları yazması (ayrı paket).
- Bugünkü başvuru yolu (`BinaryDiffer`, PK-1 kapılı) bayrak kapalıyken ürün çıktısına doğru ad eklemiyor, Mach-O
  başvuruyla ELF hedefe `_` önekli yanlış ad ekliyor (tmux +100, htop +14, sort +5): PK-1'in ölçtüğü `string_refs`
  kesinliği ürün çıktısında geçerli değil (ayrı paket; öneki soymak ya da yolu kanıt satırına indirmek).
