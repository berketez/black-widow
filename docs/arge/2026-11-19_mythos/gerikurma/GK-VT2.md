# GK-VT2 — önsözde veri bildirimi veri dökümünden ve kullanım biçiminden (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT2.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki); önceki paketler `GK-VT1.md`, `GK-C.md`, `GK-C2.md`, `GK-KT.md`, `GK-E2.md`.
- Dal: `worktree-agent-aae2e49be43ff96c8`; `git merge --ff-only dd2dda14` → `dd2dda14` (08:09). `import karadul` worktree'yi gösteriyor (`…/agent-aae2e49be43ff96c8/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT2/` (özet `ozet/`).
- Girdi (salt okunur): bugünkü S8 ürün tabanı `ANA/s8_taban_82595172/` (main `82595172`; `static/ghidra_data.json` dahil; `BITTI` 08:1x'te vardı). V4 için GK-VT1'in `GKVT1/tree_simgesiz_B` (ürün çıktısı + döküm) ve `GKVT1/tree_derleme/tree_simgeli.dSYM`; V5 için GK-E2'nin `GKE2/ozet/olc2_100.json`, `GKD/ana_dogrulama_gkd3/`, `GKD/gke2_aday/` (salt okunur).
- Başlangıç 08:09; `uptime` 08:13 yük 5,73 / 5,80 / 5,75.
- Sert son: 2026-12-02 11:00.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Dökümün alanları, önsözün veri yolu; değer kullanımı sayımı | bitti (envanter; ön kayıt §0) |
| 2 | Ön kayıt | bitti, `24cb0bae` |
| 3 | Karar + testler | bitti, `9c948df5` (34 test; +1 `fd74a1de`) |
| 4 | K4 kolu | bitti, `7b44c7aa`; ölçüm betiği `31a2cc04` |
| 5 | cat, S8 (V1–V3, V6, V7) | bitti (aşağıda) |
| 6 | Doğruluk (V4) | bitti (aşağıda) |
| 7 | K2 denetimi (V5) | bitti (aşağıda) |
| 8 | Mutasyon | bitti, `fd74a1de` (19 / 19; eski tanımlar 18 / 18, 17 / 17, 16 / 16) |
| 9 | Tam takım | bitti: 12 161 geçti / 55 atlandı / 0 kaldı (aşağıda) |

## Kalem 1 — envanter (08:15; ön kayıttan önce, clang yok)

`GKVT2/kesif/envanter.py` (koşu kökünde; çıktı `ozet/envanter_1.json`). Tablo ön kayıt §0'da. Önsözün veri yolu: `birim_onsozu` → `_veri_adi_mi` (Ghidra veri adı ya da `symbols.json`'daki ad, `_` öneki dahil) → tek biçim `extern undefined1 AD[];`; `_veri_kullanimi` adres / dizin / değer sayar ama biçime girmiyordu. Dökümün alanları GK-VT1.md "Şema"daki gibi; envanterde kullanılanlar `ad`, `tur`, `boyut`, `tip`, `oge_tipi`, `erisim_genislikleri`, `adres`.

## Kalem 3–4 — karar, testler, K4 kolu

- `bildirim.py`: `evren_kur(…, veri_dokumu=None)`; verilirse `veri_kararlari_kur` bütün birimlerdeki kullanımı toplar, ad başına `veri_karari` (ön kayıt §2, kural 1 / 1b / 2–7); `birim_onsozu` kararı birimin kullanımına göre uygular (`VeriBicimi`). Yeni adlar: `KAYNAK_DOKUM_TIPLI` / `_BOYLU` / `_ERISIM`, `NEDEN_VERI_BICIMI_BELIRSIZ`, `dokum_kaydi`, `dizi_tipli`, `dokum_c_tipi`, `veri_satiri`. İşlev bildirimi kısmı değişmedi. Modül saf (test `test_bildirim_modulu_saf`).
- `urun_onsoz_olc.py`: kol `K4` (K3 + döküm), `--s8-taban`, dosya başına `veri` sayımı (`veri_ozeti`: V1, biçim | kaynak | kural, eşleşme), K4'te ad düzeyi `veri_karar_ozeti` (karışık / farklı satırlı ad, veri imza tablosu adayı), belirlenimcilikte K4, `vt2` alt komutu.
- `tests/test_gk_vt2_veri_bildirimi.py`: 34 test (döküm yok / kesildi, eşleme, kuralların her satırı, `undefinedN` sınırı, dizi tipli kayıt, dizinleme, birimler arası tek satır, V1 kilidi, yardımcılar, belirlenimcilik, clang IR'de tekil bildirim değeri OKUR / dizi bildirimi adresi karşılaştırır (`-emit-llvm`, çalıştırılmaz), K4 kolu sayımları, döküm yoksa DUR, `--s8-taban` girdileri, veri imza adayı). GK-C / GK-C2 / GK-KT testleri değişmeden geçti (121 / 121); `test_gk_c_bildirim.py` bayatlamadı (döküm yokken yol aynı).
- Not (hook): her düzenlemede `check-consistency.sh` `OLLAMA` adlı sabiti `dizin_olc.py`'deki aynı adlı yolla karşılaştırıp uyarıyor; ikisi farklı kavram (etiket ↔ yol) ve bu paketten önce de böyleydi; `dizin_olc.py` listemde değil, dokunulmadı.

## Kalem 5 — ölçüm (S8, aynı girdi: `ANA/s8_taban_82595172`; 08:27–08:31, yük altında: `uptime` 08:27 9,59 / 7,32 / 6,21; 08:31 11,14 / 8,81 / 7,09)

**A-42 küçük sınama (cat, 08:27):** K3 41 → K4 46; V1 152 → 0; önsöz üretimi hatasız → TUTTU (46 ≤ 41 + 5, sınırda). S8'e geçildi.

Kıyas `ozet/vt2_kiyas_s8.{md,json}`; koşu `kos_s8.sh` / `kos_s8.log`.

| Çıktı | `.c` | geçen K3 → **K4** | düşen (K3'te V1 taşıyan) | yeni geçen | V1 K3 → **K4** | V1'li geçen dosya K3 → K4 | hata K3 → K4 | K4 kaynak: tipli / boylu / erişim / eski / yazılmayan |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 41 → **46** | 1 (1) | 6 | 152 → **0** | 1 → 0 | 543 → 463 | 25 / 58 / 50 / 47 / 36 |
| debian/sort | 247 | 93 → **98** | 1 (1) | 6 | 327 → **0** | 4 → 0 | 2 065 → 1 890 | 28 / 166 / 87 / 83 / 75 |
| debian/tree | 120 | 38 → **26** | 23 (23) | 11 | 469 → **0** | 23 → 0 | 1 110 → 965 | 65 / 373 / 38 / 109 / 9 |
| debian/htop | 613 | 143 → **150** | 2 (2) | 9 | 459 → **0** | 4 → 0 | 4 038 → 3 617 | 142 / 240 / 204 / 343 / 23 |
| debian/sqlite3 | 434 | 80 → **91** | 3 (3) | 14 | 361 → **0** | 6 → 0 | 4 350 → 4 063 | 62 / 182 / 130 / 293 / 27 |
| debian/zstd | 1 089 | 396 → **350** | 53 (53) | 7 | 1 190 → **0** | 53 → 0 | 10 403 → 13 803 | 20 / 493 / 1 026 / 243 / 3 |
| debian/tmux | 1 925 | 418 → **437** | 14 (14) | 33 | 1 136 → **0** | 18 → 0 | 12 488 → 11 207 | 154 / 558 / 1 022 / 341 / 64 |
| mac/tmux | 2 590 | 576 → **609** | 13 (13) | 46 | 1 208 → **0** | 33 → 0 | 12 612 → 12 233 | 615 / 677 / 0 / 92 / 136 |
| **S8 toplam** | 7 127 | **1 785 → 1 807** | **110 (110)** | **132** | **5 302 → 0** | **142 → 0** | 47 609 → 48 241 | 1 111 / 2 747 / 2 557 / 1 551 / 373 |

- K3 bu girdide de 1 785 (GK-KT'nin eski girdideki sayısıyla aynı; çıktı başına da aynı).
- "Veri simgesinin adresini değer yerine geçiren" sınıf (GK-KT'nin 78 dosyası) dosya düzeyinde sayıldı: K3'te geçen ve V1 geçişi taşıyan dosya **142 → 0** (bu girdide GK-KT'nin 78'inden geniş: yalnız yeni geçenler değil, K3'te geçen bütün dosyalar). Çağrı argümanı alt kümesi ayrıca sayılmadı.
- V1 ham (dizi tipli kayıtlar dahil) 5 390 → 88: K4'te kalan 88 geçiş kural 1 (kayıt dizi tipli: htop'ta 83 `*_class` / `Process_fields` `undefined1[N]`, mac/tmux 3, sort 1, tree 1); dizinin adı C'de adrese bozunur, Ghidra da öyle yazar: yanlış davranış adayı değil.
- **Düşen 110 dosyanın 110'u K3'te V1 taşıyordu** (değer olarak kullanılan veri dizi bildirilmişti). K4'teki kendi hataları: `cagri_tip` 363, `deger_tip_uyusmazligi` 35, `uye_erisimi_tip` 11, `eksik_bildirim_tanimlayici` 7; neden sınıfı: 105 "tekil bildirimle hata" (çoğu `-Wint-conversion`: `undefined8` değeri işaretçi parametresine geçiyor; tree'nin 19'u `__fprintf_chk(DAT_…, …)`, Debian'da `_stderr`), 5 "veri biçimi belirsiz" (bildirim yazılmadı). Hepsi dürüst kayıp: K3 bu dosyaları değişkenin adresini geçirerek derliyordu.
- **Yeni geçen 132 dosyanın K3'teki hatası:** 128'inde `deger_tip_uyusmazligi`, 4'ünde `cagri_tip` (ikisi de "incompatible pointer to integer conversion": dizi değer gibi tamsayıya atanıyor / geçiyordu). K4'te değer tekil bildirimden okunuyor; anlamı Ghidra'nın yazdığıyla aynı.
- Hata sınıfı farkı (S8, K4 − K3): `cagri_tip` +5 260, `uye_erisimi_tip` +432, `eksik_bildirim_tanimlayici[ghidra_DAT_PTR]` +292 (yazılmayan bildirim), `[diger_ad]` +162, `tamamlanmamis_tip` −71, `deger_tip_uyusmazligi` −5 442. zstd'de hata 10 403 → 13 803 (`_DAT_…` erişim kuralıyla `undefined8` olan adların işaretçi parametresine geçişi).
- Eşleşme (birim × ad, K4): birebir 6 242, önek 1 889, yok 208.
- Ad düzeyi (S8, 2 596 ad; karar tablosunun satırı): 1 → 44, 2 → 412, 3 → 748, 4 → 66, 5 → 301, 6 → 760 (erişim yok 538, değer kullanımı yok ama erişim kuralı tutuyor 152, kayıt yok 46, çok genişlik 20, 16 bayt 4), **7 (değer kullanılıyor, bildirim yazılmıyor) → 265** (kayıt yok 126 — `uRam…` / `UNK_…`; erişim yok 107; önek + tanımlı kayıt 17; 16 bayt erişim 11; çok genişlik 4). Çıktı başına `vt2_kiyas_s8.md`; **karışık kullanımlı ad 48, farklı satırla yazılan ad 0** (birimler arası tek bildirim tuttu; 48 adın hepsi bütün birimlerde aynı tekil satırla ya da değer isteyen birimlerde yazılmadan).
- **Veri imza tablosundan yararlanacak ad (hüküm 8; yalnız sayım):** 48 (Debian 7 çıktıda; `stderr` / `stdout` / `optind` / `optarg` / `program_invocation_name` … `_` önekleriyle); 48'inin hiçbiri K4'te tipli değil: 41 kural 4 (erişim genişliğiyle `undefinedN`), 5 eski biçim (kural 6), 2 yazılmadı (kural 7, `erisim_cok`). mac/tmux 0 (Mach-O'da bu adlar `PTR____stderrp_…` GOT yuvası olarak geçiyor; ad listesi bunları saymıyor).
- **V6 (döküm yokken bayt eşit): 8 / 8** (`ozet/v6_esitlik.json`; bu dalın kodu ↔ `dd2dda14`'ün `bildirim.py`'si, K3 evreni).
- **V7 (belirlenimcilik): 8 / 8** (`belirlenimcilik/belirlenimcilik_s8.json`; K1–K4 önsöz kümeleri iki üretimde eşit).

## Kalem 6 — doğruluk (V4; kendi derlediğimiz tree, Mach-O; 08:3x)

`veri_bildirimi_olc.py dogruluk` → `ozet/v4_dogruluk_tree.json`. K4'ün tree'de yazdığı veri bildirimleri (214 ad / 503 birim × ad; yazılmayan 0 ad / 8 birim × ad), adres → DWARF değişkeni (`.dSYM`, 122 adresli değişken). Ad düzeyinde:

| | Sayı |
|---|---|
| biçim doğru (tekil ↔ DWARF dizi değil; dizi ↔ DWARF dizi) | **99 / 103 (%96,1)** (tekil 86, dizi 13) |
| biçim yanlış | 4 (hepsi tekil: üçü `undefined1` → gerçekte 11 / 512 / 1 024 baytlık `char` dizisi, değer kullanımı ilk baytı okuyor; biri `undefined *` → gerçekte yapı dizisi, başındaki üye işaretçi) |
| yargılanamadı: kaydın adresinde başlayan DWARF değişkeni yok | 111 (bölüm: `__got` 64, `__common` 29, `__bss` 13, `__cstring` 2, `__const` 2, `__data` 1 — GOT yuvası ya da bir değişkenin içindeki adres; kaynak: `dokum_tipli` 68, `dokum_boylu` 42, eski 1) |
| `dokum_tipli` işaretçi tekil ↔ DWARF işaretçi | 10 doğru + 1 başındaki öğe işaretçi / 11 |
| `undefinedN` (kural 3; kural 4 tree'de çıkmadı) | **75 doğru / 79 (%94,9)**; 4 "başındaki öğenin boyu" (yapı / dizi); başka yanlış 0 |

Birim × ad düzeyinde: biçim doğru 313 / 321, `undefinedN` 271 doğru / 279 (8 ilk öğe).

## Kalem 7 — K2 denetimi (V5; 08:31, Ghidra kuyruğu `GKVT2 k2:veri_bildirimi`, 13 sn)

- Önsöz (GK-E2'nin aday önsözünün kipi: GK-0 tip kümesi, tablo yok) GK-E2'nin 200 biriminde yeniden üretildi; döküm yokken 200 / 200 GK-D'nin önsözüyle bayt eşit (sağlama). Bugünkü dökümle (aynı ikili: sha256 `0ad19f45…` iki kökte aynı, tmux için denendi) **15 birimin önsözü değişti**; GK-E2'nin K2 profiliyle derlendi (`k2_derle`, kök `GKVT2/k2_aday/`): 10 derlendi, 5 derlenmedi (hepsi `-Wint-conversion`: `undefined8` değer işaretçiye atanıyor / geçiyor; dürüst kayıp). `ozet/v5_k2_derle.json`.
- 15 çift aynı motorla önce (GK-E2'nin nesnesi) ve sonra (bu dalın nesnesi): `ozet/v5_k2_olc.json`. Önce, GK-E2'nin kaydıyla 15 / 15 aynı.

| | önce | sonra |
|---|---|---|
| `fark_var` | 5 | 1 |
| `fark_var_arayuz` | 4 | 1 |
| `fark_yok` | 6 | 8 |
| `hükümsüz` | 0 | 5 (derlenmeyen birim: aday nesnesi yok) |

- **debian/tmux `FUN_0018d270`: `fark_var` (kanal a: özgün `getenv`'e ulaşan kuyruk dalı ↔ aday dönüş) → `fark_var_arayuz` (kanal b, `değer:0x18cb40:x0`).** Aday artık `DAT_00222a00`'ı (kural 3, `extern undefined8 DAT_00222a00;`) okuyup dallanıyor; kalan fark, `void FUN_0018cb40(void)` çağrısına x0'ın aktarılmaması (çağrılanın kullanmadığı argüman yazmacı; GK-E2'nin kanal b sınıfı). Davranış farkı kalktı; arayüz farkı (G-3'ün hedefi) kaldı.
- Hükmü değişen 8 çift: 5 → `hükümsüz` (derlenmedi), 2 `fark_var_arayuz` (kanal d, x0) → `fark_yok` (dönüş değeri artık okunan veriden), `FUN_0018d270` yukarıda. **Yeni `fark_var` 0.** Değişmeyen `fark_var`: sort `FUN_00110fac` (kanal a, `abort` dönmez çağrı: GK-E2'nin "dönmez çağrı" sınıfı; veri bildirimiyle ilgisiz).
- A-46: yalnız P-code yorumlama; hiçbir ikili ya da nesne çalıştırılmadı. K2 damga yazmadı (A-47).

## Kalem 8 — mutasyon (08:34–08:36)

- `scripts/measurement/mutation_specs_gk_vt2.json`: **19 / 19 öldü** (`bildirim.py` 16: dökümsüz yol, önek eşlemesi, çok kayıt, önek + tanımlı kayıt, `undefinedN` boy sınırı, çok genişlik, kural 7 (V1 kilidi), kural 5, kural 1, dizgi öğesi, genel işaretçi, kipte olmayan tip, dizinleme, proje düzeyi karar, birimde kararın uygulanması, kesilen döküm; `urun_onsoz_olc.py` 3: K4'ün dökümü evrene vermesi, V1 sayımında dizi tipli kayıt, döküm yoksa DUR). İlk sürümde `gkvt2_betik_v1_dizi_tipli_sayar`'ı öldürecek sınama yoktu; yazılmadan önce eklendi (`test_betik_v1_dizi_tipli_kaydi_saymaz`).
- Dokunulan dosyalara bakan eski tanımlar yeniden: `mutation_specs_gk_c.json` **18 / 18**, `mutation_specs_gk_kt.json` **17 / 17**, `mutation_specs_gk_c2.json` (`urun_onsoz_olc.py`'ye bakan) **16 / 16**; bayatlayan `find` 0. Her koşudan sonra `git status` yalnız bu paketin dosyalarını gösterdi. Günlükler `GKVT2/ozet/mutasyon/`.

## Ön kaydın hükmü (`24cb0bae`; eşikler değişmedi)

| | Beklenti | Sonuç | Hüküm |
|---|---|---|---|
| S0 (cat) | K4'te V1 0, üretim hatasız, K4 ≤ K3 + 5 | 0; 41 → 46 | tuttu (sınırda) |
| V1 | K4'te dizi + değer geçişi 0, her çıktıda | **5 302 → 0** (8 / 8) | **tuttu** |
| V1 (GK-KT sınıfı) | V1'li geçen dosya K4'te 0 | **142 → 0** | **tuttu** |
| V1 TAHMİN | K3 3 500–5 000 geçiş; geçen dosyada 80–250 | 5 302; 142 | ilki **tutmadı** (üstünde), ikincisi tuttu |
| V2 | düşenlerin ≥ %70'i K3'te V1 taşıyan | **110 / 110 (%100)** | **tuttu** |
| V2 TAHMİN | K4 = K3 − 40 … − 250; yeni geçen 0–60 | **1 785 → 1 807 (+22)**; yeni geçen 132 | **tutmadı** (düşüş değil artış: K3'te dizi değer gibi tamsayıya atandığı için derlenmeyen 132 dosya tekil bildirimle geçti) |
| V3 TAHMİN | tipli %8–%25; boylu + erişim %40–%65; eski %20–%45; yazılmayan %2–%10 | 1 111 / 7 966 = %13,9; 5 304 / 7 966 = %66,6; 1 551 / 7 966 = %19,5; 373 / 8 339 = %4,5 | tipli tuttu; boylu + erişim **tutmadı** (1,6 puan üstünde); eski **tutmadı** (0,5 puan altında); yazılmayan tuttu |
| V4 | biçim doğru ≥ %70 | **99 / 103 (%96,1)** | **tuttu** |
| V4 | işaretçi tipi ≥ %80 | 10 / 11 (%90,9; 11. başındaki öğe işaretçi) | tuttu |
| V4 TAHMİN | `undefinedN` ≥ %70 | 75 / 79 (%94,9; 4 başındaki öğenin boyu) | tuttu |
| V5 | `FUN_0018d270`'te `fark_var` kalkar | `fark_var` → `fark_var_arayuz` (kanal b) | **tuttu**; TAHMİN `fark_yok` **tutmadı** |
| V5 | önsözü değişen 15 çiftte yeni `fark_var` 0 | 0 | **tuttu** |
| V6 | döküm yokken bayt eşit 8 / 8 | 8 / 8 | **tuttu** |
| V7 | belirlenimcilik 8 / 8 | 8 / 8 | **tuttu** |
| V8 | yeni mutant ≥ 10 hepsi ölür; GK-C / GK-KT yine ölür | 19 / 19; 18 / 18, 17 / 17 (+ GK-C2 16 / 16) | **tuttu** |
| Ana oturumun TAHMİNİ | 1 785 → 1 700–1 780; düşenlerin çoğu yanlış davranan aday | 1 807; düşenlerin 110 / 110'u V1 taşıyordu | sayıda **tutmadı** (üstünde), nedende tuttu |

## Notlar (GK-M, GK-H, sonraki dilimler için; öneri, karar değil)

1. **Veri imza tablosu** (hüküm 8; bu pakette yok): S8'de 48 ad (`stderr`, `stdout`, `optind`, `optarg`, `program_invocation_name` … `_` önekleriyle); 41'i kural 4 ile `undefinedN`, 5'i eski biçim, 2'si yazılmadı. `FILE *` parametresine giden `_stderr` K4'te `-Wint-conversion` ile derlenmiyor (düşen 110 dosyanın 60'ının metninde `_stderr` geçiyor: zstd 53 / 53, tree 5 / 23, htop 1 / 2, sqlite3 1 / 3; tree'nin öbür 18'inde `_stderr` yok; GK-KT'ye göre tree'de programın `FILE *` tutan bir `DAT_…` değişkeni `__fprintf_chk`'ya geçiyor, dosya dosya denetlenmedi): tablo bu adları tipli yapar, dosyaların bir kısmı anlamı doğru olarak geri gelir. Mach-O'da bu adlar GOT yuvası (`PTR____stderrp_…`) olarak geçiyor; tablo ayrıca o biçimi tanımalı.
2. **Önekli ad ayrı simge:** önsöz `_DAT_x` ve `DAT_x`'i iki ayrı ad olarak bildiriyor (S8'de önek eşleşmeli 1 889 birim × ad). Bağlamada (B2) ikisi aynı nesne olmalı: `_DAT_x`, `DAT_x`'in farklı genişlikte erişimi. Bildirim düzeyinde çözümü bu pakette yok (önsöz adı decompile çıktısındaki addır).
3. **Kalan derleme engelleri (K4):** `cagri_tip` +5 260 (çoğu `undefined8` değerin işaretçi parametresine geçişi: değer doğru okunuyor ama tip bilgisi yok), `uye_erisimi_tip` +432 (`_stderr->_IO_write_ptr` gibi), yazılmayan bildirim (`eksik_bildirim_tanimlayici[ghidra_DAT_PTR]`) +292. Bunların kaynağı tipin dökümde olmaması; uydurulmadı.
4. **16 bayt erişim** (SIMD; `erisim_kapsam_disi`) ve **çok genişlikli erişim** (`erisim_cok`): değer kullanımında yazılmıyor. `types.h`'ye 16 baytlık bir Ghidra tipi eklenip eklenmeyeceği GK-B / GK-TK zincirinin kararı.
5. **`_veri_kullanimi`'nın bilinen sınırı:** `(T *)&AD` değer sayılıyor (S8'de birkaç düzine; ön kayıt §2). Etkisi: ad ya tekil yazılıyor (anlam doğru) ya yazılmıyor (kayıp); yanlış davranış doğurmuyor. Düzeltme ayrı küçük paket.
6. **`FUN_0018d270`'in kalan farkı** kanal b: `void FUN_0018cb40(void)` çağrısına x0'ın aktarılmaması (çağrılanın imzası `void`); G-3 (arayüz) ya da imza kurtarma. Çıktıdaki "OPAQUE_PRED: always-false — DEAD CODE" yorumu bu birimde yanlış (GK-E2'nin notu; düzeltilmedi).
7. **Doğruluk zemini dar:** V4 yalnız tree'de (Mach-O, kendi derlememiz; 103 yargılanan ad; erişim kuralı 4 burada hiç çıkmadı). Debian ELF'te DWARF karşılaştırması yapılmadı; kural 4'ün (`_stderr` ve `_DAT_…`) doğruluğu ayrıca ölçülmedi.

## Tam takım (08:36:21 – 08:50:58, bir kez)

- Önce ORTAK_D1 §6'daki geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rs`: **12 161 geçti / 55 atlandı / 0 kaldı** (152 seçilmedi), 874,3 sn, yük altında (`uptime` 08:36 10,99 / 10,04 / 8,13; 08:50 20,43 / 17,94 / 13,95; başka ajanların koşuları da sürüyordu). Taban (ORTAK_D1 §11) 12 126 / 55 / 0 + bu paketin 35 testi = 12 161: **beklenenle aynı.** Günlük `GKVT2/ozet/tam_takim.log`.

## Koşu kökü ve disk

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT2/`: ölçüm sonunda 94,1 MB (`du -sk` 96 328 KB). Paket bitişinde `ozet/` dışı silindi (≈ 92 MB: `olcum/` K3 / K4 `dosyalar.jsonl` + önsöz dosyaları, `k2_aday/` 10 aday nesnesi + önsöz, kopyası `ozet/`'e alınmış betik / günlük / belirlenimcilik dosyaları). **Kalan `ozet/` 1,9 MB**: kıyaslar (`vt2_kiyas_{s0_cat,s8}.{md,json}`), `v4_dogruluk_tree.json`, `v5_k2_{derle,olc}.json`, `v6_esitlik.json`, `envanter_1.json`, `olcum_ozetleri/` (çıktı başına K3 / K4 `ozet.json` ve K4 ad düzeyi `veri_kararlari.json`; üçüncü taraf adı içerir, depoya girmez), `belirlenimcilik/`, `mutasyon/`, `kesif/` (envanter ve duman betikleri, taban `bildirim.py` kopyası), koşu betiği ve günlükleri, tam takım günlüğü ve yük künyeleri.
- `GKD/` altına yazılmadı (aday derlemesi kendi kökümde: `cift_kumesi.derle` kökü reddetmedi). Boş alan 08:51'de 269 GiB (`df`).
- Arka planda süreç kalmadı (`pgrep -P`).

## Doğrulanmayan / sınırlar

- V4 yalnız tree'de (Mach-O, kendi derlememiz); kural 4 (erişim genişliği) tree'de hiç çıkmadı, doğruluğu ölçülmedi; Debian ELF'te DWARF karşılaştırması yapılmadı.
- V5 yalnız GK-E2'nin 200 çiftinden önsözü değişen 15 çiftte; özgün ikilinin aynı olduğu tmux için sha256 ile denendi (öbür çıktılar için döküm aynı ikiliden varsayıldı; GK-E2'nin kökündeki ikililer bugünkü tabanınkilerle karşılaştırılmadı).
- Yeni geçen 132 dosyanın anlamı K2 ile sınanmadı (yalnız derlenme; K3'teki hatalarının sınıfı ve K4'teki bildirim kuralı yazıldı).
- "Veri imza tablosu adayı" sayımı elle yazılmış 26 adlık libc / POSIX listesine göredir (`VERI_IMZA_ADAYLARI`); kapsamı ayrıca denetlenmedi.

## Commit'ler (dal `worktree-agent-aae2e49be43ff96c8`, taban `dd2dda14`)

- `64957722` Belge: GK-VT2 ilerleme dosyası (künye, girdi)
- `24cb0bae` Belge: GK-VT2 ön kayıt (karar tablosu, V1–V8; ölçümden önce)
- `9c948df5` Özellik: önsözde veri bildirimi veri dökümünden ve kullanım biçiminden (GK-VT2)
- `7b44c7aa` Ölçüm: urun_onsoz_olc.py K4 kolu (K3 + veri dökümü), --s8-taban, veri sayımları, vt2 kıyası
- `31a2cc04` Ölçüm: veri_bildirimi_olc.py — V6 bayt eşitliği, V4 DWARF doğruluğu, V5 K2 denetimi (GK-VT2)
- `8d19070e` Belge: GK-VT2 ilerleme — S8 K3 → K4, V4 doğruluk, V5 K2 denetimi, V6 / V7
- `fd74a1de` Test: GK-VT2 mutasyon tanımı (19 / 19) ve V1 dizi tipli kayıt sınaması
- `49d8da2c` Belge: GK-VT2 — mutasyon, ön kaydın hükmü, notlar
- `25d9205d` Belge: GK-VT2 — ad düzeyi kural dağılımı, GK-KT sınıfının dosya düzeyi sayımı
- (bu commit) Belge: GK-VT2 tam takım, koşu kökü, kapanış

## PAKET BİTTİ
