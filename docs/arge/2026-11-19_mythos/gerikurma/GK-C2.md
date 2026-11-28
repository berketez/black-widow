# GK-C2 — ürün kipinde birleşik ölçüm (onarılmış `types.h` + birim önsözü) ve tip kümesi (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKC2.md`; koşullar `ORTAK_D1.md` §9 (28 Kasım akşam eki); önceki paketler `GK-B.md`, `GK-C.md`.
- Dal: `worktree-agent-af24e2ff3619200fb`; `git merge --ff-only main` → `e1f8d2c4` (18:47). `import karadul` worktree'yi gösteriyor (`…/agent-af24e2ff3619200fb/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKC2/` (özet `ozet/`).
- Girdiler (salt okunur; 18:5x'te yerinde görüldü): onarımlı yeniden oynatma `ANA/dogrulama/gkb/s8/<anahtar>/out/src` (8 çıktı; `.c` sayıları 109, 247, 120, 434, 613, 1 925, 1 089, 2 590) ve `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src` (13 159 `.c`); bildirim kaynakları (statik dökümler) `ANA/s8_taban_534e252b/<anahtar>/ws/workspaces/*/*/static` ve `ANA/ollama_ba_kapali/ws/workspaces/*/*/static`.
- Başlangıç 18:47; `uptime` 18:51 yük 5,50 / 5,64 / 6,14 (üç ajan birlikte); disk kullanılan 788,5 GB, boş 178,8 GB.
- Sert son: 2026-11-28 21:30.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — tip kümesi saf işlevi, ölçüm betiği, testler, mutasyon (18:55–19:06; commit `2c823ac4`)

- `karadul/reconstruction/gerikurma/tip_kumesi.py` (yeni; saf, hiçbir yerden çağrılmıyor): `ad_alani(metin)` → `AdAlani` (tipler: ad → tür; enum sabitleri; makrolar; nesneler; `siradan_adlar`), `tip_kumesi(metin)` → `frozenset`. Kural ön kayıt §2'de. Yorum / dizgi atılır, önişlemci satırlarından yalnız `#define` okunur; koşullu derleme değerlendirilmez (GK-B'nin başlığında yalnız başlık koruması var; doğruluk H5'te derleyiciyle sınanır).
- `scripts/arge/gerikurma/urun_onsoz_olc.py` (yeni): `tipler` (H5), `olc --kol K0|K0i|K1|K2`, `belirlenimci` (H6), `kiyas`. Ölçüm aracı `derlenebilirlik.py` (GK-C'nin `onsoz_olc.py`'si üzerinden aynı modül nesnesi; ikisi de değiştirilmedi). GK-A'nın aracı kullanılmadı (gerekçe ön kayıt §1).
- Keşif (ölçüm değil; yapay başlık, hedef kod değil; `GKC2/kesif/t_tip.py`): `typedef AD x;` enum sabiti / işlev adı / tanımsız adda "unknown type name" hatası; etiket için `void f(struct X *);` görünür olmayan etikette yalnız `-Wvisibility` uyarısı verir → sınama satırında uyarı `_Pragma` ile yalnız o satırda hataya yükseltildi (başlığın kendi uyarıları etkilenmez); eksik etikette `sizeof` hata.
- `tests/test_gk_c2_tip_kumesi.py`: 25 test (typedef biçimleri, etiket tam / eksik, prototip kapsamı, iç içe tanım, enum sabiti, yorum / dizgi, makrolar, nesne bildirimi, ürünün önsöz satırları, belirlenimcilik, `evren_kur` ile birlikte, clang ile küme sağlaması iki yönde, yapay projede dört kol + çakışma + geriye gitme).
- Mutasyon `scripts/measurement/mutation_specs_gk_c2.json`: 15 / 15 öldü. İlk koşuda `gkc2_islev_gibi_makro_tip` hayatta kaldı: eşdeğer mutant (işlev benzeri makronun yakalanan gövdesi her zaman `)` içerdiği için tip makrosu sayılamaz; `continue` savunma satırı). Aynı kuralın başka yerini bozan `gkc2_makro_adi_kaybolur` ile değiştirildi, öldü. `git status` yalnız yeni dosyalar.
- Eski mutasyon tanımları: bu paket var olan hiçbir ürün dosyasına dokunmadı; yeniden koşulacak eski tanım yok.

### Kalem 2 — ön kayıt (19:06; commit `21ccdfe6`, ölçümden önce)

`GK-C2_on_kayit.md`: kollar, tip kümesi kuralı, çakışma sayımı, S0 / M1 / H1–H7, TAHMİN aralıkları. Ön kayıttan önce yalnız ayrıştırıcı envanteri koşuldu (tip kümesi boyları; clang yok, önsöz üretilmedi).

### Kalem 3 — H5 (tip kümesinin derleyici sağlaması; 19:07, 13 sn)

`GKC2/tipler/tipler_h5.json`. **TUTTU, 9 / 9**: kümenin her adı tek satırlık dosyada tip olarak derlendi (cat 140 / 140, sort 205 / 205, tree 141 / 141, sqlite3 169 / 169, htop 220 / 220, debian/tmux 237 / 237, zstd 195 / 195, mac/tmux 262 / 262, Ollama 320 / 320). Tamlık: `etiket_tam`'ın hepsinde `sizeof` geçti, `etiket_eksik`'in hiçbirinde geçmedi (9 / 9). Geri çağırma: başlıkta geçen, kümede olmayan tanımlayıcıların (cat 381 … Ollama 1 795) hiçbiri tip olarak derlenmedi; derleyicinin öntanımlı 31 `__…__` makrosu (`__INT8_TYPE__` …) ayrı sayıldı. `uptime` 19:07 yük 2,49.

### Kalem 4 — S0 küçük sınama (debian/cat, dört kol; 19:07:58–19:08:03)

`GKC2/ozet/gkc2_kiyas_s0_cat.md`. **TUTTU:** K0 geçen 5 = GK-B, başlık (types.h) hatası 0, dosya başına `hata_K` GK-B'nin kaydıyla eşit; K0i dosya dosya = K0; K1'in önsöz kümesi özeti GK-C'ninkine eşit; K1 34 ≥ 5; K2 **41** ≥ 5. K1 = 34 = GK-C'nin önsöz kipindeki bildirimli sayısı. `tip_eksik` çağrı çifti 66 → 0. Önsözde 4 hata (2 birim × `main`'in Ghidra imzası: "must return int", "argument array"; GK-C'nin bildiği GK-G kalemi). Büyük ölçüme geçildi.

### Ara bulgu — çakışma sayımında betik hatası (19:13; commit `6dd34ea4`)

- S8'in ilk koşusunda (19:08:39–19:12:35) mac/tmux K1'de 85 "sessiz çakışma" çıktı (75'i `err`). Neden betikte: atlaması kapalı ikinci önsözün veri adları boş işlev kümesiyle kuruluyordu; `evren_kur` Mach-O `_ad` simgesinin iki adayından biri işlev adıysa ikisini de dışlıyor, boş kümeyle dışlamıyordu. Ön kayıt §2'nin tanımı ("aynı evrenle, yalnız iki atlama kapalı") böyle değildi: uygulama tanıma çekildi, tanım değişmedi.
- Etki yalnız çakışma sayımında: derlenen önsözler ve clang sonuçları aynı (ikinci önsöz ölçülmez). İlk koşunun K1 / K2 kayıtları `GKC2/olcum_cakisma_hatali/`'ya taşındı (silinmedi); K1 / K2 S8'de yeniden koşuldu.
- Test (yapay projede `_yerel` işlev + simge, birimde yerel değişken `yerel`): eski satırla kırmızı, yenisiyle yeşil. Yeni mutant `gkc2_ham_veri_islevsiz`; mutasyon 16 / 16.
- Yeniden koşu (19:15:17–19:17:23): K1 / K2'nin derleme sonuçları (durum, `hata_K`, `hata_G`, hata yeri, önsöz sha256) ilk koşuyla 16 / 16 kök × kolda dosya dosya eşit (`kesif/iki_kosu_esit.py`; fark 0). mac/tmux'taki sahte sessiz çakışma 85 → 0.

### Kalem 5 — S8 ölçümü bitti; Ollama başlıyor (19:18)

- Kıyas `GKC2/ozet/gkc2_kiyas_s8_v2.md` / `.json`. Süre (yük altında; süre hükmü yok): S8'in 7 çıktısı dört kolda 19:08:39–19:12:35, K1 / K2 yeniden koşusu 19:15:17–19:17:23; `uptime` yük 3,5 → 9,2.
- **S8 (8 çıktı), ürün kipinde geçen dosya K0 → K1 → K2: 877 → 1 631 → 1 705 / 7 127 (%12,3 → %22,9 → %23,9).** İşlev düzeyi "dosyası geçen işlev" aynı sayılar / 10 316 (%8,5 → %15,8 → %16,5); "gövdesi temiz işlev" 1 880 → 2 720 → 2 794. Hata K 79 013 → 52 642 → 50 370; types.h'de hata 0 / 0 / 0; önsözde hata K1 98, K2 104.
- Çıktı başına K2: cat 41, sort 93, tree 19, htop 142, sqlite3 80, zstd 350, debian/tmux 418, mac/tmux 562.
- K1 = GK-C'nin önsöz kipindeki sayılar, 8 / 8 çıktıda yalnız sayı değil geçen dosya kümesi de aynı (`kesif/k1_kume_gkc.py` → `ozet/k1_kume_gkc.json`); E1 de aynı (1 535 / 52 / 44).

### Kalem 6 — Ollama (19:18:03–19:37:08), H6, kıyas

- Kol süreleri (yük altında; süre hükmü yok): K0 269,7 sn, K0i 304,3 sn, K1 241,8 sn, K2 270,1 sn (önsöz üretimi hariç); `uptime` yük 4,6 → 10,8 → 7,3.
- **Ollama, ürün kipinde geçen dosya K0 → K1 → K2: 887 → 1 106 → 1 106 / 13 159 (%6,7 → %8,4 → %8,4).** K1'in geçen kümesi GK-C'ninkinin üst kümesi (1 047 + 59; GK-C'de geçip K1'de geçmeyen 0): ürün başlığının tanımladığı tipler (GK-B'de de önsöz 852 → ürün 887). K2'de `tip_eksik`'in 145 çiftinin hepsi yazıldı, yeni geçen dosya yok (o birimlerin başka engelleri var; `eksik_bildirim_islev` −8, `cagri_tip` +12).
- H6 (`belirlenimcilik/belirlenimcilik_tum.json`, 19:24–19:27, clang'sız): 9 / 9 eşit; ölçülen K1 / K2 önsöz kümelerinin özetleri de belirlenimcilik koşusununkiyle 18 / 18 aynı.
- Son kıyas: `GKC2/ozet/gkc2_kiyas_tum.md` / `.json`; `tip_eksik` nedenleri `ozet/tip_eksik_neden.json`; K1 ↔ GK-C kümesi `ozet/k1_kume_gkc.json`.

## Sonuç

**İlk satır: ürün kipinde (onarılmış `types.h` etkin) tek başına derlenen dosya, yalnız ürün → + GK-C önsözü → + önsöz ve `types.h` tip kümesi: S8 877 → 1 631 → 1 705 / 7 127 (%12,3 → %22,9 → %23,9); Ollama 887 → 1 106 → 1 106 / 13 159 (%6,7 → %8,4 → %8,4). İşlev düzeyi ("dosyası geçen işlev"): S8 877 → 1 631 → 1 705 / 10 316 (%8,5 → %15,8 → %16,5); Ollama 887 → 1 106 → 1 106 / 13 554 (%6,5 → %8,2 → %8,2). Bunların içinde tipi bilinmeyen veriyi dizin ya da değer olarak kullanan (E1-iii; derleniyor ama anlamı denetlenmemiş): K2'de S8 65, Ollama 67; düşülünce S8 1 640, Ollama 1 039.**

| Çıktı | `.c` | geçen K: K0 → K1 → **K2** | işlev: gövdesi temiz K0 → K1 → K2 | hata K: K0 → K1 → K2 | types.h'de hata | önsözde hata K1 / K2 | K2 E1: veri yok / yalnız `&AD` / dizin-değer | geriye giden K1 / K2 |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 5 → 34 → **41** | 69 → 99 → 106 | 862 → 547 → 509 | 0 / 0 / 0 | 4 / 4 | 27 / 13 / 1 | 0 / 0 |
| debian/sort | 247 | 32 → 86 → **93** | 154 → 209 → 216 | 2 947 → 2 124 → 2 016 | 0 / 0 / 0 | 0 / 6 | 74 / 15 / 4 | 0 / 0 |
| debian/tree | 120 | 8 → 15 → **19** | 70 → 78 → 82 | 2 297 → 1 356 → 1 242 | 0 / 0 / 0 | 4 / 4 | 12 / 3 / 4 | 0 / 0 |
| debian/htop | 613 | 69 → 132 → **142** | 243 → 308 → 318 | 6 311 → 4 394 → 4 144 | 0 / 0 / 0 | 10 / 10 | 138 / 0 / 4 | 0 / 0 |
| debian/sqlite3 | 434 | 57 → 75 → **80** | 296 → 315 → 320 | 5 792 → 4 595 → 4 437 | 0 / 0 / 0 | 6 / 6 | 72 / 2 / 6 | 0 / 0 |
| debian/zstd | 1 089 | 164 → 329 → **350** | 279 → 445 → 466 | 24 981 → 13 193 → 12 092 | 0 / 0 / 0 | 42 / 42 | 343 / 0 / 7 | 0 / 0 |
| debian/tmux | 1 925 | 243 → 414 → **418** | 463 → 635 → 639 | 17 910 → 13 261 → 13 005 | 0 / 0 / 0 | 10 / 10 | 393 / 7 / 18 | 0 / 0 |
| mac/tmux | 2 590 | 299 → 546 → **562** | 306 → 631 → 647 | 17 913 → 13 172 → 12 925 | 0 / 0 / 0 | 22 / 22 | 527 / 14 / 21 | 0 / 0 |
| **S8 toplam** | 7 127 | 877 → 1 631 → **1 705** | 1 880 → 2 720 → 2 794 | 79 013 → 52 642 → 50 370 | 0 / 0 / 0 | 98 / 104 | 1 586 / 54 / 65 | 0 / 0 |
| mac/Ollama | 13 159 | 887 → 1 106 → **1 106** | 888 → 1 384 → 1 384 | 469 710 → 397 882 → 397 886 | 0 / 0 / 0 | 26 893 / 26 893 | 1 022 / 17 / 67 | 0 / 0 |

- K0i (yalnız `-include types.h`) 9 / 9 çıktıda dosya dosya K0'a eşit (`hata_K`, `hata_G`): önsözden önce başlığın `-include` ile verilmesi ölçümü değiştirmiyor. Dosya zaman aşımı 0 (her kolda).
- G sütunu (bilgi için; hükme girmez): S8 3 996 → 3 005 → 2 995, Ollama 1 626 → 1 619 → 1 619 — bildirim gelince G düşüyor (GK-C'nin bulgusu, ürün kipinde de).

### Hipotezler (ön kayıt `21ccdfe6`; eşikler değişmedi)

| | Hüküm | Ayrıntı |
|---|---|---|
| S0 (cat küçük sınama) | **TUTTU** | yukarıda kalem 4 |
| M1 (K1 = GK-C'nin önsözü) | **TUTTU, 9 / 9** | önsöz kümesi özeti ve yazılmayan çağrı sayımları GK-C'yle aynı; E1 S8'de aynı; geçen küme S8'de 8 / 8 aynı, Ollama'da üst küme |
| H1 (K0 = GK-B, başlık hatası 0) | **TUTTU, 9 / 9** | 5, 32, 8, 69, 57, 164, 243, 299; Ollama 887; dosya başına `hata_K` GK-B'nin `olcum_urun` kaydıyla 9 / 9 eşit; types.h'de hata 0 |
| H2 (K2 ≥ GK-C bildirimli) | **TUTTU, 9 / 9** | 41 ≥ 34, 93 ≥ 86, 19 ≥ 15, 142 ≥ 132, 80 ≥ 75, 350 ≥ 329, 418 ≥ 414, 562 ≥ 546; Ollama 1 106 ≥ 1 047 (TAHMİN: tutar) |
| H3 (`tip_eksik` çağrı çifti ≤ %10) | **TUTTU** | S8 2 177 → **40** (%1,8; eşik 217); Ollama 145 → **0**. TAHMİN S8 için "tutmaz, 150–600" idi: **TAHMİN tutmadı** (GK-B'nin tanımsız bıraktığı tiplerin payı beklenenden küçük; ön kayıttaki "mac/tmux'ta `ID` / `SEL` eksik" dayanağı yanlıştı: K1'de `ID` / `SEL` 132'şer kez Ollama'da, mac/tmux'un 301 çiftinin hepsi kendi `types.h`'siyle kapandı — `FILE`, `pid_t`, `va_list`, `__darwin_ct_rune_t` …) |
| H4 (geriye gitme 0) | **TUTTU** | K0'da geçip K1 ya da K2'de düşen dosya 9 / 9 çıktıda 0 |
| H5 (tip kümesinin derleyici sağlaması) | **TUTTU, 9 / 9** | kalem 3 |
| H6 (belirlenimcilik) | **TUTTU, 9 / 9** | tip kümesi, K1 ve K2 önsöz kümeleri iki üretimde eşit |
| H7 (mutant ≥ 8, hepsi ölür) | **TUTTU** | 16 / 16 (ölçüm sırasında bulunan betik hatası için eklenen 1 dahil) |

Beklenen büyüklükler (TAHMİN) ↔ ölçülen: K1 S8 1 600–1 660 ↔ 1 631 (tuttu); K1 Ollama 1 040–1 100 ↔ 1 106 (**tutmadı**, 6 üstünde: ürün başlığının tiplerinin K1'e katkısı hesaba katılmamıştı); K2 S8 1 650–1 900 ↔ 1 705 (tuttu); K2 Ollama 1 047–1 100 ↔ 1 106 (**tutmadı**, aynı neden); yazılan çakışma S8 0–50 ↔ 0; sessiz çakışma S8 5–60 ↔ 52, Ollama 0–20 ↔ 0 (bildirim düzeyinde; aşağıda yazılmayan çağrı düzeyinde 5).

### Önsöz bildirimi ↔ `types.h` çakışmaları (sınıf ve sayı; hiçbiri giderilmedi)

- **Yazılan (önsözde yazılan bildirimin adı `types.h`'de sıradan bir ad): 0** — K1 ve K2, 9 / 9 çıktı. Enum sabiti, makro, typedef adıyla aynı adlı bildirim yazılmadı; önsözdeki hataların hiçbiri çakışma sınıfında değil (`tip_celiskisi_bildirim` önsözde 0).
- **Sessiz, `islev~tip` (aynı ad hem `types.h`'de typedef hem işlev; bildirim.py tip kümesindeki adı bildirmiyor): K2'de S8 52 birim × ad (44 birim), Ollama 0; K1'de 0.** Çıktı başına: sort 10, tree 6, htop 16, sqlite3 7, zstd 4, debian/tmux 9; cat ve mac/tmux 0. Adlar GK-B'nin bildirdiği aile: `stat`, `sigaction`, `statfs`, `statvfs`, `sysinfo`, `stat64` (CTypeRecoverer'ın `typedef struct X X;` ileri bildirimi C'de etiket ad alanındaki adı sıradan ad alanına taşıyor; libc'de aynı ad işlevin adı). Bu birimler her üç kolda da derlenmiyor (gövdede `stat(…)` çağrısı typedef adına çarpıyor); K1'de bu işlevler zaten `tip_eksik` idi.
- **Sessiz, yazılmayan çağrı düzeyinde (`nitelikli_ad`~tip): Ollama'da 5 çağrı çifti** (K1 25 → K2 20 `nitelikli_ad` çağrısı): C++ kurucusunun adı sınıfın adıyla aynı (`exception`, `length_error`, `logic_error`); ad K2 tip kümesinde. İki kolda da bildirim yazılmıyor (nitelikli ad kuralı); yalnız sayım sınıfı değişiyor. Bu sınıf ön kayıttaki "sessiz" tanımının (yazılmayan *bildirim*) dışında kaldı, ayrıca sayıldı (`kesif/nitelikli_tip.py`).
- **`types.h`'de doğan hata: 0** (K1, K2; 9 / 9).
- **Önsözde doğan hata (çakışma değil; tanımın kopyası olan bildirimin kendisi geçersiz):** S8 K1 98 → K2 104, Ollama 26 893 / 26 893. Sınıflar: dizi döndüren işlev bildirimi (`undefined1 [16] f(…)`; `gecersiz_bildirim` + `deger_tip_uyusmazligi` çifti; S8 76, Ollama 26 888), `main`'in Ghidra imzası ("must return int" + "argument array"; S8 K1 22 → K2 28: sort'ta `main`'in bildirimi K2'de yazılabildi), Ollama'da 5 sözdizimi. GK-C'nin önsöz kipindeki sayılarla aynı (S8 98, Ollama 26 893).

### `tip_eksik`'ten kalanlar ve nedeni (K2; `ozet/tip_eksik_neden.json`)

- S8'de kalan 40 çağrı çifti (cat 0, sort 7, tree 4, htop 5, sqlite3 2, zstd 14, debian/tmux 8, mac/tmux 0); Ollama 0.
- **32 çift: tip `types.h`'de yalnız yorumda** (GK-B'nin "tanımsız tip" yorumu; Ghidra'nın tip dökümünde tanımı yok): `__sighandler_t`, `__compar_fn_t`, `__compar_d_fn_t`. **8 çift: tip `types.h`'de hiç geçmiyor**: Ghidra'nın işlev tanımı tipleri (`__start_routine`, `__errfunc`; tanım başlığında `__start_routine *__start_routine` biçiminde), dökümde yok. K1 kümesinde olup `types.h`'de olmadığı için eksik kalan: 0. Hiçbiri uydurulmadı.

### Kalan hata sınıfları (K2; GK-G, GK-H, GK-M'e girdi)

- **S8 havuzu (50 370 hata):** `cagri_tip` %41,6, `deger_tip_uyusmazligi` %25,2, `eksik_bildirim_islev` %19,7, `uye_erisimi_tip` %7,5, `yeniden_tanim` %1,9, `eksik_bildirim_tanimlayici` %1,8, `tamamlanmamis_tip` %1,4; önsözde (başlık) %0,2. K2 − K1 farkı: `eksik_bildirim_islev` −2 279, `deger_tip_uyusmazligi` −142, `cagri_tip` +147 (yeni bildirimler çağrı noktası ↔ tanım imza farkını gösteriyor: GK-H).
- **Ollama (397 886 hata):** `eksik_bildirim_tanimlayici` %53,8 (Ghidra yazmaç değişkenleri; GK-G / GK-L), `uye_erisimi_tip` %12,6, `cagri_tip` %9,8, `deger_tip_uyusmazligi` %9,8, önsözdeki dizi döndüren bildirim %6,8, `eksik_bildirim_islev` %3,2, `sozdizimi_beklenen` %3,0.
- Yazılmayan çağrı çiftleri (K2; bu paketin bilerek yazmadığı): S8 imza bilinmiyor 4 766, p-code 922, kaynak yok 323, çelişki 5, nitelikli 6; Ollama imza bilinmiyor 1 678, p-code 4 202, kaynak yok 2 676, çelişki 19, nitelikli 20.

### GK-M için notlar

1. **Tip kümesi** `tip_kumesi(types.h metni)` saftır; ürüne bağlanınca kurucunun o koşuda ürettiği `types.h` metninden (dosyaya yazmadan önceki metin) çağrılmalı. Küme 9 / 9 çıktıda derleyiciyle doğrulandı (H5); başlığın biçimi değişirse (ÇA-B / ÇA-C) H5 sınaması yeniden koşulmalı (`urun_onsoz_olc.py tipler`).
2. **Sıra:** derleme biriminde `types.h` önsözden ÖNCE gelmeli (`-include types.h -include <önsöz>` ya da önsözün ilk satırı `#include "types.h"`); önsöz `types.h`'nin tiplerini anıyor. K0i ölçümü bunun yalnız sırayı değiştirdiğini, sonucu değiştirmediğini gösterdi (9 / 9).
3. **Beklenen oran (bu ölçümün söylediği):** bildirimler ürüne bağlanırsa, bugünkü çıktıyla tek başına derlenen dosya S8'de %23,9, Ollama'da %8,4 (E1-iii düşülünce %23,0 ve %7,9). B1 sütunu E1-iii'yi ayrı göstermeli (GK-C notu 8).
4. **`stat` ailesi** (52 birim × ad, 44 birim): çözüm bildirimi silmek ya da tipi silmek değil; CTypeRecoverer'ın libc'de işlev adıyla aynı olan etiketlere `typedef struct X X;` yazması kök neden. Bu, `c_type_recoverer.py`'nin (GK-B / ÇA-B zinciri) kararıdır; bu pakette dokunulmadı ve ölçülmedi.
5. **Önsözde geçersiz bildirim** (dizi döndüren işlev, `main`'in Ghidra imzası): tanımın kendisi derlenmediği için K sayısını değiştirmiyor ama hata sayımını şişiriyor (Ollama 26 893 / 397 886). GK-G ya da GK-M bunları "geçersiz tanım" diye ayrı saymalı (GK-C notu 3 ve 7, ürün kipinde de aynı sayı).
6. **Kalan `tip_eksik`** (S8 40 çift) yalnız Ghidra'nın tip dökümü genişlerse gelir (işlev tanımı tiplerinin imzası, `__sighandler_t` gibi typedef'lerin tabanı): ÖL-3 zincirine öneri; uydurulmaz.
7. **İmza bilinmiyor** (S8 4 766, Ollama 1 678 çift) en büyük yazılmayan sınıf olarak kaldı: kitaplık başlıklarından imza tablosu ayrı bir kaynak eklemesidir (gönderim hüküm 4), ayrı ön kayıtla.

### Doğrulanmayan / kalan

- Yalnız ana makine üçlüsüyle ölçüldü (GK-B'nin H1 / H2'siyle aynı); hedef üçlüsü + `-ffreestanding` kolu bu pakette koşulmadı (GK-B'de K0 için iki üçlü aynı geçen sayıyı vermişti; K1 / K2 için ölçülmedi).
- "Tipi bilinmeyen veriye atfedilen hata" GK-C'nin yaklaşık atfıdır (S8 K2 9 533, Ollama 38 199); elle doğrulanmadı.
- Sessiz çakışma sayımı ölçülmeyen ikinci önsözden çıkar (aynı evren, iki atlama kapalı); ilk sürümündeki hata ölçümde bulundu ve düzeltildi (ara bulgu); düzeltilmiş sayım yalnız yapay projede ve bu 9 çıktıda denendi.
- `_aday_olmayanlar` (H5 geri çağırma) yalnız başlıkta geçen tanımlayıcıları sınar; başlıkta hiç geçmeyen bir adın tip olmadığı ayrıca gösterilmedi (gerek yok: derleyici başlıkta olmayan adı tip yapamaz, derleyicinin öntanımlı `__…__` makroları hariç).
- K2'nin Ollama'da yeni geçen dosya üretmemesinin birim başına nedeni ayrıştırılmadı (sınıf farkı yalnız toplamda: `eksik_bildirim_islev` −8, `cagri_tip` +12).
- Ürün davranışı değişmedi: `tip_kumesi.py` ürünün hiçbir yerinden içe aktarılmıyor (`grep`: `karadul/` ve `ui/` içinde yalnız kendi paketi; `c_type_recoverer.py`'deki eşleşme GK-B'nin yorumundaki belge yolu). Var olan hiçbir dosya değişmedi (`git diff e1f8d2c4..HEAD --stat`: 6 yeni dosya).

## Tam takım (19:37:40 – 19:47:51)

- Önce ORTAK_D1 §6'daki geçici bağlar (`vendor`, `sigs`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`: **11 639 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi), 621,6 sn, yük altında (`uptime` 19:37 6,55 / 7,16 / 7,01; 19:47 4,53 / 5,07 / 5,79). Taban (`DURUM.md`, birleşik main `e1f8d2c4`) 11 614 / 28 / 0 + bu paketin 25 testi = 11 639: beklenenle aynı. Günlük `GKC2/ozet/tam_takim.log`.

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKC2/` — 741 MB (`du -sh`, 19:48): `olcum/` (dört kolun `dosyalar.jsonl`'leri ve K1 / K2 önsöz dosyaları; üçüncü taraf adı içerir, depoya girmez), `olcum_cakisma_hatali/` 92 MB (çakışma sayımı hatalı ilk S8 K1 / K2 koşusu; derleme sonuçları ikinciyle dosya dosya eşit), `tipler/`, `belirlenimcilik/`, `kesif/` (keşif ve ek rapor betikleri), `kos.sh`, `kos.log`, özet `ozet/` 296 KB (kıyas JSON / MD, `tipler_h5.json`, `belirlenimcilik_*.json`, `tip_envanter.json`, `tip_eksik_neden.json`, `k1_kume_gkc.json`, `kos.sh`, `kos.log`, `tam_takim.log`). `ozet/` dışı ara üründür (A-35). Disk 19:48'de kullanılan 791,5 GB, boş 175,9 GB.

## Commit'ler

- `ce294dff` Belge: GK-C2 ilerleme dosyası (künye, girdiler)
- `2c823ac4` Ölçüm: GK-C2 tip kümesi saf işlevi ve ürün kipi ölçüm betiği
- `686a7397` Belge: GK-C2 ilerleme — kalem 1 (tip kümesi, betik, 25 test, 15 / 15 mutant)
- `21ccdfe6` Belge: GK-C2 ön kayıt (ölçümden önce)
- `2f869b99` Belge: GK-C2 — H5 tuttu (9 / 9), S0 küçük sınama tuttu (cat: 5 → 34 → 41)
- `6dd34ea4` Bug: GK-C2 sessiz çakışma sayımının veri evreni işlev adlarını görmüyordu
- `0a304a1e` Belge: GK-C2 — çakışma sayımı betik hatası ve S8 K1 / K2 yeniden koşusu
- `0fc8f677` Belge: GK-C2 — S8 yeniden koşusu eşit; Ollama ölçümü başlıyor
- `8ca1a545` Belge: GK-C2 — S8 sonuçları; Ollama bekleniyor
- `8033abac` Belge: GK-C2 sonuçlar — H1–H7, çakışmalar, tip_eksik nedenleri, GK-M notları
- (bu commit) Belge: GK-C2 tam takım, koşu kökü, kapanış

## PAKET BİTTİ
