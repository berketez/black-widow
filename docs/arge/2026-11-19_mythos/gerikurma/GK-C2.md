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
- **Şu an bekleniyor:** Ollama, dört kol (`kos.sh ollama mac/Ollama`, 19:18:03'te başladı), TAHMİN bitiş 19:50 (ürün kipinde her dosya 3 032 satırlık başlığı ayrıştırıyor; kol başına TAHMİN 6–8 dk; yük altında). Aynı anda H6 (belirlenimcilik, clang'sız) 9 çıktıda koşuyor.
