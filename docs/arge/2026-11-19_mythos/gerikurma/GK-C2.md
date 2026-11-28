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
