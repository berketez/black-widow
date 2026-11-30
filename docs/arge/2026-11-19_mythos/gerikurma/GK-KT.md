# GK-KT — kitaplık imza tablosu, ilk dilim (çalışma zamanı ve libc ailesi) (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKKT.md`; koşullar `ORTAK_D1.md` §10 (30 Kasım eki); önceki paketler `GK-C.md`, `GK-C2.md`; `K1_INCELEME.md` ("İ-3'ün arkasındaki asıl mesele").
- Dal: `worktree-agent-af60afcc3e16c059a`; worktree `98462fd7`'den açıldı, `git merge --ff-only 0b2fb503` → `0b2fb503` (10:33). `import karadul` worktree'yi gösteriyor (`…/agent-af60afcc3e16c059a/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT/` (özet `ozet/`).
- Girdiler (salt okunur): GK-C2'nin girdileri (`ANA/dogrulama/gkb/s8/<anahtar>/out/src`, `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`; statik dökümler `ANA/s8_taban_534e252b/<anahtar>/ws/…/static`, `ANA/ollama_ba_kapali/ws/…/static`); yoklama `ANA/dogrulama/imza_yoklama/ad_siklik.json`.
- Başlangıç 10:33; `uptime` 10:35 yük 5,65 / 3,77 / 2,85; disk boş 162 GiB (`df`).
- Derleyici: Apple clang 21.0.0 (`/usr/bin/clang`); SDK `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`.
- Sert son: 2026-11-30 12:30.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — var olan kolları yeniden üret (10:37–10:5x; arka planda)

- `GKKT/kos_yeniden.sh`: S8 (8 çıktı) ve Ollama için K0 / K1 / K2, bu worktree'nin `urun_onsoz_olc.py`'siyle. Beklenen: S8 877 / 1 631 / 1 705, Ollama 887 / 1 106 / 1 106.
- **S8 TUTTU: 877 / 1 631 / 1 705** (10:37–10:39:52; çıktı başına GK-C2'nin tablosuyla aynı). Ollama K0 887, K1 1 106 tuttu; K2 sürüyor. Not: Ollama K2 koşusu 10:49'da başladı, `bildirim.py`'nin bağlanma noktası commit'inden (`f9c3860c`) SONRA: tablo kapalı yeni kodla koştu (H6 bunu ayrıca sınar).

### Kalem 2 — ön kayıt (10:5x; commit `819f9e7c`, ölçümden önce)

- `GK-KT_on_kayit.md`. Ön kayıttan önce yalnız envanter (ad kapsamı; clang yok, tip süzmesi yok): S8'in 4 766 `imza_bilinmiyor` çağrı çiftinin 2 264'ü (%47,5) tablodaki bir ada düşüyor; Ollama 206 / 1 678 (%12,3).

### Kalem 3 — tablo + SDK denetimi (aile başına commit)

- `karadul/reconstruction/gerikurma/imza_tablosu.py`: 74 kayıt (39 `sdk`, 35 `belge`), `DONMEYEN_ADLAR` 12 ad. Commit'ler: (a) `d8e547c4`, (b) `0f339bac`, (c) `27c53152`, (d) `6bc8463f`, (e) gettext + sınamalar `a43980f9`.
- SDK yoklaması ilk etiketleri düzeltti (ön kayıtta yazılı): `__sprintf_chk` / `__snprintf_chk` / `__vsnprintf_chk` SDK'da bildiriliyor → `sdk`; `reallocarray` bu SDK'nın C kipinde görünmüyor → `belge`.
- **H4 TUTTU: 39 / 39** `sdk` kaydı SDK başlığından sonra yeniden bildirildi, geçti; etiket ↔ görünürlük 74 / 74 tutarlı; yöntem sağlaması (yanlış dönüş / eksik `...`) "conflicting types" verdi; `__isoc*` 8 / 8 temel işlevle `__typeof__` uyumlu.

### Kalem 4 — bağlanma noktası + sınamalar (commit `f9c3860c`) ve K3 kolu (commit `a546fef1`)

- `bildirim.py`: `KAYNAK_IMZA_TABLOSU`; `evren_kur(…, imza_tablosu=None)`; yalnız taslak + Ghidra imzası bilgisiz noktada sorulur. 24 sınama (`tests/test_gk_kt_imza_tablosu.py`); GK-C (36) / GK-C2 (25) sınamaları değişmeden geçti.
- **H6 TUTTU: 9 / 9** (`GKKT/ozet/h6_bayt_esit.json`): bu dalın koduyla tablo kapalıyken (öntanım ve açıkça `None`) üretilen K2 önsöz kümesi özeti eski kodun koşusuyla aynı (S8: kalem 1'in K2'si; Ollama: GK-C2'nin K2'si).
- Kalem 1'in Ollama yarısı da TUTTU (10:54): K0 / K1 / K2 = **887 / 1 106 / 1 106**, K2'nin hata K'si 397 886 (GK-C2 ile aynı).
- `bilinen_tipler`'de K3 satırı ayrı yazıldı (commit `9d25aee8`): ilk biçim `mutation_specs_gk_c2.json`'daki `gkc2_k2_tip_kumesi_yok` mutantının `find` metnini bayatlatıyordu (dosya bu paketin listesinde değil; kod tarafında giderildi, davranış aynı). K3 kolunun iki sınaması commit `129a3d83`.

### Kalem 5 — S0 küçük sınama (debian/cat, K3; 10:54:39, 0,8 sn)

**TUTTU** (ön kayıt §3): `imza_bilinmiyor` çağrı çifti 81 → **23** (tabloya düşen 58'in 54'ü yazıldı, 4'ü `tip_eksik`: `va_list` 2, `char32_t` 2); geçen 41 → **41**; K2'de geçip K3'te düşen 0. Hata K 509 → 543: taslak dışı birimlerde `eksik_bildirim_islev` −50, `deger_tip_uyusmazligi` +31, `cagri_tip` +26; taslak birimlerinde `tip_celiskisi_bildirim` +20 (taslağın `void f(void)` tanımı ↔ tablo bildirimi), `cagri_tip` +13, `yeniden_tanim` −7. Büyük ölçüme geçildi.

### Kalem 7 (önce koşuldu; Ghidra'sız, clang'sız) — çapraz denetimler

- **Hüküm 4 (Ghidra ile çapraz), H5: TUTTU — açıklanamayan uyuşmazlık 0.** S8 + Ollama dökümlerinde 74 tablo adının 23'ünün Ghidra'ca bilinen imzası var (Ghidra'nın tip arşivi `_chk`, `__isoc*`, `err` ailesi, gettext, `__stack_chk_fail`, `__libc_start_main`, `__cxa_*` için imza bilmiyor); 23 / 23 adda parametre sayısı ve dönüş `void` mi tablo ile aynı, uyuşmayan kayıt 0 (`ozet/capraz_ghidra.json`). Değişken argüman bu 23 adın hiçbirinde söz konusu değil (hepsi sabit parametreli; dökümde değişken argüman alanı yok, karşılaştırma projedeki taslak tanımının `...`'sından yapılır). Ek (hükmün dışında, bilgi): 119'luk setin statik dökümlerinde 25 ad, uyuşmaz 0 (`ozet/capraz_ghidra_119.json`).
- **Hüküm 5 (çağrı noktası; S8, taslak birimlerindeki kendine çağrı hariç):** değişken argümanlı olmayan kayıtlar + değişken argümanlılarda "sabit parametreden az" sayımı: 7 885 çağrının 1 254'ü uyuşmuyor (`ozet/cagri_noktasi.json`, `ozet/cagri_ayrisim.json`). **1 220'si `__stack_chk_fail`** (1 379 çağrının %88,5'i; hepsi fazla argüman). Örnek: `__stack_chk_fail(uVar1,&__stack_chk_guard,0,local_18 - ___stack_chk_guard)`. Hüküm: **decompile hatası**, kayıt doğru (LSB `void (void)`, SDK yok ama tek kaynak değil: 159 mac çağrısı `___stack_chk_fail()` biçiminde 0 argümanlı): Ghidra imzayı bilmediği için kanarya karşılaştırmasının yazmaçlarını argüman sanıyor. Kalan 34 uyuşmazlık: `strlcat` 6 / 133 fazla (yine kanarya yazmaçları: `strlcat(…,0x2000,len,&__stack_chk_guard,0)`), `__libc_start_main` 7 / 8 eksik (Ghidra `stack_end` argümanını kaybediyor: 6 argüman), `reallocarray` 4 / 4, `__vasprintf_chk` 3 / 6, `__vfprintf_chk` 2 / 5, `__vsnprintf_chk` 2 / 5, `dlclose` 3 / 6, `getpwuid` 2 / 19, `warnx` 2 / 2 (0 argüman), `aligned_alloc` 1 / 1, `getgrgid` 1 / 2, `__explicit_bzero_chk` 1 / 3. Hepsi aynı örüntü (imza bilinmeyince argüman sayısı yazmaç canlılığından tahmin ediliyor: sıfır, eksik ya da fazla); kayıtların belgedeki sayısıyla çelişen bir kanıt değil. S8'de çağrı noktası olan 65 adın 52'sinde uyuşmayan çağrı 0; örnekler: `__fprintf_chk` 2 083 çağrı, `__errno_location` / `__error`, `exit`, `abort`, `_exit`, `regcomp` / `regexec` / `regfree`, `setlocale`, `nl_langinfo`, `fnmatch`, `strtonum`, `clock_gettime`, `dcgettext` …
