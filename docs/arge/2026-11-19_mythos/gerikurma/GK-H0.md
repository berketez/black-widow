# GK-H0 — bağlama (B2) yoklaması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKH0.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki), `ORTAK_D0.md`.
- Dal: `worktree-agent-a989e0b00b3702491`; `git merge --ff-only 4bbcc8c3` → `4bbcc8c3` (09:30). `import karadul` worktree'yi gösteriyor (`…/agent-a989e0b00b3702491/karadul/__init__.py`); komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKH0/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (`BITTI` var).
- Başlangıç 09:30; `uptime` 09:39 yük 5,42 / 7,65 / 10,21. Sert son: 2026-12-02 11:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Araç envanteri | bitti (ön kayıt §0) |
| 2 | Ön kayıt | bitti, `986501da` |
| 3 | Sayım betiği + testler | bitti, `ce370c44` (21 test, 15 mutant tanımı) |
| 4 | cat, tree (H1–H4; A-42 küçük sınama) | bitti (aşağıda) |
| 5 | S8 | sürüyor (koşu 1 ve 2, 09:52'de başladı) |
| 6 | `ld -r` mac/tmux (H5) | bekliyor |
| 7 | Çekirdek, üst sınır (H6) | bekliyor |
| 8 | İkinci koşu (H7), mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |

## Kalem 1–3 — araçlar, ön kayıt, betik

- Araç envanteri ön kayıt §0'da: `/usr/bin/nm` llvm-nm (ELF'i de okuyor), `/usr/bin/ld` yalnız Mach-O; `llvm-nm` / `readelf` PATH'te yok ve gerekmedi; ELF çapraz bağlayıcısı yok (kurulmadı): ELF'te `ld -r` ölçülmedi.
- `scripts/arge/gerikurma/baglama_yokla.py` (yalnız yeni dosya). `urun_onsoz_olc.py` (K4 kolu: `koku_olc`, `uret`, `girdiler`, `bicim`) ve `cift_kumesi.py` (`korumali`) main `4bbcc8c3`'teki hâlleriyle `importlib` ile yüklenir, değiştirilmez. Bildirim evreni `karadul.reconstruction.gerikurma.bildirim`'den (`birim_tanimlari`, `imza_ayristir`, `_VERI_ADI_RE`, `_PCODE_RE`).
- Ad düzeyindeki ayrıntı (üçüncü taraf adları) yalnız koşu kökünde (`kosuN/ayrinti/`); depoya ve `ozet/`'in sayım dosyalarına yalnız sayı ve sha256 girer.
- `tests/test_gk_h0_baglama_yokla.py`: 21 test (nm ayrıştırma, içe aktarım kümesi, çift tanım / ortak simge, çözülmeyen kümesi, sınıf sırası, Mach-O öneki yalnız Mach-O'da, `_X` ↔ `X` çifti, çekirdeğin sabit noktası, imza farkı sınıfları, en kötü sınıf, veri satırı farkı, önsöz tanımı, `ld` stderr ayrıştırma, üst sınır, hata kalıbı, sha; bir bütünleşik test kendi yazdığım iki satırlık C birimlerini korumalı düzende ELF nesnesine derler).
- Test sırasında yakalanan tek hata: `importlib` ile yüklenen modül `sys.modules`'a yazılmadan `dataclass` çöküyordu; yüklemede düzeltildi.

## Kalem 4 — cat, tree (A-42 küçük sınama; 09:45, yük 4,28 / 5,92 / 8,57)

`kucuk/` koşusu (sonra silindi; sayılar koşu 1'le aynı): cat K4 46 → nesne 46 (düşen 0), çift tanım 0, çözülmeyen 42 ad / 89 başvuru, imza tutarsız 1, çekirdek 13; tree K4 26 → nesne 26, çift 0, çözülmeyen 38 / 45, imza tutarsız 1, çekirdek 10. K4 sayıları GK-VT2'nin S8 tablosuyla birebir (cat 46, tree 26). Beklentiyi bozan bir şey yok → S8'e geçildi. Süre: program başına 2–3 sn (K4 + derleme), yani S8 TAHMİN 3–5 dk.
