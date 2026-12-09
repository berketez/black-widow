# K-E3 — K-E'nin kalanları: dizi dönen işlev bildirimi, SIMD dizi ataması, S ∉ {1, 2, 4, 8, 16} geçişleri

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE3.md`. Ajan: Opus. Başlangıç: 2026-12-09 11:25. **Sert son 14:00** (13:15'ten sonra yeni ölçüm kalemi yok).
Taban: main `0555341b` (ürün kodu `e5205d18` + ADK + T3b; KE2'nin kodu dahil). K kolu `ANA/s8_taban_e5205d18`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE3/` (özet `ozet/`). Worktree'ye yedi veri bağı kuruldu (commit'lenmez, silinmez). Disk başta 697,6 GB.

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:35 |
| 2 | Hüküm 1 (önce say; KE2 kolu Ghidra'sız yeniden oynatma, `ANA/s8_taban_e5205d18`) | bitti 11:33: KE2 kolu birebir yeniden üretildi (2 873; `uye_erisimi_tip` 749); sayım ön kayıt §1'de |
| 3 | Ön kayıt | `5d9b09fe` (11:36; ölçümden önce) |
| 4 | Hüküm 2, 3, 4 | `9db041b6` (11:45; tek commit, aşağıda "sapmalar"); sınama `tests/test_ke3_dizi_bayt.py` 14 / 14; K-E + dönüşüm katmanı sınamaları 342 / 342 |
| 5 | Küçük sınama (zstd + cat; Ghidra'sız yeniden oynatma, ürün kodu) | bitti 11:42: 597 → 601 (zstd 538 → 542), düşen 0 → tuttu |
| 6 | S8 iki kol | yeniden oynatma bitti 11:48: **2 873 → 2 878** (+5: zstd 4, htop 1), düşen 0. Gerçek ürün koşusu (`acik2`, Ghidra) 11:45'te başladı; bekleniyor, tahmini bitiş 12:25 |
| 7 | K2 ve nesne kodu | — |
| 8 | Ad hattı | — |
| 9 | Mutasyon | tanım yazıldı (`mutation_specs_ke3.json`, 16 mutant); gerçek koşu bitince koşulacak (koşu worktree kodunu yüklüyor) |
| 10 | Tam takım | — |
| 11 | Kapanış ve temizlik | — |

## Sapmalar

- **Hüküm 2, 3, 4 tek commit.** Üç kural aynı bayrak değerini (`acik2`), aynı dönüşüm katmanı çağrısını (`turlu_donustur(ke3=)`) ve aynı geri alma sırasını paylaşıyor; ayrı commit'lere bölmek ara durumda yarım bayrak bırakırdı. Sınamalar kural başına ayrı (`test_bayt_*`, `test_dizi_donus_*`, `test_dizi_cevir_*`).
- **Gerçek S8 koşusu yalnız `acik2` kolunda.** KE2 kolu (`acik`) bu dalın koduyla Ghidra'sız yeniden oynatıldı; sayıları KE2'nin gerçek koşusuyla birebir (2 873, 749, 21 023, 3 816 / 3 711). GK-M2 M10 ve KE2'nin 4 074 / 4 074 dosya eşitliği yeniden oynatma = gerçek koşu diyor; `acik2` için de gerçek koşunun `geri_kurma/` ağacı yeniden oynatmayla karşılaştırılacak.
- **Ürün ağacı = bu worktree** (ORTAK §6 izin veriyor; künyedeki `isci_koku` worktree'yi göstermeli). Gerçek koşu sürerken worktree'de kod değişmez: mutasyon sona bırakıldı.

## Ara sonuçlar (yeniden oynatma, S8; `ozet/kiyas_ke3a.json`)

| İkili | derlenen KE2 → `acik2` | `uye_erisimi_tip` | hata | dizi değişimi (sol / sağ / dönüş / return) | kazanılan |
|---|---|---|---|---|---|
| cat | 59 → 59 | 2 → 2 | 302 → 302 | — | — |
| sort | 125 → 125 | 18 → 16 | 1 347 → 1 344 | 4 / 0 / 0 / 0 | — |
| tree | 68 → 68 | 31 → 31 | 367 → 367 | — | — |
| sqlite3 | 118 → 118 | 105 → 96 | 3 307 → 3 287 | 12 / 0 / 0 / 0 | — |
| htop | 221 → **222** | 90 → 86 | 2 098 → 2 058 | 35 / 9 / 2 / 2 | `sumPositiveValues` |
| debian/tmux | 636 → 636 | 154 → 139 | 5 975 → 5 941 | 6 / 0 / 3 / 6 | — |
| zstd | 538 → **542** | 192 → 139 | 3 322 → 3 207 | 167 / 3 / 4 / 7 | `FUN_0011c24c`, `FUN_0011962c`, `FUN_001dc940`, `FUN_001b05a0` |
| mac/tmux | 1 108 → 1 108 | 157 → 138 | 4 305 → 4 275 | 28 / 1 / 1 / 1 | — |
| **Toplam** | **2 873 → 2 878** | **749 → 647** | **21 023 → 20 781** | 252 / 13 / 10 / 16 | **5**; düşen **0** |

- Kısmi geçiş: çevrilen 3 711 → 3 813 (S ∉ geçişlerinden 102'si; kalan 3'ü adres alan ya da `__int128`'siz). `ke3` geri alınan dosya 4 (`yakinsamadi`; bunlar `acik`'ta da geri alınıyor).
- Sınıf hataları (aday dosyalar; `ozet/say_ke3a.json`): dizi dönen bildirim / tanım **96 → 0**; dizi ataması **263 → 81**; S ∉ geçiş satırındaki üye erişimi **105 → 3**. Kalan 81 dizi atamasının çoğu sol yanı `*(uint8_t (*) [16])(ifade) = …` (belleğe 16 bayt saklama; kural yalnız ad sol yanını çeviriyor) ve `acik2`'de geri alınan birimler.
- Ön kayıt §1'in "üst sınır 1" sayısı kaskadı görmüyordu: dizi dönen işlevlerin kendi dosyaları (`FUN_0011962c`, `FUN_001dc940`, `FUN_001b05a0`, `sumPositiveValues`) da geçti.
