# K-E3 — K-E'nin kalanları: dizi dönen işlev bildirimi, SIMD dizi ataması, S ∉ {1, 2, 4, 8, 16} geçişleri

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE3.md`. Ajan: Opus. Başlangıç: 2026-12-09 11:25. **Sert son 14:00** (13:15'ten sonra yeni ölçüm kalemi yok).
Taban: main `0555341b` (ürün kodu `e5205d18` + ADK + T3b; KE2'nin kodu dahil). K kolu `ANA/s8_taban_e5205d18`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE3/` (özet `ozet/`). Worktree'ye yedi veri bağı kuruldu (commit'lenmez, silinmez). Disk başta 697,6 GB.

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:35 |
| 2 | Hüküm 1 (önce say; KE2 kolu Ghidra'sız yeniden oynatma, `ANA/s8_taban_e5205d18`) | bitti 11:33: KE2 kolu birebir yeniden üretildi (2 873; `uye_erisimi_tip` 749); sayım ön kayıt §1'de |
| 3 | Ön kayıt | `5d9b09fe` (11:36; ölçümden önce) |
| 4 | Hüküm 2, 3, 4 | `9db041b6` (11:45; tek commit, aşağıda "sapmalar"); düzeltme `a377152b` (11:56; dizi dönüşü yalnız x0:x1 kanıtlıysa: aşağıda "bulgu: q0 dönüşü"); `mutation_specs_ke.json`'da bayatlayan 7 `find` `53c0b532`; sınama `tests/test_ke3_dizi_bayt.py` 16 / 16; ilgili sınamalar 358 / 358 |
| 5 | Küçük sınama (zstd + cat; Ghidra'sız yeniden oynatma, ürün kodu) | bitti 11:42: 597 → 601 (zstd 538 → 542), düşen 0 → tuttu |
| 6 | S8 iki kol | yeniden oynatma (son kod `a377152b`) bitti 12:00: **2 873 → 2 877** (+4, hepsi zstd), düşen 0 (`9db041b6` ile 2 878'di: htop `sumPositiveValues` yanlış ABI ile derleniyordu, aşağıda). İlk gerçek koşu (`s8_ACIK2`, `9db041b6`) kod düzeltmesi için 3 ikilide durduruldu (11:55; geçersiz). Gerçek koşu `s8_ACIK2b` (`a377152b`) 11:56'da kuyruğa girdi, cat 12:01'de bitti; kuyruk dolu (EOE1, PK5, T2B, ANA), tahmini bitiş 12:50 |
| 7 | K2 ve nesne kodu | — |
| 8 | Ad hattı | — |
| 9 | Mutasyon | tanım yazıldı (`mutation_specs_ke3.json`, 16 mutant); gerçek koşu bitince koşulacak (koşu worktree kodunu yüklüyor) |
| 10 | Tam takım | — |
| 11 | Kapanış ve temizlik | — |

## Bulgu: q0 dönüşü (nesne kodu, 11:53)

`9db041b6` ile htop `sumPositiveValues` (dönüş `uint8_t [16]`) yeni derleniyordu. Nesne kodu karşılaştırması bunun yanlış olduğunu gösterdi:
- Özgün işlev değeri `d0`'da döndürüyor (`movi d0,#0`; `fadd d0,d0,d31`; `ret`).
- Aday `unsigned __int128` dönüşüyle değeri `fcvtzs x0,d0` ile tamsayıya çeviriyor ve `x0`'da döndürüyor.
- Ghidra'nın pcode kaydında bu işlevin `RETURN` girdisi `(register, 0x5000, 16)` = q0. zstd `FUN_0011962c`'ninki join uzayı (`[5, 0, 16]`) = x0:x1. Yani Ghidra `undefined1 [16]` dönüşünü iki ayrı yerde görebiliyor (`AARCH64.cspec` `<output>`: önce `q0`–`q3` kayan noktalı girdileri, sonra x0, x1).
- Ön kayıt §2'nin ABI gerekçesi yalnız x0:x1 durumu için doğru. q0 durumunu kapsamıyordu.

Onarım (`a377152b`): dönüş yeri birimin özgün makine kodu dökümünden (Karadul'un `DISASSEMBLY` bloğu) hesaplanır (`kismi_erisim.donus_yazmaci_x01`). Koşul: v0 ailesine (`q0`/`d0`/`s0`/`h0`/`b0`/`v0`) yazan komut yok ve 16 baytta `x1`/`w1`'e yazan komut var. Kanıt yoksa ne tanım ne önsöz bildirimi değişir (`x01_donuslu_islevler`). Sonuç: htop'un iki işlevi (`sumPositiveValues`, `Platform_setCPUValues`) çevrilmiyor, S8 kazancı 5 → 4. Denetim (`ozet/donus_yeri.json`): S8'in 10 dizi dönen işlevinde dökümden verilen karar Ghidra'nın pcode `RETURN` depolamasıyla **10 / 10** aynı (8 join = x0:x1 → çevrilir; 2 q0 → çevrilmez).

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
