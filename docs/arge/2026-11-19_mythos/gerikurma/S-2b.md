# S-2b — dönüş daraltmasının yan etkileri (parametre yayılımı, çağıransız işlev) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2b.md`. **Kurallar:** `ORTAK.md` (2026-12-07). **Taban:** main `5e2d5583` (worktree `304b8b04`'ten `--ff-only`; ürün kodu S-2'nin `9f548faf` + V-İ + PK-9). **Dal:** `worktree-agent-aba7240979972e3c8`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/`. **Sert son:** 12:30 (7 Aralık). Başlangıç 09:30; `uptime` 09:36 yük 11,17 / 12,41 / 13,06; dolu 692,8 GB.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 09:30–09:40 |
| 2 | Hüküm 1 (keşif; kod değişmeden) | cat / sort bitti (ön kayıt §0); tmux / zstd ana oturumun A2'si bitince |
| 3 | Ön kayıt | bitti, `cb9b812b` |
| 4 | (P-a, P-b) + testler | bitti, `054c5988` (G ile aynı commit; yeni test 38) |
| 5 | (G) + testler | bitti, `054c5988` |
| 4b / 5b | Küçük sınamalar (`acik_donus_pa`: cat, tree, tmux; `_pb`: tmux; `_g`: tree, tmux) | 09:47'de kuyruğa girdi (önde dört iş); bekliyorum, TAHMİNİ bitiş 10:30 |
| 6 | S8 A3 | 09:54'te kuyruğa girdi (sıra cat → sort → tree → sqlite3 → htop → zstd → mac/tmux → Debian tmux; tmux sonda ki P-b / G'nin tmux küçük sınaması önce bitsin; bir kural tutmazsa etkilenen ikililer yeniden koşulur); TAHMİNİ bitiş 11:00 |

## S8 A3 (`acik_donus` = P-b + G; ürün kodu `c7c19d6d` = `f4dc3c44` + yalnız yeni anahtarlar; koşu 10:31–10:49, üç zincir, yük altında 8,6 – 15,2)

Kollar: K = `ANA/s8_taban_46847c4f` (S-2'nin K'sı; `21583a47` ile bayt eşit), A = `ANA/dogrulama/s1_s8/s8_A`, A2 = S-2'nin ölçtüğü değerler (`S2/ozet/urun_A2_*.json`; ana oturumun A2'si cat / sort / tmux'ta birebir yeniden üretildi), A3 = `S2b/s8_A3`. Ölçüm betiği `S2b/ozet/analiz.sh` (10:49–10:58).

### Derlenebilirlik (ürünün kendi çıktısı; ölçüm kolu K4P / K5P `--hedef urun` ile dosya dosya fark 0)

| | K | A | A2 | **A3** | taban → A3 kazanılan / düşen | A2 → A3 kazanılan / düşen |
|---|---|---|---|---|---|---|
| `onsoz` | 1 945 | 2 007 | 2 011 | **2 005** | 76 / **16** (tip 14, `[16]` 2) | 1 / 7 (`[16]` 7) |
| `donusum` | 2 869 | 3 049 | 3 092 | **3 087** | 224 / **6** (`[16]` 6) | 13 / 18 (`[16]` 17, argüman 1) |

İkili başına (`onsoz` / `donusum`): cat 44 / 61, sort 103 / 132, tree 31 / 72, sqlite3 106 / 119, htop 167 / 240, Debian tmux 467 / 703, zstd 462 / 634, mac/tmux 625 / 1 126.

- Argüman sayısı sınıfı 6 → **0** (P-b). Tip uyuşmazlığı 15 → **14** (yalnız tmux'unki kalktı; cat 6, sort 6, zstd 2 P-a olmadan kalıyor). `[16]` 6 → **8** (onsoz 2: sort'un `q0` dosyası + zstd `FUN_001f24d0.c`; donusum 6, hepsi `[16]`).
- **P-b'nin bedeli:** S8'de 53 işlev `param_sayisi_farkli` (zstd 36, tmux 10, sqlite3 3, sort 2, htop 2); bu işlevler 16 bayt kalıyor. zstd'de çağıranların çoğu 0 / 1 argüman geçiriyor, işlev 4 parametreli (çağıranın kendi parametresini aynen geçirdiği çağrılar; geçiş 1'in çağrı yeri argüman saymıyor). A2'nin kazandığı 17 dosya `[16]` yüzünden geri düştü.
- `[16]` bildirimli işlev (önsöz): A2 84 → A3 **88** (bildirim satırı 359, dosya 252).

### Daraltma geçişi (`ozet/rapor_A3.json`)

Aday 225 (S-2 ile aynı); daraltılan **137** = çağıranlı 88 + **gövde kanıtıyla 49** (boy 8: 130, 4: 7); `param_sayisi_farkli` 53; çağıransız kalan 6 (55 → 6); okuyan yok 9; üst yarı 9; tutarsız 6; `q0` 5. İşleme hatası 0; tip kilidi 137 / 137. Süre ikili başına 2,2 – 23,9 sn (yük altında; S-2: 2,2 – 23,8).

### G ↔ DWARF (`ozet/gkanit_A3.json`; Debian 7 ikili)

- **Kanıtı tutan ve kaynakta 16 bayt dönen: 0** (B8 TUTTU). Meşru 16 baytlık 4'ün hepsi kanıtsız (`cagiran_yok` 1, `ust_yari_okunuyor` 3).
- G'nin daralttığı 49 işlev kaynakta 4 bayt 29, 8 bayt 20 (16 yok; 4 baytlıklarda boy 8: "daraltıldı ama boy yanlış").
- Kanıt okuyan yok sınıfının 8'inde de tutuyor (kaynak 4 bayt 7, 24 bayt 1): G'nin kapsamı dışında kaldı.

### Dönüş tipi ↔ DWARF (`ozet/tablo_K_A_A3.json`, `korunan_K_A_A3.json`, `mesru16_A3_A4.json`)

| A'da yanlış 16 bayt olan 149, A3'te | işlev |
|---|---|
| kaynağın boyunda | **73** (A2 89) |
| 16 bayt kaldı | 51 (A2 54) |
| daraltıldı, boy yanlış (8 ↔ kaynak 1 / 4) | 25 (2 / 23) |

- `void` → değer doğru **321 / 321** korundu (319'unda tip A ile aynı). K'da 16 bayt dönen 10 işlev (zstd'nin meşru 4'ü, htop'un 2 `q0`'ı, tmux'un 3 `*_RB_NFIND`'ı, mac 1) A3'te **10 / 10** 16 bayt. Yeni yanlış sınıf: "daraltıldı ama boy yanlış (8 ↔ 4)" A2'de de vardı (6) ama G ile 25'e çıktı.

### Decompile metni A2 ↔ A3 (`ozet/metin_A2_A3.json`)

İşlev kümesi / boy farkı 0; metni değişen **196** (cat 0, sort 5, tree 1, sqlite3 17, htop 7, tmux 81, zstd 85).

### Ad hattı (K ↔ A3; `ad_bagi_olc.py`)

Değişen işlev adı **0**; yeni kanal ateşlemesi 0. Doğruluk gevşek K 596 / 7 414 → A3 577 / 7 535, **doğru → yanlış 18** (`dataflow` 5, `type_based` 5, `local_var` 3, `call_graph_propagation` 3, `api_param` 1, `body_param` 1); tam 230 → 230, **doğru → yanlış 1**.

## S8 A4 (`acik_donus_p2` = P-a2 + P-b2 + G; ek ön kayıt §4; KABUL KOLU DEĞİL — sonraki paketin öntanım adayı)

Ürün kodu `c7c19d6d`; koşu 10:36–10:56 (cat ve tmux küçük sınama olarak önce; kalan altısı E1 / E2 tuttuktan sonra), kök `S2b/k_p2`. Ölçüm `S2b/ozet/analiz_A4.sh` (A3 ile aynı betik).

| | K | A | A2 | A3 | **A4** | taban → A4 kazanılan / düşen | A2 → A4 kazanılan / düşen |
|---|---|---|---|---|---|---|---|
| `onsoz` | 1 945 | 2 007 | 2 011 | 2 005 | **2 028** | 85 / **2** (`[16]` 2) | 24 / 7 (`[16]` 7) |
| `donusum` | 2 869 | 3 049 | 3 092 | 3 087 | **3 090** | 227 / **6** (`[16]` 6) | 13 / 15 (`[16]` 14, argüman 1) |

- Taban → A4 düşen: **tip uyuşmazlığı 0, argüman sayısı 0, eksik bildirim 0**; `[16]` 2 + 6 (sort'un `q0` dosyası `FUN_0010ed8c.c` iki kipte; zstd `FUN_001f24d0.c` iki kipte, `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c`, `FUN_001dd9e4.c`).
- Daraltılan **173** (çağıranlı 124 + gövde 49; S-2 141); `param_sayisi_farkli` 17 (P-b'de 53); `[16]` bildirimli işlev 84 → **52** (bildirim 205, dosya 185).
- DWARF: 149'dan kaynağın boyunda **102** (A2 89), 16 kaldı 19, boy yanlış 28 (8 ↔ 1: 3, 8 ↔ 4: 24, boyu okunamayan 1); `void` → değer 321 / 321; K'nın 16 baytlık 10'u 10 / 10; G ↔ DWARF kanıtlı 16 bayt 0.
- Metin A2 ↔ A4: değişen 332, küme / boy farkı 0.
- Ad hattı K ↔ A4: değişen işlev adı 0, yeni kanal 0; doğru → yanlış gevşek **17** (`type_based` 7, `dataflow` 5, `call_graph_propagation` 2, `api_param` / `body_param` / `local_var` 1'er), tam **3**.
- Ek ön kaydın beklentileri: E1 (cat) TUTTU, E2 (tmux) TUTTU; E3 (sort `donusum` ≥ 134) **tutmadı** (133); E4 (`[16]` yalnız sort'un `q0`'ı) **tutmadı** (zstd'den 5 dosya daha); E5 (zstd `param_sayisi_farkli` ≤ 10 → 7 TUTTU, `donusum` ≥ 640 → 636 **tutmadı**, `[16]` ≤ 3 → 5 **tutmadı**, tip 0 TUTTU). A4 toplam beklentisi: `[16]` 1 … 4 → 8 **tutmadı**; tip 0 … 3 → 0 tuttu; argüman 0 tuttu; `donusum` 3 092 … 3 120 → 3 090 **tutmadı** (2 altında); `onsoz` 2 011 … 2 040 → 2 028 tuttu.

## Hüküm 1 — keşif (kod değişmeden; ön kayıt §0'a ek, ön kayıttan SONRA bitenler keşif olarak)

- A2 yeniden üretimi ve cat / sort'un 13 düşen dosyası: ön kayıt §0 (`S2b/kesif/dusen_cift_onsoz_{cat,sort}.jsonl`).
- **Daraltılan işlevlerin veritabanı parametre tipleri (A2; cat, sort, tree, sqlite3, htop'ta daraltılan 35 işlev; `S2b/kesif/param_A_A2_ilk5.json`):** 59 parametrenin 25'i işaretçi, 7'si `long`, 7'si `ulong`, 10'u `undefined…`, kalanı `uint` / `byte` / `char` / `__dev_t`. Ham decompile tanım satırı okunabilen 18 işlevin 18'inde de parametre sayısı ve tipi A ile A2'de aynı (sayı değişen 0; 17 işlevde A'nın ham tanımı betikle okunamadı: ölçülmedi). Yani V1 parametreleri geçiş 1'deki gibi işliyor; yan etki tipin **kilitlenmesinden**, tipin değişmesinden değil. P-a için anlamı: işaretçi (25) ve `long` (7) konumları yansızlanınca tanımda yine işaretçi / `long` yazılırsa önsöz kuralı (GK-C3) çelişki der.
- **Ad hattı doğru → yanlış (gevşek):** `type_based` 10 + `dataflow` 5 daraltılan işlevin kendi parametresinde (ön kayıt §0); tip dağılımı ölçülmedi (zstd'nin A2'si bu paketin süresinde gelmedi).
- **Argüman sayısı sınıfı (Debian tmux 6 dosya; ana oturumun A2'si, `S2b/kesif/dusen_cift_donusum_tmux.jsonl`):** iki çağıran, tek daraltılan. Daraltılan `FUN_00174940` (parametre kararı 8; geçiş 1'deki çağrı yerlerinde argüman sayısı 2 ve 5). Onu çağıran `FUN_001a2b04` 3 → 8 parametre (dosyaları `FUN_001a30a0.c`, `FUN_001a3160.c`; "expected 8, have 3") ve `FUN_0019ecc0` 4 → 8 parametre (`FUN_001a0868.c`, `FUN_001a160c.c`, `FUN_001a426c.c`, `FUN_001a44a8.c`; "expected 8, have 4"). S-2'nin hipotezi (kilitlenen 8 parametre çağıranın eksik yazmaçlarını onun parametresi yapıyor) yeniden üretildi. P-b `FUN_00174940`'ı daraltmıyor (argüman sayıları {2, 5} ≠ 8): küçük sınamada 6 → 0.
- **Tip uyuşmazlığı sınıfının kalan 3'ü (zstd 2, tmux 1):** tmux'unki `FUN_00165940.c` (P-b'nin bıraktığı işlevlerden birinin çağıranı; P-b küçük sınamasında kalktı); zstd'ninkiler ölçülmedi (ana oturumun A2 zstd'si 10:27'de başladı).

## Bayt eşitliği (bayrak kapalı ve `acik`; cat, tree; `scripts/arge/hiz/s8_esitlik.py`) — B11 TUTTU

- Ürün koşuları bu worktree'den: `S2b/esit_K` (karadul.yaml yok = kapalı; ürün kodu `054c5988`), `S2b/esit_A` (`acik`; cat `f4dc3c44`'ten önce kuyruğa girdi, koşu 10:31; tree 10:40, ürün kodu `c7c19d6d`; `kapali` / `acik` yolu iki commit'te aynı).
- **Kapalı ↔ `ANA/s8_taban_21583a47`:** cat fark 0; tree yalnız BSim (30 birim; taban tree'den önce sort'u koşmuştu — S-2'deki farkın aynısı). `decompile/*.c` ve ad haritaları eşit (`ozet/esit_K_s8_taban_21583a47.{json,md}`).
- **`acik` ↔ ana oturumun A kolu (`ANA/dogrulama/s1_s8/s8_A`):** cat yalnız `stack_chk_imzasi.json:sure_sn`; tree aynı süre alanı + BSim (31 birim). (`ozet/esit_A_s1A.{json,md}`.) Öbür altı ikili bu iki kolda ölçülmedi.

## Küçük sınamalar (ürün koşusu bu worktree'den; künye `isci_koku` = worktree, ürün kodu `054c5988`)

### P-a (`acik_donus_pa`)

| ikili | kip | K | A | A2 | P-a | taban → P-a düşen |
|---|---|---|---|---|---|---|
| cat | `onsoz` | 47 | 49 | 44 | **49** | 0 (A2'de 6 tip uyuşmazlığı) |
| cat | `donusum` | 59 | 60 | 61 | **60** | 1: `FUN_00105eb0.c` "call to undeclared function `FUN_001041c8`" |

- Rapor: daraltılan 2 / 2 (A2 ile aynı), yansız işlenen parametre konumu 20 (iki işleme), işleme hatası 0, süre 2,3 sn.
- Tek düşen dosya ön kaydın P-a riskinin kendisi: daraltılan `FUN_001041c8`'in (`quotearg_buffer_restyled`) veritabanı parametreleri artık `undefined8`, tanımı işaretçi yazıyor → önsöz kuralı (GK-C3 `derinlik_t_fazla`) çelişki diyor, bildirim yazılmıyor, çağıranının dosyası düşüyor.
- Karar tablosunun cat satırı: tip 6 → 0 ✓, `donusum` 60 ≥ 61 − 2 ✓, `onsoz` 49 ≥ 44 ✓ (tree ve tmux bekleniyor).
- tree: `onsoz` K 31 / A 31 / A2 31 / **P-a 31**; `donusum` 68 / 71 / 72 / **71**; taban → P-a düşen 1, yine `eksik_bildirim` (`FUN_00107010.c` → daraltılan `FUN_00106c20` bildirilmemiş). Karar satırı: `donusum` 71 ≥ 72 − 2 ✓, `onsoz` 31 ≥ 31 ✓. **P-a'nın bedeli ölçüldü: daraltılan işlevin parametresi yansızlanınca bildirimi çelişkiye düşüyor; ikili başına şimdilik 1 dosya.**

- **Debian tmux — karar tablosu TUTMADI:** `onsoz` K 447 / A 463 / A2 468 / **P-a 465** (< 468); `donusum` 636 / 696 / 700 / **692** (< 700 − 2). Taban → P-a düşen: `onsoz` eksik bildirim 2 (A2'nin 1 tip uyuşmazlığı kalktı), `donusum` eksik bildirim 4 + argüman sayısı 6 (P-a sayıya dokunmuyor). Örnek: `FUN_00153e40.c` "call to undeclared function `grid_peek_line_2`" (daraltılanın bildirimi çelişkiden yazılmadı).
- **Karar (ön kayıtlı tablo, 10:22):** P-a A3'e GİRMEZ; `acik_donus` = **P-b + G** (kararın kod commit'i aşağıdaki commit listesinde; `acik_donus_hepsi` = P-a + P-b + G yalnız ölçüm). Tip uyuşmazlığı sınıfının kabulü bu pakette **tutmadı** yazılacak. P-a + P-b + G ile koşulmuş üç ikili (cat, sort, zstd; 10:04–10:14) `S2b/s8_A3_hepsi/` adıyla ayrıldı (kol A3 değil; yalnız P-a'nın S8'deki etkisinin bir parçası olarak okunur).

### Ek: P2 (`acik_donus_p2` = P-a2 + P-b2 + G; ek ön kayıt §4, `9b6cda67`) — yalnız küçük sınama

| ikili | kip | K | A | A2 | P-a | P2 | taban → P2 düşen |
|---|---|---|---|---|---|---|---|
| cat | `onsoz` | 47 | 49 | 44 | 49 | **50** | 0 |
| cat | `donusum` | 59 | 60 | 61 | 60 | **61** | 0 |

- E1 TUTTU: tip uyuşmazlığı 0, eksik bildirim 0 (P-a'nın `FUN_00105eb0.c` düşüşü yok: işaretçi parametre `ulonglong` işlenince tanım ↔ veritabanı aynı, bildirim yazılıyor). tmux ve sort kuyrukta.

### P-b (`acik_donus_pb`; Debian tmux) — karar tablosu TUTTU

| kip | K | A | A2 | P-b | taban → P-b düşen |
|---|---|---|---|---|---|
| `onsoz` | 447 | 463 | 468 | 467 | **0** (A2'de 1 tip uyuşmazlığı) |
| `donusum` | 636 | 696 | 700 | **703** | **0** (A2'de 6 argüman sayısı) |

- Rapor: aday 81; daraltılan 43 → **33**, `param_sayisi_farkli` **10**, çağıransız 29, okuyan yok 6, tutarsız 2, üst yarı 1; işleme hatası 0; süre 11,7 sn.
- Argüman sayısı 6 → 0 ✓; `[16]` sınıfı A2'ye göre +0 ✓ (P-b'nin bıraktığı 10 işlevin `[16]` bildirimi tmux'ta taban'da geçen bir dosyayı düşürmedi).

### G (`acik_donus_g`; tree, Debian tmux) — karar tablosu TUTTU

- **Debian tmux:** `onsoz` 468 (= A2), `donusum` 700 (= A2); taban → G düşen: A2'nin aynısı (tip 1, argüman 6; G bunlara dokunmuyor). Rapor: çağıransız 29'un **26'sı gövde kanıtıyla daraltıldı**, 3'ü kaldı (`x1` = `giris` + `yazan:subs`: S-2 keşfindeki `*_RB_NFIND` üçlüsü, kaynakta işaretçi; kanıt doğru olarak tutmadı). x0:x1 adaylarının `x1` sınıfı: `sifir` 71, `kuyruk`+`sifir` 6, `giris`+`subs` 3, `subs` 1. Süre 13,8 sn.
- **DWARF (tree + tmux; `ozet/kucuk/k_g/gkanit_k_g.json`):** kanıtı tutan ve kaynakta 16 bayt dönen **0**. G'nin daralttığı 27 işlev kaynakta 4 bayt 17, 8 bayt 10 (16 yok). Not: okuyan yok sınıfındaki 6 işlevde de kanıt tutuyor (kaynak 4 bayt; G'nin kapsamı dışında, sonraki pakete aday).

| kip | K | A | A2 | G | taban → G düşen |
|---|---|---|---|---|---|
| tree `onsoz` | 31 | 31 | 31 | 31 | 0 |
| tree `donusum` | 68 | 71 | 72 | 72 | 0 |

- Rapor: aday 6, hepsinde `x1` = `sifir`; daraltılan 5 + **gövde kanıtıyla 1** (çağıransız `cagiran_yok` 1 → 0); süre 2,7 sn.
- DWARF (`donus_genisligi_olc.py gkanit`): kanıtı tutan ve kaynakta 16 bayt dönen **0**; G'nin daralttığı işlev kaynakta 4 bayt (8'e indi: "daraltıldı ama boy yanlış" sınıfı; çağıran olmadığı için okuma boyu yok, kural 8 veriyor).
| 7 | Bayt eşitliği (`kapali`, `acik`) | — |
| 8 | Mutasyon | tanım hazır `c4cfeb36` (23); koşu ürün koşuları bitince (aynı worktree) |
| 9 | Tam takım | — |
