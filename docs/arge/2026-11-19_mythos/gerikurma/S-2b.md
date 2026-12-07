# S-2b — dönüş daraltmasının yan etkileri (parametre yayılımı, çağıransız işlev) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2b.md`. **Kurallar:** `ORTAK.md` (2026-12-07). **Taban:** main `5e2d5583` (worktree `304b8b04`'ten `--ff-only`; ürün kodu S-2'nin `9f548faf` + V-İ + PK-9). **Dal:** `worktree-agent-aba7240979972e3c8`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/`. **Sert son:** 12:30 (7 Aralık). Başlangıç 09:30; `uptime` 09:36 yük 11,17 / 12,41 / 13,06; dolu 692,8 GB.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 09:30–09:40 |
| 2 | Hüküm 1 (keşif; kod değişmeden) | bitti: cat / sort (ön kayıt §0), tmux (argüman sayısı çiftleri), parametre tipleri; zstd'nin tip dosyaları ve `type_based` tip dağılımı ÖLÇÜLMEDİ (ana oturumun A2 zstd'si 10:27'de başladı) |
| 3 | Ön kayıt | bitti, `cb9b812b`; ek ön kayıt §4 `9b6cda67` (+ `4c39077a`, `d925178b`) |
| 4 | (P-a, P-b) + testler | bitti, `054c5988` |
| 5 | (G) + testler | bitti, `054c5988` |
| 4b / 5b | Küçük sınamalar | bitti 09:53–10:22: P-a **tutmadı** (tmux), P-b ve G tuttu → `acik_donus` = P-b + G (`f4dc3c44`) |
| 6 | S8 A3 (P-b + G) | bitti: koşu 10:31–10:49, ölçüm 10:49–10:58 |
| 6b | Ek: P2 (`acik_donus_p2`) küçük sınama + S8 A4 | bitti: kod `c7c19d6d`, koşu 10:36–10:56, ölçüm 10:58–11:08 |
| 7 | Bayt eşitliği (`kapali`, `acik`; cat, tree) | bitti, TUTTU |
| 8 | Mutasyon | aşağıda |
| 9 | Tam takım | `054c5988`'de bitti 09:51–10:07: **13 776 geçti / 73 atlandı / 0 kaldı** (938 sn, yük 12,9 → 15,5). Son kodla (`f4dc3c44`, `c7c19d6d` sonrası) ikinci koşu sert son yüzünden %61'de durduruldu (aşağıda "Kalan"); ilgili beş dosya 154 geçti |

## İlk satır

**Ürünün kendi çıktısıyla S8'de derlenen dosya (7 127), K → A → A2 → A3 (`acik_donus` = P-b + G): `onsoz` 1 945 → 2 007 → 2 011 → 2 005, `donusum` 2 869 → 3 049 → 3 092 → 3 087; ölçüm kolu (K4P / K5P `--hedef urun`) A3'te 2 005 / 3 087, ürün ↔ kol dosya dosya fark 0. Taban → A3 düşen: `[16]` 8 (onsoz 2 + donusum 6), tip uyuşmazlığı 14, argüman sayısı 0. Ek kol A4 (`acik_donus_p2`; kabul kolu değil): `onsoz` 2 028, `donusum` 3 090 (kol = ürün, fark 0); taban → A4 düşen `[16]` 8, tip 0, argüman 0.**

## Hüküm 3 — kabul satırları (A3 = kabul kolu; A4 yanında)

| Satır | Eşik | A3 (P-b + G) | A4 (P2) |
|---|---|---|---|
| taban → kol düşen `[16]` | 0 | **8 — tutmadı** (sort `q0` 2 kip, zstd 6) | **8 — tutmadı** (aynı sınıf: sort `q0` 2, zstd 6) |
| taban → kol düşen tip uyuşmazlığı | 0 | **14 — tutmadı** (P-a A3'te yok) | **0 — tuttu** |
| taban → kol düşen argüman sayısı | 0 | **0 — tuttu** | **0 — tuttu** |
| `donusum` | ≥ 3 092 | **3 087 — tutmadı** | **3 090 — tutmadı** (2 eksik) |
| `onsoz` | ≥ 2 011 | **2 005 — tutmadı** | **2 028 — tuttu** |
| DWARF: doğru boya inen (149'dan) | ≥ 89 | **73 — tutmadı** | **102 — tuttu** |
| `void` → değer doğru | 321 korunur | 321 / 321 — tuttu | 321 / 321 — tuttu |
| meşru 16 bayt | 4 / 4 | 4 / 4 (K'nın 10'u 10 / 10) — tuttu | 4 / 4 — tuttu |
| yeni yanlış sınıf | yok | yok (S-2'deki "8 ↔ kaynak 4" 6 → 25) — tuttu, sayı arttı | yok (28) — tuttu, sayı arttı |
| ad hattı doğru → yanlış gevşek | ≤ 5 | **18 — tutmadı** | **17 — tutmadı** |
| ad hattı doğru → yanlış tam | 0 | **1 — tutmadı** | **3 — tutmadı** |
| değişen işlev adı | 0 | 0 — tuttu | 0 — tuttu |

## Ön kayıt beklentileri (`S-2b_on_kayit.md` §2, `cb9b812b`; A3 = P-b + G)

| | Beklenti | Ölçülen | Sonuç |
|---|---|---|---|
| B1 | P-a küçük sınama: cat tip 6 → 0; daraltılan A2 ile aynı (2 / 5 / 43) | 6 → 0; 2 / 5 / 43 | tuttu (ama karar tablosunun tmux satırı tutmadı: eksik bildirim) |
| B2 | P-b: tmux argüman 6 → 0; S8'de `param_sayisi_farkli` 3 … 20 | 6 → 0; **53** | ilk yarı tuttu, **ikinci yarı tutmadı** |
| B3 | G: tree 0 … 1, tmux 29'dan 15 … 29 daraltılır; DWARF 16 bayt 0 | 1; 26; 0 | tuttu |
| B4 | `[16]` 0 (TAHMİN 0 … 3; `[16]` = 0'ın tutmayacağı öngörüldü), tip 0 … 2, argüman 0 | 8, 14, 0 | `[16]` ve tip **tutmadı** (tip: P-a A3'e girmedi), argüman tuttu |
| B5 | `donusum` ≥ 3 092, `onsoz` ≥ 2 011 (TAHMİN 3 060 … 3 140 / 1 990 … 2 040); kol = ürün | 3 087, 2 005; fark 0 | eşikler **tutmadı** (TAHMİN aralıkları içinde); kol tuttu |
| B6 | doğru boy ≥ 89; 321; meşru 4 / 4; yeni yanlış sınıf 0 | 73; 321; 4 / 4; 0 | doğru boy **tutmadı**; öbürü tuttu |
| B7 | gevşek ≤ 5, tam 0, işlev adı 0 (TAHMİN gevşek 2 … 8) | 18, 1, 0 | **tutmadı** (işlev adı tuttu) |
| B8 | G ↔ DWARF kanıtlı 16 bayt 0 | 0 | tuttu |
| B9 | kalan `[16]` işlev 15 … 50 | 88 | **tutmadı** (P-b'nin bıraktığı 53) |
| B10 | metin: küme / boy farkı 0; değişen 100 … 400 | 0; 196 | tuttu |
| B11 | `kapali` / `acik` bayt eşit (cat, tree) | yalnız bilinen BSim sırası + `sure_sn` | tuttu |
| B12 | geçiş süresi 1 … 60 sn | 2,2 … 23,9 | tuttu |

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

## Kural başına etki (ölçülen)

- **P-a (yansız `undefined<n>`):** tip uyuşmazlığını kesiyor (cat 6 → 0, tmux 1 → 0; P-a + P-b + G ile koşulan `s8_A3_hepsi`'nin sort'unda 6 → 0), ama daraltılanın işaretçi / `long` parametresi tanımda yine işaretçi yazıldığından önsöz kuralı (GK-C3 `derinlik_t_fazla` / `boy_bilinmiyor`) çelişki diyor ve bildirimi yazmıyor: eksik bildirim cat 1, tree 1, tmux 2 (`onsoz`) / 4 (`donusum`), sort 1. tmux'ta `onsoz` 468 → 465, `donusum` 700 → 692 → karar tablosunda tutmadı. zstd'nin 2 tip dosyası P-a ile de kaldı (`s8_A3_hepsi`; nedeni ayrılmadı), P-a2 ile kalktı.
- **P-b (eşit argüman sayısı):** argüman sayısı sınıfını kesiyor (6 → 0), ama S8'de 53 işlevi daraltmadan bırakıyor (zstd 36: çağıranlar 0 / 1 argüman, işlev 4 parametre); bunlar 16 bayt kalıyor → `[16]` taban düşüşü 6 → 8, A2'nin 17 kazancı geri gidiyor, DWARF doğru boy 89 → 73.
- **G (gövde kanıtı):** çağıransız 55'in 49'unu 8 bayta indiriyor; DWARF'a göre kanıtlı 16 bayt **0** (meşru 4 dokunulmadı); 49'un 29'u kaynakta 4 bayt (boy 8: geniş ama yanlış boy). Derlenebilirliğe tek başına etkisi tree / tmux'ta 0 (bu işlevlerin `[16]` bildirimi taban'da geçen dosyaları düşürmüyordu).
- **P-a2 (işaretçi → `ulonglong`, tam kilit) + P-b2 (çağıran büyümez):** tip 0, argüman 0, eksik bildirim 0; `param_sayisi_farkli` 53 → 17; `onsoz` 2 028 (A2'nin 17 üstü); `donusum` 3 090 (A2'nin 2 altı); DWARF doğru boy 102. Bedel: daraltılan işlevin işaretçi parametresi tanımda `ulonglong` görünüyor (K'da `char *` idi; parametre tipi isabeti ÖLÇÜLMEDİ).

## Kalan `[16]` işlevler (önsöz bildirimi; A3 88, A4 52; kaynak `ozet/rapor_A{3,4}.json`)

| Neden | A3 | A4 |
|---|---|---|
| `param_sayisi_farkli` (P-b / P-b2 bıraktı) | 53 | 17 |
| okuyan yok (çağıran var, dönüşü okuyan yok) | 9 | 9 |
| üst yarı okunuyor (meşru adayı) | 9 | 9 |
| parametre kanıtı tutarsız | 6 | 6 |
| çağıransız, kanıt yok | 6 | 6 |
| `q0` deposu | 5 | 5 |

- **Q (`q0`, 5 işlev; kural yazılmadı):** sort `0010eba0`, `0010ec80`; htop `001323e0`, `0013c140`, `0013cb80`. DWARF'a göre **beşi de 8 bayt** (`double`; `ozet/q0_dwarf_A3.json`) — ön kayıt §0'daki "büyük olasılıkla `long double`" TAHMİNİ yanlıştı. Öneri: depo `q0:16` ve bütün çağıranlar alt 8 baytı okuyorsa dönüş `double` (d0) olarak daraltılsın; sort'un iki kipte düşen `FUN_0010ed8c.c`'si bu sınıftan.
- Okuyan yok 9'un 8'inde G'nin kanıtı tutuyor (`gkanit_A3.json`): G'nin kapsamı bu sınıfa genişletilebilir (DWARF'a göre 7'si 4 bayt, 1'i 24 bayt — 24 baytlık olan x8 üzerinden yapı dönüşü; genişletme ayrı ön kayıtla ve DWARF denetimiyle).

## K2 listeleri (`ozet/`; ana oturumun K2'si için; S-2'nin dört listesinin karşılıkları)

- `k2_void_deger_K_A_A3.json` — K'da `void`, A3'te değer dönen **338** işlev (A2'de 338).
- `k2_16_daraltilan_rapor_A3.json` — daraltma geçişinin daralttığı **137** işlev (`neden`: `daralt` 88, `daralt_govde` 49).
- `k2_16_daraltilan_K_A_A3.json` — ham decompile'da A'da `[16]` olup A3'te olmayan **98** işlev; `k2_16_kalan_K_A_A3.json` — A'da yeni `[16]` olup A3'te kalan **51**.
- A4 karşılıkları: `k2_void_deger_K_A_A4.json`, `k2_16_daraltilan_rapor_A4.json` (173), `k2_16_daraltilan_K_A_A4.json`, `k2_16_kalan_K_A_A4.json`.

## Süre

Daraltma geçişi ikili başına A3 2,2 – 23,9 sn, A4 1,6 – 25,2 sn (yük altında; S-2: 2,2 – 23,8). G'nin komut yürüyüşü bu sürenin içinde (ayrı ölçülmedi). Büyük ikilide bedel **TAHMİN**: geçiş bütün işlevleri bir kez daha decompile ediyor (zstd: 1 444 işlev ≈ 24 sn, bu yükte ~17 ms / işlev); 50 000 işlevlik bir ikilide 8 – 25 dakika (işlev boyuna bağlı; ürünün kendi decompile adımıyla aynı büyüklükte, yani decompile süresini kabaca ikiye katlar).

## Öntanım önerisi ve bayrağın açılması

**`stack_chk_imzasi` öntanımı `kapali` kalsın. Bu paketin kabul kolu A3 (P-b + G) S-2'nin altında kaldı; açılmaya hazır değil.**

- A3 (P-b + G): argüman sayısı 0 ve G'nin güvenliği (DWARF 16 bayt 0) kazanıldı; ama P-b fazla tutucu (53 işlev 16 bayt kalıyor) ve P-a olmadan tip uyuşmazlığı 14 dosya; `donusum` 3 087 < 3 092.
- **A4 (P2 = P-a2 + P-b2 + G) sonraki paketin öntanım adayıdır:** tip, argüman, eksik bildirim 0; `onsoz` 2 028; DWARF doğru boy 102; `void` → değer 321 / 321. Eksikleri: `donusum` 3 090 (2 eksik), taban → A4 `[16]` 8 (sort'un `q0` dosyası + zstd'nin 5'i), ad hattı gevşek doğru → yanlış 17 / tam 3.
- Açılma için kalanlar (sıralı öneri): (1) `acik_donus`'u P2'ye çekip zstd'nin kalan `[16]` dosyalarını teşhis (P-b2'nin bıraktığı 7 işlev mi, okuyan yok / tutarsız mı); (2) Q kuralı (`q0` → `double`; 5 işlev, hepsi DWARF'a göre 8 bayt); (3) ad hattı: doğru → yanlış'ın 12'si (`type_based` 7, `dataflow` 5) daraltılan işlevlerin kendi parametrelerinde (GK-AD1 düzeneği; düzeltme c_namer'da, bu paketin dosyası değil); (4) ana oturumun K2 örneklemi (`k2_*`), özellikle G'nin 4 → 8 genişlettiği 29 işlev ve P-a2'nin `ulonglong` yaptığı parametreler; (5) tam takım ve bayt eşitliğinin S8'in kalan altı ikilisinde ölçümü.

## Riskler

- A3 üç zincirle aynı kökte eşzamanlı koştu (BSim önbelleği ve kök künyesi paylaşıldı); ikili başına künye kopyası eşzamanlı koşunun künyesi olabilir. Sekiz künyenin hepsi `isci_koku` = bu worktree, commit `ec36d34e` … `5623d09d` (ürün kodu `c7c19d6d` ile aynı; aradaki commit'ler belge / betik); zstd'ninkinde kirli dosya yalnız `mutation_specs_s2b.json`.
- A3'ün ilk denemesi (P-a + P-b + G; cat, sort, zstd) karar tablosu sonucu durduruldu, `S2b/s8_A3_hepsi` adıyla ayrıldı (kol değil).
- A4 kabul kolu değil: P2, P-a'nın küçük sınama sonucunu gördükten sonra tasarlandı (ek ön kayıt koşulardan önce commit'lendi, ama tasarım sonuçtan etkilendi). A4'ün eşik karşılaştırması öneri dayanağıdır, kabul hükmü değildir.
- `f4dc3c44` → `c7c19d6d` arası ürün kodu A3 koşuları kuyruktayken değişti (yalnız yeni anahtarlar; `acik_donus`'un yolu aynı). Hiçbir A3 koşusu kirli ağaçta başlamadı (kuyruk kaydı ile denetlendi).
- G 4 baytlık kaynağı 8 bayta indiriyor (29 / 49): derleniyor, davranışı K2 söyler. P-a2 işaretçi parametreyi tamsayı gösteriyor: derleniyor, okunabilirlik / tip isabeti düşebilir (ölçülmedi).
- Ürün koşuları ayrı ürün ağacından değil bu worktree'den (ORTAK §6'nın izin verdiği yol; `git worktree add` denenmedi).

## Testler ve mutasyon

- Yeni `tests/test_s2b_donus_yan_etki.py` **40** sınama (23 işlev, parametreli) (saf yardımcılar, kuralların geçişe bağlanması, `x1_son_yazanlar`'ın yol yürüyüşü sahte komut / blok modeliyle, `_yansiz_kayit`, P2). Güncellenen: `test_s2_donus_daraltma.py` (bayrak değerleri; bilinmeyen değer açık hata), `test_s1_stack_chk_imzasi.py` (bilinmeyen değer kapalı sayılmaz; alan yokken yedek öntanım). İlgili beş dosya (S-1, S-2, S-2b, GK-AS1, GK-AS2) **154 geçti**.
- Mutasyon (11:08–11:12, ürün koşuları bittikten sonra): `mutation_specs_s2b.json` **26 / 26 öldü**; dokunulan dosyaların öbür tanımları yeniden koşuldu: S-2 **20 / 20**, S-1 **12 / 12**, GK-AS1 **20 / 20**, GK-AS2 **26 / 26**. Bayatlayan `find`: S-2'de 4, S-1'de 2 (bayrak okuması `imza_isleme.stack_chk_bayragi`'na taşındı; mutantların niyeti aynı, ikisinin modülü `imza_isleme.py` oldu). Bitince `git diff` temiz. Günlükler `ozet/mutasyon_*.log`.
- Tam takım: `054c5988`'de 13 776 / 73 / 0 (durum tablosu). Son kodla (`7a5957f7`) ikinci koşu 11:12'de başladı, ana oturumun öne çektiği sert son (11:22) yüzünden 11:19'da **%61'de durduruldu**: o ana kadar 1 kalan (`tests/test_p19_decompiler_success.py`), aynı dosya tek başına yeniden koşulunca **11 / 11 geçti** (kesinti mi yük mü, ayrılmadı). Günlük `ozet/tam_takim2.log`.

## Kalan (sert son 11:22)

- Son kodla tam takımın tamamı (yukarıda %61'de durdu).
- zstd'nin A2'deki 2 tip dosyasının ve `type_based` yanlış adlarının tip dağılımı (hüküm 1; ana oturumun A2 zstd'si gerekiyordu).
- A4'ün zstd'deki kalan `[16]` dosyalarının teşhisi, Q kuralı, ad hattı (öneri bölümünde).

## Yama

`docs/arge/2026-11-23_dalga1/yamalar/S2b__config.py.patch` (uygulanmadı; `git apply --check` geçiyor): yalnız `stack_chk_imzasi` açıklaması (yeni değerler: `acik_donus` = P-b + G, `acik_donus_s2`, ölçüm değerleri; bilinmeyen değer hatası). Alan zaten var; kod `getattr(…, "kapali")` ile okuyor, yedek öntanım yolu ayrıca sınandı.

## Commit'ler (bu dal, `5e2d5583`'ten sonra)

- `cb9b812b` Belge: ön kayıt (ölçümden önce); `9b6cda67`, `4c39077a`, `d925178b` ek ön kayıt §4 (P2, zstd, A4; her biri ilgili koşudan önce)
- `054c5988` Özellik: S-2b kuralları (P-a, P-b, G) + bilinmeyen bayrak değeri hatası (+ sınamalar, config yaması)
- `c4cfeb36`, `9b924456`, `ec36d34e` Ölçüm: mutasyon tanımı (26) ve bayatlayan `find`'lar
- `52a9ac9a` Ölçüm: `donus_genisligi_olc` — `rapor` G'yi sayar, yeni `gkanit`
- `f4dc3c44` Özellik: karar tablosu — `acik_donus` = P-b + G (`acik_donus_hepsi` yalnız ölçüm)
- `c7c19d6d` Özellik: ek ölçüm değeri `acik_donus_p2` (P-a2 + P-b2 + G)
- `ffa92a57`, `eaec5f9e`, `564a9792`, `43c04c22`, `cfaadacb`, `0e2b27d6`, `113115de`, `49a0ef0c`, `e816071f`, `5623d09d`, `a393567d`, `07f1f494`, `a240e9d7`, `7a5957f7` Belge: ilerleme
- (bu dosyanın son hâli ayrı commit)

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/`: 11:13'te `ozet/` dışı silindi (tek deneme, çıkış 0): `yeniden` 3 838 008 KB, `s8_A3` 1 276 808 KB, `k_p2` 1 273 668 KB, `s8_A3_hepsi` 398 776 KB, `k_pa` 348 664 KB, `k_g` 327 632 KB, `k_pb` 299 148 KB, `olcum` 267 564 KB, `kesif` 192 584 KB, `esit_K` 49 688 KB, `esit_A` 49 616 KB (`du`; APFS klonları abartır) — `diskutil` "Volume Used" 695,5 → 690,4 GB. **Kalan: `ozet/` ≈ 62 MB** (özet JSON'lar, günlükler, betikler `kos_urun.sh`, `kucuk.sh`, `analiz.sh`, `analiz_A4.sh`, `betikler/*.py`; künyeler `ozet/kunye/`, tam daraltma raporları `ozet/rapor_tam/`, keşif özetleri `ozet/kesif/`, küçük sınama özetleri `ozet/kucuk/`).
- Ürün ağacı açılmadı (worktree kullanıldı).
- Worktree'deki izlenmeyen veri bağları (silinmedi): `vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules` (ana depoya sembolik bağ).
- Oturum scratchpad'i: `S2b_yama/` (config yamasının iki kopyası, `spec_yaz.py`, `p2_uygula.py`) ≈ 220 KB.
- Arka planda süreç: tam takım koşusu (bitince kapanır); başka yok.
