# S-2c — dönüş daraltmasında P2'nin kabulü ve kalan `[16]` sınıfları — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2c.md`. **Kurallar:** `ORTAK.md` (2026-12-07). **Taban:** main `b7a95977` (`--ff-only`), üstüne S-2b'nin 28 commit'i (`5e2d5583..worktree-agent-aba7240979972e3c8`, çakışmasız cherry-pick; bu dalda `6ded45e0`'a kadar). **Dal:** `worktree-agent-ae20565cdf5e92ff5`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2c/`. **Sert son:** 15:45 (7 Aralık). Başlangıç 12:30; `uptime` 12:30 yük 5,46 / 4,53 / 3,39; dolu 690,4 GB.

Not: S-2b'nin ilerleme dosyasındaki commit hash'leri S-2b'nin dalınındır; bu dalda cherry-pick'le yeni hash aldılar.

## İlk satır

**Ürünün kendi çıktısıyla S8'de derlenen dosya (7 127), K → A2 → A4 → A5 (`acik_donus` = P-a2 + P-b2 + G' + G+ + W + Z2): `onsoz` 1 945 → 2 011 → 2 028 → 2 037, `donusum` 2 869 → 3 092 → 3 090 → 3 107; ölçüm kolu (K4P / K5P `--hedef urun`) aşağıda. Taban → A5 düşen: `[16]` 5 (sort `FUN_0010ed8c.c` iki kipte; zstd `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c` `donusum`), tip uyuşmazlığı 0, argüman sayısı 0, eksik bildirim 0. A4 → A5: kazanılan `onsoz` 9 / `donusum` 17, düşen 0.**

## Hüküm 3 — kabul satırları (A5; A4 yanında)

| Satır | Eşik | A4 (S-2b, P2) | **A5** |
|---|---|---|---|
| taban → kol düşen `[16]` | 0 | 8 | **5 — TUTMADI** (sort q0 2 kip: Q tutmadı; zstd 3: P-b2'nin bıraktığı `001243e4` 2 dosya, Z1'in hedefi `001aa960` P-b2'ye takıldı 1 dosya) |
| düşen tip uyuşmazlığı | 0 | 0 | **0 — tuttu** |
| düşen argüman sayısı | 0 | 0 | **0 — tuttu** |
| düşen eksik bildirim | 0 | 0 | **0 — tuttu** |
| `donusum` | ≥ 3 092 | 3 090 | **3 107 — tuttu** |
| `onsoz` | ≥ 2 011 | 2 028 | **2 037 — tuttu** |
| DWARF: doğru boya inen (A'da yanlış 16 bayt olan 149'dan) | ≥ 89 | 102 | **130 — tuttu** |
| `void` → değer doğru | 321 korunur | 321 | **321 / 321 — tuttu** (320'sinde tip A ile aynı) |
| meşru 16 bayt | zstd 4 / 4, K'nın 10'u 10 / 10 | 4 / 4, 10 / 10 | **4 / 4, 10 / 10 — tuttu** |
| kanıtlı daraltma ↔ kaynakta 16+ bayt | 0 | 0 | **0 — tuttu** (daraltılan 181'in hiçbiri kaynakta 8 bayttan geniş değil; x8'li 24 baytlık zstd `001aaf90` dışlandı) |
| yeni yanlış sınıf | yok | yok (8 ↔ 4: 24) | **TUTMADI — 1**: "dar boy" (4 ↔ kaynak 8) htop `00128e40` (Z2'nin daralttığı; çağıranlar 4 bayt okuyor, x0 yazımı 64 bit). "8 ↔ 4" 24 → 3, "8 ↔ 1" 3 |
| ad hattı doğru → yanlış gevşek | ≤ 5 | 17 | **17 — TUTMADI** (`type_based` 7, `dataflow` 5, `call_graph_propagation` 2, `api_param` / `body_param` / `local_var` 1'er) |
| ad hattı doğru → yanlış tam | 0 | 3 | **3 — TUTMADI** |
| değişen işlev adı | 0 | 0 | **0 — tuttu** |

## S8 A5 ayrıntısı (`ozet/analiz_A5.sh`, 14:09–14:20, yük altında 6 – 9)

- **Ölçüm kolu = ürün:** K4P `onsoz` 2 037 / ürün 2 037, K5P `donusum` 3 107 / ürün 3 107; dosya dosya fark **0** (`ozet/urun_kol_esit_A5.json`).
- İkili başına (`onsoz` / `donusum`): cat 50 / 61, sort 109 / 133, tree 31 / 72, sqlite3 106 / 119, htop 169 / 244, Debian tmux 473 / 711, zstd 474 / 641, mac/tmux 625 / 1 126. A4 → A5 kazanılan: htop 2 / 4, tmux 6 / 8, zstd 1 / 5 (öbürleri 0); düşen 0.
- Daraltma: aday 225; daraltılan **181** (A4 173): `daralt` 124, `daralt_govde` 48, `daralt_okuyansiz` (G+) 5, `daralt_tutarsiz_kanit` (Z2) 4; boy 8: 139, 4: 42; işleme hatası 0; tip kilidi 181 / 181. Süre ikili başına 2,3 – 20,1 sn.
- **Kalan `[16]` bildirimli işlev 52 → 44** (bildirim 205 → 171, dosya 185 → 156): `param_sayisi_farkli` (P-b2 bıraktı) 19, üst yarı okunuyor 9 (meşru 4'ü ve kanıtsızlar; Z1 A5'te yok), çağıransız kanıtsız 7, `q0` 5 (Q A5'te yok), okuyan yok 2 (x8'li zstd `001aaf90` + kanıtsız sqlite3 `001232c0`), tutarsız 2 (sort `0010dec0`, tmux 1: Z2'nin büyüme koşulu tutmadı).
- DWARF (`tablo_K_A_A5.json`, `gkanit_A5.json`): A'da yanlış 16 bayt olan 149'dan **doğru boy 130**, 16 kaldı 11, boy yanlış 7 (8 ↔ 1: 3, 8 ↔ 4: 3, **4 ↔ 8: 1 — yeni**), boyu okunamayan 1. Daraltılan 181 × DWARF: `daralt_govde` 4 → kaynak 4: 28, 8 → 8: 20; G+ 4 → 4: 5; Z2 8 → 8: 3, **4 → 8: 1** (htop `00128e40`); `daralt` 8 → 8: 110, 4 → 4: 7, 8 → 4: 3, 8 → 1: 3, 4 → 8: 1 (tmux `00121ba0`, S-2'den beri: çağıranlar 4 bayt okuyor).
- Decompile metni A2 ↔ A5 (`metin_A2_A5.json`): işlev kümesi / boy farkı 0; metni değişen 354 (cat 4, sort 11, tree 11, sqlite3 24, htop 16, tmux 147, zstd 141, mac/tmux 0). **A4 ↔ A5 ölçülemedi:** S-2b'nin A4 çıktısı silinmiş (yalnız özetleri var).
- K2 listeleri (`ozet/`; S-2b'nin adlarıyla): `k2_void_deger_K_A_A5.json` 338, `k2_16_daraltilan_rapor_A5.json` 181 (`neden` ile), `k2_16_daraltilan_K_A_A5.json` 138, `k2_16_kalan_K_A_A5.json` 11.

## Kural başına etki (ölçülen; S8 A5 ve küçük sınamalar)

- **G' (tutucu yürüyüş):** gövde daraltması 49 → 48 (sqlite3 `00121c00`); kanıtlı daraltma ↔ kaynakta 16+ bayt 0. Derlenebilirliğe görünür etkisi yok.
- **G+ (okuyan yok + kanıt − x8):** 5 işlev (tmux), hepsi W ile 4 bayt, DWARF 5 / 5 4 bayt. x8'li 24 baytlık zstd `001aaf90` dışlandı (keşifte x8 220 adayın yalnız bunda vardı). Okuyan yok kanıtlı 8'in 2'si (sqlite3 `00118a20`, tmux `0012f280`) P-b2'ye takıldı.
- **W (`w0` + okunan ≤ 4 → 4 bayt):** 33 işlev (G 28, G+ 5) 4 bayta indi, DWARF 33 / 33 4 bayt. "Daraltıldı ama boy yanlış (8 ↔ 4)" 24 → 3 (kalan 3'ü çağıranlı, çağıranlar 8 bayt okuyor: gönderimdeki W koşulu dışında; keşifte 10 çağıranlı `w0`'lı işlev vardı).
- **Z2 (tutarsız parametre + kanıt → kendi sayısı):** 4 işlev (tmux 1, zstd 2, htop 1); zstd'nin `FUN_001dd9e4.c` ve `FUN_001f24d0.c`'si derleniyor; DWARF 4 / 4 kaynak 8 bayt, ama htop `00128e40` çağıranların okuduğu 4 bayta indi (**yeni "dar boy" sınıfı**; x0 yazımı 64 bit).
- **Q (yalnız ölçüm):** sort'ta `0010eba0` `double` (DWARF 8), derlenebilirliğe etkisi 0; `0010ec80` (okuyanı yok) kural dışı kaldığı için sort'un q0 dosyası düşmeye devam ediyor.
- **Z1 (yalnız ölçüm):** zstd'de 2 işlev 8 bayt (DWARF 8), `donusum` +1 (642'ye karşı A5 641); hedef işlev P-b2'ye takıldı.
- **P-a2 + P-b2** (A4'ten devralınan; bu pakette değişmedi): `param_sayisi_farkli` 17 → 19 (G+ ve Z1 / Z2 adaylarından gelenler); parametre tipi isabetine etkisi aşağıda.

## Hüküm 1 (e) — P-a2'nin parametre tipi isabeti, S8 Debian 7 (`ozet/h1e_param_tip_K_A5.json`)

| grup | yargılanan | sınıf doğru K → A5 | genişlik doğru K → A5 | geçiş |
|---|---|---|---|---|
| çağıranlı daraltılan (P-a2) | 439 | **264 → 79** (%60,1 → %18,0) | 257 → 72 | işaretçi → tamsayı **189** (kaynakta 187'si işaretçi, 2'si tamsayı); yanlış → doğru 2 |
| gövde (G; P-a2 yok) | 141 | 68 → 68 | 68 → 68 | yalnız 1 `undefined` → tamsayı (yanlıştan yanlışa) |

**Hüküm:** P-a2 derlenebilirliği (S-2b'nin tip uyuşmazlığı sınıfı 15 → 0) çağıranlı daraltılanların işaretçi parametrelerini `ulonglong` yaparak alıyor; sınıf isabeti 42 puan düşüyor (C12'nin 10 … 30 puan beklentisi **tutmadı**). Bayrağın öntanım olması için ayrı karar konusu (aşağıda öneri).

## Ad hattı (K ↔ A5; `dogruluk_K_A5.json`, `h1d_ad_K_A5.json`)

Değişen işlev adı **0**. Doğruluk gevşek K 596 → A5 579, **doğru → yanlış 17** (A4 ile aynı: `type_based` 7, `dataflow` 5, `call_graph_propagation` 2, `api_param` / `body_param` / `local_var` 1'er); yanlış → doğru 5. Tam K 230 → 228, doğru → yanlış **3**. Bu betiğin eşlemesiyle gevşeğin 12'si daraltılan işlevin kendi parametresi (`type_based` 7, `dataflow` 5), 1'i P-b2'nin bıraktığı `001243e4`'te, 2'si aday olmayan işlevde. Neden ve onarımın yeri: aşağıdaki (AD) tasarımı (c_namer'da işlev başına GK-AD1 kapısı).

## Ön kayıt beklentileri (C1 … C12, `51f3edd2`)

| | Beklenti | Ölçülen | Sonuç |
|---|---|---|---|
| C1 | `[16]` 0 (TAHMİN 2; 0 … 4); tip / argüman / eksik 0 (0 … 2) | 5; 0 / 0 / 0 | `[16]` **tutmadı** (aralık dışında: Q ve Z1 A5'e girmedi); öbürü tuttu |
| C2 | `donusum` ≥ 3 092 (3 092 … 3 110), `onsoz` ≥ 2 011 (2 028 … 2 045); kol = ürün | 3 107, 2 037; fark 0 | tuttu |
| C3 | doğru boy ≥ 89 (130 … 145); 321; meşru; kanıtlı 16+ 0; yeni yanlış sınıf yok | 130; 321; 4 / 4, 10 / 10; 0; **1** | yeni sınıf satırı **tutmadı**; öbürü tuttu |
| C4 | gevşek ≤ 5 (TAHMİN 15 … 25), tam 0 (2 … 5), işlev adı 0 | 17, 3, 0 | eşikler **tutmadı** (TAHMİN içinde); işlev adı tuttu |
| C5 | G' değişim 0 … 3 | 1 | tuttu |
| C6 | Q: 5 işlev `double`, DWARF 5 / 5, sort'un q0 dosyası derlenir | 1 işlev (sort), DWARF 8; dosya düşüyor | **tutmadı** (Q A5'te yok) |
| C7 | G+: 7 işlev, x8'li dışlanır, DWARF yanlış 0 | 5; dışlandı; 0 | sayı **tutmadı** (2'si P-b2'ye takıldı); dışlama ve DWARF tuttu |
| C8 | W: 36'nın 33 … 36'sı 4 bayt; 8+ bayt 0 | 33; 0 | tuttu |
| C9 | kalan `[16]` işlev 30 … 42 | 44 | **tutmadı** |
| C10 | metin A4 ↔ A5: küme / boy 0, değişen 50 … 250 | A4 ölçülemedi; A2 ↔ A5 küme / boy 0, değişen 354 | ölçülemedi |
| C11 | bayt eşitliği | `kapali` 8 / 8 fark yok; `acik` 3 ikilide yalnız `sure_sn` / BSim | tuttu |
| C12 | P-a2 parametrelerinde isabet 10 … 30 puan düşer | 42 puan | **tutmadı** |

## Öntanım önerisi ve bayrağın açılması için kalanlar

**`stack_chk_imzasi` öntanımı `kapali` kalsın.** A5 derlenebilirlikte S-2'nin ve A4'ün üstünde (3 107 / 2 037; tip, argüman, eksik bildirim sınıfları 0; DWARF doğru boy 130 / 149; meşru 16 baytlar ve `void` → değer korunuyor), ama hüküm 3'ün dört satırı tutmadı:

1. `[16]` 5 dosya: (a) sort q0 — Q'nun "okuyan yok" uzantısı (öneri: q0'da gövde kanıtı, her dönüş yolunda v0'a son yazanın `d0` / `s0` skaler yazımı); (b) zstd `001243e4` ve `001aa960` — P-b2'nin bıraktığı sınıf (19 işlev): 0 / 1 argümanlı çağıranın büyümesi; kural adayı yok (ön kayıt §1), ayrı paket.
2. Yeni "dar boy" (4 ↔ 8) 1 işlev: öneri W'nin tersi — bütün dönüş yollarında x0'a 64 bitlik yazım varsa boy 8'in altına inmez (keşifte `x0` sınıfı 8 baytlık kaynakla tam örtüşüyordu; aynı kural S-2'den beri duran tmux `00121ba0`'ı da düzeltir).
3. Ad hattı 17 / 3: onarım c_namer'da (AD tasarımı; bu paketin dosyası değil).
4. Parametre tipi isabeti: P-a2 işaretçi parametrelerin %71'ini (187 / 264) tamsayı gösteriyor. Öneri: bayrak açılmadan önce K2'nin (ana oturum) bu parametreleri içeren örneklemi ve P-a2'ye seçenek: tip `ulonglong` yerine önsözde işaretçi ↔ tamsayı çelişkisini GK-C3 kuralında tanıyıp işaretçiyi korumak (imza işleme dışı: `reconstruction/gerikurma/`).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 12:30–12:33 |
| 2 | Başlangıç: ff + cherry-pick (28, çakışmasız) | bitti 12:31 |
| 2b | S-2b kodunun incelenmesi + ilgili testler / mutasyon | bitti 12:32–12:37: ilgili 7 dosya 264 geçti; mutasyon s2b 26 / 26, s2 20 / 20, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26 öldü (`ozet/mutasyon_bas_*.log`); inceleme aşağıda |
| 3 | Hüküm 1 (keşif) | bitti 12:33–12:40 (Ghidra'sız; ön kayıt §0) |
| 4 | Ön kayıt | bitti, `51f3edd2` (12:42) |
| 5 | Kurallar + testler | bitti, `bd96febe` (12:49; tek commit, kural başına değil: aynı karar döngüsünü değiştiriyorlar) |
| 6 | Küçük sınamalar → karar tablosu → A5 | bitti 12:57–13:35 (cat, sort, Debian tmux, zstd; ürün ağacı `~/karadul_olcum/urun-bd96febe`): G', G+, W, Z2 tuttu; Q, Z1 tutmadı → A5 `68dccfe4` |
| 7 | S8 A5 | bitti: koşular 12:57–14:09 (kuyruk kalabalık), ölçüm 14:09–14:20 |
| 8 | Bayt eşitliği | bitti: `kapali` 8 / 8 fark yok; `acik` 3 / 3 yalnız bilinen gürültü |
| 9 | Mutasyon | bitti 12:51–12:58: **129 / 129 öldü** — yeni `mutation_specs_s2c.json` 25 / 25; yeniden: s2b 26 / 26, s2 20 / 20, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26; sonra `git status` temiz (`ozet/mutasyon_*.log`) |
| 10 | Tam takım | bitti 12:57–13:11 (kod `3d3ca031`; yük altında, `uptime` 14,5 → 11,5): **13 836 geçti / 73 atlandı / 0 kaldı** (152 seçilmedi; 818,8 sn; `ozet/tam_takim.log`). Karar tablosundan sonraki `acik_donus` değişikliği (Q'nun çıkması) için ilgili dosyalar ayrıca koşulur |
| 11 | Kapanış ve temizlik | bitti 14:21–14:25 (aşağıda "Ayak izi") |

Not: A5 koşuları `urun-bd96febe` ağacından `acik_donus_olcum:` değeriyle koşuldu (o commit'te `acik_donus` henüz Q ve Z1'i içeriyordu); HEAD'deki `acik_donus` (`68dccfe4`) aynı kural kümesidir. `bd96febe` → HEAD arası ürün kodu farkı: `a290b543` (iki satırın yazımı, davranış aynı), `68dccfe4` (yalnız `acik_donus` kümesi). İlgili dokuz sınama dosyası HEAD'de 296 geçti, s2c mutasyonu 25 / 25.

## S-2b kodunun incelemesi (hüküm "Başlangıç 3")

- İlgili testler ve beş mutasyon takımı bu dalda yeşil (yukarıda). `headless.py` bloğu, P-b2'nin `cagiran_buyumez`'i, bayrak çözümü, bilinmeyen değer hatası, rapor alanları: kusur bulunmadı.
- **Kusur (ana oturumun incelemesiyle aynı, 12:3x'te ileti olarak geldi; bu dalda onarıldı, `bd96febe`):** `x1_son_yazanlar` üç durumda dönüş yolunu sessizce düşürüyordu, ikisi kanıtı yanlışlıkla tutturabilecek yönde: (1) giriş olmayan bloğa gövde dışından (ya da çağrıyla) gelen akış `continue` ile atlanıyordu; (2) `br xN` gibi hesaplanan atlama çıkış yolu taramasına hiç girmiyordu (`isJump() and not isComputed()`); (3) gövde içinde kaynağı olmayan giriş dışı blok (çözülmemiş switch hedefi) yolu kapatıyordu. Onarım: yürüyüş `son_yazanlar`'a genelleşti; `tutucu=True` (öntanım) (1) ve (3)'ü yeni `dis_akis` sınıfıyla, (2)'yi hedefsiz ya da gövde dışı hedefli hesaplanan atlamada `kuyruk` ile kanıtı bozan yol sayar. Eski yürüyüş yalnız `g_s2b` belirtecinde (A3 / A4'ün yeniden üretimi). Sınamalar: `test_g_tutucu_*` (üç durum, eski yürüyüşle karşılaştırmalı); S-2b'nin `test_x1_dongu_ve_dis_kaynak` sınaması iki yürüyüşü ayrı denetleyecek biçimde güncellendi.
- Gözlem (kusur değil): `_isaretci_tamsayi_kayit` `isinstance(dt, Pointer)` ile JPype arayüz denetimi yapıyor; A4'te tip sınıfı 0'a indiğine göre çalışıyor.

## Hüküm 1 — keşif (özet; ayrıntı ön kayıt §0, `51f3edd2`)

- (a) zstd'nin 5 `[16]` dosyası üç işleve bağlı: `001243e4` (P-b2'nin bıraktığı; 2 dosya), `001aa960` (üst yarı okunuyor; 1), `001f2160` (parametre tutarsız; 2). Üçünde de x1 kanıtı tutuyor.
- (b) okuyan yok 9: kanıt 8'inde; DWARF 7'si 4 bayt, 1'i 24 bayt (zstd `001aaf90`). x8 girdisi 220 x0:x1 adayından yalnız o 24 baytlıkta var.
- (c) "daraltıldı ama boy yanlış": 39 / 39 (8 ↔ 4) ve 3 / 3 (8 ↔ 1) dönüş yollarında hep `w0` yazımı; doğru 8 baytlık 130'un hiçbiri hep `w0` değil. W kuralı sayıyla destekleniyor (gönderimin okunan ≤ 4 koşuluyla yalnız G / G+'nın 36'sı).
- (d) ad hattı: gevşek doğru → yanlışın 12'si daraltılan işlevin kendi parametresinde (`type_based` 7, `dataflow` 5); neden c_namer'ın GK-AD1 kapısının daraltma geçişinde açılmaması (tasarım aşağıda).
- (e) A5'te ölçülecek.

## Küçük sınamalar ve karar tablosu (ön kayıt §2; A5 adayı = `acik_donus_olcum:pa2+pb2+g+q+g_arti+w+z_ust+z_tutarsiz`, ürün ağacı `urun-bd96febe`; yeniden oynatma `ozet/kucuk_A5.sh`)

| ikili | kip | K (taban) | A4 | A5 adayı | taban → aday düşen | A4 → aday düşen |
|---|---|---|---|---|---|---|
| cat | `onsoz` | 47 | 50 | **50** | 0 | 0 |
| cat | `donusum` | 59 | 61 | **61** | 0 | 0 |
| sort | `onsoz` | 102 | 109 | **109** | 1: `FUN_0010ed8c.c` `[16]` | 0 |
| sort | `donusum` | 125 | 133 | **133** | 1: `FUN_0010ed8c.c` `[16]` | 0 |
| Debian tmux | `onsoz` | 447 | 467 | **473** | 0 | 0 |
| Debian tmux | `donusum` | 636 | 703 | **711** | 0 | 0 |

- Debian tmux (13:15): `daralt` 37, `daralt_govde` 26 (A4 ile aynı sayı: G' tmux'ta gövde daraltmasını değiştirmedi; 16'sı W ile 4 bayt, DWARF 16 / 16 4 bayt; 8 baytta kalan 10'u DWARF 8), **G+ 5** (hepsi W ile 4 bayt, DWARF 5 / 5 4 bayt; A4'ün okuyan yok 6'sından biri — `0012f280` — P-b2'ye takıldı), **Z2 1** (`0019f2ac`, 8 bayt, DWARF 8), Z1 0 (üst yarı 1'inde kanıt yok). A4'e göre kazanılan `onsoz` 6 / `donusum` 8, düşen 0. G' kanıtı bir işlevde (`00156000`, çağıranlı) `kuyruk`'a çevirdi; kararı değişmedi.

- cat: daraltılan 2 (`daralt`), DWARF 8 / 1 bayt (A4 ile aynı). Not: G' yürüyüşünde cat `001041c8`'in x1 kanıtı artık tutmuyor (A4'te `sifir`); çağıranlı olduğu için kararı değişmedi.
- sort: `daralt` 6, `daralt_govde` 1 (W ile **4 bayt**, DWARF 4), `daralt_q` 1 (`0010eba0` → `double`, DWARF 8), `okuyan_yok` 1 (**`0010ec80`, `q0`, tek çağıranı dönüşü okumuyor**), P-b2'nin bıraktığı 1, tutarsız 1 (`0010dec0`; x1 kanıtlı ama Z2'nin "çağıran büyümez" koşulu tutmadı).
- **Q — karar tablosu TUTMADI (13:04):** sort'un `FUN_0010ed8c.c`'si iki kipte de `[16]` ile düşüyor; bildirimi yazılan işlev `0010ec80`: deposu `q0`, çağıranı var ama **dönüşü okumuyor** → Q'nun "en az bir okuyan" koşulu dışında. Ön kayıtlı satır: Q A5'e **girmez**. (Q'nun daralttığı `0010eba0`'ın DWARF'ı 8 bayt: doğru, ama tablo koşulu dosyanın derlenmesiydi.) Q'nun etkisi htop'ta A5 adayı zincirindeki koşudan (`s8_A5`'in htop'u) ek olarak okunur.
| zstd | `onsoz` | 434 | 473 | **474** | 0 | 0 |
| zstd | `donusum` | 538 | 636 | **642** | 3: `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c` (`[16]`) | 0 |

- zstd (13:34): `daralt` 56, `daralt_govde` 16 (A4 16: G' değiştirmedi; 7'si W ile 4 bayt, DWARF 7 / 7 4; 9'u 8, DWARF 8), **Z1 2** (`001210cc`, `001b5080`; DWARF 8), **Z2 2** (`001d1e84`, `001f2160`; DWARF 8), G+ 0 (okuyan yok tek aday **`001aaf90`: x8 girdisi var, dışlandı** — DWARF 24 bayt). A4'e göre kazanılan `onsoz` 1 (`FUN_001f24d0.c`), `donusum` 6 (`FUN_001dd9e4.c`, `FUN_001f24d0.c`, `FUN_001f2160.c`, `FUN_001d1e84.c`, `FUN_001d26c0.c`, `FUN_00131ba0.c`), düşen 0.
- **Z1 — karar tablosu TUTMADI (13:35):** `FUN_001ab22c.c` `donusum`'da hâlâ `[16]` ile düşüyor. Hedefi `001aa960` Z1'den geçti (kanıt tutuyor), ama parametre zincirinde P-b2'ye takıldı (`param_n` 4, argüman {0, 1, 3, 4}: 0 / 1 argümanlı çağıran 4'e büyürdü) → `param_sayisi_farkli`. Z1'in daralttığı ikisi DWARF'a göre doğru, ama tablo koşulu dosyanın derlenmesiydi: **Z1 A5'e girmez**. Z1 S8'de yalnız zstd'de ateşliyor (öbür ikililerin raporlarında `daralt_ust_kanit` 0).
- **Z2 — TUTTU:** `FUN_001dd9e4.c` ve `FUN_001f24d0.c` iki kipte derleniyor; Z2'nin daralttıkları (zstd 2, tmux 1) DWARF 8; argüman sayısı sınıfında düşen 0.
- **G+ — TUTTU:** x8 girdili `001aaf90` daraltılmadı; G+'nın daralttıkları (tmux 5) DWARF 4 (W ile 4 bayt); dosyalarında düşen 0.
- **W — TUTTU:** W'nin 4'e indirdikleri (sort 1, tmux 21, zstd 7) DWARF 29 / 29 4 bayt (8+ bayt 0); düşen 0.
- **G' — TUTTU:** G'nin daralttıklarında DWARF 16+ bayt 0; gövde daraltma sayısı dört ikilide A4 ile aynı (sort 1, tmux 26, zstd 16; cat 0).
- Ortak koşul: dört ikilide tip / argüman / eksik bildirim düşen 0; `donusum` / `onsoz` hepsinde A4'ünkine eşit ya da üstünde.
- **A5 = `acik_donus` = P-a2 + P-b2 + G' + G+ + W + Z2** (`68dccfe4`). Yeniden koşu: zstd Z1'siz (`S2c/s8_A5r`, 13:35'te kuyrukta); sort ve htop Q'suz (`S2c/s8_A5nq`; htop'un raporunda Z1 ateşlemesi yok); öbür beş ikili A5 adayı zincirinden (raporlarında q0 ve Z1 kararı yoksa A5 ile eşdeğer; `ozet/birlestir_A5.sh` denetler).
- **Sonuç (Q için ilk karar):** A5 = Q'suz küme (`pa2+pb2+g+g_arti+w+z_ust+z_tutarsiz`). q0 adayı yalnız sort ve htop'ta var; bu ikisi Q'suz değerle ayrı köke yeniden koşuluyor (`S2c/s8_A5nq`, 13:05'te kuyrukta). Öbür altı ikilide Q'nun kodu hiçbir karara girmiyor (q0 adayı yok: raporlarla denetlenecek), A5 adayı zincirinin koşuları A5 sayılır; tek fark raporun `kurallar` alanında `q`.
- Öneri (sonraki paket, ek ölçüm): q0'da da gövde kanıtı — her dönüş yolunda v0'a son yazan komutun ilk işleneni `d0` / `s0` ise (AArch64'te skaler yazım üst 64 biti sıfırlar) okuyan olmasa da `double`. Bu paketin A5'ine girmez (küçük sınamadan sonra tasarlandı).

## S8 A5 koşusu (`acik_donus` = P-a2 + P-b2 + G' + G+ + W + Z2; ürün ağacı `~/karadul_olcum/urun-bd96febe`, künye `isci_koku` = `urun-bd96febe/karadul/__init__.py`, `agac_degisti` False)

- Birleşik kök `S2c/A5` (sembolik bağ; `ozet/birlestir_A5.sh`): cat, tree, Debian tmux ← `s8_A5` (A5 adayı zinciri; Q ve Z1 bu üç ikilide karara girmedi: raporda q0 adayı ve `daralt_ust_kanit` 0, `ozet/birlestir_A5.txt`); sort, htop ← `s8_A5nq` (Q'suz); zstd, sqlite3, mac/tmux ← `s8_A5r` (son değer). A5 adayı zinciri sqlite3'ten önce durduruldu (13:47; Q'lu htop koşusu atlandı).
- Gövde daraltması (G') ikili başına A4 ↔ A5: sort 1 / 1, tree 1 / 1, htop 1 / 1, Debian tmux 26 / 26, zstd 16 / 16, **sqlite3 4 → 3**: toplam **49 → 48** (C5: 0 … 3 değişim — TUTTU). Değişen tek işlev sqlite3 `00121c00` (çağıransız; G' yürüyüşü bir dönüş yolunu `kuyruk` buldu: hedefi çözülmemiş / gövde dışı hesaplanan atlama; A4'te 8'e indirilmişti, DWARF'a göre 4 bayt). Kanıt sınıfı değişen çağıranlı işlevler (cat `001041c8`, tmux `00156000`) zaten çağıran yoluyla daraltılıyordu.
- sqlite3: okuyan yok kanıtlı `00118a20` G+'dan geçti ama P-b2'ye takıldı (`param_n` 8, argüman {2, 3}).
- Süre (yük altında, `uptime` 5 – 13): ürün koşusu cat 66 sn, sort 74, tmux ≈ 200, zstd 209 (A5 son değeri); daraltma geçişi ikili başına 2,3 – 20,1 sn (S-2b A4: 1,6 – 25,2).

## Hüküm 1 (e) — P-a2'nin parametre tipi isabeti (ilk kısım: cat, tree, Debian tmux; `ozet/kesif/h1e_A5_kisim1.json`; S8'in tamamı ölçüm betiğinde)

Daraltılan işlevlerin `param_N` parametreleri, K ↔ A5, DWARF parametresi depolama yerinden eşlenerek (T-1'in `isabet` yolu; `ozet/betikler/h1e_param_tip.py`):

| grup | yargılanan | sınıf doğru K → A5 | geçiş |
|---|---|---|---|
| çağıranlı (P-a2 uygulanır) | 156 | **89 → 35** | işaretçi → tamsayı **54** (kaynakta 54'ü de işaretçi); yanlış → doğru 0 |
| gövde (G; P-a2 yok) | 42 | 15 → 15 | değişim yok |

**Bulgu:** P-a2 derlenebilirliği tip isabeti pahasına alıyor: çağıranlı daraltılanlarda K'da doğru (işaretçi) olan parametrelerin **54 / 89'u** A5'te `ulonglong`. Ön kaydın C12 beklentisi (10 … 30 puan düşüş) **tutmadı**: düşüş 35 puan (%57 → %22). K2'nin okunabilirlik / davranış değerlendirmesine girmeli; bayrağın açılması için ayrı bir karar konusu (aşağıda öneri).

## Bayt eşitliği (hüküm 6; `scripts/arge/hiz/s8_esitlik.py`) — TUTTU

- **`kapali` ↔ `ANA/s8_taban_6e0d919d`, S8'in sekiz ikilisi** (koşu 12:40–13:42, ürün ağacı `urun-934c71f0` = S-2b'nin kodu; `kapali` yolu bu paketin son kodunda aynı: bayrak `kapali` iken daraltma geçişine ve S-1 kapısına girilmez, `stack_chk_bayragi("kapali")` değişmedi): **8 / 8 ikilide fark yok** — JSON 0 / 25, `.c` 0 / dosya, ad haritası 0 / 3, `ghidra_status` 0 (BSim dahil; bilinen gürültü bu koşuda çıkmadı). `ozet/esit_K_6e0d919d.{json,md}`.
- **`acik` ↔ ana oturumun A kolu (`ANA/dogrulama/s1_s8/s8_A`), cat / tree / sort** (ürün ağacı `urun-bd96febe`): `.c` ve ad haritası 0 fark; JSON farkı yalnız bilinen gürültü — `stack_chk_imzasi.json:sure_sn` (üçünde) ve BSim sırası (tree, sort: 31 birim). `ozet/esit_A_s1A.{json,md}`.

## (AD) Ad hattı onarımının tasarımı (kod bu paketin değil: `karadul/reconstruction/c_namer.py`)

**Düzenek:** daraltma geçişi daraltılan işlevin parametre tiplerini veritabanına işliyor (Ghidra'da dönüş tek başına kilitlenemiyor: `voidinputlock`). c_namer `type_based` ve `dataflow` parametre dallarında işlenmiş tipten ad üretiyor (`value_3`, `raw_value_3`, `base_ptr`); bu adlar otomatik ad olmadığından R1 `call_graph_propagation` (K'da doğru adı veren kanal) o parametreyi atlıyor. GK-AD1'in kapısı (bu iki dalda ad yerine kanıt satırı) yalnız `static/ghidra_imza_isleme.json` varken ve bütün işlevlere açılıyor; daraltma geçişinin raporu bilerek `ghidra_output/stack_chk_donus.json`'a yazılıyor.

**İmza işlemede onarılamaz:** yansız `undefined<n>` de `type_based` adı alıyor (`raw_value`; K'da `uint64_t` = `undefined8` olan parametre A4'te `raw_value_2` oldu), tipi hiç işlememek dönüşü daraltmayı engelliyor.

**Önerilen onarım (c_namer, `analyze` içinde GK-AD1 kapısının hemen ardından):**

```python
# S-2c AD: dönüş daraltma geçişinin işlediği işlevlerin parametre üst verisi de imza işlemesinden gelir.
dar = _static_yolu(functions_json, "ghidra_output", "stack_chk_donus.json")
if dar is not None and not self._imza_isleme_acik:
    adresler = {x["adres"] for x in json.loads(dar.read_text(encoding="utf-8")).get("islevler", [])
                if str(x.get("neden") or "").startswith("daralt")}
    for info in self._functions.values():
        if info.address in adresler:
            info.imza_isleme = True          # yalnız bu işlevlerde kanıt satırı (işçi kapısı)
    self._imza_isleme_acik = bool(adresler)  # ana süreç kapısı (``_imza_param_kanit_ana_surec`` işlev başına bakar)
```

Beklenen etki (TAHMİN): daraltılan parametrelerdeki 12 gevşek doğru → yanlış kalkar (R1 yayılımı K'daki adı geri verir; GK-AD1'de aynı düzenek 173 → 783 bağ geri getirdi); kalan 3 + 2 (P-b2'nin bıraktığı `001243e4`'ün `body_param`'ı, iki aday olmayan işlev, yerel `local_var`) ayrı incelenir. Sınama: işlev başına kapı (daraltılan işlevde kanıt satırı, öbüründe ad), rapor yokken / `imza_isleme` açıkken davranış aynı. Ölçüm: S8'de K ↔ A5 + bu yama `ad_bagi_olc dogruluk`.

## Hüküm 8 — `stack_chk_olc.py` çıktı denetimi

- Bildirilen "ileti + çıkış 0" bu dalda **yeniden üretilemedi**: `kiyas` ve `donmez` alt komutlarında çıktı girdinin içindeyken çıkış **1** (`CiktiHatasi(SystemExit)`'in ileti argümanı Python'da 1 verir). Yine de kod açıkça 2'ye sabitlendi, ileti stderr'e (`8780f60b`; `main()` ile çağıran ya da `SystemExit`'i yakalayan sarmalayıcı da sayı görür). Sınama `tests/test_s2c_cikti_denetimi.py` (3).
- **Öbür ölçüm betiklerinde aynı kalıp (yalnız sayım, düzeltme yok):** çıktı / girdi denetimi olan 8 betik var; hepsi sıfır dışı çıkıyor: `SystemExit(<ileti>)` (çıkış 1) — `isaret_olc.py`, `onsoz_olc.py`, `urun_onsoz_olc.py`, `veri_baglama_olc.py`, `donus_genisligi_olc.py` (stack_chk_olc'unkini çağırıyor: artık 2); `return 2` — `derlenebilirlik.py`, `scripts/measurement/gk_derlenebilirlik.py`. Çıkış 0 veren kalıp bulunmadı.

## Testler ve mutasyon

- Yeni `tests/test_s2c_kalan_siniflar.py` **27** sınama (saf yardımcılar; G' üç yol, eski / yeni yürüyüş karşılaştırmalı; x0 yürüyüşü; `depo_q0_mi`; `x8_girdisi_var_mi`; Q / G+ / Z1 / Z2 / W'nin geçişe bağlanması; `g_s2b`; A5 bileşimi). Yeni `tests/test_s2c_cikti_denetimi.py` **3** (hüküm 8). Güncellenen: `test_s2_donus_daraltma.py` (kapı değerleri, ölçüm değerleri), `test_s2b_donus_yan_etki.py` (kaldırılan ölçüm değerleri `acik_donus_olcum:` ile; `acik_donus_s2b`; dış akış sınaması iki yürüyüşle). İlgili dokuz dosya HEAD'de **296 geçti**.
- Mutasyon: yeni `mutation_specs_s2c.json` **25 / 25** öldü (A5 değişikliğinden sonra yeniden: 25 / 25); yeniden koşulan s2b 26 / 26, s2 20 / 20, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26 → **129 / 129**. Bayatlayan `find`: S-1 1, S-2 1 (kapı satırı `stack_chk_kapi_acik`'e geçti), S-2b 4 (A3 `acik_donus_s2b`'ye taşındı; G'nin satırları); niyet aynı. Bitince `git status` temiz.
- Tam takım: **13 836 geçti / 73 atlandı / 0 kaldı** (`3d3ca031`, 818,8 sn, yük altında).

## Yama

`docs/arge/2026-11-23_dalga1/yamalar/S2c__config.py.patch` (uygulanmadı; `git apply --check` geçiyor): yalnız `stack_chk_imzasi` açıklaması (A5 kuralları, yeniden üretim değerleri, `acik_donus_olcum:`). **S2b'nin yamasının yerine geçer** (S2b'ninki uygulanmasın). Alan zaten var; kod `getattr(…, "kapali")` ile okuyor.

## Riskler

- A5 tek ürün ağacından ama dört kökten birleştirildi (`ozet/birlestir_A5.sh`): cat, tree, Debian tmux A5 adayı değeriyle (Q ve Z1 bu üç ikilide karara girmedi; raporlarındaki `kurallar` alanında `q`, `z_ust` var), sort / htop Q'suz ama `z_ust`'lü (Z1 kararı yok), zstd / sqlite3 / mac tmux son değerle. Ürün çıktısının karar ve decompile kısmı A5 ile aynı olmalı; raporun `kurallar` alanı farklı.
- Kural başına ayrı küçük sınama koşusu yapılmadı (ön kayıtta yazılı sapma): her kuralın etkisi raporun işlev başına nedeninden ve düşen dosyanın hatasından ayrıldı.
- **İkili başına koşu künyeleri kayıp:** kapanışta künye kopyalama betiği zsh'in eşleşmeyen glob hatasıyla ilk kökte durdu, ara ürün silindiği için `kosu_kunyesi.json`'lar gitti. Elde kalan: kuyruk kaydı (`ozet/kunye/kuyruk_S2c.log`, 64 satır), A5 adayı zincirinin ilerleme / yük kayıtları, ölçüm JSON'larının künyeleri (`git_head`), daraltma raporları (`ozet/rapor_tam/A5/`). Koşu sırasında denetlenen künye (Debian tmux): `agac.commit` `bd96febe`, `isci_koku` `urun-bd96febe/karadul/__init__.py`, `agac_degisti` False.
- `kapali` bayt eşitliği S-2b'nin koduyla (`urun-934c71f0`) koşuldu; bu paketin kodunda `kapali` yolu aynı (sınamalarla da denetli), ama `kapali` son kodla ayrıca koşulmadı.
- G+ / Z2 / W'nin kanıtı yalnız S8'in Debian ikililerinde DWARF'a karşı ölçüldü; Mach-O (mac/tmux) DWARF'sız, orada bu kurallar hiç ateşlemedi.
- Z2 bir "dar boy" yarattı (htop `00128e40`: 4 ↔ 8): önerilen x0-64 bit karşı kuralı yazılmadı.

## K2 listeleri (`ozet/`; ana oturumun K2'si için)

`k2_void_deger_K_A_A5.json` (338), `k2_16_daraltilan_rapor_A5.json` (181; `neden` ile: `daralt` 124, `daralt_govde` 48, `daralt_okuyansiz` 5, `daralt_tutarsiz_kanit` 4), `k2_16_daraltilan_K_A_A5.json` (138), `k2_16_kalan_K_A_A5.json` (11). Öncelik önerisi: W'nin 4 bayta indirdiği 33 işlev ve P-a2'nin `ulonglong` yaptığı çağıranlı parametreler.

## Commit'ler (bu dal, S-2b'nin cherry-pick'inden sonra, `6ded45e0..`)

- `934c71f0` Belge: ilerleme dosyası (başlangıç)
- `51f3edd2` Belge: **ön kayıt** (ölçümden ve kural kodundan önce)
- `bd96febe` Özellik: S-2c kuralları (G', Q, G+, W, Z1, Z2; `acik_donus_olcum:`) + sınamalar
- `1343380b` Belge: S-2b kodunun incelemesi
- `a290b543` Ölçüm: `mutation_specs_s2c.json` (25) + S-2b'nin bayatlayan 4 `find`'ı
- `8780f60b` Ölçüm: `stack_chk_olc` çıkış 2 + sınaması
- `3d3ca031` Ölçüm: `donus_genisligi_olc` (S-2c nedenleri, neden × boy × DWARF)
- `f0aebe5f` Belge: config yaması
- `68dccfe4` Özellik: karar tablosu — `acik_donus` = A5 (Q, Z1 çıktı)
- `1177341e`, `de013e7e`, `15215578`, `b3787448`, `b2563b28`, `52cc910c`, `91ea7cf6`, `58aff07a`, `e4dbd92b`, `f8f8705c`, `2f5928b8`, `40986f87` Belge: ilerleme
- (bu dosyanın son hâli ayrı commit)

## Ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/S2c/`: 14:22'de `ozet/` dışı silindi (tek deneme, çıkış 0): `yeniden` 1 735 368 KB, `esit_K` 1 272 524 KB, `s8_A5` 726 768 KB, `s8_A5r` 422 472 KB, `s8_A5r2` 347 620 KB, `s8_A5nq` 152 664 KB, `olcum` 133 768 KB, `esit_A` 103 496 KB (`du`; APFS klonları abartır), `A5` (yalnız bağlar). `diskutil` "Volume Used" 699,7 → 696,2 GB. **Kalan: `ozet/` ≈ 17 MB.**
- Ürün ağaçları (git worktree, silinmedi; ORTAK §6): `~/karadul_olcum/urun-934c71f0` (S-2b'nin kodu; `kapali` eşitliği) ve `~/karadul_olcum/urun-bd96febe` (A5 koşuları), her biri ≈ 73 MB + altı veri bağı.
- Worktree'deki izlenmeyen veri bağları (silinmedi): `vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules`.
- Oturum scratchpad'i (`/private/tmp/claude-501/s/408409462794/scratchpad/`): betik ve yama taslakları ≈ 1 MB.
- Arka planda süreç: yok.

## PAKET BİTTİ
