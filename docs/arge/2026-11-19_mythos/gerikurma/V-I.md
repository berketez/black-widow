# V-İ — önsözde işaret kaybı (`dokum_boylu` veri bildirimi `undefinedN` → işaretsiz) (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/VI.md`; ortak brif `docs/arge/2026-11-23_dalga1/ORTAK.md`.

## Sonuç (ayrıntı aşağıdaki sıralarda)

- **S8 derlenen dosya, ürünün kendi çıktısı (bayrak kapalı → `kanit`):** `onsoz` **1 945 → 1 945**, `donusum` **2 869 → 2 869**, düşen 0, kazanılan 0. Ölçüm kolu (`--hedef urun`): K4P 1 945 → 1 945, K5P 2 869 → 2 869. Bayrak kapalıyken önsöz ve dönüşümlü birimler main ile 8 / 8 bayt eşit.
- **K2 (GK-VT3 örneklemi, 131):** `fark_var` **27 → 10**; 23 sıkı izli çiftin 16'sı `fark_var`'dan çıktı (`fark_yok` 2, `fark_var_arayuz` 11, `hükümsüz` 3), 7'si başka biçimde `fark_var` (karşılaştırılan veri artık `int32_t`). **N1: 0 / 9.**
- **Bilgi dökümde nerede (hüküm 1 (ii)):** P-code dökümünde YOK (karşılaştırma işlemleri `pcode_selective_ops`'ta yok; genel verinin işlevdeki tipi dökülmüyor); C metninde çıplak karşılaştırma iki işareti de taşıyor; ürün çıktısında bilginin kaldığı tek yer her birimin sonundaki özgün komut dökümü. Kural onu okuyor (ARM64 yazmaç izi).
- **Kural (a)** (veri başına makine kanıtı; karşı yönde tek kanıt durdurur), bayrak `analysis.geri_kurma_isaret = "kapali" | "kanit"` (öntanım kapalı; yama). S8'de işareti çevrilen bildirim 28; DWARF'ta yargılanabilen 21 / 21 kaynakta işaretli.

## Künye

- Dal `worktree-agent-af6283428e9378089`; `git merge --ff-only main` → `4a0f72dc` (08:15). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/VI/`. Başlangıç 08:15; sert son 11:15.
- Yük 08:20: 7,41 / 6,32 / 6,15 (14 çekirdek). Bütün süreler "yük altında".
- Aynı anda çalışan paketler: S-2, T-2, PK-9 (dosyalarına dokunulmaz).

## Sıra 1 — okuma (08:15 – 08:30)

ORTAK, gönderim metni, GK-E5 ("Sonuç", §4.3, "Anahtarlar"), `bildirim.py`, `geri_kurma.py`, `birim.py`'nin önsöz yolu, `stack_chk_olc.py urun`, `donusum_olc.py k2`, GK-E5'in `vt3_isaret.py` / `vt3_aday.py` okundu.

## Sıra 2 — hüküm 1 (keşif; kod değişmeden) (08:20 – 08:27)

Ayrıntı ve sayılar ön kayıt §0'da (`V-I_on_kayit.md`). Kısaca: GK-E5'in izi yeniden üretildi (sıkı iz 23 / 27); işaret P-code dökümünde YOK (`pcode_selective_ops` karşılaştırmaları dökmüyor; `vars` yalnız yerel); C metninde çıplak karşılaştırma iki işareti de taşıyor; ürün çıktısında bilgi yalnız birimlerin sonundaki komut dökümünde. S8'de C'de duyarlı kullanımı olan tekil `dokum_boylu` 113 ad: yazmaç izi hepsi işaretli 28, hepsi işaretsiz 36, karışık 2, kanıtsız 47.

## Sıra 3 — ön kayıt (commit `237a8490`, 08:28)

Kural (a) seçildi (keşif ölçütüyle (b) elendi: "çıplak = işaretli" küresel öntanımı 36 adı yanlış çevirirdi). Beklentiler E1–E9.

## Sıra 4 — kural + testler + yama (08:28 – 08:31)

- `bildirim.py`: `isaret_kanitlari` / `blok_kanitlari` (ARM64 doğrusal yazmaç izi: `adrp` / `add`, GOT yuvası, yükleme → `cmp` + koşullu komut, `tbz`/`tbnz` #31/#63, genişleten yükleme, `asr`/`lsr`/`sdiv`/`udiv`/`sxt*`/`uxt*`/`scvtf`/`ucvtf`), `isaret_karari` (karar tablosu), `isaret_uygula` (yalnız kural 3 → `3i`, `intN_t`). Bayrak girdisi veri dökümüne eklenen `ISARET_ANAHTARI`'ndan okunur (birim.py değişmeden).
- `geri_kurma.py`: `isaret_bayragi` (alan yoksa `kapali`), `isaret_girdisi_ekle` (bayrak `kanit`'ta özgün ikilinin GOT yuvaları `veri_birimi.ikili_oku` ile; ikili yoksa yalnız doğrudan adresleme), `agaci_yaz(..., isaret)` ve `run`'da bayrağın okunması.
- Testler `tests/test_vi_isaret.py` 47 (IR sınaması: kapalı `icmp u…`, kanıt `icmp s…`). İlgili takım (VT2, C, M1, V2, VT3 + V-İ) 194 geçti.
- Yama `docs/arge/2026-11-23_dalga1/yamalar/VI__config.py.patch` (`git apply --check` geçti; uygulanmadı).
- Commit'ler: `29a53b5b` (kural + bağlama + test), `75c4a8ae` (yama), `8e86b87f` (ölçüm betiği `isaret_olc.py`).

## Sıra 5 — küçük sınama (08:31 – 08:35)

- Ürün yeniden oynatması cat + tree (`onsoz`): bayrak kapalı 78 / 229, kanıt 78 / 229; işareti çevrilen ad cat 3, tree 4.
- K2, zstd `FUN_0012d928` tek çift (`KARADUL_K2_E5=a,b`): önce `fark_var` (kanal a, `çağrı:fputc ↔ dönüş:`, girdi 2; imza `a91bf054fb0a2ea1`) → sonra **`fark_var_arayuz`** (kanal b: `FUN_0012a508` çağrısında x2 farkı — `FUN_0012a508`'in tek parametresi var, x2 argüman değil; önce kolunda da aynı kanal b kaydı vardı, kanal a onu örtüyordu). İşaret ayrışması kalktı; `fark_yok` olmadı.

## Sıra 6–7 — K2 ve S8 (08:33 – )

- S8 `onsoz` (ürünün kendi yolu, `geri_kurma.agaci_yaz` yeniden oynatması; taban `ANA/s8_taban_46847c4f`): main kodu (`~/karadul_olcum/urun-21583a47`, `stack_chk_olc.py urun`) **1 945 / 7 127**; V-İ kodu bayrak kapalı ↔ main: önsöz 0 fark, birim kopyası 0 fark, `compile_commands.json` kök yolu dışında eşit (8 / 8), kayıt (`geri_kurma.json`) yalnız `modul_surumleri.bildirim.py` özetinde farklı (8 / 8); bayrak `kanit`: **1 945 / 7 127, düşen 0, kazanılan 0**; işareti çevrilen ad **28** (E1 = 28 tuttu); önsözü değişen birim 403 (zstd 370).
- K2 önce kolu (GK-E5'in saklı nesneleri): imza `55659189d0b35b63` (GK-E5'le aynı).

### S8 derlenebilirlik ve bayt eşitlik (hüküm 3, 5; 08:33 – 08:51, yük 7–22, "yük altında")

Ürünün kendi yolu: `geri_kurma.agaci_yaz` S8 tabanının (`ANA/s8_taban_46847c4f`) APFS klonunda Ghidra'sız yeniden oynatıldı, ürünün yazdığı `compile_commands.json` komutlarıyla (`-c` → `-fsyntax-only`) derlendi (`stack_chk_olc.py urun`'un düzeni). Main kolu: sabit ürün ağacı `~/karadul_olcum/urun-21583a47`'nin kendi `stack_chk_olc.py urun`'u. Komutlar `VI/ozet/kos_urun.sh`; özet `VI/ozet/urun_ozet.json`.

| kip | main (21583a47) | V-İ bayrak kapalı ↔ main | V-İ bayrak `kanit` | düşen / kazanılan |
|---|---|---|---|---|
| `onsoz` | **1 945** / 7 127 | önsöz 0 fark, `src/` + ad haritaları 0 fark | **1 945** | 0 / 0 |
| `donusum` | **2 869** / 7 127 | önsöz 0, dönüşümlü birim kopyası 0, `src/` 0 fark | **2 869** | 0 / 0 |

- Bayrak kapalı ↔ main, 8 / 8 ikili, iki kipte: `geri_kurma/onsoz/**` ve `geri_kurma/birim/**` bayt eşit; `compile_commands.json` yalnız koşu kökünün mutlak yolunda farklı (kök yolu normalize edilince 8 / 8 eşit); kayıt `geri_kurma.json` yalnız `modul_surumleri["bildirim.py"]` özetinde farklı (o alan dışında 8 / 8 eşit). E6 tuttu (modül özeti tanım gereği değişir).
- Bayrak `kanit`: önsözü değişen birim 403 (zstd 370, tree 9, mac/tmux 8, sort 6, cat 4, tmux 3, sqlite3 2, htop 1); işareti çevrilen ad **28** (E1 = 28); dönüşümlü birim kopyası 0 fark (dönüşüm `int32_t` ↔ `uint32_t`'den etkilenmiyor); `src/`, `include/`, ad haritaları 0 fark → **ad hattı kapısı: fark 0, `ad_bagi_olc.py` koşulmadı** (E7).
- İşaretli / işaretsiz karşılaştırma uyarıları: ürünün derleme komutunda `-Werror` yok, `-Wsign-compare` (C'de `-Wextra`'da) açık değil; derlenen dosya kümesi birebir aynı (düşen 0) olduğundan hata sayılan uyarı yok. Uyarı sayısı ayrıca ÖLÇÜLMEDİ.

### Ölçüm kolu (ORTAK §5; 08:52 – 09:01)

`urun_onsoz_olc.py olc --hedef urun` (betik değiştirilmeden; `isaret_olc.py kol` onu yükler, kanıt kolunda `veri_dokumu`'nu ürünün yoluyla sarmalar), S8 tabanı `46847c4f`. Komutlar `VI/ozet/kos_kol.sh`; özet `VI/ozet/kol_ozet.json`.

| kol | bayrak kapalı | bayrak `kanit` | düşen / kazanılan |
|---|---|---|---|
| K4P | **1 945** | **1 945** | 0 / 0 |
| K5P | **2 869** | **2 869** | 0 / 0 |

Ürünün kendi çıktısıyla (1 945 / 2 869) birebir.

### Mutasyon (09:03)

`scripts/measurement/mutation_specs_vi.json`: ilk koşu 13 / 13; adımın `run` sınaması eklendikten sonra (09:22) **14 / 14 öldü** (0 yaşayan, 0 hata); bitince `git diff` temiz. Eski tanım dosyalarında `bildirim.py` ve `geri_kurma.py`'ye bakan bütün mutantların `find` metni hâlâ tekil (düzeltme gerekmedi).

### Tam takım (09:04 – 09:20; yük 10–14, "yük altında")

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (worktree, yama UYGULANMADAN, veri bağları kurulu): **13 643 geçti / 73 atlandı / 0 kaldı** (922,7 sn; günlük `VI/ozet/gunluk/tam_takim.log`). Taban 13 595 / 74 / 0: +47 yeni sınama (`tests/test_vi_isaret.py`'nin o anki hâli) ve atlanan 74 → 73 (bir sınama bu ortamda atlanmadı; hangisi olduğu AYRILMADI, bu paketin dosyalarına bağlı değil). Takım başladıktan sonra eklenen 4 adım sınaması ayrıca koşuldu: `tests/test_vi_isaret.py` 51 / 51. Var olan testlere dokunulmadı.

### K2 kabulü (hüküm 4; 08:35 – 08:46, yük 15–22)

Örneklem GK-E5'in GK-VT3 örneklemi (131 kimlik; taban `ANA/s8_taban_9f346e41`), `KARADUL_K2_E5=a,b`. Önce = GK-E5'in saklı aday nesneleri; sonra = `isaret_olc.py k2hazirla`: aynı kaynaklardan (ürünün dosyası ya da saklı K5 gölgesi) bayrak `kanit` K4 önsözüyle `k2` profilinde yeniden derlenen nesneler (130 / 131 derlendi, GK-E5'teki gibi). **Bayrak kapalı K4 önsözü 131 / 131 birimde GK-E5'in saklı önsözüyle bayt eşit** (önce kolunun bugünkü kodla aynı olduğunun denetimi); bayrak `kanit`'ta önsözü değişen çift 107. Komutlar `VI/ozet/kos_k2.sh`; kıyas `VI/ozet/k2_kiyas.py` → `k2_kiyas.json`.

| | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` | imza |
|---|---|---|---|---|---|
| önce (bayrak kapalı) | 27 | 25 | 9 | 70 | `55659189d0b35b63` |
| sonra (bayrak `kanit`) | **10** | 40 | **11** | 70 | `d37c99432c73de70` |

- **N1 (bayrak kapalıyken `fark_yok` → açıkken `fark_var` ya da `fark_var_arayuz`): 0 / 9.** Önsözü değişmeyen 24 çiftte hüküm değişen 0 (denetim kolu).
- Geçişler: `fark_var` → `fark_var` 10, → `fark_var_arayuz` 12, → `fark_yok` 2, → `hükümsüz` 3; `hükümsüz` → `fark_var_arayuz` 3 (öykünme işaret ayrışmasını geçip arayüz düzeyinde sonuçlandı); öbürleri aynı.
- **23 sıkı izli çift:** `fark_yok` **2** (zstd `FUN_0011be08`, `FUN_0012d740`), `fark_var_arayuz` 11, `hükümsüz` 3, `fark_var` 7. Yani 16 / 23 çift `fark_var`'dan çıktı; 2'si `fark_yok`.
- Bayrak açıkken hâlâ `fark_var` olan 7 izli çiftin hepsinde karşılaştırılan veri artık `int32_t` bildiriliyor (`k2_kalan_iz.json`); kalan ayrışmanın biçimi başka: `dönüş ↔ tuzak:eşlenmemiş` 2, `dönüş ↔ dönmez` 2, `dönmez ↔ tuzak:eşlenmemiş` 1, `çağrı:putc ↔ kuyruk:putc` 1 (GK-E5'in ayrı sınıfı: çağrı ↔ kuyruk çağrısı), `çağrı:open ↔ çağrı:strcmp` 1. Bu 7 çift tek tek İNCELENMEDİ (TAHMİN: işaretle ilgisiz, öykünme işaret dalını geçince başka bir modelleme sınırına varıyor).
- Yeni `fark_var_arayuz` 15 çiftin kanal b kayıtları (ör. `FUN_0012d928`: `FUN_0012a508` çağrısında x2; `x1,x1_32`) incelenmedi; küçük sınamada okunan tek çiftte farklı yazmaç çağrılanın argümanı değil.

## Ön kaydın hükmü (`237a8490`)

| # | beklenti | ölçülen | hüküm |
|---|---|---|---|
| E1 | işareti değişen bildirim 28 (24–32) | **28** | tuttu |
| E2 | 23 izli çiftin 15'i (8–23) `fark_yok` | **2** `fark_yok` (16 / 23 `fark_var`'dan çıktı: arayüz 11, hükümsüz 3, `fark_yok` 2) | **tutmadı** |
| E3 | N1 = 0 | **0 / 9** | tuttu |
| E4 | 27 `fark_var`'ın ≤ 8'i kalır | **10** kalır (7 izli + 3 kanal c) | **tutmadı** |
| E5 | S8 `onsoz` 1 945 → 1 945, `donusum` 2 869 → 2 869, düşen 0 | 1 945 → 1 945, 2 869 → 2 869, düşen 0 | tuttu |
| E6 | bayrak kapalı 8 / 8 bayt eşit | önsöz + birim kopyası 8 / 8 bayt eşit; `compile_commands.json` yalnız koşu kökü yolunda, kayıt yalnız `modul_surumleri["bildirim.py"]`'de farklı | tuttu (kayıttaki modül özeti tanım gereği değişir) |
| E7 | ad hattı fark 0 | `src/`, `include/`, ad haritaları 0 fark | tuttu |
| E8 | çevrilenlerde DWARF ≥ %90 işaretli | **21 / 21** yargılanabilen (pay 21 / 24) | tuttu |
| E9 | ≥ 8 mutant, hepsi ölür | **14 / 14** (listedeki 10 + 4) | tuttu |

E2 / E4'ün tutmaması: işaret ayrışması kalkınca öykünme daha ileri gidiyor ve çoğu çift `fark_var_arayuz`'da (kanal b / d: argüman olmayan yazmaçta değer farkı) ya da başka bir modelleme sınırında duruyor; `fark_yok`'a varan yalnız 2. Ön kayıttaki 15 TAHMİN'i arayüz kanalının bu çiftlerde zaten var olduğunu hesaba katmamıştı: `fark_var_arayuz`'a geçen 11 izli çiftin **9'unda önce kolunda da kanal b / d kaydı vardı** (kanal a'nın arkasında; 4'ünde sonraki kayıtlar öncekilerin alt kümesi), 2'sinde yeni (`FUN_001ab22c`, `FUN_001ab52c`; öykünme işaret dalını geçip yeni bir çağrıya vardı). Araç `VI/ozet/k2_arayuz_once.py`.

## Hüküm 7 — DWARF isabeti (Debian 7; 08:38)

Araç `VI/ozet/dwarf_isaret.py` (koşu kökünde; `imza_isleme_olc`'un DIE ayrıştırıcısı + dwz ek dosyası; genel veri `DW_TAG_variable` + `DW_OP_addr`, Ghidra adresi = DWARF + 0x100000; typedef / niteleyici zinciri taban tipe; `DW_ATE_signed*` işaretli, `DW_ATE_unsigned*` / `boolean` işaretsiz). Çıktı `VI/ozet/dwarf_isaret.json` (kaynak adları yalnız sha1 öneki).

| `dokum_boylu` tekil, Debian 7 ikili | DWARF işaretli | DWARF işaretsiz | yargılanamaz (yapı / dizi / işaretçi / enum / float) | DWARF'ta yok |
|---|---|---|---|---|
| **işareti çevrilen (bayrak `kanit`; 24 ad)** | **21** | **0** | 2 (yapının ilk alanı) | 1 |
| çevrilmeyen, yazmaç izi hepsi işaretsiz | 0 | 71 | 8 | 11 |
| çevrilmeyen, karışık | 2 | 0 | 0 | 0 |
| çevrilmeyen, kanıtsız | 58 | 52 | 184 | 136 |

- **Yargılanabilen çevrilen bildirimlerin 21 / 21'i (%100) kaynakta işaretli** (E8: ≥ %90 tuttu). Yargılanabilen pay 21 / 24.
- Yazmaç izinin işaretsiz dediği 71 / 71 yargılanabilen veri kaynakta da işaretsiz: kanıtın iki yönü de kaynakla çelişmiyor.
- Karışık 2 ad kaynakta işaretli (kural tutucu: çevirmedi). Kanıtsız adlarda kaynak işareti yarı yarıya (58 / 52): küresel öntanımın (b) neden seçilmediğinin bağımsız teyidi.

## Kalan

- **Gerçek ürün koşusu (Ghidra dahil, bayrak `kanit`) yapılmadı.** S8 sayıları ürünün adım kodunun (`geri_kurma.agaci_yaz`) Ghidra'sız yeniden oynatmasıyla; adımın `run`'ının bayrağı okuyup geçirmesi birim sınamasıyla (`test_adim_bayragi_agaci_yaza_gecirir`) ve mutantla sabit. Bayrağı gerçek koşuda açmak `config.py` yamasının uygulanmasını ister.
- K2'de bayrak açıkken hâlâ `fark_var` olan 7 izli çift ve yeni 15 `fark_var_arayuz` çifti tek tek incelenmedi (biçimleri yazıldı).
- x86-64 için koşul kodu / genişletme komutları yazılmadı (S8'de x86-64 yok; ÖLÇÜLMEDİ).
- İşaretli / işaretsiz karşılaştırma uyarı sayısı (`-Wsign-compare`) ölçülmedi (hata sayılmıyor; derlenen küme aynı).
- DWARF'ta "yapının ilk alanı" olan 2 çevrilen bildirim yargılanmadı (üye tipine inilmedi).

## Commit'ler (bu dal, taban `4a0f72dc`)

`664928db` ilerleme dosyası · `237a8490` ön kayıt · `29a53b5b` kural + bağlama + test · `75c4a8ae` config yaması · `8e86b87f` ölçüm betiği · `24d41414` ilerleme (keşif, küçük sınama, S8 onsoz; mutant tanımları) · `5a13904f` ilerleme (DWARF, yerel) · `a651657f` ilerleme (S8, K2) · `8d387535` ön kaydın hükmü · `860895f7` ölçüm kolu alt komutu · `d4b7758c` sonuç, ölçüm kolu, mutasyon, öneri · `c7a3fab3` adım sınaması + 14. mutant · (son commit: tam takım ve kapanış).

## Temizlik ve ayak izi

- Koşu kökünde silinen ara ürünler (09:04; tek denemede, 0 hata): `urun/` (S8 yeniden oynatma klonları, `du` 3,2 GB — APFS klonu, gerçek pay daha küçük), `kol/` (ölçüm kolu, 263 MB; özet JSON'ları `ozet/`'e kopyalandı), `kucuk/` (46 MB), `k2aday/` (aday nesneleri + önsözler, 1,1 MB; `isaret_olc.py k2hazirla` ile 30 sn'de belirlenimci yeniden üretilir), `gecici/` (yama kopyaları, 0,2 MB). Kalan `ozet/` 2,2 MB.
- `diskutil` "Volume Used": başta 684,7 GB (08:33), silmeden önce 690,0 GB, sonra 689,4 GB (öbür paketler de yazıyor; fark bu pakete atfedilemez).
- Worktree'de veri bağları (izlenmeyen, silinmedi): `vendor`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules` → ana ağaç.
- Ürün ağacı açılmadı (main kolu sabit `~/karadul_olcum/urun-21583a47`'den koştu, yazılmadı).

## Öntanım önerisi ve riskler

- **Öneri: `analysis.geri_kurma_isaret = "kanit"` öntanım olabilir** (yalnız `geri_kurma != kapali` iken etkili). Gerekçe: K2'de N1 0 / 9 ve izli 23 çiftin 16'sı `fark_var`'dan çıktı; S8'de derlenen dosya iki kipte de aynı (düşen 0); çevrilen bildirimlerin yargılanabilen 21 / 21'i kaynakta işaretli; kanıt tek yönde de tutarlı (işaretsiz dediği 71 / 71 kaynakta işaretsiz). Karar ana oturumun (A-4 sırası).
- **Risk 1 — yalnız ARM64:** yazmaç izi ARM64 komut biçimini okuyor (S8'in sekiz ikilisi ARM64). x86-64 dökümünde kanıt çıkmaz → kural ateşlemez → önsöz bugünkü (zarar yok, kazanç da yok). x86-64 için koşul kodları (`jg`/`ja`, `setl`/`setb`, `movsx`/`movzx`) eklenmedi; ÖLÇÜLMEDİ.
- **Risk 2 — doğrusal iz:** denetim akışı izlenmiyor; koşulsuz dal ve çağrı değer yazmaçlarını siliyor, adres yazmaçları (callee-saved işaretçiler) korunuyor. Karşı yönde TEK kanıt kuralı durdurduğu için yanlış iz en kötü "bugünkü yazım" sonucunu verir (karışık 2 ad); yanlış yöne çeviren iz DWARF'ta görülmedi (0 / 21).
- **Risk 3 — GOT yuvaları:** ELF PIE'de genel verinin çoğu GOT üzerinden okunuyor (`zstd` `DAT_00250010`); yuva haritası özgün ikiliden `veri_birimi.ikili_oku` ile okunuyor. Özgün ikili çalışma alanında yoksa yalnız doğrudan adresleme izlenir (kural daha az ateşler).
- **Risk 4 — yalnız kural 3:** yalnız adresi alınan (`[]`, kural 5), erişim genişliğinden gelen (`dokum_erisim`, kural 4) ve döküm tipli bildirimler değişmez; kanıtsız 47 duyarlı ad bugünkü yazımda kalır (kaynakta yarı yarıya işaretli).
- **Karışık kullanım** (hüküm 2): S8'de yazmaç izi karışık tekil `dokum_boylu` ad **2** (ikisi de kaynakta işaretli); C'de karışık kullanım için dönüşüm yazılmadı (paket dışı).

## Hüküm 1 (iv) — yerel değişken ve parametre (yalnız sayım; T-3 için; 08:37)

Araç `VI/ozet/yerel_say.py` (P-code `vars`'ında tipi `undefinedN` olan yerel / parametre → ürünün C bildirimi → C'de sabitle karşılaştırma ve aynı sabitle `cmp` + koşullu komutun işareti; mekanik iz, yazmaç izi değil). Çıktı `VI/ozet/yerel_say.json`.

- S8'de P-code'da `undefinedN` tipli yerel / parametre **13 339**; ürün C'de bunları `uintN_t` ailesi 8 526, `intN_t` ailesi 1 576 yazıyor; 3 236'sı C metninde bulunamadı (yeniden adlandırılmış ya da elenmiş).
- Bunların karşılaştırması yalnız **31** (sabitle olan 8); "C'de işaretsiz + çıplak + özgünde işaretli dal" **1**; işaretli karşılaştırma 9 kez `(int)` dönüşümüyle yazılmış (Ghidra `undefinedN` yereli işaretsiz sayıyor ve işaretli kullanımda dönüşüm yazıyor). **Yerel / parametrede bu kayıp küçük (≤ 1 iz).**
- Karşılaştırma tabanı (Ghidra'nın kendi `int`/`uint`/… tipli yerelleri): C'de işaretli + çıplak + özgünde işaretsiz dal 16, C'de işaretsiz + çıplak + işaretli dal 1 (mekanik iz; ürünün tip yeniden yazımı mı gürültü mü AYRILMADI — T-3'e not).

Kapanış 09:23; arka planda süreç bırakılmadı.

## PAKET BİTTİ
