# T-2b — T-2 kuralının `t2/2` genişlemesi (`tip_kapisi = "tutarli2"`) — ilerleme ve kapanış

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2B.md`. **Ajan:** Opus. **Worktree:** `agent-a6e6ca012499dbcc2`. **Taban:** main `0555341b` (`--ff-only`; ürün kodu `urun-e5205d18` ile aynı). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/T2B/`. **Sert son:** 14:00. Başlangıç 11:25; `uptime` 11:27 yük 6,13 / 3,55 / 4,30.

**Ön kayıt:** `e7da6d6d` (`T-2b_on_kayit.md`).

**İlk satır (S8; ürünün kendi öneri kaydı ve ölçüm kolu):** bildirimde kalan XTRIDE tipi `a14` + `tutarli` → `a14` + `tutarli2` **23 → 57** (öneriye inen 4 082 → 4 048), öntanım + `tutarli2` **17** (öntanım `tutarli` = 17); isabet (DWARF, Debian 7) **yargılanan 1 → 1, doğru 1 → 1, Wilson alt 0,21: A-14 için veri yok** (yeni 34 tipin 11'i Debian'da yargılanamayan, 23'ü mac/tmux'ta DWARF'sız). Ölçüm kolu **K4P `a14` + `tutarli` → `a14` + `tutarli2` 1 962 → 1 962** (düşen 0, kazanılan 0), K5P 2 871 → 2 871 (düşen 0); öntanım 1 945 → öntanım + `tutarli2` 1 962 (düşen 0; = T-2'nin `tutarli`'sı).

## Kapanış

**Hüküm:** `tip_kapisi = "tutarli2"` (kural `t2/2`) ürüne bağlı, öntanımda kapalı; `eski`, `olculmus` ve `tutarli` kiplerinin çıktısı bayt eşit (yeniden oynatma, 10 316 / 10 316). Ön kaydın karar ölçütü **sağlandı**: `a14` + `tutarli2` K4P ve K5P düşen 0, bildirimde kalan + 34 (≥ + 3), kural tutarlı ∧ hakem tutarsız 0. Ama kazanç dar: yeni yazılan 34 tipin **34'ü de K4P'de zaten derlenmeyen birimde** (K4P kazancı 0) ve hiçbirinin isabeti ölçülemiyor. Öntanımda artış 0.

**Asıl bulgu (hüküm 1):** T-2'nin "kuralın kaçırdığı 129 tutarlı değişiklik (88'i çağrı sonucu ataması)" sınıfının çoğu kuralın körlüğü değil: çağrılanın ürünün bildiği imzası (Ghidra'nın tanım başlığı ya da kitaplık tablosu) çoğunlukla işaretçi DÖNDÜRMÜYOR; hakemin "tutarlı" demesi, birimin zaten kırık olmasından (çağrı satırındaki hata atama hatasını örtüyor). `t2/2` ile hakemin tutarlı bulduğu 152 değişikliğin 57'si bildirimde (`tutarli`'da 23); kalan 95'in hepsi tabanı kırık birimde ve imza kanıtı yok.

| Sıra (T2B.md) | Kalem | Sonuç | Yer |
|---|---|---|---|
| 1 | Okuma | bitti | — |
| 2 | Hüküm 1 (keşif) | öntanım 17 → 17; `a14` 23 → 57 (yeniden oynatma); kural tutarlı ∧ hakem tutarsız 0 | §1 |
| 3 | Ön kayıt | `e7da6d6d` | `T-2b_on_kayit.md` |
| 4 | Kurallar ve sınamalar | `cee258a1` (kural, kip, ölçüm betiği), `fbca7779` (mutantlar, iki sınama girdisi); 96 yeni sınama; yama `ee23ba6c` | §2 |
| 5 | Küçük sınama | cat 1 / htop 0 bildirim, yeniden oynatmayla aynı | §3 |
| 6 | S8 kolları | `a14` + `tutarli` (taban; `urun-e5205d18`), `a14` + `tutarli2`, öntanım + `tutarli2` (`urun-t2b-cee258a1`): 24 / 24 ikili `cikis=0` | §4, §9 |
| 7 | Ölçüm ve K2 | yukarıdaki ilk satır; ad hattı 0 / 0; K2 vekili 7 / 7 kod eşit (24 birim derlenmiyor: K2 ölçülemez) | §7, §9, §10 |
| 8 | Mutasyon | t2b 18 / 18 + 1 eşdeğer; t2 18 / 18; t1 14 / 14; eski tanımlardan bu iki dosyaya bakanlar 12 / 12 | §6 |
| 9 | Tam takım | 14 439 / 76 / 1 (kalan yük altında belirlenimsizlik; tek başına 3 / 3) | §8 |
| 10 | Kapanış ve temizlik | bitti 12:52 (ara ürün silindi; `ozet/` ≈ 15 MB) | §13 |

**Sıra sapması (gerekçeli):** `a14` + `tutarli` taban kolu kod yazılmadan kuyruğa verildi (ORTAK §6 "kuyruğa kod bittikten sonra"). Neden: kol bu paketin kodunu kullanmıyor (sabit ürün ağacı `urun-e5205d18`), `a14`'ün gövdeleri diskte yok (T-2 ağaçlarını sildi) ve hüküm 1'in `a14` sayımı bu koşunun `typed` ağacı olmadan yapılamaz; sert son 14:00.

## 1. Hüküm 1 (keşif; Ghidra'sız; ölçüldü)

Yöntem: `scripts/arge/gerikurma/tip_tutarlilik_olc.py hakem` + `kural`. Yeni seçenek `--taban-kip`: kök `eski` dışında bir kipte koşulmuşsa aday = `typed`'a yazılanlar ∪ ilk yinelemenin öneri kaydı; hakemin `tek` biçimi tabandan (bütün adaylar eski tipte) yalnız o değişken yeni tipe çevrilerek kurulur (öneriye inen aday son çıktıda eski tipte olduğu için). Kayıtlar `T2B/ozet/kesif/`, ara JSON'lar `T2B/kesif_is/`.

**Hakem yeniden üretimi:** öntanım (`ANA/s8_taban_e5205d18`) 18 tutarlı / 232 tutarsız; `a14` + `tutarli` kökü (bu paketin koşusu) 152 / 3 942 / ölçülemeyen 11 (mac/tmux'ta birimi bulunamayan 9 dosya). İkisi de T-2'nin sayısının aynısı. Yeniden oynatma 268 + 780 + 234 + 995 dosyada `typed`'ı bayt bayt verdi.

**Kuralın genişlemesi (`tutarli` → `tutarli2`; yeniden oynatma; ürünün dosya işlevi):**

| | `tutarli` bildirime | `tutarli2` bildirime | kural tutarlı ∧ hakem tutarsız |
|---|---|---|---|
| Öntanım (250) | 17 | **17** | 0 / 0 |
| `a14` (4 105; S8) | 23 | **57** | 0 / 0 |

`a14`'te ikili başına `tutarli` → `tutarli2`: cat 0 → 1, tree 0 → 1, Debian tmux 3 → 12, zstd 16 → 16, mac/tmux 4 → 27; sort, sqlite3, htop 0 → 0. Yeni 34 değişikliğin kanıtı (değişiklik başına birden çok olabilir): boş karşılaştırma 33, çağrı dönüşü `tanim` 27, çağrı dönüşü `tablo` 2; `&v` ve `v` argümanı 0. Kural ↔ hakem uyuşması 0,9762 (`tutarli` 0,9676). Hakemin tutarlı bulup kuralın hâlâ indirdiği 95.

**Neden az (ilk beş ikili; `T2B/ozet/kesif/kullanim_dok.py`; ayrıştırıcı düzeltmesinden ÖNCE sayıldı, aşağıdaki not):** çağrı sonucu ataması içeren 401 kullanım önerisinin çağrılanı ürünün bildiği imzaya göre çoğunlukla işaretçi döndürmüyor (aday sayısıyla `tanim`'da işaretçi değil 93, tabloda işaretçi değil 7, imza yok 52, işaretçi ve uyumlu 8); hakemin tutarlı bulduğu 25 değişikliğin 25'i tabanı zaten derlenmeyen birimde (çağrı satırındaki argüman sayısı hatası atama hatasını örtüyor; T-2'nin uyarısı).

**Ayrıştırıcı hatası (ön kayıttan sonra bulundu, düzeltildi):** tanım başlığı ayrıştırıcısının ilk sürümü işaretçi parametreli başlığı (`void f(long a, void **b)`) okuyamıyor ve imzayı tümden bilinmez sayıyordu (T-2'nin `_PARAM_RE`'si yıldızsız tip bekliyor). Sınama yakaladı (`test_islev_tanimi`); düzeltmeden sonra `a14`'te `tutarli2` 24 → 57 (yedi ikili + mac/tmux). Ön kayıt §0'daki "yedi ikilide 20 → 24" ve "neden az" sayıları düzeltmeden önceki koddandır; beklentiler değiştirilmedi.

## 2. Kural ve kip (`cee258a1`)

- `xtride_typer.kullanim_tutarliligi(…, cagri_imzalari=None)`: verilmezse `t2/1` ile bayt eşit (sonuçta `kanit` alanı yok, sürüm `t2/1`); verilirse sürüm `t2/2`, dört ek biçim (ön kayıt §1): (a) `cagri_donusu_kaniti`, (b) `adres_argumani_kaniti`, (c) `deger_argumani_kaniti`, (d) `bos_karsilastirma`. Örtük atanabilirlik `isaretci_atanabilir` (aynı tip; `void *` ↔ nesne işaretçisi; hedefte `const` eklemek serbest; kaynakta `const` / `volatile` yok; işlev işaretçisi hayır).
- İmza haritası `cagri_imzalari_kur`: önce belgeli kitaplık tablosu (`gerikurma.imza_tablosu.TABLO`; `_feedback_typing_extras.xtride_tablo_imzalari`, Mach-O'da `_` önekli), sonra dizindeki tanım başlıkları (`islev_tanimi`); farklı imzalı iki tanım düşer.
- Ürün adımı (`run_xtride_typing`): `tutarli2`'de harita bir kez kurulur (biçim `static/ghidra_combined_results.json`'dan; okunamazsa ELF adları); öneri kaydına `kullanim_kurali: t2/2`, `bildirime_yazilan_kanitli`, `kanitli_dosyalar` (çağrılan, tip, kaynak), `cagri_imzasi_sayisi`. `tutarli` kaydı değişmez.
- Sınamalar: yeni `tests/test_t2b_genisleme.py` 96 (mutasyondan sonra iki girdi eklendi); bayatlayan `tests/test_t2_kullanim_tutarliligi.py::test_kip_listesi_ve_okuma` (kip listesi) güncellendi. XTRIDE / tip adımına değen 14 dosya 478 geçti.
- Yama: `docs/arge/2026-11-23_dalga1/yamalar/T2B__config.py.patch` (yalnız yorum; `git apply --check` geçti; uygulanmadı).

## 3. Küçük sınama (ürün koşusu)

Paketin sabit ürün ağacı `~/karadul_olcum/urun-t2b-cee258a1` (`git worktree add --detach`, `cee258a1`, altı veri bağı); künyede `agac` bu ağaç, `kirli` boş. `cat` (`a14` + `tutarli2`; 57 sn; yük 17): öneri kaydı `kip: tutarli2`, `kullanim_kurali: t2/2`, bildirime yazılan 1, kanıtlı 1 (`aligned_alloc`, tablo, + boş karşılaştırma), `cagri_imzasi_sayisi` 397. Yeniden oynatmanın öngördüğüyle aynı.

htop (`a14` + `tutarli2`; kuyrukta 2,5 dk bekleme, 90 sn koşu): bildirime yazılan 0, öneri 232 (kullanım 224, isabet tablosu 8): yeniden oynatmanın öngördüğü gibi htop'ta artış yok. İki ikilide düşen derlenebilir dosya beklenmiyor (yeni yazılan tek bildirim, cat'te, tabanı zaten derlenmeyen birimde; §1); A-42 koşulu sağlandı, S8 kolları sürdürüldü.

## 4. Taban kolun ölçümü (`a14` + `tutarli`, bugünkü main'in ürün kodu `urun-e5205d18`; ölçüldü)

- Ürünün öneri kaydı (`ozet/kalan_say.py`, ilk yineleme): bildirime yazılan **23**, öneri **4 082** (kullanım 3 974, isabet tablosu 108): T-2'nin sayısının aynısı (T-2.md §5).
- Ölçüm kolu (`urun_onsoz_olc.py olc --hedef urun --is 4`; `T2B/derle_a14_tutarli/`): **K4P 1 962, K5P 2 871** (ikili başına K4P: cat 47, sort 102, tree 31, sqlite3 106, htop 160, Debian tmux 450, zstd 444, mac/tmux 622): T-2'nin `a14` + `tutarli` sayılarının aynısı.

## 5. Bayt eşitliği, yeniden oynatma (B10; ölçüldü)

`T2B/ozet/kip_esitlik.sh` (T-2'nin `kip_esitlik.py`'sinin kopyası): öntanım S8'in (`ANA/s8_taban_e5205d18`) 10 316 `typed` dosyasının geri alınmış metni üstünde dosya işlevi iki kod ağacıyla (taban `urun-e5205d18` ↔ paket `urun-t2b-cee258a1`); dosya başına sha256(metin) ve sha256(öneri listesi):

| Kip | Taban: yazılan / öneri | Paket: yazılan / öneri | Sonuç |
|---|---|---|---|
| `eski` | 250 / 0 | 250 / 0 | **bayt eşit, 10 316 / 10 316** |
| `olculmus` | 223 / 27 | 223 / 27 | **bayt eşit, 10 316 / 10 316** |
| `tutarli` | 17 / 233 | 17 / 233 | **bayt eşit, 10 316 / 10 316** |

## 6. Mutasyon (ölçüldü; 11:52 – 11:55, yük 25 → 17; worktree'de başka koşu yokken; ürün koşuları ayrı ağaçtan)

- `mutation_specs_t2b.json`: 19 mutant → **18 öldü, 1 eşdeğer** (`t2b_cift_ve_denetimi_yok`, `expect: survived`: `&&` denetimi kaldırılınca da ardındaki `(,` denetimi aynı durumu eliyor; ilk koşuda hayatta kaldı, gerekçe yazılıp eşdeğer işaretlendi). İlk koşuda hayatta kalan `t2b_islev_isaretcisi_normu` için sınamaya `tip_normu("int (*)")` girdisi eklendi → öldü.
- Bayatlayan dört `find` güncellendi (kip listesi ve dal koşulu değişti): `mutation_specs_t1.json` `t1_eski_kip_oneri_dosyasi_yazar`; `mutation_specs_t2.json` `t2_tutarli_dali_calismaz`, `t2_oneri_dosyasi_tutarlida_yazilmaz`, `t2_kip_listesinde_tutarli_yok`.
- Sonuç: t2 **18 / 18**, t1 **14 / 14**, p05c + p09 + p15b'den bu iki ürün dosyasına bakanlar **12 / 12** (5 + 6 + 1). Bitişte ürün dosyalarında fark yok (yalnız güncellenen tanımlar ve sınama). Günlükler `T2B/ozet/mutasyon/`.

## 7. K2 vekili (ölçüldü; araç ve iki denetim)

K2 (öykünmeyle davranış kıyası) derlenmiş nesne ister. Yeniden oynatmada `tutarli` → `tutarli2` ile yeni yazılan 34 bildirimin (31 birim) **31 biriminin 31'i K4P'de zaten derlenmiyor** (hakem kaydı: `taban_gecer` yanlış); K5P'de (ölçüm kolunun dönüşümlü kolu) 7'si derleniyor. Bu yüzden K2 yerine daha güçlü bir yeterli koşul ölçülür (`T2B/ozet/k2_vekili.py`): iki kolda da K5P'de hatasız derlenen birim, ölçüm kolunun kendi komutuyla (`-fsyntax-only` yerine `-S -O1`; aynı hedef, önsöz, `types.h`) iki kez derlenir; üretilen assembly (`.file` / `.ident` / yorum dışında) aynıysa tip değişikliği davranışı değiştiremez.

- **Araç sağlaması (taban ↔ taban):** 7 / 7 birim kod eşit.
- **Negatif kontrol** (`k2_kontrol.py`; aynı 7 birimde yeni yazılan değişkenin bildirimi adımı 4 bayt olan `int *` yapılır, iki yan da `-Wno-error=int-conversion` ile): **7 / 7 kod farklı**: vekil adım değişikliğini görüyor.

- **Asıl kollarda (ölçüldü, 12:44):** `tutarli` → `tutarli2` arasında yeni yazılan 34 bildirimin birimleri (31): K4P'de 31 / 31 iki kolda da derlenmiyor; K5P'de 24 derlenmiyor, **7 iki kolda da derleniyor ve 7 / 7'sinde üretilen kod (assembly) aynı** (`ozet/olcum/k2_vekili.json`). Bu 7 birimin kaynağı gerçekten farklı (7 / 7; `k2_kaynak_farki.py`): bildirim `long` → `void *`, ve K5P'nin dönüşüm kolunun `long` iken yazdığı `(long)(f(…))` dönüşümü `tutarli2`'de yok.
- **Hüküm:** derlenebilen her değişmiş birimde davranış değişikliği yok (yeterli koşulla); 24 birim için K2 de ölçülemez (nesne yok). Yeni `fark_var` için kanıt: 7 / 7 kod eşit; 24 birimde veri yok.

## 8. Tam takım (bu dalın kodu; yamasız; ölçüldü)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (11:58 – 12:14, 950 sn; yük 16,4 → 11,5; aynı anda iki Ghidra kuyruğu zinciri ve öbür paketler): **14 439 geçti / 76 atlandı / 1 kaldı** (152 seçim dışı). Günlük `T2B/ozet/tam_takim/tam_takim.log`.

- Kalan: `tests/test_struct_parallel_solve.py::test_solve_parallel_deterministic` (paralel yapı çözücüsünde iki koşunun aynı aday adını seçmesi: `cand_direct_a2_s8` ↔ `cand_direct_a8_s8`). Bu paketin dosyalarına değmiyor (`git diff 0555341b HEAD -- karadul/` yalnız `xtride_typer.py` ve `_feedback_typing_extras.py`); dosya tek başına üç kez koşuldu: **3 / 3 kez 15 / 15 geçti**. Hüküm: yük altında belirlenimsizlik, bu paketin değişikliğinden değil (çıkarım; ana oturumun tam takımında da izlenmeli).
- Sayı sağlaması: main'in son tam takımı (DURUM `ef4bcd1a`) 14 344 / 76 / 0; bu dal + 96 yeni sınama = 14 440 = 14 439 + 1.

## 9. S8 ürün koşuları (ölçüldü)

Kollar (ikili başına ayrı kuyruk çağrısı; `ozet/kos_zincir.sh`, `kos_kol.sh`): `a14` + `tutarli` = `urun-e5205d18` + `analysis.yerel_ad_esigi: a14` + `binary_reconstruction.tip_kapisi: tutarli`; `a14` + `tutarli2` ve öntanım + `tutarli2` = `urun-t2b-cee258a1` (`cee258a1`; sonraki commit'ler yalnız sınama, mutasyon tanımı ve belge: `karadul/` farkı boş). Künyeler: `commit` doğru, `kirli` boş, `isci_koku.isci` ürün ağacının `karadul/__init__.py`'si (24 / 24). Koşu süresi ikili başına 48 – 231 sn; kuyrukta bekleme 0 – 10 dk (dört paket ve ANA; yük 10 – 25). Taban öntanım kolu `ANA/s8_taban_e5205d18` (salt okunur; K4P / K5P bu pakette yeniden ölçüldü: 1 945 / 2 869).

**Derlenebilirlik (ölçüm kolu; `urun_onsoz_olc.py olc --hedef urun`; düşen / kazanılan `tip_adimi_olc.py derle`):**

| Çift | K4P | K5P |
|---|---|---|
| `a14` + `tutarli` → `a14` + `tutarli2` | **1 962 → 1 962** (düşen 0, kazanılan 0) | **2 871 → 2 871** (düşen 0, kazanılan 0) |
| öntanım → öntanım + `tutarli2` | **1 945 → 1 962** (düşen 0, kazanılan 17) | 2 869 → 2 871 (düşen 0, kazanılan 2) |

İkili başına K4P üç `tutarli*` kolunda da: cat 47, sort 102, tree 31, sqlite3 106, htop 160, Debian tmux 450, zstd 444, mac/tmux 622. Öntanımda kazanılan 17 dosya T-2'nin `tutarli`'sının 17'si (14 yalnız XTRIDE, 3 XTRIDE + `c_type_recoverer`).

**Bildirimde kalan / öneriye inen (ürünün kendi kaydı `xtride_tip_onerileri.json`, ilk yineleme; `ozet/kalan_say.py`):**

| Kol | bildirime yazılan | öneri (kullanım / isabet tablosu) | `t2/2` kanıtlı |
|---|---|---|---|
| `a14` + `tutarli` | 23 | 4 082 (3 974 / 108) | — |
| **`a14` + `tutarli2`** | **57** | 4 048 (3 940 / 108) | 34 |
| öntanım + `tutarli2` | 17 | 233 (206 / 27) | 0 |

`a14` + `tutarli2` ikili başına: cat 1, tree 1, Debian tmux 12, zstd 16, mac/tmux 27; sort, sqlite3, htop 0. Yeniden oynatmanın (§1) kümesiyle ikili ikili aynı. Kanıtlı 34'ün biçimi (değişken başına; birden çok olabilir): boş karşılaştırma içeren 32, çağrı dönüşü içeren 29 (kaynak `tanim` 27, `tablo` 2); `&v` ve `v` argümanı 0. Yeni yazılanların tipi 34 / 34 `void *`.

**Kural ↔ hakem (ürünün kararıyla aynı; hakem taban kolun kökünden):** kural tutarlı ∧ hakem tutarsız **0** (iki kolda); `a14` uyuşması 0,9762 (`tutarli` 0,9676).

**İsabet (DWARF, Debian 7; T-1'in yargısıyla eşleme):** bildirimde kalan 57 tipin yargılanan 1'i (doğru; `tutarli`'da da aynı 1). Yeni 34'ün 11'i Debian'da: 11 / 11 yargılanamayan (yerel ad çoklu 4, kimlik deposu paylaşılan 4, yerel aday 0 3); 23'ü mac/tmux (DWARF yok). Kesinlik 1 / 1, Wilson alt 0,21: **A-14 için veri yok.** (Çıkarım, ölçüm değil: T-1'in `long → işaretçi` sınıf kesinliği 0,94; yeni 34'ün hepsi bu sınıfta.)

## 10. Ad hattı (ölçüldü; `ad_bagi_olc.py`, ad kayıt dosyaları, köken kaydı)

- **Öntanım ↔ öntanım + `tutarli2`:** `yapisal` korundu 23 132, belirsiz 15 500, kaydı / adı değişti / düştü / eklendi **0**, kayan 0; `islev_adi` değişen **0**; `dogruluk` (Debian 7) iki kol birebir aynı, geçiş yalnız `dogru_kaldi` 596 / `yanlis_kaldi` 7 414 (gevşek): **doğru → yanlış 0**. Ad kayıt dosyaları 80'in 78'i eşit; farklı 2 (htop, mac/tmux köken kaydı): yalnız `ngram_locals` ADAY listesi (mac/tmux 1 kayıt kısaldı); koda yazılan n-gram adı 0 / 0. T-2'nin öntanım ↔ `tutarli` bulgusunun aynısı.
- **`a14` + `tutarli` ↔ `a14` + `tutarli2`:** `islev_adi` değişen **0** (`yapisal` / `dogruluk` `a14`'te boş küme ölçer: T-2 §7). Ad kayıt dosyaları 80'in 74'ü eşit; farklı 6 = üç ikilinin iki yineleme köken kaydı: Debian tmux ve mac/tmux'ta yalnız `ngram_locals` (aday sayısı Debian tmux 2 270 → 2 270, mac/tmux 3 344 → 3 345: yalnız `tutarli2`'de 1; koda yazılan n-gram 0); **zstd'de `per_function` farkı bilinen gürültü**: tek işlev `FUN_001063c0`'da Ghidra geçici değişken numarası (`iVar11` ↔ `iVar12`, aynı aday ad; DURUM.md 7 Aralık "Ölçüm bütünlüğü bulgusu"); zstd'de `tutarli2` yeni bildirim yazmıyor (16 → 16). Ad haritaları, parametre adları, birleştirici kaydı bayt eşit.

## 11. Ön kayıtla kıyas (`e7da6d6d`)

| No | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| B1 | öntanım + `tutarli2`: kalan / öneri 17 – 19 / 231 – 233 | 17 / 233 | tuttu |
| B2 | `a14` + `tutarli2` kalan 26 – 45 | **57** | **tutmadı** (üstte): ön kayıttaki keşif ayrıştırıcı hatasıyla sayılmıştı (işaretçi parametreli tanımlar okunmuyordu; §1); mac/tmux tek başına + 23 |
| B3 | yargılanan 1 – 6; yeni yazılanda yanlış 0 – 1; Wilson alt < 0,909 | yargılanan 1; yanlış 0; 0,21 | tuttu (veri yok denecek kadar az) |
| B4 | `a14` K4P düşen 0; kazanılan 0 – 2 | 0; 0 | tuttu |
| B5 | öntanım + `tutarli2` K4P 1 962 ± 2; düşen 0 | 1 962; 0 | tuttu |
| B6 | K5P düşen 0 (iki çift) | 0; 0 | tuttu |
| B7 | kural tutarlı ∧ hakem tutarsız 0 – 2 | 0 | tuttu |
| B8 | kanıt: `d` en sık; `a` ≤ 10; `b` 0 – 2; `c` 0 – 8 | `d` 32, `a` 29, `b` 0, `c` 0 | **kısmen** (`a` üstte: çağrılanın tanımı işaretçi döndüren 27 değişken) |
| B9 | işlev adı 0; doğru → yanlış 0; n-gram aday farkı `a14` 0 – 20, öntanım 0 – 2; koda yazılan 0 | 0; 0; `a14` + 1 (Debian tmux'ta aynı sayıda içerik farkı), öntanım − 1; 0 | tuttu |
| B10 | `eski` ve `tutarli` yeniden oynatmada bayt eşit (10 316) | `eski`, `olculmus`, `tutarli` 10 316 / 10 316 | tuttu |
| B11 | K2 yeni `fark_var` 0 | K2 ölçülmedi (24 birim derlenmiyor); vekil: derlenen 7 / 7 birimde kod eşit | **kısmen** (vekille) |
| Karar ölçütü | `a14` + `tutarli2` K4P / K5P düşen 0, kalan + ≥ 3, kural tutarlı ∧ hakem tutarsız 0 | 0 / 0, + 34, 0 | **sağlandı** |

## 12. Öneri, riskler, kalan

**Öntanım önerisi:** `tip_kapisi` öntanımı `"eski"` kalsın (bu paket değiştirmez). `yerel_ad_esigi = "a14"` açılırsa `tutarli` yerine `tutarli2` önerilir: aynı derlenebilirlik (K4P 1 962, K5P 2 871, düşen 0), bildirimde 34 tip daha, kural ↔ hakem çelişkisi 0. Karar ana oturumun: (c) `v` argümanı ve (d) boş karşılaştırma gönderimin dışındaydı (keşiften eklendi; S8'de (c) 0 değişkende ateşledi, (d) 32'sinde). (d) kapatılırsa (a) yeni yazılanların çoğunu kaybeder (çağrı dönüşü ve boş denetimi birlikte geliyor).

**Riskler ve sınırlar:**

- Yeni 34 tipin isabeti ölçülemedi (Debian'daki 11'i yargılanamayan, 23'ü Mach-O). Kalanların isabeti için toplam yargılanan 1.
- Yeni yazılanların 34'ü de K4P'de derlenmeyen birimde: kazanç "bildirimde doğru tip" yönünde, derlenebilirlikte değil. O birimlerdeki başka hatalar giderildiğinde tipin yeni hata doğurmaması kuralın garantisidir (her kullanım örtük ve tanısız C dönüşümü); hakem bunu tabanı kırık birimde yalnız zayıf tanıkla doğruluyor.
- İmza kaynağı `tanim` = tip adımındaki (`typed`) tanım başlığı; geri kurma önsözü son çıktıdaki başlıktan yazılıyor. S8'de ikisinin çeliştiği bir kabul görülmedi (kural tutarlı ∧ hakem tutarsız 0), ama sonraki bir adım dönüş tipini değiştirirse ayrışabilir.
- Bayrak kapalı ürün koşusunun S8 eşitliği (`s8_esitlik.py`) bu pakette YAPILMADI (kuyruk süresi). Kanıt: `eski` / `olculmus` / `tutarli` dosya işlevi yeniden oynatmada 10 316 / 10 316 bayt eşit; `run_xtride_typing`'in `eski` yolunda yeni kod yalnız boş bir sözlük ve `kullanim_kaniti` taşımayan değişikliklerde boş liste üretiyor (kod okuması; çıkarım).
- Tam takımda kalan 1 sınama (`test_struct_parallel_solve.py::test_solve_parallel_deterministic`) yük altında belirlenimsiz; bu paketin dosyalarına değmiyor.

**Kalan (iş listesi adayları):**

- Bayrak kapalı S8 ürün koşusu eşitliği (`s8_esitlik.py --once ANA/s8_taban_e5205d18 --sonra <kol>`).
- K2'nin öykünmeyle ölçümü (7 derlenen birim; 24 birim önce derlenebilir olmalı).
- Hakemin tutarlı bulup `t2/2`'nin de indirdiği 95 değişiklik (`a14`): imza kanıtı yok; çağrılanın dönüş tipini Ghidra tamsayı yazmış. Dönüş tipini çağrılanın gövdesinden çıkaran bir kural ayrı paket olur.

## 13. Temizlik ve ayak izi

- Koşu kökünde `ozet/` dışındaki her şey 12:52'de tek denemede silindi (hata yok): üç S8 kolu (`s8_a14_tutarli`, `s8_a14_tutarli2`, `s8_tutarli2`; ≈ 1,2 GB her biri `du`), dört derleme ölçümü (`derle_*`; ≈ 130 MB her biri), `kesif_is/` (hakem gölge projeleri; ≈ 185 MB), `esitlik/` (≈ 76 MB), `kapi/` (≈ 29 MB), `k2_*` (< 1 MB). Silmeden önce özet JSON'lar, günlükler, künyeler ve `karadul.yaml`'lar `ozet/ara/` ve `ozet/kunye/`'ye kopyalandı (`ozet/ozete_al.py`). `diskutil` dolu alan 705,5 → 700,4 GB (öbür paketlerin yazdıklarıyla birlikte; yaklaşık). `ozet/` ≈ 15 MB (ad / tip dökümü taşıyan kayıtlar yalnız burada; depoya yalnız sayı girdi).
- Paketin sabit ürün ağacı `~/karadul_olcum/urun-t2b-cee258a1` (`git worktree add --detach`, `cee258a1`, altı veri bağı; ≈ ürün kodu kadar) SİLİNMEDİ (ORTAK §6).
- Worktree veri bağları (yedi bağ: `vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) izlenmeyen dosya olarak bırakıldı.
- Arka planda süreç yok (`pgrep`, 12:52).

## PAKET BİTTİ
