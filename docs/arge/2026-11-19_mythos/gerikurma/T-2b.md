# T-2b — T-2 kuralının `t2/2` genişlemesi (`tip_kapisi = "tutarli2"`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2B.md`. **Ajan:** Opus. **Worktree:** `agent-a6e6ca012499dbcc2`. **Taban:** main `0555341b` (`--ff-only`; ürün kodu `urun-e5205d18` ile aynı). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/T2B/`. **Sert son:** 14:00. Başlangıç 11:25; `uptime` 11:27 yük 6,13 / 3,55 / 4,30.

**Ön kayıt:** `e7da6d6d` (`T-2b_on_kayit.md`).

## Durum

| Sıra (T2B.md) | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:30 |
| 2 | Hüküm 1 (keşif) | bitti 11:42 (öntanım + `a14` yedi ikili); mac/tmux ve ayrıştırıcı düzeltmesinden sonraki yeniden sayım 11:47 (§1) |
| 3 | Ön kayıt | bitti (`e7da6d6d`) |
| 4 | Kural ve sınamalar | bitti (`cee258a1`; yama `ee23ba6c`) |
| 5 | Küçük sınama | bitti 11:55 (cat + htop; tuttu, §3) |
| 6 | S8 kolları | `a14` + `tutarli` (taban) bitti 11:42; `a14` + `tutarli2` (cat, htop bitti; kalan altısı kuyrukta) ve öntanım + `tutarli2` (cat bitti; kalanlar kuyrukta) paketin sabit ürün ağacından (`~/karadul_olcum/urun-t2b-cee258a1`); kuyrukta dört paket ve ANA var (yük 17 – 25), tahmini bitiş 12:45 – 13:05 |
| 7 | Ölçüm ve K2 | `a14` + `tutarli` K4P 1 962 / K5P 2 871 (§4); bayt eşitliği B10 bitti (§5); öntanım tabanı K4P / K5P sürüyor |
| 8 | Mutasyon | bitti 11:55 (§6) |
| 9 | Tam takım | bitti 12:14 (§8): 14 439 / 76 / 1 (kalan 1 yük altında belirlenimsizlik; tek başına 3 / 3 geçti) |
| 10 | Kapanış ve temizlik | bekliyor |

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

## 8. Tam takım (bu dalın kodu; yamasız; ölçüldü)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (11:58 – 12:14, 950 sn; yük 16,4 → 11,5; aynı anda iki Ghidra kuyruğu zinciri ve öbür paketler): **14 439 geçti / 76 atlandı / 1 kaldı** (152 seçim dışı). Günlük `T2B/ozet/tam_takim/tam_takim.log`.

- Kalan: `tests/test_struct_parallel_solve.py::test_solve_parallel_deterministic` (paralel yapı çözücüsünde iki koşunun aynı aday adını seçmesi: `cand_direct_a2_s8` ↔ `cand_direct_a8_s8`). Bu paketin dosyalarına değmiyor (`git diff 0555341b HEAD -- karadul/` yalnız `xtride_typer.py` ve `_feedback_typing_extras.py`); dosya tek başına üç kez koşuldu: **3 / 3 kez 15 / 15 geçti**. Hüküm: yük altında belirlenimsizlik, bu paketin değişikliğinden değil (çıkarım; ana oturumun tam takımında da izlenmeli).
- Sayı sağlaması: main'in son tam takımı (DURUM `ef4bcd1a`) 14 344 / 76 / 0; bu dal + 96 yeni sınama = 14 440 = 14 439 + 1.
