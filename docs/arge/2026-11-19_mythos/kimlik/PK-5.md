# PK-5 — build-id ile ayrık hata ayıklama dosyasından ad (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK5.md`. Ajan Opus, 9 Aralık 2026, sert son 14:00.
Worktree dalı `worktree-agent-a2b123bddd2630098`, taban main `0555341b`. Koşu kökü
`~/karadul_olcum/runs/dalga1-2026-11-23/PK5/` (özetler `ozet/`). Ön kayıt `PK-5_on_kayit.md` (commit `86ebbd9f`).

## Kalemler

1. Okuma — bitti (11:25–11:30).
2. Diskte `.debug` envanteri — bitti: 119 dosya, 8 açılmış dbgsym paketi (ön kayıt §1). Keşif bulgusu:
   `DwarfExtractor` dwz'li dosyada adları boş okuyor (cat: adresli DWARF işlevi 0 / 110) → kanal `.symtab`'ı da okur
   (planın 2. adımı).
3. Ön kayıt — `86ebbd9f`.
4. Okuyucu ve sınama — `a603f36a` (`karadul/analyzers/ayrik_debug.py`; saf Python, sınır denetimli ELF okuyucusu).
5. Kanal ve birleştirici — `4c00a735` (K-4 kanalı `dwarf_ayrik`; birleştiricide yalnız `k4_inputs`). Config yaması
   `f625bbe5` (`yamalar/PK5__config.py.patch`; `git apply --check` geçti; yamalı kopyada ETKİSİZ / bayrak takımları
   211 geçti).
6. Mutasyon takımı — `17fe18d5` (ilk 15 mutant 15 öldü); `d8b4e8ab` ile 17 / 17; son kodla (`e3b95cc6`, 18 mutant: m1–m17 + m3b) **18 / 18 öldü** (ayrı kopyada koşuldu: ürün koşuları worktree kodunu yüklerken worktree dosyaları değiştirilmesin; `ozet/mutasyon.log`).
7. Yeniden oynatmada (ölçüm kolu) bulunan üç ürün kusuru ve onarımı:
   - `d199a3df`: `c_identifier` baştaki `_` / `__`'yi soyuyordu (`__argmatch_die`, `__eqtf2`,
     `_obstack_begin_worker.isra.0` → 7 yanlış). `_add_resolved`'a `exact_identifier` (öntanım kapalı; öbür K-4
     kanalları aynen), `dwarf_ayrik` açar. Mutant m15.
   - `d8b4e8ab`: Ghidra iki adsız işlevi aynı adla (`thunk_FUN_…`, zstd) adlandırmış; anahtar belirsiz → ad yazılmaz
     (sayaç `belirsiz_anahtar`). Mutant m16.
   - Ölçüm betiğinin kendi kusuru (22 "yanlış"): `thunk_FUN_…` anahtarları adrese çevrilmiyordu; betikte Ghidra
     dizininden ters eşlemeyle onarıldı (ürün kusuru değil).
   - `e3b95cc6`: planın 116 ELF'lik oynatmasında (117 ikili) 10 yanlış: AArch64 bağlayıcısının Cortex-A53 kaplama
     simgeleri (`e843419@…`; redis-check-aof / redis-check-rdb, aynı dosya). Klon eki soyulduktan sonra C
     tanımlayıcısı olmayan ad yazılmaz (sayaç `tanimlayici_degil`). Değişiklik yalnız `ayrik_debug.py`'de (bayrak
     kapalıyken modül yüklenmez). Mutant m17.
   - Ölçüm betiğinin kendi iki kusuru (ürün kusuru değil): `thunk_FUN_…` anahtarları adrese çevrilmiyordu (22 sahte
     "yanlış"); yanlış build-id sınaması redis-check-aof'a aynı build-id'li kopyasının dosyasını veriyordu (907 aday;
     kanal doğru davrandı). İkisi de betikte onarıldı (`d82fe197`).
   - **Ürün kodu `e3b95cc6`'da donduruldu.** S8 kapalı kolunun bir bölümü `d8b4e8ab` / kirli ağaçla başladı; aradaki
     fark yalnız `ayrik_debug.py` (bayrak kapalıyken yüklenmez) → kapalı kol için kod aynıdır. Açık kol `s8_ACIK4`
     baştan `e3b95cc6` ile.
8. Tam takım (yamasız): `d8b4e8ab` koduyla **14 377 geçti / 76 atlandı / 0 kaldı** (955 sn, yük 15–25 / 14 çekirdek;
   `ozet/tam_takim_d8b4e8ab.log`); son kodla (HEAD `017f09e0`, kod `e3b95cc6`) **14 377 / 76 / 0** (880 sn, yük ~15;
   `ozet/tam_takim.log`). main `f90f941d`: 14 344 / 76 / 0 → fark +33 = `test_pk5_ayrik_debug.py`.
9. Ölçüm betiği — `65c43168`, `d82fe197` (`scripts/arge/kimlik/ayrik_debug_olc.py`; `--hepsi`).

## Ölçüm kolu (yeniden oynatma, Ghidra'sız; S8 tabanı `ANA/s8_taban_e5205d18`, 7 Debian ikilisi) — DÖNGÜSEL

GT ile aynı kaynak (`.debug`'ın `.symtab`'ı): adres bağlamanın ve boru hattının doğruluğu, kesinlik kanıtı değil.
`ozet/oynat.json` (yalnız sayı, build-id, sha256).

| İkili | aday | doğru | yanlış | kapsam (Ghidra'da adsız ∩ GT, crt / ihraç dışı) | okuma sn |
|---|---|---|---|---|---|
| cat | 102 | 102 | 0 | 98 / 98 | 0,10 |
| sort | 240 | 240 | 0 | 236 / 236 | 0,07 |
| tree | 114 | 114 | 0 | 111 / 111 | 0,05 |
| sqlite3 | 425 | 425 | 0 | 421 / 421 | 0,13 |
| htop | 238 | 238 | 0 | 235 / 235 | 0,16 |
| tmux | 1 916 | 1 916 | 0 | 1 913 / 1 913 | 0,47 |
| zstd | 1 089 | 1 089 | 0 | 1 086 / 1 088 (2 belirsiz anahtar) | 0,89 |
| **toplam** | **4 124** | **4 124** (Wilson alt 0,9991) | **0** | **4 100 / 4 102** (%99,95; alt 0,9982) | |

Onarımdan önceki sayılar (aynı ölçüm, kayıt için): ilk koşu 4 095 / 4 125 (30 "yanlış": 22 ölçüm betiğinin
`thunk_FUN_` kusuru, 7 alt çizgi soyma, 1 belirsiz anahtar); `d199a3df`'ten sonra 4 124 / 4 125.

Son kodla (`e3b95cc6`) aynı sayılar (bu yedi ikilide `tanimlayici_degil` 0).

### Planın 116 ELF'lik oynatması (`urun-onarim-a62f15e`'nin 117 Debian ELF'i; `ozet/oynat_117.json`)

| | Son kod (`e3b95cc6`) | `d8b4e8ab` |
|---|---|---|
| build-id eşleşen | 117 / 117 (hepsi `paket_dizini` düzeni) | 117 / 117 |
| aday doğru / aday | **20 921 / 20 921** (Wilson alt 0,9998) | 20 921 / 20 931 (10 kaplama simgesi) |
| kapsam (Ghidra'da adsız ∩ GT, crt / ihraç dışı) | 20 463 / 20 481 (%99,91; eksik 8 belirsiz anahtar + 10 kaplama) | 20 473 / 20 481 |
| yanlış build-id: aday | 0 (117 / 117 `hata` / `build_id_uyusmuyor`) | |
| okuma süresi | toplam 8,7 sn, ikili başına en çok 0,99 sn (yük altında) | |

Sayaçlar (117 ikili toplamı): `.symtab` işlevi 30 819; Ghidra'nın adlı bulduğu 9 880 (ihraçlar / önceki adlar;
kanal dokunmaz); klon eki soyulan 1 245; DWARF ↔ `.symtab` aynı 3 626, farklı 0; DWARF'ın eklediği 0; aralık dışı 0;
çok uzun ad 0. Planın nüfus tanımı (OLGU, 18 229) bu betikte kurulmadı; kapsam paydası yukarıdaki tanımla.

Yanlış build-id sınaması (S8): her ikiliye bir sonrakinin `.debug`'ı üç düzende (`.build-id/xx/yyyy.debug` yolu,
`<build-id>.debug`, `x.debug`) → **7 / 7 ikilide 0 aday**, durum `hata`, neden `build_id_uyusmuyor`.

DWARF ↔ `.symtab`: DWARF'ın adresli kaydı olan her adreste ad aynı (2 716 / 2 716; çelişki 0); DWARF'ın `.symtab`'a
eklediği adres 0. cat'te (dwz) DWARF adresli kayıt 0.

## Ürün kolu (ürünün kendi çıktısı; `urun_olc --harita son`)

Bayrak kapalı = `ANA/s8_taban_e5205d18` (üç ikilinin bağlı görünümü `taban3/`); açık = bu dalın ürünü (`e3b95cc6`),
kol `s8_ACIK4` (cat, tree, htop; künye `kirli: []`, `isci_koku` = worktree), ikili başına `karadul.yaml`
(`ozet/betik/karadul_acik.yaml`; yamasız ağaçta alan var, yükleyici yalnız "etkisiz" uyarısı basar). Eski `s8_ACIK`,
`s8_ACIK2`, `s8_ACIK3` kolları kod değişmeden önceki / yarıda kesilen koşular (kullanılmaz; kapanışta silinir).
Betikler `ozet/betik/{kos.sh,olc.sh}`; çıktılar `ozet/urun_olc_{taban3,acik4,fark}.{json,md}`,
`ozet/urun_kanal_acik4.json`.

| İkili | nüfus | tam ad kapsamı kapalı → açık | kesinlik kapalı → açık (Wilson alt) | `dwarf_ayrik` ad / doğru | build-id, düzen, okuma sn |
|---|---|---|---|---|---|
| cat | 95 | 9 / 95 (%9,5) → **95 / 95 (%100)** | 11 / 11 → 100 / 100 (0,963) | 89 / 89 | eşleşti, paket dizini, 0,05 |
| tree | 110 | 1 / 110 (%0,9) → **109 / 110 (%99,1)** | 3 / 3 → 113 / 114 (0,952) | 111 / 110 (1 yanlış: çakışma eki) | eşleşti, paket dizini, 0,06 |
| htop | 222 | 0 / 222 (%0) → **221 / 222 (%99,5)** | 2 / 3 → 236 / 237 (0,977) | 234 / 234 | eşleşti, paket dizini, 0,15 |
| **toplam** | **427** | **10 / 427 (%2,3) → 425 / 427 (%99,5; alt 0,983)** | **16 / 17 → 449 / 451 (alt 0,984)** | **433 / 434 (alt 0,987)** | 3 / 3 |

Program düzeyi makro tam ad kapsamı %3,5 → %99,5. Kaybedilen doğru ad 0 / 16; giderilen yanlış 0; yeni yanlış 1.

Açık koldaki iki yanlış:
- **tree, `dwarf_ayrik` (ad çakışma eki):** `.symtab`'ta aynı adı taşıyan iki statik işlev (iki derleme biriminde); ürün
  ikincisine `unique_name` ile `_2` ekledi. Adres bağlama doğru; tam eşitlik ölçüsünde yanlış, proje
  normalleştirmesinde doğru. Ön kaydın H1'de öngördüğü "ad çakışma eki" sınıfı.
- **htop, `string_context/oz_ad`:** tabanda da olan c_namer adı (B3: birleştirici c_namer'ın kararını geçersiz
  kılmaz); kanal bu anahtara ad vermedi.
htop'ta bir `dwarf_ayrik` adı ikilide başka bir işlevin adıyla çakıştığı için yazılmadı (`collides_with_existing_function`;
yanlış değil, kapsam dışı kaldı). Birleştirici kararlarının hepsi tek kaynaklı (`sources = [dwarf_ayrik]`); köken
kaydında güven `null` (`UNMEASURED_SOURCES`), etiket yok (`etiketsiz`).

### Ad hattı kapısı (`ad_bagi_olc.py`, taban3 ↔ açık; `ad_bagi/ozet/`)

- değişen işlev adı **436** (kanalın yazdığı adlar; beklenen);
- yeni kanal ateşlemesi: `dwarf_ayrik` (434 ad koda);
- işlev adında doğru → yanlış **0** (`urun_olc karsilastir`: kaybedilen doğru 0);
- yapısal bağ (parametre / yerel): kaydı **0**; düştü 5 / 18 / 43, eklendi 3 / 2 / 1, adı değişti 0 / 0 / 15
  (cat / tree / htop; işlev adı değişince adlandırıcının bağlamı değişiyor);
- doğruluk (DIE başına; yalnız cat — tree'de araç `pcode` okuyamadı, `TypeError`; ölçülmedi): tam doğru 10 → 10,
  doğru → yanlış 0; gevşek doğru 13 → 12 (1 doğru → ad yok).

## Bulgular (kanalın dışında; bu paketin dosyası değil)

- **B1 — `DwarfExtractor` dwz ortak dosyasını okumuyor.** Debian'ın dwz'li dbgsym dosyalarında (coreutils, zstd,
  redis-tools) `DW_FORM_GNU_strp_alt` / `DW_FORM_GNU_ref_alt` ile ortak dosyaya (`usr/lib/debug/.dwz/<üçlü>/<paket>.debug`)
  giden adlar boş geliyor (`DW_AT_name ()`); cat'te adresli DWARF işlevi 0 / 110. Kanal bu yüzden `.symtab`'ı birincil
  okur. DWARF'tan parametre / yerel adı okuyacak sonraki iş (ör. tip / yerel ad kanalı) ortak dosyayı da yüklemeli
  (`dwarfdump`'ın `--dwz`'si yok; `.gnu_debugaltlink`'in build-id'siyle ortak dosya bulunup birlikte okunmalı).
- **B2 — `DwarfExtractor`'ın süre sınırı akış kipinde uygulanmıyor** (`timeout` alanı yalnız günlükte; `Popen`
  bekleme sınırı yok). Kanal DWARF'ı ayrı iş parçacığında 60 sn sınırla bekler; sınır aşılırsa `.symtab` adlarıyla
  sürer (sayaç `dwarf_durum`), ama `dwarfdump` süreci arka planda kendi bitene dek yaşar. Onarım `dwarf_extractor.py`
  sahibinin işi.
- **B3 — c_namer'ın kararı ayrık .debug adını geçersiz kılıyor.** Birleştirici c_namer'ın ad verdiği anahtarı
  yeniden puanlamaz (P13a); aynı derlemenin `.debug`'ı varken bile c_namer'ın `string_context` / ön ad kararı kalır
  (htop'ta tabandaki 1 yanlış `oz_ad` adı açık kolda da kalır). Aynı derlemenin hata ayıklama adının c_namer'ın
  tahmininden önce gelmesi birleştiricinin kural değişikliği ister (bu paketin yazabileceği satırların dışında);
  öneri olarak kayıtlı.
- **B4 — sayaçlar yineleme başına birikiyor.** `stats["naming_channels"]["dwarf_ayrik"]`'teki `tuttu` / `aday` iki
  yinelemenin toplamı (cat: 204 = 2 × 102); künye (build-id, dosya) son yinelemenin.

## Bayrak kapalı: S8 bayt eşitliği (`scripts/arge/hiz/s8_esitlik.py`; `ozet/s8_esitlik.{json,md}`)

`ANA/s8_taban_e5205d18` ↔ `s8_KAPALI` (ayar dosyası yok): **8 / 8 ikili fark yok** (JSON 0 / 25, `.c` 0 / 296 … 0 / 2 821,
ad haritası 0 / 3; H3 / H4 süre kaydı 8 / 8). Koşular 11:44–12:32, yük 8–25 / 14 çekirdek (yük altında; süre kabulü
yok). Ürün kodu koşu sırasında değişti (kuyruk beklerken onarımlar commit'lendi); ikili başına HEAD: cat `17fe18d5`,
sort `d199a3df`, tree ve sqlite3 `d8b4e8ab` kodu, htop / tmux / zstd / mac tmux `e3b95cc6` kodu. Aradaki farklar
bayrak kapalıyken çalışmayan satırlarda (`_add_separate_debug`, `ayrik_debug.py` yalnız bayrak açıkken yüklenir,
`_add_resolved`'ın yeni parametresi öntanımda kapalı); her koşu ayrıca tabanla bayt eşit. cat `d8b4e8ab` koduyla
ikinci kez (`s8_KAPALISON`): fark yok.

Ürün koşu süresi (yük altında, karşılaştırma için değil): açık ↔ kapalı aynı pencerede cat 55,6 ↔ 47,9 / 45,9 sn,
tree 59,9 ↔ 56,4, htop 83,5 ↔ 89,5. Kanalın kendi okuma süresi 0,05–0,15 sn.

## Ön kayıt hükümleri

| # | Beklenen | Ölçülen | Hüküm |
|---|---|---|---|
| H1 | ürün kolu `dwarf_ayrik` yanlış 0 | 1 / 434 (tree; ad çakışma eki `_2`; adres bağlama hatası 0) | **tutmadı** (öngörülen sınıf) |
| H2 | kapalı: S8 8 / 8 bayt eşit | **8 / 8** (JSON, `.c`, ad haritası; aşağıda) | **tuttu** |
| H3 | yanlış build-id: ad 0, `hata` / `build_id_uyusmuyor` | S8 7 / 7 ve 117 / 117 ikilide 0 aday, hepsi `hata` / `build_id_uyusmuyor` | **tuttu** |
| H4 | açık kolda tam ad kapsamı %90–%99 | %100 / %99,1 / %99,5 | **tuttu** (alt sınır; cat aralığın üstünde) |
| H5 | kapalı → açık artış ≥ 30 puan (aralık 30–80) | +90,5 / +98,2 / +99,5 puan | **tuttu** (aralığın üstünde) |
| H6 | ölçüm kolu aday yanlış 0 | ilk koşu 30 (22 ölçüm betiği, 7 alt çizgi soyma, 1 belirsiz anahtar); onarımlardan sonra **0 / 4 124** | **ilk ölçümde tutmadı**; iki ürün kusuru onarıldı (`d199a3df`, `d8b4e8ab`) |
| H7 | ölçüm kolu kapsam ≥ %99 | 4 100 / 4 102 (%99,95) | **tuttu** |
| H8 | build-id eşleşmesi ürün 3 / 3, ölçüm 7 / 7 | 3 / 3, 7 / 7 (117 / 117) | **tuttu** |
| H9 | okuma < 2 sn / ikili | en çok 0,99 sn (117 ikili; yük altında) | **tuttu** |
| mutant | ≥ 8, hepsi ölür | 18 / 18 (`e3b95cc6`) | **tuttu** |

Ek ölçüm (ön kayıtta yoktu; planın 116 ELF'lik oynatması): 20 921 / 20 921 (alt 0,9998), kapsam %99,91; ilk koşuda
10 kaplama simgesi yanlışı (`e3b95cc6` ile onarıldı).

## Öntanım için öneri

- **Bu pakette `enable_separate_debug_naming` öntanımı `False` kalır** (gönderim hükmü 3; yama yalnız ETKİSİZ kaydını
  kaldırır).
- A-14 açısından: aynı derlemenin `.debug`'ı verildiğinde kanalın kesinliği 6 bağımsız programda (coreutils, tree,
  sqlite3, htop, tmux, zstd; 117 ikilide redis-tools ve openssl de) ikili başına Wilson alt 0,964–0,998, havuz
  0,9991 (117 ikilide 0,9998); ürün kolunda üç programda
  433 / 434 (alt 0,987). Ölçüm döngüseldir (GT aynı dosya), yani doğrulanan şey adres bağlaması ve boru hattıdır;
  aynı derlemenin simgesinin doğru ad olduğu tanım gereğidir.
- Öneri (karar Berke'nin): **dizin verildiyse aç.** Kanal `debug_file_dirs` boşken hiçbir şey yapmaz (`veri_yok`);
  analist dizin verdiyse niyet açıktır (PDB kanalının "sembol varsa kullan" kuralıyla aynı gerekçe). Ölçüm kollarında
  `debug_file_dirs` verilmediği sürece GT sızıntısı yok; ölçüm koşucuları (`urun_kos`) dizin vermiyor.
- Açılmadan önce düşünülecek: B3 (c_namer'ın tahmini aynı derlemenin adının önünde kalıyor), aynı adlı statik
  işlevlerde `_2` eki (tam eşitlikte yanlış sayılır).

## Riskler

- `.debug` güvenilmez girdi: ayrıştırıcı saf Python ve sınır denetimli (kesik / bozuk dosya sınaması var); DWARF için
  `dwarfdump` alt süreci kullanılır (B2: süre sınırı yalnız beklemede).
- Analist çok büyük bir dizin verirse alt dizin ve düz tarama en çok 4 096'şar girdi dener; daha büyük ağaçta dosya
  bulunmayabilir (`veri_yok`).
- Mach-O / PE için eşdeğeri yok (Homebrew şişesinde `.dSYM` yok; PDB var olan yol).
- Depo herkese açık: belgede ve commit iletilerinde birkaç açık kaynak işlev adı örnek olarak geçiyor (gnulib /
  libgcc); ad listesi, GT dökümü ya da üçüncü taraf ikili commit'lenmedi.

## Kalan (bu pakette yapılmadı)

- `ad_bagi_olc.py dogruluk` yalnız cat'te sonuç verdi; tree'de araç `pcode` okuyamadı (`TypeError`, bağlı taban
  görünümünde); htop ölçülmedi.
- Planın nüfus tanımıyla (OLGU, 18 229) 116 ELF kapsamı kurulmadı; oynatma kendi paydasıyla (20 481) raporlandı.
- 119 koşuda süre artışı (planın (d) maddesi) ölçülmedi; yalnız kanalın okuma süresi ve üç ikilinin yük altındaki
  ürün süresi var.
- B1–B4 bulguları başka dosyaların sahiplerine; B3 (c_namer önceliği) birleştirici kuralı ister.

## Kapanış ve temizlik

- Koşu kökünde `ozet/` dışındaki ara ürünler silindi: `s8_ACIK` (152 MB), `s8_ACIK2`, `s8_ACIK3` (23 MB), `s8_ACIK4`
  (154 MB), `s8_KAPALI` (790 MB), `s8_KAPALISON` (22 MB), `taban3/` (yalnız bağlar), `ad_bagi/` (özetleri
  `ozet/ad_bagi/`'de). Kalan `ozet/` 2,2 MB: özet JSON / MD'ler, günlükler, künyeler (`ozet/kunye/<kol>/`), betikler
  (`ozet/betik/`). Oturum scratchpad'indeki kopyalar (mutasyon kopyaları, yamalı kopya; 83 MB, APFS klonu) silindi.
  `diskutil` dolu alan 708,2 GB (silmeden önce) → 704,9 GB (sonra; başka ajanlar da yazıyor).
- Worktree'deki veri bağları (`vendor`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`,
  `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`) izlenmeyen dosya olarak bırakıldı.
- Arka planda süreç yok.

## PAKET BİTTİ
