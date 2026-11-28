# GK-A — derlenebilirlik ölçüm aracı, taban ve "geriye gitme yok" kapısı (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKA.md`; tanım `GERI_KURMA_TASARIM.md` §8.1; koşullar `ORTAK_D1.md` §8. Sert son 2026-11-28 15:30.

## Ortam

- Dal `worktree-agent-a7ca15b7c981d156c`; `git merge --ff-only main` → `8083d079` (12:35).
- `python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si (komutlar worktree kökünden).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKA/` (özet `ozet/`).
- `uptime` 12:40: yük ortalaması 5,76 / 6,01 / 4,85 (GK-B ve GK-C de çalışıyor: bütün süreler "yük altında"). Disk boş 174 GiB.

## Ön kayıt

- `GK-A_on_kayit.md`, commit `205e4ef9` (ölçümden önce).

## Kalem 1–6: araç (`scripts/measurement/gk_derlenebilirlik.py`, commit `2a19aef3`, sha256 `180069b7ae39c360…`)

- (1) GK-0 betiğinin ölçüm çekirdeği (tanı ayrıştırma, sınıflar, ad aileleri, işlev sezgiseli, özet alanları) kopyalandı; arge betiği değişmedi, içe aktarılmıyor. `read_text`'in evrensel satır sonu çevirisi aynen korundu.
- (2) `--uclu ana|hedef` (yan yana, aynı koşuda): hedef üçlüsü `report.json`'dan. **Bulgu:** `report.json`'da yapılandırılmış mimari alanı yok. Biçim `identify.stats.target_type`'tan; mimari evrensel ikilide `static.stats.universal_slice`'tan, öbürlerinde yalnız anti-debug özet metnindeki `(elf/arm64:` künyesinden çıkıyor (serbest metin; kırılgan). `--hedef ETİKET=ÜÇLÜ` elle verilebilir; ikisi de yoksa o kip "hedef bilinmiyor" der, sayı üretmez. GK-I için not: rapora yapılandırılmış `mimari` alanı.
- (3) `--nesne`: `-c -o <koşu kökü>/nesne/…`; B1 = hata 0 + nesne üretildi + dosyadaki her tanımın simgesi `/usr/bin/nm --defined-only`'de `T`/`t` (Mach-O'da `_` önekli).
- (4) Adres anahtarı: `// Address:` satırları (küçük harf, baş sıfırsız onaltılık); adres satırı olmayan dosya `yol:<göreli yol>`. Dosya kaydında ayrıca dosyanın sha256'sı.
- (5) `definition_signatures` (worktree'nin `karadul.reconstruction.c_project_builder`'ı; yalnız içe aktarılır) ile dosya başına işlev sayısı; içe aktarılamazsa "ölçülmedi" (None).
- (6) `taban` (`gk_taban.json`: (çıktı | kip | üçlü kipi | sözdizimi/nesne) → adres → basamak + koşul künyesi) ve `karsilastir` (geriye gitme / kayıp birim; çıkış kodu sözleşmesi ön kayıtta).
- Derleyici yoksa `olc` ve `karsilastir` "derleyici yok" der, 3 döner, hiçbir özet yazmaz.

## K0 — küçük sınama (A-42), 12:45

debian/cat (109 dosya), ana makine üçlüsü, yeni araç ↔ GK-0 betiği (bugün yeniden koşuldu) ↔ GK-0'nun 24 Kasım çıktısı (`GK0/urun_s8`, `GK0/onsoz`):

| Kip | dosya kümesi / sırası | bütün sayım alanları aynı | saklanan hata kayıtları (ilk 400) aynı |
|---|---|---|---|
| ürün, yeni ↔ eski betik | aynı / aynı | 109 / 109 | 109 / 109 |
| önsöz, yeni ↔ eski betik | aynı / aynı | 109 / 109 | 109 / 109 |
| ürün, yeni ↔ 24 Kasım | aynı / aynı | 109 / 109 | 109 / 109 |
| önsöz, yeni ↔ 24 Kasım | aynı / aynı | 109 / 109 | 109 / 109 |

Süre: her koşu 1–4 sn (yük 6,8–7,0). Beklenti tuttu → büyük ölçüme geçildi. Aynı sınamada hedef üçlüsü cat'te: ürün kipinde SDK çakışması 218 → 0 hata, önsöz kipinde 6 → 0; nesne kipinde 5 / 5 dosya nesne verdi, 5 / 5 simge tanımlı (ELF aarch64 yeniden yerleştirilebilir nesne).

## Büyük ölçüm (12:50'de arka planda başladı)

`GKA/kos_h1.sh`: dondurulmuş kopya `GKA/arac/gk_derlenebilirlik.py` (sha256 depodakiyle aynı: `180069b7…`; mutasyon koşusu depodaki dosyayı değiştirdiğinde ölçüm etkilenmesin diye). Sıra: önsöz 9 çıktı (ana + hedef) → ürün S8 8 çıktı (ana + hedef) → ürün Ollama örneklemi 1 000 (ana + hedef) → nesne kipi önsöz 9 çıktı (hedef) → `s8_taban_ed28e36b` önsöz (ana + hedef) ve ürün (ana). TAHMİN bitiş 14:15–14:30 (yük altında; GK-0'nun ölçümü ürün S8 ≈ 17 dk, Ollama örneklemi ≈ 8 dk sürmüştü, burada iki üçlü).

## Kalem 7: testler ve mutasyon (commit `32b564cf`)

- `tests/test_gk_derlenebilirlik.py`: 43 test, 8,9 sn (yük altında). Çekirdeğin GK-0 betiğiyle aynılığı (önsöz metni, bayraklar, sınıf ve ad ailesi kalıpları, işlev sezgiselinin `c_project_builder.py` üstünde aynı çıktısı, örneklem karıştırması); 15 yapay C dosyası (her hata sınıfına bir örnek + başlıktan gelen hata + geçen dosya); G kipi; B0; hedef üçlüsü ve `-ffreestanding`; hedef bilinmiyorsa sayı yok; nesne kipi + `nm` simge denetimi (ELF ve Mach-O); salt okunur kılınmış kopyada koşu (sha256 önce = sonra); taban + `karsilastir` çıkış kodları 0 / 1 / 2 / 3; derleyici yokken 3 ve özet yazılmaz; gerçek cat çıktısında GK-0'nun 24 Kasım kayıtlarıyla dosya dosya eşitlik (ürün + önsöz; kök yoksa atlanır). clang yoksa derleyici isteyen testler `derleyici yok` gerekçesiyle atlanır.
- `scripts/measurement/mutation_specs_gk_a.json`: 13 mutant, **13 öldü**, 0 sağ, 0 hata (`GKA/mutasyon.log`); `git diff` temiz, araç sha256 değişmedi. Bu paket var olan ürün dosyasına dokunmadığı için eski mutasyon tanımı yeniden koşulmadı.

## H3 — işlev sayısı (önsöz koşusu, 9 çıktının bütün dosyaları; `GKA/ozet/h3.md`)

| Çıktı | dosya | sezgisel | `definition_signatures` | fark | oran | sayısı farklı dosya |
|---|---|---|---|---|---|---|
| debian/cat | 109 | 296 | 296 | 0 | %0,00 | 0 |
| debian/sort | 247 | 625 | 625 | 0 | %0,00 | 0 |
| debian/tree | 120 | 250 | 250 | 0 | %0,00 | 0 |
| debian/htop | 613 | 1 148 | 1 148 | 0 | %0,00 | 0 |
| debian/sqlite3 | 434 | 1 144 | 1 144 | 0 | %0,00 | 0 |
| debian/zstd | 1 089 | 1 444 | 1 444 | 0 | %0,00 | 0 |
| debian/tmux | 1 925 | 2 588 | 2 588 | 0 | %0,00 | 0 |
| mac/tmux | 2 590 | 2 821 | 2 821 | 0 | %0,00 | 0 |
| mac/Ollama | 13 159 | 13 554 | 13 553 | +1 | %0,01 | 1 |

**H3 tuttu** (≤ %2, 9 / 9). Tek fark Ollama'da bir içe aktarım taslağı dosyasında (`src/import_thunks/import_thunks_part3.c`, 79 ↔ 78): sezgisel bir gövde fazla sayıyor; nedeni ayrılmadı (iki ayrıştırıcının dizgi / karakter sabiti işleyişi farklı; TAHMİN). §1.4'teki "`#include` satırı sayısı = sezgisel sayım (9 / 9)" bulgusuyla birlikte: S8'in 8 çıktısında üç sayım birebir aynı.

## Y3 — salt okunur girdi kopyası (kabul sınaması; `GKA/salt_okunur/`)

Gerçek cat çıktısının (`s8_taban_534e252b/debian/coreutils/cat/out/src` + `report.json`) kopyası `chmod -R a-w` ile salt okunur kılındı (gerçek köklerin izinlerine dokunulmadı). Araç kopyada üç kez koştu: ürün kipi (ana + hedef), önsöz + nesne kipi (ana + hedef), çıktı dizini girdinin içinde (beklenen ret). Sonuç: ilk ikisi 0 ile bitti (109 / 109 dosya; nesne kipinde iki üçlüde de 5 nesne, 5 / 5 simge), üçüncüsü 2 ile reddetti; kopyanın 139 dosyasının sha256'sı ve 163 girdinin dosya listesi + izinleri önce = sonra. **Y3 tuttu.**

## Tam takım

- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`, worktree kökünden, HEAD `7fa21a7d` (araç, testler ve mutasyon tanımı commit'li; sonrasında yalnız belge), ORTAK_D1 §6'daki geçici bağlarla (`vendor`, `sigs`, `scripts/node_modules`, `signatures_homebrew*.json`, `sigs_macos_system.json`, `signatures.lmdb`; commit'lenmedi, sonda kaldırıldı).
- **11 545 geçti / 28 atlandı / 0 kaldı** (152 seçilmedi; 712 sn, **yük altında**: başta 6,88 / 8,57 / 7,31, sonda 10,41 / 11,40 / 9,81; ölçüm koşusu ve iki ajan eşzamanlı). Beklenen 11 502 + bu paketin 43 testi = 11 545: birebir. Atlanan sayısı tabanla aynı (28): bu paketin testlerinin hiçbiri atlanmadı (clang var).
- Günlük `GKA/tam_takim.log`, künye `GKA/tam_takim_kunye.txt`.

## Kapı (kalem 6'nın karşılaştırma kipi): komut ve çıkış kodu sözleşmesi

Bu pakette tam takıma **bağlanmadı** (gönderim hüküm 6; taban GK-B ile değişecek). Bağlama GK-B main'e girdikten sonra ana oturumun işi.

1. Yeni ürün çıktısını (ya da yeniden oynatmayı) aynı 9 kökle ölç (bu paketin `GKA/kos_h1.sh`'sindeki `olc` çağrıları; kök yolları yeni çıktınınkiler):
   `python scripts/measurement/gk_derlenebilirlik.py olc --kok <etiket>=<…/out/src> … --cikti <kök> [--onsoz] --uclu ana --uclu hedef --is 4 --ad <ad>`
2. Karşılaştır:
   `python scripts/measurement/gk_derlenebilirlik.py karsilastir --taban ~/karadul_olcum/runs/dalga1-2026-11-23/GKA/ozet/gk_taban.json --olcum <kök>/ozet/<ad>.json [--olcum …] [--yalniz '<etiket>|<kip>|<üçlü kipi>|<sozdizimi|nesne>' …] [--rapor <json>]`
3. Çıkış kodu: **0** geriye gitme yok (tabanda B0 / B1 olan her birim yeni ölçümde aynı ya da üst basamakta) · **1** geriye gitme var (birim adresiyle ve `eski → yeni` basamakla basılır; tabanda B0 / B1 olup yeni ölçümde hiç bulunmayan adres de "kayıp" olarak geriye gitmedir) · **2** kullanım ya da girdi hatası (taban okunamadı; tabandaki bir (çıktı, kip, üçlü) yeni ölçümde yok; derleyici sürümü, temel / tanı bayrakları, ek bayraklar, önsöz metni ya da üçlü tabanınkinden farklı → karşılaştırılamaz) · **3** derleyici yok (hiçbir sayı üretilmez).
4. Birim anahtarı adrestir (`adr:<onaltılık>`); ÇA dosya adlarını değiştirince taban bozulmaz. Adres satırı olmayan dosya `yol:` anahtarıyla girer (bugün S8'de ve Ollama'da 0 dosya; aşağıda).
5. Kip / üçlü anahtarın parçasıdır: GK-C'nin `-include` önsözüyle yapılan ölçüm (ek bayrak farklı) bu tabana karşı 2 döner; kendi tabanı gerekir.

Sıra notu: gönderimdeki sıra "araç + testler + mutasyon → H1". Süre yüzünden H1 koşusu testlerle eşzamanlı başlatıldı; koşu dondurulmuş araçla ve K0'dan sonra. Testler araçta sayıyı değiştiren bir kusur bulursa H1 yeniden koşulur ve burada yazılır.
