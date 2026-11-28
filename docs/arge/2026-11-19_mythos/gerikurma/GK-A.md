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

Sıra notu: gönderimdeki sıra "araç + testler + mutasyon → H1". Süre yüzünden H1 koşusu testlerle eşzamanlı başlatıldı; koşu dondurulmuş araçla ve K0'dan sonra. Testler araçta sayıyı değiştiren bir kusur bulursa H1 yeniden koşulur ve burada yazılır.
