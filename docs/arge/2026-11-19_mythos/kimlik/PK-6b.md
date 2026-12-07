# PK-6b — sürüm merdiveninde çapalı kanalın kesinliği (ilerleme)

- Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK6b.md`. Ortak brif: `docs/arge/2026-11-23_dalga1/ORTAK.md`.
- Ajan: Opus 5.5. Başlangıç 2026-12-07 12:30. Dal `worktree-agent-ad7bac5c71c9fbc2f`; taban main `b7a95977`
  (`git merge --ff-only main`; ürün kodu `6e0d919d` ile aynı).
- Sert son **15:45**. Kip: yalnız ölçüm; ürün koduna (`karadul/`) dokunulmaz.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK6b/` (Ghidra koşuları `kosu/`, ölçüm `olcum/`, özetler `ozet/`).
  Dalga 0'ın kökü (`runs/dalga0-2026-11-20/KIMLIK/`) ve `n2_tabaka/` salt okunur.
- Ürün ağacı: `~/karadul_olcum/urun-6e0d919d` (bugünkü main'in ürün kodu), `--stage static`, capa kapalı ayar
  (Dalga 0'ın `capa_kapali.yaml`'ı; içerik `binary_reconstruction: {enable_capa: false}`).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 0 Okuma, ilerleme dosyası | bitti (12:33) | `c1a6e8cb` |
| 1 Ön kayıt `PK-6b_on_kayit.md` | bitti (12:34; yeni koşudan önce) | `7d46eb34` |
| 2 Sürücü kök / paket parametresi (`d0_veri`, `d0_kos`) | bitti | `14201ed8` |
| 3 Hüküm 1: küçük sınama (`tabB12/tree/tree` yeniden koşu, Dalga 0 ile eşitlik) | bitti: **eşit** (8 yön × nokta, 3 aşama × 6 alan; yükleyici 129 / 106); ek: beş çiftin beşi eşit | `3e46bac9`, `27e12ad7` |
| 4 Eksik koşular (33 + 2) ve Dalga 0'ın 5 çiftinin bugünkü ağaçla yeniden koşusu | **bitti (14:39): 40 / 40 `tamam`** (beş zincir A–E, kesişmez) | `f4957835` |
| 5 Hüküm 3: grup hükümleri (`derleyici_surumu`, `mimari`) | bitti: `derleyici_surumu` 38 / 38 hat hedefi (0,957); `mimari` 19 / 19 hat hedefi (0,997) | `10116a8b`, (son commit) |
| 6 Hüküm 4: sürüm uzaklığı ↔ kesinlik, `surum.py` okuma kapsamı (`merdiven_olc.py`) | bitti: ρ = +0,39 [−0,15, 0,75] kararsız (beklenen yön çıkmadı); okuma 14 / 38 | (son commit) |
| 7 Hüküm 5: güven satırları önerisi | bitti: dizgi ve yayılım A-14'ü (aynı platform) iki okumada sağlıyor; yama bırakılmadı | (son commit) |
| 8 Sınamalar, mutasyon, tam takım | sınama 42 geçti; mutant 11 / 11 öldü; **tam takım 13 798 geçti / 73 atlandı / 0 kaldı** (`036991bf`) | `63230dee`, `c29c8e56` |

## Hüküm 1 — küçük sınama (12:35–12:40)

- Koşu: `tabB12/tree/tree`, ürün `~/karadul_olcum/urun-6e0d919d` (`d0_kos.py --paket PK6b --agac … --ayar
  ozet/capa_kapali.yaml`; kuyrukta 12:35:03 → 12:37:00 bekleme 117 sn, Ghidra + statik 18 sn, yük 9,6).
- Ölçüm: `KIMLIK_D0_KOK=<kök> d0_olc.py hepsi --grup derleyici_surumu_d12 --etiket kucuk_d12 --kismi` (yalnız bu çift
  hazırdı) → `olcum/yayilim_kucuk_d12.json`. Karşılaştırma: `merdiven_olc.py esitlik --eski <Dalga 0>/olcum/
  yayilim_derleyici_surumu_d12.json --yeni … --cift tabB12/tree/tree` → `ozet/hukum1_esitlik.json`.
- **Sonuç: eşit.** İki yön × dört nokta = 8 satırın her birinde `toplam` / `capa_dizgi` / `yayilim` × `nufus`,
  `tavan`, `dogru`, `yanlis`, `adsiz`, `hukumsuz` birebir aynı (ör. `kural` ileri 69 / 2, nüfus 106; geri 69 / 2,
  nüfus 110; `tutucu_v2` 88 / 1). Sorgu tarafının yükleyici sayıları aynı: fonksiyon 129, nüfus 106.
- Ölçümün okumadığı / ölçümü değiştirmeyen farklar (yazılması istendiği için): `static/` altında 10 dosya bayt eşit
  (`ghidra_functions.json`, `ghidra_strings.json`, `ghidra_cfg.json`, `ghidra_types.json`, `ghidra_function_id.json`,
  `symbols.json`, `strings_raw.json`, `lief_analysis.json`, `intelligence_report.json`, `ghidra_combined_results.json`);
  farklı olanlar: `ghidra_call_graph.json` / `ghidra_xrefs.json` / `ghidra_decompiled.json` (çağıran listelerinin
  SIRASI; küme aynı — ölçüm sayıları aynı), `ghidra_pcode.json` / `ghidra_decompiled.json` / `ghidra_status.json`
  (mutlak yol, süre; `ghidra_status`'ta yeni alanlar `adim_sureleri`, `analysis`, `decompile_parcalari`), yeni dosya
  `ghidra_data.json` (yalnız yeni ağaçta; yükleyici okumuyor). BSim önbelleği ve `ghidra_log.txt` farklı.
- Karar: **devam.** Dalga 0'ın öbür dört çifti de bugünkü ağaçla koşuluyor (iş listesinin başında; aynı karşılaştırma
  ek olarak yapılacak). `mimari` için Dalga 0'ın 17 `tabA` koşusu kendi köküme APFS klonuyla alındı
  (`kosu/tabA/KLON_DALGA0.txt`; ürün b6aceb9, ilk 28 koşu capa öntanımla); eksik iki çift (openssl, zstd) bugünkü
  ağaçla koşuluyor. Bu karışım hüküm 1'in eşitliğine dayanır.
- İş listesi `ozet/isler_a.txt` (40 satır; genişlik önce, küçükten büyüğe), sürücü günlüğü `surucu_a.log`,
  koşu günlüğü `kos.jsonl`. Süre sınırı ikili başına 1 500 sn.

### Ek (bağlayıcı değil): Dalga 0'ın beş çiftinin hepsi (12:41–12:44)

- Dalga 0'ın öbür dört çifti bugünkü ağaçla koşuldu (`tabB24/tree` 15 sn, `tabB12/coreutils/[` 14, `tabB24/coreutils/[`
  14, `tabB12/sqlite3` 89; kuyruk beklemesi dahil). `d0_olc.py hepsi --grup derleyici_surumu --etiket ek_d0bes
  --kismi` → `merdiven_olc.py esitlik` çift başına (`ozet/hukum1_ek_*.json`): **beş çiftin beşi de eşit** (her biri
  8 yön × nokta satırı). Dolayısıyla 38 çiftin hepsi bugünkü ağaçtan; Dalga 0'ın beş çiftli sonucu (876 / 31) bu
  ağaçla birebir yeniden üretildi.

## Sürüm / derleyici envanteri (`ozet/envanter.json`; GT verisi, kesinlik değil)

| Program | Debian 13 (başvuru) | Debian 12 | U (D12) | Ubuntu 24.04 | U (U24) |
|---|---|---|---|---|---|
| tree | 2.2.1 | 2.1.0 | (0, 1, 1) | 2.1.1 | (0, 1, 0) |
| htop | 3.4.1 | 3.2.2 | (0, 2, 1) | 3.3.0 | (0, 1, 1) |
| sqlite3 | 3.46.1 | 3.40.1 | (0, 6, 0) | 3.45.1 | (0, 1, 0) |
| openssl | 3.5.7 | 3.0.22 | (0, 5, 15) | 3.0.13 | (0, 5, 6) |
| zstd | 1.5.7 | 1.5.4 | (0, 0, 3) | 1.5.5 | (0, 0, 2) |
| redis (cli, benchmark) | 8.0.2 | 7.0.15 | (1, 0, 13) | 7.0.15 | (1, 0, 13) |
| tmux | 3.5a | 3.3a | (0, 2, 0) | 3.4 | (0, 1, 0) |
| coreutils (11 ikili) | 9.7 | 9.1 | (0, 6, 0) | 9.4 | (0, 3, 0) |

- Derleyici (38 / 38 okundu; ikililerin `.comment`'i Debian'da soyulmuş → build-id ile `-dbgsym` dosyasının
  `.comment`'i): Debian 12 GCC 12.2.0 (19 / 19), Ubuntu 24.04 GCC 13.3.0 (17) ve 13.2.0 (2), Debian 13 GCC 14.2.0
  (19 / 19). Debian 13 amd64 (tabaka A) her programda arm64 ile aynı kaynak sürümü.
- `surum.py` okuma (ara sınama, bayt girdisi): 38 sorgu ikilisinin 14'ü, 19 başvurunun 7'si doğru; yanlış 0.
  Çift düzeyinde uzaklığı hesaplanabilen **14 / 38** (tree, htop, openssl, zstd, coreutils'in bir kısmı). Son sayım
  (Ghidra dökümü dahil) koşular bitince.

## Bekleme (12:46)

- Şu an Ghidra kuyruğunu bekliyorum: sürücü (`d0_kos.py`, tek çağrı zinciri, ikili başına ayrı kuyruk çağrısı)
  40 işin 6'sını bitirdi (`tabB12/tree`, `tabB24/tree`, `tabB12/coreutils/[`, `tabB24/coreutils/[`,
  `tabB12/sqlite3`, `tabB24/sqlite3`); kalan 34. Kuyruk beklemesi iş başına ~1–2,5 dk (S2c, GKE5b, ANA ile paylaşım),
  yük 7–10. **TAHMİNİ bitiş 14:00–14:40** (yük altında). Bu arada ara veriyle betikler sınandı
  (`merdiven`, `guven`, `okuma` alt komutları ve rapor tabloları); hükümler koşular bitince.
- Ara ölçüm (6 / 38 çift, KISMİ, keşif; hüküm değil): havuz `kural` 1 272 / 33 = 0,975, zayıf yön alt 0,956.
- Klon denetimi (12:48): kendi kökümdeki 17 `tabA` klonuyla `d0_olc.py hepsi --grup mimari --etiket mimari_klon17
  --kismi` → `kural` 6 146 / 4, `tutucu` 5 920 / 2, kapsam %77,2 — Dalga 0'ın `hukum_mimari_ara`'sıyla birebir.
- Tam takım arka planda başladı (12:47, commit `036991bf`; günlük `ozet/tam_takim.log`); bundan sonra değişecek
  dosyalar belge ve gerekirse `merdiven_olc.py` (yalnız kendi sınama dosyası içe aktarır; değişirse o dosya yeniden koşulur).

## Bekleme (12:55) — ikinci sürücü

- Kuyruk kalabalıklaştı (GKE5b iki yuvada tam koşu; S2c, T3 sırada; altı bilet). `tabB24/htop` 12:46:44'ten beri
  sırada. Tek zincirle 33 işin iş başına ~5 dk beklemeyle 15:40'ı bulması olası → **ikinci sürücü** açıldı:
  `ozet/isler_b.txt` (14 coreutils işi A listesinden taşındı; A ile kesişmez, 40 iş tekil denetlendi), günlük
  `surucu_b.log`. Her ikili yine ayrı kuyruk çağrısı; aynı anda en çok iki biletim olur.
- TAHMİNİ bitiş 14:15–15:00 (yük 8–10). 15:00'te bitmeyen işler varsa hükümler `--kismi` ile hazırlanır.

## Tam takım (12:45:53–12:58:54, commit `036991bf`, yük 6,7–7,6 altında)

- `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (worktree kökü, ORTAK §2'nin yedi veri bağı
  kurulu): **13 798 geçti / 73 atlandı / 0 kaldı** (152 seçim dışı; 779 sn). Günlük `ozet/tam_takim.log`.
  Bu commit'ten sonra değişen dosyalar belge ve (gerekirse) `merdiven_olc.py`; ürün kodu değişmedi.

## Bekleme (13:15) — üçüncü sürücü

- Kuyrukta 13 bilet (ANA, S2c iki zincir, R1K iki zincir, T3, GKE5b, PK6b). Yuva süresi işlerimde kısa (`redis-cli`
  34 sn, coreutils ~15 sn) ama sıra beklemesi iş başına ~7 dk; 28 iş iki zincirle ~15:30'u bulur. Yuva süresi
  zincir sayısından bağımsız olduğu için (öbür paketlerin toplam beklemesi değişmez) küçük coreutils işleri üçüncü
  zincire ayrıldı: `ozet/isler_c.txt` (10 iş: A'dan sha1sum, chmod, df; B'den touch, stat), günlük `surucu_c.log`.
  Üç liste kesişmiyor (40 tekil iş). Aynı anda en çok üç biletim olur; büyük işler (tmux, openssl, zstd, tabA) yalnız
  A zincirinde.
- 13:15'te 12 / 40 iş bitti. TAHMİNİ bitiş 14:30–15:10. 15:00'te bitmeyen iş varsa hükümler `--kismi` ile verilir.

## Ara durum (13:38)

- 16 / 40 koşu bitti (`tabB12/coreutils/printenv` 13:16 → 13:36: 20 dk sıra). Kuyrukta yuvalardan biri uzun tam
  koşularla (GKE5b) tutuluyor; iş başına sıra beklemesi 10–20 dk. Genişlik işleri (`tabB12/tmux` sırada, `tabB12/openssl`,
  `tabB24/openssl` sırada, `tabB24/tmux`, `tabB12/zstd`, `tabA/openssl`, `tabA/zstd` sırada) üç zincire yayıldı;
  coreutils kalanları ve `redis-benchmark` sonda. **Kesme saati 15:00**: o saatte bitmemiş koşu "kalan" olur,
  hükümler `--kismi` ile verilir.
- Ara ölçüm (15 çift, KISMİ, keşif — hüküm değil; `olcum/hukum_ara2*`): havuz `kural` 2 561 / 123 = 0,954, zayıf yön
  alt 0,941. 11 birimde Spearman ρ = +0,29 [−0,39, 0,77] (ön kayıtta beklenen yön negatifti).
- 14:01: 21 / 40 koşu bitti. Genişlikten kalan yalnız `tabB12/zstd` (B, sırada) ve `mimari`'nin `tabA/openssl`'i
  (A, sırada); `tabA/zstd` 81 sn'de bitti (capa kapalı). Bekleyen: coreutils 15, `redis-benchmark` 2.
- 14:12: 24 / 40 koşu bitti; `derleyici_surumu`'nda 8 programın hepsi iki dağıtımda en az bir çiftle var; `mimari`
  19 / 19 tamam (`tabA/openssl` bugünkü ağaçla). `mimari` ölçümü arka planda (`--etiket mimari_son`, kısmi değil).
  Kalan 16 iş (coreutils 14, `redis-benchmark` 2) üç zincirde; A zinciri biterken yerine D zinciri açıldı
  (`ozet/isler_d.txt`; C'den chmod, df, `redis-benchmark` u24 taşındı; dört liste kesişmiyor, 40 tekil).
- Ara gözlem (ön kayıtta yok; betimsel): DWARF üretici dizgilerine göre Ubuntu 24.04 derlemelerinin çoğu **LTO'lu
  ve çerçeve işaretçili** (`GNU GIMPLE` birimi; `-mno-omit-leaf-frame-pointer`): coreutils, htop, sqlite3, tmux, tree,
  zstd; openssl ve redis-cli LTO'suz. Debian 12 ve 13 derlemelerinde LTO yok. `merdiven_olc` envanterine eklendi
  (`c29c8e56`); hükümde "ortak özellik" satırına girer.

## Hüküm 3a — `mimari` (19 / 19 çift; son hâl, 14:11)

- `KIMLIK_D0_KOK=<kök> d0_olc.py hepsi --grup mimari --etiket mimari_son` (kısmi değil) → `olcum/hukum_mimari_son.{md,json}`.
  17 çift Dalga 0 klonu (b6aceb9), `tabA/openssl` ve `tabA/zstd` bugünkü ağaç (6e0d919d; capa kapalı). `tabA/tmux`
  Dalga 0'da süre sınırına takılmıştı (capa adımı), Ghidra çıktısı `success`.
- `kural`: iki yön havuzu **8 377 / 14 = 0,998**, zayıf yön alt **0,997** → **(a) hat hedefi tuttu**; `tutucu` 8 091 / 6
  (alt 0,998). Program (`kural`, zayıf yön alt): coreutils 0,994, tmux 0,998, openssl 0,993, zstd 0,980, sqlite3 0,983,
  redis 0,976, htop 0,970, tree 0,955 → **8 / 8 hat hedefi**.
- **(b)** tek taraflı 0 / 14 yanlış (pay 0) → **destek buldu** (Dalga 0 kısmi: 4 yanlışla "sayı yetmedi"; değişen hüküm).
  Sınıflar: satır içi 3, komşu 3, aile 6, diğer 2.
- **(d)** desteklenmiyor (x86-64 yuvası okunmuyor; değişmedi). A-14 tekil: 3 649 / 7 ve 3 716 / 7 öğe (alt 0,996).
- Kısmi sonuçla kıyas (17 / 19 → 19 / 19): (a) aynı (hat hedefi; 6 / 6 → 8 / 8 program); **(b) "sayı yetmedi" →
  "destek buldu"**; (d) aynı.
- 14:28: 33 / 40 koşu bitti (`derleyici_surumu` 31 / 38). Kalan 7 coreutils işi (nice d12, users ×2, sha1sum d12,
  chmod d12, df ×2) üç zincirde sırada; TAHMİNİ bitiş 14:40–14:50. Son ölçüm betiği hazır
  (`ozet/betik/son_olcum.sh`: üç grup paralel `d0_olc`, sonra `merdiven_olc` envanter / okuma / merdiven / güven ve
  `rapor.py`). Kesme 15:00 (kalan olursa `--kismi`).

## Koşuların sonu (14:39)

- 40 / 40 koşu `tamam` (`kos.jsonl`; `HATA` 0, `ZAMAN_ASIMI` 0; tek `ZAMAN_ASIMI` işareti Dalga 0 klonu `tabA/tmux`).
  Kuyruk beklemesi dahil en uzun beş koşu 905–1 240 sn (bekleme ağırlıklı; Ghidra + statik süresi ikili başına
  14–90 sn, kuyruk günlüğü). Yük 7–14 (yük altında). `derleyici_surumu` **38 / 38**, `mimari` **19 / 19**.
- Son ölçüm: `ozet/betik/son_olcum.sh <worktree> <kök> son` (14:39–14:42; kısmi değil).

## Hüküm 3b — `derleyici_surumu` (38 / 38 çift; tam veri, 14:42)

Komut: `ozet/betik/son_olcum.sh` → `d0_olc.py hepsi --grup derleyici_surumu{,_d12,_u24} --etiket son{,_d12,_u24}`
(kısmi değil; PK-6 ön kaydının betik ve eşikleri aynen). Çıktılar `olcum/hukum_son*.{md,json}`, tablolar
`ozet/rapor_son.md`. **Ürün sayısı değil: araştırma betiğiyle (`esle.py` noktaları) ölçüm.**

| Satır | Nokta | iki yön havuzu | kapsam | zayıf yön alt | (a) | Dalga 0 kısmi (5 / 38) |
|---|---|---|---|---|---|---|
| **grup** | **kural** | **11 090 / 407 = 0,965** [0,961–0,968] | %60,5 | **0,957** | **hat hedefi tuttu** | 876 / 31 = 0,966; 0,944 ad yazabilir |
| grup | tutucu_v2 | 11 886 / 353 = 0,971 [0,968–0,974] | %64,8 | 0,965 | hat hedefi | 0,966 hat hedefi |
| Debian 12 | kural | 7 046 / 205 = 0,972 | %66,6 | 0,966 | hat hedefi | 0,956 hat hedefi |
| **Ubuntu 24.04** | kural | 4 044 / 202 = 0,952 | %52,1 | **0,939** | **ad yazabilir (A-2)** | 129 / 13; 0,815 kanıt satırı |
| Ubuntu 24.04 | tutucu_v2 | 4 426 / 170 = 0,963 | %57,1 | 0,952 | hat hedefi | 0,908 kanıt satırı |

Program düzeyi (`kural`, iki dağıtımın havuzu; zayıf yön Wilson alt): openssl 0,982, redis 0,977, sqlite3 0,973,
tmux 0,960 → hat hedefi; zstd 0,928 → ad yazabilir; **coreutils 0,883, tree 0,889, htop 0,876 → kanıt satırı**.
**Eşik (0,909) üstü 5 / 8 program, altı 3 / 8.** `tutucu_v2`'de tree 0,956 hat hedefi; coreutils 0,882, htop 0,896
kanıt satırı (üstü 6 / 8).

Dağıtım başına program (`kural`, zayıf yön alt): Debian 12 — openssl 0,976, tmux 0,975, redis 0,964, sqlite3 0,962,
zstd 0,955 hat hedefi; coreutils 0,907, tree 0,903, htop 0,831 kanıt satırı. Ubuntu 24.04 — openssl 0,976,
sqlite3 0,965, redis 0,960 hat hedefi; tmux 0,928, htop 0,917 ad yazabilir; zstd 0,844, tree 0,801, coreutils 0,776
kanıt satırı.

- **(b)** (bu grupta ön kayıtlı değil; bilgi): tek taraflı 179 / 407 = %44 (kararsız). Dağıtıma göre ayrışıyor:
  Debian 12 139 / 205 = %68 tek taraflı (satır içi 19); **Ubuntu 24.04 40 / 202 = %20 tek taraflı, satır içi
  95 / 202 = %47**.
- **(d)**: 8 programın 7'si tuttu; **coreutils tutmadı (kapsam artmadı: 1 367 / 129 → 1 361 / 129)**. Debian 12 alt
  satırında 8 / 8 tuttu; Ubuntu 24.04'te coreutils tutmadı.
- A-14 tekil düzey (`kural`): ileri 3 241 / 132 öğe (alt 0,954), geri 3 213 / 161 (alt 0,945).
- **Kısmi sonuçla kıyas (5 → 38 çift):** grup (a) **"ad yazabilir" → "hat hedefi tuttu"** (zayıf yön alt 0,944 →
  0,957); Ubuntu 24.04 alt satırı **"kanıt satırı" → "ad yazabilir"** (0,815 → 0,939); Debian 12 alt satırı aynı;
  program: sqlite3 hat hedefi, tree ve coreutils kanıt satırı (aynı); (d) tree, sqlite3 tuttu, coreutils tutmadı (aynı).
- Ön kayıt §4 TAHMİN'i (bağlayıcı değil): havuz `kural` 0,93–0,97 → 0,965 tuttu; zayıf yön alt 0,92–0,96 → 0,957
  tuttu; Ubuntu alt satırı 0,88–0,95 → kesinlik 0,952 (sınırın hemen üstü), zayıf yön alt 0,939 (içinde); program
  eşik altı 2–5 / 8 → 3 tuttu, ama "openssl, redis olası" tutmadı (ikisi en iyileri); `mimari` değişmedi → tuttu.

## Hüküm 4 — sürüm uzaklığı ↔ kesinlik (ön kayıt §2; `ozet/merdiven.json`, `ozet/envanter.json`)

| Program | Dağıtım | U | GCC | LTO | çift | doğru / yanlış | kesinlik | zayıf yön alt | (a) | uzaklık okunan çift (bayt) |
|---|---|---|---|---|---|---|---|---|---|---|
| zstd | Debian 12 | (0, 0, 3) | 12.2.0 | yok | 1 | 1 082 / 30 | 0,973 | 0,955 | hat hedefi | 1 / 1 |
| tree | Debian 12 | (0, 1, 1) | 12.2.0 | yok | 1 | 138 / 4 | 0,972 | 0,903 | kanıt satırı | 1 / 1 |
| tmux | Debian 12 | (0, 2, 0) | 12.2.0 | yok | 1 | 2 804 / 48 | 0,983 | 0,975 | hat hedefi | 0 / 1 |
| htop | Debian 12 | (0, 2, 1) | 12.2.0 | yok | 1 | 248 / 27 | 0,902 | 0,831 | kanıt satırı | 1 / 1 |
| openssl | Debian 12 | (0, 5, 15) | 12.2.0 | yok | 1 | 855 / 8 | 0,991 | 0,976 | hat hedefi | 1 / 1 |
| coreutils | Debian 12 | (0, 6, 0) | 12.2.0 | yok | 11 | 1 056 / 78 | 0,931 | 0,907 | kanıt satırı | 3 / 11 |
| sqlite3 | Debian 12 | (0, 6, 0) | 12.2.0 | yok | 1 | 531 / 8 | 0,985 | 0,962 | hat hedefi | 0 / 1 |
| redis | Debian 12 | (1, 0, 13) | 12.2.0 | yok | 2 | 332 / 2 | 0,994 | 0,964 | hat hedefi | 0 / 2 |
| zstd | Ubuntu 24.04 | (0, 0, 2) | 13.2.0 | var | 1 | 366 / 39 | 0,904 | 0,844 | kanıt satırı | 1 / 1 |
| sqlite3 | Ubuntu 24.04 | (0, 1, 0) | 13.3.0 | var | 1 | 396 / 2 | 0,995 | 0,965 | hat hedefi | 0 / 1 |
| tmux | Ubuntu 24.04 | (0, 1, 0) | 13.3.0 | var | 1 | 1 536 / 87 | 0,946 | 0,928 | ad yazabilir | 0 / 1 |
| tree | Ubuntu 24.04 | (0, 1, 0) | 13.3.0 | var | 1 | 99 / 10 | 0,908 | 0,801 | kanıt satırı | 1 / 1 |
| htop | Ubuntu 24.04 | (0, 1, 1) | 13.2.0 | var | 1 | 192 / 3 | 0,985 | 0,917 | ad yazabilir | 1 / 1 |
| coreutils | Ubuntu 24.04 | (0, 3, 0) | 13.3.0 | var (paket geneli) | 11 | 311 / 51 | 0,859 | 0,776 | kanıt satırı | 3 / 11 |
| openssl | Ubuntu 24.04 | (0, 5, 6) | 13.3.0 | yok | 1 | 851 / 8 | 0,991 | 0,976 | hat hedefi | 1 / 1 |
| redis | Ubuntu 24.04 | (1, 0, 13) | 13.3.0 | cli: yok | 2 | 293 / 2 | 0,993 | 0,960 | hat hedefi | 0 / 2 |

(U = (|Δbüyük|, |Δküçük|, |Δyama|), Debian 13'e göre; LTO = DWARF üreticisinde `GNU GIMPLE` birimi; Debian 13
başvurularının hiçbirinde LTO yok.)

- **Spearman (birincil, 16 birim; U sırası ↔ `kural` kesinliği): ρ = +0,39, %95 aralık [−0,15, 0,75], permütasyon
  p = 0,135 → hüküm "kararsız (n yetmedi)"; işaret ön kayıttaki beklenen yönün (negatif) TERSİ.** Zayıf yön alt ile
  ρ = +0,33 [−0,21, 0,72]; Debian 12 içinde (n = 8) +0,43 [−0,42, 0,88]; Ubuntu 24.04 içinde +0,34 [−0,50, 0,85];
  çift düzeyi (n = 38) +0,22 [−0,12, 0,51]. Hiçbirinde negatif ilişki yok.
- **Eşik altı (zayıf yön alt < 0,909): 6 / 16 birim** (Debian 12: coreutils 0,907, tree 0,903, htop 0,831; Ubuntu
  24.04: zstd 0,844, tree 0,801, coreutils 0,776). Çift düzeyi **26 / 38 eşik altı**: 17'si "n yetmez" (zayıf yönde
  ad verilen < 39; hepsi coreutils ikilisi), 9'u "kesinlik düşük" (coreutils Debian 12 `[`, chmod, df, stat, touch;
  htop D12; tree D12 ve U24; zstd U24); eşik üstü 12.
- **Ortak özellik (betimsel):** eşik altı birimlerin U'su tüm aralığa yayılıyor; en büyük uzaklıktaki redis (büyük
  sürüm farkı) ve openssl (5 küçük sürüm) en iyi birimler. Ortak olan **program** (coreutils ve tree iki dağıtımda da
  eşik altı) ve Ubuntu tarafında **LTO**: Ubuntu'nun eşik altı üç birimi de LTO'lu, LTO'suz iki Ubuntu birimi (openssl,
  redis) hat hedefi; ama LTO'lu htop, sqlite3, tmux eşiğin üstünde → LTO tek başına ayırmıyor. **Ölçüm sonrası gözlem
  (ön kayıtta yok):** aynı programın iki dağıtımından daha YAKIN sürümlü (Ubuntu) taraf 7 programın 4'ünde (tree,
  zstd, tmux, coreutils) daha düşük kesinlikli; dördünün Ubuntu derlemesi LTO'lu. Hata sınıfları da ayrışıyor: Debian
  12'de yanlışların %68'i tek taraflı (sürüm farkıyla eklenen / silinen fonksiyon okumasıyla uyumlu), Ubuntu'da
  %47'si satır içi (LTO'nun birimler arası satır içi almasıyla uyumlu). Yön gösterici: yapılandırması eşlenmiş deney
  (aynı sürüm, LTO var / yok) yapılmadı.
- **Hüküm (tek cümle): küçük sürüm numarası uzaklığı bu 16 birimde kanal kesinliğini sıralamıyor (ρ = +0,39,
  aralık 0'ı içeriyor; beklenen negatif yön çıkmadı); PK-9'un n = 4'teki sıralaması burada tekrarlanmadı.**

### `surum.py` okuma kapsamı (`ozet/okuma.json`)

| Girdi | sorgu (38): doğru / belirsiz / yok | başvuru (19): doğru / belirsiz / yok | uzaklığı okunan çift |
|---|---|---|---|
| bayt (`c_dizgileri`) | 14 / 0 / 24 | 7 / 0 / 12 | **14 / 38** |
| Ghidra dökümü | 8 / 4 / 26 | 4 / 2 / 13 | (yalnız Ghidra ile çift sayımı yapılmadı) |
| Ghidra + bayt (PK-9 yamasının girdisi) | 14 / 5 / 19 | 7 / 2 / 10 | **14 / 38** |

- Yanlış okuma **0** (57 ikili, üç girdide). `surum_karsilastir`: 14 `farkli` (14'ü de GT'ye göre doğru), 24
  `bilinmiyor`, 0 yanlış. Okunan çiftler: tree 2, htop 2, openssl 2, zstd 2, coreutils 6 (iki dağıtımda `link`,
  `stat`, `touch`); okunamayan programlar: **redis, sqlite3, tmux** ve coreutils'in 16 ikilisi.
- Ürünün ayırt etme ölçüsü: uzaklık 14 / 38 çiftte okunabiliyor; eşik altı 6 birimden 4'ünde (tree × 2, htop D12,
  zstd U24) okunuyor, coreutils'te 11 ikiliden 3'ünde. Uzaklık kesinliği sıralamadığı için okunması eşik altı birimi
  bu veride ayırt ettirmiyor.
- Ön kayıt §2.3 TAHMİN'i: 8–14 / 38 → 14 tuttu (sınırda); yanlış 0–2 → 0 tuttu; "en düşük kesinlikli birimlerde
  hesaplanamaz (coreutils, redis)" → **tutmadı**: redis en iyi birimlerden, en düşüklerin çoğunda okunuyor.

## Hüküm 5 — güven satırları önerisi (`ozet/guven.json`; aşama kırılımı, iki yön havuzu)

Nokta `tutucu_v2` (PK-4 öntanımı; `naming_labels.py`'deki satırlarla aynı biçim: doğru, ad verilen, iki yön
havuzunun Wilson alt sınırı):

| Satır | coreutils | htop | openssl | redis | sqlite3 | tmux | tree | zstd | **havuz** |
|---|---|---|---|---|---|---|---|---|---|
| `basvuru:dizgi` doğru / ad | 364 / 381 | 175 / 190 | 904 / 912 | 327 / 331 | 335 / 335 | 1 341 / 1 366 | 145 / 145 | 725 / 759 | **4 316 / 4 419** |
| zayıf yön alt | 0,879 | 0,813 | 0,978 | 0,956 | 0,971 | 0,966 | 0,949 | 0,923 | yön altları 0,974 / 0,965; iki yön **0,972** |
| `basvuru:yayilim` doğru / ad | 898 / 1 001 | 338 / 353 | 774 / 782 | 314 / 314 | 733 / 741 | 3 527 / 3 606 | 175 / 179 | 811 / 844 | **7 570 / 7 820** |
| zayıf yön alt | 0,865 | 0,908 | 0,974 | 0,976 | 0,971 | 0,970 | 0,922 | 0,931 | yön altları 0,962 / 0,962; iki yön **0,964** |

- **A-14:** iki satır da **iki okumada sağlıyor** — gevşek (havuzun her yönü ≥ 0,909, 8 program) ve sıkı (program
  başına zayıf yön alt ≥ 0,909: dizgide 6 / 8 ve yayılımda 6 / 8 — openssl, redis, sqlite3, tmux, tree, zstd).
  Eşik altında kalanlar iki satırda da coreutils ve htop. `kural` noktasında dizgi aynı; yayılım 6 774 / 7 078
  (iki yön alt 0,952), sıkı okumada 5 / 8 (tree 0,752).
- **Öneri (uygulanmadı; yama bırakılmadı):** `basvuru:dizgi` → (4 316, 4 419, 0,972), `basvuru:yayilim` →
  (7 570, 7 820, 0,964); kaynak bu belge + `ozet/guven.json`. **Kapsam sınırı:** bu veri aynı platform (ELF ↔ ELF,
  arm64, Debian / Ubuntu derlemeleri). PK-4'ün bugünkü tmux satırları ve coreutils karşı örneği (9.7 ↔ 9.12: 0,826)
  **platform farklı** (Debian ELF ↔ Mac Mach-O); o durum için A-14'ün üç programı hâlâ yok. Satırların "aynı
  platform" niteliğiyle ayrılması ya da platform farklı satırın tek programlı kalıp bayrak kararında ayrıca tartılması
  önerilir.
- Ön kayıt §3 TAHMİN'i: dizgi havuz alt 0,93–0,98 → 0,965 / 0,972 tuttu; sıkı 4–7 → 6 tuttu. Yayılım havuz alt
  0,89–0,95 → 0,962 **tutmadı (yüksek)**; "gevşek okuma kararsız" → sağladı (tutmadı); sıkı 2–5 → 6 **tutmadı (yüksek)**.

## PK-4 bayrağı için kalanlar (öneri; karar ana oturumun ve Berke'nin)

1. **Sürüm uzaklığı açılma ölçütü olamaz** (bu veride kesinliği sıralamıyor). PK-4.md'nin engeli (1) ("ürün uzaklığı
   ayırt edemiyor") uzaklığı okuyarak çözülmez. Ayırt eden görünenler (yön gösterici): **program** (coreutils, htop,
   tree sürüm farkında eşik altında; aynı sürümde — `mimari` — üçü de ≥ 0,955) ve **yapılandırma** (LTO). Aynı / farklı
   sürüm ayrımı (PK-9 `surum_karsilastir`) anlamlı görünüyor: aynı sürümde (`mimari` 8 / 8, `surum_esli` 4 / 4)
   bütün programlar eşiğin üstünde, farklı sürümde 5 / 8.
2. **Güven satırları:** aynı platform için A-14 sağlandı (8 program); `naming_labels.py` değişikliği ayrı pakette.
   Platform farklı (Mach-O başvuru) için 3 program ölçümü yok.
3. PLAN'ın açılma koşulu ("PK-6'da en az iki başka programda sürümü eşli çiftlerde Wilson alt ≥ 0,909") Dalga 0'da
   `surum_esli` (4 / 4) ve bugün `mimari` (8 / 8) ile karşılanmış durumda.
4. Kanalın havuz kesinliği eşiğin üstünde (0,965, zayıf yön alt 0,957) ama 8 programın 3'ünde eşik altı; ürün bu
   programları önceden bilemiyor → bayrak açılırsa bu programlarda ad, ölçülmüş satırdan kötü yazılır. Öntanım önerim:
   **bayrak kapalı kalsın**; açmadan önce (a) platform farklı merdiven (Debian ↔ Mac, ≥ 3 program), (b) yapılandırması
   eşlenmiş LTO deneyi (aynı sürüm, LTO var / yok), (c) PK-4.md'deki öbür kalemlerin (`yontem_kapisi` yaması, ürün
   haritası) durumu ana oturumca denetlensin (bu pakette denetlenmedi).

## Ön kayıt dökümü

| Hüküm | Beklenti | Sonuç |
|---|---|---|
| 1 eşitlik | eşit → devam | **tuttu** (tree D12; ek olarak beş çiftin beşi) |
| 3 (a) grup | Dalga 0 eşikleri | hat hedefi (0,957); kısmiden değişti (ad yazabilir → hat hedefi) |
| 3 (d) | v2 kapsam büyük, aralık örtüşür | 7 / 8 tuttu; coreutils tutmadı (kapsam artmadı) |
| 3a `mimari` (a), (b) | Dalga 0 eşikleri | 8 / 8 hat hedefi; (b) destek buldu (kısmide sayı yetmedi) |
| 4 yön | negatif | **tutmadı** (ρ = +0,39) |
| 4 hüküm | — | kararsız (aralık 0'ı içeriyor) |
| 4 ρ TAHMİN [−0,8, −0,1] | — | **tutmadı** |
| 4 eşik altı birim 3–8 | — | 6, tuttu |
| 4 eşik altı çift 12–26 | — | 26, tuttu (sınırda; 17'si n yetmez) |
| 4 okuma 8–14 / 38, yanlış 0–2 | — | 14 / 0, tuttu |
| 5 dizgi (alt 0,93–0,98; sıkı 4–7) | — | tuttu |
| 5 yayılım (alt 0,89–0,95; gevşek kararsız; sıkı 2–5) | — | **tutmadı** (daha iyi: 0,962; sağlar; 6) |

## Sapmalar

- **Beş sürücü zinciri:** kuyruk kalabalıktı (13–14 bilet; bir yuva uzun tam koşularla tutuluyordu); tek zincirle
  15:45'e yetişmiyordu. Liste A'dan B (12:54), C (13:14), D (14:11), E (14:34) zincirleri ayrıldı; her an en çok üç
  biletim vardı (D açılırken kısa süre dört). Her ikili yine ayrı kuyruk çağrısı; listeler her taşımada kesişmezlik ve
  40 tekil iş için denetlendi; `kos.jsonl`'da 40 tekil kimlik, çift koşu yok.
- **`mimari`'de iki ürün kuşağı:** 17 çift Dalga 0 klonu (b6aceb9; ilk 28 koşu capa öntanımla), 2 çift bugünkü ağaç.
  Dayanak: hüküm 1'in beş çiftlik eşitliği ve klonların Dalga 0 sonucunu birebir vermesi.
- **Ön kayıtta olmayan alan:** derleme yapılandırması (LTO, çerçeve işaretçisi, `-O`) ölçüm sırasında envantere
  eklendi (`c29c8e56`); hükme girmedi, "ortak özellik" satırında betimsel. coreutils ve redis-benchmark'ın bir kısmında
  üretici dizgisi ikilinin hata ayıklama dosyasında değil paketin `.dwz` dosyasında: o satırlar "paket geneli".
- **Tam takım** `036991bf`'de koşuldu (12:46–12:59); sonra `merdiven_olc.py` iki kez değişti (`6beaea16`, `c29c8e56`)
  ve sınama dosyası büyüdü (41 → 42). Bu dosyaları yalnız `tests/test_pk6b_merdiven.py` içe aktarıyor; o dosya
  yeniden koşuldu (42 geçti), mutasyon yeniden koşuldu (11 / 11). Ürün kodu hiç değişmedi.
- Yama bırakılmadı (`naming_labels.py` önerisi yalnız tablo).

## Riskler

- Uzaklık ↔ kesinlik hükmü 16 birimle "kararsız"; işaret pozitif. Uzaklık ölçüsü (küçük sürüm numarası farkı)
  programlar arasında karşılaştırılabilir değil (sqlite3'te 6 küçük sürüm ↔ coreutils'te 6 küçük sürüm farklı
  zaman / değişiklik miktarı); program içi kıyas yalnız iki noktalı (D12 / U24) ve dağıtım (derleyici + LTO) ile
  karışık.
- coreutils birimi 11 ikiliyi havuzluyor; ikililer gnulib'i paylaşır, bağımsız değil. Çift düzeyinde coreutils'in
  17 çifti "n yetmez".
- LTO gözlemi yön gösterici: yapılandırması eşlenmiş deney yok; LTO ile Ubuntu'nun öbür farkları (GCC 13, çerçeve
  işaretçisi, Ubuntu yamaları) ayrılmadı.
- Güven satırı önerisi aynı platform verisinden; PK-4'ün kullanım biçimi (Debian ↔ Mac) için geçerliliği ölçülmedi.

## Disk ve ayak izi

- Disk (Volume Used): başlangıç 690,4 GB (12:30), koşular bitince 699,5 GB (14:40; ortak makine, öbür paketler dahil),
  ara ürün silindikten sonra 690,8 GB (14:46).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/PK6b/`: `kosu/` (40 koşunun Ghidra çalışma alanları + 17 Dalga 0
  klonu; `du` 1,6 GB, klonlar ~0,3 GB'ı) ve `gt_indir/` (bağlar) **silindi** (14:46, tek deneme, `rm -rf`, çıkış 0).
  Kalan yalnız `ozet/` (**14 MB**): `olcum/` (d0_olc çıktıları), hüküm JSON'ları, envanter, okuma, merdiven, güven,
  `rapor_son.md`, iş listeleri, sürücü / koşu günlükleri, `agac_kunyesi.json`, `capa_kapali.yaml`, tam takım günlüğü,
  betikler (`betik/son_olcum.sh`, `betik/rapor.py`). Not: `son_olcum.sh` `kosu/` olmadan yeniden koşulamaz (Ghidra
  koşuları gerekir); `d0_olc` çıktıları `ozet/olcum/`'a taşındı.
- Worktree'de ORTAK §2'nin yedi veri bağı (`vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`; ana ağaca bağ, ~0 bayt) duruyor;
  silinmedi.
- Ürün ağacı açılmadı (var olan `~/karadul_olcum/urun-6e0d919d` kullanıldı).

## PAKET BİTTİ
