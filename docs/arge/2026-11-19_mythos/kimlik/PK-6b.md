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
| 3 Hüküm 1: küçük sınama (`tabB12/tree/tree` yeniden koşu, Dalga 0 ile eşitlik) | bitti: **eşit** (8 yön × nokta, 3 aşama × 6 alan; yükleyici 129 / 106) | (bu commit) |
| 4 Eksik koşular (33 + 2) ve Dalga 0'ın 5 çiftinin bugünkü ağaçla yeniden koşusu | **bitti (14:39): 40 / 40 `tamam`** (beş zincir A–E, kesişmez) | (bu commit) |
| 5 Hüküm 3: grup hükümleri (`derleyici_surumu`, `mimari`) | `mimari` bitti (19 / 19); `derleyici_surumu` koşular bitince | (bu commit) |
| 6 Hüküm 4: sürüm uzaklığı ↔ kesinlik, `surum.py` okuma kapsamı (`merdiven_olc.py`) | betik bitti (`63230dee`); ölçüm koşular bitince | `63230dee` |
| 7 Hüküm 5: güven satırları önerisi | bekliyor | — |
| 8 Sınamalar, mutasyon, tam takım | sınama 41 geçti; mutant 10 / 10 öldü; **tam takım 13 798 geçti / 73 atlandı / 0 kaldı** (`036991bf`) | `63230dee` |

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
- Son ölçüm: `ozet/betik/son_olcum.sh <worktree> <kök> son` (14:40; kısmi değil).
