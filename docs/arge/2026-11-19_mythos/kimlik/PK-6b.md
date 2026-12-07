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
| 4 Eksik koşular (33 + 2) ve Dalga 0'ın 5 çiftinin bugünkü ağaçla yeniden koşusu | sürüyor (sürücü 12:38'de başladı) | — |
| 5 Hüküm 3: grup hükümleri (`derleyici_surumu`, `mimari`) | bekliyor | — |
| 6 Hüküm 4: sürüm uzaklığı ↔ kesinlik, `surum.py` okuma kapsamı (`merdiven_olc.py`) | bekliyor | — |
| 7 Hüküm 5: güven satırları önerisi | bekliyor | — |
| 8 Sınamalar, mutasyon, tam takım | bekliyor | — |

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
