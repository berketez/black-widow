# GK-VT1 — veri simgesi tip dökümü (`static/ghidra_data.json`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKVT1.md`. **Taban:** main `14dc9d88` (worktree `98462fd7`'den `--ff-only` ile geldi). **Ön kayıt:** `GK-VT1_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT1/`. **Sert son:** 13:40.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Köprüyü oku, şemayı yaz | bitti (bu dosya, aşağıda) |
| 2 | Ön kayıt | bitti, `9d185d7f` |
| 3 | Adım + testler | bitti, `e23c9677` (+ ad düzeltmesi `4b5341c2`, ölçüm betiği `0c273983`) |
| 4 | Küçük sınama (cat) | bitti (aşağıda): süre %0,72, eşitlik 1 / 1, kapsam birebir %80,0 (öneki ile %94,7) → 8 ikiliye geçildi |
| 5 | S8 8 ikili (A taban, B yeni) | A bitti (11:30–11:44, 8 / 8 çıkış 0). B 11:50'de kuyruğa girdi (`s8_B/`), ardından H2 (`h2_cat_B2/`) ve simgesiz tree (`tree_simgesiz_B/`); TAHMİN bitiş 12:10 |
| 6 | Doğruluk (kendi derlediğimiz tree) | derleme bitti (`tree_derleme/`); döküm B ile birlikte koşuyor |
| 7 | Mutasyon | tanım yazıldı (`mutation_specs_gk_vt1.json`, 15 mutant); B bitince koşulacak (ürün koşuları worktree'nin `headless.py`'sini okuyor) |
| 8 | Tam takım | başlamadı |

### Küçük sınama (A-42; `debian/coreutils/cat`, 11:47, yük altında: `load averages: 5.39 6.97 6.76`)

Ön kayıtlı ölçümün ilk koşusu (ad düzeltmesinden ÖNCEKİ kodla; sonuç `ozet/kapsam_kucuk_cat*.json`):

| Ölçü | Değer | Beklenti |
|---|---|---|
| Süre | `ghidra.data` 0,091 sn / Ghidra adımları 12,642 sn = %0,72 | E6 < %3: tuttu |
| Eşitlik (A ↔ B) | 320 dosya (296 `.c`) bayt farkı 0 olan kümede; 7 JSON yalnız zaman / mutlak yol alanında farklı (s8_esitlik'in `HARIC_ALANLAR`'ı) | H1 için: tuttu (bu ikilide) |
| Kapsam, birebir | 60 / 75 (%80,0) | E1 ikili tabanı ≥ %80: sınırda tuttu |
| Kapsam, `_` önekiyle | +11 → 71 / 75 (%94,7) | E2 ≥ %95: tutmadı (sınırda) |
| Bulunanda `tanimsiz` | 54 / 71 (%76,1) | E3 %50–%80: tuttu |
| Boyut bilinen | 41 / 71 (%57,7) | E4 %20–%60: tuttu |
| `tanimsiz` + boyutsuzda erişim genişliği | 12 / 30 (%40,0) | E5 ≥ %50: tutmadı |

Dökümde olmayan 4 ad:
- 2 ad **yazım farkı**: veritabanında `PTR_s_Multi-call_invocation_…`, decompile çıktısında `PTR_s_Multi_call_invocation_…`. S8 taban çıktısında aynı kural `.` için de görüldü (`PTR_s__archive_____Manage_SQL_archives_…`, sqlite3). Hüküm 2 ("ad, decompile çıktısındaki addır") gereği düzeltildi (`4b5341c2`): `ad` = belirteç dışı her karakter `_`; farklıysa veritabanı adı `ghidra_adi`'nda. Kural iki karakterle (`-`, `.`) gözlendi; öbür karakterler için kanıt S8 ölçümünden gelecek (yanlışsa "adres_var_ad_farkli" sütununda görünür).
- 2 ad **`uRam<adres>`**: decompile'ın, veritabanında başvurusu olmayan adrese verdiği ad (`0x120090`, `0x120288`). Adres veritabanında ne tanımlı veri ne başvuru hedefi; döküm onu bilemez (uydurulmadı).

`_` önekli 11 ad (`_DAT_…`, `_stderr`, `_optind`, `___stack_chk_guard` …): decompile çıktısı aynı adrese farklı genişlikte erişimde adın önüne `_` koyuyor (GK-C'nin "örtüşme öneki"). Dökümde öneksiz kayıt var; öneklisi için ayrı kayıt uydurulmadı. GK-VT2 `_` + ad ↔ ad eşlemesini yapmalı.

Karar (A-42): süre ve eşitlik tuttu, kapsam ikili tabanında tuttu → 8 ikili koşuldu. E2 / E5 tutmadı; silinmez, S8'de yeniden yazılır.

### ELF'te içe aktarılan veri

Ghidra ELF'te içe aktarılan veri simgelerini (`stderr`, `stdout`, `optind`, `__stack_chk_guard` …) programın içinde `EXTERNAL` adlı bir bellek bloğuna yerleştiriyor; bu yüzden cat'te (c) kümesi 0, bu simgeler (b) kümesinde (`blok: EXTERNAL`) ve erişim genişlikleriyle geliyor (`stderr` okuma 8 × 10, `optind` okuma 4 × 1).

### A kolu (taban) notu

- Ürün ağacı bu worktree (`14dc9d88`). Ayrı bir `urun-14dc9d88` ağacı açılamadı: worktree yalıtımı ana depoya `git worktree add`'i reddediyor. Bu yüzden A kolu bitene kadar `karadul/` altında hiçbir dosya değişmez; bu sürede yalnız belge yazılır (belge commit'leri HEAD'i değiştirir, ürün kodunu değiştirmez; `kosu_kunyesi.json`'daki commit alanı ikiliden ikiliye farklı olabilir).
- Çalışma verisi bağları (`sigs`, `vendor`, `signatures*.json`, `sigs_macos_system.json`, `signatures.lmdb`) worktree köküne kuruldu (commit'lenmez; sonda kaldırılır).

## Köprünün bugünkü düzeni (okunan)

- `_analyze_pyghidra` adımları sırayla koşar; her adım `saat.basla(ADIM_…)` / `saat.bitti(ADIM_…)` (HZ-1 süre kaydı + ÖL-1 olayları), döküm döngüleri `_denetci(ADIM_…)` ile ÖL-2 bütçesi (`timeouts.ghidra_adim`, öntanım 3 600 sn) ve adım içi olay (`analysis.bekci_aralik_sn`).
- Döküm `scripts_output[<anahtar>]`'a girer ve `ghidra_output/<anahtar>.json`'a yazılır; `static` aşaması (`MachOAnalyzer` / Go yolu `stages.py`) `scripts_output`'un her anahtarını `static/ghidra_<anahtar>.json` olarak kaydeder. Yeni anahtar `data` → `static/ghidra_data.json` ve `ghidra_output/data.json` kendiliğinden; tüketici kodunda değişiklik gerekmez.
- Bugün veri simgesinin tipini taşıyan döküm yok: `ghidra_strings.json` yalnız dizgi verisi; `ghidra_xrefs.json` yalnız genel sembol SAYISI; `symbols.json` ad + nm tür harfi.

## Şema: `karadul-ghidra-data/1`

Dosya: `static/ghidra_data.json` (ve `static/ghidra_output/data.json`).

```
{
  "sema": "karadul-ghidra-data/1",
  "program": <Ghidra program adı>,
  "durum": "tamam" | "kesildi",
  "kayit_sayisi": <int>,
  "kume_sayilari": {"tanimli": n, "basvurulan_tanimsiz": n, "ice_aktarilan": n},
  "tur_sayilari": {<tur>: n, …},
  "kayitlar": [ <kayıt>, … ],            # adres sırasında (alan, ofset), eşitlikte ad
  # yalnız "kesildi" ise: "islenen", ["toplam"], "neden"; "kayitlar" boş liste (yarım liste yazılmaz)
}
```

Kayıt alanları (gönderim hükmü 1):

| Alan | Değer | Not |
|---|---|---|
| `ad` | decompile çıktısındaki ad | adresin birincil simgesi (`SymbolTable.getPrimarySymbol`); simge yoksa Ghidra'nın dinamik adı (`SymbolUtilities.getDynamicName`) |
| `adres` | `str(Address)` | öbür dökümlerle aynı yazım (`00104010`; içe aktarılanda `EXTERNAL:…`) |
| `boyut` | bayt ya da `null` | tanımlı veride `Data.getLength()`; tanımsız adreste `null` |
| `tip` | Ghidra'nın gösterimi (`DataType.getDisplayName()`) | tanımsız adreste `undefined` |
| `tip_yolu` | kategori yolu (`str(DataType.getCategoryPath())`) | `ghidra_types.json`'un `category` alanıyla aynı yazım |
| `tur` | `temel` / `isaretci` / `dizi` / `yapi` / `birlik` / `enum` / `dizgi` / `tanimsiz` / `islev_isaretcisi` / `diger` | typedef taban tipe göre sınıflanır |
| `oge_tipi`, `oge_sayisi` | yalnız `dizi` | |
| `gosterilen_tip` | yalnız `isaretci` / `islev_isaretcisi`, gösterilen tip biliniyorsa | Ghidra'nın genel `pointer`'ında alan yok |
| `blok` | bellek bloğunun adı | içe aktarılanda `EXTERNAL` |
| `yazilabilir`, `ilklenmis` | bloğun bayrakları | içe aktarılanda alan yok |
| `basvuru_sayisi` | koddan (komuttan) gelen başvuru sayısı | |
| `erisim_genislikleri` | yalnız `tanimsiz`: `{"okuma": {"<bayt>": n}, "yazma": {"<bayt>": n}}` | başvuran komutun p-code'unda `LOAD` / `STORE` genişliği; komutta başka bellek başvurusu varsa ya da genişlik çıkmıyorsa sayılmaz; hiç çıkmadıysa alan yok |
| `kume` | `tanimli` / `basvurulan_tanimsiz` / `ice_aktarilan` | gönderim hükmü 1'in (a) / (b) / (c) kümeleri |

Kümeler:
- (a) `tanimli`: `Listing.getDefinedData(True)` ile programdaki her tanımlı veri öğesi.
- (b) `basvurulan_tanimsiz`: başvuru hedeflerinin tek geçişi (`ReferenceManager.getReferenceDestinationIterator(bellek, True)`): koddan başvurulan, komut ya da işlev olmayan, tanımlı verinin içine de düşmeyen adres (öntanımlı adlı `DAT_` / `UNK_` … ya da etiketli `stderr` gibi).
- (c) `ice_aktarilan`: `SymbolTable.getExternalSymbols()` içinde işlev olmayan (etiket) simgeler; tip `ExternalLocation.getDataType()`'tan, yoksa `tanimsiz`.

Tek geçiş: tanımlı veri bir kez, başvuru hedefleri bir kez (her başvuru hedef adresinde bir kez görülür), dış simgeler bir kez gezilir; kayıt başına simge tablosu ya da başvuru taraması yok.
