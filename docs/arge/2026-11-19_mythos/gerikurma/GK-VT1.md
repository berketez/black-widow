# GK-VT1 — veri simgesi tip dökümü (`static/ghidra_data.json`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKVT1.md`. **Taban:** main `14dc9d88` (worktree `98462fd7`'den `--ff-only` ile geldi). **Ön kayıt:** `GK-VT1_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT1/`. **Sert son:** 13:40.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Köprüyü oku, şemayı yaz | bitti (bu dosya, aşağıda) |
| 2 | Ön kayıt | yazılıyor |
| 3 | Adım + testler | başlamadı (A kolu bitmeden `headless.py`'ye dokunulmaz) |
| 4 | Küçük sınama (cat) | başlamadı |
| 5 | S8 8 ikili (A taban, B yeni) | A kolu 11:30'da kuyruğa girdi (`s8_A_14dc9d88/`, ürün ağacı = bu worktree, `headless.py` değişmeden) |
| 6 | Doğruluk (kendi derlediğimiz tree) | başlamadı |
| 7 | Mutasyon | başlamadı |
| 8 | Tam takım | başlamadı |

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
