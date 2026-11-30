# GK-VT1 — veri simgesi tip dökümü (`static/ghidra_data.json`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKVT1.md`. **Taban:** main `14dc9d88` (worktree `98462fd7`'den `--ff-only` ile geldi). **Ön kayıt:** `GK-VT1_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT1/`. **Sert son:** 13:40.

## Durum (her kalemden sonra güncellenir)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Köprüyü oku, şemayı yaz | bitti (bu dosya, aşağıda) |
| 2 | Ön kayıt | bitti, `9d185d7f` |
| 3 | Adım + testler | bitti, `e23c9677` (+ ad düzeltmesi `4b5341c2`, ölçüm betiği `0c273983`) |
| 4 | Küçük sınama (cat) | bitti (aşağıda): süre %0,72, eşitlik 1 / 1, kapsam birebir %80,0 (öneki ile %94,7) → 8 ikiliye geçildi |
| 5 | S8 8 ikili (A taban, B yeni) | bitti: A 11:30–11:44, B 11:50–12:03 (8 / 8 çıkış 0), H2 12:04; sonuç aşağıda ("S8 sonuçları") |
| 6 | Doğruluk (kendi derlediğimiz tree) | bitti (12:04 koşu, ölçüm aşağıda) |
| 7 | Mutasyon | bitti: yeni tanım 15 / 15; `headless.py`'ye bakan eski tanımlar 127 / 127 öldü, bayat `find` 0 (aşağıda) |
| 8 | Tam takım | bitti (12:14–12:24; aşağıda) |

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
| `ad` | decompile çıktısındaki ad | adresin birincil simgesi (`SymbolTable.getPrimarySymbol`); simge yoksa Ghidra'nın dinamik adı (`SymbolUtilities.getDynamicName`); belirteç dışı her karakter `_` (`decompile_adi`; `4b5341c2`) |
| `ghidra_adi` | veritabanındaki ad | yalnız `ad`'dan farklıysa (ör. `PTR_s_Multi-call_invocation_…`) |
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

## S8 sonuçları (B kolu `s8_B/`, kod `0c273983` = ürün kodu `4b5341c2`; 11:50–12:03, yük altında: başta `load averages: 3.53 5.70 6.29`, sonda `8.66 8.61 7.53`)

Ölçüm `scripts/arge/gerikurma/veri_dokumu_olc.py` (`kapsam`, `sure`, `esitlik`, `dogruluk`, `belirlenimci`); çıktılar `GKVT1/ozet/` (ad listeleri yalnız orada: üçüncü taraf ikililer, depoya girmez).

### Kapsam (hüküm 6 b; ikili başına tekil ad)

| İkili | veri adı | dökümde birebir | `_` önekiyle | yok | bulunanda `tanimsiz` değil | boyut bilinen | `tanimsiz`+boyutsuzda erişim genişliği |
|---|---|---|---|---|---|---|---|
| debian/coreutils/cat | 75 | 62 / 75 (%82,7) | 11 | 2 | 19 / 73 (%26,0) | 43 / 73 (%58,9) | 12 / 30 (%40,0) |
| debian/coreutils/sort | 164 | 118 / 164 (%72,0) | 28 | 18 | 22 / 146 (%15,1) | 87 / 146 (%59,6) | 22 / 59 (%37,3) |
| debian/tree/tree | 253 | 241 / 253 (%95,3) | 7 | 5 | 51 / 248 (%20,6) | 179 / 248 (%72,2) | 11 / 69 (%15,9) |
| debian/sqlite3/sqlite3 | 297 | 259 / 297 (%87,2) | 10 | 28 | 57 / 269 (%21,2) | 131 / 269 (%48,7) | 31 / 138 (%22,5) |
| debian/htop/htop | 361 | 348 / 361 (%96,4) | 10 | 3 | 46 / 358 (%12,8) | 186 / 358 (%52,0) | 32 / 172 (%18,6) |
| debian/tmux/tmux | 534 | 466 / 534 (%87,3) | 21 | 47 | 101 / 487 (%20,7) | 270 / 487 (%55,4) | 50 / 217 (%23,0) |
| debian/zstd/zstd | 201 | 179 / 201 (%89,1) | 6 | 16 | 14 / 185 (%7,6) | 68 / 185 (%36,8) | 68 / 117 (%58,1) |
| mac/tmux | 711 | 607 / 711 (%85,4) | 51 | 53 | 328 / 658 (%49,8) | 558 / 658 (%84,8) | 31 / 100 (%31,0) |
| **toplam** | **2 596** | **2 280 / 2 596 (%87,8)** | **144** | **172** | **638 / 2 424 (%26,3)** | **1 522 / 2 424 (%62,8)** | **257 / 902 (%28,5)** |

- Birebir + `_` önekiyle: 2 424 / 2 596 (%93,4).
- Bulunan adların tipi: `tanimsiz` 1 786, `isaretci` 632, `dizgi` 5, `yapi` 1 (8 ikilinin toplamı). Çıktıda geçen ve tipi bilinen veri adlarının neredeyse hepsi işaretçi; `temel` / `dizi` / `yapi` Ghidra'da yok denecek kadar az.
- Döküm boyutu (kayıt): cat 1 321, sort 2 749, tree 2 024, sqlite3 6 180, htop 8 537, debian/tmux 20 380, zstd 12 156, mac/tmux 18 886. (c) kümesi yalnız mac/tmux'ta dolu (10); ELF'te içe aktarılan veri Ghidra'nın `EXTERNAL` bellek bloğunda, (b) kümesinde.

**Dökümde olmayan 172 adın nedeni (hepsi aynı sınıf):** `adres_dokumde_yok` 172 / 172 — decompile'ın veritabanında başvurusu OLMAYAN adrese kendi ürettiği adlar: `uRam<adres>` 110, `UNK_<adres>` 57, `lRam<adres>` 4, `pcRam<adres>` 1. Adres ne tanımlı veri ne başvuru hedefi (ne de tanımlı bir verinin içi). Ad düzeltmesinden sonra "adres var, ad farklı" sınıfı 0. Ad kuralının kanıtı (B, beş Debian ikilisi): veritabanı adı belirteç dışı karakter taşıyan kayıtlardan çıktıda geçen 20'sinin hepsi `_`'li yazımla geçiyor (`-` 12, `.` 8, `:` 6, `+` 4, `$` 2, `%` 2, `/` 2, `&`, `;`, `(`, `)` birer), veritabanı yazımı çıktının hiçbir yerinde yok.

**`_` önekli 144 ad:** decompile aynı adrese başka genişlikte erişince adın önüne `_` koyuyor (`_DAT_…`, `_stderr`, `___stack_chk_guard`). Dökümde öneksiz kayıt var; öneklisi için kayıt uydurulmadı.

### Süre (hüküm 6 a; yük altında, hüküm değil mertebe)

| İkili | `ghidra.data` sn | Ghidra adımları sn | oran |
|---|---|---|---|
| debian/coreutils/cat | 0,064 | 11,191 | %0,57 |
| debian/coreutils/sort | 0,121 | 14,969 | %0,81 |
| debian/tree/tree | 0,106 | 13,037 | %0,81 |
| debian/sqlite3/sqlite3 | 0,347 | 31,688 | %1,09 |
| debian/htop/htop | 0,456 | 22,760 | **%2,00** (en yüksek) |
| debian/tmux/tmux | 1,236 | 65,991 | %1,87 |
| debian/zstd/zstd | 0,786 | 89,436 | %0,88 |
| mac/tmux | 1,201 | 67,892 | %1,77 |

Hiçbir ikilide %5'i geçmedi. Süre kabaca kayıt sayısıyla büyüyor (htop 8 537 kayıt / 0,46 sn; debian/tmux 20 380 / 1,24 sn); tanımlı veri öğesi başına birkaç Java çağrısı.

### Eşitlik (hüküm 6 d, H1): **8 / 8**

A (`s8_A_14dc9d88/`, köprü değişmeden, bu worktree) ↔ B: her ikilide var olan statik dökümler (`static/ghidra_*.json` yeni döküm ve `ghidra_status.json` hariç, `static/symbols.json`, `static/ghidra_output/*.json` yeni `data.json` hariç) ve ham decompile çıktısı (`static/ghidra_output/decompiled/*.c`) karşılaştırıldı: cat 320 dosya (296 `.c`), sort 649 (625), tree 274 (250), sqlite3 1 168 (1 144), htop 1 172 (1 148), debian/tmux 2 612 (2 588), zstd 1 468 (1 444), mac/tmux 2 845 (2 821). **Bayt farkı: 0.** Her ikilide 7 JSON (`decompiled.json` ×2, `pcode.json` ×2, `bsim_matches.json`, `bsim_shadow.json`, `ghidra_bsim.json`) yalnız zaman / mutlak yol alanında farklı (`s8_esitlik.HARIC_ALANLAR`; HZ-1'den beri böyle, iki koşu arasında her zaman farklı); bu alanlar çıkarılınca eşit. `ghidra_functions.json`, `ghidra_types.json`, `symbols.json`, `ghidra_xrefs.json`, `ghidra_strings.json`, `ghidra_call_graph.json`, `ghidra_cfg.json` ve bütün `.c` dosyaları bayt bayt aynı. B'de 8 / 8 ikilide `static/ghidra_data.json` ve `ghidra_output/data.json` var.

### Belirlenimcilik (H2): tuttu

`debian/coreutils/cat` iki B koşusu (`s8_B/`, `h2_cat_B2/`, ayrı önbellek): `ghidra_data.json` bayt eşit (sha256 `aaf97093…79`).

### Doğruluk (hüküm 6 c; kendi derlediğimiz tree, Mach-O arm64)

`tree-2.2.1` koşu kökünde (`tree_derleme/`) `/usr/bin/clang -O2 -g -std=c11` ile nesne dosyaları, bağlama, `dsymutil`; simgesiz kopya `/usr/bin/strip` (sha256 simgeli `8644ee56…`, simgesiz `34962b94…`). Hiçbiri çalıştırılmadı. Gerçek: `.dSYM`'deki adresli (`DW_OP_addr`) 122 değişken; tip zinciri çözülmüş boyut (122'sinin hepsinde çözüldü), işaretçi mi, ve nesnenin başındaki öğe zinciri (dizi → öğe, yapı → 0. ofsetteki üye). Döküm: simgesiz kopyanın ürün koşusu (`tree_simgesiz_B/`, 1 756 kayıt). Eşleme adresle.

| Boyut hükmü | Sayı |
|---|---|
| doğru | 85 |
| yanlış: döküm nesnenin **ilk öğesinin** boyutunu taşıyor | 26 (19 işaretçi tablosu / yapı dizisi: döküm `pointer` 8; 7 tampon / dizi: döküm `undefined1` / `undefined2` / `undefined8`) |
| yanlış: başka | 0 |
| bilinmiyor (kayıt `tanimsiz`, boyutsuz) | 10 |
| kayıt yok | 1 |

| İşaretçi hükmü | Sayı |
|---|---|
| döküm işaretçi, değişken işaretçi | 10 |
| döküm işaretçi, değişken bileşik ve **başındaki öğe işaretçi** | 19 (`cmds`, `cstable`, karakter kümesi tabloları …) |
| döküm işaretçi, değişken işaretçi değil (başka) | 0 |
| döküm işaretçi değil (tipi biliniyor), değişken işaretçi | 0 |
| bilinmiyor (`tanimsiz`) | 92 |
| kayıt yok | 1 |

Okuma: Ghidra'nın tanımlı verisi bir **nesneyi değil adresteki ilk öğeyi** tanımlıyor (Mach-O'da işaretçi taşıyan her yuvaya ayrı `pointer` konuyor; tamponların başına `undefined1`). Döküm bunu olduğu gibi yazıyor: "bu adreste 8 baytlık işaretçi var" 29 / 29 doğru, "bu değişken 8 baytlık işaretçidir" 10 / 29. Boyutu bilinen 111 kaydın 85'inde boyut nesnenin boyutu (%76,6), 26'sında ilk öğenin boyutu; başka türlü yanlış boyut 0. `boyut` alanı nesne boyutu diye okunmamalı (GK-VT2 notu 2).

## Ön kaydın hükmü

| Kimlik | Beklenti | Sonuç | Hüküm |
|---|---|---|---|
| E1 | S8 toplamında birebir ≥ %90; her ikilide ≥ %80 | %87,8; sort %72,0 | **tutmadı** (`_` önekli 144 ad + decompile'ın ürettiği 172 ad) |
| E2 | `_` öneki dahil ≥ %95 | %93,4 | **tutmadı** |
| E3 | bulunanların %50–%80'i `tanimsiz` | %73,7 | tuttu |
| E4 | bulunanların %20–%60'ında boyut dolu | %62,8 | **tutmadı** (üstte; mac/tmux %84,8) |
| E5 | `tanimsiz`+boyutsuzda erişim genişliği ≥ %50 | %28,5 | **tutmadı** (adres alma ve çok bellek başvurulu komut genişlik vermiyor) |
| E6 | her ikilide < %3; en yüksek < %5 | en yüksek %2,00 (htop) | tuttu |
| E7 | boyutu bilinenlerin ≥ %90'ı doğru; boyutsuz pay %30–%70 | %76,6 doğru (yanlışların hepsi ilk öğe boyu); boyutsuz 10 / 121 (%8,3) | **tutmadı** |
| E8 | işaretçi denenlerin ≥ %95'i DWARF'ta işaretçi; DWARF işaretçisi ve tipi bilinenlerin ≥ %80'i işaretçi | 10 / 29 (%34,5; 19'u ilk öğe işaretçi); 10 / 10 | ilk yarı **tutmadı**, ikinci yarı tuttu |
| Ana oturumun tahmini | ≥ %90 dökümde; yarıdan fazlası `tanimsiz`; süre < %3 | %87,8 birebir (%93,4 önekle); %73,7; en yüksek %2,00 | birebirde tutmadı, öbür ikisi tuttu |
| H1 | eşitlik 8 / 8 | 8 / 8 | tuttu |
| H2 | iki koşu bayt eşit | eşit | tuttu |
| H3 | kapsam ve doğruluk tabloları dolu | dolu (8 ikili + tree) | tuttu |
| H4 | bütçe aşımı ve hata yolu testle | `test_butce_dolunca_kesildi_ve_bos_liste`, `test_kopru_butce_dolunca_kesildi_ve_adim_hatasi`, `test_kopru_adim_hata_verirse_dosya_yok_analiz_dusmez`, `test_kopru_kayit_yazimi_duserse_static_kopyasi_da_yok` | tuttu |
| H5 | mutant ≥ 8, hepsi ölür | 15 / 15 | tuttu |

## GK-VT2 (önsözün dökümü kullanması) için notlar ve öneri

1. **Eşleme:** önsöz adı dökümde önce birebir (`ad`), bulunmazsa `_` öneki atılarak aranmalı (S8'de 144 ad; `_stderr` → `stderr`). Ghidra'nın öneki erişim genişliği farkını gösteriyor; öneki kayıt ayrı bir nesne değil.
2. **`boyut` nesne boyutu değildir:** Ghidra'nın tanımlı verisi adresteki ilk öğedir. tree'de boyutu bilinen 111 kaydın 26'sı nesnenin ilk öğesinin boyutu (işaretçi tabloları, yapı dizileri, tamponlar); başka türlü yanlış 0. Bu yüzden `extern char *PTR_x;` gibi tekil bildirim, gerçekte dizi olan nesnede kodun `(&PTR_x)[i]` erişimiyle derlenir ama nesneyi küçük gösterir; eksik boyutlu dizi (`extern char *PTR_x[];`) ise gerçek işaretçi değişkeninde (tree'de 10 / 29) değer kullanımını bozar. Öneri: biçim (tekil `T AD;` / eksik boyutlu dizi `T AD[];`) birimdeki kullanım biçimine göre seçilsin (GK-C'nin `veri_kullanimi` sayımı: adres alma / dizinleme / değer) ve iki biçimin derlenme ve anlam etkisi ayrı ölçülsün. Ölçülmedi; GK-VT2'nin ön kaydına girmeli.
3. **Tipi bilinenler neredeyse yalnız işaretçi:** çıktıda geçen ve dökümde bulunan 2 424 adın 632'si `isaretci`, 1 786'sı `tanimsiz` (`temel` 0, `dizi` 0). Kazanç büyük ölçüde işaretçi verisinde: `extern undefined1 AD[];` yerine işaretçi bildirimi, `*(long *)AD` gibi değer okumalarının anlamını düzeltir (GK-KT notu 1'deki `stderr`'in adresini geçirme sorununun kökü). ELF'te `stderr` / `stdout` / `optind` Ghidra'da `tanimsiz` (EXTERNAL bloğu, tip yok); bunlar için kaynak GK-KT'nin belgeli tablosu gibi bir **veri imza tablosu** olabilir (`stderr` → `FILE *`); döküm bunu uydurmuyor.
4. **`tanimsiz` ama boyutlu kayıtlar** (`undefined1/2/4/8`): boyut ilk öğe olabilir (2. madde). `erisim_genislikleri` (S8'de `tanimsiz`+boyutsuz 902 adın 257'sinde) yalnız erişimi söyler, nesneyi değil; bildirimde tip olarak kullanılması ayrı ölçüm ister.
5. **Dökümde olmayan 172 ad** decompile'ın veritabanında başvurusu olmayan adrese ürettiği adlar (`uRam…`, `UNK_…`, `lRam…`, `pcRam…`). Adres adın içinde; döküm bu adresleri bilmiyor. Öneri: GK-VT1b olarak dökümde bellek bloğu çizelgesi (ad, başlangıç, bitiş, yazılabilir, ilklenmiş) — önsöz bu adlara en azından blok bilgisini ve salt okunurluğu bağlayabilir. Bugün eklenmedi (kapsam dışı).
6. **Ad yazımı:** `ad` decompile yazımıdır (belirteç dışı karakter `_`; kanıt yukarıda); veritabanı adı gerekirse `ghidra_adi`.
7. **Kesilen döküm:** `durum: kesildi` ise `kayitlar` boştur; GK-VT2 bu durumda bugünkü `extern undefined1 AD[];` biçimine düşmeli ve sayaçta ayrı göstermeli.
8. **Tüketicide değişiklik yok:** `static/ghidra_data.json` `MachOAnalyzer` / Go yolunun `scripts_output` döngüsüyle kendiliğinden yazılıyor; `combined_results` özetine alan eklenmedi.

## Mutasyon (H5)

- **Yeni tanım** `scripts/measurement/mutation_specs_gk_vt1.json`: **15 / 15 öldü** (0 hayatta, 0 hata). Kapsadığı kurallar: adım listesi; typedef üzerinden işlev işaretçisi; birlik / yapı ayrımı; genel işaretçide gösterilen tip yazılmaz; 0 baytlık erişim atılır; erişim yalnız `tanimsiz`'da; kesilen dökümde boş liste; adres sırası; akış başvurusu, tanımlı verinin içi, dış işlev süzgeçleri; çok bellek başvurulu komutta genişlik yok; köprüde kayıt yazımı düşerse `scripts_output`'a girmez; bütçe dolunca `step_errors["data"]`; decompile adı.
- **Köprüye bakan eski tanımlar** (`grep -l '"karadul/ghidra/headless.py"' scripts/measurement/mutation_specs_*.json`: hz1, hz4, ol1, ol2, p13a, p16a, p16c, p16d, p16e; yalnız `headless.py` mutantları): **127 / 127 öldü, `find` metni bayatlayan 0** (düzeltme gerekmedi). hz1 / ol1 / ol2 (56) ile hz4 / p16a (45) yamalı test kopyasıyla koşuldu (`GKVT1/mut_harness/`: `karadul` → bu worktree bağı, `tests/` kopyası + üç yama; `mutation_probe.py` kopyası): yamasız testler köprü sahtesinde zaten kırmızı olduğundan "öldü" hükmü taban kırmızılığından gelmesin diye. p13a / p16c / p16d / p16e (26) worktree'de, testleri yamasız yeşil. Ayrıntı `GKVT1/ozet/mutasyon/`. Bitince `git diff` temiz.

## Yamalar (paketin dosya listesi dışındaki testler)

Yeni adım köprünün adım listesine ve sahte köprülerin çağırdığı yola girdiği için, adım listesini sabitleyen ya da köprüyü sahte programla koşup `step_errors`'ı birebir bekleyen üç test dosyası değişmeli. Dosya listemde olmadıkları için yama bırakıldı (`docs/arge/2026-11-23_dalga1/yamalar/`), üçünde de `git apply --check` temiz:

| Yama | Değişiklik | Yamasız durum |
|---|---|---|
| `GKVT1__test_hz1_olcum_kancasi.py.patch` | `SURE`'ye `ghidra.data` (0,125), sahte köprüye boş dökümlü `_extract_data`, kaydedilen dosya ve `scripts_output` kümelerine `data.json` / `data` | modül toplanırken düşer (`set(SURE) == set(GHIDRA_ADIMLARI)`); onu içe aktaran `test_ol1_kopru_bekci.py` ve `test_ol2_adim_butcesi.py` da (3 modül, 92 test) |
| `GKVT1__test_hz4_dokum.py.patch` | `kopru_hz4` sahtesine boş dökümlü `_extract_data` | 3 test kırmızı (`step_errors == {}`) |
| `GKVT1__test_p16a_ghidra_sonuc.py.patch` | `_yamala_adimlar`'a boş dökümlü `_extract_data` | 1 test kırmızı (`set(step_errors) == {...}`) |

Yamalı kopyada köprüyü koşan bütün test dosyaları (hz1, hz4, ol1, ol2, p16a × 2, p16c, pdb, gk_vt1): 190 geçti.

## Tam takım (12:14:4x – 12:24:4x, bir kez)

- Önce ORTAK_D1 §6'daki geçici bağlar (`sigs`, `vendor`, `signatures.lmdb`, `signatures_homebrew*.json` (3), `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç); commit'lenmedi, bitince kaldırıldı (`git status` temiz).
- Komut: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider --continue-on-collection-errors` (yamasız; `--continue-on-collection-errors` çünkü `test_hz1_olcum_kancasi.py` yamasız toplanırken düşüyor ve pytest öbür testleri koşmadan kesiliyordu).
- **Sonuç: 11 838 geçti / 30 atlandı / 4 kaldı / 3 toplama hatası** (152 seçilmedi), 612,7 sn, yük altında (`uptime` 12:14 10,19 / 8,46 / 7,69; 12:24 5,23 / 7,65 / 7,88). Günlük `GKVT1/ozet/tam_takim.log`.
- Kırmızıların hepsi yamalardaki beklenen kırmızı: 3 toplama hatası `test_hz1_olcum_kancasi.py`, `test_ol1_kopru_bekci.py`, `test_ol2_adim_butcesi.py` (92 test; `set(SURE) == set(GHIDRA_ADIMLARI)`); 4 kalan `test_hz4_dokum.py` × 3 ve `test_p16a_ghidra_sonuc.py` × 1 (`step_errors["data"]`: sahte programda gerçek `_extract_data`). Başka kırmızı yok.
- Atlanan 30 = taban 28 + 2: `test_gk_derlenebilirlik.py:441` "ölçüm kökü yok: …/ANA/s8_taban_534e252b/debian/coreutils/cat/out/src" (×2; ortam: o kök bugün yok). Bu paketten değil.
- Sağlama: taban (ORTAK_D1 §10 11:2x eki, birleşik main için beklenen) 11 905 geçti; − 92 (toplanamayan üç modül) − 4 (kalan) − 2 (ortamdan atlanan) + 31 (bu paketin testleri) = 11 838: **gözlenenle aynı.** Yamalar uygulanınca beklenen: 11 905 + 31 = **11 936 geçti** (bugünkü ortamda 2'si atlanır: 11 934 / 30 / 0). Yamalı test kopyasında köprüyü koşan bütün dosyalar 190 / 190 geçti (yukarıda).

## Koşu kökü

`~/karadul_olcum/runs/dalga1-2026-11-23/GKVT1/` — **2,5 GB** (`ozet/` 256 KB). İçerik: `s8_A_14dc9d88/` (A kolu), `s8_B/` (B kolu), `kucuk_cat_B/` (küçük sınama, ad düzeltmesinden önceki kod), `h2_cat_B2/` (H2), `tree_derleme/` (kendi derlediğimiz tree: kaynak kopyası, `.o`, simgeli / simgesiz ikili, `.dSYM`), `tree_simgesiz_B/` (doğruluk koşusu), `mut_harness/` ve `yama_*` (yamalı test kopyaları), koşu betikleri (`kos_s8.sh`, `kos_b.sh`, `kos_mutasyon*.sh`), `ozet/` (bütün sayım JSON'ları, ad listeleri, mutasyon çıktıları, tam takım günlüğü). Çalışma alanları (`ws/`, `out/`, `cache/`) ara üründür (A-35).

Koşuların ağaç künyesi (`kosu_kunyesi.json`): A son yazımda `9d185d7f` (A sürerken yalnız belge commit'i girdi; `karadul/` A bitene kadar `14dc9d88` ile aynıydı), B ve H2 `66270e63` (ürün kodu `4b5341c2`), küçük sınama `e23c9677`; hepsinde `kirli: []`, `karadul` bu worktree'den yüklendi.

## Commit listesi (dal `worktree-agent-a61f2d322e1e9e0f0`, taban `14dc9d88`)

- `9d185d7f` Belge: ön kayıt ve ilerleme dosyası (ölçümden önce)
- `e23c9677` Özellik: veri simgesi tip dökümü (`headless.py`, test, hz1 test yaması)
- `4b5341c2` Bug: döküm adı decompile yazımıyla
- `0c273983` Ölçüm: `veri_dokumu_olc.py`
- `66270e63` Belge: küçük sınama
- `d1aa46b8` Test: mutasyon tanımı; doğruluk ölçümünde ilk öğe ayrımı
- `f4a68c94` Belge: S8 sonuçları, ön kaydın hükmü
- `b3ce6fad` Belge: GK-VT2 notları
- `cc750593` Test: hz4 / p16a test yamaları
- `63aa4802` Belge: mutasyon ve yamalar
- (bu commit) Belge: tam takım, koşu kökü, kapanış

## Bilinen sınırlar / doğrulanmayan

- Ad kuralı (belirteç dışı karakter → `_`) 20 adla ve 11 farklı karakterle gözlendi; ASCII dışı harfler ve öbür karakterler sınanmadı.
- Erişim genişliği yalnız p-code `LOAD` / `STORE`'dan; tek bellek başvurulu komutla sınırlı (çok başvurulu komutta atlanır; tanımsız + boyutsuz adların %28,5'inde dolu).
- (c) kümesi yalnız Mach-O'da dolu (mac/tmux 10); ELF'te içe aktarılan veri Ghidra'nın `EXTERNAL` bloğunda ve (b) kümesinde.
- Doğruluk yalnız bir programda (tree, Mach-O, kendi derlememiz); Debian ELF'te DWARF karşılaştırması yapılmadı.
- `config.py`'ye bayrak eklenmedi (adım öntanımda açık; kapatma gerekmedi, büyük ikilide süreyi ÖL-2 bütçesi sınırlar). Büyük ikilide (Ollama) süre ölçülmedi (gönderim hükmü 7: ana oturumun ölçümü).

## PAKET BİTTİ
