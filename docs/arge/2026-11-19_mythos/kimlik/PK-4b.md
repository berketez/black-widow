# PK-4b — birleştiricinin uyguladığı işlev adları ölçüm aracında ve çıktı haritasında (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4b.md`. Ajan: Opus 5.5. Başlangıç 2026-12-05 22:18 (taban main
`bab69442`, `git merge --ff-only main`; ürün kodu `d2b19ec8` ile aynı). Sert son 00:30.
Ön kayıt: `kimlik/PK-4b_on_kayit.md` (`216afd2e`, ölçümden önce). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4b/`
(özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 sayımı (Debian tmux ← sembollü Mac tmux, K0 / A0, main ürünü) | bitti (keşif; ön kayıt §0) | — |
| 3 ön kayıt | bitti | `216afd2e` |
| 4 `kod_adi.py` + `urun_olc --harita` + testler; S8 eski ↔ yeni | bitti | `3fcf5353` |
| 5 harita / dizin onarımı (`output_formatter`) + testler | bitti | `2e228481` |
| 6 başvurulu hedefte önce → sonra; hüküm 4; hüküm 6 | bitti | — |
| 7 mutasyon | bitti: 15 / 15 öldü | `fdeddefb` |
| 8 tam takım | bitti: 13 539 / 75 / 1 (beklenen tek kırmızı) | — |

## Hüküm 1 — düzenek ve sınıf sayımı (kod değişmeden; keşif, ön kayıt §0)

**Düzenek (tek cümle):** birleştiricinin kararı köken kaydının `name_merger.decisions` bölümüne yazılıyor (ilk
yinelemede `reconstructed/src/naming_provenance.json`, ikinci yinelemede `reconstructed/name_merger_provenance_iter1.json`)
ve `applied_name` koda gidiyor; temiz ad haritasını `output_formatter._build_naming_map` (c_namer haritaları + YALNIZ
`üst veriden` etiketli kararlar), dizinin `ad`'ını `cikti_agaci.koken_kayitlari_kur` / `karar_kaydi` (yine YALNIZ
`üst veriden`) kuruyor, `urun_olc` ise yalnız ilk yinelemenin c_namer haritasını (`reconstructed/src/naming_map.json`)
okuyordu.

Debian tmux 3.5a ← sembollü Mac tmux 3.8 ("düz" düzen), main ürünü (`urun-a2bdba99`), K0 bayrak kapalı / A0 açık.
Ölçülen 1 913 işlev (Ghidra adı `FUN_`, kendi dosyası, tanım okundu; tanımı okunamayan 3, birleşik dosyada 668).
Betik `ozet/betik/uyusmazlik_say.py`, çıktı `ozet/olcum/uyusmazlik_once.json`.

| Sınıf | K0 | A0 |
|---|---|---|
| birleştiricinin uyguladığı, o yinelemenin c_namer adından farklı karar | 100 (`bindiff_string_refs`) | 1 160 (`basvuru_dizgi` 264, `basvuru_yayilim` 896) |
| **koda giden ama `urun_olc`'un haritasında olmayan** | **100** | **1 159** |
| koda giden ama `out/naming_map.json`'da olmayan / farklı | 102 / 1 | 10 / 0 |
| koda giden ama dizinde (`ad`) olmayan (`ad_yazilmadi: ad_kodda_yok`) | 103 | 10 |
| haritada olup koda gitmeyen (`urun_olc` haritası; ölçülen nüfusta) | 0 | 0 |
| `_` önekli (kodda; Mach-O öneki, eski `BinaryDiffer` yolu) | 100 | 0 |

- **PK-4'ün bulgusu:** (a) "`urun_olc` bu adları görmüyor" TUTTU (K'de 100, A'da 1 159 kod adı ilk haritada yok; eski
  yöntem iki kolda aynı 136 / 1 851 veriyor). (b) "harita ve dizin `FUN_…` ile" KISMEN tuttu: bayrak açıkken
  birleştiricinin 1 160 adının 1 150'si ikinci yinelemede c_namer'a ön ad olarak geçtiği için `out/naming_map.json`'da
  ve dizinde zaten görünüyordu; kalan 10 c_namer kaynaklı (aşağıda). Bayrak kapalıyken (eski `BinaryDiffer` yolu)
  kusur tam: kodda `_` önekli 100 ad, ikinci yinelemenin c_namer haritasında öneksiz adla duruyor (koda gitmiyor:
  anahtar artık kodda yok), harita ve dizin o yüzden ad yazmıyor.
- **c_namer kaynaklı sınıf (birleştirici değil; onarım kapsamı DIŞI, ön kayıtta adlandırıldı):** K0'da 3, A0'da 10 işlev:
  sonraki yinelemenin c_namer adı koda gitmemiş (anahtar kodda yok) ya da c_namer haritasındaki `_` önekli ad koddan
  farklı; hiçbirinde birleştirici kararı yok (sayıldı: `karar_yok` 3 / 10). S8'de birleştirici kararı 0 iken aynı sınıf
  bulunabildiği için onarmak hüküm 4'ü bozardı.

## Teslimat 1 — `urun_olc` ürünün SON adını ölçer (`3fcf5353`)

- Yeni `scripts/measurement/kod_adi.py`: PK-4'ün `kod_adi_olc.py` yöntemi depoda, testli. Çıktı dizini
  `<ikili dizini>/out`; `out/src/function_index.json` adres → dosya → tanım adı (ilk tek başına `{` satırından önceki
  en çok 8 dolu satırlık imza bloğundaki ilk `ad(`). Birleşik dosya, dosyasız kayıt, diskte olmayan dosya ve tanımı
  okunamayan dosya ölçüye girmez, `kod_sayaci`'nda ayrı satır. Anahtar `FUN_<adres:08x>` (c_namer biçimi; PK-4'ün
  betiği Ghidra adını anahtar alıyordu: `entry` / `_FINI_0` gibi `FUN_` dışı jenerik adlarda ikisi ayrışabilir, bu
  hedeflerde sayı aynı çıktı). Köken (etiket / kanal kırılımı): adın ilk göründüğü kaynak (c_namer katmanı ya da
  birleştirici kararı; kanal `birlestirici:<kaynaklar>`).
- `urun_olc olc --harita son|ilk`: CLI öntanımı `son`; `ilk` eski davranış (JSON'u PK-4b öncesiyle aynı alanlar).
  Kitaplık işlevi `olc(..., harita=…)` öntanımı `ilk`: `haritayi_oku`'yu doğrudan kullanan öbür betikler
  (`scripts/arge/olcu/{taban_dok,catisma}.py`, `scripts/arge/olgu/olgu_tablosu.py`, `ustveri_{olc,urun}.py`) bu pakette
  değişmedi ve kör noktayı taşımayı sürdürüyor (dokunma listesinde; ayrı küçük iş).
- `son`da ikili başına `yontem_farki` (öbür yöntemin ad / doğru / nüfusta doğru sayısı ve adres sınıfları `ayni`,
  `yalniz_son`, `yalniz_ilk`, `ad_farkli_alt_cizgi`, `ad_farkli`); Markdown'da "Ad kaynağı" satırı.
- Bayatlayan sınamalar: `tests/test_urun_olc.py::test_cli_olc_ve_karsilastir` (sentetik kökte yalnız ilk harita var:
  `--harita ilk` eklendi); `tests/test_olcum_araci_d0.py::test_cli_siniflayici_farki_durdurur_secenekle_olcer` aynı
  nedenle bayat ama dosya listemde değil → yama `yamalar/PK4b__test_olcum_araci_d0.py.patch` (`git apply --check` geçti;
  kendi ağacıma uygulanmadı; tam takımda bu tek kırmızı beklenir).

### S8 geriye dönük denetim (B1; `ANA/s8_taban_46847c4f`, sekiz ikili; `ozet/olcum/s8_{son,ilk}.json`)

| | eski (`ilk`) | yeni (`son`) |
|---|---|---|
| ad verilen | 505 | 492 |
| doğru | 399 | 386 |
| nüfusta doğru (tam ad kapsamının payı) | 363 | 363 |

- **B1 tutmadı (ad verilen / doğru); nüfusta doğruda tuttu.** Fark sınıfı tek: `yalniz_ilk` 13 (Debian ikililerinin
  her birinde `entry` ve / veya `_FINI_0`: cat, sort, sqlite3, tmux, tree, zstd 2'şer, htop 1; Mac tmux 0). c_namer
  bu adreslere `FUN_<adres>` anahtarıyla ad yazmış (GT'ye göre doğru), ama Ghidra işlevi `entry` / `_FINI_0` adıyla
  bıraktığı için yer değiştirme koda ulaşmamış: kodda ad yok. 13'ünün hepsi nüfus dışı (CRT), hepsi "doğru".
  `yalniz_son`, `ad_farkli` 0 (S8'de uygulanan birleştirici kararı 0).
- **Geçmiş ölçümlere etkisi:** birleştiricisiz kollarda tam ad kapsamı etkilenmemiş; ad verilen ve doğru Debian ikilisi
  başına 1–2 fazla sayılmış (kesinlik birkaç binde bir yukarı). Birleştirici kararı olan kollar (başvurulu koşular:
  PK-1, PK-3, PK-4'ün `urun_olc` çıktıları) etkilenmiş: kodda olan adları görmüyordu (PK-4 bu yüzden kod ölçüsü
  kullandı). Geçmiş yeniden ölçülmedi.

## Teslimat 2 — harita ve dizinin `ad`'ı koddaki tanım adıyla (`2e228481`)

- Kusurun kökü iki yerde: `output_formatter._build_naming_map` (yazabildiğim dosya; ONARILDI) ve
  `cikti_agaci.karar_kaydi` (dizinin `ad`'ını kurucu buradan alır; dokunma listesinde → YAMA, uygulanmadı).
- `output_formatter.py`:
  - `_merger_applied_records`: uygulanan (`applied_name` dolu, anahtardan farklı), `üst veriden` OLMAYAN kararlar,
    kronolojik (c_namer katmanlarının köken kayıtları, sonra `name_merger_provenance*.json`). Kayıt c_namer kaydının
    alanlarıyla: `source` `name_merger` (yeni değer; yeni alan değil), `channel` kararın kaynakları, güven ve etiket
    karardan (uydurma değer yok).
  - `_separate_candidates`: eşlemesi kodla uyuşmayan (eşlemede olmayan) anahtarda, kod denetiminden
    (`_candidate_reason`) geçen son karar `mappings`'e girer; anahtarın eski kaydı adaylardan çıkar (bir anahtar tek
    bölümde). Kod denetimi yoksa (`not_checked`) eklenmez. Karar yoksa çıktı aynı (`sources` dahil).
  - `_align_index_names` (`_format_clean`'de kopyalamadan hemen sonra, C dalında): temiz çıktıdaki dizin kopyasında,
    kendi dosyası (birleşik değil) karar adını TANIMLAYAN ve `ad`'ı yok / dosyada tanımlı olmayan kayıtta `ad`,
    `etiket`, `guven`, `kanal` karardan; `ad_yazilmadi` kalkar, `sayim.ad_kodda_yok` azalır (`ad_kodda_yok_uygun`
    kurucunun sayımı olarak kalır: eski kaydın uygunluğu biçimleyicide bilinmiyor). Alan sırası kurucununki; `dosya`,
    `birim`, `grup`, `yol_kaynagi` değişmez; karar yoksa dosyaya dokunulmaz.
- **Sınır (açık):** çalışma alanının `reconstructed/project/function_index.json`'ı (kurucunun dosyası; ürünün
  `geri_kurma` adımı bunu okur) değişmez; temiz çıktının kopyası onunla artık ayrışabilir. Kök onarım
  `yamalar/PK4b__cikti_agaci.py.patch` (`karar_kaydi` üst veri dışı uygulanmış kararı da kayıt yapar). Yamalı yalıtılmış
  klonda (`yama_dogrula/`) iki sınama kırmızı: `test_ca_a_yol.py::TestKokenUyarlayici::test_karar_kaydi_yalniz_koda_giden_ust_veri`
  (kuralın kendisini kilitliyor) ve `test_ca_b_dizin.py::TestKokenOkuyucu::test_olcum_betigiyle_adres_basina_ayni_kayit`
  (`scripts/measurement/agac_olc.py`'deki aynı kuralla eşitlik) → yama uygulanırsa bu iki sınama ve `agac_olc.py`
  birlikte değişmeli. Ayrıca yama `koken_kayitlari_kur`'un sırasına (önce bütün c_namer katmanları, sonra bütün kararlar)
  bağlı: bir yinelemenin kararını sonraki yinelemenin koda giden c_namer adı izlediyse karar onu ezer, kurucunun kod
  denetimi adı yazmaz (bugünküne göre gerileme olabilir; bu koşuda ölçülmedi). `ad` düzeninde dosya yolları kayıttan
  türediği için yama yolları da değiştirir (öntanım `kume`'de değişmez). Öneri: kök onarım ÇA hattıyla birlikte, kronolojik
  sırayla ve yol planı eski kayıtlarla.
- **Dosya adı / `birim` önerisi (hüküm 3; yalnız öner ve say):** öntanım `kume` düzeninde dosya adı birimden (Ghidra
  adı) gelir: dizinde adı olan işlevlerin HEPSİ `FUN_…c` dosyasında (K1 261 / 261, A1 1 314 / 1 314; bu paketin
  hizaladığı 100 kaydın 100'ünde `dosya` ve `birim` aynı kaldı). Bu `kume` düzeninin tanımı, kusur değil. Adla
  adlandırma `ad` düzeninin işi; orada yol ad kaydından türer ve birleştiricinin adı ancak kök yamayla (yukarıda)
  kayda girer. Önerim: ÇA hattı kök yamayı `ad` düzeninde ölçsün (birleştirici adı alan dosya sayısı, çakışma eki).

## Ürün koşuları — önce (main, `urun-a2bdba99`) → sonra (dal, `urun-2e228481`)

Debian tmux ← sembollü Mac tmux, `PYTHONHASHSEED=0`, Ghidra kuyruğu (`PK4b`); yük 7–11 / 14 çekirdek. Dalın ağacı
`git archive 2e228481` + altı veri bağı. Ölçüm `ozet/olcum/`.

| | K0 → K1 (bayrak kapalı) | A0 → A1 (bayrak açık) |
|---|---|---|
| `urun_olc --harita son`: tam ad kapsamı | 136 / 1 851 → 136 / 1 851 | 1 190 / 1 851 → 1 190 / 1 851 |
| `urun_olc --harita ilk` (eski): tam ad kapsamı | 136 / 1 851 (iki kolda) | 136 / 1 851 (iki kolda) |
| `son`: ad verilen / doğru | 264 / 146 | 1 323 / 1 232 |
| `son ↔ ilk` sınıfları (aynı / yalnız son / yalnız ilk / `_` / farklı) | 164 / 100 / 2 / 0 / 0 | 164 / 1 159 / 2 / 0 / 0 |
| `out/naming_map.json` ↔ kod uyuşmazlığı | 103 → **3** | 10 → **10** |
| dizin (`ad`) ↔ kod uyuşmazlığı | 103 → **3** | 10 → **10** |
| kalan uyuşmazlığın sınıfı | c_namer, kararsız 3 | c_namer, kararsız 10 |
| `out/naming_map.json` `total_mappings` | 162 → 262 | 1 314 → 1 314 |
| `out/` dosya farkı (1 959 ortak; `report.*` hariç) | `README.md`, `naming_map.json`, `src/function_index.json`, `src/compile_commands.json` | `README.md`, `src/compile_commands.json` |
| çalışma alanı `reconstructed/project/function_index.json` | aynı (sha256) | aynı |

- **B2 tuttu:** yeni yöntem 136 → 1 190 (ana oturumun doğrulaması ve PK-4'ün koddan ölçümüyle eşit; toplam kesinlik
  146 / 264 → 1 232 / 1 323 da eşit). **B3 tuttu:** birleştirici kaynaklı uyuşmazlık 0; kalan K 3 (≤ 3), A 10 (önceden
  adlandırılan c_namer sınıfı; hiçbirinde karar yok).
- **Kod değişmedi:** iki kolda 1 955 kod / başlık / öbür dosya bayt eşit; `compile_commands.json` koşu dizini yolunu
  taşır (bilinen), `README.md` zaman ve (K'de) ad haritası sayıları. Çalışma alanının köken kaydı yalnız
  `ngram_locals.db_dir` (ürün ağacının yolu) farkıyla (PK-4'te de aynı).
- **Ad hattı kapısı (I-2):** `ad_bagi_olc.py islev_adi` K0 ↔ K1: `out/naming_map.json`'ın işlev adı kaydında değişen
  100 (hepsi hizalanan birleştirici adları). Decompile metni ve ad kanallarının girdisi değişmedi (kod bayt eşit), bu
  yüzden `yapisal` / `dogruluk` sayımı koşulmadı (değişecek girdi yok).

## Hüküm 4 — öntanımda bayt eşitlik

- **Biçimleyici düzeyi (Ghidra'sız; `ozet/betik/bicimleyici_yeniden.py`, `ozet/yeniden/`):** dalın kodu S8 tabanının
  (`ANA/s8_taban_46847c4f`) sekiz çalışma alanından `naming_map.json`'ı ve dizin kopyasını yeniden kurdu: **8 / 8 iki
  dosya da tabanla bayt eşit**, hizalanan kayıt 0. Yöntemin sadakati: main kodu K0 / A0'da tabanla bayt eşit üretti.
- **Ürün koşusu düzeyi:** dalın ürünüyle (`urun-2e228481`) S8'in sekiz ikilisi yeniden koşuldu (22:52–23:0x, kuyrukta,
  yük 10–13; `ozet/betik/s8_kos.sh`) ve `ANA/s8_taban_46847c4f` ile karşılaştırıldı (`ozet/betik/esitlik_olc.py`: PK-4'ün
  aracı; köken kaydı `s8_esitlik.HARIC_ALANLAR` maskesiyle, `out/` bayt, `report.*` hariç; `ozet/olcum/esitlik_s8_*.json`).
  **`out/naming_map.json` ve `out/src/function_index.json` 8 / 8 bayt eşit**; çalışma alanının ad haritası 8 / 8 eşit,
  köken kaydı 8 / 8 yalnız `ngram_locals.db_dir` (ürün ağacının yolu) farklı. `out/` ortak dosyaların (cat 142, sort
  299, tree 149, sqlite3 462, htop 665, Debian tmux 1 959, zstd 1 123, Mac tmux 2 637) farkı: her ikilide `README.md`
  (zaman / süre) ve `src/compile_commands.json` (koşu dizini yolu) + zstd'de `src/analysis/algorithms.md` (PK-4'ün
  iki ANA tabanı arasında da gördüğü koşudan koşuya değişen algoritma yorumu yerleşimi; bu paketin dokunmadığı yol).
  Yalnız bir tarafta olan dosya 0. **Hüküm 4 tuttu** (bilinen koşu bağımlı üç dosya dışında bayt eşit).

## Hüküm 5 — eski `BinaryDiffer` yolunun `_` önekli adları (onarım kapsamı dışı)

- Sınıf: K0 / K1'de birleştiricinin uyguladığı 100 `bindiff_string_refs` adının 100'ü kodda Mach-O öneki `_` ile
  (başvuru Mac ikilisi; ELF hedef). Eski yöntem bunları HİÇ görmüyordu (ikinci yinelemenin c_namer haritasında öneksiz
  ad, koda gitmemiş). A'da bu yol çalışmaz (bayrak açıkken `BinaryDiffer` çağrılmıyor; PK-4): 0.
- Yeni yöntemde: 100 ad verilen, **0 doğru** (tam eşitlik; kanal `birlestirici:bindiff_string_refs`). Biçim satırında
  (P-Ö1, karar dışı: `_` / harf farkı yok sayılır) K1'in doğru sayısı 146 → 240: bu 100 adın **94'ü doğru işleve
  önekli yazımla** gitmiş, 6'sı harf düzeyinde de yanlış.
- Yargı doğru mu: evet. Ürün ELF hedefin C koduna `_foo` yazıyor; o ikilinin sembolü `foo`. Kullanıcının gördüğü ad
  yanlış yazım; tam eşitlik bunu yanlış sayar, biçim satırı "işlev doğru, yazım yanlış" bilgisini ayrıca verir. Önekin
  soyulması (ya da yolun kanıt satırına indirilmesi) ayrı paket (PK-4 önerisiyle aynı).

## Hüküm 6 — geri kurma ölçüm kolu K4P / K5P (Debian tmux, `--hedef urun`, `--is 4`)

| Kol | K4P önce → sonra | K5P önce → sonra | gevşek (G) |
|---|---|---|---|
| bayrak kapalı (K0 → K1) | 447 → 447 | 636 → 636 | 699 → 699 |
| bayrak açık (A0 → A1) | 447 → 447 | 636 → 636 | 658 → 658 |

- **B5 tuttu** (düşen yok; hata sayıları da aynı: K 11 048 / 6 108, A 11 173 / 6 231). Ölçüm kolu `out/src`'yi okur
  (dizin kopyası K'de değişti) ama sayı değişmedi; ürünün `geri_kurma` adımının girdisi (çalışma alanının proje dizini)
  hiç değişmedi.

## Sınamalar ve mutasyon

- `tests/test_pk4b_son_ad.py` 13 sınama: tanım adı kuralı (2), dizin okuma sayaçları, çıktı dizini / anahtar biçimi,
  köken seçimi, `olc` `son` ↔ `ilk` uçtan uca (sentetik GT), dizinsiz koşu, CLI öntanımı, fark sınıfları, biçimleyici
  (kararlar yalnız uygulanan ve üst veri dışı, haritanın kod denetimi, kararsız çıktının değişmemesi, dizin hizalaması).
- Mutasyon `scripts/measurement/mutation_specs_pk4b.json`: **15 / 15 öldü** (ön kayıttaki m1–m13 + 2 ek). İlk koşuda
  m2 (imza sınırı) hayatta kaldı: sınama sınırı modülün sabitinden kuruyordu → sınama ön kayıttaki 8 ile sabitlendi,
  m2 öldü, tanım tümüyle yeniden koşuldu (15 / 15); `git diff` temiz.
- `urun_olc`'u içe aktaran yedi test dosyası 148 / 148; biçimleyiciye bakan on bir test dosyası 340 / 340.
- **Tam takım** (worktree `79010c0e`, yamasız; geçici veri bağlarıyla; 22:47–23:01, 856 sn, yük 8–13 / 14 çekirdek,
  yanında Ghidra koşuları; günlük `ozet/tam_takim.log`): **13 539 geçti / 75 atlandı / 1 kaldı**. Kalan tek test
  beklenen: `tests/test_olcum_araci_d0.py::test_cli_siniflayici_farki_durdurur_secenekle_olcer` ("nüfus eksik … çıktısız
  1": sentetik kökte `out/` yok, CLI öntanımı artık `son`). Yaması `yamalar/PK4b__test_olcum_araci_d0.py.patch`;
  denetim: CLI öntanımı `ilk`'e çevrilmiş mutantla (`mutation_probe --expect survived`) bu sınama geçiyor, yani tek
  kırmızı nedeni öntanım. Taban 13 528 / 74 / 0; fark: +13 yeni sınama, 1 geçen → kaldı (yukarıdaki), atlanan 74 → 75
  (hangi sınamanın atlandığına bakılmadı: ölçülmedi).

## Sapmalar

- **Ürün ağacı:** dalın ürünü `git archive 2e228481` ile `~/karadul_olcum/urun-2e228481`'e açıldı (ana depoda worktree
  açılmadı; altı veri bağı `urun-a2bdba99`'daki gibi). Git deposu olmadığı için `urun_kos.py` ağaç künyesi alamıyor
  (ilk S8 denemesi `cat`'te bu yüzden 1 sn'de düştü, kalanı durduruldu); S8 ve başvurulu koşular doğrudan
  `python -m karadul analyze` ile, `urun_kos`'un komut biçimiyle (PK-4 gibi). `isci_koku` künyesi alınmadı; `PYTHONPATH`
  ürün ağacı, cwd koşu dizini (P0'ın onardığı yol).
- **Kitaplık öntanımı `ilk`:** CLI öntanımı gönderim metnindeki gibi `son`; `olc()` işlevinin öntanımı `ilk` (içe aktaran
  öbür betikler sessizce değişmesin). Bu betikler (`taban_dok.py`, `catisma.py`, `olgu_tablosu.py`, `ustveri_*`)
  `haritayi_oku` ile kör noktayı taşımaya devam ediyor; ayrı küçük iş.
- **Ön kayıt B1** ad verilen / doğru için tutmadı (13 `entry` / `_FINI_0`); silinmedi, yukarıda sınıfıyla.
- **Dizin kopyası ↔ proje dizini ayrışması:** K'de `out/src/function_index.json` artık çalışma alanının
  `reconstructed/project/function_index.json`'ından farklı (100 kayıt). Kök onarım yama olarak (uygulanmadı).
- **Ad hattı kapısı** yalnız `islev_adi` ile (decompile metni değişmediği için `yapisal` / `dogruluk` koşulmadı).
- Başvurulu hedef olarak yalnız Debian tmux koşuldu (htop / sort koşulmadı: ön kayıttaki doğrulama sayıları tmux'taydı ve
  tek hedef iki kolu da kapsadı).

## Beklentiler (ön kayıt §2) — sonuç

| | Beklenti | Sonuç |
|---|---|---|
| B1 | S8'de eski ↔ yeni eşit | **tutmadı** (ad verilen 505 → 492, doğru 399 → 386: `entry` / `_FINI_0` 13); nüfusta doğru 363 = 363 tuttu; TAHMİN aralığı (ikili başına 0–10) içinde |
| B2 | Debian tmux yeni yöntem K 136, A 1 190 (± 0) | **tuttu** (136 / 1 190; eski yöntem iki kolda 136) |
| B3 | harita / dizin ↔ kod: birleştirici sınıfı 0; kalan K ≤ 3, A 10 (c_namer) | **tuttu** (K 103 → 3, A 10 → 10) |
| B4 | S8 öntanımda bayt eşit; başvurulu koşuda fark yalnız harita / dizin / README | **tuttu** (S8 8 / 8; K'de dört dosya, A'da iki koşu bağımlı dosya; kod bayt eşit) |
| B5 | K4P / K5P düşmez | **tuttu** (447 / 636 iki kolda, önce = sonra) |
| B6 | `_` önekli 100 ad yeni yöntemde yanlış, yargı doğru | **tuttu** (100 / 0 doğru; biçim satırında 94'ü doğru işlev) |

## Disk ve ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/PK4b/`: `ozet/` dışı silindi (≈ 2 766 MB: dört başvurulu kol, S8
  yeniden koşusu, biçimleyici yeniden kurma kopyaları, K4P / K5P derleme çıktısı, yama denetim klonları, başvuru bağları).
  Silmeden önce künyeler `ozet/`'e alındı (`kollar/<kol>/{karadul.yaml,kosu.log,BITTI,agac.txt}`, `s8_sonra/`,
  `onsoz_ozet/`, `ad_bagi/`). Kalan `ozet/` ≈ 1,6 MB.
- Ürün ağacı `~/karadul_olcum/urun-2e228481` (≈ 70 MB; `git archive` + altı veri bağı) silinmedi (ORTAK_D0 §3).
- Worktree'deki veri bağları (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `scripts/node_modules`) bırakıldı (§14), izlenmeyen dosya.

## PAKET BİTTİ
