# GK-D3 — K1 karşılaştırıcısının sertleştirilmesi (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD3.md`. Taban main `0616c7da` (dal `worktree-agent-a895b685f8aa9eb01`). Ön kayıt: `GK-D3_on_kayit.md`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD3/` (+ A kümesi çıktısı `GKD/gkd3_aday/`).

## Durum

| Adım | Durum |
|---|---|
| 0. Sekiz durum kırmızı test + ön kayıt | bitti (`e9aedf84`, 10:29; 8 / 8 bugünkü kodla `geçti`) |
| 1–9. Kalemler | bitti (`4164f204` … `8e906f69`, 10:32 – 10:41; her kalem ayrı commit) + Kalem 5 eki (`3b88fa06`) |
| Küçük sınama | bitti (10:42 – 10:44; aşağıda) |
| Dondurulmuş kümeler (H2) | bitti (son sürüm `3b88fa06`; 10:56 – 10:57) |
| A kümesi (H3) | bitti (10:57 – 10:59; geçiş ölçümü 11:00) |
| Mutasyon (H4) | bitti (65 / 65 öldü; 11:04) |
| Tam takım (H5) | bitti (11 854 / 28 / 0; 11:16) |

## Kalemler

- **Kalem 1 — İ-1 (`4164f204`, 10:32).** İçerik nesnenin başından (simgenin adresi; simgesiz kayıtta ve ELF bölüm simgesinde önceki sınır: dizgide önceki sonlandırıcının ardı, sabitte öğe sınırı, öbür bölümlerde önceki simge) sıradaki sınıra kadar; ek `Hedef.ek`'te (OZEL dahil) ve `hedef_karsilastir`'da ayrıca karşılaştırılır. Ek negatif / nesnenin dışında → `eksik`. Kısmen örtüşen iç başvuru → `eksik`. Bağlı kip: özgün `adres − ek`'ten tam boyla okunur. `Simge.bolum_simgesi` alanı eklendi (ELF STT_SECTION). Sekiz durumdan dördü (İ-1) artık `geçmedi`. Test +6 (H1'in 8'i dahil değil), mutant +5 (5 / 5 öldü).
- **Kalem 2 — İ-2 (`795ce659`, 10:33).** ELF `SHF_MERGE | SHF_STRINGS` bölümünün `sh_entsize`'ı `Bolum.oge`'de; sonlandırıcı öğe genişliğinde ve hizalı sıfır öğe; önceki sınır da öğe adımıyla. Genişlik 1, 2, 4 dışında ya da başlangıç hizasızsa `eksik`. Sekiz durumdan ikisi (İ-2) artık `geçmedi`. Test +3, mutant +3 (3 / 3 öldü).
- **Kalem 3 — İ-3 (`e7284447`, 10:34).** `_yuva_es(yuva, ham_ad)`: `yuva == hedef.ad` (ham simge); iki yönlü kabul kalktı; `_ciplak` yalnız `ad_adresi` / `addan_adres` aramasında. Önsöze dokunulmadı (GK-H). Sekiz durumun sekizi de artık `geçmedi` (H1 testleri yeşil). Test +2, mutant +2 (2 / 2 öldü).
- **Kalem 4 — İ-4 (`bd572a5c`, 10:35).** ELF'te `SHT_REL` (9), `SHT_RELR` (19), `SHT_CREL` (0x40000014) bölümü `sh_info`'daki ayrılmış (`SHF_ALLOC`) bölüme uygulanıyorsa bölüm `okunmayan_basvuru`; o bölümün işlev görüntüsü (nesne ve bağlı ikili) `hükümsüz` ("okunmayan başvuru biçimi", hükmün sonunda), o bölümdeki veri içeriği `eksik`. Test +4 (derlenmiş ELF'te `.rela.text`'in türü değiştirilerek üç biçim), mutant +3 (3 / 3 öldü).
- **Kalem 5 — İ-5 (`bca38384`, 10:36).** `sonlandirici_mi` (ret / retaa / retab, br / braaz / brabz / braa / brab, koşulsuz `b`, `brk`, `udf`; maskeler Arm bit düzeniyle) ve `sonlandiriciyla_biter`; `bayt_es` (parçalar `bayt_es` ile karşılaştırıldığı için parçalar da) ve `bayt_es_bagli` (aday ve özgün) hükmün sonunda `hükümsüz` ("işlev sonlandırıcıyla bitmiyor"). Sıfır sözcük `udf #0`'dır (sonlandırıcı). Bilinen maliyet: `test_soguk_parcasi_degisen_islev_gecmez`'in "iki derleme `geçti`" satırı artık `hükümsüz` (soğuk parça `bl _hata` ile bitiyor; ön kayıtta yazılıydı); testin asıl iddiası değişmedi. Test +24 (parametreli), mutant +4 (4 / 4 öldü).
- **Kalem 6 — İ-6 (`d9b75662`, 10:38).** `disari_dal`: başvurusuz `adr` (`0 immlo 10000 immhi Rd`, 21 bit bayt ofseti) hedefi `[0, n)` dışındaysa; başvurusuz değişmez yüklemesi (`opc 011 V 00 imm19 Rt`: ldr w / x, ldrsw, prfm, ldr s / d / q; okunan boy 4 / 8 / 4 / 0 / 4 / 8 / 16) hedef + boy işlevin dışına taşıyorsa; ayrılmamış V=1 opc=11; başvurusuz `adrp` → `True` (`hükümsüz`). Test +10, mutant +4 (4 / 4 öldü).
- **Kalem 7 — İ-7 (`819b74cf`, 10:39).** `_bagli_hedefler`: her `adrp`'nin hedef yazmacı (Rd) saklanır; sayfa içi başvurunun tabanı (Rn, bit 9:5) eşlendiği `adrp`'lerin Rd'si değilse `belirsiz` ("sayfa çifti kurulamadı"). Ad tabanlı yedek eşleme yalnız adın tek sayfası VARSA ve Rn o adın `adrp`'lerinden birinin Rd'siyse (eski koşul + yeni koşul; gevşetme yok). Hesaplanan adresin sayfası `adrp`'nin sayfası değilse `belirsiz` ("sayfa çifti tutarsız"). Test +3, mutant +3 (3 / 3 öldü).
- **Kalem 8 — İ-8 (`dce924be`, 10:40).** `_elf_yuvalar`: `GLOB_DAT` / `JUMP_SLOT` kaydının eki sıfır değilse yuva adlandırılmaz. `yuva_adi` saplama taraması: ilk koşulsuz yazmaç dalında (`br` / `blr` / `ret` ailesi, `0xD6…`/`0xD7…` sınıfı) durur; `ldr`'nin tabanı (Rn) o saplamadaki `adrp`'nin Rd'si değilse `None`. Test +2, mutant +3 (3 / 3 öldü).
- **Kalem 9 — İ-9 (`8e906f69`, 10:41).** `Hedef.yazilabilir` (YEREL ve OZEL veri hedefinde bölümden). OZEL hedef yazılabilir bölümde ya da `sifir` türündeyse `eksik` (simgesiz kayıt dahil). YEREL veri hedefinde iki tarafın yazılabilirliği farklıysa `farklı`. Bağlı Mach-O'da yazılabilirlik kesimin `initprot` yazma bitinden (nesne dosyasında kesim adı kuralı aynen; nesnenin tek kesimi rwx). Test +3 (bağlı dylib'de `__DATA_CONST` artık yazılabilir), mutant +3 (3 / 3 öldü).
- **Kalem 5 eki (`3b88fa06`, 10:57).** Ara ölçüm (`8e906f69` ile; aşağıda) P(a)'da 6 çiftin (sınama 3, ek 3) `geçmedi` → `hükümsüz` olduğunu gösterdi: çok parçalı işlevde ilk parça İ-5'le `hükümsüz` olunca `_parcalari_karsilastir` döngüden çıkıyor, sonraki parçanın farkı (`geçmedi`) görünmüyordu. Yön kuralını bozmuyor ama ön kaydın "bugün `geçmedi` olan `geçmedi` kalır" niyetine aykırı (bilgi kaybı). Düzeltme: önce bütün parçalarda `geçmedi` aranır, `hükümsüz` sonra. Test +1, mutant +1 (öldü). Aynı commit: eski üç mutantın (`gkd_bagli_yazilabilir`, `gkd_bagli_yuva`, `gkd_bagli_bilinmeyen`) bayatlayan `find` metni (İ-1 ve İ-3'ün değiştirdiği satırlar) düzeltildi. Dondurulmuş kümeler ve A kümesi bu son sürümle yeniden ölçülüyor; `8e906f69` sonuçları `GKD3/ara_8e906f69/`'da.

## Küçük sınama (A-42; 10:42 – 10:44)

- `kume_kucuk_tree` (`GKD/kucuk/tree/kume.json`, sha256 `de820eec…`), `8e906f69` ile (`GKD3/ara_8e906f69/kucuk_son.json`, 49,8 sn; `uptime` 10:42 yük 10,65 / 8,08 / 5,28, yük altında): P(c) **414 / 500 `geçti`, 0 `geçmedi`, 86 `hükümsüz`** (hepsi İ-5: 51 "işlev sonlandırıcıyla bitmiyor", 35 "ayrılmış parça hükümsüz: …"); N1 **0 / 90**, N2 **0 / 57**. Son sürümle (`GKD3/kucuk_son.json`) aynı sayılar.
- Geçiş ölçümü (`GKD3/gecis_olc.py`; `gecis_kucuk.json`): tek değişen kalem İ-5 (P(c) 86, P(a) 40 `geçti` → `hükümsüz`); yön ihlali 0. İ-5'in tetiklendiği son sözcük: hepsi `bl`.
- A kümesinden `debian/cat` (`GKD/gkd3_aday_cat/`, 3,1 sn): `geçti` 1 / 34 derlenebilen (28 Kasım'la aynı). **Sapma:** gönderim A kümesi çıktısını yalnız `GKD/gkd3_aday/` altına izin veriyordu; bu küçük deneme `GKD/gkd3_aday_cat/` (1,2 MB, yeni dizin; var olan hiçbir dosyaya dokunulmadı) altına yazıldı. Silinmedi (silme onay ister); ana oturum kaldırabilir.

## Ölçüm yolu

- Resmî sayılar `k1_olc.py` ile (değişmedi): `GKD3/kos_son.sh` (küçük, sınama, geliştirme, ek küme; ardından `GKD3/kos_aday.sh gkd3_aday`). Son koşu 10:56 – 10:59 (`uptime` 10:56 yük 5,13 / 6,89 / 6,47; 10:59 yük 10,85 / 8,49 / 7,19; yük altında); HEAD `3b88fa06`, `karsilastir_komut.py` sha256 `8b7c656d…` (A kümesi adımı başlarken HEAD `3d0f52bf` görünüyor: araya yalnız belge commit'i girdi, karşılaştırıcı aynı).
- Kalem başına geçişler `GKD3/gecis_olc.py` ile (`kos_gecis.sh`): karşılaştırıcının 11 sürümü (taban `0616c7da`, dokuz kalem, Kalem 5 eki; `git show` ile `GKD3/surumler/`'e çıkarıldı) her çift hücresinde ve A kümesinin her işlevinde yalnız `bayt_eş` (A-45) ile koşuldu; ardışık sürümler arasındaki her hüküm değişikliği sayıldı. Geçiş ölçümü taban sürümle 28 Kasım'ın sayılarını birebir verdi (sınama P(a) 1 297, A kümesi 254 / 184): kümeler ve nesneler aynı.
- Ara ölçüm (`8e906f69`, Kalem 5 ekinden önce): `GKD3/ara_8e906f69/`.

## H1 — sekiz durum

| Durum | taban | son | kapatan kalem | son hüküm nedeni |
|---|---|---|---|---|
| İ-1 nesne/macho `_f` (`tab[2]`, `{1,2,3,4}` ↔ `{9,9,3,4}`) | `geçti` | **`geçmedi`** | İ-1 | hedef farklı (içerik) |
| İ-1 nesne/macho `_s` (`"abcdef" + 2` ↔ `"XYcdef" + 2`) | `geçti` | **`geçmedi`** | İ-1 | hedef farklı |
| İ-1 nesne/elf `s` | `geçti` | **`geçmedi`** | İ-1 | hedef farklı |
| İ-2 nesne/elf `w` (`L"AB"` ↔ `L"AC"`) | `geçti` | **`geçmedi`** | İ-2 | hedef farklı |
| İ-2 nesne/elf `u` (`u"AB"` ↔ `u"AC"`) | `geçti` | **`geçmedi`** | İ-2 | hedef farklı |
| İ-1 bağlı/macho `_s` (aday `b.o` ↔ özgün `a.dylib`) | `geçti` | **`geçmedi`** | İ-1 | hedef farklı |
| İ-3 bağlı/macho `_g` (`_exit` ↔ `exit`) | `geçti` | **`geçmedi`** | İ-3 | hedef farklı |
| İ-3 bağlı/macho `_t` (`_tolower` ↔ `tolower`) | `geçti` | **`geçmedi`** | İ-3 | hedef farklı |

**H1 tuttu: 8 / 8 artık `geçti` almıyor** (sekizi de `geçmedi`). Testler: `TestK1Inceleme::test_durum_gecmez` (8 parametre; kaynak metni testin içinde, geçici dizinde `clang -c` / `-dynamiclib`; hiçbir çıktı çalıştırılmaz).

## H2 — dondurulmuş kümeler (yalnız `bayt_eş`; aynı kümeler, yalnız karşılaştırıcı değişti)

| Küme | P(c) `geçti` taban → son | P(c) `geçmedi` | P(c) `hükümsüz` | P(a) `geçti` | P(b) `geçti` | N1 kabul | N2 kabul |
|---|---|---|---|---|---|---|---|
| küçük (tree) | 500 → **414** / 500 | 0 | 86 | 302 → 262 / 1 000 | 36 → 36 / 2 500 | **0 / 90** | **0 / 57** |
| sınama (sqlite3 + redis) | 2 200 → **1 895** / 2 200 | **0** | 305 | 1 297 → 1 217 / 4 400 | 385 → 385 / 11 000 | **0 / 740** | **0 / 218** |
| geliştirme (tree + libzstd) | 1 655 → **1 510** / 1 655 | **0** | 145 | 946 → 903 / 3 310 | 265 → 265 / 8 275 | **0 / 707** | **0 / 142** |
| ek küme (tree + sqlite3 + redis) | 2 755 → **2 364** / 2 755 | **0** | 391 | 1 654 → 1 534 / 5 510 | 441 → 441 / 13 775 | **0 / 1 098** (sınama programları **0 / 742**) | **0 / 283** (sınama programları **0 / 218**) |

- Program başına P(c) son: sqlite3 1 018 / 1 100, redis 877 / 1 100, tree 469 / 555, libzstd 1 041 / 1 100.
- `komut_eş` bileşimleri (K4, K5, K4 + K5) bütün satırlarda `bayt_eş` ile aynı sayıyı verdi (`k1_olc.py` çıktısı); `kabul_edilen` listesi dört kümede de boş.
- **Yön kuralı (ölçüldü):** 11 sürüm × bütün hücreler; herhangi bir ardışık sürüm çiftinde `geçti` olmayan bir hücrenin `geçti` olduğu durum **0** (`gecis_*.json` → `yon_ihlali` hepsi boş). P(b) hiç değişmedi. P(c)'de `geçmedi` hiçbir sürümde 0'dan ayrılmadı.

**Kalem başına geçişler (hücre; `geçti` → `hükümsüz` aksi yazılmadıkça):**

| Kalem | küçük P(c) / P(a) | sınama P(c) / P(a) | geliştirme P(c) / P(a) | ek P(c) / P(a) |
|---|---|---|---|---|
| İ-1, İ-2, İ-3, İ-4, İ-6, İ-7, İ-8 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| **İ-5** | 86 / 40 | **297** / 74 (+3 `geçmedi` → `hükümsüz`) | **145** / 43 | **383** / 114 (+3 `geçmedi` → `hükümsüz`) |
| İ-9 | 0 / 0 | 8 / 6 ("hedef eşlenemedi": yazılabilir ya da sıfır dolu bölümde özel etiketli hedef) | 0 / 0 (4 P(c) hücresi zaten İ-5'le `hükümsüz`dü; nedeni "hedef eşlenemedi"ye döndü) | 8 / 6 |
| İ-5 eki | 0 / 0 | P(a) 3 `hükümsüz` → `geçmedi` | 0 / 0 | P(a) 3 `hükümsüz` → `geçmedi` |

- **N1 / N2:** 11 sürümün hepsinde kabul 0 (küçük 0 / 90, 0 / 57; sınama 0 / 740, 0 / 218; geliştirme 0 / 707, 0 / 142; ek 0 / 1 098, 0 / 283).

### Kalem 5'in maliyeti

| Küme | P(c) `geçti` → `hükümsüz` (İ-5) | pay | işlevin kendi sonu | ayrılmış parçanın sonu | son sözcük |
|---|---|---|---|---|---|
| küçük (tree) | 86 / 500 | %17,2 | 51 | 35 | hepsi `bl` |
| sınama | 297 / 2 200 | %13,5 | 113 | 184 | hepsi `bl` |
| geliştirme | 145 / 1 655 | %8,8 | 94 (son sürümde 90'ı bu nedenle, 4'ü İ-9 nedeniyle `hükümsüz`) | 51 | hepsi `bl` |
| ek küme | 383 / 2 755 | %13,9 | 164 | 219 | hepsi `bl` |
| A kümesi (mac + Debian) | 0 / 438 `geçti` | %0 | — | — | (`geçti` alanların hepsi `ret` / `b` ile bitiyor) |

- **Sondaki dolgu (`nop`), sıfır sözcük ve işlev içi veri (atlama çizelgesi) yüzünden `hükümsüz`: 0** (her kümede). Sınıflama: tetiklenen görüntünün (işlev ya da parça) son sözcüğü `bl` / `blr` ailesi / `nop` / koşullu dal / diğer; ölçülen yalnız `bl`. Yani İ-5'in bütün maliyeti **dönmez çağrıyla biten işlev ve soğuk parça** (`abort`, `exit`, `__assert_rtn`, redis'in `_serverPanic` türü): derleyici dönmez çağrıdan sonra komut koymuyor. Kural gevşetilmedi; karar ana oturumun (aşağıda "Öneriler").
- P(a)'daki maliyet: küçük 40, sınama 74, geliştirme 43, ek 114 hücre (aynı neden).

## H3 — A kümesi (girdi `ANA/s8_taban_534e252b`, 8 çıktı; `bayt_eş`)

Koşu `GKD3/kos_aday.sh gkd3_aday` (çıktı `GKD/gkd3_aday/`, 62 MB; 10:57 – 10:59, yük altında). Özgün ikililer çalıştırılmadı. Derlenebilen işlev sayıları 28 Kasım'la aynı (mac/tmux 546, Debian 1 085; `GKD3/aday_fark.py` işlev işlev doğruladı: derlenebilirliği değişen işlev 0).

| | 28 Kasım (`GKD/aday`) | GK-D3 (`GKD/gkd3_aday`) | değişen |
|---|---|---|---|
| mac/tmux `geçti` | 254 / 546 | **253** / 546 | 1 |
| mac/tmux `geçmedi` / `hükümsüz` | 292 / 0 | 293 / 0 | |
| Debian (7 ikili) `geçti` | 184 / 1 085 | **184** / 1 085 | 0 |
| Debian `geçmedi` / `hükümsüz` | 900 / 1 | 900 / 1 | |

- **Değişen tek işlev:** mac/tmux `src/subsystem_memory/FUN_1000a3da8.c:FUN_1000a3da8` (0x1000a3da8): `geçti` (`-O1 -O2 -Os -O3`) → `geçmedi` (beş düzeyde "hedef farklı"). Kaynağında `_bzero(ptr, param_2)` çağrısı var; kalem **İ-3** (geçiş ölçümü: yalnız İ-3 sürümünde değişiyor). `K1_INCELEME.md`'nin öngördüğü işlev.
- Kalem başına (geçiş ölçümü, `GKD3/gecis_aday.json`, 11 sürüm, 138,8 sn): İ-1 0, İ-2 0, **İ-3 mac 1**, İ-4 0, İ-5 0 (A kümesinde sonlandırıcısız biten aday hiçbir düzeyde yok), İ-6 0, İ-7 0, İ-8 0, İ-9 0, İ-5 eki 0. Yön ihlali 0. **Yeni `geçti` 0.**
- **H3 tuttu:** mac 254 → 253, Debian 184 → 184.

## H4 — mutasyon

`scripts/measurement/mutation_specs_gk_d.json`: **65 mutant (34 eski + 31 yeni), 65 / 65 öldü** (`GKD3/mutasyon.log`, 11:04, son kod `8b7c656d…`). Yeni mutantlar kalem başına: İ-1 5, İ-2 3, İ-3 2, İ-4 3, İ-5 4 (+1 Kalem 5 eki), İ-6 4, İ-7 3, İ-8 3, İ-9 3; her biri düzeltmeyi geri alır ya da gevşetir.

Bayatlayan eski `find` metinleri (düzeltildi, anlamı aynı): `gkd_bagli_yazilabilir` (İ-1 bağlı kip satırı `hedef.ek < 0 or …` öneki aldı), `gkd_bagli_yuva` ve `gkd_bagli_bilinmeyen` (İ-3: `_yuva_es(yuva, ad)` → `_yuva_es(yuva, hedef.ad)`), `gkd_parca_hukumsuz` (Kalem 5 eki: parça döngüsü `hukumsuz` değişkenine yazıyor). İlk tam koşuda (11:02) `gkd_parca_hukumsuz` "find eşleşmedi" verdi; düzeltildikten sonra 65 / 65.

## H5 — test

- `tests/test_gk_d_k1.py`: **83 → 149 test** (+66; parametreli olanlar ayrı sayılır), hepsi yeşil. Yeni sınıflar: `TestK1Inceleme` (H1, 8), `TestGKD3Icerik`, `TestGKD3Dizgi`, `TestGKD3IceAktarilan`, `TestGKD3OkunmayanBasvuru`, `TestGKD3Sonlandirici`, `TestGKD3Degismez`, `TestGKD3SayfaCifti`, `TestGKD3Yuva`, `TestGKD3Yazilabilirlik`. clang gerektirenler clang yoksa atlanır; derleyicili testler yalnız `clang -c` ve `-dynamiclib` bağlama yapar, hiçbir çıktı çalıştırılmaz.
- Değişen eski test satırı (1): `TestDerleyiciyle::test_soguk_parcasi_degisen_islev_gecmez`'in "aynı kaynağın iki derlemesi `geçti`" satırı → `hükümsüz` ("ayrılmış parça hükümsüz: işlev sonlandırıcıyla bitmiyor"); ön kayıtta yazılıydı.
- **Tam takım (bir kez, sonda; 11:05 – 11:16): 11 854 geçti / 28 atlandı / 0 kaldı** (152 seçim dışı; 665,6 sn; `uptime` 11:16 yük 7,26 / 5,31 / 5,45; yük altında) = 11 788 + 66. Komut: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider` (HEAD `5e49501d`, karşılaştırıcı `8b7c656d…`). Çıktı `GKD3/tam_takim.log`. Geçici bağlar (`vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, üç `signatures_homebrew*.json`) koşudan önce ana ağaca sembolik bağ olarak kuruldu, commit'lenmedi, koşudan sonra kaldırıldı; `git status` temiz.

## Beklentiyle karşılaştırma (`GK-D3_on_kayit.md`)

| Beklenti | Ölçülen | Tuttu mu |
|---|---|---|
| H1: sekiz durumun hiçbiri `geçti`; sekizi `geçmedi` | 8 / 8 `geçmedi` | tuttu |
| H2: P(c) `geçmedi` 0 | 0 (dört kümede, 11 sürümde) | tuttu |
| H2: N1 / N2 kabulü 0 (sınama 0 / 740, 0 / 218; geliştirme 0 / 707; ek 0 / 742, 0 / 218) | aynı | tuttu |
| H2: P(a), P(b) `geçti` yalnız azalır | P(a) azaldı, P(b) aynı; `geçti` olmayan → `geçti` 0 | tuttu |
| İ-1 P(c) 0–20 | 0 | tuttu |
| İ-2, İ-3, İ-4, İ-7, İ-8 P(c) 0 | 0 | tuttu |
| **İ-5** sınama 200–400 / geliştirme 50–150 / ek 250–500 | 297 / 145 / 383 | tuttu (geliştirme üst sınıra 5 kala) |
| İ-6 0–10 | 0 | tuttu |
| İ-9 0–10 | sınama 8, geliştirme 0, ek 8 | tuttu |
| P(a) sınama 1 050–1 250 | 1 217 | tuttu |
| H3: mac 254 → 253 (`_bzero` çağıranı), Debian 184 → 184, yeni `geçti` 0 | aynı | tuttu |
| H3 kalem: İ-7 0–2, öbürleri 0 (İ-3 mac 1) | aynı | tuttu |
| H4: ≥ 43 mutant, hepsi ölür | 65 / 65 | tuttu |
| Yön kuralı notu: "bugün `geçmedi` olan `geçmedi` kalır" | `8e906f69`'da 6 P(a) hücresi `geçmedi` → `hükümsüz` (yön kuralına uygun ama niyete aykırı) | **tutmadı**; Kalem 5 ekiyle düzeltildi, son sürümde 0 |

## Okurken görülen, listede olmayan kabul yolu (düzeltilmedi; kayıt)

1. **arm64e saplaması (`__auth_stubs`).** `BagliCozucu.yuva_adi` saplamayı `adrp` + `ldr [Rn, #imm]` diye çözüyor. arm64e biçimi `adrp x17, sayfa; add x17, x17, #ofset; ldr x16, [x17]; braa x16, x17`: `add` hesaba katılmadığı için yuva `sayfa + 0` okunur ve sayfanın ilk yuvasının adı döner (yanlış ad → yanlış `eş`). İ-8'in taban denetimi bunu yakalamaz (`ldr`'nin tabanı x17 = `adrp`'nin Rd'si). Mach-O okuyucu `cpusubtype`'a bakmıyor. Bugünkü sayıları etkilemiyor: mac/tmux `cpusubtype` 0 (arm64), `__auth_stubs` yok (okundu). Önerilen onarım: tarama `ldr`'den önce aynı yazmaca `add` görürse ofseti eklesin ya da arm64e'de `hükümsüz`.
2. Bulunmadı: başka bir yanlış kabul yolu. (Okunan: `_maskeli`, `hedef_karsilastir`, `_hedef_kur`, `_icerik`, `_bagli_hedefler`, `esle`, `yuva_adi`, `_parcalari_karsilastir`, `disari_dal`, Mach-O / ELF başvuru okuyucuları. ELF'te `R_AARCH64_ADR_PREL_LO21`, `CONDBR19`, `TSTBR14`, `PREL32` vb. `DESTEKSIZ` / iç başvuruda `eksik` → `hükümsüz`; Mach-O `SUBTRACTOR` aynı.)

## Öneriler (yapılmadı; karar ana oturumun)

1. **İ-5'in maliyeti dönmez çağrı.** P(c)'nin %8,8–17,2'si ve A kümesinde 0. Kapsamı geri kazandırmanın yolu "son sözcük `bl` ve iki tarafta aynı, dönmez olduğu bilinen hedef (`abort`, `exit`, `__assert_rtn`, `__stack_chk_fail`, …)" kabulü olabilir; ama bu yeni bir kabul kuralıdır (GKD3 "yeni kabul kuralı ekleme"): ayrı ön kayıt ve N1 ölçümü ister. Bağlı kipte dönmezlik özgün tarafta da (yuva adı) doğrulanmalı.
2. Kalem 5 ekinin genellemesi: `bayt_es` içindeki öbür sondaki `hükümsüz` denetimleri (okunmayan başvuru, sonlandırıcı, dışarı dal) zaten bayt ve hedef karşılaştırmasından sonra; aynı sıra kuralı `_parcalari_karsilastir`'da artık uygulanıyor. Başka yerde `hükümsüz`ün `geçmedi`yi gizlediği yol görülmedi.

## Dosyalar, sha256, koşu kökleri

- Değişen depo dosyaları (hepsi izin listesinde): `karadul/reconstruction/gerikurma/karsilastir_komut.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`; yeni `GK-D3.md`, `GK-D3_on_kayit.md`. `k1_olc.py` değişmedi.
- `karsilastir_komut.py` sha256: önce `0dead860b5138bf4d4b30e78e2d7fbe164e3034158a8f88e77413c3383220b25`, **sonra `8b7c656d0cd9cf84af8877b10c36bffde05fef3101abb997a4879d49e7603ccc`**.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKD3/` (1,3 MB: betikler `kos_son.sh`, `kos_aday.sh`, `kos_gecis.sh`, `gecis_olc.py`, `aday_fark.py`, `ozet.py`, `mutant_ekle.py`, `m_i*.json`; ölçümler `olcum_{sinama,gelistirme,ek}.json`, `kucuk_son.json`, `gecis_{kucuk,sinama,gelistirme,ek,aday}.json`; günlükler; karşılaştırıcının 11 sürümü `surumler/`; ara ölçüm `ara_8e906f69/`). A kümesi çıktısı `GKD/gkd3_aday/` (62 MB); küçük deneme `GKD/gkd3_aday_cat/` (1,2 MB; yukarıdaki sapma). `GKD/` altındaki var olan hiçbir dosya değişmedi.

## Kapanış (11:18)

**İlk satır (gerçek sayı):** bağımsız incelemenin sekiz durumunun **8'i de artık `geçti` almıyor** (sekizi `geçmedi`); sınama programlarında N1 kabulü **0 / 740**, N2 **0 / 218** (ek kümede 0 / 742, 0 / 218); A kümesinde `bayt_eş` `geçti` **mac/tmux 254 → 253, Debian 184 → 184**.

- H1 tuttu (8 / 8). H2 tuttu (P(c) `geçmedi` 0; N1 / N2 0; P(a) ve P(b) yalnız azaldı; yön ihlali 0). H3 tuttu (tek değişen işlev `FUN_1000a3da8`, `_bzero` çağıranı, İ-3). H4 tuttu (65 / 65). H5 tuttu (149 K1 testi; tam takım 11 854 / 28 / 0).
- Kalem 5'in maliyeti: P(c)'de küçük 86 / 500, sınama 297 / 2 200, geliştirme 145 / 1 655, ek 383 / 2 755 çift `geçti` → `hükümsüz`; hepsi dönmez çağrıyla (`bl`) biten işlev ya da soğuk parça; dolgu / veri yüzünden 0; A kümesinde 0.
- Doğrulanmayan / kalan: arm64e saplaması (yukarıda; bugünkü ikilileri etkilemiyor, düzeltilmedi). İ-4 ve İ-2 yalnız yapay / yamalı nesneyle ve A kümesinin ELF tarafında ölçüldü (etkisi 0); gerçek `SHT_REL` / `SHT_CREL` üreten derleyici çıktısıyla **ölçülmedi**. İ-7 ve İ-8'in gerçek ikilide değiştirdiği hüküm 0 (yalnız yapay testle sınandı).
- Sapma: küçük deneme `GKD/gkd3_aday_cat/` altına yazıldı (izin `GKD/gkd3_aday/` idi); var olan dosyaya dokunulmadı.

Commit'ler (bu dal, `0616c7da`'dan sonra; sırayla): `e9aedf84` ön kayıt + kırmızı testler · `4164f204` İ-1 · `795ce659` İ-2 · `e7284447` İ-3 · `bd572a5c` İ-4 · `bca38384` İ-5 · `d9b75662` İ-6 · `819b74cf` İ-7 · `dce924be` İ-8 · `8e906f69` İ-9 · `8122f8fc` belge · `3b88fa06` İ-5 eki · `3d0f52bf` belge · `6a7a280e` mutasyon · `5e49501d` belge · bu kapanış commit'i.

## PAKET BİTTİ
