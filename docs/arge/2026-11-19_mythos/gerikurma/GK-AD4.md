# GK-AD4 — eşik altı yerel / parametre adı koda değil öneri satırına (bayrak `analysis.yerel_ad_esigi`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD4.md`. **Taban:** main `4ba6f282` (worktree `716ae688`'den `--ff-only`). **Ön kayıt:** `GK-AD4_on_kayit.md` (`eb116fa9`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD4/`. **Sert son:** 11:15. Başlangıç 09:30; `uptime` 09:34 yük 4,47 / 4,81 / 5,71; ürün koşuları sırasında 7–9.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma + envanter | bitti (§1) |
| 2 | Ön kayıt | bitti, `eb116fa9` |
| 3 | Ölçülmüş tablo + karar kuralı | bitti, `e4947dba` (`karadul/core/yerel_ad_olcumu.py`; `naming_labels.A14_EN_AZ_PROGRAM`; yama `docs/arge/2026-11-23_dalga1/yamalar/GKAD4__config.py.patch`) |
| 4 | c_namer kapısı (R2), R1 kapısı | bitti, `7960b1bd`, `c1fbcc3d` |
| 5 | Öneri satırı | bitti, `bb0b2e9c`; testler `78d43068`, `d5170e00` (19); ölçüm betiği `e0f7491d`, `12b0e445` |
| 6 | Ürün koşuları | bitti: `cat` küçük sınama 09:41 (tuttu) → S8 a14 8 / 8 (09:42–09:56), S8 kapalı 8 / 8 (09:43–09:58), belirlenimcilik ikinci koşusu `cat` + `tree` (10:01); hepsi çıkış 0 |
| 7 | Ad hattı kapısı, derlenebilirlik, K'daki doğru adların izi | bitti (§3–§5) |
| 8 | Okunabilirlik örneği | bitti (koşu kökünde: `ozet/okunabilirlik_ornegi_tree.md`) |
| 9 | Mutasyon | bitti (§7): yeni 28 / 28, eski 213 / 213 |
| 10 | Tam takım | §8: 13 339 / 69 / 0 (yük kısıtından önce başlamıştı; resmî koşu ana oturumun) |

## 1. Adın koda girdiği yollar (envanter)

- **R2 (`c_namer.analyze_and_rename`):** aday anahtarı `işlev::ad` (yerel; `_is_local_name_key`) → karar döngüsünde en güvenli aday → çakışma eki (`_name_validity.unique_name`, işlev kapsamlı `local_used`) → `per_func_maps[işlev][ad]` → `AhoReplacer` ile dosyaya (dosya adı = Ghidra işlev adı). Kanallar: `type_based`, `api_param`, `body_param`, `dataflow`, `local_var` (işçide), `passthrough` (ana süreçte, `_propagate_passthrough_params`), Fortran stratejileri. Köken kaydı `per_function[işlev][ad]` (`add_rename`).
- **R1 (`semantic_namer.rename`):** c_namer'ın (ve tip / birleştirme adımlarının) yazdığı kodu okur; Faz 1 işçide (`algorithm_template`, `signature_based`, `struct_context`, `type_heuristic`, `call_context`), Faz 2 ana süreçte `call_graph_propagation` (yalnız adı hâlâ otomatik / jenerik olan parametreye: `_is_auto_or_generic_name`); `_resolve_conflicts` → `all_names` → `_apply_names_to_code`. Kayıt `param_naming_map.json` + köken kaydının `semantic_params` bölümü.
- **Sonraki adımlar:** R1 yayılımı c_namer'ın yazdığı parametre adına bakar (ad varsa atlar) → `a14`'te c_namer adı yazmayınca R1 aynı parametrelerde ateşler (öneriye iner). Çakışma eki yalnız koda yazılan adlar arasında (öneriye inen ad `local_used`'a girmez).
- **Köken kaydı okuyucuları:** ürün içinde `pipeline/steps/semantic_naming.py`, `_feedback_naming_bindiff.py`, `_feedback_typing_extras.py`, `_feedback_naming_merger.py`, `lm/tools/read_more.py`, `reconstruction/c_project_builder.py`, `reconstruction/tarif/alt_kanal.py`. Hiçbiri `per_function` bölümünü okumuyor (`grep`); a14 koşuları 8 / 8 hatasız geçti; LM aracı testle aynı çıktı (Y7). Ölçüm betiklerinden `ad_uzlasma_olc.py`, `function_f1.py`, `measure.py`, `p11_olc.py`, `saglamlik_denetle.py` `per_function` okuyor: **a14 kökünde `yazim: oneri` kayıtlarını ayırmıyorlar** (bayrak kapalıyken alan yok, etkisi yok; a14 kökü ölçülecekse önce bu ayrım).

## 2. Karar kuralı ve tablo

- Kural (A-14, tek yer `karadul/core/yerel_ad_olcumu.py`): ad koda ancak ölçülmüş satırının Wilson %95 alt sınırı ≥ `AD_ESIGI` (10 / 11 ≈ 0,909; `naming_labels`) **ve** satır ≥ `A14_EN_AZ_PROGRAM` (3) bağımsız programda ölçülmüşse yazılır; satır yoksa öneri.
- Satır seçimi: önce bileşim satırı (`sınıf:kanal+kanal`; sınıf `tek` / `ayni_ad` / `celiski`; ürün `ayni_rol`'ü hesaplayamaz, `celiski` sayılır), yoksa kanal satırı; ikisi de yoksa ölçülmemiş → öneri.
- Tablo: GK-AD2 ölçümü (`YEREL_AD_OLCUMU`, 9 kanal + 15 bileşim satırı; kaynak `YEREL_AD_OLCUM_KAYNAGI`). **Bugün hiçbir satır geçmiyor**; en iyi satır `ayni_ad:api_param+body_param` 9 / 9 (4 program) → Wilson alt 0,70. Geçmek için en az 39 / 39 gerekir.

## 3. Ölçüm: Debian 7, bayrak a14 (K = `ANA/s8_taban_716ae688`)

Betik `scripts/arge/gerikurma/yerel_ad_esigi_olc.py` (bağ ve DWARF yargısı `ad_bagi_olc.py`'den); çıktı `GKAD4/ozet/olcum/yerel_ad_esigi.json`.

| Nicelik | K | a14 |
|---|---|---|
| Koda yazılan yerel / parametre adı (bağ) | 25 789 | **0** |
| Öneri (R2 + R1, öneri dosyaları) | – | 28 228 (4 041 işlev; ortanca 4, en çok 80) |
| Belge bloğuna yazılan `@oneri` satırı | – | 25 733 (+203 "… öneri daha" satırı) |
| Sınırı (24) aşan işlev | – | 203 |
| Çelişkili öneri (rakip adla) | – | 9 135 |
| Aynı işlevde aynı (Ghidra adı, ad) çifti iki kanaldan (fazlalık satır) | – | 635 |
| Doğru DIE (gevşek) | 596 kodda | öneride 575, blokta 573 |
| Doğru DIE (tam) | 230 kodda | öneride 242, blokta 242 |

**K'daki 596 doğru adın (DIE, gevşek) izi:** öneride kalan 538 (%90,3), blokta 536 (%89,9); tam ölçütte 219 / 230 (%95,2) ikisinde de. Kaybedilen 58: 50'si `R1:call_graph_propagation` (DIE'nin öneride hiç bağı yok), 8'i yanlışa döndü (3 yayılım, 4 `local_var`, 1 `type_heuristic`); blokta ek 2 `local_var` sınırla kesildi. Yeni doğru 37 (K'da yanlıştı): `type_heuristic` 24, yayılım 12, `call_context` 1.

**Neden 50 yayılım adı kayboldu:** R1 yayılımı kaynağını koddan okur (c_namer'ın yazdığı komşu parametre adı). a14'te c_namer koda yazmayınca yayılımın kaynağı yok: yayılım bağı 798 → 283. Buna karşılık R1'in Faz 1 kanalları artık Ghidra adlarında ateşliyor: `type_heuristic` 69 → 2 415, `call_context` 4 → 612.

**Kanal kanal bağ (K → öneri):** R2 kanalları birebir aynı (api_param 1 122, body_param 5 475, dataflow 1 542, local_var 16 488, passthrough 289, type_based 2). Blokta `local_var` 14 079 ve `dataflow` 1 495 (sınırla kesilen).

## 4. Ad hattı kapısı (I-2)

- `ad_bagi_olc.py dogruluk --kol K --kol A14` (Debian 7): A14 kolunda yargılanacak bağ yok; geçiş gevşek `dogru_to_yok` 596, `yanlis_to_yok` 7 414; tam 230 / 7 780. Çıktı `GKAD4/kapi/`.
- `yapisal K → A14` (S8): `dustu` 38 632 (Debian 25 789 + mac/tmux 12 843), `eklendi` 0, öbür sınıflar 0.
- `islev_adi`: K → kapalı 0; K → A14 ve kapalı → A14 **1** (mac/tmux; Debian 7'de 0). Kazanılan kayıt bir imza kimlik kaydı (`signature_db:kimlik`, libSystem); K'da `candidates`'te `not_in_code` idi. K'da bu adla 74 yerel değişken vardı (c_namer adı), a14'te 0; ad yerelle çakışmayınca tanım yeni adı taşıdı. İşlev adı kanalına dokunulmadı; değişiklik çakışmanın kalkmasından.

## 5. S8 derlenebilirlik (Y6; ölçüm kolu, `urun_onsoz_olc.py`, GK-G1 kolları)

| Kol | önce (K) | sonra (a14) | düşen / kazanılan dosya |
|---|---|---|---|
| K4P | 1 946 | **1 604** | 342 / 0 |
| K5P | 2 870 | **2 836** | 34 / 0 |
| G (her iki kolda) | 3 173 | 3 148 | – |

"Önce" bugün yeniden ölçüldü ve GK-G1 sayısını verdi (1 946 / 2 870). Düşen 342 dosyanın bütün hataları tip uyuşmazlığı (`deger_tip_uyusmazligi`: işaretçi ↔ tamsayı ataması, ikili işlemde geçersiz işlenen; `cagri_tip`). **Neden:** c_namer'dan sonraki tip adımı (`reconstructed/typed`) jenerik adlı yerelleri (`uVar1`, `lVar3` …) yeniden tipliyor (`xtride_typer._GENERIC_VAR_RE` kapısı); K'da c_namer'ın (çoğu yanlış) adları bu değişkenleri o adımdan saklıyordu. Örnek: htop'ta bir işlevde `ulong uVar1` `src`'de doğru, `typed`'da `void * uVar1`; Debian tmux çıktısında `void * x;` bildirimi K 22 → a14 1 353. Bu, a14'ün açığa çıkardığı tip adımı kusuru; düzeltmesi bu paketin kapsamı dışında (tip adımı dosyaları tehlikeli dosya listesinde değil ama gönderim kapsamı ad yazımı). Öneri: tip adımının jenerik ad kapısı Ghidra tipi somut (`ulong` / `long`) olan değişkeni yeniden tiplemesin ya da kendi isabeti ölçülsün; o zamana kadar a14 ürünle birlikte açılmamalı.

## 6. Ön kayıtla kıyas (Y1–Y10)

| No | Ölçüt | Beklenen (ön kayıt) | Ölçülen | Hüküm |
|---|---|---|---|---|
| Y1 | Bayrak kapalı: çıktı tabanla bayt eşit (S8, rapor dışı) | 8 / 8 | ad kayıtları (`naming_map`, `param_naming_map`) 8 / 8 bayt eşit; köken kaydı yalnız veri kökü yolu farklı; `out/` C kodu 7 / 8 bayt eşit; zstd'de 2 dosya yalnız sıra farkı (algoritma ekinin iki aynı adlı thunk'tan hangisine düştüğü ve algoritma listesi sırası; sıralı satırlar eşit; aynı fark iki eski taban `716ae688` / `9f346e41` arasında da var → önceden var olan belirlenimsizlik); raporlar yalnız zaman / süre / yol | tuttu (zstd sıra farkı not) |
| Y2 | a14: koda yazılan yerel / parametre adı | 25 789 → 0 | 25 789 → 0 | tuttu |
| Y3 | Öneri sayısı; ortanca / en çok; sınıra takılan | TAHMİN 26 000–32 000; 4–6; 80–120; 180–300 | 28 228; 4; 80; 203 | tuttu |
| Y4 | K'nın 596 doğru adının önerideki payı | 596 / 596; blokta ≥ 585 | 538 / 596 (%90,3); blokta 536 / 596 | **tutmadı** (50 R1 yayılım adı kaynağını kaybetti) |
| Y5 | Değişen işlev adı; kodda yeni kanal; öneride R1 yayılımı | 0; 0; TAHMİN +200 – +1 500 | Debian 7: 0, S8: 1 (mac/tmux, çakışma kalktı); kodda 0; yayılım 798 → 283 (−515), artış `type_heuristic` +2 346 ve `call_context` +608'de | **kısmen**: işlev adı S8'de 1; yayılım tahmini yön olarak yanlış |
| Y6 | S8 derlenen dosya K4P / K5P | değişmez ya da artar | K4P 1 946 → 1 604, K5P 2 870 → 2 836 | **tutmadı** (tip adımı jenerik adları yeniden tipliyor, §5) |
| Y7 | Köken kaydı okuyucuları yeni alanla çalışır | çalışır | LM aracı testle aynı çıktı; ürün okuyucuları `per_function` okumuyor; a14 8 / 8 hatasız | tuttu (arayüz ayrıca sınanmadı) |
| Y8 | Belirlenimcilik | bayt eşit | `cat`, `tree` ikinci a14 koşusu: C çıktısı, öneri dosyaları, ad kayıtları ve köken kaydı bayt eşit; raporlar yalnız zaman | tuttu |
| Y9 | Mutant ≥ 15 hepsi ölür; eski tanımlar yine ölür | hepsi ölür | yeni 28 / 28 (ilk koşuda 27 / 28; sınama eklendi); eski 213 / 213 | tuttu |
| Y10 | 119'da bayrak kapalı geriye gitme yok | kod yolu değişmiyor | testler + S8 kapalı ad kayıtları bayt eşit; tam 119 ana oturumun | dolaylı tuttu |

## 7. Mutasyon

- `scripts/measurement/mutation_specs_gk_ad4.json`, 28 mutant (bayrak kapısı, kapsam sınırı, karar / tablo okuma, eşik ve program sınırı, Wilson, uzlaşma sınıfı, ad türü, bilinmeyen kip, öneri satırı sırası / sınırı / "daha" satırı / çelişki işareti / isabet metni, yineleme birleştirme, belge bloğu bayrağı / alanları / başlıksız blok, R1 bayrak / karar / süzgeç / köken alanı). İlk koşu 27 öldü, **1 sağ kaldı** (`gkad4_kapsam_islev_adina_sizar`: genel aday sınamada yoktu); `test_a14_kapsam_genel_ad_kapiya_girmez` eklendi (`6e3afd36`), yeniden koşuda öldü → 28 / 28.
- Dokunulan üç dosyaya bakan eski tanımlar (yalnız o dosyalardaki mutantlar, `--id` ile; 10:21–10:37, sıralı): `c_namer.py` → `adim3_c_namer` 21, `gk_ad1` 20, `p12c` 14, `p12a` 13, `ad_gecerliligi` 33, `hz7a` 12, `p12d` 10, `ok1` 7, `p12b` 3, `on_ad_onarimi` 3, `ba2` 2, `p0` 1 (139); `semantic_namer.py` → `p05` 18, `p05b` 24, `p05c` 16 (58); `c_comment_generator.py` → `kr2` 6, `p06` 10 (16). **213 / 213 öldü**, 0 hata. Günlükler `ozet/eski_mutasyon/`.
- Y9: tuttu (28 / 28 yeni, 213 / 213 eski; ilk koşudaki tek sağ kalan sınama eklenerek kapatıldı, silinmedi).

## 8. Tam takım

Yük kısıtı (ana oturum, 10:1x: makinede başka proje; eşzamanlı ağır iş en çok 2, tam takım koşulmaz) gelmeden önce, 10:05'te başlamıştı; kural gereği yarıda kesilmedi. **Sonuç: 13 339 geçti / 69 atlandı / 0 kaldı** (152 seçim dışı; 993 sn; yük 10:12'de 72, 10:19'da 44 — başka projenin süreçleri). Beklenen: main `4d3eaf14` 13 047 + PK-2 227 + GK-V0 23 + GK-AD2 22 + GK-AD4 20 = 13 339. **Resmî tam takım ana oturumun** (birleştirmeden sonra).

## 9. Temizlik ve ayak izi

- Koşu kökünden silinen ara ürün (10:22, `du -sk`): `s8_a14` 1 307 656 KB, `s8_kapali` 1 273 888 KB, `derle_a14` 151 824 KB, `derle_once` 134 552 KB, `s8_a14_y8` 50 488 KB, `kapi` 16 972 KB, `olc_cat` 12 KB; toplam ≈ 2,94 GB. Kalan: `ozet/` ≈ 0,9 MB (betikler, özet JSON'lar, künyeler, günlükler, okunabilirlik örneği).
- Worktree çalışma zamanı bağları (`sigs`, `vendor`, `signatures_homebrew*.json`, `sigs_macos_system.json`, `signatures.lmdb`, `scripts/node_modules`) paket sonunda kaldırıldı; commit'lenmedi. `karadul/config.py` worktree'de commit'siz değişik (yama ile aynı; birleştirmeye yama girer).

## 10. Kalan / sonraki paket

- Tip adımının jenerik ad kapısı (Y6): a14 açılmadan önce onarılmalı ya da ölçülmeli.
- R1 yayılımı kaynağını kaybediyor (Y4): yayılım öneri adlarını kaynak olarak okuyabilir mi (yalnız öneriye), ölçülmeli.
- Aynı (Ghidra adı, ad) çifti iki kanaldan iki satır (635): satır birleştirme (kanalları tek satırda) okunabilirliği artırır; biçim değişikliği ayrı karar.
- Ölçüm betiklerinin `yazim: oneri` ayrımı (§1).
- Bayrak öntanımda kapalı kalır; açma kararı Berke'nin (PLAN B-5). Bugünkü ölçümle önerilmez: Y4 ve Y6 tutmadı.
- Gönderimdeki S8 ölçümleri yük kısıtından önce tamamlanmıştı (Debian 7 + mac/tmux, derlenebilirlik 8 ikili); kısıt nedeniyle küçültülen iş yok.

## PAKET BİTTİ
