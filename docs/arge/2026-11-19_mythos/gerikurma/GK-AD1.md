# GK-AD1 — imza işleme açıkken yerel / parametre ad kanalları — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD1.md`. **Taban:** main `b8513c67` (worktree `82595172`'den `--ff-only`). **Ön kayıt:** `GK-AD1_on_kayit.md` (`f12b197c`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD1/`. **Sert son:** 14:00. `import karadul` → worktree. Başlangıç 12:32; `uptime` 12:32 yük 4,38 / 4,71 / 4,99.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Kanal tablosu (K, EV2), `type_based` teşhisi, yanlış ad sınıfları | bitti (ön kayıt §1–§3; `ad_kanal_olc.py`) |
| 1b | Çağrı grafı yayılımının düşüş nedeni | bitti (aşağıda) |
| 2 | Ön kayıt | bitti, `f12b197c` |
| 3 | Kanal düzeltmeleri | `type_based` `3a918a0b`, `dataflow` `821068e3`, ana süreç kapısı `3929fea8` |
| 4 | Çakışma eki | `99d76b80` |
| 5 | Debian 7 ikili iki kolda | bitti (kalem 5, 5b, 5c) |
| 6 | S8 derlenebilirlik (AD6) | kalan |
| 7 | Mutasyon | GK-AD1 20 / 20; eski tanımlar 177 / 177 |
| 8 | Tam takım | bitti: 12 859 geçti / 69 atlandı / 0 kaldı |
| 9 | Koşu kökü temizliği | bitti: `ozet/` dışı silindi (≈ 2,48 GB); kalan `ozet/` 852 KB |

## Kalem 1b — çağrı grafı yayılımı (R1) neden düşüyor (Debian 7 ikili, K → EV2; betik koşu kökünde `ozet/betikler/yayilim_bak.py`)

K'daki R1 `call_graph_propagation` bağı **799** (katman: çağıranın değişkeni 782, iki adımlı 17). EV2'de aynı (işlev, Ghidra anahtarı):

| EV2'de durum | bağ |
|---|---|
| R1'de yine `call_graph_propagation` | 116 |
| R1'de başka kanal | 1 |
| R1'de yok; R2'de **`type_based`** adı var | **376** |
| R1'de yok; R2'de **`dataflow`** adı var | **170** |
| R1'de yok; R2'de `body_param` adı var | 122 |
| R1'de yok; R2'de `passthrough` | 3 |
| ikisinde de yok | 11 |

- **Düzenek (koddan):** `SemanticParameterNamer._propagate_from_callers` yalnız adı hâlâ Ghidra otomatik adı olan parametreye yayar (`_is_auto_or_generic_name`: `param_N`, `uVarN` …); R1, c_namer'dan (R2) SONRA koşar ve c_namer'ın yazdığı koddaki imzayı okur. İmza işleme parametre üst verisini doldurunca c_namer'ın `type_based` ve `dataflow` parametre dalları parametreye ad veriyor (`raw_value`, `result`, `buf_2` …); bu adlar otomatik ad değil → yayılım o parametreyi atlıyor.
- **799'un 546'sı (%68) doğrudan iki yeni dalın verdiği addan.** Düzeltme `semantic_namer.py`'de değil: iki dal kanıt satırına inince (hüküm 2) parametre otomatik adıyla R1'e kalır. Hüküm 4'ün "dar düzeltme"si bu; `semantic_namer.py`'ye dokunulmadı. Etkisi EV kolunun yeni koşusunda ölçülür.

## Kalem 5 — ürün koşusu: ilk koşuda kapı işçide uygulanmadı

- Sabit ürün ağacı `~/karadul_olcum/urun-99d76b80` (+ altı veri bağı). EV kolu (`kanit_v1`) `cat`, `sort`, `tree`, `sqlite3`, `htop`, `tmux` koştu (12:44–13:00, yük altında: kuyruk künyesi yük 8,6 – 13,4).
- **A-42 küçük sınaması (`cat`):** yeni EV'nin doğruluk geçişleri eski EV2 ile **birebir aynı** çıktı. Yoklama: köken kaydında `imza_param_kanit` bölümü VAR (ana süreç yeni kodu koşuyor, kapı açık) ama **0 kayıt**; `type_based` 84 bağ duruyor. Aynı çalışma alanı girdileriyle c_namer'ı doğrudan çağırınca (ürünün kendi ayarı ve `c_namer_options` ile, iki kez) kanıt **173**, `type_based` **0**. Ölçülen beş ikilide (cat, sort, tree, sqlite3, htop) kanıt 0. Ana süreçte yapılan iş (çakışma eki sırası) ise etkili: `sort`'ta ad haritasının 1 182 kaydından 156'sı değişti.
- Sonuç: sezgisel stratejiler `ProcessPoolExecutor` işçilerinde koşuyor; ürün koşusunda işçinin yüklediği kod kapıyı uygulamıyor (ana depo `/Users/apple/Black_Widow`'un `c_namer.py`'si tabanla bayt eşit; işçiler oradan yüklüyorsa davranış tabanınki olur). Kök neden 13:0x'e kadar bulunamadı: aynı düzende (cwd = ağaç, `PYTHONPATH` = ağaç, spawn) yalın yoklamada işçi ağacın kodunu yüklüyor. **Ana oturuma not:** sabit ürün ağacından koşulan ölçümlerde c_namer'ın işçi tarafı kod değişiklikleri görünmeyebilir; yalnız ana süreçteki değişiklikler kesin görünür. Ayrı paket önerisi: ürün koşusunda işçinin `c_namer.__file__`'ını köken kaydına yazmak.
- Önlem (`3929fea8`): aynı kural ana süreçte, işçi adayları birleştikten sonra yeniden uygulanır (köken kaydında `imza_param_kanit_ana_surec` = ana süreçte çevrilen aday sayısı; işçide çevrilmişse 0). Bayrak kapalıyken hiçbir şey yapmaz. EV kolu `~/karadul_olcum/urun-3929fea8` ile yeniden koşulacak (`s8_EV2Y`); K kolu `urun-99d76b80` ile koşuyor (bayrak kapalı kolda iki ağacın farkı yok: ana süreç kapısı bayrak kapalıyken çalışmaz).
- İlk EV koşusu (`s8_EV`, 6 ikili, `zstd` iptal) yalnız çakışma ekinin EV'deki etkisini taşır.

## Kalem 5b — bayrak kapalı kol (AD4; `s8_K`, `urun-99d76b80`, 13:01–13:17, yük altında: kuyruk künyesi yük 9 – 15)

`ad_bagi_olc.py`, eski K (`ANA/s8_taban_82595172`) → yeni K (`s8_K`), Debian 7 ikili:

- **Doğruluk (DIE, gevşek):** doğru kaldı **596 / 596**; doğru → yanlış **0**; doğru → yok **0**; yanlış → doğru 0; yanlış → yok 1; yanlış kaldı 7 414. Tam + biçim: 230 / 230 kaldı. **Bayrak kapalı kolda doğru ad kaybı 0.**
- **Yapısal (bağ):** korundu 11 295, **adı değişti 3 558** (çakışma eki sırasının değişmesi), düştü 1, kaydı 0, eklendi 0, belirsiz 10 936. Ön kaydın TAHMİN'i (200 – 2 500) aşıldı: aynı adı isteyen grup sanıldığından büyük.
- **İşlev adı değişen: 0.**
- Ön kayıttaki "bayrak kapalı kolda davranış değişmemeli" hükmü kanallar için yapı gereği tutuyor (kapı yalnız imza raporu varken); çakışma eki hükmü 3 gereği iki kolu da etkiliyor ve doğruluğa etkisi 0 (yanlış → yok 1).

## Kalem 5c — bayrak açık kol, son kod (`s8_EV2Y`, `urun-3929fea8`, kol EV `kanit_v1`, Debian 7 ikili, 13:16–13:38, yük altında: kuyruk künyesi yük 7,5 – 13)

**Kapı ürün koşusunda bu kez uygulandı:** köken kaydında kanıt satırı olan anahtar **9 299** (satır: `type_based` 6 973, `dataflow` 6 393); ana süreçte çevrilen aday **13 396**, işçide çevrilen **0** (yani bu koşuda da işçiler kapıyı uygulamadı; kalem 5'teki gözlem ikinci kez ölçüldü). EV kolunda `type_based` ve `dataflow` parametre bağı **0**.

Ölçüm `ozet/betikler/olc.sh` (13:39, yük altında); özetler `ozet/son/`. DIE başına, gevşek (tam + biçim parantezde):

| | K (eski taban) | KY (yeni kod, bayrak kapalı) | EV2 (eski kod, bayrak açık) | **EVY (yeni kod, bayrak açık)** |
|---|---|---|---|---|
| doğru adlandırılan değişken | 596 (230) | 596 (230) | 580 (214) | **614 (232)** |
| yanlış adlandırılan değişken | 7 415 | 7 414 | 9 860 | **7 794** |

Geçişler (KY → EVY; K → EVY ile aynı, yalnız yanlış → yok 298 / 299): doğru kaldı 561, **doğru → yanlış 21** (K → EV2: 96), **yanlış → doğru 18** (24), doğru → yok 14 (3), yok → doğru 35 (59), yok → yanlış **675** (2 490), yanlış → yok 298.

Kanal kanal (KY → EVY; geçişin kanalı = EVY'deki bağın kanalı):

| kanal | doğru → yanlış | yanlış → doğru | doğru → yok | yok → yanlış | doğru kaldı |
|---|---|---|---|---|---|
| R2 `body_param` | 12 | 9 | 0 | 341 | 315 |
| R2 `local_var` | 5 | 4 | 0 | 169 | 27 |
| R1 `call_graph_propagation` | 2 | 5 | 5 | 106 | 44 |
| R1 `type_heuristic` | 1 | 0 | 0 | 10 | 3 |
| R2 `dataflow` (yerel) | 1 | 0 | 0 | 36 | 16 |
| R2 `passthrough` | 0 | 0 | 7 | 12 | 20 |
| R2 `api_param` | 0 | 0 | 2 | 1 | 136 |
| R2 `type_based`, R2 `dataflow` parametre | — | — | — | — | — (bağ yok) |

Kanal tablosu sonra (bağ düzeyi, eşlenen / doğru, Wilson alt; KY → EVY): R1 `call_graph_propagation` 577 / 59 → **520 / 52** (bağ 798 → 783; eski EV2'de 173 bağ, 115 / 9), `body_param` 4 510 / 317 → 4 992 / 341 (%6,8; %6,2), `local_var` 2 079 / 28 → 2 174 / 33, `dataflow` yerel 281 / 18 → 309 / 18, `passthrough` 208 / 31 → 93 / 32, `api_param` param 555 / 112 → 553 / 111. Yanlış ad sınıfları (EVY): `body_param` 4 651 yanlışın yakın_rol 235 / yanlış_rol 4 416; `local_var` tip_genel 394 / yakın 123 / yanlış_rol 1 624; R1 yayılım tip_genel 22 / yakın 19 / yanlış_rol 427.

**Yapısal (KY ↔ EVY, Debian 7):** kaydı **27** (R2 `local_var` 26, `dataflow` 1; ikili: tmux 16, sqlite3 4, htop 4, zstd 3). Karşılaştırma tabanı GK-AS3'ün aynı yedi ikilideki kaydısı **41** (58'in 17'si mac/tmux). Kayan 27 bağın doğruluğu: KY'de doğru 0 / yanlış 11 / yargılanamayan 16; EVY'de doğru 0 / yanlış 6 / yargılanamayan 21 → **kayan bağın taşıdığı doğru ad kaybı 0**. İşlev adı değişen: KY ↔ EVY **0**, K ↔ KY **0**.

## Hüküm (ön kayıt §6; kabul: gönderimin hüküm 5'i)

| | Ölçülen | Beklenti (TAHMİN) | Hüküm |
|---|---|---|---|
| AD1 EV'de yanlış değişken | 9 860 → **7 794**; ölçüt ≤ 7 415 + 600 = 8 015 | 7 700 – 8 800 | **TUTTU** (ölçüt ve beklenti) |
| AD2 EV'de doğru değişken | 580 → **614** (≥ 596) | 590 – 615 | **TUTTU** |
| AD3 doğru → yanlış ≤ yanlış → doğru | **21 > 18** (KY → EVY) | tutmaz; 45 – 70 / 20 – 30 | **TUTMADI** (beklendiği gibi; ama 96 / 24'ten 21 / 18'e). Kalan 21'in 12'si `body_param`, 5'i `local_var`: K'da da çalışan kanallar, imza işlenince değişen decompile'dan; ayrıca doğru → yok 14 (`passthrough` 7, R1 5, `api_param` 2) |
| AD4 bayrak kapalı kol | değişen kayıt **3 558** (adı değişti) + 1 düştü; doğru ad kaybı **0** (596 / 596) | 200 – 2 500; kayıp 0 | kayıp **TUTTU**; değişen sayı TAHMİN'in üstünde |
| AD5 kayan bağ | Debian 7: **41 → 27**; doğru ad kaybı 0 | 10 – 45 | **TUTTU** (sıfır değil: kimliksiz yereller ve küme değişen gruplar) |
| AD6 S8 derlenebilirlik | ölçülmedi | değişmez | **KALAN** |
| AD7 belirlenimcilik | `ad_bagi_olc.py dogruluk` GK-AS3'ün K ↔ EV2 sayılarını birebir yeniden üretti (96 / 24 / 2 490); bu paketin ölçüm betiklerinin ikinci koşusu ve ürünün ikinci koşusu yapılmadı | — | **kısmen; kalan** |
| AD8 mutasyon | GK-AD1 **20 / 20**; eski `c_namer.py` tanımları **177 / 177** (bayatlayan 1: `p12a_genel_once_degil`, tazelendi) | ≥ 12, hepsi ölür | **TUTTU** |
| İşlev adları | değişen 0 | 0 | **TUTTU** |

**Kanal başına seçilen yol (sonuç):** `type_based` parametre dalı ve `dataflow` parametre dalı imza işlemesinden gelen parametrede **(b) kanıt satırı** (ad yerine köken kaydında `imza_param_kanit`: kanal, öneri, gerekçe, güven). Etkisi: EV'de yanlış değişken −2 066, doğru +34; R1 çağrı grafı yayılımı 173 → 783 bağa geri geldi (kalem 1b'nin düzeneği doğrulandı). Hüküm 4'ün dar düzeltmesi bu; `semantic_namer.py`'ye dokunulmadı.

## Bayrak kapalı kolda eşik altı kanallar (yalnız rapor; karar Berke'nin)

A-14 eşiği (ad yazmak için Wilson alt ≥ 0,909) bayrak kapalı kolda (KY, Debian 7, bağ düzeyi, gevşek) hiçbir yerel / parametre kanalında sağlanmıyor: `api_param` param %17,1 / yerel %11,7, `passthrough` %10,7, R1 `call_graph_propagation` %8,0, `body_param` %6,3, `dataflow` yerel %4,1, R1 `type_heuristic` %2,6, `local_var` %0,9. Bunlar A-14'ün "var olan kanal, geriye dönük susturma yok" kapsamında; bu paket değiştirmedi.

## Öntanımda değişen ürün davranışı

- **Çakışma eki sırası (bayrak kapalıyken de):** Debian 7 ikilide 3 558 bağın adı değişti (aynı adı isteyen değişkenler arasında eklerin yeri), 1 bağ düştü (yanlış adlıydı); doğruluk etkisi 0.
- Bayrak kapalıyken kanal kapısı ve ana süreç kapısı çalışmaz; köken kaydına yeni bölüm girmez.

## İşçi süreç bulgusu (ana oturum için)

Sabit ürün ağacından koşulan iki EV koşusunda da c_namer'ın `ProcessPoolExecutor` işçileri kapıyı uygulamadı (ilkinde kanıt 0, ikincisinde işçide çevrilen 0 / ana süreçte 13 396), oysa aynı girdilerle c_namer doğrudan çağrılınca işçiler uyguluyor (cat: kanıt 173, `type_based` 0) ve yalın bir spawn yoklamasında işçi ağacın modülünü yüklüyor. En olası açıklama (TAHMİN; doğrulanmadı): ürün koşusunda işçiler `c_namer`'ı ana depo `/Users/apple/Black_Widow`'dan (düzenlenebilir kurulum; bugün tabanla bayt eşit) yüklüyor. Doğruysa: **sabit ürün ağacıyla ölçülen bütün c_namer işçi tarafı değişiklikleri (strateji kodu) ölçüme hiç girmemiş olabilir.** Öneri (ayrı paket): ürün koşusunda işçinin `c_namer.__file__`'ını ve ağaç künyesini köken kaydına yazmak; bu paketin önlemi (`3929fea8`) kendi kuralını ana süreçte yeniden uyguladığı için ölçümü bundan etkilenmez.

## Kalan

- AD6: S8 derlenebilirlik (EV + K4 zinciri; mac/tmux dahil S8 ürün koşusu gerekir).
- AD7: ürünün ikinci koşusu (EV, KY) ve ölçüm betiklerinin ikinci koşusu (bayt eşitliği).
- AD3'ün kalan farkı: `body_param` (doğru → yanlış 12) ve `local_var` (5) imza işlemesinin değiştirdiği gövdeden; `passthrough` doğru → yok 7. Ayrı ölçüm: bu kanalların imza işlenmiş imzalı parametrede hangi alt kuralla yanlışa döndüğü.
- İşçi süreç bulgusunun kök nedeni (yukarıda).
- Yüksek değişken dökümüne tanım adresi (`getPCAddress`; `karadul/ghidra/`, ayrı paket): kimliksiz yerellerdeki kaymanın (27'nin kalanı) önü.

## Mutasyon

- `mutation_specs_gk_ad1.json`: **20 / 20 öldü** (ilk koşuda 19'da 1 hayatta: ana süreç kapısının "dataflow yerel dalı" ayrımı; test eklendi).
- `c_namer.py`'ye bakan eski tanımlar (son kodda değil `ad5c8719`'da koşuldu; `7085983f` yalnız ördek tipli işlev bilgisi için `getattr` ekledi): `ad_gecerliligi` 53 / 53, `adim3_c_namer` 21 / 21, `ba2` 9 / 9, `hz7a` 15 / 15, `ok1` 9 / 9, `on_ad_onarimi` 15 / 15, `p12a` 15 / 15 (bayatlayan `p12a_genel_once_degil` tazelendi), `p12b` 13 / 13, `p12c` 17 / 17, `p12d` 10 / 10 — **177 / 177 öldü** (`ozet/mutasyon_eski.txt`). `p05*` tanımları `semantic_namer.py`'ye bakıyor (dokunulmadı).

## Tam takım

- İlk koşu (`ad5c8719`; 13:11–13:24, yük altında, `uptime` 13:11 yük ≈ 13): **12 857 geçti / 69 atlandı / 1 kaldı** (152 seçilmedi; 728 sn). Kalan: `tests/test_regex_safety.py::test_c_namer_strategy_dataflow_large_body` — `AttributeError: 'types.SimpleNamespace' object has no attribute 'imza_isleme'` (test işlev bilgisini ördek tipli veriyor). Düzeltme `7085983f`: alanı olmayan işlev bilgisi bayrak kapalı sayılır (+1 test, +1 mutant). Ağa çıkan `test_resolve_and_fingerprint_highlight_js` bu koşuda geçti.
- İkinci koşu (`7085983f`; 13:26–13:38, yük altında, `uptime` 13:26 yük ≈ 10): **12 859 geçti / 69 atlandı / 0 kaldı** (152 seçilmedi; 699 sn; `ozet/tam_takim.log`). Ağa çıkan test geçti. Atlanan 69: ORTAK_D1 §11 beklentisi 60; fark bu paketin değil (bu dal yalnız `tests/test_gk_ad1_kanallar.py` ekliyor, atlayan testi yok).

## Commit'ler

- `cdb211de` Ölçüm: `ad_kanal_olc.py`
- `f12b197c` Belge: ön kayıt
- `3a918a0b` Düzeltme: `type_based` parametre dalı kanıt satırı
- `821068e3` Düzeltme: `dataflow` parametre dalı kanıt satırı
- `99d76b80` Düzeltme: çakışma eki depolama kimliğinden
- `3929fea8` Düzeltme: kapı ana süreçte de
- `ad5c8719` Test: GK-AD1 mutasyon tanımı (19 / 19); `mutation_specs_p12a.json` `p12a_genel_once_degil` bayatlamıştı (find metni yeni bloğa taşındı)
- `01dd92c3` Belge: ilerleme (yayılım düşüşü, işçi bulgusu)
- `7085983f` Düzeltme: alanı olmayan işlev bilgisi bayrak kapalı (tam takımdaki tek kırmızı); mutasyon 20 / 20
- (bu commit) Belge: ölçüm, hüküm, kalan

## Koşu kökü ve ayak izi

- `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD1/`: silinen ara ürün ≈ **2,48 GB** (`s8_EV` 603 MB, `s8_K` 902 MB, `s8_EV2Y` 921 MB, `olc/` 109 MB: bağ başına dökümler, kurtarılan ve DWARF adları). Kalan yalnız `ozet/` **852 KB** (künye, betikler, özetler `once/` `son/`, mutasyon ve tam takım çıktıları, ilerleme dosyaları).
- Sabit ürün ağaçları (silinmedi, ana oturum siler): `~/karadul_olcum/urun-99d76b80`, `~/karadul_olcum/urun-3929fea8` (her biri git worktree + altı veri bağı).
- Worktree'deki geçici veri bağları kaldırıldı; arka planda süreç yok.
