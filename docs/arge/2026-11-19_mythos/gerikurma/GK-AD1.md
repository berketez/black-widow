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
| 5 | Debian 7 ikili iki kolda | sürüyor (aşağıda) |
| 6 | S8 derlenebilirlik (AD6) | kalan |
| 7 | Mutasyon | GK-AD1 19 / 19 öldü (`ad5c8719`); eski tanımlar koşuyor |
| 8 | Tam takım | kalan |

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

## Commit'ler

- `cdb211de` Ölçüm: `ad_kanal_olc.py`
- `f12b197c` Belge: ön kayıt
- `3a918a0b` Düzeltme: `type_based` parametre dalı kanıt satırı
- `821068e3` Düzeltme: `dataflow` parametre dalı kanıt satırı
- `99d76b80` Düzeltme: çakışma eki depolama kimliğinden
- `3929fea8` Düzeltme: kapı ana süreçte de
- `ad5c8719` Test: GK-AD1 mutasyon tanımı (19 / 19); `mutation_specs_p12a.json` `p12a_genel_once_degil` bayatlamıştı (find metni yeni bloğa taşındı)
