# PK-4d — eski `BinaryDiffer` yolu: tohum bağımlılığı, ölçüm aracının öntanımı, eşik altı adın kapısı (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4d.md`. Ajan: Opus 5.5. Başlangıç 2026-12-09 08:34 (taban main
`551be063`, `git merge --ff-only main`; ürün kodu `b1a76c34`). Sert son 11:30; 10:45'ten sonra yeni ölçüm kalemi yok.
Ön kayıt: `kimlik/PK-4d_on_kayit.md` (`f344fc90`, hüküm 3 / 4'ün ölçümünden önce).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4d/` (özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Devam (ana oturum düzeltmesi; 2026-12-09 09:50 – 10:1x, sert son 10:45)

Ana oturumun iletisi: hüküm 3'ün yön kapısı bayrak arkasına alınır. KARARLAR A-50 madde 3 öntanım değişikliğinin
bayrakla başlamasını ve hedef seti ölçümünden sonra Berke'ye gelmesini ister ("ad kanalı susturulmaz, düzeltilir");
gönderimdeki "öntanım davranışını değiştirir" cümlesi ana oturumun hatası. Aşağıdaki bölümlerde "bayrak yok /
öntanım değişti" diye yazılan yön kapısı bu bölümle **bayrak arkasındadır**; açık kipin sayıları (ölçüm bölümü)
geçerli.

| Kalem | Durum | Commit |
|---|---|---|
| 1 ayar alanı (yalnız yama) | `yamalar/PK4d__config.py.patch`: `binary_reconstruction.bindiff_yon_kapisi: str = "kapali"` (`kapali` \| `acik`; açıklamada PK-4d, A-14, A-50(3), ölçüm kaynağı). `git apply --check` temiz; yamalı kopyada (`git archive` + `patch`) bayrak / ayar sınamaları + pk4d / pk4c: 253 geçti / 18 atlandı (kopyada veri bağı yok) | `1bb2ae17` |
| 2–5 kod | `direction_gate_mode(pc)`: `getattr(br, "bindiff_yon_kapisi", "kapali")`; dizgi olmayan değer `kapali`, bilinmeyen dizgi `ValueError` (yalnız başvurulu koşuda okunur; `run_bindiff`'in hata listesine `BinDiff hatasi` olarak çıkar, bu kaynaktan ad yazılmaz). `kapali` (öntanım): adlar PK-4c'deki gibi koda; `stats["bindiff_direction_gate"]` yine yazılır (`kip`, yön, ölçüm satırları, `ad_verebilir`, `kapida_kalacakti`). `acik`: önceki davranış (eşik altı yönde kanıt satırı). Hüküm 1 (tohum) ve hüküm 4 (`drop_known_targets`) öntanımda | `6de79e2e` |
| 6 tablo | `YON_OLCUMU` Mach-O ← Mach-O = (337, 344, 2) (PK-4c tmux 281 / 285 + hüküm 5 htop 56 / 59); 2 program A-14'ü sağlamadığı için karar aynı | `6de79e2e` |
| 7 sınamalar | `tests/test_pk4d_kapi.py` 29 → 35: kapalı / alan yok → ad koda + sayaç dolu (`kapida_kalacakti` 2); ölçülmemiş yönde sayaç; kip okuyucusu (alan yok, ayar yok, `acik`, `kapali`, dizgi olmayan, bilinmeyen → hata); bilinmeyen değerde `run_bindiff` hatası ve ad yok; başvurusuz koşuda kip okunmaz. Var olan kapı sınamaları açık kipte | `6de79e2e` |
| 7 mutasyon | pk4d **23 / 23** öldü (m11'in find'ı yeni satıra; yeni m17 öntanım açık, m18 bilinmeyen değer sessiz, m19 kapalı kipte kapı, m20 kip geçirilmiyor, m21 `kapida_kalacakti` dolmuyor, m22 dizgi olmayan değer, m23 Mach-O satırı program sayısı); pk4c **15 / 15**; `git diff` temiz | `2f61eb96` |
| 8 kapalı kip = önce | aşağıda (Ghidra koşusu gerekmedi) | `f61be565` (betik) |
| 9 tam takım | yamasız, `6de79e2e`, 09:53:48 – 10:06:18, 749 sn, yük 8,0 – 9,6 / 14 çekirdek: **14 144 geçti / 76 atlandı / 0 kaldı** (önceki koşuya göre + 6: `test_pk4d_kapi`'nin yeni sınamaları) | — |

**Kapalı kipin ürün çıktısı = önceki ürün (`urun-b1a76c34`).**

- Ürünün değişen kodu yalnız `_config_source` (+ `bindiff.py` / `reference_differ.py`'nin sırası). Ürünün
  `_config_source`'u gerçek girdiyle, alt süreçte, iki ağaçta ve iki tohumla koşuldu (`pk4d_olc.py tohum --kip`;
  `ozet/olcum/esit_{dtmux,mtmux}_{once,alanyok,kapali,acik}.json`). Hedef `static/`'leri S8 taban koşusundan
  (`runs/urun-onarim-a62f15e`), başvuru sembollü Mac tmux 3.8. `ad_sha` = koda giden ad haritası (`bindiff_names`)
  + güven haritası (`bindiff_confidence_map`), içerik VE yinelenme sırası:

  | Çift | önce (`urun-b1a76c34`; tohum 0 = 1) | dal, alan yok (tohum 0 = 1) | dal, `kapali` | dal, `acik` |
  |---|---|---|---|---|
  | Debian tmux ← Mac tmux 3.8 | `3809d7e110d7575b`, 176 ad | **`3809d7e110d7575b`**, 176 ad | **aynı** | 0 ad, 176 kanıt satırı |
  | Mac tmux ← Mac tmux 3.8 | `1c93b90d70a22813`, 463 ad | **`1c93b90d70a22813`**, 463 ad | **aynı** | 0 ad, 463 kanıt satırı |

  Kanıt satırlarının sayısı da aynı (79, 140). Tek fark hüküm 1'in belirlenimcilik onarımı: önce ağacında yöntem
  kapısının kanıt satırları (`size_params`) iki tohumda farklı (içerik farkı 1), dalda iki tohumda aynı (0). Bu
  satırlar koda gitmez (köken kaydının `reference_evidence` bölümü).
- htop ve sort: başvuru analizleri kapanışta silinmişti, bu karşılaştırma yapılmadı. Ölçülmüş sayaçlardan çıkarım:
  htop'ta hüküm 4'ün düşürdüğü 8 anahtarın 8'i PK-4c'nin no-op sınıfı (`ayni_ad` 8 = önce kolundaki `hedef_adi` 8);
  sort'ta 0. Öbür adlar iki ağaçta aynı yoldan geçer.
- Başvurusuz koşu: kip okunmaz (birim sınaması); S8 beş ikili bayt eşit (önceki bölüm).
- Ghidra koşusu yapılmadı (ana oturumun izniyle: var olan çıktı + birim sınaması yetti).

**Bayrağın bedeli (açık kip; Berke'ye taşınacak bilgi):** beş hedefte kod 450 doğru adı bırakır (ELF ← Mach-O 113,
Mach-O ← Mach-O 337), 13 yanlış gider (6 + 7). Kapalı kipte bu adlar koda yazılmaya devam eder; sayaç
(`kapida_kalacakti`) açık kipte kaç adın ineceğini her koşuda gösterir.

**Devamın ayak izi:** koşu kökünde yeniden kurulan başvuru bağ dizini (`basvuru/duz/macsym_tmux`, bağlar) ve
`gecici/` (alt süreç dizinleri) silindi; scratchpad'deki yamalı kopya (`git archive` + yama, 72 MB) ve tarı (69 MB)
silindi. Kalan `ozet/` 800 KB. Yeni ürün ağacı yok; worktree'nin veri bağları duruyor (izlenmeyen).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 (tohum) | bitti: PK-3 çifti iki tohumda özet sha aynı | `d5ba2059` |
| 3 hüküm 2 (`olc()` öntanımı `son`) | bitti | `412e685e` |
| 4 ön kayıt | bitti | `f344fc90` |
| 5 hüküm 3 + 4 (yön kapısı, Ghidra adlı işlev) | bitti (kod + 29 sınama); devamda yön kapısı bayrak arkasına (`6de79e2e`) | `e9808510` |
| 6 ölçüm | bitti: dört çift önce / sonra (sort küçük sınama önce); başvurusuz S8 beş ikili bayt eşit | `8abb930e`, `81265ab6` |
| 7 hüküm 5 | bitti: Mac htop ← GCC htop 56 / 59; havuz 337 / 344 (0,9586), 2 program → kapıda kalır | `2879c3ca` |
| 8 mutasyon | bitti: pk4d 16 / 16; pk4c 15 / 15 (m1 find düzeltildi), pk1 11 / 11, pk4 18 / 18, pk4b 15 / 15 | `30258301` |
| 9 tam takım | bitti: 14 138 geçti / 76 atlandı / 0 kaldı | `2879c3ca` (belge) |
| 10 kapanış | bitti: ara ürün silindi, `ozet/` 696 KB | (son commit) |

## Koşu düzeni

- "Önce" kolu `B`: sabit ürün ağacı `~/karadul_olcum/urun-b1a76c34` (main'in ürün kodu). "Sonra" kolu `S`: dalın ürünü
  `git archive e9808510` → `~/karadul_olcum/urun-e9808510` + altı veri bağı (git deposu değil). Komut PK-4c'nin
  `kol_kos.sh`'ının aynısı (`ozet/betik/kol_kos.sh`; `reference_binary` + `enable_anchored_reference_matching: false`,
  `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, `ghidra_kuyruk.sh PK4d`).
- Başvurular PK-4c'nin "düz" düzeni (`ozet/betik/basvuru_hazirla.sh`): sembollü Mac tmux 3.8 kalıcı girdi kökünden (bağ),
  GCC htop 3.5.3 ve Homebrew gsort 9.12 `urun-b1a76c34` ile `--stage static`.
- Ölçüm: `scripts/arge/kimlik/onek_olc.py` (`olc`, `fark`; `urun_olc.harita_oku(…, "son")`) ve yeni
  `scripts/arge/kimlik/pk4d_olc.py` (`kanit`: köken kaydının kanıt satırları + yön kapısının indirdiği adların hükmü +
  ürün sayaçları; `tohum`: ürünün `_config_source`'u gerçek girdide iki tohumla, alt süreçte).
- `kimlik_olc.py` worktree'den koşarken Mac GT kökü `KARADUL_KIMLIK_MAC_VERI=/Users/apple/Black_Widow/workspaces/olcum_mac`
  (öntanım worktree'deki `workspaces/`'i arar; orada yok).

## Hüküm 1 — tohum bağımlılığı (`d5ba2059`)

**Bulunan sıra noktaları** (hepsi eşleşmemiş adres KÜMESİNİN yinelenmesi; eşitlikte "ilk gelen" seçen stratejilerde
hangi hedefin / başvurunun seçildiğini belirliyordu):

1. `bindiff.BinaryDiffer.compare`: dört yerde `remaining_ref` / `remaining_target` = `[by_addr[a] for a in <küme>]`
   → `_strategy_cfg_fingerprint` (yalnız eşleşme listesinin sırası), `_strategy_size_params` (iç döngüde eşit puanlı
   hedeften ilki; açgözlü seçimde eşit puanlı adayların sırası), `_strategy_call_pattern` (aynı).
2. `bindiff._strategy_call_pattern`: `for r_addr in ref_addrs` ve `for t_addr in target_addrs` (ikisi de küme).
3. `reference_differ.ReferenceDiffer.match_direct`: üç yerde kalan listeler kümeden → `_strategy_cfg_similarity`
   (eşit kosinüste ilk hedef; açgözlü sıra), `_strategy_size_constant` (yalnız sıra), `_strategy_call_propagation`
   (önceki eşleşmelerin sırası üzerinden).

Sıraya bağlı OLMAYANLAR (denetlendi, değişmedi): `_strategy_string_refs` / `_strategy_string_fingerprint` (dizgi
JSON'unun sırası; kümeler yalnız üyelik ve boyut için), `_strategy_decompiled_hash`, `transfer_names*` (eşleşme
sırasından), `VersionDetector` (desen listesi sırası), `ReferenceDB` (sıralı dizin / JSON sırası),
`_extract_constants` (yalnız boyut). `_feedback_naming_bindiff` kanıt satırlarını sıralı yazar.

**Onarım:** kalan listeler ve adres kümeleri adrese göre sıralı (`bindiff._addr_key`: onaltılık sayı, okunamazsa
dizgi, sayılardan sonra; `reference_differ` aynı anahtarı içe aktarır). Eşleşme mantığı aynı; eşitlikte en küçük
adresli aday seçilir.

**Sınama:** `tests/test_pk4d_tohum.py` (11): eşitlikli girdi (aynı boyutta 24 hedef; çağrı deseninde 26 başvuru tek
hedefe yarışır) alt süreçte altı tohumla koşulur, çıktı bayt eşit; onarımsız kodda 11'in 9'u kalıyordu.

**PK-3 çifti** (`kimlik_olc.py urun-yolu sinama_tmux`, `ozet/tohum/{once,sonra}_tohum{0,1}.{txt,json}`):

| Yöntem (doğru / yanlış) | önce tohum 0 | önce tohum 1 | sonra (iki tohum) |
|---|---|---|---|
| `config` toplam | 328 / 175 | 328 / 174 | **328 / 174** |
| `config` `size_params` | 2 / 117 | 2 / 116 | 2 / 116 |
| `refdb` `call_pattern` | 87 / 51 | 89 / 50 | **87 / 33** |
| `refdb` toplam | 415 / 226 | 417 / 224 | 415 / 207 |
| `refdiffer` `cfg_similarity` | 53 / 728 | 60 / 721 | 58 / 724 |
| `refdiffer` `call_propagation` | 2 / 6 | 2 / 6 | 2 / 5 |
| `refdiffer` toplam | 359 / 770 | 366 / 763 | **364 / 765** |
| ad yazan: `string_refs` / `string_fingerprint` | 326 / 16, 304 / 12 | aynı | aynı |
| özet sha | `bb6a9282f06dbee8` | `926861f731c862e0` | `27e4e01f4bbc2862` (iki tohumda) |

Önceki sayılar PK-3'ünkilerle birebir (tohum 0 ve 1). JSON çıktıları yalnız künyede (`pythonhashseed`, süre) farklı.

**Ürün düzeyi (T1; `pk4d_olc.py tohum`, `ozet/olcum/tohum_*.json`):** ürünün `_config_source`'u B kolunun hedef
`static/`'i + başvuruyla, alt süreçte tohum 0 / 1. Ağaç `urun-b1a76c34` (önce): dört çiftin dördünde içerik farkı 1
(ad sayısı aynı, fark yöntem kapısının kanıt satırlarında: `size_params`); ağaç `urun-e9808510` (sonra): **dördünde
fark 0** (içerik ve sıra). Sayılar (ad / kanıt satırı, önce → sonra): sort 5 / 43 → 0 / 48, htop 14 / 60 → 0 / 74,
Debian tmux 176 / 79 → 0 / 255, Mac tmux 463 / 140 → 0 / 603.

## Hüküm 2 — `urun_olc.olc()` öntanımı `son` (`412e685e`)

- Öntanım `HARITA_SON`. `olc(` çağıranları (`urun_olc.olc`): yalnız `urun_olc`'un kendi CLI'ı (açık
  `harita=a.harita`; CLI öntanımı zaten `son`) ve sınamalar. Başka betik `urun_olc.olc()`'u çağırmıyor: `ks1_olc`,
  `harita_olc`, `onek_olc` kendi `olc`'larını tanımlar (`onek_olc` adı `harita_oku(…, HARITA_SON)` ile okur);
  `ozkod_veri` yalnız `haritayi_oku`'yu kullanır (bu hükmün kapsamı dışı). Eski davranışa dayanan betik yok.
- Bayatlayan sınamalar (açık `harita=uo.HARITA_ILK`; sentetik kökler yalnız ilk haritayı taşır):
  `tests/test_urun_olc.py` (`olc_kos` yardımcısı + yedi doğrudan çağrı; dokuz sınama),
  `tests/test_olcum_araci_d0.py::test_urun_olc_bitmislik_ozeti`; `tests/test_pk4c_onek.py::
  test_olc_kitaplik_oentanimi_degismedi` → `test_olc_kitaplik_oentanimi_son`.

## Hüküm 3 ve 4 — yön kapısı ve Ghidra adlı işlev (`e9808510`; devam: yön kapısı bayrak arkasında, öntanım `kapali`)

- **Hüküm 4:** `drop_known_targets`: yöntem kapısından sonra anahtarı (hedefin Ghidra adı) jenerik olmayan eşleşme
  düşer (`olgu.jenerik_ad(anahtar, adres)`; çapalı kanalın `Fonksiyon.bilinen` tanımı). Sayaç `bindiff_known_target`
  (`bilinen_sorgu`, `ayni_ad`, `jenerik`). PK-4c'nin `hedef_adi` (no-op) sınıfını kapsar.
- **Hüküm 3:** `direction_gate`: C adına indikten sonra; `YON_OLCUMU` = {ELF ← Mach-O: (113, 119, 3 program),
  Mach-O ← Mach-O: (281, 285, 1)}; A-14 (Wilson alt ≥ `AD_ESIGI` ve ≥ `A14_EN_AZ_PROGRAM`) tablodan hesaplanır.
  Sağlamayan yönde ad koda yazılmaz; `stats["bindiff_evidence"]`'e kanıt satırı (neden `yon_kapisi`, `ozgun_ad`
  başvurudaki ad, `c_adi`, `yon`, `yon_olcumu`) → köken kaydının `reference_evidence` bölümü. Hedefin biçimi
  `pc.target.target_type` (evrensel Mach-O → Mach-O), yoksa dosyanın ilk dört baytı; bilinmiyorsa başvuru biçimini
  tutan bütün satırlar (biri bile A-14'ü sağlamıyorsa kapı kapalı). Ölçülmemiş yön (ELF ← ELF, Mach-O ← ELF) bugünkü
  gibi. Sayaç `bindiff_direction_gate`.
- Bugün iki ölçülmüş yön de kapıda: ELF ← Mach-O Wilson alt 0,894 < 0,909; Mach-O ← Mach-O 0,965 ama 1 program.
- **Belge bloğu:** ad köken kaydına kanıt satırı olarak iner (PK-1'in `reference_evidence` satırının yönlü hâli).
  C çıktısının işlev belge bloğuna öneri satırı olarak basılması `c_comment_generator.py`'de değişiklik ister
  (yerel adlar için `yerel_ad_olcumu.onerileri_topla` var; işlev adı için yok): bu paketin dosyası değil, yapılmadı.
- Sınamalar: `tests/test_pk4d_kapi.py` (29). `test_pk4c_onek.py`'nin üç bayat sınaması (C adı kuralı Mach-O başvuruyla)
  ölçülmemiş yönde sınanır (`YON_OLCUMU` boş fixture'ı); `test_hedefin_kendi_adi_yazilmaz` artık `bindiff_known_target`
  sayacını ve normalleştiricinin kendi kuralını (doğrudan çağrı) sınar.

## Ölçüm (hüküm 3 / 4; ürünün kendi çıktısı, `urun_olc --harita son` tanımı)

| Hedef ← başvuru | yolun koda yazdığı ad (doğru / ad) önce → sonra | toplam ad / doğru / nüfusta doğru önce → sonra | yön kapısı kanıt satırı (koda yazılsaydı doğru / yanlış) | başka kanal: kod düzeyi değişen / doğru → yanlış |
|---|---|---|---|---|
| Debian sort ← gsort 9.12 (küçük sınama) | 5 / 5 → **0 / 0** | 15 / 14 / 12 → 10 / 9 / 7 | 5 (5 / 0) | 0 / 0 (239 aynı; 5 yol adresi) |
| Debian htop ← GCC htop 3.5.3 | 14 / 14 → **0 / 0** | 17 / 16 / 12 → 3 / 2 / 0 | 14 (14 / 0) | 0 / 0 (594 aynı; 14 yol adresi) |
| Debian tmux ← Mac tmux 3.8 | 94 / 100 → **0 / 0** | 264 / 240 / 227 → 164 / 146 / 136 | 176 (167 / 9) | 0 / 0 (1 817 aynı; 100 yol adresi) |
| **ELF ← Mach-O havuzu (3 program)** | **113 / 119 (Wilson alt 0,8944) → 0 / 0** | 296 / 270 / 251 → 177 / 157 / 143 | 195 (186 / 9; alt 0,9146) | 0 / 0 |
| Mac tmux (S8 mac/tmux) ← Mac tmux 3.8 | 281 / 285 → **0 / 0** | 521 / 486 / 486 → 236 / 205 / 205 | 463 (463 / 0) | 0 / 0 (2 301 aynı; 285 yol adresi; 2 adres tek kolda: `obur:tek_kolda`) |
| Mac htop (S8 mac/htop) ← GCC htop 3.5.3 (hüküm 5) | 56 / 59 → **0 / 0** | 59 / 56 / 56 → 0 / 0 / 0 | 59 (56 / 3) | 0 / 0 (539 aynı; 59 yol adresi) |
| **Mach-O ← Mach-O havuzu (2 program)** | **337 / 344 (0,9586) → 0 / 0** | 580 / 542 / 542 → 236 / 205 / 205 | 522 (519 / 3; alt 0,9832) | 0 / 0 |

Ölçüm `ozet/olcum/{onek_B,onek_S,fark,kanit_S,kanit_B,param,ozet}.json` (yalnız sayı). "Önce" kolunun dört hedefi
PK-4c'nin "sonra" sayılarıyla birebir (tmux 94 / 100, htop 14 / 14, sort 5 / 5, Mac tmux 281 / 285; toplamlar dahil).

- Kod düzeyindeki fark (`onek_olc fark`, `kod`): değişen işlev adının HEPSİ bu yolun adreslerinde (Mac tmux'ta ek 2
  adres yalnız bir kolda var: `obur:tek_kolda`, ad değil işlev kümesi farkı; hükme girmiyor); hüküm geçişleri yalnız
  `yol:doğru→yok` (sort 5, htop 14, tmux 94, Mac tmux 281, Mac htop 56) ve `yol:yanlış→yok` (tmux 6, Mac tmux 4,
  Mac htop 3). Başka kanal doğru → yanlış **0**.
- Harita ↔ kod uyuşmazlığı (PK-4b'nin c_namer sınıfı; harita / dizin): Debian tmux 3 / 3 → **0 / 0**, Mac tmux
  18 / 17 → **0 / 0** (uyuşmayanların hepsi bu yolun adıydı); htop, sort, Mac htop 0 → 0.
- Kanıt satırına inen adların "koda yazılsaydı" hükmü (ölçüm kolu; yön kapısının satırları, `degerlendir_elf`): kodda
  kalan yol adından GENİŞ küme (yöntem kapısından geçen bütün adlar; önce kolunda bunların bir kısmını başka kanal
  eziyordu): ELF ← Mach-O 186 / 195 (Wilson alt 0,9146), Mach-O ← Mach-O 519 / 522 (0,9832). Dikkat: ELF ← Mach-O'da
  bu geniş küme eşiğin ÜSTÜNDE, kodda kalan alt küme (113 / 119) ALTINDA: yanlışlar başka kanalın ad vermediği
  adreslerde yoğun (tmux: 176 adın 9 yanlışından 6'sı kodda kalıyordu). Kapının birimi kodda kalan addır (PK-4c'nin
  ölçüsü; `YON_OLCUMU`).
- Ghidra adlı işlev (hüküm 4): kod düzeyinde bu yoldan değişen ad önce 0, sonra 0 (beş hedef); karar düzeyinde htop'ta
  8 öneri (`bindiff_known_target.bilinen_sorgu` 8, `ayni_ad` 8: hepsi PK-4c'nin no-op sınıfı); öbür dört hedefte 0.
- Hedef biçimi ürün koşusunda doğru okundu: Debian hedeflerde `bindiff_direction_gate.hedef` `elf`, Mac hedeflerde
  `macho`.
- Yerel / parametre ad haritası (`pk4d_olc param`, kaba; doğruluk ölçülmedi): yeniden adlandırma sayısı sort 33 → 37,
  htop 117 → 120, Debian tmux 298 → 346, Mac tmux 398 → 549, Mac htop 68 → 97; ortak işlevde değeri değişen 0, 2, 20,
  23, 4. İşlev anahtarı işlevin adıdır: adı FUN_'a dönen işlevler yeni anahtar (yalnız sonra 2, 3, 31, 109, 25). İşlev
  adları yerel ad kanallarının girdisi (çağrı grafiği yayılımı) olduğu için beklenen yan etki; bağların doğruluğu
  ölçülmedi (ad hattı kapısı: `ad_bagi_olc.py` koşulmadı, PK-4c'nin gerekçesiyle kod düzeyi sayım verildi).

## Hüküm 5 — Mach-O ← Mach-O iki program daha (diskte olan Mac derlemeleri)

- Diskte, hedefi ve sembollü başvurusu AYRI derleme olan Mach-O çiftleri (indirme yok):
  1. tmux: S8 mac/tmux (Homebrew) ← sembollü Mac tmux 3.8 (`kimlik_girdi_v2/ek/macsym`) — PK-4c'nin çifti;
  2. **htop: S8 mac/htop (Homebrew htop 3.5.3, clang; `urun-onarim-a62f15e/mac/htop`) ← GCC htop 3.5.3 (Mach-O,
     sembollü; `kimlik_girdi_v2/gcc/corpus/htop/orig`)** — yeni (`ozet/betik/kol_kos_h5.sh`, hedef `mhtop`);
  3. üçüncü bağımsız program yok: `kimlik_girdi_v2/gcc`'deki öbür Mac derlemeleri tmux (aynı program: `tmux`,
     `tmuxO0`, `tmuxO3`); gsort / gmktemp (`onarim18/P-S3b`) tek derleme (soyulmuş = sembollünün kopyası);
     `kimlik_v1` yalnız kaynak; PK-6b'nin çiftleri Debian (ELF). Yeni derleme bu paketin işi değil.
- Mac htop ← GCC htop, önce kolu (`urun-b1a76c34`): eski yolun koda yazdığı ad **56 / 59** (Wilson alt 0,861);
  toplam 59 / 56 / 56 (bu hedefte ürünün bütün adı bu yoldan). Ürün sayaçları: `string_refs` 59 ad, önek 59, klon 2.
- İki programın havuzu (tmux 281 / 285 + htop 56 / 59): **337 / 344, Wilson alt 0,9586 ≥ 0,909 ama 2 program** (A-14:
  en az 3). Yön kapıdan ÇIKMAZ. Öneri: üçüncü program için yerel bir Mac derleme çifti (ör. `kimlik_v1`
  kaynaklarından tree / zstd / sqlite3'ün clang ↔ GCC Mach-O derlemesi) ölçülmeden karar verilmez; `YON_OLCUMU`'nun
  Mach-O ← Mach-O satırı ana oturumca (337, 344, 2) yapılabilir (davranış değişmez: program < 3). Ben tabloyu
  PK-4c'nin değeriyle bıraktım (ölçümden sonra ürün kodunu değiştirmemek için).

## Tam takım (yamasız; worktree; geçici veri bağlarıyla; yanında Ghidra koşuları)

- `0f849e60` (ürün kodu `e9808510`), 09:00:30 – 09:12:55, 742 sn, yük 12,3 → 9,8 / 14 çekirdek (yük altında):
  **14 138 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi: `pyproject` işaretleri). Taban `b1a76c34` 14 097 / 77 / 0:
  +40 bu paketin yeni sınamaları (`test_pk4d_tohum` 11, `test_pk4d_kapi` 29), +1 / −1 atlanan → geçen (bu paketle
  ilgisiz; worktree'nin `scripts/node_modules` bağı ile açılan bir sınama olabilir, ayrılmadı). Kalan yok.

## Sapmalar

- **S8 koşusu ilk denemede ağaç künyesinde düştü:** `urun_kos.py` ağacın git deposu olmasını ister (`git status`);
  `git archive` ağacı (`urun-e9808510`) reddedildi (09:00, `s8_sonra/kos.log`'un başı; cat `cikis=1`, Ghidra
  başlamadı). Zincir durduruldu, kuyruktaki bekleyen bilet (sort) öldürüldü; S8 dalın ürünüyle worktree'den koşuldu
  (`isci_koku` worktree; ürün kodu `e9808510` ile aynı, sonraki commit'ler yalnız belge / sınama / ölçüm betiği).
  Kol koşuları (`kol_kos.sh`) `PYTHONPATH` ile ağaçtan koştuğu için etkilenmedi.
- **Koşan betiğin üstüne yazma (riskli, düzeltildi):** hüküm 5 için `kol_kos.sh`'a `mhtop` hedefi eklendi; aynı betik o
  sırada S zincirinde (zsh) koşuyordu. zsh betiği komut komut okuduğu için döngü bitince kaydırılmış metni okuyabilirdi:
  dosya hemen özgün baytlarına döndürüldü (`diff` ile doğrulandı) ve hedef ayrı betiğe (`kol_kos_h5.sh`) taşındı. S
  zincirinin üç koşusu da `cikis 0` ve "BITTI_HEPSI" satırı yazıldı (`ozet/zincir_S2.log`).
- **Ön kayıttan sonra eklenen ölçüm aracı alt komutları:** `pk4d_olc param` (yan etki sayımı) ve `ozet` (havuz +
  Wilson) ön kayıttan sonra yazıldı; beklentilerin eşiğine dokunmaz, yalnız rapor.
- **pk4c_m15 hayatta kaldı → sınama güçlendirildi:** PK-4d'nin süzgeci (hüküm 4) yolda normalleştirmeden önce çalıştığı
  için PK-4c'nin "hedefin kendi adı" kuralı yolda erişilmez oldu; `test_hedefin_kendi_adi_yazilmaz` normalleştiricinin
  kuralını doğrudan da sınar (15 / 15 öldü).
- **Belge bloğunda gösterim yapılmadı:** gönderim "belge bloğundaki öneri / kanıt satırı" diyor. Ad, köken kaydına PK-1'in
  kanıt satırı biçiminde iniyor; C çıktısının işlev belge bloğunda görünmesi `c_comment_generator.py` değişikliği ister
  (bu paketin dosyası değil; yerel adlar için `yerel_ad_olcumu.onerileri_topla` örnek). Yama bırakılmadı (ürün koşusunda
  sınanamazdı); ana oturuma öneri.
- `YON_OLCUMU`'nun Mach-O ← Mach-O satırı hüküm 5'ten sonra güncellenmedi (davranışı değiştirmez; öneri aşağıda).

## Öneriler (ana oturuma)

1. **Öntanım (hüküm 3; devam: bayrak arkasında, öntanım `kapali`):** açık kipte eski yol iki ölçülmüş yönde de ad yazmıyor. Bedel açık
   yazılmalı: beş hedefte kod 450 doğru adı bırakıyor (ELF ← Mach-O 113, Mach-O ← Mach-O 337), 13 yanlış gidiyor
   (6 + 7). A-14'ün gereği bu; ama başvuru veren kullanıcı için bugünkü öntanımda başvurunun ad katkısı sıfır.
   Başvurulu koşunun ad kaynağı olarak çapalı kanalın (PK-4, `enable_anchored_reference_matching`) açılma kararı
   öne alınmalı (PK-4: aynı hedeflerde 0,929 / 0,954, o da yön başına program sayısını bekliyor).
2. **Mach-O ← Mach-O:** iki programın havuzu 337 / 344, Wilson alt 0,9586 (≥ 0,909) ama 2 program. Diskte üçüncü
   bağımsız Mac derleme çifti yok. Bir çift yerel derlemeyle (ör. `kimlik_v1` kaynaklarından tree / zstd / sqlite3'ün
   clang ↔ GCC Mach-O derlemesi; indirme gerekmez) ölçülürse ve havuz eşiği tutarsa `YON_OLCUMU`'na satır yazmak yön
   kapısını kendiliğinden açar (kural tablodan). Şimdilik satır (337, 344, 2) yapılabilir; davranış değişmez.
3. **ELF ← Mach-O'da birim:** kodda kalan alt küme 113 / 119 (0,894) eşiğin altında, yöntem kapısından geçen geniş
   küme 186 / 195 (0,915) üstünde: yanlışlar başka kanalın ad vermediği adreslerde yoğun. Kapının birimi kodda kalan ad
   (doğru birim); ama bu, yolun yanlışlarının "boşta kalan" işlevlerde olduğunu gösteriyor (ayrı küçük inceleme).
4. **Belge bloğunda gösterim:** yön kapısının satırları şimdi köken kaydında (`reference_evidence`, neden
   `yon_kapisi`, `c_adi`). İşlevin C belge bloğunda "öneri" satırı olarak görünmesi için `c_comment_generator.py`
   yaması (GK-AD4'ün `onerileri_topla` düzeni) ayrı küçük iş.
5. **Kapsanmayanlar:** evrensel (fat) Mach-O başvuru `olgu._platform_tani`'de `bilinmiyor` (yalnız ince Mach-O
   tanınıyor) → ad normalleşmez ve yön ölçülmemiş sayılır (PK-4c'den kalan açık; `olgu.py` bu paketin dosyası değil).
   ELF ← ELF ve Mach-O ← ELF yönleri ölçülmedi (bugünkü gibi ad yazar). Kaynak (b) (`ref_db`) kapıların dışında (bu
   makinede boş).
6. Hüküm 1'in yan etkisi: eşitlikte en küçük adresli aday seçildiği için ad yazmayan yöntemlerin sayıları değişti
   (PK-3 çifti: `call_pattern` yanlış 51 / 50 → 33; `cfg_similarity` 53 / 728 ve 60 / 721 → 58 / 724). Ad yazan
   yöntemler değişmedi. PK-1'in yöntem tablosu (`OLCULMUS_SAYIM`) tohumu kaydedilmemiş koşudan; yeniden ölçülürse
   artık tek sayı verir.

## Başvurusuz S8 bayt eşitliği (T8)

- Dalın ürünü (worktree; `urun_kos` künyesinde `isci_koku` worktree'nin `karadul/__init__.py`'si, `kirli` boş; ürün
  kodu `e9808510`), ANA'nın `kos.sh`'ının aynısı (`ozet/betik/s8_kos.sh`; taban sırası, ilk beş ikili; ortak
  `KARADUL_CACHE_DIR`), 09:08–09:46, kuyrukta, yük 8–12 / 14 çekirdek. Karşılaştırma `ANA/s8_taban_b1a76c34` ile
  (`scripts/arge/hiz/s8_esitlik.py`; `ozet/olcum/s8_esitlik.{json,md}`): **cat, sort, tree, sqlite3, htop: 5 / 5 fark
  birimi yok** (Ghidra çıktıları, `.c`, üç ad haritası: `out/`, `reconstructed/src/`, `src_iter1/`). Debian tmux, zstd,
  Mac tmux koşulmadı (zaman; kod gereği: `_config_source` başvuru yokken ilk satırda döner, birim sınaması
  `test_basvurusuz_kosuda_kapilar_calismaz`; hüküm 1'in değişikliği yalnız `ref_db` / başvuru yollarında, bu makinede
  `ref_db` boş).

## Beklentiler (ön kayıt §2) — sonuç

| | Beklenti | Sonuç |
|---|---|---|
| T1 | ürün düzeyinde iki tohumda fark 0 (dört çift) | **tuttu** (sonra 4 / 4 fark 0; önce 4 / 4 fark 1, kanıt satırlarında) |
| T2 | ELF ← Mach-O yolun koda yazdığı ad 119 → 0 | **tuttu** (113 / 119 → 0; tmux 100, htop 14, sort 5 → 0) |
| T3 | doğru tmux 140–152, htop 1–4, sort 8–11; ad tmux 160–178, htop 2–6, sort 9–12 | **tuttu** (146, 2, 9; 164, 3, 10) |
| T4 | kanıt satırı tmux 176, htop 14, sort 5 | **tuttu** (176, 14, 5) |
| T5 | başka kanal doğru → yanlış 0, değişen ad yalnız yol adreslerinde | **tuttu** (ELF üç hedef; Mac tmux'ta ek 2 adres yalnız bir kolda: işlev kümesi farkı, ad değil) |
| T6 | Mac tmux 285 → 0; toplam doğru 486 → 195–215 | **tuttu** (281 / 285 → 0; 205) |
| T7 | htop Ghidra adlı 0 → 0, `bilinen_sorgu` 8 (`ayni_ad` 8); öbürleri 0 | **tuttu** |
| T8 | başvurusuz S8 ad haritası bayt eşit (en az cat, htop) | **tuttu** (5 / 5: cat, sort, tree, sqlite3, htop) |
| T9 | hüküm 5: iki program daha; A-14 tutarsa öneri | **kısmen**: diskte yalnız bir program daha (Mac htop ← GCC htop 56 / 59); havuz 337 / 344, alt 0,9586 ama 2 program → A-14 tutmuyor, yön kapıda |
| T10 | ≥ 8 mutant, hepsi ölür | **tuttu** (16 / 16) |

## Disk ve ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/PK4d/`: `ozet/` dışı silindi (tek deneme, `rm -rf`, çıkış 0):
  `kol/` (iki kol × beş hedef, 10 ürün koşusu, 1,7 GB), `s8_sonra/` (beş S8 koşusu, 295 MB), `basvuru/` (iki
  `--stage static` analizi + bağlar, 70 MB), `gecici/` (boş). Silmeden önce künyeler `ozet/`'e alındı
  (`ozet/betik/kunye_topla.sh`: `kollar/<kol>/<hedef>/{karadul.yaml,kosu.log,BITTI,agac.txt}`, `basvuru/`,
  `s8_sonra/`). Kalan `ozet/` 696 KB. `diskutil` "Volume Used" 705,6 → 703,3 GB (başka ajanlar da yazıyor).
- Scratchpad'deki `git archive` tarı (71 MB) silindi.
- Ürün ağacı silinmedi (ORTAK §6): `~/karadul_olcum/urun-e9808510` (`git archive` + altı veri bağı, ~71 MB; git deposu
  değil, `urun_kos` onu kabul etmiyor — kol koşuları için yeterli).
- Worktree'deki veri bağları (`vendor`, `sigs`, `scripts/node_modules`, `signatures.lmdb`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`) bırakıldı (ORTAK §2), izlenmeyen dosya.

## PAKET BİTTİ
