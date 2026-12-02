# OP-1 — opak yüklem kuralının yanlış "ölü kod" / "her zaman doğru" yorumları (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/OP1.md`. Taban main `f435c234` (worktree `--ff-only` ile geldi; `karadul.__file__` worktree'yi gösteriyor). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/OP1/`. Sert son 10:15.

Girdi (salt okunur): `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/` (`BITTI` var). `opaque_predicate.py` ve `binary_deobfuscator.py` `82595172` ile `f435c234` arasında değişmedi.

## Sıra 1 — sayım ve örneklem sınıflaması (kod değişmeden)

Araç: `scripts/measurement/opak_yorum_say.py say --orneklem 20 --tohum 20261202 --eski-kaynak <f435c234'teki opaque_predicate.py>`; çıktı `OP1/ozet/once_sayim.json` (10,5 sn; yük 16,8 / 14 çekirdek).

**Sayı (S8, 8 çıktı; son çıktı `out/src` ile kuralın yazdığı adım `deobfuscated/decompiled` aynı sayıyı veriyor):**

| Tür | Kalıp | Yorum |
|---|---|---|
| always-false … DEAD CODE | `self_inequality` | 517 |
| always-false … DEAD CODE | `different_constants` | 24 |
| always-false toplam | | **541** |
| always-true … simplified | `self_equality` | **678** |
| öbür 8 kalıp | | 0 |

Çıktı başına always-false / always-true: cat 6 / 13, sort 16 / 30, tree 12 / 10, sqlite3 51 / 73, htop 23 / 13, debian/tmux 122 / 164, zstd 166 / 182, mac/tmux 145 / 193.

GK-TK'nin 535'i ile fark 6 (debian/tmux 119 → 122, zstd 164 → 166, mac/tmux 144 → 145; `self_inequality` 512 → 517, `different_constants` 23 → 24). Bu sayım yorumu satırın herhangi bir yerinde arıyor; nedeni doğrulanmadı (TAHMİN: GK-TK'nin aracı yorumu satır sonunda arıyor, sonraki adımlar aynı satıra başka yorum eklemiş olabilir). 535'in yeniden üretimi: tam değil, 541.

**Bütün nüfusun konumu (eski kalıbın koşuldaki eşleşmesi; adımdaki metin, ad değişikliğinden önce):**

| Kalıp | Tanımlayıcı ortasında (adın son rakamı = sağdaki sabit) | Tam belirteç ama koşulun alt ifadesi | Koşulun tamamı |
|---|---|---|---|
| `self_inequality` (517) | 516 | 1 (`*param_2 != param_2[1]`) | 0 |
| `self_equality` (678) | 667 | 11 (`uVar2 - 1 == 1` ×8, `*plVar15 == plVar15[2]`, `*piVar6 == piVar6[-6]`, `param_3 >> 1 == 1`) | 0 |
| `different_constants` (24) | 0 | 24 (sol sabit bir ifadenin sağ işleneni: `>>` 14, `-` 8, `+` 2) | 0 |

Alt ifadedeki 12 `self_*` eşleşmesinin hepsi elle okundu: hiçbiri `x == x` / `x != x` değil (deref ile dizin, çıkarma, kaydırma).

**Elle sınıflanan örneklem** (tohum 20261202, kalıp başına 20; `once_sayim.json` `orneklem`):

| Kalıp | Gerçek opak yüklem | Yanlış eşleşme (neden) |
|---|---|---|
| `self_inequality` | 0 / 20 | 20: tanımlayıcı ortası — Ghidra geçicisi 14 (`lVar10 != 0`, `iVar2 != 2`, `uVar7 != 7` …), veri simgesi 3 (`DAT_00221dc0 != 0` …), yerel / parametre 3 (`local_180 != 0`, `*param_1 != 1` …) |
| `self_equality` | 0 / 20 | 20: tanımlayıcı ortası — Ghidra geçicisi 15 (`iVar1 == 1`, `lVar20 == 0` …), yerel / parametre 4, veri simgesi 1 |
| `different_constants` | 0 / 20 | 20: sağ işlenen — toplama / çıkarma 9 (`iVar8 + 1 == 0`), kaydırma 11 (`bVar2 >> 4 == 2`) |

**Hüküm:** 1 219 yorumun 1 219'u yanlış eşleşme (1 207'si konumdan, 12'si elle; örneklem 60 / 60 elle). Gerçek opak yüklem: 0. Kök neden doğrulandı: `self_*` kalıplarında sol sözcük sınırı yok (adın son rakamı geri başvuruyla eşleşiyor); ek olarak hiçbir kalıp koşulun tamamını istemiyor (alt ifade eşleşmesi: `uVar2 - 1 == 1` → `1 == 1`, `x >> 4 == 2` → `4 == 2`), sağda dizin / alan devamı serbest (`*p != p[1]`).

## Sıra 2 — ön kayıt

`docs/arge/2026-11-23_dalga1/OP-1_on_kayit.md`, commit `d280defa` (onarımdan ve "sonra" ölçümünden önce).

## Sıra 3 — onarım + testler (commit `5ba3b76b`; testler bu sıranın sonunda genişletildi)

`karadul/deobfuscators/opaque_predicate.py`. Kural silinmedi, kalıp eklenmedi, 11 kalıbın adı ve yorum metni aynı; `binary_deobfuscator.py` (çağrı yeri) değişmedi.

| Kalıp | Bulunan kusur | Düzeltme |
|---|---|---|
| `self_inequality` (F) | sol sınır yok: `DAT_00222a00 != 0` → `0 != 0` (S8: 516 / 517); sağda dizin serbest: `*p != p[1]` (1); alt ifade (`a != a \|\| b`); NaN: `x != x` kayan noktalıda doğru | `_SOL` / `_SAG`; koşulun tamamı; tip kapısı → tam sayı sabiti ya da Ghidra tam sayı / işaretçi geçicisi; değilse **aday** (`tip_bilinmiyor_nan`) |
| `self_equality` (T) | aynı (S8: 667 tanımlayıcı ortası, 11 alt ifade: `uVar2 - 1 == 1`, `*plVar15 == plVar15[2]`); NaN | aynı |
| `different_constants` (F) | sol sabit bir ifadenin sağ işleneni (S8: 24 / 24: `x >> 4 == 2`, `x + 1 == 0`); `01 == 1` sekizlikte eşit ama "her zaman yanlış" deniyordu | koşulun tamamı; C değeriyle karşılaştırma |
| `constant_self_compare` (T) | `x - 1 == 1`, `-1 == 1`, `1 == 1.5` eşleşiyordu (S8'de 0; listede önce gelen `self_equality`'nin gölgesinde, sıra değişmedi) | sınır + koşulun tamamı |
| `consecutive_product_even` / `_odd` | sol sınır yok (`ax * (x + 1) …`); öncelik (`y + x*(x+1)%2 == 0`) | sınır + koşulun tamamı |
| `or_one_nonzero` (T) | çağrı / dönüşüm ayracı (`f(x \| 1) != 0`); öncelik (`y & (x \| 1) != 0`); sağ sınır (`!= 01`, `!= 0x10`) | sol `(?<![\w\])])`, `_SAG`, koşulun tamamı |
| `self_compare` (T) | çağrı ayracı (`g(x & 1) == (x & 1)`); devam (`… + 1`) | aynı |
| `int_division_property` (T) | sınır (`12 * (…)`, `<= uVar12`); işaretli negatif `x`'te yanlış (`x = -3`: `-2 <= -3`) | sınır + koşulun tamamı + tip kapısı (işaretsiz geçici ya da sabit); değilse **aday** (`isaret_bilinmiyor`) |
| `true_or` (T) | `a && true \|\| b`, `!true \|\| x`, `x == true \|\| y`, `true \|\| x ? a : b` | `true` üst düzey `\|\|` zincirinin (son olmayan) işleneni; üst düzeyde `?:`, virgül, atama yok |
| `false_and` (F) | `a \|\| false && b`, `false && b \|\| a`, `!false && x` | `false` üst düzey `\|\|` içermeyen koşulun `&&` zincirinde (son olmayan) işlenen |

İddia etmeyen sayaca inen kalıp: kural olarak hiçbiri bütünüyle inmedi; `self_equality` / `self_inequality` ve `int_division_property` **tip metinden belli değilse** aday sayacına iner (`OpaquePredResult.candidates` / `total_candidates`, yorum yazmaz). Neden: `x == x` / `x != x` kayan noktalı sayıda NaN denetimidir; `2*(x/2) <= x` işaretli negatifte yanlıştır; tip yalnız Ghidra'nın geçici adı ön ekinden (`iVar`, `uVar`, `lVar`, `pcVar` …) ya da sabitten bellidir. Kalan kalıplar (bit işleci, `%`, sabitler, `true` / `false` zinciri) tipten bağımsız doğrudur.

Not: `_SOL` / `_SAG` iddia yolunda (`fullmatch`) ek koruma; `search` ile kullanılan kalıbı da belirteç bütün tutar (ayrı testle sınanır).

**Testler** (`tests/test_op1_opak_yuklem.py`, 124): olumlu 26 (kalıplı 20 — `constant_self_compare` dışındaki 10 kalıbın her biri en az bir kez —, `constant_self_compare` tek başına 1, dış ayraç 3, `while` 1, yorum metni 1); olumsuz 57 (S8 sınıfları: tanımlayıcı ortası 11, alt ifade 7, dizin / deref / alan / çağrı 7, koşulun parçası 5; kalıp başına sınır / öncelik 22, eklenmeyen kalıp 2, kesik koşul 2, virgül 1); aday 6; kalıp parçası (`search`) 21; yardımcılar 14. Eski kodla (`f435c234`): 52 olumsuzun 51'i ve 6 adayın 6'sı yorum alıyordu; 20 olumlunun 20'si iki kodda da bulunuyor.

## Sıra 4 — S8 önce → sonra (adımın yeniden koşusu; Ghidra yok)

Araç `opak_yorum_say.py yeniden`: `BinaryDeobfuscator.deobfuscate`, S8 tabanının o adımdan önceki girdisi (`static/ghidra_output/decompiled`, salt okunur bağ) üstünde, öntanımlı `Config()` ile. Çıktı `OP1/ozet/yeniden_{aa,sonra}.json`. Süre 44,7 / 38,1 sn (yük 13–14 / 14 çekirdek, "yük altında").

| | always-false (DEAD CODE) | always-true (simplified) | aday | yorumlar soyulunca S8 ile bayt eşit | ham bayt eşit |
|---|---|---|---|---|---|
| A/A (eski dedektör, `f435c234`) | 541 | 678 | — | 8 / 8 | **8 / 8** (10 316 / 10 316 dosya) |
| Sonra (onarımlı) | **0** | **0** | **0** | **8 / 8** (10 316 / 10 316 dosya) | farklı dosya = yorumlu dosya (cat 3, sort 18, tree 9, sqlite3 56, htop 25, debian/tmux 173, zstd 169, mac/tmux 220) |

Kalan yorum 0 olduğu için elle incelenecek kalan yok. Adım hatası 0, `opaque_predicates_found` 8 çıktıda 0.

Son çıktı (`out/src`): `OPAQUE_PRED` metnini sonraki hiçbir adım okumuyor (`grep`); ön kayıt son çıktıdaki eşitliği bundan çıkarmıştı. Bu çıkarım **tutmadı**: sıra 4b.

## Sıra 4b — son çıktı, tam ürün koşusu (Ghidra kuyruğu, S8'in 8 ikilisi)

Önce küçük sınama (A-42): cat tek başına (`OP1/urun_cat`, 37 sn): 139 dosyanın 137'si yorumsuz bayt eşit; fark `compile_commands.json` (yalnız koşu kökü yolu) ve `FUN_001041c8.c`'de 5 yorum satırı. Kod satırı farkı yok → 8 ikili koşuldu.

Koşu: `OP1/ozet/kos_s8.sh` (ANA tabanıyla aynı sıra, tek önbellek, `urun_kos.py --agac <worktree>`; künye commit `5867467f`, ağaç temiz); 09:11:09 → 09:30:34 (yük 13,9 → 9,5 / 14 çekirdek, "yük altında"; GK-AS2 / GK-Z1 / GK-E3 kuyrukta). 8 / 8 `tamam`. Karşılaştırma `opak_yorum_say.py son_cikti` (`OP1/ozet/son_cikti_*.json`).

| Çıktı | Dosya | Yorumsuz bayt eşit | Kök yolu farkı | Değişen üretilen yorum satırı | Eklenen üretilen yorum satırı | Kod / başka satır farkı | OPAQUE_PRED önce → sonra |
|---|---|---|---|---|---|---|---|
| cat | 139 | 137 | 1 | 7 | 0 | 0 | 19 → 0 |
| sort | 296 | 292 | 1 | 9 | 0 | 0 | 46 → 0 |
| tree | 146 | 143 | 1 | 2 | 0 | 0 | 22 → 0 |
| sqlite3 | 459 | 451 | 1 | 11 | 1 | 0 | 124 → 0 |
| htop | 662 | 661 | 1 | 0 | 0 | 0 | 36 → 0 |
| debian/tmux | 1 956 | 1 941 | 1 | 16 | 0 | 0 | 286 → 0 |
| zstd | 1 120 | 1 110 | 1 | 6 | 4 | 0 | 348 → 0 |
| mac/tmux | 2 634 | 2 623 | 1 | 11 | 0 | 0 | 338 → 0 |
| **toplam** | **7 412** | **7 358** | **8** | **62** | **5** | **0** | **1 219 → 0** |

- Son çıktıda kalan `OPAQUE_PRED` yorumu: **0 / 0** (adımdaki sonuçla aynı).
- Kök yolu: `compile_commands.json`'daki `"directory"` mutlak yolu (koşu kökü farklı); her koşuda olur, bu değişiklikle ilgisiz.
- **62 değişen yorum satırı `c_comment_generator`'dan** (`karadul/reconstruction/c_comment_generator.py` `_logic_null_check` / `_logic_nonzero_check`): kural `if (...)` eşleşmesinden sonra 150 karakter ileri bakıyor (`goto`, `return` …); satır sonundaki ~70 karakterlik `OPAQUE_PRED` yorumu bu pencereyi dolduruyordu. Yorum gidince pencere gövdeye ulaşıyor: `null check on status_7` → `null check: status_7 -- jump to cleanup`, `non-null check: proceed if valid` → `error check: handle status_11 != 0`. 57 değişiklik grubunun en yakın `OPAQUE_PRED` satırına uzaklığı ≤ 2, 5'inin 3–5 satır (pencere birkaç satır).
- **5 eklenen satır `block_annotator`'dan** (`// --- do-while loop ---`; sqlite3 1, zstd 4); en yakın `OPAQUE_PRED` satırı 18–141 satır uzakta. Mekanizma doğrulanmadı (TAHMİN: do-while kalıbı blok gövdesindeki satır sonu yorumuna duyarlı).
- A/A ürün koşusu yapılmadı: bu 67 satırın tamamının yalnız bu değişiklikten geldiği kesin değil; 62'sinin mekanizması koddan gösterildi.

**Hüküm (O3, son çıktı):** gönderimin "yorumlar soyulunca çıktı bayt eşit" ölçütü son çıktıda **tutmadı**: 46 C dosyasında 67 üretilen yorum satırı farklı; kod satırı farkı 0. Adım düzeyinde (kuralın yazdığı yer) 8 / 8 tuttu. Farkın kaynağı OP-1'in kuralı değil, sonraki iki yorum üreticinin satır sonu metnine duyarlılığı: bu yorumlar artık yorumsuz bir `if` satırında üretilecek olanla aynı. Ayrı bulgu olarak ana oturuma (dosyalar OP-1'in listesinde değil).

## Sıra 5 — mutasyon

`scripts/measurement/mutation_specs_op1.json`: **16 / 16 öldü**. İlk koşuda 2 mutant yaşadı (`op1_false_and_ya_da`, `op1_atama`): ilki eksik testi gösterdi (`false && b || a` olumsuzu eklendi), ikincisi atama dalının geçerli C'de zincir hükmünü tek başına değiştirmediğini (yardımcının sözleşmesi ayrı testle sınanıyor). Eski mutasyon tanımlarında `opaque_predicate.py`'ye bakan yok (`grep`). Mutasyondan sonra `git diff` ürün dosyasında temiz.

## Sıra 6 — tam takım

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, commit `fa92bbf4` (sonraki iki commit yalnız ölçüm betiği ve belge), geçici çalışma verisi bağlarıyla (ORTAK_D1 §6; bitince kaldırıldı): **12 250 geçti / 55 atlandı / 0 kaldı** (766 sn; 09:09:38 → 09:22:27, yük 5,7 → 11,2 / 14 çekirdek, aynı anda S8 ürün koşusu; "yük altında"). Beklenen: taban 12 126 + OP-1'in 124 testi = 12 250. Bayatlayan eski test yok (kuralın sayacını okuyan var olan test yok; `test_ghidra_uyarilari_korunur.py` dedektörü sarıyor, 30 / 30 geçti). Günlük `OP1/ozet/tam_takim.log`.

## Ön kaydın hükmü

| | Beklenti | Sonuç | Hüküm |
|---|---|---|---|
| O1 | önce 535 (always-true bilinmiyor) | always-false **541** (`self_inequality` 517, `different_constants` 24), always-true **678** (`self_equality`) | 535 **tutmadı** (fark 6, nedeni doğrulanmadı); 678 ölçüldü |
| O2 | sonra 0 / 0, aday 0, kalanların hepsi gerçek | adım: 0 / 0, aday 0; son çıktı: 0 / 0 | **tuttu** (incelenecek kalan yok) |
| O3a | A/A 8 / 8 bayt bayt | 8 / 8 (10 316 / 10 316 dosya) | **tuttu** |
| O3b | yorumlar soyulunca 8 / 8 bayt eşit | adım: 8 / 8 (10 316 / 10 316); son çıktı: 7 358 / 7 412 dosya, kod satırı farkı 0, üretilen yorum satırı farkı 67, kök yolu 8 | adımda **tuttu**; son çıktıda **tutmadı** (sıra 4b) |
| O4 | mutant ≥ 8, hepsi ölür | 16 / 16 (ilk koşu 14 / 16; iki yaşayan test eklenerek öldürüldü) | **tuttu** (ilk koşunun sonucu kayıtta) |
| Testler | her kalıp olumlu + olumsuz; eski kodda olumsuz kırmızı | 124 test; eski kodda 52 olumsuzun 51'i, 6 adayın 6'sı yorum alıyordu | **tuttu** |

## Ana oturumun bilmesi gerekenler

1. **Yeni bulgu (OP-1'in dosyası değil):** `c_comment_generator` (150 karakter ileri bakış) ve `block_annotator` (do-while) satır sonu metnine duyarlı. OP-1 bu yorumları değiştirdi (S8'de 67 satır, kod satırı değil). Aynı duyarlılık başka satır sonu yorumlarında da (`DECRYPTED`, …) sürer; ayrı paket.
2. Ürün sayacı `opaque_predicates_found` (`binary_deobfuscator.py`) artık yalnız iddiayı sayıyor: S8'de 1 219 → 0. Aday sayacı (`OpaquePredResult.total_candidates`) rapora bağlı değil (`binary_deobfuscator.py` dokunma listesinde); S8'de 0.
3. `constant_self_compare` önceden de sonra da `self_equality`'nin gölgesinde (listede sıra değişmedi); kalıp kendi testinde sınanıyor.
4. Tip kapısı Ghidra'nın ham adlarına dayanıyor: kural ad değişikliğinden önce koştuğu sürece geçerli. Adım yeri değişirse (adlandırmadan sonra) `self_*` kalıpları adaya iner, iddia etmez (güvenli yön).

## Koşu kökü ve ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/OP1/`: yalnız `ozet/` kaldı (**176 KB**: sayım / yeniden koşu / son çıktı JSON'ları, eski dedektörün kopyası, `kos_s8.sh`, ürün koşusu künyeleri, tam takım günlüğü).
- Silinen ara ürün (paket bitişi kuralı): `urun_s8/` 1,2 GB (8 ikilinin `ws/`, `out/`, `cache/`), `urun_cat/` 22 MB, `yeniden_aa/` 65 MB, `yeniden_sonra/` 65 MB → **≈ 1,35 GB**.
- Worktree'deki geçici bağlar (`vendor`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, `signatures_homebrew*.json`, `scripts/node_modules`) kaldırıldı. Arka planda süreç yok (`pgrep`).

## PAKET BİTTİ
