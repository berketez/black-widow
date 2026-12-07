# PK-4c — eski `BinaryDiffer` yolunun `_` önekli adları + `olc()` öntanımı (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4c.md`. Ajan: Opus 5.5. Başlangıç 2026-12-07 08:55 (taban main
`e40ab619`, `git merge --ff-only main`; ürün kodu `21583a47` + PK-9 `kanal.py` yaması `d3d7d788`). Sert son 11:30.
Ön kayıt: `kimlik/PK-4c_on_kayit.md` (`8cb7bb6e`, ölçümden önce).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4c/` (özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 sayımı (keşif; dört hedef) | bitti | — |
| 3 ön kayıt | bitti | `8cb7bb6e` |
| 4 onarım + testler | bitti; htop küçük sınamasında bulunan ek kural | `16b4fd2b`, `5a726bcd` |
| 5 küçük sınama | sort, sonra htop (htop başvurusu kuyrukta beklediği için önce sort) | — |
| 6 Debian tmux, htop, sort, Mac tmux | bitti | — |
| 7 başvurusuz bayt eşitliği (S8 yeniden koşusu) | bitti: ad haritası 8 / 8 eşit | — |
| 8 hüküm 6 | bitti (S8: −13 / −13 / 0) | `69802ac0` |
| 9 mutasyon | bitti: 15 / 15 öldü | `9a2b6e44`, `8c9cb0a6` |
| 10 tam takım | bitti: 13 672 / 73 / 2 (biri yamalı PK-2 sınaması, biri ilgisiz) | yama `ef2b33d0` |

## Koşu düzeni

- "Önce" kolu `B`: sabit ürün ağacı `~/karadul_olcum/urun-21583a47` (main'in ürün kodu; PK-9'un `kanal.py` yaması bayrak
  kapalıyken çalışmayan yol). "Sonra" kolu `S`: dalın ürünü `git archive 16b4fd2b` → `~/karadul_olcum/urun-16b4fd2b`
  + altı veri bağı (`urun-21583a47`'deki gibi; git deposu değil, `isci_koku` künyesi alınmadı).
- Komut PK-4 / PK-4b ile aynı biçim (`ozet/betik/kol_kos.sh`): `python -m karadul analyze <girdi> --skip-dynamic
  --config <kol>/karadul.yaml` (`reference_binary` + `enable_anchored_reference_matching: false`), cwd koşu dizini,
  `PYTHONPATH` ürün ağacı, `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, `ghidra_kuyruk.sh PK4c`.
- Başvurular "düz" düzende (`ozet/betik/basvuru_hazirla.sh`): sembollü Mac tmux 3.8 kalıcı girdi kökünden
  (`kimlik_girdi_v2/ek/macsym/tmux`), GCC htop 3.5.3 ve Homebrew gsort 9.12 `--stage static` ile yeniden (PK-4'ünkiler
  silinmişti): üçü de ince arm64 Mach-O (`cf fa ed fe`).
- Ölçüm `scripts/arge/kimlik/onek_olc.py` (ürünün kendi çıktısı: `urun_olc.harita_oku(…, "son")` + `degerlendir_elf`).

## Hüküm 1 — keşif (kod değişmeden; "önce" kolu)

Debian tmux ← Mac tmux (`ozet/olcum/onek_B_ara.json`): kodda `_` önekli ad **100, doğru 0** (hepsi kanal
`birlestirici:bindiff_string_refs`); biçim düzeyinde doğru 94 (PK-4b ile aynı). Toplam ad verilen / doğru / nüfusta doğru
264 / 146 / 136. Harita ↔ kod uyuşmazlığı 3 / 3 (PK-4b'nin c_namer sınıfı). Debian sort ← gsort: 5 önekli, 0 doğru,
5 biçim doğru; toplam 15 / 9 / 7.

**Önek hangi adımda giriyor:** başvurunun Ghidra adında (Mac tmux başvurusunun 2 810 işlevinden 2 793'ü `_` önekli).
`BinaryDiffer.transfer_names_with_confidence` adı dönüştürmeden verir (kod okuması), `_config_source` yöntem kapısından
geçeni yazar, birleştirici uygular: ilk yinelemenin kararlarında `bindiff` kaynaklı 100 karar, 100'ü uygulanmış, 100'ü
`_` önekli. Kanıt satırları (79) da özgün `_` önekli adı taşıyor (78). İkinci yinelemenin c_namer haritası bu
anahtarlara öneksiz ad yazıyor ama anahtar artık kodda yok (PK-4b'nin "harita ↔ kod" sınıfı). Onarımın yeri: kapıdan
geçen adlar ile `bindiff_confidence_map` arası (`_config_source`).

**Mach-O hedef (S8 mac/tmux, ürünün adları):** S8 tabanında (`ANA/s8_taban_21583a47`) ürünün `FUN_` anahtarlı 236 adının
236'sı öneksiz; `urun_olc` Mac GT'sini öneksize indirip karşılaştırır. Yani Mach-O hedefte de koddaki doğru yazım C
adıdır; kural hedefin biçimine bağlı değil. (mac/tmux ← Mac tmux başvurulu koşusu kuyrukta.)

## Hüküm 2–5 — önce (B, `urun-21583a47`) → sonra (S / S2, dalın ürünü), bayrak kapalı, başvurulu

Ölçüm `ozet/olcum/onek_{B,S,S2}.json`, `fark{,_S2,_sort}.json` (yalnız sayı). "yol" = kanalı
`birlestirici:bindiff_*` olan, koda giden ad (eski `BinaryDiffer` yolu). Toplam = `urun_olc --harita son` tanımı.

| Hedef ← başvuru | `_` önekli yanlış (yol) | yolun doğru / ad | toplam ad / doğru / nüfusta doğru | Ghidra adlı işlevde bozulan ad | harita ↔ kod (harita / dizin) | meşru `_` (Ghidra'nın adı) |
|---|---|---|---|---|---|---|
| Debian tmux ← Mac tmux 3.8 | **100 → 0** | **0 / 100 → 94 / 100** | 264 / 146 / 136 → 264 / **240** / **227** | 0 → 0 | 3 / 3 → **3 / 3** | 3 → 3 |
| Debian htop ← GCC htop 3.5.3 | **12 → 0** | **0 / 12 → 14 / 14** | 17 / 2 / 0 → 17 / **16** / **12** | **8 → 0** | 0 → 0 | 3 → 3 |
| Debian sort ← gsort 9.12 (küçük sınama) | **5 → 0** | **0 / 5 → 5 / 5** | 15 / 9 / 7 → 15 / **14** / **12** | 0 → 0 | 0 → 0 | 3 → 3 |
| **Mac tmux (S8 mac/tmux; Mach-O hedef) ← Mac tmux 3.8** | **282 → 0** | **0 / 282 → 281 / 285** | 518 / 205 / 205 → 521 / **486** / **486** | 0 → 0 | 19 / 18 → 18 / 17 | 0 → 0 |

- **Mach-O hedef (B7, hüküm 1'in son sorusu):** önce bu yol Mach-O hedefte de `_` önekli yazıyordu ve **hepsi yanlıştı**
  (282 / 282; biçim düzeyinde 282'si doğru işlev). Önek orada da meşru değil: ürünün öbür adları ve `urun_olc`'un Mac
  hükmü C adı kullanır. Sonra 0 önekli, 281 / 285 doğru; kod düzeyinde 281 önek soyuldu, 1 ad başka (yanlış → yanlış),
  3 yeni ad (önce koda gitmemiş kararlar; üçü de yanlış). Başka kanalın adı değişmedi (2 301 aynı). **B7 tuttu.**
  (Mac tmux S kolu `16b4fd2b` ile koşuldu; köken kaydında Ghidra adlı anahtarlı / no-op `bindiff` kararı 0, yani
  `5a726bcd`'nin ek kuralı burada tetiklenmez: çıkarım.)

- **Kanal dışı adlar (B3):** kod düzeyinde (bütün işlevler, adres başına) değişen ad yalnız bu yolun adreslerinde:
  Debian tmux 100 (100'ü yalnız önek soyuldu; 1 817 aynı), htop 22 (20 önek soyuldu, 2 klon eki tabana indi; 586 aynı),
  sort 5 (5 önek; 239 aynı). Başka kanalın adı değişmedi (0). Hüküm geçişleri yalnız `yol:yanlış→doğru` (tmux 94,
  htop 14, sort 5) ve tmux'ta `yol:yanlış→yanlış` 6 (PK-4b'nin harf düzeyinde de yanlış 6'sı). Doğru → yanlış 0.
- **htop'ta yeni sınıf (küçük sınamada bulundu):** eski yol Ghidra'nın ADLI bulduğu (dışa aktarılan) 8 işlevi de
  `_X` diye yeniden adlandırıyordu (`X` → `_X`; `urun_olc` bunları ölçmez: `ghidra_adli`). İlk onarımda (`16b4fd2b`,
  kol S) 7'si eski adına döndü, 1'i ikinci yinelemede başka biçime döndü (normalleştirilmiş ad işlevin kendi adı olduğu
  hâlde ön ad sözlüğüne girdiği için; başvurusuz tabanda bu işlevin adı Ghidra'nınki). `5a726bcd` hedefin kendi adını
  sözlüğe koymuyor; htop o ağaçla yeniden koşuldu (kol S2): bozulan ad **8 → 0**. Tablodaki htop satırı S2. tmux ve
  sort'ta bu kural tetiklenmiyor (köken kaydında Ghidra adlı anahtarlı / no-op `bindiff` kararı B ve S'de 0): o iki
  hedefin S kolu (`16b4fd2b`) `5a726bcd` ile aynı davranır (çıkarım, koşulmadı).
- **htop'ta ön kayıtla sayı farkı:** ön kayıt "14 → 0" yazdı (PK-4'ün "yanlış +14"ü). Bugün `urun_olc` tanımıyla yolun
  `_` önekli yanlışı 12; kalan 2 yanlış klon adı (önek c_namer'da soyulmuş, `.isra` / `.constprop` `_isra_0` olarak
  kalmış); ikisi de onarımda doğru tabana indi (14 doğru). Bozulan 8 Ghidra adı ayrıca.
- **B5 — yeni adların kesinliği (A-14):** yolun sonraki adları Debian tmux 94 / 100 (Wilson alt 0,875), htop 14 / 14
  (0,785), sort 5 / 5 (0,566); üç ELF havuzu **113 / 119, Wilson alt 0,894 < 0,909**. **B5 tuttu (eşiğin altında).** A-14
  gereği bu yol öntanımda ad yazmamalı. Mach-O hedef ← Mach-O başvuru yönünde 281 / 285 (Wilson alt **0,965**,
  eşiğin üstü) ama tek program (A-14'ün "en az 3 bağımsız program" şartı yok); dört hedef havuzu 394 / 404 (0,955) yön
  karıştırdığı için A-14 kıyası değil. Öneri (kapatmadım): ELF hedef ← Mach-O başvuru yönünde eski `BinaryDiffer`
  yolunun `string_refs` adları kanıt satırına insin ya da başvurulu koşuda yalnız çapalı kanal ad yazsın (PK-4: aynı
  hedeflerde 0,929 / 0,954, o da tek programdan satır); Mach-O ← Mach-O yönü iki program daha ölçülene dek aynı kapıda.

## Sınamalar, mutasyon, tam takım

- `tests/test_pk4c_onek.py` 26 sınama: biçim okuyucu; `ad_normal` kuralı (Mach-O tek önek, `__foo` → `_foo`, önek + klon,
  ELF `_start` / `_init` / `__libc_csu_init` / `__do_global_dtors_aux` korunur, biçim bilinmiyorsa soyulmaz,
  `OUTLINED_FUNCTION_N` ad yazmaz, sayaçlar); `_config_source` (Mach-O başvuru → C adı, kanıt satırında özgün ad, kapı
  sayaçları aynı; ELF başvuru değişmez; hedefin kendi adı yazılmaz); `run_bindiff` uçtan uca (ön ad, birleştirici adayı,
  köken kaydı); başvurusuz koşuda normalleştirme çağrılmaz; hüküm 6 (`harita_oku`, çağıran betiklerin seçimi ve
  öntanımı, `olc()` kitaplık öntanımı).
- Mutasyon `scripts/measurement/mutation_specs_pk4c.json`: ilk koşu (`9a2b6e44`) 14 / 14 öldü; m15 (hedefin kendi adı)
  eklendikten sonra tanım tümüyle yeniden koşuldu (S8 bittikten sonra; worktree başka koşuda kullanılmıyorken):
  **15 / 15 öldü**, `git diff` temiz (`ozet/mutasyon2.log`). Eski tanımlarda bayatlayan yok: `_feedback_naming_bindiff.py`'ye
  bakan `pk1_*`, `pk4_*`, `p13a_*` ve `urun_olc.py` / `ustveri_olc.py`'ye bakan tanımların `find` metni tekil (tabanda da
  tekil olmayan `urun_kimlik_susturma_okunmaz` 2 ve `urun_haritasiz_bitmis` 0 bu paketten önce de öyleydi). Ana oturumun
  notu gereği `mutation_specs_pk4.json`'a dokunulmadı (bayatlayan yok).
- **Tam takım** (yamasız; worktree; geçici veri bağlarıyla; yanında Ghidra koşuları, yük 10–16 / 14 çekirdek):
  - 1. koşu `306864ff` (09:14–09:30, 944 sn; koşu sırasında `5a726bcd` düzenlemesi yapıldı, karışık sayılır):
    13 672 / 73 / **1**.
  - 2. koşu `ef2b33d0` (son ürün kodu; 09:31–09:46, 896 sn): **13 672 geçti / 73 atlandı / 2 kaldı**.
    - `tests/test_pk2_kimlik_esleyici.py::test_urune_giris_yok` — beklenen: PK-2 sınaması ürün akışının
      `kimlik.olgu`'yu içe aktarmasını yasaklıyor; bu paket `olgu.ad_normal`'i içe aktarıyor (gönderimin istediği). Yama
      `yamalar/PK4c__test_pk2_kimlik_esleyici.py.patch` (izinli tek giriş; `git apply --check` geçti; yamalı mantık
      worktree'de boş liste buluyor; uygulanmadı).
    - `tests/test_struct_parallel_solve.py::test_solve_parallel_deterministic` — bu paketle ilgisiz (yapı çözücü; ürün
      farkı yalnız `_feedback_naming_bindiff.py`), 1. koşuda geçti, tek başına 4 / 4 geçti: yük altında belirlenimsizlik.
  - Taban: PK-9 sonrası main 13 648 / 73 / 0 (PK-9'un belgesi, `33ff8817`); + bu paketin 26 sınaması = 13 674 =
    13 672 geçen + 2 kalan. Atlanan aynı (73).

## Hüküm 3 — başvurusuz koşuda bayt eşitlik (B9)

- **Kod gereği:** `_config_source` `reference_binary` boşken (öntanım) ilk satırda döner; onarımın her satırı bu dönüşten
  sonra, `BinaryDiffer` dalının içinde. Birim sınaması: başvurusuz `run_bindiff`'te `normalize_reference_names` ve
  `reference_platform` çağrılırsa sınama patlar; `stats` boş kalır.
- **Ürün koşusu:** S8'in sekiz ikilisi dalın ürünüyle (worktree; `urun_kos.py`, ANA'nın `kos.sh`'ının aynısı; `isci_koku`
  künyesi worktree'yi gösteriyor, `hata: null`; 09:15–10:04, kuyrukta, yük 11–16 / 14 çekirdek; `ozet/betik/s8_kos.sh`)
  ↔ `ANA/s8_taban_21583a47` (`ozet/olcum/esitlik_s8_ozet.json`, `s8_esitlik_arac.{json,md}`):
  - `reconstructed/src/naming_map.json` **8 / 8 bayt eşit**; `s8_esitlik.py` (Ghidra çıktıları + üç ad haritası): fark
    birimi **yok**, 8 / 8.
  - köken kaydı 8 / 8 yalnız `ngram_locals.db_dir` (ürün ağacının yolu) farklı;
  - `out/` ortak dosyalar (cat 142, sort 299, tree 149, sqlite3 462, htop 665, Debian tmux 1 959, zstd 1 123, Mac tmux
    2 637): her ikilide yalnız `README.md` (zaman / süre) ve `src/compile_commands.json` (koşu dizini yolu) + zstd'de
    `src/analysis/algorithms.md` (PK-4 / PK-4b'nin iki ANA tabanı arasında da gördüğü koşudan koşuya değişen yerleşim);
    yalnız bir tarafta olan dosya 0. **B9 tuttu.**
  - Not: S8 koşuları worktree'den koşulduğu için `urun_kos` künyesindeki commit ikiliden ikiliye değişti (koşu sırasında
    yalnız belge ve ölçüm betiği commit'lendi; `cat` `5a726bcd`'den önce başladı). Ürün kodu farkı (`5a726bcd`'nin
    ek kuralı) başvurusuz yolda çalışmayan dalda.

## Hüküm 7 — ad hattı kapısı

- Başvurusuz koşu: yol çalışmaz; S8'in ad haritaları tabanla bayt eşit (aşağıda, B9) → değişen işlev adı 0.
- Başvurulu koşu: `ad_bagi_olc.py` koşulmadı (gönderimin izniyle); yerine hüküm 4'ün kod düzeyi sayımı (`fark*.json`,
  `kod` alanı): değişen işlev adının HEPSİ bu yolun adreslerinde (tmux 100, htop 22, sort 5, Mac tmux 285), başka kanal 0,
  doğru → yanlış 0. Gerekçe: onarım decompile metnine yalnız bu yolun koyduğu işlev adlarıyla dokunur; o adlar burada
  adres adres sayıldı. **Ölçülmeyen yan etki:** yerel / parametre ad kanalları işlev adlarını girdi alır (PK-4'te
  `R1:call_graph_propagation`); `reconstructed/param_naming_map.json` kaba sayımı (yalnız kayıt sayısı, doğruluk değil):
  Debian tmux 1 716 = 1 716 kayıt, değeri değişen 0, 6 anahtar yalnız önce / 6 yalnız sonra (anahtar işlev adını
  taşıyorsa yeniden adlandırma olabilir; denetlenmedi), htop 656 → 674
  (+18 yeni, 7 değeri değişen). Bu bağların doğruluğu ölçülmedi.

## Hüküm 6 — `olc()` öntanımı ve haritayı okuyan betikler (`69802ac0`)

- **Seçim: "çağıranlara açık parametre".** Betikler `olc()`'u değil `haritayi_oku`'yu doğrudan çağırıyordu; `olc()`'un
  öntanımını `son` yapmak onları düzeltmezdi. Yeni `urun_olc.harita_oku(kosu, harita="son")` tek giriş noktası; beş betik
  (`scripts/arge/olcu/{taban_dok,catisma}.py`, `scripts/arge/olgu/olgu_tablosu.py`, `scripts/measurement/ustveri_olc.py`
  `urun`, `scripts/measurement/ustveri_urun.py` `urun`) `--harita` seçeneğiyle okur, **öntanım `son`**; `ilk` eski
  davranış. Eski ürün ağacında (`harita_oku` yok) `son` istenirse betik durur (sessizce eskiye düşmez).
- **`olc()`'un kitaplık öntanımı `ilk` kaldı:** denendi, `son` yapılınca `tests/test_urun_olc.py`'nin 9 sınaması ve
  `tests/test_olcum_araci_d0.py::test_urun_olc_bitmislik_ozeti` kırılıyor (sentetik köklerde yalnız ilk harita var).
  `test_urun_olc.py` bu paketin dosya listesinde değil; CLI öntanımı zaten `son` (PK-4b). Ana oturum isterse öntanım
  değişikliği o dosyanın yamasıyla birlikte yapılır (ayrı küçük iş).
- `ustveri_urun.urun`'un `nufusta_dogru.c_namer` alanı `son`da koda giden BÜTÜN adları sayar (alan adı tarihsel;
  docstring'de yazılı).
- Değişen sınama yok (öntanımı değişen işlevlerin sınaması yoktu); `tests/test_pk4c_onek.py`'ye 4 sınama eklendi.
- **S8 sayımı (B10; `ANA/s8_taban_21583a47`, sekiz ikili, `ozet/olcum/s8_{son,ilk}.json`):** `ilk` 505 ad / 399 doğru /
  nüfusta doğru 363 → `son` **492 / 386 / 363**: ad verilen ve doğru **−13**, nüfusta doğru **0 fark**. Fark sınıfı tek:
  `yalniz_ilk` 13 (PK-4b'nin `entry` / `_FINI_0` sınıfı, `46847c4f` tabanıyla aynı sayı). **B10 tuttu.** Yani bu
  betiklerin geçmiş çıktılarında, birleştiricisiz kollarda tam ad kapsamı değişmez; ad verilen ve doğru Debian ikilisi
  başına 1–2 eksilir. Birleştirici kararı olan (başvurulu) kollarda betikler artık koda giden adı görür (geçmiş yeniden
  ölçülmedi).

## Beklentiler (ön kayıt §2) — sonuç

| | Beklenti | Sonuç |
|---|---|---|
| B1 | Debian tmux `_` önekli yanlış 100 → 0 | **tuttu** (100 → 0) |
| B2 | doğru 0 → 88–96 (TAHMİN) | **tuttu** (94) |
| B3 | kanal dışı değişen ad 0 | **tuttu** (kod düzeyinde başka kanal 0; dört hedefte) |
| B4 | htop 14 → 0, sort 5 → 0; doğru htop 12–14, sort 4–5 | önek kısmı **tuttu** (htop 12 → 0: bugünkü `_` önekli sayı 12, ön kayıttaki 14 PK-4'ün "yanlış +14"üydü; 2'si önekli değil klon adıydı), sort 5 → 0; doğru htop 14 (aralıkta), sort 5 (aralıkta) |
| B5 | yeni adların Wilson altı < 0,909 (TAHMİN) | **tuttu** (ELF hedefler havuzu 113 / 119 → 0,894); Mach-O ← Mach-O 281 / 285 → 0,965 (tek program) |
| B6 | meşru `_` adları önce = sonra; birim sınamaları | **tuttu** (Ghidra'nın kendi `_` adları 3 = 3; başka kanalın `_` adı 0 = 0) |
| B7 | Mach-O hedefte önce önekli + yanlış, sonra öneksiz | **tuttu** (282 / 282 yanlış → 0 önekli, 281 / 285 doğru) |
| B8 | harita ↔ kod 3 → 3 | **tuttu** (3 / 3 → 3 / 3; Mac tmux 19 / 18 → 18 / 17) |
| B9 | başvurusuz S8 bayt eşit | **tuttu** (ad haritası 8 / 8; bilinen üç koşu bağımlı dosya dışında `out/` eşit) |
| B10 | S8'de `son` ↔ `ilk` −13 (TAHMİN), nüfusta 0 | **tuttu** (−13 / −13 / 0) |

## Sapmalar

- **Ön kayıt sonrası kural (`5a726bcd`):** htop küçük sınamasında ölçülmemiş bir sınıf çıktı (Ghidra'nın adlı bulduğu
  8 işlevin bozulması; yukarıda). Ek kural ("C adı hedefin kendi adıysa yazılmaz") ön kayıttan sonra eklendi; ön kayıttaki
  beklentiler değiştirilmedi. htop bu ağaçla yeniden koşuldu (S2); tmux / sort / Mac tmux S kolları ilk ağaçla
  (`16b4fd2b`) koşuldu, o hedeflerde ek kuralın tetiklenmediği köken kaydından denetlendi (Ghidra adlı / no-op `bindiff`
  kararı 0), yeniden koşulmadı.
- **Küçük sınama sırası:** gönderim htop diyordu; htop başvurusunun (`--stage static`) kuyrukta beklemesi yüzünden önce
  sort (en küçük gerçek girdi, 5 ad) koşuldu, ardından htop. Her ikisi de büyük koşudan (Debian tmux) önce bitti; tmux
  kolu sort sonucu görülmeden kuyruğa girmişti (kuyruk sırası; sort tutmasaydı durdurulacaktı).
- **Yama (liste dışı dosya):** `tests/test_pk2_kimlik_esleyici.py` (izinli giriş). Gerekçe yukarıda.
- **`olc()`'un kitaplık öntanımı değişmedi** (hüküm 6'nın ikinci seçeneği); gerekçe yukarıda.
- Başvurular "düz" düzende; Mac tmux başvurusu kalıcı girdi kökünden bağ, htop / sort başvuruları yeniden analiz edildi
  (PK-4'ünkiler silinmişti).
- `ref_db` (kaynak b) normalleştirilmedi: girdisinde ikili yok (biçim okunamaz), bu makinede boş (ölçülemez).

## Öneriler (ana oturuma)

1. **Bu yol ELF hedef ← Mach-O başvuru yönünde A-14 eşiğinin altında** (0,894): öntanımda ad yazmamalı. Seçenekler:
   (a) eski `BinaryDiffer` yolunun `string_refs` adları kanıt satırına insin (PK-1'in kapısında yöne bakan satır),
   (b) başvurulu koşuda yalnız çapalı kanal ad yazsın (o da açılma kararını bekliyor). Kapatmadım.
2. Mach-O ← Mach-O yönü (0,965) tek programdan; iki program daha ölçülmeden ad yazma kararı verilmemeli.
3. Eski yol Ghidra'nın adlı bulduğu işlevleri de yeniden adlandırabiliyor (htop'ta 8; bu paket yalnız önek ve no-op
   durumunu kapattı). Çapalı kanalın kuralı ("sorgunun adı jenerik değilse ad yazılmaz") bu yola da konmalı mı:
   ölçülmedi, ayrı küçük iş.
4. `olc()`'un öntanımını `son` yapmak için `tests/test_urun_olc.py`'nin sentetik köklerine `out/` dizini (ya da açık
   `harita=ilk`) gerekiyor: ayrı küçük iş.
5. PK-2 yaması (`yamalar/PK4c__test_pk2_kimlik_esleyici.py.patch`) main'e alınırken birlikte uygulanmalı.

## Disk ve ayak izi

- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/PK4c/`: `ozet/` dışı silindi (≈ 2,9 GB: `kol/` dört hedef üç kolda
  9 ürün koşusu 1,6 GB, `s8_sonra/` 1,2 GB, `basvuru/` iki `--stage static` analizi + bağlar 70 MB). Silmeden önce
  künyeler `ozet/`'e alındı (`kollar/<kol>/<hedef>/{karadul.yaml,kosu.log,BITTI,agac.txt}`, `basvuru/`, `s8_sonra/`,
  `zincir*.log`). Kalan `ozet/` ≈ 0,8 MB. `diskutil` "Volume Used" 694,3 → 691,2 GB (başka ajanlar da yazıyor; fark
  yalnız bu silme değil).
- Ürün ağaçları silinmedi (ORTAK §6): `~/karadul_olcum/urun-16b4fd2b` (71 MB), `~/karadul_olcum/urun-5a726bcd` (71 MB);
  ikisi de `git archive` + altı veri bağı.
- Worktree'deki veri bağları (`vendor`, `sigs`, `scripts/node_modules`, `signatures.lmdb`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`) bırakıldı (ORTAK §2), izlenmeyen dosya.

## PAKET BİTTİ
