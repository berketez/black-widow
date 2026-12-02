# GK-TK2 — prototipsiz `code`, işlev adresinin `code *` yuvasına yazımı — derlenebilirlik ve davranış (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK2.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki ve güncellemeleri), `ORTAK_D0.md`.
- Dal: `worktree-agent-a0b19ddd3e3a96bb9`; taban: `82595172`'den `git merge --ff-only b0a5d66c` (09:01, hızlı ileri sarma temiz). `import karadul` worktree'yi gösteriyor (`…/agent-a0b19ddd3e3a96bb9/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK2/` (özet `ozet/`).
- Girdiler (salt okunur): S8 ürün tabanı `ANA/s8_taban_82595172/` (`BITTI` var); K2 çiftleri için GK-E2'nin girdileri (`ANA/s8_taban_534e252b/`, `GKD/ana_dogrulama_gkd3/`, `GKD/gke2_aday/`); GK-A kapısının tabanı `ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json` (değiştirilmez).
- Başlangıç 09:01; `uptime` 09:04 yük 12,29 / 15,05 / 14,81; disk kullanılan 685,7 GB, boş 280,6 GB.
- Sert son: 2026-12-02 11:30.
- A-46: yalnız P-code yorumlama; hiçbir hedef ikili işlemcide çalıştırılmaz. K2 damga yazmaz (A-47).

## Kalemler

### Sıra 1 — sayımlar ve standardın yeri (09:04–09:12; ürün kodu değişmedi)

- `code_tipi_olc.py say` (GK-TK'nin aracı, girdi `ANA/s8_taban_82595172`; `ozet/say_s8_82595172.json`): GK-TK'nin sayısıyla aynı — `code` taşıyan dosya 412 / 7 127; `(code *)` 807, `(code **)` 490, `code *` bildirimi 228; **çıplak `(code)C` 1 geçiş / 1 dosya** (debian/sort `src/subsystem_concurrency/FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`).
- `code_tipi_olc.py cagri_say` (yeni; metin sayımı, tip bilgisi yok; `ozet/cagri_say_s8.json`): `code` üzerinden çağrı **871** (343 dosya): `(*(code *)X)(…)` 349, `(**(code **)X)(…)` 234, `code *` değişkenle `(*v)(…)` 288. **Argümanlı çağrı 622** (251 dosya; toplam 1 547 argüman). Bunlar `typedef void code(void);` ile "too many arguments" hatası verir (GK-TK'nin hata sayımı 322 hata / 143 dosya: dosya başına saklanan ilk 400 hata ve derleyicinin aynı ifadede tek tanı vermesi yüzünden metin sayımından küçük).
- Yükseltme sınıfı (`float` / dar tamsayı argümanlı `code` çağrısı) metinden güvenilir sayılamaz (argümanın tipi bildirime bağlı): derleyicinin sözdizim ağacından (prototipsiz kolun ürün kipi zinciriyle; `-Xclang -ast-dump=json`, yalnız `-fsyntax-only`) Sıra 6'dan sonra sayılır.
- **Standardın yeri** (`c_project_builder.py`): `-std=c11` dört üretim noktasında yazılıyor, **tek yerde değil**: (1) `_compile_flags()` (satır 362; Makefile `CFLAGS` ve `compile_commands.json` buradan), (2) CMake `set(CMAKE_C_STANDARD 11)` (uzantı kapatılmadığı için CMake bunu `-std=gnu11` yapar; yine C23 öncesi), (3) `.vscode` `cStandard: "c11"` (iki dosya), (4) `.clangd` `- -std=c11`. Hepsi C23 öncesi: `()` prototipsiz kalır. Bu paketin dosya listesi `c_project_builder.py`'de yalnız `code` satırına izin veriyor → standart tek yere toplanmadı; dört nokta testle sabitlenecek (Sıra 3). Ölçüm araçları da `-std=c11` (`derlenebilirlik.TEMEL_BAYRAKLAR`, `gk_derlenebilirlik.TEMEL_BAYRAKLAR` / `NESNE_BAYRAKLARI`, `k1_olc`, K2 derlemesi).
- Yan bulgu: `c_project_builder._declared_names()` işlev tipi typedef'ini tanımıyor: `typedef void    code(void);`'dan son tanımlayıcıyı (`void`) alıyor (GK-TK'nin `onsoz_olc` bulgusunun ürün tarafındaki eşi; `predeclared` / `ghidra_words` kümesi `repair_types_header`'a gidiyor). Prototipsiz satırda (`code()`) son tanımlayıcı yine `code`. Dosyanın o kısmı bu paketin değil; yeniden oynatmada (Sıra 6) `types.h` farkı yalnız `code` satırı olmalı.
- `onsoz_olc.onsoz_kipi_tipleri()` (GK-TK'nin yaması main'de) `code()`'u da tanıyor (kalıp `\([^()]*\)` boş listeyi kapsıyor): değişiklik gerekmedi; `test_gk_c_bildirim.py::test_onsoz_kipi_tipleri` yeni satırla geçti.

### Sıra 2 — ön kayıt (commit `f127aad6`, ölçümden ve kod değişikliğinden önce)

`GK-TK2_on_kayit.md`: bilinenler, yöntem, P1–P7, durma koşulları.

### Sıra 3 — ürün satırı (commit `4d6b7769`)

- `c_project_builder.py` `GHIDRA_TYPEDEF_LINES`: `typedef void    code(void);` → `typedef void    code();` + dayanak yorumu (Python yorumu; üretilen başlıkta yalnız o satır değişir).
- `tests/test_gk_b_types_h.py`: `_CODE_SATIRI` ve `_CODE_SINAMASI` güncellendi (üç argümanlı dolaylı çağrı eklendi; `_Static_assert` `void (*)()` ile); `test_uretilen_types_h_code_islev_tipi_derleyiciyle` sağlaması iki eski tanımla (`(*code)(void)`: iki `_Static_assert` düşer; `code(void)`: "too many arguments"). **+2 test:** `test_prototipsiz_code_c23_oncesi_standarda_bagli` (aynı dosya `-std=c23`'te "too many arguments" — standardın neden sabit kalması gerektiğinin sağlaması), `test_derleme_standardi_dort_noktada_c11` (`_compile_flags`, Makefile, `compile_commands.json`, CMake `C_STANDARD 11`, iki `.vscode` dosyası, `.clangd`; hiçbirinde `c2x` / `c23` / `gnu23` yok).
- Not: bu commit'te `test_gk0_onsozu_code_derleyiciyle` kırmızıydı (sınama metni argümanlı çağrı içeriyor, önsöz satırı bir sonraki commit'te değişti); `f4a8ef56`'da yeşil.

### Sıra 4 — GK-0 önsözü satırı (commit `f4a8ef56`)

- `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` `ONSOZ_METNI`: `typedef void code(void);` → `typedef void code();`; iki metin bayt bayt aynı. `test_gk0_onsozu_code_islev_tipi_ve_iki_arac_ayni` yeni satırla.
- `test_gk_b_types_h`, `test_gk_derlenebilirlik`, `test_gk_c_bildirim`, `test_gk_c2_tip_kumesi`: 141 geçti / 2 atlandı.

### Sıra 5 — `islev_adresi.py` (commit `c5acbd59`)

- Yeni `karadul/reconstruction/gerikurma/islev_adresi.py`: `islev_adreslerini_donustur(metin, islev_adlari) -> Sonuc(metin, donusumler)`; saf işlev (dosya okumaz / yazmaz), ürünün hiçbir yerinden çağrılmaz. Beş dal: `dolayli_yuva` (`*(code **)E = ad;`, `E` tek ayraç grubu ya da tanımlayıcı), `dolayli_degisken` (`*v = ad;`, `v` birimde yalnız `code **`), `degisken` (`v = ad;`, `v` birimde yalnız `code *`), `ilk_deger` (`code *v = ad;`), `parametre` (birimde görünen prototipte `code *` konumu). Sağ taraf yalnız `ad` ya da `&ad` (ad projenin işlev kümesinde, birimde gölgelenmemiş). Yorum / dizgi içi eşleşmez; çıktı girdiden yalnız eklenen `(code *)` ile ayrılır; tekrar uygulama değiştirmez.
- `tests/test_gk_tk2_islev_adresi.py` **26 test** (beş dalın her biri olumlu; 13 olumsuz satır + iki tipli ad, gölge, prototip dışı konum / `sizeof`, belirsiz prototip, boş küme / saflık, tekrar uygulama; derleyiciyle: aynı birim önce 5 öntanımlı hata — beşi de "incompatible function pointer", `-w` ile —, dönüşümden sonra 0).
- `code_tipi_olc.py donustur` (T2 ağacı; işlev kümesi projenin `.c` dosyalarındaki `// Function:` başlıkları; `ozet/donustur_T2.json`): S8'de **60 dosya / 168 dönüşüm** (`degisken` 86, `dolayli_yuva` 82; `ilk_deger` / `dolayli_degisken` / `parametre` 0). Sağlama: `grep` ile `*(code **)… = <ad>;` biçiminde 82 satır (81 `FUN_…` + `Action_follow`) = `dolayli_yuva` 82. Çıktı başına: sort 2 / 3, sqlite3 3 / 9, htop 3 / 66, debian/tmux 11 / 18, zstd 21 / 39, mac/tmux 20 / 33 (dosya / dönüşüm); cat ve tree 0.

### Sıra 6 — S8 T0 / T1 / T2 (sürüyor)

- Yeniden oynatma (Ghidra'sız; `oynat --klon`): T0 (worktree'nin `b0a5d66c` kodu, ürün satırı değişmeden önce, 09:06) 8 / 8 çıktıda `types.h` tabanınkinden yalnız satır 72'de ayrılıyor (`(*code)(void)` → `code(void)`; cat sha256 `1f9037c94d4d5bca…` = GK-TK'nin "sonra"sı); T1 (bu dalın kodu, 09:09) 8 / 8 yalnız satır 72 (`code()`). **Küçük sınama tuttu.** (`ozet/oynat_T0.json`, `ozet/oynat_T1.json`.)
- Derleme (`derlen --kol K2 --is 1`; yük altında): **T0 = 1 698** (09:09:30–09:14:03; yük 5,6 → 17,5) — GK-TK'nin sayısıyla çıktı çıktı aynı (cat 41, sort 93, tree 19, sqlite3 80, htop 140, debian/tmux 415, zstd 350, mac/tmux 560). **T1 = 1 747** (09:14:03–09:18:4x; `ozet/kiyas_T0_T1.json`): düşen **0**, yeni geçen **49** (sort 3, sqlite3 13, htop 7, debian/tmux 9, zstd 7, mac/tmux 10; cat / tree 0); hata K 50 641 → 50 223; işlev işaretçisi tanısı 270 (135 dosya) → 151 (55 dosya). GK-TK'nin keşfiyle aynı toplam (1 747).
- **T2 = 1 751** (09:18:46–09:22:41; yük 12,5 → 12,0; `ozet/kiyas_T1_T2.json`, `ozet/kiyas_T0_T2.json`): T1 → T2 düşen **0**, yeni geçen **4** — tam olarak öngörülen dört dosya: htop `Action_setBindings.c`, `Platform_setBindings.c`, debian/tmux `FUN_0016eea0.c`, mac/tmux `FUN_1000582e4.c` (GK-TK'de düşen 7'nin, prototipsiz tipte de düşen dördü). T0 → T2: düşen **0**, yeni geçen **53**; hata K 50 641 → 50 103; işlev işaretçisi tanısı 270 (135 dosya) → 31 (21 dosya).
- T2'de kalan 31 işlev işaretçisi tanısı (21 dosya; hiçbirinde tek engel değil): hepsi işlev adının, prototipi birim ÖNSÖZÜNDE (birimde değil) olan bir işlevin işlev işaretçisi parametresine geçmesi (`FUN_x(param_1, &ptr, FUN_y)`, `IncSet_handleKey(…, IncSet_getListItemValue, …)`, `MainPanel_foreachRow(…, Process_rowSendSignal, …)` …). `islev_adresi`'nin `parametre` dalı yalnız birimde görünen prototipe bakıyor (girdi birim metni + işlev kümesi); bunlar dokunulmadı. Hedef parametre `code *` değil de imzalı işlev işaretçisiyse `(code *)` dönüşümü zaten çözmez.
- **(a) seçeneği yalnız ölçüldü** (T1a = T1 + `-Wno-incompatible-function-pointer-types`, yalnız ölçüm sürecinde `derlenebilirlik.TEMEL_BAYRAKLAR`'a eklendi; `ozet/kiyas_T1_T1a.json`): **1 751** (T1'e göre yeni geçen 4 — T2'nin aynı dört dosyası —, düşen 0); işlev işaretçisi tanısı 151 → **0** (hepsi susturuldu, T2'de kalan 31 dahil); hata K 50 072 (T2 50 103; fark = T2'de kalan 31 tanı). Geçen dosya sayısı (a) ile (b) arasında bugün aynı; (a) B1'in tanımını gevşetir ve gerçekten uyumsuz işlev işaretçisi geçişlerini (yukarıdaki 31) de gizler. Karar ana oturumun.
- Çıplak `(code)C` (sort `FUN_00104020.c:1266`, `(*(code *)(array[0].rlim_cur + 1) == (code)0x0)`): T0'da da T1'de de dosya 769 hatayla düşüyor ("operand of type … where arithmetic or pointer type is required" sınıfı; çıplak `code` bunların biri).
- GK-A kapısı (Sıra 8) 09:09'dan beri arka planda (`kapi/kos.sh`, `--is 1`, dondurulmuş araç sha256 `4280d2e29003…` = commit `f4a8ef56`'daki dosya).
- **Yükseltme sınıfı (P5; `ast_say`, T1 zinciri: `types.h` + T1'in K2 birim önsözü, `-fsyntax-only -Xclang -ast-dump=json`, işlev başına süzgeç; 09:28:48–09:29:13; `ozet/ast_say_T1.json`):** argümanlı `code` çağrısı taşıyan 251 dosyada derleyicinin kurduğu `code` çağrısı **683**, argümanlı **573** (1 454 argüman; metin sayımı 622 — 49'u hatalı ifadelerde derleyicinin ağaca koymadığı çağrılar). **`float` → `double` yükseltmesi: 0 çağrı.** **Dar tamsayı → `int`: 71 argüman / 71 çağrı** (htop 67: `uint8_t` 34, `char` 32, `byte` 1; debian/tmux 1 `byte`; mac/tmux 3 `mode_t` — macOS'ta 16 bit). Öbür çıktılarda 0. AArch64'te dar tamsayı yükseltmesi argümanın alt bitlerini değiştirmez (çağrılan dar tipi okursa aynı değer); Linux'ta çağıranın üst bitleri genişletmesi özgün çağrıdan farklı olabilir (K2'de yazmaç karşılaştırmasında kanal b). TAHMİN aralıkları (float 0–10, dar 10–120) **tuttu**.

### Sıra 7 — davranış: K1 ve K2 (P3, P4; 09:27–09:43)

- **Örneklem** (`dav_sec`, tohum 20261202; `ozet/dav_secim.json`): T2'de T0'a göre yeni geçen **53 dosya / 53 işlev** (hepsi; 46'sında argümanlı `code` çağrısı) + T0'da ve T2'de geçen, `code` çağrısı taşıyan dosyaların işlevleri: havuz **30** (hepsi alındı). Toplam **83 = hepsi** (100'ün altında; gönderimin "ya da hepsi" kolu).
- **Derleme** (`dav_derle`, 09:27:04–09:27:36, yük 14,1; `ozet/dav_derle.json`): ürün kipi içerme düzeni (`-include types.h -include <K2 birim önsözü>`), K2 profili, hedef üçlüsü, `cift_kumesi.derle`'nin korumalı düzeni (yazma yalnız `GKTK2/dav/`). T2: 83 / 83 birim derlendi; T0: 30 / 30 (yeni geçenlerin T0'da derlenmemesi beklenen). **Ortak 30 birimin 30'unda T0 ve T2 nesnesi bayt eşit** (prototipsiz argümansız çağrı ve dönüşüm üretilen kodu değiştirmiyor).
- **K1** (beş profil, `bayt_es_bagli`): yeni geçen **6 / 53 `geçti`** (hepsi mac/tmux: `FUN_100026f50`, `FUN_100026fa8`, `FUN_1000437c4` dört profilde, `FUN_10002c5c8`, `FUN_10004f78c` üçte, `FUN_100074430` `-Os`'ta); ortak 0 / 30. Profil düzeyinde 415 karşılaştırma: bayt eşit 19, boyut farklı 364, bayt farklı 32. TAHMİN %0–15 → %11,3 **tuttu**.
- **K2** (Ghidra kuyruğundan `GKTK2 k2:code_ciftleri_ve_davranis`, 09:30:39–09:31:10, yük 9,6 → 8,1; yalnız P-code yorumlama; damga yok; `ozet/dav_olc.json`; motor taban hâliyle — `oykun.py` sha256 `dav_olc.json` künyesinde):

| Sınıf | işlev | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` |
|---|---|---|---|---|---|
| T2'de yeni geçen | 53 | **4** | 35 (kanal b 31, d 4) | 12 | 2 (SIMD komutu; içe aktarılan ad eşlenemedi) |
| ortak (`code` çağrılı), T2 | 30 | 8 | 21 | 1 | 0 |
| ortak, T0 | 30 | 8 | 21 | 1 | 0 |

  - Ortak 30'da hüküm değişimi **0** (nesneler bayt eşit; 8 `fark_var` T0'da da var: 7'si 24 baytlık işlevlerde kanal e `sp`, 1'i htop `FUN_00119560` kanal a).
  - T1 → T2'nin dört dosyası (dönüşümle geçen: htop `Action_setBindings`, `Platform_setBindings`, debian/tmux `FUN_0016eea0`, mac/tmux `FUN_1000582e4`): dördü de **`fark_var_arayuz` kanal d** (yalnız dönüş yazmacı farklı: `void` işlevde çöp yazmaç); **bellek yazımları (kanal c) özgünle aynı** — yuvaya yazılan işlev adresleri doğru. K1 0 / 4.
- **Yeni `fark_var` 4 → DUR, elle incelendi** (09:33–09:43; `ozet/deney.json`, `ozet/prototip_sinamasi.json`, `ozet/deney_tanim.json`):

| İşlev | K2 ayrıntısı (aday ↔ özgün) | Dönüşüm var mı | Prototipli derleme = prototipsiz | Tek değişkenli varyant (K2) | Neden |
|---|---|---|---|---|---|
| debian/sort `FUN_00115300` (obstack free) | `tuzak:boş_sayfa ↔ dönüş` | yok | **evet** (`.text` bayt eşit) | düşen argüman geri yazıldı (`(puVar1)`): yine aynı `fark_var` | prototip / dönüşüm değil; decompile çıktısında (kaynağı bu pakette ayrılmadı) |
| debian/htop `FUN_00119880` | `tuzak:eşlenmemiş ↔ tuzak:boş_sayfa` | yok | **evet** | `code` çağrısı kaldırıldı: yine `fark_var` (`dönüş ↔ tuzak:boş_sayfa`) | prototip / dönüşüm değil: özgün ilk ikinci düzey okumayı `*(*ctx+0x70)`'ten, aday `ctx[2]+0x84`'ten yapıyor (decompile çıktısındaki deyim sırası); ilk tuzak farklı adreste. Aynı kalıp T0'da da geçen htop `FUN_00119560`'ta (ortak) var |
| debian/htop `FUN_00119680` | `tuzak:eşlenmemiş ↔ tuzak:boş_sayfa` | yok | **evet** | çağrısız: yine `fark_var` | aynı kalıp (kardeş işlev) |
| mac/tmux `FUN_1000a0114` | `tuzak:eşlenmemiş ↔ çağrı:değer:…` | yok | **evet** | önsözde `extern undefined1 DAT_1000fe430[];` → `extern uint *DAT_1000fe430;`: **`fark_yok`**; çağrısız: yine `fark_var` | **K2 kolunun veri bildirimi** (işaretçi değerli genel değişken dizi bildiriliyor: `!= 0` her zaman doğru, döngü değeri yerine adresiyle başlıyor; GK-VT2'nin V1 sınıfı, K4 kolunda kapanan) |

  - Sağlama: dört işlevin değişiklik yapılmamış varyantı aynı `fark_var`'ı aynı ayrıntıyla verdi (deney düzeni tutarlı).
  - **Hüküm: dördünde de prototip suçlu değil** (argüman tipleri birebir yazılmış prototipli işlev işaretçisiyle derlenen `.text` baytları prototipsizle aynı; dört argüman da tamsayı / işaretçi, yükseltme yok) **ve dönüşüm suçlu değil** (dört dosyada `islev_adresi` hiçbir şey yazmadı). Bu dört `fark_var` dosyalar derlenebilir olunca görünür hâle gelen, decompile çıktısının (deyim sırası) ve K2 kolu önsözünün (veri bildirimi) kusurlarıdır.
- **P4 — dört çift** (`k2_derle` / `k2_olc`, üç önsöz kolu; `ozet/k2_derle.json`, `ozet/k2_olc.json`): eski önsözle 7 / 7 derlendi ve 7 / 7 GK-E2 nesnesiyle bayt eşit (sağlama); `code(void)` ve `code()` 5 / 7 derlendi (önsöz kipinde dönüşüm yok: `Action_setBindings`, `FUN_1000582e4` yine derlenmiyor); **5 / 5 nesne `code(void)` ↔ `code()` bayt eşit**. Dört çift: `fark_var` → `fark_var_arayuz` (GK-TK) → **`fark_var_arayuz` (kanal b)**: sqlite3 `FUN_0010c720` x0, x2; `FUN_0010c6a0` x0, x2; `FUN_0010c5a0` x0, x4; debian/tmux `FUN_0016fdc0` x1. Prototipsiz tip argüman **aktarmıyor**: Ghidra çağrıyı argümansız yazmış (`(**(code **)(…))();`), aktarılacak argüman metinde yok. `code()` kolunda yeni `fark_var` 0.

### Sıra 8 — GK-A kapısı (P6; 09:09:09–10:00:50, `--is 1`, yük altında: 4,6 → 13,7)

- Ölçüm: GK-A'nın kendi aracı, yeni önsözle (dondurulmuş kopya `ozet/kapi/arac/gk_derlenebilirlik.py`, sha256 `4280d2e29003…` = commit `f4a8ef56`'daki dosya), kapının tabanının önsöz kipi girdileriyle (`s8_taban_534e252b` 8 çıktı + `ollama_ba_kapali`); önsöz kipi ana + hedef üçlüsü (sözdizimi) ve hedef üçlüsü nesne kipi. Betik `ozet/kapi/kos.sh` (GK-TK'ninkinin aynısı; yalnız kök, worktree ve `--is 1`). Adımlar: S8 sözdizimi 8 dk 52 sn, S8 nesne 4 dk 18 sn, Ollama sözdizimi 25 dk 22 sn, Ollama nesne 13 dk 9 sn.
- **Kapının kendi `karsilastir`'ı: çıkış 2** ("KOŞUL FARKLI (karşılaştırılamaz)"; tek farklı alan `onsoz_sha256`; `ozet/kapi/karsilastir_resmi_cat.txt`). Taban değiştirilmedi.
- **Birim düzeyinde** (`code_tipi_olc.py kapi`; koşulun öbür alanları eşit; aracın kendi `karsilastir_birimler`'i; `ozet/kapi/kapi_onsoz.json` / `.txt`): **27 / 27 önsöz anahtarında geriye 0, kayıp 0**; ilerleme: htop 5, sqlite3 13, debian/tmux 4, zstd 3, mac/tmux 4, cat / sort / tree 0 (her üç kipte aynı; S8 toplam 29 birim), Ollama 11. Geçen dosya (K): htop 69 → 74, sqlite3 57 → 70, debian/tmux 243 → 247, zstd 164 → 167, mac/tmux 299 → 303, Ollama 852 → 863; cat 5, sort 32, tree 8 aynı.
- **P6 tuttu** (çıkış 2; geriye 0; ilerleme 40 birim, TAHMİN 0–40 içinde, üst sınırda). Ürün kipi anahtarları bu pakette koşulmadı (kapının ürün kipi girdisi eski `types.h`'li yeniden oynatma; ürün kipindeki etki Sıra 6'da K2 zinciriyle ölçüldü). Tabanı ana oturum yeniler.

### Sıra 9 — mutasyon (09:44:44–09:48:38; yük 4,0 → 9,4; `GKTK2/ozet/mutasyon/`)

- Yeni `scripts/measurement/mutation_specs_gk_tk2.json` (commit `95c967bd`): **16 tanım** — ürün `code` satırı `(void)`'e (derleyicili ve satır biçimi testi), iki aracın önsöz satırı `(void)`'e, standart (`_compile_flags` `-std=gnu23`, CMake `C_STANDARD 23`), `islev_adresi`: dolaylı yuva dalı kapalı, tek işlenen denetimi gevşek, değişken dalı tipe bakmıyor, `*v` dalı yanlış küme, ilk değer dalı kapalı, parametre dalı ters konum, yorum / dizgi temizlenmiyor, gölge denetimi yok, `sizeof` prototip sanılıyor, çelişen prototip kullanılıyor. **16 / 16 öldü.**
- `mutation_specs_gk_b.json`: GK-TK'nin 6 tanımı bayatladı (`find` metni `code(void)`); `find` `code()` yapıldı, `replace` aynı (`(*code)(void)` / `code(int)`). **gk_b 22 / 22 öldü.** (`code(int)` mutantı artık `_Static_assert` ile değil "too few / too many arguments" ile ölüyor: `void (*)(int)` prototipsiz `void (*)()` ile uyumlu.)
- Dokunulan dosyalara bakan eski tanımlar (`grep -l`: `c_project_builder.py`, `derlenebilirlik.py`, `gk_derlenebilirlik.py`): gk_a 13 / 13, p18 13 / 13, ca_b 14 / 14, ca_c 15 / 15, project_builder 39 / 39, yerlesim 69 / 69. Bayatlayan başka tanım yok.
- **Toplam 201 / 201 öldü**, 0 hayatta, 0 hata; bitişte `git diff`'te yalnız bu ilerleme dosyasının o an commit'lenmemiş satırları (mutasyon artığı yok).
- **P7 tuttu** (yeni mutant 16 ≥ 8, hepsi öldü; gk_b'nin 22'si yine öldü, bayatlayan 6 düzeltildi).

### Sıra 10 — tam takım (09:52:19–10:05:30, HEAD `4b99c061`)

- Geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, üç `signatures_homebrew*.json`, `sigs_macos_system.json`, `scripts/node_modules` → ana ağaç) koşudan önce kuruldu, commit'lenmedi, sonra kaldırıldı (`git status` temiz).
- `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider -rfs`: **12 195 geçti / 55 atlandı / 0 kaldı** (152 seçilmedi), 788,6 sn, yük altında (başta 8,79 / 8,17 / 8,66; sonda 11,70 / 12,85 / 11,27; GK-A kapısı ölçümüyle eşzamanlı). Günlük `ozet/tam_takim.log`, künye `ozet/tam_takim_kunye.txt`.
- Beklenen: birleşik main (ORTAK_D1 §11 09:0x) 12 126 + 35 (GK-VT2) + 4 (GK-TK) = 12 165; bu paketin +30 testi (`test_gk_b_types_h` +2, `test_gk_tk2_islev_adresi` 28) → 12 195. **Birebir tuttu**; atlanan aynı (55). GK-TK'nin tek kırmızısı (`test_onsoz_kipi_tipleri`) main'deki yamayla geçiyor.

## Öneriler (bu pakette yazılmadı)

1. **Çıplak `(code)C`** (S8'de 1 geçiş: sort `FUN_00104020.c:1266`, `*(code *)(E + 1) == (code)0x0`): Ghidra `code`'u boyutu 1 olan bir DEĞER gibi karşılaştırıyor. Karşılığı `*(uint8_t *)(E + 1) == (uint8_t)0x0` (1 baytlık okuma). `islev_adresi` gibi dar bir metin geçişi: yalnız `*(code *)X ==|!= (code)C` biçimi (C tamsayı sabiti) → `*(uint8_t *)X ==|!= C`. Dosya bugün başka 768 hatayla düşüyor: tek başına geçen dosya kazandırmaz.
2. **`islev_adresi`'nin `parametre` dalı birim önsözünü de görmeli:** T2'de kalan 31 tanının hepsi işlev adının, prototipi önsözde olan işlevin işlev işaretçisi parametresine geçmesi. Hedef `code *` ise dönüşüm çözer; imzalı işlev işaretçisiyse çözmez (ayrı sınıf). Girdi olarak birim önsözünün prototipleri verilirse kapsam ölçülebilir.
3. **Standart tek yerde değil:** `c_project_builder.py`'de `-std=c11` dört üretim noktasında (`_compile_flags`, CMake `C_STANDARD 11`, iki `.vscode` dosyası, `.clangd`). Prototipsiz `code` C23'te `(void)`'e döner; tek sabit (`C_STANDARD = "c11"`) ve CMake'te `CMAKE_C_EXTENSIONS OFF` önerilir. Bugün dördü testle sabit (`test_derleme_standardi_dort_noktada_c11`).
4. **`c_project_builder._declared_names()`** işlev tipi typedef'inden adı çıkaramıyor (`code(void)` için `void` döndürüyordu); `code()` ile yine `code` döndürüyor, ama kural `onsoz_olc`'deki gibi işlev tipi typedef'ini tanımalı (yama değil öneri; dosyanın o kısmı bu paketin değil).
5. **K2 kolu veri bildirimi** (`FUN_1000a0114` DUR incelemesi): işaretçi değerli genel değişkenin `extern undefined1 X[];` bildirilmesi davranışı bozuyor (döngü değer yerine adresle başlıyor); GK-VT2'nin K4 kolu bu sınıfı kapatıyor. Davranış ölçümlerinin K4 zinciriyle tekrarı önerilir.
6. **Deyim sırası / ilk tuzak** (htop `FUN_00119880`, `FUN_00119680`, ortak `FUN_00119560`): decompile çıktısının okuma sırası özgünden farklı; rastgele girdide ilk tuzak farklı adreste. Bu K2'de kesin fark sayılıyor; kanal a'nın "iki taraf da tuzağa düştü, adres farklı" alt sınıfı GK-E3'ün kural alanı.

## Kapanış

**İlk satır (gerçek sayı):** S8'de ürün kipi K2 zincirinde geçen dosya **T0 1 698 → T1 1 747 → T2 1 751** (düşen 0 / 0); T2'de yeni geçen 53 işlevde **K1 `geçti` 6 / 53**, **K2 `fark_var` 4 / `fark_var_arayuz` 35 / `fark_yok` 12 / `hükümsüz` 2** (4 `fark_var`'ın hiçbiri prototip ya da dönüşüm nedenli değil: DUR incelemesi); dört çift **`fark_var_arayuz` (kanal b) kalır** — prototipsiz tip argüman aktarmıyor, çünkü Ghidra çağrıyı argümansız yazmış.

| | Hüküm |
|---|---|
| P1 (T0 1 698, T1 1 747, T2 TAHMİN 1 751–1 765) | **tuttu** (1 698 → 1 747 → 1 751; T2'nin +4'ü öngörülen dört dosya) |
| P2 (düşen T0→T1 0, T1→T2 0) | **tuttu** (0, 0; T0 → T2 de 0) |
| P3 (prototip / dönüşüm nedenli `fark_var` 0; başka nedenli TAHMİN 0–5; ortak nesneler bayt eşit; K1 %0–15) | **tuttu** — `fark_var` 4, dördü de prototip / dönüşüm dışı (prototipli derleme `.text` bayt eşit; dosyalarda dönüşüm yok; biri önsöz veri bildirimi, üçü decompile çıktısı); ortak 30 / 30 bayt eşit, hüküm değişimi 0; K1 6 / 53 = %11,3 |
| P4 (dört çift `fark_var_arayuz` 4 / 4, nesne `code(void)` ile eşit) | **tuttu** (4 / 4 kanal b; 5 / 5 derlenen nesne bayt eşit) |
| P5 (float TAHMİN 0–10, dar 10–120) | **tuttu** (float 0, dar 71; 573 argümanlı çağrıda) |
| P6 (kapı çıkış 2, geriye 0) | **tuttu** (çıkış 2; 27 / 27 anahtarda geriye 0; ilerleme 40 birim) |
| P7 (yeni mutant ≥ 8 hepsi ölür; gk_b 22 ölür) | **tuttu** (16 / 16; gk_b 22 / 22, bayatlayan 6 düzeltildi; eski tanımlarla 201 / 201) |

Doğrulanmayan / dikkat:

- Davranış örneklemi 83 işlev (100'ün altında; nüfusun hepsi). Ortak 30 işlevin hükmü T0'la aynı çünkü nesneler bayt eşit: K2 bunlarda prototipin etkisini ölçmüyor, etkinin olmadığını nesneden gösteriyor.
- Sort `FUN_00115300`'ün `fark_var`'ının kesin kaynağı ayrılmadı (prototip ve dönüşüm dışlandı; Ghidra'nın düşürdüğü argüman geri yazılınca hüküm değişmedi).
- Davranış ölçümü K2 kolu önsözüyle (bugünkü main'in K4'ü değil): veri bildirimi sınıfı (`FUN_1000a0114`) K4'te kapanır; K4 zinciriyle tekrar edilmedi.
- (a) seçeneği yalnız ölçüldü; ürüne yazılmadı. `islev_adresi` ürüne bağlı değil (GK-M).
- Dar tamsayı yükseltmesinin (71 argüman, çoğu htop) K2'deki etkisi ayrıca ölçülmedi (bu çağrıların taşıyan dosyalarının çoğu başka hatalarla düşüyor).
- Standart dört yerde; tek yere toplanması bu paketin dosya listesinde değil (öneri 3).

Commit'ler (dal `worktree-agent-a0b19ddd3e3a96bb9`, `b0a5d66c`'den sonra): `279c52ba` sayım aracı + ilerleme · `f127aad6` **ön kayıt** · `4d6b7769` ürün satırı + 2 test · `f4a8ef56` GK-0 önsözü · `c5acbd59` `islev_adresi` + 26 test · `a6f82046` davranış / yükseltme alt komutları · `95c967bd` mutantlar + 2 olumsuz test · `cd44df6c` T0 / T1 · `8513cca2` T2 / (a) · `0e412cae` deney alt komutu · `4b99c061` davranış + DUR incelemesi · `f1353c07` mutasyon + öneriler · `a3f62c71` GK-A kapısı · bu kapanış commit'i.

Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK2/`: ara ürün silindi (T0 / T1 / T2 APFS klonları 3 × 66 MB, `derlen/` 185 MB, kapı ölçümleri 405 MB, nesneler ve varyantlar ≈ 2,4 MB; toplam ≈ 791 MB `du` — klonlar iki kez sayılır; `diskutil` kullanılan 682,6 → 681,9 GB); kalan yalnız `ozet/` **1,1 MB** (özet JSON'ları, günlükler, `k2_kos.sh` / `deney_kos.sh` / kapı ve mutasyon betikleri, dondurulmuş kapı aracı, `prototip_sinamasi.py`, `deney_tanim_uret.py`, tam takım günlüğü). Sabit ürün ağacı açılmadı (Ghidra'sız yeniden oynatma). `GKD/` ve `ANA/` altına yazılmadı. Arka planda süreç yok. Ana ağaca yazılmadı; push yapılmadı.

## PAKET BİTTİ
