# GK-VA1 — değişken argümanlı işlevler: hesaplamayla tanıma ve çağrı yerinde eksik argümanlar (tasarım + ilk dilim)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVA1.md`. Taban main `d4fe5470`. Ön kayıt: `GK-VA1_on_kayit.md` (commit `e9f056a8`, ölçümden önce). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKVA1/` (kalıcı kısım `ozet/`). Sabit ürün ağacı `~/karadul_olcum/urun-606be976`. Sert son 14:10. Bütün ölçümler yük altında (yük ortalaması 9 … 15; künyeler `ozet/yuk_*.txt` ve JSON'ların `uptime_*` alanları).

## 1. Durum

| Kalem | Durum |
|---|---|
| İki ABI'de düzeneğin doğrulanması, Ghidra envanteri | bitti (§2, §3) |
| Ön kayıt | bitti (`e9f056a8`) |
| Tanıma ölçütü + testler; Debian'da kesinlik / kapsama (VA1) | bitti (§4, §5) |
| VA2: imza işlenince argümanlar kendiliğinden geliyor mu (mac/tmux, debian/tmux) | bitti (§6) |
| Çağrı yeri seçeneği a + c, küçük sınama | bitti (§6, §7) |
| İşleme: yeni politika `kanit_v2` (bayrak arkasında) | yazıldı (`606be976`); mac/tmux ürün koşusu §8 |
| GK-DÖ1'in 8 çiftinde K2 önce → sonra | §9 |
| Tohumlu örneklem (100 işlev) K1 / K2, mac/tmux | bitti (§9) |
| Derlenebilirlik mac/tmux (taban / `EV` / `EV3`), ad hattı sayımı | bitti (§8) |
| VA6 (`cat`, bayrak kapalı), VA7 | §10 |
| debian/tmux ürün koşusu ve derlenebilirlik (taban / `EV` / `EV3`) | bitti (§8) |
| S8'in kalan altı ikilisinde ürün ölçümü; debian/tmux'ta K2; AAPCS64 çağrı yeri kanıtı | **ölçülmedi** (kalan iş, §11) |
| Mutasyon | §10 |
| Tam takım | §10 |

## 2. Düzeneğin doğrulanması (komut düzeyinde; salt okuma)

**Apple arm64 (mac/tmux).** Çağrılan `10004cb14`: `sub sp,#0x20; stp x29,x30,[sp,#0x10]; add x29,sp,#0x10; add x8,x29,#0x10` → `x8` = giriş `sp`'si (gelen yığın argüman alanı); `str x8,[sp,#8]` (`va_list` yereli) ve `add x1,x29,#0x10; bl 10004cb50` (`va_list` bir sonraki işleve argüman). `1000a1d6c` ve `10002286c` aynı düzende. Çağıran `10007b740`: `ldr x8,[x2]; ldr x8,[x8]; str x8,[sp]; adrp/add x0,<biçim>; bl 10004cb14` — adlandırılmış argüman yazmaçta, değişken argüman `[sp + 0]`'da. `1000791c8`: `stp x9,x1,[sp,#8]; str x8,[sp]` (üç yuva). Ana oturumun okuması doğru.

**AAPCS64 (debian/tmux, GCC).** `122660` (adlandırılmış 1): `stp x1,x2,[sp,#0xf8]; stp x3,x4,[sp,#0x108]; stp x5,x6,[sp,#0x118]; str x7,[sp,#0x128]` (yazmaç saklama alanı; çerçeve `0x130`: alan giriş `sp`'sinde bitiyor), `stp q0,q1 … q6,q7` (kayan nokta saklama alanı), `mov w11,#-0x38` (`__gr_offs` = −8·7), `mov w10,#-0x80` (`__vr_offs` = −16·8), `add x3,sp,#0x130; stp x3,x3,[sp,#0x28]` (`__stack`, `__gr_top`). `1343cc` (adlandırılmış 2): `x2 … x7`, `mov w4,#-0x30`. `177640` (adlandırılmış 7): yalnız `x7`, `mov w10,#-8`. Ana oturumun okuması doğru; ek gözlem: `__stack` alanı için giriş `sp`'sinin adresi AAPCS64'te de kaçıyor (A1 izi iki ABI'de ortak; doğru kabul edilen 57 işlevin 57'sinde).

## 3. Ghidra'nın var olan desteği (kurulum 12.1.2; ağ yok)

- **Çağrı düzeni:** Mach-O arm64 `AppleSilicon.ldefs` → `AARCH64_apple.cspec`; `__cdecl` girdi kurallarında `<rule><datatype name="any"/><varargs first="0"/><goto_stack/></rule>` var: değişken argümanlı prototipte adlandırılmışlardan sonraki parametreler yığına yerleşir. ELF `AARCH64.cspec`'te böyle bir kural yok (değişken argümanlar yazmaçlarda sürer).
- **Biçim dizgisi çözümleyicisi:** `Ghidra/Features/DecompilerDependent/lib/DecompilerDependent.jar` içinde `ghidra/app/plugin/core/string/variadic/{FormatStringAnalyzer, FormatStringParser, PcodeFunctionParser, FunctionCallData, FormatArgument}`. Çözümleyicinin adı "Variadic Function Signature Override"; sınıftaki kendi açıklaması: yalnız `printf`, `scanf` ve türevlerini destekler, biçim dizgisinden imzayı çıkarıp çağrı yerinde geçersiz kılar. **Ürünün çözümlemesinde çalışmıyor:** mac/tmux koşusunda çalışan 30 çözümleyicinin (`analyzer_times`) arasında yok (öntanımda kapalı). Ad listesine dayandığı için programın kendi sarmalayıcılarını tanımaz: bu sınıfı tek başına çözmez; açılıp ölçülmedi.
- **Çağrı yerine özel imza:** `HighFunctionDBUtil.writeOverride(işlev, çağrı adresi, FunctionSignature)`. Ölçülen davranış (§6): çağrılan veritabanında `...` ile işliyken, `...`'sız ve adlandırılmış + n parametreli özel imzanın ek n parametresi Apple'da yığına yerleşiyor (decompile çıktısı özgünün yığına yazdığı ifadeleri argüman olarak gösteriyor). Aynı imza `...` bayrağıyla yazılınca hiçbir etkisi yok.

## 4. Tanıma ölçütünün son tanımı (`karadul/ghidra/degisken_arguman.py`; saf, Capstone ile çözer)

Ön kayıttaki tanımın aynısı (§1 orada); uygulama ayrıntıları:

- Pencere: işlevin giriş adresini içeren aralığın ilk `EN_FAZLA_KOMUT` = 512 komutu, doğrusal okuma. `sp` / `x29` kayması `sub/add sp`, ön / son artımlı `stp` / `str` / `ldp`, `add x29,sp,#n`, `mov x29,sp` ile izlenir; `ret` / `b` / `br` sonrası çerçeve kurulu hâline döner; izlenemeyen `sp` yazımı `izlenemedi` sayılır.
- **AAPCS64, L = L1 ∧ L2:** L1 = ilk çağrıdan önce, girişten beri yazılmamış `x_k … x7` (1 ≤ k ≤ 7) `sp` / `x29` tabanlı, 64 bitlik, yazmaç sırasıyla bitişik artan yuvalara saklanır (k en küçük; `x0 … x7`'nin hepsi bitişikse k = 0: karar yok). L2 = 32 bitlik `−8·(8−k)` sabiti kurulur. `k` adlandırılmış genel amaçlı parametre sayısı. Yalnız L1: "aday" (karar vermez).
- **Apple arm64, A1:** giriş `sp`'si + c (c ≥ 0, 8'in katı) adresi bir yazmaca kurulur ve belleğe yazılır ya da izleyen çağrıda `x0 … x7`'den birinde durur. c / 8 yığındaki adlandırılmış yuva sayısı. Adlandırılmış yazmaç parametresi sayısı çağrılandan çıkmaz (işlemede geçiş 1'in `D`'si + çağıranların ortak sayısıyla çelişki denetimi).
- **Apple çağrı yeri kanıtı (seçenek c; `cagri_yerleri`):** her çağrıdan önce, çağrının kendi öbeğinde `[sp + 8·i]`'ya (i = 0 … n−1 bitişik) yazılan yuvalar. Yuva "giden"dir ancak işlev onu hiçbir yerde `sp` / `x29` üstünden okumuyor ve o kaymanın (ya da altının) adresini almıyorsa. Önceki çağrıdan beri öbek sınırından önce giden yuvaya yazma varsa çağrı yeri "belirsiz"dir.

## 5. VA1 — tanıma doğruluğu (Debian, `dbgsym`; `ozet/tanima.json`)

Nüfus: ürünün işlev dökümündeki (`ANA/s8_taban_9f346e41`) thunk / dış olmayan işlevlerden giriş adresi bir `DW_AT_low_pc` ile eşleşenler. Zemin: `DW_TAG_subprogram`'ın doğrudan çocuğu `DW_TAG_unspecified_parameters`.

| İkili | zeminli işlev | zeminde değişken | doğru kabul | yanlış kabul | kaçan | yalnız L1 (zeminde değişken / değil) |
|---|---|---|---|---|---|---|
| debian/coreutils/cat | 98 | 4 | 3 | 0 | 1 | 0 / 0 |
| debian/coreutils/sort | 231 | 4 | 3 | 0 | 1 | 0 / 0 |
| debian/tree/tree | 110 | 0 | 0 | 0 | 0 | 0 / 0 |
| debian/sqlite3/sqlite3 | 416 | 19 | 18 | 0 | 1 | 0 / 0 |
| debian/htop/htop | 600 | 4 | 3 | 0 | 1 | 1 / 0 |
| debian/tmux/tmux | 1 910 | 31 | 30 | 0 | 1 | 1 / 4 |
| debian/zstd/zstd | 1 055 | 0 | 0 | 0 | 0 | 0 / 7 |
| **birleşik** | 4 420 | 62 | **57** | **0** | **5** | 2 / 11 |

- **Kesinlik 57 / 57 = 1,000; Wilson %95 alt sınırı 0,937 (≥ 0,909); doğru kabul 5 programdan (≥ 3): A-13 / A-14 eşiği tuttu.** Kapsama 57 / 62 = 0,919 (Wilson alt sınırı 0,825). Tekil işlev = örnek (her işlev bir kez sayılır).
- Adlandırılmış sayı (k ↔ zemindeki `DW_TAG_formal_parameter` sayısı): 57 / 57 doğru.
- Ek kanıt, doğru kabul edilen 57'de: saklama alanı giriş `sp`'sinde bitiyor 57, giriş `sp`'si adresi kaçıyor 57, `__vr_offs` = −128 görüldü 57 (adlandırılmış kayan nokta parametresi 0).
- "Yalnız L1" adayı kesin değil (2 doğru / 11 yanlış): L2'siz karar verilmemesi doğru.
- **Kaçan 5'in nedeni (komut dökümünden):** (i) GCC `va_list` kullanımını daraltmış, yalnız gereken yazmaçlar saklanıyor (`cat 103b80`: `x2 … x5`, `__gr_offs` = −32; `sort 1146a0`, `sqlite3 12b420` aynı sınıf: L1 hiç tutmuyor) — ön kayıtlı kör nokta; (ii) saklama `sp`'den türeyen başka bir taban yazmacıyla (`tmux 164bc8`: `add x0,sp,#0x208; stp x3,x4,[x0]`; `htop 12c460` aynı sınıf: yalnız L1) — izleyicinin sınırı. Beşinde de giriş `sp`'si adresi kaçıyor (A1 izi var).
- Zeminsiz işlev (giriş adresi `low_pc` ile eşleşmeyen; nüfus dışı): cat 9, sort 13, tree 9, sqlite3 13, htop 9, tmux 10, zstd 31.
- Tablo ↔ hesaplama çelişkisi (kitaplık işlevleri): **ölçülmedi** (dış işlevlerin gövdesi ikilide yok; tablo kolu bu pakette koşulmadı).

**mac/tmux (zemin yok; VA1b):** A1'in tanıdığı 37 işlev (ön kayıt 25 … 40; debian/tmux zemininde 31 tanım, aynı kaynak: dolaylı kanıt). 37'sinde de yığında adlandırılmış yuva 0. Tanınanlara yapılan çağrı 1 551; çağrı yeri kanıtı kesin 1 408, belirsiz 143; giden yuva dağılımı 0: 414, 1: 663, 2: 250, 3: 125, 4: 49, 5: 21, 6: 18, ≥ 7: 11.

## 6. VA2 — imza işlenince Ghidra argümanları kendiliğinden getiriyor mu

Küçük sınama (`degisken_arguman_olc.py cagri_yeri`; tek Ghidra oturumu, ürünün çözümleme düzeni; yalnız tanınan işlevlerin imzası işlenir: geçiş 1'in parametreleri + `setVarArgs`; AAPCS64'te baştaki k parametre). Özgünde kurulan sayı (Apple) = adlandırılmış + giden yuva; yalnız kanıtı kesin çağrı yerleri karşılaştırılır.

**Apple arm64 (mac/tmux; 37 çağrılan, 726 çağıran işlev, kesin kanıtlı 1 408 çağrı yeri; `ozet/cagri_yeri_mac.json`):**

| Kol | eşit | eksik | fazla |
|---|---|---|---|
| önce (imza işlenmemiş) | 275 | 1 055 | 78 |
| imza `...` ile işlendi | 283 | 1 053 | 72 |
| + çağrı yerine özel imza, `...` bayraklı (adlandırılmış + n) | 283 | 1 053 | 72 |
| + çağrı yerine özel imza, `...`'sız (adlandırılmış + n) | **1 408** | 0 | 0 |

- **Cevap: gelmiyor.** İmza işlenince eşit pay 283 / 1 408 = %20,1 (önce %19,5; eşit olanların çoğu değişken argümansız çağrı). Ön kayıt "≤ %20" 0,1 puanla **tutmadı**; özü (kendiliğinden gelmez) tuttu.
- `...`'sız özel imza 1 125 çağrı yerine yazıldı (sayısı tutmayanlar), hata 0. GK-DÖ1'in sekiz işlevinin decompile metni (`ozet/cagri_yeri_mac_c/`): `10007b740` → `FUN_10004cb14("%s: start timer fired",*(undefined8 *)*param_3)` (özgün: `ldr x8,[x2]; ldr x8,[x8]; str x8,[sp]`); `1000791c8` → `(…,*puVar5,lVar9 + 6U,param_2)`; `100082e48` → `(…,param_1,(ulong)*puVar3)`; `10009da68` → `(…,"window_update_focus",(ulong)*param_1)`; `10002d594` → sekiz argüman. Argümanlar özgünün yığına yazdığı ifadeler.
- **Dikkat:** son satırdaki 1 408 / 1 408 bağımsız bir doğrulama değildir (özel imzanın parametre sayısı ile "özgünde kurulan sayı" aynı kanıttan, giden yuvalardan geliyor); yalnız Ghidra'nın yazılan imzayı kabul ettiğini gösterir. Argümanların doğru değerler olduğunun bağımsız kanıtı K1 / K2'dir (§9: K1 `bayt_eş` 0 → 12, 8 çiftte `fark_var` 7 → 2).
- Belirsiz 143 çağrı yeri (ör. `10000b350`'nin dört çağrısı: biçim dizgisi dallanmayla seçiliyor, yuvalar öncül öbekte yazılıyor) olduğu gibi kaldı. `10002323c`'nin kuyruk çağrısı (`10002286c`) belirsiz.
- Çağrı argümanının depolama sınıfını yüksek P-code'dan okuyan sayaç (`ek_hepsi_yiginda`) kullanışsız çıktı (yayılım sonrası girdi geçici varnode): yerine geçen doğrulama K2'dir (§9).

**AAPCS64 (debian/tmux; 30 tanınan, 27'si işlendi, 3'ünde geçiş 1 parametre sayısı 0 → işlenmedi; 1 614 çağrı yeri; `ozet/cagri_yeri_debian.json`):** çağrı yerindeki argüman sayısı işleme öncesi → sonrası 1 528 çağrı yerinde aynı, 86'sında azaldı, artan 0. Ghidra imza kilitli değilken de çağrı yerinde yazmaç argümanlarını gösteriyor; `...` ile işlenince büyük çoğunlukla aynı kalıyor. **Özgünde kurulan sayıya karşı eşit / eksik / fazla ölçülmedi** (AAPCS64 çağrı yeri kanıtı yazılmadı; §11 adım 2): ön kayıttaki "≥ %70 eşit" beklentisi hükümsüz.

## 7. Çağrı yeri seçenekleri

| Seçenek | Durum | Kör nokta |
|---|---|---|
| a. Çağrı yerine özel imza (`writeOverride`) | **denendi**, sayı c'den; `...`'sız biçim çalışıyor (§6) | Çağrılan veritabanında `...` ile ve doğru adlandırılmış sayıyla işli olmalı (yoksa ek parametreler yazmaçlara düşer: ölçülmedi, tasarım gereği yalnız işlenen çağrılanlara yazılıyor). Ek parametrelerin tipi `undefined8` (tip iddiası yok). Simge tablosuna `prt…` simgesi ve `/functions` altına tip ekler: dökümlere etkisi ölçülmedi. |
| b. Biçim dizgisi konumu (sarmalayıcıda `va_list` + parametre → `v*printf`) | tasarım (§11 adım 4) | Tablo dışı iç çağrılan; iki kademeli sarmalayıcı; sabit olmayan biçim dizgisi. |
| c. Çağıranın giden argüman alanına yazdıkları | **denendi** (Apple; sayının kaynağı) | Öncül öbekte yazma (belirsiz: 143 / 1 551); çağrı öbeğine başka yerden atlayan öncül görülmez; 8 bayttan geniş argüman iki yuva sayılır; değişken argümansız çağrıda `[sp]` yerel ise "okunmuyor ve adresi alınmıyor" denetimi korur (yalnız yazılan ölü yerel kör nokta); pencere 512 komut. AAPCS64 karşılığı yazılmadı. |

**Uydurma argüman yazılmaz:** özel imza yalnız kanıtı kesin çağrı yerine, sayısı giden yuvalardan; belirsiz ve kuyruk çağrı yerleri olduğu gibi kalır ve sayılır (`degisken_arguman.cagri_yeri` raporu).

## 8. İşleme — politika `kanit_v2` (bayrak arkasında; öntanım `kanit`, bayrak kapalı)

- `imza_karari.py`: `POLITIKA_KANIT_V2` = `kanit_v1` + değişken argüman kuralı. `DegiskenKanit`, `degisken_karari` (AAPCS64: k, baştaki k parametre `x0 … x(k−1)`, adlandırılmış kayan nokta izi yok; Apple: `D`, hepsi sıralı yazmaçta, yığında adlandırılmış yuva yok, çağıranların ortak sayısı ≠ `D` ise işlenmez), `cagri_yeri_karari`, `Karar.degisken`. Kural uymayan tanınan işlev **işlenmez** ve nedeniyle sayılır.
- `imza_isleme.py`: geçiş 1'den sonra tanıma (`degisken_kanitlari`; işlev baytları Ghidra belleğinden), `imzayi_isle(…, degisken=True)` (adlandırılmış sayıya kırpma + `setVarArgs`), işleme 2'den sonra Apple'da `cagri_yerlerini_isle` (kesin kanıtlı çağrı yerine `...`'sız özel imza; çağrılanın son imzasından). Rapor: `degisken_arguman` bölümü yalnız `kanit_v2`'de. Öbür politikalarda karar, çağrı ve rapor eskisiyle aynı (saf testler; ürün düzeyinde bayt eşitliği ölçülmedi).
- `imza_isleme_olc.py`: yeni kol `EV3`. `config.py`'ye dokunulmadı (politika adı dizgi; yama gerekmedi).

**mac/tmux ürün koşusu (kol `EV3`, ürün ağacı `urun-606be976`, 251,5 sn, yük 12 … 14; rapor `ozet/imza_raporu_EV3_mac_tmux.json`):** tanınan 37; `...` ile işlenen 34; işlenmeyen 3 (`degisken_adli_celiski`: çağıranların ortak yazmaç argümanı sayısı ≠ geçiş 1'in `D`'si). İşlenen 34'e yapılan çağrı 1 479: kesin 1 344 (özel imza yazılan 1 344, hata 0, toplam giden yuva 1 932), belirsiz 132, kuyruk 3. İmza geçişinin toplam süresi 21,1 sn. Çıktı metni: `FUN_10007b740.c` → `FUN_10004cb14("%s: start timer fired",**(uint64_t **)base_ptr_3);` (taban: `FUN_10004cb14("%s: start timer fired");`); `FUN_1000791c8.c` → `("%s: mouse input (SGR): %.*s",*puVar5,accumulator_3 + 6U,ctx_2)`.

**Derlenebilirlik, mac/tmux 2 590 dosya (`urun_onsoz_olc.py olc`; `ozet/derle_*.json`; geçen = `hata_K == 0`):**

Üç kol da aynı ürün ağacıyla (`urun-606be976`) ya da bugünkü main'in tabanıyla; `EV` = `kanit_v1` (bu paketin aynı ağaçla koştuğu kol; 238,2 sn; imza geçişi 14,0 sn, `EV3`'te 21,1 sn).

| Ölçü | taban (bayrak kapalı, `ANA/s8_taban_9f346e41`) | `EV` (`kanit_v1`) | `EV3` (`kanit_v2`) | `EV` → `EV3` düşen / yeni |
|---|---|---|---|---|
| K4 geçen | 616 | 1 375 | 1 311 | 72 / 8 |
| K5 geçen | 1 097 | 1 651 | 1 573 | 87 / 9 |
| K5 dönüşüm (toplam) | 7 526 | 2 257 | 2 164 | — |
| K5 "dizgi sabiti → çağrı argümanı, program işlevi" | 1 972 | 695 | 608 | — |

- **Düşenlerin nedeni:** K4'te düşen 72'nin 68'i, K5'te düşen 87'nin 81'i yeni yanlış adı (`input_csi_dispatch_2`; §9) taşıyan dosya. Adı taşıyan 165 dosyadan `EV`'de geçen 68 (K4) / 81 (K5), `EV3`'te geçen 0. Ad dışında düşen: K4'te 4 (`FUN_1000048b0`, `FUN_100047c50`, `FUN_1000a3710`, `FUN_100049ebc`; hata sınıfı tamamlanmamış tip 2, değer tip uyuşmazlığı 2), K5'te bunlara ek `FUN_1000031f8`, `FUN_10001e8b4` (6); tek tek incelenmedi.
- Yeni geçen 8 (K4) / 9 (K5). Bu sınıf "derlenen ama aynı davranmayan" kod olduğu için kazanç derlenebilirlikte değil davranışta beklenir (§9).
- **Ad hattı (`ad_bagi_olc.py yapisal` / `islev_adi`, `EV` → `EV3`; yalnız sayım; `ozet/adbagi_*.json`):** mac/tmux yerel ad bağı korundu 9 570 (+ anahtarla 144), **adı değişti 119**, düştü 199, eklendi 342, kaydı 2, belirsiz 4 837; **işlev adı değişen 4**. debian/tmux korundu 6 550 (+ 128), adı değişti 77, düştü 403, eklendi 189, kaydı 0, belirsiz 3 726; işlev adı değişen 1. `naming_map.json` düzeyinde (taban → `EV3`, mac/tmux): işlev adı kaydı 450 → 445, aday 22 → 24 (yenilerden biri `FUN_10004cb14` → `input_csi_dispatch_2`); `EV` çıktısında bu ad 0 dosyada: adı `kanit_v2` tetikliyor.

**debian/tmux ürün koşusu (AAPCS64; aynı ağaç; `EV3` 196,0 sn, `EV` 195,8 sn; raporlar `ozet/imza_raporu_{EV,EV3}_debian_tmux.json`):** tanınan 30, `...` ile işlenen 27 (baştaki k parametreye kırpılarak), işlenmeyen 3 (`degisken_adli_depolama`: geçiş 1'de parametre yok), aday 5; çağrı yeri adımı yok (Apple'a özgü). İmza geçişi 11,3 → 12,8 sn. İşleme 1'deki tek `InvalidInputException` iki kolda da var (bu paketten değil).

| Ölçü (debian/tmux, 1 925 dosya) | taban (bayrak kapalı) | `EV` | `EV3` | `EV` → `EV3` düşen / yeni |
|---|---|---|---|---|
| K4 geçen | 443 | 630 | 644 | 0 / 14 |
| K5 geçen | 629 | 837 | 878 | 10 / 51 |
| K5 dönüşüm (toplam) | 4 953 | 3 764 | 3 579 | — |
| K5 "dizgi sabiti → çağrı argümanı, program işlevi" | 426 | 768 | 1 130 | — |

- K5'te düşen 10 (tek tek: `FUN_00161620`, `FUN_00162740`, `FUN_00163d60`, `FUN_00186128`, `FUN_00192844`, `FUN_001943e4`, `FUN_001b05c4`, `FUN_001b06b0`, `FUN_0019b3e8`, `FUN_001afc40`): 7'si "call to undeclared function" (çağrı metni iki kolda aynı, ör. `FUN_001694e0("window-layout-changed",(int32_t *)ctx)`: `...` ile işlenen çağrılanın bildirimi `EV3` önsözünde yok), 3'ü "too many arguments to function call, expected single argument" (önsöz bildirimi `...`'ı taşımıyor). İkisi de önsöz / bildirim katmanında (`gerikurma/bildirim.py`; bu paket dokunamadı): §11 adım 1b. Ad hattında yeni aday 0 (işlev adı kaydı 166 → 165): mac'teki yanlış ad burada çıkmıyor (çağrı yerlerine yeni dizgi argümanı gelmiyor).
- "dizgi sabiti → çağrı argümanı" dönüşümünün 768 → 1 130'a çıkmasının nedeni incelenmedi (TAHMİN: yeni derlenen 51 dosyanın dönüşümleri + `...` konumuna geçen dizgiler).
- S8'in kalan altı ikilisi `EV3` ile **koşulmadı**.

## 9. Davranış — GK-DÖ1'in 8 çifti, K2 (bugünkü motor)

Aday: `degisken_arguman_olc.py aday_secili` (K4'te geçen birim ürünün kendi dosyası, yalnız K5'te geçen K5'in gölge kaynağı; K2 profili), K2: `donusum_olc.py k2` (Ghidra kuyruğu). Önce = bayrak kapalı taban `ANA/s8_taban_9f346e41`; sonra = `EV3` (`kanit_v2`; aynı gün, aynı motor). Yük ortalaması 13 … 15; hüküm imzası değil çift çift hüküm karşılaştırıldı (`ozet/k2_sekiz_{once,sonra}.json`).

| Adres | Önce (birim / K2) | Sonra (birim / K1 / K2) | Çağrı yeri kanıtı |
|---|---|---|---|
| `1000791c8` | K5 / `fark_var` (a: dönüş ↔ tuzak) | K4 / geçmedi / **hükümsüz** (kapsam kapısı: dal 0,35 < 0,75; 208 girdide fark yok) | kesin |
| `10007b740` | K5 / `fark_var` (a: çağrı ↔ tuzak) | K4 / **geçti (bayt eş)** / **`fark_yok`** (106 girdi) | kesin |
| `10009d348` | K5 / `fark_yok:iki_taraf_tuzak` | **derlenmiyor** (aday nesnesi yok) / hükümsüz | kesin |
| `100082e48` | K5 / `fark_var` | K4 / geçmedi / **`fark_yok`** (107 girdi) | kesin |
| `10002d594` | K5 / `fark_var` | K4 / geçmedi / **`fark_yok`** (131 girdi) | kesin |
| `10000b350` | K5 / `fark_var` | K4 / geçmedi / `fark_var` (aynı ayrılma) | **belirsiz** (4 çağrı; işlenmedi) |
| `10009da68` | K5 / `fark_var` | **derlenmiyor** / hükümsüz | kesin |
| `10002323c` | K5 / `fark_var` | K4 / geçmedi / `fark_var` (aynı ayrılma: kuyruk çağrısı) | **belirsiz** (kuyruk) |

- **Ayrıştırma (`EV` = `kanit_v1`, aynı ürün ağacı; `ozet/k2_sekiz_ev.json`):** sekiz çiftin hükmü bayrak kapalı tabanla aynı (`fark_var` 7, `fark_yok:iki_taraf_tuzak` 1; sekiz birim de K4'te derleniyor, K1 geçmedi). Aşağıdaki değişim yalnız değişken argüman kuralından (`EV` → `EV3`).
- **`fark_var` 7 → 2; `fark_yok` 0 → 3; hükümsüz 0 → 3; `fark_yok:iki_taraf_tuzak` 1 → 0.** `fark_var` kalkan 5 çiftin 3'ü `fark_yok`, 1'i kapsam kapısından hükümsüz (fark bulunmadı), 1'i derlenmediği için hükümsüz. Yeni `fark_var` 0 (bu 8 çiftte). Bugünkü motorda `10009d348` önce de `fark_var` değildi (GK-DÖ1'in ölçümü eski motorlaydı).
- Kalan iki `fark_var` tam olarak çağrı yeri kanıtı belirsiz olduğu için **işlenmeyen** çağrıları taşıyan işlevler: "uydurma argüman yazılmaz" kuralının bedeli (seçenek b ile kurtarılabilir: §11 adım 4).
- **İki çift derlenmez oldu ve nedeni argümanlar değil ad hattı:** çıktıda çağrı `input_csi_dispatch_2("%s: @%u","window_update_focus",…)` diye yazılmış; bu ad `FUN_10004cb14`'e `c_namer`'ın `string_context/oz_ad` kanalının verdiği **yeni** aday (`naming_map.json` → `candidates`; taban ve `GKAS2/s8_EV2`'de yok), bildirimi yok ("call to undeclared function"). Ad 165 dosyada geçiyor; **165'in 0'ı derleniyor** (K4 ve K5). Çağrı yerine gelen `__func__` dizgileri kanalı yanıltıyor (§11 adım 1). Bu, `kanit_v2`'nin bugünkü hâliyle açılamayacağı anlamına gelir.

**Tohumlu örneklem (mac/tmux; tanınan bir işleve çağrısı olan 726 işlevden 100; tohum `VA_ORNEK_TOHUMU` = 20261202; `degisken_arguman_olc.py orneklem` → `aday_secili` → `donusum_olc.py k2`; önce = `EV`, sonra = `EV3`; yük 8 … 11; `ozet/{orneklem_mac,aday100_*,k2_100_*}.json`):**

| | `EV` (`kanit_v1`) | `EV3` (`kanit_v2`) |
|---|---|---|
| aday nesnesi olan (derlenen birim) | 47 | 36 |
| K1 `bayt_eş` geçti | **0** | **12** |
| K2 `fark_var` | 4 | 2 |
| K2 `fark_var` (arayüz) | 2 | 2 |
| K2 `fark_yok` | 13 | 8 |
| K2 hükümsüz (aday var) | 28 | 24 |
| aday yok (derlenmiyor) | 53 | 64 |

Çift çift geçişler (`EV` → `EV3`): aday yok → aday yok 53; hükümsüz → hükümsüz 24; `fark_yok` → `fark_yok` 8; `fark_yok` → aday yok 5; hükümsüz → aday yok 4; arayüz → arayüz 2; `fark_var` → `fark_var` 2; `fark_var` → aday yok 2.

- **Yeni `fark_var`: 0** (VA4 örneklemde tuttu).
- **K1 `bayt_eş` 0 → 12:** argümanlar gelince 12 işlevin aday nesnesi özgünle bayt bayt aynı. Bunların K2 hükmü iki kolda da aynıydı (10 hükümsüz: "değişmez veri kopyası gözlenebilire ulaştı", 2 `fark_yok`): K2 bu sınıfı çoğunlukla göremiyor, kazancı K1 gösteriyor.
- **Aday kaybeden 11 işlevin 11'i de yanlış adı (`input_csi_dispatch_2`) taşıyan dosya** (5'i `fark_yok`, 4'ü hükümsüz, 2'si `fark_var` idi): §11 adım 1 kapanmadan bu kazanç ürüne taşınamaz.
- Kalan iki `fark_var`: `10002323c` (kuyruk çağrısı, belirsiz) ve `1000823ac` (ayrılma `___stack_chk_fail`'de: başka sınıf).

## 10. VA1–VA8, test, mutasyon, tam takım

| No | Ön kayıt | Sonuç | Hüküm |
|---|---|---|---|
| VA1 | kesinlik nokta ≥ 0,97, Wilson alt ≥ 0,909, ≥ 3 program; kapsama ≥ 0,80 | 57 / 57 (Wilson alt 0,937), 5 program; kapsama 57 / 62 = 0,919 | **tuttu** |
| VA1b | mac/tmux'ta A1'in bulduğu 25 … 40 | 37 | tuttu (zemin yok: dolaylı) |
| VA2-Apple | kendiliğinden gelmez: eşit pay ≤ %20 | 283 / 1 408 = %20,1 (önce %19,5) | eşik 0,1 puanla **tutmadı**; yön tuttu |
| VA2-Linux | ≥ %70 eşit | sayı 1 528 / 1 614 çağrı yerinde değişmedi, 86'sında azaldı; özgüne karşı eşitlik ölçülmedi | **hükümsüz** |
| VA3 | yalnız imza işlemeyle 0 … 2; çağrı yeri seçeneğiyle ≥ 5 / 8 | yalnız imza: çağrı yeri sayımında değişiklik yok (K2 ile ayrı ölçülmedi); çağrı yeri imzasıyla `fark_var` 7 → 2 (kalkan 5: 3 `fark_yok`, 2 hükümsüz) | ≥ 5 **tuttu** (hükümsüzler "kalktı" sayılırsa; `fark_yok`'a dönen 3) |
| VA4 | yeni `fark_var` 0 | 8 çiftte 0; 100'lük örneklemde 0 (mac/tmux) | **tuttu** (yalnız mac/tmux) |
| VA5 | K4 / K5'te düşen 0; yeni geçen ≥ 0 (TAHMİN: mac/tmux'ta +20 … +150) | `EV` → `EV3`: mac/tmux K4 düşen 72 / yeni 8, K5 düşen 87 / yeni 9 (düşenin 68 / 81'i ad hattı etkileşimi); debian/tmux K4 düşen 0 / yeni 14, K5 düşen 10 / yeni 51 | **tutmadı** (düşen var; mac'te yeni geçen tahminin altında) |
| VA6 | bayrak kapalı ve `kanit` / `kanit_v1` çıktısı bayt eşit | bayrak kapalı kol, `debian/coreutils/cat`: bu dalın ağacı ↔ `ANA/s8_taban_9f346e41` ortak 322 dosya, farklı 0, ad haritası eşit (`ozet/esitlik_va6.json`). mac/tmux bayrak kapalı ve `kanit` / `kanit_v1` kollarının bayt eşitliği ölçülmedi (`EV` kolunun raporunda `degisken_arguman` bölümü yok, yanlış ad 0 dosyada) | `cat` + bayrak kapalı **tuttu**; kalanı ölçülmedi |
| VA7 | belirlenimcilik (aynı ikili iki koşu) | `EV3`, mac/tmux, iki koşu: ortak 2 849 dosya, farklı 0, ad haritası eşit (`ozet/esitlik_va7.json`) | **tuttu** (mac/tmux) |
| VA8 | test ≥ 20, mutant ≥ 12, hepsi ölür; eski tanımlar yine ölür | test 51; mutant 25 / 25; eski `gk_as1` 20 / 20, `gk_as2` 26 / 26 (üç tanımın `find` metni yeni koda taşındı) | **tuttu** |

- **Testler:** yeni `tests/test_gk_va1_degisken_arguman.py` (51 test; makine kodu örnekleri kendi yazdığımız kaynaktan: aynı C dosyasının Apple arm64 ve `aarch64-linux-gnu` `clang -O2` çıktısı + elle yazılmış komut dizileri). Bayatlayan test: `tests/test_gk_as1_imza_karari.py::test_politikalar_ve_olagan` (politika listesine `kanit_v2`).
- **Mutasyon:** yeni `scripts/measurement/mutation_specs_gk_va1.json` 25 / 25 öldü. Bayatlayan eski tanımlar (`mutation_specs_gk_as2.json`; `find` metni değişti, anlamı aynı): `gkas2_v1_kanita_sizar`, `gkas2_v1_yedek_engelsiz`, `gkas2_v1_boy_gecirilmez`. Yeniden koşuda `gk_as1` 20 / 20, `gk_as2` 26 / 26. Günlükler `ozet/mutasyon_*.log`.
- **Tam takım** (worktree kökünden, commit `453de011` + belge; 13:08–13:19, 681,9 sn, yük 11 … 13; `ozet/tam_takim.log`): **12 820 geçti / 113 atlandı / 5 kaldı.** Kalan 5'in hiçbiri bu paketten değil ve beşi de sonradan tek başına geçti: dördü çalışma verisi bağı yokluğundan (`scripts/node_modules` bağı kurulmamıştı: `Cannot find package '@babel/parser'`) — `tests/test_deobfuscator.py::TestExtractModules::{test_extract_webpack_modules, test_extract_from_sample_minified}`, `tests/test_pipeline.py::TestPipelineExecution::test_identify_and_static`, `tests/test_project_reconstructor.py::TestReconstructIntegration::test_reconstruct_with_explicit_modules_dir`; biri ağa çıkıyor — `tests/test_source_matcher_core.py::TestSourceResolver::test_clear_cache` (`HTTP 503: https://unpkg.com/is-odd/package.json` → `assert 0 >= 1`). Bağ kurulduktan sonra beşi birlikte yeniden koşuldu: 5 geçti. (Gönderimde adı geçen `TestIntegration::test_resolve_and_fingerprint_highlight_js` bu koşuda geçti.)

## 11. Kalan iş — adım adım plan (Opus için)

Her adım: dosya → ölçüt → ölçüm. Sıra önemlidir; 1. adım bitmeden `kanit_v2` hiçbir yerde açılmaz.

1. **Ad hattı etkileşimi (ÖNCE BU; §9'daki bulgu).** `kanit_v2` çıktısında çağrı yerlerine gelen `__func__` dizgileri (ör. `"window_update_focus"`) `c_namer`'ın `string_context/oz_ad` kanalını yanıltıyor: günlükleme sarmalayıcısı `FUN_10004cb14`'e, bir çağıranının adından türeyen `input_csi_dispatch_2` adayı veriliyor (`naming_map.json` → `candidates`, `label: doğrulanmadı`, `reason: not_in_code`), ad 165 dosyanın gövdesine yazılıyor ama bildirimi yok: 165 dosyanın 0'ı derleniyor. Dosya: `karadul/reconstruction/c_namer.py` (GK-AD1'in dosyası; bu paket dokunamadı). Kanıt (koşunun `reconstructed/src_iter1/naming_provenance.json` kaydı; koşu kökü silindi, yeniden üretilir): `key: FUN_10004cb14`, `strategy: string_context`, `sub_channel: oz_ad`, `code_path: classic`, `evidence: "input_csi_dispatch"`, **`evidence_origin: body_literal`**, `proposed_name: input_csi_dispatch` (çakışma ekiyle `_2`; gerçek sahibi `FUN_10003fa80`), `label: doğrulanmadı`. Dizgi dökümü (`ghidra_strings.json`) iki kolda aynı: dizgi yalnız `FUN_10003fa80`'e bağlı. Yani `_strategy_string_context`'in `self._func_bodies.get(func_info.name)` ile aldığı "gövde"de çağıranın metni var: gövde ayırıcısı, çağrı yerinde argümanlarıyla yazılan `FUN_10004cb14("…","input_csi_dispatch",…)` satırını çağrılanın gövdesine katıyor (TAHMİN: ada göre eşleme; ilk bakılacak yer `_func_bodies`'in kurulduğu yer). Ölçüt: (i) öz ad kanalı dizgiyi yalnız **işlevin kendi tanımının gövdesinde** arar; çağrı argümanı olarak geçen dizgi çağrılanın öz adı değildir (çağıranın `__func__`'ıdır); (ii) "doğrulanmadı / not_in_code" etiketli aday gövdeye yazılmaz ya da yazılıyorsa bildirimi de yazılır (ad her yerde aynı). Ölçüm: mac/tmux `EV3` yeniden koşusu → `grep -rl "input_csi_dispatch_2("` 0 dosya; K4 / K5 önce → sonra; düşen dosya tek tek.
1b. **Önsöz bildirimi `...`'ı taşımalı (debian/tmux'ta düşen 10 dosya).** Dosya: `karadul/reconstruction/gerikurma/bildirim.py` (işlev bildirimi; GK-C3'ün çelişki kuralı) ve ölçüm kolu `urun_onsoz_olc.py`. Ölçüt: tanımı `tip ad(adlandırılmışlar,...)` olan işlevin bildirimi `...` ile yazılır; çağrı yerinde adlandırılmışlardan fazla argüman "çelişki" sayılmaz. Ölçüm: debian/tmux `EV3` K5'te düşen 10 dosya (liste §8) → 0; `too many arguments … expected single argument` ve `call to undeclared function` sayımı önce → sonra.
2. **AAPCS64 çağrı yeri kanıtı.** Dosya: `karadul/ghidra/degisken_arguman.py`, yeni `cagri_yerleri_aapcs64(kod, adres, k)`: çağrının kendi öbeğinde (Apple'daki "kesin" kuralının aynısı) yazılan `x_k, x_{k+1}, …` bitişik yazmaç sayısı + `[sp + 8·i]` taşması. Ölçüm: `degisken_arguman_olc.py cagri_yeri --anahtar debian/tmux/tmux` çıktısına `beklenen`'i doldur (şimdi yalnız Apple) → eşit / eksik / fazla, önce → sonra; azalan 86 çağrı yerinin kaçı "fazla → eşit", kaçı "eşit → eksik". Eksik kalıyorsa aynı `cagri_yeri_imzasi` (ek parametreler ELF çağrı düzeninde yazmaçlara yerleşir) kesin kanıtlı çağrı yerlerinde denenir; K2 ile debian/tmux örneklemi.
3. **Ürün ölçümünün tamamı (ön kayıt VA3–VA7).** Komut: `ozet/kos_urun.sh ~/karadul_olcum/urun-<hash> <kök>/s8_EV3 EV3 EV3 <S8'in 8 ikilisi>` ve aynı ağaçla `EV`. Ölçüler: (i) VA6: `imza_isleme_olc.py esitlik --a <ağacın K kolu> --b ANA/s8_taban_<main>` (`cat` + mac/tmux) ve `EV` kolu ↔ main'in `EV` kolu; (ii) VA7: `EV3` iki koşu, `esitlik`; (iii) K4 / K5: `urun_onsoz_olc.py olc --kol K4|K5` (`ozet/kos_k5.sh`), düşen dosya tek tek, K5'te `ifade_turu` sayımı ("dizgi sabiti → tamsayı parametre"); (iv) K2 tohumlu örneklem ≥ 100: havuz = `cagri_yeri_<ikili>.json`'daki çağıran işlevler (mac/tmux 726), tohum `k2_aday_olc.ORNEK_TOHUM`, `degisken_arguman_olc.py aday_secili --adres …` + `donusum_olc.py k2`, önce (`EV`) → sonra (`EV3`) çift çift; yeni `fark_var` çıkarsa DUR; (v) ad hattı: `ad_bagi_olc.py`.
4. **Seçenek b: biçim dizgisi konumu ve çapraz denetim.** Dosyalar: `degisken_arguman.py` (`Tani`'ye `va_list`'in kaçtığı argüman yazmacı ve aynı çağrıda değişmeden geçen giriş yazmaçları: kanıt satırı zaten `A1:cagri`), `imza_isleme.py` (çağrılanın iç çağrısının hedefi belgeli `v*printf` ailesindeyse — `imza_tablosu`'na `bicim_konumu` alanı, GK-VT3 / GK-KT ile — o parametre biçim dizgisidir; sarmalayıcıdan sarmalayıcıya geçişli kapanış), yeni saf `bicim_say(dizgi) -> n | None` (`%%`, `*` genişlik, `%n$` → None). Ölçüt: çağrı yerinde biçim dizgisi sabitse dönüşüm sayısı ↔ giden yuva sayısı; **eşitse** kanıt iki kaynaktan (belirsiz çağrı yeri de işlenebilir: mac/tmux'ta 132), **çelişirse** çağrı yeri işlenmez ve sayılır. Ölçüm: mac/tmux çelişki sayısı (beklenti ön kayıtla), belirsizlerden kurtarılan.
5. **Tanıma kör noktaları (ayrı ön kayıt; eşik sonradan değişmez).** (i) `sp`'den türeyen taban yazmacı: izleyiciye "`xN = sp + n` (n < 0 dahil) taşıyan yazmaç saklamada taban olabilir" (`tmux 164bc8`, `htop 12c460`); (ii) daraltılmış saklama alanı: L1' = `x_k … x_j` (j < 7) bitişik + `__gr_offs = −8·(j−k+1)` + A1 izi (`cat 103b80`, `sort 1146a0`, `sqlite3 12b420`); yanlış kabulü Debian yedi ikilide ölç; (iii) clang ile derlenmiş gerçek bir Linux ikilisi (testte kendi örneğimiz geçiyor); (iv) adlandırılmış kayan nokta parametresi (`__vr_offs ≠ −128`: bugün işlenmiyor, Debian'da 0 örnek); (v) Apple'da `va_start`'sız bildirim ve kuyruk çağrısıyla `va_list` geçirme; (vi) **Apple'da adlandırılmış sayı:** mac/tmux'ta işlenmeyen 3 işlevde (`100061728`, `100086ddc`, `1000a1dd0`) geçiş 1'in `D`'si 0, çağıranların hepsi aynı sayıyı kuruyor (4 / 3 / 3; 6 / 5 / 62 çağrı yeri): kural adayı "çağıranların ortak sayısı `D`'den büyükse adlandırılmış sayı odur" (Apple'da değişken argüman yazmaca girmez) — ayrı ön kayıtla ölç; (vii) **A1'in yanlış kabul adayı:** `D` ≥ 6 olan ve çağıranları karışık sayı kuran 3 işlev (`100061188` D = 7, `100073bdc` D = 6, `100093aa8` D = 8): yığından geçen adlandırılmış parametresinin adresini alan değişken argümansız işlev olabilirler (ön kayıtlı kör nokta); zemin yok — debian/tmux'taki aynı kaynak işlevle (dbgsym) eşleyip say.
6. **Kalan çağrı yerleri.** Kuyruk çağrısı (`b`; mac/tmux 3): `writeOverride` kuyruk çağrısında çalışıyor mu küçük sınama. Dış (kitaplık) değişken argümanlı işlevler (`printf` ailesi): `cagri_yerlerini_isle` hedef eşlemesine thunk → dış işlev; adlandırılmış sayı `imza_tablosu`'ndan (`degisken` alanı); tablo kolu (`imza_tablosu_ghidra`) açıkken ölç; tablo ↔ hesaplama çelişkisi burada sayılır. Mekanizma denetimi: çağrılan `...` ile işli DEĞİLKEN özel imzanın ek parametreleri nereye yerleşiyor (yanlış tanıma durumunda zarar sınırı).
7. **Özel imzanın yan etkileri.** `prt<adres>` simgeleri ve `/functions` tipleri: `ghidra_types.json`, simge dökümü, `function_index.json`'da sayım (önce → sonra); ek parametre tipi `undefined8` → K5 dönüşüm sayısı; kayan nokta değişken argüman (`str d0,[sp]`: yuva sayılıyor, tip `undefined8`) K2 ile bir örnekte.
8. **Değişken argümanlı işlevin kendi gövdesi.** İşlenen tanım `char * FUN_10004cb14(char *buf,...)` oluyor ama gövdede `va_start` Ghidra'nın `&stack0x00000000` ifadesiyle duruyor ("use of undeclared identifier": tanım dosyası önce de sonra da derlenmiyor; mac/tmux'ta 34 tanım). Dosya: `karadul/reconstruction/gerikurma/donusum.py` (GK-DÖ1'in dönüşüm katmanı; yeni dal) — ölçüt: işlev `...` ile işliyse ve gövdede giriş yığın adresi (`&stack0x…0`) yalnız yerel atamada / çağrı argümanında geçiyorsa `va_list ap; va_start(ap, <son adlandırılmış>);` + kullanım yerinde `ap`; AAPCS64'te saklama alanı atamaları (`local_x = param_k` zinciri ve `__gr_offs` sabitleri) aynı dönüşümle kalkar. Ölçüm: K5'te 34 (mac) / 27 (debian/tmux) tanım dosyası önce → sonra; K2 ile `va_list` geçen çağrı.
9. **Öntanımda açma kapısı.** Tanıma A-13 / A-14 eşiğini geçti; açma için: 1. adım kapalı, S8'de düşen dosya 0 ya da tek tek açıklanmış, K2 örnekleminde yeni `fark_var` 0, VA6 / VA7 tuttu. Karar ana oturumda (`config.py` yaması gerekirse `yamalar/GKVA1__config.py.patch`; bu pakette yama yok).

## 12. Commit'ler, riskler

Commit'ler (dal `worktree-agent-ad886106f3d2562eb`; push / merge yok):

- `e9f056a8` Belge: GK-VA1 ön kayıt (ölçümden önce)
- `1acbaf1e` Özellik: tanıma (`karadul/ghidra/degisken_arguman.py`) + ölçüm betiği (`scripts/arge/gerikurma/degisken_arguman_olc.py`)
- `606be976` Özellik: imza işleme — politika `kanit_v2` (`imza_karari.py`, `imza_isleme.py`, `imza_isleme_olc.py` kolu `EV3`, testler)
- `483a9edb`, `453de011` Test: mutasyon tanımları, ek testler, `aday_secili`
- bu belgenin commit'leri

Riskler ve açık noktalar:

1. **`kanit_v2` bugünkü hâliyle açılamaz:** ad hattı etkileşimi 165 dosyayı derlenmez yapıyor (§9, §11 adım 1). Kod bayrak arkasında; öntanım (`imza_isleme = "kapali"`, politika `kanit`) değişmedi.
2. Ürün düzeyinde bayt eşitliği yalnız bayrak kapalı kolda ve `cat`'te ölçüldü (VA6); `kanit` / `kanit_v1` kollarının main'e karşı bayt eşitliği ölçülmedi (karar işlevinin eski politikalarda aynı kaldığı saf testlerle ve eski mutasyon tanımlarıyla gösterildi). Belirlenimcilik (VA7) yalnız mac/tmux'ta ölçüldü.
7. debian/tmux'ta `EV3` K5'te 10 dosya düşüyor (önsöz bildirimi `...`'ı taşımıyor; §11 adım 1b): AAPCS64'te de açmadan önce kapanmalı.
3. Çağrı yeri imzası Ghidra'nın belgelenmemiş bir davranışına dayanıyor (çağrılan `...` ile işliyken `...`'sız özel imzanın ek parametreleri değişken argüman kuralıyla yerleşir): 12.1.2'de ölçüldü; sürüm değişirse `degisken_arguman_olc.py cagri_yeri --gecersiz-kilma` yeniden koşulmalı.
4. Capstone bağımlılığı: `degisken_arguman.py` Capstone ister (`pyproject.toml`'da `ghidra` / `binary` eklerinde var); yoksa `kanit_v2` açıkça hata verir, öbür politikalar etkilenmez.
5. Tanıma penceresi 512 komut ve doğrusal okuma: çok uzun işlevde `va_start` pencere dışında kalabilir (Debian'da kaçan 5'in hiçbiri bu değil).
6. K2 hükümleri yük altında alındı (yük 13 … 15); 8 çiftte hüküm sınıfı çift çift karşılaştırıldı, hüküm imzası karşılaştırılmadı.

## 13. Kapanış (13:3x)

- Kalan (ölçülmedi; plan §11): S8'in kalan altı ikilisinde `EV3`; debian/tmux'ta K2; AAPCS64'te çağrı yerinde özgüne karşı eşit / eksik / fazla; tablo ↔ hesaplama çelişkisi; `kanit` / `kanit_v1` kollarının main'e karşı bayt eşitliği; düşen dosyaların (ad dışındaki 4 + 6, debian 10) tek tek kök nedeni.
- `kanit_v2` bayrak arkasında ve **açılmaya hazır değil**: önce §11 adım 1 (ad hattı; mac'te 165 dosya) ve adım 1b (önsöz bildirimi; debian'da 10 dosya).
- Koşu kökünde `ozet/` dışındaki ara ürünler silindi (ürün koşuları, Ghidra projeleri, aday nesneleri, derleme ölçümleri); yeniden üretme betikleri `ozet/kos_*.sh`.

## PAKET BİTTİ
