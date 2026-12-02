# GK-VA1 — ön kayıt (ölçümden ÖNCE; 2026-12-02 12:5x)

Paket: `docs/arge/2026-11-23_dalga1/gonderim/GKVA1.md`. Taban main `d4fe5470`. Bu belge ölçümden önce
ayrı commit'tir; tutmayan beklenti silinmez, eşik sonradan değişmez. Ölçümden önce yapılan tek şey
düzeneğin doğrulanmasıdır (beş işlevin komut dökümü okundu: mac/tmux `10004cb14`, `1000a1d6c`,
`10002286c`; debian/tmux `122660`, `164a80`, `177640`, `1343cc`; hiçbir sayım yapılmadı) ve Ghidra
kurulumunun envanteri (`AARCH64_apple.cspec`'te `<varargs first="0"/> → <goto_stack/>` kuralı var;
`DecompilerDependent.jar`'da `ghidra/app/plugin/core/string/variadic/FormatStringAnalyzer`).

## 1. Tanıma ölçütü (hesaplamayla; ad ve imza veritabanı yok)

Girdi: işlevin makine kodu (AArch64 komutları; doğrusal okuma) ve ABI. Çıktı: `degisken` (evet / hayır),
adlandırılmış genel amaçlı yazmaç parametresi sayısı `k`, kanıt satırları.

Ortak ön adım: `sp` ve `x29`'un giriş `sp`'sine göre kayması doğrusal izlenir (`sub sp`, ön / son
artımlı `stp` / `str`, `add x29, sp, #n`, `mov x29, sp`). İzlenemeyen bir `sp` / `x29` yazımından sonra
ölçüt o işlevde susar (`izlenemedi`; sayılır).

**AAPCS64 (Linux, ELF) — ölçüt L = L1 ∧ L2:**

- **L1 (yazmaç saklama alanı):** işlevin ilk çağrısından (`bl` / `blr`) önce, girişten beri yazılmamış
  `x_k … x7` yazmaçlarının (1 ≤ k ≤ 7) hepsi `sp` / `x29` tabanlı yığın yuvalarına yazılır; yuvalar
  yazmaç sırasıyla bitişik ve artan (`yuva(x_{i+1}) = yuva(x_i) + 8`); `x_{k−1}` aynı öbeğin bir önceki
  yuvasına giriş değeriyle yazılmaz (k en küçük seçilir).
- **L2 (`va_start` izi):** işlevde 32 bitlik `−8·(8−k)` sabiti bir yazmaca kurulur (`__gr_offs`).
- `k` = adlandırılmış genel amaçlı parametre sayısı. Yalnız L1 tutan işlev "aday" (ayrı sayılır,
  öntanımda karar vermez).
- Bilinen kör noktalar (ön kayıt): GCC'nin `va_list` kullanımını daralttığı işlevler (yalnız gereken
  yazmaçlar saklanır ya da hiç saklanmaz: L1 tutmaz → kaçırılır); sekiz adlandırılmış genel amaçlı
  parametresi olan değişken argümanlı işlev (saklama alanı yok); adlandırılmış kayan nokta parametresi
  (`k` yalnız genel amaçlıları sayar; ilk dilimde `__vr_offs ≠ −128` ise işlenmez, sayılır); clang'in
  Linux düzeni ölçülmedi (Debian ikilileri GCC).

**Apple arm64 (Mach-O) — ölçüt A1:**

- İşlev, giriş `sp`'sine göre kayması `c ≥ 0` olan adresi (`add xN, sp|x29, #n` ile; `c` 8'in katı)
  bir yazmaca kurar ve bu değer **kaçar**: bir yığın yuvasına yazılır ya da izleyen ilk çağrıda bir
  argüman yazmacında (`x0 … x7`) durur. (Gelen yığın argüman alanının adresi = `va_start`.)
- Adlandırılmış yazmaç parametresi sayısı çağrılandan çıkmaz: Apple'da değişken argümanların hepsi
  yığında olduğu için **çağıranların kurduğu yazmaç argümanı sayısı** adlandırılmış sayıdır; işlemede
  geçiş 1'in parametre sayısı `D` kullanılır ve çağıranların ortak sayısıyla çelişirse işlenmez.
  `c / 8` = yığındaki adlandırılmış yuva sayısı (ilk dilimde `c ≠ 0` işlenmez, sayılır).
- Kör noktalar: yığından geçen adlandırılmış parametresinin adresini alan değişken argümansız işlev
  (yanlış kabul; 8'den çok parametre gerekir); `va_start`'ı olmayan (yalnız bildirimde `...`) işlev;
  kuyruk çağrısıyla `va_list` geçiren düzen ölçülmedi.

**Destekleyici kanıt (çağıranlar; yalnız sayılır, ilk dilimde karara girmez):** Apple: çağrıdan önce
`[sp + 0 …]`'a yazma; AAPCS64: aynı çağrılanın çağrı yerlerinde değişen sayıda argüman yazmacı.

**Gerçek zemin:** Debian yedi ikili, `dbgsym`: `DW_AT_low_pc`'li `DW_TAG_subprogram`'ın doğrudan çocuğu
`DW_TAG_unspecified_parameters` (adlandırılmış sayı: `DW_TAG_formal_parameter` çocukları). Nüfus:
ürünün Ghidra işlev dökümündeki (`ANA/s8_taban_9f346e41`) thunk / dış olmayan işlevlerden giriş adresi
bir `low_pc` ile eşleşenler; eşleşmeyen sayılır. mac/tmux'ta gerçek zemin yok.

**Eşikler (tek yerde; A-13 / A-14):** Wilson %95 alt sınırı ≥ 0,909 ve kanıt ≥ 3 programdan.

## 2. Çağrı yeri seçenekleri

- (a) Çağrı yerine özel imza geçersiz kılma (`HighFunctionDBUtil.writeOverride`), argüman sayısı
  kanıttan. Kör nokta: Ghidra'nın biçim dizgisi çözümleyicisi yalnız ad listesindeki `printf` / `scanf`
  ailesini tanır (programın kendi sarmalayıcısını tanımaz); tip iddiası gerekir.
- (b) Programın kendi sarmalayıcısında biçim dizgisi konumu: `va_list` ile aynı çağrıda `v*printf`
  ailesine (belgeli tablo) geçen parametre biçim dizgisidir. Kör nokta: tablo dışı iç çağrılan; iki
  kademeli sarmalayıcı (geçişlilik gerekir); biçim dizgisi sabit değilse sayı çıkmaz.
- (c) Çağıranın giden argüman alanına yazdıklarından sayı (Apple: çağrıdan önce `[sp + 8·i]`,
  i = 0 … n−1 bitişik yazılan yuvalar; AAPCS64: `x_k …` kurulan yazmaçlar). Kör nokta: yuvanın önceki
  çağrıdan kalması (bayat yazma), dallanma ötesi kurulum, 8 bayttan geniş argüman, kayan nokta.
- **Uydurma argüman yazılmaz:** sayısı ya da yeri kanıtlanamayan çağrı yeri olduğu gibi kalır, sayılır.

## 3. Beklentiler

| No | Ölçü | Beklenti |
|---|---|---|
| VA1 | Tanıma, Debian yedi ikili birleşik, tekil işlev düzeyi, ölçüt L | kesinlik nokta ≥ 0,97, Wilson alt sınırı ≥ 0,909, ≥ 3 programda doğru kabul; kapsama ≥ 0,80 |
| VA1b | Apple ölçütü A1, mac/tmux (zemin yok) | debian/tmux'ta zeminde değişken argümanlı 31 tanım var; mac/tmux'ta A1'in bulduğu sayı 25 … 40 (aynı kaynak; kanıt düzeyi: dolaylı) |
| VA2-Apple | İmza değişken argümanlı işlenince çağrı yerinde eksik argümanların kendiliğinden gelme payı | **gelmez**: çağrı yerlerinin ≤ %20'sinde argüman sayısı özgündekine eşit olur |
| VA2-Linux | aynı, AAPCS64 | çağrı yerlerinin ≥ %70'inde eşit |
| VA3 | GK-DÖ1'in 8 çifti, K2 | yalnız imza işlemeyle 0 … 2 çiftte `fark_var` kalkar; çağrı yeri seçeneğiyle ≥ 5 / 8 |
| VA4 | yeni `fark_var` | 0 |
| VA5 | K4 / K5'te düşen dosya | 0; yeni geçen ≥ 0 (TAHMİN: mac/tmux'ta +20 … +150) |
| VA6 | bayrak kapalı ve `kanit` / `kanit_v1` çıktısı | bayt eşit (`cat` + bir tmux) |
| VA7 | belirlenimcilik | aynı ikili iki koşu aynı |
| VA8 | saf karar işlevleri | test ≥ 20, mutant ≥ 12, hepsi ölür; eski mutasyon tanımları yine ölür |

Yeni `fark_var` çıkarsa DUR ve incele. Sert sona (14:10) yetişmeyen ölçü "ölçülmedi" yazılır.
