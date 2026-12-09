# K-E3 — K-E'nin kalanları: dizi dönen işlev bildirimi, SIMD dizi ataması, S ∉ {1, 2, 4, 8, 16} geçişleri

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE3.md`. Ajan: Opus. Başlangıç: 2026-12-09 11:25. **Sert son 14:00** (13:15'ten sonra yeni ölçüm kalemi yok).
Taban: main `0555341b` (ürün kodu `e5205d18` + ADK + T3b; KE2'nin kodu dahil). K kolu `ANA/s8_taban_e5205d18`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE3/` (özet `ozet/`). Worktree'ye yedi veri bağı kuruldu (commit'lenmez, silinmez). Disk başta 697,6 GB.

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:35 |
| 2 | Hüküm 1 (önce say; KE2 kolu Ghidra'sız yeniden oynatma, `ANA/s8_taban_e5205d18`) | bitti 11:33: KE2 kolu birebir yeniden üretildi (2 873; `uye_erisimi_tip` 749); sayım ön kayıt §1'de |
| 3 | Ön kayıt | `5d9b09fe` (11:36; ölçümden önce) |
| 4 | Hüküm 2, 3, 4 | `9db041b6` (11:45; tek commit, aşağıda "sapmalar"); düzeltme `a377152b` (11:56; dizi dönüşü yalnız x0:x1 kanıtlıysa: aşağıda "bulgu: q0 dönüşü"); `mutation_specs_ke.json`'da bayatlayan 7 `find` `53c0b532`; sınama `tests/test_ke3_dizi_bayt.py` 16 / 16; ilgili sınamalar 358 / 358 |
| 5 | Küçük sınama (zstd + cat; Ghidra'sız yeniden oynatma, ürün kodu) | bitti 11:42: 597 → 601 (zstd 538 → 542), düşen 0 → tuttu |
| 6 | S8 iki kol | yeniden oynatma (son kod `a377152b`) bitti 12:00: **2 873 → 2 877** (+4, hepsi zstd), düşen 0 (`9db041b6` ile 2 878'di: htop `sumPositiveValues` yanlış ABI ile derleniyordu, aşağıda). İlk gerçek koşu (`s8_ACIK2`, `9db041b6`) kod düzeltmesi için 3 ikilide durduruldu (11:55; geçersiz). Gerçek koşu `s8_ACIK2b` (`a377152b`): 12:00–12:37, 8 / 8 çıkış 0 (yük 7–18 / 14 çekirdek: yük altında). **Ürünün kendi çıktısı 2 873 → 2 877**, aynı 4 dosya, düşen 0; gerçek ↔ yeniden oynatma `geri_kurma/` 7 / 8 eşit (zstd: Ghidra'nın `FUN_001063c0` decompile farkı). Künye: `isci_koku` = worktree, son ikilide `kirli` [], `agac_degisti` False; koşu boyunca `karadul/` değişmedi (`git diff a377152b 5d0738a1 -- karadul/` boş) |
| 7 | K2 ve nesne kodu | bitti 12:18: örneklem **8** işlev (hepsi); çeviriye bağlı yeni `fark_var` **0**; nesne kodu eşleşmeyen 0 (aşağıda) |
| 8 | Ad hattı | bitti 12:38 (taban `s8_taban_e5205d18` ↔ gerçek `acik2`): işlev adı değişen **0**; yapısal kaydı / adı değişti / düştü / eklendi **0 / 0 / 0 / 0**, kayan 0; doğru → yanlış **0** |
| 9 | Mutasyon | bitti 12:12, ayrı kod klonunda (`KE3/kod_mut`: worktree'nin `karadul/`, `tests/`, `scripts/` APFS klonu; gerçek koşu worktree kodunu yüklediği için): `ke3` **19 / 19** (ilk koşuda `ke3_onsoz_izin_yok` yaşadı → ürün sınamasına q0 dönüşlü işlev eklendi `23f4629d`, yeniden 19 / 19), `ke` **34 / 34**; klon kodu worktree ile `diff` eşit |
| 10 | Tam takım | **14 360 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi; 837 sn; 12:06–12:20, yük 14–17 / 14 çekirdek: yük altında; kod `19c66558`, yamasız). Main'in son ölçümü 14 344 / 76 / 0 (`f90f941d`); fark + 16 = bu paketin `test_ke3_dizi_bayt.py` sınamaları. `23f4629d`'deki sınama değişikliği (aynı 16 sınama, biri genişledi) ayrıca koşuldu: 16 / 16. Günlük `ozet/tam_takim.log` |
| 11 | Kapanış ve temizlik | bitti 12:41: ara ürün silindi (tek deneme, başarılı), `ozet/` 10 MB; aşağıda "Kapanış" |

## Bulgu: q0 dönüşü (nesne kodu, 11:53)

`9db041b6` ile htop `sumPositiveValues` (dönüş `uint8_t [16]`) yeni derleniyordu. Nesne kodu karşılaştırması bunun yanlış olduğunu gösterdi:
- Özgün işlev değeri `d0`'da döndürüyor (`movi d0,#0`; `fadd d0,d0,d31`; `ret`).
- Aday `unsigned __int128` dönüşüyle değeri `fcvtzs x0,d0` ile tamsayıya çeviriyor ve `x0`'da döndürüyor.
- Ghidra'nın pcode kaydında bu işlevin `RETURN` girdisi `(register, 0x5000, 16)` = q0. zstd `FUN_0011962c`'ninki join uzayı (`[5, 0, 16]`) = x0:x1. Yani Ghidra `undefined1 [16]` dönüşünü iki ayrı yerde görebiliyor (`AARCH64.cspec` `<output>`: önce `q0`–`q3` kayan noktalı girdileri, sonra x0, x1).
- Ön kayıt §2'nin ABI gerekçesi yalnız x0:x1 durumu için doğru. q0 durumunu kapsamıyordu.

Onarım (`a377152b`): dönüş yeri birimin özgün makine kodu dökümünden (Karadul'un `DISASSEMBLY` bloğu) hesaplanır (`kismi_erisim.donus_yazmaci_x01`). Koşul: v0 ailesine (`q0`/`d0`/`s0`/`h0`/`b0`/`v0`) yazan komut yok ve 16 baytta `x1`/`w1`'e yazan komut var. Kanıt yoksa ne tanım ne önsöz bildirimi değişir (`x01_donuslu_islevler`). Sonuç: htop'un iki işlevi (`sumPositiveValues`, `Platform_setCPUValues`) çevrilmiyor, S8 kazancı 5 → 4. Denetim (`ozet/donus_yeri.json`): S8'in 10 dizi dönen işlevinde dökümden verilen karar Ghidra'nın pcode `RETURN` depolamasıyla **10 / 10** aynı (8 join = x0:x1 → çevrilir; 2 q0 → çevrilmez).

## Sonuçlar (yeniden oynatma, son kod; S8)

**Derlenen dosya (ürünün kendi çıktısı, `geri_kurma = donusum`, `compile_commands.json` komutları, `-fsyntax-only`):** KE2 kolu (`acik`) **2 873** → bu paketin kolu (`acik2`) **2 877** (+4, hepsi zstd; düşen 0). **Ölçüm kolu** (`kismi_erisim_olc.py kol2`: kapalı çıktının metnine yalnız `cevir(bayt)` + `dizi_cevir`, önsözde dizi dönüşü; geri alma yok): kapalı 2 869 → **2 877**, ürünle aynı 8 dosya (K-E'nin mac/tmux 4'ü + K-E3'ün zstd 4'ü). `ozet/kiyas_ke3b.json`, `ozet/kol2.json`.

| İkili | KE2 → `acik2` | `uye_erisimi_tip` | hata | kazanılan |
|---|---|---|---|---|
| cat | 59 → 59 | 2 → 2 | 302 → 302 | — |
| sort | 125 → 125 | 18 → 16 | 1 347 → 1 344 | — |
| tree | 68 → 68 | 31 → 31 | 367 → 367 | — |
| sqlite3 | 118 → 118 | 105 → 96 | 3 307 → 3 287 | — |
| htop | 221 → 221 | 90 → 86 | 2 098 → 2 062 | — |
| debian/tmux | 636 → 636 | 154 → 139 | 5 975 → 5 941 | — |
| zstd | 538 → **542** | 192 → 139 | 3 322 → 3 207 | `FUN_0011c24c`, `FUN_0011962c`, `FUN_001dc940`, `FUN_001b05a0` |
| mac/tmux | 1 108 → 1 108 | 157 → 138 | 4 305 → 4 275 | — |
| **Toplam** | **2 873 → 2 877** | **749 → 647** | **21 023 → 20 785** | **4**; düşen **0** |

- **K4P:** bayrak önsöz kipinde etkisiz (`geri_kurma = onsoz` iken `DonusumAyari` yok; önsöz kancası yalnız `donusum.kismi == acik2`'de). Ayrı ürün koşusu yapılmadı.
- **K5P (`urun_onsoz_olc.py --hedef urun`):** koşulmadı. Bu ölçüm kolu `out/src`'yi okur; `out/src` bütün kollarda bayt eşit (çeviri yalnız `geri_kurma/birim/` ve önsözde), aynı sayıyı verirdi. KE2'deki gibi kısmi erişimin ölçüm kolu `kol2`.
- **Sınıf başına hata (aday dosyalar; `ozet/say_ke2.json` → `say_ke3b.json`):** dizi dönen bildirim / tanım 96 → **14** (kalan: htop'un q0 dönüşlü iki işlevi, bilerek çevrilmiyor); dizi ataması 263 → **81** (sol yanı `*(uint8_t (*) [16])(…)` olan saklamalar ve `acik2`'de geri alınan 4 birim); S ∉ geçiş satırındaki üye erişimi 105 → **3**. İlk hata sınıfı (aday dosyalar): `cagri_tip` 95 → 111, `deger_tip_uyusmazligi` 86 → 88, önsözde `gecersiz_bildirim` 37 → 4: KE3 sınıfları kalkınca dosyalar sıradaki sınıfa geçiyor.
- **Çeviri sayaçları:** kısmi geçiş çevrilen 3 711 → 3 813 (S ∉ geçişlerinden 102'si; kalan 3'ü adres alan ya da çevrilemeyen); dizi değişimi 287 (sol 252, sağ 13, dönüş tipi 8, return 14); `ke3` geri alınan dosya 4 (`yakinsamadi`; dördü `acik`'ta da geri alınıyor).
- **Bayt görünümü (S ∉) hiçbir yeni derlenen işleve girmedi:** görünüm 33 birimde var, hiçbiri derlenmiyor. Bu kuralın kanıtı yalnız UBSan'lı anlam sınaması (`test_bayt_anlami_clang_ile_calistirilir`, 21 (O, S) × 3 kullanım, -O0 / -O2).

### Bayrak kapalı ve `acik` eşitliği (F8; `ozet/agac_kiyas_{acik,kapali}_main_son.json`)

- `acik`, bu dalın son kodu ↔ main kodu (`yeniden_ke2`, 11:27): **8 / 8 ikili dosya dosya eşit** (139 … 4 074 dosya); tek fark `geri_kurma.json` `modul_surumleri` (`bildirim.py`, `birim.py`, `donusum.py`, `kismi_erisim.py` sha256).
- `kapali` (`geri_kurma = donusum`, kısmi yok), bu dalın kodu ↔ main kodu (`KE3/kod_main`: kod klonu + `git show main:` ile 4 ürün dosyası ve ölçüm betiği): **8 / 8 eşit**, tek fark aynı `modul_surumleri`.
- `geri_kurma = kapali` (öntanım) iken adım hiç çalışmıyor (kod yolu değişmedi); S8 tabanı `s8_taban_e5205d18` ile ayrı Ghidra koşusu yapılmadı.

### K2 (`ozet/k2_debian__zstd.json` imza `467b52c23d3620f6`, `ozet/k2_mac__tmux.json` imza `7bc13474f516038f`)

Örneklem: `acik2` kolunda derlenen, `kapali` kolda derlenmeyen bütün işlevler (`kismi_erisim_olc.py aday`, kapalı kol = Ghidra'sız yeniden oynatma, `donusum` kipi): **8** (zstd 4 = K-E3'ün kazancı; mac/tmux 4 = K-E'ninki). Hepsi K2 profiliyle derlendi. **≥ 30 tutmadı** (ön kayıt F5: TAHMİN 4–9). N1 koşulmadı (gönderim istemiyor; `aday`'ın ürettiği 8 N1 mutantı K2 girdisinden çıkarıldı).

| İşlev | hüküm | ayrıntı | çeviriyle bağı |
|---|---|---|---|
| zstd `FUN_001b05a0` (dizi dönüşü) | **fark_yok** | 128 girdi; a / b komut ve dal kapsamı 1,0 | — |
| zstd `FUN_001dc940` (dizi dönüşü) | **fark_yok** | 98 girdi; kapsam 1,0 | — |
| zstd `FUN_0011962c` (dizi dönüşü) | hükümsüz | yerleştirme: hedef içeriği çıkarılamadı | — |
| zstd `FUN_0011c24c` (dizi ataması) | `fark_var` | kanal a, girdi 20, olay 1: aday `__fprintf_chk` çağırıyor ↔ özgün dönüyor; arayüz b `0x11962c` çağrısında `x4,x5` | **yok (koddan çıkarsandı):** özgün `ldr w5,[x4]`'ü çağrıdan önce yükleyip `bl`'den sonra `cmp w5,w1`'de kullanıyor (GCC, `FUN_0011962c`'nin x5'e dokunmadığını biliyor). K2'nin çağrı modeli her çağrıdan sonra x2–x17'yi bozuyor (`oykun.py` 135 `BOZULAN_X`, 467–474 `cagri_etkisi`); x0 / x1'i iki tarafta aynı değerle yazıyor. Aday değeri çağrıda korunan `w20`'de tutuyor. Fark özgünün ABI dışı yazmaç varsayımından; çevrilen okumalar (x0, w1, x1 >> 32) özgünle aynı (nesne kodu, aşağıda) |
| mac/tmux `FUN_1000a6368` | hükümsüz | adım bütçesi | KE2 ile aynı |
| mac/tmux `FUN_10002a218` | `fark_var_arayuz` | kanal b | KE2 ile aynı |
| mac/tmux `FUN_10005fce4` | `fark_var` | kanal a | **yok (kanıtlı, KE2):** çevrilmiş 3 geçişin ofseti değişince `__text` aynı |
| mac/tmux `FUN_10006ad8c` | `fark_var_arayuz` | kanal b | KE2 ile aynı |

- **Çeviriye bağlı yeni `fark_var`: 0.** mac/tmux'un 4 işlevi `acik2`'de `acik`'takiyle aynı metin: K2 imzası KE2'ninkiyle birebir (`7bc13474f516038f`).
- **Dizi dönüşünün davranış kanıtı:** iki dizi dönen işlev (`FUN_001b05a0`, `FUN_001dc940`) 226 girdide `fark_yok`. K2 dönüşte x0, x0_32, x1, x1_32, v0 … değerlerini karşılaştırıyor (`oykun.py` 491, 508–509 `donus_kayitlari`; kanal d); iki işlevde arayüz farkı da 0: `unsigned __int128` dönüşü x0:x1'i özgünle aynı dolduruyor.

### Nesne kodu (zstd'nin 4 yeni işlevi; `ozet/nesne/`, üçüncü taraf: commit'lenmez)

Aday: ürünün derleme komutu + K2 profili (`-O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline`) + `-g`. Özgün: `objdump` (Ghidra adresi − 0x100000).
- **`FUN_001b05a0`** (dönüş 16 bayt): 4 dönüş yolunun 4'ünde (x0, x1) özgünle aynı değer: len = 100 → (0, 0x1f_0000000a); len = 0x3ed → (0, 0x2_0000_0000_0400); 1000 ≤ len ≤ 0x3ec → (0, 1 << 32); öbürü → (−40, 0). Özgün `x1`'i `bfxil`/`bfi` ile, aday `mov`/`movk` ile kuruyor.
- **`FUN_001dc940`**: özgün `ldr w1,[x0,#0x18]; cbnz …abort; ldp x0,x1,[x0]; ret`; aday `ldr w8,[x0,#0x18]; cbz …; ldp x0,x1,[x0]; ret` (öbür dal `bl` abort). Aynı.
- **`FUN_0011962c`**: dönüş yolları `x0 = uVar1`, `x1 = uVar4 | uVar3 << 32` (özgün `bfxil x1,x3` + `bfi x1,x2,#32`; aday `orr x1,x8,x9,lsl #32`); denetlenen 4 yol aynı.
- **`FUN_0011c24c`** (çağıran): her `bl FUN_0011962c`'den sonra özgün `cmn x0,#0x78` / `cmp w5,w1` / `asr x1,x1,#32` + `cmp`; aday `cmn x0,#0x78` / `cmp w20,w1` / `lsr x8,x1,#32` + `cmp`. Okunan dönüş baytları ([0,8) x0; [8,12) w1; [12,16) x1 >> 32) aynı; `asr` ↔ `lsr` ardından 32 bitlik karşılaştırmada aynı sonucu verir.
- **Eşleşmeyen 0** (F6).

## Ön kayıt: tutan / tutmayan (F1–F9; `K-E3_on_kayit.md`, `5d9b09fe`)

| Kod | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| F1 | KE2 kolu 2 873 (± 0) → `acik2` 2 873–2 878 | yeniden oynatma **2 873 → 2 877**; gerçek ürün koşusu (Ghidra, `s8_ACIK2b`, kod `a377152b`) **2 873 → 2 877**, aynı 4 dosya; gerçek ↔ yeniden oynatma `geri_kurma/` ağacı 7 / 8 ikili dosya dosya eşit (zstd'de tek birim farklı: `FUN_001063c0.c`, Ghidra'nın decompile çıktısı tabandan farklı; aşağıda) | tuttu |
| F2 | düşen 0 | **0** | tuttu |
| F3 | dizi dönen 96 → 0–10; dizi ataması 263 → 0–80; S ∉ üye erişimi 105 → 0–20 | 96 → **14**; 263 → **81**; 105 → **3** | **kısmen**: S ∉ tuttu; dizi dönen tutmadı (kalan 14 hata htop'un q0 dönüşlü iki işlevi: ön kayıttan sonra bulunan ABI ayrımıyla bilerek çevrilmiyor); dizi ataması 1 hatayla tutmadı (sol yanı `*(T (*) [16])(…)` olan saklamalar kural dışı) |
| F4 | ölçüm kolu ürünle aynı kazanılan dosyalar (± 1) | `kol2` 2 869 → 2 877, ürünle aynı 8 dosya | tuttu |
| F5 | K2 ≥ 30 tutmayacak (TAHMİN 4–9); çeviriye bağlı yeni `fark_var` 0 | örneklem **8** (hepsi); çeviriye bağlı yeni `fark_var` **0** (`FUN_0011c24c`'ninki K2'nin çağrı modelinin x5'i bozmasından, koddan çıkarsandı) | tuttu (≥ 30 öngörüldüğü gibi tutmadı) |
| F6 | nesne kodunda eşleşmeyen 0 | zstd'nin 4 yeni işlevinde **0** | tuttu |
| F7 | ad hattı 0 / 0 / 0 | işlev adı değişen **0**; yapısal kaydı / adı değişti / düştü / eklendi **0 / 0 / 0 / 0**, kayan 0 (korundu 23 132, belirsiz 15 500); doğruluk (Debian 7 ikili, DIE başına) gevşek 596 doğru / 7 414 yanlış, tam 230 / 7 780, iki kolda aynı; doğru → yanlış **0**, yeni kanal 0 | tuttu |
| F8 | `kapali` ve `acik` main koduyla bayt eşit | iki kipte 8 / 8 dosya dosya eşit; tek fark `modul_surumleri`; gerçek koşunun Ghidra çıktısı ↔ S8 tabanı (`s8_esitlik`): 5 / 8 ikili tam eşit; debian/tmux, zstd, mac/tmux'ta BSim alanları (B zincirinin ayrı önbelleği ve koşu sırası); zstd'de ayrıca `.c` 1 / 1 444 (`FUN_001063c0`: iki yerelin `local_180` parçalarına atanma sırası) ve ad haritası 2 / 3. İkisi de decompile aşamasında, bu paketin kodu çalışmadan önce | tuttu |
| F9 | `ke3` ≥ 10 mutant hepsi ölür; `ke` 34 / 34 | `ke3` **19 / 19** (ilk koşuda 18 / 19; sınama genişletildi), `ke` **34 / 34**; bayatlayan `find` 7 düzeltildi (`ke`), 188 mutantta tekil | tuttu |

## Öntanım önerisi

**`kapali` kalsın; `acik2` açılmaya hazır ama kazancı küçük.**
- S8'de `acik` → `acik2` +4 dosya (2 873 → 2 877), düşen 0, bayrak kapalıyken ve `acik`'ta çıktı main'inkiyle aynı.
- Davranış kanıtı: dizi dönen iki işlev K2'de 226 girdide `fark_yok`; nesne kodunda dönüş yazmaçları (x0, x1) dört işlevde özgünle aynı. Ama K2 örneklemi yine 8 işlev: ≥ 30 bu sınıflarla ulaşılamıyor.
- Geçişli dosyaların ilk hatası artık büyük ölçüde `cagri_tip` (111) ve `deger_tip_uyusmazligi` (88); NEON işleçleri bildirimsiz (`eksik_bildirim_islev`). K2 örneklemini büyütecek sonraki iş bunlar.
- `acik` yerine `acik2` öntanım adayı olur (`acik2` ⊇ `acik`, birim başına `acik`'tan kötü olamaz: geri alma sırası).

## Kalan

1. **Dizi ataması: kalan 81 hata** (`ozet/atama_ke3b.json`). 13'ü `acik2`'de geri alınan 3 zstd biriminde (`yakinsamadi`; `FUN_0012ae2c`, `FUN_0012aeac`, `FUN_0012b070`). Kalan 68'in çoğu sol yanı ad olmayan biçim: `*(uint8_t (*) [16])(ifade) = …` (belleğe 16 bayt saklama). Kural yalnız ad sol yanını çeviriyor.
2. **q0 dönüşlü dizi işlevleri** (htop 2 işlev): doğru C tipi 16 baytlık vektör (`vector_size(16)`; AAPCS64'te v0'da döner). Ama gövdedeki `result._0_8_ = accumulator` (double) K-E'nin tamsayı görünümüyle değer dönüşümü yapıyor (bit kopyası değil): önce K-E'nin kayan noktalı sağ yan anlamı çözülmeli.
3. **Bayt görünümünün (S ∉) davranış kanıtı yalnız anlam sınamasında:** S8'de bu görünümü taşıyan 33 birimin hiçbiri derlenmiyor.
4. **AAPCS64 belgesinin kendisi okunmadı** (çevrimdışı yok); ABI gerekçesi Ghidra'nın cspec'i, özgün ikilinin komutları ve yerel clang'ın kod üretimiyle.

## Sapmalar

- **Hüküm 2, 3, 4 tek commit.** Üç kural aynı bayrak değerini (`acik2`), aynı dönüşüm katmanı çağrısını (`turlu_donustur(ke3=)`) ve aynı geri alma sırasını paylaşıyor; ayrı commit'lere bölmek ara durumda yarım bayrak bırakırdı. Sınamalar kural başına ayrı (`test_bayt_*`, `test_dizi_donus_*`, `test_dizi_cevir_*`).
- **Gerçek S8 koşusu yalnız `acik2` kolunda.** KE2 kolu (`acik`) bu dalın koduyla Ghidra'sız yeniden oynatıldı; sayıları KE2'nin gerçek koşusuyla birebir (2 873, 749, 21 023, 3 816 / 3 711). GK-M2 M10 ve KE2'nin 4 074 / 4 074 dosya eşitliği yeniden oynatma = gerçek koşu diyor; `acik2` için de gerçek koşunun `geri_kurma/` ağacı yeniden oynatmayla karşılaştırılacak.
- **Ürün ağacı = bu worktree** (ORTAK §6 izin veriyor; künyedeki `isci_koku` worktree'yi gösteriyor). Gerçek koşu sürerken `karadul/` değişmedi; mutasyon ayrı bir kod klonunda (`KE3/kod_mut`) koşuldu.
- **İlk gerçek koşu durduruldu.** `s8_ACIK2` (`9db041b6`) cat, sort, tree bittikten sonra 11:55'te durduruldu: q0 bulgusu kod değişikliği gerektirdi. Sonuçları kullanılmadı.
- **Gerçek koşu iki zincirde.** Ghidra kuyruğu doluydu (4 paket). Sort'un kuyruk sırası korunarak zincir A (sort, tree, sqlite3, htop) ve zincir B (mac/tmux, zstd, debian/tmux) olarak sürdü. B'nin BSim önbelleği ayrı (`cacheB`); bu yüzden `s8_esitlik`'te üç ikilide BSim alanları farklı (ORTAK §5).
- **Ön kayıttan sonra kural değişti** (`a377152b`, q0 dönüşü). Eşik ve beklentiler değişmedi; F3'ün "dizi dönen 0–10" beklentisi bu yüzden tutmadı (bilerek çevrilmeyen 14 hata).
- **K4P / K5P ayrı ölçülmedi** (yukarıda "Sonuçlar"). İlk satırın iki sayısı: ürünün kendi çıktısı (gerçek koşu) ve ölçüm kolu (`kol2`).

## Ara sonuçlar (yeniden oynatma, S8; `ozet/kiyas_ke3a.json`)

| İkili | derlenen KE2 → `acik2` | `uye_erisimi_tip` | hata | dizi değişimi (sol / sağ / dönüş / return) | kazanılan |
|---|---|---|---|---|---|
| cat | 59 → 59 | 2 → 2 | 302 → 302 | — | — |
| sort | 125 → 125 | 18 → 16 | 1 347 → 1 344 | 4 / 0 / 0 / 0 | — |
| tree | 68 → 68 | 31 → 31 | 367 → 367 | — | — |
| sqlite3 | 118 → 118 | 105 → 96 | 3 307 → 3 287 | 12 / 0 / 0 / 0 | — |
| htop | 221 → **222** | 90 → 86 | 2 098 → 2 058 | 35 / 9 / 2 / 2 | `sumPositiveValues` |
| debian/tmux | 636 → 636 | 154 → 139 | 5 975 → 5 941 | 6 / 0 / 3 / 6 | — |
| zstd | 538 → **542** | 192 → 139 | 3 322 → 3 207 | 167 / 3 / 4 / 7 | `FUN_0011c24c`, `FUN_0011962c`, `FUN_001dc940`, `FUN_001b05a0` |
| mac/tmux | 1 108 → 1 108 | 157 → 138 | 4 305 → 4 275 | 28 / 1 / 1 / 1 | — |
| **Toplam** | **2 873 → 2 878** | **749 → 647** | **21 023 → 20 781** | 252 / 13 / 10 / 16 | **5**; düşen **0** |

- Kısmi geçiş: çevrilen 3 711 → 3 813 (S ∉ geçişlerinden 102'si; kalan 3'ü adres alan ya da `__int128`'siz). `ke3` geri alınan dosya 4 (`yakinsamadi`; bunlar `acik`'ta da geri alınıyor).
- Sınıf hataları (aday dosyalar; `ozet/say_ke3a.json`): dizi dönen bildirim / tanım **96 → 0**; dizi ataması **263 → 81**; S ∉ geçiş satırındaki üye erişimi **105 → 3**. Kalan 81 dizi atamasının çoğu sol yanı `*(uint8_t (*) [16])(ifade) = …` (belleğe 16 bayt saklama; kural yalnız ad sol yanını çeviriyor) ve `acik2`'de geri alınan birimler.
- Ön kayıt §1'in "üst sınır 1" sayısı kaskadı görmüyordu: dizi dönen işlevlerin kendi dosyaları (`FUN_0011962c`, `FUN_001dc940`, `FUN_001b05a0`, `sumPositiveValues`) da geçti.

## Kapanış (12:41)

**Yama:** `docs/arge/2026-11-23_dalga1/yamalar/KE3__config.py.patch` (yalnız `analysis.geri_kurma_kismi` yorumuna `acik2`; alan `str`, değer kodda `donusum.KISMI_DEGERLERI`). `git apply --check` geçiyor, ağaca uygulanmadı. Kod alanı `getattr(…, "kapali")` ile okuyor; alan yokken ve varken sınanıyor (KE2'nin sınamaları).

**Sınama ve mutasyon:**
- `tests/test_ke3_dizi_bayt.py` 16 / 16 (yeni). Var olan sınamalarda değişiklik yok (bayatlayan sınama yok).
- Mutasyon `ke3` 19 / 19 (yeni), `ke` 34 / 34. `mutation_specs_ke.json`'da bayatlayan 7 `find` düzeltildi. Bu paketin dört dosyasına bakan 188 mutantın `find`'ı tekil; başka paketin mutantına dokunulmadı.
- Tam takım (yamasız, `19c66558`) 14 360 / 76 / 0.

**Commit'ler (taban `0555341b`):** `b2cc7078` ilerleme dosyası; `5d9b09fe` ön kayıt; `9db041b6` ürün (acik2); `ed2a5649` belge + mutasyon tanımı; `53c0b532` bayat `find`; `a377152b` düzeltme (x0:x1 kanıtı); `98a44ae3` belge (q0 bulgusu); `19c66558` ölçüm (`kol2`); `23f4629d` sınama (q0 ürün sınaması); `04b56175`, `955af028`, `5d0738a1`, `872354a8` ve bu commit: belge.

**Ayak izi:**
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/KE3/`: yalnız `ozet/` kaldı, 10 MB. İçinde özet JSON / JSONL / MD, günlükler, `betikler/`, `abi/` ve `nesne/` (özgün ve aday disassembly'leri; üçüncü taraf ikiliden, commit'lenmez).
- Silinen ara ürün (12:40, tek deneme, başarılı): gerçek koşular `s8_ACIK2` (durdurulan) ve `s8_ACIK2b`; yeniden oynatmalar `yeniden_ke2`, `yeniden_ke3a`, `yeniden_ke3b`, `yeniden_kapali`, `yeniden_kapali_main`, `yeniden_acik_son`; `kol2`, `k2nesne`, `nesne`, `deneme`; kod klonları `kod_main`, `kod_mut`; ad bağı dökümleri `ad/` (`bag_*.json` 30 MB; özetleri `ozet/ad/`'da).
- `diskutil` "Volume Used": başta 697,6 GB → silmeden önce 706,0 GB (makinedeki öbür paketler dahil) → silmeden sonra 703,9 GB.
- Ürün ağacı kurulmadı (ürün bu worktree'den koşuldu).
- Worktree'de yedi veri bağı (`vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) izlenmeyen dosya olarak bırakıldı.
- Arka planda açık süreç yok; kuyrukta KE3 bileti yok.

## PAKET BİTTİ
