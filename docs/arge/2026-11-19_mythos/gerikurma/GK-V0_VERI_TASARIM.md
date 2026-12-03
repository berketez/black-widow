# GK-V0 — veri bölümlerinin taşınması: tasarım (PLAN G-1; A-41, A-42, A-46, A-50)

**Durum (2026-12-03 09:5x): bütün bölümler yazıldı.** Bu belge bir plandır; ürün kodu yazılmadı. Sayıların hepsi bugünkü S8 ürün tabanında (`ANA/s8_taban_716ae688`, main `716ae688`) ölçüldü; ölçülmeyen her şey "ölçülmedi", tahminler "TAHMİN" etiketli. Ölçüm aracı `scripts/arge/gerikurma/veri_tasima_yokla.py` (ürün dışı), ön kayıt `GK-V0_on_kayit.md` (`0f23e160`, ek `2437c768`), ilerleme `GK-V0.md`, ham özetler `~/karadul_olcum/runs/dalga1-2026-11-23/GKV0/ozet/`.

## 0. Özet

**Sorun.** Çıktı bugün yalnız kod taşıyor. Kod `DAT_…` / `PTR_…` adlarına başvuruyor ama bu adların tanımı yok. S8'de derlenen 1 913 birimde çözülmeyen 677 adın 192'si adresli veri adı.

**Karar (tek cümle).** Özgün ikilinin her veri bölümü, baytları ve işaretçi yuvalarıyla, TEK C nesnesi olarak yazılır; koddaki adresli adlar o nesnenin içine birleştirici takma adıyla bağlanır.

**Neden bu.** Koddaki 2 455 veri adresinin 1 651'inin (%67) tipi dökümde `tanimsiz`; boyu yazılı olanlarda boy nesnenin değil ilk öğenin boyu. Nesne sınırı bilinmeden ad başına ayrı dizi yazmak yanlış olur. Bölüm nesnesi sınır bilgisi istemez ve bayt bayt denetlenebilir.

**Küçük sınama tuttu (önce `cat`, sonra S8'in tamamı; hiçbir şey çalıştırılmadı).**

| Ölçüt | `cat` | S8 (8 ikili) |
|---|---|---|
| Veri birimi derlenir (`clang -c`) | evet | 8 / 8 |
| Yuva dışı bayt, özgünle eşit | 3 871 / 3 871 | 724 879 / 724 879 |
| İşaretçi sözcüğü, hedefi özgünle eşit | 37 / 37 | 13 481 / 13 481 |
| Koddaki ad, ofseti özgünle eşit | 65 / 65 | 2 473 / 2 473 (kalan 3 ad kod bölümünde ya da bölüm dışında) |
| Çözülmeyen adresli veri adı, önce → sonra | 21 → 0 | 192 → 0 |
| Veri biriminin getirdiği yeni tanımsız ad | 0 | 1 226 (adresi veride duran ama henüz derlenmeyen işlevler ve Mach-O içe aktarımları) |

(`cat` satırı son biçimle; ön kayıttaki ilk biçimin sayıları §2'de.)

**Bu ne DEĞİLDİR.** Bağlanmış bir program üretilmedi ve çalıştırılmadı. Kodun veriyi doğru OKUDUĞU ölçülmedi: bugünkü K2 veriyi özgün ikiliden okuyor (§4 c). ELF'te bağlayıcı yok; bağlama yalnız Mach-O'da `ld -r` ile sınandı.

**Sonraki adım.** Sekiz dilim (§5). İlk ikisi Opus işi ve `headless.py`'ye dokunmuyor: GK-V1 (saf modül), GK-V2 (ürüne bağlama). Gönderim taslakları `docs/arge/2026-11-23_dalga1/gonderim/taslak_GKV1.md`, `taslak_GKV2.md`.

**Berke'ye bir soru var** (§9): geri kurulmuş programı korumalı kabukta çalıştırmak A-49'un içinde mi?

## 1. Envanter (S8; ölçüm)

Yöntem: adlar ürün çıktısının decompile metninden (`out/src/src/**/*.c`, yorumlar atılarak); bölümler ve yeniden yerleştirme kayıtları özgün ikiliden `lief` 0.17.6 ile; döküm `static/ghidra_data.json`. Tür adları `lief`'in yazdığı gibidir (ELF: `AARCH64_RELATIVE`, `AARCH64_GLOB_DAT`, `AARCH64_JUMP_SLOT`; Mach-O: zincirli düzeltmenin yeniden konumlama ve bağlama kayıtları). "Yuva" = yeniden yerleştirme kaydı olan 8 baytlık sözcük. Çıktı `ozet/envanter.json`, `ozet/envanter_tablo.txt`.

### 1.1 Kodun başvurduğu veri adresleri

| İkili | ad / ayrı adres | salt okunur | yazılabilir | yüklemeden sonra salt okunur | sıfır (BSS) | GOT yuvası | dökümde `isaretci` | dökümde `tanimsiz` | dökümde yok | boyu yazılı | ilk sözcüğü yuva |
|---|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 65 / 64 | 17 | 27 | 1 | 19 | 0 | 19 | 43 | 2 | 39 | 19 |
| debian/sort | 149 / 146 | 26 | 33 | 1 | 86 | 0 | 20 | 107 | 18 | 82 | 20 |
| debian/tree | 248 / 247 | 58 | 47 | 4 | 138 | 0 | 50 | 191 | 5 | 179 | 50 |
| debian/sqlite3 | 289 / 288 | 124 | 83 | 28 | 53 | 0 | 57 | 203 | 28 | 131 | 60 |
| debian/htop | 296 / 296 | 128 | 11 | 59 | 98 | 0 | 42 | 251 | 3 | 132 | 46 |
| debian/tmux | 526 / 521 | 181 | 88 | 80 | 170 | 0 | 101 | 373 | 47 | 268 | 107 |
| debian/zstd | 193 / 193 | 136 | 21 | 5 | 31 | 0 | 14 | 163 | 16 | 68 | 17 |
| mac/tmux | 710 / 700 | 39 | 67 | 84 | 277 | 232 | 324 | 320 | 53 | 551 | 324 |
| **S8** | **2 476 / 2 455** | 709 | 377 | 262 | 872 | 232 | 627 | 1 651 | 172 | 1 450 | 643 |

- Bölüm sütunları ayrı adres sayar. Tabloda olmayan 3 adres: 2'si kod bölümünde (debian/tmux 1, mac/tmux 1), 1'i hiçbir bölümde değil (debian/tmux).
- Dökümde tipi `dizgi` olan 5 adres var (tabloda ayrı sütun yok). "Dökümde yok" 172 adresin adı decompiler'ın ürettiği `…Ram…` / `UNK_…` biçiminde (GK-VT1 notu 5); adres adın içinde.
- Ad sınıfları (ayrı ad): `DAT_` 1 573, `_DAT_` 99, `PTR_` 627, `…Ram…` 115, `UNK_` 57, `s_` 5. Aynı adres hem `X` hem `_X` yazımıyla 21 kez geçiyor.
- **Boy güvenilmez:** "boyu yazılı" 1 450 adreste boy Ghidra'nın o adresteki İLK öğesinin boyudur, nesnenin değil (GK-VT1: tree'de 111 kaydın 26'sında böyle).
- Ayrıca dökümde adresli olmayan (adlı) ve koddan başvurulan 120 kayıt var (en çok htop 64): programın adlı genel verisi. Yoklama bunlara takma ad yazmadı; ürün yazmalı (§3.6).

### 1.2 Yeniden yerleştirme yuvaları (özgün ikilide)

| İkili | yuva | hedef: program içi veri | hedef: işlev başı | hedef: içe aktarılan simge | desteklenmeyen tür |
|---|---|---|---|---|---|
| debian/cat | 118 | 41 | 4 | 73 | 0 |
| debian/sort | 229 | 83 | 5 | 141 | 0 |
| debian/tree | 494 | 378 | 44 | 72 | 0 |
| debian/sqlite3 | 889 | 477 | 160 | 252 | 0 |
| debian/htop | 1 704 | 1 211 | 301 | 192 | 0 |
| debian/tmux | 4 500 | 3 737 | 530 | 233 | 0 |
| debian/zstd | 612 | 413 | 80 | 119 | 0 |
| mac/tmux | 6 225 | 5 398 | 595 | 232 | 0 |
| **S8** | **14 771** | 11 738 | 1 719 | 1 314 | 0 |

- Hedefi kod İÇİ (işlev başı olmayan) ya da taşınmayan bir bölüm olan yuva: **0**.
- "İşlev başı" 1 719'un 14'ü kurucu / yıkıcı dizilerinde (her ELF'te 2), 1 705'i veri bölümlerinde: işlev işaretçisi tabloları.
- Tür dağılımı: `AARCH64_RELATIVE` 7 464, `AARCH64_JUMP_SLOT` 1 002, `AARCH64_GLOB_DAT` 80, Mach-O yeniden konumlama 5 993, Mach-O bağlama 232.
- **İki bağımsız okuyucu aynı sonucu veriyor:** `lief` ↔ ürünün saf okuyucusu (`karsilastir_komut.Nesne` + `goruntu.Goruntu`): 14 771 / 14 771 yuva, hedefler eşit; taşınan bölümlerin baytı (GOT yuvaları dahil) 843 159 / 843 159 eşit (`ozet/okuyucu_capraz.json`). Ürün bu yüzden yeni bağımlılık istemez.

### 1.3 Bölümler (bayt; S8 toplamı)

| Sınıf | bayt | Taşınır mı |
|---|---|---|
| salt okunur (`.rodata`, `__TEXT,__const`, `__cstring`) | 596 743 | evet |
| yüklemeden sonra salt okunur (`.data.rel.ro`, `__DATA_CONST,__const`) | 200 128 | evet |
| yazılabilir (`.data`, `__DATA,__data`) | 34 000 | evet |
| sıfır (`.bss`, `__bss`, `__common`) | 85 828 (en büyüğü 30 192) | evet (sıfır dizi) |
| GOT yuvaları (`.got`, `__got`) | 12 288 | yalnız başvuruluyorsa |
| kurucu / yıkıcı dizileri | 112 | hayır (§3.4) |
| yükleyici üst verisi (`.dynsym`, `.eh_frame`, `__unwind_info` …) | 577 974 | hayır |
| kod | 2 845 756 | hayır |
| iş parçacığı yerel verisi; ObjC / Swift / Go üst verisi | 0 (S8'de yok) | kapsam dışı (§3.4) |

### 1.4 Tasarımı etkileyen öbür sayımlar

| Olgu | S8 |
|---|---|
| Koddan başvurulan dizgi kaydı (kodda dizgi sabiti olarak yazılıyor) | 9 417 |
| Bunlardan aynı zamanda bir veri yuvasının hedefi olan (iki kopya riski, §3.3) | 668 |
| Bir veri yuvasının gösterdiği dizgi kaydı | 7 937 |
| Koddaki doğrudan adres sabiti, işaretçiye dönüştürülmüş ve taşınan bir bölüme düşen (`(T *)0x…`) | 11 ayrı değer / 26 geçiş |
| Özgünde bitişik taşınan bölüm çifti / ikinci bölümün tam başında duran ad | 11 / 7 |
| Bir bölümün tam sonunu gösteren ad (bir-sonrası) | 0 |
| Dökümde anahtar (`switch`) tablosu izi taşıyan kayıt | 57 |
| Sezgi sınaması, ELF (7 ikili): "8'e hizalı sözcüğün değeri görüntüye düşüyor" | gerçek yuva 7 256; aday 9 503; doğru 7 256; yanlış alarm 2 247 (%24); kaçan 0 |
| Aynı sezgi, Mach-O (zincirli düzeltme) | gerçek yuva 5 993; doğru 0 (yuva dosyada paketli duruyor) |

Sezgi sayısının sınırı: PIE ikilide dosyadaki değerler küçüktür (taban 0), bu yüzden küçük tamsayılar da aday olur. PIE olmayan ikilide yanlış alarm daha düşük beklenir; **ölçülmedi** (S8'de PIE olmayan ikili yok).

### 1.5 Bugünkü döküm neyi vermiyor (`headless.py` için istek listesi §7'de)

Bayt (gerek yok: ikiliden okunur); yeniden yerleştirme kaydı; nesnenin gerçek boyu; bölüm çizelgesi; dizgi sabiti başvurularının adresi; ELF'te içe aktarılan veri kümesi (7 ELF'in 7'sinde boş); anahtar tablosu işareti.

## 2. Küçük sınama

### 2.1 Ön kaydın hükmü (`cat`; ön kayıt `0f23e160`, yuva kipi `hepsi`)

| | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| B0 | derlenir; ilk denemede TAHMİN %70 | ilk denemede DERLENMEDİ: üretici, daha sonra tanımlanan bölümü gösteren yuva için ileri bildirim yazmıyordu. Düzeltmeden sonra çıkış 0 | ilk deneme **tutmadı**; nedeni üretici hatası, temsil değil |
| B1 | bayt 3 903 / 3 903 | 3 903 / 3 903 | **tuttu** |
| B2 | 5 nesne; boylar eşit; `.bss` sıfır bölümde; hizalama | 5 / 5; 5 / 5; evet; 5 / 5 | **tuttu** |
| B3 | işaretçi 116 / 116 (en az 110) | ilk ölçüm 49 / 116: doğrulayıcı, içe aktarılan adı çıktıdaki aynı adlı PLT saplamasının adresine çeviriyordu. Doğrulayıcı düzeltilince 116 / 116; taşınmayan hedef 0 | **tuttu** (doğrulayıcı hatası kayıtta) |
| B4 | takma ad 65 / 65 | 65 / 65; `/usr/bin/nm` ile bağımsız sayım 65 / 65 | **tuttu** |
| B5 | iki üretim aynı | sha256 eşit | **tuttu** |
| B6 | çözülmeyen adresli veri adı 18–25 → 0 | 21 → 0 (GK-H0 aracının "iii" sınıfı da 21) | **tuttu** |
| B7 | yeni tanımsız 40–75 | 54 | **tuttu**; ama tasarımı değiştirdi (aşağıda) |
| M1 | `mac/tmux` derlenir (TAHMİN %50) | derlendi | **tuttu** |
| M2 | takma adların hepsi eşit | 423 / 709; sıfır bölümlerdeki 286 takma adın 286'sı tanımsız kaldı | **tutmadı** → tasarım değişti |

### 2.2 Sınamanın tasarımda değiştirdiği iki şey

1. **GOT yuva bölümü öntanımda taşınmaz.** Ön kayıttaki biçim `.got`'u bütün olarak taşıyordu. Sonuç: `cat`'te toplam çözülmeyen ad 44 → 77 (veri birimi 71 içe aktarılan simgeye başvuruyor). Yeni kural: yuva bölümü yalnız koddaki bir ad ya da taşınan başka bir yuva onu gösteriyorsa taşınır. ELF'lerin 7'sinde de `.got` düşüyor; `cat`'te 44 → 23, yeni tanımsız 0. Mach-O'da kod GOT yuvalarına adla başvuruyor (232 ad), orada taşınıyor.
2. **Sıfır bölüm nesnesi açık ilk değerle yazılır** (`= {0}`). İlk değersiz dizi Mach-O'da ortak simge oluyor ve takma ad ona bağlanamıyor. Düzeltmeden sonra `mac/tmux` 709 / 709; ELF'te nesne yine sıfır dolu bölümde.

İkisi de ön kayıttan sonra yapıldı ve ayrı commit'te (`a8a7d1d8`).

### 2.3 Ek ön kaydın hükmü (S8; `2437c768`, yuva kipi `basvurulan`)

| İkili | bölüm nesnesi | bayt eşit | işaretçi eşit | takma ad eşit | birim | çözülmeyen adresli veri adı önce → sonra | toplam çözülmeyen önce → sonra | yeni tanımsız |
|---|---|---|---|---|---|---|---|---|
| debian/cat | 4 | 3 871 / 3 871 | 37 / 37 | 65 / 65 | 46 | 21 → 0 | 44 → 23 | 0 |
| debian/sort | 4 | 11 892 / 11 892 | 80 / 80 | 149 / 149 | 101 | 24 → 0 | 65 → 42 | 1 |
| debian/tree | 4 | 13 658 / 13 658 | 349 / 349 | 248 / 248 | 31 | 26 → 0 | 50 → 54 | 30 |
| debian/sqlite3 | 4 | 66 952 / 66 952 | 634 / 634 | 289 / 289 | 105 | 10 → 0 | 30 → 107 | 87 |
| debian/htop | 4 | 45 948 / 45 948 | 1 471 / 1 471 | 296 / 296 | 156 | 3 → 0 | 63 → 192 | 132 |
| debian/tmux | 4 | 170 241 / 170 241 | 4 206 / 4 206 | 524 / 524 | 442 | 32 → 0 | 135 → 434 | 331 |
| debian/zstd | 4 | 163 594 / 163 594 | 479 / 479 | 193 / 193 | 416 | 14 → 0 | 70 → 114 | 58 |
| mac/tmux | 7 | 248 723 / 248 723 | 6 225 / 6 225 | 709 / 709 | 616 | 62 → 0 | 220 → 745 | 587 |
| **S8** | 35 | **724 879 / 724 879** | **13 481 / 13 481** | **2 473 / 2 473** | 1 913 | **192 → 0** | 677 → 1 711 | 1 226 |

- E1–E6'nın hepsi **tuttu** (E3: taşınmayan hedefli yuva 0; E4: taşınan bölüm dışında kalan ad 3; E5: 192 → 0; E6: 1 226).
- "Toplam çözülmeyen" ARTIYOR: veri, adresi tablolarda duran işlevlere başvuruyor ve o işlevlerin çoğu henüz derlenmiyor (S8'de 7 127 birimin 1 913'ü derleniyor). Bu bir veri taşıma hatası değil, B1 açığının görünür olması; çaresi §3.2'deki saplama birimi.
- Mach-O'da gerçek bağlayıcı: `/usr/bin/ld -r` 616 birim + veri nesnesi → çıkış 0; birleşik nesnede tanımsız adresli veri adı 62 → 0; birleştirmeden SONRA bayt 248 723 / 248 723, işaretçi 6 225 / 6 225, takma ad 709 / 709 hâlâ eşit (`ozet/mactmux_ldr.json`). ELF'te bağlayıcı yok: **ölçülmedi**.
- **Saplama senaryosu (sayım; saplama üretilmedi):** içe aktarım taslağı olmayan her tanımsız program işlevine zayıf tuzak tanımı verilseydi S8'de 1 272 saplama gerekirdi ve toplam çözülmeyen ad 677 → 439 olurdu (kalan adresli veri adı 0; mac/tmux'ta kalan 232 = GOT'un içe aktarılan simgeleri). `ozet/saplama_sayim.json`.
- Üretilen kaynak boyu: S8 toplamı 5,3 MB (en büyüğü mac/tmux 2,0 MB); veri baytının ≈ 7 katı.
- Süre: ikili başına üretim + derleme + doğrulama 1–5 sn (yük 4–7 / 14 çekirdek; hüküm değil mertebe).

## 3. Tasarım kararları

Her soru: **karar**, gerekçe (ölçüm), reddedilen seçenek.

### 3.1 Temsil

**Karar: iki katman, tek yerleşim.**

- **Katman V-A (sadakat; ilk iki dilim).** Taşınan her bölüm tek C nesnesidir: paketlenmiş bir yapı; alanları özgün sırayla bayt koşuları (`unsigned char b[N]`) ve işaretçi yuvalarıdır (`const void *p`). Nesne özgün bölümün hizalamasıyla tanımlanır. Koddaki adlar nesnenin içine birleştirici takma adıyla bağlanır: `.set DAT_x, <bölüm nesnesi> + ofset` (Mach-O'da ayrıca `.alt_entry`). Takma adlar veri biriminde üst düzey `__asm__` bloğundadır; kod birimleri değişmez, bugünkü `extern` bildirimleriyle çalışır.
- **Katman V-B (okunurluk; sonraki dilim).** Bölüm yapısının ALANLARI tiplendirilir ve adlandırılır: bayt koşusu yerine `char s_…[N]` (dizgi), `const void *PTR_…[n]` (işaretçi tablosu), dökümdeki tip. Nesne yerinden oynamaz; ofsetler, baytlar ve takma adlar aynı kalır. Bu yüzden V-B'nin her adımı V-A'nın doğrulayıcısından (bayt eşitliği) aynen geçmek zorundadır: okunurluk kazancı davranışı değiştiremez.

**Gerekçe.**
- Nesne sınırı bilinmiyor: adreslerin %67'si `tanimsiz`, boy ilk öğenin boyu (§1.1). Bölüm nesnesi sınır istemez.
- Komşuya taşan erişim korunur: Ghidra `DAT_x + ofset` ya da `(&DAT_x)[i]` ile komşu nesneye girdiğinde (derleyicinin bölüm çapası kullandığı kodda olağan) adres aritmetiği aynı bölüm nesnesinin içinde kalır.
- Hizalama: nesne bölüm hizasıyla başlar, ofsetler korunur; iç nesnelerin hizası kendiliğinden korunur (ELF'te 28 / 28 bölüm nesnesinde ölçüldü; Mach-O'nun 7 nesnesinde hizalama ölçülmedi).
- Mekanik denetlenir: S8'de bayt, işaretçi ve ad düzeyinde %100 (§2.3).

**Reddedilen.**
- *Ad başına C dizisi* (`const unsigned char DAT_x[] = {…}`): sınır gerekir; C nesneleri arasında sıra ve bitişiklik garantisi yoktur; komşuya taşan erişim tanımsız davranış olur.
- *Dökümdeki tiple ayrı tipli nesneler:* tip yalnız 627 adreste (işaretçi) var; yanlış boy nesneyi küçültür. Tipin yeri V-B'dir (alan olarak, yerleşimi değiştirmeden).
- *Veriyi birleştirici kaynağı (`.s`) olarak yazmak:* aynı sadakati verir ama hedefe özgü sözdizimi ister ve çıktının "C projesi" niteliğini bozar. C yapısı + küçük bir `__asm__` bloğu iki biçimde de aynı üreticiyle çalıştı.

**Bilinen bedel.** Takma ad düzeneği derleyici uzantısıdır (`__asm__`, `.set`, `.alt_entry`); clang ile ELF aarch64 ve Mach-O arm64'te ölçüldü, GCC ile **ölçülmedi**. Veri birimi insan gözüyle bayt yığınıdır; okunurluk V-B'nin işidir.

### 3.2 İşaretçiler

**Karar: bir sözcük ancak yeniden yerleştirme kaydı varsa işaretçidir.** Hedef şu sırayla simgeye çevrilir:

1. İçe aktarılan simge → `extern char kv_ithal_n[] __asm__("<ham simge adı>")`; zayıfsa `weak`. Ham ad etiketle yazıldığı için Mach-O'nun `_` öneki ve C'deki yerleşik bildirimlerle çakışma sorunu doğmaz.
2. İşlev başı → işlevin çıktıdaki C adı (`function_index.json`).
3. Taşınan bir bölümün içi (ya da tam sonu) → `(const char *)&<bölüm nesnesi> + ofset`.
4. Başka her şey (kod içi adres, taşınmayan bölüm) → sözcük bayt olarak kalır, sayaç artar, veri haritasına "taşınmayan hedef" yazılır. S8'de 0.

**Gerekçe.** S8'de 14 771 yuvanın hepsi bu dört sınıftan ilk üçüne düştü, desteklenmeyen tür 0; taşınan 13 481 yuvanın 13 481'i eşit çıktı.

**Derlenmeyen işlevin adresi: saplama birimi.** Veri, henüz derlenmeyen işlevlerin adresini taşıyor (S8'de yeni tanımsız 1 226). Karar: `geri_kurma/veri/eksik_islev.c` — içe aktarım taslağı olmayan her program işlevi için ZAYIF bir tuzak tanımı (`__builtin_trap()` gövdeli). Küme derleme sonucuna bağlı değildir (ürün nesne derleyemez; A-50): birimi derlenen işlevin gerçek tanımı zayıf olanın yerine geçer. Araç denemesi (kendi yazdığım iki satırlık C; çalıştırma yok): Mach-O'da `ld -r` iki dosya sırasında da gerçek tanımı tuttu, zayıf olanı attı (çıkış 0); ELF'te nesne zayıf türü taşıyor (`nm`: `W`), bağlama **ölçülmedi** (bağlayıcı yok). Saplama "işlev var" demek değildir: saplamada KALAN işlev sayısı her raporda ayrı satırdır ve B2 hükmünde "saplamalı" diye yazılır. Reddedilen: işlev başvurusunu zayıf tanımsız bırakmak (bağlanır ama adres sessizce 0 olur).

**Kayıt yoksa (statik, PIE olmayan ikili): sezgi öntanımda KAPALI.** Ölçüm (§1.4): sezgi ELF'te hiç kaçırmadı ama her dört adaydan biri yanlış alarm; yanlış alarm bir tamsayıyı adrese çevirir ve veriyi bozar. Kural:
- Kayıtsız ikilide veri taşıma "kısmi" damgası alır.
- Bir sözcük ancak İKİ bağımsız kanıtla işaretçi sayılır: (i) değeri bir işlev başı ya da döküm kaydının başı; (ii) Ghidra o adreste işaretçi tipi tanımlamış ya da kod o sözcüğü yükleyip dolaylı çağrıda / erişimde kullanıyor.
- Veri → veri işaretçileri için yedek: veri bölümlerini özgün adreslerine sabitlemek (PIE olmayan ikili zaten sabit adreste yüklenir; §3.7). Bu kip ELF bağlayıcısı ister: bu makinede yok.
- S8'de böyle ikili yok: kuralın isabeti **ölçülmedi**; ayrı dilim (GK-V8), önce küçük sınama.

**Anahtar (`switch`) tabloları.** AArch64'te göreli ofsetli tablolar yeniden yerleştirme kaydı taşımaz. Decompiler `switch`'i geri kurduğunda derleyici kendi tablosunu üretir; özgün tablo baytları bölüm nesnesinde ölü veri olarak kalır (zararsız). Decompiler dolaylı atlamayı çözemediyse o işlev zaten derlenmiyor ya da K2'de düşüyor; özgün tablo yeni kodda geçersizdir. Karar: tablo taşınır (bayt olarak) ama KULLANILAMAZ sayılır; onu dolaylı atlamayla kullanan işlev "veri taşımayla onarılamaz" sınıfıdır. Böyle işlev sayısı **ölçülmedi** (dilim GK-V3'ün sayımı).

### 3.3 Dizgiler

**Karar: dizgiler bölüm nesnesinin baytı olarak, özgün sırayla taşınır.** Birleştirilmiş dizgiler, kuyruk paylaşımı ve dizginin ortasına giren başvurular bayt eşitliğiyle kendiliğinden korunur.

**Bilinen fark: iki kopya.** Ghidra kodda dizgiyi sabit olarak yazıyor (`"…"`); derleyici bu sabit için birimin içinde ayrı bir kopya üretir. İçerik aynı, ADRES farklı. Aynı dizginin adresine hem koddan hem veriden ulaşan ve iki adresi KARŞILAŞTIRAN kod bozulur. Risk kümesi: koddan başvurulan 9 417 dizgi kaydının 668'i aynı zamanda bir veri yuvasının hedefi.

**Çare (dilim GK-V4):** kod tarafındaki dizgi sabiti adresli başvuruya çevrilir (`s_…_<adres>` takma adı), yalnız metin ↔ adres eşlemesi tekilse. Bunun için decompile çıktısındaki sabitin adresi gerekir; bugün çıktıda yok → `headless.py` isteği (§7 madde 4). Decompile metnine dokunduğu için ad hattı kapısı (PLAN I-2) geçerlidir.

**Reddedilen:** dizgileri bölümden çıkarıp ayrı C dizgi sabitleri olarak tanımlamak (kuyruk paylaşımı, komşu ofset aritmetiği ve bayt eşitliği bozulur).

### 3.4 BSS, salt okunurluk, özel bölümler

| Konu | Karar | Gerekçe / sınır |
|---|---|---|
| Sıfır bölümler (`.bss`, `__bss`, `__common`) | Aynı boyda sıfır dizi, açık ilk değerle; takma adlar aynı düzenekle | ELF'te nesne sıfır dolu bölümde (7 / 7), Mach-O'da da (2 / 2); Mach-O'da ilk değersiz yazılınca takma ad bağlanmıyor (286 / 286), açık ilk değerle 709 / 709 |
| Yüklemeden sonra salt okunur (`.data.rel.ro`, `__DATA_CONST`) | Yazılabilir nesne olarak taşınır; salt okunurluk korunmaz | Davranış farkı yalnız HATALI yazmada: özgün çöker, geri kurulan sessizce yazar. Bölüm özniteliğiyle korunabilir: dilim GK-V5, ölçülerek |
| Salt okunur (`.rodata`, `__TEXT,__const`) | `const` nesne | derleyici salt okunur bölüme koyuyor (ölçüldü: `.rodata`) |
| İş parçacığı yerel verisi | Kapsam dışı; görülürse veri taşıma "kısmi" olur, sayılır | S8'de yok; takma ad iş parçacığı yerel simge türü ister (ayrı tasarım) |
| Kurucu / yıkıcı dizileri (`.init_array`, `__mod_init_func`) | Dizi taşınmaz. Derleyici çalışma zamanının girdileri yeni bağlamada kendiliğinden gelir; programın kendi kurucusu varsa `__attribute__((constructor))` sarmalayıcı | S8'de her ELF'te 2 yuva; hangisinin çalışma zamanına ait olduğu **ölçülmedi** (dilim GK-V5: işlev adı ve gövde kalıbıyla) |
| İstisna / geri sarma tabloları (`.eh_frame`, `__unwind_info`) | Taşınmaz; derleyici yeniden üretir | C'de gerekmez; C++ GK-L |
| ObjC / Swift / Go üst veri bölümleri | Kapsam dışı; bu bölümler taşınmaz, içlerini gösteren yuva "taşınmayan hedef" sayılır | GK-L (dil paketi). S8'de yok |
| Kod bölümüne gömülü veri | Taşınmaz | S8'de 2 ad; "taşınamaz (bu tasarımda)" sınıfı |

### 3.5 İçe aktarılan veri ve GOT

- **GOT yuvası:** kod ona adla başvuruyorsa (Mach-O: `PTR_<simge>_<adres>`, 232 ad) işaretçi nesnesi olarak taşınır; değeri içe aktarılan simgenin adresidir. Başvurulmuyorsa taşınmaz; bağlayıcı kendi GOT'unu üretir (ELF: 7 / 7).
- **İçe aktarılan veri (`stdout`, `stderr`, `environ`, `__stack_chk_guard`):** veri birimi bunları TANIMLAMAZ; tanım kitaplıktadır. Tip GK-VT3'ün tablosundan gelir (önsöz). ELF'te kod bu veriye `_stderr` yazımıyla erişiyor; adın `stderr`'e çevrilmesi PLAN E-2'nin (GK-EÖ1) işidir, veri taşımanın değil. E-2 yapılmadan B2'de "`_` + içe aktarılan veri" sınıfı kalır (GK-VT3: 6 ad / 70 başvuru).
- **Zayıf simgeler** (`__gmon_start__` …): `weak` bildirim (`lief`'in bağlama alanından).
- **Kopya yeniden yerleştirmesi:** S8'de görülmedi (desteklenmeyen tür 0). Görülürse o veri program bölümünde (BSS) durur ve bölüm nesnesiyle taşınır; ad eşlemesi ayrıca gerekir: **ölçülmedi**.

### 3.6 Adlandırma ve çıktı ağacı

```
geri_kurma/veri/veri.c            bölüm nesneleri + takma adlar (tek birim)
geri_kurma/veri/eksik_islev.c     zayıf tuzak saplamaları (§3.2)
geri_kurma/veri/veri_haritasi.json  ad → bölüm, ofset, kaynak; sayaçlar; taşınmayanlar
geri_kurma/compile_commands.json  iki yeni kayıt
```

- **Tek tanım kuralı:** adresli her adın tek tanımı `veri.c`'deki takma addır; kod birimleri yalnız bildirir (bugünkü önsöz). Ölçüm: birimler + veri nesnesinde çift tanım 0 (`nm`).
- **`_DAT_x` ↔ `DAT_x`:** aynı ofsete iki takma ad; aynı nesne oldukları yapım gereği doğrudur (S8'de 21 adres).
- **Takma ad kümesi:** (koddaki adresli adlar) ∪ (dökümde koddan başvurulan, taşınan bölümdeki kayıtların adı; adlı genel veri dahil, S8'de 120). Belirlenimci sıra: ada göre.
- **Bölüm nesnesi adı:** `kv_<bölüm>_<adres>` (yoklamadaki biçim; son biçim GK-V1'in).
- **Sahiplik:** veri birimi `geri_kurma` adımının çıktısıdır; `src/` ağacına hiçbir şey yazılmaz (GK-M1'in ilkesi).
- **Bayrak:** ayrı alan öneriyorum: `analysis.geri_kurma_veri = "kapali" | "bolum"`, yalnız `geri_kurma != "kapali"` iken etkili. `geri_kurma`'ya yeni değer eklemek GK-M2'nin (dönüşüm) değerleriyle çarpışır. `config.py` yamayla (A-19); karar ana oturumun.

### 3.7 Yerleşim sadakati

**Karar: bölüm İÇİ düzen korunur (yapım gereği); bölümler ARASI uzaklık ve özgün adresler korunmaz.**

Gerekçe: PIE ikilide mutlak adres yalnız yeniden yerleştirme kaydıyla taşınır ve hepsi simgeye çevrildi. Kod adresleri zaten korunamaz (yeniden derlenen kodun boyu değişir).

Adres düzenine bağımlı olabilecek kod ve saptaması:

| Bağımlılık | Saptama (mekanik) | S8 | Çare |
|---|---|---|---|
| Koddaki doğrudan adres sabiti (`(T *)0x…`) | metin taraması: işaretçiye dönüştürülen onaltılık sabit, taşınan bölüme düşüyor | 11 değer / 26 geçiş | sabit `(T *)((char *)&<bölüm nesnesi> + ofset)` ifadesine çevrilir (GK-V3) |
| Bitişik bölüm sınırı: önceki bölümün bir-sonrası adresi = sonraki bölümün başı | bölüm çizelgesi + ad adresi | 11 çift / 7 ad | **yerleşim grubu:** özgünde bitişik taşınan bölümler tek nesnede birleştirilir (sıfır kısım açık sıfır; S8'de en büyük sıfır bölüm 30 192 bayt). Sıfır bölüm 1 MiB'ı geçerse birleştirilmez, adlar raporlanır (GK-V3) |
| Farklı bölümlerdeki iki adın farkı / sıralama karşılaştırması | metin taraması: iki adresli adın çıkarma ya da `<` ifadesi | **ölçülmedi** | sayılır; yerleşim grubu çoğunu kapsar (GK-V3) |
| Sayfa hizasına / adresin alt bitlerine bağımlı kod | saptanamıyor | **ölçülmedi** | bilinen sınır |

**Reddedilen (öntanım olarak): özgün adrese sabitleme** (bağlayıcı betiği / bölüm adresi seçenekleri). Yalnız kayıtsız ikili için yedek kiptir (§3.2); ELF bağlayıcısı gerektirir.

## 4. Doğrulayıcı

| | Ölçüt | Nasıl ölçülür | Bugünkü sayı | Hangi dilimin kabulü |
|---|---|---|---|---|
| (a) | Bayt + işaretçi + ad eşitliği: derlenen veri nesnesi ↔ özgün ikilinin aynı adres aralığı | Nesne bağımsız okuyucuyla okunur (ELF `lief`, Mach-O `lief` + `/usr/bin/otool -rv`; ad için ayrıca `/usr/bin/nm`). İşaretçi sözcüğü simge düzeyinde: nesnedeki (simge + ek) özgün adrese geri çevrilir | S8 724 879 / 724 879; 13 481 / 13 481; 2 473 / 2 473 | **GK-V1** (saf modülün çıktısı yoklamayla aynı sayıları vermeli); V-B dahil sonraki her dilimde değişmez |
| (a') | Aynı eşitlik bağlamadan SONRA | `ld -r` birleşik nesnesinde (a) | mac/tmux'ta %100; ELF **ölçülmedi** | **GK-V2** (Mach-O); ELF'te bağlayıcı gelince |
| (b) | Bağlama: çözülmeyen adresli veri adı; çift tanım; saplama sayısı; bağlanabilir çekirdek | `baglama_yokla.py` + veri nesnesi + saplama birimi | S8 192 → 0; çift tanım ölçülmedi (yoklamada saplama yok) | **GK-V2** |
| (c) | K2: veri okuyan işlevde aday ↔ özgün, veri adayın KENDİ nesnesinden | Bugün OLMUYOR: `yerlestir.UrunCozucu` adayın `DAT_…` başvurusunu özgün adrese çözüyor, baytları `goruntu.Goruntu` özgün ikiliden veriyor. Yeni kip: adayın veri nesnesi öykünücü belleğinde ayrı bölgeye konur; işaretçi değerleri "özgün bölüm aralığı ↔ aday nesne aralığı" eşlemesiyle karşılaştırılır | **ölçülmedi** | **GK-V6** (Mythos; K2'nin gözlem modeline dokunur) |
| (c') | Veri mutasyonu tanığı: veri nesnesinde bir bayt / bir yuva bozulunca, onu okuyan işlevde K2 `fark_var` vermeli | yapım gereği mutant; K2 yeni kipte | **ölçülmedi** | **GK-V6** |
| (d) | Uçtan uca: A-49 programlarında geri kurulmuş programın test takımı | aşağıdaki liste kapanınca | **ölçülmedi** | **GK-VD** (Berke kararından sonra; §9) |

**(a)'nın ürün içindeki karşılığı.** A-50'ye göre ürün `clang`'ı yalnız `-fsyntax-only` ile çağırabilir; nesne üretemez. Bu yüzden ürün adımı derleyicisiz bir öz denetim yapar (üretim planı ↔ özgün baytlar: her bayt ve her yuva tam bir kez yazıldı mı; toplam boy = bölüm boyu), nesne düzeyindeki (a) ölçüm betiğinde kalır. İki sayı da raporlanır (PLAN §0).

**(d) için eksik olan her şey (yalnız liste):**

1. Programın bütün işlevleri derlenmeli ya da test takımının ulaştığı işlevler derlenip kalanlar tuzak saplaması olmalı (bugün S8'de birimlerin %27'si derleniyor).
2. Veri birimi (bu belgenin GK-V1 … GK-V5 dilimleri).
3. İçe aktarım taslaklarının bağlama kümesinden çıkarılması (GK-H0 önerisi 3).
4. Giriş noktası: `main`'in bulunması ve derleyici çalışma zamanıyla bağlama (başlangıç kodu geri kurulmaz).
5. Ad onarımları: ELF'te `_` + içe aktarılan veri (E-2).
6. İmza ve davranış doğruluğu (K2'nin `fark_var` sınıfları: E ve F hatları).
7. Bağlayıcı: Mach-O'da `/usr/bin/ld` var (A-49 programlarını Mach-O arm64 olarak kendimiz derliyoruz); ELF'te yok.
8. Kural: geri kurulmuş program A-49'un kapsamında mı (§9; Berke'nin kararı). A-49'un sınırı içinde bugün mümkün olan: hiçbiri (1–6 kapanmadan çalışacak program yok).

## 5. Dilim planı

Sıra ve bağımlılık: GK-V1 → GK-V2 → (GK-V3, GK-V5 paralel olabilir: dosyaları ayrık) → GK-V4, GK-V6, GK-V7 → GK-V8 → GK-VD. İlk iki dilim `headless.py`'ye dokunmaz; ona dokunan tek dilim GK-VT4'tür ve o zincir sıralıdır.

Her dilimin dönüş mesajının ilk satırı iki sayı taşır (PLAN §0): **ürünün kendi çıktısıyla** (bayrak kapalı: bayt eşit; bayrak açık: ürünün `geri_kurma/` ağacından, ürünün kendi `compile_commands.json` komutlarıyla) ve ölçüm koluyla.

| Dilim | İş (tek tema) | Model | Dosyalar (ayrık) | Bağımlılık | Ön kayıt ölçütü ve beklenti (S8) |
|---|---|---|---|---|---|
| **G-2 = GK-V1** | Saf modül: bölüm sınıflaması, parçalama, hedef çözme, C üretimi, veri haritası, derleyicisiz öz denetim | Opus | yeni `karadul/reconstruction/gerikurma/veri_birimi.py`, yeni test, yeni `scripts/arge/gerikurma/veri_birimi_olc.py`, mutasyon tanımı | — | 8 / 8 derlenir; bayt 724 879 / 724 879; işaretçi 13 481 / 13 481; koddaki ad 2 473 / 2 473; adlı kayıtlarla takma ad TAHMİN 2 590 ± 20; modül ↔ yoklama çapraz eşit; iki okuyucu eşit (14 771); belirlenimci |
| **G-3 = GK-V2** | Ürüne bağlama: adım veri birimini, saplama birimini ve haritayı yazar; derleme kayıtları; rapor sayaçları | Opus | `karadul/pipeline/steps/geri_kurma.py`, `gerikurma/birim.py` (yalnız yazım ve derleme kaydı), yeni `gerikurma/saplama.py`, yeni test / ölçüm, `config.py` yaması | GK-V1; GK-M2 ile aynı dosyalar → sıralı | bayrak kapalı bayt eşit; bayrak açık: ürünün komutlarıyla 8 / 8 derlenir, (a) %100; (b) çözülmeyen adresli veri adı 192 → 0; saplamalı toplam çözülmeyen ad 677 → 439, saplama 1 272 (§2.3'teki sayım senaryosu; kalan içe aktarım ve `_` + içe aktarılan veri); Mach-O'da `ld -r` çıkış 0 ve (a') %100 |
| **G-4 = GK-V3** | Yerleşim: bitişik bölüm grubu; koddaki doğrudan adres sabitinin çevrilmesi; bölümler arası aritmetik ve dolaylı atlama tablosu sayımı | Opus | `veri_birimi.py`, `gerikurma/donusum.py` (yalnız yeni kural), testler, ölçüm | GK-V2 | grup kipinde bitişik çift belirsizliği 7 ad → 0; (a) yine %100; adres sabiti 26 geçişin TAHMİN ≥ 20'si çevrilir; K4 / K5 geçen birim düşmez |
| **G-5 = GK-V5** | Özel bölümler: kurucu dizileri; yüklemeden sonra salt okunurluk; zayıf simge; iş parçacığı yerel verisi ve dil bölümlerinin sayılıp reddi | Opus | `veri_birimi.py` (yalnız bölüm sınıfları ve kurucu), yeni test | GK-V2 | 7 ELF'te 14 kurucu yuvasının sınıfı yazılır (çalışma zamanı / program); programın kurucusu varsa sarmalayıcı sayısı; S8'de TLS ve dil bölümü 0 kalır |
| **GK-VT4** | Veri dökümü şema /2: §7'deki alanlar (önce 4 ve 3) | Opus | `karadul/ghidra/headless.py` (yalnız veri dökümü adımı), testi | — (zincir: `headless.py` sıralı) | S8 eşitliği: eski alanlar bayt eşit; yeni alan kapsamı sayılır; süre farkı |
| **G-6 = GK-V4** | Dizgi kimliği: kodda dizgi sabiti → adresli başvuru; önce sayım | Mythos | `gerikurma/donusum.py` (yeni kural) ya da metni üreten yer (dilim belirler), ölçüm | GK-V2, GK-VT4 (madde 4) | risk kümesi 668 kaydın kaçı tekil eşleniyor (önce sayım); dönüşümden sonra K4 / K5 düşmez; ad hattı kapısı (I-2) sayımı |
| **G-7 = GK-V6** | K2'nin adayın kendi verisiyle koşması + veri mutasyonu tanığı | Mythos | `gerikurma/{yerlestir,oykun,goruntu}.py`, `k2_aday_olc.py`, testler | GK-V2; GK-E5 ile aynı dosyalar → sıralı | veri okuyan işlev örnekleminde hüküm sınıfı kip öncesi ↔ sonrası aynı (yeni `fark_var` 0); bozulmuş veri mutantlarında `fark_var` oranı (eşik ön kayıtta) |
| **G-8 = GK-V7** | Okunurluk (V-B): alan tiplendirme: dizgi, işaretçi tablosu, döküm tipi | Opus | `veri_birimi.py` (yalnız alan üretimi), test | GK-V2, GK-VT4 (madde 3) | (a) değişmeden %100; tiplenen bayt payı (önce ölçüm; TAHMİN salt okunur baytın %50–80'i dizgi) |
| **G-9 = GK-V8** | Kayıtsız (PIE olmayan / statik) ikili: iki kanıtlı sezgi; adres sabitleme yedeği | Mythos (tasarım + küçük sınama) | yalnız yeni dosyalar | hedef setinden örnek; ELF bağlayıcısı | PIE ikilide (zemin belli) kuralın isabeti ve kaçırması; eşik ön kayıtta |
| **GK-VD** | Uçtan uca (d) | ana oturum + Berke kararı | — | §4 listesinin 1–7'si | — |

Notlar:
- **G-3'ün "ürünün kendi çıktısı" sayısı:** ürün koşusunun `geri_kurma/` ağacı; birimler ürünün `compile_commands.json` komutuyla `-c` derlenir (ölçüm betiği derler, ürün değil), `baglama_yokla.py` sayar. P0 main'e girmediyse sayı "ön sayı"dır (ORTAK_D1 §12).
- **Dilimler 5–8 kalem sınırında tutuldu.** GK-V1 en yoğunu; gerekiyorsa harita + öz denetim GK-V2'ye kayabilir.
- **Model seçimi:** decompile metnine ya da K2'nin gözlem modeline dokunan dilimler Mythos; gerisi Opus.

## 6. Sınırlar (dürüst)

**Belirlenimci taşınır (ölçüldü):**
- Salt okunur, yazılabilir ve yüklemeden sonra salt okunur bölümlerin baytları.
- Yeniden yerleştirme kaydı olan her işaretçi (veri → veri, veri → işlev başı, veri → içe aktarılan simge).
- Sıfır bölümler.
- Koddaki adresli adların konumu (`DAT_`, `_DAT_`, `PTR_`, `…Ram…`, `UNK_`, `s_`).
- Kodun adla başvurduğu GOT yuvaları.

**Kısmen taşınır:**
- Dizgiler: bayt ve konum tam; kod tarafındaki sabitle adres kimliği GK-V4'e kadar yok (668 kayıt risk kümesi).
- Yüklemeden sonra salt okunurluk: veri tam, koruma yok.
- Bitişik bölüm sınırına bağlı adlar (7): GK-V3'e kadar belirsiz.
- Kurucu dizileri: GK-V5'e kadar taşınmıyor.
- İşlev işaretçisi tabloları: adres doğru; hedef işlev derlenmiyorsa saplama (S8'de 1 226 ad).
- Kayıtsız (PIE olmayan) ikili: işaretçiler ancak iki kanıtla; kalanı bayt (ölçülmedi).
- Nesne sınırı ve tip: yalnız okunurluk için, kanıt oldukça (V-B).

**Taşınamaz (bu tasarımda):**
- Göreli ofsetli atlama tablosunun ANLAMI (yeni kodda geçersiz; derleyici yeniden üretir).
- Kod bölümüne gömülü veri (S8'de 2 ad).
- Özgün mutlak adresler ve bölümler arası uzaklık; adresin sayısal değerine bağımlı kod.
- Yükleyici üst verisi (simge çizelgeleri, geri sarma tabloları): yeniden üretilir, taşınmaz.

**C dışı diller (ayrı; GK-L):** ObjC seçici / sınıf bölümleri, Swift üst verisi, Go'nun `pclntab` / tip bölümleri, C++ sanal tabloları ve tip bilgisi. Sanal tablo bir işaret: yeniden yerleştirmeli işaretçi tablosu olarak BAYT düzeyinde taşınır (bu tasarım kapsar), ama derleyicinin kendi ürettiği tabloyla ilişkisi kurulmaz.

## 7. `headless.py` için istek listesi (veri dökümü şema /2; dilim GK-VT4)

İlk iki dilim bunların hiçbirini istemez (ikili doğrudan okunur). Öncelik sırasıyla:

1. **(GK-V4 için zorunlu)** Dizgi sabiti başvurularının adresi: işlev → [(komut adresi, dizgi adresi)]. Bugün kodda yalnız metin var.
2. **(GK-V7 için)** Kayıt başına erişim özeti: o adrese yapılan başvuruların ofset ve genişlik dağılımı. Bugün yalnız `tanimsiz` kayıtlarda ve %28,5 kapsamayla.
3. Bölüm çizelgesi: blok adı, başlangıç, bitiş, izinler, ilklenmiş mi, hizalama. İkili okunamadığında tek kaynak.
4. ELF'te içe aktarılan veri: `ice_aktarilan` kümesi 7 ELF'in 7'sinde boş; `EXTERNAL` bloğundaki veri adı ↔ gerçek simge ↔ `_` önekli yazım eşlemesi (E-2 ile ortak).
5. Ghidra'nın yeniden yerleştirme çizelgesi (adres, tür, simge): üçüncü okuyucu olarak çapraz denetim.
6. Anahtar tablosu işareti (bugün yalnız ad önekinden: 57 kayıt) ve tabloyu kullanan işlev.
7. Kurucu dizisi girdilerinin hedef işlevi ve sınıfı.

İstek değil, not: decompiler'ın ürettiği `…Ram…` / `UNK_` adları (172 adres) dökümde yok; adres addan çıkıyor, döküme gerek kalmıyor.

## 8. Riskler ve açık sorular

1. **Bağlanmış program hiç üretilmedi.** Nesne düzeyindeki %100, bağlayıcının (özellikle ELF'te) takma adları ve yapı düzenini koruduğunu göstermez. Mach-O'da `ld -r` sonrası ölçüldü (%100); son bağlama (çalıştırılabilir dosya) **ölçülmedi**.
2. **Mach-O'da ölü kod / veri ayıklama.** Bağlayıcı simgeyi atom sınırı sayar; `.alt_entry` bunu engellemek içindir ve `ld -r`'de çalıştı. Son bağlamada `-dead_strip` ile davranış **ölçülmedi**; G-3'ün ön kaydına girmeli.
3. **Kodun veriyi doğru okuduğu ölçülmedi.** Takma ad doğru yerde, ama önsözdeki bildirimin tipi yanlışsa kod yanlış genişlikte okur. Bu veri taşımanın değil bildirimin (GK-VT2) hatasıdır; yine de ancak (c) ile görünür.
4. **GCC ile derleme ölçülmedi** (yalnız clang).
5. **Büyük ikili.** Kaynak boyu veri baytının ≈ 7 katı. 100 MB verili bir ikili 700 MB C üretir. Eşik ve çare (büyük bayt koşusunu ikili dosyadan `.incbin` ile almak) G-3'te ölçülmeli; **ölçülmedi**.
6. **Saplama yanıltabilir.** "Bağlanıyor" sayısı saplamalarla şişer; rapor saplama sayısını ayrı göstermek zorunda.
7. **S8 yalnız C programları ve yalnız PIE.** C++ (sanal tablo, statik kurucu), iş parçacığı yerel verisi, PIE olmayan ikili ve eski biçimli Mach-O düzeltmeleri hedef setinde beklenir; hiçbiri ölçülmedi.

## 9. Berke'ye sorulacak karar

Sade dille:

> Veriyi de taşıyınca, bir gün geri kurduğumuz programı gerçekten çalıştırıp kendi testlerinden geçip geçmediğine bakabiliriz. Bu "aynı davranıyor mu" sorusunun en güçlü cevabı olur. Kuralımız "hedef ikili çalıştırılmaz". Sen 2 Aralık'ta bir istisna verdin: kaynağı elimizde olan ve kendimiz derlediğimiz açık kaynak programların (tree, zstd, sqlite3, redis) testleri korumalı kabukta çalışabilir. Soru: aynı dört programın **bizim geri kurduğumuz** hâlini de aynı korumalı kabukta çalıştırabilir miyiz?

**Önerim: evet, aynı altı koşulla.** Gerekçe: çalışacak kod bizim ürettiğimiz kaynaktan bizim derlediğimiz programdır; özgünü zaten kendi derlediğimiz, kaynağı bilinen bir programdır; ağ kapalı, yazma yalnız koşu köküne. İndirilmiş hazır ikililerin geri kurulmuş hâli bu izne GİRMEZ. Acelesi yok: bu izin ancak §4'teki listenin ilk altı maddesi kapanınca kullanılır; ama cevap, dilim sırasını ve "bitti" tanımını etkiler.

Teknik yol ayrımlarının hiçbiri Berke'ye sorulmuyor: temsil, bayrak, dilim sırası ve model seçimi yukarıda öneri + ölçümle yazıldı; karar ana oturumun.
