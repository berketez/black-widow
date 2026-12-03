# GK-G1 — ön kayıt (P-code işleç başlığı; ölçümden ÖNCE)

- Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKG1.md`; taban main `2c6b9f57` (ürün kodu `716ae688`).
- Girdi: `ANA/s8_taban_716ae688/` (bayrak kapalı ürün çıktısı; `BITTI` 08:17'de vardı). Go ağırlıklı kök `ANA/ollama_ba_kapali/` yalnız sayım.
- Bu belge yazılırken ölçülmüş olanlar: envanter (aşağıda §1) ve taban kolları K4 / K5 (`urun_onsoz_olc.py olc`, değiştirilmemiş; `GKG1/olcum/K4`, `K5`; 08:19–08:22, yük 5–6 / 14 çekirdek). Başlıklı kol (K4P / K5P) ve ürün çıktısı ÖLÇÜLMEDİ.

## 1. Envanter (S8, bugünkü taban; `scripts/arge/gerikurma/pcode_isleci_olc.py envanter`)

Decompile metni = proje çıktısının `src/**/*.c`'si; yorum, dizgi ve önişlemci satırı boşaltılarak (`bildirim.kod_metni`) desene uyan ad + `(`.

| Aile | ad | çağrı | dosya (ad başına toplam) | ikililer |
|---|---|---|---|---|
| CONCAT | 21 | 1 939 | 644 | 7 / 8 (tree yok) |
| LZCOUNT | 1 | 800 | 180 | cat, htop, zstd |
| SUB | 5 (`SUB168` 35, `SUB84` 16, `SUB81` 3, `SUB86` 2, `SUB85` 1) | 57 | 27 | cat, sort, htop, tmux, zstd, mac/tmux |
| ZEXT | 3 (`ZEXT216` 52, `ZEXT816` 8, `ZEXT812` 7) | 67 | 17 | htop, zstd, mac/tmux |
| SBORROW | 2 (`SBORROW4` 15, `SBORROW8` 15) | 30 | 23 | sqlite3, htop, tmux, mac/tmux |
| CARRY | 2 (`CARRY8` 16, `CARRY4` 5) | 21 | 19 | cat, sort, tmux, zstd, mac/tmux |
| SCARRY | 2 (`SCARRY4` 6, `SCARRY8` 4) | 10 | 4 | cat, sort, mac/tmux |
| SEXT | 1 (`SEXT816`) | 10 | 3 | cat, sort, mac/tmux |
| NAN | 1 | 9 (+ 15 çağrı olmayan geçiş: kayan nokta sabiti) | 4 | htop |
| ABS | 1 | 2 | 1 | tmux |

- CONCAT adları: `CONCAT44` 571, `CONCAT11` 238, `CONCAT15` 181, `CONCAT17` 176, `CONCAT12` 175, `CONCAT14` 170, `CONCAT16` 169, `CONCAT13` 167, `CONCAT71` 21, `CONCAT18` 15, `CONCAT19` 15, `CONCAT22` 10, `CONCAT26` 8, `CONCAT24` 6, `CONCAT31` 5, `CONCAT84` 4, `CONCAT62` 3, `CONCAT21` 2, `CONCAT25` 1, `CONCAT41` 1, `CONCAT53` 1.
- Herhangi bir işleç çağrısı taşıyan dosya **445 / 7 127** (tree'de 0). Toplam çağrı 2 945.
- **Çakışma (adı desene uyan program işlevi): 0** — sekiz çıktının Ghidra işlev dökümünde desene uyan işlev yok, projede desene uyan tanım yok. Çağrı olmayan geçiş yalnız `NAN` (htop 15: Ghidra'nın kayan nokta NaN sabiti, `printc.cc:1464`; işleç çağrısı değil, kapsam dışı).
- Go ağırlıklı kök (`ollama_ba_kapali`, 13 159 birim): işleçli dosya 2 435, çağrı 14 229, 81 ad. Öne çıkanlar `CARRY8` 4 316, `ZEXT816` 2 979, `SUB168` 836, `CONCAT44` 541, `CONCAT88` 492, `ZEXT1632` 480 (32 bayt), `ZEXT824` 392 (24 bayt), `LZCOUNT` 188, `POPCOUNT` 96, `NAN` 80, `ABS` 41. 16 baytı aşan genişlikli ad 22 (Go'nun çok sözcüklü değerleri: C'de tamsayı tipi yok). Çakışma 0. Tam tablo `GKG1/ozet/envanter/envanter.md`.

## 2. Taban kolları (bugünkü taban; ölçüldü)

| Kol | geçen | ilk hatası "P-code işleci" sınıfı (`eksik_bildirim_*[ghidra_pcode_isleci]`) | herhangi bir işleç hatası taşıyan | yalnız işleç hatası taşıyan |
|---|---|---|---|---|
| K4 | 1 914 | **94** | 450 | 33 |
| K5 | 2 826 | **122** | 450 | 45 |

- PLAN F'deki 161 / 448, 2 Aralık'ın EV K5 kökünde (imza işleme açık; `dogrulama/taban_9f346e41/s8_EV`) sayıldı; o kök silindi. Bu paketin ölçümü bayrak kapalı bugünkü tabanda K4 / K5 üstündedir (gönderim: "bugünkü S8 tabanında").
- 450 − 445: işleç çağrısı olmayan `NAN` sabiti `eksik_bildirim_tanimlayici[ghidra_pcode_isleci]` sınıfında sayılıyor.

## 3. Başlığa girenler / girmeyenler (kural; kod yazılmadan önce)

- **Girer** (anlam kaynağı kurulu Ghidra 12.1.2; dosya / satır `GK-G1.md` "Anlam kaynakları"): CONCAT*xy* (x + y ≤ 16), SUB*xy* (y < x ≤ 16), ZEXT*xy* / SEXT*xy* (x < y ≤ 16), CARRY*x* / SCARRY*x* / SBORROW*x* (x ≤ 16), LZCOUNT (girdi 4 ya da 8 bayt; boy C ifadesinin tipinden). 8 baytı aşan genişlik yalnız hedefte `__int128` varsa (Ghidra adres genişliği 64).
- **Girmez, sayılır:** eksiz aile adı; birden çok çözümü olan ek (ör. `CONCAT112`); 16 baytı aşan genişlik (Ollama'da 22 ad); POPCOUNT (S8'de yok: K2 ile sınanamaz); kayan nokta aileleri NAN / ABS / SQRT / ROUND / CEIL / FLOOR / TRUNC / FLOAT2FLOAT / INT2FLOAT (S8'de NAN 9 + ABS 2 çağrı, 5 dosya; bu pakette yazılmadı).
- **Biçim:** anlam `static inline __attribute__((always_inline))` işlevde, ad ince makroda (argüman tamsayı değilse derleme hatası; ayrıntı modülün belge dizgisinde). Başlık yalnız birimin önsözünün `pcode_isleci` dediği (programın kendi işlevi OLMAYAN) çağrılar için yazılır.
- **Bilinen kalan risk (ölçülecek, ölçüt değil):** CONCAT / SUB'un dönüş tipinin işareti adda yazmaz. Seçilen: Ghidra'nın tipsiz düğüm öntanımı (CONCAT işaretsiz, SUB işaretli). Düğümün kendi tipi farklıysa ve Ghidra işarete duyarlı bir bağlamda (sıralı karşılaştırma, sağa kaydırma, bölme, genişletme) dönüşüm yazmamışsa davranış farkı doğar. K2 örneklemi bunu ölçer (G8).

## 4. Beklentiler (eşikler sonradan değişmez)

| Kod | Ölçüt | Beklenti |
|---|---|---|
| **G1** | S8'de ilk hatası "P-code işleci" sınıfı olan dosya | K4 94 → **≤ 10**; K5 122 → **≤ 10** (kalan yalnız yazılmayan adlar: NAN / ABS; hedef 0'ın dışında kalan budur) |
| **G2** | herhangi bir işleç hatası taşıyan dosya | 450 → **≤ 10** (aynı gerekçe) |
| **G3** | derlenen dosya, K4 → K4P ve K5 → K5P | K4 1 914 → TAHMİN **1 934–1 947** (üst sınır +33: yalnız işleç hatası taşıyanlar); K5 2 826 → TAHMİN **2 850–2 871** (üst sınır +45). İlk hatası işleç olan dosyanın ikinci hatası görünür olur: üst sınırın altında kalma beklenir |
| **G4** | düşen dosya (K4 → K4P, K5 → K5P) | **0** (başlık yalnız işleç çağıran birime eklenir; o birimler başlıksız derlenmiyordu) |
| **G5** | ürünün kendi çıktısıyla (bayrak `onsoz`) derlenen = ölçüm kolu K4P | dosya dosya **fark 0**; önsözler bayt eşit |
| **G6** | bayrak kapalı ürün çıktısı | adım çalışmaz: bayt eşit (GK-M1 düzeni; bu paket adımı değiştirmez) |
| **G7** | anlam sınaması (C programı, clang, çalıştırılır; beklenen değer Python başvuru gerçeklemesinden) | aile başına geçen / toplam; **kalan 0** |
| **G8** | K2 örnekleminde başlıktan kaynaklanan `fark_var` | **0** (her `fark_var` tek tek incelenir) |
| **G9** | mutant | **≥ 15**, her aileye en az bir anlam mutantı (işaret, genişlik, bit sırası); **hepsi ölür** |
| **G10** | belirlenimcilik | iki üretim bayt eşit |

- A-42: başlıklı kol önce `cat`, `sort` üstünde (küçük sınama; beklenti: cat K4 46 → 46–47, sort 101 → 101–102; düşen 0); tutmazsa S8 koşulmaz.
- K2 örneklemi: yeni geçen dosyalardaki işlevlerden en az 30 (ya da hepsi), işleç ailesi başına en az 2 (ailenin yeni geçen işlevi varsa).
