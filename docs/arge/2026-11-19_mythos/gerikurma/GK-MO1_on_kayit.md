# GK-MÖ1 — ön kayıt (ölçümden ÖNCE; 2026-12-02 11:2x)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKMO1.md`; taban main `df8fa8f4`.
- Sayım girdisi (salt okunur): `ANA/s8_taban_82595172/` (main `82595172`'nin ürünü; `BITTI` var). Sayım betiği `scripts/arge/gerikurma/macho_onek_olc.py say` (bu commit'te; ürün kodu henüz değişmedi).
- Ad düzeyindeki ayrıntı yalnız koşu kökünde (`GKMO1/once/ayrinti_*.json`); burada yalnız sayı ve standart C kitaplığı adları.

## 1. Sayım (mac/tmux, ürün kodu değişmeden)

Kod belirteci = yorum, dizgi ve önişlemci satırı dışındaki tanımlayıcı; `.` / `->` sonrası üye adı ve `struct` / `union` / `enum` sonrası etiket sayılmaz. İçe aktarım tablosu = `static/symbols.json`'un `U` türlü simgeleri (232; hepsi `_` ile başlıyor; 1 `T` simgesi ayrı).

| Sınıf (`_` önekli ad, 289) | ayrı ad | geçiş (birimde çağrı / taslakta çağrı / başvuru) | geçtiği birim |
|---|---|---|---|
| içe aktarım tablosunda `_X` (C adı `X`) | **219** | 3 950: birimlerde 3 730 çağrı, taslaklarda 220 (219 tanım + 1 çağrı); çağrı dışı başvuru 0 | 1 060 |
| programın kendi işlevi / taslağı (ad tabloda değil) | 3 | 14 | 11 |
| tip adı / anahtar sözcük | 3 | 37 | 26 |
| belirsiz (Ghidra `_DAT_…` takma adı 51, yerel değişken artığı 12, `__mh_execute_header` 1) | 64 | 201 (başvuru) | 55 |

- Örnek (çağrı, birimlerde): `_free` 1 151 (metinde `_free(` 1 201, yorumlar dahil), `_strcmp` 224, `_strlen` 146, `_memcpy` 75, `_exit` 8.
- "Programın kendi" sınıfının 3 adı aslında `$DARWIN_EXTSN` ekli içe aktarım simgesi (`_fdopen$DARWIN_EXTSN` biçimi); Ghidra `$`'ı `_` yazıyor, tabloda bu yazımla yok: kural bunlara dokunmaz (C'de `$`'lı simge `__asm__` etiketi ister; bu paketin dışı).
- İçe aktarım tablosunun 13 adı kodda geçmiyor.
- **Önekli adın üretildiği yerler** (219 içe aktarılan ad): (a) decompile metni, yani birimlerdeki çağrılar (1 060 birim); (b) `src/import_thunks/` taslak birimleri: 219 adın 219'u yalnız orada tanımlı (taslak dışında tanım 0); (c) başlıklar: `include/import_thunks.h` bildirimleri (219 geçiş; tanımdan kopya, P18); (d) `naming_map.json`: yalnız `candidates` bölümünde 219 kayıt (ad hattının aday listesi; `mappings`'te 0); (e) `function_index.json`: 219 kaydın `birim` alanı (ad alanı 0; taslakların ad kaydı yok). Ad Ghidra'nın simge adından geliyor; Karadul'un ad hattı onu değiştirmiyor.
- **Çakışma** (C adı `X` projede başka bir şeyin adı): 4 ad. Nedenler: `X` kodda başka bir şeyin adı 4 (yerel / tip adı olarak kullanılıyor), `X` başka bir taslakta tanımlı 1, `X` `types.h`'ta tip adı 2. Aynı birimde hem `_X` hem `X`: 3 ad / 9 birim. Dördünden biri zincir: C adı `_exit` olan `__exit`; hedef ad `_exit` kendisi de içe aktarım (`exit`'in Mach-O adı) ve o da dönüşüyor.
- **ELF (hüküm 6; kural yazılmaz, yalnız sayım):** `_` + içe aktarılan ad (Ghidra'nın örtüşme öneki), program başına ayrı ad / geçiş: cat 6 / 105, sort 8 / 264, tree 4 / 100, sqlite3 6 / 388, htop 10 / 809, tmux 7 / 1 592, zstd 4 / 5 346 (GK-H0'ın 7'si bunların derlenen birimlerdeki kısmı). ELF'te içe aktarım tablosunda `_` önekli ad 0.

**İçe aktarım taslaklarının imzası** (219 ad): Ghidra imzası bilgili 151; bilgisiz ve GK-KT tablosunda kaydı olan 23 (6'sının C adı `_` ile başlıyor); bilgisiz ve tabloda yok 45.

## 2. Kural (tam metin)

1. Biçim Mach-O değilse (Ghidra `program_info.executable_format` → `imza_tablosu.bicim_oku`) **hiçbir şey değişmez**; biçim okunamazsa da değişmez.
2. İçe aktarım tablosu: çalışma alanının `static/symbols.json`'unda `type == "U"` olan simgeler. Tablo yoksa ya da boşsa hiçbir şey değişmez.
3. Aday: tablodaki her `_X` simgesi, `X = imza_tablosu.c_adi(_X, "macho")` (tek tanım; kopyalanmaz). `X` geçerli bir C tanımlayıcısı değilse aday değildir.
4. Çakışma: `X`, (i) projenin herhangi bir biriminde kod belirteci olarak geçen ve kendisi dönüşmeyen bir adsa, (ii) bir C anahtar sözcüğü ya da `types.h`'ın / Ghidra temel tip önsözünün tanımladığı bir adsa, (iii) Ghidra'nın taslak olmayan bir işlevinin adıysa dönüşüm yapılmaz ve sayılır. Bir adayın düşmesi başka bir adayın hedefini çakışmalı yapabilir: kural sabit noktaya kadar yinelenir (aynı anda dönüşen `_exit` → `exit` ve `__exit` → `_exit` zinciri böylece güvenle yapılır; `_exit` düşerse `__exit` de düşer).
5. Dönüşüm: bütün birimlerde (çağrı, başvuru, taslak tanımı) yalnız **kod belirteci** olan tam ad değişir; yorum, dizgi, önişlemci satırı, üye adı (`.`, `->` sonrası) ve `struct` / `union` / `enum` etiketi değişmez. Birimin `// Function:` başlığı (Ghidra'nın adı; yorum) yerinde kalır.
6. Kayıt: `function_index.json`'da dönüşen taslağın kaydı `birim` alanında Ghidra adını korur, C adı ayrı alana (`c_adi`) yazılır; `sayim`'a dönüşen ve çakışan ad sayısı. `naming_map.json` değişmez.

## 3. Dönüşüm noktası

`karadul/reconstruction/c_project_builder.py`, `CProjectBuilder.build`: birimler okunduktan hemen sonra, hiçbir dosya yazılmadan. Gerekçe: (a) bütün çıktı metni (birimler, birleşik taslak dosyası, alt sistem başlıkları tanımdan kopya olduğu için başlıklar da) buradan geçer: tek nokta; (b) içe aktarım tablosu (`static/symbols.json`) ve biçim (program bilgisi) çalışma alanında, kurucu onları zaten okuyor (`_load_static_json`); (c) ad hattı (`naming_map.json`, köken kayıtları) Ghidra adıyla kalır, dönüşüm yalnız yazımdır; (d) daha önceki bir adımda (decompile metni, ad hattı) yapmak ad haritasını ve K1'in başlık adlarını da değiştirirdi. Ölçüm, kurucunun Ghidra'sız yeniden oynatmasıyla yapılır (önce = taban kodu, sonra = bu dal; aynı girdiler).

## 4. Beklentiler (M1–M8)

| | Beklenti |
|---|---|
| M1 | `baglama_yokla.py`'nin Mach-O öneki sınıfı mac/tmux 51 → **≤ 3** (yalnız derlenen birimlerdeki çakışmalı adlar; zincir dönüştüğü için `__exit` kalmaz). |
| M2 | Bağlanabilir çekirdek mac/tmux 322 → **385–411** (GK-H0'ın üst sınırı 411; çakışmalı adlar ve K4 değişimi payı). |
| M3 | K4'te geçen dosya mac/tmux 609 → **≥ 609, düşen 0**, ancak şu koşulla: K4 aracının imza tablosu araması (`imza_tablosu.Arayici`, Mach-O'da koddaki adın başındaki `_`'yi atar) C adıyla yazılmış ada bakamaz. Değiştirilmemiş araçla **TAHMİN: 5–120 dosya düşer** (tabloya dayanan 23 adın çağıranları; ör. yığın koruması işlevi). Tüketici yaması (`yamalar/GKMO1__imza_tablosu.py.patch` + `GKMO1__urun_onsoz_olc.py.patch`) benim betiğimde süreç içinde uygulanarak ayrıca ölçülür: o kolda düşen 0. İki sayı da yazılır. |
| M4 | K1 `bayt_eş` `geçti` mac/tmux A kümesi 253 → **≥ 253, geriye giden 0**; içe aktarılan ad artık İ-3 ham eşitlik yolundan çözülür (önce mac'te 0–1 başvuru; sonra > 0). |
| M5 | K2 Ölçüm 2 mac grubu (100 çift): yeni `fark_var` **0**. |
| M6 | ELF çıktıları (7 program) yeniden oynatmada önce ↔ sonra **7 / 7 bayt eşit** (bütün proje ağacı). |
| M7 | `naming_map.json` değişen kayıt **0**; çıktıdaki işlev tanım adlarında değişenlerin **hepsi** içe aktarılan taslak (beklenen sayı = dönüşen ad sayısı, 215–219 aralığında); içe aktarılan dışındaki kayıtlarda değişiklik **0**. |
| M8 | Mutant **≥ 8** (içe aktarım tablosu koşulu, `U` türü, çakışma dalları, sabit nokta, biçim, `c_adi` tek tanımı, yorum / dizgi / üye koruması, dizin alanı); hepsi ölür. `c_project_builder.py`'ye bakan eski mutasyon tanımları yine ölür. |

## 5. A-42 olasılık hükmü

Yüksek: dönüşüm belirlenimci metin değişimi; ölçüm Ghidra'sız yeniden oynatma (mac/tmux ≈ 1 dk) ve var olan araçlar. Küçük sınama: önce yalnız mac/tmux; ELF'te bayt eşitlik önce cat'te.
