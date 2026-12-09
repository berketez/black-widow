# K-E — ön kayıt: kısmi erişim yazımı (`x._O_S_`) → geçerli C

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/KE.md`; ilerleme `K-E.md`. Bu dosya bayrak açık kolun ölçümünden ÖNCE commit'lenir. Aşağıdaki §1 sayıları **keşif**tir (kod değişmeden, bugünkü tabanda; ön kayıttan önce ölçüldü).

## 1. Keşif sayımı (hüküm 1; ölçüldü 14:14–14:19, yük 8–9 / 14 çekirdek)

Girdi `ANA/s8_taban_6e0d919d` (bayrak kapalı ürün çıktısı, `out/src`), sayım `scripts/arge/gerikurma/kismi_erisim_olc.py say` (geçiş bulucu `kismi_erisim.bul`; yorum / dizgi maskeli). Özet `KE/ozet/say_taban.json`.

| Ölçü | Değer |
|---|---|
| geçiş / dosya / işlev | **3 806 / 258 / 258** (S8'de dosya başına tek işlev) |
| ikili başına geçiş (dosya) | cat 4 (1), sort 107 (10), tree 33 (1), sqlite3 128 (18), htop 92 (18), debian/tmux 168 (39), **zstd 3 038 (96)**, mac/tmux 236 (75) |
| S (bayt) | 4: 2 898; 8: 523; 2: 178; 1: 102; 10: 30; 12: 22; 14: 15; 7: 12; 6: 12; 3: 10; 5: 4 |
| yer | sağ değer 2 284; **sol değer 1 522** (atama / bileşik atama / `++` / `--`); adres alma 0 |
| taban | yerel 3 714 (+ 29 üye / dizi zinciri); parametre 27; işlev dışı / küresel / bilinmeyen 36; ifade (sembol zinciri değil) **0** |
| tabanın C biçimi | tekil 2 664; dizi 926 (16 baytlık SIMD değişkenleri `uint8_t x [16]`; taban boyu 16 olan 802 geçiş); işaretçi 90; parametre / bildirim bulunamadı 27; tip tablosunda yok 34 |
| O + S ≤ taban boyu | sığar **3 680**; aşar **0**; bilinmiyor 126 |
| çevrilebilir (S ∈ {1, 2, 4, 8, 16}) | 3 701; S'nin C tipi yok 105 (3, 5, 6, 7, 10, 12, 14) |
| `types.h`'ta `_O_S_` biçimli gerçek alan adı | 0 |

Ürünün kendi çıktısı, `geri_kurma = donusum` (bugünkü kod, Ghidra'sız yeniden oynatma `KE/yeniden_kapali/`, ürünün `compile_commands.json` komutlarıyla `-fsyntax-only`; `KE/ozet/derle_kapali/`): **2 869 / 7 127** derleniyor (GK-M2'nin ürün sayısıyla aynı). `uye_erisimi_tip` hatası: toplam 10 284, **zstd 8 937**. Geçişli 258 dosyanın hiçbiri derlenmiyor. Bütün hataları geçiş satırında olan dosya (kazancın kaba üst sınırı): zstd 2, mac/tmux 14, öbürleri 0 → **16**. İlk hatası `uye_erisimi_tip` olan geçişli dosya: **64** (cat 1, sort 6, htop 11, debian/tmux 7, zstd 18, mac/tmux 21).

## 2. Anlam (Ghidra 12.1.2 kaynağı; kurulu kopya, ağ kapalı)

Kök `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`. sha256: `printlanguage.cc` `62af8585…07f9`, `printc.cc` `1b492992…f807` (GK-G1'inkiyle aynı), `typeop.cc` `fe420fa6…1d8c` (aynı), `variable.hh` `d75017d6…beb3`.

- **Ad:** `PrintLanguage::unnamedField(int4 off, int4 size)` (`printlanguage.cc` 718–728): `'_' << dec << off << '_' << size << '_'`. Belgesi: "a value is extracted from a structured data-type, but the natural name is not available … the byte offset into the data-type … the number of bytes in the extracted value". Tek çağıranı `printc.cc` 2124.
- **Ne zaman:** `PrintC::pushPartialSymbol` (`printc.cc` 2009–2135). Sembolün türünden başlayıp yapı (`findTruncation`), dizi (`getSubEntry`), birlik alanına iner; o düzeyde alan bulunamazsa (2097–2108) `entry.offset = off`, `entry.size = sz` (sz 0 ise `ct->getSize() - off`) ile yapay alan ekler ve `ct = 0` ile döngüyü bitirir. Yani **yapay alan zincirin son öğesidir**; taban `pushSymbol(sym, …)` (2116) + `.alan` / `[i]` zinciridir: **her zaman bir sembol** (işlev dönüşü ya da ifade değil).
- **Çağıranlar ve ofset:** `pushSymbolDetail` (`printlanguage.cc` 239–262; `symboloff = high->getSymbolOffset()`, HighVariable'ın sembol içindeki ofseti, `variable.hh` 146), `opSubpiece` (`printc.cc` 862–879; `TypeOpSubpiece::computeByteOffsetForComposite`, `typeop.cc` 2197–2209: küçük sonlu alanda `byteOff = lsb`, büyük sonlu alanda `boy − çıktı − lsb`), `printc.cc` 1111, 1948, 2623. Hepsinde `off` türün içindeki **bellek düzeni bayt ofseti**: `x._O_S_` = x'in deposunun [O, O+S) baytları. Küçük sonlu hedefte bu `(x >> 8·O) & maske(S)` ile aynı değerdir; büyük sonlu hedefte de bellek görünümü doğrudur (ofset zaten bellek düzenine çevrilmiş).
- **İşaret:** yapay alanın türü adda yazmaz; Ghidra bu değeri varnode'un yüksek türüyle taşır ve gerekirse açık dönüşüm basar (ör. `(int)x._0_4_`). Ürünün `types.h`'ında tipsiz `undefinedN` işaretsiz (`uintN_t`). Seçim: işaretsiz.
- **S:** herhangi bir pozitif bayt sayısı olabilir (`vn->getSize()` ya da tür boyu − off); S8'de 1–16 arası 11 değer (§1).

## 3. Tasarım

**Adaylar** (S8 sayımıyla):

| | (A) bellek görünümü `*(T *)((uint8_t *)&x + O)` | (B) değer kaydırma `(T)(x >> 8·O)` |
|---|---|---|
| dizi tabanı (926 geçiş, 16 baytlık SIMD) | geçerli | geçersiz (C'de dizi değer değil) |
| sol değer (1 522) | geçerli (aynı ifade) | oku-değiştir-yaz için atamanın tamamını yeniden yazmak gerekir |
| adreslenemeyen taban | yok (Ghidra tanımı gereği; S8'de 0) | — |
| bayt düzeni | sonluktan bağımsız (O bellek ofseti) | küçük sonlu varsayar |

**Seçilen: A**, tek biçim, sol değer olarak da geçerli:

```
(*({ _Static_assert(sizeof(B) >= O+S, "karadul-kismi: taban ofset + boydan kisa");
     typedef T __attribute__((__may_alias__, __aligned__(1))) karadul_kismi_t;
     (karadul_kismi_t *)((unsigned char *)&(B) + O); }))
```

(tek satırda; satır sayısı değişmez.)

- **Takma ad kuralı:** ürünün derleme komutunda (`birim.derleme_argumanlari`) `-fno-strict-aliasing` YOK → `may_alias`. Hizalama: O, T'nin hizasının katı olmayabilir → `aligned(1)`. clang bu öznitelikleri dönüşümün tür adında yok sayıyor (`-Wignored-attributes`, denendi), bu yüzden typedef bir GNU deyim ifadesinin içinde. Önsöz / başlık değişmez (`pcode_baslik.py`'ye dokunulmadı).
- **`memcpy` biçimi** reddedildi: sağ değerde yine deyim ifadesi gerekir, sol değerde atamanın yeniden yazılması gerekir.
- **Güvenlik:** taban C'de O + S'den kısaysa `_Static_assert` derleme hatası verir: sessizce sınır dışı erişim üretilmez.
- **T:** S = 1 / 2 / 4 / 8 → `unsigned char` / `short` / `int` / `long long`; 16 → `unsigned __int128` (yalnız adres genişliği 64; `pcode_baslik.INT128_ADRES_GENISLIGI`). Başka S **çevrilmez** (`boy_c_tipi_yok`).
- **Çevrilmeyen öbür sınıflar:** taban sembol zinciri değil (`taban_ifade`), tabanında başka bir kısmi erişim var (`ic_ice`; içteki çevrilir).
- **Yer:** saf modül `karadul/reconstruction/gerikurma/kismi_erisim.py`; çağrı yeri `donusum.turlu_donustur(…, kismi=True)`: ilk derleme özgün metinle (yeni hata eşiği onun sayısı), sonra çeviri (tur 0 kayıtları, kural `KE_kismi_bellek_gorunumu`), sonra GK-DÖ1 turları. Çeviri yüzünden birim geri alınırsa çevirisiz yeniden denenir (bayrak açıkken sonuç kapalıdakinden kötü olamaz). `out/src` DEĞİŞMEZ; metin yalnız `geri_kurma/birim/` kopyasında.
- **Bayrak:** `analysis.geri_kurma_kismi = "kapali" | "acik"` (öntanım `kapali`); yalnız `geri_kurma = donusum` iken etkili (önsöz kipinde dönüşüm katmanı yok; kopya yazılmaz). Okuma `donusum.kismi_bayragi` (`getattr`, alan yokken `kapali`).
- **Bağlama (yama; dosyalar bu paketin kümesinde değil):** `yamalar/KE__config.py.patch` (alan), `yamalar/KE__birim.py.patch` (`DonusumAyari.kismi`; kapı: `-Wint-conversion` YA DA bayrak açık + çevrilebilir geçiş; `turlu_donustur(…, kismi=…)`; kayıt sayaçları), `yamalar/KE__geri_kurma.py.patch` (adım bayrağı okur, `DonusumAyari`'na verir). Ürün çıktısı "bayrak açık" kolu yamalı kodla (koşu kökünde APFS klonu `KE/kod_yamali/`, benim dalımın kodu + bu iki yama) Ghidra'sız yeniden oynatmayla ölçülür (GK-M2 M10: yeniden oynatma = gerçek koşu).

## 4. Beklentiler (TAHMİN, aralıklı; sonradan değişmez)

| Kod | Ölçüt | Beklenti |
|---|---|---|
| E1 | ürünün kendi çıktısı (`donusum`), S8 derlenen: bayrak kapalı → açık | 2 869 → **2 871–2 885** (+2 … +16; üst sınır §1'in 16'sı) |
| E2 | düşen dosya (kapalıda geçip açıkta kalan) | **0** |
| E3 | zstd `uye_erisimi_tip` hata sayısı | 8 937 → **300–2 500** |
| E4 | çevrilip yazılan geçiş (ürün kaydı) | **≥ 3 000** (metinde çevrilebilir 3 701); çeviri yüzünden geri alınan dosya ≤ 20 |
| E5 | çevrilmeyen geçişin sınıfları | yalnız `boy_c_tipi_yok` (105); `taban_ifade` 0, `ic_ice` 0 |
| E6 | K2: çevirinin değdiği, bayrak açıkken yeni derlenen işlevler (en az 30 ya da hepsi; zstd'nin SIMD işlevleri varsa dahil) | çeviriden kaynaklanan yeni `fark_var` **0** (her `fark_var` / `fark_var_arayuz` tek tek incelenir) |
| E7 | N1: ≥ 8 bilerek yanlış ofsetli mutant işlev (aynı birim, tek geçişin O'su değişik; `_Static_assert`'ı geçecek biçimde) | **hepsi `fark_var`** (tutmazsa: K2 bu sınıfı göremiyor diye yazılır) |
| E8 | ad hattı (`ad_bagi_olc.py`): değişen işlev adı / yeni kanal ateşlemesi / doğru → yanlış | **0 / 0 / 0** |
| E9 | bayrak kapalı: `geri_kurma/` ağacı bugünkü kodla bayt eşit (S8, 8 ikili) | eşit; tek fark `geri_kurma.json` `modul_surumleri`'nde `donusum.py`'nin sha256'sı |
| E10 | mutasyon (`mutation_specs_ke.json`) | ≥ 12 mutant, hepsi ölür |
| E11 | anlam sınaması (UBSan, -O0 / -O2; 5 taban × bütün (O, S); sağ / sol / bileşik / adres) | kalan 0 |

N1 mutant tanımı: yeni derlenen işlevlerde çevrilmiş geçişlerden tohumlu seçilen geçişin ofseti O → O' (O' = O + S sığıyorsa, yoksa O − S, o da olmazsa O ± 1), başka hiçbir şey değişmez. Listesi (işlev, geçiş, O → O') ölçümden önce `KE/ozet/n1_liste.json`'a yazılır.

## 5. Ek: gerçek ürün koşusu (oturum 13, KE2; 2026-12-09 08:4x, ölçümden ÖNCE)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/KE_devam.md`. E1–E11 ve eşikleri değişmez. Aşağıdakiler yamalı ürünün (birim + adım yamaları koda uygulandı; config yaması yalnız ürün ağacında) **Ghidra'lı gerçek S8 koşusu** içindir. İki kol, ikili başına `karadul.yaml`: **KAPALI** `analysis.geri_kurma: donusum` (`geri_kurma_kismi` öntanımda, `kapali`), **AÇIK** `geri_kurma: donusum` + `geri_kurma_kismi: acik`. Ürün ağacı `~/karadul_olcum/urun-<kısa hash>` (bu dalın hash'i + config yaması, commit'lenmez).

Keşif (ön kayıttan önce, eski ajanın verisinden: `KE/ozet/derle_{kapali,acik}`): geçişli 258 dosyanın kapalıda hiçbiri, açıkta yalnız 4'ü derleniyor. Tam birim nesnesiyle K2'ye girebilecek, çeviri içeren işlev sayısı bu yüzden ~4; gönderimin "en az 30" hedefi tam birim derlemesiyle ulaşılamaz (aşağıda E18).

| Kod | Ölçüt | Beklenti (TAHMİN) |
|---|---|---|
| E12 | ürünün kendi çıktısı (`geri_kurma/compile_commands.json` komutları, `-fsyntax-only`; `kismi_erisim_olc.py derle`), S8 derlenen: KAPALI → AÇIK | KAPALI **2 869** (± 0; b1a76c34'ün yeni bayrakları öntanımda kapalı); AÇIK **2 871–2 877** |
| E13 | düşen dosya (KAPALI'da geçip AÇIK'ta kalan) | **0** |
| E14 | yeniden oynatmanın +4'ü gerçek koşuda | aynı 4 dosya (mac/tmux `FUN_1000a6368`, `FUN_10002a218`, `FUN_10005fce4`, `FUN_10006ad8c`) yeni geçer; başka ikilide yeni geçen 0–3 |
| E15 | zstd `uye_erisimi_tip` KAPALI → AÇIK | 8 937 (± 0) → **150–260** |
| E16 | kısmi sayaçları (ürün kaydı `donusum.kismi`): çevrilen / yazılan / geri alınan dosya | çevrilen ≥ 3 600; yazılan ≥ 3 450; geri alınan dosya ≤ 10; çevrilemeyen yalnız `boy_c_tipi_yok` |
| E17 | bayrak kapalı eşitlik: `s8_esitlik.py` KAPALI ↔ `ANA/s8_taban_6e0d919d` (Ghidra JSON, `.c`, ad haritası) | **8 / 8 eşit**; AÇIK ↔ taban da 8 / 8 (çeviri `out/src`'ye yazmaz). KAPALI'nın `geri_kurma/` ağacı ↔ aynı `out/src`'den bugünkü main koduyla (`urun-b1a76c34`) Ghidra'sız yeniden oynatma: dosya dosya eşit, tek fark `geri_kurma.json` `modul_surumleri`'nde `donusum.py` ve `birim.py` sha256'ları (ikisi de bu dalda değişti) |
| E18 | ad hattı (`ad_bagi_olc.py`, taban ↔ AÇIK ve KAPALI ↔ AÇIK): değişen işlev adı / yeni kanal ateşlemesi / doğru → yanlış | **0 / 0 / 0** |
| E19 | K2 (ke-2, gerçek ürün çıktısı): örneklem = AÇIK'ta derlenen ve çeviri içeren **bütün** işlevler (TAHMİN 4–7; ≥ 30'a ulaşılamaz, gerekçe yukarıda); çeviriye bağlanan yeni `fark_var` | **0** (her `fark_var` / `fark_var_arayuz` tek tek incelenir; N1 yeniden koşulmaz) |
| E20 | nesne kodu: örneklemdeki işlevlerin çevrilmiş geçişlerinde adayın yükleme / saklama komutunun boyu ve tabana göre ofseti ↔ özgün ikilinin karşılık gelen komutu | eşleşmeyen **0**. Tam birim nesnesi ~4 işlevde var; 10 işlev hedefine ancak "gevşek nesne" (ürün komutu + yalnız bu kanıt için uyarıya indirilen hata sınıfları; K5P'ye girmez) ile ulaşılır: zaman kalırsa, ayrı etiketle |
