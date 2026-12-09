# K-E3 ön kaydı (ölçümden ÖNCE; 2026-12-09 11:4x)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/KE3.md`. Kod değişmeden yazıldı: bu commit'te ürün kodu main `0555341b` ile aynı.

## §1 Keşif sayımı (hüküm 1; kod değişmeden)

Kaynak: KE2 kolu = `geri_kurma = donusum` + `geri_kurma_kismi = acik`, bugünkü main'in koduyla `ANA/s8_taban_e5205d18`'in `out/src` + `static`'inden Ghidra'sız yeniden oynatma (`kismi_erisim_olc.py yeniden --kip kismi`; GK-M2 M10 ve KE2'nin 4 074 / 4 074 dosya eşitliği: yeniden oynatma = gerçek koşu) ve ürünün `compile_commands.json` komutlarıyla `-fsyntax-only` (`kismi_erisim_olc.py derle`). Betikler ve dökümler `KE3/ozet/` (`yeniden.sh`, `hata_dok.py`, `sinif_say.py`, `atama_say.py`, `boy_say.py`; `say_ke2.json`, `atama_ke2.json`, `boy_taban.json`).

- **KE2 kolunun yeniden üretimi:** derlenen 2 873 (cat 59, sort 125, tree 68, sqlite3 118, htop 221, debian/tmux 636, zstd 538, mac/tmux 1 108), `uye_erisimi_tip` 749, hata 21 023, kısmi geçiş 3 816 / çevrilen 3 711. KE2'nin gerçek koşusuyla birebir.
- **Dizi dönen işlev:** önsözünde `T [N] ad(` bildirimi olan birim **37** (htop 4, debian/tmux 3, zstd 19, mac/tmux 11); **10** işlev (htop 2, debian/tmux 3, zstd 4, mac/tmux 1), hepsi `uint8_t [16]`; gövdede tanım 10. KE2'nin 33 / 8'i htop'un iki adlı işlevini (`FUN_` dışı) saymamıştı.
- **Dizi ataması** (`array type 'uint8_t[16]' is not assignable`; aday dosyalar = derlenmeyen ve geçiş / dizi dönen / dizi ataması adayı taşıyan 264 birim): **263 hata, 96 dosya** (262'si `[16]`, 1'i `[12]`). Sağ yanın biçimi: NEON işleci çağrısı 88, virgüllü ifade içinde 70, `FUN_` çağrısı 43, `ZEXT216` / `ZEXT816` 18, başka işlev çağrısı 20, dizi ya da değişken 16, `*(T (*) [16])(…)` 8.
- **S ∉ {1, 2, 4, 8, 16}:** **105 geçiş, 36 dosya** (zstd 69, debian/tmux 13, mac/tmux 12, sqlite3 6, htop 4, sort 1). S: 3 → 10, 5 → 4, 6 → 12, 7 → 12, 10 → 30, 12 → 22, 14 → 15. Yer: sol değer 75, sağ değer 30 (15'i `CONCAT` argümanı).
- **İlk hata (aday 264 dosya):** `cagri_tip` 95, `deger_tip_uyusmazligi` 86, önsözde `gecersiz_bildirim` 37 (dizi dönen bildirim), `eksik_bildirim_islev` 21, `eksik_bildirim_tanimlayici` 14, `uye_erisimi_tip` 4, öbürleri 7. KE3'ün üç sınıfına göre ilk hata: dizi dönen 37, dizi ataması 19, S ∉ 1.
- **Kazancın üst sınırı (yalnız bu üç sınıfla kalan dosya): 1** (zstd `FUN_0011c24c.c`: yalnız önsözdeki dizi dönen bildirim). Bu dosyada bildirim düzelince 7 dizi ataması (`auVar4 = FUN_0011962c(…)`) görünür (bugün geçersiz bildirim bunları örtüyor); onlar da çevrilince geçmesi beklenir. Aday dosyaların 263'ünde KE3 dışı hata var (en çok: bildirimsiz işlev çağrısı 892, bildirimsiz tanımlayıcı 767, argüman sayısı 1 270, dizinin aritmetikte kullanımı 263).

**Sonuç:** KE3'ün üç sınıfı 464 hata taşıyor ama derlenebilirlik kazancı çok küçük; K2 örnekleminin ≥ 30'a çıkması bu paketle beklenmiyor. Ana engel `cagri_tip` ve NEON işleçleri (bildirimsiz `NEON_*`).

## §2 Anlam ve ABI (kaynak künyesi)

- **Dizi dönüşünün yazımı.** Ghidra dönüş tipini `pushType(outtype)` ile yazar (`printc.cc` 2274–2281, `emitPrototypeOutput`); dizi tipinde boyut taban tipten sonra basılır (`pushTypeEnd`, 313–345). Ad tipin bildirimcisinin içine girmediği için çıktı `undefined1 [16] FUN_…(…)` olur. Geçerli C değil.
- **Dönüş yeri (ABI).** AAPCS64 belgesinin kendisi çevrimdışı yok (ağ yasak); varsayımla yazmamak için üç bağımsız kaynak:
  1. Ghidra'nın AAPCS64 modeli `Ghidra/Processors/AARCH64/data/languages/AARCH64.cspec` 155–190 (`<output>`): kayan noktalı olmayan ve ≤ 16 bayt dönüş `x0`, `x1` girdilerinden `<join/>`; ≥ 17 bayt gizli dönüş (`hidden_return`).
  2. Özgün ikili (zstd, Ghidra `0x0011962c` = dosya VMA `0x1962c`): çağıran `FUN_0011c24c` `bl 0x1962c`'den sonra `x0`'ı (`cmn x0,#0x78` = `auVar4._0_8_`), `w1`'i (`cmp w5,w1` = `auVar4._8_4_`) ve `x1 >> 32`'yi (`asr x1,x1,#32` = `auVar4._12_4_`) okuyor. Çağrılan dönüş yolunda (`0x196dc`–`0x196e8`) `x1 = w3 | w2 << 32` (= `result_2._8_8_`) ve `x0 = uVar1` (= `result_2._0_8_`). Yani bayt 0–7 `x0`, bayt 8–15 `x1`.
  3. Yerel clang (aarch64-linux-gnu, `-O1`; `KE3/ozet/abi/bf.c`, döküm `bf_objdump.txt`; özgün dökümler `ozet/abi/zstd_*.txt`, üçüncü taraf: commit'lenmez): `unsigned __int128 g()` düşük 64 biti `x0`'da, yüksek 64 biti `x1`'de döner; 16 baytlık yapı (`struct { unsigned char b[16]; }`) bayt 0–7'yi `x0`'da, 8–15'i `x1`'de döner. İkisi de özgünün yerleşimiyle aynı.
- **Seçim: `unsigned __int128`** (N bayt için N ∈ {1, 2, 4, 8}: aynı boyda işaretsiz tamsayı). Gerekçe: ABI'si yapı kadar uygun (yukarıda 2 ve 3) ve P-code başlığının 16 baytlık değerleri zaten `unsigned __int128` (`ZEXT816`, `CONCAT…`). Tek üyeli yapıda `return ZEXT816(…) << 0x40;` gibi Ghidra satırları derlenmez. Hedefte `__int128` yoksa (32 bit) 16 bayt çevrilmez.
- **Dizi ataması.** Ghidra çıktı varnode'u olan her işlemi `çıktı = ifade` diye yazar (`printc.cc` 2557–2561, `emitExpression`: `pushOp(&assignment)` + `pushSymbolDetail(outvn)`). P-code'da çıktı varnode'unun bütün baytları yazılır. Çıktının yüksek düzey tipi dizi olunca (`undefined1 [16]`) C'de atama geçersiz olur. Çeviri: sol yan dizinin N baytlık bellek görünümü (K-E'nin aday A'sı: `may_alias`, `aligned(1)`, `_Static_assert` boy denetimi; işaretsiz N baytlık tip). Sağ yan dizi değerliyse (dizi adı ya da `*(T (*) [N])(…)`) o da aynı görünümle okunur (bayt kopyası = `memcpy` anlamı). Öbür sağ yanlar (çağrı, `ZEXT`, ifade) olduğu gibi kalır; C'nin atama dönüşümü onları N bayta genişletir.
  - Bilinen anlam farkı: sağ yan N'den dar bir değerse (ör. 8 baytlık dönüşlü `FUN_` çağrısı) C üst baytları sıfırla ya da işaretle doldurur. Özgünde orada çağrılanın `x1`'de bıraktığı değer durur. Fark ancak üst baytlar okunursa görünür; K2 ve nesne kodu bunu arar.
- **`return dizi;`** Dizi dönen işlevde `return ad;` (ad yerel dizi) ve `return *ad;` (ad `T (*ad) [N]` parametresi) → aynı görünümle okunur.
- **S ∉ {1, 2, 4, 8, 16}.** K-E'nin anlamı aynen geçerli (`x._O_S_` = x'in deposunun [O, O+S) baytları; küçük sonlu; tipsiz parça işaretli: `typeop.cc` 2158–2160). Görünüm: S baytlık paketli yapı (`packed`, `may_alias`, `aligned(1)`) içinde 8·S bitlik işaretli bit alanı (S ≤ 8: `long long`, S > 8: `__int128`). Bu sol değerdir; okuma S baytı işaretle genişletir, yazma tam olarak [O, O+S) baytını değiştirir. Yerel clang sınaması (`bf.c`): 80 bitlik alana yazma `str` (bayt 0–7) + `strh` (bayt 8–9); 24 bitlik okuma bayt 3–5. Gönderimin önerdiği `memcpy` biçimine eşdeğer (bayt kopyası), ama tek ifade olarak kalır (satır sayısı değişmez, K-E ile aynı yer değiştirme).

## §3 Bayrak

Yeni değer **`geri_kurma_kismi = acik2`**. `acik` KE2'nin ölçtüğü davranış olarak bayt eşit kalır (KE2'nin ölçümü bayatlamaz). `acik2` = `acik` + dizi dönen bildirim ve tanım + dizi ataması / `return` + S ∉ {1, 2, 4, 8, 16}. Öntanım `kapali`. Yalnız `geri_kurma = donusum` iken etkili. Önsözdeki bildirim de yalnız `acik2`'de değişir. `config.py`'ye yazılmaz; yorum için yama `yamalar/KE3__config.py.patch` (alan `str`; yeni değer kodda `KISMI_DEGERLERI`'nde).

## §4 Beklentiler (TAHMİN, aralıklı; eşikler sonradan değişmez)

| Kod | Beklenti |
|---|---|
| F1 | S8 derlenen (ürünün kendi çıktısı, `donusum`): KE2 kolu 2 873 (± 0) → `acik2` **2 873–2 878** |
| F2 | düşen 0 (KE2 koluna göre) |
| F3 | sınıf hataları KE2 → `acik2`: dizi dönen bildirim / tanım 96 → **0–10**; dizi ataması 263 → **0–80**; S ∉ geçiş satırındaki üye erişimi 105 → **0–20** |
| F4 | ölçüm kolu (KE2 kolunun metnine yalnız `acik2` çevirisi) ürünle aynı kazanılan dosyalar (± 1) |
| F5 | K2 örneklemi: derlenen ve çeviri içeren işlevlerin hepsi; **≥ 30 TUTMAYACAK** (TAHMİN 4–9); çeviriye bağlı yeni `fark_var` **0** |
| F6 | nesne kodu: yeni derlenen işlevlerde KE3 çevirisinin yükleme / saklama komutu özgünle eşleşmeyen **0** |
| F7 | ad hattı (`ad_bagi_olc`): değişen işlev adı 0, doğru → yanlış 0, yeni kanal 0 |
| F8 | `kapali` ve `acik` çıktısı bu dalın koduyla KE2'ninkine (main kodu) bayt eşit (S8, yeniden oynatma; `geri_kurma/` ağacı) |
| F9 | mutasyon `ke3` ≥ 10 mutant, hepsi ölür; `ke` 34 / 34 yine ölür |

## §5 Mutant listesi (≥ 8; `scripts/measurement/mutation_specs_ke3.json`)

1. dizi dönüşü tipinde 16 → 8 bayt seçimi (yanlış tip);
2. dizi dönüşü bildirimi bayrak `acik`'ta da uygulanır (bayrak kapısı);
3. önsöz bildirimi değişmez (yalnız tanım);
4. tanım başlığı değişmez (yalnız önsöz);
5. dizi atamasında sol yan görünümünün ofseti 0 → 1;
6. dizi atamasında sağ yan dizi görünümle okunmaz;
7. `return dizi;` çevrilmez;
8. S ∉ bit alanı genişliği 8·S → 8·S − 8;
9. S ∉ bit alanı işaretsiz;
10. S ∉ çevirisinde `packed` yok (yapı boyu S'den büyük olur);
11. `acik2` geçiş kapısı yalnız `x._O_S_` geçişine bakar (dizi dönen / atama birimi denenmez);
12. `KISMI_DEGERLERI`'nde `acik2` yok.
