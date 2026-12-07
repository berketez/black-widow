# T-3 ön kaydı — küresel eşlemenin `genislik` kipi (aday G: `undefined` → `uint8_t`)

Ölçümden ÖNCE commit'lenir; tutmayan beklenti silinmez, eşik sonradan değişmez. Tasarım `gerikurma/T-3_TASARIM.md`; ilerleme `gerikurma/T-3.md`. Hüküm 1'in sayıları keşiftir (tasarım §2); aşağıdakiler `genislik` kipinin ölçümleridir. Beklentiler TAHMİN'dir.

**Taban:** S8 `ANA/s8_taban_21583a47` (bugünkü ürün koduyla `ANA/s8_taban_6e0d919d` hazır olunca eşitliği denetlenir); K4P **1 945**, K5P **2 869** (`T3/derle_taban/`, bu paketçe yeniden üretildi, `--hedef urun`). Kol: aynı kökün `genislik` kipiyle yeniden oynatılmış hâli (`T3/oynat_genislik/`) ve zaman kalırsa ürün koşusu.

## Beklentiler (TAHMİN, aralıklı)

| # | Nicelik | Taban | Beklenti (`genislik`) |
|---|---|---|---|
| B1 | Genişliği değişen geçiş (düz `undefined` → genişliği farklı tür) | 980 | **0** (oynatma ve ürün koşusu) |
| B2 | K4P geçen | 1 945 | 1 945 – 1 960; düşen 0 – 3, kazanılan 0 – 15 |
| B3 | K5P geçen | 2 869 | 2 869 – 2 885; düşen 0 – 3, kazanılan 0 – 15 |
| B4 | Nesne kodu (K2 profili; iki kolda da derlenen etkilenen dosyalar) | — | aday olmayan dosyaların ≥ %90'ı bayt eşit; K4P'de derlenen 4 aday dosyanın ≥ 3'ünde fark (adım sabiti ya da yükleme / saklama boyu) |
| B5 | K2 `fark_var` (derlenen aday işlevler) | önce 1 – 4 | sonra: en az 1 azalır; **yeni `fark_var` 0** |
| B6 | K2 tohumlu 30 "kullanım yok" işlevi (en çok 30; derlenenlerden) | — | hüküm değişimi 0 (nesne bayt eşitse K2 koşmadan aynı sayılır, ayrıca yazılır) |
| B7 | Ad hattı kapısı (ürün koşusu; `ad_bagi_olc.py`) | — | değişen işlev adı 0 – 10; doğru → yanlış 0 – 2 |
| B8 | İsabet (Debian 7; `undefined *` → `uint8_t *`, işaretçi yargıları) | gösterilen genişlik doğru 1 / 12 | 5 / 12 (yargı kümesi aynı kalırsa) |
| B9 | Bayt eşitliği, `eski` kipi (S8 sekiz ikili, `s8_esitlik.py`; ürün koşusu yapılırsa) | — | 8 / 8 eşit |
| B10 | Mutasyon (`mutation_specs_t3.json`) | — | ≥ 8 mutantın hepsi öldürülür |

Mutant listesi (planlanan): M1 `_GENISLIK_DUZELTMESI`'nin hedefi `uint64_t`; M2 `tip_eslemesi("eski")` düzeltmeyi uygular; M3 kip okuyucusunun öntanımı `genislik`; M4 geçersiz kip denetimi kalkar; M5 `_propagate_types_v2` kipi yok sayar (`_UNDEFINED_DEFAULTS`); M6 alan adı yanlış okunur; M7 `genislik`'te birleşim sırası ters (düzeltme ezilir); M8 kip listesinden `genislik` düşer; M9 işçinin `replacements`'ı öntanımların üstüne yazması kalkar.

## Karar ölçütü (gönderimden; değişmez)

Yeni kip kabul ⇔ genişliği değişen geçiş 0 **ve** düşen dosya 0 (ya da her düşenin nedeni eşlemenin eski hatasına bağlı olduğu gösterilmiş) **ve** K2'de yeni `fark_var` 0.

Ek kayıt: düşen her dosya incelenir; K2'si hükümsüz kalan işlevlerde neden yazılır (derlenmeyen birim, bütçe, kapsam); dört `*(undefined *)` erişiminin dosyaları bugün derlenmiyor (tasarım §2) — bu dört yerde kanıt metin ve tip anlamıdır, K2 değildir.
