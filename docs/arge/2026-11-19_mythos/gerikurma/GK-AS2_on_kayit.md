# GK-AS2 — ön kayıt (ölçümden ÖNCE; 2026-12-02 08:5x)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKAS2.md`. Taban main `dd2dda14`; başlatıcı onarımı `56d4ebd0`. Bu dosya ölçümden önce ayrı commit'tir; tutmayan beklenti silinmez, eşik sonradan değişmez.

## Kollar ve girdiler

- **K**: bayraklar kapalı. S8 için ana oturumun tabanı `ANA/s8_taban_82595172` (main `82595172`, sabit ürün ağacı `urun-82595172`); yeni K koşusu yalnız `cat`'te (bu dalın ürünü, H1 / Y7).
- **E**: `imza_isleme: acik`, politika `kanit`, tablo kapalı (GK-AS1'in E kolu; onarılmış başlatıcıyla, `analyze --config`).
- **EV**: E + V1 (yeni politika seçeneği; öntanım değişmez): geçiş 1 `void` bulduysa ve en az bir çağıran dönüş yazmacını okuyorsa dönüş, çağıranların okuduğu **en geniş** boyda `undefined<boy>` olarak işlenir.
- Ürün koşuları bu dalın commit'inden açılan sabit ağaçtan (`~/karadul_olcum/urun-<kısa-hash>`; worktree'de kod yazılırken koşu etkilenmesin diye), Ghidra kuyruğundan, ikili başına bir çağrı.
- Derlenebilirlik GK-AS1'in zinciri (`imza_isleme_olc.py derle`: GK-C2'nin K2 zinciri, katı kip); doğruluk GK-AS1'in `dogruluk`'u (Debian 7 ikili, `dbgsym`, `GKAS1/ozet/dbgsym_esleme.json`) + bu paketin dönüş düzeyi.

## Beklentiler

- **Y1** (`cat`): E ≠ K — E'nin geçiş raporu var (`gecis.politika = kanit`, kendi denetimi geçer), ham decompile'da gövdesi değişen işlev > 0. E'nin derlenebilirlik sayıları GK-AS1'in `GKAS1/ozet/derle_cat_E.json`'ıyla aynı: dosya 109, geçen 41, argüman hatalı dosya 13 (hata 20), `-Wint-conversion` 36; `dosya_fark_cat_K1_cat_E.json` ile: K'da geçip E'de düşen 6, yeni geçen 6. **Beklentim:** birebir (fark 0). Tutmazsa S8'e geçmeden fark ayrılır (A-42).
- **Y2** (S8, E): geçen **1 978**, argüman hatalı dosya **1 317**, K'da geçip düşen **155** (ajanın 30 Kasım sayıları). **"Tuttu" eşiği:** geçen |Δ| ≤ 20, argüman hatalı |Δ| ≤ 13, düşen |Δ| ≤ 15 (K artık `82595172`'nin ürünü; GK-AS1'in K0'ı `408def9f`'nindi, arada ÇA-D ve GK-E2 ürüne girdi). Ayrıca K (taban) geçen 1 705 ± 20. **Beklentim:** E toplamları birebir ya da eşiğin içinde; tutmazsa fark ikili ikili yazılır.
- **Y3** (Debian 7 ikili, E kolu, `void` engeline takılan ve işlenen işlevler; GK-AS1'de 375 = cat 8 + sort 34 + tree 7 + sqlite3 21 + htop 39 + tmux 126 + zstd 140): kaynakta değer döndüren pay. **Beklentim (TAHMİN):** DWARF'ı eşlenen, derleyici klonu olmayan işlevlerin **%70 – %95**'i kaynakta değer döndürüyor (gerekçe: GCC çağrıdan sonra x0'ı yalnız çağrılan değer döndürüyorsa okur; Ghidra'nın `void` kararı çoğunlukla dönüşü başka bir çağrıdan gelen işlevlerde); boylar çoğunlukla 4 ve 8 bayt. **Karar kuralı:** kaynakta `void` olan pay > %50 ise V1 YAZILMAZ: DUR, sayı ve öneri yazılır.
- **Y4** (S8, EV): K'da geçip EV'de düşen dosya. **Beklentim (TAHMİN):** 20 – 70 (E 155; `eksik_bildirim_islev`'den düşen 123'ün çoğu geri gelir, tamsayı → işaretçi argüman 24 kalır).
- **Y5** (S8, EV): geçen dosya. **Beklentim (TAHMİN):** 2 050 – 2 200 (E 1 978). Argüman hatalı dosya E'den fazla değil (≤ 1 317 + 13).
- **Y6** (Debian 7 ikili, dbgsym; E ↔ EV): çağrı noktası doğru EV ≥ E − 20 ve tanım doğru EV ≥ E − 10 ("E'den kötü değil"); **dönüş doğruluğu artar:** dönüş düzeyinde doğru EV > E, "eksik" (tanım `void`, kaynak değer) en az %50 azalır. EV'nin `fazla`sı (tanım değer döndürüyor, kaynak `void`) Y3'teki "kaynak `void`" sayısından fazla artmaz.
- **Y7** Belirlenimcilik ve dokunmazlık: (a) bu dalda bayraklar kapalıyken `cat` çıktısı `ANA/s8_taban_82595172`'ninkiyle bayt eşit (`static/ghidra_*.json`, `symbols.json`, `ghidra_output/*.json`, `decompiled/*.c`, ad haritası; `s8_esitlik.HARIC_ALANLAR` hariç); (b) EV iki koşu `cat` bayt eşit (geçiş raporunda yalnız süre / bellek alanları hariç).
- **Y8** Mutasyon: yeni tanım (`mutation_specs_gk_as2.json`) ≥ 6 mutant (başlatıcı, kendi denetimi, `--cikti`, V1 kararı, V1'in boy kuralı), hepsi ölür; GK-AS1'in 20 mutantı (`mutation_specs_gk_as1.json`; bayatlayan `find` düzeltilerek) yine ölür.

## Ek beklentiler (kabul ölçütü değil)

- GK-E2'nin iki örneği (mac/tmux `FUN_100026c48`, debian/sort `FUN_0010d38c`): EV'de tanım değer döndürüyor (decompile metni). **Beklentim:** ikisi de, YALNIZ geçiş 1'de `void` engeline takıldılarsa (E'nin `void_engeli_islevler` listesinde). Listede değillerse V1 onlara dokunmaz ve sınıfları ayrı yazılır.
- Çağıranların okuduğu boy farklı olan `void` engeli işlevi (en geniş okuma kuralı uygulanan): **TAHMİN** %0 – %10.
- İşlev adı değişen E ↔ EV: **TAHMİN** 0 – 5.
