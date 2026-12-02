# GKM1 — GK-M1: bağlamanın ilk dilimi — ürün derleme birimini yazar (önsöz + veri bildirimi + derleme komutları; bayrak arkasında) (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, sabit ürün ağacı), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-39, A-41, A-42, A-43, A-45), **`docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §4 (ilkeler 1–4: "çıktı iki biçimde kalır"), §8 (GK-M satırı ve kabulü), §9.3 (K-5, K-8)**, `gerikurma/GK-C.md`, `GK-C2.md`, `GK-KT.md`, `GK-VT2.md`, `GK-C3.md` (önsözün kuralları ve ölçüm kolları), `docs/arge/2026-11-23_dalga1/DURUM.md` "2 Aralık" bölümünün son üç maddesi (merdiven: 877 → 1 807 → 2 765 → 3 795), `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi,imza_tablosu}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,onsoz_olc,derlenebilirlik}.py` (K4 kolunun önsözü nasıl kurduğu: evren, bilinen tip kümesi, imza tablosu, veri dökümü, bayraklar), `karadul/pipeline/steps/project_build.py`, `karadul/reconstruction/c_project_builder.py` (çıktı ağacı; yalnız oku), adım kaydının yapıldığı yer (bul ve adını yaz).

## Neden

Geri kurma tarafında yazılan kuralların hiçbiri ürünün çıktısına ulaşmıyor. Ölçüm (ana oturum, 2 Aralık, main `955062a7`): S8'de **ürünün kendi çıktısıyla derlenen dosya 877 / 7 127**; aynı çıktıya ölçüm aracı birim önsözünü ve veri bildirimlerini `-include` ile verince **1 807** (K4 kolu). Aradaki 930 dosya, var olan ve sınanmış saf modüllerin (`bildirim.py`, `tip_kumesi.py`, `imza_tablosu.py`) ürüne bağlanmamış olmasından ibaret. Bu paket o bağı kurar: **yeni kural yazmaz**, ölçüm kolunun yaptığını ürünün adımı yapar.

## Ana oturumun hükümleri

1. **Biçim (tasarım ilke 4):** okunan çıktıya (`src/…`) dokunulmaz; derleme iskelesi ona gömülmez. Ürün, çıktı kökünde ayrı bir ağaca **derleme birimini** yazar: her `.c` birimi için önsöz dosyası (`geri_kurma/onsoz/<birimin göreli yolu>.h`), birimlerin derleme komutları (`geri_kurma/compile_commands.json`: ölçüm kolunun kullandığı bayraklar; `-include <types.h> -include <önsöz>`; hedef üçlüsü ikilinin biçiminden) ve özet kayıt (`geri_kurma/geri_kurma.json`: birim başına önsöz kararlarının sayaçları, bildirim kaynakları (tanımdan / Ghidra imzası / imza tablosu / veri dökümü / yazılmadı + nedeni), modül sürümleri). Dizin ve dosya adları için ÇA paketlerinin yol kurallarına uy (`karadul/reconstruction/` altındaki yol yardımcıları; çakışma ve uzun ad). Ad ve yer için daha iyi bir önerin varsa ön kayda yaz, gerekçesiyle uygula.
2. **Tek tanım:** önsözü kuran mantık ölçüm betiğinden ürüne KOPYALANMAZ. Ortak kısım `karadul/reconstruction/gerikurma/` altında yeni bir saf modüle (öneri: `birim.py`: bir proje çıktısından evreni, tip kümesini, imza tablosunu ve veri dökümünü kurup birim başına önsöz metnini veren işlev) alınır; ürün adımı onu çağırır. `urun_onsoz_olc.py`'yi DEĞİŞTİRME; kabul ölçütü zaten "adımın yazdığı önsöz = K4 kolunun önsözü, bayt bayt".
3. **Bayrak:** `analysis.geri_kurma` = `kapali` (öntanım) | `onsoz`. Kapalıyken ürün çıktısı bugünküyle **bayt eşit** (S8'de en az `cat` ve `tree`'de tam ağaç karşılaştırması; adım hiç çalışmaz). `karadul/config.py`'ye DOKUNMA: alanı yama olarak bırak (`yamalar/GKM1__config.patch`); ölçümde yamayı kendi sabit ürün ağacına uygula. Adım kaydının yapıldığı dosya ORTAK_D1'in tehlikeli dosyalar listesindeyse onu da yamayla bırak ve yaz.
4. **Derleyici çağrılmaz (K-5 Berke'de):** bu dilimde adım clang ÇALIŞTIRMAZ; yalnız dosya yazar. Açık dönüşüm (`donusum.py`; K5 kolu) derleyici tanısı istediği için bu pakette YOK; yalnız "dönüşüm bağlanırsa adımın neresine girer" notunu yaz.
5. **Veri dökümü yoksa** (eski çalışma alanı, `ghidra_data.json` yok): adım K3 düzeyinde önsöz yazar ve kayda "veri dökümü yok" der; uydurma bildirim yok. İmza işleme bayrağı açıkken de çalışmalı (GK-C3'ün kuralı main'de): ayrı satırda ölç.
6. **Ölçüm (A-42: önce `debian/coreutils/cat` ve `tree` uçtan uca, sonra 8 ikili):** kendi dalının ürünüyle S8 koşusu (Ghidra kuyruğu; sabit ürün ağacı). Kabul:
   - bayrak kapalı: çıktı ağacı tabanla bayt eşit (aynı ürün kodunun bayraksız koşusuna karşı; belirlenimcilik gürültüsü varsa adını ve kaynağını yaz);
   - bayrak açık: **ürünün yazdığı `compile_commands.json` ile `clang -fsyntax-only` geçen dosya sayısı = K4 kolunun aynı çıktıdaki sayısı, dosya dosya** (bugünkü taban 1 807; kendi koşunda K4 kolunu aynı çıktıda yeniden ölç, iki liste eşit olmalı); önsöz dosyaları K4 kolunun ürettikleriyle bayt eşit;
   - ad hattı: `naming_map.json`, `function_index.json` ve `src/` bayrak açık ↔ kapalı bayt eşit (adım yalnız `geri_kurma/` altına yazar);
   - süre: adımın eklediği süre ikili başına (beklentini ön kayda yaz) ve en büyük ikilide bellek;
   - iki koşu: `geri_kurma/` ağacı bayt eşit.
7. **Hiçbir şey çalıştırılmaz** (A-23, A-46); derleme yalnız ölçümde, `-fsyntax-only`.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-M1_on_kayit.md`)

Çıktı biçimi (dizin, dosya adları, `geri_kurma.json` alanları), ortak modülün arayüzü. M1 bayrak kapalı bayt eşit. M2 bayrak açık: komut dosyasıyla geçen = K4 kolu, dosya dosya (fark 0). M3 önsözler bayt eşit. M4 ad hattı ve `src/` bayt eşit. M5 süre (beklentin). M6 belirlenimcilik. M7 veri dökümü yok / imza işleme açık kolları. M8 mutant ≥ 12 (yol kuralı, bayrak kapısı, döküm yokluğu, komut bayrakları, kayıt sayaçları), hepsi ölür; `bildirim.py`'ye bakan eski mutasyon tanımları yine ölür.

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/gerikurma/birim.py`, yeni `karadul/pipeline/steps/geri_kurma.py`, yeni `tests/test_gk_m1_birim.py`, yeni `scripts/measurement/mutation_specs_gk_m1.json`, yeni `scripts/arge/gerikurma/baglama_olc.py` (kabul ölçümleri), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-M1.md` (ilerleme dosyası) ve `GK-M1_on_kayit.md`, `yamalar/GKM1__*.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKM1/`.

## Dokunma

`karadul/config.py` ve adım kaydı dosyası (yama), `karadul/reconstruction/c_project_builder.py`, `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi,imza_tablosu,donusum,oykun}.py` (içe aktar; değişiklik gerekiyorsa DUR, yama bırak ve yaz), `scripts/arge/gerikurma/` altındaki var olan betikler, `karadul/ghidra/`, `ANA/`, `GKAS2/`.

## Sıra

1. K4 kolunun önsözü nasıl kurduğunu oku; ortak arayüzü ve çıktı biçimini yaz. 2. Ön kayıt → commit. 3. `birim.py` + testleri → commit. 4. Adım + yamalar + testleri → commit. 5. `cat`, `tree` uçtan uca (M1–M4). 6. S8 (M2–M6). 7. M7 kolları. 8. Mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de ürünün kendi çıktısıyla derlenen dosya bayrak kapalı → açık (ürünün yazdığı komutlarla), K4 koluyla dosya dosya fark; adımın eklediği süre. Sonra: çıktı biçimi, ortak modülün arayüzü, M1–M8, bırakılan yamalar (tam yolu ve ne yaptığı), dönüşümün bağlanacağı yer için not, test / mutant sayıları, commit listesi, sabit ürün ağacının ve koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
