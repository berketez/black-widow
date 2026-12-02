# GKTK2 — GK-TK2: prototipsiz `code`, işlev adresinin `code *` yuvasına yazımı — derlenebilirlik VE davranış (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47, A-48), **`docs/arge/2026-11-19_mythos/gerikurma/GK-TK.md` (tamamı; özellikle "düşen dosyaların kalıpları ve öneriler" ile "Keşif — prototipsiz `code`")**, `gerikurma/GK-TK_on_kayit.md`, `gerikurma/GK-E2.md` (K2'nin ürün yolu), `gerikurma/GK-D4.md` (K1), `karadul/reconstruction/c_project_builder.py` (`GHIDRA_TYPEDEF_LINES`), `scripts/arge/gerikurma/{code_tipi_olc,derlenebilirlik,onsoz_olc,k2_aday_olc,cift_kumesi}.py`, `scripts/measurement/gk_derlenebilirlik.py`, `tests/test_gk_b_types_h.py`.

## Neden

GK-TK bugün `code` tipini işlev tipi yaptı (`typedef void code(void);`): K2'nin bulduğu dört adayda fazladan çözme kalktı. Üç şey açık kaldı (GK-TK'nin kendi sayıları):

1. **`(void)` prototipi Ghidra'nın tanımı değil.** Ghidra'da `code`'un prototipi yoktur ("no prototype attached"). `(void)` yüzünden `(*(code *)X)(a, b)` "too many arguments" hatası veriyor: 322 hata / 143 dosya, 33 dosyada tek engel. Keşif (yalnız ölçüm klonunda): `typedef void code();` ile S8'de geçen dosya 1 698 → 1 747 (düşen 0). **Davranışı ölçülmedi.**
2. **İşlev adresi `code *` yuvasına dönüşümsüz yazılıyor** (`*(code **)(ctx+0x60) = FUN_00113420;`): yeni tipte öntanımlı hata; S8'de 7 dosya yalnız bu yüzden düştü (270 tanı / 135 dosya). Yazılan değer doğru adres; eksik olan dönüşüm.
3. **Çıplak `(code)C`** (1 geçiş): Ghidra burada `code`'u 1 baytlık değer okuyor.

## Ana oturumun hükümleri

1. **Prototipsiz `code` (ürün `types.h` ve GK-0 önsözü; ayrı commit'ler):** `typedef void code();`. Ürünün ve ölçümün derleme standardı `-std=c11` kalır (C23'te `()` = `(void)`: standardın nerede yazıldığını bul, tek yerde olduğunu doğrula, testle sabitle). Prototipsiz çağrıda argümanlar varsayılan yükseltmeyle geçer: `float` argüman ve dar tamsayı argüman taşıyan `code` çağrılarını S8'de say (yükseltme özgün çağrıyı değiştirebilir); kaç çağrı bu sınıfta.
2. **İşlev adresi → `code *`:** iki seçenek var; **(b)'yi yaz, (a)'yı yalnız ölç:** (a) uyarıyı kapatan derleme bayrağı (B1'in tanımını gevşetir: karar ana oturumun, bu pakette yalnız sayısı); (b) açık `(code *)` dönüşümü. (b) nerede yazılır: ürünün kurucusu decompile metnine dokunmuyorsa bu bir metin geçişidir; **ürün dışı saf işlev** olarak yaz (yeni `karadul/reconstruction/gerikurma/islev_adresi.py`; girdi birim metni + projenin işlev adları kümesi; çıktı metin + kayıt), ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi). Kural dar: sağ taraf **yalnız** projede tanımlı bir işlevin çıplak adıysa (ya da `&ad`) ve hedef `code *` tipli bir yuva / parametreyse. Başka hiçbir ifadeye dokunma. (Not: GK-DÖ1 aynı anda tamsayı ↔ işaretçi dönüşümü için ayrı bir modül yazıyor: `donusum.py`; sen ona dokunmazsın, sınıflar ayrık: seninki işlev işaretçisi uyumsuzluğu.)
3. **Çıplak `(code)C`:** yalnız say ve çözüm öner (`*(uint8_t *)E == C`); yazma.
4. **Derlenebilirlik (S8, ürün kipi K2 zinciri; girdi `ANA/s8_taban_82595172`; GK-TK'nin `oynat` / `derlen` / `kiyas` düzeni):** üç kol: T0 = bugünkü main (`code(void)`), T1 = prototipsiz, T2 = prototipsiz + hüküm 2 (b). Geçen dosya, düşen (tek tek, nedeniyle), yeni geçen. Beklenen T0 = 1 698 (GK-TK'nin sayısı; ana oturum doğruluyor).
5. **Davranış (asıl kabul):** T2'de **yeni geçen** dosyalardaki işlevler ve `code` çağrısı taşıyan, T0'da da geçen işlevlerden tohumlu örneklem (toplam en az 100 işlev ya da hepsi) K1 ve K2 ile özgün ikiliye karşı (GK-TK'nin `k2_derle` / `k2_olc` / `k1_dort` düzenini genişlet; K2 motoru **taban hâliyle**: GK-E3 `oykun.py`'yi değiştiriyor). Çıktı: K1 `geçti`; K2 `fark_var` / arayüz / `fark_yok` / `hükümsüz`. GK-TK'nin dört çifti (sqlite3 `FUN_0010c720`, `FUN_0010c6a0`, `FUN_0010c5a0`, tmux `FUN_0016fdc0`) ayrıca: prototipsiz tipte argüman artık aktarılıyor mu (bugün `fark_var_arayuz`, kanal b)? **Yeni `fark_var` çıkarsa DUR**, elle incele (dönüşüm / prototip mi suçlu), yaz.
6. **GK-A kapısı:** önsöz satırı değişince kapının önsöz kipi anahtarları kayabilir; GK-TK'nin `kapi` alt komutuyla birim düzeyinde geriye giden anahtar var mı (tabanı DEĞİŞTİRME).
7. **A-46 aynen;** K2 damga yazmaz (A-47). Ghidra kuyruğu: `~/karadul_olcum/ghidra_kuyruk.sh GKTK2 <etiket> <komut>`; aynı anda en çok bir koşun.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-TK2_on_kayit.md`)

P1 T0 → T1 → T2 geçen dosya (beklentin; GK-TK'nin keşfi T1 için 1 747). P2 düşen dosya (T1'de 0 beklenir; T2'de beklentin). P3 yeni geçen işlevlerde K2 `fark_var` 0 (beklentin; 0 değilse her biri yazılır). P4 dört çiftte hüküm (beklentin: argüman aktarılıyorsa `fark_yok`; aktarılmıyorsa neden). P5 `float` / dar tamsayı argümanlı `code` çağrısı sayısı (beklentin). P6 GK-A kapısında geriye giden 0. P7 mutant ≥ 8 (tip satırı ×2, standart sabiti, dönüşüm kuralının her dalı), hepsi ölür; gk_b'nin 22 mutantı yine ölür (bayatlayan düzeltilir).

## Yazabileceğin dosyalar

`karadul/reconstruction/c_project_builder.py` (yalnız `GHIDRA_TYPEDEF_LINES`'taki `code` satırı ve yorumu), `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` (yalnız GK-0 önsözündeki `code` satırı), `scripts/arge/gerikurma/onsoz_olc.py` (yalnız `onsoz_kipi_tipleri`, gerekiyorsa), yeni `karadul/reconstruction/gerikurma/islev_adresi.py`, `scripts/arge/gerikurma/code_tipi_olc.py` (yeni kollar), `tests/test_gk_b_types_h.py`, yeni `tests/test_gk_tk2_islev_adresi.py`, `scripts/measurement/mutation_specs_gk_b.json`, yeni `scripts/measurement/mutation_specs_gk_tk2.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-TK2.md` (ilerleme dosyası) ve `GK-TK2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK2/`.

## Dokunma

`c_project_builder.py`'nin geri kalanı, `karadul/reconstruction/gerikurma/` altındaki var olan dosyalar (içe aktarılır; `donusum.py` GK-DÖ1'in), `scripts/arge/gerikurma/{urun_onsoz_olc,k2_aday_olc,k2_kucuk_olc,donusum_olc,imza_isleme_olc}.py`, `karadul/ghidra/`, `karadul/deobfuscators/`, `karadul/config.py`, `ANA/`, `GKD/`, `GKE2/`, `GKTK/` altındaki var olan dosyalar.

## Sıra

1. Sayımlar (hüküm 1'in yükseltme sınıfı, hüküm 3) + standardın yeri. 2. Ön kayıt → commit. 3. Ürün satırı + testi → commit. 4. GK-0 önsözü satırı → commit. 5. `islev_adresi.py` + testleri → commit. 6. S8 T0 / T1 / T2. 7. K1 / K2 (P3, P4). 8. GK-A kapısı. 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de geçen dosya T0 → T1 → T2; yeni geçen işlevlerde K1 `geçti` ve K2 `fark_var` / arayüz / `fark_yok` / `hükümsüz`; dört çiftin hükmü. Sonra: P1–P7, düşen dosyalar (nedeniyle), yükseltme sınıfının sayısı, (a) seçeneğinin yalnız ölçülmüş etkisi, çıplak `(code)` önerisi, GK-A kapısı, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
