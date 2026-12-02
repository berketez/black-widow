# GKTK — GK-TK: `code` tipinin onarımı (`types.h` ve GK-0 önsözü) + yanlış "ölü kod" yorumunun yoklaması (A-41; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47, A-48), `docs/arge/2026-11-19_mythos/gerikurma/GK-B.md` (`types.h` onarımı), **`gerikurma/GK-E2.md` ("`fark_var`'ların sınıflaması", "GK-E3 için notlar" madde 3)**, `gerikurma/GK-C2.md` (ürün kipinde ölçüm), `gerikurma/GK-A.md` (derlenebilirlik kapısı), `karadul/reconstruction/c_project_builder.py` (`GHIDRA_TYPEDEF_LINES`), `scripts/arge/gerikurma/{derlenebilirlik,urun_onsoz_olc,k2_aday_olc,cift_kumesi}.py`, `scripts/measurement/gk_derlenebilirlik.py`, `tests/test_gk_b_types_h.py`.

## Neden

K2 (P-code öykünmesi) gerçek adaylarda ilk kez koştuğunda derlenen ama **yanlış davranan** adaylar buldu. Dördünün nedeni tek satır: Ghidra'nın `code` tipi bir **işlev** tipidir; biz onu işlev **işaretçisi** diye tanımlıyoruz (`typedef void (*code)(void);`, `c_project_builder.py` `GHIDRA_TYPEDEF_LINES` ve GK-0 önsözü). Ghidra `(**(code **)X)()` yazınca aday bir kat fazla çözüyor: özgün `br *(x0+0x98)`, aday `br **(…+0x98)`. Örnekler: debian/sqlite3 `FUN_0010c720`, `FUN_0010c6a0`, `FUN_0010c5a0`, debian/tmux `FUN_0016fdc0` (yöntem tablosundan dolaylı çağrı). Derleyici ikisini de kabul ettiği için derlenebilirlik ölçümü bunu görmüyordu.

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** S8 ürün çıktısında (`~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/`; main `82595172`, bugün koşuldu; `BITTI` dosyası varsa hazır) `code` belirtecinin kullanım biçimleri, dosya ve geçiş sayısıyla: `code *`, `code **`, `(code *)` dönüşümü, **çıplak `code`** (değişken, yapı alanı, parametre, dönüş tipi, `(code)` dönüşümü, `sizeof(code)`). Çıplak kullanım işlev tipiyle derlenmez; kaç dosya etkilenir, hangi kalıplar.
2. **Onarım:** `typedef void code(void);`. Çıplak kullanım kalıpları için **uydurma yok**: derlenmeyen dosya derlenmez kalır ve sayılır; kalıp küçük ve anlamı açıksa (ör. Ghidra'nın işlev adresini `code` değeri gibi yazdığı tek biçim) çözümünü ÖNER, bu pakette yazma. Ghidra'nın kendi tanımını kaynağından doğrula (Ghidra kaynak ağacı ya da belgeleri makinede varsa: `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`; ağa çıkma) ve dayanağı yaz.
3. **İki yer, iki commit:** (a) ürün: `c_project_builder.py`'deki tek satır; (b) ölçüm: GK-0 önsözündeki aynı satır (`scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py`; ikisi aynı kalmalı). (b) GK-A kapısının önsöz kipi sayılarını kaydırabilir: kapıyı eski tabana karşı koş (`ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json`; tabanı DEĞİŞTİRME), geriye giden anahtar varsa tek tek yaz. Tabanı ana oturum yeniler.
4. **Derlenebilirlik ölçümü (S8, önce → sonra):** ürün kipi K2 zinciri (`urun_onsoz_olc.py`, değiştirmeden): geçen dosya, K'da geçip düşen dosya (tek tek, nedeniyle), yeni geçen dosya, işlev işaretçisi uyumsuzluğu tanılarının sayısı. "Sonra" kolunu en ucuz dürüst yolla üret: önce `cat`'i Ghidra kuyruğundan kendi dalının ürünüyle bir kez koş ve taban çıktısıyla tek farkın `types.h`'deki o satır olduğunu göster; tutuyorsa öbür 7 ikilide taban çıktısının APFS klonunda (`cp -c`) `types.h`'yi kendi dalının ürün kodunun ürettiği başlıkla değiştir. Tutmuyorsa DUR ve yaz.
5. **Davranış ölçümü (asıl kabul):** GK-E2'nin dört çifti K2 ile önce → sonra. Adaylar GK-E2'deki gibi derlenir (GK-0 önsözü + birim önsözü; K2 profili; `k2_aday_olc.py`'nin işlevlerini içe aktar, betiği değiştirme; derleme çıktın kendi kökünde, `cift_kumesi.derle` kökü reddederse `GKD/gktk_aday/`; `GKD/` altındaki var olan dosyalara dokunma). Beklenti: dördünde `fark_var` kalkar. Kalkmayan çift tek tek incelenir (GK-E2'nin inceleme aracı `GKE2/incele/incele.py` örnek). Ayrıca Ölçüm 2'nin 200 çiftinden `code` belirteci taşıyan bütün birimler yeniden derlenip ölçülür: hüküm değişen her çift yazılır (yeni `fark_var` çıkarsa DUR). **A-46 aynen:** yalnız P-code yorumlama, hiçbir hedef ikili çalıştırılmaz; K2 damga yazmaz (A-47).
6. **K1 (bayt eşitliği):** dört işlev onarımdan sonra `geçti` oluyor mu (yalnız kayıt; kabul ölçütü değil).
7. **Yoklama (salt okunur; kod değişmez):** GK-E2 tmux `FUN_0018d270`'te çıktıdaki "OPAQUE_PRED: always-false — DEAD CODE" yorumunun yanlış olduğunu yazdı (koşul bir veri simgesinin değerine bağlı). S8 çıktısında bu yorumdan kaç tane var, hangi kural üretiyor (`karadul/deobfuscators/opaque_predicate.py`), kaçı bir veri simgesinin / bellek okumasının değerine bağlı koşulda (yani kanıtsız). 20 örneği elle sınıfla. Düzeltme ayrı paket: yalnız sayı ve öneri.
8. **Ghidra kuyruğu:** JVM açan her koşu `~/karadul_olcum/ghidra_kuyruk.sh GKTK <etiket> <komut>`; aynı anda en çok bir koşun.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-TK_on_kayit.md`)

T1 çıplak `code` kullanımı taşıyan dosya sayısı (beklentin). T2 S8'de geçen dosya önce → sonra (beklentin; düşen dosya sayısı). T3 dört çiftte `fark_var` → `fark_yok` ya da `geçti` (4 / 4). T4 `code` taşıyan öbür çiftlerde yeni `fark_var` 0. T5 GK-A kapısında geriye giden anahtar (beklentin). T6 mutant ≥ 3 (satırın kendisi + testler), hepsi ölür; GK-B'nin mutantları yine ölür.

## Yazabileceğin dosyalar

`karadul/reconstruction/c_project_builder.py` (yalnız `GHIDRA_TYPEDEF_LINES`'taki `code` satırı ve yorumu), `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` (yalnız GK-0 önsözündeki `code` satırı), `tests/test_gk_b_types_h.py` ve `code` satırını sabitleyen başka test varsa o (adını yaz), `scripts/measurement/mutation_specs_gk_b.json` (bayatlayan / eklenen), yeni `scripts/arge/gerikurma/code_tipi_olc.py`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-TK.md` (ilerleme dosyası) ve `GK-TK_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK/`.

## Dokunma

`c_project_builder.py`'nin geri kalanı, `karadul/reconstruction/gerikurma/` (içe aktarılır; `bildirim.py` GK-VT2'nin, `oykun.py` GK-E3'ün elinde), `scripts/arge/gerikurma/{k2_aday_olc,urun_onsoz_olc,imza_isleme_olc}.py`, `karadul/deobfuscators/`, `karadul/config.py`, `ANA/`, `GKD/` ve `GKE2/` altındaki var olan dosyalar.

## Sıra

1. Sayım (hüküm 1) + Ghidra'nın tanımının dayanağı. 2. Ön kayıt → commit. 3. Ürün satırı + testi → commit. 4. GK-0 önsözü satırı → commit. 5. `cat` denetimi, sonra S8 derlenebilirlik (T2). 6. Dört çift + `code` taşıyan çiftler K2 (T3, T4), K1 kaydı. 7. GK-A kapısı (T5). 8. Yoklama (hüküm 7). 9. Mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: dört çiftin K2 hükmü önce → sonra; S8'de geçen dosya önce → sonra (düşen / yeni geçen). Sonra: `code` kullanım sayımı, Ghidra tanımının dayanağı, T1–T6, düşen dosyaların kalıpları ve önerin, GK-A kapısı sonucu, "ölü kod" yorumu yoklamasının sayıları ve 20 örneğin sınıfları, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
