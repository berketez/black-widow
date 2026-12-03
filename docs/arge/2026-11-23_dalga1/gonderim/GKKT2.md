# GKKT2 — GK-KT2: imza tablosunun ikinci dilimi — temel kitaplık işlevleri (`memcpy`, `memset`, `strlen`, `bzero` …) ve `__stack_chk_guard` satırları (PLAN E-3; A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-41, A-42, A-46, A-47), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (§0, **E**, F), `docs/arge/2026-11-19_mythos/gerikurma/GK-KT.md` ve `GK-KT_on_kayit.md` (tablonun kuralları: olgu tablosu, `sdk` / `belge` doğrulaması, emin olunmayan ad girmez), `gerikurma/GK-VT3.md` (veri kayıtları; **`__stack_chk_guard` 2 317 hata satırı ve neden tabloya girmediği**), `gerikurma/GK-DO1.md` (13 davranış farkının sınıfları: temel kitaplık çağrısının arayüzü), `gerikurma/GK-H0.md` (bağlama yoklaması; arayüz farkı sınıfları), `gerikurma/GK-C3.md` (çelişki kuralı), `karadul/reconstruction/gerikurma/imza_tablosu.py` (tamamı), `karadul/reconstruction/gerikurma/bildirim.py` (tablonun bağlandığı yer; `Arayici`), `tests/test_gk_kt_imza_tablosu.py`.

## Neden

1. Önsözde bildirimi Ghidra'nın (çoğu yanlış ya da eksik) imzasından yazılan temel kitaplık işlevleri var: `memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `strcpy`, `bzero`, `malloc`, `free` … Ghidra bu adların imzasını ikiliden çıkarıyor (dönüş `void`, parametre eksik / fazla, `long` ↔ `size_t`); sonuç ya derleme hatası (`too few / too many arguments`: en üst basamakta ilk hata sınıfının %36'sı, 1 187 dosya) ya da derlenip yanlış arayüzle çağırma (GK-DÖ1'in davranış farkları, GK-H0'ın arayüz farkı). Belgeli imzası olan ad için kaynak tablo olmalı.
2. `__stack_chk_guard` geçen satırlarda 2 317 hata: GK-VT3'e göre çoğu veri tipinden değil, `__stack_chk_fail(&__stack_chk_guard,0,…)` çağrısında işlev imzasının (`void (void)`) argüman sayısıyla çatışması (Ghidra artığı: dönmez işlev çağrısına yazmaç artıklarını argüman diye yazıyor).

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** bugünkü S8 tabanında (`ANA/s8_taban_716ae688`; hazır değilse bekle) (a) içe aktarılan işlev adlarının envanteri: ad, kaç ikilide, bildirimi bugün nereden geliyor (tablo / Ghidra imzası / `imza_bilinmiyor` / çelişki), kaç çağrı yeri, kaç dosyada o ada bağlı derleme hatası (K4 ve K5 kollarının hata dökümünden; ilk hata ve herhangi hata ayrı); (b) tabloda OLMAYAN adlardan ISO C / POSIX belgeli olanların listesi, hata sayısına göre sıralı; (c) `__stack_chk_guard` / `__stack_chk_fail` satırlarının sınıfları (argüman fazlası; adres alma; veri tipi; başka), sayılarıyla; Mach-O ve ELF ayrı.
2. **Tabloya ekle (olgu tablosunun kuralıyla):** (b)'deki adlardan imzası yayımlanmış belgede yazılı olanlar (ISO C §7 `string.h`, `stdlib.h`, `stdio.h`, `ctype.h`; POSIX.1-2017; BSD `bzero` / `strlcpy` ailesi kılavuzu). Her kayıt `kaynak` + `dogrulama` taşır; `sdk` doğrulaması var olan testteki gibi `clang -fsyntax-only` ile yeniden bildirim sınamasıdır. İmzasından emin olunmayan ad girmez, sayılır. Kitaplığa özel API'ler (sqlite3, ncurses, zlib, libevent …) yine kapsam dışı. Hedefi sayıyla seç: en çok hata taşıyan adlardan başla; en az 60 yeni ad ya da hata satırlarının %90'ını kapsayan küme (hangisi önce gelirse; sayıyı ön kayda yaz).
3. **Tablo ↔ çağrı yeri çatışması gizlenmez:** tablo imzası doğruyken çağrı yeri yanlış argüman sayısıyla yazılmışsa (Ghidra'nın çağrı yerinde kurtardığı argüman eksik / fazla) dosya yine derlenmez: bu doğru davranıştır (yanlış çağrı derlenir kılınmaz). Böyle dosyaları SAY ve sınıfla (eksik argüman / fazla argüman / değişken argümanlı işlev; GK-VA1 ve F-1'in girdisi). Tabloyu çağrıya uydurma.
4. **`__stack_chk_guard` satırları:** sınıflamadan sonra dar ve KANITLI bir çare varsa yaz (ör. dönmez `__stack_chk_fail` çağrısındaki argümanların işlev imzasında karşılığı yokken önsöz bildiriminin ne olması gerektiği: belgeli imza `void __stack_chk_fail(void)`; çağrıdaki fazla argüman decompile artığıdır ve çare çağrı metnini değiştirmeyi gerektirir → bu pakette YAPMA, sayıp öner). Derlenir kılmak için bildirimi gevşetmek (`void __stack_chk_fail()` / değişken argüman) YASAK: gerekçesiyle "yapılmadı" yaz.
5. **Davranış denetimi:** yeni geçen dosyalardan örneklem (en az 30 işlev ya da hepsi) K2 öykünmesiyle özgün ikiliye karşı (GK-DÖ1'in yöntemi; Ghidra kuyruğu); ayrıca tablo eklenince DÜŞEN dosyalar tek tek sınıflanır (beklenen: yanlış çağrıyı artık derleyici yakalıyor). K2 damga yazmaz (A-47).
6. **Ürün çıktısı (PLAN §0):** tablo `bildirim.py` üstünden hem ölçüm kollarına hem ürün adımına (`analysis.geri_kurma=onsoz`) aynı yoldan gider; iki sayıyı da ver. Bayrak kapalı çıktı bayt eşit.
7. **Ad hattı kapısı:** bu paket decompile metnini değiştirmez; `src/` bayt eşit.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-KT2_on_kayit.md`)

Envanter yazıldıktan sonra: T1 eklenecek ad sayısı ve kapsadığı hata satırı payı. T2 S8'de derlenen dosya, K4 ve K5 kolları, önce → sonra (yeni geçen ve düşen ayrı; tahminini yaz). T3 "çağrıda argüman sayısı / tipi" ilk hata sınıfı 1 187 → beklentin (artabilir: gerekçesiyle). T4 düşen dosyaların hepsi hüküm 3 anlamında "yanlış çağrıyı derleyici yakaladı" sınıfında (başka sınıf 0). T5 `sdk` doğrulaması: yeni kayıtların hepsi geçer. T6 K2 örnekleminde tablodan kaynaklanan `fark_var` 0. T7 ürünün kendi çıktısı = ölçüm kolu, dosya dosya. T8 bayrak kapalı bayt eşit. T9 mutant ≥ 12, hepsi ölür; `mutation_specs_gk_kt.json` yine ölür. T10 `__stack_chk_guard` sınıf tablosu (yalnız sayım; çare yazılmadıysa 2 317 değişmez).

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/imza_tablosu.py`; `tests/test_gk_kt_imza_tablosu.py` (bayatlayan), yeni `tests/test_gk_kt2_temel_kitaplik.py`; `scripts/measurement/mutation_specs_gk_kt.json` (bayatlayan), yeni `scripts/measurement/mutation_specs_gk_kt2.json`; yeni `scripts/arge/gerikurma/temel_kitaplik_olc.py` (envanter, kıyas, sınıflama); yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-KT2.md` (ilerleme) ve `GK-KT2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT2/`.

## Dokunma

`scripts/arge/gerikurma/urun_onsoz_olc.py` (GK-G1 yeni kol ekliyor: yalnız içe aktar / komut satırından kullan; önce → sonra kıyasını kod sürümüyle yap: taban için `git worktree add` ile `716ae688`'de ikinci ağaç ya da tabanın kayıtlı kol çıktısı), `karadul/reconstruction/gerikurma/{bildirim,birim,donusum}.py` (`bildirim.py`'de değişiklik gerekiyorsa yama + bildir), `karadul/pipeline/steps/geri_kurma.py`, `karadul/config.py`, `karadul/ghidra/`, `ANA/`.

## Sıra

1. Envanter (a), (b), (c). 2. Ön kayıt → commit. 3. Tablo kayıtları (aile aile ayrı commit + `sdk` sınaması). 4. S8 ölçümü (A-42: önce `cat`, `sort`); düşen dosyaların sınıflaması. 5. Ürün çıktısı = kol. 6. K2 örneklemi. 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır İKİ sayı: S8'de derlenen dosya, **ürünün kendi çıktısıyla** (bayrak `onsoz`) ve ölçüm koluyla (K4, K5; önce → sonra; yeni geçen / düşen). Sonra: eklenen ad sayısı ve aileleri, girmeyen adlar ve nedeni, T1–T10, düşen dosyaların sınıfları, çağrı yeri arite sınıfları (F-1'in girdisi), `__stack_chk_guard` sınıf tablosu ve önerin, K2 örneklemi, test / mutant sayıları, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
