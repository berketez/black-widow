# GKKT — GK-KT: kitaplık imza tablosu, ilk dilim (çalışma zamanı ve libc ailesi) (A-41, A-43; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-41, A-42, A-43), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §2.2, §4, §9.2 (risk 2: "derlenir kılmak için uydurma"), `gerikurma/GK-C.md` (tamamı; "GK-M için notlar" madde 4), `gerikurma/GK-C2.md` (tamamı; ürün kipi ölçümünün kolları K0 / K1 / K2 ve tip kümesi), `gerikurma/K1_INCELEME.md` ("İ-3'ün arkasındaki asıl mesele"), `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi}.py`, `scripts/arge/gerikurma/{onsoz_olc,urun_onsoz_olc}.py`.

## Neden

Önsöz üreticisi, içe aktarılan bir işlevin imzasını Ghidra bilmiyorsa bildirim yazmıyor (`imza_bilinmiyor`); o işlevi çağıran birim derlenmiyor. Ana oturumun yoklaması (`scripts/arge/gerikurma/imza_yoklama.py`; çıktı `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/imza_yoklama/ad_siklik.json`): S8'in 8 çıktısında 4 872 çağrı çifti, 448 tekil ad; **çiftlerin %27,7'si tek bir işlev** (`__stack_chk_fail`, yığın koruması), ilk 10 ad %46,8, ilk 100 ad %78,6. Baştaki adlar derleyicinin ve libc'nin belgeli çalışma zamanı işlevleri (`__stack_chk_fail`, `__fprintf_chk`, `__snprintf_chk`, `__isoc23_sscanf`, `err`, `dcgettext`, `strlcat`, `__libc_start_main`, `__cxa_finalize` …); kuyruk kitaplığa özel (sqlite3, libevent, ncurses). Bu paket yalnız birinci grubu, **belgeli ve makinece denetlenebilir** bir tabloyla kapatır.

## Ana oturumun hükümleri

1. **Tablo bir olgu tablosudur; tahmin tablosu değildir.** Her kayıt: C adı → dönüş tipi, parametre tipleri, değişken argümanlı mı, dönmez mi, `kaynak` (hangi yayımlanmış belge: ISO C, POSIX, LSB Core, Itanium C++ ABI, BSD libc kılavuz sayfası; bölüm / sayfa adıyla) ve `dogrulama` (`sdk` ya da `belge`). İmzasından emin olmadığın ad tabloya GİRMEZ; "tablo dışı" diye sayılır. Tabloya giren ailelerin listesi senin ön kaydında yazılı olur.
2. **Kapsam (yalnız bunlar):** (a) derleyici / bağlayıcı çalışma zamanı: `__stack_chk_fail`, `__libc_start_main`, `__cxa_finalize`, `__cxa_atexit`, `__gmon_start__`, `__assert_fail`, `__assert_rtn`, `__errno_location`, `__error`, `__ctype_*_loc` ailesi; (b) glibc'nin denetimli (`__*_chk`) ve C23 takma adlı (`__isoc23_*`, `__isoc99_*`) işlevleri: imza, temel işlevin imzasından LSB'de yazılı kuralla türer; (c) ISO C ve POSIX'in standart kitaplık işlevlerinden yoklama listesinde geçenler; (d) BSD ekleri: `err` / `errx` / `warn` / `warnx` ailesi, `strlcpy`, `strlcat`, `strtonum`; (e) `dcgettext` / `dgettext` / `gettext`. **Kapsam dışı:** kitaplığa özel API'ler (`sqlite3_*`, `event_*`, `evbuffer_*`, `bufferevent_*`, ncurses, zlib …): tabloya girmez, çift sayıları "tablo dışı: kitaplık" diye raporlanır (kaynağı o kitaplığın başlığıdır; ayrı karar).
3. **Makine denetimi 1 (SDK):** adı bu makinedeki macOS SDK başlıklarında bildirilen her kayıt için test, ilgili başlığı içerip tablodaki bildirimi yeniden yazar ve `clang -fsyntax-only` ister: uyumsuz yeniden bildirim derleme hatasıdır. Geçen kayıt `dogrulama: "sdk"` olur. Denetim tutmuyorsa TABLO düzeltilir; denetim gevşetilmez. SDK'da olmayan ad (glibc'ye özel) `dogrulama: "belge"` kalır ve ayrı sayılır.
4. **Makine denetimi 2 (Ghidra ile çapraz):** S8 ve Ollama dökümlerinde aynı adın Ghidra'ca **bilinen** imzası varsa (başka ikilide ya da aynı ikilide), tablo kaydıyla karşılaştırılır (parametre sayısı, değişken argüman, dönüş `void` mi). Uyuşmayan her ad listelenir ve nedeni yazılır; açıklanamayan uyuşmazlık 0 olmalı.
5. **Makine denetimi 3 (çağrı noktası):** değişken argümanlı olmayan her kayıt için S8'deki çağrı noktalarının argüman sayısı tablodaki sayıyla karşılaştırılır; uyuşmayan çağrı oranı ad başına raporlanır (yüksek oran = şüpheli kayıt ya da decompile hatası; hangisi olduğu yazılır).
6. **Dönmez işlevler:** belgeli sözleşmesi "dönmez" olan kayıt (`abort`, `exit`, `_exit`, `_Exit`, `__stack_chk_fail`, `__assert_fail`, `__assert_rtn`, `err`, `errx`, `longjmp` …) `donmez=True` taşır ve bildirimi `_Noreturn` ile yazılır. Tablo `DONMEYEN_ADLAR` kümesini dışarı verir (K1'in "işlev sonlandırıcıyla bitmeli" kuralı ve K2 bunu kullanacak; bağlamayı sen yapma).
7. **Mach-O ad yazımı:** Mach-O çıktısında içe aktarılan ad simge biçimindedir (`___stack_chk_fail` = C adı `__stack_chk_fail`). Tablo C adıyla anahtarlıdır; arama, biçim Mach-O ise baştaki tek `_`'yi atar. Biçimi dökümden oku, addan tahmin etme. Simgeye bağlama (`__asm__` etiketi) bu paketin işi DEĞİL (GK-H).
8. **Bağlanma noktası:** `bildirim.py`'de yalnız `imza_bilinmiyor` kararının verildiği yer: tabloda kayıt varsa bildirim tablodan yazılır, kaynak kodu yeni bir sabit olur (`imza_tablosu`). Ghidra'nın bildiği imzanın önüne GEÇMEZ. Tablo kapalıyken (öntanım parametre) üretilen önsöz bugünküyle bayt eşit kalır.
9. **Tipler:** tablodaki bildirimin andığı tip (`FILE`, `size_t`, `va_list`, `jmp_buf` …) GK-C2'nin tip kümesi kuralından geçer; kümede yoksa var olan `tip_eksik` kuralı işler. Tip uydurma; gerekiyorsa tamamlanmamış yapı bildirimi (`struct _IO_FILE;`) gibi derleyicinin kabul ettiği en az bildirimi kullan ve kaç bildirimde gerektiğini say.
10. **Ürüne bağlama yok** (GK-M'in işi): yalnız modül + ölçüm. Ürün çıktısı değişmez.
11. **Yığın koruması deyimi bu paketin konusu değil:** `__stack_chk_fail` bildirimi birimi derlenir kılar; özgündeki kanarya denetiminin adayda nasıl derlendiği (çift koruma, bayt eşitliği) GK-G'nin kalemidir. Gördüğünü not et, düzeltme.
12. **Hiçbir şey çalıştırılmaz;** yalnız `clang -fsyntax-only` / `-c`. Ghidra koşusu yok. Ağ yok: belgeleri bellekten yazıyorsan `dogrulama` alanı bunu dürüstçe gösterir (`belge`), makine denetimleri onu sınar.

## Ölçüm

- GK-C2'nin ürün kipi ölçümüne yeni kol: **K3 = K2 + imza tablosu**. Var olan kolların sayıları (S8 K0 / K1 / K2 = 877 / 1 631 / 1 705; Ollama 887 / 1 106 / 1 106) önce senin worktree'nde yeniden üretilir; tutmuyorsa DUR.
- Girdiler (salt okunur): `ANA/s8_taban_534e252b` (8 çıktı), `ANA/ollama_ba_kapali`; GK-C2'nin kullandığı ürün ağaçları için `GK-C2.md` "Ortam" bölümüne bak.
- A-42: önce yalnız `debian/cat`.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-KT_on_kayit.md`)

H1: S8'de `imza_bilinmiyor` çağrı çifti K2 → K3'te en az %40 azalır (ana oturumun TAHMİNİ: aileler toplamı ≈ %44; kendi beklentini ayrıca yaz). H2: K3'te geçen dosya sayısı S8 ve Ollama (beklentini sayıyla yaz; eşik yok). H3: tablo bildirimlerinin doğurduğu yeni hata (çelişen bildirim, tip) sınıf sınıf sayılır; taslağın kendi tanımıyla çelişki ayrı satır. H4: SDK denetimi: `sdk` etiketli kayıtların hepsi geçer. H5: Ghidra çapraz denetiminde açıklanamayan uyuşmazlık 0. H6: tablo kapalıyken önsöz bayt eşit (9 / 9 çıktı). H7: mutant ≥ 8, hepsi ölür. Sayım: kayıt sayısı (`sdk` / `belge` ayrı), aile başına kapanan çift, "tablo dışı: kitaplık" ve "tablo dışı: emin değil" çift sayıları.

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/gerikurma/imza_tablosu.py`, `karadul/reconstruction/gerikurma/bildirim.py` (yalnız hüküm 8'in bağlanma noktası ve yeni kaynak sabiti), `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K3 kolu; var olan kolların sonucu değişmez), yeni `tests/test_gk_kt_imza_tablosu.py`, `scripts/measurement/mutation_specs_gk_kt.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-KT.md` (ilerleme) ve `GK-KT_on_kayit.md`. `bildirim.py`'ye bakan eski mutasyon tanımlarını (`mutation_specs_gk_c.json`) yeniden koş; bayatlayanı düzelt ve yaz. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKKT/`.

## Dokunma

`karadul/reconstruction/gerikurma/{karsilastir_komut,tip_kumesi,__init__}.py` (GK-D3 `karsilastir_komut.py`'de çalışıyor), `scripts/arge/gerikurma/{k1_olc,cift_kumesi,onsoz_olc,derlenebilirlik}.py`, `karadul/reconstruction/{c_project_builder,cikti_agaci}.py` (ÇA-B çalışıyor), `karadul/ghidra/`, `karadul/config.py`, `karadul/reconstruction/api_param_db.py`.

## Sıra

1. Var olan kolları yeniden üret. 2. Ön kayıt → commit. 3. Tablo + SDK denetimi (aile başına ayrı commit). 4. Bağlanma noktası + testler. 5. Küçük sınama (cat). 6. S8 + Ollama (H1–H6). 7. Çapraz denetimler (hüküm 4, 5). 8. Mutasyon. 9. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de `imza_bilinmiyor` çifti K2 → K3; geçen dosya S8 ve Ollama K2 → K3. Sonra H1–H7, tablo kayıt sayısı (`sdk` / `belge`), aile başına kapanan çift, tablo dışı kalanların dökümü (kitaplık / emin değil), üç makine denetiminin sonuçları (uyuşmazlık listesi), yeni hata sınıfları, `DONMEYEN_ADLAR`'ın içeriği, test / mutant sayıları, commit listesi, GK-G / GK-H / GK-M için notlar, koşu kökünün yolu ve boyutu.
