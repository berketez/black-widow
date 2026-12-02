# GKVT3 — GK-VT3: kitaplık verileri için imza tablosu (`stderr`, `stdout`, `optind` …) (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47), **`docs/arge/2026-11-19_mythos/gerikurma/GK-KT.md` (işlev imza tablosu: olgu tablosu, `sdk` / `belge` doğrulaması, "emin olunmayan ad girmez")**, `gerikurma/GK-VT2.md` (veri bildirimi kuralları, `_` öneki kuralı), **`gerikurma/GK-DO1.md` ("tekil bildirilmiş veri simgesinin değeri" 5 374 geçiş; K2'nin kör noktası: "içe aktarılan ad eşlenemedi")**, `gerikurma/GK-H0.md` (çözülmeyen adlar: içe aktarım, adresli veri; ELF'te `_` + içe aktarılan veri 7 ad), `gerikurma/GK-MO1.md` (Mach-O'da içe aktarılan adın C adı), `karadul/reconstruction/gerikurma/{imza_tablosu,bildirim,donusum}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,veri_bildirimi_olc,donusum_olc,baglama_yokla}.py`, `tests/test_gk_kt_imza_tablosu.py`, `tests/test_gk_vt2_veri_bildirimi.py`.

## Neden

İçe aktarılan kitaplık **verilerinin** (`stderr`, `stdout`, `stdin`, `optarg`, `optind`, `environ`, `__stack_chk_guard` …) tipi önsözde bilinmiyor; kullanım biçiminden tahmin ediliyor ve çoğu tamsayı / `undefined8` biçiminde bildiriliyor. Sonuçları (GK-DÖ1'in ölçümü): S8'de 22 283 tamsayı ↔ işaretçi geçişinin **5 374'ü** bu sınıf (`fprintf(stderr, …)` çağrısında `stderr` tamsayı görünüyor); dönüşüm kuralı bunları derletiyor ama K2 bu işlevlerin çoğunda hüküm veremiyor (dönüşümlü işlevlerde `hükümsüz` %38,5). Doğru çare dönüşüm değil, doğru bildirim: `extern FILE *stderr;`. İşlevler için aynı işi GK-KT'nin tablosu yapıyor; veri için tablo yok.

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** S8'de içe aktarılan veri simgeleri (özgün ikilinin içe aktarım / dinamik simge dökümünden; türü nesne olanlar): ad, kaç ikilide, çıktıda kaç başvuru, bugün önsöz hangi biçimde bildiriyor, K4'te bu ada bağlı hata ve K5'te bu ada yazılan dönüşüm sayısı. Adın çıktıdaki yazımları (`stderr`, `_stderr`, `PTR_stderr_…`, Mach-O'da `___stderrp`) ve her yazımın anlamı (değer mi, adres mi, GOT yuvası mı): GK-VT2'nin `_` öneki kuralıyla ilişkisi.
2. **Tablo (olgu tablosu; GK-KT'nin kurallarıyla):** ad → C tipi, `kaynak` (belge ve bölüm), `dogrulama` (`sdk`: bu makinedeki SDK başlığında bildiriliyor ve tablodaki bildirim başlıktan sonra yeniden yazılınca `clang -fsyntax-only` hatasız; `belge`: SDK'da yok, glibc / POSIX belgesinden). **Tipinden emin olunmayan ad girmez, listelenir.** Yer: `imza_tablosu.py`'de ayrı kayıt türü (işlev kayıtlarıyla karışmaz) ve `Arayici` üstünden aynı arayüz; böylece çağıran betikler ve (yazılmakta olan) ürün adımı değişmeden tabloyu görür. Makroyla sunulan adlar (`errno`; Mach-O'da `stderr` = `__stderrp`) için koddaki gerçek simgeyi yaz (`__stderrp`'nin tipi `FILE *`), makroyu değil.
3. **Önsöz kuralı (dar):** içe aktarılan veri adı tabloda varsa bildirim tablodan yazılır (`extern FILE *stderr;`), kaynağı `imza_tablosu`; tabloda yoksa bugünkü kural aynen. Adın çıktıdaki yazımı adres ya da yuva anlamı taşıyorsa (hüküm 1'in bulgusu) tablo tipi o anlama göre türetilir ya da kural o yazımda uygulanmaz: uydurma yok, sayılır. Programın kendi verisine dokunulmaz.
4. **Ölçüm (A-42: önce `cat` ve `tree`; sonra 8 ikili; üç kök: bayrak kapalı taban, `GKAS2/s8_E`, `GKAS2/s8_EV2`):** K4 ve K5 kollarında geçen dosya önce → sonra (düşen dosya tek tek, nedeniyle); K5'te yazılan dönüşüm sayısı (beklenti: "tekil veri simgesinin değeri" sınıfı büyük ölçüde kalkar); yeni geçen ve dönüşümü kalkan işlevlerden tohumlu örneklemde (≥ 150) K1 ve K2 önce → sonra: **`hükümsüz` payı ve nedeni** (asıl beklenen kazanç: "içe aktarılan ad eşlenemedi" azalır mı; azalmıyorsa nedeni K2 motorundadır: yalnız yaz, `oykun.py`'ye dokunma), yeni `fark_var` çıkarsa DUR ve incele. Bağlama: `baglama_yokla.py` ile çözülmeyen ad sınıfları önce → sonra.
5. **A-46 aynen;** K2 damga yazmaz. Yeni ürün koşusu yok (girdiler hazır, salt okunur). Ghidra kuyruğu yalnız K2 için: `~/karadul_olcum/ghidra_kuyruk.sh GKVT3 <etiket> <komut>`.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-VT3_on_kayit.md`)

Sayım tablosu, tablo kayıtlarının listesi ve kaynakları, kuralın tam metni. V1 K4 geçen dosya (taban 1 807; EV2 3 021) → beklentin; düşen 0. V2 K5 geçen dosya (taban 2 765; EV2 3 795) → beklentin; düşen 0. V3 K5'te yazılan dönüşüm 22 137 → beklentin. V4 K2 `hükümsüz` payı (dönüşümlü örneklemde %38,5) → beklentin. V5 yeni `fark_var` 0. V6 tablo kayıtlarının `sdk` sınaması hepsi geçer. V7 belirlenimcilik. V8 mutant ≥ 10, hepsi ölür; GK-KT / GK-VT2 / GK-C3 mutantları yine ölür.

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/imza_tablosu.py` (yalnız veri kayıtları ve arayüzü), `karadul/reconstruction/gerikurma/bildirim.py` (yalnız veri bildiriminin tablo dalı), `tests/test_gk_kt_imza_tablosu.py` ve `tests/test_gk_vt2_veri_bildirimi.py` (bayatlayan), yeni `tests/test_gk_vt3_veri_tablosu.py`, yeni `scripts/measurement/mutation_specs_gk_vt3.json`, bayatlayan eski mutasyon tanımı (adını yaz), yeni `scripts/arge/gerikurma/veri_tablosu_olc.py`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-VT3.md` (ilerleme dosyası) ve `GK-VT3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT3/`.

## Dokunma

`bildirim.py`'nin işlev bildirimi kısmı (GK-C3), `karadul/reconstruction/gerikurma/{donusum,oykun,tip_kumesi}.py`, `scripts/arge/gerikurma/` altındaki var olan betikler (içe aktar), `karadul/reconstruction/c_project_builder.py`, `karadul/ghidra/`, `karadul/config.py`, `ANA/`, `GKAS2/`.

## Sıra

1. Sayım ve yazımların anlamı. 2. Ön kayıt → commit. 3. Tablo + `sdk` sınaması → commit. 4. Önsöz kuralı + testleri → commit. 5. `cat`, `tree`; sonra üç kökte K4 / K5 (V1–V3). 6. K1 / K2 (V4, V5), bağlama. 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de K4 ve K5 geçen dosya önce → sonra (taban ve EV2); K5'te yazılan dönüşüm önce → sonra; örneklemde K2 `hükümsüz` payı önce → sonra. Sonra: sayım tablosu, yazımların anlamı, tablo kayıtları ve kaynakları (girmeyenler ve nedeni), kuralın son metni, V1–V8, K2 körlüğü için not, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
