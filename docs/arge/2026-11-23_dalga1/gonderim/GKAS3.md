# GKAS3 — GK-AS3: ad bağı kayma ölçümü — imza işleme açılınca kurtarılan adlar yanlış değişkene gidiyor mu (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-27, A-34, A-35, A-41, A-42; "ad kanalı susturulmaz, düzeltilir"), **`docs/arge/2026-11-19_mythos/gerikurma/GK-AS1_ON_TASARIM.md` §2.5 ve §3 karar 4 (öntanımda açmanın ön koşulu: kabul 0 kayan bağ)**, `gerikurma/GK-AS1.md` ("Ad hattı örnekleri", "Öntanımda açma için eksik ölçümler"), **`gerikurma/GK-AS2.md` (tamamı; EV2 kolu, doğruluk tabloları, dwz'li DWARF okuyucu)**, `karadul/ghidra/headless.py` (yerel değişken / `pcode_high_vars` dökümü; P16d), yerel ad kaydını üreten adımlar (`reconstructed/param_naming_map.json`'u yazan kod: bul ve adını yaz), `scripts/arge/gerikurma/imza_isleme_olc.py` (`ad`, `dogruluk` alt komutları).

## Neden

İmza işleme geçişi (bayrak arkasında) bugünün en büyük tek kaldıracı: S8'de derlenen dosya 1 807 → 2 180 (ana oturumun birleşik ölçümü; EV2 kolu, K4 zinciri). Öntanımda açılmasının yazılı ön koşulu **ad bağı kayma ölçümüdür** ve hiç yapılmadı. Risk: adlandırıcıların çoğu Ghidra'nın yerel adlarına (`uVar1`, `param_2` …) bağlanıyor; imzalar işlenip yeniden decompile edilince aynı Ghidra adı **başka bir değeri** gösterebilir ve kurtarılan ad sessizce yanlış değişkene gider. "Ad haritası bayt eşit" bunu yakalamaz (anahtar aynı kalır). GK-AS1 yalnız saydı: yerel ad kaydı değişen 952 işlev; nitelik ölçülmedi.

Bu paket ölçümdür: ürün koduna dokunmaz. Çıktısı Berke'nin "imza işleme öntanımda açılsın mı" kararının girdisidir.

## Ana oturumun hükümleri

1. **Girdiler (salt okunur; yeni ürün koşusu yok):** K = `ANA/s8_taban_82595172` (bayrak kapalı), E = `GKAS2/s8_E` (`kanit`), EV2 = `GKAS2/s8_EV2` (`kanit_v1`, son biçim). Bu köklerin ürün kodu aynı değil (K bugünkü main `82595172`; E / EV2 GK-AS2 dalı): ad hattı dışı farkları (ör. `types.h` satırı, yorumlar) ölçümü etkilemiyor mu, ilk iş olarak göster (`cat`'te K ↔ GK-AS2'nin kendi K koşusu varsa onunla; yoksa farkın yalnız beklenen sınıflardan geldiğini say).
2. **Değişken kimliği (yapısal ölçümün temeli):** bir yerel / parametrenin iki decompile arasında "aynı değişken" olup olmadığı Ghidra adından DEĞİL depolamadan belirlenir: (işlev adresi, depolama: yazmaç ya da yığın ofseti, ilk tanım / kullanım adresi). Kaynak: ürünün döktüğü yüksek değişken kaydı (`pcode_high_vars`); dökümde yoksa ya da yetmiyorsa nedenini yaz ve en yakın sağlam vekili tanımla (kör noktasıyla). Kimliği kurulamayan değişken "belirsiz" sayılır, hiçbir tarafa yazılmaz.
3. **Yapısal sayım (K ↔ E, K ↔ EV2; işlev işlev, bağ bağ):** her kurtarılan yerel ad bağı (işlev, Ghidra anahtarı → ad) için dört sınıf: **korundu** (aynı ad aynı değişkende), **kaydı** (aynı ad, iki kolda farklı değişkende), **düştü / eklendi** (bir kolda var öbüründe yok), **adı değişti** (aynı değişken, farklı ad). "Kaydı" sınıfının her örneği için adlandırıcı kanalı (hangi kanal verdi) ve değişkenin iki koldaki depolaması yazılır. En az 30 "kaydı" örneği (ya da hepsi) elle incelenir: gerçekten yanlış değişkene mi gitti, yoksa imza işleme değişkeni böldü / birleştirdi ve ad doğru yerde mi kaldı.
4. **Doğruluk (asıl karar girdisi; Debian 7 ikili, `dbgsym`; GK-AS2'nin dwz'li DWARF okuyucusu):** kurtarılan yerel ve parametre adlarının kaynaktaki adla karşılaştırması (projenin var olan ad ölçütüyle: tam eşitlik ve "tek mod / gevşek" biçim; hangi ölçütü kullandığını ve nereden aldığını yaz), K ↔ E ↔ EV2: doğru / yanlış / yargılanamayan; **doğru → yanlış** ve **yanlış → doğru** geçişleri, kanal kanal. DWARF değişkeni ile decompile değişkeninin eşlenmesi yine depolamadan (konum ifadesi); eşlenemeyen "yargılanamayan".
5. **İşlev adları:** K ↔ EV2 değişen işlev adı (GK-AS2: E'ye göre 0; K'ya göre 3) ayrıca yazılır.
6. **Karar tablosu (son çıktı):** "öntanımda açılırsa ad hattında ne olur": kayan bağ sayısı (kabul ölçütü 0'dı: tutuyor mu), doğrulukta net değişim, hangi kanallar etkileniyor, kaymayı önlemenin yolu (ör. adlandırıcının Ghidra adı yerine depolama kimliğine bağlanması: yalnız öneri).
7. **Sahte veri yok:** kimliği ya da gerçek adı kurulamayan her şey "belirsiz / yargılanamayan" sütununda; paydalar açık.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-AS3_on_kayit.md`)

Değişken kimliğinin tanımı, sınıfların tanımı, ad ölçütü. B1 "kaydı" sınıfı K ↔ EV2 (beklentin, sayıyla; kabul ölçütü 0). B2 elle incelenen "kaydı" örneklerinde gerçekten yanlış değişkene giden pay (beklentin). B3 doğrulukta doğru → yanlış ≤ yanlış → doğru (beklentin, sayıyla). B4 kimliği kurulabilen bağ payı (beklentin; düşükse ölçüm zayıftır: yaz). B5 iki koşu aynı sayıları verir. B6 betiğin saf işlevleri için test ≥ 12, mutant ≥ 8, hepsi ölür.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/arge/gerikurma/ad_bagi_olc.py`, `tests/test_gk_as3_ad_bagi.py`, `scripts/measurement/mutation_specs_gk_as3.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AS3.md` (ilerleme dosyası) ve `GK-AS3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKAS3/`. Depoya gerçek ad dökümü girmez (yalnız sayı; örnek gerekiyorsa Ghidra'nın öntanımlı adları ve standart kitaplık adları).

## Dokunma

`karadul/` (hiçbir dosya), var olan betikler ve testler (içe aktar), `ANA/`, `GKAS2/`, `~/karadul_olcum/downloads/`.

## Sıra

1. Girdilerin ad hattı dışı farkı; yerel ad kaydını üreten kod ve yüksek değişken dökümünün alanları. 2. Ön kayıt → commit. 3. Betik + testleri → commit. 4. A-42: `debian/coreutils/cat` ve `sort` (uçtan uca, elle sağlama). 5. S8 yapısal sayım. 6. Debian 7 ikilide doğruluk. 7. "Kaydı" örneklerinin elle incelemesi. 8. Karar tablosu. 9. İkinci koşu, mutasyon. 10. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: K ↔ EV2'de kayan bağ sayısı (payda: kimliği kurulabilen bağ) ve elle incelemede gerçekten yanlış değişkene giden sayı; yerel / parametre adı doğruluğunda doğru → yanlış ve yanlış → doğru. Sonra: değişken kimliğinin tanımı ve kör noktası, sınıf tablosu (K ↔ E, K ↔ EV2), kanal kanal döküm, elle incelenen örneklerin sınıfları, karar tablosu ve önerin, B1–B6, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
