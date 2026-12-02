# GKVA1 — GK-VA1: değişken argümanlı işlevler — hesaplamayla tanıma ve çağrı yerinde eksik argümanların geri getirilmesi (tasarım + ilk dilim) (A-41, A-42, A-46; Mythos)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil, bütün güncellemeler), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, sabit ürün ağacı), `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-41, A-42, A-46, A-47, A-49), **`docs/arge/2026-11-19_mythos/gerikurma/GK-DO1.md` ("13 `fark_var`'ın nedeni": 8'i eksik değişken argüman; "dizgi sabiti → tamsayı parametre, programın işlevi" 2 549 geçiş; `GKDO1/ozet/elle_inceleme.md`)**, `gerikurma/GK-AS1_ON_TASARIM.md`, `GK-AS1.md`, `GK-AS2.md` (imza işleme geçişi, politikalar, başlatıcı), `gerikurma/GK-C3.md` (arayüz kanalı b gözlemi), `gerikurma/GK-E3.md` ve `GK-E4a.md` (K2'nin kanalları, bilinen kusurlar), `gerikurma/GK-KT.md` (imza tablosunda `degisken` alanı), `karadul/ghidra/{imza_isleme,imza_karari}.py` (tamamı), `karadul/ghidra/headless.py` (imza işlemenin çağrıldığı yer; döküm), `scripts/arge/gerikurma/{imza_isleme_olc,k2_aday_olc,urun_onsoz_olc,ad_bagi_olc}.py`.

## Neden

"Derlenen ama aynı davranmayan" kodun bugün ölçülen en büyük tek sınıfı: değişken sayıda argüman alan işleve yapılan çağrıda Ghidra argümanları eksik yazıyor. GK-DÖ1'in elle incelediği 13 karşı örnekli farkın 8'i bu (hepsi mac/tmux): özgün kod çağrıdan önce değerleri okuyup yığına yazıyor, decompile çıktısı yalnız biçim dizgisini geçiriyor. Çağrılan çoğunlukla **programın kendi işlevi** (günlükleme / hata / biçimli dizgi sarmalayıcıları); Ghidra onun değişken argümanlı olduğunu bilmiyor. Aynı sınıfın derleme tarafındaki izi: "dizgi sabiti → tamsayı parametre, programın işlevi" 2 549 dönüşüm geçişi (S8).

İki ABI, iki ayrı düzenek (doğrula; ana oturumun okuması, ölçüm değil):
- **Apple arm64:** adlandırılmış parametreler yazmaçta, değişken argümanların HEPSİ yığında. Çağıran `bl`'den önce `[sp, #k]`'ya yazar; çağrılan `va_start`'ta gelen yığın argüman alanının adresini alır.
- **AAPCS64 (Linux):** değişken argümanlar adlandırılmışların ardından yazmaçlarda (x0–x7, v0–v7), taşan yığında. Çağrılan girişte kullanılmamış argüman yazmaçlarını yazmaç saklama alanına döker (`va_list` yapısı: `__stack`, `__gr_top`, `__vr_top`, `__gr_offs`, `__vr_offs`).

## Ana oturumun hükümleri

1. **Tanıma (hesaplamayla; ad ve imza veritabanı kullanmadan):** bir işlevin değişken argümanlı olduğunu makine kodundan çıkaran ölçüt, iki ABI için ayrı: çağrılanda `va_start` izi (yukarıdaki düzenekler; P-code / komut düzeyinde tanım) ve çağıranlarda destekleyici kanıt (Apple: çağrıdan önce giden argüman alanına yazma; AAPCS64: aynı çağrılanın çağrı yerlerinde değişen sayıda argüman yazmacı kurulması). Adlandırılmış parametre sayısını da çıkar (son adlandırılmış parametre = `va_start`'ın ikinci argümanı; biçim dizgisinin konumu). **Gerçek zemin:** Debian yedi ikilide `dbgsym` (DWARF: `DW_TAG_unspecified_parameters`); kesinlik ve kapsama, örnek ve tekil işlev düzeyinde, Wilson alt sınırıyla (A-13 / A-14: bir kanalın öntanımda iş görmesi için alt sınır ≥ 0,909 ve ≥ 3 program). mac/tmux'ta gerçek zemin yok: debian/tmux ile aynı kaynak olduğunu kullanabilirsin (kanıt düzeyini yaz) ve K2 davranışıyla sına. Kütüphane işlevleri (`printf` ailesi) için kaynak belgeli imza tablosudur (`imza_tablosu`'nun `degisken` alanı): tablo ↔ hesaplama çelişkisini say.
2. **İşleme:** tanınan işlevin imzası Ghidra veritabanına değişken argümanlı olarak işlenir (`setVarArgs`; adlandırılmış parametre sayısıyla) — var olan imza işleme geçişinin içinde, **yeni bir politika değeriyle** (öneri: `kanit_v2` = `kanit_v1` + bu kural; `config.py`'ye dokunmadan: politika adı zaten dizgi). Öntanım değişmez (bayrak kapalı; politika öntanımı `kanit`).
3. **Çağrı yeri (asıl soru; ölç):** imza değişken argümanlı işlendikten sonra Ghidra'nın decompile çıktısı çağrı yerlerinde eksik argümanları geri getiriyor mu? İki ABI'de ayrı ölç (özellikle Apple arm64: yığındaki değişken argümanlar). Getirmiyorsa seçenekleri tasarla ve en az birini küçük sınamada dene: (a) çağrı yerine özel imza geçersiz kılma (Ghidra'nın çağrı başına imza geçersiz kılma düzeneği; biçim dizgisinden argüman sayısı ve türü: Ghidra'nın kendi değişken argüman / biçim dizgisi çözümleyicisi kurulumda var mı, hangi adla, öntanımda açık mı: `support/analyzeHeadless` belgeleri ve kurulum dizini; ağ yok); (b) programın kendi sarmalayıcıları için "biçim dizgisi konumu"nun hesaplanması (çağrılan `va_list`'ini ve bir parametresini `v*printf` ailesine geçiriyorsa o parametre biçim dizgisidir: belgeli tablo + veri akışı); (c) çağıranın giden argüman alanına yazdıklarından argüman sayısı (biçim dizgisi olmayan değişken argümanlı işlevler için). Her seçeneğin kör noktasını yaz. **Uydurma argüman yazılmaz:** sayısı ya da yeri kanıtlanamayan çağrı yeri olduğu gibi kalır ve sayılır.
4. **Ölçüm (A-42: önce en küçük gerçek sınama — GK-DÖ1'in 8 çiftinden 2–3'ünü içeren mac/tmux işlevleri ve `debian/coreutils/cat`; sonra mac/tmux ve debian/tmux; süre kalırsa S8):**
   - tanıma: kesinlik / kapsama (Debian, dbgsym);
   - çağrı yeri: değişken argümanlı çağrılana yapılan çağrılarda argüman sayısı önce → sonra (özgün ikilideki kurulan argüman sayısına karşı: hesapla; eşit / eksik / fazla);
   - **davranış:** GK-DÖ1'in 8 çifti ve tohumlu örneklem (≥ 100 işlev; değişken argümanlı çağrı içerenlerden) K2 ile önce → sonra, bugünkü main'in motoruyla: `fark_var` / arayüz / `fark_yok` / `hükümsüz`; yeni `fark_var` çıkarsa DUR ve incele. K2'nin bilinen kusuru: hüküm imzası yük altında oynayabilir; çift çift hükümle karşılaştır;
   - derlenebilirlik: K4 / K5 geçen dosya önce → sonra (düşen dosya tek tek); K5'te "dizgi sabiti → tamsayı parametre" dönüşüm sayısı;
   - ad hattı: değişen işlev adı ve yerel ad kaydı sayısı (yalnız say; `ad_bagi_olc.py`).
5. **A-46 aynen** (yalnız P-code yorumlama; hiçbir hedef ikili çalıştırılmaz); K2 damga yazmaz (A-47). Ghidra / JVM açan her koşu `~/karadul_olcum/ghidra_kuyruk.sh GKVA1 <etiket> <komut>`; aynı anda en çok bir koşun; kendi dalının ürünü için sabit ürün ağacı.
6. **Bu paket tasarım + ilk dilimdir:** sert sona kadar bitmeyen kısım için **adım adım uygulanabilir plan** yaz (hangi dosya, hangi ölçüt, hangi ölçüm; Opus'un uygulayabileceği açıklıkta). Ölçülmemiş kod commit'lenmez.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-VA1_on_kayit.md`)

İki ABI için tanıma ölçütünün tam tanımı; çağrı yeri seçenekleri. VA1 tanıma kesinliği (beklentin; Wilson alt sınırı) ve kapsaması. VA2 imza işlendikten sonra çağrı yerinde argümanların kendiliğinden gelme payı, ABI başına (beklentin). VA3 GK-DÖ1'in 8 çiftinden kaçında `fark_var` kalkar (beklentin). VA4 yeni `fark_var` 0. VA5 K4 / K5'te düşen dosya 0; yeni geçen (beklentin). VA6 bayrak kapalı ve `kanit` / `kanit_v1` politikalarında çıktı değişmez (bayt eşit; `cat` + bir tmux). VA7 belirlenimcilik (aynı ikili iki koşu). VA8 saf karar işlevleri için test ≥ 20, mutant ≥ 12, hepsi ölür; `imza_isleme.py` / `imza_karari.py`'ye bakan eski mutasyon tanımları yine ölür.

## Yazabileceğin dosyalar

`karadul/ghidra/imza_karari.py` (yeni politika ve değişken argüman kararı; saf), `karadul/ghidra/imza_isleme.py` (kanıtın toplanması, işleme, çağrı yeri), yeni `karadul/ghidra/degisken_arguman.py` (gerekirse; saf ölçütler), `karadul/ghidra/headless.py` (yalnız yeni kanıtın dökümü gerekiyorsa ve en küçük değişiklikle; bayrak kapalıyken döküm bayt eşit kalmalı), `scripts/arge/gerikurma/imza_isleme_olc.py` (yalnız yeni politika kolu), yeni `scripts/arge/gerikurma/degisken_arguman_olc.py`, yeni `tests/test_gk_va1_degisken_arguman.py`, bayatlayan testler (adını yaz), yeni `scripts/measurement/mutation_specs_gk_va1.json`, bayatlayan eski mutasyon tanımı (adını yaz), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-VA1.md` (ilerleme + tasarım + kalan iş planı) ve `GK-VA1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKVA1/`.

## Dokunma

`karadul/config.py` (yeni alan gerekiyorsa yama bırak), `karadul/reconstruction/` (hiçbir dosya: GK-M1, GK-VT3, GK-AD1 çalışıyor), `scripts/arge/gerikurma/` altındaki öbür betikler (içe aktar), `ANA/`, `GKAS2/`, `GKDO1/`, `~/karadul_olcum/downloads/`.

## Sıra

1. İki ABI'de düzeneğin doğrulanması (birkaç bilinen işlevde komut düzeyinde) ve Ghidra'nın var olan değişken argüman desteğinin envanteri. 2. Ön kayıt → commit. 3. Tanıma ölçütü + testleri → commit; Debian'da kesinlik / kapsama. 4. İşleme (yeni politika) → commit; küçük sınama (VA2, VA3). 5. Çağrı yeri seçeneği (gerekiyorsa) → küçük sınama. 6. mac/tmux, debian/tmux; davranış, derlenebilirlik, ad hattı. 7. Mutasyon; tam takım. 8. Kalan iş planı.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: tanımanın kesinliği ve kapsaması (Debian, dbgsym); çağrı yerinde eksik argümanlı çağrı sayısı önce → sonra (ABI başına); GK-DÖ1'in 8 çiftinde ve örneklemde K2 önce → sonra. Sonra: iki ABI'de düzeneğin doğrulaması, tanıma ölçütünün son tanımı, Ghidra'nın var olan desteğinin envanteri, VA2'nin cevabı (imza işlenince argümanlar kendiliğinden geliyor mu), denenen çağrı yeri seçeneği ve kör noktaları, VA1–VA8, kalan iş için adım adım plan, test / mutant sayıları, commit listesi, sabit ürün ağacının ve koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
