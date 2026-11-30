# CAB — ÇA-B: adres ↔ dosya dizini her düzende (`function_index.json`; A-39, A-44; Opus; `c_project_builder.py` zinciri)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-39, A-42, **A-44**), `docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md` (tamamı; paketinin tanımı §9.2; şema §6; kararlılık §7; ortak noktalar §11), **`docs/arge/2026-11-19_mythos/cikti/CA-A.md` "ÇA-B için notlar" (çekirdeğin girdi sözleşmesi; aynen uygulanır)**, `karadul/reconstruction/cikti_agaci.py` (ÇA-A'nın çekirdeği; içe aktarırsın), `scripts/measurement/agac_olc.py` (`koken_kayitlari`: köken kaydının okunma tarifi), `gerikurma/GK-B.md` (kurucuya en son dokunan paket; yeniden oynatma yöntemi).

## Neden

Çıktı ağacının yeni düzeni (dosya adı addan, dizin paketten / sınıftan) üç adımda geliyor: çekirdek (ÇA-A, main'de), dizin dosyası (bu paket), yeni düzenin kendisi (ÇA-C). Bu paket **hiçbir dosyanın yerini değiştirmez**: bugünkü (`kume`) ağacın yanına, her işlevin adresini dosyasına bağlayan `function_index.json`'ı yazar. Arayüz, KaradulLM, ölçüm araçları ve geri kurma hattı yolu bundan sonra buradan okuyacak; düzen değişince kırılmayacaklar.

## Ana oturumun hükümleri (tasarım belgesinin önüne geçer)

1. **Paketin tanımı tasarım §9.2'dir** (beş kalem, kabul / ön kayıt). Girdi sözleşmesi `CA-A.md` "ÇA-B için notlar" 1–5'tir.
2. **Ağaç bayt eşit kalır.** `function_index.json` dışında `out/src` altındaki hiçbir dosya değişmez (bilinen iki fark tasarımda yazılı). Değişiyorsa DUR, farkı yaz.
3. **Köken kaydı ad haritasından değil kaynağından okunur** (not 2). Okuma tek yardımcı işlevde; alan adları `naming_labels.py` sabitlerinden. `agac_olc.py`'nin `koken_kayitlari` tarifi ölçüm betiğidir: ürün kodu onu içe aktarmaz, aynı kuralı çekirdeğin yanında yazar ve **ikisinin aynı sonucu verdiğini testle ve ölçümle gösterirsin** (yedi girdide adres başına aynı kayıt).
4. **"Kodda uygulanmış mı" denetimi (not 2 "Dikkat"):** dizine yazılan `ad`, o birimin kodundaki işlev adıyla aynı olmalı. Aynı değilse ad dizine YAZILMAZ, kayıt `ad_kodda_yok` nedeniyle sayılır (kaç işlev, hangi çıktıda). Uydurma eşleme yok.
5. **Not 7'deki okumalar onaylandı** (ana oturum; A-44'ün devamı): kurucunun ayrılmış adına inen gövde her dizinde adres eki alır; dizin harf çakışmasında bugünkü dizin eksiz kalır; yol sınırı çakışma ekinden sonra ölçülür; dizin dosyasında `kume` alanı kümenin dizinidir (`subsystem_<küme>`), `grup` kökü `.`, ek alan `guven`. Şema sürümü `karadul-function-index/1` kalır; bu dört nokta şemanın belgesine (tasarım §6'ya dokunmadan, kendi ilerleme dosyana) yazılır.
6. **Not 6 (tek tanım) ÇA-C'nindir:** kurucudaki sabitleri bu pakette çekirdeğe taşıma; yalnız `test_kurucu_sabitleriyle_esit`'in hâlâ geçtiğini göster.
7. **Tembel kip (tasarım §10 madde 7):** decompile edilmemiş işlev `dosya: null` + neden ile listelenir; `static/tembel_durum.json` varsa oradan, yoksa alan boş. Alan adlarını ÖL-10'un belgesiyle eşle ve yaz.
8. **`geri_kurma.json` ile ortak yazım (K-10 d):** `adres` alanı `// Address:` başlığındaki yazımdır (küçük harf, `0x`'siz). GK hattı bu dosyayı adres anahtarıyla okuyacak: adres başına tam bir kayıt.
9. **Öntanımda değişen ürün davranışı:** yalnız yeni dosya (`function_index.json`) ve iki yeni sayaç. Var olan hiçbir rapor alanı değişmez.
10. **Hiçbir şey çalıştırılmaz; Ghidra koşusu yok;** ölçüm Ghidra'sız yeniden oynatmayla (`CProjectBuilder`, kayıtlı `reconstructed/annotated` girdisi). `config.py`'ye yazmazsın.

## Ölçüm

- **Taban sende üretilir:** aynı yeniden oynatma betiğini önce taban commit'inin koduyla (ayrı çıktı dizini), sonra kendi kodunla koş; karşılaştırma bu ikisi arasındadır. Girdiler (salt okunur): S8'in 8 çıktısı `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` ve Ollama kabul çalışma alanı `ANA/ollama_kabul/`. Çıktıyı girdi kökünün içine YAZMA.
- **A-42 küçük sınama:** önce yalnız `debian/coreutils/cat` (taban ↔ sen bayt eşit mi; dizin sayıları tutuyor mu); sonra 8 + Ollama.
- **Çekirdekle çapraz denetim:** `agac_olc.py`'nin `kume` düzeni için hesapladığı yol / sayım ile senin yazdığın dizin dosyası adres adres aynı olmalı (Ollama kabulde işlev 13 688, dosya 13 157; `ÇA-A.md` tam ölçüm tablosu).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `cikti/on_kayit_CA_B.md`)

Tasarım §9.2'nin kabul cümlesi + : H1 dokuz girdide `function_index.json` dışındaki dosyalar tabanla bayt eşit; H2 dizindeki işlev sayısı = `project_functions_total` ve her kaydın dosyası diskte, o adres başlığını taşıyor; H3 iki ardışık koşuda dizin dosyası bayt eşit; H4 çekirdekle çapraz denetimde fark 0; H5 `ad_kodda_yok` sayısı (beklentini yaz; yedi girdide 0 beklenir); H6 mutant ≥ 6, hepsi ölür; `test_p18_cikti_agaci.py` ve `test_c_project_builder_saglamlik.py` değişmeden geçer.

## Yazabileceğin dosyalar

`karadul/reconstruction/c_project_builder.py` (yalnız `build`, `_BuildLedger`, `_check_placement` ve dizin dosyasını yazan yeni yardımcılar), `karadul/pipeline/steps/project_build.py` (yalnız iki sayaç), `karadul/reconstruction/cikti_agaci.py` (yalnız köken kaydı okuyucusu çekirdeğe konacaksa; var olan işlevlerin davranışı değişmez), yeni `tests/test_ca_b_dizin.py`, `scripts/measurement/mutation_specs_ca_b.json`, yeni ölçüm betiği `scripts/measurement/dizin_olc.py`, `docs/arge/2026-11-19_mythos/cikti/{CA-B,on_kayit_CA_B}.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/CAB/`. Kurucuya bakan eski mutasyon tanımlarını (`grep -l c_project_builder scripts/measurement/mutation_specs_*.json`) yeniden koş; bayatlayanı düzelt ve yaz.

## Dokunma

`c_project_builder.py`'nin `GHIDRA_TYPEDEF_LINES`, `_build_types_h` ve derleme dosyası üreticileri (GK-B), yerleşim ve dosya adlandırma kuralları (ÇA-C), `c_type_recoverer.py`, `output_formatter.py`, `report_generator.py` (ÇA-D), `karadul/reconstruction/gerikurma/` (GK-D3 aynı anda çalışıyor), `karadul/ghidra/`, `karadul/config.py`, `ui/`, `karadul/lm/`.

## Sıra

1. Ön kayıt → commit. 2. Okuyucu + dizin yazımı + denetim + sayaçlar + testler (kalem başına ayrı commit). 3. Küçük sınama (cat). 4. 8 + Ollama (H1–H5). 5. Mutasyon. 6. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: dokuz girdide `function_index.json` dışında değişen dosya sayısı (0 beklenir) ve dizindeki işlev sayısı / `project_functions_total` (girdi başına). Sonra H1–H6, `ad_kodda_yok` ve `dosya: null` sayıları nedenleriyle, dizin dosyasının boyutu (girdi başına), çekirdekle çapraz denetim, test / mutant sayıları, eski tanımların durumu, commit listesi, ÇA-C ve GK-H için notlar, koşu kökünün yolu ve boyutu.
