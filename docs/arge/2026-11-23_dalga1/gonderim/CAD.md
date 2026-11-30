# CAD — ÇA-D: biçimleyici ve raporlar çıktı ağacını tanır (A-39, A-44; A-43 Ç-4; Opus; `output_formatter.py` zinciri)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 ve sonundaki güncellemeler; disk kuralı), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-39, A-42, A-43 Ç-4, A-44), `docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md` (§2.1 tüketici envanteri T10–T17, §6, §8, **§9.4**), `cikti/CA-B.md` (dizin dosyasının şeması ve ekleri), **`cikti/CA-C.md` ("ÇA-D için notlar")**, `karadul/reconstruction/output_formatter.py` (`_copy_project_tree`, `_build_readme`, `_output_tree_lines`), `karadul/reconstruction/report_generator.py` ve rapor şablonları (`report.json`, `report.md`, `report.html` üreten kod), `karadul/reconstruction/c_project_builder.py` (yalnız OKU: `function_index.json` ve derleme dosyalarının üretimi).

## Neden

Çıktı ağacının yeni düzeni (`ad`) kurucuda hazır ve dizin dosyası her düzende yazılıyor; ama kullanıcıya giden **temiz çıktı** (`out/`) ve raporlar bundan habersiz: README eski iki düzeyli dökümü basıyor, raporlar dizin dosyasını ve düzeni anmıyor, kopyalanan `compile_commands.json`'daki `directory` alanı ara ağacın yolunu gösteriyor (bayat). Bu paket biçimleyiciyi ve raporları dizin dosyasına bağlar. Öntanım `kume` olduğu için bugünkü kullanıcının göreceği tek fark yeni rapor bölümü ve düzeltilmiş `directory` alanıdır.

## Ana oturumun hükümleri

1. **Paketin tanımı tasarım §9.4'tür** (dört kalem) + aşağıdaki iki ek.
2. **Gerçek veri (sahte veri yasağı):** rapora ve README'ye giren her sayı dizin dosyasının `sayim` bölümünden okunur. Dizin dosyası yoksa (eski çalışma alanı, dizin yazılamadı) bölüm HİÇ basılmaz; varsayılan sayı, yer tutucu ya da "0" yazılmaz. Test: dizinsiz çıktıda bölümün yokluğu.
3. **`kume` düzeninde fark yalnız bu olmalı:** S8'in 8 çıktısında `out/` altında değişen dosyalar: `report.json` (yalnız yeni `output_tree` bölümü), `report.md` / `report.html` (yalnız yeni bölüm), README (yalnız yeni satırlar), `compile_commands.json` (yalnız `directory` alanı). Kaynaklar, başlıklar, ad haritası, öbür rapor alanları bayt eşit. Başka fark çıkarsa DUR.
4. **`report.json` `output_tree` bölümü:** `duzen`, dizin dosyasının göreli yolu, `sayim`'dan seçilen alanlar (işlev, dosya, dizin, adı addan gelen dosya, çakışma eki, kısaltma, en uzun yol; `ad` düzeninde `birlesik_dosyadan_cikan`), varsa `dusus_nedeni` (istenen düzen uygulanmadıysa raporda GÖRÜNÜR olmalı) ve `ad_kodda_yok`. Alan adlarını dizin dosyasındakilerle aynı tut; yeniden adlandırma.
5. **README (`OutputFormatter._build_readme`, `_output_tree_lines`):** düzenin adı; "bir işlevi adresinden bul: `function_index.json`" satırı; `ad` düzeninde dil ağaçlarının (`go/`, `objc/`, `swift/`) kısa açıklaması ve üst dizin başına dosya sayısı (Ollama'da `go/` altında 221 alt dizin var: iki düzeyli döküm tek satırda kalır; sayıyla yaz). `kume` düzeninde var olan metin korunur, yalnız yeni satırlar eklenir.
6. **Ek 1 — bayat `directory` alanı (A-43 Ç-4):** temiz çıktıya kopyalanan `compile_commands.json`'daki `directory` (ve mutlak dosya yolu taşıyan öbür alanlar) kopyalandığı yerin yolunu göstermeli. Düzeltme kopyalama anında, biçimleyicide; kurucunun üreticisine dokunma. Aynı sorunu taşıyan başka kopyalanan dosya varsa (`c_cpp_properties.json` vb.) say ve aynı kuralla düzelt; düzeltemediğini yaz.
7. **Ek 2 — başlıklar ve dil dizinleri:** `ad` düzeninde `include/<grup>__….h` başlıklarının ve `src/go/…` ağacının temiz çıktıya eksiksiz kopyalandığını göster (dizin dosyasındaki her `dosya` temiz çıktıda var ve o adres başlığını taşıyor).
8. **Hiçbir şey çalıştırılmaz; Ghidra koşusu yok.** Ölçüm, kayıtlı çalışma alanlarında biçimleyicinin yeniden oynatılmasıyla (PUV6b / PUV6c'nin yöntemi; belgelerine bak) ya da kurucu + biçimleyici zinciriyle (`dizin_olc.py`'nin kurduğu proje üstünde). Yöntemi ilerleme dosyana yaz; iki düzende de koş.
9. **`config.py`'ye yazmazsın.** Yeni ayar gerekmez.

## Ölçüm

- Girdiler (salt okunur): S8'in 8 çıktısı `ANA/s8_taban_534e252b`, Ollama kabul `ANA/ollama_kabul`; ÇA-C'nin öbür girdileri (terminal-notifier, Rectangle) `CA-C.md`'de.
- A-42: önce `debian/coreutils/cat` (iki düzen), sonra hepsi.
- Disk: koşu kökünde aynı anda en çok iki kolun ağacı dursun; biterken `ozet/` dışını sil (ORTAK_D1 "12:3x güncellemesi").

## Ön kayıt (ölçümden ÖNCE ayrı commit: `cikti/on_kayit_CA_D.md`)

H1 hüküm 3 (S8 8 / 8: `kume` düzeninde yalnız sayılan farklar). H2 rapor sayıları = dizin dosyasının `sayim`'ı (iki düzen; S8 + Ollama). H3 dizinsiz çıktıda bölüm yok (test + gerçek bir eski çalışma alanı). H4 `directory` alanı temiz çıktının yolunu gösteriyor (8 / 8) ve bayat yol taşıyan kopyalanmış dosya sayısı 0. H5 `ad` düzeninde temiz çıktı eksiksiz (hüküm 7; Ollama 13 688 kayıt). H6 mutant ≥ 8, hepsi ölür. Beklentilerini sayıyla yaz.

## Yazabileceğin dosyalar

`karadul/reconstruction/output_formatter.py` (yalnız README, ağaç dökümü, kopyalama sonrası yol düzeltmesi), `karadul/reconstruction/report_generator.py` ve rapor şablon dosyaları (yalnız yeni bölüm), yeni `tests/test_ca_d_rapor.py`, yeni `scripts/measurement/mutation_specs_ca_d.json`, yeni ölçüm betiği `scripts/measurement/rapor_agac_olc.py`, yeni `docs/arge/2026-11-19_mythos/cikti/{CA-D,on_kayit_CA_D}.md`. Biçimleyiciye ve rapor üreticisine bakan eski mutasyon tanımlarını yeniden koş; bayatlayanı düzelt ve yaz. Bir test dosyası rapor alanlarını sabitlediği için kırılırsa yamasını `yamalar/CAD__<dosya>.patch` olarak bırak (kendin uygulama) ve tam takımı yamalı kopyayla da koş. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/CAD/`.

## Dokunma

`karadul/reconstruction/{c_project_builder,cikti_agaci,c_type_recoverer}.py`, `karadul/reconstruction/gerikurma/`, `karadul/ghidra/` (başka bir ajan `headless.py`'de çalışıyor), `karadul/config.py`, `ui/` (ÇA-F), `karadul/lm/` (ÇA-G), `scripts/measurement/{harita_olc,dizin_olc,agac_olc}.py` (ÇA-E), biçimleyicinin ad haritası ve aday ayırma işlevleri (`_build_naming_map`, `_separate_candidates`: PUV zinciri).

## Sıra

1. Biçimleyiciyi ve rapor üreticisini oku; yeniden oynatma yöntemini seç ve yaz. 2. Ön kayıt → commit. 3. `report.json` bölümü + md / html → commit. 4. README → commit. 5. `directory` düzeltmesi → commit. 6. Küçük sınama (cat, iki düzen). 7. S8 + Ollama (H1–H5). 8. Mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de `kume` düzeninde sayılan farkların dışında değişen dosya (0 beklenir); rapor sayıları = dizin sayımı mı (iki düzen); bayat yol taşıyan kopyalanmış dosya önce → sonra. Sonra H1–H6, yeniden oynatma yöntemi, README'nin iki düzendeki yeni satırları (örnek), `dusus_nedeni`'nin raporda görünüşü, test / mutant sayıları, bırakılan yamalar, eski tanımların durumu, commit listesi, ÇA-E / ÇA-F için notlar, koşu kökünün yolu, silinen ve kalan boyut.
