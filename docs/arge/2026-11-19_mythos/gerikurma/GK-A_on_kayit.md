# GK-A ön kaydı — derlenebilirlik ölçüm aracı, taban ve kapı

Yazıldı: 2026-11-28 12:4x, ölçümden ÖNCE (bu dosya kendi commit'inde; hash'i `GK-A.md`'de). Paketin tanımı: `GERI_KURMA_TASARIM.md` §8.1; gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKA.md`; koşullar `ORTAK_D1.md` §8.

Tutmayan beklenti silinmez, eşik sonradan değişmez.

## Sabitler (ölçümden önce yazıldı)

| Konu | Değer |
|---|---|
| Derleyici | `/usr/bin/clang` = Apple clang 21.0.0 (clang-2100.4.1.1), ana makine üçlüsü `arm64-apple-darwin27.2.0` (GK-0'daki sürümün aynısı; 12:40'ta `clang --version` ile görüldü) |
| Temel bayraklar | GK-0 betiğininkiler aynen: `-fsyntax-only -std=c11 -I<proje>/include -ferror-limit=0 -fno-color-diagnostics -fno-caret-diagnostics -fno-diagnostics-fixit-info -fdiagnostics-show-category=name` |
| Önsöz kipi | `-D_TYPES_H_ -include <önsöz>`; önsöz metni GK-0 betiğinin `ONSOZ_METNI`'si bayt bayt aynı |
| Hedef üçlüsü kipi | ek `--target=<üçlü> -ffreestanding`; üçlü çıktının `report.json`'ından: biçim `pipeline.stages.identify.stats.target_type`, mimari önce `pipeline.stages.static.stats.universal_slice`, yoksa `report_sections.anti_debug.summary` içindeki `(<biçim>/<mimari>:` künyesi. Eşleme: ELF + arm64 → `aarch64-unknown-linux-gnu`, ELF + x86_64 → `x86_64-unknown-linux-gnu`, Mach-O / evrensel + arm64 → `arm64-apple-macos`, Mach-O + x86_64 → `x86_64-apple-macos`. Biçim ya da mimari bulunamazsa o çıktının hedef kipi sayı üretmez ("hedef bilinmiyor") |
| Nesne kipi | `-fsyntax-only` yerine `-c -o <koşu kökü>/…/nesne/<birim>.o`; nesne `/usr/bin/nm -defined-only` ile okunur; hiçbir nesne bağlanmaz, çalıştırılmaz |
| Eşzamanlı iş | 4 |
| Tohum | 20261124 (GK-0'nunki); Ollama ürün kipi örneklemi: `random.Random("20261124:mac/Ollama")` ile sıralı dosya listesinin karıştırılması, ilk 1 000 |
| Girdi kökleri (salt okunur) | `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` (8 çıktı) ve `…/ANA/ollama_ba_kapali/out`; yan yana sayım için `…/ANA/s8_taban_ed28e36b/` (8 çıktı) |
| Koşu kökü | `~/karadul_olcum/runs/dalga1-2026-11-23/GKA/` (özet `ozet/`) |

## Önce küçük sınama (A-42)

- **K0 (küçük sınama, büyük ölçümden önce):** yeni araç ve GK-0 betiği debian/cat'te (109 dosya), ana makine üçlüsünde, ürün ve önsöz kiplerinde yan yana koşulur. Beklenti: 109 / 109 dosyada her iki kipte `hata_K`, `hata_G`, `hata_kendi_K`, `hata_baslik_K`, `ayristirma_hatasi`, `islev_sayisi`, `govdesi_temiz_islev_K` / `_G` alanları birebir aynı. Tutmazsa 9 çıktılık ölçüm koşulmaz; fark dosya düzeyinde ayrılır.

## Hipotezler (tasarım §8.1'den aynen; ölçülebilir tanımları ölçümden önce)

- **H1:** yeni araç ana makine üçlüsünde §1.2 ve §1.3 tablolarının dosya ve hata sayılarını **birebir** yeniden üretir (9 / 9 çıktı; aynı clang sürümü).
  - Karşılaştırılan sütunlar. §1.2 (ürün kipi; S8 8 çıktının tamamı, Ollama 1 000 dosyalık örneklem): `.c` ölçülen / toplam, işlev, dosya geçer K, işlev: dosyası geçer, hata toplam, başlıkta, kendi satırlarında hatasız dosya, kendi satırlarında ayrıştırma hatasız dosya (dosya başına başlık hatası türetilmiş sütundur; ayrıca yazılır). §1.3 (önsöz kipi; 9 çıktının tamamı): `.c`, işlev, dosya geçer K, dosya geçer G, ayrıştırma hatasız dosya (B0), işlev: dosyası geçer K, işlev: gövdesi temiz K, gövdesi temiz G, hata K.
  - "Birebir" = her hücrede tam sayı eşitliği. Kaynak: GK-0'nun özet JSON'ları (`GK0/ozet/derlenebilirlik_{urun_s8,urun_ollama,onsoz}.json`).
  - Ek denetim (hipotez değil, sonucu yazılır): Ollama örnekleminin 1 000 dosyalık listesi GK-0'nunkiyle (`GK0/urun_ollama/mac__Ollama/dosyalar.jsonl`) küme olarak ve sıra olarak aynı; ve her ölçümde dosya düzeyinde `hata_K` eşitliği (dosya sayısı). Tutmayan her sayı için fark dosya düzeyinde ayrılır.
- **H2:** hedef üçlüsünde ELF çıktılarında `+sdk_cakismasi` sınıfı 0'a iner.
  - Tanım: 7 Debian (ELF) çıktısında, hedef üçlüsü kipinde, her dosyanın tam hata sayımında (`sayim`, dosya başına kesilmeyen sayım) sınıf adı `+sdk_cakismasi` içeren hata sayısı 0. Ürün kipinde (7 çıktının tamamı) ve önsöz kipinde (7 çıktının tamamı) ayrı ayrı; ikisi de 0 olmalı. Ana makine üçlüsündeki "önce" sayısı aynı tanımla yeni araçla sayılır.
  - Hedef üçlüsünün sınıf dağılımını nasıl değiştirdiği (yeni sınıf, ör. dosya bulunamadı) sayıyla yazılır; eşik yok.
- **H3:** işlev sayısı farkı (sezgisel ↔ `definition_signatures`) her çıktıda ≤ %2.
  - Tanım: çıktının bütün `.c` dosyalarında (Ollama dahil 13 159 dosyanın tamamı; derleyici gerekmez) sezgisel sayım toplamı S ve `karadul.reconstruction.c_project_builder.definition_signatures` sayım toplamı D; `|S − D| / D ≤ 0,02`, 9 / 9 çıktıda. Sayısı farklı dosya sayısı ayrıca yazılır.
- **H4:** mutant ≥ 6, hepsi ölür (`scripts/measurement/mutation_specs_gk_a.json`).

## Yan beklentiler (hipotez değil; sonucu yazılır)

- **Y1:** yeni S8 tabanı (`s8_taban_ed28e36b`) ana makine üçlüsünde ürün ve önsöz kiplerinde `s8_taban_534e252b` ile aynı sayıları verir (gönderim: `.c` gövdeleri 24 Kasım'da 8 / 8 ham eşitti). Önce iki kökün `src/**/*.c` ve `include/*.h` dosyaları sha256 ile karşılaştırılır.
- **Y2:** nesne kipi (`-c`) ile `-fsyntax-only` aynı dosyalarda geçer (önsöz kipi, hedef üçlüsü); geçen her dosyanın nesnesinde dosyadaki işlevlerin simgesi tanımlı. Fark sayıyla yazılır.
- **Y3:** araç salt okunur kılınmış geçici bir girdi kopyasında (`chmod -R a-w`) hatasız koşar ve kopyada hiçbir dosya değişmez (sha256 listesi önce / sonra).

## Kabul (tasarım §8.1)

H1–H4; tam takım yeşil; araç hiçbir girdi köküne yazmaz (Y3'ün sınaması).

## Kapı sözleşmesi (bu pakette tam takıma bağlanmaz; ORTAK_D1 §8, gönderim hüküm 6)

Karşılaştırma kipi: yeni ölçümün her (çıktı, kip, üçlü) için birim kümesi tabanınkiyle adres anahtarıyla karşılaştırılır. Birimin basamağı: B1 (K ile hata 0) > B0 (ayrıştırma hatası 0) > hiçbiri. Çıkış kodu: 0 geriye gitme yok · 1 geriye gitme var (birim listesi basılır) · 2 kullanım ya da girdi hatası (taban okunamadı, çıktı eksik, derleyici sürümü ya da bayraklar tabanınkinden farklı) · 3 derleyici yok (sayı üretilmez).
