# CAA — ÇA-A: çıktı ağacının saf çekirdeği (A-39, A-44; yalnız yeni dosya)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§8 dahil; §8 bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-2, A-13, A-14, A-19, A-34, A-35, A-39, A-44), `docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md` (tamamı; paketinin tanımı §9.1, kuralın kendisi §3–§6).

## Neden

Bugünkü çıktıda dosya adı Ghidra'nın decompile anındaki adıdır ve sonra hiç değişmez: Ollama'da 13 157 dosyanın 12 138'i `FUN_<adres>.c`, 9 448'i tek dizinde. Ad kurtarma dosyanın içini değiştiriyor, yerini değil. Karar A-39: dosya adı kurtarılan addan, dizin adın geldiği üst verinin kendi yapısından (Go paket yolu, ObjC sınıfı, Swift modülü). Bu paket o kuralın saf çekirdeğini yazar: yol türetme, çakışma çözümü, dizin dosyası şeması. Ürüne bağlama sonraki paketlerin (ÇA-B, ÇA-C) işi.

## Ana oturumun hükümleri (tasarım belgesi §9.1'in önüne geçer)

1. **Paketin tanımı tasarım belgesi §9.1'dir:** beş kalem, dosya listesi, ön kayıt. Kuralın her dalı §3 (yol türetme), §4 (hangi ad girer), §5 (karakter kümesi, çakışma, uzunluk, tersinirlik), §6 (dizin dosyası şeması). Kararlar A-44'te: K-1 … K-14 belgede önerildiği gibi; K-2 (Go'da `kendi` / `bagimlilik` / `standart` dizin düzeyi) öneriyle yürür ama **tek bir parametreyle kapatılabilir** yazılır (belgenin "sınıf dizinsiz" kolu; iki kolun sayıları Ek A'da).
2. **Saf işlev:** çekirdek dosya okumaz, dosya yazmaz, saat ya da `hash()` kullanmaz. Girdi: adres → karar kaydı, adres → küme yolu, ana modül. Çıktı: adres → yol + dönüşüm listesi + sayım. Sıralama her yerde açık anahtarla; karma olarak yalnız sha1.
3. **Yeniden tanımlama yok (CLAUDE.md §11):** `paket_adi`, `paket_sinifi`, `c_identifier`, `AD_ESIGI`, etiket sabitleri, `GO_SINIF_ESLEME` içe aktarılır. §5'in sabitleri (gövde sınırı 120, yol sınırı 200, özet boyu 8, `cat-` öneki, sınıf dizini adları) yeni modülde tek yerde tanımlanır; test ve ölçüm betiği oradan içe aktarır.
4. **Uydurma hiyerarşi yok:** adı uygun olmayan fonksiyon bugünkü yolunda kalır; adsız fonksiyon çağıranına bakılarak pakete yerleştirilmez; C'de yeni dizin açılmaz; RTTI dizine girmez (§3.4).
5. **Ürün davranışı değişmez:** yeni modül hiçbir yerden çağrılmaz. `karadul/reconstruction/c_project_builder.py`'ye, `output_formatter.py`'ye, `config.py`'ye yazmazsın (bayrak ÇA-C'nin yamasıdır).
6. **Ölçüm salt okur:** `scripts/measurement/agac_olc.py` koşu köklerine yazmaz; çıktısı kendi koşu kökünde. Ghidra koşusu yok.
7. **Ölçülmeyen dallar birim testiyle:** ObjC kategorisi (`cat-`), dizin adı harf çakışması, 200 karakterlik yol sınırı, Windows'un ayrılmış adları gerçek çıktılarda 0 örnekli (§10 madde 6): her biri için yapay girdili test yazılır ve ilerleme dosyasında "gerçek ikilide ölçülmedi" diye işaretlenir.
8. **Kuru sayım betiği (`scripts/arge/cikti/kuru_agac.py`) durur, değiştirilmez.** Yeni betik onu içe aktarmaz; çekirdeği kullanır. İki betiğin aynı girdide aynı sayıları verdiği gösterilir (ön kaydın sayıları zaten kuru sayımdan).

## Yazabileceğin dosyalar

Hepsi yeni: `karadul/reconstruction/cikti_agaci.py`, `tests/test_ca_a_yol.py`, `scripts/measurement/agac_olc.py`, `scripts/measurement/mutation_specs_ca_a.json`, `docs/arge/2026-11-19_mythos/cikti/CA-A.md` (ilerleme), `docs/arge/2026-11-19_mythos/cikti/on_kayit_CA_A.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/CAA/`.

## Ön kayıt

Tasarım belgesi §9.1'in "Kabul / ön kayıt" paragrafı aynen (Ollama kabul, terminal-notifier, tmux, zstd sayıları). Girdi kökleri 2026-11-28 12:38'de yerinde: `ANA/ollama_kabul`, `PUV6b/acik/hedef/{terminal-notifier,Rectangle}`, `PUV5/urun/acik/mac/{tmux,terminal-notifier}`, `ANA/s8_taban_534e252b/debian/zstd/zstd`. Ek hükümler: H-ek-1: iki karma tohumunda (`PYTHONHASHSEED` 0 ve 12345) ve girdi sırası karıştırıldığında dizin dosyası bayt eşit. H-ek-2: mutant ≥ 10, hepsi ölür. Sayılardan biri tutmazsa fark kuralda mı betikte mi ayrılır; beklenti silinmez.

## Sıra

1. Ön kayıt → commit. 2. Çekirdek + testler (dal dal) + mutasyon. 3. `agac_olc.py` + önce küçük sınama (zstd ve terminal-notifier: saniyeler), sonra Ollama kabul ve kalanlar. 4. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: Ollama kabul çıktısında dizin bugün → yeni, en kalabalık dizin, adı addan gelen dosya, çakışma grup / üye, çözümden sonra çakışan yol; ön kayıtla fark (0 değilse nerede). Sonra terminal-notifier / Rectangle / tmux / zstd satırları, sınıf dizinsiz kolun sayıları, H-ek-1 ve H-ek-2, gerçek ikilide ölçülmeyen dallar, test / mutant sayıları, commit listesi, ÇA-B için notlar (çekirdeğin girdi sözleşmesi: kurucu köken kaydından neyi, hangi alan adlarıyla vermeli), koşu kökünün yolu ve boyutu.
