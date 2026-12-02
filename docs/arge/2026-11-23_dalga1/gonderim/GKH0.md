# GKH0 — GK-H0: bağlama (B2) yoklaması — derlenen birimler birbirine bağlanıyor mu, neye takılıyor (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-23, A-34, A-35, A-41, A-42), **`docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (§1.2, §3'ün B0–B4 tablosu: B2'nin tanımı bağlayıcıdır; §4 D4 / D5 / D8; §9.2)**, `gerikurma/GK-A.md` (derlenebilirlik ölçüm aracı: nesne kipi `--nesne`), `gerikurma/GK-C.md` ve `GK-C2.md` (birim önsözü, ürün kipi), **`gerikurma/GK-VT2.md` (veri bildirimi; "dikkat": `_DAT_x` ↔ `DAT_x` ayrı simge)**, `gerikurma/GK-KT.md`, `gerikurma/ENGEL_SAYIMI.md`, `karadul/reconstruction/gerikurma/{bildirim,tip_kumesi,imza_tablosu,karsilastir_komut}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,derlenebilirlik,cift_kumesi}.py`, `scripts/measurement/gk_derlenebilirlik.py`.

## Neden

Geri kurmanın basamakları: B0 sözdizimi → B1 tek başına derlenir → **B2 projeyle bağlanır** → B3 denetlenmiş eşdeğer → B4 bayt eşit. B2 bugüne kadar **hiç ölçülmedi**: tasarım yazılırken tek başına derlenen dosya 0'dı. Bugün S8'de 7 127 dosyanın 1 807'si derleniyor (K4 kolu). Soru: derlenen birimler nesne dosyasına dönüp birbirine bağlandığında ne oluyor? Tasarımın B2 ölçütü: (a) çift tanımlı simge 0; (b) çözülmeyen simgeler ⊆ özgün ikilinin içe aktarım tablosu ∪ adresi bilinen veri simgeleri; (c) her çağrı noktasındaki bildirim projedeki tek tanımın imzasıyla aynı.

Program bütünüyle B1'de olmadığı için "B2 tuttu / tutmadı" bugün cevaplanamaz. Bu paket **yoklamadır** (A-42): derlenebilen alt kümede bağlamanın hangi sınıf engellere takılacağını şimdiden sayar ki sonraki paketler kör yazılmasın.

## Ana oturumun hükümleri

1. **Zemin:** S8 ürün çıktısı `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/`, kol K4 (`urun_onsoz_olc.py`; `--s8-taban` ile). Önce `debian/coreutils/cat` ve `debian/tree` (A-42), sonra 8 ikili.
2. **Nesne üretimi:** K4'te geçen her dosya gerçekten nesneye derlenir (`-c`; hedef üçlüsü ikilinin biçiminden: Mach-O `arm64-apple-macos`, ELF `aarch64-unknown-linux-gnu`; `cift_kumesi.derle`'nin korumalı düzeni: ağ kapalı, yazma yalnız koşu köküne). `-fsyntax-only`'de geçip `-c`'de düşen dosya sayılır (nedeniyle). **Hiçbir şey çalıştırılmaz, çalıştırılabilir dosya ÜRETİLMEZ** (A-23): yalnız nesne dosyaları ve simge tabloları (`/usr/bin/nm`; ELF nesnesi için `karsilastir_komut.Nesne` okuyucusu ya da `llvm-nm` makinede varsa; yoksa yaz).
3. **Simge mutabakatı (bağlayıcı çağırmadan; simge tablolarından):** her program için derlenen birimlerin tanımladığı ve başvurduğu dış simgeler toplanır:
   - **çift tanım:** aynı ad birden çok birimde tanımlı (işlev / veri ayrı; `static` olmayan). Sınıfla: aynı işlevin iki dosyada gövdesi mi, önsözün ürettiği tanım mı, `types.h`'den gelen mi;
   - **çözülmeyen başvuru:** hiçbir birimde tanımlı olmayan simge. Sınıfla: (i) özgün ikilinin içe aktarım tablosunda var (beklenen); (ii) projede tanımı olan ama o dosyası derlenmeyen işlev (derlenemeyen birim: "eksik birim"); (iii) adresi adında olan veri simgesi (`DAT_…`, `PTR_…`: veri bölümleri taşınmadığı için tanımsız; D8); (iv) `_DAT_x` ↔ `DAT_x` gibi aynı nesnenin iki adı (GK-VT2'nin notu; kaç çift); (v) Ghidra'nın üretip hiçbir yerde tanımlamadığı ad (`uRam…`, `UNK_…`, p-code işleçleri); (vi) başka;
   - **imza tutarlılığı (B2 c):** aynı işlev için birimlerin önsözündeki bildirim ile tanımın başlığı aynı mı; farklıysa kaç ad, hangi fark sınıfı (dönüş / parametre sayısı / parametre tipi). Kaynak: `bildirim.py`'nin evreni (içe aktar; değiştirme).
4. **`ld -r` (yalnız Mach-O; makinede `/usr/bin/ld` var):** mac/tmux'ın derlenen birimleri yeniden yerleştirilebilir tek nesneye bağlanmaya çalışılır (`-r`; çıktı yine nesne, çalıştırılabilir değil). Bağlayıcının hata sınıfları hüküm 3'ün sayımıyla karşılaştırılır (sayım bağlayıcının gördüğünü öngörüyor mu). ELF için çapraz bağlayıcı yoksa yalnız simge mutabakatı; **araç kurma**.
5. **"Bağlanabilir çekirdek":** her programda, dış başvurularının hepsi (içe aktarım + aynı kümede tanımlı) çözülen en büyük birim kümesi kaç birim (kapanış hesabı); programın işlevlerinin yüzde kaçı.
6. **Üst sınır tablosu (`ENGEL_SAYIMI.md`'nin yöntemi):** hangi sınıf kalkarsa çözülmeyen başvuru ne kadar azalır: eksik birim / veri bölümleri (D8) / çift ad / Ghidra artığı. Sonraki paketlerin sırası için öneri (karar ana oturumun).
7. Bu paket ürün koduna dokunmaz; yalnız ölçüm betiği ve belge.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-H0_on_kayit.md`)

Sabitler (derleme profili, hedef üçlüleri). H1 `-fsyntax-only`'de geçip `-c`'de düşen dosya (beklentin). H2 çift tanımlı simge sayısı (beklentin, program program). H3 çözülmeyen başvuruların sınıf payları (beklentin; ana oturumun TAHMİNİ, ölçüm değil: en büyük sınıf "eksik birim", ikincisi veri simgeleri). H4 imza tutarsız ad sayısı (beklentin). H5 `ld -r`'nin hata sınıfları sayımla uyuşur. H6 bağlanabilir çekirdek (beklentin: program başına birim sayısı). H7 iki koşu aynı sayıları verir. H8 betiğin saf sayım işlevleri için test ≥ 10, mutant ≥ 8, hepsi ölür.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/arge/gerikurma/baglama_yokla.py`, `tests/test_gk_h0_baglama_yokla.py`, `scripts/measurement/mutation_specs_gk_h0.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-H0.md` (ilerleme dosyası) ve `GK-H0_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKH0/`. Depoya nesne dosyası, simge listesi, üçüncü taraf adı girmez (yalnız sayı ve sha256; örnek ad gerekiyorsa Ghidra'nın adres taşıyan öntanımlı adları kullanılabilir).

## Dokunma

`karadul/` (hiçbir dosya), `scripts/arge/gerikurma/` ve `scripts/measurement/` altındaki var olan betikler (içe aktar; `urun_onsoz_olc.py` GK-DÖ1'in elinde), `tests/` altındaki var olan dosyalar, `ANA/`, `GKD/`, `GKVT2/`.

## Sıra

1. Araçların envanteri (`nm`, `ld`, ELF simge okuyucusu) ve nesne üretimi (`cat`, `tree`). 2. Ön kayıt → commit. 3. Sayım betiği + testleri → commit. 4. `cat` ve `tree` (H1–H4). 5. S8. 6. `ld -r` (mac/tmux; H5). 7. Bağlanabilir çekirdek ve üst sınır tablosu (H6). 8. İkinci koşu (H7), mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de nesneye derlenen birim; çift tanımlı simge; çözülmeyen başvuru (sınıf sınıf); bağlanabilir çekirdek (program program). Sonra: H1–H8, sınıf tabloları, `ld -r` sonucu, imza tutarsızlığı sınıfları, üst sınır tablosu ve sıra önerisi, kullanılamayan araçlar, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
