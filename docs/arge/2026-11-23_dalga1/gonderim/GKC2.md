# GKC2 — GK-C2: ürün kipinde birleşik ölçüm (onarılmış `types.h` + birim önsözü) ve tip kümesi (A-41; yalnız yeni dosya)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§9 dahil; §9 bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-41, A-42, A-43), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` §1–§2, §4, §8.2, §8.3, sonra iki paketin ilerleme dosyaları: `gerikurma/GK-B.md` ve `gerikurma/GK-C.md` (tamamı; bu paket ikisinin "kalan"ını kapatır).

## Neden

28 Kasım'da iki paket main'e girdi ama sayıları ayrı kiplerde: GK-B ürünün `types.h` başlığını onardı ve ürün çıktısında tek başına derlenen dosya S8'de 0 → 877 / 7 127 oldu; GK-C birim önsözünü (bildirimler) yazdı ve **başlığın devre dışı olduğu** karşı olgu kipinde 877 → 1 631 ölçtü. İkisi birlikte, ürünün gerçek başlığıyla hiç ölçülmedi. Ayrıca GK-C, önsöz kipinde tanımlı olmayan bir tipi anan her bildirimi yazmadı (`tip_eksik`: S8'de 2 177, Ollama'da 145 çağrı çifti); o tiplerin çoğu artık onarılmış `types.h`'de tanımlı. Bu paket (a) `types.h`'nin tanımladığı tip adlarını çıkaran saf işlevi yazar, (b) üç kolu ürün kipinde ölçer. Çıkan sayı, bildirimler ürüne bağlandığında (GK-M) beklenen derlenme oranının ilk ölçümüdür.

## A-42 olasılık hükmü (ana oturum)

Yüksek: iki parça ayrı ayrı ölçüldü ve doğrulandı; bilinmeyen yalnız etkileşim (önsöz bildirimi ↔ `types.h` tanımı çakışması). Yine de önce küçük sınama: üç kol önce `cat`'te; sağlama kolu GK-B'nin sayısını (5) vermiyorsa ya da birleşik kol sağlama kolunun altına düşüyorsa büyük ölçüm koşulmaz, neden ayrılır.

## Ana oturumun hükümleri

1. **Girdi (salt okunur):** ana oturumun main'in koduyla ürettiği onarımlı yeniden oynatma çıktıları: S8 için `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/gkb/s8/<anahtar>/out/src` (8 çıktı), Ollama için `…/ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`. Bildirim kaynakları (işlev dökümü, simge tablosu) GK-C'deki gibi özgün çalışma alanlarından (`ANA/s8_taban_534e252b`, `ANA/ollama_ba_kapali`). Bu köklerdeki `.c` gövdeleri özgün çıktıyla bayt eşittir (GK-B H3; ana oturum doğruladı). Bir girdi yerinde değilse DUR ve bildir; kendi yeniden oynatmanı ancak girdinin yerinde olmadığını yazdıktan sonra ve aynı yöntemle (`GK-B.md` "Yöntem") üret.
2. **Kollar (üçü de ürün kipi: projenin `types.h`'si ETKİN, GK-0 önsözü yok):** K0 sağlama = yalnız ürün (GK-B'nin sayılarını birebir vermeli: S8 877, Ollama 887; çıktı başına `GK-B.md` tablosu); K1 = + GK-C birim önsözü, bilinen tip kümesi GK-C'deki gibi (önsöz kipinin kümesi); K2 = + birim önsözü, bilinen tip kümesi o çıktının `types.h`'sinden.
3. **Tip kümesi saf işlev:** girdi `types.h` metni, çıktı tanımlı tip adları (typedef adları; `struct X` / `union X` / `enum X` etiketleri GK-C'nin beklediği yazımla). Dosya okumaz. Sağlaması derleyiciyle: çıkarılan her ad için o `types.h`'yi içeren ve adı tip olarak kullanan tek satırlık bir dosya `clang -fsyntax-only`'den geçer (9 çıktının hepsinde, hepsi); tip olmayan ad kümede yok (yanlış ad = bildirim yanlış tipe dayanır).
4. **Uydurma yok:** GK-C'nin kuralları aynen. `types.h`'de "tanımsız tip" diye yorumla yazılmış adlar tip kümesine GİRMEZ (tanımı yok). Yeni bildirim kaynağı eklenmez (kitaplık başlıklarından imza tablosu bu paketin işi değil; ayrı ön kayıtla).
5. **Çakışmalar sayılır, gizlenmez:** önsöz bildirimi ile `types.h` tanımının çakıştığı her durum (aynı ad hem tip hem işlev; GK-B'nin `stat` örneği) sınıfıyla sayılır; çakışmayı gidermek için bildirim ya da tip silinmez.
6. **`karadul/reconstruction/gerikurma/bildirim.py`, `scripts/arge/gerikurma/onsoz_olc.py` ve `derlenebilirlik.py` DEĞİŞTİRİLMEZ** (içe aktarılır). Ölçüm aracı olarak GK-A'nın `scripts/measurement/gk_derlenebilirlik.py`'si main'deyse o kullanılabilir (hangisini kullandığını yaz); sınıflama kurallarının aynı olduğu K0 kolunun GK-B sayılarını vermesiyle gösterilir.
7. **Ürün davranışı değişmez:** yeni modül hiçbir yerden çağrılmaz. `c_project_builder.py`, `c_type_recoverer.py`, `config.py`'ye yazmazsın.
8. **Hiçbir şey çalıştırılmaz;** yalnız `/usr/bin/clang -fsyntax-only`. Ghidra koşusu yok. Eşzamanlı clang en çok 4.
9. Aynı anda GK-D aynı pakete (`karadul/reconstruction/gerikurma/`) YENİ bir dosya ekliyor (`karsilastir_komut.py`); onun dosyalarını oluşturma, `__init__.py`'yi değiştirme.

## Yazabileceğin dosyalar

Hepsi yeni: `karadul/reconstruction/gerikurma/tip_kumesi.py`, `tests/test_gk_c2_tip_kumesi.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py`, `scripts/measurement/mutation_specs_gk_c2.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-C2.md` (ilerleme), `GK-C2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKC2/`.

## Ön kayıt (ölçümden önce commit; sayıları sen yazarsın, aşağıdakiler asgari)

H1 (sağlama): K0, 9 / 9 çıktıda GK-B'nin geçen K sayısını ve başlık kaynaklı hata 0'ı verir. H2: K2'de geçen K, her çıktıda GK-C'nin önsöz kipindeki bildirimli sayısına eşit ya da fazla (S8 toplamı 1 631, Ollama 1 047; çıktı başına `GK-C.md` tablosu); tutmayan çıktı nedeniyle yazılır. H3: K2'de `tip_eksik` yüzünden yazılmayan çağrı çifti S8'de 2 177'nin, Ollama'da 145'in en çok %10'u. H4: geriye gitme 0 — K0'da geçip K1 ya da K2'de düşen dosya yok (varsa çakışma sınıfıyla tek tek). H5: tip kümesinin her adı derleyici sağlamasından geçer (9 / 9). H6: belirlenimcilik (iki üretim bayt eşit). H7: mutant ≥ 8, hepsi ölür. Beklenen büyüklükleri (K1 ve K2'de S8 ve Ollama toplamı için aralık) ölçümden önce TAHMİN etiketiyle yaz.

## Sıra

1. Tip kümesi işlevi + testler + mutasyon. 2. Ön kayıt → commit. 3. Küçük sınama (cat, üç kol) → hüküm. 4. S8'in kalan 7 çıktısı, sonra Ollama. 5. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: ürün kipinde derlenen dosya, yalnız ürün → + önsöz → + önsöz ve `types.h` tip kümesi (S8 toplamı ve Ollama ayrı; dosya ve işlev düzeyi). Sonra H1–H7, önsöz ↔ `types.h` çakışmalarının sınıf ve sayısı, `tip_eksik`'ten kalanların nedeni, tipi bilinmeyen veriyi dizin ya da değer olarak kullanıp geçen dosya sayısı (GK-C'nin E1-iii ayrımı), kalan hata sınıfları (GK-G, GK-H ve GK-M'e girdi), test / mutant sayıları, commit listesi, GK-M için notlar, koşu kökünün yolu ve boyutu.
