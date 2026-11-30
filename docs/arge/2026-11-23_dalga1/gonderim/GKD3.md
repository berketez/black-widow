# GKD3 — GK-D3: K1 karşılaştırıcısının sertleştirilmesi (bağımsız incelemenin bulguları; A-45, Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-14, A-17, A-19, A-23, A-34, A-35, A-41, A-42, A-43, **A-45**), **`docs/arge/2026-11-19_mythos/gerikurma/K1_INCELEME.md` (tamamı; paketinin tanımı)**, `gerikurma/GK-D.md` ("Hedef eşleme", "Dondurma sonrası değişiklikler", "Bilinen sınırlar", "Dosyalar, test, mutasyon"), `karadul/reconstruction/gerikurma/karsilastir_komut.py` (tamamı), `tests/test_gk_d_k1.py`, `scripts/arge/gerikurma/k1_olc.py`.

## Neden

K1 "yeniden derlenen işlev özgünle bayt eşit mi" sorusuna cevap verir ve `geçti` cevabı ileride çıktıya "eşdeğer" etiketi yazacak. Bağımsız inceleme (iki ayrı model) davranışı FARKLI iki işlev için `geçti` veren üç yolu nesne dosyasıyla gösterdi, altı yolu da okumayla buldu. Bugünkü ölçülmüş kabullerin hiçbiri bu yollardan geçmiyor; ama yollar açıkken etiket yazılamaz. Bu paket yolları kapatır ve bütün dondurulmuş kümeleri yeniden ölçer.

## Yön kuralı (her kalem için)

Her değişiklik **yalnız güvenli yöne** gider: daha önce `geçti` olan bir çift `geçmedi` ya da `hükümsüz` olabilir; daha önce `geçmedi` / `hükümsüz` olan hiçbir çift bu paketle `geçti` OLAMAZ. Bunu ölçümle göster (H2, H3). Kapsamı geri kazandıran hiçbir "iyileştirme" bu pakette yapılmaz; aklına gelirse ilerleme dosyana "öneri" diye yaz.

## Kalemler (`K1_INCELEME.md`'deki numaralarla; her kalem ayrı commit: düzeltme + test + mutant)

1. **İ-1 — içerik nesnenin başından.** Veri hedefinin içeriği başvurunun gösterdiği noktadan değil nesnenin başından (simgenin adresi; simgesiz kayıtta önceki sınır) sıradaki sınıra kadar alınır ve **ek ayrıca karşılaştırılır** (OZEL'de de ek `Hedef`'te saklanır). Ek negatifse ya da nesnenin dışına düşüyorsa `eksik`. Dilimle **kısmen** örtüşen her iç başvuru `eksik` yapar. Bağlı kipte (`BagliCozucu.esle`): özgün, `adres − ek`'ten içeriğin tam boyuyla okunur; okunamazsa `belirsiz`.
2. **İ-2 — ELF dizgi bölümlerinde öğe genişliği.** `SHF_MERGE | SHF_STRINGS` bölümünün `sh_entsize` değeri saklanır; sonlandırıcı, öğe genişliğinde ve o genişliğe hizalı sıfır öğedir. Genişlik 1, 2, 4 dışındaysa `eksik`.
3. **İ-3 — içe aktarılan adda ham simge eşitliği.** `_yuva_es` iki yönlü kabulü bırakır: yuvanın bağlı olduğu simge adı adayın **ham** simge adına (`hedef.ad`) eşit olmalıdır. `_ciplak` yalnız `ad_adresi` / `addan_adres` aramasında kullanılmaya devam eder (çıktının ad haritası C adlarıyla anahtarlıdır). Bu, mac/tmux'ta `_bzero` çağıran tek işlevi `geçmedi` yapar: beklenen ve doğru sonuçtur (`K1_INCELEME.md` "İ-3'ün arkasındaki asıl mesele"). Önsöze dokunma; o iş GK-H'nin.
4. **İ-4 — okunmayan başvuru bölümü.** ELF nesnesinde `SHT_RELA` dışında bir başvuru bölümü (`SHT_REL` 9, `SHT_RELR` 19, `SHT_CREL` 0x40000014) ayrılmış (`SHF_ALLOC`) bir bölüme uygulanıyorsa o bölümdeki her işlev `hükümsüz` olur ("okunmayan başvuru biçimi"); sessizce atlanmaz.
5. **İ-5 — işlev sonlandırıcıyla bitmeli.** İşlevin (ve her ayrılmış parçasının) son sözcüğü `ret` ailesi, koşulsuz `b`, `br` ailesi, `brk` ya da `udf` değilse hüküm `hükümsüz` ("işlev sonlandırıcıyla bitmiyor"). Sondaki dolgu (`nop`, sıfır sözcük) ve işlev içi veri (atlama çizelgesi) yüzünden yanlış `hükümsüz` çıkıyorsa kuralı GEVŞETME: kaç çifti etkilediğini kümeler başına say ve yaz; karar ana oturumun. İki kipte de aynı kural.
6. **İ-6 — başvurusuz `adr` / `ldr` (değişmez).** `disari_dal` başvuru kaydı taşımayan `adr`, `ldr` / `ldrsw` / `prfm` (PC'ye bağıl değişmez yükleme; tamsayı ve SIMD biçimleri) komutlarının hedefi işlevin bayt aralığının dışındaysa da `True` döner. Kodlama maskelerini Arm belgesindeki bit düzeniyle yaz ve her biri için test koy. (`adrp` başvurusuz olmaz; olursa `hükümsüz`.)
7. **İ-7 — sayfa çifti veri akışı.** Bağlı kipte sayfa içi başvurunun taban yazmacı (Rn) eşlendiği `adrp`'nin hedef yazmacı (Rd) olmalı ve `adrp`'nin sayfası beklenen adresin sayfasına eşit olmalı; değilse `belirsiz`. Ad tabanlı yedek eşleme (1061–1064) yalnız bu iki denetim geçerse kullanılır.
8. **İ-8 — ELF yuva eki ve saplama taraması.** `GLOB_DAT` / `JUMP_SLOT` kaydının eki sıfır değilse yuva adlandırılmaz. Saplama taraması ilk `br`'de durur ve `ldr`'nin taban yazmacının o saplamadaki `adrp`'nin yazmacı olduğunu denetler.
9. **İ-9 — yazılabilirlik.** `Hedef` yazılabilirlik taşır. Yalnız içerikle eşlenen hedef (OZEL) yazılabilir bölümdeyse ya da `sifir` türündeyse `eksik` (kimliği içerikle kurulamaz). YEREL veri hedefinde iki tarafın yazılabilirliği farklıysa `farklı`. Mach-O'da bağlı ikilinin yazılabilirliği kesim adından değil kesimin ilk korumasından (`initprot` yazma biti) gelir.

**Yapma:** `komut_eş` (K4 / K5) yollarına dokunma (İ-10 kayıtta kalır; A-45 gereği kapalı). Karşılaştırıcıya yeni kabul kuralı ekleme. `cift_kumesi.py`, `mutasyon_c.py`, `bildirim.py`, `tip_kumesi.py` değişmez. Kümeler yeniden KURULMAZ: dondurulmuş kümeler ve nesneleri yerinde (`~/karadul_olcum/runs/dalga1-2026-11-23/GKD/{tam,ek,kucuk}`, küme dökümleri `GKD/ozet/kume_*.json`).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-D3_on_kayit.md`)

- **H1:** `K1_INCELEME.md` "Yeniden üretme kaynakları"ndaki sekiz durumun (İ-1: 3, İ-2: 2, İ-3: 2, + İ-1'in bağlı kipteki `_s` durumu) hiçbiri `geçti` almaz. Her biri test olur (clang yoksa atlanan; kaynak metni testin içinde, geçici dizinde derlenir; hiçbir çıktı çalıştırılmaz).
- **H2 (dondurulmuş kümeler; aynı kümeler, yalnız karşılaştırıcı değişti):** P(c)'de `geçmedi` 0 (aynı derlemenin iki kopyası hiçbir kuralla `geçmedi` olamaz; olursa hata sendedir). P(c)'de `geçti` → `hükümsüz` olan çiftler kalem başına sayılır (beklentini sayıyla yaz). N1 ve N2 kabulü 0: sınama 0 / 740 ve 0 / 218, geliştirme 0 / 707, ek küme 0 / 742 ve 0 / 218. P(a), P(b) `geçti` sayıları yalnız azalabilir.
- **H3 (A kümesi; girdi `ANA/s8_taban_534e252b`, 8 çıktı):** mac/tmux `geçti` 254 → 253 (yalnız `_bzero` çağıran işlev), Debian 184 → 184. Başka her değişiklik işlev işlev listelenir ve nedeni kalemle eşlenir. Yeni `geçti` 0.
- **H4:** her kalem için en az bir mutant (düzeltmeyi geri alan); hepsi ölür; eski 34 mutant yine ölür (bayatlayan `find` metnini düzelt ve yaz).
- **H5:** `tests/test_gk_d_k1.py` yeşil; tam takım 11 788 + yeni testlerin / 28 atlandı / 0 kaldı.
- Kendi beklentilerini (kalem 5'in P kümelerinde kaç çifti `hükümsüz` yapacağı gibi) ölçümden önce sayıyla yaz; tutmayan beklenti silinmez.

## Ölçüm yolu

- Çift kümeleri: `python scripts/arge/gerikurma/k1_olc.py cift --kume <GKD/ozet/kume_*.json> … --cikti <kendi kökün>/…json` (28 Kasım'da küme başına 11–16 sn sürdü). Önce yalnız `kume_kucuk_tree.json` ile dene (A-42).
- A kümesi: `GKD/kos_aday.sh`'yi örnek al (kendi kökünde bir kopyasını yaz; worktree yolu ve çıktı adı senin). **Derleme düzeni yalnız `GKD/` altına yazabiliyor:** A kümesinin çıktısını `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/gkd3_aday/` altına ver; başka her şey kendi kökünde. Önce yalnız `debian/cat` ile dene.
- Kabul yollarının dökümü: `python scripts/arge/gerikurma/k1_kabul_yollari.py` (ana oturumun betiği; okur, değiştirme; kendi A kümesi çıktın için kopyasını kendi kökünde uyarlayabilirsin).
- Hiçbir şey çalıştırılmaz: yalnız `clang -c`, bağlama (`-dynamiclib`; test için) ve okuma.

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/karsilastir_komut.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, `scripts/arge/gerikurma/k1_olc.py` (yalnız kalemlerin gerektirdiği kadar; hüküm sayımı değişmez), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-D3.md` (ilerleme) ve `GK-D3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKD3/` (+ yukarıdaki `GKD/gkd3_aday/`).

## Dokunma

Yukarıdaki "Yapma" listesi; `karadul/reconstruction/{c_project_builder,c_type_recoverer,cikti_agaci}.py`; `karadul/ghidra/`; `karadul/config.py`; `GKD/` altındaki var olan her dosya (yalnız okunur).

## Sıra

1. Sekiz durumu önce **kırmızı** test olarak yaz (bugünkü kodla `geçti` aldıklarını gör) → ön kayıt → commit. 2. Kalem 1–9, her biri ayrı commit. 3. Küçük sınama (`kume_kucuk_tree`, `debian/cat`). 4. Dondurulmuş kümeler (H2). 5. A kümesi (H3). 6. Mutasyon (H4). 7. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: sekiz durumun kaçı artık `geçti` almıyor; sınama N1 / N2 kabulü; A kümesi `geçti` önce → sonra (mac, Debian). Sonra H1–H5, kalem başına `geçti` → `hükümsüz` / `geçmedi` olan çift sayıları (kümeler ve A kümesi ayrı), kalem 5'in maliyeti, yeni `geçti` var mı (olmamalı), test / mutant sayıları, commit listesi, karşılaştırıcının yeni sha256'sı, okurken gördüğün ve bu listede olmayan başka kabul yolu (varsa; düzeltme, yaz), koşu köklerinin yolu ve boyutu.
