# GKV0 — GK-V0: veri bölümlerinin taşınması — tasarım turu + küçük sınama (PLAN G-1; A-41, A-42, A-46, A-50; **Mythos**; ürün kodu YOK)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-23, **A-41**, A-42, A-46, A-47, A-49, A-50, A-51), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (**G**, E, F ve §0), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (basamaklar B1–B3, §3'ün katmanları, GK-H satırı, riskler), `gerikurma/GK-H0.md` (**bağlama yoklaması: bağlanabilir çekirdek 1 210 birim, "adresli / önekli veri" sınıfı, taslaklar, öneriler**), `gerikurma/GK-VT1.md` (veri dökümü `static/ghidra_data.json`: ne var, ne yok), `gerikurma/GK-VT2.md`, `GK-VT3.md` (önsözde veri bildirimi; `_DAT_x` ↔ `DAT_x`; içe aktarılan veri), `gerikurma/GK-MO1.md` (Mach-O ad dönüşümü), `gerikurma/GK-M1.md` (ürün adımı, `geri_kurma/` ağacı), `gerikurma/GK-E2.md` (K2'nin görüntü modeli: `goruntu.py` özgün ikilinin veri baytlarını zaten okuyor), `karadul/ghidra/headless.py`'nin veri dökümü adımı, `karadul/reconstruction/gerikurma/{bildirim,birim,goruntu,yerlestir}.py`, `scripts/arge/gerikurma/{baglama_yokla,baglama_olc}.py`.

## Neden

Bugünkü çıktı yalnız kod taşıyor. Programın verisi (`.data`, `.rodata`, sabit dizgiler, işlev işaretçisi tabloları, atlama tabloları, BSS) taşınmıyor; `DAT_…` adları bildiriliyor ama TANIMLANMIYOR. Bu yapılmadan B2 ("proje bağlanır") ve sonrası (çalışan program, bütün program düzeyinde davranış denetimi) olmaz. Geri kurmanın (A-41) "aynı davranır" yarısı buna bağlı.

## Ana oturumun hükümleri

1. **Çıktın bir PLAN ve küçük bir sınamadır; ürün kodu yazma.** Uygulamayı sonraki oturumlarda Opus ajanları dilim dilim yapacak: plan adım adım uygulanabilir olmalı (her dilim: tek tema, 5–8 kalem, dosya kümesi, ön kayıt ölçütleri, kabul, bağımlılık).
2. **Önce envanter (ölçüm; S8 tabanı `ANA/s8_taban_716ae688`, salt okunur):** ikili başına: kodun başvurduğu veri adresleri (decompile metnindeki `DAT_` / `PTR_` / `s_` / `_DAT_` / `UNK_` adları ve doğrudan adres sabitleri) kaç tane, hangi bölümde (`.rodata` / `.data` / `.bss` / `.got` / Mach-O `__const`, `__cstring`, `__data`, `__la_symbol_ptr` …), veri dökümünde (`ghidra_data.json`) karşılığı var mı (tip, boy), kaçı işaretçi içeriyor (yeniden yerleştirme kaydı: ELF `R_AARCH64_RELATIVE` / `ABS64` / `GLOB_DAT`; Mach-O zincirli düzeltme), kaçı başka veriyi, kaçı işlevi gösteriyor. Bugünkü döküm neyi vermiyor (eksik alan listesi).
3. **Tasarım soruları (her birine karar + gerekçe + reddedilen seçenek):**
   - **Temsil:** veri C dizisi olarak mı (`const unsigned char DAT_x[] = {…}`), tipli nesne olarak mı (dökümdeki tiple), bölüm bölüm tek büyük dizi + adreslere takma ad olarak mı? Komşu nesneler arası işaretçi aritmetiği (Ghidra'nın `DAT_x + ofset` ile komşu nesneye taşması) hangi temsili zorluyor? Hizalama ve nesne sınırı belirsizliği.
   - **İşaretçiler:** veri içindeki adres sözcükleri simgeye nasıl çevrilecek (yeniden yerleştirme kayıtlarından; kayıt yoksa — statik, PIE olmayan ikili — sezgiyle çevirme riski ve kuralı); işlev işaretçisi tabloları, `switch` atlama tabloları (göreli ofsetli tablolar: derleyici yeniden üretir mi, taşınır mı).
   - **Dizgiler:** `__cstring` / `.rodata.str` birleştirilmiş dizgileri, kuyruk paylaşımı; koddaki dizgi sabitiyle veri tanımı çakışması.
   - **BSS ve başlatılmış veri ayrımı; iş parçacığı yerel verisi; `__DATA_CONST`; kurucu / yıkıcı dizileri (`.init_array`); Objective-C / Swift / Go üst veri bölümleri (yalnız "kapsam dışı, şu pakette" hükmü).**
   - **İçe aktarılan veri ve GOT:** `stdout`, `__stack_chk_guard`, `environ` (GK-VT3'ün tablosuyla ilişki); Linux'ta `_` önekli ad sorunu (PLAN E-2).
   - **Adlandırma ve çıktı ağacı:** veri tanımları nereye yazılır (`geri_kurma/veri/…`), hangi birim sahibi olur, tek tanım kuralı (`extern` bildirim ↔ tanım), `_DAT_x` ↔ `DAT_x` aynı nesne.
   - **Yerleşim sadakati:** özgün adres düzeni korunmalı mı (bağlayıcı betiği / bölüm sırası) yoksa serbest mi? Hangi kod adres düzenine bağımlı olabilir ve bunu nasıl saptarız?
4. **Doğrulayıcı (CLAUDE.md §29: denetlenebilir soru):** veri taşımanın doğruluğu neyle MEKANİK ölçülecek? En az şunları tasarla ve hangisinin hangi dilimin kabulü olduğunu yaz: (a) bayt eşitliği: yeniden derlenen nesnedeki veri baytları + yeniden yerleştirme kayıtları ↔ özgün ikilinin aynı adres aralığı (işaretçi sözcükleri simge düzeyinde eşlenerek); (b) bağlama: tanımsız simge sayısı (GK-H0'ın ölçümü; bugünkü sınıf sayılarıyla); (c) K2: veri okuyan işlevde aday ↔ özgün öykünmesi, veri bu kez adayın kendi nesnesinden (bugün `goruntu.py` özgün baytları mı veriyor: oku ve yaz); (d) uçtan uca: A-49'un programlarında (tree, zstd, sqlite3, redis; kendi derlediğimiz) geri kurulmuş programın test takımı — bunun için eksik olan her şeyin listesi (yalnız liste; yapılması bu paketin işi değil; **hedef ikili çalıştırılmaz** kuralı ve A-49'un sınırı içinde ne mümkün).
5. **Küçük sınama (A-42; `debian/coreutils/cat`, gerekirse `tree`):** seçtiğin temsille `cat`'in veri bölümlerini ELLE DEĞİL bir yoklama betiğiyle üret (yeni dosya; ürün dışı; `lief` ile oku), derle (`clang -c`), (a) ölçütünü ölç: kaç bayt / kaç nesne / kaç işaretçi sözcüğü eşit; eşit olmayanların sınıfı. Bağlama (b): `cat`'in derlenen birimleriyle birlikte tanımsız veri simgesi önce → sonra. Sınama tasarımı çürütüyorsa tasarımı değiştir ve bunu yaz.
6. **Dilim planı:** G-2 … G-n; her dilim için model (Opus / Mythos), dosya kümesi (ayrık; `headless.py` veri dökümü genişleyecekse o zincir sıralı), ön kayıt ölçütleri ve sayısal beklenti (küçük sınamadan türetilmiş; TAHMİN etiketiyle), bağımlılık, "ürünün kendi çıktısı" sayısının nasıl verileceği (PLAN §0), bayrak (`analysis.geri_kurma`'nın yeni değeri mi). İlk iki dilimin gönderim metni taslağını yaz (ana oturum düzeltip gönderir).
7. **Sınırlar dürüst yazılır:** hangi veri sınıfı belirlenimci taşınır, hangisi ancak kısmen, hangisi taşınamaz (ve neden); C dışı dillerin verisi ayrı.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md` (asıl çıktı), `gerikurma/GK-V0.md` (ilerleme; son satır `## PAKET BİTTİ`), `gerikurma/GK-V0_on_kayit.md` (küçük sınamanın beklentileri, ölçümden önce ayrı commit), `scripts/arge/gerikurma/veri_tasima_yokla.py` (envanter + küçük sınama; ürün dışı), `tests/test_gk_v0_veri_yokla.py` (yoklama betiğinin saf kısımları için), `docs/arge/2026-11-23_dalga1/gonderim/taslak_GKV1.md` ve `taslak_GKV2.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKV0/`.

## Dokunma

Ürün kodunun tamamı (`karadul/`), var olan ölçüm betikleri (içe aktar), `ANA/`. Ghidra kuyruğu: yalnız dökümde olmayan bir bilgiyi doğrulamak için tek `cat` koşusu gerekiyorsa (`~/karadul_olcum/ghidra_kuyruk.sh GKV0 …`; sabit ürün ağacı `~/karadul_olcum/urun-716ae688`).

## Sıra

1. Okuma. 2. Envanter (S8). 3. Tasarım soruları → ilk taslak. 4. Küçük sınamanın ön kaydı → commit. 5. Yoklama betiği + `cat` sınaması. 6. Tasarımın düzeltilmesi, doğrulayıcı, dilim planı, iki gönderim taslağı. 7. Yoklama betiğinin testleri; tam takım (yalnız yeni test dosyan koşsa yeter: ürün koduna dokunmadın; bunu yaz).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır: küçük sınamanın sayısı (`cat`: taşınan veri baytı / nesnesi / işaretçi sözcüğü, özgünle eşit olan pay; tanımsız veri simgesi önce → sonra). Sonra: envanter tablosu (S8), tasarım kararları (soru → karar → gerekçe; tek satırlar), doğrulayıcı (hangi ölçüt hangi dilimin kabulü), dilim planı (tablo), belirlenimci / kısmi / taşınamaz sınıflar, dökümde eksik alanlar (`headless.py` için istek listesi), Berke'ye sorulması gereken karar varsa sade dille, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
