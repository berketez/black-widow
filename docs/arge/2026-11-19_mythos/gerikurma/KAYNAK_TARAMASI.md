# Geri kurma hattı — kaynak taraması (ilk tur)

**Tarih:** 2026-11-28 (ana oturum). **Kapsam:** tasarım belgesi §7'de "ana oturum kaynak taraması yapacak" diye bırakılan dört aile. **Yöntem:** altı web araması + dört makalenin okunması (üçü tam metne yakın; D-Helix'in tam metni USENIX PDF'inden). Bu bir ilk turdur: okunmayan her kaynak öyle işaretlidir; **yenilik iddiası bu belgeyle kurulamaz** (CLAUDE.md §14: tek tur, çoğu iddia tek kaynaklı).

Okuma düzeyi: **[tam]** = metnin tamamına yakını okundu; **[özet]** = yalnız arama özeti / özet sayfası; **[başlık]** = yalnız başlık görüldü.

## 1. En yakın dört akraba

| | PCodeTrans [tam] | D-Helix [tam] | Echo [tam] | DecGPT [tam] |
|---|---|---|---|---|
| Künye | Cui, Gao, He, Qin, Zhang; arXiv 2603.14855 (Mart 2026) | Zou vd., USENIX Security 2024, s. 397–414 | Bi vd., arXiv 2609.18706 (Eylül 2026) | Wong vd., arXiv 2310.06530 (2023); devamı DecLLM, ISSTA 2025 [özet] |
| Amaç | Derlenen ve özgünle aynı davranan işlev | Decompiler hatası bulmak | Eşleşen yeniden derleme (komut dizisi aynı) | Yeniden derlenebilir program |
| Birim | İşlev (ikili için ortak bağlam başlığı) | İşlev | İşlev | Bütün program |
| Denetim | **Çalıştırarak:** onarılan işlev özgün ikiliye yerinde takılır, projenin kendi test takımı hakemdir | **Durağan:** özgün ikilinin ve yeniden derlenen kodun simgesel modelleri karşılaştırılır | **Durağan:** normalleştirilmiş komut dizisi eşitliği | **Çalıştırarak:** yeniden derlenen program veri setinin sınamalarıyla |
| Hedef çalışıyor mu | evet | hayır | hayır (yalnız yardımcı ölçüt için sınama) | yeniden derlenen çalışıyor |
| Model | Yalnız onarım; önce belirlenimci bağlam kurulur | yok | Her şeyi model üretir; derleyici denetler | Her şeyi model yazar |
| Decompiler / platform | Hex-Rays 9.1; Linux x86-64 ELF; C | Ghidra, angr; C / C++ | Decompiler yok (derleme dilinden); x86; C | IDA; x86 ELF |
| Ölçek | coreutils 108 + binutils 12 ikili | 2 004 ikili, 93 bin işlev | 476 kıyas işlevi + Mirai 62 işlev | 300 yarışma programı |
| Denetleyicinin kendi yanlış kabul oranı | **ölçülmemiş** | 200 işlevlik elle örneklem (100 + 100) | **ölçülmemiş** | **ölçülmemiş** |

## 2. Bulgular (hattı etkileyenler)

**B-1. "Önce belirlenimci bağlam, sonra model" sırası başka bir çalışmada ölçülmüş ve büyük fark vermiş.**
- Claim: PCodeTrans'ta yalnız sözde kodla derlenme %0,51 (coreutils) / %1,01 (binutils); tipler, genel değişkenler ve çağrılan bildirimleri tek başlıkta verilince, model devreye girmeden %69,03 / %80,12.
- Evidence: PCodeTrans Tablo III (arXiv 2603.14855v1).
- Confidence: orta (tek kaynak; Hex-Rays + x86-64 ELF + GCC `-O2`; bizim zeminimiz Ghidra + arm64).
- Date checked: 2026-11-28.
- Hat için anlamı: GK-B + GK-C'nin sırası (başlık, sonra bildirimler, model en sonda) bağımsız bir ölçümle aynı yönde. Bizim bugünkü 0'ımız onların "yalnız sözde kod" satırıyla aynı mertebede. Oran bize taşınamaz; kendi sayımız GK-B / GK-C'den gelecek.

**B-2. Davranış eşdeğerliğini çalıştırmadan söyleyen akraba simgesel karşılaştırmadır ve aynı kör noktaları taşıyor.**
- Claim: D-Helix işlev başına simgesel yürütme yapar; dış çağrıyı "argümanların en düşük baytlarının toplamını döndürür" diye modeller; genel değişkenleri sabit sayar; işlemlere 2 dakikalık zaman aşımı koyar; kayan nokta desteklenmez; yanlış alarmların hepsi ölçeklemek için yapılan doğruluk ödünlerinden (ör. simgesel işaretçinin somutlaştırılması), kaçırılanların hepsi işlev imzasına bağımlılıktan.
- Evidence: D-Helix §4.2.1, §6.2.2, §7 (USENIX Security 2024).
- Confidence: orta (tek kaynak, tam metin).
- Date checked: 2026-11-28.
- Hat için anlamı: (a) A-43 Ç-2 (çağrının bellek etkisi) bu ailede bilinen bir ödün; K2'nin çağrı modeli GK-E'de baştan yazılmamalı, bu makalenin ve D-LIFT'in (Zou vd. 2025; [başlık]) modeli okunarak başlanmalı. (b) D-Helix'in amacı **eşdeğer değil** demek (hata bulmak); bizim B3'ümüz **eşdeğer** demek zorunda. Aynı teknik, ters yönde kullanılınca yanlış kabulün maliyeti başka: orada kaçırılan hata bir eksik bulgu, burada yanlış etiket. (c) 93 bin işlevde 4 515 hatalı decompile raporu: "derleniyor ama yanlış" sınıfı (tasarım §4 ilke 2) gerçek bir büyüklük.

**B-3. Okunan dört çalışmanın hiçbiri eşdeğerlik denetleyicisinin yanlış kabul oranını bozulmuş işlevlerle ölçmüyor.**
- Claim: PCodeTrans, Echo ve DecGPT'de denetleyicinin kendi yanlış kabulü için ölçüm yok; PCodeTrans açıkça "test takımının çalıştırmadığı işlevler denetimden kaçar" diyor; D-Helix 200 işlevi elle inceliyor.
- Evidence: dört makalenin değerlendirme bölümleri.
- Confidence: orta (dört kaynak; aile daha geniş, hepsi okunmadı).
- Date checked: 2026-11-28.
- Hat için anlamı: tasarım §3.4'ün (denetleyici, çıktıya bağlanmadan önce etiketli zeminde ölçülür) bu dört çalışmada karşılığı yok. Bu bir **aday fark**; iddia değil. İddiaya dönmeden önce: çeviri doğrulama ve ikili eşdeğerlik yazını taranmalı (§4).

**B-4. Eşdeğer mutantlar K-3 eşiğini K2 için bu hâliyle ulaşılmaz kılabilir.**
- Claim: "Derleyici aynı kodu üretiyorsa mutant eşdeğerdir" süzgeci (TCE) C'de eşdeğer mutantların yaklaşık üçte birini yakalıyor; büyük programlarda bütün mutantların %7'sinden fazlasını eşdeğer diye atıyor.
- Evidence: Papadakis, Jia, Harman, Le Traon, ICSE 2015; dergi sürümü Kintis vd., IEEE TSE [ikisi de özet].
- Confidence: orta (iki yayın, aynı grup; tam metin okunmadı).
- Date checked: 2026-11-28.
- Hat için anlamı: A-43 Ç-3 doğrulandı ve ağırlaştı. Bayt eşitliğiyle ayıklamadan sonra N1'de kayda değer sayıda **gerçekten eşdeğer** mutant kalır (kaba çıkarım, iki ayrı kümenin sayılarından: bütün mutantların onda biri mertebesi; TAHMİN). Davranışa bakan kusursuz bir denetleyici bunları kabul eder; N1 üstünde "yanlış kabul üst sınırı ≤ %1" koşulu sağlanamaz. K1 (`bayt_eş`, `komut_eş`) bundan etkilenmez (farklı kod → ret). **GK-E gönderilmeden çözülmesi gereken tasarım sorusu:** K2'nin yanlış kabulü hangi zeminde ölçülecek. Adaylar: (i) K3'ün ispatla eşdeğer bulduğu mutantları N1'den düşmek (yalnız küçük, döngüsüz işlevlerde çalışır); (ii) eşdeğer mutant üretme olasılığı düşük işleçlerle sınırlamak (dönüş değerini ya da çağrı argümanını bozanlar); (iii) eşiği N2 (yabancı işlev) ve "karşı örneği elle gösterilmiş" mutantlar üstünden tanımlamak. Derleme çıktıları çalıştırılamadığı için (A-23) mutantı testle öldürüp ayıklama yolu kapalı.

**B-5. Eşleşen yeniden derleme gerçek ikilide düşük oranda tutuyor; derleyici yapılandırması aranarak bulunuyor.**
- Claim: Echo, Mirai'nin 62 işlevinde %35,5 tam eşleşme veriyor; arama uzayı GCC 3–16, Clang 7–21 ve 29 bayrak yapılandırması; yazarlar tek dosyalı kıyasların gerçek ikili başarımını olduğundan iyi gösterdiğini ve eşleşmenin uzun işlevlerde zorlaştığını yazıyor. Normalleştirme: çağrı hedefi soyut simge, sabit bölge başvurusu değeri korunarak soyutlanır; komut kodu, anlık sabit, akış ilişkisi ve veri başvurusu karşılaştırmada kalır.
- Evidence: Echo §4.1.1, §6.3, §7.6, Tablo 3 (arXiv 2609.18706v1).
- Confidence: orta (tek kaynak; x86, C).
- Date checked: 2026-11-28.
- Hat için anlamı: (a) K1'in normalleştirme kuralları (GK-D hüküm 2) bu çalışmanınkiyle aynı aileden; kural listesi oradakiyle karşılaştırılmalı. (b) Echo kaynağı modelle **üretip** eşleştiriyor; biz decompiler çıktısını derliyoruz ve §1.5'te 9 komut üstünde Debian'da 0 / 274 gördük. K1'in kapsam beklentisi düşük tutulmalı; asıl yük K2'de. (c) Derleyici sürümü araması (tasarım D6) bu ailede olağan; bizim profil kümemiz (tek clang sürümü, 5 düzey) dar.

**B-6. "Derlenebilirlik arttı" ile "davranış korundu" ayrı sayılardır; yazında da böyle ayrışmış.**
- Claim: DecompileBench'e göre model tabanlı yöntemler okunabilirlikte ticari araçları geçerken işlev doğruluğunda %52,2 geride; "When LLM Decompilers Recompile More and Preserve Less" başlıklı bir çalışma var.
- Evidence: arXiv 2505.11340 [özet]; arXiv 2609.05370 [başlık].
- Confidence: düşük (özet ve başlık düzeyi).
- Date checked: 2026-11-28.
- Hat için anlamı: tasarım §9.2 risk 2 ile aynı yön (B1 tek başına hiçbir yerde "kurtarıldı" diye raporlanmaz). İkinci makale okunmalı.

## 3. Araç ve topluluk tarafı (yön gösterici)

- `objdiff`, `decomp.me`, `asm-differ`: eşleşen yeniden derleme topluluklarının araçları; hedef nesne dosyası ile kaynaktan derlenen nesneyi işlev işlev karşılaştırır; x86, ARM64, ARM, MIPS, PowerPC desteği yazıyor [özet]. K1'in elle yazılacak karşılaştırıcısı için başvuru uygulaması olabilir; kullanmak paket kurmak demektir (Berke'nin izni gerekir), bu turda kurulmadı.
- Bir blog yazısı, ajan düzeniyle iki eski oyun projesinin 60 işlevinde %74 eşleşme bildiriyor [özet; hakemsiz, düşük güven]. Echo'nun ajanlı kolu ise tek tek sorgudan kötü çıkmış. İki sonuç karşılaştırılamaz (ayrı kıyas, ayrı model, ayrı ölçüt).

## 4. Okunmayanlar (sonraki tur)

| Kaynak | Neden okunmalı | Düzey |
|---|---|---|
| DecLLM (ISSTA 2025) | Yeniden derlenebilir decompile'ın hakemli sürümü; coreutils'te dosya düzeyi %70,37 derlenme / %55,56 davranış (PCodeTrans'ın aktardığı) | [özet] |
| D-LIFT (Zou vd. 2025) | Simgesel yürütmeyle model çıktısının denetimi; PCodeTrans'a göre büyük ikilide zaman aşımı, çift işaretçide başarısız | [başlık] |
| arXiv 2609.05370 | "Daha çok derleniyor, daha az korunuyor" | [başlık] |
| codealign (arXiv 2501.04811) | Komut hizalamayla ince taneli eşdeğerlik; KLEE'li tabanla kıyas | [özet] |
| HELIOS (2601.14598), CODEFUSE-DEBENCH (2605.29490), AutoDecompiler (2606.16162) | Derleyici geri bildirimli onarım döngüleri; hata sınıflaması | [özet] |
| Decompile-Bench (2505.12668), DecompileBench (2505.11340) | Ölçüt ve veri seti | [özet] |
| Çeviri doğrulama ve ikili eşdeğerlik yazını (derleyici doğrulama, ikili kaldırma araçlarının sağlamlık ispatları) | K2 / K3'ün kuramsal akrabaları; B-3'ün "aday fark"ı buna karşı sınanmadan iddia olamaz | **aranmadı** |
| Mach-O / arm64 ve Go, Swift, ObjC ikililerinde yeniden derlenebilirlik | Okunan dört çalışmanın hepsi x86 ve C / C++ | **aranmadı** |

## 5. Bu turun hükmü

1. Hattın parçaları tek tek yeni değil: yeniden derlenebilir decompile (DecGPT / DecLLM), işlev düzeyinde durağan eşdeğerlik (D-Helix), eşleşen yeniden derleme (Echo), belirlenimci bağlam + model onarımı (PCodeTrans) yazında var.
2. Okunan dört çalışmada birlikte görülmeyen üç şey var; **üçü de aday**, iddia değil: (a) ne hedefin ne yeniden derlenen kodun çalıştırıldığı bir denetim zinciriyle "eşdeğer" etiketi vermek; (b) denetleyicinin yanlış kabulünü bozulmuş işlevlerle ölçüp etiketi o sınıra bağlamak; (c) arm64 Mach-O ve C dışı diller.
3. Tasarımı değiştiren tek bulgu B-4'tür: K-3 eşiğinin K2 için ölçüm zemini GK-E'den önce yeniden tanımlanmalı.
4. GK-D'nin metnine eklenen: normalleştirme kuralları Echo §4.1.1 ile karşılaştırılır (hüküm 2'nin yanına not).

## Kaynaklar

- PCodeTrans: https://arxiv.org/abs/2603.14855
- Echo: https://arxiv.org/abs/2609.18706
- D-Helix: https://www.usenix.org/conference/usenixsecurity24/presentation/zou
- DecGPT: https://arxiv.org/abs/2310.06530
- DecompileBench: https://arxiv.org/abs/2505.11340 · Decompile-Bench: https://arxiv.org/abs/2505.12668
- codealign: https://arxiv.org/abs/2501.04811 · HELIOS: https://arxiv.org/abs/2601.14598 · CODEFUSE-DEBENCH: https://arxiv.org/abs/2605.29490 · AutoDecompiler: https://arxiv.org/abs/2606.16162 · arXiv 2609.05370: https://arxiv.org/abs/2609.05370
- TCE: https://orbilu.uni.lu/handle/10993/20289
- objdiff: https://github.com/encounter/objdiff
- Blog (eşleşen yeniden derleme, 60 işlev): https://gambiconf.substack.com/p/can-llms-really-do-matching-decompilation

## 6. İkinci tur, ilk dilim (2026-11-30; ana oturum; dört arama, **hiçbiri tam metin okunmadı**)

K2 (öykünme) tasarlanırken §4'te "aranmadı" diye bırakılan iki aileye bakıldı. Okuma düzeyi hepsinde **[özet]**: arama özeti ve yayın sayfası. Tam metinler bir sonraki dilimde okunacak; aşağıdaki "hat için anlamı" satırları o okumaya kadar yön göstericidir.

**B-7. İşlevleri rastgele ama sabit bir ortamda yürütüp yan etkilerini karşılaştırma fikri yazında var (benzerlik için).**
- Claim: BLEX işlevi denetimli, rastgele ortamda yürütür, yan etkilerini toplar ve iki işlevi aynı ortamdaki yan etkileri örtüşüyorsa benzer sayar; derleyici ve düzey farkında BinDiff'i geçer; düzeyler arası aramada doğru eşleşme %77 oranında ilk onda. IMF-SIM aynı aileden: işlev başına bulanık sınama ile davranış izleri, bin kadar ikilide.
- Evidence: Egele, Woo, Chapman, Brumley, USENIX Security 2014, s. 303–317; Wang, Wu, ASE 2017, s. 319–330.
- Confidence: orta (iki bağımsız yayın; özet düzeyi).
- Date checked: 2026-11-30.
- Hat için anlamı: K2'nin motoru (ortam, yan etki toplama, "her komutu koştur" kapsam fikri) bu ailenin yeniden keşfidir; GK-E2'den önce iki makalenin ortam ve gözlem modeli tam metinden okunmalı (özellikle çağrıların ve belleğin nasıl modellendiği). Fark adayı: bu çalışmalar **benzerlik sıralaması** üretir ("ilk onda"); "eşdeğer" hükmü vermez ve yanlış kabulünü bozulmuş işlevlerle ölçmez. A-47 sonrasında biz de damga vermiyoruz; yani bugünkü K2'nin bu aileden farkı yalnız kesin ret (karşı örnek) üretmesi ve ölçüm düzenidir. İddia değil.

**B-8. Decompiler çıktısını yeniden derleyip çalıştırarak sınayan çalışma var.**
- Claim: Liu ve Wang dört yaygın C decompiler'ında decompile hatasını tetikleyen 1 423 girdi ve iki açık kaynak decompiler'da 13 hata buldu; sonraki bir derleme yazısı çalıştırmaya dayalı farksal sınamayı (decompile edilen kodun çalışma davranışını özgünle karşılaştırma) bu ailenin yöntemi olarak anıyor ve değerlendirmenin büyük ölçüde `-O0` derlenmiş x86 ile sınırlı olduğunu yazıyor.
- Evidence: Liu, Wang, ISSTA 2020, s. 475–487; arXiv 2608.24955 (derleme yazısı).
- Confidence: düşük–orta (yöntemin ayrıntısı arama özetinden doğrulanamadı).
- Date checked: 2026-11-30.
- Hat için anlamı: "derleniyor ama yanlış" sınıfının (tasarım §2 K sınıfı) ölçüsü yazında **çalıştırarak** alınıyor. Bizim kuralımız çalıştırmayı yasaklıyor (A-23, A-46 yalnız yorumlamaya izin verdi); A-47'nin bağımsız zemin sorusu (kendi derlediğimiz açık kaynak programın testlerini çalıştırmak) bu ailenin olağan yoludur.

**B-9. Çeviri doğrulama ikili kaldırmada komut düzeyinde yapılmış ve kaldırıcıda hata bulmuş.**
- Claim: Dasgupta vd. x86-64 → LLVM IR kaldırmasını (McSema) önce tek komut düzeyinde biçimsel anlamla doğruladı (29 yeni hata), sonra doğrulanmış komutlardan program düzeyine çıktı (tek kaynaklı kıyas takımında 2 348 işlevin 2 254'ü).
- Evidence: Dasgupta, Dinesh, Venkatesh, Adve, Fletcher, PLDI 2020, s. 655–671.
- Confidence: orta (yayın sayfası + tez kaydı; özet düzeyi).
- Date checked: 2026-11-30.
- Hat için anlamı: Onuncu Adam'ın S6 bulgusu (Ghidra `fmax` ve `fmaxnm`'e aynı P-code'u veriyor; A-47) bu ailenin konusudur: **komut anlamı tablosunun kendisi hatalı olabilir** ve bu, o tabloyu kullanan her denetleyiciyi (K2, K3) birlikte yanıltır. G-7 (güvenilir komut kümesi) bunun ihtiyatlı karşılığı; kümenin genişletilmesi komut başına doğrulama ister. arm64 için benzer bir komut düzeyi doğrulama çalışması **aranmadı**.

Kaynaklar (ikinci tur): BLEX https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/egele · IMF-SIM https://cse.hkust.edu.hk/~shuaiw/papers/IMF.pdf · Liu ve Wang https://monkbai.github.io/publication/2020-issta-decompiler-testing · derleme yazısı https://arxiv.org/pdf/2608.24955 · Dasgupta vd. https://pldi20.sigplan.org/details/pldi-2020-papers/4/Scalable-Validation-of-Binary-Lifters
