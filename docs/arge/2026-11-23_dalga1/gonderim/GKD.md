# GKD — GK-D: etiketli çift kümesi ve K1 karşılaştırıcısı (`bayt_eş`, `komut_eş`) (A-41, A-43; Mythos)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§8 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-14, A-17, A-19, A-23, A-34, A-35, A-41, A-42, **A-43** — çekinceler Ç-1 ve Ç-3 bu paketi bağlar), `docs/arge/2026-11-19_mythos/gerikurma/KAYNAK_TARAMASI.md` (B-4, B-5), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (tamamı; paketinin tanımı §8.4'ün GK-D satırı; yöntem §3.1–§3.5, §1.5, §4 D6), `docs/arge/2026-11-19_mythos/kimlik/PK-6.md` "V1 derlemesi" (ağ kapalı, yazması kısıtlı derleme düzeni) ve `kimlik/BULGULAR.md` §0.

## Neden

Projenin ana amacının ikinci yarısı "özgün programla aynı davranan kod". Bunu söyleyecek denetleyicinin ilk ve en ucuz kanıt türü K1'dir: yeniden derlenen işlevin makine kodu özgün işlevinkiyle aynı mı. Tuttuğu yerde öykünmeye ve ispata gerek kalmaz. Eldeki tek işaret ön kayıtsız bir keşiftir (tasarım §1.5): derlenebilen işlevlerde mac/tmux %59,5, Debian'ın 7 ikilisinde %25,3 (9 komut ve üstünde 0 / 274). Bu paket (a) K1'i sınamalı ve ölçülmüş bir karşılaştırıcı olarak yazar, (b) hata oranını etiketli zeminde ölçer, (c) gerçek adaylardaki kapsamını ön kayıtla ölçer. Çıkan sayı, B3'ün yükünün ne kadarının K2'ye (öykünme) kalacağını söyler.

## A-42: önce küçük sınama (BAŞKA HİÇBİR ŞEYDEN ÖNCE)

Olasılık hükmü (ana oturum): **bilinmiyor.** Karşılaştırıcının doğruluğu ve çift kümesini kuran mutasyon düzeni hiç sınanmadı; tam küme (≥ 3 program, 300 çift, 1 000 mutant) saatler sürer. Bu yüzden önce:

- **Girdi:** tek program (`~/karadul_olcum/kimlik_v1/x_tree/tree-2.2.1`), tohumlu (20261128) en çok 100 işlev (program 100'den az işlev taşıyorsa hepsi; sayıyı yaz). Mach-O arm64, `/usr/bin/clang`.
- **Beklenti (ölçümden ÖNCE ayrı commit, `GK-D_on_kayit_kucuk.md`):** S1: P(c) (aynı derleyici, aynı bayrak, iki ayrı derleme) üstünde `bayt_eş` %100. S2: N1 (işlev başına tek mutasyon; Ç-3'e göre ayıklanmış) üstünde `bayt_eş` kabulü 0 ve `komut_eş` kabulü 0. S3: P(a) (aynı derleyici, farklı düzey) ve P(b) (clang ↔ `gcc-16`) üstünde `komut_eş` yanlış ret oranı yazılır (eşik yok). S4: küçük sınamanın toplam süresi ≤ 15 dk.
- **Karar kuralı:** S1 ya da S2 tutmazsa tam kümeyi KURMA: nedeni ayır (karşılaştırıcı mı, mutasyon ayıklaması mı, derleme belirlenimsizliği mi), ilerleme dosyana yaz, düzeltilebiliyorsa düzelt ve küçük sınamayı yeni ön kayıtla yinele (eskisi silinmez); iki turda tutmazsa dön. Tutarsa tam kümeye geç.

## Ana oturumun hükümleri (tasarım belgesinin önüne geçer)

1. **`bayt_eş`:** işlevin baytları eşit; yeniden yerleştirme alanları maskelenir ve **hedefleri ayrıca eşlenir** (çağrı hedefi, veri simgesi, sabit havuzu içeriği). Hedefi eşlenemeyen yeniden yerleştirme `hükümsüz` verir, `geçti` değil.
2. **`komut_eş` (Ç-1):** yazmaç adı normalleştirmesi işlev boyunca tutarlı bire bir eşlemedir; çağrı düzeninin gözlenebilir yazmaçları (argüman, dönüş, çağrıda korunan, yığın ve çerçeve işaretçisi) yeniden adlandırılamaz. "Eşdeğer komut seçimi" yalnız aynı kodlamanın takma adlarıyla sınırlıdır (çözücünün aynı baytlara verdiği iki yazım); anlamca eşdeğer ama baytı farklı komut çiftleri bu pakette eşit SAYILMAZ (o iş K3'ün). Normalleştirmenin her kuralı belgede tek tek listelenir ve her kural için N1'de kabul 0 ölçülür. Kural listeni `gerikurma/KAYNAK_TARAMASI.md` B-5'teki akraba çalışmanın normalleştirmesiyle (çağrı hedefi soyut simge; sabit bölge başvurusu değeri korunarak soyutlanır; komut kodu, anlık sabit, akış ilişkisi ve veri başvurusu karşılaştırmada kalır) yan yana yaz: farkların gerekçesi ilerleme dosyanda.
3. **Üç cevap:** `geçti`, `geçmedi`, `hükümsüz`. `hükümsüz` hiçbir sayımda `geçti` değildir.
4. **N1 (Ç-3):** mutasyon işleçleri tasarım §3.4'teki liste. Mutant, profil kümesinin HERHANGİ bir düzeyinde bozulmamış hâliyle bayt eşitse kümeden atılır (atılan sayısı işleç başına yazılır). Karşılaştırıcının kabul ettiği her mutant ayrıca listelenir (koşu kökünde; depoya yalnız sayı): `komut_eş`'in kabul ettiği mutant ya bir normalleştirme kuralının hatasıdır (kural düzeltilir, ön kayıt yenilenir) ya da gerçekten eşdeğer mutanttır (elle gösterilemiyorsa yanlış kabul sayılır; eşik gevşetilmez).
5. **N2:** özgün komut dizileri aynı olan çiftler dışlanır (§1.5 karşı denetimi); N1 ile havuzlanmaz.
6. **Geliştirme / sınama ayrımı (§3.4):** işleçler ve normalleştirme kuralları tree ve libzstd'de geliştirilir, dondurulur (dondurma commit'i yazılır), sonra sqlite3 ve redis'te (`deps/lua` dışarıda) BİR KEZ ölçülür. Dondurmadan sonra kural değişirse sınama programlarının sayısı "dondurma sonrası değişiklik" diye ayrı yazılır.
7. **Profil kümesi (K-4):** clang `-O0`, `-O1`, `-O2`, `-Os`, `-O3` + tanımsız davranış bayrakları (§3.2 madde 4). `gcc-16` yalnız Mach-O'da ve yalnız P(b) için. ELF için GCC çapraz derleyicisi YOK: kurma, "ölçülemedi" yaz. Paket kurmak, ağa çıkmak yasak.
8. **A kümesi (gerçek aday; yalnız rapor, ön kayıtlı):** S8'in 8 çıktısında (`ANA/s8_taban_534e252b`) GK-C'nin birim önsözüyle (main'de: `karadul/reconstruction/gerikurma/bildirim.py`) derlenebilen işlevler üstünde K1'in hüküm dağılımı; §1.5'in sınamalı tekrarı. Beklentini ölçümden önce yaz (§1.5'in sayıları elinde). Bu sayı ürünün bugünkü kapsamının ilk ön kayıtlı ölçümüdür; yapay bildirimle derlenen birimler ayrı sütunda.
9. **Derleyici profili yakınsaması (D6):** ikili başına geçen profilin dağılımı yazılır (tek profile yakınsıyor mu).
10. **Hiçbir şey çalıştırılmaz:** derleme çıktıları ve hedef ikililer çalıştırılmaz; çözme `/usr/bin/objdump` ile durağan. Derleme PK-6'daki düzenle (ağ kapalı, yazma yalnız koşu köküne). Nesne dosyaları ve üçüncü taraf kaynağı depoya girmez (yalnız sayı ve sha256).
11. **Ghidra koşusu yok.** `karadul/ghidra/`'ya dokunma.
12. **Keşif betikleri** (`~/karadul_olcum/runs/dalga1-2026-11-23/GK0/yoklama/k1_yoklama.py`, `k1_karsi_denetim.py`) okunabilir; kopyalanmaz: karşılaştırıcı sınamalı olarak yeniden yazılır.

## Yazabileceğin dosyalar

Yeni: `karadul/reconstruction/gerikurma/karsilastir_komut.py`, `scripts/arge/gerikurma/{cift_kumesi,mutasyon_c,k1_olc}.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-D.md` (ilerleme), `GK-D_on_kayit_kucuk.md`, `GK-D_on_kayit.md`. `karadul/reconstruction/gerikurma/__init__.py` ve `bildirim.py` GK-C'nindir: içe aktarırsın, değiştirmezsin. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/`.

## Ön kayıt (tam küme; küçük sınama tuttuktan sonra, ölçümden önce commit)

Tasarım §8.4'ün GK-D satırı: çift kümesi dondurulur (sha256 dökümü; ≥ 3 program; P ≥ 300 çift, N1 ≥ 1 000 mutant; tohum yazılı). H1: P(c) üstünde `bayt_eş` %100. H2: N1 ∪ N2 üstünde `bayt_eş` ve `komut_eş` kabulü 0 (N1 ve N2 ayrı satır). H3: P(a), P(b) üstünde yanlış ret oranı (eşik yok; Wilson aralığıyla). H4: A kümesinde kendi beklentin (hüküm 8). H5: karşılaştırıcının kendi mutasyon testi: mutant ≥ 10, hepsi ölür. Sayım A-14 düzeniyle (örnek ve tekil kaynak işlevi düzeyi).

## Sıra

1. Küçük sınamanın ön kaydı → commit → küçük sınama → hüküm. 2. Karşılaştırıcı testleri + mutasyon. 3. Tam kümenin ön kaydı → commit. 4. Geliştirme programları → dondurma commit'i. 5. Sınama programları (bir kez). 6. A kümesi. 7. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: sınama programlarında N1 ve N2 üstünde `bayt_eş` / `komut_eş` kabulü (sayı / payda, Wilson üst sınırı) ve A kümesinde K1'den `geçti` alan işlev (sayı / derlenebilen / bütün işlevler; mac ve Debian ayrı). Sonra küçük sınamanın sonucu (S1–S4), H1–H5, işleç başına atılan ve kalan mutant, kabul edilen mutantların sınıflaması, normalleştirme kurallarının listesi, profil yakınsaması, `hükümsüz` payı ve nedenleri, test / mutant sayıları, dondurma commit'i, commit listesi, GK-E için notlar (K1'in tutmadığı işlevlerin boyut dağılımı; öykünmeye kalan yük), koşu kökünün yolu ve boyutu.
