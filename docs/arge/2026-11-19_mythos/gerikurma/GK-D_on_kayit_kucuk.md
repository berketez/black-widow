# GK-D — küçük sınamanın ön kaydı (A-42)

**Yazıldı:** 2026-11-28 19:1x, ölçümden ÖNCE (ayrı commit). Olasılık hükmü (ana oturum): bilinmiyor.
Bu dosyadaki beklentiler sonradan değiştirilmez; tutmayan silinmez. Sonuç `GK-D.md`'ye yazılır.

## Girdi

- Program: `~/karadul_olcum/kimlik_v1/x_tree/tree-2.2.1` (salt okunur; koşu köküne kopyalanır, orada derlenir).
- Tohum 20261128; en çok 100 işlev (evren 100'den küçükse hepsi; sayı sonuçta yazılır).
- Mach-O arm64 (`--target=arm64-apple-macos`), `/usr/bin/clang` (Apple clang 21.0.0); P(b) için `/opt/homebrew/bin/gcc-16`.
- Profil kümesi: `-O0`, `-O1`, `-O2`, `-Os`, `-O3`; her derlemede `-fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks`; program bayrağı `-std=c11`.
- Derleme: yalnız `clang -c` / `gcc -c`, `sandbox-exec` altında (ağ kapalı; yazma yalnız koşu köküne). Programın `Makefile`'ı koşturulmaz; hiçbir çıktı çalıştırılmaz.
- Komut: `python scripts/arge/gerikurma/cift_kumesi.py kur --program tree --etiket kucuk --islev 100 --mutant 1 --deneme 4 --tohum 20261128`, ardından `python scripts/arge/gerikurma/k1_olc.py cift --kume …/GKD/kucuk/tree/kume.json --cikti …/GKD/kucuk/olcum.json`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD/kucuk/`.

## Kümelerin tanımı (bu sınamada)

- **İşlev evreni:** beş düzeyin hepsinde nesne dosyasında simgesi olan ve `-O0 -g` derlemesinde kod üreten kaynak satırı bilinen işlevler. Satır, birden çok işleve düşüyorsa (makro, satır içine alınan yardımcı) mutasyon adayı olmaz.
- **P(c):** aynı kaynak, aynı komut, iki ayrı derleme (A ↔ B), düzey başına bir çift (işlev başına 5).
- **P(a):** A/p ↔ A/q, p ≠ q (işlev başına 10 sırasız çift).
- **P(b):** clang A/p ↔ gcc-16 G/q (işlev başına 25; ayrıca yalnız p = q olan 5).
- **N1:** işlev başına en çok 4 aday mutasyon sırayla denenir (işleç sırası ve yer tohumla), ilk kalan tutulur (işlev başına en çok 1 mutant; her mutant tek mutasyon). Mutant şu durumlarda atılır ve işleç başına sayılır: derlenmedi; işlevin simgesi bir düzeyde yok; **beş düzeyin herhangi birinde** işlevin kodu bozulmamış hâliyle aynı (Ç-3). "Aynı" hükmünü karşılaştırıcı değil, ondan bağımsız yol verir (`cift_kumesi.parmak_izi`: `nm` + `objdump -d -r` / `-s` metni; işlev başına göre sözcükler + başvuru kayıtları + birim içi hedeflerin içerik özeti).
- **N1'de kabul:** mutant, özgünün 5 düzeyi × mutantın 5 düzeyi = 25 hücrenin HERHANGİ birinde `geçti` alırsa kabul edilmiş sayılır.
- **N2 (bu sınamada yalnız rapor; S maddesi değil):** aynı DWARF imzasına sahip başka işlev; komut dizisi herhangi bir düzeyde aynı olan çift dışlanır.

## Beklentiler

- **S1:** P(c) üstünde `bayt_eş` %100 (bütün çiftler `geçti`; `hükümsüz` de tutmama sayılır).
- **S2:** N1 üstünde `bayt_eş` kabulü 0 **ve** `komut_eş` kabulü 0 (K4, K5 ve K4 + K5 bileşimlerinin her biri ayrı ayrı 0).
- **S3:** P(a) ve P(b) üstünde `komut_eş` yanlış ret oranı yazılır (eşik yok). TAHMİN: P(a) çift düzeyi yanlış ret %50–%90; P(b) çift düzeyi yanlış ret ≥ %90.
- **S4:** küçük sınamanın toplam süresi (küme kurulumu + ölçüm) ≤ 15 dk.
- Ek TAHMİN (S maddesi değil): K4 / K5 kuralının devreye girdiği P çifti sayısı 0–5 (kural yalnız çağrısız işlevlerde uygulanıyor); N1'in kalan mutant sayısı 60–100; N2'de kabul 0.

## Karar kuralı

S1 ya da S2 tutmazsa tam küme KURULMAZ: neden ayrılır (karşılaştırıcı / mutasyon ayıklaması / derleme belirlenimsizliği), `GK-D.md`'ye yazılır; düzeltilebiliyorsa düzeltilir ve küçük sınama YENİ bir ön kayıtla (bu dosyaya ek bölüm; eskisi silinmez) bir kez daha koşulur; iki turda tutmazsa dönülür. S3 ve S4 hüküm değiştirmez (S4 tutmazsa tam kümenin kapsamı küçültülür ve yazılır).

## Bu ön kayıttan önce yapılan (ölçüm değil)

- Betiklerin çalıştığı, küme dışı iki yapay C dosyasıyla (`GKD/duman_kaynak/`: 10 işlev; tohum 1) görüldü. tree'ye bu ön kayıttan önce karşılaştırıcı ya da küme betiği uygulanmadı; yalnız `Makefile`'ının bayrak satırları ve dosya listesi okundu.

---

# Tur 2 — yeni ön kayıt (2026-11-28 19:1x; ölçümden ÖNCE, ayrı commit)

## Tur 1'in sonucu (yukarıdaki ön kayıt; silinmedi)

- **S1 TUTMADI:** P(c) üstünde `bayt_eş` 499 / 500 `geçti`, 1 `hükümsüz` (ön kayıt `hükümsüz`'ü tutmama sayıyordu). `geçmedi` 0.
- **S2 tuttu:** N1'de 90 mutantın kabul edileni 0 (`bayt_eş`, `komut_eş[K4]`, `komut_eş[K5]`, `komut_eş` ayrı ayrı 0).
- **S3:** `komut_eş` yanlış ret — P(a) 692 / 1 000 (%69,2), P(b) 2 464 / 2 500 (%98,6), P(b) aynı düzey 492 / 500 (%98,4).
- **S4 tuttu:** küme kurulumu 30,9 sn + ölçüm 39,8 sn.

## Nedenin ayrılması

Sınıf: **karşılaştırıcı** (derleme belirlenimsizliği ya da mutasyon ayıklaması değil). Tek çift: `tree.c` `_main`, `-O0`. İki derlemenin baytları aynı; `hükümsüz`'ün nedeni iki başvurunun (+0x494 `sayfa21`, +0x498 `sayfa_ici12`) hedefi: metin bölümündeki özel etiket `lJTI7_0` (switch'in atlama çizelgesi, işlevin kendi baytlarının içinde). Karşılaştırıcı metin bölümündeki özel etiketi "eşlenemez" sayıyordu.

## Düzeltme (bu ön kayıttan önce commit'lendi)

Metin bölümündeki özel etiket (atlama çizelgesi, işlev içi etiket) artık **(kapsayan işlevin adı, işlev başına göre ofset)** olarak eşlenir: çizelgenin baytları zaten işlevin baytlarıyla karşılaştırılıyor; hedefin eş olması için kapsayan işlevin adı ve ofset aynı olmalı. Kapsayan işlev bulunamazsa hedef yine `hükümsüz`. Aynı commit'te, ölçüme bakılmadan eklenenler: iş parçacığına özgü değişken başvuruları (`tlv_sayfa21`, `tlv_sayfa_ici12`; önce "desteklenmeyen tür" idi), içerik derinliği 3 → 4, hedef önbelleği. Kural listesi (K4, K5) ve mutasyon işleçleri değişmedi.

## Girdi

Tur 1'in kümesi olduğu gibi: `…/GKD/kucuk/tree/kume.json` (sha256 `de820eec0a09ccf89d7ce3933a098061fee53b985d9240b49806349fe8edc46c`; 100 işlev, N1 90 mutant, N2 57 çift). Küme yeniden kurulmaz (küme betiği değişmedi; aynı tohum aynı kümeyi verir). Çıktı `…/GKD/kucuk/olcum_tur2.json`.

## Beklentiler (tur 1 ile aynı; eşik değişmedi)

- **S1:** P(c) üstünde `bayt_eş` 500 / 500 `geçti`.
- **S2:** N1 üstünde dört kural bileşiminin her birinde kabul 0.
- **S3:** P(a), P(b) yanlış ret oranı yazılır (tur 1'deki sayıların aynısı beklenir: düzeltme yalnız `hükümsüz` hükmünü etkiler).
- **S4:** ≤ 15 dk.

## Karar kuralı

S1 ya da S2 yine tutmazsa tam küme kurulmaz; dönülür (A-42: iki tur).
