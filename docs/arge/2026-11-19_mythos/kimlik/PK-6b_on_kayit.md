# PK-6b ön kaydı — sürüm merdiveninde çapalı kanalın kesinliği (2026-12-07)

- Yazıldı: 2026-12-07 12:5x, **PK-6b'nin hiçbir yeni Ghidra koşusu ve hiçbir yeni kesinlik sayımı yapılmadan.**
  Bu belge kendi commit'inde; koşu ve ölçüm commit'leri bundan sonra gelir.
- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK6b.md`. Bağlayıcı ön kayıt (grup hükümleri):
  `kimlik/PK-6_on_kayit.md` §3 — eşikler, hüküm tanımları ve betikler (`esle.py`, `yayilim_olc.py`, `hata_dok.py`,
  `d0_olc.py`) AYNEN; bu belge yalnız PK-6b'ye özgü hükümleri (1, 4, 5) ekler.
- **Keşif (ön kayıttan önce görülen, beklenti değil):** Dalga 0'ın kısmi sonucu (5 / 38 çift; `PK-6.md` "Kapanış"):
  havuz `kural` 876 / 31 = 0,966, zayıf yön alt 0,944; Debian 12 alt satırı 0,956, Ubuntu 24.04 alt satırı 0,815;
  program: sqlite3 0,962, tree 0,889, coreutils `[` 0,819. PK-9'un Ölçüm A'sı (bayt girdisi, `PK-9.md`): htop, openssl,
  tree, zstd okunuyor; coreutils yalnız bazı ikililerde (Y-B); redis, sqlite3, tmux okunmuyor. Sürüm envanteri
  (`n2_tabaka/tabaka_veri.json`, paket sürümleri; GT verisi, kesinlik değil) aşağıda §2'de.

## 1. Hüküm 1 — küçük sınama (A-42): bugünkü ürün ağacı Dalga 0'ınkiyle aynı ölçümü veriyor mu

- Çift: `tabB12/tree/tree` ↔ `debian/tree/tree` (`derleyici_surumu_d12`'nin bir çifti). Sorgu tarafı bugünkü ağaçla
  (`~/karadul_olcum/urun-6e0d919d`, `--stage static`, Dalga 0'ın `capa_kapali.yaml`'ı) kendi kökümde yeniden koşulur;
  Debian 13 tarafı değişmez (a62f15e koşusu, iki ölçümde aynı dosyalar).
- Ölçüm: `d0_olc.py hepsi --grup derleyici_surumu_d12 --kismi` (kökümde yalnız bu çift hazırken), dört nokta
  (`kural`, `tutucu`, `kural_v2`, `tutucu_v2`), iki yön.
- **Eşitlik ölçütü:** iki yönün her birinde, dört noktanın her birinde, `toplam`, `capa_dizgi`, `yayilim` alt
  satırlarının `nufus`, `tavan`, `dogru`, `yanlis`, `adsiz`, `hukumsuz` sayıları Dalga 0'ın
  `olcum/yayilim_derleyici_surumu_d12.json` satırlarıyla birebir aynı **ve** sorgu tarafının yükleyici sayıları
  (`len(fonk)`, `len(nufus)`) aynı → **eşit, devam**.
  - Fark yalnız ölçümün okumadığı alanlardaysa (zaman damgası, çalışma alanı yolu, `out/` dosyaları, BSim önbelleği):
    eşit sayılır; farklı alanlar yazılır.
  - Yukarıdaki sayılardan herhangi biri farklıysa → **DUR**: hangi aşamada (yükleyici olguları: fonksiyon sınırı, dizgi,
    içe aktarım, P-code; eşleyici aynı) ayrıldığı ayrılır ve bildirilir; büyük koşulara geçilmez.
- Ek (bağlayıcı değil): Dalga 0'ın öbür dört çifti de (`tabB12/coreutils/[`, `tabB12/sqlite3/sqlite3`,
  `tabB24/coreutils/[`, `tabB24/tree/tree`) bugünkü ağaçla yeniden koşulur ve aynı ölçütle karşılaştırılır; böylece
  38 çiftin hepsi tek ürün ağacından gelir. Farklı çıkarsa her ikisi de yazılır, grup hükmü bugünkü ağacın verisiyle verilir.

## 2. Hüküm 4 — sürüm uzaklığı ↔ kesinlik

### 2.1 Birim, sürümler, uzaklık tanımı

- **Birim:** (program, dağıtım) — 8 program × 2 dağıtım (Debian 12, Ubuntu 24.04) = **16 birim** (birincil).
  coreutils'in 11 ikilisi ve redis'in iki ikilisi (`redis-cli`, `redis-benchmark`) programın biriminde havuzlanır
  (`kimlik_ciftler.program_adi`). İkincil birim: çift (38).
- **Kesinlik (birimin değeri):** `kural` noktası, iki yön havuzu oranı (doğru / ad verilen). Eşik sayımı için
  programın **zayıf yön Wilson alt sınırı** (PK-6 ön kaydı §3'ün program kuralı).
- **Program sürümü (GT):** `n2_tabaka/tabaka_veri.json` paket sürümü → kaynak sürümü (`surum_olc.ust_surum`: çağ,
  Debian revizyonu, `+dfsg`, `~` eki atılır). Debian 13 tarafı aynı dosyanın `a` tabakasındaki sürüm (Debian 13 amd64
  ile arm64 aynı kaynak paketinden; `downloads/debian13/x_<paket>_<sürüm>_arm64` dizin adıyla çapraz denetlenir).
- **Sayısal bileşenler:** sürüm dizgisi `.`'larla bölünür; her parçanın baştaki rakamları alınır (`3.5a` → 3, 5;
  harf eki atılır); eksik bileşen 0. İlk üç bileşen (büyük, küçük, yama).
- **Uzaklık (birincil):** U = (|Δbüyük|, |Δküçük|, |Δyama|) üçlüsü, **sözlük sırasıyla** sıralanır (büyük sürüm farkı
  her küçük sürüm farkından büyük; yama farkı yalnız eşitlikte sıra belirler). Spearman, U'nun sözlük sırasındaki
  sıra numarasıyla (eşitlere ortalama sıra) hesaplanır. Küçük sürüm farkı büyük sürümler arasında ham sayı farkıdır
  (redis 7.0 ↔ 8.0: (1, 0, 13)).
- **Derleyici sürümü:** ELF `.comment` bölümündeki `GCC: (…) X.Y.Z` (ikilinin baytlarından okunur, çalıştırılmaz).
  Okunamazsa PK-6 ön kaydındaki dağıtım değeri (Debian 12: GCC 12.2, Ubuntu 24.04: GCC 13.2 / 13.3, Debian 13: 14.2)
  "belgeden" etiketiyle. Derleyici uzaklığı = |Δbüyük| (Debian 12: 2, Ubuntu 24.04: 1); dağıtımla eşdeğişkendir,
  ayrı katsayı kestirilmez (yalnız dağıtım alt satırları).

### 2.2 İstatistik ve hüküm

- Spearman ρ (U sırası ↔ kesinlik), n = 16; %95 güven aralığı Fisher z ile, standart hata √(1,06 / (n − 3))
  (Fieller–Hartley–Pearson 1957); ayrıca iki yönlü permütasyon p'si (10 000 permütasyon, tohum 0). İkincil: çift
  düzeyi (n = 38; coreutils ikilileri aynı U'yu paylaşır) ve dağıtım başına (n = 8, yön gösterici).
- **Hüküm (birincil, 16 birim):** ρ'nun güven aralığının tamamı < 0 → "**uzaklık kesinliği sıralıyor**";
  aralık 0'ı içeriyor → "**kararsız (n yetmedi)**"; aralığın tamamı > 0 → "**ters yön**".
- **Beklenen yön:** negatif (uzaklık büyüdükçe kesinlik düşer). **TAHMİN:** ρ ∈ [−0,8, −0,1] (merkez −0,4);
  güven aralığının 0'ı içermesi olası (TAHMİN: hüküm "kararsız" %60, "sıralıyor" %35, "ters" %5).
- **Eşik altı sayısı:** 16 birimde zayıf yön alt < 0,909 olan birim sayısı — **TAHMİN 3–8**. Çift düzeyinde
  (38) — **TAHMİN 12–26**; çift düzeyinde eşik altı olanlar ikiye ayrılır: "**n yetmez**" (ad verilen < 39: hiç
  yanlış olmasa da Wilson alt < 0,909; n / (n + 1,96²) ≥ 0,909 ⇔ n ≥ 38,4) ve "**kesinlik düşük**" (n ≥ 39).
- **Ortak özellik** (betimsel; hüküm değil): eşik altı birim / çiftlerde dağıtım, program, U, derleyici sürümü,
  ad verilen sayısı, yanlış sınıfı (`hata_dok`) sayılır.

### 2.3 `surum.py`'nin okuma kapsamı (ürünün uzaklığı bugün ayırt edip edemeyeceği)

- Girdi: 38 sorgu ikilisi + 19 Debian 13 başvuru ikilisi, **bayt girdisi** (`surum.c_dizgileri` →
  `surum.program_surumu(dizgiler, dosya_adı)`; PK-9'un `surum_olc.py` Ölçüm A'sıyla aynı); ayrıca Ghidra dökümü
  (`ghidra_strings.json`) ve ikisi birlikte (PK-9 yamasının girdisi).
- İkili başına hüküm: doğru / yanlış / belirsiz / yok (GT = §2.1'in kaynak sürümü). Çift başına: iki taraf da doğru
  okundu → "**uzaklık hesaplanabilir**"; `surum_karsilastir` sonucu (`ayni` / `farkli` / `bilinmiyor`) ve GT ile
  doğruluğu.
- **TAHMİN (PK-9 keşfine dayanır):** bayt girdisinde uzaklığı hesaplanabilen çift **8–14 / 38** (tree, htop, openssl,
  zstd × 2 dağıtım + coreutils'in birkaç ikilisi); yanlış okuma 0–2; uzaklığı en düşük kesinlikli birimlerde (TAHMİN:
  coreutils, redis) hesaplanamaz.

## 3. Hüküm 5 — güven satırları (A-14)

- PK-4'ün `basvuru:dizgi` ve `basvuru:yayilim` satırları (sürüm farklı) bugün tek programdan (tmux, `tutucu_v2`,
  aşama kırılımı, iki yön havuzu). Bu paketin `derleyici_surumu` verisinden aynı biçimle: nokta `tutucu_v2`
  (PK-4 öntanımı; birincil) ve `kural` (ikincil), aşama `capa_dizgi` → `basvuru:dizgi`, `yayilim` → `basvuru:yayilim`;
  program başına ve havuz; doğru, ad verilen (doğru + yanlış), Wilson %95 alt (`ks1.oran`, 3 basamak).
- **A-14 şartı iki okumayla:** (gevşek) havuzun iki yönünün her birinde Wilson alt ≥ 0,909 **ve** ölçülen program
  ≥ 3; (sıkı) program başına zayıf yön Wilson alt ≥ 0,909 olan program sayısı ≥ 3. Hüküm satır başına iki okumayla
  ayrı yazılır.
- **TAHMİN:** `basvuru:dizgi` havuz alt 0,93–0,98 → gevşek okumada sağlar; sıkı okumada geçen program 4–7 / 8 →
  sağlar. `basvuru:yayilim` havuz alt 0,89–0,95 → gevşek okuma kararsız; sıkı okumada geçen program 2–5 / 8.
- Yalnız öneri tablosu; `naming_labels.py`'ye dokunulmaz (isteğe bağlı yama uygulanmaz).

## 4. Hüküm 3 için not (Dalga 0 ön kaydı bağlayıcı)

- Grup hükümleri (a), (b) (bilgi; bu grupta ön kayıtlı değil), (d), A-14 tekil düzey; `mimari` için (a), (b), (d)
  "desteklenmiyor". Tam veriyle; kısmi sonuçla (5 çift / 17 çift) karşılaştırılır: değişen hüküm satır satır yazılır.
- **TAHMİN (bağlayıcı değil):** `derleyici_surumu` havuz `kural` 0,93–0,97, zayıf yön alt 0,92–0,96 → "ad yazabilir"
  ya da "hat hedefi"; Ubuntu 24.04 alt satırı 0,88–0,95; program düzeyinde eşik altı (kanıt satırı) 2–5 / 8 program
  (coreutils, tree kesin aday; openssl, redis olası). `mimari` 19 / 19 ile hüküm değişmez (hat hedefi).
- Zaman yetmezse hükümler `--kismi` ile verilir ve "KISMİ n / 38" etiketlenir; eşik ve tanım değişmez.
