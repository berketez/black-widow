# GKM2 — GK-M2: açık dönüşümün (`donusum.py`) ürün adımına bağlanması + ölçüm kolu ↔ ürün hedef üçlüsü eşitliği (PLAN A-2; A-41, A-42, **A-50 (K-5)**; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-41, A-42, A-47, **A-50 madde 1: ürün çalışma anında `clang` çağırabilir — isteğe bağlı adım, öntanım kapalı, yalnız kendi ürettiği C kodu ve `-fsyntax-only`; `clang` yoksa "atlandı: derleyici yok"**), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (§0 ve **A**), `docs/arge/2026-11-19_mythos/gerikurma/GK-M1.md` ve `GK-M1_on_kayit.md` (ürün adımı; kalem 12: dönüşümün yeri), `gerikurma/GK-DO1.md` (dönüşüm kuralı, K5 kolu, davranış denetimi; reddedilen geçişler), `gerikurma/GK-G1.md` (bugün main'e girdi: P-code başlığı önsözde; **G5: ölçüm kolu hedef üçlüsüz derliyor, ürün üçlüyle**), `gerikurma/GK-KT2.md` (T7: aynı fark), `karadul/pipeline/steps/geri_kurma.py`, `karadul/reconstruction/gerikurma/{birim,donusum,bildirim}.py`, `karadul/core/safe_subprocess.py` (ürünün süreç başlatma kuralları), `scripts/arge/gerikurma/{urun_onsoz_olc,baglama_olc,donusum_olc}.py`, `tests/test_gk_m1_*.py`.

## Neden

Geri kurmanın ürüne bağlı basamağı bugün bayrak `onsoz`'da duruyor: ürünün kendi çıktısıyla S8'de 1 945 dosya derleniyor. Bir üst basamak (tamsayı ↔ işaretçi açık dönüşümü; ölçüm kolu K5P **2 870**) saf modülde yazılı ama ürün adımı onu çağırmıyor: dönüşüm derleyici tanısı ister. A-50 ile Berke ürünün `clang -fsyntax-only` çağırmasına izin verdi. Süreç dersi (PLAN §0): ölçüm kolundaki kazanç ürünün kazancı değildir.

İkinci konu: iki paket bugün aynı farkı buldu — ölçüm kolları ELF birimlerini konak hedefiyle (Darwin) derliyor, ürünün `compile_commands.json`'ı `--target=<hedef üçlüsü>` ile. S8'de fark 1 dosya (zstd, `qsort`), ama ölçüm kolu ürünün komutundan farklı bir şeyi ölçüyor.

## Ana oturumun hükümleri

1. **Bayrak:** `analysis.geri_kurma` yeni değeri `donusum` (= `onsoz` + dönüşüm). `kapali` ve `onsoz` davranışı BAYT EŞİT kalır. Yeni bayrak alanı açma.
2. **Adım (`geri_kurma.py` / `birim.py`):** `donusum` kipinde, önsözler yazıldıktan sonra her birim ürünün kendi derleme komutuyla (`-fsyntax-only`, hedef üçlüsü dahil) tanı için derlenir; `-Wint-conversion` hatası veren birimde `donusum.turlu_donustur` uygulanır; dönüşümlü metin `src/`'ye DEĞİL `geri_kurma/birim/<aynı göreli yol>`'a yazılır; `compile_commands.json`'ın `file` alanı dönüşümlü birimde o kopyayı gösterir (ilke 4: okunan çıktı değişmez). Dönüşüm uygulanmayan birim kopyalanmaz. Kayda (GK-M1'in özet kaydı) birim başına dönüşüm sayaçları ve reddedilen geçiş sınıfları girer (K5 kolunun `donusum_ozeti` alanlarıyla aynı adlar).
3. **Derleyici çağrısı (A-50'nin sınırı; güvenlik):** yalnız `clang`, yalnız `-fsyntax-only`, yalnız ürünün yazdığı dosyalar; `safe_subprocess` kurallarıyla (kabuk yok, argüman listesi, süre sınırı, çıktı boyu sınırı); derleyici yolu `shutil.which` + ayarla ezilebilir (var olan bir ayar varsa onu kullan; yoksa yama); **`clang` yoksa adım dönüşümü atlar, önsöz yine yazılır, kayıtta ve günlükte tam olarak "atlandı: derleyici yok"** (hata değil). Birim başına süre sınırı; sınırı aşan birim "atlandı: süre" (sayılır). Eşzamanlılık: iş parçacığı havuzu (süreç havuzu DEĞİL: P0'ın kök denetimi gereksiz kalsın), en çok `min(4, çekirdek)`; çıktı sırası belirlenimci.
4. **Kabul (asıl):** S8'de **ürünün kendi çıktısıyla (bayrak `donusum`) derlenen dosya = K5P kolu, dosya dosya** (hedef üçlüsü eşitlendikten sonra fark 0; eşitlemeden önceki farkı da yaz). Dönüşümlü metin K5P'nin gölge metniyle bayt eşit (birim birim). Bayrak `onsoz` çıktısı bayt eşit (1 945). Bayrak kapalı bayt eşit.
5. **Süre ve bellek ayrı satır:** adımın S8 ikilileri başına süresi (`onsoz` ↔ `donusum`), en büyük ikilide (mac/tmux, 2 590 dosya) duvar süresi; gündüz yük altında ölçüldüğünü yaz (`uptime`).
6. **Hedef üçlüsü eşitliği (ölçüm tarafı):** `urun_onsoz_olc.py`'ye seçenek (`--hedef urun|konak`; öntanım `konak` = bugünkü davranış, eski sayılar kıyaslanabilir kalsın): `urun` seçilince birim ürünün `birim.hedef_uclusu` / `derleme_argumanlari` ile derlenir. S8'de K4P ve K5P'yi iki seçenekle ölç; farkın dosya listesini sınıfla (kaç dosya, hangi neden: bildirimsiz işlev kabulü, tip genişliği …). **Öneri yaz:** öntanım `urun` olmalı mı (ana oturum karar verir).
7. **Davranış denetimi:** bu paket yeni kural getirmiyor (GK-DÖ1'in kuralı; K2 örneklemi orada yapıldı). Ürünün dönüşümlü metni K5P ile bayt eşitse K2 yinelenmez; eşit DEĞİLSE farkın her biri için K2 (GK-DÖ1'in yöntemi; Ghidra kuyruğu).
8. **Ürün ölçüm yolu:** GK-M1 / GK-G1'in düzeni (tabanın APFS klonunda adımı Ghidra'sız yeniden oynat, ürünün komutlarını `baglama_olc.py derle` ile derle). Ayrıca **bir gerçek ürün koşusu** (`cat` ve `sort`; `scripts/measurement/urun_kos.py`, sabit ürün ağacı DEĞİL kendi worktree'n: P0 bugün main'e girdi, künyede `isci_koku` worktree'yi göstermeli): bayrak `donusum` ile uçtan uca çalıştığını ve `geri_kurma/` ağacının yeniden oynatmayla bayt eşit olduğunu göster.
9. **Ad hattı kapısı:** `src/`, `include/`, ad haritaları bayt eşit (üç bayrak değerinde).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-M2_on_kayit.md`)

M1 ürün (bayrak `donusum`) S8'de derlenen: beklentin (hedef: K5P'nin ürün hedefiyle ölçülen sayısı; ≈ 2 870 − hedef farkı). M2 ürün ↔ K5P dosya dosya fark 0 (`--hedef urun`). M3 dönüşümlü metin bayt eşit: birim sayısı / toplam. M4 bayrak `onsoz` bayt eşit; bayrak kapalı bayt eşit. M5 `clang` yokken (PATH'ten gizlenerek; testte ve bir `cat` yeniden oynatmasında): "atlandı: derleyici yok", önsöz çıktısı `onsoz` ile bayt eşit. M6 süre: S8 toplamı ve mac/tmux (tahminini yaz). M7 belirlenimcilik: iki yeniden oynatma `geri_kurma/` bayt eşit. M8 hedef üçlüsü: K4P / K5P `konak` ↔ `urun` farkı beklentin (GK-G1: 1 dosya). M9 mutant ≥ 15 (kip kapısı, derleyici yok yolu, süre sınırı, `file` alanı, kopya yolu, sayaçlar), hepsi ölür; `mutation_specs_gk_{m1,g1,do1}.json` yine ölür. M10 gerçek ürün koşusu (`cat`, `sort`) = yeniden oynatma.

## Yazabileceğin dosyalar

`karadul/pipeline/steps/geri_kurma.py`; `karadul/reconstruction/gerikurma/birim.py`; `karadul/reconstruction/gerikurma/donusum.py` (yalnız bağlama için gereken küçük arayüz ekleri; kural DEĞİŞMEZ); `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız `--hedef` seçeneği) ve `baglama_olc.py` (yalnız dönüşümlü birim yolunu izlemesi gerekiyorsa); `tests/test_gk_m1_*.py` (bayatlayan), yeni `tests/test_gk_m2_donusum_adimi.py`; `scripts/measurement/mutation_specs_gk_{m1,g1,do1}.json` (bayatlayan), yeni `mutation_specs_gk_m2.json`; yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-M2.md` (ilerleme) ve `GK-M2_on_kayit.md`. `karadul/config.py` ve `karadul/stages.py` için yama: `docs/arge/2026-11-23_dalga1/yamalar/GKM2__<dosya>.patch` (gerekçesiyle). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKM2/`.

## Dokunma

`karadul/reconstruction/gerikurma/{bildirim,imza_tablosu,pcode_baslik,oykun,yerlestir,goruntu}.py`, `karadul/reconstruction/c_project_builder.py`, `karadul/reconstruction/c_namer.py`, `karadul/ghidra/`, `ANA/`. Okunan çıktı (`src/`, `include/`) hiçbir kipte değişmez.

## Sıra

1. Okuma; K5P'nin bugünkü tabandaki sayısını yeniden üret (2 870) ve `--hedef urun` seçeneğini yaz → K4P / K5P iki seçenekle. 2. Ön kayıt → commit. 3. Adım + `birim.py` (kip `donusum`) → commit; testler. 4. Derleyici yok / süre sınırı yolları → commit. 5. Yeniden oynatma: S8'de ürün çıktısı ↔ K5P (A-42: önce `cat`, `sort`). 6. Gerçek ürün koşusu (`cat`, `sort`). 7. Süre. 8. Mutasyon. 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır İKİ sayı: S8'de derlenen dosya, **ürünün kendi çıktısıyla** (bayrak kapalı / `onsoz` / `donusum`) ve ölçüm koluyla (K5P; `konak` ve `urun` hedefiyle). Sonra: M1–M10, ürün ↔ kol farkı (dosya listesi sınıflarıyla), hedef üçlüsü önerisi, süre tablosu, derleyici yok davranışı, gerçek ürün koşusu, öntanımda değişen ürün davranışı (olmamalı), yamalar, test / mutant sayıları, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
