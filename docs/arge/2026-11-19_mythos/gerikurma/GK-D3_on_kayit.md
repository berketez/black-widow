# GK-D3 ön kaydı — K1 karşılaştırıcısının sertleştirilmesi (İ-1 … İ-9)

**Tarih:** 2026-11-30, ölçümden önce. **Taban:** main `0616c7da` (`karsilastir_komut.py` sha256 `0dead860…220b25`). **Gönderim metni:** `docs/arge/2026-11-23_dalga1/gonderim/GKD3.md`. **Paketin tanımı:** `K1_INCELEME.md`.

Bu kayıt yazılırken hiçbir küme yeniden ölçülmedi. Yazılan tek ölçüm: sekiz durumun bugünkü kodla hükmü (aşağıda H1); sekizi de `geçti` (`tests/test_gk_d_k1.py::TestK1Inceleme`, bu commit'te kırmızı).

## Yön kuralı

Her kalem yalnız güvenli yöne gider: `geçti` → `geçmedi` / `hükümsüz` olabilir; `geçmedi` / `hükümsüz` → `geçti` olamaz. Yeni denetimler mümkün olduğunca hükmün sonuna (bugünkü `disari_dal` denetiminin yanına) konur: böylece bugün `geçmedi` olan çift `geçmedi` kalır (bilgi kaybı yok).

## H1 — sekiz durum

`K1_INCELEME.md` "Yeniden üretme kaynakları"ndaki sekiz durum (İ-1: Mach-O `_f`, Mach-O `_s`, ELF `s`; İ-2: ELF `w`, `u`; İ-1 bağlı kipte `_s`; İ-3: `_g`, `_t`) GK-D3'ten sonra hiçbiri `geçti` almaz. **Beklenti: sekizi de `geçmedi`** (İ-1 / İ-2'de içerik farkı, İ-3'te yuva adı farkı). Bugünkü kodla: 8 / 8 `geçti` (ölçüldü, bu commit).

## H2 — dondurulmuş kümeler (aynı kümeler, yalnız karşılaştırıcı değişti)

Kümeler: `GKD/tam/{sqlite3,redis}` (sınama), `GKD/tam/{tree,libzstd}` (geliştirme), `GKD/ek/{tree,sqlite3,redis}` (ek), `GKD/kucuk/tree` (küçük sınama).

- P(c)'de `geçmedi` **0** (her kümede).
- N1 / N2 kabulü **0**: sınama 0 / 740 ve 0 / 218; geliştirme 0 / 707; ek küme sınama programları 0 / 742 ve 0 / 218.
- P(a), P(b) `geçti` sayıları yalnız azalır; `geçmedi` → `geçti` geçişi 0.
- **Kalem başına P(c) `geçti` → `hükümsüz` beklentisi (TAHMİN):**

| Kalem | sınama P(c) (2 200) | geliştirme P(c) (1 655) | ek küme P(c) (2 755) | gerekçe |
|---|---|---|---|---|
| İ-1 (içerik nesnenin başından; ek ayrı) | 0–20 | 0–20 | 0–20 | aynı derleme iki kez: içerik ve ek iki tarafta aynı; yalnız eki nesnenin dışına düşen ya da kısmen örtüşen iç başvurulu hedef `hükümsüz` olur |
| İ-2 (ELF dizgi öğe genişliği) | 0 | 0 | 0 | kümeler Mach-O |
| İ-3 (ham simge adı) | 0 | 0 | 0 | yalnız bağlı kip |
| İ-4 (okunmayan başvuru bölümü) | 0 | 0 | 0 | kümeler Mach-O |
| **İ-5 (sonlandırıcı)** | **200–400** | **50–150** | **250–500** | Apple clang `-O2` ve üstünde soğuk parça çoğunlukla dönmez bir çağrıyla (`bl`) biter (denendi: `_f.cold.1` `bl _hata` ile bitiyor); sınamada parçalı çift 200, geliştirmede 52; buna sonu dönmez çağrı olan işlevler eklenir |
| İ-6 (başvurusuz `adr` / `ldr` değişmez) | 0–10 | 0–10 | 0–10 | Mach-O nesnesinde işlev dışı değişmez havuzu beklenmez |
| İ-7 (sayfa çifti veri akışı) | 0 | 0 | 0 | yalnız bağlı kip |
| İ-8 (ELF yuva eki, saplama taraması) | 0 | 0 | 0 | yalnız bağlı kip |
| İ-9 (yazılabilirlik) | 0–10 | 0–10 | 0–10 | yazılabilir bölümde özel etiketli veri hedefi seyrek |

- Kalem 5'in maliyeti P(c) dışında: P(a) ve P(b)'de `geçti` sayısı aynı nedenle düşer (TAHMİN: P(a) sınama 1 297 → 1 050–1 250).

## H3 — A kümesi (girdi `ANA/s8_taban_534e252b`, 8 çıktı)

- mac/tmux `bayt_eş` `geçti` **254 → 253** (yalnız `_bzero` çağıran işlev; İ-3). Debian **184 → 184**.
- Kalem başına A kümesi beklentisi: İ-1 0, İ-2 0, İ-3 mac 1 / Debian 0, İ-4 0, İ-5 0 (ana oturum ölçtü: `geçti` alan 438 işlevin hepsi `ret` ya da `b` ile bitiyor), İ-6 0, İ-7 0–2, İ-8 0, İ-9 0.
- Yeni `geçti` **0**. Başka her değişiklik işlev işlev listelenir ve nedeni kalemle eşlenir.

## H4 — mutasyon

Her kalem için en az bir mutant (düzeltmeyi geri alan); hepsi ölür. Eski 34 mutant yine ölür; `find` metni bayatlayan yazılır ve düzeltilir. Beklenen toplam ≥ 43.

## H5 — test

`tests/test_gk_d_k1.py` yeşil. Tam takım: 11 788 + yeni testler geçti / 28 atlandı / 0 kaldı.

## Bilinen ve kabul edilen değişiklik

İ-5 `TestDerleyiciyle::test_soguk_parcasi_degisen_islev_gecmez`'in "aynı kaynağın iki derlemesi `geçti`" satırını bozar: soğuk parça `bl _hata` ile bitiyor, artık `hükümsüz`. Bu satır `hükümsüz` olarak düzeltilir (kuralın beklenen maliyeti; gevşetilmez). Testin asıl iddiası ("parçası değişen işlev `geçmedi`") değişmez.
