# GK-M2 — ön kayıt (ürünün dönüşüm kipi; ölçümden ÖNCE, 2026-12-03 09:1x)

- Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKM2.md`; taban main `4d3eaf14`.
- Girdi (salt okunur): `ANA/s8_taban_716ae688/` (bayrak kapalı ürün çıktısı; 7 127 birim). Ürün çıktısı bayrak `donusum` ile henüz ÖLÇÜLMEDİ (ne yeniden oynatma ne gerçek ürün koşusu).
- Bu belge yazılırken ölçülmüş olan yalnız ölçüm kolu (sıra 1; `urun_onsoz_olc.py olc`, yeni `--hedef`; 09:07–09:13, yük 5–9 / 14 çekirdek; `GKM2/olcum_{konak,urun}/`):

| Kol | `--hedef konak` (bugünkü) | `--hedef urun` | fark |
|---|---|---|---|
| K4P | 1 946 | 1 945 | 1 dosya |
| K5P | 2 870 | 2 869 | 1 dosya |

  - Fark iki kolda da aynı dosya: `debian/zstd` `src/subsystem_memory/FUN_001eb660.c`; konakta geçer, ürün hedefinde (`aarch64-unknown-linux-gnu`) kalan hata `eksik_bildirim_islev` (`-Wimplicit-function-declaration`; `qsort`). GK-G1'in G5 bulgusuyla aynı.
  - K5P'de dönüşüm yazılan birim iki hedefte de 3 400, dönüşüm 17 602, denenen birim 3 421 (dönüşüm kümesi hedeften bağımsız; metin eşitliği M3'te ölçülecek).

## Ürünün dönüşüm kipi (bu paketin kodu; ölçülen davranış değil, tanım)

- Bayrak `analysis.geri_kurma = "donusum"` (= `onsoz` + dönüşüm). `kapali` / `onsoz` kodu değişmez.
- `birim.yaz(proje, girdi, DonusumAyari(...))`: önsözler yazılır; her birim ürünün komutuyla (`compile_commands.json`'daki gövde; `-c` yerine `-fsyntax-only` + ölçüm aracının tanı bayrakları + `-fdiagnostics-print-source-range-info`; hedef üçlüsü dahil) tanı için derlenir. Birimin kendi satırında `-Wint-conversion` tanısı varsa `donusum.turlu_donustur` (kural GK-DÖ1'in, değişmez); ara ve son metin `geri_kurma/birim/<birim>`'de derlenir. Yazılan dönüşüm kalırsa kopya durur ve komutun `file` alanı (ve son argümanı) kopyayı gösterir; kalmazsa kopya silinir.
- Derleyici: `tools.clang` (yama) ya da `clang`, `shutil.which`; adı `clang` / `clang-<sürüm>` olmayan program hata. Yoksa kayıt ve günlükte "atlandı: derleyici yok".
- Sınırlar: kabuk yok, argüman listesi, `safe_env()` ortamı, birim başına 60 sn (bütün derlemeleri), tek derlemenin tanı çıktısı 32 MiB; aşan birim "atlandı: süre" / "atlandı: çıktı boyu" (sayılır, kopya kalmaz). İş parçacığı havuzu `min(4, çekirdek)`; sonuç birim sırasıyla.
- Kayıt: `geri_kurma.json`'a `donusum` bölümü (K5 kolunun `donusum_kol_ozeti` adları + `atlanan` + birim başına `donusum_ozeti`; yalnız denenen ya da atlanan birimler) ve `modul_surumleri`'ne `donusum.py`.

## Beklentiler (eşikler sonradan değişmez)

| No | Ölçüt | Beklenti |
|---|---|---|
| M1 | S8'de ürünün kendi çıktısıyla (bayrak `donusum`; yeniden oynatma, ürünün komutlarıyla `baglama_olc.py derle`) derlenen dosya | **2 869** (= K5P `--hedef urun`) |
| M2 | ürün ↔ K5P dosya dosya | `--hedef urun` ile **fark 0**; `--hedef konak` ile fark 1 (yukarıdaki zstd dosyası) |
| M3 | dönüşümlü metin ↔ K5P gölge metni, birim birim bayt eşit | **3 400 / 3 400**; kopya kümesi = K5P'nin dönüşüm yazdığı küme; birim kaydı (`donusum_ozeti`) K5P'ninkiyle aynı (her iki tarafın da denediği birimlerde) |
| M4 | bayrak `onsoz` çıktısı | `geri_kurma/onsoz/**` ve `compile_commands.json` bayt eşit (ürün komutlarıyla 1 945); `geri_kurma.json` yalnız `modul_surumleri["birim.py"]`'de farklı (dosya değişti). Bayrak kapalı: adım listeye girmez, çıktı bayt eşit (kod yolu değişmedi) |
| M4b | bayrak `donusum`'da `onsoz/**` | bayrak `onsoz`'unkiyle bayt eşit; dönüşümsüz birimlerin komutu aynı; `src/`, `include/`, ad haritaları üç bayrakta bayt eşit |
| M5 | `clang` PATH'ten gizlenince (test + `cat` yeniden oynatması) | "atlandı: derleyici yok"; `onsoz/**` ve `compile_commands.json` bayrak `onsoz` ile bayt eşit; `geri_kurma/birim/` yok |
| M6 | süre (yük altında; `uptime` künyesiyle) | TAHMİN: S8 toplamı `donusum` 3–6 dk (`onsoz` < 1 dk); mac/tmux duvar süresi 60–150 sn. Bellek: `onsoz`'un üstüne < 200 MB (TAHMİN) |
| M7 | belirlenimcilik | iki ayrı süreçte yeniden oynatma: `geri_kurma/` ağacı bayt eşit (8 / 8) |
| M8 | hedef üçlüsü | K4P / K5P `konak` ↔ `urun` farkı 1 dosya (ölçüldü: yukarıda; tuttu) |
| M9 | mutasyon | yeni `mutation_specs_gk_m2.json` ≥ 15 mutant (kip kapısı, derleyici yok yolu, süre sınırı, çıktı sınırı, `file` alanı, kopya yolu, kopya silme, sayaçlar, `-Wint-conversion` kapısı, tanı bayrakları), hepsi ölür; `mutation_specs_gk_{m1,g1,do1}.json` yine hepsi ölür |
| M10 | gerçek ürün koşusu (`cat`, `sort`; kendi worktree'mden `urun_kos.py`, Ghidra kuyruğu) | uçtan uca biter; `geri_kurma/` ağacı aynı taban girdisi üstündeki yeniden oynatmayla bayt eşit (`directory` alanı dışında); künyede `isci_koku` worktree'yi gösterir |
| M11 | davranış denetimi (K2) | M3 tutarsa yinelenmez (hüküm 7); tutmazsa farkın her biri için K2 |
