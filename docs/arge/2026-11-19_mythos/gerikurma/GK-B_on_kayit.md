# GK-B ön kayıt — `types.h` onarımı (ölçümden önce yazıldı)

- Paket: GK-B (`GERI_KURMA_TASARIM.md` §8.2; gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKB.md`; koşullar `ORTAK_D1.md` §8).
- Taban: main `8083d079` (ürün kodu `e33c0a02`). `c_project_builder.py` ve `c_type_recoverer.py` `152176b` / `534e252b`'den beri değişmedi (`git log 534e252b..HEAD` bu iki dosyada boş): yeniden oynatmanın "önce" kolu bu ağacın değişiklik öncesi kodudur.
- Yazıldı: 2026-11-28 12:5x, ölçümden ve ürün kodu değişikliğinden önce.

## Ölçüm künyesi

- Derleyici: `/usr/bin/clang` = Apple clang 21.0.0 (clang-2100.4.1.1), ana makine üçlüsü `arm64-apple-darwin27.2.0`.
- Araç: `scripts/arge/gerikurma/derlenebilirlik.py` (main'deki hâli, değiştirilmeden; sha256 `f30a27536d4cd0fcc9211f7340a218afaf5fbb90e257e3e671385abe098d1289`), ürün kipi (önsözsüz), `--is 4`, tohum 20261124 (öntanım). Hükümler aracın öntanımlı bayraklarıyla (ana makine üçlüsü, `-ffreestanding` yok) verilir: §1.2 / §1.3 tabloları da öyle ölçüldü. Hedef üçlüsü + `-ffreestanding` ile ek sütun yazılırsa hükme girmez.
- Girdiler (salt okunur): S8 = `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` (8 çıktı), Ollama = `…/ANA/ollama_ba_kapali/` (çıktı `out/`, çalışma alanı `ws/workspaces/Ollama/20261123_163649`), 119 = `~/karadul_olcum/runs/urun-onarim-a62f15e/`.
- Yöntem: Ghidra'sız yeniden oynatma (P18'in yöntemi). `CProjectBuilder(Config()).build(<çalışma alanı>/reconstructed/annotated, <koşu kökü>/…/out/src, workspace=<salt okur vekil>)`. Çıktı yalnız `~/karadul_olcum/runs/dalga1-2026-11-23/GKB/` altına yazılır.
- Ollama'da `reconstructed/annotated/` yoksa (koşu blok açıklaması kapalıyken yapıldı; kurucunun gerçek girdisi `engineering_annotation_decompiled_dir` = o durumda `reconstructed/commented/`): yeniden oynatma yalnız sağlaması (değişiklik öncesi kodla `out/src` ile bayt eşitlik) tutarsa o girdiyle yapılır ve bu ayrıca yazılır; tutmazsa Ollama hükümleri "kalan" kalır.

## Önce küçük sınama (A-42)

Olasılık hükmü: yüksek (P18 aynı yöntemle 119 / 119'da `out/src`'yi bayt bayt yeniden üretti; iki ürün dosyası o günden beri değişmedi). Yine de S8'e geçmeden önce:

- **S-1 (yöntemin sağlaması, cat):** değişiklik öncesi kodla yeniden oynatma, S8 cat'in `out/src`'sindeki bütün `.c` ve `.h` dosyalarını bayt bayt aynı verir; fark yalnız `compile_commands.json` (mutlak yol) ve `analysis/algorithms.md` (algoritma sonucu verilmez) dosyalarında olabilir. Başka fark çıkarsa S8'e geçilmez.
- **S-2 (onarımlı kod, cat):** üretilen `include/types.h` tek başına `clang -fsyntax-only -std=c11`'den 0 hatayla geçer; `.c` dosyaları ve ad haritası (`naming_map.json` yeniden oynatmada üretilmez; `.c` gövdeleri) değişmez.
- **S-3 (119 öncesi):** bir ikilide yeniden oynatma süresi ve çıktı boyutu ölçülür, 119 ile çarpılır; 10 GB'ı geçerse `src/` kopyaları her ikiliden sonra silinir (yalnız `include/types.h` ve derleme dosyaları saklanır).

## Hipotezler (§8.2; eşikler değişmez)

- **H1:** 9 / 9 çıktıda (S8'in 8 çıktısı + Ollama) başlık kaynaklı hata (`hata_baslik_K`) 0. Bugün: §1.2 tablosunun "başlıkta" sütunu (S8 toplam 3 934 943; Ollama örneklemi 2 559 000).
- **H2:** ürün kipinde K ile geçen dosya sayısı her çıktıda ≥ §1.3 tablosundaki önsöz kipi sayısı: debian/cat 5, debian/sort 32, debian/tree 8, debian/htop 69, debian/sqlite3 57, debian/zstd 164, debian/tmux 243, mac/tmux 299, mac/Ollama 852 (13 159 dosyanın tamamı ölçülür). Tutmayan çıktı nedenleriyle yazılır; eşik değişmez.
- **H3:** `.c` dosyalarının gövdesi değişmez: S8'in 8 çıktısında 8 / 8, yeniden oynatmanın (onarımlı kod) `src/**/*.c` ve alt sistem başlıkları (`include/subsystem_*.h`, `include/import_thunks.h`) S8 `out/src`'deki karşılıklarıyla bayt eşit; fark yalnız `include/types.h`, `Makefile`, `CMakeLists.txt`, `compile_commands.json` (+ S-1'deki bilinen fark `analysis/algorithms.md`). Ad haritası (`out/naming_map.json`) yeniden oynatmada yazılmaz; ad haritasını değiştiren kod yolu bu pakette yok (iki dosyanın değişen işlevleri adları okumaz ve yazmaz) — bu, değişen işlev listesiyle gösterilir.
- **H4:** 119 ikilinin yeniden oynatmasında üretilen `include/types.h` tek başına `/usr/bin/clang -fsyntax-only -std=c11 -x c`'den 119 / 119 geçer (0 hata).

## Ek sayımlar (eşiksiz; yazılır)

- Kalem başına etkilenen tanım sayısı gerçek çıktılarda (S8, Ollama, 119): Ghidra temel tip adı kullanımı, yeniden adlandırılan enum sabiti (geçersiz / çakışan), çözülen kategori yolu, çözülen typedef gösterimi, yinelenen üye adı, "tanımsız tip" diye yazılan tip.
- Yeniden adlandırılan enum sabitlerinden bir `.c` gövdesinde geçen sayısı. Beklenen 0 (keşif: S8 + Ollama'da sorunlu sabitlerin hiçbiri bir gövdede geçmiyor). 0 değilse o kalem DURUR ve "kalan" olur (gönderim hükmü 3).
- Kalan hata sınıflarının dağılımı (GK-C ve GK-G'ye girdi).
- Mutant ≥ 6, hepsi ölür.
