# GK-M1 — ön kayıt (ölçümden ÖNCE; 2026-12-02 12:5x)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKM1.md`; taban main `b8513c67` (ürün kodu `9f346e41` ile aynı; arada yalnız iki belge satırı).
- Karşılaştırma zemini (salt okunur): `ANA/s8_taban_9f346e41` (`BITTI` var; ürün ağacı `urun-9f346e41`).
- Ölçüm kolu: `scripts/arge/gerikurma/urun_onsoz_olc.py` K4 (`--s8-taban <kök>`; DEĞİŞTİRİLMEZ). Önsözü K4'te `uret("K4", …)` kurar: birimler `src/**/*.c` (`utf-8`, `errors="replace"`, sıralı), tip kümesi `tip_kumesi.tip_kumesi(include/types.h)`, imza tablosu `imza_tablosu.Arayici(bicim, c_adlari)` (biçim `ghidra_combined_results.json` → `program_info.executable_format`; C adları proje `function_index.json` → `cikti_c_adlari`), veri dökümü `static/ghidra_data.json`, `bildirim.evren_kur` + `bildirim.birim_onsozu`.
- Adım kaydının yapıldığı yerler: `karadul/stages.py` (Faz 3 `PipelineRunner` adım listesi; ORTAK tehlikeli dosya) ve `karadul/pipeline/steps/__init__.py` (içe aktarımla `register_step`). İkisi de yamayla bırakılır.

## 1. Çıktı biçimi

Adım, proje kökünde (ürün: `reconstructed/project/`; temiz çıktıda kopyası `out/src/`) yalnız `geri_kurma/` altına yazar:

| Yol | İçerik |
|---|---|
| `geri_kurma/onsoz/<birimin proje köküne göreli yolu>.h` | birimin önsözü; metin `bildirim.birim_onsozu(...).metin`, `utf-8`. Örnek: `src/core/foo.c` → `geri_kurma/onsoz/src/core/foo.c.h`. Yol birimin yoluna `.h` eklenerek türer: birim yolları ÇA'nın kurallarıyla zaten çakışmasız (büyük / küçük harf dahil) ve kısaltılmış olduğundan eşleme birebirdir; yeni ad üretilmez. Önsözü boş birim için de dosya yazılır (K4'te olduğu gibi) |
| `geri_kurma/compile_commands.json` | birim başına bir kayıt, birim yoluna göre sıralı: `directory` (proje kökünün mutlak yolu), `file` (`src/…c`, göreli), `arguments` = `["clang", "--target=<üçlü>" (biliniyorsa), "-std=c11", "-Iinclude", "-include", "include/types.h", "-include", "geri_kurma/onsoz/<birim>.h", "-c", "<birim>"]`. Bayraklar ölçüm kolunun bayraklarıdır (`-std=c11`, `-Iinclude`, iki `-include`); ölçüm `-c` yerine `-fsyntax-only` ve tanı biçimi bayraklarını koyar. Hedef üçlüsü `c_project_builder.target_triple(program_info)` (tek tanım; kurucunun Makefile'ında yazdığı üçlü) |
| `geri_kurma/geri_kurma.json` | `surum`, `kip` (`K4` döküm varsa / `K3` yoksa), `veri_dokumu` (`var` / `yok`), `bicim`, `hedef_uclusu`, `birim_sayisi`, `onsoz_kume_sha256` (ölçüm kolunun `onsoz_kume_ozeti` tanımıyla), `modul_surumleri` (bildirim / tip_kumesi / imza_tablosu / birim dosyalarının sha256'sı), `evren` (işlev kararlarının `kaynak|neden` sayacı, veri kararlarının biçim sayacı, tip kümesi boyu), `birimler` (birim → `onsoz`, `bildirim` sayacı kaynak başına: `tanimdan` / `ghidra_imzasi` / `imza_tablosu` / `ust_veri` / `ghidra_veri_adi` / `dokum_*`; `yazilmadi` sayacı neden başına), `toplam` (aynı sayaçların toplamı), `sure_sn` |

Ortak modülün arayüzü (`karadul/reconstruction/gerikurma/birim.py`, saf; derleyici çağırmaz, yalnız okur ve metin döner):

- `birimleri_oku(proje) -> dict[str, str]`; `girdi_oku(proje, statik) -> Girdi` (birimler, `types.h` metni, işlev / simge dökümü, program bilgisi, veri dökümü ya da `None`, `function_index` ya da `None`).
- `evren_kur(girdi) -> bildirim.Evren` (K4; döküm yoksa K3), `onsozler(girdi) -> (evren, {birim: BirimOnsozu})`.
- `onsoz_yolu(birim) -> str`, `derleme_kaydi(proje_koku, birim, uclu) -> dict`, `birim_sayaclari(o) -> dict`, `kayit_kur(...) -> dict`, `yaz(proje_koku, girdi) -> dict` (bütün `geri_kurma/` ağacını yazar, kaydı döner).

Adım: `karadul/pipeline/steps/geri_kurma.py` (`register_step("geri_kurma", requires=["project_dir"], produces=["geri_kurma_dir"])`). Bayrak `analysis.geri_kurma` = `kapali` (öntanım) | `onsoz`; bilinmeyen değer hata. Kapalıyken adım listeye hiç girmez (yama: `stages.py`'de koşullu satır), adım içinde de ikinci kapı var (kapalıysa hiçbir şey yazmaz, sayaç yazmaz).

## 2. Beklentiler (eşikler sonradan değişmez)

- **M1 (bayrak kapalı bayt eşit):** yamalı sabit ürün ağacı, bayrak kapalı: `cat` ve `tree`'de çıktı ağacı (`out/`) `ANA/s8_taban_9f346e41` ile bayt eşit; fark varsa yalnız bilinen belirlenimcilik gürültüsü (koşu kökü yolu, zaman damgası, süre), adı ve kaynağıyla. Beklenti: fark 0 (gürültü dışında).
- **M2 (bayrak açık, derlenen = K4, dosya dosya):** ürünün yazdığı `geri_kurma/compile_commands.json` ile `clang -fsyntax-only` (hata sayısı 0) geçen dosya kümesi = aynı çıktıda K4 kolunun geçen kümesi; fark 0. Hedef üçlüsü K4'te yok (ana makine hedefi): üçlü farkının etkisi ayrıca ölçülür (üçlüsüz komutla ikinci sayım). Beklenti TAHMİN: üçlülü sayımda da fark 0 (Debian ikilileri LP64; bildirim metinleri boyut bağımlı değil); tutmazsa farkı dosya dosya yazarım.
- **M3 (önsözler bayt eşit):** `geri_kurma/onsoz/**` ile K4'ün `onsoz/<sha1>.h` dosyaları birim başına bayt eşit; `onsoz_kume_sha256` = K4 `ozet.json`'daki değer. Beklenti: fark 0.
- **M4 (ad hattı ve `src/`):** `naming_map.json`, `function_index.json`, `src/`, `include/` bayrak açık ↔ kapalı bayt eşit (adım yalnız `geri_kurma/` altına yazar). Beklenti: fark 0. `out/` altında `geri_kurma/` dışında farklılaşan her dosya (rapor, README ağaç dökümü vb.) adıyla yazılır.
- **M5 (süre):** adımın eklediği süre (kayıttaki `sure_sn`, adım zamanlaması). Beklenti TAHMİN: küçük ikilide (cat, tree) < 3 sn, S8'in en büyüğünde (tmux / sqlite3 / zstd) 5–40 sn; en büyük ikilide ek bellek < 500 MB. Yük altında, `uptime` künyeli.
- **M6 (belirlenimcilik):** aynı girdide iki üretim (ayrı süreç) `geri_kurma/` ağacı bayt eşit; iki ayrı ürün koşusu arasında `compile_commands.json`'ın `directory` alanı koşu köküne bağlıdır (mutlak yol): o alan dışında bayt eşit. Beklenti: fark 0.
- **M7 (kollar):** (a) veri dökümü yok: adım K3 düzeyinde yazar (önsöz = K3 kolunun önsözü), kayıtta `veri_dokumu: "yok"`; uydurma veri bildirimi yok. Ghidra'sız yeniden oynatmayla (dökümü olmayan kopya). (b) imza işleme açık (GK-C3 kuralı main'de): `GKAS2/s8_EV2` çıktısında birim.py önsözü = K4 önsözü (Ghidra'sız; yalnız önsöz eşitliği). Beklenti: ikisinde de fark 0.
- **M8 (mutasyon):** ≥ 12 mutant (yol kuralı, bayrak kapısı, döküm yokluğu, komut bayrakları, kayıt sayaçları), hepsi ölür; `bildirim.py` / `imza_tablosu.py` / `tip_kumesi.py`'ye bakan eski mutasyon tanımları yine ölür (bu paket o dosyalara dokunmadığı için değişmeleri beklenmez; yeniden koşulur).

## 3. Sıra ve sınırlar

A-42: önce `debian/coreutils/cat` ve `debian/tree/tree` uçtan uca (bayrak kapalı + açık), sonra S8'in kalanı (yalnız bayrak açık; kapalı kolun zemini `ANA/s8_taban_9f346e41`). Sert son 14:00: süre yetmezse S8'in kalanı "kalan" olarak yazılır. Adım derleyici çalıştırmaz; derleme yalnız ölçümde, `-fsyntax-only`. Hiçbir hedef ikili çalıştırılmaz.
