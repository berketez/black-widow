# GK-M1 — ilerleme

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKM1.md`; taban main `b8513c67`; sert son 14:00.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKM1/`.

## Kalemler

1. K4 kolunun önsözü okundu; çıktı biçimi ve ortak arayüz ön kayıtta (`GK-M1_on_kayit.md`).
2. Ön kayıt commit'i `e93d0d1d`.
3. `karadul/reconstruction/gerikurma/birim.py` (`2447c39e`): ANA S8 tabanının `cat` ve `tree` çıktısında birim.py önsözü = `urun_onsoz_olc.uret("K4")` önsözü (109 / 109 ve 120 / 120 birim, küme özeti eşit; Ghidra'sız ön sınama).
4. Adım `karadul/pipeline/steps/geri_kurma.py` + üç yama (`c3bb08c9`): `yamalar/GKM1__config.py.patch` (alan `analysis.geri_kurma = "kapali"`), `yamalar/GKM1__stages.py.patch` (Faz 3 listesine yalnız bayrak açıkken `geri_kurma`), `yamalar/GKM1__steps__init__.py.patch` (içe aktarım = kayıt). Üçü de `git apply --check` ile uygulanabilir. Testler `tests/test_gk_m1_birim.py`: 22 geçti.
   - Ön kayıttan sapma: `sure_sn` `geri_kurma.json`'a YAZILMAZ (iki koşu bayt eşit olsun diye); süre adımın `timing_geri_kurma` sayacında ve `birim.yaz`'ın dönüş değerinde.
5. Ürün koşuları (12:40'ta başladı; sabit ürün ağacı `~/karadul_olcum/urun-c3bb08c9`, üç yama `patch -p1` ile uygulanmış; bayrak açık kolda ağaçta geçici `karadul.yaml`): kapalı `cat, sort, tree`, açık S8 (ANA sırası). Beklenen bitiş TAHMİN 13:05–13:15.
6. Ölçüm betiği `scripts/arge/gerikurma/baglama_olc.py` + mutasyon tanımı (`63070d75`); `yamalar/GKM1__output_formatter.py.patch` (`c282ab44`, aşağıda "bayat `directory`").
7. **A-42 küçük sınama (cat, sort, tree; 12:40–12:47, yük 4–11 / 14 çekirdek):**
   - M1: bayrak kapalı ürün çıktısı (`GKM1/kapali`) ↔ `ANA/s8_taban_9f346e41`: `out/` ağacında bayt farklı 4 dosya (README.md, report.html, report.json, src/compile_commands.json); kök yolu, ürün ağacı adı (`urun-<hash>`), çalışma alanı zaman damgası dizini, süreler maskelenince **fark 0** (report.html'de ayrıca istatistik tablosunun satır sırası: paralel adımların bitiş sırası). `src/`, `include/`, `naming_map.json`, `function_index.json` bayt eşit.
   - M2: ürünün `geri_kurma/compile_commands.json` komutlarıyla (`-c` → `-fsyntax-only`) geçen = K4 (`urun_onsoz_olc.py olc --kol K4 --s8-taban GKM1/acik`): cat 46 = 46 / 109, sort 101 = 101 / 247, tree 26 = 26 / 120; **dosya dosya fark 0** (üçlülü komutla).
   - M3: önsözler K4'ünkilerle bayt eşit (476 / 476), küme özeti eşit.
   - M4: açık ↔ kapalı: `src/`, `include/`, ad hattı bayt eşit; fark yalnız `geri_kurma/` (111 / 249 / 122 dosya), `report.json`'da dört `geri_kurma_*` sayacı ve `timing_geri_kurma`, `README.md` (ağaç dökümünde `geri_kurma/` satırı ve "Source Files" sayısı önsöz dosyalarını da sayıyor), `report.html` (aynı sayaçlar).
   - M6: Ghidra'sız yeniden üretim (ayrı süreç, APFS klonu): `geri_kurma/` ürünle bayt eşit, tek fark `compile_commands.json`'ın `directory` alanı (kopyanın kökü); onun dışında eşit.
   - M7a: döküm yokken önsöz = K3 kolu (cat, sort, tree eşit).
   - Bulgu (bayat `directory`): ürün `directory`'ye ara ağacı (`ws/…/reconstructed/project`) yazıyor; çıktı biçimleyici yalnız kökteki `compile_commands.json`'ı çeviriyor. `GKM1__output_formatter.py.patch` aynı kuralı `geri_kurma/compile_commands.json`'a da uygular; yamalı kopyayla `acik/cat` klonunda sınandı (uyarı yok, `directory` = kopyanın `src/`'si, `file` / `arguments` aynı; betik `GKM1/ozet/yama_dene.py`).
8. Mutasyon: `mutation_specs_gk_m1.json` 18 / 18 öldü.
9. **S8 (8 ikili, 7 127 birim; ürün koşuları 12:40–13:08, yük 4–15 / 14 çekirdek, "yük altında"):**

   | Çıktı | birim | K0 (ürünün kendi çıktısı, bayrak kapalı) | ürünün `geri_kurma/compile_commands.json` komutlarıyla geçen (bayrak açık) | K4 (aynı çıktı) | dosya dosya fark | önsöz bayt farkı | adım süresi (sn) |
   |---|---|---|---|---|---|---|---|
   | debian/cat | 109 | 5 | 46 | 46 | 0 | 0 | 0,1 |
   | debian/sort | 247 | 32 | 101 | 101 | 0 | 0 | 0,3 |
   | debian/tree | 120 | 8 | 26 | 26 | 0 | 0 | 0,1 |
   | debian/sqlite3 | 434 | 70 | 104 | 104 | 0 | 0 | 0,5 |
   | debian/htop | 613 | 74 | 155 | 155 | 0 | 0 | 0,7 |
   | debian/tmux | 1 925 | 247 | 443 | 443 | 0 | 0 | 2,7 |
   | debian/zstd | 1 089 | 167 | 356 | 356 | 0 | 0 | 2,8 |
   | mac/tmux | 2 590 | 303 | 616 | 616 | 0 | 0 | 2,5 |
   | **Toplam** | **7 127** | **906** | **1 847** | **1 847** | **0** | **0** | |

   - K0 ve K4 `urun_onsoz_olc.py olc` (değiştirilmedi) ile, aynı `GKM1/acik` çıktısında; ürün komutları `baglama_olc.py derle` ile (`-c` → `-fsyntax-only`, hedef üçlüsü komutta: Debian `aarch64-unknown-linux-gnu`). K0'ın `src/`'si kapalı koşununkiyle bayt eşit (M4), yani K0 = bayrak kapalı ürün çıktısı. Ana oturumun 2 Aralık sayıları (877 → 1 807) `955062a7` içindir; bugünkü main'de (GK-TK2, GK-MÖ1, KR-2, GK-C3 sonrası) 906 → 1 847.
   - **M1 tuttu** (cat, sort, tree: gürültü dışında fark 0; yukarıda 7). Kalan beş ikili için bayrak kapalı ürün koşusu yapılmadı (zemin `ANA/s8_taban_9f346e41`; M4 o zemine karşı).
   - **M2 tuttu:** 1 847 = 1 847, dosya dosya fark 0 (üçlülü komutla; üçlüsüz ikinci sayım yalnız farklı dosyada koşulacaktı, fark olmadığı için koşulmadı).
   - **M3 tuttu:** 7 127 / 7 127 önsöz K4'ünkiyle bayt eşit; her ikilide `onsoz_kume_sha256` = K4 `ozet.json`.
   - **M4 tuttu:** açık S8 ↔ `ANA/s8_taban_9f346e41`: 8 / 8 ikilide `src/src/`, `src/include/`, `naming_map.json`, `function_index.json` bayt eşit; gürültü dışı fark yalnız `geri_kurma/` (+111 … +2 592 dosya), `report.json`'ın `geri_kurma_*` sayaçları, README (ağaç dökümü) ve report.html (sayaç tablosu). Belirlenimcilik gürültüsü (adım dışı): `debian/zstd`'de `src/analysis/algorithms.md` satır sırası (aynı satırlar).
   - **M5:** adımın eklediği süre (rapor `timing_geri_kurma`) 0,1–2,8 sn; ön kayıttaki beklenti küçük ikilide < 3 sn tuttu, büyükte "5–40 sn" beklentisinin ALTINDA kaldı (2,5–2,8 sn). Bellek (Ghidra'sız yeniden üretim, ayrı süreç, `ru_maxrss` farkı): en büyüklerde tmux +48 MB, mac/tmux +49 MB, zstd +40 MB (< 500 MB beklentisi tuttu). Yük altında.
   - **M6:** Ghidra'sız yeniden üretim 8 / 8 ikilide `geri_kurma/` ürünle bayt eşit, tek fark `compile_commands.json`'ın `directory` alanı (mutlak yol). İki ayrı Ghidra koşusu arasında `geri_kurma/` karşılaştırması YAPILMADI (süre); dolaylı kanıt: bayrak açık koşunun `src/`, `include/`, ad hattı ANA'nın ayrı koşusuyla 8 / 8 bayt eşit.
   - **M7a tuttu:** döküm yokken önsöz = K3 kolu (8 / 8 ikili, 7 127 birim).
   - **M7b tuttu:** imza işleme açık S8 (`GKAS2/s8_EV2`, salt okunur; APFS klonunda adımın `birim.yaz`'ı Ghidra'sız yeniden oynatıldı): ürün komutlarıyla geçen 3 021 = K4 3 021 / 7 127, dosya dosya fark 0, önsöz farkı 0. Not: ana oturumun 10:1x sayısı (K4 2 180) GK-C3'ten önceydi.
10. **M8 tuttu:** `mutation_specs_gk_m1.json` 18 / 18 öldü. Eski tanımlar (bu paket o dosyalara dokunmadı): `gk_c` 18 / 18, `gk_c2` 16 / 16, `gk_c3` 17 / 17, `gk_vt2` 19 / 19, `gk_kt` 16 öldü + 1 HATA: `gkkt_k3_tablosuz`'un `find` metni bayat (GK-MÖ1 `urun_onsoz_olc.py`'de satırı `I.Arayici(bicim(g), c_adlari(g))` yaptı); başka paketin dosyası olduğu için düzeltilmedi, yalnız bildirilir.
11. **Tam takım** (worktree, yamasız; 12:50–13:04, 820 sn, yük 9,7 → 13,0): **12 864 geçti / 69 atlandı / 0 kaldı.** Çalışma verisi bağları geçici kuruldu ve kaldırıldı. Ağa çıkan `test_resolve_and_fingerprint_highlight_js` kırmızıya dönmedi.
12. **Dönüşümün yeri (bu pakette YOK):** `donusum.py` (K5) derleyici tanısı ister; K-5 açılırsa adımda `birim.yaz` önsözleri yazdıktan sonra girer: tanı veren derleme yalnız orada, dönüşümlü metin `src/`'ye değil `geri_kurma/` altına ayrı birim kopyası olarak yazılır ve `compile_commands.json`'ın `file` alanı o kopyayı gösterir (ilke 4). Adımın belge dizgisinde yazılı.
13. **Kalan / açık:** (a) `GKM1__output_formatter.py.patch` (bayat `directory`) uygulanınca `geri_kurma/compile_commands.json` temiz çıktıda doğrudan kullanılabilir; uygulanmadan önce ölçümde `directory` ara ağacı gösteriyor (dosyalar orada da var, içerik aynı). (b) README'nin "Source Files" sayısı bayrak açıkken önsöz dosyalarını da sayıyor (ÇA-D'nin dosyası; yama bırakılmadı). (c) İki ayrı Ghidra koşusu arasında M6.
14. Koşu kökü temizlendi: `ozet/` dışı ≈ 2,0 GB (du; APFS klonları dahil) silindi; `ozet/` 1,6 MB (özet JSON'ları, koşu betiği ve günlükleri, yama sınama betiği, yeniden üretme betikleri). Sabit ürün ağacı `~/karadul_olcum/urun-c3bb08c9` duruyor (üç yama uygulanmış; silinmedi).

## PAKET BİTTİ
