# GK-VT3 — kitaplık verileri için imza tablosu (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT3.md`. Taban: main `b8513c67` (`git merge --ff-only` 12:32; `karadul.__file__` worktree'yi gösteriyor). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT3/`. Sert son 14:00.

## Kalem 1 — sayım (12:39; kod değiştirilmeden)

- Araç: yeni `scripts/arge/gerikurma/veri_tablosu_olc.py sayim`; girdi `ANA/s8_taban_9f346e41` (`BITTI` var; bugünkü ürün, GK-MÖ1 dahil, bayrak kapalı). Önsöz bugünkü main'in K4 evreni. Süre 11 sn (`uptime` 12:39 yük 4,14).
- Sonuç ön kayıt §0'da (yazımlar, anlamları, ad başına başvuru / birim, bugünkü K4 bildirimi). Özet `GKVT3/ozet/sayim_taban9f.json`.
- GK-MÖ1 veri adlarına dokunuyor mu (koddan, `c_project_builder.plan_import_renames`): aday kümesi `symbols.json`'daki BÜTÜN `U` simgeleri ∩ koddaki belirteçler; işlev / veri ayrımı yok. Yani Mach-O'da çıplak `___stderrp` belirteci olsaydı `__stderrp`'ye dönerdi. S8 mac/tmux'ta tablo adayı veri adları kodda yalnız yuva yazımının (`PTR____stderrp_1000f0a78`) parçası: belirteç `___stderrp` değil, dönüşmüyor. Sonuç: S8'de veri adında Mach-O öneki dönüşümü yok; kural yine de Mach-O C adı yazımını (`__stderrp`) kapsıyor (ön kayıt §2 madde 2).
- "Önce" ölçümleri için main'in kodu dondurulmuş kopyada: `GKVT3/once_kod` (`git archive b8513c67 karadul scripts`; `PYTHONPATH` ile, `karadul.__file__` oradan; bu paketin değişikliği önce kolunu etkilemez).

## Kalem 2 — ön kayıt

- `c2f06e7d` (sayım aracı `d88acf1f`'te). Ön kayıttan sonra hiçbir eşik değişmedi.

## Kalem 3 — tablo + SDK sınaması (`188d04f3`)

- `imza_tablosu.py`: işlev kayıtlarından ayrı `VeriKaydi` türü; `VERI_TABLOSU` 14 kayıt (`stdin` / `stdout` / `stderr` `belge`; `__stdinp` / `__stdoutp` / `__stderrp` `sdk`; `optarg` / `optind` / `opterr` / `optopt` `sdk`; `environ` `belge`; `program_invocation_name` / `_short_name` `belge`; `__mb_cur_max` `sdk`); `TABLOYA_GIRMEYEN_VERI` 10 ad (nedenleriyle); `veri_ara`, `veri_bildirim_metni`, `veri_cevap`, `yazim_eslemesi`; `Arayici.veri(yazim, simge, bilinen_tipler)`. İşlev arayüzü (`Arayici.__call__`) aynen.
- SDK sınaması (V6): 8 `sdk` kaydı macOS SDK başlıklarından (`stdio.h`, `stdlib.h`, `unistd.h`, `time.h`, `errno.h`) sonra yeniden bildirildiğinde `clang -fsyntax-only` hatasız; `sdk` etiketi ↔ SDK'nın `extern` bildirimi birebir tutarlı (6 `belge` kaydı SDK'da bildirilmiyor: `stderr` vb. makro, `environ` yok); uyumsuz tip (`extern long __stderrp;`, `extern char *optind;`) yakalanıyor. **V6 tuttu.**

## Kalem 4 — önsöz kuralı (`be4d09ed`, düzeltme `4d2a6937`)

- `bildirim.py`: `veri_tablosu_kur` (evren_kur içinde; yalnız `U` simgeleri, `U` dışı türle de var olan simge ve programın tanımlı yazımı kural dışı; yazım adayları simge / `_` + simge / simge[1:], eşlemeyi `Arayici.veri` biçime göre verir; bir yazım birden çok kayda eşlenirse yazılmaz); `birim_onsozu`'nun `ust_veri` dalında tablo cevabı varsa satır tablodan, döküm verildiyse biçim kaydı kural `tablo`. Araç `veri` arayüzü taşımıyorsa (`imza_tablosu=None` ya da düz işlev) önsöz bayt eşit.
- **Ön kayıttan bir sapma (adı):** satırın kaynak etiketi `imza_tablosu` değil `veri_tablosu` (`KAYNAK_VERI_TABLOSU`). Neden: cat / tree küçük sınamasında `urun_onsoz_olc.tablo_ozeti` (dokunma listesinde) `imza_tablosu` kaynaklı her önsöz satırını işlev kaydı sayıp `AttributeError` verdi; `donusum._cagrilan` da bu etiketi "çağrılan tablodan" diye okuyor. Ayrı etiketle işlev tablosunu okuyan araçlar değişmeden çalışıyor. Kural metni (ne yazılır) aynı.
- Testler: yeni `tests/test_gk_vt3_veri_tablosu.py` 23 test (tablo yapısı, olgular, girmeyenler, metin, biçime göre arama, yazım eşlemesi, `Arayici.veri` tip kuralı, SDK 4 test, önsöz dalı: kapalıyken bayt eşit, düz işlev aracı tabloyu açmaz, ELF önek + doğrudan yazım, programın kendi verisi, yuva kural dışı, tip eksikse eski kural, Mach-O ham + C adı, döküm verilse de aynı satır ve kural `tablo`, belirlenimcilik, programın tanımlı yazımı, uçtan uca `-Werror=int-conversion`: önce kalır, sonra geçer). Eski test dosyalarında bayatlayan yok (GK-KT / GK-VT2 / GK-C / GK-C3 / GK-DÖ1 / GK-C2 / GK-MÖ1 / GK-H0 dosyaları geçti).
- Ölçüm "önce" ve "sonra" kolları dondurulmuş kod kopyalarıyla: `GKVT3/once_kod` (main `b8513c67`), `GKVT3/sonra_kod` (`4d2a6937`). Böylece mutasyon koşusu ölçümü etkilemiyor.
