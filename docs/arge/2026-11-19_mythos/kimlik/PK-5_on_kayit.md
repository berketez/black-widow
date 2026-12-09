# PK-5 — ön kayıt (ölçümden ÖNCE; 2026-12-09)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK5.md`; plan `kimlik/PLAN.md` §PK-5 (O8). Taban main `0555341b`
(ürün kodu `e5205d18` + ADK / T3b; `enable_separate_debug_naming` ve `debug_file_dirs` `config.py`'de var, ETKİSİZ
kayıtlı). Bu dosya okuyucu ve kanal kodu yazılmadan, ölçüm koşulmadan önce commit'lenir. Tutmayan beklenti silinmez,
eşik sonradan değişmez.

## 1. Önce say (KEŞİF; kod değişmeden, ön kayıttan önce)

Diskteki `.debug` envanteri (indirme yok): `~/karadul_olcum/downloads/debian13/` altında 8 açılmış dbgsym paketi,
**119** `.debug` dosyası, hepsi `x_<paket>/usr/lib/debug/.build-id/xx/yyyy….debug` düzeninde (coreutils 107,
redis-tools 4, zstd 3, htop / openssl / sqlite3 / tmux / tree 1'er). Üç pakette (coreutils, redis-tools, zstd)
dwz ortak dosyası var (`usr/lib/debug/.dwz/aarch64-linux-gnu/<paket>.debug`; `.gnu_debugaltlink`).

S8'in yedi Debian ikilisinin hepsinin build-id'si diskteki bir `.debug` dosyasına eşleşiyor. Aynı dosyada
`.symtab` işlev sayısı (GT tanımı, `function_f1.build_gt_functions`) ile `DwarfExtractor(path).extract_functions()`
sonucu (keşif; ad listesi yazılmadı):

| İkili | `.symtab` işlevi | DWARF kaydı | DWARF kaydı adresli | dwz |
|---|---|---|---|---|
| cat | 110 | 5 | **0** | var |
| sort | 248 | 130 | 45 | var |
| tree | 119 | 282 | 91 | yok |
| sqlite3 | 431 | 886 | 311 | yok |
| htop | 617 | 1 551 | 532 | yok |
| tmux | 1 921 | 4 149 | 1 555 | yok |
| zstd | 1 111 | 672 | 182 | var |

**Bulgu (keşif):** `DwarfExtractor` (macOS `dwarfdump`) dwz'li dosyada ortak dosyadaki dizgileri (`DW_FORM_GNU_strp_alt`)
okumuyor: `DW_AT_name ()` boş geliyor, cat'te adresli DWARF işlevi 0. dwz'siz dosyada da DWARF adresli kayıt
`.symtab`'ın altında (inline / bildirim kayıtları adressiz). Bu yüzden kanal planın 2. adımındaki gibi `.symtab`'ı da
okur; `.symtab` birincil, DWARF `.symtab`'ın adlandırmadığı adresler için (çelişki sayacı ayrı).

## 2. Kurallar (ölçümden önce sabit)

- **Okuyucu** (`karadul/analyzers/ayrik_debug.py`, saf Python ELF ayrıştırıcısı; ikili çalıştırılmaz, ağ yok):
  - hedefin GNU build-id'si (`.note.gnu.build-id`, yalnız sahibi `GNU` olan tür 3 notu; bölüm başlığı yoksa
    `PT_NOTE`);
  - arama, analistin verdiği her dizinde sırayla: `<d>/.build-id/xx/yyyy.debug`,
    `<d>/usr/lib/debug/.build-id/xx/yyyy.debug`, aynı iki düzen bir alt dizin düzeyinde (açılmış dbgsym paketleri:
    `<d>/*/…`), düz eşleşme `<d>/<build-id>.debug`, `<d>/<ikili adı>.debug`, son olarak `<d>/*.debug`
    (özyinelemesiz, en çok 4 096 dosya); her adayın kendi build-id'si okunur, ikilininkine eşit olmayan reddedilir
    (sayaç `build_id_uyusmuyor`);
  - dosya boyu üst sınırı 512 MiB; bağlama tabanı (en küçük `PT_LOAD`, sayfaya hizalı) ikilininkiyle aynı olmalı;
  - `.symtab`'tan `STT_FUNC` / `STT_GNU_IFUNC`, yürütülebilir bölümde, adres ≠ 0, eşleme simgesi (`$x`, `$d` …)
    değil; aynı adreste birden çok ad varsa `GLOBAL` önce, sonra alfabetik; derleyici eki (`.part.N`, `.isra.N`,
    `.constprop.N`, `.cold`, `.lto_priv.N`, `.clone.N`, `.llvm.N`) soyulur (taban ad; özgün ad gerekçede);
  - DWARF (`DwarfExtractor`): adresli ve adlı kayıt, `.symtab`'ın adlandırmadığı adres için;
  - adres ikilinin yürütülebilir aralığı dışındaysa atlanır (sayaç `aralik_disi`); ad C tanımlayıcısına çevrilir
    (`c_identifier`), 512 karakterden uzun ad atlanır (sayaç `ad_cok_uzun`).
- **Kanal:** K-4 düzeni, kaynak `dwarf_ayrik`, bayrak `enable_separate_debug_naming` (yalnız gerçek `True` açar),
  güven 0,95 (`_add_resolved`, `GhidraFunctionIndex.delta` var olan yol), `UNMEASURED_SOURCES`'ta (köken kaydında güven
  `null`). Kanalın durumu P-S1 sözlüğüyle; köken künyesi `stats["naming_channels"]["dwarf_ayrik"]`: build-id, dosya
  yolu, eşleşme sayaçları.

## 3. Kollar

- **Ürün kolu (birincil, ürünün kendi çıktısı):** S8'in üç ikilisi cat, tree, htop. Bayrak kapalı = S8 tabanı
  `ANA/s8_taban_e5205d18` (bugünkü ürün, öntanım); açık = bu dalın ürünü, ikili başına `karadul.yaml`
  (`enable_separate_debug_naming: true`, `debug_file_dirs: [~/karadul_olcum/downloads/debian13]`). Ölçüm
  `urun_olc olc --harita son` (koda yazılan son ad; GT `.debug`'ın `.symtab`'ı); taban ↔ açık
  `urun_olc karsilastir`. Kanaldan gelen ad köken kaydının `sources` alanından ayrılır.
- **Ölçüm kolu (yeniden oynatma, Ghidra'sız):** S8'in yedi Debian ikilisi; tabanın `ghidra_functions.json`'ı +
  ham ikili → `add_k4_channels` (yalnız `dwarf_ayrik` açık) → aday anahtarının adresi GT adresine; doğru = ad GT
  adlarından birine eşit ya da klon tabanı. Bu ölçüm **döngüseldir** (GT ile aynı kaynak): amaç adres bağlama ve
  boru hattının doğruluğu, kesinlik kanıtı değil.
- **Yanlış build-id sınaması:** her ikiliye başka bir ikilinin `.debug` dosyası (aynı build-id düzeni, düz kopya
  `<d>/<build-id>.debug` ve `<d>/*.debug`) verilir.

## 4. Beklentiler (TAHMİN, aralıklı)

| # | Ölçü | Beklenen |
|---|---|---|
| H1 | ürün kolu: `dwarf_ayrik` kaynaklı koda giden adlarda yanlış (3 ikili toplam) | **0** (izinli 0; > 0 bir adres bağlama ya da ad çakışma eki hatasıdır, tek tek sınıflanır) |
| H2 | bayrak kapalı: S8'in 8 ikilisinde ürün çıktısı `s8_taban_e5205d18` ile bayt eşit | **8 / 8** |
| H3 | yanlış build-id'li dosya: yazılan ad | **0**; durum `hata`, neden `build_id_uyusmuyor` (yalnız uyuşmayan varsa) |
| H4 | ürün kolu: tam ad kapsamı (nüfusta doğru / nüfus) açık kolda, ikili başına | **%90–%99** (TAHMİN); eksik: c_namer'ın zaten ad verdiği anahtarlar (kararı c_namer'ın, P13a), Ghidra'nın adlı bulduğu işlevler, ad çakışması |
| H5 | ürün kolu: kapalı → açık tam ad kapsamı artışı, ikili başına | **≥ 30 puan** (TAHMİN; aralık 30–80) |
| H6 | ölçüm kolu (7 ikili): aday yanlış | **0** |
| H7 | ölçüm kolu: Ghidra'nın adsız bıraktığı ve GT'de karşılığı olan işlevlerde aday kapsamı | **≥ %99** |
| H8 | build-id eşleşmesi | ürün kolu 3 / 3, ölçüm kolu 7 / 7 |
| H9 | kanalın okuma süresi (build-id + arama + `.symtab` + DWARF), ikili başına | **< 2 sn** (TAHMİN; yük altında) |

Bu sayılar ürün başarı ölçüsüne (kapsam, kesinlik) YAZILMAZ; ayrı satırda "aynı derlemenin hata ayıklama dosyası
verildiğinde" diye raporlanır. Wilson alt sınırı `baglama.wilson` ile.

## 5. Sınama ve mutantlar (≥ 8; beklenen hepsi öldürülür)

Sabit dosyalar: sınama düzeneği asgari ELF'leri ve `.debug` dosyalarını bellekte üretir (saf Python; derleyici /
`objcopy` gerekmez; depoya ikili konmaz).

| Mutant | Değişiklik | Öldüren sınama |
|---|---|---|
| m1 | build-id karşılaştırması kalkar | yanlış build-id reddi |
| m2 | delta uygulanmaz | PIE delta bağlama |
| m3 | bayrak okunmaz (hep açık) | bayrak kapalıyken `kapali` |
| m4 | `.build-id/xx/` alt dizini yanlış bölünür (ilk 3 hane) | iki düzende bulma |
| m5 | bir düzey alt dizin araması kalkar | paket dizini düzeni |
| m6 | not sahibi denetimi kalkar (`stapsdt` notu build-id sayılır) | sahibi GNU olmayan not |
| m7 | klon eki soyulmaz | klon adı taban ada iner |
| m8 | yürütülebilir aralık denetimi kalkar | aralık dışı adres atlanır |
| m9 | boyut üst sınırı denetimi kalkar | büyük dosya reddi |
| m10 | `GLOBAL` önceliği ters | aynı adreste iki ad |
| m11 | `debug_file_dirs` geçirilmez (merger) | merger'dan kanala dizin geçer |
| m12 | bağlama tabanı denetimi kalkar | taban uyuşmazlığı reddi |
