# GK-H0 — ön kayıt (ölçümden ÖNCE; 2026-12-02)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKH0.md`. Bu belgedeki sabitler ve beklentiler ölçümden sonra değişmez; tutmayan beklenti silinmez. Bu paket yoklamadır (A-42): "B2 tuttu / tutmadı" hükmü verilmez (program bütünüyle B1'de değil); derlenebilen alt kümede bağlamanın hangi sınıf engellere takılacağı sayılır.

## 0. Ön kayıttan önce yapılan tek şey: araç envanteri (clang ile iki satırlık kendi dosyam; hedef kod yok)

| Araç | Durum |
|---|---|
| `/usr/bin/clang` (Apple clang 21.0.0) | `--target=aarch64-unknown-linux-gnu -ffreestanding -c` ELF nesnesi, `--target=arm64-apple-macos -c` Mach-O nesnesi üretti |
| `/usr/bin/nm` | `llvm-nm, compatible with GNU nm` (Apple LLVM 21.0.0): hem Mach-O hem **ELF** nesnesini okudu (`-P`). ELF için ayrı okuyucu gerekmedi |
| `/usr/bin/ld` | `ld-27106.1` (Apple ld; yalnız Mach-O). `ld -r -arch arm64` iki kez verilen aynı nesnede "duplicate symbol" + "N duplicate symbols" yazdı |
| `llvm-nm`, `llvm-readelf`, `readelf` (PATH) | yok; gerekmedi. ELF çapraz bağlayıcısı yok: ELF'te `ld -r` **ölçülmez** (kurulmaz) |
| Özgün ikilinin içe aktarım tablosu | çalışma alanının `static/symbols.json`'u (ELF: `elf_dynamic_symbols`, türler U / w / B / T; Mach-O: türler U / T, adlar Mach-O biçiminde `_` önekli) |

Ek gözlem (envanterde, sayılmadan): mac/tmux'un kaynak metni içe aktarılan işlevleri Mach-O simge adıyla çağırıyor (`_free(…)`); C adı `_free` Mach-O nesnesinde `__free` olur, içe aktarım tablosundaki `_free` ile eşleşmez. Bu yüzden ayrı bir sınıf açıldı (aşağıda "i-b").

## 1. Sabitler

- **Girdi (salt okunur):** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/` (main `82595172`), 8 çıktı; kol **K4** (`urun_onsoz_olc.py`'nin `koku_olc`'u, main `4bbcc8c3`'teki hâliyle içe aktarılır, değiştirilmez). "K4'te geçen dosya" = `durum == tamam` ve `hata_K == 0` (GK-VT2'nin S8 sayısı 1 807; bu sayı yeniden üretilir, sağlama).
- **Nesne üretimi:** `cift_kumesi.korumali(<koşu kökü>)` (sandbox-exec: ağ kapalı, yazma yalnız koşu köküne), `TMPDIR` koşu kökünde. Komut:
  `/usr/bin/clang -c --target=<üçlü> -ffreestanding -std=c11 -O0 -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks -fno-color-diagnostics -I<proje>/include -include <proje>/include/types.h -include <K4 önsözü> -o <nesne> <dosya>` (cwd proje kökü). `-w` YOK (K4'ün hata kümesiyle aynı).
  - Hedef üçlüsü ikilinin biçiminden (Ghidra `program_info.executable_format`): Mach-O → `arm64-apple-macos`, ELF → `aarch64-unknown-linux-gnu` (S8'in 7 Debian ikilisi aarch64; ürünün Makefile'ı da bunu yazıyor).
  - Profil tek: `-O0` (simge tablosu için; ölü kodu silmez, başvuruların hepsi nesnede kalır). Eşzamanlı derleme işi en çok 3.
  - `-c`'de düşen dosyanın nedeni: ilk hata satırının kalıbı; ayrıca aynı dosya aynı bayraklarla `-fsyntax-only` koşulur (hedef üçlüsünden mi, kod üretiminden mi).
- **Simge okuma:** `/usr/bin/nm -P <nesne>`. Dış simge = büyük harfli tür (tanımlı: `T D B S C R V W`; tanımsız: `U`, zayıf tanımsız `w` / `v`). Küçük harfli (yerel / `static`) sayılmaz. Mach-O'da simge adının BİR `_` öneki atılarak C adına çevrilir; içe aktarım tablosu da aynı kuralla C adına çevrilir.
- **İçe aktarım kümesi:** `symbols.json`'da türü `U`, `w`, `v`, `B`, `D`, `V`, `C` olan adlar (ELF'in dinamik tablosundaki `B` / `D` kopyalanan içe aktarımdır: `stdout`, `optarg` …). `T` (ikilinin kendi dışa açtığı) içe aktarım sayılmaz.
- **Çift tanım:** aynı C adı ≥ 2 derlenen nesnede tanımlı (dış). Sınıfı (sırayla ilk tutan): `ayni_islev_iki_govde` (ad projede ≥ 2 birimde işlev tanımı olarak geçiyor; `bildirim.birim_tanimlari`), `types_h` (ad `include/types.h` metninde geçiyor), `onsoz` (ad o birimlerin önsözünde tanım olarak geçiyor), `diger`. Ayrıca: içe aktarım tablosundaki bir adı tanımlayan derlenen birim ("içe aktarımı gölgeleyen tanım"; çoğu `import_thunks/` taslağı) ayrı sayılır (bağlayıcı hatası değil, anlam riski).
- **Çözülmeyen başvuru:** derlenen nesnelerin tanımsız dış simgelerinden derlenen nesnelerin hiçbirinde tanımlı olmayanlar. Sınıf (sırayla ilk tutan):
  1. `i_ice_aktarim`: C adı içe aktarım kümesinde (beklenen);
  2. `i_b_onek` (yalnız Mach-O): ad `_` ile başlıyor ve `_`'sız hâli içe aktarım kümesinde (kaynak Mach-O simge adını taşıyor; bağlayıcı eşleştirmez);
  3. `ii_eksik_birim`: ad projede bir `.c` biriminde işlev olarak tanımlı (o birim K4'te ya da `-c`'de düştü);
  4. `v_ghidra_artigi`: p-code işleci (`bildirim._PCODE_RE`), `xRam<adres>` (`uRam…`), `UNK_…`, `func_0x…`, `LAB_…`, `switchD_…`, `halt_baddata`, `in_` / `unaff_` / `extraout_` önekli;
  5. `iv_cift_ad`: ad `_` ile başlıyor, `_`'sız hâli adresi adında olan veri adı ve o hâl programın derlenen nesnelerinde başvurulan ya da tanımlı (`_DAT_x` ↔ `DAT_x`); çift sayısı ayrıca;
  6. `iii_veri_adresli`: adresi adında olan veri adı (`bildirim._VERI_ADI_RE`'nin `DAT_` / `PTR_` / `BYTE_` … / `s_…_<adres>` kolu; `UNK_` ve `xRam` 4'te);
  7. `vi_derleyici`: derleyicinin eklediği çalışma zamanı simgesi (`__stack_chk_*`, `__chkstk_darwin`, compiler-rt kalıbı `__<ad>[sdt]i[0-9]` / `__<ad>[sdtx]f[0-9]`);
  8. `vi_diger`.
  Sayım iki birimle: program başına ayrı ad, ve (birim × ad) başvuru.
- **İmza tutarlılığı (B2 c):** her derlenen birimin K4 önsözündeki işlev bildirimi (`BirimOnsozu.bildirimler`, `tur == islev`) `bildirim.imza_ayristir` ile ayrıştırılır ve adın derlenen birimlerdeki tanımının başlığıyla (`birim_tanimlari`) karşılaştırılır (tanım derlenen kümede yoksa projedekiyle). Sınıf: `ayni` / `donus` / `parametre_sayisi` / `parametre_tipi` / `degisken` (yalnız `...` farkı) / `ayristirilamadi` / `tanim_yok` (içe aktarım: karşılaştırılacak tanım yok) / `cok_tanim` (derlenen kümede ≥ 2 farklı başlık). Ayrıca birimler arası farklı satırla bildirilen veri adı sayılır (D4'ün veri yanı).
- **`ld -r` (yalnız mac/tmux):** `/usr/bin/ld -r -arch arm64 -o <kök>/…/birlesik.o <nesneler>` korumalı düzende. Hata satırları sınıflanır (`duplicate symbol` / öbür); başarılıysa `nm -P` ile birleşik nesnenin tanımsız dış simgeleri sayımın çözülmeyen kümesiyle karşılaştırılır (simetrik fark).
- **Bağlanabilir çekirdek:** derlenen birimlerden, her birimin bütün tanımsız dış simgeleri (içe aktarım kümesi ∪ kümede tanımlı) çözülen EN BÜYÜK alt küme. Hesap: en büyük sabit nokta (başta bütün derlenen birimler; çözülemeyen simgesi olan birim çıkar; değişmeyene kadar). Çift tanım bu tanımda koşul değildir; çekirdekteki çift tanım ayrıca yazılır. Pay: çekirdek birimlerindeki işlev sayısı / programın bütün `.c` birimlerindeki işlev sayısı (`derlenebilirlik.islev_araliklari`; K4 kaydının `islev_sayisi`).
- **Üst sınır tablosu (ENGEL_SAYIMI yöntemi):** sınıf kalkarsa (o sınıfın adları "çözülür" sayılırsa) çözülmeyen ayrı ad / başvuru ne kadar azalır ve çekirdek kaç birime çıkar: `ii` (eksik birim), `iii + iv` (veri bölümleri, D8), `iv` (çift ad), `v` (Ghidra artığı), `i_b` (Mach-O öneki). Üst sınırdır: eksik birim derlenince kendi başvurularını getirir (çekirdek senaryosu bunu hesaba katmaz; yazılır).

## 2. Beklentiler (H1–H8; ölçümden önce)

- **H1** `-fsyntax-only`'de (K4) geçip `-c`'de düşen dosya: S8'de **≤ 18 / 1 807 (≤ %1)**; neden olursa hedef üçlüsü farkı (Mach-O ana makine → ELF aarch64) ya da kod üretimi hatası. TAHMİN: 0–10.
- **H2** çift tanımlı simge (dış, derlenen nesneler arası): program başına **0–5**, S8 toplamı **≤ 20**. Ghidra her işlevi bir kez yazıyor; beklenen tek kaynak aynı adlı içe aktarım taslaklarının (`import_thunks/`) ayrı birimlerde derlenmesi. İçe aktarımı gölgeleyen tanım: taslak birimi derleniyorsa var (sayı TAHMİN edilmedi).
- **H3** çözülmeyen başvuruların sınıf payları (ayrı ad, S8 toplamı). **Ana oturumun TAHMİNİ (ölçüm değil):** en büyük sınıf `ii_eksik_birim`, ikincisi veri simgeleri (`iii` + `iv`). Benim beklentim: `ii` %40–70; `iii + iv` %20–45; `i_ice_aktarim` %5–25; `v` < %5; `iv` < %5; `i_b_onek` yalnız mac/tmux'ta ve orada içe aktarım çağrılarının çoğu (mac/tmux'ta `i_ice_aktarim` ≈ 0).
- **H4** imza tutarsız ad: önsözün işlev bildirimi tanımdan kopya (P18) olduğu ve çelişen tanımda bildirim yazılmadığı için **S8 toplamı ≤ 20** (yalnız imza tablosundan yazılan bildirimler ile taslağın kendi tanım başlığının farkı beklenir). Sınıfça çoğu `parametre_tipi` / `donus`.
- **H5** mac/tmux'ta `ld -r`'nin hata sınıfları sayımla uyuşur: `duplicate symbol` sayısı = H2'nin mac/tmux sayısı; `ld -r` başarılıysa birleşik nesnenin tanımsız dış simge kümesi = sayımın çözülmeyen kümesi (simetrik fark 0).
- **H6** bağlanabilir çekirdek (birim): cat 0–10, sort 0–20, tree 0–8, htop 0–30, sqlite3 0–20, zstd 20–120, tmux 10–80, mac/tmux 0–60 (Mach-O öneki yüzünden içe aktarım çağıran her birim düşer); işlev payı her programda < %10.
- **H7** iki bağımsız koşu (aynı girdi, aynı kod) aynı sayıları verir: her programın sayım özetinin sha256'sı eşit.
- **H8** betiğin saf sayım işlevleri için test ≥ 10, mutant ≥ 8, hepsi ölür.

## 3. Yapılmayan (bu pakette)

- Bağlayıcıyla çalıştırılabilir dosya üretilmez; hiçbir şey çalıştırılmaz (A-23). ELF'te `ld -r` yok (çapraz bağlayıcı yok; kurulmaz).
- Ürün koduna dokunulmaz; önsöz, tip kümesi, imza tablosu değişmez. Ollama ölçülmez (veri dökümü yalnız S8 tabanında).
