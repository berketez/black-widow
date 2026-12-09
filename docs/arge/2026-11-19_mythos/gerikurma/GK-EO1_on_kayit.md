# GK-EÖ1 — ön kayıt (ölçümden ÖNCE; 2026-12-09 12:00)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/EOE1.md`. Taban: main `0555341b`; S8 tabanı `ANA/s8_taban_e5205d18` (salt okunur). İlerleme `GK-EO1.md`.

## 1. Önce say (KEŞİF SAYIMI; kod değişmeden, bugünkü tabanda; ön kayıttan önce yapıldı)

Araç `scripts/arge/gerikurma/linux_onek_olc.py say` (Ghidra yok; ikilinin `.dynsym` + `.symtab`'ı yalnız okunur, `goruntu.elf_simge_adlari`). Çıktı `EOE1/ozet/say_once/`, `say_plan/`. Sınıflama ilk tutan kurala göre, `out/src`'nin bütün `.c` / `.h` dosyalarındaki kod belirteçleri (yorum, dizgi, önişlemci, üye adı, etiket dışı; `c_project_builder.code_identifiers`).

| ELF (S8) | `_` + içe aktarılan VERİ (ad / geçiş / dosya) | `_` + içe aktarılan İŞLEV (geçiş) | `_X` ikilinin kendi simgesi (geçiş) | Ghidra yerel veri `_DAT_…` (geçiş) |
|---|---|---|---|---|
| cat | 6 / 105 / 34 | 1 | 217 | 33 |
| sort | 8 / 264 / 66 | 1 | 410 | 54 |
| tree | 4 / 100 / 28 | 0 | 339 | 3 |
| sqlite3 | 6 / 388 / 109 | 1 | 367 | 4 |
| htop | 10 / 809 / 164 | 2 | 667 | 0 |
| tmux | 7 / 1 592 / 508 | 1 | 1 499 | 20 |
| zstd | 4 / 5 346 / 505 | 1 | 5 241 | 16 |
| **toplam** | **45 / 8 604 / 1 414** | **7** | 8 740 | 130 |

- **8 604 bugünkü kodda birebir yeniden üretildi** (GK-MÖ1 hüküm 6'nın program başına sayılarıyla her satır aynı). Geçişlerin hepsi birim `.c`'lerinde (başlık 0, taslak dosyası 0), hiçbiri çağrı değil (`_X(` 0).
- Ghidra'nın yazımı: erişim genişliği öneki, değer erişiminde (`_stderr`, `___stack_chk_guard`); aynı nesnenin adresi `&X` diye yazılıyor (`&stderr`, `&__stack_chk_guard`). En büyük ad `___stack_chk_guard` → `__stack_chk_guard` (yığın koruyucu; zstd'de `_stderr` 4 261). Kopya yer değiştirmeli veri yok: 45 adın 45'i ikilide TANIMSIZ (`shndx` 0) `STT_OBJECT`. `PTR_X_…` (GOT yuvası) adları `_` önekli değil, bu sınıfa girmez.
- Ad düzeyinde: `_X` adının hiçbiri ikilide simge değil (sınıflama bunu ilk sırada ayırır: `_X` simgeyse "kendi simgesi" sınıfına düşer). Yerel `_x` statik değişkeni bu sınıfa giremez.
- Kurucu planının veri kümesi (içe aktarım tablosu ∖ Ghidra işlev adları) 7 / 7 programda ikilinin simge tablosundaki "tanımsız + `STT_OBJECT` ∩ `U`" kümesiyle EŞİT (fark 0 / 0). Plan 45 adın 45'ini kapsıyor; çakışma 0 (`X`'in kodda `&X` dışında geçişi 0).
- `_` + içe aktarılan işlev 7 geçiş (`_fileno`, `_kill`): kural kapsamı dışı (GK-E5 koşulu: işleve dokunulmaz); "gerekiyorsa işlev" için ayrı ölçüm yok.
- Derleme / bağlamada ilk hatası bu sınıf olan dosya: derlemede TAHMİN 0 (önsöz `_X`'i `_veri_adi_mi` örtüşme dalıyla veri olarak bildiriyor: derlenir); bağlamada GK-H0'ın "vi diğer" sınıfı (eski tabanda 7 ad). Bugünkü sayı S8 kolunda ölçülecek (§3 E3).

## 2. Kural (bayrak arkasında; seçenek b)

`karadul/reconstruction/c_project_builder.py` (`plan_elf_data_renames`, `elf_import_data_names`; `CProjectBuilder._plan_elf_data_renames`), GK-MÖ1'in dönüşüm noktasının ELF dalı: birimler okunur okunmaz, Mach-O planından sonra. Ayar `binary_reconstruction.elf_ice_veri_adi` (`"kapali"` öntanım | `"c_adi"`); alan `config.py`'de yok → yama `docs/arge/2026-11-23_dalga1/yamalar/EOE1__config.py.patch`; kod `getattr(…, "kapali")` ile okur, bilinmeyen değer hata.

`_X` → `X` ancak hepsi tutarsa: (1) biçim ELF; (2) `X` içe aktarım tablosunda (`symbols.json` `U`) ve Ghidra'nın işlev adı değil (veri); (3) `_X` programın kendi adı değil (`symbols.json`'daki her ad, Ghidra işlev adları, veri dökümünün `ad` / `ghidra_adi`'si) → değilse `program_adi`; (4) `X` ayrılmış ad değil (C anahtar sözcüğü, `types.h` belirteci) → `ayrilmis_ad`; (5) `X` kodda yalnız `&X` biçiminde geçiyor (ya da hiç) → değilse `adres_disi_kullanim`. Tek alt çizgi soyulur. İşlev verisi yoksa ya da veri dökümü yoksa plan boş. Dizine yalnız plan boş değilken `sayim.elf_ice_veri_adi`.

**Neden (a) değil:** (a)'nın yeri dönüşüm / önsöz katmanı (`gerikurma/{donusum,bildirim}.py`, `pipeline/steps/geri_kurma.py`): bu dalgada KE3'ün dosyaları, dokunulamaz; ayrıca `geri_kurma` açıkken `src/`'nin değişmemesi o ayarın sözleşmesi. Kural kurucuda (ad hattından sonra, metin düzeyinde) olduğu için ayrı ve dar bir ayar daha temiz: açılma kararı (A-50) ölçümle tek başına verilebilir.

## 3. Beklentiler (TAHMİN; aralıklı; tutmayan silinmez, eşik sonradan değişmez)

- **E1 geçiş:** bayrak açıkken `out/src`'de `_` + içe aktarılan veri 8 604 → **0–50**; dönüşen ad 45 → **40–45**; kapalıyken 8 604 (değişmez).
- **E2 K4P / K5P (`--hedef urun`, S8):** kazanç **0–20**; **düşen 0** (önsöz `X`'i aynı tablodan / üst veriden bildirir; değer ve adres kullanımı tek bildirimde birleşir). Kazanç küçük TAHMİN: bu sınıf derlemeyi değil bağlamayı kırıyor.
- **E3 bağlama sınıfı (GK-H0 sayımı, `baglama_yokla`):** ELF'te "vi diğer" (`_` + içe aktarılan veri) önce **5–45 ad** → sonra **0–2**; çözülmeyen ad toplamı aynı miktarda azalır (`X` içe aktarım ⇒ sınıf i, kitaplıkta çözülür).
- **E4 ad hattı (`ad_bagi_olc`):** değişen işlev adı **0**, doğru → yanlış **0** (kural ad hattından sonra; `naming_map.json` değişmez).
- **E5 `kapali` bayt eşit:** S8 `s8_esitlik` **8 / 8** (`s8_taban_e5205d18` ile); mac/tmux açık kolda da bayt eşit (biçim Mach-O).
- **E6 K2 (D-1(b)):** değişen işlevlerden küçük örneklem: yeni `fark_var` **0**; çözüm satırı "içe aktarılan veri adı (_X → X)" **> 0 → 0** (GK-E5 §7'nin kabul ölçütü).
- **E7 mutant listesi (≥ 6; hepsi ölmeli):** (m1) biçim koşulu (ELF) kalkar; (m2) `X` ∈ içe aktarım tablosu koşulu kalkar; (m3) veri kümesi işlev adlarını dışlamaz; (m4) `_X` program adı koşulu kalkar; (m5) ayrılmış ad koşulu kalkar; (m6) adres dışı kullanım koşulu kalkar; (m7) `&&` `&` sayılır; (m8) bayrak öntanımı açık; (m9) kurucu planı uygulamaz; (m10) dizin sayımı yazılmaz; (m11) program adlarına veri dökümü girmez; (m12) iki alt çizgi soyulur.
- **E8 tam takım:** 0 kalan (bu paketin testleri dahil).

## 4. Ölçüm planı

1. Küçük sınama (A-42): kurucunun Ghidra'sız yeniden oynatması (`linux_onek_olc.py oynat`, `kapali` ↔ `c_adi`) cat + zstd; `kapali` kol ↔ S8 tabanı bayt eşitliği; açık kolda K4P (`urun_onsoz_olc … --hedef urun`) iki programda düşen 0.
2. S8 iki kol, gerçek ürün koşusu (ölçüm ağacı = bu dalın commit'i + config yaması; `kapali` = yamalı ağaç ayarsız; `c_adi` = `karadul.yaml`): `s8_esitlik`, K4P / K5P, bağlama sınıfı, `ad_bagi_olc`.
3. K2: değişen işlevlerden küçük örneklem.
