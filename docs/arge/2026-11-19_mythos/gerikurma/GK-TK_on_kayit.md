# GK-TK — ön kayıt (ölçümden ve kod değişikliğinden ÖNCE)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK.md`. Dal `worktree-agent-a907545285874747a`, taban `dd2dda14`.
- Bu belge commit'lenmeden önce yalnız sayım (hüküm 1; kod değiştirmeden) koşuldu. Derleme, K2, K1 ve GK-A kapısı ölçümleri bu commit'ten SONRA.
- Tutmayan beklenti silinmez; eşik sonradan değişmez.

## 1. Ölçümden önce bilinen: S8'de `code` kullanım sayımı (hüküm 1)

Girdi `ANA/s8_taban_82595172/<8 çıktı>/out/src` (main `82595172`; `BITTI` 08:16). Araç `scripts/arge/gerikurma/code_tipi_olc.py say` (yorum ve dizgi dışı belirteç sınıflaması; `types.h`'nin `code` typedef satırı sayılmaz). Özet `GKTK/ozet/say_s8_82595172.json`.

| Biçim | geçiş | dosya |
|---|---|---|
| `(code *)` dönüşümü | 807 | 247 |
| `(code **)` dönüşümü | 490 | 224 |
| `code *` bildirimi (yerel değişken, yapı alanı, alt sistem başlığında bildirim) | 228 | 170 |
| `code **` bildirimi (dönüşüm dışı) | 0 | 0 |
| çıplak `code` — `(code)` dönüşümü | 1 | 1 |
| çıplak `code` — değişken / yapı alanı / parametre / dönüş tipi / `sizeof(code)` / dizi | 0 | 0 |
| `code` adlı tanımlayıcı (tip değil) | 0 | 0 |

- `code` taşıyan dosya **412 / 7 127** (çıktı başına: cat 4, sort 25, tree 5, sqlite3 63, htop 65, debian/tmux 78, zstd 66, mac/tmux 106; alt sistem başlıkları dahil).
- **Çıplak `code` taşıyan dosya: 1** (debian/sort `src/subsystem_concurrency/FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`). Ghidra burada `code`'u 1 baytlık değer gibi karşılaştırıyor (Ghidra'da `code`'un boyutu 1; §2).

## 2. Ghidra'nın tanımı (dayanak; makinedeki kaynak ağacı, ağa çıkılmadı)

`~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`:

- `ghidra_arch.cc:345` ve `sleigh_arch.cc:233`: `types->setCoreType("code",1,TYPE_CODE,false);` — `code` karar vericinin çekirdek tipidir, meta türü `TYPE_CODE`, boyutu 1.
- `type.hh:87`: `TYPE_CODE = 11, ///< Data is actual executable code`.
- `type.hh:758–761`: `/// \brief Datatype object representing executable code. /// Sometimes, this holds the "function" being pointed to by a function pointer` → `class TypeCode`.
- `type.cc:4109–4110`: `/// Retrieve or create the core "code" Datatype object / This has no prototype attached to it and is appropriate for anonymous function pointers.`

Sonuç: `code` işaret edilen İŞLEVİN tipidir; işlev işaretçisi `code *`'dır. C karşılığı `typedef void code(void);`. Bugünkü `typedef void (*code)(void);` bir kat fazladır: `(*(code *)X)()` X'teki 8 baytı okuyup oraya dallanır (Ghidra'nın anlamı: X'e dallan), `(**(code **)X)()` iki kez okur. Not: Ghidra "prototipi yok" diyor; `(void)` prototipi bizim seçimimiz (gönderim hükmü 2). Prototipsiz `void code()` ayrı bir öneridir (bu pakette yazılmaz; §7).

## 3. Yöntem

- **Ürün satırı (commit a):** `c_project_builder.py` `GHIDRA_TYPEDEF_LINES`'ta `typedef void    (*code)(void);` → `typedef void    code(void);`. **Önsöz satırı (commit b):** `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` `ONSOZ_METNI`'nde `typedef void (*code)(void);` → `typedef void code(void);` (iki metin bayt bayt aynı kalır).
- **S8 derlenebilirlik (T2):** ürün kipi K2 zinciri (`urun_onsoz_olc.koku_olc`, betik değiştirilmeden içe aktarılır; kol `K2`; `--is` 4; dosya zaman aşımı 60 sn) — "önce" kolu `ANA/s8_taban_82595172/<a>/out/src` (salt okunur), "sonra" kolu: cat kendi dalının ürünüyle Ghidra kuyruğundan bir kez koşulur (sabit ağaç `~/karadul_olcum/urun-<kısa hash>`); çıktısı tabanla karşılaştırılır. **Küçük sınama (A-42):** `out/src`'de içerik farkı yalnız `include/types.h`'nin `code` satırı (ve bilinen mutlak yol / koşu künyesi alanları) olmalı. Tutarsa öbür 7 çıktıda taban `out/src`'nin APFS klonunda (`cp -c`) `types.h` kendi dalının ürün kodunun ürettiği başlıkla değiştirilir (Ghidra'sız yeniden oynatma, GK-B'nin yöntemi: `CProjectBuilder(Config()).build(<ws>/reconstructed/annotated, …)`; yeniden oynatılan başlık tabanınkinden yalnız o satırda ayrılmalı). Tutmazsa DUR.
- **Davranış (T3, T4):** GK-E2'nin Ölçüm 2 örneklemi (200 çift; `k2_aday_olc.orneklem`, tohum `20261130`, `gecmedi` seçicisi, `--n 100`). Birim, `.c` dosyasında ya da birim önsözünde (`GKD/ana_dogrulama_gkd3/<a>/onsoz/<birim>.h`) `code` belirteci taşıyorsa "`code` taşıyan". Bu birimler iki kez K2 profiliyle derlenir, ikisi de kendi kökümde (`GKTK/k2/{once,sonra}/`): eski GK-0 önsözü (GKD'deki `gk0_onsoz.h`, değiştirilmeden okunur) ve yeni önsöz (`D.ONSOZ_METNI`). Sağlama: "önce" nesneleri GK-E2'nin `GKD/gke2_aday/` nesneleriyle bayt eşit olmalı. Öykünme `oykun.urun_cifti` ile (Ghidra kuyruğundan; `GKTK k2:*`); hükümler çift çift karşılaştırılır.
- **K1 (hüküm 6, yalnız kayıt):** dört işlevin onarımlı adayı K1'in `bayt_eş` karşılaştırmasıyla.
- **GK-A kapısı (T5):** önsöz kipi, kapının tabanının girdileriyle (`s8_taban_534e252b` 8 çıktı + `ollama_ba_kapali`), yeni önsözle; `karsilastir --taban ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json`. Taban değiştirilmez.

## 4. Beklentiler

| | Beklenti | Eşik / hüküm |
|---|---|---|
| **T1** | Çıplak `code` taşıyan dosya **1** (§1; ölçüldü). Bu dosya "önce" kolunda geçiyorsa "sonra"da düşer (işlev tipine dönüşüm hatası); geçmiyorsa sayı değişmez. | Düşen dosyalardan çıplak `code` nedenli olan ≤ 1 |
| **T2** | S8'de geçen dosya (K2 zinciri, K) önce → sonra: **düşen dosya ≤ 20**; her düşenin nedeni yeni tipten: (a) çıplak `(code)` dönüşümü, (b) `code *`'a dönüşümsüz işlev ataması ya da işlev işaretçisi ↔ `code *` eşleşmesi (`-Wincompatible-function-pointer-types`: clang'ın öntanımlı hatası; eski tipte `code *` işaretçinin işaretçisi olduğu için yalnız `-Wincompatible-pointer-types` uyarısıydı ve hata sayılmıyordu). Başka nedenle düşen dosya **0**. Yeni geçen dosya TAHMİN 0–5. İşlev işaretçisi uyumsuzluğu tanısı TAHMİN önce 0–50, sonra 20–400. | düşen ≤ 20 ve başka neden 0 → tuttu |
| **T3** | Dört çift (sqlite3 `FUN_0010c720`, `FUN_0010c6a0`, `FUN_0010c5a0`; debian/tmux `FUN_0016fdc0`): `fark_var` → `fark_yok` (ya da K1 `geçti`) | **4 / 4** |
| **T4** | Örneklemin `code` taşıyan öbür çiftlerinde yeni `fark_var` **0**. Hüküm değişimi yalnız `fark_var` → başka ya da yeni derleme hatası nedeniyle `hükümsüz` ("aday nesnesi yok"). TAHMİN: `code` taşıyan birim 10–40 / 200. | yeni `fark_var` 0 (çıkarsa DUR) |
| **T5** | GK-A kapısı önsöz kipinde **çıkış 2** verir (önsöz metninin sha256'sı koşulun parçası: "karşılaştırılamaz"). Koşulun öbür alanları eşitken aynı karşılaştırma işleviyle (`karsilastir_birimler`) birim düzeyinde geriye giden anahtar TAHMİN 0–30 (T2'nin nedeniyle aynı), her biri yazılır. | geriye gidenlerin hepsi T2'deki nedenlerden → tuttu |
| **T6** | Mutant ≥ 3 (ürün satırı, iki önsöz satırı), hepsi ölür; GK-B'nin 16 mutantı yine ölür (bayatlayan olursa `find` metni düzeltilir ve yazılır). | hepsi öldü |
| K1 | Dört işlevde onarımdan sonra `bayt_eş` `geçti`: bilinmiyor (TAHMİN 0–4; yalnız kayıt, kabul ölçütü değil) | — |
| Yoklama | "OPAQUE_PRED … DEAD CODE" yorumu S8'de: sayı bilinmiyor; 20 örnekten kanıtsız (koşul veri simgesine / bellek okumasına bağlı) olanlar TAHMİN 5–20 | yalnız sayı ve öneri |

## 5. Durma koşulları

- `cat` küçük sınamasında içerik farkı `types.h`'nin `code` satırından başka bir `.c` / `.h` dosyasında çıkarsa DUR (öbür 7 çıktıya geçilmez).
- K2'de `code` taşıyan çiftlerde yeni `fark_var` çıkarsa DUR, incele, yaz.
- Disk: 5 GB'ı aşacak veri üretmeden önce DUR.

## 6. Kapsam dışı

`c_project_builder.py`'nin geri kalanı, çıplak `code` kalıplarının çözümü (yalnız öneri), "OPAQUE_PRED" kuralının düzeltilmesi (ayrı paket), `config.py`.

## 7. Öneriler

Ölçümden sonra ilerleme dosyasına (`GK-TK.md`) yazılır; bu belge ölçümden sonra değişmez.
