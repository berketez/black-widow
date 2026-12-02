# GK-TK — `code` tipinin onarımı (`types.h` ve GK-0 önsözü) + "ölü kod" yorumunun yoklaması (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki), `ORTAK_D0.md`.
- Dal: `worktree-agent-a907545285874747a`; taban: `82595172`'den `git merge --ff-only dd2dda14` (HEAD `dd2dda14`, 08:09). `import karadul` worktree'yi gösteriyor (`…/agent-a907545285874747a/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK/` (özet `ozet/`).
- Girdiler (salt okunur): S8 ürün tabanı `ANA/s8_taban_82595172/` (main `82595172`; 08:02'de başladı); K2 çiftleri için `ANA/s8_taban_534e252b/` + `GKD/ana_dogrulama_gkd3/` + `GKD/gke2_aday/` (GK-E2'nin girdileri); GK-A kapısının tabanı `ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json` (değiştirilmez).
- Başlangıç 08:09; `uptime` 08:12 yük 5,41 / 5,82 / 5,76; disk kullanılan 672,4 GB, boş 293,8 GB.
- Sert son: 2026-12-02 10:30.
- A-46: yalnız P-code yorumlama; hiçbir hedef ikili işlemcide çalıştırılmaz. K2 damga yazmaz (A-47).

## Kalemler

### Sıra 1 — sayım (hüküm 1) ve Ghidra'nın tanımı (08:16–08:20; kod değişmedi)

- Araç `scripts/arge/gerikurma/code_tipi_olc.py say` (yeni; yorum / dizgi dışı belirteç sınıflaması). Girdi `ANA/s8_taban_82595172` (`BITTI` 08:16:21). Özet `GKTK/ozet/say_s8_82595172.json`.
- `code` taşıyan dosya **412 / 7 127**; geçişler: `(code *)` dönüşümü 807 (247 dosya), `(code **)` dönüşümü 490 (224), `code *` bildirimi 228 (170), **çıplak `code` 1 geçiş / 1 dosya** (debian/sort `FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`; Ghidra `code`'u 1 baytlık değer gibi karşılaştırıyor). `code **` bildirimi, çıplak değişken / alan / parametre / dönüş tipi / `sizeof(code)`: 0. Ham `grep -w code` 2 645 eşleşme veriyor; farkı yorumlardaki İngilizce "code" sözcüğü (sınıflayıcı her yorum dışı belirteci tam bir kez sayar).
- Ghidra'nın tanımı (kaynaktan; ağa çıkılmadı): `ghidra_12.1.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/ghidra_arch.cc:345` `types->setCoreType("code",1,TYPE_CODE,false);` (aynısı `sleigh_arch.cc:233`); `type.hh:87` `TYPE_CODE = 11, ///< Data is actual executable code`; `type.hh:758–761` `TypeCode`: "Datatype object representing executable code. Sometimes, this holds the "function" being pointed to by a function pointer"; `type.cc:4109–4110` "core "code" Datatype … has no prototype attached to it and is appropriate for anonymous function pointers". → `code` işlevin kendisidir (boyut 1), işlev işaretçisi `code *`.
- Keşif (ölçüm değil; yapay dosya `GKTK/kesif/t.c`): yeni tipte `code *p; p = FUN_1;` (dönüşümsüz işlev ataması) clang 21'de `-Wincompatible-function-pointer-types` **hatası** (öntanımlı hata, `-w` ile de); eski tipte aynı satır yalnız uyarıydı. `(*(code *)x)(1, 2)` iki tipte de "too many arguments" hatası (`(void)` prototipi).
