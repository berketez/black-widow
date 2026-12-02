# GK-TK2 — prototipsiz `code`, işlev adresinin `code *` yuvasına yazımı — derlenebilirlik ve davranış (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKTK2.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki ve güncellemeleri), `ORTAK_D0.md`.
- Dal: `worktree-agent-a0b19ddd3e3a96bb9`; taban: `82595172`'den `git merge --ff-only b0a5d66c` (09:01, hızlı ileri sarma temiz). `import karadul` worktree'yi gösteriyor (`…/agent-a0b19ddd3e3a96bb9/karadul/__init__.py`); komutlar worktree kökünden.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKTK2/` (özet `ozet/`).
- Girdiler (salt okunur): S8 ürün tabanı `ANA/s8_taban_82595172/` (`BITTI` var); K2 çiftleri için GK-E2'nin girdileri (`ANA/s8_taban_534e252b/`, `GKD/ana_dogrulama_gkd3/`, `GKD/gke2_aday/`); GK-A kapısının tabanı `ANA/dogrulama/gka_taban_gkb/gk_taban_gkb.json` (değiştirilmez).
- Başlangıç 09:01; `uptime` 09:04 yük 12,29 / 15,05 / 14,81; disk kullanılan 685,7 GB, boş 280,6 GB.
- Sert son: 2026-12-02 11:30.
- A-46: yalnız P-code yorumlama; hiçbir hedef ikili işlemcide çalıştırılmaz. K2 damga yazmaz (A-47).

## Kalemler

### Sıra 1 — sayımlar ve standardın yeri (09:04–09:12; ürün kodu değişmedi)

- `code_tipi_olc.py say` (GK-TK'nin aracı, girdi `ANA/s8_taban_82595172`; `ozet/say_s8_82595172.json`): GK-TK'nin sayısıyla aynı — `code` taşıyan dosya 412 / 7 127; `(code *)` 807, `(code **)` 490, `code *` bildirimi 228; **çıplak `(code)C` 1 geçiş / 1 dosya** (debian/sort `src/subsystem_concurrency/FUN_00104020.c`: `*(code *)(… + 1) == (code)0x0`).
- `code_tipi_olc.py cagri_say` (yeni; metin sayımı, tip bilgisi yok; `ozet/cagri_say_s8.json`): `code` üzerinden çağrı **871** (343 dosya): `(*(code *)X)(…)` 349, `(**(code **)X)(…)` 234, `code *` değişkenle `(*v)(…)` 288. **Argümanlı çağrı 622** (251 dosya; toplam 1 547 argüman). Bunlar `typedef void code(void);` ile "too many arguments" hatası verir (GK-TK'nin hata sayımı 322 hata / 143 dosya: dosya başına saklanan ilk 400 hata ve derleyicinin aynı ifadede tek tanı vermesi yüzünden metin sayımından küçük).
- Yükseltme sınıfı (`float` / dar tamsayı argümanlı `code` çağrısı) metinden güvenilir sayılamaz (argümanın tipi bildirime bağlı): derleyicinin sözdizim ağacından (prototipsiz kolun ürün kipi zinciriyle; `-Xclang -ast-dump=json`, yalnız `-fsyntax-only`) Sıra 6'dan sonra sayılır.
- **Standardın yeri** (`c_project_builder.py`): `-std=c11` dört üretim noktasında yazılıyor, **tek yerde değil**: (1) `_compile_flags()` (satır 362; Makefile `CFLAGS` ve `compile_commands.json` buradan), (2) CMake `set(CMAKE_C_STANDARD 11)` (uzantı kapatılmadığı için CMake bunu `-std=gnu11` yapar; yine C23 öncesi), (3) `.vscode` `cStandard: "c11"` (iki dosya), (4) `.clangd` `- -std=c11`. Hepsi C23 öncesi: `()` prototipsiz kalır. Bu paketin dosya listesi `c_project_builder.py`'de yalnız `code` satırına izin veriyor → standart tek yere toplanmadı; dört nokta testle sabitlenecek (Sıra 3). Ölçüm araçları da `-std=c11` (`derlenebilirlik.TEMEL_BAYRAKLAR`, `gk_derlenebilirlik.TEMEL_BAYRAKLAR` / `NESNE_BAYRAKLARI`, `k1_olc`, K2 derlemesi).
- Yan bulgu: `c_project_builder._declared_names()` işlev tipi typedef'ini tanımıyor: `typedef void    code(void);`'dan son tanımlayıcıyı (`void`) alıyor (GK-TK'nin `onsoz_olc` bulgusunun ürün tarafındaki eşi; `predeclared` / `ghidra_words` kümesi `repair_types_header`'a gidiyor). Prototipsiz satırda (`code()`) son tanımlayıcı yine `code`. Dosyanın o kısmı bu paketin değil; yeniden oynatmada (Sıra 6) `types.h` farkı yalnız `code` satırı olmalı.
