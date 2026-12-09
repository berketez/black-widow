# PK-9b — ön kayıt (ölçümden ÖNCE; 2026-12-09)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK9b.md`. Taban main `d89419f6` (PK-9'un `surum.py`'si; `kanal.py` PK-9 yamasıyla `surum_etiketi`'ni çağırıyor, PK-4 bayrağı `enable_anchored_reference_matching` öntanımda kapalı).
Bu dosya kural kodu yazılmadan ve ölçüm A / B koşulmadan önce commit'lenir. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Önce say (hüküm 1; kod değişmeden, bayt girdisi; KEŞİF sayımı, ön kayıttan önce yapıldı)

Betik `~/karadul_olcum/runs/dalga1-2026-11-23/PK9b/ozet/betik/once_say.py`, çıktı `ozet/once_say.json` (yalnız sayı).
Bugünkü taban PK-9'un sayısını birebir veriyor (`ozet/once/olcum_a.json`, `satirlar_sha` PK-9'unkiyle eşit: 48 / 0 / 0 / 445).

| Program | n | GT sürümü ham baytta | GT yalın dizgi olarak | yalın sürüm sayısı (ikili) | `<ad> %s` bağlamı bugünkü okuyucuda | yalnız ESC'li dizgide | yalnız satır sonlu (`\n`) dizgide | `GNU <paket>` dizgisi |
|---|---|---|---|---|---|---|---|---|
| tmux | 8 | 8 | 8 | 1: 1, 2: 6, 3: 1 | 0 | 8 | (ESC'lilerin yanında `tmux %s\n` da var) | 0 |
| coreutils | 433 | 429 | 417 | 0: 16, 1: 409, 2: 8 | 26 | 0 | 0 | 432 |
| sqlite3 | 6 | **0** | 0 | 1: 1, 3: 2, 4: 3 | 0 | 0 | 0 | 0 |
| redis-tools | 20 | 20 | 20 | 1: 2, 2: 4, ≥ 29: 14 | 0 | 0 | 18 | 0 |

`yok` / `belirsiz` nedenleri (denetlendi):
- **tmux:** program bağlamı iki dizgide var: DCS dizisi içinde `ESC P >|tmux %s ESC \` ve `tmux %s\n`; ikisini de `c_dizgileri` almıyor (ESC ve `\n` yazdırılabilir sınıfta değil). İkinci yalın sürüm (6.x) ncurses'in: dosya sırasında `using libevent %s %s` ile `using ncurses %s %06u` biçim dizgilerinin arasında duruyor; ncurses adı bağımlılık dizgilerinde de geçiyor (ELF sembol sürümü `NCURSES6_TINFO_…`, Mach-O `…/libncursesw.6.dylib`). Mac (Homebrew) tmux'ta üçüncü yalın dizgi bir kod / veri baytı parçası (komşuları yazdırılamaz baytlar).
- **coreutils:** 409 ikilide tek yalın sürüm var ve 409'unda da GT'ye eşit (KEŞİF). Bağlam yok çünkü sürüm iletisi `%s (%s) %s` (version_etc) biçiminde, program adı biçim dizgisinde değil; paket adı ayrı bir dizgi: `GNU coreutils` (432 / 433). İki yalın sürümlü 8 ikili: `df` (Linux çekirdek sürümü biçimli bir sayı) ve `stty` (baud hızı biçimli bir sayı). 16 ikilide yalın sürüm dizgisi yok (12'sinde GT ham baytta başka bir dizginin parçası).
- **sqlite3:** program sürümü ikilinin baytlarında **hiç yok** (0 / 6; kabuk sürümü çalışma anında kitaplıktan alınıyor). Tek / birkaç yalın sürüm dizgisi gömülü zlib'in ve sabit sayıların (`1.0`, `2.0`, `0.5`). Doğru hüküm `yok`; bu paket sqlite3'te doğru sayısını artıramaz.
- **redis-tools:** program bağlamı `redis-benchmark %s\n`, `redis-cli %s\n`, `redis-check-aof %s\n`, `redis-check-rdb %s\n` dizgilerinde (satır sonu yüzünden okunmuyor). İkinci "yalın sürüm" bir derleme kimliği birleşimi (sürüm + 10–20 basamaklı sayı, ör. `8.0.2` ardından 20 basamak): sürüm parçası değil. `redis-check-*` ikilileri sunucu ikilisinin kopyası: 29–45 farklı yalın sürüm (gömülü Lua, modül API sürümleri vb.).

## 2. Kurallar (programa özel kural YOK; program adı girdidir)

- **K0 — dizgi okuyucu (`c_dizgileri`):** yazdırılabilir ASCII + sekmeye ek olarak `\n`, `\r` ve ESC kabul edilir; en az bir görünür karakter şartı. Gerekçe iki programda: tmux (ESC), redis-tools (`\n`). Ölçüm B'nin çapa kümeleri de bu okuyucudan gelir (B'nin değişmemesi / iyileşmesi ölçülür).
- **K1 (a) — kontrol dizisi soyma:** biçim bağlamı aranmadan önce ESC dizileri (CSI, OSC, iki baytlık ESC dizileri; DCS girişi ve ST) ve kalan kontrol karakterleri boşluğa çevrilir; `<ad> %s` kalıbı soyulmuş metinde aranır.
- **K2 — sürüm parçası en çok 4 basamak** (`SURUM_DESENI`): derleme kimliği / tarih birleşimleri sürüm sayılmaz.
- **K3 (c) — bağlam biçimleri:** `<ad> %s`, `<ad> version %s`, `<ad> v%s`, `<ad> v=%s`, `<ad>/%s`; ad eşlemesi büyük / küçük harf duyarsız, sözcük sınırlı.
- **K4 (b) — `GNU <paket>` bağlamı (kural `Y-G`):** ikilide tam olarak `GNU <ad>` olan bir dizgi (paket adı; GNU `version_etc` / `PACKAGE_NAME` düzeni) varsa ve yalın sürüm tekse o sürüm programındır. `GNU GPL version 3 …` gibi cümleler bağlam değildir (dizginin tamamı `GNU <tek sözcük>` olmalı). Y-B'den sonra denenir; çelişkide `belirsiz`.
- **K5 — gömülü kitaplık ayrımı:** yalın sürüm dizgisinin dosya sırasındaki komşusu (±1) başka bir adın sürüm biçim dizgisiyse (`… <ad> %s …`, ad ≠ program) VE bu ad ikilinin bir bağımlılık dizgisinde geçiyorsa (paylaşılan kitaplık adı / yolu `…lib<ad>…`, `.so` / `.dylib`, sembol sürümü `<AD>…_<sayı>`), o yalın sürüm kitaplığındır; Y-B / Y-G'nin yalın kümesinden çıkarılır. Gerekçe: tmux'ta iki kitaplık (ncurses, libevent) ve genel biçim (`using <kitaplık> %s`). Bağımlılık şartı, programın kendi sürümünün komşusu sıradan bir biçim dizgisi olduğunda (`missing %s`) dışlanmasını önler.
- Kural sırası: B → V → Y-B → Y-G. Bir kural birden çok sürüm bulursa `belirsiz` (zayıf kurala inilmez).

## 3. Beklentiler (TAHMİN, aralıklı)

Ölçüm A (bayt girdisi, 493 ikili; PK-9'un aracı `surum_olc.py a`):

| Program | önce (doğru / n) | beklenen doğru (TAHMİN) | beklenen yanlış |
|---|---|---|---|
| tmux | 0 / 8 | **6–8** (Mac Homebrew tmux `belirsiz` kalabilir: 3. yalın dizgi) | 0 |
| coreutils | 26 / 433 | **380–415** (df / stty `belirsiz`, 16 `yok`) | 0 |
| sqlite3 | 0 / 6 | **0** (sürüm ikilide yok; `yok` doğru hüküm) | 0 |
| redis-tools | 0 / 20 | **4–12** (`redis-check-*` `belirsiz`) | 0 |
| öbür dört program (htop, openssl, tree, zstd) | 22 / 26 | 22 (değişmez) | 0 |
| **hepsi** | 48 / 493 | **410–457** | **0** |

- **Kabul:** yanlış **0** (bayt girdisi, 493 ikili; bir yanlış bile kabulü düşürür). Wilson üst sınırı raporlanır.
- Ürünün bugün eriştiği girdi (Ghidra dökümü, 125 ikili; önce 6 / 0 / 8 / 111): TAHMİN doğru 6–40, yanlış 0 (Ghidra dökümü kısa dizgileri çoğunlukla taşımıyor; ELF tmux'ta `3.5a` dökümde yok).
- **Ölçüm B:** B1 ∪ B2 **≥ 229 / 232** (TAHMİN 229–232; tmux'un B1 yanlışı sürümle düzelebilir), `belirsiz` oranı 0.

## 4. Mutantlar (≥ 6; `scripts/measurement/mutation_specs_pk9b.json`)

1. K0 kalkar: kontrol karakterleri okuyucuda kabul edilmez.
2. K0'ın görünür karakter şartı kalkar (yalnız kontrol / boşluk dizgisi dizgi sayılır).
3. K1 kalkar: ESC dizileri soyulmaz (CSI ile bitişik `<ad> %s` tanınmaz).
4. K2 kalkar: sürüm parçası basamak sınırı yok (derleme kimliği yalın sürüm olur → `belirsiz`).
5. K3'ün `version` biçimi kalkar.
6. K4 kalkar: `GNU <paket>` bağlamı yok.
7. K4'ün tam eşleşme şartı kalkar (`GNU <ad>` dizgi içinde aranır).
8. K5 kalkar: kitaplık komşusu dışlanmaz (tmux `belirsiz`).
9. K5'in bağımlılık şartı kalkar (programın kendi sürümü sıradan biçim komşusu yüzünden dışlanır).
10. K5'in komşu penceresi yalnız öncekine iner.
