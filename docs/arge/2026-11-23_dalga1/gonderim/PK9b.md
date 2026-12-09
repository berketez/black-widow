# PK9b — PK-9'un devamı: tmux, coreutils, sqlite3 ve redis-tools'da program sürümünün okunması (kimlik; Opus; küçük)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/PK9.md`, `docs/arge/2026-11-19_mythos/kimlik/PK-9.md` (tamamı; özellikle ölçüm A'nın program tablosu, "Ön kayıttaki beklentiden sapan" ve "PK-4 bayrağının açılması için kalan önkoşullar"), `karadul/reconstruction/kimlik/surum.py`, `scripts/arge/kimlik/surum_olc.py`.

## Neden

PK-9 program sürümünü üç yazılı kuralla okuyor: `<ad> <sürüm>`, `v<sürüm>` ve biçim dizgisi bağlamlı yalın sürüm. Program adı girdidir; programa özel kural yoktur. 493 ikilide 48 doğru, 0 yanlış, 445 `yok`. Okunamayan programlar ve nedenleri:
- **tmux (0 / 8):** `tmux %s` biçim dizgisi ESC baytıyla başlıyor (`\x1bP>|tmux %s\x1b\\`) ve dizgi okuyucu yazdırılamayan baytı olan dizgiyi almıyor. Ayrıca Debian tmux'ta iki yalın sürüm dizgisi var (`3.5a` ve ncurses'inki).
- **coreutils (26 / 433):** `GNU <paket>` bağlamı kullanılmıyor.
- **sqlite3 (0 / 6):** tek yalın sürüm dizgisi gömülü zlib'in.
- **redis-tools (0 / 20):** kural yok.

Sürüm okuma, kimlik hattında başvuru seçicinin ve PK-4 bayrağının açılma koşullarından biri.

## Ana oturumun hükümleri

1. **Önce say** (kod değişmeden; PK-9'un ölçüm A düzeni, bayt girdisi): dört programda sürüm dizgisinin bulunduğu bağlamlar (ESC'li biçim dizgisi, `GNU <paket>`, `<ad> version`, kaynak kimliği vb.) ve `belirsiz` / `yok` nedenleri. Program adı girdidir.
2. **Genel kurallar** (programa özel kural YOK; her kural en az iki programda gerekçelenir ya da genel bir biçime dayanır):
   - (a) Kontrol dizisiyle başlayan / biten biçim dizgisi: ESC dizileri soyulup `<ad> %s` kalıbı tanınır; yalın sürüm bu bağlamla seçilir.
   - (b) `GNU <paket>` bağlamı.
   - (c) `<ad> version %s` / `<ad> v=%s` türü bağlamlar (büyük-küçük harf duyarsız ad eşlemesi).
   - Gömülü kitaplığın sürümü (zlib, ncurses) programın sürümü sayılmaz. Bağlam ayrımı ile göster.
3. **Ölçüm** (PK-9'un iki ölçümü aynı araçla):
   - A: 493 ikili, bayt girdisi. Doğru / yanlış / belirsiz / yok önce → sonra, program başına; yanlış oranı ve Wilson üst sınırı.
   - Ürünün bugün eriştiği girdi (Ghidra dökümü, 125 ikili).
   - B: seçici (229 / 232) değişmemeli ya da iyileşmeli.
   - Ghidra koşusu gerekmez.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-9b_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- yanlış 0;
- tmux, coreutils, sqlite3, redis-tools için doğru sayısı aralıkları;
- B ≥ 229 / 232;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/kimlik/surum.py`;
- `tests/test_pk9_surum.py` (yalnız bayatlayan sınamalar; adlarını listele) ve yeni `tests/test_pk9b_*.py`;
- `scripts/arge/kimlik/surum_olc.py`;
- `scripts/measurement/mutation_specs_pk9.json` (yalnız bayatlayan `find`) ve yeni `mutation_specs_pk9b.json`;
- yeni `docs/arge/2026-11-19_mythos/kimlik/PK-9b.md` ve `PK-9b_on_kayit.md`.

Dizgi okuyucu `surum.py` dışındaysa yama bırak: `docs/arge/2026-11-23_dalga1/yamalar/PK9b__<dosya>.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK9b/`. İlerleme dosyan `PK-9b.md`.

## Dokunma

- `karadul/config.py`, `karadul/reconstruction/kimlik/kanal.py` (yama).
- `_feedback_naming_bindiff.py`, `bindiff.py`, `reference_differ.py`.
- `c_namer.py`, `semantic_namer.py`, `c_type_recoverer.py`, `karadul/ghidra/`, `karadul/reconstruction/gerikurma/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. Kurallar + sınama (commit).
5. Ölçüm A ve B.
6. Mutasyon.
7. Tam takım.
8. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ölçüm A'da doğru / yanlış / yok önce → sonra (493 ikili, bayt girdisi) ve ürünün girdisiyle (125 ikili). Sonra program başına tablo, ORTAK §8'deki kalemler ve `## Ayak izi`.
