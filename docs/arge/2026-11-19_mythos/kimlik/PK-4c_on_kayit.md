# PK-4c — ön kayıt (ölçümden ÖNCE; 2026-12-07)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4c.md`. Taban main `e40ab619` (ürün kodu `21583a47` + PK-9'un
`kanal.py` yaması; çapalı kanal bayrağı kapalıyken çalışmayan yol). Ölçüm: ürünün kendi çıktısı, koddan
(`urun_olc olc --harita son`: `out/src/function_index.json` → dosya → tanım adı; PK-4b yöntemi). "Önce" kolu sabit
ürün ağacı `~/karadul_olcum/urun-21583a47`, "sonra" kolu dalın commit'inden açılan ağaç. Başvurular "düz" düzende,
`enable_anchored_reference_matching: false` (bugünkü öntanım). `PYTHONHASHSEED=0`, Ghidra kuyruğu `PK4c`.

## 0. Keşif (hüküm 1; ön kayıt dışı)

Hüküm 1 keşiftir: "önce" kolları (Debian tmux, htop, sort, Mac tmux hedefi) bu ön kayıttan önce kuyruğa girdi; sayıları
ilerleme dosyasında "keşif" etiketiyle yazılır ve aşağıdaki beklentileri değiştirmez. Bu ön kayıt yazılırken "önce"
kollarının hiçbiri bitmemişti; beklentiler PK-4 / PK-4b'nin ölçtüğü sayılardan (`46847c4f` / `a2bdba99` ürünü).

Okumadan (kod, ölçüm değil): `BinaryDiffer.transfer_names_with_confidence` başvurunun Ghidra adını (`DiffMatch.ref_name`)
dönüştürmeden verir; `_config_source` yöntem kapısından geçeni `bindiff_confidence_map` / `bindiff_names`'e yazar;
birleştirici `_add_bindiff` adayını (`bindiff_string_refs`) uygular. Önek birleştiriciden önce, başvurunun Ghidra
adından giriyor (keşif koşusunda köken kaydıyla doğrulanacak).

## 1. Onarımın kuralı (ölçümden önce sabit)

- Yöntem kapısından geçen her ad `olgu.ad_normal(ad, başvurunun biçimi)` ile C adına iner (çapalı kanalın kuralı;
  kopya kural yok). Biçim başvuru ikilisinin ilk dört baytından (`olgu`'nun çapalı kanalda kullandığı okuyucu).
- Kural hedefin biçimine bağlı değildir. Dayanak (ölçüldü, S8 `ANA/s8_taban_21583a47` mac/tmux): Mach-O hedefte ürünün
  `FUN_` anahtarlı 236 adının 236'sı öneksiz (C adı); `urun_olc` Mac GT'sini de öneksize indirip karşılaştırır. Yani
  Mach-O hedefte de koddaki doğru yazım C adıdır.
- ELF başvurunun `_` ile başlayan adı (`_start`, `__libc_csu_init`) adın parçasıdır, değişmez; Mach-O başvuruda yalnız
  TEK önek soyulur (`__foo` → `_foo`). `OUTLINED_FUNCTION_N` ad yazmaz. Klon eki tabana iner (`ad_normal`'in parçası;
  ELF başvuruda tek davranış farkı bu; sayacı ayrı).
- Kanıt satırları (`reference_evidence`) özgün adı korur. Kaynak (b) (`ref_db`) değişmez (bu makinede boş; ölçülemez).
- Bayrak yok (hata onarımı).

## 2. Beklentiler

| | Beklenti | Tür |
|---|---|---|
| B1 | Debian tmux ← sembollü Mac tmux: kodda `_` önekli ve bu yoldan gelen (kanal `birlestirici:bindiff_string_refs`) yanlış ad **100 → 0** | kabul |
| B2 | Aynı hedefte bu yolun koda giden adlarından doğru: **önce 0 → sonra 88–96** (TAHMİN; PK-4b biçim satırı: 100'ün 94'ü doğru işlev, 6'sı harf düzeyinde yanlış; birkaçı öneksiz adla çakışıp birleştiricide düşebilir) | TAHMİN, aralıklı |
| B3 | Kanal dışı adlar: bu yoldan gelmeyen işlev adlarında değişen **0** (adres başına, koddaki ad). Değişen olursa sayı ve sınıfıyla yazılır (olası neden: ikinci yinelemede ad kanallarının girdisi olan işlev adlarının değişmesi) | kabul (0) |
| B4 | Debian htop ← GCC htop 3.5.3: `_` önekli yanlış **14 → 0**; Debian sort ← Homebrew gsort 9.12: **5 → 0**. Doğru: htop 12–14, sort 4–5 (TAHMİN; PK-4 (iii)/(iv): bayrak açıkken bu adreslerin hepsi doğru ada geçmişti) | B4 kabul; doğru TAHMİN |
| B5 | Yeni yazılan adların kesinliği (bu yolun sonraki adları, üç hedef havuzu, örnek düzeyi): Wilson alt **< 0,909** (TAHMİN: 94 / 100 → 0,875; havuz ≈ 113 / 119 → ≈ 0,894). Tutarsa yol ad yazmamalı: öneri yazılır, yol bu pakette kapatılmaz | TAHMİN |
| B6 | Meşru `_` adları: Debian tmux'ta kodda `_` ile başlayıp bu yoldan GELMEYEN tanım adlarının sayısı önce = sonra; birim sınamaları (`_start`, `_init`, `__libc_csu_init`, Mach-O `__foo` → `_foo`) geçer | kabul |
| B7 | Mach-O hedef (S8 mac/tmux ← aynı başvuru): önce bu yolun koda giden adlarının hepsi `_` önekli ve tam eşitlikte yanlış; sonra öneksiz. Doğru sayısı ölçülür (beklenti yazılmadı: keşif) | B7 önek kısmı kabul |
| B8 | Harita ↔ kod uyuşmazlığı (Debian tmux, `out/naming_map.json` ve `out/src/function_index.json` ↔ kod): **3 → 3** (yalnız PK-4b'nin c_namer sınıfı; birleştirici kaynaklı 0) | kabul |
| B9 | Başvurusuz koşuda çıktı bayt eşit: yol `reference_binary` boşken hiç çalışmaz (kod gereği; birim sınaması `normalize_reference_names` / `reference_platform` çağrılırsa patlar). S8'in sekiz ikilisi yeniden koşulursa `naming_map.json` 8 / 8 eşit, `out/` farkı yalnız bilinen koşu bağımlı dosyalar | kabul |
| B10 | Hüküm 6: S8 `ANA/s8_taban_21583a47`'de `son` ↔ `ilk`: ad verilen ve doğru **−13** (TAHMİN 11–15: Debian ikililerinin `entry` / `_FINI_0`'ı), nüfusta doğru **0 fark** | B10 nüfus içi kabul; −13 TAHMİN |

## 3. Mutantlar (≥ 8; `scripts/measurement/mutation_specs_pk4c.json`)

| | Mutant | Öldürmesi beklenen sınama |
|---|---|---|
| m1 | `_config_source`'ta normalleştirme çağrılmaz | Mach-O başvuru koda C adı |
| m2 | başvurunun biçimi hep `BILINMIYOR` | biçim sınaması, Mach-O başvuru |
| m3 | biçim hep Mach-O (ELF başvuruda da soyulur) | ELF `_start` korunur |
| m4 | `ad_normal` yerine yalnız `platform_adi` (klon / `OUTLINED` kuralı yok) | klon, makine dışlayıcısı |
| m5 | boş ad da yazılır (`if not c_name` denetimi gevşek) | makine dışlayıcısı ad yazmaz |
| m6 | bütün baştaki `_`'lar soyulur (`lstrip`) | `__foo` → `_foo` |
| m7 | sözlüğe özgün ad yazılır (normalleştirilmiş değil) | Mach-O başvuru koda C adı |
| m8 | önek sayacı her değişende artar | sayaç sınaması |
| m9 | klon sayacı hiç artmaz | sayaç sınaması |
| m10 | `ayni` / değişti ayrımı ters | sayaç sınaması |
| m11+ | hüküm 6'nın `harita` parametresi (çağıranın öntanımı / seçimi yok sayılır) | hüküm 6 sınamaları |
