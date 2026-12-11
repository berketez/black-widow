# B2I2 — ön kayıt (ölçümden ÖNCE; 2026-12-11)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/B2I2.md`. **Ürün kodu:** `f172d2a9` (gövde ayırıcısı `7bdaf793`, belge bloğu `fe6bee3e`, R1 dolgusu `f172d2a9`). **K:** `ANA/s8_taban_0b27481e` (ürün `0b27481e`; B2I'den ÖNCE: köken kaydında `cagri_yerleri` yok, denetlendi). Bu commit'e kadar hiçbir S8 kolu koşulmadı; hüküm 1 (keşif) K üstünde yeniden oynatmadır.

## Hüküm 1 (keşif; kod değişmeden, `b2i_olc.py govde`, K)

Gövde ayırıcısının "tanım" saydığı olaylar, c_namer'ın iki geçişinde (S8, 8 ikili):

| geçiş | dosya | tanım | sahte (çok satırlı çağrı, sonraki satır `;`) | sahte: girintili / diğer | son gövdesi sahte kalan işlev | sahte gerçeğin üstüne yazdı |
|---|---|---|---|---|---|---|
| `src` (Ghidra adlı girdi) | 10 316 | 10 309 | 0 | 0 / 0 | 0 | 0 |
| `src_iter1` (yeniden adlandırılmış girdi) | 492 | **0** | 16 | 0 / 0 | 8 | 0 |

- İkili başına son gövdesi sahte kalan: cat 1, sort 2, tree 0, sqlite3 0, htop 0, debian/tmux 2, zstd 2, mac/tmux 1. Sekizinin de tanım dosyası o geçişte işlenmiyor.
- Ad üreten: **1** — debian/tmux `FUN_00164a80` → `screen_reflow` (`string_context` / `oz_ad`, kanıt sahte gövdedeki dizgi; DWARF ile **yanlış**). Öbür yedisinin (dördü içe aktarılan: `__stack_chk_fail`, `dcgettext`, `__assert_fail`, `__fprintf_chk`) o geçişte genel adı ve yerel kaydı yok. Sahte gövdenin öbür stratejilere (çağrı grafiği / gövde tarayan R2 kanalları) etkisi bu sayımla görülmez: S8 kolunda ölçülecek.
- `govde` kipinde (`imzadan sonraki boş olmayan satır ; ise tanım değil`): sahte 16 → 0, tanım 10 309 → 10 309 (gerçek tanım kaybı 0). Hüküm 1 başka sahte biçim göstermedi: B2I'nin önerdiği kural yeterli.
- **Ek bulgu (ölçüldü, onarılmadı):** `src_iter1`'in 492 girdi dosyasının **492'sinde** gövde ayırıcısı hiçbir tanım bulmuyor: artımlı yineleme yalnız yeniden adlandırılmış işlevlerin dosyalarını işliyor ve imza yeni adı taşıyor; c_namer'ın ad listesi Ghidra adları. Yani ikinci yinelemede gövdeye bakan bütün R2 stratejileri gerçek gövde görmüyor (yalnız sahteleri). Bu paketin kapsamı dışında; ayrı paket önerisi (dosya başlığındaki `// Address:` ile Ghidra adına eşleme).

## Kollar

- **kapalı**: ürün `f172d2a9`, `b2i_kurallari` boş.
- **açık**: `b2i_kurallari: [b2a, b2b, i3]` (iki yama ürünün içinde: R1 dolgusu ve belge bloğu).
- **açık + govde**: `[b2a, b2b, i3, govde]`.

`i1` hiçbir kolda yok (gönderim: dokunma). B2I'nin üçüncü kolu `[b2a, b2b, i1, i3]` + R1 yamasıydı; bu yüzden "B2I'nin sayıları yeniden üretiliyor mu" sorusu `i1` hariç cevaplanır (i1 yalnız genel ad kanalına dokunur).

## Beklentiler (TAHMİN'ler aralıklı; eşik sonradan değişmez)

| No | Ölçü | Beklenti |
|---|---|---|
| Ö1 | kapalı ↔ K: Ghidra JSON, `.c`, ad haritası (`s8_esitlik.py`) | 8 / 8 eşit; c_namer köken kaydında fark yalnız `cagri_yerleri` (B2I'li ürün, beklenen) |
| Ö2 | kapalı → açık, yerel / parametre DIE (Debian 7, gevşek) doğru → yanlış | **0** (kabul: 0 – 2) |
| Ö3 | kapalı → açık doğru → yok (gevşek) | TAHMİN 45 – 70 (B2I: 59) |
| Ö4 | kapalı → açık yanlış → yok (gevşek) | TAHMİN 370 – 450 (B2I: 413) |
| Ö5 | kapalı → açık yanlış → doğru / yok → yanlış | TAHMİN 0 – 3 / 5 – 20 |
| Ö6 | kapalı → açık işlev adı (`out/naming_map.json` mappings) doğru → yok / yanlış → yok / doğru → yanlış | TAHMİN 0 – 1 / 0 – 2 / 0 (B2I'nin 9 / 16'sı i1'dendi) |
| Ö7 | I-3 sayacı (`b2i_olc say` `i3:n`) | kapalı 1 → açık 0 → açık + govde 0 |
| Ö8 | ürün `i3` eleme sayacı (`b2i.sayim` `i3_tanim_islenmiyor:*`) | açık ≥ 1; açık + govde **0** (TAHMİN: govde sahte gövdeyi kaldırınca i3'ün tek örneğinin kanıtı yok) |
| Ö9 | belge bloğundaki `@oneri` satırı (açık kol, S8 `out/src`) | TAHMİN 600 – 800 (B2I: b2a 700 + b2b 85 öneri; işlev başına 24 sınırı); kapalı kolda **0** |
| Ö10 | açık → açık + govde, yerel / parametre DIE doğru → yanlış | **0** (kabul: 0 – 1) |
| Ö11 | açık → açık + govde, DIE değişen (herhangi yön) | TAHMİN 0 – 30 |
| Ö12 | açık → açık + govde, işlev adı değişen (mappings) | TAHMİN 0 – 3; doğru → yanlış 0 |
| Ö13 | K4P (`--hedef urun`) düşen: kapalı → açık, kapalı → açık + govde | **0** ve 0 |
| Ö14 | mutant | ≥ 8, hepsi ölür |
| Ö15 | R1 `r2_onceligi` sayacı (açık, S8 toplam) | TAHMİN 300 – 600 (B2I: R1 eşlenen 1 046 → 613) |
