# PK-5 — build-id ile ayrık hata ayıklama dosyasından ad (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK5.md`. Ajan Opus, 9 Aralık 2026, sert son 14:00.
Worktree dalı `worktree-agent-a2b123bddd2630098`, taban main `0555341b`. Koşu kökü
`~/karadul_olcum/runs/dalga1-2026-11-23/PK5/` (özetler `ozet/`). Ön kayıt `PK-5_on_kayit.md` (commit `86ebbd9f`).

## Kalemler

1. Okuma — bitti (11:25–11:30).
2. Diskte `.debug` envanteri — bitti: 119 dosya, 8 açılmış dbgsym paketi (ön kayıt §1). Keşif bulgusu:
   `DwarfExtractor` dwz'li dosyada adları boş okuyor (cat: adresli DWARF işlevi 0 / 110) → kanal `.symtab`'ı da okur
   (planın 2. adımı).
3. Ön kayıt — `86ebbd9f`.
4. Okuyucu ve sınama — `a603f36a` (`karadul/analyzers/ayrik_debug.py`; saf Python, sınır denetimli ELF okuyucusu).
5. Kanal ve birleştirici — `4c00a735` (K-4 kanalı `dwarf_ayrik`; birleştiricide yalnız `k4_inputs`). Config yaması
   `f625bbe5` (`yamalar/PK5__config.py.patch`; `git apply --check` geçti; yamalı kopyada ETKİSİZ / bayrak takımları
   211 geçti).
6. Mutasyon takımı — `17fe18d5` (ilk 15 mutant 15 öldü); son kodla (`d8b4e8ab`, 17 mutant: m1–m16 + m3b) **17 / 17 öldü** (ayrı kopyada koşuldu: ürün koşuları worktree kodunu yüklerken worktree dosyaları değiştirilmesin; `ozet/mutasyon.log`).
7. Yeniden oynatmada (ölçüm kolu) bulunan iki kusur ve onarımı:
   - `d199a3df`: `c_identifier` baştaki `_` / `__`'yi soyuyordu (`__argmatch_die`, `__eqtf2`,
     `_obstack_begin_worker.isra.0` → 7 yanlış). `_add_resolved`'a `exact_identifier` (öntanım kapalı; öbür K-4
     kanalları aynen), `dwarf_ayrik` açar. Mutant m15.
   - `d8b4e8ab`: Ghidra iki adsız işlevi aynı adla (`thunk_FUN_…`, zstd) adlandırmış; anahtar belirsiz → ad yazılmaz
     (sayaç `belirsiz_anahtar`). Mutant m16.
   - Ölçüm betiğinin kendi kusuru (22 "yanlış"): `thunk_FUN_…` anahtarları adrese çevrilmiyordu; betikte Ghidra
     dizininden ters eşlemeyle onarıldı (ürün kusuru değil).
   - **Ürün kodu `d8b4e8ab`'de donduruldu**; bütün ürün koşuları bu kodla (sonraki commit'ler yalnız belge / ölçüm
     betiği).
8. Ölçüm betiği — `65c43168` (`scripts/arge/kimlik/ayrik_debug_olc.py`).

## Ölçüm kolu (yeniden oynatma, Ghidra'sız; S8 tabanı `ANA/s8_taban_e5205d18`, 7 Debian ikilisi) — DÖNGÜSEL

GT ile aynı kaynak (`.debug`'ın `.symtab`'ı): adres bağlamanın ve boru hattının doğruluğu, kesinlik kanıtı değil.
`ozet/oynat.json` (yalnız sayı, build-id, sha256).

| İkili | aday | doğru | yanlış | kapsam (Ghidra'da adsız ∩ GT, crt / ihraç dışı) | okuma sn |
|---|---|---|---|---|---|
| cat | 102 | 102 | 0 | 98 / 98 | 0,10 |
| sort | 240 | 240 | 0 | 236 / 236 | 0,07 |
| tree | 114 | 114 | 0 | 111 / 111 | 0,05 |
| sqlite3 | 425 | 425 | 0 | 421 / 421 | 0,13 |
| htop | 238 | 238 | 0 | 235 / 235 | 0,16 |
| tmux | 1 916 | 1 916 | 0 | 1 913 / 1 913 | 0,47 |
| zstd | 1 089 | 1 089 | 0 | 1 086 / 1 088 (2 belirsiz anahtar) | 0,89 |
| **toplam** | **4 124** | **4 124** (Wilson alt 0,9991) | **0** | **4 100 / 4 102** (%99,95; alt 0,9982) | |

Onarımdan önceki sayılar (aynı ölçüm, kayıt için): ilk koşu 4 095 / 4 125 (30 "yanlış": 22 ölçüm betiğinin
`thunk_FUN_` kusuru, 7 alt çizgi soyma, 1 belirsiz anahtar); `d199a3df`'ten sonra 4 124 / 4 125.

Yanlış build-id sınaması: her ikiliye bir sonrakinin `.debug`'ı üç düzende (`.build-id/xx/yyyy.debug` yolu,
`<build-id>.debug`, `x.debug`) → **7 / 7 ikilide 0 aday**, durum `hata`, neden `build_id_uyusmuyor`.

DWARF ↔ `.symtab`: DWARF'ın adresli kaydı olan her adreste ad aynı (2 716 / 2 716; çelişki 0); DWARF'ın `.symtab`'a
eklediği adres 0. cat'te (dwz) DWARF adresli kayıt 0.

## Ürün kolu (sürüyor)

Bayrak kapalı = `ANA/s8_taban_e5205d18`; açık = bu dalın ürünü (`d8b4e8ab`), kol `s8_ACIK3` (cat, tree, htop),
ikili başına `karadul.yaml` (`ozet/betik/karadul_acik.yaml`). S8 kapalı kolu `s8_KAPALI` (8 ikili). Eski `s8_ACIK`,
`s8_ACIK2` kolları kod değişmeden önceki / yarıda kesilen koşular (kullanılmaz; kapanışta silinir).
