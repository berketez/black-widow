# ADK — c_namer'da işlev başına GK-AD1 kapısı (S-2d'nin ad hattı kalemi) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/ADK.md`. **Kurallar:** `ORTAK.md` (2026-12-09). **Taban:** main `ddd6d717` (`--ff-only`; ürün kodu `b1a76c34`). **Dal:** `worktree-agent-a5b2c992fd146f1ad`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/ADK/`. **Sert son:** 11:45 (9 Aralık). Başlangıç 10:04; `uptime` 10:06 yük 7,89 / 8,63 / 9,44; dolu 703,1 GB. `import karadul` → worktree.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1 (önce say) | bitti (keşif; ön kayıt §0) |
| 3 | Ön kayıt | bitti, `25e74c7f` |
| 4 | Kural + sınama | bitti, `234795a0` (23 sınama) |
| 5 | Küçük sınama | bitti: `cat` ürün koşusu + c_namer yeniden oynatması |
| 6 | S8 ölçümü | sürüyor: A5 + kapı (`s8_A5K`, ürün ağacı `urun-234795a0`), 10:13'ten beri; tahmini bitiş 10:35 – 11:00 (kuyruğa bağlı) |
| 7 | Mutasyon | bitti: ADK 12 / 12, GK-AD1 20 / 20 (`ozet/mutasyon.txt`) |
| 8 | Tam takım | — |
| 9 | Kapanış ve temizlik | — |

## Hüküm 1 — önce say (K ↔ A5; kod değişmeden)

Ayrıntı ön kayıt §0'da. Kısaca: K → A5 gevşek doğru → yanlış **17** (12'si daraltılan işlevin kendi parametresinde, A5 kanalı `type_based` 7 / `dataflow` 5), tam **3**. Daraltılan işlev 181 (Debian 7); parametrelerinde A5'te `type_based` 185 + `dataflow` 112 bağ (K'da 0); R1 bağı K 63 → A5 10; R1'in atladığı parametre 56. A5 kolu S2d'nin `s8_A5`'inden (ürün ağacı `urun-b1a76c34`, `acik_donus`), ADK kökünde APFS klonu; sayılar S-2c'ninkilerle birebir.

## Kural (`234795a0`)

`karadul/reconstruction/c_namer.py`:
- `DONUS_DARALTMA_YOLU = ("ghidra_output", "stack_chk_donus.json")` (dosya adı `imza_isleme.DONUS_DARALTMA_RAPORU`; içe aktarılmıyor çünkü `karadul.ghidra` paketi `headless`'ı yüklüyor; eşitliği sınama denetliyor), `DARALTMA_NEDEN_ONEKI = "daralt"`.
- `_adres_anahtari` (onaltılık sayıya çevirip yazar: `0x` / baştaki sıfır / büyük harf farkı yok sayılır), `_daraltilan_islevler(rapor)` (okunamayan / biçimsiz rapor → boş küme, uyarı).
- `analyze`: GK-AD1 kapısının hemen ardından, `_imza_isleme_acik` False ise rapordaki `daralt*` işlevlerin `imza_isleme`'si True (işçi kapısı; `_FunctionInfo` işçiye bu alanla gider), en az biri eşleşirse `_imza_isleme_acik` True (ana süreç kapısı işlev başına alana bakıyor). `_donus_daraltma_islev` sayacı köken kaydına `imza_param_kapi_daraltma` olarak girer (yalnız kapı rapordan açıldıysa).
- Bayrak yok: kural yalnız `acik_donus` koşusunun raporu varken çalışır.

Sınama `tests/test_adk_islev_kapisi.py` (23): sabitlerin `imza_isleme` ile eşitliği ve `NEDEN_DARALT*` önekleri; rapor okuma (neden süzgeci, bozuk rapor, rapor yok, adres biçimleri); uçtan uca işlev başına kapı (daraltılan işlevde kanıt satırı, raporda olup daraltılmayan işlevde ad); rapor yok ↔ daraltılan yok ↔ bozuk rapor çıktıları bayt eşit; `imza_isleme` açıkken daraltma raporu olsun olmasın çıktı bayt eşit; ana süreç kapısı yalnız daraltılan işlevde çevirir; işçi kapısı alanı okur; aynı namer'ın ikinci koşusunda alanlar sıfırlanır. c_namer'ın ilgili sekiz test dosyası 97 geçti.

Bayatlayan mutant: `mutation_specs_gk_ad1.json` `gkad1_islev_bayragi_yok` (`find` "                info.imza_isleme = True" yeni satırın içinde de geçiyordu: 1 → 2 eşleşme). `find` / `replace` önceki satırla tekilleştirildi, niyet aynı. Öbür `c_namer.py` tanımlarında eşleşme sayısı değişmedi (main ↔ dal, bütün `mutation_specs_*.json`).

## Küçük sınama (A-42)

- **Ürün, `cat` (A5 + kapı; `urun-234795a0`, kuyruk 10:12:07–10:12:48, 41 sn, yük 4,4):** köken kaydında `imza_param_kapi_daraltma` **2** (cat'in daraltılan iki işlevi `001041c8`, `00107c60`), kanıt satırlı anahtar 6, yalnız bu iki işlevde; `imza_param_kanit_ana_surec` **0** (işçiler kapıyı uyguladı). Künye: `agac.commit` `234795a0`, `isci_koku.isci` = `urun-234795a0/karadul/__init__.py`, `kirli` boş, `agac_degisti` False. Ad hattı K / A5 / A5K (cat): gevşek 13 / 13 / 13, doğru → yanlış 0; A5 ↔ A5K işlev adı değişen **0**. Cat'te K → A5'te de doğru → yanlış yoktu: küçük sınama düzeneği doğruluyor, etkiyi değil.
- **`kapali` bayt eşitliği, c_namer yeniden oynatması** (`ozet/betikler/cnamer_oynat.py`, `ozet/oynat_K.sh`; Ghidra'sız; aynı girdi — S8 K çalışma alanı — eski ağaç `urun-b1a76c34` ↔ yeni ağaç `urun-234795a0`): **S8'in 8 / 8 ikilisinde fark 0** (dosya: cat 298, sort 627, tree 252, sqlite3 1 146, htop 1 150, Debian tmux 2 590, zstd 1 446, mac/tmux 2 823; `ozet/oynat_K.json`; 10:13–10:17, yük altında 6 – 22). Yeni kodda `kapi_islev` 0, `imza_acik` False. S8 K kökünün 8 / 8 ikilisinde `stack_chk_donus.json` ve `ghidra_imza_isleme.json` YOK (kural girmez).
