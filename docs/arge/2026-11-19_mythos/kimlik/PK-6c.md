# PK-6c — platform farklı merdiven (Debian ↔ Mac) ve yapılandırması eşlenmiş LTO deneyi (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK6c.md`. Ajan: Opus 5.5 (orta, yalnız ölçüm; ürün koduna dokunulmaz).
Taban: main `474af60d` (ürün kodu `bf55d3e7`). Başlangıç 2026-12-11 08:05. Sert son 11:30.
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK6c/` (`kosu/` Ghidra koşuları, `derle/` LTO derlemeleri,
`olcum/` d0_olc çıktıları, `ozet/` özetler ve betikler). Ürün ağacı `~/karadul_olcum/urun-0b27481e`, capa kapalı
(`ozet/capa_kapali.yaml`, PK-6b'ninki).
Ön kayıt: `kimlik/PK-6c_on_kayit.md` — **`7f41adac`** (yeni koşulardan önce).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 Okuma, ilerleme dosyası | bitti (08:05–08:09) | `116aed1e` |
| 2 Envanter (hüküm 1) | bitti: 7 program (aşağıda); indirme yok | (bu commit) |
| 3 Ölçüm aracı onarımı (`d0_veri`) | bitti: ek Mac kökleri (`KIMLIK_D0_EK_MAC`), tur 1 Mac öneklerinin kalıcı köke çözümü | `723b7b8d`, `0e6ccfde` |
| 4 LTO derlemeleri (`derle_lto.sh`) | bitti: tree, zstd × GCC 16 / clang × LTO var / yok; LTO'suz kollar V1 ile sha256 eşit | `f057c4df` |
| 5 Küçük sınama (hüküm 2) | bitti: **eşit** (aşağıda) | (bu commit) |
| 6 Gruplar, ön kayıt | bitti | `03dfd1d2`, `7f41adac` |
| 7 Ghidra koşuları (11 iş) | sürüyor (08:17'de başladı) | — |

## Hüküm 1 — envanter (indirme yok; hiçbir ikili çalıştırılmadı)

| Program | Debian 13 ELF (GCC 14.2) | Debian 12 / Ubuntu 24.04 ELF | Mac Mach-O | Sürüm eşit mi (Debian 13 ↔ Mac) | GT |
|---|---|---|---|---|---|
| tree | 2.2.1 | 2.1.0 / 2.1.1 | V1 clang, V1 GCC 16 (2.2.1; Dalga 0, `d0_derle.py`); LTO kolları (bugün) | **eşit** | ELF: dbgsym; Mac: özgün ikilinin `nm`'i (`macho_measure prepare`) |
| zstd | 1.5.7 | 1.5.4 / 1.5.5 | V1 clang, V1 GCC 16 (1.5.7); LTO kolları | **eşit** | aynı |
| sqlite3 | 3.46.1 | 3.40.1 / 3.45.1 | V1 clang, V1 GCC 16 (3.46.1) | **eşit** | aynı |
| redis (cli, benchmark) | 8.0.2 | 7.0.15 / 7.0.15 | V1 clang, V1 GCC 16 (8.0.2) | **eşit** | aynı |
| tmux | 3.5a | 3.3a / 3.4 | Homebrew 3.8 (clang; Cellar ikilisiyle sha256 eşit), GCC 16 3.8 (`kimlik_girdi_v2/gcc`) | farklı | Mac: `workspaces/olcum_mac` ve `kimlik_girdi_v2` GT'si |
| htop | 3.4.1 | 3.2.2 / 3.3.0 | Homebrew 3.5.3 (clang; Cellar ile sha256 eşit), GCC 16 3.5.3 | farklı | aynı |
| coreutils | 9.7 | 9.1 / 9.4 | Homebrew 9.12_1: gcat, gsort, gmktemp (`kimlik_girdi_v2/onarim18`) | farklı | Mac korpus GT'si |

- **A-14'ün program koşulu karşılanabilir: 7 bağımsız program (tmux dışında 6).** Kullanılamayanlar: openssl (Mac
  derlemesi yok, `kimlik_v1`'de kaynağı yok), gnupg (`kimlik_v1`'de kaynak var, Debian ELF koşusu ve tabaka verisi yok;
  bu pakette derlenmedi), `kitaplik/libzstd` (Mac kitaplık derlemesi yok).
- Ghidra koşusu olan Mac derlemeleri: V1'in 10 ikilisi (Dalga 0 `kosu/v1{gcc,clang}`), Homebrew tmux / htop (S8 tabanı
  `runs/urun-onarim-a62f15e/mac`), GCC tmux / htop ve gcat / gsort / gmktemp (`kimlik_girdi_v2`). Debian 13 tarafı
  `runs/urun-onarim-a62f15e/debian` (PK-6b'nin başvuru tarafıyla aynı).
- **Ölçüm aracı kusuru (onarıldı, ayrı commit `0e6ccfde`):** tur 1'in Mac önekleri (`mac`, `macgnu`, `macgcc`,
  `macsym`, `macgnu2`) `veri.py`'de silinmiş araştırma köklerine ve worktree'de olmayan `workspaces/olcum_mac`'e
  bakıyordu; `d0_veri` bu önekleri PK-3'ün kalıcı köküne (`kimlik_veri.spec`) çözüyor. Mac GT kökü ortam değişkeniyle:
  `KARADUL_KIMLIK_MAC_VERI=/Users/apple/Black_Widow/workspaces/olcum_mac`.

## LTO derlemeleri (`scripts/arge/kimlik/derle_lto.sh`, `derle/`)

- Kaynak `~/karadul_olcum/kimlik_v1/x_{tree,libzstd}` (APFS klonu), V1'in bayrakları (`-O2`; tree `-std=c11 -Wall
  -D_DARWIN_C_SOURCE`, zstd `HAVE_ZLIB=1 HAVE_LZMA=0 HAVE_LZ4=0 HAVE_THREAD=1`); `lto` kipinde yalnız `-flto`
  (tree: `CFLAGS` ve `LDFLAGS`; zstd: `CFLAGS`, bağlamaya `FLAGS` ile). Ağ kapalı (`sandbox-exec`); çıktı çalıştırılmadı.
  Derleyiciler Dalga 0'daki gibi: Homebrew GCC 16.2.0, Apple clang 21.0.0 (clang-2100.4.1.1).
- **LTO'suz kollar V1 ile sha256 eşit** (tree clang `0f70137d…`, tree GCC `77441a2e…`, zstd clang `0e38ebef…`, zstd GCC
  `70d025af…`) → LTO'suz kolun Ghidra koşusu V1'inki. LTO kolları: tree clang `8048a37a…`, tree GCC `6bdea079…`, zstd
  clang `ba5f7b14…`, zstd GCC `7c3812c6…`.
- GT işlev sayısı (tree): V1 clang 168 (program 111, soğuk 51, dışlanmış 6), V1 GCC 111, **clang LTO 75**, GCC LTO 111.

## Hüküm 2 — küçük sınama (08:12–08:14; keşif)

- `v1clang/tree`, `v1gcc/tree` bugünkü ürün ağacıyla (`urun-0b27481e`, capa kapalı) yeniden koşuldu (kuyruk beklemesi
  yok; 20 ve 14 sn). V1'in öbür 8 ikilisi ve `tabB12/tree`, `tabB24/tree`, `tabB12/sqlite3` Dalga 0 kökünden APFS
  klonu (`kosu/KLON_DALGA0.txt`).
- `d0_olc.py hepsi --grup surum_esli_platform --etiket kucuk_platform` ve `--grup surum_esli --etiket kucuk_esli`, sonra
  `merdiven_olc.py esitlik` (Dalga 0'ın `yayilim_*.json`'una karşı; `ozet/hukum2_esitlik_*.json`): **iki grupta 40 / 40
  yön × nokta satırı eşit** (aşama × alan).
- Tree çifti, iki yön (`kural`): **ELF ← Mach-O 66 / 0 (nüfus 110), Mach-O ← ELF 66 / 0 (nüfus 111)**; `tutucu_v2`
  69 / 0 ve 69 / 0. Sayılar anlamlı (Mach-O `_` öneki GT'de soyuluyor; eşleşme 0 değil). `surum_esli` tree 82 / 0 iki
  yönde. Ürün ağacı farkı (b6aceb9 → 0b27481e) kimlik ölçümünü değiştirmiyor (tree'de; PK-6b'nin 6e0d919d bulgusuyla
  tutarlı).
- Karar: **devam**; klonlar kullanılabilir.

## Bekleme (08:17)

- Ghidra zinciri A (`ozet/isler_a.txt`, 11 iş, `ozet/kos_a.sh`, günlük `ozet/surucu_a.log`); kuyruk boştu. TAHMİNİ
  bitiş 08:35–09:00 (yük 5–7). Bu arada ek veri gerektirmeyen gruplar ölçülüyor (`platform_urun`, `platform_urun_gcc`,
  `platform_esli_gcc`, `lto_taban`, `lto_esli_gcc_elf`).
