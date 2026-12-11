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
| 7 Ghidra koşuları (11 iş) | **bitti (08:16–08:26): 11 / 11 `tamam`** (kuyruk beklemesi yok denecek kadar; ikili başına 14–126 sn) | — |
| 8 Hüküm 3: platform farklı merdiven (6 grup, 27 çift) | bitti | (bu commit) |
| 9 Hüküm 4: LTO deneyi (3 kol) | bitti | (bu commit) |
| 10 Hüküm 5: "aynı sürüm" tanıması (35 çift) | bitti | (bu commit) |
| 11 Hüküm 6: güven satırları (yama + öneri) | bitti: `yamalar/PK6c__naming_labels.py.patch` | `03791ab4` |
| 12 Ölçüm betiği + sınamalar, mutasyon | `platform_merdiven_olc.py`, `tests/test_pk6c_platform.py` 20 geçti; mutant **13 / 13** öldü | `4885002f`, `6600b747` |
| 13 Ek ön kayıt §8 (derleyici ailesi; `platform_d12_gcc`, `platform_u24_gcc`) | bitti: tekrarlandı | `01a294de`, `d022e5c7`, `c083022a` |
| 14 Tam takım | **14 484 geçti / 144 atlandı / 0 kaldı** (`6600b747`, 712 sn, yük 8–10) | — |
| 15 Kapanış, temizlik | bitti: ara ürün silindi, `ozet/` 6,7 MB | (son commit) |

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

## Koşular (08:16–08:26)

- Zincir A (`ozet/isler_a.txt`, 11 iş, `ozet/kos_a.sh`; günlük `ozet/surucu_a.log`, `kos.jsonl`): **11 / 11 `tamam`**,
  `HATA` 0, `ZAMAN_ASIMI` 0. Tabaka ikililerinde girdi sha256'sı künyeyle eşit (6 / 6). Kuyruk beklemesi yok denecek
  kadar (F1 ve B2I2 ile paylaşım), süre kuyruk dahil 14–126 sn; yük 5–9 (yük altında).
- Ölçüm: `ozet/olc.sh <grup> <etiket>` (`d0_olc.py hepsi`, kısmi değil) → `olcum/{yayilim,hata,hukum}_<etiket>.*`;
  özet `platform_merdiven_olc.py havuz | lto | ayni_platform | surum` → `ozet/{havuz,lto,ayni_platform,surum}.json`;
  tablolar `ozet/rapor_tablolar.md` (`ozet/betik/rapor.py`). Etiketler: `son_b0`, `son_d12`, `son_u24`, `son_urun`,
  `son_esli_gcc`, `son_urun_gcc`, `son_lto_{taban,gcc,clang,gcc_elf,esli_gcc_elf}`.
- **Ürün sayısı değil: araştırma betiğiyle (`esle.py` noktaları) ölçüm** (PK-6b ile aynı ölçüt). Denetim: `platform_urun`'un
  Debian tmux ↔ Mac tmux çiftinin `tutucu_v2` aşama sayıları (dizgi 737 / 791, yayılım 1 683 / 1 781) `naming_labels`'ın
  bugünkü `basvuru:*` satırlarıyla (PK-4, `kimlik_olc`) birebir aynı.

## Hüküm 3 — platform farklı merdiven (birincil havuz: B0 + B1 + BU, 20 çift, 7 program)

İleri = **ELF ← Mach-O** (Debian sorgu, Mac başvuru; ürünün asıl kullanımı), geri = **Mach-O ← ELF**. Wilson alt
sınırları 4 basamak (PK-6b'nin `wilson_alt`'ı), sınıflar d0_olc'unki.

| Grup | Basamak | Çift | `kural` iki yön | ELF ← Mach-O alt | Mach-O ← ELF alt | zayıf yön alt | sınıf | kapsam | `tutucu_v2` iki yön | `tutucu_v2` zayıf yön alt |
|---|---|---|---|---|---|---|---|---|---|---|
| `surum_esli_platform` | B0 | 5 | 1 446 / 1 516 = 0,954 | 0,931 | 0,940 | 0,931 | ad yazabilir (A-2) | %36,4 | 1 406 / 1 474 = 0,954 | 0,929 |
| `platform_d12` | B1 | 5 | 1 158 / 1 236 = 0,937 | 0,904 | 0,922 | 0,904 | kanıt satırı | %29,8 | 1 134 / 1 195 = 0,949 | 0,927 |
| `platform_u24` | B1 | 5 | 816 / 886 = 0,921 | 0,871 | 0,901 | 0,871 | kanıt satırı | %27,6 | 835 / 890 = 0,938 | 0,911 |
| `platform_urun` | BU | 5 | 3 107 / 3 328 = 0,934 | 0,917 | 0,923 | 0,917 | ad yazabilir (A-2) | %50,3 | 3 235 / 3 436 = 0,942 | 0,927 |
| basamak B1 | B1 | 10 | 1 974 / 2 122 = 0,930 | 0,903 | 0,919 | 0,903 | kanıt satırı | %28,8 | 1 969 / 2 085 = 0,944 | 0,927 |
| **birincil havuz** | B0+B1+BU | 20 | **6 527 / 6 966 = 0,937** | **0,924** | 0,931 | **0,924** | **ad yazabilir (A-2)** | %38,4 | **6 610 / 6 995 = 0,945** | **0,936** |
| ek: `platform_esli_gcc` | ek | 5 | 2 136 / 2 152 = 0,993 | 0,986 | 0,985 | 0,985 | hat hedefi tuttu | %54,3 | 2 087 / 2 106 = 0,991 | 0,983 |
| ek: `platform_urun_gcc` | ek | 2 | 2 885 / 3 041 = 0,949 | 0,932 | 0,940 | 0,932 | ad yazabilir (A-2) | %57,8 | 3 082 / 3 225 = 0,956 | 0,941 |
| PK-6b aynı platform (`derleyici_surumu`, 38 çift) | — | 38 | 11 090 / 11 497 = 0,965 | — | — | 0,957 | hat hedefi | %60,5 | 11 886 / 12 239 = 0,971 | 0,965 |

Program düzeyi (birincil havuz; zayıf yön Wilson alt):

| Program | `kural` | zayıf yön alt | (a) | `tutucu_v2` | zayıf yön alt | (a) |
|---|---|---|---|---|---|---|
| coreutils (cat, sort, mktemp ↔ Homebrew 9.12) | 316 / 363 = 0,871 | 0,814 | kanıt satırı | 266 / 303 = 0,878 | 0,816 | kanıt satırı |
| htop (3.4.1 ↔ Homebrew 3.5.3) | 515 / 531 = 0,970 | 0,922 | ad yazabilir | 549 / 561 = 0,979 | 0,953 | hat hedefi |
| redis (cli, benchmark; D13 / D12 / U24 ↔ V1 clang) | 1 418 / 1 492 = 0,950 | 0,896 | kanıt satırı | 1 305 / 1 356 = 0,962 | 0,938 | ad yazabilir |
| sqlite3 | 912 / 959 = 0,951 | 0,925 | ad yazabilir | 1 094 / 1 140 = 0,960 | 0,939 | ad yazabilir |
| tmux (3.5a ↔ Homebrew 3.8) | 2 276 / 2 434 = 0,935 | 0,919 | ad yazabilir | 2 420 / 2 572 = 0,941 | 0,926 | ad yazabilir |
| tree | 319 / 321 = 0,994 | 0,966 | hat hedefi | 321 / 323 = 0,994 | 0,966 | hat hedefi |
| zstd | 771 / 866 = 0,890 | 0,838 | kanıt satırı | 655 / 740 = 0,885 | 0,829 | kanıt satırı |

- **Eşik (0,909) üstü program: `kural` 4 / 7** (tree, sqlite3, htop, tmux; altı coreutils, zstd, redis), **`tutucu_v2`
  5 / 7** (redis da üstte). A-14 sıkı (≥ 3 program) ve gevşek (havuzun iki yönü ≥ 0,909, 7 program) **iki noktada da
  sağlanıyor.** Aynı platform (PK-6b): `kural` 5 / 8, `tutucu_v2` 6 / 8.
- **Yön:** ELF ← Mach-O her basamakta zayıf yön (havuz 0,924 ↔ 0,931); kesinlik farkı 1 puandan az (0,934 ↔ 0,939).
- **Basamak:** B0 (sürüm eşli) 0,954 > BU 0,934 > B1 0,930. Sürüm farkı kesinliği ~2 puan düşürüyor; B1'in içinde U24
  (GCC 13, çoğu LTO) D12'den düşük (0,921 ↔ 0,937).
- **Tek taraflı yanlış payı (`kural`): birincil 203 / 439 = %46** (B0 %30, D12 %33, U24 %34, BU **%60**: ürün
  çiftlerinde (tmux 3.5a ↔ 3.8 vb.) yanlışların çoğu bir tarafta olmayan işlev → sürüm farkının imzası).
- **Aynı platform kıyası (T7; `ozet/ayni_platform.json`):** B1'in 10 sorgu ikilisi, başvuru macOS clang (bu paket) ↔
  Debian 13 GCC 14 (PK-6b, aynı kaynak sürümü): `kural` **1 974 / 2 122 = 0,930 ↔ 3 237 / 3 334 = 0,971; fark −0,041
  [−0,053, −0,029]** (Newcombe; D12 −0,042 [−0,058, −0,028], U24 −0,035 [−0,057, −0,014]); kapsam %28,8 ↔ %59,7. Program:
  redis 0,965 ↔ 0,994 (D12), sqlite3 0,923 ↔ 0,985, zstd 0,887 ↔ 0,973, ama tree 1,000 ↔ 0,972 (tree'de Mac başvuru daha
  kesin, kapsam düşük).
- **Ana bulgu (ön kayıtta yok; ölçüm sonrası gözlem): kesinliği düşüren platform değil derleyici ailesi.** Aynı sürüm ve
  aynı platform farkıyla (Debian 13 ELF ↔ Mac Mach-O) başvuru GCC 16 iken 2 136 / 2 152 = **0,993** (zayıf yön alt 0,985,
  4 / 4 program eşik üstü), clang iken 1 446 / 1 516 = **0,954** (0,931, 2 / 4). Aynı platformda (Mac ↔ Mac) GCC ↔ clang
  (`surum_esli`, Dalga 0) 0,969. Ürün çiftlerinde de yön aynı ama küçük: Debian tmux + htop ← Mac GCC 16 başvuru
  2 885 / 3 041 = 0,949, ← Homebrew clang 2 791 / 2 965 = 0,941 (başvuru sürümü iki derlemede aynı: tmux 3.8, htop
  3.5.3; tmux 0,940 ↔ 0,935, htop 0,989 ↔ 0,970). Yani bu veride "ELF ↔ Mach-O" ayrımının kendisi yaklaşık 1 puan,
  "GCC ↔ clang" sürüm eşliyken 3–4 puan, sürüm farklıyken ~1 puan.

### Ek ön kayıt §8 — derleyici ailesi sınaması (`d022e5c7`; 08:35, `ozet/derleyici_ailesi.json`)

B1'in aynı 10 sorgusu (Debian 12 / Ubuntu 24.04), başvuru macOS **GCC 16** (`platform_d12_gcc`, `platform_u24_gcc`;
yeni Ghidra koşusu yok), `kural`, iki yön havuzu:

| Başvuru (aynı kaynak sürümü: Debian 13) | doğru / ad | kesinlik | zayıf yön alt | fark (GCC − öbürü) [%95] |
|---|---|---|---|---|
| macOS GCC 16 (V1) | 2 821 / 2 948 | **0,957** | 0,944 | — |
| macOS clang (V1; hüküm 3'ün B1'i) | 1 974 / 2 122 | 0,930 | 0,903 | **+0,027 [+0,014, +0,040]** |
| Debian 13 GCC 14 ELF (PK-6b) | 3 237 / 3 334 | 0,971 | 0,959 | −0,014 [−0,023, −0,005] |

- Program (GCC ↔ clang başvuru, fark): **zstd 0,941 ↔ 0,859 (+0,083 [+0,049, +0,119])**, sqlite3 0,976 ↔ 0,936
  (+0,040 [+0,017, +0,065]), redis 0,955 ↔ 0,953 (+0,002, ayrılamadı), tree 0,974 ↔ 0,989 (−0,016, ayrılamadı). Zayıf yön
  alt GCC başvuruda 4 / 4 program eşik üstü (zstd 0,910 sınırda), clang başvuruda 1 / 4 (tree).
- Beklentiler: **G1 tuttu** (0,957 ∈ 0,945–0,985), **G2 tuttu** (+0,027, aralık 0'ı dışlıyor, +0,015…+0,055 içinde),
  **G3 tuttu** (−0,014 ∈ ±0,02; aralık 0'ı dışlıyor: platformun kendi payı ~1,4 puan), **G4 tuttu** (zstd en çok kazanan).
  Hüküm: **derleyici ailesi gözlemi sürüm farklı 10 çiftte tekrarlandı** (aynı sorgu ikilileri; tam bağımsız değil).
- Keşif (ön kayıtsız): ürün başvurunun derleyici ailesini ikiliden doğrudan okuyabilir mi? Mach-O'da `LC_BUILD_VERSION`
  yalnız bağlayıcıyı (araç 3 = ld) taşıyor, derleyiciyi taşımıyor (V1 GCC / clang tree, Homebrew tmux, GCC tmux); soyulmuş
  ikilinin dizgilerinde "GCC" / "clang" izi yok. Debian ELF'te `.comment` soyulmuş (PK-6b: derleyici build-id → dbgsym ile
  okundu). Yani ayırt etmek için kod deseni sınıflayıcısı gerekir (ölçülmedi).

## Hüküm 4 — yapılandırması eşlenmiş LTO deneyi (aynı kaynak / sürüm / derleyici; tek fark `-flto`)

`ozet/lto.json`; `kural`, iki yön havuzu; fark = kol − taban, Newcombe %95 aralığı. Kollar ve taban aynı başvuru
ikilisini paylaşır (bağımsız değil; aralık yaklaşık).

| Kol (LTO tarafı ↔ başvuru) | kol | taban (LTO yok) | fark [%95] | hüküm | kapsam farkı | program (zayıf yön alt: kol ↔ taban) |
|---|---|---|---|---|---|---|
| GCC 16 -flto ↔ V1 clang (`lto_gcc` − `lto_taban`) | 757 / 801 = 0,945 | 902 / 928 = 0,972 | **−0,027 [−0,047, −0,008]** | LTO kesinliği düşürüyor | −6,0 puan | tree 0,951 ↔ 0,955 (fark 0 [−0,025, +0,023], ayrılamadı); **zstd 0,895 ↔ 0,940** (−0,033 [−0,058, −0,011]) |
| clang -flto ↔ V1 GCC 16 (`lto_clang` − `lto_taban`) | 386 / 436 = 0,885 | 902 / 928 = 0,972 | **−0,087 [−0,121, −0,057]** | LTO kesinliği düşürüyor | −18,0 puan | **tree 0,812 ↔ 0,955** (−0,080 [−0,150, −0,035]); **zstd 0,814 ↔ 0,940** (−0,091 [−0,132, −0,056]) |
| ek, platform farklı: Debian 13 ↔ GCC 16 -flto (`lto_gcc_elf` − `lto_esli_gcc_elf`) | 726 / 733 = 0,990 | 880 / 880 = 1,000 | **−0,010 [−0,020, −0,003]** | LTO kesinliği düşürüyor | −6,5 puan | tree 0,949 ↔ 0,951 (ayrılamadı); zstd 0,964 ↔ 0,990 (−0,012 [−0,024, −0,004]) |

- `tutucu_v2`: GCC LTO −0,041 [−0,062, −0,022], clang LTO −0,082 [−0,112, −0,055], ELF ↔ GCC LTO −0,011 [−0,024, +0,0001]
  (ayrılamadı).
- GT işlev sayısı LTO'da düşüyor (tree clang 168 → 75; GCC 111 → 111): clang'ın LTO'su birimler arası satır içi almayla
  işlevleri yok ediyor; kapsam düşüşünün büyüğü buradan.
- **PK-6b'nin sorusu ("eşik altı programların ortak özelliği LTO mu?"):** LTO tek başına kesinliği ölçülebilir biçimde
  düşürüyor (üç kolda da aralık 0'ın altında), ama büyüklüğü derleyiciye bağlı: GCC LTO'su 1–3 puan, clang LTO'su ~9 puan.
  PK-6b'nin Ubuntu (GCC 13 LTO) birimlerine en yakın kol olan Debian 13 GCC ↔ GCC LTO'da düşüş 1 puan ve iki program da
  eşiğin üstünde kalıyor; Ubuntu'nun tree (0,801) ve zstd (0,844) düşüşü bunun çok üstünde → **LTO katkı veriyor ama
  PK-6b'nin eşik altı birimlerini tek başına açıklamıyor** (sürüm farkı + GCC 13 ↔ 14 + LTO birlikte; ayrılmadı).
  Zstd, GCC LTO ↔ clang başvuruda eşiğin altına iniyor (0,895): LTO, derleyici ailesi farkıyla birleşince eşik altı yapıyor.

## Hüküm 5 — "aynı sürüm" tanıması (ürünün `surum.surum_etiketi`'si; `ozet/surum.json`)

Çift başına ürünün PK-4 köken etiketi (`surum_etiketi(hedef static, hedef ikili, başvuru static, başvuru ikili)`:
Ghidra dökümü + bayt, program adı = dosya adı) ↔ GT sürüm eşitliği. 11 grubun 37 satırı, **35 tekil çift**, 41 ikili.

| GT ↓ / ürün hükmü → | `ayni` | `farkli` | `bilinmiyor` |
|---|---|---|---|
| sürüm eşit (18 çift) | **14** | 0 | 4 |
| sürüm farklı (17 çift) | 0 | **12** | 5 |

- **Yanlış hüküm 0 / 35; okunan 26 / 35 çift, 26'sı doğru.** İkili düzeyinde 41'in 30'u okundu, yanlış okuma 0.
  Okunamayanlar: sqlite3 (Debian 13 / 12 / Ubuntu ve iki Mac derlemesi), redis-cli (aynı) ve Homebrew tmux 3.8
  (Debian tmux 3.5a okunuyor). redis-benchmark okunuyor. PK-6b'de de sqlite3, redis-cli ve tmux okunamıyordu.
- Aynı sürümde `ayni` %78 (14 / 18), farklıda `farkli` %71 (12 / 17). Okunduğunda ürün aynı / farklı sürümü bu 35 çiftte
  hatasız ayırıyor.
- **Uyarı (açılma kararı için):** `ayni` hükmü kanalı `basvuru_esli:*` satırlarına (0,996 / 0,988; Mac GCC ↔ clang
  tmux'tan) taşıyabilir. Platform farklı ve sürüm eşli çiftin ölçülen kesinliği clang başvuruyla 0,954 (zayıf yön alt
  0,931; B0), GCC başvuruyla 0,993: `ayni` hükmü platform farklı çiftte `basvuru_esli` satırını haklı çıkarmıyor
  (clang başvuruda 4 puan fazla güven yazılır).

## Hüküm 6 — güven satırları

**Aynı platform (yama: `docs/arge/2026-11-23_dalga1/yamalar/PK6c__naming_labels.py.patch`, `03791ab4`; uygulanmadı).**
Kaynak PK-6b (`ozet/guven.json`, `kimlik/PK-6b.md` hüküm 5): ELF ↔ ELF, Debian 12 / Ubuntu 24.04 ↔ Debian 13, 8 program,
`tutucu_v2`, aşama kırılımı, iki yön havuzu; alt sınır `baglama.wilson` (3 basamak). Yamanın sınaması bu iki satırı arar:

| Satır | doğru / ad | Wilson alt | A-14 |
|---|---|---|---|
| `basvuru_ayni_platform:dizgi` | 4 316 / 4 419 | 0,972 | gevşek ve sıkı (6 / 8) |
| `basvuru_ayni_platform:yayilim` | 7 570 / 7 820 | 0,964 | gevşek ve sıkı (6 / 8) |

- Yama `naming_labels.py`'ye iki satır + `MEASURED_REFERENCE_SAME_PLATFORM_{SOURCE,CHANNELS}` ekler, var olan `basvuru:*`
  ve `basvuru_esli:*` satırlarını DEĞİŞTİRMEZ (yorumda `basvuru:*` "platform farklı" diye işaretlenir); `tests/
  test_p12a_on_ad_guveni.py`'ye tablo eşitliği ve belge sınaması. **Kanal bu satırları bugün okumaz**
  (`kanal.YONTEM_KANALI` platform ilişkisini ayırmıyor): satırların kullanılması için kanalın hedef ↔ başvuru biçimini
  (ELF / Mach-O) okuyup `basvuru_ayni_platform:*`'ı seçmesi gerekir (ayrı küçük kanal yaması; bu pakette yazılmadı).

**Platform farklı (öneri tablosu; birincil havuz, 7 program, `tutucu_v2` = PK-4 öntanımı):**

| Satır | bugünkü (tmux) | önerilen (7 program) | iki yön alt | zayıf yön alt | A-14 gevşek | A-14 sıkı (program zayıf yön alt ≥ 0,909) |
|---|---|---|---|---|---|---|
| `basvuru:dizgi` | 737 / 791 (0,912) | 2 115 / 2 206 | **0,950** | 0,940 | sağlıyor | **sağlıyor, sınırda: 3 / 7** (tree 0,962, sqlite3 0,956, redis 0,910; altı tmux 0,901, zstd 0,886, htop 0,858, coreutils 0,719) |
| `basvuru:yayilim` | 1 683 / 1 781 (0,933) | 4 495 / 4 789 | **0,931** | 0,928 | sağlıyor | **sağlıyor: 5 / 7** (htop 0,951, redis 0,936, tmux 0,928, tree 0,917, sqlite3 0,914; altı coreutils 0,798, zstd 0,789) |

- `kural` noktasında dizgi aynı; yayılım 4 412 / 4 760 (alt 0,919; sıkı 2 / 7: **sağlamıyor**).
- Öneri: `basvuru:dizgi` → (2 115, 2 206, 0,950), `basvuru:yayilim` → (4 495, 4 789, 0,931); kaynak bu belge +
  `ozet/havuz.json`. İkisi de eşiğin üstünde → kanalın karar kuralı (aşama alt ≥ 0,909 → ad) değişmez; yazılan güven
  dizgide yükselir (0,912 → 0,950), yayılımda azalır (0,933 → 0,931). Dizginin sıkı okuması sınırda (3 / 7; tmux
  0,901 ile eşiğin hemen altında): tek program değişse A-14 sıkı düşer.

## Bayrağın (`enable_anchored_reference_matching`) açılması için kalanlar (öneri; karar ana oturumun ve Berke'nin)

1. **A-14 platform farklı kullanımda sağlandı** (7 program; havuz zayıf yön alt `kural` 0,924, `tutucu_v2` 0,936; sıkı
   4 / 7 ve 5 / 7). PK-4.md'nin engeli (2) ("güven satırları tek programdan") için veri artık var: yukarıdaki öneri.
2. **Ama 7 programın 2–3'ünde (coreutils, zstd; `kural`'da redis) kanal ölçülmüş satırdan kötü ad yazar** ve ürün bu
   programları önceden bilemiyor. Ayırt ettirebilecek görünen sinyal **hedef ↔ başvuru derleyici ailesi** (aynı sürümde
   GCC başvuru 0,993 / clang 0,954; sürüm farklı 10 çiftte +2,7 puan, ek ön kayıtla tekrarlandı) ve LTO (clang LTO'lu
   tarafta −9 puan); sürüm uzaklığı değil (PK-6b). Ürün derleyici ailesini ikiliden doğrudan okuyamıyor (Mach-O
   `LC_BUILD_VERSION` yalnız ld; ELF `.comment` soyulmuş): ayrım için kod deseni sınıflayıcısı ya da analistin bildirimi
   gerekir. Açılmadan önce "aynı aile" / "farklı aile" satırları ayrı ölçülüp `naming_labels`'a ayrılabilir.
3. **Sürüm etiketi** okunduğunda hatasız (0 / 35), ama `ayni` hükmüyle `basvuru_esli:*` satırına geçmek platform farklı
   clang başvuruda güveni ~4 puan fazla yazar: `basvuru_esli` satırı platform farklı için yeniden ölçülmeli (B0 clang
   1 406 / 1 474 = 0,954, GCC 2 087 / 2 106 = 0,991) ya da `esli` yalnız aynı platformda uygulanmalı.
4. PK-4.md'nin öbür kalemleri (`yontem_kapisi` yaması, `urun_olc`'un son yineleme haritası, `out/naming_map.json`) bu
   pakette denetlenmedi.
5. Öntanım önerim: **bayrak kapalı kalsın**; önce (a) güven satırlarının yeni değerleri ve aynı platform yaması, (b)
   derleyici ailesi satırı (ya da en azından clang başvuru için ayrı satır) ana oturumca karara bağlansın.

## Ön kayıt dökümü (`7f41adac`)

| # | Beklenti (TAHMİN) | Sonuç |
|---|---|---|
| T1 | birincil `kural` 0,920–0,955; aynı platformdan (0,965) düşük | 0,937, **tuttu** |
| T2 | zayıf yön alt 0,900–0,945; hat hedefi değil | 0,924 "ad yazabilir", **tuttu** |
| T3 | eşik üstü 2–5 / 7; A-14 gevşek tutar (sıkı yarı yarıya) | 4 / 7; gevşek ve sıkı sağlandı, **tuttu** |
| T4 | `tutucu_v2` `kural`'dan en çok 1 puan farklı | 0,945 (+0,8), **tuttu** |
| T5 | yön farkı ≤ 3 puan | 0,5 puan, **tuttu** (zayıf yön her basamakta ELF ← Mach-O) |
| T6 | B1 < B0, fark 0–5 puan; BU 0,90–0,95 | B1 0,930 (−2,4), BU 0,934, **tuttu** |
| T7 | aynı sorgular, Mac clang başvuru Debian 13'ten 1–6 puan düşük | −4,1 [−5,3, −2,9], **tuttu** |
| T8 | `platform_esli_gcc` B0'dan 0–3 puan yüksek | +3,9 puan (0,993): **tutmadı** (yön tuttu, büyüklük aralığın üstünde) |
| T9 | tek taraflı pay %25–55 | %46, **tuttu** |
| L1 | GCC LTO farkı −0,06 … +0,01, negatif | −0,027 [−0,047, −0,008], **tuttu** |
| L2 | clang LTO −0,10 … +0,01, GCC'den büyük düşüş | −0,087 [−0,121, −0,057], **tuttu** |
| L3 | en az bir kolda (havuz) "ayrılamadı" | üç kolun üçünde aralık 0'ın altında: **tutmadı** (yalnız program düzeyinde tree ayrılamadı) |
| L4 | kapsam iki kolda düşer, clang'da 10+ puan | −6,0 ve −18,0 puan, **tuttu** |
| L5 | LTO tek başına tree / zstd'nin en çok 1'ini eşik altına indirir | GCC kolu 1 / 2 (zstd) ve ELF kolu 0 / 2 tuttu; clang kolu 2 / 2: **kısmen** |
| S1 | yanlış hüküm 0–1 | 0 / 35, **tuttu** |
| S2 | sürüm eşlide `ayni` %20–50 | %78: **tutmadı** (yüksek) |
| S3 | sürüm farklıda `farkli` %20–50 | %71: **tutmadı** (yüksek) |
| §5 | dizgi sıkı 3–6 / 7; yayılım 2–5 / 7 | 3 / 7 ve 5 / 7, **tuttu** (dizgi sınırda) |
| §6 | ≥ 6 mutant, hepsi ölür | 13 / 13, **tuttu** |
| G1 (§8, `d022e5c7`) | B1 sorguları ← macOS GCC 16: 0,945–0,985, clang'dan yüksek | 0,957, **tuttu** |
| G2 | GCC − clang farkı pozitif, aralık 0'ı dışlar (+0,015 … +0,055) | +0,027 [+0,014, +0,040], **tuttu** |
| G3 | GCC Mac başvuru ↔ Debian 13 (PK-6b) farkı ±0,02 içinde | −0,014 [−0,023, −0,005], **tuttu** |
| G4 | zstd en çok kazanan | +0,083, **tuttu** |

## Sınamalar, mutasyon, yama doğrulaması

- `tests/test_pk6c_platform.py` **20 sınama** (Newcombe yayın örneği ve simetri, Wilson ↔ ürün, LTO hükmü, zayıf yön,
  özet / sınıf, yön, program anahtarı sorgu tarafından, eşik eşitliği, toplama, tek taraflı payda, sürüm karışıklığı,
  sentetik `havuz` ve `lto`, `KIMLIK_D0_EK_MAC` ayrıştırma / çakışma / çözüm, kalıcı Mac önekleri, PK-6c grupları, yamanın
  sayıları + `git apply --check`). `tests/test_kimlik_ciftler.py` 14, `tests/test_pk6b_merdiven.py` geçti.
- Mutasyon `scripts/measurement/mutation_specs_pk6c.json`: **13 / 13 öldü**, `git diff` temiz. Eski tanımlar:
  `mutation_specs_kimlik_ciftler.json` 3 / 3 öldü; `mutation_specs_pk3.json`'ın `kimlik_ciftler.py`'ye bakan tek
  mutantının `find` metni tekil (değişmedi).
- **Yamalı kopyada doğrulama** (`git archive HEAD` → koşu kökünde `yama_dogrula/`, `patch -p1`; worktree'ye UYGULANMADI):
  `test_p12a_on_ad_guveni.py` 5 / 5 (yeni `test_ayni_platform_satirlari_belgeyle_ayni_ve_esik_ustu` dahil),
  `test_pk4_basvuru_kanali.py`, `test_pk1_basvuru_yontem_kapisi.py`, `test_pk6c_platform.py`: 75 geçti / 1 atlandı (kopyada
  `.git` yok: `git apply --check` adımı atlandı). Yamalı kopyada üç mutant (dizgi alt sınırı, yayılım paydası, kaynak
  belge yolu) **3 / 3 öldü**.

## Sapmalar

- **Ölçüm aracı onarımı (ayrı commit `0e6ccfde`):** tur 1'in Mac önekleri silinmiş köklere bakıyordu; `d0_veri`
  bunları kalıcı köke çözüyor (dosyalar sha256 eşit kopyalar). Ölçüm davranışı değişmedi; onarımsız platform farklı
  ürün çiftleri ölçülemiyordu.
- **Klonlar:** V1'in tree dışı 8 ikilisi ve `tabB12/tree`, `tabB24/tree`, `tabB12/sqlite3` Dalga 0 kökünden APFS klonu
  (ürün b6aceb9). Dayanak: küçük sınama (40 / 40 satır eşit) ve PK-6b hüküm 1. Yeni 11 koşu `urun-0b27481e` ile.
- **Ön kayıttan önce bilinen sonuç:** Dalga 0'ın `surum_esli_platform` sayısı (B0) ve küçük sınamanın tree satırı
  ön kayıttan önce biliniyordu (keşif diye yazıldı). Öbür beş grup ve LTO kolları ön kayıttan sonra ölçüldü.
- **Ön kayıtta olmayan çözümleme:** derleyici ailesi karşılaştırması (B0 ↔ `platform_esli_gcc`, ürün çiftlerinde GCC ↔
  Homebrew) ölçüm sonrası gözlem; `platform_esli_gcc` ek satır olarak ön kayıtlıydı (T8), "ana bulgu" yorumu değil.
- `redis-benchmark` tabaka çiftleri (D12, U24) de koşuldu (ön kayıt §7'de vardı).
- gnupg kullanılmadı (Debian ELF koşusu yok; derlemek bu paketin kapsamını aşardı).

## Riskler

- Ölçüm araştırma betiğiyle (`esle.py` noktaları; d0_olc), ürünün kanal çıktısıyla değil. PK-4'te ikisi ±%5 içinde
  tutmuştu (H2); `platform_urun`'un tmux sayıları `naming_labels`'ın PK-4 satırlarıyla birebir aynı.
- V1 Mac derlemeleri bizim derlememiz (Debian kaynağı + Debian yamaları, `-O2`); Homebrew'un gerçek yapılandırması
  (ör. `-O3`, LTO) yalnız tmux / htop / coreutils'te. Program sayısı 7 ama coreutils (3 ikili, gnulib) ve redis (2 ikili)
  havuzlanmış; tree'nin n'i küçük.
- "Derleyici ailesi" bulgusu ölçüm sonrası ve sürüm eşli 4 programdan; ürün çiftlerinde etki küçük (~1 puan).
  Doğrulanmadan bayrak ölçütü yapılmamalı.
- LTO deneyi macOS'ta, 2 programla; GCC'nin Darwin LTO'su Linux'takinden (Ubuntu) farklı olabilir. Kol ve taban aynı
  başvuruyu paylaşıyor (Newcombe bağımsızlık varsayar; aralık yaklaşık).
- Sürüm tanıma 35 çiftte hatasız ama sqlite3, redis-cli ve Homebrew tmux okunamıyor: ürün bu programlarda `bilinmiyor`
  diyor (sessiz yanlış yok).

## Tam takım (yamasız; worktree; veri bağı yok)

- `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, commit `6600b747`, 08:28:40–08:40:34 (712 sn; yük
  8,7 → 10,3 / 14 çekirdek, F1 ve B2I2 yanında; yük altında): **14 484 geçti / 144 atlandı / 0 kaldı** (161 seçim dışı).
  Günlük `ozet/tam_takim.log`. Taban (`bf55d3e7`, ana oturum, veri bağlı) 14 565 / 78 / 0: atlanan farkı bu worktree'de
  `scripts/node_modules` ve `vendor` bağlarının olmamasından (node / vendor sınamaları atlanır ya da toplanmaz; ORTAK §2);
  bu paketin değişikliği yalnız araştırma betikleri, yeni grup tanımları ve yeni sınama dosyası (ayrıca sayılmadı).
- Tam takımdan sonra değişen kod: `kimlik_ciftler.py` (iki ek grup, `01a294de`). `tests/test_kimlik_ciftler.py`,
  `tests/test_pk6c_platform.py`, `tests/test_pk6b_merdiven.py` yeniden koşuldu (76 geçti); mutasyon yeniden koşuldu
  (pk6c 13 / 13, kimlik_ciftler 3 / 3; `git diff` temiz).

## Disk ve ayak izi

- Disk (Volume Used; ortak makine, F1 ve B2I2 de yazıyor): başlangıç 716,9 GB (08:10), koşular bitince 720,3 GB
  (08:28), ara ürün silinmeden hemen önce 720,5 GB, silindikten sonra 719,6 GB (08:38).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/PK6c/`: `kosu/` (13 yeni Ghidra koşusu + 11 Dalga 0 klonu; `du`
  1,3 GB, klonlar APFS paylaşımlı), `derle/` (LTO / LTO'suz derleme ağaçları ve ikilileri, 70 MB), `yama_dogrula/`
  (yamalı `git archive` kopyası, 74 MB), `yama_kopya/` (yama üretim kopyası), `gt_indir/` (bağlar) **silindi** (08:38, tek
  deneme, `rm -rf`, çıkış 0). Silmeden önce künyeler `ozet/kunye/` altına alındı (koşu kayıtları, `BITTI`, derleme
  künyeleri, `korpus.json`, derleme günlükleri, klon notu).
- Kalan yalnız `ozet/` (**6,7 MB**): `olcum/` (d0_olc çıktıları; yalnız sayı), `havuz.json`, `lto.json`,
  `ayni_platform.json`, `surum.json`, `derleyici_ailesi.json`, `hukum2_esitlik_*.json`, `rapor_tablolar.md`, iş listeleri,
  sürücü / ölçüm günlükleri, `kos.jsonl`, `agac_kunyesi.json`, `capa_kapali.yaml`, betikler (`kos_a.sh`, `olc.sh`,
  `betik/rapor.py`, `betik/derleyici_ailesi.py`), tam takım günlüğü. Not: `olc.sh` / `kos_a.sh` `kosu/` olmadan yeniden
  koşulamaz (Ghidra koşuları ve `derle_lto.sh` ile yeniden üretilir).
- Ürün ağacı açılmadı (var olan `~/karadul_olcum/urun-0b27481e`). Worktree'de veri bağı kurulmadı.

## Bekleme (08:17; geçmiş kayıt — koşular 08:26'da bitti)

- Ghidra zinciri A (`ozet/isler_a.txt`, 11 iş, `ozet/kos_a.sh`, günlük `ozet/surucu_a.log`); kuyruk boştu. TAHMİNİ
  bitiş 08:35–09:00 (yük 5–7). Bu arada ek veri gerektirmeyen gruplar ölçülüyor (`platform_urun`, `platform_urun_gcc`,
  `platform_esli_gcc`, `lto_taban`, `lto_esli_gcc_elf`).

## PAKET BİTTİ
