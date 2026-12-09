# PK-4d — eski `BinaryDiffer` yolu: tohum bağımlılığı, ölçüm aracının öntanımı, eşik altı adın kapısı (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4d.md`. Ajan: Opus 5.5. Başlangıç 2026-12-09 08:34 (taban main
`551be063`, `git merge --ff-only main`; ürün kodu `b1a76c34`). Sert son 11:30; 10:45'ten sonra yeni ölçüm kalemi yok.
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4d/` (özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 (tohum) | sürüyor | — |
| 3 hüküm 2 (`olc()` öntanımı) | bekliyor | — |
| 4 ön kayıt | bekliyor | — |
| 5 hüküm 3 + 4 (kapı, Ghidra adlı işlev) | bekliyor | — |
| 6 ölçüm | "önce" kolu (`urun-b1a76c34`) ve başvuru analizleri 08:36'da kuyruğa girdi | — |
| 7 hüküm 5 | bekliyor | — |
| 8 mutasyon | bekliyor | — |
| 9 tam takım | bekliyor | — |
| 10 kapanış | bekliyor | — |

## Koşu düzeni

- "Önce" kolu `B`: sabit ürün ağacı `~/karadul_olcum/urun-b1a76c34` (main'in ürün kodu). Komut PK-4c'nin
  `kol_kos.sh`'ının aynısı (`ozet/betik/kol_kos.sh`; `reference_binary` + `enable_anchored_reference_matching: false`,
  `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, `ghidra_kuyruk.sh PK4d`).
- Başvurular PK-4c'nin "düz" düzeni (`ozet/betik/basvuru_hazirla.sh`): sembollü Mac tmux 3.8 kalıcı girdi kökünden (bağ),
  GCC htop 3.5.3 ve Homebrew gsort 9.12 `urun-b1a76c34` ile `--stage static` (PK-4c'ninkiler silinmişti).
- Kuyruğa erken girildi (08:36): "önce" kolu kod değişikliğinden bağımsız; ANA'nın S8 koşuları iki yuvayı tutuyor.
