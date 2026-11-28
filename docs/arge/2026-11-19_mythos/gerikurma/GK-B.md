# GK-B — `types.h` onarımı (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKB.md`; tanım `GERI_KURMA_TASARIM.md` §8.2; koşullar `ORTAK_D1.md` §8.
- Dal: `worktree-agent-ad7db682edfac6d3f`; taban main `8083d079` (ff-only birleştirildi 12:35; `karadul.__file__` worktree'yi gösteriyor).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKB/` (keşif betikleri `kesif/`).
- Sert son: 2026-11-28 15:30.

## Keşif (değişiklikten önce; ön kayıtsız, yalnız yön)

- `include/types.h` tek başına derlenince (S8 8 çıktı + Ollama): cat 164, sort 280, tree 159, sqlite3 295, htop 510, debian/tmux 646, zstd 383, mac/tmux 667, Ollama 2 559 hata (§1.4 ile aynı sayılar).
- Hata kaynakları: Ghidra temel tip adları (`dword`, `qword`, `byte`, `word`, `uint`, `ulong`, `ushort`, …) tanımsız; enum sabitleri enumlar arası çakışıyor (`VAL_0` …) ya da geçersiz (`VAL_-3`); yapı üyelerinde Ghidra'nın kategori yolu (`/wchar.h/_union_27`), typedef gösterimi (`typedef __off_t long`), Mach-O dökümünde ek gösterimler (`char *64`, `dword:8(storage:1,bitOffset:0)`, `(unnamed)`, `IBO64DataType: typedef …`), `.conflict` ekli tip adı; ana makine SDK'sıyla çakışma (`#include <stdint.h>` SDK'nın `__mbstate_t` birliğini çekiyor, hedefin `__mbstate_t` yapısıyla çakışıyor).
- Sorunlu (çakışan / geçersiz) enum sabitlerinden hiçbiri bir `.c` gövdesinde geçmiyor (9 / 9 çıktı; `kesif/enum_kullanim.py`).
- Ollama çalışma alanında `reconstructed/annotated/` yok (blok açıklaması kapalı koşu); kurucunun girdisi o durumda `reconstructed/commented/` (`engineering_annotation.py`: bayrak kapalıyken girdi dizini aynen döner).

## Ön kayıt

- `GK-B_on_kayit.md` — commit: (aşağıda).
