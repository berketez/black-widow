# GK-DÖ1 — tamsayı ↔ işaretçi dönüşümü: sınıflama, kural, küçük uygulama, davranış denetimi (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md`; koşullar `ORTAK_D1.md` §11 (2 Aralık eki, 08:5x güncellemesi). Model: Mythos.
- Dal: `worktree-agent-a8c8c86d6e70b0104`; `git merge --ff-only ff29706c` → `ff29706c` (08:55). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKDO1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_82595172/` (S8; `BITTI` var).
- Başlangıç 08:55; `uptime` 08:55 yük 17,6 / 16,5 / 14,3 (14 çekirdek; altı paket birlikte). Sert son 11:45.
- K2 motoru: taban hâli (**GK-E3 öncesi motor**; `oykun.py` bu dalda değişmedi).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Sınıflama aracı ve tablosu (S8, K4) | bitti (ön kayıt §0) |
| 2 | Ön kayıt | bitti (bu commit) |
| 3 | `donusum.py` + testleri | sürüyor |
| 4 | K5 kolu | sürüyor |
| 5 | cat, tree, S8 (D1, D2, D7) | bekliyor |
| 6 | Ölçüm 2 (D3–D5) ve elle inceleme | bekliyor |
| 7 | Hüküm 7 (D6) | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
| 10 | Öneri | bekliyor |

## Kalem 1 — sınıflama (09:04–09:15)

- K4 bu dalda yeniden ölçüldü (`GKDO1/olcum/K4`; `--is 2`; 09:04–09:06): S8 geçen **1 807** (GK-VT2 ile aynı).
- `donusum_olc.py sinifla`: 22 283 `-Wint-conversion` geçişi, 3 559 dosya; bütün hataları dönüşüm olan dosya 960; kuralın kabul ettiği 958. Tablo ve yöntem ön kayıt §0'da; tam tablo `GKDO1/ozet/sinifla_s8.md`.
- Bulgu: reddedilen sınıflar küçük (R1 63 geçiş / 46 dosya, R2 45 / 27) ve bu dosyaların yalnız 2'si zorla dönüşümle derlenebilir: hüküm 7'nin "≥ 20" örneklemi S8'de doğrudan sağlanamıyor (ön kayıt §2: Z1 hepsi + Z2 eki).
- Not (hook): `check-consistency.sh` `OLLAMA` sabitini `dizin_olc.py`'deki aynı adlı yolla karşılaştırıp her düzenlemede uyarıyor (GK-VT2'nin notuyla aynı; ikisi farklı kavram, dokunulmadı). Aynı nedenle bu paketin sabitleri tekil adlarla yazıldı (`DONUSUM_KURAL_SURUMU`, `DO1_…`).
