# GK-V0 — veri bölümlerinin taşınması: tasarım turu + küçük sınama (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKV0.md`; koşullar `ORTAK_D1.md` §10–§12, `ORTAK_D0.md`.
- Dal: `worktree-agent-aac12d3a1bc34ab00`; `git merge --ff-only 5d88c026` → `5d88c026` (08:53). `import karadul` worktree'yi gösteriyor.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKV0/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_716ae688/` (8 ikili; `BITTI` var). Özgün ikili her çalışma alanında `raw/` altında.
- Başlangıç 08:53; sert son 11:00. Ürün kodu yazılmadı; var olan hiçbir dosya değişmedi.
- Asıl çıktı: `GK-V0_VERI_TASARIM.md`. Ön kayıt: `GK-V0_on_kayit.md`.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Envanter (S8) | bitti (09:02; aşağıda) |
| 3 | Tasarım soruları, ilk taslak | ön kayıt §1'de (temsil kararı) |
| 4 | Küçük sınamanın ön kaydı | sırada |
| 5 | Yoklama betiği + `cat` sınaması | betik yazıldı; `uret` / `dogrula` henüz KOŞULMADI |
| 6 | Tasarım, doğrulayıcı, dilim planı, iki gönderim taslağı | sırada |
| 7 | Testler | sırada |

## Kalem 1 — okuma (özet)

- Bugünkü çıktı veri taşımıyor: önsöz `DAT_…` adlarını bildiriyor (`bildirim.py`), tanım yok. GK-H0: derlenen 1 807 birimde çözülmeyen 653 adın 183'ü adresli veri adı.
- Veri dökümü (`static/ghidra_data.json`, GK-VT1) ad, adres, ilk öğenin boyu, tip, blok adı ve başvuru sayısı veriyor. Bayt, nesne sınırı, yeniden yerleştirme kaydı ve bölüm çizelgesi vermiyor.
- K2 bugün veriyi ÖZGÜN ikiliden okuyor: `yerlestir.UrunCozucu` adayın `DAT_…` başvurusunu özgün adrese çözüyor (`kk.addan_adres`), baytları `goruntu.Goruntu` veriyor. Yani adayın kendi veri nesnesi bugün hiç sınanmıyor (aday veri tanımı da taşımıyor).
- Makinede ELF bağlayıcısı yok (GK-H0); `lief` 0.17.6 kurulu; `/usr/bin/{nm,ld,otool,objdump}` var, `llvm-readelf` yok.

## Kalem 2 — envanter (S8; 09:01–09:02, yük 5,85 / 6,99 / 7,62; ≈ 8 sn)

Komut: `python -m scripts.arge.gerikurma.veri_tasima_yokla envanter --s8-taban ANA/s8_taban_716ae688 --cikti GKV0/ozet`. Çıktı `ozet/envanter.json`, okunur özet `ozet/envanter_tablo.txt`. Adlar decompile metninden (ürün çıktısı `out/src/src/**/*.c`, yorumlar atılarak); bölüm ve yeniden yerleştirme kayıtları özgün ikiliden `lief` ile; döküm `static/ghidra_data.json`.

Tablolar ve yorum tasarım belgesi §1'de. Başlıca sayılar: koddaki adresli veri adı 2 476 (2 455 ayrı adres); dökümde tipi `tanimsiz` olan 1 651, `isaretci` 627, dökümde hiç olmayan 172; özgün ikililerde yeniden yerleştirme yuvası 14 771, desteklenmeyen tür 0.
