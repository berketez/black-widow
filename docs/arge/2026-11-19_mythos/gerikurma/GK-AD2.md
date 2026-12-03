# GK-AD2 — yerel / parametre ad kanallarının isabeti ve kanal uzlaşması (ölçüm) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD2.md`. **Taban:** main `4d3eaf14` (worktree `716ae688`'den `--ff-only`). **Ön kayıt:** `GK-AD2_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD2/`. **Sert son:** 10:45. Başlangıç 09:01; `uptime` 09:03 yük 4,38 / 6,06 / 7,17.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Zemin (Debian 7 + hedef / ek program) | bitti: hedef setinde gerçek 0 / 5; redis derlendi (09:05, DWARF + dSYM + soyulmuş kopya) |
| 2 | Adayların görünürlüğü | bitti: köken kaydı yetiyor (kesik 4 / 24 918); yeniden oynatma gerekmiyor |
| 3 | Ön kayıt | yazıldı |
| 4 | Betik + testler | sürüyor |
| 5 | Debian ölçümü | bekliyor |
| 6 | redis ürün koşusu (`ozet/redis_kos.sh`, Ghidra kuyruğu, `urun-4432fcae`) | 09:0x'te başladı; tahmini bitiş 09:20 |
| 7 | Uzlaşma, ek koşul, sınıflar, hüküm | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Testler (kendi + `test_gk_ad1_kanallar.py`) | bekliyor |
