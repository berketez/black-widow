# GK-E3 — K2'de dönmez çağrı ve bellek tuzağı kuralları (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE3.md`; ortak kurallar `ORTAK_D1.md` §11. Sert son 2026-12-02 11:00. İki kural da kabul yönlü (A-48): ön kayıt `GK-E3_on_kayit.md` + N1. K2 damga yazmaz (A-47); `fark_yok` bir kanıt satırıdır, "eşdeğer" demek DEĞİLDİR.

## Künye

- Dal: `worktree-agent-a96a8b024b7353ffa`; taban `82595172`'den `git merge --ff-only dd2dda14` (HEAD `dd2dda14`). `karadul.__file__` worktree'nin kodu.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE3/`. Python `/opt/anaconda3/bin/python`; `PYTHONDONTWRITEBYTECODE=1`. Öykünme koşuları Ghidra kuyruğundan (`GKE3 …`).
- Başlangıç 08:09. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. **Hiçbir ikili ya da nesne işlemcide çalıştırılmadı:** özgün ikili ve aday nesneler yalnız okundu (`objdump -d` dahil), işlevler yalnız `PcodeEmulator`'da yorumlandı.

## Sıra 1 — 32 `fark_var`'ın elle incelemesi (08:10 – 08:30)

Araç `GKE3/incele/incele3.py` (koşu kökünde), çıktı `GKE3/incele/incele3.txt` (Ghidra kuyruğu `GKE3 incele3`, rc 0). Düzeltilmiş sayım ve çift listesi ön kayıtta (`GK-E3_on_kayit.md` §1).

- **Düzeltme:** GK-E2'nin kalıpla "tuzak sınıfı" dediği 8 çiftin 3'ü (mac `FUN_100071694`, debian/tmux `FUN_0019b9d0`, `FUN_001abea0`) gerçek fark: önsöz `DAT_X`'i `undefined1[]` bildiriyor, aday işaretçinin kendi baytını, özgün gösterdiği int'i okuyor; yol ayrışıyor, tuzak belirti. Gerçek fark 7 → **10**, tuzak sınıfı 10 → **7**, dönmez 15 (doğrulandı; 12'si son sözcük `bl X` + argümanlar eşit, 1'i `bl abort` + kullanılmayan `x3` farklı, 1'i gövde ortasında belgeli `__assert_fail`, 1'i gövde ortasında yerel `fail`).
- Bu düzeltme bellek tuzağı kuralına **okuma kümesi koşulunu** ekletti (ön kayıt §2.3): brifteki metin ("tuzağa kadarki gözlenebilir olaylar eşit") bu üç çiftin karşı örnek girdisini de kapatırdı (iki tarafın da tuzaktan önce olayı yok).
