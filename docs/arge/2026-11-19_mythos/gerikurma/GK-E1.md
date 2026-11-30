# GK-E1 — öykünme motorunun ilk dilimi ve küçük sınama (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE1.md`; bağlayıcı tasarım `GK-E_ON_TASARIM.md` §9 (A-47); A-46'nın beş koşulu. Sert son 2026-11-30 13:15.

## Künye

- Dal: `worktree-agent-a37bbb7883d8e0f31`; taban: `98462fd7`'den `git merge --ff-only 748169ab` (hızlı ileri sarma; HEAD `748169ab`).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE1/` (`yoklama/` arayüz yoklaması).
- Python `/opt/anaconda3/bin/python`, pyghidra 3.0.0, JPype 1.6.0; Ghidra `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`.
- Başlangıç 10:45. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Hiçbir nesne ve ikili işlemcide çalıştırılmadı.

## Sıra 1 — öykünücü arayüzü yoklaması (10:46 – 10:51)

Betik: `GKE1/yoklama/yokla.py` (depoda değil; koşu kökünde). Elle yazılmış 4 komut (`add`, `lsl`, `ldr`, `add`) + `ret`, `clang -c` ile kodlandı, baytlar öykünücü belleğine yazıldı; program (Ghidra projesi) YOK.

- **Seçilen arayüz:** `ghidra.pcode.emu.PcodeEmulator(Language, PcodeEmulationCallbacks)` (Emulation modülü; `AbstractPcodeMachine<byte[]>`). Kaynağı (`Emulation-src.zip`) okundu: iş parçacığı `BytesPcodeThread`, yürütücü `PcodeExecutor` P-code işlemlerini tek tek yorumlar ("decode → p-code → executor"); JVM bayt koduna çeviren öykünücü ayrı sınıftır (`ghidra.pcode.emu.jit.JitPcodeEmulator`) ve kullanılmadı. Eski `EmulatorHelper` bir `Program` ister; bu arayüz yalnız dil (`AARCH64:LE:64:v8A`, `SleighLanguage`) ister.
- **Neden bu:** (1) program olmadan çalışıyor; (2) saf yorumlama; (3) `PcodeEmulationCallbacks` arayüzündeki `beforeLoad` / `beforeStore` geri çağrıları her bellek erişiminin adresini işlem yürümeden önce verir: tuzak (boş sayfa, eşlenmemiş adres) ve tembel bellek burada kurulur; (4) `stepInstruction` komut komut ilerler, her komuttan önce kodlamaya bakılabilir.
- **Ölçülen:** sonuç doğru (`x0 = ((5 + 7) << 1) + 0x1122334455667788`); `beforeLoad` geri çağrısı yüklemeyi gördü; geri çağrıda atılan istisna komutu yarıda keser (`x2` değişmedi; ardından `dropInstruction` gerekir); `ret` sonrası sayaç `x30`'a gitti; 9 000 komutluk döngü 1,20 sn (≈ 133 µs / komut, yük altında); öykünücü + iş parçacığı kurulumu ≈ 1,1 ms; yazmaç yazımı ≈ 10 µs; belleğe saklanan değerin bayt dizisi küçük uçlu.
- **Engel ve çözümü:** JPype 1.6'nın vekil nesnesi arayüzün `default` yöntemlerini çağıramıyor (`NoSuchMethodError … invokeSpecial`); arayüzün bütün yöntemleri Python tarafında açıkça yazıldı (`wrapFor` → `PcodeEmulationCallbacks$Wrapper`).
- Hüküm: saf yorumlama çalışıyor → sıra 2'ye geçildi.
