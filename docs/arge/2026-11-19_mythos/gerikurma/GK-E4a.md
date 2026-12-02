# GK-E4a — K2'nin girdi üreteci ve kapsam kapısı (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE4A.md`; ön kayıt `GK-E4a_on_kayit.md`; bağlayıcı kararlar A-46, A-47, A-49. Sert son 2026-12-02 12:45.

## Künye

- Dal `worktree-agent-abe53933373d09c9d`; taban `82595172`'den `git merge --ff-only 9762df07` (hızlı ileri sarma). `import karadul` worktree'yi gösteriyor (betikler worktree kökünden; scratch betiklerde `PYTHONPATH=$PWD`).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE4A/` (tanık üretimi dahil; `GKZ1/` yalnız okundu). Python `/opt/anaconda3/bin/python`; derleyici `/usr/bin/clang`.
- Başlangıç 09:57. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Yük 09:57'de 8,38 / 9,53 / 9,31 (14 çekirdek; bütün süreler "yük altında").

## Sıra 1 — yazma kotası (09:58 – 10:06; commit `970122b8`)

`zemin_korumali.calistir`'a iki kota (aşan süreç ağacı `SIGKILL`; sonuç `kota_asimi` = `kok` / `cagri`):

- **Kök başına toplam** (`KOK_KOTASI_MB` = 4 096; 5 GB kuralının altında): kökün gerçek boyu (`st_blocks`; bağ izlenmez; APFS klonu tam boyuyla sayılır) çağrı başında ve koşu boyunca yoklanır. Ölçüm eşzamanlı çağrılar arasında paylaşılır (en çok 2 sn yaşında; ölçüm pahalıysa 10 × süresi). Hızlı yazan süreç yoklama aralığının arkasına saklanamaz: son ölçümden beri çağrının yazdığı bayt eklenince kota aşılıyorsa kök hemen yeniden ölçülür. Kök baştan kotanın üstündeyse süreç hiç başlatılmaz.
- **Çağrı başına mantıksal yazma** (`CAGRI_YAZMA_KOTASI_MB` = 1 024): süreç ağacının `proc_pid_rusage` (`ri_logical_writes`) toplamı, 50 ms'de bir (`ctypes`; süreç başlatmaz).
- **Kendi sınaması** (`zemin_korumali.py sina`, korumalı kabukta kendi yazdığımız C denemesi; `GKE4A/ozet/kabuk_sinama.json`): beş sınama **5 / 5 tuttu**. Yeni (5): (a) çağrı kotası 16 MB, 512 MB yazmak isteyen süreç 17,2 MB'de öldürüldü (diskte 20 MB); (b) kök kotası = kökün boyu + 32 MB: 34,1 MB'de öldürüldü (diskte 38 MB); (c) kotası dolu kökte süreç başlatılmadı (dosya oluşmadı); (d) olumlu denetim: kota altındaki 8 MB yazıldı. İlk denemede (b) tutmadı (512 MB 1,4 sn'de yazıldı, paylaşılan ölçüm 2 sn'lik aralıkta bayattı): "yazılan bayt eklenince aşılıyorsa hemen ölç" kuralı bunun üstüne eklendi.
- Testler (`tests/test_gk_z1_zemin.py`, 16 → 26; program çalıştırmaz): kota kararı, hızlı yazan, dizin boyu (bağ izlenmez), ölçüm paylaşımı ve zorlama, dolu kökte `Popen` çağrılmaz, öntanımlar 5 GB'ın altında, `kota_asimi` sınıfı, sıkı tanık tanımı, kök dışı silme reddi, koşu kökü `GKZ1` değil.
- Aynı commit'te tanık üretimi için: koşu kökü ortam değişkeninden (`KARADUL_ZEMIN_KOKU`; öntanım `GKE4A/`), **sıkı tanık tanımı** (öldüren kararlı testler üretim sırasında hemen ikinci kez koşar; `iki_kosu`), ara ürün silme (bağlı test ikilileri, test çalışma dizinleri, yaşayan mutantın nesneleri: kökte yalnız tanıkların −O1 / −O2 nesneleri kalır), sqlite3 test dosyası başına dosya boyu sınırı 256 MB, ilk üç dosyanın üçü de zaman aşımıysa kalanı koşulmaz, eşzamanlı iş 3.

## Sıra 2 — geliştirme tanıklarının yeniden üretimi (10:07 – sürüyor)

- **zstd (10:07 – 10:22; 860 sn, 3 işçi, yük 9–12):** kapsam 1 679 işlevin 853'ü, kapsanan + simgeli 482 (GK-Z1: 853 / 482, aynı). 320 işlev: öldü **80**, yaşadı 128, çökme 82, derlenmedi 17, bayt eşit 5, aday yok 8 — **GK-Z1'in sayımıyla birebir** (sınıfı farklı işlev 0 / 320, mutant kimliği farklı 0). Sıkı tanım: 80 / 80 ikinci koşuda aynı testle yine öldü (GK-Z1'in ayrı ikinci koşusunda 1 tanık çökmeye dönmüştü; burada dönmedi).
- **sqlite3 (10:22 – sürüyor):** kapsam 2 011 / 1 444, kapsanan + simgeli 1 183 (GK-Z1: aynı).

(devamı aşağıda eklenecek)
