# GK-Z1 — K2'nin bağımsız ölçüm zemini, ilk dilim (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKZ1.md`; bağlayıcı karar A-49 (altı koşul). Sert son 2026-12-02 11:30.

## Künye

- Dal: `worktree-agent-afd802999b3e5f8ec`; taban: `82595172`'den `git merge --ff-only 8f56f93c` (hızlı ileri sarma; HEAD `8f56f93c`). `import karadul` worktree'yi gösteriyor.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKZ1/`.
- Python `/opt/anaconda3/bin/python`; derleyici `/usr/bin/clang` (Apple, arm64 Mach-O).
- Başlangıç 08:20. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. Motor: **GK-E3 öncesi motor** (`oykun.py` taban `8f56f93c` hâliyle içe aktarılır; GK-E3 aynı anda değiştiriyor).
- Yük: 08:23 `uptime` yük ortalaması 8,91 / 5,30 / 5,34 (beş ajan birlikte çalışıyor; bütün süreler "yük altında").

## Sıra 1 — korumalı kabuk sarmalayıcısı (08:24 – 08:32)

Betik: `scripts/arge/gerikurma/zemin_korumali.py` (tek giriş noktası `calistir`).

- **Profil:** `cift_kumesi.korumali(kök)`'ün profili aynen başta; ardından sıkılaştırma (SBPL'de sonraki kural öncekini geçer): `(deny network*)`, `(deny file-write*)` (GK-D profilinde açık kalan `/private/tmp`, `/private/var` dahil her yer), `(allow file-write* (subpath <kök>) + /dev/null, /dev/zero, /dev/random, /dev/urandom, /dev/dtracehelper, /dev/tty, /dev/stdout, /dev/stderr, /dev/fd/*, /dev/ttys*)`, `(deny file-read*)` gizli dizinler (`~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.gnupg`, `~/.codex`, `~/.claude`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.docker`, `~/.kube`).
- **Ortam:** `HOME` = `<kök>/.kabuk/ev` (boş), `TMPDIR` = `<kök>/.kabuk/tmp`, `PATH` = `/usr/bin:/bin:/usr/sbin:/sbin` (conda araçları dışarıda), `LC_ALL=C`; çağrıya özgü ek değişkenler (`CC`, `CFLAGS` …) verilebilir.
- **Süre:** süreç yeni oturumda başlar; süre dolunca (ya da bellek aşılınca, ya da süreç olağan biterken arka planda süreç bıraktıysa) ağaç `SIGKILL` ile öldürülür. Ağaç üç yoldan toplanır: süreç grubu; `libproc` `proc_listchildpids` ile alt ağaç (koşu boyunca 50 ms'de bir yoklanır, görülen her pid tutulur); ortama konan koşu işareti (`GKZ1_KOSU_ISARETI`, `KERN_PROCARGS2` ile okunur: `setsid` + çift `fork` ile yetim kalan süreç de bulunur). Bunlar `ctypes` çağrısıdır, süreç başlatmaz.
- **Bellek:** ağacın yerleşik bellek toplamı (`proc_pidinfo` `PROC_PIDTASKINFO`) 50 ms'de bir; sınırı aşınca ağaç öldürülür. Yumuşak sınırdır: yoklama aralığında aşım olur (sınamada 256 MB sınırda tepe 688 MB görüldü). `RLIMIT_FSIZE` 2 048 MB, `RLIMIT_CORE` 0.
- **Kendi sınaması** (`zemin_korumali.py sina`; kendi yazdığımız C denemesi `DENEME_C`, kabuğun içinde clang ile derlendi): sonuç `GKZ1/ozet/kabuk_sinama.json`.

| Sınama | Sonuç |
|---|---|
| (1) kök dışına yazma | 3 / 3 reddedildi (`errno=1` EPERM; dosya oluşmadı): kökün kardeşi `GKZ1/kabuk_sinama_DISARI_*`, `/private/tmp/…`, `/Users/Shared/…`. Olumlu denetim: kökün içine yazma başarılı. **tuttu** |
| (2) ağ soketi | 127.0.0.1'de bu süreçte dinleyen soket (olumlu denetim: kabuk dışından bağlantı kuruldu); kabuktaki deneme: TCP `connect errno=1`, UDP `sendto errno=1`; dinleyici bağlantı görmedi. Dışarı giden trafik denenmedi (yalnız geri döngü). **tuttu** |
| (3) süre sınırı süreç ağacını öldürür | 2 sn sınır; ağaç 5 süreç (ana, aynı gruptaki çocuk, `setsid`'li çocuk + torunu, çift `fork` ile yetim kalan `setsid`'li torun); 3,27 sn'de 6 pid öldürüldü (ara çocuk dahil), sonra canlı kalan 0. **tuttu** |
| (4) bellek sınırı (ek) | 256 MB sınır, 2 GB isteyen süreç 1,38 sn'de öldürüldü (tepe 688 MB), kalan süreç 0. **tuttu** |

- İlk denemede (4) tutmadı: C denemesindeki `malloc` + `memset` derleyicice silinmişti (sonuç kullanılmıyordu; tepe 1,7 MB). Ayrılan bellek genel bir diziye bağlandı, yeniden koşuldu: dört sınama da tuttu. Sınama koşusu silinmedi, `ozet/kabuk_sinama.json` ikinci koşunun.
- Durağan sınama ve profil testleri: `tests/test_gk_z1_zemin.py` (gerçek program çalıştırmaz): profilde ağ kapalı, genel yazma yasağı kök izninden önce, kök dışı tek yazma izni aygıtlar, gizli dizin okuma yasağı, profil `cift_kumesi.korumali`'den türüyor; sarmalayıcıda tek süreç başlatma noktası `subprocess.Popen(komut_dizisi(...))`, komutun ilk öğesi `SANDBOX_EXEC` sabiti; `cift_kumesi`'den yalnız `korumali` çağrılıyor; ölçüm betiği (yazılınca) `subprocess` / `os.system` / `os.exec*` / `os.spawn*` / `pty` / `multiprocessing` içe aktarmaz, `cift_kumesi`'ni içe aktarmaz, `zemin_korumali`'den yalnız `calistir` / `sina` / `profil` çağırır. 8 geçti, 1 atlandı (ölçüm betiği henüz yok).
