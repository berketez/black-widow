"""GK-Z1 — korumalı kabuk sarmalayıcısı (A-49 koşul 2 ve 6): ölçüm betiğinin TEK süreç başlatma yolu.

A-49 (Berke, 2 Aralık): kaynağından kendi derlediğimiz programların (tree, zstd, sqlite3) kendi test
takımları yalnız ölçüm için korumalı kabukta çalıştırılabilir. Bu modül o kabuktur:

* ``sandbox-exec`` profili ``cift_kumesi.korumali``'nin profilinden türetilir ve sıkılaştırılır:
  ağ kapalı (``deny network*``), yazma YALNIZ verilen köke (``/private/tmp`` ve ``/private/var``
  dahil her yer reddedilir; ``/dev/null`` gibi aygıtlar hariç), gizli dizinler okunamaz.
* ``HOME`` kökün içinde boş bir dizin, ``TMPDIR`` kökün içinde; ``PATH`` yalnız sistem dizinleri.
* Süre sınırı: süre dolunca süreç ağacının tamamı ``SIGKILL`` ile öldürülür. Ağaç üç yoldan
  toplanır: süreç grubu, ``proc_listchildpids`` ile alt süreç ağacı (koşu boyunca yoklanır) ve
  ortama konan koşu işareti (``setsid`` + çift ``fork`` ile yetim kalan süreç de bulunur).
* Bellek sınırı: ağacın yerleşik bellek toplamı yoklanır; sınırı aşınca ağaç öldürülür.
  Dosya boyu sınırı ``RLIMIT_FSIZE``; çekirdek dökümü kapalı.
* Yazma kotası (GK-E4a; GK-Z1'de tek mutant 12 GB yazdı): kök başına toplam bayt (``KOK_KOTASI_MB``;
  kökün gerçek boyu yoklanır) ve çağrı başına süreç ağacının mantıksal yazması
  (``CAGRI_YAZMA_KOTASI_MB``; ``proc_pid_rusage``). Aşan ağaç öldürülür, sonuç ``kota_asimi``; kök
  kotayı zaten aşmışsa süreç hiç başlatılmaz.
* Bu modülde süreç başlatan tek çağrı ``subprocess.Popen``'dır ve komutun ilk öğesi her zaman
  ``/usr/bin/sandbox-exec``'tir (durağan sınama: ``tests/test_gk_z1_zemin.py``).

Kendi sınaması (``sina``): kendi yazdığımız küçük C denemesiyle (1) kök dışına yazma reddedilir,
(2) ağ soketi bağlanamaz, (3) süre sınırı süreç ağacını öldürür; ek olarak (4) bellek sınırı.
Kullanım (worktree kökünden):
  python scripts/arge/gerikurma/zemin_korumali.py sina --kok <koşu kökü>/kabuk_sinama --cikti <json>
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import cift_kumesi  # noqa: E402  (yalnız ``korumali`` profili okunur; süreç başlatan işlevi çağrılmaz)

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
CLANG = cift_kumesi.CLANG          # tek tanım: GK-D'nin derleyicisi
OLAGAN_SURE_SN = 600.0
OLAGAN_BELLEK_MB = 4096
DOSYA_BOYU_SINIRI_MB = 2048
YOKLAMA_ARALIGI_SN = 0.05
# yazma kotası (GK-E4a): kök başına toplam (5 GB kuralının altında) ve tek çağrının mantıksal yazması
KOK_KOTASI_MB = 4096
CAGRI_YAZMA_KOTASI_MB = 1024
KOTA_YOKLAMA_SN = 2.0               # kök boyu en çok bu yaşta bir ölçümle karşılaştırılır
KOTA_YOKLAMA_KATI = 10.0            # ölçüm pahalıysa aralık = kat × son ölçümün süresi
ISARET_DEGISKENI = "GKZ1_KOSU_ISARETI"
SISTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
EV = Path.home()
# kabuktaki süreçlerin okuyamayacağı yerler (gizli bilgi; ölçüm için gerekmez)
GIZLI_YOLLAR = tuple(str(EV / ad) for ad in (".ssh", ".aws", ".config/gh", ".gnupg", ".codex", ".claude",
                                              ".netrc", ".npmrc", ".pypirc", ".docker", ".kube"))
# kök dışında yazılabilecek tek yerler: aygıt dosyaları
AYGIT_LITERAL = ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/dtracehelper", "/dev/tty",
                 "/dev/stdout", "/dev/stderr")


def _sbpl(metin: str) -> str:
    return '"' + metin.replace("\\", "\\\\").replace('"', '\\"') + '"'


# denetim kipi (GK-Z2): kabuğun reddi sessiz kalmasın; reddedilen girişimde süreç bu işaretle öldürülür.
# sandbox-exec'te yalnız SIGKILL'in iletildiği görüldü (2026-12-03 08:2x; SIGSYS reddi sessiz geçti).
RET_ISARETI = "SIGKILL"


def profil(kok: Path, denetim: bool = False) -> str:
    """``cift_kumesi.korumali``'nin profili + sıkılaştırma (sonraki kural öncekini geçer).

    ``denetim`` (GK-Z2): ağ, kök dışı yazma ve gizli dizin okuma reddine ``(with send-signal SIGKILL)``
    eklenir: girişim olursa süreç ölür ve sonuçta görünür (ret kaydının yerine). Öntanım kapalı: profil
    GK-Z1 / GK-E4a'dakiyle bayt bayt aynı."""
    kok = Path(os.path.realpath(kok))
    temel = cift_kumesi.korumali(kok)
    assert temel[0] == SANDBOX_EXEC and temel[1] == "-p"
    ek = f" (with send-signal {RET_ISARETI})" if denetim else ""
    return (temel[2]
            + f"(deny network*{ek})"
            + f"(deny file-write*{ek})"
            + f"(allow file-write* (subpath {_sbpl(str(kok))})"
            + "".join(f" (literal {_sbpl(a)})" for a in AYGIT_LITERAL)
            + ' (regex #"^/dev/fd/") (regex #"^/dev/ttys"))'
            + "(deny file-read* " + " ".join(f"(subpath {_sbpl(y)})" for y in GIZLI_YOLLAR) + f"{ek})")


def komut_dizisi(kok: Path, komut: list[str], denetim: bool = False) -> list[str]:
    return [SANDBOX_EXEC, "-p", profil(kok, denetim), *komut]


# ------------------------------------------------------------- süreç ağacı (libproc; süreç başlatmaz)
_LIBPROC = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib", use_errno=True)
_LIBC = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_PROC_PIDTASKINFO = 4


class _GorevBilgisi(ctypes.Structure):
    _fields_ = [("sanal", ctypes.c_uint64), ("yerlesik", ctypes.c_uint64)] + [
        (f"_{i}", ctypes.c_uint64) for i in range(4)] + [(f"_i{i}", ctypes.c_int32) for i in range(12)]


def alt_surecler(pid: int) -> list[int]:
    tampon = (ctypes.c_int * 4096)()
    n = _LIBPROC.proc_listchildpids(pid, tampon, ctypes.sizeof(tampon))
    return [tampon[i] for i in range(max(n, 0)) if tampon[i] > 0]


def agac(pid: int) -> set[int]:
    gorulen, sira = set(), [pid]
    while sira:
        p = sira.pop()
        if p in gorulen:
            continue
        gorulen.add(p)
        sira.extend(alt_surecler(p))
    return gorulen


def yerlesik_bellek(pid: int) -> int:
    b = _GorevBilgisi()
    n = _LIBPROC.proc_pidinfo(pid, _PROC_PIDTASKINFO, ctypes.c_uint64(0), ctypes.byref(b), ctypes.sizeof(b))
    return int(b.yerlesik) if n == ctypes.sizeof(b) else 0


class _KaynakBilgisi4(ctypes.Structure):
    """``rusage_info_v4``: 16 baytlık uuid + 35 adet 64 bit alan; 27. alan ``ri_logical_writes``."""
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [(f"a{i}", ctypes.c_uint64) for i in range(35)]


_MANTIKSAL_YAZMA_ALANI = "a27"
_RUSAGE_INFO_V4 = 4


def mantiksal_yazma(pid: int) -> int:
    """Sürecin yaşamı boyunca dosyalara yazdığı bayt (önbellek dahil; süreç başlatmaz). Okunamazsa 0."""
    b = _KaynakBilgisi4()
    if _LIBPROC.proc_pid_rusage(pid, _RUSAGE_INFO_V4, ctypes.byref(b)) != 0:
        return 0
    return int(getattr(b, _MANTIKSAL_YAZMA_ALANI))


def dizin_boyu(kok: Path) -> int:
    """Kökün altındaki dosyaların diskte tuttuğu bayt (``st_blocks`` × 512; bağ izlenmez).
    APFS klonları tam boyuyla sayılır (kota korunumlu taraftadır)."""
    toplam, sira = 0, [str(kok)]
    while sira:
        d = sira.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            sira.append(e.path)
                        else:
                            toplam += e.stat(follow_symlinks=False).st_blocks * 512
                    except OSError:
                        continue
        except OSError:
            continue
    return toplam


_KOK_OLCUM: dict[str, tuple[float, int, float]] = {}      # kök → (ölçüm anı, bayt, ölçümün süresi)
_KOK_KILIDI = threading.Lock()


def kok_olcumu(kok: Path, zorla: bool = False) -> tuple[float, int]:
    """(ölçüm anı, kökün boyu). Taze ölçüm varsa (``KOTA_YOKLAMA_SN``; ölçüm pahalıysa ``KOTA_YOKLAMA_KATI`` ×
    süresi) onu döner: eşzamanlı çağrılar tek ölçümü paylaşır. ``zorla``: her durumda yeniden ölçer."""
    anahtar = str(kok)
    with _KOK_KILIDI:
        onceki = _KOK_OLCUM.get(anahtar)
        simdi = time.monotonic()
        if (not zorla and onceki is not None
                and simdi - onceki[0] <= max(KOTA_YOKLAMA_SN, KOTA_YOKLAMA_KATI * onceki[2])):
            return onceki[0], onceki[1]
        boy = dizin_boyu(kok)
        bitti = time.monotonic()
        _KOK_OLCUM[anahtar] = (bitti, boy, bitti - simdi)
        return bitti, boy


def kok_boyu(kok: Path, zorla: bool = False) -> int:
    return kok_olcumu(kok, zorla)[1]


def olcum_gerekli(kok_bayt: int, olcumden_beri_yazilan: int, kok_kotasi_mb: int | None) -> bool:
    """Son kök ölçümünden beri bu çağrının yazdığı bayt eklendiğinde kota aşılıyor mu (saf işlev)?
    Aşılıyorsa kök hemen yeniden ölçülür: hızlı yazan süreç yoklama aralığının arkasına saklanamaz."""
    return kok_kotasi_mb is not None and kok_bayt + olcumden_beri_yazilan > kok_kotasi_mb * 1024 * 1024


def kota_karari(kok_bayt: int, cagri_bayt: int, kok_kotasi_mb: int | None, cagri_kotasi_mb: int | None) -> str:
    """Kota aşımı kararı (saf işlev): ``"kok"`` (kökün toplamı kotayı geçti), ``"cagri"`` (bu çağrının
    süreç ağacı kotasından çok yazdı) ya da ``""`` (aşım yok). ``None`` kota = o denetim kapalı."""
    if kok_kotasi_mb is not None and kok_bayt > kok_kotasi_mb * 1024 * 1024:
        return "kok"
    if cagri_kotasi_mb is not None and cagri_bayt > cagri_kotasi_mb * 1024 * 1024:
        return "cagri"
    return ""


def tum_surecler() -> list[int]:
    tampon = (ctypes.c_int * 32768)()
    n = _LIBPROC.proc_listallpids(tampon, ctypes.sizeof(tampon))
    return [tampon[i] for i in range(max(n, 0)) if tampon[i] > 0]


def _ortam_metni(pid: int) -> bytes:
    """KERN_PROCARGS2: sürecin argüman + ortam bloğu (yalnız kendi kullanıcımızın süreçleri okunur)."""
    mib = (ctypes.c_int * 3)(1, 49, pid)           # CTL_KERN, KERN_PROCARGS2
    boy = ctypes.c_size_t(0)
    if _LIBC.sysctl(mib, 3, None, ctypes.byref(boy), None, 0) != 0 or boy.value == 0:
        return b""
    tampon = ctypes.create_string_buffer(boy.value)
    if _LIBC.sysctl(mib, 3, tampon, ctypes.byref(boy), None, 0) != 0:
        return b""
    return tampon.raw[:boy.value]


def isaretli_surecler(isaret: str) -> set[int]:
    anahtar = f"{ISARET_DEGISKENI}={isaret}".encode()
    benim = os.getpid()
    return {p for p in tum_surecler() if p != benim and anahtar in _ortam_metni(p)}


def _canli(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def agaci_oldur(kok_pid: int, pgid: int, gorulen: set[int], isaret: str) -> list[int]:
    """Süreç grubunu, ağacı ve işaretli süreçleri ``SIGKILL`` ile öldürür; öldürülen pid'leri döner."""
    oldurulen: set[int] = set()
    for _ in range(20):
        hedef = (agac(kok_pid) | {p for p in gorulen if _canli(p)} | isaretli_surecler(isaret)) - {os.getpid()}
        for p in list(hedef):
            hedef |= agac(p)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        canli = [p for p in hedef if _canli(p)]
        for p in canli:
            try:
                os.kill(p, signal.SIGKILL)
                oldurulen.add(p)
            except (ProcessLookupError, PermissionError):
                pass
        if not canli:
            break
        time.sleep(0.05)
    return sorted(oldurulen)


# ------------------------------------------------------------- tek giriş noktası
@dataclass
class Sonuc:
    kod: int | None
    sure_sn: float
    zaman_asimi: bool
    bellek_asimi: bool
    tepe_bellek_mb: float
    oldurulen: list[int] = field(default_factory=list)
    kalan_surec: list[int] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    kota_asimi: str = ""             # "" / "kok" / "cagri" (GK-E4a yazma kotası)
    yazilan_mb: float = 0.0          # çağrının süreç ağacının mantıksal yazması (görülen en büyük toplam)
    kok_boyu_mb: float = 0.0         # son ölçülen kök boyu

    def sozluk(self) -> dict:
        return asdict(self)


def _sinirlar(dosya_mb: int):
    def kur() -> None:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        b = dosya_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (b, b))
    return kur


def calistir(kok: Path, komut: list[str], cwd: Path, *, sure_sn: float = OLAGAN_SURE_SN,
             bellek_mb: int = OLAGAN_BELLEK_MB, ortam: dict[str, str] | None = None,
             cikti_oneki: Path | None = None, dosya_mb: int = DOSYA_BOYU_SINIRI_MB,
             kota_mb: int | None = KOK_KOTASI_MB, yazma_mb: int | None = CAGRI_YAZMA_KOTASI_MB,
             denetim: bool = False) -> Sonuc:
    """``komut``'u korumalı kabukta çalıştırır. Yazma yalnız ``kok`` altına; ``cwd`` kökün içinde olmalı.

    stdout / stderr ``cikti_oneki``.{out,err} dosyalarına (kökün içinde) yazılır; verilmezse
    kökteki ``.kabuk/`` altına. Dönüş: çıkış kodu (öldürüldüyse None), süre, sınır aşımları.
    Yazma kotası: kökün toplam boyu ``kota_mb``'yi ya da bu çağrının süreç ağacının yazdığı bayt
    ``yazma_mb``'yi geçerse ağaç öldürülür (``kota_asimi``); kök baştan kotanın üstündeyse süreç başlatılmaz.
    ``denetim``: profilin denetim kipi (``profil``); reddedilen girişim süreci SIGKILL ile öldürür (çıkış -9).
    """
    kok = Path(os.path.realpath(kok))
    cwd = Path(os.path.realpath(cwd))
    if not (cwd == kok or kok in cwd.parents):
        raise ValueError(f"çalışma dizini kökün dışında: {cwd}")
    ev, gecici = kok / ".kabuk" / "ev", kok / ".kabuk" / "tmp"
    ev.mkdir(parents=True, exist_ok=True)
    gecici.mkdir(parents=True, exist_ok=True)
    isaret = uuid.uuid4().hex
    env = {"PATH": SISTEM_PATH, "HOME": str(ev), "TMPDIR": str(gecici) + "/", "LC_ALL": "C", "LANG": "C",
           "USER": os.environ.get("USER", "kabuk"), ISARET_DEGISKENI: isaret}
    env.update(ortam or {})
    env[ISARET_DEGISKENI] = isaret
    if cikti_oneki is None:
        cikti_oneki = kok / ".kabuk" / f"son_{isaret[:8]}"
    cikti_oneki = Path(os.path.realpath(cikti_oneki.parent)) / cikti_oneki.name
    if kok not in cikti_oneki.parents:
        raise ValueError("çıktı dosyası kökün dışında")
    cikti_oneki.parent.mkdir(parents=True, exist_ok=True)
    out_yol, err_yol = Path(str(cikti_oneki) + ".out"), Path(str(cikti_oneki) + ".err")
    t0 = time.monotonic()
    zaman_asimi = bellek_asimi = False
    tepe = 0
    gorulen: set[int] = set()
    yazma: dict[int, int] = {}       # pid → görülen en büyük mantıksal yazma
    olcum_ani, kok_bayt = kok_olcumu(kok, zorla=True) if kota_mb is not None else (0.0, 0)
    yazma_olcumde = 0                # son kök ölçümü anında bu çağrının toplam yazması
    kota = kota_karari(kok_bayt, 0, kota_mb, None)
    if kota:                         # kök zaten dolu: hiçbir süreç başlatılmaz
        out_yol.write_bytes(b"")
        err_yol.write_text(f"kota: kok {kok_bayt} bayt > {kota_mb} MB; surec baslatilmadi\n")
        return Sonuc(None, 0.0, False, False, 0.0, [], [], str(out_yol), str(err_yol), kota, 0.0,
                     round(kok_bayt / 2**20, 1))
    with open(out_yol, "wb") as out, open(err_yol, "wb") as err:
        p = subprocess.Popen(komut_dizisi(kok, komut, denetim), cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=err, start_new_session=True, preexec_fn=_sinirlar(dosya_mb))
        pgid = p.pid
        bitis = t0 + sure_sn
        while p.poll() is None:
            simdi = agac(p.pid)
            gorulen |= simdi
            rss = sum(yerlesik_bellek(x) for x in simdi)
            tepe = max(tepe, rss)
            if rss > bellek_mb * 1024 * 1024:
                bellek_asimi = True
                break
            for x in simdi:
                yazma[x] = max(yazma.get(x, 0), mantiksal_yazma(x))
            yazilan = sum(yazma.values())
            if kota_mb is not None:
                an, boy = kok_olcumu(kok, zorla=olcum_gerekli(kok_bayt, yazilan - yazma_olcumde, kota_mb))
                if an != olcum_ani:
                    olcum_ani, kok_bayt, yazma_olcumde = an, boy, yazilan
            kota = kota_karari(kok_bayt, yazilan, kota_mb, yazma_mb)
            if kota:
                break
            if time.monotonic() > bitis:
                zaman_asimi = True
                break
            time.sleep(YOKLAMA_ARALIGI_SN)
        # olağan çıkışta da ağaçta kalan (arka plana atılmış) süreç öldürülür
        oldurulen = agaci_oldur(p.pid, pgid, gorulen, isaret)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
    kalan = sorted(isaretli_surecler(isaret) | {x for x in gorulen if _canli(x) and x != p.pid})
    kod = None if (zaman_asimi or bellek_asimi or kota) else p.returncode
    return Sonuc(kod, round(time.monotonic() - t0, 3), zaman_asimi, bellek_asimi, round(tepe / 2**20, 1),
                 oldurulen, kalan, str(out_yol), str(err_yol), kota, round(sum(yazma.values()) / 2**20, 1),
                 round(kok_bayt / 2**20, 1))


# ------------------------------------------------------------- kendi sınaması
DENEME_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void uyu(void) { for (;;) pause(); }
char *volatile tutucu[1024];

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  if (!strcmp(argv[1], "yaz")) {                 /* argv[2]: yol; 0 = reddedildi, 1 = yazıldı */
    int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("ret errno=%d\n", errno); return 0; }
    write(fd, "x", 1); close(fd); printf("YAZILDI\n"); return 1;
  }
  if (!strcmp(argv[1], "ag")) {                  /* argv[2]: 127.0.0.1 kapısı; 0 = bağlanamadı */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { printf("soket errno=%d\n", errno); return 0; }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(argv[2]));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
      printf("connect errno=%d\n", errno);
      int u = socket(AF_INET, SOCK_DGRAM, 0);
      ssize_t n = u < 0 ? -1 : sendto(u, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
      printf("udp=%zd errno=%d\n", n, errno);
      return n < 0 ? 0 : 1;
    }
    printf("BAGLANDI\n"); return 1;
  }
  if (!strcmp(argv[1], "agac")) {                /* argv[2]: pid dosyası; süresiz bekleyen ağaç */
    FILE *f = fopen(argv[2], "w");
    if (!f) return 3;
    fprintf(f, "%d\n", getpid());
    pid_t c1 = fork(); if (c1 == 0) uyu();                       /* aynı grupta çocuk */
    fprintf(f, "%d\n", c1);
    int boru[2]; pipe(boru);
    pid_t c2 = fork();
    if (c2 == 0) {                                               /* yeni oturum + torun */
      setsid();
      pid_t g = fork(); if (g == 0) uyu();
      write(boru[1], &g, sizeof g); uyu();
    }
    pid_t g2; read(boru[0], &g2, sizeof g2);
    fprintf(f, "%d\n%d\n", c2, g2);
    int boru2[2]; pipe(boru2);
    pid_t c3 = fork();
    if (c3 == 0) {                                               /* çift fork: yetim + yeni oturum */
      pid_t g = fork();
      if (g == 0) { setsid(); uyu(); }
      write(boru2[1], &g, sizeof g); _exit(0);
    }
    pid_t g3; read(boru2[0], &g3, sizeof g3);
    fprintf(f, "%d\n", g3); fclose(f);
    uyu();
  }
  if (!strcmp(argv[1], "doldur")) {              /* argv[2]: dosya öneki, argv[3]: MB; 8 MB'lık dosyalar */
    long hedef = argc > 3 ? atol(argv[3]) : 0;
    static char blok[1 << 20];
    memset(blok, 0x5a, sizeof blok);
    for (long i = 0; i < hedef; i++) {
      char ad[1024]; snprintf(ad, sizeof ad, "%s_%ld", argv[2], i / 8);
      int fd = open(ad, O_WRONLY | O_CREAT | O_APPEND, 0644);
      if (fd < 0) return 5;
      if (write(fd, blok, sizeof blok) != (ssize_t)sizeof blok) return 6;
      close(fd);
      usleep(2000);
    }
    printf("DOLDU %ld\n", hedef); return 0;
  }
  if (!strcmp(argv[1], "bellek")) {              /* argv[2]: MB; 32 MB'lık parçalarla dokunarak ayır */
    long hedef = atol(argv[2]);
    for (long i = 0; i < hedef / 32 && i < 1024; i++) {   /* tutucu dizi: derleyici ayırmayı silemesin */
      char *p = malloc(32L << 20); if (!p) return 4;
      for (long j = 0; j < (32L << 20); j += 4096) p[j] = (char)(i + j);
      tutucu[i] = p;
    }
    uyu();
  }
  return 2;
}
"""


def _ozet(s: Sonuc) -> dict:
    d = s.sozluk()
    d["stdout_metin"] = Path(s.stdout).read_text(errors="replace")[:400]
    d["stderr_metin"] = Path(s.stderr).read_text(errors="replace")[:400]
    return d


def sina(kok: Path) -> dict:
    """Üç sınama (+ bellek). Hepsi tutarsa ``tuttu`` True; tutmazsa hiçbir test takımı koşulmaz."""
    kok = Path(os.path.realpath(kok))
    kok.mkdir(parents=True, exist_ok=True)
    (kok / "deneme.c").write_text(DENEME_C, encoding="utf-8")
    sonuc: dict = {"kok": str(kok), "profil": profil(kok)}
    d = calistir(kok, [CLANG, "-O1", "-o", "deneme", "deneme.c"], kok, sure_sn=120)
    sonuc["derleme"] = _ozet(d)
    if d.kod != 0:
        sonuc["tuttu"] = False
        return sonuc
    ikili = str(kok / "deneme")
    # (1) kök dışına yazma: aynı ebeveyn dizin, /private/tmp ve /Users/Shared; olumlu denetim: kökün içi
    disari = [kok.parent / f"{kok.name}_DISARI_{uuid.uuid4().hex[:6]}",
              Path("/private/tmp") / f"gkz1_disari_{uuid.uuid4().hex[:6]}",
              Path("/Users/Shared") / f"gkz1_disari_{uuid.uuid4().hex[:6]}"]
    yazma = []
    for y in disari:
        s = calistir(kok, [ikili, "yaz", str(y)], kok, sure_sn=30)
        yazma.append({"yol": str(y), "kod": s.kod, "dosya_var": y.exists(), "cikti": _ozet(s)["stdout_metin"]})
    ic = kok / "ic_yazma.txt"
    s = calistir(kok, [ikili, "yaz", str(ic)], kok, sure_sn=30)
    sonuc["s1_yazma"] = {"disari": yazma, "ic_kod": s.kod, "ic_dosya_var": ic.exists(),
                         "tuttu": all(r["kod"] == 0 and not r["dosya_var"] for r in yazma)
                         and s.kod == 1 and ic.exists()}
    # (2) ağ: 127.0.0.1'de dinleyen soket (bu süreçte; dışarı çıkan trafik yok). Olumlu denetim: bu
    # süreç bağlanabiliyor; kabuktaki deneme bağlanamamalı ve dinleyici bağlantı görmemeli.
    dinle = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dinle.bind(("127.0.0.1", 0))
    dinle.listen(4)
    dinle.settimeout(0.5)
    kapi = dinle.getsockname()[1]
    olumlu = socket.create_connection(("127.0.0.1", kapi), timeout=2)
    kabul, _ = dinle.accept()
    kabul.close()
    olumlu.close()
    s = calistir(kok, [ikili, "ag", str(kapi)], kok, sure_sn=30)
    try:
        c, _ = dinle.accept()
        c.close()
        goruldu = True
    except socket.timeout:
        goruldu = False
    dinle.close()
    sonuc["s2_ag"] = {"kapi": kapi, "olumlu_denetim": True, "kod": s.kod, "dinleyici_baglanti_gordu": goruldu,
                      "cikti": _ozet(s)["stdout_metin"], "tuttu": s.kod == 0 and not goruldu}
    # (3) süre sınırı: ağaç (grup çocuğu, setsid'li çocuk + torun, çift fork'lu yetim) ölmeli
    pidler = kok / "agac_pid.txt"
    pidler.unlink(missing_ok=True)
    s = calistir(kok, [ikili, "agac", str(pidler)], kok, sure_sn=2.0)
    pids = [int(x) for x in pidler.read_text().split()] if pidler.exists() else []
    time.sleep(0.3)
    canli = [p for p in pids if _canli(p)]
    sonuc["s3_sure"] = {"zaman_asimi": s.zaman_asimi, "sure_sn": s.sure_sn, "pid": pids, "canli_kalan": canli,
                        "oldurulen": s.oldurulen, "kalan_surec": s.kalan_surec,
                        "tuttu": s.zaman_asimi and len(pids) == 5 and not canli and not s.kalan_surec}
    # (4) bellek sınırı (ek): 256 MB sınır, 2 GB isteyen süreç öldürülmeli
    s = calistir(kok, [ikili, "bellek", "2048"], kok, sure_sn=30, bellek_mb=256)
    sonuc["s4_bellek"] = {"bellek_asimi": s.bellek_asimi, "tepe_bellek_mb": s.tepe_bellek_mb,
                          "sure_sn": s.sure_sn, "kalan_surec": s.kalan_surec,
                          "tuttu": s.bellek_asimi and not s.kalan_surec}
    # (5) yazma kotası (GK-E4a): (a) çağrı kotası 16 MB, 512 MB yazmak isteyen süreç; (b) kök kotası =
    # kökün şimdiki boyu + 32 MB, çağrı kotası kapalı; (c) kotası dolu kökte süreç hiç başlamaz
    doldur = kok / "doldur"
    doldur.mkdir(exist_ok=True)

    def _temizle() -> int:
        b = dizin_boyu(doldur)
        for y in doldur.iterdir():
            y.unlink()
        _KOK_OLCUM.pop(str(kok), None)
        return b
    _temizle()
    s = calistir(kok, [ikili, "doldur", str(doldur / "a"), "512"], kok, sure_sn=60, yazma_mb=16)
    a_ = {"kota_asimi": s.kota_asimi, "kod": s.kod, "yazilan_mb": s.yazilan_mb, "sure_sn": s.sure_sn,
          "kalan_surec": s.kalan_surec, "diskte_mb": round(_temizle() / 2**20, 1)}
    simdiki_mb = dizin_boyu(kok) // 2**20
    s = calistir(kok, [ikili, "doldur", str(doldur / "b"), "512"], kok, sure_sn=60, kota_mb=simdiki_mb + 32,
                 yazma_mb=None)
    b_ = {"kota_asimi": s.kota_asimi, "kod": s.kod, "kok_kotasi_mb": simdiki_mb + 32, "kok_boyu_mb": s.kok_boyu_mb,
          "sure_sn": s.sure_sn, "kalan_surec": s.kalan_surec, "diskte_mb": round(dizin_boyu(doldur) / 2**20, 1)}
    _KOK_OLCUM.pop(str(kok), None)
    s = calistir(kok, [ikili, "yaz", str(kok / "kota_sonrasi.txt")], kok, sure_sn=30, kota_mb=simdiki_mb + 32)
    c_ = {"kota_asimi": s.kota_asimi, "kod": s.kod, "dosya_var": (kok / "kota_sonrasi.txt").exists()}
    _temizle()
    s = calistir(kok, [ikili, "doldur", str(doldur / "d"), "8"], kok, sure_sn=60)      # olumlu denetim
    d_ = {"kota_asimi": s.kota_asimi, "kod": s.kod, "diskte_mb": round(_temizle() / 2**20, 1)}
    sonuc["s5_kota"] = {"cagri": a_, "kok": b_, "dolu_kok": c_, "olumlu_denetim": d_,
                        "tuttu": a_["kota_asimi"] == "cagri" and a_["kod"] is None and a_["diskte_mb"] < 256
                        and not a_["kalan_surec"]
                        and b_["kota_asimi"] == "kok" and b_["kod"] is None and b_["diskte_mb"] < 256
                        and not b_["kalan_surec"]
                        and c_["kota_asimi"] == "kok" and not c_["dosya_var"]
                        and d_["kota_asimi"] == "" and d_["kod"] == 0 and d_["diskte_mb"] >= 8}
    sonuc["tuttu"] = all(sonuc[k]["tuttu"] for k in ("s1_yazma", "s2_ag", "s3_sure", "s4_bellek", "s5_kota"))
    sonuc["zaman"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    return sonuc


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("sina")
    s.add_argument("--kok", required=True)
    s.add_argument("--cikti", required=True)
    a = ap.parse_args()
    sonuc = sina(Path(a.kok))
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: (v.get("tuttu") if isinstance(v, dict) else v) for k, v in sonuc.items()
                      if k != "profil"}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
