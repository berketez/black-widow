#!/usr/bin/env python3
"""GK-KT2: temel kitaplık işlevleri (``memcpy``, ``strlen``, ``bzero`` …) ve ``__stack_chk_guard`` satırları.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKKT2.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-KT2_on_kayit.md``.

Ölçüm kolları ``scripts/arge/gerikurma/urun_onsoz_olc.py``'dendir (K4, K5; ``--s8-taban``); bu betik o
dosyayı YALNIZ içe aktarır. Hata dökümü kolların ``dosyalar.jsonl``'ünden okunur: her hatanın satırı
birimin (K5'te dönüşümlü gölge kopyanın) metninde açılır, o satırda geçen içe aktarılan işlev adları hatanın
"bağlı olduğu" adlardır (çağrı biçimi ``ad(`` önce; yoksa satırda geçen ad).

Alt komutlar (girdi kökleri salt okunur; çıktı ``--cikti`` altında):

* ``envanter --s8-taban <T> --olcum <K4/K5 kökü> --cikti <C>``: (a) içe aktarılan işlev adları: kaç
  ikilide, bildirimin bugünkü kaynağı (tablo / Ghidra imzası / ``imza_bilinmiyor`` / çelişki …), çağrı
  çifti ve çağrı yeri sayısı, o ada bağlı hata (satır; herhangi hata ve ilk hata dosyası, K4 ve K5 ayrı);
  (b) tabloda OLMAYAN adlardan katalogda (ISO C / POSIX / BSD kılavuzu) belgeli olanlar, hata sayısına göre;
  (c) ``__stack_chk_guard`` / ``__stack_chk_fail`` satırlarının sınıfları, Mach-O ve ELF ayrı.
* ``kiyas --once <kök> --sonra <kök> --cikti <C>``: K4 ve K5 önce → sonra; yeni geçen ve düşen dosyalar;
  düşen dosyaların ilk yeni hatasının sınıfı (hüküm 3: "yanlış çağrıyı derleyici yakaladı" mı).
* ``arite --s8-taban <T> --cikti <C>``: tablo imzalı adların çağrı yerlerinde argüman sayısı ↔ belgeli
  sayı (uyumlu / eksik / fazla / değişken argümanlıda sabit parametreden az); bildirimin kaynağına göre.
* ``capraz --s8-taban <T> --cikti <C>``: tablo kaydı ↔ Ghidra'nın tip arşivinden gelen taslak imzası (parametre
  sayısı, ``void`` dönüş, taslak tanımında ``...``); bağımsız kaynakla olgu denetimi.
* ``urun --s8-taban <T> --k4 <K4 kökü> --cikti <C>``: ürünün geri kurma adımı (``birim.yaz``; bayrak
  ``analysis.geri_kurma=onsoz``'un yazdığı ağaç) tabanın APFS klonunda Ghidra'sız yeniden oynatılır;
  ürünün ``compile_commands.json`` komutları ``-fsyntax-only`` ile koşulur; geçen küme K4'le dosya dosya
  ve önsözler bayt bayt karşılaştırılır (GK-M1'in ölçüm yolu).

Hiçbir hedef ikili çalıştırılmaz; derleyici yalnız ``-fsyntax-only``.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import imza_tablosu as I  # noqa: E402

_UOO = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gk_kt2_uoo", _UOO)
U = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = U
assert _spec.loader is not None
_spec.loader.exec_module(U)
B = U.B
D = U.D

S8 = U.S8_ANAHTARLARI
TASLAK_DIZINI = "src/import_thunks/"
IS_SAYISI = 4                      # gönderim: eşzamanlı clang en çok 4
_AD_RE = re.compile(r"[A-Za-z_]\w*")
#: ``__stack_chk_guard``'ın koddaki her yazımı (ELF ``___stack_chk_guard``, Mach-O yuva ``PTR____stack_chk_guard_…``).
GUARD_RE = re.compile(r"\w*__stack_chk_guard\w*")
FAIL_RE = re.compile(r"(?<![\w])_*_stack_chk_fail\s*\(")


# ---------------------------------------------------------------------------
# Belge kataloğu (b): tabloda olmayan adların hangi belgede imzalı olduğu (yalnız sınıflama içindir;
# kaydın kendisi tabloya ``imza_tablosu.py``'de yazılır). Bölüm numaraları ISO/IEC 9899:2011'den.
# ---------------------------------------------------------------------------
ISO_STRING = {"memcpy": "7.24.2.1", "memmove": "7.24.2.2", "strcpy": "7.24.2.3", "strncpy": "7.24.2.4",
              "strcat": "7.24.3.1", "strncat": "7.24.3.2", "memcmp": "7.24.4.1", "strcmp": "7.24.4.2",
              "strcoll": "7.24.4.3", "strncmp": "7.24.4.4", "strxfrm": "7.24.4.5", "memchr": "7.24.5.1",
              "strchr": "7.24.5.2", "strcspn": "7.24.5.3", "strpbrk": "7.24.5.4", "strrchr": "7.24.5.5",
              "strspn": "7.24.5.6", "strstr": "7.24.5.7", "strtok": "7.24.5.8", "memset": "7.24.6.1",
              "strerror": "7.24.6.2", "strlen": "7.24.6.3"}
ISO_STDLIB = {"atof": "7.22.1.1", "atoi": "7.22.1.2", "atol": "7.22.1.2", "atoll": "7.22.1.2",
              "strtod": "7.22.1.3", "strtof": "7.22.1.3", "strtold": "7.22.1.3", "strtol": "7.22.1.4",
              "strtoll": "7.22.1.4", "strtoul": "7.22.1.4", "strtoull": "7.22.1.4", "rand": "7.22.2.1",
              "srand": "7.22.2.2", "calloc": "7.22.3.2", "free": "7.22.3.3", "malloc": "7.22.3.4",
              "realloc": "7.22.3.5", "atexit": "7.22.4.2", "getenv": "7.22.4.6", "system": "7.22.4.8",
              "bsearch": "7.22.5.1", "qsort": "7.22.5.2", "abs": "7.22.6.1", "labs": "7.22.6.1",
              "llabs": "7.22.6.1", "mblen": "7.22.7.1", "mbtowc": "7.22.7.2", "wctomb": "7.22.7.3",
              "mbstowcs": "7.22.8.1", "wcstombs": "7.22.8.2"}
ISO_STDIO = {"remove": "7.21.4.1", "rename": "7.21.4.2", "tmpfile": "7.21.4.3", "fclose": "7.21.5.1",
             "fflush": "7.21.5.2", "fopen": "7.21.5.3", "freopen": "7.21.5.4", "setbuf": "7.21.5.5",
             "setvbuf": "7.21.5.6", "fprintf": "7.21.6.1", "fscanf": "7.21.6.2", "printf": "7.21.6.3",
             "scanf": "7.21.6.4", "snprintf": "7.21.6.5", "sprintf": "7.21.6.6", "sscanf": "7.21.6.7",
             "vfprintf": "7.21.6.8", "vprintf": "7.21.6.10", "vsnprintf": "7.21.6.12",
             "vsprintf": "7.21.6.13", "fgetc": "7.21.7.1", "fgets": "7.21.7.2", "fputc": "7.21.7.3",
             "fputs": "7.21.7.4", "getc": "7.21.7.5", "getchar": "7.21.7.6", "putc": "7.21.7.7",
             "putchar": "7.21.7.8", "puts": "7.21.7.9", "ungetc": "7.21.7.10", "fread": "7.21.8.1",
             "fwrite": "7.21.8.2", "fseek": "7.21.9.2", "ftell": "7.21.9.4", "rewind": "7.21.9.5",
             "clearerr": "7.21.10.1", "feof": "7.21.10.2", "ferror": "7.21.10.3", "perror": "7.21.10.4"}
ISO_CTYPE = {"isalnum": "7.4.1.1", "isalpha": "7.4.1.2", "isblank": "7.4.1.3", "iscntrl": "7.4.1.4",
             "isdigit": "7.4.1.5", "isgraph": "7.4.1.6", "islower": "7.4.1.7", "isprint": "7.4.1.8",
             "ispunct": "7.4.1.9", "isspace": "7.4.1.10", "isupper": "7.4.1.11", "isxdigit": "7.4.1.12",
             "tolower": "7.4.2.1", "toupper": "7.4.2.2"}
ISO_TIME = {"clock": "7.27.2.1", "difftime": "7.27.2.2", "mktime": "7.27.2.3", "time": "7.27.2.4",
            "asctime": "7.27.3.1", "ctime": "7.27.3.2", "gmtime": "7.27.3.3", "localtime": "7.27.3.4",
            "strftime": "7.27.3.5"}
ISO_SIGNAL = {"signal": "7.14.1.1", "raise": "7.14.2.1"}
POSIX_ADLAR = frozenset({
    "open", "close", "read", "write", "lseek", "unlink", "rmdir", "mkdir", "chdir", "getcwd", "dup", "dup2",
    "pipe", "fork", "execvp", "execv", "execl", "execlp", "execve", "waitpid", "wait", "kill", "getpid",
    "getppid", "getuid", "geteuid", "getgid", "getegid", "isatty", "fileno", "fdopen", "strdup", "strndup",
    "strnlen", "stpcpy", "getline", "getdelim", "strcasecmp", "strncasecmp", "fstat", "stat", "lstat",
    "fcntl", "access", "chmod", "fchmod", "chown", "fchown", "umask", "readlink", "symlink", "link",
    "rename", "sigaction", "sigemptyset", "sigaddset", "sigprocmask", "sigfillset", "sigdelset", "alarm",
    "sleep", "usleep", "nanosleep", "gettimeofday", "localtime_r", "gmtime_r", "strerror_r", "mkstemp",
    "mkdtemp", "setenv", "unsetenv", "putenv", "realpath", "opendir", "readdir", "closedir", "socket",
    "bind", "listen", "accept", "connect", "send", "recv", "sendto", "recvfrom", "setsockopt",
    "getsockopt", "shutdown", "select", "pselect", "getopt", "setsid", "setpgid", "tcgetattr",
    "tcsetattr", "ttyname", "uname", "sysconf", "pathconf", "fsync", "ftruncate", "truncate", "pread",
    "pwrite", "readv", "writev", "mmap", "munmap", "mprotect", "openat", "fstatat", "unlinkat",
    "mkdirat", "fdopendir", "dirfd", "posix_memalign", "strsignal", "strtok_r", "wcwidth", "wcslen",
    "iconv", "iconv_open", "iconv_close", "getpwuid_r", "getgrgid_r", "pthread_create", "pthread_join",
    "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_self", "fputs_unlocked", "fwrite_unlocked",
    "getc_unlocked", "putc_unlocked", "flockfile", "funlockfile", "clock_gettime", "times",
    "getrlimit", "setrlimit", "getrusage", "execvpe", "freeaddrinfo", "getaddrinfo", "gai_strerror",
})
BSD_ADLAR = frozenset({"bzero", "explicit_bzero", "arc4random", "arc4random_buf", "arc4random_uniform",
                       "strsep", "getprogname", "setprogname", "reallocf", "fgetln", "memset_s", "strmode"})


def katalog(ad: str) -> str | None:
    """Adın imzasının yazılı olduğu belge sınıfı (yalnız sınıflama); yoksa None."""
    for tablo, et in ((ISO_STRING, "iso_string"), (ISO_STDLIB, "iso_stdlib"), (ISO_STDIO, "iso_stdio"),
                      (ISO_CTYPE, "iso_ctype"), (ISO_TIME, "iso_time"), (ISO_SIGNAL, "iso_signal")):
        if ad in tablo:
            return et
    if ad in POSIX_ADLAR:
        return "posix"
    if ad in BSD_ADLAR:
        return "bsd"
    return None


# ---------------------------------------------------------------------------
# Ortak okuyucular
# ---------------------------------------------------------------------------
def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _yaz(cikti: Path, ad: str, veri) -> Path:
    cikti.mkdir(parents=True, exist_ok=True)
    yol = cikti / ad
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=False), encoding="utf-8")
    return yol


def kunye() -> dict:
    def git(*a):
        return subprocess.run(["git", "-C", str(DEPO), *a], capture_output=True, text=True).stdout.strip()
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "git_head": git("rev-parse", "HEAD"),
            "git_temiz": git("status", "--porcelain") == "", "imza_tablosu_sha256": _sha(Path(I.__file__).read_bytes()),
            "tablo_kayit": len(I.TABLO), "uptime": subprocess.run(["uptime"], capture_output=True,
                                                                     text=True).stdout.strip()}


def ithal_adlar(g, evren) -> dict[str, str]:
    """Koddaki ad → C adı; yalnız içe aktarılan (``symbols.json`` ``U``) ve evrende işlev olan adlar."""
    _, semboller = U._dokumler(g)
    bicim_ = U.bicim(g)
    sonuc: dict[str, str] = {}
    for s in semboller:
        if not isinstance(s, dict) or s.get("type") != "U":
            continue
        ad = str(s.get("name") or "")
        adaylar = [ad]
        if bicim_ == I.BICIM_MACHO and ad.startswith("_"):
            adaylar.append(ad[1:])
        for a in adaylar:
            if a in evren.islevler:
                c = I.c_adi(a, bicim_) if a == ad else a
                if c:
                    sonuc[a] = c
    return sonuc


def satir_adlari(satir: str, adlar) -> list[str]:
    """Satırda çağrı biçiminde (``ad(``) geçen adlar; yoksa satırda geçen adlar."""
    cagri = [m.group(0) for m in re.finditer(r"[A-Za-z_]\w*(?=\s*\()", satir) if m.group(0) in adlar]
    if cagri:
        return sorted(set(cagri))
    return sorted({t for t in _AD_RE.findall(satir) if t in adlar})


def kol_kaydi(kok: Path, kol: str, etiket: str) -> tuple[list[dict], dict, Path]:
    d = kok / kol / etiket.replace("/", "__")
    return _jsonl(d / "dosyalar.jsonl"), json.loads((d / "ozet.json").read_text(encoding="utf-8")), d


def birim_metni(birimler: dict, kol_dizini: Path, anahtar: str) -> str:
    golge = kol_dizini / U.GOLGE_DIZINI / anahtar
    if golge.is_file():
        return golge.read_text(encoding="utf-8", errors="replace")
    return birimler[anahtar]


def ilk_hata_sinifi(kayit: dict) -> str | None:
    """Derlenemeyen dosyanın ilk hatasının sınıfı; geçen ya da kaydı eksik dosyada None."""
    if kayit.get("durum") != "tamam" or not kayit.get("hata_K") or not kayit.get("hatalar"):
        return None
    return kayit["hatalar"][0].get("sinif")


def gecen(kayitlar: list[dict]) -> set[str]:
    return {r["dosya"] for r in kayitlar if r.get("durum") == "tamam" and r.get("hata_K") == 0}


def guard_sinifi(satir: str, h: dict) -> str:
    """``__stack_chk_guard`` geçen hata satırının sınıfı (gönderim hüküm 1c).

    * ``arguman_fazlasi``: ``__stack_chk_fail(…)`` çağrısında belgeli ``void (void)``'den fazla argüman;
    * ``fail_cagri_diger``: ``__stack_chk_fail`` çağrısında başka çağrı hatası;
    * ``baska_cagrida_arite``: koruma değeri / adresi başka bir işlevin çağrısında argüman, o çağrı hatalı;
    * ``adres_alma``: ``&…__stack_chk_guard`` ifadesinde değer tipi hatası;
    * ``veri_tipi``: koruma simgesinin değeri / tipiyle ilgili hata (geçersiz işlenen, üye erişimi …);
    * ``bildirimsiz_cagri``: satırdaki bir çağrının bildirimi yok; ``baska``: öbürleri.
    """
    kalip = h.get("kalip", "")
    fail = FAIL_RE.search(satir) is not None
    if h["sinif"] == "cagri_tip":
        if fail and kalip.startswith("too many arguments"):
            return "arguman_fazlasi"
        return "fail_cagri_diger" if fail else "baska_cagrida_arite"
    if re.search(r"&\s*" + GUARD_RE.pattern, satir) and h["sinif"] == "deger_tip_uyusmazligi":
        return "adres_alma"
    if h["sinif"] in ("deger_tip_uyusmazligi", "eksik_bildirim_tanimlayici", "uye_erisimi_tip"):
        return "veri_tipi"
    if h["sinif"] == "eksik_bildirim_islev":
        return "bildirimsiz_cagri"
    return "baska"


# ---------------------------------------------------------------------------
# (a) (b) (c) envanter
# ---------------------------------------------------------------------------
def komut_envanter(args) -> int:
    once = args.olcum.expanduser().resolve()
    ad_sayac: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    ad_ikili: dict[str, set] = collections.defaultdict(set)
    ad_kaynak: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    ad_sinif: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    guard: dict[str, collections.Counter] = {"elf": collections.Counter(), "macho": collections.Counter()}
    guard_kalip: dict[str, collections.Counter] = {"elf": collections.Counter(), "macho": collections.Counter()}
    ilk_sinif: dict[str, collections.Counter] = {"K4": collections.Counter(), "K5": collections.Counter()}
    ilk_cagri_tip_ad: dict[str, collections.Counter] = {"K4": collections.Counter(), "K5": collections.Counter()}
    ilk_cagri_tip_sinif: dict[str, collections.Counter] = {"K4": collections.Counter(), "K5": collections.Counter()}
    kesik = collections.Counter()
    ikili_ozet = {}
    for g in U.girdiler(Path("/yok"), args.yalniz, args.s8_taban.expanduser().resolve()):
        t0 = time.monotonic()
        birimler = U.OO.birimleri_oku(g.proje)
        u = U.uret("K4", g, birimler)
        bicim_ = U.bicim(g) or "?"
        ithal = ithal_adlar(g, u.evren)
        for a, c in ithal.items():
            k = u.evren.islevler[a]
            ad_ikili[c].add(g.etiket)
            ad_kaynak[c][f"{k.kaynak or '-'}|{k.neden or 'yazilir'}"] += 1
        # çağrı çifti (birim × ad) ve çağrı yeri (taslak birimleri hariç)
        for anahtar, o in u.onsozler.items():
            if anahtar.startswith(TASLAK_DIZINI):
                continue
            for a in set(o.cagrilan_adlar) & set(ithal):
                ad_sayac[ithal[a]]["cagri_cifti"] += 1
            metin = B.kod_metni(birimler[anahtar])
            for m in re.finditer(r"[A-Za-z_]\w*(?=\s*\()", metin):
                if m.group(0) in ithal:
                    ad_sayac[ithal[m.group(0)]]["cagri_yeri"] += 1
        for kol in ("K4", "K5"):
            if not (once / kol / g.etiket.replace("/", "__") / "ozet.json").is_file():
                continue          # kol henüz ölçülmedi (K5 sonra gelir)
            kayitlar, ozet, kd = kol_kaydi(once, kol, g.etiket)
            for r in kayitlar:
                if r.get("durum") != "tamam" or not r.get("hata_K"):
                    continue
                if r["hata_K"] > len(r.get("hatalar", [])):
                    kesik[kol] += 1
                satirlar = birim_metni(birimler, kd, r["dosya"]).splitlines()
                gorulen: set[str] = set()
                ilk = True
                for h in r.get("hatalar", []):
                    if h.get("yer") != "kendi" or not (0 < h.get("satir", 0) <= len(satirlar)):
                        if ilk:
                            ilk_sinif[kol][f"{h.get('yer')}:{h.get('sinif')}"] += 1
                            ilk = False
                        continue
                    satir = satirlar[h["satir"] - 1]
                    adlar = satir_adlari(satir, ithal)
                    if ilk:
                        ilk_sinif[kol][h["sinif"]] += 1
                        if h["sinif"] == "cagri_tip":
                            hedef = satir_adlari(satir, ithal)
                            ilk_cagri_tip_ad[kol]["ithal:" + (ithal[hedef[0]] if len(hedef) == 1 else
                                                              ("coklu" if hedef else "yok"))] += 1
                            ilk_cagri_tip_sinif[kol][h.get("kalip", "")[:60]] += 1
                        for a in adlar:
                            ad_sayac[ithal[a]][f"{kol}_ilk_hata_dosyasi"] += 1
                        ilk = False
                    for a in adlar:
                        ad_sayac[ithal[a]][f"{kol}_hata_satiri"] += 1
                        if kol == "K4":
                            ad_sinif[ithal[a]][h["sinif"]] += 1
                        gorulen.add(a)
                    if kol == "K4" and GUARD_RE.search(satir):
                        b = "macho" if bicim_ == I.BICIM_MACHO else "elf"
                        guard[b][guard_sinifi(satir, h)] += 1
                        guard_kalip[b][f"{h['sinif']}|{h.get('kalip', '')[:70]}"] += 1
                for a in gorulen:
                    ad_sayac[ithal[a]][f"{kol}_hata_dosyasi"] += 1
            ikili_ozet.setdefault(g.etiket, {})[kol] = {"gecen": len(gecen(kayitlar)), "dosya": len(kayitlar)}
        ikili_ozet[g.etiket]["bicim"] = bicim_
        ikili_ozet[g.etiket]["ithal_ad"] = len(ithal)
        print(f"[{datetime.datetime.now():%H:%M:%S}] {g.etiket} {bicim_} ithal {len(ithal)}; "
              f"{time.monotonic() - t0:.1f} sn", flush=True)

    satirlar = []
    for c in sorted(ad_ikili):
        s = ad_sayac[c]
        satirlar.append({
            "ad": c, "ikili": len(ad_ikili[c]), "tabloda": c in I.TABLO, "katalog": katalog(c),
            "kaynak": dict(ad_kaynak[c]), "cagri_cifti": s["cagri_cifti"], "cagri_yeri": s["cagri_yeri"],
            **{k: s[k] for k in ("K4_hata_satiri", "K4_hata_dosyasi", "K4_ilk_hata_dosyasi",
                                 "K5_hata_satiri", "K5_hata_dosyasi", "K5_ilk_hata_dosyasi")},
            "K4_sinif": dict(ad_sinif[c].most_common()),
        })
    satirlar.sort(key=lambda x: (-x["K4_hata_satiri"], x["ad"]))
    toplam_hata = sum(x["K4_hata_satiri"] for x in satirlar)
    tablo_disi_belgeli = [x for x in satirlar if not x["tabloda"] and x["katalog"]]
    kaynak_toplam = collections.Counter()
    for x in satirlar:
        kaynak_toplam.update(x["kaynak"])
    sonuc = {
        "kunye": kunye(), "s8_taban": str(args.s8_taban), "olcum": str(once), "ikili": ikili_ozet,
        "ad_sayisi": len(satirlar), "kaynak_toplam (ikili × ad)": dict(kaynak_toplam.most_common()),
        "ithal_ada_bagli_hata_satiri_K4": toplam_hata,
        "tablo_disi_belgeli_hata_satiri_K4": sum(x["K4_hata_satiri"] for x in tablo_disi_belgeli),
        "tablo_disi_belgeli_ad": len(tablo_disi_belgeli),
        "ilk_hata_sinifi": {k: dict(v.most_common()) for k, v in ilk_sinif.items()},
        "ilk_hata_cagri_tip_ad": {k: dict(v.most_common(40)) for k, v in ilk_cagri_tip_ad.items()},
        "ilk_hata_cagri_tip_kalip": {k: dict(v.most_common(20)) for k, v in ilk_cagri_tip_sinif.items()},
        "kesik_hata_listesi_dosya": dict(kesik),
        "guard": {b: dict(v.most_common()) for b, v in guard.items()},
        "guard_toplam": {b: sum(v.values()) for b, v in guard.items()},
        "guard_kalip": {b: dict(v.most_common(25)) for b, v in guard_kalip.items()},
        "adlar": satirlar,
    }
    yol = _yaz(args.cikti.expanduser().resolve(), f"envanter_{args.ad}.json", sonuc)
    print("yazıldı:", yol)
    print("ithal ada bağlı K4 hata satırı:", toplam_hata, "; tablo dışı belgeli:",
          sonuc["tablo_disi_belgeli_hata_satiri_K4"], "(", len(tablo_disi_belgeli), "ad )")
    print("guard:", sonuc["guard_toplam"], sonuc["guard"])
    return 0


# ---------------------------------------------------------------------------
# önce → sonra kıyası (K4, K5) ve düşen dosyaların sınıfı
# ---------------------------------------------------------------------------
def _hata_imzasi(h: dict) -> tuple:
    return (h.get("yer"), h.get("satir"), h.get("sinif"), h.get("kalip"))


def komut_kiyas(args) -> int:
    once, sonra = args.once.expanduser().resolve(), args.sonra.expanduser().resolve()
    sonuc: dict = {"kunye": kunye(), "once": str(once), "sonra": str(sonra), "kollar": {}}
    taban = args.s8_taban.expanduser().resolve()
    ana = args.ana.expanduser().resolve() if args.ana else None
    for kol in args.kol:
        toplam = collections.Counter()
        dusen_sinif = collections.Counter()
        dusen_ayrinti = []
        yeni_gecen_ayrinti = []
        kaynak = U.girdiler(ana, args.yalniz) if ana else U.girdiler(Path("/yok"), args.yalniz, taban)
        for g in kaynak:
            k1, o1, _ = kol_kaydi(once, kol, g.etiket)
            k2, o2, kd2 = kol_kaydi(sonra, kol, g.etiket)
            g1, g2 = gecen(k1), gecen(k2)
            toplam["dosya"] += len(k2)
            toplam["once"] += len(g1)
            toplam["sonra"] += len(g2)
            toplam["yeni_gecen"] += len(g2 - g1)
            toplam["dusen"] += len(g1 - g2)
            toplam["hata_once"] += sum(r.get("hata_K", 0) for r in k1 if r.get("durum") == "tamam")
            toplam["hata_sonra"] += sum(r.get("hata_K", 0) for r in k2 if r.get("durum") == "tamam")
            toplam["ilk_cagri_tip_once"] += sum(1 for r in k1 if ilk_hata_sinifi(r) == "cagri_tip")
            toplam["ilk_cagri_tip_sonra"] += sum(1 for r in k2 if ilk_hata_sinifi(r) == "cagri_tip")
            toplam["onsoz_degisen"] += sum(1 for a, b in zip(sorted(k1, key=lambda r: r["dosya"]),
                                                             sorted(k2, key=lambda r: r["dosya"]))
                                           if (a.get("onsoz") or {}).get("sha256") != (b.get("onsoz") or {}).get("sha256"))
            birimler = U.OO.birimleri_oku(g.proje)
            u = U.uret("K3" if kol == "K3" else "K4", g, birimler)
            ithal = ithal_adlar(g, u.evren)
            r2 = {r["dosya"]: r for r in k2}
            for d in sorted(g1 - g2):
                satirlar = birim_metni(birimler, kd2, d).splitlines()
                ayr = []
                for h in r2[d].get("hatalar", []):
                    s = satirlar[h["satir"] - 1] if h.get("yer") == "kendi" and 0 < h.get("satir", 0) <= len(satirlar) else ""
                    adlar = [ithal[a] for a in satir_adlari(s, ithal)] if s else []
                    tablo_adlari = [a for a in adlar if a in I.TABLO]
                    if h["sinif"] == "cagri_tip" and tablo_adlari:
                        kalip = h.get("kalip", "")
                        if kalip.startswith("too few"):
                            sinif = "yanlis_cagri:eksik_arguman"
                        elif kalip.startswith("too many"):
                            sinif = "yanlis_cagri:fazla_arguman"
                        else:
                            sinif = "yanlis_cagri:arguman_tipi"
                    else:
                        sinif = f"baska:{h.get('yer')}:{h['sinif']}"
                    ayr.append({"satir": h.get("satir"), "sinif": h["sinif"], "kalip": h.get("kalip", "")[:90],
                                "adlar": adlar, "hukum": sinif})
                    dusen_sinif[sinif] += 1
                dusen_ayrinti.append({"etiket": g.etiket, "dosya": d, "hatalar": ayr})
            for d in sorted(g2 - g1):
                yeni_gecen_ayrinti.append({"etiket": g.etiket, "dosya": d})
            print(f"{kol} {g.etiket}: {len(g1)} → {len(g2)} (+{len(g2 - g1)} −{len(g1 - g2)})", flush=True)
        sonuc["kollar"][kol] = {"toplam": dict(toplam), "dusen_hata_hukmu": dict(dusen_sinif.most_common()),
                                "dusen": dusen_ayrinti, "yeni_gecen": yeni_gecen_ayrinti}
        print(kol, "TOPLAM", dict(toplam), dict(dusen_sinif.most_common()), flush=True)
    _yaz(args.cikti.expanduser().resolve(), f"kiyas_{args.ad}.json", sonuc)
    return 0


# ---------------------------------------------------------------------------
# çağrı yeri arite sınıfları (hüküm 3; F-1'in girdisi)
# ---------------------------------------------------------------------------
def arguman_sayisi(metin: str, ac: int, ozgun: str | None = None) -> int | None:
    """``metin[ac] == '('`` için üst düzey argüman sayısı; kapanmıyorsa None.

    ``metin`` ``bildirim.kod_metni`` çıktısıysa (dizgi / yorum aynı uzunlukta boşlukla değişmiş) ``ozgun`` özgün
    metindir: virgül ve parantez ``metin``'den, "liste boş mu" ``ozgun``'dan okunur (``getenv("TERM")`` 0 değil 1).
    """
    bak = ozgun if ozgun is not None else metin
    derinlik, i, n = 0, ac, len(metin)
    virgul, bos = 0, True
    while i < n:
        c = metin[i]
        if c in "([{":
            derinlik += 1
            if derinlik > 1:
                bos = False
        elif c in ")]}":
            derinlik -= 1
            if derinlik == 0:
                return 0 if bos else virgul + 1
        elif c == "," and derinlik == 1:
            virgul += 1
        elif not bak[i].isspace() and derinlik >= 1:
            bos = False
        i += 1
    return None


def arite_sinifi(kayit: I.Kayit, n: int) -> str:
    m = kayit.parametre_sayisi
    if kayit.degisken:
        return "uyumlu" if n >= m else "degisken_sabitten_az"
    if n == m:
        return "uyumlu"
    return "eksik_arguman" if n < m else "fazla_arguman"


def komut_arite(args) -> int:
    toplam: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    ad_basina: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for g in U.girdiler(Path("/yok"), args.yalniz, args.s8_taban.expanduser().resolve()):
        birimler = U.OO.birimleri_oku(g.proje)
        u = U.uret("K4", g, birimler)
        ithal = ithal_adlar(g, u.evren)
        for anahtar, metin0 in birimler.items():
            if anahtar.startswith(TASLAK_DIZINI):
                continue
            metin = B.kod_metni(metin0)
            for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", metin):
                a = m.group(1)
                if a not in ithal or ithal[a] not in I.TABLO:
                    continue
                kayit = I.TABLO[ithal[a]]
                n = arguman_sayisi(metin, m.end() - 1, metin0)
                if n is None:
                    continue
                k = u.evren.islevler[a]
                kaynak = k.kaynak or "-"
                s = arite_sinifi(kayit, n)
                toplam[kaynak][s] += 1
                ad_basina[kayit.ad][s] += 1
    sonuc = {"kunye": kunye(), "kaynak_basina": {k: dict(v) for k, v in toplam.items()},
             "ad_basina": {a: dict(v) for a, v in sorted(ad_basina.items(), key=lambda x: -sum(
                 n for s, n in x[1].items() if s != "uyumlu"))}}
    _yaz(args.cikti.expanduser().resolve(), f"arite_{args.ad}.json", sonuc)
    print(json.dumps(sonuc["kaynak_basina"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# Ghidra çaprazı: tablo kaydı ↔ Ghidra'nın tip arşivinden gelen taslak imzası (bağımsız kaynak)
# ---------------------------------------------------------------------------
def capraz_sinifi(kayit: I.Kayit, n_ghidra: int, void_ghidra: bool, degisken_tanim: bool) -> str:
    if n_ghidra != kayit.parametre_sayisi:
        return "parametre_sayisi_farkli"
    if void_ghidra != (kayit.donus == "void"):
        return "void_donus_farkli"
    if degisken_tanim != kayit.degisken:
        return "degisken_farkli"
    return "esit"


def komut_capraz(args) -> int:
    sayac: dict[str, collections.Counter] = {"kt2": collections.Counter(), "eski": collections.Counter()}
    farklar = []
    adlar: dict[str, set] = {"kt2": set(), "eski": set()}
    for g in U.girdiler(Path("/yok"), args.yalniz, args.s8_taban.expanduser().resolve()):
        islevler, _ = U._dokumler(g)
        bicim_ = U.bicim(g)
        birimler = U.OO.birimleri_oku(g.proje)
        tanim: dict[str, set] = collections.defaultdict(set)
        for k, m in birimler.items():
            if k.startswith(TASLAK_DIZINI):
                for t in B.birim_tanimlari(m, k):
                    tanim[t.ad].add(t.imza)
        gorulen = set()
        for f in islevler:
            if not isinstance(f, dict) or not f.get("is_thunk") or not B.ghidra_imzasi_bilgili(f):
                continue
            ad = str(f.get("name", ""))
            c = I.c_adi(ad, bicim_)
            if c is None or c not in I.TABLO or c in gorulen:
                continue
            gorulen.add(c)
            kayit = I.TABLO[c]
            gi = B.ghidra_imzasi(f)
            degisken = any("..." in s for s in tanim.get(ad, ()))
            s = capraz_sinifi(kayit, len(gi.parametreler), gi.donus == "void", degisken)
            kume = "kt2" if kayit.aile in I.KT2_AILELERI else "eski"
            sayac[kume][s] += 1
            adlar[kume].add(c)
            if s != "esit":
                farklar.append({"etiket": g.etiket, "ad": c, "sinif": s, "ghidra": [gi.donus, list(gi.parametreler)],
                                "tanim_degisken": degisken, "tablo": I.bildirim_metni(kayit)})
    sonuc = {"kunye": kunye(), "sayac (ikili × ad)": {k: dict(v) for k, v in sayac.items()},
             "ayri_ad": {k: len(v) for k, v in adlar.items()}, "farklar": farklar}
    _yaz(args.cikti.expanduser().resolve(), f"capraz_{args.ad}.json", sonuc)
    print(json.dumps(sonuc["sayac (ikili × ad)"], ensure_ascii=False), sonuc["ayri_ad"], len(farklar))
    return 0


# ---------------------------------------------------------------------------
# ürün adımı = ölçüm kolu (GK-M1'in yolu; Ghidra'sız yeniden oynatma)
# ---------------------------------------------------------------------------
def komut_urun(args) -> int:
    from karadul.reconstruction.gerikurma import birim as BR

    sp = importlib.util.spec_from_file_location("gk_kt2_baglama", DEPO / "scripts" / "arge" / "gerikurma" / "baglama_olc.py")
    BG = importlib.util.module_from_spec(sp)
    sys.modules[sp.name] = BG
    sp.loader.exec_module(BG)   # GK-M1'in ölçüm komutu (``-c`` → ``-fsyntax-only`` + tanı bayrakları)

    taban = args.s8_taban.expanduser().resolve()
    k4 = args.k4.expanduser().resolve()
    cikti = args.cikti.expanduser().resolve()
    sonuc = {"kunye": kunye(), "s8_taban": str(taban), "k4": str(k4), "ciktilar": {}}
    for e, a in S8.items():
        if args.yalniz and e not in args.yalniz:
            continue
        kaynak = taban / a / "out" / "src"
        statik = U.girdiler(Path("/yok"), [e], taban)[0].statik
        kopya = cikti / "klon" / e.replace("/", "__") / "src"
        if kopya.exists():
            shutil.rmtree(kopya)
        kopya.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "-c", "-R", str(kaynak), str(kopya)], check=True)
        if (kopya / BR.DIZIN).exists():
            shutil.rmtree(kopya / BR.DIZIN)
        t0 = time.monotonic()
        kayit = BR.yaz(kopya, BR.girdi_oku(kopya, statik))
        sure_yaz = time.monotonic() - t0
        cc = json.loads((kopya / BR.DIZIN / BR.KOMUT_DOSYASI).read_text(encoding="utf-8"))

        def derle(k):
            r = BG.derle(k, kopya)
            return k["file"], (r.get("gecti") if r.get("durum") == "tamam" else None)

        t1 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as h:
            sonuclar = dict(h.map(derle, cc))
        sure_derle = time.monotonic() - t1
        urun_gecen = {f for f, ok in sonuclar.items() if ok}
        kk, ko, kd = kol_kaydi(k4, "K4", e)
        k4_gecen = gecen(kk)
        onsoz_fark = [k["file"] for k in cc if (kopya / BR.onsoz_yolu(k["file"])).read_bytes() !=
                      U._onsoz_yolu(kd / "onsoz", k["file"]).read_bytes()]
        sonuc["ciktilar"][e] = {
            "birim": len(cc), "urun_gecen": len(urun_gecen), "k4_gecen": len(k4_gecen),
            "yalniz_urunde": sorted(urun_gecen - k4_gecen), "yalniz_k4te": sorted(k4_gecen - urun_gecen),
            "zaman_asimi": sum(1 for ok in sonuclar.values() if ok is None), "onsoz_fark": len(onsoz_fark),
            "onsoz_kume_esit": kayit["onsoz_kume_sha256"] == ko.get("onsoz_kume_sha256"),
            "yaz_sn": round(sure_yaz, 2), "derle_sn": round(sure_derle, 1),
        }
        x = sonuc["ciktilar"][e]
        print(f"{e}: ürün {x['urun_gecen']} / K4 {x['k4_gecen']} / {x['birim']}; fark +{len(x['yalniz_urunde'])} "
              f"−{len(x['yalniz_k4te'])}; önsöz farkı {x['onsoz_fark']}; küme eşit {x['onsoz_kume_esit']}", flush=True)
    sonuc["toplam"] = {k: sum(v[k] for v in sonuc["ciktilar"].values())
                       for k in ("birim", "urun_gecen", "k4_gecen", "onsoz_fark", "zaman_asimi")}
    sonuc["toplam"]["dosya_fark"] = sum(len(v["yalniz_urunde"]) + len(v["yalniz_k4te"])
                                        for v in sonuc["ciktilar"].values())
    print("TOPLAM", sonuc["toplam"], flush=True)
    _yaz(cikti, f"urun_{args.ad}.json", sonuc)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("envanter", "kiyas", "arite", "capraz", "urun"):
        p = alt.add_parser(ad)
        p.add_argument("--s8-taban", type=Path, required=True)
        p.add_argument("--cikti", type=Path, required=True)
        p.add_argument("--ad", default="s8")
        p.add_argument("--yalniz", action="append", default=None)
        if ad == "envanter":
            p.add_argument("--olcum", type=Path, required=True, help="urun_onsoz_olc olc --cikti kökü (K4/, K5/)")
        if ad == "kiyas":
            p.add_argument("--once", type=Path, required=True)
            p.add_argument("--sonra", type=Path, required=True)
            p.add_argument("--kol", action="append", default=None)
            p.add_argument("--ana", type=Path, default=None,
                           help="ANA kökü: S8 tabanı yerine ANA'daki girdiler (ör. --yalniz mac/Ollama --kol K3)")
        if ad == "urun":
            p.add_argument("--k4", type=Path, required=True)
    args = ap.parse_args(argv)
    if getattr(args, "kol", "x") is None:
        args.kol = ["K4", "K5"]
    return {"envanter": komut_envanter, "kiyas": komut_kiyas, "arite": komut_arite, "capraz": komut_capraz,
            "urun": komut_urun}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
