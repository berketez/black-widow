"""GK-KT: kitaplık imza tablosu — ilk dilim (derleyici çalışma zamanı ve libc ailesi).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKKT.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-KT_on_kayit.md``.

Ne için
-------
Birim önsözü (``bildirim.py``) içe aktarılan bir işlevin imzasını Ghidra bilmiyorsa
bildirim yazmıyor (``imza_bilinmiyor``). Bu modül, imzası **yayımlanmış bir belgede
yazılı** olan işlevler için o bildirimin kaynağıdır. Tablo bir OLGU tablosudur:

* her kayıt C adı → dönüş tipi, parametre tipleri (adsız), değişken argümanlı mı,
  dönmez mi, ``kaynak`` (belge ve bölüm adı) ve ``dogrulama``;
* ``dogrulama == "sdk"``: ad bu makinedeki macOS SDK başlıklarında bildiriliyor ve
  tablodaki bildirim o başlıktan sonra yeniden yazıldığında ``clang -fsyntax-only``
  hatasız geçiyor (uyumsuz yeniden bildirim C'de derleme hatasıdır); sınama
  ``tests/test_gk_kt_imza_tablosu.py``'de;
* ``dogrulama == "belge"``: ad SDK'da yok (glibc'ye özgü ya da SDK'nın C kipinde
  bildirmediği); imza belgeden yazıldı, makine denetimi ölçümde Ghidra'nın başka
  ikililerde bildiği imzayla ve çağrı noktalarının argüman sayısıyla yapılır.

İmzasından emin olunmayan ad tabloya girmez. Kitaplığa özel API'ler (sqlite3, libevent,
ncurses, zlib …) bu dilimin kapsamı dışındadır.

GK-KT2 (ikinci dilim; gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKKT2.md``, ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-KT2_on_kayit.md``): temel kitaplık işlevleri, aileler
(f) ``iso_string``, (g) ``iso_stdlib``, (h) ``iso_stdio``, (i) ``posix_sistem``, (j) ``bsd_bellek``
(``KT2_AILELERI``). Hepsi ``sdk`` doğrulamalıdır; dönmez kayıt yoktur (``DONMEYEN_ADLAR`` değişmez).
Belgeli imzası yazılamayan ya da platformlar arası çelişen adlar girmez: ``signal`` (işlev işaretçisi
döndüren bildirim bu kayıt biçimiyle yazılamaz), ``ioctl`` (POSIX ``int`` ↔ BSD / glibc ``unsigned long``
istek), ``strerror_r`` (POSIX ``int`` ↔ GNU ``char *``), ``usleep`` (POSIX.1-2008'de kaldırıldı), GNU
``*_unlocked`` ekleri (belge yalnız glibc kılavuzu). Bağlanma noktası değişmedi: tablo yalnız Ghidra'nın
imzayı bilmediği taslakta sorulur.

Yazım kuralları
---------------
* Parametre tipleri adsız yazılır; üst düzey niteleyiciler (``restrict``) yazılmaz: işlev
  tipini değiştirmez (C11 6.7.6.3/15).
* Dönmez işlev bildirimi ``_Noreturn`` ile başlar; ``DONMEYEN_ADLAR`` bu kayıtların
  kümesidir.
* Tablo C adıyla anahtarlıdır. Mach-O'da içe aktarılan ad simge biçimindedir
  (``___stack_chk_fail`` = C adı ``__stack_chk_fail``): arama, biçim Mach-O ise baştaki
  tek ``_``'yi atar. Biçim dökümden okunur (``bicim_oku``), addan tahmin edilmez.
  Bildirim koddaki adla yazılır; simgeye bağlama (``__asm__`` etiketi) bu modülün işi
  değildir (GK-H).
* Bildirimin andığı tip adları (``FILE``, ``size_t``, ``va_list`` …) önsözün bilinen tip
  kümesinden geçer; kümede yoksa bildirim yazılmaz (``tip_eksik``). Yalnız yapı
  etiketleri (``struct passwd``) için, kümede yoksa, derleyicinin kabul ettiği en az
  bildirim olan tamamlanmamış yapı bildirimi (``struct passwd;``) bildirimin önüne yazılır
  ve sayılır (``eksik_etiketler``).

Bu modül SAF'tır: dosya okumaz, süreç başlatmaz. Ürünün hiçbir yerinden çağrılmaz
(bağlama GK-M'in işi).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping

# ---------------------------------------------------------------------------
# Aileler, doğrulama türleri, biçimler
# ---------------------------------------------------------------------------
AILE_CALISMA_ZAMANI = "calisma_zamani"   # (a) derleyici / bağlayıcı çalışma zamanı
AILE_GLIBC_CHK = "glibc_chk"             # (b) denetimli işlevler (`__*_chk`)
AILE_GLIBC_ISOC = "glibc_isoc"           # (b) C99 / C23 takma adları (`__isoc99_*`, `__isoc23_*`)
AILE_ISO_POSIX = "iso_posix"             # (c) ISO C ve POSIX (yoklama listesi + dönmez işlevler)
AILE_BSD = "bsd"                         # (d) BSD ekleri
AILE_GETTEXT = "gettext"                 # (e) ileti çevirisi
# GK-KT2 (ikinci dilim): temel kitaplık işlevleri
AILE_ISO_STRING = "iso_string"           # (f) ISO C §7.24 <string.h> + POSIX dize ekleri
AILE_ISO_STDLIB = "iso_stdlib"           # (g) ISO C §7.22 <stdlib.h> + POSIX ekleri
AILE_ISO_STDIO = "iso_stdio"             # (h) ISO C §7.21 <stdio.h> + POSIX ekleri
AILE_POSIX_SISTEM = "posix_sistem"       # (i) POSIX.1-2017 sistem arayüzleri (unistd, fcntl, sys/stat …)
AILE_BSD_BELLEK = "bsd_bellek"           # (j) BSD bellek / dize ekleri (bzero ailesi)

TABLO_AILELERI = (AILE_CALISMA_ZAMANI, AILE_GLIBC_CHK, AILE_GLIBC_ISOC, AILE_ISO_POSIX, AILE_BSD,
                  AILE_GETTEXT, AILE_ISO_STRING, AILE_ISO_STDLIB, AILE_ISO_STDIO, AILE_POSIX_SISTEM,
                  AILE_BSD_BELLEK)
#: İkinci dilimin (GK-KT2) aileleri: ölçümde "önce" kolunun tablosu = bunlar düşülmüş tablo.
KT2_AILELERI = (AILE_ISO_STRING, AILE_ISO_STDLIB, AILE_ISO_STDIO, AILE_POSIX_SISTEM, AILE_BSD_BELLEK)

DOGRULAMA_SDK = "sdk"
DOGRULAMA_BELGE = "belge"

BICIM_MACHO = "macho"
BICIM_ELF = "elf"

#: Bildirimin önüne tamamlanmamış yapı bildirimi yazılabilen tip biçimi.
_ETIKET_RE = re.compile(r"\b(struct|union)\s+([A-Za-z_]\w*)")
_AD_RE = re.compile(r"[A-Za-z_]\w*")

#: Tip adı sayılmayan C sözcükleri.
_C_SOZCUKLERI = frozenset({
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
    "const", "volatile", "restrict", "struct", "union", "enum",
})


@dataclass(frozen=True)
class Kayit:
    """Tablonun bir satırı (olgu)."""

    ad: str                          # C adı
    donus: str                       # dönüş tipi
    parametreler: tuple[str, ...]    # sabit parametre tipleri (adsız); `(void)` → ()
    degisken: bool                   # `...`
    donmez: bool                     # belgeli sözleşme: işlev dönmez
    aile: str
    kaynak: str                      # yayımlanmış belge ve bölüm / sayfa adı
    dogrulama: str                   # DOGRULAMA_SDK | DOGRULAMA_BELGE
    temel: str | None = None         # takma ad ise temel işlev (imzası bundan türer)

    @property
    def parametre_sayisi(self) -> int:
        return len(self.parametreler)


def _k(ad: str, donus: str, parametreler: Iterable[str], aile: str, kaynak: str,
       dogrulama: str, *, degisken: bool = False, donmez: bool = False,
       temel: str | None = None) -> Kayit:
    return Kayit(ad=ad, donus=donus, parametreler=tuple(parametreler), degisken=degisken,
                 donmez=donmez, aile=aile, kaynak=kaynak, dogrulama=dogrulama, temel=temel)


_S, _B = DOGRULAMA_SDK, DOGRULAMA_BELGE
_LSB = "LSB Core 5.0, Interfaces for libc, Interface Definitions for libc"
_LSB_CHK = _LSB + " (`__*_chk`: temel işlev gibi işler, taşma denetimi ekler; `destlen` / `slen` hedef boyu, `flag` denetim düzeyi)"
_LSB_CHK_TURETME = ("türetme: LSB Core 5.0 `__*_chk` kuralı (temel işlevin parametreleri + sonda "
                    "`size_t destlen`), LSB'de tek tek yazılı değil")
_LSB_ISOC = "LSB Core 5.0, Interfaces for libc (`__isoc99_*`: temel işlevle aynı imza, ISO C99 anlamı)"
_ISOC23 = ("glibc 2.38 NEWS (`__isoc23_*`: temel işlevle aynı imza, C23 anlamı; adlandırma "
           "LSB'nin `__isoc99_*` kuralıyla aynı)")
_POSIX = "POSIX.1-2017 (IEEE Std 1003.1-2017), System Interfaces"
_ISO = "ISO/IEC 9899:2011"
_BSD_ERR = "BSD libc kılavuzu err(3) (4.4BSD)"
_GETTEXT = "LSB Core 5.0, Interfaces for libc; GNU gettext kılavuzu §11.2.1 (gettext / dgettext / dcgettext)"

_KAYITLAR: tuple[Kayit, ...] = (
    # (a) derleyici / bağlayıcı çalışma zamanı
    _k("__stack_chk_fail", "void", (), AILE_CALISMA_ZAMANI,
       _LSB + ": __stack_chk_fail (yığın taşması bildirimi; dönmez)", _B, donmez=True),
    _k("__libc_start_main", "int",
       ("int (*)(int, char **, char **)", "int", "char **", "void (*)(void)", "void (*)(void)",
        "void (*)(void)", "void *"), AILE_CALISMA_ZAMANI,
       _LSB + ": __libc_start_main (`init` parametresinin tipi glibc 2.34+ kaynağında `main`'inkiyle "
       "aynı yazılıyor; sayı ve sıra aynı)", _B),
    _k("__cxa_finalize", "void", ("void *",), AILE_CALISMA_ZAMANI,
       "Itanium C++ ABI §3.3.5.3 (DSO Object Destruction API): __cxa_finalize", _B),
    _k("__cxa_atexit", "int", ("void (*)(void *)", "void *", "void *"), AILE_CALISMA_ZAMANI,
       "Itanium C++ ABI §3.3.5.3 (DSO Object Destruction API): __cxa_atexit", _B),
    _k("__assert_fail", "void", ("const char *", "const char *", "unsigned int", "const char *"),
       AILE_CALISMA_ZAMANI, _LSB + ": __assert_fail (dönmez)", _B, donmez=True),
    _k("__assert_rtn", "void", ("const char *", "const char *", "int", "const char *"),
       AILE_CALISMA_ZAMANI, "Apple Libc assert(3) / macOS SDK assert.h: __assert_rtn (dönmez)", _S,
       donmez=True),
    _k("__errno_location", "int *", (), AILE_CALISMA_ZAMANI, _LSB + ": __errno_location", _B),
    _k("__error", "int *", (), AILE_CALISMA_ZAMANI, "Apple Libc errno(2) / macOS SDK sys/errno.h: __error", _S),
    _k("__ctype_b_loc", "const unsigned short **", (), AILE_CALISMA_ZAMANI, _LSB + ": __ctype_b_loc", _B),
    _k("__ctype_tolower_loc", "const int32_t **", (), AILE_CALISMA_ZAMANI, _LSB + ": __ctype_tolower_loc", _B),
    _k("__ctype_toupper_loc", "const int32_t **", (), AILE_CALISMA_ZAMANI, _LSB + ": __ctype_toupper_loc", _B),

    # (b) glibc denetimli işlevler
    _k("__fprintf_chk", "int", ("FILE *", "int", "const char *"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __fprintf_chk", _B, degisken=True),
    _k("__printf_chk", "int", ("int", "const char *"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __printf_chk", _B, degisken=True),
    _k("__sprintf_chk", "int", ("char *", "int", "size_t", "const char *"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __sprintf_chk; macOS SDK secure/_stdio.h da bildiriyor", _S,
       degisken=True),
    _k("__snprintf_chk", "int", ("char *", "size_t", "int", "size_t", "const char *"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __snprintf_chk; macOS SDK secure/_stdio.h da bildiriyor", _S,
       degisken=True),
    _k("__vfprintf_chk", "int", ("FILE *", "int", "const char *", "va_list"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __vfprintf_chk", _B),
    _k("__vsnprintf_chk", "int", ("char *", "size_t", "int", "size_t", "const char *", "va_list"),
       AILE_GLIBC_CHK, _LSB_CHK + ": __vsnprintf_chk; macOS SDK secure/_stdio.h da bildiriyor", _S),
    _k("__vasprintf_chk", "int", ("char **", "int", "const char *", "va_list"), AILE_GLIBC_CHK,
       "türetme: LSB Core 5.0 printf ailesi `__*_chk` kuralı (biçimden önce `int flag`); temel işlev "
       "vasprintf (glibc kılavuzu §12.12.8 Dynamic Output)", _B),
    _k("__memcpy_chk", "void *", ("void *", "const void *", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __memcpy_chk", _B),
    _k("__memset_chk", "void *", ("void *", "int", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __memset_chk", _B),
    _k("__strcpy_chk", "char *", ("char *", "const char *", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __strcpy_chk", _B),
    _k("__stpcpy_chk", "char *", ("char *", "const char *", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __stpcpy_chk", _B),
    _k("__strncat_chk", "char *", ("char *", "const char *", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __strncat_chk", _B),
    _k("__realpath_chk", "char *", ("const char *", "char *", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK + ": __realpath_chk", _B),
    _k("__explicit_bzero_chk", "void", ("void *", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK_TURETME + "; temel işlev explicit_bzero(3) (glibc 2.25, OpenBSD)", _B),
    _k("__strlcpy_chk", "size_t", ("char *", "const char *", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK_TURETME + "; temel işlev strlcpy(3)", _B),
    _k("__strlcat_chk", "size_t", ("char *", "const char *", "size_t", "size_t"), AILE_GLIBC_CHK,
       _LSB_CHK_TURETME + "; temel işlev strlcat(3)", _B),

    # (b) C99 / C23 takma adları
    _k("__isoc99_sscanf", "int", ("const char *", "const char *"), AILE_GLIBC_ISOC,
       _LSB_ISOC + ": __isoc99_sscanf", _B, degisken=True, temel="sscanf"),
    _k("__isoc23_sscanf", "int", ("const char *", "const char *"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.21.6.7", _B, degisken=True, temel="sscanf"),
    _k("__isoc23_fscanf", "int", ("FILE *", "const char *"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.21.6.2", _B, degisken=True, temel="fscanf"),
    _k("__isoc23_strtol", "long", ("const char *", "char **", "int"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.22.1.4", _B, temel="strtol"),
    _k("__isoc23_strtoll", "long long", ("const char *", "char **", "int"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.22.1.4", _B, temel="strtoll"),
    _k("__isoc23_strtoul", "unsigned long", ("const char *", "char **", "int"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.22.1.4", _B, temel="strtoul"),
    _k("__isoc23_strtoull", "unsigned long long", ("const char *", "char **", "int"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.22.1.4", _B, temel="strtoull"),
    _k("__isoc23_strtoumax", "uintmax_t", ("const char *", "char **", "int"), AILE_GLIBC_ISOC,
       _ISOC23 + "; temel " + _ISO + " §7.8.2.3", _B, temel="strtoumax"),

    # (c) ISO C ve POSIX: yoklama listesinde geçenler
    _k("_exit", "void", ("int",), AILE_ISO_POSIX, _POSIX + ": _exit (dönmez)", _S, donmez=True),
    _k("fnmatch", "int", ("const char *", "const char *", "int"), AILE_ISO_POSIX, _POSIX + ": fnmatch", _S),
    _k("getpwuid", "struct passwd *", ("uid_t",), AILE_ISO_POSIX, _POSIX + ": getpwuid", _S),
    _k("getpwnam", "struct passwd *", ("const char *",), AILE_ISO_POSIX, _POSIX + ": getpwnam", _S),
    _k("getgrgid", "struct group *", ("gid_t",), AILE_ISO_POSIX, _POSIX + ": getgrgid", _S),
    _k("getgrnam", "struct group *", ("const char *",), AILE_ISO_POSIX, _POSIX + ": getgrnam", _S),
    _k("regcomp", "int", ("regex_t *", "const char *", "int"), AILE_ISO_POSIX, _POSIX + ": regcomp", _S),
    _k("regexec", "int", ("const regex_t *", "const char *", "size_t", "regmatch_t *", "int"),
       AILE_ISO_POSIX, _POSIX + ": regexec", _S),
    _k("regfree", "void", ("regex_t *",), AILE_ISO_POSIX, _POSIX + ": regfree", _S),
    _k("nl_langinfo", "char *", ("nl_item",), AILE_ISO_POSIX, _POSIX + ": nl_langinfo", _S),
    _k("poll", "int", ("struct pollfd *", "nfds_t", "int"), AILE_ISO_POSIX, _POSIX + ": poll", _S),
    _k("setlocale", "char *", ("int", "const char *"), AILE_ISO_POSIX, _ISO + " §7.11.1.1: setlocale", _S),
    _k("clock_gettime", "int", ("clockid_t", "struct timespec *"), AILE_ISO_POSIX,
       _POSIX + ": clock_getres / clock_gettime", _S),
    _k("fmod", "double", ("double", "double"), AILE_ISO_POSIX, _ISO + " §7.12.10.1: fmod", _S),
    _k("dlopen", "void *", ("const char *", "int"), AILE_ISO_POSIX, _POSIX + ": dlopen", _S),
    _k("dlsym", "void *", ("void *", "const char *"), AILE_ISO_POSIX, _POSIX + ": dlsym", _S),
    _k("dlclose", "int", ("void *",), AILE_ISO_POSIX, _POSIX + ": dlclose", _S),
    _k("dlerror", "char *", (), AILE_ISO_POSIX, _POSIX + ": dlerror", _S),
    _k("aligned_alloc", "void *", ("size_t", "size_t"), AILE_ISO_POSIX, _ISO + " §7.22.3.1: aligned_alloc", _S),
    _k("mbrtoc32", "size_t", ("char32_t *", "const char *", "size_t", "mbstate_t *"), AILE_ISO_POSIX,
       _ISO + " §7.28.1.3: mbrtoc32", _B),
    _k("reallocarray", "void *", ("void *", "size_t", "size_t"), AILE_ISO_POSIX,
       "POSIX.1-2024 (IEEE Std 1003.1-2024): reallocarray; OpenBSD reallocarray(3)", _B),
    # (c) belgeli sözleşmesi "dönmez" olan ISO C / POSIX işlevleri (gönderim hüküm 6)
    _k("abort", "void", (), AILE_ISO_POSIX, _ISO + " §7.22.4.1: abort (dönmez)", _S, donmez=True),
    _k("exit", "void", ("int",), AILE_ISO_POSIX, _ISO + " §7.22.4.4: exit (dönmez)", _S, donmez=True),
    _k("_Exit", "void", ("int",), AILE_ISO_POSIX, _ISO + " §7.22.4.5: _Exit (dönmez)", _S, donmez=True),
    _k("longjmp", "void", ("jmp_buf", "int"), AILE_ISO_POSIX, _ISO + " §7.13.2.1: longjmp (dönmez)", _S,
       donmez=True),

    # (d) BSD ekleri
    _k("err", "void", ("int", "const char *"), AILE_BSD, _BSD_ERR + ": err (dönmez)", _S, degisken=True,
       donmez=True),
    _k("errx", "void", ("int", "const char *"), AILE_BSD, _BSD_ERR + ": errx (dönmez)", _S, degisken=True,
       donmez=True),
    _k("verr", "void", ("int", "const char *", "va_list"), AILE_BSD, _BSD_ERR + ": verr (dönmez)", _S,
       donmez=True),
    _k("verrx", "void", ("int", "const char *", "va_list"), AILE_BSD, _BSD_ERR + ": verrx (dönmez)", _S,
       donmez=True),
    _k("warn", "void", ("const char *",), AILE_BSD, _BSD_ERR + ": warn", _S, degisken=True),
    _k("warnx", "void", ("const char *",), AILE_BSD, _BSD_ERR + ": warnx", _S, degisken=True),
    _k("vwarn", "void", ("const char *", "va_list"), AILE_BSD, _BSD_ERR + ": vwarn", _S),
    _k("vwarnx", "void", ("const char *", "va_list"), AILE_BSD, _BSD_ERR + ": vwarnx", _S),
    _k("strlcpy", "size_t", ("char *", "const char *", "size_t"), AILE_BSD,
       "BSD libc kılavuzu strlcpy(3) (OpenBSD 2.4); POSIX.1-2024", _S),
    _k("strlcat", "size_t", ("char *", "const char *", "size_t"), AILE_BSD,
       "BSD libc kılavuzu strlcat(3) (OpenBSD 2.4); POSIX.1-2024", _S),
    _k("strtonum", "long long", ("const char *", "long long", "long long", "const char **"), AILE_BSD,
       "BSD libc kılavuzu strtonum(3) (OpenBSD 3.6)", _S),

    # (e) ileti çevirisi
    _k("gettext", "char *", ("const char *",), AILE_GETTEXT, _GETTEXT, _B),
    _k("dgettext", "char *", ("const char *", "const char *"), AILE_GETTEXT, _GETTEXT, _B),
    _k("dcgettext", "char *", ("const char *", "const char *", "int"), AILE_GETTEXT, _GETTEXT, _B),

    # (f) GK-KT2: ISO C §7.24 <string.h>
    _k("memcpy", "void *", ("void *", "const void *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.2.1: memcpy", _S),
    _k("memmove", "void *", ("void *", "const void *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.2.2: memmove", _S),
    _k("strcpy", "char *", ("char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.2.3: strcpy", _S),
    _k("strncpy", "char *", ("char *", "const char *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.2.4: strncpy", _S),
    _k("strcat", "char *", ("char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.3.1: strcat", _S),
    _k("strncat", "char *", ("char *", "const char *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.3.2: strncat", _S),
    _k("memcmp", "int", ("const void *", "const void *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.4.1: memcmp", _S),
    _k("strcmp", "int", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.4.2: strcmp", _S),
    _k("strcoll", "int", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.4.3: strcoll", _S),
    _k("strncmp", "int", ("const char *", "const char *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.4.4: strncmp", _S),
    _k("strxfrm", "size_t", ("char *", "const char *", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.4.5: strxfrm", _S),
    _k("memchr", "void *", ("const void *", "int", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.5.1: memchr", _S),
    _k("strchr", "char *", ("const char *", "int"), AILE_ISO_STRING, _ISO + " §7.24.5.2: strchr", _S),
    _k("strcspn", "size_t", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.5.3: strcspn", _S),
    _k("strpbrk", "char *", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.5.4: strpbrk", _S),
    _k("strrchr", "char *", ("const char *", "int"), AILE_ISO_STRING, _ISO + " §7.24.5.5: strrchr", _S),
    _k("strspn", "size_t", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.5.6: strspn", _S),
    _k("strstr", "char *", ("const char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.5.7: strstr", _S),
    _k("strtok", "char *", ("char *", "const char *"), AILE_ISO_STRING, _ISO + " §7.24.5.8: strtok", _S),
    _k("memset", "void *", ("void *", "int", "size_t"), AILE_ISO_STRING, _ISO + " §7.24.6.1: memset", _S),
    _k("strerror", "char *", ("int",), AILE_ISO_STRING, _ISO + " §7.24.6.2: strerror", _S),
    _k("strlen", "size_t", ("const char *",), AILE_ISO_STRING, _ISO + " §7.24.6.3: strlen", _S),
    _k("strdup", "char *", ("const char *",), AILE_ISO_STRING, _POSIX + ": strdup", _S),
    _k("strndup", "char *", ("const char *", "size_t"), AILE_ISO_STRING, _POSIX + ": strndup", _S),
    _k("strnlen", "size_t", ("const char *", "size_t"), AILE_ISO_STRING, _POSIX + ": strlen / strnlen", _S),
    _k("stpcpy", "char *", ("char *", "const char *"), AILE_ISO_STRING, _POSIX + ": stpcpy", _S),
    _k("strtok_r", "char *", ("char *", "const char *", "char **"), AILE_ISO_STRING, _POSIX + ": strtok / strtok_r", _S),
    _k("strsignal", "char *", ("int",), AILE_ISO_STRING, _POSIX + ": strsignal", _S),
    _k("strcasecmp", "int", ("const char *", "const char *"), AILE_ISO_STRING,
       _POSIX + ": strcasecmp (<strings.h>)", _S),
    _k("strncasecmp", "int", ("const char *", "const char *", "size_t"), AILE_ISO_STRING,
       _POSIX + ": strcasecmp / strncasecmp (<strings.h>)", _S),

    # (g) GK-KT2: ISO C §7.22 <stdlib.h> (+ POSIX ekleri)
    _k("atof", "double", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.1.1: atof", _S),
    _k("atoi", "int", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.1.2: atoi", _S),
    _k("atol", "long", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.1.2: atol", _S),
    _k("atoll", "long long", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.1.2: atoll", _S),
    _k("strtod", "double", ("const char *", "char **"), AILE_ISO_STDLIB, _ISO + " §7.22.1.3: strtod", _S),
    _k("strtof", "float", ("const char *", "char **"), AILE_ISO_STDLIB, _ISO + " §7.22.1.3: strtof", _S),
    _k("strtold", "long double", ("const char *", "char **"), AILE_ISO_STDLIB, _ISO + " §7.22.1.3: strtold", _S),
    _k("strtol", "long", ("const char *", "char **", "int"), AILE_ISO_STDLIB, _ISO + " §7.22.1.4: strtol", _S),
    _k("strtoll", "long long", ("const char *", "char **", "int"), AILE_ISO_STDLIB, _ISO + " §7.22.1.4: strtoll", _S),
    _k("strtoul", "unsigned long", ("const char *", "char **", "int"), AILE_ISO_STDLIB,
       _ISO + " §7.22.1.4: strtoul", _S),
    _k("strtoull", "unsigned long long", ("const char *", "char **", "int"), AILE_ISO_STDLIB,
       _ISO + " §7.22.1.4: strtoull", _S),
    _k("rand", "int", (), AILE_ISO_STDLIB, _ISO + " §7.22.2.1: rand", _S),
    _k("srand", "void", ("unsigned int",), AILE_ISO_STDLIB, _ISO + " §7.22.2.2: srand", _S),
    _k("calloc", "void *", ("size_t", "size_t"), AILE_ISO_STDLIB, _ISO + " §7.22.3.2: calloc", _S),
    _k("free", "void", ("void *",), AILE_ISO_STDLIB, _ISO + " §7.22.3.3: free", _S),
    _k("malloc", "void *", ("size_t",), AILE_ISO_STDLIB, _ISO + " §7.22.3.4: malloc", _S),
    _k("realloc", "void *", ("void *", "size_t"), AILE_ISO_STDLIB, _ISO + " §7.22.3.5: realloc", _S),
    _k("atexit", "int", ("void (*)(void)",), AILE_ISO_STDLIB, _ISO + " §7.22.4.2: atexit", _S),
    _k("getenv", "char *", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.4.6: getenv", _S),
    _k("system", "int", ("const char *",), AILE_ISO_STDLIB, _ISO + " §7.22.4.8: system", _S),
    _k("bsearch", "void *", ("const void *", "const void *", "size_t", "size_t",
                             "int (*)(const void *, const void *)"), AILE_ISO_STDLIB,
       _ISO + " §7.22.5.1: bsearch", _S),
    _k("qsort", "void", ("void *", "size_t", "size_t", "int (*)(const void *, const void *)"), AILE_ISO_STDLIB,
       _ISO + " §7.22.5.2: qsort", _S),
    _k("abs", "int", ("int",), AILE_ISO_STDLIB, _ISO + " §7.22.6.1: abs", _S),
    _k("labs", "long", ("long",), AILE_ISO_STDLIB, _ISO + " §7.22.6.1: labs", _S),
    _k("llabs", "long long", ("long long",), AILE_ISO_STDLIB, _ISO + " §7.22.6.1: llabs", _S),
    _k("mblen", "int", ("const char *", "size_t"), AILE_ISO_STDLIB, _ISO + " §7.22.7.1: mblen", _S),
    _k("mbtowc", "int", ("wchar_t *", "const char *", "size_t"), AILE_ISO_STDLIB, _ISO + " §7.22.7.2: mbtowc", _S),
    _k("wctomb", "int", ("char *", "wchar_t"), AILE_ISO_STDLIB, _ISO + " §7.22.7.3: wctomb", _S),
    _k("mbstowcs", "size_t", ("wchar_t *", "const char *", "size_t"), AILE_ISO_STDLIB,
       _ISO + " §7.22.8.1: mbstowcs", _S),
    _k("wcstombs", "size_t", ("char *", "const wchar_t *", "size_t"), AILE_ISO_STDLIB,
       _ISO + " §7.22.8.2: wcstombs", _S),
    _k("setenv", "int", ("const char *", "const char *", "int"), AILE_ISO_STDLIB, _POSIX + ": setenv", _S),
    _k("unsetenv", "int", ("const char *",), AILE_ISO_STDLIB, _POSIX + ": unsetenv", _S),
    _k("mkstemp", "int", ("char *",), AILE_ISO_STDLIB, _POSIX + ": mkdtemp / mkstemp", _S),
    _k("mkdtemp", "char *", ("char *",), AILE_ISO_STDLIB, _POSIX + ": mkdtemp / mkstemp", _S),
    _k("realpath", "char *", ("const char *", "char *"), AILE_ISO_STDLIB, _POSIX + ": realpath", _S),
    _k("posix_memalign", "int", ("void **", "size_t", "size_t"), AILE_ISO_STDLIB, _POSIX + ": posix_memalign", _S),

    # (h) GK-KT2: ISO C §7.21 <stdio.h> (+ POSIX ekleri)
    _k("remove", "int", ("const char *",), AILE_ISO_STDIO, _ISO + " §7.21.4.1: remove", _S),
    _k("rename", "int", ("const char *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.4.2: rename", _S),
    _k("tmpfile", "FILE *", (), AILE_ISO_STDIO, _ISO + " §7.21.4.3: tmpfile", _S),
    _k("fclose", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.5.1: fclose", _S),
    _k("fflush", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.5.2: fflush", _S),
    _k("fopen", "FILE *", ("const char *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.5.3: fopen", _S),
    _k("freopen", "FILE *", ("const char *", "const char *", "FILE *"), AILE_ISO_STDIO,
       _ISO + " §7.21.5.4: freopen", _S),
    _k("setbuf", "void", ("FILE *", "char *"), AILE_ISO_STDIO, _ISO + " §7.21.5.5: setbuf", _S),
    _k("setvbuf", "int", ("FILE *", "char *", "int", "size_t"), AILE_ISO_STDIO, _ISO + " §7.21.5.6: setvbuf", _S),
    _k("fprintf", "int", ("FILE *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.6.1: fprintf", _S,
       degisken=True),
    _k("fscanf", "int", ("FILE *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.6.2: fscanf", _S,
       degisken=True),
    _k("printf", "int", ("const char *",), AILE_ISO_STDIO, _ISO + " §7.21.6.3: printf", _S, degisken=True),
    _k("scanf", "int", ("const char *",), AILE_ISO_STDIO, _ISO + " §7.21.6.4: scanf", _S, degisken=True),
    _k("snprintf", "int", ("char *", "size_t", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.6.5: snprintf", _S,
       degisken=True),
    _k("sprintf", "int", ("char *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.6.6: sprintf", _S,
       degisken=True),
    _k("sscanf", "int", ("const char *", "const char *"), AILE_ISO_STDIO, _ISO + " §7.21.6.7: sscanf", _S,
       degisken=True),
    _k("vfprintf", "int", ("FILE *", "const char *", "va_list"), AILE_ISO_STDIO, _ISO + " §7.21.6.8: vfprintf", _S),
    _k("vprintf", "int", ("const char *", "va_list"), AILE_ISO_STDIO, _ISO + " §7.21.6.10: vprintf", _S),
    _k("vsnprintf", "int", ("char *", "size_t", "const char *", "va_list"), AILE_ISO_STDIO,
       _ISO + " §7.21.6.12: vsnprintf", _S),
    _k("vsprintf", "int", ("char *", "const char *", "va_list"), AILE_ISO_STDIO, _ISO + " §7.21.6.13: vsprintf", _S),
    _k("fgetc", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.7.1: fgetc", _S),
    _k("fgets", "char *", ("char *", "int", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.7.2: fgets", _S),
    _k("fputc", "int", ("int", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.7.3: fputc", _S),
    _k("fputs", "int", ("const char *", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.7.4: fputs", _S),
    _k("getc", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.7.5: getc", _S),
    _k("getchar", "int", (), AILE_ISO_STDIO, _ISO + " §7.21.7.6: getchar", _S),
    _k("putc", "int", ("int", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.7.7: putc", _S),
    _k("putchar", "int", ("int",), AILE_ISO_STDIO, _ISO + " §7.21.7.8: putchar", _S),
    _k("puts", "int", ("const char *",), AILE_ISO_STDIO, _ISO + " §7.21.7.9: puts", _S),
    _k("ungetc", "int", ("int", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.7.10: ungetc", _S),
    _k("fread", "size_t", ("void *", "size_t", "size_t", "FILE *"), AILE_ISO_STDIO, _ISO + " §7.21.8.1: fread", _S),
    _k("fwrite", "size_t", ("const void *", "size_t", "size_t", "FILE *"), AILE_ISO_STDIO,
       _ISO + " §7.21.8.2: fwrite", _S),
    _k("fseek", "int", ("FILE *", "long", "int"), AILE_ISO_STDIO, _ISO + " §7.21.9.2: fseek", _S),
    _k("ftell", "long", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.9.4: ftell", _S),
    _k("rewind", "void", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.9.5: rewind", _S),
    _k("clearerr", "void", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.10.1: clearerr", _S),
    _k("feof", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.10.2: feof", _S),
    _k("ferror", "int", ("FILE *",), AILE_ISO_STDIO, _ISO + " §7.21.10.3: ferror", _S),
    _k("perror", "void", ("const char *",), AILE_ISO_STDIO, _ISO + " §7.21.10.4: perror", _S),
    _k("fileno", "int", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": fileno", _S),
    _k("fdopen", "FILE *", ("int", "const char *"), AILE_ISO_STDIO, _POSIX + ": fdopen", _S),
    _k("popen", "FILE *", ("const char *", "const char *"), AILE_ISO_STDIO, _POSIX + ": popen", _S),
    _k("pclose", "int", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": pclose", _S),
    _k("getline", "ssize_t", ("char **", "size_t *", "FILE *"), AILE_ISO_STDIO, _POSIX + ": getdelim / getline", _S),
    _k("getdelim", "ssize_t", ("char **", "size_t *", "int", "FILE *"), AILE_ISO_STDIO,
       _POSIX + ": getdelim / getline", _S),
    _k("fseeko", "int", ("FILE *", "off_t", "int"), AILE_ISO_STDIO, _POSIX + ": fseek / fseeko", _S),
    _k("ftello", "off_t", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": ftell / ftello", _S),
    _k("flockfile", "void", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": flockfile / funlockfile", _S),
    _k("funlockfile", "void", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": flockfile / funlockfile", _S),
    _k("getc_unlocked", "int", ("FILE *",), AILE_ISO_STDIO, _POSIX + ": getc_unlocked", _S),
    _k("putc_unlocked", "int", ("int", "FILE *"), AILE_ISO_STDIO, _POSIX + ": putc_unlocked", _S),

    # (i) GK-KT2: POSIX.1-2017 sistem arayüzleri (<unistd.h>, <fcntl.h>, <sys/stat.h>, <sys/wait.h>,
    # <signal.h>, <time.h>, <sys/time.h>, <dirent.h>)
    _k("close", "int", ("int",), AILE_POSIX_SISTEM, _POSIX + ": close", _S),
    _k("read", "ssize_t", ("int", "void *", "size_t"), AILE_POSIX_SISTEM, _POSIX + ": read", _S),
    _k("write", "ssize_t", ("int", "const void *", "size_t"), AILE_POSIX_SISTEM, _POSIX + ": write", _S),
    _k("lseek", "off_t", ("int", "off_t", "int"), AILE_POSIX_SISTEM, _POSIX + ": lseek", _S),
    _k("pread", "ssize_t", ("int", "void *", "size_t", "off_t"), AILE_POSIX_SISTEM, _POSIX + ": pread / read", _S),
    _k("pwrite", "ssize_t", ("int", "const void *", "size_t", "off_t"), AILE_POSIX_SISTEM,
       _POSIX + ": pwrite / write", _S),
    _k("unlink", "int", ("const char *",), AILE_POSIX_SISTEM, _POSIX + ": unlink", _S),
    _k("rmdir", "int", ("const char *",), AILE_POSIX_SISTEM, _POSIX + ": rmdir", _S),
    _k("chdir", "int", ("const char *",), AILE_POSIX_SISTEM, _POSIX + ": chdir", _S),
    _k("fchdir", "int", ("int",), AILE_POSIX_SISTEM, _POSIX + ": fchdir", _S),
    _k("getcwd", "char *", ("char *", "size_t"), AILE_POSIX_SISTEM, _POSIX + ": getcwd", _S),
    _k("dup", "int", ("int",), AILE_POSIX_SISTEM, _POSIX + ": dup / dup2", _S),
    _k("dup2", "int", ("int", "int"), AILE_POSIX_SISTEM, _POSIX + ": dup / dup2", _S),
    _k("pipe", "int", ("int *",), AILE_POSIX_SISTEM, _POSIX + ": pipe (`int fildes[2]`: parametre işaretçiye bozunur)", _S),
    _k("fork", "pid_t", (), AILE_POSIX_SISTEM, _POSIX + ": fork", _S),
    _k("getpid", "pid_t", (), AILE_POSIX_SISTEM, _POSIX + ": getpid", _S),
    _k("getppid", "pid_t", (), AILE_POSIX_SISTEM, _POSIX + ": getppid", _S),
    _k("getuid", "uid_t", (), AILE_POSIX_SISTEM, _POSIX + ": getuid", _S),
    _k("geteuid", "uid_t", (), AILE_POSIX_SISTEM, _POSIX + ": geteuid", _S),
    _k("getgid", "gid_t", (), AILE_POSIX_SISTEM, _POSIX + ": getgid", _S),
    _k("getegid", "gid_t", (), AILE_POSIX_SISTEM, _POSIX + ": getegid", _S),
    _k("isatty", "int", ("int",), AILE_POSIX_SISTEM, _POSIX + ": isatty", _S),
    _k("access", "int", ("const char *", "int"), AILE_POSIX_SISTEM, _POSIX + ": access", _S),
    _k("readlink", "ssize_t", ("const char *", "char *", "size_t"), AILE_POSIX_SISTEM, _POSIX + ": readlink", _S),
    _k("symlink", "int", ("const char *", "const char *"), AILE_POSIX_SISTEM, _POSIX + ": symlink", _S),
    _k("link", "int", ("const char *", "const char *"), AILE_POSIX_SISTEM, _POSIX + ": link", _S),
    _k("sleep", "unsigned int", ("unsigned int",), AILE_POSIX_SISTEM, _POSIX + ": sleep", _S),
    _k("alarm", "unsigned int", ("unsigned int",), AILE_POSIX_SISTEM, _POSIX + ": alarm", _S),
    _k("execvp", "int", ("const char *", "char *const *"), AILE_POSIX_SISTEM,
       _POSIX + ": exec (`char *const argv[]`: parametre işaretçiye bozunur)", _S),
    _k("execv", "int", ("const char *", "char *const *"), AILE_POSIX_SISTEM, _POSIX + ": exec", _S),
    _k("execve", "int", ("const char *", "char *const *", "char *const *"), AILE_POSIX_SISTEM, _POSIX + ": exec", _S),
    _k("sysconf", "long", ("int",), AILE_POSIX_SISTEM, _POSIX + ": sysconf", _S),
    _k("ftruncate", "int", ("int", "off_t"), AILE_POSIX_SISTEM, _POSIX + ": ftruncate", _S),
    _k("fsync", "int", ("int",), AILE_POSIX_SISTEM, _POSIX + ": fsync", _S),
    _k("setsid", "pid_t", (), AILE_POSIX_SISTEM, _POSIX + ": setsid", _S),
    _k("gethostname", "int", ("char *", "size_t"), AILE_POSIX_SISTEM, _POSIX + ": gethostname", _S),
    _k("chown", "int", ("const char *", "uid_t", "gid_t"), AILE_POSIX_SISTEM, _POSIX + ": chown", _S),
    _k("fchown", "int", ("int", "uid_t", "gid_t"), AILE_POSIX_SISTEM, _POSIX + ": fchown", _S),
    _k("ttyname", "char *", ("int",), AILE_POSIX_SISTEM, _POSIX + ": ttyname", _S),
    _k("open", "int", ("const char *", "int"), AILE_POSIX_SISTEM, _POSIX + ": open (`int open(const char *, int, ...)`)", _S,
       degisken=True),
    _k("fcntl", "int", ("int", "int"), AILE_POSIX_SISTEM, _POSIX + ": fcntl (`int fcntl(int, int, ...)`)", _S,
       degisken=True),
    _k("stat", "int", ("const char *", "struct stat *"), AILE_POSIX_SISTEM, _POSIX + ": fstatat / stat", _S),
    _k("lstat", "int", ("const char *", "struct stat *"), AILE_POSIX_SISTEM, _POSIX + ": fstatat / lstat", _S),
    _k("fstat", "int", ("int", "struct stat *"), AILE_POSIX_SISTEM, _POSIX + ": fstat", _S),
    _k("mkdir", "int", ("const char *", "mode_t"), AILE_POSIX_SISTEM, _POSIX + ": mkdir", _S),
    _k("chmod", "int", ("const char *", "mode_t"), AILE_POSIX_SISTEM, _POSIX + ": chmod", _S),
    _k("fchmod", "int", ("int", "mode_t"), AILE_POSIX_SISTEM, _POSIX + ": fchmod", _S),
    _k("umask", "mode_t", ("mode_t",), AILE_POSIX_SISTEM, _POSIX + ": umask", _S),
    _k("waitpid", "pid_t", ("pid_t", "int *", "int"), AILE_POSIX_SISTEM, _POSIX + ": wait / waitpid", _S),
    _k("kill", "int", ("pid_t", "int"), AILE_POSIX_SISTEM, _POSIX + ": kill", _S),
    _k("raise", "int", ("int",), AILE_POSIX_SISTEM, _ISO + " §7.14.2.1: raise", _S),
    _k("sigemptyset", "int", ("sigset_t *",), AILE_POSIX_SISTEM, _POSIX + ": sigemptyset", _S),
    _k("sigfillset", "int", ("sigset_t *",), AILE_POSIX_SISTEM, _POSIX + ": sigfillset", _S),
    _k("sigaddset", "int", ("sigset_t *", "int"), AILE_POSIX_SISTEM, _POSIX + ": sigaddset", _S),
    _k("sigdelset", "int", ("sigset_t *", "int"), AILE_POSIX_SISTEM, _POSIX + ": sigdelset", _S),
    _k("sigprocmask", "int", ("int", "const sigset_t *", "sigset_t *"), AILE_POSIX_SISTEM,
       _POSIX + ": pthread_sigmask / sigprocmask", _S),
    _k("sigaction", "int", ("int", "const struct sigaction *", "struct sigaction *"), AILE_POSIX_SISTEM,
       _POSIX + ": sigaction", _S),
    _k("time", "time_t", ("time_t *",), AILE_POSIX_SISTEM, _ISO + " §7.27.2.4: time", _S),
    _k("mktime", "time_t", ("struct tm *",), AILE_POSIX_SISTEM, _ISO + " §7.27.2.3: mktime", _S),
    _k("difftime", "double", ("time_t", "time_t"), AILE_POSIX_SISTEM, _ISO + " §7.27.2.2: difftime", _S),
    _k("localtime", "struct tm *", ("const time_t *",), AILE_POSIX_SISTEM, _ISO + " §7.27.3.4: localtime", _S),
    _k("gmtime", "struct tm *", ("const time_t *",), AILE_POSIX_SISTEM, _ISO + " §7.27.3.3: gmtime", _S),
    _k("localtime_r", "struct tm *", ("const time_t *", "struct tm *"), AILE_POSIX_SISTEM,
       _POSIX + ": localtime / localtime_r", _S),
    _k("gmtime_r", "struct tm *", ("const time_t *", "struct tm *"), AILE_POSIX_SISTEM,
       _POSIX + ": gmtime / gmtime_r", _S),
    _k("strftime", "size_t", ("char *", "size_t", "const char *", "const struct tm *"), AILE_POSIX_SISTEM,
       _ISO + " §7.27.3.5: strftime", _S),
    _k("nanosleep", "int", ("const struct timespec *", "struct timespec *"), AILE_POSIX_SISTEM,
       _POSIX + ": nanosleep", _S),
    _k("gettimeofday", "int", ("struct timeval *", "void *"), AILE_POSIX_SISTEM, _POSIX + ": gettimeofday", _S),
    _k("opendir", "DIR *", ("const char *",), AILE_POSIX_SISTEM, _POSIX + ": fdopendir / opendir", _S),
    _k("fdopendir", "DIR *", ("int",), AILE_POSIX_SISTEM, _POSIX + ": fdopendir / opendir", _S),
    _k("readdir", "struct dirent *", ("DIR *",), AILE_POSIX_SISTEM, _POSIX + ": readdir", _S),
    _k("closedir", "int", ("DIR *",), AILE_POSIX_SISTEM, _POSIX + ": closedir", _S),
    _k("dirfd", "int", ("DIR *",), AILE_POSIX_SISTEM, _POSIX + ": dirfd", _S),

    # (j) GK-KT2: BSD bellek / dize ekleri
    _k("bzero", "void", ("void *", "size_t"), AILE_BSD_BELLEK,
       "BSD libc kılavuzu bzero(3) (4.3BSD); POSIX.1-2001 <strings.h> (POSIX.1-2008'de kaldırıldı)", _S),
    _k("strsep", "char *", ("char **", "const char *"), AILE_BSD_BELLEK, "BSD libc kılavuzu strsep(3) (4.4BSD)", _S),
)

#: C adı → kayıt (salt okunur).
TABLO: Mapping[str, Kayit] = MappingProxyType({k.ad: k for k in _KAYITLAR})
assert len(TABLO) == len(_KAYITLAR), "tabloda yinelenen ad"

#: Belgeli sözleşmesi "dönmez" olan kayıtların C adları (K1 / K2 kullanacak; bağlama bu pakette yok).
DONMEYEN_ADLAR: frozenset[str] = frozenset(k.ad for k in _KAYITLAR if k.donmez)


# ---------------------------------------------------------------------------
# Biçim ve ad
# ---------------------------------------------------------------------------
def bicim_oku(calistirilabilir_bicim: str | None) -> str | None:
    """Ghidra'nın ``program_info.executable_format`` değerinden biçim (bilinmiyorsa None)."""
    s = str(calistirilabilir_bicim or "")
    if "Mach-O" in s:
        return BICIM_MACHO
    if "(ELF)" in s or s.startswith("Executable and Linking Format"):
        return BICIM_ELF
    return None


def c_adi(ad: str, bicim: str | None) -> str | None:
    """Koddaki (simge biçimli) addan C adı; Mach-O'da baştaki tek ``_`` atılır.

    Mach-O'da ``_`` ile başlamayan içe aktarılan ad C simgesi değildir (None). Biçim
    bilinmiyorsa ad olduğu gibi döner (ELF'te simge adı = C adı).
    """
    if bicim == BICIM_MACHO:
        return ad[1:] if ad.startswith("_") and len(ad) > 1 else None
    return ad


def ara(ad: str, bicim: str | None) -> Kayit | None:
    c = c_adi(ad, bicim)
    return None if c is None else TABLO.get(c)


# ---------------------------------------------------------------------------
# Bildirim metni
# ---------------------------------------------------------------------------
def bildirim_metni(kayit: Kayit, yazim_adi: str | None = None) -> str:
    """Kaydın C bildirimi (``;`` dahil); ``yazim_adi`` koddaki ad (Mach-O: simge biçimi)."""
    ad = yazim_adi or kayit.ad
    parametreler = list(kayit.parametreler) or ["void"]
    if kayit.degisken:
        if not kayit.parametreler:
            raise ValueError(f"değişken argümanlı işlevin sabit parametresi yok: {kayit.ad}")
        parametreler.append("...")
    donus = kayit.donus
    ayirici = "" if donus.endswith("*") else " "
    on = "_Noreturn " if kayit.donmez else ""
    return f"{on}{donus}{ayirici}{ad}({', '.join(parametreler)});"


def tip_adlari(kayit: Kayit) -> tuple[str, ...]:
    """Bildirimin andığı tip adları: typedef adları ve ``struct X`` / ``union X`` etiketleri."""
    adlar: set[str] = set()
    for parca in (kayit.donus, *kayit.parametreler):
        etiketli = {m.group(2) for m in _ETIKET_RE.finditer(parca)}
        adlar |= {f"{m.group(1)} {m.group(2)}" for m in _ETIKET_RE.finditer(parca)}
        for t in _AD_RE.findall(parca):
            if t not in _C_SOZCUKLERI and t not in etiketli:
                adlar.add(t)
    return tuple(sorted(adlar))


@dataclass(frozen=True)
class TabloCevabi:
    """``Arayici``'nın bir ad için cevabı (``bildirim.evren_kur``'un bağlanma noktası okur)."""

    kayit: Kayit
    satir: str | None                 # yazılacak bildirim (tamamlanmamış etiket bildirimleri dahil)
    tip_eksik: tuple[str, ...]        # kümede olmayan typedef adları (doluysa satır None)
    eksik_etiketler: tuple[str, ...]  # bildirimin önüne tamamlanmamış bildirimi yazılan etiketler


def cevap(kayit: Kayit, yazim_adi: str, bilinen_tipler: Iterable[str]) -> TabloCevabi:
    tipler = frozenset(bilinen_tipler)
    etiketler, eksik = [], []
    for t in tip_adlari(kayit):
        if t in tipler:
            continue
        (etiketler if " " in t else eksik).append(t)
    if eksik:
        return TabloCevabi(kayit=kayit, satir=None, tip_eksik=tuple(eksik), eksik_etiketler=())
    on = "".join(f"{t}; " for t in etiketler)
    return TabloCevabi(kayit=kayit, satir=on + bildirim_metni(kayit, yazim_adi), tip_eksik=(),
                       eksik_etiketler=tuple(etiketler))


# ---------------------------------------------------------------------------
# GK-VT3: kitaplık VERİLERİ (işlev kayıtlarından ayrı kayıt türü)
# ---------------------------------------------------------------------------
# Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-VT3_on_kayit.md`` §1. Aynı olgu
# kuralları: C adı → tip, ``kaynak`` (belge ve bölüm), ``dogrulama`` (``sdk``: macOS SDK
# başlığında bildiriliyor ve tablodaki bildirim başlıktan sonra yeniden yazılınca
# ``clang -fsyntax-only`` hatasız; ``belge``: SDK'da yok ya da SDK'da makro). Makroyla sunulan
# adlarda koddaki gerçek simge yazılır (macOS ``stderr`` = ``__stderrp``). Tipinden emin
# olunmayan ad girmez; ``TABLOYA_GIRMEYEN_VERI``'de nedeniyle listelenir.
AILE_VERI_STDIO = "veri_stdio"     # standart akışlar
AILE_VERI_GETOPT = "veri_getopt"   # getopt(3) dış değişkenleri
AILE_VERI_SUREC = "veri_surec"     # süreç ortamı / program adı
AILE_VERI_YEREL = "veri_yerel"     # yerel ayar

VERI_AILELERI = (AILE_VERI_STDIO, AILE_VERI_GETOPT, AILE_VERI_SUREC, AILE_VERI_YEREL)


@dataclass(frozen=True)
class VeriKaydi:
    """Veri tablosunun bir satırı (olgu): içe aktarılan kitaplık nesnesinin C tipi."""

    ad: str          # C adı
    tip: str         # nesnenin C tipi (tekil; dizi tipli kayıt bu dilimde yok)
    aile: str
    kaynak: str      # yayımlanmış belge ve bölüm adı
    dogrulama: str   # DOGRULAMA_SDK | DOGRULAMA_BELGE


_STDIO_ISO = ("ISO/IEC 9899:2011 §7.21.1 (stdin / stdout / stderr: `FILE *` tipli ifadeler); "
              "glibc kılavuzu §12.2 Standard Streams (`FILE * stdin` … değişken olarak bildirilir)")
_STDIO_APPLE = "Apple Libc / macOS SDK _stdio.h (`stdin` / `stdout` / `stderr` makrolarının simgesi)"
_GETOPT = _POSIX + ": getopt (dış değişkenler optarg, optind, opterr, optopt); macOS SDK unistd.h"
_GLIBC_HATA = "glibc kılavuzu §2.3 Error Messages (program_invocation_name / _short_name; GNU eki)"

_VERI_KAYITLARI: tuple[VeriKaydi, ...] = (
    VeriKaydi("stdin", "FILE *", AILE_VERI_STDIO, _STDIO_ISO, _B),
    VeriKaydi("stdout", "FILE *", AILE_VERI_STDIO, _STDIO_ISO, _B),
    VeriKaydi("stderr", "FILE *", AILE_VERI_STDIO, _STDIO_ISO, _B),
    VeriKaydi("__stdinp", "FILE *", AILE_VERI_STDIO, _STDIO_APPLE, _S),
    VeriKaydi("__stdoutp", "FILE *", AILE_VERI_STDIO, _STDIO_APPLE, _S),
    VeriKaydi("__stderrp", "FILE *", AILE_VERI_STDIO, _STDIO_APPLE, _S),
    VeriKaydi("optarg", "char *", AILE_VERI_GETOPT, _GETOPT, _S),
    VeriKaydi("optind", "int", AILE_VERI_GETOPT, _GETOPT, _S),
    VeriKaydi("opterr", "int", AILE_VERI_GETOPT, _GETOPT, _S),
    VeriKaydi("optopt", "int", AILE_VERI_GETOPT, _GETOPT, _S),
    VeriKaydi("environ", "char **", AILE_VERI_SUREC,
              _POSIX + ": exec (`extern char **environ;`); macOS SDK C başlıklarında bildirilmiyor", _B),
    VeriKaydi("program_invocation_name", "char *", AILE_VERI_SUREC, _GLIBC_HATA, _B),
    VeriKaydi("program_invocation_short_name", "char *", AILE_VERI_SUREC, _GLIBC_HATA, _B),
    VeriKaydi("__mb_cur_max", "int", AILE_VERI_YEREL,
              "Apple Libc / macOS SDK _stdlib.h (`extern int __mb_cur_max;`)", _S),
)

#: C adı → veri kaydı (salt okunur; işlev tablosu ``TABLO``'dan ayrı).
VERI_TABLOSU: Mapping[str, VeriKaydi] = MappingProxyType({k.ad: k for k in _VERI_KAYITLARI})
assert len(VERI_TABLOSU) == len(_VERI_KAYITLARI), "veri tablosunda yinelenen ad"
assert not set(VERI_TABLOSU) & set(TABLO), "aynı ad hem işlev hem veri tablosunda"

#: Tabloya bilerek girmeyen kitaplık verisi adları ve nedeni (gönderim hüküm 2: listelenir).
TABLOYA_GIRMEYEN_VERI: Mapping[str, str] = MappingProxyType({
    "__stack_chk_guard": "tipi yayımlanmış bir başlıkta / standartta yok (glibc iç başlığı; macOS SDK bildirmiyor)",
    "errno": "makro; gerçek simge işlev (__errno_location / __error, işlev tablosunda)",
    "_DefaultRuneLocale": "tipi `_RuneLocale` kip tip kümesinde yok",
    "timezone": "POSIX'te `long` veri, macOS'ta işlev: biçime göre ayrım bu dilimde yok",
    "tzname": "dizi tipli (`char *[2]`): dizi kaydı bu dilimde yok",
    "sys_errlist": "dizi tipli ve glibc 2.32'de kaldırıldı",
    "sys_nerr": "glibc 2.32'de kaldırıldı",
    "sys_signame": "dizi tipli (BSD)",
    "h_errno": "makro (glibc: __h_errno_location)",
    "__progname": "yayımlanmış belge yok",
})


def veri_ara(simge: str, bicim: str | None) -> VeriKaydi | None:
    """İçe aktarılan veri SİMGESİ için kayıt (Mach-O'da baştaki tek ``_`` atılır)."""
    c = c_adi(simge, bicim)
    return None if c is None else VERI_TABLOSU.get(c)


def veri_bildirim_metni(kayit: VeriKaydi, yazim_adi: str | None = None) -> str:
    """Kaydın C bildirimi (``;`` dahil); ``yazim_adi`` koddaki ad (``_stderr`` …)."""
    ad = yazim_adi or kayit.ad
    ayirici = "" if kayit.tip.endswith("*") else " "
    return f"extern {kayit.tip}{ayirici}{ad};"


def veri_tip_adlari(kayit: VeriKaydi) -> tuple[str, ...]:
    """Veri bildiriminin andığı tip adları (C sözcükleri dışı)."""
    return tuple(sorted({t for t in _AD_RE.findall(kayit.tip) if t not in _C_SOZCUKLERI}))


@dataclass(frozen=True)
class VeriCevabi:
    """``Arayici.veri``'nin cevabı (``bildirim.evren_kur``'un veri tablosu dalı okur)."""

    kayit: VeriKaydi
    satir: str | None             # yazılacak bildirim; tip eksikse None
    tip_eksik: tuple[str, ...]    # kümede olmayan tip adları


def veri_cevap(kayit: VeriKaydi, yazim_adi: str, bilinen_tipler: Iterable[str]) -> VeriCevabi:
    tipler = frozenset(bilinen_tipler)
    eksik = tuple(t for t in veri_tip_adlari(kayit) if t not in tipler)
    if eksik:
        return VeriCevabi(kayit=kayit, satir=None, tip_eksik=eksik)
    return VeriCevabi(kayit=kayit, satir=veri_bildirim_metni(kayit, yazim_adi), tip_eksik=())


#: Yazımın simgeye eşlenme biçimi (ön kayıt §2 madde 2).
YAZIM_SIMGE = "simge"        # koddaki ad = simge adı
YAZIM_ORTUSME = "ortusme"    # ELF: `_` + simge (Ghidra'nın örtüşme / erişim öneki)
YAZIM_C = "c_adi"            # Mach-O: simgeden baştaki `_` atılmış C adı


def yazim_eslemesi(yazim: str, simge: str, bicim: str | None) -> str | None:
    """Koddaki ``yazim`` içe aktarılan ``simge``'nin nesnesini mi gösteriyor (hangi biçimde)?

    ELF (ya da bilinmeyen biçim): yazım = simge ya da ``_`` + simge. Mach-O: yazım = simge (ham)
    ya da simge[1:] (C adı). Yuva yazımı (``PTR_<simge>_<adres>``) burada eşlenmez: programın
    kendi verisidir (değeri simgenin adresi).
    """
    if yazim == simge:
        return YAZIM_SIMGE
    if bicim == BICIM_MACHO:
        return YAZIM_C if simge.startswith("_") and yazim == simge[1:] else None
    return YAZIM_ORTUSME if yazim == "_" + simge else None


def cikti_c_adlari(dizin: object) -> frozenset[str]:
    """GK-MÖ1: çıktının C adıyla yazdığı içe aktarım adları (``function_index.json``'ın ``c_adi`` alanı).

    Mach-O çıktısında içe aktarılan ``_X`` kodda ``X`` diye yazılır; bu adların Mach-O öneki zaten
    atılmıştır. Dizin yoksa ya da alan yoksa boş küme (eski çıktı: bütün adlar simge biçiminde).
    """
    kayitlar = dizin.get("fonksiyonlar") if isinstance(dizin, dict) else None
    return frozenset(
        k["c_adi"] for k in (kayitlar if isinstance(kayitlar, list) else [])
        if isinstance(k, dict) and isinstance(k.get("c_adi"), str) and k["c_adi"])


def ara_cikti(ad: str, bicim: str | None, c_adlari: frozenset[str] = frozenset()) -> Kayit | None:
    """Çıktıdaki ad için kayıt: C adıyla yazılmış ad (``c_adlari``) doğrudan, öbürü ``ara`` ile."""
    return TABLO.get(ad) if ad in c_adlari else ara(ad, bicim)


class Arayici:
    """Biçime bağlı arama: ``(koddaki ad, bilinen tipler) → TabloCevabi | None``.

    ``bildirim.evren_kur(..., imza_tablosu=Arayici(bicim))`` biçiminde verilir. ``c_adlari``
    (GK-MÖ1): çıktının C adıyla yazdığı adlar; bunlar tabloda doğrudan aranır.
    """

    def __init__(self, bicim: str | None, c_adlari: Iterable[str] = ()) -> None:
        self.bicim = bicim
        self.c_adlari = frozenset(c_adlari)

    def __call__(self, ad: str, bilinen_tipler: Iterable[str]) -> TabloCevabi | None:
        kayit = ara_cikti(ad, self.bicim, self.c_adlari)
        if kayit is None:
            return None
        return cevap(kayit, ad, bilinen_tipler)

    def veri(self, yazim: str, simge: str, bilinen_tipler: Iterable[str]) -> VeriCevabi | None:
        """GK-VT3: koddaki ``yazim`` içe aktarılan veri ``simge``'sini gösteriyorsa ve simgenin C adı
        veri tablosundaysa cevap (bildirim koddaki adla); değilse None."""
        if yazim_eslemesi(yazim, simge, self.bicim) is None:
            return None
        kayit = veri_ara(simge, self.bicim)
        if kayit is None:
            return None
        return veri_cevap(kayit, yazim, bilinen_tipler)
