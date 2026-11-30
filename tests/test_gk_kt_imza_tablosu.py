"""GK-KT: kitaplık imza tablosu (``karadul/reconstruction/gerikurma/imza_tablosu.py``).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKKT.md``. Makine denetimi 1 (SDK): adı
macOS SDK başlıklarında bildirilen her kayıt, başlıktan sonra yeniden yazılınca
``clang -fsyntax-only``'den geçmelidir (uyumsuz yeniden bildirim derleme hatasıdır).
Hiçbir derleme çıktısı çalıştırılmaz.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import imza_tablosu as I

DEPO = Path(__file__).resolve().parents[1]


def _derlenebilirlik():
    spec = importlib.util.spec_from_file_location(
        "gk_kt_derlenebilirlik_sinama", DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


CLANG = _derlenebilirlik().C_DERLEYICISI   # ölçüm aracının derleyicisi (tek tanım derlenebilirlik.py'de)
#: SDK sınamasının içerdiği başlıklar (tablonun ailelerini bildiren SDK başlıkları).
SDK_BASLIKLARI = (
    "stdio.h", "stdlib.h", "string.h", "stdarg.h", "stdint.h", "inttypes.h", "unistd.h", "err.h",
    "fnmatch.h", "pwd.h", "grp.h", "regex.h", "dlfcn.h", "langinfo.h", "poll.h", "locale.h", "time.h",
    "math.h", "setjmp.h", "assert.h", "errno.h", "ctype.h", "wchar.h",
)
_SDK_YOK = shutil.which(CLANG) is None or not Path(CLANG).exists()


def _on() -> str:
    return "".join(f"#include <{b}>\n" for b in SDK_BASLIKLARI)


def _ayracli(kayit: I.Kayit) -> str:
    """Bildirimin adı ayraç içinde: SDK'nın işlev benzeri makrosu (``strlcpy`` …) açılmaz."""
    metin = I.bildirim_metni(kayit)
    return re.sub(r"(?<![A-Za-z0-9_])%s\(" % re.escape(kayit.ad), f"({kayit.ad})(", metin, count=1)


def _derle(metin: str, dizin: Path) -> tuple[int, list[str]]:
    yol = dizin / "sina.c"
    yol.write_text(metin, encoding="utf-8")
    r = subprocess.run([CLANG, "-fsyntax-only", "-std=gnu11", "-fno-color-diagnostics", str(yol)],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=120)
    return r.returncode, [s for s in r.stderr.splitlines() if ": error: " in s]


def _hatali_satirlar(hatalar: list[str]) -> set[int]:
    out = set()
    for s in hatalar:
        m = re.search(r"sina\.c:(\d+):\d+: (?:fatal )?error: ", s)
        if m:
            out.add(int(m.group(1)))
    return out


@pytest.fixture(scope="module")
def onislenmis(tmp_path_factory) -> str:
    if _SDK_YOK:
        pytest.skip("clang yok")
    d = tmp_path_factory.mktemp("gkkt_sdk")
    yol = d / "b.c"
    yol.write_text(_on(), encoding="utf-8")
    r = subprocess.run([CLANG, "-E", "-P", "-std=gnu11", str(yol)], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, check=False, timeout=120)
    if r.returncode != 0:
        pytest.skip(f"SDK başlıkları önişlenemedi: {r.stderr[:200]}")
    return r.stdout


def _sdk_gorunur(ad: str, metin: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9_])%s\s*\(" % re.escape(ad), metin) is not None


# ---------------------------------------------------------------------------
# Tablonun yapısı
# ---------------------------------------------------------------------------
def test_tablo_alanlari_dolu_ve_tutarli():
    assert I.TABLO, "tablo boş"
    for ad, k in I.TABLO.items():
        assert ad == k.ad
        assert k.aile in I.TABLO_AILELERI, k
        assert k.dogrulama in (I.DOGRULAMA_SDK, I.DOGRULAMA_BELGE), k
        assert k.kaynak.strip(), k
        assert k.donus.strip(), k
        assert all(p.strip() and p != "void" for p in k.parametreler), k
        if k.degisken:
            assert k.parametreler, f"değişken argümanlı işlevin sabit parametresi olmalı: {ad}"


def test_donmeyen_adlar_kumesi_tablodan_turer():
    assert I.DONMEYEN_ADLAR == frozenset(k.ad for k in I.TABLO.values() if k.donmez)
    for ad in ("__stack_chk_fail", "__assert_fail", "__assert_rtn", "abort", "exit", "_exit", "_Exit",
               "longjmp", "err", "errx", "verr", "verrx"):
        assert ad in I.DONMEYEN_ADLAR, ad
    for ad in ("warn", "warnx", "vwarn", "vwarnx", "__cxa_finalize", "__fprintf_chk", "dcgettext"):
        assert ad not in I.DONMEYEN_ADLAR, ad


def test_bildirim_metni_bicimleri():
    T = I.TABLO
    assert I.bildirim_metni(T["__stack_chk_fail"]) == "_Noreturn void __stack_chk_fail(void);"
    assert I.bildirim_metni(T["__stack_chk_fail"], "___stack_chk_fail") == "_Noreturn void ___stack_chk_fail(void);"
    assert I.bildirim_metni(T["__fprintf_chk"]) == "int __fprintf_chk(FILE *, int, const char *, ...);"
    assert I.bildirim_metni(T["dcgettext"]) == "char *dcgettext(const char *, const char *, int);"
    assert I.bildirim_metni(T["err"]) == "_Noreturn void err(int, const char *, ...);"
    assert I.bildirim_metni(T["__cxa_atexit"]) == "int __cxa_atexit(void (*)(void *), void *, void *);"
    assert I.bildirim_metni(T["__errno_location"]) == "int *__errno_location(void);"


def test_imza_olgulari_cekirdek_kayitlar():
    """Belgedeki sayılar: sabit parametre sayısı, değişken argüman, dönüş tipi."""
    beklenen = {
        "__stack_chk_fail": (0, False, "void"), "__libc_start_main": (7, False, "int"),
        "__cxa_finalize": (1, False, "void"), "__cxa_atexit": (3, False, "int"),
        "__assert_fail": (4, False, "void"), "__fprintf_chk": (3, True, "int"),
        "__printf_chk": (2, True, "int"), "__sprintf_chk": (4, True, "int"),
        "__snprintf_chk": (5, True, "int"), "__vfprintf_chk": (4, False, "int"),
        "__vsnprintf_chk": (6, False, "int"), "__memcpy_chk": (4, False, "void *"),
        "__realpath_chk": (3, False, "char *"), "__isoc23_sscanf": (2, True, "int"),
        "__isoc23_strtol": (3, False, "long"), "dcgettext": (3, False, "char *"),
        "err": (2, True, "void"), "warnx": (1, True, "void"), "strlcat": (3, False, "size_t"),
        "strtonum": (4, False, "long long"), "regexec": (5, False, "int"),
    }
    for ad, (n, deg, donus) in beklenen.items():
        k = I.TABLO[ad]
        assert (k.parametre_sayisi, k.degisken, k.donus) == (n, deg, donus), ad


def test_kapsam_disi_adlar_tabloda_yok():
    for ad in ("__gmon_start__", "_ITM_registerTMCloneTable", "__fdelt_chk", "sqlite3_free",
               "event_del", "wmove", "getopt_long", "bindtextdomain", "fopen_DARWIN_EXTSN"):
        assert ad not in I.TABLO, ad


# ---------------------------------------------------------------------------
# Biçim ve arama (hüküm 7)
# ---------------------------------------------------------------------------
def test_bicim_oku():
    assert I.bicim_oku("Mac OS X Mach-O") == I.BICIM_MACHO
    assert I.bicim_oku("Executable and Linking Format (ELF)") == I.BICIM_ELF
    assert I.bicim_oku("Portable Executable (PE)") is None
    assert I.bicim_oku(None) is None


def test_macho_bastaki_tek_alt_cizgi_atilir():
    assert I.c_adi("___stack_chk_fail", I.BICIM_MACHO) == "__stack_chk_fail"
    assert I.c_adi("__exit", I.BICIM_MACHO) == "_exit"
    assert I.c_adi("_err", I.BICIM_MACHO) == "err"
    assert I.c_adi("err", I.BICIM_MACHO) is None          # Mach-O'da `_`'siz ad C simgesi değil
    assert I.ara("err", I.BICIM_MACHO) is None
    assert I.ara("__stack_chk_fail", I.BICIM_MACHO) is None   # C adı `_stack_chk_fail` olurdu
    assert I.ara("___stack_chk_fail", I.BICIM_MACHO).ad == "__stack_chk_fail"
    assert I.ara("__exit", I.BICIM_MACHO).ad == "_exit"


def test_elf_ad_oldugu_gibi():
    assert I.c_adi("__stack_chk_fail", I.BICIM_ELF) == "__stack_chk_fail"
    assert I.ara("__stack_chk_fail", I.BICIM_ELF).ad == "__stack_chk_fail"
    assert I.ara("___stack_chk_fail", I.BICIM_ELF) is None
    assert I.ara("_exit", I.BICIM_ELF).ad == "_exit"
    assert I.ara("__exit", I.BICIM_ELF) is None


def test_arayici_cevabi_tip_kurali():
    ara = I.Arayici(I.BICIM_ELF)
    assert ara("sqlite3_free", {"size_t"}) is None
    c = ara("__fprintf_chk", {"FILE"})
    assert c.satir == "int __fprintf_chk(FILE *, int, const char *, ...);" and not c.tip_eksik
    c = ara("__fprintf_chk", set())
    assert c.satir is None and c.tip_eksik == ("FILE",)
    c = ara("getpwuid", {"uid_t"})
    assert c.satir == "struct passwd; struct passwd *getpwuid(uid_t);"
    assert c.eksik_etiketler == ("struct passwd",)
    c = ara("getpwuid", {"uid_t", "struct passwd"})
    assert c.satir == "struct passwd *getpwuid(uid_t);" and c.eksik_etiketler == ()
    c = ara("getpwuid", {"struct passwd"})
    assert c.satir is None and c.tip_eksik == ("uid_t",)
    mac = I.Arayici(I.BICIM_MACHO)("___stack_chk_fail", set())
    assert mac.satir == "_Noreturn void ___stack_chk_fail(void);"


def test_tip_adlari():
    assert I.tip_adlari(I.TABLO["poll"]) == ("nfds_t", "struct pollfd")
    assert I.tip_adlari(I.TABLO["__ctype_b_loc"]) == ()
    assert I.tip_adlari(I.TABLO["__ctype_tolower_loc"]) == ("int32_t",)
    assert I.tip_adlari(I.TABLO["__vfprintf_chk"]) == ("FILE", "va_list")
    assert I.tip_adlari(I.TABLO["__libc_start_main"]) == ()


# ---------------------------------------------------------------------------
# Makine denetimi 1: SDK (hüküm 3)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_etiketi_gorunurlukle_tutarli(onislenmis):
    """`sdk` kaydın adı SDK'da bildirilir; `belge` kaydınki bildirilmez (etiket yanlış konmaz)."""
    yanlis = [(k.ad, k.dogrulama) for k in I.TABLO.values()
              if _sdk_gorunur(k.ad, onislenmis) != (k.dogrulama == I.DOGRULAMA_SDK)]
    assert yanlis == []


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_yeniden_bildirim_gecer(tmp_path):
    """Her `sdk` kaydı, SDK başlığından sonra yeniden yazılınca hatasız derlenir (H4)."""
    kayitlar = [k for k in I.TABLO.values() if k.dogrulama == I.DOGRULAMA_SDK]
    on = _on()
    satir0 = on.count("\n") + 1
    metin = on + "".join(_ayracli(k) + "\n" for k in kayitlar)
    kod, hatalar = _derle(metin, tmp_path)
    hatali = {kayitlar[s - satir0].ad for s in _hatali_satirlar(hatalar) if s >= satir0}
    assert kod == 0 and not hatali, (hatali, hatalar[:6])


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_sinamasi_uyumsuz_bildirimi_yakalar(tmp_path):
    """Sağlama: sınama yöntemi yanlış bir kaydı gerçekten düşürür (gevşek değil)."""
    for ad, bozuk in (("fnmatch", I.Kayit("fnmatch", "int", ("const char *", "const char *"), False,
                                           False, I.AILE_ISO_POSIX, "x", I.DOGRULAMA_SDK)),
                      ("err", I.Kayit("err", "void", ("int", "const char *"), False, True, I.AILE_BSD, "x",
                                      I.DOGRULAMA_SDK)),
                      ("strlcpy", I.Kayit("strlcpy", "int", ("char *", "const char *", "size_t"), False,
                                          False, I.AILE_BSD, "x", I.DOGRULAMA_SDK))):
        kod, hatalar = _derle(_on() + _ayracli(bozuk) + "\n", tmp_path)
        assert kod != 0 and any("conflicting types" in h for h in hatalar), (ad, hatalar[:3])


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_takma_ad_imzasi_temel_islevden_turer(tmp_path):
    """`__isoc*` kayıtları: temel işlevin SDK'daki tipiyle (``__typeof__``) uyumlu."""
    kayitlar = [k for k in I.TABLO.values() if k.temel]
    assert kayitlar
    on = _on()
    satir0 = on.count("\n") + 1
    metin = on + "".join(f"extern __typeof__({k.temel}) {k.ad}; {I.bildirim_metni(k)}\n" for k in kayitlar)
    kod, hatalar = _derle(metin, tmp_path)
    hatali = {kayitlar[s - satir0].ad for s in _hatali_satirlar(hatalar) if s >= satir0}
    assert kod == 0 and not hatali, (hatali, hatalar[:6])


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_belge_kayitlari_kendi_basina_derlenir(tmp_path):
    """`belge` kayıtları: tipleri SDK'dan gelen bildirim sözdizimce geçerli (yapı ve tip adları)."""
    kayitlar = [k for k in I.TABLO.values() if k.dogrulama == I.DOGRULAMA_BELGE and k.ad != "mbrtoc32"]
    on = _on()
    satir0 = on.count("\n") + 1
    metin = on + "".join(I.bildirim_metni(k) + "\n" for k in kayitlar)
    kod, hatalar = _derle(metin, tmp_path)
    hatali = {kayitlar[s - satir0].ad for s in _hatali_satirlar(hatalar) if s >= satir0}
    assert kod == 0 and not hatali, (hatali, hatalar[:6])
