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
    # GK-KT2 (ikinci dilim): temel kitaplık işlevlerinin POSIX başlıkları
    "strings.h", "fcntl.h", "sys/types.h", "sys/stat.h", "sys/wait.h", "sys/time.h", "signal.h", "dirent.h",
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


# ---------------------------------------------------------------------------
# Bağlanma noktası (hüküm 8): bildirim.evren_kur(…, imza_tablosu=…)
# ---------------------------------------------------------------------------
from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402

TIPLER = frozenset({"undefined", "undefined8", "uint", "size_t", "FILE", "va_list"})


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


def _ghidra(ad, adres, donus="undefined", parametreler=(), thunk=False):
    return {"name": ad, "address": adres, "return_type": donus, "is_thunk": thunk, "is_external": False,
            "param_count": len(parametreler),
            "parameters": [{"name": f"p{i}", "type": t, "ordinal": i} for i, t in enumerate(parametreler)]}


def _proje(taslak_adi: str, cagri: str):
    """Bilgisiz taslak (``void f(void)``) + onu çağıran birim."""
    birimler = {
        "src/import_thunks/t.c": _birim(taslak_adi, "00001000",
                                        f"void {taslak_adi}(void)\n{{\n  {taslak_adi}();\n}}"),
        "src/a.c": _birim("caller", "00002000", f"void caller(void *s)\n{{\n  {cagri};\n}}"),
    }
    ghidra = [_ghidra(taslak_adi, "00001000", thunk=True), _ghidra("caller", "00002000", "void", ("void *",))]
    return birimler, ghidra


class _Casus:
    """Çağrıldığı adları kaydeden arayıcı (tablonun sorulmaması gereken yerleri sınamak için)."""

    def __init__(self, bicim):
        self.ic = I.Arayici(bicim)
        self.sorulan: list[str] = []

    def __call__(self, ad, tipler):
        self.sorulan.append(ad)
        return self.ic(ad, tipler)


def test_tablo_kapali_karar_degismez():
    birimler, ghidra = _proje("__stack_chk_fail", "__stack_chk_fail()")
    kapali = B.evren_kur(birimler, ghidra, [], TIPLER)
    acik_none = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=None)
    assert kapali == acik_none
    k = kapali.islevler["__stack_chk_fail"]
    assert (k.neden, k.kaynak, k.bildirim) == (B.NEDEN_IMZA_BILINMIYOR, B.KAYNAK_GHIDRA, None)
    o = B.birim_onsozu(birimler["src/a.c"], kapali)
    assert ("__stack_chk_fail", B.NEDEN_IMZA_BILINMIYOR) in o.yazilmayan


def test_tablo_acik_bilgisiz_taslak_tablodan_yazilir():
    birimler, ghidra = _proje("__stack_chk_fail", "__stack_chk_fail()")
    evren = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=I.Arayici(I.BICIM_ELF))
    k = evren.islevler["__stack_chk_fail"]
    assert (k.neden, k.kaynak) == (None, B.KAYNAK_IMZA_TABLOSU)
    assert k.bildirim == "_Noreturn void __stack_chk_fail(void);"
    o = B.birim_onsozu(birimler["src/a.c"], evren)
    assert "_Noreturn void __stack_chk_fail(void); /* imza_tablosu */" in o.metin
    assert not o.yazilmayan


def test_tablo_tip_eksik_kaynakli():
    birimler, ghidra = _proje("__fprintf_chk", '__fprintf_chk(s, 1, "x", 2)')
    evren = B.evren_kur(birimler, ghidra, [], TIPLER - {"FILE"}, imza_tablosu=I.Arayici(I.BICIM_ELF))
    k = evren.islevler["__fprintf_chk"]
    assert (k.neden, k.kaynak, k.tip_eksik, k.bildirim) == (B.NEDEN_TIP_EKSIK, B.KAYNAK_IMZA_TABLOSU,
                                                            ("FILE",), None)


def test_tablo_ghidranin_bildigi_imzanin_onune_gecmez():
    birimler = {
        "src/import_thunks/t.c": _birim("err", "00001000", "void err(int p0,char *p1,...)\n{\n  err(p0, p1);\n}"),
        "src/a.c": _birim("caller", "00002000", 'void caller(void)\n{\n  err(1, "x");\n}'),
    }
    ghidra = [_ghidra("err", "00001000", "void", ("int", "char *"), thunk=True),
              _ghidra("caller", "00002000", "void")]
    casus = _Casus(I.BICIM_ELF)
    evren = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=casus)
    assert evren.islevler["err"].kaynak == B.KAYNAK_GHIDRA
    assert evren.islevler["err"].bildirim == "void err(int p0,char *p1,...);"
    assert "err" not in casus.sorulan


def test_tablo_program_tanimina_sorulmaz():
    """Taslak olmayan (programın kendi) tanımı tablo adıyla aynı olsa da tanımdan yazılır."""
    birimler = {
        "src/a.c": _birim("strlcpy", "00001000", "uint strlcpy(char *d,char *s,uint n)\n{\n  return 0;\n}"),
        "src/b.c": _birim("caller", "00002000", 'void caller(void)\n{\n  strlcpy(0, "x", 1);\n}'),
    }
    ghidra = [_ghidra("strlcpy", "00001000"), _ghidra("caller", "00002000", "void")]
    casus = _Casus(I.BICIM_ELF)
    evren = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=casus)
    assert evren.islevler["strlcpy"].kaynak == B.KAYNAK_TANIM
    assert casus.sorulan == []


def test_tablo_disi_ad_imza_bilinmiyor_kalir():
    birimler, ghidra = _proje("sqlite3_free", "sqlite3_free(s)")
    evren = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=I.Arayici(I.BICIM_ELF))
    k = evren.islevler["sqlite3_free"]
    assert (k.neden, k.kaynak) == (B.NEDEN_IMZA_BILINMIYOR, B.KAYNAK_GHIDRA)


def test_macho_simge_adi_ve_bicim():
    birimler, ghidra = _proje("___stack_chk_fail", "___stack_chk_fail()")
    mac = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=I.Arayici(I.BICIM_MACHO))
    assert mac.islevler["___stack_chk_fail"].bildirim == "_Noreturn void ___stack_chk_fail(void);"
    elf = B.evren_kur(birimler, ghidra, [], TIPLER, imza_tablosu=I.Arayici(I.BICIM_ELF))
    assert elf.islevler["___stack_chk_fail"].neden == B.NEDEN_IMZA_BILINMIYOR


def test_eksik_etiket_tamamlanmamis_bildirimle():
    birimler, ghidra = _proje("getpwuid", "getpwuid(0)")
    evren = B.evren_kur(birimler, ghidra, [], TIPLER | {"uid_t"}, imza_tablosu=I.Arayici(I.BICIM_ELF))
    assert evren.islevler["getpwuid"].bildirim == "struct passwd; struct passwd *getpwuid(uid_t);"


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_uctan_uca_onsozle_cagiran_derlenir(tmp_path):
    """Tablo açıkken çağıran birim derlenir; kapalıyken bildirimsiz çağrı hatadır."""
    tipler = "typedef unsigned long size_t;\ntypedef struct _IO_FILE FILE;\ntypedef unsigned int uint;\n"
    govde = ('void caller(FILE *s)\n{\n  __fprintf_chk(s, 1, "%d", 2);\n  if (s == 0) {\n'
             '    __stack_chk_fail();\n  }\n}\n')
    birimler = {
        "src/import_thunks/t.c": _birim("__fprintf_chk", "00001000", "void __fprintf_chk(void)\n{\n  return;\n}")
        + _birim("__stack_chk_fail", "00001100", "void __stack_chk_fail(void)\n{\n  return;\n}"),
        "src/a.c": "// Function: caller\n// Address:  00002000\n\n" + govde,
    }
    ghidra = [_ghidra("__fprintf_chk", "00001000", thunk=True), _ghidra("__stack_chk_fail", "00001100", thunk=True),
              _ghidra("caller", "00002000", "void", ("FILE *",))]
    kume = frozenset({"size_t", "FILE", "uint"})
    sonuc = {}
    for ad, tablo in (("acik", I.Arayici(I.BICIM_ELF)), ("kapali", None)):
        evren = B.evren_kur(birimler, ghidra, [], kume, imza_tablosu=tablo)
        on = B.birim_onsozu(birimler["src/a.c"], evren)
        sonuc[ad] = _derle(tipler + on.metin + birimler["src/a.c"], tmp_path)
    assert sonuc["acik"][0] == 0, sonuc["acik"][1]
    assert sonuc["kapali"][0] != 0


# ---------------------------------------------------------------------------
# Ölçüm betiğinin K3 kolu (scripts/arge/gerikurma/urun_onsoz_olc.py)
# ---------------------------------------------------------------------------
def _olc():
    import sys
    ad = "gk_kt_urun_onsoz_olc_sinama"
    if ad in sys.modules:
        return sys.modules[ad]
    spec = importlib.util.spec_from_file_location(
        ad, DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[ad] = mod   # dataclass'lar modülü sys.modules'ta arar
    spec.loader.exec_module(mod)
    return mod


def _k3_girdi(tmp_path, bicim_metni: str, ad: str):
    import json
    olc = _olc()
    proje = tmp_path / "proje"
    (proje / "src" / "import_thunks").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text("typedef unsigned long size_t;\n", encoding="utf-8")
    (proje / "src" / "import_thunks" / "t.c").write_text(
        _birim(ad, "00001000", f"void {ad}(void)\n{{\n  {ad}();\n}}"), encoding="utf-8")
    (proje / "src" / "a.c").write_text(
        _birim("caller", "00002000", f"void caller(void)\n{{\n  {ad}();\n}}"), encoding="utf-8")
    statik = tmp_path / "static"
    statik.mkdir()
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": [
        _ghidra(ad, "00001000", thunk=True), _ghidra("caller", "00002000", "void")]}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_combined_results.json").write_text(json.dumps(
        {"program_info": {"executable_format": bicim_metni}}), encoding="utf-8")
    return olc, olc.Girdi("yapay/k3", proje, statik)


def test_uret_k3_tablo_acik_k2_kapali(tmp_path):
    olc, g = _k3_girdi(tmp_path, "Mac OS X Mach-O", "___stack_chk_fail")
    assert olc.bicim(g) == I.BICIM_MACHO
    birimler = olc.OO.birimleri_oku(g.proje)
    k2, k3 = olc.uret("K2", g, birimler), olc.uret("K3", g, birimler)
    assert k2.evren.islevler["___stack_chk_fail"].neden == B.NEDEN_IMZA_BILINMIYOR
    k = k3.evren.islevler["___stack_chk_fail"]
    assert (k.kaynak, k.bildirim) == (B.KAYNAK_IMZA_TABLOSU, "_Noreturn void ___stack_chk_fail(void);")
    assert k3.evren.bilinen_tipler == k2.evren.bilinen_tipler
    oz = olc.tablo_ozeti(k3, I.BICIM_MACHO)
    assert oz["kapanan_cift_aile"] == {I.AILE_CALISMA_ZAMANI: 2}   # taslağın kendine çağrısı + çağıran
    assert oz["imza_bilinmiyor_kalan_ad"] == {}


def test_k3_bicim_dokumden_okunur(tmp_path):
    """ELF dökümünde aynı ad (`___stack_chk_fail`) C adı sayılmaz: tablo bildirmez."""
    olc, g = _k3_girdi(tmp_path, "Executable and Linking Format (ELF)", "___stack_chk_fail")
    assert olc.bicim(g) == I.BICIM_ELF
    k3 = olc.uret("K3", g, olc.OO.birimleri_oku(g.proje))
    assert k3.evren.islevler["___stack_chk_fail"].neden == B.NEDEN_IMZA_BILINMIYOR
    assert olc.tablo_ozeti(k3, I.BICIM_ELF)["imza_bilinmiyor_kalan_ad"] == {"___stack_chk_fail": 2}
