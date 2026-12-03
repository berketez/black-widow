"""GK-KT2: imza tablosunun ikinci dilimi — temel kitaplık işlevleri (``imza_tablosu.py`` (f)–(j)).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKKT2.md``. Makine denetimi (``sdk``): her yeni kayıt
macOS SDK başlıklarından sonra yeniden yazılınca ``clang -fsyntax-only``'den geçer (uyumsuz yeniden
bildirim C'de derleme hatasıdır). Hiçbir derleme çıktısı çalıştırılmaz. Ayrıca ölçüm betiğinin
(``scripts/arge/gerikurma/temel_kitaplik_olc.py``) saf yardımcıları.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import imza_tablosu as I

DEPO = Path(__file__).resolve().parents[1]


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[ad] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_D = _modul("gk_kt2_derlenebilirlik_sinama", DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py")
CLANG = _D.C_DERLEYICISI
_SDK_YOK = shutil.which(CLANG) is None or not Path(CLANG).exists()
SDK_BASLIKLARI = (
    "stdio.h", "stdlib.h", "string.h", "strings.h", "stdarg.h", "stdint.h", "unistd.h", "fcntl.h",
    "sys/types.h", "sys/stat.h", "sys/wait.h", "sys/time.h", "signal.h", "time.h", "dirent.h", "wchar.h",
)
KT2 = [k for k in I.TABLO.values() if k.aile in I.KT2_AILELERI]


def _on() -> str:
    return "".join(f"#include <{b}>\n" for b in SDK_BASLIKLARI)


def _ayracli(kayit: I.Kayit) -> str:
    metin = I.bildirim_metni(kayit)
    return re.sub(r"(?<![A-Za-z0-9_])%s\(" % re.escape(kayit.ad), f"({kayit.ad})(", metin, count=1)


def _derle(metin: str, dizin: Path) -> tuple[int, list[str]]:
    yol = dizin / "sina.c"
    yol.write_text(metin, encoding="utf-8")
    r = subprocess.run([CLANG, "-fsyntax-only", "-std=gnu11", "-fno-color-diagnostics", str(yol)],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=120)
    return r.returncode, [s for s in r.stderr.splitlines() if ": error: " in s]


# ---------------------------------------------------------------------------
# Tablonun yeni dilimi: yapı ve olgular
# ---------------------------------------------------------------------------
def test_yeni_aileler_dolu_ve_kaynakli():
    assert len(KT2) >= 60
    for k in KT2:
        assert k.kaynak.strip() and k.dogrulama == I.DOGRULAMA_SDK, k
        assert k.aile in I.TABLO_AILELERI
        assert not k.donmez, f"ikinci dilimde dönmez kayıt yok (K1 / K2'nin listesi değişmez): {k.ad}"
        assert k.temel is None
    for aile in I.KT2_AILELERI:
        assert any(k.aile == aile for k in KT2), aile


def test_donmeyen_adlar_degismedi():
    assert I.DONMEYEN_ADLAR == frozenset({"_Exit", "__assert_fail", "__assert_rtn", "__stack_chk_fail", "_exit",
                                          "abort", "err", "errx", "exit", "longjmp", "verr", "verrx"})


def test_imza_olgulari_temel_islevler():
    """Belgedeki sayılar: sabit parametre sayısı, değişken argüman, dönüş tipi."""
    beklenen = {
        "memcpy": (3, False, "void *"), "memmove": (3, False, "void *"), "memset": (3, False, "void *"),
        "memcmp": (3, False, "int"), "memchr": (3, False, "void *"), "strlen": (1, False, "size_t"),
        "strcmp": (2, False, "int"), "strncmp": (3, False, "int"), "strchr": (2, False, "char *"),
        "strcpy": (2, False, "char *"), "strdup": (1, False, "char *"), "bzero": (2, False, "void"),
        "malloc": (1, False, "void *"), "calloc": (2, False, "void *"), "realloc": (2, False, "void *"),
        "free": (1, False, "void"), "qsort": (4, False, "void"), "getenv": (1, False, "char *"),
        "strtol": (3, False, "long"), "fprintf": (2, True, "int"), "printf": (1, True, "int"),
        "snprintf": (3, True, "int"), "sprintf": (2, True, "int"), "vsnprintf": (4, False, "int"),
        "fwrite": (4, False, "size_t"), "fputs": (2, False, "int"), "fputc": (2, False, "int"),
        "getline": (3, False, "ssize_t"), "open": (2, True, "int"), "fcntl": (2, True, "int"),
        "read": (3, False, "ssize_t"), "write": (3, False, "ssize_t"), "close": (1, False, "int"),
        "fstat": (2, False, "int"), "waitpid": (3, False, "pid_t"), "time": (1, False, "time_t"),
    }
    for ad, (n, deg, donus) in beklenen.items():
        k = I.TABLO[ad]
        assert (k.parametre_sayisi, k.degisken, k.donus) == (n, deg, donus), ad


def test_bildirim_metinleri():
    T = I.TABLO
    assert I.bildirim_metni(T["memcpy"]) == "void *memcpy(void *, const void *, size_t);"
    assert I.bildirim_metni(T["bzero"]) == "void bzero(void *, size_t);"
    assert I.bildirim_metni(T["open"]) == "int open(const char *, int, ...);"
    assert I.bildirim_metni(T["qsort"]) == "void qsort(void *, size_t, size_t, int (*)(const void *, const void *));"
    assert I.bildirim_metni(T["strlen"], "_strlen") == "size_t _strlen(const char *);"


def test_kapsam_disi_adlar_tabloda_yok():
    """GNU ekleri, belgeli imzası yazılamayan ve kitaplığa özel adlar ikinci dilimde de yok."""
    for ad in ("fputs_unlocked", "fwrite_unlocked", "signal", "ioctl", "strerror_r", "usleep",
               "sqlite3_free", "event_del", "wmove", "getopt_long", "bindtextdomain", "__gmon_start__"):
        assert ad not in I.TABLO, ad


def test_stack_chk_fail_gevsetilmedi():
    """Hüküm 4: `__stack_chk_fail`'in bildirimi belgeli `void (void)` kalır (değişken argüman / boş liste YOK)."""
    k = I.TABLO["__stack_chk_fail"]
    assert (k.parametreler, k.degisken, k.donmez) == ((), False, True)
    assert I.bildirim_metni(k) == "_Noreturn void __stack_chk_fail(void);"
    assert "__stack_chk_guard" in I.TABLOYA_GIRMEYEN_VERI


# ---------------------------------------------------------------------------
# Makine denetimi (sdk)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_yeniden_bildirim_gecer(tmp_path):
    on = _on()
    satir0 = on.count("\n") + 1
    kod, hatalar = _derle(on + "".join(_ayracli(k) + "\n" for k in KT2), tmp_path)
    hatali = set()
    for s in hatalar:
        m = re.search(r"sina\.c:(\d+):\d+: (?:fatal )?error: ", s)
        if m and int(m.group(1)) >= satir0:
            hatali.add(KT2[int(m.group(1)) - satir0].ad)
    assert kod == 0 and not hatali, (hatali, hatalar[:6])


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_sinamasi_yanlis_kaydi_yakalar(tmp_path):
    """Sağlama: yöntem yanlış dönüşü, eksik parametreyi ve eksik `...`'yı düşürür."""
    bozuklar = (
        I.Kayit("bzero", "int", ("void *", "size_t"), False, False, I.AILE_BSD_BELLEK, "x", I.DOGRULAMA_SDK),
        I.Kayit("memcpy", "void *", ("void *", "const void *"), False, False, I.AILE_ISO_STRING, "x",
                I.DOGRULAMA_SDK),
        I.Kayit("open", "int", ("const char *", "int"), False, False, I.AILE_POSIX_SISTEM, "x", I.DOGRULAMA_SDK),
        I.Kayit("strlen", "int", ("const char *",), False, False, I.AILE_ISO_STRING, "x", I.DOGRULAMA_SDK),
    )
    for bozuk in bozuklar:
        kod, hatalar = _derle(_on() + _ayracli(bozuk) + "\n", tmp_path)
        assert kod != 0 and any("conflicting types" in h for h in hatalar), (bozuk.ad, hatalar[:3])


# ---------------------------------------------------------------------------
# Bağlanma noktası: tablo yalnız Ghidra'nın imzayı bilmediği taslakta sorulur
# ---------------------------------------------------------------------------
TIPLER = frozenset({"undefined", "undefined8", "uint", "size_t", "FILE", "va_list"})


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


def _ghidra(ad, adres, donus="undefined", parametreler=(), thunk=False):
    return {"name": ad, "address": adres, "return_type": donus, "is_thunk": thunk,
            "parameters": [{"name": f"p{i}", "type": t, "ordinal": i} for i, t in enumerate(parametreler)]}


def _evren(taslak_adi: str, ghidra_kaydi: dict, bicim: str, c_adlari=()):
    birimler = {
        "src/import_thunks/t.c": _birim(taslak_adi, "00001000", f"void {taslak_adi}(void)\n{{\n  return;\n}}"),
        "src/a.c": _birim("FUN_00002000", "00002000",
                          f"void FUN_00002000(void)\n{{\n  {taslak_adi}(0,0,8);\n  return;\n}}"),
    }
    ghidra = [ghidra_kaydi, _ghidra("FUN_00002000", "00002000", "void")]
    return B.evren_kur(birimler, ghidra, [{"name": taslak_adi, "type": "U"}], TIPLER,
                       imza_tablosu=I.Arayici(bicim, c_adlari))


def test_bilgisiz_taslak_macho_tablodan_yazilir():
    e = _evren("_memcpy", _ghidra("_memcpy", "00001000", thunk=True), I.BICIM_MACHO)
    k = e.islevler["_memcpy"]
    assert (k.kaynak, k.neden) == (B.KAYNAK_IMZA_TABLOSU, None)
    assert k.bildirim == "void *_memcpy(void *, const void *, size_t);"


def test_bilgisiz_taslak_c_adiyla_yazilan_macho():
    e = _evren("bzero", _ghidra("bzero", "00001000", thunk=True), I.BICIM_MACHO, c_adlari=("bzero",))
    k = e.islevler["bzero"]
    assert (k.kaynak, k.bildirim) == (B.KAYNAK_IMZA_TABLOSU, "void bzero(void *, size_t);")


def test_ghidranin_bildigi_imzanin_onune_gecmez():
    """ELF: Ghidra'nın tip arşivinden gelen imza kalır (bağlanma noktası yalnız `imza_bilinmiyor`)."""
    kayit = _ghidra("memcpy", "00001000", "void *", ("void *", "void *", "typedef size_t ulong"), thunk=True)
    birimler = {
        "src/import_thunks/t.c": _birim("memcpy", "00001000",
                                        "void * memcpy(void *__dest,void *__src,size_t __n)\n{\n  return 0;\n}"),
    }
    e = B.evren_kur(birimler, [kayit], [{"name": "memcpy", "type": "U"}], TIPLER,
                    imza_tablosu=I.Arayici(I.BICIM_ELF))
    k = e.islevler["memcpy"]
    assert k.kaynak == B.KAYNAK_GHIDRA and k.bildirim.startswith("void * memcpy(void *__dest")


def test_tip_eksik_ve_etiket():
    c = I.cevap(I.TABLO["read"], "read", {"size_t", "int"})
    assert c.satir is None and c.tip_eksik == ("ssize_t",)
    c = I.cevap(I.TABLO["fstat"], "fstat", {"int"})
    assert c.satir == "struct stat; int fstat(int, struct stat *);" and c.eksik_etiketler == ("struct stat",)


# ---------------------------------------------------------------------------
# Ölçüm betiğinin saf yardımcıları
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def olc():
    return _modul("gk_kt2_temel_kitaplik_olc_sinama",
                  DEPO / "scripts" / "arge" / "gerikurma" / "temel_kitaplik_olc.py")


def test_arguman_sayisi(olc):
    m = "f(a, g(b, c), (d, e)) x(); y( ) z(\"a,b\")"
    assert olc.arguman_sayisi(m, m.index("(")) == 3
    assert olc.arguman_sayisi(m, m.index("x(") + 1) == 0
    assert olc.arguman_sayisi(m, m.index("y(") + 1) == 0
    assert olc.arguman_sayisi("h(a", 1) is None
    # kod_metni dizgiyi boşlukla değiştirir: liste boşluğu özgün metinden okunur
    ozgun = 'getenv("TERM")'
    kod = B.kod_metni(ozgun)
    assert kod == "getenv(      )"
    assert olc.arguman_sayisi(kod, 6, ozgun) == 1
    assert olc.arguman_sayisi(B.kod_metni('f("a,b", x)'), 1, 'f("a,b", x)') == 2


def test_arite_sinifi(olc):
    T = I.TABLO
    assert olc.arite_sinifi(T["memcpy"], 3) == "uyumlu"
    assert olc.arite_sinifi(T["memcpy"], 2) == "eksik_arguman"
    assert olc.arite_sinifi(T["memcpy"], 4) == "fazla_arguman"
    assert olc.arite_sinifi(T["fprintf"], 5) == "uyumlu"
    assert olc.arite_sinifi(T["fprintf"], 2) == "uyumlu"   # yalnız sabit parametreler
    assert olc.arite_sinifi(T["fprintf"], 1) == "degisken_sabitten_az"


def test_satir_adlari(olc):
    adlar = {"memcpy", "strlen", "free"}
    assert olc.satir_adlari("  x = memcpy(a, b, strlen(s));", adlar) == ["memcpy", "strlen"]
    assert olc.satir_adlari("  p = free;", adlar) == ["free"]
    assert olc.satir_adlari("  q = 1;", adlar) == []
    # çağrı biçimi önce: satırda çağrı varsa yalnız çağrılan adlar
    assert olc.satir_adlari("  free(p); q = memcpy;", adlar) == ["free"]


def test_guard_sinifi(olc):
    cok = {"sinif": "cagri_tip", "kalip": "too many arguments to function call, expected N, have N"}
    assert olc.guard_sinifi("__stack_chk_fail(uVar1,&__stack_chk_guard,0);", cok) == "arguman_fazlasi"
    assert olc.guard_sinifi("  FUN_00102000(a,&__stack_chk_guard,0);", cok) == "baska_cagrida_arite"
    gec = {"sinif": "deger_tip_uyusmazligi", "kalip": "invalid operands to binary expression ('…' and '…')"}
    assert olc.guard_sinifi("if (local_8 - ___stack_chk_guard != 0) {", gec) == "veri_tipi"
    assert olc.guard_sinifi("p = &___stack_chk_guard + 1;", gec) == "adres_alma"
    assert olc.guard_sinifi("x = ___stack_chk_guard; f();", {"sinif": "eksik_bildirim_islev", "kalip": ""}) == \
        "bildirimsiz_cagri"
    assert olc.guard_sinifi("x = ___stack_chk_guard;", {"sinif": "yeniden_tanim", "kalip": ""}) == "baska"


def test_ilk_hata_sinifi(olc):
    h = [{"sinif": "cagri_tip"}, {"sinif": "eksik_bildirim_islev"}]
    assert olc.ilk_hata_sinifi({"durum": "tamam", "hata_K": 2, "hatalar": h}) == "cagri_tip"
    assert olc.ilk_hata_sinifi({"durum": "tamam", "hata_K": 0, "hatalar": []}) is None
    assert olc.ilk_hata_sinifi({"durum": "zaman_asimi", "hata_K": 2, "hatalar": h}) is None


def test_capraz_sinifi(olc):
    T = I.TABLO
    assert olc.capraz_sinifi(T["memcpy"], 3, False, False) == "esit"
    assert olc.capraz_sinifi(T["memcpy"], 2, False, False) == "parametre_sayisi_farkli"
    assert olc.capraz_sinifi(T["bzero"], 2, False, False) == "void_donus_farkli"
    assert olc.capraz_sinifi(T["bzero"], 2, True, False) == "esit"
    assert olc.capraz_sinifi(T["open"], 2, False, False) == "degisken_farkli"
    assert olc.capraz_sinifi(T["open"], 2, False, True) == "esit"


def test_katalog(olc):
    assert olc.katalog("memcpy") == "iso_string"
    assert olc.katalog("malloc") == "iso_stdlib"
    assert olc.katalog("fwrite") == "iso_stdio"
    assert olc.katalog("open") == "posix"
    assert olc.katalog("bzero") == "bsd"
    assert olc.katalog("sqlite3_open") is None
