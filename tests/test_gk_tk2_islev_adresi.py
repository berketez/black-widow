"""GK-TK2: ``islev_adresi`` — işlev adresinin ``code *`` yuvasına açık ``(code *)`` dönüşümüyle yazımı.

Kural dar (``karadul/reconstruction/gerikurma/islev_adresi.py``): sağ taraf yalnız projede tanımlı
bir işlevin çıplak adı (ya da ``&ad``) ve hedef ``code *`` tipli bir yuva / parametre. Her dal için
olumlu ve olumsuz örnek; derleyiciyle: dönüşümden önce öntanımlı hata, sonra temiz.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.c_project_builder import GHIDRA_TYPEDEF_LINES
from karadul.reconstruction.gerikurma import islev_adresi as IA

_CLANG = shutil.which("clang") or "/usr/bin/clang"
needs_clang = pytest.mark.skipif(not Path(_CLANG).exists(), reason="clang yok")

_PROJE_ISLEVLERI = {"FUN_00113420", "FUN_00113250", "Action_follow", "kur"}


def _donustur(metin: str, adlar=_PROJE_ISLEVLERI) -> IA.Sonuc:
    return IA.islev_adreslerini_donustur(metin, adlar)


def _bicimler(metin: str, adlar=_PROJE_ISLEVLERI) -> list[tuple[str, str]]:
    return [(d.bicim, d.ad) for d in _donustur(metin, adlar).donusumler]


# ---------------------------------------------------------------- dallar (olumlu)

def test_dolayli_yuva():
    m = "void f(long ctx) {\n  *(code **)(ctx + 0x60) = FUN_00113420;\n}\n"
    r = _donustur(m)
    assert r.metin == "void f(long ctx) {\n  *(code **)(ctx + 0x60) = (code *)FUN_00113420;\n}\n"
    assert r.donusumler == (IA.Donusum(2, "FUN_00113420", IA.BICIM_DOLAYLI_YUVA, "FUN_00113420",
                                       "(code *)FUN_00113420"),)


def test_dolayli_yuva_tanimlayici_islenen_ve_adres_isleci():
    m = "void f(long ctx) {\n  *(code **)ctx = &Action_follow;\n}\n"
    r = _donustur(m)
    assert "*(code **)ctx = (code *)&Action_follow;" in r.metin
    assert r.donusumler[0].once == "&Action_follow"


def test_degisken():
    m = "void f(void) {\n  code *pcVar1;\n  pcVar1 = FUN_00113250;\n  (*pcVar1)(1);\n}\n"
    assert _bicimler(m) == [(IA.BICIM_DEGISKEN, "FUN_00113250")]
    assert "pcVar1 = (code *)FUN_00113250;" in _donustur(m).metin


def test_dolayli_degisken():
    m = "void f(code **ppcVar1) {\n  *ppcVar1 = FUN_00113420;\n}\n"
    assert _bicimler(m) == [(IA.BICIM_DOLAYLI_DEGISKEN, "FUN_00113420")]


def test_ilk_deger():
    m = "void f(void) {\n  code *p = FUN_00113420;\n  p();\n}\n"
    assert _bicimler(m) == [(IA.BICIM_ILK_DEGER, "FUN_00113420")]
    assert "code *p = (code *)FUN_00113420;" in _donustur(m).metin


def test_parametre_birimdeki_prototipten():
    m = "void kur(int a, code *f);\nvoid g(void) {\n  kur(1, FUN_00113420);\n  kur(2, &FUN_00113250);\n}\n"
    r = _donustur(m)
    assert [(d.bicim, d.ad, d.satir) for d in r.donusumler] == [
        (IA.BICIM_PARAMETRE, "FUN_00113420", 3), (IA.BICIM_PARAMETRE, "FUN_00113250", 4)]
    assert "kur(1, (code *)FUN_00113420);" in r.metin and "kur(2, (code *)&FUN_00113250);" in r.metin


# ---------------------------------------------------------------- dokunulmayanlar (olumsuz)

@pytest.mark.parametrize("satir", [
    "*(code **)(ctx + 0x60) = free;",                        # ad işlev kümesinde yok
    "*(code **)(ctx + 0x60) = FUN_00113420 + 1;",            # sağ taraf ifade
    "*(code **)(ctx + 0x60) = (code *)FUN_00113420;",        # zaten dönüşümlü
    "*(code **)(ctx + 0x60) = (long)FUN_00113420;",          # başka dönüşüm
    "if (*(code **)(ctx + 0x60) == FUN_00113420) { }",       # karşılaştırma
    "*(long *)(ctx + 0x60) = FUN_00113420;",                 # yuva code * değil
    "*(code ***)(ctx + 0x60) = FUN_00113420;",               # yuva code ** (işaretçinin işaretçisi)
    "*(code **)(ctx + 0x60) + 8 = FUN_00113420;",            # işlenen tek grup değil
    "t->ac = FUN_00113420;",                                 # yapı alanı (tip birimden çıkmaz)
    "uVar1 = FUN_00113420;",                                 # code * olmayan değişken
    "uVar1 |= FUN_00113420;",                                # bileşik atama
    "// *(code **)(ctx + 0x60) = FUN_00113420;",             # yorum
    'puts("*(code **)(ctx) = FUN_00113420;");',              # dizgi
    "/* önce; *(code **)(ctx) = FUN_00113420; */",            # yorum içinde tam deyim
    'puts("x; *(code **)(ctx) = FUN_00113420;");',           # dizgi içinde tam deyim
])
def test_dokunulmaz(satir):
    m = "void f(long ctx, struct s *t) {\n  long uVar1;\n  " + satir + "\n}\n"
    r = _donustur(m)
    assert r.metin == m and r.donusumler == ()


def test_iki_tipli_ad_donusturulmez():
    """Aynı ad birimde hem ``code *`` hem başka tiple bildirilmişse (iki işlev) tip kesin değil."""
    m = ("void f(void) {\n  code *p;\n  p = FUN_00113420;\n}\n"
         "void g(void) {\n  long p;\n  p = FUN_00113420;\n}\n")
    assert _donustur(m).donusumler == ()


def test_golgelenen_islev_adi_donusturulmez():
    m = "void f(long ctx) {\n  long FUN_00113420;\n  *(code **)(ctx) = FUN_00113420;\n}\n"
    assert _donustur(m).donusumler == ()


def test_prototip_disi_konum_ve_sizeof():
    m = ("void kur(int a, code *f);\nvoid g(void) {\n  kur(FUN_00113420, FUN_00113250);\n"
         "  long n = sizeof(code *);\n  long k = sizeof(FUN_00113420);\n}\n")
    r = _donustur(m)
    assert [(d.ad, d.bicim) for d in r.donusumler] == [("FUN_00113250", IA.BICIM_PARAMETRE)]


def test_belirsiz_prototip_birakilir():
    m = ("void kur(code *f, int a);\nvoid kur(int a, code *f);\nvoid g(void) {\n"
         "  kur(FUN_00113420, FUN_00113250);\n}\n")
    assert _donustur(m).donusumler == ()


def test_bos_kume_ve_saf_islev():
    m = "void f(long ctx) {\n  *(code **)(ctx + 0x60) = FUN_00113420;\n}\n"
    assert _donustur(m, set()).donusumler == ()
    kume = {"FUN_00113420"}
    a, b = _donustur(m, kume), _donustur(m, kume)
    assert a == b and kume == {"FUN_00113420"}


def test_tekrar_uygulama_degistirmez_ve_yalniz_donusum_eklenir():
    m = ("void kur(int a, code *f);\nvoid f(long ctx, code **pp) {\n  code *v;\n"
         "  *(code **)(ctx + 0x60) = FUN_00113420;\n  v = &Action_follow;\n  *pp = FUN_00113250;\n"
         "  kur(0, FUN_00113420);\n}\n")
    bir = _donustur(m)
    assert len(bir.donusumler) == 4
    assert _donustur(bir.metin).metin == bir.metin
    assert bir.metin.replace(IA.DONUSUM, "") == m
    assert len(bir.metin) == len(m) + 4 * len(IA.DONUSUM)


# ---------------------------------------------------------------- derleyiciyle

_TIPLER = "\n".join(s for s in GHIDRA_TYPEDEF_LINES if "code" in s and s.startswith("typedef"))
_BIRIM = """\
long FUN_00113420(long a);
int FUN_00113250(void);
void kur(int a, code *f);
void f(long ctx, code **pp) {
  code *v;
  code *w = FUN_00113250;
  *(code **)(ctx + 0x60) = FUN_00113420;
  v = &FUN_00113420;
  *pp = FUN_00113250;
  kur(0, FUN_00113420);
  (*v)(ctx, 1);
  (*w)();
}
"""


def _hatalar(tmp_path: Path, ad: str, metin: str) -> list[str]:
    p = tmp_path / ad
    p.write_text("#include <stdint.h>\n" + _TIPLER + "\n" + metin)
    s = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", "-w", "-fno-color-diagnostics", str(p)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    return [x for x in s.stderr.splitlines() if ": error:" in x]


@needs_clang
def test_derleyici_once_hata_sonra_temiz(tmp_path):
    assert "typedef void    code();" in _TIPLER
    once = _hatalar(tmp_path, "once.c", _BIRIM)
    # beş yuvanın beşi de öntanımlı hata (-w bunu susturmaz)
    assert len(once) == 5 and all("incompatible function pointer" in h for h in once), once
    r = _donustur(_BIRIM, {"FUN_00113420", "FUN_00113250", "f", "kur"})
    assert sorted(d.bicim for d in r.donusumler) == sorted([
        IA.BICIM_ILK_DEGER, IA.BICIM_DOLAYLI_YUVA, IA.BICIM_DEGISKEN, IA.BICIM_DOLAYLI_DEGISKEN,
        IA.BICIM_PARAMETRE])
    assert _hatalar(tmp_path, "sonra.c", r.metin) == []
