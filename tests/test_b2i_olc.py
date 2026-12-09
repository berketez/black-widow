"""B2I ölçüm betiğinin saf işlevleri (``scripts/arge/gerikurma/b2i_olc.py``)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[1]


def _modul():
    spec = importlib.util.spec_from_file_location(
        "b2i_olc_sinama", DEPO / "scripts" / "arge" / "gerikurma" / "b2i_olc.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules["b2i_olc_sinama"] = m
    spec.loader.exec_module(m)
    return m


B = _modul()


def test_b2_sinifi():
    assert B.b2_sinifi([("api_param", "len", 0.7), ("body_param", "size", 0.5)]) == "celiski"
    assert B.b2_sinifi([("api_param", "buf", 0.7), ("body_param", "buf", 0.5)]) == "ayni"
    assert B.b2_sinifi([("api_param", "buf", 0.7), ("dataflow", "x", 0.5)]) is None


def test_dizgi_islevleri_ve_i1_sinifi():
    dokum = {"strings": [
        {"value": "alpha_beta", "xrefs": [{"from_function": "FUN_2"}]},
        {"value": "tek_ad", "xrefs": [{"from_function": "FUN_1"}]},
    ]}
    govde = {"FUN_1": 'f("x","alpha_beta");', "FUN_3": 'g("gamma_x");'}
    r = B.dizgi_islevleri(dokum, govde)
    assert r["alpha_beta"] == {"FUN_1", "FUN_2"}
    assert B.i1_sinifi("FUN_1", "alpha_beta", r, {}) == "coklu"
    assert B.i1_sinifi("FUN_1", "tek_ad", r, {}) == "oz"
    assert B.i1_sinifi("FUN_9", "gamma_x", r, {"FUN_9": {"FUN_3"}}) == "cagiran"
    assert B.i1_sinifi("FUN_9", "gamma_x", r, {}) == "baska"
    assert B.i1_sinifi("FUN_9", "yok_dizgi", r, {}) == "oz"


def test_tanim_ve_cagrilar_i3():
    c = ("#include \"types.h\"\n// Function: f\n"
         "void FUN_1(long a)\n{\n  screen_reflow(\"%s\",\"x\");\n  helper_ok(a);\n"
         "  // yorum_icinde(1);\n}\n")
    h = "void helper_ok(long a);  // @1\nuint64_t * args_copy(uint64_t *ctx);\n"
    tanim, cagri = B.tanim_ve_cagrilar([c, h])
    assert {"FUN_1", "helper_ok", "args_copy"} <= tanim
    assert {"screen_reflow", "helper_ok"} <= cagri
    assert "yorum_icinde" not in cagri
    urun = {"screen_reflow": "candidates:x", "helper_ok": "mappings:y", "args_copy": "c_namer:z"}
    assert B.i3_adlari(urun, tanim, cagri) == {"screen_reflow": "candidates:x"}
