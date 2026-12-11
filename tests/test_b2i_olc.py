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


# --- B2I2: gövde ayırıcısı sayımı (``govde`` alt komutu) ------------------------------------------
def test_govde_olay_sinifi():
    tanim = ["void f(int a)", "", "{", "}"]
    assert B.govde_olay_sinifi(tanim, 0, 0) == "tanim"
    assert B.govde_olay_sinifi(["int f(int a) {", "}"], 0, 0) == "tanim"
    cagri = ["  f(a,", "    b)", "  ;"]
    assert B.govde_olay_sinifi(cagri, 0, 1) == "cagri_noktali_virgul"
    assert B.govde_olay_sinifi(["  f(a)", "  x = 1;"], 0, 0) == "girintili"
    assert B.govde_olay_sinifi(["f(a)", "x = 1;"], 0, 0) == "diger"


def test_gecis_girdileri_ve_say(tmp_path):
    ws = tmp_path / "ws"
    (ws / "deobfuscated" / "decompiled").mkdir(parents=True)
    rec = ws / "reconstructed"
    for d in ("typed", "src_iter1"):
        (rec / d).mkdir(parents=True)
    (ws / "deobfuscated" / "decompiled" / "FUN_1.c").write_text("void FUN_1(int a)\n\n{\n}\n")
    (rec / "typed" / "FUN_1.c").write_text("void ad_bir(int a)\n\n{\n  FUN_2(a,\n        a)\n  ;\n}\n")
    (rec / "typed" / "FUN_3.c").write_text("void FUN_3(void)\n\n{\n}\n")
    (rec / "src_iter1" / "FUN_1.c").write_text("")
    g = B.gecis_girdileri(ws)
    assert [(a, [p.name for p in d]) for a, d in g] == [("src", ["FUN_1.c"]), ("src_iter1", ["FUN_1.c"])]
    kapali = B.gecis_govde_say(g[1][1], ["FUN_1", "FUN_2", "FUN_3"], False)
    assert kapali["sayim"]["olay:cagri_noktali_virgul"] == 1 and kapali["sayim"]["dosya:tanimsiz"] == 1
    assert set(kapali["sahte"]) == {"FUN_2"}
    acik = B.gecis_govde_say(g[1][1], ["FUN_1", "FUN_2", "FUN_3"], True)
    assert acik["sahte"] == {} and acik["sayim"]["dosya:tanimsiz"] == 1
