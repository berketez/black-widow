"""GK-AD1: imza işleme açıkken yerel / parametre ad kanalları.

* ``type_based`` ve ``dataflow``'un parametre dalı, imza işlemesinden gelen parametrede ad yerine
  kanıt satırı yazar (köken kaydında ``imza_param_kanit``); bayrak kapalıyken davranış aynı.
* Yerel ad çakışma ekinin sırası depolama kimliğinden (yüksek değişken dökümü).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from karadul.config import Config
from karadul.reconstruction import c_namer as cn

_AD1_GOVDE = (
    "int FUN_00101000(int param_1,char *param_2)\n"
    "{\n"
    "  long lVar1;\n"
    "  long lVar2;\n"
    "  lVar1 = *(long *)(param_2 + 0x18);\n"
    "  lVar2 = *(long *)(param_2 + 0x20);\n"
    "  return param_1 + (int)lVar1 + (int)lVar2;\n"
    "}\n"
)


def _kur(tmp: Path, *, imza: bool, pcode: list[dict] | None = None) -> dict[str, Path]:
    static = tmp / "static"
    (static / "ghidra_output").mkdir(parents=True)
    dec = tmp / "dec"
    dec.mkdir()
    (dec / "FUN_00101000.c").write_text(_AD1_GOVDE, encoding="utf-8")
    fonks = {"functions": [{
        "name": "FUN_00101000", "address": "00101000", "size": 64,
        "parameters": [{"name": "param_1", "type": "int", "ordinal": 0},
                       {"name": "param_2", "type": "char *", "ordinal": 1}],
        "return_type": "int",
    }]}
    (static / "ghidra_functions.json").write_text(json.dumps(fonks), encoding="utf-8")
    (static / "ghidra_strings.json").write_text(json.dumps({"strings": []}), encoding="utf-8")
    (static / "ghidra_call_graph.json").write_text(json.dumps({"nodes": {}}), encoding="utf-8")
    if imza:
        (static / cn.IMZA_ISLEME_RAPORU).write_text(json.dumps({"gecis": {}}), encoding="utf-8")
    if pcode is not None:
        (static / "ghidra_output" / "pcode.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in pcode), encoding="utf-8")
    return {"dec": dec, "static": static, "out": tmp / "out"}


def _kos(yollar: dict[str, Path]) -> tuple[cn.CNamingResult, dict]:
    namer = cn.CVariableNamer(Config())
    s = yollar["static"]
    res = namer.analyze_and_rename(
        yollar["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", yollar["out"],
    )
    prov = json.loads((yollar["out"] / "naming_provenance.json").read_text(encoding="utf-8"))
    return res, prov


def _harita(res: cn.CNamingResult) -> dict[str, str]:
    return dict(res.per_function_map.get("FUN_00101000", {})) if hasattr(
        res, "per_function_map") else {}


def _fi(imza: bool) -> cn._FunctionInfo:
    return cn._FunctionInfo(
        name="FUN_00101000", address="00101000",
        params=[{"name": "param_1", "type": "int"}, {"name": "param_2", "type": "char *"}],
        imza_isleme=imza,
    )


def _namer() -> cn.CVariableNamer:
    n = cn.CVariableNamer(Config())
    n._func_bodies["FUN_00101000"] = _AD1_GOVDE
    return n


# --- type_based ------------------------------------------------------------------------------

def test_type_based_bayrak_kapali_ad_adayi_yazar():
    n = _namer()
    n._strategy_type_based(_fi(False))
    c = n._candidates["FUN_00101000::param_1"]
    assert [x.strategy for x in c] == ["type_based"]
    assert c[0].new_name == "result"


def test_type_based_imza_isleme_kanit_satiri_yazar():
    n = _namer()
    n._strategy_type_based(_fi(True))
    c = n._candidates["FUN_00101000::param_1"]
    assert [x.strategy for x in c] == [cn.STRATEGY_IMZA_PARAM_KANIT]
    assert c[0].new_name == "result" and c[0].reason.startswith("type_based: Type: int")
    kanit = n._split_imza_param_kanit()
    assert n._candidates["FUN_00101000::param_1"] == []
    assert kanit["FUN_00101000::param_1"] == [
        {"kanal": "type_based", "oneri": "result", "gerekce": "Type: int", "guven": 0.2}]


def test_type_based_donus_tipi_dali_degismez():
    """İşlev adı dalı (dönüş tipi) bu paketin kapsamı dışı: imza işlemede de ad adayı."""
    n = _namer()
    fi = _fi(True)
    fi.return_type = "int"
    n._strategy_type_based(fi)
    c = n._candidates.get("FUN_00101000") or []
    assert c and all(x.strategy == "type_based" for x in c)


def test_kanit_kanallari_tanimi():
    assert cn.IMZA_PARAM_KANIT_KANALLARI == frozenset({"type_based", "dataflow"})
    n = _namer()
    assert n._imza_param_kanit_mi(_fi(True), "type_based")
    assert n._imza_param_kanit_mi(_fi(True), "dataflow")
    assert not n._imza_param_kanit_mi(_fi(True), "body_param")
    assert not n._imza_param_kanit_mi(_fi(False), "type_based")


# --- dataflow ----------------------------------------------------------------------------------

def test_dataflow_param_dali_imza_islemede_kanit():
    n = _namer()
    n._strategy_dataflow(_fi(True))
    stratejiler = {x.strategy for k, v in n._candidates.items() if "param_" in k for x in v}
    assert "dataflow" not in stratejiler
    n2 = _namer()
    n2._strategy_dataflow(_fi(False))
    s2 = {x.strategy for k, v in n2._candidates.items() if "param_" in k for x in v}
    # bayrak kapalıyken aynı parametreye (varsa) dataflow adayı yazılır; kanıt hiç yazılmaz
    assert cn.STRATEGY_IMZA_PARAM_KANIT not in s2
    if s2:
        assert stratejiler == {cn.STRATEGY_IMZA_PARAM_KANIT}


# --- uçtan uca: köken kaydı ve bayrak kapalı davranış -----------------------------------------

def test_uctan_uca_bayrak_kapali_kanit_bolumu_yok(tmp_path):
    _res, prov = _kos(_kur(tmp_path, imza=False))
    assert "imza_param_kanit" not in prov
    pf = prov["per_function"].get("FUN_00101000", {})
    assert pf.get("param_1", {}).get("strategy") == "type_based"


def test_uctan_uca_imza_isleme_kanit_bolumu_var(tmp_path):
    _res, prov = _kos(_kur(tmp_path, imza=True))
    assert "FUN_00101000::param_1" in prov["imza_param_kanit"]
    pf = prov["per_function"].get("FUN_00101000", {})
    assert pf.get("param_1", {}).get("strategy") != "type_based"


