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


def _kur(tmp: Path, *, imza: bool, pcode: list[dict] | None = None,
         govde: str | None = None) -> dict[str, Path]:
    static = tmp / "static"
    (static / "ghidra_output").mkdir(parents=True)
    dec = tmp / "dec"
    dec.mkdir()
    (dec / "FUN_00101000.c").write_text(govde or _AD1_GOVDE, encoding="utf-8")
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


def test_ordek_tipli_islev_bilgisi_bayrak_kapali():
    """``imza_isleme`` alanı olmayan işlev bilgisi (eski çağıran) bugünkü gibi ad adayı üretir."""
    from types import SimpleNamespace
    n = _namer()
    fi = SimpleNamespace(name="FUN_00101000", address="00101000", return_type="",
                         params=[{"name": "param_1", "type": "int"}])
    n._strategy_type_based(fi)
    assert [x.strategy for x in n._candidates["FUN_00101000::param_1"]] == ["type_based"]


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


# --- çakışma eki ---------------------------------------------------------------------------------

def test_yerel_kimlikler_okuma(tmp_path):
    p = tmp_path / "pcode.jsonl"
    p.write_text(json.dumps({"n": "F", "vars": [
        {"name": "lVar1", "storage": "(register, 0x4010, 8)"},
        {"name": "lVar2", "storage": "(register, 0x4008, 8)"},
        {"name": "iVar3", "storage": "(register, 0x4000, 4)"},
        {"name": "param_1", "storage": "(register, 0x4000, 8)"},
        {"name": "uVar4", "storage": "(unique, 0x1000, 8)"},
        {"name": "local_10", "storage": "(stack, 0xfffffffffffffff0, 8)"},
        {"name": "xVar5", "storage": "(register, 0x4020, 8)"},
        {"name": "xVar5", "storage": "(register, 0x4028, 8)"},
    ]}) + "\n", encoding="utf-8")
    k = cn._yerel_kimlikler(p)["F"]
    assert k["lVar1"] == ("register", 0x4010) and k["lVar2"] == ("register", 0x4008)
    assert "iVar3" not in k and "param_1" not in k  # paylaşılan yazmaç
    assert "uVar4" not in k  # unique alan
    assert "xVar5" not in k  # aynı ad iki depolama
    assert k["local_10"] == ("stack", 0xfffffffffffffff0)
    assert cn._yerel_kimlikler(None) == {}
    assert cn._yerel_kimlikler(tmp_path / "yok.jsonl") == {}


def _aday(eski: str, yeni: str, conf: float = 0.5) -> cn._NamingCandidate:
    return cn._NamingCandidate(old_name=eski, new_name=yeni, confidence=conf,
                               strategy="local_var", reason="Usage pattern: x")


def test_yerel_ek_sirasi_kimlikten():
    n = _namer()
    for g in ("lVar1", "lVar2", "uVar9"):
        n._add_candidate(_aday(g, "field_ptr"), func_name="F")
    n._add_candidate(_aday("lVar3", "other"), func_name="F")
    keys = list(n._candidates)
    n._yerel_kimlik = {"F": {"lVar1": ("register", 0x4010), "lVar2": ("register", 0x4008)}}
    out = n._yerel_ek_sirasi(keys)
    # aynı adı isteyen grup kendi konumlarında: kimlikli önce (ofset sırası), kimliksiz sonra
    assert out == ["F::lVar2", "F::lVar1", "F::uVar9", "F::lVar3"]
    n._yerel_kimlik = {}
    assert n._yerel_ek_sirasi(keys) == keys


def test_yerel_ek_sirasi_tek_aday_grubu_yerinde():
    n = _namer()
    n._add_candidate(_aday("lVar2", "a"), func_name="F")
    n._add_candidate(_aday("lVar1", "b"), func_name="F")
    keys = list(n._candidates)
    n._yerel_kimlik = {"F": {"lVar1": ("register", 0x4000), "lVar2": ("register", 0x4008)}}
    assert n._yerel_ek_sirasi(keys) == keys


def test_yerel_ek_sirasi_en_iyi_aday_adiyla_gruplar():
    n = _namer()
    n._add_candidate(_aday("lVar2", "x", 0.3), func_name="F")
    n._add_candidate(_aday("lVar2", "field_ptr", 0.6), func_name="F")
    n._add_candidate(_aday("lVar1", "field_ptr", 0.5), func_name="F")
    keys = list(n._candidates)
    n._yerel_kimlik = {"F": {"lVar1": ("register", 0x4000), "lVar2": ("register", 0x4008)}}
    assert n._yerel_ek_sirasi(keys) == ["F::lVar1", "F::lVar2"]


_AD1_IKI_DIZGI = (
    "char * FUN_00101000(int param_1,char *param_2)\n"
    "{\n"
    "  char *pcVar1;\n"
    "  char *pcVar2;\n"
    "  pcVar1 = param_2 + 1;\n"
    "  pcVar2 = param_2 + param_1;\n"
    "  if (*pcVar1 == *pcVar2) {\n"
    "    return pcVar1;\n"
    "  }\n"
    "  return pcVar2;\n"
    "}\n"
)


def test_uctan_uca_ek_depolamayi_izler(tmp_path):
    """İki yerel aynı adı ister; eksiz ad düşük ofsetli değişkene gider (Ghidra adı sırası değil)."""
    pc = [{"n": "FUN_00101000", "vars": [
        {"name": "pcVar1", "storage": "(register, 0x4010, 8)"},
        {"name": "pcVar2", "storage": "(register, 0x4008, 8)"},
    ]}]
    _r1, prov1 = _kos(_kur(tmp_path / "a", imza=False, pcode=pc, govde=_AD1_IKI_DIZGI))
    _r2, prov2 = _kos(_kur(tmp_path / "b", imza=False, pcode=None, govde=_AD1_IKI_DIZGI))
    pf1 = prov1["per_function"]["FUN_00101000"]
    pf2 = prov2["per_function"]["FUN_00101000"]
    a1, a2 = pf1["pcVar1"]["new_name"], pf1["pcVar2"]["new_name"]
    b1, b2 = pf2["pcVar1"]["new_name"], pf2["pcVar2"]["new_name"]
    # kimlikli: pcVar2 (0x4008) adı önce alır (ek sırası önde); kimliksiz (bugünkü sıra): pcVar1
    assert a1 != a2 and b1 != b2
    assert (len(a2), a2) < (len(a1), a1)
    assert (len(b1), b1) < (len(b2), b2)


# --- ana süreçte kapı (işçinin yüklediği kod farklıysa) -------------------------------------

def _eski_isci_adaylari(n: cn.CVariableNamer) -> None:
    """Eski işçi kodunun ürettiği adaylar: kapısız type_based / dataflow parametre adayları."""
    n._add_candidate(cn._NamingCandidate("param_1", "result", 0.2, "type_based", "Type: int"),
                     func_name="FUN_00101000")
    n._add_candidate(cn._NamingCandidate("param_2", "buf_2", 0.5, "dataflow",
                                         "Usage pattern in FUN_00101000"), func_name="FUN_00101000")
    n._add_candidate(cn._NamingCandidate("uVar1", "buf", 0.5, "dataflow",
                                         "Auto-var usage in FUN_00101000"), func_name="FUN_00101000")
    n._add_candidate(cn._NamingCandidate("param_2", "len", 0.4, "body_param", "x"),
                     func_name="FUN_00101000")
    # parametre dalı olmayan dataflow gerekçesi (yerel dal) çevrilmez
    n._add_candidate(cn._NamingCandidate("param_3", "idx", 0.5, "dataflow",
                                         "Local usage in FUN_00101000"), func_name="FUN_00101000")


def test_ana_surec_kapisi_imza_islemede_cevirir():
    n = _namer()
    fi = _fi(True)
    n._func_by_name[fi.name] = fi
    n._imza_isleme_acik = True
    _eski_isci_adaylari(n)
    kanit = n._split_imza_param_kanit()
    assert n._kanit_ana_surec == 2
    assert set(kanit) == {"FUN_00101000::param_1", "FUN_00101000::param_2"}
    assert [c.strategy for c in n._candidates["FUN_00101000::param_2"]] == ["body_param"]
    assert [c.strategy for c in n._candidates["FUN_00101000::uVar1"]] == ["dataflow"]
    assert n._candidates["FUN_00101000::param_1"] == []


def test_ana_surec_kapisi_bayrak_kapali_dokunmaz():
    n = _namer()
    fi = _fi(False)
    n._func_by_name[fi.name] = fi
    n._imza_isleme_acik = False
    _eski_isci_adaylari(n)
    assert n._split_imza_param_kanit() == {}
    assert n._kanit_ana_surec == 0
    assert [c.strategy for c in n._candidates["FUN_00101000::param_1"]] == ["type_based"]


def test_ana_surec_kapisi_islev_bayragina_bakar():
    n = _namer()
    fi = _fi(False)
    n._func_by_name[fi.name] = fi
    n._imza_isleme_acik = True
    _eski_isci_adaylari(n)
    assert n._split_imza_param_kanit() == {}


def test_static_yolu_deobfuscated(tmp_path):
    (tmp_path / "static").mkdir()
    (tmp_path / "deobfuscated").mkdir()
    (tmp_path / "static" / cn.IMZA_ISLEME_RAPORU).write_text("{}", encoding="utf-8")
    fj = tmp_path / "deobfuscated" / "ghidra_functions.json"
    assert cn._static_yolu(fj, cn.IMZA_ISLEME_RAPORU) == tmp_path / "static" / cn.IMZA_ISLEME_RAPORU
    assert cn._static_yolu(fj, "yok.json") is None
