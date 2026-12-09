"""ADK (S-2c AD): c_namer'da işlev başına GK-AD1 kapısı.

Dönüş daraltma geçişi (``analysis.stack_chk_imzasi = acik_donus``) daraltılan işlevin parametre
tiplerini işler ve raporunu ``static/ghidra_output/stack_chk_donus.json``'a yazar
(``ghidra_imza_isleme.json``'a değil). c_namer bu raporda ``neden``'i ``daralt*`` olan işlevlerde
GK-AD1 kapısını açar: o işlevlerin parametresinde ``type_based`` / ``dataflow`` ad yerine kanıt
satırı yazar, öbür işlevlerde ad yazar. Rapor yokken ve ``imza_isleme`` açıkken davranış aynı.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from karadul.config import Config
from karadul.ghidra import imza_isleme as I
from karadul.reconstruction import c_namer as cn

_GOVDE = (
    "int {ad}(int param_1,char *param_2)\n"
    "{{\n"
    "  long lVar1;\n"
    "  lVar1 = *(long *)(param_2 + 0x18);\n"
    "  return param_1 + (int)lVar1;\n"
    "}}\n"
)
_DAR = "FUN_00101000"     # daraltılan işlev
_OBUR = "FUN_00102000"    # raporda yok


def _kur(tmp: Path, *, dar: list[dict] | None, imza: bool = False,
         dar_ham: str | None = None) -> dict[str, Path]:
    static = tmp / "static"
    (static / "ghidra_output").mkdir(parents=True)
    dec = tmp / "dec"
    dec.mkdir()
    fonks = []
    for ad in (_DAR, _OBUR):
        (dec / f"{ad}.c").write_text(_GOVDE.format(ad=ad), encoding="utf-8")
        fonks.append({
            "name": ad, "address": ad[4:], "size": 64,
            "parameters": [{"name": "param_1", "type": "int", "ordinal": 0},
                           {"name": "param_2", "type": "char *", "ordinal": 1}],
            "return_type": "int",
        })
    (static / "ghidra_functions.json").write_text(json.dumps({"functions": fonks}), encoding="utf-8")
    (static / "ghidra_strings.json").write_text(json.dumps({"strings": []}), encoding="utf-8")
    (static / "ghidra_call_graph.json").write_text(json.dumps({"nodes": {}}), encoding="utf-8")
    if imza:
        (static / cn.IMZA_ISLEME_RAPORU).write_text(json.dumps({"gecis": {}}), encoding="utf-8")
    rapor = static.joinpath(*cn.DONUS_DARALTMA_YOLU)
    if dar_ham is not None:
        rapor.write_text(dar_ham, encoding="utf-8")
    elif dar is not None:
        rapor.write_text(json.dumps({"sema": I.DONUS_DARALTMA_SEMA, "islevler": dar}),
                         encoding="utf-8")
    return {"dec": dec, "static": static, "out": tmp / "out"}


def _kos(yollar: dict[str, Path]) -> tuple[cn.CVariableNamer, dict]:
    namer = cn.CVariableNamer(Config())
    s = yollar["static"]
    namer.analyze_and_rename(
        yollar["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", yollar["out"],
    )
    prov = json.loads((yollar["out"] / "naming_provenance.json").read_text(encoding="utf-8"))
    return namer, prov


def _strateji(prov: dict, islev: str, g: str = "param_1") -> str | None:
    return ((prov["per_function"].get(islev) or {}).get(g) or {}).get("strategy")


def _ciktilar(out: Path) -> dict[str, bytes]:
    return {str(p.relative_to(out)): p.read_bytes() for p in sorted(out.rglob("*")) if p.is_file()}


# --- sabitler ------------------------------------------------------------------------------------

def test_rapor_yolu_imza_islemeyle_ayni():
    assert cn.DONUS_DARALTMA_YOLU == ("ghidra_output", I.DONUS_DARALTMA_RAPORU)


def test_daralt_nedenleri_onekle_baslar():
    daralt = [v for k, v in vars(I).items() if k.startswith("NEDEN_DARALT") and isinstance(v, str)]
    assert daralt and all(v.startswith(cn.DARALTMA_NEDEN_ONEKI) for v in daralt)
    obur = [v for k, v in vars(I).items()
            if k.startswith("NEDEN_") and not k.startswith("NEDEN_DARALT") and isinstance(v, str)]
    assert obur and not any(v.startswith(cn.DARALTMA_NEDEN_ONEKI) for v in obur)


# --- rapor okuma -----------------------------------------------------------------------------

def test_daraltilan_islevler_neden_suzgeci(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"islevler": [
        {"adres": "00101000", "neden": "daralt"},
        {"adres": "00101100", "neden": "daralt_govde"},
        {"adres": "00101200", "neden": "daralt_okuyansiz"},
        {"adres": "00101300", "neden": "daralt_tutarsiz_kanit"},
        {"adres": "00101400", "neden": "param_sayisi_farkli"},
        {"adres": "00101500", "neden": "genis_degil"},
        {"adres": "00101600", "neden": None},
        {"adres": "", "neden": "daralt"},
        {"neden": "daralt"},
        "bozuk",
    ]}), encoding="utf-8")
    assert cn._daraltilan_islevler(p) == frozenset({"101000", "101100", "101200", "101300"})


@pytest.mark.parametrize("icerik", ["{bozuk", "[]", '{"islevler": {}}', '{"islevler": null}', '"x"'])
def test_daraltilan_islevler_bozuk_rapor_bos(tmp_path, icerik):
    p = tmp_path / "r.json"
    p.write_text(icerik, encoding="utf-8")
    assert cn._daraltilan_islevler(p) == frozenset()


def test_daraltilan_islevler_rapor_yok(tmp_path):
    assert cn._daraltilan_islevler(None) == frozenset()
    assert cn._daraltilan_islevler(tmp_path / "yok.json") == frozenset()


@pytest.mark.parametrize("a,b", [("00101000", "0x101000"), ("00101000", "101000"),
                                 ("0x00101ABC", "00101abc"), ("10004a6b0", "0x10004A6B0")])
def test_adres_anahtari_esit(a, b):
    assert cn._adres_anahtari(a) == cn._adres_anahtari(b)


def test_adres_anahtari_farkli_ve_onaltilik_olmayan():
    assert cn._adres_anahtari("00101000") != cn._adres_anahtari("00101001")
    assert cn._adres_anahtari("FUN_x") == "fun_x"
    assert cn._adres_anahtari(None) == ""


# --- uçtan uca: işlev başına kapı ----------------------------------------------------------------

def test_islev_basina_kapi(tmp_path):
    namer, prov = _kos(_kur(tmp_path, dar=[{"adres": "00101000", "neden": "daralt_govde"},
                                           {"adres": "00102000", "neden": "param_sayisi_farkli"}]))
    # daraltılan işlevde kanıt satırı, ad değil
    assert f"{_DAR}::param_1" in prov["imza_param_kanit"]
    assert _strateji(prov, _DAR) != "type_based"
    # öbür işlevde (raporda var ama daraltılmamış) bugünkü gibi ad
    assert not any(k.startswith(f"{_OBUR}::") for k in prov["imza_param_kanit"])
    assert _strateji(prov, _OBUR) == "type_based"
    assert prov["imza_param_kapi_daraltma"] == 1
    assert namer._func_by_name[_DAR].imza_isleme is True
    assert namer._func_by_name[_OBUR].imza_isleme is False
    assert namer._imza_isleme_acik is True


def test_adres_bicimi_farkli_rapor_eslesir(tmp_path):
    _n, prov = _kos(_kur(tmp_path, dar=[{"adres": "0x101000", "neden": "daralt"}]))
    assert f"{_DAR}::param_1" in prov["imza_param_kanit"]
    assert prov["imza_param_kapi_daraltma"] == 1


# --- bugünkü davranış: rapor yok / daraltılan yok / imza işleme açık -----------------------------

def test_rapor_yokken_davranis_ayni(tmp_path):
    """Rapor yok (bayrak kapalı) ↔ raporda daraltılan işlev yok: çıktılar bayt eşit, bölüm yok."""
    namer, prov = _kos(_kur(tmp_path / "a", dar=None))
    _n2, _p2 = _kos(_kur(tmp_path / "b", dar=[{"adres": "00101000", "neden": "genis_degil"}]))
    _n3, _p3 = _kos(_kur(tmp_path / "c", dar=None, dar_ham="{bozuk"))
    assert "imza_param_kanit" not in prov and "imza_param_kapi_daraltma" not in prov
    assert _strateji(prov, _DAR) == "type_based" and _strateji(prov, _OBUR) == "type_based"
    assert namer._imza_isleme_acik is False
    a = _ciktilar(tmp_path / "a" / "out")
    assert a == _ciktilar(tmp_path / "b" / "out") == _ciktilar(tmp_path / "c" / "out")


def test_rapordaki_adres_islevlerde_yoksa_kapi_kapali(tmp_path):
    namer, prov = _kos(_kur(tmp_path, dar=[{"adres": "00109000", "neden": "daralt"}]))
    assert namer._imza_isleme_acik is False
    assert "imza_param_kanit" not in prov and "imza_param_kapi_daraltma" not in prov


def test_imza_isleme_acikken_davranis_ayni(tmp_path):
    """``ghidra_imza_isleme.json`` varken daraltma raporu karara girmez (bütün işlevlerde kapı)."""
    _n1, p1 = _kos(_kur(tmp_path / "a", dar=None, imza=True))
    _n2, p2 = _kos(_kur(tmp_path / "b", dar=[{"adres": "00101000", "neden": "daralt"}], imza=True))
    assert _ciktilar(tmp_path / "a" / "out") == _ciktilar(tmp_path / "b" / "out")
    assert "imza_param_kapi_daraltma" not in p2
    assert {f"{_DAR}::param_1", f"{_OBUR}::param_1"} <= set(p2["imza_param_kanit"])


def test_imza_isleme_acik_bos_dar_raporu(tmp_path):
    """İmza raporu + boş daraltma raporu: kapı yine bütün işlevlerde açık (koruma kalkarsa kapanır)."""
    namer, prov = _kos(_kur(tmp_path, dar=[], imza=True))
    assert namer._imza_isleme_acik is True
    assert {f"{_DAR}::param_1", f"{_OBUR}::param_1"} <= set(prov["imza_param_kanit"])


# --- ana süreç kapısı işlev başına (işçi kapıyı uygulamadıysa) -----------------------------------

def _isci_adaylari(n: cn.CVariableNamer) -> None:
    for ad in (_DAR, _OBUR):
        n._add_candidate(cn._NamingCandidate("param_1", "result", 0.2, "type_based", "Type: int"),
                         func_name=ad)
        n._add_candidate(cn._NamingCandidate("param_2", "buf_2", 0.5, "dataflow",
                                             f"Usage pattern in {ad}"), func_name=ad)


def test_ana_surec_kapisi_yalniz_daraltilan_islevde(tmp_path):
    yollar = _kur(tmp_path, dar=[{"adres": "00101000", "neden": "daralt"}])
    n = cn.CVariableNamer(Config())
    s = yollar["static"]
    n._load_functions(s / "ghidra_functions.json")
    # analyze'ın kapı bloğu: aynı karar
    n._imza_isleme_acik = cn._static_yolu(s / "ghidra_functions.json", cn.IMZA_ISLEME_RAPORU) is not None
    assert n._imza_isleme_acik is False
    dar = cn._daraltilan_islevler(cn._static_yolu(s / "ghidra_functions.json", *cn.DONUS_DARALTMA_YOLU))
    for info in n._functions.values():
        if cn._adres_anahtari(info.address) in dar:
            info.imza_isleme = True
    n._imza_isleme_acik = True
    _isci_adaylari(n)
    kanit = n._split_imza_param_kanit()
    assert n._kanit_ana_surec == 2
    assert set(kanit) == {f"{_DAR}::param_1", f"{_DAR}::param_2"}
    assert [c.strategy for c in n._candidates[f"{_OBUR}::param_1"]] == ["type_based"]
    assert [c.strategy for c in n._candidates[f"{_OBUR}::param_2"]] == ["dataflow"]


def test_isci_kapisi_islev_alanini_okur(tmp_path):
    """İşçi (stratejiler) ``imza_isleme`` alanına bakar: kapı açık işlevde kanıt adayı yazar."""
    namer, _prov = _kos(_kur(tmp_path, dar=[{"adres": "00101000", "neden": "daralt"}]))
    n = cn.CVariableNamer(Config())
    n._func_bodies[_DAR] = _GOVDE.format(ad=_DAR)
    n._func_bodies[_OBUR] = _GOVDE.format(ad=_OBUR)
    n._strategy_type_based(namer._func_by_name[_DAR])
    n._strategy_type_based(namer._func_by_name[_OBUR])
    assert [c.strategy for c in n._candidates[f"{_DAR}::param_1"]] == [cn.STRATEGY_IMZA_PARAM_KANIT]
    assert [c.strategy for c in n._candidates[f"{_OBUR}::param_1"]] == ["type_based"]


def test_kosu_tekrari_alanlari_sifirlar(tmp_path):
    """Aynı namer önce daraltmalı, sonra raporsuz koşuda: kapı ikincisinde kapalı."""
    namer = cn.CVariableNamer(Config())
    for alt, dar in (("a", [{"adres": "00101000", "neden": "daralt"}]), ("b", None)):
        y = _kur(tmp_path / alt, dar=dar)
        s = y["static"]
        namer.analyze_and_rename(y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
                                 s / "ghidra_call_graph.json", y["out"])
    assert namer._imza_isleme_acik is False and namer._donus_daraltma_islev == 0
    prov = json.loads((tmp_path / "b" / "out" / "naming_provenance.json").read_text(encoding="utf-8"))
    assert "imza_param_kanit" not in prov and "imza_param_kapi_daraltma" not in prov
