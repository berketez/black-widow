"""R1-K2 K2b: ``a14``'te çelişkili R2 kaydından yayılma yok.

R1-K'da yayılımın "çağıranın değişkeni" kolu, Ghidra adlı argümanda çağıranın R2 öneri kaydını
kaynak alıyordu; çelişkili kayıtta (``sinif = celiski``: başka kanal farklı ad veriyor) kazanan ad
alınıyordu. Ölçüm (R1-K §8): çelişkili kaynaktan yayılan önerinin isabeti %2,6, çelişkisizinki
%10,4. K2b: çelişkili kayıt kaynak sayılmaz; döngü aynı çağırandaki sonraki çağrıya ve sonraki
çağıranlara devam eder (çelişkisiz kaynak ya da koddaki ad bulunursa o alınır). Bayrak kapalıyken
harita boş: kol hiç ateşlemez.
"""
from __future__ import annotations

import json
from pathlib import Path

from karadul.config import Config
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction.engineering.semantic_namer import SemanticParameterNamer


def _oneri(g: str, ad: str, kanal: str = "body_param", **ek) -> dict:
    k = {"ghidra_adi": g, "ad": ad, "kanal": kanal, "sinif": "tek",
         "olcum_satiri": f"kanal:{kanal}", "dogru": 1, "n": 10, "wilson_alt": 0.01}
    k.update(ek)
    return k


def _celiski(g: str, ad: str, rakip: str = "len") -> dict:
    return _oneri(g, ad, sinif=Y.SINIF_CELISKI, rakip_ad=rakip, rakip_kanal="api_param")


def _namer(codes: dict[str, str], callee: str, callers: list[str],
           oneriler: dict | None = None) -> SemanticParameterNamer:
    namer = SemanticParameterNamer(Config())
    namer._func_codes = dict(codes)
    namer._reverse_graph = {callee: list(callers)}
    namer._r1k_oneriler = dict(oneriler or {})
    return namer


def _yay(namer: SemanticParameterNamer, callee: str,
         known: dict | None = None) -> dict[str, tuple[str, str]]:
    params = namer._get_function_params(callee)
    return {s.original_name: (s.semantic_name, s.reason)
            for s in namer._propagate_from_callers(callee, params, known or {})}


_G = "void g(long param_1)\n{\n  return;\n}\n"


def _caller(ad: str, *args: str) -> str:
    cagrilar = "".join(f"  g({a});\n" for a in args)
    return f"void {ad}(long param_1,long param_2)\n{{\n  long lVar2;\n{cagrilar}  return;\n}}\n"


def test_celiskili_kayit_kaynak_degil():
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _celiski("param_1", "count")}})
    assert _yay(namer, "g") == {}
    assert namer._r1k_koken == {}
    assert namer._kaynak_onerisi("FUN_a", "param_1") is None


def test_celiskisiz_siniflar_kaynak():
    for sinif in (Y.SINIF_TEK, Y.SINIF_AYNI_AD):
        codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G}
        namer = _namer(codes, "g", ["FUN_a"],
                       {"FUN_a": {"param_1": _oneri("param_1", "count", sinif=sinif)}})
        assert _yay(namer, "g")["param_1"][0] == "count", sinif
        assert namer._r1k_koken[("g", "param_1")]["sinif"] == sinif


def test_ayni_caginda_sonraki_cagri_denenir():
    """İlk çağrının argümanı çelişkili kaynaklı: aynı çağırandaki sonraki çağrının kaynağı alınır."""
    codes = {"FUN_a": _caller("FUN_a", "param_1", "param_2"), "g": _G}
    oneri = {"FUN_a": {"param_1": _celiski("param_1", "count"),
                       "param_2": _oneri("param_2", "width")}}
    ad, gerekce = _yay(_namer(codes, "g", ["FUN_a"], oneri), "g")["param_1"]
    assert ad == "width" and "arg 'param_2'" in gerekce


def test_sonraki_cagiran_denenir_koddaki_ad_dahil():
    c2 = "void FUN_b(long size_3)\n{\n  g(size_3);\n  return;\n}\n"
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "FUN_b": c2, "g": _G}
    oneri = {"FUN_a": {"param_1": _celiski("param_1", "count")}}
    namer = _namer(codes, "g", ["FUN_a", "FUN_b"], oneri)
    ad, gerekce = _yay(namer, "g")["param_1"]
    assert ad == "size_3" and "R2 suggestion" not in gerekce
    assert ("g", "param_1") not in namer._r1k_koken


def test_celiskili_kaynakta_iki_adimli_kol_calisir():
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G}
    oneri = {"FUN_a": {"param_1": _celiski("param_1", "count")}}
    got = _yay(_namer(codes, "g", ["FUN_a"], oneri), "g", {"FUN_a": {"param_1": "node"}})
    assert got["param_1"][0] == "node" and got["param_1"][1].startswith("Propagated (2-hop)")


# --- rename() bütünü ------------------------------------------------------------------------------
_CAGIRAN = ("void FUN_00102000(long param_1)\n{\n  long lVar1;\n"
            "  lVar1 = param_1 + 1;\n  FUN_00103000(param_1,lVar1);\n  return;\n}\n")
_CAGRILAN = "void FUN_00103000(long param_1,long param_2)\n{\n  return;\n}\n"
R2 = {"FUN_00102000": [_oneri("param_1", "count"), _celiski("lVar1", "next")]}


def _rename(tmp: Path, kip: str | None) -> dict:
    rec = tmp / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    (dec / "FUN_00102000.c").write_text(_CAGIRAN, encoding="utf-8")
    (dec / "FUN_00103000.c").write_text(_CAGRILAN, encoding="utf-8")
    (rec / "src").mkdir()
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", R2, list(R2))
    fj = tmp / "f.json"
    fj.write_text(json.dumps({"functions": [
        {"name": "FUN_00102000", "address": "00102000"},
        {"name": "FUN_00103000", "address": "00103000"}]}), encoding="utf-8")
    cg = tmp / "cg.json"
    cg.write_text(json.dumps({
        "nodes": {"a": {"address": "00102000", "name": "FUN_00102000"},
                  "b": {"address": "00103000", "name": "FUN_00103000"}},
        "edges": [{"from": "00102000", "to": "00103000"}]}), encoding="utf-8")
    cfg = Config()
    if kip is not None:
        cfg.analysis.yerel_ad_esigi = kip
    namer = SemanticParameterNamer(cfg)
    res = namer.rename(dec, fj, cg, rec / "semantic_named")
    r1 = rec / Y.ONERI_DOSYASI_R1
    return {"res": res, "r1": json.loads(r1.read_text(encoding="utf-8")) if r1.is_file() else None,
            "kod": {p.name: p.read_bytes() for p in sorted((rec / "semantic_named").glob("*.c"))}}


def test_rename_a14_celiskili_kaynaktan_oneri_yok(tmp_path):
    d = _rename(tmp_path / "a", "a14")
    kayit = {k["ghidra_adi"]: k for k in d["r1"]["islevler"]["FUN_00103000"]}
    assert kayit["param_1"]["ad"] == "count"           # çelişkisiz kaynak: yayılım sürer
    assert "param_2" not in kayit                       # çelişkili kaynak (lVar1): yayılım yok
    assert d["kod"]["FUN_00103000.c"] == _CAGRILAN.encode()


def test_rename_kapali_celiskili_kayit_okunmaz(tmp_path):
    d = _rename(tmp_path / "k", None)
    assert d["r1"] is None
    assert d["kod"]["FUN_00103000.c"] == _CAGRILAN.encode()
