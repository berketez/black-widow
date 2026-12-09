"""R1-K2 K2a: ``analysis.yerel_ad_esigi = a14``'te R2 önerisi olan parametreye R1 aday üretmez.

Bayrak kapalıyken c_namer (R2) adı koda yazar ve R1 adı Ghidra / jenerik olmayan parametreye
bakmaz. ``a14``'te R2 adı koda değil öneri kaydına yazar; kodda bütün parametreler Ghidra adında
kalınca R1 her parametreye öneri üretiyordu (R1-K §8: yayılım 283 → 2 751, kayıtların %72'si
callee'de R2 önerisi olan değişkende, isabet %3,7). K2a bayrak kapalıdaki önceliği ``a14``'e
taşır: callee'nin dosya adı + Ghidra adıyla R2 öneri kaydı varsa R1'in o parametreye bütün
kanallardaki adayı düşer (öneri, köken, iki adımlı ``known_names`` dahil). Düşen aday kanal
başına köken kaydının ``r2_onceligi`` alanına sayılır (yalnız ``a14``). Bayrak kapalıyken aynen.
"""
from __future__ import annotations

import json
from pathlib import Path

from karadul.config import Config
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction.engineering import semantic_namer as sem
from karadul.reconstruction.engineering.semantic_namer import SemanticName, SemanticParameterNamer


def _cfg(kip: str | None) -> Config:
    cfg = Config()
    if kip is not None:
        cfg.analysis.yerel_ad_esigi = kip
    return cfg


def _oneri(g: str, ad: str, kanal: str = "body_param", **ek) -> dict:
    k = {"ghidra_adi": g, "ad": ad, "kanal": kanal, "sinif": "tek",
         "olcum_satiri": f"kanal:{kanal}", "dogru": 1, "n": 10, "wilson_alt": 0.01}
    k.update(ek)
    return k


def _sn(func: str, g: str, ad: str, kanal: str, conf: float = 0.65) -> SemanticName:
    return SemanticName(original_name=g, semantic_name=ad, function_name=func, confidence=conf,
                        source=kanal, reason=f"test {kanal}", domain="generic")


# --- süzgeç (birim) -------------------------------------------------------------------------------
def test_suzgec_bos_haritada_liste_aynen_doner():
    """Bayrak kapalıyken harita boş: aynı nesne döner, sayaç yok."""
    namer = SemanticParameterNamer(Config())
    adaylar = [_sn("g", "param_1", "x", "type_heuristic")]
    assert namer._r2_oncelikli("g", adaylar) is adaylar
    assert namer._r1k2_r2_onceligi is None


def test_suzgec_yalniz_r2_onerisi_olan_parametreyi_dusurur_kanal_sayar():
    namer = SemanticParameterNamer(Config())
    namer._r1k_oneriler = {"g": {"param_1": _oneri("param_1", "count")}}
    namer._r1k2_r2_onceligi = {}
    adaylar = [_sn("g", "param_1", "len", "type_heuristic"),
               _sn("g", "param_1", "n", "call_context"),
               _sn("g", "param_1", "size", "call_graph_propagation"),
               _sn("g", "param_2", "buf", "type_heuristic")]
    kalan = namer._r2_oncelikli("g", adaylar)
    assert [(s.original_name, s.source) for s in kalan] == [("param_2", "type_heuristic")]
    assert namer._r1k2_r2_onceligi == {"type_heuristic": 1, "call_context": 1,
                                       "call_graph_propagation": 1}


def test_suzgec_sinif_ve_ad_fark_etmez():
    """Çelişkili ya da aynı adlı R2 kaydı da öncelik verir (kaydın varlığı yeter)."""
    for kayit in (_oneri("param_1", "count", sinif="celiski", rakip_ad="len"),
                  _oneri("param_1", "len", sinif="ayni_ad")):
        namer = SemanticParameterNamer(Config())
        namer._r1k_oneriler = {"g": {"param_1": kayit}}
        namer._r1k2_r2_onceligi = {}
        assert namer._r2_oncelikli("g", [_sn("g", "param_1", "len", "type_heuristic")]) == []


def test_suzgec_dosya_adiyla_arar():
    """R2 kaydı dosya adıyla (Ghidra işlev adı); R1'in işlev adı kodda başka olabilir."""
    namer = SemanticParameterNamer(Config())
    namer._r1k_oneriler = {"FUN_00103000": {"param_1": _oneri("param_1", "count")}}
    namer._r1k2_r2_onceligi = {}
    aday = [_sn("tree_walk", "param_1", "len", "type_heuristic")]
    assert namer._r2_oncelikli("tree_walk", aday) == aday  # eşleme yok: kayıt bulunmaz
    namer._r1k_stem = {"tree_walk": "FUN_00103000"}
    assert namer._r2_oncelikli("tree_walk", aday) == []


def test_suzgec_baska_islevin_kaydi_etkilemez():
    namer = SemanticParameterNamer(Config())
    namer._r1k_oneriler = {"FUN_a": {"param_1": _oneri("param_1", "count")}}
    namer._r1k2_r2_onceligi = {}
    aday = [_sn("g", "param_1", "len", "type_heuristic")]
    assert namer._r2_oncelikli("g", aday) == aday
    assert namer._r1k2_r2_onceligi == {}


# --- rename() bütünü ------------------------------------------------------------------------------
_CAGIRAN = ("void FUN_00102000(long param_1)\n{\n  long lVar1;\n"
            "  lVar1 = param_1 + 1;\n  FUN_00103000(param_1,lVar1);\n  return;\n}\n")
_CAGRILAN = ("void FUN_00103000(long param_1,long param_2)\n{\n"
             "  FUN_00104000(param_1);\n  FUN_00104000(param_2);\n  return;\n}\n")
_TORUN = "void FUN_00104000(long param_1)\n{\n  return;\n}\n"

# Çağıranın iki argümanına R2 önerisi (yayılımın kaynağı; R1-K) + callee'nin param_1'ine R2 önerisi.
# Callee'nin önerisi "n": R1-K'nın kaynak süzgecinden geçmez (tek harf), torunun yayılımına kaynak
# olmaz; böylece torun iki adımlı kolun ne okuduğunu gösterir.
R2 = {"FUN_00102000": [_oneri("param_1", "count", "body_param"),
                       _oneri("lVar1", "next", "local_var")],
      "FUN_00103000": [_oneri("param_1", "n", "api_param")]}


def _rename(tmp: Path, cfg, r2: dict | None, faz1: list[SemanticName] | None = None) -> dict:
    rec = tmp / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    for ad, kod in (("FUN_00102000", _CAGIRAN), ("FUN_00103000", _CAGRILAN),
                    ("FUN_00104000", _TORUN)):
        (dec / f"{ad}.c").write_text(kod, encoding="utf-8")
    if r2 is not None:
        (rec / "src").mkdir()
        Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", r2, list(r2))
    fj = tmp / "f.json"
    fj.write_text(json.dumps({"functions": [
        {"name": n, "address": n[4:]} for n in ("FUN_00102000", "FUN_00103000", "FUN_00104000")]}),
        encoding="utf-8")
    cg = tmp / "cg.json"
    cg.write_text(json.dumps({
        "nodes": {k: {"address": n[4:], "name": n} for k, n in
                  (("a", "FUN_00102000"), ("b", "FUN_00103000"), ("c", "FUN_00104000"))},
        "edges": [{"from": "00102000", "to": "00103000"},
                  {"from": "00103000", "to": "00104000"}]}), encoding="utf-8")
    namer = SemanticParameterNamer(cfg)
    if faz1 is not None:
        namer._phase1_sequential = lambda names, structs: list(faz1)
    out = rec / "semantic_named"
    res = namer.rename(dec, fj, cg, out)
    r1 = rec / Y.ONERI_DOSYASI_R1
    return {"res": res, "namer": namer, "rec": rec,
            "kod": {p.name: p.read_bytes() for p in sorted(out.glob("*.c"))},
            "pm": (rec / "param_naming_map.json").read_bytes(),
            "r1": json.loads(r1.read_text(encoding="utf-8")) if r1.is_file() else None}


def _r1_kayitlari(d: dict, islev: str) -> dict[str, dict]:
    return {k["ghidra_adi"]: k for k in ((d["r1"] or {}).get("islevler") or {}).get(islev, [])}


def test_rename_a14_r2_onerisi_olan_parametreye_yayilim_onerisi_yok(tmp_path):
    d = _rename(tmp_path / "a", _cfg("a14"), R2)
    kayit = _r1_kayitlari(d, "FUN_00103000")
    # param_1'in kendi R2 önerisi var: R1 öneri üretmez; param_2'ye yayılım (R1-K) sürer
    assert "param_1" not in kayit
    assert kayit["param_2"]["ad"] == "next"
    assert kayit["param_2"]["kanal"] == "call_graph_propagation"
    # köken: düşen aday kabul girdisinde yok, sayaç yayılım kanalında 1
    kabul = {(a["function"], a["param"]) for a in d["res"].provenance["accepted"]}
    assert ("FUN_00103000", "param_1") not in kabul
    assert ("FUN_00103000", "param_2") in kabul
    # gerçek Faz 1'de tip sezgisi de param_1'e aday veriyor: o da düşer
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {
        "call_graph_propagation": 1, "type_heuristic": 1}
    assert ("FUN_00103000", "param_1") not in {
        (sn.function_name, sn.original_name) for sn in d["res"].names}


def test_rename_a14_iki_adimli_kol_dusen_adi_okumaz(tmp_path):
    """Düşen aday ``known_names``'e girmez: torun (FUN_00104000) callee'nin param_1'inden ad almaz,
    param_2'nin (R2 önerisi yok) yayılım adından iki adımlı ad alabilir."""
    d = _rename(tmp_path / "a", _cfg("a14"), R2)
    torun = _r1_kayitlari(d, "FUN_00104000")
    # FUN_00103000'de param_1 önce çağrılıyor; düşen ad iki adımlıda okunsaydı torun "count" alırdı
    assert torun.get("param_1", {}).get("ad") != "count"
    assert torun["param_1"]["ad"] == "next"
    assert "2-hop" in next(a["reason"] for a in d["res"].provenance["accepted"]
                           if a["function"] == "FUN_00104000")


def test_rename_a14_faz1_kanallari_da_duser(tmp_path):
    """Faz 1 kanalları (tip sezgisi, çağrı bağlamı) da R2 önerisi olan parametrede düşer."""
    faz1 = [_sn("FUN_00103000", "param_1", "ctx", "type_heuristic"),
            _sn("FUN_00103000", "param_1", "fd", "call_context", 0.62),
            _sn("FUN_00103000", "param_2", "mode", "type_heuristic", 0.8)]
    d = _rename(tmp_path / "a", _cfg("a14"), R2, faz1)
    kayit = _r1_kayitlari(d, "FUN_00103000")
    assert "param_1" not in kayit
    assert kayit["param_2"]["ad"] == "mode" and kayit["param_2"]["kanal"] == "type_heuristic"
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {
        "call_context": 1, "call_graph_propagation": 1, "type_heuristic": 1}


def test_rename_a14_parametresiz_dal_da_suzulur(tmp_path, monkeypatch):
    """İmzası okunamayan işlevin (params boş) Faz 1 adayları da süzülür."""
    faz1 = [_sn("FUN_00103000", "param_1", "ctx", "type_heuristic"),
            _sn("FUN_00103000", "param_2", "mode", "type_heuristic")]
    asil = SemanticParameterNamer._get_function_params

    def _params(self, func_name):
        return [] if func_name == "FUN_00103000" else asil(self, func_name)
    monkeypatch.setattr(SemanticParameterNamer, "_get_function_params", _params)
    d = _rename(tmp_path / "a", _cfg("a14"), R2, faz1)
    kayit = _r1_kayitlari(d, "FUN_00103000")
    assert "param_1" not in kayit and kayit["param_2"]["ad"] == "mode"
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {"type_heuristic": 1}


def test_rename_a14_r2_onerisi_yokken_sayac_bos_alan_var(tmp_path):
    d = _rename(tmp_path / "a", _cfg("a14"), None)
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {}


def test_rename_a14_kod_metni_r2_onceligiyle_degismez(tmp_path):
    """``a14``'te R1 koda ad yazmaz: süzgeç yalnız öneri kayıtlarını değiştirir."""
    d = _rename(tmp_path / "a", _cfg("a14"), R2)
    once = _rename(tmp_path / "b", _cfg("a14"), {"FUN_00102000": R2["FUN_00102000"]})
    assert d["kod"] == once["kod"]
    assert "param_1" in _r1_kayitlari(once, "FUN_00103000")  # callee'nin R2 kaydı yokken öneri var


def test_rename_kapali_r2_kaydi_okunmaz_cikti_ayni(tmp_path):
    d = _rename(tmp_path / "k", _cfg(None), R2)
    once = _rename(tmp_path / "k0", _cfg(None), None)
    assert d["kod"] == once["kod"] and d["pm"] == once["pm"]
    assert d["r1"] is None and once["r1"] is None
    assert sem.R1K2_R2_ONCELIGI_ALANI not in d["res"].provenance
    assert d["res"].provenance == once["res"].provenance
    assert d["namer"]._r1k2_r2_onceligi is None


def test_rename_kapali_faz1_adaylari_aynen_koda(tmp_path):
    """Bayrak kapalıyken R2 kaydı olsa da Faz 1 adayı koda yazılır (süzgeç yok)."""
    faz1 = [_sn("FUN_00103000", "param_1", "ctx", "type_heuristic", 0.8)]
    d = _rename(tmp_path / "k", _cfg(None), R2, faz1)
    once = _rename(tmp_path / "k0", _cfg(None), None, faz1)
    assert d["kod"] == once["kod"] and d["pm"] == once["pm"]
    assert b"ctx" in d["kod"]["FUN_00103000.c"]


def test_rename_her_kosuda_sayac_sifirlanir(tmp_path):
    d = _rename(tmp_path / "1", _cfg("a14"), R2)
    namer = d["namer"]
    assert namer._r1k2_r2_onceligi == {"call_graph_propagation": 1, "type_heuristic": 1}
    namer._config = _cfg(None)
    rec = tmp_path / "2" / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    (dec / "FUN_00103000.c").write_text(_CAGRILAN, encoding="utf-8")
    res = namer.rename(dec, tmp_path / "1" / "f.json", tmp_path / "1" / "cg.json",
                       rec / "semantic_named")
    assert namer._r1k2_r2_onceligi is None
    assert sem.R1K2_R2_ONCELIGI_ALANI not in res.provenance


def test_rename_a14_ikinci_kosu_sayaci_tasimaz(tmp_path):
    """Aynı nesneyle ikinci ``a14`` koşusu öncekinin sayacını taşımaz (iki katına çıkmaz)."""
    d = _rename(tmp_path / "1", _cfg("a14"), R2)
    namer = d["namer"]
    ilk = dict(namer._r1k2_r2_onceligi)
    rec = tmp_path / "1" / "reconstructed"
    res = namer.rename(rec / "struct_recovered", tmp_path / "1" / "f.json", tmp_path / "1" / "cg.json",
                       rec / "semantic_named")
    assert ilk and res.provenance[sem.R1K2_R2_ONCELIGI_ALANI] == ilk
