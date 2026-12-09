"""R1-K: ``analysis.yerel_ad_esigi = a14``'te R1 yayılımının kaynağı çağıranın R2 önerisi.

``a14``'te c_namer (R2) yerel / parametre adını koda yazmaz, öneri kaydına yazar
(``src/yerel_ad_onerileri.json``). R1'in ``call_graph_propagation``'ı "çağıranın değişkeni" kolunda
kaynağı koddan okuyordu: argüman Ghidra adında kalınca (``param_1``, ``uVar3``) kaynak yoktu
(GK-AD4 Y4: K'daki 596 doğru adın 50'si bu yüzden önerilerde hiç yok). R1-K: argüman Ghidra /
jenerik adlıysa çağıranın R2 önerisi kaynak olur; çıkan ad R1'in ``a14`` kapısından geçer (bugün
öneriye iner). Bayrak kapalıyken öneri kaydı okunmaz, davranış ve çıktı aynı kalır.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.config import Config
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction.engineering import semantic_namer as sem
from karadul.reconstruction.engineering.semantic_namer import SemanticParameterNamer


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


def _namer(codes: dict[str, str], callee: str, callers: list[str],
           oneriler: dict | None = None, stem: dict | None = None) -> SemanticParameterNamer:
    namer = SemanticParameterNamer(Config())
    namer._func_codes = dict(codes)
    namer._reverse_graph = {callee: list(callers)}
    namer._r1k_oneriler = dict(oneriler or {})
    namer._r1k_stem = dict(stem or {})
    return namer


def _yay(namer: SemanticParameterNamer, callee: str,
         known: dict | None = None) -> dict[str, tuple[str, str, float]]:
    params = namer._get_function_params(callee)
    return {s.original_name: (s.semantic_name, s.reason, s.confidence)
            for s in namer._propagate_from_callers(callee, params, known or {})}


_G_GOVDE = "void g(long param_1)\n{\n  return;\n}\n"


def _caller(ad: str, arg: str, govde_ek: str = "") -> str:
    return f"void {ad}(long param_1)\n{{\n  long lVar2;\n{govde_ek}  g({arg});\n  return;\n}}\n"


# --- yayılımın "çağıranın değişkeni" kolu --------------------------------------------------------
def test_oneri_yoksa_ghidra_arguman_ad_vermez():
    """Öneri haritası boşken (bayrak kapalı) eski davranış: Ghidra adlı argüman kaynak değil."""
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G_GOVDE}
    assert _yay(_namer(codes, "g", ["FUN_a"]), "g") == {}


def test_ghidra_arguman_cagiranin_r2_onerisinden_ad_alir():
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", "count")}})
    got = _yay(namer, "g")
    ad, gerekce, guven = got["param_1"]
    assert ad == "count"
    assert guven == round(0.75 * 0.9, 3)  # "çağıranın değişkeni" kolunun güveni (değişmedi)
    assert gerekce == ("Propagated from caller 'FUN_a', arg 'param_1' at position 0"
                       " (R2 suggestion 'count', channel body_param)")
    koken = namer._r1k_koken[("g", "param_1")]
    assert koken == {"cagiran": "FUN_a", "ghidra_adi": "param_1", "ad": "count",
                     "kanal": "body_param", "sinif": "tek", "gerekce": gerekce}


def test_yerel_ghidra_degiskeni_de_kaynak():
    codes = {"FUN_a": _caller("FUN_a", "lVar2"), "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"lVar2": _oneri("lVar2", "len", "local_var")}})
    assert _yay(namer, "g")["param_1"][0] == "len"


def test_oneri_cagiranin_dosya_adiyla_aranir():
    """R2 kaydı dosya adıyla (Ghidra işlev adı); R1'in işlev adı başka olabilir (işlev adı kodda)."""
    codes = {"tree_main": _caller("tree_main", "param_1"), "g": _G_GOVDE}
    oneri = {"FUN_00101000": {"param_1": _oneri("param_1", "argc")}}
    assert _yay(_namer(codes, "g", ["tree_main"], oneri), "g") == {}
    namer = _namer(codes, "g", ["tree_main"], oneri, {"tree_main": "FUN_00101000"})
    assert _yay(namer, "g")["param_1"][0] == "argc"


def test_koddaki_ad_ile_oneri_ilk_gorulen():
    """Kaynak koddaki ad da öneri de aynı kolda: çağıran sırasıyla ilk görülen kazanır (K'daki kural)."""
    c1 = _caller("FUN_a", "param_1")
    c2 = "void FUN_b(long count_7)\n{\n  g(count_7);\n  return;\n}\n"
    codes = {"FUN_a": c1, "FUN_b": c2, "g": _G_GOVDE}
    oneri = {"FUN_a": {"param_1": _oneri("param_1", "size")}}
    assert _yay(_namer(codes, "g", ["FUN_a", "FUN_b"], oneri), "g")["param_1"][0] == "size"
    assert _yay(_namer(codes, "g", ["FUN_b", "FUN_a"], oneri), "g")["param_1"][0] == "count_7"


def test_cagri_yerleri_ilk_gorulen_onerisiz_atlanir():
    """Önerisi olmayan Ghidra argümanı atlanır; sonraki çağrının önerisi kaynak olur."""
    caller = ("void FUN_a(long param_1,long param_2)\n{\n"
              "  g(param_2);\n  g(param_1);\n  return;\n}\n")
    codes = {"FUN_a": caller, "g": _G_GOVDE}
    oneri = {"FUN_a": {"param_1": _oneri("param_1", "path")}}
    assert _yay(_namer(codes, "g", ["FUN_a"], oneri), "g")["param_1"][0] == "path"


@pytest.mark.parametrize("ad", ["uVar3", "param_4", "n", "1abc", "a-b", "", "DAT_00101234"])
def test_oneri_adi_suzgecten_gecmezse_kaynak_degil(ad):
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", ad)}})
    assert _yay(namer, "g") == {}


def test_bildirilmemis_arguman_oneri_almaz():
    """Çağıranda bildirilmemiş ad (küresel) kaynak olmaz, önerisi olsa da (P05b kararı)."""
    codes = {"FUN_a": _caller("FUN_a", "DAT_00104000"), "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"],
                   {"FUN_a": {"DAT_00104000": _oneri("DAT_00104000", "table")}})
    assert _yay(namer, "g") == {}


def test_ifade_argumani_oneri_almaz():
    codes = {"FUN_a": _caller("FUN_a", "param_1 + 8"), "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", "buf")}})
    assert _yay(namer, "g") == {}


def test_celiskili_kayit_kaynak_degil_koken_rakibi_tasir():
    """R1-K2 K2b: çelişkili R2 kaydı kaynak değil (R1-K'da kazanan ad alınıyordu). Köken kaydı
    yardımcısı rakip adı yine taşır (çelişkisiz sınıfta rakip alanı olmaz)."""
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G_GOVDE}
    kayit = _oneri("param_1", "count", sinif="celiski", rakip_ad="len", rakip_kanal="api_param")
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": kayit}})
    assert _yay(namer, "g") == {}
    assert ("g", "param_1") not in namer._r1k_koken
    koken = sem._r1k_koken_kaydi(("count", "FUN_a", "param_1"), kayit, "gerekce")
    assert koken["sinif"] == "celiski" and koken["rakip_ad"] == "len"
    assert "rakip_ad" not in sem._r1k_koken_kaydi(("count", "FUN_a", "param_1"),
                                                  _oneri("param_1", "count"), "gerekce")


def test_dizgi_kolu_oneriden_once_gelir():
    caller = ("void FUN_a(long param_1)\n{\n  g(param_1);\n"
              "  __assert_fail(\"g(width)\",\"x.c\",1);\n  return;\n}\n")
    codes = {"FUN_a": caller, "g": _G_GOVDE}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", "count")}})
    assert _yay(namer, "g")["param_1"][0] == "width"
    assert ("g", "param_1") not in namer._r1k_koken


def test_oneri_iki_adimli_koldan_once_gelir_iki_adimli_kol_degismez():
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": _G_GOVDE}
    known = {"FUN_a": {"param_1": "node"}}
    # öneri yokken iki adımlı kol (R1'in bu koşuda verdiği ad) eskisi gibi
    got = _yay(_namer(codes, "g", ["FUN_a"]), "g", known)
    assert got["param_1"][0] == "node" and got["param_1"][1].startswith("Propagated (2-hop)")
    # öneri varken "çağıranın değişkeni" kolu (0,675) iki adımlıdan (0,6075) önce
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", "tree")}})
    assert _yay(namer, "g", known)["param_1"][0] == "tree"


def test_parametresi_ad_almis_callee_atlanir():
    callee = "void g(long width)\n{\n  return;\n}\n"
    codes = {"FUN_a": _caller("FUN_a", "param_1"), "g": callee}
    namer = _namer(codes, "g", ["FUN_a"], {"FUN_a": {"param_1": _oneri("param_1", "count")}})
    assert _yay(namer, "g") == {}


# --- öneri kaydını okuyan yardımcı ----------------------------------------------------------------
def test_r2_oneri_haritasi_yineleme_kurali_ve_r1_okunmaz(tmp_path):
    rec = tmp_path / "reconstructed"
    for d in ("src", "src_iter1", "src_iter10"):
        (rec / d).mkdir(parents=True)
    a, b = _oneri("param_1", "a"), _oneri("param_1", "b")
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer",
                        {"FUN_1": [a], "FUN_2": [a]}, ["FUN_1", "FUN_2", "FUN_3"])
    # yineleme 1 yalnız FUN_1'i işledi; yineleme 10 FUN_2'yi işledi ve öneri vermedi
    Y.oneri_dosyasi_yaz(rec / "src_iter1" / Y.ONERI_DOSYASI, "c_namer",
                        {"FUN_1": [b], "FUN_2": [b]}, ["FUN_1"])
    Y.oneri_dosyasi_yaz(rec / "src_iter10" / Y.ONERI_DOSYASI, "c_namer", {}, ["FUN_2"])
    c = _oneri("param_2", "c", "call_graph_propagation")
    Y.oneri_dosyasi_yaz(rec / Y.ONERI_DOSYASI_R1, "semantic_namer", {"FUN_1": [c]}, ["FUN_1"])
    once = sorted((p.relative_to(rec), p.stat().st_mtime_ns, p.read_bytes()) for p in rec.rglob("*")
                  if p.is_file())
    assert Y.r2_oneri_haritasi(rec) == {"FUN_1": {"param_1": b}}
    sonra = sorted((p.relative_to(rec), p.stat().st_mtime_ns, p.read_bytes()) for p in rec.rglob("*")
                   if p.is_file())
    assert once == sonra  # yalnız okur
    # bozuk / şeması yanlış dosya okunmaz
    (rec / "src_iter1" / Y.ONERI_DOSYASI).write_text("{bozuk", encoding="utf-8")
    assert Y.r2_oneri_haritasi(rec) == {"FUN_1": {"param_1": a}}


def test_r2_oneri_haritasi_ayni_ghidra_adinda_ilk_kayit(tmp_path):
    rec = tmp_path / "rec"
    (rec / "src").mkdir(parents=True)
    a, b = _oneri("param_1", "a"), _oneri("param_1", "b")
    eksik = {"ghidra_adi": "param_2"}  # adı olmayan kayıt atlanır
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", {"F": [a, b, eksik]}, ["F"])
    assert Y.r2_oneri_haritasi(rec) == {"F": {"param_1": a}}
    assert Y.r2_oneri_haritasi(tmp_path / "yok") == {}


# --- rename() bütünü ------------------------------------------------------------------------------
_CAGIRAN = ("void FUN_00102000(long param_1)\n{\n  long lVar1;\n"
            "  lVar1 = param_1 + 1;\n  FUN_00103000(param_1,lVar1);\n  return;\n}\n")
_CAGRILAN = "void FUN_00103000(long param_1,long param_2)\n{\n  return;\n}\n"


def _rename(tmp: Path, cfg, r2: dict | None) -> dict:
    rec = tmp / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    (dec / "FUN_00102000.c").write_text(_CAGIRAN, encoding="utf-8")
    (dec / "FUN_00103000.c").write_text(_CAGRILAN, encoding="utf-8")
    if r2 is not None:
        (rec / "src").mkdir()
        Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", r2, list(r2))
    fj = tmp / "f.json"
    fj.write_text(json.dumps({"functions": [
        {"name": "FUN_00102000", "address": "00102000"},
        {"name": "FUN_00103000", "address": "00103000"}]}), encoding="utf-8")
    cg = tmp / "cg.json"
    cg.write_text(json.dumps({
        "nodes": {"a": {"address": "00102000", "name": "FUN_00102000"},
                  "b": {"address": "00103000", "name": "FUN_00103000"}},
        "edges": [{"from": "00102000", "to": "00103000"}]}), encoding="utf-8")
    namer = SemanticParameterNamer(cfg)
    out = rec / "semantic_named"
    res = namer.rename(dec, fj, cg, out)
    r1 = rec / Y.ONERI_DOSYASI_R1
    return {"res": res, "namer": namer, "out": out, "rec": rec,
            "kod": {p.name: p.read_bytes() for p in sorted(out.glob("*.c"))},
            "pm": (rec / "param_naming_map.json").read_bytes(),
            "r1": json.loads(r1.read_text(encoding="utf-8")) if r1.is_file() else None}


R2 = {"FUN_00102000": [_oneri("param_1", "count", "body_param"),
                       _oneri("lVar1", "next", "local_var", sinif="celiski",
                              rakip_ad="len", rakip_kanal="dataflow")]}


def test_rename_a14_oneriden_yayilim_oneri_kaydina_kod_ayni(tmp_path):
    d = _rename(tmp_path / "a", _cfg("a14"), R2)
    once = _rename(tmp_path / "a0", _cfg("a14"), None)
    # KOD metni ve ad kaydı öneri kaynağından bağımsız: yayılan ad koda girmez
    assert d["kod"] == once["kod"]
    assert d["kod"]["FUN_00103000.c"] == _CAGRILAN.encode()
    # R1-K2 K2a: çağıranın param_1'ine R2 önerisi var → R1'in o parametredeki adayı (tip sezgisi)
    # kapıya hiç girmez; ad kaydının yalnız ``gate`` sayaçları farklı, ``functions`` aynı.
    pm, pm0 = json.loads(d["pm"]), json.loads(once["pm"])
    assert pm["functions"] == pm0["functions"] == {}
    assert pm["total_renamed"] == pm0["total_renamed"] == 0
    assert d["res"].total_renamed == 0
    kayitlar = {k["ghidra_adi"]: k for k in d["r1"]["islevler"]["FUN_00103000"]}
    assert kayitlar["param_1"]["ad"] == "count"
    assert kayitlar["param_1"]["kanal"] == "call_graph_propagation"
    assert kayitlar["param_1"]["olcum_satiri"] == "kanal:call_graph_propagation"
    assert kayitlar["param_1"][sem.R1K_KOKEN_ALANI] == {
        "cagiran": "FUN_00102000", "ghidra_adi": "param_1", "ad": "count", "kanal": "body_param",
        "sinif": "tek"}
    # R1-K2 K2b: lVar1'in R2 kaydı çelişkili → param_2'ye yayılım yok (R1-K'da "next" idi)
    assert "param_2" not in kayitlar
    # önerisiz kolda yayılım ateşlemez (kaynak yok)
    assert "FUN_00103000" not in (once["r1"]["islevler"] or {})
    # köken kaydı: kabul girdisi öneriye inmiş, gerekçe kaynak öneriyi gösterir
    kabul = [a for a in d["res"].provenance["accepted"] if a["function"] == "FUN_00103000"]
    assert {a["param"] for a in kabul} == {"param_1"}
    assert all(a[Y.YAZIM_ALANI] == Y.YAZIM_ONERI for a in kabul)
    assert all("R2 suggestion" in a["reason"] for a in kabul)


def test_rename_kapali_oneri_dosyasi_okunmaz_cikti_ayni(tmp_path):
    d = _rename(tmp_path / "k", _cfg(None), R2)
    once = _rename(tmp_path / "k0", _cfg(None), None)
    assert d["kod"] == once["kod"] and d["pm"] == once["pm"]
    assert d["r1"] is None and once["r1"] is None
    assert d["namer"]._r1k_oneriler == {} and d["namer"]._r1k_koken == {}
    assert d["res"].provenance == once["res"].provenance


def test_rename_alan_yokken_yedek_ontanim_kapali(tmp_path):
    """Ayarda ``analysis.yerel_ad_esigi`` hiç yokken (config yaması öncesi) kip kapalı sayılır."""
    cfg = Config()
    cfg.analysis = SimpleNamespace()  # alan yok
    d = _rename(tmp_path / "y", cfg, R2)
    assert d["r1"] is None and d["namer"]._r1k_oneriler == {}
    assert d["kod"]["FUN_00103000.c"] == _CAGRILAN.encode()


def test_rename_her_kosuda_sifirlanir(tmp_path):
    """Aynı nesneyle ikinci koşu öncekinin önerisini / kökenini taşımaz."""
    d = _rename(tmp_path / "1", _cfg("a14"), R2)
    namer = d["namer"]
    assert namer._r1k_koken
    rec = tmp_path / "2" / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    (dec / "FUN_00102000.c").write_text(_CAGIRAN, encoding="utf-8")
    (dec / "FUN_00103000.c").write_text(_CAGRILAN, encoding="utf-8")
    namer.rename(dec, tmp_path / "1" / "f.json", tmp_path / "1" / "cg.json", rec / "semantic_named")
    assert namer._r1k_oneriler == {} and namer._r1k_koken == {}
    r1 = json.loads((rec / Y.ONERI_DOSYASI_R1).read_text(encoding="utf-8"))
    assert "FUN_00103000" not in r1["islevler"]


def test_rename_a14_islev_adi_kodda_dosya_adindan_farkli(tmp_path):
    """İşlev adı koda yazılmış (dosya adı Ghidra adı): öneri R1'in işlev → dosya adı eşlemesiyle bulunur."""
    rec = tmp_path / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    (dec / "FUN_00102000.c").write_text(_CAGIRAN.replace("FUN_00102000", "cagiran_main"),
                                        encoding="utf-8")
    (dec / "FUN_00103000.c").write_text(_CAGRILAN, encoding="utf-8")
    (rec / "src").mkdir()
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", R2, list(R2))
    fj = tmp_path / "f.json"
    fj.write_text(json.dumps({"functions": []}), encoding="utf-8")
    cg = tmp_path / "cg.json"
    cg.write_text(json.dumps({
        "nodes": {"a": {"address": "00102000", "name": "cagiran_main"},
                  "b": {"address": "00103000", "name": "FUN_00103000"}},
        "edges": [{"from": "00102000", "to": "00103000"}]}), encoding="utf-8")
    namer = SemanticParameterNamer(_cfg("a14"))
    namer.rename(dec, fj, cg, rec / "semantic_named")
    r1 = json.loads((rec / Y.ONERI_DOSYASI_R1).read_text(encoding="utf-8"))
    kayit = {k["ghidra_adi"]: k for k in r1["islevler"]["FUN_00103000"]}["param_1"]
    assert kayit["ad"] == "count"
    assert kayit[sem.R1K_KOKEN_ALANI]["cagiran"] == "cagiran_main"


def test_koken_yalniz_kazanan_yayilim_onerisiyse_yazilir():
    """Köken, kazanan adın gerekçesi yayılımın öneri koluyla aynıysa kayda geçer."""
    namer = SemanticParameterNamer(_cfg("a14"))
    namer._r1k_koken[("g", "param_1")] = {"cagiran": "FUN_a", "ghidra_adi": "param_1",
                                          "ad": "count", "kanal": "body_param", "sinif": "tek",
                                          "gerekce": "kaynak öneri gerekçesi"}

    def _sn(ad: str, gerekce: str) -> sem.SemanticName:
        return sem.SemanticName(original_name="param_1", semantic_name=ad, function_name="g",
                                confidence=0.7, source="call_graph_propagation", reason=gerekce,
                                domain="generic")
    for sn, beklenen in ((_sn("count", "kaynak öneri gerekçesi"), True),
                         (_sn("width", "başka gerekçe"), False)):
        oneriler: dict = {}
        namer._gate_accepted = [{"function": "g", "param": "param_1", "name": sn.semantic_name}]
        kod = namer._yerel_ad_kapisi([sn], True, set(), oneriler, {"g": "FUN_00103000"})
        assert kod == []
        kayit = oneriler["FUN_00103000"][0]
        assert (sem.R1K_KOKEN_ALANI in kayit) is beklenen
        if beklenen:
            assert "gerekce" not in kayit[sem.R1K_KOKEN_ALANI]
