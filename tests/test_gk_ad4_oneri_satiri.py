"""GK-AD4: eşik altı yerel / parametre adı koda değil öneri satırına (bayrak ``analysis.yerel_ad_esigi``).

* Ölçülmüş tablo ve karar kuralı (``karadul.core.yerel_ad_olcumu``): Wilson alt ``baglama.wilson``
  ile, eşik ``AD_ESIGI``, en az ``A14_EN_AZ_PROGRAM`` program; bugünkü tabloyla geçen satır yok.
* c_namer kapısı (R2), semantic_namer kapısı (R1), belge bloğundaki ``@oneri`` satırları.
* Bayrak kapalıyken köken kaydında yeni alan yok, öneri dosyası yok, belge bloğu aynı.
* Köken kaydı okuyucuları (KaradulLM aracı) yeni alanla aynı çıktıyı verir.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from karadul.config import Config
from karadul.core import naming_labels as NL
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction import c_namer as cn
from karadul.reconstruction.c_comment_generator import CCommentGenerator
from karadul.reconstruction.engineering import semantic_namer as sem
from karadul.lm import tools as T
from tests.test_lm_tools_v2 import X, proot  # noqa: F401  (fikstür: köken kaydı okuyucusu)
from tests.test_lm_tools_v2 import prov as lm_prov


def _cfg(kip: str | None) -> Config:
    cfg = Config()
    if kip is not None:
        cfg.analysis.yerel_ad_esigi = kip
    return cfg


# --- tablo ve karar kuralı --------------------------------------------------------------------
def test_tablo_wilson_gkad2_ile_ayni():
    # GK-AD2 §3 / §4'teki Wilson alt sınırları (4 basamak)
    beklenen = {
        (Y.TUR_PARAM, "kanal:api_param"): 0.1624,
        (Y.TUR_PARAM, "kanal:body_param"): 0.0619,
        (Y.TUR_YEREL, "kanal:local_var"): 0.0117,
        (Y.TUR_PARAM, "ayni_ad:api_param+body_param"): 0.7008,
        (Y.TUR_PARAM, "tek:api_param"): 0.4235,
        (Y.TUR_YEREL, "tek:api_param"): 0.4077,
    }
    for anahtar, alt in beklenen.items():
        dogru, n, _p = Y.YEREL_AD_OLCUMU[anahtar]
        assert round(Y.wilson_alt(dogru, n), 4) == alt


def test_bugunku_tabloyla_gecen_satir_yok():
    assert [k for k, v in Y.YEREL_AD_OLCUMU.items() if Y.satir_gecer(v)] == []


def test_esik_ve_program_siniri():
    # GK-AD2 §7: %100 isabetle eşiği geçmek için en az 39 örnek
    assert Y.satir_gecer((39, 39, NL.A14_EN_AZ_PROGRAM))
    assert not Y.satir_gecer((38, 38, NL.A14_EN_AZ_PROGRAM))
    assert not Y.satir_gecer((39, 39, NL.A14_EN_AZ_PROGRAM - 1))
    assert not Y.satir_gecer(None)
    assert Y.wilson_alt(0, 0) is None


def test_satir_once_bilesim_sonra_kanal_yoksa_olculmedi():
    a, s = Y.olcum_satiri(Y.TUR_PARAM, "api_param", "tek", ("api_param",))
    assert (a, s) == ("tek:api_param", (74, 147, 7))
    a, s = Y.olcum_satiri(Y.TUR_PARAM, "api_param", "celiski", ("api_param", "passthrough"))
    assert (a, s) == ("kanal:api_param", (156, 832, 7))       # bileşim satırı yok → kanal
    assert Y.olcum_satiri(Y.TUR_PARAM, "type_based") == (None, None)   # ölçülmemiş
    k = Y.yazim_karari(Y.TUR_PARAM, "type_based")
    assert k == {"yazim": Y.YAZIM_ONERI, "olcum_satiri": None}


def test_tabloya_gecen_satir_eklenince_kod(monkeypatch):
    tablo = dict(Y.YEREL_AD_OLCUMU)
    tablo[(Y.TUR_PARAM, "ayni_ad:api_param+body_param")] = (400, 400, 5)
    monkeypatch.setattr(Y, "YEREL_AD_OLCUMU", tablo)
    k = Y.yazim_karari(Y.TUR_PARAM, "api_param", "ayni_ad", ("api_param", "body_param"))
    assert k["yazim"] == Y.YAZIM_KOD and k["olcum_satiri"] == "ayni_ad:api_param+body_param"
    # aynı kanal tek başına hâlâ öneri
    assert Y.yazim_karari(Y.TUR_PARAM, "api_param", "tek", ("api_param",))["yazim"] == Y.YAZIM_ONERI


def test_kip_okuma():
    assert Y.yerel_ad_esigi_kipi(Config()) == Y.YEREL_AD_ESIGI_KAPALI
    assert Y.yerel_ad_esigi_kipi(_cfg("a14")) == Y.YEREL_AD_ESIGI_A14
    assert Y.yerel_ad_esigi_kipi(mock.MagicMock()) == Y.YEREL_AD_ESIGI_KAPALI
    with pytest.raises(ValueError):
        Y.yerel_ad_esigi_kipi(_cfg("acik"))


def test_tur_ve_uzlasma_sinifi():
    assert Y.ad_turu("param_3") == Y.TUR_PARAM and Y.ad_turu("local_28") == Y.TUR_YEREL
    assert Y.ad_turu("param_1x") == Y.TUR_YEREL
    assert Y.uzlasma_sinifi([("api_param", "buf")]) == ("tek", ("api_param",))
    assert Y.uzlasma_sinifi([("body_param", "buf"), ("api_param", "buf")]) == (
        "ayni_ad", ("api_param", "body_param"))
    assert Y.uzlasma_sinifi([("api_param", "buf"), ("body_param", "ptr")]) == (
        "celiski", ("api_param", "body_param"))
    assert Y.aday_kanallari([("a", "x"), ("a", "y"), ("b", "z"), ("", "q")]) == [("a", "x"), ("b", "z")]


# --- öneri satırı ------------------------------------------------------------------------------
def _oneri(g, ad, kanal, dogru=None, n=None, **ek):
    r = {"ghidra_adi": g, "ad": ad, "kanal": kanal}
    if dogru is not None:
        r.update(dogru=dogru, n=n)
    r.update(ek)
    return r


def test_oneri_satiri_bicimi_sira_ve_ust_sinir():
    liste = [
        _oneri("local_10", "len", "local_var", 57, 3774),
        _oneri("param_10", "buf", "api_param", 156, 832),
        _oneri("param_2", "size", "api_param", 156, 832, rakip_ad="n", rakip_kanal="body_param"),
        _oneri("param_1", "x", "type_based"),
    ]
    s = Y.oneri_satirlari(liste, ust_sinir=3)
    assert s[0] == ("@oneri param_2 -> size (kanal api_param, ölçülen isabet %18,8 (156 / 832); "
                    "çelişkili: n (body_param))")
    assert s[1].startswith("@oneri param_10 -> buf (kanal api_param")      # doğal sıra: 2 < 10
    assert s[2].startswith("@oneri local_10 -> len (kanal local_var, ölçülen isabet %1,5 (57 / 3774)")
    assert s[3] == f"@oneri … 1 öneri daha (tam liste: {Y.ONERI_DOSYASI})"
    tam = Y.oneri_satirlari(liste, ust_sinir=10)
    assert len(tam) == 4 and tam[-1] == "@oneri param_1 -> x (kanal type_based, ölçülen isabet ölçülmedi)"
    assert Y.ONERI_UST_SINIRI == 24 and len(Y.oneri_satirlari(liste * 10)) == 25


def test_onerileri_topla_yineleme_ve_r1(tmp_path):
    rec = tmp_path / "reconstructed"
    (rec / "src").mkdir(parents=True)
    (rec / "src_iter1").mkdir()
    (rec / "src_iter10").mkdir()
    a = _oneri("param_1", "a", "api_param", 1, 2)
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer",
                        {"FUN_1": [a], "FUN_2": [a]}, ["FUN_1", "FUN_2", "FUN_3"])
    b = _oneri("param_1", "b", "body_param", 1, 2)
    # yineleme 1 yalnız FUN_1'i işledi: onun listesi yenilenir; FUN_2 iter0'dan kalır
    Y.oneri_dosyasi_yaz(rec / "src_iter1" / Y.ONERI_DOSYASI, "c_namer",
                        {"FUN_1": [b], "FUN_2": [b]}, ["FUN_1"])
    # yineleme 10 FUN_2'yi işledi ve öneri vermedi: boşalır
    Y.oneri_dosyasi_yaz(rec / "src_iter10" / Y.ONERI_DOSYASI, "c_namer", {}, ["FUN_2"])
    c = _oneri("param_2", "c", "call_graph_propagation", 1, 2)
    Y.oneri_dosyasi_yaz(rec / Y.ONERI_DOSYASI_R1, "semantic_namer", {"FUN_1": [c]}, ["FUN_1"])
    t = Y.onerileri_topla(rec)
    assert t == {"FUN_1": [b, c]}
    (rec / "src" / Y.ONERI_DOSYASI).write_text("{bozuk", encoding="utf-8")
    assert Y.onerileri_topla(rec) == {"FUN_1": [b, c]}


# --- c_namer kapısı (R2) -----------------------------------------------------------------------
_GOVDE = (
    "void FUN_00101000(char *param_1,char *param_2)\n"
    "{\n"
    "  size_t sVar1;\n"
    "  sVar1 = strlen(param_1);\n"
    "  memcpy(param_2,param_1,sVar1);\n"
    "  return;\n"
    "}\n"
)


def _kur(tmp: Path) -> dict[str, Path]:
    static = tmp / "static"
    static.mkdir(parents=True)
    dec = tmp / "dec"
    dec.mkdir()
    (dec / "FUN_00101000.c").write_text(_GOVDE, encoding="utf-8")
    fonks = {"functions": [{
        "name": "FUN_00101000", "address": "00101000", "size": 64,
        "parameters": [{"name": "param_1", "type": "char *", "ordinal": 0},
                       {"name": "param_2", "type": "char *", "ordinal": 1}],
        "return_type": "void",
    }]}
    (static / "ghidra_functions.json").write_text(json.dumps(fonks), encoding="utf-8")
    (static / "ghidra_strings.json").write_text(json.dumps({"strings": []}), encoding="utf-8")
    (static / "ghidra_call_graph.json").write_text(json.dumps({"nodes": {}}), encoding="utf-8")
    return {"dec": dec, "static": static, "out": tmp / "out"}


def _kos(tmp: Path, kip: str | None):
    y = _kur(tmp)
    s = y["static"]
    res = cn.CVariableNamer(_cfg(kip)).analyze_and_rename(
        y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", y["out"])
    prov = json.loads((y["out"] / "naming_provenance.json").read_text(encoding="utf-8"))
    nm = json.loads((y["out"] / "naming_map.json").read_text(encoding="utf-8"))
    kod = (y["out"] / "FUN_00101000.c").read_text(encoding="utf-8")
    return res, prov, nm, kod, y["out"]


@pytest.fixture(scope="module")
def iki_kol(tmp_path_factory):
    return (_kos(tmp_path_factory.mktemp("kapali"), None),
            _kos(tmp_path_factory.mktemp("a14"), "a14"))


def test_kapali_kol_yeni_alan_ve_dosya_yok(iki_kol):
    (_res, prov, nm, kod, out), _ = iki_kol
    yerel = nm["per_function"].get("FUN_00101000", {})
    assert yerel, "sınama gövdesi bayrak kapalıyken yerel ad üretmeli"
    assert "yerel_ad_esigi" not in prov
    assert all(Y.YAZIM_ALANI not in r for r in prov["per_function"]["FUN_00101000"].values())
    assert not (out / Y.ONERI_DOSYASI).exists()
    assert any(ad in kod for ad in yerel.values())


def test_a14_kodda_yerel_ad_yok_oneri_dosyasinda_var(iki_kol):
    (_r0, prov0, nm0, _k0, _o0), (res, prov, nm, kod, out) = iki_kol
    yerel0 = nm0["per_function"]["FUN_00101000"]
    assert nm["per_function"] == {}
    assert kod == _GOVDE                                   # kodda Ghidra adı kalır
    kayit = prov["per_function"]["FUN_00101000"]
    assert set(kayit) == set(yerel0)                       # köken kaydında kayıt kalır
    assert {r[Y.YAZIM_ALANI] for r in kayit.values()} == {Y.YAZIM_ONERI}
    assert prov["summary"]["renamed_local"] == 0
    assert prov["yerel_ad_esigi"]["kip"] == "a14"
    assert prov["yerel_ad_esigi"]["yazim"] == {Y.YAZIM_ONERI: len(yerel0)}
    oneri = json.loads((out / Y.ONERI_DOSYASI).read_text(encoding="utf-8"))
    assert oneri["islenen"] == ["FUN_00101000"]
    adlar = {r["ghidra_adi"]: r["ad"] for r in oneri["islevler"]["FUN_00101000"]}
    # bayrak kapalıyken koda yazılan adlar (çakışma eki öncesi) öneride
    assert set(adlar) == set(yerel0)
    for g, ad in yerel0.items():
        assert ad.startswith(adlar[g])
    assert res.total_renamed == len(nm["global"])          # yerel ad sayılmaz


def test_a14_islev_adi_degismez(iki_kol):
    (_r0, _p0, nm0, _k0, _o0), (_r, _p, nm, _k, _o) = iki_kol
    assert nm["global"] == nm0["global"]


def test_a14_kapsam_genel_ad_kapiya_girmez(tmp_path, monkeypatch):
    """Kapı yalnız yerel anahtarda: genel (işlev / veri) adayı a14'te de koda yazılır."""
    asil = cn.CVariableNamer._propagate_passthrough_params

    def _genel_aday_ekle(self):
        asil(self)
        self._add_candidate(cn._NamingCandidate(
            old_name="FUN_00101000", new_name="tablo_kopyala", confidence=0.95,
            strategy="symbol", reason="sınama: genel aday"), func_name="")
    monkeypatch.setattr(cn.CVariableNamer, "_propagate_passthrough_params", _genel_aday_ekle)
    _r0, prov0, nm0, _k0, _o0 = _kos(tmp_path / "k", None)
    _r, prov, nm, _k, out = _kos(tmp_path / "a", "a14")
    assert nm0["global"].get("FUN_00101000") == "tablo_kopyala"
    assert nm["global"] == nm0["global"]
    oneri = json.loads((out / Y.ONERI_DOSYASI).read_text(encoding="utf-8"))
    assert all(r["ghidra_adi"] != "FUN_00101000" for v in oneri["islevler"].values() for r in v)
    assert prov["yerel_ad_esigi"]["yazim"].get(Y.YAZIM_KOD, 0) == 0


def test_yerel_ad_yazimi_celiski_rakibi():
    C = cn._NamingCandidate
    adaylar = [C("param_1", "buf", 0.7, "api_param", "r"), C("param_1", "ptr", 0.5, "body_param", "r"),
               C("param_1", "ptr2", 0.4, "body_param", "r")]
    k = cn.CVariableNamer._yerel_ad_yazimi("param_1", adaylar)
    assert k["yazim"] == Y.YAZIM_ONERI and k["olcum_satiri"] == "celiski:api_param+body_param"
    assert k["oneri"]["rakip_ad"] == "ptr" and k["oneri"]["rakip_kanal"] == "body_param"
    assert (k["oneri"]["dogru"], k["oneri"]["n"]) == (69, 671)
    ayni = cn.CVariableNamer._yerel_ad_yazimi(
        "param_1", [C("param_1", "buf", 0.7, "api_param", "r"), C("param_1", "buf", 0.5, "body_param", "r")])
    assert ayni["olcum_satiri"] == "ayni_ad:api_param+body_param" and "rakip_ad" not in ayni["oneri"]


# --- R1 kapısı ---------------------------------------------------------------------------------
def _sn(fn, orig, ad, kaynak):
    return sem.SemanticName(original_name=orig, semantic_name=ad, function_name=fn,
                            confidence=0.75, source=kaynak, reason="r", domain="generic")


def test_r1_kapisi_kapali_aynen_a14_oneriye():
    namer = sem.SemanticParameterNamer(Config())
    resolved = [_sn("f", "param_1", "count", "call_graph_propagation"),
                _sn("f", "param_2", "data", "type_heuristic")]
    ids: set[int] = set()
    oneri: dict = {}
    assert namer._yerel_ad_kapisi(resolved, False, ids, oneri, {}) is resolved
    assert not ids and not oneri
    namer._gate_accepted = [{"param": "param_1"}, {"param": "param_2"}]
    kod = namer._yerel_ad_kapisi(resolved, True, ids, oneri, {"f": "FUN_0010"})
    assert kod == [] and ids == {id(s) for s in resolved}
    assert [r["kanal"] for r in oneri["FUN_0010"]] == ["call_graph_propagation", "type_heuristic"]
    assert oneri["FUN_0010"][0]["olcum_satiri"] == "kanal:call_graph_propagation"
    assert [r[Y.YAZIM_ALANI] for r in namer._gate_accepted] == [Y.YAZIM_ONERI] * 2


# --- belge bloğu ---------------------------------------------------------------------------------
_YORUM_GOVDE = (
    "// Function: FUN_00101000\n// Address:  00101000\n\n"
    "void FUN_00101000(char *param_1,char *param_2)\n{\n  memcpy(param_2,param_1,8);\n  return;\n}\n"
)


def _yorumla(tmp: Path, kip: str | None, oneri: bool) -> str:
    rec = tmp / "reconstructed"
    dec = rec / "semantic_named"
    dec.mkdir(parents=True)
    (dec / "FUN_00101000.c").write_text(_YORUM_GOVDE, encoding="utf-8")
    if oneri:
        (rec / "src").mkdir()
        Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", {"FUN_00101000": [
            _oneri("param_2", "dest", "body_param", 565, 8425),
            _oneri("param_1", "src", "api_param", 74, 147)]}, ["FUN_00101000"])
    out = tmp / "out"
    CCommentGenerator(_cfg(kip)).generate(dec, out)
    return (out / "FUN_00101000.c").read_text(encoding="utf-8")


def test_belge_blogu_a14_oneri_satirlari(tmp_path):
    metin = _yorumla(tmp_path / "a", "a14", True)
    satirlar = [s for s in metin.splitlines() if "@oneri" in s]
    assert satirlar == [
        " * @oneri param_1 -> src (kanal api_param, ölçülen isabet %50,3 (74 / 147))",
        " * @oneri param_2 -> dest (kanal body_param, ölçülen isabet %6,7 (565 / 8425))",
    ]
    assert metin.index("@oneri") < metin.index("void FUN_00101000")


def test_belge_blogu_kapali_oneri_okunmaz_ve_cikti_ayni(tmp_path):
    kapali_onerili = _yorumla(tmp_path / "k1", None, True)
    kapali_onerisiz = _yorumla(tmp_path / "k2", None, False)
    a14_onerisiz = _yorumla(tmp_path / "k3", "a14", False)
    assert "@oneri" not in kapali_onerili
    assert kapali_onerili == kapali_onerisiz == a14_onerisiz


def test_belge_blogu_baslik_yazilmasa_da_oneri_kalir(tmp_path):
    rec = tmp_path / "reconstructed"
    dec = rec / "x"
    dec.mkdir(parents=True)
    (dec / "FUN_00101000.c").write_text("/* önceki yorum */\n" + _YORUM_GOVDE.split("\n\n", 1)[1],
                                        encoding="utf-8")
    (rec / "src").mkdir()
    Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", {"FUN_00101000": [
        _oneri("param_1", "src", "api_param", 74, 147)]}, ["FUN_00101000"])
    CCommentGenerator(_cfg("a14")).generate(dec, tmp_path / "out")
    metin = (tmp_path / "out" / "FUN_00101000.c").read_text(encoding="utf-8")
    assert "/**\n * @oneri param_1 -> src (kanal api_param" in metin


# --- köken kaydı okuyucuları (Y7) --------------------------------------------------------------
def test_lm_araci_yeni_alanla_ayni_cikti(proot):
    once = {a: lm_prov(T.Workspace(proot), a).data for a in (X(1), X(2), X(3), X(4))}
    pf = proot / "reconstructed" / "src" / "naming_provenance.json"
    data = json.loads(pf.read_text(encoding="utf-8"))
    data.setdefault("per_function", {})[f"FUN_{X(1)}"] = {
        "param_1": {"new_name": "buf", "strategy": "api_param", Y.YAZIM_ALANI: Y.YAZIM_ONERI,
                    "yazim_olcum_satiri": "tek:api_param"}}
    data["yerel_ad_esigi"] = {"kip": "a14", "kaynak": Y.YEREL_AD_OLCUM_KAYNAGI,
                              "yazim": {Y.YAZIM_ONERI: 1}}
    pf.write_text(json.dumps(data), encoding="utf-8")
    sonra = {a: lm_prov(T.Workspace(proot), a).data for a in (X(1), X(2), X(3), X(4))}
    assert sonra == once


# --- R1 rename() bütünü ------------------------------------------------------------------------
def _r1_kos(tmp: Path, kip: str | None, monkeypatch) -> tuple[str, dict, Path]:
    dec = tmp / "rec" / "dec"
    dec.mkdir(parents=True)
    govde = "void FUN_00102000(long param_1)\n{\n  FUN_00103000(param_1);\n  return;\n}\n"
    (dec / "FUN_00102000.c").write_text(govde, encoding="utf-8")
    fj = tmp / "f.json"
    fj.write_text(json.dumps({"functions": []}), encoding="utf-8")
    cg = tmp / "cg.json"
    cg.write_text(json.dumps({"nodes": {}}), encoding="utf-8")
    namer = sem.SemanticParameterNamer(_cfg(kip))
    ad = _sn("FUN_00102000", "param_1", "count", "call_graph_propagation")

    def _cozumle(adaylar):
        namer._gate_accepted.append({"function": "FUN_00102000", "param": "param_1", "name": "count"})
        return [ad]
    monkeypatch.setattr(namer, "_phase1_sequential", lambda *a, **k: [ad])
    monkeypatch.setattr(namer, "_get_function_params", lambda f: [])
    monkeypatch.setattr(namer, "_resolve_conflicts", _cozumle)
    out = tmp / "rec" / "semantic_named"
    res = namer.rename(dec, fj, cg, out)
    pm = json.loads((tmp / "rec" / "param_naming_map.json").read_text(encoding="utf-8"))
    return (out / "FUN_00102000.c").read_text(encoding="utf-8"), {"res": res, "pm": pm}, tmp / "rec"


def test_r1_rename_kapali_koda_a14_oneriye(tmp_path, monkeypatch):
    kod, d, rec = _r1_kos(tmp_path / "k", None, monkeypatch)
    assert "count" in kod and d["res"].total_renamed == 1
    assert not (rec / Y.ONERI_DOSYASI_R1).exists()
    kod, d, rec = _r1_kos(tmp_path / "a", "a14", monkeypatch)
    assert "count" not in kod and "param_1" in kod
    assert d["res"].total_renamed == 0 and d["pm"]["functions"] == {}
    oneri = json.loads((rec / Y.ONERI_DOSYASI_R1).read_text(encoding="utf-8"))
    assert oneri["islevler"] == {"FUN_00102000": [{
        "ghidra_adi": "param_1", "ad": "count", "kanal": "call_graph_propagation", "sinif": "tek",
        "olcum_satiri": "kanal:call_graph_propagation", "dogru": 74, "n": 1135, "wilson_alt": 0.0523}]}
    assert d["res"].provenance["accepted"][0][Y.YAZIM_ALANI] == Y.YAZIM_ONERI
