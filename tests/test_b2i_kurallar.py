"""B2I: c_namer'da yanlış ad yazan üç durum (B-2, I-1, I-3) — kurallar ve köken kaydı.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/B2I.md``; ön kayıt ``gerikurma/B2I_on_kayit.md``.

* B-2c (öntanımda): ``api_param`` adayının köken kaydına çağrı yerleri (çağrılan, argüman sırası,
  önerilen ad); ad haritası ve ``.c`` değişmez.
* ``binary_reconstruction.b2i_kurallari`` (öntanım boş = kapalı; alan ``config.py`` yamasıyla gelir,
  sınamalar alan yokken ve varken koşar): ``b2a``, ``b2b``, ``i1``, ``i3``.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from karadul.config import Config
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction import c_namer as cn

_A, _B, _C = "FUN_00101000", "FUN_00102000", "FUN_00103000"
_GOVDE_A = (
    "void FUN_00101000(char *param_1,long param_2)\n"
    "{\n"
    '  FUN_00102000("%s: x","alpha_beta");\n'
    "  FUN_00103000(param_2);\n"
    "  return;\n"
    "}\n"
)
_GOVDE_B = (
    "void FUN_00102000(char *param_1,char *param_2)\n"
    "{\n"
    "  return;\n"
    "}\n"
)
#: Tutarsız çağrı yerleri (``strlen`` → ``s``, ``memcpy`` 2. argüman → ``src``).
_TUTARSIZ = (("strlen", 0, "s"), ("memcpy", 1, "src"))


def _cfg(kurallar) -> Config:
    """``kurallar`` None: alan yok (yamasız ağaç); liste: alan var."""
    c = Config()
    if kurallar is not None:
        c.binary_reconstruction.b2i_kurallari = list(kurallar)
    return c


def _kur(tmp: Path, *, b_dosyasi: bool = True, govde_a: str = _GOVDE_A) -> dict[str, Path]:
    static = tmp / "static"
    static.mkdir(parents=True)
    dec = tmp / "dec"
    dec.mkdir()
    (dec / f"{_A}.c").write_text(govde_a, encoding="utf-8")
    if b_dosyasi:
        (dec / f"{_B}.c").write_text(_GOVDE_B, encoding="utf-8")
    fonks = {"functions": [
        {"name": ad, "address": ad[4:], "size": 64, "parameters": [], "return_type": "void"}
        for ad in (_A, _B, _C)]}
    (static / "ghidra_functions.json").write_text(json.dumps(fonks), encoding="utf-8")
    (static / "ghidra_strings.json").write_text(json.dumps({"strings": []}), encoding="utf-8")
    (static / "ghidra_call_graph.json").write_text(json.dumps({"nodes": {}}), encoding="utf-8")
    return {"dec": dec, "static": static, "out": tmp / "out"}


def _adaylar(self) -> None:
    """Ana süreçte (işçilerden sonra) bilinen adaylar: kuralların girdisi."""
    ek = [
        (f"{_A}", cn._NamingCandidate("param_1", "len", 0.99, "api_param", "sınama",
                                      cagri_yerleri=_TUTARSIZ)),
        (f"{_A}", cn._NamingCandidate("param_2", "buf", 0.98, "api_param", "sınama",
                                      cagri_yerleri=(("read", 1, "buf"),))),
        (f"{_A}", cn._NamingCandidate("param_2", "count", 0.97, "body_param", "sınama")),
        ("", cn._NamingCandidate(_B, "alpha_beta", 0.99, "string_context", "sınama",
                                 evidence="alpha_beta", code_path="classic", rule="keywords",
                                 evidence_origin="string_ref")),
        ("", cn._NamingCandidate(_C, "gamma_func", 0.99, "symbol", "sınama")),
    ]
    for fn, c in ek:
        self._add_candidate(c, func_name=fn)


class _SezgiselsizHavuz:
    """ProcessPoolExecutor yerine: sezgisel stratejiler aday üretmez (yalnız sınamanın adayları)."""

    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def submit(self, fn, *args, **kwargs):
        fut: cf.Future = cf.Future()
        fut.set_result(("", {}))
        return fut


def _sezgiselsiz(monkeypatch) -> None:
    monkeypatch.setattr(cn, "ProcessPoolExecutor", _SezgiselsizHavuz)
    monkeypatch.setattr(cn, "as_completed", lambda fs, timeout=None: list(fs))


def _kos(tmp: Path, kurallar, monkeypatch, *, b_dosyasi: bool = True, pre_names=None):
    _sezgiselsiz(monkeypatch)
    monkeypatch.setattr(cn.CVariableNamer, "_propagate_passthrough_params", _adaylar)
    y = _kur(tmp, b_dosyasi=b_dosyasi)
    s = y["static"]
    res = cn.CVariableNamer(_cfg(kurallar)).analyze_and_rename(
        y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", y["out"], pre_names=pre_names)
    prov = json.loads((y["out"] / "naming_provenance.json").read_text(encoding="utf-8"))
    nm = json.loads((y["out"] / "naming_map.json").read_text(encoding="utf-8"))
    kod = {p.name: p.read_text(encoding="utf-8") for p in sorted(y["out"].glob("*.c"))}
    return SimpleNamespace(res=res, prov=prov, nm=nm, kod=kod, out=y["out"])


def _ciktilar(out: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(out.iterdir()) if p.is_file()}


# --- ayar okuyucu ---------------------------------------------------------------------------------

def test_okuyucu_alan_yok_bos():
    assert cn.b2i_kurallari(Config()) == frozenset()
    assert cn.b2i_kurallari(object()) == frozenset()


def test_okuyucu_liste():
    assert cn.b2i_kurallari(_cfg(["b2a", "i3"])) == frozenset({"b2a", "i3"})
    assert cn.b2i_kurallari(_cfg([])) == frozenset()


def test_okuyucu_taklit_ayar_bos():
    assert cn.b2i_kurallari(Mock()) == frozenset()


@pytest.mark.parametrize("deger", [["b2x"], ["b2a", "I1"]])
def test_okuyucu_bilinmeyen_kural_hata(deger):
    with pytest.raises(ValueError, match="bilinmeyen kural"):
        cn.b2i_kurallari(_cfg(deger))


def test_okuyucu_dizgi_hata():
    c = Config()
    c.binary_reconstruction.b2i_kurallari = "b2a"
    with pytest.raises(ValueError, match="liste bekleniyor"):
        cn.b2i_kurallari(c)


def test_kural_listesi_sabit():
    assert cn.B2I_KURALLARI == ("b2a", "b2b", "i1", "i3", "govde")  # B2I2: govde
    assert cn.B2I_YEREL_KURALLARI == {"b2a", "b2b"}


# --- B-2c: çağrı yerleri ----------------------------------------------------------------------------

_DB = {"strlen": ["s"], "memcpy": ["dst", "src", "n"], "read": ["fd", "buf", "count"]}
_RE = re.compile(r"\b(" + "|".join(sorted(_DB, key=len, reverse=True)) + r")\s*\(([^)]*)\)")


def test_cagri_yerleri_hepsi_sirayla():
    govde = "  n = strlen(param_1);\n  memcpy(local_8,param_1,n);\n  read(param_2,local_8,4);\n"
    y = cn.api_param_cagri_yerleri(govde, _RE, _DB, ["param_1", "param_2", "local_8"])
    assert y["param_1"] == (("strlen", 0, "s"), ("memcpy", 1, "src"))
    assert y["param_2"] == (("read", 0, "fd"),)
    assert y["local_8"] == (("memcpy", 0, "dst"), ("read", 1, "buf"))


def test_cagri_yerleri_istenmeyen_ve_desensiz():
    govde = "  strlen(param_1);\n"
    assert cn.api_param_cagri_yerleri(govde, _RE, _DB, ["param_9"]) == {}
    assert cn.api_param_cagri_yerleri(govde, None, _DB, ["param_1"]) == {}
    assert cn.api_param_cagri_yerleri(govde, _RE, _DB, []) == {}


@pytest.mark.parametrize("yerler,beklenen", [
    ((), False),
    ((("strlen", 0, "s"),), False),
    ((("strlen", 0, "s"), ("puts", 0, "s")), False),
    (_TUTARSIZ, True),
])
def test_tutarsizlik(yerler, beklenen):
    assert cn.cagri_yerleri_tutarsiz(yerler) is beklenen


def test_strateji_ilk_cagri_yeri_adi_doguran():
    """api_param'ın adı = ilk çağrı yerinin adı; kayıt bütün çağrı yerlerini taşır."""
    namer = cn.CVariableNamer(Config())
    namer._func_bodies["FUN_1"] = (
        "void FUN_1(char *param_1)\n{\n  strlen(param_1);\n  frobnicate(param_1);\n"
        "  memcpy(param_2,param_1,8);\n}\n")
    namer._strategy_api_param_propagation(SimpleNamespace(name="FUN_1"))
    (c,) = [x for x in namer._candidates["FUN_1::param_1"] if x.strategy == "api_param"]
    assert c.cagri_yerleri and c.cagri_yerleri[0][2] == c.new_name
    assert [a for a, _i, _n in c.cagri_yerleri] == ["strlen", "memcpy"]
    assert c.cagri_yerleri[1][1] == 1


def test_kayit_alani_aday_girdisinde():
    c = cn._NamingCandidate("param_1", "len", 0.7, "api_param", cagri_yerleri=_TUTARSIZ)
    e = cn._ProvenanceRecorder._candidate_entry(c)
    assert e[cn.CAGRI_YERLERI_ALANI] == [["strlen", 0, "s"], ["memcpy", 1, "src"]]
    assert cn.CAGRI_YERLERI_ALANI not in cn._ProvenanceRecorder._candidate_entry(
        cn._NamingCandidate("param_1", "len", 0.7, "body_param"))


# --- uçtan uca: kapalı ↔ açık ----------------------------------------------------------------------

@pytest.fixture
def kollar(tmp_path, monkeypatch):
    return {
        "yok": _kos(tmp_path / "yok", None, monkeypatch),
        "bos": _kos(tmp_path / "bos", [], monkeypatch),
        "acik": _kos(tmp_path / "acik", list(cn.B2I_KURALLARI), monkeypatch),
    }


def test_kapali_alan_yok_ve_bos_liste_bayt_esit(kollar):
    assert _ciktilar(kollar["yok"].out) == _ciktilar(kollar["bos"].out)


def test_kapali_kol_adlar_yazilir_ve_bolum_yok(kollar):
    k = kollar["yok"]
    assert k.nm["per_function"][_A]["param_1"] == "len"
    assert k.nm["per_function"][_A]["param_2"] == "buf"
    assert k.nm["global"][_B] == "alpha_beta"
    assert k.nm["global"][_C] == "gamma_func"
    assert "b2i" not in k.prov
    assert not (k.out / Y.ONERI_DOSYASI).exists()
    # I-3'ün kendisi: tanımı işlenmeyen işlevin adı yalnız çağrı yerine yazıldı
    assert "gamma_func(buf)" in k.kod[f"{_A}.c"]
    # B-2c öntanımda: api_param kaydında çağrı yerleri
    assert k.prov["per_function"][_A]["param_1"][cn.CAGRI_YERLERI_ALANI] == [
        ["strlen", 0, "s"], ["memcpy", 1, "src"]]


def test_acik_kol_dort_kural(kollar):
    a = kollar["acik"]
    assert _A not in a.nm["per_function"] or not (
        {"param_1", "param_2"} & set(a.nm["per_function"][_A]))
    assert _B not in a.nm["global"]
    assert _C not in a.nm["global"]
    assert "FUN_00103000(param_2)" in a.kod[f"{_A}.c"]
    assert "gamma_func" not in a.kod[f"{_A}.c"]
    kayit = a.prov["per_function"][_A]
    assert kayit["param_1"]["b2i_kural"] == "b2b"
    assert kayit["param_2"]["b2i_kural"] == "b2a"
    assert {kayit[g][Y.YAZIM_ALANI] for g in ("param_1", "param_2")} == {Y.YAZIM_ONERI}
    assert a.prov["b2i"]["kurallar"] == sorted(cn.B2I_KURALLARI)  # B2I2: govde dahil
    say = a.prov["b2i"]["sayim"]
    assert say["b2a"] == 1 and say["b2b"] == 1
    assert say[cn.I1_ELEME_NEDENI] == 1
    assert say[f"{cn.I3_ELEME_NEDENI}:symbol"] == 1
    oneri = json.loads((a.out / Y.ONERI_DOSYASI).read_text(encoding="utf-8"))
    kayitlar = {r["ghidra_adi"]: r for r in oneri["islevler"][_A]}
    assert kayitlar["param_1"]["ad"] == "len" and kayitlar["param_1"]["b2i_kural"] == "b2b"
    assert kayitlar["param_1"][cn.CAGRI_YERLERI_ALANI] == [["strlen", 0, "s"], ["memcpy", 1, "src"]]
    assert kayitlar["param_2"]["ad"] == "buf" and kayitlar["param_2"]["b2i_kural"] == "b2a"
    assert kayitlar["param_2"]["rakip_ad"] == "count"
    assert kayitlar["param_2"]["rakip_kanal"] == "body_param"


@pytest.mark.parametrize("kural,degisen", [
    ("b2a", {"param_2"}), ("b2b", {"param_1"}), ("i1", {_B}), ("i3", {_C}),
])
def test_her_kural_yalniz_kendi_adini_dusurur(tmp_path, monkeypatch, kural, degisen):
    k = _kos(tmp_path / "k", None, monkeypatch)
    a = _kos(tmp_path / "a", [kural], monkeypatch)
    once = {**k.nm["global"], **k.nm["per_function"].get(_A, {})}
    sonra = {**a.nm["global"], **a.nm["per_function"].get(_A, {})}
    assert set(once) - set(sonra) == degisen
    assert {x: sonra[x] for x in sonra} == {x: once[x] for x in sonra}


def test_b2a_ayni_ad_dokunulmaz(tmp_path, monkeypatch):
    def _ayni(self):
        for c in (cn._NamingCandidate("param_2", "buf", 0.98, "api_param", "s"),
                  cn._NamingCandidate("param_2", "buf", 0.97, "body_param", "s")):
            self._add_candidate(c, func_name=_A)
    _sezgiselsiz(monkeypatch)
    monkeypatch.setattr(cn.CVariableNamer, "_propagate_passthrough_params", _ayni)
    y = _kur(tmp_path)
    s = y["static"]
    cn.CVariableNamer(_cfg(["b2a"])).analyze_and_rename(
        y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", y["out"])
    nm = json.loads((y["out"] / "naming_map.json").read_text(encoding="utf-8"))
    assert nm["per_function"][_A]["param_2"] == "buf"


def test_b2b_kazanan_api_param_degilse_dokunulmaz():
    namer = cn.CVariableNamer(_cfg(["b2b"]))
    cands = [cn._NamingCandidate("param_1", "x", 0.9, "body_param"),
             cn._NamingCandidate("param_1", "len", 0.7, "api_param", cagri_yerleri=_TUTARSIZ)]
    assert namer._b2i_yerel_kurali(cands) is None
    assert namer._b2i_yerel_kurali(list(reversed(cands))) == "b2b"
    # kural yalnız api_param kazananın kaydına bakar (başka stratejinin çağrı yeri alanı olsa bile)
    yabanci = [cn._NamingCandidate("param_1", "x", 0.9, "body_param", cagri_yerleri=_TUTARSIZ)]
    assert namer._b2i_yerel_kurali(yabanci) is None


def test_i1_yalniz_kendi_govdesinde_gecen_dizgi_kalir(tmp_path, monkeypatch):
    """Dizgi yalnız adlandırılan işlevde geçiyorsa öz ad kanıtı kalır."""
    def _oz(self):
        self._add_candidate(cn._NamingCandidate(
            _A, "alpha_beta", 0.99, "string_context", "s", evidence="alpha_beta",
            code_path="classic", rule="keywords", evidence_origin="body_literal"), func_name="")
    _sezgiselsiz(monkeypatch)
    monkeypatch.setattr(cn.CVariableNamer, "_propagate_passthrough_params", _oz)
    y = _kur(tmp_path)
    s = y["static"]
    cn.CVariableNamer(_cfg(["i1"])).analyze_and_rename(
        y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", y["out"])
    nm = json.loads((y["out"] / "naming_map.json").read_text(encoding="utf-8"))
    assert nm["global"].get(_A) == "alpha_beta"


def test_i1_dizgi_dokumundeki_baska_islev(tmp_path, monkeypatch):
    """Dizgi dökümü başka bir işlevi başvuran gösteriyorsa (adres ya da ad) kanıt düşer."""
    namer = cn.CVariableNamer(_cfg(["i1"]))
    namer._functions = {"00102000": SimpleNamespace(name=_B)}
    namer._string_refs_by_func = {"00102000": ["alpha_beta"], _A: ["alpha_beta"]}
    namer._add_candidate(cn._NamingCandidate(
        _A, "alpha_beta", 0.99, "string_context", "s", evidence="alpha_beta",
        code_path="classic", rule="keywords", evidence_origin="string_ref"), func_name="")
    assert namer._i1_ele() == 1
    assert namer._candidates[_A] == []


def test_i1_oz_ad_olmayan_alt_kanal_dokunulmaz():
    namer = cn.CVariableNamer(_cfg(["i1"]))
    namer._func_bodies = {_B: '  x("hata: dosya acilamadi");\n'}
    c = cn._NamingCandidate(_A, "dosya_acilamadi", 0.8, "string_context", "s",
                            evidence="hata: dosya acilamadi", code_path="classic", rule="keywords",
                            evidence_origin="string_ref")
    namer._add_candidate(c, func_name="")
    assert namer._i1_ele() == 0
    assert namer._candidates[_A] == [c]


def test_i3_tanim_dosyasi_islenince_ad_yazilir(tmp_path, monkeypatch):
    """B'nin tanım dosyası işleniyor: i3 B'nin adını düşürmez (yalnız C'ninkini)."""
    a = _kos(tmp_path / "a", ["i3"], monkeypatch)
    assert a.nm["global"][_B] == "alpha_beta"
    assert _C not in a.nm["global"]


def test_i3_tanimi_islenmeyen_ve_basvurusu_olmayan_dokunulmaz(tmp_path, monkeypatch):
    """B'nin dosyası işlenmiyor ve B'nin adı işlenen dosyalarda geçiyor → düşer; başvurusu
    olmayan ön ad (``_start`` gibi) haritada kalır."""
    a = _kos(tmp_path / "a", ["i3"], monkeypatch, b_dosyasi=False,
             pre_names={"FUN_00104000": "start_entry"})
    assert _B not in a.nm["global"]          # "FUN_00102000(" A'nın gövdesinde geçiyor
    # FUN_00104000 işlev listesinde değil: kapsam dışı, ön ad yazılır
    assert a.nm["global"].get("FUN_00104000") == "start_entry"


def test_i3_on_ad_da_engellenir(tmp_path, monkeypatch):
    a = _kos(tmp_path / "a", ["i3"], monkeypatch, pre_names={_C: "delta_func"})
    assert _C not in a.nm["global"]
    assert a.prov["b2i"]["sayim"][f"{cn.I3_ELEME_NEDENI}:pre_names"] == 1
    k = _kos(tmp_path / "k", None, monkeypatch, pre_names={_C: "delta_func"})
    assert k.nm["global"][_C] == "delta_func"


def test_i3_basvurusu_olmayan_tanimsiz_islev_adi_yazilir(tmp_path, monkeypatch):
    """C'nin tanım dosyası yok ama adı hiçbir işlenen dosyada geçmiyor: ad haritada kalır
    (bugünkü ``_start`` / ``__do_global_dtors_aux`` durumu; kodda değişiklik yok)."""
    _sezgiselsiz(monkeypatch)
    y = _kur(tmp_path, govde_a=_GOVDE_A.replace("  FUN_00103000(param_2);\n", ""))
    s = y["static"]
    cn.CVariableNamer(_cfg(["i3"])).analyze_and_rename(
        y["dec"], s / "ghidra_functions.json", s / "ghidra_strings.json",
        s / "ghidra_call_graph.json", y["out"], pre_names={_C: "gamma_entry"})
    nm = json.loads((y["out"] / "naming_map.json").read_text(encoding="utf-8"))
    assert nm["global"][_C] == "gamma_entry"
