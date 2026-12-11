"""B2I2: B2I'nin kalanları — gövde ayırıcısı (``govde``), R1 dolgusu (semantic_namer), belge bloğu.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/B2I2.md``; ilerleme ``gerikurma/B2I2.md``.

* **govde** (``binary_reconstruction.b2i_kurallari``'nda ``"govde"``; öntanım kapalı): c_namer'ın gövde
  ayırıcısı imzadan sonra ``;`` gelen eşleşmeyi tanım saymaz. Kusur (B2I "I-3'ün kökü"; S8 sayımı
  hüküm 1): imzası bu koşunun ad listesinde olmayan (önceki yinelemede yeniden adlandırılmış)
  işlevin gövdesi taranırken satır sonunda kapanan çok satırlı çağrı (``…,uStack_6c)`` / ``;``)
  çağrılanın tanımı sanılıyordu; sahte gövde gerçeğinin üstüne de yazılabiliyordu.
* **R1 dolgusu:** a14 kapalıyken c_namer'ın b2a / b2b kuralı açıksa, R2'nin bu kurallarla öneriye
  indirdiği parametrede R1 (semantic_namer) aday üretmez (R1-K2 K2a'nın kapısı; yalnız ``b2i_kural``
  taşıyan öneriler; R1-K'nın yayılım kolu açılmaz). ``r2_onceligi`` sayacı yazılır.
* **Belge bloğu:** a14 kapalıyken b2a / b2b açıksa ``c_comment_generator`` öneri dosyasını okur;
  satır biçimi GK-AD4'ünkiyle aynı (``yerel_ad_olcumu.oneri_satirlari``).

Bayraklar kapalıyken çıktılar bayt eşit.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from karadul.config import Config
from karadul.core import yerel_ad_olcumu as Y
from karadul.reconstruction import c_namer as cn
from karadul.reconstruction.aho_replacer import AhoFinder
from karadul.reconstruction.c_comment_generator import CCommentGenerator
from karadul.reconstruction.engineering import semantic_namer as sem
from karadul.reconstruction.engineering.semantic_namer import SemanticName, SemanticParameterNamer


def _cfg(kurallar: list[str] | None = None, kip: str | None = None) -> Config:
    c = Config()
    if kurallar is not None:
        c.binary_reconstruction.b2i_kurallari = list(kurallar)
    if kip is not None:
        c.analysis.yerel_ad_esigi = kip
    return c


# =================================================================================================
# 1. gövde ayırıcısı (c_namer.govde_olaylari)
# =================================================================================================

# Gerçek örneğin biçimi (debian/tmux ``FUN_00179360.c``, iter1 girdisi; kısaltıldı): işlevin imzası
# yeniden adlandırılmış (``screen_resize_cursor``; ad listesinde yok), gövdesinde ``FUN_00164a80``'e
# satır sonunda kapanan çok satırlı bir çağrı var, ``;`` sonraki satırda.
SAHTE_METIN = """// Function: screen_resize_cursor
// Address:  00179360

void screen_resize_cursor(long ctx,uint len_2)

{
  if (ctx != 0) {
    FUN_00157064(ctx,len_2);
  }
  FUN_00164a80("%s: cursor %u","screen_reflow",ctx,len_2)
  ;
  FUN_00156aa4(ctx);
  if (len_2 != 0) {
    FUN_00164a80("%s: new cursor","screen_reflow",ctx);
  }
  return;
}
"""

GERCEK_METIN = """// Function: FUN_00164a80

void FUN_00164a80(char *param_1,char *param_2)

{
  log_vwrite(param_1,param_2);
  return;
}
"""

GOVDE_ORNEK_ADLARI = ("FUN_00164a80", "FUN_00157064", "FUN_00156aa4", "FUN_00179360")


def _finder(*adlar: str) -> AhoFinder:
    return AhoFinder(list(adlar or GOVDE_ORNEK_ADLARI))


def test_kapali_cok_satirli_cagri_tanim_sayilir():
    """Bugünkü davranış (belge): çağrı ``FUN_00164a80``'in tanımı sanılır, gövdesi çağrının kendisi."""
    olaylar = cn.govde_olaylari(SAHTE_METIN, _finder(), False)
    assert [(a, s, i) for a, _g, s, i in olaylar] == [("FUN_00164a80", 9, 9)]
    assert '"screen_reflow"' in olaylar[0][1]


def test_govde_cok_satirli_cagri_tanim_sayilmaz():
    assert cn.govde_olaylari(SAHTE_METIN, _finder(), True) == []


@pytest.mark.parametrize("metin", [
    GERCEK_METIN,
    "int FUN_00164a80(int param_1) {\n  return param_1;\n}\n",            # ``{`` imza satırında
    "long\nFUN_00164a80(long param_1,\n            long param_2)\n\n{\n  return 0;\n}\n",
])
def test_govde_gercek_tanim_ayni(metin):
    """Gerçek tanımda (ayrı satırda / aynı satırda ``{``, bölünmüş imza) iki kip aynı."""
    kapali = cn.govde_olaylari(metin, _finder(), False)
    acik = cn.govde_olaylari(metin, _finder(), True)
    assert kapali == acik and [a for a, *_ in kapali] == ["FUN_00164a80"]


def test_govde_reddedilen_eslesmeden_sonra_satirdaki_sonraki_ad_denenir():
    """Aynı satırda ikinci ad tanımsa (yapay), ilk adın reddi onu engellemez."""
    metin = "FUN_00157064(a) FUN_00164a80(char *param_1)\n\n{\n  return;\n}\n"
    # FUN_00157064'ün kuyruğu (`` FUN_00164a80(…)``) desene uymaz; FUN_00164a80 tanım
    assert [a for a, *_ in cn.govde_olaylari(metin, _finder(), True)] == ["FUN_00164a80"]


def test_tanim_degil_sinamasi():
    satirlar = ["  f(a,", "    b)", "", "  ;", "x"]
    assert cn._govde_tanim_degil(satirlar, 1) is True           # sonraki boş olmayan ``;``
    assert cn._govde_tanim_degil(["f(a)", "{"], 0) is False      # sonraki ``{``
    assert cn._govde_tanim_degil(["f(a) {", ";"], 0) is False    # ``{`` kapanış satırında
    assert cn._govde_tanim_degil(["f(a)"], 0) is False           # metin sonu: karar verilmez
    assert cn._govde_tanim_degil(["f(a)", "  x = 1;"], 0) is False


def _namer(kurallar: list[str] | None) -> cn.CVariableNamer:
    n = cn.CVariableNamer(_cfg(kurallar))
    n._func_by_name = {a: cn._FunctionInfo(name=a, address=str(i)) for i, a in enumerate(GOVDE_ORNEK_ADLARI)}
    return n


def test_sahte_govde_gercegin_ustune_yazar_govde_kurali_korur():
    """Dosyalar sırayla işlenir (``FUN_00164a80.c`` < ``FUN_00179360.c``): kapalıyken sahte gövde
    gerçeğin üstüne yazılır; ``govde`` açıkken gerçek gövde kalır."""
    for kurallar, beklenen in ((None, "screen_reflow"), (["govde"], "log_vwrite")):
        n = _namer(kurallar)
        for metin in (GERCEK_METIN, SAHTE_METIN):
            n._extract_function_bodies(metin)
        assert list(n._func_bodies) == ["FUN_00164a80"]
        assert beklenen in n._func_bodies["FUN_00164a80"]


def test_namer_govde_kurali_ayardan_okunur():
    assert "FUN_00164a80" in _sahte_govdeler(None)
    assert "FUN_00164a80" in _sahte_govdeler([])
    assert "FUN_00164a80" in _sahte_govdeler(["b2a", "b2b", "i1", "i3"])  # başka kural etkilemez
    assert _sahte_govdeler(["govde"]) == {}


def _sahte_govdeler(kurallar):
    n = _namer(kurallar)
    n._extract_function_bodies(SAHTE_METIN)
    return dict(n._func_bodies)


def test_namer_ayarsiz_nesnede_kapali():
    """İşçi süreci ``__new__`` ile kurar (``_b2i`` yok): kural kapalı sayılır."""
    n = cn.CVariableNamer.__new__(cn.CVariableNamer)
    n._func_by_name = {a: cn._FunctionInfo(name=a, address=str(i)) for i, a in enumerate(GOVDE_ORNEK_ADLARI)}
    n._func_bodies = {}
    n._extract_function_bodies(SAHTE_METIN)
    assert "FUN_00164a80" in n._func_bodies


def test_kural_listesinde_govde_ve_okuyucu():
    assert cn.GOVDE_KURALI == "govde" and cn.GOVDE_KURALI in cn.B2I_KURALLARI
    assert cn.GOVDE_KURALI not in cn.B2I_YEREL_KURALLARI
    assert cn.b2i_kurallari(_cfg(["govde"])) == frozenset({"govde"})


# =================================================================================================
# 2. R1 dolgusu: semantic_namer (b2a / b2b önerisi olan parametrede R1 aday üretmez)
# =================================================================================================

def _oneri(g: str, ad: str, kanal: str = "api_param", **ek) -> dict:
    k = {"ghidra_adi": g, "ad": ad, "kanal": kanal, "sinif": "tek", "olcum_satiri": f"kanal:{kanal}"}
    k.update(ek)
    return k


def _sn(func: str, g: str, ad: str, kanal: str, conf: float = 0.65) -> SemanticName:
    return SemanticName(original_name=g, semantic_name=ad, function_name=func, confidence=conf,
                        source=kanal, reason=f"test {kanal}", domain="generic")


_CAGIRAN = ("void FUN_00102000(long param_1)\n{\n  long lVar1;\n"
            "  lVar1 = param_1 + 1;\n  FUN_00103000(param_1,lVar1);\n  return;\n}\n")
_CAGRILAN = ("void FUN_00103000(long param_1,long param_2)\n{\n"
             "  FUN_00104000(param_1);\n  FUN_00104000(param_2);\n  return;\n}\n")
_TORUN = "void FUN_00104000(long param_1)\n{\n  return;\n}\n"

# Callee'nin param_1'i b2a ile öneriye indi; param_2'nin kaydı kural taşımıyor (a14 dışı kipte
# yazılmaz, süzgecin kuralsız kaydı atladığını göstermek için).
R2_B2I = {"FUN_00103000": [_oneri("param_1", "count", b2i_kural="b2a", rakip_ad="len",
                                  rakip_kanal="body_param"),
                           _oneri("param_2", "mode", "body_param")]}
FAZ1 = [_sn("FUN_00103000", "param_1", "ctx", "type_heuristic"),
        _sn("FUN_00103000", "param_2", "flags", "type_heuristic", 0.8)]


def _rename(tmp: Path, cfg: Config, r2: dict | None, cagrilan: str = _CAGRILAN,
            faz1: list[SemanticName] | None = None) -> dict:
    rec = tmp / "reconstructed"
    dec = rec / "struct_recovered"
    dec.mkdir(parents=True)
    for ad, kod in (("FUN_00102000", _CAGIRAN), ("FUN_00103000", cagrilan),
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
    namer._phase1_sequential = lambda names, structs: list(FAZ1 if faz1 is None else faz1)
    out = rec / "semantic_named"
    res = namer.rename(dec, fj, cg, out)
    return {"res": res, "namer": namer,
            "kod": {p.name: p.read_bytes() for p in sorted(out.glob("*.c"))},
            "pm": (rec / "param_naming_map.json").read_bytes(),
            "r1_dosyasi": (rec / Y.ONERI_DOSYASI_R1).is_file()}


def _adlar(d: dict, islev: str) -> dict[str, str]:
    return {sn.original_name: sn.semantic_name for sn in d["res"].names if sn.function_name == islev}


def test_r1_b2i_acik_b2i_onerisi_olan_parametre_dusur_sayac(tmp_path):
    d = _rename(tmp_path / "a", _cfg(["b2a", "b2b"]), R2_B2I)
    adlar = _adlar(d, "FUN_00103000")
    assert "param_1" not in adlar                      # b2a önerisi: R1 doldurmaz
    assert adlar.get("param_2") == "flags"             # kuralsız kayıt: süzgeç atlamaz
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {"type_heuristic": 1}
    assert b"param_1" in d["kod"]["FUN_00103000.c"]    # kodda Ghidra adı kalır
    assert d["r1_dosyasi"] is False                    # a14 değil: R1 öneri dosyası yazılmaz
    assert d["namer"]._r1k_oneriler == {}              # R1-K yayılım kolu açılmaz
    assert set(d["namer"]._b2i_r2_oneriler) == {"FUN_00103000"}


def test_r1_b2i_yeniden_adlandirilmis_islev_dosya_adiyla_aranir(tmp_path):
    """R2 önerisi dosya adıyla (Ghidra adı) anahtarlı; R1'in gördüğü işlev adı kodda başka olabilir."""
    kod = _CAGRILAN.replace("FUN_00103000(", "tree_walk(")
    faz1 = [_sn("tree_walk", "param_1", "ctx", "type_heuristic")]
    d = _rename(tmp_path / "a", _cfg(["b2b"]), R2_B2I, kod, faz1)
    assert "param_1" not in _adlar(d, "tree_walk")
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {"type_heuristic": 1}
    k = _rename(tmp_path / "k", _cfg(None), R2_B2I, kod, faz1)
    assert _adlar(k, "tree_walk").get("param_1") == "ctx"


def test_r1_b2i_yalniz_yerel_kural_tetikler(tmp_path):
    """``i1`` / ``i3`` / ``govde`` yerel ad kuralı değil: R1 önceliği açılmaz."""
    d = _rename(tmp_path / "a", _cfg(["i1", "i3", "govde"]), R2_B2I)
    assert _adlar(d, "FUN_00103000").get("param_1") == "ctx"
    assert sem.R1K2_R2_ONCELIGI_ALANI not in d["res"].provenance


def test_r1_b2i_kapali_cikti_bayt_esit(tmp_path):
    k1 = _rename(tmp_path / "k1", _cfg(None), R2_B2I)
    k2 = _rename(tmp_path / "k2", _cfg([]), None)
    assert k1["kod"] == k2["kod"] and k1["pm"] == k2["pm"]
    assert sem.R1K2_R2_ONCELIGI_ALANI not in k1["res"].provenance
    assert _adlar(k1, "FUN_00103000").get("param_1") == "ctx"


def test_r1_b2i_acik_oneri_dosyasi_yoksa_sayac_bos(tmp_path):
    d = _rename(tmp_path / "a", _cfg(["b2a"]), None)
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {}
    assert _adlar(d, "FUN_00103000").get("param_1") == "ctx"


def test_r1_a14_k2a_butun_onerileri_kapsar_b2i_haritasi_bos(tmp_path):
    """a14'te tek kapı R1-K2 K2a (bütün R2 önerileri); b2i haritası kurulmaz (iki kapı yok)."""
    d = _rename(tmp_path / "a", _cfg(["b2a", "b2b"], "a14"), R2_B2I)
    assert d["namer"]._b2i_r2_oneriler == {}
    assert set(d["namer"]._r1k_oneriler["FUN_00103000"]) == {"param_1", "param_2"}
    assert d["res"].provenance[sem.R1K2_R2_ONCELIGI_ALANI] == {"type_heuristic": 2}


def test_r1_suzgec_b2i_haritasiyla():
    namer = SemanticParameterNamer(Config())
    namer._b2i_r2_oneriler = {"FUN_a": {"param_1": _oneri("param_1", "n", b2i_kural="b2b")}}
    namer._r1k_stem = {"walk": "FUN_a"}
    namer._r1k2_r2_onceligi = {}
    kalan = namer._r2_oncelikli("walk", [_sn("walk", "param_1", "len", "call_graph_propagation"),
                                         _sn("walk", "param_2", "buf", "type_heuristic")])
    assert [s.original_name for s in kalan] == ["param_2"]
    assert namer._r1k2_r2_onceligi == {"call_graph_propagation": 1}


# =================================================================================================
# 3. belge bloğu (c_comment_generator)
# =================================================================================================

_YORUM_GOVDE = (
    "// Function: FUN_00101000\n// Address:  00101000\n\n"
    "void FUN_00101000(char *param_1,char *param_2)\n{\n  memcpy(param_2,param_1,8);\n  return;\n}\n"
)


def _yorumla(tmp: Path, cfg: Config, oneri: bool) -> str:
    rec = tmp / "reconstructed"
    dec = rec / "semantic_named"
    dec.mkdir(parents=True)
    (dec / "FUN_00101000.c").write_text(_YORUM_GOVDE, encoding="utf-8")
    if oneri:
        (rec / "src").mkdir()
        Y.oneri_dosyasi_yaz(rec / "src" / Y.ONERI_DOSYASI, "c_namer", {"FUN_00101000": [
            _oneri("param_1", "src", "api_param", dogru=74, n=147, b2i_kural="b2b"),
            _oneri("param_2", "dest", "api_param", dogru=69, n=671, sinif="celiski", b2i_kural="b2a",
                   rakip_ad="buf", rakip_kanal="body_param")]}, ["FUN_00101000"])
    out = tmp / "out"
    CCommentGenerator(cfg).generate(dec, out)
    return (out / "FUN_00101000.c").read_text(encoding="utf-8")


BEKLENEN_ONERI = [
    " * @oneri param_1 -> src (kanal api_param, ölçülen isabet %50,3 (74 / 147))",
    " * @oneri param_2 -> dest (kanal api_param, ölçülen isabet %10,3 (69 / 671); "
    "çelişkili: buf (body_param))",
]


@pytest.mark.parametrize("kurallar", [["b2a"], ["b2b"], ["b2a", "b2b", "i3", "govde"]])
def test_belge_blogu_b2i_acik_oneri_satirlari(tmp_path, kurallar):
    metin = _yorumla(tmp_path / "a", _cfg(kurallar), True)
    assert [s for s in metin.splitlines() if "@oneri" in s] == BEKLENEN_ONERI
    assert metin.index("@oneri") < metin.index("void FUN_00101000")


def test_belge_blogu_bicimi_a14_ile_ayni(tmp_path):
    """Aynı öneri dosyası: b2i kipi ile a14 kipi bayt eşit belge bloğu üretir (biçim GK-AD4'ünki)."""
    assert _yorumla(tmp_path / "b", _cfg(["b2a"]), True) == _yorumla(tmp_path / "a", _cfg(None, "a14"), True)


@pytest.mark.parametrize("kurallar", [None, [], ["i1", "i3", "govde"]])
def test_belge_blogu_b2i_yerel_kapali_oneri_okunmaz_cikti_ayni(tmp_path, kurallar):
    onerili = _yorumla(tmp_path / "k1", _cfg(kurallar), True)
    onerisiz = _yorumla(tmp_path / "k2", _cfg(None), False)
    assert "@oneri" not in onerili
    assert onerili == onerisiz


# =================================================================================================
# 4. OP-1 bulgusu: mantık yorumunun ileri bakış penceresi (``yorum_penceresi_yorumsuz``)
# =================================================================================================
import types  # noqa: E402

from karadul.reconstruction import c_comment_generator as ccg  # noqa: E402

# OP-1'in örnek biçimi: ``if`` satırının sonunda ~70 karakterlik OPAQUE_PRED yorumu, 150 karakterlik
# ileri bakış penceresini dolduruyor; ``goto`` pencerenin dışında kalıyordu.
_OPAQUE = "/* OPAQUE_PRED: always-true (x_times_x_plus_1_even) — simplified, original kept */"
_PENCERE_GOVDE = (
    "// Function: FUN_00101000\n// Address:  00101000\n\n"
    "void FUN_00101000(char *param_1)\n{\n"
    f"  if (param_1 == 0) {{ {_OPAQUE} {_OPAQUE}\n"
    "    goto LAB_00101040;\n  }\n  return;\nLAB_00101040:\n  return;\n}\n"
)


def _pencere_cfg(deger) -> Config:
    c = Config()
    setattr(c.binary_reconstruction, ccg.YORUM_PENCERESI_ALANI, deger)
    return c


def _pencere_yorumla(tmp: Path, cfg: Config) -> str:
    dec = tmp / "dec"
    dec.mkdir(parents=True)
    (dec / "FUN_00101000.c").write_text(_PENCERE_GOVDE, encoding="utf-8")
    out = tmp / "out"
    CCommentGenerator(cfg).generate(dec, out)
    return (out / "FUN_00101000.c").read_text(encoding="utf-8")


def test_yorumsuz_pencere_blok_yorumu_cikarir():
    metin = "ab /* x\n y */cd /* z */ef" + "g" * 10
    assert ccg.yorumsuz_pencere(metin, 0, 6) == "ab cd "
    assert ccg.yorumsuz_pencere(metin, 3, 4) == "cd e"
    assert len(ccg.yorumsuz_pencere("q" * 900, 0)) == ccg.MANTIK_PENCERESI


def test_pencere_bayragi_okuma():
    assert ccg.yorum_penceresi_yorumsuz(Config()) is False                # alan yok (yama uygulanmadı)
    assert ccg.yorum_penceresi_yorumsuz(_pencere_cfg(True)) is True
    assert ccg.yorum_penceresi_yorumsuz(_pencere_cfg(False)) is False
    assert ccg.yorum_penceresi_yorumsuz(types.SimpleNamespace()) is False
    from unittest.mock import Mock
    assert ccg.yorum_penceresi_yorumsuz(Mock()) is False                  # sınama taklidi


def test_pencere_acik_satir_sonu_yorumu_gozu_kapatmaz(tmp_path):
    kapali = _pencere_yorumla(tmp_path / "k", Config())
    acik = _pencere_yorumla(tmp_path / "a", _pencere_cfg(True))
    assert "/* null check on param_1 */" in kapali             # pencere yorumla dolu: goto görülmez
    assert "/* null check: param_1 -- jump to cleanup */" in acik
    # yalnız o yorum satırı değişir
    fark = [(a, b) for a, b in zip(kapali.splitlines(), acik.splitlines()) if a != b]
    assert len(fark) == 1 and len(kapali.splitlines()) == len(acik.splitlines())


def test_pencere_kapali_alan_yok_ve_false_bayt_esit(tmp_path):
    assert _pencere_yorumla(tmp_path / "y", Config()) == _pencere_yorumla(tmp_path / "f", _pencere_cfg(False))
