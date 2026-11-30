"""GK-AS1: imza işleme geçişinin köprüye bağlanması ve PyGhidra'sız sınanabilen parçaları.

Köprü sahtesi (``test_gk_vt1_veri_dokumu.py``'deki gibi): Ghidra adımları sabit döner; geçişin
iki giriş noktası (``imza_isleme.kopru_gecisi``, ``imza_isleme.tabloyu_uygula``) kayıt tutan
sahteyle değiştirilir. Gerçek Ghidra ile sınama ölçüm koşularındadır (``GK-AS1.md``).
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from karadul.config import Config
from karadul.ghidra import headless as headless_mod
from karadul.ghidra import imza_isleme as I
from karadul.ghidra import imza_karari as K
from karadul.ghidra.headless import GHIDRA_ADIMLARI, GhidraHeadless

GHIDRA = Path.home() / "Library" / "BlackWidowBuild" / "ghidra_12.1.2_PUBLIC"


# --- bayrak okuma -------------------------------------------------------------
def _cfg(**alanlar):
    analysis = types.SimpleNamespace(**alanlar)
    return types.SimpleNamespace(analysis=analysis)


def test_bayrak_alani_yoksa_kapali():
    assert I.bayraklari_oku(types.SimpleNamespace()) == (False, K.OLAGAN_POLITIKA, False)
    assert I.bayraklari_oku(Config())[0] is False


@pytest.mark.parametrize("deger,acik", [("acik", True), ("kapali", False), ("ACIK", False),
                                        ("evet", False), (True, False), ("", False)])
def test_yalniz_acik_degeri_acar(deger, acik):
    assert I.bayraklari_oku(_cfg(imza_isleme=deger))[0] is acik


def test_politika_okunur_ve_bilinmeyen_hata():
    assert I.bayraklari_oku(_cfg(imza_isleme="acik", imza_isleme_politikasi="hepsi"))[1] == "hepsi"
    assert I.bayraklari_oku(_cfg(imza_isleme="acik", imza_isleme_politikasi=None))[1] == "kanit"
    with pytest.raises(ValueError):
        I.bayraklari_oku(_cfg(imza_isleme="acik", imza_isleme_politikasi="cogunluk"))


def test_tablo_bayragi():
    assert I.bayraklari_oku(_cfg(imza_tablosu_ghidra=True))[2] is True
    assert I.bayraklari_oku(_cfg(imza_tablosu_ghidra=False))[2] is False


def test_adim_listesi_degismedi():
    # Bayrak kapalıyken köprünün adım listesi bugünküyle aynı (geçiş yeni adım adı eklemez).
    assert not any("imza" in a for a in GHIDRA_ADIMLARI)


# --- Ghidra'nın dönmeyen işlevler listesi --------------------------------------
def test_donmez_listesi_dosyadan(tmp_path):
    d = tmp_path / "Ghidra" / "Features" / "Base" / "data"
    d.mkdir(parents=True)
    (d / "ElfFunctionsThatDoNotReturn").write_text("# yorum\nexit\n\nstack_chk_fail\n  abort \n")
    assert I.ghidra_donmez_listesi(tmp_path, "elf") == frozenset({"exit", "stack_chk_fail", "abort"})
    assert I.ghidra_donmez_listesi(tmp_path, "macho") == frozenset()
    assert I.ghidra_donmez_listesi(tmp_path, None) == frozenset()


@pytest.mark.skipif(not GHIDRA.is_dir(), reason="Ghidra kurulu değil")
def test_gercek_liste_tablonun_donmezleriyle_kesisim():
    from karadul.reconstruction.gerikurma import imza_tablosu as T

    elf = I.ghidra_donmez_listesi(GHIDRA, "elf")
    kesisim = sorted(a for a in T.DONMEYEN_ADLAR if a.lstrip("_") in elf)
    assert "__stack_chk_fail" in kesisim and "abort" in kesisim
    assert "err" not in kesisim  # Ghidra'nın ELF listesinde yok: tablo tek başına dönmez demez


# --- işlev kaydı → karar özeti ---------------------------------------------------
def test_kayit_ozeti_prototip_yoksa_none():
    k = I.IslevKaydi(adres="00100", sira=0, atlama=None, durum="zaman_asimi",
                     parametreler=[("a", None, None)])
    assert k.ozet().param_n is None
    k.durum = "tamam"
    assert k.ozet().param_n == 1


def test_kayit_ozeti_alanlari_tasir():
    c = (K.Cagri("00200", 2, True),)
    k = I.IslevKaydi(adres="00100", sira=3, atlama="thunk", durum="tamam", varargs=True,
                     donus_void=True, cagrilar=c, parametreler=[])
    oz = k.ozet()
    assert (oz.adres, oz.param_n, oz.varargs, oz.donus_void, oz.atlama, oz.cagrilar) == \
        ("00100", 0, True, True, "thunk", c)


# --- köprüye bağlanma -------------------------------------------------------------
class _Saat:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        self.t += 1.0
        return self.t

    def time(self):
        return self.monotonic()


@pytest.fixture
def kopru(monkeypatch):
    """Ghidra adımları sabit; çağrı sırası ``kayit["sira"]``'da."""
    monkeypatch.setattr(headless_mod, "time", _Saat())
    kayit: dict = {"kaydedilen": {}, "sira": []}

    class _Ctx:
        def __enter__(self):
            return types.SimpleNamespace(getCurrentProgram=lambda: types.SimpleNamespace(
                getName=lambda: "p"))

        def __exit__(self, *a):
            return False

    pg = types.ModuleType("pyghidra")
    pg.open_program = lambda **kw: _Ctx()
    monkeypatch.setitem(sys.modules, "pyghidra", pg)
    monkeypatch.setattr(headless_mod, "_ensure_pyghidra_started", lambda install, **kw: None)

    def sabit(ad, deger):
        def f(*a, **kw):
            kayit["sira"].append(ad)
            return json.loads(json.dumps(deger))
        return staticmethod(f)

    def analiz(self, p, t):
        kayit["sira"].append("analiz")
        return {"status": "ok", "timeout_s": t, "duration_s": 1.0}

    monkeypatch.setattr(GhidraHeadless, "_run_auto_analysis", analiz)
    monkeypatch.setattr(GhidraHeadless, "_extract_functions", sabit("functions", {
        "total": 1, "program_function_count": 1, "thunk_count": 0, "external_count": 0,
        "functions": []}))
    monkeypatch.setattr(GhidraHeadless, "_extract_strings", sabit("strings", {"total": 0}))
    monkeypatch.setattr(GhidraHeadless, "_extract_call_graph", sabit("call_graph", {
        "total_functions": 0, "total_edges": 0}))
    monkeypatch.setattr(GhidraHeadless, "_decompile_functions", sabit("decompile", {
        "success": 1, "total_attempted": 1, "functions": []}))
    monkeypatch.setattr(GhidraHeadless, "_extract_types", sabit("types", {
        "total_structures": 0, "total_enums": 0, "total_typedefs": 0}))
    monkeypatch.setattr(GhidraHeadless, "_extract_xrefs", sabit("xrefs", {"statistics": {
        "total_functions": 0, "total_strings_with_xrefs": 0, "total_globals_with_xrefs": 0}}))
    monkeypatch.setattr(GhidraHeadless, "_extract_data", sabit("data", {
        "kayit_sayisi": 0, "durum": "tamam"}))
    monkeypatch.setattr(GhidraHeadless, "_extract_pcode_stats_only", sabit("pcode", {
        "total_functions": 0, "mode": "stats_only"}))
    monkeypatch.setattr(GhidraHeadless, "_write_pcode_jsonl", sabit("pcode", {"total_functions": 0}))
    monkeypatch.setattr(GhidraHeadless, "_extract_cfg", sabit("cfg", {
        "total_functions": 0, "total_blocks": 0, "total_edges": 0}))
    monkeypatch.setattr(GhidraHeadless, "_get_program_info", sabit("info", {}))
    monkeypatch.setattr(GhidraHeadless, "_save_output", staticmethod(
        lambda d, ad, veri: kayit["kaydedilen"].__setitem__(ad, json.loads(json.dumps(veri)))))

    def gecis(program, config):
        kayit["sira"].append("imza_gecisi")
        return {"sema": I.SEMA, "politika": I.bayraklari_oku(config)[1]}

    def tablo(program, install):
        kayit["sira"].append("imza_tablosu")
        return {"sema": I.SEMA, "sayac": {"uygulanan": 1}}

    monkeypatch.setattr(I, "kopru_gecisi", gecis)
    monkeypatch.setattr(I, "tabloyu_uygula", tablo)
    cfg = Config()
    cfg.bsim.enabled = False
    cfg.binary_reconstruction.ghidra_data_type_archives = []
    cfg.binary_reconstruction.pdb_auto_load = False
    cfg.binary_reconstruction.enable_function_id = False
    gh = GhidraHeadless.__new__(GhidraHeadless)
    gh.config = cfg
    gh.analyze_headless = Path("/yok/support/analyzeHeadless")
    return gh, kayit


def _kos(gh, tmp_path):
    return gh._analyze_pyghidra(tmp_path / "x", tmp_path / "p", "p", 60, tmp_path)


def test_kapaliyken_gecis_ve_tablo_cagrilmaz(kopru, tmp_path):
    gh, kayit = kopru
    sonuc = _kos(gh, tmp_path)
    assert "imza_gecisi" not in kayit["sira"] and "imza_tablosu" not in kayit["sira"]
    assert "imza_isleme.json" not in kayit["kaydedilen"]
    assert "imza_isleme" not in sonuc["scripts_output"]
    assert not any("imza" in k for k in sonuc["step_errors"])


def test_acikken_gecis_analizden_sonra_dokumlerden_once(kopru, tmp_path):
    gh, kayit = kopru
    gh.config.analysis.imza_isleme = "acik"
    sonuc = _kos(gh, tmp_path)
    s = kayit["sira"]
    assert s.index("analiz") < s.index("imza_gecisi") < s.index("functions") < s.index("decompile")
    assert "imza_tablosu" not in s
    rapor = kayit["kaydedilen"]["imza_isleme.json"]
    assert rapor["gecis"]["politika"] == "kanit" and "tablo" not in rapor
    assert sonuc["scripts_output"]["imza_isleme"] == rapor


def test_tablo_analizden_once(kopru, tmp_path):
    gh, kayit = kopru
    gh.config.analysis.imza_isleme = "acik"
    gh.config.analysis.imza_tablosu_ghidra = True
    _kos(gh, tmp_path)
    s = kayit["sira"]
    assert s.index("imza_tablosu") < s.index("analiz") < s.index("imza_gecisi")
    assert kayit["kaydedilen"]["imza_isleme.json"]["tablo"]["sayac"]["uygulanan"] == 1


def test_yalniz_tablo_bayragi(kopru, tmp_path):
    gh, kayit = kopru
    gh.config.analysis.imza_tablosu_ghidra = True
    _kos(gh, tmp_path)
    assert "imza_tablosu" in kayit["sira"] and "imza_gecisi" not in kayit["sira"]


def test_gecis_duserse_hata_kaydi_analiz_surer(kopru, monkeypatch, tmp_path):
    gh, kayit = kopru
    gh.config.analysis.imza_isleme = "acik"

    def patla(program, config):
        raise RuntimeError("sahte")

    monkeypatch.setattr(I, "kopru_gecisi", patla)
    sonuc = _kos(gh, tmp_path)
    assert "RuntimeError: sahte" in sonuc["step_errors"]["imza_isleme"]
    assert "functions" in kayit["sira"] and "decompile" in kayit["sira"]
    assert "imza_isleme.json" not in kayit["kaydedilen"]


def test_politika_hatasi_gecisi_dusurur(kopru, tmp_path):
    gh, kayit = kopru
    gh.config.analysis.imza_isleme = "acik"
    gh.config.analysis.imza_isleme_politikasi = "cogunluk"
    sonuc = _kos(gh, tmp_path)
    assert "imza_isleme" in sonuc["step_errors"]
    assert "functions" in kayit["sira"]
