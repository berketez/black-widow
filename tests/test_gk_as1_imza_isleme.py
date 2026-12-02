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


# --- sahte Ghidra sınıflarıyla: kaynak bekçisi, çağrı kaydı, zaman aşımı yolu, sıra ----------
class _Kaynak:
    def __init__(self, ad: str, oncelik: int) -> None:
        self.ad, self.oncelik = ad, oncelik

    def isHigherPriorityThan(self, o) -> bool:  # noqa: N802 — Ghidra adı
        return self.oncelik > o.oncelik

    def __str__(self) -> str:
        return self.ad


_ST = types.SimpleNamespace(DEFAULT=_Kaynak("DEFAULT", 0), ANALYSIS=_Kaynak("ANALYSIS", 1),
                            IMPORTED=_Kaynak("IMPORTED", 2), USER_DEFINED=_Kaynak("USER_DEFINED", 3))


class _Void:
    pass


class _Yineleyici:
    def __init__(self, ogeler) -> None:
        self._o = list(ogeler)

    def hasNext(self) -> bool:  # noqa: N802
        return bool(self._o)

    def next(self):  # noqa: A003
        return self._o.pop(0)


class _Sonuc:
    def __init__(self, hf=None, zaman_asimi=False) -> None:
        self._hf, self._za = hf, zaman_asimi

    def getHighFunction(self):  # noqa: N802
        return self._hf

    def isTimedOut(self) -> bool:  # noqa: N802
        return self._za


class _Decomp:
    """``decompileFunction``: ``f.hf_sure`` (gereken süre) verilen süreden büyükse zaman aşımı."""

    def setOptions(self, o) -> None:  # noqa: N802
        pass

    def openProgram(self, p) -> None:  # noqa: N802
        pass

    def decompileFunction(self, f, sure, monitor):  # noqa: N802
        if getattr(f, "hf_sure", 0) > sure:
            return _Sonuc(None, zaman_asimi=True)
        if getattr(f, "hf", None) is None:
            return _Sonuc(None)
        return _Sonuc(f.hf)

    def dispose(self) -> None:
        pass


@pytest.fixture
def sahte_ghidra(monkeypatch):
    def mod(ad, **alanlar):
        m = types.ModuleType(ad)
        m.__dict__.update(alanlar)
        monkeypatch.setitem(sys.modules, ad, m)

    for ad in ("ghidra", "ghidra.program", "ghidra.program.model", "ghidra.app", "ghidra.util"):
        mod(ad)
    mod("ghidra.program.model.symbol", SourceType=_ST)
    mod("ghidra.program.model.data", VoidDataType=_Void)
    mod("ghidra.program.model.pcode", PcodeOp=types.SimpleNamespace(CALL=7))
    mod("ghidra.program.model.listing",
        Function=types.SimpleNamespace(UNKNOWN_CALLING_CONVENTION_STRING="unknown"))
    mod("ghidra.app.decompiler", DecompInterface=_Decomp, DecompileOptions=lambda: None)
    mod("ghidra.util.task", ConsoleTaskMonitor=lambda: None)
    return monkeypatch


class _Blok:
    def __init__(self, ad):
        self._ad = ad

    def getName(self):  # noqa: N802
        return self._ad


class _F:
    def __init__(self, adres, *, thunk=False, dis=False, kaynak=_ST.DEFAULT, hf=None, hf_sure=0,
                 blok=None):
        self.adres, self.thunk, self.dis, self.kaynak = adres, thunk, dis, kaynak
        self.hf, self.hf_sure, self.blok = hf, hf_sure, blok

    def isThunk(self):  # noqa: N802
        return self.thunk

    def isExternal(self):  # noqa: N802
        return self.dis

    def getEntryPoint(self):  # noqa: N802
        return self.adres

    def getSignatureSource(self):  # noqa: N802
        return self.kaynak


class _Program:
    def __init__(self, funcs):
        self.funcs = funcs
        self.islemler: list[str] = []

    def getMemory(self):  # noqa: N802
        return types.SimpleNamespace(getBlock=lambda a: next(
            (_Blok(f.blok) for f in self.funcs if f.adres == a and f.blok), None))

    def getFunctionManager(self):  # noqa: N802
        return types.SimpleNamespace(getFunctions=lambda ileri: _Yineleyici(self.funcs))

    def getCompilerSpec(self):  # noqa: N802
        model = types.SimpleNamespace(getName=lambda: "__cdecl")
        return types.SimpleNamespace(getCallingConvention=lambda ad: model if ad == "__cdecl" else None,
                                     getDefaultCallingConvention=lambda: model)

    def startTransaction(self, ad):  # noqa: N802
        self.islemler.append("bas:" + ad)
        return len(self.islemler)

    def endTransaction(self, tx, kaydet):  # noqa: N802
        self.islemler.append("son")


@pytest.mark.parametrize("f,neden", [
    (_F("1", thunk=True), "thunk"),
    (_F("1", dis=True), "dis"),
    (_F("1", blok=".plt"), "yapistirici_blok"),
    (_F("1", blok="EXTERNAL"), "yapistirici_blok"),
    (_F("1", blok="__stub_helper"), "yapistirici_blok"),
    (_F("1", kaynak=_ST.IMPORTED), "imza_kaynagi_IMPORTED"),
    (_F("1", kaynak=_ST.USER_DEFINED), "imza_kaynagi_USER_DEFINED"),
    (_F("1", kaynak=_ST.DEFAULT, blok=".text"), None),
    (_F("1", kaynak=_ST.ANALYSIS), None),
])
def test_kaynak_bekcisi_ve_atlama(sahte_ghidra, f, neden):
    assert I.atlama_nedeni(_Program([f]), f) == neden


class _Sym:
    def __init__(self, ad):
        self._ad = ad

    def getName(self):  # noqa: N802
        return self._ad

    def getDataType(self):  # noqa: N802
        return "undefined8"

    def getStorage(self):  # noqa: N802
        return "x0"


class _Vn:
    def __init__(self, adres=None, okunan=False, boy=8):
        self._a, self._ok, self._boy = adres, okunan, boy

    def isAddress(self):  # noqa: N802
        return self._a is not None

    def getSize(self):  # noqa: N802
        return self._boy

    def getAddress(self):  # noqa: N802
        return self._a

    def getDescendants(self):  # noqa: N802
        return _Yineleyici([1] if self._ok else [])


class _Op:
    def __init__(self, kod, hedef=None, arg_n=0, cikis=None):
        self._k, self._h, self._n, self._c = kod, hedef, arg_n, cikis

    def getOpcode(self):  # noqa: N802
        return self._k

    def getInput(self, i):  # noqa: N802
        return _Vn(self._h) if i == 0 else _Vn("sabit")

    def getNumInputs(self):  # noqa: N802
        return self._n + 1

    def getOutput(self):  # noqa: N802
        return self._c


def _hf(n_param, ops=(), void=False, varargs=False):
    lsm = types.SimpleNamespace(getNumParams=lambda: n_param,
                                getParamSymbol=lambda i: _Sym("param_%d" % (i + 1)))
    proto = types.SimpleNamespace(getModelName=lambda: "__cdecl", isVarArg=lambda: varargs,
                                  getReturnType=lambda: _Void() if void else "undefined8",
                                  getReturnStorage=lambda: "x0")
    return types.SimpleNamespace(getFunctionPrototype=lambda: proto, getLocalSymbolMap=lambda: lsm,
                                 getPcodeOps=lambda: _Yineleyici(ops))


def test_cagri_kaydi_pcode_dan(sahte_ghidra):
    ops = [_Op(7, "00200", 2, _Vn(okunan=True)), _Op(7, "00300", 0, None),
           _Op(7, "00400", 1, _Vn(okunan=False)), _Op(8, "00500", 3, None), _Op(7, None, 1, None),
           _Op(7, "00600", 1, _Vn(okunan=True, boy=4))]
    c = I._cagrilar(_hf(0, ops))
    # GK-AS2: okunan dönüşün boyu (CALL çıkışının boyu); okunmuyorsa 0.
    assert c == (K.Cagri("00200", 2, True, 8), K.Cagri("00300", 0, False, 0),
                 K.Cagri("00400", 1, False, 0), K.Cagri("00600", 1, True, 4))


def test_kayit_void_ve_model(sahte_ghidra):
    k = I.IslevKaydi(adres="1", sira=0, atlama=None)
    I._kayda_yaz(_Program([]), k, _hf(3, void=True), cagrilar_da=True)
    assert (k.durum, len(k.parametreler), k.donus_void, k.model) == ("tamam", 3, True, "__cdecl")


def test_zaman_asimi_seri_uzun_sureyle_yeniden(sahte_ghidra):
    f1 = _F("1", hf=_hf(1), hf_sure=0)
    f2 = _F("2", hf=_hf(2), hf_sure=60)       # 30 sn'de düşer, 4 × 30'da kurtulur
    f3 = _F("3", hf=_hf(1), hf_sure=10_000)   # yeniden denemede de düşer
    p = _Program([f1, f2, f3])
    kayitlar = [I.IslevKaydi(adres=f.adres, sira=i, atlama=None) for i, f in enumerate(p.funcs)]
    r = I.gecis(p, kayitlar, {f.adres: f for f in p.funcs}, 30, 2, cagrilar_da=True)
    assert [k.durum for k in kayitlar] == ["tamam", "tamam", "zaman_asimi"]
    assert r["zaman_asimi_yeniden"] == {"denenen": 2, "kurtarilan": 1}
    assert r["durum"] == {"tamam": 2, "zaman_asimi": 1}
    assert kayitlar[2].ozet().param_n is None


def test_gecis_paralel_ve_seri_ayni_kayit(sahte_ghidra):
    fs = [_F("%03d" % i, hf=_hf(i % 3, [_Op(7, "000", 1, None)])) for i in range(7)]
    p = _Program(fs)
    a = [I.IslevKaydi(adres=f.adres, sira=i, atlama=None) for i, f in enumerate(fs)]
    b = [I.IslevKaydi(adres=f.adres, sira=i, atlama=None) for i, f in enumerate(fs)]
    I.gecis(p, a, {f.adres: f for f in fs}, 30, 3, cagrilar_da=True, paralel=True)
    I.gecis(p, b, {f.adres: f for f in fs}, 30, 3, cagrilar_da=True, paralel=False)
    assert [(k.durum, len(k.parametreler), k.cagrilar) for k in a] == \
        [(k.durum, len(k.parametreler), k.cagrilar) for k in b]
    assert all(k.durum == "tamam" for k in a)


def test_imza_gecisi_sira_secim_ikinci_isleme(sahte_ghidra, monkeypatch):
    # 0030: çağıranlar 3 / 3, tanım 1 → genişlet 3 (dönüşü okunuyor: void engeli).
    # 0040: çağıranlar 2 / 3 → tutarsız. 0050 thunk.
    fs = [_F("0010", hf=_hf(2, [_Op(7, "0030", 3, None), _Op(7, "0040", 2, None)])),
          _F("0020", hf=_hf(1, [_Op(7, "0030", 3, _Vn(okunan=True)), _Op(7, "0040", 3, None)])),
          _F("0030", hf=_hf(1, void=True)),
          _F("0040", hf=_hf(1)),
          _F("0050", thunk=True)]
    p = _Program(fs)
    islenen: list = []

    def isle(program, func, kayit, param_n, donus_isle, kaynak):
        islenen.append((func.adres, param_n, donus_isle, str(kaynak), len(program.islemler)))
        func.hf = _hf(param_n)   # işlemeden sonra decompile işlenen sayıyı görür (kilit)

    monkeypatch.setattr(I, "imzayi_isle", isle)
    r = I.imza_gecisi(p, K.POLITIKA_KANIT, 30, 2)
    birinci = [x for x in islenen if x[4] == 1]
    ikinci = [x for x in islenen if x[4] == 3]
    assert [x[:4] for x in birinci] == [("0010", 2, True, "ANALYSIS"), ("0020", 1, True, "ANALYSIS"),
                                        ("0030", 3, False, "ANALYSIS")]
    assert [x[:3] for x in ikinci] == [("0010", 2, True), ("0020", 1, True), ("0030", 3, False)]
    assert p.islemler == ["bas:GK-AS1: imza isleme 1", "son", "bas:GK-AS1: imza isleme 2", "son"]
    assert r["karar"]["eylem"] == {"genislet": 1, "isle": 2, "islenmez": 2}
    assert r["karar"]["islenmeyen_neden"] == {"thunk": 1, "tutarsiz": 1}
    assert r["isleme_1"]["islenen"] == 3 and r["isleme_1"]["genisletilen"] == 1
    assert (r["isleme_2"]["islenen"], r["isleme_2"]["sayi_degisti"]) == (3, 0)


def test_ikinci_islemede_sayi_degisirse_islenmez(sahte_ghidra, monkeypatch):
    p = _Program([_F("0010", hf=_hf(2))])
    cagri: list = []

    def isle(program, func, kayit, param_n, donus_isle, kaynak):
        cagri.append(param_n)
        func.hf = _hf(param_n + 1)   # geçiş 2 başka sayı görür

    monkeypatch.setattr(I, "imzayi_isle", isle)
    r = I.imza_gecisi(p, K.POLITIKA_HEPSI, 30, 1)
    assert cagri == [2] and r["isleme_2"]["sayi_degisti"] == 1 and r["isleme_2"]["islenen"] == 0


def test_isleme_hatasi_sayilir_gecis_surer(sahte_ghidra, monkeypatch):
    p = _Program([_F("0010", hf=_hf(1)), _F("0020", hf=_hf(1))])

    def isle(program, func, kayit, param_n, donus_isle, kaynak):
        if func.adres == "0010":
            raise ValueError("genişletme: depolama sayısı yetmiyor")

    monkeypatch.setattr(I, "imzayi_isle", isle)
    r = I.imza_gecisi(p, K.POLITIKA_KANIT, 30, 1)
    assert r["isleme_1"]["islenen"] == 1
    assert r["isleme_1"]["hata"] == {"genişletme": 1}
