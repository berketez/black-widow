"""S-2: ``stack_chk_imzasi = "acik_donus"`` — 16 baytlık (x0:x1) dönüşün çağıranların okuduğu boya daraltılması.

Dört parça: (1) saf kanıt koşulu (``okunan_ust_sinir``, ``daraltma_karari``); (2) sahte Ghidra ile
okuma toplayıcı (``cagri_okumalari``) ve depo denetimi (``depo_x0x1_mi``); (3) geçişin düzeni
(``donus_daraltma_gecisi``; iç adımlar sahte: karar, parametre kararı, V1 işlemesi, tip kilidi);
(4) köprüye bağlanma (``test_gk_as1_imza_isleme.py``'nin köprü sahtesi). Gerçek Ghidra ile sınama
ölçüm koşularındadır (``gerikurma/S-2.md``).
"""
from __future__ import annotations

import sys
import types

import pytest

from karadul.ghidra import imza_isleme as I
from karadul.ghidra import imza_karari as K

from tests.test_gk_as1_imza_isleme import _kos, _Yineleyici, kopru, sahte_ghidra  # noqa: F401


# --- (1) saf kanıt koşulu ---------------------------------------------------------
@pytest.mark.parametrize("cikis,okuma,sinir", [
    (8, ("tam:INT_ADD",), 8),
    (4, ("tam:COPY",), 4),
    (16, ("0:8",), 8),
    (16, ("0:4",), 4),
    (16, ("8:8",), 16),
    (16, ("0:8", "8:8"), 16),
    (16, ("tam:RETURN",), 16),
    (16, (), 0),
    (0, (), 0),
])
def test_okunan_ust_sinir(cikis, okuma, sinir):
    assert I.okunan_ust_sinir(cikis, okuma) == sinir


def test_kanit_tutunca_okuyanlarin_en_genis_boyu():
    assert I.daraltma_karari(16, True, [(8, ("tam:INT_ADD",))]) == (I.NEDEN_DARALT, 8)
    # Boy seçimi: okuyanların en geniş okuması; okumayan çağıran boyu etkilemez.
    gelen = [(4, ("tam:COPY",)), (16, ("0:8",)), (8, ())]
    assert I.daraltma_karari(16, True, gelen) == (I.NEDEN_DARALT, 8)
    assert I.daraltma_karari(16, True, [(4, ("tam:COPY",)), (0, ())]) == (I.NEDEN_DARALT, 4)
    assert I.daraltma_karari(16, True, [(1, ("tam:INT_ZEXT",))]) == (I.NEDEN_DARALT, 1)


def test_ust_yariyi_okuyan_tek_cagiran_daraltmayi_engeller():
    """Meşru 16 baytlık dönüş (AArch64 yapı dönüşü x0:x1) korunur."""
    for ust in [(16, ("8:8",)), (16, ("tam:RETURN",)), (16, ("0:8", "8:8")), (12, ("tam:COPY",))]:
        gelen = [(8, ("tam:INT_ADD",)), ust]
        assert I.daraltma_karari(16, True, gelen) == (I.NEDEN_UST_YARI_OKUNUYOR, None)


def test_kanitin_oburyarilari():
    assert I.daraltma_karari(8, True, [(8, ("tam:COPY",))]) == (I.NEDEN_GENIS_DEGIL, None)
    assert I.daraltma_karari(None, True, [(8, ("tam:COPY",))]) == (I.NEDEN_GENIS_DEGIL, None)
    assert I.daraltma_karari(16, False, [(8, ("tam:COPY",))]) == (I.NEDEN_DEPO_X0X1_DEGIL, None)
    # Çağıranı olmayan (adresi alınan) işlev: kanıt yok, dokunulmaz.
    assert I.daraltma_karari(16, True, []) == (I.NEDEN_CAGIRAN_YOK, None)
    # Çağıran var, hiçbiri dönüşü okumuyor: boy kanıtı yok, dokunulmaz.
    assert I.daraltma_karari(16, True, [(8, ()), (0, ())]) == (I.NEDEN_OKUYAN_YOK, None)


def test_bayrak_degerleri():
    assert I.STACK_CHK_DONUS_DEGERI == "acik_donus"
    # S-2b: kapıyı ``kapali`` dışındaki her geçerli değer açar (``acik_donus_s2`` = S-2'nin davranışı).
    # S-2d: ``acik_donus_d`` (A5 + Q' + D) ve ``acik_donus_s2c`` (S-2c'nin A5'inin yeniden üretimi) eklendi.
    assert I.STACK_CHK_KAPI_DEGERLERI == ("acik", "acik_donus", "acik_donus_d", "acik_donus_s2c", "acik_donus_s2",
                                          "acik_donus_s2b", "acik_donus_p2")
    # S-2c: ölçüm değerleri de kapıyı açar; kapali açmaz.
    assert I.stack_chk_kapi_acik("acik_donus_olcum:q") and not I.stack_chk_kapi_acik("kapali")
    assert I.DONUS_DARALTMA_RAPORU == "stack_chk_donus.json"
    assert I.DONUS_DARALTMA_RAPORU not in ("imza_isleme.json", "ghidra_imza_isleme.json")


# --- (2) sahte Ghidra: okuma toplayıcı ve depo -------------------------------------
class _Vn:
    def __init__(self, boy, kullanimlar=(), adres=None, sabit=None):
        self._boy, self._k, self._adres, self._sabit = boy, list(kullanimlar), adres, sabit

    def getSize(self):  # noqa: N802
        return self._boy

    def getDescendants(self):  # noqa: N802
        return _Yineleyici(self._k)

    def isAddress(self):  # noqa: N802
        return self._adres is not None

    def getAddress(self):  # noqa: N802
        return self._adres

    def getOffset(self):  # noqa: N802
        return self._sabit


class _Op:
    def __init__(self, kod, girdiler=(), cikis=None):
        self._kod, self._g, self._c = kod, list(girdiler), cikis

    def getOpcode(self):  # noqa: N802
        return self._kod

    def getInput(self, i):  # noqa: N802
        return self._g[i] if i < len(self._g) else None

    def getOutput(self):  # noqa: N802
        return self._c


CALL, SUBPIECE, INT_ADD, RETURN = 7, 63, 19, 10
_ADLAR = {CALL: "CALL", SUBPIECE: "SUBPIECE", INT_ADD: "INT_ADD", RETURN: "RETURN"}


@pytest.fixture
def pcode(sahte_ghidra):  # noqa: F811
    m = types.ModuleType("ghidra.program.model.pcode")
    m.PcodeOp = types.SimpleNamespace(CALL=CALL, SUBPIECE=SUBPIECE, getMnemonic=lambda k: _ADLAR[k])
    sahte_ghidra.setitem(sys.modules, "ghidra.program.model.pcode", m)
    return sahte_ghidra


def _cagri(hedef, cikis):
    return _Op(CALL, [_Vn(8, adres=hedef)], cikis)


def test_cagri_okumalari(pcode):
    alt = _Op(SUBPIECE, [None, _Vn(4, sabit=0)], _Vn(8))
    ust = _Op(SUBPIECE, [None, _Vn(4, sabit=8)], _Vn(8))
    ops = [
        _cagri("00100", _Vn(8, [_Op(INT_ADD)])),           # 8 baytlık çıkışın bütünü
        _cagri("00200", _Vn(16, [alt])),                    # yalnız alt yarı
        _cagri("00300", _Vn(16, [ust, alt])),               # üst yarı da
        _cagri("00400", _Vn(16, [_Op(RETURN)])),            # 16 baytın bütünü (zincir)
        _cagri("00500", None),                              # çıkış yok
        _Op(CALL, [_Vn(8)], None),                          # adres olmayan hedef: atlanır
        _Op(INT_ADD, [_Vn(8, adres="00600")], _Vn(8)),      # CALL değil: atlanır
    ]
    hf = types.SimpleNamespace(getPcodeOps=lambda: _Yineleyici(ops))
    assert I.cagri_okumalari(hf) == [
        ("00100", 8, ("tam:INT_ADD",)), ("00200", 16, ("0:8",)), ("00300", 16, ("0:8", "8:8")),
        ("00400", 16, ("tam:RETURN",)), ("00500", 0, ())]
    sinir = {h: I.okunan_ust_sinir(b, o) for h, b, o in I.cagri_okumalari(hf)}
    assert sinir == {"00100": 8, "00200": 8, "00300": 16, "00400": 16, "00500": 0}


class _DVn:
    def __init__(self, yazmac, boy):
        self.yazmac, self.boy = yazmac, boy

    def isRegister(self):  # noqa: N802
        return self.yazmac is not None

    def getSize(self):  # noqa: N802
        return self.boy

    def getAddress(self):  # noqa: N802
        return self.yazmac


class _DProgram:
    def getRegister(self, adres, boy):  # noqa: N802
        return types.SimpleNamespace(getName=lambda: adres)


def _depo(*vns):
    return types.SimpleNamespace(getVarnodes=lambda: list(vns))


def test_depo_x0x1_mi():
    p = _DProgram()
    assert I.depo_x0x1_mi(p, _depo(_DVn("x1", 8), _DVn("x0", 8)))
    assert I.depo_x0x1_mi(p, _depo(_DVn("x0", 8), _DVn("x1", 8)))
    assert not I.depo_x0x1_mi(p, _depo(_DVn("x0", 8)))                    # tek yazmaç
    assert not I.depo_x0x1_mi(p, _depo(_DVn("q0", 16)))                   # SIMD (double / yapı)
    assert not I.depo_x0x1_mi(p, _depo(_DVn("x2", 8), _DVn("x0", 8)))     # başka yazmaç
    assert not I.depo_x0x1_mi(p, _depo(_DVn("w1", 4), _DVn("x0", 8)))     # boy 8 değil
    assert not I.depo_x0x1_mi(p, _depo(_DVn("x1", 4), _DVn("x0", 8)))     # x1'in yalnız 4 baytı
    assert not I.depo_x0x1_mi(p, _depo(_DVn(None, 8), _DVn("x0", 8)))     # yığın
    assert not I.depo_x0x1_mi(p, object())                                 # okunamayan depo


# --- (3) geçişin düzeni ------------------------------------------------------------
class _Tip:
    def __init__(self, boy):
        self.boy = boy

    def getLength(self):  # noqa: N802
        return self.boy


class _GF:
    def __init__(self, adres):
        self.adres = adres

    def getEntryPoint(self):  # noqa: N802
        return self.adres


class _GProgram:
    def __init__(self, adresler):
        self.fs = [_GF(a) for a in adresler]
        self.islemler = []

    def getFunctionManager(self):  # noqa: N802
        return types.SimpleNamespace(getFunctions=lambda ileri: _Yineleyici(self.fs))

    def startTransaction(self, ad):  # noqa: N802
        self.islemler.append(ad)
        return len(self.islemler)

    def endTransaction(self, tx, ok):  # noqa: N802
        pass


#: adres → (dönüş boyu, x0:x1 mi, parametre sayısı, atlama)
_ISLEVLER = {
    "0a": (16, True, 2, None),          # daraltılır (okuyan 8 bayt)
    "0b": (16, True, 1, None),          # üst yarı okunuyor: korunur
    "0c": (16, True, 1, None),          # çağıranı yok
    "0d": (8, True, 1, None),           # aday değil
    "0e": (16, False, 1, None),         # depo x0:x1 değil (q0)
    "0f": (16, True, 1, None),          # okuyan 4 bayt ama parametre kanıtı tutarsız
    "10": (16, True, 0, "thunk"),       # işlenmez
    "11": (16, True, 1, None),          # çağıran var, okuyan yok
    "12": (16, True, 1, "imza_kaynagi_USER_DEFINED"),   # decompile edilir ama işlenmez
    "20": (8, True, 3, None),           # çağıran
    "21": (8, True, 2, None),           # çağıran
}
#: çağıran → [(hedef, argüman sayısı, çıkış boyu, okumalar)]
_CAGRILAR = {
    "20": [("0a", 2, 8, ("tam:INT_ADD",)), ("0b", 1, 16, ("8:8",)), ("0f", 3, 4, ("tam:COPY",)),
           ("11", 1, 8, ())],
    "21": [("0a", 2, 4, ("tam:COPY",)), ("0f", 4, 4, ("tam:COPY",)), ("0b", 1, 8, ("tam:COPY",)),
           ("12", 1, 8, ("tam:COPY",))],
}


@pytest.fixture
def gecis_sahtesi(monkeypatch):
    kayit = {"isle": [], "gecis": []}

    def atla(program, f):
        return _ISLEVLER[f.getEntryPoint()][3]

    def gecis_1(program, kayitlar, funcs, sure, is_parcacigi):
        okumalar, x0x1 = {}, {}
        for k in kayitlar:
            boy, xx, pn, _ = _ISLEVLER[k.adres]
            k.durum, k.donus_tipi, k.donus_void = "tamam", _Tip(boy), False
            k.parametreler = [("param_%d" % i, None, None) for i in range(pn)]
            k.donus_depolama = "x1:8,x0:8" if xx else "q0:16"
            cs = _CAGRILAR.get(k.adres, [])
            k.cagrilar = tuple(K.Cagri(h, n, bool(o), b if o else 0) for h, n, b, o in cs)
            okumalar[k.adres] = [(h, b, o) for h, _, b, o in cs]
            x0x1[k.adres] = xx
        return okumalar, x0x1, {"durum": {"tamam": len(kayitlar)}}

    def gecis(program, kayitlar, funcs, sure, is_parcacigi, cagrilar_da, paralel=True):
        kayit["gecis"].append(([k.adres for k in kayitlar], cagrilar_da))
        for k in kayitlar:
            k.durum = "tamam"
            k.parametreler = [("p", None, None)] * _ISLEVLER[k.adres][2]
        return {"durum": {"tamam": len(kayitlar)}}

    def isle(program, func, k, kr, hatalar, ikinci=False, sayac=None):
        kayit["isle"].append((k.adres, kr, ikinci))
        if ikinci and sayac is not None:
            sayac["v1_tip_kilidi"] = sayac.get("v1_tip_kilidi", 0) + 1

    monkeypatch.setattr(I, "atlama_nedeni", atla)
    monkeypatch.setattr(I, "_daraltma_gecis_1", gecis_1)
    monkeypatch.setattr(I, "gecis", gecis)
    monkeypatch.setattr(I, "_isle_v1_yedekli", isle)
    return kayit


def test_gecis_yalniz_kanitli_isleve_dokunur(gecis_sahtesi):
    program = _GProgram(sorted(_ISLEVLER))
    r = I.donus_daraltma_gecisi(program, types.SimpleNamespace())
    assert r["sema"] == I.DONUS_DARALTMA_SEMA and r["durum"] == "calisti"
    assert r["aday_16"] == 6   # 0a 0b 0c 0e 0f 11 (0d 8 bayt; 10 thunk; 12 imza kaynağı yüksek)
    assert r["neden"] == {"cagiran_yok": 1, "daralt": 1, "depo_x0x1_degil": 1,
                          "okuyan_yok": 1, "param_tutarsiz": 1, "ust_yari_okunuyor": 1}
    isl = gecis_sahtesi["isle"]
    assert [(a, ikinci) for a, _, ikinci in isl] == [("0a", False), ("0a", True)]
    kr = isl[0][1]
    # V1 düzeni: dönüş işlenir, boy okuyanların en genişi (8 ve 4 → 8), parametreler kanıtla (2).
    assert (kr.eylem, kr.param_n, kr.donus_isle, kr.donus_boy) == (K.EYLEM_ISLE, 2, True, 8)
    assert r["isleme_1"]["islenen"] == 1 and r["isleme_1"]["boy"] == {"8": 1}
    assert r["isleme_2"]["islenen"] == 1 and r["isleme_2"]["v1_tip_kilidi"] == 1
    # Geçiş 2 yalnız daraltılanlar; çağrılar toplanmaz.
    assert gecis_sahtesi["gecis"] == [(["0a"], False)]
    assert program.islemler == ["S-2: donus daraltma 1", "S-2: donus daraltma 2"]
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0a"]["boy"] == 8 and liste["0a"]["okuyan"] == 2 and liste["0a"]["cagri"] == 2
    assert liste["0b"]["boy"] is None and liste["0c"]["cagri"] == 0


def test_gecis_2_sayi_degisince_islenmez(gecis_sahtesi, monkeypatch):
    def gecis(program, kayitlar, funcs, sure, is_parcacigi, cagrilar_da, paralel=True):
        for k in kayitlar:
            k.durum, k.parametreler = "tamam", [("p", None, None)] * 5
        return {}

    monkeypatch.setattr(I, "gecis", gecis)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), types.SimpleNamespace())
    assert r["isleme_1"]["islenen"] == 1
    assert r["isleme_2"]["islenen"] == 0 and r["isleme_2"]["sayi_degisti"] == 1
    assert [ikinci for _, _, ikinci in gecis_sahtesi["isle"]] == [False]


def test_isleme_hatasi_sayilir_gecis_surer(gecis_sahtesi, monkeypatch):
    def patla(program, func, k, kr, hatalar, ikinci=False, sayac=None):
        raise RuntimeError("sahte")

    monkeypatch.setattr(I, "_isle_v1_yedekli", patla)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), types.SimpleNamespace())
    assert r["isleme_1"]["islenen"] == 0 and r["isleme_1"]["hata"] == {"RuntimeError": 1}
    assert r["isleme_2"]["islenen"] == 0


# --- (4) köprüye bağlanma ------------------------------------------------------------
@pytest.fixture
def kapi(kopru, monkeypatch):  # noqa: F811 — pytest fikstürü
    gh, kayit = kopru

    def dar(program, install):
        kayit["sira"].append("stack_chk")
        return {"sema": I.STACK_CHK_SEMA, "durum": "calisti", "sayac": {"uygulanan": 1}}

    def daralt(program, config):
        kayit["sira"].append("donus_daraltma")
        return {"sema": I.DONUS_DARALTMA_SEMA, "durum": "calisti", "isleme_1": {"islenen": 3}}

    monkeypatch.setattr(I, "stack_chk_imzasini_uygula", dar)
    monkeypatch.setattr(I, "donus_daraltma_gecisi", daralt)
    return gh, kayit


@pytest.mark.parametrize("deger,kapi_acik,daraltma", [
    ("acik_donus", True, True), ("acik", True, False), ("kapali", False, False),
    ("acik_donus_s2", True, True), ("acik_donus_olcum:pa", True, True), ("acik_donus_olcum:g", True, True),
    ("acik_donus_s2b", True, True), ("acik_donus_p2", True, True), ("acik_donus_s2c", True, True),
    ("acik_donus_d", True, True),
    ("acik_donus_olcum:d+q_govde", True, True),
])
def test_bayrak_degeri(kapi, tmp_path, deger, kapi_acik, daraltma):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = deger
    sonuc = _kos(gh, tmp_path)
    assert ("stack_chk" in kayit["sira"]) is kapi_acik
    assert ("donus_daraltma" in kayit["sira"]) is daraltma
    assert (I.DONUS_DARALTMA_RAPORU in kayit["kaydedilen"]) is daraltma
    assert "fatal" not in sonuc["step_errors"]


@pytest.mark.parametrize("deger", ["ACIK_DONUS", "acik_donus ", "donus", "acik_donus_x", "", True])
def test_bilinmeyen_bayrak_degeri_acik_hata(kapi, tmp_path, deger):
    """S-2b hüküm 7: bilinmeyen değer sessizce ``kapali`` sayılmaz; analiz açık hatayla durur."""
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = deger
    sonuc = _kos(gh, tmp_path)
    assert "analysis.stack_chk_imzasi bilinmeyen değer" in sonuc["step_errors"]["fatal"]
    assert "stack_chk" not in kayit["sira"] and "donus_daraltma" not in kayit["sira"]
    assert "analiz" not in kayit["sira"] and "decompile" not in kayit["sira"]


def test_alan_gercekten_yoksa_daraltma_yok(kapi, tmp_path):
    gh, kayit = kapi
    analiz = gh.config.analysis
    gh.config.analysis = types.SimpleNamespace(
        **{k: v for k, v in vars(analiz).items() if k != "stack_chk_imzasi"})
    _kos(gh, tmp_path)
    assert "stack_chk" not in kayit["sira"] and "donus_daraltma" not in kayit["sira"]
    assert I.DONUS_DARALTMA_RAPORU not in kayit["kaydedilen"]


def test_acik_donus_sirasi_ve_rapor_ayri_dosyada(kapi, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik_donus"
    sonuc = _kos(gh, tmp_path)
    s = kayit["sira"]
    assert s.index("stack_chk") < s.index("analiz") < s.index("donus_daraltma") < s.index("functions")
    assert s.index("donus_daraltma") < s.index("decompile")
    assert kayit["kaydedilen"][I.DONUS_DARALTMA_RAPORU]["durum"] == "calisti"
    assert kayit["kaydedilen"][I.STACK_CHK_RAPORU]["durum"] == "calisti"
    # GK-AD1 tuzağı: imza işleme raporu yazılmaz (c_namer'da imza işleme kipini açardı).
    assert "imza_isleme.json" not in kayit["kaydedilen"]
    assert "imza_isleme" not in sonuc["scripts_output"]


@pytest.mark.parametrize("alan", ["imza_isleme", "imza_tablosu_ghidra"])
def test_imza_isleme_ya_da_tablo_acikken_atlanir(kapi, tmp_path, alan):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik_donus"
    setattr(gh.config.analysis, alan, "acik" if alan == "imza_isleme" else True)
    _kos(gh, tmp_path)
    assert "donus_daraltma" not in kayit["sira"]
    rapor = kayit["kaydedilen"][I.DONUS_DARALTMA_RAPORU]
    assert rapor["durum"] == "atlandi" and rapor["sema"] == I.DONUS_DARALTMA_SEMA


def test_daraltma_duserse_hata_kaydi_analiz_surer(kapi, monkeypatch, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik_donus"

    def patla(program, config):
        raise RuntimeError("sahte")

    monkeypatch.setattr(I, "donus_daraltma_gecisi", patla)
    sonuc = _kos(gh, tmp_path)
    assert "RuntimeError: sahte" in sonuc["step_errors"]["stack_chk_donus"]
    assert "functions" in kayit["sira"] and "decompile" in kayit["sira"]
    assert I.DONUS_DARALTMA_RAPORU not in kayit["kaydedilen"]
    assert "stack_chk" in kayit["sira"]   # S-1'in kapısı yine uygulandı
