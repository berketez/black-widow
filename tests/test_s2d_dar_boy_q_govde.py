"""S-2d: dönüş daraltmasında dar boy (D) ve q0'da gövde kanıtı (Q') — ``acik_donus`` = A6 = A5 + D + Q'.

Dört parça: (1) saf yardımcılar (``d_boyu``, ``v0_sinifi``, ``q_govde_boyu``, ``q_govde_karari``); (2) v0
yürüyüşü (S-2b'nin sahte komut / blok modeli) ve v0 yazımı tanıması; (3) ``_q_govde_kaydi`` (sahte Ghidra);
(4) kuralların geçişe bağlanması (S-2c'nin ``sahteler`` düzeni). Gerçek Ghidra ile sınama ölçüm koşularındadır
(``gerikurma/S-2d.md``).
"""
from __future__ import annotations

import sys
import types

import pytest

from karadul.ghidra import imza_isleme as I

from tests.test_gk_as1_imza_isleme import sahte_ghidra  # noqa: F401
from tests.test_s2_donus_daraltma import _CAGRILAR, _GProgram, _ISLEVLER, gecis_sahtesi  # noqa: F401
from tests.test_s2b_donus_yan_etki import _B, _FT, _RET, _Ins, _Ref, _XProgram, _ayar, _islev, blok_modeli  # noqa: F401
from tests.test_s2c_kalan_siniflar import _q0_cagrilari, sahteler  # noqa: F401


# --- (1) saf yardımcılar ---------------------------------------------------------------
def test_d_boyu():
    assert I.d_boyu(4, (I.X0_X,)) == 8 and I.d_boyu(1, [I.X0_X, I.X0_X]) == 8
    assert I.d_boyu(8, (I.X0_X,)) == 8                        # zaten 8: değişmez
    assert I.d_boyu(None, (I.X0_X,)) is None
    for oburu in (I.X0_W, I.X1_CAGRI, I.X1_GIRIS, I.X1_KUYRUK, I.X1_DIS_AKIS, I.X1_SINIR):
        assert I.d_boyu(4, (I.X0_X, oburu)) == 4             # bir yol 64 bit değil: kural yok
    assert I.d_boyu(4, ()) == 4 and I.d_boyu(4, (I.X0_W,)) == 4


@pytest.mark.parametrize("islenen,sinif", [("d0", I.V0_D), (" D0 ", I.V0_D), ("s0", I.V0_S), ("S0", I.V0_S),
                                            ("q0", I.V0_DIGER), ("v0.2D", I.V0_DIGER), ("d1", I.V0_DIGER),
                                            ("h0", I.V0_DIGER), ("", I.V0_DIGER), ("d00", I.V0_DIGER)])
def test_v0_sinifi(islenen, sinif):
    assert I.v0_sinifi(islenen) == sinif


def test_q_govde_boyu():
    assert I.q_govde_boyu((I.V0_D,)) == 8 and I.q_govde_boyu([I.V0_D, I.V0_D]) == 8
    assert I.q_govde_boyu((I.V0_S,)) == 4
    for kotu in ((I.V0_D, I.V0_S), (I.V0_D, I.X1_CAGRI), (I.V0_S, I.X1_GIRIS), (I.V0_DIGER,), (I.X1_KUYRUK,),
                 (I.V0_D, I.X1_DIS_AKIS), ()):
        assert I.q_govde_boyu(kotu) is None


def test_q_govde_karari():
    d, s = (I.V0_D,), (I.V0_S,)
    assert I.q_govde_karari([], d) == (I.NEDEN_CAGIRAN_YOK, None)
    assert I.q_govde_karari([(16, ())], d) == (I.NEDEN_DARALT_Q_GOVDE, 8)              # okuyan yok: yine
    assert I.q_govde_karari([(16, ("0:8",)), (16, ())], d) == (I.NEDEN_DARALT_Q_GOVDE, 8)
    assert I.q_govde_karari([(16, ("0:4",))], s) == (I.NEDEN_DARALT_Q_GOVDE, 4)
    assert I.q_govde_karari([(16, ("0:8",))], s) == (I.NEDEN_Q0_UST_OKUNUYOR, None)     # float'ın ötesi
    assert I.q_govde_karari([(16, ("8:8",))], d) == (I.NEDEN_Q0_UST_OKUNUYOR, None)
    assert I.q_govde_karari([(16, ("tam:COPY",))], d) == (I.NEDEN_Q0_UST_OKUNUYOR, None)   # q0'ın bütünü
    assert I.q_govde_karari([(16, ())], (I.V0_D, I.X1_CAGRI)) == (I.NEDEN_Q0_KANIT_YOK, None)
    assert I.q_govde_karari([(16, ("0:8",))], (I.V0_DIGER,)) == (I.NEDEN_Q0_KANIT_YOK, None)


def test_bayrak_a6():
    # Ana oturumun kararı (S-2d devam): acik_donus = A5 + Q' (A6q); D ayrı değerde (acik_donus_d = A6).
    assert I.donus_kurallari("acik_donus") == I.STACK_CHK_DONUS_A5_KURALLARI | {I.KURAL_Q_GOVDE}
    assert I.KURAL_D not in I.STACK_CHK_DONUS_KURALLARI
    assert I.donus_kurallari("acik_donus_d") == I.STACK_CHK_DONUS_A5_KURALLARI | {I.KURAL_D, I.KURAL_Q_GOVDE}
    assert I.stack_chk_bayragi(_ayar("acik_donus_d")) == "acik_donus_d"
    assert I.stack_chk_kapi_acik("acik_donus_d")
    assert I.donus_kurallari("acik_donus_s2c") == I.STACK_CHK_DONUS_A5_KURALLARI
    with pytest.raises(ValueError, match="bilinmeyen değer"):
        I.stack_chk_bayragi(_ayar("acik_donus_q"))
    assert I.KURAL_Q not in I.STACK_CHK_DONUS_KURALLARI
    assert I.donus_kurallari("acik_donus_olcum:d+q_govde") == {I.KURAL_D, I.KURAL_Q_GOVDE}
    assert I.stack_chk_bayragi(_ayar("acik_donus_s2c")) == "acik_donus_s2c"
    assert I.KURAL_D not in I.X1_KURALLARI and I.KURAL_Q_GOVDE not in I.X1_KURALLARI


# --- (2) v0 yürüyüşü ve v0 yazımı ------------------------------------------------------------
class _Yazmac:
    def __init__(self, ad, taban):
        self.ad, self.taban = ad, taban

    def getName(self):  # noqa: N802
        return self.ad

    def getBaseRegister(self):  # noqa: N802
        return types.SimpleNamespace(getName=lambda: self.taban)


class _VIns(_Ins):
    """Sonuç nesneleri (ad, taban) çiftleri olan sahte komut."""

    def __init__(self, adres, metin, yazmaclar=(), **kw):
        super().__init__(adres, metin, (), **kw)
        self.yazmaclar = yazmaclar

    def getResultObjects(self):  # noqa: N802
        return [_Yazmac(a, t) for a, t in self.yazmaclar] + ["sabit"]


class _YalnizTaban:
    def getName(self):  # noqa: N802
        raise AttributeError("getName")

    def getBaseRegister(self):  # noqa: N802
        return types.SimpleNamespace(getName=lambda: "z0")


def test_v0_yaziyor_mu():
    assert I._v0_yaziyor_mu(_VIns(0, "fmov d0,x8", [("d0", "z0")]))
    assert I._v0_yaziyor_mu(_VIns(0, "ldr s0,[x0]", [("s0", "q0")]))
    assert I._v0_yaziyor_mu(_VIns(0, "ldr q0,[x0]", [("q0", "z0")]))
    assert I._v0_yaziyor_mu(types.SimpleNamespace(getResultObjects=lambda: [_YalnizTaban()]))   # yalnız taban
    assert I._v0_yaziyor_mu(_VIns(0, "x", [("zz", "v0")]))
    assert not I._v0_yaziyor_mu(_VIns(0, "fmov d1,x8", [("d1", "z1")]))
    assert not I._v0_yaziyor_mu(_VIns(0, "mov x0,#0x1", [("x0", "x0")]))
    assert not I._v0_yaziyor_mu(_VIns(0, "str d0,[sp]", []))


def _iki_yol(ikinci, ikinci_yazmac):
    e, p1, p2, r = _B(0, 4), _B(8, 12), _B(16, 16), _B(20, 20)
    p1.kaynaklar, p2.kaynaklar = [_Ref(e, 4)], [_Ref(e, 4)]
    r.kaynaklar = [_Ref(p1, 12), _Ref(p2, 16)]
    komutlar = [_VIns(0, "fcmp d1,#0.0"), _VIns(4, "b.eq 0x10", akis=_FT(atlama=True), hedefler=[16]),
                _VIns(8, "fmov d0,x8", [("d0", "z0")]), _VIns(12, "b 0x14", akis=_FT(atlama=True), hedefler=[20]),
                _VIns(16, ikinci, ikinci_yazmac), _VIns(20, "ret", akis=_RET)]
    return _XProgram(komutlar, [e, p1, p2, r])


def test_v0_son_yazanlar(blok_modeli):
    assert I.v0_son_yazanlar(_iki_yol("ldr d0,[x0, #0x8]", [("d0", "z0")]), _islev(20)) == (I.V0_D,)
    assert I.v0_son_yazanlar(_iki_yol("ldr q0,[x0]", [("q0", "z0")]), _islev(20)) == (I.V0_D, I.V0_DIGER)
    assert I.v0_son_yazanlar(_iki_yol("fcvt s0,d1", [("s0", "z0")]), _islev(20)) == (I.V0_D, I.V0_S)
    # x0'a yazım v0 yazımı değil: yol girişe kadar yürür.
    assert I.v0_son_yazanlar(_iki_yol("mov x0,#0x1", [("x0", "x0")]), _islev(20)) == (I.V0_D, I.X1_GIRIS)
    # v0'dan önce çağrı: dönüş başka işlevden.
    p = _XProgram([_VIns(0, "fmov d0,x1", [("d0", "z0")]),
                   _VIns(4, "bl 0x100", akis=_FT(cagri=True), hedefler=[256]), _VIns(8, "ret", akis=_RET)],
                  [_B(0, 8)])
    assert I.v0_son_yazanlar(p, _islev(8)) == (I.X1_CAGRI,)


# --- (3) _q_govde_kaydi (sahte Ghidra) -------------------------------------------------------
class _Depo:
    def isUnassignedStorage(self):  # noqa: N802
        return False


def test_q_govde_kaydi(monkeypatch):
    dbl, flt = object(), object()
    sorulan = []
    m = types.ModuleType("ghidra.program.model.data")
    m.DataType = object
    m.DoubleDataType = types.SimpleNamespace(dataType=dbl)
    m.FloatDataType = types.SimpleNamespace(dataType=flt)
    for ad in ("ghidra", "ghidra.program", "ghidra.program.model"):
        monkeypatch.setitem(sys.modules, ad, types.ModuleType(ad))
    monkeypatch.setitem(sys.modules, "ghidra.program.model.data", m)
    monkeypatch.setitem(sys.modules, "jpype", types.SimpleNamespace(JArray=lambda t: (lambda xs: list(xs))))
    depo = _Depo()
    model = types.SimpleNamespace(getStorageLocations=lambda p, dizi, b: sorulan.append(dizi[0]) or [depo])
    cspec = types.SimpleNamespace(getCallingConvention=lambda ad: model, getDefaultCallingConvention=lambda: None)
    prog = types.SimpleNamespace(getCompilerSpec=lambda: cspec)
    kayit = I.IslevKaydi(adres="0e", sira=0, atlama=None, model="__cdecl", donus_void=True)
    k8 = I._q_govde_kaydi(prog, kayit, 8)
    assert k8.donus_tipi is dbl and k8.donus_depolama is depo and k8.donus_void is False
    k4 = I._q_govde_kaydi(prog, kayit, 4)
    assert k4.donus_tipi is flt and sorulan == [dbl, flt]
    assert kayit.donus_tipi is None   # kopya
    bos = types.SimpleNamespace(getCallingConvention=lambda ad: None, getDefaultCallingConvention=lambda: None)
    with pytest.raises(ValueError, match="v1_donus"):
        I._q_govde_kaydi(types.SimpleNamespace(getCompilerSpec=lambda: bos), kayit, 8)


# --- (4) kuralların geçişe bağlanması --------------------------------------------------------
@pytest.fixture
def sahteler_d(sahteler, monkeypatch):
    """S-2c'nin sahteleri + v0 yürüyüşü ve ``_q_govde_kaydi``."""
    sahteler.update({"v0": {}, "v0_sorulan": [], "qg": []})

    def v0(program, func):
        sahteler["v0_sorulan"].append(func.getEntryPoint())
        return sahteler["v0"].get(func.getEntryPoint(), (I.X1_GIRIS,))

    def qg(program, kayit, boy):
        sahteler["qg"].append((kayit.adres, boy))
        return kayit

    monkeypatch.setattr(I, "v0_son_yazanlar", v0)
    monkeypatch.setattr(I, "_q_govde_kaydi", qg)
    return sahteler


def _gec(deger):
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar(deger))
    return r, {x["adres"]: x for x in r["islevler"]}


def test_q_govde_okuyan_yokken_double(sahteler_d, monkeypatch):
    _q0_cagrilari(monkeypatch, ())          # çağıran var, okuyan yok (Q burada okuyan_yok derdi)
    sahteler_d["v0"]["0e"] = (I.V0_D,)
    r, liste = _gec("acik_donus_olcum:q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_DARALT_Q_GOVDE and liste["0e"]["boy"] == 8
    assert liste["0e"]["v0"] == [I.V0_D] and liste["0e"]["q0"]
    isl = {a: kr for a, kr, ikinci in sahteler_d["isle"] if not ikinci}
    assert isl["0e"].donus_boy is None and isl["0e"].neden == I.NEDEN_DARALT_Q_GOVDE and isl["0e"].param_n == 1
    assert sahteler_d["qg"] == [("0e", 8), ("0e", 8)] and sahteler_d["q"] == []   # iki işlemede double
    assert r["isleme_1"]["boy"] == {"q_govde_8": 1, "8": 1}
    # Q tek başına: okuyan yok, dokunulmaz; Q' kapalıyken v0'a bakılmaz.
    sahteler_d["v0_sorulan"].clear()
    r, liste = _gec("acik_donus_olcum:q")
    assert liste["0e"]["neden"] == I.NEDEN_OKUYAN_YOK and sahteler_d["v0_sorulan"] == []


def test_q_govde_float_ve_ust_okuma(sahteler_d, monkeypatch):
    _q0_cagrilari(monkeypatch, ("0:4",))
    sahteler_d["v0"]["0e"] = (I.V0_S,)
    r, liste = _gec("acik_donus_olcum:q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_DARALT_Q_GOVDE and liste["0e"]["boy"] == 4
    assert sahteler_d["qg"] == [("0e", 4), ("0e", 4)] and r["isleme_1"]["boy"]["q_govde_4"] == 1
    sahteler_d["qg"].clear()
    _q0_cagrilari(monkeypatch, ("0:8",))     # float kanıtı, çağıran 8 bayt okuyor
    r, liste = _gec("acik_donus_olcum:q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_Q0_UST_OKUNUYOR and liste["0e"]["boy"] is None and sahteler_d["qg"] == []


def test_q_govde_kanit_yok_ve_q_yedegi(sahteler_d, monkeypatch):
    _q0_cagrilari(monkeypatch, ("0:8",))
    sahteler_d["v0"]["0e"] = (I.V0_D, I.X1_CAGRI)
    r, liste = _gec("acik_donus_olcum:q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_Q0_KANIT_YOK and sahteler_d["qg"] == [] and sahteler_d["q"] == []
    # Q da açıksa (ölçüm): Q' tutmayınca Q'nun okuyan kuralı.
    r, liste = _gec("acik_donus_olcum:q+q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_DARALT_Q and sahteler_d["q"] == ["0e", "0e"] and sahteler_d["qg"] == []


def test_q_govde_cagiransiz_dokunmaz(sahteler_d):
    sahteler_d["v0"]["0e"] = (I.V0_D,)       # 0e'nin öntanımda çağıranı yok
    r, liste = _gec("acik_donus_olcum:q_govde")
    assert liste["0e"]["neden"] == I.NEDEN_CAGIRAN_YOK and sahteler_d["qg"] == []


def test_q_govde_w_d_uygulanmaz(sahteler_d, monkeypatch):
    _q0_cagrilari(monkeypatch, ("0:4",))
    sahteler_d["v0"]["0e"] = (I.V0_S,)
    sahteler_d["x0"]["0e"] = (I.X0_X,)
    r, liste = _gec("acik_donus_olcum:q_govde+w+d")
    assert liste["0e"]["boy"] == 4 and "0e" not in sahteler_d["x0_sorulan"] and "x0" not in liste["0e"]


def _okuma_4(monkeypatch, q0_okuma=None):
    cagrilar = {a: list(v) for a, v in _CAGRILAR.items()}
    cagrilar["20"][0] = ("0a", 2, 4, ("tam:INT_ADD",))   # iki çağıran da 4 bayt okuyor → boy 4
    if q0_okuma is not None:
        cagrilar["20"].append(("0e", 1, 16, q0_okuma))   # q0'lı 0e'ye çağrı (``_q0_cagrilari``)
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_CAGRILAR", cagrilar)


def test_d_dar_boyu_8e_cikarir(sahteler_d, monkeypatch):
    _okuma_4(monkeypatch)
    sahteler_d["x0"]["0a"] = (I.X0_X,)
    r, liste = _gec("acik_donus_olcum:d")
    assert liste["0a"]["boy"] == 8 and liste["0a"]["d_once"] == 4 and liste["0a"]["x0"] == [I.X0_X]
    isl = {a: kr for a, kr, ikinci in sahteler_d["isle"] if not ikinci}
    assert isl["0a"].donus_boy == 8
    # Bir yolda çağrı (D-geniş'in sınıfı): katı D dokunmaz.
    sahteler_d["x0"]["0a"] = (I.X1_CAGRI, I.X0_X)
    r, liste = _gec("acik_donus_olcum:d")
    assert liste["0a"]["boy"] == 4 and "d_once" not in liste["0a"]
    # D kapalıyken (yalnız W) 64 bitlik yazım boyu değiştirmez.
    sahteler_d["x0"]["0a"] = (I.X0_X,)
    r, liste = _gec("acik_donus_olcum:w")
    assert liste["0a"]["boy"] == 4


def test_d_w_ile_catismaz(sahteler_d):
    sahteler_d["x1"]["0c"] = (I.X1_SIFIR,)
    sahteler_d["x0"]["0c"] = (I.X0_W,)
    r, liste = _gec("acik_donus_olcum:g+w+d")
    assert liste["0c"]["neden"] == I.NEDEN_DARALT_GOVDE and liste["0c"]["boy"] == 4 and "d_once" not in liste["0c"]
    sahteler_d["x0"]["0c"] = (I.X0_X,)
    r, liste = _gec("acik_donus_olcum:g+d")   # D tek başına x0 yürüyüşünü yapar; 8 kalır
    assert liste["0c"]["boy"] == 8 and liste["0c"]["x0"] == [I.X0_X]


def test_acik_donus_a6(sahteler_d, monkeypatch):
    """A6 (acik_donus_d): A5'in nedenleri + Q' (q0) + D (dar boy); acik_donus (A6q) D'siz."""
    _okuma_4(monkeypatch, q0_okuma=())
    for a in ("0c", "0b", "11", "0f"):
        sahteler_d["x1"][a] = (I.X1_SIFIR,)
    sahteler_d["x0"]["0c"] = (I.X0_W,)
    sahteler_d["x0"]["0a"] = (I.X0_X,)
    sahteler_d["v0"]["0e"] = (I.V0_D,)
    beklenen = {"0a": I.NEDEN_DARALT, "0b": I.NEDEN_UST_YARI_OKUNUYOR, "0c": I.NEDEN_DARALT_GOVDE,
                "0e": I.NEDEN_DARALT_Q_GOVDE, "0f": I.NEDEN_DARALT_TUTARSIZ_KANIT, "11": I.NEDEN_DARALT_OKUYANSIZ}
    r, liste = _gec("acik_donus_d")
    assert {a: liste[a]["neden"] for a in beklenen} == beklenen
    assert liste["0a"]["boy"] == 8 and liste["0a"]["d_once"] == 4
    assert liste["0c"]["boy"] == 4 and liste["0e"]["boy"] == 8
    assert r["kurallar"] == sorted(I.STACK_CHK_DONUS_D_KURALLARI)
    # A6q (acik_donus): aynı nedenler, D yok — 0a 4 bayt kalır.
    r, liste = _gec("acik_donus")
    assert {a: liste[a]["neden"] for a in beklenen} == beklenen
    assert liste["0a"]["boy"] == 4 and "d_once" not in liste["0a"] and liste["0e"]["boy"] == 8
    assert r["kurallar"] == sorted(I.STACK_CHK_DONUS_KURALLARI)
    # A5 (acik_donus_s2c): D ve Q' yok — 0a 4 bayt, 0e dokunulmaz.
    r, liste = _gec("acik_donus_s2c")
    assert liste["0a"]["boy"] == 4 and liste["0e"]["neden"] == I.NEDEN_DEPO_X0X1_DEGIL
