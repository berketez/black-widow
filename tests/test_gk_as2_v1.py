"""GK-AS2 V1: ``void`` engelinde dönüş, çağıranların okuduğu en geniş boyda ``undefined<boy>``.

Karar işlevi saf (Ghidra'sız); köprü tarafı sahte Ghidra modülleriyle.
"""
from __future__ import annotations

import sys
import types

import pytest

from karadul.ghidra import imza_isleme as I
from karadul.ghidra import imza_karari as K

V1 = K.POLITIKA_KANIT_V1


def _oz(adres, n, *, void=False, varargs=False, cagrilar=()):
    return K.IslevOzeti(adres=adres, param_n=n, varargs=varargs, donus_void=void, cagrilar=tuple(cagrilar))


def _c(hedef, n, okundu=False, boy=0):
    return K.Cagri(hedef, n, okundu, boy if okundu else 0)


# --- karar ---------------------------------------------------------------------
def test_v1_okunan_boyda_donus_islenir():
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, 8), _c("a", 1)], V1)
    assert (k.eylem, k.donus_isle, k.donus_boy, k.okuma_farkli) == (K.EYLEM_ISLE, True, 8, False)


def test_v1_en_genis_okuma_secilir_ve_isaretlenir():
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, 4), _c("a", 1, True, 8)], V1)
    assert (k.donus_boy, k.okuma_farkli) == (8, True)
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, 8), _c("a", 1, True, 4)], V1)
    assert (k.donus_boy, k.okuma_farkli) == (8, True)


def test_v1_boy_bilinmiyorsa_engel_kalir():
    k = K.karar_ver(_oz("a", 1, void=True), [K.Cagri("a", 1, True, 0)], V1)
    assert (k.donus_isle, k.donus_boy) == (False, None)


def test_kanit_ayni_girdide_engeli_korur():
    gelen = [_c("a", 1, True, 8)]
    k = K.karar_ver(_oz("a", 1, void=True), gelen, K.POLITIKA_KANIT)
    assert (k.donus_isle, k.donus_boy) == (False, None)


@pytest.mark.parametrize("void,gelen", [
    (False, [_c("a", 1, True, 8)]),     # void değil: geçiş 1'in dönüşü
    (True, [_c("a", 1)]),               # void, okuyan yok: void işlenir
])
def test_v1_engel_yoksa_kanit_ile_ayni(void, gelen):
    kv = K.karar_ver(_oz("a", 1, void=void), gelen, V1)
    kk = K.karar_ver(_oz("a", 1, void=void), gelen, K.POLITIKA_KANIT)
    assert kv == kk and kv.donus_isle is True and kv.donus_boy is None


def test_v1_genisletmede_de_uygulanir():
    k = K.karar_ver(_oz("a", 0, void=True), [_c("a", 2, True, 4), _c("a", 2)], V1)
    assert (k.eylem, k.param_n, k.donus_isle, k.donus_boy) == (K.EYLEM_GENISLET, 2, True, 4)


def test_v1_tutarsiz_islenmez():
    k = K.karar_ver(_oz("a", 0, void=True), [_c("a", 2, True, 8), _c("a", 1)], V1)
    assert k == K.Karar(K.EYLEM_ISLENMEZ, None, False, K.NEDEN_TUTARSIZ)


def test_v1_sayim_ve_kanit_raporu_degismez():
    oz = {"a": _oz("a", 1, void=True), "b": _oz("b", 0, void=True),
          "c": _oz("c", 2, cagrilar=(_c("a", 1, True, 4), _c("a", 1, True, 8), _c("b", 0, True, 4)))}
    s = K.sayim(K.kararlar(oz, V1))
    assert s["void_engeli"] == {"donus_islenmedi": 0, "v1_boyla_islenen": {"4": 1, "8": 1},
                                "v1_okuma_farkli": 1}
    assert K.sayim(K.kararlar(oz, K.POLITIKA_KANIT))["void_engeli"] == {"donus_islenmedi": 2}


def test_v1_bayraktan_okunur():
    cfg = types.SimpleNamespace(analysis=types.SimpleNamespace(imza_isleme="acik",
                                                               imza_isleme_politikasi="kanit_v1"))
    assert I.bayraklari_oku(cfg) == (True, "kanit_v1", False)
    assert K.OLAGAN_POLITIKA == "kanit"


# --- köprü: V1 dönüşü ve yedek yol ---------------------------------------------------
class _Depo:
    def __init__(self, ad, bos=False):
        self.ad, self.bos = ad, bos

    def isUnassignedStorage(self):  # noqa: N802
        return self.bos


@pytest.fixture
def sahte(monkeypatch):
    def mod(ad, **alanlar):
        m = types.ModuleType(ad)
        m.__dict__.update(alanlar)
        monkeypatch.setitem(sys.modules, ad, m)

    for ad in ("ghidra", "ghidra.program", "ghidra.program.model"):
        mod(ad)
    mod("jpype", JArray=lambda tip: (lambda ogeler: list(ogeler)))
    mod("ghidra.program.model.data", DataType=object,
        Undefined=types.SimpleNamespace(getUndefinedDataType=lambda n: f"undefined{n}"))
    mod("ghidra.program.model.listing",
        ReturnParameterImpl=lambda dt, depo, program: ("donus", dt, depo.ad))
    mod("ghidra.program.model.symbol", SourceType=types.SimpleNamespace(ANALYSIS="ANALYSIS"))
    return monkeypatch


class _Model:
    def __init__(self, bos=False):
        self.bos = bos
        self.istenen = []

    def getStorageLocations(self, program, dizi, ek):  # noqa: N802
        self.istenen.append(list(dizi))
        return [_Depo({"undefined8": "x0", "undefined4": "w0"}.get(dizi[0], "?"), self.bos)]


def _program(model):
    cs = types.SimpleNamespace(getCallingConvention=lambda ad: model if ad == "__cdecl" else None,
                               getDefaultCallingConvention=lambda: model)
    return types.SimpleNamespace(getCompilerSpec=lambda: cs)


def test_v1_donusu_cagri_duzeninin_deposuyla(sahte):
    m = _Model()
    assert I.v1_donusu(_program(m), "__cdecl", 4) == ("donus", "undefined4", "w0")
    assert I.v1_donusu(_program(m), None, 8) == ("donus", "undefined8", "x0")   # öntanım düzen
    assert m.istenen == [["undefined4"], ["undefined8"]]


def test_v1_donusu_depo_yoksa_hata(sahte):
    with pytest.raises(ValueError, match="^v1_donus"):
        I.v1_donusu(_program(_Model(bos=True)), "__cdecl", 8)


def test_yedekli_isleme_v1_boyunu_gecirir_ve_depo_yoksa_engeli_geri_koyar(sahte, monkeypatch):
    cagri = []

    def isle(program, func, kayit, param_n, donus_isle, kaynak, donus_boy=None):
        cagri.append((func, param_n, donus_isle, donus_boy))
        if donus_boy and func == "f2":
            raise ValueError("v1_donus: dönüş deposu yok")

    monkeypatch.setattr(I, "imzayi_isle", isle)
    hatalar: dict = {}
    kr = K.Karar(K.EYLEM_ISLE, 1, True, "tanim_yeter", donus_boy=8)
    I._isle_v1_yedekli(None, "f1", None, kr, hatalar)
    I._isle_v1_yedekli(None, "f2", None, kr, hatalar)
    I._isle_v1_yedekli(None, "f3", None, K.Karar(K.EYLEM_ISLE, 2, False, "tanim_yeter"), hatalar)
    assert cagri == [("f1", 1, True, 8), ("f2", 1, True, 8), ("f2", 1, False, None), ("f3", 2, False, None)]
    assert hatalar == {"v1_donus_engel_geri": 1}


def test_yedekli_isleme_baska_hatayi_yutmaz(sahte, monkeypatch):
    def isle(*a, **k):
        raise ValueError("genişletme: depolama sayısı yetmiyor")

    monkeypatch.setattr(I, "imzayi_isle", isle)
    with pytest.raises(ValueError, match="genişletme"):
        I._isle_v1_yedekli(None, "f", None, K.Karar(K.EYLEM_ISLE, 1, True, "x", donus_boy=8), {})


# --- V1'in son biçimi (EV2): geniş okuma engeli, ikinci işlemede tip kilidi ----------------
@pytest.mark.parametrize("boy", [12, 16])
def test_v1_sekiz_bayttan_genis_okumada_engel_kalir(boy):
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, boy)], V1)
    assert (k.donus_isle, k.donus_boy) == (False, None)
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, 8)], V1)
    assert (k.donus_isle, k.donus_boy) == (True, 8)
    assert K.V1_EN_BUYUK_BOY == 8


def test_v1_genis_ve_dar_okumada_en_genis_engeller():
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1, True, 8), _c("a", 1, True, 16)], V1)
    assert (k.donus_isle, k.donus_boy) == (False, None)


class _Tip:
    def __init__(self, n):
        self.n = n

    def getLength(self):  # noqa: N802
        return self.n


def _kayit(tip, void=False):
    k = I.IslevKaydi(adres="1", sira=0, atlama=None)
    k.donus_tipi, k.donus_void = tip, void
    return k


def test_v1_tip_kilidi_mi():
    assert I.v1_tip_kilidi_mi(_kayit(_Tip(8)), 8) is True
    assert I.v1_tip_kilidi_mi(_kayit(_Tip(4)), 8) is False      # boy farklı
    assert I.v1_tip_kilidi_mi(_kayit(_Tip(8), void=True), 8) is False
    assert I.v1_tip_kilidi_mi(_kayit(None), 8) is False
    assert I.v1_tip_kilidi_mi(_kayit(_Tip(8)), None) is False   # V1 işlevi değil


def test_ikinci_islemede_v1_donusu_gecis2_tipiyle(sahte, monkeypatch):
    cagri = []

    def isle(program, func, kayit, param_n, donus_isle, kaynak, donus_boy=None):
        cagri.append((func, donus_isle, donus_boy))

    monkeypatch.setattr(I, "imzayi_isle", isle)
    kr = K.Karar(K.EYLEM_ISLE, 1, True, "tanim_yeter", donus_boy=8)
    sayac: dict = {}
    I._isle_v1_yedekli(None, "f1", _kayit(_Tip(8)), kr, {}, ikinci=True, sayac=sayac)
    I._isle_v1_yedekli(None, "f2", _kayit(_Tip(4)), kr, {}, ikinci=True, sayac=sayac)
    I._isle_v1_yedekli(None, "f3", _kayit(_Tip(8)), kr, {}, ikinci=False, sayac=sayac)
    assert cagri == [("f1", True, None), ("f2", True, 8), ("f3", True, 8)]
    assert sayac == {"v1_tip_kilidi": 1}
