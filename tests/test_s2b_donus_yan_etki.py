"""S-2b: dönüş daraltmasının yan etkileri — (P-a) yansız parametre, (P-b) argüman sayısı, (G) gövde kanıtı.

Dört parça: (1) saf yardımcılar (``parametre_sayisi_ortak``, ``govde_kaniti``, ``x1_komut_sinifi``,
``yansiz_boy``); (2) kuralların geçişe bağlanması (S-2'nin geçiş sahtesiyle; ``acik_donus_s2`` = S-2);
(3) ``x1_son_yazanlar``'ın yol yürüyüşü (sahte komut listesi ve temel bloklar); (4) ``_yansiz_kayit``
(sahte ``Undefined``). Gerçek Ghidra ile sınama ölçüm koşularındadır (``gerikurma/S-2b.md``).
"""
from __future__ import annotations

import sys
import types

import pytest

from karadul.ghidra import imza_isleme as I
from karadul.ghidra import imza_karari as K

from tests.test_gk_as1_imza_isleme import sahte_ghidra  # noqa: F401
from tests.test_s2_donus_daraltma import _CAGRILAR, _GProgram, _ISLEVLER, gecis_sahtesi  # noqa: F401


# --- (1) saf yardımcılar -------------------------------------------------------------
def test_parametre_sayisi_ortak():
    assert I.parametre_sayisi_ortak([2, 2], 2)
    assert I.parametre_sayisi_ortak([3], 3)
    assert not I.parametre_sayisi_ortak([3, 4], 8)      # S-2'nin tmux örneği: çağıranlar 3 / 4, işlenen 8
    assert not I.parametre_sayisi_ortak([3, 3], 8)      # hepsi aynı ama işlenecek sayıdan farklı
    assert not I.parametre_sayisi_ortak([2, 3], 2)      # bir çağıran farklı
    assert not I.parametre_sayisi_ortak([], 2)          # çağıran yok: kanıt yok
    assert not I.parametre_sayisi_ortak([2], None)      # parametre kararı yok


def test_govde_kaniti():
    assert I.govde_kaniti((I.X1_SIFIR,))
    assert I.govde_kaniti([I.X1_SIFIR])
    assert not I.govde_kaniti(())
    for oburu in (I.X1_GIRIS, I.X1_CAGRI, I.X1_KUYRUK, I.X1_SINIR, I.X1_RET_YOK, "yazan:mov"):
        assert not I.govde_kaniti((oburu,))
        assert not I.govde_kaniti((I.X1_SIFIR, oburu))


@pytest.mark.parametrize("komut,sinif", [
    ("mov x1,#0x0", I.X1_SIFIR), ("MOV x1, #0x0", I.X1_SIFIR), ("movz x1,#0x0", I.X1_SIFIR),
    ("mov x1,#0x1", "yazan:mov"), ("mov x1,x21", "yazan:mov"), ("ldp x0,x1,[x0]", "yazan:ldp"),
    ("mov w1,#0x0", "yazan:mov"), ("bfm x1,x2,#0x0,#0x7", "yazan:bfm"), ("subs w1,w2,w3", "yazan:subs"),
])
def test_x1_komut_sinifi(komut, sinif):
    assert I.x1_komut_sinifi(komut) == sinif


@pytest.mark.parametrize("boy,beklenen", [(1, 1), (2, 2), (4, 4), (8, 8), (3, 3), (0, None), (16, None),
                                          (12, None), (None, None), (-1, None)])
def test_yansiz_boy(boy, beklenen):
    assert I.yansiz_boy(boy) == beklenen


def test_bayrak_kurallari():
    # S-2c: acik_donus = A5; S-2b'nin A3'ü / A4'ü adlı değerle; ölçüm kümeleri acik_donus_olcum: ile.
    assert I.donus_kurallari("acik_donus") == I.STACK_CHK_DONUS_KURALLARI
    assert I.donus_kurallari("acik_donus_s2b") == {I.KURAL_PB, I.KURAL_G_S2B}
    assert I.donus_kurallari("acik_donus_olcum:pa+pb+g_s2b") == {I.KURAL_PA, I.KURAL_PB, I.KURAL_G_S2B}
    assert I.donus_kurallari("acik_donus_s2") == frozenset()
    assert I.donus_kurallari("acik_donus_olcum:pa") == {I.KURAL_PA}
    assert I.donus_kurallari("acik_donus_olcum:pb") == {I.KURAL_PB}
    assert I.donus_kurallari("acik_donus_olcum:g") == {I.KURAL_G}
    assert I.donus_kurallari("kapali") is None and I.donus_kurallari("acik") is None
    assert "kapali" not in I.STACK_CHK_KAPI_DEGERLERI
    assert set(I.STACK_CHK_KAPI_DEGERLERI) == set(I.STACK_CHK_DEGERLERI) - {"kapali"}


# --- (2) kuralların geçişe bağlanması ----------------------------------------------------
def _ayar(deger):
    return types.SimpleNamespace(analysis=types.SimpleNamespace(stack_chk_imzasi=deger))


@pytest.fixture
def yansiz_sahtesi(monkeypatch):
    cagrilan = []

    def yansiz(kayit, sayac):
        cagrilan.append(kayit.adres)
        sayac["yansiz"] = sayac.get("yansiz", 0) + len(kayit.parametreler)
        return types.SimpleNamespace(**{**vars(kayit), "parametreler": [("y", "YANSIZ", None)] *
                                        len(kayit.parametreler)})

    monkeypatch.setattr(I, "_yansiz_kayit", yansiz)
    return cagrilan


def test_s2_degeri_s2_davranisi(gecis_sahtesi, yansiz_sahtesi):
    """``acik_donus_s2``: kuralsız (S-2'nin ölçülen davranışı); yansız işleme yok, çağıransız dokunulmaz."""
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_s2"))
    assert r["kurallar"] == [] and r["yansiz"] == 0 and "yansiz_param" not in r
    assert r["neden"] == {"cagiran_yok": 1, "daralt": 1, "depo_x0x1_degil": 1,
                          "okuyan_yok": 1, "param_tutarsiz": 1, "ust_yari_okunuyor": 1}
    assert yansiz_sahtesi == []
    assert [a for a, _, _ in gecis_sahtesi["isle"]] == ["0a", "0a"]
    assert all("x1" not in x for x in r["islevler"])


def test_kurallar_bayraktan_okunur(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    monkeypatch.setattr(I, "x1_son_yazanlar", lambda program, func, **kw: (I.X1_GIRIS,))
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_s2b"))
    assert r["kurallar"] == ["g_s2b", "pb"]
    assert yansiz_sahtesi == [] and r["yansiz"] == 0   # A3'te P-a yok
    # Açık ``kurallar`` bayrağı ezer.
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus"), kurallar=frozenset())
    assert r["kurallar"] == []


def test_pb_cagiranlarin_sayisi_esitse_daraltir(gecis_sahtesi, yansiz_sahtesi):
    # 0a: iki çağıran da 2 argüman; parametre kararı 2 → daraltılır.
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:pb"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0a"]["neden"] == I.NEDEN_DARALT and liste["0a"]["boy"] == 8
    assert liste["0a"]["arg_n"] == [2] and liste["0a"]["param_n"] == 2
    assert yansiz_sahtesi == []   # P-b tek başına parametre tipine dokunmaz


def test_pb_farkli_sayida_daraltmaz(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    cagrilar = {k: list(v) for k, v in _CAGRILAR.items()}
    cagrilar["21"][0] = ("0a", 1, 4, ("tam:COPY",))   # bir çağıran 1 argüman geçiriyor (öbürü 2)
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_CAGRILAR", cagrilar)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:pb"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0a"]["neden"] == I.NEDEN_PARAM_SAYISI and liste["0a"]["boy"] is None
    assert liste["0a"]["arg_n"] == [1, 2]
    assert r["neden"][I.NEDEN_PARAM_SAYISI] == 1 and I.NEDEN_DARALT not in r["neden"]
    assert gecis_sahtesi["isle"] == [] and r["isleme_1"]["islenen"] == 0
    # Kural kapalıyken (S-2) aynı girdi daraltılır: işlenen sayı (2) çağıranların en büyüğünü karşılıyor.
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_s2"))
    assert {x["adres"]: x for x in r["islevler"]}["0a"]["neden"] == I.NEDEN_DARALT


def test_pa_iki_islemede_yansiz(gecis_sahtesi, yansiz_sahtesi):
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:pa"))
    assert r["yansiz"] == 1
    assert yansiz_sahtesi == ["0a", "0a"]   # işleme 1 ve işleme 2
    isl = gecis_sahtesi["isle"]
    assert [(a, ikinci) for a, _, ikinci in isl] == [("0a", False), ("0a", True)]
    # İşlenen kayıt yansız kopyadır; karar (dönüş boyu, sayı) S-2'ninkiyle aynı.
    kr = isl[0][1]
    assert (kr.eylem, kr.param_n, kr.donus_isle, kr.donus_boy) == (K.EYLEM_ISLE, 2, True, 8)
    assert r["yansiz_param"] == {"yansiz": 2 + 2}   # işleme 1: geçiş 1'in 2 parametresi + işleme 2: 2


def test_g_cagiransizi_govde_kanitiyla_daraltir(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    kanit = {"0c": (I.X1_SIFIR,), "0a": (I.X1_SIFIR,), "0b": ("yazan:ldp",), "11": (I.X1_SIFIR,),
             "0f": (I.X1_SIFIR,)}
    sorulan = []

    def yazanlar(program, func):
        sorulan.append(func.getEntryPoint())
        return kanit[func.getEntryPoint()]

    monkeypatch.setattr(I, "x1_son_yazanlar", yazanlar)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:g"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0c"]["neden"] == I.NEDEN_DARALT_GOVDE and liste["0c"]["boy"] == I.ALT_YARI_BOY
    assert liste["0c"]["x1"] == [I.X1_SIFIR]
    # Kanıt bütün x0:x1 adaylarında yazılır (q0 deposunda sorulmaz), karar yalnız çağıransızda.
    assert sorted(sorulan) == ["0a", "0b", "0c", "0f", "11"]
    assert "x1" not in liste["0e"]
    assert liste["11"]["neden"] == I.NEDEN_OKUYAN_YOK and liste["0b"]["neden"] == I.NEDEN_UST_YARI_OKUNUYOR
    assert liste["0a"]["neden"] == I.NEDEN_DARALT
    isl = {a: kr for a, kr, ikinci in gecis_sahtesi["isle"] if not ikinci}
    assert isl["0c"].donus_boy == 8 and isl["0c"].neden == I.NEDEN_DARALT_GOVDE
    assert r["isleme_1"]["boy"] == {"8": 2}
    assert yansiz_sahtesi == []


def test_g_kanit_tutmazsa_cagiransiz_dokunulmaz(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    for x1 in [(I.X1_SIFIR, I.X1_GIRIS), ("yazan:mov",), (I.X1_CAGRI,), ()]:
        monkeypatch.setattr(I, "x1_son_yazanlar", lambda program, func, _x=x1: _x)
        r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:g"))
        assert {x["adres"]: x for x in r["islevler"]}["0c"]["neden"] == I.NEDEN_CAGIRAN_YOK


def test_g_kanit_okunamazsa_sinir(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    def patla(program, func):
        raise RuntimeError("sahte")

    monkeypatch.setattr(I, "x1_son_yazanlar", patla)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:g"))
    c = {x["adres"]: x for x in r["islevler"]}["0c"]
    assert c["neden"] == I.NEDEN_CAGIRAN_YOK and c["x1"] == [I.X1_SINIR] and c["x1_hata"] == "RuntimeError"


def test_g_ve_pa_birlikte_govde_daraltilani_yansiz_degil(gecis_sahtesi, yansiz_sahtesi, monkeypatch):
    monkeypatch.setattr(I, "x1_son_yazanlar", lambda program, func: (I.X1_SIFIR,))
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_olcum:pa+pb+g"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0c"]["neden"] == I.NEDEN_DARALT_GOVDE and liste["0a"]["neden"] == I.NEDEN_DARALT
    assert sorted(set(yansiz_sahtesi)) == ["0a"]   # çağıransız 0c'nin parametreleri V1'in tipleriyle


# --- (3) x1_son_yazanlar: sahte komut listesi ve temel bloklar -------------------------
class _FT:
    def __init__(self, cagri=False, son=False, atlama=False, hesap=False):
        self.c, self.s, self.a, self.h = cagri, son, atlama, hesap

    def isCall(self):  # noqa: N802
        return self.c

    def isTerminal(self):  # noqa: N802
        return self.s

    def isJump(self):  # noqa: N802
        return self.a

    def isComputed(self):  # noqa: N802
        return self.h


_DUZ = _FT()


class _Yaz:
    def __init__(self, ad):
        self.ad = ad

    def getBaseRegister(self):  # noqa: N802
        return types.SimpleNamespace(getName=lambda: self.ad)


class _Ins:
    def __init__(self, adres, metin, yazilan=(), akis=_DUZ, hedefler=()):
        self.adres, self.metin, self.yazilan, self.akis, self.hedefler = adres, metin, yazilan, akis, hedefler

    def getAddress(self):  # noqa: N802
        return self.adres

    def getMnemonicString(self):  # noqa: N802
        return self.metin.split()[0]

    def getResultObjects(self):  # noqa: N802
        return [_Yaz(y) for y in self.yazilan] + ["sabit"]

    def getFlowType(self):  # noqa: N802
        return self.akis

    def getFlows(self):  # noqa: N802
        return list(self.hedefler)

    def __str__(self):
        return self.metin


class _Adr(int):
    def equals(self, o):
        return int(self) == int(o)


class _Govde:
    def __init__(self, bas, son):
        self.bas, self.son = bas, son

    def contains(self, a):
        return self.bas <= a <= self.son


class _Listing:
    def __init__(self, komutlar):
        self.k = sorted(komutlar, key=lambda i: i.adres)

    def getInstructions(self, govde, ileri):  # noqa: N802
        return [i for i in self.k if govde.contains(i.adres)]

    def getInstructionBefore(self, a):  # noqa: N802
        onceki = [i for i in self.k if i.adres < a]
        return onceki[-1] if onceki else None

    def getInstructionContaining(self, a):  # noqa: N802
        onceki = [i for i in self.k if i.adres <= a]
        return onceki[-1] if onceki else None


class _Ref:
    def __init__(self, blok, adres, akis=_DUZ):
        self.blok, self.adres, self.akis = blok, adres, akis

    def getSourceBlock(self):  # noqa: N802
        return self.blok

    def getReferent(self):  # noqa: N802
        return self.adres

    def getFlowType(self):  # noqa: N802
        return self.akis


class _B:
    def __init__(self, bas, son):
        self.bas, self.son, self.kaynaklar = _Adr(bas), son, []

    def contains(self, a):
        return self.bas <= a <= self.son

    def getFirstStartAddress(self):  # noqa: N802
        return self.bas

    def getMaxAddress(self):  # noqa: N802
        return self.son + 3

    def getSources(self, mon):  # noqa: N802
        return iter_(self.kaynaklar)


def iter_(liste):
    from tests.test_gk_as1_imza_isleme import _Yineleyici

    return _Yineleyici(list(liste))


class _XProgram:
    def __init__(self, komutlar, bloklar, donmez=()):
        self.listing, self.bloklar, self.donmez = _Listing(komutlar), bloklar, set(donmez)

    def getListing(self):  # noqa: N802
        return self.listing

    def getFunctionManager(self):  # noqa: N802
        donmez = self.donmez

        class _F:
            def __init__(self, a):
                self.a = a

            def isThunk(self):  # noqa: N802
                return False

            def hasNoReturn(self):  # noqa: N802
                return self.a in donmez

        return types.SimpleNamespace(getFunctionAt=lambda a: _F(a))


@pytest.fixture
def blok_modeli(sahte_ghidra):  # noqa: F811
    class _Model:
        def __init__(self, program):
            self.p = program

        def getFirstCodeBlockContaining(self, a, mon):  # noqa: N802
            return next((b for b in self.p.bloklar if b.contains(a)), None)

    sahte_ghidra.setitem(sys.modules, "ghidra.program.model.block",
                         types.SimpleNamespace(BasicBlockModel=_Model))
    sahte_ghidra.setattr(sys.modules["ghidra.util.task"], "TaskMonitor",
                         types.SimpleNamespace(DUMMY=None), raising=False)
    return sahte_ghidra


def _islev(son, giris=0):
    return types.SimpleNamespace(getBody=lambda: _Govde(0, son), getEntryPoint=lambda: _Adr(giris))


_RET = _FT(son=True)


def test_x1_tek_blok(blok_modeli):
    b = _B(0, 8)
    p = _XProgram([_Ins(0, "stp x29,x30,[sp]"), _Ins(4, "mov x1,#0x0", ["x1"]), _Ins(8, "ret", akis=_RET)], [b])
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_SIFIR,)
    p = _XProgram([_Ins(0, "stp x29,x30,[sp]"), _Ins(4, "mov x2,#0x0", ["x2"]), _Ins(8, "ret", akis=_RET)], [b])
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_GIRIS,)   # x1 gelen argüman


def test_x1_iki_yol(blok_modeli):
    """Giriş bloğu iki yola ayrılıyor; kanıt ancak İKİ yolda da ``mov x1,#0x0`` iken tutar."""
    def kur(ikinci_yol):
        e, p1, p2, r = _B(0, 4), _B(8, 12), _B(16, 16), _B(20, 20)
        p1.kaynaklar = [_Ref(e, 4)]
        p2.kaynaklar = [_Ref(e, 4)]
        r.kaynaklar = [_Ref(p1, 12), _Ref(p2, 16)]
        komutlar = [_Ins(0, "cmp x0,#0x0"), _Ins(4, "b.eq 0x10", akis=_FT(atlama=True), hedefler=[16]),
                    _Ins(8, "mov x1,#0x0", ["x1"]), _Ins(12, "b 0x14", akis=_FT(atlama=True), hedefler=[20]),
                    _Ins(16, ikinci_yol, ["x1"]), _Ins(20, "ret", akis=_RET)]
        return _XProgram(komutlar, [e, p1, p2, r])
    assert I.x1_son_yazanlar(kur("mov x1,#0x0"), _islev(20)) == (I.X1_SIFIR,)
    sonuc = I.x1_son_yazanlar(kur("mov x1,x21"), _islev(20))
    assert sonuc == (I.X1_SIFIR, "yazan:mov") and not I.govde_kaniti(sonuc)


def test_x1_once_cagri(blok_modeli):
    b = _B(0, 8)
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "bl 0x100", akis=_FT(cagri=True), hedefler=[256]),
                   _Ins(8, "ret", akis=_RET)], [b])
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_CAGRI,)


def test_x1_kuyruk_cagrisi_ve_donmez(blok_modeli):
    b1, b2 = _B(0, 4), _B(8, 12)
    # Gövde dışına atlama (kuyruk çağrısı) bir dönüş yoludur: kanıt yok.
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "b 0x200", akis=_FT(atlama=True), hedefler=[512]),
                   _Ins(8, "mov x1,#0x0", ["x1"]), _Ins(12, "ret", akis=_RET)], [b1, b2])
    assert I.X1_KUYRUK in I.x1_son_yazanlar(p, _islev(12))
    # Dönmez işleve çağrı (``bl __stack_chk_fail``) dönüş yolu değildir; dönen kuyruk çağrısı yoldur.
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "ret", akis=_RET),
                   _Ins(8, "bl 0x300", akis=_FT(cagri=True, son=True), hedefler=[768])],
                  [_B(0, 4), _B(8, 8)], donmez=[768])
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_SIFIR,)
    p.donmez = set()
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_KUYRUK, I.X1_SIFIR)


def test_x1_ret_yok_ve_sinir(blok_modeli):
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "brk #0x3e8")], [_B(0, 4)])
    assert I.x1_son_yazanlar(p, _islev(4)) == (I.X1_RET_YOK,)
    e, r = _B(0, 4), _B(8, 8)
    r.kaynaklar = [_Ref(e, 4)]
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "nop"), _Ins(8, "ret", akis=_RET)], [e, r])
    assert I.x1_son_yazanlar(p, _islev(8)) == (I.X1_SIFIR,)
    assert I.X1_SINIR in I.x1_son_yazanlar(p, _islev(8), en_cok_blok=0)


def test_x1_dongu_ve_dis_kaynak(blok_modeli):
    """Kendine dönen blok sonsuz döngüye girmez. Giriş dışı bloğa işlev dışından gelen akış (çağrı):
    S-2b'nin eski yürüyüşünde yol sayılmaz; S-2c G'de ``dis_akis`` (kanıtı bozar)."""
    e, d, r = _B(0, 0), _B(4, 8), _B(12, 12)
    d.kaynaklar = [_Ref(e, 0), _Ref(d, 8), _Ref(_B(900, 900), 900, _FT(cagri=True))]
    r.kaynaklar = [_Ref(d, 8)]
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "add x0,x0,#0x1", ["x0"]),
                   _Ins(8, "b.ne 0x4", akis=_FT(atlama=True), hedefler=[4]), _Ins(12, "ret", akis=_RET)],
                  [e, d, r])
    assert I.x1_son_yazanlar(p, _islev(12), tutucu=False) == (I.X1_SIFIR,)
    assert I.x1_son_yazanlar(p, _islev(12)) == (I.X1_DIS_AKIS, I.X1_SIFIR)
    # Dış kaynak yokken iki yürüyüş aynı.
    d.kaynaklar = [_Ref(e, 0), _Ref(d, 8)]
    assert I.x1_son_yazanlar(p, _islev(12)) == (I.X1_SIFIR,)


# --- (4) _yansiz_kayit ------------------------------------------------------------------
class _Tip:
    def __init__(self, ad, boy):
        self.ad, self.boy = ad, boy

    def getLength(self):  # noqa: N802
        return self.boy


def test_yansiz_kayit(sahte_ghidra):  # noqa: F811
    sahte_ghidra.setattr(sys.modules["ghidra.program.model.data"], "Undefined",
                         types.SimpleNamespace(getUndefinedDataType=lambda n: "undefined%d" % n),
                         raising=False)
    k = I.IslevKaydi(adres="0a", sira=0, atlama=None, durum="tamam",
                     parametreler=[("s", _Tip("char *", 8), "x0"), ("n", _Tip("int", 4), "w1"),
                                   ("v", _Tip("struct", 24), "x2")])
    sayac: dict[str, int] = {}
    y = I._yansiz_kayit(k, sayac)
    assert y.parametreler == [("s", "undefined8", "x0"), ("n", "undefined4", "w1"),
                              ("v", k.parametreler[2][1], "x2")]
    assert sayac == {"yansiz": 2, "korunan": 1}
    assert y.adres == "0a" and k.parametreler[0][1].ad == "char *"   # özgün kayıt değişmedi


# --- (5) ek ölçüm değeri acik_donus_p2: P-a2 (işaretçi → ulonglong) + P-b2 (çağıran büyümez) -------------
def test_cagiran_buyumez():
    assert I.cagiran_buyumez([(2, 0), (2, 5)], 2)          # hepsi eşit
    assert I.cagiran_buyumez([(0, 6), (6, 1)], 6)          # eksik geçiren çağıranın kendi 6 parametresi var
    assert not I.cagiran_buyumez([(3, 3), (4, 4)], 8)      # S-2'nin tmux örneği: çağıran 3 → 8 büyürdü
    assert not I.cagiran_buyumez([], 2)
    assert not I.cagiran_buyumez([(2, 2)], None)


def test_p2_degeri_ve_isaretci_tamsayi(gecis_sahtesi, monkeypatch):
    assert I.donus_kurallari("acik_donus_p2") == {I.KURAL_PA2, I.KURAL_PB2, I.KURAL_G_S2B}
    cagrilan = []

    def tamsayi(kayit, sayac):
        cagrilan.append(kayit.adres)
        return kayit

    monkeypatch.setattr(I, "_isaretci_tamsayi_kayit", tamsayi)
    monkeypatch.setattr(I, "_yansiz_kayit", lambda k, s: pytest.fail("P-a2'de P-a çağrılmaz"))
    monkeypatch.setattr(I, "x1_son_yazanlar", lambda program, func, **kw: (I.X1_GIRIS,))
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar("acik_donus_p2"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0a"]["neden"] == I.NEDEN_DARALT
    assert cagrilan == ["0a", "0a"]   # iki işlemede
