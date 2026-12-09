"""S-2c: dönüş daraltmasının kalan sınıfları — G' (tutucu yürüyüş), Q (``q0`` → ``double``), G+ (okuyan yok +
kanıt, x8 dışlaması), W (``w0`` → 4 bayt), Z1 (üst yarı + kanıt), Z2 (tutarsız parametre + kanıt) ve bayrak
(``acik_donus`` = A5, ``acik_donus_olcum:``).

Dört parça: (1) saf yardımcılar; (2) yürüyüşler (S-2b'nin sahte komut / blok modeli); (3) ``depo_q0_mi``,
``x8_girdisi_var_mi``; (4) kuralların geçişe bağlanması (S-2'nin geçiş sahtesi). Gerçek Ghidra ile sınama
ölçüm koşularındadır (``gerikurma/S-2c.md``).
"""
from __future__ import annotations

import sys
import types

import pytest

from karadul.ghidra import imza_isleme as I
from karadul.ghidra import imza_karari as K

from tests.test_gk_as1_imza_isleme import sahte_ghidra  # noqa: F401
from tests.test_s2_donus_daraltma import (  # noqa: F401
    _CAGRILAR, _DProgram, _DVn, _GProgram, _ISLEVLER, _depo, gecis_sahtesi,
)
from tests.test_s2b_donus_yan_etki import (  # noqa: F401
    _B, _FT, _RET, _Ins, _Ref, _XProgram, _ayar, _islev, blok_modeli,
)


# --- (1) saf yardımcılar ---------------------------------------------------------------
@pytest.mark.parametrize("islenen,sinif", [("w0", I.X0_W), (" W0 ", I.X0_W), ("x0", I.X0_X), ("x2", I.X0_X),
                                            ("", I.X0_X), ("w01", I.X0_X)])
def test_x0_genislik_sinifi(islenen, sinif):
    assert I.x0_genislik_sinifi(islenen) == sinif


def test_w_kaniti_ve_boyu():
    assert I.w_kaniti((I.X0_W,)) and I.w_kaniti([I.X0_W, I.X0_W])
    for oburu in (I.X0_X, I.X1_CAGRI, I.X1_GIRIS, I.X1_KUYRUK, I.X1_DIS_AKIS, I.X1_SINIR):
        assert not I.w_kaniti((I.X0_W, oburu))
    assert not I.w_kaniti(())
    assert I.w_boyu(8, 0, (I.X0_W,)) == 4          # okuyan yok (G / G+)
    assert I.w_boyu(8, 4, (I.X0_W,)) == 4          # okunan 4
    assert I.w_boyu(8, 8, (I.X0_W,)) == 8          # okunan 8: W uygulanmaz
    assert I.w_boyu(8, 0, (I.X0_W, I.X0_X)) == 8   # bir yol 64 bit
    assert I.w_boyu(4, 0, (I.X0_W,)) == 4 and I.w_boyu(1, 0, (I.X0_W,)) == 1   # zaten dar: büyütülmez
    assert I.w_boyu(None, 0, (I.X0_W,)) is None


def test_q_karari():
    assert I.q_karari([(16, ("0:8",))]) == (I.NEDEN_DARALT_Q, 8)
    assert I.q_karari([(16, ("0:8",)), (16, ())]) == (I.NEDEN_DARALT_Q, 8)      # biri okumuyor
    assert I.q_karari([(16, ("0:4",))]) == (I.NEDEN_DARALT_Q, 8)                # float okuyan: yine d0
    assert I.q_karari([(16, ("0:8", "8:8"))]) == (I.NEDEN_UST_YARI_OKUNUYOR, None)
    assert I.q_karari([(16, ("tam:COPY",))]) == (I.NEDEN_UST_YARI_OKUNUYOR, None)   # q0'ın bütünü
    assert I.q_karari([(16, ())]) == (I.NEDEN_OKUYAN_YOK, None)
    assert I.q_karari([]) == (I.NEDEN_CAGIRAN_YOK, None)


def test_olcum_degeri_ve_bayrak():
    assert I.donus_kurallari("acik_donus_olcum:q+w") == {I.KURAL_Q, I.KURAL_W}
    for kotu in ("acik_donus_olcum:", "acik_donus_olcum:q+", "acik_donus_olcum:x", "acik_donus_olcum:Q"):
        with pytest.raises(ValueError, match="bilinmeyen kural"):
            I.donus_kurallari(kotu)
        with pytest.raises(ValueError):
            I.stack_chk_bayragi(_ayar(kotu))
    assert I.stack_chk_bayragi(_ayar("acik_donus_olcum:g_arti")) == "acik_donus_olcum:g_arti"
    with pytest.raises(ValueError, match="bilinmeyen değer"):
        I.stack_chk_bayragi(_ayar("acik_donus_hepsi"))   # S-2b'nin kaldırılan ölçüm değeri
    assert I.stack_chk_kapi_acik("acik_donus_olcum:q") and I.stack_chk_kapi_acik("acik")
    assert not I.stack_chk_kapi_acik("kapali")
    # A5 = ön kayıtlı karar tablosunun seçtiği kurallar; A3 / A4 adlı değerle.
    # Karar tablosu (küçük sınama): Q ve Z1 tutmadı, A5'e girmedi. S-2d: A5 ``acik_donus_s2c``'de,
    # ``acik_donus`` = A6 = A5 + D + Q' (``tests/test_s2d_dar_boy_q_govde.py``).
    assert I.donus_kurallari("acik_donus_s2c") == {I.KURAL_PA2, I.KURAL_PB2, I.KURAL_G, I.KURAL_G_ARTI, I.KURAL_W,
                                                   I.KURAL_Z_TUTARSIZ}
    assert I.KURAL_Q not in I.STACK_CHK_DONUS_KURALLARI and I.KURAL_Z_UST not in I.STACK_CHK_DONUS_KURALLARI
    assert I.donus_kurallari("acik_donus_s2b") == {I.KURAL_PB, I.KURAL_G_S2B}
    assert I.donus_kurallari("acik_donus_p2") == {I.KURAL_PA2, I.KURAL_PB2, I.KURAL_G_S2B}
    assert I.KURAL_G_S2B in I.X1_KURALLARI and I.KURAL_Q not in I.X1_KURALLARI


# --- (2) yürüyüşler: G' (tutucu) ve x0 -----------------------------------------------------
def test_g_tutucu_giris_disi_bloga_dis_akis(blok_modeli):
    """Giriş dışı bloğa gövde dışından atlama (``.cold`` parçasından dönüş): G'de ``dis_akis``."""
    e, r = _B(0, 4), _B(8, 12)
    r.kaynaklar = [_Ref(e, 4), _Ref(_B(800, 800), 800, _FT(atlama=True))]   # referent 800 gövde dışı
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "nop"), _Ins(8, "nop"), _Ins(12, "ret", akis=_RET)],
                  [e, r])
    assert I.x1_son_yazanlar(p, _islev(12)) == (I.X1_DIS_AKIS, I.X1_SIFIR)
    assert I.x1_son_yazanlar(p, _islev(12), tutucu=False) == (I.X1_SIFIR,)
    assert not I.govde_kaniti(I.x1_son_yazanlar(p, _islev(12)))
    # Kaynak bloğu okunamayan (None) akış da aynı sınıf.
    r.kaynaklar = [_Ref(e, 4), _Ref(None, 6)]
    assert I.X1_DIS_AKIS in I.x1_son_yazanlar(p, _islev(12))


def test_g_tutucu_kaynaksiz_giris_disi_blok(blok_modeli):
    """Gövde içinde kaynağı olmayan giriş dışı blok (çözülmemiş switch hedefi): G'de ``dis_akis``."""
    e, r = _B(0, 4), _B(8, 12)
    p = _XProgram([_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "ret", akis=_RET), _Ins(8, "nop"),
                   _Ins(12, "ret", akis=_RET)], [e, r])
    assert I.x1_son_yazanlar(p, _islev(12)) == (I.X1_DIS_AKIS, I.X1_SIFIR)
    assert I.x1_son_yazanlar(p, _islev(12), tutucu=False) == (I.X1_SIFIR,)
    # Giriş bloğunun kaynaksızlığı olağandır: sınıf eklenmez.
    p = _XProgram([_Ins(0, "nop"), _Ins(4, "ret", akis=_RET)], [_B(0, 4)])
    assert I.x1_son_yazanlar(p, _islev(4)) == (I.X1_GIRIS,)


def test_g_tutucu_hesaplanan_atlama(blok_modeli):
    """``br xN``: hedefsiz ya da gövde dışı hedefli hesaplanan atlama G'de ``kuyruk``; gövde içi switch değil."""
    def kur(hedefler):
        e, r = _B(0, 8), _B(12, 16)
        r.kaynaklar = [_Ref(e, 8)]
        komutlar = [_Ins(0, "mov x1,#0x0", ["x1"]), _Ins(4, "nop"),
                    _Ins(8, "br x16", akis=_FT(atlama=True, hesap=True), hedefler=hedefler),
                    _Ins(12, "mov x1,#0x0", ["x1"]), _Ins(16, "ret", akis=_RET)]
        return _XProgram(komutlar, [e, r])
    assert I.x1_son_yazanlar(kur([]), _islev(16)) == (I.X1_KUYRUK, I.X1_SIFIR)
    assert I.x1_son_yazanlar(kur([900]), _islev(16)) == (I.X1_KUYRUK, I.X1_SIFIR)
    assert I.x1_son_yazanlar(kur([12]), _islev(16)) == (I.X1_SIFIR,)
    assert I.x1_son_yazanlar(kur([]), _islev(16), tutucu=False) == (I.X1_SIFIR,)


def test_x0_son_yazanlar(blok_modeli):
    def kur(ikinci):
        e, p1, p2, r = _B(0, 4), _B(8, 12), _B(16, 16), _B(20, 20)
        p1.kaynaklar, p2.kaynaklar = [_Ref(e, 4)], [_Ref(e, 4)]
        r.kaynaklar = [_Ref(p1, 12), _Ref(p2, 16)]
        komutlar = [_Ins(0, "cmp x2,#0x0"), _Ins(4, "b.eq 0x10", akis=_FT(atlama=True), hedefler=[16]),
                    _Ins(8, "mov w0,#0x1", ["x0"]), _Ins(12, "b 0x14", akis=_FT(atlama=True), hedefler=[20]),
                    _Ins(16, ikinci, ["x0"]), _Ins(20, "ret", akis=_RET)]
        return _XProgram(komutlar, [e, p1, p2, r])
    assert I.x0_son_yazanlar(kur("mov w0,wzr"), _islev(20)) == (I.X0_W,)
    assert I.x0_son_yazanlar(kur("ldr x0,[sp, #0x8]"), _islev(20)) == (I.X0_W, I.X0_X)
    assert I.x0_son_yazanlar(kur("ldp x2,x0,[sp]"), _islev(20)) == (I.X0_W, I.X0_X)   # ilk işlenen x0/w0 değil
    # x0'dan önce çağrı: dönüş başka işlevden.
    p = _XProgram([_Ins(0, "mov w0,#0x1", ["x0"]), _Ins(4, "bl 0x100", akis=_FT(cagri=True), hedefler=[256]),
                   _Ins(8, "ret", akis=_RET)], [_B(0, 8)])
    assert I.x0_son_yazanlar(p, _islev(8)) == (I.X1_CAGRI,)


# --- (3) depo_q0_mi, x8_girdisi_var_mi -----------------------------------------------------
def test_depo_q0_mi():
    p = _DProgram()
    assert I.depo_q0_mi(p, _depo(_DVn("q0", 16)))
    assert not I.depo_q0_mi(p, _depo(_DVn("q1", 16)))
    assert not I.depo_q0_mi(p, _depo(_DVn("d0", 8)))
    assert not I.depo_q0_mi(p, _depo(_DVn("q0", 8)))
    assert not I.depo_q0_mi(p, _depo(_DVn("q0", 16), _DVn("q1", 16)))
    assert not I.depo_q0_mi(p, _depo(_DVn(None, 16)))
    assert not I.depo_q0_mi(p, _depo(_DVn("x1", 8), _DVn("x0", 8)))
    assert not I.depo_q0_mi(p, object())


class _Gir(_Ins):
    def __init__(self, adres, metin, okunan=(), yazilan=()):
        super().__init__(adres, metin, yazilan)
        self.okunan = okunan

    def getInputObjects(self):  # noqa: N802
        from tests.test_s2b_donus_yan_etki import _Yaz
        return [_Yaz(y) for y in self.okunan] + ["sabit"]


def test_x8_girdisi_var_mi():
    def kos(komutlar):
        return I.x8_girdisi_var_mi(_XProgram(komutlar, []), _islev(100))
    # x8 yazılmadan okunuyor (dolaylı sonuç adresine yazım): var.
    assert kos([_Gir(0, "stp x29,x30,[sp]", ["sp", "x29", "x30"]), _Gir(4, "str x0,[x8]", ["x0", "x8"])])
    # Önce yazılıyor, sonra okunuyor: yok.
    assert not kos([_Gir(0, "mov x8,#0x40", [], ["x8"]), _Gir(4, "str x0,[x8]", ["x0", "x8"])])
    # Hiç dokunulmuyor: yok.
    assert not kos([_Gir(0, "mov w0,#0x0", [], ["x0"]), _Gir(4, "ret")])
    # w8 de x8'in parçası (taban yazmacı x8).
    assert kos([_Gir(0, "str w8,[sp]", ["x8", "sp"])])


# --- (4) kuralların geçişe bağlanması ------------------------------------------------------
@pytest.fixture
def sahteler(gecis_sahtesi, monkeypatch):
    """x1 / x0 / x8 / q0 yardımcıları sahte; çağrılar kaydedilir."""
    k = {"x1": {}, "x0": {}, "x8": {}, "q": [], "x1_kw": [], "x8_sorulan": [], "x0_sorulan": []}

    def x1(program, func, **kw):
        k["x1_kw"].append(kw)
        return k["x1"].get(func.getEntryPoint(), (I.X1_GIRIS,))

    def x0(program, func):
        k["x0_sorulan"].append(func.getEntryPoint())
        return k["x0"].get(func.getEntryPoint(), (I.X0_X,))

    def x8(program, func):
        k["x8_sorulan"].append(func.getEntryPoint())
        return k["x8"].get(func.getEntryPoint(), False)

    def q(program, kayit):
        k["q"].append(kayit.adres)
        return kayit

    monkeypatch.setattr(I, "x1_son_yazanlar", x1)
    monkeypatch.setattr(I, "x0_son_yazanlar", x0)
    monkeypatch.setattr(I, "x8_girdisi_var_mi", x8)
    monkeypatch.setattr(I, "depo_q0_mi", lambda program, depo: depo == "q0:16")
    monkeypatch.setattr(I, "_q_kaydi", q)
    k["isle"] = gecis_sahtesi["isle"]
    return k


def _gec(deger):
    r = I.donus_daraltma_gecisi(_GProgram(sorted(_ISLEVLER)), _ayar(deger))
    return r, {x["adres"]: x for x in r["islevler"]}


def _q0_cagrilari(monkeypatch, okuma):
    cagrilar = {a: list(v) for a, v in _CAGRILAR.items()}
    cagrilar["20"].append(("0e", 1, 16, okuma))
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_CAGRILAR", cagrilar)


def test_q_q0_deposunu_double_isler(sahteler, monkeypatch):
    _q0_cagrilari(monkeypatch, ("0:8",))
    r, liste = _gec("acik_donus_olcum:q")
    assert liste["0e"]["neden"] == I.NEDEN_DARALT_Q and liste["0e"]["boy"] == 8 and liste["0e"]["q0"]
    isl = {a: kr for a, kr, ikinci in sahteler["isle"] if not ikinci}
    assert isl["0e"].donus_boy is None and isl["0e"].neden == I.NEDEN_DARALT_Q and isl["0e"].param_n == 1
    assert sahteler["q"] == ["0e", "0e"]           # iki işlemede double kaydı
    assert r["isleme_1"]["boy"] == {"q": 1, "8": 1}
    # Kural kapalıyken q0 dokunulmaz.
    sahteler["q"].clear()
    r, liste = _gec("acik_donus_olcum:g")
    assert liste["0e"]["neden"] == I.NEDEN_DEPO_X0X1_DEGIL and sahteler["q"] == []


@pytest.mark.parametrize("okuma,neden", [(("0:8", "8:8"), I.NEDEN_UST_YARI_OKUNUYOR),
                                         ((), I.NEDEN_OKUYAN_YOK)])
def test_q_ust_yari_ya_da_okuyan_yoksa_dokunmaz(sahteler, monkeypatch, okuma, neden):
    _q0_cagrilari(monkeypatch, okuma)
    r, liste = _gec("acik_donus_olcum:q")
    assert liste["0e"]["neden"] == neden and liste["0e"]["boy"] is None and sahteler["q"] == []


def test_g_arti_okuyan_yok_kanitla(sahteler):
    sahteler["x1"]["11"] = (I.X1_SIFIR,)
    r, liste = _gec("acik_donus_olcum:g_arti")
    assert liste["11"]["neden"] == I.NEDEN_DARALT_OKUYANSIZ and liste["11"]["boy"] == 8
    assert liste["11"]["x8"] is False and sahteler["x8_sorulan"] == ["11"]
    isl = {a: kr for a, kr, ikinci in sahteler["isle"] if not ikinci}
    assert isl["11"].donus_boy == 8 and isl["11"].param_n == 1
    # x8 girdisi var (dolaylı yapı dönüşü): kesin dışlanır.
    sahteler["x8"]["11"] = True
    r, liste = _gec("acik_donus_olcum:g_arti")
    assert liste["11"]["neden"] == I.NEDEN_OKUYAN_YOK and liste["11"]["x8"] is True
    # Kanıt yok: x8'e bakılmaz, dokunulmaz.
    sahteler["x1"]["11"] = (I.X1_SIFIR, I.X1_KUYRUK)
    sahteler["x8_sorulan"].clear()
    r, liste = _gec("acik_donus_olcum:g_arti")
    assert liste["11"]["neden"] == I.NEDEN_OKUYAN_YOK and sahteler["x8_sorulan"] == []


def test_g_arti_yalniz_okuyan_yok(sahteler):
    """G+ çağıransıza (G'nin işi) ve üst yarıya (Z1) dokunmaz."""
    for a in ("0c", "0b", "11"):
        sahteler["x1"][a] = (I.X1_SIFIR,)
    r, liste = _gec("acik_donus_olcum:g_arti")
    assert liste["0c"]["neden"] == I.NEDEN_CAGIRAN_YOK and liste["0b"]["neden"] == I.NEDEN_UST_YARI_OKUNUYOR
    assert liste["11"]["neden"] == I.NEDEN_DARALT_OKUYANSIZ


def test_z_ust_kanitla(sahteler):
    sahteler["x1"]["0b"] = (I.X1_SIFIR,)
    r, liste = _gec("acik_donus_olcum:z_ust")
    assert liste["0b"]["neden"] == I.NEDEN_DARALT_UST_KANIT and liste["0b"]["boy"] == 8
    sahteler["x1"]["0b"] = ("yazan:ldp",)
    r, liste = _gec("acik_donus_olcum:z_ust")
    assert liste["0b"]["neden"] == I.NEDEN_UST_YARI_OKUNUYOR


def test_z_tutarsiz_kendi_sayisiyla(sahteler):
    # 0f: kendi 1 parametre; çağıranlar 3 (kendi 3 parametre) ve 4 (kendi 2) argüman → tutarsız.
    sahteler["x1"]["0f"] = (I.X1_SIFIR,)
    r, liste = _gec("acik_donus_olcum:z_tutarsiz")
    assert liste["0f"]["neden"] == I.NEDEN_DARALT_TUTARSIZ_KANIT and liste["0f"]["param_n"] == 1
    isl = {a: kr for a, kr, ikinci in sahteler["isle"] if not ikinci}
    assert isl["0f"].param_n == 1 and isl["0f"].donus_boy == 4 and isl["0f"].eylem == K.EYLEM_ISLE
    # Kanıt yok: S-2'deki gibi tutarsız.
    sahteler["x1"]["0f"] = (I.X1_GIRIS,)
    r, liste = _gec("acik_donus_olcum:z_tutarsiz")
    assert liste["0f"]["neden"] == "param_" + K.NEDEN_TUTARSIZ


def test_z_tutarsiz_cagiran_buyurse_daraltmaz(sahteler, monkeypatch):
    # Kendi sayısı 3 olsun: 2 parametreli çağıran (21) 4 geçiriyor (eşit değil, kendi 2 < 3) → büyür.
    islevler = dict(_ISLEVLER)
    islevler["0f"] = (16, True, 3, None)
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_ISLEVLER", islevler)
    cagrilar = {a: list(v) for a, v in _CAGRILAR.items()}
    cagrilar["20"][2] = ("0f", 2, 4, ("tam:COPY",))   # 3 parametreli çağıran 2 geçiriyor
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_CAGRILAR", cagrilar)
    sahteler["x1"]["0f"] = (I.X1_SIFIR,)
    r = I.donus_daraltma_gecisi(_GProgram(sorted(islevler)), _ayar("acik_donus_olcum:z_tutarsiz"))
    liste = {x["adres"]: x for x in r["islevler"]}
    assert liste["0f"]["neden"] == "param_" + K.NEDEN_TUTARSIZ


def test_w_govde_daraltilaninda_4_bayt(sahteler):
    sahteler["x1"]["0c"] = (I.X1_SIFIR,)
    sahteler["x0"]["0c"] = (I.X0_W,)
    sahteler["x0"]["0a"] = (I.X0_W,)   # 0a: okunan 8 → W uygulanmaz
    r, liste = _gec("acik_donus_olcum:g+w")
    assert liste["0c"]["neden"] == I.NEDEN_DARALT_GOVDE and liste["0c"]["boy"] == 4
    assert liste["0c"]["x0"] == [I.X0_W]
    assert liste["0a"]["boy"] == 8 and liste["0a"]["x0"] == [I.X0_W]
    isl = {a: kr for a, kr, ikinci in sahteler["isle"] if not ikinci}
    assert isl["0c"].donus_boy == 4 and isl["0a"].donus_boy == 8
    assert r["isleme_1"]["boy"] == {"4": 1, "8": 1}
    # Bir yol 64 bit: 8 kalır. W kapalıyken x0'a bakılmaz.
    sahteler["x0"]["0c"] = (I.X0_W, I.X0_X)
    r, liste = _gec("acik_donus_olcum:g+w")
    assert liste["0c"]["boy"] == 8
    sahteler["x0_sorulan"].clear()
    r, liste = _gec("acik_donus_olcum:g")
    assert sahteler["x0_sorulan"] == [] and "x0" not in liste["0c"]


def test_w_okuma_4_ise_daraltilanda_4(sahteler, monkeypatch):
    cagrilar = {a: list(v) for a, v in _CAGRILAR.items()}
    cagrilar["20"][0] = ("0a", 2, 4, ("tam:INT_ADD",))   # iki çağıran da 4 bayt okuyor
    monkeypatch.setattr(sys.modules["tests.test_s2_donus_daraltma"], "_CAGRILAR", cagrilar)
    sahteler["x0"]["0a"] = (I.X0_W,)
    r, liste = _gec("acik_donus_olcum:w")
    assert liste["0a"]["boy"] == 4   # daraltma kararı zaten 4; W büyütmez, değiştirmez


def test_g_s2b_eski_yuruyusle_g_yenisiyle(sahteler):
    _gec("acik_donus_s2b")
    assert sahteler["x1_kw"] and all(kw == {"tutucu": False} for kw in sahteler["x1_kw"])
    sahteler["x1_kw"].clear()
    _gec("acik_donus_olcum:g")
    assert sahteler["x1_kw"] and all(kw == {} for kw in sahteler["x1_kw"])


def test_acik_donus_a5_hepsi_birlikte(sahteler, monkeypatch):
    """A5: kurallar birlikte; her neden kendi dalından (çakışma yok)."""
    _q0_cagrilari(monkeypatch, ("0:8",))
    for a in ("0c", "0b", "11", "0f"):
        sahteler["x1"][a] = (I.X1_SIFIR,)
    sahteler["x0"]["0c"] = (I.X0_W,)
    r, liste = _gec("acik_donus_olcum:pa2+pb2+g+q+g_arti+w+z_ust+z_tutarsiz")
    nedenler = {a: liste[a]["neden"] for a in ("0a", "0b", "0c", "0e", "0f", "11")}
    assert nedenler == {"0a": I.NEDEN_DARALT, "0b": I.NEDEN_DARALT_UST_KANIT, "0c": I.NEDEN_DARALT_GOVDE,
                        "0e": I.NEDEN_DARALT_Q, "0f": I.NEDEN_DARALT_TUTARSIZ_KANIT,
                        "11": I.NEDEN_DARALT_OKUYANSIZ}
    assert liste["0c"]["boy"] == 4
    # A5 (S-2d'den beri acik_donus_s2c): Q ve Z1 yok — q0 ve üst yarı dokunulmaz, öbürleri aynı.
    r, liste = _gec("acik_donus_s2c")
    nedenler = {a: liste[a]["neden"] for a in ("0a", "0b", "0c", "0e", "0f", "11")}
    assert nedenler == {"0a": I.NEDEN_DARALT, "0b": I.NEDEN_UST_YARI_OKUNUYOR, "0c": I.NEDEN_DARALT_GOVDE,
                        "0e": I.NEDEN_DEPO_X0X1_DEGIL, "0f": I.NEDEN_DARALT_TUTARSIZ_KANIT,
                        "11": I.NEDEN_DARALT_OKUYANSIZ}
    assert liste["0c"]["boy"] == 4 and r["kurallar"] == sorted(I.STACK_CHK_DONUS_A5_KURALLARI)
