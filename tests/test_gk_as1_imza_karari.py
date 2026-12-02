"""GK-AS1: imza işleme geçişinin karar işlevi (saf; Ghidra'sız)."""
from __future__ import annotations

import importlib.util
import json
import random
from pathlib import Path

import pytest

from karadul.ghidra import imza_karari as K

DEPO = Path(__file__).resolve().parents[1]
GKAS0 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS0"


def _c(hedef: str, n: int, okundu: bool = False) -> K.Cagri:
    return K.Cagri(hedef=hedef, arg_n=n, donus_okundu=okundu)


def _oz(adres: str, n: int | None, *, varargs: bool = False, void: bool = False,
        atlama: str | None = None, cagrilar=()) -> K.IslevOzeti:
    return K.IslevOzeti(adres=adres, param_n=n, varargs=varargs, donus_void=void, atlama=atlama,
                        cagrilar=tuple(cagrilar))


# --- politika ---------------------------------------------------------------
def test_politikalar_ve_olagan():
    # GK-AS2: V1, GK-VA1: V2 yeni seçenek olarak eklendi; öntanım değişmedi.
    assert K.POLITIKALAR == ("hepsi", "kanit", "kanit_v1", "kanit_v2")
    assert K.OLAGAN_POLITIKA == "kanit"


def test_bilinmeyen_politika_hata():
    with pytest.raises(ValueError):
        K.karar_ver(_oz("a", 1), [], "cogunluk")


# --- işlenebilirlik ---------------------------------------------------------
@pytest.mark.parametrize("neden", ["thunk", "dis", "yapistirici_blok", "imza_kaynagi_IMPORTED"])
@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_atlanan_islenmez_nedeniyle(neden, politika):
    k = K.karar_ver(_oz("a", 2, atlama=neden), [_c("a", 2)], politika)
    assert k == K.Karar(K.EYLEM_ISLENMEZ, None, False, neden)


@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_prototipsiz_islenmez(politika):
    k = K.karar_ver(_oz("a", None), [_c("a", 2)], politika)
    assert (k.eylem, k.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DECOMPILE_YOK)


def test_sifir_parametre_prototip_var_islenir():
    # param_n 0 "prototip yok" değildir.
    k = K.karar_ver(_oz("a", 0), [], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n) == (K.EYLEM_ISLE, 0)


# --- hepsi ------------------------------------------------------------------
def test_hepsi_tanimi_isler_cagiranlara_bakmaz():
    k = K.karar_ver(_oz("a", 1), [_c("a", 3), _c("a", 2)], K.POLITIKA_HEPSI)
    assert (k.eylem, k.param_n, k.neden) == (K.EYLEM_ISLE, 1, "hepsi")


# --- kanit (e5) -------------------------------------------------------------
def test_kanit_cagiran_yoksa_isle():
    k = K.karar_ver(_oz("a", 3), [], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n, k.neden) == (K.EYLEM_ISLE, 3, "tanim_yeter")


def test_kanit_tanim_en_buyugu_karsilarsa_isle():
    k = K.karar_ver(_oz("a", 3), [_c("a", 1), _c("a", 3), _c("a", 2)], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n) == (K.EYLEM_ISLE, 3)


def test_kanit_esit_sinirda_isle():
    k = K.karar_ver(_oz("a", 2), [_c("a", 2)], K.POLITIKA_KANIT)
    assert k.eylem == K.EYLEM_ISLE


def test_kanit_cagiranlar_ortaksa_genislet():
    k = K.karar_ver(_oz("a", 1), [_c("a", 3), _c("a", 3)], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n, k.neden) == (K.EYLEM_GENISLET, 3, "cagiranlar_ortak")


def test_kanit_tek_cagiran_fazlaysa_genislet():
    k = K.karar_ver(_oz("a", 0), [_c("a", 2)], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n) == (K.EYLEM_GENISLET, 2)


def test_kanit_cagiranlar_ayrisirsa_islenmez():
    k = K.karar_ver(_oz("a", 1), [_c("a", 3), _c("a", 2)], K.POLITIKA_KANIT)
    assert k == K.Karar(K.EYLEM_ISLENMEZ, None, False, K.NEDEN_TUTARSIZ)


def test_kanit_degisken_argumanli_genisletilmez():
    k = K.karar_ver(_oz("a", 1, varargs=True), [_c("a", 3), _c("a", 3)], K.POLITIKA_KANIT)
    assert (k.eylem, k.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_TUTARSIZ)


def test_kanit_degisken_argumanli_tanim_yeterse_islenir():
    k = K.karar_ver(_oz("a", 2, varargs=True), [_c("a", 1), _c("a", 2)], K.POLITIKA_KANIT)
    assert (k.eylem, k.param_n) == (K.EYLEM_ISLE, 2)


# --- void engeli --------------------------------------------------------------
@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_void_donus_okuyan_varsa_donus_islenmez(politika):
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1), _c("a", 1, okundu=True)], politika)
    assert k.eylem == K.EYLEM_ISLE and k.donus_isle is False


@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_void_donus_okuyan_yoksa_islenir(politika):
    k = K.karar_ver(_oz("a", 1, void=True), [_c("a", 1), _c("a", 1)], politika)
    assert k.donus_isle is True


@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_void_olmayan_donus_okunsa_da_islenir(politika):
    k = K.karar_ver(_oz("a", 1, void=False), [_c("a", 1, okundu=True)], politika)
    assert k.donus_isle is True


def test_void_engeli_genisletmede_de():
    k = K.karar_ver(_oz("a", 0, void=True), [_c("a", 2, okundu=True), _c("a", 2)],
                    K.POLITIKA_KANIT)
    assert (k.eylem, k.donus_isle) == (K.EYLEM_GENISLET, False)


# --- toplu karar, sıra bağımsızlığı, sayım ----------------------------------
def _program():
    return {
        "0010": _oz("0010", 2, cagrilar=[_c("0020", 1), _c("0030", 3), _c("0040", 2)]),
        "0020": _oz("0020", 1, void=True, cagrilar=[_c("0030", 3, okundu=True)]),
        "0030": _oz("0030", 1, void=True),
        "0040": _oz("0040", 1, cagrilar=[_c("0040", 3)]),
        "0050": _oz("0050", 1, atlama="thunk"),
        "0060": _oz("0060", None),
    }


def test_kararlar_kanit_tam_tablo():
    kr = K.kararlar(_program(), K.POLITIKA_KANIT)
    assert kr["0010"] == K.Karar(K.EYLEM_ISLE, 2, True, "tanim_yeter")
    assert kr["0020"] == K.Karar(K.EYLEM_ISLE, 1, True, "tanim_yeter")
    assert kr["0030"] == K.Karar(K.EYLEM_GENISLET, 3, False, "cagiranlar_ortak")
    assert kr["0040"] == K.Karar(K.EYLEM_ISLENMEZ, None, False, K.NEDEN_TUTARSIZ)
    assert kr["0050"].neden == "thunk"
    assert kr["0060"].neden == K.NEDEN_DECOMPILE_YOK


def test_kararlar_hepsi_tam_tablo():
    kr = K.kararlar(_program(), K.POLITIKA_HEPSI)
    assert kr["0030"] == K.Karar(K.EYLEM_ISLE, 1, False, "hepsi")
    assert kr["0040"] == K.Karar(K.EYLEM_ISLE, 1, True, "hepsi")


@pytest.mark.parametrize("politika", K.POLITIKALAR)
def test_kararlar_girdi_sirasindan_bagimsiz(politika):
    p = _program()
    ilk = K.kararlar(p, politika)
    anahtarlar = list(p)
    for tohum in range(5):
        random.Random(tohum).shuffle(anahtarlar)
        karisik = {a: K.IslevOzeti(adres=p[a].adres, param_n=p[a].param_n, varargs=p[a].varargs,
                                   donus_void=p[a].donus_void, atlama=p[a].atlama,
                                   cagrilar=tuple(random.Random(tohum).sample(
                                       list(p[a].cagrilar), len(p[a].cagrilar))))
                   for a in anahtarlar}
        assert K.kararlar(karisik, politika) == ilk
        assert list(K.kararlar(karisik, politika)) == sorted(p)


def test_cagri_haritasi_toplar():
    h = K.cagri_haritasi(_program().values())
    assert sorted(c.arg_n for c in h["0030"]) == [3, 3]
    assert [c.arg_n for c in h["0040"]] == [2, 3]
    assert "0050" not in h


def test_sayim():
    s = K.sayim(K.kararlar(_program(), K.POLITIKA_KANIT))
    assert s["eylem"] == {"genislet": 1, "isle": 2, "islenmez": 3}
    assert s["islenmeyen_neden"] == {"decompile_yok": 1, "thunk": 1, "tutarsiz": 1}
    assert s["void_engeli"] == {"donus_islenmedi": 1}


# --- benzetimin yeniden üretimi (GK-AS1_ON_TASARIM §2.1) ---------------------
def _olc_modulu():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "imza_isleme_olc.py"
    spec = importlib.util.spec_from_file_location("imza_isleme_olc_test", yol)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_benzetim_kucuk_veri():
    # Çağrılan A: tanım doğru (3), çağıranlar eksik saymış (2, 2) → hepsi / kanit düzeltir.
    # Çağrılan B: tanım eksik (1), gerçek 2, çağıranlar 2, 2 → hepsi bozar, kanit genişletir.
    # Çağrılan C: tanım fazla (3), gerçek 2, çağıranlar 2 → hepsi bozar, kanit de (D ≥ max c).
    dogruluk = {
        "satirlar": [
            {"adres": "A", "T": 3, "gercek": 3, "uretim": False},
            {"adres": "B", "T": 1, "gercek": 2, "uretim": False},
            {"adres": "C", "T": 3, "gercek": 2, "uretim": False},
        ],
        "cagri_kayitlari": {"T": [["X", "A", 2, 3], ["Y", "A", 2, 3], ["X", "B", 2, 2],
                                  ["Y", "B", 2, 2], ["X", "C", 2, 2]]},
    }
    ham = {"gecis_1": {"A": {"hf": {"varargs": False}}, "B": {"hf": {"varargs": False}},
                       "C": {"hf": {"varargs": False}}}}
    s = _olc_modulu().benzetim(dogruluk, ham)["politikalar"]
    assert (s["T"]["dogru"], s["T"]["tutarsiz_kalan"]) == (3, 5)
    assert (s["hepsi"]["dogru"], s["hepsi"]["dogru_to_yanlis"], s["hepsi"]["yanlis_to_dogru"]) == (2, 3, 2)
    assert (s["kanit"]["dogru"], s["kanit"]["dogru_to_yanlis"], s["kanit"]["yanlis_to_dogru"],
            s["kanit"]["tutarsiz_kalan"]) == (4, 1, 2, 0)


@pytest.mark.skipif(not (GKAS0 / "ozet" / "dogruluk_tree_kendi.json").exists()
                    or not (GKAS0 / "ham" / "tree_kendi" / "T_I1.json").exists(),
                    reason="GK-AS0 kayıtları yok (koşu kökü silinmiş olabilir)")
def test_benzetim_on_tasarimi_yeniden_uretir():
    d = json.loads((GKAS0 / "ozet" / "dogruluk_tree_kendi.json").read_text(encoding="utf-8"))
    h = json.loads((GKAS0 / "ham" / "tree_kendi" / "T_I1.json").read_text(encoding="utf-8"))
    s = _olc_modulu().benzetim(d, h)["politikalar"]
    ozet = {p: [s[p]["dogru"], s[p]["dogru_to_yanlis"], s[p]["yanlis_to_dogru"], s[p]["tutarsiz_kalan"]]
            for p in ("T", "hepsi", "kanit")}
    assert ozet == {"T": [233, 0, 0, 39], "hepsi": [244, 14, 25, 0], "kanit": [253, 5, 25, 0]}
