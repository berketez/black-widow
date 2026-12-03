"""GK-AD2: ``scripts/arge/gerikurma/ad_uzlasma_olc.py`` saf işlevleri (uzlaşma, Wilson, program ayrımı,
Mach-O yığın dönüşümü, ek koşullar, hüküm tablosu)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

DEPO = Path(__file__).resolve().parents[1]
_YOL = DEPO / "scripts" / "arge" / "gerikurma" / "ad_uzlasma_olc.py"


@pytest.fixture(scope="module")
def U():
    spec = importlib.util.spec_from_file_location("ad_uzlasma_olc_test", _YOL)
    m = importlib.util.module_from_spec(spec)
    sys.modules["ad_uzlasma_olc_test"] = m
    spec.loader.exec_module(m)
    return m


def _gevsek(a, adlar):
    """Sınama ölçütü: ortak 3 harfli önek (gerçek ölçüt ``match_lenient``; burada yalnız düzenek)."""
    return any(a[:3] == b[:3] for b in adlar)


# ------------------------------------------------------------------ program ve Wilson
def test_program_adi_coreutils_tek_program(U):
    assert U.program_adi("debian/coreutils/cat") == "coreutils"
    assert U.program_adi("debian/coreutils/sort") == "coreutils"
    assert U.program_adi("debian/tree/tree") == "tree"
    assert U.program_adi("mac/redis-server") == "redis-server"


def test_wilson_alt_bos_ve_tam(U):
    assert U.wilson_alt(0, 0) is None
    assert U.wilson_alt(10, 10) == pytest.approx(0.7225, abs=1e-4)
    assert U.wilson_alt(0, 10) == 0.0
    # eşik: 0,909'u geçmek için tam isabette en az 39 örnek gerekir
    assert U.wilson_alt(38, 38) < U.AD_ESIGI <= U.wilson_alt(39, 39)


def test_olcut_ad_bagi_olcten(U):
    gevsek, tam = U.AB.ad_olcutleri()
    import function_f1
    import ad_bicimi
    assert gevsek is function_f1.match_lenient
    assert tam is ad_bicimi.harf_tam


# ------------------------------------------------------------------ aday listesi
def test_aday_listesi_ham_ad_ve_strateji_tekil(U):
    rec = {"strategy": "local_var", "new_name": "buf_2", "proposed_name": "buf", "confidence": 0.6,
           "n_candidates": 4,
           "runners_up": [{"strategy": "dataflow", "new_name": "data", "confidence": 0.5},
                          {"strategy": "local_var", "new_name": "ptr", "confidence": 0.4},
                          {"strategy": "type_based", "new_name": "p", "confidence": 0.3}]}
    assert U.aday_listesi(rec) == [("local_var", "buf", 0.6), ("dataflow", "data", 0.5),
                                   ("type_based", "p", 0.3)]
    assert not U.kesik_mi(rec)


def test_kesik_mi(U):
    rec = {"strategy": "a", "new_name": "x", "n_candidates": 5,
           "runners_up": [{"strategy": "b", "new_name": "y"}] * 3}
    assert U.kesik_mi(rec)
    rec["n_candidates"] = 4
    assert not U.kesik_mi(rec)


# ------------------------------------------------------------------ uzlaşma
def test_uzlasma_ayni_ad_once(U):
    a = [("api_param", "size", 0.7), ("body_param", "sizer", 0.6), ("dataflow", "size", 0.5)]
    # aynı ad (api_param, dataflow) aynı rolden (size ~ sizer) önce gelir
    assert U.uzlasma(a, _gevsek) == ("ayni_ad", ("api_param", "dataflow"), "size")


def test_uzlasma_ayni_rol(U):
    a = [("api_param", "length", 0.7), ("body_param", "lenx", 0.6)]
    assert U.uzlasma(a, _gevsek) == ("ayni_rol", ("api_param", "body_param"), "length")


def test_uzlasma_celiski_ve_tek(U):
    a = [("api_param", "size", 0.7), ("body_param", "buf", 0.6)]
    assert U.uzlasma(a, _gevsek) == ("celiski", ("api_param", "body_param"), "size")
    assert U.uzlasma([("local_var", "i", 0.4)], _gevsek) == ("tek", ("local_var",), "i")
    assert U.uzlasma([], _gevsek) == ("tek", (), None)


def test_uzlasma_ilk_eslesmeyen_aday_atlanir(U):
    # en güvenli adayın eşi yok; ikinci ve üçüncü aynı ad: uzlaşılan ad onların adı
    a = [("api_param", "fd", 0.9), ("body_param", "count", 0.6), ("dataflow", "count", 0.5)]
    assert U.uzlasma(a, _gevsek) == ("ayni_ad", ("body_param", "dataflow"), "count")


def test_ayni_rol_esit_ad_degil(U):
    assert not U.ayni_rol("size", "size", _gevsek)
    assert U.ayni_rol("size", "sizer", _gevsek)
    # bir yön yeter
    assert U.ayni_rol("abcd", "xyz", lambda a, b: a == "xyz")


def test_bilesim_etiketi(U):
    assert U.bilesim_etiketi("ayni_ad", ("a", "b")) == "ayni_ad:a+b"


# ------------------------------------------------------------------ Mach-O yığın dönüşümü
def test_cerceve_tabani(U):
    assert U.cerceve_tabani("DW_OP_reg29 W29)") == "x29"
    assert U.cerceve_tabani("DW_OP_reg31 WSP)") == "sp"
    assert U.cerceve_tabani(None) is None
    assert U.cerceve_tabani("DW_OP_call_frame_cfa)") is None


def test_dwarf5_adres_duzelt(U):
    s = "  DW_AT_low_pc [DW_FORM_addrx]\t(indexed (00000001) address = 0x0000000100000804)"
    assert U.dwarf5_adres_duzelt(s) == "  DW_AT_low_pc [DW_FORM_addrx]\t(0x0000000100000804)"
    d = U.AB.dwarf_metin_ayristir(
        "0x0000000b: DW_TAG_compile_unit\n"
        "0x00000020:   DW_TAG_subprogram\n"
        "                DW_AT_low_pc [DW_FORM_addrx]\t(indexed (00000000) address = 0x0000000100000800)\n"
        "                DW_AT_name [DW_FORM_strx]\t(indexed (00000005) string = \"f\")\n")
    d = {k: v for k, v in d.items()}
    assert U.AB.dwarf_islevleri(d, None, {}) == {}            # düzeltmesiz low_pc okunmuyor
    d2 = U.AB.dwarf_metin_ayristir(U.dwarf5_adres_duzelt(
        "0x0000000b: DW_TAG_compile_unit\n"
        "0x00000020:   DW_TAG_subprogram\n"
        "                DW_AT_low_pc [DW_FORM_addrx]\t(indexed (00000000) address = 0x0000000100000800)\n"
        "                DW_AT_name [DW_FORM_strx]\t(indexed (00000005) string = \"f\")\n"))
    assert list(U.AB.dwarf_islevleri(d2, None, {})) == [0x100000800]


def test_macho_yigin_donustur(U):
    p = {"giris": ("stack", 8), "yerler": {("stack", 8), ("x", 0)}}
    y = {"giris": None, "yerler": {("stack", -24)}}
    z = {"giris": ("stack", -8), "yerler": {("stack", -8), ("v", 1)}}
    islevler = {0x1000: {"params": [p], "hepsi": [p, y]}, 0x2000: {"params": [], "hepsi": [z]}}
    U.macho_yigin_donustur(islevler, {0x1000: "x29", 0x2000: "sp"})
    assert p["giris"] == ("stack", -8)
    assert p["yerler"] == {("stack", -8), ("x", 0)}
    assert islevler[0x1000]["params"][0] is p          # aynı nesne, bir kez dönüştürüldü
    assert y["yerler"] == {("stack", -40)}
    assert z["giris"] is None and z["yerler"] == {("v", 1)}


# ------------------------------------------------------------------ ek koşullar
def test_tum_cagrilar_hepsi_ve_tam_arguman(U):
    g = "x = f(param_1, 2);\nmemcpy(a, param_1, n);\ng(param_1 + 1);\nh(k(param_1));\n"
    assert U.tum_cagrilar(g, "param_1") == [("f", 0), ("memcpy", 1), ("k", 0)]


def test_tum_cagrilar_sol_taraf_ve_tip_donusumu(U):
    g = "f(x + param_1);\nmemcpy(a, (void *)param_1, n);\nh(*param_1);\n"
    assert U.tum_cagrilar(g, "param_1") == [("memcpy", 1)]


def test_govde_kes_imza_cagri_sayilmaz(U):
    metin = "void FUN_00101000(long param_1,char *param_2)\n\n{\n  strlen(param_2);\n  return;\n}\n"
    g = U.govde_kes(metin)
    assert "FUN_00101000" not in g and g.lstrip().startswith("strlen(")
    assert U.tum_cagrilar(g, "param_1") == []
    assert U.tum_cagrilar(g, "param_2") == [("strlen", 0)]
    assert U.govde_kes(None) is None


def test_api_param_adlari_ve_tutarlilik(U):
    db = {"read": ["fd", "buf", "count"], "write": ["fd", "buf", "count"], "close": ["fd"]}
    g = "read(param_1, local_10, 8);\nwrite(param_2, param_1, 8);\nclose(param_1);\nxread(param_1);\nclose(param_10);\n"
    assert U.api_param_adlari(g, "param_1", db) == ["fd", "buf", "fd"]
    assert U.api_param_adlari(g, "param_2", db) == ["fd"]
    assert U.tutarlilik([]) == "yok"
    assert U.tutarlilik(["fd"]) == "tekil"
    assert U.tutarlilik(["fd", "fd"]) == "coklu_tutarli"
    assert U.tutarlilik(["fd", "buf", "fd"]) == "coklu_tutarsiz"
    e = U.ek_kosullar(g, "param_2", None, U.IT.BICIM_ELF, db)
    assert e["k2t"] == "tekil"
    assert U.ek_kosullar(g, "param_1", None, U.IT.BICIM_ELF, db)["k2t"] == "coklu_tutarsiz"
    assert U.ek_kosullar(g, "param_1", None, U.IT.BICIM_ELF)["k2t"] == "olculmedi"


def test_atama_sayisi(U):
    g = "param_1 = 3;\nif (param_1 == 2) { param_1 += 1; }\nparam_10 = 4;\nparam_1 = f();"
    assert U.atama_sayisi(g, "param_1") == 2


def test_ek_kosullar_tablo_ve_tip(U):
    g = "memcpy(param_2, param_1, 8);\nfoo(param_1);\n"
    e = U.ek_kosullar(g, "param_1", "void *", U.IT.BICIM_ELF)
    assert e["k1"] == "tabloda" and e["k3"] == "uyumlu" and e["k2"] == "coklu" and e["k2_tabloda"] == 1
    assert e["k4"] == "atama_0"
    e2 = U.ek_kosullar(g, "param_1", "long", U.IT.BICIM_ELF)
    assert e2["k3"] == "uyumsuz"
    # Mach-O'da içe aktarılan ad alt çizgili
    e3 = U.ek_kosullar("_memcpy(a, param_1, 8);", "param_1", "char *", U.IT.BICIM_MACHO)
    assert e3["k1"] == "tabloda" and e3["k2"] == "tekil"
    e4 = U.ek_kosullar("bar(param_1);", "param_1", None, U.IT.BICIM_ELF)
    assert e4["k1"] == "tabloda_degil" and e4["k3"] == "bilinmiyor"
    assert U.ek_kosullar(None, "param_1", None, None)["k1"] == "govde_yok"
    assert U.ek_kosullar("x = 1;", "param_1", None, None)["k1"] == "cagri_yok"


# ------------------------------------------------------------------ sayaç ve hüküm
def test_sayac_die_ve_program(U):
    s = U.Sayac()
    s.ekle(("param", "k"), "coreutils", "debian/coreutils/cat", 10, False)
    s.ekle(("param", "k"), "coreutils", "debian/coreutils/cat", 10, True)
    s.ekle(("param", "k"), "coreutils", "debian/coreutils/cat", 10, False)   # doğru DIE sonradan yanlışa dönmez
    s.ekle(("param", "k"), "coreutils", "debian/coreutils/sort", 10, False)
    s.ekle(("param", "k"), "tree", "debian/tree/tree", 11, True, kesik=1)
    r = s.satirlar(("tur", "kanal"))[0]
    assert (r["n"], r["dogru"], r["die"], r["die_dogru"], r["kesik"]) == (5, 2, 3, 2, 1)
    assert r["program"] == ["coreutils", "tree"]


def _satir(tur, kanal, n, k, prog):
    return {"tur": tur, "kanal": kanal, "eslendi": n, "gevsek_dogru": k,
            "wilson_alt": U_wilson(k, n), "program": prog}


def U_wilson(k, n):
    from karadul.reconstruction.tarif.baglama import wilson
    return round(wilson(k, n)[0], 4)


def test_hukum_esik_ve_program_sayisi(U):
    kanal = [_satir("param", "R2:a", 100, 100, ["p1", "p2", "p3"]),
             _satir("param", "R2:b", 100, 100, ["p1", "p2"]),
             _satir("param", "R2:c", 100, 90, ["p1", "p2", "p3"])]
    uz = [{"tur": "param", "bilesim": "ayni_ad:a+c", "n": 50, "dogru": 50, "wilson_alt": U_wilson(50, 50),
           "program": ["p1", "p2", "p3"]}]
    b3 = [{"tur": "param", "tablo": "kanal", "bilesim": "R2:a", "n": 120}]
    h = U.hukum_tablosu(kanal, uz, b3)
    gecen = {(r["tablo"], r["bilesim"]) for r in h["gecen"]}
    assert gecen == {("kanal", "R2:a"), ("uzlasma", "ayni_ad:a+c")}     # b: 2 program; c: isabet düşük
    assert all(r["program_sayisi"] >= 3 for r in h["en_yakin_uc"])
    a = next(r for r in h["hepsi"] if r["bilesim"] == "R2:a")
    assert a["koda_yazilan"] == 120 and a["fark"] < 0
