"""GK-AS3: ad bağı kayma ölçümünün saf işlevleri (``scripts/arge/gerikurma/ad_bagi_olc.py``).

Veri: elle kurulmuş küçük dökümler (Ghidra'nın öntanımlı adları; gerçek ad dökümü yok).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

DEPO = Path(__file__).resolve().parents[1]
_YOL = DEPO / "scripts" / "arge" / "gerikurma" / "ad_bagi_olc.py"
_spec = importlib.util.spec_from_file_location("ad_bagi_olc_test", _YOL)
A = importlib.util.module_from_spec(_spec)
sys.modules["ad_bagi_olc_test"] = A
_spec.loader.exec_module(A)


def _v(ad, depo, tip="undefined8"):
    return {"name": ad, "storage": depo, "type": tip, "size": 8}


def _bag(kayit, f, g, ad, kimlik, depo="(register, 0x4000, 8)", kanal="k"):
    return {"kayit": kayit, "f": f, "g": g, "ad": ad, "kanal": kanal, "tur": A.tur(g),
            "adres": "00101000", "kimlik": kimlik, "neden": "tamam" if kimlik else "depolama_paylasilan",
            "depo": depo}


# --- depolama, tür, kimlik -------------------------------------------------------------
def test_depolama_coz_yazmac_ve_isaretli_yigin():
    assert A.depolama_coz("(register, 0x4008, 4)") == ("register", 0x4008, 4)
    assert A.depolama_coz("(stack, 0xfffffffffffffec4, 4)") == ("stack", -0x13c, 4)
    assert A.depolama_coz("(stack, 0x8, 8)") == ("stack", 8, 8)
    assert A.depolama_coz("unknown") is None


def test_tur_param_ve_yerel():
    assert A.tur("param_3") == "param"
    assert A.tur("uVar1") == "yerel"
    assert A.tur("local_10") == "yerel"
    assert A.tur("param_x") == "yerel"


def test_kimlik_param_ile_yerel_ayni_yazmacta_ayri():
    vars_ = [_v("param_1", "(register, 0x4000, 4)"), _v("iVar2", "(register, 0x4000, 4)"),
             _v("pcVar1", "(unique, 0x48400, 8)")]
    assert A.degisken_kimligi(vars_, "param_1")[:2] == (("param", "register", 0x4000), "tamam")
    assert A.degisken_kimligi(vars_, "iVar2")[:2] == (("yerel", "register", 0x4000), "tamam")
    assert A.degisken_kimligi(vars_, "pcVar1")[:2] == (None, "alan_unique")
    assert A.degisken_kimligi(vars_, "uVar9")[:2] == (None, "anahtar_yok")


def test_kimlik_paylasilan_yazmac_belirsiz_boy_kimlige_girmez():
    vars_ = [_v("uVar1", "(register, 0x4000, 4)"), _v("uVar2", "(register, 0x4000, 8)"),
             _v("local_10", "(stack, 0xfffffffffffffff0, 8)")]
    assert A.degisken_kimligi(vars_, "uVar1")[:2] == (None, "depolama_paylasilan")
    assert A.degisken_kimligi(vars_, "uVar2")[:2] == (None, "depolama_paylasilan")
    assert A.degisken_kimligi(vars_, "local_10")[0] == ("yerel", "stack", -16)


def test_baglari_kur_iki_kayit_kanal_ve_coklu_adres():
    pcode = [{"n": "FUN_00101000", "a": "00101000", "vars": [_v("param_1", "(register, 0x4000, 8)"),
                                                            _v("uVar1", "(register, 0x4098, 8)")]},
             {"n": "memcpy", "a": "00100b30", "vars": [_v("__dest", "(register, 0x4000, 8)")]},
             {"n": "memcpy", "a": "00100b34", "vars": [_v("__dest", "(register, 0x4000, 8)")]}]
    r1 = {"functions": {"FUN_00101000": {"renames": {"param_1": "a"}, "names": {"param_1": {"source": "s1"}}},
                        "memcpy": {"renames": {"param_1": "b"}}}}
    r2 = {"per_function": {"FUN_00101000": {"uVar1": "c"}}}
    prov = {"per_function": {"FUN_00101000": {"uVar1": {"strategy": "local_var"}}}}
    b = {(x["kayit"], x["f"], x["g"]): x for x in A.baglari_kur(r1, r2, prov, pcode)}
    assert b[("R1", "FUN_00101000", "param_1")]["kimlik"] == ("00101000", "param", "register", 0x4000)
    assert b[("R1", "FUN_00101000", "param_1")]["kanal"] == "s1"
    assert b[("R1", "memcpy", "param_1")]["kimlik"] is None
    assert b[("R1", "memcpy", "param_1")]["neden"] == "islev_adi_coklu_adres"
    assert b[("R2", "FUN_00101000", "uVar1")]["kanal"] == "local_var"
    assert b[("R2", "FUN_00101000", "uVar1")]["kimlik"] == ("00101000", "yerel", "register", 0x4098)


# --- sınıflar ------------------------------------------------------------------------------
def _sinif(k, l):
    sonuc, eklendi = A.sinifla(k, l)
    return {(b["g"]): s for b, s, _o in sonuc}, [b["g"] for b in eklendi]


def test_korundu_ve_kaydi():
    i0, i1 = ("00101000", "yerel", "register", 0x4098), ("00101000", "yerel", "register", 0x40a0)
    k = [_bag("R2", "F", "uVar1", "n", i0), _bag("R2", "F", "uVar2", "m", i0[:3] + (0x40a8,))]
    l = [_bag("R2", "F", "uVar1", "n", i1), _bag("R2", "F", "uVar2", "m", i0[:3] + (0x40a8,))]
    s, e = _sinif(k, l)
    assert s == {"uVar1": "kaydi", "uVar2": "korundu"}
    assert e == []


def test_adi_degisti_ve_dustu_eklendi():
    i0, i1 = ("A", "param", "register", 0x4000), ("A", "param", "register", 0x4008)
    k = [_bag("R2", "F", "param_1", "n", i0), _bag("R2", "F", "uVar3", "m", i0[:1] + ("yerel", "stack", -8))]
    l = [_bag("R2", "F", "param_1", "n2", i0), _bag("R2", "F", "uVar3", "m2", i1)]
    s, e = _sinif(k, l)
    assert s == {"param_1": "adi_degisti", "uVar3": "dustu"}
    assert e == ["uVar3"]
    eslenen = {b["g"]: o for b, _s, o in A.sinifla(k, l)[0]}
    assert eslenen["uVar3"] is None and eslenen["param_1"]["ad"] == "n2"


def test_anahtari_kda_olan_kol_bagi_baska_k_bagina_eslenmez():
    x, y = ("A", "yerel", "register", 0x4098), ("A", "yerel", "register", 0x40a0)
    k = [_bag("R2", "F", "uVar1", "n", x), _bag("R2", "F", "uVar2", "m", y)]
    l = [_bag("R2", "F", "uVar2", "n", x)]
    s, e = _sinif(k, l)
    assert s == {"uVar1": "dustu", "uVar2": "dustu"}
    assert e == ["uVar2"]


def test_anahtar_degisti_ad_degiskenle_gitti():
    i0 = ("A", "yerel", "register", 0x40e0)
    k = [_bag("R2", "F", "uVar28", "n", i0)]
    l = [_bag("R2", "F", "sVar31", "n", i0)]
    s, e = _sinif(k, l)
    assert s == {"uVar28": "korundu_anahtar"} and e == []
    l2 = [_bag("R2", "F", "sVar31", "n_baska", i0)]
    s2, e2 = _sinif(k, l2)
    assert s2 == {"uVar28": "adi_degisti"} and e2 == []


def test_belirsiz_kimliksiz_ve_eklendi():
    k = [_bag("R2", "F", "uVar1", "n", None), _bag("R2", "F", "uVar5", "z", None)]
    l = [_bag("R2", "F", "uVar1", "n", None), _bag("R2", "F", "uVar7", "z", None),
         _bag("R1", "F", "param_1", "y", ("A", "param", "register", 0x4000))]
    s, e = _sinif(k, l)
    assert s == {"uVar1": "belirsiz", "uVar5": "belirsiz"}
    assert e == ["param_1"]


def test_kayit_ayri_tutulur():
    i0 = ("A", "param", "register", 0x4000)
    k = [_bag("R1", "F", "param_1", "n", i0)]
    l = [_bag("R2", "F", "param_1", "n", i0)]
    s, e = _sinif(k, l)
    assert s == {"param_1": "dustu"} and e == ["param_1"]


def test_sinif_sayimi_ve_belirsiz_alt():
    i0 = ("A", "param", "register", 0x4000)
    k = [_bag("R2", "F", "param_1", "n", i0), _bag("R2", "F", "uVar1", "m", None, depo="(register, 0x4000, 8)")]
    l = [_bag("R2", "F", "param_1", "n", i0), _bag("R2", "F", "uVar1", "m", None, depo="(register, 0x4008, 8)"),
         _bag("R2", "F", "uVar9", "q", i0[:1] + ("yerel", "stack", -8))]
    sonuc, eklendi = A.sinifla(k, l)
    t = A.sinif_sayimi(sonuc, eklendi)
    assert t["toplam"]["korundu"] == 1 and t["toplam"]["belirsiz"] == 1 and t["toplam"]["eklendi"] == 1
    assert t["belirsiz_alt"]["farkli_temsilci"] == 1
    assert t["tur"]["yerel"]["eklendi"] == 1
    assert A.kimlik_payi(k)["kurulan"] == 1


# --- DWARF ↔ Ghidra yeri -----------------------------------------------------------------
def test_ghidra_yer():
    assert A.ghidra_yer("(register, 0x4000, 4)") == ("x", 0)
    assert A.ghidra_yer("(register, 0x40a0, 8)") == ("x", 20)
    assert A.ghidra_yer("(register, 0x5020, 8)") == ("v", 1)
    assert A.ghidra_yer("(register, 0x53e8, 8)") is None
    assert A.ghidra_yer("(stack, 0xfffffffffffffec4, 4)") == ("stack", -316)
    assert A.ghidra_yer("(unique, 0x100, 8)") is None


def test_dwarf_yer():
    assert A.dwarf_yer("DW_OP_reg0 W0") == ("x", 0)
    assert A.dwarf_yer("DW_OP_reg24 W24)") == ("x", 24)
    assert A.dwarf_yer("DW_OP_fbreg -320)") == ("stack", -320)
    assert A.dwarf_yer("DW_OP_regx B1") == ("v", 1)
    assert A.dwarf_yer("DW_OP_regx B31)") == ("v", 31)
    assert A.dwarf_yer("DW_OP_regx 0x41") == ("v", 1)
    assert A.dwarf_yer("DW_OP_reg31 WSP") is None
    assert A.dwarf_yer("DW_OP_reg0 W0, DW_OP_piece 0x4") is None
    assert A.dwarf_yer("DW_OP_entry_value(DW_OP_reg2 W2), DW_OP_stack_value") is None
    assert A.dwarf_yer("DW_OP_breg31 WSP-320") is None


def test_giris_yeri_ve_butun_yerler():
    k = {"tek": None, "liste": [(0x10, 0x20, "DW_OP_reg1 W1"), (0x20, 0x80, "DW_OP_fbreg -24")]}
    assert A.giris_yeri(k, 0x10) == ("x", 1)
    assert A.giris_yeri(k, 0x08) is None
    assert A.giris_yeri({"tek": "DW_OP_reg3 W3", "liste": None}, 0x10) == ("x", 3)
    assert A.butun_yerler(k) == {("x", 1), ("stack", -24)}


def test_dwarf_esle_param_ve_yerel():
    islev = {"params": [{"off": 1, "ad": "p0", "giris": ("x", 0)}, {"off": 2, "ad": "p1", "giris": ("x", 1)}],
             "hepsi": [{"off": 1, "ad": "p0", "yerler": {("x", 0), ("x", 19)}},
                       {"off": 2, "ad": "p1", "yerler": {("x", 1)}},
                       {"off": 3, "ad": "v", "yerler": {("x", 19), ("stack", -8)}},
                       {"off": 4, "ad": "w", "yerler": {("stack", -16)}},
                       {"off": 5, "ad": "w", "yerler": {("stack", -16)}}]}
    assert A.dwarf_esle("param", ("x", 1), islev) == ("eslendi", 2, "p1")
    assert A.dwarf_esle("param", ("x", 5), islev)[0] == "yargilanamayan:param_aday_0"
    iki = {"params": [{"off": 1, "ad": "p0", "giris": ("x", 2)}, {"off": 2, "ad": "p1", "giris": ("x", 2)}],
           "hepsi": []}
    assert A.dwarf_esle("param", ("x", 2), iki)[0] == "yargilanamayan:param_aday_2"
    assert A.dwarf_esle("yerel", ("stack", -8), islev) == ("eslendi", 3, "v")
    assert A.dwarf_esle("yerel", ("x", 19), islev)[0] == "yargilanamayan:yerel_ad_coklu"
    assert A.dwarf_esle("yerel", ("stack", -16), islev) == ("eslendi", 4, "w")
    assert A.dwarf_esle("yerel", None, islev)[0] == "yargilanamayan:yer_yok"


_DWARF_METNI = """\
0x0000000b: DW_TAG_compile_unit [1] *
              DW_AT_low_pc [DW_FORM_addr]\t(0x0000000000000000)

0x00000020:   DW_TAG_subprogram [2] *
                DW_AT_name [DW_FORM_GNU_strp_alt]\t(alt indirect string, offset: 0x10)
                DW_AT_low_pc [DW_FORM_addr]\t(0x0000000000001000)

0x00000030:     DW_TAG_formal_parameter [3]   (0x00000020)
                  DW_AT_name [DW_FORM_string]\t("count")
                  DW_AT_location [DW_FORM_sec_offset]\t(0x00000014:
                     [0x0000000000001000, 0x0000000000001010): DW_OP_reg0 W0
                     [0x0000000000001010, 0x0000000000001100): DW_OP_reg19 W19)

0x00000040:     DW_TAG_lexical_block [4] *
0x00000044:       DW_TAG_variable [5]   (0x00000040)
                    DW_AT_abstract_origin [DW_FORM_GNU_ref_alt]\t(<alt 0x50>)
                    DW_AT_location [DW_FORM_exprloc]\t(DW_OP_fbreg -24)

0x00000050:       NULL

0x00000051:     NULL

0x00000052:   NULL
"""
_ALT_METNI = """\
0x00000050:   DW_TAG_variable [7]   (0x0000000c)
                DW_AT_name [DW_FORM_strp]\t( .debug_str[0x00000020] = "total")
"""


def test_dwarf_ayristir_ad_zinciri_ve_islev():
    ana = A.dwarf_metin_ayristir(_DWARF_METNI)
    alt = A.dwarf_metin_ayristir(_ALT_METNI)
    alt_str = A.dizgi_tablosu('0x00000010: "sum_all"\n0x00000020: "total"\n')
    assert ana[0x30]["konum"]["liste"][1] == (0x1010, 0x1100, "DW_OP_reg19 W19)")
    fn = A.dwarf_islevleri(ana, alt, alt_str)
    assert set(fn) == {0x1000}
    f = fn[0x1000]
    assert f["ad"] == "sum_all"
    assert [(p["ad"], p["giris"]) for p in f["params"]] == [("count", ("x", 0))]
    yerel = [d for d in f["hepsi"] if d["ad"] == "total"]
    assert yerel and yerel[0]["yerler"] == {("stack", -24)} and not yerel[0]["dogrudan"]


# --- geçişler, ad hükmü, işlev adı, çıktı kökü --------------------------------------------
def _y(adres, die, dogru, kanal="R2:x"):
    return {"durum": "eslendi", "adres": adres, "die": die, "kanal": kanal,
            "hukum": {"gevsek": dogru, "tam": dogru, "birebir": dogru}}


def test_die_durumlari_ve_gecisler():
    a = A.die_durumlari([_y("1", 10, True), _y("1", 11, False), _y("1", 12, True),
                         {"durum": "yargilanamayan:x", "adres": "1", "die": None}], "gevsek")
    b = A.die_durumlari([_y("1", 10, False), _y("1", 11, True), _y("1", 13, True), _y("1", 13, False)], "gevsek")
    assert a[("1", 10)]["durum"] == "dogru" and b[("1", 13)]["durum"] == "dogru"
    g = A.gecisler(a, b)["toplam"]
    assert g == {"dogru_to_yanlis": 1, "yanlis_to_dogru": 1, "dogru_to_yok": 1, "yok_to_dogru": 1}


def test_ad_hukmu_projenin_olcutleriyle():
    gevsek, tam = A.ad_olcutleri()
    h = A.ad_hukmu("Buffer_2", "buffer", gevsek, tam)
    assert h == {"birebir": False, "tam": True, "gevsek": True}
    h2 = A.ad_hukmu("buf", "argv", gevsek, tam)
    assert h2 == {"birebir": False, "tam": False, "gevsek": False}


def test_islev_adi_farki():
    a = {"FUN_1": {"new_name": "x"}, "FUN_2": {"new_name": "y"}}
    b = {"FUN_1": {"new_name": "x"}, "FUN_2": {"new_name": "z"}, "FUN_3": {"new_name": "w"}}
    assert A.islev_adi_farki(a, b) == ["FUN_2", "FUN_3"]


def test_cikti_koku_girdi_kokune_yazmaz(tmp_path):
    with pytest.raises(SystemExit):
        A.cikti_koku(A.DALGA1 / "GKAS2" / "ozet")
    with pytest.raises(SystemExit):
        A.cikti_koku(A.DALGA1 / "ANA" / "x")
    assert A.cikti_koku(tmp_path) == tmp_path.resolve()
