"""GK-AS2: imza işleme ölçüm başlatıcısının onarımı (Ghidra'sız).

GK-AS1'in başlatıcısı bayrağı ``setattr(AnalysisConfig, alan, deger)`` ile sınıf özniteliği olarak
veriyordu; alanlar dataclass alanı olunca örnek kendi öntanımını aldı ve bayrak sessizce etkisiz
kaldı. Onarım: bayrak ürünün kendi ayar yolundan (``analyze --config <yaml>``) verilir, kurulan
örnek denetlenir, her koşunun sonunda geçişin raporu aranır (yoksa koşu reddedilir).
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

import karadul.config as C
from karadul.ghidra import imza_karari as K

DEPO = Path(__file__).resolve().parents[1]


def _olc():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "imza_isleme_olc.py"
    spec = importlib.util.spec_from_file_location("imza_isleme_olc_gkas2_test", yol)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


O = _olc()
ACIK_KOLLAR = sorted(k for k, v in O.KOLLAR.items() if v.get("imza_isleme") == "acik")


# --- eski hatanın kendisi -----------------------------------------------------
def test_sinif_ozniteligi_ornege_ulasmaz(monkeypatch):
    """GK-AS1'in yolu: sınıf özniteliği dataclass örneğinin öntanımını değiştirmez."""
    monkeypatch.setattr(C.AnalysisConfig, "imza_isleme", "acik")
    assert C.AnalysisConfig().imza_isleme == "kapali"
    assert C.Config().analysis.imza_isleme == "kapali"


# --- başlatıcının kurduğu örnek -------------------------------------------------
@pytest.mark.parametrize("kol", ACIK_KOLLAR)
def test_ornek_alanlari_beklenen_degerde(tmp_path, kol):
    yol = O.ayar_dosyasi_yaz(kol, tmp_path / "a.yaml")
    assert yol is not None and yol.is_file()
    cfg = O.ornek_kur(kol, yol)
    for alan, deger in O.KOLLAR[kol].items():
        assert getattr(cfg.analysis, alan) == deger, alan
    assert O.ornek_denetle(cfg, kol) == {}
    # Sınıfa dokunulmadı: yeni bir öntanımlı örnek hâlâ kapalı.
    assert C.AnalysisConfig().imza_isleme == "kapali"


def test_ayar_dosyasi_urunun_yukleyicisinden_gecer(tmp_path):
    """YAML ürünün katı yükleyicisinden (bilinmeyen anahtar = hata) geçer; ek alan YAML'a girmez."""
    yol = O.ayar_dosyasi_yaz("ES", tmp_path / "a.yaml")
    metin = yol.read_text(encoding="utf-8")
    assert "imza_isleme_gecis2_seri" not in metin
    cfg = C.Config.load(yol)
    assert cfg.analysis.imza_isleme == "acik"
    assert "analysis.imza_isleme" in cfg.yaml_keys


def test_ek_alan_ornege_yazilir_sinifa_degil(tmp_path):
    yol = O.ayar_dosyasi_yaz("ES", tmp_path / "a.yaml")
    cfg = O.ornek_kur("ES", yol)
    assert cfg.analysis.imza_isleme_gecis2_seri is True
    assert not hasattr(C.AnalysisConfig, "imza_isleme_gecis2_seri")
    assert O.ornek_denetle(cfg, "ES") == {}


def test_kapali_kolda_ayar_dosyasi_yok(tmp_path):
    assert O.ayar_dosyasi_yaz("K", tmp_path / "a.yaml") is None
    assert not (tmp_path / "a.yaml").exists()
    cfg = O.ornek_kur("K", None)
    assert O.ornek_denetle(cfg, "K") == {}


@pytest.mark.parametrize("kol", ACIK_KOLLAR)
def test_denetim_ontanimli_ornegi_reddeder(kol):
    sapma = O.ornek_denetle(C.Config(), kol)
    assert sapma["imza_isleme"] == ("acik", "kapali")


def test_denetim_kapali_kolda_acik_bayragi_reddeder():
    cfg = C.Config()
    cfg.analysis.imza_isleme = "acik"
    assert "imza_isleme" in O.ornek_denetle(cfg, "K")


def test_yukleyici_sarmalayicisi_ornege_yazar():
    asil = C.Config.__dict__["load"]
    try:
        O._yukleyiciye_ek_kur({"imza_isleme_gecis2_seri": True})
        cfg = C.Config.load(None)
        assert cfg.analysis.imza_isleme_gecis2_seri is True
        assert not hasattr(C.AnalysisConfig, "imza_isleme_gecis2_seri")
    finally:
        C.Config.load = asil
    assert not hasattr(C.Config.load(None).analysis, "imza_isleme_gecis2_seri")


def test_analyze_argv_config_ekler(tmp_path):
    y = tmp_path / "a.yaml"
    geri = ["analyze", "/x/ikili", "--skip-dynamic", "--output-dir", "/w"]
    assert O.analyze_argv(geri, y) == ["analyze", "--config", str(y), "/x/ikili", "--skip-dynamic",
                                       "--output-dir", "/w"]
    assert O.analyze_argv(geri, None) == geri
    with pytest.raises(SystemExit):
        O.analyze_argv(["analyze", "--config", "b.yaml", "/x"], y)


def test_baslat_sapmada_urunu_kosmaz(tmp_path, monkeypatch):
    monkeypatch.setattr(O, "ornek_kur", lambda kol, ayar: C.Config())

    def kosma(*a, **k):
        raise AssertionError("ürün koşulmamalıydı")

    monkeypatch.setattr(O.runpy, "run_module", kosma)
    args = O.parser().parse_args(["baslat", "--kol", "E", "--ayar", str(tmp_path / "a.yaml"),
                                  "--", "analyze", "/x"])
    args.geri = args.geri[1:]
    assert O.komut_baslat(args) == O.BAYRAK_UYGULANMADI_KODU


def test_baslat_ayarsiz_acik_kolu_reddeder(monkeypatch):
    monkeypatch.setattr(O.runpy, "run_module", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    args = O.parser().parse_args(["baslat", "--kol", "E", "--", "analyze", "/x"])
    args.geri = args.geri[1:]
    assert O.komut_baslat(args) == O.BAYRAK_UYGULANMADI_KODU


def test_baslat_dogru_ornekle_urunu_config_ile_kosar(tmp_path, monkeypatch):
    goren = {}

    def kos(ad, run_name, alter_sys):
        import sys

        goren["argv"] = list(sys.argv)
        goren["cfg"] = C.Config.load(Path(sys.argv[sys.argv.index("--config") + 1]))

    asil = C.Config.__dict__["load"]
    monkeypatch.setattr(O.runpy, "run_module", kos)
    monkeypatch.setattr("sys.argv", ["x"])
    try:
        args = O.parser().parse_args(["baslat", "--kol", "ES", "--ayar", str(tmp_path / "a.yaml"),
                                      "--", "analyze", "/x"])
        args.geri = args.geri[1:]
        assert O.komut_baslat(args) == 0
    finally:
        C.Config.load = asil
    assert goren["argv"][:3] == ["karadul", "analyze", "--config"]
    assert goren["cfg"].analysis.imza_isleme == "acik"
    assert goren["cfg"].analysis.imza_isleme_gecis2_seri is True


# --- koşunun kendi denetimi -------------------------------------------------------
def _kosu(tmp_path, rapor=None, ad="ghidra_imza_isleme.json"):
    st = tmp_path / "ws" / "workspaces" / "ikili" / "1" / "static"
    st.mkdir(parents=True)
    (st / "ghidra_functions.json").write_text("{}", encoding="utf-8")
    if rapor is not None:
        (st / ad).write_text(json.dumps(rapor), encoding="utf-8")
    return tmp_path


def test_kanit_kapali_kolda_rapor_yok_kabul(tmp_path):
    assert O.kanit_denetle(_kosu(tmp_path), "K")["tamam"] is True


def test_kanit_kapali_kolda_rapor_varsa_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"gecis": {"politika": "kanit"}}), "K")
    assert k["tamam"] is False and "bayrak_kapali_ama_rapor_var" in k["neden"]


def test_kanit_acik_kolda_rapor_yoksa_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path), "E")
    assert k["tamam"] is False and k["neden"] == ["rapor_yok"]


def test_kanit_acik_kolda_politika_dogru_kabul(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"gecis": {"politika": "kanit", "gecis_2_seri": False}}), "E")
    assert k["tamam"] is True and k["politika"] == "kanit"


def test_kanit_rapor_ghidra_output_yolunda_da_bulunur(tmp_path):
    st = tmp_path / "ws" / "workspaces" / "ikili" / "1" / "static"
    st.mkdir(parents=True)
    (st / "ghidra_output").mkdir()
    (st / "ghidra_output" / "imza_isleme.json").write_text(json.dumps({"gecis": {"politika": "hepsi"}}),
                                                          encoding="utf-8")
    k = O.kanit_denetle(tmp_path, "H")
    assert k["tamam"] is True


def test_kanit_politika_farkliysa_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"gecis": {"politika": "hepsi"}}), "E")
    assert k["tamam"] is False and k["neden"][0].startswith("politika_farkli")


def test_kanit_gecis_yoksa_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"tablo": {}}), "E")
    assert "gecis_yok" in k["neden"] and "tablo_beklenmiyordu" in k["neden"]


def test_kanit_tablo_kolu_tablosuz_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"gecis": {"politika": "kanit"}}), "ET")
    assert k["tamam"] is False and "tablo_yok" in k["neden"]


def test_kanit_seri_kolu_seri_degilse_red(tmp_path):
    k = O.kanit_denetle(_kosu(tmp_path, {"gecis": {"politika": "kanit", "gecis_2_seri": False}}), "ES")
    assert k["tamam"] is False and k["neden"][0].startswith("gecis_2_seri_farkli")


def test_kanit_statik_yoksa_red(tmp_path):
    assert O.kanit_denetle(tmp_path, "E")["tamam"] is False


def test_kosu_sonu_uygulanmamis_kosuyu_reddeder(tmp_path):
    """Ürün 0 ile çıktı ama rapor yok: durum bayrak_uygulanmadi, BITTI yok, kanıt dosyası var."""
    h = _kosu(tmp_path)
    durum, kanit = O.kosu_sonu(0, h, "E")
    assert durum == O.BAYRAK_UYGULANMADI
    assert not (h / "BITTI").exists()
    assert json.loads((h / O.KANIT_DOSYASI).read_text(encoding="utf-8"))["tamam"] is False


def test_kosu_sonu_kanitli_kosu_biter(tmp_path):
    h = _kosu(tmp_path, {"gecis": {"politika": "kanit", "gecis_2_seri": False}})
    durum, kanit = O.kosu_sonu(0, h, "E")
    assert durum == "tamam" and kanit["tamam"] is True
    assert (h / "BITTI").read_text(encoding="utf-8") == "0\n"


def test_kosu_sonu_baslatici_kodu_ve_zaman_asimi(tmp_path):
    h = _kosu(tmp_path)
    assert O.kosu_sonu(O.BAYRAK_UYGULANMADI_KODU, h, "E")[0] == O.BAYRAK_UYGULANMADI
    assert O.kosu_sonu(None, h, "E")[0] == "zaman_asimi"
    assert not (h / "BITTI").exists()


# --- çıktı kökü argüman ---------------------------------------------------------
@pytest.mark.parametrize("komut", O.YAZAN_KOMUTLAR)
def test_yazan_komut_cikti_ister(komut, capsys):
    with pytest.raises(SystemExit):
        O.parser().parse_args([komut, "--ad", "x"])
    assert "--cikti" in capsys.readouterr().err


def test_salt_okunur_kok_reddedilir():
    for kok in O.SALT_OKUNUR_KOKLER:
        with pytest.raises(O.CiktiHatasi):
            O.cikti_koku(kok)
        with pytest.raises(O.CiktiHatasi):
            O.cikti_koku(kok / "ozet")
        with pytest.raises(O.CiktiHatasi):
            O._yaz(kok / "ozet" / "derle_E.json", {}, uzerine=True)


def test_var_olan_dosyanin_ustune_yazmaz(tmp_path):
    p = tmp_path / "ozet" / "a.json"
    O._yaz(p, {"a": 1})
    with pytest.raises(O.CiktiHatasi):
        O._yaz(p, {"a": 2})
    assert json.loads(p.read_text(encoding="utf-8")) == {"a": 1}
    O._yaz(p, {"a": 2}, uzerine=True)
    assert json.loads(p.read_text(encoding="utf-8")) == {"a": 2}


def test_derle_var_olan_olcum_dizinini_korur(tmp_path):
    (tmp_path / "olcum" / "E").mkdir(parents=True)
    args = O.parser().parse_args(["derle", "--kok", str(tmp_path / "yok"), "--ad", "E",
                                  "--cikti", str(tmp_path)])
    with pytest.raises(O.CiktiHatasi):
        O.komut_derle(args)


# --- void engeli kaydı ve dönüş doğruluğu (ölçüm yardımcıları) --------------------
def test_void_engeli_islevleri():
    oz = {
        "A": K.IslevOzeti("A", 1, donus_void=True),
        "B": K.IslevOzeti("B", 0, donus_void=True),
        "C": K.IslevOzeti("C", 2, cagrilar=(K.Cagri("A", 1, True, 4), K.Cagri("A", 1, True, 8),
                                            K.Cagri("B", 0, False), K.Cagri("D", 0, True, 8))),
        "D": K.IslevOzeti("D", 0, donus_void=True, atlama="thunk"),
    }
    kr = K.kararlar(oz, K.POLITIKA_KANIT)
    assert K.void_engeli_islevleri(oz, kr) == [
        {"adres": "A", "eylem": "isle", "okuyan": 2, "cagiran": 2, "okuma_boylari": [4, 8]}]


def test_tanim_donusu():
    assert O.tanim_donusu("void FUN_1(undefined8 param_1)\n{\n}") == "void"
    assert O.tanim_donusu("/* WARNING: x */\n\nchar * FUN_1(int a,int b)\n{\n}") == "char *"
    assert O.tanim_donusu("undefined8 FUN_1(void)\n{\n  return 0;\n}") == "undefined8"
    assert O.tanim_donusu("garip") is None
    assert O.donus_void_mu("void") is True and O.donus_void_mu("undefined4") is False
    assert O.donus_void_mu(None) is None


def test_donus_sinifi():
    assert O.donus_sinifi(True, True) == "dogru"
    assert O.donus_sinifi(False, False) == "dogru"
    assert O.donus_sinifi(True, False) == "eksik"
    assert O.donus_sinifi(False, True) == "fazla"


def _die(tag, **attr):
    return {"tag": tag, "attr": attr, "cocuk": [], "ust": None}


def test_donus_dieleri():
    d = {
        "0x00000010": _die("DW_TAG_base_type", DW_AT_byte_size="0x04", DW_AT_name='"int"'),
        "0x00000020": _die("DW_TAG_typedef", DW_AT_type='0x00000010 "int"', DW_AT_name='"t"'),
        "0x00000030": _die("DW_TAG_pointer_type", DW_AT_type='0x00000010 "int"'),
        "0x00000100": _die("DW_TAG_subprogram", DW_AT_name='"f"', DW_AT_type='0x00000020 "t"',
                           DW_AT_low_pc="0x0000000000001000"),
        "0x00000110": _die("DW_TAG_subprogram", DW_AT_name='"g"', DW_AT_low_pc="0x0000000000002000"),
        "0x00000120": _die("DW_TAG_subprogram", DW_AT_name='"h"', DW_AT_type='0x00000030 "int *"'),
        "0x00000130": _die("DW_TAG_subprogram", DW_AT_abstract_origin='0x00000120 "h"',
                           DW_AT_low_pc="0x0000000000003000"),
    }
    r = O.donus_dieleri(d)
    assert r[0x1000] == {"ad": "f", "void": False, "boy": 4, "tip": "t"}
    assert r[0x2000]["void"] is True and r[0x2000]["boy"] is None
    assert r[0x3000] == {"ad": "h", "void": False, "boy": 8, "tip": "int *"}
    assert len(r) == 3


def test_donus_dieleri_dwz_ek_dosyasi():
    """Debian dbgsym: tipler dwz'nin ek dosyasında (``<alt 0x…>``); ek dosya içi başvuru ek dosyada."""
    d = {
        "0x00000100": _die("DW_TAG_subprogram", DW_AT_type="<alt 0x2a>", DW_AT_low_pc="0x0000000000001000"),
        "0x00000110": _die("DW_TAG_subprogram", DW_AT_abstract_origin="<alt 0x40>",
                           DW_AT_low_pc="0x0000000000002000"),
        "0x00000120": _die("DW_TAG_subprogram", DW_AT_abstract_origin="<alt 0x99>",
                           DW_AT_low_pc="0x0000000000003000"),
        "0x0000002a": _die("DW_TAG_base_type", DW_AT_byte_size="0x01"),
    }
    alt = {
        "0x0000002a": _die("DW_TAG_typedef", DW_AT_type='0x00000030 "x"'),
        "0x00000030": _die("DW_TAG_base_type", DW_AT_byte_size="0x04"),
        "0x00000040": _die("DW_TAG_subprogram", DW_AT_type='0x0000002a "t"'),
    }
    r = O.donus_dieleri(d, alt)
    assert r[0x1000]["boy"] == 4                 # ek dosyadaki typedef → ek dosyadaki int
    assert r[0x2000]["void"] is False and r[0x2000]["boy"] == 4
    assert r[0x3000]["void"] is None             # zincir kopuk: void iddia edilmez
    assert O.donus_dieleri(d)[0x1000]["boy"] is None   # ek dosya yoksa boy bilinmiyor


def test_void_donus_ikili_siniflari():
    liste = [
        {"adres": "00101000", "eylem": "isle", "okuma_boylari": [8]},
        {"adres": "00102000", "eylem": "isle", "okuma_boylari": [4, 8]},
        {"adres": "00103000", "eylem": "genislet", "okuma_boylari": [8]},
        {"adres": "00104000", "eylem": "isle", "okuma_boylari": [8]},
        {"adres": "00105000", "eylem": "islenmez", "okuma_boylari": [8]},
    ]
    donus = {0x1000: {"void": True, "boy": None}, 0x2000: {"void": False, "boy": 4},
             0x3000: {"void": False, "boy": 8}, 0x5000: {"void": False, "boy": 8}}
    fonk = {0x101000, 0x102000, 0x103000, 0x104000, 0x105000}
    r = O.void_donus_ikili(liste, fonk, donus, {0x3000})
    assert r["ofset"] == "0x100000"
    assert r["void_engeli"] == 4
    assert r["sinif"] == {"deger": 1, "derleyici_uretimi_deger": 1, "dwarf_yok": 1, "kaynak_void": 1}
    assert r["deger_boy"] == {"4": 1}
    assert r["okuma_kaynak"] == {"oku8_kaynak4": 1}
