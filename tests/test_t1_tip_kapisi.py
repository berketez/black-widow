"""T-1: XTRIDE tip adımının ölçülmüş kapısı (``binary_reconstruction.tip_kapisi``) ve ölçüm betiği.

``"eski"`` (öntanım) bugünkü davranıştır (bayt eşit); ``"olculmus"`` bir değişikliği ancak ölçülmüş
tablonun satırı A-14'ü sağlıyorsa koda yazar, sağlamayanı öneri kaydına indirir.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.pipeline.steps import _feedback_typing_extras as FX
from karadul.reconstruction import xtride_typer as XT
from karadul.reconstruction.xtride_typer import XTrideTyper

DEPO = Path(__file__).resolve().parents[1]

KOD = """void FUN_00101000(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  ulong uVar3;

  lVar1 = *(long *)(param_1 + 8);
  *(int *)(lVar1 + 4) = 0;
  uVar2 = malloc(0x10);
  uVar3 = 5;
  return;
}
"""


def _eski_mantik(metin: str) -> str:
    """Değişiklikten önceki ``run_xtride_typing`` dosya döngüsünün birebir kopyası (sınama tanığı)."""
    typer = XTrideTyper()
    r = typer.infer_types(metin, "FUN_00101000")
    new_code = metin
    for xvar, xinf in r.inferences.items():
        if xinf.confidence < 0.50:
            continue
        pat = re.compile(r"^(\s*)(?P<old>undefined[1248]?|long|ulong)\s+" + re.escape(xvar)
                         + r"(\s*[;=])", re.MULTILINE)
        m = pat.search(new_code)
        if m:
            if not FX.xtride_replacement_ok(m.group("old"), xinf.inferred_type):
                continue
            new = f"{m.group(1)}{xinf.inferred_type} {xvar}{m.group(3)}"
            new_code = new_code[:m.start()] + new + new_code[m.end():]
    return new_code


# --- kip ---------------------------------------------------------------------------------------
def test_kip_alan_yoksa_eski():
    assert XT.tip_kapisi_kipi(SimpleNamespace()) == "eski"
    assert XT.tip_kapisi_kipi(SimpleNamespace(binary_reconstruction=SimpleNamespace())) == "eski"


def test_kip_dizgi_degilse_eski():
    cfg = SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi=object()))
    assert XT.tip_kapisi_kipi(cfg) == "eski"


def test_kip_olculmus_okunur():
    cfg = SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi="olculmus"))
    assert XT.tip_kapisi_kipi(cfg) == "olculmus"


def test_kip_bilinmeyen_acik_hata():
    cfg = SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi="acik"))
    with pytest.raises(ValueError):
        XT.tip_kapisi_kipi(cfg)
    with pytest.raises(ValueError):
        FX.xtride_dosya_uygula(KOD, XTrideTyper(), kip="acik")


# --- tablo satırı ve karar ---------------------------------------------------------------------
@pytest.mark.parametrize("yeni,sinif", [("void *", "isaretci"), ("char *", "isaretci"),
                                        ("double", "kayan"), ("float", "kayan"),
                                        ("uint32_t", "tamsayi"), ("int", "tamsayi"),
                                        ("struct", "yapi"), ("FILE", "yapi")])
def test_yeni_sinif(yeni, sinif):
    assert XT.xtride_yeni_sinif(yeni) == sinif


def test_satir_anahtari_eski_tip_ve_yeni_sinif():
    assert XT.xtride_tip_satiri("long", "void *") == "long->isaretci"
    assert XT.xtride_tip_satiri("undefined4", "int") == "undefined4->tamsayi"
    assert XT.xtride_tip_satiri("ulong", "char *") == "ulong->isaretci"


def test_karar_tablodan_a14():
    gecen = {"long->isaretci": (200, 200, 4)}
    k = XT.xtride_tip_karari("long", "void *", gecen)
    assert k["gecer"] is True and k["satir"] == "long->isaretci" and k["olcum"] == [200, 200, 4]
    assert k["wilson_alt"] is not None and k["wilson_alt"] >= 0.909
    # eşik altı (Wilson alt < 0,909)
    assert XT.xtride_tip_karari("long", "void *", {"long->isaretci": (90, 100, 7)})["gecer"] is False
    # program sınırı (< 3)
    assert XT.xtride_tip_karari("long", "void *", {"long->isaretci": (200, 200, 2)})["gecer"] is False
    # tabloda yok: ölçülmemiş → geçmez
    k = XT.xtride_tip_karari("ulong", "void *", gecen)
    assert k["gecer"] is False and k["olcum"] is None and k["wilson_alt"] is None


def test_olculmus_tablonun_her_satiri_kendi_kararini_verir():
    for satir, olcum in XT.XTRIDE_TIP_OLCUMU.items():
        eski, sinif = satir.split("->")
        ornek = {"isaretci": "void *", "kayan": "double", "tamsayi": "int", "yapi": "struct"}[sinif]
        from karadul.core.yerel_ad_olcumu import satir_gecer
        assert XT.xtride_tip_karari(eski, ornek)["gecer"] is satir_gecer(olcum)


# --- dosya adımı -------------------------------------------------------------------------------
def test_eski_kip_bugunku_mantikla_bayt_esit():
    s = FX.xtride_dosya_uygula(KOD, XTrideTyper(), kip="eski", dosya_adi="FUN_00101000")
    assert s.metin == _eski_mantik(KOD)
    assert s.oneriler == []
    assert "void * lVar1;" in s.metin
    assert sorted(d["ad"] for d in s.degisiklikler) == ["lVar1", "uVar2"]


def test_eski_kip_genislik_reddi_sayilir():
    kod = "void f(void)\n{\n  undefined4 uVar1;\n\n  uVar1 = malloc(4);\n  return;\n}\n"
    s = FX.xtride_dosya_uygula(kod, XTrideTyper(), kip="eski")
    assert s.metin == kod
    assert s.reddedilen == 1 and s.degisiklikler == []


def test_olculmus_kip_tablo_bosken_hicbir_tip_yazilmaz(monkeypatch):
    monkeypatch.setattr(XT, "XTRIDE_TIP_OLCUMU", {})
    s = FX.xtride_dosya_uygula(KOD, XTrideTyper(), kip="olculmus", dosya_adi="FUN_00101000")
    assert s.metin == KOD
    assert s.degisiklikler == []
    oneri = {o["ad"]: o for o in s.oneriler}
    assert set(oneri) == {"lVar1", "uVar2"}
    assert oneri["lVar1"]["eski"] == "long" and oneri["lVar1"]["yeni"] == "void *"
    assert oneri["lVar1"]["satir"] == "long->isaretci" and oneri["lVar1"]["olcum"] is None
    assert oneri["lVar1"]["kaynak"] == "cast"


def test_olculmus_kip_yalniz_gecen_satir_yazilir(monkeypatch):
    monkeypatch.setattr(XT, "XTRIDE_TIP_OLCUMU", {"long->isaretci": (500, 500, 5),
                                                  "undefined8->isaretci": (10, 100, 5)})
    s = FX.xtride_dosya_uygula(KOD, XTrideTyper(), kip="olculmus", dosya_adi="FUN_00101000")
    assert "void * lVar1;" in s.metin
    assert "undefined8 uVar2;" in s.metin
    assert [d["ad"] for d in s.degisiklikler] == ["lVar1"]
    assert [o["ad"] for o in s.oneriler] == ["uVar2"]
    assert s.oneriler[0]["olcum"] == [10, 100, 5]


def test_bildirim_kendi_konumunda_degisir():
    # Bildirimin metni daha önce bir dizgide geçiyor: değişiklik dizgiye değil bildirime.
    kod = ('void g(void)\n{\n  puts("  long lVar1;");\n}\n\nvoid f(void)\n{\n  long lVar1;\n\n'
           "  *(int *)(lVar1 + 4) = 0;\n  return;\n}\n")
    s = FX.xtride_dosya_uygula(kod, XTrideTyper(), kip="eski")
    assert 'puts("  long lVar1;");' in s.metin
    assert s.metin.count("void * lVar1;") == 1


def test_long_yalniz_isaretciye_doner():
    # ``long`` somut tamsayı: maske kanıtı (uint8_t) genişliği değiştirir, reddedilir.
    kod = "void f(void)\n{\n  long lVar1;\n\n  lVar1 = lVar1 & 0xff;\n  return;\n}\n"
    s = FX.xtride_dosya_uygula(kod, XTrideTyper(), kip="eski")
    assert s.metin == kod and s.reddedilen == 1
    assert FX.xtride_replacement_ok("long", "uint8_t") is False
    assert FX.xtride_replacement_ok("ulong", "char *") is True


# --- adım (run_xtride_typing) ------------------------------------------------------------------
def _ctx(kip=None, acik=True):
    br = SimpleNamespace(enable_xtride_typing=acik)
    if kip is not None:
        br.tip_kapisi = kip
    return SimpleNamespace(pipeline_context=SimpleNamespace(config=SimpleNamespace(binary_reconstruction=br)))


def _kur(tmp_path: Path) -> Path:
    typed = tmp_path / "reconstructed" / "typed"
    typed.mkdir(parents=True)
    (typed / "FUN_00101000.c").write_text(KOD, encoding="utf-8")
    return typed


def test_adim_eski_oneri_dosyasi_yazmaz_ve_bayt_esit(tmp_path):
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx(), iter_index=0, decompiled_dir=typed, incremental_files=None,
                         stats=stats, errors=[])
    assert (typed / "FUN_00101000.c").read_text(encoding="utf-8") == _eski_mantik(KOD)
    assert not FX.xtride_oneri_dosyasi(typed, 0).exists()
    assert not any(k.startswith("xtride_tip_") for k in stats)
    assert stats["xtride_type_improvements"] == 2


def test_adim_olculmus_oneri_kaydi(tmp_path, monkeypatch):
    monkeypatch.setattr(XT, "XTRIDE_TIP_OLCUMU", {})
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx("olculmus"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats=stats, errors=[])
    assert (typed / "FUN_00101000.c").read_text(encoding="utf-8") == KOD
    yol = FX.xtride_oneri_dosyasi(typed, 0)
    assert yol.name == "xtride_tip_onerileri.json" and yol.parent == typed.parent
    d = json.loads(yol.read_text(encoding="utf-8"))
    assert d["sema"] == FX.XTRIDE_ONERI_SEMASI and d["kip"] == "olculmus" and d["oneri_sayisi"] == 2
    assert sorted(o["ad"] for o in d["dosyalar"]["FUN_00101000"]) == ["lVar1", "uVar2"]
    assert stats["xtride_tip_onerisi_iter0"] == 2 and stats["xtride_type_improvements"] == 0


def test_oneri_dosyasi_yineleme_soneki(tmp_path):
    assert FX.xtride_oneri_dosyasi(tmp_path / "typed_iter1", 1).name == "xtride_tip_onerileri_iter1.json"
    assert FX.xtride_oneri_dosyasi(tmp_path / "typed_iter2", 2).name == "xtride_tip_onerileri_iter2.json"
    assert FX.xtride_oneri_dosyasi(tmp_path / "typed", 0).parent == tmp_path


def test_adim_bilinmeyen_kip_acik_hata(tmp_path):
    typed = _kur(tmp_path)
    with pytest.raises(ValueError):
        FX.run_xtride_typing(ctx=_ctx("bilinmeyen"), iter_index=0, decompiled_dir=typed,
                             incremental_files=None, stats={}, errors=[])


# --- ölçüm betiği (saf işlevler) ---------------------------------------------------------------
def _betik():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "tip_adimi_olc.py"
    spec = importlib.util.spec_from_file_location("tip_adimi_olc_test", yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules["tip_adimi_olc_test"] = m
    spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def T():
    return _betik()


@pytest.mark.parametrize("satir,beklenen", [
    ("  undefined8 local_20;", ("local_20", "undefined8")),
    ("  char *pcVar1;", ("pcVar1", "char *")),
    ("  void * uVar1;", ("uVar1", "void *")),
    ("  undefined1 auStack_48 [32];", ("auStack_48", "undefined1 [32]")),
    ("  return uVar1;", None),
    ("  uVar1 = 0;", None),
    ("  FUN_001(uVar1);", None),
    ("long lVar1;", None),
    ("  goto LAB_0010;", None),
])
def test_bildirim_coz(T, satir, beklenen):
    assert T.bildirim_coz(satir) == beklenen


def test_adim_bagla(T):
    assert T.adim_bagla("long", "long", "void *") == "xtride"
    assert T.adim_bagla("undefined8", "uint64_t", "uint64_t") == "c_type_recoverer"
    assert T.adim_bagla("undefined8", "uint64_t", "void *") == "ikisi"
    assert T.adim_bagla("long", None, "void *") == "eslenemedi"
    assert T.adim_bagla("long", "long", "long") is None


def test_ghidra_sinif(T):
    assert T.ghidra_sinif("void *")["sinif"] == "isaretci"
    assert T.ghidra_sinif("long") == {"sinif": "tamsayi", "genislik": 8, "isaret": "s", "tam": "sint64"}
    assert T.ghidra_sinif("ulong")["isaret"] == "u"
    assert T.ghidra_sinif("undefined8")["sinif"] == "bilgisiz"
    assert T.ghidra_sinif("double")["sinif"] == "kayan"
    assert T.ghidra_sinif("char *")["tam"] == "ptr(char8)"


def test_yargi_ve_dort_goz(T):
    kaynak = {"sinif": "isaretci", "genislik": 8, "isaret": None, "tam": "ptr(agg(foo))", "adlar": [],
              "gosterilen_adlar": ["foo"]}
    y = T.yargi(T.ghidra_sinif("long"), T.ghidra_sinif("void *"), kaynak)
    assert y["eski"]["sinif"] is False and y["yeni"]["sinif"] is True and y["yeni"]["tam"] is False
    assert T.goz(y["eski"]["sinif"], y["yeni"]["sinif"]) == "yd"
    kaynak_int = {"sinif": "tamsayi", "genislik": 8, "isaret": "u", "tam": "uint64", "adlar": ["ulong"]}
    y = T.yargi(T.ghidra_sinif("long"), T.ghidra_sinif("void *"), kaynak_int)
    assert y["eski"]["sinif"] is True and y["eski"]["genislik"] is False   # işaret farklı
    assert T.goz(y["eski"]["sinif"], y["yeni"]["sinif"]) == "dy"
    # bilgisiz hiçbir sınıfa doğru sayılmaz
    y = T.yargi(T.ghidra_sinif("undefined8"), T.ghidra_sinif("uint64_t"), kaynak_int)
    assert y["eski"]["sinif"] is False and y["yeni"]["tam"] is True


def test_kesinlik(T):
    import collections
    k = T.kesinlik(collections.Counter({"yd": 5, "dd": 5, "dy": 5, "yy": 5}))
    assert k["n"] == 20 and k["dogru"] == 10 and k["a14_gecer"] is False
    k = T.kesinlik(collections.Counter({"yd": 300}))
    assert k["a14_gecer"] is True
    assert T.kesinlik(collections.Counter())["wilson_alt"] is None
