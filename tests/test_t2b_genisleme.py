"""T-2b: T-2 kuralının ``t2/2`` genişlemesi (``binary_reconstruction.tip_kapisi = "tutarli2"``).

``tutarli2`` = ``tutarli`` + çağrılanın BİLİNEN imzasıyla dört kullanım biçimi: (a) ``v = f(…);``
(dönüş işaretçi ve atanabilir), (b) ``f(…, &v)`` (parametre ``yeni_tip *``'i alır), (c) ``f(…, v)``
(parametre ``yeni_tip``'i alır), (d) ``v == 0`` / ``v != 0``. ``eski`` ve ``tutarli`` kiplerinin
çıktısı değişmez. Ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/T-2b_on_kayit.md``.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.pipeline.steps import _feedback_typing_extras as FX
from karadul.reconstruction import xtride_typer as XT
from karadul.reconstruction.xtride_typer import CagriImzasi, XTrideTyper, kullanim_tutarliligi

I = CagriImzasi

#: ``lVar1`` işaretçi dönen çağrıdan atanıyor ve boşla karşılaştırılıyor; ``lVar2``'nin çağrılanı
#: tamsayı döndürüyor; ``local_28``'in adresi ``void **`` parametresine veriliyor.
KOD = """void FUN_00102000(long param_1)

{
  long lVar1;
  long lVar2;
  long local_28;

  lVar1 = malloc(0x10);
  if (lVar1 != 0) {
    *(int *)(lVar1 + 4) = 0;
  }
  lVar2 = FUN_00103000(param_1);
  *(int *)(lVar2 + 8) = 1;
  FUN_00104000(param_1,&local_28);
  *(int *)(local_28 + 0x10) = 2;
  return;
}
"""
TANIM_3 = "long FUN_00103000(long param_1)\n\n{\n  return param_1;\n}\n"
TANIM_4 = "void FUN_00104000(long param_1,void **param_2)\n\n{\n  return;\n}\n"
IMZ = {"malloc": I("void *", ("size_t",), False, "tablo"),
       "FUN_00103000": I("long", ("long",), False, "tanim"),
       "FUN_00104000": I("void", ("long", "void **"), False, "tanim")}


def _govde(satirlar: str, bildirim: str = "  long v;\n") -> str:
    return "void h(long a)\n\n{\n" + bildirim + "  long x;\n\n" + satirlar + "  return;\n}\n"


# --- tip karşılaştırma -------------------------------------------------------------------------------
@pytest.mark.parametrize("tip,norm", [
    ("char*", "char *"), ("void * *", "void **"), ("const char *", "const char *"),
    ("unsigned long", "unsigned long"), ("struct stat *", "struct stat *"),
    ("void (*)(int)", None), ("int (*)", None), ("char * const *", None), ("", None),
])
def test_tip_normu(tip, norm):
    assert XT.tip_normu(tip) == norm


@pytest.mark.parametrize("kaynak,hedef,beklenen", [
    ("void *", "void *", True), ("char *", "void *", True), ("void *", "char *", True),
    ("char*", "char *", True), ("void *", "struct stat *", True), ("char **", "void *", True),
    ("const char *", "void *", False), ("const void *", "char *", False),
    ("int *", "char *", False), ("long *", "void **", False), ("long", "void *", False),
    ("void *", "long", False), ("void (*)(void)", "void *", False), ("volatile char *", "void *", False),
])
def test_isaretci_atanabilir(kaynak, hedef, beklenen):
    assert XT.isaretci_atanabilir(kaynak, hedef) is beklenen


# --- (a) çağrı sonucu ataması ----------------------------------------------------------------------
def test_cagri_donusu_tam_cagri():
    k = XT.cagri_donusu_kaniti(" malloc(0x10) ", "void *", IMZ)
    assert k == {"bicim": "cagri_donusu", "cagrilan": "malloc", "tip": "void *", "kaynak": "tablo"}


@pytest.mark.parametrize("sag", [
    "malloc(8) + 8", "(long)malloc(8)", "malloc(8)[0]", "FUN_00103000(a)", "bilinmeyen(a)",
    "*(long *)(a + 8)", "(*pcVar1)(a)", "malloc", "malloc(8) ? a : 0",
])
def test_cagri_donusu_kabul_degil(sag):
    assert XT.cagri_donusu_kaniti(sag, "void *", IMZ) is None


def test_cagri_donusu_imza_yokken_none():
    assert XT.cagri_donusu_kaniti("malloc(8)", "void *", None) is None
    assert XT.cagri_donusu_kaniti("malloc(8)", "void *", {}) is None


def test_cagri_donusu_uyumsuz_isaretci():
    imz = {"f": I("int *", (), False, "tanim"), "g": I("const char *", (), False, "tablo")}
    assert XT.cagri_donusu_kaniti("f()", "char *", imz) is None
    assert XT.cagri_donusu_kaniti("g()", "void *", imz) is None
    assert XT.cagri_donusu_kaniti("f()", "int *", imz) is not None


# --- (b) ``&v`` ve (c) ``v`` argümanı -------------------------------------------------------------
def _konum(metin: str, ad: str = "v"):
    import re
    m = re.search(r"(?<![\w.])" + ad + r"(?!\w)", metin)
    return m.start(), m.end()


@pytest.mark.parametrize("metin,beklenen", [
    ("  g(a,&v);", ("g", 1)), ("  g(&v);", ("g", 0)), ("  g(a, b, &v );", ("g", 2)),
    ("  g(f(a,b),&v);", ("g", 1)), ("  g(a[1],&v);", ("g", 1)),
    ("  x = a && &v;", None), ("  g(a,&v + 1);", None), ("  if (&v) {", None), ("  g(a + &v);", None),
    ("  p->g(&v);", None), ("  x = &v;", None), ("  g(a,&v[0]);", None),
])
def test_arguman_konumu_adres(metin, beklenen):
    b, s = _konum(metin)
    assert XT._arguman_konumu(metin, b, s) == beklenen


def test_arguman_konumu_deger():
    metin = "  g(a,v);"
    b, s = _konum(metin)
    assert XT._arguman_konumu(metin, b, s, adres=False) == ("g", 1)
    assert XT._arguman_konumu(metin, b, s) is None              # ``&`` yok


@pytest.mark.parametrize("param,beklenen", [
    ("void *", True), ("void **", True), ("long *", False), ("undefined8 *", False), ("char **", False),
    ("const void *", True),
])
def test_adres_argumani_parametre_tipi(param, beklenen):
    metin = "  g(a,&v);"
    b, s = _konum(metin)
    imz = {"g": I("void", ("long", param), False, "tanim")}
    k = XT.adres_argumani_kaniti(metin, b, s, "void *", imz)
    assert (k is not None) is beklenen
    if k:
        assert k["bicim"] == "adres_argumani" and k["sira"] == 1 and k["kaynak"] == "tanim"


def test_adres_argumani_konum_disinda_ya_da_imzasiz():
    metin = "  g(a,b,&v);"
    b, s = _konum(metin)
    assert XT.adres_argumani_kaniti(metin, b, s, "void *", {"g": I("void", ("long", "void *"), True, "tablo")}) is None
    assert XT.adres_argumani_kaniti(metin, b, s, "void *", {"h": I("void", ("void *",) * 3, False, "tanim")}) is None


@pytest.mark.parametrize("yeni,param,beklenen", [
    ("void *", "void *", True), ("char *", "void *", True), ("void *", "char *", True),
    ("int *", "char *", False), ("void *", "long", False), ("void *", "const char *", True),
])
def test_deger_argumani(yeni, param, beklenen):
    metin = "  g(a,v);"
    b, s = _konum(metin)
    imz = {"g": I("void", ("long", param), False, "tanim")}
    k = XT.deger_argumani_kaniti(metin, b, s, yeni, imz)
    assert (k is not None) is beklenen
    if k:
        assert k["bicim"] == "deger_argumani"


# --- (d) boş karşılaştırma -------------------------------------------------------------------------
@pytest.mark.parametrize("metin,beklenen", [
    ("  if (v != 0) {", True), ("  if (v == 0) {", True), ("  if ((v != 0x0) && (a == 1)) {", True),
    ("  x = v == 0;", True), ("  if (a || v == NULL) {", True), ("  y = (v != 0) ? 1 : 2;", True),
    ("  if (x + v == 0) {", False), ("  if (v == 0 + a) {", False), ("  if (v <= 0) {", False),
    ("  if (v == 1) {", False), ("  if (v != 0x10) {", False), ("  return v == 0;", False),
    ("  if (v == 0.5) {", False), ("  x == v == 0;", False),
])
def test_bos_karsilastirma(metin, beklenen):
    b, s = _konum(metin)
    assert XT.bos_karsilastirma(metin, b, s) is beklenen


# --- kural: t2/1 ↔ t2/2 -----------------------------------------------------------------------------
T21_ORNEKLERI = [
    _govde("  v = malloc(8);\n  *(int *)(v + 4) = 0;\n"),
    _govde("  *(int *)(v + 4) = 0;\n  if (v != 0) {\n  }\n"),
    _govde("  g(a,&v);\n  *(int *)(v + 4) = 0;\n"),
    _govde("  *(int *)(v + 4) = 0;\n"),
    _govde("  v = 0;\n"),
    _govde(""),
]


@pytest.mark.parametrize("metin", T21_ORNEKLERI)
def test_imzasiz_cagri_t21_ile_bayt_esit(metin):
    """``cagri_imzalari`` verilmezse sonuç T-2'nin ``t2/1`` sonucunun aynısı (``kanit`` alanı yok)."""
    s = kullanim_tutarliligi(metin, "v", "void *")
    assert s["surum"] == XT.KULLANIM_TUTARLI_KURAL_SURUMU == "t2/1"
    assert "kanit" not in s and sorted(s) == ["kullanim", "neden", "surum", "tutarli"]


def test_t22_cagri_donusu_ve_bos_karsilastirma():
    metin = _govde("  v = malloc(8);\n  if (v != 0) {\n    *(int *)(v + 4) = 0;\n  }\n")
    assert kullanim_tutarliligi(metin, "v", "void *")["neden"] == "atama"
    s = kullanim_tutarliligi(metin, "v", "void *", IMZ)
    assert s["tutarli"] and s["surum"] == XT.KULLANIM_TUTARLI2_KURAL_SURUMU == "t2/2"
    assert [k["bicim"] for k in s["kanit"]] == ["cagri_donusu", "bos_karsilastirma"]


def test_t22_tamsayi_atamasi_yine_tutarsiz():
    metin = _govde("  v = malloc(8);\n  v = *(long *)(a + 8);\n")
    s = kullanim_tutarliligi(metin, "v", "void *", IMZ)
    assert not s["tutarli"] and s["neden"] == "atama" and s["kullanim"] == 2


def test_t22_bos_imza_haritasi_yalniz_bos_karsilastirma_ekler():
    a = _govde("  *(int *)(v + 4) = 0;\n  if (v != 0) {\n  }\n")
    b = _govde("  v = malloc(8);\n")
    assert kullanim_tutarliligi(a, "v", "void *", {})["tutarli"]
    assert kullanim_tutarliligi(b, "v", "void *", {})["neden"] == "atama"


def test_t22_karsilastirma_yalniz_bos_sabitle():
    metin = _govde("  *(int *)(v + 4) = 0;\n  if (v == x) {\n  }\n")
    assert kullanim_tutarliligi(metin, "v", "void *", IMZ)["neden"] == "baska_kullanim"


# --- imza haritası ----------------------------------------------------------------------------------
def test_islev_tanimi():
    assert XT.islev_tanimi(TANIM_4) == ("FUN_00104000", I("void", ("long", "void **"), False, "tanim"))
    assert XT.islev_tanimi("void * malloc(size_t __size)\n{\n}\n") == (
        "malloc", I("void *", ("size_t",), False, "tanim"))
    assert XT.islev_tanimi("int f(void)\n{\n}\n") == ("f", I("int", (), False, "tanim"))
    assert XT.islev_tanimi("int p(char *fmt,...)\n{\n}\n") == ("p", I("int", ("char *",), True, "tanim"))
    assert XT.islev_tanimi("/* yalnız yorum */\n") is None
    assert XT.islev_tanimi("// int g(long a)\n{\n}\n") is None


def test_imza_haritasi_tablo_oncelikli_celiski_duser():
    tanimlar = ["void dlerror(void)\n{\n}\n", TANIM_3, "long ayni(long a)\n{\n}\n", "int ayni(long a)\n{\n}\n"]
    tablo = {"dlerror": I("char *", (), False, "tablo")}
    h = XT.cagri_imzalari_kur(tanimlar, tablo)
    assert h["dlerror"].kaynak == "tablo" and h["dlerror"].donus == "char *"
    assert h["FUN_00103000"] == I("long", ("long",), False, "tanim")
    assert "ayni" not in h


def test_tablo_imzalari_bicime_gore():
    elf = FX.xtride_tablo_imzalari("elf")
    macho = FX.xtride_tablo_imzalari("macho")
    assert elf["malloc"].donus.replace(" ", "") == "void*" and elf["malloc"].kaynak == "tablo"
    assert "_malloc" in macho and "malloc" not in macho
    assert FX.xtride_tablo_imzalari(None).keys() == elf.keys()


def test_bicim_okuma(tmp_path):
    assert FX.xtride_bicim(None) is None
    assert FX.xtride_bicim(tmp_path) is None
    (tmp_path / "ghidra_combined_results.json").write_text(json.dumps(
        {"program_info": {"executable_format": "Mac OS X Mach-O"}}), encoding="utf-8")
    assert FX.xtride_bicim(tmp_path) == "macho"
    (tmp_path / "ghidra_combined_results.json").write_text("{bozuk", encoding="utf-8")
    assert FX.xtride_bicim(tmp_path) is None


# --- dosya işlevi ve adım ---------------------------------------------------------------------------
def test_dosya_islevi_tutarli2():
    t = XTrideTyper()
    s = FX.xtride_dosya_uygula(KOD, t, kip="tutarli2", cagri_imzalari=IMZ)
    yazilan = {d["ad"]: d for d in s.degisiklikler}
    assert sorted(yazilan) == ["lVar1", "local_28"]
    assert [k["bicim"] for k in yazilan["lVar1"]["kullanim_kaniti"]] == ["cagri_donusu", "bos_karsilastirma"]
    assert yazilan["local_28"]["kullanim_kaniti"][0]["cagrilan"] == "FUN_00104000"
    assert [(o["ad"], o["neden"]) for o in s.oneriler] == [("lVar2", "kullanim")]
    assert s.oneriler[0]["kullanim"]["surum"] == "t2/2"
    assert "  void * lVar1;" in s.metin and "  long lVar2;" in s.metin and "  void * local_28;" in s.metin


def test_dosya_islevi_eski_ve_tutarli_imzadan_etkilenmez():
    t = XTrideTyper()
    for kip in ("eski", "tutarli"):
        a = FX.xtride_dosya_uygula(KOD, t, kip=kip)
        b = FX.xtride_dosya_uygula(KOD, t, kip=kip, cagri_imzalari=IMZ)
        assert a.metin == b.metin and a.degisiklikler == b.degisiklikler and a.oneriler == b.oneriler
    assert len(FX.xtride_dosya_uygula(KOD, t, kip="tutarli").oneriler) == 3


def test_dosya_islevi_tutarli2_imzasiz_tutarli_ile_ayni_karar():
    t = XTrideTyper()
    a = FX.xtride_dosya_uygula(KOD, t, kip="tutarli")
    b = FX.xtride_dosya_uygula(KOD, t, kip="tutarli2")
    assert a.metin == b.metin and [o["ad"] for o in a.oneriler] == [o["ad"] for o in b.oneriler]


def _ctx(kip=None, static=None):
    br = SimpleNamespace(enable_xtride_typing=True)
    if kip is not None:
        br.tip_kapisi = kip
    pc = SimpleNamespace(config=SimpleNamespace(binary_reconstruction=br))
    if static is not None:
        pc.workspace = SimpleNamespace(get_stage_dir=lambda ad: static if ad == "static" else None)
    return SimpleNamespace(pipeline_context=pc)


def _kur(tmp_path: Path) -> Path:
    typed = tmp_path / "reconstructed" / "typed"
    typed.mkdir(parents=True)
    (typed / "FUN_00102000.c").write_text(KOD, encoding="utf-8")
    (typed / "FUN_00103000.c").write_text(TANIM_3, encoding="utf-8")
    (typed / "FUN_00104000.c").write_text(TANIM_4, encoding="utf-8")
    return typed


def test_adim_tutarli2_kayit_ve_kanit(tmp_path):
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx("tutarli2"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats=stats, errors=[])
    metin = (typed / "FUN_00102000.c").read_text(encoding="utf-8")
    assert "  void * lVar1;" in metin and "  long lVar2;" in metin and "  void * local_28;" in metin
    d = json.loads(FX.xtride_oneri_dosyasi(typed, 0).read_text(encoding="utf-8"))
    assert d["kip"] == "tutarli2" and d["kullanim_kurali"] == "t2/2"
    assert d["bildirime_yazilan"] == 2 and d["bildirime_yazilan_kanitli"] == 2 and d["oneri_sayisi"] == 1
    assert sorted(x["ad"] for x in d["kanitli_dosyalar"]["FUN_00102000"]) == ["lVar1", "local_28"]
    assert d["cagri_imzasi_sayisi"] > 100                      # tablo + üç tanım
    assert stats["xtride_tip_kanitli_iter0"] == 2 and stats["tip_kapisi_iter0"] == "tutarli2"


def test_adim_tutarli_kaydinda_t2b_alani_yok(tmp_path):
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx("tutarli"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats=stats, errors=[])
    d = json.loads(FX.xtride_oneri_dosyasi(typed, 0).read_text(encoding="utf-8"))
    assert d["kullanim_kurali"] == "t2/1" and d["bildirime_yazilan"] == 0
    assert not {"bildirime_yazilan_kanitli", "kanitli_dosyalar", "cagri_imzasi_sayisi"} & set(d)
    assert not any("kanitli" in k for k in stats)


def test_adim_macho_bicimi_static_dizininden(tmp_path):
    """Mach-O'da koddaki ad ``_malloc``: biçim ``static/ghidra_combined_results.json``'dan okunur."""
    typed = tmp_path / "reconstructed" / "typed"
    typed.mkdir(parents=True)
    (typed / "f.c").write_text(KOD.replace("malloc(", "_malloc("), encoding="utf-8")
    static = tmp_path / "static"
    static.mkdir()
    (static / "ghidra_combined_results.json").write_text(json.dumps(
        {"program_info": {"executable_format": "Mac OS X Mach-O"}}), encoding="utf-8")
    FX.run_xtride_typing(ctx=_ctx("tutarli2", static), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats={}, errors=[])
    assert "  void * lVar1;" in (typed / "f.c").read_text(encoding="utf-8")
    typed2 = tmp_path / "b" / "typed"
    typed2.mkdir(parents=True)
    (typed2 / "f.c").write_text(KOD.replace("malloc(", "_malloc("), encoding="utf-8")
    FX.run_xtride_typing(ctx=_ctx("tutarli2"), iter_index=0, decompiled_dir=typed2,
                         incremental_files=None, stats={}, errors=[])
    assert "  long lVar1;" in (typed2 / "f.c").read_text(encoding="utf-8")   # biçim bilinmez: ELF adı


def test_kip_okuma_tutarli2():
    cfg = SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi="tutarli2"))
    assert XT.tip_kapisi_kipi(cfg) == "tutarli2"
    with pytest.raises(ValueError):
        XT.tip_kapisi_kipi(SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi="tutarli3")))
