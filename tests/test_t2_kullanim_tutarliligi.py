"""T-2: XTRIDE'da kullanım tutarlılığı (``binary_reconstruction.tip_kapisi = "tutarli"``).

``tutarli`` kip bir tip değişikliğini ancak (a) T-1'in isabet tablosundan geçiyorsa ve (b) değişkenin
gövdedeki BÜTÜN kullanımları yeni tiple de geçerliyse bildirime yazar; öbürü öneri kaydına iner.
``eski`` ve ``olculmus`` kiplerinin çıktısı değişmez.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.pipeline.steps import _feedback_typing_extras as FX
from karadul.reconstruction import xtride_typer as XT
from karadul.reconstruction.xtride_typer import XTrideTyper, kullanim_tutarliligi

DEPO = Path(__file__).resolve().parents[1]

#: ``in_x4`` hiç atanmıyor, yalnız dönüşümlü toplam tabanı: tutarlı. ``lVar1`` tamsayı atanıyor: tutarsız.
KOD = """void FUN_00101000(long param_1,char *param_2)

{
  long lVar1;
  long in_x4;
  ulong uVar3;
  int iVar2;

  lVar1 = *(long *)(param_1 + 8);
  *(int *)(lVar1 + 4) = 0;
  if (*(char *)(in_x4 + 1) != '\\0') {
    uVar3 = *(ulong *)(in_x4 + (uVar3 & 0xff) * 8 + (long)iVar2);
  }
  return;
}
"""


def _govde(satirlar: str, bildirim: str = "") -> str:
    return ("void f(long param_1,char *param_2,int param_3)\n\n{\n  long v;\n  long n;\n  ulong u;\n"
            "  char *pc;\n" + bildirim + "\n" + satirlar + "\n  return;\n}\n")


# --- kural: kabul edilen kullanımlar --------------------------------------------------------------
@pytest.mark.parametrize("satir", [
    "  n = *(long *)(v + 8);",
    "  n = *(long *)(v);",
    "  *(uint8_t *)(v + -1 + n) = 0x5f;",
    "  n = *(ulong *)(v + n * 8);",
    "  n = *(int *)(v + (u & 0xffffffff) + 8);",
    "  n = *(int *)(v + (ulong)pc);",
    "  n = (long)(v + 8);",
    "  n = (long)v;",
    "  pc = (char *)v;",
    "  n = *(long *)(v - param_1);",
    "  n = *(long *)(v + param_3);",
    "  n = *(char *)(v + (n + 1));",
    "  n = *(long *)(v + *(long *)(param_1 + 8));",
    "  v = 0;\n  n = *(long *)(v + 8);",
])
def test_tutarli_kullanimlar(satir):
    s = kullanim_tutarliligi(_govde(satir), "v", "void *")
    assert s["tutarli"] is True and s["neden"] is None and s["kullanim"] >= 1
    assert s["surum"] == XT.KULLANIM_TUTARLI_KURAL_SURUMU


# --- kural: tutarsız kullanımlar ve nedenleri ------------------------------------------------------
@pytest.mark.parametrize("satir,neden", [
    ("  v = *(long *)(param_1 + 8);\n  n = *(int *)(v + 4);", "atama"),
    ("  v = param_1 + 0x60;", "atama"),
    ("  v = FUN_00102000(n);", "atama"),
    ("  v = (long)pc;", "atama"),
    ("  n = (long)pc - v;", "baska_kullanim"),
    ("  n = v;", "baska_kullanim"),
    ("  FUN_00102000(v,0);", "baska_kullanim"),
    ("  FUN_00102000(v + 8,0);", "baska_kullanim"),
    ("  if (v != 0) {\n  }", "baska_kullanim"),
    ("  return v;", "baska_kullanim"),
    ("  n = v * 8;", "baska_kullanim"),
    ("  n = *(long *)(v * 8 + n);", "baska_kullanim"),
    ("  n = *(long *)(n + v);", "baska_kullanim"),
    ("  n = *(long *)(v + pc);", "toplam_terimi"),
    ("  n = *(long *)(v + FUN_00102000());", "toplam_terimi"),
    ("  n = *(long *)(v + bilinmeyen);", "toplam_terimi"),
    ("  n = *(long *)(v + *(char **)(param_1 + 8));", "toplam_terimi"),
    ("  n = *(long *)(v + (char *)pc);", "toplam_terimi"),
    ("  n = *(long *)(v + pc[1]);", "toplam_terimi"),
    ("  n = *(long *)(v & 0xff);", "baska_kullanim"),
    ("  n = *(long *)(v + n & 0xff);", "baska_kullanim"),
    ("  n = (double)v;", "baska_kullanim"),
    ("  n = (long)v[2];", "baska_kullanim"),
])
def test_tutarsiz_kullanimlar(satir, neden):
    s = kullanim_tutarliligi(_govde(satir), "v", "void *")
    assert s["tutarli"] is False and s["neden"] == neden


def test_tek_tutarsiz_kullanim_yeter():
    s = kullanim_tutarliligi(_govde("  n = *(long *)(v + 8);\n  n = *(long *)(v + 16);\n  n = v;"), "v", "void *")
    assert s == {"tutarli": False, "kullanim": 3, "neden": "baska_kullanim",
                 "surum": XT.KULLANIM_TUTARLI_KURAL_SURUMU}


def test_kullanimi_olmayan_degisken_tutarli_sayilmaz():
    s = kullanim_tutarliligi(_govde("  n = 1;"), "v", "void *")
    assert s["tutarli"] is False and s["neden"] == "kullanim_yok" and s["kullanim"] == 0


def test_isaretci_olmayan_tip():
    assert kullanim_tutarliligi(_govde("  n = *(long *)(v + 8);"), "v", "double")["neden"] == "isaretci_degil"


def test_yorum_ve_dizgi_kullanim_degil():
    kod = _govde('  n = *(long *)(v + 8);\n  /* v = 5; */\n  // n = v;\n  puts("v = v");')
    s = kullanim_tutarliligi(kod, "v", "void *")
    assert s["tutarli"] is True and s["kullanim"] == 1


def test_bildirim_satiri_kullanim_degil_ve_ad_sinirlari():
    # ``v2`` / ``xv`` başka değişken; bildirim satırı sayılmaz.
    kod = _govde("  n = *(long *)(v + 8);\n  n = v2;\n  n = xv;", "  long v2;\n  long xv;")
    assert kullanim_tutarliligi(kod, "v", "void *") == {
        "tutarli": True, "kullanim": 1, "neden": None, "surum": XT.KULLANIM_TUTARLI_KURAL_SURUMU}


# --- adım ölçeği -----------------------------------------------------------------------------------
@pytest.mark.parametrize("tip,bayt", [
    ("void *", True), ("char *", True), ("const char *", True), ("uint8_t *", True), ("byte *", True),
    ("unsigned char *", True), ("sqlite3_stmt *", False), ("long *", False), ("char **", False),
    ("Bytef *", False), ("void", False),
])
def test_bayt_adimli_isaretci(tip, bayt):
    assert XT.bayt_adimli_isaretci(tip) is bayt


def test_adim_olcegi_terimli_toplam_tutarsiz():
    kod = _govde("  n = *(long *)(v + 8);")
    assert kullanim_tutarliligi(kod, "v", "sqlite3_stmt *")["neden"] == "adim_olcegi"
    assert kullanim_tutarliligi(kod, "v", "char *")["tutarli"] is True
    # terimsiz taban ve doğrudan dönüşüm adımdan bağımsız
    assert kullanim_tutarliligi(_govde("  n = *(long *)(v);\n  pc = (char *)v;"), "v", "sqlite3_stmt *")["tutarli"]


# --- terim sınıflayıcı -----------------------------------------------------------------------------
@pytest.mark.parametrize("terim,beklenen", [
    ("8", True), ("0x10", True), ("-1", True), ("n", True), ("pc", False), ("yok", False),
    ("n * 8", True), ("(ulong)pc", True), ("(char *)n", False), ("(n & 0xff)", True),
    ("(n + 1)", True), ("(n + pc)", False), ("(n << 3)", True), ("*(long *)(n + 8)", True),
    ("*(char **)(n + 8)", False), ("*pc", False), ("f(n)", False), ("pc[1]", False), ("", False),
    ("(n || pc)", False), ("(n && pc)", False),
])
def test_terim_tamsayi(terim, beklenen):
    assert XT.terim_tamsayi(terim, frozenset({"n", "u"})) is beklenen


def test_terimler_saf_toplam_degilse_none():
    assert XT._terimler("v + a - b * c") == ["v", "a", "b * c"]
    assert XT._terimler("v + -1 + n") == ["v", "-1", "n"]
    assert XT._terimler("v + (a & 3)") == ["v", "(a & 3)"]
    for ifade in ("v + a & 3", "v == 0", "v, 1", "v = 1", "v ? a : b", "p->f + 1", "v++ + 1", "v < 3"):
        assert XT._terimler(ifade) is None


def test_tamsayi_adlari_yerel_ve_parametre():
    adlar = XT.tamsayi_adlari(_govde("  n = 1;"))
    assert {"v", "n", "u", "param_1", "param_3"} <= adlar
    assert "pc" not in adlar and "param_2" not in adlar


# --- kip ve dosya işlevi ---------------------------------------------------------------------------
def test_kip_listesi_ve_okuma():
    assert XT.TIP_KAPISI_KIPLERI == ("eski", "olculmus", "tutarli", "tutarli2")  # T-2b: tutarli2 eklendi
    cfg = SimpleNamespace(binary_reconstruction=SimpleNamespace(tip_kapisi="tutarli"))
    assert XT.tip_kapisi_kipi(cfg) == "tutarli"
    # alan ayarda hiç yokken yedek öntanım (config yaması yokken de var iken de aynı yol)
    assert XT.tip_kapisi_kipi(SimpleNamespace(binary_reconstruction=SimpleNamespace())) == "eski"


def test_ayar_ontanimi_eski():
    from karadul.config import Config
    assert getattr(Config().binary_reconstruction, "tip_kapisi", "eski") == "eski"


def test_tutarli_kip_yalniz_tutarli_degisikligi_yazar():
    typer = XTrideTyper()
    eski = FX.xtride_dosya_uygula(KOD, typer, kip="eski")
    assert {d["ad"] for d in eski.degisiklikler} == {"lVar1", "in_x4"}
    s = FX.xtride_dosya_uygula(KOD, typer, kip="tutarli")
    assert [d["ad"] for d in s.degisiklikler] == ["in_x4"]
    assert "  void * in_x4;" in s.metin and "  long lVar1;" in s.metin
    (o,) = s.oneriler
    assert o["ad"] == "lVar1" and o["neden"] == XT.ONERI_NEDENI_KULLANIM == "kullanim"
    assert o["kullanim"]["tutarli"] is False and o["kullanim"]["neden"] == "atama"
    assert o["yeni"] == "void *" and o["eski"] == "long" and o["satir"] == "long->isaretci"
    # gövde değişmez: yalnız bir bildirim satırı farklı
    fark = [(a, b) for a, b in zip(KOD.splitlines(), s.metin.splitlines()) if a != b]
    assert fark == [("  long in_x4;", "  void * in_x4;")]


def test_tutarli_kip_eski_kipin_alt_kumesi():
    typer = XTrideTyper()
    eski = FX.xtride_dosya_uygula(KOD, typer, kip="eski")
    tut = FX.xtride_dosya_uygula(KOD, typer, kip="tutarli")
    assert {d["ad"] for d in tut.degisiklikler} < {d["ad"] for d in eski.degisiklikler}
    assert {d["ad"] for d in tut.degisiklikler} | {o["ad"] for o in tut.oneriler} == \
        {d["ad"] for d in eski.degisiklikler}


def test_tutarli_kip_once_isabet_tablosu(monkeypatch):
    # Tablo boşken hiçbir satır geçmez: tutarlı kullanım bile yazılmaz, neden ``olcum``.
    monkeypatch.setattr(XT, "XTRIDE_TIP_OLCUMU", {})
    s = FX.xtride_dosya_uygula(KOD, XTrideTyper(), kip="tutarli")
    assert s.degisiklikler == [] and s.metin == KOD
    assert {o["ad"]: o["neden"] for o in s.oneriler} == {"lVar1": "olcum", "in_x4": "olcum"}
    assert all("kullanim" not in o for o in s.oneriler)


def test_tutarli_kip_ulong_isabet_tablosunda_elenir():
    kod = KOD.replace("  long in_x4;", "  ulong in_x4;")
    s = FX.xtride_dosya_uygula(kod, XTrideTyper(), kip="tutarli")
    assert s.degisiklikler == []
    assert {o["ad"]: o["neden"] for o in s.oneriler} == {"lVar1": "kullanim", "in_x4": "olcum"}


def test_eski_ve_olculmus_kip_degismedi():
    typer = XTrideTyper()
    eski = FX.xtride_dosya_uygula(KOD, typer, kip="eski")
    assert "  void * lVar1;" in eski.metin and "  void * in_x4;" in eski.metin and eski.oneriler == []
    olc = FX.xtride_dosya_uygula(KOD, typer, kip="olculmus")
    assert olc.metin == eski.metin                      # long -> işaretçi satırı tablodan geçiyor
    assert olc.oneriler == [] and all("neden" not in d for d in olc.degisiklikler)


def test_onceki_kabul_sonraki_adayin_terimini_etkiler():
    # ``in_x5`` kabul edilince artık tamsayı terimi değildir: ``in_x4 + in_x5`` işaretçi + işaretçi olur.
    kod = ("void f(void)\n\n{\n  long in_x5;\n  long in_x4;\n  long n;\n\n"
           "  n = *(long *)(in_x5 + 8);\n  n = *(long *)(in_x4 + (long)in_x5);\n"
           "  n = *(int *)(in_x4 + in_x5);\n  return;\n}\n")
    s = FX.xtride_dosya_uygula(kod, XTrideTyper(), kip="tutarli")
    assert [d["ad"] for d in s.degisiklikler] == ["in_x4"]
    assert {o["ad"]: o["kullanim"]["neden"] for o in s.oneriler} == {"in_x5": "baska_kullanim"}
    for d in s.degisiklikler:                            # yazılan, son metinde de (öbür kabullerle) tutarlı
        assert kullanim_tutarliligi(s.metin, d["ad"], d["yeni"])["tutarli"] is True
    # Karar metnin O ANKİ hâlinden: öbür değişken bildirimde işaretçiyse terim artık tamsayı değil.
    isaretcili = kod.replace("  long in_x5;", "  void * in_x5;")
    assert kullanim_tutarliligi(kod, "in_x4", "void *")["tutarli"] is True
    assert kullanim_tutarliligi(isaretcili, "in_x4", "void *")["neden"] == "toplam_terimi"


# --- adım: öneri kaydı ------------------------------------------------------------------------------
def _ctx(kip=None):
    br = SimpleNamespace(enable_xtride_typing=True)
    if kip is not None:
        br.tip_kapisi = kip
    return SimpleNamespace(pipeline_context=SimpleNamespace(config=SimpleNamespace(binary_reconstruction=br)))


def _kur(tmp_path: Path) -> Path:
    typed = tmp_path / "reconstructed" / "typed"
    typed.mkdir(parents=True)
    (typed / "FUN_00101000.c").write_text(KOD, encoding="utf-8")
    return typed


def test_adim_tutarli_oneri_kaydi(tmp_path):
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx("tutarli"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats=stats, errors=[])
    metin = (typed / "FUN_00101000.c").read_text(encoding="utf-8")
    assert "  void * in_x4;" in metin and "  long lVar1;" in metin
    d = json.loads(FX.xtride_oneri_dosyasi(typed, 0).read_text(encoding="utf-8"))
    assert d["kip"] == "tutarli" and d["sema"] == FX.XTRIDE_ONERI_SEMASI
    assert d["oneri_sayisi"] == 1 and d["kullanim_onerisi"] == 1 and d["bildirime_yazilan"] == 1
    assert d["kullanim_kurali"] == XT.KULLANIM_TUTARLI_KURAL_SURUMU
    (o,) = d["dosyalar"]["FUN_00101000"]
    assert o["ad"] == "lVar1" and o["neden"] == "kullanim" and o["kullanim"]["neden"] == "atama"
    assert stats["xtride_type_improvements"] == 1 and stats["xtride_tip_onerisi_iter0"] == 1
    assert stats["xtride_tip_onerisi_kullanim_iter0"] == 1 and stats["tip_kapisi_iter0"] == "tutarli"


def test_adim_olculmus_kaydinda_t2_alani_yok(tmp_path, monkeypatch):
    monkeypatch.setattr(XT, "XTRIDE_TIP_OLCUMU", {})
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx("olculmus"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats=stats, errors=[])
    d = json.loads(FX.xtride_oneri_dosyasi(typed, 0).read_text(encoding="utf-8"))
    assert sorted(d) == ["dosyalar", "kip", "oneri_sayisi", "sema", "tablo_kaynagi", "yineleme"]
    assert all(sorted(o) == ["ad", "eski", "guven", "kanit", "kaynak", "olcum", "satir", "wilson_alt", "yeni"]
               for v in d["dosyalar"].values() for o in v)
    assert not any("kullanim" in k for k in stats)


def test_adim_eski_kip_kayit_yazmaz(tmp_path):
    typed = _kur(tmp_path)
    stats: dict = {}
    FX.run_xtride_typing(ctx=_ctx(), iter_index=0, decompiled_dir=typed, incremental_files=None,
                         stats=stats, errors=[])
    assert not FX.xtride_oneri_dosyasi(typed, 0).exists()
    assert not any(k.startswith(("xtride_tip_", "tip_kapisi")) for k in stats)
    assert stats["xtride_type_improvements"] == 2


def test_tip_onerisi_ad_onerisiyle_ayni_kayitta_cakismaz(tmp_path):
    """Hüküm 7: tip önerisi kendi dosyasına iner; ad önerisi satırı (GK-AD4) taşıyan metne ve
    köken kaydına (``naming_provenance.json``) dokunmaz, aynı değişken iki kayıtta ayrı ayrı durur."""
    from karadul.core import yerel_ad_olcumu as YA

    typed = _kur(tmp_path)
    rec = typed.parent
    src = rec / "src"
    src.mkdir()
    # GK-AD4'ün gerçek kayıtları: c_namer'ın öneri dosyası (src/) ve R1'inki (reconstructed/).
    karar = {"olcum_satiri": "local_var", "dogru": 3, "n": 40, "wilson_alt": 0.03}
    ad_onerisi = YA.oneri_kaydi("lVar1", "node", "local_var", karar)
    YA.oneri_dosyasi_yaz(src / YA.ONERI_DOSYASI, "c_namer", {"FUN_00101000": [ad_onerisi]}, ["FUN_00101000"])
    YA.oneri_dosyasi_yaz(rec / YA.ONERI_DOSYASI_R1, "semantic_namer",
                         {"FUN_00101000": [YA.oneri_kaydi("in_x4", "ctx", "type_heuristic", karar)]},
                         ["FUN_00101000"])
    once = {p.name: p.read_bytes() for p in (src / YA.ONERI_DOSYASI, rec / YA.ONERI_DOSYASI_R1)}
    toplanan_once = YA.onerileri_topla(rec)
    (satir,) = YA.oneri_satirlari([ad_onerisi])
    dosya = typed / "FUN_00101000.c"
    dosya.write_text("/**\n * " + satir + "\n */\n" + KOD, encoding="utf-8")

    FX.run_xtride_typing(ctx=_ctx("tutarli"), iter_index=0, decompiled_dir=typed,
                         incremental_files=None, stats={}, errors=[])

    # Ad önerisi kayıtları bayt bayt aynı; belge bloğunun okuduğu liste değişmedi.
    assert {p.name: p.read_bytes() for p in (src / YA.ONERI_DOSYASI, rec / YA.ONERI_DOSYASI_R1)} == once
    assert YA.onerileri_topla(rec) == toplanan_once
    assert [o["ad"] for o in toplanan_once["FUN_00101000"]] == ["node", "ctx"]
    # Tip önerisi ayrı dosyada ve ayrı şemada: ad önerisi okuyucusu onu ad kaydı saymaz.
    tip_yolu = FX.xtride_oneri_dosyasi(typed, 0)
    assert tip_yolu.parent == rec and tip_yolu.name not in (YA.ONERI_DOSYASI, YA.ONERI_DOSYASI_R1)
    d = json.loads(tip_yolu.read_text(encoding="utf-8"))
    assert d["sema"] == FX.XTRIDE_ONERI_SEMASI != YA.ONERI_SEMASI and "schema" not in d
    assert YA._oku(tip_yolu) is None
    # Aynı değişken iki kayıtta ayrı ayrı durur: adı (lVar1 → node) ve tipi (lVar1: void *).
    (tip_onerisi,) = d["dosyalar"]["FUN_00101000"]
    assert tip_onerisi["ad"] == "lVar1" and tip_onerisi["yeni"] == "void *"
    assert "ghidra_adi" not in tip_onerisi and "kanal" not in tip_onerisi
    # Yorumdaki ``@oneri lVar1 -> node`` satırı kullanım sayılmadı; metinde olduğu gibi duruyor.
    metin = dosya.read_text(encoding="utf-8")
    assert satir in metin and "  long lVar1;" in metin and "  void * in_x4;" in metin


# --- ölçüm betiği (saf işlevler) -------------------------------------------------------------------
@pytest.fixture(scope="module")
def TT():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "tip_tutarlilik_olc.py"
    spec = importlib.util.spec_from_file_location("tip_tutarlilik_olc_test", yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules["tip_tutarlilik_olc_test"] = m
    spec.loader.exec_module(m)
    return m


def test_betik_adaylar_ve_geri_alma(TT):
    typer = XTrideTyper()
    x = FX.xtride_dosya_uygula(KOD, typer, kip="eski").metin
    aday = TT.xtride_adaylari(KOD, x)
    assert aday == {"lVar1": ("long", "void *"), "in_x4": ("long", "void *")}
    geri, yok = TT.geri_al(x, aday)
    assert geri == KOD and yok == 0
    tek, _ = TT.geri_al(x, aday, haric="in_x4")
    assert "  void * in_x4;" in tek and "  long lVar1;" in tek
    assert TT.geri_al(KOD, aday) == (KOD, 2)             # yeni tipte bildirim yok: bulunamayan sayılır


def test_betik_hakem_hukmu_hata_kumesi_farki(TT):
    taban = {"durum": "tamam", "hata_K": 1, "hatalar": [["kendi", 10, "cagri_tip"]], "kesik": False}
    ayni = {"durum": "tamam", "hata_K": 1, "hatalar": [["kendi", 10, "cagri_tip"]], "kesik": False}
    # toplam aynı ama bir hata gitmiş, başka bir hata gelmiş: tutarsız
    takas = {"durum": "tamam", "hata_K": 1, "hatalar": [["kendi", 9, "deger_tip_uyusmazligi"]], "kesik": False}
    azalan = {"durum": "tamam", "hata_K": 0, "hatalar": [], "kesik": False}
    assert TT.hakem_hukmu(taban, ayni) == "tutarli"
    assert TT.hakem_hukmu(taban, takas) == "tutarsiz" and TT.hata_farki(taban, takas) == (1, 1)
    assert TT.hakem_hukmu(taban, azalan) == "tutarli" and TT.hata_farki(taban, azalan) == (0, 1)
    assert TT.hakem_hukmu(taban, {"durum": "zaman_asimi"}) == "olculemedi"
    assert TT.hakem_hukmu(None, ayni) == "olculemedi"


def test_betik_uyusma_tablosu(TT):
    k = [{"hakem": "tutarli", "kural": True}, {"hakem": "tutarsiz", "kural": False},
         {"hakem": "tutarsiz", "kural": True}, {"hakem": "tutarli", "kural": None},
         {"hakem": "olculemedi", "kural": True}]
    u = TT.uyusma_tablosu(k)
    assert u["n"] == 3 and u["uyusan"] == 2 and u["uyusma"] == round(2 / 3, 4)
    assert u["tablo"]["disarida"] == 2 and u["tablo"]["kural_tutarli__hakem_tutarsiz"] == 1


def test_betik_kullanim_satirlari(TT):
    assert TT.kullanim_satirlari(KOD, "in_x4") == [
        "if (*(char *)(in_x4 + 1) != '\\0') {",
        "uVar3 = *(ulong *)(in_x4 + (uVar3 & 0xff) * 8 + (long)iVar2);"]


def test_betik_cikti_girdi_kokunun_icinde_olamaz(TT, tmp_path):
    with pytest.raises(SystemExit):
        TT._cikti_denetle(tmp_path / "girdi" / "alt", [tmp_path / "girdi"])
    with pytest.raises(SystemExit):
        TT._cikti_denetle(tmp_path / "girdi", [tmp_path / "girdi"])
    assert TT._cikti_denetle(tmp_path / "cikti", [tmp_path / "girdi"]).is_dir()
