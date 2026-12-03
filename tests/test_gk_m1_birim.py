"""GK-M1: ``gerikurma/birim.py`` (derleme birimi) ve ``pipeline/steps/geri_kurma.py`` (bayraklı adım).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-M1_on_kayit.md``.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from karadul.pipeline.context import StepContext
from karadul.pipeline.steps import geri_kurma as ADIM
from karadul.reconstruction.c_project_builder import target_triple
from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import imza_tablosu as I
from karadul.reconstruction.gerikurma import tip_kumesi as T

DEPO = Path(__file__).resolve().parents[1]

TYPES_H = ("#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char undefined;\n"
           "typedef unsigned char undefined1;\ntypedef unsigned long undefined8;\n#endif\n")
ELF_AARCH64 = {"processor": "AARCH64", "address_size": 64,
               "executable_format": "Executable and Linking Format (ELF)"}


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


GOVDE_A = ("long f(void)\n{\n  if (DAT_00222a00 != 0) {\n    return strlen((char *)0);\n  }\n"
           "  return g(1);\n}")
GOVDE_B = "void g(void *p);\nvoid h(void)\n{\n  g(&DAT_00401000);\n}"
GOVDE_C = "int g(int x)\n{\n  return x + 1;\n}"


def _dokum():
    def k(ad, boyut, tip):
        return {"ad": ad, "adres": "00100000", "boyut": boyut, "tip": tip, "tur": "tanimsiz", "kume": "tanimli"}
    return {"sema": "karadul-ghidra-data/1", "durum": "tamam",
            "kayitlar": [k("DAT_00222a00", 8, "undefined8"), k("DAT_00401000", 8, "undefined8")]}


def _yapay(tmp_path: Path, dokum: bool = True, program: dict | None = ELF_AARCH64,
           function_index: dict | None = None) -> tuple[Path, Path]:
    proje = tmp_path / "out" / "src"
    (proje / "src" / "alt").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(TYPES_H, encoding="utf-8")
    (proje / "src" / "a.c").write_text(_birim("f", "00001000", GOVDE_A), encoding="utf-8")
    (proje / "src" / "alt" / "b.c").write_text(_birim("h", "00002000", GOVDE_B), encoding="utf-8")
    (proje / "src" / "alt" / "c.c").write_text(_birim("g", "00003000", GOVDE_C), encoding="utf-8")
    (proje / "naming_map.json").write_text("{}\n", encoding="utf-8")
    if function_index is not None:
        (proje / "function_index.json").write_text(json.dumps(function_index), encoding="utf-8")
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": [
        {"name": "g", "address": "00003000", "signature": "int g(int x)", "return_type": "int",
         "parameters": [{"name": "x", "type": "int"}]}]}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": [{"name": "strlen", "type": "U"}]}),
                                         encoding="utf-8")
    if program is not None:
        (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": program}),
                                                             encoding="utf-8")
    if dokum:
        (statik / "ghidra_data.json").write_text(json.dumps(_dokum()), encoding="utf-8")
    return proje, statik


def _agac_ozeti(kok: Path, dislanan: str | None = None) -> dict[str, str]:
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()
            and not (dislanan and str(p.relative_to(kok)).startswith(dislanan + "/"))}


def _betik():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
    spec = importlib.util.spec_from_file_location("gk_m1_urun_onsoz_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Yol ve komut
# ---------------------------------------------------------------------------
def test_onsoz_yolu_birim_yolunu_yansitir():
    assert BR.onsoz_yolu("src/a.c") == "geri_kurma/onsoz/src/a.c.h"
    assert BR.onsoz_yolu("src/alt/B.c") == "geri_kurma/onsoz/src/alt/B.c.h"
    # birebir: farklı birim → farklı önsöz (büyük / küçük harf dahil)
    assert BR.onsoz_yolu("src/x.c") != BR.onsoz_yolu("src/X.c")


@pytest.mark.parametrize("kotu", ["", "/abs/a.c", "src/../a.c"])
def test_onsoz_yolu_goreli_olmayan_reddedilir(kotu):
    with pytest.raises(ValueError):
        BR.onsoz_yolu(kotu)


def test_derleme_argumanlari_olcum_kolunun_bayraklari():
    assert BR.derleme_argumanlari("src/a.c", "aarch64-unknown-linux-gnu") == [
        "clang", "--target=aarch64-unknown-linux-gnu", "-std=c11", "-Iinclude",
        "-include", "include/types.h", "-include", "geri_kurma/onsoz/src/a.c.h", "-c", "src/a.c"]
    assert BR.derleme_argumanlari("src/a.c", None) == [
        "clang", "-std=c11", "-Iinclude", "-include", "include/types.h",
        "-include", "geri_kurma/onsoz/src/a.c.h", "-c", "src/a.c"]


def test_derleme_kaydi_dizin_mutlak(tmp_path):
    k = BR.derleme_kaydi(tmp_path, "src/a.c", None)
    assert k["directory"] == str(tmp_path) and k["file"] == "src/a.c"
    assert k["arguments"][-1] == "src/a.c"


# ---------------------------------------------------------------------------
# Önsöz = ölçüm kolunun önsözü (tek tanım)
# ---------------------------------------------------------------------------
def test_dokum_varken_k4_dokum_yokken_k3(tmp_path):
    p1, s1 = _yapay(tmp_path / "1", dokum=True)
    p2, s2 = _yapay(tmp_path / "2", dokum=False)
    g1, g2 = BR.girdi_oku(p1, s1), BR.girdi_oku(p2, s2)
    assert (BR.kip(g1), BR.kip(g2)) == ("K4", "K3")
    e1, _ = BR.onsozler(g1)
    e2, o2 = BR.onsozler(g2)
    assert {"DAT_00222a00", "DAT_00401000"} <= set(e1.veri_kararlari)
    assert e2.veri_kararlari == {} and e2.veri_dokumu_durumu is None
    # döküm yokken uydurma veri bildirimi yok: veri bildirimi dökümsüz evrenin (K3) yazdığıdır
    k3 = B.evren_kur(g2.birimler, g2.islevler, g2.semboller, T.tip_kumesi(TYPES_H),
                     imza_tablosu=I.Arayici(BR.bicim(g2), frozenset()), veri_dokumu=None)
    assert {k: v.metin for k, v in o2.items()} == {k: B.birim_onsozu(g2.birimler[k], k3).metin
                                                    for k in g2.birimler}


@pytest.mark.parametrize("kol,dokum", [("K4", True), ("K3", False)])
def test_onsoz_olcum_kolu_ile_bayt_esit(tmp_path, kol, dokum):
    U = _betik()
    proje, statik = _yapay(tmp_path, dokum=dokum)
    g = U.Girdi("debian/cat", proje, statik)
    u = U.uret(kol, g, U.OO.birimleri_oku(proje))
    _, on = BR.onsozler(BR.girdi_oku(proje, statik))
    assert list(on) == list(u.onsozler)
    assert all(on[k].metin == u.onsozler[k].metin for k in on)
    assert BR.onsoz_kume_ozeti(on) == U.OO.onsoz_kume_ozeti(u.onsozler)


def test_c_adlari_function_index_ten_ariciya(tmp_path, monkeypatch):
    dizin = {"fonksiyonlar": [{"birim": "src/a.c", "c_adi": "strlen"}, {"birim": "src/alt/b.c"}]}
    proje, statik = _yapay(tmp_path, function_index=dizin)
    gorulen = []
    gercek = I.Arayici

    def kayitci(bicim, c_adlari=()):
        gorulen.append((bicim, frozenset(c_adlari)))
        return gercek(bicim, c_adlari)

    monkeypatch.setattr(BR.I, "Arayici", kayitci)
    BR.evren_kur(BR.girdi_oku(proje, statik))
    assert gorulen == [("elf", frozenset({"strlen"}))]


def test_bicim_ve_uclu_program_bilgisinden(tmp_path):
    proje, statik = _yapay(tmp_path)
    g = BR.girdi_oku(proje, statik)
    assert BR.bicim(g) == "elf"
    assert BR.hedef_uclusu(g) == target_triple(ELF_AARCH64) == "aarch64-unknown-linux-gnu"
    p2, s2 = _yapay(tmp_path / "p", program=None)
    g2 = BR.girdi_oku(p2, s2)
    assert BR.bicim(g2) is None and BR.hedef_uclusu(g2) is None


# ---------------------------------------------------------------------------
# Yazım: yalnız geri_kurma/, kayıt, belirlenimcilik
# ---------------------------------------------------------------------------
def test_yaz_yalniz_geri_kurma_altina(tmp_path):
    proje, statik = _yapay(tmp_path)
    once = _agac_ozeti(proje)
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik))
    assert _agac_ozeti(proje, dislanan="geri_kurma") == once
    yeni = sorted(str(p.relative_to(proje)) for p in (proje / "geri_kurma").rglob("*") if p.is_file())
    assert yeni == ["geri_kurma/compile_commands.json", "geri_kurma/geri_kurma.json",
                    "geri_kurma/onsoz/src/a.c.h", "geri_kurma/onsoz/src/alt/b.c.h",
                    "geri_kurma/onsoz/src/alt/c.c.h"]
    _, on = BR.onsozler(BR.girdi_oku(proje, statik))
    for k, o in on.items():
        assert (proje / BR.onsoz_yolu(k)).read_text(encoding="utf-8") == o.metin
    komutlar = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))
    assert [c["file"] for c in komutlar] == ["src/a.c", "src/alt/b.c", "src/alt/c.c"]
    assert all(c["directory"] == str(proje) for c in komutlar)
    assert all("--target=aarch64-unknown-linux-gnu" in c["arguments"] for c in komutlar)
    assert kayit["birim_sayisi"] == 3 and kayit["kip"] == "K4" and kayit["veri_dokumu"] == "var"


def test_kayit_sayaclari(tmp_path):
    proje, statik = _yapay(tmp_path)
    girdi = BR.girdi_oku(proje, statik)
    BR.yaz(proje, girdi)
    kayit = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    _, on = BR.onsozler(girdi)
    assert kayit["onsoz_kume_sha256"] == BR.onsoz_kume_ozeti(on)
    assert set(kayit["birimler"]) == set(on)
    for k, o in on.items():
        b = kayit["birimler"][k]
        assert sum(b["bildirim"].values()) == len(o.bildirimler)
        assert sum(b["yazilmadi"].values()) == len(o.yazilmayan)
        assert all(a.count("|") == 1 for a in b["bildirim"])
    for alan in ("bildirim", "yazilmadi"):
        toplam: dict[str, int] = {}
        for b in kayit["birimler"].values():
            for a, n in b[alan].items():
                toplam[a] = toplam.get(a, 0) + n
        assert kayit["toplam"][alan] == dict(sorted(toplam.items()))
    assert sum(kayit["toplam"]["bildirim"].values()) > 0
    assert set(kayit["modul_surumleri"]) == {"bildirim.py", "tip_kumesi.py", "imza_tablosu.py", "birim.py",
                                             "pcode_baslik.py"}   # GK-G1: önsöze P-code işleç başlığı
    assert "sure_sn" not in kayit
    assert kayit["evren"]["tip_kumesi_boyu"] == len(T.tip_kumesi(TYPES_H))


def test_dokum_yokken_kayit_yok_der(tmp_path):
    proje, statik = _yapay(tmp_path, dokum=False)
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik))
    assert (kayit["kip"], kayit["veri_dokumu"]) == ("K3", "yok")
    assert kayit["evren"]["veri_karari"] == {}


def test_yaz_belirlenimci_ve_eski_agaci_temizler(tmp_path):
    proje, statik = _yapay(tmp_path)
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    ilk = _agac_ozeti(proje / "geri_kurma")
    eski = proje / "geri_kurma" / "onsoz" / "src" / "silinen.c.h"
    eski.write_text("/* eski */\n", encoding="utf-8")
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    assert not eski.exists()
    assert _agac_ozeti(proje / "geri_kurma") == ilk


# ---------------------------------------------------------------------------
# Adım ve bayrak
# ---------------------------------------------------------------------------
def _ctx(tmp_path: Path, deger, project_dir):
    pc = MagicMock()
    pc.config = SimpleNamespace(analysis=SimpleNamespace(geri_kurma=deger)) if deger is not None \
        else SimpleNamespace(analysis=SimpleNamespace())
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    pc.workspace.get_stage_dir = MagicMock(return_value=statik)
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": project_dir})
    return ctx


def test_bayrak_degerleri():
    assert ADIM.bayrak(SimpleNamespace(analysis=SimpleNamespace())) == "kapali"
    assert ADIM.bayrak(None) == "kapali"
    assert ADIM.acik_mi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="onsoz"))) is True
    assert ADIM.acik_mi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="kapali"))) is False
    with pytest.raises(ValueError):
        ADIM.bayrak(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="acik")))


@pytest.mark.parametrize("deger", [None, "kapali"])
def test_adim_kapaliyken_hicbir_sey_yazmaz(tmp_path, deger):
    proje, _ = _yapay(tmp_path)
    once = _agac_ozeti(proje)
    ctx = _ctx(tmp_path, deger, proje)
    sonuc = ADIM.GeriKurmaStep().run(ctx)
    assert sonuc == {"geri_kurma_dir": None}
    assert _agac_ozeti(proje) == once and not (proje / "geri_kurma").exists()
    assert ctx.stats == {} and ctx.errors == []
    ctx.pipeline_context.workspace.get_stage_dir.assert_not_called()


def test_adim_acikken_yazar_ve_sayar(tmp_path):
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, "onsoz", proje)
    sonuc = ADIM.GeriKurmaStep().run(ctx)
    assert sonuc == {"geri_kurma_dir": proje / "geri_kurma"}
    assert ctx.stats["geri_kurma_status"] == "calisti"
    assert (ctx.stats["geri_kurma_kip"], ctx.stats["geri_kurma_veri_dokumu"], ctx.stats["geri_kurma_birim"]) == \
        ("K4", "var", 3)
    assert "timing_geri_kurma" in ctx.stats and ctx.errors == []
    assert (proje / "geri_kurma" / "compile_commands.json").is_file()


def test_adim_proje_yoksa_atlar(tmp_path):
    ctx = _ctx(tmp_path, "onsoz", None)
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "atlandi"


def test_adim_hata_hatti_durdurmaz(tmp_path):
    proje = tmp_path / "bos"
    proje.mkdir()
    ctx = _ctx(tmp_path, "onsoz", proje)
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "hata" and len(ctx.errors) == 1


def test_birim_modulu_derleyici_cagirmaz():
    """GK-M2'den beri: adım süreç başlatmaz; ``birim.py``'de tek süreç başlatma yeri ``clang_kos``
    (kip ``donusum``; önsöz kipinin derleyici çağırmadığını ``test_gk_m2`` ayrıca sınar)."""
    metin = (DEPO / "karadul" / "reconstruction" / "gerikurma" / "birim.py").read_text(encoding="utf-8")
    adim = (DEPO / "karadul" / "pipeline" / "steps" / "geri_kurma.py").read_text(encoding="utf-8")
    for yasak in ("subprocess", "os.system", "Popen"):
        assert yasak not in adim.split('"""', 2)[2]
    assert "os.system" not in metin and "shell=True" not in metin and "subprocess.run(" not in metin
    govde = metin.split("def clang_kos(", 1)[1].split("\ndef ", 1)[0]
    assert metin.count("subprocess.Popen(") == 1 and "subprocess.Popen(" in govde
