"""GK-VT2: önsözde veri bildirimi veri dökümünden ve kullanım biçiminden.

Karar tablosu: ``docs/arge/2026-11-19_mythos/gerikurma/GK-VT2_on_kayit.md`` §2. Girdiler
yapay (elle yazılmış birimler ve döküm kayıtları); üçüncü taraf çıktı yok. Derleyicili iki
sınama yalnız derler (`-fsyntax-only` / `-emit-llvm`), hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import bildirim as B

DEPO = Path(__file__).resolve().parents[1]

TIPLER = frozenset({"undefined", "undefined1", "undefined2", "undefined4", "undefined8", "uint", "FILE",
                    "uint64_t"})


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


def _kayit(ad, tur="tanimsiz", boyut=None, tip="undefined", erisim=None, **ek):
    k = {"ad": ad, "adres": "00100000", "boyut": boyut, "tip": tip, "tur": tur, "kume": "tanimli"}
    if erisim is not None:
        k["erisim_genislikleri"] = erisim
    k.update(ek)
    return k


def _dokum(*kayitlar, durum="tamam"):
    return {"sema": "karadul-ghidra-data/1", "durum": durum, "kayitlar": list(kayitlar) if durum == "tamam" else []}


def _evren(birimler, dokum=None, tipler=TIPLER, semboller=()):
    return B.evren_kur(birimler, [], list(semboller), tipler, veri_dokumu=dokum)


def _veri_satirlari(o: B.BirimOnsozu) -> dict[str, str]:
    return {b.ad: b.satir for b in o.bildirimler if b.tur == "veri"}


def _tek(govde: str, dokum, ad="f", tipler=TIPLER, semboller=()):
    birimler = {"src/a.c": _birim(ad, "00001000", govde)}
    ev = _evren(birimler, dokum, tipler, semboller)
    return ev, B.birim_onsozu(birimler["src/a.c"], ev)


GOVDE_DEGER = "long f(void)\n{\n  if (DAT_00222a00 != 0) {\n    return 1;\n  }\n  return 0;\n}"
GOVDE_ADRES = "void g(void *p);\nvoid f(void)\n{\n  g(&DAT_00222a00);\n}"


# ---------------------------------------------------------------------------
# Döküm yok / kesildi: bugünkü davranış
# ---------------------------------------------------------------------------
def test_dokum_yokken_onsoz_bayt_esit():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_DEGER), "src/b.c": _birim("f", "00001000", GOVDE_ADRES)}
    eski = B.evren_kur(birimler, [], [], TIPLER)
    yeni = B.evren_kur(birimler, [], [], TIPLER, veri_dokumu=None)
    assert yeni.veri_kararlari == {} and yeni.veri_dokumu_durumu is None
    for k in birimler:
        a, b = B.birim_onsozu(birimler[k], eski), B.birim_onsozu(birimler[k], yeni)
        assert a.metin == b.metin and b.veri_bicimleri == ()
        assert "extern undefined1 DAT_00222a00[];" in a.metin


def test_kesilen_dokumde_eski_bicim_ve_ayri_kural():
    ev, o = _tek(GOVDE_DEGER, _dokum(durum="kesildi"))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined1 DAT_00222a00[];"}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "kesildi"
    assert ev.veri_kararlari["DAT_00222a00"].eslesme == B.ESLESME_KESILDI
    assert ev.veri_dokumu_durumu == "kesildi"


# ---------------------------------------------------------------------------
# Eşleme
# ---------------------------------------------------------------------------
def test_esleme_birebir_onek_yok():
    indeks = B.veri_dokumu_indeksi(_dokum(_kayit("stderr"), _kayit("DAT_1"), _kayit("_DAT_2")))
    assert B.dokum_kaydi("stderr", indeks)[0] == B.ESLESME_BIREBIR
    assert B.dokum_kaydi("_stderr", indeks)[0] == B.ESLESME_ONEK
    assert B.dokum_kaydi("_DAT_2", indeks)[0] == B.ESLESME_BIREBIR   # önce birebir
    assert B.dokum_kaydi("uRam00120090", indeks) == (B.ESLESME_YOK, None)


def test_ayni_ada_farkli_kayit_yok_sayilir_ayni_kayit_kullanilir():
    farkli = B.veri_dokumu_indeksi(_dokum(_kayit("X", boyut=8, tip="undefined8"), _kayit("X", boyut=4, tip="undefined4")))
    assert B.dokum_kaydi("X", farkli) == (B.ESLESME_COK_KAYIT, None)
    ayni = B.veri_dokumu_indeksi(_dokum(_kayit("X", boyut=8, tip="undefined8"), _kayit("X", boyut=8, tip="undefined8")))
    assert B.dokum_kaydi("X", ayni)[0] == B.ESLESME_BIREBIR


# ---------------------------------------------------------------------------
# Karar tablosu
# ---------------------------------------------------------------------------
def test_kural3_boylu_deger_kullanimi_tekil():
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", boyut=8, tip="undefined8")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined8 DAT_00222a00;"}
    k = ev.veri_kararlari["DAT_00222a00"]
    assert (k.kural, k.deger_kaynagi) == ("3", B.KAYNAK_DOKUM_BOYLU)
    assert o.veri_bicimleri[0].bicim == B.BICIM_TEKIL and o.veri_bicimleri[0].deger_istiyor


def test_kural5_boylu_yalniz_adres_dizi_tipi_dokumden():
    ev, o = _tek(GOVDE_ADRES, _dokum(_kayit("DAT_00222a00", boyut=4, tip="undefined4")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined4 DAT_00222a00[];"}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "5"
    assert o.veri_bicimleri[0].bicim == B.BICIM_DIZI


def test_kural2_isaretci_genel_pointer_undefined_yildiz():
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", tur="isaretci", boyut=8, tip="pointer")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined *DAT_00222a00;"}
    assert ev.veri_kararlari["DAT_00222a00"].deger_kaynagi == B.KAYNAK_DOKUM_TIPLI


def test_kural2_isaretci_tipli_ve_adres_kullaniminda_dizi():
    _, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", tur="isaretci", boyut=8, tip="FILE *")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern FILE *DAT_00222a00;"}
    _, o = _tek(GOVDE_ADRES, _dokum(_kayit("DAT_00222a00", tur="isaretci", boyut=8, tip="FILE *")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern FILE *DAT_00222a00[];"}


def test_gosterilen_tip_kipte_yoksa_deger_kullaniminda_yazilmaz():
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", tur="isaretci", boyut=8, tip="Elf64_Dyn *")))
    assert _veri_satirlari(o) == {}
    assert ("DAT_00222a00", B.NEDEN_VERI_BICIMI_BELIRSIZ) in o.yazilmayan
    k = ev.veri_kararlari["DAT_00222a00"]
    assert (k.kural, k.neden) == ("7", "tip_cozulmez")
    assert o.veri_bicimleri[0].bicim == B.BICIM_YAZILMADI


def test_kural4_erisim_genisligi_onekli_ad():
    dok = _dokum(_kayit("stderr", erisim={"okuma": {"8": 10}}))
    ev, o = _tek("long f(void)\n{\n  return (long)_stderr;\n}", dok, semboller=[{"name": "stderr"}])
    assert _veri_satirlari(o) == {"_stderr": "extern undefined8 _stderr;"}
    k = ev.veri_kararlari["_stderr"]
    assert (k.kural, k.eslesme, k.deger_kaynagi) == ("4", B.ESLESME_ONEK, B.KAYNAK_DOKUM_ERISIM)


@pytest.mark.parametrize("erisim,neden", [
    (None, "erisim_yok"),
    ({"okuma": {"4": 1}, "yazma": {"8": 2}}, "erisim_cok"),
    ({"okuma": {"16": 3}}, "erisim_kapsam_disi"),
])
def test_tanimsiz_boyutsuz_erisim_belirsizse_yazilmaz(erisim, neden):
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", erisim=erisim)))
    assert _veri_satirlari(o) == {}
    assert (ev.veri_kararlari["DAT_00222a00"].kural, ev.veri_kararlari["DAT_00222a00"].neden) == ("7", neden)


def test_erisim_genisligi_yalniz_adres_kullaniminda_eski_bicim():
    ev, o = _tek(GOVDE_ADRES, _dokum(_kayit("DAT_00222a00", erisim={"okuma": {"8": 1}})))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined1 DAT_00222a00[];"}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "6"


def test_onek_ve_tanimli_kayitta_tip_kullanilmaz():
    dok = _dokum(_kayit("DAT_00120270", boyut=4, tip="undefined4"))
    ev, o = _tek("long f(void)\n{\n  return (long)_DAT_00120270 >> 0x20;\n}", dok)
    assert _veri_satirlari(o) == {}
    assert ev.veri_kararlari["_DAT_00120270"].neden == "onek_tanimli"


def test_dokumde_olmayan_ad_deger_kullaniminda_yazilmaz_adreste_eski():
    ev, o = _tek("long f(void)\n{\n  return uRam00120090 + 1;\n}", _dokum())
    assert _veri_satirlari(o) == {} and ev.veri_kararlari["uRam00120090"].neden == "kayit_yok"
    _, o = _tek("void g(void *p);\nvoid f(void)\n{\n  g(&uRam00120090);\n}", _dokum())
    assert _veri_satirlari(o) == {"uRam00120090": "extern undefined1 uRam00120090[];"}


def test_undefinedN_yalniz_kapsamdaki_boylarla():
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", boyut=3, tip="undefined3")))
    assert _veri_satirlari(o) == {} and ev.veri_kararlari["DAT_00222a00"].neden == "boyut_kapsam_disi"
    # tip kümesinde `undefined2` yoksa yazılmaz (tip uydurulmaz)
    ev, o = _tek(GOVDE_DEGER, _dokum(_kayit("DAT_00222a00", boyut=2, tip="undefined2")), tipler=TIPLER - {"undefined2"})
    assert _veri_satirlari(o) == {}


@pytest.mark.parametrize("kayit,satir", [
    (_kayit("DAT_00222a00", tur="dizgi", boyut=7, tip="string"), "extern char DAT_00222a00[];"),
    (_kayit("DAT_00222a00", boyut=56, tip="undefined1[56]"), "extern undefined1 DAT_00222a00[];"),
    (_kayit("DAT_00222a00", tur="dizi", boyut=32, tip="pointer[4]", oge_tipi="pointer", oge_sayisi=4),
     "extern undefined *DAT_00222a00[];"),
])
def test_kural1_dizi_tipli_kayit_her_kullanimda_dizi(kayit, satir):
    ev, o = _tek(GOVDE_DEGER, _dokum(kayit))
    assert _veri_satirlari(o) == {"DAT_00222a00": satir}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "1"
    assert B.dizi_tipli(kayit)


def test_kural1b_dizi_ogesi_cozulmezse_eski_bicim():
    k = _kayit("DAT_00222a00", tur="dizi", boyut=48, tip="Elf64_Phdr[2]", oge_tipi="Elf64_Phdr", oge_sayisi=2)
    ev, o = _tek(GOVDE_DEGER, _dokum(k))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined1 DAT_00222a00[];"}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "1b"


def test_dizinleme_kayit_varsa_deger_yoksa_adres_sayilir():
    govde = "long f(long i)\n{\n  return (long)DAT_00222a00[i];\n}"
    ev, o = _tek(govde, _dokum(_kayit("DAT_00222a00", tur="isaretci", boyut=8, tip="pointer")))
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined *DAT_00222a00;"}   # p[i] = *(p+i)
    ev, o = _tek(govde, _dokum())
    assert _veri_satirlari(o) == {"DAT_00222a00": "extern undefined1 DAT_00222a00[];"}
    assert ev.veri_kararlari["DAT_00222a00"].kural == "6"


# ---------------------------------------------------------------------------
# Birimler arası tutarlılık
# ---------------------------------------------------------------------------
def test_karisik_kullanim_tek_satir_butun_birimlerde():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_DEGER), "src/b.c": _birim("h", "00002000",
                "void g(void *p);\nvoid h(void)\n{\n  g(&DAT_00222a00);\n}")}
    ev = _evren(birimler, _dokum(_kayit("DAT_00222a00", boyut=8, tip="undefined8")))
    satirlar = {k: _veri_satirlari(B.birim_onsozu(v, ev)) for k, v in birimler.items()}
    assert satirlar["src/a.c"] == satirlar["src/b.c"] == {"DAT_00222a00": "extern undefined8 DAT_00222a00;"}
    assert ev.veri_kararlari["DAT_00222a00"].karisik


def test_karisik_ve_belirsiz_deger_biriminde_yazilmaz_adres_biriminde_eski():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_DEGER), "src/b.c": _birim("h", "00002000",
                "void g(void *p);\nvoid h(void)\n{\n  g(&DAT_00222a00);\n}")}
    ev = _evren(birimler, _dokum())
    a, b = (B.birim_onsozu(birimler[k], ev) for k in ("src/a.c", "src/b.c"))
    assert _veri_satirlari(a) == {} and ("DAT_00222a00", B.NEDEN_VERI_BICIMI_BELIRSIZ) in a.yazilmayan
    assert _veri_satirlari(b) == {"DAT_00222a00": "extern undefined1 DAT_00222a00[];"}


def test_deger_isteyen_kullanimda_dizi_bildirimi_hic_yazilmaz():
    """V1 kilidi: dizi tipli olmayan kayıtta değer isteyen birimde `…[];` satırı çıkmaz."""
    kayitlar = [_kayit("A1", boyut=8, tip="undefined8"), _kayit("A2", erisim={"okuma": {"4": 1}}),
                _kayit("A3", tur="isaretci", boyut=8, tip="pointer"), _kayit("A4"),
                _kayit("A5", tur="isaretci", boyut=8, tip="Bilinmez *")]
    govde = "long f(void)\n{\n  return (long)A1 + (long)A2 + (long)A3 + (long)A4 + (long)A5 + (long)_A1;\n}"
    _, o = _tek(govde, _dokum(*kayitlar))
    for vb, b in zip(o.veri_bicimleri, [x for x in o.bildirimler if x.tur == "veri"] + [None] * 9):
        if vb.deger_istiyor:
            assert vb.bicim != B.BICIM_DIZI
    assert all(not s.endswith("[];") for s in _veri_satirlari(o).values())


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------
def test_dokum_c_tipi():
    assert B.dokum_c_tipi("pointer", TIPLER) == "undefined *"
    assert B.dokum_c_tipi("char *", TIPLER) == "char *"
    assert B.dokum_c_tipi("unsigned int", TIPLER) == "unsigned int"
    assert B.dokum_c_tipi("uint", TIPLER) == "uint"
    assert B.dokum_c_tipi("FILE * *", TIPLER) == "FILE **"
    assert B.dokum_c_tipi("Elf64_Dyn *", TIPLER) is None
    assert B.dokum_c_tipi("char[16]", TIPLER) is None
    assert B.dokum_c_tipi("void (*)(int)", TIPLER) is None
    assert B.dokum_c_tipi("pointer", frozenset()) is None


def test_veri_satiri_bicimi():
    assert B.veri_satiri("undefined *", "X", False) == "extern undefined *X;"
    assert B.veri_satiri("undefined8", "X", True) == "extern undefined8 X[];"


def test_belirlenimci_iki_uretim_ayni():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_DEGER), "src/b.c": _birim("h", "00002000", GOVDE_ADRES)}
    dok = _dokum(_kayit("DAT_00222a00", boyut=8, tip="undefined8"))
    m1 = [B.birim_onsozu(v, _evren(birimler, dok)).metin for v in birimler.values()]
    m2 = [B.birim_onsozu(v, _evren(birimler, json.loads(json.dumps(dok)))).metin for v in birimler.values()]
    assert m1 == m2


# ---------------------------------------------------------------------------
# Derleyici: tekil bildirim değeri okur, dizi bildirimi adresi karşılaştırır (çalıştırılmaz)
# ---------------------------------------------------------------------------
def test_clang_tekil_bildirim_degeri_okur_dizi_adresi_karsilastirir(tmp_path):
    clang = _betik().D.C_DERLEYICISI   # ölçüm aracının derleyicisi (tek tanım)
    if not Path(clang).exists():
        pytest.skip("clang yok")
    govde = "long f(void) { if (DAT_00222a00 != 0) { return 1; } return 0; }\n"
    ir = {}
    for ad, satir in (("tekil", "extern unsigned long DAT_00222a00;"),
                      ("dizi", "extern unsigned char DAT_00222a00[];")):
        c = tmp_path / f"{ad}.c"
        c.write_text(satir + "\n" + govde, encoding="utf-8")
        r = subprocess.run([clang, "-S", "-emit-llvm", "-O1", "-std=c11", "-w", "-o", "-", str(c)],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=60)
        assert r.returncode == 0, r.stderr
        ir[ad] = r.stdout
    assert "load i64, ptr @DAT_00222a00" in ir["tekil"]
    assert "load" not in ir["dizi"].split("define")[1]   # dizinin adresi: her zaman doğru, bellek okunmaz


# ---------------------------------------------------------------------------
# Ölçüm betiği (urun_onsoz_olc.py): K4 kolu
# ---------------------------------------------------------------------------
def _betik():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
    spec = importlib.util.spec_from_file_location("gk_vt2_urun_onsoz_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod   # dataclass'lar modülü sys.modules'te arar
    spec.loader.exec_module(mod)
    return mod


def _yapay_girdi(tmp_path: Path, dokum: dict | None):
    proje = tmp_path / "out" / "src"
    (proje / "src").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(
        "#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char undefined;\ntypedef unsigned char undefined1;\n"
        "typedef unsigned long undefined8;\n#endif\n", encoding="utf-8")
    (proje / "src" / "a.c").write_text(_birim("f", "00001000", GOVDE_DEGER), encoding="utf-8")
    (proje / "src" / "b.c").write_text(_birim("h", "00002000", "void g(void *p);\nvoid h(void)\n{\n  g(&DAT_00401000);\n}"),
                                       encoding="utf-8")
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    if dokum is not None:
        (statik / "ghidra_data.json").write_text(json.dumps(dokum), encoding="utf-8")
    return proje, statik


def test_betik_k4_kolu_ve_sayimlar(tmp_path):
    U = _betik()
    assert "K4" in U.OLCUM_KOLLARI and "K4" in U.ONSOZLU_KOLLAR and "K4" in U.TABLOLU_KOLLAR
    assert U.VERILI_KOLLAR == ("K4",)
    proje, statik = _yapay_girdi(tmp_path, _dokum(_kayit("DAT_00222a00", boyut=8, tip="undefined8"),
                                                  _kayit("DAT_00401000", boyut=8, tip="undefined8")))
    g = U.Girdi("debian/cat", proje, statik)
    birimler = U.OO.birimleri_oku(proje)
    k3, k4 = U.uret("K3", g, birimler), U.uret("K4", g, birimler)
    assert k3.evren.veri_kararlari == {} and set(k4.evren.veri_kararlari) == {"DAT_00222a00", "DAT_00401000"}
    indeks = B.veri_dokumu_indeksi(U.veri_dokumu(g))
    v3 = U.veri_ozeti(k3.onsozler["src/a.c"], indeks)
    v4 = U.veri_ozeti(k4.onsozler["src/a.c"], indeks)
    assert (v3["v1"], v4["v1"]) == (1, 0)
    assert v4["bicim"] == {f"tekil|{B.KAYNAK_DOKUM_BOYLU}|3": 1}
    assert U.veri_ozeti(k4.onsozler["src/b.c"], indeks)["bicim"] == {f"dizi|{B.KAYNAK_DOKUM_BOYLU}|5": 1}
    oz = U.veri_karar_ozeti(k4, k4.onsozler)
    assert oz["farkli_satirli_ad"] == [] and oz["ad"] == 2 and oz["karisik_ad"] == 0


def test_betik_k4_dokum_yoksa_durur(tmp_path):
    U = _betik()
    proje, statik = _yapay_girdi(tmp_path, None)
    g = U.Girdi("debian/cat", proje, statik)
    with pytest.raises(SystemExit):
        U.uret("K4", g, U.OO.birimleri_oku(proje))


def test_betik_s8_taban_girdileri(tmp_path):
    U = _betik()
    kok = tmp_path / "taban"
    for a in U.S8_ANAHTARLARI.values():
        (kok / a / "out" / "src" / "src").mkdir(parents=True)
        (kok / a / "out" / "src" / "include").mkdir()
        (kok / a / "out" / "src" / "include" / "types.h").write_text("", encoding="utf-8")
        (kok / a / "ws" / "workspaces" / "x" / "1" / "static").mkdir(parents=True)
    gs = U.girdiler(tmp_path / "ANA", None, kok)
    assert [g.etiket for g in gs] == list(U.S8_ANAHTARLARI)
    assert all(g.proje == kok / U.S8_ANAHTARLARI[g.etiket] / "out" / "src" for g in gs)


def test_betik_veri_imza_adayi_sayimi(tmp_path):
    U = _betik()
    proje, statik = _yapay_girdi(tmp_path, _dokum(_kayit("stderr", erisim={"okuma": {"8": 3}})))
    (proje / "src" / "a.c").write_text(_birim("f", "00001000", "long f(void)\n{\n  return (long)_stderr;\n}"),
                                       encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": [{"name": "stderr"}]}), encoding="utf-8")
    g = U.Girdi("debian/cat", proje, statik)
    k4 = U.uret("K4", g, U.OO.birimleri_oku(proje))
    oz = U.veri_karar_ozeti(k4, k4.onsozler)
    assert oz["veri_imza_adayi"] == {"_stderr": "4"} and oz["veri_imza_adayi_tipsiz"] == 1


@pytest.mark.skipif(shutil.which("true") is None, reason="kabuk yok")
def test_bildirim_modulu_saf():
    """`bildirim.py` dosya okumaz, süreç başlatmaz (hüküm 7)."""
    metin = (DEPO / "karadul" / "reconstruction" / "gerikurma" / "bildirim.py").read_text(encoding="utf-8")
    for yasak in ("open(", "read_text", "subprocess", "os.system", "Path("):
        assert yasak not in metin


def test_betik_v1_dizi_tipli_kaydi_saymaz(tmp_path):
    """V1: dizi tipli kayıt (kural 1) değer olarak kullanılsa da yanlış davranış adayı değildir."""
    U = _betik()
    proje, statik = _yapay_girdi(tmp_path, _dokum(_kayit("DAT_00222a00", boyut=56, tip="undefined1[56]"),
                                                  _kayit("DAT_00401000", boyut=8, tip="undefined8")))
    g = U.Girdi("debian/cat", proje, statik)
    birimler = U.OO.birimleri_oku(proje)
    indeks = B.veri_dokumu_indeksi(U.veri_dokumu(g))
    for kol, beklenen in (("K3", (0, 1)), ("K4", (0, 1))):
        v = U.veri_ozeti(U.uret(kol, g, birimler).onsozler["src/a.c"], indeks)
        assert (v["v1"], v["v1_ham"]) == beklenen, kol
