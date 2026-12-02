"""GK-H0: bağlama (B2) yoklamasının saf sayım işlevleri (scripts/arge/gerikurma/baglama_yokla.py).

Ön kayıt: docs/arge/2026-11-19_mythos/gerikurma/GK-H0_on_kayit.md (§1 sınıf kuralları).
Tek bütünleşik test kendi yazdığımız iki satırlık C birimlerini korumalı düzende nesneye
derler (hedef kod yok; hiçbir şey çalıştırılmaz).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

DEPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPO / "scripts" / "arge" / "gerikurma"))

import baglama_yokla as G  # noqa: E402
from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402


def _bs(tanimli: dict | None = None, tanimsiz: set | None = None) -> G.BirimSimgeleri:
    return G.BirimSimgeleri(tanimli=dict(tanimli or {}), tanimsiz=frozenset(tanimsiz or ()))


# ---------------------------------------------------------------------------
def test_c_adi_macho_tek_onek_atilir():
    assert G.c_adi("_free", True) == "free"
    assert G.c_adi("__free", True) == "_free"
    assert G.c_adi("_free", False) == "_free"
    assert G.c_adi("free", True) == "free"


def test_nm_ayristir_dis_yerel_zayif():
    metin = ("f T 0 20\nd D 0 4\ng U 0 0\nh U\nltmp0 t 0 0\nyerel d 20 0\nzayif w\nzv v\n"
             "bss B 10 8\n\nbozuk\n")
    bs = G.nm_ayristir(metin, macho=False)
    assert dict(bs.tanimli) == {"f": "T", "d": "D", "bss": "B"}
    assert bs.tanimsiz == frozenset({"g", "h", "zayif", "zv"})


def test_nm_ayristir_macho_onek_ve_kendi_tanimi():
    bs = G.nm_ayristir("_f T 0 0\n___error U 0 0\n_f U 0 0\n", macho=True)
    assert dict(bs.tanimli) == {"f": "T"}
    assert bs.tanimsiz == frozenset({"__error"})   # kendi tanımladığı ad tanımsız sayılmaz


def test_ithal_kumesi_turler():
    semboller = [{"name": "memcpy", "type": "U"}, {"name": "__gmon_start__", "type": "w"},
                 {"name": "stdout", "type": "B"}, {"name": "main", "type": "T"}, {"name": "", "type": "U"},
                 "bozuk"]
    assert G.ithal_kumesi(semboller, macho=False) == frozenset({"memcpy", "__gmon_start__", "stdout"})
    assert G.ithal_kumesi([{"name": "_free", "type": "U"}], macho=True) == frozenset({"free"})


def test_cift_tanimlar_ortak_sayilmaz():
    s = {"a.c": _bs({"x": "T", "c": "C", "d": "D"}), "b.c": _bs({"x": "T", "c": "C"}),
         "e.c": _bs({"d": "C"})}
    assert G.cift_tanimlar(s) == {"x": ["a.c", "b.c"], "d": ["a.c", "e.c"]}
    assert G.cift_tanimlar({"a.c": _bs({"x": "T"})}) == {}


def test_cozulmeyenler_baskasinin_tanimi_cozer():
    s = {"a.c": _bs({"f": "T"}, {"g", "m"}), "b.c": _bs({"g": "T"}, {"m", "f"})}
    assert G.cozulmeyenler(s) == {"m": ["a.c", "b.c"]}


def test_cozulmeyen_sinifi_sirasi():
    b = G.Baglam(ithal=frozenset({"free", "memcpy", "DAT_00101000"}), macho=True,
                 proje_islevleri=frozenset({"FUN_00102000", "_free", "DAT_00103000"}),
                 program_adlari=frozenset({"DAT_00104000", "_DAT_00104000", "_DAT_00105000"}))
    assert G.cozulmeyen_sinifi("memcpy", b) == G.S_ITHAL
    assert G.cozulmeyen_sinifi("DAT_00101000", b) == G.S_ITHAL            # içe aktarım önce
    assert G.cozulmeyen_sinifi("_free", b) == G.S_MACHO_ONEK               # önek, eksik birimden önce
    assert G.cozulmeyen_sinifi("FUN_00102000", b) == G.S_EKSIK
    assert G.cozulmeyen_sinifi("DAT_00103000", b) == G.S_EKSIK             # projede işlev tanımı
    assert G.cozulmeyen_sinifi("uRam00106000", b) == G.S_ARTIK
    assert G.cozulmeyen_sinifi("UNK_00106000", b) == G.S_ARTIK
    assert G.cozulmeyen_sinifi("CONCAT44", b) == G.S_ARTIK
    assert G.cozulmeyen_sinifi("_DAT_00104000", b) == G.S_CIFT_AD
    assert G.cozulmeyen_sinifi("_DAT_00105000", b) == G.S_VERI             # eşi yok: yalnız veri
    assert G.cozulmeyen_sinifi("PTR_FUN_00107000", b) == G.S_VERI
    assert G.cozulmeyen_sinifi("__stack_chk_fail", b) == G.S_DERLEYICI
    assert G.cozulmeyen_sinifi("__divti3", b) == G.S_DERLEYICI
    assert G.cozulmeyen_sinifi("baska_ad", b) == G.S_DIGER


def test_onek_sinifi_yalniz_macho():
    b = G.Baglam(ithal=frozenset({"free"}), macho=False, proje_islevleri=frozenset(),
                 program_adlari=frozenset())
    assert G.cozulmeyen_sinifi("_free", b) == G.S_DIGER


def test_cift_ad_sayisi():
    assert G.cift_ad_sayisi({"_DAT_00101000", "DAT_00101000", "_DAT_00102000", "_foo", "foo"}) == 1
    assert G.cift_ad_sayisi([]) == 0


def test_cekirdek_en_buyuk_sabit_nokta():
    s = {
        "yaprak.c": _bs({"y": "T"}, {"memcpy"}),
        "zincir1.c": _bs({"z1": "T"}, {"z2"}),
        "zincir2.c": _bs({"z2": "T"}, {"eksik"}),
        "karsilikli_a.c": _bs({"ka": "T"}, {"kb"}),
        "karsilikli_b.c": _bs({"kb": "T"}, {"ka", "y"}),
    }
    ithal = {"memcpy"}
    assert G.cekirdek(s, lambda a: a in ithal) == frozenset(
        {"yaprak.c", "karsilikli_a.c", "karsilikli_b.c"})
    assert G.cekirdek(s, lambda a: a in ithal | {"eksik"}) == frozenset(s)
    assert G.cekirdek({}, lambda a: True) == frozenset()


def test_imza_farki_siniflari():
    i = B.Imza
    t = i("int", ("long", "char *"), False)
    assert G.imza_farki(i("int", ("long", "char *"), False), t) == G.F_AYNI
    assert G.imza_farki(i("void", ("long", "char *"), False), t) == G.F_DONUS
    assert G.imza_farki(i("int", ("long",), False), t) == G.F_SAYI
    assert G.imza_farki(i("int", ("long", "int"), False), t) == G.F_TIP
    assert G.imza_farki(i("int", ("long", "char *"), True), t) == G.F_DEGISKEN
    assert G.imza_farki(None, t) == G.F_AYRISMAZ


def test_bildirim_imzasi_extern_ve_noktali_virgul():
    a = G.bildirim_imzasi("extern void __cxa_finalize(void *);", "__cxa_finalize")
    assert a is not None and a.donus == "void" and a.parametreler == ("void *",)
    assert G.bildirim_imzasi("int f(void);", "f").parametreler == ()


def _tanim(ad: str, imza: str, birim: str) -> B.Tanim:
    return B.Tanim(ad=ad, imza=imza, adres=None, birim=birim)


def test_imza_tutarliligi_siniflar_ve_en_kotu_ad():
    bil = {
        "a.c": [B.Bildirim("g", "islev", B.KAYNAK_TANIM, "int g(long a);"),
                B.Bildirim("h", "islev", B.KAYNAK_IMZA_TABLOSU, "void h(void *);"),
                B.Bildirim("memcpy", "islev", B.KAYNAK_IMZA_TABLOSU, "void * memcpy(void *, void *, ulong);"),
                B.Bildirim("DAT_1", "veri", B.KAYNAK_VERI_ADI, "extern undefined1 DAT_1[];")],
        "b.c": [B.Bildirim("g", "islev", B.KAYNAK_TANIM, "int g(int a);"),
                B.Bildirim("k", "islev", B.KAYNAK_TANIM, "int k(void);")],
    }
    tanim_derlenen = {"g": [_tanim("g", "int g(long a)", "g.c")]}
    tanim_proje = {"g": [_tanim("g", "int g(long a)", "g.c")], "h": [_tanim("h", "void h(void)", "t.c")],
                   "k": [_tanim("k", "int k(void)", "k1.c"), _tanim("k", "long k(void)", "k2.c")]}
    r = G.imza_tutarliligi(["a.c", "b.c"], bil, tanim_derlenen, tanim_proje)
    assert r["bildirim"] == {G.F_AYNI: 1, G.F_TIP: 1, G.F_SAYI: 1, G.F_TANIM_YOK: 1, G.F_COK_TANIM: 1}
    # g: bir birimde aynı, öbüründe tip farkı → ad düzeyinde tip farkı (en kötü)
    assert r["ad"] == {G.F_TIP: 1, G.F_SAYI: 1, G.F_TANIM_YOK: 1, G.F_COK_TANIM: 1}
    assert r["tutarsiz_ad"] == 3
    assert {(x["birim"], x["ad"], x["sinif"]) for x in r["ayrinti"]} == {
        ("b.c", "g", G.F_TIP), ("a.c", "h", G.F_SAYI), ("b.c", "k", G.F_COK_TANIM)}


def test_veri_satiri_farkli_ad():
    bil = {"a.c": [B.Bildirim("DAT_1", "veri", "x", "extern undefined1 DAT_1[];"),
                   B.Bildirim("DAT_2", "veri", "x", "extern undefined8 DAT_2;")],
           "b.c": [B.Bildirim("DAT_1", "veri", "x", "extern undefined8 DAT_1;"),
                   B.Bildirim("DAT_2", "veri", "x", " extern undefined8 DAT_2; ")]}
    assert G.veri_satiri_farkli_ad(["a.c", "b.c"], bil) == 1
    assert G.veri_satiri_farkli_ad(["a.c"], bil) == 0


def test_onsoz_tanimlari_extern_sayilmaz():
    metin = "/* baş */\nextern undefined1 DAT_1[];\nint f(void);\nint sayac = 3;\nstatic void g(void) { }\n"
    adlar = G.onsoz_tanimlari(metin)
    assert "sayac" in adlar and "g" in adlar
    assert "DAT_1" not in adlar and "f" not in adlar


def test_cift_sinifi_sirasi():
    sayi = {"iki": 2, "tek": 1}
    th = frozenset({"tek", "tip_adi"})
    on = frozenset({"onsozde"})
    assert G.cift_sinifi("iki", sayi, th, on) == G.C_IKI_GOVDE
    assert G.cift_sinifi("tip_adi", sayi, th, on) == G.C_TYPES_H
    assert G.cift_sinifi("onsozde", sayi, th, on) == G.C_ONSOZ
    assert G.cift_sinifi("yok", sayi, th, on) == G.C_DIGER


def test_ld_hatalari_ayristir():
    metin = ("duplicate symbol '_d' in:\n    /k/a.o\n    /k/b.o\nduplicate symbol '_f' in:\n    /k/a.o\n"
             "    /k/b.o\nduplicate symbol '_d' in:\n    /k/a.o\n    /k/c.o\nld: 3 duplicate symbols\n"
             "ld: warning: başka bir şey\n")
    h = G.ld_hatalari(metin, macho=True)
    assert h["cift"] == ["d", "f"]
    assert h["cift_satiri"] == 3
    assert h["diger"] == ["ld: warning: başka bir şey"]


def test_ust_sinir_azalis():
    coz = {"FUN_1": ["a.c", "b.c"], "DAT_1": ["a.c"], "_DAT_1": ["b.c"], "memcpy": ["a.c"]}
    sinif = {"FUN_1": G.S_EKSIK, "DAT_1": G.S_VERI, "_DAT_1": G.S_CIFT_AD, "memcpy": G.S_ITHAL}
    r = G.ust_sinir(coz, sinif, {"eksik": [G.S_EKSIK], "d8": [G.S_VERI, G.S_CIFT_AD]})
    assert r["eksik"] == {"ad_azalir": 1, "ad_kalan": 3, "basvuru_azalir": 2, "basvuru_kalan": 3}
    assert r["d8"] == {"ad_azalir": 2, "ad_kalan": 2, "basvuru_azalir": 2, "basvuru_kalan": 3}


def test_hata_kalibi():
    assert G.hata_kalibi("x.c:3:4: error: unknown type name 'foo' at 12\n") == "unknown type name '_' at N"
    assert G.hata_kalibi("warning: a\n") == "(hata satırı yok)"


def test_sha_json_sira_bagimsiz():
    assert G.sha_json({"a": 1, "b": 2}) == G.sha_json({"b": 2, "a": 1})
    assert G.sha_json({"a": 1}) != G.sha_json({"a": 2})


@pytest.mark.skipif(not (Path(G.CLANG).exists() and Path(G.NM).exists() and Path("/usr/bin/sandbox-exec").exists()),
                    reason="clang / nm / sandbox-exec yok")
def test_butunlesik_iki_birim_derlenir_ve_sayilir(tmp_path):
    """Kendi iki birimimiz korumalı düzende ELF nesnesine derlenir; çift tanım ve çözülmeyen sayılır."""
    proje = tmp_path / "proje"
    (proje / "include").mkdir(parents=True)
    (proje / "src").mkdir()
    (proje / "include" / "types.h").write_text("typedef unsigned long ulong;\n")
    onsoz = tmp_path / "onsoz.h"
    onsoz.write_text("extern int DAT_00101000;\nint FUN_00102000(int);\n")
    (proje / "src" / "a.c").write_text("int ortak(void){return 1;}\nint f(int x){return FUN_00102000(x)+DAT_00101000;}\n")
    (proje / "src" / "b.c").write_text("int ortak(void){return 2;}\nstatic int yerel(void){return 0;}\n")
    kok = tmp_path / "kok"
    simgeler = {}
    for d in ("src/a.c", "src/b.c"):
        r = G.derle(kok, proje, d, onsoz, G.UCLU[G.I.BICIM_ELF],
                    kok / (d.replace("/", "_") + ".o"))
        assert r["tamam"], r
        simgeler[d] = G.nm_ayristir(G.nm_oku(kok / (d.replace("/", "_") + ".o")), macho=False)
    assert G.cift_tanimlar(simgeler) == {"ortak": ["src/a.c", "src/b.c"]}
    assert set(G.cozulmeyenler(simgeler)) == {"FUN_00102000", "DAT_00101000"}
    assert "yerel" not in simgeler["src/b.c"].tanimli
    # düşen dosya: -c ve hedefle -fsyntax-only ikisi de düşer, kalıp yazılır
    (proje / "src" / "c.c").write_text("int g(void){ return bilinmeyen; }\n")
    r = G.derle(kok, proje, "src/c.c", onsoz, "aarch64-unknown-linux-gnu", kok / "c.o")
    assert not r["tamam"] and r["hedefle_sozdizimi_gecti"] is False
    assert "undeclared identifier" in r["kalip"]
    shutil.rmtree(kok, ignore_errors=True)
