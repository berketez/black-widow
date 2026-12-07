"""V-İ: `dokum_boylu` veri bildiriminin işareti (makine kanıtıyla `undefinedN` → `intN_t`).

Ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/V-I_on_kayit.md`` §1 (karar tablosu). Girdiler yapay (elle
yazılmış birimler, komut dökümleri ve döküm kayıtları); üçüncü taraf çıktı yok. Derleyicili sınama yalnız
LLVM IR üretir (`-S -emit-llvm`); hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.pipeline.steps import geri_kurma as GK
from karadul.reconstruction.gerikurma import bildirim as B

TIPLER = frozenset({"undefined", "undefined1", "undefined2", "undefined4", "undefined8",
                    "int8_t", "int16_t", "int32_t", "int64_t", "uint32_t"})
VERI = 0x250010
YUVA = 0x24FFD0


def _birim(ad: str, adres: str, govde: str, dokum: str = "") -> str:
    metin = f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'
    if dokum:
        satirlar = [s.strip() for s in dokum.strip().splitlines()]
        metin += f"\n// --- DISASSEMBLY ({len(satirlar)} instructions) ---\n"
        metin += "".join(f"// {0x1000 + 4 * i:08x}  {s}\n" for i, s in enumerate(satirlar))
    return metin


def _kayit(ad="DAT_00250010", adres="00250010", boyut=4, tip="undefined4"):
    return {"ad": ad, "adres": adres, "boyut": boyut, "tip": tip, "tur": "tanimsiz", "kume": "tanimli"}


def _dokum(*kayitlar, isaret=None):
    d = {"sema": "karadul-ghidra-data/1", "durum": "tamam", "kayitlar": list(kayitlar) or [_kayit()]}
    if isaret is not None:
        d[B.ISARET_ANAHTARI] = isaret
    return d


GOVDE_KIYAS = "long f(void)\n{\n  if (3 < DAT_00250010) {\n    return 1;\n  }\n  return 0;\n}"
#: Doğrudan adresleme, işaretli dal (özgün: `cmp w0,#0x3; b.gt`).
DOKUM_ISARETLI = """
adrp x8,0x250000
ldr w0,[x8, #0x10]
cmp w0,#0x3
b.gt 0x00001100
ret
"""
DOKUM_ISARETSIZ = DOKUM_ISARETLI.replace("b.gt", "b.hi")
#: GOT üzerinden (zstd `FUN_0012d928` biçimi): `adrp x22,…; ldr x22,[x22,#0xfd0]; ldr w2,[x22]`.
DOKUM_GOT = """
adrp x22,0x24f000
ldr x22,[x22, #0xfd0]
ldr w2,[x22]
cmp w2,#0x3
b.gt 0x00001100
ret
"""


def _satir(birimler, dokum):
    ev = B.evren_kur(birimler, [], [], TIPLER, veri_dokumu=dokum)
    return ev, {k: B.birim_onsozu(birimler[k], ev) for k in sorted(birimler)}


def _veri(o: B.BirimOnsozu) -> dict[str, tuple[str, str]]:
    return {b.ad: (b.satir, b.kaynak) for b in o.bildirimler if b.tur == "veri"}


# ---------------------------------------------------------------------------
# Komut dökümü ve yazmaç izi
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("komut,islenen,beklenen", [
    ("b.gt", "0x1", B.ISARETLI), ("b.le", "0x1", B.ISARETLI), ("b.lt", "0x1", B.ISARETLI), ("b.ge", "0x1", B.ISARETLI),
    ("b.hi", "0x1", B.ISARETSIZ), ("b.ls", "0x1", B.ISARETSIZ), ("b.cs", "0x1", B.ISARETSIZ),
    ("b.cc", "0x1", B.ISARETSIZ), ("b.hs", "0x1", B.ISARETSIZ), ("b.lo", "0x1", B.ISARETSIZ),
    ("b.eq", "0x1", None), ("b.ne", "0x1", None), ("cset", "w0,gt", B.ISARETLI), ("csel", "w0,w1,w2,hi", B.ISARETSIZ),
    ("cset", "w0,eq", None), ("b", "0x1", None), ("add", "w0,w0,#0x1", None),
])
def test_kosul_sinifi(komut, islenen, beklenen):
    assert B.kosul_sinifi(komut, islenen) == beklenen


def _kanit(dokum: str, yuvalar=None):
    (blok,) = B.komut_dokumu(_birim("f", "00001000", GOVDE_KIYAS, dokum))
    return B.blok_kanitlari(blok, yuvalar or {})


def test_dogrudan_adres_isaretli_ve_isaretsiz_dal():
    assert _kanit(DOKUM_ISARETLI) == [(VERI, B.ISARETLI)]
    assert _kanit(DOKUM_ISARETSIZ) == [(VERI, B.ISARETSIZ)]


def test_add_ile_kurulan_adres():
    d = "adrp x8,0x250000\nadd x8,x8,#0x10\nldr w1,[x8]\ncmp w1,#0x2\nb.le 0x1100\nret"
    assert _kanit(d) == [(VERI, B.ISARETLI)]


def test_got_yuvasi_cozulur_yuvasiz_kanit_yok():
    assert _kanit(DOKUM_GOT, {YUVA: VERI}) == [(VERI, B.ISARETLI)]
    # yuva haritası yoksa x22 GOT'un kendisini gösterir; değer okunan adres yuva+0 (veri değil)
    assert all(a != VERI for a, _ in _kanit(DOKUM_GOT, {}))


def test_cagri_x0_x18_siler_x19_kalir():
    d = "adrp x8,0x250000\nldr w0,[x8, #0x10]\nbl 0x2000\ncmp w0,#0x3\nb.gt 0x1100\nret"
    assert _kanit(d) == []
    d2 = "adrp x8,0x250000\nldr w19,[x8, #0x10]\nbl 0x2000\ncmp w19,#0x3\nb.gt 0x1100\nret"
    assert _kanit(d2) == [(VERI, B.ISARETLI)]


def test_kosulsuz_dal_deger_yazmaclarini_siler_adresi_tutar():
    d = "adrp x22,0x250000\nldr w0,[x22, #0x10]\nb 0x1200\ncmp w0,#0x3\nb.gt 0x1100\nldr w1,[x22, #0x10]\ncmp w1,#0x3\nb.hi 0x1100"
    assert _kanit(d) == [(VERI, B.ISARETSIZ)]


def test_yukleme_ve_islem_isaretleri():
    assert _kanit("adrp x8,0x250000\nldrsb w0,[x8, #0x10]\nret") == [(VERI, B.ISARETLI)]
    assert _kanit("adrp x8,0x250000\nldrb w0,[x8, #0x10]\nret") == [(VERI, B.ISARETSIZ)]
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\nasr w1,w0,#0x2\nret") == [(VERI, B.ISARETLI)]
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\nlsr w1,w0,#0x2\nret") == [(VERI, B.ISARETSIZ)]
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\ntbnz w0,#0x1f,0x1100\nret") == [(VERI, B.ISARETLI)]
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\ntbnz w0,#0x3,0x1100\nret") == []


def test_mov_kopyalar_ustune_yazma_siler():
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\nmov w5,w0\ncmp w5,#0x1\nb.lt 0x1") == [(VERI, B.ISARETLI)]
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\nadd w0,w0,#0x1\ncmp w0,#0x1\nb.lt 0x1") == []
    assert _kanit("adrp x8,0x250000\nldr w0,[x8, #0x10]\nmov w0,#0x4\ncmp w0,#0x1\nb.lt 0x1") == []


def test_komut_dokumu_birden_cok_islev_ve_kod_satirinda_biter():
    metin = (_birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)
             + _birim("g", "00002000", "void g(void)\n{\n}", "nop\nret"))
    bloklar = B.komut_dokumu(metin)
    assert [len(b) for b in bloklar] == [5, 2]
    assert bloklar[0][2] == ("cmp", "w0,#0x3")


@pytest.mark.parametrize("sayac,karar", [
    ({}, B.IZSIZ), (None, B.IZSIZ), ({B.ISARETLI: 3}, B.ISARETLI), ({B.ISARETSIZ: 1}, B.ISARETSIZ),
    ({B.ISARETLI: 9, B.ISARETSIZ: 1}, B.KARISIK),
])
def test_karar_tablosu(sayac, karar):
    assert B.isaret_karari(sayac) == karar


# ---------------------------------------------------------------------------
# Önsöz: bayrak kapalıyken bayt eşit, açıkken yalnız kural 3
# ---------------------------------------------------------------------------
def test_anahtar_yokken_ve_kip_kapaliyken_onsoz_bayt_esit():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    _, taban = _satir(birimler, _dokum())
    _, kapali = _satir(birimler, _dokum(isaret={"kip": B.ISARET_KAPALI, "yuvalar": {}}))
    _, bozuk = _satir(birimler, _dokum(isaret="kanit"))   # sözlük değil: kapalı sayılır
    assert taban["src/a.c"].metin == kapali["src/a.c"].metin == bozuk["src/a.c"].metin
    assert _veri(taban["src/a.c"])["DAT_00250010"] == ("extern undefined4 DAT_00250010;", B.KAYNAK_DOKUM_BOYLU)


def test_kanitta_hepsi_isaretli_int32_t():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    ev, o = _satir(birimler, _dokum(isaret={"kip": B.ISARET_KANIT, "yuvalar": {}}))
    assert _veri(o["src/a.c"])["DAT_00250010"] == ("extern int32_t DAT_00250010;", B.KAYNAK_DOKUM_ISARETLI)
    assert ev.veri_kararlari["DAT_00250010"].kural == B.KURAL_ISARETLI
    assert "extern int32_t DAT_00250010; /* dokum_boylu_isaretli */" in o["src/a.c"].metin


def test_got_yuvasi_girdiden_okunur():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_GOT)}
    _, o = _satir(birimler, _dokum(isaret={"kip": B.ISARET_KANIT, "yuvalar": {YUVA: VERI}}))
    assert _veri(o["src/a.c"])["DAT_00250010"][0] == "extern int32_t DAT_00250010;"
    _, o2 = _satir(birimler, _dokum(isaret={"kip": B.ISARET_KANIT, "yuvalar": {}}))
    assert _veri(o2["src/a.c"])["DAT_00250010"][0] == "extern undefined4 DAT_00250010;"


def test_karisik_kanit_ve_isaretsiz_kanit_bugunku_yazim():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI),
                "src/b.c": _birim("g", "00002000", GOVDE_KIYAS.replace("long f", "long g"), DOKUM_ISARETSIZ)}
    isaret = {"kip": B.ISARET_KANIT, "yuvalar": {}}
    ev, o = _satir(birimler, _dokum(isaret=isaret))
    assert ev.veri_kararlari["DAT_00250010"].kural == "3"
    assert _veri(o["src/a.c"])["DAT_00250010"][0] == "extern undefined4 DAT_00250010;"
    tek = {"src/b.c": birimler["src/b.c"]}
    _, o2 = _satir(tek, _dokum(isaret=isaret))
    assert _veri(o2["src/b.c"])["DAT_00250010"][0] == "extern undefined4 DAT_00250010;"


def test_yalniz_adres_kullanimi_kural5_degismez():
    govde = "void h(void *p);\nvoid f(void)\n{\n  h(&DAT_00250010);\n}"
    birimler = {"src/a.c": _birim("f", "00001000", govde, DOKUM_ISARETLI)}
    ev, o = _satir(birimler, _dokum(isaret={"kip": B.ISARET_KANIT, "yuvalar": {}}))
    assert ev.veri_kararlari["DAT_00250010"].kural == "5"
    assert _veri(o["src/a.c"])["DAT_00250010"][0] == "extern undefined4 DAT_00250010[];"


def test_isaretli_tip_kipte_yoksa_ve_boy_kapsam_disi_degismez():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    dokum = _dokum(isaret={"kip": B.ISARET_KANIT, "yuvalar": {}})
    ev = B.evren_kur(birimler, [], [], TIPLER - {"int32_t"}, veri_dokumu=dokum)
    assert ev.veri_kararlari["DAT_00250010"].kural == "3"


@pytest.mark.parametrize("tip,boyut,karsilik", [("undefined1", 1, "int8_t"), ("undefined2", 2, "int16_t"),
                                                 ("undefined8", 8, "int64_t")])
def test_boylara_gore_karsilik(tip, boyut, karsilik):
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    _, o = _satir(birimler, _dokum(_kayit(boyut=boyut, tip=tip), isaret={"kip": B.ISARET_KANIT, "yuvalar": {}}))
    assert _veri(o["src/a.c"])["DAT_00250010"][0] == f"extern {karsilik} DAT_00250010;"


def test_dokum_tipli_kayitta_kural_degismez():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    k = {**_kayit(tip="uint32_t"), "tur": "temel"}
    ev, o = _satir(birimler, _dokum(k, isaret={"kip": B.ISARET_KANIT, "yuvalar": {}}))
    assert ev.veri_kararlari["DAT_00250010"].kural == "2"
    assert _veri(o["src/a.c"])["DAT_00250010"][0] == "extern uint32_t DAT_00250010;"


def test_belirlenimci():
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_GOT)}
    isaret = {"kip": B.ISARET_KANIT, "yuvalar": {YUVA: VERI}}
    assert _satir(birimler, _dokum(isaret=isaret))[1]["src/a.c"].metin == \
        _satir(dict(birimler), _dokum(isaret=dict(isaret)))[1]["src/a.c"].metin


# ---------------------------------------------------------------------------
# Adım: bayrak okuma ve girdi
# ---------------------------------------------------------------------------
def test_bayrak_alan_yokken_kapali_bilinmeyen_hata():
    assert GK.isaret_bayragi(SimpleNamespace()) == GK.ISARET_KAPALI
    assert GK.isaret_bayragi(SimpleNamespace(analysis=SimpleNamespace())) == GK.ISARET_KAPALI
    assert GK.isaret_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_isaret="kanit"))) == GK.ISARET_KANIT
    with pytest.raises(ValueError):
        GK.isaret_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_isaret="acik")))


def test_config_alani_varsa_kapali_ontanim():
    from karadul.config import Config
    analysis = Config().analysis
    assert getattr(analysis, "geri_kurma_isaret", GK.ISARET_KAPALI) == GK.ISARET_KAPALI
    assert GK.isaret_bayragi(Config()) == GK.ISARET_KAPALI


def test_adim_sabitleri_bildirimle_ayni():
    assert GK.ISARET_KAPALI == B.ISARET_KAPALI and GK.ISARET_KANIT == B.ISARET_KANIT
    assert GK.ISARET_DEGERLERI == B.ISARET_DEGERLERI


def test_girdi_ekle_kapaliyken_aynen_kanitta_anahtar(tmp_path):
    girdi = SimpleNamespace(veri_dokumu={"durum": "tamam", "kayitlar": []})
    import dataclasses

    @dataclasses.dataclass(frozen=True)
    class G:
        veri_dokumu: object

    g = G(veri_dokumu={"durum": "tamam", "kayitlar": []})
    assert GK.isaret_girdisi_ekle(g, tmp_path, tmp_path, GK.ISARET_KAPALI) is g
    assert GK.isaret_girdisi_ekle(G(veri_dokumu=None), tmp_path, tmp_path, GK.ISARET_KANIT).veri_dokumu is None
    yeni = GK.isaret_girdisi_ekle(g, tmp_path, tmp_path, GK.ISARET_KANIT)
    assert yeni.veri_dokumu[B.ISARET_ANAHTARI] == {"kip": B.ISARET_KANIT, "yuvalar": {}}
    assert B.ISARET_ANAHTARI not in g.veri_dokumu          # özgün girdi değişmez
    assert girdi.veri_dokumu == {"durum": "tamam", "kayitlar": []}


def test_agaci_yaz_ontanimi_kapali():
    import inspect
    assert inspect.signature(GK.agaci_yaz).parameters["isaret"].default == GK.ISARET_KAPALI


def _adim_baglami(tmp_path, analysis):
    from unittest.mock import MagicMock

    from karadul.pipeline.context import StepContext

    pc = MagicMock()
    pc.config = SimpleNamespace(analysis=analysis)
    statik = tmp_path / "ws" / "static"
    pc.workspace.get_stage_dir = MagicMock(side_effect=lambda ad: {"static": statik, "raw": tmp_path / "ws" / "raw"}[ad])
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": tmp_path / "proje"})
    return ctx


@pytest.mark.parametrize("alan,beklenen", [(None, GK.ISARET_KAPALI), ("kapali", GK.ISARET_KAPALI),
                                           ("kanit", GK.ISARET_KANIT)])
def test_adim_bayragi_agaci_yaza_gecirir(tmp_path, monkeypatch, alan, beklenen):
    cagrilar = []

    def sahte(proje, statik, ham, ayar, veri, isaret=GK.ISARET_KAPALI):
        cagrilar.append(isaret)
        return {"kip": "onsoz", "veri_dokumu": "var", "birim_sayisi": 0}
    monkeypatch.setattr(GK, "agaci_yaz", sahte)
    analysis = SimpleNamespace(geri_kurma="onsoz")
    if alan is not None:
        analysis.geri_kurma_isaret = alan
    ctx = _adim_baglami(tmp_path, analysis)
    GK.GeriKurmaStep().run(ctx)
    assert cagrilar == [beklenen] and ctx.stats["geri_kurma_status"] == "calisti"


def test_adim_bilinmeyen_isaret_degeri_yazmadan_hata(tmp_path, monkeypatch):
    monkeypatch.setattr(GK, "agaci_yaz", lambda *a, **k: pytest.fail("ağaç yazılmamalıydı"))
    ctx = _adim_baglami(tmp_path, SimpleNamespace(geri_kurma="onsoz", geri_kurma_isaret="acik"))
    assert GK.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "hata" and "geri_kurma_isaret" in ctx.stats["geri_kurma_status_reason"]


# ---------------------------------------------------------------------------
# Derleyici: işaretli bildirim işaretli karşılaştırma üretir (yalnız IR; çalıştırılmaz)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(shutil.which("clang") is None and not Path("/usr/bin/clang").exists(), reason="clang yok")
def test_clang_isaretli_bildirim_isaretli_icmp(tmp_path):
    clang = "/usr/bin/clang" if Path("/usr/bin/clang").exists() else shutil.which("clang")
    birimler = {"src/a.c": _birim("f", "00001000", GOVDE_KIYAS, DOKUM_ISARETLI)}
    sonuc = {}
    for ad, isaret in (("kapali", None), ("kanit", {"kip": B.ISARET_KANIT, "yuvalar": {}})):
        _, o = _satir(birimler, _dokum(isaret=isaret))
        onsoz = o["src/a.c"].metin.replace(B.ONSOZ_BASLIGI, "")
        c = tmp_path / f"{ad}.c"
        c.write_text("#include <stdint.h>\ntypedef uint32_t undefined4;\n" + onsoz + GOVDE_KIYAS + "\n", encoding="utf-8")
        r = subprocess.run([clang, "-S", "-emit-llvm", "-O0", "-o", "-", str(c)], capture_output=True, text=True,
                           timeout=60)
        assert r.returncode == 0, r.stderr
        sonuc[ad] = r.stdout
    assert "icmp u" in sonuc["kapali"] and "icmp s" not in sonuc["kapali"]
    assert "icmp s" in sonuc["kanit"] and "icmp u" not in sonuc["kanit"]
