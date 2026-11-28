"""GK-C2: ``types.h`` metninin tanımladığı tip adları (``karadul.reconstruction.gerikurma.tip_kumesi``).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKC2.md`` hüküm 3–4: girdi başlığın
metni, çıktı tanımlı tip adları (typedef adları; ``struct X`` / ``union X`` / ``enum X``
etiketleri GK-C'nin yazımıyla). Yorumdaki ("tanımsız tip") adlar kümeye girmez; tip
olmayan ad kümede yoktur.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction.c_project_builder import (
    FREESTANDING_PRELUDE_LINES,
    GHIDRA_TYPEDEF_LINES,
)
from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import tip_kumesi as T

DEPO = Path(__file__).resolve().parents[1]


def _betik(ad: str, modul: str):
    spec = importlib.util.spec_from_file_location(modul, DEPO / "scripts" / "arge" / "gerikurma" / ad)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modul] = mod   # dataclass'lar modülü sys.modules'te arar
    spec.loader.exec_module(mod)
    return mod


OLC = _betik("urun_onsoz_olc.py", "gk_c2_urun_onsoz_olc_sinama")
CLANG = OLC.D.C_DERLEYICISI   # ölçüm aracının derleyicisi (tek tanım derlenebilirlik.py'de)


def kume(metin: str) -> frozenset[str]:
    return T.tip_kumesi(metin)


# ---------------------------------------------------------------------------
# typedef adları
# ---------------------------------------------------------------------------
def test_duz_typedef_ve_coklu_bildirimci():
    k = kume("typedef unsigned long ulong;\ntypedef int a, *b, c[4];\n")
    assert {"ulong", "a", "b", "c"} <= k
    assert "int" not in k and "unsigned" not in k


def test_typedef_adi_belirtec_olarak_kullanilinca_bildirilen_ad_sonraki():
    k = kume("typedef long __off_t;\ntypedef __off_t off_t;\ntypedef _IO_FILE FILE;\n")
    assert {"__off_t", "off_t", "FILE"} <= k
    # Belirteç olarak kullanılan ad (`_IO_FILE`) bu başlıkta bildirilmedi: tip değil.
    assert "_IO_FILE" not in k


def test_islev_isaretcisi_ve_islev_tipi_typedef():
    k = kume("typedef void (*code)(void);\ntypedef int fn_t(int, char *);\n"
             "typedef void (*geri)(struct P *, union U *);\n")
    assert {"code", "fn_t", "geri"} <= k
    # Parametre listesinde anılan etiket prototip kapsamındadır: dosya kapsamında tip değil.
    assert "struct P" not in k and "union U" not in k


def test_bitint_ve_derleyici_makrosu_belirtec():
    k = kume("typedef unsigned _BitInt(24) undefined3;\ntypedef _BitInt(40) int5;\n"
             "typedef __INT8_TYPE__ int8_t;\ntypedef _Float16 float2;\n")
    assert {"undefined3", "int5", "int8_t", "float2"} <= k
    assert "__INT8_TYPE__" not in k and "_BitInt" not in k


# ---------------------------------------------------------------------------
# Etiketler
# ---------------------------------------------------------------------------
def test_tanimli_etiket_ve_typedef_ayni_ad():
    a = T.ad_alani("typedef struct stat stat;\nstruct stat {\n    long st_size;  /* 0x30 */\n};\n")
    assert a.tipler["stat"] == T.TUR_TYPEDEF
    assert a.tipler["struct stat"] == T.TUR_ETIKET_TAM


def test_yalniz_ileri_bildirilen_etiket_eksik():
    a = T.ad_alani("typedef struct Opak Opak;\nstruct Yalniz;\n")
    assert a.tipler["struct Opak"] == T.TUR_ETIKET_EKSIK
    assert a.tipler["struct Yalniz"] == T.TUR_ETIKET_EKSIK
    assert a.tipler["Opak"] == T.TUR_TYPEDEF


def test_union_ve_enum_etiketi_gk_c_yazimiyla():
    a = T.ad_alani("union _union_27 { int a; char b; };\nenum Renk { KIRMIZI, YESIL = 3 };\n")
    assert a.tipler["union _union_27"] == T.TUR_ETIKET_TAM
    assert a.tipler["enum Renk"] == T.TUR_ETIKET_TAM
    # GK-C'nin `imzadaki_tip_adlari` biçimiyle aynı yazım.
    assert set(B.imzadaki_tip_adlari("void f(union _union_27 *p, enum Renk r)", "f")) <= a.tip_kumesi


def test_uye_icinde_anilan_ve_ic_ice_tanimlanan_etiket_dosya_kapsaminda():
    a = T.ad_alani(
        "struct dis {\n"
        "    struct timespec st_atim;\n"
        "    struct ic { int x; } ic_alan;\n"
        "    enum { IC_A, IC_B } kip;\n"
        "    void (*cb)(struct Gizli *);\n"
        "    dword bayrak : 8;\n"
        "};\n")
    assert a.tipler["struct dis"] == T.TUR_ETIKET_TAM
    assert a.tipler["struct ic"] == T.TUR_ETIKET_TAM
    assert a.tipler["struct timespec"] == T.TUR_ETIKET_EKSIK
    assert "struct Gizli" not in a.tipler
    assert {"IC_A", "IC_B"} <= a.enum_sabitleri
    # Üye adları tip de değil, sıradan ad da değil.
    for uye in ("st_atim", "ic_alan", "kip", "cb", "bayrak", "x"):
        assert uye not in a.tipler and uye not in a.siradan_adlar


def test_adsiz_enum_typedef_sabitleri_tip_degil():
    a = T.ad_alani("typedef enum {\n    DT_NULL = 0,\n    DT_NEEDED = 1\n} Elf64_DynTag;\n")
    assert "Elf64_DynTag" in a.tipler
    assert {"DT_NULL", "DT_NEEDED"} == set(a.enum_sabitleri)
    assert "DT_NULL" not in a.tipler
    assert a.siradan_adlar["DT_NULL"] == "enum_sabiti"


def test_adsiz_yapi_typedef():
    a = T.ad_alani("typedef struct {\n    undefined (*method_0x08)(void);  /* FUN_1 */\n} vtable_001;\n")
    assert a.tipler == {"vtable_001": T.TUR_TYPEDEF}


# ---------------------------------------------------------------------------
# Yorum, dizgi, makro (uydurma yok)
# ---------------------------------------------------------------------------
def test_tanimsiz_tip_yorumu_kumeye_girmez():
    metin = (
        "/* tanımsız tip (undefined type): no definition in Ghidra's type dump;\n"
        " * members keep their dumped size as undefinedN, not a type claim: dwfenc */\n"
        "struct eh { undefined1 enc;  /* 0x01 */ /* tanımsız tip (undefined type): dwfenc */ };\n"
        "// typedef int yorumda_t;\n"
        "/* typedef struct Hayal Hayal; */\n")
    k = kume(metin)
    assert "dwfenc" not in k and "yorumda_t" not in k and "Hayal" not in k
    assert "struct Hayal" not in k
    assert k == {"struct eh"}


def test_dizgi_icindeki_ad_girmez():
    k = kume('#define AD "typedef int dizgi_t;"\nstruct s { char *p; };\n')
    assert "dizgi_t" not in k


def test_makrolar_yalniz_tip_makrosu_kumede():
    a = T.ad_alani(
        "#define bool _Bool\n#define U unsigned int\n#define true 1\n#define NULL ((void *)0)\n"
        "#define offsetof(type, member) __builtin_offsetof(type, member)\n"
        "#define CIFT(x) int\n#define _TYPES_H_\n")
    assert a.tipler == {"bool": T.TUR_MAKRO, "U": T.TUR_MAKRO}
    assert {"true", "NULL", "offsetof", "CIFT", "_TYPES_H_", "bool", "U"} == set(a.makrolar)
    assert a.siradan_adlar["true"] == "makro" and a.siradan_adlar["bool"] == "tip"


def test_devam_satirli_makro():
    a = T.ad_alani("#define UZUN unsigned \\\n    long\ntypedef UZUN ul_t;\n")
    assert a.tipler["UZUN"] == T.TUR_MAKRO
    assert "ul_t" in a.tipler


# ---------------------------------------------------------------------------
# Tip olmayan bildirimler
# ---------------------------------------------------------------------------
def test_islev_ve_nesne_bildirimi_tip_degil():
    a = T.ad_alani("int fonk(int);\nextern int veri;\nstatic const char *ad_listesi[3];\n"
                   "int govdeli(void) { return 0; }\ntypedef int sonra_t;\n")
    assert {"fonk", "veri", "ad_listesi", "govdeli"} == set(a.nesneler)
    assert a.tipler == {"sonra_t": T.TUR_TYPEDEF}
    assert a.siradan_adlar["fonk"] == "nesne"


def test_nitelikler_ve_ozellikler_atlanir():
    k = kume("typedef const volatile unsigned int __attribute__((aligned(8))) hizali_t;\n"
             "typedef struct __attribute__((packed)) paket { char c; } paket_t;\n")
    assert {"hizali_t", "paket_t", "struct paket"} <= k
    assert "aligned" not in k and "packed" not in k


# ---------------------------------------------------------------------------
# Ürünün kendi önsöz satırları (GK-B) ve belirlenimcilik
# ---------------------------------------------------------------------------
def _urun_onsozu() -> str:
    return "\n".join(["#ifndef _TYPES_H_", "#define _TYPES_H_", *FREESTANDING_PRELUDE_LINES,
                      *GHIDRA_TYPEDEF_LINES, "typedef intptr_t  addr;", "#endif"]) + "\n"


def test_urun_onsozunun_typedefleri_ve_bool_kumede():
    a = T.ad_alani(_urun_onsozu())
    beklenen = {"int8_t", "uint64_t", "size_t", "ptrdiff_t", "wchar_t", "intptr_t", "undefined",
                "undefined1", "undefined3", "undefined8", "code", "byte", "uchar", "uint", "ulong",
                "longlong", "ulonglong", "float2", "addr", "bool"}
    assert beklenen <= a.tip_kumesi
    for makro in ("NULL", "true", "false", "INT8_MAX", "SIZE_MAX", "offsetof", "_TYPES_H_"):
        assert makro not in a.tip_kumesi and makro in a.makrolar
    # GK-B'nin satırlarında typedef olarak yazılan her ad kümede (makro olmayanlar).
    for satir in (*FREESTANDING_PRELUDE_LINES, *GHIDRA_TYPEDEF_LINES):
        s = satir.strip()
        if s.startswith("typedef ") and s.endswith(";"):
            ad = s.rstrip(";").replace("(", " ").replace(")", " ").replace("*", " ").split()
            ad = [x for x in ad if x not in ("void", "typedef", "unsigned", "long", "char", "short",
                                             "int")][-1] if "(*" not in s else "code"
            assert ad in a.tip_kumesi, s


def test_belirlenimci_ve_sirali():
    metin = _urun_onsozu() + "typedef struct b b;\ntypedef struct a a;\nstruct a { int x; };\n"
    a1, a2 = T.ad_alani(metin), T.ad_alani(metin)
    assert a1 == a2
    assert list(a1.tipler) == sorted(a1.tipler)


def test_bos_metin_bos_kume():
    assert kume("") == frozenset()


# ---------------------------------------------------------------------------
# GK-C ile birlikte: bilinen tip kümesi tip_eksik bildirimi açar
# ---------------------------------------------------------------------------
def test_evren_kur_tip_kumesiyle_tip_eksik_bildirim_yazilir():
    baslik = "typedef struct _IO_FILE _IO_FILE;\ntypedef _IO_FILE FILE;\nstruct _IO_FILE { int f; };\n"
    birim = ("// Address: 0x1000\nint dosya_oku(FILE *fp, struct _IO_FILE *g) {\n    return 0;\n}\n")
    cagiran = "// Address: 0x2000\nint ana(void) {\n    return dosya_oku(0, 0);\n}\n"
    birimler = {"src/a.c": birim, "src/b.c": cagiran}
    islevler = [{"name": "dosya_oku", "address": "0x1000"}, {"name": "ana", "address": "0x2000"}]
    eski = B.evren_kur(birimler, islevler, [], frozenset({"int8_t"}))
    assert eski.islevler["dosya_oku"].neden == B.NEDEN_TIP_EKSIK
    yeni = B.evren_kur(birimler, islevler, [], T.tip_kumesi(baslik))
    assert yeni.islevler["dosya_oku"].bildirim == "int dosya_oku(FILE *fp, struct _IO_FILE *g);"
    o = B.birim_onsozu(cagiran, yeni)
    assert [b.ad for b in o.bildirimler] == ["ana", "dosya_oku"]


# ---------------------------------------------------------------------------
# Derleyici sağlaması (H5'in küçük ölçekli karşılığı); clang yoksa atlanır
# ---------------------------------------------------------------------------
_SINA_BASLIK = (
    "#ifndef _TYPES_H_\n#define _TYPES_H_\n" + "\n".join(FREESTANDING_PRELUDE_LINES) + "\n"
    + "\n".join(GHIDRA_TYPEDEF_LINES) + "\n"
    "/* tanımsız tip (undefined type): dwfenc */\n"
    "typedef struct stat stat;\ntypedef struct Opak Opak;\n"
    "typedef enum { VAL_A = 0, VAL_B = 1 } kip_t;\n"
    "struct stat { long st_size; struct timespec *st_atim; struct ic { int x; } ic; };\n"
    "union birlik { int a; float b; };\n"
    "typedef void (*geri_t)(struct Gizli *);\n"
    "int fonk(int);\n#endif\n")


def _sina(tmp_path, satir: str) -> int:
    """Ölçüm betiğinin tek satırlık sınaması (``urun_onsoz_olc.tip_sina``) ile aynı bayraklar."""
    (tmp_path / "types.h").write_text(_SINA_BASLIK, encoding="utf-8")
    return OLC.tip_sina(tmp_path / "types.h", satir, tmp_path)[0]


@pytest.mark.skipif(not Path(CLANG).exists(), reason="clang yok")
def test_derleyici_sagi_kumedeki_her_ad_tip(tmp_path):
    a = T.ad_alani(_SINA_BASLIK)
    assert {"stat", "struct stat", "struct ic", "struct timespec", "union birlik", "Opak",
            "struct Opak", "kip_t", "geri_t", "bool"} <= a.tip_kumesi
    for ad in sorted(a.tip_kumesi):
        assert _sina(tmp_path, OLC.tip_satiri(ad)) == 0, ad
    for ad, tur in a.tipler.items():
        if tur == T.TUR_ETIKET_TAM:
            assert _sina(tmp_path, OLC.tamlik_satiri(ad)) == 0, ad
        if tur == T.TUR_ETIKET_EKSIK:
            assert _sina(tmp_path, OLC.tamlik_satiri(ad)) != 0, ad


@pytest.mark.skipif(not Path(CLANG).exists(), reason="clang yok")
def test_derleyici_sagi_kumede_olmayan_adlar_tip_degil(tmp_path):
    a = T.ad_alani(_SINA_BASLIK)
    for ad in ("dwfenc", "VAL_A", "fonk", "st_size", "NULL", "struct Gizli", "struct Yok"):
        assert ad not in a.tip_kumesi
        assert _sina(tmp_path, OLC.tip_satiri(ad)) != 0, ad


# ---------------------------------------------------------------------------
# Ölçüm betiği: kollar, çakışma sayımı, geriye gitme (yapay proje)
# ---------------------------------------------------------------------------
_YAPAY_TYPES_H = (
    "#ifndef _TYPES_H_\n#define _TYPES_H_\n"
    "typedef unsigned long ulong;\n"
    "typedef struct stat stat;\nstruct stat { long st_size; };\n"
    "typedef enum { VAL_A = 0 } kip_t;\n"
    "typedef struct _IO_FILE FILE;\n"
    "#endif\n")


def _birim(adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Address: {adres}\n\n{govde}\n'


def _yapay_girdi(tmp_path):
    proje = tmp_path / "proje"
    (proje / "src").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(_YAPAY_TYPES_H, encoding="utf-8")
    birimler = {
        "a.c": _birim("00001000", "long oku(FILE *fp)\n{\n  return 0;\n}"),
        "b.c": _birim("00002000", "long ana(void)\n{\n  return oku(0);\n}"),
        "c.c": _birim("00003000", "long sabit(void)\n{\n  return VAL_A;\n}"),
        "e.c": _birim("00004000", "int cagir(void)\n{\n  int yerel = 0;\n  return stat(0, 0) + yerel;\n}"),
        "thunk.c": _birim("00005000", "int stat(char *p, stat *b)\n{\n  return 0;\n}"),
    }
    for ad, metin in birimler.items():
        (proje / "src" / ad).write_text(metin, encoding="utf-8")
    statik = tmp_path / "static"
    statik.mkdir()
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": [
        {"name": "oku", "address": "00001000"}, {"name": "ana", "address": "00002000"},
        {"name": "sabit", "address": "00003000"}, {"name": "cagir", "address": "00004000"},
        {"name": "stat", "address": "00005000", "is_thunk": True, "return_type": "int",
         "parameters": [{"name": "p", "type": "char *", "ordinal": 0},
                        {"name": "b", "type": "stat *", "ordinal": 1}]},
        # Mach-O biçimi: `_yerel` hem Ghidra işlev adı hem simge; `yerel` birimde yerel değişken.
        {"name": "_yerel", "address": "00006000"},
    ]}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": [
        {"name": "VAL_A", "type": "D"}, {"name": "_yerel", "type": "T"}]}), encoding="utf-8")
    return OLC.Girdi("yapay/x", proje, statik)


def test_uret_k1_tip_eksik_k2_yazilir(tmp_path):
    g = _yapay_girdi(tmp_path)
    birimler = OLC.OO.birimleri_oku(g.proje)
    k1, k2 = OLC.uret("K1", g, birimler), OLC.uret("K2", g, birimler)
    assert k1.evren.islevler["oku"].neden == B.NEDEN_TIP_EKSIK
    assert "long oku(FILE *fp);" in [b.satir for b in k2.onsozler["src/b.c"].bildirimler]
    assert k2.evren.bilinen_tipler == T.tip_kumesi(_YAPAY_TYPES_H)


def test_cakisma_sinifi_yazilan_ve_sessiz(tmp_path):
    g = _yapay_girdi(tmp_path)
    birimler = OLC.OO.birimleri_oku(g.proje)
    u = OLC.uret("K2", g, birimler)
    siradan = dict(T.ad_alani(_YAPAY_TYPES_H).siradan_adlar)
    c = OLC.cakismalar(u.onsozler["src/c.c"], u.atlanmasiz["src/c.c"], siradan)
    assert c["yazilan"] == {"veri~enum_sabiti": 1}   # VAL_A: veri simgesi ↔ enum sabiti
    e = OLC.cakismalar(u.onsozler["src/e.c"], u.atlanmasiz["src/e.c"], siradan)
    assert e["sessiz"] == {"islev~tip": 1} and e["sessiz_adlar"] == ["stat"]   # stat: tip ↔ işlev
    assert [b.ad for b in u.onsozler["src/e.c"].bildirimler] == ["cagir"]       # silinmedi, yazılmadı
    b = OLC.cakismalar(u.onsozler["src/b.c"], u.atlanmasiz["src/b.c"], siradan)
    assert b["yazilan"] == {} and b["sessiz"] == {}


@pytest.mark.skipif(not Path(CLANG).exists(), reason="clang yok")
def test_kollar_ve_geriye_gitme_clang(tmp_path):
    g = _yapay_girdi(tmp_path)
    args = SimpleNamespace(dosya_zaman_asimi=60, is_sayisi=2)
    cikti = tmp_path / "olcum"
    for kol in ("K0", "K0i", "K2"):
        OLC.koku_olc(g, kol, cikti, args)
    kayit = {kol: {r["dosya"]: r for r in OLC._jsonl(cikti / kol / "yapay__x" / "dosyalar.jsonl")}
             for kol in ("K0", "K0i", "K2")}
    gecer = {kol: {d for d, r in v.items() if r["hata_K"] == 0} for kol, v in kayit.items()}
    assert gecer["K0"] == gecer["K0i"] == {"src/a.c", "src/c.c"}
    assert gecer["K2"] == {"src/a.c", "src/b.c"}          # b.c: bildirim geldi; c.c: çakışma
    assert any(a.startswith("onsoz:") for a in kayit["K2"]["src/c.c"]["hata_yeri"])
    assert not any(a.startswith("types_h:") for r in kayit["K2"].values() for a in r["hata_yeri"])
    gerileme = OLC._gerileme(list(kayit["K0"].values()), list(kayit["K2"].values()))
    assert [x["dosya"] for x in gerileme] == ["src/c.c"]
    assert gerileme[0]["cakisma"]["yazilan"] == {"veri~enum_sabiti": 1}
