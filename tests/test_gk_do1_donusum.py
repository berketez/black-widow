"""GK-DÖ1: tamsayı ↔ işaretçi açık dönüşümü — sınıflama, dar kural, metin geçişi, K5 kolu.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-DO1_on_kayit.md`` (kuralın tam metni §1).
Derleyicili sınamalar yalnız ``/usr/bin/clang -fsyntax-only`` koşar; hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import dataclasses
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import donusum as DN

DEPO = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="/usr/bin/clang yok")

LP64 = DN.veri_modeli(64, "Executable and Linking Format (ELF)")
BOS = DN.Baglam(LP64, {}, frozenset(), frozenset())
TI = "incompatible integer to pointer conversion "
IT = "incompatible pointer to integer conversion "
DO1_TANI_KUYRUGU = " [-Wint-conversion,Value Conversion Issue]"


def _satir(yol, s, k, aralik, ileti, tur="error", kuyruk=DO1_TANI_KUYRUGU):
    a = "".join(f"{{{x[0]}:{x[1]}-{x[2]}:{x[3]}}}" for x in aralik)
    return f"{yol}:{s}:{k}:{a}: {tur}: {ileti}{kuyruk}"


def _arg(s, k1, k2, kaynak="long", hedef="char *", yon=TI, yol="a.c"):
    return _satir(yol, s, k1, [(s, k1, s, k2)], f"{yon}passing '{kaynak}' to parameter of type '{hedef}'")


# ---------------------------------------------------------------------------
# Veri modeli ve tipler
# ---------------------------------------------------------------------------
def test_veri_modeli_ikiliden():
    assert LP64 == DN.VeriModeli(isaretci=8, long=8, ad="LP64")
    assert DN.veri_modeli(64, "Mac OS X Mach-O").ad == "LP64"
    assert DN.veri_modeli(64, "Portable Executable (PE)") == DN.VeriModeli(8, 4, "LLP64")
    assert DN.veri_modeli(32, "Executable and Linking Format (ELF)") == DN.VeriModeli(4, 4, "ILP32")
    assert DN.veri_modeli(None, "Executable and Linking Format (ELF)") is None
    assert DN.veri_modeli(64, "bilinmeyen biçim") is None
    assert DN.veri_modeli(60, "Executable and Linking Format (ELF)") is None


@pytest.mark.parametrize("ad,aka,isaretci,genislik,isaretli", [
    ("long", None, False, 8, True),
    ("undefined8", "unsigned long long", False, 8, False),
    ("uint", "unsigned int", False, 4, False),
    ("int", None, False, 4, True),
    ("char *", None, True, 8, None),
    ("const char *restrict", None, True, 8, None),
    ("FILE *", "struct _IO_FILE *", True, 8, None),
    ("undefined1[]", "unsigned char[]", True, 8, None),
    ("void (*)(int)", None, True, 8, None),
    ("void (**)(void)", None, True, 8, None),
    ("uint64_t (uint64_t, uint64_t *)", "unsigned long long (unsigned long long, unsigned long long *)", True, 8, None),
    ("enum renk", None, False, None, None),
    ("undefined16", "unsigned __int128", False, None, None),
])
def test_tip_bilgisi(ad, aka, isaretci, genislik, isaretli):
    t = DN.tip_bilgisi(ad, aka, LP64)
    assert (t.isaretci, t.genislik, t.isaretli) == (isaretci, genislik, isaretli)
    assert t.ad == ad


def test_tip_genisligi_modele_bagli_ve_modelsiz_bilinmez():
    llp64 = DN.veri_modeli(64, "Portable Executable (PE)")
    assert DN.tip_bilgisi("long", None, llp64).genislik == 4
    assert DN.tip_bilgisi("long", None, LP64).genislik == 8
    assert DN.tip_bilgisi("long", None, None).genislik is None
    assert DN.tip_bilgisi("char *", None, None).genislik is None
    assert DN.tip_bilgisi("undefined1[4]", None, LP64).dizi is True


# ---------------------------------------------------------------------------
# Tanıların çözülmesi
# ---------------------------------------------------------------------------
def test_tanilari_coz_aralik_secenek_not_ve_baslik():
    ham = "\n".join([
        _arg(11, 5, 6, yol="/x/a.c"),
        "/x/onsoz.h:4:21: note: passing argument to parameter 'p' here [Semantic Issue]",
        "/x/a.c:14:9:{14:7-14:8}{14:12-14:13}: warning: comparison between pointer and integer ('char *' and 'long') "
        "[-Wpointer-integer-compare,Semantic Issue]",
        "/x/onsoz.h:3:1: error: unknown type name 'FILE' [Semantic Issue]",
        "/x/a.c:20:3: error: use of undeclared identifier 'q' [Semantic Issue]",
        "bir şey değil",
    ])
    t = DN.tanilari_coz(ham, "/x/a.c")
    assert [(x.satir, x.sutun, x.tur, x.secenek) for x in t] == [
        (11, 5, "error", "-Wint-conversion"), (14, 9, "warning", "-Wpointer-integer-compare"), (20, 3, "error", "")]
    assert t[0].araliklar == ((11, 5, 11, 6),) and t[0].ileti.endswith("'char *'")
    assert (t[0].not_dosyasi, t[0].not_satiri) == ("/x/onsoz.h", 4)
    assert t[1].araliklar == ((14, 7, 14, 8), (14, 12, 14, 13)) and t[2].araliklar == ()
    hepsi = DN.tanilari_coz(ham, "/x/a.c", hepsi=True)
    assert len(hepsi) == 4 and [x.kendi for x in hepsi] == [True, True, False, True]


# ---------------------------------------------------------------------------
# Hafif tarama
# ---------------------------------------------------------------------------
def test_kod_maskesi_ayni_uzunlukta():
    metin = 'a = "x(y)"; // (yorum\nb = \'(\'; /* ) \n ( */ c = 1;\n'
    m = DN.kod_maskesi(metin)
    assert len(m) == len(metin) and m.count("\n") == metin.count("\n")
    assert "yorum" not in m and "(" not in m and ")" not in m
    assert m.startswith('a = "xxxx";') and "c = 1;" in m


def test_islevleri_bul_parametre_ve_yereller():
    metin = ("long f(long param_1, char *adi, void (*geri)(int))\n{\n  undefined8 uVar1;\n  char *pcVar2;\n"
             "  long local_38 [4];\n  int i = 0;\n  uVar1 = param_1;\n  return uVar1;\n}\n"
             "void g(void)\n{\n  uint8_t auStack_48 [16];\n  goto son;\nson:\n  return;\n}\n")
    f, g = DN.islevleri_bul(metin)
    assert f.yereller == {"param_1", "adi", "geri", "uVar1", "pcVar2", "local_38", "i"}
    assert f.yerel_diziler == {"local_38"}
    assert g.yereller == {"auStack_48"} and g.yerel_diziler == {"auStack_48"}
    assert metin[f.govde] == "{" and metin[g.son] == "}" and f.son < g.bas


BAGLAM = DN.Baglam(LP64, {"FUN_00101000": B.KAYNAK_TANIM, "fwrite": B.KAYNAK_GHIDRA, "strlen": B.KAYNAK_IMZA_TABLOSU},
                   veri_dizi=frozenset({"DAT_00120000"}), veri_tekil=frozenset({"_stderr"}),
                   veri_adlari=frozenset({"optarg"}))
YEREL = frozenset({"uVar1", "param_1", "local_38", "pcVar2", "auStack_48"})
DIZI = frozenset({"auStack_48"})


@pytest.mark.parametrize("ifade,tur", [
    ("uVar1", DN.IFADE_YEREL), ("(param_1)", DN.IFADE_YEREL), ("auStack_48", DN.IFADE_YEREL_DIZI),
    ("local_38._0_8_", DN.IFADE_YEREL), ("(long)uVar1", DN.IFADE_YEREL), ("(char *)(undefined8)uVar1", DN.IFADE_YEREL),
    ("FUN_00101000(uVar1,2)", DN.IFADE_CAGRI), ("(*(code *)uVar1)(1)", DN.IFADE_CAGRI),
    ("(undefined8 *)FUN_00101000()", DN.IFADE_CAGRI),
    ("*pcVar2", DN.IFADE_BELLEK), ("*(long *)(param_1 + 8)", DN.IFADE_BELLEK), ("pcVar2[3]", DN.IFADE_BELLEK),
    ("pcVar2->alan", DN.IFADE_BELLEK), ("(long)*pcVar2", DN.IFADE_BELLEK),
    ("_stderr", DN.IFADE_VERI_DEGERI), ("DAT_00120000", DN.IFADE_VERI_ADI_DIZI), ("optarg", DN.IFADE_VERI_ADI_DIZI),
    ("DAT_00999999", DN.IFADE_VERI_ADI_DIZI), ("FUN_00101000", DN.IFADE_ISLEV_ADI), ("FUN_00777777", DN.IFADE_ISLEV_ADI),
    ("&uVar1", DN.IFADE_ADRES), ("&DAT_00120000", DN.IFADE_ADRES), ("(long)&DAT_00120000", DN.IFADE_ADRES),
    ('"abc"', DN.IFADE_DIZGI), ('"a(" "b"', DN.IFADE_DIZGI),
    ("0", DN.IFADE_SABIT_SIFIR), ("0x0", DN.IFADE_SABIT_SIFIR), ("(char *)0x0", DN.IFADE_SABIT_SIFIR),
    ("1", DN.IFADE_SABIT), ("0xffffffff", DN.IFADE_SABIT), ("-1", DN.IFADE_SABIT), ("(void *)0x1234", DN.IFADE_SABIT),
    ("'a'", DN.IFADE_SABIT), ("sizeof(long)", DN.IFADE_SABIT),
    ("uVar1 + 4", DN.IFADE_ARITMETIK), ("(long)uVar1 + 4", DN.IFADE_ARITMETIK), ("(uVar1) * 2", DN.IFADE_ARITMETIK),
    ("param_1 ? pcVar2 : uVar1", DN.IFADE_ARITMETIK), ("-uVar1", DN.IFADE_ARITMETIK), ("uVar1 & 0xff", DN.IFADE_ARITMETIK),
    ("pcVar2 - (long)uVar1", DN.IFADE_ARITMETIK),
    ("uVar1, 2", DN.IFADE_DIGER), ("bilinmeyen_ad", DN.IFADE_DIGER), ("", DN.IFADE_DIGER),
])
def test_ifade_turu(ifade, tur):
    assert DN.ifade_turu(ifade, YEREL, DIZI, BAGLAM) == tur


# ---------------------------------------------------------------------------
# Kural (ön kayıt §1): her dal ve sıra
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("yon,gen,tur,yazilabilir,aralik,beklenen", [
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_YEREL, True, True, (DN.KARAR_KABUL, DN.DAL_YAZMAC)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_CAGRI, True, True, (DN.KARAR_KABUL, DN.DAL_YAZMAC)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_BELLEK, True, True, (DN.KARAR_KABUL, DN.DAL_YAZMAC)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_ARITMETIK, True, True, (DN.KARAR_KABUL, DN.DAL_YAZMAC)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_VERI_DEGERI, True, True, (DN.KARAR_KABUL, DN.DAL_YAZMAC)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_ADRES, True, True, (DN.KARAR_KABUL, DN.DAL_ADRES)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_DIZGI, True, True, (DN.KARAR_KABUL, DN.DAL_ADRES)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_ISLEV_ADI, True, True, (DN.KARAR_KABUL, DN.DAL_ADRES)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_YEREL_DIZI, True, True, (DN.KARAR_KABUL, DN.DAL_ADRES)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_ADRES, True, True, (DN.KARAR_RET, DN.DAL_RET_IFADE)),     # K2 yalnız İ → T
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_SABIT_SIFIR, True, True, (DN.KARAR_KABUL, DN.DAL_SIFIR)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_VERI_ADI_DIZI, True, True, (DN.KARAR_RET, DN.DAL_RET_VERI_ADI)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_SABIT, True, True, (DN.KARAR_RET, DN.DAL_RET_SABIT)),
    (DN.YON_IT, DN.GEN_AYNI, DN.IFADE_SABIT, True, True, (DN.KARAR_RET, DN.DAL_RET_SABIT)),
    (DN.YON_TI, DN.GEN_DAR_GENIS, DN.IFADE_SABIT, True, True, (DN.KARAR_RET, DN.DAL_RET_SABIT)),   # sabit, genişlikten önce
    (DN.YON_IT, DN.GEN_GENIS_DAR, DN.IFADE_VERI_ADI_DIZI, True, True, (DN.KARAR_RET, DN.DAL_RET_VERI_ADI)),
    (DN.YON_TI, DN.GEN_BILINMIYOR, DN.IFADE_YEREL, True, True, (DN.KARAR_RET, DN.DAL_RET_GENISLIK)),
    (DN.YON_TI, DN.GEN_DAR_GENIS, DN.IFADE_YEREL, True, True, (DN.KARAR_AYRI, DN.DAL_AYRI_GENISLIK)),
    (DN.YON_IT, DN.GEN_GENIS_DAR, DN.IFADE_CAGRI, True, True, (DN.KARAR_AYRI, DN.DAL_AYRI_GENISLIK)),
    (DN.YON_TI, DN.GEN_DAR_GENIS, DN.IFADE_SABIT_SIFIR, True, True, (DN.KARAR_AYRI, DN.DAL_AYRI_GENISLIK)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_DIGER, True, True, (DN.KARAR_RET, DN.DAL_RET_IFADE)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_YEREL, False, True, (DN.KARAR_RET, DN.DAL_RET_HEDEF)),
    (DN.YON_TI, DN.GEN_AYNI, DN.IFADE_YEREL, True, False, (DN.KARAR_RET, DN.DAL_RET_ARALIK)),
])
def test_karar_ver(yon, gen, tur, yazilabilir, aralik, beklenen):
    assert DN.karar_ver(yon, gen, tur, yazilabilir, aralik) == beklenen


def test_kural_kumeleri_ayrik_ve_surum():
    assert not (DN.YAZMAC_DEGERI_TURLERI & DN.SIMGESEL_ADRES_TURLERI)
    assert DN.IFADE_VERI_ADI_DIZI not in DN.YAZMAC_DEGERI_TURLERI | DN.SIMGESEL_ADRES_TURLERI
    assert DN.IFADE_SABIT not in DN.YAZMAC_DEGERI_TURLERI | DN.SIMGESEL_ADRES_TURLERI
    assert DN.EN_COK_TUR == 2 and DN.SECENEK_DONUSUM == "-Wint-conversion"


# ---------------------------------------------------------------------------
# Geçişler ve tek tur (derleyicisiz; tanılar elle)
# ---------------------------------------------------------------------------
BIRIM = ("extern long g(char *p, long n);\n"          # 1
         "long f(long a, char *b, uint c)\n"            # 2
         "{\n"                                           # 3
         "  long x;\n"                                   # 4
         "  x = g(a, b);\n"                              # 5
         "  x = g(0x1234, DAT_00120000);\n"              # 6
         "  x = g(c, 0);\n"                              # 7
         "  return x;\n"                                 # 8
         "}\n")
BIRIM_TANILARI = "\n".join([
    _arg(5, 9, 10), _arg(5, 12, 13, "char *", "long", IT),
    _arg(6, 9, 15, "int", "char *"), _arg(6, 17, 29, "undefined1[]", "long", IT),
    _satir("a.c", 7, 9, [(7, 9, 7, 10)], TI + "passing 'uint' (aka 'unsigned int') to parameter of type 'char *'"),
])
BIRIM_BAGLAMI = DN.Baglam(LP64, {"g": B.KAYNAK_TANIM}, frozenset({"DAT_00120000"}), frozenset())


def test_gecisleri_cikar_eksenler():
    gs = DN.gecisleri_cikar(BIRIM, DN.tanilari_coz(BIRIM_TANILARI, "a.c"), BIRIM_BAGLAMI)
    assert [(g.satir, g.yon, g.genislik, g.ifade_turu, g.karar, g.dal) for g in gs] == [
        (5, DN.YON_TI, DN.GEN_AYNI, DN.IFADE_YEREL, DN.KARAR_KABUL, DN.DAL_YAZMAC),
        (5, DN.YON_IT, DN.GEN_AYNI, DN.IFADE_YEREL, DN.KARAR_KABUL, DN.DAL_YAZMAC),
        (6, DN.YON_TI, DN.GEN_DAR_GENIS, DN.IFADE_SABIT, DN.KARAR_RET, DN.DAL_RET_SABIT),
        (6, DN.YON_IT, DN.GEN_AYNI, DN.IFADE_VERI_ADI_DIZI, DN.KARAR_RET, DN.DAL_RET_VERI_ADI),
        (7, DN.YON_TI, DN.GEN_DAR_GENIS, DN.IFADE_YEREL, DN.KARAR_AYRI, DN.DAL_AYRI_GENISLIK),
    ]
    assert all(g.yer == DN.YER_ARGUMAN and g.cagrilan == "g" and g.cagrilan_turu == DN.CAGRILAN_TANIM for g in gs)
    assert gs[4].kaynak_isaretli is False and (gs[4].kaynak_genislik, gs[4].hedef_genislik) == (4, 8)
    assert BIRIM[gs[0].bas:gs[0].son] == "a" and BIRIM[gs[3].bas:gs[3].son] == "DAT_00120000"


@pytest.mark.parametrize("ileti,yer,yon,kaynak,hedef", [
    (TI + "assigning to 'char *' from 'long'", DN.YER_ATAMA, DN.YON_TI, "long", "char *"),
    (IT + "initializing 'long' with an expression of type 'char *'", DN.YER_ILKLEME, DN.YON_IT, "char *", "long"),
    (IT + "returning 'char *' from a function with result type 'long'", DN.YER_DONUS, DN.YON_IT, "char *", "long"),
    (TI + "passing 'undefined8' (aka 'unsigned long long') to parameter of type 'FILE *' (aka 'struct _IO_FILE *')"
     "; take the address with &", DN.YER_ARGUMAN, DN.YON_TI, "undefined8", "FILE *"),
])
def test_iletiden_yer_yon_tip(ileti, yer, yon, kaynak, hedef):
    metin = "void f(long a)\n{\n  h = a;\n}\n"
    t = DN.tanilari_coz(_satir("a.c", 3, 5, [(3, 7, 3, 8)], ileti), "a.c")
    (g,) = DN.gecisleri_cikar(metin, t, BOS)
    assert (g.yer, g.yon, g.kaynak_tip, g.hedef_tip, g.genislik) == (yer, yon, kaynak, hedef, DN.GEN_AYNI)
    assert g.karar == DN.KARAR_KABUL and metin[g.bas:g.son] == "a"


def test_dizi_tipi_ve_aritmetikteki_dizi_adi_reddedilir():
    metin = "void f(long a)\n{\n  h = _veri;\n  h = DAT_00120000 + a;\n  h = &DAT_00120000 + a;\n}\n"
    baglam = DN.Baglam(LP64, {}, frozenset({"DAT_00120000"}), frozenset({"_veri"}))
    ham = "\n".join([
        _satir("a.c", 3, 5, [(3, 7, 3, 12)], IT + "assigning to 'long' from 'undefined1[]'"),   # derleyici dizi görüyor
        _satir("a.c", 4, 5, [(4, 7, 4, 23)], IT + "assigning to 'long' from 'undefined1 *'"),
        _satir("a.c", 5, 5, [(5, 7, 5, 24)], IT + "assigning to 'long' from 'undefined1 (*)[]'"),
    ])
    gs = DN.gecisleri_cikar(metin, DN.tanilari_coz(ham, "a.c"), baglam)
    assert [g.dal for g in gs] == [DN.DAL_RET_VERI_ADI, DN.DAL_RET_VERI_ADI, DN.DAL_YAZMAC]


def test_aralik_yoksa_ya_da_bozuksa_ret():
    metin = "void f(long a)\n{\n  h = g(a);\n}\n"
    ham = "\n".join([
        _satir("a.c", 3, 5, [], TI + "assigning to 'char *' from 'long'"),
        _satir("a.c", 3, 5, [(3, 7, 3, 10)], TI + "assigning to 'char *' from 'long'"),      # `g(a` : ayraç dengesiz
        _satir("a.c", 3, 5, [(3, 7, 3, 11)], TI + "bilinmeyen biçimde bir ileti"),
        _satir("a.c", 3, 5, [(3, 7, 3, 11)], TI + "assigning to 'struct (unnamed at a.c:1:1) *' from 'long'"),
    ])
    gs = DN.gecisleri_cikar(metin, DN.tanilari_coz(ham, "a.c"), BOS)
    assert [g.dal for g in gs] == [DN.DAL_RET_ARALIK, DN.DAL_RET_ARALIK, DN.DAL_RET_ARALIK, DN.DAL_RET_HEDEF]
    assert all(g.bas == -1 for g in gs[:3])


def test_donustur_yalniz_kabul_edileni_yazar():
    t = DN.donustur(BIRIM, DN.tanilari_coz(BIRIM_TANILARI, "a.c"), BIRIM_BAGLAMI)
    satirlar = t.metin.split("\n")
    assert satirlar[4] == "  x = g((char *)(a), (long)(b));"
    assert satirlar[5] == "  x = g(0x1234, DAT_00120000);" and satirlar[6] == "  x = g(c, 0);"
    assert len(t.uygulanan) == 2 and len(t.gecisler) == 5
    assert t.metin.count("\n") == BIRIM.count("\n")


def test_donustur_ic_ice_ve_yinelenen_aralik():
    metin = "void f(long a)\n{\n  x = g(h(a));\n}\n"
    ham = "\n".join([
        _satir("a.c", 3, 5, [(3, 7, 3, 14)], IT + "assigning to 'long' from 'char *'"),
        _arg(3, 9, 13, "long", "char *"), _arg(3, 11, 12, "long", "int *"), _arg(3, 11, 12, "long", "int *"),
    ])
    baglam = DN.Baglam(LP64, {"g": B.KAYNAK_TANIM, "h": B.KAYNAK_TANIM}, frozenset(), frozenset())
    t = DN.donustur(metin, DN.tanilari_coz(ham, "a.c"), baglam)
    assert t.metin.split("\n")[2] == "  x = (long)(g((char *)(h((int *)(a)))));"
    assert len(t.uygulanan) == 3


def test_bayt_sutunu_ascii_olmayan_satirda():
    metin = 'void f(long a)\n{\n  g("çğş", a);\n}\n'
    sutun = len('  g("çğş", '.encode("utf-8")) + 1
    t = DN.donustur(metin, DN.tanilari_coz(_arg(3, sutun, sutun + 1), "a.c"), BOS)
    assert t.metin.split("\n")[2] == '  g("çğş", (char *)(a));'


def test_zorla_yalniz_olcumde_reddedileni_yazar():
    tanilar = DN.tanilari_coz(BIRIM_TANILARI, "a.c")
    t = DN.donustur(BIRIM, tanilar, BIRIM_BAGLAMI, zorla=lambda g: g.dal == DN.DAL_RET_VERI_ADI)
    assert t.metin.split("\n")[5] == "  x = g(0x1234, (long)(DAT_00120000));"
    assert len(t.uygulanan) == 3
    hepsi = DN.donustur(BIRIM, tanilar, BIRIM_BAGLAMI, zorla=lambda g: True)
    assert hepsi.metin.split("\n")[6] == "  x = g((char *)(c), 0);" and len(hepsi.uygulanan) == 5


# ---------------------------------------------------------------------------
# Turlu sürüm (derleyici yerine kayıtlı tanılar)
# ---------------------------------------------------------------------------
class _Derleyici:
    """``derle`` yerine: çağrı sırasına göre kayıtlı ham tanıları döndürür, metinleri saklar."""

    def __init__(self, *yanitlar: str) -> None:
        self.yanitlar, self.metinler = list(yanitlar), []

    def __call__(self, metin: str) -> str:
        self.metinler.append(metin)
        return self.yanitlar[min(len(self.metinler), len(self.yanitlar)) - 1]


TEK = "void f(long a, long b)\n{\n  g(a, b);\n}\n"


def test_turlu_tek_tur_etiket_ve_kayit():
    d = _Derleyici(_arg(3, 5, 6), "")
    s = DN.turlu_donustur(TEK, d, "a.c", BOS, birim="src/a.c")
    assert s.metin == "void f(long a, long b)\n{\n  g((char *)(a), b);\n}\n/* karadul-donusum: açık dönüşümle (1) */\n"
    assert (s.tur, s.geri_alindi, s.etiket, s.geri_alinan) == (1, None, "açık dönüşümle (1)", 0)
    (k,) = s.kayitlar
    assert dataclasses.asdict(k) == {
        "dosya": "src/a.c", "satir": 3, "sutun": 5, "yer": DN.YER_ARGUMAN, "yon": DN.YON_TI,
        "ifade_turu": DN.IFADE_YEREL, "kaynak_tip": "long", "hedef_tip": "char *", "kural": DN.DAL_YAZMAC, "tur": 1,
        "cagrilan": "g", "cagrilan_turu": DN.CAGRILAN_BILINMIYOR}
    assert len(d.metinler) == 2 and d.metinler[0] == TEK and "karadul-donusum" not in d.metinler[1]


def test_turlu_ikinci_tur_ve_tur_siniri():
    ikinci = _arg(3, 18, 19)            # birinci turdan sonra `b` sütun 18'de
    d = _Derleyici(_arg(3, 5, 6), ikinci, "")
    s = DN.turlu_donustur(TEK, d, "a.c", BOS)
    assert s.tur == 2 and [k.tur for k in s.kayitlar] == [1, 2] and s.geri_alindi is None
    assert s.metin.split("\n")[2] == "  g((char *)(a), (char *)(b));" and s.etiket == "açık dönüşümle (2)"
    assert len(d.metinler) == 3
    # tur sınırı 1: ikinci turun tanısı kabul sınıfında kalır → yakınsamadı, geri alınır
    d1 = _Derleyici(_arg(3, 5, 6), ikinci, "")
    s1 = DN.turlu_donustur(TEK, d1, "a.c", BOS, en_cok_tur=1)
    assert (s1.metin, s1.kayitlar, s1.geri_alindi, s1.geri_alinan, s1.etiket) == (
        TEK, (), DN.GERI_ALMA_YAKINSAMADI, 1, None)
    assert len(d1.metinler) == 2


def test_turlu_yakinsamayan_geri_alinir():
    # her derlemede yeni bir kabul sınıfı tanı: iki turdan sonra hâlâ var → özgün metin
    d = _Derleyici(_arg(3, 5, 6), _arg(3, 18, 19), _arg(3, 14, 15, "long", "int *"))
    s = DN.turlu_donustur(TEK, d, "a.c", BOS)
    assert s.metin == TEK and s.geri_alindi == DN.GERI_ALMA_YAKINSAMADI and s.geri_alinan == 2 and s.kayitlar == ()
    assert s.tur == 2 and len(d.metinler) == 3 and s.etiket is None


def test_turlu_yeni_hata_geri_alinir_eski_hata_alinmaz():
    yeni = "a.c:3:3: error: expected expression [Parse Issue]"
    s = DN.turlu_donustur(TEK, _Derleyici(_arg(3, 5, 6), yeni), "a.c", BOS)
    assert s.metin == TEK and s.geri_alindi == DN.GERI_ALMA_YENI_HATA and s.geri_alinan == 1
    # aynı hata baştan da varsa dönüşüm kalır (birim derlenmez kalır, hata azalır)
    s2 = DN.turlu_donustur(TEK, _Derleyici(_arg(3, 5, 6) + "\n" + yeni, yeni), "a.c", BOS)
    assert s2.geri_alindi is None and len(s2.kayitlar) == 1 and s2.etiket == "açık dönüşümle (1)"
    assert [t.ileti for t in s2.kalan_tanilar] == ["expected expression"]


def test_turlu_reddedilen_kalir_metin_degismez():
    d = _Derleyici(_arg(3, 5, 6, "int", "char *").replace("{3:5-3:6}", "{3:5-3:6}"))
    metin = "void f(long a, long b)\n{\n  g(7, b);\n}\n"
    s = DN.turlu_donustur(metin, d, "a.c", BOS)
    assert s.metin == metin and s.kayitlar == () and s.etiket is None and s.tur == 0 and s.geri_alindi is None
    assert [g.dal for g in s.reddedilen] == [DN.DAL_RET_SABIT] and len(d.metinler) == 1
    assert [g.dal for g in s.ilk_gecisler] == [DN.DAL_RET_SABIT]


def test_turlu_karisik_birimde_kabul_yazilir_ret_sayilir():
    d = _Derleyici(BIRIM_TANILARI, "\n".join(BIRIM_TANILARI.split("\n")[2:]))
    s = DN.turlu_donustur(BIRIM, d, "a.c", BIRIM_BAGLAMI)
    assert len(s.kayitlar) == 2 and s.geri_alindi is None
    assert sorted(g.dal for g in s.reddedilen) == [DN.DAL_AYRI_GENISLIK, DN.DAL_RET_VERI_ADI, DN.DAL_RET_SABIT]
    assert len(s.ilk_gecisler) == 5


def test_belirlenimci_iki_kosu_ayni():
    def kos():
        return DN.turlu_donustur(BIRIM, _Derleyici(BIRIM_TANILARI, ""), "a.c", BIRIM_BAGLAMI)
    a, b = kos(), kos()
    assert a == b and a.metin == b.metin and a.kayitlar == b.kayitlar


def test_baglam_kur_onsozden():
    birimler = {"src/a.c": '#include "types.h"\n\n// Function: f\n// Address:  00001000\n\n'
                           "long f(void)\n{\n  g(&DAT_00401000);\n  return DAT_00222a00;\n}\n"}
    dokum = {"sema": "karadul-ghidra-data/1", "durum": "tamam", "kayitlar": [
        {"ad": "DAT_00222a00", "adres": "00222a00", "boyut": 8, "tip": "undefined8", "tur": "tanimsiz", "kume": "tanimli"},
        {"ad": "DAT_00401000", "adres": "00401000", "boyut": 8, "tip": "undefined8", "tur": "tanimsiz", "kume": "tanimli"}]}
    ev = B.evren_kur(birimler, [], [], frozenset({"undefined8", "undefined1", "undefined"}), veri_dokumu=dokum)
    b = DN.baglam_kur(ev, B.birim_onsozu(birimler["src/a.c"], ev), LP64)
    assert b.veri_tekil == {"DAT_00222a00"} and b.veri_dizi == {"DAT_00401000"}
    assert b.islev_kaynagi.get("f") == B.KAYNAK_TANIM and b.model is LP64


def test_donusum_modulu_saf():
    """`donusum.py` dosya okumaz, süreç başlatmaz (gönderim hüküm 4)."""
    metin = (DEPO / "karadul" / "reconstruction" / "gerikurma" / "donusum.py").read_text(encoding="utf-8")
    for yasak in ("open(", "read_text", "write_text", "subprocess", "os.system", "Path(", "import os", "pathlib"):
        assert yasak not in metin
    urun = [p.relative_to(DEPO).as_posix() for p in (DEPO / "karadul").rglob("*.py")
            if p.name != "donusum.py" and "gerikurma import donusum" in p.read_text(encoding="utf-8", errors="replace")]
    # GK-M2 bağladı: ürünün yalnız ``birim.py``'si çağırır (bayrak ``analysis.geri_kurma=donusum``).
    # F-1: ``cagri_uzlasma.py`` (saf modül) yalnız metin yardımcılarını (maske, işlev bulucu, tanı kaydı) kullanır.
    assert sorted(urun) == ["karadul/reconstruction/gerikurma/birim.py",
                            "karadul/reconstruction/gerikurma/cagri_uzlasma.py"]


# ---------------------------------------------------------------------------
# Derleyiciyle uçtan uca
# ---------------------------------------------------------------------------
UCTAN_UCA = """typedef unsigned long long undefined8;
typedef unsigned int uint;
extern char DAT_1[];
extern undefined8 _veri;
extern long g(char *p, long n, int *q);
extern void (*fp)(int);
long f(long a, char *b, uint c) {
  char *p = a;
  long x = b;
  p = a + 4;
  x = *(char **)(a + 8);
  g(a, b, 0);
  g(_veri, (long)&x, 0);
  g(g(b, 1, 0), "abc", 0);
  fp = a;
  return p;
}
char *h(long a) { return a; }
"""
DO1_CLANG_BAYRAKLARI = ["-fsyntax-only", "-std=c11", "-ferror-limit=0", "-fno-color-diagnostics", "-fno-caret-diagnostics",
             "-fno-diagnostics-fixit-info", "-fdiagnostics-show-category=name",
             "-fdiagnostics-print-source-range-info"]


def _derleyici(yol: Path):
    def derle(metin: str) -> str:
        yol.write_text(metin, encoding="utf-8")
        return subprocess.run([str(CLANG), *DO1_CLANG_BAYRAKLARI, str(yol)], capture_output=True, text=True, check=False).stderr
    return derle


@clang_gerek
def test_clang_uctan_uca_derlenir(tmp_path):
    yol = tmp_path / "u.c"
    baglam = DN.Baglam(LP64, {"g": B.KAYNAK_TANIM}, frozenset({"DAT_1"}), frozenset({"_veri"}))
    s = DN.turlu_donustur(UCTAN_UCA, _derleyici(yol), str(yol), baglam)
    assert s.geri_alindi is None and s.tur == 1 and len(s.kayitlar) == 12 and s.reddedilen == ()
    assert not [t for t in s.kalan_tanilar if t.tur == "error"]
    assert {k.kural for k in s.kayitlar} == {DN.DAL_YAZMAC, DN.DAL_ADRES}
    assert {k.yer for k in s.kayitlar} == {DN.YER_ARGUMAN, DN.YER_ATAMA, DN.YER_ILKLEME, DN.YER_DONUS}
    assert "g((char *)(_veri), (long)&x, 0);" in s.metin and "fp = (void (*)(int))(a);" in s.metin
    assert "g((char *)(g(b, 1, 0)), (long)(\"abc\"), 0);" in s.metin
    # etiketli son metin de derlenir
    assert "error:" not in _derleyici(yol)(s.metin)


@clang_gerek
def test_clang_reddedilenler_derlenmez_kalir(tmp_path):
    metin = UCTAN_UCA.replace('g(g(b, 1, 0), "abc", 0);', "g(0x1234, DAT_1, 0);\n  p = c;")
    yol = tmp_path / "u.c"
    baglam = DN.Baglam(LP64, {"g": B.KAYNAK_TANIM}, frozenset({"DAT_1"}), frozenset({"_veri"}))
    s = DN.turlu_donustur(metin, _derleyici(yol), str(yol), baglam)
    assert sorted(g.dal for g in s.reddedilen) == [DN.DAL_AYRI_GENISLIK, DN.DAL_RET_VERI_ADI, DN.DAL_RET_SABIT]
    assert "g(0x1234, DAT_1, 0);" in s.metin and "  p = c;" in s.metin and s.geri_alindi is None
    assert sum(1 for t in s.kalan_tanilar if t.tur == "error") == 3
    zorla = DN.turlu_donustur(metin, _derleyici(yol), str(yol), baglam, zorla=lambda g: True)
    assert not [t for t in zorla.kalan_tanilar if t.tur == "error"]
    assert "g((char *)(0x1234), (long)(DAT_1), 0);" in zorla.metin and "p = (char *)(c);" in zorla.metin


# ---------------------------------------------------------------------------
# Ölçüm betikleri: K5 kolu ve sınıflama özeti
# ---------------------------------------------------------------------------
def _betik(ad: str):
    yol = DEPO / "scripts" / "arge" / "gerikurma" / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gk_do1_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod   # dataclass'lar modülü sys.modules'te arar
    spec.loader.exec_module(mod)
    return mod


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


GECEN = "long gecen(long a)\n{\n  return a + 1;\n}"
DONUSEN = "long g2(char *p);\nlong donusen(long a)\n{\n  return g2(a);\n}"
REDDEDILEN = "long g3(char *p);\nlong reddedilen(long a)\n{\n  g3(a);\n  return g3(0x1234);\n}"


def _yapay_girdi(tmp_path: Path, bilgi: dict | None):
    proje = tmp_path / "girdi" / "out" / "src"
    (proje / "src").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(
        "#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char undefined;\ntypedef unsigned char undefined1;\n"
        "typedef unsigned long undefined8;\n#endif\n", encoding="utf-8")
    for ad, govde in (("gecen", GECEN), ("donusen", DONUSEN), ("reddedilen", REDDEDILEN)):
        (proje / "src" / f"{ad}.c").write_text(_birim(ad, "00001000", govde), encoding="utf-8")
    statik = tmp_path / "girdi" / "ws" / "workspaces" / "x" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_data.json").write_text(json.dumps(
        {"sema": "karadul-ghidra-data/1", "durum": "tamam", "kayitlar": []}), encoding="utf-8")
    if bilgi is not None:
        (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": bilgi}), encoding="utf-8")
    return proje, statik


ELF64 = {"address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
ARGS = SimpleNamespace(dosya_zaman_asimi=60, is_sayisi=2)


def _gecen(kayitlar_yolu: Path) -> dict[str, dict]:
    return {json.loads(s)["dosya"]: json.loads(s) for s in kayitlar_yolu.read_text(encoding="utf-8").splitlines()}


@clang_gerek
@pytest.mark.parametrize("once_k4", [True, False])
def test_betik_k5_kolu(tmp_path, once_k4):
    U = _betik("urun_onsoz_olc")
    assert "K5" in U.OLCUM_KOLLARI and U.DONUSUMLU_KOLLAR == ("K5",) and U.DONUSUM_TABAN_KOLU == "K4"
    assert "K5" not in U.ONSOZLU_KOLLAR and U.VERILI_KOLLAR == ("K4",)     # K5'in önsözü K4'ünküdür
    proje, statik = _yapay_girdi(tmp_path, ELF64)
    g = U.Girdi("debian/cat", proje, statik)
    assert U.veri_modeli_oku(g) == LP64
    cikti = tmp_path / "cikti"
    girdi_once = sorted((p, p.read_bytes()) for p in (tmp_path / "girdi").rglob("*") if p.is_file())
    if once_k4:
        o4 = U.koku_olc(g, "K4", cikti, ARGS)
        assert o4["dosya_gecen_K"] == 1
    o5 = U.koku_olc(g, "K5", cikti, ARGS)
    assert o5["kol"] == "K5" and o5["dosya_gecen_K"] == 2
    assert o5["donusum"]["taban_kaydi_kullanildi"] is once_k4
    k = _gecen(cikti / "K5" / "debian__cat" / "dosyalar.jsonl")
    assert k["src/gecen.c"]["hata_K"] == 0 and k["src/gecen.c"]["donusum"]["uygulanan"] == 0
    assert k["src/gecen.c"]["donusum"]["denendi"] is (not once_k4)
    d = k["src/donusen.c"]["donusum"]
    assert k["src/donusen.c"]["hata_K"] == 0 and d["uygulanan"] == 1 and d["etiket"] == "açık dönüşümle (1)"
    assert d["kayitlar"][0]["dosya"] == "src/donusen.c" and d["kayitlar"][0]["kural"] == DN.DAL_YAZMAC
    r = k["src/reddedilen.c"]
    assert r["hata_K"] == 1 and r["donusum"]["uygulanan"] == 1 and r["donusum"]["reddedilen"] == {
        f"{DN.KARAR_RET}|{DN.DAL_RET_SABIT}": 1}
    oz = o5["donusum"]
    assert (oz["etiketli_dosya"], oz["etiketli_gecen_dosya"], oz["donusum_toplam"]) == (2, 1, 2)
    assert oz["dosya_basina_dagilim"] == {1: 2} and oz["geri_alinan_dosya"] == {} and oz["veri_modeli"]["ad"] == "LP64"
    assert oz["reddedilen"] == {f"{DN.KARAR_RET}|{DN.DAL_RET_SABIT}": 1}
    golge = cikti / "K5" / "debian__cat" / U.GOLGE_DIZINI
    assert "return g2((char *)(a));" in (golge / "src" / "donusen.c").read_text(encoding="utf-8")
    assert (golge / "src" / "donusen.c").read_text(encoding="utf-8").endswith("/* karadul-donusum: açık dönüşümle (1) */\n")
    # girdi köküne yazılmaz
    assert girdi_once == sorted((p, p.read_bytes()) for p in (tmp_path / "girdi").rglob("*") if p.is_file())


@clang_gerek
def test_betik_k5_veri_modeli_yoksa_donusum_yazilmaz(tmp_path):
    U = _betik("urun_onsoz_olc")
    proje, statik = _yapay_girdi(tmp_path, None)
    g = U.Girdi("debian/cat", proje, statik)
    assert U.veri_modeli_oku(g) is None
    o5 = U.koku_olc(g, "K5", tmp_path / "cikti", ARGS)
    assert o5["dosya_gecen_K"] == 1 and o5["donusum"]["donusum_toplam"] == 0
    assert o5["donusum"]["reddedilen"] == {f"{DN.KARAR_RET}|{DN.DAL_RET_GENISLIK}": 2,
                                         f"{DN.KARAR_RET}|{DN.DAL_RET_SABIT}": 1}   # sabit reddi genişlikten önce


@clang_gerek
def test_betik_k5_belirlenimci(tmp_path):
    U = _betik("urun_onsoz_olc")
    proje, statik = _yapay_girdi(tmp_path, ELF64)
    g = U.Girdi("debian/cat", proje, statik)
    ozler = []
    for ad in ("bir", "iki"):
        U.koku_olc(g, "K5", tmp_path / ad, ARGS)
        kok = tmp_path / ad / "K5" / "debian__cat"
        metinler = {str(p.relative_to(kok)): p.read_text(encoding="utf-8") for p in sorted((kok / "golge" / "src").rglob("*.c"))}
        ozler.append((metinler, {d: r["donusum"] for d, r in _gecen(kok / "dosyalar.jsonl").items()}))
    assert ozler[0] == ozler[1]


def test_siniflama_ozeti_ust_sinirlar():
    M = _betik("donusum_olc")
    a = "cagri_argumani|tamsayi_isaretci|ayni|yerel_parametre|program_tanimdan"
    b = "atama|isaretci_tamsayi|ayni|veri_simgesi_adi|-"

    def gecis(anahtar, karar, dal):
        return {"anahtar": anahtar, "karar": karar, "dal": dal, "kaynak_genislik": 8, "hedef_genislik": 8,
                "kaynak_isaretli": True}

    kabul, ret = gecis(a, DN.KARAR_KABUL, DN.DAL_YAZMAC), gecis(b, DN.KARAR_RET, DN.DAL_RET_VERI_ADI)
    kayitlar = {"x": [
        {"dosya": "1", "durum": "tamam", "hata_K": 0},
        {"dosya": "2", "durum": "tamam", "hata_K": 2, "hata_aralikli": 2, "diger_hata": 0, "gecisler": [kabul, kabul]},
        {"dosya": "3", "durum": "tamam", "hata_K": 2, "hata_aralikli": 2, "diger_hata": 0, "gecisler": [kabul, ret]},
        {"dosya": "4", "durum": "tamam", "hata_K": 2, "hata_aralikli": 2, "diger_hata": 1, "gecisler": [kabul]},
        {"dosya": "5", "durum": "tamam", "hata_K": 1, "hata_aralikli": 1, "diger_hata": 1, "gecisler": [],
         "akraba": {"-Wincompatible-pointer-types|warning": 3}},
        {"dosya": "6", "durum": "zaman_asimi"},
    ]}
    o = M.sinifla_ozeti(kayitlar)
    t = o["toplam"]
    assert (t["dosya"], t["gecen_K4"], t["donusum_hatali_dosya"], t["donusum_gecisi"]) == (6, 1, 3, 5)
    assert (t["yalniz_donusum"], t["yalniz_kabul"], t["zaman_asimi"]) == (2, 1, 1)
    assert o["dal"][DN.DAL_YAZMAC] == {"gecis": 4, "dosya": 3, "yalniz_bu": 1}
    assert o["dal"][DN.DAL_RET_VERI_ADI] == {"gecis": 1, "dosya": 1, "yalniz_bu": 0}
    assert o["eksen"]["yon"]["tamsayi_isaretci"] == {"gecis": 4, "dosya": 3}
    assert o["akraba"] == {"-Wincompatible-pointer-types|warning": {"tani": 3, "dosya": 1}}
    assert "yalnız bu dal" in M.sinifla_md(o, "x")


def test_orantili_adet_en_buyuk_kalan():
    M = _betik("donusum_olc")
    assert M.orantili_adet({"a": 472, "b": 184, "c": 11}, 200) == {"a": 142, "b": 55, "c": 3}
    assert M.orantili_adet({"a": 3, "b": 1}, 200) == {"a": 3, "b": 1}        # havuz küçükse hepsi
    assert M.orantili_adet({"a": 0, "b": 0}, 10) == {"a": 0, "b": 0}
    assert sum(M.orantili_adet({"a": 7, "b": 7, "c": 7}, 10).values()) == 10


def test_arguman_no_ve_kanal_b_eslesmesi():
    """Ölçüm 2 eki: K2 kanal b kaydındaki yazmaç, dönüşüm yazılan argümanın yazmacı mı."""
    M = _betik("donusum_olc")
    metin = 'x = f(a, g(b, c), "d,e", h[1, 2], k);\ny = z;\n'
    maske = DN.kod_maskesi(metin)
    assert [M.arguman_no(maske, metin.index(s)) for s in ("a,", "g(b", '"d,e"', "h[1", "k)")] == [0, 1, 2, 3, 4]
    assert M.arguman_no(maske, metin.index("b, c")) == 0 and M.arguman_no(maske, metin.index("c)")) == 1
    assert M.arguman_no(maske, metin.index("z;")) == -1 and M.arguman_no(maske, metin.index("2]")) == -1
    assert M.b_kaydi_coz("değer:0x162c20:x4") == ("değer:0x162c20", {4})
    assert M.b_kaydi_coz("__fprintf_chk:x3,x4_32,d1") == ("__fprintf_chk", {3, 4})
    adres = {"window_pane_resize": 0x1B11A4}
    addan = lambda ad: int(ad[4:], 16) if ad.startswith("FUN_") else None   # noqa: E731
    assert M.hedef_eslesir("değer:0x162c20", "FUN_00162c20", adres, addan)
    assert M.hedef_eslesir("değer:0x1b11a4", "window_pane_resize", adres, addan)
    assert not M.hedef_eslesir("değer:0x1b11a4", "FUN_00162c20", adres, addan)
    assert M.hedef_eslesir("__fprintf_chk", "__fprintf_chk", adres, addan)
    assert M.hedef_eslesir("_strcmp", "strcmp", adres, addan) and not M.hedef_eslesir("fputs", "fputc", adres, addan)
    assert not M.hedef_eslesir("değer:bozuk", "FUN_00162c20", adres, addan)


@clang_gerek
def test_k4_k5_kiyasi(tmp_path):
    U, M = _betik("urun_onsoz_olc"), _betik("donusum_olc")
    proje, statik = _yapay_girdi(tmp_path, ELF64)
    g = U.Girdi("debian/cat", proje, statik)
    cikti = tmp_path / "cikti"
    U.koku_olc(g, "K4", cikti, ARGS)
    U.koku_olc(g, "K5", cikti, ARGS)
    (x,) = M.do1_kiyas(cikti)["ciktilar"]
    assert x["gecen"] == [1, 2] and x["yeni_gecen"] == ["src/donusen.c"] and x["dusen"] == []
    assert x["yeni_gecen_dagilim"] == {1: 1} and x["yeni_gecen_donusumsuz"] == []
    assert x["yalniz_reddedilen_yuzunden_gecmeyen"] == ["src/reddedilen.c"]
    assert "| debian/cat | 3 | 1 → **2** | 1 | 0 |" in M.do1_kiyas_md({"ciktilar": [x]})
