"""GK-G1: P-code işleç başlığının anlam sınaması.

Beklenen değerler bu dosyadaki BAĞIMSIZ Python başvuru gerçeklemesinden gelir (başlıktan türetilmez);
kaynak kurulu Ghidra 12.1.2 ``opbehavior.cc`` (``OpBehaviorPiece`` 753, ``OpBehaviorSubpiece`` 760,
``OpBehaviorIntZext`` 252, ``OpBehaviorIntSext`` 267, ``OpBehaviorIntCarry`` 324, ``OpBehaviorIntScarry`` 331,
``OpBehaviorIntSborrow`` 347, ``OpBehaviorLzcount`` 789) ve ``pcodedescription.html``. Başlık kendi C
sınama programımıza girer, ``clang`` ile derlenir ve ÇALIŞTIRILIR (hedef ikili değil); clang yoksa atlanır.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

# ---------------------------------------------------------------------------
# Başvuru gerçeklemesi (Python tamsayılarıyla; başlığa bakmaz)
# ---------------------------------------------------------------------------


def _m(n: int) -> int:
    return (1 << (8 * n)) - 1


def _isaretli(v: int, n: int) -> int:
    v &= _m(n)
    return v - (1 << (8 * n)) if v >> (8 * n - 1) else v


def ref_piece(x: int, y: int, a: int, b: int) -> int:
    """PIECE: in0 en anlamlı parça; ``in1 << 8·boy(in2) | in2``."""
    return ((a & _m(x)) << (8 * y)) | (b & _m(y))


def ref_subpiece(x: int, y: int, v: int, c: int) -> int:
    """SUBPIECE: ``(in >> 8·c) & maske(out)``; ``c ≥ boy(in)`` ise 0. Çıktı işaretli (tipsiz SUB öntanımı)."""
    u = 0 if c >= x else ((v & _m(x)) >> (8 * c)) & _m(y)
    return _isaretli(u, y)


def ref_zext(x: int, v: int) -> int:
    return v & _m(x)


def ref_sext(x: int, v: int) -> int:
    return _isaretli(v, x)


def ref_carry(x: int, a: int, b: int) -> int:
    a, b = a & _m(x), b & _m(x)
    return int(a + b > _m(x))


def ref_scarry(x: int, a: int, b: int) -> int:
    s = _isaretli(a, x) + _isaretli(b, x)
    return int(not (-(1 << (8 * x - 1)) <= s < (1 << (8 * x - 1))))


def ref_sborrow(x: int, a: int, b: int) -> int:
    s = _isaretli(a, x) - _isaretli(b, x)
    return int(not (-(1 << (8 * x - 1)) <= s < (1 << (8 * x - 1))))


def ref_lzcount(n: int, v: int) -> int:
    v &= _m(n)
    return 8 * n - v.bit_length()


def _c_boyu(n: int) -> int:
    return next(k for k in (1, 2, 4, 8, 16) if n <= k)


# ---------------------------------------------------------------------------
# Sınama tablosu: (aile, işleç adı, argümanlar [(değer, C tipi)], beklenen değer, beklenen boy, işaretli mi)
# Sınır değerleri: 0, 1, en büyük, işaret biti, genişlik sınırı (genişliğin bir üstü), örüntü.
# ---------------------------------------------------------------------------
ULL, U128, INT, SCHAR, USHORT, LL, UINT = ("unsigned long long", "unsigned __int128", "int", "signed char",
                                            "unsigned short", "long long", "unsigned int")
_TIP_BOYU = {ULL: 8, U128: 16, INT: 4, SCHAR: 1, USHORT: 2, LL: 8, UINT: 4}
_TIP_ISARETLI = {ULL: False, U128: False, INT: True, SCHAR: True, USHORT: False, LL: True, UINT: False}


def _tip_degeri(v: int, tip: str) -> int:
    """C argümanının dönüşümden sonraki değeri (tip genişliğinde, işaretliyse işaretli)."""
    n = _TIP_BOYU[tip]
    return _isaretli(v, n) if _TIP_ISARETLI[tip] else v & _m(n)


def _sinirlar(n: int) -> list[int]:
    return sorted({0, 1, _m(n), 1 << (8 * n - 1), (1 << (8 * n - 1)) - 1, (1 << (8 * n)),
                   0x0123456789ABCDEF0F1E2D3C4B5A6978 & _m(min(n + 1, 16))})


def _genis_tip(n: int) -> str:
    return ULL if n <= 8 else U128


def tablo() -> list[tuple]:
    t: list[tuple] = []
    # CONCAT: S8'deki adlar + 128 bit sınırı
    for x, y in ((4, 4), (1, 1), (1, 5), (1, 7), (1, 2), (1, 4), (1, 6), (1, 3), (7, 1), (1, 8), (1, 9),
                 (2, 2), (2, 6), (2, 4), (3, 1), (8, 4), (6, 2), (2, 1), (2, 5), (4, 1), (5, 3), (8, 8)):
        for a in (0, 1, _m(x), 1 << (8 * x - 1), 1 << (8 * x)):
            for b in (0, _m(y), 1 << (8 * y - 1), 0x0102030405060708090A0B0C0D0E0F10 & _m(min(y + 1, 16))):
                ta, tb = _genis_tip(x), _genis_tip(y)
                ea, eb = _tip_degeri(a, ta), _tip_degeri(b, tb)
                t.append(("CONCAT", f"CONCAT{x}{y}", [(a, ta), (b, tb)], ref_piece(x, y, ea, eb),
                          _c_boyu(x + y), False))
        # işaretli dar argüman: -1 (int) CONCAT'ta parça genişliğine kesilir
        t.append(("CONCAT", f"CONCAT{x}{y}", [(-1, INT), (-2, SCHAR)],
                  ref_piece(x, y, _tip_degeri(-1, INT), _tip_degeri(-2, SCHAR)), _c_boyu(x + y), False))
    # SUB: S8'deki adlar; her geçerli ofset + ofset ≥ girdi boyu
    for x, y in ((16, 8), (8, 4), (8, 1), (8, 6), (8, 5), (16, 4), (8, 2), (16, 1)):
        for v in _sinirlar(x) + [0x8070605040302010F0E0D0C0B0A09080 & _m(x)]:
            for c in sorted({0, 1, x - y, max(0, x - y - 1), x, x + 3}):
                tv = _genis_tip(x)
                t.append(("SUB", f"SUB{x}{y}", [(v, tv), (c, INT)], ref_subpiece(x, y, _tip_degeri(v, tv), c),
                          _c_boyu(y), True))
    # ZEXT / SEXT
    for x, y in ((2, 16), (8, 16), (8, 12), (4, 8), (1, 4), (2, 4), (4, 16), (1, 2)):
        for v in _sinirlar(x):
            tv = _genis_tip(x)
            t.append(("ZEXT", f"ZEXT{x}{y}", [(v, tv)], ref_zext(x, _tip_degeri(v, tv)), _c_boyu(y), False))
            t.append(("SEXT", f"SEXT{x}{y}", [(v, tv)], ref_sext(x, _tip_degeri(v, tv)), _c_boyu(y), True))
        t.append(("ZEXT", f"ZEXT{x}{y}", [(-1, INT)], ref_zext(x, _tip_degeri(-1, INT)), _c_boyu(y), False))
        t.append(("SEXT", f"SEXT{x}{y}", [(-1, INT)], ref_sext(x, _tip_degeri(-1, INT)), _c_boyu(y), True))
    # CARRY / SCARRY / SBORROW
    for aile, ref in (("CARRY", ref_carry), ("SCARRY", ref_scarry), ("SBORROW", ref_sborrow)):
        for x in (1, 2, 4, 8, 16):
            for a in _sinirlar(x):
                for b in _sinirlar(x):
                    ta = _genis_tip(x)
                    t.append((aile, f"{aile}{x}", [(a, ta), (b, ta)],
                              ref(x, _tip_degeri(a, ta), _tip_degeri(b, ta)), 1, False))
            t.append((aile, f"{aile}{x}", [(-1, INT), (1, INT)],
                      ref(x, _tip_degeri(-1, INT), 1), 1, False))
    # LZCOUNT: girdi boyu C ifadesinin tipinden (4 / 8)
    for tip in (UINT, ULL, INT, LL):
        n = _TIP_BOYU[tip]
        for v in _sinirlar(n) + [0x00F0, 0x10000, 1 << 40]:
            t.append(("LZCOUNT", "LZCOUNT", [(v, tip)], ref_lzcount(n, _tip_degeri(v, tip)), 4, True))
    return t


# ---------------------------------------------------------------------------
# Başvuru gerçeklemesinin kendisi: Ghidra belgesinin örnekleri ve el hesabı
# ---------------------------------------------------------------------------


def test_basvuru_el_hesabi():
    assert ref_piece(4, 4, 0x11223344, 0x55667788) == 0x1122334455667788
    assert ref_piece(1, 3, 0x1FF, 0xABCDEF01) == 0xFFCDEF01
    assert ref_subpiece(8, 4, 0x1122334455667788, 4) == 0x11223344
    assert ref_subpiece(8, 4, 0x8122334455667788, 4) == 0x81223344 - (1 << 32)
    assert ref_subpiece(8, 1, 0x1122334455667788, 8) == 0
    assert ref_zext(2, 0xFFFF8001) == 0x8001
    assert ref_sext(2, 0x8001) == -0x7FFF
    assert ref_sext(8, 0x7FFFFFFFFFFFFFFF) == 0x7FFFFFFFFFFFFFFF
    assert ref_carry(4, 0xFFFFFFFF, 1) == 1 and ref_carry(4, 0xFFFFFFFE, 1) == 0
    assert ref_scarry(4, 0x7FFFFFFF, 1) == 1 and ref_scarry(4, 0x80000000, 0xFFFFFFFF) == 1
    assert ref_scarry(4, 0xFFFFFFFF, 1) == 0
    assert ref_sborrow(4, 0x80000000, 1) == 1 and ref_sborrow(4, 0x7FFFFFFF, 0xFFFFFFFF) == 1
    assert ref_sborrow(4, 0, 1) == 0
    assert ref_lzcount(4, 0) == 32 and ref_lzcount(4, 1) == 31 and ref_lzcount(8, 1 << 63) == 0
    assert ref_lzcount(4, 0x00F0) == 24


def test_tablo_her_aileyi_ve_sinirlari_kapsar():
    t = tablo()
    aileler = {r[0] for r in t}
    assert aileler == {"CONCAT", "SUB", "ZEXT", "SEXT", "CARRY", "SCARRY", "SBORROW", "LZCOUNT"}
    assert len(t) > 1000


# ---------------------------------------------------------------------------
# Başlık: çözümleme, metin, belirlenimcilik
# ---------------------------------------------------------------------------
from karadul.reconstruction.gerikurma import pcode_baslik as P  # noqa: E402


def test_cozumle_genislik_ve_nedenler():
    assert P.cozumle("CONCAT44")[0] == P.Islec("CONCAT44", "CONCAT", 4, 4)
    assert P.cozumle("CONCAT19")[0] == P.Islec("CONCAT19", "CONCAT", 1, 9)
    assert P.cozumle("CONCAT112") == (None, P.NEDEN_BELIRSIZ_EK)       # 1+12 ya da 11+2
    assert P.cozumle("CONCAT816") == (None, P.NEDEN_GENISLIK)          # 24 bayt
    assert P.cozumle("SUB168")[0] == P.Islec("SUB168", "SUB", 16, 8)
    assert P.cozumle("SUB48") == (None, P.NEDEN_GENISLIK)              # çıktı girdiden büyük olamaz
    assert P.cozumle("ZEXT216")[0] == P.Islec("ZEXT216", "ZEXT", 2, 16)
    assert P.cozumle("ZEXT1632") == (None, P.NEDEN_GENISLIK)
    assert P.cozumle("SEXT84") == (None, P.NEDEN_GENISLIK)
    assert P.cozumle("CARRY8")[0] == P.Islec("CARRY8", "CARRY", 8)
    assert P.cozumle("CARRY32") == (None, P.NEDEN_GENISLIK)
    assert P.cozumle("CONCAT") == (None, P.NEDEN_EK_YOK)
    assert P.cozumle("LZCOUNT")[0] == P.Islec("LZCOUNT", "LZCOUNT")
    assert P.cozumle("LZCOUNT4") == (None, P.NEDEN_DESEN_DISI)
    assert P.cozumle("POPCOUNT") == (None, P.NEDEN_AILE)
    assert P.cozumle("SQRT") == (None, P.NEDEN_AILE)    # NANABS: NAN / ABS artık yazılıyor
    assert P.cozumle("CONCAT044") == (None, P.NEDEN_GENISLIK)
    assert P.cozumle("FUN_1234") == (None, P.NEDEN_DESEN_DISI)
    # int128'siz hedef: 8 baytı aşan genişlik yazılmaz
    assert P.cozumle("SUB168", P.INT128_SIZ_EN_BUYUK_BOY) == (None, P.NEDEN_GENISLIK)
    assert P.cozumle("CONCAT44", P.INT128_SIZ_EN_BUYUK_BOY)[0] is not None


def test_baslik_yalniz_verilen_adlar_sirali_ve_belirlenimci():
    b1 = P.baslik(["SUB84", "CONCAT44", "POPCOUNT", "CONCAT44", "ZEXT1632"])
    b2 = P.baslik(["ZEXT1632", "POPCOUNT", "CONCAT44", "SUB84"])
    assert b1 == b2
    assert b1.yazilan == ("CONCAT44", "SUB84")
    assert b1.yazilmayan == (("POPCOUNT", P.NEDEN_AILE), ("ZEXT1632", P.NEDEN_GENISLIK))
    assert b1.metin.startswith(P.BASLIK_BASI + "\n")
    assert "#define CONCAT44(a, b)" in b1.metin and "#define SUB84(v, c)" in b1.metin
    assert "ZEXT1632" not in b1.metin and "POPCOUNT" not in b1.metin
    assert P.baslik(["POPCOUNT"]).metin == ""
    assert P.baslik([]).metin == ""


def test_birim_basligi_yalniz_pcode_nedenini_alir():
    b = P.birim_basligi([("CONCAT44", "pcode_isleci"), ("foo", "tanimsiz"), ("SUB84", "baska")], "pcode_isleci")
    assert b.yazilan == ("CONCAT44",)


def test_int128_var():
    assert P.int128_var({"address_size": 64})
    assert not P.int128_var({"address_size": 32})
    assert not P.int128_var({"address_size": True})
    assert not P.int128_var(None)


# ---------------------------------------------------------------------------
# Anlam sınaması: başlık kendi C programımıza girer, clang ile derlenir ve çalıştırılır
# ---------------------------------------------------------------------------
_CLANG = shutil.which("clang") or ("/usr/bin/clang" if os.path.exists("/usr/bin/clang") else None)
_BAYRAKLAR = ("-std=c11", "-O1", "-Wall", "-Werror=int-conversion", "-Werror=implicit-function-declaration",
              "-fsanitize=undefined", "-fno-sanitize-recover=all")


def _lit(v: int, tip: str) -> str:
    if v < 0:
        return f"(({tip})({v}LL))"
    v &= _m(16)     # 2^128 sınır değeri: C'de 128 bitte 0 (başvuru da tipin genişliğinde keser)
    if v >> 64:
        return f"(({tip})((((unsigned __int128)0x{v >> 64:X}ULL) << 64) | 0x{v & _m(8):X}ULL))"
    return f"(({tip})0x{v:X}ULL)"


def _program(satirlar: list[tuple], baslik: str) -> str:
    govde = []
    for i, (_aile, ad, argumanlar, *_r) in enumerate(satirlar):
        ifade = f"{ad}({', '.join(_lit(v, t) for v, t in argumanlar)})"
        govde.append(f"  P({i}, {ifade});")
    return (
        "#include <stdio.h>\n" + baslik
        + "static void p(int i, unsigned __int128 v, int sz, int sg) {\n"
        '  printf("%d %d %d %016llx%016llx\\n", i, sz, sg, (unsigned long long)(v >> 64), (unsigned long long)v);\n'
        "}\n"
        "#define P(i, e) p(i, (unsigned __int128)(e), (int)sizeof(e), (int)((__typeof__(e))-1 < (__typeof__(e))0))\n"
        "int main(void) {\n" + "\n".join(govde) + "\n  return 0;\n}\n")


def _derle_calistir(kaynak: str, dizin) -> tuple[int, str, str]:
    c = dizin / "s.c"
    c.write_text(kaynak, encoding="utf-8")
    exe = dizin / "s"
    d = subprocess.run([_CLANG, *_BAYRAKLAR, str(c), "-o", str(exe)], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=300)
    if d.returncode != 0:
        return d.returncode, "", d.stderr
    r = subprocess.run([str(exe)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    return r.returncode, r.stdout, r.stderr


def anlam_sinamasi(baslik_metni: str, dizin) -> tuple[dict, dict]:
    """(aile → geçen, aile → kalan örnekleri). Mutasyon ölçümü de bunu kullanır."""
    t = tablo()
    kod, cikti, hata = _derle_calistir(_program(t, baslik_metni), dizin)
    if kod != 0:
        return {}, {"derleme_ya_da_calisma": [hata[-2000:]]}
    satirlar = cikti.splitlines()
    gecen: dict[str, int] = {}
    kalan: dict[str, list] = {}
    for s, (aile, ad, argumanlar, beklenen, boy, isaretli) in zip(satirlar, t):
        _i, sz, sg, hx = s.split()
        ok = (int(hx, 16) == beklenen % (1 << 128) and int(sz) == boy and int(sg) == int(isaretli))
        if ok:
            gecen[aile] = gecen.get(aile, 0) + 1
        else:
            kalan.setdefault(aile, []).append((ad, argumanlar, hex(beklenen % (1 << 128)), s))
    if len(satirlar) != len(t):
        kalan.setdefault("satir_sayisi", []).append((len(satirlar), len(t)))
    return gecen, kalan


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_anlam_sinamasi_clang_ile_calistirilir(tmp_path):
    t = tablo()
    b = P.baslik({r[1] for r in t})
    assert not b.yazilmayan, b.yazilmayan
    gecen, kalan = anlam_sinamasi(b.metin, tmp_path)
    assert not kalan, {k: v[:3] for k, v in kalan.items()}
    assert sum(gecen.values()) == len(t)


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("ifade", [
    "CONCAT44(1.5, 2)",                 # kayan nokta argüman: derleme hatası (sessiz kesme yok)
    "SUB84(2.0f, 4)",
    "ZEXT816((long double)1)",
    "CARRY8((int *)0, 1)",              # işaretçi argüman
    "LZCOUNT((unsigned short)3)",       # LZCOUNT girdi boyu 4 / 8 değil
    "LZCOUNT((char)3)",
])
def test_tamsayi_olmayan_argumanda_derleme_hatasi(tmp_path, ifade):
    b = P.baslik(["CONCAT44", "SUB84", "ZEXT816", "CARRY8", "LZCOUNT"])
    kaynak = b.metin + f"long long f(void) {{ return (long long)({ifade}); }}\n"
    c = tmp_path / "h.c"
    c.write_text(kaynak, encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", str(c)], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode != 0


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_baslik_temel_bayraklarla_uyarisiz_derlenir(tmp_path):
    b = P.baslik(sorted({r[1] for r in tablo()}))
    c = tmp_path / "w.c"
    c.write_text(b.metin + "int g;\n", encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", "-Wall", "-Wextra", "--target=aarch64-unknown-linux-gnu",
                        str(c)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode == 0 and "warning" not in d.stderr, d.stderr


# ---------------------------------------------------------------------------
# Ürün bağlaması (birim.py) ve ölçüm kolu K4P: tek tanım, bayt eşit önsöz
# ---------------------------------------------------------------------------
from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import birim as BR  # noqa: E402
from tests.test_gk_m1_birim import _betik, _birim, _yapay  # noqa: E402

GOVDE_P = ("unsigned long k(unsigned long a, unsigned int b)\n{\n"
           "  return CONCAT44(b, (unsigned int)a) + (unsigned long)SUB168((unsigned __int128)a * a, 8)"
           " + (unsigned long)LZCOUNT(b) + (unsigned long)POPCOUNT(a);\n}")


def _pcode_projesi(tmp_path, program=None):
    kw = {} if program is None else {"program": program}
    proje, statik = _yapay(tmp_path, **kw)
    (proje / "src" / "p.c").write_text(_birim("k", "00004000", GOVDE_P), encoding="utf-8")
    return proje, statik


def test_urun_onsozune_baslik_yalniz_islec_cagiran_birime(tmp_path):
    proje, statik = _pcode_projesi(tmp_path)
    girdi = BR.girdi_oku(proje, statik)
    evren, on = BR.onsozler(girdi)
    for k, o in on.items():
        ham = B.birim_onsozu(girdi.birimler[k], evren)
        if k == "src/p.c":
            b = P.birim_basligi(ham.yazilmayan, B.NEDEN_PCODE)
            assert b.yazilan == ("CONCAT44", "LZCOUNT", "SUB168")
            assert b.yazilmayan == (("POPCOUNT", P.NEDEN_AILE),)
            assert o.metin == ham.metin + b.metin and o.metin.endswith(b.metin) and b.metin
            assert o.yazilmayan == ham.yazilmayan and o.bildirimler == ham.bildirimler
        else:
            assert o == ham


def test_int128_yoksa_genis_islec_yazilmaz(tmp_path):
    prog = {"processor": "ARM", "address_size": 32, "executable_format": "Executable and Linking Format (ELF)"}
    proje, statik = _pcode_projesi(tmp_path, program=prog)
    _, on = BR.onsozler(BR.girdi_oku(proje, statik))
    m = on["src/p.c"].metin
    assert "#define CONCAT44(" in m and "#define LZCOUNT(" in m and "SUB168" not in m


def test_k4p_kolu_urunle_bayt_esit_k4_kolu_baslıksiz(tmp_path):
    U = _betik()
    proje, statik = _pcode_projesi(tmp_path)
    g = U.Girdi("debian/cat", proje, statik)
    birimler = U.OO.birimleri_oku(proje)
    k4 = U.uret("K4", g, birimler)
    k4p = U.pcode_uret(k4, g)
    _, on = BR.onsozler(BR.girdi_oku(proje, statik))
    assert list(on) == list(k4p.onsozler)
    assert all(on[k].metin == k4p.onsozler[k].metin for k in on)
    assert BR.onsoz_kume_ozeti(on) == U.OO.onsoz_kume_ozeti(k4p.onsozler)
    assert [k for k in on if on[k].metin != k4.onsozler[k].metin] == ["src/p.c"]
    assert k4p.atlanmasiz == k4.atlanmasiz
    assert U.PCODE_KOLLARI == {"K4P": "K4", "K5P": "K5"} and U.PCODE_DONUSUM_TABAN_KOLU == "K4P"
    assert "K4P" not in U.OLCUM_KOLLARI and "K4P" not in U.ONSOZLU_KOLLAR and "K5P" in U.KOL_SECENEKLERI


def test_kayit_pcode_sayaci(tmp_path):
    proje, statik = _pcode_projesi(tmp_path)
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik))
    assert kayit["pcode_baslik"] == {"surum": P.BASLIK_SURUMU, "int128": True, "baslikli_birim": 1,
                                     "yazilan_islec": {"CONCAT44": 1, "LZCOUNT": 1, "SUB168": 1},
                                     "yazilmayan_islec": {P.NEDEN_AILE: 1}}
    assert "pcode_baslik.py" in kayit["modul_surumleri"]
    assert kayit["surum"] == BR.BIRIM_SURUMU == "gk-m1/2"


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_komutuyla_islecli_birim_derlenir(tmp_path):
    """Ürünün ``compile_commands.json`` komutu (``-c`` → ``-fsyntax-only``): yalnız ``POPCOUNT`` kalır."""
    proje, statik = _pcode_projesi(tmp_path)
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    komutlar = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))
    k = next(c for c in komutlar if c["file"] == "src/p.c")
    arg = [_CLANG if a == "clang" else ("-fsyntax-only" if a == "-c" else a) for a in k["arguments"]]
    d = subprocess.run(arg, cwd=k["directory"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    hatalar = [s for s in d.stderr.splitlines() if "error:" in s]
    assert hatalar and all("'POPCOUNT'" in s for s in hatalar), d.stderr
    GOVDE_P2 = GOVDE_P.replace(" + (unsigned long)POPCOUNT(a)", "")
    (proje / "src" / "p.c").write_text(_birim("k", "00004000", GOVDE_P2), encoding="utf-8")
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    d = subprocess.run(arg, cwd=k["directory"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode == 0, d.stderr
