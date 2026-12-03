"""GK-G1: P-code işleç başlığının anlam sınaması.

Beklenen değerler bu dosyadaki BAĞIMSIZ Python başvuru gerçeklemesinden gelir (başlıktan türetilmez);
kaynak kurulu Ghidra 12.1.2 ``opbehavior.cc`` (``OpBehaviorPiece`` 753, ``OpBehaviorSubpiece`` 760,
``OpBehaviorIntZext`` 252, ``OpBehaviorIntSext`` 267, ``OpBehaviorIntCarry`` 324, ``OpBehaviorIntScarry`` 331,
``OpBehaviorIntSborrow`` 347, ``OpBehaviorLzcount`` 789) ve ``pcodedescription.html``. Başlık kendi C
sınama programımıza girer, ``clang`` ile derlenir ve ÇALIŞTIRILIR (hedef ikili değil); clang yoksa atlanır.
"""
from __future__ import annotations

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
