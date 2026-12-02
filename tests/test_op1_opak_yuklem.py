"""OP-1: opak yüklem kuralı yalnız koşulun tamamını kapsayan, belirteç bütün ve
tipi belli eşleşmede yorum yazar.

Olumsuz örnekler S8'in (main 82595172) yanlış eşleşme sınıflarından alındı
(``docs/arge/2026-11-23_dalga1/OP-1.md`` sıra 1): tanımlayıcı ortası, alt ifade,
dizin / deref, toplama / kaydırma sağ işleneni; ayrıca NaN tipi ve işaretli bölme.
"""

from __future__ import annotations

import pytest

from karadul.deobfuscators.opaque_predicate import (
    OpaquePredicateDetector,
    _butun_kosul,
    _ust_duzey_bol,
    _ust_duzey_dusuk_oncelik,
)


def _satir(kosul: str, anahtar: str = "if") -> str:
    return "  %s (%s) {" % (anahtar, kosul)


def _tek(kosul: str, anahtar: str = "if"):
    det = OpaquePredicateDetector()
    return det.detect_in_code(_satir(kosul, anahtar))


# ---------------------------------------------------------------- olumlu ---

OLUMLU = [
    # (koşul, always_true, kalıp)
    ("iVar1 * (iVar1 + 1) % 2 == 0", True, "consecutive_product_even"),
    ("(uVar2 | 1) != 0", True, "or_one_nonzero"),
    ("(uVar1 & 1) == (uVar1 & 1)", True, "self_compare"),
    ("(uVar1 ^ uVar3) == (uVar1 ^ uVar3)", True, "self_compare"),
    ("iVar1 == iVar1", True, "self_equality"),
    ("pcVar2 == pcVar2", True, "self_equality"),
    ("uStack_18 == uStack_18", True, "self_equality"),
    ("0x10 == 0x10", True, "self_equality"),
    ("2 * (uVar3 / 2) <= uVar3", True, "int_division_property"),
    ("2 * (7 / 2) <= 7", True, "int_division_property"),
    ("true || iVar1 == 0", True, "true_or"),
    ("iVar2 < 3 || true || iVar1 == 0", True, "true_or"),
    ("iVar1 * (iVar1 + 1) % 2 != 0", False, "consecutive_product_odd"),
    ("iVar1 != iVar1", False, "self_inequality"),
    ("lVar10 != lVar10", False, "self_inequality"),
    ("false && iVar1 == 0", False, "false_and"),
    ("iVar1 == 0 && false && iVar2 == 1", False, "false_and"),
    ("0 == 1", False, "different_constants"),
    ("1 == 10", False, "different_constants"),
    ("010 == 10", False, "different_constants"),  # sekizlik 8 != 10
]


@pytest.mark.parametrize("kosul,always_true,kalip", OLUMLU)
def test_olumlu_gercek_opak_yuklem_iddia_edilir(kosul, always_true, kalip):
    r = _tek(kosul)
    assert r.total_found == 1, (kosul, r.matches, r.candidates)
    m = r.matches[0]
    assert (m.always_true, m.pattern_name) == (always_true, kalip)
    assert r.total_candidates == 0


@pytest.mark.parametrize("kosul", ["(iVar1 != iVar1)", "((0 == 1))", " ( false && x ) "])
def test_olumlu_dis_ayraclar_soyulur(kosul):
    assert _tek(kosul).total_found == 1


def test_olumlu_while_kosulu():
    assert _tek("iVar1 != iVar1", "while").total_found == 1


def test_olumlu_constant_self_compare_kalibi_tek_basina():
    # ``1 == 1`` listede önce gelen self_equality'ye düşer (değişmeyen sıra);
    # kalıbın kendisi koşulun tamamında iddia eder, alt ifadede etmez.
    det = OpaquePredicateDetector()
    kalip = [p for p in det.ALWAYS_TRUE_PATTERNS if p[1] == "constant_self_compare"]
    assert det._hukum("1 == 1", kalip) == ("constant_self_compare", True, "")
    assert det._hukum("x - 1 == 1", kalip) is None
    assert det._hukum("param_1 == 1", kalip) is None


def test_olumlu_yorum_metni_degismedi():
    code = _satir("iVar1 != iVar1") + "\n  return;\n  }"
    out, r = OpaquePredicateDetector().eliminate_in_code(code)
    assert "/* OPAQUE_PRED: always-false (self_inequality) — DEAD CODE */" in out
    code = _satir("iVar1 == iVar1")
    out, _ = OpaquePredicateDetector().eliminate_in_code(code)
    assert out.endswith("  /* OPAQUE_PRED: always-true (self_equality) — simplified */")


# --------------------------------------------------------------- olumsuz ---

OLUMSUZ = [
    # tanımlayıcı ortası (S8: 516 + 667): adın son rakamı = sağdaki sabit
    "DAT_00222a00 != 0",
    "DAT_00221dc0 != 0",
    "lVar10 != 0",
    "iVar2 != 2",
    "uVar7 != 7",
    "*param_1 != 1",
    "param_1 == 1",
    "iVar1 == 1",
    "lVar20 == 0",
    "(uint)local_1c0 == 0",
    "bVar10 != 0 || uVar22 == 2",
    # tam belirteç ama alt ifade (S8: 12 + 24)
    "uVar2 - 1 == 1",
    "param_3 >> 1 == 1",
    "iVar8 + 1 == 0",
    "iVar1 + -1 == 0",
    "bVar2 >> 4 == 2",
    "uVar1 >> 7 == 0",
    "(uVar4 >> 7 == 0) && (param_1[1] == 0)",
    # dizin / deref / alan
    "*param_2 != param_2[1]",
    "*plVar15 == plVar15[2]",
    "*piVar6 == piVar6[-6]",
    "p->x == x",
    "a.x != x",
    "x == x->next",
    "f(x) == f",
    # koşulun yalnız parçası: a != a || b ölü değil
    "(iVar1 != iVar1) || (iVar2 == 0)",
    "iVar1 != iVar1 || iVar2 == 0",
    "(iVar1 == iVar1) && (iVar2 == 0)",
    "0 == 1 || iVar1 == 0",
    "iVar1 == 0 && 1 == 1 && x",
    # kalıp başına sınır / öncelik
    "ax * (x + 1) % 2 == 0",
    "y + x * (x + 1) % 2 == 0",
    "f(x | 1) != 0",
    "y & (x | 1) != 0",
    "(x | 1) != 01",
    "(x | 1) != 0x10",
    "g(x & 1) == (x & 1)",
    "(x & 1) == (x & 1) + 1",
    "12 * (uVar1 / 2) <= uVar1",
    "2 * (uVar1 / 2) <= uVar12",
    "a && true || b",
    "!true || x",
    "x == true || y",
    "true || x ? a : b",
    "a || false && b",
    "false && b || a",
    "!false && x",
    "x = false && y",
    "01 == 1",
    "1 == 1.5",
    "-1 == 1",
    "x - 1 == 1",
    "true || x, y",
    # kalıp eklenmez: sabit zincirin SON işleneniyse eski kalıp da eşleşmiyordu
    "iVar1 == 0 || true",
    "iVar1 == 0 && false",
    # kesik koşul (dengesiz ayraç): hüküm yok
    "(iVar1 != iVar1",
    "true || x) && (y",
]


@pytest.mark.parametrize("kosul", OLUMSUZ)
def test_olumsuz_yanlis_eslesme_yorum_yazmaz(kosul):
    det = OpaquePredicateDetector()
    code = _satir(kosul) + "\n  return;\n  }"
    out, r = det.eliminate_in_code(code)
    assert r.total_found == 0, (kosul, r.matches)
    assert r.total_candidates == 0, (kosul, r.candidates)
    assert out == code


# ----------------------------------------------------------- aday (tip) ---

ADAY = [
    ("dVar1 != dVar1", "self_inequality", "tip_bilinmiyor_nan"),
    ("fVar2 == fVar2", "self_equality", "tip_bilinmiyor_nan"),
    ("param_1 != param_1", "self_inequality", "tip_bilinmiyor_nan"),
    ("DAT_00222a00 == DAT_00222a00", "self_equality", "tip_bilinmiyor_nan"),
    ("2 * (iVar1 / 2) <= iVar1", "int_division_property", "isaret_bilinmiyor"),
    ("2 * (param_1 / 2) <= param_1", "int_division_property", "isaret_bilinmiyor"),
]


@pytest.mark.parametrize("kosul,kalip,neden", ADAY)
def test_aday_tip_bilinmiyorsa_yorum_yok_sayac_var(kosul, kalip, neden):
    code = _satir(kosul)
    out, r = OpaquePredicateDetector().eliminate_in_code(code)
    assert out == code
    assert r.total_found == 0 and r.total_eliminated == 0
    assert r.total_candidates == 1
    c = r.candidates[0]
    assert (c.pattern_name, c.reason, c.can_simplify) == (kalip, neden, False)


# ------------------------------------- kalıp kendi başına belirteç bütün ---

# Kalıplar ``search`` ile kullanılsa bile tanımlayıcı / sayı / alan / dizin
# parçasından eşleşmez (koşulun tamamı kuralına ek savunma).
KALIP_PARCA_ORNEKLERI = [
    ("self_inequality", "DAT_00222a00 != 0"),
    ("self_inequality", "*param_2 != param_2[1]"),
    ("self_inequality", "a.x != x"),
    ("self_equality", "param_1 == 1"),
    ("self_equality", "p->x == x"),
    ("self_equality", "x == x->next"),
    ("self_equality", "f == f(1)"),
    ("constant_self_compare", "x_1 == 1"),
    ("constant_self_compare", "a.1 == 1"),
    ("different_constants", "0x10 == 1"),
    ("different_constants", "a.4 == 2"),
    ("consecutive_product_even", "ax * (x + 1) % 2 == 0"),
    ("consecutive_product_odd", "ax * (x + 1) % 2 != 0"),
    ("or_one_nonzero", "f(x | 1) != 0"),
    ("or_one_nonzero", "(x | 1) != 0x10"),
    ("self_compare", "g(x & 1) == (x & 1)"),
    ("self_compare", "(x & 1) == (x & 1)[0]"),
    ("int_division_property", "12 * (uVar1 / 2) <= uVar1"),
    ("int_division_property", "2 * (uVar1 / 2) <= uVar12"),
    ("true_or", "is_true || x"),
    ("false_and", "s.false && x"),
]


@pytest.mark.parametrize("kalip,metin", KALIP_PARCA_ORNEKLERI)
def test_kalip_arama_ile_de_parca_eslesmez(kalip, metin):
    det = OpaquePredicateDetector()
    desen = {ad: p for p, ad in det.ALWAYS_TRUE_PATTERNS + det.ALWAYS_FALSE_PATTERNS}[kalip]
    assert desen.search(metin) is None, (kalip, metin, desen.search(metin))


# -------------------------------------------------------- yardımcılar ------

def test_butun_kosul_dis_ayrac_ve_denge():
    assert _butun_kosul("(a) && (b)") == "(a) && (b)"
    assert _butun_kosul("((a && b))") == "a && b"
    assert _butun_kosul("(a") is None
    assert _butun_kosul("a)") is None
    assert _butun_kosul('strcmp(s, ")") == 0') == 'strcmp(s, ")") == 0'


@pytest.mark.parametrize("metin,beklenen", [
    ("x = y", True), ("x <<= 1", True), ("x += 1", True), ("a ? b : c", True),
    ("a, b", True), ("x == y", False), ("x != y", False), ("x <= y", False),
    ("x >= y", False), ("f(a, b) == c", False), ("(x = y) && z", False),
])
def test_ust_duzey_dusuk_oncelik(metin, beklenen):
    # Atama dalı geçerli C'de zincir hükmünü tek başına değiştirmez (atama
    # zincirin ilk işlenenine yapışır); sözleşmesi burada sınanır.
    assert _ust_duzey_dusuk_oncelik(metin) is beklenen


def test_ust_duzey_bol_ayrac_ici_bolmez():
    assert _ust_duzey_bol("a || (b || c) || d", "||") == ["a", "(b || c)", "d"]
    assert _ust_duzey_bol("a & b && c", "&&") == ["a & b", "c"]


def test_dizin_tarama_aday_sayilir(tmp_path):
    (tmp_path / "a.c").write_text(_satir("dVar1 != dVar1") + "\n" + _satir("iVar1 != iVar1"))
    r = OpaquePredicateDetector().detect_in_directory(tmp_path)
    assert r.total_found == 1
