"""S-2d hüküm 5 (E): GK-C3'te Ghidra ``undefined8`` ↔ tanımda tek düzeyli işaretçi (E1) ya da 8 baytlık veri modeli
tipi (E2) bilgisizdir; bildirim tanımın başlığının kopyasıdır (işaretçi korunur).

Kural: ``docs/arge/2026-11-19_mythos/gerikurma/S-2d_on_kayit.md`` §6. Girdiler yapay (GK-C3 sınamalarının düzeni).
"""
from __future__ import annotations

import pytest

from karadul.reconstruction.gerikurma import bildirim as B

from tests.test_gk_c3_celiski import TIPLER, _karar, _yazildi


@pytest.mark.parametrize("t,g,donus,beklenen", [
    ("char *", "undefined8", False, B.KONUM_BILGISIZ_ISARETCI),
    ("struct foo *", "undefined8", False, B.KONUM_BILGISIZ_ISARETCI),
    ("void *", "undefined8", False, B.KONUM_BILGISIZ_ISARETCI),
    ("const char *", "undefined8", False, B.KONUM_BILGISIZ_ISARETCI),
    ("char *", "undefined8", True, B.KONUM_BILGISIZ_ISARETCI),          # dönüş de
    ("char **", "undefined8", False, B.KONUM_DERINLIK_T),               # yalnız tek düzey
    ("char **", "undefined8 *", False, B.KONUM_DERINLIK_T),             # Ghidra derinliği 1: E1 yalnız 0 → 1
    ("char *", "undefined4", False, B.KONUM_DERINLIK_T),                # yalnız undefined8
    ("char *", "undefined", False, B.KONUM_DERINLIK_T),                 # çıplak undefined değil
    ("uint64_t", "undefined8 *", False, B.KONUM_DERINLIK_G),            # Ghidra işaretçi ↔ tanım tamsayı: çelişki
    ("long", "undefined8", False, B.KONUM_BILGISIZ_LP64),
    ("unsigned long", "undefined8", False, B.KONUM_BILGISIZ_LP64),
    ("ulong", "undefined8", False, B.KONUM_BILGISIZ_LP64),
    ("size_t", "undefined8", False, B.KONUM_BILGISIZ_LP64),
    ("long", "undefined8", True, B.KONUM_BILGISIZ_LP64),
    ("long", "undefined4", False, B.KONUM_BOY_BILINMIYOR),              # yalnız undefined8
    ("long *", "undefined8 *", False, B.KONUM_BOY_BILINMIYOR),          # E2 yalnız derinlik 0
    ("mytype", "undefined8", False, B.KONUM_BOY_BILINMIYOR),            # tablo dışı typedef
    ("int (*)(int)", "undefined8", False, B.KONUM_ISLEV_ISARETCISI),    # işlev işaretçisi çelişki kalır
])
def test_konum_e(t, g, donus, beklenen):
    assert B.konum_karsilastir(t, g, donus, TIPLER) == beklenen


def test_e_siniflari_bilgisiz():
    assert {B.KONUM_BILGISIZ_ISARETCI, B.KONUM_BILGISIZ_LP64} <= B.BILGISIZ_KONUMLAR
    assert B.KONUM_DERINLIK_T not in B.BILGISIZ_KONUMLAR and B.KONUM_DERINLIK_G not in B.BILGISIZ_KONUMLAR
    assert B.E2_TEMEL_TIPLER >= {"long", "unsigned long", "ulong", "size_t", "ssize_t"}


def test_p_a_daraltilan_bildirimi_tanimdan_isaretci_korunur():
    """P-a'nın yansız `undefined8`'i ↔ tanımın `char *`'ı: bildirim yazılır, kaynağı tanım (işaretçi)."""
    k = _karar("uint64_t FUN_1000(char *s,long n)", "undefined8", ("undefined8", "undefined8"))
    assert _yazildi(k)
    assert k.bildirim == "uint64_t FUN_1000(char *s,long n);"
    assert k.kaynak == B.KAYNAK_TANIM
    assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOY, B.KONUM_BILGISIZ_ISARETCI, B.KONUM_BILGISIZ_LP64)


def test_e_disinda_bir_konum_varsa_celiski():
    k = _karar("int FUN_1000(char *s,char **v)", "int", ("undefined8", "undefined8"))
    assert k.neden == B.NEDEN_CELISKI and k.bildirim is None


def test_e_parametre_sayisi_farki_celiski():
    k = _karar("int FUN_1000(char *s)", "int", ("undefined8", "undefined8"))
    assert k.neden == B.NEDEN_CELISKI
