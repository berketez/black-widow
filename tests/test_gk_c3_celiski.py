"""GK-C3: önsözün "çelişki" kuralı — Ghidra imzasındaki `undefined…` konumları bilgisiz.

Kural: ``docs/arge/2026-11-19_mythos/gerikurma/GK-C3_on_kayit.md`` §2. Girdiler yapay (elle
yazılmış birim metinleri ve döküm kayıtları); üçüncü taraf çıktı yok.
"""
from __future__ import annotations

import pytest

from karadul.reconstruction.gerikurma import bildirim as B

TIPLER = frozenset({
    "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "uint8_t", "uint16_t", "uint32_t",
    "uint64_t", "int64_t", "size_t", "ulong", "byte", "uint", "mytype", "struct foo",
})


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


def _ghidra(ad, adres, donus="undefined", parametreler=(), thunk=False):
    return {
        "name": ad, "address": adres, "return_type": donus, "is_thunk": thunk,
        "is_external": False, "param_count": len(parametreler),
        "parameters": [{"name": f"p{i}", "type": t, "ordinal": i} for i, t in enumerate(parametreler)],
    }


def _karar(baslik: str, donus: str, parametreler: tuple[str, ...], thunk: bool = False,
           tipler: frozenset[str] = TIPLER) -> B.IslevKarari:
    """`FUN_1000` tanımı (başlık verilir) ↔ aynı adresteki Ghidra kaydı; evrenin kararı."""
    birimler = {
        "src/a.c": _birim("FUN_1000", "00001000", baslik + "\n{\n  return 0;\n}"),
        "src/c.c": _birim("c", "00002000", "void c(void)\n{\n  FUN_1000();\n}"),
    }
    evren = B.evren_kur(birimler, [_ghidra("FUN_1000", "00001000", donus, parametreler, thunk)], [], tipler)
    return evren.islevler["FUN_1000"]


def _yazildi(k: B.IslevKarari) -> bool:
    return k.bildirim is not None and k.neden is None


# ---------------------------------------------------------------------------
# Evren düzeyi: hangi fark çelişki, hangisi değil
# ---------------------------------------------------------------------------
class TestBilgisizKonum:
    def test_isaretci_boy_esit_bilgisiz_bildirim_tanimdan(self):
        k = _karar("ulong FUN_1000(uint64_t *array,uint64_t *array_2)", "ulong", ("undefined8 *", "undefined8 *"))
        assert _yazildi(k)
        assert k.bildirim == "ulong FUN_1000(uint64_t *array,uint64_t *array_2);"
        assert k.kaynak == B.KAYNAK_TANIM
        assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOY, B.KONUM_BILGISIZ_BOY)

    def test_donus_boy_esit_bilgisiz(self):
        k = _karar("uint64_t FUN_1000(int a)", "undefined8", ("int",))
        assert _yazildi(k)
        assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOY,)

    @pytest.mark.parametrize("tanim,ghidra", [
        ("uint32_t", "undefined4"), ("byte", "undefined1"), ("uint16_t", "undefined2"),
        ("unsigned int", "undefined4"), ("long long", "undefined8"), ("char", "undefined1"),
    ])
    def test_boy_tablosu(self, tanim, ghidra):
        assert _yazildi(_karar(f"int FUN_1000({tanim} a)", "int", (ghidra,)))

    def test_ciplak_undefined_isaretci_boysuz(self):
        k = _karar("int FUN_1000(struct foo *p)", "int", ("undefined *",))
        assert _yazildi(k)
        assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOYSUZ,)

    def test_niteleyici_atilir(self):
        assert _yazildi(_karar("int FUN_1000(const uint64_t *p)", "int", ("undefined8 *",)))

    def test_bilgisiz_ve_esit_karisik(self):
        k = _karar("int FUN_1000(uint64_t a,int b)", "int", ("undefined8", "int"))
        assert _yazildi(k)
        assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOY,)


class TestCeliskiKalir:
    @pytest.mark.parametrize("baslik,donus,parametreler", [
        ("int FUN_1000(uint64_t a)", "int", ("undefined4",)),                   # boy farkı
        # S-2d E2: `long` / `ulong` / `size_t` ↔ `undefined8` artık bilgisiz (test_s2d_gk_c3_e.py).
        ("int FUN_1000(long a)", "int", ("undefined4",)),                       # boy çıkarılamaz (veri modeli)
        ("int FUN_1000(mytype a)", "int", ("undefined8",)),                     # tablo dışı typedef
        ("int FUN_1000(struct foo *a)", "int", ("undefined8 *",)),              # gösterilen boy bilinmiyor
        ("int FUN_1000(void *a)", "int", ("undefined8 *",)),                    # void gösterilen
        ("int FUN_1000(char **a)", "int", ("undefined8",)),                     # derinlik 2 (S-2d E1 yalnız 1)
        ("int FUN_1000(char *a)", "int", ("undefined4",)),                      # derinlik: E1 yalnız undefined8
        ("int FUN_1000(uint64_t a)", "int", ("undefined8 *",)),                 # derinlik: Ghidra işaretçi
        ("int FUN_1000(char **a)", "int", ("undefined *",)),                    # çıplak da derinlik ister
        ("int FUN_1000(uint64_t a,int b)", "int", ("undefined8",)),             # parametre sayısı
        ("int FUN_1000(uint64_t a)", "int", ("undefined8", "undefined8")),      # parametre sayısı
        ("void FUN_1000(int a)", "undefined", ("int",)),                        # void ↔ çıplak undefined
        ("void FUN_1000(int a)", "undefined8", ("int",)),                       # void ↔ undefinedN
        ("int FUN_1000(int a)", "void", ("int",)),                              # Ghidra void ↔ değer
        ("int FUN_1000(uint a)", "int", ("int",)),                              # iki taraf bilgili, farklı
        ("int FUN_1000(uint8_t a[16])", "int", ("undefined1",)),               # tanım dizi
        ("int FUN_1000(int (*f)(int))", "int", ("undefined8",)),                # işlev işaretçisi
    ])
    def test_celiski(self, baslik, donus, parametreler):
        k = _karar(baslik, donus, parametreler)
        assert k.neden == B.NEDEN_CELISKI and k.bildirim is None

    def test_ghidra_dizi_donus(self):
        assert B.konum_karsilastir("uint8_t [ 16 ]", "undefined1 [ 16 ]", True, TIPLER) == B.KONUM_DIZI

    def test_kipte_tanimsiz_ad_boy_cikarilamaz(self):
        # uint64_t kipte yoksa boyu çıkarılamaz (tip uydurulmaz).
        k = _karar("int FUN_1000(uint64_t a)", "int", ("undefined8",), tipler=TIPLER - {"uint64_t"})
        assert k.neden == B.NEDEN_CELISKI

    def test_ghidra_kayitlari_kendi_aralarinda_farkli(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "int FUN_1000(uint64_t a)\n{\n  return 0;\n}")
                       + _birim("FUN_1000", "00001100", "int FUN_1000(uint64_t a)\n{\n  return 0;\n}"),
        }
        ghidra = [_ghidra("FUN_1000", "00001000", "int", ("undefined8",)),
                  _ghidra("FUN_1000", "00001100", "int", ("uint64_t",))]
        evren = B.evren_kur(birimler, ghidra, [], TIPLER)
        assert evren.islevler["FUN_1000"].neden == B.NEDEN_CELISKI

    def test_iki_tanim_celiskisi_degismez(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "int FUN_1000(uint64_t a)\n{\n  return 0;\n}"),
            "src/b.c": _birim("FUN_1000", "00001000", "int FUN_1000(long a)\n{\n  return 0;\n}"),
        }
        evren = B.evren_kur(birimler, [_ghidra("FUN_1000", "00001000", "int", ("undefined8",))], [], TIPLER)
        assert evren.islevler["FUN_1000"].neden == B.NEDEN_CELISKI


class TestKaynakVeDegismeyenler:
    def test_taslak_bilgisizle_kaynak_tanim(self):
        k = _karar("uint64_t FUN_1000(int a)", "undefined8", ("int",), thunk=True)
        assert _yazildi(k)
        assert k.kaynak == B.KAYNAK_TANIM

    def test_taslak_birebir_kaynak_ghidra(self):
        k = _karar("uint64_t FUN_1000(int a)", "uint64_t", ("int",), thunk=True)
        assert _yazildi(k)
        assert k.kaynak == B.KAYNAK_GHIDRA
        assert k.bilgisiz_konumlar == ()

    def test_birebir_eslesmede_sayac_bos(self):
        k = _karar("uint64_t FUN_1000(int a)", "uint64_t", ("int",))
        assert _yazildi(k) and k.bilgisiz_konumlar == ()

    def test_bilgisiz_ghidra_imzasi_degismez(self):
        # Ghidra imzası bilgisizse (undefined, parametresiz) karşılaştırma hiç yapılmaz.
        k = _karar("long FUN_1000(char *a)", "undefined", ())
        assert _yazildi(k) and k.bilgisiz_konumlar == ()

    def test_tip_eksik_kuraldan_sonra(self):
        k = _karar("int FUN_1000(struct bar *a)", "int", ("undefined *",))
        assert k.neden == B.NEDEN_TIP_EKSIK
        assert k.bilgisiz_konumlar == (B.KONUM_BILGISIZ_BOYSUZ,)

    def test_onsozde_tanim_satiri_ghidra_tipi_alinmaz(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "ulong FUN_1000(uint64_t *array)\n{\n  return 0;\n}"),
            "src/c.c": _birim("c", "00002000", "void c(void)\n{\n  FUN_1000(0);\n}"),
        }
        evren = B.evren_kur(birimler, [_ghidra("FUN_1000", "00001000", "ulong", ("undefined8 *",))], [], TIPLER)
        o = B.birim_onsozu(birimler["src/c.c"], evren)
        satir = [b.satir for b in o.bildirimler if b.ad == "FUN_1000"]
        assert satir == ["ulong FUN_1000(uint64_t *array);"]
        assert "undefined8" not in o.metin


# ---------------------------------------------------------------------------
# Konum sınıfı (birim)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("t,g,donus,beklenen", [
    ("uint64_t *", "undefined8 *", False, B.KONUM_BILGISIZ_BOY),
    ("uint64_t", "undefined8", True, B.KONUM_BILGISIZ_BOY),
    ("uint32_t", "undefined8", False, B.KONUM_BOY_FARKI),
    ("long", "undefined8", False, B.KONUM_BILGISIZ_LP64),        # S-2d E2
    ("long", "undefined4", False, B.KONUM_BOY_BILINMIYOR),
    ("char *", "undefined8", False, B.KONUM_BILGISIZ_ISARETCI),  # S-2d E1
    ("char *", "undefined4", False, B.KONUM_DERINLIK_T),
    ("uint64_t", "undefined8 *", False, B.KONUM_DERINLIK_G),
    ("char *", "undefined *", False, B.KONUM_BILGISIZ_BOYSUZ),
    ("void", "undefined", True, B.KONUM_VOID_DEGER),
    ("void", "undefined", False, B.KONUM_BILGISIZ_BOYSUZ),
    ("int", "void", True, B.KONUM_VOID_DEGER),
    ("int", "uint", False, B.KONUM_BILGILI_FARK),
    ("uint8_t [ 16 ]", "undefined1", False, B.KONUM_DIZI),
    ("int (*)(int)", "undefined8", False, B.KONUM_ISLEV_ISARETCISI),
    ("int", "int", True, B.KONUM_ESIT),
])
def test_konum_karsilastir(t, g, donus, beklenen):
    assert B.konum_karsilastir(t, g, donus, TIPLER) == beklenen


def test_tip_boyu_veri_modeli_bagimsiz():
    assert B.tip_boyu("uint64_t", TIPLER) == 8
    assert B.tip_boyu("unsigned long long", TIPLER) == 8
    assert B.tip_boyu("int", TIPLER) == 4
    for ad in ("long", "ulong", "size_t", "unsigned long"):
        assert B.tip_boyu(ad, TIPLER) is None
    assert B.tip_boyu("uint64_t", frozenset()) is None


def test_imza_uyumu_parametre_sayisi_her_zaman_celiski():
    t = B.Imza(donus="int", parametreler=("uint64_t",), degisken=False)
    g = B.Imza(donus="int", parametreler=(), degisken=False)
    assert B.imza_uyumu(t, g, TIPLER) == (False, ())


def test_belirlenimci():
    a = _karar("ulong FUN_1000(uint64_t *array)", "ulong", ("undefined8 *",))
    b = _karar("ulong FUN_1000(uint64_t *array)", "ulong", ("undefined8 *",))
    assert a == b
