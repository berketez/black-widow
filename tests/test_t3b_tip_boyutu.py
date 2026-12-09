"""T-3b kalem 2: ``_TYPE_SIZES["undefined"]`` projenin ``types.h``'siyle tutarlı (1 bayt).

Değeri okuyan iki yol (``_get_type_size`` ← ``_merge_parse_result``; ``_load_ghidra_types``)
kipin tablosunu (``tip_boyutlari``) kullanır: ``eski`` kipte eski 8 (bayt eşitlik), öbür
kiplerde 1. ``_same_width`` ve ``_offset_scale`` değeri okumaz (ilki kendi 1'ini kullanır, ikincisi
``undefined``'ı bayt adımlı kümede bulur); davranışları değişmez.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from karadul.config import Config
from karadul.reconstruction.c_type_recoverer import (
    TIP_ESLEME_KIPLERI,
    _TYPE_SIZES,
    CTypeRecoverer,
    _same_width,
    tip_boyutlari,
)


def _br(**alanlar):
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(**alanlar))


def test_tablo_types_h_ile_tutarli():
    # c_project_builder'ın types.h'si: typedef uint8_t undefined;
    assert _TYPE_SIZES["undefined"] == 1
    assert _TYPE_SIZES["undefined"] == _TYPE_SIZES["uint8_t"] == _TYPE_SIZES["undefined1"]


def test_eski_kip_eski_degeri_korur():
    t = tip_boyutlari("eski")
    assert t["undefined"] == 8
    assert {k: v for k, v in t.items() if k != "undefined"} == {
        k: v for k, v in _TYPE_SIZES.items() if k != "undefined"}


def test_ontanim_argumani_eski():
    assert tip_boyutlari()["undefined"] == 8


def test_eski_disi_kiplerde_1():
    for kip in TIP_ESLEME_KIPLERI:
        if kip != "eski":
            assert tip_boyutlari(kip) == _TYPE_SIZES
            assert tip_boyutlari(kip)["undefined"] == 1


def test_tablo_yeni_sozluk():
    for kip in TIP_ESLEME_KIPLERI:
        t = tip_boyutlari(kip)
        t["undefined"] = 99
        assert tip_boyutlari(kip)["undefined"] in (1, 8)
    assert _TYPE_SIZES["undefined"] == 1


def test_bilinmeyen_kip_hata():
    with pytest.raises(ValueError, match="tip_esleme"):
        tip_boyutlari("bozuk")


def test_get_type_size_tabloyu_kullanir():
    assert CTypeRecoverer._get_type_size("undefined", tip_boyutlari("eski")) == 8
    assert CTypeRecoverer._get_type_size("undefined", tip_boyutlari("genislik")) == 1
    assert CTypeRecoverer._get_type_size("undefined") == 1          # tablo verilmezse _TYPE_SIZES
    assert CTypeRecoverer._get_type_size("undefined *", tip_boyutlari("eski")) == 8
    assert CTypeRecoverer._get_type_size("uint16_t", tip_boyutlari("eski")) == 2
    assert CTypeRecoverer._get_type_size("bilinmeyen_tip", tip_boyutlari("genislik")) == 8


def test_same_width_degeri_okumaz():
    """``_same_width`` düz ``undefined``'ı her iki tarafta da 1 sayar (tablodan bağımsız)."""
    assert _same_width("undefined", "uint8_t") is True
    assert _same_width("undefined", "uint64_t") is False
    assert _same_width("undefined1", "undefined") is True
    assert _same_width("undefined8", "undefined") is False


def test_offset_scale_degeri_okumaz():
    """``undefined *`` tabanı bayt adımlı kümede (``_BYTE_POINTEES``): tabloya ulaşmadan 1."""
    assert CTypeRecoverer._offset_scale("undefined *") == 1
    assert CTypeRecoverer._offset_scale("uint8_t *") == 1
    assert CTypeRecoverer._offset_scale("uint16_t *") == 2


# Yapı kanıtı: *(undefined *)(param_1 + N) erişiminin alan boyu kipe göre.
def _erisimler(kip):
    r = CTypeRecoverer(_br(tip_esleme=kip))
    r._merge_parse_result({
        "field_accesses": [
            ("param_1", "0x10", "undefined *", "FUN_00100000", "  *(undefined *)(param_1 + 0x10) = 0;"),
            ("param_1", "0x18", "undefined *", "FUN_00100000", "  *(undefined *)(param_1 + 0x18) = 0;"),
            ("param_1", "0x18", "undefined2 *", "FUN_00100000", "  *(undefined2 *)(param_1 + 0x18) = 0;"),
        ],
        "declared_types": {"FUN_00100000": {"param_1": "uint8_t *"}},
        "vtable_entries": [], "switch_vars": {}, "compare_vars": {}, "case_comments": {},
        "string_context": {}, "type_usages": {},
    })
    return r._field_accesses[("FUN_00100000", "param_1")]


@pytest.mark.parametrize("kip,boy", [("eski", 8), ("genislik", 1)])
def test_merge_alan_boyu_kipe_gore(kip, boy):
    acc = _erisimler(kip)
    assert acc[0x10]["size"] == boy
    # 0x18: undefined (boy) ile undefined2 (2) aynı ofsette — iki kipte de farklı genişlik → çakışma
    assert acc[0x18].get("conflict") is True


def _ghidra_yapi(tmp_path, kip):
    p = tmp_path / f"gt_{kip}.json"
    p.write_text(json.dumps({"structures": [{
        "name": "S", "size": 16, "fields": [
            {"name": "a", "type": "undefined", "offset": 0, "size": 0},
            {"name": "b", "type": "undefined4", "offset": 4, "size": 0},
            {"name": "c", "type": "undefined", "offset": 8, "size": 1},
        ]}]}), encoding="utf-8")
    hatalar: list[str] = []
    structs, _ = CTypeRecoverer(_br(tip_esleme=kip))._load_ghidra_types(p, hatalar)
    assert not hatalar
    return {f.name: f.size for f in structs[0].fields}


def test_ghidra_yapi_uyesi_boyu_kipe_gore(tmp_path):
    assert _ghidra_yapi(tmp_path, "eski") == {"a": 8, "b": 4, "c": 1}
    assert _ghidra_yapi(tmp_path, "genislik") == {"a": 1, "b": 4, "c": 1}


def test_gercek_config_eski_degeri(tmp_path):
    hatalar: list[str] = []
    p = tmp_path / "gt.json"
    p.write_text(json.dumps({"structures": [{"name": "S", "size": 16, "fields": [
        {"name": "a", "type": "undefined", "offset": 0, "size": 0},
        {"name": "b", "type": "int", "offset": 8, "size": 4}]}]}), encoding="utf-8")
    structs, _ = CTypeRecoverer(Config())._load_ghidra_types(p, hatalar)
    assert structs[0].fields[0].size == 8
