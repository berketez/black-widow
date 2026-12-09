"""T-3b kalem 3: ``tip_esleme = "genislik_isaret"`` — ``genislik`` + ``undefined4`` → ``uint32_t``.

Projenin ``types.h``'si ``typedef uint32_t undefined4;`` der; eski eşleme ``int32_t`` yazıyordu.
İşaret ayrı kip: ``eski`` ve ``genislik``in eşlemesi değişmez.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from karadul.config import Config
from karadul.reconstruction import c_type_recoverer as C
from karadul.reconstruction.c_type_recoverer import (
    TIP_ESLEME_GENISLIK_ISARET,
    TIP_ESLEME_KIPLERI,
    _UNDEFINED_DEFAULTS,
    CTypeRecoverer,
    _apply_types_to_text,
    tip_boyutlari,
    tip_esleme_kipi,
    tip_eslemesi,
)

ISLEV = (
    "undefined * FUN_00120040(long param_1,undefined4 param_2)\n"
    "\n"
    "{\n"
    "  undefined *puVar1;\n"
    "  undefined4 uVar2;\n"
    "  undefined8 uVar3;\n"
    "  \n"
    "  uVar2 = *(undefined4 *)(param_1 + 8);\n"
    "  *(undefined *)(param_1 + 0x10) = 0;\n"
    '  puts("undefined4");\n'
    "  return puVar1 + uVar2;\n"
    "}\n"
)


def _br(**alanlar):
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(**alanlar))


def test_kipler():
    assert TIP_ESLEME_GENISLIK_ISARET == "genislik_isaret"
    assert TIP_ESLEME_KIPLERI == ("eski", "genislik", "genislik_isaret")


def test_isaret_kipi_eslemesi():
    e = tip_eslemesi("genislik_isaret")
    assert e == {"undefined1": "uint8_t", "undefined2": "uint16_t", "undefined4": "uint32_t",
                 "undefined8": "uint64_t", "undefined": "uint8_t"}
    assert list(e) == list(_UNDEFINED_DEFAULTS)      # sıra aynı


def test_eski_ve_genislik_degismez():
    assert tip_eslemesi("eski") == _UNDEFINED_DEFAULTS
    assert tip_eslemesi("eski")["undefined4"] == "int32_t"
    g = tip_eslemesi("genislik")
    assert g["undefined4"] == "int32_t"
    assert g == {**_UNDEFINED_DEFAULTS, "undefined": "uint8_t"}


def test_isaret_kipi_genisligin_ust_kumesi():
    g, i = tip_eslemesi("genislik"), tip_eslemesi("genislik_isaret")
    assert {k: v for k, v in i.items() if k != "undefined4"} == {k: v for k, v in g.items() if k != "undefined4"}


def test_kip_okuyucu_ve_boy_tablosu():
    assert tip_esleme_kipi(_br(tip_esleme="genislik_isaret")) == "genislik_isaret"
    assert tip_boyutlari("genislik_isaret")["undefined"] == 1


def test_metin_isaret_kipi():
    metin, geri = _apply_types_to_text(ISLEV, tip_eslemesi("genislik_isaret"))
    assert geri is False
    assert metin.startswith("uint8_t * FUN_00120040(long param_1,uint32_t param_2)")
    assert "  uint32_t uVar2;" in metin
    assert "uVar2 = *(uint32_t *)(param_1 + 8);" in metin
    assert "*(uint8_t *)(param_1 + 0x10) = 0;" in metin
    assert "  uint64_t uVar3;" in metin
    assert 'puts("undefined4");' in metin
    assert "int32_t" not in metin.replace("uint32_t", "")


def test_iki_kip_yalniz_undefined4_konumlarinda_ayrisir():
    g, _ = _apply_types_to_text(ISLEV, tip_eslemesi("genislik"))
    i, _ = _apply_types_to_text(ISLEV, tip_eslemesi("genislik_isaret"))
    assert g.replace("int32_t", "uint32_t") == i
    assert g.count("int32_t") == 3


def test_propagate_ve_isci(tmp_path):
    g, pf = CTypeRecoverer(_br(tip_esleme="genislik_isaret"))._propagate_types_v2({}, [], {})
    assert g == tip_eslemesi("genislik_isaret") and pf == {}
    kaynak = tmp_path / "FUN_1.c"
    kaynak.write_text(ISLEV, encoding="utf-8")
    hedef = tmp_path / "out" / "FUN_1.c"
    C._apply_types_worker(str(kaynak), str(hedef), tip_eslemesi("genislik_isaret"))
    assert "  uint32_t uVar2;" in hedef.read_text(encoding="utf-8")


def test_recover_uctan_uca(tmp_path):
    dec = tmp_path / "decompiled"
    dec.mkdir()
    (dec / "FUN_00120040.c").write_text(ISLEV, encoding="utf-8")
    fj = tmp_path / "functions.json"
    fj.write_text(json.dumps({"functions": [
        {"name": "FUN_00120040", "address": "00120040", "size": 64,
         "parameters": [{"name": "param_1", "type": "long"}, {"name": "param_2", "type": "undefined4"}],
         "return_type": "undefined *"}]}), encoding="utf-8")
    cfg = Config()
    cfg.binary_reconstruction.tip_esleme = "genislik_isaret"
    out = tmp_path / "typed"
    sonuc = CTypeRecoverer(cfg).recover(dec, fj, out)
    assert sonuc.success is True
    metin = (out / "FUN_00120040.c").read_text(encoding="utf-8")
    assert "  uint32_t uVar2;" in metin
    assert "*(uint8_t *)(param_1 + 0x10) = 0;" in metin
    assert sonuc.type_replacements["undefined4"] == "uint32_t"
