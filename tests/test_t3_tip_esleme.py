"""T-3: ``c_type_recoverer``'ın küresel ``undefined`` eşlemesinin kipi (``binary_reconstruction.tip_esleme``).

Tasarım ``docs/arge/2026-11-19_mythos/gerikurma/T-3_TASARIM.md``. Düz ``undefined`` Ghidra'da 1 bayttır;
``eski`` kip onu ``uint64_t`` yapar (genişlik 1 → 8), ``genislik`` kipi ``uint8_t`` yazar. Öntanım ``eski``;
alan ``config.py``'de yokken de (yama uygulanmamış ağaç) okuma ``eski``'ye düşer.
"""
from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from karadul.config import Config
from karadul.reconstruction import c_type_recoverer as C
from karadul.reconstruction.c_type_recoverer import (
    TIP_ESLEME_ESKI,
    TIP_ESLEME_GENISLIK,
    TIP_ESLEME_KIPLERI,
    _UNDEFINED_DEFAULTS,
    CTypeRecoverer,
    _apply_types_to_text,
    tip_eslemesi,
    tip_esleme_kipi,
)

LOGGER = "karadul.reconstruction.c_type_recoverer"

# Ghidra biçiminde küçük bir işlev: bellek erişimi, yerel işaretçi + adım, dönüşüm, öbür satırlar.
T3_ORNEK_ISLEV = (
    "undefined * FUN_00120040(long param_1,undefined8 param_2)\n"
    "\n"
    "{\n"
    "  undefined *puVar1;\n"
    "  undefined4 uVar2;\n"
    "  undefined1 bVar3;\n"
    "  \n"
    "  puVar1 = (undefined *)(param_1 + 8);\n"
    "  *(undefined *)(param_1 + 0x10) = 0;\n"
    "  bVar3 = *(undefined1 *)(puVar1 + 2);\n"
    '  puts("undefined *");\n'
    "  return puVar1 + 1;\n"
    "}\n"
)


def _br(**alanlar):
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(**alanlar))


# --------------------------------------------------------------------------- tip_eslemesi
def test_kipler_ve_ontanim():
    assert TIP_ESLEME_KIPLERI == ("eski", "genislik")
    assert TIP_ESLEME_ESKI == "eski"
    assert TIP_ESLEME_GENISLIK == "genislik"


def test_eski_kip_bugunku_eslemenin_aynisi():
    e = tip_eslemesi(TIP_ESLEME_ESKI)
    assert e == _UNDEFINED_DEFAULTS
    assert list(e.items()) == list(_UNDEFINED_DEFAULTS.items())   # sıra da aynı (bayt eşitlik)
    assert e["undefined"] == "uint64_t"


def test_ontanim_argumani_eski():
    assert tip_eslemesi() == _UNDEFINED_DEFAULTS


def test_genislik_kipi_yalniz_duz_undefined_satirini_degistirir():
    e = tip_eslemesi(TIP_ESLEME_GENISLIK)
    assert e["undefined"] == "uint8_t"
    assert {k: v for k, v in e.items() if k != "undefined"} == {
        k: v for k, v in _UNDEFINED_DEFAULTS.items() if k != "undefined"}
    assert set(e) == set(_UNDEFINED_DEFAULTS)


def test_eslemeler_yeni_sozluk_doner_kaynak_tablo_degismez():
    for kip in TIP_ESLEME_KIPLERI:
        e = tip_eslemesi(kip)
        e["undefined"] = "BOZUK"
        assert _UNDEFINED_DEFAULTS["undefined"] == "uint64_t"
        assert tip_eslemesi(kip)["undefined"] != "BOZUK"


def test_bilinmeyen_kip_hata():
    with pytest.raises(ValueError, match="tip_esleme"):
        tip_eslemesi("uint8")


# --------------------------------------------------------------------------- tip_esleme_kipi
def test_kip_okuyucu_alan_yoksa_eski():
    """Yedek öntanım yolu: yama uygulanmamış ayarda alan yok."""
    assert tip_esleme_kipi(SimpleNamespace(binary_reconstruction=SimpleNamespace())) == "eski"
    assert tip_esleme_kipi(SimpleNamespace()) == "eski"
    assert tip_esleme_kipi(None) == "eski"


def test_kip_okuyucu_gercek_config_eski():
    cfg = Config()
    assert tip_esleme_kipi(cfg) == "eski"
    # Alan ayarda varsa (yama uygulanmış ağaç) öntanımı da "eski" olmalı.
    if hasattr(cfg.binary_reconstruction, "tip_esleme"):
        assert cfg.binary_reconstruction.tip_esleme == "eski"


def test_kip_okuyucu_alani_okur():
    assert tip_esleme_kipi(_br(tip_esleme="genislik")) == "genislik"
    assert tip_esleme_kipi(_br(tip_esleme="eski")) == "eski"


def test_kip_okuyucu_gecersiz_degerde_eski_ve_uyari(caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert tip_esleme_kipi(_br(tip_esleme="GENISLIK")) == "eski"
    assert any("tip_esleme" in r.getMessage() for r in caplog.records)


# --------------------------------------------------------------------------- metin
def test_eski_kipte_metin_bugunkuyle_bayt_esit():
    once, _ = _apply_types_to_text(T3_ORNEK_ISLEV, dict(_UNDEFINED_DEFAULTS))
    sonra, _ = _apply_types_to_text(T3_ORNEK_ISLEV, tip_eslemesi("eski"))
    assert once == sonra
    assert "*(uint64_t *)(param_1 + 0x10) = 0;" in once
    assert "  uint64_t *puVar1;" in once


def test_genislik_kipinde_erisim_ve_bildirim_1_bayt():
    metin, geri = _apply_types_to_text(T3_ORNEK_ISLEV, tip_eslemesi("genislik"))
    assert geri is False
    assert "*(uint8_t *)(param_1 + 0x10) = 0;" in metin
    assert "  uint8_t *puVar1;" in metin
    assert "puVar1 = (uint8_t *)(param_1 + 8);" in metin
    assert metin.startswith("uint8_t * FUN_00120040(long param_1,uint64_t param_2)")
    # öbür satırlar eski eşlemeyle aynı
    assert "  int32_t uVar2;" in metin
    assert "  uint8_t bVar3;" in metin
    assert "*(uint8_t *)(puVar1 + 2)" in metin
    # dizgi değişmez
    assert 'puts("undefined *");' in metin
    assert "uint64_t" in metin           # undefined8 satırı değişmedi
    assert metin.count("uint64_t") == 1


def test_iki_kip_yalniz_duz_undefined_konumlarinda_ayrisir():
    eski, _ = _apply_types_to_text(T3_ORNEK_ISLEV, tip_eslemesi("eski"))
    yeni, _ = _apply_types_to_text(T3_ORNEK_ISLEV, tip_eslemesi("genislik"))
    assert eski.replace("uint64_t *", "uint8_t *").replace("(uint64_t *)", "(uint8_t *)") == yeni


# --------------------------------------------------------------------------- yayılım ve uçtan uca
def test_propagate_kipi_global_eslemeye_tasir():
    g, pf = CTypeRecoverer(_br(tip_esleme="genislik"))._propagate_types_v2({}, [], {})
    assert g == tip_eslemesi("genislik")
    assert pf == {}
    g2, _ = CTypeRecoverer(_br())._propagate_types_v2({}, [], {})
    assert g2 == _UNDEFINED_DEFAULTS
    g3, _ = CTypeRecoverer(Config())._propagate_types_v2({}, [], {})
    assert g3 == _UNDEFINED_DEFAULTS


def _recover(tmp_path, cfg, ad):
    dec = tmp_path / ad / "decompiled"
    dec.mkdir(parents=True)
    (dec / "FUN_00120040.c").write_text(T3_ORNEK_ISLEV, encoding="utf-8")
    fj = tmp_path / ad / "functions.json"
    fj.write_text(json.dumps({"functions": [
        {"name": "FUN_00120040", "address": "00120040", "size": 64,
         "parameters": [{"name": "param_1", "type": "long"}, {"name": "param_2", "type": "undefined8"}],
         "return_type": "undefined *"}]}), encoding="utf-8")
    out = tmp_path / ad / "typed"
    sonuc = CTypeRecoverer(cfg).recover(dec, fj, out)
    assert sonuc.success is True
    return (out / "FUN_00120040.c").read_text(encoding="utf-8"), sonuc


def test_recover_uctan_uca_genislik(tmp_path):
    cfg = Config()
    cfg.binary_reconstruction.tip_esleme = "genislik"   # alan yamasız ağaçta da atanabilir
    metin, sonuc = _recover(tmp_path, cfg, "g")
    assert "*(uint8_t *)(param_1 + 0x10) = 0;" in metin
    assert "uint8_t *puVar1;" in metin
    assert sonuc.type_replacements["undefined"] == "uint8_t"


def test_recover_uctan_uca_eski_bayt_esit(tmp_path):
    a, sa = _recover(tmp_path, Config(), "a")
    cfg = Config()
    cfg.binary_reconstruction.tip_esleme = "eski"
    b, sb = _recover(tmp_path, cfg, "b")
    assert a == b
    assert sa.type_replacements == sb.type_replacements == _UNDEFINED_DEFAULTS
    assert "*(uint64_t *)(param_1 + 0x10) = 0;" in a


def test_isci_kipi_argumanla_alir(tmp_path):
    """Süreç havuzu işçisi kipi ``replacements`` argümanıyla alır (öntanımların üstüne yazar)."""
    kaynak = tmp_path / "FUN_1.c"
    kaynak.write_text(T3_ORNEK_ISLEV, encoding="utf-8")
    hedef = tmp_path / "out" / "FUN_1.c"
    C._apply_types_worker(str(kaynak), str(hedef), {"undefined": "uint8_t"})
    metin = hedef.read_text(encoding="utf-8")
    assert "*(uint8_t *)(param_1 + 0x10) = 0;" in metin
    assert "  int32_t uVar2;" in metin    # öbür satırlar öntanımdan
