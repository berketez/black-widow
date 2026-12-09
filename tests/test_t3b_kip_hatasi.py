"""T-3b kalem 1: ``tip_esleme_kipi`` bilinmeyen değerde hata verir (öbür bayraklar gibi).

Öncesi: bilinmeyen dizgi uyarıyla ``eski``ye düşüyordu (yazım hatası sessizce bugünkü
davranışı veriyordu). Sonrası: ``xtride_typer.tip_kapisi_kipi`` ile aynı sözleşme — alan yoksa
ya da dizgi değilse ``eski``; bilinmeyen dizgi ``ValueError``.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from karadul.config import Config
from karadul.reconstruction.c_type_recoverer import (
    TIP_ESLEME_KIPLERI,
    CTypeRecoverer,
    tip_esleme_kipi,
)
from karadul.reconstruction.xtride_typer import tip_kapisi_kipi


def _br(**alanlar):
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(**alanlar))


@pytest.mark.parametrize("deger", ["GENISLIK", "genişlik", "uint8", "", " eski", "eski "])
def test_bilinmeyen_dizgi_hata(deger):
    with pytest.raises(ValueError, match="binary_reconstruction.tip_esleme: bilinmeyen değer"):
        tip_esleme_kipi(_br(tip_esleme=deger))


def test_hata_mesaji_gecerli_kipleri_sayar():
    with pytest.raises(ValueError) as e:
        tip_esleme_kipi(_br(tip_esleme="bozuk"))
    for kip in TIP_ESLEME_KIPLERI:
        assert kip in str(e.value)


def test_gecerli_kipler_aynen_doner():
    for kip in TIP_ESLEME_KIPLERI:
        assert tip_esleme_kipi(_br(tip_esleme=kip)) == kip


def test_alan_yoksa_ya_da_dizgi_degilse_eski():
    """Yedek öntanım yolu (yamasız ağaç) ve sınama taklidi ayar."""
    assert tip_esleme_kipi(None) == "eski"
    assert tip_esleme_kipi(SimpleNamespace()) == "eski"
    assert tip_esleme_kipi(_br()) == "eski"
    assert tip_esleme_kipi(_br(tip_esleme=None)) == "eski"
    assert tip_esleme_kipi(_br(tip_esleme=3)) == "eski"
    assert tip_esleme_kipi(Mock()) == "eski"


def test_gercek_config_eski():
    assert tip_esleme_kipi(Config()) == "eski"


def test_tip_kapisi_ile_ayni_sozlesme():
    """İki bayrak aynı biçimde davranır: bilinmeyen dizgi hata, dizgi olmayan ``eski``."""
    for f, alan in ((tip_esleme_kipi, "tip_esleme"), (tip_kapisi_kipi, "tip_kapisi")):
        with pytest.raises(ValueError, match=f"binary_reconstruction.{alan}"):
            f(_br(**{alan: "bozuk"}))
        assert f(_br(**{alan: 7})) == "eski"
        assert f(Mock()) == "eski"


def test_recover_bilinmeyen_kipte_sessiz_gecmez(tmp_path):
    """Ürün yolu: yayılım adımı bilinmeyen kipte hata verir (eskiden ``eski`` ile sürüyordu)."""
    with pytest.raises(ValueError, match="tip_esleme"):
        CTypeRecoverer(_br(tip_esleme="genislk"))._propagate_types_v2({}, [], {})
