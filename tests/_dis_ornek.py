"""Depo dışındaki gerçek test örneklerinin tek kökü (TS-1, 2026-12-02).

Depo herkese açık: üçüncü taraf ikili, üçüncü taraf programın Ghidra çıktısı ve
çıkarılmış uygulama paketi depoya girmez. Bu örneklere bakan testler onları koşu
köklerinden (``~/karadul_olcum/runs/…``; temizlikte silinir) değil, kalıcı bir
kökten okur: ``~/karadul_olcum/test_ornekleri/<paket>/…``.

- Kök ``KARADUL_TEST_ORNEKLERI`` ortam değişkeniyle değiştirilir.
- Kök sıfırdan ``scripts/measurement/test_ornekleri_kur.sh`` ile kurulur; her
  örneğin kaynağı ve üretim komutu orada yazılı.
- Örnek yoksa test atlanır; atlama iletisi aranan yolu ve kurma betiğini gösterir
  (``yok_iletisi``), böylece atlama sessiz kalmaz.
"""
from __future__ import annotations

import os
from pathlib import Path

ORTAM_DEGISKENI = "KARADUL_TEST_ORNEKLERI"
VARSAYILAN_KOK = Path.home() / "karadul_olcum" / "test_ornekleri"
KUR_BETIGI = "scripts/measurement/test_ornekleri_kur.sh"


def kok() -> Path:
    """Kalıcı örnek kökü (ortam değişkeni varsa o)."""
    deger = os.environ.get(ORTAM_DEGISKENI, "").strip()
    return Path(deger).expanduser() if deger else VARSAYILAN_KOK


def ornek(*parcalar: str) -> Path:
    """Kökün altındaki örnek yolu: ``ornek("p02", "pozitif")``."""
    return kok().joinpath(*parcalar)


def yok_iletisi(ne: str, yol: Path) -> str:
    """Örnek yoksa atlama iletisi: ne eksik, nerede aranıyor, nasıl kurulur."""
    return f"{ne} yok: {yol} (kurmak için: bash {KUR_BETIGI}; kök {ORTAM_DEGISKENI} ile değişir)"


if __name__ == "__main__":  # kabuk betikleri kökü buradan okur (tek tanım)
    import sys

    print(ornek(*sys.argv[1:]))
