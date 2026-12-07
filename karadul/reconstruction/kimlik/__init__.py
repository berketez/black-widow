"""KİMLİK hattı: bilinen bir başvuru derlemesine karşı fonksiyon kimliği (ad) kurtarma.

Modüller (``docs/arge/2026-11-19_mythos/kimlik/PLAN.md`` §2):
- ``yontem_kapisi`` (PK-1): var olan başvuru eşleyicilerinin (``BinaryDiffer``, ``ReferenceDiffer``)
  yöntemlerinden hangisinin ad yazabileceği — ölçülmüş kesinliğin Wilson alt sınırı ≥ ``AD_ESIGI``.
- PK-2 bu pakete ``olgu.py``, ``esleyici.py``, ``ad_ailesi.py`` ekler; PK-4 ``kanal.py``; PK-9 ``surum.py``.
"""

__all__ = ["ad_ailesi", "esleyici", "kanal", "olgu", "surum", "yontem_kapisi"]  # alt modüller (içe aktarılmaz)
