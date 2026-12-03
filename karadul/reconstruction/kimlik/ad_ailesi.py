"""PK-2 — kapıda kalan (ayrılamayan) fonksiyonlar için ad ailesi. Kaynak: ``scripts/arge/kimlik/ikiz.py``.

Yayılım bittiğinde eşlenmemiş q için aday listesi (puan, kütle, r) durur (``esleyici.Sonuc.adaylar``). Aile kuralı
(araştırma turunda htop'ta ayarlandı, ``AILE``'de donduruldu):
  - en iyi adayın puanı ≥ ``T_aile`` ve kütlesi ≥ ``kutle_aile`` olmalı (kanıtsız aile yok);
  - aile = puanı (en iyi − ``pencere``)'den büyük-eşit adaylar, en çok ``en_cok`` üye; daha fazlası varsa aile
    verilmez (çok geniş küme ad sayılmaz);
  - adlar başvurunun ``Fonksiyon.adlar``'ından; birden çok ad varsa ``_`` sınırındaki ortak önek / sonek etiketi.
Tek üyeli küme aile DEĞİLDİR: kaydı ``tek_aday`` alanıyla ayrılır (kapının karşılıklılık / marj yüzünden
reddettiği tek aday; güvenilmez — ``kimlik/BULGULAR.md`` §4).

Ölçülmüş kesinlik (``BULGULAR.md`` §3.6, §4): aynı sürüm GCC ↔ clang küme isabeti 0,941 [0,907–0,963]; aile ad
değil, en çok kanıt satırıdır (PK-4). Ürüne bağlı değildir.
"""

from __future__ import annotations

from dataclasses import dataclass

from karadul.reconstruction.kimlik.esleyici import Sonuc
from karadul.reconstruction.kimlik.olgu import IkiliOlgusu


@dataclass(frozen=True)
class AileParam:
    T_aile: float = 0.3
    kutle_aile: float = 0.5
    pencere: float = 0.2
    en_cok: int = 8


AILE = AileParam()


@dataclass(frozen=True)
class Aile:
    uyeler: tuple[int, ...]       # başvurudaki aday adresleri (puan sırasıyla)
    adlar: tuple[str, ...]        # üyelerin adları (sıralı, tekil)
    onek: str                     # birden çok ad varsa ortak önek etiketi, yoksa ""
    sonek: str                    # birden çok ad varsa ortak sonek etiketi, yoksa ""

    @property
    def boy(self) -> int:
        return len(self.uyeler)

    @property
    def tek_aday(self) -> bool:
        """Tek üyeli küme aile değildir."""
        return len(self.uyeler) == 1


def ortak_onek(adlar: list[str]) -> str:
    """``_`` ile ayrılmış belirteçlerde en uzun ortak önek; CamelCase öneki (``Sinif_``) de belirteçtir."""
    if not adlar:
        return ""
    parcalar = [a.split("_") for a in adlar]
    ortak = []
    for kol in zip(*parcalar):
        if all(k == kol[0] for k in kol):
            ortak.append(kol[0])
        else:
            break
    onek = "_".join(ortak)
    return onek if onek.strip("_") else ""


def ortak_sonek(adlar: list[str]) -> str:
    """``_`` sınırında en uzun ortak sonek (``Sinif_eylem`` ikizleri: ``*_delete``)."""
    ters = ortak_onek(["_".join(reversed(a.split("_"))) for a in adlar])
    return "_".join(reversed(ters.split("_"))) if ters else ""


def aileler(Q: IkiliOlgusu, R: IkiliOlgusu, sonuc: Sonuc, ap: AileParam = AILE) -> dict[int, Aile]:
    """Kapıda kalan her q için aday kümesi (``Aile``); kanıtsız ya da ``en_cok``'tan geniş küme verilmez."""
    out: dict[int, Aile] = {}
    for q, liste in sonuc.adaylar.items():
        if not liste:
            continue
        en_puan, en_kutle, _ = liste[0]
        if en_puan < ap.T_aile or en_kutle < ap.kutle_aile:
            continue
        uyeler = [r for puan, _m, r in liste if puan >= en_puan - ap.pencere]
        if len(uyeler) > ap.en_cok or len(uyeler) < 1:
            continue
        adlar = sorted({n for r in uyeler for n in R.fonk[r].adlar})
        if not adlar:
            continue
        cok = len(adlar) > 1
        out[q] = Aile(tuple(uyeler), tuple(adlar), ortak_onek(adlar) if cok else "",
                      ortak_sonek(adlar) if cok else "")
    return out
