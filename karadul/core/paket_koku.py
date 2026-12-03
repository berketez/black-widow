"""``karadul`` paketinin yüklendiği kök ve işçi süreçlerin aynı kökten yüklediğinin denetimi (P0).

Sorun (2026-12-02/03, iz sürücüyle kayda geçti): pyghidra ``launcher._setup_java`` JVM'i başlattıktan
sonra ``sys.path.remove(os.getcwd())`` yapar. Ürün cwd = kaynak ağacı ile başlatıldıysa ve ağacı
gösteren tek ``sys.path`` kaydı cwd'ye eşitse (betik başlatıcısı + ``PYTHONPATH`` = ağaç), Ghidra'dan
SONRA ``spawn`` ile açılan işçi süreçler ana sürecin eksik ``sys.path``'ini devralır ve ``karadul``'u
başka bir kökten (düzenlenebilir kurulumun bulucusu: ana depo) yükler. Ana süreç etkilenmez; işçide
koşan kod sessizce başka bir sürümle karışır.

Bu modül iki şey verir:

* ``sys_path_onar``: pyghidra başlatılmadan önceki ve sonraki ``sys.path``'ten, paketin kökünü gösteren
  kayıt başlatmayla silindiyse onu aynı konuma geri koymak için (konum, kayıt) çifti. Saf işlev; başka
  kayda dokunmaz, pyghidra'nın sildiği kayıt paketin kökü değilse hiçbir şey önermez.
* ``havuz_baslatici``: ``ProcessPoolExecutor``'a verilen ``initializer`` / ``initargs``. Ana sürecin
  kökü işçiye başlatıcı argümanıyla gider; işçi kendi yüklediği kökle karşılaştırır, farklıysa
  ``PaketKokuUyusmazligi`` ile durur (işçide hiçbir iş koşmaz). Var olan başlatıcı sarılır.

Ağır bağımlılığı yoktur; işçi süreçte de ilk içe aktarılan modüllerdendir.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Callable, Sequence

DENETLENEN_PAKET = "karadul"


class PaketKokuUyusmazligi(RuntimeError):
    """İşçi süreç paketi ana süreçten farklı bir kökten yükledi."""


def paket_koku(paket: str = DENETLENEN_PAKET) -> str | None:
    """Bu süreçte yüklü ``paket``'in kökü (paket dizininin üstü), gerçek yol; bilinmiyorsa None.

    Paket henüz yüklenmediyse içe aktarılır (yükleme yeri bu sürecin ``sys.path``'ine göre olur).
    """
    modul = sys.modules.get(paket)
    if modul is None:
        import importlib

        modul = importlib.import_module(paket)
    dosya = getattr(modul, "__file__", None)
    if not dosya:
        return None
    return os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(dosya))))


def _gosterdigi(kayit: Any, cwd: str) -> str | None:
    if not isinstance(kayit, str):
        return None
    return os.path.realpath(os.path.join(cwd, kayit) if kayit else cwd)


def sys_path_onar(once: Sequence[Any], sonra: Sequence[Any], kok: str | None,
                  cwd: str) -> tuple[int, str] | None:
    """Başlatmayla silinen paket kökü kaydı için ``(konum, kayıt)``; onarım gerekmiyorsa None.

    ``once`` / ``sonra``: başlatmadan önceki ve sonraki ``sys.path`` kopyaları; ``kok``: paketin kökü
    (``paket_koku``); ``cwd``: ``once`` alındığındaki çalışma dizini (göreli kayıtları çözmek için).

    Kurallar: ``once``'da kökü gösteren kayıt yoksa ya da ``sonra``'da hâlâ varsa None. Varsa ilk
    kayıt, ``once``'da kendisinden önce gelip ``sonra``'da da bulunan kayıt sayısı kadar ileriye
    (yani silinmeden önceki konumuna) geri konur. Başka kayıt eklenmez, çıkarılmaz.
    """
    if not kok:
        return None
    hedef = os.path.realpath(kok)
    if any(_gosterdigi(k, cwd) == hedef for k in sonra):
        return None
    for i, kayit in enumerate(once):
        if _gosterdigi(kayit, cwd) == hedef:
            kalan = list(sonra)
            konum = 0
            for onceki in once[:i]:
                if onceki in kalan:
                    kalan.remove(onceki)
                    konum += 1
            return min(konum, len(sonra)), kayit
    return None


def kok_denetle(beklenen: str | None, yuklenen: str | None, paket: str = DENETLENEN_PAKET) -> None:
    """İşçinin yüklediği kök ana sürecinkine eşit değilse ``PaketKokuUyusmazligi``.

    ``beklenen`` None ise (ana süreç kökü bilinmiyor) denetim yapılmaz.
    """
    if beklenen is None:
        return
    if yuklenen is None or os.path.realpath(yuklenen) != os.path.realpath(beklenen):
        raise PaketKokuUyusmazligi(
            f"işçi süreç (pid {os.getpid()}) '{paket}' paketini {yuklenen!r} kökünden yükledi; "
            f"ana süreç {beklenen!r} kökünden yüklemişti. İşçi başka bir sürümün kodunu "
            f"çalıştırırdı: havuz durduruldu (P0).")


def isci_baslat(beklenen_kok: str | None, asil: Callable[..., Any] | None = None,
                asil_arg: tuple = (), paket: str = DENETLENEN_PAKET) -> None:
    """``ProcessPoolExecutor`` başlatıcısı: önce kök denetimi, sonra (varsa) asıl başlatıcı."""
    kok_denetle(beklenen_kok, paket_koku(paket), paket)
    if asil is not None:
        asil(*asil_arg)


def havuz_baslatici(asil: Callable[..., Any] | None = None, asil_arg: Sequence[Any] = (),
                    paket: str = DENETLENEN_PAKET) -> dict[str, Any]:
    """``ProcessPoolExecutor(..., **havuz_baslatici(asil, asil_arg))`` için ``initializer`` / ``initargs``."""
    return {"initializer": isci_baslat,
            "initargs": (paket_koku(paket), asil, tuple(asil_arg), paket)}
