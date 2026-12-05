"""GK-V2 — saplama birimi (``geri_kurma/veri/eksik_islev.c``): derlenmeyen işlevler için zayıf tuzak.

Tasarım ``docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md`` §3.2 ("derlenmeyen işlevin
adresi: saplama birimi"); ön kayıt ``GK-V2_on_kayit.md`` §2.

Veri birimi (``veri_birimi.py``) işlev işaretçisi tablolarında henüz derlenmeyen işlevlerin adresini
taşır. Saplama birimi içe aktarım taslağı OLMAYAN her program işlevi için ZAYIF bir tanım yazar; gövde
``__builtin_trap()``. Küme derleme sonucuna bağlı değildir (A-50: ürün nesne derlemez): birimi derlenen
işlevin gerçek (güçlü) tanımı bağlamada zayıf olanın yerine geçer. Saplama "işlev var" demek DEĞİLDİR:
saplamada kalan işlev sayısı her raporda ayrı satırdır ("saplamalı").

C tarafında işlevin adı yazılmaz; simge ``__asm__`` etiketiyle verilir (Mach-O'da ``_`` öneki). Birim
önsöz almadığı için ``main``, derleyicinin yerleşik işlevleri ya da başka adlarla tip çakışması doğmaz.

İçe aktarım taslakları (``grup == "import_thunks"`` ya da ``yol_kaynagi == "taslak"``) saplama almaz ve
"bağlama dışı" işaretlenir (GK-H0 önerisi 3): yalnız taslak işlev taşıyan birim dosyaları listelenir;
derleme kayıtları silinmez.

Saf: süreç başlatmaz, dosya yazmaz, ikili okumaz.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from karadul.reconstruction.gerikurma import veri_birimi as VB

SAPLAMA_SURUMU = "gk-v2-saplama/1"
SAPLAMA_BASLIGI = ("/* Karadul saplama birimi (GK-V2): derlenmeyen işlevler için zayıf tuzak tanımları; "
                  "üretilmiştir, elle düzenlenmez. Bağlamada gerçek (güçlü) tanım zayıf olanın yerine geçer. */")
#: Saplamanın C tarafındaki adı (simge ``__asm__`` etiketiyle verilir).
C_ONEKI = "kx_"
#: İçe aktarım taslağı işaretleri (``function_index.json``; ÇA-B / GK-MÖ1 alanları).
TASLAK_GRUBU = "import_thunks"
TASLAK_KAYNAGI = "taslak"
#: Geçerli C belirteci (``veri_birimi.islev_adlari`` ile aynı denetim).
_C_BELIRTECI = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def taslak_mi(kayit: Mapping[str, Any]) -> bool:
    """``function_index.json`` kaydı içe aktarım taslağı mı."""
    return kayit.get("grup") == TASLAK_GRUBU or kayit.get("yol_kaynagi") == TASLAK_KAYNAGI


def islev_adi(kayit: Mapping[str, Any]) -> str:
    """Kaydın çıktıdaki C adı: ``ad``, yoksa ``birim`` (``veri_birimi.islev_adlari`` ile aynı kural)."""
    return str(kayit.get("ad") or kayit.get("birim") or "")


@dataclass(frozen=True)
class Saplama:
    adlar: tuple[str, ...]                 # saplama alan C adları (sıralı, tekil)
    baglama_disi: tuple[str, ...]          # yalnız taslak işlev taşıyan birim dosyaları (sıralı)
    sayaclar: Mapping[str, int]


def kume(function_index: Mapping[str, Any]) -> Saplama:
    """Saplama kümesi ve bağlama dışı birimler; ``function_index.json`` içeriğinden."""
    adlar: set[str] = set()
    taslak = gecersiz = kayit_sayisi = 0
    dosya_taslak: dict[str, bool] = {}       # dosya → yalnız taslak mı (şimdiye kadar)
    for f in function_index.get("fonksiyonlar", []) or []:
        if not isinstance(f, Mapping):
            continue
        kayit_sayisi += 1
        t = taslak_mi(f)
        dosya = f.get("dosya")
        if isinstance(dosya, str) and dosya:
            dosya_taslak[dosya] = dosya_taslak.get(dosya, True) and t
        if t:
            taslak += 1
            continue
        ad = islev_adi(f)
        if not _C_BELIRTECI.fullmatch(ad):
            gecersiz += 1
            continue
        adlar.add(ad)
    baglama_disi = tuple(sorted(d for d, yalniz in dosya_taslak.items() if yalniz))
    taslakli_dosya = {str(f.get("dosya")) for f in function_index.get("fonksiyonlar", []) or []
                      if isinstance(f, Mapping) and taslak_mi(f) and f.get("dosya")}
    sayaclar = {
        "islev_kaydi": kayit_sayisi,
        "taslak_islev": taslak,
        "gecersiz_ad": gecersiz,
        "saplama": len(adlar),
        "baglama_disi_birim": len(baglama_disi),
        "karisik_birim": len(taslakli_dosya - set(baglama_disi)),
    }
    return Saplama(tuple(sorted(adlar)), baglama_disi, sayaclar)


def kaynak(s: Saplama, bicim: str) -> str:
    """``eksik_islev.c``: her ad için zayıf tuzak tanımı. ``bicim``: ``"elf"`` / ``"macho"``; nesne
    dosyasındaki simge adı ``veri_birimi.c_adi_simge`` ile (Mach-O ``_`` öneki; tek tanım orada)."""
    satirlar = [SAPLAMA_BASLIGI]
    for i, ad in enumerate(s.adlar):
        sm = VB.c_adi_simge(ad, bicim)
        c = f"{C_ONEKI}{i}"
        satirlar.append(f'__attribute__((weak)) void {c}(void) __asm__("{sm}");')
        satirlar.append(f"void {c}(void) {{ __builtin_trap(); }}")
    return "\n".join(satirlar) + "\n"


def kayit(s: Saplama) -> dict:
    """``geri_kurma.json`` → ``"veri"."saplama"``."""
    return {"surum": SAPLAMA_SURUMU, **dict(s.sayaclar), "baglama_disi": list(s.baglama_disi)}
