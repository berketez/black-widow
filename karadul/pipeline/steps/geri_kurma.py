"""GeriKurmaStep — GK-M1: derleme birimini proje çıktısının ``geri_kurma/`` ağacına yazar.

Bayrak ``analysis.geri_kurma``: ``kapali`` (öntanım; adım hiçbir şey yazmaz, sayaç da yazmaz) |
``onsoz`` (birim başına önsöz + ``compile_commands.json`` + özet kayıt; ``gerikurma.birim``) |
``donusum`` (GK-M2: ``onsoz`` + tamsayı ↔ işaretçi açık dönüşümü, ``gerikurma.donusum``).
Kapalıyken adım Faz 3 listesine hiç girmez (``stages.py``); buradaki kapı ikinci emniyettir.

``kapali`` ve ``onsoz`` kipinde adım derleyici ÇALIŞTIRMAZ: yalnız dosya yazar. ``donusum`` kipinde
(A-50 madde 1, K-5) ``birim.yaz`` önsözleri yazdıktan sonra her birimi ürünün kendi derleme
komutuyla ``clang -fsyntax-only`` ile tanı için derler (sınırlar ``birim.clang_kos``'ta); dönüşümlü
metin ``src/``'ye değil ``geri_kurma/birim/`` altına ayrı birim kopyası olarak yazılır ve
``compile_commands.json``'ın ``file`` alanı o kopyayı gösterir (ilke 4: okunan çıktı değişmez).
Derleyici ``tools.clang`` ayarından (yoksa ``clang``) ``shutil.which`` ile bulunur; bulunamazsa
dönüşüm "atlandı: derleyici yok" (hata değil; önsöz yine yazılır). Okunan çıktıya (``src/``,
``include/``, ad haritaları) hiçbir kipte dokunmaz.
"""
from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from karadul.pipeline.context import StepContext
from karadul.pipeline.registry import Step, register_step

logger = logging.getLogger(__name__)

BAYRAK_KAPALI = "kapali"
BAYRAK_ONSOZ = "onsoz"
BAYRAK_DONUSUM = "donusum"
BAYRAK_DEGERLERI = (BAYRAK_KAPALI, BAYRAK_ONSOZ, BAYRAK_DONUSUM)


def bayrak(config: Any) -> str:
    """``analysis.geri_kurma``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    analysis = getattr(config, "analysis", None)
    deger = getattr(analysis, "geri_kurma", BAYRAK_KAPALI)
    if deger not in BAYRAK_DEGERLERI:
        raise ValueError(f"analysis.geri_kurma bilinmeyen değer: {deger!r} (izinli: {BAYRAK_DEGERLERI})")
    return deger


def acik_mi(config: Any) -> bool:
    return bayrak(config) != BAYRAK_KAPALI


def derleyici_ayari(config: Any) -> Any:
    """``tools.clang`` (yama ``GKM2__config.py``); alan yoksa None (``clang``, ``shutil.which``)."""
    return getattr(getattr(config, "tools", None), "clang", None)


@register_step(
    name="geri_kurma",
    requires=[
        "project_dir",
    ],
    produces=[
        "geri_kurma_dir",
    ],
    parallelizable_with=[],
)
class GeriKurmaStep(Step):
    """Proje çıktısına derleme birimi (önsöz + derleme komutları + kayıt; kip ``donusum``: + dönüşüm)."""

    def run(self, ctx: StepContext) -> dict[str, Any]:
        pc = ctx.pipeline_context
        if not acik_mi(pc.config):
            return {"geri_kurma_dir": None}
        project_dir = ctx.artifacts.get("project_dir")
        if project_dir is None:
            ctx.stats["geri_kurma_status"] = "atlandi"
            ctx.stats["geri_kurma_status_reason"] = "proje kurulmadı (project_dir yok)"
            return {"geri_kurma_dir": None}

        from karadul.reconstruction.gerikurma import birim

        t0 = time.monotonic()
        try:
            ayar = None
            if bayrak(pc.config) == BAYRAK_DONUSUM:
                ayar = birim.DonusumAyari(derleyici=birim.derleyici_bul(derleyici_ayari(pc.config)))
            statik = pc.workspace.get_stage_dir("static")
            girdi = birim.girdi_oku(Path(project_dir), Path(statik))
            kayit = birim.yaz(Path(project_dir), girdi, ayar)
        except Exception as exc:  # adım hattı durdurmaz; neden kayda geçer
            logger.warning("geri_kurma: %s", exc)
            ctx.errors.append(f"geri_kurma: {type(exc).__name__}: {exc}")
            ctx.stats["geri_kurma_status"] = "hata"
            ctx.stats["geri_kurma_status_reason"] = f"{type(exc).__name__}: {exc}"
            ctx.stats["timing_geri_kurma"] = round(time.monotonic() - t0, 1)
            return {"geri_kurma_dir": None}
        ctx.stats["geri_kurma_status"] = "calisti"
        ctx.stats["geri_kurma_kip"] = kayit["kip"]
        ctx.stats["geri_kurma_veri_dokumu"] = kayit["veri_dokumu"]
        ctx.stats["geri_kurma_birim"] = kayit["birim_sayisi"]
        if "donusum" in kayit:
            d = kayit["donusum"]
            ctx.stats["geri_kurma_donusum"] = d["durum"]
            if d["durum"] == birim.DURUM_CALISTI:
                ctx.stats["geri_kurma_donusum_birim"] = d["etiketli_dosya"]
                ctx.stats["geri_kurma_donusum_toplam"] = d["donusum_toplam"]
                ctx.stats["geri_kurma_donusum_atlanan"] = sum(d["atlanan"].values())
            else:
                logger.info("geri_kurma: dönüşüm %s", d["durum"])
        ctx.stats["timing_geri_kurma"] = round(time.monotonic() - t0, 1)
        logger.info("geri_kurma: %d birim (%s)", kayit["birim_sayisi"], kayit["kip"])
        return {"geri_kurma_dir": Path(project_dir) / birim.DIZIN}
