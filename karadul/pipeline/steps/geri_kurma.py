"""GeriKurmaStep — GK-M1: derleme birimini proje çıktısının ``geri_kurma/`` ağacına yazar.

Bayrak ``analysis.geri_kurma``: ``kapali`` (öntanım; adım hiçbir şey yazmaz, sayaç da yazmaz) |
``onsoz`` (birim başına önsöz + ``compile_commands.json`` + özet kayıt; ``gerikurma.birim``).
Kapalıyken adım Faz 3 listesine hiç girmez (``stages.py`` yaması); buradaki kapı ikinci emniyettir.

Adım derleyici ÇALIŞTIRMAZ (K-5 Berke'de): yalnız dosya yazar. Okunan çıktıya (``src/``,
``include/``, ad haritaları) dokunmaz.

Açık dönüşüm (``gerikurma.donusum``, ölçüm kolu K5) bu adımda YOK: derleyici tanısı ister. Bağlanırsa
yeri burasıdır: ``birim.yaz`` önsözleri yazdıktan sonra, tanı veren derleme ancak K-5 açılınca;
dönüşümlü metin ``src/``'ye değil ``geri_kurma/`` altında ayrı bir birim kopyasına yazılır ve
``compile_commands.json``'ın ``file`` alanı o kopyayı gösterir (ilke 4: okunan çıktı değişmez).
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
BAYRAK_DEGERLERI = (BAYRAK_KAPALI, BAYRAK_ONSOZ)


def bayrak(config: Any) -> str:
    """``analysis.geri_kurma``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    analysis = getattr(config, "analysis", None)
    deger = getattr(analysis, "geri_kurma", BAYRAK_KAPALI)
    if deger not in BAYRAK_DEGERLERI:
        raise ValueError(f"analysis.geri_kurma bilinmeyen değer: {deger!r} (izinli: {BAYRAK_DEGERLERI})")
    return deger


def acik_mi(config: Any) -> bool:
    return bayrak(config) != BAYRAK_KAPALI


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
    """Proje çıktısına derleme birimi (önsöz + derleme komutları + kayıt)."""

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
            statik = pc.workspace.get_stage_dir("static")
            girdi = birim.girdi_oku(Path(project_dir), Path(statik))
            kayit = birim.yaz(Path(project_dir), girdi)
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
        ctx.stats["timing_geri_kurma"] = round(time.monotonic() - t0, 1)
        logger.info("geri_kurma: %d birim (%s)", kayit["birim_sayisi"], kayit["kip"])
        return {"geri_kurma_dir": Path(project_dir) / birim.DIZIN}
