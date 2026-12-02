"""Step tanimlamalari — bu paket import edilince decorator'lar registry'e kayit olur.

Import sirasi onemli degil (registry global), ama okunurlugu icin
orijinal pipeline'in calistigi sirada listelendi.
"""

from __future__ import annotations

# Her modul kendi @register_step dekorator'unu calistirarak _REGISTRY'ye
# eklenir. F401 (import edilmis ama kullanilmiyor) kasitli — yan etki icin.
from karadul.pipeline.steps import (  # noqa: F401
    binary_prep,
    ghidra_metadata,
    bsim_match,
    byte_pattern,
    pcode_cfg_analysis,
    algorithm_id,
    parallel_algo_eng,
    confidence_filter,
    assembly_analysis,
    feedback_loop,
    struct_recovery,
    inline_detection,
    semantic_naming,
    flow_simplify,
    comment_generation,
    capa_annotation,
    engineering_annotation,
    project_build,
    geri_kurma,
    engineering_analysis,
    deep_tracing,
    finalize,
    # v1.10.0 M4 entegrasyon: computation paketleri
    cfg_iso_match,
    computation_struct_recovery,
    computation_fusion,
    # v1.13 Dalga 1: anti-debug + packer fingerprint
    anti_debug,
    packer_fingerprint,
    # v1.15 Dalga 1: TRex struct recovery (Ghidra IL bekler, graceful skip)
    trex_struct_recovery,
    # v1.15 Dalga 1: PDB symbol/type kurtarma (PE only, llvm-pdbutil)
    pdb_symbol_recovery,
    # v1.15 Dalga 1: Binary Ninja experimental (lisanssiz graceful skip)
    binaryninja_analysis,
    # P-ÜV6a: üst veri üreticileri (P-ÜV1 / P-ÜV2; bayrak kapalıyken iş yapmaz)
    go_metadata_recovery,
    objc_metadata_recovery,
    # P-ÜV6b: Swift tip üst verisi ve C++ RTTI üreticileri (P-ÜV3 / P-ÜV4; bayrak kapalıyken iş yapmaz)
    rtti_recovery,
    swift_metadata_recovery,
    # B7 (2026-05-13): TRex/PDB/BN JSON tuketici
    type_recovery_consumer,
    # Plan v2.2 N1 adım 3: KS-1 kesin çapaları (bayrak kapalıyken iş yapmaz)
    kesin_anchors,
)

__all__ = [
    "algorithm_id",
    "anti_debug",
    "assembly_analysis",
    "binary_prep",
    "bsim_match",
    "byte_pattern",
    "capa_annotation",
    "cfg_iso_match",
    "comment_generation",
    "computation_fusion",
    "computation_struct_recovery",
    "confidence_filter",
    "deep_tracing",
    "engineering_analysis",
    "engineering_annotation",
    "feedback_loop",
    "finalize",
    "flow_simplify",
    "ghidra_metadata",
    "go_metadata_recovery",
    "inline_detection",
    "kesin_anchors",
    "objc_metadata_recovery",
    "packer_fingerprint",
    "parallel_algo_eng",
    "pcode_cfg_analysis",
    "project_build",
    "geri_kurma",
    "binaryninja_analysis",
    "pdb_symbol_recovery",
    "rtti_recovery",
    "semantic_naming",
    "struct_recovery",
    "swift_metadata_recovery",
    "trex_struct_recovery",
]
