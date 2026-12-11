"""BLR (1): yapı çözücüsünde eş yerleşimli adaylar arasında belirlenimli seçim.

Keşif (BLR.md, kod değişmeden): aynı süreçte aynı problem art arda çözülünce Z3
eş adaylardan farklısını seçiyor (``cand_direct_a2_s8`` → ``a8_s8`` → ``a1_s8`` …);
havuzda hangi işçinin hangi bileşeni aldığı da seçimi değiştiriyor. Onarım: seçim
eş yerleşimin aile içindeki ilk adayına indirgenir (``kanonik_aday_indeksi``).
"""

from __future__ import annotations

import pytest

from karadul.computation.config import ComputationConfig
from karadul.computation.struct_recovery import (
    AliasingAnalyzer,
    MemoryAccess,
    StructCandidate,
    StructField,
    StructLayoutSolver,
)
from karadul.computation.struct_recovery.candidate_synthesizer import (
    CandidateSynthesizer,
    collect_accesses_per_family,
)
from karadul.computation.struct_recovery.solver import (
    _solve_component_in_worker,
    kanonik_aday_indeksi,
)

# Kararsız sınamanın girdisi: üç bağımsız aile, her biri iki 4 baytlık erişim.
_ERISIM = [MemoryAccess(v, o, 4) for v in "pqr" for o in (0, 4)]
_IPUCU = {"p": "T", "q": "U", "r": "V"}
_DEGISKEN = ["p", "q", "r"]
# Sentezleyicinin bu girdide ürettiği eş yerleşim kümesinin ilki (aday sırası a16, a8, a4, a2, a1).
_KANONIK = "cand_direct_a8_s8"
# Aynı süreçte art arda çözüm sayısı (keşifte 2. çözümde seçim değişti).
_YINELEME = 4


def _cfg(**kw) -> ComputationConfig:
    p = {"enable_computation_struct_recovery": True}
    p.update(kw)
    return ComputationConfig(**p)


def _adlar(sonuc) -> dict[str, str]:
    return {f: c.name for f, c in sorted(sonuc.assigned_structs.items())}


def _f(o: int, s: int, t: str | None = None) -> StructField:
    return StructField(offset=o, size=s, type_hint=t)


# ---------------------------------------------------------------------------
# Saf işlev
# ---------------------------------------------------------------------------

def test_kanonik_es_yerlesimin_ilkine_iner() -> None:
    adaylar = [
        StructCandidate("buyuk", 16, [_f(0, 4), _f(4, 4)]),
        StructCandidate("a8", 8, [_f(0, 4), _f(4, 4)]),
        StructCandidate("a2", 8, [_f(0, 4), _f(4, 4)]),
        StructCandidate("a1", 8, [_f(0, 4), _f(4, 4)]),
    ]
    idx = [0, 1, 2, 3]
    assert kanonik_aday_indeksi(adaylar, idx, 3) == 1
    assert kanonik_aday_indeksi(adaylar, idx, 2) == 1
    assert kanonik_aday_indeksi(adaylar, idx, 1) == 1
    # Boyu farklı aday kendine iner.
    assert kanonik_aday_indeksi(adaylar, idx, 0) == 0


def test_kanonik_alan_farki_es_sayilmaz() -> None:
    adaylar = [
        StructCandidate("x", 8, [_f(0, 4), _f(4, 4, "int32")]),
        StructCandidate("y", 8, [_f(0, 4), _f(4, 4)]),
        StructCandidate("z", 8, [_f(0, 8)]),
    ]
    idx = [0, 1, 2]
    # Tip ipucu farklı: eş değil.
    assert kanonik_aday_indeksi(adaylar, idx, 1) == 1
    # Alan listesi farklı: eş değil.
    assert kanonik_aday_indeksi(adaylar, idx, 2) == 2


def test_kanonik_yalniz_ailenin_adaylarina_bakar() -> None:
    adaylar = [
        StructCandidate("baska_aile", 8, [_f(0, 4), _f(4, 4)]),
        StructCandidate("a8", 8, [_f(0, 4), _f(4, 4)]),
        StructCandidate("a2", 8, [_f(0, 4), _f(4, 4)]),
    ]
    # Aile listesi [1, 2]: 0 numaralı (başka ailenin) eşi seçilmez.
    assert kanonik_aday_indeksi(adaylar, [1, 2], 2) == 1


def test_kanonik_secilen_listede_yoksa_kendisi() -> None:
    adaylar = [StructCandidate("a", 8, [_f(0, 8)]), StructCandidate("b", 4, [_f(0, 4)])]
    assert kanonik_aday_indeksi(adaylar, [], 1) == 1


# ---------------------------------------------------------------------------
# Çözücü: süreç içi geçmiş seçimi değiştirmez
# ---------------------------------------------------------------------------

def test_sirali_yol_ayni_surecte_belirlenimli() -> None:
    cfg = _cfg(enable_parallel_solve=False)
    cozucu = StructLayoutSolver(cfg)
    sonuclar = [
        _adlar(cozucu.solve_from_raw(accesses=_ERISIM, variables=_DEGISKEN, type_hints=_IPUCU))
        for _ in range(_YINELEME)
    ]
    sonuclar += [
        _adlar(StructLayoutSolver(cfg).solve_from_raw(
            accesses=_ERISIM, variables=_DEGISKEN, type_hints=_IPUCU))
        for _ in range(_YINELEME)
    ]
    assert all(s == sonuclar[0] for s in sonuclar)
    assert sonuclar[0] == {"T": _KANONIK, "U": _KANONIK, "V": _KANONIK}


def _bilesenler(cfg: ComputationConfig):
    an = AliasingAnalyzer()
    classes = an.build_classes(_DEGISKEN, [], _IPUCU)
    comps = an.find_connected_components(classes)
    pcc, pca, _ = an.partition_accesses_by_component(classes, comps, _ERISIM)
    syn = CandidateSynthesizer(cfg)
    adaylar = []
    for i in range(len(pcc)):
        v2f = {v: c.type_family for c in pcc[i] for v in c.variables}
        adaylar.append(syn.synthesize_per_family(collect_accesses_per_family(pca[i], v2f)))
    return pcc, pca, adaylar


def test_isci_govdesi_ayni_surecte_belirlenimli() -> None:
    """İşçi gövdesi aynı süreçte art arda: keşifte a2 → a8 → a1 → a8 idi."""
    cfg = _cfg(enable_parallel_solve=True)
    pcc, pca, adaylar = _bilesenler(cfg)
    secimler = []
    for _ in range(_YINELEME):
        for i in range(len(pcc)):
            r = _solve_component_in_worker(i, pca[i], pcc[i], adaylar[i], cfg, 60.0)
            assert r.status == "ok"
            secimler.extend(c.name for c in r.layout.assigned_structs.values())
    assert set(secimler) == {_KANONIK}


@pytest.mark.parametrize("isci", [1, 2, 3])
def test_paralel_ve_sirali_ayni_adi_secer(isci: int) -> None:
    r_par = StructLayoutSolver(
        _cfg(enable_parallel_solve=True, max_parallel_workers=isci),
    ).solve_parallel(accesses=_ERISIM, variables=_DEGISKEN, type_hints=_IPUCU)
    r_seq = StructLayoutSolver(_cfg(enable_parallel_solve=False)).solve_from_raw(
        accesses=_ERISIM, variables=_DEGISKEN, type_hints=_IPUCU,
    )
    assert _adlar(r_par) == _adlar(r_seq)
    assert r_par.confidence == pytest.approx(r_seq.confidence)
    assert len(r_par.unknown_accesses) == len(r_seq.unknown_accesses) == 0


def test_kanonik_secim_amaci_bozmaz() -> None:
    """Eş adaya inmek açıklanan erişimi değiştirmez (güven 1,0 kalır)."""
    r = StructLayoutSolver(_cfg(enable_parallel_solve=False)).solve_from_raw(
        accesses=_ERISIM, variables=_DEGISKEN, type_hints=_IPUCU,
    )
    assert r.confidence == pytest.approx(1.0)
    for aday in r.assigned_structs.values():
        assert aday.size == 8
        assert [(f.offset, f.size) for f in aday.fields] == [(0, 4), (4, 4)]
