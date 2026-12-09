"""PK-4d hüküm 1 — eski başvuru eşleyicileri (``BinaryDiffer``, ``ReferenceDiffer``) hash tohumundan bağımsız.

Sorun (PK-3, "urun-yolu"): aynı girdide ``PYTHONHASHSEED`` 0 ile 1 farklı eşleşme sayısı veriyordu
(tmux ← Mac tmux: ``BinaryDiffer`` 328 / 175 ↔ 328 / 174, ``ReferenceDiffer`` 359 / 770 ↔ 366 / 763).
Kaynak: eşleşmemiş adres KÜMELERİNİN yinelemesi (``compare`` / ``match_direct``'teki kalan işlev listeleri,
``_strategy_call_pattern``'in adres kümeleri). Eşitlikte "ilk gelen" seçilen stratejilerde (boyut + parametre,
çağrı deseni, CFG benzerliği) bu sıra hangi hedefin seçildiğini belirliyordu.

Onarım: kalan işlevler ve adres kümeleri adrese göre (sayı; okunamazsa dizgi) sıralı yinelenir. Eşleşme mantığı
aynı: eşitlikte artık en küçük adresli aday seçilir.

Sınama: aynı girdi alt süreçte birkaç farklı ``PYTHONHASHSEED`` ile koşulur, çıktılar bayt eşit olmalı. Girdi
eşitlik içerir (aynı boyutta 24 hedef), yani küme sırası çıktıya sızarsa tohumlar ayrışır.

Mutasyon koruması: ``scripts/measurement/mutation_specs_pk4d.json``.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.analyzers import bindiff as BD
from karadul.analyzers.bindiff import BinaryDiffer
from karadul.reconstruction.reference_differ import ReferenceDiffer

KOK = Path(__file__).resolve().parents[1]
TOHUMLAR = ("0", "1", "2", "3", "7", "11")

# Alt süreçte koşan betik: eşitlikli girdiyi kurar, iki eşleyicinin eşleşmelerini JSON olarak basar.
_BETIK = r"""
import json, sys
from karadul.analyzers.bindiff import BinaryDiffer
from karadul.reconstruction.reference_differ import ReferenceDiffer

N = 24
def fn(addr, name, size=128, params=2, conv="__stdcall"):
    return {"address": addr, "name": name, "size": size, "param_count": params,
            "return_type": "int", "calling_convention": conv, "is_thunk": False}

# BinaryDiffer: tek başvuru işlevi, aynı boyut / parametreli N hedef (CFG parmak izi farklı: çağrı kuralı)
ref = {"functions": [fn("0x1000", "ref_tek")]}
hedef = {"functions": [fn(f"0x{0x40000 + 0x40 * i:x}", f"FUN_{0x40000 + 0x40 * i:08x}", conv="__cdecl")
                       for i in range(N)]}
# Çağrı deseni: iki çapalı komşu (CFG parmak izi tekil) + N eşit aday
r_cg = {"nodes": {}}
t_cg = {"nodes": {}}
# İki başvuru işlevi aynı en iyi hedefe eşit puanla aday (açgözlü seçimde başvuru sırası belirleyici)
ref_cp = {"functions": [fn("0x2000", "capa_a", size=300, conv="x"), fn("0x2100", "capa_b", size=301, conv="x"),
                        fn("0x2200", "ortadaki", size=40, conv="y"), fn("0x2300", "ortadaki2", size=40, conv="y")]
                       + [fn(f"0x{0x3000 + 0x40 * i:x}", f"ek_{i}", size=40, conv="y") for i in range(N)]}
hedef_cp = {"functions": [fn("0x9000", "FUN_00009000", size=300, conv="x"),
                          fn("0x9100", "FUN_00009100", size=301, conv="x")]
            + [fn(f"0x{0xa000 + 0x40 * i:x}", f"FUN_{0xa000 + 0x40 * i:08x}", size=40, conv="z")
               for i in range(N)]}
for r in ["0x2200", "0x2300"] + [f"0x{0x3000 + 0x40 * i:x}" for i in range(N)]:
    r_cg["nodes"][r] = {"callees": [{"address": "0x2000"}, {"address": "0x2100"}], "callers": []}
for i in range(N):
    t_cg["nodes"][f"0x{0xa000 + 0x40 * i:x}"] = {
        "callees": [{"address": "0x9000"}, {"address": "0x9100"}], "callers": []}

bd = BinaryDiffer()
s1 = bd.compare(reference=ref, target=hedef)
s2 = bd.compare(reference=ref_cp, target=hedef_cp, ref_call_graph=r_cg, target_call_graph=t_cg)

# ReferenceDiffer: CFG benzerliği eşit N hedef (aynı blok yapısı)
blok = {"blocks": [{"start_address": "a", "size": 16}, {"start_address": "b", "size": 16},
                   {"start_address": "c", "size": 16}],
        "edges": [{"from_block": "a", "to_block": "b"}, {"from_block": "b", "to_block": "c"}]}
r_cfg = {"functions": [dict(blok, address="0x1000")]}
t_cfg = {"functions": [dict(blok, address=f["address"]) for f in hedef["functions"]]}
rd = ReferenceDiffer(min_confidence=0.5)
s3 = rd.match_direct(ref_functions={"functions": [fn("0x1000", "ref_tek", size=40)]},
                     target_functions={"functions": [dict(f, size=40) for f in hedef["functions"]]},
                     ref_cfg=r_cfg, target_cfg=t_cfg)
cikti = {
    "bindiff_boyut": [(m.ref_address, m.target_address, m.method, m.confidence) for m in s1.matches],
    "bindiff_cagri": [(m.ref_address, m.target_address, m.method, m.confidence) for m in s2.matches],
    "bindiff_ad": sorted(bd.transfer_names_with_confidence(s2).items()),
    "refdiffer": [(m.ref_address, m.target_address, m.method, m.confidence) for m in s3.matches],
    "refdiffer_ad": sorted(s3.naming_map.items()),
}
sys.stdout.write(json.dumps(cikti, sort_keys=True))
"""


def _kos(tohum: str) -> dict:
    env = dict(os.environ, PYTHONHASHSEED=tohum, PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=str(KOK) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    p = subprocess.run([sys.executable, "-c", _BETIK], cwd=str(KOK), env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout)


@pytest.fixture(scope="module")
def ciktilar() -> dict[str, dict]:
    return {t: _kos(t) for t in TOHUMLAR}


def test_alt_surec_worktree_kodunu_yukler():
    env = dict(os.environ, PYTHONPATH=str(KOK))
    p = subprocess.run([sys.executable, "-c", "import karadul; print(karadul.__file__)"], cwd=str(KOK),
                       env=env, capture_output=True, text=True, timeout=60)
    assert Path(p.stdout.strip()).resolve().is_relative_to(KOK)


def test_eslesme_var(ciktilar):
    c = ciktilar[TOHUMLAR[0]]
    # Girdi gerçekten eşitlikli yolları çalıştırıyor (boş çıktı tohum farkını gizlerdi)
    assert [m[2] for m in c["bindiff_boyut"]] == ["size_params"]
    assert "call_pattern" in [m[2] for m in c["bindiff_cagri"]]
    assert [m[2] for m in c["refdiffer"]] == ["cfg_similarity"]


@pytest.mark.parametrize("alan", ["bindiff_boyut", "bindiff_cagri", "bindiff_ad", "refdiffer", "refdiffer_ad"])
def test_tohumdan_bagimsiz(ciktilar, alan):
    degerler = {json.dumps(c[alan]) for c in ciktilar.values()}
    assert len(degerler) == 1, f"{alan}: {len(degerler)} farklı çıktı ({len(TOHUMLAR)} tohum)"


def test_esitlikte_en_kucuk_adres(ciktilar):
    c = ciktilar[TOHUMLAR[0]]
    assert c["bindiff_boyut"][0][1] == "0x40000"
    assert c["refdiffer"][0][1] == "0x40000"
    cp = [m for m in c["bindiff_cagri"] if m[2] == "call_pattern"]
    # N + 2 başvuru işlevi, N hedef: hepsi aynı en iyi hedefe (en küçük adres) aday; açgözlü seçimde en küçük
    # adresli başvuru kazanır, öbürleri o hedef kullanıldığı için düşer
    assert [(m[0], m[1]) for m in cp] == [("0x2200", "0xa000")]


def test_adres_anahtari():
    k = BD._addr_key
    assert sorted(["0x100", "0x20", "0xff"], key=k) == ["0x20", "0xff", "0x100"]
    assert sorted(["00401000", "0x401", "EXTERNAL:1"], key=k) == ["0x401", "00401000", "EXTERNAL:1"]
    assert k(None)[0] == 1


def test_ayni_surecte_girdi_sirasindan_bagimsiz():
    """Kalan işlevler adrese göre sıralandığı için girdi listesinin sırası seçimi değiştirmez."""
    def fn(addr):
        return {"address": addr, "name": f"FUN_{addr}", "size": 128, "param_count": 2,
                "return_type": "int", "calling_convention": "__cdecl", "is_thunk": False}
    ref = {"functions": [dict(fn("0x1000"), name="ref_tek", calling_convention="__stdcall")]}
    hedefler = [fn(f"0x{0x5000 + 0x10 * i:x}") for i in range(10)]
    a = BinaryDiffer().compare(reference=ref, target={"functions": hedefler})
    b = BinaryDiffer().compare(reference=ref, target={"functions": list(reversed(hedefler))})
    assert [(m.target_address, m.method) for m in a.matches] == [(m.target_address, m.method) for m in b.matches]
    assert a.matches[0].target_address == "0x5000"


def test_refdiffer_girdi_sirasindan_bagimsiz():
    blok = {"blocks": [{"start_address": "a", "size": 16}, {"start_address": "b", "size": 16},
                       {"start_address": "c", "size": 16}], "edges": []}

    def fn(addr):
        return {"address": addr, "name": f"FUN_{addr}", "size": 40, "param_count": 1, "return_type": "int"}
    hedefler = [fn(f"0x{0x7000 + 0x10 * i:x}") for i in range(10)]
    t_cfg = {"functions": [dict(blok, address=f["address"]) for f in hedefler]}
    r_cfg = {"functions": [dict(blok, address="0x10")]}
    ref = {"functions": [dict(fn("0x10"), name="ref_tek")]}
    rd = ReferenceDiffer(min_confidence=0.5)
    a = rd.match_direct(ref_functions=ref, target_functions={"functions": hedefler}, ref_cfg=r_cfg, target_cfg=t_cfg)
    b = rd.match_direct(ref_functions=ref, target_functions={"functions": list(reversed(hedefler))},
                        ref_cfg=r_cfg, target_cfg=t_cfg)
    assert [m.target_address for m in a.matches] == [m.target_address for m in b.matches] == ["0x7000"]
