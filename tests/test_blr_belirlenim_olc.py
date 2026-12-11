"""BLR (hüküm 4): ``scripts/arge/hiz/belirlenim_olc.py`` sınıflama ve karşılaştırma sınamaları."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_YOL = Path(__file__).resolve().parents[1] / "scripts" / "arge" / "hiz" / "belirlenim_olc.py"
_spec = importlib.util.spec_from_file_location("belirlenim_olc_blr", _YOL)
bo = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(bo)


# ---------------------------------------------------------------------------
# Saf yardımcılar
# ---------------------------------------------------------------------------

def test_gecici_ad_normal_numarayi_siler() -> None:
    a = "int iVar11;\n  iVar11 = local_28 + uVar3;"
    b = "int iVar12;\n  iVar12 = local_30 + uVar4;"
    assert a != b
    assert bo.gecici_ad_normal(a) == bo.gecici_ad_normal(b)
    # Ad dışı sözcük (``Variable11``) değişmez.
    assert bo.gecici_ad_normal("Variable11") == "Variable11"


def test_gecici_ad_esit_takas_ve_sira() -> None:
    """V-İ örneğinin biçimi: iki bağımsız atamanın sırası ve numarası birlikte değişiyor."""
    a = "  iVar11 = (int)local_180;\n  iVar12 = local_180._4_4_;\n  f(iVar10,iVar11,iVar12);"
    b = "  iVar11 = local_180._4_4_;\n  iVar12 = (int)local_180;\n  f(iVar10,iVar12,iVar11);"
    assert bo.gecici_ad_normal(a) != bo.gecici_ad_normal(b)
    assert bo.gecici_ad_esit(a, b)
    assert bo.sinifla("out/src/mem/FUN_1.c", [a.encode(), b.encode()]) == bo.SINIF_GECICI_AD
    # Geçici ad dışı içerik farkı eşit sayılmaz.
    assert not bo.gecici_ad_esit(a, a.replace("(int)", "(uint)"))


def test_kunye_normal_kok_zaman_sure() -> None:
    a = ('{"decompiled_dir": "/k/A/ws/workspaces/z/20261209_102844/static",'
         ' "duration_seconds": 37.87, "timing_c_naming_iter0": 13.8}\n'
         "> Date: 2026-12-09 10:31:48 UTC\n| static | PASS | 87.4s | x_duration_s=0.9 |")
    b = ('{"decompiled_dir": "/k/B/ws/workspaces/z/20261211_055020/static",'
         ' "duration_seconds": 47.22, "timing_c_naming_iter0": 14.3}\n'
         "> Date: 2026-12-11 05:53:41 UTC\n| static | PASS | 99.1s | x_duration_s=0.4056 |")
    assert bo.kunye_normal(a, ["/k/A"]) == bo.kunye_normal(b, ["/k/B"])
    # Süre olmayan sayı korunur.
    assert bo.kunye_normal('{"total": 10}') == '{"total": 10}'


def test_algoritma_izleri_yer_degistirmeyi_gorur() -> None:
    a = b"f1\n// @algorithm x\nf2\n"
    b = b"f1\nf2\n// @algorithm x\n"
    sol, sag = bo.farkli_satirlar(a, b)
    assert sol == sag == []
    assert bo.algoritma_izleri(a) != bo.algoritma_izleri(b)
    # Üste satır eklenmesi (kayma) izi değiştirmez.
    assert bo.algoritma_izleri(b"yeni\n" + a) == bo.algoritma_izleri(a)


def test_degisen_satirlar_konumlu() -> None:
    sol, sag = bo.degisen_satirlar(b"a\nb\nc\n", b"a\nx\nc\n")
    assert (sol, sag) == (["b"], ["x"])


# ---------------------------------------------------------------------------
# sinifla: öncelik sırası
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("goreli", "a", "b", "beklenen"), [
    ("out/README.md", b"x", b"y", bo.SINIF_KUNYE),
    ("ws/x/static/decompiled.json", b'{"duration_seconds": 1.5}', b'{"duration_seconds": 2.5}',
     bo.SINIF_KUNYE),
    ("ws/x/static/ghidra_output/bsim_matches.json", b'{"n": 1}', b'{"n": 2}', bo.SINIF_BSIM),
    ("ws/x/static/combined_results.json", b'{"bsim_matches": 561}', b'{"bsim_matches": 0}',
     bo.SINIF_BSIM),
    ("ws/x/static/ghidra_output/decompiled/f.c", b"int iVar11;", b"int iVar12;", bo.SINIF_GHIDRA),
    ("ws/x/reconstructed/algorithms.json", b"[1, 2]", b"[2, 1]", bo.SINIF_ALGORITMA),
    ("out/src/import_thunks/p1.c", b"f\n/* ALGORITHM: zlib */\ng\n", b"f\ng\n/* ALGORITHM: zlib */\n",
     bo.SINIF_ALGORITMA),
    ("out/src/mem/FUN_1.c", b"int iVar11;\niVar11 = 0;", b"int iVar12;\niVar12 = 0;",
     bo.SINIF_GECICI_AD),
    ("ws/x/reports/report.md", b"a\nb\n", b"b\na\n", bo.SINIF_SIRA),
    ("out/src/mem/FUN_1.c", b"return 0;", b"return 1;", bo.SINIF_DIGER),
])
def test_sinifla(goreli: str, a: bytes, b: bytes, beklenen: str) -> None:
    assert bo.sinifla(goreli, [a, b]) == beklenen


def test_sinifla_kunye_bsimden_once() -> None:
    """Yalnız süresi farklı BSim dosyası künyedir (BSim değil)."""
    assert bo.sinifla("ws/bsim_shadow.json", [b'{"ingest_s": 1.0}', b'{"ingest_s": 2.0}']) == \
        bo.SINIF_KUNYE


def test_sinifla_bsim_ghidradan_once() -> None:
    """``static/`` altında yalnız BSim satırı farklıysa sınıf BSim'dir (Ghidra değil)."""
    assert bo.sinifla("ws/static/ghidra_log.txt",
                      [b"BSim query: 561 esleme\nok", b"BSim query: 0 esleme\nok"]) == bo.SINIF_BSIM


# ---------------------------------------------------------------------------
# karsilastir: N kök
# ---------------------------------------------------------------------------

def _agac(kok: Path, dosyalar: dict[str, str]) -> Path:
    for g, icerik in dosyalar.items():
        p = kok / g
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(icerik)
    return kok


def test_karsilastir_cogunluk_ve_sayim(tmp_path: Path) -> None:
    ortak = {"out/src/a.c": "int a;\n", "ws/workspaces/z/{z}/reconstructed/algorithms.json": "[1, 2]"}
    kokler = []
    for i, (zaman, alg, c) in enumerate([
        ("20261211_000001", "[1, 2]", "int iVar1;"),
        ("20261211_000002", "[1, 2]", "int iVar1;"),
        ("20261211_000003", "[2, 1]", "int iVar2;"),
    ]):
        d = {k.format(z=zaman): v for k, v in ortak.items()}
        d[f"ws/workspaces/z/{zaman}/reconstructed/algorithms.json"] = alg
        d["out/src/b.c"] = c
        d["out/README.md"] = f"kök {i}"
        kokler.append(_agac(tmp_path / f"k{i}", d))
    ozet = bo.karsilastir(kokler)
    assert ozet["kosu_sayisi"] == 3
    assert ozet["farkli_dosya"] == 3
    assert ozet["sinif_sayim"][bo.SINIF_ALGORITMA] == 1
    assert ozet["sinif_sayim"][bo.SINIF_GECICI_AD] == 1
    assert ozet["sinif_sayim"][bo.SINIF_KUNYE] == 1
    assert ozet["kabule_giren_fark"] == 2
    alg = next(d for d in ozet["dosyalar"] if d["dosya"].endswith("algorithms.json"))
    # Oturum dizini genellenir; çoğunluk 0 ve 1, farklı koşu 2.
    assert "/*/" in alg["dosya"]
    assert alg["farkli_kosular"] == [2]


def test_karsilastir_yalniz_bazi_kosularda(tmp_path: Path) -> None:
    a = _agac(tmp_path / "a", {"x.c": "1", "y.c": "2"})
    b = _agac(tmp_path / "b", {"x.c": "1"})
    ozet = bo.karsilastir([a, b])
    assert ozet["farkli_dosya"] == 0
    assert ozet["yalniz_bazi_koslarda"] == [{"dosya": "y.c", "var": [True, False]}]


def test_main_karsilastir_json_md(tmp_path: Path) -> None:
    a = _agac(tmp_path / "a", {"r/algorithms.md": "a\nb\n"})
    b = _agac(tmp_path / "b", {"r/algorithms.md": "b\na\n"})
    j, m = tmp_path / "o.json", tmp_path / "o.md"
    assert bo.main(["karsilastir", "--kok", str(a), str(b), "--cikti", str(j), "--md", str(m)]) == 0
    veri = json.loads(j.read_text())
    assert veri["sinif_sayim"][bo.SINIF_ALGORITMA] == 1
    assert "| algoritma | 1 |" in m.read_text()


def test_main_tek_kok_reddedilir(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        bo.main(["karsilastir", "--kok", str(tmp_path), "--cikti", str(tmp_path / "o.json")])


def test_oynat_ic_ice_ve_var_olan_hedef_reddedilir(tmp_path: Path) -> None:
    kaynak = tmp_path / "ws" / "workspaces" / "z" / "20261211_000000"
    kaynak.mkdir(parents=True)
    with pytest.raises(SystemExit):
        bo.oynat(kaynak, kaynak / "hedef")
    with pytest.raises(SystemExit):
        bo.oynat(kaynak, tmp_path)
    var = tmp_path / "var"
    var.mkdir()
    with pytest.raises(SystemExit):
        bo.oynat(kaynak, var)


# ---------------------------------------------------------------------------
# s8_esitlik --gecici-ad-ayri (BLR sınıf 3; öntanım davranışı değişmez)
# ---------------------------------------------------------------------------

_S8_YOL = Path(__file__).resolve().parents[1] / "scripts" / "arge" / "hiz" / "s8_esitlik.py"
_s8_spec = importlib.util.spec_from_file_location("s8_esitlik_blr", _S8_YOL)
s8 = importlib.util.module_from_spec(_s8_spec)
assert _s8_spec.loader is not None
_s8_spec.loader.exec_module(s8)


def _s8_ikili(kok: Path, c: dict[str, str]) -> Path:
    st = kok / "ws" / "workspaces" / "z" / "20261211_000000" / "static"
    (st / "ghidra_output" / "decompiled").mkdir(parents=True)
    (st / "ghidra_status.json").write_text("{}")
    for ad, icerik in c.items():
        (st / "ghidra_output" / "decompiled" / ad).write_text(icerik)
    return kok


def test_s8_gecici_ad_ayri(tmp_path: Path) -> None:
    a = _s8_ikili(tmp_path / "a", {"f.c": "int iVar11;", "g.c": "return 0;", "h.c": "x"})
    b = _s8_ikili(tmp_path / "b", {"f.c": "int iVar12;", "g.c": "return 1;", "h.c": "x"})
    ham = s8.ikili_kiyasla(a, b)
    assert sorted(ham["c"]) == ["f.c", "g.c"]
    assert "c_gecici_ad" not in ham
    ayri = s8.ikili_kiyasla(a, b, gecici_ad_ayri=True)
    assert sorted(ayri["c"]) == ["g.c"]
    assert ayri["c_gecici_ad"] == ["f.c"]


def test_karsilastir_ek_normal_yol(tmp_path: Path) -> None:
    a = _agac(tmp_path / "a", {"r/s.json": '{"sigdb_path": "/agac/A/signatures.lmdb"}'})
    b = _agac(tmp_path / "b", {"r/s.json": '{"sigdb_path": "/agac/B/signatures.lmdb"}'})
    assert bo.karsilastir([a, b])["sinif_sayim"][bo.SINIF_DIGER] == 1
    ozet = bo.karsilastir([a, b], ["/agac/A", "/agac/B"])
    assert ozet["sinif_sayim"][bo.SINIF_KUNYE] == 1
    assert ozet["sinif_sayim"][bo.SINIF_DIGER] == 0


def test_ayar_uygula() -> None:
    class _B:
        x = False

    class _C:
        binary_reconstruction = _B()

    cfg = _C()
    out = bo.ayar_uygula(cfg, ["binary_reconstruction.x=true", "binary_reconstruction.y=abc"])
    assert cfg.binary_reconstruction.x is True
    assert cfg.binary_reconstruction.y == "abc"
    assert out == {"binary_reconstruction.x": True, "binary_reconstruction.y": "abc"}
    with pytest.raises(SystemExit):
        bo.ayar_uygula(cfg, ["eksik"])
