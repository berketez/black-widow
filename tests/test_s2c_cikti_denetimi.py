"""S-2c hüküm 8: ``stack_chk_olc.py`` çıktı kökü girdi kökünün içindeyken sıfır dışı çıkış (2) verir.

Süreç düzeyinde (gerçek komut satırı) ve ``main()`` düzeyinde sınanır; ileti stderr'dedir.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

DEPO = Path(__file__).resolve().parent.parent
BETIK = DEPO / "scripts" / "arge" / "gerikurma" / "stack_chk_olc.py"


@pytest.fixture(scope="module")
def sco():
    sp = importlib.util.spec_from_file_location("s2c_sco_sinama", BETIK)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def _urun_ozeti(yol: Path) -> Path:
    yol.write_text(json.dumps({"ikili": {}}), encoding="utf-8")
    return yol


def test_surec_cikti_girdinin_icindeyse_sifir_disi(tmp_path):
    once = _urun_ozeti(tmp_path / "once.json")
    sonra = _urun_ozeti(tmp_path / "sonra.json")
    kok = tmp_path / "kok"
    kok.mkdir()
    r = subprocess.run([sys.executable, str(BETIK), "kiyas", "--once", str(once), "--sonra", str(sonra),
                        "--cikti", str(once / "ic"), "--ad", "x"], capture_output=True, text=True, timeout=120,
                       cwd=DEPO)
    assert r.returncode == 2, (r.returncode, r.stderr[-500:])
    assert "girdi kökünün içinde olamaz" in r.stderr
    # Sınama: girdinin dışındaki çıktı kabul edilir (0).
    r = subprocess.run([sys.executable, str(BETIK), "kiyas", "--once", str(once), "--sonra", str(sonra),
                        "--cikti", str(tmp_path / "cikti"), "--ad", "x"], capture_output=True, text=True,
                       timeout=120, cwd=DEPO)
    assert r.returncode == 0, r.stderr[-500:]


def test_main_duzeyinde_kod_2(sco, tmp_path, capsys):
    kok = tmp_path / "kok"
    kok.mkdir()
    with pytest.raises(SystemExit) as e:
        sco.main(["urun", "--kok", str(kok), "--kip", "onsoz", "--hedef", str(kok / "hedef"),
                  "--cikti", str(tmp_path / "c"), "--ad", "x"])
    assert e.value.code == 2 and isinstance(e.value, sco.CiktiHatasi)
    assert "girdi kökünün içinde olamaz" in capsys.readouterr().err
    assert "girdi kökünün içinde olamaz" in str(e.value)


def test_cikti_denetle_ana_ve_kendisi(sco, tmp_path):
    g = tmp_path / "g"
    g.mkdir()
    for kotu in (g, g / "alt", sco.ANA / "x"):
        with pytest.raises(sco.CiktiHatasi) as e:
            sco.cikti_denetle(kotu, g)
        assert e.value.code == 2
    assert sco.cikti_denetle(tmp_path / "baska", g) == (tmp_path / "baska").resolve()
