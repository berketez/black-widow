"""P0: işçi süreçlerin paketi ana süreçle aynı kökten yüklemesi (``karadul.core.paket_koku``).

Saf işlevlerin testleri + Ghidra'sız gerçek süreç düzeneği: ana süreç paketi A kökünden yükler,
pyghidra'nın yaptığı gibi ``sys.path.remove(os.getcwd())`` yapar (cwd = A), sonra ``spawn`` havuzu
açar. Paketin bir kopyası B kökünde de bulunur (düzenlenebilir kurulumun bulucusunun yerine geçer):
onarım yokken işçi paketi B'den yükler; onarımla A'dan; kök denetimiyle uyuşmazlık açık hata verir.
"""

from __future__ import annotations

import concurrent.futures as cf
import json
import multiprocessing as mp
import os
import pkgutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from karadul.core import paket_koku as pk

DEPO = Path(__file__).resolve().parents[1]


# --- sys_path_onar (saf) -------------------------------------------------------------------------

def test_onar_silinen_kok_ayni_konuma_doner():
    once = ["/betik", "/agac", "/std", "/site"]
    sonra = ["/betik", "/std", "/site"]
    assert pk.sys_path_onar(once, sonra, "/agac", "/") == (1, "/agac")


def test_onar_ilk_konumda_silinen():
    assert pk.sys_path_onar(["/agac", "/std"], ["/std"], "/agac", "/") == (0, "/agac")


def test_onar_kok_hala_varsa_hicbir_sey_yapmaz():
    # `python -m karadul`: cwd kaydı ve PYTHONPATH kaydı; pyghidra birini siler, biri kalır.
    once = ["/agac", "/agac", "/std"]
    sonra = ["/agac", "/std"]
    assert pk.sys_path_onar(once, sonra, "/agac", "/") is None


def test_onar_kok_hic_yoktuysa_hicbir_sey_yapmaz():
    # Kurulu uygulama / düzenlenebilir kurulum: kök sys.path'te değil, bulucu yüklüyor.
    once = ["/calisma", "/std"]
    sonra = ["/std"]
    assert pk.sys_path_onar(once, sonra, "/agac", "/calisma") is None


def test_onar_silinen_kayit_kok_degilse_hicbir_sey_yapmaz():
    once = ["/calisma", "/agac", "/std"]
    sonra = ["/agac", "/std"]
    assert pk.sys_path_onar(once, sonra, "/agac", "/calisma") is None


def test_onar_kok_bilinmiyorsa_hicbir_sey_yapmaz():
    assert pk.sys_path_onar(["/agac"], [], None, "/") is None
    assert pk.sys_path_onar(["/agac"], [], "", "/") is None


def test_onar_goreli_kayit_cwd_ile_cozulur(tmp_path):
    agac = tmp_path / "agac"
    agac.mkdir()
    # '' kaydı cwd'yi gösterir; silindiyse aynı biçimde geri konur.
    assert pk.sys_path_onar(["", "/std"], ["/std"], str(agac), str(agac)) == (0, "")
    assert pk.sys_path_onar(["/std", "."], ["/std"], str(agac), str(agac)) == (1, ".")


def test_onar_bagla_cozulen_kok(tmp_path):
    agac = tmp_path / "agac"
    agac.mkdir()
    bag = tmp_path / "bag"
    bag.symlink_to(agac)
    assert pk.sys_path_onar([str(bag), "/std"], ["/std"], str(agac), "/") == (0, str(bag))


def test_onar_yinelenen_onceki_kayitlar():
    once = ["/a", "/a", "/agac", "/b"]
    sonra = ["/a", "/b"]
    assert pk.sys_path_onar(once, sonra, "/agac", "/") == (1, "/agac")


def test_onar_dize_olmayan_kayit_atlanir():
    once = [None, "/agac"]
    sonra = [None]
    assert pk.sys_path_onar(once, sonra, "/agac", "/") == (1, "/agac")


# --- paket_koku / kok_denetle / başlatıcı ------------------------------------------------------

def test_paket_koku_bu_agac():
    assert pk.paket_koku() == os.path.realpath(DEPO)


def test_paket_koku_dosyasiz_paket_none(monkeypatch):
    sahte = type(sys)("p0_dosyasiz")
    monkeypatch.setitem(sys.modules, "p0_dosyasiz", sahte)
    assert pk.paket_koku("p0_dosyasiz") is None


def test_kok_denetle_esit_gecer(tmp_path):
    pk.kok_denetle(str(tmp_path), str(tmp_path))
    pk.kok_denetle(None, "/herhangi")


def test_kok_denetle_farkli_kok_acik_hata():
    with pytest.raises(pk.PaketKokuUyusmazligi) as e:
        pk.kok_denetle("/beklenen/kok", "/yuklenen/kok")
    ileti = str(e.value)
    assert "/beklenen/kok" in ileti and "/yuklenen/kok" in ileti and "karadul" in ileti


def test_kok_denetle_yuklenen_bilinmiyorsa_hata():
    with pytest.raises(pk.PaketKokuUyusmazligi):
        pk.kok_denetle("/beklenen/kok", None)


def test_havuz_baslatici_alanlari():
    def asil(a, b):
        return None

    kw = pk.havuz_baslatici(asil, [1, 2])
    assert kw["initializer"] is pk.isci_baslat
    assert kw["initargs"] == (pk.paket_koku(), asil, (1, 2), "karadul")
    assert pk.havuz_baslatici()["initargs"] == (pk.paket_koku(), None, (), "karadul")


def test_isci_baslat_asil_once_denetim_sonra_cagrilir():
    cagri = []
    pk.isci_baslat(pk.paket_koku(), lambda *a: cagri.append(a), (7, 8))
    assert cagri == [(7, 8)]
    with pytest.raises(pk.PaketKokuUyusmazligi):
        pk.isci_baslat("/baska/kok", lambda *a: cagri.append(a), (9,))
    assert cagri == [(7, 8)]  # uyuşmazlıkta asıl başlatıcı çağrılmadı


def test_gercek_spawn_havuzu_ayni_kok():
    # Bu süreçten açılan spawn havuzu: işçi karadul'u bu ağaçtan yükler, denetim geçer.
    with cf.ProcessPoolExecutor(1, mp_context=mp.get_context("spawn"),
                                **pk.havuz_baslatici()) as h:
        dosya = h.submit(pkgutil.resolve_name, "karadul:__file__").result(timeout=120)
    assert os.path.realpath(dosya).startswith(os.path.realpath(DEPO) + os.sep)


# --- gerçek süreç düzeneği (Ghidra'sız) ---------------------------------------------------------

_BETIK = textwrap.dedent("""
    import concurrent.futures as cf
    import json
    import multiprocessing as mp
    import os
    import pkgutil
    import sys


    def main():
        onar, denetim, yedek = sys.argv[1] == "1", sys.argv[2] == "1", sys.argv[3]
        sys.path.append(yedek)  # ağaç kaydı düşünce paketi başka kökten bulan yer
        import p0sahte  # noqa: F401  (ana süreç: cwd kökünden)
        from karadul.core import paket_koku as pk
        once, cwd = list(sys.path), os.getcwd()
        try:
            sys.path.remove(os.getcwd())  # pyghidra launcher._setup_java ile aynı
        except ValueError:
            pass
        if onar:
            o = pk.sys_path_onar(once, list(sys.path), pk.paket_koku("p0sahte"), cwd)
            if o is not None:
                sys.path.insert(*o)
        kw = pk.havuz_baslatici(paket="p0sahte") if denetim else {}
        sonuc = {"ana": pk.paket_koku("p0sahte")}
        with cf.ProcessPoolExecutor(2, mp_context=mp.get_context("spawn"), **kw) as h:
            try:
                sonuc["isci"] = [h.submit(pkgutil.resolve_name, "p0sahte:__file__").result(timeout=120)
                                 for _ in range(4)]
            except Exception as e:
                sonuc["hata"] = type(e).__name__
        print(json.dumps(sonuc))


    if __name__ == "__main__":
        main()
""")


@pytest.fixture
def duzenek(tmp_path):
    kokler = {}
    for ad in ("A", "B"):
        kok = tmp_path / ad
        (kok / "p0sahte").mkdir(parents=True)
        (kok / "p0sahte" / "__init__.py").write_text(f"KOK = {ad!r}\n", encoding="utf-8")
        kokler[ad] = kok
    betik_dizini = tmp_path / "betik"
    betik_dizini.mkdir()
    betik = betik_dizini / "kos.py"
    betik.write_text(_BETIK, encoding="utf-8")

    def kos(onar: bool, denetim: bool) -> tuple[dict, str]:
        ortam = dict(os.environ, PYTHONPATH=os.pathsep.join([str(kokler["A"]), str(DEPO)]),
                     PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, str(betik), "1" if onar else "0",
                            "1" if denetim else "0", str(kokler["B"])],
                           cwd=kokler["A"], env=ortam, capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout.strip().splitlines()[-1]), r.stderr

    return kos, {k: os.path.realpath(v) for k, v in kokler.items()}


def _kokler(dosyalar):
    return {os.path.dirname(os.path.dirname(os.path.realpath(d))) for d in dosyalar}


def test_duzenek_onarim_yokken_isci_baska_kokten_yukler(duzenek):
    kos, k = duzenek
    sonuc, _ = kos(onar=False, denetim=False)
    assert sonuc["ana"] == k["A"]
    assert _kokler(sonuc["isci"]) == {k["B"]}


def test_duzenek_onarimla_isci_dogru_kokten_yukler(duzenek):
    kos, k = duzenek
    sonuc, _ = kos(onar=True, denetim=False)
    assert sonuc["ana"] == k["A"]
    assert _kokler(sonuc["isci"]) == {k["A"]}


def test_duzenek_kok_uyusmazligi_acik_hata(duzenek):
    kos, k = duzenek
    sonuc, stderr = kos(onar=False, denetim=True)
    assert "isci" not in sonuc  # işçide hiçbir iş koşmadı
    assert sonuc["hata"] == "BrokenProcessPool"
    assert "PaketKokuUyusmazligi" in stderr
    assert k["A"] in stderr and k["B"] in stderr


def test_duzenek_onarim_ve_denetim_birlikte(duzenek):
    kos, k = duzenek
    sonuc, stderr = kos(onar=True, denetim=True)
    assert "hata" not in sonuc, stderr
    assert _kokler(sonuc["isci"]) == {k["A"]}


# --- onarım (a): _ensure_pyghidra_started (sahte pyghidra; JVM yok) -----------------------------

class _CwdSilenLauncher:
    """pyghidra ``launcher._setup_java``'nın ``sys.path.remove(os.getcwd())`` davranışı."""

    def __init__(self, install_dir=None, **_kw):
        self.install_dir = install_dir

    def add_vmargs(self, *args):
        pass

    def start(self):
        try:
            sys.path.remove(os.getcwd())
        except ValueError:
            pass


@pytest.fixture
def sahte_pyghidra(monkeypatch):
    import types

    from karadul.ghidra import headless

    pyghidra_mod = types.ModuleType("pyghidra")
    pyghidra_mod.started = lambda: False
    launcher_mod = types.ModuleType("pyghidra.launcher")
    launcher_mod.HeadlessPyGhidraLauncher = _CwdSilenLauncher
    pyghidra_mod.launcher = launcher_mod
    monkeypatch.setitem(sys.modules, "pyghidra", pyghidra_mod)
    monkeypatch.setitem(sys.modules, "pyghidra.launcher", launcher_mod)
    monkeypatch.setattr(headless, "_PYGHIDRA_STARTED", False)
    monkeypatch.setattr(headless, "_release_jvm_creator_thread", lambda: None)
    return headless


def test_a_betik_baslaticisi_kok_geri_konur(sahte_pyghidra, monkeypatch, tmp_path):
    kok = str(DEPO)
    monkeypatch.chdir(kok)
    monkeypatch.setattr(sys, "path", ["/betik/dizini", kok, *[p for p in sys.path if p != kok]])
    once = list(sys.path)
    sahte_pyghidra._ensure_pyghidra_started(tmp_path)
    assert sys.path == once  # silinen kök aynı konuma döndü, başka kayıt değişmedi


def test_a_m_karadul_iki_kayitta_dokunmaz(sahte_pyghidra, monkeypatch, tmp_path):
    kok = str(DEPO)
    monkeypatch.chdir(kok)
    monkeypatch.setattr(sys, "path", [kok, kok, *[p for p in sys.path if p != kok]])
    once = list(sys.path)
    sahte_pyghidra._ensure_pyghidra_started(tmp_path)
    assert sys.path == once[1:]  # pyghidra birini sildi; kök hâlâ var, onarım eklemez


def test_a_cwd_kok_degilse_dokunmaz(sahte_pyghidra, monkeypatch, tmp_path):
    kok = str(DEPO)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", [str(tmp_path), kok, *[p for p in sys.path if p != kok]])
    once = list(sys.path)
    sahte_pyghidra._ensure_pyghidra_started(tmp_path)
    assert sys.path == once[1:]  # pyghidra'nın amacı korunur: silinen cwd geri gelmez


# --- onarım (b): bütün süreç havuzları kök denetiminden geçer (envanter kilidi) -------------------

def _havuz_cagrilari():
    import ast

    for yol in sorted((DEPO / "karadul").rglob("*.py")):
        agac = ast.parse(yol.read_text(encoding="utf-8"))
        for dugum in ast.walk(agac):
            if (isinstance(dugum, ast.Call)
                    and getattr(dugum.func, "id", getattr(dugum.func, "attr", None))
                    in ("ProcessPoolExecutor", "Process", "Pool")):
                yield yol.relative_to(DEPO).as_posix(), dugum


def test_b_her_havuz_havuz_baslaticisindan_gecer():
    cagrilar = list(_havuz_cagrilari())
    yerler = sorted({y for y, _ in cagrilar})
    # envanter (P0, 3 Aralık): yedi modülde dokuz ProcessPoolExecutor; başka süreç havuzu yok
    assert yerler == ["karadul/analyzers/binary_intelligence.py", "karadul/batch.py",
                      "karadul/computation/struct_recovery/solver.py",
                      "karadul/reconstruction/c_namer.py", "karadul/reconstruction/c_type_recoverer.py",
                      "karadul/reconstruction/engineering/analyzer.py",
                      "karadul/reconstruction/engineering/semantic_namer.py"]
    assert len(cagrilar) == 9
    for yol, cagri in cagrilar:
        assert not any(k.arg in ("initializer", "initargs") for k in cagri.keywords), yol
        yildizli = [k.value for k in cagri.keywords if k.arg is None]
        assert len(yildizli) == 1 and getattr(yildizli[0].func, "id", None) == "havuz_baslatici", yol


# --- onarım (c): urun_kos.py ürünü cwd = koşu dizini ile başlatır; işçi kökü künyede ------------

def _urun_kos():
    import importlib.util

    spec = importlib.util.spec_from_file_location("urun_kos_p0_under_test",
                                                  DEPO / "scripts" / "measurement" / "urun_kos.py")
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul


def test_c_calistir_cwd_kosu_dizini(tmp_path, monkeypatch):
    uk = _urun_kos()
    girdi = tmp_path / "girdi"
    girdi.write_bytes(b"\x7fELF")
    agac, kok = tmp_path / "agac", tmp_path / "kok"
    goruldu = {}

    class _Surec:
        pid = 0

        def __init__(self, komut, **kw):
            goruldu.update(kw)

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(uk.subprocess, "Popen", _Surec)
    is_ = {"anahtar": "debian/x/y", "girdi": girdi, "sha256": uk._sha(girdi)}
    assert uk.calistir(is_, agac, kok, 10)["durum"] == "tamam"
    assert goruldu["cwd"] == kok / "debian/x/y"
    assert goruldu["env"]["PYTHONPATH"] == str(agac)


def test_c_isci_yoklamasi_kosu_kokunde_agaci_gorur(tmp_path):
    k = _urun_kos().isci_koku_kunyesi(DEPO, tmp_path)
    assert k["hata"] is None and k["silinen"] is None
    assert os.path.realpath(k["isci"]).startswith(os.path.realpath(DEPO) + os.sep)


def test_c_isci_yoklamasi_cwd_agacsa_agac_kaydi_duser():
    uk = _urun_kos()
    k = uk.isci_koku_kunyesi(DEPO, DEPO)
    assert k["silinen"] == str(DEPO)
    kurulu = subprocess.run([sys.executable, "-I", "-c",
                             "import karadul, os; print(os.path.realpath(karadul.__file__))"],
                            cwd="/", capture_output=True, text=True)
    if kurulu.returncode == 0 and kurulu.stdout.strip().startswith(os.path.realpath(DEPO) + os.sep):
        pytest.skip("kurulu karadul bu ağaç (ana depo = ağaç): kayıt düşse de işçi aynı kökü bulur")
    assert not uk._agacta(k["isci"], DEPO)


def test_c_agac_kunyesi_isci_uyusmazliginda_kosu_baslamaz(tmp_path, monkeypatch):
    uk = _urun_kos()
    monkeypatch.setattr(uk, "isci_koku_kunyesi", lambda agac, cwd=None: {
        "cwd": str(cwd), "ana": None, "silinen": str(agac), "isci": "/baska/kok/karadul/__init__.py",
        "hata": None})
    with pytest.raises(SystemExit) as e:
        uk.agac_kunyesi(DEPO, tmp_path)
    assert "/baska/kok" in str(e.value) and "P0" in str(e.value)
