"""GK-M2: açık dönüşümün (``gerikurma/donusum.py``) ürün adımına bağlanması (``birim.yaz`` kip ``donusum``).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-M2_on_kayit.md``. Gerçek derleyici isteyen
sınamalar ``clang`` yoksa atlanır; derleyici yok / süre / çıktı yolları sahte ``clang`` betiğiyle
(yalnız ``/bin/sh`` ve ``/bin/sleep`` / ``/usr/bin/yes``) sınanır. Hiçbir hedef ikili çalıştırılmaz.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from karadul.pipeline.context import StepContext
from karadul.pipeline.steps import geri_kurma as ADIM
from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import donusum as DN

DEPO = Path(__file__).resolve().parents[1]
CLANG = shutil.which("clang")
clang_gerek = pytest.mark.skipif(CLANG is None, reason="clang yok")

TYPES_H = ("#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char undefined;\n"
           "typedef unsigned long undefined8;\n#endif\n")
ELF_AARCH64 = {"processor": "AARCH64", "address_size": 64,
               "executable_format": "Executable and Linking Format (ELF)"}
#: a.c: `p = a;` (long → char *, parametre; K1 kabul) | b.c: `p = 5;` (sıfır dışı sabit; R2 ret) | c.c: temiz
BIRIM_A = ('#include "types.h"\n\n// Function: f\n// Address:  00001000\n\nlong f(long a)\n{\n  char *p;\n'
           '  p = a;\n  return (long)p;\n}\n')
BIRIM_B = '#include "types.h"\n\nvoid h(void)\n{\n  char *p;\n  p = 5;\n  (void)p;\n}\n'
BIRIM_C = '#include "types.h"\n\nint g(int x)\n{\n  return x + 1;\n}\n'


def _yapay(tmp_path: Path) -> tuple[Path, Path]:
    proje = tmp_path / "out" / "src"
    (proje / "src" / "alt").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(TYPES_H, encoding="utf-8")
    (proje / "src" / "a.c").write_text(BIRIM_A, encoding="utf-8")
    (proje / "src" / "alt" / "b.c").write_text(BIRIM_B, encoding="utf-8")
    (proje / "src" / "alt" / "c.c").write_text(BIRIM_C, encoding="utf-8")
    (proje / "naming_map.json").write_text("{}\n", encoding="utf-8")
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": ELF_AARCH64}),
                                                         encoding="utf-8")
    return proje, statik


def _agac(kok: Path, dislanan: str | None = None) -> dict[str, str]:
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()
            and not (dislanan and str(p.relative_to(kok)).startswith(dislanan + "/"))}


def _yukle(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sahte_clang(tmp_path: Path, govde: str) -> str:
    """``tmp/bin/clang`` adlı sahte derleyici (yalnız sistem araçlarını çağıran kabuk betiği)."""
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    yol = d / "clang"
    yol.write_text("#!/bin/sh\n" + govde + "\n", encoding="utf-8")
    yol.chmod(0o755)
    return str(yol)


def _yaz(proje: Path, statik: Path, ayar):
    return BR.yaz(proje, BR.girdi_oku(proje, statik), ayar)


# ---------------------------------------------------------------------------
# Bayrak, sabitler, komut
# ---------------------------------------------------------------------------
def test_bayrak_donusum_kabul_eski_degerler_ayni():
    assert ADIM.BAYRAK_DEGERLERI == ("kapali", "onsoz", "donusum")
    assert ADIM.acik_mi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="donusum"))) is True
    assert ADIM.bayrak(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="donusum"))) == "donusum"
    with pytest.raises(ValueError):
        ADIM.bayrak(SimpleNamespace(analysis=SimpleNamespace(geri_kurma="dönüşüm")))


def test_tani_bayraklari_olcum_aracininkiyle_ayni():
    D = _yukle("gk_m2_derlenebilirlik", DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py")
    U = _yukle("gk_m2_urun_onsoz_olc", DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py")
    assert list(BR.TANI_BAYRAKLARI) == list(D.TANI_BAYRAKLARI)
    assert BR.ARALIK_BAYRAGI == U.ARALIK_BAYRAGI
    assert BR.SOZDIZIMI_BAYRAGI in D.TEMEL_BAYRAKLAR and BR.DIL_BAYRAGI in D.TEMEL_BAYRAKLAR
    assert BR.EN_COK_IS == U.EN_COK_IS == 4


def test_tani_argumanlari_urun_komutunun_govdesi():
    arg = BR.tani_argumanlari("/usr/bin/clang", "src/a.c", "aarch64-unknown-linux-gnu")
    assert arg == ["/usr/bin/clang", "--target=aarch64-unknown-linux-gnu", "-std=c11", "-Iinclude",
                   "-include", "include/types.h", "-include", "geri_kurma/onsoz/src/a.c.h",
                   "-fsyntax-only", *BR.TANI_BAYRAKLARI, BR.ARALIK_BAYRAGI, "src/a.c"]
    kopya = BR.tani_argumanlari("clang", "src/a.c", None, BR.kopya_yolu("src/a.c"))
    assert kopya[-1] == "geri_kurma/birim/src/a.c" and "geri_kurma/onsoz/src/a.c.h" in kopya
    assert "--target" not in " ".join(kopya) and "-c" not in kopya


def test_kopya_yolu_ve_tersi():
    assert BR.kopya_yolu("src/alt/b.c") == "geri_kurma/birim/src/alt/b.c"
    assert BR.kopyadan_birim("geri_kurma/birim/src/alt/b.c") == "src/alt/b.c"
    assert BR.kopyadan_birim("src/alt/b.c") == "src/alt/b.c"
    for kotu in ("/src/a.c", "src/../a.c", ""):
        with pytest.raises(ValueError):
            BR.kopya_yolu(kotu)


def test_derleme_kaydi_kopya_dosyasi():
    k = BR.derleme_kaydi(Path("/p"), "src/a.c", None, BR.kopya_yolu("src/a.c"))
    assert k["file"] == "geri_kurma/birim/src/a.c" and k["arguments"][-1] == k["file"]
    assert k["arguments"][-3] == "geri_kurma/onsoz/src/a.c.h"
    assert BR.derleme_kaydi(Path("/p"), "src/a.c", None) == {
        "directory": "/p", "file": "src/a.c", "arguments": BR.derleme_argumanlari("src/a.c", None)}


def test_urun_onsoz_olc_hedef_secenegi(tmp_path):
    U = _yukle("gk_m2_uoo_hedef", DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py")
    proje, statik = _yapay(tmp_path)
    g = U.Girdi("x", proje, statik)
    assert U.HEDEF_SECENEKLERI == ("konak", "urun")
    assert U.hedef_bayraklari(g, "konak") == []
    assert U.hedef_bayraklari(g, "urun") == ["--target=aarch64-unknown-linux-gnu"] == \
        BR.hedef_bayraklari(BR.hedef_uclusu(BR.girdi_oku(proje, statik)))
    with pytest.raises(ValueError):
        U.hedef_bayraklari(g, "baska")


# ---------------------------------------------------------------------------
# Derleyici çağrısının sınırı (A-50)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("arg", [
    ["/usr/bin/gcc", "-fsyntax-only", "src/a.c"],
    ["/usr/bin/clang", "src/a.c"],
    ["/usr/bin/clang", "-fsyntax-only", "-c", "src/a.c"],
    ["/usr/bin/clang", "-fsyntax-only", "-o", "x", "src/a.c"],
    ["/usr/bin/clang", "-fsyntax-only", "include/types.h"],
    ["/usr/bin/clang", "-fsyntax-only", "/etc/a.c"],
    ["/usr/bin/clang", "-fsyntax-only", "src/../../a.c"],
    ["/usr/bin/clang", "-fsyntax-only", "geri_kurma/onsoz/src/a.c"],
    [],
])
def test_clang_kos_izinsiz_cagriyi_reddeder(tmp_path, monkeypatch, arg):
    monkeypatch.setattr(BR.subprocess, "Popen", MagicMock(side_effect=AssertionError("çağrılmamalı")))
    with pytest.raises(ValueError):
        BR.clang_kos(arg, tmp_path, 5.0, 1000)


def test_clang_kos_kabuksuz_liste_ve_guvenli_ortam(tmp_path, monkeypatch):
    goruldu = {}

    class P:
        stderr = None

        def __init__(self, arg, **kw):
            goruldu.update(arg=arg, **kw)
            import io
            self.stderr = io.BytesIO(b"tani\n")

        def wait(self, timeout=None):
            goruldu["timeout"] = timeout
            return 0

        def kill(self):
            pass

    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/kotu.dylib")
    monkeypatch.setattr(BR.subprocess, "Popen", P)
    arg = BR.tani_argumanlari("/usr/bin/clang", "src/a.c", None, BR.kopya_yolu("src/a.c"))
    assert BR.clang_kos(arg, tmp_path, 7.0, 1000) == "tani\n"
    assert goruldu["arg"] == arg and goruldu["shell"] is False and goruldu["cwd"] == str(tmp_path)
    assert goruldu["stdout"] == subprocess.DEVNULL and goruldu["stdin"] == subprocess.DEVNULL
    assert "DYLD_INSERT_LIBRARIES" not in goruldu["env"] and goruldu["timeout"] == 7.0


def test_clang_kos_sure_ve_cikti_siniri(tmp_path):
    arg = ["src/a.c"]
    uyuyan = _sahte_clang(tmp_path, "exec /bin/sleep 5")
    with pytest.raises(BR.SureAsimi):
        BR.clang_kos([uyuyan, "-fsyntax-only", *arg], tmp_path, 0.3, 1000)
    with pytest.raises(BR.SureAsimi):
        BR.clang_kos([uyuyan, "-fsyntax-only", *arg], tmp_path, 0, 1000)
    (tmp_path / "bin" / "clang").write_text("#!/bin/sh\nexec /usr/bin/yes karadul 1>&2\n", encoding="utf-8")
    with pytest.raises(BR.CiktiAsimi):
        BR.clang_kos([uyuyan, "-fsyntax-only", *arg], tmp_path, 20.0, 4096)


def test_derleyici_bul(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "yok"))
    assert BR.derleyici_bul() is None and BR.derleyici_bul("") is None
    sahte = _sahte_clang(tmp_path, "exit 0")
    assert BR.derleyici_bul(sahte) == sahte
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert BR.derleyici_bul() == sahte and BR.derleyici_bul(None) == sahte
    gcc = tmp_path / "bin" / "gcc"
    gcc.write_text("#!/bin/sh\n", encoding="utf-8")
    gcc.chmod(0o755)
    with pytest.raises(ValueError):
        BR.derleyici_bul(str(gcc))


# ---------------------------------------------------------------------------
# Kip donusum (gerçek clang)
# ---------------------------------------------------------------------------
@clang_gerek
def test_donusum_kopyaya_yazar_src_degismez(tmp_path):
    proje, statik = _yapay(tmp_path)
    once = _agac(proje)
    kayit = _yaz(proje, statik, BR.DonusumAyari(CLANG))
    assert _agac(proje, "geri_kurma") == once                      # src/, include/, ad haritası aynı
    kopya = proje / "geri_kurma" / "birim" / "src" / "a.c"
    assert kopya.read_text(encoding="utf-8") == BIRIM_A.replace("  p = a;", "  p = (char *)(a);") + \
        "/* karadul-donusum: açık dönüşümle (1) */\n"
    assert sorted(str(p.relative_to(proje / "geri_kurma" / "birim")) for p in
                  (proje / "geri_kurma" / "birim").rglob("*") if p.is_file()) == ["src/a.c"]
    cc = {k["file"]: k for k in json.loads((proje / "geri_kurma" / "compile_commands.json").read_text())}
    assert sorted(cc) == ["geri_kurma/birim/src/a.c", "src/alt/b.c", "src/alt/c.c"]
    assert cc["geri_kurma/birim/src/a.c"]["arguments"] == BR.derleme_argumanlari(
        "src/a.c", "aarch64-unknown-linux-gnu", "geri_kurma/birim/src/a.c")
    d = kayit["donusum"]
    assert (d["durum"], d["denenen_dosya"], d["etiketli_dosya"], d["donusum_toplam"], d["atlanan"]) == \
        ("calisti", 2, 1, 1, {})
    assert d["uygulanan_dal"] == {DN.DAL_YAZMAC: 1}
    assert d["reddedilen"] == {f"{DN.KARAR_RET}|{DN.DAL_RET_SABIT}": 1}
    assert sorted(d["birimler"]) == ["src/a.c", "src/alt/b.c"]
    assert d["birimler"]["src/alt/b.c"]["uygulanan"] == 0 and d["birimler"]["src/alt/b.c"]["denendi"] is True
    assert d["birimler"]["src/a.c"]["kayitlar"][0]["dosya"] == "src/a.c"
    yazili = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    assert yazili["donusum"] == d and "donusum.py" in yazili["modul_surumleri"]
    # kopya derlenir: dönüşüm tanısı kalmadı
    r = subprocess.run(BR.tani_argumanlari(CLANG, "src/a.c", "aarch64-unknown-linux-gnu", BR.kopya_yolu("src/a.c")),
                       cwd=proje, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@clang_gerek
def test_donusum_onsoz_ve_obur_komutlar_onsoz_kipiyle_bayt_esit(tmp_path):
    a, sa = _yapay(tmp_path / "a")
    b, sb = _yapay(tmp_path / "b")
    ka = _yaz(a, sa, None)
    kb = _yaz(b, sb, BR.DonusumAyari(CLANG))
    assert "donusum" not in ka and "donusum.py" not in ka["modul_surumleri"]
    ta, tb = _agac(a / "geri_kurma"), _agac(b / "geri_kurma")
    assert {k: v for k, v in ta.items() if k.startswith("onsoz/")} == \
        {k: v for k, v in tb.items() if k.startswith("onsoz/")}
    cca = json.loads((a / "geri_kurma" / "compile_commands.json").read_text())
    ccb = json.loads((b / "geri_kurma" / "compile_commands.json").read_text())
    for x, y in zip(cca, ccb):
        x, y = dict(x, directory=None), dict(y, directory=None)
        if y["file"].startswith("geri_kurma/birim/"):
            assert BR.kopyadan_birim(y["file"]) == x["file"]
            assert y["arguments"][:-1] == x["arguments"][:-1]
        else:
            assert x == y
    ya = {k: v for k, v in ka.items() if k not in ("sure_sn", "modul_surumleri")}
    yb = {k: v for k, v in kb.items() if k not in ("sure_sn", "modul_surumleri", "donusum")}
    assert ya == yb


@clang_gerek
def test_donusum_belirlenimci_is_sayisindan_bagimsiz(tmp_path):
    proje, statik = _yapay(tmp_path)
    _yaz(proje, statik, BR.DonusumAyari(CLANG, is_sayisi=1))
    ilk = _agac(proje / "geri_kurma")
    _yaz(proje, statik, BR.DonusumAyari(CLANG, is_sayisi=4))
    assert _agac(proje / "geri_kurma") == ilk


def test_is_parcacigi_havuzu_en_cok_dort(tmp_path, monkeypatch):
    goruldu = []
    gercek = BR.concurrent.futures.ThreadPoolExecutor

    def havuz(max_workers):
        goruldu.append(max_workers)
        return gercek(max_workers=max_workers)

    monkeypatch.setattr(BR.concurrent.futures, "ThreadPoolExecutor", havuz)
    proje, statik = _yapay(tmp_path)
    sessiz = _sahte_clang(tmp_path, "exit 0")
    _yaz(proje, statik, BR.DonusumAyari(sessiz, is_sayisi=99))
    _yaz(proje, statik, BR.DonusumAyari(sessiz, is_sayisi=0))
    assert goruldu[0] == min(4, BR.os.cpu_count() or 1) and goruldu[1] == 1


@clang_gerek
def test_donusum_ozeti_olcum_koluyla_ayni(tmp_path):
    """Birim kaydı K5 kolunun ``donusum_ozeti``'yle aynı (aynı ``Sonuc`` üstünde)."""
    U = _yukle("gk_m2_uoo_ozet", DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py")
    proje, statik = _yapay(tmp_path)
    girdi = BR.girdi_oku(proje, statik)
    BR.yaz(proje, girdi, None)                     # önsöz dosyaları diskte (tanı derlemesi onları içerir)
    evren, on = BR.onsozler(girdi)
    model = DN.veri_modeli(64, ELF_AARCH64["executable_format"])
    sonuclar = BR.donusturulenler(proje, girdi, evren, on, BR.hedef_uclusu(girdi), BR.DonusumAyari(CLANG))
    s = sonuclar["src/a.c"].sonuc
    assert s is not None and s.kayitlar
    assert BR.donusum_ozeti(s) == U.donusum_ozeti(s) and BR.donusum_ozeti(None) == U.donusum_ozeti(None)
    for x in s.ilk_gecisler:
        assert BR.gecis_anahtari(x) == U.gecis_anahtari(x)
    assert sonuclar["src/alt/c.c"].sonuc is None and sonuclar["src/alt/c.c"].metin is None
    assert model is not None


@clang_gerek
def test_donusum_geri_alinan_birim_kopyalanmaz(tmp_path, monkeypatch):
    proje, statik = _yapay(tmp_path)
    gercek = DN.turlu_donustur

    def geri_al(metin, derle, dosya_adi, baglam, **kw):
        s = gercek(metin, derle, dosya_adi, baglam, **kw)
        if not s.kayitlar:
            return s
        return DN.Sonuc(metin, (), s.reddedilen, s.ilk_gecisler, s.tur, DN.GERI_ALMA_YENI_HATA,
                        len(s.kayitlar), None, ())

    monkeypatch.setattr(BR.DN, "turlu_donustur", geri_al)
    kayit = _yaz(proje, statik, BR.DonusumAyari(CLANG))
    assert not (proje / "geri_kurma" / "birim").exists()
    cc = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text())
    assert [k["file"] for k in cc] == ["src/a.c", "src/alt/b.c", "src/alt/c.c"]
    assert kayit["donusum"]["geri_alinan_dosya"] == {DN.GERI_ALMA_YENI_HATA: 1}
    assert kayit["donusum"]["etiketli_dosya"] == 0


# ---------------------------------------------------------------------------
# Derleyici yok / süre / çıktı (sahte derleyici; gerçek clang gerekmez)
# ---------------------------------------------------------------------------
def test_derleyici_yok_atlanir_onsoz_yazilir(tmp_path, caplog):
    a, sa = _yapay(tmp_path / "a")
    b, sb = _yapay(tmp_path / "b")
    _yaz(a, sa, None)
    with caplog.at_level(logging.WARNING, logger=BR.__name__):
        kb = _yaz(b, sb, BR.DonusumAyari(None))
    assert kb["donusum"] == {"surum": BR.DONUSUM_SURUMU, "kural_surumu": DN.DONUSUM_KURAL_SURUMU,
                             "durum": "atlandı: derleyici yok"}
    assert "atlandı: derleyici yok" in caplog.text
    ta, tb = _agac(a / "geri_kurma"), _agac(b / "geri_kurma")
    assert {k: v for k, v in ta.items() if k.startswith("onsoz/")} == \
        {k: v for k, v in tb.items() if k.startswith("onsoz/")}
    assert sorted(ta) == sorted(tb)
    cca = (a / "geri_kurma" / "compile_commands.json").read_text().replace(str(a), "K")
    ccb = (b / "geri_kurma" / "compile_commands.json").read_text().replace(str(b), "K")
    assert cca == ccb
    assert not (b / "geri_kurma" / "birim").exists()


def test_sure_siniri_birimi_atlar(tmp_path):
    proje, statik = _yapay(tmp_path)
    once = _agac(proje)
    uyuyan = _sahte_clang(tmp_path, "exec /bin/sleep 5")
    kayit = _yaz(proje, statik, BR.DonusumAyari(uyuyan, birim_sure_siniri_sn=0.3))
    d = kayit["donusum"]
    assert d["atlanan"] == {"atlandı: süre": 3} and d["etiketli_dosya"] == 0
    assert {k: v["durum"] for k, v in d["birimler"].items()} == {
        "src/a.c": "atlandı: süre", "src/alt/b.c": "atlandı: süre", "src/alt/c.c": "atlandı: süre"}
    assert not (proje / "geri_kurma" / "birim").exists() and _agac(proje, "geri_kurma") == once
    cc = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text())
    assert [k["file"] for k in cc] == ["src/a.c", "src/alt/b.c", "src/alt/c.c"]


def test_cikti_siniri_birimi_atlar(tmp_path):
    proje, statik = _yapay(tmp_path)
    gurultu = _sahte_clang(tmp_path, "exec /usr/bin/yes karadul 1>&2")
    kayit = _yaz(proje, statik, BR.DonusumAyari(gurultu, birim_sure_siniri_sn=20, cikti_siniri_bayt=2048))
    assert kayit["donusum"]["atlanan"] == {"atlandı: çıktı boyu": 3}


def test_ikinci_turda_sure_asimi_kopyayi_siler(tmp_path):
    """İlk tanı dönüşüm ister, kopyanın derlemesi süreyi aşar: birim atlanır, kopya kalmaz."""
    proje, statik = _yapay(tmp_path)
    tani = ("src/a.c:9:5:{9:7-9:8}: error: incompatible integer to pointer conversion assigning to "
            "'char *' from 'long' [-Wint-conversion,Semantic Issue]")
    betik = _sahte_clang(tmp_path, 'for a in "$@"; do son="$a"; done\n'
                                   'case "$son" in geri_kurma/*) exec /bin/sleep 5;; esac\n'
                                   f'[ "$son" = src/a.c ] && echo "{tani}" 1>&2\nexit 1')
    kayit = _yaz(proje, statik, BR.DonusumAyari(betik, birim_sure_siniri_sn=1.0))
    assert kayit["donusum"]["birimler"]["src/a.c"]["durum"] == "atlandı: süre"
    assert kayit["donusum"]["atlanan"] == {"atlandı: süre": 1}
    assert not (proje / "geri_kurma" / "birim").exists()


# ---------------------------------------------------------------------------
# Adım
# ---------------------------------------------------------------------------
def _ctx(tmp_path: Path, deger, project_dir, clang=None):
    pc = MagicMock()
    pc.config = SimpleNamespace(analysis=SimpleNamespace(geri_kurma=deger), tools=SimpleNamespace(clang=clang))
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    pc.workspace.get_stage_dir = MagicMock(return_value=statik)
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": project_dir})
    return ctx


def test_adim_derleyici_yokken_calisti_ve_atlandi_der(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "yok"))
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, "donusum", proje)
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": proje / "geri_kurma"}
    assert ctx.stats["geri_kurma_status"] == "calisti" and ctx.errors == []
    assert ctx.stats["geri_kurma_donusum"] == "atlandı: derleyici yok"
    assert "geri_kurma_donusum_birim" not in ctx.stats


def test_adim_onsoz_kipinde_derleyici_aranmaz(tmp_path, monkeypatch):
    monkeypatch.setattr(BR, "derleyici_bul", MagicMock(side_effect=AssertionError("aranmamalı")))
    monkeypatch.setattr(BR.subprocess, "Popen", MagicMock(side_effect=AssertionError("çağrılmamalı")))
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, "onsoz", proje)
    ADIM.GeriKurmaStep().run(ctx)
    assert ctx.stats["geri_kurma_status"] == "calisti" and "geri_kurma_donusum" not in ctx.stats
    assert not (proje / "geri_kurma" / "birim").exists()


def test_adim_ayarli_derleyiciyi_kullanir(tmp_path):
    proje, _ = _yapay(tmp_path)
    sessiz = _sahte_clang(tmp_path, "exit 0")      # tanı yok: dönüşüm denenmez
    ctx = _ctx(tmp_path, "donusum", proje, clang=sessiz)
    ADIM.GeriKurmaStep().run(ctx)
    yazili = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    assert yazili["donusum"]["derleyici"] == sessiz and yazili["donusum"]["denenen_dosya"] == 0
    assert ctx.stats["geri_kurma_donusum_birim"] == 0


@clang_gerek
def test_adim_donusum_sayaclari(tmp_path):
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, "donusum", proje)
    ADIM.GeriKurmaStep().run(ctx)
    assert ctx.stats["geri_kurma_donusum"] == "calisti"
    assert (ctx.stats["geri_kurma_donusum_birim"], ctx.stats["geri_kurma_donusum_toplam"],
            ctx.stats["geri_kurma_donusum_atlanan"]) == (1, 1, 0)


def test_adim_clang_olmayan_ayar_hata(tmp_path):
    proje, _ = _yapay(tmp_path)
    gcc = tmp_path / "gcc"
    gcc.write_text("#!/bin/sh\n", encoding="utf-8")
    gcc.chmod(0o755)
    ctx = _ctx(tmp_path, "donusum", proje, clang=str(gcc))
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "hata" and "clang" in ctx.stats["geri_kurma_status_reason"]
