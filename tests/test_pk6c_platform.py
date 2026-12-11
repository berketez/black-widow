"""PK-6c — platform farklı merdiven ölçüm betiği (``scripts/arge/kimlik/platform_merdiven_olc.py``), d0 yükleyicisinin
ek / kalıcı Mac kökleri (``d0_veri``), PK-6c grupları (``kimlik_ciftler``) ve güven satırı yaması.

Ön kayıt: ``docs/arge/2026-11-19_mythos/kimlik/PK-6c_on_kayit.md``. Veri gerektirmez (sentetik d0_olc çıktısı).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ARGE = REPO / "scripts" / "arge" / "kimlik"
for _y in (str(ARGE), str(REPO / "scripts" / "measurement")):
    if _y not in sys.path:
        sys.path.insert(0, _y)

import d0_veri  # noqa: E402
import kimlik_ciftler as kc  # noqa: E402
import kimlik_veri  # noqa: E402
import platform_merdiven_olc as P  # noqa: E402

from karadul.core.naming_labels import AD_ESIGI  # noqa: E402
from karadul.reconstruction.tarif import baglama  # noqa: E402

YAMA = REPO / "docs" / "arge" / "2026-11-23_dalga1" / "yamalar" / "PK6c__naming_labels.py.patch"


# ------------------------------------------------------------------------------------------------
# Newcombe farkı ve LTO hükmü

def test_newcombe_yayin_ornegi():
    # Newcombe (1998) Stat Med 17:873, örnek (a): 56/70 − 48/80, yöntem 10 → 0,0524 – 0,3339
    f = P.newcombe_fark(56, 70, 48, 80)
    assert f["fark"] == pytest.approx(0.2)
    assert f["alt"] == pytest.approx(0.0524, abs=5e-4)
    assert f["ust"] == pytest.approx(0.3339, abs=5e-4)


def test_newcombe_simetrik_ve_bos():
    a = P.newcombe_fark(757, 801, 902, 928)
    b = P.newcombe_fark(902, 928, 757, 801)
    assert a["fark"] == pytest.approx(-b["fark"])
    assert a["alt"] == pytest.approx(-b["ust"])
    assert a["ust"] == pytest.approx(-b["alt"])
    assert a["alt"] < a["fark"] < a["ust"]
    assert P.newcombe_fark(1, 0, 3, 4) is None
    assert P.newcombe_fark(3, 4, 0, 0) is None


def test_wilson_yuvarlamasiz_ve_urunle_ayni():
    for k, n in ((4316, 4419), (737, 791), (69, 69)):
        # aynı formül; z ürünün sabitiyle verilince birebir (öntanım z = 1,959964: Newcombe'un girdisi)
        assert P.wilson(k, n, z=baglama.WILSON_Z)[0] == pytest.approx(baglama.wilson(k, n)[0], abs=1e-12)
        assert P.wilson(k, n)[0] == pytest.approx(baglama.wilson(k, n)[0], abs=1e-5)
    assert P.wilson(0, 0) is None


def test_lto_hukmu_uc_durum():
    assert P.lto_hukmu({"fark": -0.03, "alt": -0.05, "ust": -0.01}) == "LTO kesinliği düşürüyor"
    assert P.lto_hukmu({"fark": -0.01, "alt": -0.04, "ust": 0.02}) == "bu n'de ayrılamadı"
    assert P.lto_hukmu({"fark": 0.03, "alt": 0.01, "ust": 0.05}) == "LTO düşürmüyor (tersi)"
    assert P.lto_hukmu(None) == "veri yok"


# ------------------------------------------------------------------------------------------------
# Özet, yön, program anahtarı, eşik

def test_zayif_yon_alt_kucugu_alir():
    i, g = (554, 28), (892, 42)
    za = P.zayif_yon_alt({"ileri": i, "geri": g})
    assert za == min(P.MO.wilson_alt(*[i[0], sum(i)]), P.MO.wilson_alt(g[0], sum(g)))
    assert za == pytest.approx(0.9313, abs=1e-4)
    assert P.zayif_yon_alt({"ileri": (5, 0), "geri": (0, 0)}) is None


def test_ozet_havuz_ve_sinif():
    o = P.ozet({"ileri": [554, 28, 1628], "geri": [892, 42, 2340]})
    assert (o["dogru"], o["yanlis"], o["ad"], o["nufus"]) == (1446, 70, 1516, 3968)
    assert o["kesinlik"] == pytest.approx(1446 / 1516)
    assert o["kapsam"] == pytest.approx(1446 / 3968)
    assert o["a"] == "ad yazabilir (A-2)"
    assert P.ozet({"ileri": [100, 0, 100], "geri": [100, 0, 100]})["a"] == "hat hedefi tuttu"
    assert P.ozet({"ileri": [10, 5, 20], "geri": [100, 0, 100]})["a"] == "kanıt satırı"
    assert P.sinif_a(None) == "veri yok"


def test_yon_grup_sirasindan():
    c = [("debian/tmux", "mac/tmux")]
    assert P.yon(c, "debian/tmux", "mac/tmux") == "ileri"
    assert P.yon(c, "mac/tmux", "debian/tmux") == "geri"
    with pytest.raises(KeyError):
        P.yon(c, "debian/htop", "mac/htop")


def test_program_anahtari_sorgu_tarafindan():
    c = [("debian/coreutils/sort", "macgnu/gsort")]
    cagrilan = []

    def ad(k):
        cagrilan.append(k)
        return k.split("/")[0]
    assert P.program_anahtari(c, "macgnu/gsort", "debian/coreutils/sort", ad) == "debian"
    assert cagrilan == ["debian/coreutils/sort"]
    assert P.program_anahtari(c, "debian/coreutils/sort", "macgnu/gsort", kc.program_adi) == "coreutils"


def test_esik_ustu_esitlik_dahil():
    pr = {"a": {"zayif_yon_alt": AD_ESIGI}, "b": {"zayif_yon_alt": AD_ESIGI - 1e-9}, "c": {"zayif_yon_alt": None},
          "d": {"zayif_yon_alt": 0.99}}
    assert P.esik_ustu_programlar(pr) == ["a", "d"]


def test_topla_program_ve_havuz():
    s = {"toplam": {"dogru": 10, "yanlis": 1, "nufus": 20}, "capa_dizgi": {"dogru": 4, "yanlis": 0, "nufus": 20}}
    t = P.topla([("ileri", "tree", s), ("geri", "tree", s), ("ileri", "zstd", s)])
    assert t["tree"] == {"ileri": [10, 1, 20], "geri": [10, 1, 20]}
    assert t["*"]["ileri"] == [20, 2, 40]
    assert P.topla([("ileri", "tree", s)], "capa_dizgi")["tree"]["ileri"] == [4, 0, 20]


def test_tek_tarafli_pay_paydasi_yanlis_toplami():
    assert P.tek_tarafli_pay(132, 221) == pytest.approx(132 / 221)
    assert P.tek_tarafli_pay(0, 0) is None


def test_surum_karisiklik_bilinmiyor_ayri():
    c = [{"gt_esit": True, "hukum": "ayni"}, {"gt_esit": True, "hukum": "bilinmiyor"},
         {"gt_esit": False, "hukum": "farkli"}, {"gt_esit": False, "hukum": "bilinmiyor"},
         {"gt_esit": False, "hukum": "ayni"}]
    k = P.surum_karisiklik(c)
    assert k["tablo"]["gt_ayni"] == {"ayni": 1, "farkli": 0, "bilinmiyor": 1}
    assert k["tablo"]["gt_farkli"] == {"ayni": 1, "farkli": 1, "bilinmiyor": 1}
    assert (k["yanlis"], k["dogru"], k["okunan"], k["bilinmiyor"]) == (1, 2, 3, 2)


# ------------------------------------------------------------------------------------------------
# Sentetik d0_olc çıktısıyla ``havuz`` ve ``lto``

def _satir(q, r, d, y, n, dd=0, yd=0):
    return {"sorgu": q, "basvuru": r, "toplam": {"dogru": d, "yanlis": y, "nufus": n},
            "capa_dizgi": {"dogru": dd, "yanlis": yd, "nufus": n}, "yayilim": {"dogru": d - dd, "yanlis": y - yd,
                                                                                "nufus": n}}


@pytest.fixture
def sentetik(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "_olcum", lambda: tmp_path)

    def yaz(grup, etiket, satirlar, b=None):
        yay = {grup: {n: {"yonler": satirlar} for n in P.RAPOR_NOKTALARI}}
        (tmp_path / f"yayilim_{etiket}.json").write_text(json.dumps(yay), encoding="utf-8")
        (tmp_path / f"hukum_{etiket}.json").write_text(json.dumps({"b": b or {}}), encoding="utf-8")
    return yaz


def test_havuz_sentetik(sentetik):
    sentetik("platform_urun_gcc", "e1", [
        _satir("debian/tmux", "macgcc/tmux", 100, 10, 300, 40, 2), _satir("macgcc/tmux", "debian/tmux", 90, 2, 300),
        _satir("debian/htop", "macgcc/htop", 50, 0, 80), _satir("macgcc/htop", "debian/htop", 60, 1, 90),
        _satir("debian/htop", "mac/htop", 999, 999, 999)],             # grupta olmayan çift sayılmaz
        b={"tek_tarafli": 6, "toplam_yanlis": 13, "pay": 6 / 13})
    o = P.komut_havuz(type("A", (), {"grup": ["platform_urun_gcc=e1"], "ek": []})())
    k = o["noktalar"]["kural"]["birincil"]
    assert (k["havuz"]["dogru"], k["havuz"]["yanlis"]) == (300, 13)
    assert k["havuz"]["yon"]["ileri"]["dogru"] == 150 and k["havuz"]["yon"]["geri"]["yanlis"] == 3
    assert k["havuz"]["zayif_yon_alt"] == min(P.MO.wilson_alt(150, 160), P.MO.wilson_alt(150, 153))
    assert k["program"]["tmux"]["zayif_yon_alt"] == P.MO.wilson_alt(100, 110)
    assert k["esik_ustu"] == [p for p in ("htop", "tmux") if k["program"][p]["zayif_yon_alt"] >= AD_ESIGI]
    assert k["asama"]["basvuru:dizgi"]["havuz"]["dogru"] == 40
    assert o["tek_tarafli"]["birincil"] == {"tek_tarafli": 6, "toplam_yanlis": 13, "pay": pytest.approx(6 / 13)}


def test_lto_sentetik(sentetik):
    sentetik("lto_gcc", "kol", [_satir("lto_gcc/tree", "v1clang/tree", 74, 0, 110),
                                _satir("v1clang/tree", "lto_gcc/tree", 74, 0, 111),
                                _satir("lto_gcc/zstd", "v1clang/zstd", 289, 19, 817),
                                _satir("v1clang/zstd", "lto_gcc/zstd", 320, 25, 934)])
    sentetik("lto_taban", "taban", [_satir("v1gcc/tree", "v1clang/tree", 82, 0, 110),
                                    _satir("v1clang/tree", "v1gcc/tree", 82, 0, 111),
                                    _satir("v1gcc/zstd", "v1clang/zstd", 368, 12, 878),
                                    _satir("v1clang/zstd", "v1gcc/zstd", 370, 14, 934)])
    o = P.komut_lto(type("A", (), {"cift": ["lto_gcc=kol:lto_taban=taban"]})())
    h = o["lto_gcc"]["kural"]["*"]
    assert (h["kol"]["dogru"], h["kol"]["ad"], h["taban"]["dogru"], h["taban"]["ad"]) == (757, 801, 902, 928)
    assert h["fark"]["fark"] == pytest.approx(757 / 801 - 902 / 928)
    assert h["hukum"] == P.lto_hukmu(h["fark"])
    assert o["lto_gcc"]["kural"]["tree"]["fark"]["fark"] == pytest.approx(0.0)


# ------------------------------------------------------------------------------------------------
# d0_veri: ek Mac kökleri ve kalıcı Mac önekleri

def test_ek_mac_kokleri_ayristirma_ve_cakisma(tmp_path):
    assert d0_veri._ek_mac_kokleri(None) == {}
    assert d0_veri._ek_mac_kokleri(f" lto_gcc={tmp_path}/a , lto_clang={tmp_path}/b") == {
        "lto_gcc": tmp_path / "a", "lto_clang": tmp_path / "b"}
    for kotu in ("v1gcc=/x", "tabB12=/x", "mac=/x", "macgcc=/x"):
        with pytest.raises(ValueError):
            d0_veri._ek_mac_kokleri(kotu)
    with pytest.raises(ValueError):
        d0_veri._ek_mac_kokleri("adsiz")


def test_ek_mac_kimligi_cozulur(tmp_path, monkeypatch):
    monkeypatch.setattr(d0_veri, "EK_MAC", {"lto_gcc": tmp_path})
    assert d0_veri.girdi("lto_gcc/tree") == (tmp_path / "corpus" / "tree" / "bin" / "tree", None)
    s = d0_veri.spec("lto_gcc/tree")
    assert (s["platform"], s["mac_veri"], s["kok"]) == ("mac", tmp_path, d0_veri.KOSU / "lto_gcc" / "tree")


def test_kalici_mac_onekleri_kimlik_veriye_cozulur():
    for k in ("mac/htop", "macgcc/htop", "macsym/tmux", "macgnu/gsort", "macgnu/gcat", "macgnu2/gsort"):
        assert d0_veri.spec(k) == kimlik_veri.spec(k), k
    assert d0_veri.spec("macgcc/htop")["kok"] == kimlik_veri.KOKLER["girdi"] / "gcc" / "kosu" / "htop"
    # öbür önekler değişmez
    assert d0_veri.spec("v1clang/tree")["mac_veri"] == d0_veri.V1 / "clang"


# ------------------------------------------------------------------------------------------------
# PK-6c grupları

def test_platform_gruplari_yonu_ve_basvurusu():
    for g, kok in (("platform_d12", "tabB12/"), ("platform_u24", "tabB24/")):
        c = kc.grup(g)
        assert len(c) == 5
        assert all(q.startswith(kok) and r.startswith("v1clang/") for q, r in c), g
        assert all(kc.program_adi(q) == kc.program_adi(r) for q, r in c), g
    assert all(q.startswith("debian/") and r.startswith("v1gcc/") for q, r in kc.grup("platform_esli_gcc"))
    assert all(q.startswith("debian/") and r.split("/")[0] in ("mac", "macgnu") for q, r in kc.grup("platform_urun"))
    assert {kc.program_adi(q) for q, _ in kc.grup("platform_urun")} == {"tmux", "htop", "coreutils"}


def test_lto_gruplari():
    assert kc.grup("lto_taban") == [("v1gcc/tree", "v1clang/tree"), ("v1gcc/zstd", "v1clang/zstd")]
    assert kc.grup("lto_gcc") == [("lto_gcc/tree", "v1clang/tree"), ("lto_gcc/zstd", "v1clang/zstd")]
    assert kc.grup("lto_clang") == [("lto_clang/tree", "v1gcc/tree"), ("lto_clang/zstd", "v1gcc/zstd")]
    assert [r for _, r in kc.grup("lto_gcc_elf")] == ["lto_gcc/tree", "lto_gcc/zstd"]
    assert [r for _, r in kc.grup("lto_esli_gcc_elf")] == ["v1gcc/tree", "v1gcc/zstd"]


# ------------------------------------------------------------------------------------------------
# Güven satırı yaması (uygulanmaz; uygulanabilirlik ve sayılar)

def test_yama_uygulanabilir_ve_satirlar_wilson_ile_ayni():
    metin = YAMA.read_text(encoding="utf-8")
    eklenen = dict(re.findall(r'^\+\s+"(basvuru_ayni_platform:\w+)": \((\d+, \d+, [\d.]+)\),$', metin, re.M))
    assert set(eklenen) == {"basvuru_ayni_platform:dizgi", "basvuru_ayni_platform:yayilim"}
    beklenen = {"basvuru_ayni_platform:dizgi": (4316, 4419), "basvuru_ayni_platform:yayilim": (7570, 7820)}
    for kanal, s in eklenen.items():
        k, n, alt = (float(x) for x in s.split(", "))
        assert (int(k), int(n)) == beklenen[kanal]
        assert alt == round(baglama.wilson(int(k), int(n))[0], 3)
        assert alt >= AD_ESIGI
    # var olan platform farklı satırlar yamada silinmiyor
    assert not re.search(r'^-\s+"basvuru(_esli)?:\w+"', metin, re.M)
    if shutil.which("git") is None or not (REPO / ".git").exists():
        pytest.skip("git yok")
    r = subprocess.run(["git", "apply", "--check", str(YAMA)], cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
