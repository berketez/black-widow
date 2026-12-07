"""PK-6b — ``scripts/arge/kimlik/merdiven_olc.py``'nin saf hesapları: sürüm uzaklığı, sıra korelasyonu, güven aralığı,
Wilson / eşik sınıfları, birim eşlemesi, A-14 okumaları, küçük sınamanın eşitlik ölçütü.

Veri yok: bütün girdiler yapay (sürüm numaraları ve sayılar); üçüncü taraf ikili ya da ad listesi kullanılmaz.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

KOK = Path(__file__).resolve().parents[1]
_YOL = KOK / "scripts" / "arge" / "kimlik" / "merdiven_olc.py"


def _yukle():
    ad = "pk6b_merdiven_olc"
    if ad in sys.modules:
        return sys.modules[ad]
    spec = importlib.util.spec_from_file_location(ad, _YOL)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


M = _yukle()


# ---------------------------------------------------------------- sürüm bileşenleri ve uzaklık
@pytest.mark.parametrize("surum,beklenen", [
    ("3.5a", (3, 5, 0)), ("7.0.15", (7, 0, 15)), ("9.7", (9, 7, 0)), ("2.2.1", (2, 2, 1)),
    ("1.5.7", (1, 5, 7)), ("3.46.1", (3, 46, 1)), ("8", (8, 0, 0)), ("3.0.13.4", (3, 0, 13)),
    ("2.1rc1", (2, 1, 0)), ("3.x.5", (3, 0, 5)), ("1.beta", (1, 0, 0)),
])
def test_surum_bilesenleri(surum, beklenen):
    assert M.surum_bilesenleri(surum) == beklenen


@pytest.mark.parametrize("bozuk", ["", "abc", "v3.1", ".5"])
def test_surum_bilesenleri_sayisal_olmayan_hata(bozuk):
    with pytest.raises(ValueError):
        M.surum_bilesenleri(bozuk)


def test_uzaklik_mutlak_ve_bakisimli():
    assert M.uzaklik("7.0.15", "8.0.2") == (1, 0, 13)
    assert M.uzaklik("8.0.2", "7.0.15") == (1, 0, 13)
    assert M.uzaklik("3.3a", "3.5a") == (0, 2, 0)
    assert M.uzaklik("3.0.22", "3.5.7") == (0, 5, 15)
    assert M.uzaklik("1.5.4", "1.5.7") == (0, 0, 3)
    assert M.uzaklik("2.2.1", "2.2.1") == (0, 0, 0)


def test_uzaklik_sozluk_sirasi_buyuk_surum_en_ustte():
    # büyük sürüm farkı her küçük farktan büyük; yama farkı yalnız eşitlikte sıra belirler (ön kayıt §2.1)
    u = [M.uzaklik("7.0.15", "8.0.2"), M.uzaklik("9.1", "9.7"), M.uzaklik("3.0.22", "3.5.7"),
         M.uzaklik("1.5.4", "1.5.7"), M.uzaklik("3.0.13", "3.5.7")]
    assert sorted(u) == [(0, 0, 3), (0, 5, 6), (0, 5, 15), (0, 6, 0), (1, 0, 13)]


# ---------------------------------------------------------------- sıralar ve Spearman
def test_ortalama_siralar_esitlerde_ortalama():
    assert M.ortalama_siralar([3, 1, 3, 2]) == [3.5, 1.0, 3.5, 2.0]
    assert M.ortalama_siralar([(0, 1, 0), (1, 0, 0), (0, 1, 0)]) == [1.5, 3.0, 1.5]
    assert M.ortalama_siralar([5]) == [1.0]


def test_spearman_tekduze_ve_ters():
    assert M.spearman([1, 2, 3, 4], [10, 20, 30, 40]) == pytest.approx(1.0)
    assert M.spearman([1, 2, 3, 4], [0.9, 0.8, 0.7, 0.6]) == pytest.approx(-1.0)


def test_spearman_esitli_bilinen_deger():
    # scipy.stats.spearmanr([1,2,3,4,5], [5,6,7,8,7]) = 0.8207826816681233
    assert M.spearman([1, 2, 3, 4, 5], [5, 6, 7, 8, 7]) == pytest.approx(0.8207826816681233)
    # demet anahtarlar (uzaklık üçlüsü) sıralanır
    assert M.spearman([(0, 1, 1), (0, 2, 1), (0, 6, 0), (1, 0, 13)], [0.9, 0.95, 0.8, 0.7]) == pytest.approx(-0.8)


def test_spearman_sabit_dizi_ve_kisa_girdi():
    assert M.spearman([1, 1, 1], [0.1, 0.2, 0.3]) is None
    assert M.spearman([1], [0.5]) is None
    with pytest.raises(ValueError):
        M.spearman([1, 2], [0.5])


# ---------------------------------------------------------------- Fisher aralığı, permütasyon, hüküm
def test_fisher_araligi_bilinen_deger():
    a = M.fisher_araligi(-0.5, 16)
    assert a[0] == pytest.approx(-0.8036989540048927)
    assert a[1] == pytest.approx(0.010360030628667664)


def test_fisher_araligi_sinirlar():
    assert M.fisher_araligi(None, 16) is None
    assert M.fisher_araligi(0.3, 3) is None
    lo, hi = M.fisher_araligi(1.0, 10)          # atanh(1) taşmaz
    assert lo < 1.0 and hi <= 1.0


def test_permutasyon_p_belirlenimci_ve_tutarli():
    x = list(range(8))
    y = [0.99, 0.97, 0.96, 0.95, 0.93, 0.92, 0.9, 0.85]
    p1 = M.permutasyon_p(x, y, tekrar=2000, tohum=0)
    assert p1 == M.permutasyon_p(x, y, tekrar=2000, tohum=0)
    assert p1 < 0.01                              # tam sıralı: 8! permütasyonda nadir
    p_rast = M.permutasyon_p(x, [0.9, 0.95, 0.91, 0.97, 0.92, 0.96, 0.93, 0.94], tekrar=2000, tohum=0)
    assert p_rast > 0.05
    assert M.permutasyon_p([1, 1, 1], [0.1, 0.2, 0.3]) is None


def test_rho_hukmu():
    assert M.rho_hukmu((-0.9, -0.1)) == "uzaklık kesinliği sıralıyor"
    assert M.rho_hukmu((-0.8, 0.01)) == "kararsız (n yetmedi)"
    assert M.rho_hukmu((0.05, 0.7)) == "ters yön"
    assert M.rho_hukmu(None) == "veri yok"


# ---------------------------------------------------------------- Wilson ve eşik sınıfları
def test_wilson_alt_ks1_ile_ayni():
    sys.path.insert(0, str(KOK / "scripts" / "measurement"))
    from macho_f1 import wilson_interval
    for k, n in ((69, 71), (876, 907), (0, 5), (39, 39)):
        assert M.wilson_alt(k, n) == wilson_interval(k, n)[0]
    assert M.wilson_alt(0, 0) is None


def test_ad_esigi_tek_sabit():
    from karadul.core.naming_labels import AD_ESIGI
    assert M.AD_ESIGI == AD_ESIGI


def test_n_esigi_39():
    # n / (n + 1,96²) ≥ 0,909 ⇔ n ≥ 38,4 (ön kayıt §2.2)
    assert M.n_esigi() == 39
    assert M.wilson_alt(38, 38) < M.AD_ESIGI <= M.wilson_alt(39, 39)


@pytest.mark.parametrize("dogru,yanlis,beklenen", [
    (30, 0, "n_yetmez"), (38, 0, "n_yetmez"), (39, 0, "esik_ustu"), (100, 0, "esik_ustu"),
    (90, 10, "kesinlik_dusuk"), (20, 5, "n_yetmez"), (300, 10, "esik_ustu"),
])
def test_esik_alti_sinifi(dogru, yanlis, beklenen):
    assert M.esik_alti_sinifi(dogru, yanlis) == beklenen


# ---------------------------------------------------------------- birim eşlemesi
def test_birim_eslemesi():
    assert M.birim("tabB12/redis-tools/redis-cli") == ("redis", "debian12")
    assert M.birim("tabB24/redis-tools/redis-benchmark") == ("redis", "ubuntu2404")
    assert M.birim("tabB24/coreutils/[") == ("coreutils", "ubuntu2404")
    assert M.birim("tabA/zstd/zstd") == ("zstd", "debian13_amd64")
    for bozuk in ("debian/tree/tree", "tabB12/tree", "v1gcc/tree"):
        with pytest.raises(ValueError):
            M.birim(bozuk)


# ---------------------------------------------------------------- A-14 okumaları
def test_a14_gevsek_ve_siki():
    progs = {"a": 0.95, "b": 0.92, "c": 0.91, "d": 0.85}
    h = M.a14_hukmu([0.93, 0.92], progs)
    assert h["gevsek"] and h["siki"]
    assert h["gecen_program"] == ["a", "b", "c"] and h["olculen_program"] == 4


def test_a14_bir_yon_esik_alti_gevsek_tutmaz():
    h = M.a14_hukmu([0.95, 0.90], {"a": 0.95, "b": 0.95, "c": 0.95})
    assert not h["gevsek"] and h["siki"]


def test_a14_program_az():
    h = M.a14_hukmu([0.97, 0.96], {"a": 0.95, "b": 0.95, "c": None})
    assert not h["gevsek"] and not h["siki"]          # ölçülen program 2 < 3
    assert h["olculen_program"] == 2
    h2 = M.a14_hukmu([0.97, 0.96], {"a": 0.95, "b": 0.90, "c": 0.80})
    assert h2["gevsek"] and not h2["siki"]
    assert not M.a14_hukmu([], {"a": 0.99, "b": 0.99, "c": 0.99})["gevsek"]


# ---------------------------------------------------------------- küçük sınama eşitliği, derleyici dizgisi
def _satir(**degis):
    s = {a: {"nufus": 10, "tavan": 10, "dogru": 7, "yanlis": 1, "adsiz": 0, "hukumsuz": 0}
         for a in ("toplam", "capa_dizgi", "yayilim")}
    for k, v in degis.items():
        asama, alan = k.split("__")
        s[asama][alan] = v
    return s


def test_esitlik_farklari():
    assert M.esitlik_farklari(_satir(), _satir()) == []
    f = M.esitlik_farklari(_satir(), _satir(yayilim__yanlis=2, toplam__nufus=11))
    assert f == ["toplam.nufus: 10 → 11", "yayilim.yanlis: 1 → 2"]
    # ölçülmeyen alan (ör. kapsam aralığı) farkı eşitliği bozmaz
    a, b = _satir(), _satir()
    b["toplam"]["kapsam"] = {"oran": 0.5}
    assert M.esitlik_farklari(a, b) == []


def test_comment_gcc_surumu_en_buyugu():
    metin = "GCC: (Debian 12.2.0-14) 12.2.0\x00GCC: (Debian 10.2.1-6) 10.2.1\x00"
    assert M.comment_gcc_surumu(metin) == "12.2.0"
    assert M.comment_gcc_surumu("GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0") == "13.3.0"
    assert M.comment_gcc_surumu("clang version 17.0.6") is None
    assert M.comment_gcc_surumu("") is None


def test_uretici_ozeti_lto_cerceve_eniyileme():
    u = ["GNU C17 13.2.0 -mno-omit-leaf-frame-pointer -mlittle-endian -g -O2 -flto=auto",
         "GNU GIMPLE 13.2.0 -mlittle-endian -O2"]
    o = M.uretici_ozeti(u)
    assert o == {"uretici": 2, "lto": True, "cerceve_isaretcisi": True, "eniyileme": ["-O2"]}
    o2 = M.uretici_ozeti(["GNU C17 12.2.0 -mlittle-endian -g -O2 -fstack-protector-strong",
                          "GNU C++11 12.2.0 -g -Os -std=c++11 -fno-omit-frame-pointer"])
    assert o2["lto"] is False and o2["cerceve_isaretcisi"] is True and o2["eniyileme"] == ["-O2", "-Os"]
    # sözcük sınırı: -Ofast ya da yol parçası düzey sayılmaz
    assert M.uretici_ozeti(["GNU C17 14.2.0 -I/x-O2y -Ofast"])["eniyileme"] == []
    assert M.uretici_ozeti([]) == {"uretici": 0, "lto": False, "cerceve_isaretcisi": False, "eniyileme": []}
