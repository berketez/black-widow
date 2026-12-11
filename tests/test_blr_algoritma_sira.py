"""BLR (2): algoritma bulgularının sırası ve aynı adlı işlevlerin adresi belirlenimli.

Keşif (BLR.md, kod değişmeden): Ghidra'sız yeniden oynatmada (zstd, 5 koşu)
``algorithms.json`` 5 / 5 farklı sırada; gerçek koşularda ``@algorithm zlib inflate``
açıklaması ``inflate.c`` ↔ ``inflate_00105054.c`` arasında yer değiştiriyor. Neden:
``CAlgorithmIdentifier.identify`` dosya sonuçlarını iş parçacığı bitiş sırasıyla
(``as_completed``) birleştiriyordu; ``_merge_matches`` aynı (ad, işlev adı) için ilk
gelenin adresini tutuyor, eşit güvenli bulgular kararlı sıralamada geliş sırasını koruyor.
Onarım: dosya sonuçları ``c_files`` (sıralı) sırasıyla birleşir.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import karadul.reconstruction.c_algorithm_id as cai
from karadul.config import Config
from karadul.reconstruction.c_algorithm_id import CAlgorithmIdentifier

# Sentetik decompile dosyaları (Ghidra başlık biçimi; üçüncü taraf metni yok).
_SABLON = """// Function: {ad}
// Address:  {adres}
// Size:     16 bytes


void {ad}(void)

{{
  {cagri}();
  return;
}}
"""
# Aynı adlı üç tanım (thunk + dış tanım biçimi) ve aynı API'yi çağıran iki ayrı işlev.
_DOSYALAR: tuple[tuple[str, str, str, str], ...] = (
    ("deflate.c", "deflate", "00105218", "deflate"),
    ("deflate_0010521c.c", "deflate", "0010521c", "deflate"),
    ("deflate_002520f8.c", "deflate", "002520f8", "deflate"),
    ("FUN_00100010.c", "FUN_00100010", "00100010", "inflate"),
    ("FUN_00100020.c", "FUN_00100020", "00100020", "inflate"),
    ("FUN_00100030.c", "FUN_00100030", "00100030", "inflateEnd"),
)


@pytest.fixture()
def ayristirilmis(tmp_path: Path) -> Path:
    d = tmp_path / "decompiled"
    d.mkdir()
    for dosya, ad, adres, cagri in _DOSYALAR:
        (d / dosya).write_text(_SABLON.format(ad=ad, adres=adres, cagri=cagri))
    return d


def _ozet(sonuc) -> list[tuple[str, str, str, float]]:
    return [(a.name, a.function_name, a.address, a.confidence) for a in sonuc.algorithms]


def _kos(d: Path, sira) -> list[tuple[str, str, str, float]]:
    """``as_completed``'ı verilen sırayla değiştirip tanımayı koşar."""
    orijinal = cai.as_completed

    def _sirali(fs):
        return sira(list(fs))

    cai.as_completed = _sirali
    try:
        return _ozet(CAlgorithmIdentifier(Config()).identify(d))
    finally:
        cai.as_completed = orijinal


def test_bitis_sirasi_sonucu_degistirmez(ayristirilmis: Path) -> None:
    ileri = _kos(ayristirilmis, lambda fs: fs)
    geri = _kos(ayristirilmis, lambda fs: list(reversed(fs)))
    karisik = _kos(ayristirilmis, lambda fs: fs[1::2] + fs[0::2])
    assert ileri == geri == karisik
    assert len(ileri) >= 3


def test_ayni_adli_islevde_ilk_dosyanin_adresi(ayristirilmis: Path) -> None:
    """Aynı (algoritma, işlev adı) birleşince adres sıralı dosya listesinin ilkinden gelir."""
    geri = _kos(ayristirilmis, lambda fs: list(reversed(fs)))
    deflate = [s for s in geri if s[0] == "zlib deflate"]
    assert len(deflate) == 1
    assert deflate[0][2] == "0x00105218"


def test_esit_guvenli_bulgular_dosya_sirasinda(ayristirilmis: Path) -> None:
    geri = _kos(ayristirilmis, lambda fs: list(reversed(fs)))
    inflate = [s[1] for s in geri if s[0] == "zlib inflate"]
    assert inflate == ["FUN_00100010", "FUN_00100020"]


def test_dosya_hatasi_dogru_dosyayi_adlandirir(
    ayristirilmis: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hata yolu dizinle değil dosyayla raporlar (futures değeri artık dizin)."""
    ident = CAlgorithmIdentifier(Config())

    def _patla(*_a, **_k):
        raise RuntimeError("deneme")

    monkeypatch.setattr(ident, "_extract_functions", _patla)
    sonuc = ident.identify(ayristirilmis)
    assert sonuc.algorithms == []
    assert any("deflate.c" in e for e in sonuc.errors)


# ---------------------------------------------------------------------------
# Bayrak: algoritma_adres_anahtari (öntanım kapalı; config alanı yama ile gelir)
# ---------------------------------------------------------------------------

def _cfg(acik: bool | None) -> Config:
    cfg = Config()
    if acik is not None:
        cfg.binary_reconstruction.algoritma_adres_anahtari = acik
    elif hasattr(cfg.binary_reconstruction, "algoritma_adres_anahtari"):
        # Yama uygulanmış ağaçta alanı sil: getattr yedeği (alan yokken kapalı) sınansın.
        object.__delattr__(cfg.binary_reconstruction, "algoritma_adres_anahtari")
    return cfg


def _kos_cfg(d: Path, cfg: Config, sira=lambda fs: list(reversed(fs))):
    orijinal = cai.as_completed
    cai.as_completed = lambda fs: sira(list(fs))
    try:
        return _ozet(CAlgorithmIdentifier(cfg).identify(d))
    finally:
        cai.as_completed = orijinal


@pytest.mark.parametrize("acik", [None, False])
def test_adres_anahtari_kapali_ayni_adli_tek_bulgu(ayristirilmis: Path, acik) -> None:
    sonuc = _kos_cfg(ayristirilmis, _cfg(acik))
    deflate = [s for s in sonuc if s[0] == "zlib deflate"]
    assert [(s[1], s[2]) for s in deflate] == [("deflate", "0x00105218")]


def test_adres_anahtari_acik_her_adres_ayri(ayristirilmis: Path) -> None:
    sonuc = _kos_cfg(ayristirilmis, _cfg(True))
    deflate = [s for s in sonuc if s[0] == "zlib deflate"]
    assert [(s[1], s[2]) for s in deflate] == [
        ("deflate", "0x00105218"), ("deflate", "0x0010521c"), ("deflate", "0x002520f8"),
    ]
    # Ayrı adlı işlevler bayraktan etkilenmez.
    inflate = [s[1] for s in sonuc if s[0] == "zlib inflate"]
    assert inflate == ["FUN_00100010", "FUN_00100020"]


def test_adres_anahtari_acik_bitis_sirasindan_bagimsiz(ayristirilmis: Path) -> None:
    cfg = _cfg(True)
    ileri = _kos_cfg(ayristirilmis, cfg, lambda fs: fs)
    geri = _kos_cfg(ayristirilmis, cfg, lambda fs: list(reversed(fs)))
    assert ileri == geri


def test_merge_adres_bossa_ad_anahtari() -> None:
    """Adres yoksa (boş) bayrak açıkken de ad anahtarına düşülür."""
    from karadul.reconstruction.c_algorithm_id import AlgorithmMatch

    def _m(adres: str, ad: str = "deflate") -> AlgorithmMatch:
        return AlgorithmMatch(name="zlib deflate", category="compression", confidence=0.9,
                              detection_method="api", evidence=["e"], function_name=ad,
                              address=adres)

    assert len(CAlgorithmIdentifier._merge_matches([_m(""), _m("")], adres_anahtari=True)) == 1
    # Adressiz iki ayrı işlev adı: ada düşülür, ayrı kalır.
    assert len(CAlgorithmIdentifier._merge_matches(
        [_m("", "f1"), _m("", "f2")], adres_anahtari=True)) == 2
    assert len(CAlgorithmIdentifier._merge_matches([_m("0x1"), _m("0x2")], adres_anahtari=True)) == 2
    assert len(CAlgorithmIdentifier._merge_matches([_m("0x1"), _m("0x2")])) == 1
