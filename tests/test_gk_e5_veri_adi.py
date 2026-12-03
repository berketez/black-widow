"""GK-E5 (b) — ürün yolunda ELF'te `_X` → içe aktarılan veri `X` eşlemesi (K2'nin ad körlüğü).

Saf testler sahte görüntüyle; gerçek görüntü testleri S8 ``debian/cat`` ikilisini OKUR (yoksa atlanır);
öykünücülü testler ``KARADUL_OYKUN_TESTI=1`` ister. Hiçbir ikili ya da nesne işlemcide çalıştırılmaz.
"""
from __future__ import annotations

import glob
import os
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

CLANG = Path("/usr/bin/clang")
S8 = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b"
_CAT = glob.glob(str(S8 / "debian/coreutils/cat" / "ws/workspaces/*/*/raw" / "cat"))
CAT = Path(_CAT[0]) if len(_CAT) == 1 else None
OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
cat_gerek = pytest.mark.skipif(CAT is None, reason="ölçüm kökü yok (debian/cat)")
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")


@pytest.fixture(autouse=True)
def _ontanim(monkeypatch):
    monkeypatch.setattr(Y, "VERI_ADI_ESLEME", True)


# ---------------------------------------------------------------- simge tablosu (saf)
def _elf_tablo(simgeler: list[tuple[str, int, int]], tur: int = 11) -> tuple[bytes, list[tuple]]:
    """(ad, tip, shndx) listesinden simge tablosu + dizgi tablosu baytları ve bölüm başlıkları."""
    dizgi = b"\0"
    kayit = b""
    for ad, tip, shndx in simgeler:
        kayit += struct.pack("<IBBHQQ", len(dizgi) if ad else 0, (1 << 4) | tip, 0, shndx, 0, 8)
        if ad:
            dizgi += ad.encode() + b"\0"
    v = kayit + dizgi
    bos = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sim = (0, tur, 0, 0, 0, len(kayit), 2, 0, 8, 24)             # sh_link = 2 (dizgi tablosu)
    dz = (0, 3, 0, 0, len(kayit), len(dizgi), 0, 0, 1, 0)
    return v, [bos, sim, dz]


def test_elf_simge_adlari_tanimsiz_veri_ve_butun_adlar():
    v, bas = _elf_tablo([("", 0, 0), ("stderr", 1, 0), ("puts", 2, 0), ("environ", 1, 7), ("_ITM_x", 0, 0)])
    veri, hepsi = G.elf_simge_adlari(v, bas)
    assert veri == {"stderr"}                                    # tanımsız + STT_OBJECT; işlev, tanımlı veri, tipsiz değil
    assert hepsi == {"stderr", "puts", "environ", "_ITM_x"}
    assert G.elf_simge_adlari(*_elf_tablo([("stderr", 1, 0)], tur=2))[0] == {"stderr"}     # .symtab da okunur
    assert G.elf_simge_adlari(*_elf_tablo([("stderr", 1, 0)], tur=4)) == (frozenset(), frozenset())   # başka bölüm türü


# ---------------------------------------------------------------- eşleme koşulları (saf; sahte görüntü)
def _sahte_goruntu(bicim="elf", ice=("stderr", "stdout", "puts", "optind"), veri=("stderr", "stdout", "optind"),
                   adlar=None, saplama=("puts",)):
    return SimpleNamespace(
        nesne=SimpleNamespace(bicim=bicim), ice_adlar=frozenset(ice), ice_veri_adlari=frozenset(veri),
        simge_adlari=frozenset(adlar if adlar is not None else ice), baglan=lambda harita: None,
        saplama_adres={ad: 0x2000 + 16 * i for i, ad in enumerate(saplama)}, saplama={}, got={},
        sinif=lambda adres: None)


def test_veri_adi_eslenir_ve_ayni_adrese_cozulur():
    c = Y.UrunCozucu(_sahte_goruntu(), {}, "")
    assert c.veri_adi_esle("_stderr") == "stderr"
    assert c.dis_adres("_stderr") == c.dis_adres("stderr") == c.ad_adresi("stderr")
    assert c.dis_adres("_stdout") == c.ad_adresi("stdout") != c.ad_adresi("stderr")      # ad ayırt edilir
    assert c.cozum == {Y.VERI_ADI_YOLU: 2, "içe aktarılan ad": 1}


@pytest.mark.parametrize("ad,kur,neden", [
    ("_stderr", dict(adlar=("stderr", "_stderr", "puts")), "özgünde `_X` adında simge var (belirsiz)"),
    ("_puts", dict(veri=("stderr", "puts")), "X'in işlev saplaması var"),
    ("_puts", {}, "X içe aktarılan İŞLEV (veri değil)"),
    ("_puts", dict(saplama=()), "X içe aktarılan işlev, saplaması yok (yalnız GOT üstünden): türü veri değil"),
    ("_environ", dict(adlar=("stderr", "environ")), "X özgünde tanımlı veri (içe aktarılmamış)"),
    ("_optarg", {}, "X özgünde yok"),
    ("__stderr", {}, "iki alt çizgi: yalnız tek alt çizgi soyulur"),
    ("stderrx", {}, "alt çizgiyle başlamıyor"),
    ("_stderr", dict(bicim="macho"), "Mach-O: kural yok"),
    ("_optind", dict(ice=("stderr", "stdout", "puts")), "X veri simgesi ama yeniden yerleştirmeyle bağlı değil (yapay adres yok)"),
])
def test_veri_adi_eslenmez(ad, kur, neden):
    c = Y.UrunCozucu(_sahte_goruntu(**kur), {}, "")
    assert c.veri_adi_esle(ad) is None, neden
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres(ad)
    assert Y.VERI_ADI_YOLU not in c.cozum


def test_veri_adi_onekli_cozucude_ve_anahtar_kapaliyken_yok(monkeypatch):
    c = Y.UrunCozucu(_sahte_goruntu(), {}, "_")                   # önekli çözücü (Mach-O düzeni): kural yok
    assert c.veri_adi_esle("_stderr") is None
    monkeypatch.setattr(Y, "VERI_ADI_ESLEME", False)
    c = Y.UrunCozucu(_sahte_goruntu(), {}, "")
    assert c.veri_adi_esle("_stderr") is None
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres("_stderr")


def test_program_adi_ve_ham_esitlik_once_gelir():
    """Sıra: adres taşıyan ad → ad haritası → ham içe aktarım eşitliği → (en son) veri adı eşlemesi."""
    g = _sahte_goruntu(ice=("stderr", "_stdout", "stdout"), veri=("stderr", "stdout", "_stdout"),
                       adlar=("stderr", "_stdout", "stdout"))
    g.sinif = lambda adres: G.VERI
    c = Y.UrunCozucu(g, {"_stderr": 0x5000}, "")
    assert c.dis_adres("_stderr") == 0x5000 and c.cozum == {"ad haritası": 1}             # program adı kazanır
    assert c.dis_adres("_stdout") == c.ad_adresi("_stdout") != c.ad_adresi("stdout")      # ham eşitlik kazanır
    assert Y.VERI_ADI_YOLU not in c.cozum


def test_got_erisimi_ozgunun_yuvasina():
    g = _sahte_goruntu()
    g.got = {"stderr": 0x9000}
    c = Y.UrunCozucu(g, {}, "")
    assert c.got_yuvasi(c.dis_adres("_stderr")) == 0x9000        # `_stderr`'in GOT erişimi özgünün `stderr` yuvası
    y = c.got_yuvasi(c.dis_adres("_stdout"))                     # özgünde GOT yuvası olmayan ad: adayın kendi yuvası
    assert Y.GOT_TABANI <= y < Y.GOT_SINIRI


def test_nesne_nesne_kipinde_kural_yok(monkeypatch):
    """N1 (b), yapım gereği: nesne ↔ nesne çözücüsü (`NesneCozucu`; GK-E1 / GK-E2 N1 kümeleri ve tanıklar bu
    kiple ölçülür) eşleme dalını taşımaz: `_stderr` ve `stderr` anahtar ne olursa olsun AYRI adlardır."""
    assert not hasattr(Y.NesneCozucu, "veri_adi_esle")
    adresler = []
    for acik in (True, False):
        monkeypatch.setattr(Y, "VERI_ADI_ESLEME", acik)
        c = Y.NesneCozucu()
        adresler.append((c.dis_adres("_stderr"), c.dis_adres("stderr")))
        assert adresler[-1][0] != adresler[-1][1]
    assert adresler[0] == adresler[1]


# ---------------------------------------------------------------- gerçek görüntü (debian/cat; yalnız okunur)
@cat_gerek
def test_cat_ice_aktarilan_veri_adlari():
    g = G.Goruntu(kk.Nesne.oku(CAT))
    assert {"stderr", "stdout", "optind"} <= g.ice_veri_adlari and "stderr" in g.ice_adlar and "stderr" in g.got
    assert "__errno_location" not in g.ice_veri_adlari and "malloc" not in g.ice_veri_adlari       # işlevler
    assert not any("_" + x in g.simge_adlari for x in g.ice_veri_adlari)                           # belirsizlik yok
    c = Y.UrunCozucu(g, {}, "")
    assert c.dis_adres("_stderr") == c.ad_adresi("stderr") and c.got_yuvasi(c.dis_adres("_stderr")) == g.got["stderr"]
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres("_malloc")                                   # işlev adına dokunulmaz
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres("_yok_boyle_bir_ad")


@cat_gerek
def test_macho_goruntude_veri_adi_kumesi_bos():
    yol = glob.glob(str(S8 / "mac/tmux" / "ws/workspaces/*/*/raw" / "tmux"))
    if len(yol) != 1:
        pytest.skip("ölçüm kökü yok (mac/tmux)")
    g = G.Goruntu(kk.Nesne.oku(Path(yol[0])))
    assert g.ice_veri_adlari == frozenset() and g.simge_adlari == frozenset()


# ---------------------------------------------------------------- öykünücüyle (ürün yolu, ELF aday ↔ cat görüntüsü)
_KAYNAK = """
extern void *{ad};
void *oku(void) {{ return {ad}; }}
"""


def _derle(tmp: Path, ad: str) -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(_KAYNAK.format(ad=ad), encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", "--target=aarch64-unknown-linux-gnu", "-O1", "-fno-stack-protector",
                    "-fno-builtin", "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


def _calistir(oyk, g: G.Goruntu, n: kk.Nesne, girdi: int = 0):
    c = Y.UrunCozucu(g, {}, "")
    y = Y.yerlestir(n, "oku", Y.aday_tabani(g), c)
    if y.hukumsuz:
        return y.hukumsuz, c
    s = O.sabitleri_topla(y.baytlar)
    return oyk.calistir(y, c, O.girdiler_uret(s)[girdi], s), c


@cat_gerek
@clang_gerek
@oykunucu_gerek
def test_oykunucuyle_alt_cizgili_veri_adi_ozgunun_verisini_okur(tmp_path, monkeypatch):
    """`_stderr`'i okuyan aday, `stderr`'i okuyan adayla AYNI gözlemi verir; `_stdout`'u okuyan FARKLI
    (yapay olumsuz çift: eşleme adı ayırt eder, yanlış veriyi okuyan aday eşit görünmez)."""
    g = G.Goruntu(kk.Nesne.oku(CAT))
    oyk = O.Oykunucu()
    for girdi in (0, 5):
        g_alt, c_alt = _calistir(oyk, g, _derle(tmp_path, "_stderr"), girdi)
        g_duz, c_duz = _calistir(oyk, g, _derle(tmp_path, "stderr"), girdi)
        g_bas, _ = _calistir(oyk, g, _derle(tmp_path, "_stdout"), girdi)
        assert g_alt.son == g_duz.son == g_bas.son == "dönüş"
        assert g_alt.donus == g_duz.donus and g_alt.olaylar == g_duz.olaylar
        assert dict(g_alt.donus)["x0"] != dict(g_bas.donus)["x0"]
        assert c_alt.cozum.get(Y.VERI_ADI_YOLU) == 2 and Y.VERI_ADI_YOLU not in c_duz.cozum   # GOT sayfa + sayfa içi
    monkeypatch.setattr(Y, "VERI_ADI_ESLEME", False)             # anahtar kapalı: GK-VT3'ün gördüğü körlük
    assert _calistir(oyk, g, _derle(tmp_path, "_stderr"))[0] == "içe aktarılan ad eşlenemedi"


@cat_gerek
@clang_gerek
@oykunucu_gerek
def test_oykunucuyle_yanlis_veriyi_okuyan_aday_fark_verir(tmp_path):
    """Çift düzeyinde olumsuz: `_stdout`'u okuyan aday ↔ `stderr`'i okuyan aday ``fark_yok`` OLAMAZ;
    `_stderr` ↔ `stderr` ise fark vermez (nesne ↔ nesne kipinde kural yok: iki nesne ürün çözücüsüyle
    ayrı ayrı yerleştirilip aynı girdilerle yürütülür)."""
    g = G.Goruntu(kk.Nesne.oku(CAT))
    oyk = O.Oykunucu()

    def cift(ad_a: str, ad_b: str) -> str:
        c = Y.UrunCozucu(g, {}, "")
        ya = Y.yerlestir(_derle(tmp_path, ad_a), "oku", Y.aday_tabani(g), c)
        yb = Y.yerlestir(_derle(tmp_path, ad_b), "oku", Y.aday_tabani(g), c)
        assert not ya.hukumsuz and not yb.hukumsuz
        return O.cift_hukmu(oyk, ya, yb, c, baglam=O.KuralBaglami("elf")).hukum
    assert cift("_stdout", "stderr") in (O.FARK_VAR, O.FARK_VAR_ARAYUZ)
    assert cift("_stderr", "stderr") in (O.FARK_YOK, O.HUKUMSUZ)          # kapsam kapısı küçük gövdede hükümsüz diyebilir
    assert cift("_stderr", "stderr") != O.FARK_VAR
