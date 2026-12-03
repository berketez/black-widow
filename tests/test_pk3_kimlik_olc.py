"""PK-3: ortak ölçüm aracı ``scripts/measurement/kimlik_olc.py`` (+ ``kimlik_veri.py``, ``kimlik_ciftler.py`` ekleri).

Sentetik iki "ikili" (elle kurulmuş ürün olgusu + GT) ile: ``hukum``'ün dört sonucu, GT normalleştirmesi (klon
tabanı, Mach-O ``_``), nüfus dışı eşlemenin kesinliğe girmemesi, tavan sayımı, hata sınıfı sırası, satır içi
tanığı, çıplak CFG tekilliği, P-Ö1 biçim satırı, ``ayar`` koruması, kök ezme, ürün modülü dışında eşleyici
olmaması. Ghidra ya da gerçek koşu verisi gerekmez.
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
OLCUM = REPO / "scripts" / "measurement"
if str(OLCUM) not in sys.path:
    sys.path.insert(0, str(OLCUM))

import kimlik_ciftler as KC  # noqa: E402
import kimlik_olc as KO  # noqa: E402
import kimlik_veri as V  # noqa: E402
from karadul.reconstruction.kimlik import esleyici as E  # noqa: E402
from karadul.reconstruction.kimlik import olgu as OL  # noqa: E402


# ------------------------------------------------------------------------------------------------
# Sentetik kurulum


def _fonk(adres: int, **kw) -> OL.Fonksiyon:
    f = OL.Fonksiyon(adres, f"FUN_{adres:08x}", False, 16)
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def _olgu(kimlik: str, fonklar: list[OL.Fonksiyon], platform: str = OL.ELF) -> OL.IkiliOlgusu:
    fonk = {f.adres: f for f in fonklar}
    for f in fonklar:                      # çağıran kümeleri çağrılandan türetilir
        for c in f.cagrilan:
            fonk[c].cagiran.add(f.adres)
    return OL.IkiliOlgusu(kimlik, platform, Path("/yok/static"), None, fonk, {})


def _ikili(kimlik: str, fonklar: list[OL.Fonksiyon], gt: dict[int, list[str]], nufus: set[int],
           platform: str = "debian") -> V.Ikili:
    return V.ikili_kur(kimlik, platform, _olgu(kimlik, fonklar), gt, nufus)


def _es(q: int, r: int, asama: str = E.ASAMA_YAYILIM) -> E.Esleme:
    return E.Esleme(q, r, asama, 1, 1.0, 0.0, 1.0)


@pytest.fixture()
def cift():
    """Q: 1..6, R: 11..16. GT: Q1=a, Q2=b, Q3=c, Q4 GT'siz, Q5=e (nüfus dışı), Q6=f; R11=a, R12=x, R13 GT'siz, R16=f."""
    Q = _ikili("q", [_fonk(i) for i in range(1, 7)],
               {1: ["a"], 2: ["b"], 3: ["c"], 5: ["e"], 6: ["f.isra.0"]}, {1, 2, 3, 4, 6})
    R = _ikili("r", [_fonk(i) for i in range(11, 17)], {11: ["a"], 12: ["x"], 14: ["e"], 16: ["f"]}, set())
    return Q, R


# ------------------------------------------------------------------------------------------------
# Hüküm ve GT normalleştirmesi


def test_hukum_dort_sonuc(cift):
    Q, R = cift
    assert KO.hukum(Q, R, 1, 11) == "dogru"
    assert KO.hukum(Q, R, 2, 12) == "yanlis"
    assert KO.hukum(Q, R, 3, 13) == "adsiz"       # R'de GT adı yok
    assert KO.hukum(Q, R, 4, 11) == "hukumsuz"    # Q'da GT yok


def test_hukum_klon_tabani_soyulur(cift):
    Q, R = cift
    assert Q.ad(6) == ("f",)
    assert KO.hukum(Q, R, 6, 16) == "dogru"


@pytest.mark.parametrize("ham,platform,beklenen", [
    (["foo.isra.0"], "debian", ("foo",)),
    (["foo.constprop.1.cold"], "debian", ("foo",)),
    (["_foo"], "mac", ("foo",)),
    (["_foo"], "debian", ("_foo",)),
    (["OUTLINED_FUNCTION_3"], "mac", ()),
    (["b", "a", "a.part.0"], "debian", ("a", "b")),
])
def test_norm_gt(ham, platform, beklenen):
    assert V.norm_gt(ham, platform) == beklenen


def test_ikili_kur_baslangic_adlari_gt_den(cift):
    Q, R = cift
    assert R.fonk[11].adlar == ("a",)
    assert R.fonk[13].adlar == ()
    assert Q.nufus_k == frozenset({1, 2, 3, 4, 6})


def test_ikili_kur_urun_adlari_korunur():
    f = _fonk(1)
    f.adlar = ("ghidra_adi",)
    I = V.ikili_kur("r", "mac", _olgu("r", [f]), {1: ["_gt_adi"]}, set(), adlar_gt=False)
    assert I.fonk[1].adlar == ("ghidra_adi",)
    assert I.ad(1) == ("gt_adi",)


# ------------------------------------------------------------------------------------------------
# Sayım


def test_nufus_disi_esleme_kesinlige_girmez(cift):
    Q, R = cift
    o = KO.olc(Q, R, {1: _es(1, 11), 5: _es(5, 14)})     # 5 nüfus dışı ama doğru
    assert (o["dogru"], o["yanlis"], o["nufus"]) == (1, 0, 5)
    assert o["kesinlik"]["k"] == 1 and o["kesinlik"]["n"] == 1


def test_tavan_sayimi(cift):
    Q, R = cift
    o = KO.olc(Q, R, {})
    # nüfusta adı R'de olanlar: 1 (a), 6 (f); 2 (b), 3 (c) yok; 4 GT'siz
    assert o["tavan"] == 2
    assert o["kapsam_tavan"]["n"] == 2


def test_asama_suzgeci(cift):
    Q, R = cift
    es = {1: _es(1, 11, E.ASAMA_DIZGI), 2: _es(2, 12, E.ASAMA_YAYILIM)}
    assert KO.olc(Q, R, es, {E.ASAMA_DIZGI})["dogru"] == 1
    assert KO.olc(Q, R, es, {E.ASAMA_DIZGI})["yanlis"] == 0
    assert KO.olc(Q, R, es, {E.ASAMA_YAYILIM})["yanlis"] == 1


def test_bicim_satiri_p_o1():
    """A-3: yalnız büyük / küçük harf ya da ``_`` farkı "tam + biçim" doğru; tam eşitlik sayısı değişmez."""
    Q = _ikili("q", [_fonk(1), _fonk(2)], {1: ["ReadFile"], 2: ["foo"]}, {1, 2})
    R = _ikili("r", [_fonk(11), _fonk(12)], {11: ["read_file"], 12: ["bar"]}, set())
    o = KO.olc(Q, R, {1: _es(1, 11), 2: _es(2, 12)})
    assert (o["dogru"], o["yanlis"]) == (0, 2)
    assert (o["tam_bicim"]["dogru"], o["tam_bicim"]["yanlis"]) == (1, 1)
    assert KO.bicim_dogru(Q, R, 1, 11) and not KO.bicim_dogru(Q, R, 2, 12)


def test_havuzla_toplar(cift):
    Q, R = cift
    s1 = {"toplam": KO.olc(Q, R, {1: _es(1, 11)})}
    s2 = {"toplam": KO.olc(Q, R, {2: _es(2, 12)})}
    h = KO.havuzla([s1, s2])
    assert (h["dogru"], h["yanlis"], h["nufus"], h["tavan"]) == (1, 1, 10, 4)


# ------------------------------------------------------------------------------------------------
# Hata sınıfları (sıra: tek taraflı / satır içi / komşu / aile / diğer)


def _hata_kurulumu():
    # R: 21 "list_add" ← 22 "list_main" çağırır; 23 "list_del"; 24 "yeni_ad"; 25 "baska"; 26 "qq_diger"
    R = _ikili("r", [_fonk(21), _fonk(22, cagrilan={21}), _fonk(23), _fonk(24), _fonk(25), _fonk(26)],
               {21: ["list_add"], 22: ["list_main"], 23: ["list_del"], 24: ["yeni_ad"], 25: ["baska"],
                26: ["qq_diger"]}, set())
    # Q: 1 "eski_ad" (R'de yok), 2 "kayip" (R'de yok; R'deki yeni_ad Q'da 7'de var), 3 "list_add",
    #    4 "list_del", 5 "baska", 6 "zz_q", 7 "yeni_ad"
    Q = _ikili("q", [_fonk(i) for i in range(1, 8)],
               {1: ["eski_ad"], 2: ["kayip"], 3: ["list_add"], 4: ["list_del"], 5: ["baska"], 7: ["yeni_ad"],
                6: ["zz_q"]},
               set(range(1, 8)))
    r_ad: dict[str, list[int]] = {}
    for a in R.fonk:
        for n in R.ad(a):
            r_ad.setdefault(n, []).append(a)
    q_ad = {n for a in Q.fonk for n in Q.ad(a)}
    return Q, R, r_ad, q_ad


def test_hata_sinifi_sirasi():
    Q, R, r_ad, q_ad = _hata_kurulumu()
    # q adı R'de yok, r adı Q'da yok → tek taraflı
    assert KO.hata_sinifi(Q, R, 1, 26, r_ad, q_ad) == "tavan_disi_tek_tarafli"
    # q adı R'de yok, r adı (yeni_ad) Q'da başka fonksiyonda var → satır içi
    assert KO.hata_sinifi(Q, R, 2, 24, r_ad, q_ad) == "tavan_disi_satir_ici"
    # q adı R'de 21'de; seçilen 22, 21'in çağıranı → komşu
    assert KO.hata_sinifi(Q, R, 3, 22, r_ad, q_ad) == "komsu"
    # q adı list_del R'de 23'te; seçilen 21 komşu değil, list_ öneki ortak → aile
    assert KO.hata_sinifi(Q, R, 4, 21, r_ad, q_ad) == "aile"
    # q adı baska R'de 25'te; seçilen 23 ne komşu ne aile → diğer
    assert KO.hata_sinifi(Q, R, 5, 23, r_ad, q_ad) == "diger"


def test_hata_sinifi_komsu_aileden_once():
    """Hem komşu hem aile olan eşleme komşu sayılır (ilk uyan)."""
    R = _ikili("r", [_fonk(21), _fonk(22, cagrilan={21})], {21: ["list_add"], 22: ["list_main"]}, set())
    Q = _ikili("q", [_fonk(1)], {1: ["list_add"]}, {1})
    assert KO.hata_sinifi(Q, R, 1, 22, {"list_add": [21], "list_main": [22]}, {"list_add"}) == "komsu"


# ------------------------------------------------------------------------------------------------
# Satır içi tanığı


def _tanik_kurulumu():
    # Q: p(1) → q(2), z(3); q(2) yalnız kendini. R: p'(11) → r(12); r(12) → z'(13).
    Q = _ikili("q", [_fonk(1, cagrilan={2, 3}), _fonk(2), _fonk(3)], {1: ["p"], 2: ["q"], 3: ["z"]}, {1, 2, 3})
    R = _ikili("r", [_fonk(11, cagrilan={12}), _fonk(12, cagrilan={13}), _fonk(13)],
               {11: ["p"], 12: ["q"], 13: ["z"]}, set())
    s = E.Sonuc({1: _es(1, 11), 2: _es(2, 12), 3: _es(3, 13)})
    return Q, R, s


def test_tanik_k1():
    Q, R, s = _tanik_kurulumu()
    t = KO.taniklar(Q, R, s, 10 ** 9)
    assert t.get(2) == "K1"          # r, q'nun çağıranının çağırdığı z'yi çağırıyor; q çağırmıyor
    assert 1 not in t and 3 not in t


def test_tanik_kmax_yaygin_yardimciyi_saymaz():
    Q, R, s = _tanik_kurulumu()
    # z'nin çağıran sayısı R'de 1, Q'da 1 → kmax 0 ile tanık sayılmaz
    assert KO.taniklar(Q, R, s, 0) == {}


def test_tanik_sinifi_aile_yok():
    Q, R, r_ad, q_ad = _hata_kurulumu()
    assert KO.tanik_sinifi(Q, R, 4, 21, r_ad, q_ad) == "diger"      # hata_sinifi'nda "aile"
    assert KO.tanik_sinifi(Q, R, 3, 21, r_ad, q_ad) == "dogru"


# ------------------------------------------------------------------------------------------------
# Çıplak yöntemler


def test_cfg_tekil_yalniz_iki_tarafta_tekil():
    blok3 = dict(blok=3, kenar=2, cfg_kenarlari=((0, 1), (1, 2)), komutlar=(("add", 2),))
    blok4 = dict(blok=4, kenar=3, cfg_kenarlari=((0, 1), (1, 2), (2, 3)), komutlar=(("add", 2),))
    Q = _ikili("q", [_fonk(1, **blok3), _fonk(2, **blok4), _fonk(3, **blok4)], {1: ["a"]}, {1})
    R = _ikili("r", [_fonk(11, **blok3), _fonk(12, **blok4)], {11: ["a"]}, set())
    assert KO.cfg_tekil(Q, R, komut=True) == {1: 11}       # blok4 Q'da iki kez: eşlenmez
    kucuk = dict(blok=2, kenar=1, cfg_kenarlari=((0, 1),))
    Q2 = _ikili("q2", [_fonk(1, **kucuk)], {}, set())
    R2 = _ikili("r2", [_fonk(11, **kucuk)], {}, set())
    assert KO.cfg_tekil(Q2, R2, komut=False) == {}        # CFG_EN_AZ_BLOK altı


def test_wl_belirlenimci_ve_yapiya_duyarli():
    a = _fonk(1, blok=3, kenar=2, cfg_kenarlari=((0, 1), (1, 2)))
    b = _fonk(2, blok=3, kenar=2, cfg_kenarlari=((0, 1), (0, 2)))
    assert KO._wl(a) == KO._wl(_fonk(9, blok=3, kenar=2, cfg_kenarlari=((0, 1), (1, 2))))
    assert KO._wl(a) != KO._wl(b)


# ------------------------------------------------------------------------------------------------
# Uçtan uca: ürün eşleyicisiyle sentetik çift


def test_yayilim_yon_urun_eslesicisiyle():
    d = {"tekil dizgi bir", "ortak ikinci dizgi"}
    Q = _ikili("q", [_fonk(1, dizgiler={"tekil dizgi bir"}), _fonk(2, dizgiler={"başka kanıt"})],
               {1: ["foo"], 2: ["bar"]}, {1, 2})
    R = _ikili("r", [_fonk(11, dizgiler=set(d)), _fonk(12, dizgiler={"alakasız"})],
               {11: ["foo"], 12: ["baz"]}, set())
    s = KO.yayilim_yon(Q, R, E.KURAL)
    assert s["toplam"]["dogru"] == 1 and s["toplam"]["yanlis"] == 0
    assert s["capa_dizgi"]["dogru"] == 1


def test_eslestir_urun_modulunu_cagirir(monkeypatch):
    cagri = []
    monkeypatch.setattr(E, "esle", lambda Q, R, p: cagri.append((Q.kimlik, R.kimlik)) or E.Sonuc({}))
    Q = _ikili("q", [_fonk(1)], {}, set())
    R = _ikili("r", [_fonk(2)], {}, set())
    KO.eslestir(Q, R, E.KURAL)
    assert cagri == [("q", "r")]


def test_olcum_betiklerinde_eslesici_kopyasi_yok():
    """Olgu çıkarımı ve eşleme yalnız ürün modülünden: ölçüm betiklerinde eşleyici / olgu tanımı ve
    ``scripts/arge`` içe aktarımı yok."""
    yasak_tanim = {"esle", "statik_kanit", "ad_capalari", "tekil_dizgi_capalari", "calisma_alanindan",
                   "isaretci_yuvalari", "yuva_komsulari", "ortak_onek", "ortak_sonek"}
    for ad in ("kimlik_olc.py", "kimlik_veri.py"):
        agac = ast.parse((OLCUM / ad).read_text(encoding="utf-8"))
        tanimlar = {n.name for n in ast.walk(agac) if isinstance(n, ast.FunctionDef)}
        assert not (tanimlar & yasak_tanim), (ad, tanimlar & yasak_tanim)
        iceaktar = [n for n in ast.walk(agac) if isinstance(n, (ast.Import, ast.ImportFrom))]
        for n in iceaktar:
            mod = getattr(n, "module", None) or ""
            adlar = [a.name for a in n.names]
            assert not any(x in ("esle", "veri", "ikiz", "ciftler") for x in [mod, *adlar]), (ad, mod, adlar)


# ------------------------------------------------------------------------------------------------
# ayar koruması


def test_ayar_kesif_disi_grubu_reddeder():
    with pytest.raises(SystemExit):
        KO.ayar_korumasi("sinama_tmux")
    KO.ayar_korumasi("kesif_htop")      # hata yok


def test_ayar_main_kesif_disi_reddeder():
    with pytest.raises(SystemExit):
        KO.main(["ayar", "derleyici"])


def test_ayar_alt_komutu_kesif_disi_reddeder():
    with pytest.raises(SystemExit):
        KO.alt_ayar(["iyilestirme_o0"], argparse.Namespace())


# ------------------------------------------------------------------------------------------------
# Kökler (tek yer, ezilebilir)


def test_kok_ezme_girdi_onarim18_izler(tmp_path):
    eski = dict(V.KOKLER)
    try:
        V.kokleri_ayarla(girdi=tmp_path / "g")
        assert V.KOKLER["girdi"] == tmp_path / "g"
        assert V.KOKLER["onarim18"] == tmp_path / "g" / "onarim18"
        assert V.spec("macgcc/tmux")["kok"] == tmp_path / "g" / "gcc" / "kosu" / "tmux"
        assert V.spec("macgnu/gcat")["kok"].is_relative_to(tmp_path / "g" / "onarim18")
        with pytest.raises(KeyError):
            V.kokleri_ayarla(yok_boyle=tmp_path)
    finally:
        V.KOKLER.clear()
        V.KOKLER.update(eski)


def test_kok_ortam_degiskeni(monkeypatch, tmp_path):
    monkeypatch.setenv("KARADUL_KIMLIK_GIRDI", str(tmp_path / "ortam"))
    k = V.varsayilan_kokler()
    assert k["girdi"] == tmp_path / "ortam"
    assert k["onarim18"] == tmp_path / "ortam" / "onarim18"


def test_kok_ezmesi_coz():
    assert V.kok_ezmesi_coz(["girdi=/a", "s8 = /b"]) == {"girdi": "/a", "s8": "/b"}
    with pytest.raises(ValueError):
        V.kok_ezmesi_coz(["girdi"])


def test_s8_oneki_s8_kokune_gider(tmp_path):
    eski = dict(V.KOKLER)
    try:
        V.kokleri_ayarla(s8=tmp_path / "s8")
        assert V.spec("s8/debian/coreutils/cat")["kok"] == tmp_path / "s8" / "debian" / "coreutils" / "cat"
        assert V.spec("s8/debian/htop")["kok"] == tmp_path / "s8" / "debian" / "htop" / "htop"
        assert V.spec("debian/htop")["kok"] == eski["taban"] / "debian" / "htop" / "htop"
    finally:
        V.KOKLER.clear()
        V.KOKLER.update(eski)


def test_bilinmeyen_kimlik():
    with pytest.raises(ValueError):
        V.spec("yok/boyle")


def test_girdi_yok_sessiz_sifir_vermez(tmp_path):
    eski = dict(V.KOKLER)
    try:
        V.kokleri_ayarla(girdi=tmp_path)
        var, neden = V.girdi_var_mi("macgcc/tmux")
        assert not var and neden
        with pytest.raises(KO.GirdiYok):
            KO.Yukleyici()("macgcc/tmux")
        assert KO.alt_bsim([], argparse.Namespace())["durum"] == "girdi_yok"
    finally:
        V.KOKLER.clear()
        V.KOKLER.update(eski)


# ------------------------------------------------------------------------------------------------
# Grup ekleri


def test_taze_cu_ic_ve_pk4_on_s8(tmp_path):
    cu = tmp_path / "debian" / "coreutils"
    for i in range(30):
        (cu / f"p{i:02d}").mkdir(parents=True)
    t = KC.taze_cu_ic(tmp_path)
    assert t[0] == ("debian/coreutils/p05", "debian/coreutils/p06")
    assert [c[0] for c in t] == ["debian/coreutils/p05", "debian/coreutils/p15", "debian/coreutils/p25"]
    assert KC.sinama_cu_ic(tmp_path)[0][0] == "debian/coreutils/p00"
    assert "pk4_on_s8" in KC.TEK_YONLU
    assert all(q.startswith("s8/debian/") for q, _ in KC.CIFT_PK4_ON_S8)
    assert KC.program_adi("s8/debian/coreutils/cat") == "coreutils"
    assert "debian" not in KC.grup_adlari_kumesi(KC.CIFT_PK4_ON_S8)


def test_ozet_sha_sure_alani_disinda():
    a = {"x": [{"sure_sn": 1.0, "d": 1}]}
    b = {"x": [{"sure_sn": 9.0, "d": 1}]}
    assert KO.ozet_sha(KO._sure_siz(a)) == KO.ozet_sha(KO._sure_siz(b))
    assert KO.ozet_sha(KO._sure_siz(a)) != KO.ozet_sha(KO._sure_siz({"x": [{"d": 2}]}))
