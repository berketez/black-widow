"""PK-2 — kimlik hattının ürün modülü: olgu çıkarımı, çapalı yayılım eşleyicisi, ad ailesi.

Elle kurulmuş küçük çizgeler (plan ``kimlik/PLAN.md`` §3 PK-2, sınamalar a–h) + olgu çıkarımı + ölçüm
tanımlarıyla aynılık (bilinen ad, ad normalleştirmesi) + belirlenimcilik + ürüne giriş yok.
Araştırma betiğiyle eşdeğerlik ``scripts/arge/kimlik/esdegerlik.py`` ile ölçülür (``kimlik/PK-2.md``).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.kimlik import ad_ailesi as AA
from karadul.reconstruction.kimlik import esleyici as E
from karadul.reconstruction.kimlik import olgu as O

ROOT = Path(__file__).resolve().parents[1]
_OLCUM = ROOT / "scripts" / "measurement"


# ------------------------------------------------------------------ yardımcılar
def F(adres: int, ad: str | None = None, **kw) -> O.Fonksiyon:
    ad = ad or f"FUN_{adres:08x}"
    return O.Fonksiyon(adres, ad, not O.jenerik_ad(ad, [adres]), 16, **kw)


def ikili(fonklar: list[O.Fonksiyon], platform: str = O.ELF, yuva: dict | None = None) -> O.IkiliOlgusu:
    return O.IkiliOlgusu("sentetik", platform, Path("/yok"), None, {f.adres: f for f in fonklar}, {},
                         yuva_komsu=yuva if yuva is not None else {})


def esle_kural(Q, R, **degis):
    from dataclasses import replace
    return E.esle(Q, R, replace(E.KURAL, **degis))


# ------------------------------------------------------------------ (a), (b) tekil dizgi çapası
def test_a_tekil_dizgi_iki_tarafta_tekil_degilse_eslemez():
    Q = ikili([F(0x10, dizgiler={"ortak dizgi"})])
    R1 = ikili([F(0x20, dizgiler={"ortak dizgi"})])
    R2 = ikili([F(0x20, dizgiler={"ortak dizgi"}), F(0x30, dizgiler={"ortak dizgi"})])
    assert E.tekil_dizgi_capalari(Q, R1, E.KURAL) == {0x10: 0x20}
    assert E.tekil_dizgi_capalari(Q, R2, E.KURAL) == {}
    # kısa dizgi (< dizgi_min) çapa değil
    assert E.tekil_dizgi_capalari(ikili([F(0x10, dizgiler={"ab"})]), ikili([F(0x20, dizgiler={"ab"})]), E.KURAL) == {}


def test_b_celisen_oylar_eslemez():
    Q = ikili([F(0x10, dizgiler={"birinci dizgi", "ikinci dizgi"})])
    R = ikili([F(0x20, dizgiler={"birinci dizgi"}), F(0x30, dizgiler={"ikinci dizgi"})])
    assert E.tekil_dizgi_capalari(Q, R, E.KURAL) == {}
    s = E.esle(Q, R, E.KURAL)
    assert all(e.asama != E.ASAMA_DIZGI for e in s.esler.values())


# ------------------------------------------------------------------ (c) marj kapısı
def test_c_iki_esit_aday_eslenmez_aday_listesi_dolu():
    # dizgiler başvuruda iki fonksiyonda: çapa yok; yayılımda iki aday eşit puanlı
    Q = ikili([F(0x10, dizgiler={"alfa dizgi", "beta dizgi"})])
    R = ikili([F(0x20, dizgiler={"alfa dizgi", "beta dizgi"}), F(0x30, dizgiler={"alfa dizgi", "beta dizgi"})])
    s = E.esle(Q, R, E.KURAL)
    assert 0x10 not in s.esler
    assert [r for _p, _m, r in s.adaylar[0x10]] == [0x20, 0x30]
    assert s.adaylar[0x10][0][0] == s.adaylar[0x10][1][0]


# ------------------------------------------------------------------ (d) karşılıklı en iyi
def test_d_karsilikli_en_iyi_sarti():
    Q = ikili([F(0x10, iceaktarim={"alpha", "beta", "gamma"}), F(0x18, iceaktarim={"alpha", "beta"})])
    R = ikili([F(0x20, iceaktarim={"alpha", "beta"})])
    s = E.esle(Q, R, E.KURAL)
    # 0x10'un tek ve en iyi adayı 0x20, ama 0x20'nin en iyisi 0x18
    assert 0x10 not in s.esler
    assert s.esler[0x18].r == 0x20 and s.esler[0x18].asama == E.ASAMA_YAYILIM


# ------------------------------------------------------------------ (e) df eşlenenler düştükçe azalır
def test_e_ikinci_turda_eslenir_df_azalir():
    Q = ikili([F(0x10, iceaktarim={"foo", "bar"}), F(0x11, iceaktarim={"foo"}),
               F(0x12, iceaktarim={"foo", "baz"}), F(0x13, iceaktarim={"foo", "qux"})])
    R = ikili([F(0x20, iceaktarim={"foo", "bar"}), F(0x21, iceaktarim={"foo"}),
               F(0x22, iceaktarim={"foo", "baz"}), F(0x23, iceaktarim={"foo", "qux"})])
    s = E.esle(Q, R, E.KURAL)
    assert {q: e.r for q, e in s.esler.items()} == {0x10: 0x20, 0x11: 0x21, 0x12: 0x22, 0x13: 0x23}
    # tur 1'de foo'nun df'i 4 (ağırlık 1/log2 5 < kütle 0,5); üç eşleşmeden sonra df 1
    assert [s.esler[q].tur for q in (0x10, 0x12, 0x13)] == [1, 1, 1]
    assert s.esler[0x11].tur == 2


# ------------------------------------------------------------------ (f) içe aktarım normalleştirmesi
@pytest.mark.parametrize("ham, beklenen", [
    ("___snprintf_chk", None),            # oynak yerleşik (snprintf)
    ("__errno_location", "errno"),
    ("___error", "errno"),
    ("_fopen$DARWIN_EXTSN", "fopen"),
    ("__isoc99_sscanf", "sscanf"),
    ("___stack_chk_fail", None),          # gürültü
    ("_memcpy", None),
    ("xmalloc", "xmalloc"),
])
def test_f_norm_imp(ham, beklenen):
    assert E.norm_imp(ham) == beklenen


def test_f_errno_iki_platformda_ayni_kanit():
    assert E.norm_imp("__errno_location") == E.norm_imp("___error")


# ------------------------------------------------------------------ (g) tablo komşuluğu
def _tablo_cifti(fark: int):
    q0, q1 = F(0x10, dizgiler={"capa dizgisi"}), F(0x11)
    r0, r1 = F(0x20, dizgiler={"capa dizgisi"}), F(0x21)
    Q = ikili([q0, q1], yuva={0x11: [(fark, "f", 0x10)], 0x10: [(-fark, "f", 0x11)]})
    R = ikili([r0, r1], yuva={0x21: [(fark, "f", 0x20)], 0x20: [(-fark, "f", 0x21)]})
    return Q, R


def test_g_ayni_kayittaki_eslenmis_komsu_k_kaniti_uretir():
    s = E.esle(*_tablo_cifti(1), E.KURAL_V2)
    assert s.esler[0x10].asama == E.ASAMA_DIZGI
    assert s.esler[0x11].r == 0x21 and s.esler[0x11].asama == E.ASAMA_YAYILIM


def test_g_pencere_disindaki_komsu_kanit_uretmez():
    s = E.esle(*_tablo_cifti(E.KURAL_V2.yuva_pencere + 1), E.KURAL_V2)
    assert 0x10 in s.esler and 0x11 not in s.esler
    # v1 noktası tablo kanıtını hiç kullanmaz
    assert 0x11 not in E.esle(*_tablo_cifti(1), E.KURAL).esler


def test_g_tablo_dizgisi_t_kaniti_pencereyle():
    f = F(0x11)
    I = ikili([f], yuva={0x11: [(2, "d", "tablo dizgisi"), (9, "d", "uzak dizgi"), (1, "d", "kı")]})
    k = E.statik_kanit(f, E.KURAL_V2, I)
    assert ("t", "tablo dizgisi", 2) in k
    assert not any(x[0] == "t" and x[1] == "uzak dizgi" for x in k)
    assert not any(x[0] == "t" and x[1] == "kı" for x in k)          # dizgi_min
    assert not any(x[0] == "t" for x in E.statik_kanit(f, E.KURAL, I))


# ------------------------------------------------------------------ (h) ad ailesi
def _aile_kur(uye: int):
    R = ikili([F(0x100 + i, adlar=(f"tty_cmd_{i}",)) for i in range(uye)])
    Q = ikili([F(0x10)])
    s = E.Sonuc({}, {0x10: [(0.5, 1.0, 0x100 + i) for i in range(uye)]})
    return Q, R, s


def test_h_dokuz_uyeli_kume_aile_vermez():
    assert AA.aileler(*_aile_kur(9)) == {}


def test_h_sekiz_uyeli_aile_onekli():
    a = AA.aileler(*_aile_kur(8))[0x10]
    assert a.boy == 8 and not a.tek_aday and a.onek == "tty_cmd" and a.sonek == ""


def test_h_tek_uyeli_tek_aday():
    a = AA.aileler(*_aile_kur(1))[0x10]
    assert a.tek_aday and a.boy == 1 and a.onek == "" and a.sonek == ""


def test_h_kanitsiz_aile_yok():
    Q, R, _ = _aile_kur(3)
    assert AA.aileler(Q, R, E.Sonuc({}, {0x10: [(0.2, 1.0, 0x100), (0.2, 1.0, 0x101)]})) == {}
    assert AA.aileler(Q, R, E.Sonuc({}, {0x10: [(0.5, 0.4, 0x100), (0.5, 0.4, 0x101)]})) == {}


def test_h_ortak_sonek():
    assert AA.ortak_sonek(["Panel_delete", "Meter_delete"]) == "delete"
    assert AA.ortak_onek(["a_b", "c_d"]) == ""


# ------------------------------------------------------------------ ad çapası
def test_ad_capasi_tekil_ad_ve_macho_alt_cizgi():
    Q = ikili([F(0x10, "_usage"), F(0x11, "_cift")], platform=O.MACHO)
    R = ikili([F(0x20, adlar=("usage",)), F(0x21, adlar=("cift",)), F(0x22, adlar=("cift",))])
    assert E.ad_capalari(Q, R) == {0x10: 0x20}
    # ELF'te baştaki _ soyulmaz
    Qe = ikili([F(0x10, "_usage")], platform=O.ELF)
    assert E.ad_capalari(Qe, R) == {}


# ------------------------------------------------------------------ ölçüm tanımlarıyla aynılık
_ADLAR = ["FUN_00012345", "sub_1a2b", "thunk_FUN_00401000", "LAB_00401000", "caseD_1f", "switchD_00401000",
          "_INIT_0", "_FINI_1", "_DT_INIT", "entry", "main", "usage", "leaf_2de0", "read_fd_3144", "helper_beef",
          "", "  ", "DAT_0040", "PTR_0040", "param_1", "uVar3", "local_10", "var_1f", "field_0x8",
          "xmalloc", "Panel_delete", "entry_point", "FUN_zz", "_start", "close_stdout"]
_ADRESLER = [0x12345, 0x401000, 0x2de0, 0x103144, 0xbeef, 0x5000]


def _f1():
    sys.path.insert(0, str(_OLCUM))
    try:
        import function_f1
    finally:
        sys.path.remove(str(_OLCUM))
    return function_f1


def _ks1():
    sys.path.insert(0, str(_OLCUM))
    try:
        import ks1_olc
    finally:
        sys.path.remove(str(_OLCUM))
    return ks1_olc


@pytest.mark.parametrize("ad", _ADLAR)
@pytest.mark.parametrize("adres", _ADRESLER)
def test_jenerik_ad_olcumdeki_tanimla_ayni(ad, adres):
    assert O.jenerik_ad(ad, [adres]) == _f1().is_generic_name(ad, [adres])


def test_jenerik_ad_urun_tanimindan_farkli():
    """``_INIT_`` / ``entry`` ürünün ``_is_unnamed``'inde bilinen, ölçüm tanımında jenerik (PK-2 E4)."""
    from karadul.pipeline.steps._feedback_naming_candidates import _is_unnamed
    for ad in ("entry", "_INIT_0", "_DT_FINI"):
        assert O.jenerik_ad(ad) and not _is_unnamed(ad)


@pytest.mark.parametrize("ad", ["_foo", "foo.cold.1", "_foo.constprop.0.isra.0", "_OUTLINED_FUNCTION_3", "bar",
                                "baz.part.2", "_qux.llvm.123"])
@pytest.mark.parametrize("platform", [O.ELF, O.MACHO])
def test_ad_normal_olcumdeki_tanimla_ayni(ad, platform):
    ks1 = _ks1()
    p = ks1.PLATFORM_MAC if platform == O.MACHO else ks1.PLATFORM_DEBIAN
    a = ks1.platform_adi(ad, p)
    t = ks1.klon_tabani(a)
    beklenen = "" if t == "" else (t if t is not None else a)
    assert O.ad_normal(ad, platform) == beklenen


# ------------------------------------------------------------------ olgu çıkarımı (sentetik çalışma alanı)
def _yaz(d: Path, ad: str, icerik) -> None:
    (d / ad).write_text(json.dumps(icerik) if not isinstance(icerik, str) else icerik, encoding="utf-8")


@pytest.fixture
def calisma_alani(tmp_path: Path) -> Path:
    st = tmp_path / "ws" / "static"
    (st / "ghidra_output").mkdir(parents=True)
    (tmp_path / "ws" / "raw").mkdir()
    _yaz(st, "ghidra_functions.json", {"functions": [
        {"address": "0x1000", "name": "FUN_00001000", "is_thunk": False, "size": 10},
        {"address": "0x2000", "name": "_main", "is_thunk": False, "size": 20},
        {"address": "0x3000", "name": "thunk_FUN_00001000", "is_thunk": True},
        {"address": "0x4000", "name": "_printf", "is_thunk": True},
        {"address": "0x5000", "name": "entry", "is_thunk": False, "size": 4},
        {"address": "0x6000", "name": "FUN_00006000", "is_thunk": True},
        {"address": "0x7000", "name": "_puts", "is_thunk": True},
    ]})
    _yaz(st, "ghidra_call_graph.json", {"edges": [
        {"from": "0x2000", "to": "0x3000"}, {"from": "0x3000", "to": "0x1000"},
        {"from": "0x2000", "to": "0x4000"}, {"from": "0x1000", "to": "0x6000"}, {"from": "0x6000", "to": "0x7000"},
        {"from": "0x1000", "to": "0x1000"},
    ]})
    _yaz(st, "ghidra_strings.json", {"strings": [
        {"address": "0x9000", "value": "merhaba dunya", "xrefs": [{"from_func_addr": "0x1000"}]},
        {"address": "0x9100", "value": "", "xrefs": [{"from_func_addr": "0x2000"}]},
    ]})
    _yaz(st, "ghidra_xrefs.json", {"function_xrefs": {"0x2000": {"strings_used": [{"value": "eski kusak"}]}}})
    _yaz(st, "ghidra_cfg.json", {"functions": [{"address": "0x1000", "block_count": 2, "edge_count": 1, "blocks": [
        {"start_address": "0x1000", "mnemonics": ["mov", "ret"]},
        {"start_address": "0x1004", "mnemonics": ["mov"]}],
        "edges": [{"from_block": "0x1000", "to_block": "0x1004"}, {"from_block": "0x1000", "to_block": "0x9"}]}]})
    _yaz(st / "ghidra_output", "pcode.jsonl",
         json.dumps({"a": "0x1000", "ops": [["LOAD", None, [[2, 123], [2, 77]]],
                                            ["INT_ADD", None, [[2, 99], [1, 5], None]]]}) + "\n"
         + json.dumps({"a": "0x2000", "ops": [["STORE", None, [[2, 456], [0, 1], [2, 7]]]]}) + "\n")
    return st


def test_olgu_calisma_alanindan(calisma_alani: Path):
    I = O.calisma_alanindan(calisma_alani, platform=O.MACHO)
    assert set(I.fonk) == {0x1000, 0x2000, 0x5000}
    f1, mn, en = I.fonk[0x1000], I.fonk[0x2000], I.fonk[0x5000]
    assert (f1.bilinen, mn.bilinen, en.bilinen) == (False, True, False)
    assert mn.adlar == ("main",) and f1.adlar == () and en.adlar == ()
    # thunk_FUN → iç fonksiyon; jenerik thunk zinciri → dış ad; kendine çağrı sayılmaz
    assert mn.cagrilan == {0x1000} and f1.cagiran == {0x2000} and f1.cagrilan == set()
    assert mn.iceaktarim == {"_printf"} and f1.iceaktarim == {"_puts"}
    # iki dizgi kaynağı birleşir; boş dizgi yok
    assert f1.dizgiler == {"merhaba dunya"} and mn.dizgiler == {"eski kusak"}
    # LOAD / STORE'un ilk girdisi (uzay kimliği) sabit değil
    assert f1.sabitler == {77, 99} and mn.sabitler == {7}
    assert (f1.blok, f1.kenar, f1.komutlar, f1.cfg_kenarlari) == (2, 1, (("mov", 2), ("ret", 1)), ((0, 1),))
    assert I.kunye["thunk"] == 4 and I.kunye["bilinen"] == 1


def test_olgu_pcode_kapali(calisma_alani: Path):
    I = O.calisma_alanindan(calisma_alani, pcode=False)
    assert I.fonk[0x1000].sabitler == set()


def test_olgu_platform_ikiliden(calisma_alani: Path):
    raw = calisma_alani.parent / "raw"
    (raw / "hedef").write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 60)
    I = O.calisma_alanindan(calisma_alani)
    assert I.platform == O.MACHO and I.ikili_yolu == raw / "hedef"
    (raw / "hedef").write_bytes(b"\x7fELF" + b"\0" * 60)
    assert O.calisma_alanindan(calisma_alani).platform == O.ELF
    (raw / "hedef").unlink()
    J = O.calisma_alanindan(calisma_alani)
    assert J.platform == O.BILINMIYOR and J.ikili_yolu is None
    assert J.fonk[0x2000].adlar == ("_main",)          # biçim bilinmeden _ soyulmaz


def test_yuva_ikili_yoksa_bos_ve_nedenli(calisma_alani: Path):
    I = O.calisma_alanindan(calisma_alani)
    assert O.isaretci_yuvalari(I) == [] and I.yuva_durumu == O.YUVA_IKILI_YOK
    assert O.yuva_komsulari(I) == {} and I.kunye["yuva"] == 0


def test_yuva_okunamayan_bicim_desteklenmiyor(calisma_alani: Path):
    raw = calisma_alani.parent / "raw"
    (raw / "hedef").write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 12)
    I = O.calisma_alanindan(calisma_alani)
    assert O.isaretci_yuvalari(I) == [] and I.yuva_durumu.startswith(O.YUVA_DESTEKLENMIYOR)


def test_yuva_komsulari_pencere_ve_kesik_tablo(calisma_alani: Path, monkeypatch):
    I = O.calisma_alanindan(calisma_alani)
    B = O.YUVA_BOYU
    yuvalar = [(0x8000, 0x1000), (0x8000 + B, 0x9000), (0x8000 + 2 * B, 0x2000),
               # 17 yuva boşluk: tablo kesilir
               (0x8000 + 19 * B, 0x5000)]
    monkeypatch.setattr(O, "isaretci_yuvalari", lambda olgu: yuvalar)
    k = O.yuva_komsulari(I)
    assert k[0x1000] == [(1, "d", "merhaba dunya"), (2, "f", 0x2000)]
    assert k[0x2000] == [(-1, "d", "merhaba dunya"), (-2, "f", 0x1000)]
    assert k[0x5000] == []
    assert (I.kunye["yuva"], I.kunye["yuva_fonk"], I.kunye["yuva_dizgi"]) == (4, 3, 1)


# ------------------------------------------------------------------ belirlenimcilik
_TOHUM_BETIGI = r"""
import json, sys
from pathlib import Path
from karadul.reconstruction.kimlik import esleyici as E, olgu as O, ad_ailesi as AA
def F(a, **kw):
    return O.Fonksiyon(a, f"FUN_{a:08x}", False, 16, **kw)
def I(fs, y):
    return O.IkiliOlgusu("t", O.ELF, Path("/yok"), None, {f.adres: f for f in fs}, {}, yuva_komsu=y)
q = [F(0x10 + i, dizgiler={f"dizgi {i % 7}", f"ozel {i}" if i % 3 else "ortak"}, iceaktarim={f"imp{i % 5}"},
       sabitler={100 + i % 4}, adlar=(f"ad_{i}",)) for i in range(40)]
r = [F(0x200 + i, dizgiler={f"dizgi {i % 7}", f"ozel {i}" if i % 3 else "ortak"}, iceaktarim={f"imp{i % 5}"},
       sabitler={100 + i % 4}, adlar=(f"ad_{i}",)) for i in range(40)]
for x in q[1:]:
    x.cagiran.add(q[0].adres); q[0].cagrilan.add(x.adres)
for x in r[1:]:
    x.cagiran.add(r[0].adres); r[0].cagrilan.add(x.adres)
yq = {f.adres: [(1, "f", f.adres + 1)] for f in q[:-1]}
yr = {f.adres: [(1, "f", f.adres + 1)] for f in r[:-1]}
out = {}
for ad, p in E.NOKTALAR.items():
    Q, R = I(q, yq), I(r, yr)
    s = E.esle(Q, R, p)
    out[ad] = [sorted((e.q, e.r, e.asama, e.tur, repr(e.puan), repr(e.kutle), repr(e.wq), repr(e.wr))
                      for e in s.esler.values()),
               sorted((k, [(repr(a), repr(b), c) for a, b, c in v]) for k, v in s.adaylar.items()),
               sorted((k, list(v.uyeler), list(v.adlar)) for k, v in AA.aileler(Q, R, s).items())]
print(json.dumps(out, sort_keys=True))
"""


def test_belirlenimcilik_hash_tohumundan_bagimsiz():
    cikti = []
    for tohum in ("0", "1", "12345"):
        ortam = dict(os.environ, PYTHONHASHSEED=tohum, PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-c", _TOHUM_BETIGI], cwd=ROOT, env=ortam, capture_output=True,
                           text=True, timeout=120)
        assert r.returncode == 0, r.stderr[-2000:]
        cikti.append(r.stdout)
    assert cikti[0] == cikti[1] == cikti[2]
    assert json.loads(cikti[0])["kural"][0], "sınama çizgesinde hiç eşleme yok"


# ------------------------------------------------------------------ noktalar ve ürüne giriş yok
def test_dondurulmus_noktalar():
    assert (E.KURAL.T, E.KURAL.marj, E.KURAL.kutle) == (0.3, 0.1, 0.5)
    assert E.TUTUCU.kutle == 1.0 and E.TUTUCU_V2.kutle == 1.0
    assert set(E.KURAL_V2.turler) == {"d", "i", "s", "v", "^", "t", "k"} and E.KURAL_V2.yuva_pencere == 8
    assert E.KURAL_V2.c("t") == 0.5 and E.KURAL.c("s") == 1.0 and E.Param().c("s") == 0.5
    assert list(E.NOKTALAR) == ["kural", "tutucu", "kural_v2", "tutucu_v2"]
    assert AA.AILE == AA.AileParam(0.3, 0.5, 0.2, 8)


def test_urune_giris_yok():
    """Yeni modülleri hiçbir ürün akışı içe aktarmaz (PK-4 bağlar); paket ``__init__``'i de yüklemez.

    İzinli tek giriş (PK-4c): eski ``BinaryDiffer`` yolu başvuru adını ``olgu.ad_normal`` ile C adına indirir
    (çapalı kanalın kuralı; kopya kural yazılmasın diye).
    """
    desen = re.compile(r"kimlik(?:\.|\s+import\s+.*\b)(?:olgu|esleyici|ad_ailesi)\b")
    kimlik_dizini = ROOT / "karadul" / "reconstruction" / "kimlik"
    izinli = {"karadul/pipeline/steps/_feedback_naming_bindiff.py"}
    bulunan = []
    for yol in (ROOT / "karadul").rglob("*.py"):
        if yol.parent == kimlik_dizini or yol.relative_to(ROOT).as_posix() in izinli:
            continue
        if desen.search(yol.read_text(encoding="utf-8", errors="replace")):
            bulunan.append(str(yol.relative_to(ROOT)))
    assert bulunan == []
    init = (kimlik_dizini / "__init__.py").read_text(encoding="utf-8")
    assert "import" not in init.replace("__all__", "")
