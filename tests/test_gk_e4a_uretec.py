"""GK-E4a — K2'nin yönlendirilmiş girdi üreteci (G-6) ve kapsam kapısı (G-8).

Saf kısımlar (komut çözümü, kaynak arama, yönlendirme, kip, kapı kararı) Ghidra'sız sınanır. Yapay
çiftler (GK-Z1'in gösterdiği yanlış kabul sınıfları: eşitlik sınırı, ``switch`` kolu, tek tip bayt
dizisi, bellekteki geçersiz işaretçi, sıfır alanlar, çağrı dönüşü) öykünücüyle
(``KARADUL_OYKUN_TESTI=1``; yoksa atlanır). Hiçbir nesne işlemcide çalıştırılmaz: clang yalnız derler.
"""
from __future__ import annotations

import ast
import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

KOK = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")
OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")


@pytest.fixture(autouse=True)
def _ontanim(monkeypatch):
    """Her test öntanımlı anahtarlarla başlar (başka test kapatmış olabilir)."""
    for ad, deger in zip(("YAPILI_BELLEK", "YONLU_KIYAS", "TUZAK_ONARIMI", "KAPSAM_KAPISI"), O.URETEC_ADIMLARI["kapi"]):
        monkeypatch.setattr(O, ad, deger)


# ---------------------------------------------------------------- komut çözümü
def test_kiyas_coz_anlik_ve_yazmac():
    assert O.kiyas_coz(0x71000C3F) == ("kiyas", 32, 1, ("imm", 3))            # cmp w1, #3
    assert O.kiyas_coz(0xF1000C3F) == ("kiyas", 64, 1, ("imm", 3))            # cmp x1, #3
    assert O.kiyas_coz(0x7140043F) == ("kiyas", 32, 1, ("imm", 0x1000))       # cmp w1, #1, lsl #12
    assert O.kiyas_coz(0x3100043F) == ("kiyas", 32, 1, ("imm", 0xFFFFFFFF))   # cmn w1, #1  ⇔  w1 == −1
    assert O.kiyas_coz(0x6B09011F) == ("kiyas", 32, 8, ("reg", 9, None))      # cmp w8, w9
    assert O.kiyas_coz(0xEB29C11F) == ("kiyas", 64, 8, ("reg", 9, 6))         # cmp x8, w9, sxtw
    assert O.kiyas_coz(0x71000C28) == ("kiyas", 32, 1, ("imm", 3))            # subs w8, w1, #3 (bayrak kurar)
    assert O.kiyas_coz(0x51000C28) is None                                    # sub w8, w1, #3 (bayrak yok)
    assert O.kiyas_coz(0x4B09011F) is None                                    # sub (yazmaç), S yok
    assert O.kiyas_coz(0x6B09051F) is None                                    # cmp w8, w9, lsl #1 (kaydırmalı)
    assert O.kiyas_coz(0xF1000FFF) is None                                    # cmp sp, #3


def test_kiyas_coz_kosullu_sifir_bit_maske():
    assert O.kiyas_coz(0x7A400824) == ("kiyas", 32, 1, ("imm", 0))            # ccmp w1, #0, #4, eq
    assert O.kiyas_coz(0x7A420024) == ("kiyas", 32, 1, ("reg", 2, None))      # ccmp w1, w2, #4, eq
    assert O.kiyas_coz(0x3A410824) == ("kiyas", 32, 1, ("imm", 0xFFFFFFFF))   # ccmn w1, #1, #4, eq
    assert O.kiyas_coz(0xB4000048) == ("sifir", 64, 8, None)                  # cbz x8
    assert O.kiyas_coz(0x35000048) == ("sifir", 32, 8, None)                  # cbnz w8
    assert O.kiyas_coz(0x36100041) == ("bit", 64, 1, 2)                       # tbz w1, #2
    assert O.kiyas_coz(0xB7080041) == ("bit", 64, 1, 33)                      # tbnz x1, #33
    assert O.kiyas_coz(0x7200043F) == ("maske", 32, 1, 0x3)                   # tst w1, #3
    assert O.kiyas_coz(0x1200043F) is None                                    # and (bayrak yok)
    assert O.kiyas_coz(0xD65F03C0) is None                                    # ret


def test_bit_maskesi():
    assert O.bit_maskesi(0, 0, 0, 0) == 0x1
    assert O.bit_maskesi(1, 1, 0, 7) == 0xFF
    assert O.bit_maskesi(0, 0, 24, 7) == 0xFF00
    assert O.bit_maskesi(1, 0, 0, 0x3C) == 0x5555555555555555              # 2 bitlik öğe
    assert O.bit_maskesi(0, 1, 0, 0) is None                                 # 32 bitte N = 1 geçersiz
    assert O.bit_maskesi(1, 1, 0, 63) is None                                # hepsi bir: ayrılmış


def test_islenen_genislet_ve_etiket():
    assert O.islenen_genislet(0x1FF, 0) == 0xFF and O.islenen_genislet(0x80, 4) == O.MASKE64 - 0x7F
    assert O.islenen_genislet(0x1_0000_0001, 2) == 1 and O.islenen_genislet(5, None) == 5
    e = O.kiyas_etiketi
    assert [e("kiyas", 32, a, 3, None) for a in (3, 4, 2, 9, 0)] == ["0", "+1", "-1", ">", "<"]
    assert e("kiyas", 32, 0xFFFFFFFF, 0, None) == "-1"                       # sarmalı komşu
    assert (e("sifir", 64, 0, 0, None), e("sifir", 64, 7, 0, None)) == ("0", "n")
    assert (e("bit", 64, 4, 0, 2), e("bit", 64, 3, 0, 2)) == ("b1", "b0")
    assert (e("maske", 32, 4, 0, 3), e("maske", 32, 2, 0, 3)) == ("m0", "m1")
    assert set(O.KIYAS_HEDEFLERI) == {"kiyas", "sifir", "bit", "maske"}


# ---------------------------------------------------------------- taban girdileri değişmedi (geriye gitme yok)
def test_taban_girdileri_gk_e1_ile_ayni():
    """64 taban girdisi GK-E1'in girdileriyle birebir: tabanın hükümleri yapım gereği değişmez."""
    g = O.girdiler_uret((3, 100, 1010))
    imza = hashlib.sha256(repr([(x.dizin, x.tohum, x.yazmaclar, x.ortusme) for x in g]).encode()).hexdigest()
    assert imza.startswith("5d3bf9d9bee371e8")
    assert all((x.kip, x.bellek, x.donus, x.koken) == ("", (), (), "taban") for x in g)
    assert O.kip_sozcugu("", 7, 2, 0x3000_1003, (3,)) == O.bellek_sozcugu(7, 2, 0x3000_1003, (3,))


# ---------------------------------------------------------------- yapılı bellek
def test_kip_sozcugu_kipler():
    k = O.kip_sozcugu
    assert k("sifir", 1, 0, 0x3000_0000, ()) == 0
    assert k("tek:41", 1, 0, 0x3000_0000, ()) == 0x4141414141414141
    assert k("tek:ff", 1, 3, 0x3000_0008, ()) == O.MASKE64
    p = k("isaretci", 1, 0, 0x3000_0010, ())
    assert Y.BOLGE_TABANI <= p < Y.BOLGE_SINIRI and p % 8 == 0
    v = k("kucuk", 1, 0, 0x3000_0018, ())
    assert (v & 0xFFFFFFFF) < 3 and (v >> 32) < 3
    # utf8: adresle dizilen geçerli çok baytlı diziler (hizadan bağımsız süreklilik)
    dizi = b"".join(k("utf8", 1, 0, 0x3000_0000 + 8 * i, ()).to_bytes(8, "little") for i in range(3))
    assert dizi[:12] == O.UTF8_ORNEGI and dizi[12:24] == O.UTF8_ORNEGI
    O.UTF8_ORNEGI.decode("utf-8")
    assert k("metin", 1, 0, 0x3000_0000, ()) == int.from_bytes(O.METIN_ORNEGI[:8], "little")
    assert k("sifir", 1, 0, 0x3000_0005, ()) == k("sifir", 1, 0, 0x3000_0000, ())      # hizalama içeride


def test_yapili_girdiler_kip_ve_duzen():
    y = O.yapili_girdiler((3,))
    assert len(y) == O.N_YAPILI == 16 and [g.dizin for g in y] == list(range(O.N_GIRDI, O.N_GIRDI + 16))
    assert [g.kip for g in y[:8]] == list(O.YAPILI_KIPLER) and all(g.koken == "yapılı" for g in y)
    x = dict(y[0].yazmaclar)
    assert len({x[f"x{r}"] for r in range(8)}) == 8                           # sekiz ayrı bölge
    assert all(Y.BOLGE_TABANI <= x[f"x{r}"] < Y.BOLGE_SINIRI for r in range(8))
    x = dict(y[8].yazmaclar)
    assert Y.BOLGE_TABANI <= x["x0"] < Y.BOLGE_SINIRI and all(x[f"x{r}"] <= 16 for r in range(2, 8))
    assert x["x30"] == Y.DONUS_ADRESI and x["sp"] == Y.YIGIN_UST
    assert O.yapili_girdiler((3,)) == y                                       # belirlenimci


def test_donus_uygula():
    etki = O.cagri_etkisi(5, 0, ())
    assert O.donus_uygula(etki, "", {}, 5, 0) == etki
    assert O.donus_uygula(etki, "sifir", {}, 5, 0)[:2] == [("x0", 0), ("x1", 0)]
    p = O.donus_uygula(etki, "isaretci", {}, 5, 0)[0][1]
    assert Y.BOLGE_TABANI <= p < Y.BOLGE_SINIRI
    y = O.donus_uygula(etki, "sifir", {(0, "x0"): 7}, 5, 0)
    assert y[:2] == [("x0", 7), ("x1", 0)] and y[2:] == etki[2:]              # yönlendirme kipten sonra
    assert O.donus_uygula(etki, "", {(1, "x0"): 7}, 5, 0) == etki             # başka çağrının dönüşü


# ---------------------------------------------------------------- yönlendirme
def _taban(i=0):
    return O.girdiler_uret((3, 100, 1010))[i]


def test_yonlendir_yazmac_bellek_donus():
    g = _taban()
    x1 = dict(g.yazmaclar)["x1"]
    y = O.yonlendir(g, ("x", 1), 32, 1010, (), "kıyas")
    assert dict(y.yazmaclar)["x1"] == (x1 & ~0xFFFFFFFF) | 1010 and y.koken == "kıyas" and y.tohum == g.tohum
    assert [v for r, v in y.yazmaclar if r != "x1"] == [v for r, v in g.yazmaclar if r != "x1"]
    # bellek: 4 baytlık alan, sözcüğün ortasında; öbür baytlar girdinin kendi içeriği
    adres = Y.BOLGE_TABANI + 0x1004
    eski = O.kip_sozcugu("", g.tohum, 0, adres, ())
    y = O.yonlendir(g, ("bellek", 0, adres, 4), 32, 0xAABBCCDD, (), "kıyas")
    assert dict(y.bellek) == {(0, adres & ~7): (eski & 0xFFFFFFFF) | (0xAABBCCDD << 32)}
    # iki sözcüğe taşan 8 baytlık yükleme
    y2 = O.yonlendir(g, ("bellek", 1, adres, 8), 64, 0x1122334455667788, (), "tuzak")
    d = dict(y2.bellek)
    assert set(d) == {(1, adres & ~7), (1, (adres & ~7) + 8)}
    assert d[(1, adres & ~7)] >> 32 == 0x55667788 and d[(1, (adres & ~7) + 8)] & 0xFFFFFFFF == 0x11223344
    # ikinci yönlendirme birincinin üstüne biner (zincir)
    y3 = O.yonlendir(y, ("bellek", 0, adres & ~7, 1), 8, 0x7F, (), "kıyas")
    assert dict(y3.bellek)[(0, adres & ~7)] == (eski & 0xFFFFFF00) | 0x7F | (0xAABBCCDD << 32)
    y4 = O.yonlendir(g, ("donus", 2, "x0"), 64, 0, (), "kıyas")
    assert y4.donus == (((2, "x0"), 0),)
    assert O.girdi_imzasi(y) != O.girdi_imzasi(g) and O.girdi_imzasi(O.yonlendir(g, ("x", 1), 32, x1, (), "x")) == \
        O.girdi_imzasi(g)


def _iz(kiyas=(), yukleme=(), donus=()):
    return O.Iz(list(kiyas), list(yukleme), list(donus))


def test_kaynak_bul_oncelik_ve_dogrusal():
    g = _taban()
    x = dict(g.yazmaclar)
    u = O.Uretec((100, 1010))
    # birebir: yazmaç
    assert u.kaynak_bul(g, _iz(), x["x1"] & 0xFFFFFFFF, 32) == [(("x", 1), 32, 0)] or \
        u.kaynak_bul(g, _iz(), x["x1"] & 0xFFFFFFFF, 32)[0][0][0] in ("x",)
    # en yakın yükleme önce; aynı adres bir kez
    iz = _iz(yukleme=[(0, 0x3000_0000, 4, 77), (0, 0x3000_0010, 1, 77), (0, 0x3000_0010, 1, 77)])
    assert u.kaynak_bul(g, iz, 77, 32) == [(("bellek", 0, 0x3000_0010, 1), 8, 0), (("bellek", 0, 0x3000_0000, 4), 32, 0)]
    # işaret genişletmeli bayt yüklemesi
    assert u.kaynak_bul(g, _iz(yukleme=[(0, 0x3000_0000, 1, 0x80)]), 0xFFFFFF80, 32) == \
        [(("bellek", 0, 0x3000_0000, 1), 8, 0)]
    # çağrı dönüşü
    assert u.kaynak_bul(g, _iz(donus=[(0, 0xDEAD, 1)]), 0xDEAD, 64)[0] == (("donus", 0, "x0"), 64, 0)
    # doğrusal: işlenen = x1 − 100 (switch tablosu öncesi ``sub w8, w1, #100``)
    hedef = (x["x1"] - 100) & 0xFFFFFFFF
    assert u.kaynak_bul(g, _iz(), hedef, 32) == [(("x", 1), 32, -100)]
    assert O.Uretec(()).kaynak_bul(g, _iz(), hedef, 32) == []                # sabit kümesinde yoksa eşleşmez
    assert u.kaynak_bul(g, _iz(), 0x1234_5678_9ABC, 64) == []


def test_uretec_esitlik_ve_komsulari_kaynaga_yazar():
    """GK-Z1 sınıfı: ``x1 == 3`` hiç üretilmemişti; karşılaştırma görülünce 2, 3, 4 x1'e yazılır."""
    g = next(t for t in O.girdiler_uret((3,)) if dict(t.yazmaclar)["x1"] > 100)
    x1 = dict(g.yazmaclar)["x1"]
    u = O.Uretec((3,))
    u.gozle("a", g, _iz(kiyas=[(0x100010, "kiyas", 64, x1, 3, None, False)]), O.Gozlem(son="dönüş"))
    assert sorted(dict(q.yazmaclar)["x1"] for q in u.kuyruk)[:5] == [0, 1, 2, 3, 4]      # ±1 + aralık 0…3
    assert {q.koken for q in u.kuyruk} == {"kıyas", "aralık"}
    ilk = u.sonraki(80)
    assert ilk.dizin == 80 and dict(ilk.yazmaclar)["x1"] == 3 and u.uretilen == 1
    # hedef görülünce yeniden önerilmez (kapsam geri beslemesi)
    u2 = O.Uretec((3,))
    for a in (3, 2, 4):
        u2.gozle("a", g, _iz(kiyas=[(0x100010, "kiyas", 64, a, 300, None, False)]), O.Gozlem(son="dönüş"))
    once = len(u2.kuyruk)
    u2.gozle("a", g, _iz(kiyas=[(0x100010, "kiyas", 64, 299, 300, None, False), (0x100010, "kiyas", 64, 300, 300, None, False),
                                (0x100010, "kiyas", 64, 301, 300, None, False)]), O.Gozlem(son="dönüş"))
    u2.gozle("a", g, _iz(kiyas=[(0x100010, "kiyas", 64, x1, 300, None, False)]), O.Gozlem(son="dönüş"))
    assert len(u2.kuyruk) == once and u2.ozet()["kiyas_tam"] == {"a": 1}


def test_uretec_deneme_siniri_ve_butce():
    g = O.girdiler_uret((3,))
    u = O.Uretec((3,), n_yonlu=4)
    for t in g[:10]:
        u.gozle("a", t, _iz(kiyas=[(0x100010, "kiyas", 64, dict(t.yazmaclar)["x1"], 0x777, None, False)]),
                O.Gozlem(son="dönüş"))
    assert len(u.kuyruk) == 4                                                 # bütçe: en çok n_yonlu
    assert all(u.deneme[("a", 0x100010, h)] <= O.HEDEF_DENEME for h in ("0", "-1", "+1"))
    assert [u.sonraki(i) is not None for i in range(6)] == [True] * 4 + [False] * 2
    u = O.Uretec((3,), n_yonlu=100)                                          # bütçe geniş: sınırı deneme sayısı koyar
    for t in g[:10]:
        u.gozle("a", t, _iz(kiyas=[(0x100010, "kiyas", 64, dict(t.yazmaclar)["x1"], 0x777, None, False)]),
                O.Gozlem(son="dönüş"))
    assert len(u.kuyruk) == 3 * O.HEDEF_DENEME


def test_uretec_ikinci_islenen_yazmac_sifir_bit_maske():
    g = _taban(1)
    x = dict(g.yazmaclar)
    u = O.Uretec(())
    # a'nın kaynağı yok (hesaplanmış), b bir argüman: b'nin kaynağı a − d olur
    u.gozle("b", g, _iz(kiyas=[(0x100020, "kiyas", 64, 0x5555_0000_1111, x["x2"], None, True)]), O.Gozlem(son="dönüş"))
    assert sorted(dict(q.yazmaclar)["x2"] for q in u.kuyruk) == [0x5555_0000_1110, 0x5555_0000_1111, 0x5555_0000_1112]
    u = O.Uretec(())
    iz = _iz(kiyas=[(0x100030, "sifir", 64, 0x4242, 0, None, False)], yukleme=[(0, 0x3000_0040, 8, 0x4242)])
    u.gozle("a", g, iz, O.Gozlem(son="dönüş"))
    assert [dict(q.bellek)[(0, 0x3000_0040)] for q in u.kuyruk] == [0]        # "n" zaten görüldü
    u = O.Uretec(())
    iz = _iz(kiyas=[(0x100030, "sifir", 64, 0, 0, None, False)], yukleme=[(0, 0x3000_0040, 8, 0)])
    u.gozle("a", g, iz, O.Gozlem(son="dönüş"))
    (q,) = u.kuyruk
    assert Y.BOLGE_TABANI <= dict(q.bellek)[(0, 0x3000_0040)] < Y.BOLGE_SINIRI   # 64 bitte sıfır dışı = işaretçi
    u = O.Uretec(())
    u.gozle("a", g, _iz(kiyas=[(0x100040, "bit", 64, x["x3"], 0, 5, False)]), O.Gozlem(son="dönüş"))
    assert [dict(q.yazmaclar)["x3"] for q in u.kuyruk] == [x["x3"] ^ 32]
    u = O.Uretec(())
    u.gozle("a", g, _iz(kiyas=[(0x100050, "maske", 64, x["x4"], 0, 0xF0, False)]), O.Gozlem(son="dönüş"))
    assert len(u.kuyruk) == 1 and dict(u.kuyruk[0].yazmaclar)["x4"] in (x["x4"] & ~0xF0, x["x4"] | 0xF0)


def test_uretec_anahtarlar_kapaliyken_oneri_yok(monkeypatch):
    g = _taban()
    monkeypatch.setattr(O, "YONLU_KIYAS", False)
    monkeypatch.setattr(O, "TUZAK_ONARIMI", False)
    u = O.Uretec((3,))
    u.gozle("a", g, _iz(kiyas=[(0x100010, "kiyas", 64, dict(g.yazmaclar)["x1"], 3, None, False)]),
            O.Gozlem(son="tuzak", tuzak_adresi=0x18))
    assert not u.kuyruk and u.ozet()["kiyas_noktasi"] == {"a": 1}             # kapsam yine kaydedilir


def test_tuzak_onarimi_en_yakin_kaynaga_isaretci():
    """GK-Z1 sınıfı: bellekteki işaretçi alanı geçersiz → erken tuzak. Kaynağa geçerli bölge işaretçisi yazılır."""
    g = _taban()
    u = O.Uretec(())
    iz = _iz(yukleme=[(0, 0x3000_0100, 8, 0x9000_0000_0000), (0, 0x3000_0108, 8, 0x6000_0000), (0, 0x3000_0110, 4, 0x6000_0000)])
    u.gozle("a", g, iz, O.Gozlem(son="tuzak", tuzak_adresi=0x6000_0018))
    (q,) = u.kuyruk
    assert q.koken == "tuzak" and Y.BOLGE_TABANI <= dict(q.bellek)[(0, 0x3000_0108)] < Y.BOLGE_SINIRI
    assert u.sayim["tuzakla_biten:a"] == 1
    # aynı kaynak en çok TUZAK_DENEME kez; tuzak adresi hiçbir kaynağa yakın değilse öneri yok
    for t in O.girdiler_uret(())[1:6]:
        u.gozle("a", t, iz, O.Gozlem(son="tuzak", tuzak_adresi=0x6000_0018))
    assert u.deneme[("tuzak", ("bellek", 0, 0x3000_0108, 8))] == O.TUZAK_DENEME == len(u.kuyruk)
    u = O.Uretec(())
    u.gozle("a", g, _iz(), O.Gozlem(son="tuzak", tuzak_adresi=0x6FFF_0000_0000))
    u.gozle("a", g, _iz(), O.Gozlem(son="dönüş", tuzak_adresi=None))
    assert not u.kuyruk
    # boş işaretçi argümanı: x_r = 0 olan ilk yazmaç onarılır
    y = O.yonlendir(g, ("x", 0), 64, 0, (), "x")
    u.gozle("a", y, _iz(), O.Gozlem(son="tuzak", tuzak_adresi=0x10))
    assert u.kuyruk and u.kuyruk[0].koken == "tuzak"


# ---------------------------------------------------------------- kapsam kapısı (saf)
def _kapsam(ka, da, kb, db):
    return {"a": {"komut": ka, "dal": da}, "b": {"komut": kb, "dal": db}}


def test_kapsam_karari_iki_tarafin_kucugu(monkeypatch):
    monkeypatch.setattr(O, "KAPSAM_KOMUT_ESIGI", 0.6)
    monkeypatch.setattr(O, "KAPSAM_DAL_ESIGI", 0.5)
    assert O.kapsam_karari(_kapsam(0.9, 0.5, 0.6, 1.0)) == ""
    assert O.kapsam_karari(_kapsam(0.9, 0.5, 0.59, 1.0)).startswith("komut 0.59")
    assert O.kapsam_karari(_kapsam(0.9, 0.49, 0.9, 1.0)).startswith("dal 0.49")
    assert "komut" in O.kapsam_karari(_kapsam(0.1, 0.1, 1.0, 1.0)) and "dal" in O.kapsam_karari(_kapsam(0.1, 0.1, 1.0, 1.0))
    assert O.kapsam_karari(_kapsam(1.0, None, 1.0, None)) == ""              # koşullusu olmayan işlev
    assert O.kapsam_karari({**_kapsam(1.0, 1.0, 1.0, 1.0), "uretec": {"yonlu": 3}}) == ""


def test_kapsam_ozeti_kosullu_secimi_dal_sayar():
    """A-47: kapsam kapısı koşullu seçimi (csel) dal sayar; tek yönü görülen seçim payı düşürür."""
    csel, ret = (0x9A821020).to_bytes(4, "little"), (0xD65F03C0).to_bytes(4, "little")
    baytlar = csel + ret
    tam = O.kapsam_ozeti(baytlar, 0x1000, {0x1000, 0x1004}, {0x1000: {True, False}})
    tek = O.kapsam_ozeti(baytlar, 0x1000, {0x1000, 0x1004}, {0x1000: {True}})
    assert (tam["dal"], tam["dal_sayisi"], tek["dal"], tek["komut"]) == (1.0, 1, 0.0, 1.0)


def test_uretec_adimlari_tek_tanim():
    assert list(O.URETEC_ADIMLARI) == ["once", "yapili", "kiyas", "tuzak", "kapi"]
    onceki = (O.YAPILI_BELLEK, O.YONLU_KIYAS, O.TUZAK_ONARIMI, O.KAPSAM_KAPISI)
    try:
        O.uretec_ayarla("once")
        assert (O.YAPILI_BELLEK, O.YONLU_KIYAS, O.TUZAK_ONARIMI, O.KAPSAM_KAPISI) == (False,) * 4
        O.uretec_ayarla("tuzak")
        assert (O.YAPILI_BELLEK, O.YONLU_KIYAS, O.TUZAK_ONARIMI, O.KAPSAM_KAPISI) == (True, True, True, False)
    finally:
        O.uretec_ayarla("kapi")
    assert onceki == (True,) * 4 == (O.YAPILI_BELLEK, O.YONLU_KIYAS, O.TUZAK_ONARIMI, O.KAPSAM_KAPISI)


def test_dondurulmus_esikler():
    """Kapının eşikleri ön kaydın seçim kuralının geliştirme kümesindeki çıktısıdır; sınama tanıklarından önce
    donduruldu. Değişirse sınama kümesi geliştirme kümesi olur (yenisi üretilir)."""
    assert (O.KAPSAM_KOMUT_ESIGI, O.KAPSAM_DAL_ESIGI) == (0.3, 0.75)
    assert (O.N_GIRDI, O.N_YAPILI, O.N_YONLU, O.HEDEF_DENEME, O.TUZAK_DENEME) == (64, 16, 128, 2, 2)
    assert (O.ARALIK_SINIRI, O.ARALIK_UST, O.KAYNAK_ARAMA, O.IZ_NOKTA_SINIRI, O.YONLU_SURE_PAYI) == (16, 64, 96, 3, 0.5)


def test_sabitler_tek_yerde_ve_butceli():
    """Bütçeler ``oykun.py``'de; ölçüm betikleri kendi kopyasını tanımlamaz (içe aktarır)."""
    assert O.N_YONLU > 0 and O.N_YAPILI == 2 * len(O.YAPILI_KIPLER) and 0 < O.YONLU_SURE_PAYI <= 1
    assert 0 <= O.KAPSAM_DAL_ESIGI <= 1 and 0 < O.KAPSAM_KOMUT_ESIGI <= 1
    for ad in ("zemin_olc.py", "k2_aday_olc.py", "k2_kucuk_olc.py"):
        agac = ast.parse((KOK / "scripts/arge/gerikurma" / ad).read_text(encoding="utf-8"))
        atanan = {h.id for d in ast.walk(agac) if isinstance(d, ast.Assign) for h in d.targets if isinstance(h, ast.Name)}
        assert not atanan & {"N_YONLU", "N_YAPILI", "HEDEF_DENEME", "KAPSAM_KOMUT_ESIGI", "KAPSAM_DAL_ESIGI"}


def test_a46_uretec_surec_baslatmaz():
    """A-46 koşul 5: üreteç eklendikten sonra da ``oykun.py`` süreç başlatmaz, çeviren öykünücü içe aktarmaz."""
    agac = ast.parse(Path(O.__file__).read_text(encoding="utf-8"))
    adlar = set()
    for d in ast.walk(agac):
        if isinstance(d, ast.Import):
            adlar |= {a.name.split(".")[0] for a in d.names}
        elif isinstance(d, ast.ImportFrom) and d.module:
            adlar.add(d.module.split(".")[0])
    assert not adlar & {"subprocess", "multiprocessing", "pty", "unicorn", "qiling", "capstone", "angr", "z3"}


# ---------------------------------------------------------------- çift döngüsü (saf; sahte öykünücü)
class _SahteCalistirici:
    """``cift_hukmu``'nun gördüğü tek yöntem ``calistir``'dır; gözlemi verilen kural üretir (öykünme yok)."""

    def __init__(self, kural):
        self.kural = kural
        self.cagri = []

    def calistir(self, yer, cozucu, girdi, sabitler, bitis=None, iz=None):
        self.cagri.append((yer.ad, girdi.dizin, girdi.koken))
        return self.kural("a" if yer.ad == "_a" else "b", girdi, iz)


def _donus(x0=0, kosulan=(), yonler=None):
    return O.Gozlem(olaylar=[O.Olay("dönüş")], son="dönüş", donus=O.donus_kayitlari(x0, 0, 0), kosulan=set(kosulan),
                    yonler=dict(yonler or {}))


_NOP4 = (0xD503201F).to_bytes(4, "little") * 3 + (0xD65F03C0).to_bytes(4, "little")


def _sahte_cift(kural, baytlar=_NOP4):
    ya, yb = Y.Yerlesim("_a", Y.KOD_TABANI, baytlar), Y.Yerlesim("_b", Y.KOD_TABANI, baytlar)
    oyk = _SahteCalistirici(kural)
    return O.cift_hukmu(oyk, ya, yb, Y.NesneCozucu(), baglam=O.KuralBaglami()), oyk


_TAM = {Y.KOD_TABANI + 4 * i for i in range(4)}


def test_cift_ek_girdiler_taban_bitince_kosar_ve_sayilir():
    h, oyk = _sahte_cift(lambda t, g, iz: _donus(kosulan=_TAM))
    assert h.hukum == O.FARK_YOK and h.girdi_sayisi == O.N_GIRDI + O.N_YAPILI
    assert h.kapsam["uretec"]["yapili"] == O.N_YAPILI and h.kapsam["uretec"]["atlanan"] == 0
    kokenler = [k for _, _, k in oyk.cagri]
    assert kokenler[:2 * O.N_GIRDI] == ["taban"] * (2 * O.N_GIRDI) and set(kokenler[2 * O.N_GIRDI:]) == {"yapılı"}


def test_cift_kapi_dusuk_kapsamda_hukumsuz(monkeypatch):
    kural = lambda t, g, iz: _donus(kosulan={Y.KOD_TABANI})                  # dört komutun biri
    monkeypatch.setattr(O, "KAPSAM_KOMUT_ESIGI", 0.5)
    h, _ = _sahte_cift(kural)
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith("kapsam: komut 0.25 < 0.50")
    assert h.girdi_sayisi == O.N_GIRDI + O.N_YAPILI and h.kapsam["a"]["komut"] == 0.25
    monkeypatch.setattr(O, "KAPSAM_KAPISI", False)
    assert _sahte_cift(kural)[0].hukum == O.FARK_YOK                          # kapı kapalı: GK-E3'ün hükmü
    monkeypatch.setattr(O, "KAPSAM_KAPISI", True)
    monkeypatch.setattr(O, "KAPSAM_KOMUT_ESIGI", 0.25)
    assert _sahte_cift(kural)[0].hukum == O.FARK_YOK                          # eşikte geçer


def test_cift_kapi_fark_var_ve_arayuze_dokunmaz(monkeypatch):
    monkeypatch.setattr(O, "KAPSAM_KOMUT_ESIGI", 0.9)
    h, _ = _sahte_cift(lambda t, g, iz: _donus(x0=1 if t == "a" else 2, kosulan={Y.KOD_TABANI}))
    assert h.hukum == O.FARK_VAR_ARAYUZ                                       # kapı ret yönlü: fark hükmünü silmez
    kesin = lambda t, g, iz: O.Gozlem(olaylar=[O.Olay("çağrı", "_g" if t == "a" else "_h"), O.Olay("dönüş")],
                                      son="dönüş", donus=O.donus_kayitlari(0, 0, 0), kosulan={Y.KOD_TABANI})
    assert _sahte_cift(kesin)[0].hukum == O.FARK_VAR


def test_cift_yapili_girdide_gorulen_fark():
    """Fark yalnız sıfır bellekli girdide görünür: taban kaçırır, ek girdi karşı örnek verir."""
    h, _ = _sahte_cift(lambda t, g, iz: O.Gozlem(
        olaylar=[O.Olay("çağrı", "_h" if (t == "b" and g.kip == "sifir") else "_g"), O.Olay("dönüş")], son="dönüş",
        donus=O.donus_kayitlari(0, 0, 0), kosulan=_TAM))
    assert h.hukum == O.FARK_VAR and h.girdi == O.N_GIRDI and h.kanal == "a"
    assert h.kapsam["karsi_ornek"] == {"koken": "yapılı", "kip": "sifir"}       # karşı örneğin kökeni kayıtta


def _huk(neden="küme dışı komut: SIMD (vektör)"):
    return O.Gozlem(son=O.HUKUMSUZ, neden=neden)


def test_cift_ek_girdide_hukumsuz_kurallari(monkeypatch):
    monkeypatch.setattr(O, "KAPSAM_KAPISI", False)
    # iki taraf aynı nedenle hükümsüz: girdi atlanır, hüküm öbür girdilerden
    h, _ = _sahte_cift(lambda t, g, iz: _huk() if g.kip == "utf8" else _donus(kosulan=_TAM))
    assert h.hukum == O.FARK_YOK and h.kapsam["uretec"]["atlanan"] == 2 and h.girdi_sayisi == O.N_GIRDI + O.N_YAPILI - 2
    assert h.kapsam["uretec"]["tek_taraf"] == 0
    # tek taraf hükümsüz: çift hükümsüz (taraflar ayrıştı, fark gösterilemedi)
    h, _ = _sahte_cift(lambda t, g, iz: _huk() if (g.kip == "utf8" and t == "b") else _donus(kosulan=_TAM))
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith("tek taraf hükümsüz (ek girdi): küme dışı komut")
    # iki taraf ayrı nedenle hükümsüz: atlanmaz
    h, _ = _sahte_cift(lambda t, g, iz: _huk("bütçe: adım" if t == "a" else "küme dışı komut: x") if g.kip == "utf8"
                       else _donus(kosulan=_TAM))
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith("tek taraf hükümsüz")
    # arayüz farkı görülmüşse tek taraf hükümsüz onu silmez
    h, _ = _sahte_cift(lambda t, g, iz: _huk() if (g.kip == "utf8" and t == "b")
                       else _donus(x0=(1 if t == "a" else 2) if g.dizin == 5 else 0, kosulan=_TAM))
    assert h.hukum == O.FARK_VAR_ARAYUZ and h.girdi == 5
    # tek taraf hükümsüzden SONRAKİ ek girdide görülen kesin fark hükmü verir (karşı örnek kaybolmaz)
    h, _ = _sahte_cift(lambda t, g, iz: _huk() if (g.kip == "utf8" and t == "b") else O.Gozlem(
        olaylar=[O.Olay("çağrı", "_h" if (t == "b" and g.kip == "metin") else "_g"), O.Olay("dönüş")], son="dönüş",
        donus=O.donus_kayitlari(0, 0, 0), kosulan=_TAM))
    assert h.hukum == O.FARK_VAR and h.girdi == O.N_GIRDI + 6 and h.kapsam["uretec"]["tek_taraf"] == 1
    # taban girdisinde hükümsüz GK-E1'deki gibi kesindir (ek girdilere geçilmez)
    h, oyk = _sahte_cift(lambda t, g, iz: _huk() if g.dizin == 3 else _donus(kosulan=_TAM))
    assert h.hukum == O.HUKUMSUZ and h.girdi == 3 and max(d for _, d, _ in oyk.cagri) == 3


def test_cift_anahtarlar_kapaliyken_yalniz_taban(monkeypatch):
    O.uretec_ayarla("once")
    try:
        h, oyk = _sahte_cift(lambda t, g, iz: _donus(kosulan={Y.KOD_TABANI}))
    finally:
        O.uretec_ayarla("kapi")
    assert h.hukum == O.FARK_YOK and h.girdi_sayisi == O.N_GIRDI and len(oyk.cagri) == 2 * O.N_GIRDI
    assert "uretec" not in h.kapsam
    monkeypatch.setattr(O, "YAPILI_BELLEK", False)                            # yönlendirme açık, yapılı bellek kapalı
    h, oyk = _sahte_cift(lambda t, g, iz: _donus(kosulan=_TAM))
    assert h.kapsam["uretec"]["yapili"] == 0 and {k for _, _, k in oyk.cagri} == {"taban"}


def test_cift_yonlendirilmis_girdi_kuyruktan_kosar():
    """İzdeki karşılaştırma üretece gider; önerdiği girdi koşar ve farkı açığa çıkarır (x1 == 77001)."""
    def kural(t, g, iz):
        x1 = dict(g.yazmaclar)["x1"] & 0xFFFFFFFF
        if iz is not None:
            iz.kiyas.append((Y.KOD_TABANI + 4, "kiyas", 32, x1, 77001, None, False))
        hedef = "_h" if (t == "b" and x1 == 77001) else "_g"
        return O.Gozlem(olaylar=[O.Olay("çağrı", hedef), O.Olay("dönüş")], son="dönüş",
                        donus=O.donus_kayitlari(0, 0, 0), kosulan=_TAM)
    h, oyk = _sahte_cift(kural)
    assert h.hukum == O.FARK_VAR and h.girdi == O.N_GIRDI + O.N_YAPILI and oyk.cagri[-1][2] == "kıyas"
    girdi, ga, gb = O.SON_KARSI_ORNEK                                          # inceleme araçları için kayıt
    assert girdi.dizin == h.girdi and dict(girdi.yazmaclar)["x1"] & 0xFFFFFFFF == 77001
    assert (ga.olaylar[0].hedef, gb.olaylar[0].hedef) == ("_g", "_h")
    assert h.kapsam["karsi_ornek"] == {"koken": "kıyas", "kip": ""} and "kosulan" not in h.kapsam["a"]


def test_cift_kapsam_ayrintisi_istege_bagli(monkeypatch):
    monkeypatch.setattr(O, "KAPSAM_AYRINTISI", True)
    h, _ = _sahte_cift(lambda t, g, iz: _donus(kosulan={Y.KOD_TABANI, Y.KOD_TABANI + 12} if t == "a" else _TAM))
    assert h.kapsam["a"]["kosulan"] == [0, 12] and h.kapsam["b"]["kosulan"] == [0, 4, 8, 12]
    assert "karsi_ornek" not in h.kapsam                                       # fark yok: karşı örnek yok


# ---------------------------------------------------------------- bellek modeli: kip ve yönlendirme (saf)
class _SahteOyk:
    def __init__(self):
        self.yazilan = []

    def _bellek_yaz(self, a, b):
        self.yazilan.append((a, b))


def test_kosu_yukleme_kip_yonlendirme_ve_iz():
    yer = Y.Yerlesim("_f", Y.KOD_TABANI, b"\0" * 16)
    adres = Y.BOLGE_TABANI + 0x2000
    g = O.yonlendir(O.yapili_girdiler(())[1], ("bellek", 0, adres + 8, 4), 32, 0xCAFEBABE, (), "kıyas")   # kip tek:41
    iz = O.Iz()
    oyk = _SahteOyk()
    k = O._Kosu(oyk, yer, Y.NesneCozucu(), g, (), iz)
    k.yukleme(adres, 8)
    k.yukleme(adres + 8, 8)
    assert oyk.yazilan == [(adres, b"A" * 8), (adres + 8, bytes.fromhex("bebafeca") + b"AAAA")]
    assert iz.yukleme == [(0, adres, 8, 0x4141414141414141), (0, adres + 8, 8, 0x41414141CAFEBABE)]
    # birimin kendi yazdığı bayt ve çerçeve yönlendirilebilir kaynak değildir: ize girmez
    k.saklama(adres + 16, 4, b"\1\2\3\4")
    k.yukleme(adres + 16, 8)
    k.yukleme(Y.YIGIN_UST - 16, 8)
    assert len(iz.yukleme) == 2
    # çağrıdan sonra bellek yeni devirden okunur; yönlendirme devre bağlıdır
    k.cagri_sonrasi()
    k.yukleme(adres + 8, 4)
    assert iz.yukleme[-1] == (1, adres + 8, 4, 0x41414141)
    # iz verilmezse kayıt tutulmaz (GK-E3 yolu)
    k2 = O._Kosu(_SahteOyk(), yer, Y.NesneCozucu(), g, ())
    k2.yukleme(adres, 8)
    assert k2.iz is None


# ---------------------------------------------------------------- yapay çiftler (öykünücü): GK-Z1'in sınıfları
def _derle(tmp: Path, kaynak: str, ad: str, profil: str = "-O1") -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", "--target=arm64-apple-macos", profil, "-fno-stack-protector",
                    "-fno-builtin", "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


@pytest.fixture(scope="module")
def oyk():
    if not OYKUNUCU:
        pytest.skip("öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
    return O.Oykunucu()


_ON = "struct S { int a; int b; struct S *p; long c; unsigned char *d; };\nint g(int); int h(void);\n"
# taban üretecinin "sabit" sınıfını seyrelten ilgisiz sabitler (gerçek işlevlerdeki gibi kalabalık sabit kümesi)
_SEYRELT = "if (" + " || ".join(f"a == {c}" for c in range(1111, 9999, 1111)) + ") return g(0); "
# ad → (özgün gövde, mutant gövde)
YAPAY = {
    # eşitlik sınırı: yalnız n == 50021'de ayrışır (zstd ZSTD_getcBlockSize'da sınır 3'tü)
    "esitlik": ("int f(int a, unsigned long n) { " + _SEYRELT + "if (n < 50021) return -72; return g(1); }",
                "int f(int a, unsigned long n) { " + _SEYRELT + "if (n <= 50021) return -72; return g(1); }"),
    # switch kolu: yalnız p == 1010'da ayrışır (zstd ZSTD_CCtxParams_setParameter)
    "switch_kolu": ("int f(int a, int p) { switch (p) { case 100: return g(a); case 1010: return g(a + 1); "
                    "case 1011: return g(3); } return -40; }",
                    "int f(int a, int p) { switch (p) { case 100: return g(a); case 1010: return g(a + 2); "
                    "case 1011: return g(3); } return -40; }"),
    # sıfır alanlar: iki alan birden sıfır olmalı (zstd ZSTD_CCtx_setParametersUsingCCtxParams)
    "sifir_alanlar": ("int f(struct S *s) { if (s->a != 0) return -60; if (s->p) return -61; s->c = 5; return 0; }",
                      "int f(struct S *s) { if (s->a != 0) return -60; if (s->p) return -61; return 0; }"),
    # bellekteki işaretçi geçerli olmalı (sqlite3 sqlite3ColumnIndex, sqlite3FixInit)
    "ic_isaretci": ("int f(struct S *s) { return s->p->p->a == 1 ? g(7) : g(9); }",
                    "int f(struct S *s) { return s->p->p->a == 2 ? g(7) : g(9); }"),
    # çağrı dönüşü (sqlite3 sqlite3PagerSharedLock: ``if (rc != SQLITE_OK)``)
    "cagri_donusu": ("int f(void) { int rc = h(); if (rc != 77001) return g(1); return g(2); }",
                     "int f(void) { int rc = h(); if (rc != 77001) return g(1); return g(3); }"),
    # tek tip bayt dizisi (zstd ZSTD_isRLE)
    "tek_tip": ("int f(const unsigned char *s, unsigned long n) { unsigned long i; if (n < 24) return 0; "
                "for (i = 1; i < 24; i++) if (s[i] != s[0]) return 0; return g(24); }",
                "int f(const unsigned char *s, unsigned long n) { unsigned long i; if (n < 24) return 0; "
                "for (i = 1; i < 24; i++) if (s[i] != s[0]) return 0; return g(25); }"),
}


def _cift(oyk, tmp: Path, ad: str, adim: str) -> O.CiftHukmu:
    O.uretec_ayarla(adim)
    try:
        a = _derle(tmp, _ON + YAPAY[ad][0], f"{ad}_a")
        b = _derle(tmp, _ON + YAPAY[ad][1], f"{ad}_b")
        return O.nesne_cifti(oyk, a, "_f", b, "_f")
    finally:
        O.uretec_ayarla("kapi")


@oykunucu_gerek
@clang_gerek
@pytest.mark.parametrize("ad", sorted(YAPAY))
def test_yapay_gk_z1_sinifi_uretecle_yakalanir(oyk, tmp_path, ad):
    """Üreteç kapalıyken (GK-E3 motoru) fark görülmeyen çift, üreteç açıkken kesin karşı örnekle ``fark_var``."""
    once = _cift(oyk, tmp_path, ad, "once")
    assert once.hukum in (O.FARK_YOK, O.FARK_YOK_TUZAK), (ad, once.hukum, once.neden)
    sonra = _cift(oyk, tmp_path, ad, "tuzak")
    yakalandi = (O.FARK_VAR, O.FARK_VAR_ARAYUZ)         # çağrı argümanındaki fark arayüz kanalıdır (karşı örnekli)
    assert sonra.hukum in yakalandi and sonra.girdi >= O.N_GIRDI, (ad, sonra.hukum, sonra.neden, sonra.kapsam)
    assert _cift(oyk, tmp_path, ad, "kapi").hukum in yakalandi


@oykunucu_gerek
@clang_gerek
def test_ayni_kod_fark_var_vermez_ve_kapidan_gecer(oyk, tmp_path):
    """Aynı kaynağın iki derlemesi: yeni girdiler yanlış alarm üretmez; kapsam tam, kapı geçer."""
    for ad in sorted(YAPAY):
        O.uretec_ayarla("kapi")
        a = _derle(tmp_path, _ON + YAPAY[ad][0], f"{ad}_1")
        b = _derle(tmp_path, _ON + YAPAY[ad][0], f"{ad}_2")
        h = O.nesne_cifti(oyk, a, "_f", b, "_f")
        assert h.hukum in (O.FARK_YOK, O.FARK_YOK_TUZAK), (ad, h.hukum, h.neden)
        assert h.girdi_sayisi > O.N_GIRDI and h.kapsam["uretec"]["yapili"] == O.N_YAPILI


@oykunucu_gerek
@clang_gerek
def test_kapsam_kapisi_ulasilmayan_farki_hukumsuz_yapar(oyk, tmp_path):
    """Fark, üretecin kaynağını bulamadığı (karma değerine bağlı) derin bir yolun içinde: kapı kapalıyken
    ``fark_yok`` (yanlış kabul), kapı açıkken ``hükümsüz`` ve nedeni ``kapsam``."""
    govde = ("int f(unsigned long x, struct S *s) { unsigned long k = (x * 0x9E3779B97F4A7C15UL) >> 17; "
             "if ((k ^ (k >> 7)) == 0x1234567) { s->a = %d; s->b = g(1); s->c = g(2); s->a += g(3); "
             "s->b += g(4); s->c += g(5); s->a ^= g(6); s->b ^= g(7); s->c ^= g(8); return g(9); } return 0; }")
    a = _derle(tmp_path, _ON + govde % 1, "derin_a")
    b = _derle(tmp_path, _ON + govde % 2, "derin_b")
    O.uretec_ayarla("tuzak")
    try:
        kapisiz = O.nesne_cifti(oyk, a, "_f", b, "_f")
        O.uretec_ayarla("kapi")
        kapili = O.nesne_cifti(oyk, a, "_f", b, "_f")
    finally:
        O.uretec_ayarla("kapi")
    assert kapisiz.hukum == O.FARK_YOK and O.kapsam_karari(kapisiz.kapsam) != ""
    assert kapili.hukum == O.HUKUMSUZ and kapili.neden.startswith("kapsam: ")
    assert kapili.girdi_sayisi == kapisiz.girdi_sayisi and kapili.kapsam == kapisiz.kapsam


@oykunucu_gerek
@clang_gerek
def test_iki_kosu_ayni_hukum(oyk, tmp_path):
    h1 = _cift(oyk, tmp_path, "switch_kolu", "kapi")
    h2 = _cift(oyk, tmp_path, "switch_kolu", "kapi")
    assert (h1.hukum, h1.girdi, h1.kanal, h1.ayrinti, h1.kapsam) == (h2.hukum, h2.girdi, h2.kanal, h2.ayrinti, h2.kapsam)
