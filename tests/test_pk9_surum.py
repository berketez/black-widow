"""PK-9 — program sürümü okuma ve başvuru seçici (``karadul/reconstruction/kimlik/surum.py``).

Kalıp sınamaları yapay dizgilerle (üçüncü taraf ikili ya da ondan çıkarılmış dizgi listesi yok).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.kimlik import surum as S

KOK = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- dizgi kaynakları
def test_dizgi_degerleri_ghidra_sozlugu_ve_liste():
    assert S.dizgi_degerleri({"strings": [{"value": "a"}, {"value": None}, {"x": 1}]}) == ["a", "", ""]
    assert S.dizgi_degerleri(["a", 3, "b"]) == ["a", "b"]
    assert S.dizgi_degerleri(None) == []


def test_c_dizgileri_nul_sinirli():
    veri = b"abc\x00\x01xy\x00hello\x00\x07ZZZZ\x00tail"
    # baştaki "abc" dosya başıyla sınırlı; "xy" kısa; "ZZZZ" öncesi NUL değil (kod baytı); "tail" NUL ile bitmiyor
    assert S.c_dizgileri(veri) == ["abc", "hello"]


def test_c_dizgileri_en_kisa_ve_sekme():
    assert S.c_dizgileri(b"\x00a\tb\x00ab\x00", en_kisa=3) == ["a\tb"]
    assert S.c_dizgileri(b"") == []


# ---------------------------------------------------------------- kalıplar
@pytest.mark.parametrize("dizgi,beklenen", [
    ("prog 3.4.1 - (C) 2004-2019 someone", ("B", "3.4.1", "prog")),
    ("prog v2.2.1 %s 1996 - 2024 by someone", ("B", "2.2.1", "prog")),
    ("Prog 3.5.7 1 Jul 2025", ("B", "3.5.7", "Prog")),
    ("prog-1.2.3", ("B", "1.2.3", "prog")),
    ("prog-v1.2", ("B", "1.2", "prog")),
    ("prog version 2.0 ready", ("B", "2.0", "prog")),
    ("prog 3.5a", ("B", "3.5a", "prog")),
    ("my-prog 8.0.2", ("B", "8.0.2", "my-prog")),
    ("prog 3.5.3-3.5.3", ("B", "3.5.3", "prog")),
])
def test_birlesik_kalip_olumlu(dizgi, beklenen):
    adaylar = S.surum_dizgileri([dizgi])
    assert (adaylar[0].kural, adaylar[0].surum, adaylar[0].ad) == beklenen


@pytest.mark.parametrize("dizgi", [
    "libfoo_core-2.1.so.7",            # paylaşılan kitaplık adı: sürümden sonra nokta
    "ISO-8859-1-Windows-3.1-Latin-1",  # tire zincirinin içi
    "GLIBC_2.38",                      # alt çizgili sembol sürümü
    "NCURSES6_TINFO_5.0.19991023",
    "192.168.1.1",                     # IP adresi
    "<?xml version=\"1.0\"",           # biçim değil
    "prog 3",                          # noktasız sayı
    "prog 3.5x1",                      # sürümden sonra sözcük karakteri
    "/usr/lib/prog-1.2/x",             # yol parçası: adın öncesi "/"
])
def test_birlesik_kalip_olumsuz(dizgi):
    assert [a for a in S.surum_dizgileri([dizgi]) if a.kural == S.KURAL_B] == []


def test_yalin_ve_v_onekli_etiketleri():
    a = S.surum_dizgileri(["1.0", "v1.5.7", "3.5a", "2024.08.13", " 9.7 "])
    assert [(x.kural, x.surum) for x in a] == [("Y", "1.0"), ("V", "1.5.7"), ("Y", "3.5a"), ("Y", "2024.08.13"),
                                               ("Y", "9.7")]


# ---------------------------------------------------------------- program sürümü
def test_b_kurali_program_adiyla():
    ps = S.program_surumu(["prog 3.4.1 - (C)", "3.4.1", "%s 3.4.1\\n"], "prog")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "3.4.1", S.KURAL_B)


def test_b_kurali_baska_ad_sayilmaz():
    # derleyici künyesi gibi başka bir adın sürümü program sürümü değildir
    ps = S.program_surumu(["Debian 12.2.0", "clang version 17.0.0", "/usr/lib/prog-1.2/x"], "other")
    assert ps.durum == S.OKUMA_YOK


def test_b_kurali_buyuk_kucuk_harf_duyarsiz():
    ps = S.program_surumu(["PROG 3.5.7 1 Jul 2025"], "prog")
    assert (ps.durum, ps.surum) == (S.OKUMA_TAMAM, "3.5.7")


def test_b_kurali_celiskide_belirsiz_ve_zayif_kurala_inmez():
    ps = S.program_surumu(["prog 3.4.1", "prog 3.5.3", "v3.4.1", "prog %s", "3.4.1"], "prog")
    assert (ps.durum, ps.kural, ps.adaylar) == (S.OKUMA_BELIRSIZ, S.KURAL_B, ("3.4.1", "3.5.3"))


def test_v_kurali():
    ps = S.program_surumu(["v1.5.7", "*** %s (%i-bit) %s, by %s ***"], "prog")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "1.5.7", S.KURAL_V)
    assert S.program_surumu(["v1.5.7", "v1.5.8"], "prog").durum == S.OKUMA_BELIRSIZ
    # program adı yoksa yalnız V uygulanır
    assert S.program_surumu(["v2.0"], None).surum == "2.0"
    assert S.program_surumu(["prog 2.0"], None).durum == S.OKUMA_YOK


def test_baglamsiz_yalin_sayi_surum_sayilmaz():
    assert S.program_surumu(["1.0"], "prog").durum == S.OKUMA_YOK
    assert S.program_surumu(["3.5a", "usage: prog [-V]"], "prog").durum == S.OKUMA_YOK
    # gömülü kitaplığın biçim dizgisi programın adını taşımıyor → bağlam yok
    assert S.program_surumu(["1.3.1", "Lib %s %s", "zlib version %s"], "prog3").durum == S.OKUMA_YOK


def test_yalin_bicim_baglamiyla():
    ps = S.program_surumu(["P>|prog %s", "3.5a", "GLIBC_2.38"], "prog")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "3.5a", S.KURAL_YB)


def test_yalin_bicim_baglami_tek_surum_ister():
    ps = S.program_surumu(["prog %s", "3.8", "6.6"], "prog")
    assert (ps.durum, ps.kural, ps.adaylar) == (S.OKUMA_BELIRSIZ, S.KURAL_YB, ("3.8", "6.6"))
    # aynı yalın dizgi iki kez: tek farklı sürüm
    assert S.program_surumu(["prog %s", "3.8", "3.8"], "prog").surum == "3.8"


def test_yalin_bicim_baglami_sozcuk_siniri():
    assert S.program_surumu(["xprog %s", "3.5a"], "prog").durum == S.OKUMA_YOK
    assert S.program_surumu(["my-prog %s", "3.5a"], "prog").durum == S.OKUMA_YOK
    assert S.program_surumu(["PROG %s", "3.5a"], "prog").surum == "3.5a"


def test_bos_girdi():
    assert S.program_surumu([], "prog").durum == S.OKUMA_YOK
    assert S.program_surumu({"strings": []}, "prog").durum == S.OKUMA_YOK
    assert S.surum_dizgileri(["", "   "]) == []


def test_ghidra_sozlugu_girdisi():
    ps = S.program_surumu({"strings": [{"value": "prog v2.2.1 %s"}]}, "prog")
    assert ps.surum == "2.2.1"


# ---------------------------------------------------------------- karşılaştırma
def test_surum_karsilastir():
    assert S.surum_karsilastir("3.8", "3.8") == S.AYNI
    assert S.surum_karsilastir("3.5A", "3.5a") == S.AYNI
    assert S.surum_karsilastir("3.5a", "3.8") == S.FARKLI
    assert S.surum_karsilastir(None, "3.8") == S.BILINMIYOR
    assert S.surum_karsilastir("3.8", "") == S.BILINMIYOR


# ---------------------------------------------------------------- seçici
def _o(kimlik, dizgiler, surum=None):
    return S.DizgiOlgusu(kimlik, frozenset(dizgiler), surum)


def test_secici_acik_kazanan():
    h = _o("h", {"aaaa", "bbbb", "cccc", "dddd"})
    s = S.basvuru_sec(h, [_o("x", {"aaaa"}), _o("y", {"aaaa", "bbbb", "cccc"}), _o("z", {"zzzz"})])
    assert (s.aday, s.durum) == ("y", S.SECIM_CAPA)
    assert s.puan == pytest.approx(0.75)
    assert s.ikinci == pytest.approx(0.25)
    assert s.capalar == {"x": 1, "y": 3, "z": 0}


def test_secici_esit_puanda_belirsiz():
    h = _o("h", {"aaaa", "bbbb"})
    s = S.basvuru_sec(h, [_o("x", {"aaaa"}), _o("y", {"bbbb"})])
    assert s.aday is None and s.durum == S.SECIM_BELIRSIZ
    assert s.puan == pytest.approx(0.5) and s.ikinci == pytest.approx(0.5)


def test_secici_sifir_capada_belirsiz():
    s = S.basvuru_sec(_o("h", {"aaaa"}), [_o("x", {"bbbb"})])
    assert s.aday is None and s.durum == S.SECIM_BELIRSIZ


def test_secici_bos_aday_ve_bos_hedef():
    assert S.basvuru_sec(_o("h", {"aaaa"}), []).durum == S.SECIM_ADAY_YOK
    assert S.basvuru_sec(_o("h", {"aaaa"}), []).aday is None
    s = S.basvuru_sec(_o("h", set()), [_o("x", {"aaaa"}), _o("y", set())])
    assert s.aday is None and s.durum == S.SECIM_BELIRSIZ


def test_secici_surum_esitligi_dogrudan():
    h = _o("h", {"aaaa", "bbbb", "cccc"}, surum="3.5a")
    s = S.basvuru_sec(h, [_o("x", {"aaaa", "bbbb", "cccc"}, "3.4"), _o("y", {"aaaa"}, "3.5A")])
    assert (s.aday, s.durum) == ("y", S.SECIM_SURUM)
    assert s.ikinci == pytest.approx(1.0)


def test_secici_surum_esli_birden_cok_adayda_capa():
    h = _o("h", {"aaaa", "bbbb", "cccc"}, surum="3.5a")
    s = S.basvuru_sec(h, [_o("x", {"aaaa", "bbbb", "cccc"}, "3.4"), _o("y", {"aaaa"}, "3.5a"),
                          _o("z", {"aaaa", "bbbb"}, "3.5a")])
    assert (s.aday, s.durum) == ("z", S.SECIM_CAPA)


def test_secici_tek_aday():
    s = S.basvuru_sec(_o("h", {"aaaa", "bbbb"}), [_o("x", {"aaaa"})])
    assert (s.aday, s.puan, s.ikinci) == ("x", 0.5, 0.0)


def test_dizgi_olgusu_kisa_dizgiler_ve_tekil():
    o = S.dizgi_olgusu("k", ["abc", "abcd", "prog v1.2"], "prog")
    assert o.dizgiler == frozenset({"abcd", "prog v1.2"})
    assert (o.surum, o.surum_kurali) == ("1.2", S.KURAL_B)
    t = S.dizgi_olgusu("k", ["abcd", "efgh", "prog v1.2"], "prog", tekil=["efgh"])
    assert t.dizgiler == frozenset({"efgh"}) and t.surum == "1.2"
    b = S.dizgi_olgusu("k", ["prog 1.2", "prog 1.3"], "prog")
    assert b.surum is None and b.surum_kurali is None


# ---------------------------------------------------------------- ölçüm betiğinin yardımcısı
def _olc_modulu():
    yol = KOK / "scripts" / "arge" / "kimlik" / "surum_olc.py"
    spec = importlib.util.spec_from_file_location("pk9_surum_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod                    # dataclass çözümlemesi modülü sys.modules'ta arar
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("paket,beklenen", [
    ("3.5a-3", "3.5a"), ("1.5.4+dfsg2-5", "1.5.4"), ("5:8.0.2-3+deb13u2", "8.0.2"),
    ("3.5.7-1~deb13u2", "3.5.7"), ("9.4-3ubuntu6.3", "9.4"), ("2.2.1-1", "2.2.1"), ("3.8", "3.8"),
])
def test_ust_surum(paket, beklenen):
    assert _olc_modulu().ust_surum(paket) == beklenen


# ---------------------------------------------------------------- PK-4 köken kaydı etiketi
def _alan(kok: Path, ad: str, ghidra: list[str], bayt: bytes):
    st = kok / ad / "static"
    st.mkdir(parents=True)
    (st / "ghidra_strings.json").write_text(json.dumps({"strings": [{"value": v} for v in ghidra]}),
                                            encoding="utf-8")
    raw = kok / ad / "raw"
    raw.mkdir()
    ikili = raw / "prog"
    ikili.write_bytes(bayt)
    return st, ikili


def test_calisma_alani_dizgileri_iki_kaynak(tmp_path):
    st, ik = _alan(tmp_path, "h", ["prog %s"], b"\x00\x003.5a\x00x\x00")
    assert S.calisma_alani_dizgileri(st, ik) == ["prog %s", "3.5a"]
    assert S.calisma_alani_dizgileri(tmp_path / "yok", tmp_path / "yok2") == []
    assert S.calisma_alani_dizgileri(None, None) == []


def test_surum_etiketi_farkli_ve_ayni(tmp_path):
    hs, hi = _alan(tmp_path, "h", ["prog %s"], b"\x003.5a\x00")
    bs, bi = _alan(tmp_path, "b", [], b"\x00prog v3.8 by x\x00")
    e = S.surum_etiketi(hs, hi, bs, bi)
    assert e["hukum"] == S.FARKLI and e["kaynak"] == S.ETIKET_KAYNAGI
    assert (e["hedef"]["surum"], e["hedef"]["kural"], e["hedef"]["program"]) == ("3.5a", S.KURAL_YB, "prog")
    assert (e["basvuru"]["surum"], e["basvuru"]["kural"]) == ("3.8", S.KURAL_B)
    cs, ci = _alan(tmp_path, "c", ["prog 3.5a"], b"")
    assert S.surum_etiketi(hs, hi, cs, ci)["hukum"] == S.AYNI


def test_surum_etiketi_bilinmiyor(tmp_path):
    hs, hi = _alan(tmp_path, "h", ["prog %s"], b"\x003.8\x006.6\x00")      # iki yalın sürüm: belirsiz
    bs, bi = _alan(tmp_path, "b", [], b"\x00prog 3.8\x00")
    e = S.surum_etiketi(hs, hi, bs, bi)
    assert e["hukum"] == S.BILINMIYOR
    assert (e["hedef"]["durum"], e["hedef"]["celisen"]) == (S.OKUMA_BELIRSIZ, 2)
    # ikili yoksa program adı yok: yalnız V kuralı
    e2 = S.surum_etiketi(hs, None, bs, None)
    assert e2["hedef"]["program"] is None and e2["hukum"] == S.BILINMIYOR
