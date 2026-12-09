"""PK-9b — program sürümü okumanın genel kuralları (K0–K5; ``kimlik/PK-9b_on_kayit.md``).

Bütün girdiler yapay; üçüncü taraf dizgisi yok. Program adı girdidir, kurallar programa özel değildir.
"""
from __future__ import annotations

import pytest

from karadul.reconstruction.kimlik import surum as S


# ---------------------------------------------------------------- K0: dizgi okuyucu kontrol karakterleri
def test_k0_satir_sonu_ve_esc_dizginin_parcasi():
    veri = b"\x00prog %s\n\x00\x1bP>|prog %s\x1b\\\x00abc\x00"
    assert S.c_dizgileri(veri) == ["prog %s\n", "\x1bP>|prog %s\x1b\\", "abc"]


def test_k0_eski_okuyucu_kontrol_false():
    veri = b"\x00prog %s\n\x00\x1bP>|prog %s\x1b\\\x00abc\x00"
    assert S.c_dizgileri(veri, kontrol=False) == ["abc"]


def test_k0_yalniz_kontrol_ve_bosluk_dizgisi_alinmaz():
    assert S.c_dizgileri(b"\x00\n\n \x00\r\n\r\n\x00  x\n\x00") == ["  x\n"]
    # kontrol karakteri yoksa eski davranış: yalnız boşluk dizgisi alınır (PK-9 okuyucusunun üst kümesi)
    assert S.c_dizgileri(b"\x00   \x00") == ["   "]


def test_k0_bel_ve_obur_kontrol_karakterleri_kabul_edilmez():
    assert S.c_dizgileri(b"\x00ab\x07cd\x00") == []


# ---------------------------------------------------------------- K1: kontrol dizisi soyma
@pytest.mark.parametrize("dizgi", [
    "\x1bP>|prog %s\x1b\\",          # DCS ... ST
    "\x1b[1mprog %s\x1b[0m",          # CSI ile bitişik: soyulmazsa "m" sözcük sınırını bozar
    "\x1b]0;x\x07prog %s",            # OSC ... BEL
    "prog %s\n",
])
def test_k1_kontrol_dizili_bicim_baglami(dizgi):
    ps = S.program_surumu([dizgi, "3.5a"], "prog")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "3.5a", S.KURAL_YB)


def test_k1_kontrol_soy():
    assert S.kontrol_soy("\x1b[1mab\x1b[0m\tc\n") == " ab  c "
    assert S.kontrol_soy("\x1bP>|x\x1b\\") == " >|x "


def test_k1_birlesik_kural_kontrol_soyulmus_metinde():
    a = S.surum_dizgileri(["\x1b[1mprog 3.4.1\x1b[0m\n"])
    assert [(x.kural, x.surum, x.ad) for x in a] == [("B", "3.4.1", "prog")]


# ---------------------------------------------------------------- K2: sürüm parçası basamak sınırı
@pytest.mark.parametrize("dizgi", ["8.0.21778644800000000000", "12345.1", "1.23456", "1.2.12345"])
def test_k2_uzun_parca_surum_degil(dizgi):
    assert S.surum_dizgileri([dizgi]) == []
    assert [a for a in S.surum_dizgileri([f"prog {dizgi}"]) if a.kural == S.KURAL_B] == []


def test_k2_derleme_kimligi_yalin_kumeyi_bozmaz():
    ps = S.program_surumu(["prog %s\n", "8.0.2", "8.0.21778644800000000000"], "prog")
    assert (ps.durum, ps.surum) == (S.OKUMA_TAMAM, "8.0.2")


def test_k2_dort_basamak_surum():
    assert [(a.kural, a.surum) for a in S.surum_dizgileri(["2024.08.13", "1234.5678.9999"])] == [
        ("Y", "2024.08.13"), ("Y", "1234.5678.9999")]


# ---------------------------------------------------------------- K3: bağlam biçimleri
@pytest.mark.parametrize("bicim", ["prog %s", "prog version %s", "prog v%s", "prog v=%s", "Prog/%s",
                                   "PROG version %s (built %s)"])
def test_k3_baglam_bicimleri(bicim):
    ps = S.program_surumu([bicim, "2.1.0"], "prog")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "2.1.0", S.KURAL_YB)


@pytest.mark.parametrize("bicim", ["progversion %s", "prog-x %s", "xprog version %s", "prog: %s", "prog vv%s"])
def test_k3_baglam_olmayan_bicimler(bicim):
    assert S.program_surumu([bicim, "2.1.0"], "prog").durum == S.OKUMA_YOK


# ---------------------------------------------------------------- K4: GNU paket bağlamı
def test_k4_gnu_paket_baglami():
    ps = S.program_surumu(["GNU pkg", "%s (%s) %s\n", "9.7", "missing %s"], "cat")
    assert (ps.durum, ps.surum, ps.kural) == (S.OKUMA_TAMAM, "9.7", S.KURAL_YG)


def test_k4_tam_eslesme_sarti():
    # cümle içindeki GNU sözcüğü paket adı dizgisi değildir
    for d in ("License GPLv3+: GNU GPL version 3 or later", "GNU pkg utils", "the GNU pkg", "GNU 9"):
        assert S.program_surumu([d, "9.7"], "cat").durum == S.OKUMA_YOK
    assert S.gnu_paketleri(["GNU pkg", " GNU pkg\n", "GNU GPL version 3"]) == ["pkg"]


def test_k4_iki_paket_belirsiz():
    ps = S.program_surumu(["GNU pkg", "GNU other", "9.7"], "cat")
    assert (ps.durum, ps.kural, ps.adaylar) == (S.OKUMA_BELIRSIZ, S.KURAL_YG, ("other", "pkg"))


def test_k4_tek_yalin_ister_ve_y_b_onceliklidir():
    ps = S.program_surumu(["GNU pkg", "9.7", "2.6.36"], "df")
    assert (ps.durum, ps.kural, ps.adaylar) == (S.OKUMA_BELIRSIZ, S.KURAL_YG, ("2.6.36", "9.7"))
    ps = S.program_surumu(["GNU pkg", "prog %s", "9.7"], "prog")
    assert ps.kural == S.KURAL_YB
    assert S.program_surumu(["GNU pkg"], "cat").durum == S.OKUMA_YOK


# ---------------------------------------------------------------- K5: gömülü kitaplık ayrımı
TMUX_BENZERI = ["\x1bP>|prog %s\x1b\\", "on %s %s %s", "using libevent %s %s", "6.5", "using ncurses %s %06u",
                "%s loop enter", "x: %s", "3.5a", "C.UTF-8"]


def test_k5_kitaplik_komsusu_dislanir():
    ps = S.program_surumu(TMUX_BENZERI + ["NCURSES6_TINFO_6.5.20240427"], "prog")
    assert (ps.durum, ps.surum, ps.kural, ps.dislanan) == (S.OKUMA_TAMAM, "3.5a", S.KURAL_YB, ("6.5",))
    ps = S.program_surumu(TMUX_BENZERI + ["/opt/x/lib/libevent_core-2.1.7.dylib"], "prog")
    assert (ps.durum, ps.surum, ps.dislanan) == (S.OKUMA_TAMAM, "3.5a", ("6.5",))


def test_k5_bagimlilik_yoksa_dislanmaz():
    ps = S.program_surumu(TMUX_BENZERI, "prog")
    assert (ps.durum, ps.adaylar, ps.dislanan) == (S.OKUMA_BELIRSIZ, ("3.5a", "6.5"), ())


def test_k5_sonraki_komsu_da_sayilir():
    ps = S.program_surumu(["prog %s", "3.8", "6.6", "using ncurses %s %06u", "libncursesw.so.6"], "prog")
    assert (ps.durum, ps.surum, ps.dislanan) == (S.OKUMA_TAMAM, "3.8", ("6.6",))


def test_k5_siradan_bicim_komsusu_programin_surumunu_dislamaz():
    # "missing %s" bir ad biçimi gibi görünür ama bağımlılıkta geçmez → programın sürümü kalır
    ps = S.program_surumu(["GNU pkg", "missing %s", "9.7", "write error", "libc.so.6", "GLIBC_2.17"], "cat")
    assert (ps.durum, ps.surum, ps.dislanan) == (S.OKUMA_TAMAM, "9.7", ())


def test_k5_kisa_ad_ve_programin_kendi_adi_dislanmaz():
    # tek harfli ad bağımlılıkta her yerde geçer: kitaplık sayılmaz
    assert S.kitaplik_surumleri(["c %s", "1.2", "libc.so.6"], "prog") == set()
    # komşu biçim programın kendi adını taşıyor → programın sürümü
    assert S.kitaplik_surumleri(["prog %s", "1.2", "libprog.so.1"], "prog") == set()
    assert S.program_surumu(["prog %s", "1.2", "libprog.so.1"], "prog").surum == "1.2"


def test_k5_uzak_kitaplik_bicimi_komsu_degil():
    # kitaplık biçimi iki dizgi ötede: komşu değil → dışlanmaz
    ps = S.program_surumu(["prog %s", "using ncurses %s", "x", "6.6", "3.8", "libncursesw.so.6"], "prog")
    assert (ps.durum, ps.adaylar) == (S.OKUMA_BELIRSIZ, ("3.8", "6.6"))


def test_k5_baglam_yoksa_yine_yok():
    # gömülü kitaplığın yalın sürümü tek başına program sürümü olmaz (bağlam şartı korunur)
    assert S.program_surumu(["1.3.1", "inflate failed (%d)", "libz.so.1"], "prog3").durum == S.OKUMA_YOK


# ---------------------------------------------------------------- yalın kümenin tamlığı (ölçüm sonrası)
def test_yalin_kurallari_kapali():
    assert S.program_surumu(["GNU pkg", "2.6.36"], "df", yalin_kurallari=False).durum == S.OKUMA_YOK
    assert S.program_surumu(["prog %s", "3.8"], "prog", yalin_kurallari=False).durum == S.OKUMA_YOK
    # B ve V kuralları etkilenmez
    assert S.program_surumu(["prog 3.4.1"], "prog", yalin_kurallari=False).surum == "3.4.1"
    assert S.program_surumu(["v1.5.7"], "prog", yalin_kurallari=False).surum == "1.5.7"


def test_etiket_bayt_yoksa_yalin_kurali_yok(tmp_path):
    import json
    st = tmp_path / "static"
    st.mkdir()
    (st / "ghidra_strings.json").write_text(json.dumps({"strings": [{"value": "GNU pkg"}, {"value": "2.6.36"}]}))
    et = S.surum_etiketi(st, None, None, None)
    assert et["hedef"]["durum"] == S.OKUMA_YOK
    et = S.surum_etiketi(st, tmp_path / "olmayan_ikili", None, None)
    assert et["hedef"]["durum"] == S.OKUMA_YOK
    ik = tmp_path / "df"
    ik.write_bytes(b"\x7fELF\x00GNU pkg\x009.7\x00")
    et = S.surum_etiketi(st, ik, None, None)
    # bayt girdisiyle yalın küme tam: iki yalın sayı → belirsiz (yanlış tek sürüm yok)
    assert et["hedef"]["durum"] == S.OKUMA_BELIRSIZ and et["hedef"]["kural"] == S.KURAL_YG


def test_etiket_c_dizgileri_kontrollu(tmp_path):
    # ürün yolu (``surum_etiketi``) bayt girdisini K0'lı okuyucuyla alır
    ik = tmp_path / "prog"
    ik.write_bytes(b"\x7fELF\x00\x1bP>|prog %s\x1b\\\x00using ncurses %s %06u\x006.6\x003.8\x00libncursesw.so.6\x00")
    et = S.surum_etiketi(None, ik, None, None)
    assert et["hedef"]["durum"] == S.OKUMA_TAMAM and et["hedef"]["surum"] == "3.8"
    assert et["hedef"]["kural"] == S.KURAL_YB
