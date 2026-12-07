"""GK-E5b (d) b-1 — K2'de arayüz kanalı b: belgeli içe aktarılanın argüman DIŞI yazmaçları (ön kayıt §3).

Kural kabul yönlüdür (A-48): her koşulun olumsuz çifti (kayıt KALMALI) ve olumlu çifti yazılıdır. Testler
gözlemleri elle kurar (saf); hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import imza_tablosu as IT
from karadul.reconstruction.gerikurma import oykun as O

KOK = Path(__file__).resolve().parents[1]
ELF = O.KuralBaglami("elf")
MACHO = O.KuralBaglami("macho")


@pytest.fixture(autouse=True)
def _kural_acik(monkeypatch):
    monkeypatch.setattr(O, "ARAYUZ_B_KURALI", True)
    monkeypatch.setattr(O, "DONMEZ_CAGRI_KURALI", True)
    monkeypatch.setattr(O, "BELLEK_TUZAGI_KURALI", True)
    monkeypatch.setattr(O, "KUYRUK_CAGRI_KURALI", True)


def _arg(**degis) -> tuple[tuple[str, int], ...]:
    taban = {f"x{i}": 0x100 + i for i in range(8)} | {f"d{i}": 0x200 + i for i in range(8)}
    taban.update(degis)
    return tuple(taban.items())


def _iz(hedef: str, arg, tur: str = "çağrı", donus=(("x0", 1), ("x1", 2), ("v0", 0))) -> O.Gozlem:
    g = O.Gozlem([O.Olay(tur, hedef, arg), O.Olay("dönüş")], "dönüş", "", donus, (("x19", 5),))
    g.son_cagri = (1, 2, 0)
    return g


def _kars(hedef: str, baglam, tur_b: str = "çağrı", **degis):
    onceki = O.KURAL_SAYACI[O.KURAL_ARAYUZ_B]
    f = O.gozlem_karsilastir(_iz(hedef, _arg()), _iz(hedef, _arg(**degis), tur_b), baglam, [])
    return [(x.kanal, x.ayrinti) for x in f], O.KURAL_SAYACI[O.KURAL_ARAYUZ_B] - onceki


# ---------------------------------------------------------------- olumlu: argüman dışı yazmaç kayıt olmaz
def test_arguman_disi_yazmac_kayit_olmaz():
    assert _kars("free", ELF, x1=9, x7=9, d0=9) == ([], 1)                     # free(void *): yalnız x0 argüman
    assert _kars("__errno_location", ELF, x0=9, d3=9) == ([], 1)               # argümansız
    assert _kars("memcmp", ELF, x3=9) == ([], 1) and _kars("_free", MACHO, x2=9) == ([], 1)
    assert _kars("vfprintf", ELF, x3=9) == ([], 1)                             # va_list tek yazmaç (başvuruyla)


def test_arguman_yazmacindaki_fark_kalir_ve_fark_var_olmaz():
    f, n = _kars("free", ELF, x0=9, x1=9)
    assert f == [("b", "free:x0")] and n == 1                                  # yalnız argüman dışı kısım silinir
    assert _kars("memcmp", ELF, x2=9) == ([("b", "memcmp:x2")], 0)             # argüman: kayıt aynen, kural yok
    b = O.HukumBirikimi(ELF)
    b.ekle(0, _iz("free", _arg()), _iz("free", _arg(x0=9)))
    assert b.sonuc().hukum == O.FARK_VAR_ARAYUZ                                # ret yönlü değişiklik YOK
    b = O.HukumBirikimi(ELF)
    b.ekle(0, _iz("free", _arg()), _iz("free", _arg(x5=9)))
    assert b.sonuc().hukum == O.FARK_YOK


# ---------------------------------------------------------------- olumsuz: kural kapanır, kayıt KALIR
@pytest.mark.parametrize("neden, hedef, baglam", [
    ("değişken argümanlı", "printf", ELF),
    ("değişken argümanlı (_chk)", "__fprintf_chk", ELF),
    ("belgesiz içe aktarılan", "pthread_mutex_lock", ELF),
    ("takma ad", "__isoc23_strtol", ELF),
    ("kayan parametreli", "fmod", ELF),
    ("yerel işlev (adres)", "değer:0x107780", ELF),
    ("birimin kendisi", "öz+0x40", ELF),
    ("ek taşıyan ad", "free+0x8", ELF),
    ("Mach-O'da öneksiz ad", "free", MACHO),
    ("biçim bilinmiyor", "free", O.KuralBaglami(None)),
    ("bağlam yok", "free", None),
    ("ad nesnede tanımlı", "free", O.KuralBaglami("elf", frozenset({"free"}))),
])
def test_kural_kapanir(neden, hedef, baglam):
    f, n = _kars(hedef, baglam, x5=9)
    assert f == [("b", f"{hedef}:x5")] and n == 0, neden


def test_beyaz_liste_disi_tip_kurali_kapatir(monkeypatch):
    # tablonun bugünkü işaretçi olmayan parametre tipleri: kayan dışında hepsi beyaz listede
    tipler = {p for k in IT.TABLO.values() for p in k.parametreler if "*" not in p}
    assert tipler - O.TEK_YAZMAC_TIPLERI == {"double"}
    assert _kars("lseek", ELF, x5=9) == ([], 1)                                # (int, off_t, int): hepsi listede
    monkeypatch.setattr(O, "TEK_YAZMAC_TIPLERI", O.TEK_YAZMAC_TIPLERI - {"off_t"})
    assert _kars("lseek", ELF, x5=9) == ([("b", "lseek:x5")], 0)


def test_anahtar_kapaliyken_kayit_degismez(monkeypatch):
    monkeypatch.setattr(O, "ARAYUZ_B_KURALI", False)
    assert _kars("free", ELF, x1=9, x0=9) == ([("b", "free:x0,x1")], 0)
    assert O.ARAYUZ_B_KURALI is False


def test_ontanim_kapali():
    # kabul yönlü kurallar öntanımda KAPALI (kaynak metninden: test düzeneği anahtarı açtığı için)
    kaynak = (KOK / "karadul/reconstruction/gerikurma/oykun.py").read_text(encoding="utf-8")
    assert "\nARAYUZ_B_KURALI = False" in kaynak and "\nYEREL_DONMEZ_KURALI = False" in kaynak


def test_kanal_d_ve_olay_farki_degismez():
    # kanal d (dönüş yazmacı) bu kuralın dışında: çağıran kanıtı olmadan arayüzde kalır
    a = _iz("free", _arg())
    b = _iz("free", _arg(x4=9), donus=(("x0", 1), ("x1", 7), ("v0", 0)))
    f = O.gozlem_karsilastir(a, b, ELF, [])
    assert [(x.kanal, x.ayrinti) for x in f] == [("d", "x1")]
    # farklı hedef kesin fark kalır (kural yalnız tür ve hedef eşitken bakar)
    f = O.gozlem_karsilastir(_iz("free", _arg()), _iz("malloc", _arg(x4=9)), ELF, [])
    assert [x.kanal for x in f] == ["a"]
    # çerçeve dışı yazma farkı kesin fark kalır
    c = _iz("free", _arg(x4=9))
    c.olaylar[0] = O.Olay("çağrı", "free", _arg(x4=9), ((0x30000000, 1),))
    assert [x.kanal for x in O.gozlem_karsilastir(a, c, ELF, [])] == ["c"]


def test_kuyruk_ve_cagri_esitken_de_uygulanir():
    # GK-E2'nin kuyruk ↔ çağrı eşliği: olay eşit sayılır, argüman dışı fark yine silinir
    f, n = _kars("free", ELF, tur_b="kuyruk", x6=9)
    assert f == [] and n == 1


def test_d_kurali_ile_birlikte_sayac_ve_cift_kaydi(monkeypatch):
    # D-son / D-tablo karar verirken de sayaç işler (ham karşılaştırma): ateşleme kayda girmeden kaybolmaz
    onceki = O.KURAL_SAYACI[O.KURAL_ARAYUZ_B]
    a = O.Gozlem([O.Olay("çağrı", "free", _arg()), O.Olay("çağrı", "abort", _arg()), O.Olay("dönmez")], "dönmez")
    b = O.Gozlem([O.Olay("çağrı", "free", _arg(x3=9)), O.Olay("çağrı", "abort", _arg()),
                  O.Olay("çağrı", "free", _arg()), O.Olay("dönüş")], "dönüş", "", (("x0", 1),), (("x19", 5),))
    kurallar: list[str] = []
    f = O.gozlem_karsilastir(a, b, ELF, kurallar)
    assert f == [] and kurallar == [O.KURAL_D_TABLO] and O.KURAL_SAYACI[O.KURAL_ARAYUZ_B] > onceki
    assert O.KURAL_ARAYUZ_B in O.E5B_KURALLARI and O.KURAL_D_YEREL in O.E5B_KURALLARI


def test_olcum_betigi_anahtari():
    yol = KOK / "scripts/arge/gerikurma/k2_aday_olc.py"
    spec = importlib.util.spec_from_file_location("gke5b_d_k2_aday_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    onceki = {**mod.e5_durumu(), **mod.e5b_durumu()}
    try:
        assert mod.E5B_ANAHTARLARI["d"] == (O, "ARAYUZ_B_KURALI")
        mod.e5_ayarla("a,b")
        assert not any(mod.e5b_durumu().values())                             # GK-E5'in komutları değişmedi
        mod.e5_ayarla("a,b,d")
        assert mod.e5b_durumu() == {"YEREL_DONMEZ_KURALI": False, "ARAYUZ_B_KURALI": True,
                                    "ARAYUZ_YEREL_KURALI": False}
        assert mod.E5B_ANAHTARLARI["d2"] == (O, "ARAYUZ_YEREL_KURALI")
        mod.e5_ayarla("a,b,d2")
        assert mod.e5b_durumu() == {"YEREL_DONMEZ_KURALI": False, "ARAYUZ_B_KURALI": False,
                                    "ARAYUZ_YEREL_KURALI": True}
        with pytest.raises(SystemExit):
            mod.e5_ayarla("a,b,zz")
    finally:
        for (m, alan) in (*mod.E5_ANAHTARLARI.values(), *mod.E5B_ANAHTARLARI.values()):
            setattr(m, alan, onceki[alan])


# ================================================================ (d) b-2: yerel çağrılanın okumadığı yazmaç
YEREL = "değer:0x107780"


def _baglam_yerel(canli: dict, cagrilar: list | None = None) -> O.KuralBaglami:
    """Sahte canlılık sorgusu: (adres, yazmaç) → okur mu; bilinmeyen yazmaç "okur" (temkinli)."""
    def yerel_canli(adres: int, yazmac: str) -> bool:
        if cagrilar is not None:
            cagrilar.append((adres, yazmac))
        return canli.get((adres, yazmac), True)
    return O.KuralBaglami("elf", frozenset(), yerel_canli)


def _kars_yerel(hedef: str, baglam, **degis):
    onceki = O.KURAL_SAYACI[O.KURAL_ARAYUZ_YEREL]
    f = O.gozlem_karsilastir(_iz(hedef, _arg()), _iz(hedef, _arg(**degis)), baglam, [])
    return [(x.kanal, x.ayrinti) for x in f], O.KURAL_SAYACI[O.KURAL_ARAYUZ_YEREL] - onceki


def test_yerel_okumayan_yazmac_kayit_olmaz(monkeypatch):
    monkeypatch.setattr(O, "ARAYUZ_YEREL_KURALI", True)
    cagrilar: list = []
    b = _baglam_yerel({(0x107780, "x1"): False, (0x107780, "d2"): False}, cagrilar)
    assert _kars_yerel(YEREL, b, x1=9, d2=9) == ([], 1)
    assert sorted(cagrilar) == [(0x107780, "d2"), (0x107780, "x1")]           # yalnız FARKLI yazmaçlar sorulur
    # okunan (ya da kanıtlanamayan) yazmaç kalır; yalnız kanıtlı kısım silinir
    assert _kars_yerel(YEREL, b, x1=9, x0=9) == ([("b", YEREL + ":x0")], 1)
    assert _kars_yerel(YEREL, b, x0=9) == ([("b", YEREL + ":x0")], 0)


def test_yerel_kural_kapanir(monkeypatch):
    okumaz = {(0x107780, "x1"): False}
    # anahtar kapalı
    assert _kars_yerel(YEREL, _baglam_yerel(okumaz), x1=9) == ([("b", YEREL + ":x1")], 0)
    monkeypatch.setattr(O, "ARAYUZ_YEREL_KURALI", True)
    # canlılık sorgusu yok (nesne ↔ nesne kipi, çözücü yok)
    assert _kars_yerel(YEREL, ELF, x1=9) == ([("b", YEREL + ":x1")], 0)
    assert _kars_yerel(YEREL, None, x1=9) == ([("b", YEREL + ":x1")], 0)
    # başka adres: kanıt o adrese ait
    assert _kars_yerel("değer:0x107784", _baglam_yerel(okumaz), x1=9) == ([("b", "değer:0x107784:x1")], 0)
    # adlı (içe aktarılan) ve birimin kendisi: b-2'nin dışı
    assert _kars_yerel("pthread_mutex_lock", _baglam_yerel(okumaz), x1=9)[1] == 0
    assert _kars_yerel("öz+0x40", _baglam_yerel(okumaz), x1=9) == ([("b", "öz+0x40:x1")], 0)
    assert O.ARAYUZ_YEREL_KURALI is True and O.KURAL_ARAYUZ_YEREL in O.E5B_KURALLARI


def test_yerel_ontanim_kapali_ve_kimlik_oneki():
    kaynak = (KOK / "karadul/reconstruction/gerikurma/oykun.py").read_text(encoding="utf-8")
    assert "\nARAYUZ_YEREL_KURALI = False" in kaynak
    assert YEREL.startswith(O.YEREL_HEDEF_ONEKI) and int(YEREL[len(O.YEREL_HEDEF_ONEKI):], 16) == 0x107780


def test_canlilik_bagla_urun_yolu_kosullari():
    class _Gor:
        def __init__(self):
            self.sorgu = []

        def yerel_canli(self, adres, yazmac, kullanim, ice_arguman):
            self.sorgu.append((adres, yazmac, ice_arguman("free"), ice_arguman("printf")))
            return False

    class _Cozucu:
        goruntu = _Gor()

    class _Oyk:
        def kullanim(self, w):
            return frozenset(), frozenset()

    b = O.canlilik_bagla(ELF, _Oyk(), _Cozucu())
    assert b.bicim == "elf" and b.yerel_canli(0x1000, "x3") is False
    # içe aktarılanın argümanları b-1'in tanımıyla (tek tanım): free → (x0,), değişken argümanlı → None
    assert _Cozucu.goruntu.sorgu == [(0x1000, "x3", ("x0",), None)]
    assert O.canlilik_bagla(ELF, _Oyk(), object()).yerel_canli is None        # görüntü yok: nesne ↔ nesne
    assert O.canlilik_bagla(O.KuralBaglami(None), _Oyk(), _Cozucu()).yerel_canli is None
    assert O.canlilik_bagla(ELF, object(), _Cozucu()).yerel_canli is None     # P-code çözücüsü yok


OYKUNUCU_D2 = __import__("os").environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()


@pytest.mark.skipif(not OYKUNUCU_D2, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
def test_oykunucu_kullanim_pcodedan():
    """Komutun kullanım / tanım kümesi P-code'dan (yalnız çözme; hiçbir komut yürütülmez)."""
    oyk = O.Oykunucu()
    B = frozenset
    beklenen = {
        0xAA0103E0: (B({"x1"}), B({"x0"})),             # mov x0,x1
        0x8B030022: (B({"x1", "x3"}), B({"x2"})),       # add x2,x1,x3
        0xF9400823: (B({"x1"}), B({"x3"})),             # ldr x3,[x1,#16]
        0xF90007E1: (B({"x1"}), B()),                   # str x1,[sp,#8]
        0x528000A1: (B(), B({"x1"})),                   # mov w1,#5 (32 bit yazma 64 biti sıfırlar: tam yazma)
        0xF1000C3F: (B({"x1"}), B()),                   # cmp x1,#3
        0x9A820020: (B({"x1", "x2"}), B()),             # csel x0,x1,x2,eq (komut içi dal: yazma sayılmaz)
        0xB0000001: (B(), B({"x1"})),                   # adrp x1
        0x1E604020: (B({"d1"}), B({"d0"})),             # fmov d0,d1
        0xF2800021: (B({"x1"}), B({"x1"})),             # movk x1,#1 (önce okur)
        0xB4000041: (B({"x1"}), B()),                   # cbz x1
        0xD65F03C0: (B(), B()),                         # ret
        0x39400021: (B({"x1"}), B({"x1"})),             # ldrb w1,[x1]
        0xD63F0100: (B(), B()),                         # blr x8 (x8 argüman yazmacı değil)
        0xA9BF7BFD: (B(), B()),                         # stp x29,x30,[sp,#-16]!
        0xD503201F: (B(), B()),                         # nop (P-code'u boş; ipucu uzayı: etkisiz)
        0xD503245F: (B(), B()),                         # bti c
        0xD503233F: (B(), B()),                         # paciasp
        0xD50323BF: (B(), B()),                         # autiasp
    }
    # ipucu uzayı DIŞINDA P-code'u boş komut "etkisiz" sayılmaz: ön getirme ya çözülemedi ya da tabanını okur
    on_getirme = oyk.kullanim(0xF9800020)               # prfm pldl1keep,[x1]
    assert on_getirme is None or "x1" in on_getirme[0]
    for w, k in beklenen.items():
        assert oyk.kullanim(w) == k, hex(w)
    assert oyk.kullanim(0xAA0103E0) is oyk._kullanim[0xAA0103E0]            # bellekli
    assert oyk.kullanim(0xFFFFFFFF) is None                                 # çözülemeyen sözcük: "okur" sayılır
