"""GK-E3 — K2'de dönmez çağrı (D-tablo, D-son) ve bellek tuzağı kuralları (ön kayıt ``GK-E3_on_kayit.md``).

İki kural da kabul yönlüdür (A-48): her dalın olumsuz çifti (kural KAPATMAMALI) ve olumlu çifti
(kural kapatmalı) yazılıdır. Saf testler gözlemleri elle kurar; öykünücülü testler (N1 (b) yapay
çiftleri) ``clang -c`` çıktısını yalnız okur ve P-code yorumlayıcısında yürütür
(``KARADUL_OYKUN_TESTI=1``; yoksa atlanır). Hiçbir nesne işlemcide çalıştırılmaz.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import imza_tablosu as IT
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

KOK = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")
OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")

ELF = O.KuralBaglami("elf")
MACHO = O.KuralBaglami("macho")


@pytest.fixture(autouse=True)
def _kurallar_acik(monkeypatch):
    monkeypatch.setattr(O, "DONMEZ_CAGRI_KURALI", True)
    monkeypatch.setattr(O, "BELLEK_TUZAGI_KURALI", True)
    monkeypatch.setattr(O, "KUYRUK_CAGRI_KURALI", True)


def _arg(**degis) -> tuple[tuple[str, int], ...]:
    taban = {f"x{i}": 0x100 + i for i in range(8)} | {f"d{i}": 0x200 + i for i in range(8)}
    taban.update(degis)
    return tuple(taban.items())


def _g(olaylar, son, ozgun=False, okunan=(), tuzak=None, dolayli=False, donus=(("x0", 1),)):
    g = O.Gozlem(list(olaylar), son, "", donus if son == "dönüş" else (), (("x19", 5),) if son == "dönüş" else ())
    g.ozgun = ozgun
    g.okunan = set(okunan)
    g.tuzak_sozcugu = tuzak
    g.donmez_dolayli = dolayli
    return g


def _kars(a, b, baglam=None):
    kurallar: list[str] = []
    f = O.gozlem_karsilastir(a, b, baglam, kurallar)
    return [x.kanal for x in f], kurallar


def _dönmez(hedef="değer:0x107780", arg=None, yazma=(), onceki=(), ozgun=True, dolayli=False):
    return _g([*onceki, O.Olay("çağrı", hedef, arg or _arg(), yazma), O.Olay("dönmez")], "dönmez",
              ozgun=ozgun, dolayli=dolayli)


def _kuyruk(hedef="değer:0x107780", arg=None, yazma=(), onceki=()):
    return _g([*onceki, O.Olay("kuyruk", hedef, arg or _arg(), yazma), O.Olay("dönüş")], "dönüş")


# ---------------------------------------------------------------- D-son (saf)
def test_d_son_olumlu_kuyruk_ve_cagri_sonrasi_surme():
    """Özgün ``bl X`` son sözcük (dönmez) ↔ aday ``b X`` ya da ``bl X`` + sürme: karşılaştırma biter."""
    assert _kars(_kuyruk(), _dönmez()) == ([], [O.KURAL_D_SON])
    surer = _g([O.Olay("çağrı", "değer:0x107780", _arg()), O.Olay("çağrı", "free", _arg()),
                O.Olay("dönüş")], "dönüş")
    assert _kars(surer, _dönmez()) == ([], [O.KURAL_D_SON])
    once = O.Olay("çağrı", "calloc", _arg(x1=7))
    assert _kars(_kuyruk(onceki=[once]), _dönmez(onceki=[once])) == ([], [O.KURAL_D_SON])
    # kural kapalı: GK-E2'nin hükmü (kanal a)
    O.DONMEZ_CAGRI_KURALI = False
    assert _kars(_kuyruk(), _dönmez()) == (["a"], [])


def test_d_son_olumsuz_hedef_arguman_yazma_onceki_fark():
    """Y1 farklı hedef, Y2 farklı argüman (kullanılmayan bile), Y3 çağrıdan önce farklı yazma,
    Y4 çağrıdan önce başka çağrı: hepsi ``fark_var`` (kanal a / c) kalır."""
    assert _kars(_kuyruk("değer:0x2000"), _dönmez())[0] == ["a"]
    assert _kars(_kuyruk(arg=_arg(x3=9)), _dönmez())[0][-1] == "a"
    assert _kars(_kuyruk(arg=_arg(d7=9)), _dönmez())[0][-1] == "a"
    assert _kars(_kuyruk(yazma=((0x3000, 1),)), _dönmez(yazma=((0x3000, 2),)))[0] == ["a"]
    once_a = O.Olay("çağrı", "h", _arg())
    assert _kars(_kuyruk(onceki=[once_a]), _dönmez())[0] == ["a"]
    once_y = O.Olay("çağrı", "calloc", _arg(), ((0x3000, 1),))
    once_z = O.Olay("çağrı", "calloc", _arg(), ((0x3000, 2),))
    assert _kars(_kuyruk(onceki=[once_y]), _dönmez(onceki=[once_z]))[0] == ["c"]


def test_d_son_yalniz_ozgunun_donmezine_guvenir():
    """Y10: ürün yolunda adayın ``dönmez``i güvenilmez (özgün sürüyor); nesne ↔ nesne kipinde iki
    taraf da S olabilir. ``blr``'den gelen ``dönmez`` ve ``öz+`` hedefi kapsam dışı."""
    aday_donmez = _dönmez(ozgun=False)
    ozgun_kuyruk = _kuyruk()
    ozgun_kuyruk.ozgun = True
    assert _kars(aday_donmez, ozgun_kuyruk)[0] == ["a"]
    assert _kars(_dönmez(ozgun=False), _kuyruk()) == ([], [O.KURAL_D_SON])       # nesne ↔ nesne
    assert _kars(_kuyruk(), _dönmez(dolayli=True))[0] == ["a"]
    assert _kars(_kuyruk("öz+0x10"), _dönmez("öz+0x10"))[0] == ["a"]


def test_d_son_karar_verici_degilse_sayilmaz():
    """İki taraf da aynı ``dönmez`` izi: fark yok, kural sayılmaz; önceki argüman farkı (b) kalır."""
    assert _kars(_dönmez(), _dönmez()) == ([], [])
    once_a = O.Olay("çağrı", "calloc", _arg(x1=1))
    once_b = O.Olay("çağrı", "calloc", _arg(x1=2))
    assert _kars(_kuyruk(onceki=[once_a]), _dönmez(onceki=[once_b])) == (["b"], [O.KURAL_D_SON])


# ---------------------------------------------------------------- D-tablo (saf)
def test_d_tablo_tek_tanim_ve_belgeli_parametreler():
    """Liste ``karsilastir_komut.belgeli_donmez_ad``'dan (oykun.py ad yazmaz); parametre sayısı tablodan."""
    metin = (KOK / "karadul/reconstruction/gerikurma/oykun.py").read_text(encoding="utf-8")
    assert "kk.belgeli_donmez_ad(" in metin
    for ad in IT.DONMEYEN_ADLAR:
        assert f'"{ad}"' not in metin and f"'{ad}'" not in metin, ad
    assert O._belgeli_yazmaclar("__assert_fail", "elf") == ("x0", "x1", "x2", "x3")
    assert O._belgeli_yazmaclar("___assert_rtn", "macho") == ("x0", "x1", "x2", "x3")
    assert O._belgeli_yazmaclar("abort", "elf") == ()
    assert O._belgeli_yazmaclar("err", "elf") is None              # değişken argümanlı: hepsi
    assert O._belgeli_yazmaclar("puts", "elf") is None or not kk.belgeli_donmez_ad("puts", "elf")


def test_d_tablo_olumlu_govde_ortasi_ve_kullanilmayan_yazmac():
    """Gövde ortasında belgeli ``__assert_fail``: özgün sonraki bloğa düşüyor, aday tuzak; ``abort``'ta
    kullanılmayan ``x3`` farkı (zstd ``FUN_0018af00``, sort ``FUN_00110fac`` kalıbı)."""
    c = O.Olay("çağrı", "__assert_fail", _arg(x5=1))
    c2 = O.Olay("çağrı", "__assert_fail", _arg(x5=2))
    aday = _g([c, O.Olay("tuzak", O.BOS)], "tuzak")
    ozgun = _g([c2, O.Olay("çağrı", "__assert_fail", _arg(x2=99)), O.Olay("dönmez")], "dönmez", ozgun=True)
    assert _kars(aday, ozgun, ELF) == ([], [O.KURAL_D_TABLO])
    assert _kars(aday, ozgun, None)[0] == ["b", "a"]                # biçim yok: kural yok
    ka = _g([O.Olay("kuyruk", "abort", _arg(x3=1)), O.Olay("dönüş")], "dönüş")
    kb = _g([O.Olay("çağrı", "abort", _arg(x3=2)), O.Olay("dönmez")], "dönmez", ozgun=True)
    assert _kars(ka, kb, ELF) == ([], [O.KURAL_D_TABLO])
    assert _kars(ka, kb, None)[0] == ["a"]                          # D-son değil: x3 farklı
    mac_a = _g([O.Olay("kuyruk", "___assert_rtn", _arg()), O.Olay("dönüş")], "dönüş")
    mac_b = _g([O.Olay("çağrı", "___assert_rtn", _arg()), O.Olay("dönmez")], "dönmez", ozgun=True)
    assert _kars(mac_a, mac_b, MACHO) == ([], [O.KURAL_D_TABLO])


def test_d_tablo_olumsuz():
    """Y2 belgeli parametre farkı (satır), değişken argümanlıda herhangi bir yazmaç, Y8 tablo dışı
    (dönen) içe aktarım, nesnede tanımlı aynı ad, yazma farkı: hepsi ``fark_var``."""
    def iki(ad, aa, ab, baglam=ELF, ya=(), yb=()):
        a = _g([O.Olay("çağrı", ad, aa, ya), O.Olay("tuzak", O.BOS)], "tuzak")
        b = _g([O.Olay("çağrı", ad, ab, yb), O.Olay("dönüş")], "dönüş", ozgun=True)
        return _kars(a, b, baglam)[0]
    assert iki("__assert_fail", _arg(x2=1), _arg(x2=2))[-1] == "a"
    assert iki("err", _arg(x5=1), _arg(x5=2))[-1] == "a"
    assert iki("puts", _arg(), _arg()) == ["a"]
    assert iki("_abort", _arg(), _arg(), O.KuralBaglami("macho", frozenset({"_abort"}))) == ["a"]
    assert iki("_abort", _arg(), _arg(), MACHO) == []
    assert iki("abort", _arg(), _arg(), ya=((0x3000, 1),), yb=((0x3000, 2),)) == ["c"]


# ---------------------------------------------------------------- bellek tuzağı (saf)
def _tuz(sinif, okunan=(), sozcuk=0x7000, onceki=(), yazma=()):
    return _g([*onceki, O.Olay("tuzak", sinif, (), yazma)], "tuzak", okunan=okunan, tuzak=sozcuk)


def test_tuzak_olumlu_ayri_kanit_satiri():
    """Aynı yüklemeler farklı sırayla: boş sayfa ↔ eşlenmemiş kapanır; etiket ``fark_yok`` DEĞİL."""
    assert _kars(_tuz(O.BOS, sozcuk=0x10), _tuz(O.ESLENMEMIS, sozcuk=0x7fa30000)) == ([], [O.KURAL_TUZAK])
    a = _tuz(O.BOS, okunan={0x3000}, sozcuk=0x10)
    b = _tuz(O.ESLENMEMIS, okunan={0x3000}, sozcuk=0x7fa30000)
    assert _kars(a, b) == ([], [O.KURAL_TUZAK])
    # bir taraf öbürünün tuzak sözcüğünü okumuş (geçerliydi öbüründe değil): alt küme koşulu tutar
    assert _kars(_tuz(O.BOS, okunan=set(), sozcuk=0x10),
                 _tuz(O.ESLENMEMIS, okunan={0x10}, sozcuk=0x7fa30000))[1] == [O.KURAL_TUZAK]
    hb = O.HukumBirikimi()
    assert hb.ekle(0, _g([O.Olay("dönüş")], "dönüş"), _g([O.Olay("dönüş")], "dönüş")) is None
    assert hb.ekle(1, a, b) is None
    h = hb.sonuc()
    assert h.hukum == O.FARK_YOK_TUZAK != O.FARK_YOK and h.kural == {O.KURAL_TUZAK: 1}
    assert h.sozluk()["kural"] == {O.KURAL_TUZAK: 1}
    # aynı sınıf bugün de eşit: etiket değişmez, kural sayılmaz (kural işlevi de aynı sınıfı kapatmaz)
    assert not O.tuzak_es(_tuz(O.BOS), _tuz(O.BOS), 0)
    assert O.tuzak_es(a, b, 0)
    hb = O.HukumBirikimi()
    hb.ekle(0, _tuz(O.BOS), _tuz(O.BOS))
    assert hb.sonuc().hukum == O.FARK_YOK and hb.sonuc().kural == {}
    O.BELLEK_TUZAGI_KURALI = False
    assert _kars(a, b) == (["a"], [])


def test_tuzak_olumsuz():
    """Y5 tuzak ↔ dönüş, Y6 brk ↔ bellek, Y11 salt okunur yazma ↔ bellek, Y7 tuzaktan önce farklı
    çağrı, tuzak olayında farklı yazma, Y9 okuma kümesi farklı (veri adı dizi kalıbı): ``fark_var``."""
    assert _kars(_tuz(O.BOS), _g([O.Olay("dönüş")], "dönüş"))[0] == ["a"]
    assert _kars(_g([O.Olay("tuzak", O.TUZAK_BRK)], "tuzak"), _tuz(O.BOS))[0] == ["a"]
    assert _kars(_tuz("salt_okunur"), _tuz(O.ESLENMEMIS))[0] == ["a"]
    assert _kars(_tuz(O.BOS, onceki=[O.Olay("çağrı", "h", _arg())]), _tuz(O.ESLENMEMIS))[0] == ["a"]
    assert _kars(_tuz(O.BOS, yazma=((0x3000, 1),)), _tuz(O.ESLENMEMIS))[0] == ["a"]
    # aday işaretçinin kendi sözcüğünü (d), özgün gösterdiği yeri (t) okudu
    d, t = 0x227fb0, 0x23a000
    assert _kars(_tuz(O.ESLENMEMIS, okunan={d}, sozcuk=0x7fa30000), _tuz(O.BOS, okunan={d, t}, sozcuk=0x10))[0] == ["a"]
    assert _kars(_tuz(O.ESLENMEMIS, okunan={d}), _tuz(O.BOS, okunan=set(), sozcuk=None))[0] == ["a"]


def test_tuzak_arayuz_farki_kalir():
    """Tuzakla kapanan girdi + başka girdide arayüz farkı: hüküm ``fark_var_arayuz``, kural sayılır."""
    hb = O.HukumBirikimi()
    hb.ekle(0, _tuz(O.BOS, sozcuk=0x10), _tuz(O.ESLENMEMIS, sozcuk=0x7fa30000))
    hb.ekle(1, _g([O.Olay("dönüş")], "dönüş", donus=(("x1", 1),)), _g([O.Olay("dönüş")], "dönüş", donus=(("x1", 2),)))
    h = hb.sonuc()
    assert h.hukum == O.FARK_VAR_ARAYUZ and h.kural == {O.KURAL_TUZAK: 1}


# ---------------------------------------------------------------- bellek modelinin kaydı (saf)
class _SahteOyk:
    def __init__(self):
        self.yazilan = []

    def _bellek_yaz(self, a, b):
        self.yazilan.append((a, b))


def test_okuma_kumesi_ve_tuzak_adresi_kaydi():
    yer = Y.Yerlesim("_f", Y.KOD_TABANI, b"\0" * 16)
    k = O._Kosu(_SahteOyk(), yer, Y.NesneCozucu(), O.girdiler_uret(())[0], ())
    a = Y.BOLGE_TABANI + 0x1004
    k.yukleme(a, 8)                                  # iki sözcüğe taşar
    k.yukleme(Y.YIGIN_UST - 16, 8)                  # çerçeve: kayda girmez
    assert k.okunan == {a & ~7, (a + 7) & ~7}
    with pytest.raises(O._Durdur):
        k.yukleme(0x18, 4)
    assert k.tuzak_adresi == 0x18
    k = O._Kosu(_SahteOyk(), yer, Y.NesneCozucu(), O.girdiler_uret(())[0], ())
    with pytest.raises(O._Durdur):
        k.saklama(0x6000_0004, 4, b"\1\2\3\4")
    assert k.tuzak_adresi == 0x6000_0004 and k.okunan == set()


def test_baglam_cozucuden_ve_nesneden():
    class _Nesne:
        bicim = "elf"

    class _Goruntu:
        nesne = _Nesne()

    class _Cozucu:
        goruntu = _Goruntu()

    assert O._cozucu_baglami(_Cozucu()) == O.KuralBaglami("elf")
    assert O._cozucu_baglami(Y.NesneCozucu()) == O.KuralBaglami(None)


@clang_gerek
def test_nesne_baglami_tanimli_adlar(tmp_path):
    n = _derle(tmp_path, "extern void abort(void);\nvoid g(void){}\nvoid f(void){ g(); abort(); }", "t")
    b = O.nesne_baglami(n, n)
    assert b.bicim == "macho" and "_f" in b.tanimli and "_g" in b.tanimli and "_abort" not in b.tanimli


# ---------------------------------------------------------------- ölçüm betiğinin kıyası (saf)
def _k2_aday_olc():
    yol = KOK / "scripts/arge/gerikurma/k2_aday_olc.py"
    spec = importlib.util.spec_from_file_location("gke3_k2_aday_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_kiyas_gecisleri():
    M = _k2_aday_olc()
    once = [{"cikti": "c", "dosya": "d", "islev": "f", "hukum": O.FARK_VAR, "ayrinti": "x", "girdi": 3},
            {"cikti": "c", "dosya": "d", "islev": "g", "hukum": O.FARK_VAR, "ayrinti": "y", "girdi": 0},
            {"cikti": "c", "dosya": "d", "islev": "h", "hukum": O.FARK_YOK, "ayrinti": "", "girdi": None}]
    sonra = [{**once[0], "hukum": O.FARK_YOK_TUZAK, "kural": {O.KURAL_TUZAK: 1}},
             {**once[1], "hukum": O.FARK_VAR_ARAYUZ, "kural": {O.KURAL_D_SON: 1}}, once[2]]
    k = M.kiyas_kayitlari(once, sonra)
    assert k["cift"] == 3 and k["fark_var_kabul"] == 1 and k["fark_var_arayuz"] == 1
    assert k["gecis"][f"{O.FARK_VAR} → {O.FARK_YOK_TUZAK}"] == 1
    assert [d["islev"] for d in k["degisen"]] == ["f", "g"]
    assert O.FARK_YOK_TUZAK in M.SONUCLAR and M.KABUL == (O.FARK_YOK, O.FARK_YOK_TUZAK)
    with pytest.raises(AssertionError):
        M.kiyas_kayitlari(once, sonra[:2])


# ---------------------------------------------------------------- N1 (b): yapay çiftler (öykünücü)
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


_NR = "__attribute__((noreturn))"
# (özgün tarafı = a, aday tarafı = b; nesne ↔ nesne kipi)
YAPAY_OLUMSUZ = {
    "Y1_hedef": (f"extern void die1(int) {_NR};\nvoid f(int x){{ die1(x + 1); }}",
                 "extern void die2(int);\nvoid f(int x){ die2(x + 1); }"),
    "Y2_arguman_son": (f"extern void die(int) {_NR};\nvoid f(int x){{ die(x + 1); }}",
                       "extern void die(int);\nvoid f(int x){ die(x + 2); }"),
    "Y2_arguman_tablo": (f"extern void __assert_rtn(const char*, const char*, int, const char*) {_NR};\n"
                         "void f(int x){ if (x == 0) __assert_rtn(\"f\", \"a.c\", 1, \"x\"); }",
                         "extern void __assert_rtn(const char*, const char*, int, const char*);\n"
                         "void f(int x){ if (x == 0) __assert_rtn(\"f\", \"a.c\", 2, \"x\"); }"),
    "Y3_once_yazma": (f"extern int *g; extern void die(int) {_NR};\nvoid f(int x){{ *g = 1; die(x); }}",
                      "extern int *g; extern void die(int);\nvoid f(int x){ *g = 2; die(x); }"),
    "Y4_once_cagri": (f"extern void h(void); extern void die(int) {_NR};\nvoid f(int x){{ h(); die(x); }}",
                      "extern void die(int);\nvoid f(int x){ die(x); }"),
    "Y6_brk_bellek": ("int f(volatile int *p){ __builtin_trap(); }",
                      "int f(volatile int *p){ return *p; }"),
    "Y7_tuzaktan_once_cagri": ("extern void h(void);\nint f(volatile int *p, volatile int *q){ h(); int a = *p; "
                               "int b = *q; return a + b; }",
                               "int f(volatile int *p, volatile int *q){ int b = *q; int a = *p; return a + b; }"),
    "Y8_donen_ice_aktarim": ("extern int puts(const char*); extern int g;\nint f(void){ puts(\"x\"); g = 1; return 0; }",
                             "extern int puts(const char*); extern int g;\nint f(void){ puts(\"x\"); g = 2; return 0; }"),
}
YAPAY_OLUMLU = {
    "P1_d_son": (f"extern void die(int) {_NR};\nvoid f(int x){{ die(x + 1); }}",
                 "extern void die(int);\nvoid f(int x){ die(x + 1); }", O.FARK_YOK, O.KURAL_D_SON),
    "P2_d_tablo": (f"extern void abort(void) {_NR}; extern int g;\nint f(int x){{ if (x == 0) abort(); g = x; return 0; }}",
                   "extern void abort(void); extern int g;\nint f(int x){ if (x == 0) abort(); g = x; return 0; }",
                   O.FARK_YOK, O.KURAL_D_TABLO),
    "P3_tuzak": ("int f(volatile int *p, volatile int *q){ int a = *p; int b = *q; return a + b; }",
                 "int f(volatile int *p, volatile int *q){ int b = *q; int a = *p; return a + b; }",
                 O.FARK_YOK_TUZAK, O.KURAL_TUZAK),
}


def _yapay(oyk, tmp: Path, ad: str, ka: str, kb: str, acik: bool) -> O.CiftHukmu:
    O.DONMEZ_CAGRI_KURALI = O.BELLEK_TUZAGI_KURALI = acik
    a = _derle(tmp, ka, f"{ad}_a")
    b = _derle(tmp, kb, f"{ad}_b")
    return O.nesne_cifti(oyk, a, "_f", b, "_f")


@oykunucu_gerek
@clang_gerek
@pytest.mark.parametrize("ad", sorted(YAPAY_OLUMSUZ))
def test_n1b_olumsuz(oyk, tmp_path, ad):
    """Kural açık ve kapalı: ``fark_var`` (kural kapatmamalı)."""
    ka, kb = YAPAY_OLUMSUZ[ad]
    for acik in (False, True):
        h = _yapay(oyk, tmp_path, ad, ka, kb, acik)
        assert h.hukum == O.FARK_VAR, (acik, h.sozluk())


@oykunucu_gerek
@clang_gerek
@pytest.mark.parametrize("ad", sorted(YAPAY_OLUMLU))
def test_n1b_olumlu(oyk, tmp_path, ad):
    """Kural kapalıyken ``fark_var``, açıkken kabul (kural belirleyici)."""
    ka, kb, beklenen, kural = YAPAY_OLUMLU[ad]
    kapali = _yapay(oyk, tmp_path, ad, ka, kb, False)
    assert kapali.hukum == O.FARK_VAR, kapali.sozluk()
    acik = _yapay(oyk, tmp_path, ad, ka, kb, True)
    assert acik.hukum == beklenen and acik.kural.get(kural), acik.sozluk()
