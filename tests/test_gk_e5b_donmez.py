"""GK-E5b (c-i) — K2'de yerel dönmez kuralı (ön kayıt ``GK-E5b_on_kayit.md`` §2).

Kural kabul yönlüdür (A-48): çıkarımın her "döner" nedeni (kural ATEŞLEMEMELİ) ve olumlu durumu yazılıdır.
Saf testler komut sözcüklerini elle kurar; görüntü testleri S8'in özgün ikilisini yalnız OKUR; öykünücülü
testler (``KARADUL_OYKUN_TESTI=1``) ``clang -c`` çıktısını yalnız okur ve P-code yorumlayıcısında yürütür.
Hiçbir ikili ya da nesne işlemcide çalıştırılmaz.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

KOK = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")
S8 = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b"


def _ham(goreli: str, ad: str) -> Path | None:
    bulunan = sorted((S8 / goreli).glob(f"ws/workspaces/*/*/raw/{ad}")) if S8.is_dir() else []
    return bulunan[0] if len(bulunan) == 1 else None


CAT = _ham("debian/coreutils/cat", "cat")
cat_gerek = pytest.mark.skipif(CAT is None, reason="ölçüm kökü yok (debian/cat)")
OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")

# ---------------------------------------------------------------- komut sözcükleri (elle)
RET, NOP, MOV = 0xD65F03C0, 0xD503201F, 0xAA0103E0
BR_X16, BLR_X8, SVC, BRK, UDF = 0xD61F0200, 0xD63F0100, 0xD4000001, 0xD4200020, 0x00000000
RETAA, BC_KOSUL, MRS, ERET = 0xD65F0BFF, 0x54000010, 0xD53BD040, 0xD69F03E0
T = 0x1000                                          # kod tabanı
S_ABORT, S_EXIT, S_PUTS = 0x9000, 0x9010, 0x9020    # saplamalar
SAPLAMA = {S_ABORT: "abort", S_EXIT: "exit", S_PUTS: "puts"}
DONMEZ_AD = {"abort", "exit"}.__contains__


def _bl(pc: int, hedef: int) -> int:
    return 0x94000000 | (((hedef - pc) >> 2) & 0x03FFFFFF)


def _b(pc: int, hedef: int) -> int:
    return 0x14000000 | (((hedef - pc) >> 2) & 0x03FFFFFF)


def _cbz(pc: int, hedef: int) -> int:
    return 0xB4000000 | ((((hedef - pc) >> 2) & 0x7FFFF) << 5)


def _bkosul(pc: int, hedef: int) -> int:
    return 0x54000000 | ((((hedef - pc) >> 2) & 0x7FFFF) << 5) | 1


def _tbz(pc: int, hedef: int) -> int:
    return 0x36000000 | ((((hedef - pc) >> 2) & 0x3FFF) << 5)


def _kod(*parcalar: tuple[int, list]) -> dict[int, int]:
    """(taban, [sözcük | (kurucu, hedef)]) parçalarından adres → sözcük haritası."""
    kod: dict[int, int] = {}
    for taban, sozcukler in parcalar:
        for i, s in enumerate(sozcukler):
            pc = taban + 4 * i
            kod[pc] = s[0](pc, s[1]) if isinstance(s, tuple) else s
    return kod


def _tara(kod: dict[int, int], adres: int = T, kalici: dict | None = None) -> tuple[bool, bool]:
    return G.donmez_tara(kod.get, SAPLAMA.get, DONMEZ_AD, adres, {} if kalici is None else kalici)


# ---------------------------------------------------------------- saf: akış sınıfı ve hedef
def test_akis_turu_tablosu():
    assert G.akis_turu(MOV) == G.AKIS_DUZ and G.akis_turu(NOP) == G.AKIS_DUZ and G.akis_turu(MRS) == G.AKIS_DUZ
    assert G.akis_turu(_bl(T, T + 64)) == G.AKIS_BL and G.akis_turu(_b(T, T - 64)) == G.AKIS_B
    for w in (_cbz(T, T + 8), _bkosul(T, T + 8), _tbz(T, T + 8), 0x35000040, 0x37000040):
        assert G.akis_turu(w) == G.AKIS_KOSULLU, hex(w)
    assert G.akis_turu(BLR_X8) == G.AKIS_BLR
    assert G.akis_turu(BRK) == G.AKIS_TUZAK and G.akis_turu(UDF) == G.AKIS_TUZAK
    # dönen / bilinmeyen her şey: ret ailesi, br, svc, işaretçi doğrulamalı dönüş, bc.koşul, eret
    for w in (RET, 0xD65F0020, BR_X16, SVC, RETAA, BC_KOSUL, ERET, 0xD4000002, 0xD4000003):
        assert G.akis_turu(w) == G.AKIS_BILINMIYOR, hex(w)


def test_dal_hedefi_isaretli():
    for kur in (_bl, _b, _cbz, _bkosul, _tbz):
        for fark in (8, -8, 0x1000, -0x1000):
            assert G.dal_hedefi(kur(T, T + fark), T) == T + fark, (kur.__name__, fark)


# ---------------------------------------------------------------- saf: çıkarım — olumlu
def test_donmez_olumlu_cagri_ve_kuyruk():
    # error benzeri dönen çağrı + abort (gnulib xalloc_die biçimi); ardındaki ret'e ulaşılmaz
    assert _tara(_kod((T, [MOV, (_bl, S_PUTS), (_bl, S_ABORT), RET]))) == (True, True)
    assert _tara(_kod((T, [MOV, (_b, S_EXIT)]))) == (True, True)             # dönmeze kuyruk dalı
    assert _tara(_kod((T, [MOV, BRK]))) == (True, True)                      # tuzak
    assert _tara(_kod((T, [(_cbz, T + 12), (_bl, S_ABORT), UDF, (_bl, S_EXIT)]))) == (True, True)
    assert _tara(_kod((T, [BLR_X8, (_bl, S_ABORT)]))) == (True, True)        # dönen dolaylı çağrı + abort
    assert _tara(_kod((T, [NOP, (_b, T)]))) == (True, True)                  # sonsuz döngü: dönüş yok


def test_donmez_olumlu_yerel_zincir_ve_bellek():
    kod = _kod((T, [(_bl, T + 0x100), RET]), (T + 0x100, [MOV, (_bl, S_ABORT)]))
    kalici: dict[int, bool] = {}
    assert _tara(kod, T, kalici) == (True, True)
    assert kalici == {T: True, T + 0x100: True}


# ---------------------------------------------------------------- saf: çıkarım — olumsuz (kural ateşlememeli)
@pytest.mark.parametrize("ad, sozcukler", [
    ("ret", [MOV, RET]),
    ("çağrıdan sonra ret", [(_bl, S_PUTS), RET]),
    ("koşullu dalın düşen yolu ret", [(_cbz, T + 12), RET, NOP, (_bl, S_ABORT)]),
    ("koşullu dalın alınan yolu ret", [(_cbz, T + 8), (_bl, S_ABORT), RET]),
    ("b.koşul alınan yolu ret", [(_bkosul, T + 8), (_bl, S_ABORT), RET]),
    ("tbz alınan yolu ret", [(_tbz, T + 8), (_bl, S_ABORT), RET]),
    ("dönen içe aktarılana kuyruk dalı", [MOV, (_b, S_PUTS)]),
    ("br", [MOV, BR_X16]),
    ("svc", [SVC, (_bl, S_ABORT)]),
    ("retaa", [RETAA]),
    ("bc.koşul", [BC_KOSUL, (_bl, S_ABORT)]),
    ("kod dışına taşma", [MOV, NOP]),
    ("blr'den sonra ret", [BLR_X8, RET]),
    ("dönen yerel işleve çağrıdan sonra ret", [(_bl, T + 0x40), RET]),
])
def test_donmez_olumsuz(ad, sozcukler):
    kod = _kod((T, sozcukler), (T + 0x40, [MOV, RET]))
    if ad == "kod dışına taşma":
        del kod[T + 0x40], kod[T + 0x44]
    assert _tara(kod)[0] is False, ad


def test_donmez_hizasiz_ve_kod_olmayan_giris():
    kod = _kod((T, [(_bl, S_ABORT)]))
    assert _tara(kod, T + 2)[0] is False and _tara(kod, 0x5000)[0] is False


def test_donmez_komut_siniri(monkeypatch):
    kod = _kod((T, [NOP] * 40 + [(_bl, S_ABORT)]))
    assert _tara(kod)[0] is True
    monkeypatch.setattr(G, "DONMEZ_KOMUT_SINIRI", 40)
    assert _tara(kod)[0] is False


def test_donmez_ozyineleme_doner_varsayilir():
    # f: bl f; ret → kendi kendini çağırıp dönen işlev "dönmez" bulunmamalı; kesin olmayan sonuç belleğe girmez
    kod = _kod((T, [(_bl, T), RET]))
    kalici: dict[int, bool] = {}
    assert _tara(kod, T, kalici) == (False, False) and kalici == {}
    # karşılıklı özyineleme: a: bl b; ret — b: bl a; ret
    kod = _kod((T, [(_bl, T + 0x40), RET]), (T + 0x40, [(_bl, T), RET]))
    kalici = {}
    assert _tara(kod, T, kalici)[0] is False and _tara(kod, T + 0x40, kalici)[0] is False
    # özyinelemeli ama her yolu abort'ta biten işlev dönmezdir (varsayım yalnız yol ekler)
    assert _tara(_kod((T, [(_bl, T), (_bl, S_ABORT)]))) == (True, True)


def test_donmez_derinlik_siniri_kalici_bellege_yazmaz():
    n = G.DONMEZ_DERINLIK + 3
    parcalar = [(T + 0x40 * i, [(_bl, T + 0x40 * (i + 1)), RET]) for i in range(n)]
    parcalar.append((T + 0x40 * n, [(_bl, S_ABORT)]))
    kod = _kod(*parcalar)
    kalici: dict[int, bool] = {}
    sonuc, kesin = _tara(kod, T, kalici)
    assert sonuc is False and kesin is False and T not in kalici      # derinlik sınırı: "döner" VARSAYIMI
    assert all(v for v in kalici.values())                            # kalıcı bellekte yalnız kesin sonuç


def test_donmez_saplama_yerel_sayilmaz_ve_tek_tanim():
    class _Nesne:
        bicim = "elf"

    class _Gor(G.Goruntu):
        def __init__(self, kod):                    # yalnız yerel_donmez'in okuduğu alanlar
            self.nesne, self.saplama, self._kod = _Nesne(), dict(SAPLAMA), kod

        def sinif(self, adres):
            return G.KOD if adres in self._kod or adres in self.saplama else None

        def kod_sozcugu(self, adres):
            return self._kod.get(adres)

    g = _Gor(_kod((T, [(_bl, S_ABORT)]), (T + 0x40, [MOV, RET]), (T + 0x80, [(_bl, S_PUTS), (_b, S_EXIT)])))
    assert g.yerel_donmez(T) is True and g.yerel_donmez(T + 0x80) is True
    assert g.yerel_donmez(T + 0x40) is False
    assert g.yerel_donmez(S_ABORT) is False          # saplama: içe aktarılan, D-tablo'nun sahası
    assert g.yerel_donmez(0x7000) is False           # kod değil
    assert g._donmez[T] is True                      # bellekli
    # dönmez adı listesi D-tablo'yla tek tanım: listede olmayan ad ("puts") yolu bitirmez
    assert kk.belgeli_donmez_ad("abort", "elf") and not kk.belgeli_donmez_ad("puts", "elf")


def test_anahtar_ontanimi_kapali_ve_olcum_betigi():
    assert O.YEREL_DONMEZ_KURALI is False            # kabul yönlü kural: öntanım KAPALI
    yol = KOK / "scripts/arge/gerikurma/k2_aday_olc.py"
    spec = importlib.util.spec_from_file_location("gke5b_k2_aday_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    onceki = {**mod.e5_durumu(), **mod.e5b_durumu()}
    try:
        assert mod.E5B_ANAHTARLARI["c1"] == (O, "YEREL_DONMEZ_KURALI")
        mod.e5_ayarla("a,b")
        assert mod.e5b_durumu()["YEREL_DONMEZ_KURALI"] is False         # GK-E5'in komutları değişmedi
        mod.e5_ayarla("a,b,c1")
        assert mod.e5b_durumu()["YEREL_DONMEZ_KURALI"] is True and O.YEREL_DONMEZ_KURALI is True
        mod._kural_ayarla("e5c1", False)
        assert O.YEREL_DONMEZ_KURALI is False
        mod.e5_ayarla("kapali")
        assert mod.e5b_durumu()["YEREL_DONMEZ_KURALI"] is False
    finally:
        for (m, alan) in (*mod.E5_ANAHTARLARI.values(), *mod.E5B_ANAHTARLARI.values()):
            setattr(m, alan, onceki[alan])


# ---------------------------------------------------------------- gerçek görüntü (yalnız okuma)
@cat_gerek
def test_goruntu_cat_xalloc_die_donmez_ve_donen_islev():
    g = G.Goruntu(kk.Nesne.oku(CAT))
    assert g.yerel_donmez(0x107780) is True          # gnulib xalloc_die: error + abort
    assert g.yerel_donmez(0x103340) is True          # _start: __libc_start_main + abort
    donen = [a for a in (0x107410, 0x1074e8) if g.sinif(a) == G.KOD]
    assert donen and all(g.yerel_donmez(a) is False for a in donen)     # xnmalloc ailesi: döner
    assert all(g.yerel_donmez(a) is False for a in list(g.saplama)[:20])


# ---------------------------------------------------------------- öykünücülü (ürün yolu; N1-f)
def _derle(tmp: Path, kaynak: str, ad: str) -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", "--target=aarch64-unknown-linux-gnu", "-O1", "-fno-stack-protector",
                    "-fno-builtin", "-fno-inline", "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL,
                   capture_output=True)
    return kk.Nesne.oku(o)


@pytest.fixture(scope="module")
def oyk():
    if not OYKUNUCU:
        pytest.skip("öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
    return O.Oykunucu()


def _iz(oyk, g: G.Goruntu, n: kk.Nesne, ad: str) -> O.Gozlem:
    c = Y.UrunCozucu(g, {}, "")
    y = Y.yerlestir(n, ad, Y.aday_tabani(g), c)
    assert not y.hukumsuz, y.hukumsuz
    s = O.sabitleri_topla(y.baytlar)
    return oyk.calistir(y, c, O.girdiler_uret(s)[0], s)


GKE5B_C1_ADAY_METNI = """
extern void FUN_00107780(void);            /* özgünde dönmez (xalloc_die) */
extern long FUN_00107410(long, long);      /* özgünde dönen işlev */
extern void free(void *);                  /* cat içe aktarıyor */
long cagri(long a) { FUN_00107780(); return a + 1; }                 /* bl X + dönüş */
void kuyruk(void) { FUN_00107780(); }                               /* b X (kuyruk dalı) */
long donen(long a) { return FUN_00107410(a, 8) + 1; }                /* dönen yerel işlev: iz kesilmez */
long once_baska(long a) { free((void *)a); FUN_00107780(); return 3; }
"""


@oykunucu_gerek
@clang_gerek
@cat_gerek
def test_oykunucu_iz_yerel_donmezde_biter(oyk, tmp_path, monkeypatch):
    g = G.Goruntu(kk.Nesne.oku(CAT))
    n = _derle(tmp_path, GKE5B_C1_ADAY_METNI, "c1")
    monkeypatch.setattr(O, "YEREL_DONMEZ_KURALI", True)
    onceki = O.KURAL_SAYACI[O.KURAL_D_YEREL]
    for ad in ("cagri", "kuyruk"):                  # çağrı da kuyruk dalı da AYNI olay: "çağrı X" + "dönmez"
        gz = _iz(oyk, g, n, ad)
        assert [(o.tur, o.hedef) for o in gz.olaylar] == [("çağrı", "değer:0x107780"), ("dönmez", "")], ad
        assert gz.son == "dönmez" and gz.donmez_yerel
    assert O.KURAL_SAYACI[O.KURAL_D_YEREL] == onceki + 2
    gz = _iz(oyk, g, n, "donen")                    # N1-f: çağrıdan sonra DÖNEN yerel işlevde iz kesilmez
    assert gz.son == "dönüş" and not gz.donmez_yerel and [o.tur for o in gz.olaylar] == ["çağrı", "dönüş"]
    gz = _iz(oyk, g, n, "once_baska")               # önceki olaylar olduğu gibi kalır
    assert [(o.tur, o.hedef) for o in gz.olaylar] == [("çağrı", "free"), ("çağrı", "değer:0x107780"), ("dönmez", "")]
    assert O.KURAL_SAYACI[O.KURAL_D_YEREL] == onceki + 3


@oykunucu_gerek
@clang_gerek
@cat_gerek
def test_oykunucu_anahtar_kapaliyken_iz_kesilmez(oyk, tmp_path, monkeypatch):
    g = G.Goruntu(kk.Nesne.oku(CAT))
    n = _derle(tmp_path, GKE5B_C1_ADAY_METNI, "c1k")
    monkeypatch.setattr(O, "YEREL_DONMEZ_KURALI", False)
    onceki = O.KURAL_SAYACI[O.KURAL_D_YEREL]
    gz = _iz(oyk, g, n, "cagri")
    assert gz.son == "dönüş" and not gz.donmez_yerel and [o.tur for o in gz.olaylar] == ["çağrı", "dönüş"]
    gz = _iz(oyk, g, n, "kuyruk")
    assert [o.tur for o in gz.olaylar] == ["kuyruk", "dönüş"]
    assert O.KURAL_SAYACI[O.KURAL_D_YEREL] == onceki
