"""GK-E5 (a) — K2'nin belirlenimci bütçesi: ek girdiler duvar saatiyle değil yürütülen adımla kesilir.

Saf testler sahte öykünücü ve sahte saatle koşar (Ghidra gerekmez). Öykünücülü test
(``KARADUL_OYKUN_TESTI=1``; yoksa atlanır) gerçek bir çifti iki ayrı "makine hızında" koşturur. Hiçbir
nesne işlemcide çalıştırılmaz: clang yalnız derler.
"""
from __future__ import annotations

import ast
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

_NOP4 = (0xD503201F).to_bytes(4, "little") * 3 + (0xD65F03C0).to_bytes(4, "little")
_TAM = {Y.KOD_TABANI + 4 * i for i in range(4)}


@pytest.fixture(autouse=True)
def _ontanim(monkeypatch):
    """Her test öntanımlı anahtarlarla başlar; kapsam kapısı bu dosyada kapalı (bütçe hükmü görünsün)."""
    for ad, deger in zip(("YAPILI_BELLEK", "YONLU_KIYAS", "TUZAK_ONARIMI", "KAPSAM_KAPISI"), O.URETEC_ADIMLARI["tuzak"]):
        monkeypatch.setattr(O, ad, deger)
    monkeypatch.setattr(O, "ADIM_BUTCELI", True)


class _Saat:
    """Sahte ``time`` modülü: her ``monotonic`` çağrısında ``adim`` saniye ilerler ("makinenin hızı")."""

    def __init__(self, adim: float, sicrama: dict[int, float] | None = None) -> None:
        self.simdi, self.adim, self.cagri, self.sicrama = 1000.0, adim, 0, dict(sicrama or {})

    def monotonic(self) -> float:
        self.cagri += 1
        self.simdi += self.adim + self.sicrama.get(self.cagri, 0.0)
        return self.simdi


class _Sahte:
    def __init__(self, kural):
        self.kural, self.cagri = kural, []

    def calistir(self, yer, cozucu, girdi, sabitler, bitis=None, iz=None):
        self.cagri.append((yer.ad, girdi.dizin, girdi.koken))
        return self.kural("a" if yer.ad == "_a" else "b", girdi, iz)


def _donus(x0=0, adim=10):
    return O.Gozlem(olaylar=[O.Olay("dönüş")], son="dönüş", donus=O.donus_kayitlari(x0, 0, 0), kosulan=set(_TAM), adim=adim)


def _cift(kural):
    ya, yb = Y.Yerlesim("_a", Y.KOD_TABANI, _NOP4), Y.Yerlesim("_b", Y.KOD_TABANI, _NOP4)
    oyk = _Sahte(kural)
    return O.cift_hukmu(oyk, ya, yb, Y.NesneCozucu(), baglam=O.KuralBaglami()), oyk


def _yonlu_kural(adim=10):
    """Her çalıştırma üretece yeni bir karşılaştırma noktası verir: yönlendirilmiş kuyruk hiç boşalmaz."""
    sayac = {"n": 0}

    def kural(t, g, iz):
        if iz is not None:
            sayac["n"] += 1
            x1 = dict(g.yazmaclar)["x1"] & 0xFFFFFFFF
            iz.kiyas.append((Y.KOD_TABANI + 4 * sayac["n"], "kiyas", 32, x1, 1000 + sayac["n"], None, False))
        return _donus(adim=adim)
    return kural


# ---------------------------------------------------------------- sabitler
def test_butce_sabitleri_on_kayittaki_gibi():
    """Ön kayıt §1: bütçe seçim kuralının çıktısı 300 000; emniyet 600 sn; anahtar öntanımda açık."""
    assert (O.ADIM_BUTCELI, O.CIFT_ADIM_BUTCESI, O.SURE_BUTCESI_SN) == (True, 300_000, 600.0)
    assert (O.ESKI_SURE_BUTCESI_SN, O.YONLU_SURE_PAYI, O.ADIM_BUTCESI) == (60.0, 0.5, 5_000)
    assert O.SURE_NEDENI == "bütçe: süre"
    for ad in ("zemin_olc.py", "k2_aday_olc.py", "k2_kucuk_olc.py"):
        agac = ast.parse((KOK / "scripts/arge/gerikurma" / ad).read_text(encoding="utf-8"))
        atanan = {h.id for d in ast.walk(agac) if isinstance(d, ast.Assign) for h in d.targets if isinstance(h, ast.Name)}
        assert not atanan & {"CIFT_ADIM_BUTCESI", "SURE_BUTCESI_SN", "ADIM_BUTCELI"}, ad


# ---------------------------------------------------------------- belirlenimcilik (sahte saat)
def test_butce_duvar_saatinden_bagimsiz(monkeypatch):
    """Aynı çift, biri 10 000 kat yavaş iki "makinede": koşulan girdi dizisi ve hüküm birebir aynı.
    Yavaş makinede eski süre payı (30 sn) çoktan dolmuştur; emniyet (600 sn) dolmamıştır."""
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 2_000)
    sonuc = []
    for hiz in (0.0001, 1.0):
        monkeypatch.setattr(O, "time", _Saat(hiz))
        h, oyk = _cift(_yonlu_kural())
        sonuc.append((h.hukum, h.neden, h.girdi_sayisi, tuple(oyk.cagri), h.kapsam["uretec"]["ek_adim"]))
    assert sonuc[0] == sonuc[1]
    assert sonuc[0][0] == O.FARK_YOK and sonuc[0][2] == O.N_GIRDI + 100         # 2 000 adım / (2 × 10) = 100 ek girdi


def test_eski_sure_payi_yuke_bagliydi(monkeypatch):
    """Anahtar kapalıyken (GK-E4a'nın yolu) aynı iki makine FARKLI sayıda girdi koşar: onarılan kusur."""
    monkeypatch.setattr(O, "ADIM_BUTCELI", False)
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 2_000)
    sayilar = []
    for hiz in (0.0001, 1.0):
        monkeypatch.setattr(O, "time", _Saat(hiz))
        h, _ = _cift(_yonlu_kural())
        sayilar.append(h.girdi_sayisi)
        assert h.hukum == O.FARK_YOK                                            # sessizce kısalmış fark_yok
    assert sayilar[0] > sayilar[1] and sayilar[0] == O.N_GIRDI + O.N_YAPILI + O.N_YONLU   # kapalıyken adım bütçesi yok


def test_butce_dolunca_yeni_girdi_baslamaz(monkeypatch):
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 95)
    h, oyk = _cift(_yonlu_kural(adim=10))
    ek = [c for c in oyk.cagri if c[2] != "taban"]
    assert len(ek) == 2 * 5                                                     # 5 × (10 + 10) = 100 ≥ 95
    assert h.kapsam["uretec"]["ek_adim"] == 100 and h.kapsam["uretec"]["butce_doldu"] is True
    assert h.hukum == O.FARK_YOK and h.girdi_sayisi == O.N_GIRDI + 5
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 100)                             # sınır: sayaç bütçeye EŞİTSE yeni girdi yok
    assert _cift(_yonlu_kural(adim=10))[0].girdi_sayisi == O.N_GIRDI + 5
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 101)
    assert _cift(_yonlu_kural(adim=10))[0].girdi_sayisi == O.N_GIRDI + 6


def test_butce_dolmadan_biten_ciftte_isaret_yok():
    h, _ = _cift(lambda t, g, iz: _donus())
    u = h.kapsam["uretec"]
    assert u["butce_doldu"] is False and u["ek_adim"] == O.N_YAPILI * 20 and h.girdi_sayisi == O.N_GIRDI + O.N_YAPILI


def test_taban_girdileri_butceye_sayilmaz(monkeypatch):
    """Taban girdileri (64) bütçeden bağımsız hep koşar; sayaç yalnız ek girdilerin adımını toplar."""
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 1)
    h, oyk = _cift(lambda t, g, iz: _donus(adim=4_000))
    assert [c[2] for c in oyk.cagri].count("taban") == 2 * O.N_GIRDI
    assert h.girdi_sayisi == O.N_GIRDI + 1 and h.kapsam["uretec"]["ek_adim"] == 8_000


def test_atlanan_girdinin_adimi_butceye_sayilir(monkeypatch):
    """İki tarafta aynı nedenle hükümsüz olup atlanan ek girdi de adım yürütmüştür (asıl maliyet buydu)."""
    monkeypatch.setattr(O, "CIFT_ADIM_BUTCESI", 25_000)

    def kural(t, g, iz):
        if g.koken == "taban":
            return _donus()
        return O.Gozlem(son=O.HUKUMSUZ, neden="bütçe: adım", adim=O.ADIM_BUTCESI)
    h, oyk = _cift(kural)
    u = h.kapsam["uretec"]
    assert u["atlanan"] == 3 and u["ek_adim"] == 30_000 and u["butce_doldu"] is True   # 3 × 10 000 ≥ 25 000
    assert h.hukum == O.FARK_YOK and h.girdi_sayisi == O.N_GIRDI


# ---------------------------------------------------------------- emniyet kesicisi
def test_emniyet_tetiklenince_hukumsuz_sure(monkeypatch):
    """Duvar saati ek girdilerde dolarsa hüküm ``hükümsüz: bütçe: süre``dir; kısaltılmış fark_yok dönmez."""
    monkeypatch.setattr(O, "time", _Saat(0.001, {40: O.SURE_BUTCESI_SN + 1}))
    h, oyk = _cift(_yonlu_kural())
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith(O.SURE_NEDENI + " (emniyet kesicisi")
    assert O.N_GIRDI < h.girdi_sayisi < O.N_GIRDI + O.N_YAPILI + O.N_YONLU


def test_emniyet_arayuz_hukmunu_de_hukumsuz_yapar(monkeypatch):
    monkeypatch.setattr(O, "time", _Saat(0.001, {40: O.SURE_BUTCESI_SN + 1}))
    yonlu = _yonlu_kural()

    def kural(t, g, iz):
        gz = yonlu(t, g, iz)
        if g.dizin == 5:
            gz.donus = O.donus_kayitlari(1 if t == "a" else 2, 0, 0)
        return gz
    h, _ = _cift(kural)
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith(O.SURE_NEDENI) and len(h.arayuz) == 1


def test_emniyetten_once_bulunan_kesin_fark_gecerli(monkeypatch):
    """Karşı örnek bulunmuşsa döngü zaten bitmiştir: sonradan dolan saat onu silmez."""
    monkeypatch.setattr(O, "time", _Saat(0.001))

    def kural(t, g, iz):
        hedef = "_h" if (t == "b" and g.dizin == O.N_GIRDI + 2) else "_g"
        return O.Gozlem(olaylar=[O.Olay("çağrı", hedef), O.Olay("dönüş")], son="dönüş",
                        donus=O.donus_kayitlari(0, 0, 0), kosulan=set(_TAM), adim=10)
    h, _ = _cift(kural)
    assert h.hukum == O.FARK_VAR and h.girdi == O.N_GIRDI + 2


def test_ek_girdide_sure_nedenli_gozlem_hukumsuz_yapar(monkeypatch):
    """Öykünücünün kendi emniyeti (``calistir`` içinde) ek girdide tetiklenirse de hüküm hükümsüzdür.
    Anahtar kapalıyken GK-E4a'nın davranışı: döngü sessizce kesilir, ``fark_yok`` döner."""
    def kural(t, g, iz):
        if g.dizin == O.N_GIRDI + 3:
            return O.Gozlem(son=O.HUKUMSUZ, neden=O.SURE_NEDENI, adim=7)
        return _donus()
    h, _ = _cift(kural)
    assert h.hukum == O.HUKUMSUZ and h.neden.startswith(O.SURE_NEDENI) and h.girdi_sayisi == O.N_GIRDI + 3
    monkeypatch.setattr(O, "ADIM_BUTCELI", False)
    h, _ = _cift(kural)
    assert h.hukum == O.FARK_YOK and h.girdi_sayisi == O.N_GIRDI + 3


def test_taban_girdisinde_sure_hukumsuz(monkeypatch):
    h, _ = _cift(lambda t, g, iz: O.Gozlem(son=O.HUKUMSUZ, neden=O.SURE_NEDENI) if g.dizin == 9 else _donus())
    assert h.hukum == O.HUKUMSUZ and h.neden == O.SURE_NEDENI and h.girdi == 9


def test_emniyet_suresi_anahtara_gore(monkeypatch):
    """``calistir``'a verilen bitiş: anahtar açıkken emniyet (600 sn), kapalıyken GK-E4a'nın 60 sn'si."""
    gorulen = []

    class _Kayit(_Sahte):
        def calistir(self, yer, cozucu, girdi, sabitler, bitis=None, iz=None):
            gorulen.append(bitis)
            return _donus()
    for acik, beklenen in ((True, O.SURE_BUTCESI_SN), (False, O.ESKI_SURE_BUTCESI_SN)):
        monkeypatch.setattr(O, "ADIM_BUTCELI", acik)
        monkeypatch.setattr(O, "time", _Saat(0.0))
        gorulen.clear()
        ya, yb = Y.Yerlesim("_a", Y.KOD_TABANI, _NOP4), Y.Yerlesim("_b", Y.KOD_TABANI, _NOP4)
        O.cift_hukmu(_Kayit(None), ya, yb, Y.NesneCozucu(), baglam=O.KuralBaglami())
        assert set(gorulen) == {1000.0 + beklenen}


# ---------------------------------------------------------------- ölçüm betiğinin anahtarı
def test_k2_aday_olc_e5_anahtari(monkeypatch):
    import importlib.util
    import sys
    yol = KOK / "scripts/arge/gerikurma/k2_aday_olc.py"
    spec = importlib.util.spec_from_file_location("gke5_k2_aday_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    monkeypatch.delenv("KARADUL_K2_E5", raising=False)
    for modul, alan in ((O, "ADIM_BUTCELI"), (Y, "VERI_ADI_ESLEME")):       # test bitince öntanıma döner
        monkeypatch.setattr(modul, alan, True)
    spec.loader.exec_module(mod)
    assert mod.E5_ANAHTARLARI == {"a": (O, "ADIM_BUTCELI"), "b": (Y, "VERI_ADI_ESLEME")}
    assert mod.e5_ayarla("kapali") == {"ADIM_BUTCELI": False, "VERI_ADI_ESLEME": False}
    assert (O.ADIM_BUTCELI, Y.VERI_ADI_ESLEME) == (False, False)
    assert mod.e5_ayarla("b") == {"ADIM_BUTCELI": False, "VERI_ADI_ESLEME": True} and Y.VERI_ADI_ESLEME is True
    assert mod.e5_ayarla("a, b") == {"ADIM_BUTCELI": True, "VERI_ADI_ESLEME": True}
    assert mod.e5_ayarla("a")["ADIM_BUTCELI"] is True and O.ADIM_BUTCELI is True and Y.VERI_ADI_ESLEME is False
    with pytest.raises(SystemExit):
        mod.e5_ayarla("a,zz")
    mod._kural_ayarla("e5a", False)
    assert O.ADIM_BUTCELI is False
    mod._kural_ayarla("e5a", True)
    assert O.ADIM_BUTCELI is True


# ---------------------------------------------------------------- öykünücüyle: iki "makine hızı", aynı hüküm
_DONGU_A = """
int g(int);
int f(int n, int *p) { int s = 0; for (int i = 0; i < (n & 63); i++) { if (p[i & 7] == i) s += g(i); else s ^= i; } return s; }
"""
_DONGU_B = """
int g(int);
int f(int n, int *p) { int s = 0; int k = n & 63; int i = 0; while (i < k) { if (p[i & 7] != i) s ^= i; else s += g(i); i++; } return s; }
"""


def _derle(tmp: Path, kaynak: str, ad: str, profil: str) -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", "--target=arm64-apple-macos", profil, "-fno-stack-protector", "-fno-builtin",
                    "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


@clang_gerek
@oykunucu_gerek
def test_oykunucuyle_iki_hizda_ayni_hukum_ve_girdi_sayisi(tmp_path, monkeypatch):
    """Gerçek çift (döngülü, eşdeğer iki yazım): gerçek saat ↔ hızlı akan saat ("yavaş makine"). Hız, ilk
    koşunun süresine göre seçilir: ikinci koşuda saat ≈ 90 sn gösterir (eski 30 sn'lik pay aşılır, 600 sn'lik
    emniyet aşılmaz). Anahtar açıkken hüküm, girdi sayısı ve ek adım birebir aynı; kapalıyken (GK-E4a'nın
    yolu) hızlı saatte girdi sayısı AZALIR (onarılan kusur gerçek öykünücüyle)."""
    import time as gercek
    na, nb = _derle(tmp_path, _DONGU_A, "a", "-O1"), _derle(tmp_path, _DONGU_B, "b", "-O2")
    oyk = O.Oykunucu()

    class _Hizli:
        def __init__(self, kat: float):
            self.t0, self.kat = gercek.monotonic(), kat

        def monotonic(self):
            return self.t0 + (gercek.monotonic() - self.t0) * self.kat

    def kos():
        h = O.nesne_cifti(oyk, na, "_f", nb, "_f")
        return (h.hukum, h.neden, h.kanal, h.girdi, h.girdi_sayisi, h.kapsam["uretec"]["ek_adim"]), h.sure_sn

    ilk, sure = kos()
    assert ilk[0] != O.FARK_VAR and ilk[4] > O.N_GIRDI + O.N_YAPILI               # eşdeğer iki yazım; yönlendirilmiş girdi koştu
    kat = 90.0 / max(sure, 0.01)
    monkeypatch.setattr(O, "time", _Hizli(kat))
    ikinci, saat_suresi = kos()
    if ikinci[0] == O.HUKUMSUZ and ikinci[1].startswith(O.SURE_NEDENI):
        monkeypatch.setattr(O, "time", gercek)
        pytest.skip("hızlı saat emniyeti (600 sn) aştı: makinenin yükü iki koşu arasında 10 kat değişti")
    assert saat_suresi > O.ESKI_SURE_BUTCESI_SN * O.YONLU_SURE_PAYI              # eski pay bu koşuda aşılmıştı
    assert ilk == ikinci
    monkeypatch.setattr(O, "ADIM_BUTCELI", False)                                # eski yol: aynı hızlı saatte kısalır
    monkeypatch.setattr(O, "time", _Hizli(kat))
    eski, _ = kos()
    monkeypatch.setattr(O, "time", gercek)
    assert eski[4] < ilk[4] or eski[1].startswith(O.SURE_NEDENI)
