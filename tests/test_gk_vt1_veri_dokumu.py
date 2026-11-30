"""GK-VT1: veri simgesi tip dökümü (``static/ghidra_data.json``, şema ``karadul-ghidra-data/1``).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKVT1.md``. Ghidra / JVM gerekmez:
sınıflama ve kayıt kurma saf işlevlerde (sahte tip sınıflarıyla), Ghidra uyarlayıcısı
(``GhidraHeadless._extract_data``) sahte programla, köprüye bağlanması sahte köprüyle sınanır.
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

import karadul.ghidra.headless as headless_mod
from karadul.config import Config
from karadul.ghidra.headless import (
    ADIM_DATA,
    ADIM_PCODE,
    ADIM_XREF,
    GHIDRA_ADIMLARI,
    VERI_DOKUMU_SEMASI,
    VERI_KUMELERI,
    VERI_TURLERI,
    GhidraHeadless,
    _AdimDenetcisi,
    decompile_adi,
    erisim_ozeti,
    veri_dokumu,
    veri_kaydi,
    veri_tipi_betimi,
)


# ---------------------------------------------------------------------------
# Sahte Ghidra tip sınıfları
# ---------------------------------------------------------------------------
class _DT:
    def __init__(self, ad: str, yol: str = "/", taban=None, hedef=None, oge=None, n=None):
        self.ad, self.yol, self.taban, self.hedef, self.oge, self.n = ad, yol, taban, hedef, oge, n

    def getDisplayName(self):  # noqa: N802
        return self.ad

    def getCategoryPath(self):  # noqa: N802
        return self.yol

    def getLength(self):  # noqa: N802
        return 8


class FPointer(_DT):
    def getDataType(self):  # noqa: N802
        return self.hedef


class FArray(_DT):
    def getDataType(self):  # noqa: N802
        return self.oge

    def getNumElements(self):  # noqa: N802
        return self.n


class FTypeDef(_DT):
    def getBaseDataType(self):  # noqa: N802
        return self.taban


class FStruct(_DT):
    pass


class FUnion(_DT):
    pass


class FEnum(_DT):
    pass


class FFunc(_DT):
    pass


class FStr(_DT):
    pass


class FInt(_DT):
    pass


class FFloat(_DT):
    pass


class FUndef(_DT):
    pass


class FOther(_DT):
    pass


class _Sym:
    def __init__(self, ad: str, adres=None, etiket: bool = True):
        self.ad, self.adres, self.etiket = ad, adres, etiket

    def getName(self):  # noqa: N802
        return self.ad

    def getAddress(self):  # noqa: N802
        return self.adres


S = types.SimpleNamespace(
    Pointer=FPointer, Array=FArray, Structure=FStruct, Union=FUnion, Enum=FEnum, TypeDef=FTypeDef,
    FunctionDefinition=FFunc, AbstractStringDataType=FStr, temel=(FInt, FFloat),
    tanimsiz_mi=lambda dt: isinstance(dt, FUndef),
    dinamik_ad=lambda program, addr: "DAT_%s" % addr,
    veri_simgesi_mi=lambda sym: sym.etiket,
    LOAD=2, STORE=3,
)

INT = FInt("int")
CHAR = FInt("char")
YAPI = FStruct("stat", "/stat.h")


# ---------------------------------------------------------------------------
# Sınıflama (veri_tipi_betimi)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("dt, beklenen", [
    (None, {"tip": "undefined", "tur": "tanimsiz"}),
    (FUndef("undefined8"), {"tip": "undefined8", "tip_yolu": "/", "tur": "tanimsiz"}),
    (INT, {"tip": "int", "tip_yolu": "/", "tur": "temel"}),
    (FFloat("double"), {"tip": "double", "tip_yolu": "/", "tur": "temel"}),
    (YAPI, {"tip": "stat", "tip_yolu": "/stat.h", "tur": "yapi"}),
    (FUnion("u"), {"tip": "u", "tip_yolu": "/", "tur": "birlik"}),
    (FEnum("e"), {"tip": "e", "tip_yolu": "/", "tur": "enum"}),
    (FStr("string"), {"tip": "string", "tip_yolu": "/", "tur": "dizgi"}),
    (FOther("GUID"), {"tip": "GUID", "tip_yolu": "/", "tur": "diger"}),
])
def test_tip_sinifi(dt, beklenen) -> None:
    assert veri_tipi_betimi(dt, S) == beklenen


def test_isaretci_gosterilen_tip_ve_genel_isaretci() -> None:
    assert veri_tipi_betimi(FPointer("stat *", hedef=YAPI), S) == {
        "tip": "stat *", "tip_yolu": "/", "tur": "isaretci", "gosterilen_tip": "stat"}
    # Ghidra'nın genel `pointer`'ı: gösterilen tip bilinmiyor → alan yazılmaz (uydurma yok)
    assert veri_tipi_betimi(FPointer("pointer"), S) == {
        "tip": "pointer", "tip_yolu": "/", "tur": "isaretci"}


def test_islev_isaretcisi_typedef_uzerinden() -> None:
    imza = FFunc("handler")
    td = FTypeDef("handler_t", taban=imza)
    assert veri_tipi_betimi(FPointer("handler_t *", hedef=td), S)["tur"] == "islev_isaretcisi"
    assert veri_tipi_betimi(FPointer("handler *", hedef=imza), S)["tur"] == "islev_isaretcisi"


def test_typedef_taban_tipe_gore_siniflanir_ad_korunur() -> None:
    td = FTypeDef("size_t", "/stddef.h", taban=FTypeDef("ulong", taban=FInt("unsigned long")))
    assert veri_tipi_betimi(td, S) == {"tip": "size_t", "tip_yolu": "/stddef.h", "tur": "temel"}
    assert veri_tipi_betimi(FTypeDef("FILE_p", taban=FPointer("FILE *", hedef=YAPI)), S)["tur"] \
        == "isaretci"
    assert veri_tipi_betimi(FTypeDef("bos", taban=None), S)["tur"] == "tanimsiz"


def test_dizi_oge_tipi_ve_sayisi() -> None:
    assert veri_tipi_betimi(FArray("char[16]", oge=CHAR, n=16), S) == {
        "tip": "char[16]", "tip_yolu": "/", "tur": "dizi", "oge_tipi": "char", "oge_sayisi": 16}


def test_birlik_yapidan_once_denetlenir() -> None:
    class FUnionYapi(FUnion, FStruct):   # bir birlik aynı zamanda yapı arayüzünü taşısa bile
        pass
    assert veri_tipi_betimi(FUnionYapi("u"), S)["tur"] == "birlik"


def test_tur_listesi_gonderimdeki_on_tur() -> None:
    assert VERI_TURLERI == ("temel", "isaretci", "dizi", "yapi", "birlik", "enum", "dizgi",
                            "tanimsiz", "islev_isaretcisi", "diger")
    assert VERI_KUMELERI == ("tanimli", "basvurulan_tanimsiz", "ice_aktarilan")
    assert VERI_DOKUMU_SEMASI == "karadul-ghidra-data/1"


# ---------------------------------------------------------------------------
# Erişim genişlikleri, kayıt, döküm
# ---------------------------------------------------------------------------
def test_erisim_ozeti_sayar_gecersizi_atar() -> None:
    assert erisim_ozeti([]) is None
    assert erisim_ozeti([("okuma", 0), ("baska", 4), ("yazma", -1)]) is None
    assert erisim_ozeti([("okuma", 8), ("okuma", 4), ("okuma", 8), ("yazma", 4)]) == {
        "okuma": {"4": 1, "8": 2}, "yazma": {"4": 1}}
    # anahtar sırası sayısal (16 > 8)
    assert list(erisim_ozeti([("okuma", 16), ("okuma", 8)])["okuma"]) == ["8", "16"]


def test_kayit_alan_sirasi_ve_erisim_yalniz_tanimsizda() -> None:
    blok = {"blok": ".bss", "yazilabilir": True, "ilklenmis": False}
    k = veri_kaydi(ad="DAT_00104010", adres="00104010", betim={"tip": "undefined", "tur": "tanimsiz"},
                   boyut=None, blok=blok, basvuru_sayisi=3, kume="basvurulan_tanimsiz",
                   erisim={"okuma": {"4": 3}})
    assert list(k) == ["ad", "adres", "boyut", "tip", "tur", "blok", "yazilabilir", "ilklenmis",
                       "basvuru_sayisi", "erisim_genislikleri", "kume"]
    assert k["boyut"] is None and k["erisim_genislikleri"] == {"okuma": {"4": 3}}
    k2 = veri_kaydi(ad="x", adres="00104020", betim=veri_tipi_betimi(INT, S), boyut=4, blok=blok,
                    basvuru_sayisi=1, kume="tanimli", erisim={"okuma": {"4": 1}})
    assert "erisim_genislikleri" not in k2 and k2["boyut"] == 4 and k2["tur"] == "temel"
    k3 = veri_kaydi(ad="y", adres="00104030", betim=veri_tipi_betimi(None, S), boyut=0, blok={},
                    basvuru_sayisi=0, kume="tanimli")
    assert k3["boyut"] is None and "blok" not in k3 and "erisim_genislikleri" not in k3


def test_ad_decompile_yazimi_ozgun_ad_ayri_alanda() -> None:
    assert decompile_adi("PTR_s_Multi-call_invocation_00120040") == \
        "PTR_s_Multi_call_invocation_00120040"
    assert decompile_adi("PTR_s_.archive_0016e470") == "PTR_s__archive_0016e470"
    assert decompile_adi("DAT_00104010") == "DAT_00104010"
    k = veri_kaydi(ad="s_a-b_00102000", adres="00102000", betim={"tip": "string", "tur": "dizgi"},
                   boyut=4, blok={}, basvuru_sayisi=1, kume="tanimli")
    assert k["ad"] == "s_a_b_00102000" and k["ghidra_adi"] == "s_a-b_00102000"
    assert list(k)[:3] == ["ad", "ghidra_adi", "adres"]
    assert "ghidra_adi" not in veri_kaydi(ad="stderr", adres="1", betim={"tip": "t", "tur": "temel"},
                                          boyut=8, blok={}, basvuru_sayisi=0, kume="tanimli")


def test_kayit_bilinmeyen_tur_ve_kume_reddedilir() -> None:
    with pytest.raises(ValueError):
        veri_kaydi(ad="a", adres="1", betim={"tip": "t", "tur": "baska"}, boyut=1, blok={},
                   basvuru_sayisi=0, kume="tanimli")
    with pytest.raises(ValueError):
        veri_kaydi(ad="a", adres="1", betim={"tip": "t", "tur": "temel"}, boyut=1, blok={},
                   basvuru_sayisi=0, kume="baska")


def _k(ad, adres, tur="temel", kume="tanimli"):
    return veri_kaydi(ad=ad, adres=adres, betim={"tip": "t", "tur": tur}, boyut=4, blok={},
                      basvuru_sayisi=0, kume=kume)


def test_dokum_adres_sirasinda_dis_simgeler_sonda_sayimlar_tam() -> None:
    d = veri_dokumu("p", [_k("b", "00010000"), _k("dis", "EXTERNAL:00000010", "tanimsiz",
                                                  "ice_aktarilan"), _k("y", "fff0"),
                          _k("c", "00010000", "isaretci")])
    # sayısal adres sırası (dizgi sırası değil: "fff0" < "00010000"), eşitlikte ad
    assert [k["ad"] for k in d["kayitlar"]] == ["y", "b", "c", "dis"]
    assert d["sema"] == VERI_DOKUMU_SEMASI and d["durum"] == "tamam" and d["kayit_sayisi"] == 4
    assert d["kume_sayilari"] == {"tanimli": 3, "basvurulan_tanimsiz": 0, "ice_aktarilan": 1}
    assert list(d["tur_sayilari"]) == list(VERI_TURLERI)
    assert d["tur_sayilari"]["temel"] == 2 and d["tur_sayilari"]["tanimsiz"] == 1
    assert "islenen" not in d and "neden" not in d


def test_kesilen_dokum_yarim_liste_yazmaz() -> None:
    d = veri_dokumu("p", [_k("a", "00001000")],
                    {"kismi": True, "islenen": 7, "toplam": 9, "neden": "adım bütçesi (1 sn) doldu"})
    assert d["durum"] == "kesildi" and d["kayitlar"] == [] and d["kayit_sayisi"] == 0
    assert d["islenen"] == 7 and d["toplam"] == 9 and "bütçe" in d["neden"]
    assert "kismi" not in d


# ---------------------------------------------------------------------------
# Ghidra uyarlayıcısı (_extract_data) — sahte program
# ---------------------------------------------------------------------------
class _Adr(int):
    def __str__(self):
        return "%08x" % int(self)


class _Ext:
    def __init__(self, n: int):
        self.n = n

    def __str__(self):
        return "EXTERNAL:%08x" % self.n

    def __hash__(self):
        return hash(("ext", self.n))

    def __eq__(self, o):
        return isinstance(o, _Ext) and o.n == self.n


class _It:
    def __init__(self, ogeler, saat=None):
        self.ogeler, self.i, self.saat = list(ogeler), 0, saat

    def hasNext(self):  # noqa: N802
        return self.i < len(self.ogeler)

    def next(self):  # noqa: A003
        self.i += 1
        if self.saat is not None:
            self.saat.ilerle(2.0)
        return self.ogeler[self.i - 1]


class _RT:
    def __init__(self, akis=False):
        self.akis = akis

    def isFlow(self):  # noqa: N802
        return self.akis


class _Ref:
    def __init__(self, kaynak, hedef, akis=False, bellek=True):
        self.kaynak, self.hedef, self.rt, self.bellek = kaynak, hedef, _RT(akis), bellek

    def getFromAddress(self):  # noqa: N802
        return self.kaynak

    def getToAddress(self):  # noqa: N802
        return self.hedef

    def getReferenceType(self):  # noqa: N802
        return self.rt

    def isMemoryReference(self):  # noqa: N802
        return self.bellek


class _Vn:
    def __init__(self, n):
        self.n = n

    def getSize(self):  # noqa: N802
        return self.n


class _Op:
    def __init__(self, kod, cikti=None, deger=None):
        self.kod, self.cikti, self.deger = kod, cikti, deger

    def getOpcode(self):  # noqa: N802
        return self.kod

    def getOutput(self):  # noqa: N802
        return _Vn(self.cikti)

    def getInput(self, i):  # noqa: N802
        assert i == 2
        return _Vn(self.deger)


class _Ins:
    def __init__(self, refs, ops):
        self.refs, self.ops = refs, ops

    def getReferencesFrom(self):  # noqa: N802
        return list(self.refs)

    def getPcode(self):  # noqa: N802
        return list(self.ops)


class _Data:
    def __init__(self, adr, dt, uzunluk):
        self.adr, self.dt, self.uzunluk = adr, dt, uzunluk

    def getAddress(self):  # noqa: N802
        return self.adr

    def getDataType(self):  # noqa: N802
        return self.dt

    def getLength(self):  # noqa: N802
        return self.uzunluk


class _Blok:
    def __init__(self, ad, yaz, ilk):
        self.ad, self.yaz, self.ilk = ad, yaz, ilk

    def getName(self):  # noqa: N802
        return self.ad

    def isWrite(self):  # noqa: N802
        return self.yaz

    def isInitialized(self):  # noqa: N802
        return self.ilk


class _Program:
    """Küçük bir ikili: .data'da iki tanımlı veri, .bss'te tanımsız adresler, kod, dış simgeler."""

    def __init__(self, saat=None):
        A = _Adr
        self.saat = saat
        self.veriler = [_Data(A(0x4000), INT, 4), _Data(A(0x4010), FArray("char[16]", oge=CHAR, n=16), 16)]
        # komutlar: 0x1000 okuma (4) → 0x5000; 0x1004 yazma (8) → 0x5000; 0x1008 adres alma → 0x5010;
        # 0x100c iki bellek başvurulu komut → 0x5000 (genişlik sayılmaz); 0x1010 okuma → 0x4000;
        # 0x1014 çağrı (akış) → 0x5020 (tanımsız ama yalnız akış: kayıt yok); 0x1018 → 0x4014 (iç)
        r = {
            0x1000: [_Ref(A(0x1000), A(0x5000))],
            0x1004: [_Ref(A(0x1004), A(0x5000))],
            0x1008: [_Ref(A(0x1008), A(0x5010))],
            0x100c: [_Ref(A(0x100c), A(0x5000)), _Ref(A(0x100c), A(0x4000))],
            0x1010: [_Ref(A(0x1010), A(0x4000))],
            0x1014: [_Ref(A(0x1014), A(0x5020), akis=True)],
            0x1018: [_Ref(A(0x1018), A(0x4014))],
            0x1020: [_Ref(A(0x1020), A(0x2000), akis=True)],     # kod hedefi
            0x1024: [_Ref(A(0x1024), _Ext(0x10))],
        }
        ops = {
            0x1000: [_Op(2, cikti=4)], 0x1004: [_Op(3, deger=8)], 0x1008: [],
            0x100c: [_Op(2, cikti=1)], 0x1010: [_Op(2, cikti=4)], 0x1014: [], 0x1018: [_Op(2, cikti=1)],
            0x1020: [], 0x1024: [_Op(2, cikti=8)],
        }
        self.komutlar = {a: _Ins(r[a], ops[a]) for a in r}
        self.komut_alani = (0x1000, 0x3000)
        # veriden veriye başvuru: 0x4018 (dizinin içi değil; dizinin sonu 0x4020) ← 0x4000
        veri_ref = [_Ref(A(0x4000), A(0x5030))]
        self.tum_refler = [x for v in r.values() for x in v] + veri_ref
        self.semboller = {0x4000: "sayac", 0x5000: None}
        self.disler = [_Sym("stderr", _Ext(0x10)), _Sym("malloc", _Ext(0x20), etiket=False)]

    # Program
    def getName(self):  # noqa: N802
        return "sahte"

    def getListing(self):  # noqa: N802
        return self

    def getMemory(self):  # noqa: N802
        return self

    def getReferenceManager(self):  # noqa: N802
        return self

    def getSymbolTable(self):  # noqa: N802
        return self

    def getExternalManager(self):  # noqa: N802
        return self

    # Listing
    def getDefinedData(self, ileri):  # noqa: N802
        assert ileri is True
        return _It(self.veriler, self.saat)

    def getInstructionAt(self, adr):  # noqa: N802
        return self.komutlar.get(int(adr)) if isinstance(adr, _Adr) else None

    def getInstructionContaining(self, adr):  # noqa: N802
        return object() if self.komut_alani[0] <= int(adr) < self.komut_alani[1] else None

    def getDefinedDataContaining(self, adr):  # noqa: N802
        for d in self.veriler:
            if int(d.adr) <= int(adr) < int(d.adr) + d.uzunluk:
                return d
        return None

    # Memory
    def getBlock(self, adr):  # noqa: N802
        if 0x4000 <= int(adr) < 0x5000:
            return _Blok(".data", True, True)
        if 0x5000 <= int(adr) < 0x6000:
            return _Blok(".bss", True, False)
        return _Blok(".text", False, True)

    # ReferenceManager
    def getReferenceDestinationIterator(self, kume, ileri):  # noqa: N802
        assert kume is self and ileri is True
        hedefler = sorted({int(x.hedef) for x in self.tum_refler if isinstance(x.hedef, _Adr)})
        return _It([_Adr(h) for h in hedefler])

    def getReferencesTo(self, adr):  # noqa: N802
        return [x for x in self.tum_refler if x.hedef == adr]

    # SymbolTable
    def getPrimarySymbol(self, adr):  # noqa: N802
        ad = self.semboller.get(int(adr)) if isinstance(adr, _Adr) else None
        return _Sym(ad) if ad else None

    def getExternalSymbols(self):  # noqa: N802
        return _It(self.disler)

    # ExternalManager
    def getExternalLocation(self, sym):  # noqa: N802
        return types.SimpleNamespace(getDataType=lambda: None)


def _dokum(program=None, denetci=None):
    return GhidraHeadless._extract_data(program or _Program(), denetci=denetci, siniflar=S)


def test_uc_kume_ve_alanlar() -> None:
    d = _dokum()
    ada = {k["ad"]: k for k in d["kayitlar"]}
    assert d["durum"] == "tamam"
    assert sorted(ada) == ["DAT_00004010", "DAT_00005000", "DAT_00005010", "sayac", "stderr"]
    # (a) tanımlı: ad simgeden ya da dinamik; boyut ve tip Ghidra'dan; başvuru yalnız komuttan
    assert ada["sayac"] == {
        "ad": "sayac", "adres": "00004000", "boyut": 4, "tip": "int", "tip_yolu": "/",
        "tur": "temel", "blok": ".data", "yazilabilir": True, "ilklenmis": True,
        "basvuru_sayisi": 2, "kume": "tanimli"}
    assert ada["DAT_00004010"]["tur"] == "dizi" and ada["DAT_00004010"]["basvuru_sayisi"] == 0
    # (b) tanımsız: tipsiz, boyutsuz; erişim genişliği tek bellek başvurulu komutlardan
    k = ada["DAT_00005000"]
    assert k["tur"] == "tanimsiz" and k["boyut"] is None and k["kume"] == "basvurulan_tanimsiz"
    assert k["basvuru_sayisi"] == 3
    assert k["erisim_genislikleri"] == {"okuma": {"4": 1}, "yazma": {"8": 1}}
    assert k["blok"] == ".bss" and k["ilklenmis"] is False
    # yalnız adres alınan tanımsız adres: genişlik çıkmıyor → alan yok
    assert "erisim_genislikleri" not in ada["DAT_00005010"]
    # (c) içe aktarılan veri simgesi; dış işlev kayda girmez
    assert ada["stderr"]["kume"] == "ice_aktarilan" and ada["stderr"]["tur"] == "tanimsiz"
    assert ada["stderr"]["adres"] == "EXTERNAL:00000010" and ada["stderr"]["blok"] == "EXTERNAL"
    assert ada["stderr"]["basvuru_sayisi"] == 1 and "yazilabilir" not in ada["stderr"]
    assert d["kume_sayilari"] == {"tanimli": 2, "basvurulan_tanimsiz": 2, "ice_aktarilan": 1}


def test_akis_hedefi_kod_ve_tanimli_ic_adres_kayit_olmaz() -> None:
    adresler = {k["adres"] for k in _dokum()["kayitlar"]}
    assert "00005020" not in adresler      # yalnız çağrı (akış) başvurusu
    assert "00002000" not in adresler      # kod
    assert "00004014" not in adresler      # tanımlı dizinin içi
    assert "00005030" not in adresler      # yalnız veriden başvurulan tanımsız adres


def test_belirlenimci() -> None:
    assert json.dumps(_dokum()) == json.dumps(_dokum())


class _Saat:
    def __init__(self):
        self.t = 100.0

    def monotonic(self):
        return self.t

    def ilerle(self, sn):
        self.t += sn


def test_butce_dolunca_kesildi_ve_bos_liste(monkeypatch) -> None:
    saat = _Saat()
    monkeypatch.setattr(headless_mod, "time", saat)
    den = _AdimDenetcisi(ADIM_DATA, 1.0, 0, saat.t)
    d = _dokum(_Program(saat), den)
    assert d["durum"] == "kesildi" and d["kayitlar"] == [] and d["kayit_sayisi"] == 0
    assert d["islenen"] == 1 and "bütçesi (1 sn) doldu" in d["neden"]
    assert den.doldu is True


def test_butce_dolmazsa_cikti_butcesizle_ayni(monkeypatch) -> None:
    saat = _Saat()
    monkeypatch.setattr(headless_mod, "time", saat)
    den = _AdimDenetcisi(ADIM_DATA, 1000.0, 0, saat.t)
    assert json.dumps(_dokum(_Program(saat), den)) == json.dumps(_dokum())


# ---------------------------------------------------------------------------
# Köprü: adım listesi ve _analyze_pyghidra bağlantısı
# ---------------------------------------------------------------------------
def test_adim_xref_ile_pcode_arasinda() -> None:
    i = GHIDRA_ADIMLARI.index(ADIM_DATA)
    assert GHIDRA_ADIMLARI[i - 1] == ADIM_XREF and GHIDRA_ADIMLARI[i + 1] == ADIM_PCODE
    assert ADIM_DATA == "ghidra.data"


@pytest.fixture
def kopru(monkeypatch):
    """Bütün öbür adımları sabit dönen sahte köprü; veri adımı GERÇEK ``_extract_data``."""
    saat = _Saat()
    monkeypatch.setattr(headless_mod, "time", saat)
    kayit: dict = {"kaydedilen": {}, "program": _Program()}

    class _Ctx:
        def __enter__(self):
            return types.SimpleNamespace(getCurrentProgram=lambda: kayit["program"])

        def __exit__(self, *a):
            return False

    pg = types.ModuleType("pyghidra")
    pg.open_program = lambda **kw: _Ctx()
    monkeypatch.setitem(sys.modules, "pyghidra", pg)
    monkeypatch.setattr(headless_mod, "_ensure_pyghidra_started", lambda install, **kw: None)
    monkeypatch.setattr(headless_mod, "_ghidra_veri_siniflari", lambda: S)

    def sabit(deger):
        return staticmethod(lambda *a, **kw: json.loads(json.dumps(deger)))

    monkeypatch.setattr(GhidraHeadless, "_run_auto_analysis",
                        lambda self, p, t: {"status": "ok", "timeout_s": t, "duration_s": 1.0})
    monkeypatch.setattr(GhidraHeadless, "_extract_functions", sabit({
        "total": 1, "program_function_count": 1, "thunk_count": 0, "external_count": 0,
        "functions": []}))
    monkeypatch.setattr(GhidraHeadless, "_extract_strings", sabit({"total": 0, "strings": []}))
    monkeypatch.setattr(GhidraHeadless, "_extract_call_graph", sabit({
        "total_functions": 0, "total_edges": 0}))
    monkeypatch.setattr(GhidraHeadless, "_decompile_functions", sabit({
        "success": 1, "total_attempted": 1, "functions": []}))
    monkeypatch.setattr(GhidraHeadless, "_extract_types", sabit({
        "total_structures": 0, "total_enums": 0, "total_typedefs": 0}))
    monkeypatch.setattr(GhidraHeadless, "_extract_xrefs", sabit({"statistics": {
        "total_functions": 0, "total_strings_with_xrefs": 0, "total_globals_with_xrefs": 0}}))
    monkeypatch.setattr(GhidraHeadless, "_extract_pcode_stats_only", sabit({
        "total_functions": 0, "mode": "stats_only"}))
    monkeypatch.setattr(GhidraHeadless, "_write_pcode_jsonl", sabit({"total_functions": 0}))
    monkeypatch.setattr(GhidraHeadless, "_extract_cfg", sabit({
        "total_functions": 0, "total_blocks": 0, "total_edges": 0}))
    monkeypatch.setattr(GhidraHeadless, "_get_program_info", sabit({}))
    monkeypatch.setattr(GhidraHeadless, "_save_output", staticmethod(
        lambda d, ad, veri: kayit["kaydedilen"].__setitem__(ad, json.loads(json.dumps(veri)))))
    cfg = Config()
    cfg.bsim.enabled = False
    cfg.binary_reconstruction.ghidra_data_type_archives = []
    cfg.binary_reconstruction.pdb_auto_load = False
    cfg.binary_reconstruction.enable_function_id = False
    gh = GhidraHeadless.__new__(GhidraHeadless)
    gh.config = cfg
    gh.analyze_headless = Path("/yok/support/analyzeHeadless")
    return gh, saat, kayit


def _kos(gh, tmp_path):
    return gh._analyze_pyghidra(tmp_path / "x", tmp_path / "p", "p", 60, tmp_path)


def test_kopru_dokumu_yazar_ve_sure_kaydeder(kopru, tmp_path) -> None:
    gh, _, kayit = kopru
    sonuc = _kos(gh, tmp_path)
    assert sonuc["success"] is True and "data" not in sonuc["step_errors"]
    dokum = kayit["kaydedilen"]["data.json"]
    assert dokum == sonuc["scripts_output"]["data"] == json.loads(json.dumps(_dokum()))
    assert ADIM_DATA in sonuc["adim_sureleri"]
    # öbür dökümler: dosya kümesi eskisi + data.json
    assert set(kayit["kaydedilen"]) == {
        "functions.json", "strings.json", "call_graph.json", "decompiled.json", "types.json",
        "xrefs.json", "pcode.json", "cfg.json", "combined_results.json", "data.json"}
    assert "data" not in json.dumps(kayit["kaydedilen"]["combined_results.json"])


def test_kopru_adim_hata_verirse_dosya_yok_analiz_dusmez(kopru, monkeypatch, tmp_path) -> None:
    gh, _, kayit = kopru

    def patla(program, denetci=None, siniflar=None):
        raise RuntimeError("veri patladi")

    monkeypatch.setattr(GhidraHeadless, "_extract_data", staticmethod(patla))
    sonuc = _kos(gh, tmp_path)
    assert sonuc["success"] is True
    assert "veri patladi" in sonuc["step_errors"]["data"]
    assert "data.json" not in kayit["kaydedilen"] and "data" not in sonuc["scripts_output"]
    assert "cfg.json" in kayit["kaydedilen"]          # sonraki adımlar koştu
    assert "WARN: data: RuntimeError: veri patladi" in sonuc["ghidra_log"]
    assert ADIM_DATA in sonuc["adim_sureleri"]          # süresi düştüğü ana kadar yazılı


def test_kopru_kayit_yazimi_duserse_static_kopyasi_da_yok(kopru, monkeypatch, tmp_path) -> None:
    gh, _, kayit = kopru

    def kaydet(d, ad, veri):
        if ad == "data.json":
            raise OSError("disk dolu")
        kayit["kaydedilen"][ad] = veri

    monkeypatch.setattr(GhidraHeadless, "_save_output", staticmethod(kaydet))
    sonuc = _kos(gh, tmp_path)
    assert "disk dolu" in sonuc["step_errors"]["data"]
    assert "data" not in sonuc["scripts_output"]   # static/ghidra_data.json da yazılmaz


def test_kopru_butce_dolunca_kesildi_ve_adim_hatasi(kopru, tmp_path) -> None:
    gh, saat, kayit = kopru
    gh.config.timeouts.ghidra_adim = 1
    kayit["program"] = _Program(saat)
    sonuc = _kos(gh, tmp_path)
    dokum = kayit["kaydedilen"]["data.json"]
    assert dokum["durum"] == "kesildi" and dokum["kayitlar"] == []
    assert "bütçesi" in sonuc["step_errors"]["data"]
    assert sonuc["success"] is True
