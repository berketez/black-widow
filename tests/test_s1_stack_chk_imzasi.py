"""S-1: ``__stack_chk_fail``'e decompile'dan önce belgeli dönmez ``void (void)`` imza (bayrak arkasında).

İki parça: (1) köprüye bağlanma (``test_gk_as1_imza_isleme.py``'nin köprü sahtesi; bayrak okuma, sıra,
rapor yeri, iki bayrağın birlikteliği); (2) ``imza_isleme.stack_chk_imzasini_uygula`` sahte Ghidra
sınıflarıyla (tek ad sınırı, imzanın tablodan okunması, dönmez işareti, kaynak önceliği, biçim).
Gerçek Ghidra ile sınama ölçüm koşularındadır (``gerikurma/S-1.md``).
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

from karadul.ghidra import imza_isleme as I
from karadul.reconstruction.gerikurma import imza_tablosu as T

# Köprü sahtesi ve sahte kaynak türleri GK-AS1'in testinden (aynı düzen; kopya yok).
from tests.test_gk_as1_imza_isleme import _ST, _Yineleyici, _kos, kopru  # noqa: F401


# --- (1) köprüye bağlanma ---------------------------------------------------------
@pytest.fixture
def kapi(kopru, monkeypatch):  # noqa: F811 — pytest fikstürü
    gh, kayit = kopru

    def dar(program, install):
        kayit["sira"].append("stack_chk")
        return {"sema": I.STACK_CHK_SEMA, "durum": "calisti", "sayac": {"uygulanan": 1}}

    monkeypatch.setattr(I, "stack_chk_imzasini_uygula", dar)
    return gh, kayit


def test_alan_yoksa_kapali(kapi, tmp_path):
    gh, kayit = kapi
    assert not hasattr(gh.config.analysis, "stack_chk_imzasi") or gh.config.analysis.stack_chk_imzasi == "kapali"
    sonuc = _kos(gh, tmp_path)
    assert "stack_chk" not in kayit["sira"]
    assert I.STACK_CHK_RAPORU not in kayit["kaydedilen"]
    assert "imza_isleme.json" not in kayit["kaydedilen"] and "imza_isleme" not in sonuc["scripts_output"]
    assert not any("stack_chk" in k for k in sonuc["step_errors"])


def test_alan_gercekten_yoksa_kapali(kapi, tmp_path):
    """Ayarda alan HİÇ yokken (yamasız / eski ``config``) köprünün yedek öntanımı ``kapali``'dır.

    ``config.py``'de alan var olduğunda ``test_alan_yoksa_kapali`` yedek öntanım yoluna girmez
    (``s1_bayrak_ontanimi`` mutantı main'de bu yüzden yaşıyordu); burada alan açıkça çıkarılır.
    """
    import types

    gh, kayit = kapi
    analiz = gh.config.analysis
    gh.config.analysis = types.SimpleNamespace(
        **{k: v for k, v in vars(analiz).items() if k != "stack_chk_imzasi"})
    assert not hasattr(gh.config.analysis, "stack_chk_imzasi")
    sonuc = _kos(gh, tmp_path)
    assert "stack_chk" not in kayit["sira"]
    assert I.STACK_CHK_RAPORU not in kayit["kaydedilen"]
    assert not any("stack_chk" in k for k in sonuc["step_errors"])


@pytest.mark.parametrize("deger,acik", [("acik", True), ("kapali", False)])
def test_yalniz_acik_degeri_acar(kapi, tmp_path, deger, acik):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = deger
    _kos(gh, tmp_path)
    assert ("stack_chk" in kayit["sira"]) is acik
    assert (I.STACK_CHK_RAPORU in kayit["kaydedilen"]) is acik


@pytest.mark.parametrize("deger", ["ACIK", "evet", True, ""])
def test_bilinmeyen_deger_kapali_sayilmaz(kapi, tmp_path, deger):
    """S-2b hüküm 7 (V-İ düzeni): bilinmeyen değer açık hatadır; kapı da analiz de koşmaz."""
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = deger
    sonuc = _kos(gh, tmp_path)
    assert "ValueError: analysis.stack_chk_imzasi bilinmeyen değer" in sonuc["step_errors"]["fatal"]
    assert "stack_chk" not in kayit["sira"] and "analiz" not in kayit["sira"]
    assert I.STACK_CHK_RAPORU not in kayit["kaydedilen"]


def test_bayrak_okuyucu_alan_yokken_kapali():
    """Yedek öntanım yolu: alan ayarda hiç yokken (yamasız config) ``kapali``; analiz bölümü yokken de."""
    assert I.stack_chk_bayragi(types.SimpleNamespace(analysis=types.SimpleNamespace())) == "kapali"
    assert I.stack_chk_bayragi(types.SimpleNamespace()) == "kapali"
    assert I.donus_kurallari("kapali") is None and I.donus_kurallari("acik") is None
    with pytest.raises(ValueError, match="bilinmeyen değer"):
        I.stack_chk_bayragi(types.SimpleNamespace(analysis=types.SimpleNamespace(stack_chk_imzasi="Acik")))


def test_acikken_analizden_once_ve_rapor_ayri_dosyada(kapi, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik"
    sonuc = _kos(gh, tmp_path)
    s = kayit["sira"]
    assert s.index("stack_chk") < s.index("analiz") < s.index("functions") < s.index("decompile")
    assert kayit["kaydedilen"][I.STACK_CHK_RAPORU]["durum"] == "calisti"
    # GK-AD1 tuzağı: imza işleme raporu yazılmaz (c_namer'da imza işleme kipini açardı).
    assert "imza_isleme.json" not in kayit["kaydedilen"]
    assert "imza_isleme" not in sonuc["scripts_output"]
    assert "imza_tablosu" not in s and "imza_gecisi" not in s


def test_tablo_acikken_dar_kapi_etkisiz(kapi, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik"
    gh.config.analysis.imza_tablosu_ghidra = True
    _kos(gh, tmp_path)
    assert "imza_tablosu" in kayit["sira"] and "stack_chk" not in kayit["sira"]
    rapor = kayit["kaydedilen"][I.STACK_CHK_RAPORU]
    assert rapor["durum"] == "atlandi" and "imza_tablosu_ghidra" in rapor["neden"]
    assert kayit["kaydedilen"]["imza_isleme.json"]["tablo"]["sayac"]["uygulanan"] == 1


def test_imza_isleme_ile_birlikte(kapi, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik"
    gh.config.analysis.imza_isleme = "acik"
    _kos(gh, tmp_path)
    s = kayit["sira"]
    assert s.index("stack_chk") < s.index("analiz") < s.index("imza_gecisi")
    assert "stack_chk" not in kayit["kaydedilen"]["imza_isleme.json"]


def test_kapi_duserse_hata_kaydi_analiz_surer(kapi, monkeypatch, tmp_path):
    gh, kayit = kapi
    gh.config.analysis.stack_chk_imzasi = "acik"

    def patla(program, install):
        raise RuntimeError("sahte")

    monkeypatch.setattr(I, "stack_chk_imzasini_uygula", patla)
    sonuc = _kos(gh, tmp_path)
    assert "RuntimeError: sahte" in sonuc["step_errors"]["stack_chk_imzasi"]
    assert "functions" in kayit["sira"] and "decompile" in kayit["sira"]
    assert I.STACK_CHK_RAPORU not in kayit["kaydedilen"]


# --- (2) dar kapı, sahte Ghidra sınıflarıyla ----------------------------------------
class _Tip:
    def __init__(self, ad: str) -> None:
        self.ad = ad

    def __repr__(self) -> str:
        return self.ad


class _Isaretci(_Tip):
    def __init__(self, dt, dtm) -> None:
        super().__init__(dt.ad + " *")


class _Param:
    def __init__(self, ad, dt, program) -> None:
        self.ad, self.dt = ad, dt


class _Donus:
    def __init__(self, dt, program) -> None:
        self.dt = dt


class _DisF:
    """Dış işlev sahtesi: ``updateFunction`` imzayı kaydeder."""

    def __init__(self, ad: str, kaynak=_ST.DEFAULT, donmez: bool = False) -> None:
        self.ad, self.kaynak, self.donmez, self.varargs = ad, kaynak, donmez, False
        self.donus, self.params = "undefined", None

    def getName(self):  # noqa: N802
        return self.ad

    def getSignatureSource(self):  # noqa: N802
        return self.kaynak

    def updateFunction(self, cc, donus, params, fut, zorla, kaynak):  # noqa: N802
        self.donus, self.params, self.kaynak = donus.dt.ad, [p.dt.ad for p in params], kaynak

    def hasVarArgs(self):  # noqa: N802
        return self.varargs

    def setVarArgs(self, v):  # noqa: N802
        self.varargs = v

    def hasNoReturn(self):  # noqa: N802
        return self.donmez

    def setNoReturn(self, v):  # noqa: N802
        self.donmez = v

    def getSignature(self):  # noqa: N802
        p = ",".join(self.params) if self.params else ("void" if self.params == [] else "")
        return types.SimpleNamespace(getPrototypeString=lambda: f"{self.donus} {self.ad}({p})")


class _DisProgram:
    def __init__(self, bicim: str, funcs) -> None:
        self.bicim, self.funcs, self.islemler = bicim, funcs, []

    def getExecutableFormat(self):  # noqa: N802
        return self.bicim

    def getFunctionManager(self):  # noqa: N802
        return types.SimpleNamespace(getExternalFunctions=lambda: _Yineleyici(self.funcs))

    def getDataTypeManager(self):  # noqa: N802
        return None

    def startTransaction(self, ad):  # noqa: N802
        self.islemler.append("bas:" + ad)
        return 1

    def endTransaction(self, tx, kaydet):  # noqa: N802
        self.islemler.append("son")


ELF_BICIM_METNI = "Executable and Linking Format (ELF)"
MACHO_BICIM_METNI = "Mac OS X Mach-O"


@pytest.fixture
def ghidra(monkeypatch, tmp_path):
    """Sahte Ghidra modülleri + yalnız ``stack_chk_fail`` / ``abort`` içeren dönmez listesi."""
    def mod(ad, **alanlar):
        m = types.ModuleType(ad)
        m.__dict__.update(alanlar)
        monkeypatch.setitem(sys.modules, ad, m)

    for ad in ("ghidra", "ghidra.program", "ghidra.program.model"):
        mod(ad)
    mod("ghidra.program.model.symbol", SourceType=_ST)
    mod("ghidra.program.model.listing", ParameterImpl=_Param, ReturnParameterImpl=_Donus,
        Function=types.SimpleNamespace(FunctionUpdateType=types.SimpleNamespace(DYNAMIC_STORAGE_ALL_PARAMS=1)))
    yerlesik = types.SimpleNamespace(getDataType=lambda yol: _Tip(yol.lstrip("/")))
    mod("ghidra.program.model.data", VoidDataType=types.SimpleNamespace(dataType=_Tip("void")),
        PointerDataType=_Isaretci,
        BuiltInDataTypeManager=types.SimpleNamespace(getDataTypeManager=lambda: yerlesik))
    d = tmp_path / "Ghidra" / "Features" / "Base" / "data"
    d.mkdir(parents=True)
    for dosya in ("ElfFunctionsThatDoNotReturn", "MachOFunctionsThatDoNotReturn"):
        (d / dosya).write_text("stack_chk_fail\nabort\n", encoding="utf-8")
    return tmp_path


class _Liste(list):
    def add(self, o):
        self.append(o)


@pytest.fixture(autouse=True)
def _java_liste(monkeypatch):
    monkeypatch.setattr(I, "_java_listesi", lambda ogeler: _Liste(ogeler))


def test_yalniz_bu_ada_belgeli_imza(ghidra):
    funcs = [_DisF("abort"), _DisF("__stack_chk_fail"), _DisF("memcpy"), _DisF("strlen")]
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, funcs), ghidra)
    abort, chk, memcpy, strlen = funcs
    assert (chk.donus, chk.params, chk.kaynak, chk.donmez) == ("void", [], _ST.IMPORTED, True)
    # Tek ad sınırı: tabloda kaydı olan öbür adlara (dönmez abort dahil) dokunulmaz.
    for f in (abort, memcpy, strlen):
        assert (f.params, f.kaynak, f.donmez) == (None, _ST.DEFAULT, False)
    s = rapor["sayac"]
    assert (s["dis_islev"], s["eslesen"], s["uygulanan"], s["donmez_konan"], s["zaten_donmez"]) == (4, 1, 1, 1, 0)
    assert rapor["bicim"] == "elf" and rapor["durum"] == "calisti" and rapor["sema"] == I.STACK_CHK_SEMA
    assert rapor["islevler"][0]["onceki"]["donmez"] is False
    assert rapor["islevler"][0]["sonraki"]["imza"] == "void __stack_chk_fail(void)"


def test_kayit_tablodan_okunur(ghidra, monkeypatch):
    # İmza kopya sabitten değil, tablo kaydından: kayıt değişirse uygulanan imza da değişir.
    gercek = T.ara
    sahte = T.Kayit(ad=I.STACK_CHK_ADI, donus="int", parametreler=("int",), degisken=False, donmez=False,
                    aile=T.AILE_CALISMA_ZAMANI, kaynak="sınama", dogrulama=T.DOGRULAMA_BELGE)
    monkeypatch.setattr(T, "ara", lambda ad, b: sahte if gercek(ad, b) and gercek(ad, b).ad == I.STACK_CHK_ADI
                        else gercek(ad, b))
    f = _DisF("__stack_chk_fail")
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [f]), ghidra)
    assert (f.donus, f.params, f.donmez) == ("int", ["int"], False)
    assert rapor["sayac"]["donmez_konan"] == 0


def test_tablo_kaydi_belgeli_void_void_donmez():
    k = T.ara(I.STACK_CHK_ADI, T.BICIM_ELF)
    assert (k.donus, k.parametreler, k.degisken, k.donmez) == ("void", (), False, True)


def test_macho_yazimi_bicimden(ghidra):
    f, g = _DisF("___stack_chk_fail"), _DisF("__stack_chk_fail")
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(MACHO_BICIM_METNI, [f, g]), ghidra)
    # Mach-O'da simge ``___stack_chk_fail`` = C adı ``__stack_chk_fail``; ``__stack_chk_fail`` simgesi başka C adı.
    assert (f.params, f.donmez) == ([], True) and g.params is None
    assert rapor["bicim"] == "macho" and rapor["sayac"]["eslesen"] == 1


def test_elf_uc_alt_cizgili_ad_eslesmez(ghidra):
    f = _DisF("___stack_chk_fail")
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [f]), ghidra)
    assert f.params is None and rapor["sayac"]["eslesen"] == 0


def test_kaynak_onceligi_korunur(ghidra):
    f = _DisF("__stack_chk_fail", kaynak=_ST.IMPORTED)
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [f]), ghidra)
    assert f.params is None and f.kaynak is _ST.IMPORTED and not f.donmez
    assert (rapor["sayac"]["kaynak_yuksek"], rapor["sayac"]["uygulanan"]) == (1, 0)
    g = _DisF("__stack_chk_fail", kaynak=_ST.ANALYSIS)
    I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [g]), ghidra)
    assert g.params == [] and g.kaynak is _ST.IMPORTED


def test_donmez_listede_yoksa_ve_zaten_varsa(ghidra):
    (ghidra / "Ghidra" / "Features" / "Base" / "data" / "ElfFunctionsThatDoNotReturn").write_text("abort\n")
    f = _DisF("__stack_chk_fail")
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [f]), ghidra)
    assert f.params == [] and f.donmez is False and rapor["sayac"]["donmez_konan"] == 0
    (ghidra / "Ghidra" / "Features" / "Base" / "data" / "ElfFunctionsThatDoNotReturn").write_text("stack_chk_fail\n")
    g = _DisF("__stack_chk_fail", donmez=True)
    rapor = I.stack_chk_imzasini_uygula(_DisProgram(ELF_BICIM_METNI, [g]), ghidra)
    assert rapor["sayac"]["donmez_konan"] == 0 and rapor["sayac"]["zaten_donmez"] == 1 and g.donmez


def test_tek_islemde(ghidra):
    p = _DisProgram(ELF_BICIM_METNI, [_DisF("__stack_chk_fail")])
    I.stack_chk_imzasini_uygula(p, ghidra)
    assert p.islemler == ["bas:S-1: __stack_chk_fail imzası", "son"]


def test_tabloyu_uygula_paylasilan_yardimciyla_ayni(ghidra):
    # Ortak yardımcıya taşınan tablo kolu: bütün tablo, aynı sayaçlar.
    funcs = [_DisF("abort"), _DisF("__stack_chk_fail"), _DisF("bilinmeyen_islev"),
             _DisF("exit", kaynak=_ST.USER_DEFINED)]
    rapor = I.tabloyu_uygula(_DisProgram(ELF_BICIM_METNI, funcs), ghidra)
    s = rapor["sayac"]
    assert (s["dis_islev"], s["tablo_disi"], s["uygulanan"], s["kaynak_yuksek"], s["donmez_konan"]) == (4, 1, 2, 1, 2)
    assert rapor["donmez_konan_adlar"] == ["__stack_chk_fail", "abort"]
    assert funcs[0].params == []  # abort(void): tablo kaydı
    assert funcs[3].params is None


def test_rapor_adi_imza_isleme_raporu_degil():
    from karadul.reconstruction import c_namer

    assert I.STACK_CHK_RAPORU != "imza_isleme.json"
    assert ("ghidra_" + I.STACK_CHK_RAPORU) != c_namer.IMZA_ISLEME_RAPORU


def test_tablo_disi_dis_islev_atlanir(ghidra):
    p = _DisProgram(ELF_BICIM_METNI, [_DisF("tabloda_olmayan")])
    rapor = I.stack_chk_imzasini_uygula(p, ghidra)
    assert rapor["sayac"]["eslesen"] == 0 and rapor["islevler"] == []
    assert Path(ghidra).is_dir()
