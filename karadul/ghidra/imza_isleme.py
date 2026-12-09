"""GK-AS1: imza işleme geçişi (PyGhidra'ya bağlı kısım; bayrak arkasında, öntanım kapalı).

Köprü (``headless._analyze_pyghidra``) bunu otomatik analizden SONRA, ``functions`` dökümünden
ÖNCE çağırır; tablo kolu (``tabloyu_uygula``) içe aktarmadan sonra, analizden ÖNCE.

Düzen (``docs/arge/2026-11-19_mythos/gerikurma/GK-AS1_ON_TASARIM.md`` §2.3, §3):

1. **Geçiş 1** — thunk ve dış olmayan bütün işlevler paralel decompile edilir (köprünün decompile
   adımıyla aynı düzen: ``CPU_PERF_CORES`` iş parçacığı, parça başına bir ``DecompInterface``,
   öntanımlı ``DecompileOptions()``, işlev başına ``max_decompile_timeout_per_func``). Salt okur.
   Zaman aşımına uğrayan işlev seri olarak ``YENIDEN_DENEME_KATSAYISI`` kat süreyle yeniden
   denenir; yine düşerse "işlenmedi" sayılır. ``HighFunction`` tutulmaz: işlev başına kayıt
   (``IslevKaydi``) çıkarılır.
2. **Karar** — ``imza_karari.kararlar`` (saf; yalnız geçiş 1'in sayıları).
3. **İşleme 1** — adres sırasıyla, seri, tek işlemde; Ghidra'nın
   ``HighFunctionDBUtil.commitParamsToDatabase`` kuralının kayıttan yapılan aynısı (kaynak
   ``ANALYSIS``, veri tipleri işlenir). Dönüş ``void`` engeline takılan işlevde var olan dönüş
   korunur. Genişletilen işlevde eklenen parametreler ``undefined<işaretçi boyu>``, depolamaları
   çağrı düzeninden (ilk D parametrenin depolaması çağrı düzeninkini tutmuyorsa genişletilmez).
4. **Geçiş 2** — yalnız işlenen işlevler paralel decompile edilir (tip kilidi; GK-AS0'ın İ1b'si).
5. **İşleme 2** — geçiş 2'nin parametre tipleri aynı sayıyla bir kez daha işlenir (sayı değiştiyse
   işlenmez, sayılır); dönüş kararı işleme 1'inkidir.

İşlenmeyenler: thunk, dış işlev, yapıştırıcı blok (``EXTERNAL``, ``.plt``, ``__stub_helper``) ve imza
kaynağı ``ANALYSIS``'ten yüksek olan işlev. ``USER_DEFINED`` kullanılmaz.

Hiçbir hedef ikili çalıştırılmaz: yalnız Ghidra'nın durağan çözümlemesi ve decompile.
"""
from __future__ import annotations

import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from karadul.ghidra import imza_karari as K

logger = logging.getLogger(__name__)

#: Rapor şeması (``ghidra_output/imza_isleme.json`` → ``static/ghidra_imza_isleme.json``).
SEMA = "karadul-imza-isleme/1"
YAPISTIRICI_BLOKLAR: tuple[str, ...] = ("EXTERNAL", ".plt", "__stub_helper")
#: Geçiş 1'de zaman aşımına uğrayan işlevin seri yeniden denemesinde süre katsayısı.
YENIDEN_DENEME_KATSAYISI = 4
BAYRAK_ACIK = "acik"
BAYRAK_KAPALI = "kapali"


def bayraklari_oku(config: Any) -> tuple[bool, str, bool]:
    """``(imza_isleme açık mı, politika, tablo kolu açık mı)``; alan yoksa kapalı.

    ``analysis.imza_isleme`` yalnız ``"acik"`` iken açıktır (öbür her değer kapalı).
    ``analysis.imza_isleme_politikasi`` bilinmeyen değerde ``ValueError``.
    """
    analysis = getattr(config, "analysis", None)
    acik = getattr(analysis, "imza_isleme", BAYRAK_KAPALI) == BAYRAK_ACIK
    politika = getattr(analysis, "imza_isleme_politikasi", K.OLAGAN_POLITIKA) or K.OLAGAN_POLITIKA
    if politika not in K.POLITIKALAR:
        raise ValueError("analysis.imza_isleme_politikasi bilinmiyor: %r (geçerli: %s)"
                         % (politika, ", ".join(K.POLITIKALAR)))
    tablo = bool(getattr(analysis, "imza_tablosu_ghidra", False))
    return acik, politika, tablo


@dataclass
class IslevKaydi:
    """Geçiş 1'in işlev kaydı. Java nesneleri (tip, depolama) küçük; ``HighFunction``'a başvurmaz."""

    adres: str
    sira: int                      # FunctionManager.getFunctions(True) sırası (adres sırası)
    atlama: str | None
    durum: str = "decompile_edilmedi"   # tamam | hata | zaman_asimi | decompile_edilmedi
    model: str | None = None
    varargs: bool = False
    parametreler: list = field(default_factory=list)   # [(ad, DataType, VariableStorage)]
    donus_tipi: Any = None
    donus_depolama: Any = None
    donus_void: bool = False
    cagrilar: tuple = ()
    degisken_kanit: Any = None     # GK-VA1: K.DegiskenKanit (yalnız ``kanit_v2`` doldurur)

    def ozet(self) -> K.IslevOzeti:
        return K.IslevOzeti(
            adres=self.adres,
            param_n=len(self.parametreler) if self.durum == "tamam" else None,
            varargs=self.varargs, donus_void=self.donus_void, atlama=self.atlama,
            cagrilar=self.cagrilar, degisken_kanit=self.degisken_kanit,
            gp_sirali_n=gp_sirali_n(self.parametreler) if self.degisken_kanit is not None else 0)


def gp_sirali_n(parametreler: list) -> int:
    """Baştan kaç parametre sırayla ``x0, x1, …`` yazmacında (GK-VA1: adlandırılmışların denetimi)."""
    n = 0
    for _, _, depo in parametreler:
        try:
            if depo is None or not depo.isRegisterStorage():
                break
            ad = str(depo.getRegister().getBaseRegister().getName())
        except Exception:  # noqa: BLE001 — okunamayan depo: sıra orada biter
            break
        if ad != "x%d" % n:
            break
        n += 1
    return n


def atlama_nedeni(program: Any, func: Any) -> str | None:
    """İşlenmeyecekse nedeni; işlenebilirse None (kaynak bekçisi dahil)."""
    from ghidra.program.model.symbol import SourceType

    if func.isThunk():
        return "thunk"
    if func.isExternal():
        return "dis"
    blok = program.getMemory().getBlock(func.getEntryPoint())
    if blok is not None and str(blok.getName()) in YAPISTIRICI_BLOKLAR:
        return "yapistirici_blok"
    kaynak = func.getSignatureSource()
    if kaynak.isHigherPriorityThan(SourceType.ANALYSIS):
        return "imza_kaynagi_" + str(kaynak)
    return None


def _model_adi(program: Any, proto: Any) -> str | None:
    """Ghidra'nın ``getPrototypeModelForCommit`` kuralı (HighFunctionDBUtil, 12.1.2)."""
    from ghidra.program.model.listing import Function

    ad = proto.getModelName() if proto is not None else None
    cspec = program.getCompilerSpec()
    if ad is not None:
        ad = str(ad)
        if ad == str(Function.UNKNOWN_CALLING_CONVENTION_STRING) or cspec.getCallingConvention(ad) is None:
            ad = None
    if ad is None:
        model = cspec.getDefaultCallingConvention()
        ad = str(model.getName()) if model is not None else None
    return ad


def _cagrilar(hf: Any) -> tuple[K.Cagri, ...]:
    """Gövdedeki doğrudan çağrılar (``CALL``): hedef adres, argüman sayısı, dönüş okundu mu."""
    from ghidra.program.model.pcode import PcodeOp

    cagrilar = []
    it = hf.getPcodeOps()
    while it.hasNext():
        op = it.next()
        if op.getOpcode() != PcodeOp.CALL:
            continue
        hedef = op.getInput(0)
        if hedef is None or not hedef.isAddress():
            continue
        cikis = op.getOutput()
        okundu = cikis is not None and bool(cikis.getDescendants().hasNext())
        cagrilar.append(K.Cagri(hedef=str(hedef.getAddress()), arg_n=int(op.getNumInputs()) - 1,
                                donus_okundu=okundu,
                                donus_boy=int(cikis.getSize()) if okundu else 0))
    return tuple(cagrilar)


def _kayda_yaz(program: Any, kayit: IslevKaydi, hf: Any, cagrilar_da: bool) -> None:
    from ghidra.program.model.data import VoidDataType

    proto = hf.getFunctionPrototype()
    lsm = hf.getLocalSymbolMap()
    params = []
    for i in range(int(lsm.getNumParams())):
        s = lsm.getParamSymbol(i)
        params.append((str(s.getName()), s.getDataType(), s.getStorage()))
    kayit.parametreler = params
    kayit.model = _model_adi(program, proto)
    kayit.varargs = bool(proto.isVarArg())
    kayit.donus_tipi = proto.getReturnType()
    kayit.donus_depolama = proto.getReturnStorage()
    kayit.donus_void = isinstance(kayit.donus_tipi, VoidDataType)
    if cagrilar_da:
        kayit.cagrilar = _cagrilar(hf)
    kayit.durum = "tamam"


def _decompile_et(decomp: Any, program: Any, func: Any, kayit: IslevKaydi, sure: int,
                  monitor: Any, cagrilar_da: bool) -> None:
    try:
        r = decomp.decompileFunction(func, sure, monitor)
        hf = r.getHighFunction() if r is not None else None
        if hf is None:
            kayit.durum = "zaman_asimi" if (r is not None and r.isTimedOut()) else "hata"
            return
        _kayda_yaz(program, kayit, hf, cagrilar_da)
    except Exception:  # noqa: BLE001 — işlev düşer, geçiş sürer; durum sayılır
        logger.debug("imza geçişi: decompile düştü (%s)", kayit.adres, exc_info=True)
        kayit.durum = "hata"


def gecis(program: Any, kayitlar: list[IslevKaydi], funcs: dict[str, Any], sure: int,
          is_parcacigi: int, cagrilar_da: bool, paralel: bool = True) -> dict[str, Any]:
    """``kayitlar``'ı decompile edip doldurur (salt okur). Paralel yol köprünün decompile düzeni."""
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor

    def parca_isle(parca: list[IslevKaydi]) -> None:
        decomp = DecompInterface()
        decomp.setOptions(DecompileOptions())
        decomp.openProgram(program)
        monitor = ConsoleTaskMonitor()
        try:
            for k in parca:
                _decompile_et(decomp, program, funcs[k.adres], k, sure, monitor, cagrilar_da)
        finally:
            decomp.dispose()

    t0 = time.monotonic()
    if paralel and len(kayitlar) > 1 and is_parcacigi > 1:
        boy = max(1, len(kayitlar) // is_parcacigi)
        parcalar = [kayitlar[i:i + boy] for i in range(0, len(kayitlar), boy)]
        with ThreadPoolExecutor(max_workers=is_parcacigi) as havuz:
            for g in [havuz.submit(parca_isle, p) for p in parcalar]:
                g.result()
    else:
        parca_isle(kayitlar)
    # Zaman aşımı: seri, daha uzun süreyle yeniden; yine düşerse işlenmedi.
    asim = [k for k in kayitlar if k.durum == "zaman_asimi"]
    yeniden = {"denenen": len(asim), "kurtarilan": 0}
    if asim:
        parca_isle_uzun = asim
        decomp = DecompInterface()
        decomp.setOptions(DecompileOptions())
        decomp.openProgram(program)
        monitor = ConsoleTaskMonitor()
        try:
            for k in parca_isle_uzun:
                _decompile_et(decomp, program, funcs[k.adres], k, sure * YENIDEN_DENEME_KATSAYISI,
                              monitor, cagrilar_da)
        finally:
            decomp.dispose()
        yeniden["kurtarilan"] = sum(1 for k in asim if k.durum == "tamam")
    durum: dict[str, int] = {}
    for k in kayitlar:
        durum[k.durum] = durum.get(k.durum, 0) + 1
    return {"sure_sn": round(time.monotonic() - t0, 3), "durum": dict(sorted(durum.items())),
            "zaman_asimi_yeniden": yeniden}


def _java_listesi(ogeler: list) -> Any:
    from java.util import ArrayList

    liste = ArrayList()
    for o in ogeler:
        liste.add(o)
    return liste


def _cakisan_adi_degistir(ad: str, haric: Any, func: Any) -> None:
    """``HighFunctionDBUtil.changeConflictingSymbolNames``'in aynısı."""
    from ghidra.util.exception import DuplicateNameException, InvalidInputException

    sym = func.getProgram().getSymbolTable().getVariableSymbol(ad, func)
    if sym is None or sym.isDynamic():
        return
    if haric is not None and sym.equals(haric.getSymbol()):
        return
    i = 1
    while True:
        try:
            sym.setName("%s_%d" % (ad, i), sym.getSource())
            return
        except DuplicateNameException:
            i += 1
        except InvalidInputException:
            return


def v1_donusu(program: Any, model_adi: str | None, boy: int) -> Any:
    """GK-AS2 V1: ``undefined<boy>`` dönüş ve çağrı düzeninin o boy için dönüş deposu.

    Depo çağrı düzeninden (``getStorageLocations``'ın ilk öğesi, genişletmedeki gibi); bulunamazsa
    ``ValueError("v1_donus: …")`` (çağıran engeli geri koyar, sayar).
    """
    import jpype
    from ghidra.program.model.data import DataType, Undefined
    from ghidra.program.model.listing import ReturnParameterImpl

    cspec = program.getCompilerSpec()
    model = cspec.getCallingConvention(model_adi) if model_adi else None
    if model is None:
        model = cspec.getDefaultCallingConvention()
    if model is None:
        raise ValueError("v1_donus: çağrı düzeni yok")
    dt = Undefined.getUndefinedDataType(int(boy))
    yerler = model.getStorageLocations(program, jpype.JArray(DataType)([dt]), False)
    if len(yerler) < 1 or yerler[0] is None or yerler[0].isUnassignedStorage():
        raise ValueError("v1_donus: dönüş deposu yok")
    return ReturnParameterImpl(dt, yerler[0], program)


def imzayi_isle(program: Any, func: Any, kayit: IslevKaydi, param_n: int, donus_isle: bool,
                kaynak: Any, donus_boy: int | None = None, degisken: bool = False) -> None:
    """Kayıttan ``commitParamsToDatabase(hf, True, COMMIT | NO_COMMIT, kaynak)``'ın aynısı.

    ``param_n`` > kayıttaki sayı ise (genişletme) eklenen parametreler ``undefined<n>``;
    depolamaları çağrı düzeninden. Uymazsa ``ValueError`` (işlenmez, sayılır). ``donus_boy``
    (GK-AS2 V1): dönüş geçiş 1'inki yerine ``undefined<donus_boy>`` (``v1_donusu``).
    ``degisken`` (GK-VA1): imza ``...`` ile işlenir; ``param_n`` adlandırılmış sayıdır ve
    kayıttakinden küçükse baştaki ``param_n`` parametre alınır (AAPCS64: yazmaç saklama alanına
    dökülen argüman yazmaçları parametre değildir).
    """
    from ghidra.program.model.data import DefaultDataType, Undefined
    from ghidra.program.model.listing import (
        Function, ParameterImpl, ReturnParameterImpl, VariableStorage, VariableUtilities,
    )
    from ghidra.util.exception import DuplicateNameException

    FUT = Function.FunctionUpdateType
    params = [ParameterImpl(ad, dt, depo, program) for ad, dt, depo in kayit.parametreler]
    d = len(params)
    if param_n > d:
        if kayit.model is None:
            raise ValueError("genişletme: çağrı düzeni yok")
        model = program.getCompilerSpec().getCallingConvention(kayit.model)
        if model is None:
            raise ValueError("genişletme: çağrı düzeni bulunamadı: %s" % kayit.model)
        ek_tip = Undefined.getUndefinedDataType(program.getDefaultPointerSize())
        tipler = [kayit.donus_tipi or DefaultDataType.dataType] + [dt for _, dt, _ in kayit.parametreler] \
            + [ek_tip] * (param_n - d)
        from ghidra.program.model.data import DataType
        import jpype
        dizi = jpype.JArray(DataType)(tipler)
        yerler = model.getStorageLocations(program, dizi, False)
        if len(yerler) < param_n + 1:
            raise ValueError("genişletme: depolama sayısı yetmiyor")
        for i in range(d):
            if not yerler[i + 1].equals(kayit.parametreler[i][2]):
                raise ValueError("genişletme: ilk parametrelerin depolaması çağrı düzenini tutmuyor")
        for i in range(d, param_n):
            params.append(ParameterImpl("param_%d" % (i + 1), ek_tip, yerler[i + 1], program))
    elif param_n < d and degisken:
        params = params[:param_n]
    elif param_n < d:
        raise ValueError("işlenecek sayı kayıttakinden küçük")
    if donus_isle and donus_boy:
        donus = v1_donusu(program, kayit.model, donus_boy)
    elif donus_isle:
        if kayit.donus_tipi is None:
            donus = ReturnParameterImpl(DefaultDataType.dataType, VariableStorage.UNASSIGNED_STORAGE,
                                        program)
        else:
            donus = ReturnParameterImpl(kayit.donus_tipi, kayit.donus_depolama, program)
    else:
        donus = func.getReturn()
    jparams = _java_listesi(params)
    try:
        func.updateFunction(kayit.model, donus, jparams, FUT.DYNAMIC_STORAGE_ALL_PARAMS, True, kaynak)
    except DuplicateNameException:
        for p in params:
            _cakisan_adi_degistir(p.getName(), donus, func)
        func.updateFunction(kayit.model, None, jparams, FUT.DYNAMIC_STORAGE_ALL_PARAMS, True, kaynak)
    ozel = not VariableUtilities.storageMatches(jparams, func.getParameters())
    if donus_isle:
        ozel = ozel or not donus.getVariableStorage().equals(func.getReturn().getVariableStorage())
    if ozel:
        func.updateFunction(kayit.model, donus, jparams, FUT.CUSTOM_STORAGE, True, kaynak)
    varargs = bool(kayit.varargs or degisken)
    if bool(func.hasVarArgs()) != varargs:
        func.setVarArgs(varargs)


def v1_tip_kilidi_mi(kayit: IslevKaydi, donus_boy: int | None) -> bool:
    """İkinci işlemede V1 işlevinin dönüşü geçiş 2'nin tipiyle mi işlenir (tip kilidi)?

    Evet: geçiş 2'nin dönüşü ``void`` değil ve boyu V1 boyuna eşit (decompile'ın kullanımdan
    verdiği tip; parametrelerdeki tip kilidinin aynısı). Böylece veritabanı imzası tanımın
    yazdığı imzayla aynı olur (EV'de ``undefined8`` ↔ ``void *`` farkı önsözde "çelişki"ydi).
    """
    if not donus_boy or kayit.donus_tipi is None or kayit.donus_void:
        return False
    try:
        return int(kayit.donus_tipi.getLength()) == int(donus_boy)
    except Exception:  # noqa: BLE001 — boyu okunamayan tip: kilit yok
        return False


def _isle_v1_yedekli(program: Any, func: Any, kayit: IslevKaydi, kr: K.Karar,
                     hatalar: dict[str, int], ikinci: bool = False,
                     sayac: dict[str, int] | None = None) -> None:
    """Kararı işler. V1 dönüşünün deposu bulunamazsa engel geri konur (dönüş korunur), sayılır.

    ``ikinci`` (işleme 2): V1 işlevinde ``v1_tip_kilidi_mi`` ise dönüş geçiş 2'nin tipiyle
    işlenir (``sayac['v1_tip_kilidi']``).
    """
    from ghidra.program.model.symbol import SourceType

    # GK-VA1: ``...`` ile işle. Değişken argüman kararı yokken çağrılar eskisiyle birebir aynıdır.
    dg = {"degisken": True} if kr.degisken else {}
    if kr.donus_boy and ikinci and v1_tip_kilidi_mi(kayit, kr.donus_boy):
        imzayi_isle(program, func, kayit, int(kr.param_n), True, SourceType.ANALYSIS, **dg)
        if sayac is not None:
            sayac["v1_tip_kilidi"] = sayac.get("v1_tip_kilidi", 0) + 1
        return
    if kr.donus_boy:
        try:
            imzayi_isle(program, func, kayit, int(kr.param_n), kr.donus_isle, SourceType.ANALYSIS,
                        donus_boy=kr.donus_boy, **dg)
            return
        except ValueError as exc:
            if not str(exc).startswith("v1_donus"):
                raise
            hatalar["v1_donus_engel_geri"] = hatalar.get("v1_donus_engel_geri", 0) + 1
        imzayi_isle(program, func, kayit, int(kr.param_n), False, SourceType.ANALYSIS, **dg)
        return
    imzayi_isle(program, func, kayit, int(kr.param_n), kr.donus_isle, SourceType.ANALYSIS, **dg)


# ---------------------------------------------------------------------------
# GK-VA1: değişken argümanlı işlevler (yalnız ``kanit_v2``)
# ---------------------------------------------------------------------------
def program_abi(program: Any) -> str | None:
    """Tanıma ölçütünün ABI'si; AArch64 Mach-O / ELF değilse None (kural uygulanmaz)."""
    from karadul.ghidra import degisken_arguman as VA

    try:
        if str(program.getLanguage().getProcessor()) != "AARCH64":
            return None
        bicim = str(program.getExecutableFormat())
    except Exception:  # noqa: BLE001
        return None
    if "Mach-O" in bicim:
        return VA.ABI_APPLE
    if "ELF" in bicim:
        return VA.ABI_AAPCS64
    return None


def islev_kodu(program: Any, func: Any, en_fazla: int) -> bytes:
    """İşlevin giriş adresini içeren aralığın baytları (en çok ``en_fazla``; salt okur)."""
    import jpype

    giris = func.getEntryPoint()
    aralik = func.getBody().getRangeContaining(giris)
    if aralik is None:
        return b""
    n = int(min(aralik.getMaxAddress().subtract(giris) + 1, en_fazla))
    if n <= 0:
        return b""
    tampon = jpype.JArray(jpype.JByte)(n)
    try:
        okunan = int(program.getMemory().getBytes(giris, tampon))
    except Exception:  # noqa: BLE001 — okunamayan bellek: kanıt yok
        return b""
    return bytes((int(b) & 0xFF) for b in tampon[:okunan])


def degisken_kanitlari(program: Any, kayitlar: list[IslevKaydi], funcs: dict[str, Any]
                       ) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Tanıma: işlenebilir ve geçiş 1'i tamam işlevlerde ``kayit.degisken_kanit`` doldurulur.

    Döner: (adres → makine kodu, rapor). Ölçüt ``degisken_arguman.tani`` (saf).
    """
    from karadul.ghidra import degisken_arguman as VA

    abi = program_abi(program)
    rapor: dict[str, Any] = {"abi": abi, "taninan": 0, "aday": 0, "izlenemedi": 0}
    kodlar: dict[str, bytes] = {}
    if abi is None:
        return kodlar, rapor
    for k in kayitlar:
        if k.atlama in ("thunk", "dis"):
            continue
        f = funcs[k.adres]
        kod = islev_kodu(program, f, VA.EN_FAZLA_KOMUT * 4)
        if len(kod) < 4:
            continue
        kodlar[k.adres] = kod
        if k.atlama is not None or k.durum != "tamam":
            continue
        t = VA.tani(kod, int(f.getEntryPoint().getOffset()), abi)
        rapor["aday"] += int(t.aday)
        rapor["izlenemedi"] += int(t.izlenemedi)
        if t.degisken:
            rapor["taninan"] += 1
            k.degisken_kanit = K.DegiskenKanit(
                abi=abi, adli_gp=t.adli_gp, yigin_adli=t.yigin_adli,
                fp_adsiz=t.vr_offs in (None, VA.VR_OFFS_ADSIZ))
    return kodlar, rapor


def cagri_yeri_imzasi(program: Any, cagiran: Any, yer: int, cagrilan: Any, adli: int,
                      yuva_n: int) -> None:
    """Çağrı yerine özel imza: çağrılanın imzasının ilk ``adli`` parametresi + ``yuva_n`` adet
    ``undefined8`` (``...`` yok). Çağrılan veritabanında ``...`` ile işli olduğu için Ghidra ek
    parametreleri çağrı düzeninin değişken argüman kuralıyla yerleştirir (Apple: yığın).
    """
    import jpype
    from ghidra.program.model.data import (
        FunctionDefinitionDataType, ParameterDefinition, ParameterDefinitionImpl, Undefined,
    )
    from ghidra.program.model.pcode import HighFunctionDBUtil

    imza = FunctionDefinitionDataType(cagrilan, False)
    eski = list(imza.getArguments())
    if len(eski) < adli:
        raise ValueError("çağrı yeri: çağrılanın parametresi adlandırılmış sayıdan az")
    from karadul.ghidra import degisken_arguman as VA

    tip = Undefined.getUndefinedDataType(VA.YUVA)
    yeni = eski[:adli] + [ParameterDefinitionImpl(None, tip, None) for _ in range(yuva_n)]
    imza.setArguments(jpype.JArray(ParameterDefinition)(yeni))
    imza.setVarArgs(False)
    adres = cagiran.getEntryPoint().getNewAddress(int(yer))
    HighFunctionDBUtil.writeOverride(cagiran, adres, imza)


def cagri_yerlerini_isle(program: Any, kayitlar: list[IslevKaydi], funcs: dict[str, Any],
                         kodlar: dict[str, bytes], adli: dict[str, int]) -> dict[str, int]:
    """GK-VA1 (Apple arm64): değişken argümanlı işlenen işlevlere yapılan, kanıtı kesin çağrı
    yerlerine özel imza yazar. ``adli``: işlenen değişken argümanlı işlev → adlandırılmış sayı.
    Kanıtı kesin olmayan çağrı yeri ve kuyruk çağrısı olduğu gibi kalır, sayılır.
    """
    from karadul.ghidra import degisken_arguman as VA

    giris = {int(f.getEntryPoint().getOffset()): a for a, f in funcs.items()}
    sayac = {"cagri": 0, "kesin": 0, "belirsiz": 0, "kuyruk": 0, "yazilan": 0, "hata": 0,
             "yuva_toplami": 0}
    tx = program.startTransaction("GK-VA1: cagri yeri imzasi")
    try:
        for k in kayitlar:
            kod = kodlar.get(k.adres)
            if not kod:
                continue
            f = funcs[k.adres]
            for c in VA.cagri_yerleri(kod, int(f.getEntryPoint().getOffset())):
                hedef = giris.get(c.hedef) if c.hedef is not None else None
                if hedef not in adli:
                    continue
                sayac["cagri"] += 1
                if c.kuyruk:
                    sayac["kuyruk"] += 1
                    continue
                n = K.cagri_yeri_karari(adli[hedef], c.yuva_n, c.kesin)
                if n is None:
                    sayac["belirsiz"] += 1
                    continue
                sayac["kesin"] += 1
                try:
                    cagri_yeri_imzasi(program, f, c.adres, funcs[hedef], adli[hedef], c.yuva_n)
                    sayac["yazilan"] += 1
                    sayac["yuva_toplami"] += c.yuva_n
                except Exception:  # noqa: BLE001 — çağrı yeri olduğu gibi kalır, sayılır
                    logger.debug("çağrı yeri imzası yazılamadı (%x)", c.adres, exc_info=True)
                    sayac["hata"] += 1
    finally:
        program.endTransaction(tx, True)
    return sayac


def _bellek_mb() -> float | None:
    try:
        from java.lang import Runtime

        rt = Runtime.getRuntime()
        return round((rt.totalMemory() - rt.freeMemory()) / 1048576.0, 1)
    except Exception:  # noqa: BLE001
        return None


def imza_gecisi(program: Any, politika: str, func_timeout: int, is_parcacigi: int,
                gecis_2_paralel: bool = True) -> dict[str, Any]:
    """Geçiş 1 → karar → işleme 1 → geçiş 2 → işleme 2. Rapor sözlüğü döner (``SEMA``)."""
    t_bas = time.monotonic()
    fm = program.getFunctionManager()
    funcs: dict[str, Any] = {}
    kayitlar: list[IslevKaydi] = []
    it = fm.getFunctions(True)
    sira = 0
    while it.hasNext():
        f = it.next()
        adres = str(f.getEntryPoint())
        funcs[adres] = f
        kayitlar.append(IslevKaydi(adres=adres, sira=sira, atlama=atlama_nedeni(program, f)))
        sira += 1
    decompile_edilecek = [k for k in kayitlar if k.atlama not in ("thunk", "dis")]
    bellek: list[float] = []
    rapor: dict[str, Any] = {"sema": SEMA, "politika": politika, "islev": len(kayitlar),
                             "func_timeout": int(func_timeout), "is_parcacigi": int(is_parcacigi)}
    rapor["gecis_1"] = gecis(program, decompile_edilecek, funcs, func_timeout, is_parcacigi,
                             cagrilar_da=True)
    bellek.append(_bellek_mb() or 0.0)
    kodlar: dict[str, bytes] = {}
    if politika == K.POLITIKA_KANIT_V2:   # GK-VA1: tanıma (öbür politikalarda kanıt toplanmaz)
        kodlar, rapor["degisken_arguman"] = degisken_kanitlari(program, kayitlar, funcs)
    ozetler = {k.adres: k.ozet() for k in kayitlar}
    kararlar = K.kararlar(ozetler, politika)
    rapor["karar"] = K.sayim(kararlar)
    # GK-AS2: void engeli işlevleri (adres, okuyan çağıran, okunan boylar); ölçüm kaydı.
    rapor["void_engeli_islevler"] = K.void_engeli_islevleri(ozetler, kararlar)
    rapor["islenmedi_zaman_asimi"] = sum(1 for k in kayitlar if k.durum == "zaman_asimi")

    # İşleme 1: adres sırası, seri, tek işlem.
    t0 = time.monotonic()
    islenen: list[IslevKaydi] = []
    hatalar: dict[str, int] = {}
    tx = program.startTransaction("GK-AS1: imza isleme 1")
    try:
        for k in kayitlar:
            kr = kararlar[k.adres]
            if kr.eylem == K.EYLEM_ISLENMEZ:
                continue
            try:
                _isle_v1_yedekli(program, funcs[k.adres], k, kr, hatalar)
                islenen.append(k)
            except Exception as exc:  # noqa: BLE001 — işlev işlenmez, sayılır
                ad = type(exc).__name__ if not isinstance(exc, ValueError) else str(exc).split(":")[0]
                hatalar[ad] = hatalar.get(ad, 0) + 1
    finally:
        program.endTransaction(tx, True)
    rapor["isleme_1"] = {"sure_sn": round(time.monotonic() - t0, 3), "islenen": len(islenen),
                         "genisletilen": sum(1 for k in islenen
                                             if kararlar[k.adres].eylem == K.EYLEM_GENISLET),
                         "hata": dict(sorted(hatalar.items()))}

    # Geçiş 2 + işleme 2 (tip kilidi).
    ikinci = [IslevKaydi(adres=k.adres, sira=k.sira, atlama=None) for k in islenen]
    rapor["gecis_2"] = gecis(program, ikinci, funcs, func_timeout, is_parcacigi,
                             cagrilar_da=False, paralel=gecis_2_paralel)
    bellek.append(_bellek_mb() or 0.0)
    t0 = time.monotonic()
    isl2 = 0
    sayi_degisti = 0
    hatalar2: dict[str, int] = {}
    v1_sayac: dict[str, int] = {}
    tx = program.startTransaction("GK-AS1: imza isleme 2")
    try:
        for k2 in ikinci:
            if k2.durum != "tamam":
                continue
            kr = kararlar[k2.adres]
            if len(k2.parametreler) != int(kr.param_n):
                sayi_degisti += 1
                continue
            try:
                _isle_v1_yedekli(program, funcs[k2.adres], k2, kr, hatalar2, ikinci=True,
                                 sayac=v1_sayac)
                isl2 += 1
            except Exception as exc:  # noqa: BLE001
                hatalar2[type(exc).__name__] = hatalar2.get(type(exc).__name__, 0) + 1
    finally:
        program.endTransaction(tx, True)
    rapor["isleme_2"] = {"sure_sn": round(time.monotonic() - t0, 3), "islenen": isl2,
                         "sayi_degisti": sayi_degisti, "hata": dict(sorted(hatalar2.items()))}
    if v1_sayac:   # yalnız V1 tip kilidi uygulandıysa (kanit / hepsi raporu değişmez)
        rapor["isleme_2"].update(v1_sayac)
    if politika == K.POLITIKA_KANIT_V2:
        # GK-VA1: değişken argümanlı işlenenler ve (Apple) çağrı yerine özel imzalar. İşleme 2'den
        # SONRA: çağrı yeri imzası çağrılanın son imzasından (dönüş tipi dahil) kurulur.
        from karadul.ghidra import degisken_arguman as VA

        dr = rapor["degisken_arguman"]
        adli = {k.adres: int(kararlar[k.adres].param_n) for k in islenen
                if kararlar[k.adres].degisken}
        dr["islenen"] = len(adli)
        nedenler: dict[str, int] = {}
        for k in kayitlar:
            kr = kararlar[k.adres]
            if k.degisken_kanit is not None and kr.eylem == K.EYLEM_ISLENMEZ:
                nedenler[kr.neden] = nedenler.get(kr.neden, 0) + 1
        dr["islenmeyen_neden"] = dict(sorted(nedenler.items()))
        if dr["abi"] == VA.ABI_APPLE and adli:
            dr["cagri_yeri"] = cagri_yerlerini_isle(program, kayitlar, funcs, kodlar, adli)
    rapor["bellek_mb"] = {"gecis_sonlari": bellek, "en_buyuk": max(bellek) if bellek else None}
    rapor["sure_sn"] = round(time.monotonic() - t_bas, 3)
    return rapor


def kopru_gecisi(program: Any, config: Any) -> dict[str, Any]:
    """Köprünün çağırdığı giriş: ayarları okur, ``imza_gecisi``'ni koşar.

    Politika ``analysis.imza_isleme_politikasi`` (öntanım ``kanit``); işlev başına süre
    ``binary_reconstruction.max_decompile_timeout_per_func``; iş parçacığı ``CPU_PERF_CORES``
    (köprünün decompile adımıyla aynı). ``analysis.imza_isleme_gecis2_seri`` (yalnız ölçüm: H2'nin
    paralel ↔ seri sınaması) geçiş 2'yi seri koşar.
    """
    from karadul.config import CPU_PERF_CORES

    _, politika, _ = bayraklari_oku(config)
    br = getattr(config, "binary_reconstruction", None)
    sure = max(1, int(getattr(br, "max_decompile_timeout_per_func", 30) or 30))
    seri = bool(getattr(getattr(config, "analysis", None), "imza_isleme_gecis2_seri", False))
    rapor = imza_gecisi(program, politika, sure, int(CPU_PERF_CORES), gecis_2_paralel=not seri)
    rapor["gecis_2_seri"] = seri
    return rapor


# ---------------------------------------------------------------------------
# Tablo kolu (ikinci bayrak): belgeli imzalar dış işlevlere, analizden ÖNCE, IMPORTED.
# ---------------------------------------------------------------------------
_NITELEYICI = re.compile(r"\b(const|volatile|restrict)\b")
#: C'nin çok sözcüklü temel tipleri → Ghidra'nın yerleşik adları (çeviri; tip uydurma değil).
_C_TEMEL = {
    "unsigned int": "uint", "unsigned": "uint", "unsigned long": "ulong", "unsigned char": "uchar",
    "unsigned short": "ushort", "long long": "longlong", "unsigned long long": "ulonglong",
    "signed char": "schar", "long int": "long", "short int": "short", "_Bool": "bool",
}
DONMEZ_DOSYALARI = {"elf": "ElfFunctionsThatDoNotReturn", "macho": "MachOFunctionsThatDoNotReturn"}


def ghidra_donmez_listesi(ghidra_install: Path, bicim: str | None) -> frozenset[str]:
    """Ghidra'nın kendi "dönmeyen işlevler" listesi (adlar baştaki ``_`` atılmış biçimde)."""
    ad = DONMEZ_DOSYALARI.get(bicim or "")
    if ad is None:
        return frozenset()
    yol = Path(ghidra_install) / "Ghidra" / "Features" / "Base" / "data" / ad
    if not yol.is_file():
        return frozenset()
    return frozenset(s.strip() for s in yol.read_text(encoding="utf-8").splitlines()
                     if s.strip() and not s.lstrip().startswith("#"))


def tip_coz(metin: str, dtm: Any) -> Any:
    """Tablonun tip metnini Ghidra tipine çevirir; tip yöneticisinde yoksa None (uydurma yok)."""
    from ghidra.program.model.data import BuiltInDataTypeManager, PointerDataType, VoidDataType

    s = _NITELEYICI.sub(" ", metin).strip()
    yildiz = s.count("*")
    taban = " ".join(s.replace("*", " ").split())
    if taban == "void":
        dt = VoidDataType.dataType
    else:
        taban = _C_TEMEL.get(taban, taban)
        dt = None
        if " " not in taban:
            dt = BuiltInDataTypeManager.getDataTypeManager().getDataType("/" + taban)
            if dt is None:
                from java.util import ArrayList

                bulunan = ArrayList()
                dtm.findDataTypes(taban, bulunan)
                adaylar = sorted((str(x.getPathName()) for x in bulunan))
                if adaylar:
                    dt = next(x for x in bulunan if str(x.getPathName()) == adaylar[0])
        if dt is None:
            return None
    for _ in range(yildiz):
        dt = PointerDataType(dt, dtm)
    return dt


def _dis_islevler(program: Any) -> dict[str, Any]:
    """İçe aktarılan (dış) işlevler, ada göre (aynı ad bir kez; ilk görülen)."""
    adaylar: dict[str, Any] = {}
    it = program.getFunctionManager().getExternalFunctions()
    while it.hasNext():
        f = it.next()
        adaylar.setdefault(str(f.getName()), f)
    return adaylar


def _kaydi_uygula(program: Any, f: Any, kayit: Any, dtm: Any,
                  donmez_listesi: frozenset[str]) -> tuple[str, list[str], bool]:
    """Tek dış işleve tablo kaydını ``IMPORTED`` ile uygular (açık işlemin içinde çağrılır).

    Dönüş ``(sonuç, eksik tipler, dönmez kondu mu)``; sonuç ``kaynak_yuksek`` | ``tip_yok`` |
    ``hata`` | ``uygulanan``. Dönmez işareti yalnız kayıt dönmez VE Ghidra'nın kendi listesinde
    varsa ve işlev henüz işaretli değilse konur. ``tabloyu_uygula`` ile S-1'in dar kapısı paylaşır.
    """
    from ghidra.program.model.listing import Function, ParameterImpl, ReturnParameterImpl
    from ghidra.program.model.symbol import SourceType

    if f.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS):
        return "kaynak_yuksek", [], False
    tipler = [tip_coz(t, dtm) for t in (kayit.donus, *kayit.parametreler)]
    eksik = [t for t, dt in zip((kayit.donus, *kayit.parametreler), tipler) if dt is None]
    if eksik:
        return "tip_yok", eksik, False
    try:
        donus = ReturnParameterImpl(tipler[0], program)
        params = _java_listesi([ParameterImpl("param_%d" % (i + 1), dt, program)
                                for i, dt in enumerate(tipler[1:])])
        f.updateFunction(None, donus, params, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                         True, SourceType.IMPORTED)
        if bool(f.hasVarArgs()) != kayit.degisken:
            f.setVarArgs(kayit.degisken)
    except Exception:  # noqa: BLE001
        logger.debug("imza tablosu: %s uygulanamadı", kayit.ad, exc_info=True)
        return "hata", [], False
    if kayit.donmez and kayit.ad.lstrip("_") in donmez_listesi and not f.hasNoReturn():
        f.setNoReturn(True)
        return "uygulanan", [], True
    return "uygulanan", [], False


def tabloyu_uygula(program: Any, ghidra_install: Path) -> dict[str, Any]:
    """İçe aktarılan (dış) işlevlere belgeli imzayı ``IMPORTED`` ile uygular (analizden önce)."""
    from karadul.reconstruction.gerikurma import imza_tablosu as T

    t0 = time.monotonic()
    bicim = T.bicim_oku(str(program.getExecutableFormat()))
    donmez_listesi = ghidra_donmez_listesi(ghidra_install, bicim)
    adaylar = _dis_islevler(program)
    sayac = {"dis_islev": len(adaylar), "tablo_disi": 0, "uygulanan": 0, "tip_yok": 0,
             "kaynak_yuksek": 0, "hata": 0, "donmez_konan": 0}
    tip_yok: dict[str, int] = {}
    donmez_adlar: list[str] = []
    dtm = program.getDataTypeManager()
    tx = program.startTransaction("GK-AS1: imza tablosu")
    try:
        for ad in sorted(adaylar):
            f = adaylar[ad]
            kayit = T.ara(ad, bicim)
            if kayit is None:
                sayac["tablo_disi"] += 1
                continue
            sonuc, eksik, donmez = _kaydi_uygula(program, f, kayit, dtm, donmez_listesi)
            sayac[sonuc] += 1
            for t in eksik:
                tip_yok[t] = tip_yok.get(t, 0) + 1
            if donmez:
                sayac["donmez_konan"] += 1
                donmez_adlar.append(kayit.ad)
    finally:
        program.endTransaction(tx, True)
    return {"sema": SEMA, "bicim": bicim, "sayac": sayac, "tip_yok": dict(sorted(tip_yok.items())),
            "donmez_konan_adlar": sorted(donmez_adlar),
            "sure_sn": round(time.monotonic() - t0, 3)}


# ---------------------------------------------------------------------------
# S-1: tablo kolunun tek ada daraltılmışı (bayrak ``analysis.stack_chk_imzasi``; öntanım kapalı).
# ---------------------------------------------------------------------------
#: Dar kapının tek adı (C adı; tablo anahtarı). İmza tablodan okunur (``imza_tablosu.ara``).
STACK_CHK_ADI = "__stack_chk_fail"
#: Dar kapının raporu (``ghidra_output/`` altında). ``ghidra_imza_isleme.json``'a YAZILMAZ: o raporun
#: varlığı ``c_namer``'da imza işleme kipini açar (GK-AD1); bu kapı ad kanallarını etkilememeli.
STACK_CHK_RAPORU = "stack_chk_imzasi.json"
STACK_CHK_SEMA = "karadul-stack-chk-imzasi/1"


def stack_chk_imzasini_uygula(program: Any, ghidra_install: Path) -> dict[str, Any]:
    """S-1: yalnız ``__stack_chk_fail`` dış işlevine belgeli dönmez ``void (void)`` imza (analizden önce).

    ``tabloyu_uygula``'nın tek ada daraltılmışı: aday, tablo araması (biçime göre yazım: Mach-O'da
    ``___stack_chk_fail``) ``STACK_CHK_ADI`` kaydını veren dış işlevdir; imza ve dönmez bilgisi o
    kayıttan, uygulama ``_kaydi_uygula`` ile (kaynak önceliği, ``IMPORTED``, Ghidra'nın dönmez listesi).
    """
    from karadul.reconstruction.gerikurma import imza_tablosu as T

    t0 = time.monotonic()
    bicim = T.bicim_oku(str(program.getExecutableFormat()))
    donmez_listesi = ghidra_donmez_listesi(ghidra_install, bicim)
    adaylar = _dis_islevler(program)
    sayac = {"dis_islev": len(adaylar), "eslesen": 0, "uygulanan": 0, "tip_yok": 0,
             "kaynak_yuksek": 0, "hata": 0, "donmez_konan": 0, "zaten_donmez": 0}
    islevler: list[dict[str, Any]] = []
    dtm = program.getDataTypeManager()
    tx = program.startTransaction("S-1: __stack_chk_fail imzası")
    try:
        for ad in sorted(adaylar):
            kayit = T.ara(ad, bicim)
            if kayit is None or kayit.ad != STACK_CHK_ADI:
                continue
            f = adaylar[ad]
            sayac["eslesen"] += 1
            onceki = {"imza": str(f.getSignature().getPrototypeString()),
                      "kaynak": str(f.getSignatureSource()), "donmez": bool(f.hasNoReturn())}
            sayac["zaten_donmez"] += onceki["donmez"]
            sonuc, eksik, donmez = _kaydi_uygula(program, f, kayit, dtm, donmez_listesi)
            sayac[sonuc] += 1
            sayac["donmez_konan"] += donmez
            islevler.append({"ad": ad, "kayit": kayit.ad, "sonuc": sonuc, "eksik_tip": eksik,
                             "onceki": onceki,
                             "sonraki": {"imza": str(f.getSignature().getPrototypeString()),
                                         "kaynak": str(f.getSignatureSource()),
                                         "donmez": bool(f.hasNoReturn())}})
    finally:
        program.endTransaction(tx, True)
    return {"sema": STACK_CHK_SEMA, "durum": "calisti", "bicim": bicim, "sayac": sayac,
            "islevler": islevler, "sure_sn": round(time.monotonic() - t0, 3)}


# ---------------------------------------------------------------------------
# S-2: S-1'in kapısı açıkken 16 baytlık (x0:x1) dönüşü çağıranların okuduğu boya indiren dar kural.
# Bayrak ``analysis.stack_chk_imzasi = "acik_donus"`` (S-1'in kapısı + bu geçiş); ``acik`` değişmez.
# ---------------------------------------------------------------------------
#: Bayrağın S-1 kapısını + S-2 daraltmasını açan değeri (``acik`` yalnız S-1'in kapısı).
STACK_CHK_DONUS_DEGERI = "acik_donus"
# S-2b: daraltmanın yan etkilerini kesen kurallar (her biri ayrı açılabilir; ``gerikurma/S-2b_on_kayit.md``).
#: (P-a) daraltılan işlevin parametreleri yansız ``undefined<n>`` işlenir (tip çağıranlara yayılmaz).
KURAL_PA = "pa"
#: (P-b) daraltma ancak bütün doğrudan çağıranlar işlenecek sayıda argüman geçiriyorsa (sayı yayılmaz).
KURAL_PB = "pb"
#: (G) çağıransız işlevde gövde kanıtı: bütün dönüş yollarında x1'e son yazan ``mov x1,#0x0``.
KURAL_G = "g"
#: (P-a2; ek, yalnız ölçüm) işaretçi tipli parametre aynı boyda tam kilitli tamsayı (``ulonglong``); öbürü V1'in
#: tipi. Yansız ``undefined8`` tanımın işaretçisiyle önsözde çelişiyordu (GK-C3 ``derinlik_t_fazla``).
KURAL_PA2 = "pa2"
#: (P-b2; ek, yalnız ölçüm) daraltma, argüman sayısı farklı her çağıranın kendi parametre sayısı işlenecek
#: sayıyı karşılıyorsa (çağıran büyümez); P-b'nin eşitlik koşulunun gevşeği.
KURAL_PB2 = "pb2"
# S-2c (``gerikurma/S-2c_on_kayit.md``): kalan ``[16]`` sınıfları.
#: (G; S-2b'nin eski yürüyüşü) yalnız S-2b'nin kollarını yeniden üretmek için: gövde dışı akış ve hesaplanan
#: atlama yolları düşürülüyordu (ana oturumun incelemesi, 7 Aralık). ``g`` düzeltilmiş yürüyüşü (G') kullanır.
KURAL_G_S2B = "g_s2b"
#: (Q) dönüş deposu ``q0`` (16 bayt) ve okuyan çağıranlar yalnız alt 8 baytı (``d0``) okuyor → ``double``.
KURAL_Q = "q"
#: (G+) çağıran var ama dönüşü okuyan yok, gövde kanıtı tutuyor, x8 girdisi yok → 8 bayt.
KURAL_G_ARTI = "g_arti"
#: (W) daraltılan işlevin bütün dönüş yollarında x0'a son yazan 32 bitlik (``w0``) ve okunan ≤ 4 → 4 bayt.
KURAL_W = "w"
#: (Z1) üst yarıyı okuyan çağıran var ama gövde kanıtı tutuyor (x1 her dönüş yolunda sıfır) → 8 bayt.
KURAL_Z_UST = "z_ust"
#: (Z2) parametre kararı tutarsız ama gövde kanıtı tutuyor → işlevin kendi (geçiş 1) sayısı, P-b2 koşuluyla.
KURAL_Z_TUTARSIZ = "z_tutarsiz"
# S-2d (``gerikurma/S-2d_on_kayit.md``): dar boy ve q0'da gövde kanıtı.
#: (D) daraltılan işlevin bütün dönüş yollarında x0'a son yazan 64 bitlik yazımsa boy 8'in altına inmez.
KURAL_D = "d"
#: (Q') q0 deposu + en az bir çağıran: her dönüş yolunda v0'a son yazan ``d0`` / ``s0`` skaler yazımı →
#: ``double`` / ``float`` (okuyan çağıran olması koşul değil; okumalar kanıtın boyunu aşmamalı).
KURAL_Q_GOVDE = "q_govde"
#: ``acik_donus_olcum:`` ile istenebilecek kural belirteçleri.
KURAL_BELIRTECLERI = frozenset({KURAL_PA, KURAL_PB, KURAL_G, KURAL_PA2, KURAL_PB2, KURAL_G_S2B, KURAL_Q,
                                KURAL_G_ARTI, KURAL_W, KURAL_Z_UST, KURAL_Z_TUTARSIZ, KURAL_D, KURAL_Q_GOVDE})
#: Gövde kanıtını (x1 yürüyüşü) isteyen kurallar.
X1_KURALLARI = frozenset({KURAL_G, KURAL_G_S2B, KURAL_G_ARTI, KURAL_Z_UST, KURAL_Z_TUTARSIZ})
#: S-2'nin ölçülen davranışını yeniden üreten değer (kuralsız daraltma).
STACK_CHK_DONUS_S2_DEGERI = "acik_donus_s2"
#: Yalnız ölçüm: ``acik_donus_olcum:<belirteç>+<belirteç>…`` (istenen kural kümesi).
STACK_CHK_OLCUM_ONEKI = "acik_donus_olcum:"
#: S-2c'nin kabul kolu A5: ön kayıtlı karar tablosunun seçtiği kurallar. Q (sort'un q0 dosyasında bildirimi
#: yazılan işlevin çağıranı dönüşü okumuyor) ve Z1 (zstd'nin hedef işlevi P-b2'ye takıldı) küçük sınamada
#: tutmadı: yalnız ölçüm değeriyle (``acik_donus_olcum:``) açılır (``gerikurma/S-2c.md``).
STACK_CHK_DONUS_A5_KURALLARI = frozenset({KURAL_PA2, KURAL_PB2, KURAL_G, KURAL_G_ARTI, KURAL_W, KURAL_Z_TUTARSIZ})
#: ``acik_donus`` (S-2d, ana oturumun kararı: A6q) = A5 + Q'. D, S8'de htop'ta daraltılan işlevin çağıranlarının
#: dönüşünü 16 bayta çıkardı (ikinci dereceden etki; 7 dosya düştü): yalnız ``acik_donus_d`` ile açılır.
STACK_CHK_DONUS_KURALLARI = STACK_CHK_DONUS_A5_KURALLARI | {KURAL_Q_GOVDE}
#: ``acik_donus_d`` (S-2d'nin ön kayıtlı A6'sı) = A5 + Q' + D; ölçüm ve geçiş 3 tasarımı için.
STACK_CHK_DONUS_D_KURALLARI = STACK_CHK_DONUS_KURALLARI | {KURAL_D}
#: ``analysis.stack_chk_imzasi``'nın adlı değerleri → daraltma kuralları (None: daraltma yok).
#: ``acik_donus`` = A5 + Q'; ``acik_donus_d`` = A5 + Q' + D; ``acik_donus_s2c`` = S-2c'nin A5'i;
#: ``acik_donus_s2`` = S-2; ``acik_donus_s2b`` =
#: S-2b'nin A3'ü (P-b + eski G); ``acik_donus_p2`` = S-2b'nin A4'ü (P-a2 + P-b2 + eski G). Ölçüm kümeleri
#: ``acik_donus_olcum:`` ile (S-2b'nin ``_pa``, ``_pb``, ``_p``, ``_g``, ``_hepsi`` değerleri onunla yeniden
#: üretilir). Bilinmeyen değer ``ValueError`` (sessizce kapalı sayılmaz).
STACK_CHK_DEGERLERI: dict[str, frozenset[str] | None] = {
    BAYRAK_KAPALI: None,
    BAYRAK_ACIK: None,
    STACK_CHK_DONUS_DEGERI: STACK_CHK_DONUS_KURALLARI,
    "acik_donus_d": STACK_CHK_DONUS_D_KURALLARI,
    "acik_donus_s2c": STACK_CHK_DONUS_A5_KURALLARI,
    STACK_CHK_DONUS_S2_DEGERI: frozenset(),
    "acik_donus_s2b": frozenset({KURAL_PB, KURAL_G_S2B}),
    "acik_donus_p2": frozenset({KURAL_PA2, KURAL_PB2, KURAL_G_S2B}),
}
#: S-1'in kapısını açan adlı değerler (``kapali`` dışındaki her adlı değer; ölçüm değerleri de açar:
#: ``stack_chk_kapi_acik``).
STACK_CHK_KAPI_DEGERLERI: tuple[str, ...] = tuple(d for d in STACK_CHK_DEGERLERI if d != BAYRAK_KAPALI)


def _olcum_kurallari(deger: str) -> frozenset[str] | None:
    """``acik_donus_olcum:a+b`` → {a, b}; önek yoksa None. Boş küme ya da bilinmeyen belirteç ``ValueError``."""
    if not deger.startswith(STACK_CHK_OLCUM_ONEKI):
        return None
    belirtecler = deger[len(STACK_CHK_OLCUM_ONEKI):].split("+")
    if any(b not in KURAL_BELIRTECLERI for b in belirtecler):
        raise ValueError("analysis.stack_chk_imzasi ölçüm değerinde bilinmeyen kural: %r (izinli: %s)"
                         % (deger, ", ".join(sorted(KURAL_BELIRTECLERI))))
    return frozenset(belirtecler)


def stack_chk_bayragi(config: Any) -> str:
    """``analysis.stack_chk_imzasi``; alan yoksa ``kapali``. Bilinmeyen değer ``ValueError`` (V-İ düzeni)."""
    deger = getattr(getattr(config, "analysis", None), "stack_chk_imzasi", BAYRAK_KAPALI)
    if isinstance(deger, str) and _olcum_kurallari(deger) is not None:
        return deger
    if not isinstance(deger, str) or deger not in STACK_CHK_DEGERLERI:
        raise ValueError("analysis.stack_chk_imzasi bilinmeyen değer: %r (izinli: %s, %s<kural>+…)"
                         % (deger, ", ".join(STACK_CHK_DEGERLERI), STACK_CHK_OLCUM_ONEKI))
    return deger


def stack_chk_kapi_acik(deger: str) -> bool:
    """S-1'in kapısı açık mı (``kapali`` dışındaki her geçerli değer)? Değer ``stack_chk_bayragi``'ndan gelir."""
    return deger != BAYRAK_KAPALI


def donus_kurallari(deger: str) -> frozenset[str] | None:
    """Bayrak değerinin daraltma kuralları; daraltma yoksa None. Değer ``stack_chk_bayragi``'ndan gelir."""
    olcum = _olcum_kurallari(deger)
    if olcum is not None:
        return olcum
    return STACK_CHK_DEGERLERI[deger]


#: Daraltma geçişinin raporu (``ghidra_output/`` altında; ``ghidra_imza_isleme.json``'a YAZILMAZ: GK-AD1).
DONUS_DARALTMA_RAPORU = "stack_chk_donus.json"
DONUS_DARALTMA_SEMA = "karadul-stack-chk-donus/1"
#: Daraltılan dönüşün boyu: decompile'ın x0:x1 birleşimi (iki 8 baytlık genel amaçlı yazmaç).
GENIS_DONUS_BOY = 16
#: Bir çağıranın okumasının "alt yarı" sayıldığı en yüksek bayt sınırı (x0 = 8 bayt).
ALT_YARI_BOY = 8
#: Birleşik dönüş deposunun yazmaçları (AArch64 AAPCS64 / Apple arm64: x0 alt, x1 üst yarı).
X0X1_YAZMACLARI = frozenset({"x0", "x1"})
NEDEN_DARALT = "daralt"
NEDEN_GENIS_DEGIL = "genis_degil"
NEDEN_DEPO_X0X1_DEGIL = "depo_x0x1_degil"
NEDEN_CAGIRAN_YOK = "cagiran_yok"
NEDEN_OKUYAN_YOK = "okuyan_yok"
NEDEN_UST_YARI_OKUNUYOR = "ust_yari_okunuyor"
#: S-2b (P-b): çağıranların argüman sayısı işlenecek parametre sayısıyla aynı değil → daraltılmaz.
NEDEN_PARAM_SAYISI = "param_sayisi_farkli"
#: S-2b (G): çağıransız işlev gövde kanıtıyla 8 bayta daraltıldı.
NEDEN_DARALT_GOVDE = "daralt_govde"
#: S-2b (G): x1'e son yazan komutun sınıfları (yol başına). Kanıt yalnız bütün yollar ``sifir`` iken tutar.
X1_SIFIR = "sifir"            # ``mov x1,#0x0`` (koruma sıfırlaması)
X1_CAGRI = "cagri"            # x1 yazılmadan önce çağrı (x1 çağrıda bozulur: değer bilinmez)
X1_GIRIS = "giris"            # işlev girişine kadar yazılmamış (x1 = gelen argüman)
X1_KUYRUK = "kuyruk"          # dönüş yolu ``ret`` değil (kuyruk çağrısı / gövde dışına atlama)
X1_SINIR = "sinir"            # yürüyüş sınırı aşıldı ya da blok okunamadı
X1_RET_YOK = "ret_yok"        # dönüş komutu yok
X1_YAZAN_ONEKI = "yazan:"     # başka bir komut yazıyor (``yazan:<komut>``)
#: ``mov x1,#0x0``'ın Ghidra'daki yazımları (boşluksuz, küçük harf).
X1_SIFIR_KOMUTLARI = frozenset({"movx1,#0x0", "movzx1,#0x0"})
#: Gövde yürüyüşünde ziyaret edilen en çok temel blok (aşılırsa ``sinir``: kanıt yok).
X1_EN_COK_BLOK = 256
#: S-2c (G'): giriş olmayan bloğa gövde dışından akış ya da gövde içinde kaynağı olmayan giriş dışı blok
#: (``.cold`` parçasından dönüş, çözülmemiş switch hedefi): o yolun yazmacı bilinmez, kanıtı bozar.
X1_DIS_AKIS = "dis_akis"
#: S-2c (W): x0'a son yazan komutun genişlik sınıfları (yol başına; öbür sınıflar x1'inkilerle aynı).
X0_W = "w0"                   # ilk işlenen ``w0``: 32 bitlik yazım (üst yarı sıfırlanır)
X0_X = "x0"                   # 64 bitlik ya da ilk işleneni x0 / w0 olmayan yazım
#: S-2c: yeni daraltma nedenleri (karar ``daralt`` dalından geçer; parametreler aynı kurallarla).
NEDEN_DARALT_Q = "daralt_q"                      # (Q) q0 → double
NEDEN_DARALT_OKUYANSIZ = "daralt_okuyansiz"      # (G+) okuyan yok + kanıt
NEDEN_DARALT_UST_KANIT = "daralt_ust_kanit"      # (Z1) üst yarı okunuyor + kanıt
NEDEN_DARALT_TUTARSIZ_KANIT = "daralt_tutarsiz_kanit"   # (Z2) parametre kararı tutarsız + kanıt
#: (Q) çift duyarlı dönüşün deposu: tek yazmaç ``q0`` (16 bayt).
Q0_YAZMACI = "q0"
#: (W) 4 bayta inen dönüş boyu.
W_BOY = 4
#: S-2d (Q'): yeni neden ve q0'da daraltmayan nedenler.
NEDEN_DARALT_Q_GOVDE = "daralt_q_govde"          # (Q') q0 + gövde kanıtı → double / float
NEDEN_Q0_KANIT_YOK = "q0_kanit_yok"              # (Q') v0'a son yazanlar tek skaler sınıf değil
NEDEN_Q0_UST_OKUNUYOR = "q0_ust_okunuyor"        # (Q') bir çağıranın okuması kanıtın boyunu aşıyor
#: Dönüşü kayan nokta tipiyle işlenen (V1'in ``undefined<n>``'i ve W / D uygulanmayan) nedenler.
Q_NEDENLERI = frozenset({NEDEN_DARALT_Q, NEDEN_DARALT_Q_GOVDE})
#: (Q') v0'a son yazan komutun sınıfları (ilk işlenen; öbür sınıflar x1'inkilerle aynı).
V0_D = "d0"                   # ``d0``: 64 bitlik skaler yazım (üst bitler sıfırlanır)
V0_S = "s0"                   # ``s0``: 32 bitlik skaler yazım
V0_DIGER = "v0_diger"         # ``q0``, ``v0.2D``, ``h0``, ``b0`` … (skaler double / float değil)
#: v0 yazımı: sonuç yazmacının ya da taban yazmacının adı bunlardan biri (Ghidra'da d0 / s0'ın tabanı q0 / z0).
V0_ADLARI = frozenset({"b0", "h0", "s0", "d0", "q0", "v0", "z0"})
#: (Q') kanıt sınıfı → dönüş boyu.
Q_GOVDE_BOY = {V0_D: 8, V0_S: 4}


def x0_genislik_sinifi(ilk_islenen: str) -> str:
    """(W; saf) x0'a yazan komutun ilk işleneninin yazımından genişlik sınıfı: ``w0`` ya da ``x0``."""
    return X0_W if "".join(str(ilk_islenen).lower().split()) == "w0" else X0_X


def w_kaniti(sonuclar: tuple[str, ...] | list[str]) -> bool:
    """(W; saf) Bütün dönüş yollarında x0'a son yazan 32 bitlik (``w0``) mı (en az bir yol)?"""
    return bool(sonuclar) and set(sonuclar) == {X0_W}


def w_boyu(boy: int | None, okunan: int, sonuclar: tuple[str, ...] | list[str]) -> int | None:
    """(W; saf) Daraltılan dönüşün W'den sonraki boyu: kanıt tutuyor ve okunan ≤ 4 ise 4, değilse ``boy``."""
    if boy is None or int(boy) <= W_BOY or int(okunan) > W_BOY or not w_kaniti(sonuclar):
        return boy
    return W_BOY


def q_karari(gelen: list[tuple[int, tuple[str, ...]]]) -> tuple[str, int | None]:
    """(Q; saf) ``q0`` deposunda: en az bir okuyan ve hiçbir okuma 8 baytı aşmıyorsa ``(daralt_q, 8)``."""
    if len(gelen) == 0:
        return NEDEN_CAGIRAN_YOK, None
    q_sinirlar = [okunan_ust_sinir(b, o) for b, o in gelen]
    if max(q_sinirlar) > ALT_YARI_BOY:
        return NEDEN_UST_YARI_OKUNUYOR, None
    if not any(s > 0 for s in q_sinirlar):
        return NEDEN_OKUYAN_YOK, None
    return NEDEN_DARALT_Q, ALT_YARI_BOY


def d_boyu(boy: int | None, sonuclar: tuple[str, ...] | list[str]) -> int | None:
    """(D; saf) Bütün dönüş yollarında x0'a son yazan 64 bitlik (``x0``) ise boy 8'in altına inmez."""
    if boy is None or int(boy) >= ALT_YARI_BOY or set(sonuclar) != {X0_X}:
        return boy
    return ALT_YARI_BOY


def v0_sinifi(ilk_islenen: str) -> str:
    """(Q'; saf) v0'a yazan komutun ilk işleneninin yazımından sınıf: ``d0``, ``s0`` ya da ``v0_diger``."""
    s = "".join(str(ilk_islenen).lower().split())
    if s == V0_D:
        return V0_D
    if s == V0_S:
        return V0_S
    return V0_DIGER


def q_govde_boyu(sonuclar: tuple[str, ...] | list[str]) -> int | None:
    """(Q'; saf) Bütün dönüş yollarında v0'a son yazan tek skaler sınıf (``d0`` → 8, ``s0`` → 4); yoksa None."""
    s = set(sonuclar)
    if len(s) != 1:
        return None
    return Q_GOVDE_BOY.get(next(iter(s)))


def q_govde_karari(gelen: list[tuple[int, tuple[str, ...]]],
                   sonuclar: tuple[str, ...] | list[str]) -> tuple[str, int | None]:
    """(Q'; saf) q0 deposunda: çağıran var, gövde kanıtı tutuyor ve hiçbir okuma kanıtın boyunu aşmıyorsa
    ``(daralt_q_govde, 8 | 4)``. Okuyan çağıran olması gerekmez (Q'nun "okuyan yok" uzantısı)."""
    if len(gelen) == 0:
        return NEDEN_CAGIRAN_YOK, None
    boy = q_govde_boyu(sonuclar)
    if boy is None:
        return NEDEN_Q0_KANIT_YOK, None
    if max(okunan_ust_sinir(b, o) for b, o in gelen) > boy:
        return NEDEN_Q0_UST_OKUNUYOR, None
    return NEDEN_DARALT_Q_GOVDE, boy


def parametre_sayisi_ortak(gelen_arg_n: list[int], param_n: int | None) -> bool:
    """(P-b; saf) Bütün doğrudan çağıranlar ``param_n`` argüman mı geçiriyor? Çağıran yoksa hayır."""
    return param_n is not None and bool(gelen_arg_n) and set(int(n) for n in gelen_arg_n) == {int(param_n)}


def cagiran_buyumez(gelen: list[tuple[int, int]], param_n: int | None) -> bool:
    """(P-b2; saf) ``gelen``: her doğrudan çağrının (argüman sayısı, çağıranın kendi parametre sayısı).

    Tutar: en az bir çağrı var ve her çağrıda ya argüman sayısı ``param_n``'e eşit ya da çağıranın kendi
    parametre sayısı ``param_n``'den küçük değil (eksik argüman yazmaçları zaten çağıranın parametresi).
    """
    if param_n is None or not gelen:
        return False
    return all(int(a) == int(param_n) or int(c) >= int(param_n) for a, c in gelen)


def govde_kaniti(sonuclar: tuple[str, ...] | list[str]) -> bool:
    """(G; saf) Bütün dönüş yollarında x1'e son yazan ``mov x1,#0x0`` mı (en az bir yol)?"""
    return bool(sonuclar) and set(sonuclar) == {X1_SIFIR}


def x1_komut_sinifi(komut: str) -> str:
    """(G; saf) x1'e yazan komutun sınıfı: ``sifir`` ya da ``yazan:<komut adı>``."""
    s = "".join(str(komut).lower().split())
    if s in X1_SIFIR_KOMUTLARI:
        return X1_SIFIR
    return X1_YAZAN_ONEKI + (str(komut).split()[0].lower() if str(komut).split() else "?")


def _yazmac_yaziyor_mu(ins: Any, yazmac: str) -> bool:
    """Komutun sonuç nesnelerinden birinin taban yazmacı ``yazmac`` mı (``w1`` → ``x1``)?"""
    for o in ins.getResultObjects():
        try:
            if str(o.getBaseRegister().getName()) == yazmac:
                return True
        except Exception:  # noqa: BLE001 — yazmaç değil
            continue
    return False


def _x1_yaziyor_mu(ins: Any) -> bool:
    return _yazmac_yaziyor_mu(ins, "x1")


def _donmez_cagri_mi(program: Any, ins: Any) -> bool:
    """Çağrının bütün hedefleri dönmez mi (``__stack_chk_fail`` gibi; dönüş yolu değildir)?"""
    fm = program.getFunctionManager()
    hedefler = list(ins.getFlows())
    if not hedefler:
        return False
    for h in hedefler:
        f = fm.getFunctionAt(h)
        if f is not None and f.isThunk():
            f = f.getThunkedFunction(True)
        if f is None or not f.hasNoReturn():
            return False
    return True


def _ilk_islenen(ins: Any) -> str:
    """Komut yazımının (``str(ins)``: ``mov w0,#0x1``) ilk işleneni (``w0``); yoksa boş."""
    parca = str(ins).split(None, 1)
    return parca[1].split(",")[0].strip() if len(parca) > 1 else ""


def _x0_sinifi(ins: Any) -> str:
    return x0_genislik_sinifi(_ilk_islenen(ins))


def son_yazanlar(program: Any, func: Any, yazmac: str, sinifla: Any, en_cok_blok: int = X1_EN_COK_BLOK,
                 tutucu: bool = True, yaziyor: Any = None) -> tuple[str, ...]:
    """İşlevin her dönüş yolunda ``yazmac``'a (taban yazmacı) son yazan komutun sınıfı (sıralı, tekrarsız).

    Dönüş komutları: gövdedeki ``ret``. Kuyruk çağrısı (``isTerminal`` çağrı, dönmez değil) ya da
    gövde dışına atlama → ``kuyruk``. Her ``ret``'ten geriye: önce kendi temel bloğu (``BasicBlockModel``),
    blok başına varılırsa gövde içindeki bütün önceki bloklar (her biri sonundan); işlev girişine
    varılırsa ``giris``, yazmaçtan önce çağrı → ``cagri``, yazan komut → ``sinifla(komut)``.

    ``tutucu`` (S-2c G'; ana oturumun incelemesi): (1) giriş olmayan bloğa gövde dışından (ya da çağrıyla)
    gelen akış ve (2) giriş olmayan, gövde içinde kaynağı olmayan blok → ``dis_akis``; (3) hedefi
    çözülmemiş ya da gövde dışına giden hesaplanan atlama → ``kuyruk``. ``tutucu=False`` S-2b'nin eski
    yürüyüşüdür (bu yollar sessizce düşer; yalnız S-2b'nin kollarını yeniden üretmek için).
    ``yaziyor`` (S-2d Q'): komutun yazmaca yazıp yazmadığını söyleyen yüklem (verilmezse taban yazmacı
    ``yazmac`` mı). Salt okur; hiçbir şey yürütülmez.
    """
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor

    mon = TaskMonitor.DUMMY
    listing = program.getListing()
    govde = func.getBody()
    giris = func.getEntryPoint()
    model = BasicBlockModel(program)
    sonuclar: set[str] = set()
    yigin: list[tuple[Any, Any]] = []   # (blok, başlanacak komut; None = blokun son komutu)
    gorulen: set[str] = set()
    ret_var = False
    for ins in listing.getInstructions(govde, True):
        ft = ins.getFlowType()
        ad = str(ins.getMnemonicString()).lower()
        if ad == "ret":
            ret_var = True
            blok = model.getFirstCodeBlockContaining(ins.getAddress(), mon)
            if blok is None:
                sonuclar.add(X1_SINIR)
                continue
            yigin.append((blok, listing.getInstructionBefore(ins.getAddress())))
            continue
        if ft.isCall() and ft.isTerminal() and not _donmez_cagri_mi(program, ins):
            sonuclar.add(X1_KUYRUK)
        elif ft.isJump() and not ft.isComputed():
            if any(not govde.contains(h) for h in ins.getFlows()):
                sonuclar.add(X1_KUYRUK)
        elif tutucu and ft.isJump() and ft.isComputed():
            hedefler = list(ins.getFlows())
            if not hedefler or any(not govde.contains(h) for h in hedefler):
                sonuclar.add(X1_KUYRUK)   # (G' 3) br xN: hedefsiz ya da gövde dışı → çıkış yolu
    if not ret_var and not sonuclar:
        return (X1_RET_YOK,)
    ziyaret = 0
    while yigin:
        blok, ins = yigin.pop()
        bulundu = False
        while ins is not None and blok.contains(ins.getAddress()):
            if ins.getFlowType().isCall():
                sonuclar.add(X1_CAGRI)
                bulundu = True
                break
            if yaziyor(ins) if yaziyor is not None else _yazmac_yaziyor_mu(ins, yazmac):
                sonuclar.add(sinifla(ins))
                bulundu = True
                break
            ins = listing.getInstructionBefore(ins.getAddress())
        if bulundu:
            continue
        # Blok başı: işlev girişiyse yazmaç gelen değerdir; önceki bloklar ayrıca yürünür.
        giris_blogu = bool(blok.contains(giris) and blok.getFirstStartAddress().equals(giris))
        if giris_blogu:
            sonuclar.add(X1_GIRIS)
        ic_kaynak = 0
        it = blok.getSources(mon)
        while it.hasNext():
            ref = it.next()
            kaynak = ref.getSourceBlock()
            if kaynak is None or not govde.contains(ref.getReferent()) or ref.getFlowType().isCall():
                if tutucu and not giris_blogu:
                    sonuclar.add(X1_DIS_AKIS)   # (G' 1) giriş dışı bloğa gövde dışından / çağrıyla akış
                continue   # girişe gelen dış akış (çağrı): giriş yukarıda sayıldı
            ic_kaynak += 1
            anahtar = str(kaynak.getFirstStartAddress())
            if anahtar in gorulen:
                continue
            gorulen.add(anahtar)
            ziyaret += 1
            if ziyaret > en_cok_blok:
                sonuclar.add(X1_SINIR)
                yigin.clear()
                break
            yigin.append((kaynak, listing.getInstructionContaining(kaynak.getMaxAddress())))
        if tutucu and not giris_blogu and ic_kaynak == 0:
            sonuclar.add(X1_DIS_AKIS)   # (G' 2) gövde içinde kaynağı olmayan giriş dışı blok
    return tuple(sorted(sonuclar))


def x1_son_yazanlar(program: Any, func: Any, en_cok_blok: int = X1_EN_COK_BLOK,
                    tutucu: bool = True) -> tuple[str, ...]:
    """(G / G') Her dönüş yolunda x1'e son yazan komutun sınıfı (``son_yazanlar``; ``x1_komut_sinifi``)."""
    return son_yazanlar(program, func, "x1", lambda ins: x1_komut_sinifi(str(ins)), en_cok_blok, tutucu)


def x0_son_yazanlar(program: Any, func: Any, en_cok_blok: int = X1_EN_COK_BLOK) -> tuple[str, ...]:
    """(W) Her dönüş yolunda x0'a son yazan komutun genişlik sınıfı (``w0`` / ``x0``; G'nin tutucu yürüyüşü)."""
    return son_yazanlar(program, func, "x0", _x0_sinifi, en_cok_blok, True)


def _v0_yaziyor_mu(ins: Any) -> bool:
    """(Q') Komutun sonuç yazmaçlarından biri v0'ın bir görünümü mü (kendi adı ya da taban yazmacının adı)?"""
    for o in ins.getResultObjects():
        for ad in (lambda: o.getName(), lambda: o.getBaseRegister().getName()):
            try:
                if str(ad()).lower() in V0_ADLARI:
                    return True
            except Exception:  # noqa: BLE001 — yazmaç değil
                continue
    return False


def v0_son_yazanlar(program: Any, func: Any, en_cok_blok: int = X1_EN_COK_BLOK) -> tuple[str, ...]:
    """(Q') Her dönüş yolunda v0'a son yazan komutun sınıfı (``d0`` / ``s0`` / ``v0_diger``; G'nin tutucu
    yürüyüşü: çağrı, giriş, kuyruk, dış akış, sınır x1'deki gibi)."""
    return son_yazanlar(program, func, "v0", lambda ins: v0_sinifi(_ilk_islenen(ins)), en_cok_blok, True,
                        yaziyor=_v0_yaziyor_mu)


def x8_girdisi_var_mi(program: Any, func: Any) -> bool:
    """(G+) Gövde komutlarında (adres sırası) x8 yazılmadan önce bir komutun girdisi mi (doğrusal)?

    AAPCS64'te x8 dolaylı sonuç adresidir (16 bayttan büyük yapı dönüşü): girişte okunan x8, dönüşün
    x0:x1'de değil bellekte olduğunu gösterir (S-2c keşfi: 220 adayda yalnız 24 baytlık dönüş). Salt okur.
    """
    for ins in program.getListing().getInstructions(func.getBody(), True):
        for o in ins.getInputObjects():
            try:
                if str(o.getBaseRegister().getName()) == "x8":
                    return True
            except Exception:  # noqa: BLE001 — yazmaç değil
                continue
        if _yazmac_yaziyor_mu(ins, "x8"):
            return False
    return False


def okunan_ust_sinir(cikis_boy: int, okumalar: tuple[str, ...] | list[str]) -> int:
    """Bir çağıranın CALL çıkışından okuduğu en yüksek bayt sınırı (0: okumuyor). Saf.

    ``okumalar`` çıkışın kullanımlarıdır: ``"<ofset>:<boy>"`` (``SUBPIECE``: çıkışın ``ofset``
    baytından başlayan ``boy`` baytı okunur) ya da ``"tam:<op>"`` (çıkışın bütünü kullanılır:
    sınır çıkışın boyu). Kullanımı olmayan çıkış okunmamıştır.
    """
    sinir = 0
    for o in okumalar:
        if o.startswith("tam:"):
            sinir = max(sinir, int(cikis_boy))
            continue
        ofset, boy = (int(x) for x in o.split(":", 1))
        sinir = max(sinir, ofset + boy)
    return sinir


def daraltma_karari(donus_boy: int | None, depo_x0x1: bool,
                    gelen: list[tuple[int, tuple[str, ...]]]) -> tuple[str, int | None]:
    """S-2'nin kanıt koşulu (saf). ``gelen``: işleve yapılan her doğrudan çağrının (çıkış boyu, okumalar).

    Daraltılır (``(NEDEN_DARALT, boy)``) ancak: decompile dönüşü 16 bayt **ve** deposu x0:x1
    birleşimi **ve** en az bir doğrudan çağıran var **ve** hiçbir çağıran 8. baytın ötesini (x1'i)
    okumuyor **ve** en az bir çağıran dönüşü okuyor. Boy: okuyan çağıranların en geniş okuması
    (V1'in kuralı; 1 … 8). Öbür durumlarda ``(neden, None)``: dokunulmaz. Çağıranı olmayan
    (yalnız adresi alınan) işlevde kanıt yok: tutucu davranış dokunmamaktır (meşru 16 baytlık yapı
    dönüşü dolaylı çağrılan işlevde de olabilir).
    """
    if donus_boy != GENIS_DONUS_BOY:
        return NEDEN_GENIS_DEGIL, None
    if not depo_x0x1:
        return NEDEN_DEPO_X0X1_DEGIL, None
    if not gelen:
        return NEDEN_CAGIRAN_YOK, None
    sinirlar = [okunan_ust_sinir(b, o) for b, o in gelen]
    if any(s > ALT_YARI_BOY for s in sinirlar):
        return NEDEN_UST_YARI_OKUNUYOR, None
    okuyan = [s for s in sinirlar if s > 0]
    if not okuyan:
        return NEDEN_OKUYAN_YOK, None
    return NEDEN_DARALT, max(okuyan)


def cagri_okumalari(hf: Any) -> list[tuple[str, int, tuple[str, ...]]]:
    """Gövdedeki doğrudan çağrılar: (hedef adres, CALL çıkışının boyu, çıkışın kullanımları).

    Kullanım ``"<ofset>:<boy>"`` (``SUBPIECE``) ya da ``"tam:<op>"`` (``okunan_ust_sinir``).
    """
    from ghidra.program.model.pcode import PcodeOp

    sonuc = []
    it = hf.getPcodeOps()
    while it.hasNext():
        op = it.next()
        if op.getOpcode() != PcodeOp.CALL:
            continue
        hedef = op.getInput(0)
        if hedef is None or not hedef.isAddress():
            continue
        cikis = op.getOutput()
        okumalar: list[str] = []
        if cikis is not None:
            d_it = cikis.getDescendants()
            while d_it.hasNext():
                d = d_it.next()
                if d.getOpcode() == PcodeOp.SUBPIECE and d.getOutput() is not None:
                    okumalar.append("%d:%d" % (int(d.getInput(1).getOffset()),
                                               int(d.getOutput().getSize())))
                else:
                    okumalar.append("tam:" + str(PcodeOp.getMnemonic(d.getOpcode())))
        sonuc.append((str(hedef.getAddress()), int(cikis.getSize()) if cikis is not None else 0,
                      tuple(sorted(okumalar))))
    return sonuc


def depo_x0x1_mi(program: Any, depo: Any) -> bool:
    """Dönüş deposu tam olarak x0 ve x1'in (8'er bayt) birleşimi mi?"""
    try:
        vns = list(depo.getVarnodes())
    except Exception:  # noqa: BLE001 — okunamayan depo: değil
        return False
    if len(vns) != 2:
        return False
    adlar = set()
    for vn in vns:
        if not vn.isRegister() or int(vn.getSize()) != ALT_YARI_BOY:
            return False
        r = program.getRegister(vn.getAddress(), int(vn.getSize()))
        if r is None:
            return False
        adlar.add(str(r.getName()))
    return adlar == X0X1_YAZMACLARI


def depo_q0_mi(program: Any, depo: Any) -> bool:
    """(Q) Dönüş deposu tek yazmaç ``q0`` mı (16 bayt; AArch64'te çift duyarlı / SIMD dönüşün yazmacı)?"""
    try:
        vns = list(depo.getVarnodes())
    except Exception:  # noqa: BLE001 — okunamayan depo: değil
        return False
    if len(vns) != 1 or not vns[0].isRegister() or int(vns[0].getSize()) != GENIS_DONUS_BOY:
        return False
    r = program.getRegister(vns[0].getAddress(), int(vns[0].getSize()))
    return r is not None and str(r.getName()) == Q0_YAZMACI


def _q_kaydi(program: Any, kayit: IslevKaydi) -> IslevKaydi:
    """(Q) Kaydın kopyası: dönüş ``double``, depo çağrı düzeninin ``double`` için verdiği (``d0``).

    Depo bulunamazsa ``ValueError("v1_donus: …")`` (``_isle_v1_yedekli`` gibi sayılır, işlev işlenmez).
    """
    import dataclasses

    import jpype
    from ghidra.program.model.data import DataType, DoubleDataType

    cspec = program.getCompilerSpec()
    model = cspec.getCallingConvention(kayit.model) if kayit.model else None
    if model is None:
        model = cspec.getDefaultCallingConvention()
    if model is None:
        raise ValueError("v1_donus: çağrı düzeni yok")
    dt = DoubleDataType.dataType
    yerler = model.getStorageLocations(program, jpype.JArray(DataType)([dt]), False)
    if not len(yerler) or yerler[0] is None or yerler[0].isUnassignedStorage():
        raise ValueError("v1_donus: double dönüş deposu yok")
    return dataclasses.replace(kayit, donus_tipi=dt, donus_depolama=yerler[0], donus_void=False)


def _q_govde_kaydi(program: Any, kayit: IslevKaydi, boy: int) -> IslevKaydi:
    """(Q') Kaydın kopyası: dönüş ``double`` (8) ya da ``float`` (4), depo çağrı düzeninin o tip için verdiği.

    Depo bulunamazsa ``ValueError("v1_donus: …")`` (``_q_kaydi`` gibi sayılır, işlev işlenmez).
    """
    import dataclasses

    import jpype
    from ghidra.program.model.data import DataType, DoubleDataType, FloatDataType

    cspec = program.getCompilerSpec()
    model = cspec.getCallingConvention(kayit.model) if kayit.model else None
    if model is None:
        model = cspec.getDefaultCallingConvention()
    if model is None:
        raise ValueError("v1_donus: çağrı düzeni yok")
    dt = DoubleDataType.dataType if int(boy) == Q_GOVDE_BOY[V0_D] else FloatDataType.dataType
    yerler = model.getStorageLocations(program, jpype.JArray(DataType)([dt]), False)
    if not len(yerler) or yerler[0] is None or yerler[0].isUnassignedStorage():
        raise ValueError("v1_donus: kayan nokta dönüş deposu yok")
    return dataclasses.replace(kayit, donus_tipi=dt, donus_depolama=yerler[0], donus_void=False)


def _daraltma_gecis_1(program: Any, kayitlar: list[IslevKaydi], funcs: dict[str, Any], sure: int,
                      is_parcacigi: int) -> tuple[dict[str, list], dict[str, bool], dict[str, Any]]:
    """Geçiş 1 (salt okur): ``kayitlar`` doldurulur (``_kayda_yaz``, çağrılarla) + her işlevin çağrı
    okumaları ve dönüş deposunun x0:x1 olup olmadığı. ``gecis``'in düzeni (parça başına bir
    ``DecompInterface``); zaman aşımı yeniden denenmez (işlev dokunulmadan kalır, sayılır)."""
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor

    okumalar: dict[str, list] = {}
    x0x1: dict[str, bool] = {}

    def parca_isle(parca: list[IslevKaydi]) -> None:
        decomp = DecompInterface()
        decomp.setOptions(DecompileOptions())
        decomp.openProgram(program)
        monitor = ConsoleTaskMonitor()
        try:
            for k in parca:
                try:
                    r = decomp.decompileFunction(funcs[k.adres], sure, monitor)
                    hf = r.getHighFunction() if r is not None else None
                    if hf is None:
                        k.durum = "zaman_asimi" if (r is not None and r.isTimedOut()) else "hata"
                        continue
                    _kayda_yaz(program, k, hf, True)
                    okumalar[k.adres] = cagri_okumalari(hf)
                    x0x1[k.adres] = depo_x0x1_mi(program, k.donus_depolama)
                except Exception:  # noqa: BLE001 — işlev düşer, geçiş sürer; durum sayılır
                    logger.debug("S-2 geçiş 1: decompile düştü (%s)", k.adres, exc_info=True)
                    k.durum = "hata"
        finally:
            decomp.dispose()

    t0 = time.monotonic()
    if len(kayitlar) > 1 and is_parcacigi > 1:
        boy = max(1, len(kayitlar) // is_parcacigi)
        parcalar = [kayitlar[i:i + boy] for i in range(0, len(kayitlar), boy)]
        with ThreadPoolExecutor(max_workers=is_parcacigi) as havuz:
            for g in [havuz.submit(parca_isle, p) for p in parcalar]:
                g.result()
    else:
        parca_isle(kayitlar)
    durum: dict[str, int] = {}
    for k in kayitlar:
        durum[k.durum] = durum.get(k.durum, 0) + 1
    return okumalar, x0x1, {"sure_sn": round(time.monotonic() - t0, 3),
                            "durum": dict(sorted(durum.items()))}


def yansiz_boy(boy: int | None) -> int | None:
    """(P-a; saf) Parametre tipinin yerine konacak ``undefined<n>``'in boyu; 1 … 8 değilse None (tip korunur)."""
    return int(boy) if boy is not None and 1 <= int(boy) <= ALT_YARI_BOY else None


def _yansiz_kayit(kayit: IslevKaydi, sayac: dict[str, int]) -> IslevKaydi:
    """(P-a) Kaydın kopyası: parametre tipleri aynı boyda ``undefined<n>`` (ad ve depolama aynı).

    Ghidra'da ``undefined`` tipli parametre yalnız boyca kilitlidir: çağıranın decompile'ı tipi
    çağrının argümanından kendi değişkenine yaymaz (S-2'nin tip uyuşmazlığı sınıfı). Boyu 1 … 8 olmayan
    tip korunur ve sayılır (``korunan``).
    """
    import dataclasses

    from ghidra.program.model.data import Undefined

    yeni = []
    for ad, dt, depo in kayit.parametreler:
        try:
            boy = yansiz_boy(int(dt.getLength()))
        except Exception:  # noqa: BLE001 — boyu okunamayan tip korunur
            boy = None
        if boy is None:
            sayac["korunan"] = sayac.get("korunan", 0) + 1
            yeni.append((ad, dt, depo))
            continue
        sayac["yansiz"] = sayac.get("yansiz", 0) + 1
        yeni.append((ad, Undefined.getUndefinedDataType(boy), depo))
    return dataclasses.replace(kayit, parametreler=yeni)


def _isaretci_tamsayi_kayit(kayit: IslevKaydi, sayac: dict[str, int]) -> IslevKaydi:
    """(P-a2) Kaydın kopyası: işaretçi tipli parametre 8 baytlık ``ulonglong`` (tam kilit); öbürü aynen."""
    import dataclasses

    from ghidra.program.model.data import Pointer, UnsignedLongLongDataType

    yeni = []
    for ad, dt, depo in kayit.parametreler:
        try:
            isaretci = isinstance(dt, Pointer) and int(dt.getLength()) == ALT_YARI_BOY
        except Exception:  # noqa: BLE001
            isaretci = False
        if isaretci:
            sayac["tamsayi"] = sayac.get("tamsayi", 0) + 1
            yeni.append((ad, UnsignedLongLongDataType.dataType, depo))
        else:
            yeni.append((ad, dt, depo))
    return dataclasses.replace(kayit, parametreler=yeni)


def _p_kaydi(kayit: IslevKaydi, sayac: dict[str, int], kurallar: frozenset[str]) -> IslevKaydi:
    """P-a2 açıksa ``_isaretci_tamsayi_kayit``, değilse (P-a) ``_yansiz_kayit``."""
    if KURAL_PA2 in kurallar:
        return _isaretci_tamsayi_kayit(kayit, sayac)
    return _yansiz_kayit(kayit, sayac)


def _w_uygula(program: Any, func: Any, boy: int, gelen: list[tuple[int, tuple[str, ...]]],
              aday: dict[str, Any], kurallar: frozenset[str] = frozenset({KURAL_W})) -> int:
    """(W, D) x0 yürüyüşü bir kez (``aday['x0']``'a yazılır); W açıksa ``w_boyu``, sonra D açıksa ``d_boyu``
    (D'nin büyüttüğü boy ``aday['d_once']``'ye). Okunamayan gövde: kanıt yok (``sinir``)."""
    okunan = max([okunan_ust_sinir(b, o) for b, o in gelen] or [0])
    try:
        x0 = x0_son_yazanlar(program, func)
    except Exception as exc:  # noqa: BLE001
        x0 = (X1_SINIR,)
        aday["x0_hata"] = type(exc).__name__
    aday["x0"] = list(x0)
    if KURAL_W in kurallar:
        boy = w_boyu(boy, okunan, x0)
    if KURAL_D in kurallar:
        yeni = d_boyu(boy, x0)
        if yeni != boy:
            aday["d_once"] = boy
        boy = yeni
    return boy


def _v0_yuru(program: Any, func: Any, aday: dict[str, Any]) -> tuple[str, ...]:
    """(Q') v0 yürüyüşü (``aday['v0']``'a yazılır); okunamayan gövde: kanıt yok (``sinir``)."""
    try:
        v0 = v0_son_yazanlar(program, func)
    except Exception as exc:  # noqa: BLE001
        v0 = (X1_SINIR,)
        aday["v0_hata"] = type(exc).__name__
    aday["v0"] = list(v0)
    return v0


def _donus_boyu(kayit: IslevKaydi) -> int | None:
    if kayit.durum != "tamam" or kayit.donus_tipi is None or kayit.donus_void:
        return None
    try:
        return int(kayit.donus_tipi.getLength())
    except Exception:  # noqa: BLE001
        return None


def donus_daraltma_gecisi(program: Any, config: Any,
                          kurallar: frozenset[str] | None = None) -> dict[str, Any]:
    """S-2: 16 baytlık x0:x1 dönüşü, çağıranların okuduğu boya indirir (otomatik analizden SONRA).

    1. Geçiş 1: thunk ve dış olmayan bütün işlevler decompile edilir (salt okur).
    2. Karar: işlenebilir (``atlama_nedeni`` None) her 16 baytlık dönüşlü işlev için
       ``daraltma_karari``; daraltılacak işlevin parametre kararı ``kanit`` politikasınınki
       (``imza_karari.karar_ver``; işlenmezse dönüş de daraltılmaz, nedeni sayılır).
    3. İşleme 1: GK-AS2'nin V1 düzeneği (``_isle_v1_yedekli``: dönüş ``v1_donusu`` ile
       ``undefined<boy>`` + çağrı düzeninin deposu; parametreler geçiş 1'inki, kaynak ``ANALYSIS``).
    4. Geçiş 2 + işleme 2: yalnız daraltılan işlevler; dönüş V1'in tip kilidiyle.

    S-2b kuralları (``kurallar``; None ise bayraktan, bayrak daraltma açmıyorsa S-2'nin davranışı):
    (P-a) çağıranlı daraltılanın parametreleri iki işlemede de yansız ``undefined<n>``; (P-b) daraltma
    ancak bütün doğrudan çağıranların argüman sayısı işlenecek sayıya eşitse; (G) çağıransız işlev,
    bütün dönüş yollarında x1'e son yazan ``mov x1,#0x0`` ise 8 bayta (``x1_son_yazanlar``).

    S-2c kuralları (``gerikurma/S-2c_on_kayit.md``): (G') yürüyüş gövde dışı akışı ve hesaplanan atlamayı
    kanıtı bozan yol sayar (``g_s2b`` eski yürüyüş); (Q) ``q0`` deposu + okuyanlar yalnız ``d0`` → ``double``;
    (G+) okuyan yok + kanıt + x8 girdisi yok → 8 bayt; (Z1) üst yarı okunuyor + kanıt → 8 bayt; (Z2)
    parametre kararı tutarsız + kanıt → işlevin kendi sayısı (çağıran büyümez); (W) bütün dönüş yollarında
    x0'a son yazan ``w0`` ve okunan ≤ 4 → 4 bayt. Q / G+ / Z'nin parametreleri daraltılanlarınki gibi
    (P-a2 / P-b2).

    S-2d kuralları (``gerikurma/S-2d_on_kayit.md``): (D) daraltılanın bütün dönüş yollarında x0'a son yazan
    64 bitlik yazımsa boy 8'in altına inmez (W'den sonra); (Q') q0 deposu + çağıran var: her dönüş yolunda
    v0'a son yazan ``d0`` / ``s0`` ise ``double`` / ``float`` (okuyan şart değil; okuma kanıtın boyunu
    aşmamalı; Q ile ikisi açıksa önce Q'). Q / Q''ya W ve D uygulanmaz.
    """
    from karadul.config import CPU_PERF_CORES

    t_bas = time.monotonic()
    br = getattr(config, "binary_reconstruction", None)
    sure = max(1, int(getattr(br, "max_decompile_timeout_per_func", 30) or 30))
    is_parcacigi = int(CPU_PERF_CORES)
    fm = program.getFunctionManager()
    funcs: dict[str, Any] = {}
    kayitlar: list[IslevKaydi] = []
    it = fm.getFunctions(True)
    sira = 0
    while it.hasNext():
        f = it.next()
        adres = str(f.getEntryPoint())
        funcs[adres] = f
        kayitlar.append(IslevKaydi(adres=adres, sira=sira, atlama=atlama_nedeni(program, f)))
        sira += 1
    decompile_edilecek = [k for k in kayitlar if k.atlama not in ("thunk", "dis")]
    okumalar, x0x1, g1 = _daraltma_gecis_1(program, decompile_edilecek, funcs, sure, is_parcacigi)
    rapor: dict[str, Any] = {"sema": DONUS_DARALTMA_SEMA, "durum": "calisti", "islev": len(kayitlar),
                             "func_timeout": sure, "is_parcacigi": is_parcacigi, "gecis_1": g1}

    # Gelen çağrılar: çağrılan adres → [(çıkış boyu, okumalar)] (çağıran adres sırasıyla).
    gelen_okuma: dict[str, list[tuple[int, tuple[str, ...]]]] = {}
    for adres in sorted(okumalar):
        for hedef, boy, oku in okumalar[adres]:
            gelen_okuma.setdefault(hedef, []).append((boy, oku))
    ozetler = {k.adres: k.ozet() for k in kayitlar}
    harita = K.cagri_haritasi(ozetler.values())
    # (P-b2) çağrılan → [(argüman sayısı, çağıranın kendi parametre sayısı)].
    cagiran_sayisi: dict[str, list[tuple[int, int]]] = {}
    for k in kayitlar:
        if k.durum == "tamam":
            for c in k.cagrilar:
                cagiran_sayisi.setdefault(c.hedef, []).append((int(c.arg_n), len(k.parametreler)))

    if kurallar is None:
        kurallar = donus_kurallari(stack_chk_bayragi(config)) or frozenset()
    rapor["kurallar"] = sorted(kurallar)
    neden_say: dict[str, int] = {}
    kararlar: dict[str, K.Karar] = {}
    yansiz: set[str] = set()   # (P-a) parametreleri yansız işlenecek daraltılanlar
    q_islev: set[str] = set()  # (Q) dönüşü double işlenecekler
    q_govde_islev: dict[str, int] = {}   # (Q') dönüşü double (8) / float (4) işlenecekler
    adaylar: list[dict[str, Any]] = []
    for k in kayitlar:
        if k.atlama is not None:
            continue
        boy16 = _donus_boyu(k)
        if boy16 != GENIS_DONUS_BOY:
            continue
        gelen = gelen_okuma.get(k.adres, [])
        gelen_cagri = harita.get(k.adres, [])
        aday: dict[str, Any] = {"adres": k.adres}
        neden, boy = daraltma_karari(boy16, x0x1.get(k.adres, False), gelen)
        x1: tuple[str, ...] = ()
        if kurallar & X1_KURALLARI and x0x1.get(k.adres, False):
            # (G) kanıt bütün x0:x1 adaylarında yazılır (DWARF denetimi); karar kurala göre.
            try:
                if KURAL_G_S2B in kurallar:
                    x1 = x1_son_yazanlar(program, funcs[k.adres], tutucu=False)
                else:
                    x1 = x1_son_yazanlar(program, funcs[k.adres])
            except Exception as exc:  # noqa: BLE001 — okunamayan gövde: kanıt yok
                x1 = (X1_SINIR,)
                aday["x1_hata"] = type(exc).__name__
            aday["x1"] = list(x1)
        kanit = govde_kaniti(x1)
        daralt_nedeni = NEDEN_DARALT
        if (neden == NEDEN_DEPO_X0X1_DEGIL and kurallar & {KURAL_Q, KURAL_Q_GOVDE}
                and depo_q0_mi(program, k.donus_depolama)):
            aday["q0"] = True
            if KURAL_Q_GOVDE in kurallar:
                # (Q') gövde kanıtı: her dönüş yolunda v0'a son yazan d0 / s0 → double / float.
                neden, boy = q_govde_karari(gelen, _v0_yuru(program, funcs[k.adres], aday))
                if boy is not None:
                    daralt_nedeni = NEDEN_DARALT_Q_GOVDE
            if boy is None and KURAL_Q in kurallar:
                # (Q) q0 deposu: okuyanlar yalnız alt 8 baytı (d0) okuyorsa double.
                neden, boy = q_karari(gelen)
                if boy is not None:
                    daralt_nedeni = NEDEN_DARALT_Q
        elif neden == NEDEN_OKUYAN_YOK and KURAL_G_ARTI in kurallar and kanit:
            # (G+) okuyan yok + kanıt; x8 girdisi (dolaylı yapı dönüşü) kesin dışlanır.
            try:
                x8 = x8_girdisi_var_mi(program, funcs[k.adres])
            except Exception:  # noqa: BLE001 — okunamayan gövde: dışla
                x8 = True
            aday["x8"] = bool(x8)
            if not x8:
                boy, daralt_nedeni = ALT_YARI_BOY, NEDEN_DARALT_OKUYANSIZ
        elif neden == NEDEN_UST_YARI_OKUNUYOR and KURAL_Z_UST in kurallar and kanit:
            # (Z1) x1 her dönüş yolunda sıfır: üst yarının okunması bilgi taşımaz.
            boy, daralt_nedeni = ALT_YARI_BOY, NEDEN_DARALT_UST_KANIT
        if boy is not None:
            pk = K.karar_ver(ozetler[k.adres], gelen_cagri, K.POLITIKA_KANIT)
            aday["param_n"] = pk.param_n
            aday["arg_n"] = sorted({int(c.arg_n) for c in gelen_cagri})
            kendi_n = ozetler[k.adres].param_n
            if (pk.eylem == K.EYLEM_ISLENMEZ and pk.neden == K.NEDEN_TUTARSIZ and KURAL_Z_TUTARSIZ in kurallar
                    and kanit and kendi_n is not None
                    and cagiran_buyumez(cagiran_sayisi.get(k.adres, []), kendi_n)):
                # (Z2) kanıtlı dönüşte parametre sayısı işlevin kendi sayısı (çağıran büyümez).
                pk = K.Karar(K.EYLEM_ISLE, kendi_n, True, NEDEN_DARALT_TUTARSIZ_KANIT)
                aday["param_n"] = kendi_n
                if daralt_nedeni == NEDEN_DARALT:
                    daralt_nedeni = NEDEN_DARALT_TUTARSIZ_KANIT
            if pk.eylem == K.EYLEM_ISLENMEZ:
                neden, boy = "param_" + pk.neden, None
            elif KURAL_PB in kurallar and not parametre_sayisi_ortak(
                    [c.arg_n for c in gelen_cagri], pk.param_n):
                neden, boy = NEDEN_PARAM_SAYISI, None
            elif KURAL_PB2 in kurallar and not cagiran_buyumez(cagiran_sayisi.get(k.adres, []), pk.param_n):
                neden, boy = NEDEN_PARAM_SAYISI, None
            else:
                if kurallar & {KURAL_W, KURAL_D} and daralt_nedeni not in Q_NEDENLERI:
                    boy = _w_uygula(program, funcs[k.adres], boy, gelen, aday, kurallar)
                neden = daralt_nedeni
                kararlar[k.adres] = K.Karar(pk.eylem, pk.param_n, True, neden,
                                            donus_boy=None if neden in Q_NEDENLERI else boy)
                if neden == NEDEN_DARALT_Q:
                    q_islev.add(k.adres)
                elif neden == NEDEN_DARALT_Q_GOVDE:
                    q_govde_islev[k.adres] = int(boy)
                if KURAL_PA in kurallar or KURAL_PA2 in kurallar:
                    yansiz.add(k.adres)
        elif neden == NEDEN_CAGIRAN_YOK and kurallar & {KURAL_G, KURAL_G_S2B} and kanit:
            # (G) çağıran yok: yayılacak çağıran da yok; parametreler V1'in tipleriyle (P-a uygulanmaz).
            pk = K.karar_ver(ozetler[k.adres], gelen_cagri, K.POLITIKA_KANIT)
            aday["param_n"] = pk.param_n
            if pk.eylem == K.EYLEM_ISLENMEZ:
                neden = "param_" + pk.neden
            else:
                neden, boy = NEDEN_DARALT_GOVDE, ALT_YARI_BOY
                if kurallar & {KURAL_W, KURAL_D}:
                    boy = _w_uygula(program, funcs[k.adres], boy, gelen, aday, kurallar)
                kararlar[k.adres] = K.Karar(pk.eylem, pk.param_n, True, NEDEN_DARALT_GOVDE,
                                            donus_boy=boy)
        neden_say[neden] = neden_say.get(neden, 0) + 1
        aday.update({"neden": neden, "boy": boy, "cagri": len(gelen),
                     "okuyan": sum(1 for b, o in gelen if okunan_ust_sinir(b, o) > 0),
                     "depo": str(k.donus_depolama)})
        adaylar.append(aday)
    rapor["aday_16"] = len(adaylar)
    rapor["neden"] = dict(sorted(neden_say.items()))
    rapor["yansiz"] = len(yansiz)

    # İşleme 1 (adres sırası, seri, tek işlem).
    t0 = time.monotonic()
    islenen: list[IslevKaydi] = []
    hatalar: dict[str, int] = {}
    yansiz_sayac: dict[str, int] = {}
    tx = program.startTransaction("S-2: donus daraltma 1")
    try:
        for k in kayitlar:
            kr = kararlar.get(k.adres)
            if kr is None:
                continue
            try:
                kk = _p_kaydi(k, yansiz_sayac, kurallar) if k.adres in yansiz else k
                if k.adres in q_islev:
                    kk = _q_kaydi(program, kk)
                elif k.adres in q_govde_islev:
                    kk = _q_govde_kaydi(program, kk, q_govde_islev[k.adres])
                _isle_v1_yedekli(program, funcs[k.adres], kk, kr, hatalar)
                islenen.append(k)
            except Exception as exc:  # noqa: BLE001 — işlev işlenmez, sayılır
                ad = type(exc).__name__ if not isinstance(exc, ValueError) else str(exc).split(":")[0]
                hatalar[ad] = hatalar.get(ad, 0) + 1
    finally:
        program.endTransaction(tx, True)
    boylar: dict[str, int] = {}
    for k in islenen:
        b = "q" if k.adres in q_islev else (
            "q_govde_%d" % q_govde_islev[k.adres] if k.adres in q_govde_islev else str(kararlar[k.adres].donus_boy))
        boylar[b] = boylar.get(b, 0) + 1
    rapor["isleme_1"] = {"sure_sn": round(time.monotonic() - t0, 3), "islenen": len(islenen),
                         "boy": dict(sorted(boylar.items())), "hata": dict(sorted(hatalar.items()))}

    # Geçiş 2 + işleme 2 (V1'in tip kilidi): yalnız daraltılanlar.
    ikinci = [IslevKaydi(adres=k.adres, sira=k.sira, atlama=None) for k in islenen]
    rapor["gecis_2"] = gecis(program, ikinci, funcs, sure, is_parcacigi, cagrilar_da=False)
    t0 = time.monotonic()
    isl2 = 0
    sayi_degisti = 0
    hatalar2: dict[str, int] = {}
    v1_sayac: dict[str, int] = {}
    tx = program.startTransaction("S-2: donus daraltma 2")
    try:
        for k2 in ikinci:
            if k2.durum != "tamam":
                continue
            kr = kararlar[k2.adres]
            if len(k2.parametreler) != int(kr.param_n):
                sayi_degisti += 1
                continue
            try:
                kk2 = _p_kaydi(k2, yansiz_sayac, kurallar) if k2.adres in yansiz else k2
                if k2.adres in q_islev:
                    kk2 = _q_kaydi(program, kk2)
                elif k2.adres in q_govde_islev:
                    kk2 = _q_govde_kaydi(program, kk2, q_govde_islev[k2.adres])
                _isle_v1_yedekli(program, funcs[k2.adres], kk2, kr, hatalar2, ikinci=True,
                                 sayac=v1_sayac)
                isl2 += 1
            except Exception as exc:  # noqa: BLE001
                hatalar2[type(exc).__name__] = hatalar2.get(type(exc).__name__, 0) + 1
    finally:
        program.endTransaction(tx, True)
    rapor["isleme_2"] = {"sure_sn": round(time.monotonic() - t0, 3), "islenen": isl2,
                         "sayi_degisti": sayi_degisti, "hata": dict(sorted(hatalar2.items())),
                         "v1_tip_kilidi": v1_sayac.get("v1_tip_kilidi", 0)}
    if yansiz:
        # (P-a) yansız işlenen parametre konumları / boyu 1 … 8 olmadığı için tipi korunanlar (iki işleme).
        rapor["yansiz_param"] = dict(sorted(yansiz_sayac.items()))
    rapor["islevler"] = adaylar
    rapor["sure_sn"] = round(time.monotonic() - t_bas, 3)
    return rapor
