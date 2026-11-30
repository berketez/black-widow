#!/usr/bin/env python3
"""GK-AS0: tek bir ikilide Ghidra koşusu (T + İ1 ya da İ2). Ürün koduna dokunmaz.

Ürünün Ghidra'yı açış biçimi ``karadul/ghidra/headless.py``'den içe aktarılarak kullanılır
(JVM başlatma ``_ensure_pyghidra_started``, içe aktarma ``pyghidra.open_program(analyze=False)``,
otomatik analiz ``GhidraHeadless._run_auto_analysis``, işlev dökümü
``GhidraHeadless._extract_functions``). Decompile ürünle aynı çağrıdır
(``DecompInterface`` + öntanımlı ``DecompileOptions()`` + ``decompileFunction(f, 30, izleyici)``
+ ``getC()``); tek fark: ürün işlevleri iş parçacıklarına bölüp her parçaya ayrı
``DecompInterface`` açar, bu betik tek ``DecompInterface`` ile adres sırasında yürür
(eşitliği ``imza_isle_yokla.py taban`` denetler).

Kollar
------
* ``T_I1``: analiz → geçiş 1 (= T) → decompiler'ın bulduğu imzayı veritabanına işle
  (``HighFunctionDBUtil.commitParamsToDatabase(hf, True, ReturnCommitOption.COMMIT,
  SourceType.ANALYSIS)``) → geçiş 2 (= İ1).
  İşlenen işlev: thunk değil, dış (external) değil, dış yapıştırıcı blokta (``EXTERNAL``,
  ``.plt``, ``__stub_helper``) değil, imza kaynağı ``DEFAULT`` ya da ``ANALYSIS``
  (Ghidra'nın "Decompiler Parameter ID" çözümleyicisinin atladığı işlevler aynı biçimde atlanır).
  Bütün işlemler geçiş 1 BİTTİKTEN sonra tek işlemde (transaction) yapılır: geçiş 1 sıra
  bağımsızdır, T ile aynıdır.
* ``I2``: "Decompiler Parameter ID" çözümleyicisi açık (seçenekleri öntanımlı) analiz →
  tek decompile geçişi.
* ``I1b`` (ek kol; ön kayıtta yok): ``T_I1`` + geçiş 2'nin prototipleri aynı kuralla bir kez
  daha işlenir → geçiş 3. İşlenen imza ile tanımın tip farkını (önsözdeki "çelişki") ölçer.

Hiçbir hedef ikili çalıştırılmaz: yalnız Ghidra'nın durağan çözümlemesi ve decompile.

Kullanım (Ghidra kuyruğu içinden)::

    python scripts/arge/gerikurma/imza_isle_ghidra.py --ikili <yol> --kol T_I1 \
        --proje-dizini <kök>/gp/<etiket> --cikti <kök>/ham/<etiket>/T_I1.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.config import Config  # noqa: E402
from karadul.ghidra import headless as H  # noqa: E402

GHIDRA_KOLLARI = ("T_I1", "I2", "I1b")
PARAM_ID_ADI = "Decompiler Parameter ID"
YAPISTIRICI_BLOKLAR = ("EXTERNAL", ".plt", "__stub_helper")


def _uptime() -> str:
    try:
        return os.popen("/usr/bin/uptime").read().strip()
    except Exception:  # noqa: BLE001
        return "?"


def _imza_kaydi(func) -> dict:
    """Veritabanındaki imza (işlev nesnesinden)."""
    return {
        "param_n": int(func.getParameterCount()),
        "params": [str(func.getParameter(i).getDataType()) for i in range(func.getParameterCount())],
        "ret": str(func.getReturnType()),
        "imza_kaynagi": str(func.getSignatureSource()),
        "varargs": bool(func.hasVarArgs()),
    }


def _hf_kaydi(hf) -> dict:
    """Decompiler'ın bulduğu imza (HighFunction prototipi)."""
    proto = hf.getFunctionPrototype()
    n = int(proto.getNumParams())
    tipler = []
    for i in range(n):
        p = proto.getParam(i)
        tipler.append(str(p.getDataType()) if p is not None else "?")
    return {
        "param_n": n,
        "params": tipler,
        "ret": str(proto.getReturnType()),
        "varargs": bool(proto.isVarArg()),
    }


def _decompile_gecisi(program, func_timeout: int, hf_sakla: bool) -> tuple[dict, dict, float]:
    """Ürünle aynı çağrı: öntanımlı DecompileOptions, işlev başına süre ``func_timeout``."""
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor

    decomp = DecompInterface()
    decomp.setOptions(DecompileOptions())
    decomp.openProgram(program)
    monitor = ConsoleTaskMonitor()
    kayit: dict = {}
    hfler: dict = {}
    t0 = time.monotonic()
    try:
        it = program.getFunctionManager().getFunctions(True)
        while it.hasNext():
            f = it.next()
            adres = str(f.getEntryPoint())
            k = {"ad": str(f.getName()), "thunk": bool(f.isThunk()), "dis": bool(f.isExternal())}
            try:
                r = decomp.decompileFunction(f, func_timeout, monitor)
                df = r.getDecompiledFunction() if r else None
                c = df.getC() if df else None
                if c:
                    k["c"] = str(c)
                    hf = r.getHighFunction()
                    if hf is not None:
                        k["hf"] = _hf_kaydi(hf)
                        if hf_sakla:
                            hfler[adres] = hf
                else:
                    k["hata"] = str(r.getErrorMessage()) if r else "None result"
            except Exception as exc:  # noqa: BLE001
                k["hata"] = "%s: %s" % (type(exc).__name__, exc)
            k["db"] = _imza_kaydi(f)
            kayit[adres] = k
    finally:
        decomp.dispose()
    return kayit, hfler, round(time.monotonic() - t0, 3)


def _islenir_mi(program, f) -> tuple[bool, str]:
    from ghidra.program.model.symbol import SourceType

    if f.isThunk():
        return False, "thunk"
    if f.isExternal():
        return False, "dis"
    blok = program.getMemory().getBlock(f.getEntryPoint())
    if blok is not None and str(blok.getName()) in YAPISTIRICI_BLOKLAR:
        return False, "yapistirici_blok"
    kaynak = f.getSignatureSource()
    if kaynak not in (SourceType.DEFAULT, SourceType.ANALYSIS):
        return False, "imza_kaynagi_" + str(kaynak)
    return True, "islenir"


def _imzalari_isle(program, hfler: dict) -> dict:
    from ghidra.program.model.pcode import HighFunctionDBUtil
    from ghidra.program.model.symbol import SourceType

    secenek = HighFunctionDBUtil.ReturnCommitOption.COMMIT
    fm = program.getFunctionManager()
    sayim: dict[str, int] = {}
    hatalar: dict[str, str] = {}
    islenen: list[str] = []
    t0 = time.monotonic()
    tx = program.startTransaction("GK-AS0: imza isle")
    try:
        for adres in sorted(hfler):
            hf = hfler[adres]
            f = hf.getFunction()
            ok, neden = _islenir_mi(program, f)
            sayim[neden] = sayim.get(neden, 0) + 1
            if not ok:
                continue
            try:
                HighFunctionDBUtil.commitParamsToDatabase(hf, True, secenek, SourceType.ANALYSIS)
                islenen.append(adres)
            except Exception as exc:  # noqa: BLE001
                hatalar[adres] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        program.endTransaction(tx, True)
    _ = fm
    return {"sayim": sayim, "islenen": islenen, "hatalar": hatalar,
            "sure_sn": round(time.monotonic() - t0, 3), "donus_secenegi": "COMMIT",
            "veri_tipleri": True, "kaynak": "ANALYSIS"}


def _param_id_ac(program) -> dict:
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.program.model.listing import Program

    opts = program.getOptions(Program.ANALYSIS_PROPERTIES)
    var = bool(opts.contains(PARAM_ID_ADI))
    once = bool(opts.getBoolean(PARAM_ID_ADI, False)) if var else None
    tx = program.startTransaction("GK-AS0: Decompiler Parameter ID ac")
    try:
        if var:
            opts.setBoolean(PARAM_ID_ADI, True)
    finally:
        program.endTransaction(tx, True)
    AutoAnalysisManager.getAnalysisManager(program).initializeOptions()
    sonra = bool(opts.getBoolean(PARAM_ID_ADI, False)) if var else None
    return {"secenek_var": var, "once": once, "sonra": sonra}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ikili", required=True, type=Path)
    ap.add_argument("--kol", required=True, choices=GHIDRA_KOLLARI)
    ap.add_argument("--proje-dizini", required=True, type=Path)
    ap.add_argument("--cikti", required=True, type=Path)
    args = ap.parse_args()

    import pyghidra

    config = Config()
    gh = H.GhidraHeadless(config)
    ghidra_install = Path(gh.analyze_headless).parent.parent
    ikili = args.ikili.resolve()
    sha = hashlib.sha256(ikili.read_bytes()).hexdigest()
    args.proje_dizini.mkdir(parents=True, exist_ok=True)
    args.cikti.parent.mkdir(parents=True, exist_ok=True)
    sonuc: dict = {
        "kol": args.kol, "ikili": str(ikili), "sha256": sha,
        "ghidra": str(ghidra_install),
        "ayarlar": {
            "timeouts.ghidra": int(config.timeouts.ghidra),
            "max_decompile_timeout_per_func": int(config.binary_reconstruction.max_decompile_timeout_per_func),
            "ghidra_max_heap_mb": config.analysis.ghidra_max_heap_mb,
            "ghidra_disabled_analyzers": list(config.analysis.ghidra_disabled_analyzers or []),
            "ghidra_data_type_archives": list(config.binary_reconstruction.ghidra_data_type_archives or []),
            "cozumleyici_takilma_sn": config.analysis.cozumleyici_takilma_sn,
            "bekci_aralik_sn": config.analysis.bekci_aralik_sn,
        },
        "uptime_basta": _uptime(),
    }
    sureler: dict = {}
    t = time.monotonic()
    H._ensure_pyghidra_started(ghidra_install, heap_mb=config.analysis.ghidra_max_heap_mb)
    sureler["jvm"] = round(time.monotonic() - t, 3)
    func_timeout = max(1, int(config.binary_reconstruction.max_decompile_timeout_per_func))
    t = time.monotonic()
    with pyghidra.open_program(
        binary_path=str(ikili), project_location=str(args.proje_dizini),
        project_name="gkas0_" + args.kol.lower(), analyze=False,
    ) as flat_api:
        sureler["ice_aktarma"] = round(time.monotonic() - t, 3)
        program = flat_api.getCurrentProgram()
        if args.kol == "I2":
            sonuc["param_id"] = _param_id_ac(program)
        t = time.monotonic()
        analiz = gh._run_auto_analysis(program, int(config.timeouts.ghidra))
        sureler["analiz"] = round(time.monotonic() - t, 3)
        sonuc["analiz"] = analiz
        if config.binary_reconstruction.ghidra_data_type_archives:
            raise SystemExit("GDT ayarı dolu: ürünle aynı açılış için betiğe eklenmeli")
        sonuc["islevler_1"] = gh._extract_functions(program)
        isleyen = args.kol in ("T_I1", "I1b")
        g1, hfler, s1 = _decompile_gecisi(program, func_timeout, hf_sakla=isleyen)
        sureler["decompile_1"] = s1
        sonuc["gecis_1"] = g1
        if isleyen:
            isle = _imzalari_isle(program, hfler)
            sureler["isle"] = isle["sure_sn"]
            sonuc["isle"] = isle
            hfler.clear()
            sonuc["islevler_2"] = gh._extract_functions(program)
            g2, hfler, s2 = _decompile_gecisi(program, func_timeout, hf_sakla=(args.kol == "I1b"))
            sureler["decompile_2"] = s2
            sonuc["gecis_2"] = g2
        if args.kol == "I1b":
            # Ek kol (ön kayıtta yok): geçiş 2'nin prototipleri bir kez daha işlenir, geçiş 3.
            isle2 = _imzalari_isle(program, hfler)
            sureler["isle_2"] = isle2["sure_sn"]
            sonuc["isle_2"] = isle2
            hfler.clear()
            sonuc["islevler_3"] = gh._extract_functions(program)
            g3, _, s3 = _decompile_gecisi(program, func_timeout, hf_sakla=False)
            sureler["decompile_3"] = s3
            sonuc["gecis_3"] = g3
        # Proje kaydedilmeden kapanır (pyghidra open_program çıkışı kaydeder; yoklama yalnız
        # çıktıyı kullanır).
    sonuc["sureler"] = sureler
    sonuc["uptime_sonda"] = _uptime()
    args.cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=0), encoding="utf-8")
    print("tamam", args.kol, ikili.name, sureler, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
