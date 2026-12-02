#!/usr/bin/env python3
"""GK-VA1: değişken argümanlı işlevlerin tanınması ve çağrı yeri ölçümü. Ürün koduna dokunmaz.

Alt komutlar
------------
* ``tanima`` (Ghidra'sız): S8 tabanındaki ürün işlev dökümü (``static/ghidra_functions.json``) +
  ham ikili → her işlevin makine kodu ``karadul.ghidra.degisken_arguman.tani``'ya verilir.
  Debian ikililerinde gerçek zemin ``dbgsym`` (``DW_TAG_unspecified_parameters``); kesinlik /
  kapsama Wilson alt sınırıyla. mac ikilisinde zemin yok: yalnız sayım ve çağrı yeri kanıtı.
* ``cagri_yeri`` (Ghidra kuyruğu içinden; ``ghidra_kuyruk.sh GKVA1 <etiket> …``): tek ikili içe
  aktarılır ve ürünün düzeniyle çözümlenir; tanınan işlevlerin imzası değişken argümanlı işlenir;
  çağrı yerlerindeki argüman sayısı önce → sonra, özgün ikilide kurulan sayıya karşı ölçülür
  (Apple: adlandırılmış + giden yuva sayısı). İsteğe bağlı ``--gecersiz-kilma``: çağrı yerine özel
  imza (seçenek a) kesin kanıtlı çağrı yerlerinde denenir.

Hiçbir hedef ikili çalıştırılmaz. Çıktıda üçüncü taraf adı yoktur (yalnız adres ve sayı).

Kullanım::

    python scripts/arge/gerikurma/degisken_arguman_olc.py tanima --cikti <kök>/ozet/tanima.json
    ~/karadul_olcum/ghidra_kuyruk.sh GKVA1 cy:mac python scripts/arge/gerikurma/degisken_arguman_olc.py \
        cagri_yeri --anahtar mac/tmux --proje-dizini <kök>/gp/mac --cikti <kök>/ozet/cagri_yeri_mac.json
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
for _yol in (DEPO, DEPO / "scripts" / "measurement"):
    if str(_yol) not in sys.path:
        sys.path.insert(0, str(_yol))

from karadul.ghidra import degisken_arguman as VA  # noqa: E402

DALGA1 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23"
#: Öntanımlı S8 ürün tabanı (salt okunur girdi; bayrak kapalı, bugünkü main'in ürünü).
S8_TABAN = DALGA1 / "ANA" / "s8_taban_9f346e41"
#: Debian ikililerinin dbgsym eşlemesi (GK-AS1'in ölçtüğü; salt okunur girdi).
DBGSYM_ESLEME = DALGA1 / "GKAS1" / "ozet" / "dbgsym_esleme.json"
S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")
#: Ghidra'nın PIE ELF'i yüklediği taban (ürün dökümündeki adres − bu = dosyadaki sanal adres).
ELF_GHIDRA_TABANI = 0x100000
#: A-13 / A-14: bir kanalın öntanımda iş görmesi için Wilson %95 alt sınırı ve en az program sayısı.
A13_WILSON_ALT_ESIK = 0.909
A13_EN_AZ_PROGRAM = 3
SEMA = "karadul-degisken-arguman-olcum/1"


def _uptime() -> str:
    try:
        return os.popen("/usr/bin/uptime").read().strip()
    except Exception:  # noqa: BLE001
        return "?"


def _yaz(yol: Path, veri: dict) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")


def _sha(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def girdi_bul(taban: Path, anahtar: str) -> tuple[Path, Path]:
    """(ham ikili, ürünün işlev dökümü) — S8 tabanının çalışma alanından."""
    kok = taban / anahtar / "ws" / "workspaces"
    hamlar = sorted(kok.glob("*/*/raw"))
    if len(hamlar) != 1:
        raise SystemExit(f"{kok}: {len(hamlar)} raw dizini (tam olarak bir tane olmalı)")
    dosyalar = sorted(p for p in hamlar[0].iterdir() if p.is_file() and p.name != "target_info.json")
    if len(dosyalar) != 1:
        raise SystemExit(f"{hamlar[0]}: {len(dosyalar)} girdi dosyası")
    return dosyalar[0], hamlar[0].parent / "static" / "ghidra_functions.json"


def islev_kodlari(ham: Path, dokum: Path) -> tuple[str, dict[int, bytes], dict[str, int]]:
    """ABI ve thunk / dış olmayan her işlevin makine kodu (ürün dökümündeki adres → bayt)."""
    import lief

    ikili = lief.parse(str(ham))
    elf = isinstance(ikili, lief.ELF.Binary)
    abi = VA.ABI_AAPCS64 if elf else VA.ABI_APPLE
    kayma = ELF_GHIDRA_TABANI if elf else 0
    islevler = json.loads(dokum.read_text(encoding="utf-8"))["functions"]
    kodlar: dict[int, bytes] = {}
    sayac = {"islev": len(islevler), "thunk_dis": 0, "kod_yok": 0}
    for f in islevler:
        if f.get("is_thunk") or f.get("is_external"):
            sayac["thunk_dis"] += 1
            continue
        adres = int(f["address"], 16)
        boy = min(int(f.get("size") or 0), VA.EN_FAZLA_KOMUT * 4)
        if boy < 4:
            sayac["kod_yok"] += 1
            continue
        try:
            kod = bytes(ikili.get_content_from_virtual_address(adres - kayma, boy))
        except Exception:  # noqa: BLE001
            kod = b""
        if len(kod) < 4:
            sayac["kod_yok"] += 1
            continue
        kodlar[adres] = kod
    return abi, kodlar, sayac


def dwarf_zemini(debug: Path) -> dict[int, dict]:
    """dbgsym → ``low_pc`` (dosya sanal adresi) → {degisken, adli}. Yalnız sayılar."""
    from elftools.elf.elffile import ELFFile

    zemin: dict[int, dict] = {}
    with open(debug, "rb") as f:
        dw = ELFFile(f).get_dwarf_info(follow_links=False)
        for cu in dw.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in die.attributes:
                    continue
                cocuklar = list(die.iter_children())
                zemin[int(die.attributes["DW_AT_low_pc"].value)] = {
                    "degisken": any(c.tag == "DW_TAG_unspecified_parameters" for c in cocuklar),
                    "adli": sum(1 for c in cocuklar if c.tag == "DW_TAG_formal_parameter"),
                }
    return zemin


def _oran(k: int, n: int) -> dict:
    from alt_kanal import wilson

    alt, ust = wilson(k, n)
    return {"k": k, "n": n, "nokta": round(k / n, 4) if n else None,
            "wilson_alt": round(alt, 4) if n else None, "wilson_ust": round(ust, 4) if n else None}


def tanima_olc(taban: Path, anahtar: str, esleme: dict) -> dict:
    ham, dokum = girdi_bul(taban, anahtar)
    abi, kodlar, sayac = islev_kodlari(ham, dokum)
    t0 = time.monotonic()
    tanilar = {a: VA.tani(k, a, abi) for a, k in sorted(kodlar.items())}
    r: dict = {"anahtar": anahtar, "abi": abi, "sha256": _sha(ham), "sayac": sayac,
               "tani_sn": round(time.monotonic() - t0, 2),
               "taninan": sum(1 for t in tanilar.values() if t.degisken),
               "aday": sum(1 for t in tanilar.values() if t.aday),
               "izlenemedi": sum(1 for t in tanilar.values() if t.izlenemedi),
               "cfa_kacti": sum(1 for t in tanilar.values() if t.cfa_kacti),
               "taninan_adresler": ["%x" % a for a, t in tanilar.items() if t.degisken]}
    if abi == VA.ABI_APPLE:
        # Zemin yok: çağrı yeri kanıtı (seçenek c) tanınan işlevlere yapılan çağrılarda sayılır.
        hedefler = {a for a, t in tanilar.items() if t.degisken}
        cy = {"cagri": 0, "kesin": 0, "belirsiz": 0, "yuva_dagilimi": {}}
        for a, k in sorted(kodlar.items()):
            for c in VA.cagri_yerleri(k, a):
                if c.hedef not in hedefler:
                    continue
                cy["cagri"] += 1
                cy["kesin" if c.kesin else "belirsiz"] += 1
                anahtar_n = str(c.yuva_n)
                cy["yuva_dagilimi"][anahtar_n] = cy["yuva_dagilimi"].get(anahtar_n, 0) + 1
        r["cagri_yeri_kaniti"] = cy
        r["yigin_adli_dagilimi"] = {}
        for t in tanilar.values():
            if t.degisken:
                s = str(t.yigin_adli)
                r["yigin_adli_dagilimi"][s] = r["yigin_adli_dagilimi"].get(s, 0) + 1
        return r
    zemin = dwarf_zemini(Path(esleme[anahtar]["debug"]))
    dp = yp = yn = dn = 0
    k_dogru = k_yanlis = 0
    yp_adres, yn_adres, aday_dp, aday_yp = [], [], 0, 0
    ek = {"ust_bitisik": 0, "cfa_kacti": 0, "vr_adsiz": 0, "vr_baska": 0}
    zeminsiz = 0
    for a, t in tanilar.items():
        z = zemin.get(a - ELF_GHIDRA_TABANI)
        if z is None:
            zeminsiz += 1
            continue
        if t.aday:
            aday_dp += z["degisken"]
            aday_yp += not z["degisken"]
        if t.degisken and z["degisken"]:
            dp += 1
            k_dogru += t.adli_gp == z["adli"]
            k_yanlis += t.adli_gp != z["adli"]
            ek["ust_bitisik"] += t.ust_bitisik
            ek["cfa_kacti"] += t.cfa_kacti
            ek["vr_adsiz"] += t.vr_offs == VA.VR_OFFS_ADSIZ
            ek["vr_baska"] += t.vr_offs not in (None, VA.VR_OFFS_ADSIZ)
        elif t.degisken:
            yp += 1
            yp_adres.append("%x" % a)
        elif z["degisken"]:
            yn += 1
            yn_adres.append({"adres": "%x" % a, "aday": t.aday, "cfa_kacti": t.cfa_kacti,
                             "kanit": list(t.kanit), "adli_zemin": z["adli"]})
        else:
            dn += 1
    r.update({"zemin_islev": len(zemin), "zeminsiz_islev": zeminsiz,
              "zeminde_degisken": dp + yn, "dp": dp, "yp": yp, "yn": yn, "dn": dn,
              "kesinlik": _oran(dp, dp + yp), "kapsama": _oran(dp, dp + yn),
              "adli_sayi": {"dogru": k_dogru, "yanlis": k_yanlis},
              "aday_yalniz_L1": {"zeminde_degisken": aday_dp, "zeminde_degil": aday_yp},
              "ek_kanit_dp": ek, "yp_adresler": yp_adres, "yn": yn_adres and yn_adres,
              "yn_kayitlar": yn_adres})
    r.pop("yn_kayitlar")
    r["yn_kayitlar"] = yn_adres
    r["yn"] = yn
    return r


def komut_tanima(args: argparse.Namespace) -> int:
    esleme = json.loads(DBGSYM_ESLEME.read_text(encoding="utf-8"))
    taban = Path(args.s8_taban)
    sonuc: dict = {"sema": SEMA, "olcum": "tanima", "s8_taban": str(taban),
                   "uptime_basta": _uptime(), "en_fazla_komut": VA.EN_FAZLA_KOMUT,
                   "esik": {"wilson_alt": A13_WILSON_ALT_ESIK, "en_az_program": A13_EN_AZ_PROGRAM},
                   "ikili": {}}
    for anahtar in (args.yalniz or S8):
        r = tanima_olc(taban, anahtar, esleme)
        sonuc["ikili"][anahtar] = r
        print(anahtar, json.dumps({k: v for k, v in r.items()
                                   if k not in ("taninan_adresler", "yn_kayitlar")},
                                  ensure_ascii=False), flush=True)
    deb = [r for a, r in sonuc["ikili"].items() if r["abi"] == VA.ABI_AAPCS64]
    if deb:
        dp = sum(r["dp"] for r in deb)
        yp = sum(r["yp"] for r in deb)
        yn = sum(r["yn"] for r in deb)
        kesinlik = _oran(dp, dp + yp)
        birlesik = {"dp": dp, "yp": yp, "yn": yn, "kesinlik": kesinlik, "kapsama": _oran(dp, dp + yn),
                    "dogru_kabullu_program": sum(1 for r in deb if r["dp"] > 0),
                    "adli_sayi": {"dogru": sum(r["adli_sayi"]["dogru"] for r in deb),
                                  "yanlis": sum(r["adli_sayi"]["yanlis"] for r in deb)}}
        birlesik["esik_tuttu"] = bool(
            kesinlik["wilson_alt"] is not None and kesinlik["wilson_alt"] >= A13_WILSON_ALT_ESIK
            and birlesik["dogru_kabullu_program"] >= A13_EN_AZ_PROGRAM)
        sonuc["debian_birlesik"] = birlesik
        print("debian_birlesik", json.dumps(birlesik, ensure_ascii=False), flush=True)
    sonuc["uptime_sonda"] = _uptime()
    _yaz(Path(args.cikti), sonuc)
    return 0


# ---------------------------------------------------------------------------
# cagri_yeri (Ghidra): imza değişken argümanlı işlenince çağrı yerinde argümanlar geliyor mu (VA2)
# ---------------------------------------------------------------------------
def _decomp_ac(program):
    from ghidra.app.decompiler import DecompInterface, DecompileOptions

    d = DecompInterface()
    d.setOptions(DecompileOptions())
    d.openProgram(program)
    return d


def _arg_yeri(v) -> str:
    """Çağrı argümanının depolama sınıfı (yüksek P-code varnode'undan)."""
    if v is None:
        return "yok"
    if v.isConstant():
        return "sabit"
    if v.isRegister():
        return "yazmac"
    try:
        if v.getAddress().isStackAddress():
            return "yigin"
    except Exception:  # noqa: BLE001
        pass
    return "gecici" if v.isUnique() else "diger"


def _cagri_kayitlari(hf, hedefler: set[str]) -> list[dict]:
    from ghidra.program.model.pcode import PcodeOp

    kayitlar = []
    it = hf.getPcodeOps()
    while it.hasNext():
        op = it.next()
        if op.getOpcode() != PcodeOp.CALL:
            continue
        h = op.getInput(0)
        if h is None or not h.isAddress() or str(h.getAddress()) not in hedefler:
            continue
        kayitlar.append({"yer": str(op.getSeqnum().getTarget()), "hedef": str(h.getAddress()),
                         "arg_n": int(op.getNumInputs()) - 1,
                         "yerler": [_arg_yeri(op.getInput(j)) for j in range(1, op.getNumInputs())]})
    return kayitlar


def _gecis(program, islevler: dict, hedefler: set[str], sure: int, c_sakla: set[str],
           c_dizini: Path | None, etiket: str) -> dict[str, dict]:
    """Verilen işlevleri decompile eder; hedeflere yapılan çağrıların kaydı (çağrı adresi → kayıt)."""
    from ghidra.util.task import ConsoleTaskMonitor

    decomp = _decomp_ac(program)
    monitor = ConsoleTaskMonitor()
    sonuc: dict[str, dict] = {}
    try:
        for adres in sorted(islevler):
            r = decomp.decompileFunction(islevler[adres], sure, monitor)
            hf = r.getHighFunction() if r is not None else None
            if hf is None:
                continue
            for k in _cagri_kayitlari(hf, hedefler):
                k["cagiran"] = adres
                sonuc[k["yer"]] = k
            if adres in c_sakla and c_dizini is not None:
                df = r.getDecompiledFunction()
                if df is not None:
                    c_dizini.mkdir(parents=True, exist_ok=True)
                    (c_dizini / f"{adres}.{etiket}.c").write_text(str(df.getC()), encoding="utf-8")
    finally:
        decomp.dispose()
    return sonuc


def _kod(program, func, en_fazla: int) -> bytes:
    """İşlevin giriş adresini içeren aralığın baytları (en çok ``en_fazla``)."""
    giris = func.getEntryPoint()
    aralik = func.getBody().getRangeContaining(giris)
    if aralik is None:
        return b""
    n = int(min(aralik.getMaxAddress().subtract(giris) + 1, en_fazla))
    import jpype

    tampon = jpype.JArray(jpype.JByte)(n)
    try:
        okunan = program.getMemory().getBytes(giris, tampon)
    except Exception:  # noqa: BLE001
        return b""
    return bytes((int(b) & 0xFF) for b in tampon[:int(okunan)])


def _imzayi_degisken_isle(program, decomp, monitor, func, tani, sure: int) -> dict:
    """Tanınan işlevin imzasını değişken argümanlı işler (yalnız ölçüm; ürün geçişi değil)."""
    from ghidra.program.model.listing import Function
    from ghidra.program.model.pcode import HighFunctionDBUtil
    from ghidra.program.model.symbol import SourceType
    from java.util import ArrayList

    r = decomp.decompileFunction(func, sure, monitor)
    hf = r.getHighFunction() if r is not None else None
    if hf is None:
        return {"durum": "decompile_yok"}
    HighFunctionDBUtil.commitParamsToDatabase(
        hf, True, HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS)
    d = int(func.getParameterCount())
    kayit = {"durum": "islendi", "gecis_1_param": d, "adli": d}
    if tani.abi == VA.ABI_AAPCS64:
        k = int(tani.adli_gp)
        params = list(func.getParameters())
        uygun = d >= k and all(
            p.isRegisterVariable()
            and str(p.getRegister().getBaseRegister().getName()) == "x%d" % i
            for i, p in enumerate(params[:k]))
        if not uygun:
            return {"durum": "adli_depolama_uymuyor", "gecis_1_param": d, "adli": k}
        liste = ArrayList()
        for p in params[:k]:
            liste.add(p)
        func.updateFunction(func.getCallingConventionName(), func.getReturn(), liste,
                            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, True,
                            SourceType.ANALYSIS)
        kayit["adli"] = k
    func.setVarArgs(True)
    return kayit


def _gecersiz_kil(program, cagiran, yer: str, cagrilan, adli: int, ek: int, degisken: bool) -> None:
    """Seçenek a: çağrı yerine özel imza (adlandırılmış + ``ek`` adet ``undefined8``)."""
    from ghidra.program.model.data import (
        FunctionDefinitionDataType, ParameterDefinitionImpl, Undefined,
    )
    from ghidra.program.model.pcode import HighFunctionDBUtil
    import jpype
    from ghidra.program.model.data import ParameterDefinition

    imza = FunctionDefinitionDataType(cagrilan, False)
    eski = list(imza.getArguments())[:adli]
    tip = Undefined.getUndefinedDataType(VA.YUVA)
    yeni = eski + [ParameterDefinitionImpl("va_%d" % (i + 1), tip, None) for i in range(ek)]
    imza.setArguments(jpype.JArray(ParameterDefinition)(yeni))
    imza.setVarArgs(bool(degisken))
    adres = program.getAddressFactory().getAddress(yer)
    HighFunctionDBUtil.writeOverride(cagiran, adres, imza)


def _karsilastir(kayitlar: dict[str, dict], beklenen: dict[str, dict]) -> dict:
    """Çağrı yerinde argüman sayısı ↔ özgünde kurulan (yalnız kesin kanıtlı çağrı yerleri)."""
    s = {"cagri": len(kayitlar), "kesin_kanitli": 0, "esit": 0, "eksik": 0, "fazla": 0,
         "ek_hepsi_yiginda": 0, "ek_var": 0}
    for yer, k in kayitlar.items():
        b = beklenen.get(yer)
        if b is None or not b["kesin"]:
            continue
        s["kesin_kanitli"] += 1
        fark = k["arg_n"] - b["beklenen"]
        s["esit" if fark == 0 else ("eksik" if fark < 0 else "fazla")] += 1
        ekler = k["yerler"][b["adli"]:]
        if ekler:
            s["ek_var"] += 1
            s["ek_hepsi_yiginda"] += all(y == "yigin" for y in ekler)
    return s


def komut_cagri_yeri(args: argparse.Namespace) -> int:
    import pyghidra

    from karadul.config import Config
    from karadul.ghidra import headless as H

    taban = Path(args.s8_taban)
    ham, _ = girdi_bul(taban, args.anahtar)
    config = Config()
    gh = H.GhidraHeadless(config)
    ghidra_install = Path(gh.analyze_headless).parent.parent
    cikti = Path(args.cikti)
    c_dizini = cikti.parent / (cikti.stem + "_c")
    proje = Path(args.proje_dizini)
    proje.mkdir(parents=True, exist_ok=True)
    sure = max(1, int(config.binary_reconstruction.max_decompile_timeout_per_func))
    sonuc: dict = {"sema": SEMA, "olcum": "cagri_yeri", "anahtar": args.anahtar, "sha256": _sha(ham),
                   "ghidra": str(ghidra_install), "uptime_basta": _uptime(),
                   "gecersiz_kilma": bool(args.gecersiz_kilma)}
    sureler: dict = {}
    t = time.monotonic()
    H._ensure_pyghidra_started(ghidra_install, heap_mb=config.analysis.ghidra_max_heap_mb)
    with pyghidra.open_program(binary_path=str(ham), project_location=str(proje),
                               project_name="gkva1", analyze=False) as flat_api:
        program = flat_api.getCurrentProgram()
        sonuc["analiz"] = gh._run_auto_analysis(program, int(config.timeouts.ghidra))
        sureler["ac_analiz"] = round(time.monotonic() - t, 1)
        sonuc["derleyici_tanimi"] = str(program.getCompilerSpec().getCompilerSpecID())
        bicim = str(program.getExecutableFormat())
        abi = VA.ABI_APPLE if "Mach-O" in bicim else VA.ABI_AAPCS64
        sonuc["abi"] = abi
        # 1. Tanıma (ürün koşusundaki gibi Ghidra'nın işlev sınırlarıyla).
        fm = program.getFunctionManager()
        islevler: dict[str, object] = {}
        kodlar: dict[str, bytes] = {}
        tanilar: dict[str, VA.Tani] = {}
        it = fm.getFunctions(True)
        while it.hasNext():
            f = it.next()
            if f.isThunk() or f.isExternal():
                continue
            adres = str(f.getEntryPoint())
            islevler[adres] = f
            kod = _kod(program, f, VA.EN_FAZLA_KOMUT * 4)
            if len(kod) < 4:
                continue
            kodlar[adres] = kod
            tn = VA.tani(kod, int(f.getEntryPoint().getOffset()), abi)
            if tn.degisken:
                tanilar[adres] = tn
        hedefler = set(tanilar)
        sonuc["taninan"] = len(hedefler)
        sonuc["taninan_adresler"] = sorted(hedefler)
        # 2. Çağıranlar (tanınan işlevlere çağrı başvurusu olan işlevler).
        rm = program.getReferenceManager()
        cagiranlar: dict[str, object] = {}
        for adres in sorted(hedefler):
            rit = rm.getReferencesTo(islevler[adres].getEntryPoint())
            while rit.hasNext():
                ref = rit.next()
                if not ref.getReferenceType().isCall():
                    continue
                cf = fm.getFunctionContaining(ref.getFromAddress())
                if cf is not None and not cf.isThunk():
                    cagiranlar[str(cf.getEntryPoint())] = cf
        sonuc["cagiran_islev"] = len(cagiranlar)
        c_sakla = set(args.c_sakla or [])
        # 3. Önce.
        t = time.monotonic()
        once = _gecis(program, cagiranlar, hedefler, sure, c_sakla, c_dizini, "once")
        sureler["once"] = round(time.monotonic() - t, 1)
        # 4. İmzaları değişken argümanlı işle.
        from ghidra.util.task import ConsoleTaskMonitor

        isleme: dict[str, dict] = {}
        tx = program.startTransaction("GK-VA1: degisken arguman imzasi")
        try:
            decomp = _decomp_ac(program)
            try:
                for adres in sorted(hedefler):
                    try:
                        isleme[adres] = _imzayi_degisken_isle(
                            program, decomp, ConsoleTaskMonitor(), islevler[adres], tanilar[adres],
                            sure)
                    except Exception as exc:  # noqa: BLE001
                        isleme[adres] = {"durum": "hata:" + type(exc).__name__}
            finally:
                decomp.dispose()
        finally:
            program.endTransaction(tx, True)
        sonuc["isleme"] = isleme
        islenen = {a for a, k in isleme.items() if k["durum"] == "islendi"}
        # Çağıranların "önce" yazmaç argümanı sayıları (Apple'da adlandırılmış sayının çapraz kanıtı).
        cag_sayi: dict[str, dict[str, int]] = {}
        for k in once.values():
            d = cag_sayi.setdefault(k["hedef"], {})
            d[str(k["arg_n"])] = d.get(str(k["arg_n"]), 0) + 1
        sonuc["once_cagiran_arg_dagilimi"] = cag_sayi
        # 5. Özgün ikilide kurulan sayı (Apple: adlandırılmış + giden yuva).
        beklenen: dict[str, dict] = {}
        if abi == VA.ABI_APPLE:
            for adres, f in cagiranlar.items():
                kod = kodlar.get(adres) or b""
                for c in VA.cagri_yerleri(kod, int(f.getEntryPoint().getOffset())):
                    hedef = "%x" % c.hedef if c.hedef is not None else None
                    if hedef in islenen:
                        adli = int(isleme[hedef]["adli"])
                        beklenen["%x" % c.adres] = {"beklenen": adli + c.yuva_n, "adli": adli,
                                                     "yuva_n": c.yuva_n, "kesin": c.kesin,
                                                     "hedef": hedef}
        sonuc["beklenen_cagri"] = len(beklenen)
        # 6. Sonra.
        t = time.monotonic()
        sonra = _gecis(program, cagiranlar, hedefler, sure, c_sakla, c_dizini, "sonra")
        sureler["sonra"] = round(time.monotonic() - t, 1)
        islenen_once = {y: k for y, k in once.items() if k["hedef"] in islenen}
        islenen_sonra = {y: k for y, k in sonra.items() if k["hedef"] in islenen}
        sonuc["once"] = _karsilastir(islenen_once, beklenen)
        sonuc["sonra"] = _karsilastir(islenen_sonra, beklenen)
        dag = {}
        for etiket, kayitlar in (("once", islenen_once), ("sonra", islenen_sonra)):
            d: dict[str, int] = {}
            for k in kayitlar.values():
                d[str(k["arg_n"])] = d.get(str(k["arg_n"]), 0) + 1
            dag[etiket] = dict(sorted(d.items(), key=lambda kv: int(kv[0])))
        sonuc["arg_n_dagilimi"] = dag
        # 7. Seçenek a: çağrı yerine özel imza (kesin kanıtlı, sayısı tutmayan çağrı yerleri).
        if args.gecersiz_kilma and abi == VA.ABI_APPLE:
            for degisken in (True, False):
                etiket = "gk_degisken" if degisken else "gk_sabit"
                yazilan = hata = 0
                tx = program.startTransaction("GK-VA1: cagri yeri gecersiz kilma")
                try:
                    for yer, b in sorted(beklenen.items()):
                        k = islenen_sonra.get(yer)
                        if k is None or not b["kesin"] or k["arg_n"] == b["beklenen"]:
                            continue
                        try:
                            _gecersiz_kil(program, cagiranlar[k["cagiran"]], yer,
                                          islevler[b["hedef"]], b["adli"], b["yuva_n"], degisken)
                            yazilan += 1
                        except Exception as exc:  # noqa: BLE001
                            hata += 1
                            sonuc.setdefault("gk_hata_ornegi", "%s: %s" % (type(exc).__name__, exc))
                    t = time.monotonic()
                    gk = _gecis(program, cagiranlar, hedefler, sure, c_sakla, c_dizini, etiket)
                    sureler[etiket] = round(time.monotonic() - t, 1)
                finally:
                    program.endTransaction(tx, False)   # geri al: sonraki kol temiz başlar
                r = _karsilastir({y: k for y, k in gk.items() if k["hedef"] in islenen}, beklenen)
                r.update({"yazilan": yazilan, "hata": hata})
                sonuc[etiket] = r
        sonuc["cagri_kayitlari"] = {
            y: {"once": once.get(y, {}).get("arg_n"), "sonra": sonra.get(y, {}).get("arg_n"),
                "sonra_yerler": sonra.get(y, {}).get("yerler"), **(beklenen.get(y) or {})}
            for y in sorted(set(once) | set(sonra))}
    sonuc["sureler"] = sureler
    sonuc["uptime_sonda"] = _uptime()
    _yaz(cikti, sonuc)
    print(json.dumps({k: v for k, v in sonuc.items()
                      if k not in ("cagri_kayitlari", "isleme", "taninan_adresler",
                                   "once_cagiran_arg_dagilimi", "analiz")}, ensure_ascii=False),
          flush=True)
    return 0


# ---------------------------------------------------------------------------
# aday_secili: verilen işlevlerin aday nesneleri (K2'nin girdisi; GK-DÖ1'in `aday` biçimi)
# ---------------------------------------------------------------------------
def _betik(ad: str):
    import importlib.util

    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gkva1_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


#: Tohumlu örneklem (değişken argümanlı çağrı içeren işlevlerden; K2 önce → sonra).
VA_ORNEK_TOHUMU = 20261202
VA_ORNEK_N = 100


def komut_orneklem(args: argparse.Namespace) -> int:
    """`cagri_yeri` çıktısından: tanınan işleve çağrısı olan işlevlerin tohumlu örneklemi (adresler)."""
    import bisect
    import random

    cy = json.loads(Path(args.cagri_yeri).read_text(encoding="utf-8"))
    _, dokum = girdi_bul(Path(args.s8_taban), cy["anahtar"])
    islevler = sorted((int(f["address"], 16), int(f.get("size") or 0))
                      for f in json.loads(dokum.read_text(encoding="utf-8"))["functions"]
                      if not f.get("is_thunk") and not f.get("is_external"))
    baslar = [a for a, _ in islevler]
    havuz: set[int] = set()
    for yer, k in cy["cagri_kayitlari"].items():
        if k.get("hedef") is None:      # yalnız işlenen çağrılana yapılan çağrılar
            continue
        y = int(yer, 16)
        i = bisect.bisect_right(baslar, y) - 1
        if i >= 0 and y < islevler[i][0] + islevler[i][1]:
            havuz.add(islevler[i][0])
    secilen = random.Random(args.tohum).sample(sorted(havuz), min(args.n, len(havuz)))
    _yaz(Path(args.cikti), {"sema": SEMA, "olcum": "orneklem", "anahtar": cy["anahtar"],
                            "havuz": len(havuz), "n": len(secilen), "tohum": args.tohum,
                            "adresler": ["%x" % a for a in sorted(secilen)]})
    print("havuz", len(havuz), "seçilen", len(secilen), flush=True)
    return 0


def komut_aday_secili(args: argparse.Namespace) -> int:
    """Adresi verilen işlevlerin birimlerini derler (K1 düzeyleri + K2 profili) ve K1 hükmünü yazar.

    Çıktı ``donusum_olc.py k2 --girdi``'nin okuduğu biçimdedir. Kaynak: birim K4'te geçiyorsa
    ürünün kendi dosyası, yalnız K5'te geçiyorsa K5'in gölge kaynağı; ikisinde de geçmiyorsa
    aday nesnesi yoktur (K2 hükümsüz verir; sayılır).
    """
    DO = _betik("donusum_olc")
    K2, CK = DO._k2_betigi(), DO._betik("cift_kumesi")
    UO = DO.UO
    olcum, kok = Path(args.olcum).expanduser().resolve(), Path(args.kok).expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    e = args.etiket
    c = DO.Cikti(e, Path(args.s8_taban).expanduser().resolve(), K2)
    g4 = DO._gecen(DO._kol(olcum, UO.DONUSUM_TABAN_KOLU, e))
    g5 = DO._gecen(DO._kol(olcum, "K5", e))
    adresler = {int(a, 16) for a in (args.adres or [])}
    if args.adres_dosyasi:
        adresler |= {int(a, 16) for a in json.loads(
            Path(args.adres_dosyasi).read_text(encoding="utf-8"))["adresler"]}
    secilen: list[dict] = []
    for dosya, liste in sorted(c.basliklar.items()):
        for ad, adres, boyut in liste:
            if adres not in adresler:
                continue
            kume = DO.KUME_TABAN if dosya in g4 else (DO.KUME_DONUSUMLU if dosya in g5
                                                      else "derlenmiyor")
            secilen.append({"kume": kume, "cikti": e, "dosya": dosya, "islev": ad,
                            "adres": f"{adres:x}", "boyut": boyut})
    profiller = (*K2.kk.DERLEME_PROFILLERI, "k2")
    derleme: dict[tuple[str, str], dict] = {}
    for k in secilen:
        anahtar = (k["kume"], k["dosya"])
        if anahtar in derleme or k["kume"] == "derlenmiyor":
            continue
        kaynak = ((olcum / "K5" / e.replace("/", "__") / UO.GOLGE_DIZINI / k["dosya"])
                  if k["kume"] == DO.KUME_DONUSUMLU else c.proje / k["dosya"])
        onsoz = UO._onsoz_yolu(olcum / UO.DONUSUM_TABAN_KOLU / e.replace("/", "__") / "onsoz",
                               k["dosya"])
        derleme[anahtar] = DO.birimi_derle(CK, K2, c, kok, k["kume"], k["dosya"], kaynak, onsoz,
                                           profiller)
    cozucu = K2.kk.BagliCozucu(c.ozgun, c.ad_adresi, simge_oneki=c.onek)
    komut = K2.kk.objdump_coz(c.ham, c.ozgun)
    for k in secilen:
        d = derleme.get((k["kume"], k["dosya"])) or {"nesne": {}, "hata": {"hepsi": "derlenmiyor"}}
        k["nesne_k2"] = d["nesne"].get("k2")
        k["derleme_hatasi"] = d["hata"]
        k["k1"] = DO.k1_hukmu(K2, c, cozucu, komut, d["nesne"], k["islev"], int(k["adres"], 16),
                              k["boyut"])
    bulunamayan = sorted(adresler - {int(k["adres"], 16) for k in secilen})
    _yaz(Path(args.cikti), {"sema": SEMA, "olcum": "aday_secili", "s8_taban": str(args.s8_taban),
                            "etiket": e, "bulunamayan_adres": ["%x" % a for a in bulunamayan],
                            "uptime": _uptime(), "kayitlar": secilen})
    for k in secilen:
        print(k["adres"], k["kume"], k["dosya"], "k2_nesnesi" if k["nesne_k2"] else "nesne_yok",
              k["k1"]["hukum"], flush=True)
    print("bulunamayan", ["%x" % a for a in bulunamayan], flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("aday_secili")
    s.add_argument("--s8-taban", required=True)
    s.add_argument("--olcum", required=True, help="urun_onsoz_olc.py olc'un --cikti kökü (K4 ve K5)")
    s.add_argument("--kok", required=True, help="aday nesnelerinin yazılacağı kök (kendi koşu kökün)")
    s.add_argument("--etiket", default="mac/tmux")
    s.add_argument("--adres", nargs="+")
    s.add_argument("--adres-dosyasi", help="`orneklem` çıktısı (adresler alanı)")
    s.add_argument("--cikti", required=True)
    s.set_defaults(isle=komut_aday_secili)
    o = alt.add_parser("orneklem")
    o.add_argument("--cagri-yeri", required=True, help="`cagri_yeri` çıktısı")
    o.add_argument("--s8-taban", default=str(S8_TABAN))
    o.add_argument("--n", type=int, default=VA_ORNEK_N)
    o.add_argument("--tohum", type=int, default=VA_ORNEK_TOHUMU)
    o.add_argument("--cikti", required=True)
    o.set_defaults(isle=komut_orneklem)
    t = alt.add_parser("tanima")
    t.add_argument("--s8-taban", default=str(S8_TABAN))
    t.add_argument("--yalniz", nargs="*")
    t.add_argument("--cikti", required=True)
    t.set_defaults(isle=komut_tanima)
    c = alt.add_parser("cagri_yeri")
    c.add_argument("--s8-taban", default=str(S8_TABAN))
    c.add_argument("--anahtar", required=True)
    c.add_argument("--proje-dizini", required=True)
    c.add_argument("--cikti", required=True)
    c.add_argument("--gecersiz-kilma", action="store_true")
    c.add_argument("--c-sakla", nargs="*", help="decompile metni saklanacak çağıran adresleri")
    c.set_defaults(isle=komut_cagri_yeri)
    args = ap.parse_args(argv)
    return int(args.isle(args))


if __name__ == "__main__":
    raise SystemExit(main())
