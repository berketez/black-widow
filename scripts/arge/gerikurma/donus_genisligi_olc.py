#!/usr/bin/env python3
"""S-2 ölçüm betiği: ``stack_chk_imzasi`` açıkken 16 baytlık dönüş genişlemesi.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/S2.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/S-2_on_kayit.md``. Var olan ölçüm betikleri YALNIZ içe aktarılır
(``stack_chk_olc.py``: S8 listesi, decompile okuma, dönüş tipi ↔ DWARF, ürün yeniden oynatması).

Alt komutlar:

* ``kesif --ikili <yol> --kol K|A|A2 --proje-dizini <d> --cikti <json>`` (pyghidra; Ghidra kuyruğu
  içinden): ürünün açılışı (``_ensure_pyghidra_started``, ``open_program(analyze=False)``,
  ``_run_auto_analysis``); kol A'da analizden ÖNCE S-1'in dar kapısı (``stack_chk_imzasini_uygula``),
  kol A2'de ek olarak analizden SONRA S-2'nin daraltma geçişi. Sonra bütün işlevler decompile edilir
  (öntanımlı ``DecompileOptions()``; 4 iş parçacığı) ve her işlev için dönüş tipi / boyu / deposu,
  her doğrudan çağrı için çağrının çıkış boyu ve çıkışın hangi baytlarının okunduğu (``SUBPIECE``
  ofseti; başka kullanım ``tam:<op>``) yazılır. 16 baytlık dönüşlü işlevlerde ``ret``'ten geriye
  doğru (doğrusal, en çok 16 komut) ``x1``'e son yazan komut ve aradaki çağrı yazılır.
* ``ozet --kesif <json> …``: keşif dökümlerinden hüküm 1'in (i)–(iii) sayımı.

Hiçbir hedef ikili çalıştırılmaz: yalnız Ghidra'nın durağan çözümlemesi ve decompile.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

DALGA1 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23"
#: Keşifte ``ret``'ten geriye bakılan en çok komut sayısı (doğrusal; blok sınırı izlenmez).
GERI_KOMUT = 16
IS_PARCACIGI = 4


def _uptime() -> str:
    return subprocess.run(["/usr/bin/uptime"], capture_output=True, text=True).stdout.strip()


def kunye() -> dict:
    def git(*a):
        return subprocess.run(["git", "-C", str(DEPO), *a], capture_output=True, text=True).stdout.strip()
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "git_head": git("rev-parse", "HEAD"),
            "git_temiz": git("status", "--porcelain", "--untracked-files=no") == "", "uptime": _uptime()}


# ---------------------------------------------------------------------------
# keşif (pyghidra)
# ---------------------------------------------------------------------------
def cikis_okumalari(cikis) -> list[str]:
    """CALL çıkışının kullanımları: ``"<ofset>:<boy>"`` (SUBPIECE) ya da ``"tam:<op>"``."""
    from ghidra.program.model.pcode import PcodeOp

    sonuc = []
    it = cikis.getDescendants()
    while it.hasNext():
        d = it.next()
        if d.getOpcode() == PcodeOp.SUBPIECE and d.getOutput() is not None:
            sonuc.append("%d:%d" % (int(d.getInput(1).getOffset()), int(d.getOutput().getSize())))
        else:
            sonuc.append("tam:" + str(PcodeOp.getMnemonic(d.getOpcode())))
    return sorted(sonuc)


def _x1_yazani(program, func, ret) -> dict:
    """``ret``'ten geriye doğrusal yürüyüş: ``x1``/``w1``'e son yazan komut ve aradaki çağrı."""
    listing = program.getListing()
    govde = func.getBody()
    ins = ret
    cagri_arada = False
    for i in range(GERI_KOMUT):
        ins = listing.getInstructionBefore(ins.getAddress())
        if ins is None or not govde.contains(ins.getAddress()):
            return {"bulunan": None, "geri": i + 1, "cagri_arada": cagri_arada, "neden": "govde_disi"}
        if ins.getFlowType().isCall():
            cagri_arada = True
            return {"bulunan": str(ins), "geri": i + 1, "cagri_arada": True, "neden": "cagri"}
        yazilan = set()
        for o in ins.getResultObjects():
            try:
                yazilan.add(str(o.getBaseRegister().getName()))
            except Exception:  # noqa: BLE001 — yazmaç değil
                pass
        if "x1" in yazilan:
            refs = []
            for r in ins.getReferencesFrom():
                s = program.getSymbolTable().getPrimarySymbol(r.getToAddress())
                refs.append(str(s.getName()) if s is not None else str(r.getToAddress()))
            # adrp + ldr kalıbında ldr GOT'tan okur: GOT girdisinin gösterdiği simge
            return {"bulunan": str(ins), "geri": i + 1, "cagri_arada": cagri_arada, "neden": "yazan",
                    "refs": refs}
    return {"bulunan": None, "geri": GERI_KOMUT, "cagri_arada": cagri_arada, "neden": "sinir"}


def _donus_satirlari(c: str) -> list[str]:
    return [s.strip() for s in c.splitlines() if s.strip().startswith("return")][:6]


def _ust_yari_atamalari(c: str, donus: list[str]) -> list[str]:
    """``return X;``'teki değişkenin üst yarısına (``X._8_8_``) ya da bütününe yapılan atamalar."""
    adlar = {m.group(1) for s in donus for m in [re.match(r"return\s+(\w+)\s*;", s)] if m}
    sonuc = []
    for s in c.splitlines():
        t = s.strip()
        if any(re.match(r"%s(\._8_8_|\._8_\d+_)?\s*=" % re.escape(a), t) for a in adlar):
            sonuc.append(t)
    return sonuc[:8]


def kesif_decompile(program, sure: int) -> dict:
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.util.task import ConsoleTaskMonitor

    fm = program.getFunctionManager()
    funcs = []
    it = fm.getFunctions(True)
    while it.hasNext():
        f = it.next()
        if f.isThunk() or f.isExternal():
            continue
        funcs.append(f)
    kayit: dict[str, dict] = {}

    def isle(parca):
        decomp = DecompInterface()
        decomp.setOptions(DecompileOptions())
        decomp.openProgram(program)
        mon = ConsoleTaskMonitor()
        try:
            for f in parca:
                adres = str(f.getEntryPoint())
                k = {"ad": str(f.getName()), "durum": "hata"}
                try:
                    r = decomp.decompileFunction(f, sure, mon)
                    hf = r.getHighFunction() if r is not None else None
                    if hf is None:
                        k["durum"] = "zaman_asimi" if (r is not None and r.isTimedOut()) else "hata"
                        kayit[adres] = k
                        continue
                    proto = hf.getFunctionPrototype()
                    rt = proto.getReturnType()
                    k.update({"durum": "tamam", "donus_tip": str(rt.getDisplayName()),
                              "donus_boy": int(rt.getLength()) if rt is not None else None,
                              "donus_depo": str(proto.getReturnStorage()),
                              "param_n": int(hf.getLocalSymbolMap().getNumParams())})
                    cagrilar = []
                    ops = hf.getPcodeOps()
                    while ops.hasNext():
                        op = ops.next()
                        if op.getOpcode() != PcodeOp.CALL:
                            continue
                        h = op.getInput(0)
                        if h is None or not h.isAddress():
                            continue
                        c = op.getOutput()
                        cagrilar.append([str(h.getAddress()), int(c.getSize()) if c is not None else 0,
                                         cikis_okumalari(c) if c is not None else []])
                    k["cagrilar"] = cagrilar
                    if k["donus_boy"] == 16:
                        dc = r.getDecompiledFunction()
                        cc = str(dc.getC()) if dc is not None else ""
                        k["imza"] = str(dc.getSignature()) if dc is not None else None
                        k["return"] = _donus_satirlari(cc)
                        k["ust_atama"] = _ust_yari_atamalari(cc, k["return"])
                        k["guard_returnde"] = any("stack_chk_guard" in s for s in k["return"])
                        rets = []
                        for ins in program.getListing().getInstructions(f.getBody(), True):
                            if str(ins.getMnemonicString()).lower() == "ret":
                                rets.append(_x1_yazani(program, f, ins))
                        k["ret_x1"] = rets
                except Exception as exc:  # noqa: BLE001
                    k["durum"] = "hata"
                    k["hata"] = "%s: %s" % (type(exc).__name__, exc)
                kayit[adres] = k
        finally:
            decomp.dispose()

    t0 = time.monotonic()
    boy = max(1, len(funcs) // IS_PARCACIGI + 1)
    with ThreadPoolExecutor(max_workers=IS_PARCACIGI) as h:
        for g in [h.submit(isle, funcs[i:i + boy]) for i in range(0, len(funcs), boy)]:
            g.result()
    return {"islev": len(funcs), "sure_sn": round(time.monotonic() - t0, 2),
            "kayit": dict(sorted(kayit.items()))}


def komut_kesif(args) -> int:
    import pyghidra
    from karadul.config import Config
    from karadul.ghidra import headless as H
    from karadul.ghidra import imza_isleme

    config = Config()
    gh = H.GhidraHeadless(config)
    ghidra_install = Path(gh.analyze_headless).parent.parent
    ikili = args.ikili.resolve()
    args.proje_dizini.mkdir(parents=True, exist_ok=True)
    args.cikti.parent.mkdir(parents=True, exist_ok=True)
    sonuc: dict = {"kunye": kunye(), "kol": args.kol, "ikili": str(ikili),
                   "sha256": hashlib.sha256(ikili.read_bytes()).hexdigest(),
                   "imza_isleme_py": imza_isleme.__file__}
    H._ensure_pyghidra_started(ghidra_install, heap_mb=config.analysis.ghidra_max_heap_mb)
    sure = max(1, int(config.binary_reconstruction.max_decompile_timeout_per_func))
    with pyghidra.open_program(binary_path=str(ikili), project_location=str(args.proje_dizini),
                               project_name="s2_" + args.kol.lower(), analyze=False) as flat_api:
        program = flat_api.getCurrentProgram()
        if args.kol in ("A", "A2"):
            sonuc["kapi"] = imza_isleme.stack_chk_imzasini_uygula(program, ghidra_install)
        sonuc["analiz"] = gh._run_auto_analysis(program, int(config.timeouts.ghidra))
        if args.kol == "A2":
            sonuc["daraltma"] = imza_isleme.donus_daraltma_gecisi(program, config)
        sonuc["decompile"] = kesif_decompile(program, sure)
    sonuc["uptime_sonda"] = _uptime()
    args.cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=0), encoding="utf-8")
    print("tamam", args.kol, ikili.name, sonuc["decompile"]["sure_sn"], flush=True)
    return 0


# ---------------------------------------------------------------------------
# keşif özeti (hüküm 1)
# ---------------------------------------------------------------------------
def okuma_genisligi(okumalar: list[str], cikis_boy: int = 16) -> tuple[int, bool]:
    """(okunan en yüksek bayt sınırı, 8. baytın ötesi okundu mu). ``tam:`` → çıkışın bütünü."""
    ust = 0
    ust_yari = False
    for o in okumalar:
        if o.startswith("tam:"):
            ust = max(ust, cikis_boy)
            ust_yari = ust_yari or cikis_boy > 8
            continue
        ofs, boy = (int(x) for x in o.split(":"))
        ust = max(ust, ofs + boy)
        if ofs + boy > 8:
            ust_yari = True
    return ust, ust_yari


def kesif_ozeti(veri: dict) -> dict:
    kayit = veri["decompile"]["kayit"]
    cagiranlar: dict[str, list] = collections.defaultdict(list)
    for adres, k in kayit.items():
        for hedef, boy, okuma in k.get("cagrilar", []):
            cagiranlar[hedef].append((adres, boy, okuma))
    adaylar = {a: k for a, k in kayit.items() if k.get("donus_boy") == 16}
    ozet = collections.Counter()
    depo = collections.Counter()
    x1 = collections.Counter()
    okuma_sinifi = collections.Counter()
    tam_op = collections.Counter()
    islevler = {}
    for a, k in sorted(adaylar.items()):
        depo[k.get("donus_depo")] += 1
        cs = cagiranlar.get(a, [])
        okuyan = [c for c in cs if c[2]]
        ust = [c for c in okuyan if okuma_genisligi(c[2], c[1])[1]]
        for c in okuyan:
            for o in c[2]:
                if o.startswith("tam:") and c[1] > 8:
                    tam_op[o] += 1
        if not cs:
            s = "cagiran_yok"
        elif not okuyan:
            s = "hic_okuyan_yok"
        elif ust:
            s = "ust_yari_okunuyor"
        else:
            s = "yalniz_alt_yari"
        okuma_sinifi[s] += 1
        for r in k.get("ret_x1", []):
            b = r.get("bulunan") or ""
            if r["neden"] == "yazan":
                if any("stack_chk_guard" in x for x in r.get("refs", [])):
                    x1["guard_got_yuklemesi"] += 1
                else:
                    x1["yazan:" + b.split()[0].lower()] += 1
            else:
                x1[r["neden"]] += 1
        ozet["guard_returnde"] += bool(k.get("guard_returnde"))
        islevler[a] = {"ad": k.get("ad"), "depo": k.get("donus_depo"), "cagri": len(cs), "okuyan": len(okuyan),
                       "ust_okuyan": len(ust), "sinif": s, "en_genis": max((okuma_genisligi(c[2], c[1])[0] for c in okuyan), default=0),
                       "cikis_boylari": sorted({c[1] for c in okuyan}), "ust_atama": k.get("ust_atama"),
                       "return": k.get("return"), "ret_x1": k.get("ret_x1"),
                       "ust_okuma_ornek": [c for c in ust][:3]}
    return {"islev": len(kayit), "aday_16": len(adaylar), "depo": dict(depo), "okuma_sinifi": dict(okuma_sinifi),
            "tam_op": dict(tam_op), "ret_x1": dict(x1), "guard_returnde": ozet["guard_returnde"],
            "islevler": islevler}


def komut_ozet(args) -> int:
    sonuc = {"kunye": kunye(), "dosyalar": {}}
    for yol in args.kesif:
        v = json.loads(Path(yol).read_text(encoding="utf-8"))
        o = kesif_ozeti(v)
        sonuc["dosyalar"][str(yol)] = {"kol": v["kol"], "ikili": v["ikili"], **o}
        print(Path(yol).name, {k: o[k] for k in ("islev", "aday_16", "depo", "okuma_sinifi", "tam_op", "ret_x1",
                                                 "guard_returnde")}, flush=True)
    args.cikti.parent.mkdir(parents=True, exist_ok=True)
    args.cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# S8 ölçümleri (ürün çıktısının ham decompile'ı; girdi kökleri salt okunur)
# ---------------------------------------------------------------------------
def _stack_chk_olc():
    import importlib.util
    ad = "s2_sco"
    if ad in sys.modules:
        return sys.modules[ad]
    sp = importlib.util.spec_from_file_location(ad, DEPO / "scripts" / "arge" / "gerikurma" / "stack_chk_olc.py")
    m = importlib.util.module_from_spec(sp)
    sys.modules[ad] = m
    sp.loader.exec_module(m)
    return m


def _imza_isleme_olc():
    S = _stack_chk_olc()   # aynı modül adıyla (s1_io) yüklenir
    import importlib.util
    if "s1_io" in sys.modules:
        return sys.modules["s1_io"]
    sp = importlib.util.spec_from_file_location("s1_io", DEPO / "scripts" / "arge" / "gerikurma" / "imza_isleme_olc.py")
    m = importlib.util.module_from_spec(sp)
    sys.modules["s1_io"] = m
    sp.loader.exec_module(m)
    del S
    return m


#: Ghidra'nın decompile tip adlarının bayt boyu (tanım satırındaki dönüş tipi; çözülemezse None).
_TIP_BOY = {
    "undefined": 1, "undefined1": 1, "undefined2": 2, "undefined3": 3, "undefined4": 4, "undefined5": 5,
    "undefined6": 6, "undefined7": 7, "undefined8": 8, "char": 1, "uchar": 1, "byte": 1, "bool": 1,
    "schar": 1, "short": 2, "ushort": 2, "word": 2, "int": 4, "uint": 4, "float": 4, "dword": 4,
    "long": 8, "ulong": 8, "longlong": 8, "ulonglong": 8, "double": 8, "qword": 8, "size_t": 8,
    "ssize_t": 8, "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2, "int32_t": 4, "uint32_t": 4,
    "int64_t": 8, "uint64_t": 8, "code": None,
}


def tip_boyu(tip: str | None) -> int | None:
    """Tanım satırındaki dönüş tipi metninin bayt boyu (``void`` → 0; işaretçi 8; bilinmezse None)."""
    if tip is None:
        return None
    t = " ".join(tip.replace("const ", "").split())
    if t == "void":
        return 0
    if "*" in t:
        return 8
    m = re.fullmatch(r"(\w+)\s*\[(\d+)\]", t)
    if m:
        b = _TIP_BOY.get(m.group(1))
        return b * int(m.group(2)) if b else None
    return _TIP_BOY.get(t.split()[-1])


def _donusler(kok: Path, a: str) -> dict[str, str | None]:
    S = _stack_chk_olc()
    st = S.statik_dizin(kok, a)
    if st is None:
        return {}
    m, _ = S._islevler(st)
    return {ad: S.tanim_donusu(c) for ad, c in m.items()}


def _dwarf(a: str, adresler: set[int]) -> dict[int, dict] | None:
    IO = _imza_isleme_olc()
    esleme = json.loads(Path(IO.DBGSYM_ESLEME).read_text(encoding="utf-8"))
    if a not in esleme:
        return None
    dh = IO.dwarf_donusleri(Path(esleme[a]["debug"]))
    of = max((0, 0x100000), key=lambda o: sum(1 for x in dh if x + o in adresler))
    return {x + of: g for x, g in dh.items()}


def _cikti_denetle(cikti: Path, *girdiler: Path) -> Path:
    return _stack_chk_olc().cikti_denetle(cikti, *girdiler)


def komut_tablo(args) -> int:
    """K / A / A2: 16 baytlık dönüşlü işlev sayısı; Debian'da dönüş tipi ↔ DWARF tablosu; K2 listeleri."""
    S = _stack_chk_olc()
    kk, ka, kb = (p.expanduser().resolve() for p in (args.k, args.a, args.b))
    cikti = _cikti_denetle(args.cikti, kk, ka, kb)
    sonuc: dict = {"kunye": kunye(), "K": str(kk), "A": str(ka), "A2": str(kb), "ikili": {}}
    top = collections.Counter()
    liste_void, liste_dar, liste_16_kalan = [], [], []
    for a in args.yalniz or S.S8:
        dk, da, db = _donusler(kk, a), _donusler(ka, a), _donusler(kb, a)
        if not db:
            continue
        on6 = {k: sum(1 for t in d.values() if t and t.endswith("[16]")) for k, d in (("K", dk), ("A", da), ("A2", db))}
        r: dict = {"16_bayt": on6, "islev": {"K": len(dk), "A": len(da), "A2": len(db)}}
        for k, v in on6.items():
            top["16_" + k] += v
        ortak = sorted(set(dk) & set(da) & set(db))
        dw = _dwarf(a, {int(x, 16) for x in db}) if a.startswith("debian/") else None
        # (a) A'da yeni 16 bayt (K'da 16 değil) olan işlevler: A2'deki boyu ↔ DWARF
        s149 = collections.Counter()
        for ad in ortak:
            ta, tb, tk = da[ad], db[ad], dk[ad]
            yeni16 = bool(ta and ta.endswith("[16]")) and not (tk and tk.endswith("[16]"))
            if yeni16:
                bb = tip_boyu(tb)
                if bb == 16 and tb.endswith("[16]"):
                    liste_16_kalan.append({"ikili": a, "adres": ad})
                else:
                    liste_dar.append({"ikili": a, "adres": ad, "A2": tb, "boy": bb})
                if dw is not None:
                    g = dw.get(int(ad, 16))
                    if g is None:
                        s149["dwarf_yok"] += 1
                    elif g.get("void") is None:
                        s149["dwarf_kopuk"] += 1
                    elif g["void"]:
                        s149["kaynak_void:" + ("16_kaldi" if bb == 16 else "daraldi")] += 1
                    elif bb == 16:
                        s149["16_kaldi"] += 1
                    elif bb == g.get("boy"):
                        s149["dogru_boy"] += 1
                    else:
                        s149[f"yanlis_boy:{bb}_kaynak_{g.get('boy')}"] += 1
            # (b) K → A ve K → A2 dönüş sınıfları (S-1'in sınıflayıcısı)
            if dw is not None:
                for kol, t in (("A", ta), ("A2", tb)):
                    if tk == t:
                        continue
                    sinif = S.donus_degisimi_sinifi(tk, t, dw.get(int(ad, 16)))
                    top[f"{kol}:{sinif}"] += 1
                    r.setdefault("sinif_" + kol, collections.Counter())[sinif] += 1
            # K2 kümesi (a): K'da void, A2'de değer (bütün ikililer; DWARF sınıfı varsa yazılır)
            if tk == "void" and tb not in ("void", None):
                liste_void.append({"ikili": a, "adres": ad, "K": tk, "A2": tb,
                                   "dwarf": (S.donus_degisimi_sinifi(tk, tb, dw.get(int(ad, 16)))
                                             if dw is not None else "dwarf_yok")})
            if tk == "void" and ta not in ("void", None) and tb == "void":
                top["void_deger_A_da_var_A2_de_void"] += 1
        r["a_yeni16_A2"] = dict(s149)
        top.update({"a_yeni16_A2:" + k: v for k, v in s149.items()})
        for k in ("sinif_A", "sinif_A2"):
            if k in r:
                r[k] = dict(r[k])
        sonuc["ikili"][a] = r
        print(a, on6, dict(s149), flush=True)
    # 321'in korunması: K → A'da void_to_deger:dogru olan işlevler A2'de de öyle mi
    sonuc["toplam"] = dict(sorted(top.items()))
    print("TOPLAM", sonuc["toplam"], flush=True)
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"tablo_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    (cikti / f"k2_void_deger_{args.ad}.json").write_text(json.dumps(liste_void, ensure_ascii=False, indent=0), encoding="utf-8")
    (cikti / f"k2_16_daraltilan_{args.ad}.json").write_text(json.dumps(liste_dar, ensure_ascii=False, indent=0), encoding="utf-8")
    (cikti / f"k2_16_kalan_{args.ad}.json").write_text(json.dumps(liste_16_kalan, ensure_ascii=False, indent=0), encoding="utf-8")
    return 0


def komut_korunan(args) -> int:
    """K → A'da DWARF'a göre doğru ``void`` → değer olan işlevler A2'de de doğru ``void`` → değer mi."""
    S = _stack_chk_olc()
    kk, ka, kb = (p.expanduser().resolve() for p in (args.k, args.a, args.b))
    cikti = _cikti_denetle(args.cikti, kk, ka, kb)
    top = collections.Counter()
    ornek = []
    for a in [x for x in (args.yalniz or S.S8) if x.startswith("debian/")]:
        dk, da, db = _donusler(kk, a), _donusler(ka, a), _donusler(kb, a)
        if not db:
            continue
        dw = _dwarf(a, {int(x, 16) for x in db})
        for ad in sorted(set(dk) & set(da) & set(db)):
            if dk[ad] == da[ad]:
                continue
            if S.donus_degisimi_sinifi(dk[ad], da[ad], dw.get(int(ad, 16))) != "void_to_deger:dogru":
                continue
            top["A_void_to_deger_dogru"] += 1
            s2 = S.donus_degisimi_sinifi(dk[ad], db[ad], dw.get(int(ad, 16))) if dk[ad] != db[ad] else "K_ile_ayni"
            top["A2:" + s2] += 1
            top["A2_tip_A_ile_ayni"] += da[ad] == db[ad]
            if s2 != "void_to_deger:dogru" and len(ornek) < 20:
                ornek.append({"ikili": a, "adres": ad, "K": dk[ad], "A": da[ad], "A2": db[ad]})
    sonuc = {"kunye": kunye(), "toplam": dict(sorted(top.items())), "ornek": ornek}
    print(sonuc["toplam"], flush=True)
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"korunan_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_rapor(args) -> int:
    """Ürün koşularının daraltma raporları (``ghidra_output/stack_chk_donus.json``) toplamı."""
    S = _stack_chk_olc()
    kok = args.kok.expanduser().resolve()
    cikti = _cikti_denetle(args.cikti, kok)
    top = collections.Counter()
    sonuc: dict = {"kunye": kunye(), "kok": str(kok), "ikili": {}}
    for a in args.yalniz or S.S8:
        st = S.statik_dizin(kok, a)
        if st is None:
            continue
        rap = st / "ghidra_output" / "stack_chk_donus.json"
        kapi = st / "ghidra_output" / "stack_chk_imzasi.json"
        r = json.loads(rap.read_text(encoding="utf-8")) if rap.is_file() else None
        o = {"rapor_var": r is not None, "kapi_raporu_var": kapi.is_file(),
             "imza_isleme_raporu_var": (st / "ghidra_imza_isleme.json").exists()}
        if r:
            o.update({k: r.get(k) for k in ("durum", "aday_16", "neden", "isleme_1", "isleme_2", "sure_sn", "gecis_1")})
            top["aday_16"] += r.get("aday_16", 0)
            top.update({"neden:" + k: v for k, v in (r.get("neden") or {}).items()})
            top.update({"boy:" + k: v for k, v in ((r.get("isleme_1") or {}).get("boy") or {}).items()})
            top["islenen_1"] += (r.get("isleme_1") or {}).get("islenen", 0)
            top["islenen_2"] += (r.get("isleme_2") or {}).get("islenen", 0)
            top["tip_kilidi"] += (r.get("isleme_2") or {}).get("v1_tip_kilidi", 0)
            top["hata_1"] += sum(((r.get("isleme_1") or {}).get("hata") or {}).values())
            top["hata_2"] += sum(((r.get("isleme_2") or {}).get("hata") or {}).values())
            # S-2b: G'nin gövde kanıtıyla daralttıkları (``daralt_govde``) da daraltılandır; S-2c: ``daralt_*``
            # nedenlerinin hepsi (``daralt_q``, ``daralt_okuyansiz``, ``daralt_ust_kanit``, ``daralt_tutarsiz_kanit``).
            o["daraltilan"] = [x for x in r.get("islevler", []) if str(x.get("neden") or "").startswith("daralt")]
            o["kurallar"] = r.get("kurallar")
        top["imza_isleme_raporu_var"] += o["imza_isleme_raporu_var"]
        sonuc["ikili"][a] = o
        print(a, {k: o.get(k) for k in ("durum", "aday_16", "neden", "sure_sn")}, flush=True)
    sonuc["toplam"] = dict(sorted(top.items()))
    print("TOPLAM", sonuc["toplam"], flush=True)
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"rapor_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_gkanit(args) -> int:
    """S-2b (G) ↔ DWARF: raporların x0:x1 adaylarında ``x1`` kanıtı (``islevler[].x1``) ile kaynağın dönüş boyu.

    Her Debian ikilisinde aday başına: kanıt tutuyor mu (yalnız ``sifir``), daraltıldı mı (neden), DWARF'a göre
    dönüş boyu / ``void``. Hüküm: kanıtı tutan ve DWARF'a göre 16 bayt dönen aday sayısı (0 olmalı).
    """
    S = _stack_chk_olc()
    kok = args.kok.expanduser().resolve()
    cikti = _cikti_denetle(args.cikti, kok)
    sonuc: dict = {"kunye": kunye(), "kok": str(kok), "ikili": {}}
    top = collections.Counter()
    top_boy = collections.Counter()
    genis: list[dict] = []
    liste = []
    for a in args.yalniz or S.S8:
        st = S.statik_dizin(kok, a)
        if st is None:
            continue
        rap = st / "ghidra_output" / "stack_chk_donus.json"
        if not rap.is_file():
            continue
        r = json.loads(rap.read_text(encoding="utf-8"))
        # S-2c: q0 adayları (Q) da (kanıt yerine ``q0``); daraltılanlar ayrıca neden × boy × DWARF sayılır.
        adaylar = [x for x in r.get("islevler", []) if "x1" in x or x.get("q0")]
        dw = _dwarf(a, {int(x["adres"], 16) for x in adaylar}) if a.startswith("debian/") else None
        say = collections.Counter()
        for x in adaylar:
            tutar = x.get("x1") == ["sifir"]
            g = dw.get(int(x["adres"], 16)) if dw is not None else None
            if dw is None:
                dsinif = "dwarf_yok_ikili"
            elif g is None:
                dsinif = "dwarf_yok"
            elif g.get("void") is None:
                dsinif = "dwarf_kopuk"
            elif g["void"]:
                dsinif = "kaynak_void"
            else:
                dsinif = "kaynak_%s" % g.get("boy")
            anahtar = "%s|%s|%s" % ("q0" if x.get("q0") else ("kanit" if tutar else "kanit_yok"), x.get("neden"),
                                    dsinif)
            say[anahtar] += 1
            top[anahtar] += 1
            if str(x.get("neden") or "").startswith("daralt"):
                top_boy["%s|boy_%s|%s" % (x.get("neden"), x.get("boy"), dsinif)] += 1
                if g is not None and g.get("void") is False and (g.get("boy") or 0) > 8:
                    genis.append({"ikili": a, "adres": x["adres"], "neden": x.get("neden"), "dwarf": dsinif})
            liste.append({"ikili": a, "adres": x["adres"], "x1": x.get("x1"), "neden": x.get("neden"),
                          "boy": x.get("boy"), "dwarf": dsinif, "x0": x.get("x0"), "x8": x.get("x8"),
                          "q0": x.get("q0", False),
                          # S-2d: v0 yürüyüşü (Q'), D'nin büyüttüğü boyun önceki değeri; q0 adayında DWARF tipi.
                          "v0": x.get("v0"), "d_once": x.get("d_once"),
                          "dwarf_tip": g.get("tip") if (g is not None and x.get("q0")) else None})
        sonuc["ikili"][a] = dict(sorted(say.items()))
    sonuc["toplam"] = dict(sorted(top.items()))
    sonuc["kanit_ve_kaynak_16"] = sum(v for k, v in top.items() if k.startswith("kanit|") and k.endswith("kaynak_16"))
    # S-2c: daraltılan (her ``daralt_*``) × dönüş boyu × DWARF; kaynakta 8 bayttan geniş olan daraltılanlar.
    sonuc["daraltilan_boy_dwarf"] = dict(sorted(top_boy.items()))
    sonuc["daraltilan_kaynak_genis"] = genis
    sonuc["liste"] = liste
    print(json.dumps({k: sonuc[k] for k in ("toplam", "kanit_ve_kaynak_16", "daraltilan_boy_dwarf",
                                            "daraltilan_kaynak_genis")}, ensure_ascii=False, indent=1))
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"gkanit_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("tablo", "korunan"):
        p = alt.add_parser(ad)
        p.add_argument("--k", type=Path, required=True)
        p.add_argument("--a", type=Path, required=True)
        p.add_argument("--b", type=Path, required=True)
        p.add_argument("--cikti", type=Path, required=True)
        p.add_argument("--ad", required=True)
        p.add_argument("--yalniz", action="append", default=None)
    for ad in ("rapor", "gkanit"):
        p = alt.add_parser(ad)
        p.add_argument("--kok", type=Path, required=True)
        p.add_argument("--cikti", type=Path, required=True)
        p.add_argument("--ad", required=True)
        p.add_argument("--yalniz", action="append", default=None)
    p = alt.add_parser("kesif")
    p.add_argument("--ikili", type=Path, required=True)
    p.add_argument("--kol", choices=("K", "A", "A2"), required=True)
    p.add_argument("--proje-dizini", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("ozet")
    p.add_argument("--kesif", action="append", required=True)
    p.add_argument("--cikti", type=Path, required=True)
    args = ap.parse_args(argv)
    return {"kesif": komut_kesif, "ozet": komut_ozet, "tablo": komut_tablo, "korunan": komut_korunan,
            "rapor": komut_rapor, "gkanit": komut_gkanit}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
