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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("kesif")
    p.add_argument("--ikili", type=Path, required=True)
    p.add_argument("--kol", choices=("K", "A", "A2"), required=True)
    p.add_argument("--proje-dizini", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("ozet")
    p.add_argument("--kesif", action="append", required=True)
    p.add_argument("--cikti", type=Path, required=True)
    args = ap.parse_args(argv)
    return {"kesif": komut_kesif, "ozet": komut_ozet}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
