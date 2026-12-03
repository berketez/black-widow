#!/usr/bin/env python3
"""GK-AD4: bayrak ``analysis.yerel_ad_esigi = a14`` ölçümü (Ghidra yok; hazır koşu köklerini okur).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-AD4_on_kayit.md``. Ürün koşusu yapmaz, hiçbir
hedef ikiliyi çalıştırmaz. Ad bağı ve DWARF eşlemesi ``ad_bagi_olc.py``'den içe aktarılır (tek tanım).

Kollar: K = bayrak kapalı taban (``ANA/s8_taban_716ae688``), A = bayrak ``a14`` kökü. A'da üç bağ
kümesi kurulur:

* ``kod``: ürünün koda yazdığı adlar (``src/naming_map.json`` + ``param_naming_map.json``; GK-AS3 tanımı);
* ``oneri``: öneri dosyalarındaki bütün öneriler (R2 ``src/yerel_ad_onerileri.json`` — K'daki R2
  bağlarıyla aynı yineleme —, R1 ``yerel_ad_onerileri_r1.json``), ad olarak değerlendirilir;
* ``blok``: ürünün son çıktısındaki (``out/src``) belge bloklarında gerçekten yazılı ``@oneri``
  satırları (üst sınırla kesilenler yok).

Çıktı (yalnız sayı): Y2 koda yazılan bağ, Y3 öneri sayıları ve işlev başına dağılım, Y4 K'daki doğru
adların öneride / blokta kalan payı (DIE başına, gevşek ve tam), kanal kanal bağ sayıları (yeni
kanal ateşlemesi).

Kullanım: ``yerel_ad_esigi_olc.py --k <K kökü> --a <A kökü> --cikti <dizin> [--yalniz <ikili>]``
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import re
import statistics
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.core import yerel_ad_olcumu as Y  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


AB = _modul("ad_bagi_olc_gkad4", DEPO / "scripts" / "arge" / "gerikurma" / "ad_bagi_olc.py")
_ONERI_SATIRI = re.compile(r"^\s*\*\s*@oneri (\S+) -> (\S+) \(kanal ([^,]+),")


def oneri_haritalari(rec: Path) -> tuple[dict, dict]:
    """(r2, r1): ``baglari_kur``'un beklediği biçimde öneri haritaları (ad = önerilen ad).

    R2 ``src`` yinelemesi (K'nın R2 bağlarıyla aynı yineleme); R1 dosya adıyla anahtarlı.
    """
    def oku(p: Path) -> dict:
        if not p.is_file():
            return {}
        return (json.loads(p.read_text(encoding="utf-8")).get("islevler") or {})
    r2_on = oku(rec / "src" / Y.ONERI_DOSYASI)
    r1_on = oku(rec / Y.ONERI_DOSYASI_R1)
    r2 = {"per_function": {f: {o["ghidra_adi"]: o["ad"] for o in l} for f, l in r2_on.items()}}
    prov = {"per_function": {f: {o["ghidra_adi"]: {"strategy": o["kanal"]} for o in l}
                             for f, l in r2_on.items()}}
    r1 = {"functions": {f: {"renames": {o["ghidra_adi"]: o["ad"] for o in l},
                            "names": {o["ghidra_adi"]: {"source": o["kanal"]} for o in l}}
                        for f, l in r1_on.items()}}
    return r2, prov, r1


def blok_haritalari(out_src: Path) -> tuple[dict, dict, dict]:
    """Son çıktıdaki ``@oneri`` satırları → (r2, prov, r1) (R1 kanalları adla ayrılır)."""
    r1_kanal = {"call_graph_propagation", "type_heuristic", "call_context", "signature_based",
                "algorithm_template", "struct_context"}
    r2: dict = {}
    pv: dict = {}
    r1: dict = {}
    for c in sorted(out_src.rglob("*.c")):
        for satir in c.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _ONERI_SATIRI.match(satir)
            if not m:
                continue
            g, ad, kanal = m.group(1), m.group(2), m.group(3).strip()
            if kanal in r1_kanal:
                e = r1.setdefault(c.stem, {"renames": {}, "names": {}})
                e["renames"][g] = ad
                e["names"][g] = {"source": kanal}
            else:
                r2.setdefault(c.stem, {})[g] = ad
                pv.setdefault(c.stem, {})[g] = {"strategy": kanal}
    return {"per_function": r2}, {"per_function": pv}, {"functions": r1}


def oneri_sayilari(rec: Path, out_src: Path) -> dict:
    """Y3: öneri sayıları (ürünün belge bloğuna giden birleşik liste) ve blok satırları."""
    t = Y.onerileri_topla(rec)
    n = [len(v) for v in t.values()]
    blok = kesik = 0
    for c in out_src.rglob("*.c"):
        for satir in c.read_text(encoding="utf-8", errors="replace").splitlines():
            if "@oneri " in satir:
                if " öneri daha (tam liste" in satir:
                    kesik += 1
                else:
                    blok += 1
    kanal = collections.Counter(o.get("kanal") for v in t.values() for o in v)
    cel = sum(1 for v in t.values() for o in v if o.get("rakip_ad"))
    # Aynı işlevde aynı (Ghidra adı, önerilen ad) çifti birden çok kanaldan (ör. R2 + R1): fazlalık satır.
    yinelenen = sum(len(v) - len({(o.get("ghidra_adi"), o.get("ad")) for o in v}) for v in t.values())
    return {"oneri": sum(n), "islev": len(n), "islev_basina": n, "blok_satiri": blok,
            "sinira_takilan_islev": kesik, "kanal": dict(sorted(kanal.items())), "celiskili": cel,
            "yinelenen_cift": yinelenen}


def ikili_olc(anahtar: str, k_kok: Path, a_kok: Path, dsym: Path, gevsek, tam) -> tuple[dict, dict]:
    olc = AB._imza_olc()
    dwarf = AB.dwarf_yukle(dsym)
    k, a = AB.kol_oku(k_kok, anahtar), AB.kol_oku(a_kok, anahtar)
    adresler = {int(s["a"], 16) for s in k["pcode"] if s.get("a")}
    ofset = max((0, 0x100000), key=lambda o: sum(1 for d in dwarf if d + o in adresler))
    uretim = olc._derleyici_simgeleri(dsym, ofset)
    rec = Path(a["ws"]) / "reconstructed"
    r2o, pvo, r1o = oneri_haritalari(rec)
    r2b, pvb, r1b = blok_haritalari(a_kok / anahtar / "out" / "src")
    baglar = {
        "K": AB.baglari_kur(k["r1"], k["r2"], k["prov"], k["pcode"]),
        "kod": AB.baglari_kur(a["r1"], a["r2"], a["prov"], a["pcode"]),
        "oneri": AB.baglari_kur(r1o, r2o, pvo, a["pcode"]),
        "blok": AB.baglari_kur(r1b, r2b, pvb, a["pcode"]),
    }
    yargi = {kol: AB.kol_yargilari(b, dwarf, ofset, uretim, gevsek, tam) for kol, b in baglar.items()}
    s: dict = {"anahtar": anahtar, "bag": {kol: len(b) for kol, b in baglar.items()},
               "bag_kanal": {kol: dict(sorted(collections.Counter(
                   f'{x["kayit"]}:{x["kanal"]}' for x in b).items())) for kol, b in baglar.items()},
               "yargi": {kol: AB.yargi_sayimi(v).get("toplam", {}) for kol, v in yargi.items()},
               "gecis": {}, "die": {}}
    for olcut in ("gevsek", "tam"):
        dd = {kol: AB.die_durumlari(v, olcut) for kol, v in yargi.items()}
        s["die"][olcut] = {kol: dict(collections.Counter(x["durum"] for x in v.values()))
                           for kol, v in dd.items()}
        for kol in ("kod", "oneri", "blok"):
            s["gecis"][f"{olcut}:K->{kol}"] = AB.gecisler(dd["K"], dd[kol])
    s["sayim"] = oneri_sayilari(rec, a_kok / anahtar / "out" / "src")
    return s, yargi


def _topla(ikililer: list[dict]) -> dict:
    t: dict = {"bag": collections.Counter(), "die": {}, "gecis": {}, "bag_kanal": {}}
    for s in ikililer:
        t["bag"].update(s["bag"])
        for kol, c in s["bag_kanal"].items():
            t["bag_kanal"].setdefault(kol, collections.Counter()).update(c)
        for o, kk in s["die"].items():
            for kol, c in kk.items():
                t["die"].setdefault(o, {}).setdefault(kol, collections.Counter()).update(c)
        for g, v in s["gecis"].items():
            t["gecis"].setdefault(g, collections.Counter()).update(v["toplam"])
    n = [x for s in ikililer for x in s["sayim"]["islev_basina"]]
    sayim = {
        "oneri": sum(s["sayim"]["oneri"] for s in ikililer),
        "islev": len(n),
        "ortanca": statistics.median(n) if n else None,
        "en_cok": max(n) if n else None,
        "ust_siniri_asan_islev": sum(1 for x in n if x > Y.ONERI_UST_SINIRI),
        "blok_satiri": sum(s["sayim"]["blok_satiri"] for s in ikililer),
        "sinira_takilan_islev_blokta": sum(s["sayim"]["sinira_takilan_islev"] for s in ikililer),
        "celiskili": sum(s["sayim"]["celiskili"] for s in ikililer),
        "yinelenen_cift": sum(s["sayim"]["yinelenen_cift"] for s in ikililer),
        "kanal": dict(sorted(sum((collections.Counter(s["sayim"]["kanal"]) for s in ikililer),
                                 collections.Counter()).items())),
    }

    def _d(x):
        if isinstance(x, collections.Counter):
            return dict(sorted(x.items()))
        if isinstance(x, dict):
            return {k: _d(v) for k, v in sorted(x.items())}
        return x
    return {**_d({k: v for k, v in t.items()}), "sayim": sayim}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--k", required=True, type=Path)
    ap.add_argument("--a", required=True, type=Path)
    ap.add_argument("--cikti", required=True, type=Path)
    ap.add_argument("--yalniz", action="append")
    args = ap.parse_args(argv)
    gevsek, tam = AB.ad_olcutleri()
    esleme = AB._json(AB.DBGSYM_ESLEME)
    args.cikti.mkdir(parents=True, exist_ok=True)
    ikililer = []
    for anahtar in args.yalniz or AB.S8_DEBIAN:
        s, _y = ikili_olc(anahtar, args.k, args.a, Path(esleme[anahtar]["debug"]), gevsek, tam)
        print(anahtar, json.dumps(s["bag"]), json.dumps(s["die"]["gevsek"]), flush=True)
        ikililer.append(s)
    toplam = _topla(ikililer)
    for s in ikililer:
        s["sayim"].pop("islev_basina", None)
    (args.cikti / "yerel_ad_esigi.json").write_text(
        json.dumps({"toplam": toplam, "ikili": ikililer}, ensure_ascii=False, indent=1, sort_keys=True)
        + "\n", encoding="utf-8")
    print("TOPLAM", json.dumps({k: toplam[k] for k in ("bag", "die", "sayim")}, ensure_ascii=False))
    for g, v in toplam["gecis"].items():
        print("  ", g, json.dumps(v, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
