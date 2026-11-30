#!/usr/bin/env python3
"""GK-AS1 ölçüm betiği: benzetim, ürün koşusu (bayraklı kollar), eşitlik, sayımlar, doğruluk.

Alt komutlar
------------
* ``benzetim``: ön tasarımın politika benzetimini (``GK-AS1_ON_TASARIM.md`` §2.1) ÜRÜNÜN karar
  işleviyle (``karadul.ghidra.imza_karari``) GK-AS0'ın kendi derlediğimiz tree kayıtları üstünde
  yeniden üretir (``GKAS0/ozet/dogruluk_tree_kendi.json`` + ``GKAS0/ham/tree_kendi/T_I1.json``).
  Varsayım (ön tasarımınki): işlenen / genişletilen tanımın çağrı noktaları işlenen sayıya çıkar.
* ``kos``: ``urun_kos.py`` ile aynı komut, bayraklar ``AnalysisConfig`` sınıf özniteliğiyle
  (``config.py``'ye yazılmadan): ``--kol H|E|ET``. İkili başına bir çağrı (Ghidra kuyruğu dışarıda).
* ``baslat``: ``kos``'un alt sürecinin başlatıcısı (bayrakları kurar, ``python -m karadul`` koşar).
* ``esitlik``: iki koşu kökünün ham dökümlerini (``static/ghidra_*.json``, ``symbols.json``,
  ``ghidra_output/*.json``, ``decompiled/*.c``) ve ad haritasını karşılaştırır
  (``s8_esitlik.HARIC_ALANLAR``'daki zaman / mutlak yol alanları hariç).
* ``sayim``: kol başına imza raporu (``static/ghidra_imza_isleme.json``) ve süre oranı.
* ``ad``: K ↔ kol ``naming_map.json`` farkı (işlev adı değişen; yerel ad kümesi değişen işlev).
* ``dogruluk``: tanım ve çağrı noktası düzeyinde doğruluk (DWARF), K ↔ kol hizalı geçişler.

Hiçbir hedef ikili çalıştırılmaz.
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import os
import re
import runpy
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.ghidra import imza_karari as K  # noqa: E402

KOK = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS1"
GKAS0 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS0"
KOLLAR = {
    "H": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_HEPSI,
          "imza_tablosu_ghidra": False},
    "E": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
          "imza_tablosu_ghidra": False},
    "ET": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": True},
    # Yalnız H2'nin paralel ↔ seri sınaması: geçiş 2 seri.
    "ES": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": False, "imza_isleme_gecis2_seri": True},
}


def _json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


# ---------------------------------------------------------------------------
# benzetim
# ---------------------------------------------------------------------------
def benzetim(dogruluk: dict, ham: dict) -> dict:
    """Politika başına: doğru / bozulan / düzelen / tutarsız (ön tasarımın tanımlarıyla)."""
    satir = {s["adres"]: s for s in dogruluk["satirlar"] if not s["uretim"]}
    kayitlar = dogruluk["cagri_kayitlari"]["T"]
    # Karar işlevine verilen kayıt: ölçülen çağrılanların geçiş 1 sayısı + bu çağrı noktaları.
    gelen: dict[str, list[K.Cagri]] = collections.defaultdict(list)
    for cagiran, cagrilan, argc, _g in kayitlar:
        gelen[cagrilan].append(K.Cagri(hedef=cagrilan, arg_n=int(argc), donus_okundu=False))
    g1 = ham["gecis_1"]
    sonuc = {}
    for politika in (None,) + K.POLITIKALAR:
        dogru = bozulan = duzelen = tutarsiz = 0
        karar_sayim: collections.Counter = collections.Counter()
        for cagiran, cagrilan, argc, gercek in kayitlar:
            s = satir[cagrilan]
            d = s["T"]
            if politika is None:
                yeni, tanim = argc, d
            else:
                hf = (g1.get(cagrilan) or {}).get("hf") or {}
                oz = K.IslevOzeti(adres=cagrilan, param_n=d, varargs=bool(hf.get("varargs")))
                kr = K.karar_ver(oz, gelen[cagrilan], politika)
                karar_sayim[kr.eylem] += 1
                if kr.eylem == K.EYLEM_ISLENMEZ:
                    yeni, tanim = argc, d
                else:
                    yeni = tanim = kr.param_n
            onceki_dogru = argc == gercek
            simdi_dogru = yeni == gercek
            dogru += simdi_dogru
            bozulan += onceki_dogru and not simdi_dogru
            duzelen += (not onceki_dogru) and simdi_dogru
            tutarsiz += yeni != tanim
        sonuc[politika or "T"] = {"dogru": dogru, "dogru_to_yanlis": bozulan,
                                  "yanlis_to_dogru": duzelen, "tutarsiz_kalan": tutarsiz,
                                  "olculen": len(kayitlar),
                                  "karar_cagri_basina": dict(karar_sayim)}
    cagrilanlar = sorted({k[1] for k in kayitlar})
    return {"cagri_noktasi": len(kayitlar), "cagrilan": len(cagrilanlar), "politikalar": sonuc,
            "beklenen_on_tasarim": {"T": [233, 0, 0, 39], "hepsi": [244, 14, 25, 0],
                                    "kanit": [253, 5, 25, 0]}}


def komut_benzetim(args) -> int:
    d = _json(GKAS0 / "ozet" / "dogruluk_tree_kendi.json")
    h = _json(GKAS0 / "ham" / "tree_kendi" / "T_I1.json")
    s = benzetim(d, h)
    _yaz(KOK / "ozet" / "benzetim_tree_kendi.json", s)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# kos / baslat
# ---------------------------------------------------------------------------
def komut_baslat(args) -> int:
    import karadul.config as C

    for alan, deger in KOLLAR[args.kol].items():
        setattr(C.AnalysisConfig, alan, deger)
    sys.argv = ["karadul", *args.geri]
    runpy.run_module("karadul", run_name="__main__", alter_sys=True)
    return 0


def komut_kos(args) -> int:
    uk = _modul("urun_kos_gkas1", DEPO / "scripts" / "measurement" / "urun_kos.py")
    asil = uk.calistir

    def calistir(is_, agac, kok, zaman_asimi):
        import signal
        import subprocess
        import time

        hedef = kok / is_["anahtar"]
        hedef.mkdir(parents=True, exist_ok=True)
        if uk._sha(is_["girdi"]) != is_["sha256"]:
            return {"anahtar": is_["anahtar"], "durum": "girdi_degismis", "sure_sn": 0.0}
        ortam = dict(os.environ, GHIDRA_INSTALL_DIR=str(uk.GHIDRA), PYTHONPATH=str(agac))
        komut = [sys.executable, str(Path(__file__).resolve()), "baslat", "--kol", args.kol, "--",
                 "analyze", str(is_["girdi"]), "--skip-dynamic",
                 "--output-dir", str(hedef / "ws"), "--output", str(hedef / "out")]
        t0 = time.monotonic()
        with open(hedef / "kosu.log", "w", encoding="utf-8") as gunluk:
            surec = subprocess.Popen(komut, cwd=agac, env=ortam, stdout=gunluk,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            try:
                kod = surec.wait(timeout=zaman_asimi)
                durum = {0: "tamam", 3: "kismi"}.get(kod, f"cikis_{kod}")
            except subprocess.TimeoutExpired:
                os.killpg(surec.pid, signal.SIGKILL)
                surec.wait()
                durum = "zaman_asimi"
        if durum in ("tamam", "kismi"):
            (hedef / uk.BITTI).write_text("0\n" if durum == "tamam" else "3\n", encoding="utf-8")
        return {"anahtar": is_["anahtar"], "durum": durum, "sure_sn": round(time.monotonic() - t0, 1),
                "kol": args.kol}

    _ = asil
    uk.calistir = calistir
    argv = ["--agac", str(DEPO), "--kok", str(args.kok), "--paralel", "1",
            "--zaman-asimi", str(args.zaman_asimi),
            "--taban-debian", str(Path.home() / "karadul_olcum/runs/urun-onarim-a62f15e/debian"),
            "--taban-mac", str(Path.home() / "karadul_olcum/runs/urun-onarim-a62f15e/mac")]
    for y in args.yalniz:
        argv += ["--yalniz", y]
    return uk.main(argv)


# ---------------------------------------------------------------------------
# esitlik
# ---------------------------------------------------------------------------
def _statik_dizin(kok: Path, anahtar: str) -> Path | None:
    adaylar = sorted((kok / anahtar / "ws").glob("workspaces/*/*/static"))
    if not adaylar:
        adaylar = sorted((kok / anahtar / "ws").glob("**/static"))
    return adaylar[0] if adaylar else None


def _naming_map(kok: Path, anahtar: str) -> Path | None:
    for yer in ("out/naming_map.json", "ws/reconstructed/src/naming_map.json"):
        if (kok / anahtar / yer).is_file():
            return kok / anahtar / yer
    adaylar = sorted((kok / anahtar).glob("out/**/naming_map.json"))
    return adaylar[0] if adaylar else None


def _esit_mi(a: Path, b: Path, haric) -> bool:
    ba, bb = a.read_bytes(), b.read_bytes()
    if ba == bb:
        return True
    if a.suffix != ".json":
        return False
    try:
        ja, jb = json.loads(ba), json.loads(bb)
    except ValueError:
        return False
    return haric(ja) == haric(jb)


def esitlik(kok_a: Path, kok_b: Path, anahtar: str, s8e) -> dict:
    sa, sb = _statik_dizin(kok_a, anahtar), _statik_dizin(kok_b, anahtar)
    if sa is None or sb is None:
        return {"anahtar": anahtar, "durum": "statik_yok"}

    def haric(j):
        return s8e._temizle(j, s8e.HARIC_ALANLAR)

    dosyalar_a = {p.relative_to(sa).as_posix(): p for p in sa.rglob("*") if p.is_file()
                  and (p.suffix in (".json", ".c"))}
    dosyalar_b = {p.relative_to(sb).as_posix(): p for p in sb.rglob("*") if p.is_file()
                  and (p.suffix in (".json", ".c"))}
    ilgili = lambda r: ((r.startswith("ghidra_") or r == "symbols.json"  # noqa: E731
                         or r.startswith("ghidra_output/")) and r != "ghidra_status.json")
    ra = {r for r in dosyalar_a if ilgili(r)}
    rb = {r for r in dosyalar_b if ilgili(r)}
    yeni = sorted(rb - ra)
    farkli = []
    ortak = sorted(ra & rb)
    for r in ortak:
        if not _esit_mi(dosyalar_a[r], dosyalar_b[r], haric):
            farkli.append(r)
    na, nb = _naming_map(kok_a, anahtar), _naming_map(kok_b, anahtar)
    nm = None if na is None or nb is None else _esit_mi(na, nb, haric)
    return {"anahtar": anahtar, "ortak": len(ortak), "c_dosyasi": sum(1 for r in ortak if r.endswith(".c")),
            "farkli": farkli, "yalniz_a": sorted(ra - rb), "yalniz_b": yeni, "naming_map_esit": nm}


S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")


def komut_esitlik(args) -> int:
    s8e = _modul("s8_esitlik_gkas1", DEPO / "scripts" / "arge" / "hiz" / "s8_esitlik.py")
    sonuc = [esitlik(args.a, args.b, k, s8e) for k in (args.yalniz or S8)
             if (args.a / k).exists() and (args.b / k).exists()]
    ozet = {"a": str(args.a), "b": str(args.b), "ikili": sonuc,
            "esit_ikili": sum(1 for s in sonuc if not s.get("farkli") and s.get("naming_map_esit")
                              and not s.get("yalniz_a")),
            "olculen_ikili": len(sonuc)}
    _yaz(KOK / "ozet" / f"esitlik_{args.ad}.json", ozet)
    print(json.dumps({k: v for k, v in ozet.items() if k != "ikili"}, ensure_ascii=False))
    for s in sonuc:
        print(s["anahtar"], "ortak", s.get("ortak"), "farkli", len(s.get("farkli", [])),
              (s.get("farkli") or [])[:5], "yalniz_a", s.get("yalniz_a"), "yalniz_b", s.get("yalniz_b"),
              "nm", s.get("naming_map_esit"))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    alt.add_parser("benzetim")
    p = alt.add_parser("kos")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("--kok", required=True, type=Path)
    p.add_argument("--zaman-asimi", type=int, default=1800)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("baslat")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("geri", nargs=argparse.REMAINDER)
    p = alt.add_parser("esitlik")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    args = ap.parse_args()
    if args.komut == "baslat" and args.geri and args.geri[0] == "--":
        args.geri = args.geri[1:]
    return {"benzetim": komut_benzetim, "kos": komut_kos, "baslat": komut_baslat,
            "esitlik": komut_esitlik}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
