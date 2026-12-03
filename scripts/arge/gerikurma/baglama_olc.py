#!/usr/bin/env python3
"""GK-M1 kabul ölçümleri: ürünün yazdığı ``geri_kurma/`` ağacı ↔ ölçüm kolu K4.

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-M1_on_kayit.md`` (M1–M7).

Alt komutlar (girdi kökleri salt okunur; çıktı ``--cikti`` altında):

* ``agac --a <kök> --b <kök> [--yalniz …]``: iki ürün koşusunun ``out/`` ağaçlarını bayt bayt
  karşılaştırır (M1: bayrak kapalı ↔ taban; M4: açık ↔ kapalı, ``geri_kurma/`` ayrı sayılır).
* ``derle --kok <açık kök> --k4 <urun_onsoz_olc K4 çıktısı> [--yalniz …]``: ürünün
  ``out/src/geri_kurma/compile_commands.json`` komutlarını ``-c`` → ``-fsyntax-only`` ile koşar
  (yalnız sözdizimi denetimi; nesne yok) ve geçen kümeyi K4'ün ``dosyalar.jsonl``'ündeki geçen
  kümeyle dosya dosya karşılaştırır (M2); önsöz dosyalarını K4'ünkilerle bayt bayt (M3).
  Fark çıkan dosyada komut hedef üçlüsüz bir kez daha koşulur (üçlünün etkisi).
* ``yeniden --kok <açık kök> [--yalniz …]``: Ghidra'sız yeniden üretim (ayrı süreç, APFS klonu):
  ``geri_kurma/`` ürünle bayt eşit mi (``directory`` alanı dışında; M6), süre ve bellek (M5),
  döküm yokken önsöz = K3 kolu (M7a).
* ``ev2 --kok <imza işleme açık S8 kökü>``: imza işleme açık çıktıda birim.py önsözü = K4 (M7b).

Hiçbir hedef ikili çalıştırılmaz; derleyici yalnız ``-fsyntax-only``.
"""
from __future__ import annotations

import argparse
import re
import concurrent.futures
import dataclasses
import datetime
import hashlib
import importlib.util
import json
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import birim as BR  # noqa: E402

_UOO = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gk_m1_uoo", _UOO)
U = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = U
assert _spec.loader is not None
_spec.loader.exec_module(U)
D = U.D

GKM1_IS_SAYISI = 3                # gönderim iletisi (2 Aralık): bu ajanın eşzamanlı derleme işi en çok 3
DOSYA_ZAMAN_ASIMI_SN = D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN
S8 = U.S8_ANAHTARLARI             # etiket → koşu kökündeki göreli yol


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _json(yol: Path):
    return json.loads(yol.read_text(encoding="utf-8"))


def _anahtarlar(yalniz: list[str] | None) -> list[tuple[str, str]]:
    return [(e, a) for e, a in S8.items() if not yalniz or e in yalniz]


def _statik(alan: Path) -> Path:
    s = sorted(alan.glob("ws/workspaces/*/*/static"))
    if len(s) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {alan} ({len(s)})")
    return s[0]


def _agac(kok: Path) -> dict[str, str]:
    return {str(p.relative_to(kok)): _sha(p.read_bytes()) for p in sorted(kok.rglob("*"))
            if p.is_file() and not p.is_symlink()}


def _yaz(cikti: Path, ad: str, veri: dict) -> None:
    cikti.mkdir(parents=True, exist_ok=True)
    veri = {"zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip(),
            "birim_sha256": _sha(Path(BR.__file__).read_bytes()), **veri}
    (cikti / ad).write_text(json.dumps(veri, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------------------------------------------------------------------
# M1 / M4: ağaç eşitliği
# ---------------------------------------------------------------------------
def agac_kiyas(a: Path, b: Path) -> dict:
    ta, tb = _agac(a), _agac(b)
    gk = lambda k: k.startswith("src/" + BR.DIZIN + "/")  # noqa: E731
    farkli = sorted(k for k in set(ta) & set(tb) if ta[k] != tb[k])
    return {
        "dosya_a": len(ta), "dosya_b": len(tb),
        "yalniz_a": sorted(k for k in set(ta) - set(tb) if not gk(k)),
        "yalniz_b": sorted(k for k in set(tb) - set(ta) if not gk(k)),
        "yalniz_b_geri_kurma": sum(1 for k in set(tb) - set(ta) if gk(k)),
        "yalniz_a_geri_kurma": sum(1 for k in set(ta) - set(tb) if gk(k)),
        "farkli": farkli,
        "ad_hatti_esit": all(ta.get(k) == tb.get(k) for k in
                             ("src/naming_map.json", "src/function_index.json") if k in ta or k in tb),
        "src_include_esit": all(ta.get(k) == tb.get(k) for k in set(ta) | set(tb)
                                if k.startswith(("src/src/", "src/include/"))),
    }


#: Belirlenimcilik gürültüsü (M1): koşu kökü yolu, zaman damgası, süre. Yalnız bunlar maskelenir.
_GURULTU_ANAHTAR = re.compile(r"(duration|timing|elapsed|generated_at|seconds|_sn$|_s$|_ms$|zaman|time)", re.I)
_ZAMAN_RE = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?(\+\d{2}:\d{2}| UTC|Z)?")
_SURE_RE = re.compile(r"\b\d+(\.\d+)?\s?(s|sn|ms)\b")
#: Metinde süre taşıyan ``ad=sayı`` / ``<td>ad</td><td>sayı</td>`` (ad süre adıysa).
_AD_SURE_RE = re.compile(r"((?:\w*(?:duration|seconds|time_ms|_s)\b|timing_\w+)(?:=|</td><td>))[\d.]+")
#: Metne gömülü sözlükte süre: ``'duration': 7.46`` (HTML'de ``&#x27;`` kaçışlı).
_SOZLUK_SURE_RE = re.compile(r"(duration(?:&#x27;|')?:\s*)[\d.]+")
#: Ürün ağacı (``urun-<hash>``) ve çalışma alanı zaman damgası dizini (``YYYYMMDD_HHMMSS``).
_URUN_AGACI_RE = re.compile(r"urun-[0-9a-f]{7,40}")
_CALISMA_ALANI_RE = re.compile(r"/\d{8}_\d{6}\b")


SIRA_FARKI = "yalniz_sira_farki"


def _maskele(metin: str) -> str:
    metin = _URUN_AGACI_RE.sub("urun-H", _CALISMA_ALANI_RE.sub("/WS", metin))
    metin = _SOZLUK_SURE_RE.sub(r"\1S", metin)
    return _SURE_RE.sub("S", _AD_SURE_RE.sub(r"\1S", _ZAMAN_RE.sub("T", metin)))


def _duz(x, yol: str = "") -> dict:
    if isinstance(x, dict):
        return {k2: v2 for k, v in x.items() for k2, v2 in _duz(v, f"{yol}/{k}").items()}
    if isinstance(x, list):
        return {k2: v2 for i, v in enumerate(x) for k2, v2 in _duz(v, f"{yol}[{i}]").items()}
    return {yol: x}


def gurultu_disi_fark(a: Path, b: Path, kok_a: str, kok_b: str) -> list[str]:
    """Kök yolu, zaman damgası ve süre maskelendikten sonra kalan fark (JSON: anahtar yolu; metin: satır)."""
    ma = a.read_text(encoding="utf-8", errors="replace").replace(kok_a, "KOK")
    mb = b.read_text(encoding="utf-8", errors="replace").replace(kok_b, "KOK")
    ma, mb = _URUN_AGACI_RE.sub("urun-H", _CALISMA_ALANI_RE.sub("/WS", ma)), \
        _URUN_AGACI_RE.sub("urun-H", _CALISMA_ALANI_RE.sub("/WS", mb))
    if a.suffix == ".json":
        try:
            da, db = _duz(json.loads(ma)), _duz(json.loads(mb))
        except ValueError:
            pass
        else:
            return sorted(k for k in set(da) | set(db) if da.get(k) != db.get(k)
                          and not _GURULTU_ANAHTAR.search(k.rsplit("/", 1)[-1].split("[")[0]))
    na = [_maskele(s) for s in ma.splitlines()]
    nb = [_maskele(s) for s in mb.splitlines()]
    if na != nb and sorted(t for x in na for t in x.split("</tr>")) == \
            sorted(t for x in nb for t in x.split("</tr>")):
        return [SIRA_FARKI]   # aynı satırlar, farklı sıra (paralel adımların bitiş sırası)
    import difflib
    return [s for s in difflib.unified_diff(na, nb, lineterm="", n=0) if s[:1] in "+-" and s[:3] not in ("+++", "---")]


def komut_agac(args) -> int:
    sonuc = {}
    for e, a in _anahtarlar(args.yalniz):
        sonuc[e] = agac_kiyas(args.a / a / "out", args.b / a / "out")
        x = sonuc[e]
        x["gurultu_disi"] = {k: gurultu_disi_fark(args.a / a / "out" / k, args.b / a / "out" / k,
                                                  str(args.a), str(args.b)) for k in x["farkli"]}
        x["gurultu_disi_farkli"] = sorted(k for k, v in x["gurultu_disi"].items() if v and v != [SIRA_FARKI])
        x["yalniz_sira_farkli"] = sorted(k for k, v in x["gurultu_disi"].items() if v == [SIRA_FARKI])
        print(e, "farklı", len(x["farkli"]), "gürültü dışı", x["gurultu_disi_farkli"], "yalnız a",
              len(x["yalniz_a"]), "yalnız b", len(x["yalniz_b"]),
              "geri_kurma b", x["yalniz_b_geri_kurma"], "ad hattı", x["ad_hatti_esit"],
              "src/include", x["src_include_esit"], flush=True)
    _yaz(args.cikti, f"agac_{args.ad}.json", {"a": str(args.a), "b": str(args.b), "sonuc": sonuc})
    return 0


# ---------------------------------------------------------------------------
# M2 / M3: ürünün komutlarıyla derleme ↔ K4
# ---------------------------------------------------------------------------
def soz_dizimi_argumanlari(arguments: list[str], uclusuz: bool = False) -> list[str]:
    """Ürünün komutu → ölçüm komutu: derleyici tam yolu, ``-c`` → ``-fsyntax-only`` + tanı bayrakları."""
    if not arguments or arguments.count(BR.DERLE_BAYRAGI) != 1:
        raise ValueError(f"beklenmeyen komut: {arguments}")
    i = arguments.index(BR.DERLE_BAYRAGI)
    govde = [x for x in arguments[1:i] if not (uclusuz and x.startswith("--target="))]
    return [D.C_DERLEYICISI, *govde, "-fsyntax-only", *D.TANI_BAYRAKLARI, *arguments[i + 1:]]


def derle(kayit: dict, proje: Path, uclusuz: bool = False) -> dict:
    arg = soz_dizimi_argumanlari(kayit["arguments"], uclusuz)
    try:
        s = subprocess.run(arg, cwd=str(proje), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=DOSYA_ZAMAN_ASIMI_SN, check=False)
    except subprocess.TimeoutExpired:
        return {"dosya": BR.kopyadan_birim(kayit["file"]), "durum": "zaman_asimi"}
    hata = sum(1 for sat in s.stderr.decode("utf-8", "replace").splitlines() if ": error:" in sat)
    # GK-M2: dönüşümlü birimin `file` alanı kopyayı (`geri_kurma/birim/…`) gösterir; kıyas birim yoluyla.
    return {"dosya": BR.kopyadan_birim(kayit["file"]), "durum": "tamam", "cikis": s.returncode, "hata": hata,
            "gecti": s.returncode == 0 and hata == 0, "kopya": kayit["file"] != BR.kopyadan_birim(kayit["file"])}


def komut_derle(args) -> int:
    sonuc = {}
    for e, a in _anahtarlar(args.yalniz):
        proje = args.kok / a / "out" / "src"
        cc = _json(proje / BR.DIZIN / BR.KOMUT_DOSYASI)
        dizinler = {k["directory"] for k in cc}
        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=GKM1_IS_SAYISI) as h:
            sonuclar = list(h.map(lambda k: derle(k, proje), cc))
        sure = time.monotonic() - t0
        urun_gecen = {r["dosya"] for r in sonuclar if r.get("gecti")}
        k4_kok = args.k4 / "K4" / e.replace("/", "__")
        k4 = [json.loads(s) for s in (k4_kok / "dosyalar.jsonl").read_text(encoding="utf-8").splitlines()]
        k4_gecen = {r["dosya"] for r in k4 if r.get("durum") == "tamam" and r.get("hata_K") == 0}
        fark_urun, fark_k4 = sorted(urun_gecen - k4_gecen), sorted(k4_gecen - urun_gecen)
        uclusuz = {f: derle(next(k for k in cc if BR.kopyadan_birim(k["file"]) == f), proje, True)["gecti"]
                   for f in fark_urun + fark_k4}
        # M3: önsözler bayt eşit
        onsoz_fark = []
        for k in cc:
            b = BR.kopyadan_birim(k["file"])
            urun = (proje / BR.onsoz_yolu(b)).read_bytes()
            olcum = U._onsoz_yolu(k4_kok / "onsoz", b).read_bytes()
            if urun != olcum:
                onsoz_fark.append(b)
        kayit = _json(proje / BR.DIZIN / BR.KAYIT_DOSYASI)
        k4_ozet = _json(k4_kok / "ozet.json")
        sonuc[e] = {
            "birim": len(cc), "k4_birim": len(k4),
            "urun_gecen": len(urun_gecen), "k4_gecen": len(k4_gecen),
            "kopya_birim": sum(1 for r in sonuclar if r.get("kopya")),
            "yalniz_urunde_gecen": fark_urun, "yalniz_k4te_gecen": fark_k4,
            "fark_uclusuz_gecti": uclusuz,
            "zaman_asimi": sum(1 for r in sonuclar if r["durum"] != "tamam"),
            "onsoz_fark": onsoz_fark,
            "onsoz_kume_esit": kayit["onsoz_kume_sha256"] == k4_ozet.get("onsoz_kume_sha256"),
            "directory": sorted(dizinler), "directory_bu_kopya": dizinler == {str(proje)},
            "kip": kayit["kip"], "veri_dokumu": kayit["veri_dokumu"], "hedef_uclusu": kayit["hedef_uclusu"],
            "derleme_sure_sn": round(sure, 1),
        }
        x = sonuc[e]
        print(e, f"ürün {x['urun_gecen']} / K4 {x['k4_gecen']} / {x['birim']}; fark +{len(fark_urun)} "
              f"-{len(fark_k4)}; önsöz farkı {len(onsoz_fark)}; küme eşit {x['onsoz_kume_esit']}; "
              f"{x['derleme_sure_sn']} sn", flush=True)
    toplam = {k: sum(v[k] for v in sonuc.values()) for k in ("birim", "urun_gecen", "k4_gecen")}
    toplam["fark_dosya"] = sum(len(v["yalniz_urunde_gecen"]) + len(v["yalniz_k4te_gecen"]) for v in sonuc.values())
    toplam["onsoz_fark"] = sum(len(v["onsoz_fark"]) for v in sonuc.values())
    print("TOPLAM", toplam, flush=True)
    _yaz(args.cikti, f"derle_{args.ad}.json", {"kok": str(args.kok), "k4": str(args.k4), "toplam": toplam,
                                                "sonuc": sonuc, "is": GKM1_IS_SAYISI})
    return 0


# ---------------------------------------------------------------------------
# M5 / M6 / M7a: Ghidra'sız yeniden üretim
# ---------------------------------------------------------------------------
def _directory_disi(cc_metin: str) -> list:
    return [{k: v for k, v in x.items() if k != "directory"} for x in json.loads(cc_metin)]


def _yeniden_tek(proje: Path, statik: Path) -> dict:
    """Ayrı süreçte çağrılır: proje kopyasında ``birim.yaz``; süre ve en yüksek bellek."""
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.monotonic()
    girdi = BR.girdi_oku(proje, statik)
    kayit = BR.yaz(proje, girdi)
    sure = time.monotonic() - t0
    rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # M7a: döküm yokken önsöz = K3 kolunun önsözü
    g3 = dataclasses.replace(girdi, veri_dokumu=None)
    _, on3 = BR.onsozler(g3)
    uk = U.uret("K3", U.Girdi("x", proje, statik), dict(girdi.birimler))
    k3_esit = list(on3) == list(uk.onsozler) and all(on3[k].metin == uk.onsozler[k].metin for k in on3)
    return {"sure_sn": round(sure, 3), "maxrss_once_mb": round(rss0 / 2**20, 1),
            "maxrss_sonra_mb": round(rss1 / 2**20, 1), "birim": kayit["birim_sayisi"],
            "dokumsuz_k3_esit": k3_esit, "dokumsuz_birim": len(on3)}


def komut_yeniden(args) -> int:
    sonuc = {}
    for e, a in _anahtarlar(args.yalniz):
        kaynak = args.kok / a / "out" / "src"
        statik = _statik(args.kok / a)
        with tempfile.TemporaryDirectory(dir=args.cikti.parent) as td:
            kopya = Path(td) / "src"
            subprocess.run(["cp", "-c", "-R", str(kaynak), str(kopya)], check=True)
            shutil.rmtree(kopya / BR.DIZIN)
            r = subprocess.run([sys.executable, __file__, "_tek", str(kopya), str(statik)],
                               capture_output=True, text=True, check=True)
            olcu = json.loads(r.stdout.strip().splitlines()[-1])
            ta, tb = _agac(kaynak / BR.DIZIN), _agac(kopya / BR.DIZIN)
            cc = BR.KOMUT_DOSYASI
            farkli = sorted(k for k in set(ta) | set(tb) if ta.get(k) != tb.get(k))
            cc_disi_esit = _directory_disi((kaynak / BR.DIZIN / cc).read_text(encoding="utf-8")) == \
                _directory_disi((kopya / BR.DIZIN / cc).read_text(encoding="utf-8"))
        sonuc[e] = {**olcu, "farkli": farkli, "compile_commands_directory_disi_esit": cc_disi_esit,
                    "dosya": len(ta)}
        print(e, sonuc[e]["sure_sn"], "sn;", "farklı", farkli, "cc directory dışı eşit", cc_disi_esit,
              "K3 eşit", olcu["dokumsuz_k3_esit"], f"maxrss {olcu['maxrss_sonra_mb']} MB", flush=True)
    _yaz(args.cikti, f"yeniden_{args.ad}.json", {"kok": str(args.kok), "sonuc": sonuc})
    return 0


def komut_tek(args) -> int:
    print(json.dumps(_yeniden_tek(Path(args.proje), Path(args.statik))))
    return 0


# ---------------------------------------------------------------------------
# M7b: imza işleme açık çıktıda önsöz = K4
# ---------------------------------------------------------------------------
def komut_ev2(args) -> int:
    sonuc = {}
    for e, a in _anahtarlar(args.yalniz):
        proje, statik = args.kok / a / "out" / "src", _statik(args.kok / a)
        _, on = BR.onsozler(BR.girdi_oku(proje, statik))
        g = U.Girdi(e, proje, statik)
        uk = U.uret("K4" if U.veri_dokumu(g) is not None else "K3", g, U.OO.birimleri_oku(proje))
        fark = [k for k in on if on[k].metin != uk.onsozler.get(k, B_YOK).metin] + \
            [k for k in uk.onsozler if k not in on]
        sonuc[e] = {"birim": len(on), "fark": fark, "kume_esit": BR.onsoz_kume_ozeti(on) ==
                    U.OO.onsoz_kume_ozeti(uk.onsozler)}
        print(e, len(on), "fark", len(fark), sonuc[e]["kume_esit"], flush=True)
    _yaz(args.cikti, f"ev2_{args.ad}.json", {"kok": str(args.kok), "sonuc": sonuc})
    return 0


class _Yok:
    metin = None


B_YOK = _Yok()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("agac", "derle", "yeniden", "ev2"):
        p = alt.add_parser(ad)
        p.add_argument("--cikti", type=Path, required=True)
        p.add_argument("--ad", default="s8")
        p.add_argument("--yalniz", action="append", default=[])
        if ad == "agac":
            p.add_argument("--a", type=Path, required=True)
            p.add_argument("--b", type=Path, required=True)
        else:
            p.add_argument("--kok", type=Path, required=True)
        if ad == "derle":
            p.add_argument("--k4", type=Path, required=True)
    p = alt.add_parser("_tek")
    p.add_argument("proje")
    p.add_argument("statik")
    args = ap.parse_args(argv)
    return {"agac": komut_agac, "derle": komut_derle, "yeniden": komut_yeniden, "ev2": komut_ev2,
            "_tek": komut_tek}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
