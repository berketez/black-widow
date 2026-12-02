#!/usr/bin/env python3
"""GK-AD1: yerel / parametre ad kanallarının isabet tablosu ve yanlış ad sınıflaması.

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-AD1_on_kayit.md``. Ürün koduna dokunmaz,
ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz. Girdisi GK-AS3'ün ``ad_bagi_olc.py dogruluk``
çıktısıdır (``ozet/dogruluk_<ad>_bag.json``: kol başına bağ listesi; her bağda ``kanal``, ``tur``,
``durum``, ``hukum``, ``ad``, ``kaynak``, ``die``). Kurtarılan ad ve DWARF adı yalnız koşu kökündeki
çıktılara yazılır; depoya giren belgeye yalnız sayı ve sınıf.

Alt komutlar
------------
* ``tablo``: kol × kanal × tür (``param`` / ``yerel``): bağ, eşlenen, gevşek doğru / yanlış,
  yargılanamayan, gevşek kesinlik ve Wilson %95 alt sınırı; ayrıca tekil kaynak değişkeni (DIE)
  düzeyinde aynı sayılar. ``type_based`` için ad kökü (``_N`` eki atılmış) başına kesinlik.
* ``sinif``: seçilen kanalların yanlış adlarını sınıflar (``tip_genel`` / ``yakin_rol`` /
  ``yanlis_rol``); sınıf tanımları aşağıdaki sabitlerde.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction import c_namer as _cn  # noqa: E402
from karadul.reconstruction.tarif.baglama import wilson  # noqa: E402

#: Tipten türeyen genel adlar: ``_TYPE_NAMING``'in önerdiği adlar (tek kaynak: ürün kodu).
TIP_GENEL_ADLAR: frozenset[str] = frozenset(s for _p, s, _c in _cn._TYPE_NAMING)
#: Ad sonundaki çakışma / sıra eki (``size_3``).
_EK = re.compile(r"_\d+$")
#: Yakın rol: iki adın sözcükleri arasında bu eşanlam kümelerinden biri ortaksa (gevşek ölçütün
#: kaçırdığı, rolü doğru anlatan ad adayı). Küme yalnız sınıflama içindir; ölçüt değildir.
ESANLAM: tuple[frozenset[str], ...] = (
    frozenset({"size", "len", "length", "n", "count", "cnt", "num", "nbytes", "sz"}),
    frozenset({"buf", "buffer", "data", "ptr", "p", "mem", "bytes"}),
    frozenset({"str", "s", "string", "name", "text", "msg", "message"}),
    frozenset({"file", "fp", "stream", "handle", "fd", "f"}),
    frozenset({"idx", "index", "i", "pos", "offset", "off"}),
    frozenset({"flag", "flags", "opt", "options", "mode"}),
    frozenset({"ctx", "context", "state", "st", "self", "obj"}),
    frozenset({"result", "ret", "rc", "status", "err", "error"}),
    frozenset({"cb", "callback", "fn", "func", "handler"}),
)


def ad_koku(ad: str) -> str:
    return _EK.sub("", ad or "")


def _sozcukler(ad: str) -> set[str]:
    parcalar = re.split(r"[_\W]+|(?<=[a-z])(?=[A-Z])", ad or "")
    return {p.lower() for p in parcalar if p}


def yanlis_sinif(ad: str, kaynak: str | None) -> str:
    """Yanlış bir adın sınıfı. ``tip_genel``: tipten türeyen genel ad (anlam taşımıyor);
    ``yakin_rol``: kaynaktaki adla ortak sözcük ya da eşanlam kümesi (ölçütün kaçırdığı olası doğru
    rol); ``yanlis_rol``: öbürü (başka bir role işaret ediyor)."""
    if ad_koku(ad) in TIP_GENEL_ADLAR:
        return "tip_genel"
    a, b = _sozcukler(ad_koku(ad)), _sozcukler(kaynak or "")
    if a & b:
        return "yakin_rol"
    for kume in ESANLAM:
        if a & kume and b & kume:
            return "yakin_rol"
    return "yanlis_rol"


def _kanal_adi(kanal: str) -> str:
    return kanal or "?"


def tablo(bag: dict) -> dict:
    """Kol × kanal × tür sayımı (bağ ve DIE düzeyi) + ``type_based`` ad kökü kesinliği."""
    say: dict = collections.defaultdict(collections.Counter)
    die: dict = collections.defaultdict(dict)
    kok: dict = collections.defaultdict(collections.Counter)
    for ikili, kollar in sorted(bag.items()):
        for kol, bagler in sorted(kollar.items()):
            for b in bagler:
                anahtar = (kol, _kanal_adi(b.get("kanal")), b.get("tur") or "?")
                s = say[anahtar]
                s["bag"] += 1
                if b.get("durum") != "eslendi" or not b.get("hukum"):
                    s["yargilanamayan"] += 1
                    continue
                s["eslendi"] += 1
                dogru = bool(b["hukum"].get("gevsek"))
                s["gevsek_dogru" if dogru else "gevsek_yanlis"] += 1
                d = die[anahtar]
                k = (ikili, b.get("die"))
                d[k] = d.get(k, False) or dogru
                if b.get("kanal", "").endswith("type_based"):
                    kk = kok[(kol, ad_koku(b.get("ad")))]
                    kk["eslendi"] += 1
                    kk["dogru"] += int(dogru)
    satirlar = []
    for (kol, kanal, tur), s in sorted(say.items()):
        n, k = s["eslendi"], s["gevsek_dogru"]
        d = die.get((kol, kanal, tur), {})
        dn, dk = len(d), sum(1 for v in d.values() if v)
        satirlar.append({
            "kol": kol, "kanal": kanal, "tur": tur, "bag": s["bag"], "eslendi": n,
            "gevsek_dogru": k, "gevsek_yanlis": s["gevsek_yanlis"],
            "yargilanamayan": s["yargilanamayan"],
            "kesinlik": round(k / n, 4) if n else None,
            "wilson_alt": round(wilson(k, n)[0], 4) if n else None,
            "die": dn, "die_dogru": dk,
            "die_wilson_alt": round(wilson(dk, dn)[0], 4) if dn else None,
        })
    koklar = [
        {"kol": kol, "ad_koku": ad, "eslendi": c["eslendi"], "dogru": c["dogru"],
         "wilson_alt": round(wilson(c["dogru"], c["eslendi"])[0], 4)}
        for (kol, ad), c in sorted(kok.items())
    ]
    return {"satirlar": satirlar, "type_based_ad_koku": koklar}


def sinif(bag: dict, kol: str, kanallar: list[str]) -> dict:
    """Kanal başına yanlış adların sınıf sayımı (hepsi; örnek seçimi yok)."""
    say: dict = collections.defaultdict(collections.Counter)
    for _ikili, kollar in sorted(bag.items()):
        for b in kollar.get(kol, []):
            kanal = _kanal_adi(b.get("kanal"))
            if kanal not in kanallar or b.get("durum") != "eslendi" or not b.get("hukum"):
                continue
            if b["hukum"].get("gevsek"):
                continue
            say[(kanal, b.get("tur") or "?")][yanlis_sinif(b.get("ad"), b.get("kaynak"))] += 1
    return {f"{k}|{t}": dict(sorted(c.items())) for (k, t), c in sorted(say.items())}


def _yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("tablo", "sinif"):
        q = alt.add_parser(ad)
        q.add_argument("--bag", required=True, type=Path, help="dogruluk_<ad>_bag.json")
        q.add_argument("--cikti", required=True, type=Path, help="yazılacak JSON")
        if ad == "sinif":
            q.add_argument("--kol", required=True)
            q.add_argument("--kanal", action="append", required=True)
    a = ap.parse_args(argv)
    bag = json.loads(a.bag.read_text(encoding="utf-8"))
    if a.komut == "tablo":
        _yaz(a.cikti, tablo(bag))
    else:
        _yaz(a.cikti, sinif(bag, a.kol, a.kanal))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
