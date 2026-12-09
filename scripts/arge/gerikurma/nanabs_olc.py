#!/usr/bin/env python3
"""NANABS: kayan nokta işleç başlığının S8 kıyasları (önsöz değişimi; ürünün kendi çıktısı ↔ ölçüm kolu).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/NANABS.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/NANABS_on_kayit.md``.

Alt komutlar (yalnız dosya okur; derleyici çağırmaz; girdi köklerine yazmaz):

* ``onsoz --once <kol kökü> --sonra <kol kökü> --kol K4P --cikti <json>``: ``urun_onsoz_olc.py olc``
  çıktılarında ikili başına önsöz dosyası farkı (değişen birim sayısı) ve ``onsoz_kume_sha256`` eşitliği.
* ``urun --once <derle dizini> --sonra <derle dizini> [--kol <kol kökü> --kol-adi K4P] --cikti <json>``:
  ürünün kendi çıktısının derlemesi (``kismi_erisim_olc.py derle``; ``<ikili>.jsonl``) önce → sonra: geçen,
  yeni geçen, düşen; verilirse ölçüm koluyla dosya dosya geçti / kaldı eşitliği.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

#: Ölçüm kolunun etiketi ↔ ürün koşusunun ikili anahtarı (urun_onsoz_olc.S8_ANAHTARLARI ile aynı eşleme).
S8 = {
    "debian/cat": "debian/coreutils/cat", "debian/sort": "debian/coreutils/sort",
    "debian/tree": "debian/tree/tree", "debian/sqlite3": "debian/sqlite3/sqlite3",
    "debian/htop": "debian/htop/htop", "debian/tmux": "debian/tmux/tmux",
    "debian/zstd": "debian/zstd/zstd", "mac/tmux": "mac/tmux",
}


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _yaz(cikti: Path, r: dict) -> None:
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(r.get("toplam", r), ensure_ascii=False))


def onsoz_farki(once: Path, sonra: Path, kol: str) -> dict:
    sonuc, toplam = {}, {"birim": 0, "degisen": 0, "kume_esit": 0, "ikili": 0}
    for e in S8:
        d = e.replace("/", "__")
        a, b = once / kol / d, sonra / kol / d
        if not (a / "ozet.json").is_file() or not (b / "ozet.json").is_file():
            continue
        fa = {p.name: p.read_bytes() for p in (a / "onsoz").iterdir()}
        fb = {p.name: p.read_bytes() for p in (b / "onsoz").iterdir()}
        degisen = sorted(n for n in fa.keys() | fb.keys() if fa.get(n) != fb.get(n))
        ka = json.loads((a / "ozet.json").read_text(encoding="utf-8")).get("onsoz_kume_sha256")
        kb = json.loads((b / "ozet.json").read_text(encoding="utf-8")).get("onsoz_kume_sha256")
        sonuc[e] = {"birim": len(fa), "degisen": len(degisen), "kume_esit": ka == kb}
        toplam["birim"] += len(fa)
        toplam["degisen"] += len(degisen)
        toplam["kume_esit"] += ka == kb
        toplam["ikili"] += 1
    return {"kol": kol, "ikililer": sonuc, "toplam": toplam}


def _kol_gecen(kol_koku: Path, kol: str, e: str) -> dict[str, bool]:
    y = kol_koku / kol / e.replace("/", "__") / "dosyalar.jsonl"
    return {r["dosya"]: r.get("durum") == "tamam" and r.get("hata_K") == 0 for r in _jsonl(y)}


def urun_kiyasi(once: Path, sonra: Path, kol_koku: Path | None, kol: str | None) -> dict:
    sonuc = {}
    toplam = {"dosya": 0, "gecen_once": 0, "gecen_sonra": 0, "yeni": 0, "dusen": 0, "kol_fark": 0}
    for e, a in S8.items():
        ad = a.replace("/", "__") + ".jsonl"
        if not (once / ad).is_file() or not (sonra / ad).is_file():
            continue
        ra = {r["birim"]: r for r in _jsonl(once / ad)}
        rb = {r["birim"]: r for r in _jsonl(sonra / ad)}
        ga = {k for k, r in ra.items() if r["gecti"]}
        gb = {k for k, r in rb.items() if r["gecti"]}
        s = {"dosya": len(rb), "gecen": [len(ga), len(gb)], "yeni": sorted(gb - ga), "dusen": sorted(ga - gb)}
        if kol_koku is not None and kol is not None:
            kg = _kol_gecen(kol_koku, kol, e)
            fark = sorted(k for k in rb if kg.get(k) != rb[k]["gecti"])
            s["kol_gecen"] = sum(kg.values())
            s["kol_fark"] = fark
            toplam["kol_fark"] += len(fark)
        sonuc[e] = s
        toplam["dosya"] += len(rb)
        toplam["gecen_once"] += len(ga)
        toplam["gecen_sonra"] += len(gb)
        toplam["yeni"] += len(gb - ga)
        toplam["dusen"] += len(ga - gb)
    return {"kol": kol, "ikililer": sonuc, "toplam": toplam}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("onsoz")
    o.add_argument("--once", required=True, type=Path)
    o.add_argument("--sonra", required=True, type=Path)
    o.add_argument("--kol", default="K4P")
    o.add_argument("--cikti", required=True, type=Path)
    u = alt.add_parser("urun")
    u.add_argument("--once", required=True, type=Path)
    u.add_argument("--sonra", required=True, type=Path)
    u.add_argument("--kol", type=Path, default=None, help="ölçüm kolunun --cikti kökü (dosya dosya kıyas)")
    u.add_argument("--kol-adi", default=None)
    u.add_argument("--cikti", required=True, type=Path)
    a = ap.parse_args(argv)
    if a.komut == "onsoz":
        _yaz(a.cikti, onsoz_farki(a.once.expanduser(), a.sonra.expanduser(), a.kol))
    else:
        _yaz(a.cikti, urun_kiyasi(a.once.expanduser(), a.sonra.expanduser(),
                                  a.kol.expanduser() if a.kol else None, a.kol_adi))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
