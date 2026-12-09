#!/usr/bin/env python3
"""PK-5: ayrık .debug kanalı (``dwarf_ayrik``) — ölçüm.

Ön kayıt ``docs/arge/2026-11-19_mythos/kimlik/PK-5_on_kayit.md``. Çıktıda ad geçmez (depo herkese açık): yalnız sayı,
build-id ve sha256.

Alt komutlar (worktree kökünden):

``oynat --s8-taban <kök> --dizin <debug kökü> --json <çıktı>``
    Ölçüm kolu (Ghidra'sız yeniden oynatma): S8 tabanının Debian ikilileri; tabanın ``ghidra_functions.json``'ı +
    ham ikili → ``add_k4_channels`` (yalnız ``dwarf_ayrik`` açık) → aday anahtarının adresi (Ghidra − delta) GT
    adresine; doğru = ad GT adlarından birine eşit ya da (GT'nin bütün adları derleyici ekliyse) klon tabanına eşit
    (``ks1_olc.capa_degerlendir``). GT ``function_f1``'in kuralıyla aynı ``.debug``'ın ``.symtab``'ından: ölçüm
    DÖNGÜSELDİR (amaç adres bağlama ve boru hattı). Kapsam paydası: GT'de olan (crt ve ihraç dışı), Ghidra'da o
    adreste adsız (jenerik) işlev.
    Aynı ikililerde yanlış build-id sınaması: her ikiliye bir sonrakinin ``.debug``'ı üç düzende verilir
    (``.build-id/xx/yyyy.debug`` yolu, ``<build-id>.debug``, ``x.debug``; bağlarla, geçici dizinde) → aday sayısı.

``urun --kok <kol kökü> --json <çıktı>``
    Ürünün kendi çıktısından, ikili başına: ``pipeline_result.json``'daki kanal künyesi
    (``naming_channels.dwarf_ayrik``) ve birleştiricinin köken kaydında kaynağı ``dwarf_ayrik`` olan kararlar
    (uygulanan / düşen, düşme nedeni).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts" / "measurement"))

import function_f1 as F  # noqa: E402
import ks1_olc as ks1  # noqa: E402

from karadul.analyzers import ayrik_debug as AD  # noqa: E402
from karadul.pipeline.steps import _feedback_naming_candidates as FC  # noqa: E402
from karadul.reconstruction.tarif.baglama import wilson  # noqa: E402

SEMA = "pk5_ayrik_debug_olc/1"
S8_DEBIAN = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
             "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd")
SRC = FC.SOURCE_SEPARATE_DEBUG


def _ws(kosu: Path) -> Path:
    adaylar = sorted((kosu / "ws" / "workspaces").glob("*/*"))
    if len(adaylar) != 1:
        raise SystemExit(f"{kosu}: {len(adaylar)} çalışma alanı")
    return adaylar[0]


def _ham(ws: Path) -> Path:
    d = [p for p in (ws / "raw").iterdir() if p.is_file() and p.name != "target_info.json"]
    if len(d) != 1:
        raise SystemExit(f"{ws}/raw: {len(d)} girdi")
    return d[0]


def _goruntu_tabani(ws: Path) -> int | None:
    try:
        taban = json.loads((ws / "static" / "ghidra_combined_results.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    v = (taban.get("program_info") or taban.get("summary", {}).get("program") or {}).get("image_base")
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 16)
    except (TypeError, ValueError):
        return None


def _w(k: int, n: int) -> dict[str, Any]:
    if n == 0:
        return {"k": 0, "n": 0, "oran": None, "wilson_alt": None}
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "oran": round(k / n, 4), "wilson_alt": round(lo, 4), "wilson_ust": round(hi, 4)}


def _kanal(index: FC.GhidraFunctionIndex, ikili: Path, dizinler: list[str]) -> tuple[dict, dict, float]:
    flags = {s: s == SRC for s in FC.K4_CHANNEL_FLAGS}
    adaylar: dict[str, list[Any]] = {}
    stats: dict[str, Any] = {}
    t0 = time.monotonic()
    FC.add_k4_channels(flags=flags, index=index, binary_path=ikili, pdb_symbols=[], pdb_status=None,
                       bn_functions=[], bn_status=None, trex_structs=[], trex_status=None,
                       debug_file_dirs=dizinler, candidates=adaylar, stats=stats)
    return adaylar, stats.get("naming_channels", {}).get(SRC, {}), round(time.monotonic() - t0, 3)


def oynat_bir(kosu: Path, dizin: Path) -> dict[str, Any]:
    ws = _ws(kosu)
    ikili = _ham(ws)
    fj = ws / "static" / "ghidra_functions.json"
    taban = _goruntu_tabani(ws)
    index = FC.load_ghidra_index(fj, binary_path=ikili, ghidra_image_base=taban)
    adaylar, ch, sure = _kanal(index, ikili, [str(dizin)])
    sonuc: dict[str, Any] = {"ikili_sha256": F.sha256_file(ikili), "ghidra_goruntu_tabani": taban,
                             "delta": index.delta, "ghidra_fonksiyonu": len(index.by_addr), "sure_sn": sure,
                             "kanal": {k: v for k, v in ch.items() if k != "dosya"},
                             "dosya_adi": Path(ch["dosya"]).name if ch.get("dosya") else None}
    if not ch.get("dosya"):
        return sonuc
    dbg = Path(ch["dosya"])
    gt = F.extract_gt(dbg, ikili)
    sonuc["debug_sha256"] = gt["debug_sha256"]
    gt_adres = {int(f["addr"], 16): f for f in gt["functions"]}
    ad2adres = {v: k for k, v in index.by_addr.items()}  # thunk_FUN_… anahtarları da
    dogru = yanlis = 0
    yanlis_sinif: Counter = Counter()
    satir: Counter = Counter()
    for anahtar, liste in adaylar.items():
        g_adres = ad2adres.get(anahtar)
        if g_adres is None:
            yanlis_sinif["anahtar_fun_degil"] += 1
            yanlis += 1
            continue
        f = gt_adres.get(g_adres - index.delta)
        ad = liste[0].name
        if f is None:
            yanlis += 1
            yanlis_sinif["gt_adresi_yok"] += 1
            continue
        h = ks1.capa_degerlendir(ad, f["names"], ks1.PLATFORM_DEBIAN)
        satir[h["satir"]] += 1
        if h["durum"] == ks1.DURUM_DOGRU:
            dogru += 1
        else:
            yanlis += 1
            yanlis_sinif[f"ad_farkli_{h['satir']}"] += 1
    # Kapsam paydası: GT'de (crt / ihraç dışı) olan ve Ghidra'da o adreste jenerik adlı işlev
    payda = kapsanan = 0
    aday_adresleri = {ad2adres[k] - index.delta for k in adaylar if k in ad2adres}
    for adres, f in gt_adres.items():
        if f.get("crt") or f.get("exported"):
            continue
        g = index.by_addr.get(adres + index.delta)
        if g is None or not FC._is_unnamed(g):
            continue
        payda += 1
        kapsanan += int(adres in aday_adresleri)
    sonuc.update(aday=len(adaylar), dogru=dogru, yanlis=yanlis, yanlis_sinif=dict(yanlis_sinif),
                 satir=dict(satir), kesinlik=_w(dogru, dogru + yanlis), kapsam=_w(kapsanan, payda),
                 gt_islev=len(gt_adres))
    return sonuc


def yanlis_bid(kosular: list[tuple[str, Path]]) -> dict[str, Any]:
    """Her ikiliye bir sonraki ikilinin .debug'ı üç düzende (bağ) verilir; aday sayısı ve durum."""
    dosyalar: dict[str, tuple[Path, str]] = {}
    hazir = []
    for anahtar, kosu in kosular:
        ws = _ws(kosu)
        ikili = _ham(ws)
        bid = AD.build_id(ikili)
        b = AD.debug_dosyasi_bul(bid, [str(Path.home() / "karadul_olcum" / "downloads" / "debian13")])
        if b.yol is None:
            continue
        dosyalar[anahtar] = (b.yol, bid)
        hazir.append((anahtar, ws, ikili, bid))
    sonuc: dict[str, Any] = {}
    for i, (anahtar, ws, ikili, bid) in enumerate(hazir):
        # build-id'si FARKLI olan bir sonraki ikili (aynı dosyanın kopyaları aynı build-id'yi taşır:
        # redis-check-aof = redis-check-rdb)
        sonrakiler = [hazir[(i + j) % len(hazir)] for j in range(1, len(hazir))]
        baska_anahtar = next((h[0] for h in sonrakiler if h[3] != bid), None)
        if baska_anahtar is None:
            sonuc[anahtar] = {"durum": "veri_yok", "neden": "farkli build-id'li dosya yok"}
            continue
        baska = dosyalar[baska_anahtar][0]
        gecici = Path(tempfile.mkdtemp(prefix="pk5_yanlis_"))
        try:
            hedef = gecici / ".build-id" / bid[:2] / f"{bid[2:]}.debug"
            hedef.parent.mkdir(parents=True)
            os.symlink(baska, hedef)
            os.symlink(baska, gecici / f"{bid}.debug")
            os.symlink(baska, gecici / "x.debug")
            fj = ws / "static" / "ghidra_functions.json"
            index = FC.load_ghidra_index(fj, binary_path=ikili, ghidra_image_base=_goruntu_tabani(ws))
            adaylar, ch, _s = _kanal(index, ikili, [str(gecici)])
            sonuc[anahtar] = {"verilen": baska_anahtar, "aday": len(adaylar), "durum": ch.get("durum"),
                              "neden": ch.get("neden"), "sayac": ch.get("sayac")}
        finally:
            shutil.rmtree(gecici, ignore_errors=True)
    return sonuc


def cmd_oynat(a: argparse.Namespace) -> int:
    kok = a.s8_taban.expanduser()
    ikililer: dict[str, Any] = {}
    kosular = []
    anahtarlar = (sorted(f"debian/{p.parent.name}/{p.name}" for p in (kok / "debian").glob("*/*") if p.is_dir())
                  if a.hepsi else S8_DEBIAN)
    for anahtar in anahtarlar:
        kosu = kok / anahtar
        if not (kosu / "BITTI").is_file():
            ikililer[anahtar] = {"durum": "veri_yok"}
            continue
        kosular.append((anahtar, kosu))
        try:
            ikililer[anahtar] = oynat_bir(kosu, a.dizin.expanduser())
        except (ValueError, OSError, SystemExit) as exc:   # GT kurulamadı (ör. soyulmamış girdi)
            ikililer[anahtar] = {"durum": "hata", "neden": f"{type(exc).__name__}: {exc}"[:200]}
    olculen = [v for v in ikililer.values() if "dogru" in v]
    top_d = sum(v["dogru"] for v in olculen)
    top_y = sum(v["yanlis"] for v in olculen)
    top_k = sum(v["kapsam"]["k"] for v in olculen)
    top_n = sum(v["kapsam"]["n"] for v in olculen)
    cikti = {"schema": SEMA, "olcum": "oynat", "s8_taban": str(kok), "dizin": str(a.dizin),
             "ikililer": ikililer,
             "toplam": {"ikili": len(olculen), "build_id_eslesen": sum(1 for v in ikililer.values()
                                                                        if v.get("kanal", {}).get("durum") == "calisti"),
                        "kesinlik": _w(top_d, top_d + top_y), "kapsam": _w(top_k, top_n),
                        "yanlis": top_y},
             "yanlis_build_id": yanlis_bid(kosular)}
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(cikti, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps(cikti["toplam"], ensure_ascii=False))
    yb = cikti["yanlis_build_id"]
    print(json.dumps({"yanlis_build_id_ikili": len(yb), "aday_toplam": sum(v.get("aday", 0) for v in yb.values()),
                      "durumlar": dict(Counter(f"{v.get('durum')}/{v.get('neden')}" for v in yb.values()))},
                     ensure_ascii=False))
    return 0


def _pipeline_kanal(ws: Path) -> dict[str, Any]:
    yol = ws / "reports" / "pipeline_result.json"
    if not yol.is_file():
        return {"durum": "veri_yok"}
    st = ((json.loads(yol.read_text(encoding="utf-8")).get("stages") or {}).get("reconstruct") or {}).get(
        "stats") or {}
    ch = dict((st.get("naming_channels") or {}).get(SRC) or {})
    if ch.get("dosya"):
        ch["dosya"] = Path(ch["dosya"]).name
    return ch


def _kararlar(ws: Path) -> dict[str, Any]:
    say: Counter = Counter()
    rec = ws / "reconstructed"
    yollar = sorted(rec.glob("src*/naming_provenance.json")) + sorted(rec.glob("name_merger_provenance*.json"))
    for yol in yollar:
        try:
            veri = json.loads(yol.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        kararlar = ((veri.get("name_merger") or {}).get("decisions") or {})
        for d in kararlar.values():
            if SRC not in (d.get("sources") or []):
                continue
            tek = d.get("sources") == [SRC]
            say[f"{yol.parent.name if yol.name == 'naming_provenance.json' else yol.stem}:"
                f"{'uygulandi' if d.get('dropped') is None else 'dustu:' + str(d.get('dropped'))}"
                f"{'' if tek else ':cok_kaynak'}"] += 1
    return dict(say)


def cmd_urun(a: argparse.Namespace) -> int:
    kok = a.kok.expanduser()
    ikililer: dict[str, Any] = {}
    for anahtar in S8_DEBIAN:
        kosu = kok / anahtar
        if not (kosu / "BITTI").is_file():
            continue
        ws = _ws(kosu)
        ikililer[anahtar] = {"kanal": _pipeline_kanal(ws), "kararlar": _kararlar(ws)}
    cikti = {"schema": SEMA, "olcum": "urun", "kok": str(kok), "ikililer": ikililer}
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(cikti, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps(cikti, ensure_ascii=False)[:3000])
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("oynat")
    o.add_argument("--s8-taban", type=Path, required=True)
    o.add_argument("--dizin", type=Path, default=Path.home() / "karadul_olcum" / "downloads" / "debian13")
    o.add_argument("--json", type=Path, required=True)
    o.add_argument("--hepsi", action="store_true", help="kökteki bütün Debian ikilileri (S8 yerine)")
    o.set_defaults(f=cmd_oynat)
    u = alt.add_parser("urun")
    u.add_argument("--kok", type=Path, required=True)
    u.add_argument("--json", type=Path, required=True)
    u.set_defaults(f=cmd_urun)
    a = ap.parse_args(argv)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
