#!/usr/bin/env python3
"""PK-4c: eski ``BinaryDiffer`` yolunun koda yazdığı adlar — ``_`` önekli yanlış ad, doğru ad, harita ↔ kod.

Ürünün kendi çıktısından (``urun_olc.harita_oku(…, "son")``: ``out/src/function_index.json`` → dosya → tanım
adı) ve ``urun_olc.degerlendir_elf`` hükmüyle (aynı GT, aynı nüfus, aynı atlama kuralları). Yalnız sayı yazar;
ad, adres listesi ya da GT adı çıktıya girmez (depo herkese açık).

Sınıflar (ikili başına):
  - ``toplam``: ad verilen / doğru / nüfusta doğru (``urun_olc --harita son`` ile aynı tanım);
  - ``yol``: kanalı ``birlestirici:bindiff_*`` olan adlar (eski ``BinaryDiffer`` yolu) — ad, doğru, ``_`` önekli,
    ``_`` önekli yanlış, biçim düzeyinde doğru (P-Ö1; karar dışı);
  - ``onekli_yanlis``: kodda ``_`` önekli ve yanlış bütün adlar (kanal kırılımıyla);
  - ``mesru_alt_cizgi``: kodda ``_`` ile başlayan ve bu yoldan GELMEYEN tanım adları (Ghidra'nın kendi adları
    dahil; ``kod_adi.kod_adlari``);
  - ``uyusmazlik``: FUN_ işlevlerinde kod adı ↔ ``out/naming_map.json`` ``mappings`` ve dizinin ``ad``'ı
    (yoksa Ghidra adı): uyuşmayan sayısı (PK-4b'nin ``uyusmazlik_say.py`` tanımı).
``fark`` iki kolun (önce → sonra) adres başına kod adı farkını sınıflar: bu yolun adı (önek soyuldu / başka),
başka kanalın adı değişti / geldi / gitti; hüküm geçişleri (doğru ↔ yanlış).

Worktree kökünden (ölçüm araçları bu ağacın ``scripts/measurement``'ından):
    PYTHONDONTWRITEBYTECODE=1 python scripts/arge/kimlik/onek_olc.py olc --kok <kol kökü> [--mac-veri …] --json <çıktı>
    PYTHONDONTWRITEBYTECODE=1 python scripts/arge/kimlik/onek_olc.py fark --once <kol kökü> --sonra <kol kökü> --json …
Kol kökü: ``<kök>/debian/<program>/<ikili>/ws/…`` ve / veya ``<kök>/mac/<program>/ws/…``.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional

REPO = Path(__file__).resolve().parents[3]
OLCUM = REPO / "scripts" / "measurement"
YOL_KANAL_ONEKI = "birlestirici:bindiff_"
VARSAYILAN_MAC_VERI = REPO / "workspaces" / "olcum_mac"
VARSAYILAN_INDIR = Path.home() / "karadul_olcum" / "downloads" / "debian13"


def urun_olc_yukle():
    for y in (str(OLCUM), str(REPO)):
        if y not in sys.path:
            sys.path.insert(0, y)
    if "urun_olc" in sys.modules:
        return sys.modules["urun_olc"]
    spec = importlib.util.spec_from_file_location("urun_olc", OLCUM / "urun_olc.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def yol_kanali_mi(kanal: Optional[str]) -> bool:
    return bool(kanal) and str(kanal).startswith(YOL_KANAL_ONEKI)


def onekli(ad: Optional[str]) -> bool:
    return isinstance(ad, str) and ad.startswith("_")


def kayit_ozeti(kayitlar: list[dict[str, Any]], dogru: str) -> dict[str, Any]:
    """``degerlendir_elf`` kayıtlarından yalnız sayılar."""
    yol = [k for k in kayitlar if yol_kanali_mi(k["kanal"])]
    onek_yanlis = Counter(k["kanal"] for k in kayitlar if onekli(k["ad"]) and k["durum"] != dogru)
    return {
        "toplam": {"ad_verilen": len(kayitlar), "dogru": sum(k["durum"] == dogru for k in kayitlar),
                   "nufusta_dogru": sum(k["nufusta"] and k["durum"] == dogru for k in kayitlar)},
        "yol": {"ad": len(yol), "dogru": sum(k["durum"] == dogru for k in yol),
                "nufusta": sum(k["nufusta"] for k in yol),
                "nufusta_dogru": sum(k["nufusta"] and k["durum"] == dogru for k in yol),
                "onekli": sum(onekli(k["ad"]) for k in yol),
                "onekli_yanlis": sum(onekli(k["ad"]) and k["durum"] != dogru for k in yol),
                "bicim_dogru": sum(bool(k.get("bicim")) for k in yol)},
        "onekli_yanlis": {"toplam": sum(onek_yanlis.values()), "kanal": dict(sorted(onek_yanlis.items()))},
    }


def _ghidra_adlari(static: Path) -> dict[int, str]:
    gf = json.loads((static / "ghidra_functions.json").read_text(encoding="utf-8"))
    adlar: dict[int, str] = {}
    for f in gf.get("functions", []):
        try:
            adlar.setdefault(int(str(f["address"]), 16), f["name"])
        except (KeyError, ValueError):
            continue
    return adlar


def uyusmazlik(ws: Path, ka: Any) -> dict[str, Any]:
    """FUN_ işlevlerinde kod adı ↔ çıktının ad haritası / dizini (yoksa Ghidra adı). Yalnız sayı."""
    out = ka.cikti_dizini(ws)
    gadi = _ghidra_adlari(ws / "static")
    kod, _ = ka.kod_adlari(out / "src" / "function_index.json")
    nm = json.loads((out / "naming_map.json").read_text(encoding="utf-8"))
    harita: dict[int, Optional[str]] = {}
    for k, r in (nm.get("mappings") or {}).items():
        if not isinstance(r, dict):
            continue
        adr = None
        if isinstance(r.get("address"), str):
            try:
                adr = int(r["address"], 16)
            except ValueError:
                adr = None
        if adr is None and k.startswith("FUN_"):
            adr = int(k[4:], 16)
        if adr is not None:
            harita[adr] = r.get("new_name")
    dizin = {int(r["adres"], 16): r["ad"] for r in (json.loads((out / "src" / "function_index.json")
                                                             .read_text(encoding="utf-8")).get("fonksiyonlar") or [])
             if r.get("ad")}
    say: Counter = Counter()
    for a, c in kod.items():
        g = gadi.get(a)
        if g is None or not g.startswith("FUN_"):
            continue
        say["olculen"] += 1
        say["harita"] += int(c != (harita.get(a) or g))
        say["dizin"] += int(c != (dizin.get(a) or g))
    return dict(sorted(say.items()))


def mesru_alt_cizgi(ws: Path, ka: Any, yol_adresleri: set[int]) -> dict[str, int]:
    """Kodda ``_`` ile başlayan ve bu yoldan gelmeyen tanım adları (Ghidra'nın kendi adı / ürünün adı)."""
    gadi = _ghidra_adlari(ws / "static")
    kod, _ = ka.kod_adlari(ka.dizin_yolu(ws))
    say: Counter = Counter()
    for a, c in kod.items():
        if not onekli(c) or a in yol_adresleri:
            continue
        say["ghidra_adi" if c == gadi.get(a) else "urun_adi"] += 1
    return {"toplam": sum(say.values()), **dict(sorted(say.items()))}


def ikili_kayitlari(uo: Any, e: Any, mac_veri: Path, indir: Path) -> tuple[list[dict[str, Any]], Any]:
    ks1 = uo.ks1
    genel, koken, _ = uo.harita_oku(e.kosu, uo.HARITA_SON)
    gt = ks1.gt_mac(e, mac_veri) if e.platform == ks1.PLATFORM_MAC else ks1.gt_elf(e, indir)
    gfonk = ks1._f1().load_ghidra_functions(Path(e.static) / "ghidra_functions.json")
    kayitlar, _ = uo.degerlendir_elf(genel, koken, gfonk, gt, e.platform)
    return kayitlar, gt


def _elfler(uo: Any, kok: Path) -> list[Any]:
    ks1 = uo.ks1
    mac = kok / "mac" if (kok / "mac").is_dir() else None
    deb = kok / "debian" if (kok / "debian").is_dir() else None
    return [e for e in ks1.elfleri_topla(mac, deb) if e.static is not None]


def olc(kok: Path, mac_veri: Path, indir: Path) -> dict[str, Any]:
    uo = urun_olc_yukle()
    ka = uo.kod_adi
    sonuc: dict[str, Any] = {}
    for e in _elfler(uo, kok):
        kayitlar, gt = ikili_kayitlari(uo, e, mac_veri, indir)
        ozet = kayit_ozeti(kayitlar, uo.DOGRU)
        yol_adr = {k["adres"] for k in kayitlar if yol_kanali_mi(k["kanal"])}
        ozet["nufus"] = len(gt.nufus)
        ozet["mesru_alt_cizgi"] = mesru_alt_cizgi(Path(e.kosu), ka, yol_adr)
        ozet["uyusmazlik"] = uyusmazlik(Path(e.kosu), ka)
        sonuc[f"{uo.ks1.birim_anahtari(e)}/{e.ad}"] = ozet
    return {"sema": "karadul-arge-pk4c-onek/1", "kok": str(kok), "ikililer": sonuc}


def fark_siniflari(once: dict[int, dict[str, Any]], sonra: dict[int, dict[str, Any]], dogru: str) -> dict[str, Any]:
    """İki kolun adres → kayıt sözlüğü (``degerlendir_elf`` kaydı). Yalnız sayı."""
    say: Counter = Counter()
    gecis: Counter = Counter()
    for a in sorted(set(once) | set(sonra)):
        o, s = once.get(a), sonra.get(a)
        yol_o = o is not None and yol_kanali_mi(o["kanal"])
        yol_s = s is not None and yol_kanali_mi(s["kanal"])
        yolda = yol_o or yol_s
        if o is not None and s is not None and o["ad"] == s["ad"] and o["kanal"] == s["kanal"]:
            say["ayni"] += 1
            continue
        on = "yol" if yolda else "obur_kanal"
        if o is None:
            say[f"{on}:yalniz_sonra"] += 1
        elif s is None:
            say[f"{on}:yalniz_once"] += 1
        elif o["ad"] == "_" + s["ad"]:
            say[f"{on}:onek_soyuldu"] += 1
        elif o["ad"] == s["ad"]:
            say[f"{on}:ad_ayni_kanal_farkli"] += 1
        else:
            say[f"{on}:ad_farkli"] += 1
        d_o = "yok" if o is None else ("dogru" if o["durum"] == dogru else "yanlis")
        d_s = "yok" if s is None else ("dogru" if s["durum"] == dogru else "yanlis")
        gecis[f"{on}:{d_o}->{d_s}"] += 1
    return {"siniflar": dict(sorted(say.items())), "gecis": dict(sorted(gecis.items()))}


def fark(once_kok: Path, sonra_kok: Path, mac_veri: Path, indir: Path) -> dict[str, Any]:
    uo = urun_olc_yukle()
    sonra_elf = {f"{uo.ks1.birim_anahtari(e)}/{e.ad}": e for e in _elfler(uo, sonra_kok)}
    sonuc: dict[str, Any] = {}
    for e in _elfler(uo, once_kok):
        ad = f"{uo.ks1.birim_anahtari(e)}/{e.ad}"
        if ad not in sonra_elf:
            continue
        k_o, _ = ikili_kayitlari(uo, e, mac_veri, indir)
        k_s, _ = ikili_kayitlari(uo, sonra_elf[ad], mac_veri, indir)
        sonuc[ad] = fark_siniflari({k["adres"]: k for k in k_o}, {k["adres"]: k for k in k_s}, uo.DOGRU)
    return {"sema": "karadul-arge-pk4c-onek-fark/1", "once": str(once_kok), "sonra": str(sonra_kok),
            "ikililer": sonuc}


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("olc")
    o.add_argument("--kok", type=Path, required=True)
    f = alt.add_parser("fark")
    f.add_argument("--once", type=Path, required=True)
    f.add_argument("--sonra", type=Path, required=True)
    for p in (o, f):
        p.add_argument("--mac-veri", type=Path, default=VARSAYILAN_MAC_VERI)
        p.add_argument("--debian-indir", type=Path, default=VARSAYILAN_INDIR)
        p.add_argument("--json", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.komut == "olc":
        sonuc = olc(a.kok, a.mac_veri, a.debian_indir)
    else:
        sonuc = fark(a.once, a.sonra, a.mac_veri, a.debian_indir)
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
