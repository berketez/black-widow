#!/usr/bin/env python3
"""PK-4d: eski ``BinaryDiffer`` yolunun yön kapısı, Ghidra adlı işlev kuralı ve tohum bağımsızlığı — ölçüm.

Alt komutlar (worktree kökünden; ölçüm araçları bu ağacın ``scripts/measurement``'ından):

``kanit --kok <kol kökü> --json <çıktı>``
    Ürünün kendi çıktısından, ikili başına: köken kaydının ``reference_evidence`` bölümünde ``kaynak: bindiff``
    satırları (neden başına sayı); yön kapısının kanıt satırına indirdiği C adlarının hükmü (``urun_olc.
    degerlendir_elf`` ile, aynı GT / nüfus / atlama kuralları: "koda yazılsaydı" doğru / yanlış); ürünün sayaçları
    (``pipeline_result.json``: yöntem kapısı, ad normalleştirme, ``bindiff_known_target``,
    ``bindiff_direction_gate``). Yalnız sayı; ad listesi yok (depo herkese açık).

``tohum --hedef-static <dir> --basvuru <ikili> --hedef-bicim elf|macho --agac <ürün ağacı> --json <çıktı>``
    Ürünün ``_config_source``'unu gerçek girdiyle (hedefin ``ghidra_functions.json`` / ``ghidra_strings.json``,
    başvurunun "düz" dizini) alt süreçte ``PYTHONHASHSEED`` 0 ve 1 ile koşar; ad haritası + kanıt satırları +
    sayaçların sha256'sını karşılaştırır. Ghidra'sız. ``--agac``: ürün kodunun ağacı (``PYTHONPATH``).

``param --once <kol kökü> --sonra <kol kökü> --json <çıktı>``
    Yerel / parametre ad haritasının (``param_naming_map.json``) iki kol arasındaki kaba farkı (yalnız sayı).

``ozet --once <onek_olc önce> --sonra <onek_olc sonra> --kanit <kanit sonra> --json <çıktı>``
    Yön başına havuz (ELF ← Mach-O, Mach-O ← Mach-O): eski yolun koda yazdığı ad önce / sonra ve kanıt satırına
    inen adların hükmü; Wilson alt sınırı ``baglama.wilson`` ile.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import onek_olc  # noqa: E402

REPO = onek_olc.REPO
SAYAC_ANAHTARLARI = ("bindiff_method_gate", "bindiff_name_normalization", "bindiff_known_target",
                     "bindiff_direction_gate", "bindiff_config_matches", "bindiff_matches")


def _pipeline_stats(ws: Path) -> dict[str, Any]:
    yol = ws / "reports" / "pipeline_result.json"
    if not yol.is_file():
        return {"durum": "veri_yok"}
    st = ((json.loads(yol.read_text(encoding="utf-8")).get("stages") or {}).get("reconstruct") or {}).get("stats") or {}
    cikti = {k: st.get(k) for k in SAYAC_ANAHTARLARI if k in st}
    yon = cikti.get("bindiff_direction_gate")
    if isinstance(yon, dict):     # ölçüm satırları tablodan; burada yalnız karar ve sayılar
        cikti["bindiff_direction_gate"] = {k: v for k, v in yon.items() if k not in ("olcum", "kaynak")}
    return cikti


def _kanit_satirlari(ws: Path) -> list[dict[str, Any]]:
    rec = ws / "reconstructed"
    for yol in (rec / "src" / "naming_provenance.json", rec / "reference_evidence.json"):
        if yol.is_file():
            bolum = json.loads(yol.read_text(encoding="utf-8")).get("reference_evidence") or []
            return [r for r in bolum if isinstance(r, dict) and r.get("kaynak") == "bindiff"]
    return []


def kanit(kok: Path, mac_veri: Path, indir: Path) -> dict[str, Any]:
    uo = onek_olc.urun_olc_yukle()
    ks1 = uo.ks1
    sonuc: dict[str, Any] = {}
    for e in onek_olc._elfler(uo, kok):
        ws = Path(e.kosu)
        satirlar = _kanit_satirlari(ws)
        neden = Counter(",".join(r.get("nedenler") or []) for r in satirlar)
        yon = [r for r in satirlar if "yon_kapisi" in (r.get("nedenler") or [])]
        gt = ks1.gt_mac(e, mac_veri) if e.platform == ks1.PLATFORM_MAC else ks1.gt_elf(e, indir)
        gfonk = ks1._f1().load_ghidra_functions(Path(e.static) / "ghidra_functions.json")
        genel = {r["anahtar"]: r["c_adi"] for r in yon if r.get("anahtar") and r.get("c_adi")}
        kayitlar, atlama = uo.degerlendir_elf(genel, {}, gfonk, gt, e.platform)
        dogru = sum(k["durum"] == uo.DOGRU for k in kayitlar)
        sonuc[f"{ks1.birim_anahtari(e)}/{e.ad}"] = {
            "kanit_satiri": {"toplam": len(satirlar), "neden": dict(sorted(neden.items()))},
            "yon_kapisi": {"satir": len(yon), "olculen": len(kayitlar), "dogru": dogru,
                           "yanlis": len(kayitlar) - dogru,
                           "nufusta_dogru": sum(k["nufusta"] and k["durum"] == uo.DOGRU for k in kayitlar),
                           "atlama": dict(sorted(atlama.items()))},
            "sayac": _pipeline_stats(ws),
        }
    return {"sema": "karadul-arge-pk4d-kanit/1", "kok": str(kok), "ikililer": sonuc}


# Alt süreçte koşan betik: ürünün ``_config_source``'u gerçek girdiyle
_TOHUM_BETIGI = r"""
import hashlib, json, sys
from pathlib import Path
from types import SimpleNamespace
from karadul.config import Config
from karadul.core.target import TargetType
from karadul.pipeline.steps import _feedback_naming_bindiff as FB
from karadul.analyzers.bindiff import BinaryDiffer
hedef_static, basvuru, bicim, tmp, kip = sys.argv[1:6]
cfg = Config()
cfg.binary_reconstruction.reference_binary = basvuru
if kip != "-":   # PK-4d devam: yön kapısının kipi (alan config.py yamasıyla gelir; "-" = alana dokunma)
    setattr(cfg.binary_reconstruction, "bindiff_yon_kapisi", kip)
tur = {"elf": TargetType.ELF_BINARY, "macho": TargetType.MACHO_BINARY}[bicim]
pc = SimpleNamespace(config=cfg, workspace=SimpleNamespace(get_stage_dir=lambda n: Path(tmp) / n),
                     target=SimpleNamespace(target_type=tur, path=None))
f = json.loads((Path(hedef_static) / "ghidra_functions.json").read_text(encoding="utf-8", errors="replace"))
s = json.loads((Path(hedef_static) / "ghidra_strings.json").read_text(encoding="utf-8", errors="replace"))
conf, names, stats = {}, {}, {}
FB._config_source(pc=pc, differ=BinaryDiffer(), target_func_data=f, target_str_data=s,
                  bindiff_confidence_map=conf, bindiff_names=names, stats=stats)
ev = sorted(stats.pop("bindiff_evidence", []), key=lambda r: json.dumps(r, sort_keys=True))
cikti = {"conf": sorted(conf.items()), "names": sorted(names.items()), "evidence": ev,
         "stats": {k: v for k, v in stats.items()}}
metin = json.dumps(cikti, sort_keys=True, default=str)
# sıra da sınanır: sözlüklerin yinelenme sırası (çıktı yazıcılarına giden sıra)
sira = json.dumps({"conf": list(conf), "names": list(names)}, default=str)
# koda giden adlar: içerik + yinelenme sırası (kanıt satırları ve sayaçlar hariç)
adlar = json.dumps({"conf": list(conf.items()), "names": list(names.items())}, default=str)
print(json.dumps({"sha": hashlib.sha256(metin.encode()).hexdigest()[:16],
                  "sira_sha": hashlib.sha256(sira.encode()).hexdigest()[:16],
                  "ad_sha": hashlib.sha256(adlar.encode()).hexdigest()[:16],
                  "ad": len(names), "kanit": len(ev),
                  "sayac": {k: stats.get(k) for k in ("bindiff_method_gate", "bindiff_known_target")},
                  "yon": {k: v for k, v in (stats.get("bindiff_direction_gate") or {}).items()
                          if k not in ("olcum", "kaynak")}}, sort_keys=True))
"""


def tohum(hedef_static: Path, basvuru: Path, bicim: str, agac: Path, tmp: Path,
          tohumlar: tuple[str, ...] = ("0", "1"), kip: str = "-") -> dict[str, Any]:
    sonuc: dict[str, Any] = {"agac": str(agac), "kip": kip, "tohumlar": {}}
    for t in tohumlar:
        env = dict(os.environ, PYTHONHASHSEED=t, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(agac))
        d = tmp / f"tohum{t}"
        d.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([sys.executable, "-c", _TOHUM_BETIGI, str(hedef_static), str(basvuru), bicim, str(d), kip],
                           cwd=str(agac), env=env, capture_output=True, text=True, timeout=1200)
        if p.returncode != 0:
            raise SystemExit(f"tohum {t}: {p.stderr[-1500:]}")
        sonuc["tohumlar"][t] = json.loads(p.stdout.strip().splitlines()[-1])
    shalar = {v["sha"] for v in sonuc["tohumlar"].values()}
    siralar = {v["sira_sha"] for v in sonuc["tohumlar"].values()}
    sonuc["fark"] = {"icerik": len(shalar) - 1, "sira": len(siralar) - 1,
                     "ad": len({v["ad_sha"] for v in sonuc["tohumlar"].values()}) - 1}
    return sonuc


def _param_haritasi(ws: Path) -> dict[str, dict[str, str]]:
    yol = ws / "reconstructed" / "param_naming_map.json"
    if not yol.is_file():
        return {}
    fonk = json.loads(yol.read_text(encoding="utf-8")).get("functions") or {}
    return {f: dict((r or {}).get("renames") or {}) for f, r in fonk.items() if isinstance(r, dict)}


def param(once_kok: Path, sonra_kok: Path) -> dict[str, Any]:
    """Yerel / parametre ad haritası (``param_naming_map.json``) kaba farkı: işlev anahtarı ve yeniden adlandırma
    sayısı (yalnız sayı; doğruluk ölçülmez). İşlev anahtarı işlevin adıdır: işlevin adı değişince anahtar da
    değişir (``yalniz_once`` / ``yalniz_sonra``)."""
    uo = onek_olc.urun_olc_yukle()
    sonra = {f"{uo.ks1.birim_anahtari(e)}/{e.ad}": e for e in onek_olc._elfler(uo, sonra_kok)}
    sonuc: dict[str, Any] = {}
    for e in onek_olc._elfler(uo, once_kok):
        ad = f"{uo.ks1.birim_anahtari(e)}/{e.ad}"
        if ad not in sonra:
            continue
        o, s = _param_haritasi(Path(e.kosu)), _param_haritasi(Path(sonra[ad].kosu))
        ortak = set(o) & set(s)
        say = Counter()
        for f in ortak:
            for p in set(o[f]) | set(s[f]):
                a_, b_ = o[f].get(p), s[f].get(p)
                say["ayni" if a_ == b_ else ("yalniz_once" if b_ is None else
                                              "yalniz_sonra" if a_ is None else "degisti")] += 1
        sonuc[ad] = {"islev": {"once": len(o), "sonra": len(s), "ortak": len(ortak),
                               "yalniz_once": len(set(o) - set(s)), "yalniz_sonra": len(set(s) - set(o))},
                     "ad_once": sum(len(v) for v in o.values()), "ad_sonra": sum(len(v) for v in s.values()),
                     "ortak_islevde": dict(sorted(say.items()))}
    return {"sema": "karadul-arge-pk4d-param/1", "once": str(once_kok), "sonra": str(sonra_kok), "ikililer": sonuc}


def _yon(ikili: str) -> str:
    return "macho<-macho" if ikili.startswith("mac/") else "elf<-macho"


def ozet(once: Path, sonra: Path, kanit_json: Path) -> dict[str, Any]:
    """Yön başına havuz: eski yolun koda yazdığı ad (önce / sonra; doğru, ad, Wilson alt) ve yön kapısının kanıt
    satırına indirdiği adların hükmü. Girdi: ``onek_olc olc`` çıktıları (önce, sonra) ve ``kanit`` çıktısı (sonra).
    Bütün hedefler başvurusu Mach-O olan çiftlerdir (ELF hedef ``debian/…``, Mach-O hedef ``mac/…``)."""
    sys.path.insert(0, str(REPO))
    from karadul.reconstruction.tarif.baglama import wilson
    o = json.loads(once.read_text(encoding="utf-8"))["ikililer"]
    s = json.loads(sonra.read_text(encoding="utf-8"))["ikililer"]
    k = json.loads(kanit_json.read_text(encoding="utf-8"))["ikililer"]
    havuz: dict[str, Counter] = {}
    for ad in sorted(set(o) & set(s)):
        h = havuz.setdefault(_yon(ad), Counter())
        h["program"] += 1
        h["once_dogru"] += o[ad]["yol"]["dogru"]
        h["once_ad"] += o[ad]["yol"]["ad"]
        h["sonra_dogru"] += s[ad]["yol"]["dogru"]
        h["sonra_ad"] += s[ad]["yol"]["ad"]
        if ad in k:
            h["kanit_dogru"] += k[ad]["yon_kapisi"]["dogru"]
            h["kanit_olculen"] += k[ad]["yon_kapisi"]["olculen"]
    cikti: dict[str, Any] = {}
    for yon, h in sorted(havuz.items()):
        satir: dict[str, Any] = dict(sorted(h.items()))
        for on in ("once", "sonra", "kanit"):
            n = h[f"{on}_ad"] if on != "kanit" else h["kanit_olculen"]
            satir[f"{on}_wilson_alt"] = round(wilson(h[f"{on}_dogru"], n)[0], 4) if n else None
        cikti[yon] = satir
    return {"sema": "karadul-arge-pk4d-ozet/1", "yonler": cikti,
            "ikililer": sorted(set(o) & set(s))}


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    k = alt.add_parser("kanit")
    k.add_argument("--kok", type=Path, required=True)
    k.add_argument("--mac-veri", type=Path, default=onek_olc.VARSAYILAN_MAC_VERI)
    k.add_argument("--debian-indir", type=Path, default=onek_olc.VARSAYILAN_INDIR)
    t = alt.add_parser("tohum")
    t.add_argument("--hedef-static", type=Path, required=True)
    t.add_argument("--basvuru", type=Path, required=True)
    t.add_argument("--hedef-bicim", choices=("elf", "macho"), required=True)
    t.add_argument("--agac", type=Path, default=REPO)
    t.add_argument("--gecici", type=Path, required=True, help="alt süreçlerin çalışma dizini (silinebilir)")
    t.add_argument("--kip", default="-", help="bindiff_yon_kapisi (kapali | acik); '-' = alana dokunma (öntanım)")
    pp = alt.add_parser("param")
    pp.add_argument("--once", type=Path, required=True)
    pp.add_argument("--sonra", type=Path, required=True)
    oz = alt.add_parser("ozet")
    oz.add_argument("--once", type=Path, required=True, help="onek_olc olc çıktısı (önce kolu)")
    oz.add_argument("--sonra", type=Path, required=True, help="onek_olc olc çıktısı (sonra kolu)")
    oz.add_argument("--kanit", type=Path, required=True, help="pk4d_olc kanit çıktısı (sonra kolu)")
    for p in (k, t, pp, oz):
        p.add_argument("--json", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.komut == "kanit":
        sonuc = kanit(a.kok, a.mac_veri, a.debian_indir)
    elif a.komut == "ozet":
        sonuc = ozet(a.once, a.sonra, a.kanit)
    elif a.komut == "param":
        sonuc = param(a.once, a.sonra)
    else:
        sonuc = tohum(a.hedef_static, a.basvuru, a.hedef_bicim, a.agac, a.gecici, kip=a.kip)
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
