"""GK-VT3: kitaplık verileri için imza tablosu — sayım ve önce → sonra kıyası.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKVT3.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-VT3_on_kayit.md``.

Komutlar (worktree kökünden; girdi kökleri salt okunur, çıktı ``--cikti`` altında)::

    python scripts/arge/gerikurma/veri_tablosu_olc.py sayim --ana <ANA> --s8-taban <KÖK> --cikti <ÇIKTI>
    python scripts/arge/gerikurma/veri_tablosu_olc.py kiyas --once <ÖLÇÜM> --sonra <ÖLÇÜM> --s8-taban <KÖK> \\
        --cikti <ÇIKTI> --ad <AD>

``sayim`` (hüküm 1): S8'in her çıktısında içe aktarılan veri simgeleri (``symbols.json``'da ``U``
türü, Ghidra'nın işlev listesinde olmayan ve veri dökümünde ``EXTERNAL`` blokta başvurulan kayıt),
adın koddaki yazımları ve her yazımın anlamı, bugünkü önsözün (K4) bu yazımı hangi biçimde
bildirdiği. Yazım sınıfları:

* ``dogrudan``: koddaki ad = simge adı (ELF: C adı; Mach-O: ham simge, C adı baştaki ``_`` atılınca);
* ``onek``: ``_`` + simge adı (ELF; Ghidra'nın örtüşme öneki, GK-VT2 ``ESLESME_ONEK``);
* ``c_adi``: Mach-O'da simge adından baştaki tek ``_`` atılmış ad;
* ``yuva``: ``PTR_<simge>_<adres>`` (GOT / ``__got`` yuvası: programın kendi verisi, değeri simgenin adresi).

``kiyas``: aynı girdi kökünde ``urun_onsoz_olc.py olc`` ile ölçülen iki koşunun (önce: main'in kodu,
sonra: bu paketin kodu) K4 ve K5 kollarını karşılaştırır: geçen dosya, düşen dosya (tek tek, hata
sınıfıyla), K5'te yazılan dönüşüm (toplam ve ifade türüne göre), ``veri_simgesi_degeri``
dönüşümlerinin yazıldığı ad (özgün birimde dönüşüm konumundaki belirteç; tablo adlarına göre).

Üçüncü taraf adları commit'lenmez: ad düzeyindeki ayrıntı yalnız ``--cikti`` altına yazılır; özet
yalnız tablo adlarını (standart C / POSIX / glibc / macOS libc) ve sayıları taşır.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import imza_tablosu as I  # noqa: E402

_UO_YOLU = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gk_vt3_urun_onsoz_olc", _UO_YOLU)
UO = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = UO   # dataclass'lar modülü sys.modules'ta arar
_spec.loader.exec_module(UO)
OO = UO.OO

VT3_YAZIM_DOGRUDAN = "dogrudan"
VT3_YAZIM_ONEK = "onek"
VT3_YAZIM_C_ADI = "c_adi"
VT3_YAZIM_YUVA = "yuva"
YAZIMLAR = (VT3_YAZIM_DOGRUDAN, VT3_YAZIM_ONEK, VT3_YAZIM_C_ADI, VT3_YAZIM_YUVA)
#: Yazımın anlamı (hüküm 1): değer (nesnenin kendisi) ya da yuva (değeri nesnenin adresi).
ANLAM = {VT3_YAZIM_DOGRUDAN: "deger", VT3_YAZIM_ONEK: "deger", VT3_YAZIM_C_ADI: "deger", VT3_YAZIM_YUVA: "yuva"}

_YUVA_RE = re.compile(r"^PTR_(.+)_[0-9a-fA-F]{6,}$")


def ice_aktarilan_veri(g) -> tuple[dict[str, dict], str | None]:
    """Çıktının içe aktarılan veri simgeleri: simge → döküm kaydı özeti; ve biçim."""
    islevler, semboller = UO._dokumler(g)
    islev_adlari = {str(f.get("name", "")) for f in islevler if isinstance(f, dict)}
    dokum = UO.veri_dokumu(g) or {}
    dis = {}
    for k in dokum.get("kayitlar") or []:
        if isinstance(k, dict) and k.get("blok") == "EXTERNAL" and k.get("erisim_genislikleri"):
            dis[str(k["ad"])] = k
    u = {str(s.get("name", "")) for s in semboller if isinstance(s, dict) and s.get("type") == "U"}
    sonuc = {}
    for ad in sorted(u):
        if ad in islev_adlari or ad not in dis:
            continue
        gen = dis[ad].get("erisim_genislikleri") or {}
        sonuc[ad] = {"erisim": {y: dict(sorted((gen.get(y) or {}).items())) for y in ("okuma", "yazma") if gen.get(y)},
                     "basvuru_sayisi": dis[ad].get("basvuru_sayisi")}
    return sonuc, UO.bicim(g)


def yazim_sinifi(belirtec: str, simgeler: dict[str, dict], bicim: str | None) -> tuple[str, str] | None:
    """Belirtecin içe aktarılan veri yazımı olup olmadığı: (simge, yazım sınıfı) ya da None."""
    if belirtec in simgeler:
        return belirtec, VT3_YAZIM_DOGRUDAN
    if bicim == I.BICIM_MACHO and "_" + belirtec in simgeler:
        return "_" + belirtec, VT3_YAZIM_C_ADI
    if belirtec.startswith("_") and belirtec[1:] in simgeler:
        return belirtec[1:], VT3_YAZIM_ONEK
    m = _YUVA_RE.match(belirtec)
    if m and m.group(1) in simgeler:
        return m.group(1), VT3_YAZIM_YUVA
    return None


def tablo_c_adi(simge: str, bicim: str | None) -> str | None:
    """Simgenin C adı tabloda varsa C adı (yoksa None)."""
    c = I.c_adi(simge, bicim)
    return c if c is not None and c in _VERI_TABLOSU() else None


def _tablo_etiketi(simge: str, bicim: str | None) -> str:
    """Özete yazılabilen ad: tablo adıysa C adı, değilse adsız sınıf."""
    c = I.c_adi(simge, bicim)
    if c is not None and (c in _VERI_TABLOSU() or c in getattr(I, "TABLOYA_GIRMEYEN_VERI", {})
                          or c in UO.VERI_IMZA_ADAYLARI):
        return c
    return "(tablo dışı)"


def _VERI_TABLOSU():
    """Tablo (main'in kodunda yok: hüküm 1'in sayımı tablodan önce koşar)."""
    return getattr(I, "VERI_TABLOSU", {})


def sayim(g, kol: str = "K4") -> dict:
    """Bir çıktının sayımı (hüküm 1)."""
    simgeler, bicim_ = ice_aktarilan_veri(g)
    birimler = OO.birimleri_oku(g.proje)
    u = UO.uret(kol, g, birimler)
    yazim = collections.Counter()           # (simge, sınıf) → başvuru
    birim = collections.Counter()           # (simge, sınıf) → birim
    adres = collections.Counter()           # (simge, sınıf) → `&` ile başvuru
    bildirim = collections.Counter()        # (simge, sınıf, kaynak, kural) → birim
    for anahtar in sorted(birimler):
        kod = B.kod_metni(birimler[anahtar])
        sayac = collections.Counter(m.group() for m in B._BELIRTEC_RE.finditer(kod))
        o = u.onsozler[anahtar]
        satirlar = {b.ad: b for b in o.bildirimler}
        kurallar = {v.ad: v.kural for v in o.veri_bicimleri}
        kullanim = {v.ad: v for v in o.veri_kullanimi}
        for t, n in sayac.items():
            ys = yazim_sinifi(t, simgeler, bicim_)
            if ys is None:
                continue
            yazim[ys] += n
            birim[ys] += 1
            if t in kullanim:
                adres[ys] += kullanim[t].adres
            b = satirlar.get(t)
            kaynak = b.kaynak if b is not None else "yazilmadi"
            tip = "-"
            if b is not None:
                tip = b.satir.replace(t, "AD").removeprefix("extern ").rstrip(";")
            bildirim[(*ys, f"{kaynak}|{kurallar.get(t, '-')}|{tip}")] += 1
    return {
        "etiket": g.etiket, "bicim": bicim_, "simge_sayisi": len(simgeler),
        "tablo_simgesi": sum(1 for s in simgeler if tablo_c_adi(s, bicim_)),
        "simgeler": {s: {**v, "c_adi": I.c_adi(s, bicim_), "tabloda": bool(tablo_c_adi(s, bicim_))}
                     for s, v in simgeler.items()},
        "yazim": {f"{s}|{y}": {"basvuru": yazim[(s, y)], "birim": birim[(s, y)], "adres_alma": adres[(s, y)],
                               "anlam": ANLAM[y]} for (s, y) in sorted(yazim)},
        "bildirim": {f"{s}|{y}|{k}": n for (s, y, k), n in sorted(bildirim.items())},
    }


def _adsiz_ozet(sonuclar: list[dict]) -> dict:
    """Commit'lenebilir özet: tablo adları ve sayılar (üçüncü taraf adı yok)."""
    tablo = collections.defaultdict(lambda: collections.Counter())
    sinif = collections.Counter()
    bildirim = collections.Counter()
    ikili = collections.Counter()
    for r in sonuclar:
        b = r["bicim"]
        for s in r["simgeler"]:
            ikili[_tablo_etiketi(s, b)] += 1
        for k, v in r["yazim"].items():
            s, y = k.rsplit("|", 1)
            e = _tablo_etiketi(s, b)
            tablo[e][f"{y}_basvuru"] += v["basvuru"]
            tablo[e][f"{y}_birim"] += v["birim"]
            tablo[e][f"{y}_adres_alma"] += v["adres_alma"]
            sinif[(y, "basvuru")] += v["basvuru"]
            sinif[(y, "birim")] += v["birim"]
        for k, n in r["bildirim"].items():
            s, y, kaynak, kural, tip = k.split("|", 4)
            e = _tablo_etiketi(s, b)
            bildirim[f"{e}|{y}|{kaynak}|{kural}|{tip}"] += n
    return {
        "ad_ikili_sayisi": dict(sorted(ikili.items())),
        "ad_yazim": {e: dict(sorted(c.items())) for e, c in sorted(tablo.items())},
        "sinif": {f"{y}|{a}": n for (y, a), n in sorted(sinif.items())},
        "bildirim_birim": dict(sorted(bildirim.items())),
        "cikti": [{"etiket": r["etiket"], "bicim": r["bicim"], "simge_sayisi": r["simge_sayisi"],
                   "tablo_simgesi": r["tablo_simgesi"]} for r in sonuclar],
    }


def komut_sayim(args: argparse.Namespace) -> int:
    cikti = UO._cikti_denetle(args.cikti, args.ana)
    sonuclar = []
    for g in UO.girdiler(args.ana, args.yalniz, args.s8_taban):
        print(f"[{datetime.datetime.now():%H:%M:%S}] sayım {g.etiket}", flush=True)
        sonuclar.append(sayim(g, args.kol))
    (cikti / f"sayim_{args.ad}_ayrinti.json").write_text(
        json.dumps(sonuclar, ensure_ascii=False, indent=1), encoding="utf-8")
    ozet = _adsiz_ozet(sonuclar)
    ozet["kunye"] = {"s8_taban": str(args.s8_taban), "kol": args.kol, "zaman": datetime.datetime.now().isoformat()}
    (cikti / f"sayim_{args.ad}.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(ozet["sinif"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# Kıyas (V1–V3)
# ---------------------------------------------------------------------------
def _kayitlar(kok: Path, kol: str, etiket: str) -> dict[str, dict]:
    yol = kok / kol / etiket.replace("/", "__") / "dosyalar.jsonl"
    if not yol.is_file():
        return {}
    return {r["dosya"]: r for r in (json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s)}


def _gecti(r: dict | None) -> bool:
    return bool(r) and r.get("durum") == "tamam" and r.get("hata_K") == 0


def _belirtec(metin_satirlari: list[str], satir: int, sutun: int) -> str | None:
    if not (1 <= satir <= len(metin_satirlari)):
        return None
    s = metin_satirlari[satir - 1]
    for m in re.finditer(r"[A-Za-z_]\w*", s):
        if m.start() <= sutun - 1 < m.end() or m.start() >= sutun - 1:
            return m.group()
    return None


def _hata_sinifi(r: dict) -> dict:
    c = collections.Counter()
    for h in r.get("hatalar") or []:
        c[str(h.get("sinif") or h.get("tur") or h.get("ileti", "")[:60])] += 1
    return dict(c.most_common(5))


def kiyas(once: Path, sonra: Path, s8_taban: Path, ana: Path) -> dict:
    sonuc = {"cikti": [], "dusen": [], "dusen_k5": []}
    top = collections.Counter()
    ifade = {"once": collections.Counter(), "sonra": collections.Counter()}
    veri_ad = {"once": collections.Counter(), "sonra": collections.Counter()}
    for g in UO.girdiler(ana, None, s8_taban):
        simgeler, bicim_ = ice_aktarilan_veri(g)
        birimler = None
        satir = {"etiket": g.etiket}
        for kol in ("K4", "K5"):
            o, s = _kayitlar(once, kol, g.etiket), _kayitlar(sonra, kol, g.etiket)
            go = {d for d, r in o.items() if _gecti(r)}
            gs = {d for d, r in s.items() if _gecti(r)}
            satir[kol] = {"olculen_once": len(o), "olculen_sonra": len(s), "gecen_once": len(go),
                          "gecen_sonra": len(gs), "yeni_gecen": len(gs - go), "dusen": len(go - gs)}
            top[(kol, "once")] += len(go)
            top[(kol, "sonra")] += len(gs)
            for d in sorted(go - gs):
                sonuc["dusen" if kol == "K4" else "dusen_k5"].append(
                    {"etiket": g.etiket, "kol": kol, "dosya": d, "hata_K": s.get(d, {}).get("hata_K"),
                     "durum": s.get(d, {}).get("durum"), "hata": _hata_sinifi(s.get(d, {}))})
            if kol == "K5":
                for yon, kk in (("once", o), ("sonra", s)):
                    n = 0
                    for d, r in kk.items():
                        for k in (r.get("donusum") or {}).get("kayitlar") or []:
                            n += 1
                            ifade[yon][k.get("ifade_turu")] += 1
                            if k.get("ifade_turu") == "veri_simgesi_degeri":
                                if birimler is None:
                                    birimler = {a: m.splitlines() for a, m in OO.birimleri_oku(g.proje).items()}
                                t = _belirtec(birimler.get(d, []), k.get("satir", 0), k.get("sutun", 0))
                                ys = yazim_sinifi(t, simgeler, bicim_) if t else None
                                veri_ad[yon]["ice_aktarilan:" + _tablo_etiketi(ys[0], bicim_) + "|" + ys[1]
                                             if ys else "ice_aktarilan_degil"] += 1
                    satir["K5"][f"donusum_{yon}"] = n
                    top[("donusum", yon)] += n
        sonuc["cikti"].append(satir)
    sonuc["toplam"] = {f"{a}|{b}": n for (a, b), n in sorted(top.items())}
    sonuc["donusum_ifade_turu"] = {k: dict(v.most_common()) for k, v in ifade.items()}
    sonuc["veri_degeri_donusumu_ad"] = {k: dict(v.most_common()) for k, v in veri_ad.items()}
    return sonuc


def komut_kiyas(args: argparse.Namespace) -> int:
    cikti = Path(args.cikti).expanduser()
    cikti.mkdir(parents=True, exist_ok=True)
    r = kiyas(Path(args.once), Path(args.sonra), args.s8_taban, args.ana)
    r["kunye"] = {"once": str(args.once), "sonra": str(args.sonra), "s8_taban": str(args.s8_taban)}
    (cikti / f"kiyas_{args.ad}_ayrinti.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    ozet = {k: v for k, v in r.items() if k not in ("dusen", "dusen_k5")}
    ozet["dusen_sayisi"] = len(r["dusen"])
    ozet["dusen_k5_sayisi"] = len(r["dusen_k5"])
    (cikti / f"kiyas_{args.ad}.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(r["toplam"], ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("sayim")
    p.add_argument("--ana", required=True, type=Path)
    p.add_argument("--s8-taban", required=True, type=Path)
    p.add_argument("--yalniz", action="append")
    p.add_argument("--kol", default="K4")
    p.add_argument("--cikti", required=True, type=Path)
    p.add_argument("--ad", default="s8")
    k = alt.add_parser("kiyas")
    k.add_argument("--ana", required=True, type=Path)
    k.add_argument("--s8-taban", required=True, type=Path)
    k.add_argument("--once", required=True, type=Path)
    k.add_argument("--sonra", required=True, type=Path)
    k.add_argument("--cikti", required=True, type=Path)
    k.add_argument("--ad", default="s8")
    args = ap.parse_args(argv)
    return {"sayim": komut_sayim, "kiyas": komut_kiyas}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
