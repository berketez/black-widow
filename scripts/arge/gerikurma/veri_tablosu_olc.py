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
    k4_hata = {"once": collections.Counter(), "sonra": collections.Counter()}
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
            if kol == "K4":
                # Hüküm 1: K4'te satırında içe aktarılan veri yazımı geçen (kendi) hatalar, ad ve sınıf başına.
                if birimler is None:
                    birimler = {a: m.splitlines() for a, m in OO.birimleri_oku(g.proje).items()}
                for yon, kk in (("once", o), ("sonra", s)):
                    for d, r in kk.items():
                        for h in r.get("hatalar") or []:
                            if h.get("yer") != "kendi":
                                continue
                            sat = birimler.get(d, [])
                            no = h.get("satir") or 0
                            metin = sat[no - 1] if 1 <= no <= len(sat) else ""
                            yazimlar = {yazim_sinifi(t, simgeler, bicim_) for t in re.findall(r"[A-Za-z_]\w*", metin)}
                            for ys in sorted(y for y in yazimlar if y):
                                k4_hata[yon][f"{_tablo_etiketi(ys[0], bicim_)}|{ys[1]}|{h.get('sinif')}"] += 1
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
    sonuc["k4_hata_satirinda_veri_yazimi"] = {k: dict(v.most_common()) for k, v in k4_hata.items()}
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


# ---------------------------------------------------------------------------
# K1 / K2 örneklemi (V4, V5): dönüşümü kalkan işlevler, aynı işlev iki nesneyle
# ---------------------------------------------------------------------------
VT3_ORNEK_TOHUM = 20261202
VT3_N_ISLEV = 150
KUME_ONCE = "once_donusumlu"     # önce: K5 gölgesi (dönüşümlü metin) + main'in K4 önsözü
KUME_SONRA = "sonra_tablolu"     # sonra: bu paketin K4 önsözü; metin özgün (dönüşüm kalmadıysa) ya da sonra K5 gölgesi


def _do():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "donusum_olc.py"
    spec = importlib.util.spec_from_file_location("gk_vt3_donusum_olc", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def komut_aday(args: argparse.Namespace) -> int:
    """Havuz: önce ve sonra K5'te geçen, sonra dönüşüm sayısı azalan dosyaların
    işlevleri. Tohumlu örneklem; her işlev iki nesneyle (önce / sonra) derlenir; K1 hükmü."""
    import concurrent.futures
    import time
    DO = _do()
    K2, CK = DO._k2_betigi(), DO._betik("cift_kumesi")
    once, sonra = args.once.expanduser().resolve(), args.sonra.expanduser().resolve()
    kok = args.kok.expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    t0, yuk0 = time.time(), DO._uptime()
    etiketler = [e for e in UO.S8_ETIKETLERI if not args.yalniz or e in args.yalniz]
    ciktilar = {e: DO.Cikti(e, args.s8_taban, K2) for e in etiketler}
    havuz: dict[str, list[dict]] = {}
    sonra_golge: dict[tuple[str, str], bool] = {}
    for e, c in ciktilar.items():
        o5, s5 = DO._kol(once, "K5", e), DO._kol(sonra, "K5", e)
        # Dönüşümü kalkan: önce K5'te dönüşümle geçen, sonra K5'te de geçen ve dönüşüm sayısı azalan dosya
        # (sonra K4'te dönüşümsüz geçenler dahil: onlarda sonra dönüşüm 0).
        dosyalar = sorted(d for d in DO._gecen(o5) & DO._gecen(s5)
                          if (o5[d].get("donusum") or {}).get("uygulanan", 0)
                          > (s5[d].get("donusum") or {}).get("uygulanan", 0))
        for d in dosyalar:
            sonra_golge[(e, d)] = bool((s5[d].get("donusum") or {}).get("uygulanan", 0))
        ek = {d: {"donusum": o5[d]["donusum"]["uygulanan"],
                  "donusum_sonra": (s5[d].get("donusum") or {}).get("uygulanan", 0),
                  "ifade_turleri": sorted({x["ifade_turu"] for x in o5[d]["donusum"]["kayitlar"]}),
                  "dallar": sorted({x["kural"] for x in o5[d]["donusum"]["kayitlar"]})} for d in dosyalar}
        havuz[e] = DO._islev_havuzu(c, dosyalar, KUME_ONCE, ek)
    adet = DO.orantili_adet({e: len(v) for e, v in havuz.items()}, args.n)
    secilen: list[dict] = []
    for e in etiketler:
        secilen += DO._sec(havuz[e], adet[e], f"{VT3_ORNEK_TOHUM}:{e}")
    kayitlar = [{**k, "kume": kume} for kume in (KUME_ONCE, KUME_SONRA) for k in secilen]
    birimler = sorted({(k["kume"], k["cikti"], k["dosya"]) for k in kayitlar})
    profiller = (*K2.kk.DERLEME_PROFILLERI, "k2")

    def derle(b: tuple[str, str, str]):
        kume, e, dosya = b
        c = ciktilar[e]
        a = e.replace("/", "__")
        if kume == KUME_ONCE:
            kaynak, onsoz = once / "K5" / a / UO.GOLGE_DIZINI / dosya, UO._onsoz_yolu(once / "K4" / a / "onsoz", dosya)
        else:
            kaynak = (sonra / "K5" / a / UO.GOLGE_DIZINI / dosya) if sonra_golge[(e, dosya)] else c.proje / dosya
            onsoz = UO._onsoz_yolu(sonra / "K4" / a / "onsoz", dosya)
        return b, DO.birimi_derle(CK, K2, c, kok, kume, dosya, kaynak, onsoz, profiller)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as h:
        derleme = dict(h.map(derle, birimler))
    cozuculer = {e: (K2.kk.BagliCozucu(c.ozgun, c.ad_adresi, simge_oneki=c.onek), K2.kk.objdump_coz(c.ham, c.ozgun))
                 for e, c in ciktilar.items()}
    for k in kayitlar:
        d = derleme[(k["kume"], k["cikti"], k["dosya"])]
        cozucu, komut = cozuculer[k["cikti"]]
        k["nesne_k2"] = d["nesne"].get("k2")
        k["derleme_hatasi"] = d["hata"]
        k["k1"] = DO.k1_hukmu(K2, ciktilar[k["cikti"]], cozucu, komut, d["nesne"], k["islev"],
                              int(k["adres"], 16), k["boyut"])
    ozet = {
        "tohum": VT3_ORNEK_TOHUM, "n": args.n, "adet": adet, "havuz": {e: len(v) for e, v in havuz.items()},
        "havuz_dosya": {e: len({k["dosya"] for k in v}) for e, v in havuz.items()},
        "birim": len(birimler),
        "birim_derlenen": {f"{kume}:{p}": sum(1 for (km, _, _), d in derleme.items() if km == kume and p in d["nesne"])
                           for kume in (KUME_ONCE, KUME_SONRA) for p in profiller},
        "k1": {kume: dict(collections.Counter(k["k1"]["hukum"] for k in kayitlar if k["kume"] == kume))
               for kume in (KUME_ONCE, KUME_SONRA)},
        "sure_sn": round(time.time() - t0, 1), "uptime_bas": yuk0, "uptime_son": DO._uptime(),
        "kayitlar": kayitlar,
    }
    DO._yaz(args.cikti, ozet)
    print({k: ozet[k] for k in ("adet", "birim", "k1", "sure_sn")})
    return 0


def komut_k2_kiyas(args: argparse.Namespace) -> int:
    """``donusum_olc.py k2`` çıktısında aynı işlevin önce / sonra hükmü (çift çift) ve `hükümsüz` nedenleri."""
    d = json.loads(Path(args.k2).read_text(encoding="utf-8"))
    cift: dict[tuple, dict[str, dict]] = collections.defaultdict(dict)
    for k in d["kayitlar"]:
        cift[(k["cikti"], k["dosya"], k["islev"], k["adres"])][k["kume"]] = k
    gecis = collections.Counter()
    neden = {KUME_ONCE: collections.Counter(), KUME_SONRA: collections.Counter()}
    hukum = {KUME_ONCE: collections.Counter(), KUME_SONRA: collections.Counter()}
    k1 = {KUME_ONCE: collections.Counter(), KUME_SONRA: collections.Counter()}
    yeni_fark = []
    for anahtar, v in sorted(cift.items()):
        if len(v) != 2:
            continue
        o, s = v[KUME_ONCE], v[KUME_SONRA]
        gecis[f"{o['hukum']} -> {s['hukum']}"] += 1
        for kume, x in ((KUME_ONCE, o), (KUME_SONRA, s)):
            hukum[kume][x["hukum"]] += 1
            k1[kume][x.get("k1")] += 1
            if x["hukum"] in ("hukumsuz", "hükümsüz"):
                neden[kume][(x.get("neden") or "").split(" (")[0][:60]] += 1
        if s["hukum"].startswith("fark_var") and not o["hukum"].startswith("fark_var"):
            yeni_fark.append({"cikti": anahtar[0], "islev": anahtar[2], "once": o["hukum"], "sonra": s["hukum"],
                              "kanal": s.get("kanal"), "ayrinti": (s.get("ayrinti") or "")[:300]})
    r = {"cift": sum(1 for v in cift.values() if len(v) == 2), "gecis": dict(gecis.most_common()),
         "hukum": {k: dict(v) for k, v in hukum.items()}, "k1": {k: dict(v) for k, v in k1.items()},
         "hukumsuz_neden": {k: dict(v.most_common()) for k, v in neden.items()},
         "yeni_fark_var": yeni_fark, "k2_kunye": {x: d.get(x) for x in ("hukum_imzasi_sha256", "sure_sn", "yuk_bas",
                                                                       "yuk_son", "kod_sha256")}}
    Path(args.cikti).write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: r[k] for k in ("cift", "gecis", "hukum", "hukumsuz_neden")}, ensure_ascii=False, indent=1))
    print("yeni fark_var:", len(yeni_fark))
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
    a = alt.add_parser("aday")
    a.add_argument("--s8-taban", required=True, type=Path)
    a.add_argument("--once", required=True, type=Path)
    a.add_argument("--sonra", required=True, type=Path)
    a.add_argument("--kok", required=True, type=Path)
    a.add_argument("--yalniz", action="append")
    a.add_argument("--n", type=int, default=VT3_N_ISLEV)
    a.add_argument("--is", dest="is_sayisi", type=int, default=2)
    a.add_argument("--cikti", required=True, type=Path)
    kk = alt.add_parser("k2_kiyas")
    kk.add_argument("--k2", required=True, type=Path)
    kk.add_argument("--cikti", required=True, type=Path)
    args = ap.parse_args(argv)
    return {"sayim": komut_sayim, "kiyas": komut_kiyas, "aday": komut_aday,
            "k2_kiyas": komut_k2_kiyas}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
