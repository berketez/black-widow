#!/usr/bin/env python3
"""GK-G1: P-code işleç çağrılarının envanteri ve önce → sonra kıyası.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKG1.md``. Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-G1_on_kayit.md``.

Alt komutlar
------------
* ``envanter``: proje çıktısının ``src/**/*.c`` metninde (yorum / dizgi / önişlemci satırı
  boşaltılmış: ``bildirim.kod_metni``) adı P-code işleç desenine uyan çağrıların tam sayımı:
  ad, aile, genişlik eki, çağrı, dosya, ikili. Adı desene uyan ama programın kendi işlevi olan
  (Ghidra işlev dökümünde ya da projede tanımlı) adlar ayrı sayılır (çakışma). Çağrı olmayan
  geçişler de sayılır.
* ``kiyas``: ``urun_onsoz_olc.py olc`` çıktılarından iki kol (önce, sonra): ilk hatası işleç
  sınıfı olan dosya, herhangi bir işleç hatası taşıyan dosya, geçen dosya, düşen dosya.

Hiçbir şey çalıştırılmaz: yalnız dosya okunur. Girdi köklerine yazılmaz.

Komutlar::

    python scripts/arge/gerikurma/pcode_isleci_olc.py envanter --s8-taban <ANA>/s8_taban_716ae688 \
        --ek mac/Ollama=<ANA>/ollama_ba_kapali --cikti <GKG1>/ozet/envanter
    python scripts/arge/gerikurma/pcode_isleci_olc.py kiyas --once <olcum>/K4 --sonra <olcum>/K4G \
        --cikti <GKG1>/ozet
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402

#: Geniş desen: bildirim.py / derlenebilirlik.py'nin ad ailesinin (``_PCODE_RE``) kökleri.
#: Kök + isteğe bağlı genişlik eki; ikisi de envanterde ayrı sütun.
ISLEC_KOKLERI = ("CONCAT", "SUB", "ZEXT", "SEXT", "CARRY", "SCARRY", "SBORROW", "POPCOUNT", "LZCOUNT",
                 "NAN", "ABS", "SQRT", "ROUND", "CEIL", "FLOOR", "TRUNC", "FLOAT2FLOAT", "INT2FLOAT")
_GENIS_RE = re.compile(r"\b(" + "|".join(sorted(ISLEC_KOKLERI, key=len, reverse=True)) + r")(\d*)\b")
#: S8 anahtarları (urun_onsoz_olc.py ile aynı; kopyası değil, oradan okunur).
_UOO = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"


def _s8_anahtarlari() -> dict[str, str]:
    import importlib.util
    if "gk_g1_uoo" not in sys.modules:
        spec = importlib.util.spec_from_file_location("gk_g1_uoo", _UOO)
        m = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        sys.modules["gk_g1_uoo"] = m      # dataclass tanımı modülü sys.modules'te arar
        spec.loader.exec_module(m)
    return dict(sys.modules["gk_g1_uoo"].S8_ANAHTARLARI)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sonraki(kod: str, i: int) -> str:
    while i < len(kod) and kod[i] in " \t\r\n":
        i += 1
    return kod[i] if i < len(kod) else ""


def _program_islevleri(alan: Path) -> set[str]:
    statik = sorted(alan.glob("ws/workspaces/*/*/static"))
    if len(statik) != 1:
        return set()
    d = json.loads((statik[0] / "ghidra_functions.json").read_text(encoding="utf-8"))
    return {f.get("name") for f in (d.get("functions", []) if isinstance(d, dict) else d) if f.get("name")}


def birim_envanteri(metin: str) -> tuple[collections.Counter, collections.Counter]:
    """(çağrı adı → sayı, çağrı olmayan geçiş adı → sayı)."""
    kod = B.kod_metni(metin)
    cagri: collections.Counter = collections.Counter()
    diger: collections.Counter = collections.Counter()
    for m in _GENIS_RE.finditer(kod):
        bas = m.start()
        if bas > 0 and (kod[bas - 1].isalnum() or kod[bas - 1] == "_"):
            continue
        ad = m.group(0)
        if _sonraki(kod, m.end()) == "(":
            cagri[ad] += 1
        else:
            diger[ad] += 1
    return cagri, diger


def koku_say(etiket: str, proje: Path, alan: Path) -> dict:
    src = proje / "src"
    cagri: collections.Counter = collections.Counter()
    dosya: dict[str, set[str]] = collections.defaultdict(set)
    diger: collections.Counter = collections.Counter()
    tanimli: dict[str, set[str]] = collections.defaultdict(set)
    birim = 0
    for p in sorted(src.rglob("*.c")):
        birim += 1
        metin = p.read_text(encoding="utf-8", errors="replace")
        c, d = birim_envanteri(metin)
        k = str(p.relative_to(proje))
        for ad, n in c.items():
            cagri[ad] += n
            dosya[ad].add(k)
        diger.update(d)
        for t in B.birim_tanimlari(metin, k):
            if _GENIS_RE.fullmatch(t.ad):
                tanimli[t.ad].add(k)
    program = _program_islevleri(alan)
    cakisma_dokum = sorted(a for a in program if _GENIS_RE.fullmatch(a))
    return {
        "etiket": etiket, "birim": birim,
        "cagri": dict(sorted(cagri.items())),
        "dosya": {a: len(v) for a, v in sorted(dosya.items())},
        "herhangi_isleclu_dosya": len(set().union(*dosya.values())) if dosya else 0,
        "cagri_olmayan_gecis": dict(sorted(diger.items())),
        "cakisma_dokumde_islev": cakisma_dokum,
        "cakisma_projede_tanim": {a: len(v) for a, v in sorted(tanimli.items())},
        "cakisma_cagrilan": sorted(a for a in cagri if a in program or a in tanimli),
        "_dosyalar": {a: sorted(v) for a, v in sorted(dosya.items())},
    }


def aile_ve_ek(ad: str) -> tuple[str, str]:
    m = _GENIS_RE.fullmatch(ad)
    assert m is not None, ad
    return m.group(1), m.group(2)


def toplu_tablo(kokler: list[dict]) -> dict:
    """Ad → {aile, ek, çağrı, dosya, ikililer}; aile → toplam."""
    ad: dict[str, dict] = {}
    for k in kokler:
        for a, n in k["cagri"].items():
            x = ad.setdefault(a, {"aile": aile_ve_ek(a)[0], "ek": aile_ve_ek(a)[1], "cagri": 0, "dosya": 0,
                                  "ikili": []})
            x["cagri"] += n
            x["dosya"] += k["dosya"][a]
            x["ikili"].append(k["etiket"])
    aile: dict[str, dict] = {}
    for a, x in ad.items():
        y = aile.setdefault(x["aile"], {"ad": 0, "cagri": 0, "dosya_toplam": 0})
        y["ad"] += 1
        y["cagri"] += x["cagri"]
        y["dosya_toplam"] += x["dosya"]
    return {"ad": dict(sorted(ad.items())), "aile": dict(sorted(aile.items()))}


def _girdiler(args: argparse.Namespace) -> list[tuple[str, Path, Path]]:
    out = []
    if args.s8_taban is not None:
        for e, a in _s8_anahtarlari().items():
            out.append((e, args.s8_taban / a / "out" / "src", args.s8_taban / a))
    for x in args.ek or []:
        e, _, yol = x.partition("=")
        yol = Path(yol).expanduser()
        out.append((e, yol / "out" / "src", yol))
    return out


def komut_envanter(args: argparse.Namespace) -> int:
    cikti = args.cikti.expanduser().resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    kokler = []
    for e, proje, alan in _girdiler(args):
        if not (proje / "src").is_dir():
            raise SystemExit(f"girdi yok (DUR, bildir): {proje}")
        k = koku_say(e, proje, alan)
        print(f"{e}: birim {k['birim']}, işleçli dosya {k['herhangi_isleclu_dosya']}, "
              f"çağrı {sum(k['cagri'].values())}, ad {len(k['cagri'])}, çakışma {k['cakisma_cagrilan']}", flush=True)
        kokler.append(k)
    gruplar = {"S8": [k for k in kokler if not k["etiket"].startswith("mac/Ollama")],
               "Ollama": [k for k in kokler if k["etiket"].startswith("mac/Ollama")]}
    sonuc = {
        "kunye": {"betik_sha256": _sha(Path(__file__).read_bytes()),
                  "bildirim_sha256": _sha(Path(B.__file__).read_bytes()),
                  "zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                  "girdiler": [[e, str(p)] for e, p, _ in _girdiler(args)]},
        "kokler": [{k: v for k, v in x.items() if k != "_dosyalar"} for x in kokler],
        "toplu": {g: toplu_tablo(ks) for g, ks in gruplar.items() if ks},
    }
    (cikti / "envanter.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    # Dosya listeleri (üçüncü taraf yol adları) yalnız koşu kökünde.
    (cikti / "envanter_dosyalar.json").write_text(json.dumps(
        {x["etiket"]: x["_dosyalar"] for x in kokler}, ensure_ascii=False, indent=1), encoding="utf-8")
    (cikti / "envanter.md").write_text(envanter_md(sonuc), encoding="utf-8")
    print(f"envanter: {cikti / 'envanter.md'}")
    return 0


def envanter_md(r: dict) -> str:
    out = ["# GK-G1 — P-code işleç çağrılarının envanteri\n"]
    for g, t in r["toplu"].items():
        ks = [k for k in r["kokler"] if (k["etiket"].startswith("mac/Ollama")) == (g == "Ollama")]
        out.append(f"\n## {g} (birim {sum(k['birim'] for k in ks)}; herhangi bir işleç çağrısı taşıyan dosya "
                   f"{sum(k['herhangi_isleclu_dosya'] for k in ks)})\n")
        out.append("| Aile | ad | çağrı | dosya (ad başına toplam) |")
        out.append("|---|---|---|---|")
        for a, y in t["aile"].items():
            out.append(f"| {a} | {y['ad']} | {y['cagri']} | {y['dosya_toplam']} |")
        out.append("\n| Ad | aile | ek | çağrı | dosya | ikili |")
        out.append("|---|---|---|---|---|---|")
        for a, x in sorted(t["ad"].items(), key=lambda kv: (-kv[1]["cagri"], kv[0])):
            out.append(f"| `{a}` | {x['aile']} | {x['ek'] or '—'} | {x['cagri']} | {x['dosya']} | "
                       f"{', '.join(x['ikili'])} |")
    out.append("\n## Çakışma (adı desene uyan program işlevi) ve çağrı olmayan geçiş\n")
    out.append("| Çıktı | dökümde desene uyan işlev | projede tanımlı | çağrılan ve program işlevi | çağrı olmayan geçiş |")
    out.append("|---|---|---|---|---|")
    for k in r["kokler"]:
        out.append(f"| {k['etiket']} | {', '.join(k['cakisma_dokumde_islev']) or '—'} | "
                   f"{json.dumps(k['cakisma_projede_tanim'], ensure_ascii=False)} | "
                   f"{', '.join(k['cakisma_cagrilan']) or '—'} | "
                   f"{json.dumps(k['cagri_olmayan_gecis'], ensure_ascii=False)} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Kıyas
# ---------------------------------------------------------------------------
PCODE_AILESI = "ghidra_pcode_isleci"


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _gecen(r: dict) -> bool:
    return r.get("durum") == "tamam" and r.get("hata_K") == 0


def _ilk_islec(r: dict) -> bool:
    h = r.get("hatalar") or []
    return bool(h) and h[0].get("aile") == PCODE_AILESI


def _islec_hatasi(r: dict) -> int:
    n = 0
    for a, k in (r.get("sayim") or {}).items():
        if f"'{PCODE_AILESI}'" in a:
            n += k
    return n


def kol_kiyasi(once: Path, sonra: Path) -> dict:
    sonuc = []
    for d in sorted(p.name for p in once.iterdir() if (p / "dosyalar.jsonl").is_file()):
        a = {r["dosya"]: r for r in _jsonl(once / d / "dosyalar.jsonl")}
        b_yol = sonra / d / "dosyalar.jsonl"
        if not b_yol.is_file():
            continue
        b = {r["dosya"]: r for r in _jsonl(b_yol)}
        ga = {k for k, r in a.items() if _gecen(r)}
        gb = {k for k, r in b.items() if _gecen(r)}
        sonuc.append({
            "cikti": d, "dosya": len(a),
            "gecen": [len(ga), len(gb)],
            "yeni_gecen": sorted(gb - ga), "dusen": sorted(ga - gb),
            "ilk_hatasi_islec": [sum(_ilk_islec(r) for r in a.values()), sum(_ilk_islec(r) for r in b.values())],
            "islec_hatali_dosya": [sum(_islec_hatasi(r) > 0 for r in a.values()),
                                   sum(_islec_hatasi(r) > 0 for r in b.values())],
            "islec_hatasi": [sum(_islec_hatasi(r) for r in a.values()), sum(_islec_hatasi(r) for r in b.values())],
            "hata_K": [sum(r.get("hata_K", 0) for r in a.values() if r.get("durum") == "tamam"),
                       sum(r.get("hata_K", 0) for r in b.values() if r.get("durum") == "tamam")],
            # ilk hatası işleç olan dosyaların sonra koldaki ilk hata sınıfı (ikinci hata görünür olur)
            "ilk_islec_sonra_ilk_sinif": dict(collections.Counter(
                ("gecti" if _gecen(b[k]) else
                 f"{(b[k].get('hatalar') or [{}])[0].get('sinif')}[{(b[k].get('hatalar') or [{}])[0].get('aile')}]")
                for k, r in a.items() if _ilk_islec(r) and k in b).most_common()),
        })
    return {"ciktilar": sonuc}


def kiyas_md(r: dict, once_ad: str, sonra_ad: str) -> str:
    out = [f"# GK-G1 kıyası — {once_ad} → {sonra_ad}\n",
           "| Çıktı | dosya | geçen | yeni geçen | düşen | ilk hatası işleç | işleç hatalı dosya | işleç hatası | hata K |",
           "|---|---|---|---|---|---|---|---|---|"]

    def satir(et, xs):
        t = lambda f, i: sum(x[f][i] for x in xs)  # noqa: E731
        out.append(f"| {et} | {sum(x['dosya'] for x in xs)} | {t('gecen', 0)} → **{t('gecen', 1)}** | "
                   f"{sum(len(x['yeni_gecen']) for x in xs)} | {sum(len(x['dusen']) for x in xs)} | "
                   f"{t('ilk_hatasi_islec', 0)} → {t('ilk_hatasi_islec', 1)} | "
                   f"{t('islec_hatali_dosya', 0)} → {t('islec_hatali_dosya', 1)} | "
                   f"{t('islec_hatasi', 0)} → {t('islec_hatasi', 1)} | {t('hata_K', 0)} → {t('hata_K', 1)} |")
    for x in r["ciktilar"]:
        satir(x["cikti"], [x])
    if len(r["ciktilar"]) > 1:
        satir("**toplam**", r["ciktilar"])
    c: collections.Counter = collections.Counter()
    for x in r["ciktilar"]:
        c.update(x["ilk_islec_sonra_ilk_sinif"])
    out.append(f"\nİlk hatası işleç olan dosyaların sonra koldaki durumu: {json.dumps(dict(c.most_common()), ensure_ascii=False)}\n")
    return "\n".join(out) + "\n"


def komut_kiyas(args: argparse.Namespace) -> int:
    r = kol_kiyasi(args.once.expanduser().resolve(), args.sonra.expanduser().resolve())
    hedef = args.cikti.expanduser().resolve()
    hedef.mkdir(parents=True, exist_ok=True)
    ad = f"{args.once.name}_{args.sonra.name}"
    (hedef / f"kiyas_{ad}.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (hedef / f"kiyas_{ad}.md").write_text(kiyas_md(r, args.once.name, args.sonra.name), encoding="utf-8")
    print((hedef / f"kiyas_{ad}.md").read_text(encoding="utf-8"))
    return 0


# ---------------------------------------------------------------------------
# K2 örneklemi (GK-DÖ1'in yöntemi: korumalı derleme, K2 profili; öykünme ``donusum_olc.py k2``)
# ---------------------------------------------------------------------------
G1_ORNEK_TOHUM = 20261203
K2_ORNEK_EN_AZ = 30
AILE_ORNEK_EN_AZ = 2
KUME_K4P = "k4p_yeni"      # K4 → K4P yeni geçen dosyalar (özgün metin, K4P önsözü)
KUME_K5P = "k5p_yeni"      # K5 → K5P yeni geçen, K4P'de geçmeyen (dönüşümlü gölge metni, K4P önsözü)


def _do1():
    import importlib.util
    ad = "gk_g1_donusum_olc"
    if ad not in sys.modules:
        spec = importlib.util.spec_from_file_location(ad, DEPO / "scripts" / "arge" / "gerikurma" / "donusum_olc.py")
        m = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        sys.modules[ad] = m
        spec.loader.exec_module(m)
    return sys.modules[ad]


def cagrilan_islecler(metin: str) -> list[str]:
    kod = B.kod_metni(metin)
    return sorted({m.group(0) for m in _GENIS_RE.finditer(kod) if _sonraki(kod, m.end()) == "("})


def _aile(ad: str) -> str:
    m = _GENIS_RE.fullmatch(ad)
    return m.group(1) if m else ad


def orneklem(havuz: list[dict], en_az: int, aile_en_az: int, tohum: int) -> list[dict]:
    """Havuz en az ``en_az`` ise hepsi değil: önce her aileden ``aile_en_az`` (varsa), sonra kalan rastgele."""
    import random
    sirali = sorted(havuz, key=lambda k: (k["cikti"], k["dosya"], k["islev"], k["adres"]))
    if len(sirali) <= en_az:
        return sirali
    rnd = random.Random(tohum)
    secilen: list[dict] = []
    aileler = sorted({_aile(a) for k in sirali for a in k["islecler"]})
    for f in aileler:
        aday = [k for k in sirali if f in {_aile(a) for a in k["islecler"]} and k not in secilen]
        var = sum(1 for k in secilen if f in {_aile(a) for a in k["islecler"]})
        secilen += rnd.sample(aday, min(max(0, aile_en_az - var), len(aday)))
    kalan = [k for k in sirali if k not in secilen]
    secilen += rnd.sample(kalan, max(0, min(en_az - len(secilen), len(kalan))))
    return sorted(secilen, key=lambda k: (k["cikti"], k["dosya"], k["islev"], k["adres"]))


def komut_aday(a: argparse.Namespace) -> int:
    """K4P / K5P'de yeni geçen dosyalardaki işlevler: örneklem + K2 profiliyle korumalı derleme."""
    import concurrent.futures
    DO = _do1()
    UO = DO.UO
    K2, CK = DO._k2_betigi(), DO._betik("cift_kumesi")
    olcum, kok = a.olcum.expanduser().resolve(), a.kok.expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    yuk0 = DO._uptime()
    ciktilar = {}
    havuz: list[dict] = []
    for e in UO.S8_ETIKETLERI:
        c = DO.Cikti(e, a.s8_taban.expanduser().resolve(), K2)
        ciktilar[e] = c
        ad = e.replace("/", "__")
        y4 = DO._gecen(DO._kol(olcum, "K4P", e)) - DO._gecen(DO._kol(olcum, "K4", e))
        y5 = DO._gecen(DO._kol(olcum, "K5P", e)) - DO._gecen(DO._kol(olcum, "K5", e)) - y4
        for kume, dosyalar in ((KUME_K4P, y4), (KUME_K5P, y5)):
            for d in sorted(dosyalar):
                golge = olcum / "K5P" / ad / UO.GOLGE_DIZINI / d
                kaynak = golge if kume == KUME_K5P and golge.is_file() else c.proje / d
                islecler = cagrilan_islecler(kaynak.read_text(encoding="utf-8", errors="replace"))
                for islev, adres, boyut in c.basliklar.get(d, []):
                    havuz.append({"kume": kume, "cikti": e, "dosya": d, "islev": islev, "adres": f"{adres:x}",
                                  "boyut": boyut, "kaynak": str(kaynak), "islecler": islecler,
                                  "golge": kaynak == golge})
    secilen = orneklem(havuz, a.n, AILE_ORNEK_EN_AZ, G1_ORNEK_TOHUM)
    birimler = sorted({(k["kume"], k["cikti"], k["dosya"], k["kaynak"]) for k in secilen})

    def derle(b):
        kume, e, d, kaynak = b
        onsoz = UO._onsoz_yolu(olcum / "K4P" / e.replace("/", "__") / "onsoz", d)
        return b, DO.birimi_derle(CK, K2, ciktilar[e], kok, kume, d, Path(kaynak), onsoz, ("k2",))

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.is_sayisi) as h:
        derleme = dict(h.map(derle, birimler))
    for k in secilen:
        d = derleme[(k["kume"], k["cikti"], k["dosya"], k["kaynak"])]
        k["nesne_k2"] = d["nesne"].get("k2")
        k["derleme_hatasi"] = d["hata"]
    aile_islev = collections.Counter(f for k in secilen for f in {_aile(x) for x in k["islecler"]})
    ozet = {"tohum": G1_ORNEK_TOHUM, "en_az": a.n, "aile_en_az": AILE_ORNEK_EN_AZ,
            "havuz_islev": len(havuz), "havuz_dosya": len({(k["cikti"], k["dosya"]) for k in havuz}),
            "havuz_aile": dict(collections.Counter(f for k in havuz for f in {_aile(x) for x in k["islecler"]})),
            "secilen": len(secilen), "secilen_aile": dict(aile_islev), "birim": len(birimler),
            "derlenen": sum(1 for k in secilen if k["nesne_k2"]), "k2_profili": list(K2.K2_PROFILI),
            "uptime_bas": yuk0, "uptime_son": DO._uptime(), "kayitlar": secilen}
    DO._yaz(a.cikti, ozet)
    print({k: v for k, v in ozet.items() if k != "kayitlar"})
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    ad_ = alt.add_parser("aday", help="K2 örneklemi: K4P / K5P'de yeni geçen işlevler, K2 profiliyle derlenir")
    ad_.add_argument("--s8-taban", required=True, type=Path)
    ad_.add_argument("--olcum", required=True, type=Path, help="K4, K4P, K5, K5P'nin --cikti kökü")
    ad_.add_argument("--kok", required=True, type=Path, help="aday nesnelerinin yazılacağı kök (koşu kökü)")
    ad_.add_argument("--n", type=int, default=K2_ORNEK_EN_AZ)
    ad_.add_argument("--is", dest="is_sayisi", type=int, default=2)
    ad_.add_argument("--cikti", required=True, type=Path)
    e = alt.add_parser("envanter")
    e.add_argument("--s8-taban", type=Path, default=None)
    e.add_argument("--ek", action="append", help="etiket=kök (kökte out/src ve ws/)")
    e.add_argument("--cikti", required=True, type=Path)
    k = alt.add_parser("kiyas")
    k.add_argument("--once", required=True, type=Path, help="urun_onsoz_olc olc çıktısında kol dizini")
    k.add_argument("--sonra", required=True, type=Path)
    k.add_argument("--cikti", required=True, type=Path)
    args = ap.parse_args(argv)
    return {"envanter": komut_envanter, "kiyas": komut_kiyas, "aday": komut_aday}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
