#!/usr/bin/env python3
"""R1-K: ``a14``'te R1 yayılımının kaynağı (çağıranın R2 önerisi) — keşif ve ölçüm (Ghidra yok).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/R1-K_on_kayit.md``. Hazır koşu köklerini okur;
ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz. Ad bağı, DWARF yargısı, Y4 ve öneri bağları
``yerel_ad_esigi_olc.py`` (o da ``ad_bagi_olc.py``) üzerinden içe aktarılır (tek tanım).

Alt komutlar:

* ``kesif --k K --a A``: hüküm 1. K'da doğru olup A'nın öneri kolunda hiç bağı olmayan (ya da
  yanlışa dönen) DIE'lerden K'daki kanalı ``R1:call_graph_propagation`` olanlar: K'daki gerekçe
  türü (çağıranın değişkeni / iki adımlı / dizgi / ipucu); A'da çağıranın argümanı (Ghidra adı
  mı, bildirilmiş mi); o argümana R2 öneri kaydında öneri var mı; önerinin adı K'nın (doğru)
  adıyla aynı mı. Ayrıca iki kolun köken kaydındaki yayılım gerekçe türleri.
* ``olc --k K --a A --b B``: Y4 (K'daki doğru adların öneride / blokta kalan payı) A ve B; yayılım
  bağı; A → B öneri kolu DIE geçişleri; B'de yeni / adı değişen yayılım önerilerinin isabeti
  (gevşek / tam; kaynak öneriden gelenler ve çelişkili kaynaklılar ayrı); K'daki yayılımın isabeti.
* ``kod --a A --b B``: iki kökün ürün çıktısı (``out/``) dosya dosya: bayt eşit / yalnız
  ``@oneri`` satırları farklı / yalnız yol-zaman / içerik farklı.

Ayrıntı dosyaları (ad içerir) yalnız ``--cikti`` dizinine yazılır; depoya girmez.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.config import Config  # noqa: E402
from karadul.core import yerel_ad_olcumu as Y  # noqa: E402
from karadul.reconstruction.engineering import semantic_namer as SEM  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


YA = _modul("yerel_ad_esigi_olc_r1k", DEPO / "scripts" / "arge" / "gerikurma" / "yerel_ad_esigi_olc.py")
AB = YA.AB
YAYILIM = "R1:call_graph_propagation"

_VAR = re.compile(r"^Propagated from caller '(?P<c>.+?)', arg '(?P<a>.+?)' at position (?P<p>\d+)")
_HOP2 = re.compile(r"^Propagated \(2-hop\) from caller '(?P<c>.+?)': (?P<a>\S+) -> (?P<n>\S+)")


def gerekce_turu(gerekce: str) -> str:
    if not gerekce:
        return "yok"
    if _VAR.match(gerekce):
        return "kaynak_oneri" if "(R2 suggestion '" in gerekce else "cagiranin_degiskeni"
    if _HOP2.match(gerekce):
        return "iki_adimli"
    if gerekce.startswith("Source text call"):
        return "dizgi"
    if gerekce.startswith("Caller hint"):
        return "ipucu"
    return "diger"


def _rec(kok: Path, anahtar: str) -> Path:
    ws = AB.calisma_alani(kok, anahtar)
    if ws is None:
        raise SystemExit(f"çalışma alanı yok: {kok}/{anahtar}")
    return ws / "reconstructed"


def _semantic_params(rec: Path) -> dict:
    """Köken kaydının ``semantic_params`` bölümü (c_namer'ın son yinelemesinin kaydında)."""
    adaylar = [(0, rec / "src")] + [(int(d.name[8:]), d) for d in rec.glob("src_iter*")
                                     if d.name[8:].isdigit()]
    for _n, d in sorted(adaylar, reverse=True):
        p = d / "naming_provenance.json"
        if p.is_file():
            v = json.loads(p.read_text(encoding="utf-8")).get(SEM.PARAM_PROVENANCE_SECTION)
            if v:
                return v
    return {}


def _r1_girdisi(rec: Path) -> tuple[SEM.SemanticParameterNamer, dict[str, str]]:
    """R1'in girdisi kodu (``a14``'te ``semantic_named`` = R1 girdisi: R1 koda ad yazmaz)."""
    namer = SEM.SemanticParameterNamer(Config())
    stem: dict[str, str] = {}
    for c in sorted((rec / "semantic_named").glob("*.c")):
        once = set(namer._func_codes)
        namer._extract_functions_from_code(c.read_text(encoding="utf-8", errors="replace"))
        for fn in namer._func_codes.keys() - once:
            stem.setdefault(fn, c.stem)
    return namer, stem


def _gt(yargi: list[dict]) -> dict[tuple, dict]:
    return {(y["f"], y["g"]): y for y in yargi}


def kesif_ikili(anahtar: str, k_kok: Path, a_kok: Path, dsym: Path, gevsek, tam) -> tuple[dict, list]:
    s, yargi = YA.ikili_olc(anahtar, k_kok, a_kok, dsym, gevsek, tam)
    dd_k = AB.die_durumlari(yargi["K"], "gevsek")
    dd_o = AB.die_durumlari(yargi["oneri"], "gevsek")
    k = AB.kol_oku(k_kok, anahtar)
    k_isim = {f: (v or {}).get("names") or {} for f, v in ((k["r1"] or {}).get("functions") or {}).items()}
    rec_a = _rec(a_kok, anahtar)
    namer, stem = _r1_girdisi(rec_a)
    r2_tum = Y.r2_oneri_haritasi(rec_a)
    r1_a = (json.loads((rec_a / Y.ONERI_DOSYASI_R1).read_text(encoding="utf-8")).get("islevler") or {}
            if (rec_a / Y.ONERI_DOSYASI_R1).is_file() else {})
    ayrinti = []
    sayac = collections.Counter()
    for die, v in sorted(dd_k.items(), key=lambda x: str(x[0])):
        if v["durum"] != "dogru" or v["kanal"] != YAYILIM:
            continue
        hedef = dd_o.get(die, {}).get("durum", "yok")
        if hedef == "dogru":
            sayac["korundu"] += 1
            continue
        y = next(x for x in yargi["K"] if x["durum"] == "eslendi" and (x["adres"], x["die"]) == die
                 and x["kanal"] == YAYILIM and x["hukum"]["gevsek"])
        gerekce = (k_isim.get(y["f"]) or {}).get(y["g"], {}).get("reason", "")
        tur = gerekce_turu(gerekce)
        e = {"anahtar": anahtar, "a_durumu": hedef, "f": y["f"], "g": y["g"], "k_adi": y["ad"],
             "kaynak": y["kaynak"], "gerekce_turu": tur, "sinif": None}
        if tur == "cagiranin_degiskeni":
            m = _VAR.match(gerekce)
            cagiran, k_arg, poz = m.group("c"), m.group("a"), int(m.group("p"))
            e.update({"cagiran": cagiran, "k_arg": k_arg, "poz": poz})
            if cagiran not in namer._func_codes:
                e["sinif"] = "a_cagiran_yok"
            else:
                arglar = [a[poz] for a in namer._call_args(cagiran, y["f"]) if poz < len(a)]
                bildirilen = namer._declared_in(cagiran)
                e["a_arglar"] = arglar
                ilk = next((a for a in arglar if SEM._PLAIN_IDENTIFIER_RE.fullmatch(a)
                            and a in bildirilen), None)
                e["a_arg"] = ilk
                if not arglar:
                    e["sinif"] = "a_cagri_yok"
                elif ilk is None:
                    e["sinif"] = "a_arg_duz_bildirilmis_degil"
                elif not (SEM._is_auto_or_generic_name(ilk) or SEM._GHIDRA_GENERATED_NAME.match(ilk)):
                    e["sinif"] = "a_arg_kodda_adli"
                else:
                    kayit = (r2_tum.get(stem.get(cagiran, cagiran)) or {}).get(ilk)
                    e["r2_oneri"] = kayit.get("ad") if kayit else None
                    e["r2_kanal"] = kayit.get("kanal") if kayit else None
                    e["r2_sinif"] = kayit.get("sinif") if kayit else None
                    if kayit is None:
                        e["sinif"] = "a_ghidra_arg_onerisiz"
                    elif SEM._sanitize_c_name(str(kayit.get("ad"))) == y["ad"]:
                        e["sinif"] = "a_ghidra_arg_oneri_ayni_ad"
                    else:
                        e["sinif"] = "a_ghidra_arg_oneri_farkli_ad"
        elif tur == "iki_adimli":
            m = _HOP2.match(gerekce)
            cagiran, k_arg = m.group("c"), m.group("a")
            r1_kayit = next((o for o in r1_a.get(stem.get(cagiran, cagiran), []) or []
                             if o.get("ghidra_adi") == k_arg), None)
            e.update({"cagiran": cagiran, "k_arg": k_arg,
                      "a_r1_onerisi": r1_kayit.get("ad") if r1_kayit else None,
                      "a_r1_kanal": r1_kayit.get("kanal") if r1_kayit else None})
            e["sinif"] = ("a_iki_adim_kaynak_r1_onerisi_ayni" if r1_kayit and r1_kayit.get("ad") == m.group("n")
                          else "a_iki_adim_kaynak_farkli" if r1_kayit else "a_iki_adim_kaynak_yok")
        else:
            e["sinif"] = f"tur_{tur}"
        sayac[f"{hedef}:{e['sinif']}"] += 1
        ayrinti.append(e)
    gerekce_k = collections.Counter(gerekce_turu(n.get("reason", "")) for f in k_isim.values()
                                    for n in f.values() if n.get("source") == "call_graph_propagation")
    sp = _semantic_params(rec_a)
    gerekce_a = collections.Counter(
        (gerekce_turu(a.get("reason", "")), a.get(Y.YAZIM_ALANI)) for a in sp.get("accepted", [])
        if a.get("source") == "call_graph_propagation")
    ozet = {"anahtar": anahtar, "y4": s["gecis"]["gevsek:K->oneri"]["toplam"],
            "yayilim_bagi": {kol: s["bag_kanal"][kol].get(YAYILIM, 0) for kol in ("K", "oneri", "blok")},
            "kayip_yayilim": dict(sorted(sayac.items())),
            "gerekce_K": dict(sorted(gerekce_k.items())),
            "gerekce_A": {f"{t}:{yz}": n for (t, yz), n in sorted(gerekce_a.items(), key=str)},
            "r2_oneri_islev": len(r2_tum)}
    return ozet, ayrinti


def komut_kesif(args) -> int:
    gevsek, tam = AB.ad_olcutleri()
    esleme = AB._json(AB.DBGSYM_ESLEME)
    args.cikti.mkdir(parents=True, exist_ok=True)
    ozetler, ayrinti = [], []
    for anahtar in args.yalniz or AB.S8_DEBIAN:
        o, a = kesif_ikili(anahtar, args.k, args.a, Path(esleme[anahtar]["debug"]), gevsek, tam)
        print(anahtar, json.dumps({k: o[k] for k in ("y4", "yayilim_bagi", "kayip_yayilim")},
                                  ensure_ascii=False), flush=True)
        ozetler.append(o)
        ayrinti.extend(a)
    toplam: dict = {"kayip_yayilim": collections.Counter(), "gerekce_K": collections.Counter(),
                    "gerekce_A": collections.Counter(), "y4": collections.Counter(),
                    "yayilim_bagi": collections.Counter()}
    for o in ozetler:
        for k in toplam:
            toplam[k].update(o[k])
    toplam = {k: dict(sorted(v.items())) for k, v in toplam.items()}
    (args.cikti / "kesif.json").write_text(json.dumps({"toplam": toplam, "ikili": ozetler},
                                                       ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (args.cikti / "kesif_ayrinti.json").write_text(json.dumps(ayrinti, ensure_ascii=False, indent=1) + "\n",
                                                   encoding="utf-8")
    print("TOPLAM", json.dumps(toplam, ensure_ascii=False))
    return 0


# --- ölçüm (A ↔ B) ------------------------------------------------------------------------------
def _yayilim_yargilari(yargi: list[dict]) -> dict[tuple, dict]:
    return {(y["f"], y["g"]): y for y in yargi if y["kanal"] == YAYILIM}


def _isabet(ys: list[dict]) -> dict:
    c = collections.Counter()
    for y in ys:
        c["n"] += 1
        if y["durum"] != "eslendi":
            c["yargilanamayan"] += 1
            continue
        c["eslendi"] += 1
        c["gevsek_dogru"] += int(bool(y["hukum"]["gevsek"]))
        c["tam_dogru"] += int(bool(y["hukum"]["tam"]))
    return dict(c)


def olc_ikili(anahtar: str, k_kok: Path, a_kok: Path, b_kok: Path, dsym: Path, gevsek, tam) -> dict:
    s_a, y_a = YA.ikili_olc(anahtar, k_kok, a_kok, dsym, gevsek, tam)
    s_b, y_b = YA.ikili_olc(anahtar, k_kok, b_kok, dsym, gevsek, tam)
    rec_b = _rec(b_kok, anahtar)
    r1_b = (json.loads((rec_b / Y.ONERI_DOSYASI_R1).read_text(encoding="utf-8")).get("islevler") or {}
            if (rec_b / Y.ONERI_DOSYASI_R1).is_file() else {})
    koken = {(f, o["ghidra_adi"]): o.get(SEM.R1K_KOKEN_ALANI) for f, l in r1_b.items() for o in l
             if o.get("kanal") == "call_graph_propagation"}
    pa, pb = _yayilim_yargilari(y_a["oneri"]), _yayilim_yargilari(y_b["oneri"])
    yeni = [pb[k] for k in pb if k not in pa]
    degisen = [pb[k] for k in pb if k in pa and pa[k]["ad"] != pb[k]["ad"]]
    giden = [pa[k] for k in pa if k not in pb]
    kaynakli = [pb[k] for k in pb if koken.get(k)]
    celiskili = [pb[k] for k in pb if (koken.get(k) or {}).get("sinif") == "celiski"]
    tek_kaynak = [pb[k] for k in pb if koken.get(k) and koken[k].get("sinif") != "celiski"]
    # Aynı değişkene R2'nin de önerisi var mı (callee'nin kendi R2 önerisi; belge bloğunun birleşik listesi)
    r2_b = Y.r2_oneri_haritasi(rec_b)
    ortak = collections.Counter()
    ortak_yargi: dict[str, list] = collections.defaultdict(list)
    for (f, g), v in koken.items():
        if not v:
            continue
        r2k = (r2_b.get(f) or {}).get(g)
        b_ad = next((o.get("ad") for o in r1_b.get(f, []) if o.get("ghidra_adi") == g
                     and o.get("kanal") == "call_graph_propagation"), None)
        sinif = ("r2_onerisi_yok" if r2k is None else
                 ("r2_ayni_ad" if r2k.get("ad") == b_ad else "r2_farkli_ad"))
        ortak[sinif] += 1
        if (f, g) in pb:
            ortak_yargi[sinif].append(pb[(f, g)])
    sonuc = {
        "anahtar": anahtar,
        "y4_A": s_a["gecis"]["gevsek:K->oneri"]["toplam"], "y4_B": s_b["gecis"]["gevsek:K->oneri"]["toplam"],
        "y4_blok_A": s_a["gecis"]["gevsek:K->blok"]["toplam"], "y4_blok_B": s_b["gecis"]["gevsek:K->blok"]["toplam"],
        "y4_tam_A": s_a["gecis"]["tam:K->oneri"]["toplam"], "y4_tam_B": s_b["gecis"]["tam:K->oneri"]["toplam"],
        "yayilim_bagi": {"K": s_a["bag_kanal"]["K"].get(YAYILIM, 0),
                         "A": s_a["bag_kanal"]["oneri"].get(YAYILIM, 0),
                         "B": s_b["bag_kanal"]["oneri"].get(YAYILIM, 0),
                         "A_blok": s_a["bag_kanal"]["blok"].get(YAYILIM, 0),
                         "B_blok": s_b["bag_kanal"]["blok"].get(YAYILIM, 0)},
        "bag_kanal_A": s_a["bag_kanal"]["oneri"], "bag_kanal_B": s_b["bag_kanal"]["oneri"],
        "isabet": {"K_yayilim": _isabet([y for y in y_a["K"] if y["kanal"] == YAYILIM]),
                   "A_yayilim": _isabet(list(pa.values())), "B_yayilim": _isabet(list(pb.values())),
                   "B_yeni": _isabet(yeni), "B_degisen": _isabet(degisen), "A_giden": _isabet(giden),
                   "B_kaynak_oneri": _isabet(kaynakli), "B_celiskili_kaynak": _isabet(celiskili),
                   "B_tek_kaynak": _isabet(tek_kaynak),
                   **{f"B_kaynak_{k}": _isabet(v) for k, v in sorted(ortak_yargi.items())}},
        "kaynak_oneri_callee_r2": dict(sorted(ortak.items())),
        "kaynak_oneri_kaydi": sum(1 for v in koken.values() if v),
        "kaynak_oneri_celiski": sum(1 for v in koken.values() if v and v.get("sinif") == "celiski"),
        "kaynak_oneri_kanal": dict(sorted(collections.Counter(v.get("kanal") for v in koken.values() if v).items())),
        "sayim_A": s_a["sayim"], "sayim_B": s_b["sayim"],
        "gecis_A_B": {}, "die_A": s_a["die"], "die_B": s_b["die"],
    }
    for olcut in ("gevsek", "tam"):
        sonuc["gecis_A_B"][olcut] = AB.gecisler(AB.die_durumlari(y_a["oneri"], olcut),
                                                AB.die_durumlari(y_b["oneri"], olcut))
    sonuc["sayim_A"].pop("islev_basina", None)
    sonuc["sayim_B"].pop("islev_basina", None)
    return sonuc


def _topla_sayac(ikililer: list[dict], yol: tuple[str, ...]) -> dict:
    c = collections.Counter()
    for s in ikililer:
        v = s
        for p in yol:
            v = v.get(p, {}) if isinstance(v, dict) else {}
        if isinstance(v, dict):
            c.update({k: x for k, x in v.items() if isinstance(x, (int, float))})
    return dict(sorted(c.items()))


def komut_olc(args) -> int:
    gevsek, tam = AB.ad_olcutleri()
    esleme = AB._json(AB.DBGSYM_ESLEME)
    args.cikti.mkdir(parents=True, exist_ok=True)
    ikililer = []
    for anahtar in args.yalniz or AB.S8_DEBIAN:
        s = olc_ikili(anahtar, args.k, args.a, args.b, Path(esleme[anahtar]["debug"]), gevsek, tam)
        print(anahtar, json.dumps({k: s[k] for k in ("y4_A", "y4_B", "yayilim_bagi", "kaynak_oneri_kaydi")},
                                  ensure_ascii=False), flush=True)
        ikililer.append(s)
    toplam = {k: _topla_sayac(ikililer, (k,)) for k in
              ("y4_A", "y4_B", "y4_blok_A", "y4_blok_B", "y4_tam_A", "y4_tam_B", "yayilim_bagi",
               "bag_kanal_A", "bag_kanal_B", "kaynak_oneri_kanal", "kaynak_oneri_callee_r2")}
    toplam["isabet"] = {k: _topla_sayac(ikililer, ("isabet", k))
                        for k in sorted({k for s in ikililer for k in s["isabet"]})}
    toplam["gecis_A_B"] = {o: _topla_sayac(ikililer, ("gecis_A_B", o, "toplam")) for o in ("gevsek", "tam")}
    toplam["gecis_A_B_kanal_gevsek"] = {}
    for s in ikililer:
        for kn, c in s["gecis_A_B"]["gevsek"]["kanal"].items():
            t = toplam["gecis_A_B_kanal_gevsek"].setdefault(kn, collections.Counter())
            t.update(c)
    toplam["gecis_A_B_kanal_gevsek"] = {k: dict(sorted(v.items()))
                                        for k, v in sorted(toplam["gecis_A_B_kanal_gevsek"].items())}
    for k in ("kaynak_oneri_kaydi", "kaynak_oneri_celiski"):
        toplam[k] = sum(s[k] for s in ikililer)
    for kol in ("A", "B"):
        toplam[f"sayim_{kol}"] = {k: sum(s[f"sayim_{kol}"][k] for s in ikililer)
                                  for k in ("oneri", "blok_satiri", "celiskili", "yinelenen_cift")}
    (args.cikti / "olcum.json").write_text(json.dumps({"toplam": toplam, "ikili": ikililer},
                                                      ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                           encoding="utf-8")
    print("TOPLAM", json.dumps(toplam, ensure_ascii=False))
    return 0


# --- KOD metni kıyası --------------------------------------------------------------------------
_ZAMAN = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?(\+00:00| UTC|Z)?")
_SURE = re.compile(r'("?[A-Za-z_]*(duration|timing|elapsed|sure)[A-Za-z_]*"?\s*[:=]\s*)[-\d.e]+', re.I)
_SURE_MD = re.compile(r"\| Duration \| [\d.]+s \|")
_SURE_HTML = re.compile(r"[\d.]+\s*s(ec)?\b")
_BOS_BLOK = re.compile(r"/\*\*\n \*/\n")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _oneri_disi(metin: str) -> str:
    """``@oneri`` satırları çıkarılmış metin (yalnız öneri satırı taşıyan boş blok da düşer)."""
    satirlar = [s for s in metin.splitlines(keepends=True) if "@oneri " not in s]
    return _BOS_BLOK.sub("", "".join(satirlar))


#: Rapor JSON'unda zaman / süre taşıyan anahtarlar (kıyas dışı; GK-AD4 Y1'de de "yalnız zaman").
_ZAMAN_ANAHTARI = re.compile(r"(duration|timing|time|elapsed|sure|_sn$|generated_at|seconds)", re.I)
#: Metin raporlarında (README, HTML) adım süresi: ``17.0s``.
_SURE_METIN = re.compile(r"\b\d+(?:\.\d+)?\s?s\b")
#: HTML istatistik tablosunda süre satırı (``<tr><td>ghidra_duration</td><td>14.344</td></tr>``);
#: satırın kendisi atılır (hangi süre anahtarının yazıldığı koşudan koşuya değişebiliyor).
_SURE_HTML_SATIR = re.compile(
    r"<tr><td>[A-Za-z_0-9]*(?:duration|timing|time|elapsed|_sn|seconds)[A-Za-z_0-9]*</td><td>[^<]*</td></tr>",
    re.I)
#: HTML'de sözlük metninin içindeki süre (``&#x27;duration&#x27;: 12.28``).
_SURE_HTML_SOZLUK = re.compile(r"((?:duration|timing|elapsed|time)[A-Za-z_0-9]*&#x27;: )[-\d.e]+", re.I)


#: Çalışma alanı dizininin zaman damgası (``workspaces/<ad>/20261207_100423``).
_WS_DAMGA = re.compile(r"\b\d{8}_\d{6}\b")


def _yollar(metin: str, kok: Path, agac: str | None) -> str:
    metin = metin.replace(str(kok), "<KOK>")
    if agac:
        metin = metin.replace(agac, "<AGAC>")
    return _WS_DAMGA.sub("<WS>", metin)


def _maskele(metin: str, kok: Path, agac: str | None) -> str:
    metin = _yollar(metin, kok, agac)
    metin = _ZAMAN.sub("<ZAMAN>", metin)
    metin = _SURE.sub(lambda m: m.group(1) + "<SURE>", metin)
    metin = _SURE_MD.sub("| Duration | <SURE> |", metin)
    if "<html" in metin[:500].lower():
        metin = _SURE_HTML_SATIR.sub("", metin)
        metin = _SURE_HTML_SOZLUK.sub(lambda m: m.group(1) + "<SURE>", metin)
        metin = _SURE_HTML.sub("<SURE>", metin)
    return _SURE_METIN.sub("<SURE>", metin)


_HTML_SATIR = re.compile(r"<tr>.*?</tr>")


def _html_satirsiz(metin: str) -> tuple[str, list[str]]:
    """HTML raporu: tablo satırları sıralı liste + satırları atılmış metin (istatistik sözlüğünün
    sırası adımların bitiş sırasına bağlı; sıra farkı içerik farkı sayılmaz)."""
    return _HTML_SATIR.sub("", metin), sorted(_HTML_SATIR.findall(metin))


def _json_maskeli(metin: str, kok: Path, agac: str | None):
    """Rapor JSON'u: zaman / süre anahtarları atılmış, yollar maskeli (JSON değilse ``None``)."""
    try:
        veri = json.loads(_yollar(metin, kok, agac))
    except ValueError:
        return None

    def at(x):
        if isinstance(x, dict):
            return {k: at(v) for k, v in x.items() if not _ZAMAN_ANAHTARI.search(k)}
        if isinstance(x, list):
            return [at(v) for v in x]
        return x
    return at(veri)


def _agac_yolu(kok: Path, ik: str) -> str | None:
    """Ürün ağacının yolu: ikilinin künyesi, yoksa kökün künyesi (bir kökün bütün ikilileri aynı ağaç)."""
    for p in (kok / ik / "kosu_kunyesi.json", kok / "kosu_kunyesi.json"):
        if p.is_file():
            return (json.loads(p.read_text(encoding="utf-8")).get("agac") or {}).get("agac")
    return None


def kod_ikili(ik: str, a: Path, b: Path) -> dict:
    da, db = a / ik / "out", b / ik / "out"
    fa = {str(p.relative_to(da)): p for p in sorted(da.rglob("*")) if p.is_file()}
    fb = {str(p.relative_to(db)): p for p in sorted(db.rglob("*")) if p.is_file()}
    sinif = collections.Counter()
    ornek: dict[str, list[str]] = collections.defaultdict(list)
    ag_a, ag_b = _agac_yolu(a, ik), _agac_yolu(b, ik)
    for k in sorted(set(fa) | set(fb)):
        if k not in fa or k not in fb:
            s = "yalniz_birinde"
        elif _sha(fa[k]) == _sha(fb[k]):
            s = "bayt_esit"
        else:
            ta = fa[k].read_text(encoding="utf-8", errors="replace")
            tb = fb[k].read_text(encoding="utf-8", errors="replace")
            if _oneri_disi(ta) == _oneri_disi(tb):
                s = "yalniz_oneri_satiri"
            elif _maskele(ta, a, ag_a) == _maskele(tb, b, ag_b):
                s = "yalniz_yol_zaman"
            elif k.endswith(".json") and _json_maskeli(ta, a, ag_a) is not None and \
                    _json_maskeli(ta, a, ag_a) == _json_maskeli(tb, b, ag_b):
                s = "yalniz_yol_zaman"
            elif k.endswith(".html") and _html_satirsiz(_maskele(ta, a, ag_a)) == \
                    _html_satirsiz(_maskele(tb, b, ag_b)):
                s = "yalniz_yol_zaman_sira"
            elif _oneri_disi(_maskele(ta, a, ag_a)) == _oneri_disi(_maskele(tb, b, ag_b)):
                s = "oneri_ve_yol_zaman"
            else:
                s = "icerik_farkli"
        sinif[s] += 1
        if s not in ("bayt_esit", "yalniz_oneri_satiri") and len(ornek[s]) < 20:
            ornek[s].append(k)
    kod = {k: v for k, v in sinif.items()}
    c_farkli = sum(1 for k in ornek.get("icerik_farkli", []) if k.endswith((".c", ".h")))
    # Ad / öneri kayıtları (çalışma alanında): bayt eşit / yalnız yol / farklı / yok
    kayit: dict[str, str] = {}
    try:
        ra, rb = _rec(a, ik), _rec(b, ik)
    except SystemExit:
        ra = rb = None
    for ad in KAYITLAR:
        pa, pb = (ra / ad) if ra else None, (rb / ad) if rb else None
        if not (pa and pa.is_file()) and not (pb and pb.is_file()):
            kayit[ad] = "iki_kolda_yok"
        elif not (pa and pa.is_file() and pb and pb.is_file()):
            kayit[ad] = "yalniz_birinde"
        elif _sha(pa) == _sha(pb):
            kayit[ad] = "bayt_esit"
        elif _yollar(pa.read_text(encoding="utf-8"), a, ag_a) == _yollar(pb.read_text(encoding="utf-8"), b, ag_b):
            kayit[ad] = "yalniz_yol"
        else:
            kayit[ad] = "farkli"
    return {"anahtar": ik, "dosya": len(set(fa) | set(fb)), "sinif": dict(sorted(kod.items())),
            "ornek": dict(ornek), "c_h_icerik_farkli": c_farkli, "kayit": kayit}


#: Çalışma alanındaki ad / öneri kayıtları (``reconstructed/`` altında; ``kod`` kıyasının ek satırı).
KAYITLAR = ("src/naming_map.json", "src/naming_provenance.json", "src_iter1/naming_map.json",
            "src_iter1/naming_provenance.json", "param_naming_map.json",
            "src/" + Y.ONERI_DOSYASI, "src_iter1/" + Y.ONERI_DOSYASI, Y.ONERI_DOSYASI_R1)


def komut_kod(args) -> int:
    args.cikti.mkdir(parents=True, exist_ok=True)
    sonuc = []
    for ik in args.yalniz or AB.S8:
        s = kod_ikili(ik, args.a, args.b)
        print(ik, json.dumps(s["sinif"]), json.dumps(s["ornek"], ensure_ascii=False), json.dumps(s["kayit"]), flush=True)
        sonuc.append(s)
    (args.cikti / f"kod_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n",
                                                    encoding="utf-8")
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    k = alt.add_parser("kesif")
    k.add_argument("--k", required=True, type=Path)
    k.add_argument("--a", required=True, type=Path)
    k.add_argument("--cikti", required=True, type=Path)
    k.add_argument("--yalniz", action="append")
    k.set_defaults(fn=komut_kesif)
    o = alt.add_parser("olc")
    o.add_argument("--k", required=True, type=Path)
    o.add_argument("--a", required=True, type=Path)
    o.add_argument("--b", required=True, type=Path)
    o.add_argument("--cikti", required=True, type=Path)
    o.add_argument("--yalniz", action="append")
    o.set_defaults(fn=komut_olc)
    d = alt.add_parser("kod")
    d.add_argument("--a", required=True, type=Path)
    d.add_argument("--b", required=True, type=Path)
    d.add_argument("--cikti", required=True, type=Path)
    d.add_argument("--ad", required=True)
    d.add_argument("--yalniz", action="append")
    d.set_defaults(fn=komut_kod)
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    for p in (getattr(args, "cikti", None),):
        if p is not None:
            AB.cikti_koku(p)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
