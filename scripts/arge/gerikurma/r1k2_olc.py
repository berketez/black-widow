#!/usr/bin/env python3
"""R1-K2: ``a14``'te R1'in hedef kümesi (K2a) ve çelişkili kaynaktan yayılma (K2b) — sayım ve ölçüm.

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/R1-K2_on_kayit.md``. Hazır koşu köklerini okur;
ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz. DWARF yargısı, Y4 ve öneri bağları
``yerel_ad_esigi_olc.py`` (o da ``ad_bagi_olc.py``) üzerinden, R1-K'nın düzeniyle (``r1k_olc.py``).

Alt komut ``say --t T --kol AD=KÖK [--kol AD=KÖK ...] --cikti DİZİN``:

* her kol için (Debian 7): R1'in öneri bağları kanal kanal, callee'de aynı değişkene R2 önerisi
  var / yok diye ayrılmış (bağ, eşlenen, gevşek / tam doğru, gevşek yanlış);
* yayılım bağlarının kaynak öneri sınıfı (``kaynak_oneri.sinif``: yok / tek / ayni_ad / celiski);
* Y4: T'nin (bayrak kapalı) doğru adlarının kolun öneri kolunda kalan payı (gevşek / tam; blok);
* öneri bağlarında toplam yanlış (gevşek; R1 ve R2 ayrı);
* ilk kol → sonraki kollar DIE geçişleri (öneri kolu, gevşek / tam) ve ilk kolda doğru olup sonraki
  kolda kaybolan DIE'nin ilk koldaki kaynağı (R2 önerisi olan değişkende R1 bağı → K2a; çelişkili
  kaynaklı yayılım → K2b; öbürü);
* belge bloğu sayıları (öneri, blok satırı, çelişkili, yinelenen çift).

Ayrıntı (ad içeren) yalnız ``--cikti`` altına yazılır; depoya girmez.
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.core import yerel_ad_olcumu as Y  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


R1K = _modul("r1k_olc_r1k2", DEPO / "scripts" / "arge" / "gerikurma" / "r1k_olc.py")
YA, AB = R1K.YA, R1K.AB
YAYILIM = R1K.YAYILIM
KOKEN_ALANI = "kaynak_oneri"


def _r1_dosyasi(rec: Path) -> dict:
    p = rec / Y.ONERI_DOSYASI_R1
    return (json.loads(p.read_text(encoding="utf-8")).get("islevler") or {}) if p.is_file() else {}


def _sayac() -> collections.Counter:
    return collections.Counter()


def _ekle(c: collections.Counter, y: dict) -> None:
    c["bag"] += 1
    if y["durum"] != "eslendi":
        c["yargilanamayan"] += 1
        return
    c["eslendi"] += 1
    g, t = bool(y["hukum"]["gevsek"]), bool(y["hukum"]["tam"])
    c["gevsek_dogru"] += int(g)
    c["gevsek_yanlis"] += int(not g)
    c["tam_dogru"] += int(t)


def kol_say(anahtar: str, t_kok: Path, kok: Path, dsym: Path, gevsek, tam) -> tuple[dict, dict]:
    """Bir kolun sayıları ve DIE durumları (geçiş ve kayıp kaynağı için)."""
    s, yargi = YA.ikili_olc(anahtar, t_kok, kok, dsym, gevsek, tam)
    rec = R1K._rec(kok, anahtar)
    r2 = Y.r2_oneri_haritasi(rec)
    r1 = _r1_dosyasi(rec)
    koken = {(f, o["ghidra_adi"]): (o.get(KOKEN_ALANI) or None) for f, liste in r1.items() for o in liste
             if o.get("kanal") == "call_graph_propagation"}
    kanal_r2: dict[str, collections.Counter] = collections.defaultdict(_sayac)
    kaynak: dict[str, collections.Counter] = collections.defaultdict(_sayac)
    yanlis = collections.Counter()
    for y in yargi["oneri"]:
        kayit = y["kanal"].split(":", 1)[0]
        if y["durum"] == "eslendi" and not y["hukum"]["gevsek"]:
            yanlis[kayit] += 1
        if kayit != "R1":
            continue
        r2_var = y["g"] in (r2.get(y["f"]) or {})
        _ekle(kanal_r2[f'{y["kanal"]}|{"r2_onerisi_var" if r2_var else "r2_onerisi_yok"}'], y)
        _ekle(kanal_r2[f'{y["kanal"]}|toplam'], y)
        if y["kanal"] == YAYILIM:
            k = koken.get((y["f"], y["g"]))
            _ekle(kaynak["yok" if not k else str(k.get("sinif"))], y)
    g4 = s["gecis"]
    sonuc = {
        "anahtar": anahtar,
        "y4": {"gevsek": g4["gevsek:K->oneri"]["toplam"], "tam": g4["tam:K->oneri"]["toplam"],
               "gevsek_blok": g4["gevsek:K->blok"]["toplam"]},
        "bag_kanal_oneri": s["bag_kanal"]["oneri"],
        "r1_kanal_r2": {k: dict(sorted(v.items())) for k, v in sorted(kanal_r2.items())},
        "yayilim_kaynak_sinifi": {k: dict(sorted(v.items())) for k, v in sorted(kaynak.items())},
        "oneri_yanlis_gevsek": dict(sorted(yanlis.items())),
        "sayim": {k: v for k, v in s["sayim"].items() if k != "islev_basina"},
        "r2_onceligi": _r2_onceligi(rec),
    }
    # DIE → (durum, doğru bağın (f, g, kanal)) ve kaybın kaynağı için ilk koldaki bağ bilgisi
    die: dict[str, dict] = {}
    for olcut in ("gevsek", "tam"):
        dd = AB.die_durumlari(yargi["oneri"], olcut)
        bag: dict[tuple, dict] = {}
        for y in yargi["oneri"]:
            if y["durum"] == "eslendi" and y["hukum"][olcut]:
                anah = (y["adres"], y["die"])
                if anah not in bag:
                    k = koken.get((y["f"], y["g"])) if y["kanal"] == YAYILIM else None
                    bag[anah] = {"f": y["f"], "g": y["g"], "kanal": y["kanal"],
                                 "r2_var": y["g"] in (r2.get(y["f"]) or {}),
                                 "kaynak_sinif": (k or {}).get("sinif")}
        die[olcut] = {"durum": dd, "dogru_bag": bag}
    return sonuc, die


def _r2_onceligi(rec: Path) -> dict | None:
    v = R1K._semantic_params(rec)
    return v.get("r2_onceligi") if v else None


def kayip_kaynagi(once: dict, sonra: dict) -> dict:
    """İlk kolda doğru, sonraki kolda doğru olmayan DIE'nin ilk koldaki doğru bağının sınıfı."""
    c = collections.Counter()
    for anah, e in once["durum"].items():
        if e["durum"] != "dogru" or sonra["durum"].get(anah, {}).get("durum") == "dogru":
            continue
        b = once["dogru_bag"].get(anah) or {}
        kayit = str(b.get("kanal", "?")).split(":", 1)[0]
        hedef = sonra["durum"].get(anah, {}).get("durum", "yok")
        if kayit == "R1" and b.get("r2_var"):
            sinif = f"K2a:r2_onerisi_olan_degisken:{b.get('kanal')}"
        elif b.get("kanal") == YAYILIM and b.get("kaynak_sinif") == Y.SINIF_CELISKI:
            sinif = "K2b:celiskili_kaynak"
        else:
            sinif = f"diger:{b.get('kanal', '?')}"
        c[f"{sinif}|{hedef}"] += 1
    return dict(sorted(c.items()))


def _topla(liste: list[dict], yol: tuple[str, ...]) -> dict:
    t: dict = {}
    for s in liste:
        v = s
        for p in yol:
            v = v.get(p, {}) if isinstance(v, dict) else {}
        _derin_ekle(t, v)
    return t


def _derin_ekle(t: dict, v) -> None:
    if not isinstance(v, dict):
        return
    for k, x in v.items():
        if isinstance(x, dict):
            _derin_ekle(t.setdefault(k, {}), x)
        elif isinstance(x, (int, float)) and not isinstance(x, bool):
            t[k] = t.get(k, 0) + x


def komut_say(args) -> int:
    gevsek, tam = AB.ad_olcutleri()
    esleme = AB._json(AB.DBGSYM_ESLEME)
    kollar = [tuple(k.split("=", 1)) for k in args.kol]
    args.cikti.mkdir(parents=True, exist_ok=True)
    sonuc: dict = {"kollar": [k for k, _ in kollar], "ikili": {}, "toplam": {}}
    gecis_liste: dict[str, list] = collections.defaultdict(list)
    kayip_liste: dict[str, list] = collections.defaultdict(list)
    kol_liste: dict[str, list] = collections.defaultdict(list)
    for anahtar in args.yalniz or AB.S8_DEBIAN:
        dsym = Path(esleme[anahtar]["debug"])
        dieler = {}
        sonuc["ikili"][anahtar] = {}
        for ad, kok in kollar:
            s, die = kol_say(anahtar, args.t, Path(kok), dsym, gevsek, tam)
            sonuc["ikili"][anahtar][ad] = s
            kol_liste[ad].append(s)
            dieler[ad] = die
        ilk = kollar[0][0]
        for ad, _k in kollar[1:]:
            g = {o: AB.gecisler(dieler[ilk][o]["durum"], dieler[ad][o]["durum"]) for o in ("gevsek", "tam")}
            kk = {o: kayip_kaynagi(dieler[ilk][o], dieler[ad][o]) for o in ("gevsek", "tam")}
            sonuc["ikili"][anahtar][f"gecis_{ilk}_{ad}"] = g
            sonuc["ikili"][anahtar][f"kayip_kaynagi_{ilk}_{ad}"] = kk
            gecis_liste[f"{ilk}_{ad}"].append(g)
            kayip_liste[f"{ilk}_{ad}"].append(kk)
        print(anahtar, json.dumps({ad: {"y4": sonuc["ikili"][anahtar][ad]["y4"]["gevsek"].get("dogru_kaldi")}
                                   for ad, _k in kollar}, ensure_ascii=False), flush=True)
    for ad, liste in kol_liste.items():
        sonuc["toplam"][ad] = {k: _topla(liste, (k,)) for k in
                               ("y4", "bag_kanal_oneri", "r1_kanal_r2", "yayilim_kaynak_sinifi",
                                "oneri_yanlis_gevsek", "sayim", "r2_onceligi")}
    for ad, liste in gecis_liste.items():
        sonuc["toplam"][f"gecis_{ad}"] = {o: _topla(liste, (o, "toplam")) for o in ("gevsek", "tam")}
        sonuc["toplam"][f"gecis_{ad}_kanal_gevsek"] = _topla(liste, ("gevsek", "kanal"))
    for ad, liste in kayip_liste.items():
        sonuc["toplam"][f"kayip_kaynagi_{ad}"] = {o: _topla(liste, (o,)) for o in ("gevsek", "tam")}
    (args.cikti / "olcum.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True)
                                           + "\n", encoding="utf-8")
    print("TOPLAM", json.dumps(sonuc["toplam"], ensure_ascii=False, sort_keys=True))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = p.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--t", required=True, type=Path, help="bayrak kapalı taban (Y4'ün dayanağı)")
    s.add_argument("--kol", required=True, action="append", help="AD=KÖK (ilk kol geçişlerin tabanı)")
    s.add_argument("--cikti", required=True, type=Path)
    s.add_argument("--yalniz", action="append")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    return komut_say(args)


if __name__ == "__main__":
    raise SystemExit(main())
