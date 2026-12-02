#!/usr/bin/env python3
"""GK-DÖ1 ölçümleri: tamsayı ↔ işaretçi dönüşümü (A-41, A-42, A-46, A-47).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-DO1_on_kayit.md``.

``sinifla``  Hüküm 2 — K4'te her ``-Wint-conversion`` geçişinin eksenleri (yer, yön, genişlik,
             kaynak ifadenin türü, çağrılanın türü), akraba uyarıların sayımı, "yalnız bu sınıf
             kalkarsa geçecek dosya" üst sınırı. Kod yazılmaz, metin değişmez.
``kiyas``    Ölçüm 1 — K4 → K5 (geçen, yeni geçen, düşen, dönüşüm dağılımı, reddedilen sınıflar).
``aday``     Ölçüm 2'nin örneklemi ve derlemesi: K5'te YENİ geçen dosyalar (dönüşümlü) ve K4'te
             zaten geçen dosyalar (taban) — beş K1 düzeyi + K2 profili; korumalı düzen
             (``cift_kumesi.korumali``); K1 ``bayt_eş`` hükmü burada verilir (Ghidra'sız).
``zorla``    Hüküm 7'nin örneklemi ve derlemesi: kuralın reddettiği sınıflarda dönüşüm ZORLA yazılır.
``k2``       K2 (P-code öykünmesi) — ``aday`` / ``zorla`` çıktısındaki nesneler ↔ özgün ikili.
             Ghidra kuyruğundan: ``~/karadul_olcum/ghidra_kuyruk.sh GKDO1 <etiket> python … k2 …``.

Hiçbir ikili ya da nesne işlemcide çalıştırılmaz (A-46): derleme ``clang -c`` / ``-fsyntax-only``,
K1 bayt karşılaştırması, K2 yalnız P-code yorumlama. K2 damga yazmaz (A-47); motor taban hâliyle
kullanılır (GK-E3 öncesi). Girdi köklerine yazılmaz.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import hashlib
import importlib.util
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import donusum as DN  # noqa: E402


def _betik(ad: str):
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gkdo1_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


UO = _betik("urun_onsoz_olc")   # K4 / K5 kolları, girdiler, aralıklı derleme
D = UO.D

#: Eşzamanlı derleme işi (ORTAK_D1 §11, 08:5x: ajan başına en çok 2).
DO1_ES_ZAMANLI = 2
#: Ölçüm 2 ve hüküm 7 örneklemlerinin tohumu ve büyüklükleri (ön kayıt §3).
DO1_ORNEK_TOHUM = 20261202
DO1_N_ISLEV = 200
DO1_N_ZORLA = 40
#: Ölçüm 2'de işlev başına K2 çiftinin grupları (gönderim hüküm 6: mac/tmux ve Debian orantılı).
DO1_GRUPLAR = ("mac", "debian")


def _json(yol: Path):
    return json.loads(Path(yol).read_text(encoding="utf-8"))


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in Path(yol).read_text(encoding="utf-8").splitlines() if s.strip()]


def _yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1), encoding="utf-8")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _uptime() -> str:
    return subprocess.run(["/usr/bin/uptime"], capture_output=True, text=True, check=False).stdout.strip()


def _y(n) -> str:
    return f"{n:,}".replace(",", " ") if isinstance(n, int) else str(n)


# ---------------------------------------------------------------------------
# Hüküm 2 — sınıflama
# ---------------------------------------------------------------------------
def _k4_koku(olcum: Path, etiket: str) -> Path:
    return olcum / UO.DONUSUM_TABAN_KOLU / etiket.replace("/", "__")


def siniflanan(g, olcum: Path, is_sayisi: int, zaman_asimi: int) -> list[dict]:
    """Bir çıktıda K4'te geçmeyen her birim: dönüşüm geçişlerinin eksenleri + öbür hataların sayısı."""
    birimler = UO.OO.birimleri_oku(g.proje)
    u = UO.uret(UO.DONUSUM_TABAN_KOLU, g, birimler)
    kok = _k4_koku(olcum, g.etiket)
    if _json(kok / "ozet.json").get("onsoz_kume_sha256") != UO.OO.onsoz_kume_ozeti(u.onsozler):
        raise SystemExit(f"K4 ölçümünün önsöz kümesi bu ağacınkiyle aynı değil (DUR): {kok}")
    model = UO.veri_modeli_oku(g)
    types_h = g.proje / "include" / "types.h"
    k4 = {r["dosya"]: r for r in _jsonl(kok / "dosyalar.jsonl")}

    def tek(anahtar: str) -> dict:
        r = k4[anahtar]
        kayit = {"dosya": anahtar, "durum": r.get("durum"), "hata_K": r.get("hata_K")}
        if r.get("durum") != "tamam" or r["hata_K"] == 0:
            return kayit
        dosya = g.proje / anahtar
        ek = ["-include", str(types_h), "-include", str(UO._onsoz_yolu(kok / "onsoz", anahtar))]
        tanilar = DN.tanilari_coz(UO.aralikli_derle(dosya, g.proje, ek, zaman_asimi), str(dosya), hepsi=True)
        gecisler = DN.gecisleri_cikar(birimler[anahtar], tanilar, DN.baglam_kur(u.evren, u.onsozler[anahtar], model))
        hata = [t for t in tanilar if t.tur == "error"]
        kayit.update({
            "hata_aralikli": len(hata),
            "diger_hata": sum(1 for t in hata if not (t.kendi and t.secenek == DN.SECENEK_DONUSUM)),
            "diger_secenek": dict(collections.Counter(t.secenek or "-" for t in hata
                                                      if not (t.kendi and t.secenek == DN.SECENEK_DONUSUM))),
            "akraba": dict(collections.Counter(f"{t.secenek}|{t.tur}" for t in tanilar
                                               if t.kendi and t.secenek in DN.AKRABA_SECENEKLER)),
            "gecisler": [{"anahtar": UO.gecis_anahtari(x), "karar": x.karar, "dal": x.dal, "satir": x.satir,
                          "kaynak_tip": x.kaynak_tip, "hedef_tip": x.hedef_tip,
                          "kaynak_genislik": x.kaynak_genislik, "hedef_genislik": x.hedef_genislik,
                          "kaynak_isaretli": x.kaynak_isaretli, "aralik": x.bas >= 0} for x in gecisler],
        })
        return kayit

    with concurrent.futures.ThreadPoolExecutor(max_workers=is_sayisi) as havuz:
        return list(havuz.map(tek, sorted(birimler)))


EKSENLER = ("yer", "yon", "genislik", "ifade_turu", "cagrilan_turu")


def sinifla_ozeti(kayitlar: dict[str, list[dict]]) -> dict:
    """Sınıf × (geçiş, dosya, yalnız bu sınıf) tablosu ve üst sınırlar (``engel_sayimi.py``'nin yöntemi)."""
    gecis: collections.Counter = collections.Counter()
    dosya: collections.Counter = collections.Counter()
    yalniz: collections.Counter = collections.Counter()
    eksen = {e: [collections.Counter(), collections.Counter()] for e in EKSENLER}
    dal = [collections.Counter(), collections.Counter(), collections.Counter()]   # geçiş, dosya, yalnız bu dal
    akraba = [collections.Counter(), collections.Counter()]
    genislik_farki: collections.Counter = collections.Counter()
    ust = collections.Counter()
    cikti_basina = {}
    for etiket, ks in kayitlar.items():
        c = collections.Counter()
        for k in ks:
            c["dosya"] += 1
            if k.get("durum") != "tamam":
                c["zaman_asimi"] += 1
                continue
            if k["hata_K"] == 0:
                c["gecen_K4"] += 1
                continue
            if k["hata_aralikli"] != k["hata_K"]:
                c["hata_sayisi_farkli"] += 1
            for a, n in (k.get("akraba") or {}).items():
                akraba[0][a] += n
                akraba[1][a] += 1
            gs = k["gecisler"]
            if not gs:
                continue
            c["donusum_hatali_dosya"] += 1
            c["donusum_gecisi"] += len(gs)
            siniflar = {f"{x['anahtar']}|{x['karar']}|{x['dal']}" for x in gs}
            dallar = {x["dal"] for x in gs}
            kararlar = {x["karar"] for x in gs}
            for x in gs:
                gecis[f"{x['anahtar']}|{x['karar']}|{x['dal']}"] += 1
                dal[0][x["dal"]] += 1
                for e, v in zip(EKSENLER, x["anahtar"].split("|")):
                    eksen[e][0][v] += 1
                if x["dal"] == DN.DAL_AYRI_GENISLIK:
                    genislik_farki[f"{x['anahtar'].split('|')[1]}|{x['kaynak_genislik']}→{x['hedef_genislik']}|"
                                   f"isaretli={x['kaynak_isaretli']}"] += 1
            for s in siniflar:
                dosya[s] += 1
            for d in dallar:
                dal[1][d] += 1
            for i, e in enumerate(EKSENLER):
                for v in {x["anahtar"].split("|")[i] for x in gs}:
                    eksen[e][1][v] += 1
            if k["diger_hata"] == 0:
                c["yalniz_donusum"] += 1                  # bütün dönüşümler kalkarsa geçer (üst sınır)
                if len(siniflar) == 1:
                    yalniz[next(iter(siniflar))] += 1
                if len(dallar) == 1:
                    dal[2][next(iter(dallar))] += 1
                if kararlar <= {DN.KARAR_KABUL}:
                    c["yalniz_kabul"] += 1                # kural (taslak) uygulanırsa geçer (üst sınır)
                if kararlar <= {DN.KARAR_KABUL, DN.KARAR_AYRI}:
                    c["yalniz_kabul_ya_da_ayri"] += 1
        cikti_basina[etiket] = dict(c)
        ust.update(c)
    return {
        "toplam": dict(ust), "cikti": cikti_basina,
        "sinif": [{"sinif": s, "gecis": n, "dosya": dosya[s], "yalniz_bu": yalniz[s]} for s, n in gecis.most_common()],
        "eksen": {e: {v: {"gecis": n, "dosya": eksen[e][1][v]} for v, n in eksen[e][0].most_common()} for e in EKSENLER},
        "dal": {d: {"gecis": n, "dosya": dal[1][d], "yalniz_bu": dal[2][d]} for d, n in dal[0].most_common()},
        "genislik_farki": dict(genislik_farki.most_common()),
        "akraba": {a: {"tani": n, "dosya": akraba[1][a]} for a, n in akraba[0].most_common()},
    }


def sinifla_md(o: dict, baslik: str) -> str:
    t = o["toplam"]
    out = [f"# GK-DÖ1 — sınıflama ({baslik}; K4, `-Wint-conversion`)\n",
           f"- dosya {_y(t.get('dosya', 0))}; K4'te geçen {_y(t.get('gecen_K4', 0))}; dönüşüm hatası taşıyan dosya "
           f"{_y(t.get('donusum_hatali_dosya', 0))}; geçiş {_y(t.get('donusum_gecisi', 0))}",
           f"- **üst sınırlar (dosya):** bütün hataları dönüşüm olan {_y(t.get('yalniz_donusum', 0))}; hepsi kuralın "
           f"kabul ettiği {_y(t.get('yalniz_kabul', 0))}; kabul + ayrı karar {_y(t.get('yalniz_kabul_ya_da_ayri', 0))}",
           f"- aralıklı derlemede hata sayısı K4 kaydından farklı dosya: {_y(t.get('hata_sayisi_farkli', 0))}\n",
           "## Çıktı başına\n", "| Çıktı | dosya | K4 geçen | dönüşüm hatalı dosya | geçiş | yalnız dönüşüm | yalnız kabul | kabul + ayrı |",
           "|---|---|---|---|---|---|---|---|"]
    for e, c in o["cikti"].items():
        out.append(f"| {e} | {_y(c.get('dosya', 0))} | {_y(c.get('gecen_K4', 0))} | {_y(c.get('donusum_hatali_dosya', 0))} | "
                   f"{_y(c.get('donusum_gecisi', 0))} | {_y(c.get('yalniz_donusum', 0))} | {_y(c.get('yalniz_kabul', 0))} | "
                   f"{_y(c.get('yalniz_kabul_ya_da_ayri', 0))} |")
    for e in EKSENLER:
        out += [f"\n## Eksen: {e}\n", "| Değer | geçiş | dosya |", "|---|---|---|"]
        out += [f"| `{v}` | {_y(x['gecis'])} | {_y(x['dosya'])} |" for v, x in o["eksen"][e].items()]
    out += ["\n## Kuralın dalı (taslak)\n", "| Dal | geçiş | dosya | yalnız bu dal kalkarsa geçecek dosya |", "|---|---|---|---|"]
    out += [f"| `{d}` | {_y(x['gecis'])} | {_y(x['dosya'])} | {_y(x['yalniz_bu'])} |" for d, x in o["dal"].items()]
    out += ["\n## Sınıf (yer | yön | genişlik | kaynak ifade türü | çağrılanın türü | karar | dal)\n",
            "| Sınıf | geçiş | dosya | yalnız bu sınıf kalkarsa geçecek dosya |", "|---|---|---|---|"]
    out += [f"| `{x['sinif']}` | {_y(x['gecis'])} | {_y(x['dosya'])} | {_y(x['yalniz_bu'])} |" for x in o["sinif"][:60]]
    if len(o["sinif"]) > 60:
        out.append(f"| … {len(o['sinif']) - 60} sınıf daha | {_y(sum(x['gecis'] for x in o['sinif'][60:]))} | | |")
    out += ["\n## Genişliği farklı geçişler (yön | kaynak → hedef bayt | kaynağın işareti)\n", "| | geçiş |", "|---|---|"]
    out += [f"| `{k}` | {_y(n)} |" for k, n in o["genislik_farki"].items()]
    out += ["\n## Akraba tanılar (dönüştürülmez; ayrı sütun)\n", "| Seçenek | tür | tanı | dosya |", "|---|---|---|---|"]
    out += [f"| `{a.split('|')[0]}` | {a.split('|')[1]} | {_y(x['tani'])} | {_y(x['dosya'])} |" for a, x in o["akraba"].items()]
    return "\n".join(out) + "\n"


def komut_sinifla(a: argparse.Namespace) -> int:
    olcum, cikti = a.olcum.expanduser().resolve(), a.cikti.expanduser().resolve()
    t0, yuk0 = time.time(), _uptime()
    kayitlar = {}
    for g in UO.girdiler(a.ana, a.yalniz, a.s8_taban):
        kayitlar[g.etiket] = siniflanan(g, olcum, a.is_sayisi, a.dosya_zaman_asimi)
        yol = cikti / "sinifla" / (g.etiket.replace("/", "__") + ".jsonl")
        yol.parent.mkdir(parents=True, exist_ok=True)
        yol.write_text("".join(json.dumps(k, ensure_ascii=False) + "\n" for k in kayitlar[g.etiket]), encoding="utf-8")
        print(g.etiket, sum(len(k.get("gecisler") or []) for k in kayitlar[g.etiket]), "geçiş", flush=True)
    o = sinifla_ozeti(kayitlar)
    o["kunye"] = {"kural_surumu": DN.DONUSUM_KURAL_SURUMU, "donusum_sha256": _sha(Path(DN.__file__).read_bytes()),
                  "sure_sn": round(time.time() - t0, 1), "uptime_bas": yuk0, "uptime_son": _uptime(),
                  "is": a.is_sayisi, "aralik_bayragi": UO.ARALIK_BAYRAGI}
    _yaz(cikti / f"sinifla_{a.ad}.json", o)
    (cikti / f"sinifla_{a.ad}.md").write_text(sinifla_md(o, a.ad), encoding="utf-8")
    print({k: o["toplam"].get(k) for k in ("dosya", "gecen_K4", "donusum_hatali_dosya", "donusum_gecisi",
                                           "yalniz_donusum", "yalniz_kabul", "yalniz_kabul_ya_da_ayri")})
    return 0


def komut_sinifla_ozet(a: argparse.Namespace) -> int:
    """Saklı eksenlerden (``sinifla/*.jsonl``) kararı bugünkü kuralla yeniden hesaplayıp özeti yazar."""
    cikti = a.cikti.expanduser().resolve()
    kayitlar = {}
    for etiket in UO.S8_ETIKETLERI:
        yol = cikti / "sinifla" / (etiket.replace("/", "__") + ".jsonl")
        if not yol.is_file():
            continue
        ks = _jsonl(yol)
        for k in ks:
            for x in k.get("gecisler") or []:
                yer, yon, gen, tur, _ = x["anahtar"].split("|")
                x["karar"], x["dal"] = DN.karar_ver(yon, gen, tur, DN._hedef_yazilabilir(x["hedef_tip"]), x["aralik"])
        kayitlar[etiket] = ks
    o = sinifla_ozeti(kayitlar)
    o["kunye"] = {"kural_surumu": DN.DONUSUM_KURAL_SURUMU, "donusum_sha256": _sha(Path(DN.__file__).read_bytes()),
                  "yeniden_hesap": True}
    _yaz(cikti / f"sinifla_{a.ad}.json", o)
    (cikti / f"sinifla_{a.ad}.md").write_text(sinifla_md(o, a.ad), encoding="utf-8")
    print({k: o["toplam"].get(k) for k in ("donusum_hatali_dosya", "donusum_gecisi", "yalniz_donusum", "yalniz_kabul",
                                           "yalniz_kabul_ya_da_ayri")})
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("sinifla")
    s.add_argument("--ana", required=True, type=Path)
    s.add_argument("--s8-taban", required=True, type=Path)
    s.add_argument("--olcum", required=True, type=Path, help="K4 ölçümünün --cikti kökü (K4/<çıktı>/dosyalar.jsonl)")
    s.add_argument("--yalniz", action="append")
    s.add_argument("--cikti", required=True, type=Path)
    s.add_argument("--is", dest="is_sayisi", type=int, default=DO1_ES_ZAMANLI)
    s.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    s.add_argument("--ad", default="s8")
    s.set_defaults(islem=komut_sinifla)
    so = alt.add_parser("sinifla-ozet")
    so.add_argument("--cikti", required=True, type=Path)
    so.add_argument("--ad", default="s8")
    so.set_defaults(islem=komut_sinifla_ozet)
    a = ap.parse_args(argv)
    if getattr(a, "is_sayisi", 1) > DO1_ES_ZAMANLI:
        raise SystemExit(f"eşzamanlı derleme en çok {DO1_ES_ZAMANLI} (ORTAK_D1 §11)")
    return a.islem(a)


if __name__ == "__main__":
    raise SystemExit(main())
