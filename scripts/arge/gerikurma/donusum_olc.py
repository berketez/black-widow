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
``arayuz``   Ölçüm 2 eki — K2'nin kanal b kayıtlarında (çağrıda argüman yazmacı farkı) farklı yazmaç,
             dönüşüm yazılan argümanın yazmacı mı (kesin kanallar argüman değerini görmez).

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
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)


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


# ---------------------------------------------------------------------------
# Ölçüm 1 — K4 → K5 kıyası
# ---------------------------------------------------------------------------
def _gecen(kayitlar: dict[str, dict]) -> set[str]:
    return {d for d, r in kayitlar.items() if r.get("durum") == "tamam" and r["hata_K"] == 0}


def _kol(olcum: Path, kol: str, etiket: str) -> dict[str, dict]:
    return {r["dosya"]: r for r in _jsonl(olcum / kol / etiket.replace("/", "__") / "dosyalar.jsonl")}


def do1_kiyas(olcum: Path) -> dict:
    sonuc = []
    for etiket in UO.S8_ETIKETLERI:
        if not (olcum / "K5" / etiket.replace("/", "__") / "dosyalar.jsonl").is_file():
            continue
        k4, k5 = _kol(olcum, UO.DONUSUM_TABAN_KOLU, etiket), _kol(olcum, "K5", etiket)
        g4, g5 = _gecen(k4), _gecen(k5)
        oz = _json(olcum / "K5" / etiket.replace("/", "__") / "ozet.json")["donusum"]
        yeni = sorted(g5 - g4)
        # dönüşümden sonra da geçmeyen: kalan hataların hepsi reddedilen dönüşüm mü
        yalniz_ret = [d for d, r in k5.items() if d not in g5 and r.get("durum") == "tamam"
                      and (r.get("donusum") or {}).get("reddedilen")
                      and r["hata_K"] == sum((r["donusum"]["reddedilen"]).values())]
        sonuc.append({
            "etiket": etiket, "dosya": len(k5), "gecen": [len(g4), len(g5)],
            "yeni_gecen": yeni, "dusen": sorted(g4 - g5),
            "yeni_gecen_donusumsuz": [d for d in yeni if not (k5[d].get("donusum") or {}).get("uygulanan")],
            "yeni_gecen_dagilim": dict(sorted(collections.Counter(
                k5[d]["donusum"]["uygulanan"] for d in yeni).items())),
            "yeni_gecen_islev": sum(k5[d].get("islev_sayisi", 0) for d in yeni),
            "hata_K": [sum(r.get("hata_K", 0) for r in k.values() if r.get("durum") == "tamam") for k in (k4, k5)],
            "yalniz_reddedilen_yuzunden_gecmeyen": sorted(yalniz_ret),
            "donusum": oz,
        })
    return {"ciktilar": sonuc}


def do1_kiyas_md(r: dict) -> str:
    c = r["ciktilar"]
    out = ["# GK-DÖ1 — K4 → K5 (açık dönüşüm)\n",
           "| Çıktı | `.c` | geçen K4 → **K5** | yeni geçen | düşen | etiketli dosya (geçen) | dönüşüm | ikinci tur | "
           "geri alınan | yalnız reddedilen yüzünden geçmeyen | hata K4 → K5 |", "|---|---|---|---|---|---|---|---|---|---|---|"]

    def satir(ad, xs):
        t = lambda f: sum(f(x) for x in xs)  # noqa: E731
        out.append(
            f"| {ad} | {_y(t(lambda x: x['dosya']))} | {_y(t(lambda x: x['gecen'][0]))} → **{_y(t(lambda x: x['gecen'][1]))}** | "
            f"{_y(t(lambda x: len(x['yeni_gecen'])))} | {_y(t(lambda x: len(x['dusen'])))} | "
            f"{_y(t(lambda x: x['donusum']['etiketli_dosya']))} ({_y(t(lambda x: x['donusum']['etiketli_gecen_dosya']))}) | "
            f"{_y(t(lambda x: x['donusum']['donusum_toplam']))} | {_y(t(lambda x: x['donusum']['ikinci_tur_dosya']))} | "
            f"{_y(t(lambda x: sum(x['donusum']['geri_alinan_dosya'].values())))} | "
            f"{_y(t(lambda x: len(x['yalniz_reddedilen_yuzunden_gecmeyen'])))} | "
            f"{_y(t(lambda x: x['hata_K'][0]))} → {_y(t(lambda x: x['hata_K'][1]))} |")

    for x in c:
        satir(x["etiket"], [x])
    if len(c) > 1:
        satir("**toplam**", c)
    for baslik, alan in (("Yazılan dönüşümlerin dalı", "uygulanan_dal"), ("Yazılmayan geçişler (karar | dal)", "reddedilen")):
        say: collections.Counter = collections.Counter()
        for x in c:
            say.update(x["donusum"][alan])
        out += [f"\n## {baslik}\n", "| | geçiş |", "|---|---|"] + [f"| `{k}` | {_y(n)} |" for k, n in say.most_common()]
    dag: collections.Counter = collections.Counter()
    hepsi: collections.Counter = collections.Counter()
    for x in c:
        dag.update({int(k): v for k, v in x["yeni_gecen_dagilim"].items()})
        hepsi.update({int(k): v for k, v in x["donusum"]["dosya_basina_dagilim"].items()})

    def kova(d):
        return {"1": d[1], "2": d[2], "3–5": sum(v for k, v in d.items() if 3 <= k <= 5),
                "6–10": sum(v for k, v in d.items() if 6 <= k <= 10), ">10": sum(v for k, v in d.items() if k > 10)}

    out += ["\n## Dosya başına dönüşüm sayısı (dosya)\n", "| Dönüşüm | yeni geçen dosyalarda | etiketli bütün dosyalarda |", "|---|---|---|"]
    out += [f"| {k} | {_y(v)} | {_y(kova(hepsi)[k])} |" for k, v in kova(dag).items()]
    out.append(f"\n- yeni geçen dosyalardaki işlev: {_y(sum(x['yeni_gecen_islev'] for x in c))}; "
               f"dönüşüm yazılmadan yeni geçen dosya: {_y(sum(len(x['yeni_gecen_donusumsuz']) for x in c))}")
    return "\n".join(out) + "\n"


def komut_kiyas(a: argparse.Namespace) -> int:
    r = do1_kiyas(a.olcum.expanduser().resolve())
    hedef = a.cikti.expanduser().resolve()
    _yaz(hedef / f"do1_kiyas_{a.ad}.json", r)
    (hedef / f"do1_kiyas_{a.ad}.md").write_text(do1_kiyas_md(r), encoding="utf-8")
    print(do1_kiyas_md(r).split("\n## ")[0])
    return 0 if all(not x["dusen"] for x in r["ciktilar"]) else 2


# ---------------------------------------------------------------------------
# Ölçüm 2 — aday nesneleri, K1 (bayt_eş) ve K2 (öykünme)
# ---------------------------------------------------------------------------
KUME_DONUSUMLU = "donusumlu"   # K5'te YENİ geçen dosyalar (dönüşüm yazılmış)
KUME_TABAN = "taban"           # K4'te zaten geçen dosyalar (dönüşümsüz)
KUME_ZORLA = "zorla"           # hüküm 7 (Z1): kuralın reddettiği geçişler zorla yazılmış
KUME_ADRES = "adres_geciren"   # hüküm 7 (Z2): K3 önsözü (veri adı dizi biçimli; adres geçer)
#: Hüküm 7'de zorla yazılan dallar.
ZORLA_DALLARI = (DN.DAL_RET_VERI_ADI, DN.DAL_RET_SABIT, DN.DAL_AYRI_GENISLIK)


def _k2_betigi():
    return _betik("k2_aday_olc")


class Cikti:
    """Bir S8 çıktısı (bugünkü taban): özgün ikili, ad haritası, proje; görüntü yalnız K2'de kurulur."""

    def __init__(self, etiket: str, s8_taban: Path, K2) -> None:
        self.etiket = etiket
        self.dizin = s8_taban / UO.S8_ANAHTARLARI[etiket]
        self.proje = self.dizin / "out" / "src"
        statik = sorted(self.dizin.glob("ws/workspaces/*/*/static"))
        assert len(statik) == 1, statik
        ham = [p for p in (statik[0].parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
        assert len(ham) == 1, ham
        self.ham = ham[0]
        self.ozgun = K2.kk.Nesne.oku(self.ham)
        self.macho = self.ozgun.bicim == "macho"
        self.onek = "_" if self.macho else ""
        self.basliklar: dict[str, list[tuple[str, int, int]]] = {}
        self.ad_adresi: dict[str, int] = {}
        cakisan: set[str] = set()
        for p in sorted((self.proje / "src").rglob("*.c")):
            liste = [(m.group(1), int(m.group(2), 16), int(m.group(3)))
                     for m in K2.K1._ISLEV_BASLIGI.finditer(p.read_text(encoding="utf-8", errors="replace"))]
            self.basliklar[str(p.relative_to(self.proje))] = liste
            for ad, adres, _ in liste:
                if self.ad_adresi.setdefault(ad, adres) != adres:
                    cakisan.add(ad)
        for ad in cakisan:
            del self.ad_adresi[ad]

    def hedef_bayraklari(self, K2) -> list[str]:
        return ["--target=" + ("arm64-apple-macos" if self.macho else "aarch64-unknown-linux-gnu"),
                *([] if self.macho else K2.K1.ELF_EK_BAYRAKLARI)]


def orantili_adet(havuz: dict[str, int], n: int) -> dict[str, int]:
    """Havuz büyüklükleriyle orantılı adetler (en büyük kalan; ``k2_aday_olc.orneklem``'in kuralı)."""
    toplam = sum(havuz.values())
    if toplam == 0:
        return {e: 0 for e in havuz}
    n = min(n, toplam)
    pay = {e: n * v / toplam for e, v in havuz.items()}
    adet = {e: int(p) for e, p in pay.items()}
    for e in sorted(pay, key=lambda e: (-(pay[e] - adet[e]), e))[: n - sum(adet.values())]:
        adet[e] += 1
    return adet


def _sec(havuz: list[dict], adet: int, tohum: str) -> list[dict]:
    sirali = sorted(havuz, key=lambda k: (k["dosya"], k["islev"], k["adres"]))
    return random.Random(tohum).sample(sirali, min(adet, len(sirali)))


def _nesne_yolu(kok: Path, kume: str, etiket: str, profil: str, dosya: str) -> Path:
    return kok / kume / etiket.replace("/", "__") / "obj" / profil.lstrip("-") / (hashlib.sha1(dosya.encode()).hexdigest()[:20] + ".o")


def birimi_derle(CK, K2, c: Cikti, kok: Path, kume: str, dosya: str, kaynak: Path, onsoz: Path,
                 profiller: tuple[str, ...]) -> dict:
    """Bir birimi korumalı düzende derler: K1 düzeyleri + ``k2`` (K2 profili). Ürün kipi önsözü."""
    ortak = [*c.hedef_bayraklari(K2), f"-I{c.proje / 'include'}", "-include", str(c.proje / "include" / "types.h"),
             "-include", str(onsoz), DIL_BAYRAGI]
    sonuc: dict = {"nesne": {}, "hata": {}}
    for p in profiller:
        if p == "k2":
            hedef = _nesne_yolu(kok, kume, c.etiket, "k2", dosya)
            tamam, hata, _ = CK.derle(kok, c.proje, CK.CLANG, K2.K2_PROFILI[0], [], str(kaynak), hedef,
                                      (*K2.K2_PROFILI[1:], *ortak))
        else:
            hedef = _nesne_yolu(kok, kume, c.etiket, p, dosya)
            tamam, hata, _ = CK.derle(kok, c.proje, CK.CLANG, p, [], str(kaynak), hedef, tuple(ortak))
        if tamam:
            sonuc["nesne"][p] = str(hedef)
        else:
            sonuc["hata"][p] = hata[:200]
    return sonuc


def k1_hukmu(K2, c: Cikti, cozucu, ozgun_komut, nesneler: dict[str, str], islev: str, adres: int, boyut: int) -> dict:
    """``k1_olc.aday_koku``'nun ``bayt_eş`` kuralı: herhangi bir düzeyde geçen ``geçti``."""
    kk = K2.kk
    profiller = [p for p in kk.DERLEME_PROFILLERI if p in nesneler]
    if len(profiller) != len(kk.DERLEME_PROFILLERI):
        return {"hukum": kk.HUKUMSUZ, "neden": "aday nesnesi yok (derlenmedi)", "gecen_profil": []}
    og = c.ozgun.bagli_goruntu(adres - cozucu.fark, boyut, ozgun_komut)
    h = {}
    for p in profiller:
        ag = kk.Nesne.oku(nesneler[p]).islev(c.onek + islev)
        if og is None or ag is None:
            h[p] = kk.Hukum(kk.HUKUMSUZ, "özgün baytlar okunamadı" if og is None else "aday simgesi yok")
        else:
            h[p] = kk.bayt_es_bagli(ag, og, cozucu)
    gecen = [p for p in profiller if h[p].gecti]
    if gecen:
        return {"hukum": kk.GECTI, "neden": "", "gecen_profil": gecen}
    if any(x.hukum == kk.HUKUMSUZ for x in h.values()):
        return {"hukum": kk.HUKUMSUZ, "gecen_profil": [],
                "neden": next(x.neden for x in h.values() if x.hukum == kk.HUKUMSUZ).split(" (+")[0]}
    return {"hukum": kk.GECMEDI, "gecen_profil": [],
            "neden": collections.Counter(x.neden.split(" (+")[0] for x in h.values()).most_common(1)[0][0]}


def _islev_havuzu(c: Cikti, dosyalar: list[str], kume: str, ek: dict[str, dict] | None = None) -> list[dict]:
    return [{"kume": kume, "cikti": c.etiket, "dosya": d, "islev": ad, "adres": f"{adres:x}", "boyut": boyut,
             **((ek or {}).get(d) or {})}
            for d in dosyalar for ad, adres, boyut in c.basliklar.get(d, [])]


def komut_aday(a: argparse.Namespace) -> int:
    """Ölçüm 2: örneklem (dönüşümlü + taban), derleme (beş K1 düzeyi + K2 profili), K1 hükmü."""
    K2, CK = _k2_betigi(), _betik("cift_kumesi")
    olcum, kok = a.olcum.expanduser().resolve(), a.kok.expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    t0, yuk0 = time.time(), _uptime()
    etiketler = [e for e in UO.S8_ETIKETLERI if not a.yalniz or e in a.yalniz]
    ciktilar = {e: Cikti(e, a.s8_taban, K2) for e in etiketler}
    havuz: dict[str, dict[str, list[dict]]] = {KUME_DONUSUMLU: {}, KUME_TABAN: {}}
    for e, c in ciktilar.items():
        k4, k5 = _kol(olcum, UO.DONUSUM_TABAN_KOLU, e), _kol(olcum, "K5", e)
        g4, g5 = _gecen(k4), _gecen(k5)
        dallar = {d: {"dallar": sorted({x["kural"] for x in k5[d]["donusum"]["kayitlar"]}),
                      "ifade_turleri": sorted({x["ifade_turu"] for x in k5[d]["donusum"]["kayitlar"]}),
                      "donusum": k5[d]["donusum"]["uygulanan"]} for d in g5 - g4}
        havuz[KUME_DONUSUMLU][e] = _islev_havuzu(c, sorted(g5 - g4), KUME_DONUSUMLU, dallar)
        havuz[KUME_TABAN][e] = _islev_havuzu(c, sorted(g4), KUME_TABAN)
    adet = orantili_adet({e: len(v) for e, v in havuz[KUME_DONUSUMLU].items()}, a.n)
    secilen: list[dict] = []
    for kume in (KUME_DONUSUMLU, KUME_TABAN):
        for e in etiketler:
            secilen += _sec(havuz[kume][e], adet[e], f"{DO1_ORNEK_TOHUM}:{kume}:{e}")
    birimler = sorted({(k["kume"], k["cikti"], k["dosya"]) for k in secilen})
    profiller = (*K2.kk.DERLEME_PROFILLERI, "k2")

    def derle(b: tuple[str, str, str]) -> tuple[tuple[str, str, str], dict]:
        kume, e, dosya = b
        c = ciktilar[e]
        kaynak = (olcum / "K5" / e.replace("/", "__") / UO.GOLGE_DIZINI / dosya) if kume == KUME_DONUSUMLU else c.proje / dosya
        onsoz = UO._onsoz_yolu(olcum / UO.DONUSUM_TABAN_KOLU / e.replace("/", "__") / "onsoz", dosya)
        return b, birimi_derle(CK, K2, c, kok, kume, dosya, kaynak, onsoz, profiller)

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.is_sayisi) as havuz_is:
        derleme = dict(havuz_is.map(derle, birimler))
    cozuculer = {e: (K2.kk.BagliCozucu(c.ozgun, c.ad_adresi, simge_oneki=c.onek), K2.kk.objdump_coz(c.ham, c.ozgun))
                 for e, c in ciktilar.items()}
    for k in secilen:
        d = derleme[(k["kume"], k["cikti"], k["dosya"])]
        cozucu, komut = cozuculer[k["cikti"]]
        k["nesne_k2"] = d["nesne"].get("k2")
        k["derleme_hatasi"] = d["hata"]
        k["k1"] = k1_hukmu(K2, ciktilar[k["cikti"]], cozucu, komut, d["nesne"], k["islev"], int(k["adres"], 16), k["boyut"])
    ozet = {
        "tohum": DO1_ORNEK_TOHUM, "n": a.n, "adet": adet,
        "havuz": {kume: {e: len(v) for e, v in hv.items()} for kume, hv in havuz.items()},
        "birim": len(birimler),
        "birim_derlenen": {p: sum(1 for d in derleme.values() if p in d["nesne"]) for p in profiller},
        "k1": {kume: dict(collections.Counter(k["k1"]["hukum"] for k in secilen if k["kume"] == kume))
               for kume in (KUME_DONUSUMLU, KUME_TABAN)},
        "k1_grup": {f"{kume}:{g}": dict(collections.Counter(
            k["k1"]["hukum"] for k in secilen if k["kume"] == kume and k["cikti"].startswith(g + "/")))
            for kume in (KUME_DONUSUMLU, KUME_TABAN) for g in DO1_GRUPLAR},
        "profil": {"k1": list(K2.kk.DERLEME_PROFILLERI), "k2": list(K2.K2_PROFILI)},
        "sure_sn": round(time.time() - t0, 1), "uptime_bas": yuk0, "uptime_son": _uptime(),
        "kayitlar": secilen,
    }
    _yaz(a.cikti, ozet)
    print({k: ozet[k] for k in ("adet", "birim", "birim_derlenen", "k1", "sure_sn")})
    return 0


def komut_zorla(a: argparse.Namespace) -> int:
    """Hüküm 7. Z1: reddedilen geçişler zorla yazılır (derlenebilen her dosya). Z2: K5'te yeni geçen ve
    ``veri_simgesi_degeri`` dönüşümü taşıyan dosyalar K3 önsözüyle (dizi bildirimi: adres geçer)."""
    K2, CK = _k2_betigi(), _betik("cift_kumesi")
    olcum, kok = a.olcum.expanduser().resolve(), a.kok.expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    secilen: list[dict] = []
    sayim: dict = {}
    z2_havuz: list[dict] = []
    z2_bilgi: dict[tuple[str, str], dict] = {}
    for g in UO.girdiler(a.ana, a.yalniz, a.s8_taban):
        c = Cikti(g.etiket, a.s8_taban, K2)
        birimler = UO.OO.birimleri_oku(g.proje)
        model = UO.veri_modeli_oku(g)
        k4, k5 = _kol(olcum, UO.DONUSUM_TABAN_KOLU, g.etiket), _kol(olcum, "K5", g.etiket)
        g4, g5 = _gecen(k4), _gecen(k5)
        types_h = g.proje / "include" / "types.h"
        s = collections.Counter()
        for kume, onsoz_kolu, adaylar in (
                (KUME_ZORLA, UO.DONUSUM_TABAN_KOLU,
                 sorted(d for d, r in k5.items() if d not in g5 and any(
                     x.split("|")[1] in ZORLA_DALLARI for x in ((r.get("donusum") or {}).get("reddedilen") or {})))),
                (KUME_ADRES, "K3",
                 sorted(d for d in g5 - g4 if any(x["ifade_turu"] == DN.IFADE_VERI_DEGERI
                                                  for x in k5[d]["donusum"]["kayitlar"])))):
            if not adaylar:
                continue
            u = UO.uret(onsoz_kolu, g, birimler)
            golge = UO.golge_proje(kok / kume / g.etiket.replace("/", "__"), g)
            onsoz_dizini = kok / kume / g.etiket.replace("/", "__") / "onsoz"
            onsoz_dizini.mkdir(parents=True, exist_ok=True)
            for d in adaylar:
                s[f"{kume}:aday_dosya"] += 1
                oy = UO._onsoz_yolu(onsoz_dizini, d)
                oy.write_text(u.onsozler[d].metin, encoding="utf-8")
                ek = ["-include", str(types_h), "-include", str(oy)]
                ds, hedef = UO.donusum_dene(d, birimler[d], DN.baglam_kur(u.evren, u.onsozler[d], model), golge, ek,
                                            a.dosya_zaman_asimi, zorla=lambda x: x.dal in ZORLA_DALLARI)
                kalan = [t for t in DN.tanilari_coz(UO.aralikli_derle(hedef, golge, ek, a.dosya_zaman_asimi),
                                                    str(hedef), hepsi=True) if t.tur == "error"]
                if kalan:
                    s[f"{kume}:derlenmeyen_dosya"] += 1
                    continue
                zorlanan = [x for x in ds.kayitlar if x.kural in ZORLA_DALLARI]
                if kume == KUME_ZORLA and not zorlanan:
                    continue
                dr = birimi_derle(CK, K2, c, kok, kume, d, hedef, oy, ("k2",))
                if "k2" not in dr["nesne"]:
                    s[f"{kume}:nesne_derlenmedi"] += 1
                    continue
                s[f"{kume}:derlenen_dosya"] += 1
                bilgi = {"nesne_k2": dr["nesne"]["k2"], "donusum": len(ds.kayitlar),
                         "zorlanan": dict(collections.Counter(x.kural for x in zorlanan)),
                         "zorlanan_ifade": dict(collections.Counter(x.ifade_turu for x in zorlanan))}
                islevler = _islev_havuzu(c, [d], kume, {d: bilgi})
                if kume == KUME_ZORLA:
                    secilen += islevler
                else:
                    z2_havuz += islevler
                    z2_bilgi[(g.etiket, d)] = bilgi
        sayim[g.etiket] = dict(s)
        print(g.etiket, dict(s), flush=True)
    # Z2: aynı işlev iki nesneyle — adres geçiren (K3 önsözü) ↔ değeri dönüştüren (K5; ürün kipi K2 profili)
    for k in _sec(z2_havuz, a.n, f"{DO1_ORNEK_TOHUM}:{KUME_ADRES}"):
        secilen.append(k)
        e, d = k["cikti"], k["dosya"]
        hedef = _nesne_yolu(kok, "deger_donusturen", e, "k2", d)
        if not hedef.is_file():
            c = Cikti(e, a.s8_taban, K2)
            birimi_derle(CK, K2, c, kok, "deger_donusturen", d, olcum / "K5" / e.replace("/", "__") / UO.GOLGE_DIZINI / d,
                         UO._onsoz_yolu(olcum / UO.DONUSUM_TABAN_KOLU / e.replace("/", "__") / "onsoz", d), ("k2",))
        secilen.append({**k, "kume": "deger_donusturen", "nesne_k2": str(hedef) if hedef.is_file() else None})
    ozet = {"tohum": DO1_ORNEK_TOHUM, "n": a.n, "zorla_dallari": list(ZORLA_DALLARI), "sayim": sayim,
            "z2_havuz_islev": len(z2_havuz),
            "kume": dict(collections.Counter(k["kume"] for k in secilen)),
            "sure_sn": round(time.time() - t0, 1), "uptime": _uptime(), "kayitlar": secilen}
    _yaz(a.cikti, ozet)
    print({k: ozet[k] for k in ("kume", "z2_havuz_islev", "sure_sn")})
    return 0


def komut_k2(a: argparse.Namespace) -> int:
    """K2 (P-code öykünmesi): ``aday`` / ``zorla`` kayıtlarındaki aday nesne ↔ özgün ikili. Damga yazmaz."""
    K2 = _k2_betigi()
    O, G = K2.O, K2.G
    girdi = _json(a.girdi)
    kayitlar = girdi["kayitlar"][: a.ilk] if a.ilk else girdi["kayitlar"]
    t0, yuk0 = time.time(), os.getloadavg()
    ciktilar: dict[str, Cikti] = {}
    goruntuler: dict[str, object] = {}
    nesneler: dict[str, object] = {}
    oyk = O.Oykunucu()
    sonuc = []
    for k in kayitlar:
        e = k["cikti"]
        if e not in ciktilar:
            ciktilar[e] = Cikti(e, a.s8_taban, K2)
            goruntuler[e] = G.Goruntu(ciktilar[e].ozgun)
        c = ciktilar[e]
        yol = k.get("nesne_k2")
        if yol and yol not in nesneler:
            nesneler[yol] = K2.kk.Nesne.oku(yol) if Path(yol).is_file() else None
        n = nesneler.get(yol) if yol else None
        if n is None:
            h = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok (derlenmedi)")
        else:
            h, _ = O.urun_cifti(oyk, n, c.onek + k["islev"], goruntuler[e], c.ad_adresi, c.onek,
                                int(k["adres"], 16), k["boyut"])
        sonuc.append({**{x: k.get(x) for x in ("kume", "cikti", "dosya", "islev", "adres", "boyut", "dallar",
                                               "ifade_turleri", "donusum", "zorlanan", "zorlanan_ifade")},
                      "k1": (k.get("k1") or {}).get("hukum"), **h.sozluk(),
                      # kanal b / d kayıtlarının tamamı (``sozluk`` ilk 8'i verir): `arayuz` komutu kullanır
                      "arayuz_tam": [list(x) for x in h.arayuz]})
        print(f"{k['kume']} {e} {k['islev']} {h.hukum} {h.neden[:60]} ({h.sure_sn:.2f} sn)", flush=True)
    imza = json.dumps([(k["kume"], k["cikti"], k["dosya"], k["islev"], k["hukum"], k["neden"], k["kanal"], k["girdi"],
                        k["olay"], k["ayrinti"]) for k in sonuc], ensure_ascii=False)
    kumeler = sorted({k["kume"] for k in sonuc})
    ozet = {
        "girdi": str(a.girdi), "ilk": a.ilk, "motor": "taban (GK-E3 öncesi)",
        "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI,
                     "SAYFA_BUTCESI": O.SAYFA_BUTCESI, "SURE_BUTCESI_SN": O.SURE_BUTCESI_SN,
                     "KUYRUK_CAGRI_KURALI": O.KUYRUK_CAGRI_KURALI},
        "kod_sha256": {p: _sha((DEPO / p).read_bytes())[:16] for p in (
            "karadul/reconstruction/gerikurma/oykun.py", "karadul/reconstruction/gerikurma/yerlestir.py",
            "karadul/reconstruction/gerikurma/goruntu.py", "karadul/reconstruction/gerikurma/donusum.py")},
        "kume": {kume: K2._ozet([k for k in sonuc if k["kume"] == kume]) for kume in kumeler},
        "kume_grup": {f"{kume}:{g}": K2._ozet([k for k in sonuc if k["kume"] == kume and k["cikti"].startswith(g + "/")])
                      for kume in kumeler for g in DO1_GRUPLAR},
        "hukum_imzasi_sha256": _sha(imza.encode()),
        "sure_sn": round(time.time() - t0, 1), "yuk_bas": yuk0, "yuk_son": os.getloadavg(), "kayitlar": sonuc,
    }
    _yaz(a.cikti, ozet)
    for kume, o in ozet["kume"].items():
        print(kume, {h: o[h] for h in ("cift", *K2.SONUCLAR)}, "hükümsüz:", o["hukumsuz_neden"], "kanal:", o["kanal"])
    print("imza", ozet["hukum_imzasi_sha256"][:16], "süre", ozet["sure_sn"], "sn")
    return 0


# ---------------------------------------------------------------------------
# Ölçüm 2 eki — dönüşen argümanın yazmacında fark (K2 kanal b)
# ---------------------------------------------------------------------------
def arguman_no(maske: str, bas: int) -> int:
    """Argümanın çağrıdaki sırası (0 tabanlı): saran ayraçtan ``bas``'a kadar üst düzey virgül sayısı."""
    d, i, n = 0, bas - 1, 0
    while i >= 0:
        c = maske[i]
        if c in ")]":
            d += 1
        elif c in "([":
            if d == 0:
                return n if c == "(" else -1
            d -= 1
        elif c == "," and d == 0:
            n += 1
        elif c in ";{}" and d == 0:
            return -1
        i -= 1
    return -1


def b_kaydi_coz(ayrinti: str) -> tuple[str, set[int]]:
    """K2 kanal b ayrıntısı (``hedef:x1,x3_32``) → (hedef, farklı tamsayı argüman yazmaçlarının numaraları)."""
    hedef, _, yazmaclar = ayrinti.rpartition(":")
    nolar = set()
    for y in yazmaclar.split(","):
        y = y.strip().split("_")[0]
        if y[:1] in ("x", "w") and y[1:].isdigit():
            nolar.add(int(y[1:]))
    return hedef, nolar


def hedef_eslesir(hedef: str, cagrilan: str, ad_adresi: dict[str, int], addan_adres) -> bool:
    """K2 olayının hedefi (``değer:0x…`` ya da içe aktarılan ad) kaynaktaki çağrılan adıyla aynı mı."""
    if hedef.startswith("değer:"):
        try:
            adres = int(hedef.split(":", 1)[1], 16)
        except ValueError:
            return False
        return adres in (addan_adres(cagrilan), ad_adresi.get(cagrilan))
    return hedef.lstrip("_") == cagrilan.lstrip("_")


def komut_arayuz(a: argparse.Namespace) -> int:
    """K2'nin kanal b kayıtlarında (çağrıda argüman yazmacı farkı) farklı yazmaç, dönüşüm yazılan
    argümanın yazmacı mı? Kesin kanallar (a, c, e) argüman DEĞERİNİ görmez: yanlış değer geçiren bir
    dönüşüm önce burada görünür. Yazmaç eşlemesi: i. tamsayı / işaretçi argüman ↔ ``x<i>`` (kayan
    noktalı argümanı olan çağrıda kayar: kör nokta)."""
    K2 = _k2_betigi()
    olcum = a.olcum.expanduser().resolve()
    k2 = _json(a.k2)
    ciftler = [k for k in k2["kayitlar"] if k["kume"] == KUME_DONUSUMLU]
    ortam: dict[str, tuple] = {}
    sonuc = []
    for k in ciftler:
        e = k["cikti"]
        if e not in ortam:
            g = UO.girdiler(a.ana, [e], a.s8_taban)[0]
            birimler = UO.OO.birimleri_oku(g.proje)
            ortam[e] = (g, birimler, UO.uret(UO.DONUSUM_TABAN_KOLU, g, birimler), UO.veri_modeli_oku(g),
                        Cikti(e, a.s8_taban, K2))
        g, birimler, u, model, c = ortam[e]
        d = k["dosya"]
        dosya = g.proje / d
        ek = ["-include", str(g.proje / "include" / "types.h"), "-include",
              str(UO._onsoz_yolu(olcum / UO.DONUSUM_TABAN_KOLU / e.replace("/", "__") / "onsoz", d))]
        metin = birimler[d]
        maske = DN.kod_maskesi(metin)
        tanilar = DN.tanilari_coz(UO.aralikli_derle(dosya, g.proje, ek, a.dosya_zaman_asimi), str(dosya))
        donusen = [(x.cagrilan, arguman_no(maske, x.bas), x.dal, x.ifade_turu, x.satir)
                   for x in DN.gecisleri_cikar(metin, tanilar, DN.baglam_kur(u.evren, u.onsozler[d], model))
                   if x.karar == DN.KARAR_KABUL and x.yer == DN.YER_ARGUMAN]
        b_kayitlari = {x[2] for x in k.get("arayuz_tam") or [] if x[1] == "b"}
        suclanan = set()
        for ayr in sorted(b_kayitlari):
            hedef, nolar = b_kaydi_coz(ayr)
            for cag, no, dal, tur, satir in donusen:
                if no in nolar and hedef_eslesir(hedef, cag, c.ad_adresi, K2.kk.addan_adres):
                    suclanan.add((cag, no, dal, tur, satir, ayr))
        sonuc.append({"cikti": e, "dosya": d, "islev": k["islev"], "adres": k["adres"], "hukum": k["hukum"],
                      "kanal": k["kanal"], "donusen_arguman": len(donusen), "b_kaydi": sorted(b_kayitlari),
                      "donusen_argumanin_yazmacinda_fark": sorted(suclanan)})
    isaretli = [x for x in sonuc if x["donusen_argumanin_yazmacinda_fark"]]
    ozet = {
        "cift": len(sonuc), "donusen_argumanli_cift": sum(1 for x in sonuc if x["donusen_arguman"]),
        "donusen_arguman": sum(x["donusen_arguman"] for x in sonuc),
        "b_kaydi_olan_cift": sum(1 for x in sonuc if x["b_kaydi"]),
        "isaretli_cift": len(isaretli),
        "isaretli_donusum": sum(len({y[:5] for y in x["donusen_argumanin_yazmacinda_fark"]}) for x in isaretli),
        "isaretli_dal": dict(collections.Counter(y[2] for x in isaretli for y in {z[:5] for z in x["donusen_argumanin_yazmacinda_fark"]})),
        "isaretli_ifade_turu": dict(collections.Counter(y[3] for x in isaretli for y in {z[:5] for z in x["donusen_argumanin_yazmacinda_fark"]})),
        "isaretli_hukum": dict(collections.Counter(x["hukum"] for x in isaretli)),
        "kayitlar": sonuc,
    }
    _yaz(a.cikti, ozet)
    print({k: v for k, v in ozet.items() if k != "kayitlar"})
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    ar = alt.add_parser("arayuz")
    ar.add_argument("--ana", required=True, type=Path)
    ar.add_argument("--s8-taban", required=True, type=Path)
    ar.add_argument("--olcum", required=True, type=Path)
    ar.add_argument("--k2", required=True, type=Path, help="`k2` çıktısı (arayuz_tam alanıyla)")
    ar.add_argument("--cikti", required=True, type=Path)
    ar.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    ar.set_defaults(islem=komut_arayuz)
    ky = alt.add_parser("kiyas")
    ky.add_argument("--olcum", required=True, type=Path)
    ky.add_argument("--cikti", required=True, type=Path)
    ky.add_argument("--ad", default="s8")
    ky.set_defaults(islem=komut_kiyas)
    for ad, islem, n in (("aday", komut_aday, DO1_N_ISLEV), ("zorla", komut_zorla, DO1_N_ZORLA)):
        p = alt.add_parser(ad)
        p.add_argument("--ana", required=True, type=Path)
        p.add_argument("--s8-taban", required=True, type=Path)
        p.add_argument("--olcum", required=True, type=Path, help="K4 ve K5 ölçümlerinin --cikti kökü")
        p.add_argument("--kok", required=True, type=Path, help="aday nesnelerinin yazılacağı kök (kendi koşu kökün)")
        p.add_argument("--yalniz", action="append")
        p.add_argument("--n", type=int, default=n)
        p.add_argument("--cikti", required=True, type=Path)
        p.add_argument("--is", dest="is_sayisi", type=int, default=DO1_ES_ZAMANLI)
        p.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
        p.set_defaults(islem=islem)
    k2 = alt.add_parser("k2")
    k2.add_argument("--girdi", required=True, type=Path, help="`aday` ya da `zorla` çıktısı (JSON)")
    k2.add_argument("--s8-taban", required=True, type=Path)
    k2.add_argument("--ilk", type=int, default=0, help="yalnız ilk k kayıt (küçük sınama)")
    k2.add_argument("--cikti", required=True, type=Path)
    k2.set_defaults(islem=komut_k2)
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
