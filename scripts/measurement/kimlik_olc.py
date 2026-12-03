#!/usr/bin/env python
"""KİMLİK hattı — ortak ölçüm aracı (PK-3; ``kimlik/PLAN.md`` §3 "PK-3").

Araştırma turunun (2026-11-19) ölçümleri tek, kalıcı ve yinelenebilir araçta. Olgu çıkarımı ve eşleme YALNIZ ürün
modülünden (``karadul.reconstruction.kimlik``: ``olgu``, ``esleyici``, ``ad_ailesi``); burada eşleyici kopyası yok.
GT bağlama ``kimlik_veri.py``'de, çift grupları ``kimlik_ciftler.py``'de. Hüküm tek yerde: ``hukum``.

Alt komutlar (hepsi ``--json``; kaynak araştırma betiği → ``scripts/arge/kimlik/``):
  envanter        çift envanteri ve tavan (``envanter.py``; BULGULAR §1)
  yayilim         dondurulmuş noktalarda aşama kırılımı, aile, ``--egri`` (``yayilim_olc.py``; §3.1, §3.2, §3.5–§3.8, §4)
  hata            yanlış sınıfları, tavan içi kesinlik, tek taraflıların karşılıklılığı (``hata_dok.py``; §3.3, §3.6, §3.8)
  ciplak          tekil dizgi, CFG, BSim (taban deposu) (``ciplak.py``; §2.1)
  ayni-derleyici  birleşim, CFG ikizleri, çok başvuru (``ayni_derleyici.py``; §4 son madde, §5)
  urun-yolu       ürünün ``BinaryDiffer`` / ``ReferenceDiffer`` yolu; PK-1 yöntem kapısı kapalı / açık (``urun_bindiff.py``; §2.2)
  bsim            temiz (iki ikilili) BSim depoları (``bsim_temiz.py``; §2.3)
  tanik           satır içi tanığı: tanıklı / tanıksız alt kanal (``tanik.py``; §3.9)
  denge           kanıt kütlesi dengesi kapısı (``satir_ici.py``; §8 madde 3)
  ayar            parametre ızgarası — YALNIZ keşif grubunda (``kesif_*``; ``ayar.py``)

Ölçü: sorgu Q (soyulmuş) → başvuru R (adları GT'den). Hüküm tam ad eşitliği (Mach-O ``_`` soyulur, derleyici klonu
tabana iner; ``kimlik_veri.norm_gt``), nüfus içinde (``ks1_olc`` tanımı). Aralıklar Wilson %95 (``ks1_olc.oran``).
KARARLAR A-3: "tam + biçim" satırı ÖLÇÜ P-Ö1'in işleviyle (``ad_bicimi.harf_tam``) ayrıca yazılır; tam eşitlik
sayıları onunla değişmez.

Çıktıya ad yazılmaz (yalnız sayı); künyede ürün commit'i, betik ve modül sha256'ları, kökler, ``Param`` değerleri.

Kullanım (depo kökünden):
    PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 python scripts/measurement/kimlik_olc.py yayilim kesif_htop \
        [--kok girdi=<yol>] --json <çıktı>
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import gzip
import hashlib
import itertools
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

_BURASI = Path(__file__).resolve().parent
REPO = _BURASI.parents[1]
for _y in (str(_BURASI), str(REPO)):
    if _y not in sys.path:
        sys.path.insert(0, _y)

import ad_bicimi  # noqa: E402  (ÖLÇÜ P-Ö1; KARARLAR A-3)
import kimlik_ciftler as KC  # noqa: E402
import kimlik_veri as V  # noqa: E402
from kimlik_veri import Ikili, ks1  # noqa: E402
from karadul.reconstruction.kimlik import ad_ailesi as AA  # noqa: E402
from karadul.reconstruction.kimlik import esleyici as E  # noqa: E402

NOKTALAR: dict[str, E.Param] = E.NOKTALAR
HATA_SINIFLARI = ("tavan_disi_tek_tarafli", "tavan_disi_satir_ici", "komsu", "aile", "diger")
EGRI_T = [0.3, 0.5, 0.7]
EGRI_KUTLE = [0.5, 1.0, 2.0, 3.0]
KMAX_IZGARA = [1, 2, 3, 5, 10, 10 ** 9]
DENGE_ESIKLERI = [0.0, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7]
CFG_EN_AZ_BLOK = 3     # 1-2 bloklu fonksiyonlarda yapı özeti ayırt edici değil (P11'deki alt sınırla aynı fikir)
BSIM_ESIKLERI = ("b>=0.7", "b>=0.9", "b=1.0", "b>=0.7_tek", "b>=0.9_tek")
COK_BASVURU = 5        # ``ayni_derleyici.py --basvuru`` öntanımı
AYAR_IZGARA = {
    "T": [0.3, 0.4, 0.5, 0.6, 0.7],
    "marj": [0.05, 0.1, 0.15, 0.2, 0.3],
    "kutle": [0.5, 1.0, 1.5, 2.0, 3.0],
    "sabit_carpani": [0.0, 0.5, 1.0],
    "komsu_sart": [False, True],
}
AYAR_GRUP_ONEKI = "kesif_"
AYAR_ALT_SINIR = 0.95   # ayar seçim kuralı: Wilson alt ≥ 0,95 içinde en yüksek kapsam (BULGULAR §3)
BSIM_DEPOLAR = {        # depo → (sorgu kimliği, sorgu koşu dizini, başvuru kimliği) (``bsim_temiz.py``)
    "htop_md": ("debian/htop", "2_debian", "mac/htop"),
    "htop_dm": ("mac/htop", "2_mac", "debian/htop"),
    "tmux_md": ("debian/tmux", "2_debian", "mac/tmux"),
    "tmux_dm": ("mac/tmux", "2_mac", "debian/tmux"),
}

# ================================================================================================
# Hüküm ve sayım (tek yer)


def hukum(Q: Ikili, R: Ikili, q: int, r: int) -> str:
    """dogru / yanlis / adsiz (R'de GT adı yok) / hukumsuz (Q'da GT yok). Tam eşitlik, normalleştirilmiş adlarda."""
    gq, gr = Q.ad(q), R.ad(r)
    if not gq:
        return "hukumsuz"
    if not gr:
        return "adsiz"
    return "dogru" if set(gq) & set(gr) else "yanlis"


def bicim_dogru(Q: Ikili, R: Ikili, q: int, r: int) -> bool:
    """A-3 "tam + biçim": tam eşit değil ama R'nin bir adı Q'nun GT adlarıyla harf dizisi olarak aynı (P-Ö1)."""
    return any(ad_bicimi.harf_tam(n, Q.ad(q)) for n in R.ad(r))


def olc(Q: Ikili, R: Ikili, esler: dict[int, Any], asamalar: Optional[set[str]] = None) -> dict[str, Any]:
    """Nüfus içi kesinlik (Wilson) ve kapsam; aşama süzgeci verilebilir. ``esler``: q → (``.r``, ``.asama``)."""
    r_adlar = {n for a in R.fonk for n in R.ad(a)}
    tavan = sum(1 for a in Q.nufus_k if set(Q.ad(a)) & r_adlar)
    say = {"dogru": 0, "yanlis": 0, "adsiz": 0, "hukumsuz": 0}
    bicim = 0
    for q, e in esler.items():
        if q not in Q.nufus_k:
            continue
        if asamalar is not None and e.asama not in asamalar:
            continue
        h = hukum(Q, R, q, e.r)
        say[h] += 1
        if h == "yanlis" and bicim_dogru(Q, R, q, e.r):
            bicim += 1
    n = say["dogru"] + say["yanlis"]
    return {"nufus": len(Q.nufus_k), "tavan": tavan, **say,
            "kesinlik": ks1.oran(say["dogru"], n),
            "kapsam": ks1.oran(say["dogru"], len(Q.nufus_k)),
            "kapsam_tavan": ks1.oran(say["dogru"], tavan),
            "tam_bicim": {"dogru": say["dogru"] + bicim, "yanlis": say["yanlis"] - bicim,
                          "kesinlik": ks1.oran(say["dogru"] + bicim, n)}}


@dataclasses.dataclass(frozen=True)
class _Ciplak:
    r: int
    asama: str = "ciplak"


def olc_es(Q: Ikili, R: Ikili, es: dict[int, int]) -> dict[str, Any]:
    """q → r sözlüğü (çıplak yöntemler) için ``olc``."""
    return olc(Q, R, {q: _Ciplak(r) for q, r in es.items()})


def kisa(o: dict[str, Any]) -> str:
    k = o["kesinlik"]
    alt = k["aralik"][0] if k["aralik"] else float("nan")
    return (f"doğru {o['dogru']:5d} yanlış {o['yanlis']:4d} adsız {o.get('adsiz', 0):3d} | kesinlik "
            f"{(k['oran'] or 0):.3f} (Wilson alt {alt:.3f}) | kapsam {o['dogru']}/{o['nufus']} = "
            f"{(o['kapsam']['oran'] or 0) * 100:.1f}% (tavanın {(o['kapsam_tavan']['oran'] or 0) * 100:.1f}%'i)")


def _kn(o: dict[str, Any]) -> str:
    a = o["aralik"]
    return f"{o['k']}/{o['n']}" + (f" = {o['oran']:.3f} [{a[0]:.3f}, {a[1]:.3f}]" if a else "")


def havuzla(satirlar: list[dict[str, Any]], alan: str = "toplam") -> dict[str, Any]:
    d = sum(s[alan]["dogru"] for s in satirlar)
    y = sum(s[alan]["yanlis"] for s in satirlar)
    n = sum(s[alan]["nufus"] for s in satirlar)
    tv = sum(s[alan]["tavan"] for s in satirlar)
    bd = sum(s[alan]["tam_bicim"]["dogru"] for s in satirlar)
    return {"dogru": d, "yanlis": y, "nufus": n, "tavan": tv, "kesinlik": ks1.oran(d, d + y),
            "kapsam": ks1.oran(d, n), "kapsam_tavan": ks1.oran(d, tv),
            "tam_bicim": {"dogru": bd, "yanlis": d + y - bd, "kesinlik": ks1.oran(bd, d + y)}}


def eslestir(Q: Ikili, R: Ikili, p: E.Param) -> E.Sonuc:
    """Ürün eşleyicisi (tek çağrı yeri)."""
    return E.esle(Q.olgu, R.olgu, p)


def aileler(Q: Ikili, R: Ikili, s: E.Sonuc) -> dict[int, AA.Aile]:
    return AA.aileler(Q.olgu, R.olgu, s)


# ================================================================================================
# Ortak yükleme


class Yukleyici:
    """Kimlik → ölçüm birimi; girdisi olmayan kimlik ``GirdiYok`` verir (sessiz 0 yok)."""

    def __init__(self, pcode: bool = True) -> None:
        self.pcode = pcode

    def __call__(self, kimlik: str) -> Ikili:
        var, neden = V.girdi_var_mi(kimlik)
        if not var:
            raise GirdiYok(f"{kimlik}: {neden}")
        return V.yukle(kimlik, pcode=self.pcode)


class GirdiYok(RuntimeError):
    """Ölçülecek çalışma alanı diskte yok."""


def grup_girdisi(g: str) -> tuple[bool, list[str]]:
    eksik = sorted({k for c in KC.grup(g) for k in c if not V.girdi_var_mi(k)[0]})
    return not eksik, eksik


# ================================================================================================
# envanter


def envanter_yon(q: Ikili, r: Ikili) -> dict[str, Any]:
    r_adlar = {n for a in r.fonk for n in r.ad(a)}
    q_adlar = {n for a in q.fonk for n in q.ad(a)}
    nufus = q.nufus
    tavan = [a for a in nufus if set(q.ad(a)) & r_adlar]
    r_say: dict[str, int] = {}
    for a in r.fonk:
        for n in r.ad(a):
            r_say[n] = r_say.get(n, 0) + 1
    return {
        "sorgu": q.kimlik, "basvuru": r.kimlik,
        "q_fonk": len(q.fonk), "q_gtli": sum(1 for a in q.fonk if q.ad(a)),
        "q_bilinen": sum(1 for f in q.fonk.values() if f.bilinen),
        "r_fonk": len(r.fonk), "r_gtli": sum(1 for a in r.fonk if r.ad(a)),
        "q_ad": len(q_adlar), "r_ad": len(r_adlar), "ortak_ad": len(q_adlar & r_adlar),
        "nufus": len(nufus), "tavan": ks1.oran(len(tavan), len(nufus)),
        "tavan_r_tekil": sum(1 for a in tavan if any(r_say.get(n) == 1 for n in q.ad(a))),
        "nufus_cagiransiz": sum(1 for a in nufus if not q.fonk[a].cagiran),
        "nufus_dizgili": sum(1 for a in nufus if q.fonk[a].dizgiler),
    }


def alt_envanter(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici(pcode=False)
    out: dict[str, Any] = {}
    for g in gruplar:
        satirlar = []
        for qk, rk in KC.yonler(g):
            s = envanter_yon(al(qk), al(rk))
            satirlar.append(s)
            t = s["tavan"]
            print(f"{g:14s} {qk:28s} → {rk:28s} fonk {s['q_fonk']:5d} nüfus {s['nufus']:5d} "
                  f"tavan {t['k']:5d} ({(t['oran'] or 0) * 100:5.1f}%) ortak ad {s['ortak_ad']:5d} "
                  f"çağıransız {s['nufus_cagiransiz']:5d} dizgili {s['nufus_dizgili']:5d}", flush=True)
        out[g] = satirlar
    return out


# ================================================================================================
# yayilim


def aile_olc(Q: Ikili, R: Ikili, s: E.Sonuc) -> dict[str, Any]:
    """Kapıda kalanların ad ailesi: küme isabeti, önek / sonek etiketi, tek üyeli (``ikiz.olc``)."""
    a = aileler(Q, R, s)
    kume, onek, sonek, etiketli, tek = [0, 0], [0, 0], [0, 0], [0, 0], [0, 0]
    boylar: dict[int, int] = {}
    for q, b in a.items():
        if q not in Q.nufus_k or not Q.ad(q):
            continue
        gt = set(Q.ad(q))
        boylar[b.boy] = boylar.get(b.boy, 0) + 1
        isabet = bool(gt & set(b.adlar))
        if b.boy == 1:
            tek[0 if isabet else 1] += 1
            continue
        kume[0 if isabet else 1] += 1
        ok_o = ok_s = False
        if b.onek:
            ok_o = any(g == b.onek or g.startswith(b.onek + "_") for g in gt)
            onek[0 if ok_o else 1] += 1
        if b.sonek:
            ok_s = any(g == b.sonek or g.endswith("_" + b.sonek) for g in gt)
            sonek[0 if ok_s else 1] += 1
        if b.onek or b.sonek:
            tam = (ok_o or not b.onek) and (ok_s or not b.sonek)
            etiketli[0 if tam else 1] += 1
    kalan = [q for q in Q.nufus_k if q not in s.esler]
    return {"kalan_nufus": len(kalan), "adayli": sum(1 for q in kalan if q in s.adaylar),
            "aile_boyu": dict(sorted(boylar.items())),
            "kume": ks1.oran(kume[0], sum(kume)), "onek": ks1.oran(onek[0], sum(onek)),
            "sonek": ks1.oran(sonek[0], sum(sonek)), "etiketli": ks1.oran(etiketli[0], sum(etiketli)),
            "tek_uyeli": ks1.oran(tek[0], sum(tek))}


def yayilim_yon(Q: Ikili, R: Ikili, p: E.Param) -> dict[str, Any]:
    t0 = time.time()
    s = eslestir(Q, R, p)
    o = olc(Q, R, s.esler)
    return {"sorgu": Q.kimlik, "basvuru": R.kimlik, "toplam": o,
            "capa_dizgi": olc(Q, R, s.esler, {E.ASAMA_DIZGI}),
            "yayilim": olc(Q, R, s.esler, {E.ASAMA_YAYILIM}),
            "ad_capasi": sum(1 for e in s.esler.values() if e.asama == E.ASAMA_AD),
            "tur": s.tur_sayisi, "aile": aile_olc(Q, R, s), "sure_sn": round(time.time() - t0, 2)}


def havuz_aile(satirlar: list[dict[str, Any]]) -> dict[str, Any]:
    return {alan: ks1.oran(sum(s["aile"][alan]["k"] for s in satirlar), sum(s["aile"][alan]["n"] for s in satirlar))
            for alan in ("kume", "onek", "sonek", "etiketli", "tek_uyeli")}


def alt_yayilim(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici()
    noktalar = a.nokta or list(NOKTALAR)
    out: dict[str, Any] = {}
    for g in gruplar:
        yonler = KC.yonler(g)
        gr: dict[str, Any] = {}
        for ad in noktalar:
            p = NOKTALAR[ad]
            satirlar = []
            for qk, rk in yonler:
                s = yayilim_yon(al(qk), al(rk), p)
                satirlar.append(s)
                print(f"{g:13s} {ad:9s} {qk:26s} → {rk:26s} {kisa(s['toplam'])} | {s['sure_sn']} sn", flush=True)
            h, hd, hy = havuzla(satirlar), havuzla(satirlar, "capa_dizgi"), havuzla(satirlar, "yayilim")
            ha = havuz_aile(satirlar)
            print(f"{g:13s} {ad:9s} HAVUZ toplam   {kisa({**h, 'adsiz': 0})} | tam+biçim "
                  f"{h['tam_bicim']['dogru']}/{h['tam_bicim']['yanlis']}")
            print(f"{g:13s} {ad:9s} HAVUZ dizgi    {kisa({**hd, 'adsiz': 0})}")
            print(f"{g:13s} {ad:9s} HAVUZ yayılım  {kisa({**hy, 'adsiz': 0})}")
            print(f"{g:13s} {ad:9s} HAVUZ aile: küme {_kn(ha['kume'])}; etiketli {_kn(ha['etiketli'])}; "
                  f"önek {_kn(ha['onek'])}; sonek {_kn(ha['sonek'])}; tek üyeli {_kn(ha['tek_uyeli'])}", flush=True)
            gr[ad] = {"yonler": satirlar, "havuz": h, "havuz_dizgi": hd, "havuz_yayilim": hy, "havuz_aile": ha}
        if a.egri:
            egri = []
            for T in EGRI_T:
                for kutle in EGRI_KUTLE:
                    p = dataclasses.replace(E.KURAL, T=T, kutle=kutle)
                    satirlar = [{"toplam": olc(al(qk), al(rk), eslestir(al(qk), al(rk), p).esler)} for qk, rk in yonler]
                    h = havuzla(satirlar)
                    egri.append({"T": T, "kutle": kutle, **h})
                    k = h["kesinlik"]
                    print(f"{g:13s} eğri T {T} kütle {kutle}: doğru {h['dogru']} yanlış {h['yanlis']} kesinlik "
                          f"{(k['oran'] or 0):.3f} (alt {(k['aralik'] or [0])[0]:.3f}) kapsam "
                          f"{(h['kapsam']['oran'] or 0) * 100:.1f}%", flush=True)
            gr["egri"] = egri
        out[g] = gr
    return out


# ================================================================================================
# hata


def hata_sinifi(Q: Ikili, R: Ikili, q: int, r: int, r_ad: dict[str, list[int]], q_ad: set[str]) -> str:
    """Yanlış eşlemenin sınıfı (sırayla denenir, ilk uyan): q'nun GT adı R'de yoksa ``tavan_disi_satir_ici`` (r'nin
    adı Q'da başka fonksiyonda var) ya da ``tavan_disi_tek_tarafli``; varsa ``komsu`` (r, doğru karşılığın çağıranı /
    çağrılanı), ``aile`` (adlar ``_`` sınırında ortak önek / sonek taşıyor), ``diger``."""
    gq, gr = Q.ad(q), R.ad(r)
    gercek = [x for n in gq for x in r_ad.get(n, [])]
    if not gercek:
        return "tavan_disi_satir_ici" if set(gr) & q_ad else "tavan_disi_tek_tarafli"
    komsular = {c for x in gercek for c in (R.fonk[x].cagiran | R.fonk[x].cagrilan)}
    if r in komsular:
        return "komsu"
    if any(AA.ortak_onek([x, y]) or AA.ortak_sonek([x, y]) for x in gq for y in gr):
        return "aile"
    return "diger"


def hata_yon(Q: Ikili, R: Ikili, p: E.Param) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """Yanlış sınıfları (ilk uyan): tavan dışı tek taraflı / tavan dışı satır içi / komşu / aile / diğer.

    İkinci değer tek taraflı çiftlerin (q adı, r adı) listesidir: yalnız bellekte karşılıklılık sayımı için
    (çıktıya yazılmaz)."""
    s = eslestir(Q, R, p)
    r_ad: dict[str, list[int]] = {}
    for a in R.fonk:
        for n in R.ad(a):
            r_ad.setdefault(n, []).append(a)
    q_ad = {n for a in Q.fonk for n in Q.ad(a)}
    say = {k: 0 for k in HATA_SINIFLARI}
    asama = {k: {"dizgi": 0, "yayilim": 0} for k in HATA_SINIFLARI}
    dogru = yanlis_ic = 0
    tek_tarafli: list[tuple[str, str]] = []
    for q, e in sorted(s.esler.items()):
        if q not in Q.nufus_k:
            continue
        h = hukum(Q, R, q, e.r)
        if h == "dogru":
            dogru += 1
            continue
        if h != "yanlis":
            continue
        gq, gr = Q.ad(q), R.ad(e.r)
        sinif = hata_sinifi(Q, R, q, e.r, r_ad, q_ad)
        if not sinif.startswith("tavan_disi"):
            yanlis_ic += 1
        if sinif == "tavan_disi_tek_tarafli":
            tek_tarafli.append(("|".join(gq), "|".join(gr)))
        say[sinif] += 1
        asama[sinif][e.asama] = asama[sinif].get(e.asama, 0) + 1
    aile_ic, aile_dis = [0, 0], 0
    for q, b in aileler(Q, R, s).items():
        if q not in Q.nufus_k or not Q.ad(q) or b.boy < 2:
            continue
        gt = set(Q.ad(q))
        if not any(n in r_ad for n in gt):
            aile_dis += 1
        else:
            aile_ic[0 if gt & set(b.adlar) else 1] += 1
    return ({"sorgu": Q.kimlik, "basvuru": R.kimlik, "dogru": dogru, "siniflar": say, "asama": asama,
             "tek_tarafli": len(tek_tarafli),
             "aile_tavan_ici": {"isabet": aile_ic[0], "iska": aile_ic[1]}, "aile_tavan_disi": aile_dis,
             "tavan_ici": {"dogru": dogru, "yanlis": yanlis_ic}}, tek_tarafli)


def alt_hata(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici()
    nokta = (a.nokta or ["kural"])[0]
    p = NOKTALAR[nokta]
    out: dict[str, Any] = {"nokta": nokta}
    for g in gruplar:
        yonler = KC.yonler(g)
        sonuclar = [hata_yon(al(x), al(y), p) for x, y in yonler]
        satirlar = [s for s, _ in sonuclar]
        top = {k: sum(s["siniflar"][k] for s in satirlar) for k in HATA_SINIFLARI}
        top_asama = {k: {x: sum(s["asama"][k].get(x, 0) for s in satirlar) for x in ("dizgi", "yayilim")}
                     for k in HATA_SINIFLARI}
        d = sum(s["dogru"] for s in satirlar)
        y = sum(top.values())
        ic_y = sum(s["tavan_ici"]["yanlis"] for s in satirlar)
        o_tum, o_ic = ks1.oran(d, d + y), ks1.oran(d, d + ic_y)
        # tek taraflı çiftlerin karşılıklılığı: A → B yönündeki (x, y) ile B → A yönündeki (y, x) birlikte mi
        # tek yönlü grupta karşı yön yok: tekil çift yön başına sayılır, karşılıklılık tanımsız ("—")
        karsilikli: int | None = 0
        toplam_tt = 0
        if g in KC.TEK_YONLU:
            karsilikli = None
            toplam_tt = sum(len(set(tt)) for _, tt in sonuclar)
        else:
            for i in range(0, len(sonuclar) - 1, 2):
                ileri = set(sonuclar[i][1])
                geri = {(c[1], c[0]) for c in sonuclar[i + 1][1]}
                karsilikli += len(ileri & geri)
                toplam_tt += len(ileri | geri)
        o_tt = ks1.oran(d, d + y - top["tavan_disi_tek_tarafli"])
        ai = sum(s["aile_tavan_ici"]["isabet"] for s in satirlar)
        ak = sum(s["aile_tavan_ici"]["iska"] for s in satirlar)
        ad_ = sum(s["aile_tavan_disi"] for s in satirlar)
        o_a = ks1.oran(ai, ai + ak)
        print(f"{g:14s} {nokta}: doğru {d} yanlış {y} → {top} (aşama: {top_asama})")
        print(f"{'':14s} kesinlik {_kn(o_tum)}; tavan içi kesinlik {_kn(o_ic)}")
        kars_m = "—" if karsilikli is None else karsilikli
        print(f"{'':14s} tek taraflı tekil çift {toplam_tt}; iki yönde de aynı {kars_m}; tek taraflılar hüküm "
              f"dışı (YÖN GÖSTERİCİ) {_kn(o_tt)}; aile tavan içi {_kn(o_a)}, tavan dışı {ad_}", flush=True)
        out[g] = {"yonler": satirlar, "siniflar": top, "asama": top_asama, "kesinlik": o_tum,
                  "tavan_ici_kesinlik": o_ic, "aile_tavan_ici": o_a, "aile_tavan_disi": ad_,
                  "tek_tarafli_haric_kesinlik": o_tt, "tek_tarafli_tekil_cift": toplam_tt,
                  "tek_tarafli_karsilikli": karsilikli}
    return out


# ================================================================================================
# tanik


def taniklar(Q: Ikili, R: Ikili, sonuc: E.Sonuc, kmax: int) -> dict[int, str]:
    """"Çağıranın çağrılanı" tanığı: q → "K1", "K2" ya da "K1+K2" (``tanik.py``; DEFTER.md §5.17).

    K1: q'nun bir çağıranı p'nin çağırıp q'nun çağırmadığı eşlenmiş bir z'yi r çağırıyor. K2: simetriği.
    Yaygın yardımcılar tanık sayılmaz: z'nin çağıran sayısı iki tarafta da ≤ ``kmax``.
    """
    M = {q: e.r for q, e in sonuc.esler.items()}
    Minv = {r: q for q, r in M.items()}

    def seyrek(z: int) -> bool:
        return len(R.fonk[z].cagiran) <= kmax and len(Q.fonk[Minv[z]].cagiran) <= kmax

    out: dict[int, str] = {}
    for q, r in M.items():
        fq, fr = Q.fonk[q], R.fonk[r]
        Cq = {M[c] for c in fq.cagrilan if c in M}
        Cr = {c for c in fr.cagrilan if c in Minv}
        k1 = any(z != r and seyrek(z)
                 for p in fq.cagiran
                 for z in ({M[c] for c in Q.fonk[p].cagrilan if c in M} - Cq) & Cr)
        k2 = any(z != r and seyrek(z)
                 for p2 in fr.cagiran
                 for z in ({c for c in R.fonk[p2].cagrilan if c in Minv} - Cr) & Cq)
        if k1 or k2:
            out[q] = "+".join(n for n, v in (("K1", k1), ("K2", k2)) if v)
    return out


def tanik_sinifi(Q: Ikili, R: Ikili, q: int, r: int, r_ad: dict[str, list[int]], q_ad: set[str]) -> str:
    """``tanik.py``'nin sınıflaması (aile sınıfı yok; doğru için 'dogru')."""
    h = hukum(Q, R, q, r)
    if h != "yanlis":
        return h
    gercek = [x for n in Q.ad(q) for x in r_ad.get(n, [])]
    if not gercek:
        return "satir_ici" if set(R.ad(r)) & q_ad else "tek_tarafli"
    if r in {c for x in gercek for c in (R.fonk[x].cagiran | R.fonk[x].cagrilan)}:
        return "komsu"
    return "diger"


def alt_tanik(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici()
    nokta = (a.nokta or ["kural"])[0]
    p = NOKTALAR[nokta]
    kmaxlar = [a.kmax] if a.kmax is not None else KMAX_IZGARA
    out: dict[str, Any] = {"nokta": nokta}
    for g in gruplar:
        kayit: dict[int, list[tuple[str, bool]]] = {k: [] for k in kmaxlar}
        nuf = 0
        for qk, rk in KC.yonler(g):
            Q, R = al(qk), al(rk)
            nuf += len(Q.nufus_k)
            s = eslestir(Q, R, p)
            r_ad: dict[str, list[int]] = {}
            for x in R.fonk:
                for n in R.ad(x):
                    r_ad.setdefault(n, []).append(x)
            q_ad = {n for x in Q.fonk for n in Q.ad(x)}
            for kmax in kmaxlar:
                t = taniklar(Q, R, s, kmax)
                for q, e in s.esler.items():
                    if q not in Q.nufus_k or e.asama == E.ASAMA_AD:
                        continue
                    sn = tanik_sinifi(Q, R, q, e.r, r_ad, q_ad)
                    if sn in ("adsiz", "hukumsuz"):
                        continue
                    kayit[kmax].append((sn, q in t))
        satirlar = []
        for kmax in kmaxlar:
            ks_ = kayit[kmax]
            tum_d = sum(1 for sn, _ in ks_ if sn == "dogru")
            dusen = [sn for sn, t in ks_ if t]
            kalan = [sn for sn, t in ks_ if not t]
            dd = sum(1 for sn in dusen if sn == "dogru")
            kd = sum(1 for sn in kalan if sn == "dogru")
            s_ = {"kmax": kmax, "once": {"dogru": tum_d, "yanlis": len(ks_) - tum_d},
                  "kalan": {"dogru": kd, "yanlis": len(kalan) - kd}, "kesinlik": ks1.oran(kd, len(kalan)),
                  "dusen_dogru": dd, "dusen_yanlis": len(dusen) - dd,
                  "satir_ici_once": sum(1 for sn, _ in ks_ if sn in ("satir_ici", "komsu")),
                  "satir_ici_dusen": sum(1 for sn in dusen if sn in ("satir_ici", "komsu")),
                  "tek_tarafli_dusen": sum(1 for sn in dusen if sn == "tek_tarafli"), "nufus": nuf,
                  "tanikli_kesinlik": ks1.oran(dd, len(dusen))}
            satirlar.append(s_)
            ks_ad = "∞" if kmax >= 10 ** 9 else str(kmax)
            print(f"{g:15s} {nokta:9s} kmax {ks_ad:>2s}: önce {tum_d}/{s_['once']['yanlis']} → kalan "
                  f"{kd}/{s_['kalan']['yanlis']} {_kn(s_['kesinlik'])} | düşen {dd}/{s_['dusen_yanlis']} (satır içi "
                  f"türü {s_['satir_ici_dusen']}/{s_['satir_ici_once']}) | tanıklı {_kn(s_['tanikli_kesinlik'])}",
                  flush=True)
        out[g] = satirlar
    return out


# ================================================================================================
# denge


def alt_denge(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici()
    nokta = (a.nokta or ["kural"])[0]
    p = NOKTALAR[nokta]
    out: dict[str, Any] = {"nokta": nokta}
    for g in gruplar:
        kayit = []      # (denge, hüküm, satır içi türü mü)
        nuf = 0
        for qk, rk in KC.yonler(g):
            Q, R = al(qk), al(rk)
            nuf += len(Q.nufus_k)
            r_ad: dict[str, list[int]] = {}
            for x in R.fonk:
                for n in R.ad(x):
                    r_ad.setdefault(n, []).append(x)
            q_ad = {n for x in Q.fonk for n in Q.ad(x)}
            for q, e in eslestir(Q, R, p).esler.items():
                if q not in Q.nufus_k or e.asama == E.ASAMA_AD:
                    continue
                h = hukum(Q, R, q, e.r)
                if h not in ("dogru", "yanlis"):
                    continue
                ic = False
                if h == "yanlis":
                    gercek = [x for n in Q.ad(q) for x in r_ad.get(n, [])]
                    if gercek:
                        ic = e.r in {c for x in gercek for c in (R.fonk[x].cagiran | R.fonk[x].cagrilan)}
                    else:
                        ic = bool(set(R.ad(e.r)) & q_ad)
                kayit.append((e.denge, h, ic))
        satirlar = []
        for esik in DENGE_ESIKLERI:
            kalan = [k for k in kayit if k[0] >= esik]
            dusen = [k for k in kayit if k[0] < esik]
            d = sum(1 for k in kalan if k[1] == "dogru")
            y = sum(1 for k in kalan if k[1] == "yanlis")
            s = {"esik": esik, "dogru": d, "yanlis": y, "kesinlik": ks1.oran(d, d + y),
                 "dusen_dogru": sum(1 for k in dusen if k[1] == "dogru"),
                 "dusen_yanlis": sum(1 for k in dusen if k[1] == "yanlis"),
                 "dusen_satir_ici": sum(1 for k in dusen if k[2]),
                 "kalan_satir_ici": sum(1 for k in kalan if k[2]), "nufus": nuf}
            satirlar.append(s)
            print(f"{g:14s} {nokta:9s} denge ≥ {esik:.1f}: doğru {d:5d} yanlış {y:4d} | düşen doğru "
                  f"{s['dusen_dogru']:4d}, düşen yanlış {s['dusen_yanlis']:3d} (satır içi türü "
                  f"{s['dusen_satir_ici']})", flush=True)
        out[g] = satirlar
    return out


# ================================================================================================
# ciplak


def _sha(I: Ikili) -> Optional[str]:
    return V._json(I.static.parent / "raw" / "target_info.json").get("file_hash")


def bsim_eslesmeleri(Q: Ikili, R: Ikili, static: Optional[Path] = None) -> Optional[dict[str, dict[int, int]]]:
    """Eşik / kapı adı → {q: r}; Q'nun ``ghidra_bsim.json``'ında R'ye (sha256) düşen eşleşmeler. Yoksa None."""
    yol = (static or Q.static) / "ghidra_bsim.json"
    if not yol.is_file():
        return None
    belge = V._json(yol)
    r_sha = _sha(R)
    aday: dict[int, list[tuple[float, int]]] = {}
    for m in belge.get("matches") or []:
        if m.get("matched_exe_sha256") != r_sha:
            continue
        aday.setdefault(int(m["query_address"], 16), []).append((float(m["similarity"]), int(m["matched_address"], 16)))
    if not aday:
        return None
    out: dict[str, dict[int, int]] = {k: {} for k in BSIM_ESIKLERI}
    for q, l in aday.items():
        l.sort(key=lambda t: (-t[0], t[1]))
        s, r = l[0]
        tek = len(l) == 1 or l[1][0] < s
        if q not in Q.fonk or r not in R.fonk:
            continue
        if s >= 0.7:
            out["b>=0.7"][q] = r
            if tek:
                out["b>=0.7_tek"][q] = r
        if s >= 0.9:
            out["b>=0.9"][q] = r
            if tek:
                out["b>=0.9_tek"][q] = r
        if s >= 1.0:
            out["b=1.0"][q] = r
    return out


def _wl(f: Any, tur: int = 3) -> str:
    """CFG'nin Weisfeiler-Lehman özeti (``ciplak._wl``)."""
    n = f.blok
    gir, cik = [0] * n, [0] * n
    kom: list[list[int]] = [[] for _ in range(n)]
    for a, b in f.cfg_kenarlari:
        if a < n and b < n:
            cik[a] += 1
            gir[b] += 1
            kom[a].append(b)
    et = [f"{gir[i]}:{cik[i]}" for i in range(n)]
    for _ in range(tur):
        et = [hashlib.md5((et[i] + "|" + ",".join(sorted(et[j] for j in kom[i]))).encode()).hexdigest()[:12]
              for i in range(n)]
    return hashlib.md5(",".join(sorted(et)).encode()).hexdigest()[:16]


def cfg_tekil(Q: Ikili, R: Ikili, komut: bool) -> dict[int, int]:
    def anahtarlar(I: Ikili) -> dict[Any, list[int]]:
        d: dict[Any, list[int]] = {}
        for a, f in I.fonk.items():
            if f.blok < CFG_EN_AZ_BLOK:
                continue
            k = (f.blok, f.kenar, _wl(f)) + ((f.komutlar,) if komut else ())
            d.setdefault(k, []).append(a)
        return d
    aq, ar = anahtarlar(Q), anahtarlar(R)
    return {qa[0]: ar[k][0] for k, qa in aq.items() if len(qa) == 1 and len(ar.get(k, [])) == 1}


def alt_ciplak(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al = Yukleyici(pcode=False)
    out: dict[str, Any] = {}
    for g in gruplar:
        havuz: dict[str, list[int]] = {}
        satirlar = []
        for qk, rk in KC.yonler(g):
            Q, R = al(qk), al(rk)
            yontemler: dict[str, Optional[dict[int, int]]] = {
                "tekil_dizgi": E.tekil_dizgi_capalari(Q.olgu, R.olgu, E.KURAL),
                "cfg_yapi": cfg_tekil(Q, R, komut=False),
                "cfg_komut": cfg_tekil(Q, R, komut=True),
            }
            b = bsim_eslesmeleri(Q, R)
            if b is None:
                yontemler["bsim"] = None
            else:
                yontemler.update(b)
            for ad, es in yontemler.items():
                if es is None:
                    satirlar.append({"sorgu": qk, "basvuru": rk, "yontem": ad, "olcum": None})
                    print(f"{g:14s} {qk:28s} → {rk:28s} {ad:12s} yok (depoda başvuru yok)", flush=True)
                    continue
                o = olc_es(Q, R, es)
                satirlar.append({"sorgu": qk, "basvuru": rk, "yontem": ad, "olcum": o})
                h = havuz.setdefault(ad, [0, 0, 0])
                h[0] += o["dogru"]
                h[1] += o["yanlis"]
                h[2] += o["nufus"]
        ozet = {ad: {"dogru": d, "yanlis": y, "nufus": n, "kesinlik": ks1.oran(d, d + y), "kapsam": ks1.oran(d, n)}
                for ad, (d, y, n) in havuz.items()}
        for ad, o in ozet.items():
            print(f"{g:14s} HAVUZ {ad:12s} doğru {o['dogru']} yanlış {o['yanlis']} {_kn(o['kesinlik'])} kapsam "
                  f"{(o['kapsam']['oran'] or 0) * 100:.1f}% (nüfus {o['nufus']})", flush=True)
        out[g] = {"satirlar": satirlar, "havuz": ozet}
    return out


# ================================================================================================
# ayni-derleyici


def birlesim(Q: Ikili, R: Ikili) -> tuple[dict[int, int], dict[int, int], dict[int, int]]:
    """Yayılım (kural) ∪ CFG + komut kümesi: ikisi farklı r gösteriyorsa ad yok; biri susuyorsa öbürü."""
    ya = {q: e.r for q, e in eslestir(Q, R, E.KURAL).esler.items() if e.asama != E.ASAMA_AD}
    cf = cfg_tekil(Q, R, komut=True)
    bi: dict[int, int] = {}
    for q in set(ya) | set(cf):
        x, y = ya.get(q), cf.get(q)
        if x is not None and y is not None and x != y:
            continue
        bi[q] = x if x is not None else y
    return ya, cf, bi


def cfg_ikizleri(Q: Ikili, R: Ikili) -> list[int]:
    """CFG yapısı + komut çoklu kümesi R'de var ama iki taraftan birinde tekil değil (CFG-iso'nun ayıramadıkları)."""
    def anahtar(f: Any) -> tuple:
        return (f.blok, f.kenar, _wl(f), f.komutlar)

    def grupla(I: Ikili) -> dict[Any, int]:
        d: dict[Any, int] = {}
        for f in I.fonk.values():
            if f.blok >= CFG_EN_AZ_BLOK:
                k = anahtar(f)
                d[k] = d.get(k, 0) + 1
        return d
    gq, gr = grupla(Q), grupla(R)
    out = []
    for x in Q.nufus:
        f = Q.fonk[x]
        if f.blok < CFG_EN_AZ_BLOK:
            continue
        k = anahtar(f)
        if gr.get(k, 0) >= 1 and (gq[k] > 1 or gr[k] > 1):
            out.append(x)
    return out


def _say(Q: Ikili, R: Ikili, es: dict[int, int]) -> tuple[int, int]:
    d = y = 0
    for q, r in es.items():
        if q not in Q.nufus_k:
            continue
        h = hukum(Q, R, q, r)
        d += h == "dogru"
        y += h == "yanlis"
    return d, y


def olgu_siniflari() -> Optional[dict[tuple[str, str, int], str]]:
    """OLGU tablosu: (birim, ikili, adres) → kaynak_sinifi (yalnız nüfus satırları). Dosya yoksa None."""
    yol = V.KOKLER["olgu"]
    if not yol.is_file():
        return None
    out = {}
    with gzip.open(yol, "rt", encoding="utf-8") as f:
        for satir in f:
            k = json.loads(satir)
            if k.get("nufusta"):
                out[(k["birim"], k["ikili"], int(k["adres"]))] = k["kaynak_sinifi"]
    return out


def olgu_anahtari(kimlik: str, adres: int) -> tuple[str, str, int]:
    p = kimlik.split("/")
    return f"{p[0]}/{p[1]}", p[-1], adres


def alt_ayni_derleyici(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    al_ = Yukleyici()
    adlar = KC.coreutils_adlari(V.KOKLER["taban"])
    sorgular = list(range(KC.TAZE_BASLANGIC, len(adlar) - 1, KC.CU_ADIM))

    def al(i: int) -> Ikili:
        return al_(f"debian/coreutils/{adlar[i % len(adlar)]}")

    out: dict[str, Any] = {"sorgular": len(sorgular)}
    top = {k: [0, 0] for k in ("yayilim", "cfg_komut", "birlesim")}
    nuf = celiski = 0
    ikiz_say = {"ikiz": 0, "yayilim_dogru": 0, "yayilim_yanlis": 0, "aile_isabet": 0, "aile_iska": 0, "sessiz": 0}
    for i in sorgular:
        for Q, R in ((al(i), al(i + 1)), (al(i + 1), al(i))):
            ya, cf, bi = birlesim(Q, R)
            nuf += len(Q.nufus_k)
            celiski += sum(1 for q in set(ya) & set(cf) if ya[q] != cf[q] and q in Q.nufus_k)
            for k, es in (("yayilim", ya), ("cfg_komut", cf), ("birlesim", bi)):
                d, y = _say(Q, R, es)
                top[k][0] += d
                top[k][1] += y
            aile = aileler(Q, R, eslestir(Q, R, E.KURAL))
            for q in cfg_ikizleri(Q, R):
                ikiz_say["ikiz"] += 1
                if q in ya:
                    h = hukum(Q, R, q, ya[q])
                    if h == "dogru":
                        ikiz_say["yayilim_dogru"] += 1
                    elif h == "yanlis":
                        ikiz_say["yayilim_yanlis"] += 1
                elif q in aile and aile[q].boy >= 2:
                    ikiz_say["aile_isabet" if set(Q.ad(q)) & set(aile[q].adlar) else "aile_iska"] += 1
                else:
                    ikiz_say["sessiz"] += 1
    print(f"Bölüm 1 — tek başvuru, {len(sorgular)} taze çift × 2 yön, nüfus {nuf}; çelişen {celiski}")
    for k, (d, y) in top.items():
        print(f"  {k:12s} doğru {d} yanlış {y} {_kn(ks1.oran(d, d + y))} kapsam {d}/{nuf}")
    print(f"  CFG ikizleri {ikiz_say}", flush=True)
    out["ikiz"] = ikiz_say
    out["tek_basvuru"] = {"nufus": nuf, "celiski": celiski,
                          **{k: {"dogru": d, "yanlis": y, "kesinlik": ks1.oran(d, d + y)} for k, (d, y) in top.items()}}
    # Bölüm 2: çok başvuru (dairesel), kaynak sınıfı başına (OLGU yoksa sınıf "girdi_yok")
    olgu = olgu_siniflari()
    sinif: dict[str, dict[str, int]] = {}
    for i in sorgular:
        Q = al(i)
        oneri: dict[int, list[set[str]]] = {}
        for j in range(1, a.basvuru + 1):
            R = al(i + j)
            _, _, bi = birlesim(Q, R)
            for q, r in bi.items():
                if R.ad(r):
                    oneri.setdefault(q, []).append(set(R.ad(r)))
        tum_r_adlar = {n for j in range(1, a.basvuru + 1) for x in al(i + j).fonk for n in al(i + j).ad(x)}
        for adr in Q.nufus:
            ks_ = "girdi_yok" if olgu is None else olgu.get(olgu_anahtari(Q.kimlik, adr), "olguda_yok")
            t = sinif.setdefault(ks_, {"nufus": 0, "tavan": 0, "dogru": 0, "yanlis": 0, "celiski": 0})
            t["nufus"] += 1
            if set(Q.ad(adr)) & tum_r_adlar:
                t["tavan"] += 1
            if adr not in oneri:
                continue
            kesisim = set.intersection(*oneri[adr])
            if not kesisim:
                t["celiski"] += 1
            elif kesisim & set(Q.ad(adr)):
                t["dogru"] += 1
            else:
                t["yanlis"] += 1
    tt = {k: sum(t[k] for t in sinif.values()) for k in ("nufus", "tavan", "dogru", "yanlis", "celiski")}
    print(f"Bölüm 2 — çok başvuru ({a.basvuru}); OLGU {'yok' if olgu is None else 'var'}")
    for ks_, t in sorted(sinif.items()):
        print(f"  {ks_:14s} {t}")
    print(f"  TOPLAM {tt}", flush=True)
    out["cok_basvuru"] = {"basvuru": a.basvuru, "olgu": "girdi_yok" if olgu is None else str(V.KOKLER["olgu"]),
                          "sinif": sinif, "toplam": tt,
                          "kesinlik": ks1.oran(tt["dogru"], tt["dogru"] + tt["yanlis"])}
    return out


# ================================================================================================
# urun-yolu


def _jsonlar(I: Ikili, adli: bool) -> tuple[dict, dict, dict]:
    f = V._json(I.static / "ghidra_functions.json")
    cg = V._json(I.static / "ghidra_call_graph.json")
    st = V._json(I.static / "ghidra_strings.json")
    if adli:
        f = copy.deepcopy(f)
        for g in f["functions"]:
            ad = I.ad(int(g["address"], 16))
            if ad:
                g["name"] = ad[0]
    return f, cg, st


def urun_yolu_yon(Q: Ikili, R: Ikili, kip: str) -> dict[str, Any]:
    """Ürün kodu İÇE AKTARILIR, değiştirilmez. Kapı kapalı: bütün eşleşmeler ad; kapı açık (PK-1
    ``yontem_kapisi.ad_verebilir``): geçenler ad, geçmeyenler kanıt satırı."""
    from karadul.analyzers.bindiff import BinaryDiffer
    from karadul.reconstruction.kimlik.yontem_kapisi import ad_verebilir
    from karadul.reconstruction.reference_differ import ReferenceDiffer
    qf, qcg, qst = _jsonlar(Q, adli=False)
    rf, rcg, rst = _jsonlar(R, adli=True)
    if kip == "refdiffer":
        sonuc = ReferenceDiffer().match_direct(
            ref_functions=rf, target_functions=qf, ref_strings=rst, target_strings=qst,
            ref_cfg=V._json(R.static / "ghidra_cfg.json"), target_cfg=V._json(Q.static / "ghidra_cfg.json"),
            ref_call_graph=rcg, target_call_graph=qcg)
    else:
        ek = dict(ref_call_graph=rcg, target_call_graph=qcg) if kip == "refdb" else {}
        sonuc = BinaryDiffer().compare(reference=rf, target=qf, ref_strings=rst, target_strings=qst, **ek)
    kapali: dict[str, list[int]] = {}
    acik_ad: dict[str, list[int]] = {}
    acik_kanit: dict[str, list[int]] = {}
    for m in sonuc.matches:
        q, r = int(m.target_address, 16), int(m.ref_address, 16)
        if q not in Q.nufus_k or q not in Q.fonk or r not in R.fonk:
            continue
        h = hukum(Q, R, q, r)
        if h not in ("dogru", "yanlis"):
            continue
        i = 0 if h == "dogru" else 1
        for hedef in (kapali, acik_ad if ad_verebilir(m.method) else acik_kanit):
            for anahtar in (m.method, "toplam"):
                hedef.setdefault(anahtar, [0, 0])[i] += 1
    return {"sorgu": Q.kimlik, "basvuru": R.kimlik, "kip": kip, "nufus": len(Q.nufus_k),
            "kapi_kapali": kapali, "kapi_acik_ad": acik_ad, "kapi_acik_kanit": acik_kanit}


URUN_KIPLERI = ("config", "refdb", "refdiffer")
URUN_SUTUNLARI = ("kapi_kapali", "kapi_acik_ad", "kapi_acik_kanit")


def alt_urun_yolu(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    from karadul.reconstruction.kimlik.yontem_kapisi import ad_veren_yontemler
    logging.disable(logging.CRITICAL)
    al = Yukleyici(pcode=False)
    out: dict[str, Any] = {"ad_veren_yontemler": list(ad_veren_yontemler())}
    tum: dict[str, dict[str, dict[str, list[int]]]] = {}
    for g in gruplar:
        gr: dict[str, Any] = {}
        for kip in URUN_KIPLERI:
            havuz: dict[str, dict[str, list[int]]] = {s: {} for s in URUN_SUTUNLARI}
            nuf = 0
            satirlar = []
            for qk, rk in KC.yonler(g):
                s = urun_yolu_yon(al(qk), al(rk), kip)
                satirlar.append(s)
                nuf += s["nufus"]
                for sut in URUN_SUTUNLARI:
                    for k, (d, y) in s[sut].items():
                        for hv in (havuz[sut], tum.setdefault(kip, {}).setdefault(sut, {})):
                            x = hv.setdefault(k, [0, 0])
                            x[0] += d
                            x[1] += y
            for k, (d, y) in sorted(havuz["kapi_kapali"].items()):
                ad_ = havuz["kapi_acik_ad"].get(k, [0, 0])
                print(f"{g:14s} {kip:9s} {k:18s} kapı kapalı {d}/{y} {_kn(ks1.oran(d, d + y))} | kapı açık ad "
                      f"{ad_[0]}/{ad_[1]} (nüfus {nuf})", flush=True)
            gr[kip] = {"nufus": nuf, "yonler": satirlar,
                       **{sut: {k: {"dogru": d, "yanlis": y} for k, (d, y) in hv.items()} for sut, hv in havuz.items()}}
        out[g] = gr
    out["tum_gruplar"] = {kip: {sut: {k: {"dogru": d, "yanlis": y, "kesinlik": ks1.oran(d, d + y)}
                                      for k, (d, y) in hv.items()} for sut, hv in yy.items()}
                          for kip, yy in tum.items()}
    for kip, yy in tum.items():
        for k, (d, y) in sorted(yy.get("kapi_kapali", {}).items()):
            print(f"{'TÜM GRUPLAR':14s} {kip:9s} {k:18s} kapı kapalı {d}/{y} {_kn(ks1.oran(d, d + y))}")
    return out


# ================================================================================================
# bsim (temiz depolar)


def alt_bsim(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    kok = V.KOKLER["girdi"] / "bsim"
    if not kok.is_dir():
        print(f"bsim: girdi yok ({kok}); depo yeniden kurulmaz (ayrı karar)")
        return {"durum": "girdi_yok", "kok": str(kok)}
    al = Yukleyici(pcode=False)
    out: dict[str, Any] = {"durum": "tamam", "depolar": {}}
    havuz: dict[str, dict[str, list[int]]] = {}
    for depo, (qk, dizin, rk) in BSIM_DEPOLAR.items():
        d = kok / depo / dizin
        if not (d / "BITTI").is_file():
            out["depolar"][depo] = {"durum": "girdi_yok"}
            continue
        Q, R = al(qk), al(rk)
        static = ks1._tek_static(d)
        if V._json(static.parent / "raw" / "target_info.json").get("file_hash") != _sha(Q):
            raise SystemExit(f"{depo}: koşulan ikili taban koşusundakiyle aynı değil")
        b = bsim_eslesmeleri(Q, R, static)
        out["depolar"][depo] = {"sorgu": qk, "basvuru": rk, "olcum": {}}
        if b is None:
            continue
        program = qk.split("/")[1]
        for ad, es in b.items():
            o = olc_es(Q, R, es)
            out["depolar"][depo]["olcum"][ad] = o
            h = havuz.setdefault(program, {}).setdefault(ad, [0, 0, 0])
            h[0] += o["dogru"]
            h[1] += o["yanlis"]
            h[2] += o["nufus"]
    out["havuz"] = {p: {ad: {"dogru": v[0], "yanlis": v[1], "nufus": v[2], "kesinlik": ks1.oran(v[0], v[0] + v[1])}
                        for ad, v in hh.items()} for p, hh in havuz.items()}
    return out


# ================================================================================================
# ayar (yalnız keşif grubu)


def ayar_korumasi(g: str) -> None:
    """Parametreler yalnız keşif grubunda ayarlanır (DEFTER.md §2): ``kesif_*`` dışı grup reddedilir."""
    if not g.startswith(AYAR_GRUP_ONEKI):
        raise SystemExit(f"ayar: '{g}' keşif grubu değil (yalnız {AYAR_GRUP_ONEKI}*); sınama grubunda ayar yapılmaz")


def alt_ayar(gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    gruplar = gruplar or ["kesif_htop"]
    for g in gruplar:
        ayar_korumasi(g)
    al = Yukleyici()
    out: dict[str, Any] = {"izgara": AYAR_IZGARA}
    for g in gruplar:
        cift = [(al(x), al(y)) for x, y in KC.yonler(g)]
        satirlar = []
        varsayilan = E.Param()
        for T, marj, kutle, sc, ks in itertools.product(*AYAR_IZGARA.values()):
            carpan = tuple((t, sc if t == "s" else c) for t, c in varsayilan.carpan)
            turler = tuple(t for t in varsayilan.turler if not (t == "s" and sc == 0.0))
            p = dataclasses.replace(varsayilan, T=T, marj=marj, kutle=kutle, carpan=carpan, turler=turler,
                                    komsu_sart=ks)
            d = y = nuf = 0
            for Q, R in cift:
                o = olc(Q, R, eslestir(Q, R, p).esler)
                d += o["dogru"]
                y += o["yanlis"]
                nuf += o["nufus"]
            satirlar.append({"param": {"T": T, "marj": marj, "kutle": kutle, "sabit_carpani": sc, "komsu_sart": ks},
                             "dogru": d, "yanlis": y, "nufus": nuf, "kesinlik": ks1.oran(d, d + y)})
        uygun = [s for s in satirlar if s["kesinlik"]["aralik"] and s["kesinlik"]["aralik"][0] >= AYAR_ALT_SINIR]
        uygun.sort(key=lambda s: (-s["dogru"], -s["param"]["T"], -s["param"]["marj"], -s["param"]["kutle"]))
        print(f"{g}: ızgara {len(satirlar)} nokta; Wilson alt ≥ {AYAR_ALT_SINIR} olan {len(uygun)}")
        for s in uygun[:5]:
            print(f"  {s['param']} doğru {s['dogru']} yanlış {s['yanlis']} {_kn(s['kesinlik'])}", flush=True)
        out[g] = {"nokta_sayisi": len(satirlar), "uygun": len(uygun), "secilen": uygun[0] if uygun else None,
                  "ilk5": uygun[:5], "satirlar": satirlar}
    return out


# ================================================================================================
# Künye ve giriş


ALT_KOMUTLAR: dict[str, Callable[[list[str], argparse.Namespace], dict[str, Any]]] = {
    "envanter": alt_envanter, "yayilim": alt_yayilim, "hata": alt_hata, "ciplak": alt_ciplak,
    "ayni-derleyici": alt_ayni_derleyici, "urun-yolu": alt_urun_yolu, "bsim": alt_bsim, "tanik": alt_tanik,
    "denge": alt_denge, "ayar": alt_ayar,
}


def _sha256(yol: Path) -> str:
    return hashlib.sha256(Path(yol).read_bytes()).hexdigest()


def kunye(alt: str, gruplar: list[str], a: argparse.Namespace) -> dict[str, Any]:
    import karadul
    from karadul.reconstruction.kimlik import olgu as OL

    def git(*arg: str) -> str:
        try:
            return subprocess.run(["git", *arg], cwd=REPO, capture_output=True, text=True, timeout=30).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return "bilinmiyor"
    moduller = {"kimlik_olc.py": Path(__file__), "kimlik_veri.py": Path(V.__file__),
                "kimlik_ciftler.py": Path(KC.__file__), "ad_bicimi.py": Path(ad_bicimi.__file__),
                "ks1_olc.py": Path(ks1.__file__), "olgu.py": Path(OL.__file__), "esleyici.py": Path(E.__file__),
                "ad_ailesi.py": Path(AA.__file__)}
    return {"alt_komut": alt, "gruplar": gruplar, "urun_commit": git("rev-parse", "HEAD"),
            "urun_kirli": bool(git("status", "--porcelain", "--", "karadul")),
            "karadul": karadul.__file__, "sha256": {k: _sha256(v) for k, v in moduller.items()},
            "kokler": {k: str(v) for k, v in sorted(V.KOKLER.items())},
            "param": {k: dataclasses.asdict(p) for k, p in NOKTALAR.items()},
            "aile_param": dataclasses.asdict(AA.AILE), "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
            "arguman": {k: v for k, v in vars(a).items() if k not in ("json",)},
            "zaman": time.strftime("%Y-%m-%dT%H:%M:%S")}


def ozet_sha(sonuc: Any) -> str:
    return hashlib.sha256(json.dumps(sonuc, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="KİMLİK hattı ortak ölçüm aracı (PK-3)")
    ap.add_argument("alt_komut", choices=sorted(ALT_KOMUTLAR))
    ap.add_argument("gruplar", nargs="*")
    ap.add_argument("--kok", action="append", default=[], metavar="AD=YOL", help="kimlik_veri.KOKLER ezmesi")
    ap.add_argument("--nokta", action="append", default=[], choices=sorted(NOKTALAR))
    ap.add_argument("--egri", action="store_true", help="yayilim: T × kütle eğrisi")
    ap.add_argument("--kmax", type=int, default=None, help="tanik: tek değer; verilmezse ızgara")
    ap.add_argument("--basvuru", type=int, default=COK_BASVURU, help="ayni-derleyici: çok başvuru sayısı")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    if a.kok:
        V.kokleri_ayarla(**V.kok_ezmesi_coz(a.kok))
    if a.alt_komut == "ayar":
        for g in a.gruplar or ["kesif_htop"]:
            ayar_korumasi(g)
    elif a.alt_komut not in ("ayni-derleyici", "bsim") and not a.gruplar:
        ap.error("en az bir grup gerekli")
    k = kunye(a.alt_komut, a.gruplar, a)
    t0 = time.time()
    sonuc = ALT_KOMUTLAR[a.alt_komut](list(a.gruplar), a)
    k["sure_sn"] = round(time.time() - t0, 1)
    cikti = {"kunye": k, "sonuc": sonuc, "ozet_sha256": ozet_sha(_sure_siz(sonuc))}
    print(f"özet sha256 {cikti['ozet_sha256'][:16]} ({k['sure_sn']} sn)")
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(cikti, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    return 0


def _sure_siz(x: Any) -> Any:
    """Belirlenimcilik kıyası için süre alanları dışarıda."""
    if isinstance(x, dict):
        return {k: _sure_siz(v) for k, v in x.items() if k != "sure_sn"}
    if isinstance(x, list):
        return [_sure_siz(v) for v in x]
    return x


if __name__ == "__main__":
    raise SystemExit(main())
