#!/usr/bin/env python
"""KİMLİK hattı — PK-2 eşdeğerlik ölçümü: ürün modülü (``karadul.reconstruction.kimlik``) ↔ araştırma betiği.

İki eşleyici aynı girdiyle koşulur (grup × dört nokta × iki yön; ``ciftler.grup``, ``esle.NOKTALAR``) ve
karşılaştırılır:
  - olgu: aynı ``static/`` dizininden araştırma yükleyicisinin (``veri.yukle``) ve ürünün
    (``olgu.calisma_alanindan``) çıkardığı fonksiyon olguları; tablo yuvası komşuları (v2 noktalarında);
  - eşleme: (q → r, aşama, tur) kümesi; ayrıca puan / ikinci / kütle / wq / wr (kayan nokta, birebir),
    tur sayısı, kapıda kalan aday listesi, ad ailesi (üyeler, adlar, önek, sonek);
  - türetilen sayılar: araştırmanın ``esle.olc``'u (nüfus içi, tam eşitlik) iki eşlemeye ayrı ayrı uygulanır.
Başvuru adları ürün tarafına araştırmanın GT'sinden verilir (``Fonksiyon.adlar`` = ``Fonk.gt``): eşleyici
GT'siz, ölçüm GT'li. Araştırma betikleri değiştirilmez; silinen köklerin yerine kökler çalışma anında
yönlendirilir (``--kok``: ``veri.CIKTI`` = <kök>, ``veri.ONARIM18`` = <kök>/onarim18; ``--mac-veri``).
Çıktıya ad yazılmaz: yalnız sayı ve özet sha256'sı (belirlenimcilik kıyası için).

Kullanım (worktree kökünden):
    PYTHONDONTWRITEBYTECODE=1 python scripts/arge/kimlik/esdegerlik.py sinama_tmux --kok <K> \
        --mac-veri <ana depo>/workspaces/olcum_mac --json <çıktı>
    ... --nokta kural --tek-yon      # A-42 küçük sınama: tek nokta, ilk yön
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ciftler  # noqa: E402
import esle  # noqa: E402
import ikiz  # noqa: E402
import veri  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from karadul.reconstruction.kimlik import ad_ailesi as U_AILE  # noqa: E402
from karadul.reconstruction.kimlik import esleyici as U_ESLE  # noqa: E402
from karadul.reconstruction.kimlik import olgu as U_OLGU  # noqa: E402

OLGU_ALANLARI = ("ghidra_adi", "bilinen", "boyut", "dizgiler", "iceaktarim", "cagrilan", "cagiran", "sabitler",
                 "blok", "kenar", "komutlar", "cfg_kenarlari")
PLATFORM = {"debian": U_OLGU.ELF, "mac": U_OLGU.MACHO}


def _ozet(s: Any) -> str:
    return hashlib.sha256(json.dumps(s, sort_keys=True, default=repr).encode()).hexdigest()


def urun_olgusu(I: veri.Ikili) -> U_OLGU.IkiliOlgusu:
    """Aynı ``static/``'ten ürün olgusu; başvuru adları GT'den (ölçüm için)."""
    P = U_OLGU.calisma_alanindan(I.static, kimlik=I.kimlik)
    for a, f in P.fonk.items():
        f.adlar = I.fonk[a].gt if a in I.fonk else ()
    return P


def olgu_farki(I: veri.Ikili, P: U_OLGU.IkiliOlgusu) -> dict[str, Any]:
    fark = sum(1 for a in I.fonk if a not in P.fonk or any(getattr(I.fonk[a], x) != getattr(P.fonk[a], x)
                                                          for x in OLGU_ALANLARI))
    return {"fonk_arastirma": len(I.fonk), "fonk_urun": len(P.fonk), "fonk_kume_ayni": set(I.fonk) == set(P.fonk),
            "alan_farkli_fonk": fark, "platform": P.platform, "platform_beklenen": PLATFORM.get(I.platform)}


def yuva_farki(I: veri.Ikili, P: U_OLGU.IkiliOlgusu) -> dict[str, Any]:
    a, b = veri.yuva_komsulari(I), U_OLGU.yuva_komsulari(P)
    anahtar = set(a) | set(b)
    return {"fonk": len(anahtar), "farkli": sum(1 for k in anahtar if a.get(k) != b.get(k)),
            "yuva": P.kunye.get("yuva"), "durum": P.yuva_durumu}


def _esleme_satiri(e: Any) -> tuple:
    return (e.q, e.r, e.asama, e.tur, e.puan, e.ikinci, e.kutle, e.wq, e.wr)


def yon_karsilastir(Q: veri.Ikili, R: veri.Ikili, QP: U_OLGU.IkiliOlgusu, RP: U_OLGU.IkiliOlgusu,
                    nokta: str) -> dict[str, Any]:
    p_a, p_u = esle.NOKTALAR[nokta], U_ESLE.NOKTALAR[nokta]
    t0 = time.time()
    s_a = esle.esle(Q, R, p_a)
    t1 = time.time()
    s_u = U_ESLE.esle(QP, RP, p_u)
    t2 = time.time()
    kume_a = {(q, e.r, e.asama, e.tur) for q, e in s_a.esler.items()}
    kume_u = {(q, e.r, e.asama, e.tur) for q, e in s_u.esler.items()}
    tam_a = sorted(_esleme_satiri(e) for e in s_a.esler.values())
    tam_u = sorted(_esleme_satiri(e) for e in s_u.esler.values())
    aile_a = {q: (tuple(b["uyeler"]), tuple(b["adlar"]), b["onek"], b["sonek"], b["boy"])
              for q, b in ikiz.aileler(Q, R, s_a).items()}
    aile_u = {q: (b.uyeler, b.adlar, b.onek, b.sonek, b.boy) for q, b in U_AILE.aileler(QP, RP, s_u).items()}
    o_a = esle.olc(Q, R, s_a.esler)
    o_u = esle.olc(Q, R, s_u.esler)
    ao = ikiz.olc(Q, R, s_a)
    return {
        "sorgu": Q.kimlik, "basvuru": R.kimlik, "nokta": nokta,
        "param_ayni": dataclasses.asdict(p_a) == dataclasses.asdict(p_u),
        "esleme_arastirma": len(kume_a), "esleme_urun": len(kume_u),
        "fark": len(kume_a ^ kume_u),
        "tam_satir_ayni": tam_a == tam_u,
        "tur_ayni": s_a.tur_sayisi == s_u.tur_sayisi,
        "aday_ayni": s_a.adaylar == s_u.adaylar,
        "aile_ayni": aile_a == aile_u, "aile": len(aile_u),
        "olc_arastirma": {k: o_a[k] for k in ("nufus", "tavan", "dogru", "yanlis", "adsiz", "hukumsuz")},
        "olc_urun": {k: o_u[k] for k in ("nufus", "tavan", "dogru", "yanlis", "adsiz", "hukumsuz")},
        "aile_olc_arastirma": {k: ao[k] for k in ("kume", "etiketli", "tek_uyeli")},
        "ozet_urun": _ozet([tam_u, sorted(s_u.adaylar.items()), sorted(aile_u.items()), s_u.tur_sayisi]),
        "ozet_arastirma": _ozet([tam_a, sorted(s_a.adaylar.items()), sorted(aile_a.items()), s_a.tur_sayisi]),
        "sure_sn": {"arastirma": round(t1 - t0, 2), "urun": round(t2 - t1, 2)},
    }


def havuz(satirlar: list[dict[str, Any]], alan: str) -> dict[str, int]:
    return {k: sum(s[alan][k] for s in satirlar) for k in ("dogru", "yanlis", "nufus", "tavan")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("gruplar", nargs="+")
    ap.add_argument("--kok", type=Path, help="silinen araştırma kökünün yerine (veri.CIKTI; onarim18 alt dizini)")
    ap.add_argument("--mac-veri", type=Path, help="veri.MAC_VERI (workspaces/olcum_mac)")
    ap.add_argument("--nokta", action="append", default=[], help="yalnız bu nokta(lar); öntanım dördü")
    ap.add_argument("--tek-yon", action="store_true", help="yalnız ilk çiftin ilk yönü (küçük sınama)")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    if a.kok:
        veri.CIKTI = a.kok
        veri.ONARIM18 = a.kok / "onarim18"
    if a.mac_veri:
        veri.MAC_VERI = a.mac_veri
    noktalar = a.nokta or list(esle.NOKTALAR)
    ar: dict[str, veri.Ikili] = {}
    ur: dict[str, U_OLGU.IkiliOlgusu] = {}

    def al(k: str) -> tuple[veri.Ikili, U_OLGU.IkiliOlgusu]:
        if k not in ar:
            ar[k] = veri.yukle(k)
            ur[k] = urun_olgusu(ar[k])
        return ar[k], ur[k]

    import karadul
    cikti: dict[str, Any] = {"karadul": karadul.__file__, "kok": str(veri.CIKTI), "onarim18": str(veri.ONARIM18),
                             "mac_veri": str(veri.MAC_VERI), "noktalar": noktalar, "gruplar": {}}
    for g in a.gruplar:
        yonler = [(x, y) for c in ciftler.grup(g) for x, y in (c, c[::-1])]
        if a.tek_yon:
            yonler = yonler[:1]
        gr: dict[str, Any] = {"olgu": {}, "yuva": {}, "noktalar": {}}
        for k in sorted({k for y in yonler for k in y}):
            I, P = al(k)
            gr["olgu"][k] = olgu_farki(I, P)
        for nokta in noktalar:
            satirlar = []
            for qk, rk in yonler:
                (Q, QP), (R, RP) = al(qk), al(rk)
                s = yon_karsilastir(Q, R, QP, RP, nokta)
                satirlar.append(s)
                print(f"{g:14s} {nokta:9s} {qk:26s} → {rk:26s} fark {s['fark']} tam {s['tam_satir_ayni']} "
                      f"aday {s['aday_ayni']} aile {s['aile_ayni']} | ürün {s['olc_urun']['dogru']}/"
                      f"{s['olc_urun']['yanlis']} araştırma {s['olc_arastirma']['dogru']}/"
                      f"{s['olc_arastirma']['yanlis']} | {s['sure_sn']}", flush=True)
            h_a, h_u = havuz(satirlar, "olc_arastirma"), havuz(satirlar, "olc_urun")
            ozet = {"fark": sum(s["fark"] for s in satirlar),
                    "hepsi_ayni": all(s["fark"] == 0 and s["tam_satir_ayni"] and s["tur_ayni"] and s["aday_ayni"]
                                      and s["aile_ayni"] and s["param_ayni"] for s in satirlar),
                    "havuz_arastirma": h_a, "havuz_urun": h_u}
            print(f"{g:14s} {nokta:9s} HAVUZ fark {ozet['fark']} hepsi_ayni {ozet['hepsi_ayni']} | ürün "
                  f"{h_u['dogru']}/{h_u['yanlis']} (nüfus {h_u['nufus']}, tavan {h_u['tavan']})", flush=True)
            gr["noktalar"][nokta] = {"yonler": satirlar, "ozet": ozet}
        if any(U_ESLE.NOKTALAR[n].turler != U_ESLE.KURAL.turler for n in noktalar):
            for k in sorted({k for y in yonler for k in y}):
                gr["yuva"][k] = yuva_farki(*al(k))
        cikti["gruplar"][g] = gr
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(cikti, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
