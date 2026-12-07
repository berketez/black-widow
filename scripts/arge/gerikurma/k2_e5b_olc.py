"""GK-E5b — K2'nin kabul yönlü kurallarının (c1 yerel dönmez, …) ürün yolunda önce → sonra ölçümü.

Bir kümenin her çifti için hüküm üç kolda verilir: ``kapali`` (GK-E5'in motoru: ``a,b``), ``acik`` (``a,b`` +
``--anahtar`` listesi) ve — birden çok anahtar verildiyse — anahtar başına ``tek`` kolu. Çift önce ``acik`` kolda
koşar; hiçbir GK-E5b kuralı ateşlemediyse (``oykun.KURAL_SAYACI``; karşılaştırmaya girmeyen girdiler dahil) öbür
kolların hükmü yapım gereği aynıdır ve yeniden koşulmaz; ateşlediyse çift öbür kollarda YENİDEN koşulur.
``--tam-kapali`` verilirse kapalı kol her çiftte ayrıca koşulur (yapım gereği eşitliğin ölçümle denetimi).

Küme türleri: ``olc1`` / ``olc2`` (``k2_aday_olc``'un örneklemi; GK-E5'in kayıtlarıyla aynı kimlikler ve imza
formülü) ve ``aday`` (``donusum_olc.py aday`` / ``pcode_isleci_olc.py aday`` biçimi: ``kayitlar[*].nesne_k2``).

Hiçbir ikili ya da nesne işlemcide çalıştırılmaz (A-46): özgün ikili ve aday nesne OKUNUR, işlevler Ghidra'nın
P-code yorumlayıcısında yürütülür. K2 damga yazmaz (A-47). Ghidra kuyruğundan:
``~/karadul_olcum/ghidra_kuyruk.sh GKE5b <etiket> python scripts/arge/gerikurma/k2_e5b_olc.py olc …``.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(DEPO))

TABAN_ANAHTARLAR = "a,b"                    # GK-E5'in motoru (kapalı kol)


def _betik(ad: str):
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gke5b_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def anahtar_listesi(deger: str) -> list[str]:
    return [x.strip() for x in deger.split(",") if x.strip()]


def kollar(anahtarlar: list[str]) -> dict[str, str]:
    """Kol adı → ``e5_ayarla`` değeri. Tek anahtarda ``tek`` kolu yoktur (``acik`` ile aynı olurdu)."""
    k = {"acik": ",".join([TABAN_ANAHTARLAR, *anahtarlar]), "kapali": TABAN_ANAHTARLAR}
    if len(anahtarlar) > 1:
        k.update({f"tek:{a}": f"{TABAN_ANAHTARLAR},{a}" for a in anahtarlar})
    return k


def atesleyen(kural: dict, e5b_kurallari) -> dict[str, int]:
    return {ad: kural[ad] for ad in e5b_kurallari if kural.get(ad)}


def imza(kayitlar: list[dict], kol: str, tur: str) -> str:
    """Hüküm imzası: ``k2_aday_olc`` (olc1 / olc2) ve ``donusum_olc k2`` (aday) ile AYNI formül."""
    on = (lambda k: (k["kume"],)) if tur == "aday" else (lambda k: ())
    veri = json.dumps([(*on(k), k["cikti"], k["dosya"], k["islev"], k[kol]["hukum"], k[kol]["neden"], k[kol]["kanal"],
                        k[kol]["girdi"], k[kol]["olay"], k[kol]["ayrinti"]) for k in kayitlar], ensure_ascii=False)
    return hashlib.sha256(veri.encode()).hexdigest()


def girdi_imzasi(kayitlar: list[dict], kol: str) -> str:
    return hashlib.sha256(json.dumps([(k["cikti"], k["dosya"], k["islev"], k[kol]["girdi_sayisi"])
                                      for k in kayitlar]).encode()).hexdigest()


def gecis_ozeti(kayitlar: list[dict], once: str, sonra: str, kabul: tuple) -> dict:
    """``kabul``: kabul hükümleri (``k2_aday_olc.KABUL``; tek tanım)."""
    gecis = collections.Counter(f'{k[once]["hukum"]} → {k[sonra]["hukum"]}' for k in kayitlar)
    degisen = [{"cikti": k["cikti"], "islev": k["islev"], "kume": k.get("kume"), "once": k[once]["hukum"],
                "sonra": k[sonra]["hukum"], "once_ayrinti": k[once]["ayrinti"][:100],
                "sonra_ayrinti": k[sonra]["ayrinti"][:100], "sonra_neden": k[sonra]["neden"][:80],
                "atesleyen": k["atesleyen"]}
               for k in kayitlar if k[once]["hukum"] != k[sonra]["hukum"]]
    return {"gecis": dict(sorted(gecis.items())),
            "fark_var_kabul": sum(1 for d in degisen if d["once"] == "fark_var" and d["sonra"] in kabul),
            "hukumlu_kabul": sum(1 for d in degisen if d["once"] in ("fark_var", "fark_var_arayuz")
                                 and d["sonra"] in kabul),
            "degisen": degisen}


def olc(a: argparse.Namespace) -> int:
    K2 = _betik("k2_aday_olc")
    O, G = K2.O, K2.G
    anahtarlar = anahtar_listesi(a.anahtar)
    kol = kollar(anahtarlar)
    e5b_kurallari = tuple(O.E5B_KURALLARI)
    t0, yuk0 = time.time(), os.getloadavg()
    # ---- çiftler
    ciftler: list[tuple[dict, object, object, str]] = []        # (kimlik, nesne yolu, çıktı nesnesi, önek)
    if a.tur in ("olc1", "olc2"):
        ciktilar = {e: K2.Cikti(e) for e in K2.S8_YOLLARI}
        secici = K2.gecti if a.tur == "olc1" else K2.gecmedi
        for g, ets in K2.gruplar(list(K2.S8_YOLLARI)).items():
            for e, k in K2.orneklem({e: ciktilar[e] for e in ets}, secici, a.n):
                c = ciktilar[e]
                yol = c.k1_nesnesi(k)[0] if a.tur == "olc1" else c.k2_nesnesi(k)
                ciftler.append(({"grup": g, "cikti": e, "dosya": k["dosya"], "islev": k["islev"],
                                 "adres": k["adres"], "boyut": k["boyut"]}, yol, c, c.goruntu))
    else:
        DO = _betik("donusum_olc")
        girdi = json.loads(Path(a.girdi).read_text(encoding="utf-8"))
        ciktilar, goruntuler = {}, {}
        for k in girdi["kayitlar"]:
            e = k["cikti"]
            if e not in ciktilar:
                ciktilar[e] = DO.Cikti(e, a.s8_taban, K2)
                goruntuler[e] = G.Goruntu(ciktilar[e].ozgun)
            ciftler.append(({x: k.get(x) for x in ("kume", "cikti", "dosya", "islev", "adres", "boyut")},
                            k.get("nesne_k2"), ciktilar[e], goruntuler[e]))
    if a.ilk:
        ciftler = ciftler[: a.ilk]
    oyk = O.Oykunucu()
    nesneler: dict[str, object] = {}

    def hukum(kimlik: dict, yol, c, goruntu, ayar: str) -> dict:
        K2.e5_ayarla(ayar)
        n = None
        if yol:
            if str(yol) not in nesneler:
                nesneler[str(yol)] = K2.kk.Nesne.oku(yol) if Path(yol).is_file() else None
            n = nesneler[str(yol)]
        if n is None:
            h = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok" if a.tur != "aday" else "aday nesnesi yok (derlenmedi)")
            return h.sozluk()
        h, coz = O.urun_cifti(oyk, n, c.onek + kimlik["islev"], goruntu, c.ad_adresi, c.onek,
                              int(kimlik["adres"], 16), kimlik["boyut"])
        return {**h.sozluk(), "arayuz_tam": [list(x) for x in h.arayuz], "cozum": dict(coz.cozum)}

    kayitlar = []
    for kimlik, yol, c, goruntu in ciftler:
        k = dict(kimlik)
        k["acik"] = hukum(kimlik, yol, c, goruntu, kol["acik"])
        k["atesleyen"] = atesleyen(k["acik"]["kural"], e5b_kurallari)
        k["yeniden_kosulan"] = []
        for ad, ayar in kol.items():
            if ad == "acik":
                continue
            if k["atesleyen"] or (a.tam_kapali and ad == "kapali"):
                k[ad] = hukum(kimlik, yol, c, goruntu, ayar)
                k["yeniden_kosulan"].append(ad)
            else:
                k[ad] = k["acik"]                   # hiçbir GK-E5b kuralı ateşlemedi: yapım gereği aynı
        kayitlar.append(k)
        print(f'{k["cikti"]} {k["islev"]} {k["kapali"]["hukum"]} → {k["acik"]["hukum"]} {k["atesleyen"] or ""}',
              flush=True)
    K2.e5_ayarla(TABAN_ANAHTARLAR)
    sonuc = {
        "kume": a.kume, "tur": a.tur, "girdi": str(a.girdi) if a.girdi else None,
        "s8_taban": str(a.s8_taban) if a.s8_taban else str(K2.S8), "anahtar": anahtarlar, "kollar": kol,
        "tam_kapali": bool(a.tam_kapali), "cift": len(kayitlar),
        "kod_sha256": {p: hashlib.sha256((DEPO / p).read_bytes()).hexdigest()[:16]
                       for p in ("karadul/reconstruction/gerikurma/oykun.py",
                                 "karadul/reconstruction/gerikurma/yerlestir.py",
                                 "karadul/reconstruction/gerikurma/goruntu.py",
                                 "scripts/arge/gerikurma/k2_e5b_olc.py")},
        "hukum": {ad: dict(collections.Counter(k[ad]["hukum"] for k in kayitlar)) for ad in kol},
        "hukum_imzasi_sha256": {ad: imza(kayitlar, ad, a.tur) for ad in kol},
        "girdi_imzasi_sha256": {ad: girdi_imzasi(kayitlar, ad) for ad in kol},
        "atesleyen_cift": dict(collections.Counter(r for k in kayitlar for r in k["atesleyen"])),
        "kapali_acik": gecis_ozeti(kayitlar, "kapali", "acik", K2.KABUL),
        "kapali_tek": {ad[4:]: gecis_ozeti(kayitlar, "kapali", ad, K2.KABUL) for ad in kol if ad.startswith("tek:")},
        "sure_sn": round(time.time() - t0, 1), "yuk_bas": yuk0, "yuk_son": os.getloadavg(), "kayitlar": kayitlar,
    }
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(a.kume, "hüküm:", sonuc["hukum"], "ateşleyen:", sonuc["atesleyen_cift"])
    print("geçiş:", sonuc["kapali_acik"]["gecis"], "fark_var → kabul:", sonuc["kapali_acik"]["fark_var_kabul"])
    print("imza", {ad: v[:16] for ad, v in sonuc["hukum_imzasi_sha256"].items()}, "süre", sonuc["sure_sn"], "sn")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("olc")
    o.add_argument("--kume", required=True, help="kümenin adı (kayıt için)")
    o.add_argument("--tur", choices=("olc1", "olc2", "aday"), required=True)
    o.add_argument("--girdi", type=Path, default=None, help="tür aday: `aday` çıktısı (JSON)")
    o.add_argument("--s8-taban", type=Path, default=None, help="tür aday: S8 tabanı")
    o.add_argument("--n", type=int, default=100, help="tür olc1 / olc2: grup başına örneklem")
    o.add_argument("--ilk", type=int, default=0, help="ilk k çift (küçük sınama)")
    o.add_argument("--anahtar", required=True, help="açık kolda eklenen GK-E5b anahtarları (virgüllü: c1,…)")
    o.add_argument("--tam-kapali", action="store_true", help="kapalı kolu her çiftte ayrıca koş")
    o.add_argument("--cikti", required=True)
    a = ap.parse_args(argv)
    if a.tur == "aday" and (a.girdi is None or a.s8_taban is None):
        ap.error("tür aday: --girdi ve --s8-taban gerekir")
    return olc(a)


if __name__ == "__main__":
    raise SystemExit(main())
