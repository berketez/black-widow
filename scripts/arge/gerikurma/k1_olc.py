"""GK-D — K1'i (``bayt_eş``, ``komut_eş``) etiketli çift kümesinde ve gerçek adaylarda ölçer.

``cift``  ``cift_kumesi.py``'nin kurduğu küme(ler) üstünde: P(c), P(a), P(b), N1, N2.
          Her çift dört kural bileşimiyle hükme bağlanır: ``bayt_eş``; ``komut_eş``
          yalnız K4 (geçici tamsayı yazmacı), yalnız K5 (geçici vektör yazmacı), K4 + K5.
``aday``  S8 çıktısındaki işlevler (GK-C'nin birim önsözüyle derlenenler) ↔ özgün ikili
          (A kümesi; yalnız hüküm dağılımı).

Hiçbir şey çalıştırılmaz: nesne dosyaları ve ikililer okunur, ``/usr/bin/objdump`` ile çözülür.
Sayım A-14 düzeniyle: örnek ve tekil kaynak işlevi; oranlar Wilson aralığıyla.

Kullanım (worktree kökünden):
  python scripts/arge/gerikurma/k1_olc.py cift --kume <kume.json> [--kume …] --cikti <json>
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from karadul.reconstruction.gerikurma import karsilastir_komut as kk  # noqa: E402
from karadul.reconstruction.gerikurma.karsilastir_komut import DERLEME_PROFILLERI  # noqa: E402

KURAL_BILESIMLERI = {
    "bayt_eş": None,
    "komut_eş[K4]": (kk.KURAL_TAMSAYI,),
    "komut_eş[K5]": (kk.KURAL_VEKTOR,),
    "komut_eş": (kk.KURAL_TAMSAYI, kk.KURAL_VEKTOR),
}


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """%95 Wilson aralığı (alt, üst); n = 0 ise (0, 1)."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    payda = 1 + z * z / n
    orta = (p + z * z / (2 * n)) / payda
    yari = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / payda
    return max(0.0, orta - yari), min(1.0, orta + yari)


def oran(k: int, n: int) -> dict:
    alt, ust = wilson(k, n)
    return {"sayi": k, "payda": n, "oran": round(k / n, 4) if n else None,
            "wilson_alt": round(alt, 4), "wilson_ust": round(ust, 4)}


class Goruntuler:
    """Nesne dosyası → işlev görüntüsü önbelleği; komut metni yalnız gerektiğinde çözülür."""

    def __init__(self) -> None:
        self._nesne: dict[str, kk.Nesne] = {}
        self._metin: dict[str, dict[int, str]] = {}
        self._goruntu: dict[tuple[str, str, bool], kk.IslevGoruntusu | None] = {}

    def al(self, yol: Path, islev: str, metinli: bool = False) -> kk.IslevGoruntusu | None:
        anahtar = (str(yol), islev, metinli)
        if anahtar not in self._goruntu:
            y = str(yol)
            if y not in self._nesne:
                self._nesne[y] = kk.Nesne.oku(yol)
            komutlar = None
            if metinli:
                if y not in self._metin:
                    self._metin[y] = kk.objdump_coz(yol, self._nesne[y])
                komutlar = self._metin[y]
            self._goruntu[anahtar] = self._nesne[y].islev(islev, komutlar)
        return self._goruntu[anahtar]

    def bosalt(self) -> None:
        self._nesne.clear()
        self._metin.clear()
        self._goruntu.clear()


def hukumler(g: Goruntuler, yol_a: Path, ad_a: str, yol_b: Path, ad_b: str) -> dict[str, kk.Hukum]:
    """Bir çiftin dört kural bileşimindeki hükmü."""
    a, b = g.al(yol_a, ad_a), g.al(yol_b, ad_b)
    if a is None or b is None:
        h = kk.Hukum(kk.HUKUMSUZ, "işlev simgesi yok")
        return {k: h for k in KURAL_BILESIMLERI}
    taban = kk.bayt_es(a, b)
    sonuc = {k: taban for k in KURAL_BILESIMLERI}
    if taban.hukum == kk.GECMEDI and taban.neden == "bayt farklı":
        a, b = g.al(yol_a, ad_a, True), g.al(yol_b, ad_b, True)
        for k, kural in KURAL_BILESIMLERI.items():
            if kural is not None:
                sonuc[k] = kk.komut_es(a, b, kural)
    return sonuc


class Sayac:
    """Bir küme × kural bileşimi için örnek ve işlev düzeyi sayım."""

    def __init__(self) -> None:
        self.ornek = collections.Counter()
        self.neden = collections.Counter()
        self.islev: dict[str, set[str]] = collections.defaultdict(set)   # işlev → görülen hükümler
        self.kural = collections.Counter()

    def ekle(self, islev: str, h: kk.Hukum) -> None:
        self.ornek[h.hukum] += 1
        if h.hukum != kk.GECTI:
            self.neden[f"{h.hukum}: {h.neden.split(' (+')[0]}"] += 1
        for k in h.kural:
            self.kural[k] += 1
        self.islev[islev].add(h.hukum)

    def ozet(self) -> dict:
        n = sum(self.ornek.values())
        ni = len(self.islev)
        return {
            "ornek": {"toplam": n, **{k: self.ornek.get(k, 0) for k in (kk.GECTI, kk.GECMEDI, kk.HUKUMSUZ)}},
            "gecti_orani": oran(self.ornek.get(kk.GECTI, 0), n),
            "islev": {"toplam": ni,
                      "hepsi_gecti": sum(1 for v in self.islev.values() if v == {kk.GECTI}),
                      "en_az_biri_gecti": sum(1 for v in self.islev.values() if kk.GECTI in v),
                      "hukumsuz_goren": sum(1 for v in self.islev.values() if kk.HUKUMSUZ in v)},
            "neden": dict(self.neden.most_common(12)),
            "kural_devrede": dict(self.kural),
        }


def cift(a: argparse.Namespace) -> None:
    t0 = time.time()
    toplam: dict[str, dict[str, Sayac]] = collections.defaultdict(lambda: collections.defaultdict(Sayac))
    program_ozeti: dict[str, dict] = {}
    kabul_listesi: list[dict] = []
    n1_islec: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for kume_yolu in a.kume:
        kume_yolu = Path(kume_yolu)
        kume = json.loads(kume_yolu.read_text(encoding="utf-8"))
        dizin = kume_yolu.parent
        program = kume["program"]
        g = Goruntuler()
        yerel: dict[str, dict[str, Sayac]] = collections.defaultdict(lambda: collections.defaultdict(Sayac))
        gcc_yok = set(kume.get("gcc_derlenmeyen", []))
        gcc_var = kume["derleyici"].get("gcc") is not None

        def nesne(derleme: str, profil: str, dosya: str) -> Path:
            return dizin / "nesne" / derleme / profil.lstrip("-") / (dosya.replace("/", "__") + ".o")

        def kaydet(kume_adi: str, islev_kimligi: str, h: dict[str, kk.Hukum]) -> None:
            for k, hukum in h.items():
                yerel[kume_adi][k].ekle(islev_kimligi, hukum)
                toplam[kume_adi][k].ekle(f"{program}:{islev_kimligi}", hukum)

        for e in kume["secilen"]:
            dosya, ad = e["dosya"], e["islev"]
            kimlik = f"{dosya}:{ad}"
            for i, p in enumerate(DERLEME_PROFILLERI):
                kaydet("P(c)", kimlik, hukumler(g, nesne("A", p, dosya), ad, nesne("B", p, dosya), ad))
                for q in DERLEME_PROFILLERI[i + 1:]:
                    kaydet("P(a)", kimlik, hukumler(g, nesne("A", p, dosya), ad, nesne("A", q, dosya), ad))
                if gcc_var and dosya not in gcc_yok:
                    for q in DERLEME_PROFILLERI:
                        h = hukumler(g, nesne("A", p, dosya), ad, nesne("G", q, dosya), ad)
                        kaydet("P(b)", kimlik, h)
                        if p == q:
                            kaydet("P(b) aynı düzey", kimlik, h)
        # N1: özgün (A/p) ↔ mutant (q); mutant, 25 hücrenin herhangi birinde geçerse KABUL sayılır
        for m in kume["n1"]:
            dosya, ad = m["dosya"], m["islev"]
            hucre: dict[str, list[kk.Hukum]] = collections.defaultdict(list)
            for p in DERLEME_PROFILLERI:
                for q in DERLEME_PROFILLERI:
                    h = hukumler(g, nesne("A", p, dosya), ad,
                                 dizin / "mut" / m["kimlik"] / (q.lstrip("-") + ".o"), ad)
                    for k, hukum in h.items():
                        hucre[k].append(hukum)
            for k, liste in hucre.items():
                if any(h.gecti for h in liste):
                    ozet = next(h for h in liste if h.gecti)
                    kabul_listesi.append({"kume": "N1", "program": program, "kural": k, **{
                        x: m[x] for x in ("kimlik", "dosya", "islev", "islec", "satir", "sutun", "eski", "yeni")}})
                elif any(h.hukum == kk.HUKUMSUZ for h in liste):
                    ozet = next(h for h in liste if h.hukum == kk.HUKUMSUZ)
                else:
                    ozet = liste[0]
                yerel["N1"][k].ekle(f"{dosya}:{ad}", ozet)
                toplam["N1"][k].ekle(f"{program}:{dosya}:{ad}", ozet)
                n1_islec[m["islec"]][f"{k}:{ozet.hukum}"] += 1
        for c in kume["n2"]:
            hucre = collections.defaultdict(list)
            for p in DERLEME_PROFILLERI:
                for q in DERLEME_PROFILLERI:
                    h = hukumler(g, nesne("A", p, c["dosya"]), c["islev"], nesne("A", q, c["es_dosya"]), c["es_islev"])
                    for k, hukum in h.items():
                        hucre[k].append(hukum)
            for k, liste in hucre.items():
                if any(h.gecti for h in liste):
                    ozet = next(h for h in liste if h.gecti)
                    kabul_listesi.append({"kume": "N2", "program": program, "kural": k, **c})
                elif any(h.hukum == kk.HUKUMSUZ for h in liste):
                    ozet = next(h for h in liste if h.hukum == kk.HUKUMSUZ)
                else:
                    ozet = liste[0]
                kimlik = f'{c["dosya"]}:{c["islev"]}'
                yerel["N2"][k].ekle(kimlik, ozet)
                toplam["N2"][k].ekle(f"{program}:{kimlik}", ozet)
        program_ozeti[program] = {
            "rol": kume["rol"], "kume_sha256": __import__("hashlib").sha256(kume_yolu.read_bytes()).hexdigest(),
            "secilen_islev": len(kume["secilen"]), "n1_mutant": len(kume["n1"]), "n2_cift": len(kume["n2"]),
            "islec_sayimi": kume["islec_sayimi"], "n2_sayim": kume["n2_sayim"],
            "kumeler": {ad: {k: s.ozet() for k, s in kurallar.items()} for ad, kurallar in yerel.items()},
        }
        g.bosalt()
    sonuc = {
        "kumeler": [str(k) for k in a.kume], "profiller": list(DERLEME_PROFILLERI),
        "kural_bilesimleri": {k: list(v) if v else [] for k, v in KURAL_BILESIMLERI.items()},
        "toplam": {ad: {k: s.ozet() for k, s in kurallar.items()} for ad, kurallar in toplam.items()},
        "program": program_ozeti,
        "n1_islec": {i: dict(c) for i, c in n1_islec.items()},
        "kabul_edilen": kabul_listesi,
        "sure_sn": round(time.time() - t0, 1),
    }
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    for ad, kurallar in sonuc["toplam"].items():
        for k, o in kurallar.items():
            print(f"{ad:16s} {k:14s} örnek {o['ornek']}  işlev {o['islev']}  devrede {o['kural_devrede']}")
    print(f"kabul edilen N1 / N2 kaydı: {len(kabul_listesi)}; süre {sonuc['sure_sn']} sn; çıktı {a.cikti}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    c = alt.add_parser("cift")
    c.add_argument("--kume", action="append", required=True)
    c.add_argument("--cikti", required=True)
    c.set_defaults(islem=cift)
    a = ap.parse_args()
    a.islem(a)


if __name__ == "__main__":
    main()
