"""GK-E1 — K2 (öykünme) küçük sınaması (A-42): GK-D'nin küçük tree kümesinde dört sayı.

Küme: ``GKD/kucuk/tree/kume.json`` (salt okunur; nesneler aynı dizinde). Çiftler (ön kayıt
``GK-E1_on_kayit.md`` §3):
  P(c)  A/p ↔ B/p          (aynı derleme; fark 0 olmalı)
  P(a)  A/p ↔ A/q          (aynı derleyici, ayrı düzey; gerçekte eşdeğer)
  P(b)  A/p ↔ G/p          (clang ↔ gcc, aynı düzey; gerçekte eşdeğer)
  N1    A/p ↔ mut/<kimlik>/p (tek noktadan bozulmuş)

Hiçbir şey çalıştırılmaz ve hiçbir süreç başlatılmaz: nesneler okunur, işlevler Ghidra'nın
P-code yorumlayıcısında yürütülür (``karadul.reconstruction.gerikurma.oykun``). Ghidra
kuyruğundan koşulur: ``~/karadul_olcum/ghidra_kuyruk.sh GKE1 <etiket> python …``.

Kullanım (worktree kökünden):
  python scripts/arge/gerikurma/k2_kucuk_olc.py --kume <kume.json> --islev 10 --cikti <json> [--kurallar kapali]

GK-E3: ``--kurallar kapali`` dönmez çağrı ve bellek tuzağı kurallarını kapatır (önce → sonra kıyası;
kıyas ``k2_aday_olc.py kiyas`` ile).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from karadul.reconstruction.gerikurma import karsilastir_komut as kk  # noqa: E402
from karadul.reconstruction.gerikurma import oykun as O  # noqa: E402
from karadul.reconstruction.gerikurma import yerlestir as Y  # noqa: E402

PC_PROFILLERI = ("-O0", "-O1", "-O2", "-Os", "-O3")
PA_CIFTLERI = (("-O0", "-O1"), ("-O1", "-O2"), ("-O2", "-Os"), ("-O2", "-O3"))
PB_PROFILLERI = ("-O1", "-O2")
N1_PROFILLERI = ("-O1", "-O2")
SONUCLAR = (O.FARK_VAR, O.FARK_VAR_ARAYUZ, O.FARK_YOK, O.FARK_YOK_TUZAK, O.HUKUMSUZ)
KUTUPHANE_ONEKI = "kitaplık / dış çağrı farkı"


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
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


def nesne_yolu(dizin: Path, derleme: str, profil: str, dosya: str) -> Path:
    return dizin / "nesne" / derleme / profil.lstrip("-") / (dosya.replace("/", "__") + ".o")


def _durgun_islevler(n: kk.Nesne) -> set[str]:
    return {s.ad for s in n.simgeler if s.islev and not s.genel}


def neden_sinifi(h: O.CiftHukmu, imza: str, durgun: set[str]) -> list[str]:
    """Gerçekte eşdeğer çiftin reddinin (yanlış ret) sınıfı; ``fark_var_arayuz``'da her kayıt ayrı."""
    if h.hukum == O.FARK_VAR:
        kayitlar = [(h.kanal, h.ayrinti)]
    elif h.hukum == O.FARK_VAR_ARAYUZ:
        kayitlar = [(k, a) for _, k, a in h.arayuz]
    else:
        return []
    siniflar = []
    for kanal, ayr in kayitlar:
        if kanal == "a":
            adlar = [p.split(":", 1)[1] for p in ayr.replace(" ↔ ", "|").replace("; fazla: ", "|").split("|")
                     if ":" in p and p.split(":", 1)[0] in ("çağrı", "kuyruk")]
            if "tuzak" in ayr:
                siniflar.append("a: tuzak farkı")
            elif any(a in durgun for a in adlar):
                siniflar.append("a: satır içine alma (birim içi işlev)")
            elif "kuyruk" in ayr and "çağrı" in ayr:
                siniflar.append("a: kuyruk çağrısı ↔ çağrı")
            elif adlar:
                siniflar.append("a: " + KUTUPHANE_ONEKI)
            else:
                siniflar.append("a: olay dizisi farkı")
        elif kanal == "c":
            siniflar.append("c: çerçeve dışı yazma farkı")
        elif kanal == "e":
            siniflar.append("e: korunan yazmaç farkı (" + ayr + ")")
        elif kanal == "d":
            alan = set(ayr.split(","))
            if imza.startswith("void"):
                siniflar.append("d: void dönüş (x0 / v0 çöp)")
            elif alan <= {"x0"}:
                siniflar.append("d: x0 üst 32 bit")
            elif alan <= {"x1", "x1_32"}:
                siniflar.append("d: x1 (dönüş yazmacı değil)")
            elif alan <= {"v0", "v0_64", "v0_32"}:
                siniflar.append("d: v0 (kayan dönüş değil)")
            elif "x0_32" in alan:
                siniflar.append("d: dönüş değeri farkı (x0 alt 32 bit)")
            else:
                siniflar.append("d: diğer (" + ayr + ")")
        elif kanal == "b":
            yazmac = ayr.split(":", 1)[1].split(",") if ":" in ayr else []
            if all(r.startswith("d") for r in yazmac):
                siniflar.append("b: kullanılmayan kayan argüman yazmacı (d0–d7)")
            else:
                siniflar.append("b: argüman yazmacı (x)")
    return siniflar


class Sayim:
    def __init__(self) -> None:
        self.hukum = collections.Counter()
        self.neden = collections.Counter()
        self.kanal = collections.Counter()
        self.sinif = collections.Counter()
        self.sinif_cift = collections.Counter()
        self.sure: list[float] = []

    def ekle(self, h: O.CiftHukmu, siniflar: list[str]) -> None:
        self.hukum[h.hukum] += 1
        self.sure.append(h.sure_sn)
        if h.hukum == O.HUKUMSUZ:
            self.neden[h.neden.split(":")[0] if h.neden.startswith("yerleştirme") else h.neden] += 1
        if h.hukum in (O.FARK_VAR, O.FARK_VAR_ARAYUZ):
            self.kanal[f"{h.hukum}:{h.kanal}"] += 1
        for s in siniflar:
            self.sinif[s] += 1
        for s in set(siniflar):
            self.sinif_cift[s] += 1

    def ozet(self) -> dict:
        n = sum(self.hukum.values())
        return {
            "cift": n, **{k: self.hukum.get(k, 0) for k in SONUCLAR},
            "oran": {k: oran(self.hukum.get(k, 0), n) for k in SONUCLAR},
            "hukumsuz_neden": dict(self.neden.most_common()),
            "kanal": dict(self.kanal.most_common()),
            "yanlis_ret_sinifi_cift": dict(self.sinif_cift.most_common()),
            "yanlis_ret_sinifi_kayit": dict(self.sinif.most_common()),
        }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kume", required=True)
    ap.add_argument("--islev", type=int, default=100, help="küme sırasıyla ilk k seçilen işlev")
    ap.add_argument("--cikti", required=True)
    ap.add_argument("--kurallar", choices=("acik", "kapali"), default="acik", help="GK-E3 kuralları")
    ap.add_argument("--uretec", choices=tuple(O.URETEC_ADIMLARI), default="kapi",
                    help="GK-E4a üreteci ve kapsam kapısı (once = GK-E3 motoru)")
    a = ap.parse_args()
    O.DONMEZ_CAGRI_KURALI = O.BELLEK_TUZAGI_KURALI = a.kurallar == "acik"
    O.uretec_ayarla(a.uretec)
    t0 = time.time()
    kume_yolu = Path(a.kume)
    kume = json.loads(kume_yolu.read_text(encoding="utf-8"))
    dizin = kume_yolu.parent
    secilen = kume["secilen"][:a.islev]
    imza = {(e["dosya"], e["islev"]): e.get("imza", "") for e in kume["secilen"]}
    secili = {(e["dosya"], e["islev"]) for e in secilen}
    mutantlar = [m for m in kume["n1"] if (m["dosya"], m["islev"]) in secili]
    oyk = O.Oykunucu()
    nesneler: dict[str, kk.Nesne | None] = {}

    def nesne(yol: Path) -> kk.Nesne | None:
        y = str(yol)
        if y not in nesneler:
            nesneler[y] = kk.Nesne.oku(yol) if yol.is_file() else None
        return nesneler[y]

    sayim: dict[str, Sayim] = collections.defaultdict(Sayim)
    kayitlar: list[dict] = []
    disarida_islev: dict[str, set[str]] = collections.defaultdict(set)
    n1_islec: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    n1_mutant: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)

    def cift(kume_adi: str, ya: Path, yb: Path, dosya: str, ad: str, ek: dict) -> O.CiftHukmu:
        na, nb = nesne(ya), nesne(yb)
        if na is None or nb is None:
            h = O.CiftHukmu(O.HUKUMSUZ, "nesne dosyası yok")
        else:
            h = O.nesne_cifti(oyk, na, ad, nb, ad)
        siniflar = neden_sinifi(h, imza.get((dosya, ad), ""), _durgun_islevler(na) | _durgun_islevler(nb)
                                if na and nb else set()) if kume_adi in ("P(a)", "P(b)", "P(c)") else []
        sayim[kume_adi].ekle(h, siniflar)
        for aile in h.disarida:
            disarida_islev[aile].add(f"{dosya}:{ad}")
        kayitlar.append({"kume": kume_adi, "dosya": dosya, "islev": ad, **ek, **h.sozluk(), "sinif": siniflar})
        return h

    for e in secilen:
        dosya, ad = e["dosya"], e["islev"]
        for p in PC_PROFILLERI:
            cift("P(c)", nesne_yolu(dizin, "A", p, dosya), nesne_yolu(dizin, "B", p, dosya), dosya, ad,
                 {"profil": p})
        for p, q in PA_CIFTLERI:
            cift("P(a)", nesne_yolu(dizin, "A", p, dosya), nesne_yolu(dizin, "A", q, dosya), dosya, ad,
                 {"profil": f"{p}↔{q}"})
        if dosya not in set(kume.get("gcc_derlenmeyen", [])):
            for p in PB_PROFILLERI:
                cift("P(b)", nesne_yolu(dizin, "A", p, dosya), nesne_yolu(dizin, "G", p, dosya), dosya, ad,
                     {"profil": f"{p} clang↔gcc"})
        print(f"{dosya}:{ad} bitti ({time.time() - t0:.0f} sn)", flush=True)
    for m in mutantlar:
        dosya, ad = m["dosya"], m["islev"]
        for p in N1_PROFILLERI:
            h = cift("N1", nesne_yolu(dizin, "A", p, dosya), dizin / "mut" / m["kimlik"] / (p.lstrip("-") + ".o"),
                     dosya, ad, {"profil": p, "mutant": m["kimlik"], "islec": m["islec"]})
            n1_islec[m["islec"]][h.hukum] += 1
            n1_mutant[m["kimlik"]][h.hukum] += 1
    # mutant düzeyi: en az bir hücrede fark_var → yakalandı; değilse arayüz; değilse fark_yok; değilse hükümsüz
    mutant_duzeyi = collections.Counter()
    mutant_islec = collections.defaultdict(collections.Counter)
    for m in mutantlar:
        c = n1_mutant[m["kimlik"]]
        d = next(k for k in SONUCLAR if c.get(k)) if c else O.HUKUMSUZ
        mutant_duzeyi[d] += 1
        mutant_islec[m["islec"]][d] += 1
    sureler = [k["sure_sn"] for k in kayitlar]
    imza_metni = json.dumps([(k["kume"], k["dosya"], k["islev"], k["profil"], k.get("mutant"), k["hukum"],
                              k["neden"], k["kanal"], k["girdi"], k["olay"], k["ayrinti"]) for k in kayitlar],
                            ensure_ascii=False)
    sonuc = {
        "kume": str(kume_yolu), "kume_sha256": hashlib.sha256(kume_yolu.read_bytes()).hexdigest(),
        "islev": len(secilen), "n1_mutant": len(mutantlar),
        "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI,
                     "SAYFA_BUTCESI": O.SAYFA_BUTCESI, "SURE_BUTCESI_SN": O.SURE_BUTCESI_SN,
                     "ORTUSME_ARALIGI": O.ORTUSME_ARALIGI, "KARISIM": O.KARISIM,
                     "DONMEZ_CAGRI_KURALI": O.DONMEZ_CAGRI_KURALI, "BELLEK_TUZAGI_KURALI": O.BELLEK_TUZAGI_KURALI},
        "ciftler": {"P(c)": PC_PROFILLERI, "P(a)": PA_CIFTLERI, "P(b)": PB_PROFILLERI, "N1": N1_PROFILLERI},
        "ozet": {k: s.ozet() for k, s in sayim.items()},
        "sure_cift_sn": {"ortanca": round(statistics.median(sureler), 3) if sureler else None,
                         "yuzde95": round(sorted(sureler)[int(0.95 * (len(sureler) - 1))], 3) if sureler else None,
                         "en_cok": round(max(sureler), 3) if sureler else None},
        "hukumsuz_toplam": oran(sum(1 for k in kayitlar if k["hukum"] == O.HUKUMSUZ), len(kayitlar)),
        "disarida_islev": {k: len(v) for k, v in sorted(disarida_islev.items(), key=lambda x: -len(x[1]))},
        "disarida_islev_toplam": len(set().union(*disarida_islev.values())) if disarida_islev else 0,
        "n1_islec_cift": {k: dict(v) for k, v in n1_islec.items()},
        "n1_mutant_duzeyi": dict(mutant_duzeyi),
        "n1_islec_mutant": {k: dict(v) for k, v in mutant_islec.items()},
        "hukum_imzasi_sha256": hashlib.sha256(imza_metni.encode()).hexdigest(),
        "kayitlar": kayitlar,
        "sure_sn": round(time.time() - t0, 1),
    }
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    for k, s in sonuc["ozet"].items():
        print(k, {x: s[x] for x in ("cift", *SONUCLAR)}, "hükümsüz:", s["hukumsuz_neden"])
    print("süre / çift:", sonuc["sure_cift_sn"], "imza:", sonuc["hukum_imzasi_sha256"][:16],
          "toplam", sonuc["sure_sn"], "sn")


if __name__ == "__main__":
    main()
