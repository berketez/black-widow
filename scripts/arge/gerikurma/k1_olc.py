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
import concurrent.futures
import hashlib
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from karadul.reconstruction.gerikurma import karsilastir_komut as kk  # noqa: E402
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)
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
                # yalnız işlevin adres aralığı çözülür (büyük nesne dosyalarında süre)
                sinir = self._nesne[y].islev_sinirlari().get(islev)
                komutlar = kk.objdump_coz(yol, self._nesne[y], sinir[1:] if sinir else None)
            self._goruntu[anahtar] = self._nesne[y].islev(islev, komutlar)
        return self._goruntu[anahtar]

    def unut(self, dizin: Path) -> None:
        """Bir dizinin (mutantın) nesnelerini önbellekten çıkarır."""
        onek = str(dizin)
        for y in [y for y in self._nesne if y.startswith(onek)]:
            del self._nesne[y]
        for anahtar in [a for a in self._goruntu if a[0].startswith(onek)]:
            del self._goruntu[anahtar]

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
        if kk.cagri_iceriyor(a) or kk.cagri_iceriyor(b):
            # K4 / K5 çağrı içeren işlevde uygulanmaz: komut metnini çözmeye gerek yok
            h = kk.Hukum(kk.GECMEDI, "bayt farklı; çağrı içeren işlevde yazmaç kuralı uygulanmaz")
            return {k: (taban if kural is None else h) for k, kural in KURAL_BILESIMLERI.items()}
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
            g.unut(dizin / "mut" / m["kimlik"])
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


# ---------------------------------------------------------------- A kümesi (gerçek aday)
_ISLEV_BASLIGI = re.compile(
    r"^// Function:\s*(\S+)\s*\n// Address:\s*([0-9a-fA-F]+)\s*\n// Size:\s*(\d+) bytes", re.M)
ELF_EK_BAYRAKLARI = ("-ffreestanding", "-mbranch-protection=standard")


def _kova(komut: int) -> str:
    return "≤8" if komut <= 8 else ("9–32" if komut <= 32 else ">32")


def _betik_yukle(ad: str):
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gkd_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def aday_koku(etiket: str, dizin: Path, cikti: Path, O, CK) -> dict:
    """Bir S8 çıktısı: birimleri GK-C önsözüyle beş düzeyde derle, her işlevi özgün ikiliyle karşılaştır."""
    t0 = time.time()
    proje, statik = O.proje_bul(dizin)
    birimler = O.birimleri_oku(proje)
    onsozler = O.onsozleri_uret(birimler, O.evren_yukle(proje, statik, birimler))
    ham = [p for p in (statik.parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
    if len(ham) != 1:
        raise SystemExit(f"tek özgün ikili beklenirdi: {statik.parent / 'raw'}")
    ozgun = kk.Nesne.oku(ham[0])
    macho = ozgun.bicim == "macho"
    uclu = "arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"
    onek = "_" if macho else ""
    ek = [] if macho else list(ELF_EK_BAYRAKLARI)
    kok = cikti / etiket.replace("/", "__")
    (kok / "onsoz").mkdir(parents=True, exist_ok=True)
    gk0 = kok / "gk0_onsoz.h"
    gk0.write_text(O.D.ONSOZ_METNI, encoding="utf-8")
    basliklar = {k: [(m.group(1), int(m.group(2), 16), int(m.group(3))) for m in _ISLEV_BASLIGI.finditer(v)]
                 for k, v in birimler.items()}
    ad_adresi: dict[str, int] = {}
    cakisan: set[str] = set()
    for liste in basliklar.values():
        for ad, adres, _ in liste:
            if ad_adresi.setdefault(ad, adres) != adres:
                cakisan.add(ad)
    for ad in cakisan:
        del ad_adresi[ad]
    cozucu = kk.BagliCozucu(ozgun, ad_adresi, simge_oneki=onek)
    ozgun_komut = kk.objdump_coz(ham[0], ozgun)

    def tek(anahtar: str) -> list[dict]:
        o = onsozler[anahtar]
        ad = hashlib.sha1(anahtar.encode()).hexdigest()[:20]
        onsoz = kok / "onsoz" / f"{ad}.h"
        onsoz.write_text(o.metin, encoding="utf-8")
        nesneler: dict[str, Path] = {}
        for p in DERLEME_PROFILLERI:
            hedef = kok / "obj" / p.lstrip("-") / f"{ad}.o"
            hedef.parent.mkdir(parents=True, exist_ok=True)
            komut = [*CK.korumali(CK.KOK), CK.CLANG, "-c", DIL_BAYRAGI, f"--target={uclu}", p,
                     *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI, *ek, f"-I{proje / 'include'}", f"-D{O.D.TYPES_H_KORUMASI}",
                     "-include", str(gk0), "-include", str(onsoz), "-o", str(hedef), str(proje / anahtar)]
            s = subprocess.run(komut, cwd=str(kok), stdin=subprocess.DEVNULL, capture_output=True, check=False,
                               env=dict(os.environ, TMPDIR=str(CK.KOK / "tmp"), LC_ALL="C"))
            if s.returncode != 0 or not hedef.is_file():
                break
            nesneler[p] = hedef
        derlendi = len(nesneler) == len(DERLEME_PROFILLERI)
        kayitlar = []
        okunan = {p: kk.Nesne.oku(y) for p, y in nesneler.items()} if derlendi else {}
        metin: dict[str, dict[int, str]] = {}
        for islev, adres, boyut in basliklar[anahtar]:
            kayit = {"cikti": etiket, "dosya": anahtar, "islev": islev, "adres": f"{adres:x}", "boyut": boyut,
                     "kova": _kova(boyut // 4), "derlenebilen": derlendi, "yapay_bildirim": bool(o.veri_kullanimi)}
            if derlendi:
                og = ozgun.bagli_goruntu(adres - cozucu.fark, boyut, ozgun_komut)
                hukum: dict[str, dict[str, kk.Hukum]] = {"bayt_eş": {}, "komut_eş": {}}
                got = False
                for p in DERLEME_PROFILLERI:
                    ag = okunan[p].islev(onek + islev)
                    if og is None or ag is None:
                        h = kk.Hukum(kk.HUKUMSUZ, "özgün baytlar okunamadı" if og is None else "aday simgesi yok")
                        hukum["bayt_eş"][p] = hukum["komut_eş"][p] = h
                        continue
                    got = got or any(r.tur in (kk.GOT_SAYFA21, kk.GOT_SAYFA_ICI12) for r in ag.basvurular)
                    hb = kk.bayt_es_bagli(ag, og, cozucu)
                    hk = hb
                    if hb.hukum == kk.GECMEDI and hb.neden == "bayt farklı" and not kk.cagri_iceriyor(ag):
                        if p not in metin:
                            metin[p] = kk.objdump_coz(nesneler[p], okunan[p])
                        hk = kk.komut_es_bagli(okunan[p].islev(onek + islev, metin[p]), og, cozucu)
                    hukum["bayt_eş"][p], hukum["komut_eş"][p] = hb, hk
                for tur, h in hukum.items():
                    gecen = [p for p in DERLEME_PROFILLERI if h[p].gecti]
                    if gecen:
                        sonuc, neden = kk.GECTI, ""
                    elif any(x.hukum == kk.HUKUMSUZ for x in h.values()):
                        sonuc = kk.HUKUMSUZ
                        neden = next(x.neden for x in h.values() if x.hukum == kk.HUKUMSUZ).split(" (+")[0]
                    else:
                        sonuc = kk.GECMEDI
                        neden = collections.Counter(x.neden.split(" (+")[0] for x in h.values()).most_common(1)[0][0]
                    kayit[tur] = {"hukum": sonuc, "neden": neden, "gecen_profil": gecen,
                                  "kural": sorted({k for x in h.values() for k in x.kural})}
                kayit["got_basvurusu"] = got
            kayitlar.append(kayit)
        return kayitlar

    kayitlar: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as havuz:
        for parca in havuz.map(tek, sorted(birimler)):
            kayitlar.extend(parca)
    (kok / "islevler.jsonl").write_text("".join(json.dumps(k, ensure_ascii=False) + "\n" for k in kayitlar),
                                        encoding="utf-8")
    return {"cikti": etiket, "bicim": ozgun.bicim, "uclu": uclu, "birim": len(birimler),
            "ozgun_sha256": hashlib.sha256(ham[0].read_bytes()).hexdigest(),
            "sure_sn": round(time.time() - t0, 1), **aday_ozeti(kayitlar)}


def aday_ozeti(kayitlar: list[dict]) -> dict:
    der = [k for k in kayitlar if k["derlenebilen"]]
    ozet: dict = {"islev": len(kayitlar), "derlenebilen": len(der),
                  "derlenebilen_yapay_bildirimli": sum(1 for k in der if k["yapay_bildirim"])}
    for tur in ("bayt_eş", "komut_eş"):
        say = collections.Counter(k[tur]["hukum"] for k in der)
        gecen = [k for k in der if k[tur]["hukum"] == kk.GECTI]
        ozet[tur] = {
            **{h: say.get(h, 0) for h in (kk.GECTI, kk.GECMEDI, kk.HUKUMSUZ)},
            "gecti_derlenebilene": oran(len(gecen), len(der)), "gecti_butun_islevlere": oran(len(gecen), len(kayitlar)),
            "gecti_yapay_bildirimli": sum(1 for k in gecen if k["yapay_bildirim"]),
            "gecti_yapay_bildirimsiz": sum(1 for k in gecen if not k["yapay_bildirim"]),
            "kova": {b: {"derlenebilen": sum(1 for k in der if k["kova"] == b),
                         "gecti": sum(1 for k in gecen if k["kova"] == b)} for b in ("≤8", "9–32", ">32")},
            "neden": dict(collections.Counter(f'{k[tur]["hukum"]}: {k[tur]["neden"]}' for k in der
                                              if k[tur]["hukum"] != kk.GECTI).most_common(12)),
            "gecen_profil": dict(collections.Counter(p for k in gecen for p in k[tur]["gecen_profil"])),
            "tek_profil_kumesi": dict(collections.Counter(
                "+".join(k[tur]["gecen_profil"]) for k in gecen).most_common(8)),
            "kural_devrede": dict(collections.Counter(x for k in gecen for x in k[tur]["kural"])),
        }
    gecmeyen = [k for k in der if k["komut_eş"]["hukum"] != kk.GECTI]
    ozet["gecmeyen"] = {
        "sayi": len(gecmeyen), "kova": dict(collections.Counter(k["kova"] for k in gecmeyen)),
        "bayt": sum(k["boyut"] for k in gecmeyen), "got_basvurulu": sum(1 for k in gecmeyen if k.get("got_basvurusu")),
    }
    ozet["derlenebilen_bayt"] = sum(k["boyut"] for k in der)
    ozet["gecen_bayt"] = sum(k["boyut"] for k in der if k["komut_eş"]["hukum"] == kk.GECTI)
    return ozet


def aday(a: argparse.Namespace) -> None:
    O = _betik_yukle("onsoz_olc")
    CK = _betik_yukle("cift_kumesi")
    cikti = Path(a.cikti)
    cikti.mkdir(parents=True, exist_ok=True)
    (CK.KOK / "tmp").mkdir(parents=True, exist_ok=True)
    ozetler = []
    for k in a.kok:
        etiket, _, yol = k.partition("=")
        ozetler.append(aday_koku(etiket, Path(yol), cikti, O, CK))
        o = ozetler[-1]
        print(f"{etiket:16s} işlev {o['islev']:5d} derlenebilen {o['derlenebilen']:4d} "
              f"bayt_eş {o['bayt_eş'][kk.GECTI]:4d} komut_eş {o['komut_eş'][kk.GECTI]:4d} "
              f"geçmedi {o['komut_eş'][kk.GECMEDI]:4d} hükümsüz {o['komut_eş'][kk.HUKUMSUZ]:4d}  {o['sure_sn']} sn",
              flush=True)
    hepsi = []
    for o in ozetler:
        yol = cikti / o["cikti"].replace("/", "__") / "islevler.jsonl"
        hepsi.append((o["cikti"], [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines()]))
    gruplar = {"mac": [k for e, ks in hepsi if e.startswith("mac/") for k in ks],
               "debian": [k for e, ks in hepsi if e.startswith("debian/") for k in ks]}
    sonuc = {"profiller": list(DERLEME_PROFILLERI), "td_bayraklari": list(kk.TANIMSIZ_DAVRANIS_BAYRAKLARI),
             "elf_ek_bayraklari": list(ELF_EK_BAYRAKLARI), "cikti": ozetler,
             "grup": {g: aday_ozeti(ks) for g, ks in gruplar.items() if ks},
             "uptime": subprocess.run(["/usr/bin/uptime"], capture_output=True, text=True).stdout.strip()}
    (cikti / "a_kumesi.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    for g, o in sonuc["grup"].items():
        print(g, json.dumps({k: o[k] for k in ("islev", "derlenebilen", "bayt_eş", "komut_eş", "gecmeyen")},
                            ensure_ascii=False))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    c = alt.add_parser("cift")
    c.add_argument("--kume", action="append", required=True)
    c.add_argument("--cikti", required=True)
    c.set_defaults(islem=cift)
    d = alt.add_parser("aday")
    d.add_argument("--kok", action="append", required=True, help="etiket=S8 çıktı dizini (ör. mac/tmux=…/mac/tmux)")
    d.add_argument("--cikti", required=True)
    d.set_defaults(islem=aday)
    a = ap.parse_args()
    a.islem(a)


if __name__ == "__main__":
    main()
