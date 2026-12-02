"""OP-1: S8 çıktısındaki ``OPAQUE_PRED`` yorumlarını say, örnekle, yeniden üret.

Alt komutlar:

``say``      S8 kökündeki 8 çıktıda iki yorum türünü (``always-true … simplified``,
             ``always-false … DEAD CODE``) kalıp adına göre sayar: hem son çıktıda
             (``out/src``) hem kuralın yazdığı adımda (``deobfuscated/decompiled``).
             ``--orneklem N`` ile kalıp başına en çok N kayıt tohumlu seçilir; her
             kayıt için eski kalıbın eşleştiği metin ve çevresindeki karakter yazılır
             (elle sınıflama için).

``yeniden``  ``BinaryDeobfuscator.deobfuscate`` adımını S8 tabanının o adımdan ÖNCEKİ
             girdisi (``static/ghidra_output/decompiled``) üstünde bu ağacın koduyla
             yeniden koşar ve S8'in o adımdaki çıktısıyla karşılaştırır: yorumlar
             soyulunca bayt eşit mi, yorum sayısı kalıp kalıp ne. ``--eski-kaynak``
             verilirse dedektör o dosyadaki sınıfla değiştirilir (A/A: S8 çıktısını
             bayt bayt yeniden üretmeli).

``son_cikti`` İki tam ürün koşusunun ``out/src`` ağaçlarını yorumlar soyularak
             karşılaştırır.

Hiçbir hedef ikili çalıştırılmaz; girdi kökü salt okunur.
"""

from __future__ import annotations

import argparse
import collections
import difflib
import hashlib
import importlib.util
import json
import random
import re
import sys
import time
from pathlib import Path

def _s8_anahtarlari() -> tuple[str, ...]:
    """S8 alt kümesinin tek tanımı ``scripts/arge/hiz/s8_esitlik.py``'de."""
    yol = Path(__file__).resolve().parents[1] / "arge" / "hiz" / "s8_esitlik.py"
    spec = importlib.util.spec_from_file_location("_op1_s8_esitlik", str(yol))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return tuple(mod.S8_ANAHTARLARI)


ANAHTARLAR = _s8_anahtarlari()

YORUM = re.compile(
    r"  /\* OPAQUE_PRED: always-(?P<tur>true|false) \((?P<kalip>\w+)\) — "
    r"(?:simplified|DEAD CODE) \*/"
)
KOSUL = re.compile(r"\b(?:if|while)\s*\((.+?)\)\s*\{")


def _ws_dizini(kok: Path, anahtar: str) -> Path:
    adaylar = sorted((kok / anahtar / "ws" / "workspaces").glob("*/*"))
    adaylar = [a for a in adaylar if (a / "deobfuscated" / "decompiled").is_dir()]
    if len(adaylar) != 1:
        raise SystemExit("%s: çalışma alanı tekil değil (%d)" % (anahtar, len(adaylar)))
    return adaylar[0]


def _say_metin(metin: str, sayac: collections.Counter) -> None:
    for m in YORUM.finditer(metin):
        sayac[(m.group("tur"), m.group("kalip"))] += 1


def _sayac_json(sayac: collections.Counter) -> dict:
    out: dict = {"always-true": {}, "always-false": {}}
    for (tur, kalip), n in sorted(sayac.items()):
        out["always-" + tur][kalip] = n
    out["toplam"] = {k: sum(v.values()) for k, v in list(out.items())}
    return out


def _eski_desenler(eski_kaynak: Path | None):
    """Eski kalıpları (sınıflama için) yükle: verilen dosyadan ya da ``git show``."""
    if eski_kaynak is None:
        return None
    cls = _sinif_yukle(eski_kaynak)
    d = {}
    for p, ad in cls.ALWAYS_TRUE_PATTERNS + cls.ALWAYS_FALSE_PATTERNS:
        d[ad] = p
    return d


def _sinif_yukle(kaynak: Path):
    spec = importlib.util.spec_from_file_location("_op1_eski_opak", str(kaynak))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["_op1_eski_opak"] = mod
    spec.loader.exec_module(mod)
    return mod.OpaquePredicateDetector


def _ozellik(desen, kosul: str) -> dict:
    """Eski desenin koşulda eşleştiği yer ve çevresi (elle sınıflama yardımı)."""
    m = desen.search(kosul) if desen is not None else None
    if m is None:
        return {"eslesme": None}
    sol = kosul[m.start() - 1] if m.start() > 0 else ""
    sag = kosul[m.end()] if m.end() < len(kosul) else ""
    # Sol tarafın tam belirteci (tanımlayıcı ortasında mı?)
    j = m.start()
    while j > 0 and (kosul[j - 1].isalnum() or kosul[j - 1] == "_"):
        j -= 1
    return {
        "eslesme": m.group(0), "sol_karakter": sol, "sag_karakter": sag,
        "sol_tam_belirtec": kosul[j:m.end()] if j < m.start() else None,
        "butun_kosul": m.group(0).strip() == kosul.strip(),
    }


def komut_say(arg) -> int:
    kok = Path(arg.kok).expanduser()
    eski = _eski_desenler(Path(arg.eski_kaynak)) if arg.eski_kaynak else None
    sonuc: dict = {"kok": str(kok), "anahtarlar": {}, "uretim": time.strftime("%Y-%m-%dT%H:%M:%S")}
    out_top: collections.Counter = collections.Counter()
    adim_top: collections.Counter = collections.Counter()
    kayitlar: list[dict] = []
    for anahtar in ANAHTARLAR:
        ws = _ws_dizini(kok, anahtar)
        out_say: collections.Counter = collections.Counter()
        satir_sayisi = 0
        for f in sorted((kok / anahtar / "out" / "src").rglob("*")):
            if f.is_file() and f.suffix in (".c", ".h"):
                metin = f.read_text(errors="replace")
                _say_metin(metin, out_say)
        adim_say: collections.Counter = collections.Counter()
        dosyalar = set()
        for f in sorted((ws / "deobfuscated" / "decompiled").glob("*.c")):
            metin = f.read_text(errors="replace")
            for no, satir in enumerate(metin.split("\n"), 1):
                ms = list(YORUM.finditer(satir))
                if not ms:
                    continue
                satir_sayisi += 1
                dosyalar.add(f.name)
                yalin = YORUM.sub("", satir)
                km = KOSUL.search(yalin)
                kosul = km.group(1) if km else None
                for m in ms:
                    adim_say[(m.group("tur"), m.group("kalip"))] += 1
                    kayit = {
                        "anahtar": anahtar, "dosya": f.name, "satir": no,
                        "tur": m.group("tur"), "kalip": m.group("kalip"),
                        "kosul": kosul,
                    }
                    if eski is not None and kosul is not None:
                        kayit.update(_ozellik(eski.get(m.group("kalip")), kosul))
                    kayitlar.append(kayit)
        out_top.update(out_say)
        adim_top.update(adim_say)
        sonuc["anahtarlar"][anahtar] = {
            "out_src": _sayac_json(out_say), "adim": _sayac_json(adim_say),
            "yorumlu_satir": satir_sayisi, "yorumlu_dosya": len(dosyalar),
        }
    sonuc["toplam_out_src"] = _sayac_json(out_top)
    sonuc["toplam_adim"] = _sayac_json(adim_top)
    if arg.orneklem:
        rng = random.Random(arg.tohum)
        gruplar: dict = collections.defaultdict(list)
        for k in kayitlar:
            gruplar["%s/%s" % (k["tur"], k["kalip"])].append(k)
        sonuc["orneklem"] = {
            g: (rng.sample(v, arg.orneklem) if len(v) > arg.orneklem else list(v))
            for g, v in sorted(gruplar.items())
        }
        sonuc["tohum"] = arg.tohum
        if eski is not None:
            # Eski desenin konum özeti (bütün kayıtlar üstünde; elle değil, yardım).
            ozet: dict = {}
            for g, v in sorted(gruplar.items()):
                c: collections.Counter = collections.Counter()
                for k in v:
                    if k.get("eslesme") is None:
                        c["eslesmiyor"] += 1
                    elif k["sol_karakter"] and (k["sol_karakter"].isalnum() or k["sol_karakter"] == "_"):
                        c["tanimlayici_ortasi"] += 1
                    elif k["butun_kosul"]:
                        c["butun_kosul"] += 1
                    else:
                        c["alt_ifade"] += 1
                ozet[g] = dict(c)
            sonuc["konum_ozeti"] = ozet
    Path(arg.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"toplam_out_src": sonuc["toplam_out_src"],
                      "toplam_adim": sonuc["toplam_adim"],
                      "konum_ozeti": sonuc.get("konum_ozeti")}, ensure_ascii=False, indent=1))
    return 0


class _SahteCalismaAlani:
    """``deobfuscate``'in istediği tek yöntem: ``get_stage_dir``."""

    def __init__(self, static_dir: Path, kok: Path):
        self._static = static_dir
        self._kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        if ad == "static":
            return self._static
        d = self._kok / ad
        d.mkdir(parents=True, exist_ok=True)
        return d


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def komut_yeniden(arg) -> int:
    from karadul.config import Config
    from karadul.deobfuscators.binary_deobfuscator import BinaryDeobfuscator

    kok = Path(arg.kok).expanduser()
    hedef = Path(arg.hedef).expanduser()
    hedef.mkdir(parents=True, exist_ok=True)
    eski_cls = _sinif_yukle(Path(arg.eski_kaynak)) if arg.eski_kaynak else None
    sonuc: dict = {"kok": str(kok), "hedef": str(hedef), "eski_kaynak": arg.eski_kaynak,
                   "anahtarlar": {}, "uretim": time.strftime("%Y-%m-%dT%H:%M:%S")}
    top: collections.Counter = collections.Counter()
    aday_top: collections.Counter = collections.Counter()
    t0 = time.time()
    for anahtar in ANAHTARLAR:
        ws = _ws_dizini(kok, anahtar)
        # Statik dizinin yalnız iki girdisi bağlanır (meta JSON'lar kopyalanmasın).
        stub_static = hedef / anahtar / "static"
        stub_static.mkdir(parents=True, exist_ok=True)
        for ad in ("ghidra_output", "ghidra_status.json"):
            kaynak = ws / "static" / ad
            bag = stub_static / ad
            if kaynak.exists() and not bag.exists():
                bag.symlink_to(kaynak)
        cal = _SahteCalismaAlani(stub_static, hedef / anahtar)
        deobf = BinaryDeobfuscator(Config())
        if eski_cls is not None:
            deobf._opaque_detector = eski_cls()
        sonuc_d = deobf.deobfuscate(cal)
        yeni_dir = hedef / anahtar / "deobfuscated" / "decompiled"
        s8_dir = ws / "deobfuscated" / "decompiled"
        s8_dosyalar = sorted(p.name for p in s8_dir.glob("*.c"))
        yeni_dosyalar = sorted(p.name for p in yeni_dir.glob("*.c"))
        ham_esit = soyulmus_esit = 0
        farkli_ham: list[str] = []
        farkli_soyulmus: list[str] = []
        say: collections.Counter = collections.Counter()
        aday: collections.Counter = collections.Counter()
        aday_ornek: list[dict] = []
        for ad in s8_dosyalar:
            a = (s8_dir / ad).read_bytes()
            yf = yeni_dir / ad
            if not yf.is_file():
                farkli_ham.append(ad)
                farkli_soyulmus.append(ad)
                continue
            b = yf.read_bytes()
            _say_metin(b.decode("utf-8", errors="replace"), say)
            # Aday sayacı (yorum yazmayan; yalnız onarımlı dedektörde var).
            dr = deobf._opaque_detector.detect_in_code(
                YORUM.sub("", b.decode("utf-8", errors="replace")))
            for c in getattr(dr, "candidates", []):
                aday[(c.pattern_name, c.reason)] += 1
                if len(aday_ornek) < 50:
                    aday_ornek.append({"dosya": ad, "satir": c.line_number,
                                       "kalip": c.pattern_name, "neden": c.reason,
                                       "kosul": c.expression})
            if a == b:
                ham_esit += 1
            else:
                farkli_ham.append(ad)
            sa = YORUM.sub("", a.decode("utf-8", errors="surrogateescape"))
            sb = YORUM.sub("", b.decode("utf-8", errors="surrogateescape"))
            if sa == sb:
                soyulmus_esit += 1
            else:
                farkli_soyulmus.append(ad)
        top.update(say)
        aday_top.update(aday)
        sonuc["anahtarlar"][anahtar] = {
            "s8_dosya": len(s8_dosyalar), "yeni_dosya": len(yeni_dosyalar),
            "ham_esit": ham_esit, "soyulmus_esit": soyulmus_esit,
            "farkli_ham_ilk10": farkli_ham[:10], "farkli_ham_sayisi": len(farkli_ham),
            "farkli_soyulmus": farkli_soyulmus[:20],
            "farkli_soyulmus_sayisi": len(farkli_soyulmus),
            "yorum": _sayac_json(say),
            "aday": {"%s/%s" % k: n for k, n in sorted(aday.items())},
            "aday_ornek": aday_ornek,
            "adim_basarili": sonuc_d.success,
            "opaque_predicates_found": sonuc_d.stats.get("opaque_predicates_found"),
            "adim_hatalari": sonuc_d.errors[:5],
        }
        print("%-24s dosya %d/%d ham_eşit %d soyulmuş_eşit %d yorum %s" % (
            anahtar, len(yeni_dosyalar), len(s8_dosyalar), ham_esit, soyulmus_esit,
            json.dumps(_sayac_json(say)["toplam"])), flush=True)
    sonuc["toplam_yorum"] = _sayac_json(top)
    sonuc["toplam_aday"] = {"%s/%s" % k: n for k, n in sorted(aday_top.items())}
    sonuc["sure_sn"] = round(time.time() - t0, 1)
    sonuc["sekiz_soyulmus_esit"] = sum(
        1 for v in sonuc["anahtarlar"].values()
        if v["farkli_soyulmus_sayisi"] == 0 and v["s8_dosya"] == v["yeni_dosya"])
    Path(arg.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"toplam_yorum": sonuc["toplam_yorum"],
                      "toplam_aday": sonuc["toplam_aday"],
                      "sekiz_soyulmus_esit": sonuc["sekiz_soyulmus_esit"],
                      "sure_sn": sonuc["sure_sn"]}, ensure_ascii=False))
    return 0


def komut_son_cikti(arg) -> int:
    """İki ürün çıktısının ``out/src`` ağacı: yorumlar soyulunca bayt eşit mi."""
    once = Path(arg.once).expanduser()
    sonra = Path(arg.sonra).expanduser()
    a = {p.relative_to(once).as_posix() for p in once.rglob("*") if p.is_file()}
    b = {p.relative_to(sonra).as_posix() for p in sonra.rglob("*") if p.is_file()}
    ham = soyulmus = 0
    farkli: list[str] = []
    s_once: collections.Counter = collections.Counter()
    s_sonra: collections.Counter = collections.Counter()
    # Yorum soyulduktan sonra kalan farkın satır satır sınıfı:
    #   kok_yolu        — yalnız koşu kökünün mutlak yolu (compile_commands.json)
    #   uretilen_yorum  — iki taraf da tam satır blok yorum (sonraki bir adımın
    #                     ürettiği açıklama; ör. c_comment_generator)
    #   baska           — öbür her fark (kod, yapı; beklenen 0)
    sinif: collections.Counter = collections.Counter()
    baska_ornek: list[dict] = []
    tam_yorum = re.compile(r"^\s*(?:/\*.*\*/|//.*)\s*$")
    for ad in sorted(a & b):
        x = (once / ad).read_bytes()
        y = (sonra / ad).read_bytes()
        xs = x.decode("utf-8", errors="surrogateescape")
        ys = y.decode("utf-8", errors="surrogateescape")
        _say_metin(xs, s_once)
        _say_metin(ys, s_sonra)
        ham += x == y
        xs_y, ys_y = YORUM.sub("", xs), YORUM.sub("", ys)
        if xs_y == ys_y:
            soyulmus += 1
            continue
        farkli.append(ad)
        xl = xs_y.replace(str(once), "<KOK>").split("\n")
        yl = ys_y.replace(str(sonra), "<KOK>").split("\n")
        if xl == yl:
            sinif["kok_yolu_dosya"] += 1
            continue
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, xl, yl, autojunk=False).get_opcodes():
            if op == "equal":
                continue
            eski, yeni = xl[i1:i2], yl[j1:j2]
            if all(tam_yorum.match(s) for s in eski + yeni):
                # Değişen yorumun ±2 satır komşuluğunda tabanda OPAQUE_PRED var mı
                # (sonraki adımın ileri bakış penceresini yorum dolduruyordu).
                ham_satirlar = xs.split("\n")
                komsu = any("OPAQUE_PRED" in ham_satirlar[k]
                            for k in range(max(0, i1 - 2), min(len(ham_satirlar), i2 + 2)))
                sinif["uretilen_yorum_komsu_opak" if komsu else "uretilen_yorum_komsu_degil"] += 1
                if op == "replace" and len(eski) == len(yeni):
                    sinif["uretilen_yorum_satir_degisti"] += len(eski)
                else:
                    sinif["uretilen_yorum_satir_eklendi"] += len(yeni)
                    sinif["uretilen_yorum_satir_silindi"] += len(eski)
            else:
                sinif["baska_satir"] += max(len(eski), len(yeni))
                if len(baska_ornek) < 20:
                    baska_ornek.append({"dosya": ad, "satir": i1 + 1, "islem": op})
    sonuc = {
        "once": str(once), "sonra": str(sonra),
        "dosya_once": len(a), "dosya_sonra": len(b),
        "yalniz_once": sorted(a - b)[:20], "yalniz_sonra": sorted(b - a)[:20],
        "ortak": len(a & b), "ham_esit": ham, "soyulmus_esit": soyulmus,
        "soyulmus_farkli": farkli[:50], "soyulmus_farkli_sayisi": len(farkli),
        "fark_sinifi": dict(sinif), "baska_ornek": baska_ornek,
        "yorum_once": _sayac_json(s_once), "yorum_sonra": _sayac_json(s_sonra),
    }
    Path(arg.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: sonuc[k] for k in ("dosya_once", "dosya_sonra", "ortak", "ham_esit",
                                             "soyulmus_esit", "soyulmus_farkli_sayisi",
                                             "fark_sinifi")}, ensure_ascii=False)
          + " yorum %s → %s" % (sonuc["yorum_once"]["toplam"], sonuc["yorum_sonra"]["toplam"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--kok", required=True)
    s.add_argument("--cikti", required=True)
    s.add_argument("--orneklem", type=int, default=0)
    s.add_argument("--tohum", type=int, default=20261202)
    s.add_argument("--eski-kaynak", default=None,
                   help="eski opaque_predicate.py (eşleşme konumunu göstermek için)")
    y = alt.add_parser("yeniden")
    y.add_argument("--kok", required=True)
    y.add_argument("--hedef", required=True)
    y.add_argument("--cikti", required=True)
    y.add_argument("--eski-kaynak", default=None)
    c = alt.add_parser("son_cikti")
    c.add_argument("--once", required=True, help="taban ürün çıktısının out/src dizini")
    c.add_argument("--sonra", required=True, help="onarımlı ürün çıktısının out/src dizini")
    c.add_argument("--cikti", required=True)
    arg = ap.parse_args(argv)
    if arg.komut == "say":
        return komut_say(arg)
    if arg.komut == "son_cikti":
        return komut_son_cikti(arg)
    return komut_yeniden(arg)


if __name__ == "__main__":
    sys.exit(main())
