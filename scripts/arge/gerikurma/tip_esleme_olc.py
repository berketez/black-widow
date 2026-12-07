#!/usr/bin/env python3
"""T-3: ``c_type_recoverer``'ın küresel ``undefined`` eşlemesi — sayım ve yeniden oynatma.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/T3.md``; tasarım ``gerikurma/T-3_TASARIM.md``; ön
kayıt ``gerikurma/T-3_on_kayit.md``. Ürün koşusu yapmaz, Ghidra başlatmaz, hiçbir hedef ikiliyi
çalıştırmaz; hazır koşu köklerini okur. Depoya yalnız sayı girer: dosya / değişken dökümü koşu
kökünün ``ozet/`` dizinine yazılır.

Yöntem: eşleme (``_UNDEFINED_DEFAULTS``) ürünün ``src`` aşamasındaki (c_namer'ın çıktısı) kod
sözcüklerine tip konumunda uygulanır (``_replace_type_words`` / ``_is_type_position``). Bu betik
aynı iki ürün işlevini ``src`` üstünde çağırıp her geçişi bulur, sonra geçişi belirteç hizalamasıyla
sonraki aşamadaki (``typed``, son çıktı ``out/src``) belirtecine bağlar: o belirteç eşlemenin yazdığı
tipse geçiş "eşlemenin" sayılır (işlev başına değişimin önce değiştirdiği bildirimler böyle ayrılır).

Alt komutlar
------------
* ``say``     : beş satır için geçiş sayısı, bağlam, genişlik / işaret değişimi (hüküm 1).
* ``davranis``: düz ``undefined`` geçişlerinin davranış sınıfı (genişlik 1 → 8 koda yansır mı; metin
  düzeyi, aday sayımı; kesin hüküm nesne kodu ve K2'den).
* ``isabet``  : T-1'in DWARF yargılarından satır satır isabet (sınıf, genişlik + işaret).
* ``oynat``   : son çıktının (``out/src``) verilen kipteki hâli gölge kökte (derleme ölçümünün girdisi).
* ``derle_kiyas``: iki K4P / K5P ölçümünün kıyası (geçen, düşen, kazanılan; etkilenen dosyalar).
* ``nesne``    : iki kolda da derlenen etkilenen dosyalar K2 profiliyle iki kez derlenir (taban ↔ kip);
  işlev baytları ve yükleme / saklama boyları kıyaslanır.
* ``kol_fark``  : iki ürün koşusunun ``src`` / ``typed`` / son çıktı C dosyalarında belirteç düzeyi fark
  (bayt eşitlik ve yalnız beklenen ``uint64_t → uint8_t`` değişimi denetimi).
* ``kiyasla`` : yeniden oynatılan ``typed`` ↔ ürün koşusunun ``typed``'ı (oynatmanın doğrulaması).
"""
from __future__ import annotations

import argparse
import collections
import difflib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction import c_type_recoverer as CTR  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: T-1'in betiği (bildirim ayrıştırma, kullanım sayımı, çalışma alanı): içe aktarılır, değiştirilmez.
TA = _modul("tip_adimi_olc_t3", DEPO / "scripts" / "arge" / "gerikurma" / "tip_adimi_olc.py")
S8 = TA.S8

#: Ghidra'nın bilgisiz tiplerinin genişliği (bayt). Düz ``undefined`` 1 bayttır.
GHIDRA_GENISLIK = {"undefined": 1, "undefined1": 1, "undefined2": 2, "undefined4": 4, "undefined8": 8}
#: Eşlemenin yazdığı tiplerin genişliği ve işareti.
C_TIP = {"uint8_t": (1, "u"), "uint16_t": (2, "u"), "uint32_t": (4, "u"), "uint64_t": (8, "u"),
         "int8_t": (1, "s"), "int16_t": (2, "s"), "int32_t": (4, "s"), "int64_t": (8, "s")}
#: Projenin ``types.h``'sinde ``undefinedN`` işaretsizdir (``typedef uintN_t undefinedN``).
BASLIK_ISARETI = "u"

BAGLAMLAR = ("bellek_erisimi", "donusum_isaretci", "donusum_deger", "sizeof", "yerel_skaler",
             "yerel_dizi", "yerel_isaretci", "parametre", "donus", "kuresel", "diger")

_BELIRTEC = re.compile(
    r"(?P<kod_disi>" + CTR._C_NONCODE_TOKEN.pattern + r")"
    r"|(?P<b>[A-Za-z_]\w*|\d[\w.]*|\S)", re.DOTALL)
_ANAHTAR_SOZCUK = frozenset({
    "if", "else", "while", "for", "do", "switch", "case", "default", "return", "goto", "break",
    "continue", "sizeof", "struct", "union", "enum", "typedef", "const", "volatile", "static",
    "extern", "register", "unsigned", "signed"})


def belirtecler(metin: str) -> list[tuple[str, int, int, int]]:
    """Kod belirteçleri: ``(metin, baş, son, satır)``; dizgi, karakter sabiti ve yorum atlanır."""
    out = []
    satir = 0
    son = 0
    for m in _BELIRTEC.finditer(metin):
        satir += metin.count("\n", son, m.start())
        son = m.start()
        if m.group("b") is None:
            continue
        out.append((m.group("b"), m.start("b"), m.end("b"), satir))
    return out


def _normal(b: str) -> str:
    """Hizalama anahtarı: tanımlayıcılar tek sınıfa iner (ad ve tip aşamalar arasında değişir)."""
    if b[0] == "_" or b[0].isalpha():
        return b if b in _ANAHTAR_SOZCUK else "I"
    return b


def hizala(s: list[tuple], x: list[tuple]) -> dict[int, int]:
    """``s`` belirteç dizini → ``x`` belirteç dizini (yalnız hizalanabilenler).

    Önce satır düzeyi (normal biçimi aynı satırlar belirteç belirteç eşlenir), eşit olmayan satır
    öbeklerinde belirteç düzeyi. Yeni belirteç ekleyen değişimler (``undefined8 v`` → ``void * v``)
    yalnız kendi satır öbeğini etkiler.
    """
    def satirlar(bs):
        g: dict[int, list[int]] = collections.OrderedDict()
        for i, b in enumerate(bs):
            g.setdefault(b[3], []).append(i)
        return list(g.values())

    ss, xs = satirlar(s), satirlar(x)
    sn = [" ".join(_normal(s[i][0]) for i in sat) for sat in ss]
    xn = [" ".join(_normal(x[i][0]) for i in sat) for sat in xs]
    esleme: dict[int, int] = {}
    if sn == xn:
        kodlar = [("equal", 0, len(sn), 0, len(xn))]
    else:
        kodlar = difflib.SequenceMatcher(None, sn, xn, autojunk=False).get_opcodes()
    for kod, i1, i2, j1, j2 in kodlar:
        if kod == "equal":
            for a, b in zip(ss[i1:i2], xs[j1:j2]):
                esleme.update(zip(a, b))
        elif kod == "replace":
            a = [i for sat in ss[i1:i2] for i in sat]
            b = [j for sat in xs[j1:j2] for j in sat]
            alt = difflib.SequenceMatcher(None, [_normal(s[i][0]) for i in a],
                                          [_normal(x[j][0]) for j in b], autojunk=False)
            for k2, p1, p2, q1, q2 in alt.get_opcodes():
                if k2 == "equal":
                    esleme.update(zip(a[p1:p2], b[q1:q2]))
    return esleme


def baglam(bs: list[tuple], i: int, derinlik: tuple[int, int], metin: str) -> tuple[str, int]:
    """Tip sözcüğünün (``bs[i]``) bağlamı ve ardındaki yıldız sayısı.

    ``derinlik`` = sözcükten ÖNCEKİ (süslü, yuvarlak) parantez derinliği.
    """
    suslu, yuvarlak = derinlik
    k = i + 1
    yildiz = 0
    while k < len(bs) and bs[k][0] == "*":
        yildiz += 1
        k += 1
    sonraki = bs[k][0] if k < len(bs) else ""
    onceki = bs[i - 1][0] if i > 0 else ""
    if onceki == "(" and i >= 2 and bs[i - 2][0] == "sizeof":
        return "sizeof", yildiz
    dizi_donusumu = False
    if sonraki == "[":
        # ``(W [8])x`` dizi dönüşümü ↔ ``W ad [8]`` bildirimi ayrımı aşağıda
        kk = k
        while kk < len(bs) and bs[kk][0] != "]":
            kk += 1
        dizi_donusumu = kk + 1 < len(bs) and bs[kk + 1][0] == ")"
    if onceki == "(" and (sonraki == ")" or dizi_donusumu):
        if yildiz and i >= 2 and bs[i - 2][0] == "*":
            return "bellek_erisimi", yildiz
        return ("donusum_isaretci" if yildiz else "donusum_deger"), yildiz
    if suslu == 0:
        if yuvarlak == 0:
            # sütun 0: işlev tanımının dönüş tipi ya da küresel bildirim
            j = k
            while j < len(bs) and bs[j][0] not in "(;=[":
                j += 1
            return ("donus" if j < len(bs) and bs[j][0] == "(" else "kuresel"), yildiz
        return "parametre", yildiz
    if yuvarlak == 0:
        if yildiz:
            return "yerel_isaretci", yildiz
        dizi = k + 1 < len(bs) and bs[k + 1][0] == "["
        return ("yerel_dizi" if dizi else "yerel_skaler"), yildiz
    return "diger", yildiz


def gecisler(src: str, esleme: dict[str, str] | None = None) -> tuple[list[dict], list[tuple]]:
    """``src`` metninde eşlemenin değiştireceği her tip sözcüğü (ürünün konum kuralıyla)."""
    esleme = CTR._UNDEFINED_DEFAULTS if esleme is None else esleme
    bs = belirtecler(src)
    out = []
    suslu = yuvarlak = 0
    for i, (b, bas, son, satir) in enumerate(bs):
        if b in esleme and CTR._is_type_position(src, bas, son):
            bg, yildiz = baglam(bs, i, (suslu, yuvarlak), src)
            ad = None
            if bg.startswith("yerel_") or bg in ("parametre", "kuresel"):
                k = i + 1 + yildiz
                if k < len(bs) and (bs[k][0][0] == "_" or bs[k][0][0].isalpha()):
                    ad = bs[k][0]
            out.append({"anahtar": b, "i": i, "satir": satir, "baglam": bg, "yildiz": yildiz, "ad": ad})
        if b == "{":
            suslu += 1
        elif b == "}":
            suslu = max(0, suslu - 1)
        elif b == "(":
            yuvarlak += 1
        elif b == ")":
            yuvarlak = max(0, yuvarlak - 1)
    return out, bs


def genislik_degisimi(anahtar: str, yeni: str) -> dict:
    """Bir geçişin genişlik / işaret hükmü (Ghidra genişliği ↔ yazılan tip; işaret ↔ ``types.h``)."""
    g = GHIDRA_GENISLIK[anahtar]
    y = C_TIP.get(yeni)
    if yeni == anahtar:
        return {"genislik": False, "isaret": False}
    if y is None:
        return {"genislik": None, "isaret": None}
    return {"genislik": y[0] != g, "isaret": y[1] != BASLIK_ISARETI}


def dosya_say(src: str, sonraki: dict[str, str | None]) -> list[dict]:
    """Bir dosyanın geçişleri; ``sonraki`` = {aşama adı: metin}. Her geçişe aşamadaki belirteç yazılır."""
    gs, bs = gecisler(src)
    if not gs:
        return []
    for asama, metin in sonraki.items():
        if metin is None:
            for g in gs:
                g[asama] = None
            continue
        xs = belirtecler(metin)
        e = hizala(bs, xs)
        for g in gs:
            j = e.get(g["i"])
            g[asama] = xs[j][0] if j is not None else None
            g[asama + "_j"] = j
    return gs


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
def _oku(p: Path) -> str | None:
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def cikti_dosyalari(kok: Path, anahtar: str) -> dict[str, Path]:
    """Son çıktıdaki işlev dosyaları: ``{dosya adı (uzantısız): yol}`` (``out/src/src/**``)."""
    return {p.stem: p for p in sorted((kok / anahtar / "out" / "src" / "src").rglob("*.c"))}


def ikili_say(kok: Path, anahtar: str, cikti_kok: Path | None = None) -> list[dict]:
    """``cikti_kok`` verilirse son çıktı oradan okunur (yeniden oynatılmış gölge kök)."""
    ws = TA.calisma_alani(kok, anahtar)
    if ws is None:
        raise SystemExit(f"çalışma alanı yok: {kok}/{anahtar}")
    cikti = cikti_dosyalari(cikti_kok or kok, anahtar)
    kayit = []
    for sp in sorted((ws / "reconstructed" / "src").glob("*.c")):
        src = sp.read_text(encoding="utf-8", errors="replace")
        if "undefined" not in src:
            continue
        typed = _oku(ws / "reconstructed" / "typed" / sp.name)
        son = _oku(cikti[sp.stem]) if sp.stem in cikti else None
        for g in dosya_say(src, {"typed": typed, "cikti": son}):
            g.update(ikili=anahtar, dosya=sp.stem)
            if g["baglam"] == "yerel_isaretci" and g["ad"] and typed is not None:
                kul = TA.adim_kullanimi(typed, g["ad"])
                g["aritmetik"] = sum(kul.values()) > 0
            kayit.append(g)
    return kayit


def say_ozeti(kayit: list[dict]) -> dict:
    """Satır satır tablo: geçiş, bağlam, eşlemenin yazdığı / başka adımın yazdığı, genişlik, işaret."""
    satirlar = {}
    for anahtar, hedef in CTR._UNDEFINED_DEFAULTS.items():
        ks = [k for k in kayit if k["anahtar"] == anahtar]
        esl = [k for k in ks if k["typed"] == hedef]
        gd = genislik_degisimi(anahtar, hedef)
        satirlar[anahtar] = {
            "hedef": hedef,
            "src_gecis": len(ks),
            "typed_esleme": len(esl),
            "typed_baska": dict(collections.Counter(
                str(k["typed"]) for k in ks if k["typed"] != hedef).most_common(8)),
            "dosya": len({(k["ikili"], k["dosya"]) for k in esl}),
            "baglam": dict(collections.Counter(k["baglam"] for k in esl)),
            "genislik_degistiren": len(esl) if gd["genislik"] else 0,
            "isaret_basliktan_farkli": len(esl) if gd["isaret"] else 0,
            "ciktida_esleme": sum(1 for k in esl if k.get("cikti") == hedef),
            "ciktida_yok": sum(1 for k in esl if k.get("cikti") is None),
            "ciktida_baska": sum(1 for k in esl if k.get("cikti") not in (None, hedef)),
            "ikili": dict(collections.Counter(k["ikili"] for k in esl)),
        }
    tum_duz = [k for k in kayit if k["anahtar"] == "undefined"]

    def genislik_degisen(asama: str) -> int:
        """Düz ``undefined`` (1 bayt) geçişinin aşamadaki türü 1 bayttan farklı genişlikte mi."""
        return sum(1 for k in tum_duz if k.get(asama) in C_TIP and C_TIP[k[asama]][0] != GHIDRA_GENISLIK["undefined"])

    duz_dagilim = {
        "typed": dict(collections.Counter(str(k.get("typed")) for k in tum_duz)),
        "cikti": dict(collections.Counter(str(k.get("cikti")) for k in tum_duz)),
        "genisligi_degisen_typed": genislik_degisen("typed"),
        "genisligi_degisen_cikti": genislik_degisen("cikti"),
    }
    duz = [k for k in kayit if k["anahtar"] == "undefined" and k["typed"] == "uint64_t"]
    yi = [k for k in duz if k["baglam"] == "yerel_isaretci"]
    return {
        "satirlar": satirlar,
        "duz_undefined_dagilim": duz_dagilim,
        "duz_undefined": {
            "gecis": len(duz), "dosya": len({(k["ikili"], k["dosya"]) for k in duz}),
            "yerel_isaretci_bildirim": len(yi),
            "yerel_isaretci_aritmetikli": sum(1 for k in yi if k.get("aritmetik")),
            "yerel_isaretci_islev": len({(k["ikili"], k["dosya"]) for k in yi}),
            "bellek_erisimi": sum(1 for k in duz if k["baglam"] == "bellek_erisimi"),
        },
    }


# ---------------------------------------------------------------------------
# davranış adayı: düz ``undefined`` geçişinin genişlik değişimi davranışa ulaşır mı (metin düzeyi)
# ---------------------------------------------------------------------------
def _onceki_anlamli(metin: str, k: int) -> str:
    k -= 1
    while k >= 0 and metin[k] in " \t":
        k -= 1
    return metin[k] if k >= 0 else ""


def bildirimsiz(metin: str, ad: str) -> str:
    """``ad``'ın bildirim satırları çıkarılmış metin (bildirimdeki ``*`` kullanım sayılmaz)."""
    return "\n".join(s for s in metin.splitlines()
                     if not ((b := TA.bildirim_coz(s)) is not None and b[0] == ad))


def tekli_deref(metin: str, ad: str) -> int:
    """``*v`` (tekli yıldız; çarpma değil) sayısı; ``**v`` ayrıca sayılır, buraya girmez."""
    metin = bildirimsiz(metin, ad)
    n = 0
    for m in re.finditer(r"\*\s*" + re.escape(ad) + r"\b(?!\s*\[)", metin):
        o = _onceki_anlamli(metin, m.start())
        if o == "*" or o.isalnum() or o in "_)]":
            continue   # ``**v`` ya da çarpma
        n += 1
    return n


def cift_yildiz_kullanimi(metin: str, ad: str) -> dict[str, int]:
    """``undefined **v`` değişkeninde gösterilen (1 bayt) türün adımına / genişliğine ulaşan kullanım."""
    v = re.escape(ad)
    metin = bildirimsiz(metin, ad)
    return {
        "cift_deref": len(re.findall(r"\*\s*\*\s*" + v + r"\b", metin)),
        "indis_deref": sum(1 for m in re.finditer(r"\*\s*" + v + r"\s*\[", metin)
                           if not (_onceki_anlamli(metin, m.start()).isalnum()
                                   or _onceki_anlamli(metin, m.start()) in "_)]*")),
        "deref_indis": len(re.findall(r"\(\s*\*\s*" + v + r"\s*\)\s*\[", metin)),
        "deref_aritmetik": len(re.findall(r"\(\s*\*\s*" + v + r"\s*\)\s*[+\-](?![>=+\-])", metin)),
    }


# ``(undefined *)x + k``: dönüşüm işlenene bağlanır, toplama dönüşümün sonucuna uygulanır (adım değişir).
# ``(undefined *)x[i]`` adım DEĞİLDİR: sonek indis dönüşümden önce bağlanır (ilk sürüm bunu aday
# sayıyordu; nesne kodu mac/tmux ``FUN_100062e50``'de bayt eşit çıktı).
_DONUSUM_ARITMETIK = re.compile(
    r"\(\s*undefined\s*(\*+)\s*\)\s*(?:[A-Za-z_]\w*|\((?:[^()]|\([^()]*\))*\))\s*[+\-](?![>=+\-])")


def davranis_adayi(g: dict, metin: str, bs: list[tuple]) -> tuple[str, bool]:
    """Bir düz ``undefined`` geçişinin davranış sınıfı ve adayı (genişlik 1 → 8 koda yansır mı)."""
    bg, yildiz = g["baglam"], g["yildiz"]
    if bg == "sizeof":
        return "sizeof", True
    if bg == "yerel_dizi":
        return "dizi_boyu", True
    if bg == "bellek_erisimi":
        i = g["i"]
        k = i - 2      # ``(`` öncesi
        deref = 0
        while k >= 0 and bs[k][0] == "*":
            deref += 1
            k -= 1
        if deref >= yildiz:
            return "erisim_genisligi", True
        return "isaretci_yukleme", False
    if bg == "yerel_isaretci" and g.get("ad"):
        if yildiz == 1:
            kul = TA.adim_kullanimi(metin, g["ad"])
            if sum(kul.values()):
                return "yerel_adim", True
            if tekli_deref(metin, g["ad"]):
                return "yerel_deref", True
            return "yerel_aktarim", False
        ck = cift_yildiz_kullanimi(metin, g["ad"])
        if sum(ck.values()):
            return "yerel_cift_deref", True
        return "yerel_cift_aktarim", False
    if bg == "parametre" and g.get("ad") and yildiz == 1:
        kul = TA.adim_kullanimi(metin, g["ad"])
        if sum(kul.values()) or tekli_deref(metin, g["ad"]):
            return "parametre_kullanim", True
        return "parametre_aktarim", False
    if bg == "donusum_isaretci":
        bas = bs[g["i"] - 1][1]
        m = _DONUSUM_ARITMETIK.match(metin, bas)
        if m and len(m.group(1)) == 1:
            return "donusum_adim", True
        return "donusum_deger", False
    return bg, False


def ikili_davranis(kok: Path, anahtar: str) -> list[dict]:
    ws = TA.calisma_alani(kok, anahtar)
    if ws is None:
        raise SystemExit(f"çalışma alanı yok: {kok}/{anahtar}")
    kayit = []
    for sp in sorted((ws / "reconstructed" / "src").glob("*.c")):
        src = sp.read_text(encoding="utf-8", errors="replace")
        if "undefined" not in src:
            continue
        gs, bs = gecisler(src, {"undefined": "uint64_t"})
        for g in gs:
            sinif, aday = davranis_adayi(g, src, bs)
            kayit.append({"ikili": anahtar, "dosya": sp.stem, "satir": g["satir"] + 1, "baglam": g["baglam"],
                          "yildiz": g["yildiz"], "ad": g["ad"], "sinif": sinif, "aday": aday})
    return kayit


def komut_davranis(args) -> int:
    kok = Path(args.kok)
    kayit = []
    for a in (args.yalniz or S8):
        kayit.extend(ikili_davranis(kok, a))
    adaylar = [k for k in kayit if k["aday"]]
    ozet = {
        "kok": str(kok), "gecis": len(kayit), "dosya": len({(k["ikili"], k["dosya"]) for k in kayit}),
        "sinif": dict(collections.Counter(k["sinif"] for k in kayit).most_common()),
        "baglam_yildiz": dict(collections.Counter(f"{k['baglam']}:{k['yildiz']}" for k in kayit).most_common()),
        "aday_gecis": len(adaylar), "aday_dosya": len({(k["ikili"], k["dosya"]) for k in adaylar}),
        "aday_ikili": dict(collections.Counter(k["ikili"] for k in adaylar)),
    }
    _yaz(Path(args.cikti) / f"davranis_{args.ad}.json", ozet)
    _yaz(Path(args.cikti) / f"davranis_{args.ad}_kayit.json", kayit)   # dosya / değişken: yalnız koşu kökünde
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


def komut_say(args) -> int:
    kok = Path(args.kok)
    kayit = []
    for a in (args.yalniz or S8):
        kayit.extend(ikili_say(kok, a, args.cikti_kok))
    ozet = say_ozeti(kayit)
    ozet["cikti_kok"] = str(args.cikti_kok) if args.cikti_kok else None
    ozet["kok"] = str(kok)
    _yaz(Path(args.cikti) / f"say_{args.ad}.json", ozet)
    _yaz(Path(args.cikti) / f"say_{args.ad}_kayit.json", kayit)   # dosya / değişken: yalnız koşu kökünde
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# isabet: T-1'in DWARF yargılarından satır satır (yerel bildirimler; Debian 7)
# ---------------------------------------------------------------------------
def isabet_ozeti(yargilar: list[dict]) -> dict:
    """``c_type_recoverer`` değişikliklerinde (S tipi → X tipi) satırı başına yargı sayımı."""
    tablo: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in yargilar:
        if r.get("adim") != TA.ADIM_RECOVERER:
            continue
        satir = f"{r['S']} -> {r['X']}"
        if r.get("durum") != "eslendi":
            tablo[satir]["yargilanamayan"] += 1
            continue
        y = r.get("yargi") or {}
        tablo[satir]["yargilanan"] += 1
        for alan in ("sinif", "genislik_isaret", "tam"):
            if (y.get("yeni") or {}).get(alan):
                tablo[satir][f"{alan}_dogru"] += 1
        kt = r.get("kaynak_tip") or {}
        tablo[satir][f"dwarf_sinif:{kt.get('sinif')}"] += 1
        if kt.get("sinif") == "tamsayi":
            tablo[satir][f"dwarf_tamsayi:{kt.get('genislik')}:{kt.get('isaret')}"] += 1
        if kt.get("sinif") == "isaretci":
            tablo[satir][f"dwarf_gosterilen:{kt.get('gosterilen_genislik')}"] += 1
    return {k: dict(v) for k, v in sorted(tablo.items(), key=lambda kv: -sum(kv[1].values()))}


def isabet_kip(yargilar: list[dict], yeni_esleme: dict[str, str]) -> dict:
    """Düz ``undefined`` tabanlı bildirimlerde (``undefined *``, ``undefined **``) eski ↔ kip yargısı.

    T-1'in yargıları DWARF'a göre (kaynak tip) verilmiş; kipin yazacağı tip aynı yargı işleviyle
    (``tip_adimi_olc.yargi``) yeniden yargılanır. Yalnız ``c_type_recoverer``'ın değiştirdiği ve
    eşlenen (``durum == eslendi``) kayıtlar."""
    eski_hedef = CTR._UNDEFINED_DEFAULTS["undefined"]
    yeni_hedef = yeni_esleme["undefined"]
    tablo: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in yargilar:
        if r.get("adim") != TA.ADIM_RECOVERER or not re.match(r"^undefined\s*\*", r.get("S") or ""):
            continue
        satir = r["S"]
        if r.get("durum") != "eslendi":
            tablo[satir]["yargilanamayan"] += 1
            continue
        x = TA.tip_normal(r["X"])
        if not x.startswith(eski_hedef):
            tablo[satir]["baska_tip"] += 1
            continue
        yeni = yeni_hedef + x[len(eski_hedef):]
        kt = r["kaynak_tip"]
        y_eski = TA.yargi(TA.ghidra_sinif(r["S"]), TA.ghidra_sinif(x), kt)["yeni"]
        y_yeni = TA.yargi(TA.ghidra_sinif(r["S"]), TA.ghidra_sinif(yeni), kt)["yeni"]
        t = tablo[satir]
        t["yargilanan"] += 1
        for alan in ("sinif", "genislik", "tam"):
            t[f"{alan}_eski"] += bool(y_eski[alan])
            t[f"{alan}_yeni"] += bool(y_yeni[alan])
        if kt.get("sinif") == "isaretci":
            t["dwarf_isaretci"] += 1
            g = kt.get("gosterilen_genislik")
            t["gosterilen_dogru_eski"] += g is not None and g == TA.gosterilen_genislik(x)
            t["gosterilen_dogru_yeni"] += g is not None and g == TA.gosterilen_genislik(yeni)
    return {k: dict(v) for k, v in tablo.items()}


def komut_isabet(args) -> int:
    yargilar = json.loads(Path(args.yargi).read_text(encoding="utf-8"))
    ozet = isabet_ozeti(yargilar)
    if args.kip:
        ozet = {"satirlar": ozet, f"kip_{args.kip}": isabet_kip(yargilar, kip_eslemesi(args.kip))}
        print(json.dumps(ozet[f"kip_{args.kip}"], ensure_ascii=False, indent=1))
        ozet_satirlar = ozet["satirlar"]
    else:
        ozet_satirlar = ozet
    _yaz(Path(args.cikti) / f"isabet_{args.ad}.json", ozet)
    for k, v in list(ozet_satirlar.items())[:14]:
        print(k, v)
    return 0


# ---------------------------------------------------------------------------
# oynat: bir kipin son çıktısı (gölge kök) ve ``typed``'ı
# ---------------------------------------------------------------------------
def metni_oynat(src: str, hedef_metin: str, yeni_esleme: dict[str, str],
                eski_esleme: dict[str, str] | None = None) -> tuple[str, dict]:
    """``hedef_metin``'de (typed ya da son çıktı) eski eşlemenin yazdığı tipleri yeni eşlemeyle yaz.

    Yalnız ``src``'de tip konumunda duran ve hedefte eski eşlemenin tipini taşıyan belirteçler değişir
    (başka adımın yazdığı tip olduğu gibi kalır). Dönen sayaç: değişen / hizalanamayan / başka.
    """
    eski_esleme = CTR._UNDEFINED_DEFAULTS if eski_esleme is None else eski_esleme
    gs, bs = gecisler(src, eski_esleme)
    say = collections.Counter()
    if not gs:
        return hedef_metin, dict(say)
    xs = belirtecler(hedef_metin)
    e = hizala(bs, xs)
    yama = []
    for g in gs:
        j = e.get(g["i"])
        if j is None:
            say["hizalanamadi"] += 1
            continue
        eski = eski_esleme[g["anahtar"]]
        yeni = yeni_esleme.get(g["anahtar"], g["anahtar"])
        if xs[j][0] != eski:
            say["baska_adim"] += 1
            continue
        if yeni == eski:
            continue
        yama.append((xs[j][1], xs[j][2], yeni))
        say[f"degisti:{g['anahtar']}"] += 1
    parca = []
    son = 0
    for bas, bit, yeni in sorted(yama):
        parca.append(hedef_metin[son:bas])
        parca.append(yeni)
        son = bit
    parca.append(hedef_metin[son:])
    return "".join(parca), dict(say)


def kip_eslemesi(kip: str) -> dict[str, str]:
    """Ürünün kip → eşleme işlevi varsa o; yoksa (taban ağaç) yalnız ``eski``."""
    f = getattr(CTR, "tip_eslemesi", None)
    if f is None:
        if kip != "eski":
            raise SystemExit("bu ağaçta kip yok (ürün kodu T-3 öncesi)")
        return dict(CTR._UNDEFINED_DEFAULTS)
    return dict(f(kip))


def _klonla(kaynak: Path, hedef: Path) -> None:
    hedef.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["/bin/cp", "-c", "-R", str(kaynak), str(hedef)], check=True)


def komut_oynat(args) -> int:
    kok, cikti = Path(args.kok).resolve(), Path(args.cikti).resolve()
    if cikti == kok or kok in cikti.parents or cikti in kok.parents:
        raise SystemExit("çıktı kökü girdi kökünün içinde / üstünde olamaz")
    if "/ANA/" in str(cikti) + "/":
        raise SystemExit("ANA altına yazılmaz")
    yeni = json.loads(args.esleme) if args.esleme else kip_eslemesi(args.kip)
    toplam = collections.Counter()
    for a in (args.yalniz or S8):
        ws = TA.calisma_alani(kok, a)
        hedef = cikti / a
        if hedef.exists():
            shutil.rmtree(hedef)
        _klonla(kok / a / "out", hedef / "out")
        (hedef / "ws").symlink_to(kok / a / "ws")
        dosyalar = cikti_dosyalari(cikti, a)
        typed_kok = cikti / "_typed" / a
        typed_kok.mkdir(parents=True, exist_ok=True)
        for sp in sorted((ws / "reconstructed" / "src").glob("*.c")):
            src = sp.read_text(encoding="utf-8", errors="replace")
            typed = _oku(ws / "reconstructed" / "typed" / sp.name)
            if typed is not None:
                t2, s = metni_oynat(src, typed, yeni) if "undefined" in src else (typed, {})
                (typed_kok / sp.name).write_text(t2, encoding="utf-8")
                toplam.update({f"typed:{k}": v for k, v in s.items()})
                toplam["typed:dosya"] += 1
            if sp.stem in dosyalar and "undefined" in src:
                p = dosyalar[sp.stem]
                eski_metin = p.read_text(encoding="utf-8", errors="replace")
                m2, s = metni_oynat(src, eski_metin, yeni)
                if m2 != eski_metin:
                    p.write_text(m2, encoding="utf-8")
                    toplam["cikti:degisen_dosya"] += 1
                toplam.update({f"cikti:{k}": v for k, v in s.items()})
        toplam["cikti:dosya"] += len(dosyalar)
    ozet = {"kok": str(kok), "esleme": yeni, "sayac": dict(sorted(toplam.items()))}
    _yaz(cikti / "oynat_ozeti.json", ozet)
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


def komut_kiyasla(args) -> int:
    """Oynatılan ``typed`` (``<oynat>/_typed``) ↔ ürün koşusunun ``typed``'ı: dosya dosya bayt eşitlik."""
    oynat, urun = Path(args.oynat), Path(args.urun)
    say = collections.Counter()
    farkli = []
    for a in (args.yalniz or S8):
        ws = TA.calisma_alani(urun, a)
        if ws is None:
            say["urun_kosusu_yok"] += 1
            continue
        for p in sorted((oynat / "_typed" / a).glob("*.c")):
            u = _oku(ws / "reconstructed" / "typed" / p.name)
            if u is None:
                say["urunde_yok"] += 1
            elif u == p.read_text(encoding="utf-8", errors="replace"):
                say["esit"] += 1
            else:
                say["farkli"] += 1
                farkli.append(f"{a}:{p.stem}")
    ozet = {"sayac": dict(say), "farkli_ilk": farkli[:40]}
    _yaz(Path(args.cikti) / f"kiyasla_{args.ad}.json", ozet)
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# derle_kiyas: iki derleme ölçümünün (urun_onsoz_olc --cikti kökleri) kol kol kıyası
# ---------------------------------------------------------------------------
S8_KISA = {"debian/coreutils/cat": "debian__cat", "debian/coreutils/sort": "debian__sort",
           "debian/tree/tree": "debian__tree", "debian/sqlite3/sqlite3": "debian__sqlite3",
           "debian/htop/htop": "debian__htop", "debian/tmux/tmux": "debian__tmux",
           "debian/zstd/zstd": "debian__zstd", "mac/tmux": "mac__tmux"}


def derleme_kayitlari(kok: Path, kol: str) -> dict[tuple[str, str], dict]:
    """``(ikili, dosya adı uzantısız)`` → urun_onsoz_olc'un dosya kaydı."""
    out = {}
    for a, e in S8_KISA.items():
        p = kok / kol / e / "dosyalar.jsonl"
        if not p.is_file():
            continue
        for satir in p.read_text(encoding="utf-8").splitlines():
            if satir.strip():
                r = json.loads(satir)
                out[(a, Path(r["dosya"]).stem)] = r
    return out


def gecti(r: dict | None) -> bool:
    """GK-AD4'ün tanımı: durum tamam ve K hatası 0."""
    return bool(r) and r.get("durum") == "tamam" and r.get("hata_K") == 0


def _ilk_hata(r: dict | None) -> str | None:
    if not r:
        return None
    for h in r.get("hatalar") or []:
        if h.get("yer") == "kendi":
            return f"{h.get('sinif')}: {h.get('kalip')}"
    return None


def komut_derle_kiyas(args) -> int:
    etkilenen = None
    if args.davranis:
        etkilenen = {}
        for k in json.loads(Path(args.davranis).read_text(encoding="utf-8")):
            d = (k["ikili"], k["dosya"])
            etkilenen[d] = etkilenen.get(d, False) or k["aday"]
    ozet: dict = {"once": str(args.once), "sonra": str(args.sonra)}
    dokum: dict = {}
    for kol in ("K4P", "K5P"):
        a, b = derleme_kayitlari(Path(args.once), kol), derleme_kayitlari(Path(args.sonra), kol)
        ga = {d for d, r in a.items() if gecti(r)}
        gb = {d for d, r in b.items() if gecti(r)}
        dusen, kazanilan = sorted(ga - gb), sorted(gb - ga)
        o = {"dosya": [len(a), len(b)], "gecen": [len(ga), len(gb)],
             "dusen": len(dusen), "kazanilan": len(kazanilan),
             "ikili": {x: [sum(1 for d in ga if d[0] == x), sum(1 for d in gb if d[0] == x)] for x in S8_KISA}}
        if etkilenen is not None:
            o["etkilenen_disi_degisen"] = sum(1 for d in set(dusen) | set(kazanilan) if d not in etkilenen)
            o["etkilenen_gecen"] = [len(ga & set(etkilenen)), len(gb & set(etkilenen))]
            o["aday_gecen"] = [sum(1 for d in ga if etkilenen.get(d)), sum(1 for d in gb if etkilenen.get(d))]
            hk = collections.Counter()
            for d in etkilenen:
                if d in a and d in b:
                    hk["hata_K_once"] += a[d].get("hata_K") or 0
                    hk["hata_K_sonra"] += b[d].get("hata_K") or 0
            o["etkilenen_hata_K"] = dict(hk)
        ozet[kol] = o
        dokum[kol] = {
            "dusen": [{"ikili": d[0], "dosya": d[1], "sonra_ilk_hata": _ilk_hata(b.get(d))} for d in dusen],
            "kazanilan": [{"ikili": d[0], "dosya": d[1], "once_ilk_hata": _ilk_hata(a.get(d))} for d in kazanilan],
        }
    _yaz(Path(args.cikti) / f"derle_kiyas_{args.ad}.json", ozet)
    _yaz(Path(args.cikti) / f"derle_kiyas_{args.ad}_dokum.json", dokum)   # dosya adları: yalnız koşu kökünde
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    print(json.dumps(dokum, ensure_ascii=False, indent=1)[:3000])
    return 0


# ---------------------------------------------------------------------------
# nesne: iki kolda da derlenen etkilenen dosyalar K2 profiliyle iki kez derlenir; işlev baytları kıyaslanır
# ---------------------------------------------------------------------------
_YUKLE_SAKLA = re.compile(r"^\s*(ld|st)(r|ur|p|xr|ar|lr)?(b|h|sb|sh|sw)?\s+(\w+)")


def erisim_genislikleri(komutlar) -> dict[str, int]:
    """İşlevin yükleme / saklama komutları boy sınıfına göre (``ldrb`` / ``ldrh`` / ``ldr w`` / ``ldr x``)."""
    say = collections.Counter()
    for m in komutlar:
        if not m:
            continue
        parca = m.split("\t")   # "ofset:sözcük<TAB>komut<TAB>işlenenler" (objdump_coz)
        if len(parca) < 3:
            continue
        g = _YUKLE_SAKLA.match(parca[1] + " " + parca[2])
        if not g:
            continue
        kok, ek, boy, yazmac = g.group(1), g.group(2) or "", g.group(3) or "", g.group(4)
        if boy in ("b", "sb"):
            sinif = "1"
        elif boy in ("h", "sh"):
            sinif = "2"
        elif boy == "sw" or yazmac.startswith("w") or yazmac.startswith("s"):
            sinif = "4"
        elif yazmac.startswith("x") or yazmac.startswith("d"):
            sinif = "8"
        else:
            sinif = "diger"
        say[f"{kok}{ek}:{sinif}"] += 1
    return dict(say)


def komut_k2_girdi(args) -> int:
    """``nesne`` kaydından K2 girdisi (``donusum_olc.py k2 --girdi``): baytı farklı işlevler iki kolda
    (``once`` / ``sonra``), aday dosyaların bayt eşit işlevleri ve tohumlu "kullanım yok" örneklemi
    (yalnız ``once``: nesneler bayt eşit, K2 belirlenimci)."""
    import random
    kayit = json.loads(Path(args.nesne).read_text(encoding="utf-8"))
    islevler = [k for k in kayit if k.get("islev")]
    out = []
    for k in islevler:
        if k["durum"] == "farkli":
            out.append({**k, "kume": "aday_once", "nesne_k2": k["nesne_once"]})
            out.append({**k, "kume": "aday_sonra", "nesne_k2": k["nesne_sonra"]})
        elif k["durum"] == "bayt_esit" and k["aday"] and not args.esitsiz:
            out.append({**k, "kume": "aday_esit", "nesne_k2": k["nesne_once"]})
    havuz = sorted((k for k in islevler if k["durum"] == "bayt_esit" and not k["aday"]),
                   key=lambda k: (k["ikili"], k["dosya"], k["islev"]))
    secilen = random.Random(args.tohum).sample(havuz, min(args.n, len(havuz)))
    out += [{**k, "kume": "kullanim_yok", "nesne_k2": k["nesne_once"]} for k in secilen]
    ozet = {"tohum": args.tohum, "n": args.n, "havuz": len(havuz),
            "kume": dict(collections.Counter(k["kume"] for k in out)), "kayitlar": out}
    _yaz(Path(args.cikti) / f"k2_girdi_{args.ad}.json", ozet)
    print({x: ozet[x] for x in ("tohum", "n", "havuz", "kume")})
    return 0


def komut_nesne(args) -> int:
    DO = _modul("donusum_olc_t3", DEPO / "scripts" / "arge" / "gerikurma" / "donusum_olc.py")
    UO, K2, CK = DO.UO, DO._k2_betigi(), DO._betik("cift_kumesi")
    kok = Path(args.kok).resolve()
    for girdi in (Path(args.once_s8), Path(args.sonra_s8)):
        if kok == girdi.resolve() or girdi.resolve() in kok.parents:
            raise SystemExit("nesne kökü girdi kökünün içinde olamaz")
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    ters = {v: k for k, v in UO.S8_ANAHTARLARI.items()}
    etk: dict[tuple[str, str], bool] = {}
    if args.anahtar:
        # ``say`` kaydından: verilen satırın (ör. ``undefined4``) geçtiği her dosya etkilenen ve aday
        for k in json.loads(Path(args.davranis).read_text(encoding="utf-8")):
            if k["anahtar"] == args.anahtar:
                etk[(k["ikili"], k["dosya"])] = True
    else:
        for k in json.loads(Path(args.davranis).read_text(encoding="utf-8")):
            d = (k["ikili"], k["dosya"])
            etk[d] = etk.get(d, False) or k["aday"]
    taraflar = {"once": (Path(args.once_s8), Path(args.once_derle)),
                "sonra": (Path(args.sonra_s8), Path(args.sonra_derle))}
    kayit = {kol: {t: derleme_kayitlari(dk, kol) for t, (_, dk) in taraflar.items()} for kol in ("K4P", "K5P")}
    ciktilar: dict = {}
    sonuc = []
    say = collections.Counter()
    for kol in ("K4P", "K5P"):
        for d in sorted(etk):
            if not all(gecti(kayit[kol][t].get(d)) for t in taraflar):
                continue
            if kol == "K5P" and all(gecti(kayit["K4P"][t].get(d)) for t in taraflar):
                continue   # K4P'de zaten derlendi
            rel = kayit[kol]["once"][d]["dosya"]
            e = ters[d[0]]
            nesneler, hatalar = {}, {}
            for t, (s8, dk) in taraflar.items():
                if (t, e) not in ciktilar:
                    ciktilar[(t, e)] = DO.Cikti(e, s8, K2)
                c = ciktilar[(t, e)]
                kaynak = c.proje / rel
                if kol == "K5P":
                    g = dk / "K5P" / S8_KISA[d[0]] / UO.GOLGE_DIZINI / rel
                    if g.is_file():
                        kaynak = g
                onsoz = UO._onsoz_yolu(dk / "K4P" / S8_KISA[d[0]] / "onsoz", rel)
                r = DO.birimi_derle(CK, K2, c, kok, f"{t}_{kol}", rel, kaynak, onsoz, ("k2",))
                if "k2" in r["nesne"]:
                    nesneler[t] = r["nesne"]["k2"]
                else:
                    hatalar[t] = r["hata"].get("k2", "")
            c = ciktilar[("once", e)]
            if len(nesneler) < 2:
                say["nesne_derlenmedi"] += 1
                sonuc.append({"kol": kol, "ikili": d[0], "cikti": e, "dosya": rel, "aday": etk[d],
                              "durum": "derlenmedi", "hata": hatalar})
                continue
            na, nb = (K2.kk.Nesne.oku(nesneler[t]) for t in ("once", "sonra"))
            ka, kb = (K2.kk.objdump_coz(nesneler[t], n) for t, n in (("once", na), ("sonra", nb)))
            for ad, adres, boyut in c.basliklar.get(rel, []):
                fa, fb = na.islev(c.onek + ad, ka), nb.islev(c.onek + ad, kb)
                k = {"kol": kol, "ikili": d[0], "cikti": e, "dosya": rel, "islev": ad, "adres": f"{adres:x}",
                     "boyut": boyut, "aday": etk[d], "nesne_once": nesneler["once"], "nesne_sonra": nesneler["sonra"]}
                if fa is None or fb is None:
                    k["durum"] = "simge_yok"
                elif fa.baytlar == fb.baytlar:
                    k["durum"] = "bayt_esit"
                else:
                    k["durum"] = "farkli"
                    k["boy_once"], k["boy_sonra"] = len(fa.baytlar), len(fb.baytlar)
                    k["erisim_once"], k["erisim_sonra"] = erisim_genislikleri(fa.komutlar), erisim_genislikleri(fb.komutlar)
                say[f"{kol}:{'aday' if etk[d] else 'aday_degil'}:{k['durum']}"] += 1
                sonuc.append(k)
    ozet = {"sayac": dict(sorted(say.items())),
            "dosya": dict(collections.Counter(f"{k['kol']}:{'aday' if k['aday'] else 'aday_degil'}"
                                              for k in {(x["kol"], x["dosya"], x["ikili"]): x for x in sonuc}.values())),
            "profil": list(K2.K2_PROFILI)}
    _yaz(Path(args.cikti) / f"nesne_{args.ad}.json", ozet)
    _yaz(Path(args.cikti) / f"nesne_{args.ad}_kayit.json", sonuc)
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    for k in sonuc:
        if k.get("durum") == "farkli":
            print(k["kol"], k["ikili"], k["islev"], k["boy_once"], k["boy_sonra"], k["erisim_once"], "->", k["erisim_sonra"])
    return 0


# ---------------------------------------------------------------------------
# kol_fark: iki ürün koşusunun (aynı ağaç, iki kip) C çıktılarında belirteç düzeyi fark sınıfı
# ---------------------------------------------------------------------------
def _c_dosyalari(kok: Path, anahtar: str) -> dict[str, dict[str, Path]]:
    ws = TA.calisma_alani(kok, anahtar)
    out = {"cikti": {str(p.relative_to(kok / anahtar / "out" / "src")): p
                     for p in sorted((kok / anahtar / "out" / "src").rglob("*")) if p.suffix in (".c", ".h")}}
    if ws is not None:
        for asama in ("src", "typed"):
            out[asama] = {p.name: p for p in sorted((ws / "reconstructed" / asama).glob("*.c"))}
    return out


def belirtec_farki(a: str, b: str) -> collections.Counter:
    """İki metnin kod belirteçleri arasındaki değişimler: ``eski→yeni`` sayacı (eşit uzunlukta değişim
    öbekleri belirteç belirteç; öbürü ``ekle`` / ``sil`` / ``obek``)."""
    ta, tb = [x[0] for x in belirtecler(a)], [x[0] for x in belirtecler(b)]
    say = collections.Counter()
    for kod, i1, i2, j1, j2 in difflib.SequenceMatcher(None, ta, tb, autojunk=False).get_opcodes():
        if kod == "equal":
            continue
        if kod == "replace" and i2 - i1 == j2 - j1:
            for x, y in zip(ta[i1:i2], tb[j1:j2]):
                say[f"{x}→{y}"] += 1
        else:
            say[f"{kod}:{i2 - i1}→{j2 - j1}"] += 1
    if a != b and not say:
        say["yalniz_bosluk_ya_da_kod_disi"] += 1
    return say


def komut_kol_fark(args) -> int:
    a_kok, b_kok = Path(args.a), Path(args.b)
    ozet: dict = {"a": str(a_kok), "b": str(b_kok), "ikili": {}}
    toplam: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    dosya_say: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for an in (args.yalniz or S8):
        da, db = _c_dosyalari(a_kok, an), _c_dosyalari(b_kok, an)
        for asama in ("src", "typed", "cikti"):
            pa, pb = da.get(asama, {}), db.get(asama, {})
            dosya_say[asama]["yalniz_a"] += len(set(pa) - set(pb))
            dosya_say[asama]["yalniz_b"] += len(set(pb) - set(pa))
            for ad in sorted(set(pa) & set(pb)):
                ma, mb = pa[ad].read_bytes(), pb[ad].read_bytes()
                if ma == mb:
                    dosya_say[asama]["esit"] += 1
                    continue
                dosya_say[asama]["farkli"] += 1
                toplam[asama].update(belirtec_farki(ma.decode("utf-8", "replace"), mb.decode("utf-8", "replace")))
    for asama, c in toplam.items():
        ozet[asama] = {"dosya": dict(dosya_say[asama]), "fark": dict(c.most_common(40)),
                       "fark_turu": len(c), "fark_toplam": sum(c.values())}
    for asama in ("src", "typed", "cikti"):
        ozet.setdefault(asama, {"dosya": dict(dosya_say[asama]), "fark": {}, "fark_turu": 0, "fark_toplam": 0})
    ozet.pop("ikili")
    _yaz(Path(args.cikti) / f"kol_fark_{args.ad}.json", ozet)
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    q = alt.add_parser("say")
    q.add_argument("--kok", required=True, type=Path, help="S8 ürün koşusu kökü (src, typed, out)")
    q.add_argument("--cikti-kok", type=Path, default=None, help="son çıktı bu kökten (oynat gölgesi)")
    q = alt.add_parser("davranis")
    q.add_argument("--kok", required=True, type=Path, help="S8 ürün koşusu kökü (src)")
    q = alt.add_parser("isabet")
    q.add_argument("--yargi", required=True, type=Path, help="T-1'in isabet_<ad>_yargi.json'ı")
    q.add_argument("--kip", default=None, help="düz undefined satırını bu kiple yeniden yargıla")
    q = alt.add_parser("oynat")
    q.add_argument("--kok", required=True, type=Path)
    q.add_argument("--kip", default="eski")
    q.add_argument("--esleme", default=None, help="JSON eşleme (kip yerine; tasarım adayları için)")
    q = alt.add_parser("derle_kiyas")
    q.add_argument("--once", required=True, type=Path, help="taban derleme kökü (urun_onsoz_olc --cikti)")
    q.add_argument("--sonra", required=True, type=Path)
    q.add_argument("--davranis", type=Path, default=None, help="davranis_<ad>_kayit.json (etkilenen dosyalar)")
    q = alt.add_parser("nesne")
    q.add_argument("--once-s8", required=True, type=Path)
    q.add_argument("--sonra-s8", required=True, type=Path)
    q.add_argument("--once-derle", required=True, type=Path)
    q.add_argument("--sonra-derle", required=True, type=Path)
    q.add_argument("--davranis", required=True, type=Path,
                   help="davranis_<ad>_kayit.json; --anahtar verilirse say_<ad>_kayit.json")
    q.add_argument("--anahtar", default=None, help="yalnız bu satırın geçtiği dosyalar (say kaydından)")
    q.add_argument("--kok", required=True, type=Path, help="nesnelerin yazılacağı kök (kendi koşu kökün)")
    q = alt.add_parser("k2_girdi")
    q.add_argument("--nesne", required=True, type=Path, help="nesne_<ad>_kayit.json")
    q.add_argument("--n", type=int, default=30)
    q.add_argument("--tohum", type=int, default=20261207)
    q.add_argument("--esitsiz", action="store_true", help="nesnesi bayt eşit aday işlevler K2'ye girmez")
    q = alt.add_parser("kol_fark")
    q.add_argument("--a", required=True, type=Path, help="ürün koşusu kökü (ör. eski kip)")
    q.add_argument("--b", required=True, type=Path, help="ürün koşusu kökü (ör. genislik kipi)")
    q = alt.add_parser("kiyasla")
    q.add_argument("--oynat", required=True, type=Path)
    q.add_argument("--urun", required=True, type=Path)
    for q in alt.choices.values():
        q.add_argument("--cikti", required=True, type=Path)
        q.add_argument("--ad", default="s8")
        q.add_argument("--yalniz", action="append")
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    return {"say": komut_say, "davranis": komut_davranis, "derle_kiyas": komut_derle_kiyas, "nesne": komut_nesne, "k2_girdi": komut_k2_girdi, "kol_fark": komut_kol_fark, "isabet": komut_isabet, "oynat": komut_oynat,
            "kiyasla": komut_kiyasla}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
