#!/usr/bin/env python3
"""T-1: tip adımının (XTRIDE; ``_feedback_typing_extras.run_xtride_typing``) değiştirdiği bildirimler.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/T1.md``; ön kayıt ``gerikurma/T-1_on_kayit.md``.
Ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz; hazır koşu köklerini okur. Depoya yalnız sayı
ve sınıf girer: ad / tip dökümü koşu kökünün ``ozet/`` dizinine yazılır.

Üç sürüm, bir ikilinin ilk yinelemesi (``reconstructed/``):

* ``S`` = taban kolunun ``src`` (c_namer'ın çıktısı, tip adımlarından önce);
* ``R`` = tip adımı kapalı kolun ``typed`` (yalnız ``c_type_recoverer``);
* ``X`` = taban kolunun ``typed`` (``c_type_recoverer`` + XTRIDE).

S → X arasında tipi değişen her yerel bildirim bir adıma bağlanır: S ≠ R = X → ``c_type_recoverer``;
S = R ≠ X → ``xtride``; S ≠ R ≠ X → ``ikisi``. XTRIDE değişikliğinin çıkarım kaynağı, adımın kendisi
``R`` üstünde yeniden oynatılarak bulunur (oynatmanın ``X``'i bayt bayt verdiği ayrıca sayılır).

Alt komutlar
------------
* ``degisim``: yukarıdaki sayım + sınıf tablosu (eski → yeni tip, kaynak, jenerik ad); ayrıca son
  aşamada (``annotated``) iki kol arasında tipi farklı bildirim sayısı.
* ``isabet``: Debian ikililerinde (dbgsym) XTRIDE'ın değiştirdiği her bildirim ↔ DWARF tipi; değişken
  depolamadan eşlenir (``ad_bagi_olc``'un eşlemesi). Üç düzey: sınıf, genişlik + işaret, tam tip.
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import math
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: GK-AS3'ün bağ / DWARF betiği (depolama → yer, DWARF ayrıştırma, dbgsym eşlemesi): içe aktarılır.
AB = _modul("ad_bagi_olc_t1", DEPO / "scripts" / "arge" / "gerikurma" / "ad_bagi_olc.py")
S8, S8_DEBIAN, DBGSYM_ESLEME = AB.S8, AB.S8_DEBIAN, AB.DBGSYM_ESLEME

#: A-14 eşiği (tek tanım ``naming_labels``) ve Wilson (tek tanım ``yerel_ad_olcumu``).
from karadul.core.naming_labels import AD_ESIGI  # noqa: E402
from karadul.core.yerel_ad_olcumu import wilson_alt  # noqa: E402

ADIM_RECOVERER, ADIM_XTRIDE, ADIM_IKISI = "c_type_recoverer", "xtride", "ikisi"
#: Tip sınıfları: isaretci, tamsayi, kayan, yapi, dizi, islev, bilgisiz (``undefinedN``), bilinmiyor.

# ---------------------------------------------------------------------------
# saf işlevler: bildirim ayrıştırma
# ---------------------------------------------------------------------------
_ANAHTAR = frozenset({"return", "goto", "break", "continue", "case", "default", "else", "do",
                      "typedef", "extern", "if", "while", "for", "switch", "sizeof"})
_YASAK_KARAKTER = set("=()+-/%<>!&|^?:,{}\"'")
_BILDIRIM_GOVDE = re.compile(r"^(?P<tip>.*?[\w*\s])(?P<ad>[A-Za-z_]\w*)\s*(?P<dizi>(?:\[[^\]]*\]\s*)*)$")


def tip_normal(tip: str) -> str:
    """Bildirim tipinin tek biçimi: boşluklar sıkışık, yıldızlar sonda (``void*`` = ``void *``)."""
    t = re.sub(r"\s+", " ", tip).strip()
    yildiz = t.count("*")
    taban = re.sub(r"\s*\*\s*", " ", t).strip()
    return taban + (" " + "*" * yildiz if yildiz else "")


def bildirim_coz(satir: str) -> tuple[str, str] | None:
    """Girintili tek bildirim satırı → ``(ad, normal tip)``; bildirim değilse None.

    Ghidra biçimi: ``  undefined8 local_20;``, ``  char *pcVar1;``, ``  void * uVar1;`` (XTRIDE),
    ``  undefined1 auStack_48 [32];``. Atama, çağrı, deyim (``return x;``) bildirim değildir.
    """
    if not satir[:1].isspace():
        return None
    s = satir.strip()
    if not s.endswith(";"):
        return None
    govde = s[:-1].strip()
    if not govde or any(c in _YASAK_KARAKTER for c in govde):
        return None
    m = _BILDIRIM_GOVDE.match(govde)
    if not m:
        return None
    tip = m.group("tip").strip()
    if not tip or not re.match(r"^[A-Za-z_]", tip):
        return None
    if tip.split()[0].rstrip("*") in _ANAHTAR:
        return None
    if m.group("dizi").strip():
        tip = tip + " " + m.group("dizi").strip()
    return m.group("ad"), tip_normal(tip)


def bildirimler(metin: str) -> tuple[dict[str, str], int]:
    """Bir işlev dosyasının yerel bildirimleri: ad → tip (ilk geçiş) ve yinelenen ad sayısı."""
    d: dict[str, str] = {}
    yineleme = 0
    for satir in metin.splitlines():
        b = bildirim_coz(satir)
        if b is None:
            continue
        if b[0] in d:
            yineleme += 1
            continue
        d[b[0]] = b[1]
    return d, yineleme


def adim_bagla(s: str | None, r: str | None, x: str | None) -> str | None:
    """S → X değişikliğinin adımı (yukarıdaki kural); değişiklik yoksa None, R'de ad yoksa ``eslenemedi``."""
    if s is None or x is None or s == x:
        return None
    if r is None:
        return "eslenemedi"
    if s != r and r == x:
        return ADIM_RECOVERER
    if s == r and r != x:
        return ADIM_XTRIDE
    return ADIM_IKISI


# ---------------------------------------------------------------------------
# saf işlevler: tip sınıfı (Ghidra / XTRIDE tarafı)
# ---------------------------------------------------------------------------
#: ad → (genişlik bayt, işaret: "s" / "u" / "?")
_TAMSAYI = {
    "char": (1, "?"), "uchar": (1, "u"), "byte": (1, "u"), "schar": (1, "s"), "bool": (1, "u"),
    "_Bool": (1, "u"), "unsigned char": (1, "u"), "signed char": (1, "s"),
    "short": (2, "s"), "ushort": (2, "u"), "unsigned short": (2, "u"), "word": (2, "u"),
    "int": (4, "s"), "uint": (4, "u"), "unsigned int": (4, "u"), "unsigned": (4, "u"), "dword": (4, "u"),
    "long": (8, "s"), "ulong": (8, "u"), "unsigned long": (8, "u"), "long long": (8, "s"),
    "longlong": (8, "s"), "ulonglong": (8, "u"), "unsigned long long": (8, "u"), "qword": (8, "u"),
    "size_t": (8, "u"), "ssize_t": (8, "s"), "off_t": (8, "s"), "time_t": (8, "s"),
    "pid_t": (4, "s"), "uid_t": (4, "u"), "gid_t": (4, "u"), "clock_t": (8, "s"),
    "BOOL": (4, "s"), "DWORD": (4, "u"), "WORD": (2, "u"), "BYTE": (1, "u"),
}
for _n in (8, 16, 32, 64):
    _TAMSAYI[f"int{_n}_t"] = (_n // 8, "s")
    _TAMSAYI[f"uint{_n}_t"] = (_n // 8, "u")
_KAYAN = {"float": 4, "double": 8, "long double": 16, "float10": 10}
_UNDEFINED = re.compile(r"^undefined(\d*)$")


def ghidra_sinif(tip: str) -> dict:
    """Bildirim tipi → {sinif, genislik, isaret, tam}. ``tam`` karşılaştırma için tek biçim."""
    t = tip_normal(tip)
    t = re.sub(r"^(const|volatile) ", "", t)
    if "[" in t:
        return {"sinif": "dizi", "genislik": None, "isaret": None, "tam": t}
    if t.endswith("*"):
        taban = t.rstrip("* ").strip()
        taban = re.sub(r"^(const|volatile) ", "", taban)
        return {"sinif": "isaretci", "genislik": 8, "isaret": None, "tam": "ptr(" + _tam_taban(taban) + ")"}
    m = _UNDEFINED.match(t)
    if m:
        n = int(m.group(1) or 1)
        return {"sinif": "bilgisiz", "genislik": n, "isaret": None, "tam": f"undefined{n}"}
    if t in _TAMSAYI:
        w, s = _TAMSAYI[t]
        return {"sinif": "tamsayi", "genislik": w, "isaret": s, "tam": _tam_int(w, s)}
    if t in _KAYAN:
        return {"sinif": "kayan", "genislik": _KAYAN[t], "isaret": None, "tam": f"float{_KAYAN[t] * 8}"}
    if t == "void":
        return {"sinif": "bilinmiyor", "genislik": None, "isaret": None, "tam": "void"}
    return {"sinif": "yapi", "genislik": None, "isaret": None, "tam": "agg(" + t.replace("struct ", "") + ")"}


def gosterilen_genislik(tip: str) -> int | None:
    """İşaretçinin gösterdiği tipin genişliği (işaretçi aritmetiğinin adımı); işaretçi değilse None.

    Ghidra'nın düz ``undefined``'ı 1 bayttır; ``undefinedN`` N bayt; gösterilen işaretçi 8.
    """
    t = tip_normal(tip)
    if not t.endswith("*"):
        return None
    taban = t[:-1].strip()
    taban = re.sub(r"^(const|volatile) ", "", taban)
    if taban.endswith("*"):
        return 8
    m = _UNDEFINED.match(taban)
    if m:
        return int(m.group(1) or 1)
    if taban in _TAMSAYI:
        return _TAMSAYI[taban][0]
    if taban in _KAYAN:
        return _KAYAN[taban]
    return None


def _tam_int(w: int, s: str) -> str:
    if w == 1:
        return "char8"          # işaret karakter tiplerinde ABI'ye bağlı (AArch64'te char işaretsiz)
    return f"{'u' if s == 'u' else 's' if s == 's' else '?'}int{w * 8}"


def _tam_taban(taban: str) -> str:
    """İşaretçinin gösterdiği tipin tek biçimi (``void`` / tamsayı / kayan / ad)."""
    if taban == "void":
        return "void"
    if taban.endswith("*"):
        return "ptr(" + _tam_taban(taban.rstrip("* ").strip()) + ")"
    if taban in _TAMSAYI:
        return _tam_int(*_TAMSAYI[taban])
    if taban in _KAYAN:
        return f"float{_KAYAN[taban] * 8}"
    m = _UNDEFINED.match(taban)
    if m:
        return f"undefined{m.group(1) or 1}"
    return "agg(" + taban.replace("struct ", "") + ")"


# ---------------------------------------------------------------------------
# saf işlevler: DWARF tipi
# ---------------------------------------------------------------------------
def _attr_ad(d: dict) -> str | None:
    v = d["attr"].get("DW_AT_name")
    if v is None:
        return None
    m = re.search(r'"(.*)"\)?$', v)
    return m.group(1) if m else None


def _boyut(d: dict) -> int | None:
    v = d["attr"].get("DW_AT_byte_size")
    if v is None:
        return None
    m = re.search(r"\((0x[0-9a-fA-F]+|\d+)", "(" + v)
    try:
        return int(m.group(1), 0) if m else None
    except ValueError:
        return None


def _ref(deger: str) -> tuple[str, int] | None:
    """Başvuru değeri → (uzay, ofset): ``ad_bagi_olc._ref`` + ``DW_FORM_ref_addr`` (``0x… "ad"``)."""
    r = AB._ref(deger)
    if r is not None:
        return r
    m = re.match(r"^\s*(0x[0-9a-fA-F]+)\b", deger)
    return ("", int(m.group(1), 16)) if m else None


def die_tipi(uzaylar: dict, uzay: str, off: int, derinlik: int = 0) -> tuple | None:
    """Değişken DIE'sinin tip DIE'si (abstract_origin zinciri izlenir) → (uzay, ofset) ya da None."""
    d = (uzaylar.get(uzay) or {}).get(off)
    if d is None or derinlik > 8:
        return None
    if "DW_AT_type" in d["attr"]:
        r = _ref(d["attr"]["DW_AT_type"])
        if r is None:
            return None
        return ("alt" if r[0] == "alt" else uzay, r[1])
    for a in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if a in d["attr"]:
            r = _ref(d["attr"][a])
            if r is None:
                return None
            return die_tipi(uzaylar, "alt" if r[0] == "alt" else uzay, r[1], derinlik + 1)
    return None


_SARMAL = ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type",
           "DW_TAG_atomic_type")


def dwarf_sinif(uzaylar: dict, ref: tuple | None, derinlik: int = 0) -> dict:
    """Tip DIE'si → {sinif, genislik, isaret, tam, adlar}; ``adlar`` takma ad zincirindeki adlar."""
    bos = {"sinif": "bilinmiyor", "genislik": None, "isaret": None, "tam": "void", "adlar": []}
    if ref is None or derinlik > 16:
        return bos
    uzay, off = ref
    d = (uzaylar.get(uzay) or {}).get(off)
    if d is None:
        return bos
    tag = d["tag"]
    alt = None
    if "DW_AT_type" in d["attr"]:
        r = _ref(d["attr"]["DW_AT_type"])
        if r is not None:
            alt = ("alt" if r[0] == "alt" else uzay, r[1])
    if tag in _SARMAL:
        s = dwarf_sinif(uzaylar, alt, derinlik + 1)
        ad = _attr_ad(d)
        if ad:
            s = dict(s, adlar=[ad] + s["adlar"])
        return s
    if tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
        ic = dwarf_sinif(uzaylar, alt, derinlik + 1)
        return {"sinif": "isaretci", "genislik": _boyut(d) or 8, "isaret": None,
                "tam": "ptr(" + ic["tam"] + ")", "adlar": [], "gosterilen_adlar": ic["adlar"],
                "gosterilen_genislik": ic["genislik"] if ic["sinif"] != "isaretci" else 8,
                "gosterilen_sinif": ic["sinif"]}
    if tag == "DW_TAG_base_type":
        w = _boyut(d)
        enc = d["attr"].get("DW_AT_encoding", "")
        if "float" in enc:
            return {"sinif": "kayan", "genislik": w, "isaret": None, "tam": f"float{(w or 0) * 8}",
                    "adlar": [_attr_ad(d)] if _attr_ad(d) else []}
        isaret = "s" if ("DW_ATE_signed" in enc and "unsigned" not in enc) else "u"
        return {"sinif": "tamsayi", "genislik": w, "isaret": isaret, "tam": _tam_int(w or 0, isaret),
                "adlar": [_attr_ad(d)] if _attr_ad(d) else []}
    if tag == "DW_TAG_enumeration_type":
        w = _boyut(d)
        isaret = "?"
        if alt is not None:
            a = dwarf_sinif(uzaylar, alt, derinlik + 1)
            isaret = a.get("isaret") or "?"
        return {"sinif": "tamsayi", "genislik": w, "isaret": isaret, "tam": _tam_int(w or 0, isaret),
                "adlar": [_attr_ad(d)] if _attr_ad(d) else []}
    if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
        ad = _attr_ad(d) or "?"
        return {"sinif": "yapi", "genislik": _boyut(d), "isaret": None, "tam": f"agg({ad})", "adlar": [ad]}
    if tag == "DW_TAG_array_type":
        return {"sinif": "dizi", "genislik": None, "isaret": None, "tam": "dizi", "adlar": []}
    if tag == "DW_TAG_subroutine_type":
        return {"sinif": "islev", "genislik": None, "isaret": None, "tam": "islev", "adlar": []}
    return bos


def yargi(eski: dict, yeni: dict, kaynak: dict) -> dict:
    """Eski (Ghidra) ve yeni (adım) tipin kaynak tipe göre üç düzeyde doğruluğu.

    sınıf: aynı sınıf (``bilgisiz`` hiçbir sınıfa doğru sayılmaz). genişlik + işaret: sınıf doğru, genişlik
    aynı, iki tarafta da bilinen işaret aynı. tam: ``tam`` biçimi aynı ya da işaretçinin gösterdiği adın
    kaynağın takma ad zincirinde geçmesi.
    """
    def dogru(t: dict) -> dict:
        sinif = t["sinif"] == kaynak["sinif"] and t["sinif"] not in ("bilgisiz", "bilinmiyor")
        gen = sinif and (kaynak["genislik"] is None or t["genislik"] == kaynak["genislik"]) and not (
            t.get("isaret") in ("s", "u") and kaynak.get("isaret") in ("s", "u") and t["isaret"] != kaynak["isaret"])
        tam = gen and (t["tam"] == kaynak["tam"] or _ad_zincirde(t, kaynak))
        return {"sinif": sinif, "genislik": gen, "tam": tam}
    return {"eski": dogru(eski), "yeni": dogru(yeni)}


def _ad_zincirde(t: dict, kaynak: dict) -> bool:
    m = re.match(r"^ptr\(agg\((.+)\)\)$", t["tam"])
    if m:
        return m.group(1) in (kaynak.get("gosterilen_adlar") or [])
    m = re.match(r"^agg\((.+)\)$", t["tam"])
    if m:
        return m.group(1) in (kaynak.get("adlar") or [])
    return False


def goz(e: bool, y: bool) -> str:
    """Dört göz: ``dd`` (doğru → doğru), ``dy``, ``yd``, ``yy``."""
    return ("d" if e else "y") + ("d" if y else "y")


def kesinlik(sayac: collections.Counter) -> dict:
    """Adımın yeni tipinin kesinliği: (yd + dd) / yargılanan; Wilson alt; A-14 eşiği."""
    n = sum(sayac[g] for g in ("dd", "dy", "yd", "yy"))
    d = sayac["dd"] + sayac["yd"]
    w = wilson_alt(d, n) if n else None
    return {"n": n, "dogru": d, "wilson_alt": None if w is None else round(w, 4),
            "a14_gecer": bool(w is not None and w >= AD_ESIGI)}


# ---------------------------------------------------------------------------
# XTRIDE yeniden oynatma (ürünün dosya başına mantığı; ürün işlevi varsa o kullanılır)
# ---------------------------------------------------------------------------
def xtride_oynat(metin: str, typer, kip: str | None = None) -> tuple[str, list[dict]]:
    """``run_xtride_typing``'in bir dosyaya yaptığı: (yeni metin, değişiklik listesi).

    Ürün ``xtride_dosya_uygula`` sağlıyorsa (T-1 onarımı) o çağrılır (``kip`` iletilir); yoksa bugünkü
    mantığın kopyası (yalnız ölçüm; ürün davranışını tanımlamaz).
    """
    try:
        from karadul.pipeline.steps import _feedback_typing_extras as FX
    except Exception:  # pragma: no cover
        FX = None
    if FX is not None and hasattr(FX, "xtride_dosya_uygula"):
        sonuc = FX.xtride_dosya_uygula(metin, typer, kip=kip or "eski")
        return sonuc.metin, list(sonuc.degisiklikler)
    from karadul.pipeline.steps._feedback_typing_extras import xtride_replacement_ok
    sonuc = typer.infer_types(metin, "")
    yeni = metin
    degisen = []
    for var, inf in sonuc.inferences.items():
        if inf.confidence < 0.50:
            continue
        pat = re.compile(r"^(\s*)(?P<old>undefined[1248]?|long|ulong)\s+" + re.escape(var) + r"(\s*[;=])",
                         re.MULTILINE)
        m = pat.search(yeni)
        if not m:
            continue
        if not xtride_replacement_ok(m.group("old"), inf.inferred_type):
            continue
        yeni = yeni[:m.start()] + f"{m.group(1)}{inf.inferred_type} {var}{m.group(3)}" + yeni[m.end():]
        degisen.append({"ad": var, "eski": m.group("old"), "yeni": inf.inferred_type, "kaynak": inf.source,
                        "guven": inf.confidence, "kanit": inf.evidence})
    return yeni, degisen


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
def calisma_alani(kok: Path, anahtar: str) -> Path | None:
    return AB.calisma_alani(kok, anahtar)


def _oku(p: Path) -> str | None:
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None


def degisim_ikili(a_ws: Path, b_ws: Path, typer, asama_son: str = "annotated") -> tuple[dict, list[dict]]:
    """Bir ikilinin S / R / X üçlüsü: sayım ve değişiklik kayıtları (ad / tip ``ozet/``'e)."""
    S, R, X = a_ws / "reconstructed" / "src", b_ws / "reconstructed" / "typed", a_ws / "reconstructed" / "typed"
    sayim = collections.Counter()
    kayit: list[dict] = []
    for xs in sorted(X.glob("*.c")):
        ad = xs.name
        s_m, r_m, x_m = _oku(S / ad), _oku(R / ad), xs.read_text(encoding="utf-8", errors="replace")
        sayim["dosya"] += 1
        if s_m is None:
            sayim["dosya_srcde_yok"] += 1
            continue
        sb, _ = bildirimler(s_m)
        rb, _ = bildirimler(r_m) if r_m is not None else ({}, 0)
        xb, yin = bildirimler(x_m)
        sayim["yinelenen_bildirim"] += yin
        sayim["bildirim_S"] += len(sb)
        oyn_degisen: dict[str, dict] = {}
        if r_m is not None:
            oyn, degisen = xtride_oynat(r_m, typer)
            oyn_degisen = {d["ad"]: d for d in degisen}
            sayim["oynatma_esit" if oyn == x_m else "oynatma_farkli"] += 1
        else:
            sayim["dosya_Rde_yok"] += 1
        for v, s_t in sb.items():
            x_t = xb.get(v)
            if x_t is None:
                sayim["ad_Xte_yok"] += 1
                continue
            adim = adim_bagla(s_t, rb.get(v), x_t)
            if adim is None:
                continue
            sayim[f"degisen:{adim}"] += 1
            sayim["degisen"] += 1
            o = oyn_degisen.get(v) or {}
            kayit.append({"dosya": xs.stem, "ad": v, "S": s_t, "R": rb.get(v), "X": x_t, "adim": adim,
                          "jenerik": bool(AB_GENERIC(v)), "kaynak": o.get("kaynak"), "guven": o.get("guven"),
                          "oynatma_ayni_tip": (tip_normal(o["yeni"]) == x_t) if o else None})
    # son aşama (iki kolun aynı aşaması): tipi farklı bildirim
    A_son, B_son = a_ws / "reconstructed" / asama_son, b_ws / "reconstructed" / asama_son
    for af in sorted(A_son.glob("*.c")):
        bm = _oku(B_son / af.name)
        if bm is None:
            sayim["son_dosya_eslenemedi"] += 1
            continue
        ab, _ = bildirimler(af.read_text(encoding="utf-8", errors="replace"))
        bb, _ = bildirimler(bm)
        for v, t in ab.items():
            if v in bb and bb[v] != t:
                sayim["son_asama_tip_farki"] += 1
                if AB_GENERIC(v):
                    sayim["son_asama_tip_farki_jenerik"] += 1
    return dict(sayim), kayit


def AB_GENERIC(ad: str) -> bool:
    from karadul.reconstruction.xtride_typer import _GENERIC_VAR_RE
    return bool(_GENERIC_VAR_RE.match(ad))


def sinif_tablosu(kayit: list[dict]) -> dict:
    """Eski → yeni tip sınıfı (adım başına), kaynak, jenerik ad, genişlik / işaret değişimi."""
    t: dict = collections.defaultdict(collections.Counter)
    for k in kayit:
        e, y = ghidra_sinif(k["S"] if k["adim"] != ADIM_XTRIDE else k["R"]), ghidra_sinif(k["X"])
        eski_tip = k["R"] if k["adim"] == ADIM_XTRIDE else k["S"]
        t[f"adim:{k['adim']}"]["toplam"] += 1
        t[f"adim:{k['adim']}"][f"{eski_tip} -> {k['X']}"] += 1
        t[f"sinif:{k['adim']}"][f"{e['sinif']} -> {y['sinif']}"] += 1
        gen_degisti = e["genislik"] is not None and y["genislik"] is not None and e["genislik"] != y["genislik"]
        isaret_degisti = (e.get("isaret") in ("s", "u") and y.get("isaret") in ("s", "u")
                          and e["isaret"] != y["isaret"])
        ge, gy = gosterilen_genislik(eski_tip), gosterilen_genislik(k["X"])
        t[f"genislik_isaret:{k['adim']}"]["genislik_degisti" if gen_degisti else "genislik_ayni"] += 1
        t[f"genislik_isaret:{k['adim']}"]["isaret_degisti" if isaret_degisti else "isaret_degismedi"] += 1
        if ge is not None and gy is not None and ge != gy:
            t[f"genislik_isaret:{k['adim']}"]["gosterilen_genislik_degisti"] += 1
            t[f"gosterilen_genislik:{k['adim']}"][f"{eski_tip} -> {k['X']}"] += 1
        if k["adim"] == ADIM_XTRIDE:
            t["xtride_kaynak"][k["kaynak"] or "oynatmada_yok"] += 1
            t["xtride_jenerik"]["jenerik" if k["jenerik"] else "jenerik_degil"] += 1
    return {k: dict(v.most_common()) for k, v in sorted(t.items())}


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def komut_degisim(args) -> int:
    from karadul.reconstruction.xtride_typer import XTrideTyper
    typer = XTrideTyper()
    a_ad, a_kok = args.a.split("=", 1)
    b_ad, b_kok = args.b.split("=", 1)
    ozet, hepsi = {}, []
    for anahtar in args.yalniz or S8:
        aw, bw = calisma_alani(Path(a_kok), anahtar), calisma_alani(Path(b_kok), anahtar)
        if aw is None or bw is None:
            ozet[anahtar] = {"durum": "calisma_alani_yok"}
            continue
        s, k = degisim_ikili(aw, bw, typer)
        for x in k:
            x["ikili"] = anahtar
        hepsi.extend(k)
        ozet[anahtar] = {"sayim": s, "sinif": sinif_tablosu(k)}
        print(anahtar, json.dumps({x: s.get(x, 0) for x in ("degisen", "degisen:xtride", "degisen:c_type_recoverer",
                                                              "degisen:ikisi", "degisen:eslenemedi",
                                                              "oynatma_esit", "oynatma_farkli",
                                                              "son_asama_tip_farki")}, ensure_ascii=False))
    toplam = collections.Counter()
    for v in ozet.values():
        toplam.update(v.get("sayim") or {})
    ozet_t = {"a": args.a, "b": args.b, "toplam": dict(toplam), "sinif_toplam": sinif_tablosu(hepsi),
              "ikili": ozet}
    cikti = Path(args.cikti)
    _yaz(cikti / f"degisim_{args.ad}.json", ozet_t)
    _yaz(cikti / f"degisim_{args.ad}_kayit.json", hepsi)   # ad / tip dökümü: yalnız koşu kökünde
    print("TOPLAM", json.dumps({x: toplam.get(x, 0) for x in sorted(toplam) if x.startswith(("degisen", "oynatma", "son_"))},
                               ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# isabet
# ---------------------------------------------------------------------------
def dwarf_yukle_tipli(dsym: Path) -> tuple[dict, dict]:
    """dbgsym (+ dwz) → (low_pc → işlev kaydı, uzaylar). ``ad_bagi_olc.dwarf_yukle``'nin tipli hâli."""
    ek = AB.IO.dwz_ek_dosyasi(dsym)
    ana = AB.dwarf_metin_ayristir(AB._dwarfdump("--debug-info", "-v", str(dsym)))
    alt = AB.dwarf_metin_ayristir(AB._dwarfdump("--debug-info", "-v", str(ek))) if ek else None
    alt_str = AB.dizgi_tablosu(AB._dwarfdump("--debug-str", str(ek))) if ek else {}
    return AB.dwarf_islevleri(ana, alt, alt_str), {"": ana, "alt": alt or {}}


def ters_ad_haritasi(ws: Path) -> dict[str, dict[str, str]]:
    """``src/naming_map.json`` ``per_function`` (Ghidra adı → ad) → işlev → ad → Ghidra adı (tekse)."""
    p = ws / "reconstructed" / "src" / "naming_map.json"
    if not p.is_file():
        return {}
    pf = (json.loads(p.read_text(encoding="utf-8")).get("per_function") or {})
    sonuc: dict[str, dict[str, str]] = {}
    for f, h in pf.items():
        say = collections.Counter((h or {}).values())
        sonuc[f] = {ad: g for g, ad in (h or {}).items() if say[ad] == 1}
    return sonuc


def isabet_ikili(anahtar: str, kayit: list[dict], ws: Path, dsym: Path) -> tuple[dict, list[dict]]:
    dwarf, uzaylar = dwarf_yukle_tipli(dsym)
    pcode_p = ws / "static" / "ghidra_output" / "pcode.jsonl"
    pcode = [json.loads(s) for s in pcode_p.read_text(encoding="utf-8").splitlines() if s.strip()]
    adresler = AB.islev_adresleri(pcode)
    vars_adres = {(s.get("n"), s.get("a")): s.get("vars") or [] for s in pcode}
    pa = {int(s["a"], 16) for s in pcode if s.get("a")}
    ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in pa))
    uretim = AB.IO._derleyici_simgeleri(dsym, ofset)
    ters = ters_ad_haritasi(ws)
    sonuc = []
    for k in kayit:
        r = dict(k)
        a = adresler.get(k["dosya"]) or []
        if len(a) != 1:
            r["durum"] = "yargilanamayan:islev_adresi"
        else:
            adr = int(a[0], 16)
            fn = dwarf.get(adr - ofset)
            vars_ = vars_adres[(k["dosya"], a[0])]
            # c_namer'ın adını verdiği değişken: koddaki ad → Ghidra adı (``src/naming_map.json``)
            g_ad = k["ad"]
            if not any(v.get("name") == g_ad for v in vars_):
                g_ad = (ters.get(k["dosya"]) or {}).get(g_ad, g_ad)
            r["ghidra_adi_esleme"] = g_ad != k["ad"]
            if fn is None:
                r["durum"] = "yargilanamayan:dwarf_islevi_yok"
            elif adr in uretim:
                r["durum"] = "yargilanamayan:derleyici_klonu"
            else:
                kim, neden, depo = AB.degisken_kimligi(vars_, g_ad)
                if kim is None:
                    r["durum"] = f"yargilanamayan:kimlik_{neden}"
                else:
                    durum, die, _kad = AB.dwarf_esle(AB.tur(g_ad), AB.ghidra_yer(depo), fn)
                    r["durum"] = durum
                    if durum == "eslendi":
                        kt = dwarf_sinif(uzaylar, die_tipi(uzaylar, "", die))
                        eski = ghidra_sinif(k["R"] if k["adim"] == ADIM_XTRIDE else k["S"])
                        yeni = ghidra_sinif(k["X"])
                        r["kaynak_tip"] = {x: kt.get(x) for x in ("sinif", "genislik", "isaret", "tam",
                                                                  "gosterilen_genislik")}
                        r["yargi"] = yargi(eski, yeni, kt)
                        r["eski_sinif"], r["yeni_sinif"] = eski["sinif"], yeni["sinif"]
        sonuc.append(r)
    return {"ofset": hex(ofset), "dwarf_islev": len(dwarf)}, sonuc


def isabet_tablosu(yargilar: list[dict]) -> dict:
    """Satır = (adım, eski tip → yeni tip) ve (adım, eski sınıf → yeni sınıf); düzey başına dört göz."""
    t: dict = {}
    for r in yargilar:
        satirlar = [f"adim:{r['adim']}", f"tip:{r['adim']}:{(r['R'] if r['adim'] == ADIM_XTRIDE else r['S'])} -> {r['X']}"]
        if r.get("kaynak"):
            satirlar.append(f"kaynak:{r['adim']}:{r['kaynak']}")
        if "yargi" in r:
            satirlar.append(f"sinif:{r['adim']}:{r['eski_sinif']} -> {r['yeni_sinif']}")
        for s in satirlar:
            e = t.setdefault(s, {"n": 0, "yargilanamayan": collections.Counter(),
                                 **{d: collections.Counter() for d in ("sinif", "genislik", "tam")}})
            e["n"] += 1
            if "yargi" not in r:
                e["yargilanamayan"][r["durum"]] += 1
                continue
            for d in ("sinif", "genislik", "tam"):
                e[d][goz(r["yargi"]["eski"][d], r["yargi"]["yeni"][d])] += 1
    cikti = {}
    for s, e in sorted(t.items()):
        cikti[s] = {"n": e["n"], "yargilanamayan": sum(e["yargilanamayan"].values()),
                    "yargilanamayan_neden": dict(e["yargilanamayan"]),
                    **{d: {"goz": dict(e[d]), "kesinlik": kesinlik(e[d])} for d in ("sinif", "genislik", "tam")}}
    return cikti


def komut_isabet(args) -> int:
    kayit = json.loads(Path(args.kayit).read_text(encoding="utf-8"))
    esleme = json.loads(Path(DBGSYM_ESLEME).read_text(encoding="utf-8"))
    hepsi, kunye = [], {}
    adimlar = set(args.adim or [ADIM_XTRIDE])
    for anahtar in args.yalniz or S8_DEBIAN:
        k = [x for x in kayit if x.get("ikili") == anahtar and x["adim"] in adimlar]
        ws = calisma_alani(Path(args.kok), anahtar)
        if ws is None:
            kunye[anahtar] = "calisma_alani_yok"
            continue
        kun, y = isabet_ikili(anahtar, k, ws, Path(esleme[anahtar]["debug"]))
        kunye[anahtar] = kun
        hepsi.extend(y)
        tb = isabet_tablosu(y).get(f"adim:{ADIM_XTRIDE}") or {}
        print(anahtar, "n", len(k), "sinif", json.dumps((tb.get("sinif") or {}).get("goz"), ensure_ascii=False),
              "yargilanamayan", tb.get("yargilanamayan"))
    tablo = isabet_tablosu(hepsi)
    cikti = Path(args.cikti)
    _yaz(cikti / f"isabet_{args.ad}.json", {"kunye": kunye, "tablo": tablo,
                                             "ikili": {a: isabet_tablosu([r for r in hepsi if r["ikili"] == a])
                                                       .get(f"adim:{ADIM_XTRIDE}") for a in kunye}})
    _yaz(cikti / f"isabet_{args.ad}_yargi.json", hepsi)   # ad / tip dökümü: yalnız koşu kökünde
    for s in sorted(tablo):
        if s.startswith(("adim:", "sinif:")):
            e = tablo[s]
            print(s, "n", e["n"], "yargilanamayan", e["yargilanamayan"],
                  "sinif", e["sinif"]["goz"], e["sinif"]["kesinlik"])
    return 0


# ---------------------------------------------------------------------------
# isaretci: gösterilen genişliği değişen bildirimler (``undefined *`` → ``uint64_t *``)
# ---------------------------------------------------------------------------
def adim_kullanimi(metin: str, ad: str) -> dict[str, int]:
    """Değişkenin gövdedeki kullanımı: işaretçi aritmetiği / indisleme (adımı etkiler) ve öbürü.

    Bildirim satırı sayılmaz. ``v + k``, ``k + v``, ``v - k``, ``v++``, ``++v``, ``v += k``, ``v[i]``.
    """
    v = re.escape(ad)
    desen = {
        "indis": re.compile(r"\b" + v + r"\s*\["),
        "artirma": re.compile(r"\b" + v + r"\s*(?:\+\+|--)|(?:\+\+|--)\s*" + v + r"\b"),
        "bilesik_atama": re.compile(r"\b" + v + r"\s*[+\-]="),
        "toplama_cikarma": re.compile(r"\b" + v + r"\s*[+\-](?![>=+\-])|(?<![+\-])[+\-]\s*" + v + r"\b(?!\s*\[)"),
    }
    say = collections.Counter()
    for satir in metin.splitlines():
        b = bildirim_coz(satir)
        if b is not None and b[0] == ad:
            continue
        for k, d in desen.items():
            say[k] += len(d.findall(satir))
    return dict(say)


def komut_isaretci(args) -> int:
    kayit = json.loads(Path(args.kayit).read_text(encoding="utf-8"))
    yargilar = {(r["ikili"], r["dosya"], r["ad"]): r
                for r in json.loads(Path(args.yargi).read_text(encoding="utf-8"))} if args.yargi else {}
    secilen = [k for k in kayit if k["adim"] in (ADIM_RECOVERER, ADIM_IKISI)
               and gosterilen_genislik(k["S"]) is not None and gosterilen_genislik(k["X"]) is not None
               and gosterilen_genislik(k["S"]) != gosterilen_genislik(k["X"])]
    say = collections.Counter()
    dwarf_gen = collections.Counter()
    dwarf_sinif_ = collections.Counter()
    liste = []
    for k in secilen:
        ws = calisma_alani(Path(args.kok), k["ikili"])
        metin = _oku(ws / "reconstructed" / "typed" / f"{k['dosya']}.c") if ws else None
        kul = adim_kullanimi(metin or "", k["ad"])
        aritmetik = sum(kul.values()) > 0
        say["aritmetik_ya_da_indis" if aritmetik else "yalniz_baska_kullanim"] += 1
        y = yargilar.get((k["ikili"], k["dosya"], k["ad"])) or {}
        kt = y.get("kaynak_tip")
        if kt:
            dwarf_sinif_[kt["sinif"]] += 1
            if kt["sinif"] == "isaretci":
                dwarf_gen[str(kt.get("gosterilen_genislik"))] += 1
                if aritmetik:
                    say[f"aritmetik_ve_dwarf_gosterilen_{kt.get('gosterilen_genislik')}"] += 1
        else:
            dwarf_sinif_["yargilanamayan"] += 1
        liste.append({"ikili": k["ikili"], "dosya": k["dosya"], "ad": k["ad"], "S": k["S"], "X": k["X"],
                      "kullanim": kul, "dwarf": kt, "durum": y.get("durum")})
    ozet = {"bildirim": len(secilen), "islev": len({(k["ikili"], k["dosya"]) for k in secilen}),
            "ikili": dict(collections.Counter(k["ikili"] for k in secilen)),
            "gecis": dict(collections.Counter(f"{k['S']} -> {k['X']}" for k in secilen)),
            "kullanim": dict(say), "dwarf_sinif": dict(dwarf_sinif_), "dwarf_gosterilen_genislik": dict(dwarf_gen)}
    _yaz(Path(args.cikti) / f"isaretci_{args.ad}.json", ozet)
    _yaz(Path(args.cikti) / f"isaretci_{args.ad}_liste.json", liste)   # işlev listesi: yalnız koşu kökünde
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# t2: ``olculmus`` kipin ``typed`` çıktısı, ürünün dosya işleviyle R üstünde yeniden oynatılarak
# ---------------------------------------------------------------------------
def komut_t2(args) -> int:
    """R (adım kapalı kol) üstünde ``olculmus`` kip → T2'nin ``typed``'ı; X (taban) ve R ile karşılaştır.

    Tablo ürünün kendi tablosudur (``XTRIDE_TIP_OLCUMU``); ``--tablo`` verilirse o JSON (``tablo`` alt
    komutunun çıktısı) kullanılır. Ürün koşusu yapmaz.
    """
    from karadul.pipeline.steps._feedback_typing_extras import xtride_dosya_uygula
    from karadul.reconstruction import xtride_typer as XT
    if args.tablo:
        t = json.loads(Path(args.tablo).read_text(encoding="utf-8"))
        XT.XTRIDE_TIP_OLCUMU = {k: tuple(v["olcum"]) for k, v in t.items()}
    typer = XT.XTrideTyper()
    x_ad, x_kok = args.x.split("=", 1)
    r_ad, r_kok = args.r.split("=", 1)
    toplam = collections.Counter()
    ikili = {}
    for anahtar in args.yalniz or S8:
        xw, rw = calisma_alani(Path(x_kok), anahtar), calisma_alani(Path(r_kok), anahtar)
        if xw is None or rw is None:
            ikili[anahtar] = "calisma_alani_yok"
            continue
        c = collections.Counter()
        for rf in sorted((rw / "reconstructed" / "typed").glob("*.c")):
            xm = _oku(xw / "reconstructed" / "typed" / rf.name)
            rm = rf.read_text(encoding="utf-8", errors="replace")
            s = xtride_dosya_uygula(rm, typer, kip="olculmus", dosya_adi=rf.stem)
            c["dosya"] += 1
            c["yazilan"] += len(s.degisiklikler)
            c["oneri"] += len(s.oneriler)
            c["T2=X"] += int(s.metin == xm)
            c["T2=R"] += int(s.metin == rm)
            c["T2=X=R"] += int(s.metin == xm == rm)
        ikili[anahtar] = dict(c)
        toplam.update(c)
        print(anahtar, dict(c))
    _yaz(Path(args.cikti) / f"t2_{args.ad}.json", {"x": args.x, "r": args.r, "tablo": XT.XTRIDE_TIP_OLCUMU,
                                                   "toplam": dict(toplam), "ikili": ikili})
    print("TOPLAM", dict(toplam))
    return 0


# ---------------------------------------------------------------------------
# tablo: ``olculmus`` kipin ölçülmüş tablosu (XTRIDE_TIP_OLCUMU) yargılardan
# ---------------------------------------------------------------------------
def olcum_tablosu(yargi_listeleri: list[list[dict]]) -> dict[str, list[int]]:
    """XTRIDE yargıları (birden çok kol) → satır → [sınıf düzeyinde doğru, yargılanan, program].

    Aynı (ikili, dosya, değişken, eski, yeni) bir kez sayılır (ön kayıt §3: kolların birleşimi).
    Satır anahtarı ürünün tanımıyla (``xtride_typer.xtride_tip_satiri``).
    """
    from karadul.reconstruction.xtride_typer import xtride_tip_satiri
    gorulen: set = set()
    say: dict[str, list] = {}
    for liste in yargi_listeleri:
        for r in liste:
            if r.get("adim") != ADIM_XTRIDE or "yargi" not in r:
                continue
            k = (r["ikili"], r["dosya"], r["ad"], r["R"], r["X"])
            if k in gorulen:
                continue
            gorulen.add(k)
            satir = xtride_tip_satiri(r["R"], r["X"])
            e = say.setdefault(satir, [0, 0, set()])
            e[0] += 1 if r["yargi"]["yeni"]["sinif"] else 0
            e[1] += 1
            e[2].add(r["ikili"])
    return {s: [d, n, len(p)] for s, (d, n, p) in sorted(say.items())}


def komut_tablo(args) -> int:
    from karadul.core.yerel_ad_olcumu import satir_gecer
    listeler = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.yargi]
    t = olcum_tablosu(listeler)
    cikti = {s: {"olcum": v, "wilson_alt": None if not v[1] else round(wilson_alt(v[0], v[1]), 4),
                 "gecer": satir_gecer(tuple(v))} for s, v in t.items()}
    _yaz(Path(args.cikti) / f"tablo_{args.ad}.json", cikti)
    for s, v in cikti.items():
        print(s, v)
    return 0


# ---------------------------------------------------------------------------
# derle: iki derleme ölçümünün (urun_onsoz_olc.py olc çıktısı) dosya dosya kıyası
# ---------------------------------------------------------------------------
def etiket_anahtari(anahtar: str) -> str:
    """S8 anahtarı → derleme ölçümünün etiketi (``debian/coreutils/cat`` → ``debian/cat``)."""
    p = anahtar.split("/")
    return f"{p[0]}/{p[-1]}"


def derle_oku(kok: Path, kol: str) -> dict[str, dict[str, dict]]:
    """``<kök>/<kol>/<etiket>/dosyalar.jsonl`` → etiket → dosya → kayıt."""
    s: dict[str, dict[str, dict]] = {}
    for d in sorted((Path(kok) / kol).iterdir()):
        f = d / "dosyalar.jsonl"
        if not f.is_file():
            continue
        et = d.name.replace("__", "/")
        s[et] = {}
        for satir in f.read_text(encoding="utf-8").splitlines():
            if satir.strip():
                x = json.loads(satir)
                s[et][x.get("dosya") or x.get("yol")] = x
    return s


def gecti(x: dict | None) -> bool:
    """Dosya K kolunda geçti: durum tamam ve hata yok (GK-AD4'ün tanımı)."""
    return bool(x) and x.get("durum") == "tamam" and x.get("hata_K") == 0


def ilk_hata(x: dict | None) -> str:
    h = (x or {}).get("hatalar") or []
    return h[0].get("sinif") or "?" if h else ((x or {}).get("durum") or "kayit_yok")


def derle_kiyas(a: dict[str, dict[str, dict]], b: dict[str, dict[str, dict]]) -> dict:
    """a → b: geçen sayıları, düşen / kazanılan dosyalar ve ilk hata sınıfları (etiket başına)."""
    sonuc = {}
    for et in sorted(set(a) | set(b)):
        da, db = a.get(et, {}), b.get(et, {})
        dusen = sorted(k for k in da if gecti(da[k]) and not gecti(db.get(k)))
        kaz = sorted(k for k in db if gecti(db[k]) and not gecti(da.get(k)))
        sonuc[et] = {"gecen_a": sum(1 for x in da.values() if gecti(x)),
                     "gecen_b": sum(1 for x in db.values() if gecti(x)),
                     "dusen": len(dusen), "kazanilan": len(kaz),
                     "dusen_ilk_hata": dict(collections.Counter(ilk_hata(db.get(k)) for k in dusen).most_common()),
                     "kazanilan_a_ilk_hata": dict(collections.Counter(ilk_hata(da.get(k)) for k in kaz).most_common()),
                     "dusen_dosyalar": dusen, "kazanilan_dosyalar": kaz}
    return sonuc


def komut_derle(args) -> int:
    a_ad, a_kok = args.a.split("=", 1)
    b_ad, b_kok = args.b.split("=", 1)
    ozet: dict = {"a": args.a, "b": args.b, "kol": {}}
    yargilar = json.loads(Path(args.yargi).read_text(encoding="utf-8")) if args.yargi else []
    kayitlar = json.loads(Path(args.kayit).read_text(encoding="utf-8")) if args.kayit else []
    for kol in args.kol:
        k = derle_kiyas(derle_oku(Path(a_kok), kol), derle_oku(Path(b_kok), kol))
        t = {x: sum(v[x] for v in k.values()) for x in ("gecen_a", "gecen_b", "dusen", "kazanilan")}
        hata = collections.Counter()
        for v in k.values():
            hata.update(v["dusen_ilk_hata"])
        kaz_hata = collections.Counter()
        for v in k.values():
            kaz_hata.update(v["kazanilan_a_ilk_hata"])
        # "doğru ama kırıyor": adımın sınıfı doğru tipi, b'de (adım kapalı) geçip a'da düşen dosyada
        # (a → b yönünde "kazanılan" = adım kapalıyken derlenen). Yalnız işlev başına dosya (ad = işlev).
        kir = collections.Counter()
        for r in yargilar:
            if r.get("adim") != args.adim:
                continue
            et = etiket_anahtari(r["ikili"])
            kaz = {Path(f).stem for f in (k.get(et) or {}).get("kazanilan_dosyalar", [])}
            if r["dosya"] not in kaz:
                continue
            if "yargi" not in r:
                kir["yargilanamayan_ve_kiriyor"] += 1
            elif r["yargi"]["yeni"]["sinif"]:
                kir["dogru_ama_kiriyor"] += 1
            else:
                kir["yanlis_ve_kiriyor"] += 1
        # kazanılan / düşen dosyada hangi adımın değişikliği var (dosya adı = işlev adı olanlar)
        dosya_adim = collections.defaultdict(set)
        for x in kayitlar:
            dosya_adim[(etiket_anahtari(x["ikili"]), x["dosya"])].add(x["adim"])
        icerik = collections.Counter()
        for et, v in k.items():
            for yon in ("kazanilan", "dusen"):
                for f in v[f"{yon}_dosyalar"]:
                    a = dosya_adim.get((et, Path(f).stem))
                    icerik[f"{yon}:" + ("+".join(sorted(a)) if a else "degisiklik_yok_ya_da_eslenemedi")] += 1
        ozet["kol"][kol] = {"toplam": t, "dusen_ilk_hata": dict(hata.most_common()),
                            "kazanilan_a_ilk_hata": dict(kaz_hata.most_common()), "kiriyor": dict(kir),
                            "dosyadaki_adim": dict(icerik),
                            "etiket": {e: {x: v[x] for x in v if not x.endswith("_dosyalar")} for e, v in k.items()}}
        print(kol, a_ad, "->", b_ad, json.dumps(t, ensure_ascii=False), "düşen hata", dict(hata.most_common(4)),
              "kazanılanın a'daki hatası", dict(kaz_hata.most_common(4)), "kırıyor", dict(kir),
              "dosyadaki adım", dict(icerik))
    _yaz(Path(args.cikti) / f"derle_{args.ad}.json", ozet)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    q = alt.add_parser("derle")
    q.add_argument("--a", required=True, help="ad=<derleme ölçümü kökü> (urun_onsoz_olc --cikti)")
    q.add_argument("--b", required=True, help="ad=<derleme ölçümü kökü>")
    q.add_argument("--kol", action="append", default=None, required=True)
    q.add_argument("--yargi", type=Path, default=None, help="isabet_<ad>_yargi.json (doğru ama kırıyor)")
    q.add_argument("--kayit", type=Path, default=None, help="degisim_<ad>_kayit.json (dosyadaki adım)")
    q.add_argument("--adim", default=ADIM_XTRIDE, choices=(ADIM_XTRIDE, ADIM_RECOVERER, ADIM_IKISI),
                   help="'doğru ama kırıyor' sayımının adımı")
    q.set_defaults(fn=komut_derle)
    q = alt.add_parser("isaretci")
    q.add_argument("--kayit", required=True, type=Path, help="degisim_<ad>_kayit.json")
    q.add_argument("--yargi", type=Path, default=None, help="isabet_<ad>_yargi.json (DWARF)")
    q.add_argument("--kok", required=True, type=Path, help="taban kolun kökü (typed)")
    q.set_defaults(fn=komut_isaretci)
    q = alt.add_parser("t2")
    q.add_argument("--x", required=True, help="taban kol: ad=<kök> (typed)")
    q.add_argument("--r", required=True, help="adım kapalı kol: ad=<kök> (typed)")
    q.add_argument("--tablo", type=Path, default=None, help="tablo_<ad>.json (yoksa ürünün tablosu)")
    q.set_defaults(fn=komut_t2)
    q = alt.add_parser("tablo")
    q.add_argument("--yargi", action="append", required=True, type=Path, help="isabet_<ad>_yargi.json")
    q.set_defaults(fn=komut_tablo)
    q = alt.add_parser("degisim")
    q.add_argument("--a", required=True, help="taban kol: ad=<kök> (src ve typed)")
    q.add_argument("--b", required=True, help="tip adımı kapalı kol: ad=<kök> (typed)")
    q.set_defaults(fn=komut_degisim)
    q = alt.add_parser("isabet")
    q.add_argument("--kayit", required=True, type=Path, help="degisim_<ad>_kayit.json")
    q.add_argument("--kok", required=True, type=Path, help="taban kolun kökü (pcode.jsonl)")
    q.add_argument("--adim", action="append", choices=(ADIM_XTRIDE, ADIM_RECOVERER, ADIM_IKISI))
    q.set_defaults(fn=komut_isabet)
    for q in alt.choices.values():
        q.add_argument("--cikti", required=True, type=Path)
        q.add_argument("--ad", required=True)
        q.add_argument("--yalniz", action="append")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
