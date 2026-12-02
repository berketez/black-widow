#!/usr/bin/env python3
"""GK-AS3: ad bağı kayma ölçümü — imza işleme açılınca kurtarılan adlar yanlış değişkene gidiyor mu.

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-AS3_on_kayit.md``. Ürün koduna dokunmaz,
ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz; yalnız hazır koşu köklerini okur.

Bağ = (kayıt, işlev adı, Ghidra anahtarı) → kurtarılan ad. Kayıtlar:

* ``R1``: ``reconstructed/param_naming_map.json`` → ``functions[f].renames`` (``SemanticParameterNamer``);
  kanal = ``names[g].source``.
* ``R2``: ``reconstructed/src/naming_map.json`` → ``per_function[f]`` (c_namer + ad birleştirici);
  kanal = ``reconstructed/src/naming_provenance.json`` → ``per_function[f][g].strategy``.

Değişken kimliği Ghidra adından DEĞİL depolamadan kurulur: (işlev giriş adresi, tür, alan, ofset);
kaynak ``static/ghidra_output/pcode.jsonl`` (``vars[].storage`` = yüksek değişkenin temsilci
varnode'u). Kurulamayan kimlik ``None`` ve nedeni; hiçbir sınıfa yazılmaz (``belirsiz``).

Alt komutlar
------------
* ``yapisal``: K ↔ kol, işlev işlev, bağ bağ: korundu / kaydı / adı değişti / düştü / eklendi /
  belirsiz; "kaydı" örnekleri (kanal, iki depolama) ``ozet/``'e.
* ``dogruluk``: Debian ikililerinde (dbgsym; dwz ek dosyası dahil) bağın adı ↔ kaynaktaki ad;
  DWARF değişkeni depolamadan eşlenir; doğru / yanlış / yargılanamayan; K → kol geçişleri DIE
  başına, kanal kanal.
* ``islev_adi``: K ↔ kol ``out/naming_map.json`` işlev adı farkı.
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: GK-AS1 / GK-AS2'nin ölçüm betiği (S8 listesi, dbgsym eşlemesi, dwz ek dosyası, klon simgeleri;
#: değiştirilmez, içe aktarılır: sabitler tek yerde).
IO = _modul("imza_isleme_olc_gkas3", DEPO / "scripts" / "arge" / "gerikurma" / "imza_isleme_olc.py")
S8, S8_DEBIAN, DBGSYM_ESLEME, DALGA1 = IO.S8, IO.S8_DEBIAN, IO.DBGSYM_ESLEME, IO.DALGA1
#: Bu betiğin yazamayacağı kökler (girdiler): imza_isleme_olc'un salt okunur kökleri + GK-AS2.
YAZILMAZ_KOKLER: tuple[Path, ...] = tuple(IO.SALT_OKUNUR_KOKLER) + (DALGA1 / "GKAS2",)

#: Kimliğe giren alanlar; öbürleri (``unique`` decompile'a özgü, ``ram``, ``const``) belirsiz.
KIMLIK_ALANLARI = ("register", "stack")
#: Ghidra AArch64 yazmaç ofsetleri (dökümden doğrulandı: x0 0x4000, 8 bayt adım; v0 0x5000, 0x20 adım).
X_TABAN, X_ADIM, X_SAYI = 0x4000, 8, 31
V_TABAN, V_ADIM, V_SAYI = 0x5000, 0x20, 32
#: DWARF AArch64 yazmaç numaraları: 0–30 x, 64–95 v.
DWARF_V_TABAN = 64

BAG_SINIFLARI = ("korundu", "korundu_anahtar", "kaydi", "adi_degisti", "dustu", "belirsiz")
#: "belirsiz"in alt sütunu (yalnız bilgi; sınıf değildir): iki koldaki temsilci varnode metni aynı mı.
BELIRSIZ_ALT = ("ayni_temsilci", "farkli_temsilci", "temsilci_yok")
_STORAGE = re.compile(r"^\((?P<alan>[^,()]+), 0x(?P<ofset>[0-9a-fA-F]+), (?P<boy>\d+)\)$")
_PARAM = re.compile(r"^param_\d+$")


# ---------------------------------------------------------------------------
# saf işlevler: depolama, kimlik, bağlar, sınıflar
# ---------------------------------------------------------------------------
def depolama_coz(s: str) -> tuple[str, int, int] | None:
    """``"(register, 0x4000, 8)"`` → ``("register", 0x4000, 8)``; yığın ofseti işaretli (64 bit)."""
    m = _STORAGE.match(str(s or ""))
    if not m:
        return None
    alan, ofset, boy = m.group("alan"), int(m.group("ofset"), 16), int(m.group("boy"))
    if alan == "stack" and ofset >= 1 << 63:
        ofset -= 1 << 64
    return alan, ofset, boy


def tur(anahtar: str) -> str:
    """``param`` (Ghidra anahtarı ``param_N``) ya da ``yerel``."""
    return "param" if _PARAM.match(anahtar) else "yerel"


def islev_adresleri(satirlar: list[dict]) -> dict[str, list[str]]:
    """``pcode.jsonl`` satırları → işlev adı → [adres] (sıralı, tekrarsız)."""
    d: dict[str, set] = collections.defaultdict(set)
    for s in satirlar:
        d[s.get("n")].add(s.get("a"))
    return {k: sorted(v) for k, v in d.items()}


def degisken_kimligi(vars_: list[dict], anahtar: str) -> tuple[tuple | None, str, str | None]:
    """İşlevin ``vars`` listesinde anahtarın kimliği: ``((tür, alan, ofset) | None, neden, depolama)``.

    Neden: ``tamam``, ``anahtar_yok``, ``ayni_ad_coklu``, ``depolama_cozulemedi``,
    ``alan_<ad>`` (unique / ram / …), ``depolama_paylasilan`` (aynı (tür, alan, ofset)'te başka
    yüksek değişken var: iki değişken ayırt edilemez).
    """
    adli = [v for v in vars_ if v.get("name") == anahtar]
    if not adli:
        return None, "anahtar_yok", None
    if len(adli) > 1:
        return None, "ayni_ad_coklu", None
    depo = adli[0].get("storage")
    c = depolama_coz(depo)
    if c is None:
        return None, "depolama_cozulemedi", depo
    alan, ofset, _boy = c
    if alan not in KIMLIK_ALANLARI:
        return None, f"alan_{alan}", depo
    t = tur(anahtar)
    paylasan = 0
    for v in vars_:
        cv = depolama_coz(v.get("storage"))
        if cv and cv[0] == alan and cv[1] == ofset and tur(str(v.get("name", ""))) == t:
            paylasan += 1
    if paylasan > 1:
        return None, "depolama_paylasilan", depo
    return (t, alan, ofset), "tamam", depo


def baglari_kur(r1: dict | None, r2: dict | None, prov: dict | None,
                pcode: list[dict]) -> list[dict]:
    """Bir kolun (bir ikilinin) bütün bağları, kimlikleriyle.

    ``r1``: ``param_naming_map.json``; ``r2``: ``src/naming_map.json``; ``prov``:
    ``src/naming_provenance.json``; ``pcode``: ``pcode.jsonl`` satırları. Bağ sözlüğü: kayit, f, g,
    ad, kanal, tur, adres (tekse), kimlik ((adres, tür, alan, ofset) ya da None), neden, depo.
    """
    adresler = islev_adresleri(pcode)
    vars_adres = {(s.get("n"), s.get("a")): s.get("vars") or [] for s in pcode}
    kayitlar: list[tuple[str, dict, callable]] = []
    if r1:
        f1 = r1.get("functions") or {}
        kayitlar.append(("R1", {f: (v or {}).get("renames") or {} for f, v in f1.items()},
                         lambda f, g, _f1=f1: (((_f1.get(f) or {}).get("names") or {}).get(g) or {})
                         .get("source") or "bilinmiyor"))
    if r2:
        f2 = r2.get("per_function") or {}
        pp = (prov or {}).get("per_function") or {}
        kayitlar.append(("R2", f2, lambda f, g, _pp=pp: ((_pp.get(f) or {}).get(g) or {})
                         .get("strategy") or "bilinmiyor"))
    baglar = []
    for kayit, harita, kanal in kayitlar:
        for f in sorted(harita):
            for g in sorted(harita[f] or {}):
                ad = harita[f][g]
                a = adresler.get(f) or []
                b = {"kayit": kayit, "f": f, "g": g, "ad": ad, "kanal": kanal(f, g), "tur": tur(g),
                     "adres": a[0] if len(a) == 1 else None, "kimlik": None, "neden": None,
                     "depo": None}
                if not a:
                    b["neden"] = "islev_dokumde_yok"
                elif len(a) > 1:
                    b["neden"] = "islev_adi_coklu_adres"
                else:
                    k, neden, depo = degisken_kimligi(vars_adres[(f, a[0])], g)
                    b["neden"], b["depo"] = neden, depo
                    if k is not None:
                        b["kimlik"] = (a[0],) + k
                baglar.append(b)
    return baglar


def _anahtar(b: dict) -> tuple:
    return (b["kayit"], b["f"], b["g"])


def sinifla(k_baglar: list[dict], l_baglar: list[dict]) -> tuple[list[tuple[dict, str, dict | None]],
                                                                list[dict]]:
    """K bağları ↔ kol bağları (ön kayıt §3).

    Dönüş: (K bağı başına (bağ, sınıf, eşlenen kol bağı ya da None), eklendi sayılan kol bağları).
    """
    l_anahtar = {_anahtar(b): b for b in l_baglar}
    k_anahtarlar = {_anahtar(b) for b in k_baglar}
    l_kimlik: dict[tuple, list[dict]] = collections.defaultdict(list)
    l_isim: dict[tuple, list[dict]] = collections.defaultdict(list)
    for b in l_baglar:
        if b["kimlik"] is not None:
            l_kimlik[(b["kayit"], b["kimlik"])].append(b)
        l_isim[(b["kayit"], b["f"], b["ad"])].append(b)
    eslenen: set = set()
    sonuc = []
    for b in sorted(k_baglar, key=_anahtar):
        o = l_anahtar.get(_anahtar(b))
        if o is not None:
            iki = b["kimlik"] is not None and o["kimlik"] is not None
            if o["ad"] == b["ad"]:
                s = "belirsiz" if not iki else ("korundu" if b["kimlik"] == o["kimlik"] else "kaydi")
                eslenen.add(_anahtar(o))
            elif not iki:
                s = "belirsiz"
                eslenen.add(_anahtar(o))
            elif b["kimlik"] == o["kimlik"]:
                s = "adi_degisti"
                eslenen.add(_anahtar(o))
            else:
                s, o = "dustu", None
            sonuc.append((b, s, o))
            continue
        if b["kimlik"] is not None:
            adaylar = [x for x in sorted(l_kimlik.get((b["kayit"], b["kimlik"]), []), key=_anahtar)
                       if _anahtar(x) not in k_anahtarlar and _anahtar(x) not in eslenen]
            if adaylar:
                x = adaylar[0]
                eslenen.add(_anahtar(x))
                sonuc.append((b, "korundu_anahtar" if x["ad"] == b["ad"] else "adi_degisti", x))
            else:
                sonuc.append((b, "dustu", None))
            continue
        ayni_ad = [x for x in l_isim.get((b["kayit"], b["f"], b["ad"]), [])
                   if _anahtar(x) not in k_anahtarlar]
        sonuc.append((b, "belirsiz" if ayni_ad else "dustu", None))
        for x in ayni_ad:
            eslenen.add(_anahtar(x))
    eklendi = [b for b in sorted(l_baglar, key=_anahtar) if _anahtar(b) not in eslenen]
    return sonuc, eklendi


def belirsiz_alt(b: dict, o: dict | None) -> str:
    """Belirsiz bağın zayıf ipucu: iki koldaki temsilci varnode metni (boy dahil) aynı mı."""
    if o is None or not b.get("depo") or not o.get("depo"):
        return "temsilci_yok"
    return "ayni_temsilci" if b["depo"] == o["depo"] else "farkli_temsilci"


def sinif_sayimi(sonuc: list[tuple[dict, str, dict | None]], eklendi: list[dict]) -> dict:
    """Sınıf sayıları: toplam, kayıt başına, tür başına, kanal başına (+ eklendi, belirsiz alt sütunu)."""
    def bos():
        return {s: 0 for s in BAG_SINIFLARI} | {"eklendi": 0}
    t = {"toplam": bos(), "kayit": {}, "tur": {}, "kanal": {}, "belirsiz_alt": {a: 0 for a in BELIRSIZ_ALT}}
    for b, s, o in sonuc:
        for grup, ad in (("kayit", b["kayit"]), ("tur", b["tur"]), ("kanal", f'{b["kayit"]}:{b["kanal"]}')):
            t[grup].setdefault(ad, bos())[s] += 1
        t["toplam"][s] += 1
        if s == "belirsiz":
            t["belirsiz_alt"][belirsiz_alt(b, o)] += 1
    for b in eklendi:
        for grup, ad in (("kayit", b["kayit"]), ("tur", b["tur"]), ("kanal", f'{b["kayit"]}:{b["kanal"]}')):
            t[grup].setdefault(ad, bos())["eklendi"] += 1
        t["toplam"]["eklendi"] += 1
    return t


def kimlik_payi(baglar: list[dict]) -> dict:
    """Kimliği kurulabilen bağ payı: tür ve alan başına, nedenleriyle."""
    c = collections.Counter()
    for b in baglar:
        if b["kimlik"] is not None:
            c[f'{b["tur"]}:{b["kimlik"][2]}'] += 1
        else:
            c[f'{b["tur"]}:yok:{b["neden"]}'] += 1
    kurulan = sum(1 for b in baglar if b["kimlik"] is not None)
    return {"bag": len(baglar), "kurulan": kurulan, "dagilim": dict(sorted(c.items()))}


# ---------------------------------------------------------------------------
# saf işlevler: DWARF konumu ↔ Ghidra depolaması, ad hükmü
# ---------------------------------------------------------------------------
def ghidra_yer(depo: str | None) -> tuple[str, int] | None:
    """Ghidra depolaması → karşılaştırma yeri: ``("x", N)``, ``("v", N)``, ``("stack", ofset)``."""
    c = depolama_coz(depo or "")
    if c is None:
        return None
    alan, ofset, _boy = c
    if alan == "stack":
        return ("stack", ofset)
    if alan != "register":
        return None
    if X_TABAN <= ofset < X_TABAN + X_ADIM * X_SAYI and (ofset - X_TABAN) % X_ADIM == 0:
        return ("x", (ofset - X_TABAN) // X_ADIM)
    if V_TABAN <= ofset < V_TABAN + V_ADIM * V_SAYI and (ofset - V_TABAN) % V_ADIM == 0:
        return ("v", (ofset - V_TABAN) // V_ADIM)
    return None


_OP_REG = re.compile(r"^DW_OP_reg(\d+)\b[^,]*\)?$")
#: ``DW_OP_regx``: dwarfdump numara yerine yazmaç adını basar (AArch64'te 64–95 → ``B0`` … ``B31``).
_OP_REGX_AD = re.compile(r"^DW_OP_regx\s+B(\d+)\)?$")
_OP_REGX_SAYI = re.compile(r"^DW_OP_regx\s+(0x[0-9a-fA-F]+|\d+)\)?$")
_OP_FBREG = re.compile(r"^DW_OP_fbreg\s+(-?\d+)\)?$")


def dwarf_yer(ifade: str) -> tuple[str, int] | None:
    """Tek işlemli DWARF konum ifadesi → yer (``DW_OP_regN``, ``DW_OP_regx``, ``DW_OP_fbreg``).

    Bileşik ifade (``DW_OP_piece``, ``DW_OP_stack_value``, giriş değeri …) None: değişken o
    aralıkta tek bir yerde değil.
    """
    s = ifade.strip()
    m = _OP_REG.match(s)
    n = None
    if m:
        n = int(m.group(1))
    elif (m := _OP_REGX_AD.match(s)):
        n = DWARF_V_TABAN + int(m.group(1))
    elif (m := _OP_REGX_SAYI.match(s)):
        n = int(m.group(1), 0)
    if n is not None:
        if 0 <= n < X_SAYI:
            return ("x", n)
        if DWARF_V_TABAN <= n < DWARF_V_TABAN + V_SAYI:
            return ("v", n - DWARF_V_TABAN)
        return None
    m = _OP_FBREG.match(s)
    if m:
        return ("stack", int(m.group(1)))
    return None


def giris_yeri(konum: dict | None, low_pc: int) -> tuple[str, int] | None:
    """Konumun işlev girişindeki yeri: tek ifade ya da low_pc'yi kapsayan liste girdisi."""
    if not konum:
        return None
    if konum.get("tek") is not None:
        return dwarf_yer(konum["tek"])
    for bas, son, ifade in konum.get("liste") or []:
        if bas <= low_pc < son:
            return dwarf_yer(ifade)
    return None


def butun_yerler(konum: dict | None) -> set:
    """Konumun bütün aralıklardaki tek işlemli yerleri."""
    if not konum:
        return set()
    if konum.get("tek") is not None:
        y = dwarf_yer(konum["tek"])
        return {y} if y else set()
    return {y for _b, _s, i in konum.get("liste") or [] if (y := dwarf_yer(i))}


def dwarf_esle(bag_tur: str, yer: tuple[str, int] | None, islev: dict) -> tuple[str, str | None, str | None]:
    """Bağ ↔ DWARF değişkeni (depolamadan): ``(durum, DIE, kaynak adı)``.

    ``param``: doğrudan parametrelerden işlev girişindeki yeri aynı olan tek aday.
    ``yerel``: alt ağaçtaki değişken / parametrelerden herhangi bir aralıkta aynı yeri kullananlar;
    adları tek ise yargılanır. Durum: ``eslendi`` ya da ``yargilanamayan:<neden>``.
    """
    if yer is None:
        return "yargilanamayan:yer_yok", None, None
    if bag_tur == "param":
        aday = [p for p in islev["params"] if p["giris"] == yer]
        if len(aday) != 1:
            return f"yargilanamayan:param_aday_{min(len(aday), 2)}", None, None
        p = aday[0]
        if not p["ad"]:
            return "yargilanamayan:ad_yok", p["off"], None
        return "eslendi", p["off"], p["ad"]
    aday = [d for d in islev["hepsi"] if yer in d["yerler"]]
    adlar = {d["ad"] for d in aday}
    if not aday:
        return "yargilanamayan:yerel_aday_0", None, None
    if len(adlar) != 1 or None in adlar or "" in adlar:
        return "yargilanamayan:yerel_ad_coklu", None, None
    die = min(d["off"] for d in aday)
    return "eslendi", die, aday[0]["ad"]


def ad_hukmu(ad: str, kaynak: str, gevsek, tam) -> dict:
    """Ad ölçütleri: birebir, ``tam`` (biçim; ``harf_tam``), ``gevsek`` (``match_lenient``)."""
    return {"birebir": ad == kaynak, "tam": bool(tam(ad, [kaynak])), "gevsek": bool(gevsek(ad, [kaynak]))}


def die_durumlari(yargilar: list[dict], olcut: str) -> dict[tuple, dict]:
    """Bağ yargıları → kaynak değişkeni (adres, DIE) başına durum: ``dogru`` / ``yanlis`` + kanal."""
    d: dict[tuple, dict] = {}
    for y in yargilar:
        if y["durum"] != "eslendi":
            continue
        k = (y["adres"], y["die"])
        dogru = y["hukum"][olcut]
        e = d.setdefault(k, {"durum": "yanlis", "kanal": y["kanal"]})
        if dogru and e["durum"] != "dogru":
            e["durum"], e["kanal"] = "dogru", y["kanal"]
    return d


def gecisler(a: dict[tuple, dict], b: dict[tuple, dict]) -> dict:
    """K (a) → kol (b) DIE başına geçiş; kanal kanal (hedef kolun kanalı, ``*→yok``'ta K'nınki)."""
    t = collections.Counter()
    kanal: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for k in set(a) | set(b):
        sa = a.get(k, {}).get("durum", "yok")
        sb = b.get(k, {}).get("durum", "yok")
        if sa == sb:
            g = f"{sa}_kaldi"
        else:
            g = f"{sa}_to_{sb}"
        t[g] += 1
        kn = (b.get(k) or a.get(k) or {}).get("kanal", "?")
        kanal[kn][g] += 1
    return {"toplam": dict(sorted(t.items())), "kanal": {k: dict(sorted(v.items()))
                                                         for k, v in sorted(kanal.items())}}


# ---------------------------------------------------------------------------
# DWARF okuma (dwarfdump -v; dwz ek dosyası)
# ---------------------------------------------------------------------------
_DIE = re.compile(r"^(0x[0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)")
_ATTR = re.compile(r"^\s+(DW_AT_\w+) \[(DW_FORM_\w+)\]\s+\((.*)$")
_LISTE = re.compile(r"^\s+\[0x([0-9a-f]+), 0x([0-9a-f]+)\): (.*)$")
_STR_SATIR = re.compile(r'^0x([0-9a-f]+): "(.*)"$')


def dwarf_metin_ayristir(metin: str) -> dict[int, dict]:
    """``dwarfdump --debug-info -v`` metni → DIE ofseti → {tag, attr, konum, cocuk, ust}."""
    dieler: dict[int, dict] = {}
    yigin: list[tuple[int, int]] = []
    son = None
    konum_ac = None
    for satir in metin.splitlines():
        m = _DIE.match(satir)
        if m:
            konum_ac = None
            off, girinti, tag = int(m.group(1), 16), len(m.group(2)), m.group(3)
            while yigin and yigin[-1][0] >= girinti:
                yigin.pop()
            if tag == "NULL":
                son = None
                continue
            ust = yigin[-1][1] if yigin else None
            dieler[off] = {"tag": tag, "attr": {}, "konum": None, "cocuk": [], "ust": ust}
            if ust is not None and ust in dieler:
                dieler[ust]["cocuk"].append(off)
            yigin.append((girinti, off))
            son = off
            continue
        if son is None:
            continue
        a = _ATTR.match(satir)
        if a:
            konum_ac = None
            ad, deger = a.group(1), a.group(3)
            if ad == "DW_AT_location":
                if re.match(r"^0x[0-9a-f]+:\s*$", deger.strip()):
                    dieler[son]["konum"] = {"tek": None, "liste": []}
                    konum_ac = son
                else:
                    dieler[son]["konum"] = {"tek": deger[:-1] if deger.endswith(")") else deger,
                                            "liste": None}
            else:
                dieler[son]["attr"].setdefault(ad, deger)
            continue
        if konum_ac is not None:
            lm = _LISTE.match(satir)
            if lm:
                ifade = lm.group(3)
                dieler[konum_ac]["konum"]["liste"].append((int(lm.group(1), 16), int(lm.group(2), 16),
                                                           ifade))
    return dieler


def dizgi_tablosu(metin: str) -> dict[int, str]:
    """``dwarfdump --debug-str`` metni → ofset → dizgi."""
    d = {}
    for satir in metin.splitlines():
        m = _STR_SATIR.match(satir)
        if m:
            d[int(m.group(1), 16)] = m.group(2)
    return d


def _ref(deger: str) -> tuple[str, int] | None:
    s = deger.strip()
    m = re.match(r"^<alt\s+0x([0-9a-fA-F]+)>", s)
    if m:
        return ("alt", int(m.group(1), 16))
    m = re.search(r"=>\s*\{0x([0-9a-fA-F]+)\}", s)
    if m:
        return ("", int(m.group(1), 16))
    return None


def die_adi(uzaylar: dict, uzay: str, off: int, alt_str: dict[int, str], derinlik: int = 0) -> str | None:
    """DIE'nin adı: kendi ``DW_AT_name``'i (dizgi, strp, ek dosyanın dizgisi) ya da köken zinciri."""
    d = (uzaylar.get(uzay) or {}).get(off)
    if d is None or derinlik > 8:
        return None
    v = d["attr"].get("DW_AT_name")
    if v is not None:
        m = re.search(r'"(.*)"\)?$', v)
        if m:
            return m.group(1)
        m = re.search(r"alt indirect string, offset: 0x([0-9a-fA-F]+)", v)
        if m:
            return alt_str.get(int(m.group(1), 16))
        return None
    for a in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if a in d["attr"]:
            r = _ref(d["attr"][a])
            if r is None:
                return None
            ru = "alt" if r[0] == "alt" else uzay
            return die_adi(uzaylar, ru, r[1], alt_str, derinlik + 1)
    return None


def dwarf_islevleri(ana: dict[int, dict], alt: dict[int, dict] | None, alt_str: dict[int, str]) -> dict[int, dict]:
    """low_pc'li subprogram → {ad, low_pc, params, hepsi} (alt ağaç; iç içe subprogram hariç)."""
    uzaylar = {"": ana, "alt": alt or {}}
    sonuc = {}
    for off, d in ana.items():
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attr"]:
            continue
        try:
            low = int(d["attr"]["DW_AT_low_pc"].strip(")").split()[0], 16)
        except (ValueError, IndexError):
            continue
        params, hepsi = [], []
        yigin = [(c, True) for c in d["cocuk"]]
        while yigin:
            c, dogrudan = yigin.pop()
            cd = ana[c]
            if cd["tag"] in ("DW_TAG_formal_parameter", "DW_TAG_variable"):
                kayit = {"off": c, "ad": die_adi(uzaylar, "", c, alt_str),
                         "giris": giris_yeri(cd["konum"], low), "yerler": butun_yerler(cd["konum"]),
                         "dogrudan": dogrudan}
                hepsi.append(kayit)
                if dogrudan and cd["tag"] == "DW_TAG_formal_parameter":
                    params.append(kayit)
            elif cd["tag"] in ("DW_TAG_lexical_block", "DW_TAG_inlined_subroutine"):
                yigin.extend((x, False) for x in cd["cocuk"])
        sonuc[low] = {"ad": die_adi(uzaylar, "", off, alt_str), "params": params, "hepsi": hepsi}
    return sonuc


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
class CiktiHatasi(SystemExit):
    """Çıktı kökü salt okunur kökün içinde ya da dosya var."""


def cikti_koku(yol: Path) -> Path:
    k = Path(yol).expanduser().resolve()
    for s in YAZILMAZ_KOKLER:
        s = s.expanduser().resolve()
        if k == s or s in k.parents:
            raise CiktiHatasi(f"çıktı kökü salt okunur: {k}")
    return k


def _yaz(p: Path, veri, uzerine: bool) -> None:
    p = Path(p)
    if p.exists() and not uzerine:
        raise CiktiHatasi(f"dosya var (--uzerine-yaz yok): {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def calisma_alani(kok: Path, anahtar: str) -> Path | None:
    a = sorted((Path(kok) / anahtar / "ws").glob("workspaces/*/*"))
    return a[0] if len(a) == 1 else None


def kol_oku(kok: Path, anahtar: str) -> dict | None:
    """Bir kolun bir ikilisi: R1, R2, köken, pcode satırları (yoksa None)."""
    ws = calisma_alani(kok, anahtar)
    if ws is None:
        return None
    rec = ws / "reconstructed"
    oku = lambda p: _json(p) if p.is_file() else None  # noqa: E731
    pcode_p = ws / "static" / "ghidra_output" / "pcode.jsonl"
    pcode = [json.loads(s) for s in pcode_p.read_text(encoding="utf-8").splitlines() if s.strip()]
    return {"ws": str(ws), "r1": oku(rec / "param_naming_map.json"), "r2": oku(rec / "src" / "naming_map.json"),
            "prov": oku(rec / "src" / "naming_provenance.json"), "pcode": pcode}


def ad_olcutleri():
    """(gevşek, tam): ``function_f1.match_lenient``, ``ad_bicimi.harf_tam`` (içe aktarılır)."""
    olc = str(DEPO / "scripts" / "measurement")
    for y in (olc, str(DEPO)):
        if y not in sys.path:
            sys.path.insert(0, y)
    import ad_bicimi  # noqa: E402
    import function_f1  # noqa: E402
    return function_f1.match_lenient, ad_bicimi.harf_tam


# ---------------------------------------------------------------------------
# yapisal
# ---------------------------------------------------------------------------
def _kayma_ornegi(anahtar: str, b: dict, o: dict, k_pcode: dict, l_pcode: dict) -> dict:
    def tip(pc, x):
        for v in pc.get((x["f"], x["adres"]), []):
            if v.get("name") == x["g"]:
                return v.get("type")
        return None
    return {"ikili": anahtar, "kayit": b["kayit"], "islev": b["f"], "adres": b["adres"], "anahtar": b["g"],
            "ad": b["ad"], "kanal_K": b["kanal"], "kanal_kol": o["kanal"], "depo_K": b["depo"],
            "depo_kol": o["depo"], "tip_K": tip(k_pcode, b), "tip_kol": tip(l_pcode, o)}


def yapisal_ikili(k: dict, kol: dict, anahtar: str) -> dict:
    kb = baglari_kur(k["r1"], k["r2"], k["prov"], k["pcode"])
    lb = baglari_kur(kol["r1"], kol["r2"], kol["prov"], kol["pcode"])
    sonuc, eklendi = sinifla(kb, lb)
    kp = {(s.get("n"), s.get("a")): s.get("vars") or [] for s in k["pcode"]}
    lp = {(s.get("n"), s.get("a")): s.get("vars") or [] for s in kol["pcode"]}
    kayan = [_kayma_ornegi(anahtar, b, o, kp, lp) for b, s, o in sonuc if s == "kaydi"]
    dokum = [{"sinif": s, "K": {x: b[x] for x in ("kayit", "f", "g", "ad", "kanal", "depo", "neden")},
              "kol": None if o is None else {x: o[x] for x in ("g", "ad", "kanal", "depo", "neden")}}
             for b, s, o in sonuc] + [{"sinif": "eklendi", "K": None, "kol": {x: b[x] for x in (
                 "kayit", "f", "g", "ad", "kanal", "depo", "neden")}} for b in eklendi]
    iki_kayit = len({(b["f"], b["g"]) for b in kb if b["kayit"] == "R1"}
                    & {(b["f"], b["g"]) for b in kb if b["kayit"] == "R2"})
    return {"anahtar": anahtar, "sayim": sinif_sayimi(sonuc, eklendi), "kimlik_K": kimlik_payi(kb),
            "kimlik_kol": kimlik_payi(lb), "kayan": kayan, "dokum": dokum, "iki_kayitta_K": iki_kayit,
            "bag_K": len(kb), "bag_kol": len(lb)}


def _topla(sayimlar: list[dict]) -> dict:
    def ekle(h, y):
        for k, v in y.items():
            if isinstance(v, dict):
                ekle(h.setdefault(k, {}), v)
            else:
                h[k] = h.get(k, 0) + v
    t: dict = {}
    for s in sayimlar:
        ekle(t, s)
    return t


def komut_yapisal(args) -> int:
    a_ad, a_kok = args.a.split("=", 1)
    b_ad, b_kok = args.b.split("=", 1)
    ikili = []
    for anahtar in args.yalniz or S8:
        k, kol = kol_oku(Path(a_kok), anahtar), kol_oku(Path(b_kok), anahtar)
        if k is None or kol is None:
            ikili.append({"anahtar": anahtar, "durum": "calisma_alani_yok"})
            continue
        ikili.append(yapisal_ikili(k, kol, anahtar))
    tam = [x for x in ikili if "sayim" in x]
    ozet = {"a": f"{a_ad}={a_kok}", "b": f"{b_ad}={b_kok}",
            "toplam": _topla([x["sayim"] for x in tam]),
            "kimlik_K": _topla([{k: v for k, v in x["kimlik_K"].items()} for x in tam]),
            "kimlik_kol": _topla([{k: v for k, v in x["kimlik_kol"].items()} for x in tam]),
            "iki_kayitta_K": sum(x["iki_kayitta_K"] for x in tam),
            "ikili": [{k: v for k, v in x.items() if k not in ("kayan", "dokum")} for x in ikili]}
    kayan = [y for x in tam for y in x["kayan"]]
    ozet["kayan_sayisi"] = len(kayan)
    kok = cikti_koku(args.cikti) / "ozet"
    _yaz(kok / f"yapisal_{args.ad}.json", ozet, args.uzerine_yaz)
    _yaz(kok / f"kayan_{args.ad}.json", kayan, args.uzerine_yaz)
    _yaz(kok / f"bag_{args.ad}.json", {x["anahtar"]: x["dokum"] for x in tam}, args.uzerine_yaz)
    t = ozet["toplam"]["toplam"]
    print(args.ad, "toplam", json.dumps(t, ensure_ascii=False), "kayan", len(kayan))
    for x in tam:
        print(" ", x["anahtar"], json.dumps(x["sayim"]["toplam"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# dogruluk
# ---------------------------------------------------------------------------
def _dwarfdump(*argv: str) -> str:
    return subprocess.run(["/usr/bin/dwarfdump", *argv], capture_output=True, text=True, check=True).stdout


def dwarf_yukle(dsym: Path) -> dict[int, dict]:
    """dbgsym (+ dwz ek dosyası) → low_pc → işlev kaydı."""
    olc = _imza_olc()
    ek = olc.dwz_ek_dosyasi(dsym)
    ana = dwarf_metin_ayristir(_dwarfdump("--debug-info", "-v", str(dsym)))
    alt = dwarf_metin_ayristir(_dwarfdump("--debug-info", "-v", str(ek))) if ek else None
    alt_str = dizgi_tablosu(_dwarfdump("--debug-str", str(ek))) if ek else {}
    return dwarf_islevleri(ana, alt, alt_str)


def _imza_olc():
    return IO


def kol_yargilari(baglar: list[dict], dwarf: dict[int, dict], ofset: int, uretim: set[int],
                  gevsek, tam) -> list[dict]:
    """Bir kolun bağları ↔ DWARF: bağ başına yargı (durum, DIE, kaynak adı, ad hükmü)."""
    y = []
    for b in baglar:
        r = {"kayit": b["kayit"], "f": b["f"], "g": b["g"], "ad": b["ad"], "kanal": f'{b["kayit"]}:{b["kanal"]}',
             "tur": b["tur"], "adres": b["adres"], "die": None, "kaynak": None, "hukum": None}
        if b["adres"] is None:
            r["durum"] = "yargilanamayan:islev_adresi_yok"
        else:
            a = int(b["adres"], 16)
            fn = dwarf.get(a - ofset)
            if fn is None:
                r["durum"] = "yargilanamayan:dwarf_islevi_yok"
            elif a in uretim:
                r["durum"] = "yargilanamayan:derleyici_klonu"
            else:
                yer = ghidra_yer(b["depo"]) if b["kimlik"] is not None else None
                if b["kimlik"] is None:
                    r["durum"] = f"yargilanamayan:kimlik_{b['neden']}"
                else:
                    r["durum"], r["die"], r["kaynak"] = dwarf_esle(b["tur"], yer, fn)
                    if r["durum"] == "eslendi":
                        r["hukum"] = ad_hukmu(b["ad"], r["kaynak"], gevsek, tam)
        r["satir"] = ("param" if b["tur"] == "param" else
                      ("yerel_yigin" if (b["kimlik"] or (0, 0, ""))[2] == "stack" else "yerel_yazmac"))
        y.append(r)
    return y


def yargi_sayimi(yargilar: list[dict]) -> dict:
    c: dict = {}
    for r in yargilar:
        for grup in ("toplam", f"satir:{r['satir']}", f"kanal:{r['kanal']}", f"kayit:{r['kayit']}"):
            e = c.setdefault(grup, collections.Counter())
            if r["durum"] != "eslendi":
                e["yargilanamayan"] += 1
                e[r["durum"]] += 1
                continue
            for o in ("gevsek", "tam", "birebir"):
                e[f"{o}_{'dogru' if r['hukum'][o] else 'yanlis'}"] += 1
            e["eslendi"] += 1
        c.setdefault("bag", collections.Counter())["n"] += 1
    return {k: dict(sorted(v.items())) for k, v in sorted(c.items())}


def dogruluk_ikili(anahtar: str, kollar: dict[str, Path], dsym: Path, gevsek, tam) -> dict:
    olc = _imza_olc()
    dwarf = dwarf_yukle(dsym)
    veriler = {k: kol_oku(p, anahtar) for k, p in kollar.items()}
    ilk = next(iter(kollar))
    adresler = {int(s["a"], 16) for s in veriler[ilk]["pcode"] if s.get("a")}
    ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in adresler))
    uretim = olc._derleyici_simgeleri(dsym, ofset)
    yargi = {}
    for k, v in veriler.items():
        bg = baglari_kur(v["r1"], v["r2"], v["prov"], v["pcode"])
        yargi[k] = kol_yargilari(bg, dwarf, ofset, uretim, gevsek, tam)
    sonuc = {"anahtar": anahtar, "ofset": hex(ofset), "dwarf_islev": len(dwarf),
             "kollar": {k: yargi_sayimi(v) for k, v in yargi.items()}, "gecis": {}}
    for olcut in ("gevsek", "tam"):
        dd = {k: die_durumlari(v, olcut) for k, v in yargi.items()}
        for k in kollar:
            if k != ilk:
                sonuc["gecis"][f"{olcut}:{ilk}->{k}"] = gecisler(dd[ilk], dd[k])
        sonuc.setdefault("die", {})[olcut] = {k: collections.Counter(x["durum"] for x in v.values())
                                              for k, v in dd.items()}
    return sonuc, yargi


def komut_dogruluk(args) -> int:
    gevsek, tam = ad_olcutleri()
    kollar = {}
    for k in args.kol:
        ad, yol = k.split("=", 1)
        kollar[ad] = Path(yol)
    esleme = _json(DBGSYM_ESLEME)
    kok = cikti_koku(args.cikti) / "ozet"
    ikili, ham = [], {}
    for anahtar in args.yalniz or S8_DEBIAN:
        s, y = dogruluk_ikili(anahtar, kollar, Path(esleme[anahtar]["debug"]), gevsek, tam)
        ikili.append(s)
        ham[anahtar] = y
        print(anahtar, json.dumps({k: v.get("toplam") for k, v in s["kollar"].items()}, ensure_ascii=False))
        for g, v in s["gecis"].items():
            print("  ", g, json.dumps(v["toplam"], ensure_ascii=False))
    toplam = {"kollar": _topla([x["kollar"] for x in ikili]), "gecis": _topla([x["gecis"] for x in ikili]),
              "die": _topla([{o: {k: dict(c) for k, c in v.items()} for o, v in x["die"].items()} for x in ikili])}
    _yaz(kok / f"dogruluk_{args.ad}.json", {"toplam": toplam, "ikili": ikili}, args.uzerine_yaz)
    _yaz(kok / f"dogruluk_{args.ad}_bag.json", ham, args.uzerine_yaz)
    print("TOPLAM", json.dumps({k: v.get("toplam") for k, v in toplam["kollar"].items()}, ensure_ascii=False))
    for g, v in toplam["gecis"].items():
        print("  ", g, json.dumps(v["toplam"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# islev_adi (hüküm 5)
# ---------------------------------------------------------------------------
def islev_adi_farki(a: dict, b: dict) -> list[str]:
    """İki ``naming_map.json`` ``mappings`` → yeni adı farklı olan işlev anahtarları."""
    ad = lambda m, k: (m.get(k) or {}).get("new_name")  # noqa: E731
    return sorted(k for k in set(a) | set(b) if ad(a, k) != ad(b, k))


def komut_islev_adi(args) -> int:
    a_ad, a_kok = args.a.split("=", 1)
    b_ad, b_kok = args.b.split("=", 1)
    s, toplam = [], 0
    for anahtar in args.yalniz or S8:
        pa, pb = Path(a_kok) / anahtar / "out" / "naming_map.json", Path(b_kok) / anahtar / "out" / "naming_map.json"
        if not pa.is_file() or not pb.is_file():
            s.append({"anahtar": anahtar, "durum": "naming_map_yok"})
            continue
        ma, mb = _json(pa).get("mappings") or {}, _json(pb).get("mappings") or {}
        d = islev_adi_farki(ma, mb)
        kanal = [{"islev": k, "kanal_K": (ma.get(k) or {}).get("channel"),
                  "kanal_kol": (mb.get(k) or {}).get("channel"),
                  "yon": "kazanildi" if k not in ma else ("kaybedildi" if k not in mb else "degisti")}
                 for k in d]
        toplam += len(d)
        s.append({"anahtar": anahtar, "degisen": len(d), "kayit": [len(ma), len(mb)], "ayrinti": kanal})
    _yaz(cikti_koku(args.cikti) / "ozet" / f"islev_adi_{args.ad}.json", {"ikili": s, "toplam": toplam},
         args.uzerine_yaz)
    print(args.ad, "işlev adı değişen", toplam)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    for ad, fn in (("yapisal", komut_yapisal), ("islev_adi", komut_islev_adi)):
        q = alt.add_parser(ad)
        q.add_argument("--a", required=True, help="K=<kök>")
        q.add_argument("--b", required=True, help="E=<kök>")
        q.set_defaults(fn=fn)
    q = alt.add_parser("dogruluk")
    q.add_argument("--kol", action="append", required=True, help="ad=<kök>; ilki karşılaştırma tabanı")
    q.set_defaults(fn=komut_dogruluk)
    for q in alt.choices.values():
        q.add_argument("--cikti", type=Path, required=True)
        q.add_argument("--ad", required=True)
        q.add_argument("--yalniz", action="append")
        q.add_argument("--uzerine-yaz", action="store_true")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
