#!/usr/bin/env python3
"""GK-AD2: yerel / parametre ad kanallarının isabeti — kanal kanal ve kanal uzlaşması.

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-AD2_on_kayit.md``. Ürün koduna dokunmaz, ürün
koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz; hazır ürün çıktısını ve DWARF'ı okur.

Ölçüt ve bağ ↔ DWARF eşlemesi ``ad_bagi_olc.py``'den (``ad_olcutleri``, ``baglari_kur``,
``kol_yargilari``), kanal tablosu ve yanlış ad sınıfı ``ad_kanal_olc.py``'den içe aktarılır; yeni ölçüt
yazılmaz. Adaylar ürünün köken kaydından (``naming_provenance.json`` → ``per_function[f][g]``: kazanan
+ ``runners_up``) okunur: kayıt kaybeden adayları tutuyor (en çok 3; ön kayıt §2), yeniden oynatma yok.

Uzlaşma (ön kayıt §3): değişken = eşlenen R2 bağı; aday kümesi = kazanan (ham ad) + kaybedenler,
strateji başına en güvenlisi. ``ayni_ad``: iki kanalın ham adı eşit; ``ayni_rol``: eşit değil ama
gevşek ölçüt bir yönde eş sayıyor; ``celiski``: hiçbiri; ``tek``: tek kanal.

Mach-O (kendi derlediğimiz redis): DWARF yığın yeri Apple arm64 çerçeve kaydına göre dönüştürülür
(``DW_OP_reg29`` çerçeve tabanında Ghidra yığın ofseti = ``fbreg − 16``; ``DW_OP_reg31`` tabanında yığın
yeri yargılanmaz).

Kurtarılan ad ve DWARF adı yalnız ``--dokum`` dizinine (koşu kökünde, paket bitince silinir) yazılır;
``ozet/``'e ve depoya yalnız sayı.

Kullanım (worktree kökünden)::

    python scripts/arge/gerikurma/ad_uzlasma_olc.py olc --debian-kok <S8 kökü> \\
        [--macho mac/redis-server=<kök>=<dSYM DWARF dosyası>] --cikti <kök>/ozet --dokum <kök>/olc --ad <ad>
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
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


AB = _modul("ad_bagi_olc_gkad2", DEPO / "scripts" / "arge" / "gerikurma" / "ad_bagi_olc.py")
AK = _modul("ad_kanal_olc_gkad2", DEPO / "scripts" / "arge" / "gerikurma" / "ad_kanal_olc.py")

from karadul.core.naming_labels import AD_ESIGI  # noqa: E402
from karadul.reconstruction.gerikurma import imza_tablosu as IT  # noqa: E402
from karadul.reconstruction.tarif.baglama import wilson  # noqa: E402

#: A-13 / A-14: eşik en az bu kadar bağımsız programda ölçülmüş olmalı (degisken_arguman_olc.py ile aynı ad ve değer).
A13_EN_AZ_PROGRAM = 3
#: Apple arm64: çerçeve kaydı (x29, x30) çerçevenin tepesinde → x29 = SP_giriş − 16.
MACHO_X29_KAYMA = -16
UZLASMA_SINIFLARI = ("ayni_ad", "ayni_rol", "celiski", "tek")
#: Ek koşul taraması yapılan kanallar (gönderim §4: en iyi iki kanal).
EK_KOSUL_KANALLARI = ("api_param", "passthrough")


# ---------------------------------------------------------------------------
# saf işlevler
# ---------------------------------------------------------------------------
def program_adi(anahtar: str) -> str:
    """``debian/coreutils/cat`` → ``coreutils`` (A-14'te bağımsız program); ``mac/redis-server`` →
    ``redis-server``."""
    p = anahtar.split("/")
    return p[1] if len(p) > 1 else anahtar


def wilson_alt(k: int, n: int) -> float | None:
    return round(wilson(k, n)[0], 4) if n else None


def kesik_mi(rec: dict) -> bool:
    """Köken kaydı adayların bir kısmını atmış mı (``n_candidates`` > kazanan + kaybedenler)."""
    return int(rec.get("n_candidates") or 0) > 1 + len(rec.get("runners_up") or [])


def aday_listesi(rec: dict) -> list[tuple[str, str, float]]:
    """Köken kaydı → [(strateji, ham ad, güven)], strateji başına ilk (en güvenli) aday.

    Kazanan önce ve ham adıyla (çakışma eki öncesi: ``proposed_name``); kaybedenler kayıttaki
    sırayla (ürün güvene göre sıralı yazar)."""
    ham = [(rec.get("strategy"), rec.get("proposed_name") or rec.get("new_name"), rec.get("confidence"))]
    ham += [(r.get("strategy"), r.get("new_name"), r.get("confidence")) for r in rec.get("runners_up") or []]
    gorulen: set[str] = set()
    cikti = []
    for s, a, c in ham:
        if not s or not a or s in gorulen:
            continue
        gorulen.add(s)
        cikti.append((str(s), str(a), float(c or 0.0)))
    return cikti


def ayni_rol(a: str, b: str, gevsek) -> bool:
    """Adlar eşit değil ama gevşek ölçüt (``ad_bagi_olc`` ölçütü) bir yönde eş sayıyor."""
    return a != b and (bool(gevsek(a, [b])) or bool(gevsek(b, [a])))


def uzlasma(adaylar: list[tuple[str, str, float]], gevsek) -> tuple[str, tuple[str, ...], str | None]:
    """Aday kümesi → (sınıf, uzlaşan kanallar, uzlaşılan ad).

    Sınıf en güçlüsü: ``ayni_ad`` > ``ayni_rol`` > ``celiski``; tek kanal ``tek``. Grup: güven
    sırasında ilk eşi olan aday + onunla eş olanlar; uzlaşılan ad o ilk adayın adı."""
    if not adaylar:
        return "tek", (), None
    if len(adaylar) == 1:
        return "tek", (adaylar[0][0],), adaylar[0][1]
    olcutler = (("ayni_ad", lambda a, b: a == b), ("ayni_rol", lambda a, b: ayni_rol(a, b, gevsek)))
    for sinif, es in olcutler:
        for i, (s0, a0, _c0) in enumerate(adaylar):
            grup = [s0] + [s for j, (s, a, _c) in enumerate(adaylar) if j != i and es(a0, a)]
            if len(grup) > 1:
                return sinif, tuple(sorted(grup)), a0
    return "celiski", tuple(sorted(s for s, _a, _c in adaylar)), adaylar[0][1]


def bilesim_etiketi(sinif: str, kanallar: tuple[str, ...]) -> str:
    return f"{sinif}:{'+'.join(kanallar)}"


def cerceve_tabani(deger: str | None) -> str | None:
    """``DW_AT_frame_base`` metni → ``x29`` / ``sp`` / None."""
    s = str(deger or "")
    if re.search(r"DW_OP_reg29\b", s):
        return "x29"
    if re.search(r"DW_OP_reg31\b", s):
        return "sp"
    return None


_DWARF5_ADRES = re.compile(r"\(indexed \([0-9a-fA-F]+\) address = (0x[0-9a-fA-F]+)\)")


def dwarf5_adres_duzelt(metin: str) -> str:
    """DWARF 5 ``DW_FORM_addrx`` biçimi (``(indexed (00000000) address = 0x…)``) → ``(0x…)``:
    ``ad_bagi_olc.dwarf_islevleri`` low_pc'yi ilk sözcükten okuyor (Debian dbgsym'de DWARF 4 / ``addr``)."""
    return _DWARF5_ADRES.sub(r"(\1)", metin)


def _yigin_donustur(yer, taban: str | None, kayma: int):
    if yer is None or yer[0] != "stack":
        return yer
    if taban == "x29":
        return ("stack", yer[1] + kayma)
    return None


def macho_yigin_donustur(islevler: dict[int, dict], tabanlar: dict[int, str | None],
                         kayma: int = MACHO_X29_KAYMA) -> dict[int, dict]:
    """``ad_bagi_olc.dwarf_islevleri`` çıktısında yığın yerlerini Ghidra'nın giriş-SP ofsetine çevirir.

    ``x29`` tabanlı işlevde ofset + ``kayma``; ``sp`` ya da bilinmeyen tabanlıda yığın yeri atılır
    (yargılanmaz). Yazmaç yerleri değişmez. Yerinde değiştirir ve döndürür."""
    for low, fn in islevler.items():
        taban = tabanlar.get(low)
        for d in fn["hepsi"]:      # ``params``'daki kayıtlar ``hepsi``'ndekilerle aynı nesne
            d["giris"] = _yigin_donustur(d["giris"], taban, kayma)
            d["yerler"] = {y for y in (_yigin_donustur(x, taban, kayma) for x in d["yerler"]) if y}
    return islevler


def tum_cagrilar(govde: str, belirtec: str) -> list[tuple[str, int]]:
    """Belirtecin tam argüman olarak geçtiği HER çağrı: [(çağrılan, argüman sırası)].

    ``c_namer._enclosing_call``'un yöntemiyle (sola doğru parantez derinliği), ama ilk değil hepsi."""
    sonuc = []
    for m in re.finditer(r"\b" + re.escape(belirtec) + r"\b", govde):
        derinlik = virgul = 0
        sinir = None            # belirtecin argümanının sol sınırı (en yakın derinlik-0 ``,`` ya da ``(``)
        i = m.start() - 1
        while i >= 0:
            ch = govde[i]
            if ch in ")]":
                derinlik += 1
            elif ch in "([":
                if derinlik == 0:
                    break
                derinlik -= 1
            elif ch == "," and derinlik == 0:
                virgul += 1
                if sinir is None:
                    sinir = i
            elif ch in ";{}" and derinlik == 0:
                i = -1
                break
            i -= 1
        if i < 0 or govde[i] != "(":
            continue
        # belirteç argümanın tamamı mı: solunda (tip dönüşümü parantezleri dışında) boşluk, sağında ``,`` / ``)``
        sol = govde[(i if sinir is None else sinir) + 1:m.start()]
        if re.sub(r"\([^()]*\)", "", sol).strip():
            continue
        j = m.end()
        while j < len(govde) and govde[j] in " \t\n":
            j += 1
        if j >= len(govde) or govde[j] not in ",)":
            continue
        ad = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", govde[:i])
        if ad:
            sonuc.append((ad.group(1), virgul))
    return sonuc


def atama_sayisi(govde: str, belirtec: str) -> int:
    """``belirtec = …`` (``==`` ve bileşik atama değil) sayısı."""
    return len(re.findall(r"(?<![\w.>])" + re.escape(belirtec) + r"\s*=(?!=)", govde))


def isaretci_mi(tip: str | None) -> bool | None:
    return None if not tip else "*" in tip


_API_DESEN: dict[int, re.Pattern] = {}


def api_param_adlari(govde: str, belirtec: str, db) -> list[str]:
    """``api_param``'ın (``APIParamDB.propagate_params``) çağrı yeri başına önerdiği adlar.

    Ürünün ayrıştırmasıyla aynı (``ad(argümanlar)`` deseni, basit virgül bölmesi; ürün yalnız İLK
    çağrı yerinin adını yazar): belirtecin argüman olduğu her bilinen API çağrısında veritabanındaki
    parametre adı, gövdedeki sırayla. ``db``: API adı → parametre adları."""
    desen = _API_DESEN.get(id(db))
    if desen is None:
        desen = _API_DESEN[id(db)] = re.compile(
            r"\b(" + "|".join(re.escape(n) for n in sorted(db, key=len, reverse=True)) + r")\s*\(([^)]*)\)")
    adlar = []
    for m in desen.finditer(govde):
        for arg, pad in zip((a.strip() for a in m.group(2).split(",")), db.get(m.group(1)) or ()):
            if arg == belirtec:
                adlar.append(pad)
    return adlar


def tutarlilik(adlar: list[str]) -> str:
    """(k2) çağrı yerleri arasında adın tutarlılığı: ``yok`` / ``tekil`` / ``coklu_tutarli`` /
    ``coklu_tutarsiz``."""
    if not adlar:
        return "yok"
    if len(adlar) == 1:
        return "tekil"
    return "coklu_tutarli" if len(set(adlar)) == 1 else "coklu_tutarsiz"


def ek_kosullar(govde: str | None, belirtec: str, var_tipi: str | None, bicim: str | None,
                api_db=None) -> dict:
    """Ön kayıt §3 ek koşulları: k1 (çağrılan belgeli tabloda), k2 (çoklu çağrı yeri; ``k2t``: api_param
    adının çağrı yerleri arasında tutarlılığı), k3 (tip uyumu, k1'in çağrılanında), k4 (atama sayısı)."""
    if govde is None:
        return {"k1": "govde_yok", "k2": "govde_yok", "k2t": "govde_yok", "k3": "govde_yok", "k4": "govde_yok"}
    cagrilar = tum_cagrilar(govde, belirtec)
    k1, k3 = "cagri_yok", "bilinmiyor"
    if cagrilar:
        cagrilan, sira = cagrilar[0]
        kayit = IT.ara(cagrilan, bicim)
        k1 = "tabloda" if kayit is not None else "tabloda_degil"
        if kayit is not None and sira < kayit.parametre_sayisi:
            a, b = isaretci_mi(var_tipi), isaretci_mi(kayit.parametreler[sira])
            if a is not None and b is not None:
                k3 = "uyumlu" if a == b else "uyumsuz"
    bilinen = [c for c in cagrilar if IT.ara(c[0], bicim) is not None]
    k2 = "coklu" if len(cagrilar) >= 2 else ("tekil" if cagrilar else "yok")
    n = atama_sayisi(govde, belirtec)
    k2t = tutarlilik(api_param_adlari(govde, belirtec, api_db)) if api_db is not None else "olculmedi"
    return {"k1": k1, "k2": k2, "k2t": k2t, "k2_tabloda": len(bilinen), "k3": k3,
            "k4": "atama_0" if n == 0 else ("atama_1" if n == 1 else "atama_2+")}


# ---------------------------------------------------------------------------
# sayım
# ---------------------------------------------------------------------------
class Sayac:
    """Anahtar → (n, doğru) ve DIE kümesi; program başına ayrı."""

    def __init__(self) -> None:
        self.c: dict[tuple, collections.Counter] = collections.defaultdict(collections.Counter)
        self.die: dict[tuple, dict] = collections.defaultdict(dict)
        self.prog: dict[tuple, set] = collections.defaultdict(set)

    def ekle(self, anahtar: tuple, program: str, ikili: str, die, dogru: bool, **ek: int) -> None:
        s = self.c[anahtar]
        s["n"] += 1
        s["dogru"] += int(dogru)
        for k, v in ek.items():
            s[k] += int(v)
        d = self.die[anahtar]
        k = (ikili, die)
        d[k] = d.get(k, False) or dogru
        self.prog[anahtar].add(program)

    def satirlar(self, adlar: tuple[str, ...]) -> list[dict]:
        out = []
        for anahtar in sorted(self.c, key=lambda x: tuple(str(y) for y in x)):
            s = self.c[anahtar]
            d = self.die[anahtar]
            dn, dk = len(d), sum(1 for v in d.values() if v)
            r = dict(zip(adlar, anahtar))
            r.update({k: v for k, v in sorted(s.items())})
            r.update({"kesinlik": round(s["dogru"] / s["n"], 4) if s["n"] else None,
                      "wilson_alt": wilson_alt(s["dogru"], s["n"]), "die": dn, "die_dogru": dk,
                      "die_wilson_alt": wilson_alt(dk, dn), "program": sorted(self.prog[anahtar])})
            out.append(r)
        return out


def govde_kes(metin: str | None) -> str | None:
    """Decompile dosyası → işlev gövdesi (ilk ``{``'dan sonrası): imzadaki ``long param_1`` çağrı
    sanılmasın."""
    if metin is None:
        return None
    i = metin.find("{")
    return metin[i + 1:] if i >= 0 else metin


def _govde_oku(ws: Path, f: str, onbellek: dict) -> str | None:
    if f not in onbellek:
        p = Path(ws) / "static" / "ghidra_output" / "decompiled" / f"{f}.c"
        onbellek[f] = govde_kes(p.read_text(encoding="utf-8", errors="replace")) if p.is_file() else None
    return onbellek[f]


def _var_tipi(vars_adres: dict, f: str, adres: str | None, g: str) -> str | None:
    for v in vars_adres.get((f, adres), []):
        if v.get("name") == g:
            return v.get("type")
    return None


def program_olc(anahtar: str, veri: dict, dwarf: dict, ofset: int, uretim: set, gevsek, tam,
                bicim: str | None, s: dict, dokum: list | None) -> dict:
    """Bir programın bütün sayımları ``s``'teki sayaçlara eklenir; programın künyesi döner."""
    prog = program_adi(anahtar)
    baglar = AB.baglari_kur(veri["r1"], veri["r2"], veri["prov"], veri["pcode"])
    yargilar = AB.kol_yargilari(baglar, dwarf, ofset, uretim, gevsek, tam)
    pp = ((veri["prov"] or {}).get("per_function")) or {}
    r2 = ((veri["r2"] or {}).get("per_function")) or {}
    vars_adres = {(x.get("n"), x.get("a")): x.get("vars") or [] for x in veri["pcode"]}
    govdeler: dict = {}
    kunye = collections.Counter()
    die_kayit: dict[tuple, list] = collections.defaultdict(list)
    for b, y in zip(baglar, yargilar):
        kunye["bag"] += 1
        eslendi = y["durum"] == "eslendi"
        kunye["eslendi"] += int(eslendi)
        if eslendi:
            die_kayit[(y["adres"], y["die"])].append((b["kayit"], b["kanal"], b["ad"], y["hukum"]["gevsek"]))
        if b["kayit"] != "R2":
            if b["kayit"] == "R1":
                s["b3"].ekle((y["tur"], "kanal", f"R1:{b['kanal']}"), prog, anahtar, None, False)
            continue
        rec = (pp.get(b["f"]) or {}).get(b["g"])
        if rec is None:
            kunye["koken_yok"] += 1
            continue
        if rec.get("new_name") != (r2.get(b["f"]) or {}).get(b["g"]):
            kunye["koken_harita_uyusmaz"] += 1
        kesik = kesik_mi(rec)
        kunye["kesik"] += int(kesik)
        adaylar = aday_listesi(rec)
        sinif, kanallar, ad = uzlasma(adaylar, gevsek)
        etiket = bilesim_etiketi(sinif, kanallar)
        # B-3 etkisi: bütün bağlar (eşlenmeyen dahil) — kural uygulanırsa koda yazılan
        s["b3"].ekle((y["tur"], "uzlasma", etiket), prog, anahtar, None, False)
        s["b3"].ekle((y["tur"], "kanal", f"R2:{b['kanal']}"), prog, anahtar, None, False)
        if not eslendi:
            continue
        kaynak = y["kaynak"]
        kazanan_dogru = bool(y["hukum"]["gevsek"])
        uz_dogru = bool(gevsek(ad, [kaynak])) if ad else False
        s["uzlasma"].ekle((y["tur"], sinif, etiket), prog, anahtar, y["die"], uz_dogru,
                          kazanan_dogru=kazanan_dogru, kesik=kesik)
        s["uzlasma_sinif"].ekle((y["tur"], sinif), prog, anahtar, y["die"], uz_dogru,
                                kazanan_dogru=kazanan_dogru)
        for st, a, _c in adaylar:
            s["aday"].ekle((y["tur"], st, "kazanan" if st == adaylar[0][0] else "kaybeden"), prog, anahtar,
                           y["die"], bool(gevsek(a, [kaynak])))
            s["aday_toplam"].ekle((y["tur"], st), prog, anahtar, y["die"], bool(gevsek(a, [kaynak])))
        if b["kanal"] in EK_KOSUL_KANALLARI:
            govde = _govde_oku(Path(veri["ws"]), b["f"], govdeler)
            ek = ek_kosullar(govde, b["g"], _var_tipi(vars_adres, b["f"], b["adres"], b["g"]), bicim,
                             s.get("api_db"))
            if b["kanal"] == "api_param" and govde is not None and s.get("api_db") is not None:
                # yeniden üretimin birebirliği: ilk çağrı yerinin adı = köken kaydındaki api_param adı
                ilk = api_param_adlari(govde, b["g"], s["api_db"])[:1]
                kunye["api_param_ilk_ad_esit" if ilk == [adaylar[0][1]] else "api_param_ilk_ad_farkli"] += 1
            for k in ("k1", "k2", "k2t", "k3", "k4"):
                s["ek"].ekle((b["kanal"], y["tur"], k, ek[k]), prog, anahtar, y["die"], kazanan_dogru)
            s["ek"].ekle((b["kanal"], y["tur"], "k1+k3", f"{ek['k1']}+{ek['k3']}"), prog, anahtar, y["die"],
                         kazanan_dogru)
        if dokum is not None:
            dokum.append({"ikili": anahtar, "f": b["f"], "g": b["g"], "tur": y["tur"], "kaynak": kaynak,
                          "yazilan": b["ad"], "adaylar": adaylar, "sinif": etiket, "uzlasilan": ad})
    # R1 ↔ R2 aynı kaynak değişkeninde (DIE): yapı gereği beklenti ≈ 0
    for _k, lst in die_kayit.items():
        kayitlar = {x[0] for x in lst}
        if {"R1", "R2"} <= kayitlar:
            a1 = [x[2] for x in lst if x[0] == "R1"]
            a2 = [x[2] for x in lst if x[0] == "R2"]
            kunye["r1_r2_ayni_die"] += 1
            kunye["r1_r2_ayni_ad"] += int(bool(set(a1) & set(a2)))
            kunye["r1_r2_ayni_rol"] += int(any(ayni_rol(p, q, gevsek) for p in a1 for q in a2))
    s["yargi"][anahtar] = {"K": yargilar}
    return dict(sorted(kunye.items()))


def hukum_tablosu(kanal_satirlari: list[dict], uzlasma_satirlari: list[dict], b3: list[dict],
                  esik: float = AD_ESIGI, en_az: int = A13_EN_AZ_PROGRAM) -> dict:
    """Bileşim (tek kanal ya da uzlaşma) başına: Wilson alt, program sayısı, eşiği geçiyor mu; en yakın üç;
    B-3 uygulanırsa koda yazılan bağ sayısı (bütün bağlar)."""
    b3_say = {(r["tur"], r["tablo"], r["bilesim"]): r["n"] for r in b3}
    satirlar = []
    for r in kanal_satirlari:
        satirlar.append({"tur": r["tur"], "tablo": "kanal", "bilesim": r["kanal"], "n": r["eslendi"],
                         "dogru": r["gevsek_dogru"], "wilson_alt": r["wilson_alt"],
                         "program": r["program"], "koda_yazilan": b3_say.get((r["tur"], "kanal", r["kanal"]))})
    for r in uzlasma_satirlari:
        satirlar.append({"tur": r["tur"], "tablo": "uzlasma", "bilesim": r["bilesim"], "n": r["n"],
                         "dogru": r["dogru"], "wilson_alt": r["wilson_alt"], "program": r["program"],
                         "koda_yazilan": b3_say.get((r["tur"], "uzlasma", r["bilesim"]))})
    for r in satirlar:
        r["program_sayisi"] = len(r["program"])
        r["gecer"] = bool(r["wilson_alt"] is not None and r["wilson_alt"] >= esik
                          and r["program_sayisi"] >= en_az)
        r["fark"] = None if r["wilson_alt"] is None else round(esik - r["wilson_alt"], 4)
    sirali = sorted(satirlar, key=lambda r: (-(r["wilson_alt"] or 0.0), r["tur"], r["tablo"], r["bilesim"]))
    adayli = [r for r in sirali if r["program_sayisi"] >= en_az]
    return {"esik": round(esik, 6), "en_az_program": en_az, "gecen": [r for r in sirali if r["gecer"]],
            "en_yakin_uc": adayli[:3], "hepsi": sirali}


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
def macho_dwarf_yukle(dwarf_dosyasi: Path, kayma: int = MACHO_X29_KAYMA) -> tuple[dict, dict]:
    """dSYM içindeki DWARF → (low_pc → işlev kaydı, yığın dönüşümlü), çerçeve tabanı sayımı."""
    ana = AB.dwarf_metin_ayristir(dwarf5_adres_duzelt(AB._dwarfdump("--debug-info", "-v", str(dwarf_dosyasi))))
    islevler = AB.dwarf_islevleri(ana, None, {})
    tabanlar: dict[int, str | None] = {}
    for _off, d in ana.items():
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attr"]:
            continue
        try:
            low = int(d["attr"]["DW_AT_low_pc"].strip(")").split()[0], 16)
        except (ValueError, IndexError):
            continue
        tabanlar[low] = cerceve_tabani(d["attr"].get("DW_AT_frame_base"))
    sayim = collections.Counter(str(v) for v in tabanlar.values())
    return macho_yigin_donustur(islevler, tabanlar, kayma), dict(sorted(sayim.items()))


def _topla_kanal(yargi: dict) -> list[dict]:
    t = AK.tablo(yargi)["satirlar"]
    for r in t:
        r["program"] = sorted({program_adi(a) for a, kollar in yargi.items()
                               for y in kollar.get("K", []) if y["kanal"] == r["kanal"] and y["tur"] == r["tur"]
                               and y["durum"] == "eslendi"})
    return t


def olc(debian_kok: Path | None, yalniz: list[str] | None, machos: list[tuple[str, Path, Path]],
        kayma: int, dokum_kok: Path | None) -> dict:
    gevsek, tam = AB.ad_olcutleri()
    from karadul.reconstruction.api_param_db import APIParamDB
    s = {k: Sayac() for k in ("uzlasma", "uzlasma_sinif", "aday", "aday_toplam", "ek", "b3")}
    s["api_db"] = APIParamDB()._db      # api_param'ın kendi veritabanı (k2t; salt okunur)
    s["yargi"] = {}
    kunyeler = {}
    dokum: list | None = [] if dokum_kok is not None else None
    if debian_kok is not None:
        esleme = AB._json(AB.DBGSYM_ESLEME)
        for anahtar in yalniz or AB.S8_DEBIAN:
            dsym = Path(esleme[anahtar]["debug"])
            veri = AB.kol_oku(Path(debian_kok), anahtar)
            dwarf = AB.dwarf_yukle(dsym)
            adresler = {int(x["a"], 16) for x in veri["pcode"] if x.get("a")}
            ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in adresler))
            uretim = AB.IO._derleyici_simgeleri(dsym, ofset)
            kunyeler[anahtar] = program_olc(anahtar, veri, dwarf, ofset, uretim, gevsek, tam, IT.BICIM_ELF,
                                            s, dokum)
            kunyeler[anahtar]["ofset"] = hex(ofset)
    for anahtar, kok, dwarf_dosyasi in machos:
        veri = AB.kol_oku(Path(kok), anahtar)
        dwarf, tabanlar = macho_dwarf_yukle(dwarf_dosyasi, kayma)
        adresler = {int(x["a"], 16) for x in veri["pcode"] if x.get("a")}
        ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in adresler))
        kunyeler[anahtar] = program_olc(anahtar, veri, dwarf, ofset, set(), gevsek, tam, IT.BICIM_MACHO,
                                        s, dokum)
        kunyeler[anahtar].update({"ofset": hex(ofset), "cerceve_tabani": tabanlar, "yigin_kayma": kayma,
                                  "dwarf_islev": len(dwarf)})
    yargi = s.pop("yargi")
    # DIE başına doğru / yanlış (GK-AD1 / GK-AS3'ün "doğru adlandırılan değişken" sayısı; U1)
    die_toplam = {o: dict(sorted(collections.Counter(
        x["durum"] for a in sorted(yargi) for x in AB.die_durumlari(yargi[a]["K"], o).values()).items()))
        for o in ("gevsek", "tam")}
    kanal_program = {a: _topla_kanal({a: y}) for a, y in sorted(yargi.items())}
    kanal_birlesik = _topla_kanal(yargi)
    uz = s["uzlasma"].satirlar(("tur", "sinif", "bilesim"))
    b3 = [dict(r, tablo=r.pop("tablo_tur")) for r in s["b3"].satirlar(("tur", "tablo_tur", "bilesim"))]
    sonuc = {
        "kunye": kunyeler,
        "die_toplam": die_toplam,
        "kanal_birlesik": kanal_birlesik,
        "kanal_program": kanal_program,
        "uzlasma": uz,
        "uzlasma_sinif": s["uzlasma_sinif"].satirlar(("tur", "sinif")),
        "aday": s["aday"].satirlar(("tur", "kanal", "rol")),
        "aday_toplam": s["aday_toplam"].satirlar(("tur", "kanal")),
        "ek_kosul": s["ek"].satirlar(("kanal", "tur", "kosul", "deger")),
        "b3": b3,
        "yanlis_sinif": AK.sinif(yargi, "K", sorted({y["kanal"] for k in yargi.values() for y in k["K"]})),
        "hukum": hukum_tablosu(kanal_birlesik, uz, b3),
    }
    # program başına uzlaşma (bir programın tabloyu sürüklediği görülsün)
    sonuc["uzlasma_program"] = _uzlasma_program(uz, s["uzlasma"])
    if dokum is not None:
        sonuc["_dokum"] = dokum
    return sonuc


def _uzlasma_program(uz: list[dict], sayac: Sayac) -> list[dict]:
    """Uzlaşma bileşimi × program: n, doğru, Wilson alt (DIE kümesinden; ikili ayrımı)."""
    out = []
    for anahtar, d in sorted(sayac.die.items(), key=lambda x: tuple(str(y) for y in x[0])):
        by: dict[str, list] = collections.defaultdict(list)
        for (ikili, _die), v in d.items():
            by[ikili].append(v)
        for ikili, v in sorted(by.items()):
            out.append({"tur": anahtar[0], "sinif": anahtar[1], "bilesim": anahtar[2], "ikili": ikili,
                        "die": len(v), "die_dogru": sum(v), "die_wilson_alt": wilson_alt(sum(v), len(v))})
    return out


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    q = alt.add_parser("olc")
    q.add_argument("--debian-kok", type=Path, help="S8 ürün çıktısı kökü (Debian 7 ikili)")
    q.add_argument("--yalniz", action="append", help="yalnız bu Debian ikilileri (A-42)")
    q.add_argument("--macho", action="append", default=[], help="anahtar=<kök>=<dSYM DWARF dosyası>")
    q.add_argument("--yigin-kayma", type=int, default=MACHO_X29_KAYMA)
    q.add_argument("--cikti", type=Path, required=True, help="sayım JSON'unun dizini (ozet)")
    q.add_argument("--dokum", type=Path, help="adlı döküm dizini (koşu kökünde; depoya girmez)")
    q.add_argument("--ad", required=True)
    return p


def main(argv=None) -> int:
    a = parser().parse_args(argv)
    machos = []
    for m in a.macho:
        anahtar, kok, dw = m.split("=", 2)
        machos.append((anahtar, Path(kok), Path(dw)))
    cikti = AB.cikti_koku(a.cikti)
    sonuc = olc(a.debian_kok, a.yalniz, machos, a.yigin_kayma, a.dokum)
    dokum = sonuc.pop("_dokum", None)
    _yaz(cikti / f"uzlasma_{a.ad}.json", sonuc)
    if dokum is not None:
        _yaz(AB.cikti_koku(a.dokum) / f"dokum_{a.ad}.json", dokum)
    for r in sonuc["hukum"]["hepsi"][:12]:
        print(r["tur"], r["tablo"], r["bilesim"], r["n"], r["dogru"], r["wilson_alt"], r["program_sayisi"],
              r["koda_yazilan"])
    print("gecen", len(sonuc["hukum"]["gecen"]), "kunye", json.dumps(sonuc["kunye"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
