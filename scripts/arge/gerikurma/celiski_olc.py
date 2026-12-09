#!/usr/bin/env python3
"""GK-C3: önsözün "çelişki" kuralı — sınıflama, önce → sonra kıyası, davranış örneklemi.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKC3.md``. Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-C3_on_kayit.md``.

Girdiler ``urun_onsoz_olc.py``'nin K4 koluyla aynı yoldan kurulur (``girdiler``, ``_dokumler``,
``bilinen_tipler("K4")``, imza tablosu, veri dökümü; betik İÇE AKTARILIR, değiştirilmez).
Girdi köklerine yazılmaz.

Alt komutlar
------------
* ``sinifla``: her ikilinin evreninde (``bildirim.evren_kur``, bu ağacın kodu) önsözün
  "çelişki" dediği adlar ve — koddan BAĞIMSIZ — tanım ↔ Ghidra imzası karşılaştırmasının
  konum konum sınıfı (aşağıda). Önce kolunda (kod değişmeden) evrenin ``celiski`` sayısı
  sınıflanan bütün farklara, sonra kolunda yalnız "kalır" sınıflarına eşit olmalıdır
  (``tutarlilik`` alanı). Ayrıca çelişki nedeniyle yazılmayan çağrı çifti (birim, ad).
* ``kiyas``: iki K4 ölçümü (önce / sonra; ``urun_onsoz_olc.py olc --kol K4`` çıktısı) ve bayrak
  kapalı tabanın K4 ölçümü: geçen, taban'da geçip bu kolda düşen, yeni geçen, çelişki çağrı
  çifti, önsözün değiştiği dosya.

Konum sınıfları (Ghidra tipi ``g``, tanım tipi ``t``; yalnız farklı konumlar)
--------------------------------------------------------------------------
* ``g`` ``undefined`` ailesinden DEĞİL: dönüşte bir yan ``void`` öbürü değilse ``void_deger``,
  yoksa ``bilgili_fark`` (iki taraf da bilgili ve farklı).
* ``g`` ``undefined`` ailesinden (``undefined``, ``undefinedN``, bunlara işaretçi, dizi):
  dönüşte ``t`` ``void`` ise ``void_deger``; ``g`` dizi ise ``dizi``; ``t`` işlev işaretçisi ise
  ``islev_isaretcisi``; işaretçi derinliği farklıysa ``derinlik_g_fazla`` (ör. ``undefined8 *`` ↔
  ``uint64_t``) ya da ``derinlik_t_fazla`` (ör. ``undefined8`` ↔ ``char *``); derinlik eşitse
  çıplak ``undefined`` → ``bilgisiz_boysuz``; ``undefinedN`` → tanımın temel tipinin boyu
  (``BOY_TABLOSU``; yalnız veri modelinden bağımsız adlar) N ise ``bilgisiz_boy_esit``, değilse
  ``boy_farki``, çıkarılamıyorsa ``boy_bilinmiyor``.
* Parametre SAYISI farkı: ad düzeyinde ``parametre_sayisi`` (konum sınıflanmaz).

"Bilgisiz" (kuralın kaldırdığı) konumlar: ``bilgisiz_boy_esit``, ``bilgisiz_boysuz``. Ad düzeyinde
çelişki kalkar ⇔ ad tanım ↔ Ghidra sınıfındadır, parametre sayısı aynıdır ve farklı bütün
konumlar bilgisizdir.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)

_UO_YOLU = DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gk_c3_urun_onsoz_olc", _UO_YOLU)
UO = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = UO   # dataclass'lar modülü sys.modules'ta arar
_spec.loader.exec_module(UO)

KOL = "K4"

# ---------------------------------------------------------------------------
# Bağımsız sınıflayıcı (bildirim.py'nin kuralından AYRI yazıldı; ikisi tutarlılıkta karşılaştırılır)
# ---------------------------------------------------------------------------
BILGISIZ_SINIFLAR = frozenset({"bilgisiz_boy_esit", "bilgisiz_boysuz"})
_NITELEYICI = frozenset({"const", "volatile", "restrict", "__restrict", "__restrict__"})
_UNDEF_RE = re.compile(r"^undefined(\d*)$")
_DIZI_RE = re.compile(r"\[\s*\d*\s*\]")

#: Veri modelinden (ILP32 / LP64 / LLP64) bağımsız boylar. `long`, `size_t`, işaretçi … YOK.
BOY_TABLOSU: dict[str, int] = {}
for _boy, _adlar in {
    1: ("char", "signed char", "unsigned char", "int8_t", "uint8_t", "_Bool", "bool", "byte", "sbyte",
        "uchar", "undefined1", "int_least8_t", "uint_least8_t"),
    2: ("short", "short int", "signed short", "signed short int", "unsigned short", "unsigned short int",
        "int16_t", "uint16_t", "word", "sword", "ushort", "wchar16", "undefined2", "int_least16_t",
        "uint_least16_t"),
    4: ("int", "signed", "signed int", "unsigned", "unsigned int", "int32_t", "uint32_t", "dword", "sdword",
        "uint", "wchar32", "float", "undefined4", "int_least32_t", "uint_least32_t"),
    8: ("long long", "long long int", "signed long long", "signed long long int", "unsigned long long",
        "unsigned long long int", "int64_t", "uint64_t", "qword", "sqword", "longlong", "ulonglong",
        "double", "undefined8", "int_least64_t", "uint_least64_t"),
    16: ("__int128", "unsigned __int128"),
}.items():
    for _a in _adlar:
        BOY_TABLOSU[_a] = _boy


def _parca(tip: str) -> tuple[str, int, bool, bool]:
    """(temel tip, işaretçi derinliği, dizi mi, işlev işaretçisi mi); niteleyiciler atılır."""
    t = " ".join(tip.split())
    islev = "(" in t
    dizi = bool(_DIZI_RE.search(t))
    t = _DIZI_RE.sub(" ", t)
    derinlik = t.count("*")
    sozcukler = [s for s in re.findall(r"[A-Za-z_]\w*", t) if s not in _NITELEYICI]
    return " ".join(sozcukler), derinlik, dizi, islev


def tanim_boyu(temel: str, tipler: frozenset[str]) -> int | None:
    adlar = temel.split()
    if not adlar:
        return None
    if not all(a in B.C_TIP_SOZCUKLERI or a in tipler for a in adlar):
        return None
    return BOY_TABLOSU.get(temel)


def konum_sinifi(t: str, g: str, donus: bool, tipler: frozenset[str]) -> str:
    gt, gd, gdizi, _ = _parca(g)
    tt, td, tdizi, tislev = _parca(t)
    m = _UNDEF_RE.match(gt)
    t_void = tt == "void" and td == 0
    if m is None:
        g_void = gt == "void" and gd == 0
        if donus and g_void != t_void:
            return "void_deger"
        return "bilgili_fark"
    if donus and t_void:
        return "void_deger"
    if gdizi or tdizi:   # tanım tarafı dizi: ön kayıttan sonra eklenen daraltma (GK-C3.md kalem 3)
        return "dizi"
    if tislev:
        return "islev_isaretcisi"
    if not tt:           # adsız / boş tip: ön kayıttan sonra eklenen daraltma
        return "bilgili_fark"
    if gd > td:
        return "derinlik_g_fazla"
    if gd < td:
        return "derinlik_t_fazla"
    if not m.group(1):
        return "bilgisiz_boysuz"
    n = int(m.group(1))
    boy = tanim_boyu(tt, tipler)
    if boy is None:
        return "boy_bilinmiyor:" + ("void" if tt == "void" else ("isaretci" if td else "deger"))
    return "bilgisiz_boy_esit" if boy == n else "boy_farki"


def imza_sinifi(t: B.Imza, g: B.Imza, tipler: frozenset[str]) -> tuple[str, list[tuple[str, str, str, str]]]:
    """Ad düzeyinde sınıf ve konumlar [(konum, sınıf, t, g)]; eşitse ("esit", [])."""
    if t.esas == g.esas:
        return "esit", []
    if len(t.parametreler) != len(g.parametreler):
        return "parametre_sayisi", []
    konumlar = []
    for i, (x, y) in enumerate(zip((t.donus, *t.parametreler), (g.donus, *g.parametreler))):
        if x == y:
            continue
        konumlar.append(("donus" if i == 0 else "parametre", konum_sinifi(x, y, i == 0, tipler), x, y))
    kalan = sorted({k[1] for k in konumlar if k[1] not in BILGISIZ_SINIFLAR})
    return ("bilgisiz" if not kalan else "+".join(kalan)), konumlar


def ad_siniflari(birimler: dict[str, str], islevler: list, tipler: frozenset[str]) -> dict[str, dict]:
    """``_islev_karari``'nın akışını izleyerek çelişki adaylarını sınıflar (koddan bağımsız).

    Döner: ad → {koken, sinif, konumlar, taslak}; yalnız iki kaynağın farklı imza söylediği adlar.
    """
    tanimlar: dict[str, list] = {}
    for anahtar in sorted(birimler):
        for t in B.birim_tanimlari(birimler[anahtar], anahtar):
            tanimlar.setdefault(t.ad, []).append(t)
    adrese: dict[int, dict] = {}
    ada: dict[str, list] = {}
    for k in islevler:
        if not isinstance(k, dict):
            continue
        try:
            a = int(str(k.get("address", "")), 16)
        except ValueError:
            a = None
        if a is not None and a not in adrese:
            adrese[a] = k
        ada.setdefault(str(k.get("name", "")), []).append(k)
    sonuc: dict[str, dict] = {}
    for ad, tl in sorted(tanimlar.items()):
        if any(re.search(r"(?:::|~)\s*%s\s*\(" % re.escape(ad), t.imza) for t in tl):
            continue
        ayrik = [B.imza_ayristir(t.imza, ad) for t in tl]
        if any(a is None for a in ayrik):
            continue
        if len({(a.esas, a.degisken) for a in ayrik}) > 1:
            sonuc[ad] = {"koken": "tanim_tanim", "sinif": "tanim_tanim", "konumlar": [], "taslak": False}
            continue
        kayitlar = [adrese[t.adres] for t in tl if t.adres is not None and t.adres in adrese]
        if not kayitlar:
            kayitlar = list(ada.get(ad, []))
        taslak = bool(kayitlar) and all(bool(k.get("is_thunk")) for k in kayitlar)
        bilgili = [k for k in kayitlar if B.ghidra_imzasi_bilgili(k)]
        if not bilgili:
            continue
        gesas = {B.ghidra_imzasi(k).esas for k in bilgili}
        if len(gesas) > 1:
            sonuc[ad] = {"koken": "ghidra_ghidra", "sinif": "ghidra_ghidra", "konumlar": [], "taslak": taslak}
            continue
        g = B.ghidra_imzasi(bilgili[0])
        sinif, konumlar = imza_sinifi(ayrik[0], g, tipler)
        if sinif == "esit":
            continue
        sonuc[ad] = {"koken": "tanim_ghidra", "sinif": sinif, "konumlar": konumlar, "taslak": taslak}
    return sonuc


# ---------------------------------------------------------------------------
# sinifla
# ---------------------------------------------------------------------------
def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _kunye() -> dict:
    git = subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=False).stdout.strip()
    kirli = subprocess.run(["git", "-C", str(DEPO), "status", "--porcelain", "--", "karadul"],
                           capture_output=True, text=True, check=False).stdout.strip()
    return {"git_head": git, "karadul_kirli": bool(kirli), "bildirim_sha256": _sha(Path(B.__file__).read_bytes()),
            "betik_sha256": _sha(Path(__file__).read_bytes()),
            "urun_onsoz_olc_sha256": _sha(_UO_YOLU.read_bytes()),
            "zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}


def ikili_sinifla(g) -> tuple[dict, dict]:
    birimler = UO.OO.birimleri_oku(g.proje)
    u = UO.uret(KOL, g, birimler)
    islevler, _ = UO._dokumler(g)
    tipler = UO.bilinen_tipler(KOL, g)
    siniflar = ad_siniflari(birimler, islevler, tipler)
    evren_celiski = {a for a, k in u.evren.islevler.items() if k.neden == B.NEDEN_CELISKI}
    tahmin_kalir = {a for a, s in siniflar.items() if s["sinif"] != "bilgisiz"}
    tahmin_hepsi = set(siniflar)
    ad_sinifi = collections.Counter(s["sinif"] for s in siniflar.values())
    koken = collections.Counter(s["koken"] for s in siniflar.values())
    konum = collections.Counter(f"{k[0]}:{k[1]}" for s in siniflar.values() for k in s["konumlar"])
    # Kalan çelişkilerde konum sınıfı (yalnız tanım ↔ Ghidra, kuralın kaldırmadığı adlar)
    kalan_konum = collections.Counter(
        f"{k[0]}:{k[1]}" for a, s in siniflar.items() if a in evren_celiski for k in s["konumlar"]
        if k[1] not in BILGISIZ_SINIFLAR)
    tip_cifti = collections.Counter(
        f"{k[1]}|{k[3]} <> {k[2]}" for s in siniflar.values() for k in s["konumlar"])
    # Çelişki nedeniyle yazılmayan çağrı çifti (birim, ad)
    cift = 0
    cift_sinif = collections.Counter()
    for anahtar, o in u.onsozler.items():
        cagri = set(o.cagrilan_adlar)
        for a, n in o.yazilmayan:
            if n == B.NEDEN_CELISKI and a in cagri:
                cift += 1
                cift_sinif[siniflar.get(a, {}).get("sinif", "?")] += 1
    karar = collections.Counter(f"{k.kaynak or '-'}|{k.neden or 'yazilir'}" for k in u.evren.islevler.values())
    ozet = {
        "etiket": g.etiket,
        "tanim_adi": len({t for t in u.evren.islevler if u.evren.islevler[t].neden != B.NEDEN_KAYNAK_YOK}),
        "evren_celiski": len(evren_celiski),
        "siniflanan_fark": len(tahmin_hepsi),
        "tahmin_kalir": len(tahmin_kalir),
        "tutarlilik": {
            "evren_eq_hepsi": evren_celiski == tahmin_hepsi,
            "evren_eq_kalir": evren_celiski == tahmin_kalir,
            "evren_eksi_hepsi": len(evren_celiski - tahmin_hepsi),
            "hepsi_eksi_evren": len(tahmin_hepsi - evren_celiski),
        },
        "koken": dict(koken.most_common()),
        "ad_sinifi": dict(ad_sinifi.most_common()),
        "konum_sinifi": dict(konum.most_common()),
        "kalan_konum_sinifi": dict(kalan_konum.most_common()),
        "taslak_celiski": sum(1 for a in evren_celiski if siniflar.get(a, {}).get("taslak")),
        "celiski_cagri_cifti": cift,
        "celiski_cagri_cifti_sinif": dict(cift_sinif.most_common()),
        "evren_karar": dict(sorted(karar.items())),
        "onsoz_kume_sha256": UO.OO.onsoz_kume_ozeti(u.onsozler),
    }
    ayrinti = {
        "tip_cifti": dict(tip_cifti.most_common(80)),
        "adlar": {a: {"sinif": s["sinif"], "koken": s["koken"], "taslak": s["taslak"],
                      "konumlar": s["konumlar"], "evren_celiski": a in evren_celiski}
                  for a, s in sorted(siniflar.items())},
        "onsoz_sha256": {k: _sha(o.metin.encode("utf-8")) for k, o in sorted(u.onsozler.items())},
    }
    return ozet, ayrinti


def _topla(ozetler: list[dict]) -> dict:
    t: dict = {"evren_celiski": 0, "siniflanan_fark": 0, "tahmin_kalir": 0, "celiski_cagri_cifti": 0,
               "taslak_celiski": 0}
    sayac = {k: collections.Counter() for k in ("koken", "ad_sinifi", "konum_sinifi", "kalan_konum_sinifi",
                                                 "celiski_cagri_cifti_sinif")}
    for o in ozetler:
        for k in t:
            t[k] += o[k]
        for k, c in sayac.items():
            c.update(o[k])
    t.update({k: dict(c.most_common()) for k, c in sayac.items()})
    t["tutarlilik_evren_eq_hepsi"] = all(o["tutarlilik"]["evren_eq_hepsi"] for o in ozetler)
    t["tutarlilik_evren_eq_kalir"] = all(o["tutarlilik"]["evren_eq_kalir"] for o in ozetler)
    return t


def komut_sinifla(args: argparse.Namespace) -> int:
    cikti = args.cikti.expanduser().resolve()
    for salt in (args.kok.expanduser().resolve(), args.ana.expanduser().resolve()):
        if cikti == salt or salt in cikti.parents:
            raise SystemExit(f"çıktı girdi kökünün içinde olamaz: {cikti}")
    cikti.mkdir(parents=True, exist_ok=True)
    ozetler, ayrintilar = [], {}
    for g in UO.girdiler(args.ana, args.yalniz, args.kok):
        print(f"[{datetime.datetime.now():%H:%M:%S}] sinifla {args.ad} {g.etiket}", flush=True)
        o, a = ikili_sinifla(g)
        print("   ", json.dumps({k: o[k] for k in ("evren_celiski", "siniflanan_fark", "tahmin_kalir",
                                                  "celiski_cagri_cifti")}), flush=True)
        ozetler.append(o)
        ayrintilar[g.etiket] = a
    sonuc = {"kunye": {**_kunye(), "kok": str(args.kok), "ad": args.ad}, "toplam": _topla(ozetler),
             "ikililer": ozetler}
    (cikti / f"sinif_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    # Ad düzeyindeki ayrıntı (üçüncü taraf adları) yalnız koşu kökünde; depoya girmez.
    (cikti / f"sinif_{args.ad}_ayrinti.json").write_text(json.dumps(ayrintilar, ensure_ascii=False, indent=0),
                                                         encoding="utf-8")
    print(json.dumps(sonuc["toplam"], ensure_ascii=False), flush=True)
    return 0


# ---------------------------------------------------------------------------
# kiyas (K4 önce → sonra; bayrak kapalı tabana göre düşen)
# ---------------------------------------------------------------------------
def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _gecen(kayitlar: list[dict]) -> set[str]:
    return {r["dosya"] for r in kayitlar if r.get("durum") == "tamam" and r["hata_K"] == 0}


def _cift(kayitlar: list[dict]) -> int:
    return sum((r.get("onsoz") or {}).get("yazilmayan_cagrilan", {}).get(B.NEDEN_CELISKI, 0) for r in kayitlar)


def _onsoz(kayitlar: list[dict]) -> dict[str, str]:
    return {r["dosya"]: (r.get("onsoz") or {}).get("sha256", "") for r in kayitlar}


def kiyas(once: Path, sonra: Path, taban: Path | None) -> dict:
    satirlar = {}
    for d in sorted((once / KOL).iterdir()):
        ad = d.name
        o, s = _jsonl(d / "dosyalar.jsonl"), _jsonl(sonra / KOL / ad / "dosyalar.jsonl")
        go, gs = _gecen(o), _gecen(s)
        oo, os_ = _onsoz(o), _onsoz(s)
        x = {"dosya": len(o), "gecen": [len(go), len(gs)], "yeni_gecen": sorted(gs - go),
             "dusen": sorted(go - gs), "celiski_cagri_cifti": [_cift(o), _cift(s)],
             "onsoz_degisen": sum(1 for k in oo if oo[k] != os_.get(k)),
             "dosya_kumesi_esit": set(oo) == set(os_)}
        if taban is not None:
            gt = _gecen(_jsonl(taban / KOL / ad / "dosyalar.jsonl"))
            x["taban_gecen"] = len(gt)
            x["tabanda_gecip_dusen"] = [len(gt - go), len(gt - gs)]
            x["tabanda_gecip_dusen_geri_gelen"] = len((gt - go) & gs)
            x["tabanda_gecip_sonra_dusen_yeni"] = sorted((gt - gs) - (gt - go))
        satirlar[ad] = x
    toplam = {
        "dosya": sum(x["dosya"] for x in satirlar.values()),
        "gecen": [sum(x["gecen"][i] for x in satirlar.values()) for i in (0, 1)],
        "yeni_gecen": sum(len(x["yeni_gecen"]) for x in satirlar.values()),
        "dusen": sum(len(x["dusen"]) for x in satirlar.values()),
        "celiski_cagri_cifti": [sum(x["celiski_cagri_cifti"][i] for x in satirlar.values()) for i in (0, 1)],
        "onsoz_degisen": sum(x["onsoz_degisen"] for x in satirlar.values()),
    }
    if taban is not None:
        toplam["taban_gecen"] = sum(x["taban_gecen"] for x in satirlar.values())
        toplam["tabanda_gecip_dusen"] = [sum(x["tabanda_gecip_dusen"][i] for x in satirlar.values()) for i in (0, 1)]
        toplam["tabanda_gecip_dusen_geri_gelen"] = sum(x["tabanda_gecip_dusen_geri_gelen"] for x in satirlar.values())
        toplam["tabanda_gecip_sonra_dusen_yeni"] = sum(len(x["tabanda_gecip_sonra_dusen_yeni"]) for x in satirlar.values())
    return {"toplam": toplam, "ikililer": satirlar}


def komut_kiyas(args: argparse.Namespace) -> int:
    r = kiyas(args.once, args.sonra, args.taban)
    args.cikti.mkdir(parents=True, exist_ok=True)
    (args.cikti / f"kiyas_{args.ad}.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(r["toplam"], ensure_ascii=False))
    for ad, x in r["ikililer"].items():
        print(ad, x["gecen"], "düşen", len(x["dusen"]), "yeni", len(x["yeni_gecen"]),
              "taban-düşen", x.get("tabanda_gecip_dusen"), "çift", x["celiski_cagri_cifti"])
    return 0


# ---------------------------------------------------------------------------
# davranış (C5, C6): yeni geçen ↔ taban örneklemi, K1 (bayt_eş) ve K2 (P-code öykünmesi)
# ---------------------------------------------------------------------------
#: GK-C3 örneklemi (ön kayıt §3 C5); GK-E2'nin k2_aday_olc tohumu / boyu ayrı kavramdır.
C3_TOHUM = 20261202
C3_ORNEK_BOYU = 150


def _betik(ad: str):
    yol = DEPO / "scripts" / "arge" / "gerikurma" / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gk_c3_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _islevler(g, dosyalar: set[str], k1) -> list[dict]:
    """Dosyalardaki işlevler (``// Function`` / ``// Address`` / ``// Size`` başlıkları)."""
    sonuc = []
    for d in sorted(dosyalar):
        metin = (g.proje / d).read_text(encoding="utf-8", errors="replace")
        for m in k1._ISLEV_BASLIGI.finditer(metin):
            sonuc.append({"cikti": g.etiket, "dosya": d, "islev": m.group(1), "adres": m.group(2).lower(),
                          "boyut": int(m.group(3))})
    return sonuc


def orneklem_kur(havuz: dict[str, list[dict]], n: int, tohum: int,
                 adet: dict[str, int] | None = None) -> tuple[list[dict], dict[str, int]]:
    """İkililere orantılı (en büyük kalan) tohumlu örneklem; ``adet`` verilirse ikili başına o kadar."""
    toplam = sum(len(v) for v in havuz.values())
    if adet is None:
        n = min(n, toplam)
        pay = {e: n * len(v) / toplam for e, v in havuz.items()} if toplam else {}
        adet = {e: int(p) for e, p in pay.items()}
        for e in sorted(pay, key=lambda e: (-(pay[e] - adet[e]), e))[:n - sum(adet.values())]:
            adet[e] += 1
    secilen = []
    for e in sorted(havuz):
        k = min(adet.get(e, 0), len(havuz[e]))
        rng = random.Random(f"{tohum}:{e}")
        secilen += rng.sample(sorted(havuz[e], key=lambda x: (x["dosya"], x["islev"], x["adres"])), k)
    return secilen, adet


def komut_davranis_derle(args: argparse.Namespace) -> int:
    """Örneklemleri seç, birimleri derle (K1: beş profil; K2 profili), K1 hükmünü yaz. JVM yok."""
    import concurrent.futures
    k1 = _betik("k1_olc")
    ck = _betik("cift_kumesi")
    kk = k1.kk
    k2_profili = tuple(_betik("k2_aday_olc").K2_PROFILI)   # GK-E2'nin K2 profili (içe aktarılır)
    kok = args.cikti.expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    girdiler = {g.etiket: g for g in UO.girdiler(args.ana, args.yalniz, args.kok)}
    gecen = {}
    for taraf, olcum in (("once", args.once), ("sonra", args.sonra)):
        gecen[taraf] = {e: _gecen(_jsonl(olcum / KOL / e.replace("/", "__") / "dosyalar.jsonl")) for e in girdiler}
    havuz = {"yeni": {}, "taban": {}}
    for e, g in girdiler.items():
        havuz["yeni"][e] = _islevler(g, gecen["sonra"][e] - gecen["once"][e], k1)
        havuz["taban"][e] = _islevler(g, gecen["once"][e], k1)
    yeni, adet = orneklem_kur(havuz["yeni"], args.n, C3_TOHUM)
    taban, _ = orneklem_kur(havuz["taban"], args.n, C3_TOHUM, adet)
    orneklem = [dict(x, kol="yeni", onsoz_olcum=str(args.sonra)) for x in yeni] + \
               [dict(x, kol="taban", onsoz_olcum=str(args.once)) for x in taban]
    birimler = sorted({(x["kol"], x["cikti"], x["dosya"], x["onsoz_olcum"]) for x in orneklem})
    print(f"havuz yeni {sum(len(v) for v in havuz['yeni'].values())} taban "
          f"{sum(len(v) for v in havuz['taban'].values())}; örneklem yeni {len(yeni)} taban {len(taban)}; "
          f"birim {len(birimler)}", flush=True)
    ozgunler: dict[str, tuple] = {}
    for e, g in girdiler.items():
        ham = [p for p in (g.statik.parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
        assert len(ham) == 1, ham
        ozgun = kk.Nesne.oku(ham[0])
        macho = ozgun.bicim == "macho"
        ad_adresi: dict[str, int] = {}
        cakisan: set[str] = set()
        for p in sorted((g.proje / "src").rglob("*.c")):
            for m in k1._ISLEV_BASLIGI.finditer(p.read_text(encoding="utf-8", errors="replace")):
                if ad_adresi.setdefault(m.group(1), int(m.group(2), 16)) != int(m.group(2), 16):
                    cakisan.add(m.group(1))
        for ad in cakisan:
            del ad_adresi[ad]
        onek = "_" if macho else ""
        cozucu = kk.BagliCozucu(ozgun, ad_adresi, simge_oneki=onek)
        ozgunler[e] = (ham[0], ozgun, macho, onek, cozucu, kk.objdump_coz(ham[0], ozgun))

    def derle(b) -> dict:
        kol, e, dosya, olcum = b
        g = girdiler[e]
        ham, ozgun, macho, onek, _, _ = ozgunler[e]
        onsoz = UO._onsoz_yolu(Path(olcum) / KOL / e.replace("/", "__") / "onsoz", dosya)
        ek = ["--target=" + ("arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"),
              *([] if macho else k1.ELF_EK_BAYRAKLARI), f"-I{g.proje / 'include'}",
              "-include", str(g.proje / "include" / "types.h"), "-include", str(onsoz), DIL_BAYRAGI]
        ad = hashlib.sha1(f"{kol}:{e}:{dosya}".encode()).hexdigest()[:20]
        nesneler, hatalar = {}, {}
        for p in (*kk.DERLEME_PROFILLERI, "K2"):
            hedef = kok / "obj" / p.lstrip("-") / f"{ad}.o"
            if p == "K2":
                tamam, hata, _ = ck.derle(kok, g.proje, ck.CLANG, k2_profili[0], [], dosya, hedef,
                                          (*ek[:1], *ek[1:-1], *k2_profili[1:], ek[-1]))
            else:
                tamam, hata, _ = ck.derle(kok, g.proje, ck.CLANG, p, [], dosya, hedef, tuple(ek))
            if tamam:
                nesneler[p] = str(hedef)
            else:
                hatalar[p] = hata[:200]
        return {"kol": kol, "cikti": e, "dosya": dosya, "nesneler": nesneler, "hatalar": hatalar,
                "onsoz_sha256": _sha(onsoz.read_bytes()) if onsoz.is_file() else None}

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as havuz_:
        derlenen = {(d["kol"], d["cikti"], d["dosya"]): d for d in havuz_.map(derle, birimler)}
    okunan: dict[str, object] = {}
    for x in orneklem:
        d = derlenen[(x["kol"], x["cikti"], x["dosya"])]
        x["k2_nesnesi"] = d["nesneler"].get("K2")
        x["derleme_hatasi"] = d["hatalar"]
        _, ozgun, _, onek, cozucu, ozgun_komut = ozgunler[x["cikti"]]
        og = ozgun.bagli_goruntu(int(x["adres"], 16) - cozucu.fark, x["boyut"], ozgun_komut)
        gecen_p, hukumsuz = [], []
        for p in kk.DERLEME_PROFILLERI:
            yol = d["nesneler"].get(p)
            if yol is None:
                hukumsuz.append(f"{p}: derlenmedi")
                continue
            if yol not in okunan:
                okunan[yol] = kk.Nesne.oku(Path(yol))
            ag = okunan[yol].islev(onek + x["islev"])
            if og is None or ag is None:
                hukumsuz.append(f"{p}: " + ("özgün baytlar okunamadı" if og is None else "aday simgesi yok"))
                continue
            if kk.bayt_es_bagli(ag, og, cozucu).gecti:
                gecen_p.append(p)
        x["k1"] = kk.GECTI if gecen_p else (kk.HUKUMSUZ if len(hukumsuz) == len(kk.DERLEME_PROFILLERI) else kk.GECMEDI)
        x["k1_gecen_profil"] = gecen_p
        x["k1_hukumsuz"] = hukumsuz
    sonuc = {"kunye": {**_kunye(), "kok": str(args.kok), "once": str(args.once), "sonra": str(args.sonra),
                       "tohum": C3_TOHUM, "n": args.n, "k2_profili": k2_profili,
                       "k1_profilleri": list(kk.DERLEME_PROFILLERI), "derleme_sn": round(time.time() - t0, 1),
                       "yuk": os.getloadavg()},
             "havuz": {k: {e: len(v) for e, v in h.items()} for k, h in havuz.items()},
             "adet": adet, "orneklem": orneklem}
    args.cikti.mkdir(parents=True, exist_ok=True)
    (kok / f"davranis_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    for kol in ("yeni", "taban"):
        xs = [x for x in orneklem if x["kol"] == kol]
        print(kol, len(xs), "K1", dict(collections.Counter(x["k1"] for x in xs)),
              "K2 nesnesi yok", sum(1 for x in xs if not x["k2_nesnesi"]), flush=True)
    return 0


def komut_davranis_k2(args: argparse.Namespace) -> int:
    """K2 (P-code öykünmesi; main'in motoru, GK-E3 kuralları açık). Ghidra kuyruğundan koşulur."""
    from karadul.reconstruction.gerikurma import goruntu as G
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    from karadul.reconstruction.gerikurma import oykun as O
    k1 = _betik("k1_olc")
    O.DONMEZ_CAGRI_KURALI = O.BELLEK_TUZAGI_KURALI = True
    veri = json.loads(args.girdi.read_text(encoding="utf-8"))
    girdiler = {g.etiket: g for g in UO.girdiler(args.ana, None, args.kok)}
    hazir: dict[str, tuple] = {}
    oyk = O.Oykunucu()
    nesneler: dict[str, object] = {}
    t0 = time.time()
    xs = veri["orneklem"]
    if args.ilk:
        xs = [x for x in xs if x["kol"] == "yeni"][:args.ilk] + [x for x in xs if x["kol"] == "taban"][:args.ilk]
    for x in xs:
        e = x["cikti"]
        if e not in hazir:
            g = girdiler[e]
            ham = [p for p in (g.statik.parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
            ozgun = kk.Nesne.oku(ham[0])
            ad_adresi: dict[str, int] = {}
            cakisan: set[str] = set()
            for p in sorted((g.proje / "src").rglob("*.c")):
                for m in k1._ISLEV_BASLIGI.finditer(p.read_text(encoding="utf-8", errors="replace")):
                    if ad_adresi.setdefault(m.group(1), int(m.group(2), 16)) != int(m.group(2), 16):
                        cakisan.add(m.group(1))
            for ad in cakisan:
                del ad_adresi[ad]
            hazir[e] = (G.Goruntu(ozgun), ad_adresi, "_" if ozgun.bicim == "macho" else "")
        goruntu, ad_adresi, onek = hazir[e]
        yol = x.get("k2_nesnesi")
        if yol and yol not in nesneler:
            nesneler[yol] = kk.Nesne.oku(Path(yol))
        if not yol:
            h = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok")
        else:
            h, _ = O.urun_cifti(oyk, nesneler[yol], onek + x["islev"], goruntu, ad_adresi, onek,
                                int(x["adres"], 16), x["boyut"])
        x["k2"] = h.sozluk()
        print(f"{x['kol']} {e} {x['islev']} {h.hukum} {h.neden[:60]}", flush=True)
    ozet = {}
    for kol in ("yeni", "taban"):
        ks = [x for x in xs if x["kol"] == kol]
        say = collections.Counter(x["k2"]["hukum"] for x in ks)
        ozet[kol] = {"n": len(ks), "k1": dict(collections.Counter(x["k1"] for x in ks)),
                     "k2": {h: say.get(h, 0) for h in (O.FARK_VAR, O.FARK_VAR_ARAYUZ, O.FARK_YOK, O.FARK_YOK_TUZAK,
                                                       O.HUKUMSUZ)},
                     "k2_fark_var_orani": k1.oran(say.get(O.FARK_VAR, 0), len(ks)),
                     "hukumsuz_neden": dict(collections.Counter(x["k2"]["neden"].split(" (")[0] for x in ks
                                                                if x["k2"]["hukum"] == O.HUKUMSUZ).most_common()),
                     "kanal": dict(collections.Counter(f'{x["k2"]["hukum"]}:{x["k2"]["kanal"]}' for x in ks
                                                       if x["k2"]["hukum"] in (O.FARK_VAR, O.FARK_VAR_ARAYUZ)))}
    sonuc = {"kunye": {**_kunye(), "girdi": str(args.girdi), "ilk": args.ilk, "sure_sn": round(time.time() - t0, 1),
                       "yuk": os.getloadavg(),
                       "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM,
                                    "DONMEZ_CAGRI_KURALI": O.DONMEZ_CAGRI_KURALI,
                                    "BELLEK_TUZAGI_KURALI": O.BELLEK_TUZAGI_KURALI},
                       "oykun_sha256": _sha(Path(O.__file__).read_bytes())},
             "ozet": ozet, "kayitlar": xs}
    args.cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(ozet, ensure_ascii=False, indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("sinifla")
    s.add_argument("--ana", required=True, type=Path)
    s.add_argument("--kok", required=True, type=Path, help="S8 ürün kökü (…/GKAS2/s8_E, …/ANA/s8_taban_82595172)")
    s.add_argument("--ad", required=True)
    s.add_argument("--yalniz", action="append")
    s.add_argument("--cikti", required=True, type=Path)
    k = alt.add_parser("kiyas")
    k.add_argument("--once", required=True, type=Path, help="önce kolunun olc çıktısı (içinde K4/)")
    k.add_argument("--sonra", required=True, type=Path)
    k.add_argument("--taban", type=Path, default=None, help="bayrak kapalı tabanın K4 ölçümü (önce)")
    k.add_argument("--ad", required=True)
    k.add_argument("--cikti", required=True, type=Path)
    d = alt.add_parser("davranis_derle", help="C5: örneklem + derleme (K1 beş profil, K2 profili) + K1")
    d.add_argument("--ana", required=True, type=Path)
    d.add_argument("--kok", required=True, type=Path, help="S8 ürün kökü (…/GKAS2/s8_EV2)")
    d.add_argument("--once", required=True, type=Path, help="önce kolunun K4 ölçümü (önsözler dahil)")
    d.add_argument("--sonra", required=True, type=Path)
    d.add_argument("--yalniz", action="append")
    d.add_argument("--n", type=int, default=C3_ORNEK_BOYU)
    d.add_argument("--is", dest="is_sayisi", type=int, default=3)
    d.add_argument("--ad", required=True)
    d.add_argument("--cikti", required=True, type=Path, help="derleme kökü (korumalı düzende yazılabilir tek yer)")
    q = alt.add_parser("davranis_k2", help="C5: K2 (Ghidra kuyruğundan)")
    q.add_argument("--ana", required=True, type=Path)
    q.add_argument("--kok", required=True, type=Path)
    q.add_argument("--girdi", required=True, type=Path, help="davranis_derle çıktısı")
    q.add_argument("--ilk", type=int, default=0, help="kol başına ilk k (küçük sınama)")
    q.add_argument("--cikti", required=True, type=Path)
    args = ap.parse_args(argv)
    if getattr(args, "is_sayisi", 1) > 3:
        raise SystemExit("eşzamanlı derleme en çok 3 (gönderim)")
    return {"sinifla": komut_sinifla, "kiyas": komut_kiyas, "davranis_derle": komut_davranis_derle,
            "davranis_k2": komut_davranis_k2}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
