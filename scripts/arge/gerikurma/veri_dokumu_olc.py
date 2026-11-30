#!/usr/bin/env python3
"""GK-VT1: veri simgesi tip dökümünün (``static/ghidra_data.json``) ölçümü.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKVT1.md`` (hüküm 6). Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-VT1_on_kayit.md``.

Hiçbir şey çalıştırılmaz: girdiler ürün koşularının çıktıları (``urun_kos.py`` kökleri) ve
kendi derlediğimiz ``tree``'nin ``.dSYM``'i (``/usr/bin/dwarfdump`` ile okunur). Girdi köklerine
yazılmaz.

Komutlar::

    python scripts/arge/gerikurma/veri_dokumu_olc.py kapsam --kok <B> --cikti <ozet>
    python scripts/arge/gerikurma/veri_dokumu_olc.py sure --kok <B> --cikti <ozet>
    python scripts/arge/gerikurma/veri_dokumu_olc.py esitlik --a <A> --b <B> --cikti <ozet>
    python scripts/arge/gerikurma/veri_dokumu_olc.py dogruluk --dsym <x.dSYM> --kok <koşu> --cikti <ozet>
    python scripts/arge/gerikurma/veri_dokumu_olc.py belirlenimci --a <dosya> --b <dosya>

Kapsam (hüküm 6 b): çıktının ``src/**/*.c`` birimlerinde ``bildirim.birim_onsozu``'nun
``tur="veri"`` saydığı adlar; evren ``bildirim.evren_kur``, bilinen tip kümesi o çıktının
``include/types.h``'sinden (``tip_kumesi.tip_kumesi``; GK-C2'nin K2 kolu). Ad dökümde "var" =
bir kaydın ``ad``'ı ile birebir aynı; ayrı sütun: Ghidra'nın örtüşme öneki (``_`` + kayıt adı).
Ad listeleri depoya girmez (üçüncü taraf ikililer): yalnız koşu kökündeki ``ozet/`` altına.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.ghidra.headless import ADIM_DATA, VERI_DOKUMU_SEMASI  # noqa: E402
from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import tip_kumesi as T  # noqa: E402


def _yukle(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


ESITLIK = _yukle("gk_vt1_s8_esitlik", DEPO / "scripts" / "arge" / "hiz" / "s8_esitlik.py")

S8_ANAHTARLARI: tuple[str, ...] = ESITLIK.S8_ANAHTARLARI
DOKUM_ADI = "ghidra_data.json"
HAM_DOKUM_ADI = "data.json"
#: Ad sonundaki adres (``DAT_00104010``, ``s_usage_00102000``, ``PTR_DAT_…``).
_ADRES_SONU = re.compile(r"(?:_|Ram)([0-9a-fA-F]{6,})$")


def _json(yol: Path) -> Any:
    return json.loads(yol.read_text(encoding="utf-8"))


def calisma_alani(ikili_koku: Path) -> Path:
    return ESITLIK._calisma_alani(ikili_koku)


def birimleri_oku(proje: Path) -> dict[str, str]:
    return {str(p.relative_to(proje)): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((proje / "src").rglob("*.c"))}


def _liste(veri: Any, alan: str) -> list:
    return veri.get(alan, []) if isinstance(veri, dict) else (veri or [])


# ---------------------------------------------------------------------------
# Kapsam (hüküm 6 b)
# ---------------------------------------------------------------------------
def veri_adlari(birimler: dict[str, str], islevler: list, semboller: list,
                tipler: frozenset[str]) -> tuple[set[str], int]:
    """Çıktıda geçen veri adları (ikili düzeyinde tekil) ve (birim, ad) çifti sayısı."""
    evren = B.evren_kur(birimler, islevler, semboller, tipler)
    adlar: set[str] = set()
    cift = 0
    for k in sorted(birimler):
        o = B.birim_onsozu(birimler[k], evren)
        for b in o.bildirimler:
            if b.tur == "veri":
                adlar.add(b.ad)
                cift += 1
    return adlar, cift


def _adres_int(adres: str) -> int | None:
    if ":" in adres:
        return None
    try:
        return int(adres, 16)
    except ValueError:
        return None


def eksik_nedeni(ad: str, ada: dict[str, dict], adrese: dict[int, dict],
                 araliklar: list[tuple[int, int, str]]) -> tuple[str, str | None]:
    """Dökümde birebir (ve ``_`` önekiyle) bulunmayan adın nedeni ve varsa ilgili kaydın adı."""
    m = _ADRES_SONU.search(ad)
    if m:
        a = int(m.group(1), 16)
        k = adrese.get(a)
        if k is not None:
            return "adres_var_ad_farkli", k["ad"]
        for bas, son, kad in araliklar:   # (az sayıda; ölçüm betiği)
            if bas < a < son:
                return "tanimli_verinin_icinde", kad
        return "adres_dokumde_yok", None
    for aday in ("_" + ad, ad[1:] if ad.startswith("_") else None):
        if aday and aday in ada:
            return "alt_cizgi_farki", aday
    return "adresiz_ad_dokumde_yok", None


def ikili_kapsami(ikili_koku: Path) -> tuple[dict, dict]:
    """(sayım, ayrıntı) — ayrıntı ad listeleri taşır (depoya girmez)."""
    alan = calisma_alani(ikili_koku)
    statik = alan / "static"
    proje = ikili_koku / "out" / "src"
    dokum = _json(statik / DOKUM_ADI)
    if dokum.get("sema") != VERI_DOKUMU_SEMASI:
        raise SystemExit(f"{statik / DOKUM_ADI}: şema {dokum.get('sema')!r}")
    tipler = T.tip_kumesi((proje / "include" / "types.h").read_text(encoding="utf-8",
                                                                     errors="replace"))
    adlar, cift = veri_adlari(birimleri_oku(proje),
                              _liste(_json(statik / "ghidra_functions.json"), "functions"),
                              _liste(_json(statik / "symbols.json"), "symbols"), tipler)
    kayitlar = dokum.get("kayitlar", [])
    ada: dict[str, dict] = {}
    for k in kayitlar:
        ada.setdefault(k["ad"], k)
    adrese: dict[int, dict] = {}
    araliklar: list[tuple[int, int, str]] = []
    for k in kayitlar:
        a = _adres_int(k["adres"])
        if a is None:
            continue
        adrese.setdefault(a, k)
        if isinstance(k.get("boyut"), int) and k["boyut"] > 1:
            araliklar.append((a, a + k["boyut"], k["ad"]))

    birebir, onekli, eksik = [], [], []
    for ad in sorted(adlar):
        if ad in ada:
            birebir.append((ad, ada[ad]))
        elif ad.startswith("_") and ad[1:] in ada:
            onekli.append((ad, ada[ad[1:]]))
        else:
            eksik.append((ad,) + eksik_nedeni(ad, ada, adrese, araliklar))
    bulunan = birebir + onekli
    tur = collections.Counter(k["tur"] for _, k in bulunan)
    tanimsiz = [k for _, k in bulunan if k["tur"] == "tanimsiz"]
    tanimsiz_boyutsuz = [k for k in tanimsiz if k.get("boyut") is None]
    sayim = {
        "ikili": str(ikili_koku),
        "dokum_durumu": dokum.get("durum"),
        "dokum_kayit": dokum.get("kayit_sayisi"),
        "dokum_kume": dokum.get("kume_sayilari"),
        "veri_adi": len(adlar),
        "birim_ad_cifti": cift,
        "birebir": len(birebir),
        "onekli": len(onekli),
        "eksik": len(eksik),
        "bulunan_tur": dict(sorted(tur.items())),
        "bulunan_tanimsiz": len(tanimsiz),
        "bulunan_tanimsiz_degil": len(bulunan) - len(tanimsiz),
        "bulunan_boyut_bilinen": sum(1 for _, k in bulunan if k.get("boyut") is not None),
        "tanimsiz_boyutsuz": len(tanimsiz_boyutsuz),
        "tanimsiz_boyutsuz_erisimli": sum(1 for k in tanimsiz_boyutsuz
                                          if k.get("erisim_genislikleri")),
        "bulunan_kume": dict(sorted(collections.Counter(k.get("kume") for _, k in bulunan).items())),
        "eksik_neden": dict(sorted(collections.Counter(n for _, n, _ in eksik).items())),
    }
    ayrinti = {"eksik": [{"ad": a, "neden": n, "ilgili": i} for a, n, i in eksik],
               "onekli": [a for a, _ in onekli]}
    return sayim, ayrinti


def _anahtarlar(kok: Path, yalniz: list[str] | None) -> list[str]:
    secilen = [a for a in S8_ANAHTARLARI if not yalniz or a in yalniz]
    return [a for a in secilen if (kok / a / "BITTI").exists() or (kok / a / "out").is_dir()]


def komut_kapsam(args: argparse.Namespace) -> int:
    kok = args.kok.expanduser().resolve()
    cikti = args.cikti.expanduser().resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    sonuc, ayrinti = {}, {}
    for a in _anahtarlar(kok, args.yalniz):
        sonuc[a], ayrinti[a] = ikili_kapsami(kok / a)
    (cikti / f"kapsam_{args.ad}.json").write_text(
        json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    (cikti / f"kapsam_{args.ad}_adlar.json").write_text(
        json.dumps(ayrinti, ensure_ascii=False, indent=1), encoding="utf-8")
    print(kapsam_md(sonuc))
    return 0


def _y(p: int, q: int) -> str:
    return f"{p} / {q} (%{100.0 * p / q:.1f})".replace(".", ",") if q else f"{p} / 0"


def kapsam_md(sonuc: dict) -> str:
    satir = ["| İkili | veri adı | dökümde birebir | `_` önekiyle | yok | bulunanda `tanimsiz` değil | "
             "boyut bilinen | `tanimsiz`+boyutsuzda erişim genişliği |",
             "|---|---|---|---|---|---|---|---|"]
    top = collections.Counter()
    for a, s in sonuc.items():
        bul = s["birebir"] + s["onekli"]
        satir.append(f"| {a} | {s['veri_adi']} | {_y(s['birebir'], s['veri_adi'])} | {s['onekli']} | "
                     f"{s['eksik']} | {_y(s['bulunan_tanimsiz_degil'], bul)} | "
                     f"{_y(s['bulunan_boyut_bilinen'], bul)} | "
                     f"{_y(s['tanimsiz_boyutsuz_erisimli'], s['tanimsiz_boyutsuz'])} |")
        for k in ("veri_adi", "birebir", "onekli", "eksik", "bulunan_tanimsiz_degil",
                  "bulunan_boyut_bilinen", "tanimsiz_boyutsuz_erisimli", "tanimsiz_boyutsuz"):
            top[k] += s[k]
    bul = top["birebir"] + top["onekli"]
    satir.append(f"| **toplam** | {top['veri_adi']} | {_y(top['birebir'], top['veri_adi'])} | "
                 f"{top['onekli']} | {top['eksik']} | {_y(top['bulunan_tanimsiz_degil'], bul)} | "
                 f"{_y(top['bulunan_boyut_bilinen'], bul)} | "
                 f"{_y(top['tanimsiz_boyutsuz_erisimli'], top['tanimsiz_boyutsuz'])} |")
    return "\n".join(satir) + "\n"


# ---------------------------------------------------------------------------
# Süre (hüküm 6 a)
# ---------------------------------------------------------------------------
def ikili_suresi(ikili_koku: Path) -> dict:
    durum = _json(calisma_alani(ikili_koku) / "static" / "ghidra_status.json")
    adim = durum.get("adim_sureleri") or {}
    toplam = sum(float(v) for v in adim.values())
    veri = adim.get(ADIM_DATA)
    return {"veri_sn": veri, "ghidra_adimlari_sn": round(toplam, 3),
            "oran": (round(float(veri) / toplam, 5) if veri is not None and toplam else None),
            "adim_sayisi": len(adim)}


def komut_sure(args: argparse.Namespace) -> int:
    kok = args.kok.expanduser().resolve()
    cikti = args.cikti.expanduser().resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    sonuc = {a: ikili_suresi(kok / a) for a in _anahtarlar(kok, args.yalniz)}
    kunye = {n: (kok / n).read_text(encoding="utf-8").strip()
             for n in ("yuk_basta.txt", "yuk_sonda.txt") if (kok / n).exists()}
    (cikti / f"sure_{args.ad}.json").write_text(
        json.dumps({"kunye": kunye, "ikililer": sonuc}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print("| İkili | `ghidra.data` sn | Ghidra adımları sn | oran |\n|---|---|---|---|")
    for a, s in sonuc.items():
        oran = "—" if s["oran"] is None else f"%{100 * s['oran']:.2f}".replace(".", ",")
        print(f"| {a} | {s['veri_sn']} | {s['ghidra_adimlari_sn']} | {oran} |")
    print("\n" + "\n".join(f"{k}: {v}" for k, v in kunye.items()))
    return 0


# ---------------------------------------------------------------------------
# Eşitlik (hüküm 6 d)
# ---------------------------------------------------------------------------
#: Yeni adımın yazdığı dosyalar ve zaman taşıyan durum dosyası: eşitlik kümesinin dışında.
ESITLIK_DISI = frozenset({DOKUM_ADI, HAM_DOKUM_ADI, "ghidra_status.json"})


def _dosyalar(statik: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for p in sorted(statik.glob("ghidra_*.json")):
        if p.name not in ESITLIK_DISI:
            out["static/" + p.name] = p
    if (statik / "symbols.json").exists():
        out["static/symbols.json"] = statik / "symbols.json"
    go = statik / "ghidra_output"
    for p in sorted(go.glob("*.json")):
        if p.name not in ESITLIK_DISI:
            out["ghidra_output/" + p.name] = p
    for p in sorted((go / "decompiled").glob("*.c")):
        out["ghidra_output/decompiled/" + p.name] = p
    return out


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def ikili_esitligi(a_koku: Path, b_koku: Path) -> dict:
    sa = calisma_alani(a_koku) / "static"
    sb = calisma_alani(b_koku) / "static"
    da, db = _dosyalar(sa), _dosyalar(sb)
    yalniz_a = sorted(set(da) - set(db))
    yalniz_b = sorted(set(db) - set(da))
    bayt_farkli, json_esit_bayt_farkli = [], []
    for ad in sorted(set(da) & set(db)):
        if da[ad].read_bytes() == db[ad].read_bytes():
            continue
        if ad.endswith(".json"):
            ja = ESITLIK._temizle(_json(da[ad]), ESITLIK.HARIC_ALANLAR)
            jb = ESITLIK._temizle(_json(db[ad]), ESITLIK.HARIC_ALANLAR)
            if ja == jb:
                json_esit_bayt_farkli.append(ad)
                continue
        bayt_farkli.append(ad)
    c_sayisi = sum(1 for ad in da if ad.startswith("ghidra_output/decompiled/"))
    yeni = {n: (sb / n).exists() for n in (DOKUM_ADI,)}
    yeni["ghidra_output/" + HAM_DOKUM_ADI] = (sb / "ghidra_output" / HAM_DOKUM_ADI).exists()
    return {"dosya": len(set(da) & set(db)), "decompile_c": c_sayisi,
            "yalniz_a": yalniz_a, "yalniz_b": yalniz_b, "bayt_farkli": bayt_farkli,
            "yalniz_zaman_alani_farkli": json_esit_bayt_farkli,
            "esit": not (yalniz_a or yalniz_b or bayt_farkli), "b_yeni_dosya": yeni}


def komut_esitlik(args: argparse.Namespace) -> int:
    a, b = args.a.expanduser().resolve(), args.b.expanduser().resolve()
    cikti = args.cikti.expanduser().resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    sonuc = {k: ikili_esitligi(a / k, b / k)
             for k in _anahtarlar(b, args.yalniz) if (a / k / "out").is_dir()}
    (cikti / f"esitlik_{args.ad}.json").write_text(
        json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print("| İkili | kıyaslanan dosya (.c) | bayt farklı | yalnız zaman alanı farklı | eşit | B'de yeni döküm |"
          "\n|---|---|---|---|---|---|")
    for k, s in sonuc.items():
        print(f"| {k} | {s['dosya']} ({s['decompile_c']}) | {len(s['bayt_farkli'])} | "
              f"{len(s['yalniz_zaman_alani_farkli'])} | {'evet' if s['esit'] else 'HAYIR'} | "
              f"{'evet' if all(s['b_yeni_dosya'].values()) else 'HAYIR'} |")
    print(f"\neşit: {sum(1 for s in sonuc.values() if s['esit'])} / {len(sonuc)}")
    return 0


# ---------------------------------------------------------------------------
# Doğruluk (hüküm 6 c): DWARF gerçeği ↔ simgesiz kopyanın dökümü
# ---------------------------------------------------------------------------
_DIE = re.compile(r"^(0x[0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)")
_ATTR = re.compile(r"^\s+(DW_AT_\w+)\s+\((.*)\)\s*$")
_REF = re.compile(r"^(0x[0-9a-f]+)")
_KONUM = re.compile(r"^DW_OP_addr (0x[0-9a-f]+)$")
_SAYI = re.compile(r"^(0x[0-9a-f]+|\d+)$")
_SARMAL = frozenset({"DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                     "DW_TAG_restrict_type", "DW_TAG_atomic_type"})


def dwarf_dies(metin: str) -> dict[int, dict]:
    """``dwarfdump --debug-info`` metni → {göreli olmayan konum: {etiket, derinlik, öznitelik, çocuk}}."""
    dies: dict[int, dict] = {}
    yigin: list[tuple[int, int]] = []   # (derinlik, konum)
    simdiki: dict | None = None
    for satir in metin.splitlines():
        m = _DIE.match(satir)
        if m:
            konum, derinlik, etiket = int(m.group(1), 16), len(m.group(2)), m.group(3)
            if etiket == "NULL":
                simdiki = None
                continue
            while yigin and yigin[-1][0] >= derinlik:
                yigin.pop()
            simdiki = {"etiket": etiket, "oz": {}, "cocuk": [], "ust": yigin[-1][1] if yigin else None}
            dies[konum] = simdiki
            if yigin:
                dies[yigin[-1][1]]["cocuk"].append(konum)
            yigin.append((derinlik, konum))
            continue
        m = _ATTR.match(satir)
        if m and simdiki is not None:
            simdiki["oz"][m.group(1)] = m.group(2)
    return dies


def _sayi(deger: str | None) -> int | None:
    if deger is None:
        return None
    d = deger.strip()
    if not _SAYI.match(d):
        return None
    return int(d, 16) if d.startswith("0x") else int(d)


def _tip_ref(die: dict) -> int | None:
    t = die["oz"].get("DW_AT_type")
    m = _REF.match(t) if t else None
    return int(m.group(1), 16) if m else None


def tip_cozumu(dies: dict[int, dict], konum: int | None, derinlik: int = 0) -> tuple[int | None, bool]:
    """(boyut, işaretçi mi) — typedef / niteleyici zinciri izlenir; çözülemeyen boyut ``None``."""
    if konum is None or derinlik > 64 or konum not in dies:
        return None, False
    die = dies[konum]
    e = die["etiket"]
    if e in _SARMAL:
        return tip_cozumu(dies, _tip_ref(die), derinlik + 1)
    if e in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_ptr_to_member_type"):
        return _sayi(die["oz"].get("DW_AT_byte_size")) or 8, True
    if e == "DW_TAG_array_type":
        oge, _ = tip_cozumu(dies, _tip_ref(die), derinlik + 1)
        if oge is None:
            return None, False
        n = 1
        for c in die["cocuk"]:
            alt = dies[c]
            if alt["etiket"] not in ("DW_TAG_subrange_type", "DW_TAG_enumeration_type"):
                continue
            sayi = _sayi(alt["oz"].get("DW_AT_count"))
            if sayi is None:
                ust = _sayi(alt["oz"].get("DW_AT_upper_bound"))
                sayi = None if ust is None else ust + 1
            if sayi is None:
                return None, False
            n *= sayi
        return oge * n, False
    return _sayi(die["oz"].get("DW_AT_byte_size")), False


def _soy(dies: dict[int, dict], konum: int | None, derinlik: int = 0) -> int | None:
    """Typedef / niteleyici zincirini atlayıp tipin kendisine in."""
    while konum is not None and konum in dies and dies[konum]["etiket"] in _SARMAL and derinlik < 64:
        konum = _tip_ref(dies[konum])
        derinlik += 1
    return konum


def ilk_oge_zinciri(dies: dict[int, dict], konum: int | None) -> list[tuple[int | None, bool]]:
    """Bileşik tipte adresin başındaki öğelerin zinciri: dizi → öğesi, yapı → 0. ofsetteki üye.

    Her düzey için (boyut, işaretçi mi). Ghidra'nın tanımlı verisi bazen nesnenin tamamı yerine
    ilk öğesini taşır (işaretçi tablosunda ilk işaretçi); bu zincir o durumu ayırmak içindir.
    """
    zincir: list[tuple[int | None, bool]] = []
    konum = _soy(dies, konum)
    for _ in range(16):
        if konum is None or konum not in dies:
            break
        die = dies[konum]
        if die["etiket"] == "DW_TAG_array_type":
            konum = _soy(dies, _tip_ref(die))
        elif die["etiket"] in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            uye = next((dies[c] for c in die["cocuk"] if dies[c]["etiket"] == "DW_TAG_member"
                        and (_sayi(dies[c]["oz"].get("DW_AT_data_member_location")) or 0) == 0),
                       None)
            if uye is None:
                break
            konum = _soy(dies, _tip_ref(uye))
        else:
            break
        zincir.append(tip_cozumu(dies, konum))
    return zincir


def dwarf_degiskenleri(dies: dict[int, dict]) -> list[dict]:
    """Adresi olan (``DW_OP_addr``) değişkenler: {adres, ad, boyut, isaretci, ilk_oge}."""
    out = []
    for konum, die in dies.items():
        if die["etiket"] != "DW_TAG_variable":
            continue
        m = _KONUM.match(die["oz"].get("DW_AT_location", "").strip())
        if not m:
            continue
        tip_die = die
        spec = die["oz"].get("DW_AT_specification")
        if _tip_ref(die) is None and spec:
            r = _REF.match(spec)
            if r and int(r.group(1), 16) in dies:
                tip_die = dies[int(r.group(1), 16)]
        boyut, isaretci = tip_cozumu(dies, _tip_ref(tip_die))
        ad = (die["oz"].get("DW_AT_name") or tip_die["oz"].get("DW_AT_name") or "").strip('"')
        out.append({"adres": int(m.group(1), 16), "ad": ad, "boyut": boyut, "isaretci": isaretci,
                    "ilk_oge": [list(z) for z in ilk_oge_zinciri(dies, _tip_ref(tip_die))]})
    return sorted(out, key=lambda d: (d["adres"], d["ad"]))


def dogruluk(gercek: list[dict], kayitlar: list[dict]) -> tuple[dict, list[dict]]:
    adrese: dict[int, dict] = {}
    for k in kayitlar:
        a = _adres_int(k["adres"])
        if a is not None:
            adrese.setdefault(a, k)
    boyut = collections.Counter()
    isaretci = collections.Counter()
    satirlar = []
    for g in gercek:
        k = adrese.get(g["adres"])
        if k is None:
            b, i = "kayit_yok", "kayit_yok"
        else:
            ilk = [tuple(z) for z in g.get("ilk_oge", [])]
            if g["boyut"] is None:
                b = "gercek_bilinmiyor"
            elif k.get("boyut") is None:
                b = "bilinmiyor"
            elif k["boyut"] == g["boyut"]:
                b = "dogru"
            elif any(k["boyut"] == z[0] for z in ilk):
                b = "yanlis_ilk_oge_boyu"   # Ghidra nesnenin başındaki öğeyi taşıyor
            else:
                b = "yanlis"
            if k["tur"] == "tanimsiz":
                i = "bilinmiyor"
            else:
                tahmin = k["tur"] in ("isaretci", "islev_isaretcisi")
                if tahmin and g["isaretci"]:
                    i = "dogru_isaretci"
                elif tahmin and ilk and ilk[-1][1]:
                    i = "isaretci_ilk_oge"     # nesne bileşik, başındaki öğe işaretçi
                elif tahmin:
                    i = "yanlis_isaretci"
                else:
                    i = "yanlis_isaretci_degil" if g["isaretci"] else "dogru_isaretci_degil"
        boyut[b] += 1
        isaretci[i] += 1
        satirlar.append({**g, "kayit_tur": None if k is None else k["tur"],
                         "kayit_boyut": None if k is None else k.get("boyut"),
                         "kayit_tip": None if k is None else k.get("tip"),
                         "kayit_kume": None if k is None else k.get("kume"),
                         "boyut_hukmu": b, "isaretci_hukmu": i})
    return {"gercek_degisken": len(gercek), "boyut": dict(sorted(boyut.items())),
            "isaretci": dict(sorted(isaretci.items()))}, satirlar


def komut_dogruluk(args: argparse.Namespace) -> int:
    metin = subprocess.run(["/usr/bin/dwarfdump", "--debug-info", str(args.dsym)],
                           capture_output=True, text=True, check=True).stdout
    gercek = dwarf_degiskenleri(dwarf_dies(metin))
    statik = calisma_alani(args.kok.expanduser().resolve()) / "static"
    dokum = _json(statik / DOKUM_ADI)
    sayim, satirlar = dogruluk(gercek, dokum.get("kayitlar", []))
    sayim["dokum_kayit"] = dokum.get("kayit_sayisi")
    sayim["dokum_durumu"] = dokum.get("durum")
    cikti = args.cikti.expanduser().resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / "dogruluk_tree.json").write_text(
        json.dumps({"sayim": sayim, "satirlar": satirlar}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print(json.dumps(sayim, ensure_ascii=False, indent=1))
    return 0


def komut_belirlenimci(args: argparse.Namespace) -> int:
    a, b = args.a.expanduser().resolve(), args.b.expanduser().resolve()
    esit = a.read_bytes() == b.read_bytes()
    print(f"{_sha(a)}  {a}\n{_sha(b)}  {b}\nbayt eşit: {'evet' if esit else 'HAYIR'}")
    return 0 if esit else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("kapsam", "sure"):
        p = alt.add_parser(ad)
        p.add_argument("--kok", type=Path, required=True)
        p.add_argument("--cikti", type=Path, required=True)
        p.add_argument("--ad", default="B")
        p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("esitlik")
    p.add_argument("--a", type=Path, required=True)
    p.add_argument("--b", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--ad", default="AB")
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("dogruluk")
    p.add_argument("--dsym", type=Path, required=True)
    p.add_argument("--kok", type=Path, required=True, help="simgesiz kopyanın koşu kökü (ws/ içeren)")
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("belirlenimci")
    p.add_argument("--a", type=Path, required=True)
    p.add_argument("--b", type=Path, required=True)
    args = ap.parse_args(argv)
    return {"kapsam": komut_kapsam, "sure": komut_sure, "esitlik": komut_esitlik,
            "dogruluk": komut_dogruluk, "belirlenimci": komut_belirlenimci}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
