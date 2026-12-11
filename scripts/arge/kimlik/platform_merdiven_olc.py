#!/usr/bin/env python
"""PK-6c — platform farklı merdiven (Debian ELF ↔ Mac Mach-O), LTO deneyi, "aynı sürüm" tanıması, güven satırları.

Ön kayıt: ``docs/arge/2026-11-19_mythos/kimlik/PK-6c_on_kayit.md`` (§1 tanımlar, §2 beklentiler, §3 LTO, §4 sürüm, §5
güven satırları). Grup sayımları ``d0_olc.py``'den (bu betik onun ``olcum/yayilim_<etiket>.json`` ve
``hukum_<etiket>.json`` dosyalarını okur); Ghidra çalıştırmaz, hiçbir hedef ikiliyi çalıştırmaz (sürüm dizgileri
ikilinin baytlarından ve Ghidra dökümünden, ürünün ``kimlik/surum.py``'siyle). Çıktı yalnız sayı, sürüm numarası ve
sha256 (depo herkese açık: ad / dizgi listesi yazılmaz).

Alt komutlar (worktree kökünden, ``PYTHONDONTWRITEBYTECODE=1``, ``KIMLIK_D0_KOK=<koşu kökü>``; Mac kimlikleri için
``KARADUL_KIMLIK_MAC_VERI``, LTO kolları için ``KIMLIK_D0_EK_MAC``):
    python scripts/arge/kimlik/platform_merdiven_olc.py havuz --grup surum_esli_platform=son_b0 … [--ek grup=etiket …]
        --json <çıktı>
    python scripts/arge/kimlik/platform_merdiven_olc.py lto --cift lto_gcc=son_lto_gcc:lto_taban=son_lto_taban …
        --json <çıktı>
    python scripts/arge/kimlik/platform_merdiven_olc.py ayni_platform --pk6b <PK6b olcum dizini> --grup
        platform_d12=son_d12 --grup platform_u24=son_u24 --json <çıktı>
    python scripts/arge/kimlik/platform_merdiven_olc.py surum --grup <grup> … --json <çıktı>
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

_BURASI = Path(__file__).resolve().parent
REPO = _BURASI.parents[2]
for _y in (_BURASI, REPO / "scripts" / "measurement", REPO):
    if str(_y) not in sys.path:
        sys.path.insert(0, str(_y))

from karadul.core.naming_labels import AD_ESIGI  # noqa: E402  (KARARLAR A-13 / A-25: tek sabit)
import merdiven_olc as MO  # noqa: E402  (wilson_alt, a14_hukmu, n_esigi: PK-6b ile aynı tanımlar)

Z_95 = 1.959963984540054
HEDEF_ESIGI = 0.95                 # d0_olc'un hat hedefi (A-2 sınıfı)
RAPOR_NOKTALARI = ("kural", "tutucu_v2")  # ön kayıt §1: birincil kural, ikincil tutucu_v2 (esle.NOKTALAR alt kümesi)
ASAMA_SATIRI = MO.ASAMA_SATIRI           # aşama → naming_labels satırı (PK-6b ile aynı tanım)
YONLER = ("ileri", "geri")
# Ön kayıt §1: birincil havuz (başvuru macOS clang / Homebrew)
BIRINCIL_GRUPLAR = ("surum_esli_platform", "platform_d12", "platform_u24", "platform_urun")
BASAMAK = {"surum_esli_platform": "B0", "platform_d12": "B1", "platform_u24": "B1", "platform_urun": "BU",
           "platform_esli_gcc": "ek", "platform_urun_gcc": "ek"}
# Homebrew / Mac derlemelerinin GT sürümü (Cellar dizini ve korpus notu; ikili çalıştırılmadı)
MAC_GT_SURUMU = {"mac/tmux": "3.8", "mac/htop": "3.5.3", "macgcc/tmux": "3.8", "macgcc/htop": "3.5.3",
                 "macgnu/gcat": "9.12", "macgnu/gsort": "9.12", "macgnu/gmktemp": "9.12"}


# ------------------------------------------------------------------------------------------------
# Saf hesaplar (tests/test_pk6c_platform.py)

def wilson(k: int, n: int, z: float = Z_95) -> Optional[tuple[float, float]]:
    """Yuvarlamasız Wilson skor aralığı (Newcombe farkının girdisi); n = 0 → None."""
    if n <= 0:
        return None
    p = k / n
    payda = 1 + z * z / n
    merkez = (p + z * z / (2 * n)) / payda
    yari = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / payda
    return max(0.0, merkez - yari), min(1.0, merkez + yari)


def newcombe_fark(k1: int, n1: int, k2: int, n2: int, z: float = Z_95) -> Optional[dict[str, float]]:
    """p1 − p2 ve %95 aralığı (Newcombe 1998, yöntem 10: Wilson skorlu melez). Bir taraf boşsa None."""
    a1, a2 = wilson(k1, n1, z), wilson(k2, n2, z)
    if a1 is None or a2 is None:
        return None
    p1, p2 = k1 / n1, k2 / n2
    d = p1 - p2
    alt = d - math.sqrt((p1 - a1[0]) ** 2 + (a2[1] - p2) ** 2)
    ust = d + math.sqrt((a1[1] - p1) ** 2 + (p2 - a2[0]) ** 2)
    return {"fark": d, "alt": alt, "ust": ust}


def lto_hukmu(f: Optional[dict[str, float]]) -> str:
    """Ön kayıt §3: aralık 0'ı dışlar ve fark < 0 → düşürüyor; 0'ı içerir → ayrılamadı; > 0 → düşürmüyor."""
    if f is None:
        return "veri yok"
    if f["ust"] < 0:
        return "LTO kesinliği düşürüyor"
    if f["alt"] > 0:
        return "LTO düşürmüyor (tersi)"
    return "bu n'de ayrılamadı"


def sinif_a(alt: Optional[float]) -> str:
    if alt is None:
        return "veri yok"
    if alt >= HEDEF_ESIGI:
        return "hat hedefi tuttu"
    if alt >= AD_ESIGI:
        return "ad yazabilir (A-2)"
    return "kanıt satırı"


def zayif_yon_alt(yonler: dict[str, Sequence[int]]) -> Optional[float]:
    """``{"ileri": (doğru, yanlış), "geri": (…)}`` → iki yönün Wilson altlarının küçüğü (bir yön boşsa None)."""
    altlar = [MO.wilson_alt(d, d + y) for d, y in (yonler[k][:2] for k in YONLER)]
    return None if None in altlar else min(altlar)


def ozet(yonler: dict[str, Sequence[int]]) -> dict[str, Any]:
    """Yön başına (doğru, yanlış[, nüfus]) → iki yön havuzu, yön altları, zayıf yön alt, A-2 sınıfı."""
    d = sum(yonler[k][0] for k in YONLER)
    y = sum(yonler[k][1] for k in YONLER)
    n = sum(yonler[k][2] for k in YONLER if len(yonler[k]) > 2)
    za = zayif_yon_alt(yonler)
    return {"dogru": d, "yanlis": y, "ad": d + y, "nufus": n or None,
            "kesinlik": (d / (d + y)) if d + y else None, "kapsam": (d / n) if n else None,
            "alt_iki_yon": MO.wilson_alt(d, d + y),
            "yon": {k: {"dogru": yonler[k][0], "yanlis": yonler[k][1],
                        "kesinlik": (yonler[k][0] / (yonler[k][0] + yonler[k][1]))
                        if yonler[k][0] + yonler[k][1] else None,
                        "alt": MO.wilson_alt(yonler[k][0], yonler[k][0] + yonler[k][1])} for k in YONLER},
            "zayif_yon_alt": za, "a": sinif_a(za)}


def yon(grup_ciftleri: Iterable[tuple[str, str]], sorgu: str, basvuru: str) -> str:
    """Grubun tanım sırasıyla (sorgu, başvuru) ``ileri``; ters sıra ``geri``. Platform gruplarında ileri = ELF ← Mach-O."""
    c = set(grup_ciftleri)
    if (sorgu, basvuru) in c:
        return "ileri"
    if (basvuru, sorgu) in c:
        return "geri"
    raise KeyError(f"grupta olmayan yön: {sorgu} → {basvuru}")


def program_anahtari(grup_ciftleri: Iterable[tuple[str, str]], sorgu: str, basvuru: str, program_adi) -> str:
    """Program birimi: grubun tanımındaki SORGU tarafının (Debian) kaynak programı (Mac adı gcat / gsort değil)."""
    for q, r in grup_ciftleri:
        if (q, r) in ((sorgu, basvuru), (basvuru, sorgu)):
            return program_adi(q)
    raise KeyError(f"grupta olmayan çift: {sorgu} ↔ {basvuru}")


def topla(satirlar: Iterable[tuple[str, str, dict[str, Any]]], asama: str = "toplam") -> dict[str, list[int]]:
    """(yön, program, yön satırı) → {program: {yön: [doğru, yanlış, nüfus]}} ve ``*`` havuzu."""
    out: dict[str, dict[str, list[int]]] = {}
    for y, prog, s in satirlar:
        a = s[asama]
        for anahtar in (prog, "*"):
            v = out.setdefault(anahtar, {k: [0, 0, 0] for k in YONLER})
            v[y][0] += a["dogru"]
            v[y][1] += a["yanlis"]
            v[y][2] += a["nufus"]
    return out


def esik_ustu_programlar(programlar: dict[str, dict[str, Any]], esik: float = AD_ESIGI) -> list[str]:
    """Zayıf yön Wilson alt sınırı eşiğe ulaşan programlar (A-14 sıkı okumanın sayımı; eşitlik eşik üstü)."""
    return sorted(p for p, v in programlar.items() if v["zayif_yon_alt"] is not None and v["zayif_yon_alt"] >= esik)


def tek_tarafli_pay(tek: int, toplam_yanlis: int) -> Optional[float]:
    """Tek taraflı yanlış payı: tek taraflı / bütün yanlışlar (payda yanlış toplamı)."""
    return (tek / toplam_yanlis) if toplam_yanlis else None


def surum_karisiklik(ciftler: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Çift başına (GT eşit mi, ürün hükmü) → karışıklık tablosu. ``bilinmiyor`` ayrı sütun; yanlış = GT eşitken
    ``farkli`` ya da GT farklıyken ``ayni``."""
    t = {"gt_ayni": {"ayni": 0, "farkli": 0, "bilinmiyor": 0}, "gt_farkli": {"ayni": 0, "farkli": 0, "bilinmiyor": 0}}
    for c in ciftler:
        t["gt_ayni" if c["gt_esit"] else "gt_farkli"][c["hukum"]] += 1
    yanlis = t["gt_ayni"]["farkli"] + t["gt_farkli"]["ayni"]
    okunan = sum(t[g][h] for g in t for h in ("ayni", "farkli"))
    return {"tablo": t, "yanlis": yanlis, "okunan": okunan,
            "dogru": t["gt_ayni"]["ayni"] + t["gt_farkli"]["farkli"],
            "bilinmiyor": t["gt_ayni"]["bilinmiyor"] + t["gt_farkli"]["bilinmiyor"]}


# ------------------------------------------------------------------------------------------------
# Veri (d0_olc çıktıları; dosya sistemi)

def _d0():
    import d0_veri
    return d0_veri


def _kc():
    import kimlik_ciftler as kc
    return kc


def _olcum() -> Path:
    return _d0().KOK / "olcum"


def _yayilim(etiket: str, kok: Optional[Path] = None) -> dict[str, Any]:
    return json.loads(((kok or _olcum()) / f"yayilim_{etiket}.json").read_text(encoding="utf-8"))


def _hukum(etiket: str) -> dict[str, Any]:
    return json.loads((_olcum() / f"hukum_{etiket}.json").read_text(encoding="utf-8"))


def _grup_etiket(ciftler: Sequence[str]) -> list[tuple[str, str]]:
    out = []
    for s in ciftler:
        g, esit, e = s.partition("=")
        if not esit or not g or not e:
            raise ValueError(f"grup=etiket bekleniyor: {s!r}")
        out.append((g, e))
    return out


def grup_satirlari(grup: str, etiket: str, nokta: str, kok: Optional[Path] = None,
                   yay_grup: Optional[str] = None) -> list[tuple[str, str, dict[str, Any]]]:
    """Grubun d0_olc yön satırları → (yön, program, satır). Yalnız grubun tanımındaki çiftler."""
    kc = _kc()
    yay = _yayilim(etiket, kok)[yay_grup or grup]
    if nokta not in yay:
        return []
    c = kc.grup(grup)
    out = []
    for s in yay[nokta]["yonler"]:
        q, r = s["sorgu"], s["basvuru"]
        if (q, r) not in c and (r, q) not in c:
            continue
        out.append((yon(c, q, r), program_anahtari(c, q, r, kc.program_adi), s))
    return out


def komut_havuz(a) -> dict[str, Any]:
    """Ön kayıt §1–§2, §5: birincil havuz, basamaklar, ek gruplar; program düzeyi, A-14, aşama kırılımı, tek taraflı."""
    birincil = _grup_etiket(a.grup)
    ek = _grup_etiket(a.ek or [])
    out: dict[str, Any] = {"birincil_gruplar": birincil, "ek_gruplar": ek, "esik": AD_ESIGI,
                           "n_esigi": MO.n_esigi(), "noktalar": {}}
    for nokta in RAPOR_NOKTALARI:
        nt: dict[str, Any] = {"grup": {}, "basamak": {}}
        hepsi = []
        basamak_satir: dict[str, list] = {}
        for g, e in birincil + ek:
            s = grup_satirlari(g, e, nokta)
            t = topla(s)
            nt["grup"][g] = {"etiket": e, "basamak": BASAMAK.get(g), "cift": len(_kc().grup(g)),
                             "havuz": ozet(t["*"]) if s else "veri yok",
                             "program": {p: ozet(v) for p, v in sorted(t.items()) if p != "*"}}
            if (g, e) in birincil:
                hepsi += s
                basamak_satir.setdefault(BASAMAK.get(g, g), []).extend(s)
        for b, s in sorted(basamak_satir.items()):
            nt["basamak"][b] = ozet(topla(s)["*"])
        t = topla(hepsi)
        programlar = {p: ozet(v) for p, v in sorted(t.items()) if p != "*"}
        hv = ozet(t["*"])
        nt["birincil"] = {"havuz": hv, "program": programlar,
                          "esik_ustu": esik_ustu_programlar(programlar),
                          "a14": MO.a14_hukmu([hv["yon"][k]["alt"] for k in YONLER],
                                              {p: v["zayif_yon_alt"] for p, v in programlar.items()})}
        # aşama kırılımı (güven satırları; ön kayıt §5)
        asama: dict[str, Any] = {}
        for asm, kanal in ASAMA_SATIRI.items():
            ta = topla(hepsi, asm)
            pa = {p: ozet(v) for p, v in sorted(ta.items()) if p != "*"}
            ha = ozet(ta["*"])
            asama[kanal] = {"havuz": ha, "program": pa,
                            "a14": MO.a14_hukmu([ha["yon"][k]["alt"] for k in YONLER],
                                                {p: v["zayif_yon_alt"] for p, v in pa.items()})}
        nt["birincil"]["asama"] = asama
        out["noktalar"][nokta] = nt
    # tek taraflı yanlış payı (kural; d0_olc hükmünün (b) satırı)
    tek = {}
    tt, ty = 0, 0
    for g, e in birincil + ek:
        b = _hukum(e).get("b") or {}
        tek[g] = {"tek_tarafli": b.get("tek_tarafli"), "toplam_yanlis": b.get("toplam_yanlis"),
                  "pay": b.get("pay"), "siniflar": b.get("siniflar")}
        if (g, e) in birincil and b:
            tt += b.get("tek_tarafli") or 0
            ty += b.get("toplam_yanlis") or 0
    out["tek_tarafli"] = {"grup": tek, "birincil": {"tek_tarafli": tt, "toplam_yanlis": ty,
                                                    "pay": tek_tarafli_pay(tt, ty)}}
    return out


def komut_lto(a) -> dict[str, Any]:
    """Ön kayıt §3: kol − taban, ``kural`` (ve ``tutucu_v2``) iki yön havuzu; program başına; Newcombe aralığı."""
    out: dict[str, Any] = {}
    for s in a.cift:
        kol, _, taban = s.partition(":")
        (gk, ek_), (gt, et) = _grup_etiket([kol])[0], _grup_etiket([taban])[0]
        r: dict[str, Any] = {"kol": [gk, ek_], "taban": [gt, et]}
        for nokta in RAPOR_NOKTALARI:
            tk, tt = topla(grup_satirlari(gk, ek_, nokta)), topla(grup_satirlari(gt, et, nokta))
            satir: dict[str, Any] = {}
            for p in sorted(set(tk) | set(tt)):
                ok_ = ozet(tk[p]) if p in tk else None
                ot = ozet(tt[p]) if p in tt else None
                f = newcombe_fark(ok_["dogru"], ok_["ad"], ot["dogru"], ot["ad"]) if ok_ and ot else None
                kf = (ok_["kapsam"] - ot["kapsam"]) if ok_ and ot and ok_["kapsam"] is not None \
                    and ot["kapsam"] is not None else None
                satir[p] = {"kol": ok_, "taban": ot, "fark": f, "hukum": lto_hukmu(f), "kapsam_farki": kf}
            r[nokta] = satir
        out[gk] = r
    return out


def komut_ayni_platform(a) -> dict[str, Any]:
    """Ön kayıt T7: B1'in sorguları, başvuru macOS clang (bu paket) ↔ Debian 13 (PK-6b), aynı ``kural`` noktası."""
    kc = _kc()
    pk6b = Path(a.pk6b)
    out: dict[str, Any] = {}
    tum_m, tum_d = [], []
    for g, e in _grup_etiket(a.grup):
        kok = g.split("_")[-1]                      # d12 | u24
        pk_grup = f"derleyici_surumu_{kok}"
        pk_yay = _yayilim(f"son_{kok}", pk6b)[pk_grup]["kural"]["yonler"]
        pk = {(s["sorgu"], s["basvuru"]): s for s in pk_yay}
        mac = grup_satirlari(g, e, "kural")
        sorgular = {q for q, _ in kc.grup(g)}
        debian = []
        for q, r in kc.grup(pk_grup):
            if q not in sorgular:
                continue
            for (x, y), yn in (((q, r), "ileri"), ((r, q), "geri")):
                if (x, y) in pk:
                    debian.append((yn, kc.program_adi(q), pk[(x, y)]))
        tm, td = topla(mac), topla(debian)
        out[g] = {"mac_clang": {p: ozet(v) for p, v in sorted(tm.items())},
                  "debian13_pk6b": {p: ozet(v) for p, v in sorted(td.items())}}
        f = newcombe_fark(out[g]["mac_clang"]["*"]["dogru"], out[g]["mac_clang"]["*"]["ad"],
                          out[g]["debian13_pk6b"]["*"]["dogru"], out[g]["debian13_pk6b"]["*"]["ad"])
        out[g]["fark_mac_eksi_debian"] = f
        tum_m += mac
        tum_d += debian
    hm, hd = ozet(topla(tum_m)["*"]), ozet(topla(tum_d)["*"])
    out["havuz"] = {"mac_clang": hm, "debian13_pk6b": hd,
                    "fark_mac_eksi_debian": newcombe_fark(hm["dogru"], hm["ad"], hd["dogru"], hd["ad"])}
    return out


# ------------------------------------------------------------------------------------------------
# Sürüm tanıma (ürünün ``kimlik/surum.py``'si; ikili çalıştırılmaz)

def _static(kok: Path) -> Optional[Path]:
    adaylar = sorted(kok.glob("ws/workspaces/*/*/static"))
    return adaylar[-1] if adaylar else None


def ikili_ve_gt(kimlik: str) -> tuple[Path, Optional[Path], str]:
    """Kimlik → (analiz edilen ikili, Ghidra ``static/`` dizini, GT program sürümü)."""
    d = _d0()
    kc = _kc()
    import kimlik_veri
    import veri
    p = kimlik.split("/")
    if p[0] == "debian":
        paket = p[1]
        ikili = p[2] if len(p) == 3 else p[1]
        return (MO.d13_ikili(paket, ikili), _static(veri.TABAN / "debian" / paket / ikili),
                MO.ust_surum(MO.paket_surumu("d13arm", paket)))
    if p[0] in d.TABAKA_DIZINI:
        return d.girdi(kimlik)[0], _static(d.KOSU / kimlik), MO.ust_surum(MO.paket_surumu(p[0], p[1]))
    if p[0] in d.V1_DERLEYICI or p[0] in d.EK_MAC:
        deb = next(x for _, b, x in kc.V1_IKILILERI if b == p[1])
        paket = deb.split("/")[1]
        yol = (d.V1 / d.V1_DERLEYICI[p[0]] / "corpus" / p[1] / "bin" / p[1]) if p[0] in d.V1_DERLEYICI \
            else d.girdi(kimlik)[0]
        return yol, _static(d.KOSU / kimlik), MO.ust_surum(MO.paket_surumu("d13arm", paket))
    if kimlik in MAC_GT_SURUMU:
        s = kimlik_veri.spec(kimlik)
        mac_veri = Path(s["mac_veri"])
        return mac_veri / "corpus" / s["ad"] / "bin" / s["ad"], _static(Path(s["kok"])), MAC_GT_SURUMU[kimlik]
    raise ValueError(f"sürüm GT'si bilinmeyen kimlik: {kimlik}")


def komut_surum(a) -> dict[str, Any]:
    """Ön kayıt §4: ``surum.surum_etiketi`` (ürünün PK-4 köken etiketi) çift başına ↔ GT eşitliği."""
    import hashlib
    from karadul.reconstruction.kimlik import surum as S
    kc = _kc()
    ciftler = []
    ikililer: dict[str, dict[str, Any]] = {}
    for g in a.grup:
        for q, r in kc.grup(g):
            bilgi = {}
            for k in (q, r):
                if k not in ikililer:
                    yol, st, gt = ikili_ve_gt(k)
                    ikililer[k] = {"sha256": hashlib.sha256(yol.read_bytes()).hexdigest(), "gt": gt,
                                   "yol": yol, "static": st}
                bilgi[k] = ikililer[k]
            et = S.surum_etiketi(bilgi[q]["static"], bilgi[q]["yol"], bilgi[r]["static"], bilgi[r]["yol"])
            gt_esit = bilgi[q]["gt"].lower() == bilgi[r]["gt"].lower()
            hedef_ok = et["hedef"].get("surum") if isinstance(et.get("hedef"), dict) else None
            bas_ok = et["basvuru"].get("surum") if isinstance(et.get("basvuru"), dict) else None
            ciftler.append({"grup": g, "sorgu": q, "basvuru": r, "gt_sorgu": bilgi[q]["gt"],
                            "gt_basvuru": bilgi[r]["gt"], "gt_esit": gt_esit, "hukum": et["hukum"],
                            "okunan_sorgu": hedef_ok, "okunan_basvuru": bas_ok,
                            "okuma_sorgu_dogru": None if hedef_ok is None else hedef_ok.lower() == bilgi[q]["gt"].lower(),
                            "okuma_basvuru_dogru": None if bas_ok is None else bas_ok.lower() == bilgi[r]["gt"].lower()})
    out: dict[str, Any] = {"cift": len(ciftler), "toplam": surum_karisiklik(ciftler)}
    out["grup"] = {g: surum_karisiklik([c for c in ciftler if c["grup"] == g]) for g in a.grup}
    out["ciftler"] = ciftler
    out["ikililer"] = {k: {"sha256": v["sha256"], "gt": v["gt"]} for k, v in ikililer.items()}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    alt = ap.add_subparsers(dest="komut", required=True)
    h = alt.add_parser("havuz")
    h.add_argument("--grup", action="append", required=True, help="birincil havuz: grup=etiket")
    h.add_argument("--ek", action="append", default=[], help="ek grup (havuza girmez): grup=etiket")
    lt = alt.add_parser("lto")
    lt.add_argument("--cift", action="append", required=True, help="kol_grup=etiket:taban_grup=etiket")
    ap_ = alt.add_parser("ayni_platform")
    ap_.add_argument("--pk6b", required=True, help="PK-6b'nin olcum dizini (yayilim_son_{d12,u24}.json)")
    ap_.add_argument("--grup", action="append", required=True)
    s = alt.add_parser("surum")
    s.add_argument("--grup", action="append", required=True)
    for p in (h, lt, ap_, s):
        p.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    sonuc = {"havuz": komut_havuz, "lto": komut_lto, "ayni_platform": komut_ayni_platform,
             "surum": komut_surum}[a.komut](a)
    Path(a.json).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in sonuc.items() if k not in ("ciftler", "ikililer")},
                     ensure_ascii=False, default=str)[:2500])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
