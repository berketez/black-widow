#!/usr/bin/env python
"""PK-6b — sürüm merdiveni: küçük sınama eşitliği, sürüm uzaklığı ↔ kesinlik, ``surum.py`` okuma kapsamı, güven satırları.

Ön kayıt: ``docs/arge/2026-11-19_mythos/kimlik/PK-6b_on_kayit.md`` (§1 eşitlik ölçütü, §2 uzaklık ve istatistik,
§3 A-14 okumaları). Grup hükümleri bu betikte DEĞİL: ``d0_olc.py`` (Dalga 0'ın PK-6 ön kaydı). Bu betik ``d0_olc``'un
yazdığı ``olcum/yayilim_<etiket>.json`` / ``hukum_<etiket>.json`` dosyalarını okur; Ghidra çalıştırmaz, hiçbir hedef
ikiliyi çalıştırmaz (sürüm ve derleyici dizgileri ikilinin baytlarından). Çıktı yalnız sayı, sürüm numarası ve sha256
(depo herkese açık: ad / dizgi listesi yazılmaz).

Alt komutlar (worktree kökünden, ``PYTHONDONTWRITEBYTECODE=1``, ``KIMLIK_D0_KOK=<koşu kökü>``):
    python scripts/arge/kimlik/merdiven_olc.py esitlik --eski <Dalga 0 yayilim json> --yeni <yayilim json>
        --grup derleyici_surumu_d12 [--cift tabB12/tree/tree] --json <çıktı>
    python scripts/arge/kimlik/merdiven_olc.py envanter --json <çıktı>
    python scripts/arge/kimlik/merdiven_olc.py okuma --json <çıktı>
    python scripts/arge/kimlik/merdiven_olc.py merdiven --json <çıktı> [--etiket-d12 …] [--etiket-u24 …]
    python scripts/arge/kimlik/merdiven_olc.py guven --json <çıktı> [--etiket derleyici_surumu]
"""
from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

_BURASI = Path(__file__).resolve().parent
REPO = _BURASI.parents[2]
for _y in (_BURASI, REPO / "scripts" / "measurement", REPO):
    if str(_y) not in sys.path:
        sys.path.insert(0, str(_y))

from karadul.core.naming_labels import AD_ESIGI  # noqa: E402  (KARARLAR A-13 / A-25: tek sabit)
from macho_f1 import wilson_interval  # noqa: E402  (ks1.oran'ın aralığı; aynı yuvarlama)

A14_EN_AZ_PROGRAM = 3            # KARARLAR A-14
FISHER_SE_KATSAYI = 1.06         # Spearman için Fieller–Hartley–Pearson (1957): SE = sqrt(1,06 / (n − 3))
Z_95 = 1.959963984540054
PERMUTASYON = 10_000
PERMUTASYON_TOHUMU = 0
ESITLIK_ALANLARI = ("nufus", "tavan", "dogru", "yanlis", "adsiz", "hukumsuz")
ESITLIK_ASAMALARI = ("toplam", "capa_dizgi", "yayilim")
DAGITIMLAR = {"tabB12": "debian12", "tabB24": "ubuntu2404", "tabA": "debian13_amd64"}
ASAMA_SATIRI = {"capa_dizgi": "basvuru:dizgi", "yayilim": "basvuru:yayilim"}


# ------------------------------------------------------------------------------------------------
# Saf hesaplar (tests/test_pk6b_merdiven.py)

def surum_bilesenleri(surum: str) -> tuple[int, int, int]:
    """Kaynak sürümü → (büyük, küçük, yama). Parça başındaki rakamlar alınır (``3.5a`` → 3, 5); eksik bileşen 0.

    Rakamla başlamayan parça (``rc1``) 0 sayılır. Boş / rakamsız sürümde ``ValueError`` (sessiz 0 yok)."""
    parcalar = surum.strip().split(".")
    out: list[int] = []
    for p in parcalar[:3]:
        m = re.match(r"\d+", p)
        out.append(int(m.group(0)) if m else 0)
    if not parcalar or not re.match(r"\d", parcalar[0]):
        raise ValueError(f"sürüm sayısal değil: {surum!r}")
    while len(out) < 3:
        out.append(0)
    return (out[0], out[1], out[2])


def uzaklik(a: str, b: str) -> tuple[int, int, int]:
    """Ön kayıt §2.1: U = (|Δbüyük|, |Δküçük|, |Δyama|); sözlük sırasıyla karşılaştırılır."""
    x, y = surum_bilesenleri(a), surum_bilesenleri(b)
    return (abs(x[0] - y[0]), abs(x[1] - y[1]), abs(x[2] - y[2]))


def ortalama_siralar(anahtarlar: Sequence[Any]) -> list[float]:
    """Eşitlere ortalama sıra (1'den başlar); anahtarlar karşılaştırılabilir olmalı (sayı ya da demet)."""
    sirali = sorted(range(len(anahtarlar)), key=lambda i: anahtarlar[i])
    sira = [0.0] * len(anahtarlar)
    i = 0
    while i < len(sirali):
        j = i
        while j + 1 < len(sirali) and anahtarlar[sirali[j + 1]] == anahtarlar[sirali[i]]:
            j += 1
        ort = (i + j) / 2 + 1
        for t in range(i, j + 1):
            sira[sirali[t]] = ort
        i = j + 1
    return sira


def _pearson(x: Sequence[float], y: Sequence[float]) -> Optional[float]:
    n = len(x)
    mx, my = sum(x) / n, sum(y) / n
    sxy = sum((a - mx) * (b - my) for a, b in zip(x, y))
    sxx = sum((a - mx) ** 2 for a in x)
    syy = sum((b - my) ** 2 for b in y)
    if sxx == 0 or syy == 0:
        return None
    return sxy / math.sqrt(sxx * syy)


def spearman(x: Sequence[Any], y: Sequence[float]) -> Optional[float]:
    """Sıra korelasyonu (eşitlere ortalama sıra; sıralar üzerinde Pearson). Sabit dizide ``None``."""
    if len(x) != len(y):
        raise ValueError("uzunluklar farklı")
    if len(x) < 2:
        return None
    return _pearson(ortalama_siralar(x), ortalama_siralar(y))


def fisher_araligi(rho: Optional[float], n: int, z: float = Z_95) -> Optional[tuple[float, float]]:
    """ρ'nun %95 aralığı: atanh dönüşümü, SE = sqrt(1,06 / (n − 3)). n ≤ 3 ya da ρ yoksa ``None``."""
    if rho is None or n <= 3:
        return None
    r = max(-0.999999, min(0.999999, rho))
    zr = math.atanh(r)
    se = math.sqrt(FISHER_SE_KATSAYI / (n - 3))
    return (math.tanh(zr - z * se), math.tanh(zr + z * se))


def permutasyon_p(x: Sequence[Any], y: Sequence[float], tekrar: int = PERMUTASYON, tohum: int = PERMUTASYON_TOHUMU) -> Optional[float]:
    """İki yönlü permütasyon p'si: |ρ_perm| ≥ |ρ_gözlenen| oranı ((say + 1) / (tekrar + 1))."""
    r0 = spearman(x, y)
    if r0 is None:
        return None
    rx = ortalama_siralar(x)
    ry = ortalama_siralar(y)
    rng = random.Random(tohum)
    say = 0
    yy = list(ry)
    for _ in range(tekrar):
        rng.shuffle(yy)
        r = _pearson(rx, yy)
        if r is not None and abs(r) >= abs(r0) - 1e-12:
            say += 1
    return (say + 1) / (tekrar + 1)


def rho_hukmu(aralik: Optional[tuple[float, float]]) -> str:
    """Ön kayıt §2.2."""
    if aralik is None:
        return "veri yok"
    if aralik[1] < 0:
        return "uzaklık kesinliği sıralıyor"
    if aralik[0] > 0:
        return "ters yön"
    return "kararsız (n yetmedi)"


def wilson_alt(k: int, n: int) -> Optional[float]:
    a = wilson_interval(k, n)
    return None if a is None else a[0]


def n_esigi(esik: float = AD_ESIGI) -> int:
    """Hiç yanlış olmasa da Wilson alt sınırın eşiğe ulaştığı en küçük ad verilen sayısı (ön kayıt §2.2: 39)."""
    n = 1
    while (wilson_alt(n, n) or 0.0) < esik:
        n += 1
    return n


def esik_alti_sinifi(dogru: int, yanlis: int, esik: float = AD_ESIGI) -> str:
    """Çift / birim: ``esik_ustu`` / ``n_yetmez`` (ad verilen < n_esigi) / ``kesinlik_dusuk``."""
    n = dogru + yanlis
    alt = wilson_alt(dogru, n)
    if alt is not None and alt >= esik:
        return "esik_ustu"
    return "n_yetmez" if n < n_esigi(esik) else "kesinlik_dusuk"


def birim(kimlik: str) -> tuple[str, str]:
    """Tabaka kimliği → (program, dağıtım): ``tabB12/redis-tools/redis-cli`` → (``redis``, ``debian12``)."""
    p = kimlik.split("/")
    if p[0] not in DAGITIMLAR or len(p) != 3:
        raise ValueError(f"tabaka kimliği değil: {kimlik}")
    prog = "redis" if p[1] == "redis-tools" else p[1]
    return prog, DAGITIMLAR[p[0]]


def a14_hukmu(havuz_yon_altlari: Iterable[Optional[float]], program_zayif_altlari: dict[str, Optional[float]],
              esik: float = AD_ESIGI, en_az: int = A14_EN_AZ_PROGRAM) -> dict[str, Any]:
    """Ön kayıt §3: gevşek (havuzun her yönü ≥ eşik ve ölçülen program ≥ en_az) ve sıkı (≥ en_az programda zayıf
    yön alt ≥ eşik)."""
    altlar = list(havuz_yon_altlari)
    olculen = sorted(p for p, a in program_zayif_altlari.items() if a is not None)
    gecen = sorted(p for p, a in program_zayif_altlari.items() if a is not None and a >= esik)
    gevsek = bool(altlar) and all(a is not None and a >= esik for a in altlar) and len(olculen) >= en_az
    return {"gevsek": gevsek, "siki": len(gecen) >= en_az, "olculen_program": len(olculen),
            "gecen_program": gecen, "havuz_yon_altlari": altlar}


def esitlik_farklari(eski: dict[str, Any], yeni: dict[str, Any]) -> list[str]:
    """Ön kayıt §1: bir yön satırında aşama × alan sayılarının farkları (boş liste = eşit)."""
    out = []
    for asama in ESITLIK_ASAMALARI:
        a, b = eski.get(asama) or {}, yeni.get(asama) or {}
        for alan in ESITLIK_ALANLARI:
            if a.get(alan) != b.get(alan):
                out.append(f"{asama}.{alan}: {a.get(alan)} → {b.get(alan)}")
    return out


# ------------------------------------------------------------------------------------------------
# Veri (dosya sistemi; ikili çalıştırılmaz)

def _d0():
    import d0_veri
    return d0_veri


def _olcum_dizini() -> Path:
    return _d0().KOK / "olcum"


def _yayilim(etiket: str) -> dict[str, Any]:
    return json.loads((_olcum_dizini() / f"yayilim_{etiket}.json").read_text(encoding="utf-8"))


def _hukum(etiket: str) -> dict[str, Any]:
    return json.loads((_olcum_dizini() / f"hukum_{etiket}.json").read_text(encoding="utf-8"))


def ust_surum(paket_surumu: str) -> str:
    import surum_olc
    return surum_olc.ust_surum(paket_surumu)


def _tabaka_paketleri() -> list[dict[str, Any]]:
    d = _d0()
    return json.loads(d.TABAKA_VERI.read_text(encoding="utf-8"))["paketler"]


def paket_surumu(kok: str, paket: str) -> str:
    """Tabaka kökü (tabA / tabB12 / tabB24 / d13arm) → paket sürümü (künyeden)."""
    if kok == "d13arm":
        ad = sorted(p.name for p in (_d0().OLCUM / "downloads" / "debian13").glob(f"x_{paket}_*_arm64"))
        if len(ad) != 1:
            raise LookupError(f"Debian 13 arm64 paketi tekil değil: {paket} {ad}")
        return re.match(rf"x_{re.escape(paket)}_(.+)_arm64$", ad[0]).group(1)
    (tabaka, alt), _ = _d0().TABAKA_DIZINI[kok]
    for p in _tabaka_paketleri():
        if p["tabaka"] == tabaka and p["paket"] == paket and (alt is None or p.get("alt") == alt):
            return p["dosyalar"]["ikili"]["surum"]
    raise LookupError(f"tabaka_veri.json'da yok: {kok}/{paket}")


def d13_ikili(paket: str, ikili: str) -> Path:
    d = _d0().OLCUM / "downloads" / "debian13" / f"x_{paket}_{paket_surumu('d13arm', paket)}_arm64"
    for alt in ("usr/bin", "bin", "usr/sbin", "sbin"):
        y = d / alt / ikili
        if y.is_file() and not y.is_symlink():
            return y
    raise LookupError(f"Debian 13 ikilisi yok: {paket}/{ikili}")


def comment_gcc_surumu(metin: str) -> Optional[str]:
    """``.comment`` metnindeki ``GCC: (…) X.Y.Z`` sürümlerinin en büyüğü (bağlanan CRT nesneleri eski derleyiciyle
    derlenmiş olabilir); yoksa ``None``."""
    surumler = sorted({m.group(1) for m in re.finditer(r"GCC: \([^)]*\) (\d+\.\d+(?:\.\d+)?)", metin)},
                      key=surum_bilesenleri)
    return surumler[-1] if surumler else None


def _comment(yol: Path) -> Optional[str]:
    import lief
    lief.logging.disable()
    b = lief.parse(str(yol))
    s = b.get_section(".comment") if b is not None else None
    return None if s is None else bytes(s.content).decode("latin-1")


def _build_id(yol: Path) -> Optional[str]:
    import lief
    lief.logging.disable()
    b = lief.parse(str(yol))
    for n in (b.notes if b is not None else []):
        if str(n.type).endswith("BUILD_ID"):
            return bytes(n.description).hex()
    return None


def derleyici_surumu(ikili: Path, dbgsym_kokleri: Iterable[Path] = ()) -> tuple[Optional[str], str]:
    """Derleyici sürümü ve kaynağı (baytlardan; ikili çalıştırılmaz). Önce ikilinin ``.comment``'i; Debian paketleri
    onu soyduğu için sonra build-id ile hata ayıklama dosyasının ``.comment``'i (``-dbgsym`` paketi)."""
    m = _comment(ikili)
    if m and comment_gcc_surumu(m):
        return comment_gcc_surumu(m), "ikili .comment"
    bid = _build_id(ikili)
    if bid:
        for kok in dbgsym_kokleri:
            y = kok / "usr" / "lib" / "debug" / ".build-id" / bid[:2] / f"{bid[2:]}.debug"
            if y.is_file():
                m = _comment(y)
                if m and comment_gcc_surumu(m):
                    return comment_gcc_surumu(m), "dbgsym .comment"
    return None, "okunamadı"


def uretici_ozeti(ureticiler: Iterable[str]) -> dict[str, Any]:
    """DWARF ``DW_AT_producer`` dizgilerinden derleme yapılandırması özeti (ölçüm sonrası betimsel alan; ön kayıtta yok).

    ``lto``: LTO bölme birimi (``GNU GIMPLE …``) var mı; ``cerceve_isaretcisi``: ``-fno-omit-frame-pointer`` ya da
    ``-mno-omit-leaf-frame-pointer``; ``eniyileme``: görülen ``-O`` düzeyleri."""
    u = list(ureticiler)
    return {"uretici": len(u), "lto": any(x.startswith("GNU GIMPLE") for x in u),
            "cerceve_isaretcisi": any(("-fno-omit-frame-pointer" in x or "-mno-omit-leaf-frame-pointer" in x)
                                      for x in u),
            "eniyileme": sorted({m.group(0) for x in u for m in re.finditer(r"(?<!\S)-O[0-3sgz]?(?!\S)", x)})}


def _debug_dizgileri(yol: Path) -> Optional[bytes]:
    """``.debug_str`` içeriği (``SHF_COMPRESSED`` ise zlib açılır; başka sıkıştırmada ``None``)."""
    import struct
    import zlib
    import lief
    lief.logging.disable()
    b = lief.parse(str(yol))
    s = b.get_section(".debug_str") if b is not None else None
    if s is None:
        return None
    ham = bytes(s.content)
    if s.flags & 0x800:                      # SHF_COMPRESSED: Elf64_Chdr (24 bayt) + veri
        if struct.unpack("<I", ham[:4])[0] != 1:
            return None
        ham = zlib.decompress(ham[24:])
    return ham


def hata_ayiklama_dosyasi(ikili: Path, dbgsym_kokleri: Iterable[Path]) -> Optional[Path]:
    bid = _build_id(ikili)
    if not bid:
        return None
    for kok in dbgsym_kokleri:
        y = kok / "usr" / "lib" / "debug" / ".build-id" / bid[:2] / f"{bid[2:]}.debug"
        if y.is_file():
            return y
    return None


_URETICI = re.compile(rb"GNU (?:C|GIMPLE|C\+\+)[0-9]* [0-9.]+[^\x00]*")


def yapilandirma(ikili: Path, dbgsym_kokleri: Iterable[Path]) -> dict[str, Any]:
    """İkilinin hata ayıklama dosyasındaki üretici dizgileri; dosyada yoksa (dwz ile ortak dosyaya taşınmışsa) paketin
    ``.dwz`` dosyası (paket geneli; künyede ayrıca yazılır). Üretici dizgisi bulunamazsa ``okunamadı`` (sessiz yanlış yok)."""
    kokler = list(dbgsym_kokleri)
    y = hata_ayiklama_dosyasi(ikili, kokler)
    ham = _debug_dizgileri(y) if y is not None else None
    u = {m.group(0).decode("latin-1") for m in _URETICI.finditer(ham)} if ham else set()
    if u:
        return dict(uretici_ozeti(sorted(u)), durum="dbgsym .debug_str")
    for kok in kokler:
        for dwz in sorted((kok / "usr" / "lib" / "debug" / ".dwz").glob("**/*.debug")):
            h = _debug_dizgileri(dwz)
            u |= {m.group(0).decode("latin-1") for m in _URETICI.finditer(h)} if h else set()
    if u:
        return dict(uretici_ozeti(sorted(u)), durum="dbgsym .dwz (paket geneli)")
    return {"durum": "okunamadı"}


def dbgsym_kokleri(kok: str, paket: str) -> list[Path]:
    d = _d0()
    if kok == "d13arm":
        return sorted((d.OLCUM / "downloads" / "debian13").glob(f"x_{paket}-dbgsym_*_arm64"))
    return [d.TABAKA_DIZINI[kok][1] / f"x_{paket}-dbgsym"]


def derleyici_ciftleri() -> list[tuple[str, str]]:
    import kimlik_ciftler as kc
    return kc.grup("derleyici_surumu")


# ------------------------------------------------------------------------------------------------
# Alt komutlar

def komut_esitlik(a) -> dict[str, Any]:
    eski = json.loads(Path(a.eski).read_text(encoding="utf-8"))[a.grup]
    yeni = json.loads(Path(a.yeni).read_text(encoding="utf-8"))[a.grup]
    out: dict[str, Any] = {"grup": a.grup, "cift": a.cift, "noktalar": {}}
    esit = True
    karsilastirilan = 0
    for nokta in sorted(set(eski) & set(yeni)):
        ey = {(s["sorgu"], s["basvuru"]): s for s in eski[nokta]["yonler"]}
        yy = {(s["sorgu"], s["basvuru"]): s for s in yeni[nokta]["yonler"]}
        for anahtar in sorted(set(ey) & set(yy)):
            if a.cift and a.cift not in anahtar:
                continue
            f = esitlik_farklari(ey[anahtar], yy[anahtar])
            karsilastirilan += 1
            esit = esit and not f
            out["noktalar"].setdefault(nokta, {})["→".join(anahtar)] = {
                "fark": f, "eski_toplam": [ey[anahtar]["toplam"][k] for k in ("dogru", "yanlis", "nufus")],
                "yeni_toplam": [yy[anahtar]["toplam"][k] for k in ("dogru", "yanlis", "nufus")]}
    out["karsilastirilan_yon_nokta"] = karsilastirilan
    out["hukum"] = "veri yok" if not karsilastirilan else ("eşit" if esit else "FARKLI — DUR")
    return out


def komut_envanter(a) -> dict[str, Any]:
    """38 çiftin sürüm ve derleyici künyesi; uzaklık U (ön kayıt §2.1)."""
    d = _d0()
    satir = []
    for q, r in derleyici_ciftleri():
        kok, paket, ikili = q.split("/")
        prog, dag = birim(q)
        sq, sr = paket_surumu(kok, paket), paket_surumu("d13arm", paket)
        sr_a = paket_surumu("tabA", paket)
        uq, ur = ust_surum(sq), ust_surum(sr)
        yq = d.girdi(q)[0]
        yr = d13_ikili(paket, ikili)
        satir.append({"sorgu": q, "basvuru": r, "program": prog, "dagitim": dag,
                      "sorgu_paket_surumu": sq, "basvuru_paket_surumu": sr,
                      "d13_amd64_ayni_kaynak": ust_surum(sr_a) == ur,
                      "sorgu_surumu": uq, "basvuru_surumu": ur, "U": list(uzaklik(uq, ur)),
                      "sorgu_derleyici": derleyici_surumu(yq, dbgsym_kokleri(kok, paket))[0],
                      "sorgu_derleyici_kaynagi": derleyici_surumu(yq, dbgsym_kokleri(kok, paket))[1],
                      "basvuru_derleyici": derleyici_surumu(yr, dbgsym_kokleri("d13arm", paket))[0],
                      "basvuru_derleyici_kaynagi": derleyici_surumu(yr, dbgsym_kokleri("d13arm", paket))[1],
                      "sorgu_yapilandirma": yapilandirma(yq, dbgsym_kokleri(kok, paket)),
                      "basvuru_yapilandirma": yapilandirma(yr, dbgsym_kokleri("d13arm", paket))})
    return {"cift": len(satir), "satirlar": satir}


def _static(kok: Path) -> Optional[Path]:
    adaylar = sorted(kok.glob("ws/workspaces/*/*/static"))
    return adaylar[-1] if adaylar else None


def _okuma_hukmu(ps, gt: str) -> str:
    from karadul.reconstruction.kimlik import surum as S
    if ps.durum == S.OKUMA_TAMAM:
        return "dogru" if ps.surum == gt.lower() else "yanlis"
    return ps.durum


def komut_okuma(a) -> dict[str, Any]:
    """``surum.py`` okuma kapsamı (ön kayıt §2.3): bayt, Ghidra dökümü, ikisi birlikte; çift başına ayırt etme."""
    import hashlib
    import veri
    from karadul.reconstruction.kimlik import surum as S
    d = _d0()

    def oku(ikili: Path, static: Optional[Path], ad: str, gt: str) -> dict[str, Any]:
        veri_b = ikili.read_bytes()
        bd = S.c_dizgileri(veri_b)
        r: dict[str, Any] = {"sha256": hashlib.sha256(veri_b).hexdigest(), "gt": gt}
        pb = S.program_surumu(bd, ad)
        r.update(bayt=_okuma_hukmu(pb, gt), bayt_kural=pb.kural,
                 bayt_surum=pb.surum if pb.durum == S.OKUMA_TAMAM else None)
        if static is not None and (static / "ghidra_strings.json").is_file():
            ds = S.dizgi_degerleri(json.loads((static / "ghidra_strings.json").read_text(encoding="utf-8")))
            pg = S.program_surumu(ds, ad)
            pbr = S.program_surumu(ds + bd, ad)
            r.update(ghidra=_okuma_hukmu(pg, gt), birlesik=_okuma_hukmu(pbr, gt),
                     birlesik_surum=pbr.surum if pbr.durum == S.OKUMA_TAMAM else None)
        else:
            r.update(ghidra="static yok", birlesik="static yok", birlesik_surum=None)
        return r

    ikililer: dict[str, dict[str, Any]] = {}
    ciftler = []
    for q, r in derleyici_ciftleri():
        kok, paket, ikili = q.split("/")
        if q not in ikililer:
            ikililer[q] = oku(d.girdi(q)[0], _static(d.KOSU / q), ikili, ust_surum(paket_surumu(kok, paket)))
        if r not in ikililer:
            ikililer[r] = oku(d13_ikili(paket, ikili), _static(veri.TABAN / r), ikili,
                              ust_surum(paket_surumu("d13arm", paket)))
        cr: dict[str, Any] = {"sorgu": q, "basvuru": r, "program": birim(q)[0], "dagitim": birim(q)[1]}
        for girdi, surum_alani in (("bayt", "bayt_surum"), ("birlesik", "birlesik_surum")):
            iq, ir = ikililer[q], ikililer[r]
            iki_dogru = iq[girdi] == "dogru" and ir[girdi] == "dogru"
            hk = S.surum_karsilastir(iq.get(surum_alani), ir.get(surum_alani))
            cr[girdi] = {"uzaklik_hesaplanabilir": iki_dogru, "karsilastir": hk,
                         "sorgu": iq[girdi], "basvuru": ir[girdi]}
        ciftler.append(cr)

    def say(anahtar: str, kume: Iterable[dict[str, Any]]) -> dict[str, int]:
        c: dict[str, int] = {}
        for x in kume:
            c[x[anahtar]] = c.get(x[anahtar], 0) + 1
        return dict(sorted(c.items()))

    sorgular = [v for k, v in ikililer.items() if not k.startswith("debian/")]
    basvurular = [v for k, v in ikililer.items() if k.startswith("debian/")]
    out: dict[str, Any] = {"ikili": len(ikililer), "sorgu_ikilisi": len(sorgular), "basvuru_ikilisi": len(basvurular)}
    for girdi in ("bayt", "ghidra", "birlesik"):
        out[girdi] = {"sorgu": say(girdi, sorgular), "basvuru": say(girdi, basvurular)}
    for girdi in ("bayt", "birlesik"):
        out[f"cift_{girdi}"] = {
            "uzaklik_hesaplanabilir": sum(c[girdi]["uzaklik_hesaplanabilir"] for c in ciftler),
            "karsilastir": say("karsilastir", (c[girdi] for c in ciftler)),
            "program_hesaplanabilir": sorted({c["program"] for c in ciftler if c[girdi]["uzaklik_hesaplanabilir"]}),
            "cift": len(ciftler)}
    out["ciftler"] = ciftler
    out["ikililer"] = ikililer
    return out


def _cift_satirlari(yay: dict[str, Any], grup: str, nokta: str) -> dict[tuple[str, str], dict[str, Any]]:
    """Grup çiftlerinin iki yön satırı: (sorgu, başvuru) çifti → {"ileri": satır, "geri": satır}."""
    import kimlik_ciftler as kc
    tum = {(s["sorgu"], s["basvuru"]): s for s in yay[grup][nokta]["yonler"]}
    out = {}
    for q, r in kc.grup(grup):
        if (q, r) in tum and (r, q) in tum:
            out[(q, r)] = {"ileri": tum[(q, r)], "geri": tum[(r, q)]}
    return out


def komut_merdiven(a) -> dict[str, Any]:
    """Ön kayıt §2: birim (program, dağıtım) ve çift düzeyinde uzaklık ↔ kesinlik."""
    env = json.loads(Path(a.envanter).read_text(encoding="utf-8"))
    U = {(s["sorgu"], s["basvuru"]): tuple(s["U"]) for s in env["satirlar"]}
    ek = {(s["sorgu"], s["basvuru"]): s for s in env["satirlar"]}
    birimler = []
    for etiket, dag in ((a.etiket_d12, "debian12"), (a.etiket_u24, "ubuntu2404")):
        h = _hukum(etiket)
        t = h["noktalar_tablo"]["kural"]["program"]
        for prog, pr in sorted(t.items()):
            ciftler = [c for c in U if birim(c[0]) == (prog, dag)]
            us = {U[c] for c in ciftler if c[0] in pr["ikililer"]}
            if len(us) != 1:
                raise RuntimeError(f"{prog}/{dag}: birimde tek U yok: {us}")
            hv = pr["havuz_iki_yon"]
            birimler.append({"program": prog, "dagitim": dag, "U": list(us.pop()),
                             "ikili": len([k for k in pr["ikililer"] if not k.startswith("debian/")]), "dogru": hv["dogru"], "yanlis": hv["yanlis"],
                             "kesinlik": hv["kesinlik"]["oran"], "zayif_yon_alt": pr["zayif_yon_alt"],
                             "a": pr["a"], "esik_alti": (pr["zayif_yon_alt"] is not None
                                                         and pr["zayif_yon_alt"] < AD_ESIGI),
                             "derleyici": sorted({ek[c]["sorgu_derleyici"] or "okunamadı" for c in ciftler})})
    out: dict[str, Any] = {"birim": birimler, "n_esigi": n_esigi()}

    def kor(satirlar: list[dict[str, Any]], deger: str = "kesinlik") -> dict[str, Any]:
        s = [x for x in satirlar if x[deger] is not None]
        xs = [tuple(x["U"]) for x in s]
        ys = [x[deger] for x in s]
        rho = spearman(xs, ys)
        ga = fisher_araligi(rho, len(s))
        return {"n": len(s), "rho": rho, "aralik": ga, "p_perm": permutasyon_p(xs, ys), "hukum": rho_hukmu(ga)}

    out["spearman_birim"] = kor(birimler)
    out["spearman_birim_zayif_alt"] = kor(birimler, "zayif_yon_alt")
    for dag in ("debian12", "ubuntu2404"):
        out[f"spearman_birim_{dag}"] = kor([b for b in birimler if b["dagitim"] == dag])
    out["esik_alti_birim"] = [b for b in birimler if b["esik_alti"]]

    # çift düzeyi (ikincil): her çiftin iki yönü; kesinlik = iki yön havuzu; zayıf yön alt
    yay = _yayilim(a.etiket)
    cs = []
    for (q, r), yy in sorted(_cift_satirlari(yay, a.etiket_grup, "kural").items()):
        d = yy["ileri"]["toplam"]["dogru"] + yy["geri"]["toplam"]["dogru"]
        y = yy["ileri"]["toplam"]["yanlis"] + yy["geri"]["toplam"]["yanlis"]
        altlar = [wilson_alt(yy[k]["toplam"]["dogru"], yy[k]["toplam"]["dogru"] + yy[k]["toplam"]["yanlis"])
                  for k in ("ileri", "geri")]
        za = None if None in altlar else min(altlar)
        zayif = min(("ileri", "geri"), key=lambda k: (altlar[0] if k == "ileri" else altlar[1]) or 0)
        zd, zy = yy[zayif]["toplam"]["dogru"], yy[zayif]["toplam"]["yanlis"]
        prog, dag = birim(q)
        cs.append({"sorgu": q, "program": prog, "dagitim": dag, "U": list(U[(q, r)]), "dogru": d, "yanlis": y,
                   "kesinlik": (d / (d + y)) if d + y else None, "zayif_yon_alt": za,
                   "zayif_yon_ad": zd + zy, "sinif": esik_alti_sinifi(zd, zy),
                   "derleyici": ek[(q, r)]["sorgu_derleyici"]})
    out["cift"] = cs
    out["spearman_cift"] = kor(cs)
    sinif: dict[str, int] = {}
    for c in cs:
        sinif[c["sinif"]] = sinif.get(c["sinif"], 0) + 1
    out["cift_sinif"] = sinif
    return out


def komut_guven(a) -> dict[str, Any]:
    """Ön kayıt §3: aşama kırılımı (dizgi / yayılım), program başına ve havuz; A-14 iki okuma."""
    yay = _yayilim(a.etiket)
    out: dict[str, Any] = {}
    for nokta in ("tutucu_v2", "kural"):
        if nokta not in yay[a.grup]:
            out[nokta] = "veri yok"
            continue
        satir = _cift_satirlari(yay, a.grup, nokta)
        nt: dict[str, Any] = {}
        for asama, kanal in ASAMA_SATIRI.items():
            prog_yon: dict[str, dict[str, list[int]]] = {}
            havuz = {"ileri": [0, 0], "geri": [0, 0]}
            for (q, _), yy in satir.items():
                prog = birim(q)[0]
                for yon in ("ileri", "geri"):
                    s = yy[yon][asama]
                    pv = prog_yon.setdefault(prog, {"ileri": [0, 0], "geri": [0, 0]})
                    pv[yon][0] += s["dogru"]
                    pv[yon][1] += s["yanlis"]
                    havuz[yon][0] += s["dogru"]
                    havuz[yon][1] += s["yanlis"]

            def ozet(v: dict[str, list[int]]) -> dict[str, Any]:
                d = v["ileri"][0] + v["geri"][0]
                y = v["ileri"][1] + v["geri"][1]
                ya = {yon: wilson_alt(v[yon][0], v[yon][0] + v[yon][1]) for yon in ("ileri", "geri")}
                za = None if None in ya.values() else min(ya.values())
                return {"dogru": d, "ad": d + y, "kesinlik": (d / (d + y)) if d + y else None,
                        "alt_iki_yon": wilson_alt(d, d + y), "yon_alt": ya, "zayif_yon_alt": za,
                        "yon": {k: {"dogru": v[k][0], "ad": v[k][0] + v[k][1]} for k in v}}
            programlar = {p: ozet(v) for p, v in sorted(prog_yon.items())}
            hv = ozet(havuz)
            nt[kanal] = {"havuz": hv, "program": programlar,
                         "a14": a14_hukmu(hv["yon_alt"].values(),
                                          {p: v["zayif_yon_alt"] for p, v in programlar.items()})}
        out[nokta] = nt
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    alt = ap.add_subparsers(dest="komut", required=True)
    e = alt.add_parser("esitlik")
    e.add_argument("--eski", required=True)
    e.add_argument("--yeni", required=True)
    e.add_argument("--grup", required=True)
    e.add_argument("--cift", default=None)
    for ad in ("envanter", "okuma", "merdiven", "guven"):
        p = alt.add_parser(ad)
        if ad == "merdiven":
            p.add_argument("--envanter", required=True)
            p.add_argument("--etiket-d12", default="derleyici_surumu_d12")
            p.add_argument("--etiket-u24", default="derleyici_surumu_u24")
            p.add_argument("--etiket", default="derleyici_surumu")
            p.add_argument("--etiket-grup", default="derleyici_surumu")
        if ad == "guven":
            p.add_argument("--etiket", default="derleyici_surumu")
            p.add_argument("--grup", default="derleyici_surumu")
        p.add_argument("--json", required=True)
    e.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    sonuc = {"esitlik": komut_esitlik, "envanter": komut_envanter, "okuma": komut_okuma,
             "merdiven": komut_merdiven, "guven": komut_guven}[a.komut](a)
    Path(a.json).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in sonuc.items() if k not in ("satirlar", "ciftler", "ikililer", "cift", "birim")},
                     ensure_ascii=False, default=str)[:3000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
