#!/usr/bin/env python
"""PK-9 — program sürümü okuma (Ölçüm A), başvuru seçici (Ölçüm B) ve PK-4'ün dört çifti (hüküm 3, 4).

PK-9b: aynı araç; ``surum.py``'nin K0–K5 kuralları (kontrol karakterli dizgiler, ESC soyma, sürüm parçası sınırı,
bağlam biçimleri, ``GNU <paket>``, gömülü kitaplık ayrımı). Ölçüm A satırına K5 sayacı eklendi (``bayt_dislanan``).

Kural ve seçici ``karadul/reconstruction/kimlik/surum.py``'de; bu betik yalnız veriyi toplar ve sayar.
Hiçbir ikili çalıştırılmaz: dizgiler ikilinin baytlarından (``surum.c_dizgileri``: ``/usr/bin/strings -a -n 3``'ün
NUL sınırlı alt kümesi; ``capraz`` alt komutu ikisini karşılaştırır) ya da var olan ``--stage static`` dökümünden
(``ghidra_strings.json``). Ağa çıkılmaz. Çıktı yalnız sayı ve sha256 (dizgi / ad listesi yazılmaz: depo herkese açık).

Alt komutlar (depo kökünden, ``PYTHONDONTWRITEBYTECODE=1``):
    python scripts/arge/kimlik/surum_olc.py envanter --json <çıktı>
    python scripts/arge/kimlik/surum_olc.py a --json <çıktı>
    python scripts/arge/kimlik/surum_olc.py b --json <çıktı>
    python scripts/arge/kimlik/surum_olc.py ciftler --json <çıktı>
    python scripts/arge/kimlik/surum_olc.py capraz --json <çıktı>
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from karadul.reconstruction.kimlik import esleyici as ES  # noqa: E402
from karadul.reconstruction.kimlik import olgu as OL  # noqa: E402
from karadul.reconstruction.kimlik import surum as S  # noqa: E402

OLCUM = Path.home() / "karadul_olcum"
D13 = OLCUM / "downloads" / "debian13"
N2 = OLCUM / "n2_tabaka"
TABAKA_VERI = N2 / "tabaka_veri.json"
KORPUS = OLCUM / "corpus"
GIRDI = OLCUM / "kimlik_girdi_v2"
TABAN = OLCUM / "runs" / "urun-onarim-a62f15e"           # geliştirme seti (119), kural yazımında açıldı
S8 = OLCUM / "runs" / "dalga1-2026-11-23" / "ANA" / "s8_taban_46847c4f"
V1 = OLCUM / "runs" / "dalga0-2026-11-20" / "KIMLIK" / "v1"

# Belgeden okunan sürümler (Mac / yerel derlemeler; künyede sürüm alanı yok): kaynak belge yanında
BELGE_SURUMU = {
    ("mac", "tmux"): ("3.8", "kimlik/PLAN.md PK-4 adım 7 (Mac tmux 3.8)"),
    ("mac", "htop"): ("3.5.3", "kimlik/PLAN.md §6 madde 2 (htop 3.4.1 ↔ 3.5.3 ayar çifti: Debian ↔ Mac)"),
    ("macgcc", "tmux"): ("3.8", "kimlik/PLAN.md §4 (K/gcc: tmux 3.8, htop 3.5.3 GCC derlemeleri)"),
    ("macgcc", "tmuxO0"): ("3.8", "kimlik/PLAN.md §4"),
    ("macgcc", "tmuxO3"): ("3.8", "kimlik/PLAN.md §4"),
    ("macgcc", "htop"): ("3.5.3", "kimlik/PLAN.md §4"),
    ("macgnu", "gcat"): ("9.12", "kimlik/PK-4.md (Homebrew coreutils 9.12)"),
    ("macgnu", "gsort"): ("9.12", "kimlik/PK-4.md (Homebrew gsort 9.12)"),
    ("macgnu", "gmktemp"): ("9.12", "kimlik/PK-4.md (Homebrew coreutils 9.12)"),
}
# V1 derlemeleri: Debian 13 kaynak paketinden (kimlik_v1/v1_veri.json); program → paket
V1_PAKETI = {"tree": "tree", "sqlite3": "sqlite3", "zstd": "libzstd", "redis-cli": "redis",
             "redis-benchmark": "redis"}

ELF_BASI = b"\x7fELF"
MACHO_BASI = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def ust_surum(paket_surumu: str) -> str:
    """Debian / Ubuntu paket sürümü → kaynak (upstream) sürümü: çağ (``5:``), revizyon, ``+dfsg``, ``~`` eki atılır."""
    s = paket_surumu.split(":", 1)[-1]
    if "-" in s:
        s = s.rsplit("-", 1)[0]
    s = re.split(r"[+~]", s, maxsplit=1)[0]
    return s.lower()


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    m = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, m - h), min(1.0, m + h))


@dataclass
class Birim:
    kaynak: str            # d13arm, d13amd, d12arm, u24arm, korpus94deb, korpus94ubu, mac, macgcc, macgnu, v1gcc, v1clang
    platform: str          # elf / macho
    program: str           # program (paket ya da ürün) adı: dosya adı; Homebrew ``g`` önekli adlar olduğu gibi
    paket: str             # sürümün geldiği paket / program ailesi
    yol: Path
    gt_surum: str
    gt_kaynagi: str
    yazim_seti: bool       # kural yazımında dizgileri açıldı mı
    static: Optional[Path] = None
    sha256: str = ""
    dizgiler: list[str] = field(default_factory=list)


def _sha(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def _ikili_mi(yol: Path) -> Optional[str]:
    if yol.is_symlink() or not yol.is_file():
        return None
    with open(yol, "rb") as f:
        bas = f.read(4)
    if bas == ELF_BASI:
        return "elf"
    if bas in MACHO_BASI:
        return "macho"
    return None


def _paket_dizinindeki_ikililer(kok: Path) -> list[Path]:
    out = []
    for alt in ("bin", "usr/bin", "usr/sbin", "sbin"):
        d = kok / alt
        if d.is_dir():
            out += sorted(p for p in d.iterdir() if _ikili_mi(p))
    return out


def _tek_static(kok: Path) -> Optional[Path]:
    adaylar = sorted(glob.glob(str(kok / "ws" / "workspaces" / "*" / "*" / "static")))
    return Path(adaylar[-1]) if adaylar else None


def _gelistirme_static(program_paketi: str, ad: str) -> Optional[Path]:
    kok = TABAN / "debian" / program_paketi / ad
    return _tek_static(kok) if kok.is_dir() else None


def birimler() -> list[Birim]:
    """Bütün kaynakların ikilileri (yalnız düzenli ELF / Mach-O dosyaları; bağlar ve betikler atlanır)."""
    out: list[Birim] = []
    # Debian 13 arm64 (geliştirme setinin paketleri; kural yazımında açıldı)
    for d in sorted(D13.glob("x_*_arm64")):
        m = re.match(r"x_(.+?)_(.+)_arm64$", d.name)
        if not m or m.group(1).endswith("-dbgsym"):
            continue
        paket, surum = m.group(1), m.group(2)
        for y in _paket_dizinindeki_ikililer(d):
            out.append(Birim("d13arm", "elf", y.name, paket, y, ust_surum(surum), f"paket adı {d.name}", True,
                             _gelistirme_static(paket, y.name)))
    # Tabaka A (Debian 13 amd64) ve B (Debian 12 / Ubuntu 24.04 arm64)
    veri = json.loads(TABAKA_VERI.read_text(encoding="utf-8"))
    for p in veri["paketler"]:
        if p.get("durum") != "tamam":
            continue
        if p["tabaka"] == "a":
            kaynak, kok = "d13amd", N2 / "a" / f"x_{p['paket']}"
        else:
            kaynak = {"debian12_arm64": "d12arm", "ubuntu2404_arm64": "u24arm"}[p["alt"]]
            kok = N2 / "b" / p["alt"] / f"x_{p['paket']}"
        surum = p["dosyalar"]["ikili"]["surum"]
        for y in _paket_dizinindeki_ikililer(kok):
            out.append(Birim(kaynak, "elf", y.name, p["paket"], y, ust_surum(surum),
                             f"tabaka_veri.json {p['tabaka']}/{p.get('alt') or ''} {surum}", False))
    # coreutils 9.4 korpusları
    man = json.loads((KORPUS / "manifest.json").read_text(encoding="utf-8"))
    for ad, kaynak in (("debian-9.4-3", "korpus94deb"), ("ubuntu-9.4-3ubuntu6", "korpus94ubu")):
        if ad not in man.get("corpora", {}):
            continue
        for y in sorted((KORPUS / ad / "bin").iterdir()):
            if _ikili_mi(y):
                out.append(Birim(kaynak, "elf", y.name, "coreutils", y, "9.4", f"corpus/manifest.json {ad}", False))
    # Mac (geliştirme seti; kural yazımında açıldı)
    for prog in ("htop", "tmux"):
        st = _tek_static(TABAN / "mac" / prog)
        if st is None:
            continue
        y = st.parent / "raw" / prog
        s, k = BELGE_SURUMU[("mac", prog)]
        out.append(Birim("mac", "macho", prog, prog, y, s, k, True, st))
    # GCC 16 Mac derlemeleri (PK-3 girdi kökü)
    for prog in ("tmux", "tmuxO0", "tmuxO3", "htop"):
        y = GIRDI / "gcc" / "corpus" / prog / "bin" / prog
        if _ikili_mi(y):
            s, k = BELGE_SURUMU[("macgcc", prog)]
            out.append(Birim("macgcc", "macho", prog, "tmux" if prog.startswith("tmux") else prog, y, s, k, False,
                             _tek_static(GIRDI / "gcc" / "kosu" / prog)))
    # Homebrew coreutils 9.12
    for prog, alt in (("gcat", "P-S3"), ("gsort", "P-S3b"), ("gmktemp", "P-S3b")):
        st = _tek_static(GIRDI / "onarim18" / alt / "A" / "macgnu" / prog)
        if st is None:
            continue
        s, k = BELGE_SURUMU[("macgnu", prog)]
        out.append(Birim("macgnu", "macho", prog, "coreutils", st.parent / "raw" / prog, s, k, False, st))
    # V1: Debian 13 kaynağının Mac GCC / clang derlemeleri
    v1 = json.loads((OLCUM / "kimlik_v1" / "v1_veri.json").read_text(encoding="utf-8"))
    v1_surum = {p["paket"]: p["surum"] for p in v1.get("paketler", []) if p.get("surum")}
    for der, kaynak in (("gcc", "v1gcc"), ("clang", "v1clang")):
        for prog, paket in V1_PAKETI.items():
            y = V1 / der / "corpus" / prog / "bin" / prog
            if _ikili_mi(y) and paket in v1_surum:
                aile = {"libzstd": "zstd", "redis": "redis-tools"}.get(paket, paket)   # Debian ikili paketinin adı
                out.append(Birim(kaynak, "macho", prog, aile, y, ust_surum(v1_surum[paket]),
                                 f"kimlik_v1/v1_veri.json {paket} {v1_surum[paket]}", False))
    return out


def dizgileri_yukle(b: Birim) -> None:
    veri = b.yol.read_bytes()
    b.sha256 = hashlib.sha256(veri).hexdigest()
    b.dizgiler = S.c_dizgileri(veri)


def _static_dizgileri(st: Path) -> list[str]:
    return S.dizgi_degerleri(json.loads((st / "ghidra_strings.json").read_text(encoding="utf-8")))


def _program_adi(b: Birim) -> str:
    """Kuralın girdisi: ikilinin dosya adı (ürünün bildiği tek ad). Derleme düzeyi ekli GCC kopyaları (``tmuxO0``)
    dosya adını taşır; ölçümde ürünün göreceği adla (``tmux``) verilir."""
    return re.sub(r"O[0-3s]$", "", b.program) if b.kaynak == "macgcc" else b.program


def _hukum(ps: S.ProgramSurumu, gt: str) -> str:
    if ps.durum == S.OKUMA_TAMAM:
        return "dogru" if ps.surum == gt.lower() else "yanlis"
    return ps.durum      # belirsiz / yok


def _say(satirlar: list[dict], anahtar: str) -> dict[str, Any]:
    c = Counter(r[anahtar] for r in satirlar)
    d, y = c.get("dogru", 0), c.get("yanlis", 0)
    lo, hi = wilson(y, d + y)
    return {"n": len(satirlar), "dogru": d, "yanlis": y, "belirsiz": c.get("belirsiz", 0), "yok": c.get("yok", 0),
            "yanlis_orani": (y / (d + y)) if d + y else None, "yanlis_wilson": [lo, hi] if d + y else None,
            "kapsam": (d / len(satirlar)) if satirlar else None}


def komut_envanter(a) -> dict[str, Any]:
    bs = birimler()
    sayim: dict[str, dict[str, set]] = defaultdict(lambda: defaultdict(set))
    ikili: Counter = Counter()
    static: Counter = Counter()
    for b in bs:
        sayim[b.paket][b.gt_surum].add(b.kaynak)
        ikili[(b.kaynak, b.paket)] += 1
        static[(b.kaynak, b.paket)] += b.static is not None
    prog = {}
    for paket, s in sorted(sayim.items()):
        prog[paket] = {"surum_sayisi": len(s), "surumler": {v: sorted(k) for v, k in sorted(s.items())}}
    return {"ikili_toplam": len(bs),
            "kaynak_paket": {f"{k}/{p}": {"ikili": n, "static": static[(k, p)]} for (k, p), n in sorted(ikili.items())},
            "program": prog}


def komut_a(a) -> dict[str, Any]:
    """Ölçüm A: program sürümü okuma; GT = paket / belge sürümü. İki girdi: ikili baytları (her birimde) ve
    Ghidra dökümü (``static`` olan birimlerde: ürünün bugün eriştiği girdi)."""
    bs = birimler()
    satir = []
    for b in bs:
        dizgileri_yukle(b)
        ps = S.program_surumu(b.dizgiler, _program_adi(b))
        r = {"kaynak": b.kaynak, "paket": b.paket, "program": b.program, "sha256": b.sha256, "gt": b.gt_surum,
             "yazim_seti": b.yazim_seti, "bayt_kural": ps.kural, "bayt": _hukum(ps, b.gt_surum),
             "bayt_okunan_esit_gt": (ps.surum == b.gt_surum) if ps.surum else None,
             # PK-9b K5: gömülü kitaplığa ayrılan yalın sürüm sayısı; GT'nin kendisi ayrıldıysa (yanlış ayrım) işaret
             "bayt_dislanan": len(getattr(ps, "dislanan", ())),
             "bayt_gt_dislandi": b.gt_surum.lower() in getattr(ps, "dislanan", ())}
        if b.static is not None:
            ds = _static_dizgileri(b.static)
            pg = S.program_surumu(ds, _program_adi(b))
            pb = S.program_surumu(ds + b.dizgiler, _program_adi(b))
            # PK-9b (ölçüm sonrası): yalnız Ghidra dökümüyle yalın kurallar kapalı (ürünün ``surum_etiketi`` yolu)
            pk = S.program_surumu(ds, _program_adi(b), yalin_kurallari=False)
            r.update(ghidra=_hukum(pg, b.gt_surum), ghidra_kural=pg.kural, birlesik=_hukum(pb, b.gt_surum),
                     birlesik_kural=pb.kural, ghidra_kapili=_hukum(pk, b.gt_surum))
        satir.append(r)
    out: dict[str, Any] = {"birim": len(satir)}
    for etiket, suz in (("hepsi", lambda r: True), ("yazim_disi", lambda r: not r["yazim_seti"]),
                        ("yazim_seti", lambda r: r["yazim_seti"])):
        alt = [r for r in satir if suz(r)]
        out[etiket] = {"bayt": _say(alt, "bayt")}
        st = [r for r in alt if "ghidra" in r]
        if st:
            out[etiket]["ghidra"] = _say(st, "ghidra")
            out[etiket]["birlesik"] = _say(st, "birlesik")
            out[etiket]["ghidra_kapili"] = _say(st, "ghidra_kapili")
            out[etiket]["ghidra_alt_kume_bayt"] = _say(st, "bayt")
    # paket ve kaynak kırılımı (bayt girdisi)
    kir: dict[str, dict] = {}
    for anahtar in ("paket", "kaynak"):
        g: dict[str, list] = defaultdict(list)
        for r in satir:
            g[r[anahtar]].append(r)
        kir[anahtar] = {k: _say(v, "bayt") for k, v in sorted(g.items())}
    out["kirilim"] = kir
    # kural kırılımı (bayt girdisi): her kural kaç doğru / yanlış verdi
    kural: dict[str, Counter] = defaultdict(Counter)
    for r in satir:
        kural[r["bayt_kural"] or "-"][r["bayt"]] += 1
    out["kural"] = {k: dict(v) for k, v in sorted(kural.items())}
    # PK-9b K5: kitaplık ayrımının ateşlendiği ikililer (paket başına) ve GT'yi yanlışlıkla ayırdığı ikililer
    k5: dict[str, Counter] = defaultdict(Counter)
    for r in satir:
        if r["bayt_dislanan"]:
            k5[r["paket"]]["ateslendi"] += 1
            k5[r["paket"]]["gt_dislandi"] += r["bayt_gt_dislandi"]
    out["k5_kitaplik_ayrimi"] = {k: dict(v) for k, v in sorted(k5.items())}
    # yanlışların künyesi (sayı + sha256; okunan dizgi yazılmaz)
    out["yanlislar"] = [{k: r[k] for k in ("kaynak", "paket", "program", "sha256", "gt", "bayt_kural")}
                        for r in satir if r["bayt"] == "yanlis"]
    out["ghidra_yanlislar"] = [{k: r[k] for k in ("kaynak", "paket", "program", "sha256", "gt", "ghidra_kural")}
                               for r in satir if r.get("ghidra") == "yanlis"]
    out["satirlar_sha"] = hashlib.sha256(json.dumps(satir, sort_keys=True).encode()).hexdigest()
    if a.satirlar:
        Path(a.satirlar).write_text(json.dumps(satir, ensure_ascii=False, indent=0), encoding="utf-8")
    return out


# ---- Ölçüm B ----
# Gruplar (ön kayıt §B): her hedef için aday kümesi = aynı programın öbür kaynaklardaki aynı adlı ikilisi.
GRUP_B = {
    # B1: hedef Debian 13 arm64; adaylar Debian 12, Ubuntu 24.04 (arm64) ve Debian 13 amd64 (aynı sürüm, başka mimari)
    "B1": ("d13arm", ("d12arm", "u24arm", "d13amd")),
    # B2: hedef Debian 13 amd64; adaylar Debian 12, Ubuntu 24.04 ve Debian 13 arm64
    "B2": ("d13amd", ("d12arm", "u24arm", "d13arm")),
    # B3 (karışık platform; PK-4'ün kullanım biçimi): hedef Debian 13 arm64; adaylar Debian 12, Ubuntu 24.04 ve aynı
    # kaynağın Mac derlemesi (V1 GCC)
    "B3g": ("d13arm", ("d12arm", "u24arm", "v1gcc")),
    "B3c": ("d13arm", ("d12arm", "u24arm", "v1clang")),
}


def _b_dizini(bs: list[Birim]) -> dict[tuple[str, str], Birim]:
    d: dict[tuple[str, str], Birim] = {}
    for b in bs:
        d.setdefault((b.kaynak, b.program), b)
    return d


def komut_b(a) -> dict[str, Any]:
    bs = birimler()
    ix = _b_dizini(bs)
    gerekli = {k for h, ads in GRUP_B.values() for k in (h, *ads)}
    for b in bs:
        if b.kaynak in gerekli:
            dizgileri_yukle(b)
    olgu: dict[tuple[str, str], S.DizgiOlgusu] = {}

    def og(b: Birim) -> S.DizgiOlgusu:
        k = (b.kaynak, b.program)
        if k not in olgu:
            olgu[k] = S.dizgi_olgusu(b.kaynak, b.dizgiler, _program_adi(b))
        return olgu[k]

    out: dict[str, Any] = {}
    for grup, (hk, aks) in GRUP_B.items():
        satir = []
        for (kaynak, prog), h in sorted(ix.items()):
            if kaynak != hk:
                continue
            adaylar = [ix.get((k, prog)) for k in aks]
            if any(x is None for x in adaylar):
                continue
            dogru = [x.kaynak for x in adaylar if x.gt_surum == h.gt_surum]
            if len(dogru) != 1:
                continue                      # doğru aday tek değilse ölçüme girmez (künyede sayılır)
            sec = S.basvuru_sec(og(h), [og(x) for x in adaylar])
            sonuc = ("belirsiz" if sec.aday is None else ("dogru" if sec.aday == dogru[0] else "yanlis"))
            # yalnız çapa (sürüm kuralı kapalı): sürüm dizgisinin katkısını ayırmak için
            h0 = S.DizgiOlgusu(og(h).kimlik, og(h).dizgiler)
            sec0 = S.basvuru_sec(h0, [S.DizgiOlgusu(og(x).kimlik, og(x).dizgiler) for x in adaylar])
            sonuc0 = ("belirsiz" if sec0.aday is None else ("dogru" if sec0.aday == dogru[0] else "yanlis"))
            satir.append({"program": prog, "paket": h.paket, "sonuc": sonuc, "durum": sec.durum,
                          "yalniz_capa": sonuc0, "puan": round(sec.puan, 4), "ikinci": round(sec.ikinci, 4),
                          "dogru_aday": dogru[0], "secilen": sec.aday,
                          "dogru_puan": round(sec.puanlar[dogru[0]], 4),
                          "en_iyi_yanlis_puan": round(max(v for k, v in sec.puanlar.items() if k != dogru[0]), 4)})
        c = Counter(r["sonuc"] for r in satir)
        c0 = Counter(r["yalniz_capa"] for r in satir)
        d, y = c.get("dogru", 0), c.get("yanlis", 0)
        paket_k: dict[str, Counter] = defaultdict(Counter)
        for r in satir:
            paket_k[r["paket"]][r["sonuc"]] += 1
        out[grup] = {"hedef": hk, "adaylar": list(aks), "n": len(satir), "dogru": d, "yanlis": y,
                     "belirsiz": c.get("belirsiz", 0),
                     "dogru_orani_secilende": (d / (d + y)) if d + y else None,
                     "wilson": list(wilson(d, d + y)) if d + y else None,
                     "belirsiz_orani": (c.get("belirsiz", 0) / len(satir)) if satir else None,
                     "durum": dict(Counter(r["durum"] for r in satir)),
                     "yalniz_capa": dict(c0),
                     "paket": {k: dict(v) for k, v in sorted(paket_k.items())},
                     "yanlislar": [{k: r[k] for k in ("program", "paket", "durum", "secilen", "dogru_aday", "puan",
                                                      "dogru_puan")} for r in satir if r["sonuc"] == "yanlis"]}
    # birincil: B1 ∪ B2 (ikili düzeyi)
    birincil = [out[g] for g in ("B1", "B2")]
    d = sum(x["dogru"] for x in birincil)
    y = sum(x["yanlis"] for x in birincil)
    n = sum(x["n"] for x in birincil)
    out["birincil_B1_B2"] = {"n": n, "dogru": d, "yanlis": y, "belirsiz": n - d - y,
                             "dogru_orani_secilende": (d / (d + y)) if d + y else None,
                             "wilson": list(wilson(d, d + y)) if d + y else None}
    return out


# ---- PK-4'ün dört çifti (hüküm 3, 4) ----
def _s8_static(prog_yolu: str) -> Optional[Path]:
    return _tek_static(S8 / prog_yolu)


CIFTLER = {
    # ad: (hedef static, hedef program adı, başvuru static, başvuru program adı, GT hükmü, PK-4 kanal ölçümü)
    "i_gcc_tmux": (lambda: _tek_static(GIRDI / "gcc" / "kosu" / "tmux"), "tmux",
                   lambda: _tek_static(GIRDI / "ek" / "macsym" / "tmux"), "tmux", "ayni",
                   (2084, 2104, 0.985)),
    "ii_debian_tmux": (lambda: _s8_static("debian/tmux/tmux"), "tmux",
                       lambda: _tek_static(GIRDI / "ek" / "macsym" / "tmux"), "tmux", "farkli",
                       (1217, 1290, 0.929)),
    "iii_htop": (lambda: _s8_static("debian/htop/htop"), "htop",
                 lambda: _tek_static(GIRDI / "gcc" / "kosu" / "htop"), "htop", "farkli",
                 (151, 153, 0.954)),
    "iv_sort": (lambda: _s8_static("debian/coreutils/sort"), "sort",
                lambda: _tek_static(GIRDI / "onarim18" / "P-S3b" / "A" / "macgnu" / "gsort"), "gsort", "farkli",
                (90, 100, 0.826)),
}


def _ikili(static: Path) -> Optional[Path]:
    return OL.ikili_yolunu_bul(static)


def _tekil_dizgiler(Q: OL.IkiliOlgusu, en_kisa: int) -> set[str]:
    sahip: dict[str, set[int]] = defaultdict(set)
    for a, f in Q.fonk.items():
        for s in f.dizgiler:
            if len(s) >= en_kisa:
                sahip[s].add(a)
    return {s for s, aa in sahip.items() if len(aa) == 1}


def komut_ciftler(a) -> dict[str, Any]:
    out: dict[str, Any] = {}
    p = ES.TUTUCU_V2
    for ad, (hs_f, hp, bs_f, bp, gt, kanal) in CIFTLER.items():
        hs, bs = hs_f(), bs_f()
        r: dict[str, Any] = {"gt": gt, "pk4_kanal": {"dogru": kanal[0], "ad": kanal[1], "wilson_alt": kanal[2]}}
        if hs is None or bs is None:
            r["durum"] = "veri_yok"
            out[ad] = r
            continue
        hi, bi = _ikili(hs), _ikili(bs)
        hb = S.c_dizgileri(hi.read_bytes()) if hi else []
        bb = S.c_dizgileri(bi.read_bytes()) if bi else []
        hg, bg = _static_dizgileri(hs), _static_dizgileri(bs)
        r["sha256"] = {"hedef": _sha(hi) if hi else None, "basvuru": _sha(bi) if bi else None}
        for girdi, (hd, bd) in (("ghidra", (hg, bg)), ("bayt", (hb, bb)), ("birlesik", (hg + hb, bg + bb))):
            ph, pb = S.program_surumu(hd, hp), S.program_surumu(bd, bp)
            hk = S.surum_karsilastir(ph.surum if ph.durum == S.OKUMA_TAMAM else None,
                                     pb.surum if pb.durum == S.OKUMA_TAMAM else None)
            r[girdi] = {"hedef": [ph.durum, ph.kural, len(ph.adaylar)], "basvuru": [pb.durum, pb.kural,
                                                                                     len(pb.adaylar)],
                        "hukum": hk, "dogru_mu": (None if hk == S.BILINMIYOR else hk == gt)}
            # dizgi düzeyi oran (seçicinin puanı) — bu girdinin dizgileriyle
            ho, bo = S.dizgi_olgusu("h", hd), S.dizgi_olgusu("b", bd)
            r[girdi]["dizgi_orani"] = round(S.capa_sayisi(ho, bo) / len(ho.dizgiler), 4) if ho.dizgiler else None
        # fonksiyon düzeyi tekil dizgi çapası (eşleyicinin tanımı) ve tekil dizgi oranı
        Q = OL.calisma_alanindan(hs, hi, kimlik="hedef", pcode=False)
        R = OL.calisma_alanindan(bs, bi, kimlik="basvuru", pcode=False)
        capa = ES.tekil_dizgi_capalari(Q, R, p)
        tq, tr = _tekil_dizgiler(Q, p.dizgi_min), _tekil_dizgiler(R, p.dizgi_min)
        q_tekilli = sum(1 for f in Q.fonk.values() if any(s in tq for s in f.dizgiler))
        r["tekil"] = {"capa_fonksiyon": len(capa), "hedef_tekil_dizgili_fonksiyon": q_tekilli,
                      "capa_orani": round(len(capa) / q_tekilli, 4) if q_tekilli else None,
                      "hedef_tekil_dizgi": len(tq), "ortak_tekil_dizgi": len(tq & tr),
                      "tekil_dizgi_orani": round(len(tq & tr) / len(tq), 4) if tq else None,
                      "hedef_fonk": len(Q.fonk), "basvuru_fonk": len(R.fonk)}
        out[ad] = r
    return out


def komut_capraz(a) -> dict[str, Any]:
    """``c_dizgileri`` ↔ ``/usr/bin/strings -a -n 3`` (NUL sınırlı süzgeçle): her kaynaktan ilk ikilide küme farkı."""
    bs = birimler()
    secili: dict[str, Birim] = {}
    for b in bs:
        secili.setdefault(b.kaynak, b)
    out = {}
    for k, b in sorted(secili.items()):
        veri = b.yol.read_bytes()
        biz = set(S.c_dizgileri(veri))
        ham = subprocess.run(["/usr/bin/strings", "-a", "-n", "3", "-t", "d", str(b.yol)], capture_output=True,
                             check=True).stdout.decode("latin-1").splitlines()
        nul = set()
        for satir in ham:
            m = re.match(r"\s*(\d+) (.*)$", satir)
            if not m:
                continue
            off, s = int(m.group(1)), m.group(2)
            son = off + len(s.encode("latin-1"))
            if (off == 0 or veri[off - 1] == 0) and son < len(veri) and veri[son] == 0:
                nul.add(s)
        out[k] = {"program": b.program, "sha256": hashlib.sha256(veri).hexdigest(), "c_dizgileri": len(biz),
                  "strings_nul": len(nul), "yalniz_biz": len(biz - nul), "yalniz_strings": len(nul - biz)}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("komut", choices=["envanter", "a", "b", "ciftler", "capraz"])
    ap.add_argument("--json", type=Path, required=True)
    ap.add_argument("--satirlar", type=Path, help="(a) satır satır künye (sha256 + hüküm; dizgi yok)")
    a = ap.parse_args(argv)
    fn = {"envanter": komut_envanter, "a": komut_a, "b": komut_b, "ciftler": komut_ciftler,
          "capraz": komut_capraz}[a.komut]
    sonuc = fn(a)
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps(sonuc, ensure_ascii=False, default=str)[:3000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
