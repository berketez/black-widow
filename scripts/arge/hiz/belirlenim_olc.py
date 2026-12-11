#!/usr/bin/env python3
"""BLR: koşudan koşuya belirlenimsizlik ölçümü (aynı girdiyle N koşunun çıktısını kıyaslar).

İki alt komut:

``oynat``  Ghidra'sız aşağı akım yeniden oynatma (P12a yöntemi; ``profil_yeniden.py``'nin
           profilsiz hâli). Var olan bir koşunun çalışma alanı (``ws/workspaces/<ad>/<zaman>``)
           ``reconstructed/``, ``reports/``, ``deobfuscated/`` dışında APFS klonuyla (``cp -c``)
           kopyalanır; kopyada sırayla deobfuscate (B) ve yeniden kurma (C) koşulur. Kaynak
           değişmez; hedef var ise koşmaz (silme yok); hedef kaynağın içinde ya da kaynak hedefin
           içinde ise koşmaz.

``karsilastir``  N kökün (her biri bir koşu: ``urun_kos.py`` kökündeki ikili dizini ya da
           ``oynat`` hedefi) dosyalarını göreli yolla eşler, bayt eşit olmayanları sınıflar ve
           özet JSON (isteğe bağlı MD) yazar. Başvuru: dosyanın en sık görülen içeriği (çoğunluk);
           her dosya için kaç koşuda başvurudan farklı olduğu sayılır.

Fark sınıfları (``SINIFLAR``; bir dosya tek sınıfa girer, sıra öncelik sırasıdır):

- ``kunye``      koşuya özgü künye dosyası (süre, mutlak yol, zaman): ``KUNYE_ADLARI`` /
                 ``KUNYE_UZANTILARI`` ya da ``kunye_normal`` sonrası eşit. Kabule girmez.
- ``bsim``       BSim dosyası ya da farkı yalnız BSim satırlarında (taze önbellekte sorgu atlanır;
                 sayaçlar koşu sırasına bağlı: ORTAK §5). Kabule girmez.
- ``ghidra``     Ghidra'nın kendi çıktısı (``static/`` altı: dökümler ve decompile metni).
- ``algoritma``  algoritma bulgu dosyası (``algorithms.json`` / ``algorithms.md``) ya da farklı
                 satırlarında algoritma etiketi (``@algorithm``, ``ALGORITHM:``) geçen dosya
                 (gönderimin sınıf 2'si).
- ``sira``       satır kümesi (çoklu küme) eşit, yalnız sıra farklı.
- ``gecici_ad``  Ghidra geçici değişken numaraları (``iVar11``, ``local_28`` …) tek yer tutucuya
                 indirgenince satır çoklu kümesi eşit olan dosya (``gecici_ad_esit``; gönderimin
                 sınıf 3'ü; ``static/`` altında görülürse sınıfı ``ghidra``).
- ``diger``      öbür her fark.

Kullanım (worktree kökünden):
    python scripts/arge/hiz/belirlenim_olc.py oynat --kaynak <ws/workspaces/<ad>/<zaman>> --hedef <dizin>
    python scripts/arge/hiz/belirlenim_olc.py karsilastir --kok K1 K2 ... --cikti ozet.json [--md ozet.md]
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Iterable

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

# Sınıflar (öncelik sırasıyla).
SINIF_KUNYE = "kunye"
SINIF_BSIM = "bsim"
SINIF_GHIDRA = "ghidra"
SINIF_ALGORITMA = "algoritma"
SINIF_GECICI_AD = "gecici_ad"
SINIF_SIRA = "sira"
SINIF_DIGER = "diger"
SINIFLAR: tuple[str, ...] = (
    SINIF_KUNYE, SINIF_BSIM, SINIF_GHIDRA, SINIF_ALGORITMA, SINIF_SIRA, SINIF_GECICI_AD,
    SINIF_DIGER,
)

# Koşuya özgü künye dosyaları (adı ya da uzantısı). Ölçümden önce sabitlendi (B2I "Riskler":
# README.md, report.{html,json}, compile_commands.json koşu kökü ve süre taşır).
KUNYE_ADLARI: frozenset[str] = frozenset({
    "README.md", "report.html", "report.json", "compile_commands.json", "kosu.log", "BITTI",
    "oynat_kunye.json", "kos.log", "pipeline.log", "ghidra_status.json",
})
KUNYE_UZANTILARI: tuple[str, ...] = (".log", ".prof")
# Künye normalleştirmesi: koşu kökü / oturum zaman damgası / tarih / süre değerleri yer tutucuya
# iner; normal hâlleri eşit dosya künye farkıdır (ör. ``decompiled.json``'ın ``duration_seconds``'ı).
OTURUM_ZAMANI_RE = re.compile(r"\b\d{8}_\d{6}\b")
TARIH_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}| UTC|Z)?")
SURE_ALANI_RE = re.compile(
    r'("[A-Za-z_0-9]*(?:duration|_s|_sn|time|timing|elapsed|wait)[A-Za-z_0-9]*"\s*:\s*)'
    r'(-?[0-9.eE+-]+|"[^"]*")', re.IGNORECASE)
SURE_DEGERI_RE = re.compile(r"\b\d+(?:\.\d+)?\s?(?:s|sn|ms)\b")
SURE_ESITLIGI_RE = re.compile(r"\b(\w*(?:duration|_s|_sn|timing)\w*)=[0-9.]+")
# BSim: taze önbellekli ilk ikilide sorgu atlanır, sayaçlar koşu sırasına bağlı (ORTAK §5).
BSIM_IZI = "bsim"
# Ghidra'nın kendi çıktısı (çalışma alanının ``static/`` dizini).
GHIDRA_ONEKLERI: tuple[str, ...] = ("static/",)
# Algoritma bulgu dosyaları ve etiket izleri.
ALGORITMA_ADLARI: frozenset[str] = frozenset({"algorithms.json", "algorithms.md"})
ALGORITMA_IZLERI: tuple[str, ...] = ("@algorithm", "ALGORITHM:")
# Ghidra geçici değişken / yığın adları: önek + onaltılık ya da onlu numara.
GECICI_AD_RE = re.compile(
    r"\b(?:[a-z]{1,3}Var|[a-z]{1,3}Stack_|local_res|local_|in_|extraout_|unaff_|param_)"
    r"[0-9a-fA-F]+\b",
)
GECICI_YER_TUTUCU = "§V"
# Kopyalanmayan (yeniden oynatmada yeniden üretilen) çalışma alanı dizinleri.
OYNAT_ATLA: frozenset[str] = frozenset({"reconstructed", "reports", "deobfuscated"})
# Özet JSON'da dosya başına örnek fark satırı sayısı.
ORNEK_SATIR = 4


# ---------------------------------------------------------------------------
# Sınıflama (saf; sınamalı)
# ---------------------------------------------------------------------------

def _satirlar(icerik: bytes) -> list[str]:
    return icerik.decode("utf-8", errors="replace").splitlines()


def farkli_satirlar(a: bytes, b: bytes) -> tuple[list[str], list[str]]:
    """İki içeriğin çoklu küme farkı: (yalnız a'da, yalnız b'de) satırlar."""
    ca, cb = Counter(_satirlar(a)), Counter(_satirlar(b))
    return sorted((ca - cb).elements()), sorted((cb - ca).elements())


def degisen_satirlar(a: bytes, b: bytes) -> tuple[list[str], list[str]]:
    """Konumlu fark (``difflib``): yer değiştiren satırları da verir (çoklu küme farkı vermez)."""
    sol: list[str] = []
    sag: list[str] = []
    for s in difflib.unified_diff(_satirlar(a), _satirlar(b), n=0, lineterm=""):
        if s.startswith(("---", "+++", "@@")):
            continue
        (sol if s.startswith("-") else sag).append(s[1:])
    return sol, sag


def algoritma_izleri(icerik: bytes) -> Counter:
    """Algoritma izi taşıyan satırlar, komşularıyla: (önceki iz dışı satır, iz, sonraki iz dışı satır).

    Satır kayması (üstte eklenen satır) izleri değiştirmez; izin başka işleve taşınması değiştirir.
    """
    satirlar = _satirlar(icerik)
    izli = [any(iz in s for iz in ALGORITMA_IZLERI) for s in satirlar]
    out: Counter = Counter()
    for i, s in enumerate(satirlar):
        if not izli[i]:
            continue
        once = next((satirlar[j] for j in range(i - 1, -1, -1) if not izli[j]), None)
        sonra = next((satirlar[j] for j in range(i + 1, len(satirlar)) if not izli[j]), None)
        out[(once, s, sonra)] += 1
    return out


def gecici_ad_normal(metin: str) -> str:
    """Ghidra geçici adlarını tek yer tutucuya indirger."""
    return GECICI_AD_RE.sub(GECICI_YER_TUTUCU, metin)


def gecici_ad_esit(a: str, b: str) -> bool:
    """İki metin yalnız Ghidra geçici ad numarasında (ve bu adları taşıyan satırların sırasında) mı farklı?

    Geçici adlar yer tutucuya indirgenir, satırlar çoklu küme olarak kıyaslanır. Ölçülen örnek
    (V-İ ``s3_K`` ↔ ``s3_A``, zstd ``FUN_001063c0``): Ghidra iki bağımsız atamanın sırasını ve
    ``iVar11`` / ``iVar12`` numarasını birlikte değiştiriyor; yer tutucu tek başına yetmez.
    """
    return sorted(gecici_ad_normal(a).splitlines()) == sorted(gecici_ad_normal(b).splitlines())


def kunye_normal(metin: str, kokler: Iterable[str] = ()) -> str:
    """Koşu kökü, oturum zamanı, tarih ve süre değerlerini yer tutucuya indirger."""
    for k in sorted(kokler, key=len, reverse=True):
        if k:
            metin = metin.replace(k, "<KOK>")
    metin = OTURUM_ZAMANI_RE.sub("<OTURUM>", metin)
    metin = TARIH_RE.sub("<TARIH>", metin)
    metin = SURE_ALANI_RE.sub(r"\1<SURE>", metin)
    metin = SURE_ESITLIGI_RE.sub(r"\1=<SURE>", metin)
    return SURE_DEGERI_RE.sub("<SURE>", metin)


def sinifla(goreli: str, icerikler: Iterable[bytes], kokler: Iterable[str] = ()) -> str:
    """Bir dosyanın koşular arasındaki farkını sınıflar (``SINIFLAR``'dan biri).

    ``icerikler`` en az iki farklı içerik taşır (eşitse çağrılmaz); ``kokler`` koşu kökleri
    (mutlak yol; künye normalleştirmesi için). Öncelik sırası ``SINIFLAR`` sırasıdır:
    künye > BSim > Ghidra > algoritma > sıra > geçici ad > diğer.
    """
    kokler = list(kokler)
    ad = goreli.rsplit("/", 1)[-1]
    if ad in KUNYE_ADLARI or ad.endswith(KUNYE_UZANTILARI):
        return SINIF_KUNYE
    farkli = list(dict.fromkeys(icerikler))
    normal = [kunye_normal(c.decode("utf-8", errors="replace"), kokler) for c in farkli]
    if len(set(normal)) == 1:
        return SINIF_KUNYE
    if BSIM_IZI in ad.lower():
        return SINIF_BSIM
    nfark = set()
    for obur in normal[1:]:
        sol, sag = farkli_satirlar(normal[0].encode(), obur.encode())
        nfark.update(sol + sag)
    if nfark and all(BSIM_IZI in s.lower() for s in nfark):
        return SINIF_BSIM
    if any(goreli.startswith(o) or ("/" + o) in goreli for o in GHIDRA_ONEKLERI):
        return SINIF_GHIDRA
    if ad in ALGORITMA_ADLARI:
        return SINIF_ALGORITMA
    if len({tuple(sorted(algoritma_izleri(c).items(), key=repr)) for c in farkli}) > 1:
        return SINIF_ALGORITMA
    metinler = normal
    if len({tuple(sorted(m.splitlines())) for m in metinler}) == 1:
        return SINIF_SIRA
    if all(gecici_ad_esit(metinler[0], m) for m in metinler[1:]):
        return SINIF_GECICI_AD
    return SINIF_DIGER


# ---------------------------------------------------------------------------
# Karşılaştırma
# ---------------------------------------------------------------------------

def _dosyalar(kok: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for p in sorted(kok.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[p.relative_to(kok).as_posix()] = p
    return out


def _normal_yol(goreli: str) -> str:
    """Koşu başına değişen zaman damgalı oturum dizinini (``ws/workspaces/<ad>/<zaman>``) genelle."""
    return re.sub(r"(ws/workspaces/[^/]+/)\d{8}_\d{6}/", r"\1*/", goreli)


def karsilastir(kokler: list[Path], normal_yollar: Iterable[str] = ()) -> dict:
    """N kökü kıyaslar; sınıf başına dosya sayısı ve dosya dökümü döner.

    ``normal_yollar``: künye normalleştirmesinde kökler gibi yer tutucuya inen ek mutlak yollar
    (ör. iki kolun ürün ağaçları: ``sigdb_path`` / ``db_dir`` ağaç yolunu taşır).
    """
    ek_yollar = [str(y) for y in normal_yollar]
    haritalar = [{_normal_yol(g): p for g, p in _dosyalar(k).items()} for k in kokler]
    tum = sorted(set().union(*haritalar))
    dosyalar: list[dict] = []
    yalniz_bazi: list[dict] = []
    for g in tum:
        yollar = [h.get(g) for h in haritalar]
        if any(y is None for y in yollar):
            yalniz_bazi.append({"dosya": g, "var": [y is not None for y in yollar]})
            continue
        icerikler = [y.read_bytes() for y in yollar]  # type: ignore[union-attr]
        ozler = [hashlib.sha256(c).hexdigest() for c in icerikler]
        if len(set(ozler)) == 1:
            continue
        cogunluk, _ = Counter(ozler).most_common(1)[0]
        bas = icerikler[ozler.index(cogunluk)]
        farkli_kosu = [i for i, o in enumerate(ozler) if o != cogunluk]
        sinif = sinifla(g, icerikler, [str(k) for k in kokler] + ek_yollar)
        sol, sag = degisen_satirlar(bas, icerikler[farkli_kosu[0]])
        dosyalar.append({
            "dosya": g, "sinif": sinif, "surum_sayisi": len(set(ozler)),
            "farkli_kosular": farkli_kosu,
            "ornek_eksi": sol[:ORNEK_SATIR], "ornek_arti": sag[:ORNEK_SATIR],
        })
    sayim = {s: 0 for s in SINIFLAR}
    for d in dosyalar:
        sayim[d["sinif"]] += 1
    return {
        "kokler": [str(k) for k in kokler], "kosu_sayisi": len(kokler),
        "dosya_sayisi": len(tum), "farkli_dosya": len(dosyalar),
        "sinif_sayim": sayim, "kabule_giren_fark": sum(
            v for s, v in sayim.items() if s not in (SINIF_KUNYE, SINIF_BSIM)),
        "yalniz_bazi_koslarda": yalniz_bazi, "dosyalar": dosyalar,
    }


def _md(ozet: dict) -> str:
    satir = [f"# Belirlenim ölçümü: {ozet['kosu_sayisi']} koşu", "",
             f"Dosya: {ozet['dosya_sayisi']}; farklı: {ozet['farkli_dosya']}; "
             f"yalnız bazı koşularda var: {len(ozet['yalniz_bazi_koslarda'])}", "",
             "| Sınıf | Dosya |", "|---|---:|"]
    satir += [f"| {s} | {n} |" for s, n in ozet["sinif_sayim"].items()]
    satir += ["", "| Dosya | Sınıf | Farklı koşular |", "|---|---|---|"]
    satir += [f"| `{d['dosya']}` | {d['sinif']} | {d['farkli_kosular']} |"
              for d in ozet["dosyalar"]]
    return "\n".join(satir) + "\n"


# ---------------------------------------------------------------------------
# Yeniden oynatma (Ghidra'sız)
# ---------------------------------------------------------------------------

def _icinde(a: Path, b: Path) -> bool:
    try:
        a.relative_to(b)
        return True
    except ValueError:
        return False


def ayar_uygula(cfg, ayarlar: Iterable[str]) -> dict:
    """``bolum.alan=deger`` ayarlarını yapılandırmaya yazar (değer JSON ise çözülür; ör. ``true``).

    Bayrak kolu ölçümü için (yapılandırma alanı henüz yokken de: öznitelik olarak eklenir).
    """
    uygulanan: dict = {}
    for ayar in ayarlar:
        yol, _, ham = ayar.partition("=")
        if not yol or not _:
            raise SystemExit(f"ayar biçimi bolum.alan=deger olmalı: {ayar!r}")
        try:
            deger = json.loads(ham)
        except ValueError:
            deger = ham
        hedef = cfg
        parcalar = yol.split(".")
        for parca in parcalar[:-1]:
            hedef = getattr(hedef, parca)
        setattr(hedef, parcalar[-1], deger)
        uygulanan[yol] = deger
    return uygulanan


def oynat(kaynak: Path, hedef: Path, asamalar: str = "BC",
          ayarlar: Iterable[str] = ()) -> dict:
    kaynak, hedef = kaynak.expanduser().resolve(), hedef.expanduser().resolve()
    if hedef.exists():
        raise SystemExit(f"hedef zaten var (silme yok): {hedef}")
    if _icinde(hedef, kaynak) or _icinde(kaynak, hedef):
        raise SystemExit("hedef ve kaynak iç içe olamaz")
    ws_dir = hedef / "ws" / "workspaces" / kaynak.parent.name / kaynak.name
    ws_dir.mkdir(parents=True)
    for p in sorted(kaynak.iterdir()):
        if p.name in OYNAT_ATLA:
            continue
        subprocess.run(["cp", "-c", "-R", str(p), str(ws_dir / p.name)], check=True)
    os.environ.setdefault("KARADUL_CACHE_DIR", str(hedef / "cache"))
    import logging
    logging.basicConfig(level=logging.ERROR)
    import karadul
    from karadul.config import Config
    from karadul.core.pipeline import PipelineContext
    from karadul.core.target import Language, TargetInfo, TargetType
    from karadul.core.workspace import Workspace

    ti = json.loads((ws_dir / "raw" / "target_info.json").read_text())
    ham = sorted(p for p in (ws_dir / "raw").iterdir()
                 if p.is_file() and p.name != "target_info.json")
    yol = Path(ti["path"])
    if not yol.exists():
        yol = ham[0]
    target = TargetInfo(path=yol, name=ti["name"], target_type=TargetType(ti["target_type"]),
                        language=Language(ti["language"]), file_size=ti["file_size"],
                        file_hash=ti["file_hash"], metadata=ti.get("metadata") or {})
    ws = Workspace(base_dir=ws_dir.parent.parent, target_name=target.name, workspace_dir=ws_dir)
    ws.create()
    cfg = Config.load(None)
    cfg.project_root = (hedef / "ws").resolve()
    uygulanan = ayar_uygula(cfg, ayarlar)
    ctx = PipelineContext(target=target, workspace=ws, config=cfg)
    kunye: dict = {"kaynak": str(kaynak), "hedef": str(hedef), "karadul": karadul.__file__,
                   "PYTHONHASHSEED": os.environ.get("PYTHONHASHSEED"),
                   "yuk_basta": os.getloadavg(), "sure_sn": {}, "ayarlar": uygulanan}
    if "B" in asamalar:
        from karadul.deobfuscators.binary_deobfuscator import BinaryDeobfuscator
        t0 = time.perf_counter()
        BinaryDeobfuscator(cfg).deobfuscate(ws)
        kunye["sure_sn"]["B"] = round(time.perf_counter() - t0, 1)
    if "C" in asamalar:
        from karadul.stages import ReconstructionStage
        t0 = time.perf_counter()
        r = ReconstructionStage().execute(ctx)
        kunye["sure_sn"]["C"] = round(time.perf_counter() - t0, 1)
        kunye["C_basari"] = getattr(r, "success", None)
    kunye["yuk_sonda"] = os.getloadavg()
    (hedef / "oynat_kunye.json").write_text(json.dumps(kunye, indent=1, ensure_ascii=False,
                                                       default=str))
    return kunye


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("oynat")
    o.add_argument("--kaynak", type=Path, required=True)
    o.add_argument("--hedef", type=Path, required=True)
    o.add_argument("--asamalar", default="BC")
    o.add_argument("--ayar", action="append", default=[],
                   help="bolum.alan=deger (bayrak kolu; ör. binary_reconstruction.x=true)")
    k = alt.add_parser("karsilastir")
    k.add_argument("--kok", type=Path, nargs="+", required=True)
    k.add_argument("--alt", default="", help="her kökün altında kıyaslanacak göreli dizin")
    k.add_argument("--cikti", type=Path, required=True)
    k.add_argument("--md", type=Path)
    k.add_argument("--normal-yol", action="append", default=[],
                   help="künye normalleştirmesinde yer tutucuya inen ek mutlak yol (ör. ürün ağacı)")
    a = ap.parse_args(argv)
    if a.komut == "oynat":
        print(json.dumps(oynat(a.kaynak, a.hedef, a.asamalar, a.ayar), ensure_ascii=False,
                         default=str))
        return 0
    kokler = [(k / a.alt) if a.alt else k for k in a.kok]
    if len(kokler) < 2:
        raise SystemExit("en az iki kök gerekir")
    ozet = karsilastir(kokler, a.normal_yol)
    a.cikti.write_text(json.dumps(ozet, indent=1, ensure_ascii=False))
    if a.md:
        a.md.write_text(_md(ozet))
    print(json.dumps({k: ozet[k] for k in ("kosu_sayisi", "dosya_sayisi", "farkli_dosya",
                                           "sinif_sayim")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
