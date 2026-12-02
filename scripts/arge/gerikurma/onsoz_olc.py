#!/usr/bin/env python3
"""GK-C: birim önsözünün (bildirimler) derlenebilirliğe etkisi.

Tasarım: ``docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md`` §8.3.
Ölçüm aracı ``scripts/arge/gerikurma/derlenebilirlik.py``'dir (DEĞİŞTİRİLMEZ;
içe aktarılır). Her dosya o betiğin ``dosyayi_olc`` işleviyle ölçülür; yalnız
dosya başına ``-include`` bayrağı eklenir. Sınıflama kuralları bu yüzden
betiktekiyle aynıdır; ``bildirimsiz`` kol GK-0'ın §1.3 sayılarını yeniden
üretmelidir (yöntem sağlaması: ``kiyas`` komutu denetler).

Kollar (ikisi de GK-0'ın önsöz kipi: ``-D_TYPES_H_ -include gk0_onsoz.h``)
------------------------------------------------------------------------
* ``bildirimsiz``: yalnız GK-0 önsözü (§1.3'ün yeniden üretimi).
* ``bildirimli``: + birim başına üretilen önsöz (``-include <birim>.h``).

Hiçbir şey çalıştırılmaz: yalnız ``/usr/bin/clang -fsyntax-only``. Girdi
köklerine yazılmaz; bütün çıktı ``--cikti`` altına.

Komutlar::

    python scripts/arge/gerikurma/onsoz_olc.py envanter --kok debian/cat=<ANA>/…/cat --cikti <GKC>/envanter
    python scripts/arge/gerikurma/onsoz_olc.py olc --kol bildirimli --kok … --cikti <GKC>/olcum --is 4
    python scripts/arge/gerikurma/onsoz_olc.py kiyas --cikti <GKC>/olcum --gk0 <GK0>/onsoz

``--kok ETİKET=DİZİN``: içinde ``out/src`` (proje) ve ``ws/workspaces/*/*/static``
(tek çalışma alanı) bulunan çıktı dizini.
"""
from __future__ import annotations

import argparse
import ast
import collections
import concurrent.futures
import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402

_DER_YOLU = DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py"
_spec = importlib.util.spec_from_file_location("gk_derlenebilirlik_arge", _DER_YOLU)
D = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(D)

ONSOZ_KOLLARI = ("bildirimsiz", "bildirimli")
#: GK-0 önsözünün tip adları dışında önsöz kipinde tanımlı standart tipler
#: (`stdint.h`, `stddef.h`, `stdbool.h`; ONSOZ_METNI bunları içerir).
STANDART_TIPLER = frozenset({
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int_least8_t", "int_least16_t", "int_least32_t", "int_least64_t",
    "uint_least8_t", "uint_least16_t", "uint_least32_t", "uint_least64_t",
    "int_fast8_t", "int_fast16_t", "int_fast32_t", "int_fast64_t",
    "uint_fast8_t", "uint_fast16_t", "uint_fast32_t", "uint_fast64_t",
    "intptr_t", "uintptr_t", "intmax_t", "uintmax_t",
    "size_t", "ptrdiff_t", "wchar_t", "max_align_t", "bool",
})


def onsoz_kipi_tipleri() -> frozenset[str]:
    """GK-0 önsöz kipinde tanımlı tip adları: ONSOZ_METNI'nin typedef'leri + standart başlıklar."""
    adlar: set[str] = set()
    for deyim in re.findall(r"typedef[^;]*;", D.ONSOZ_METNI):
        m = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)", deyim)
        if m:
            adlar.add(m.group(1))
            continue
        # İşlev tipi typedef'i (GK-TK: ``typedef void code(void);``): ad parametre listesinden önce.
        m = re.search(r"([A-Za-z_]\w*)\s*\([^()]*\)\s*;$", deyim)
        if m:
            adlar.add(m.group(1))
            continue
        son = re.findall(r"[A-Za-z_]\w*", deyim)
        if son:
            adlar.add(son[-1])
    return frozenset(adlar | STANDART_TIPLER)


# ---------------------------------------------------------------------------
# Girdi
# ---------------------------------------------------------------------------
def proje_bul(dizin: Path) -> tuple[Path, Path]:
    proje = dizin / "out" / "src"
    statik = sorted(dizin.glob("ws/workspaces/*/*/static"))
    if not (proje / "src").is_dir():
        raise SystemExit(f"proje yok: {proje}")
    if len(statik) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi, {len(statik)} bulundu: {dizin}")
    return proje, statik[0]


def _json(yol: Path):
    return json.loads(yol.read_text(encoding="utf-8"))


def birimleri_oku(proje: Path) -> dict[str, str]:
    return {str(p.relative_to(proje)): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((proje / "src").rglob("*.c"))}


def evren_yukle(proje: Path, statik: Path, birimler: dict[str, str]) -> B.Evren:
    islevler = _json(statik / "ghidra_functions.json")
    semboller = _json(statik / "symbols.json")
    return B.evren_kur(
        birimler,
        islevler.get("functions", []) if isinstance(islevler, dict) else islevler,
        semboller.get("symbols", []) if isinstance(semboller, dict) else semboller,
        onsoz_kipi_tipleri(),
    )


def onsozleri_uret(birimler: dict[str, str], evren: B.Evren) -> dict[str, B.BirimOnsozu]:
    return {k: B.birim_onsozu(birimler[k], evren) for k in sorted(birimler)}


def _kokler(liste: list[str]) -> list[tuple[str, Path]]:
    sonuc = []
    for k in liste:
        etiket, _, yol = k.partition("=")
        p = Path(yol).expanduser().resolve()
        if not p.is_dir():
            raise SystemExit(f"kök yok: {p}")
        sonuc.append((etiket, p))
    return sonuc


def _cikti_denetle(cikti: Path, kokler: list[tuple[str, Path]]) -> Path:
    cikti = cikti.expanduser().resolve()
    for _, p in kokler:
        if cikti == p or p in cikti.parents:
            raise SystemExit(f"çıktı dizini girdi kökünün içinde olamaz: {cikti}")
    cikti.mkdir(parents=True, exist_ok=True)
    return cikti


def _kunye(args: argparse.Namespace, kokler: list[tuple[str, Path]]) -> dict:
    import karadul
    surum = subprocess.run([D.C_DERLEYICISI, "--version"], capture_output=True, text=True,
                           check=False).stdout.splitlines()
    git = subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True,
                         text=True, check=False).stdout.strip()
    return {
        "betik": str(Path(__file__).resolve()),
        "betik_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "olcum_araci": str(_DER_YOLU),
        "olcum_araci_sha256": hashlib.sha256(_DER_YOLU.read_bytes()).hexdigest(),
        "bildirim_modulu_sha256": hashlib.sha256(Path(B.__file__).read_bytes()).hexdigest(),
        "karadul_dosyasi": karadul.__file__,
        "git_head": git,
        "clang": D.C_DERLEYICISI,
        "clang_surumu": surum[0] if surum else "?",
        "clang_hedef": surum[1] if len(surum) > 1 else "?",
        "is": getattr(args, "is_sayisi", None),
        "kokler": {e: str(p) for e, p in kokler},
        "zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Envanter (kalem 1)
# ---------------------------------------------------------------------------
def envanter(etiket: str, dizin: Path) -> dict:
    proje, statik = proje_bul(dizin)
    birimler = birimleri_oku(proje)
    evren = evren_yukle(proje, statik, birimler)
    onsozler = onsozleri_uret(birimler, evren)
    karar_sayim = collections.Counter(
        (k.kaynak or "-", k.neden or "yazilir") for k in evren.islevler.values())
    tip_eksik_ad = collections.Counter(
        a for k in evren.islevler.values() if k.neden == B.NEDEN_TIP_EKSIK for a in k.tip_eksik)
    bildirim_kaynak = collections.Counter()
    yazilmayan_neden = collections.Counter()
    yazilmayan_cagri = collections.Counter()
    veri_kul = collections.Counter()
    birim_bos = 0
    cagri_cifti = 0
    for k, o in onsozler.items():
        birim_bos += o.bos
        cagri = set(o.cagrilan_adlar)
        for b in o.bildirimler:
            bildirim_kaynak[f"{b.tur}:{b.kaynak}"] += 1
            if b.tur == "islev" and b.ad in cagri:
                cagri_cifti += 1
        for ad, neden in o.yazilmayan:
            yazilmayan_neden[neden] += 1
            if ad in cagri:
                yazilmayan_cagri[neden] += 1
        for v in o.veri_kullanimi:
            veri_kul["adres"] += v.adres
            veri_kul["dizin"] += v.dizin
            veri_kul["deger"] += v.deger
            veri_kul["simge_deger_kullanimli"] += v.deger > 0
    return {
        "etiket": etiket,
        "birim": len(birimler),
        "tanim": evren.tanim_sayisi,
        "islev_adi": len(evren.islevler),
        "ghidra_disi_ad": evren.ghidra_disi_ad,
        "veri_adi_ust_veri": len(evren.veri_adlari),
        "karar": {f"{a}|{b}": c for (a, b), c in sorted(karar_sayim.items())},
        "tip_eksik_ad_en_sik": dict(tip_eksik_ad.most_common(15)),
        "birim_bildirim": dict(sorted(bildirim_kaynak.items())),
        "birim_islev_bildirimi_cagrilan": cagri_cifti,
        "birim_yazilmayan": dict(sorted(yazilmayan_neden.items())),
        "birim_yazilmayan_cagrilan": dict(sorted(yazilmayan_cagri.items())),
        "veri_kullanimi": dict(veri_kul),
        "onsozsuz_birim": birim_bos,
    }


def komut_envanter(args: argparse.Namespace) -> int:
    kokler = _kokler(args.kok)
    cikti = _cikti_denetle(args.cikti, kokler)
    sonuc = []
    for etiket, dizin in kokler:
        t0 = time.monotonic()
        e = envanter(etiket, dizin)
        e["sure_sn"] = round(time.monotonic() - t0, 1)
        print(f"{etiket}: birim {e['birim']}, bildirim {e['birim_bildirim']}, "
              f"yazılmayan(çağrı) {e['birim_yazilmayan_cagrilan']} ({e['sure_sn']} sn)", flush=True)
        sonuc.append(e)
    (cikti / "envanter.json").write_text(json.dumps(
        {"kunye": _kunye(args, kokler), "envanter": sonuc}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# Ölçüm (kalem 5)
# ---------------------------------------------------------------------------
_HAM: dict[str, str] = {}
_HAM_KILIT = threading.Lock()
_ozgun_clang = D._clang


def _clang_kayitli(dosya, proje, ek, zaman_asimi):
    """``derlenebilirlik._clang`` sarmalayıcısı: ham tanı metnini dosya başına saklar.

    Hüküm ve sınıflama yine ``dosyayi_olc``'nindir; ham metin yalnız ek atıf
    (tipi bilinmeyen veri, önsözdeki hata) için okunur.
    """
    sonuc = _ozgun_clang(dosya, proje, ek, zaman_asimi)
    with _HAM_KILIT:
        _HAM[str(dosya)] = sonuc[1]
    return sonuc


D._clang = _clang_kayitli


def _onsoz_yolu(kok: Path, anahtar: str) -> Path:
    return kok / (hashlib.sha1(anahtar.encode("utf-8")).hexdigest()[:20] + ".h")


def _ek_atif(ham: str, dosya: Path, proje: Path, onsoz_yolu: Path | None,
             veri_adlari: set[str], metin_satirlari: list[str]) -> dict:
    """Ham tanılardan ek sayımlar (yaklaşık; sınıflama yine dosyayi_olc'nin)."""
    hatalar = D._tanilari_ayir(ham, dosya, proje)
    onsozde = 0
    tbv = 0
    for h in hatalar:
        if onsoz_yolu is not None and h["baslik"] == onsoz_yolu.name:
            onsozde += 1
            continue
        if h["yer"] != "kendi" or not veri_adlari:
            continue
        if "undefined1[]" in h["ileti"]:
            tbv += 1
            continue
        tirnak = {t[1:-1].split(" ")[-1].lstrip("*&") for t in re.findall(r"'[^']*'", h["ileti"])}
        if tirnak & veri_adlari:
            tbv += 1
            continue
        s = h["satir"]
        if 1 <= s <= len(metin_satirlari):
            belirtec = set(re.findall(r"[A-Za-z_]\w*", metin_satirlari[s - 1]))
            sinif = D._sinif(h["ileti"], h["kategori"])
            if belirtec & veri_adlari and not sinif.startswith("eksik_bildirim"):
                tbv += 1
    return {"hata_onsozde": onsozde, "hata_tipi_bilinmeyen_veri": tbv}


def koku_olc(etiket: str, dizin: Path, kol: str, cikti: Path, args: argparse.Namespace) -> dict:
    proje, statik = proje_bul(dizin)
    birimler = birimleri_oku(proje)
    kok_cikti = cikti / kol / etiket.replace("/", "__")
    kok_cikti.mkdir(parents=True, exist_ok=True)
    gk0_onsoz = cikti / "gk0_onsoz.h"
    taban_ek = [f"-D{D.TYPES_H_KORUMASI}", "-include", str(gk0_onsoz)]
    onsozler: dict[str, B.BirimOnsozu] = {}
    onsoz_dizini = kok_cikti / "onsoz"
    if kol == "bildirimli":
        evren = evren_yukle(proje, statik, birimler)
        onsozler = onsozleri_uret(birimler, evren)
        onsoz_dizini.mkdir(exist_ok=True)
        for k, o in onsozler.items():
            _onsoz_yolu(onsoz_dizini, k).write_text(o.metin, encoding="utf-8")

    def tek(anahtar: str) -> dict:
        dosya = proje / anahtar
        ek = list(taban_ek)
        o = onsozler.get(anahtar)
        oy = None
        if o is not None:
            oy = _onsoz_yolu(onsoz_dizini, anahtar)
            ek += ["-include", str(oy)]
        kayit = D.dosyayi_olc(dosya, proje, ek, args.dosya_zaman_asimi, False)
        with _HAM_KILIT:
            ham = _HAM.pop(str(dosya), "")
        if o is not None:
            veri_adlari = {v.ad for v in o.veri_kullanimi}
            kayit["onsoz"] = {
                "sha256": hashlib.sha256(o.metin.encode("utf-8")).hexdigest(),
                "bildirim": dict(collections.Counter(f"{b.tur}:{b.kaynak}" for b in o.bildirimler)),
                "yazilmayan": dict(collections.Counter(n for _, n in o.yazilmayan)),
                "yazilmayan_cagrilan": dict(collections.Counter(
                    n for a, n in o.yazilmayan if a in set(o.cagrilan_adlar))),
                "veri_deger_kullanimi": sum(v.deger for v in o.veri_kullanimi),
                "veri_dizin_kullanimi": sum(v.dizin for v in o.veri_kullanimi),
                "veri_adres_kullanimi": sum(v.adres for v in o.veri_kullanimi),
                "veri_simgesi": len(o.veri_kullanimi),
            }
            if kayit.get("durum") == "tamam":
                kayit.update(_ek_atif(ham, dosya, proje, oy, veri_adlari,
                                      birimler[anahtar].splitlines()))
        return kayit

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as havuz:
        kayitlar = list(havuz.map(tek, sorted(birimler)))
    sure = time.monotonic() - t0
    with (kok_cikti / "dosyalar.jsonl").open("w", encoding="utf-8") as fh:
        for k in kayitlar:
            fh.write(json.dumps(k, ensure_ascii=False) + "\n")
    ozet = D._ozetle(etiket, proje, len(birimler), len(birimler), 0, kayitlar, sure,
                     SimpleNamespace(dogrula_w=False))
    ozet["kol"] = kol
    ozet["sinif_tam"] = sinif_tam(kayitlar)
    if onsozler:
        ozet["onsoz_kume_sha256"] = onsoz_kume_ozeti(onsozler)
    (kok_cikti / "ozet.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def onsoz_kume_ozeti(onsozler: dict[str, B.BirimOnsozu]) -> str:
    h = hashlib.sha256()
    for k in sorted(onsozler):
        h.update(k.encode("utf-8") + b"\0" + onsozler[k].metin.encode("utf-8") + b"\0")
    return h.hexdigest()


def sinif_tam(kayitlar: list[dict]) -> dict[str, int]:
    """Kesilmemiş ``sayim`` alanından sınıf toplamları (GK-0 havuz.py ile aynı anahtar)."""
    c: collections.Counter = collections.Counter()
    for r in kayitlar:
        if r.get("durum") != "tamam":
            continue
        for a, n in r["sayim"].items():
            yer, sinif, aile, _ = ast.literal_eval(a)
            c[f"{yer}:{sinif}" + (f"[{aile}]" if aile else "")] += n
    return dict(c.most_common())


def komut_olc(args: argparse.Namespace) -> int:
    kokler = _kokler(args.kok)
    cikti = _cikti_denetle(args.cikti, kokler)
    (cikti / "gk0_onsoz.h").write_text(D.ONSOZ_METNI, encoding="utf-8")
    ozetler = []
    for etiket, dizin in kokler:
        print(f"[{datetime.datetime.now():%H:%M:%S}] {args.kol} {etiket}", flush=True)
        o = koku_olc(etiket, dizin, args.kol, cikti, args)
        print(f"    {o['olculen']} / {o['c_dosyasi_toplam']}; geçen K {o['dosya_gecen_K']}, "
              f"G {o['dosya_gecen_G']}; hata K {o['hata_toplam_K']}; {o['sure_sn']} sn", flush=True)
        ozetler.append(o)
    kunye = _kunye(args, kokler)
    kunye["kol"] = args.kol
    (cikti / f"ozet_{args.kol}_{args.ad}.json").write_text(json.dumps(
        {"kunye": kunye, "ozetler": ozetler}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_belirlenimci(args: argparse.Namespace) -> int:
    """H4: önsözler iki kez üretilir (ayrı evren kurulumu); küme özetleri karşılaştırılır."""
    kokler = _kokler(args.kok)
    cikti = _cikti_denetle(args.cikti, kokler)
    sonuc = {}
    for etiket, dizin in kokler:
        proje, statik = proje_bul(dizin)
        ozler = []
        for _ in range(2):
            birimler = birimleri_oku(proje)
            ozler.append(onsoz_kume_ozeti(onsozleri_uret(birimler, evren_yukle(proje, statik, birimler))))
        sonuc[etiket] = {"birinci": ozler[0], "ikinci": ozler[1], "esit": ozler[0] == ozler[1]}
        print(etiket, sonuc[etiket]["esit"], ozler[0][:16], flush=True)
    (cikti / "belirlenimcilik.json").write_text(json.dumps(sonuc, indent=1), encoding="utf-8")
    return 0 if all(v["esit"] for v in sonuc.values()) else 1


# ---------------------------------------------------------------------------
# Kıyas: M0, H1–H4, E1–E3 (ön kayıt §4–§6)
# ---------------------------------------------------------------------------
S8_ETIKETLERI = ("debian/cat", "debian/sort", "debian/tree", "debian/htop", "debian/sqlite3",
                 "debian/zstd", "debian/tmux", "mac/tmux")
H1_ESIK = 0.10   # tasarım §8.3 H1: tabanın ≤ %10'u


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _sinif_sayimi(kayitlar) -> collections.Counter:
    """Kesilmemiş ``sayim``'dan sınıf toplamı (GK-0 ``havuz.py`` ile aynı anahtar)."""
    return collections.Counter(sinif_tam(kayitlar))


def _kaba(c: collections.Counter) -> collections.Counter:
    k: collections.Counter = collections.Counter()
    for a, n in c.items():
        yer, _, sinif = a.partition(":")
        k[("kendi" if yer == "kendi" else "baslik") + ":" + sinif.split("[")[0].split("+")[0]] += n
    return k


def _ebi(c) -> int:
    return sum(n for a, n in c.items() if a.split(":", 1)[1].startswith("eksik_bildirim_islev"))


def _tcb(c) -> int:
    return sum(n for a, n in c.items() if a.split(":", 1)[1].startswith("tip_celiskisi_bildirim"))


def _olcu(kayitlar) -> dict:
    t = [r for r in kayitlar if r.get("durum") == "tamam"]
    c = _sinif_sayimi(kayitlar)
    return {
        "dosya": len(t), "zaman_asimi": len([r for r in kayitlar if r.get("durum") == "zaman_asimi"]),
        "gecen_K": sum(r["hata_K"] == 0 for r in t), "gecen_G": sum(r["hata_G"] == 0 for r in t),
        "hata_K": sum(r["hata_K"] for r in t), "ebi": _ebi(c), "tcb": _tcb(c),
        "islev": sum(r["islev_sayisi"] for r in t),
        "islev_dosyasi_gecen_K": sum(r["islev_sayisi"] for r in t if r["hata_K"] == 0),
        "islev_govdesi_temiz_K": sum(r["govdesi_temiz_islev_K"] for r in t),
        "ayristirma_hatasiz": sum(r["ayristirma_hatasi"] == 0 for r in t),
        "sinif": c,
    }


def kiyas(olcum: Path, gk0: Path, belirlenimcilik: Path | None) -> dict:
    h4 = (json.loads(belirlenimcilik.read_text(encoding="utf-8"))
          if belirlenimcilik and belirlenimcilik.is_file() else {})
    sonuc = []
    for d in sorted((olcum / "bildirimli").iterdir()):
        if not (d / "dosyalar.jsonl").is_file():
            continue
        ad = d.name
        etiket = ad.replace("__", "/")
        once = _jsonl(olcum / "bildirimsiz" / ad / "dosyalar.jsonl")
        sonra = _jsonl(d / "dosyalar.jsonl")
        taban = _jsonl(gk0 / ad / "dosyalar.jsonl")
        o, s, t = _olcu(once), _olcu(sonra), _olcu(taban)
        m0 = (all(o[k] == t[k] for k in ("dosya", "gecen_K", "gecen_G", "hata_K", "ebi"))
              and o["sinif"] == t["sinif"])
        gecen_once = {r["dosya"] for r in once if r.get("durum") == "tamam" and r["hata_K"] == 0}
        gecen_sonra = {r["dosya"]: r for r in sonra if r.get("durum") == "tamam" and r["hata_K"] == 0}
        e1: collections.Counter = collections.Counter()
        for r in gecen_sonra.values():
            on = r.get("onsoz") or {}
            if not on.get("veri_simgesi"):
                e1["veri_yok"] += 1
            elif on.get("veri_deger_kullanimi", 0) + on.get("veri_dizin_kullanimi", 0) == 0:
                e1["yalniz_adres"] += 1
            else:
                e1["dizin_ya_da_deger"] += 1
        bildirim: collections.Counter = collections.Counter()
        yazilmayan: collections.Counter = collections.Counter()
        yazilmayan_cagri: collections.Counter = collections.Counter()
        veri_simgesi = tbv = onsozde = 0
        for r in sonra:
            on = r.get("onsoz") or {}
            bildirim.update(on.get("bildirim", {}))
            yazilmayan.update(on.get("yazilmayan", {}))
            yazilmayan_cagri.update(on.get("yazilmayan_cagrilan", {}))
            veri_simgesi += on.get("veri_simgesi", 0)
            tbv += r.get("hata_tipi_bilinmeyen_veri", 0)
            onsozde += r.get("hata_onsozde", 0)
        ko, ks = _kaba(o["sinif"]), _kaba(s["sinif"])
        fark = {a: ks.get(a, 0) - ko.get(a, 0) for a in sorted(set(ko) | set(ks))}
        sonuc.append({
            "etiket": etiket,
            "M0": m0,
            "taban": {k: v for k, v in t.items() if k != "sinif"},
            "bildirimsiz": {k: v for k, v in o.items() if k != "sinif"},
            "bildirimli": {k: v for k, v in s.items() if k != "sinif"},
            "H1": {"ebi_taban": t["ebi"], "ebi_bildirimli": s["ebi"],
                   "oran": (s["ebi"] / t["ebi"]) if t["ebi"] else None,
                   "tuttu": bool(t["ebi"]) and s["ebi"] <= H1_ESIK * t["ebi"]},
            "H2": {"G_orani_taban": t["gecen_G"] / t["dosya"], "K_orani_bildirimli": s["gecen_K"] / s["dosya"],
                   "tuttu": s["gecen_K"] / s["dosya"] >= t["gecen_G"] / t["dosya"]},
            "H3": {"tcb_bildirimsiz": o["tcb"], "tcb_bildirimli": s["tcb"], "yeni": s["tcb"] - o["tcb"],
                   "pay": (s["tcb"] - o["tcb"]) / s["hata_K"] if s["hata_K"] else None},
            "H4": h4.get(etiket),
            "geriye_giden_dosya": len(gecen_once - set(gecen_sonra)),
            "yeni_gecen_dosya": len(set(gecen_sonra) - gecen_once),
            "E1": dict(e1),
            "E2": {"bildirim": dict(sorted(bildirim.items())), "yazilmayan": dict(sorted(yazilmayan.items())),
                   "yazilmayan_cagrilan": dict(sorted(yazilmayan_cagri.items())),
                   "tipi_bilinmeyen_veri_simgesi": veri_simgesi,
                   "tipi_bilinmeyen_veriye_atfedilen_hata": tbv, "onsozde_hata": onsozde},
            "sinif_farki_kaba": {a: v for a, v in fark.items() if v},
            "kalan_sinif_kaba": dict(ks.most_common()),
        })
    return {"ciktilar": sonuc}


def _y(n) -> str:
    return format(n, ",").replace(",", " ")


def _p(a, b) -> str:
    return "—" if not b else f"%{100.0 * a / b:.1f}".replace(".", ",")


def kiyas_md(r: dict) -> str:
    c = r["ciktilar"]
    s8 = [x for x in c if x["etiket"] in S8_ETIKETLERI]

    def topla(xs, kol, alan):
        return sum(x[kol][alan] for x in xs)

    out = ["# GK-C ölçümü — birim önsözünün etkisi (önsöz kipi)\n"]
    out.append("| Çıktı | dosya | geçer K: bildirimsiz → bildirimli | bunun: veri yok / yalnız `&AD` / "
               "dizin-değer kullanımlı | geçer G: → | işlev: dosyası geçer K → | işlev: gövdesi temiz K → | "
               "hata K → | geriye giden dosya | M0 |")
    out.append("|---|---|---|---|---|---|---|---|---|---|")

    def satir(et, xs):
        n, f = topla(xs, "bildirimli", "dosya"), topla(xs, "bildirimli", "islev")
        k0, k1 = topla(xs, "bildirimsiz", "gecen_K"), topla(xs, "bildirimli", "gecen_K")
        g0, g1 = topla(xs, "bildirimsiz", "gecen_G"), topla(xs, "bildirimli", "gecen_G")
        e1: collections.Counter = collections.Counter()
        for x in xs:
            e1.update(x["E1"])
        i0, i1 = topla(xs, "bildirimsiz", "islev_dosyasi_gecen_K"), topla(xs, "bildirimli", "islev_dosyasi_gecen_K")
        t0, t1 = topla(xs, "bildirimsiz", "islev_govdesi_temiz_K"), topla(xs, "bildirimli", "islev_govdesi_temiz_K")
        h0, h1 = topla(xs, "bildirimsiz", "hata_K"), topla(xs, "bildirimli", "hata_K")
        geri = sum(x["geriye_giden_dosya"] for x in xs)
        m0 = sum(x["M0"] for x in xs)
        out.append(f"| {et} | {_y(n)} | {_y(k0)} ({_p(k0, n)}) → **{_y(k1)} ({_p(k1, n)})** | "
                   f"{_y(e1['veri_yok'])} / {_y(e1['yalniz_adres'])} / {_y(e1['dizin_ya_da_deger'])} | "
                   f"{_y(g0)} ({_p(g0, n)}) → {_y(g1)} ({_p(g1, n)}) | {_y(i0)} → {_y(i1)} ({_p(i1, f)}) | "
                   f"{_y(t0)} → {_y(t1)} ({_p(t1, f)}) | {_y(h0)} → {_y(h1)} | {_y(geri)} | {m0} / {len(xs)} |")

    for x in c:
        satir(x["etiket"], [x])
    if s8:
        satir("**S8 toplam**", s8)
    out.append("\n## Hipotezler\n")
    out.append("| Çıktı | H1: `ebi` taban → bildirimli (oran; eşik ≤ %10) | H2: K oranı bildirimli ↔ §1.3 G oranı | "
               "H3: yeni `tip_celiskisi_bildirim` (pay) | önsözde hata | H4 |")
    out.append("|---|---|---|---|---|---|")
    for x in c:
        h1, h2, h3, h4 = x["H1"], x["H2"], x["H3"], x["H4"]
        out.append(f"| {x['etiket']} | {_y(h1['ebi_taban'])} → {_y(h1['ebi_bildirimli'])} "
                   f"({_p(h1['ebi_bildirimli'], h1['ebi_taban'])}; {'tuttu' if h1['tuttu'] else 'tutmadı'}) | "
                   f"{_p(h2['K_orani_bildirimli'], 1)} ↔ {_p(h2['G_orani_taban'], 1)} "
                   f"({'tuttu' if h2['tuttu'] else 'tutmadı'}) | "
                   f"{_y(h3['yeni'])} ({_p(h3['yeni'], x['bildirimli']['hata_K'])}) | {_y(x['E2']['onsozde_hata'])} | "
                   f"{'ölçülmedi' if not h4 else ('eşit' if h4['esit'] else 'FARKLI')} |")
    out.append("\n## Bildirimler (birim × ad)\n")
    out.append("| Çıktı | işlev: tanımdan | işlev: Ghidra imzası | veri: Ghidra veri adı | veri: üst veri | "
               "yazılmayan çağrı: imza bilinmiyor / tip eksik / çelişki / nitelikli / p-code / kaynak yok | "
               "tipi bilinmeyen veri simgesi | ona atfedilen hata (yaklaşık) |")
    out.append("|---|---|---|---|---|---|---|---|")
    for x in c:
        b, y = x["E2"]["bildirim"], x["E2"]["yazilmayan_cagrilan"]
        out.append(f"| {x['etiket']} | {_y(b.get('islev:tanimdan', 0))} | {_y(b.get('islev:ghidra_imzasi', 0))} | "
                   f"{_y(b.get('veri:ghidra_veri_adi', 0))} | {_y(b.get('veri:ust_veri', 0))} | "
                   f"{_y(y.get('imza_bilinmiyor', 0))} / {_y(y.get('tip_eksik', 0))} / {_y(y.get('celiski', 0))} / "
                   f"{_y(y.get('nitelikli_ad', 0))} / {_y(y.get('pcode_isleci', 0))} / {_y(y.get('kaynak_yok', 0))} | "
                   f"{_y(x['E2']['tipi_bilinmeyen_veri_simgesi'])} | "
                   f"{_y(x['E2']['tipi_bilinmeyen_veriye_atfedilen_hata'])} |")
    for ad, xs in (("S8 havuzu", s8), ("mac/Ollama", [x for x in c if x["etiket"] == "mac/Ollama"])):
        if not xs:
            continue
        fark: collections.Counter = collections.Counter()
        kalan: collections.Counter = collections.Counter()
        for x in xs:
            fark.update(x["sinif_farki_kaba"])
            kalan.update(x["kalan_sinif_kaba"])
        toplam = sum(kalan.values())
        out.append(f"\n## Sınıf farkı ve kalan sınıflar — {ad} (bildirimli; hata {_y(toplam)})\n")
        out.append("| Sınıf (yer:sınıf) | fark (bildirimli − bildirimsiz) | kalan | kalan pay |")
        out.append("|---|---|---|---|")
        for a in sorted(set(fark) | set(kalan), key=lambda a: (-kalan.get(a, 0), a))[:16]:
            out.append(f"| `{a}` | {fark.get(a, 0):+d} | {_y(kalan.get(a, 0))} | {_p(kalan.get(a, 0), toplam)} |")
    return "\n".join(out) + "\n"


def komut_kiyas(args: argparse.Namespace) -> int:
    olcum = args.olcum.expanduser().resolve()
    r = kiyas(olcum, args.gk0.expanduser().resolve(),
              args.belirlenimcilik.expanduser().resolve() if args.belirlenimcilik else None)
    hedef = args.cikti.expanduser().resolve()
    hedef.mkdir(parents=True, exist_ok=True)
    (hedef / "gkc_kiyas.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (hedef / "gkc_kiyas.md").write_text(kiyas_md(r), encoding="utf-8")
    print(f"kıyas: {hedef / 'gkc_kiyas.md'}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("envanter", "olc", "belirlenimci"):
        p = alt.add_parser(ad)
        p.add_argument("--kok", action="append", required=True, metavar="ETİKET=DİZİN")
        p.add_argument("--cikti", required=True, type=Path)
        if ad == "olc":
            p.add_argument("--kol", choices=ONSOZ_KOLLARI, required=True)
            p.add_argument("--is", dest="is_sayisi", type=int, default=D.ONTANIM_IS)
            p.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
            p.add_argument("--ad", default="olcum")
    k = alt.add_parser("kiyas")
    k.add_argument("--olcum", required=True, type=Path, help="olc komutunun --cikti dizini")
    k.add_argument("--gk0", required=True, type=Path, help="GK-0'ın önsöz koşusu (<GK0>/onsoz)")
    k.add_argument("--belirlenimcilik", type=Path, help="belirlenimci komutunun JSON'u")
    k.add_argument("--cikti", required=True, type=Path, help="özet dizini")
    args = ap.parse_args()
    if getattr(args, "is_sayisi", 1) > 4:
        raise SystemExit("eşzamanlı clang en çok 4 (ORTAK_D1 §8)")
    return {"envanter": komut_envanter, "olc": komut_olc, "belirlenimci": komut_belirlenimci,
            "kiyas": komut_kiyas}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
