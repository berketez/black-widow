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
    args = ap.parse_args()
    if getattr(args, "is_sayisi", 1) > 4:
        raise SystemExit("eşzamanlı clang en çok 4 (ORTAK_D1 §8)")
    return {"envanter": komut_envanter, "olc": komut_olc, "belirlenimci": komut_belirlenimci}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
