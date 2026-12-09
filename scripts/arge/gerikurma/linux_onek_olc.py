#!/usr/bin/env python
"""GK-EÖ1 ölçümü: Linux (ELF) çıktısında `_` önekli içe aktarılan veri adının yazımı (`_stderr` → `stderr`).

Girdi kökleri SALT OKUNUR; her şey ``--cikti`` / ``--hedef`` altına yazılır. Hiçbir ikili çalıştırılmaz,
Ghidra açılmaz (A-46: yalnız metin ve ikilinin simge tablosu okunur, proje kurucusu yeniden oynatılır).

Alt komutlar (worktree kökünden; ``PYTHONPATH=.`` şart)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/arge/gerikurma/linux_onek_olc.py \
        say --girdi <S8 kökü>/debian/zstd/zstd --cikti <json>
    ... oynat --girdi <S8 kökü>/<anahtar> --hedef <kök>/<kol>/<anahtar> --calisma <kök>/_oynat --kip kapali|c_adi
    ... kiyas --once <proje> --sonra <proje> --cikti <json>          (``macho_onek_olc.kiyas``)

- ``say``: çıktıdaki (``out/src``) ``_`` önekli kod belirteçlerinin sınıfları. Gerçek ad ikilinin kendi
  simge tablolarından (``.dynsym`` + ``.symtab``; ``goruntu.elf_simge_adlari``) ve içe aktarım tablosundan
  (``static/symbols.json`` ``U``) okunur: ``_X`` ve ``X`` içe aktarılan veri (tanımsız + ``STT_OBJECT``) /
  içe aktarılan işlev / ``_X`` ikilide simge / Ghidra'nın yerel veri adı (``_DAT_…``) / diğer. Ayrıca
  kurucunun planı (``c_project_builder.plan_elf_data_renames``) ve planın veri kümesinin ikilinin simge
  tablosuyla uyuşması.
- ``oynat``: ``macho_onek_olc.oynat``'ın aynısı, ``binary_reconstruction.elf_ice_veri_adi`` kipiyle
  (alan ``config.py``'de yoksa da nesneye yazılır; kurucu onu ``getattr`` ile okur).

Depo herkese açık: ad düzeyindeki ayrıntı yalnız koşu kökünde (``ayrinti_*.json``); özet JSON'larına
yalnız sayı ve standart C kitaplığı veri adlarından örnek girer.
"""

from __future__ import annotations

import argparse
import collections
import json
import struct
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import macho_onek_olc as M  # noqa: E402

from karadul.reconstruction import c_project_builder as CPB  # noqa: E402
from karadul.reconstruction.gerikurma import goruntu as G  # noqa: E402

#: Özete örnek olarak yazılabilen adlar (standart C kitaplığı verisi; üçüncü taraf adı değil).
ORNEK_VERI_ADLARI = ("stderr", "stdout", "stdin", "optind", "optarg", "environ")
STT_FUNC = 2
STT_GNU_IFUNC = 10


def elf_simgeleri(ikili: Path) -> dict[str, Any]:
    """İkilinin simge tabloları: içe aktarılan veri / işlev adları ve bütün simge adları (saf okuma)."""
    v = ikili.read_bytes()
    if v[:4] != b"\x7fELF" or v[4] != 2 or v[5] != 1:
        raise SystemExit(f"64 bit küçük sonlu ELF beklenirdi: {ikili}")
    shoff, = struct.unpack_from("<Q", v, 0x28)
    shentsize, shnum, _ = struct.unpack_from("<HHH", v, 0x3A)
    bas = [struct.unpack_from("<IIQQQQIIQQ", v, shoff + i * shentsize) for i in range(shnum)]
    veri, hepsi = G.elf_simge_adlari(v, bas)
    islev: set[str] = set()
    for h in bas:
        if h[1] not in (2, 11) or h[6] >= len(bas):
            continue
        dizgi = bas[h[6]][4]
        for j in range(h[5] // 24):
            ad, bilgi, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", v, h[4] + 24 * j)
            son = v.find(b"\0", dizgi + ad)
            adi = v[dizgi + ad:son].decode("utf-8", "replace")
            if adi and shndx == 0 and bilgi & 0xF in (STT_FUNC, STT_GNU_IFUNC):
                islev.add(adi)
    return {"ice_veri": frozenset(veri), "ice_islev": frozenset(islev), "hepsi": frozenset(hepsi)}


def ham_ikili(girdi: Path) -> Path:
    hamlar = sorted(girdi.glob("ws/workspaces/*/*/raw"))
    if len(hamlar) != 1:
        raise SystemExit(f"tek raw dizini beklenirdi: {girdi}")
    dosyalar = [p for p in hamlar[0].iterdir() if p.is_file() and p.name != "target_info.json"]
    if len(dosyalar) != 1:
        raise SystemExit(f"tek ikili beklenirdi: {hamlar[0]}")
    return dosyalar[0]


def _proje_metinleri(proje: Path) -> dict[str, str]:
    return {str(p.relative_to(proje)): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted(proje.rglob("*")) if p.suffix in (".c", ".h") and p.is_file()}


def sinif(ad: str, s: dict[str, Any], ice: frozenset[str], ghidra_islev: frozenset[str]) -> str:
    """``_`` önekli bir kod belirtecinin sınıfı (ilk tutan)."""
    x = ad[1:]
    if ad in s["hepsi"] or ad in ice:
        return "onekli_ad_ikilide_simge"            # `_X` ikilinin kendi simgesi (yerel / içe aktarılan)
    if ad in ghidra_islev:
        return "ghidra_islev_adi"
    if x in s["ice_veri"]:
        return "ice_veri"                          # `_` + içe aktarılan veri (bu paketin sınıfı)
    if x in s["ice_islev"]:
        return "ice_islev"                         # `_` + içe aktarılan işlev
    if x in ice:
        return "ice_diger"                         # tabloda, türü veri / işlev değil
    if x in s["hepsi"]:
        return "yerel_simge"                       # `_` + ikilinin tanımlı simgesi
    if x.startswith(("DAT_", "PTR_", "UNK_", "s_", "u_")):
        return "ghidra_yerel_veri"                 # Ghidra'nın erişim genişliği öneki, yerel adda
    return "diger"


def say(girdi: Path, cikti: Path) -> dict:
    statik = M.statik_bul(girdi)
    proje = girdi / "out" / "src"
    s = elf_simgeleri(ham_ikili(girdi))
    ice = M.ithal_simgeleri(statik)
    fonk = M._json(statik / "ghidra_functions.json")
    kayit = fonk.get("functions") if isinstance(fonk, dict) else fonk
    ghidra_islev = frozenset(str(r.get("name")) for r in kayit if isinstance(r, dict) and r.get("name"))
    metinler = _proje_metinleri(proje)
    gecis: collections.Counter = collections.Counter()
    adlar: dict[str, set[str]] = collections.defaultdict(set)
    dosya: dict[str, set[str]] = collections.defaultdict(set)
    ayni_birimde_x: collections.Counter = collections.Counter()
    cagri: collections.Counter = collections.Counter()
    yer: collections.Counter = collections.Counter()
    ad_gecis: collections.Counter = collections.Counter()
    for yol, metin in metinler.items():
        belirtec = CPB.code_identifiers(metin)
        kumesi = {n for n, _a, _b in belirtec}
        cagrilar = {n for n, _p, c, u in M.belirtecler(metin) if c and not u}
        for ad, _a, _b in belirtec:
            if not ad.startswith("_") or len(ad) < 2:
                continue
            k = sinif(ad, s, ice, ghidra_islev)
            gecis[k] += 1
            adlar[k].add(ad)
            dosya[k].add(yol)
            if k == "ice_veri":
                ad_gecis[ad] += 1
                yer["baslik" if yol.endswith(".h") else ("taslak" if "import_thunks" in yol else "birim")] += 1
                if ad[1:] in kumesi:
                    ayni_birimde_x[ad] += 1
                if ad in cagrilar:
                    cagri[ad] += 1
    ice_kumesi = frozenset(ice)
    gmo1 = sum(1 for yol, metin in metinler.items() if yol.endswith(".c")
               for ad, _a, _b in CPB.code_identifiers(metin) if ad.startswith("_") and ad[1:] in ice_kumesi)
    if hasattr(CPB, "plan_elf_data_renames"):     # kural yokken (taban kodu) yalnız sayım
        plan_veri = CPB.elf_import_data_names(ice, ghidra_islev)
        veri = M._json(statik / "ghidra_data.json").get("kayitlar") or []
        program = ghidra_islev | frozenset(str(r[k]) for r in veri for k in ("ad", "ghidra_adi")
                                           if isinstance(r.get(k), str))
        plan = CPB.plan_elf_data_renames(
            {k: v for k, v in metinler.items() if k.endswith(".c")}, ice, plan_veri, CPB.FORMAT_ELF,
            frozenset(), program)
    else:
        plan_veri, plan = frozenset(), CPB.ImportRenamePlan()
    sonuc = {
        "girdi": str(girdi), "dosya": len(metinler),
        "simge_tablosu": {"ice_veri": len(s["ice_veri"]), "ice_islev": len(s["ice_islev"]),
                          "hepsi": len(s["hepsi"]), "U_tablosu": len(ice)},
        "sinif_gecis": dict(sorted(gecis.items())),
        "sinif_ad": {k: len(v) for k, v in sorted(adlar.items())},
        "sinif_dosya": {k: len(v) for k, v in sorted(dosya.items())},
        "gkmo1_sayimi_c": gmo1,     # GK-MÖ1 hüküm 6'nın sayısı: `.c`'lerde `_` + U tablosundaki ad
        "ice_veri_yer": dict(sorted(yer.items())),
        "ice_veri_cagri_gecis": sum(cagri.values()),
        "ice_veri_ayni_birimde_X_olan_ad_gecis": sum(ayni_birimde_x.values()),
        "ice_veri_ornek": {a: ad_gecis[a] for a in sorted(ad_gecis) if a[1:] in ORNEK_VERI_ADLARI},
        "plan_veri_kumesi": len(plan_veri),
        "plan_veri_simge_tablosuyla_esit": plan_veri == (s["ice_veri"] & ice),
        "plan_veri_fark": {"yalniz_plan": len(plan_veri - s["ice_veri"]),
                           "yalniz_simge": len((s["ice_veri"] & ice) - plan_veri)},
        "plan_ad": len(plan.renames), "plan_cakisma": dict(collections.Counter(plan.conflicts.values())),
    }
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    cikti.with_name("ayrinti_" + cikti.name).write_text(json.dumps(
        {k: sorted(v) for k, v in adlar.items()} | {"ad_gecis": dict(ad_gecis),
                                                    "plan_fark_yalniz_plan": sorted(plan_veri - s["ice_veri"]),
                                                    "plan_fark_yalniz_simge": sorted((s["ice_veri"] & ice) - plan_veri)},
        ensure_ascii=False, indent=1), encoding="utf-8")
    return sonuc


def oynat(girdi: Path, hedef: Path, calisma: Path, kip: str) -> dict:
    """``macho_onek_olc.oynat`` + ``binary_reconstruction.elf_ice_veri_adi`` kipi (Config nesnesine)."""
    from karadul.config import Config

    asil = Config

    def kipli() -> Any:
        c = asil()
        setattr(c.binary_reconstruction, CPB.ELF_DATA_NAME_SETTING, kip)
        return c

    import karadul.config as kc
    kc.Config = kipli  # type: ignore[assignment]
    try:
        kayit = M.oynat(girdi, hedef, calisma)
    finally:
        kc.Config = asil  # type: ignore[assignment]
    kayit["kip"] = kip
    (hedef / "oynat.json").write_text(json.dumps(kayit, ensure_ascii=False, indent=1), encoding="utf-8")
    return kayit


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--girdi", type=Path, required=True)
    s.add_argument("--cikti", type=Path, required=True)
    o = alt.add_parser("oynat")
    o.add_argument("--girdi", type=Path, required=True)
    o.add_argument("--hedef", type=Path, required=True)
    o.add_argument("--calisma", type=Path, required=True)
    o.add_argument("--kip", choices=("kapali", "c_adi"), required=True)
    k = alt.add_parser("kiyas")
    k.add_argument("--once", type=Path, required=True)
    k.add_argument("--sonra", type=Path, required=True)
    k.add_argument("--cikti", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.komut == "say":
        r = say(a.girdi.expanduser().resolve(), a.cikti.expanduser().resolve())
    elif a.komut == "oynat":
        r = oynat(a.girdi.expanduser().resolve(), a.hedef.expanduser().resolve(),
                  a.calisma.expanduser().resolve(), a.kip)
    else:
        r = M.kiyas(a.once.expanduser().resolve(), a.sonra.expanduser().resolve(), a.cikti.expanduser().resolve())
    print(json.dumps(r, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
