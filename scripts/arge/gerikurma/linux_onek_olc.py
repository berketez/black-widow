#!/usr/bin/env python
"""GK-EÖ1 ölçümü: Linux (ELF) çıktısında `_` önekli içe aktarılan veri adının yazımı (`_stderr` → `stderr`).

Girdi kökleri SALT OKUNUR; her şey ``--cikti`` / ``--hedef`` altına yazılır. Hiçbir ikili çalıştırılmaz,
Ghidra açılmaz (A-46: yalnız metin ve ikilinin simge tablosu okunur, proje kurucusu yeniden oynatılır).

Alt komutlar (worktree kökünden; ``PYTHONPATH=.`` şart)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/arge/gerikurma/linux_onek_olc.py \
        say --girdi <S8 kökü>/debian/zstd/zstd --cikti <json>
    ... oynat --girdi <S8 kökü>/<anahtar> --hedef <kök>/<kol>/<anahtar> --calisma <kök>/_oynat --kip kapali|c_adi
    ... kiyas --once <proje> --sonra <proje> --cikti <json>          (``macho_onek_olc.kiyas``)
    ... k1 --girdi <kök>/<kol> --cikti <k1 kökü> --etiket debian/cat    (``macho_onek_olc.k1``)
    ... k2 --kok <kök>/<kol> --k1-kok <k1 kökü> --aday-kok <kök> --ornek <json> --cikti <json> --etiket debian/cat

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
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)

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


def k2(kok: Path, k1_kok: Path, aday_kok: Path, ornek: Path, cikti: Path, n: int, etiket: str,
       degisen: Path | None) -> dict:
    """K2 (``macho_onek_olc.k2``'nin ELF karşılığı; ``k2_aday_olc``'un ``Cikti`` / derleme / ``urun_cifti``
    yolu, araç değiştirilmeden, kökler bu koşuya yönlendirilerek).

    ``ornek`` yoksa K1 ``geçmedi`` havuzundan, yalnız dönüşümün değiştirdiği dosyalardan (``degisen``:
    ``kiyas``'ın ``ayrinti_*.json``'ı) tohumlu örneklem çekilip yazılır; varsa AYNI çiftler kullanılır.
    Hiçbir nesne çalıştırılmaz: işlevler P-code yorumlayıcısında yürür (A-46); K2 damga yazmaz (A-47).
    """
    import os
    import random

    K2 = M._betik("k2_aday_olc")
    K2.S8, K2.A_KUMESI, K2.ADAY_KOKU = kok, k1_kok, aday_kok
    K2.kurallari_ayarla("acik")
    CK, ON = K2._betik("cift_kumesi"), K2._betik("onsoz_olc")
    O, kk = K2.O, K2.kk
    c = K2.Cikti(etiket)
    adrese = {k["adres"]: k for k in c.kayitlar}
    if ornek.is_file():
        secim = json.loads(ornek.read_text(encoding="utf-8"))
        secilen = [adrese[s["adres"]] for s in secim if s["adres"] in adrese]
    else:
        dosyalar = set(json.loads(degisen.read_text(encoding="utf-8"))["degisen"]) if degisen else None
        havuz = sorted((k for k in c.kayitlar if K2.gecmedi(k)
                        and (dosyalar is None or any(d.endswith(k["dosya"]) or k["dosya"].endswith(d)
                                                     for d in dosyalar))),
                       key=lambda k: (k["dosya"], k["islev"], k["adres"]))
        secilen = random.Random(K2.ORNEK_TOHUM).sample(havuz, min(n, len(havuz)))
        ornek.write_text(json.dumps([{"dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"]}
                                     for k in secilen], ensure_ascii=False, indent=1), encoding="utf-8")
    uclu = "arm64-apple-macos" if c.ozgun.bicim == "macho" else "aarch64-unknown-linux-gnu"
    (aday_kok / "tmp").mkdir(parents=True, exist_ok=True)
    derleme: dict[str, bool] = {}
    for k in secilen:
        if k["dosya"] in derleme:
            continue
        ek = [f"--target={uclu}", *K2.K2_PROFILI[1:], *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
              f"-I{c.proje / 'include'}", f"-D{ON.D.TYPES_H_KORUMASI}",
              "-include", str(c.a_kok / "gk0_onsoz.h"),
              "-include", str(c.a_kok / "onsoz" / f"{K2.birim_adi(k['dosya'])}.h"), DIL_BAYRAGI]
        tamam, _hata, _sure = CK.derle(aday_kok, c.proje, CK.CLANG, K2.K2_PROFILI[0], [], k["dosya"],
                                       c.k2_nesnesi(k), tuple(ek))
        derleme[k["dosya"]] = tamam
    oyk = O.Oykunucu()
    nesneler: dict[str, Any] = {}
    kayitlar = []
    for k in secilen:
        yol = c.k2_nesnesi(k)
        if str(yol) not in nesneler:
            nesneler[str(yol)] = kk.Nesne.oku(yol) if yol.is_file() else None
        nes = nesneler[str(yol)]
        if nes is None:
            h, coz = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok"), None
        else:
            h, coz = O.urun_cifti(oyk, nes, c.onek + k["islev"], c.goruntu, c.ad_adresi, c.onek,
                                  int(k["adres"], 16), k["boyut"])
        kayitlar.append({"cikti": etiket, "dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"],
                         **h.sozluk(), "cozum": dict(coz.cozum) if coz else {}})
    ozet = {"etiket": etiket, "cift": len(kayitlar), "derlenen_birim": sum(derleme.values()), "birim": len(derleme),
            "hukum": dict(collections.Counter(k["hukum"] for k in kayitlar)),
            "cozum_toplam": dict(sum((collections.Counter(k["cozum"]) for k in kayitlar), collections.Counter())),
            "uptime": os.getloadavg()}
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps({**ozet, "kayitlar": kayitlar}, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def k2p(kok: Path, k1_kok: Path, k4p_kok: Path, aday_kok: Path, ornek: Path, cikti: Path, n: int, etiket: str,
        degisen: Path, k4p_gecen: list[Path]) -> dict:
    """K2, ürünün K4P önsözüyle (K1'in GK-C önsözü dönüşen dosyaların hiçbirini derlemiyor: havuz boş).

    Örneklem: dönüşümün değiştirdiği ve K4P'de İKİ kolda da geçen dosyaların işlevlerinden tohumlu ``n``;
    ``ornek`` varsa AYNI çiftler. Aday: birim K2 profiliyle, o kolun K4P önsözüyle (``-include types.h
    -include <önsöz>``; ``urun_onsoz_olc.koku_olc``'un aynı dosyaları) ``-c`` derlenir. Kayıt (adres, boyut)
    ve ad haritası ``k2_aday_olc.Cikti``'dan (A kümesi kökü = K1 çıktısı; yalnız işlev kayıtları okunur).
    Hiçbir nesne çalıştırılmaz (A-46); K2 damga yazmaz (A-47).
    """
    import hashlib
    import os
    import random

    K2 = M._betik("k2_aday_olc")
    K2.S8, K2.A_KUMESI, K2.ADAY_KOKU = kok, k1_kok, aday_kok
    K2.kurallari_ayarla("acik")
    CK = K2._betik("cift_kumesi")
    O, kk = K2.O, K2.kk
    c = K2.Cikti(etiket)
    et = etiket.replace("/", "__")
    if ornek.is_file():
        secim = json.loads(ornek.read_text(encoding="utf-8"))
    else:
        dosyalar = set(json.loads(degisen.read_text(encoding="utf-8"))["degisen"])
        for g in k4p_gecen:
            kayit = [json.loads(x) for x in (g / "K4P" / et / "dosyalar.jsonl").read_text(encoding="utf-8").splitlines() if x]
            dosyalar &= {k["dosya"] for k in kayit if k.get("durum") == "tamam" and k.get("hata_K") == 0}
        havuz = sorted((k for k in c.kayitlar if k["dosya"] in dosyalar), key=lambda k: (k["dosya"], k["islev"], k["adres"]))
        secim = [{"dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"]}
                 for k in random.Random(K2.ORNEK_TOHUM).sample(havuz, min(n, len(havuz)))]
        ornek.write_text(json.dumps(secim, ensure_ascii=False, indent=1), encoding="utf-8")
    adrese = {k["adres"]: k for k in c.kayitlar}
    secilen = [adrese[s["adres"]] for s in secim]
    uclu = "arm64-apple-macos" if c.ozgun.bicim == "macho" else "aarch64-unknown-linux-gnu"
    (aday_kok / "tmp").mkdir(parents=True, exist_ok=True)
    derleme: dict[str, bool] = {}
    for k in secilen:
        if k["dosya"] in derleme:
            continue
        onsoz = k4p_kok / "K4P" / et / "onsoz" / (hashlib.sha1(k["dosya"].encode("utf-8")).hexdigest()[:20] + ".h")
        ek = [f"--target={uclu}", *K2.K2_PROFILI[1:], *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
              f"-I{c.proje / 'include'}", "-include", str(c.proje / "include" / "types.h"),
              "-include", str(onsoz), DIL_BAYRAGI]
        tamam, _hata, _sure = CK.derle(aday_kok, c.proje, CK.CLANG, K2.K2_PROFILI[0], [], k["dosya"],
                                       c.k2_nesnesi(k), tuple(ek))
        derleme[k["dosya"]] = tamam
    oyk = O.Oykunucu()
    kayitlar = []
    for k in secilen:
        yol = c.k2_nesnesi(k)
        nes = kk.Nesne.oku(yol) if yol.is_file() else None
        if nes is None:
            h, coz = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok"), None
        else:
            h, coz = O.urun_cifti(oyk, nes, c.onek + k["islev"], c.goruntu, c.ad_adresi, c.onek,
                                  int(k["adres"], 16), k["boyut"])
        kayitlar.append({"cikti": etiket, "dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"],
                         **h.sozluk(), "cozum": dict(coz.cozum) if coz else {}})
    ozet = {"etiket": etiket, "cift": len(kayitlar), "derlenen_birim": sum(derleme.values()), "birim": len(derleme),
            "hukum": dict(collections.Counter(k["hukum"] for k in kayitlar)),
            "cozum_toplam": dict(sum((collections.Counter(k["cozum"]) for k in kayitlar), collections.Counter())),
            "uptime": os.getloadavg()}
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps({**ozet, "kayitlar": kayitlar}, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def derle_kiyas(once: Path, sonra: Path, kol: str, cikti: Path) -> dict:
    """``urun_onsoz_olc olc`` çıktıları (``<kök>/<kol>/<etiket>/dosyalar.jsonl``) dosya dosya: geçen
    (``durum == tamam`` ve ``hata_K == 0``; ``derlenebilirlik`` ile aynı tanım), düşen, kazanılan, ilk hata sınıfı."""
    def oku(kok: Path) -> dict[str, dict[str, dict]]:
        r: dict[str, dict[str, dict]] = {}
        for d in sorted((kok / kol).iterdir()):
            if (d / "dosyalar.jsonl").is_file():
                r[d.name] = {k["dosya"]: k for k in (json.loads(x) for x in
                             (d / "dosyalar.jsonl").read_text(encoding="utf-8").splitlines() if x)}
        return r

    def gecti(k: dict | None) -> bool:
        return bool(k) and k.get("durum") == "tamam" and k.get("hata_K") == 0

    def ilk(k: dict | None) -> str:
        h = (k or {}).get("hatalar") or []
        return h[0].get("sinif", "?") if h else "-"

    a, b = oku(once), oku(sonra)
    sonuc: dict[str, Any] = {"kol": kol, "etiket": {}}
    top: collections.Counter = collections.Counter()
    for e in sorted(a.keys() | b.keys()):
        fa, fb = a.get(e, {}), b.get(e, {})
        ga = {d for d in fa if gecti(fa[d])}
        gb = {d for d in fb if gecti(fb[d])}
        hata_degisen = [d for d in fa.keys() & fb.keys() if fa[d].get("hata_K") != fb[d].get("hata_K")]
        ilk_gecis = collections.Counter(f"{ilk(fa[d])} → {ilk(fb[d])}" for d in hata_degisen
                                        if ilk(fa[d]) != ilk(fb[d]))
        r = {"gecen_once": len(ga), "gecen_sonra": len(gb), "dusen": len(ga - gb), "kazanilan": len(gb - ga),
             "hata_K_once": sum(k.get("hata_K", 0) for k in fa.values()),
             "hata_K_sonra": sum(k.get("hata_K", 0) for k in fb.values()),
             "hata_sayisi_degisen_dosya": len(hata_degisen), "ilk_hata_gecisi": dict(ilk_gecis),
             "dusen_ilk_hata": dict(collections.Counter(ilk(fb[d]) for d in ga - gb)),
             "kazanilan_onceki_ilk_hata": dict(collections.Counter(ilk(fa.get(d)) for d in gb - ga))}
        sonuc["etiket"][e] = r
        for k in ("gecen_once", "gecen_sonra", "dusen", "kazanilan", "hata_K_once", "hata_K_sonra",
                  "hata_sayisi_degisen_dosya"):
            top[k] += r[k]
    sonuc["toplam"] = dict(top)
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return sonuc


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
    j = alt.add_parser("k1")
    j.add_argument("--girdi", type=Path, required=True, help="S8 biçimli kök (yeniden oynatma kolu)")
    j.add_argument("--cikti", type=Path, required=True)
    j.add_argument("--etiket", required=True)
    j.add_argument("--is-sayisi", type=int, default=3)
    m = alt.add_parser("k2")
    m.add_argument("--kok", type=Path, required=True)
    m.add_argument("--k1-kok", type=Path, required=True)
    m.add_argument("--aday-kok", type=Path, required=True)
    m.add_argument("--ornek", type=Path, required=True)
    m.add_argument("--cikti", type=Path, required=True)
    m.add_argument("--etiket", required=True)
    m.add_argument("--degisen", type=Path, default=None)
    m.add_argument("--n", type=int, default=20)
    q = alt.add_parser("k2p")
    q.add_argument("--kok", type=Path, required=True)
    q.add_argument("--k1-kok", type=Path, required=True)
    q.add_argument("--k4p-kok", type=Path, required=True, help="bu kolun urun_onsoz_olc çıktısı (K4P/<etiket>/onsoz)")
    q.add_argument("--k4p-gecen", type=Path, action="append", required=True, help="iki kolun K4P kökleri")
    q.add_argument("--aday-kok", type=Path, required=True)
    q.add_argument("--ornek", type=Path, required=True)
    q.add_argument("--cikti", type=Path, required=True)
    q.add_argument("--etiket", required=True)
    q.add_argument("--degisen", type=Path, required=True)
    q.add_argument("--n", type=int, default=20)
    dk = alt.add_parser("derle-kiyas")
    dk.add_argument("--once", type=Path, required=True)
    dk.add_argument("--sonra", type=Path, required=True)
    dk.add_argument("--kol", required=True)
    dk.add_argument("--cikti", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.komut == "derle-kiyas":
        r = derle_kiyas(a.once.expanduser().resolve(), a.sonra.expanduser().resolve(), a.kol,
                        a.cikti.expanduser().resolve())
        print(json.dumps({"toplam": r["toplam"], **{e: {k: v for k, v in x.items() if k in (
            "gecen_once", "gecen_sonra", "dusen", "kazanilan")} for e, x in r["etiket"].items()}}, ensure_ascii=False))
        return 0
    if a.komut == "k2p":
        r = k2p(a.kok.expanduser().resolve(), a.k1_kok.expanduser().resolve(), a.k4p_kok.expanduser().resolve(),
                a.aday_kok.expanduser().resolve(), a.ornek.expanduser().resolve(), a.cikti.expanduser().resolve(),
                a.n, a.etiket, a.degisen.expanduser().resolve(), [g.expanduser().resolve() for g in a.k4p_gecen])
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
    if a.komut == "k1":
        r = M.k1(a.girdi.expanduser().resolve(), a.cikti.expanduser().resolve(), a.etiket, a.is_sayisi)
        print(json.dumps({k: v for k, v in r.items() if not isinstance(v, (list, dict)) or k == "cozum_yolu"},
                         ensure_ascii=False, indent=1))
        return 0
    if a.komut == "k2":
        r = k2(a.kok.expanduser().resolve(), a.k1_kok.expanduser().resolve(), a.aday_kok.expanduser().resolve(),
               a.ornek.expanduser().resolve(), a.cikti.expanduser().resolve(), a.n, a.etiket,
               a.degisen.expanduser().resolve() if a.degisen else None)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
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
