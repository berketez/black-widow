#!/usr/bin/env python
"""GK-MÖ1 ölçümü: Mach-O çıktısında içe aktarılan adın yazımı (`_free` → `free`).

Girdi kökleri SALT OKUNUR; her şey ``--kok`` altına yazılır. Hiçbir ikili çalıştırılmaz,
Ghidra açılmaz (A-46: yalnız metin okuma ve proje kurucusunun yeniden oynatması).

Alt komutlar (worktree kökünden; ``PYTHONPATH=.`` şart)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/arge/gerikurma/macho_onek_olc.py \
        say --girdi <S8 kökü>/mac/tmux --cikti <json>
    ... oynat --girdi <S8 kökü>/<anahtar> --hedef <kök>/<kol>/<anahtar> --calisma <kök>/_oynat
    ... kiyas --once <proje> --sonra <proje> --girdi <S8 kökü>/<anahtar> --cikti <json>

- ``say``: çıktıdaki (``out/src``) ``_`` önekli adlar: içe aktarım tablosunda (``static/symbols.json``
  ``U`` türü) olanlar, programın kendi işlevleri, tip / anahtar sözcük, belirsiz; çakışmalar
  (``X`` projede başka bir şeyin adı; aynı birimde hem ``_X`` hem ``X``); önekli adın geçtiği
  yerler (taslak birimleri, öbür birimler, başlıklar, ad haritası, ``function_index.json``).
- ``oynat``: ``CProjectBuilder``'ı çalışma alanının ``reconstructed/annotated`` (yoksa
  ``commented``) girdisiyle Ghidra'sız yeniden kurar; çıktıyı S8 biçimli köke yazar
  (``<hedef>/out/src`` + ``<hedef>/ws`` → girdinin ``ws``'ine bağ), böylece K4 / bağlama / K1
  araçları değiştirilmeden okur.
- ``kiyas``: iki proje ağacı dosya dosya: değişen dosya, değişen satır, değişen tanım adı (hepsi
  içe aktarılan mı), ``function_index.json`` farkı.

Depo herkese açık: ad düzeyindeki ayrıntı yalnız koşu kökünde (``ayrinti_*.json``); özet
JSON'larına yalnız sayı ve standart C kitaplığı adlarından örnek girer.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import imza_tablosu as I
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # ALT: -std tek tanım

#: Örnek olarak özete yazılabilen adlar (standart C kitaplığı; üçüncü taraf adı değil).
ORNEK_ADLAR = ("free", "malloc", "strcmp", "strlen", "memcpy", "memset", "printf", "exit")

_UYE_ONCESI = (".", "->")
_ETIKET = frozenset({"struct", "union", "enum"})


def _json(yol: Path) -> Any:
    return json.loads(yol.read_text(encoding="utf-8"))


def statik_bul(girdi: Path) -> Path:
    adaylar = sorted(girdi.glob("ws/workspaces/*/*/static"))
    if len(adaylar) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {girdi} ({len(adaylar)})")
    return adaylar[0]


def bicim(statik: Path) -> str | None:
    bilgi = _json(statik / "ghidra_combined_results.json").get("program_info") or {}
    return I.bicim_oku(bilgi.get("executable_format"))


def ithal_simgeleri(statik: Path) -> frozenset[str]:
    """İçe aktarım tablosu: ``symbols.json``'da ``U`` (tanımsız) türlü simgeler."""
    s = _json(statik / "symbols.json")
    liste = s.get("symbols", []) if isinstance(s, dict) else s
    return frozenset(str(x.get("name") or "") for x in liste
                     if isinstance(x, dict) and x.get("type") == "U" and x.get("name"))


def belirtecler(metin: str) -> list[tuple[str, int, bool, bool]]:
    """Koddaki (yorum / dizgi / önişlemci dışı) tanımlayıcılar: (ad, konum, çağrı mı, üye / etiket mi)."""
    kod = B.kod_metni(metin)
    sonuc = []
    onceki_sozcuk, onceki_son = "", -1
    for m in re.finditer(r"[A-Za-z_]\w*", kod):
        bas = m.start()
        j = bas - 1
        while j >= 0 and kod[j] in " \t\r\n":
            j -= 1
        uye = j >= 0 and (kod[j] == "." or (kod[j] == ">" and j >= 1 and kod[j - 1] == "-"))
        k = m.end()
        while k < len(kod) and kod[k] in " \t\r\n":
            k += 1
        cagri = k < len(kod) and kod[k] == "("
        etiket = onceki_sozcuk in _ETIKET and onceki_son == j + 1
        sonuc.append((m.group(), bas, cagri, bool(uye or etiket)))
        onceki_sozcuk, onceki_son = m.group(), m.end()
    return sonuc


def birimleri_oku(proje: Path) -> dict[str, str]:
    return {str(p.relative_to(proje)): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((proje / "src").rglob("*.c"))}


def basliklari_oku(proje: Path) -> dict[str, str]:
    return {str(p.relative_to(proje)): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((proje / "include").glob("*.h"))}


def say(girdi: Path, cikti: Path) -> dict:
    statik = statik_bul(girdi)
    proje = girdi / "out" / "src"
    bc = bicim(statik)
    macho = bc == I.BICIM_MACHO
    ithal = ithal_simgeleri(statik)
    birimler = birimleri_oku(proje)
    basliklar = basliklari_oku(proje)
    types_h = basliklar.get("include/types.h", "")
    tip_adlari = frozenset(re.findall(r"[A-Za-z_]\w*", B.kod_metni(types_h)))
    gfn = _json(statik / "ghidra_functions.json")
    gfn = gfn.get("functions", []) if isinstance(gfn, dict) else gfn
    kendi_ghidra = frozenset(str(k.get("name")) for k in gfn if not k.get("is_thunk"))
    tanimli: dict[str, list[str]] = collections.defaultdict(list)
    for anahtar in sorted(birimler):
        for t in B.birim_tanimlari(birimler[anahtar], anahtar):
            tanimli[t.ad].append(anahtar)

    # Bütün koddaki tanımlayıcılar (üye / etiket hariç) ve `_` önekli olanların geçişleri
    tum_ad: set[str] = set()
    birim_adlari: dict[str, set[str]] = {}
    onekli: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    onekli_birim: dict[str, set[str]] = collections.defaultdict(set)
    for anahtar, metin in birimler.items():
        adlar = set()
        taslak = "import_thunks/" in anahtar
        for ad, _bas, cagri, uye in belirtecler(metin):
            if uye:
                continue
            adlar.add(ad)
            if ad.startswith("_"):
                yer = ("taslak_" if taslak else "birim_") + ("cagri" if cagri else "basvuru")
                onekli[ad][yer] += 1
                onekli_birim[ad].add(anahtar)
        birim_adlari[anahtar] = adlar
        tum_ad |= adlar
    baslik_gecis: collections.Counter = collections.Counter()
    for yol, metin in basliklar.items():
        if yol == "include/types.h":
            continue
        for ad, _b, _c, uye in belirtecler(metin):
            if not uye and ad.startswith("_"):
                baslik_gecis[ad] += 1

    def sinif(ad: str) -> str:
        # Önce içe aktarım: `types.h`'taki yapı alanları (`_close`, `_write` …) ayrı ad alanıdır.
        if macho and ad in ithal:
            return "ithal"
        if ad in B.C_ANAHTAR_SOZCUKLER or ad in tip_adlari:
            return "tip_anahtar"
        if ad in kendi_ghidra or (ad in tanimli and ad not in ithal):
            return "kendi"
        return "belirsiz"

    siniflar = {ad: sinif(ad) for ad in onekli}
    # Çakışma (yalnız içe aktarılanlarda): C adı projede başka bir şeyin adı
    cakisma: dict[str, list[str]] = {}
    ayni_birim: dict[str, int] = {}
    for ad, s in siniflar.items():
        if s != "ithal":
            continue
        c = I.c_adi(ad, bc)
        nedenler = []
        if c is None or not re.fullmatch(r"[A-Za-z_]\w*", c):
            nedenler.append("c_adi_yok")
        else:
            if c in tum_ad:
                nedenler.append("kodda_ad")
            if c in tanimli:
                nedenler.append("tanim")
            if c in kendi_ghidra:
                nedenler.append("ghidra_islevi")
            if c in tip_adlari or c in B.C_ANAHTAR_SOZCUKLER:
                nedenler.append("tip_anahtar")
            ayni_birim[ad] = sum(1 for k in onekli_birim[ad] if c in birim_adlari[k])
        if nedenler:
            cakisma[ad] = nedenler

    # Ad haritası ve function_index.json'da önekli içe aktarım adı
    harita = girdi / "out" / "naming_map.json"
    harita_gecis = collections.Counter()
    if harita.is_file():
        h = _json(harita)
        for bolum in ("mappings", "candidates"):
            v = h.get(bolum)
            ogeler = v.items() if isinstance(v, dict) else (enumerate(v) if isinstance(v, list) else [])
            for k, d in ogeler:
                metin = json.dumps([k, d], ensure_ascii=False)
                for ad in set(re.findall(r"[A-Za-z_]\w*", metin)):
                    if siniflar.get(ad) == "ithal":
                        harita_gecis[bolum] += 1
    indeks = _json(proje / "function_index.json") if (proje / "function_index.json").is_file() else {}
    indeks_birim = sum(1 for f in indeks.get("fonksiyonlar", []) if siniflar.get(f.get("birim") or "") == "ithal")
    indeks_ad = sum(1 for f in indeks.get("fonksiyonlar", []) if siniflar.get(f.get("ad") or "") == "ithal")

    def topla(s: str) -> dict:
        adlar = [a for a, x in siniflar.items() if x == s]
        c = collections.Counter()
        for a in adlar:
            c.update(onekli[a])
        return {"ad": len(adlar), "gecis": dict(sorted(c.items())), "toplam_gecis": sum(c.values()),
                "birim": len(set().union(*(onekli_birim[a] for a in adlar))) if adlar else 0}

    ithal_adlar = [a for a, x in siniflar.items() if x == "ithal"]
    ozet = {
        "girdi": str(girdi), "bicim": bc, "birim": len(birimler),
        "ithal_tablosu_U": len(ithal),
        "ithal_tablosu_alt_cizgisiz": sum(1 for a in ithal if not a.startswith("_")),
        "onekli_ad": len(siniflar),
        "sinif": {s: topla(s) for s in ("ithal", "kendi", "tip_anahtar", "belirsiz")},
        "ithal_tanimli_taslakta": sum(1 for a in ithal_adlar
                                      if any("import_thunks/" in k for k in tanimli.get(a, []))),
        "ithal_tanimli_taslak_disinda": sum(1 for a in ithal_adlar
                                            if any("import_thunks/" not in k for k in tanimli.get(a, []))),
        "ithal_kodda_gecmeyen": len(ithal - set(onekli)) if macho else None,
        "cakisma_ad": len(cakisma),
        "cakisma_neden": dict(collections.Counter(n for v in cakisma.values() for n in v)),
        "ayni_birimde_iki_bicim_ad": sum(1 for v in ayni_birim.values() if v),
        "ayni_birimde_iki_bicim_birim": sum(ayni_birim.values()),
        "baslik_gecis_ithal": sum(v for a, v in baslik_gecis.items() if siniflar.get(a) == "ithal"),
        "naming_map_ithal_gecis": dict(harita_gecis),
        "function_index_birim_ithal": indeks_birim, "function_index_ad_ithal": indeks_ad,
        # ELF (hüküm 6): `_` + içe aktarılan ad (Ghidra'nın örtüşme öneki); yalnız sayılır
        "elf_onek_ithal_ad": (None if macho else
                              sum(1 for a in siniflar if a[1:] in ithal and a not in ithal)),
        "elf_onek_ithal_gecis": (None if macho else
                                 sum(sum(onekli[a].values()) for a in siniflar if a[1:] in ithal and a not in ithal)),
        "ornek_cagri": {a: onekli.get("_" + a, {}).get("birim_cagri", 0) for a in ORNEK_ADLAR},
        "ornek_metin_sayisi": {a: sum(m.count(f"_{a}(") - m.count(f"__{a}(") for m in birimler.values())
                               for a in ORNEK_ADLAR},
    }
    ayr = {"siniflar": siniflar, "cakisma": cakisma, "ayni_birim": ayni_birim,
           "gecis": {a: dict(v) for a, v in onekli.items()}}
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    cikti.with_name("ayrinti_" + cikti.name).write_text(json.dumps(ayr, ensure_ascii=False, indent=1),
                                                       encoding="utf-8")
    return ozet


class SaltOkurAlan:
    """Çalışma alanını yalnız okuyan vekil (``get_stage_dir`` dizin yaratmaz)."""

    def __init__(self, kok: Path) -> None:
        self.kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self.kok / ad


def oynat(girdi: Path, hedef: Path, calisma: Path) -> dict:
    """Kurucuyu Ghidra'sız yeniden oynat; S8 biçimli kök: ``<hedef>/out/src`` + ``<hedef>/ws`` bağı.

    Kurulum her kolda AYNI çalışma yolunda yapılır (``<calisma>/proje``), sonra taşınır:
    mutlak yol taşıyan dosyalar kollar arasında aynı kalır (ÇA-B'nin ``dizin_olc.oynat`` düzeni).
    """
    import karadul
    from karadul.config import Config
    from karadul.reconstruction.c_project_builder import CProjectBuilder

    ws = sorted(p for p in girdi.glob("ws/workspaces/*/*") if (p / "reports" / "pipeline_result.json").is_file())
    if len(ws) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {girdi}")
    ws = ws[0]
    rec = ws / "reconstructed"
    kaynak = rec / "annotated" if any((rec / "annotated").rglob("*.c")) else rec / "commented"
    is_yolu = calisma / "proje"
    if hedef.exists():
        shutil.rmtree(hedef)
    if is_yolu.exists():
        shutil.rmtree(is_yolu)
    is_yolu.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    r = CProjectBuilder(Config()).build(kaynak, is_yolu, workspace=SaltOkurAlan(ws))
    (hedef / "out").mkdir(parents=True, exist_ok=True)
    os.rename(is_yolu, hedef / "out" / "src")
    os.symlink(girdi / "ws", hedef / "ws")
    kayit = {"girdi": str(girdi), "karadul": karadul.__file__, "basari": r.success,
             "files_written": r.files_written, "functions_total": r.functions_total,
             "functions_placed": r.functions_placed, "hata": r.errors[:5],
             "sn": round(time.monotonic() - t0, 2), "pythonhashseed": os.environ.get("PYTHONHASHSEED")}
    (hedef / "oynat.json").write_text(json.dumps(kayit, ensure_ascii=False, indent=1), encoding="utf-8")
    return kayit


def _dosyalar(kok: Path) -> dict[str, bytes]:
    return {p.relative_to(kok).as_posix(): p.read_bytes() for p in sorted(kok.rglob("*")) if p.is_file()}


def kiyas(once: Path, sonra: Path, cikti: Path) -> dict:
    """İki proje ağacı: değişen dosya / satır, değişen tanım adı (içe aktarılan mı), dizin farkı."""
    from karadul.reconstruction.c_project_builder import definition_signatures

    a, b = _dosyalar(once), _dosyalar(sonra)
    degisen = sorted(k for k in a.keys() & b.keys() if a[k] != b[k])
    ad_once: collections.Counter = collections.Counter()
    ad_sonra: collections.Counter = collections.Counter()
    satir = 0
    for k in sorted(a.keys() & b.keys()):
        if not k.endswith(".c"):
            continue
        ta, tb = a[k].decode("utf-8", "replace"), b[k].decode("utf-8", "replace")
        ad_once.update(n for n, _s in definition_signatures(ta))
        ad_sonra.update(n for n, _s in definition_signatures(tb))
        if ta != tb:
            la, lb = ta.splitlines(), tb.splitlines()
            satir += sum(1 for x, y in zip(la, lb) if x != y) + abs(len(la) - len(lb))
    giden = ad_once - ad_sonra
    gelen = ad_sonra - ad_once
    ia = json.loads(a.get("function_index.json", b"{}") or b"{}")
    ib = json.loads(b.get("function_index.json", b"{}") or b"{}")
    fa = {f.get("adres"): f for f in ia.get("fonksiyonlar", [])}
    fb = {f.get("adres"): f for f in ib.get("fonksiyonlar", [])}
    c_adi_eklenen = sum(1 for k, f in fb.items() if "c_adi" in f and "c_adi" not in fa.get(k, {}))
    baska_alan = sum(1 for k in fa.keys() | fb.keys()
                     if {x: y for x, y in fa.get(k, {}).items() if x != "c_adi"}
                     != {x: y for x, y in fb.get(k, {}).items() if x != "c_adi"})
    sayim_fark = sorted(k for k in ia.get("sayim", {}).keys() | ib.get("sayim", {}).keys()
                        if ia.get("sayim", {}).get(k) != ib.get("sayim", {}).get(k))
    ozet = {"once": str(once), "sonra": str(sonra), "dosya": len(b), "yalniz_once": len(a.keys() - b.keys()),
            "yalniz_sonra": len(b.keys() - a.keys()), "degisen_dosya": len(degisen),
            "degisen_dosya_tur": dict(collections.Counter(Path(k).suffix or Path(k).name for k in degisen)),
            "degisen_satir_c": satir, "bayt_esit": not degisen and a.keys() == b.keys(),
            "giden_tanim_adi": sum(giden.values()), "gelen_tanim_adi": sum(gelen.values()),
            "giden_ad_onekli": sum(1 for n in giden if n.startswith("_")),
            "gelen_ad_eski_onekle_giden": sum(1 for n in gelen if "_" + n in giden),
            "indeks_c_adi_eklenen": c_adi_eklenen, "indeks_c_adi_disinda_degisen_kayit": baska_alan,
            "indeks_sayim_fark": sayim_fark, "indeks_sayim_gkmo1": ib.get("sayim", {}).get("macho_ice_aktarim_adi")}
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    cikti.with_name("ayrinti_" + cikti.name).write_text(json.dumps(
        {"degisen": degisen, "giden": dict(giden), "gelen": dict(gelen)}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    return ozet


def _betik(ad: str):
    import importlib.util
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gkmo1_{ad}", yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def k1(girdi: Path, cikti: Path, etiket: str, is_sayisi: int) -> dict:
    """K1 A kümesi (``k1_olc.aday_koku``, değiştirilmeden) + başvuru çözüm yolu sayacı.

    ``BagliCozucu.esle`` sarılır (hüküm aynen asıl yöntemden); her başvurunun hangi yoldan
    çözüldüğü sayılır: ``ad_haritasi`` / ``addan_adres`` / ``yuva_ham`` (İ-3 ham simge eşitliği) /
    ``got_yuva`` / ``icerik`` / ``belirsiz``. Eşzamanlı derleme ``is_sayisi``'yla sınırlanır.
    """
    import concurrent.futures
    import functools
    import threading

    K1 = _betik("k1_olc")
    O, CK = K1._betik_yukle("onsoz_olc"), K1._betik_yukle("cift_kumesi")
    kk = K1.kk
    sayac: collections.Counter = collections.Counter()
    kilit = threading.Lock()
    asil = kk.BagliCozucu.esle

    def esle(self, hedef, adres, got=False):
        sonuc = asil(self, hedef, adres, got)
        yol = "icerik"
        if hedef.sinif == kk.BILINMIYOR or hedef.eksik:
            yol = "belirsiz"
        elif hedef.sinif in (kk.ADLI_GENEL, kk.YEREL) and (hedef.bolum == "metin" or hedef.sinif == kk.ADLI_GENEL):
            ad = self._ciplak(hedef.ad)
            if got:
                yol = "got_yuva"
            elif kk.addan_adres(ad) is not None:
                yol = "addan_adres"
            elif ad in self.ad_adresi:
                yol = "ad_haritasi"
            elif self.yuva_adi(adres) is not None:
                yol = "yuva_ham"
            else:
                yol = "belirsiz"
        with kilit:
            sayac[f"{yol}:{sonuc}"] += 1
        return sonuc

    kk.BagliCozucu.esle = esle
    # Korumalı derlemenin yazma kökü bu koşunun kökü (`cift_kumesi.KOK` öntanımı GKD/: dokunulmaz)
    CK.KOK = cikti
    havuz_asil = concurrent.futures.ThreadPoolExecutor
    K1.concurrent.futures.ThreadPoolExecutor = functools.partial(havuz_asil, max_workers=is_sayisi)
    (CK.KOK / "tmp").mkdir(parents=True, exist_ok=True)
    cikti.mkdir(parents=True, exist_ok=True)
    try:
        o = K1.aday_koku(etiket, girdi, cikti, O, CK)
    finally:
        kk.BagliCozucu.esle = asil
        K1.concurrent.futures.ThreadPoolExecutor = havuz_asil
    o["cozum_yolu"] = dict(sorted(sayac.items()))
    (cikti / f"k1_{etiket.replace('/', '__')}.json").write_text(json.dumps(o, ensure_ascii=False, indent=1),
                                                                encoding="utf-8")
    return o


def k1_kiyas(once: Path, sonra: Path, cikti: Path) -> dict:
    """İki K1 koşusunun ``islevler.jsonl``'ı işlev işlev: ``bayt_eş`` hüküm geçişleri."""
    def oku(y: Path) -> dict:
        return {(r["adres"]): r for r in (json.loads(s) for s in y.read_text(encoding="utf-8").splitlines() if s)}
    a, b = oku(once), oku(sonra)
    gecis: collections.Counter = collections.Counter()
    for adr in sorted(a.keys() | b.keys()):
        ha = a.get(adr, {}).get("bayt_eş", {}).get("hukum", "derlenmedi") if adr in a else "yok"
        hb = b.get(adr, {}).get("bayt_eş", {}).get("hukum", "derlenmedi") if adr in b else "yok"
        if ha != hb:
            gecis[f"{ha} → {hb}"] += 1
    der = collections.Counter((a[k]["derlenebilen"], b[k]["derlenebilen"]) for k in a.keys() & b.keys())
    ozet = {"islev_once": len(a), "islev_sonra": len(b),
            "gecti_once": sum(1 for r in a.values() if r.get("bayt_eş", {}).get("hukum") == "geçti"),
            "gecti_sonra": sum(1 for r in b.values() if r.get("bayt_eş", {}).get("hukum") == "geçti"),
            "gecis": dict(gecis), "derlenebilen_gecis": {f"{x}→{y}": n for (x, y), n in der.items()}}
    cikti.write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def k2(kok: Path, k1_kok: Path, aday_kok: Path, ornek: Path, cikti: Path, n: int) -> dict:
    """K2 Ölçüm 2'nin mac grubu (``k2_aday_olc``'un ``Cikti`` / ``orneklem`` / derleme / ``urun_cifti``
    yolu; araç değiştirilmeden, yalnız kökleri bu koşuya yönlendirilerek).

    ``kok``: S8 biçimli kök (``mac/tmux/out/src`` + ``ws``); ``k1_kok``: ``k1`` alt komutunun çıktısı
    (A kümesi kayıtları, GK-0 önsözü, birim önsözleri); ``aday_kok``: K2 nesnelerinin yazıldığı
    korumalı kök. ``ornek`` yoksa K1 ``geçmedi`` havuzundan tohumlu örneklem çekilip yazılır; varsa
    AYNI (dosya, işlev, adres) çiftleri kullanılır (önce ↔ sonra aynı çiftler). Hiçbir nesne
    çalıştırılmaz: işlevler P-code yorumlayıcısında yürür (A-46); K2 damga yazmaz (A-47).
    """
    K2 = _betik("k2_aday_olc")
    K2.S8, K2.A_KUMESI, K2.ADAY_KOKU = kok, k1_kok, aday_kok
    K2.kurallari_ayarla("acik")
    CK, ON = K2._betik("cift_kumesi"), K2._betik("onsoz_olc")
    O, kk = K2.O, K2.kk
    e = "mac/tmux"
    c = K2.Cikti(e)
    adrese = {k["adres"]: k for k in c.kayitlar}
    if ornek.is_file():
        secim = json.loads(ornek.read_text(encoding="utf-8"))
        secilen = [adrese[s["adres"]] for s in secim]
    else:
        secilen = [k for _e, k in K2.orneklem({e: c}, K2.gecmedi, n)]
        ornek.write_text(json.dumps([{"dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"]}
                                     for k in secilen], ensure_ascii=False, indent=1), encoding="utf-8")
    (aday_kok / "tmp").mkdir(parents=True, exist_ok=True)
    derleme: dict[str, bool] = {}
    for k in secilen:
        if k["dosya"] in derleme:
            continue
        ek = ["--target=arm64-apple-macos", *K2.K2_PROFILI[1:], *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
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
        kayitlar.append({"grup": "mac", "cikti": e, "dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"],
                         "k1": k["bayt_eş"]["hukum"] if k.get("derlenebilen") else "derlenmedi",
                         **h.sozluk(), "cozum": dict(coz.cozum) if coz else {}})
    ozet = {"cift": len(kayitlar), "derlenen_birim": sum(derleme.values()), "birim": len(derleme),
            "mac": K2._ozet(kayitlar),
            "cozum_toplam": dict(sum((collections.Counter(k["cozum"]) for k in kayitlar), collections.Counter())),
            "uptime": os.getloadavg()}
    cikti.write_text(json.dumps({**ozet, "kayitlar": kayitlar}, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--girdi", type=Path, required=True)
    s.add_argument("--cikti", type=Path, required=True)
    o = alt.add_parser("oynat")
    o.add_argument("--girdi", type=Path, required=True)
    o.add_argument("--hedef", type=Path, required=True)
    o.add_argument("--calisma", type=Path, required=True, help="kollar arasında ortak kurulum yolu")
    k = alt.add_parser("kiyas")
    k.add_argument("--once", type=Path, required=True)
    k.add_argument("--sonra", type=Path, required=True)
    k.add_argument("--cikti", type=Path, required=True)
    j = alt.add_parser("k1")
    j.add_argument("--girdi", type=Path, required=True)
    j.add_argument("--cikti", type=Path, required=True)
    j.add_argument("--etiket", default="mac/tmux")
    j.add_argument("--is-sayisi", type=int, default=3)
    jk = alt.add_parser("k1-kiyas")
    jk.add_argument("--once", type=Path, required=True)
    jk.add_argument("--sonra", type=Path, required=True)
    jk.add_argument("--cikti", type=Path, required=True)
    m = alt.add_parser("k2")
    m.add_argument("--kok", type=Path, required=True)
    m.add_argument("--k1-kok", type=Path, required=True)
    m.add_argument("--aday-kok", type=Path, required=True)
    m.add_argument("--ornek", type=Path, required=True)
    m.add_argument("--cikti", type=Path, required=True)
    m.add_argument("--n", type=int, default=100)
    a = ap.parse_args(argv)
    if a.komut == "say":
        r = say(a.girdi.expanduser(), a.cikti.expanduser())
    elif a.komut == "k2":
        r = k2(a.kok.expanduser().resolve(), a.k1_kok.expanduser().resolve(), a.aday_kok.expanduser().resolve(),
               a.ornek.expanduser(), a.cikti.expanduser(), a.n)
    elif a.komut == "k1":
        r = k1(a.girdi.expanduser().resolve(), a.cikti.expanduser().resolve(), a.etiket, a.is_sayisi)
        r = {k: v for k, v in r.items() if k in ("cikti", "birim", "islev", "derlenebilen", "bayt_eş", "cozum_yolu",
                                                   "sure_sn")}
    elif a.komut == "k1-kiyas":
        r = k1_kiyas(a.once.expanduser(), a.sonra.expanduser(), a.cikti.expanduser())
    elif a.komut == "oynat":
        r = oynat(a.girdi.expanduser().resolve(), a.hedef.expanduser().resolve(), a.calisma.expanduser().resolve())
    else:
        r = kiyas(a.once.expanduser(), a.sonra.expanduser(), a.cikti.expanduser())
    print(json.dumps(r, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
