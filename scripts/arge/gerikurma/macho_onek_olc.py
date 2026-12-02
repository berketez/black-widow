#!/usr/bin/env python
"""GK-MÖ1 ölçümü: Mach-O çıktısında içe aktarılan adın yazımı (`_free` → `free`).

Girdi kökleri SALT OKUNUR; her şey ``--kok`` altına yazılır. Hiçbir ikili çalıştırılmaz,
Ghidra açılmaz (A-46: yalnız metin okuma ve proje kurucusunun yeniden oynatması).

Alt komutlar (worktree kökünden; ``PYTHONPATH=.`` şart)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/arge/gerikurma/macho_onek_olc.py \
        say --girdi <S8 kökü>/mac/tmux --cikti <json>
    ... oynat --girdi <S8 kökü>/<anahtar> --hedef <kök>/<kol>/<anahtar>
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--girdi", type=Path, required=True)
    s.add_argument("--cikti", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.komut == "say":
        o = say(a.girdi.expanduser(), a.cikti.expanduser())
        print(json.dumps(o, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
