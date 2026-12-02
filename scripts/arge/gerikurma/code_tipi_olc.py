#!/usr/bin/env python3
"""GK-TK: Ghidra'nın ``code`` tipi — kullanım sayımı ve onarımın ölçümü.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKTK.md``. Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-TK_on_kayit.md``.

Ghidra'nın karar vericisinde ``code`` bir İŞLEV tipidir (``TYPE_CODE``, boyutu 1; kaynak
``Ghidra/Features/Decompiler/src/decompile/cpp/ghidra_arch.cc``: ``setCoreType("code",1,TYPE_CODE,false)``);
işlev işaretçisi ``code *``'dır. Bu betik:

``say``      S8 çıktısında ``code`` belirtecinin kullanım biçimleri (yorum ve dizgi dışı): ``code **``,
             ``code *``, ``(code *)`` / ``(code **)`` dönüşümü, çıplak ``code`` (değişken, yapı alanı,
             parametre, dönüş tipi, ``(code)`` dönüşümü, ``sizeof(code)``) ve ``code`` adlı tanımlayıcı.
``oynat``    Ghidra'sız yeniden oynatma (GK-B'nin yöntemi): ``CProjectBuilder(Config()).build`` çalışma
             alanının ``reconstructed/annotated`` girdisiyle; yalnız ``include/types.h`` saklanır ve
             taban ``types.h``'siyle satır satır karşılaştırılır. ``--klon`` ile taban ``out/src``'nin APFS
             klonu (``cp -c``) kurulur ve ``types.h`` yeniden oynatılanla değiştirilir.
``derlen``   Ürün kipi K2 zinciri (``urun_onsoz_olc.koku_olc``, değiştirilmeden içe aktarılır) verilen
             proje köklerinde.
``kiyas``    İki ``derlen`` koşusu: geçen dosya, düşen / yeni geçen dosya (nedeniyle), işlev işaretçisi
             uyumsuzluğu tanıları.
``k2``       GK-E2'nin Ölçüm 2 örnekleminde ``code`` taşıyan birimler: eski ve yeni GK-0 önsözüyle K2
             profilinde derleme (kendi kökünde) ve P-code öykünmesi (``oykun``; Ghidra kuyruğundan).

Hiçbir hedef ikili ya da nesne işlemcide çalıştırılmaz (A-46): yalnız ``clang`` (sözdizimi /
nesne) ve Ghidra'nın P-code yorumlayıcısı. K2 damga yazmaz (A-47). Girdi köklerine yazılmaz.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

KOSU = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23"
S8_ANAHTARLARI = {
    "debian/cat": "debian/coreutils/cat", "debian/sort": "debian/coreutils/sort",
    "debian/tree": "debian/tree/tree", "debian/sqlite3": "debian/sqlite3/sqlite3",
    "debian/htop": "debian/htop/htop", "debian/tmux": "debian/tmux/tmux",
    "debian/zstd": "debian/zstd/zstd", "mac/tmux": "mac/tmux",
}
ESKI_SATIR = "typedef void (*code)(void);"
YENI_SATIR = "typedef void code(void);"


def _betik(ad: str, takma: str):
    yol = DEPO / "scripts" / "arge" / "gerikurma" / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(takma, yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ sayım
_YORUM_DIZGI = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
_BELIRTEC = re.compile(r"[A-Za-z_]\w*|0[xX][0-9A-Fa-f]+\w*|\d+\w*|->|\S")
_NITELEYICI = {"const", "volatile", "typedef", "static", "extern", "register", "restrict",
               "__restrict", "inline", "unsigned", "signed"}
_KAPI = {"struct", "union", "enum"}


def _temizle(metin: str) -> str:
    """Yorum ve dizgiyi aynı uzunlukta boşlukla değiştirir (satır numaraları korunur)."""
    return _YORUM_DIZGI.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), metin)


def _ad_mi(t: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_]\w*", t))


def _ifade_basi(t: str | None) -> bool:
    return t is not None and (_ad_mi(t) or t[0].isdigit() or t in ("(", "*", "&", "-", "~", "!", "+"))


def belirtecler(metin: str) -> list[tuple[str, int]]:
    temiz = _temizle(metin)
    sonuc = []
    satir = 1
    son = 0
    for m in _BELIRTEC.finditer(temiz):
        satir += temiz.count("\n", son, m.start())
        son = m.start()
        sonuc.append((m.group(0), satir))
    return sonuc


def siniflandir(metin: str) -> list[tuple[str, int]]:
    """Her ``code`` belirteci için (sınıf, satır). Sınıflar ön kayıt §1'de."""
    t = belirtecler(metin)
    sonuc: list[tuple[str, int]] = []
    # Ayraç yığını: '{' için "govde" | "kayit" (struct/union gövdesi) | "ilk" (= { … })
    yigin: list[str] = []
    parantez = 0
    for i, (b, satir) in enumerate(t):
        if b == "{":
            geri = [x for x, _ in t[max(0, i - 3):i]]
            if any(x in ("struct", "union") for x in geri):
                yigin.append("kayit")
            elif geri and geri[-1] == "=":
                yigin.append("ilk")
            else:
                yigin.append("govde")
            continue
        if b == "}":
            if yigin:
                yigin.pop()
            continue
        if b == "(":
            parantez += 1
            continue
        if b == ")":
            parantez = max(0, parantez - 1)
            continue
        if b != "code":
            continue
        onceki = t[i - 1][0] if i > 0 else None
        onceki2 = t[i - 2][0] if i > 1 else None
        sonraki = t[i + 1][0] if i + 1 < len(t) else None
        if onceki in (".", "->"):
            sonuc.append(("ad:uye", satir))
            continue
        if onceki in _KAPI:
            sonuc.append(("etiket", satir))
            continue
        tip_konumu = onceki is None or onceki in _NITELEYICI or onceki in ("(", ",", ";", "{", "}", ":")
        if not tip_konumu:
            # ``X code`` (X tip) ya da ``a = code`` gibi: ``code`` bir tanımlayıcı
            sonuc.append(("ad:tanimlayici", satir))
            continue
        if sonraki == "*":
            j = i + 1
            while j < len(t) and t[j][0] == "*":
                j += 1
            yildiz = j - (i + 1)
            sonra_ = t[j][0] if j < len(t) else None
            kok = "code **" if yildiz >= 2 else "code *"
            if yildiz >= 3:
                kok = "code ***+"
            if onceki == "(" and sonra_ == ")":
                kok = f"({kok}) donusum"
            sonuc.append((kok, satir))
            continue
        if sonraki == ")" and onceki == "(":
            if onceki2 == "sizeof":
                sonuc.append(("ciplak:sizeof(code)", satir))
            elif _ifade_basi(t[i + 2][0] if i + 2 < len(t) else None):
                sonuc.append(("ciplak:(code) donusum", satir))
            elif onceki2 is not None and _ad_mi(onceki2):
                # f(code) — ya adsız parametre ya da ``code`` adlı değişkenle çağrı
                sonuc.append(("ciplak:parametre_adsiz_ya_da_ad", satir))
            else:
                sonuc.append(("ad:tanimlayici", satir))
            continue
        if sonraki is not None and _ad_mi(sonraki):
            ardi = t[i + 2][0] if i + 2 < len(t) else None
            if ardi == "(":
                sonuc.append(("ciplak:donus_tipi", satir))
            elif parantez > 0:
                sonuc.append(("ciplak:parametre", satir))
            elif yigin and yigin[-1] == "kayit":
                sonuc.append(("ciplak:yapi_alani", satir))
            elif ardi == "[":
                sonuc.append(("ciplak:dizi", satir))
            elif yigin:
                sonuc.append(("ciplak:yerel_degisken", satir))
            else:
                sonuc.append(("ciplak:genel_degisken", satir))
            continue
        sonuc.append(("ad:tanimlayici", satir))
    return sonuc


def say_kok(proje: Path) -> dict:
    """Bir çıktının ``out/src``'si: ``src/**/*.c`` ve ``include/*.h`` (``types.h``'nin kendi satırı hariç)."""
    dosya_sinif: dict[str, collections.Counter] = {}
    ornek: dict[str, list] = collections.defaultdict(list)
    dosyalar = sorted((proje / "src").rglob("*.c")) + sorted((proje / "include").glob("*.h"))
    for p in dosyalar:
        goreli = p.relative_to(proje).as_posix()
        metin = p.read_text(encoding="utf-8", errors="replace")
        if "code" not in metin:
            continue
        siniflar = siniflandir(metin)
        if goreli == "include/types.h":
            siniflar = [(s, n) for s, n in siniflar
                        if not re.search(r"typedef\s+void\s+(\(\*code\)|code)\s*\(void\)", metin.splitlines()[n - 1])]
        if not siniflar:
            continue
        c = collections.Counter(s for s, _ in siniflar)
        dosya_sinif[goreli] = c
        satirlar = metin.splitlines()
        for s, n in siniflar:
            if len(ornek[s]) < 5:
                ornek[s].append({"dosya": goreli, "satir": n, "metin": satirlar[n - 1].strip()[:160]})
    gecis = collections.Counter()
    dosya_say = collections.Counter()
    for c in dosya_sinif.values():
        gecis.update(c)
        dosya_say.update(set(c))
    ciplak_dosya = sorted(d for d, c in dosya_sinif.items() if any(s.startswith("ciplak:") for s in c))
    tip_dosya = sorted(d for d, c in dosya_sinif.items() if any(not s.startswith(("ad:", "etiket")) for s in c))
    return {"proje": str(proje), "c_dosyasi": sum(1 for _ in (proje / "src").rglob("*.c")),
            "code_tasiyan_dosya": len(dosya_sinif), "tip_olarak_code_tasiyan_dosya": len(tip_dosya),
            "ciplak_code_tasiyan_dosya": len(ciplak_dosya), "ciplak_dosyalar": ciplak_dosya,
            "gecis": dict(sorted(gecis.items())), "dosya": dict(sorted(dosya_say.items())),
            "ornek": dict(ornek), "dosya_sinif": {d: dict(c) for d, c in sorted(dosya_sinif.items())}}


def komut_say(a: argparse.Namespace) -> int:
    kok = Path(a.kok).expanduser()
    sonuc = {"kok": str(kok), "zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ciktilar": {}}
    toplam_gecis = collections.Counter()
    toplam_dosya = collections.Counter()
    for e, an in S8_ANAHTARLARI.items():
        r = say_kok(kok / an / "out" / "src")
        sonuc["ciktilar"][e] = r
        toplam_gecis.update(r["gecis"])
        toplam_dosya.update(r["dosya"])
        print(f"{e}: code taşıyan {r['code_tasiyan_dosya']} / {r['c_dosyasi']}; çıplak {r['ciplak_code_tasiyan_dosya']}; "
              f"{r['gecis']}", flush=True)
    sonuc["toplam"] = {
        "c_dosyasi": sum(r["c_dosyasi"] for r in sonuc["ciktilar"].values()),
        "code_tasiyan_dosya": sum(r["code_tasiyan_dosya"] for r in sonuc["ciktilar"].values()),
        "tip_olarak_code_tasiyan_dosya": sum(r["tip_olarak_code_tasiyan_dosya"] for r in sonuc["ciktilar"].values()),
        "ciplak_code_tasiyan_dosya": sum(r["ciplak_code_tasiyan_dosya"] for r in sonuc["ciktilar"].values()),
        "gecis": dict(sorted(toplam_gecis.items())), "dosya": dict(sorted(toplam_dosya.items()))}
    print("TOPLAM", json.dumps(sonuc["toplam"], ensure_ascii=False))
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    s = alt.add_parser("say")
    s.add_argument("--kok", required=True, help="S8 kökü (…/ANA/s8_taban_82595172)")
    s.add_argument("--cikti", required=True)
    s.set_defaults(islem=komut_say)
    a = ap.parse_args(argv)
    return a.islem(a)


if __name__ == "__main__":
    sys.exit(main())
