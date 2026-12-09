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
#: GK-TK2: prototipsiz `code` (Ghidra'nın tanımı: "no prototype attached").
T1_SATIR = "typedef void code();"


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
                        if not re.search(r"typedef\s+void\s+(\(\*code\)|code)\s*\((void)?\)", metin.splitlines()[n - 1])]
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


# ------------------------------------------------------------------ GK-TK2: `code` çağrıları (metin)
_CODE_CAGIRAN = re.compile(r"\(\s*(\*+)\s*\(\s*code\s*(\*+)\s*\)")
_CODE_DEGISKEN = re.compile(r"\bcode\s*\*\s*([A-Za-z_]\w*)\s*(?=[;,=)\[])")


def _kapanis(metin: str, ac: int) -> int:
    """``metin[ac]`` açılan ayracın kapandığı konum (yoksa -1)."""
    derinlik = 0
    for i in range(ac, len(metin)):
        c = metin[i]
        if c == "(":
            derinlik += 1
        elif c == ")":
            derinlik -= 1
            if derinlik == 0:
                return i
    return -1


def _argumanlar(govde: str) -> list[str]:
    """Çağrının ayraç içi metni → üst düzey virgüllerle bölünmüş argümanlar."""
    if not govde.strip():
        return []
    sonuc, derinlik, bas = [], 0, 0
    for i, c in enumerate(govde):
        if c in "([{":
            derinlik += 1
        elif c in ")]}":
            derinlik -= 1
        elif c == "," and derinlik == 0:
            sonuc.append(govde[bas:i].strip())
            bas = i + 1
    sonuc.append(govde[bas:].strip())
    return sonuc


def code_cagrilari(metin: str) -> list[dict]:
    """``code`` üzerinden yapılan çağrılar (yorum / dizgi dışı): ``(*(code *)X)(…)``,
    ``(**(code **)X)(…)`` ve ``code *`` bildirilmiş değişkenle ``(*v)(…)``. Her biri için satır,
    biçim ve argümanlar (metin)."""
    temiz = _temizle(metin)
    sonuc = []
    bitisler: set[int] = set()

    def ekle(bas: int, bicim: str) -> None:
        kap = _kapanis(temiz, bas)
        if kap < 0:
            return
        j = kap + 1
        while j < len(temiz) and temiz[j] in " \t\n":
            j += 1
        if j >= len(temiz) or temiz[j] != "(" or kap in bitisler:
            return
        son = _kapanis(temiz, j)
        if son < 0:
            return
        bitisler.add(kap)
        args = _argumanlar(metin[j + 1:son])
        sonuc.append({"satir": temiz.count("\n", 0, bas) + 1, "bicim": bicim, "arguman": len(args),
                      "argumanlar": args, "bas": bas, "son": son + 1})

    for m in _CODE_CAGIRAN.finditer(temiz):
        ekle(m.start(), f"({m.group(1)}(code {m.group(2)})X)(…)")
    adlar = set(_CODE_DEGISKEN.findall(temiz))
    for ad in sorted(adlar):
        for m in re.finditer(r"\(\s*\*\s*" + re.escape(ad) + r"\s*\)", temiz):
            ekle(m.start(), "(*v)(…)")
    return sorted(sonuc, key=lambda x: x["bas"])


def komut_cagri_say(a: argparse.Namespace) -> int:
    """S8'de ``code`` çağrıları: kaç tane, kaçı argümanlı (metin sayımı; tip bilgisi yok)."""
    kok = Path(a.kok).expanduser()
    sonuc = {"kok": str(kok), "ciktilar": {}}
    top = collections.Counter()
    for e, an in S8_ANAHTARLARI.items():
        proje = kok / an / "out" / "src"
        c = collections.Counter()
        for p in sorted((proje / "src").rglob("*.c")):
            metin = p.read_text(encoding="utf-8", errors="replace")
            if "code" not in metin:
                continue
            cs = code_cagrilari(metin)
            if not cs:
                continue
            c["cagri"] += len(cs)
            c["argumanli_cagri"] += sum(1 for x in cs if x["arguman"])
            c["arguman"] += sum(x["arguman"] for x in cs)
            c["cagrili_dosya"] += 1
            c["argumanli_cagrili_dosya"] += any(x["arguman"] for x in cs)
            c.update(f"bicim:{x['bicim']}" for x in cs)
        sonuc["ciktilar"][e] = dict(c)
        top.update(c)
        print(e, dict(c), flush=True)
    sonuc["toplam"] = dict(top)
    print("TOPLAM", dict(top))
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ GK-TK2: T2 ağacı (islev_adresi)
_ISLEV_BASI = re.compile(r"^// Function:\s*(\S+)\s*$", re.M)


def proje_islev_adlari(proje: Path) -> set[str]:
    """Projede tanımlı işlevler: ``src/**/*.c`` dosyalarının ``// Function:`` başlıkları."""
    adlar: set[str] = set()
    for p in (proje / "src").rglob("*.c"):
        adlar.update(_ISLEV_BASI.findall(p.read_text(encoding="utf-8", errors="replace")))
    return adlar


def komut_donustur(a: argparse.Namespace) -> int:
    """T2 = T1 klonunun APFS klonu + ``islev_adresi`` her ``.c`` dosyasına (yalnız değişen yazılır)."""
    from karadul.reconstruction.gerikurma import islev_adresi as IA
    kaynak_kok = Path(a.kaynak).expanduser().resolve()
    hedef_kok = Path(a.hedef).expanduser().resolve()
    sonuc = {"kaynak": str(kaynak_kok), "hedef": str(hedef_kok),
             "islev_adresi_sha256": _sha((DEPO / "karadul/reconstruction/gerikurma/islev_adresi.py").read_bytes()),
             "ciktilar": {}}
    top = collections.Counter()
    for e, an in S8_ANAHTARLARI.items():
        kaynak = kaynak_kok / an / "out" / "src"
        hedef = hedef_kok / an / "out" / "src"
        if hedef.exists():
            shutil.rmtree(hedef)
        hedef.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(kaynak), str(hedef)], check=True)
        adlar = proje_islev_adlari(hedef)
        c = collections.Counter()
        dosyalar = {}
        for p in sorted((hedef / "src").rglob("*.c")):
            metin = p.read_text(encoding="utf-8", errors="replace")
            r = IA.islev_adreslerini_donustur(metin, adlar)
            if not r.donusumler:
                continue
            assert r.metin.replace(IA.DONUSUM, "") == metin.replace(IA.DONUSUM, "")
            p.unlink()                       # APFS klonu: yeni dosya, kaynak etkilenmez
            p.write_text(r.metin, encoding="utf-8")
            goreli = p.relative_to(hedef).as_posix()
            dosyalar[goreli] = [dataclasses_asdict(d) for d in r.donusumler]
            c["dosya"] += 1
            c["donusum"] += len(r.donusumler)
            c.update(f"bicim:{d.bicim}" for d in r.donusumler)
        sonuc["ciktilar"][e] = {"islev_adi": len(adlar), **dict(c), "dosyalar": dosyalar}
        top.update(c)
        print(e, len(adlar), dict(c), flush=True)
    sonuc["toplam"] = dict(top)
    print("TOPLAM", dict(top))
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def dataclasses_asdict(x) -> dict:
    import dataclasses
    return dataclasses.asdict(x)


# ------------------------------------------------------------------ Ghidra'sız yeniden oynatma (types.h)
class _SaltOkurAlan:
    """Çalışma alanını yalnız okuyan vekil (GK-B ``gkb_oynat.py``): dizin yaratmaz."""

    def __init__(self, kok: Path) -> None:
        self.kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self.kok / ad


def _ws(taban: Path, an: str) -> Path:
    alanlar = [p for p in sorted((taban / an / "ws" / "workspaces").glob("*/*"))
               if (p / "reports" / "pipeline_result.json").exists()]
    if len(alanlar) != 1:
        raise SystemExit(f"{an}: çalışma alanı tek değil: {alanlar}")
    return alanlar[0]


def satir_farki(eski: str, yeni: str) -> list[tuple[int, str, str]]:
    a, b = eski.splitlines(), yeni.splitlines()
    if len(a) != len(b):
        return [(-1, f"satır sayısı {len(a)}", f"satır sayısı {len(b)}")]
    return [(i + 1, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y]


def komut_oynat(a: argparse.Namespace) -> int:
    agac = Path(a.agac).expanduser().resolve()
    sys.path.insert(0, str(agac))
    for ad in [m for m in sys.modules if m == "karadul" or m.startswith("karadul.")]:
        del sys.modules[ad]
    import karadul  # noqa: E402
    assert Path(karadul.__file__).resolve().is_relative_to(agac), karadul.__file__
    from karadul.config import Config  # noqa: E402
    from karadul.reconstruction.c_project_builder import CProjectBuilder  # noqa: E402

    taban = Path(a.taban).expanduser().resolve()
    kok = Path(a.kok).expanduser().resolve()
    if kok == taban or taban in kok.parents:
        raise SystemExit("çıktı kökü girdi kökünün içinde olamaz")
    sonuc = {"agac": str(agac), "karadul": karadul.__file__, "taban": str(taban), "ciktilar": {}}
    for e, an in S8_ANAHTARLARI.items():
        if a.yalniz and e not in a.yalniz:
            continue
        ws = _ws(taban, an)
        girdi = ws / "reconstructed" / "annotated"
        if not any(girdi.rglob("*.c")):
            raise SystemExit(f"{ws}: reconstructed/annotated yok")
        hedef = kok / "oynat" / an / "out" / "src"
        if hedef.exists():
            shutil.rmtree(hedef)
        t0 = time.monotonic()
        r = CProjectBuilder(Config()).build(girdi, hedef, workspace=_SaltOkurAlan(ws))
        sure = time.monotonic() - t0
        yeni = (hedef / "include" / "types.h").read_text(encoding="utf-8")
        eski_yol = taban / an / "out" / "src" / "include" / "types.h"
        eski = eski_yol.read_text(encoding="utf-8")
        fark = satir_farki(eski, yeni)
        # Yalnız types.h kalır (ara ürün küçük tutulur).
        (kok / "oynat" / an / "types.h").write_text(yeni, encoding="utf-8")
        shutil.rmtree(kok / "oynat" / an / "out")
        kayit = {"basari": r.success, "sn": round(sure, 2), "types_h_sha256": _sha(yeni.encode()),
                 "taban_types_h_sha256": _sha(eski.encode()), "fark_satir": len(fark), "fark": fark[:5]}
        if a.klon:
            kaynak = taban / an / "out" / "src"
            klon = kok / "klon" / an / "out" / "src"
            if klon.exists():
                shutil.rmtree(klon)
            klon.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["/bin/cp", "-c", "-R", str(kaynak), str(klon)], check=True)
            (klon / "include" / "types.h").unlink()
            (klon / "include" / "types.h").write_text(yeni, encoding="utf-8")
            kayit["klon"] = str(klon)
        sonuc["ciktilar"][e] = kayit
        print(e, json.dumps({k: v for k, v in kayit.items() if k != "fark"}, ensure_ascii=False), kayit["fark"],
              flush=True)
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_agac_kiyas(a: argparse.Namespace) -> int:
    """İki ürün çıktısı (``out``) dosya dosya: sha256; farklı metin dosyalarında satır farkı."""
    ta, tb = Path(a.taban).expanduser(), Path(a.yeni).expanduser()

    def h(r: Path) -> dict[str, str]:
        return {p.relative_to(r).as_posix(): _sha(p.read_bytes()) for p in r.rglob("*") if p.is_file()}

    ha, hb = h(ta), h(tb)
    farkli = sorted(k for k in set(ha) & set(hb) if ha[k] != hb[k])
    ayrinti = {}
    for k in farkli:
        try:
            fa = (ta / k).read_text(encoding="utf-8")
            fb = (tb / k).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            ayrinti[k] = "ikili"
            continue
        f = satir_farki(fa, fb)
        ayrinti[k] = {"fark_satir": len(f), "ornek": f[:4]}
    ch = [k for k in set(ha) & set(hb) if k.endswith((".c", ".h"))]
    sonuc = {"taban": str(ta), "yeni": str(tb), "dosya_taban": len(ha), "dosya_yeni": len(hb),
             "yalniz_taban": sorted(set(ha) - set(hb)), "yalniz_yeni": sorted(set(hb) - set(ha)),
             "c_h_ortak": len(ch), "c_h_esit": sum(1 for k in ch if ha[k] == hb[k]),
             "farkli": farkli, "ayrinti": ayrinti}
    print(json.dumps({k: v for k, v in sonuc.items() if k != "ayrinti"}, ensure_ascii=False))
    for k, v in ayrinti.items():
        print(" ", k, json.dumps(v, ensure_ascii=False)[:600])
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ ürün kipi K2 zinciri
def _statik(ws_kok: Path, an: str) -> Path:
    statik = sorted((ws_kok / an).glob("ws/workspaces/*/*/static"))
    if len(statik) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {ws_kok / an}: {statik}")
    return statik[0]


def komut_derlen(a: argparse.Namespace) -> int:
    """``urun_onsoz_olc.koku_olc`` (değiştirilmeden) verilen proje köklerinde, kol K2."""
    U = _betik("urun_onsoz_olc", "gktk_urun_onsoz_olc")
    if a.ek_bayrak:
        # GK-TK2 (a) seçeneği yalnız ölçülür: bayrak bu süreçte derlenebilirlik'in temel bayraklarına
        # eklenir (dosya değişmez); künyede yazılı.
        U.D.TEMEL_BAYRAKLAR = [*U.D.TEMEL_BAYRAKLAR, *a.ek_bayrak]
    kok = Path(a.kok).expanduser().resolve()
    ws_kok = Path(a.ws_kok).expanduser().resolve()
    cikti = Path(a.cikti).expanduser().resolve()
    for girdi in (kok, ws_kok):
        if cikti == girdi or girdi in cikti.parents:
            raise SystemExit("çıktı girdi kökünün içinde olamaz")
    cikti.mkdir(parents=True, exist_ok=True)
    # ALT: öntanım `urun`a döndü; GK-TK K2 zinciri konak hedefliydi (açık)
    args = SimpleNamespace(is_sayisi=a.is_sayisi, dosya_zaman_asimi=a.dosya_zaman_asimi, hedef=U.HEDEF_KONAK)
    ozetler = []
    yuk0 = os.getloadavg()
    for e, an in S8_ANAHTARLARI.items():
        if a.yalniz and e not in a.yalniz:
            continue
        g = U.Girdi(e, kok / an / "out" / "src", _statik(ws_kok, an))
        print(f"[{datetime.datetime.now():%H:%M:%S}] {a.kol} {e}", flush=True)
        o = U.koku_olc(g, a.kol, cikti, args)
        print(f"    geçen K {o['dosya_gecen_K']} / {o['olculen']}; hata K {o['hata_toplam_K']}; {o['sure_sn']} sn",
              flush=True)
        ozetler.append(o)
    kunye = {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "kok": str(kok),
             "ws_kok": str(ws_kok), "kol": a.kol, "is": a.is_sayisi, "yuk_bas": yuk0, "yuk_son": os.getloadavg(),
             "temel_bayraklar": list(U.D.TEMEL_BAYRAKLAR), "ek_bayrak": a.ek_bayrak or [],
             "araclar_sha256": {p: _sha((DEPO / p).read_bytes())[:16] for p in (
                 "scripts/arge/gerikurma/urun_onsoz_olc.py", "scripts/arge/gerikurma/derlenebilirlik.py",
                 "scripts/arge/gerikurma/onsoz_olc.py", "karadul/reconstruction/gerikurma/bildirim.py",
                 "karadul/reconstruction/gerikurma/tip_kumesi.py")}}
    (cikti / f"ozet_{a.kol}.json").write_text(json.dumps({"kunye": kunye, "ozetler": ozetler},
                                                         ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _gecti(k: dict) -> bool:
    return k.get("durum") == "tamam" and k.get("hata_K") == 0


_ISLEV_ISARETCISI = ("-Wincompatible-function-pointer-types", "-Wincompatible-function-pointer-types-strict")


def _ip_tanisi(k: dict) -> int:
    """İşlev işaretçisi uyumsuzluğu tanıları: saklanan hata kayıtlarında (dosya başına ilk 400)
    seçeneği ``-Wincompatible-function-pointer-types`` ya da kalıbı "incompatible function pointer"
    olanlar. ``sayim`` bu sınıfı ayırmıyor (``deger_tip_uyusmazligi`` içinde)."""
    return sum(1 for h in k.get("hatalar", [])
               if h.get("secenek") in _ISLEV_ISARETCISI or "incompatible function pointer" in (h.get("kalip") or ""))


def _neden(k: dict) -> list[str]:
    c = collections.Counter()
    for h in k.get("hatalar", []):
        c[f"{h.get('sinif')}|{h.get('secenek') or '-'}|{h.get('kalip', '')[:90]}"] += 1
    return [f"{n}× {s}" for s, n in c.most_common(6)]


def komut_kiyas(a: argparse.Namespace) -> int:
    once, sonra = Path(a.once), Path(a.sonra)
    sonuc = {"once": str(once), "sonra": str(sonra), "ciktilar": {}}
    top = collections.Counter()
    for e in S8_ANAHTARLARI:
        d = e.replace("/", "__")
        ko = {k["dosya"]: k for k in _jsonl(once / a.kol / d / "dosyalar.jsonl")}
        ks = {k["dosya"]: k for k in _jsonl(sonra / a.kol / d / "dosyalar.jsonl")}
        assert set(ko) == set(ks), e
        go = {f for f, k in ko.items() if _gecti(k)}
        gs = {f for f, k in ks.items() if _gecti(k)}
        dusen = sorted(go - gs)
        yeni = sorted(gs - go)
        ip_o = sum(_ip_tanisi(k) for k in ko.values())
        ip_s = sum(_ip_tanisi(k) for k in ks.values())
        ip_dosya_o = sum(1 for k in ko.values() if _ip_tanisi(k))
        ip_dosya_s = sum(1 for k in ks.values() if _ip_tanisi(k))
        hk_o = sum(k.get("hata_K", 0) for k in ko.values())
        hk_s = sum(k.get("hata_K", 0) for k in ks.values())
        degisen = sum(1 for f in ko if ko[f].get("hata_K") != ks[f].get("hata_K"))
        r = {"dosya": len(ko), "gecen_once": len(go), "gecen_sonra": len(gs), "dusen": len(dusen),
             "yeni_gecen": len(yeni), "hata_K_once": hk_o, "hata_K_sonra": hk_s,
             "hata_sayisi_degisen_dosya": degisen,
             "islev_isaretcisi_tanisi_once": ip_o, "islev_isaretcisi_tanisi_sonra": ip_s,
             "islev_isaretcisi_tanili_dosya_once": ip_dosya_o, "islev_isaretcisi_tanili_dosya_sonra": ip_dosya_s,
             "dusenler": [{"dosya": f, "hata_K": ks[f].get("hata_K"), "neden": _neden(ks[f])} for f in dusen],
             "yeni_gecenler": [{"dosya": f, "hata_K_once": ko[f].get("hata_K"), "neden_once": _neden(ko[f])}
                               for f in yeni]}
        sonuc["ciktilar"][e] = r
        for x in ("dosya", "gecen_once", "gecen_sonra", "dusen", "yeni_gecen", "hata_K_once", "hata_K_sonra",
                  "hata_sayisi_degisen_dosya", "islev_isaretcisi_tanisi_once", "islev_isaretcisi_tanisi_sonra",
                  "islev_isaretcisi_tanili_dosya_once", "islev_isaretcisi_tanili_dosya_sonra"):
            top[x] += r[x]
        print(e, {x: r[x] for x in r if not isinstance(r[x], list)}, flush=True)
    sonuc["toplam"] = dict(top)
    print("TOPLAM", dict(top))
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ K2 (GK-E2'nin Ölçüm 2 örneklemi)
#: GK-E2'nin "ürün / önsöz hatası — code" sınıfındaki dört çift (GK-E2.md, sınıflama tablosu).
DORT_CIFT = (("debian/sqlite3", "FUN_0010c720"), ("debian/sqlite3", "FUN_0010c6a0"),
             ("debian/sqlite3", "FUN_0010c5a0"), ("debian/tmux", "FUN_0016fdc0"))


def _k2_modulleri():
    KA = _betik("k2_aday_olc", "gktk_k2_aday_olc")
    CK = _betik("cift_kumesi", "gktk_cift_kumesi")
    D = _betik("derlenebilirlik", "gktk_derlenebilirlik")
    return KA, CK, D


def _k2_secim(KA) -> tuple[dict, list[tuple[str, str, dict]]]:
    """GK-E2 ``olc(…, 2)`` ile aynı örneklem (``--n 100``, ``--ilk`` yok)."""
    ciktilar = {e: KA.Cikti(e) for e in KA.S8_YOLLARI}
    secilen = []
    for g, ets in KA.gruplar(list(KA.S8_YOLLARI)).items():
        secilen += [(g, e, k) for e, k in KA.orneklem({e: ciktilar[e] for e in ets}, KA.gecmedi, KA.N_ORNEK)]
    return ciktilar, secilen


def _code_var(metin: str) -> bool:
    return any(b == "code" for b, _ in belirtecler(metin))


def komut_k2_derle(a: argparse.Namespace) -> int:
    """``code`` taşıyan birimler eski ve yeni GK-0 önsözüyle, K2 profilinde (yalnız kendi kökünde)."""
    KA, CK, D = _k2_modulleri()
    K1 = KA.K1
    kok = Path(a.kok).expanduser().resolve()
    kok.mkdir(parents=True, exist_ok=True)
    (kok / "tmp").mkdir(exist_ok=True)
    # GK-TK2: üç önsöz — GKD'nin eski önsözü (`(*code)(void)`), `code(void)` (GK-TK) ve bugünkü
    # `code()` (D.ONSOZ_METNI); ikisi bugünkü metinden tek satır değiştirilerek.
    assert T1_SATIR in D.ONSOZ_METNI.splitlines()
    yeni_onsoz = kok / "gk0_onsoz_yeni.h"
    yeni_onsoz.write_text(D.ONSOZ_METNI.replace(T1_SATIR, YENI_SATIR), encoding="utf-8")
    prototipsiz_onsoz = kok / "gk0_onsoz_prototipsiz.h"
    prototipsiz_onsoz.write_text(D.ONSOZ_METNI, encoding="utf-8")
    eski_metin = D.ONSOZ_METNI.replace(T1_SATIR, ESKI_SATIR)
    assert eski_metin != D.ONSOZ_METNI
    ciktilar, secilen = _k2_secim(KA)
    t0 = time.time()
    kayitlar = []
    goruldu: set[tuple[str, str]] = set()
    onsoz_denetim = {}
    for g, e, k in secilen:
        c = ciktilar[e]
        birim = KA.birim_adi(k["dosya"])
        c_metin = (c.proje / k["dosya"]).read_text(encoding="utf-8", errors="replace")
        o_yol = c.a_kok / "onsoz" / f"{birim}.h"
        o_metin = o_yol.read_text(encoding="utf-8", errors="replace") if o_yol.is_file() else ""
        dort = (e, k["islev"]) in DORT_CIFT
        tasir = _code_var(c_metin) or _code_var(o_metin)
        kayit = {"grup": g, "cikti": e, "dosya": k["dosya"], "islev": k["islev"], "birim": birim,
                 "code_c": _code_var(c_metin), "code_onsoz": _code_var(o_metin), "dort": dort}
        if not (tasir or dort) or (e, k["dosya"]) in goruldu:
            kayit["derleme"] = "atlandi" if not (tasir or dort) else "yinelenen_birim"
            kayitlar.append(kayit)
            continue
        goruldu.add((e, k["dosya"]))
        eski_onsoz = c.a_kok / "gk0_onsoz.h"
        if e not in onsoz_denetim:
            onsoz_denetim[e] = eski_onsoz.read_text(encoding="utf-8") == eski_metin
        macho = c.ozgun.bicim == "macho"
        for kol, gk0 in (("once", eski_onsoz), ("sonra", yeni_onsoz), ("prototipsiz", prototipsiz_onsoz)):
            hedef = kok / kol / e.replace("/", "__") / "obj" / f"{birim}.o"
            ek = ["--target=" + ("arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"),
                  *([] if macho else K1.ELF_EK_BAYRAKLARI), *KA.K2_PROFILI[1:], *KA.kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
                  f"-I{c.proje / 'include'}", f"-D{D.TYPES_H_KORUMASI}",
                  "-include", str(gk0), "-include", str(o_yol), "-std=c11"]
            tamam, hata, sure = CK.derle(kok, c.proje, CK.CLANG, KA.K2_PROFILI[0], [], k["dosya"], hedef, tuple(ek))
            kayit[kol] = {"derlendi": tamam, "hata": hata[:300], "nesne": str(hedef),
                          "sha256": _sha(hedef.read_bytes()) if tamam else None}
        gke2 = c.k2_nesnesi(k)
        kayit["gke2_sha256"] = _sha(gke2.read_bytes()) if gke2.is_file() else None
        kayit["once_gke2_esit"] = kayit["gke2_sha256"] is not None and kayit["gke2_sha256"] == kayit["once"]["sha256"]
        kayit["once_sonra_esit"] = kayit["once"]["sha256"] == kayit["sonra"]["sha256"]
        kayit["sonra_prototipsiz_esit"] = kayit["sonra"]["sha256"] == kayit["prototipsiz"]["sha256"]
        kayitlar.append(kayit)
    derlenen = [k for k in kayitlar if "once" in k]
    ozet = {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "secilen_cift": len(secilen),
            "code_tasiyan_cift": sum(1 for k in kayitlar if k["code_c"] or k["code_onsoz"]),
            "code_tasiyan_birim": len(derlenen),
            "once_derlendi": sum(1 for k in derlenen if k["once"]["derlendi"]),
            "sonra_derlendi": sum(1 for k in derlenen if k["sonra"]["derlendi"]),
            "once_gke2_bayt_esit": sum(1 for k in derlenen if k["once_gke2_esit"]),
            "once_sonra_bayt_esit": sum(1 for k in derlenen if k["once_sonra_esit"]),
            "prototipsiz_derlendi": sum(1 for k in derlenen if k["prototipsiz"]["derlendi"]),
            "sonra_prototipsiz_bayt_esit": sum(1 for k in derlenen if k["sonra_prototipsiz_esit"]),
            "gkd_onsozu_eski_metin": onsoz_denetim, "sure_sn": round(time.time() - t0, 1),
            "yuk": os.getloadavg(), "kayitlar": kayitlar}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({x: ozet[x] for x in ozet if x != "kayitlar"})
    return 0


def komut_k2_olc(a: argparse.Namespace) -> int:
    """Öykünme (Ghidra kuyruğundan): ``k2_derle``'nin derlediği her birimin çiftleri, iki kol."""
    KA, _, _ = _k2_modulleri()
    O = KA.O
    kk = KA.kk
    derleme = json.loads(Path(a.derleme).read_text(encoding="utf-8"))
    kok = Path(a.kok).expanduser().resolve()
    ciktilar, secilen = _k2_secim(KA)
    derlenen = {(k["cikti"], k["dosya"]) for k in derleme["kayitlar"] if "once" in k}
    oyk = O.Oykunucu()
    nesneler: dict[str, object] = {}
    kayitlar = []
    t0 = time.time()
    for g, e, k in secilen:
        if (e, k["dosya"]) not in derlenen:
            continue
        c = ciktilar[e]
        birim = KA.birim_adi(k["dosya"])
        kayit = {"grup": g, "cikti": e, "dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"],
                 "dort": (e, k["islev"]) in DORT_CIFT}
        for kol in ("once", "sonra", "prototipsiz"):
            yol = kok / kol / e.replace("/", "__") / "obj" / f"{birim}.o"
            if str(yol) not in nesneler:
                nesneler[str(yol)] = kk.Nesne.oku(yol) if yol.is_file() else None
            n = nesneler[str(yol)]
            if n is None:
                h = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok")
            else:
                h, _ = O.urun_cifti(oyk, n, c.onek + k["islev"], c.goruntu, c.ad_adresi, c.onek,
                                    int(k["adres"], 16), k["boyut"])
            s = h.sozluk()
            kayit[kol] = {x: s.get(x) for x in ("hukum", "neden", "kanal", "girdi", "ayrinti", "kapsam")}
        kayit["degisti"] = kayit["once"]["hukum"] != kayit["sonra"]["hukum"]
        kayit["prototipsiz_degisti"] = kayit["sonra"]["hukum"] != kayit["prototipsiz"]["hukum"]
        kayitlar.append(kayit)
        print(f"{e} {k['islev']} {kayit['once']['hukum']} → {kayit['sonra']['hukum']} "
              f"{(kayit['sonra']['neden'] or '')[:60]}", flush=True)
    gecis = collections.Counter(f"{k['once']['hukum']} → {k['sonra']['hukum']}" for k in kayitlar)
    ozet = {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "cift": len(kayitlar),
            "gecis": dict(gecis.most_common()),
            "dort": [{x: k[x] for x in ("cikti", "islev")} | {"once": k["once"]["hukum"], "sonra": k["sonra"]["hukum"],
                                                         "prototipsiz": k["prototipsiz"]["hukum"],
                                                         "prototipsiz_kanal": k["prototipsiz"]["kanal"],
                                                         "prototipsiz_ayrinti": (k["prototipsiz"]["ayrinti"] or "")[:200]}
                     for k in kayitlar if k["dort"]],
            "prototipsiz_gecis": dict(collections.Counter(
                f"{k['sonra']['hukum']} → {k['prototipsiz']['hukum']}" for k in kayitlar).most_common()),
            "degisen": [{x: k[x] for x in ("cikti", "dosya", "islev")} | {
                "once": f"{k['once']['hukum']} ({k['once']['neden'] or ''})"[:160],
                "sonra": f"{k['sonra']['hukum']} ({k['sonra']['neden'] or ''})"[:160]}
                for k in kayitlar if k["degisti"]],
            "yeni_fark_var": [k["islev"] for k in kayitlar
                              if k["sonra"]["hukum"] == O.FARK_VAR and k["once"]["hukum"] != O.FARK_VAR],
            "prototipsiz_yeni_fark_var": [k["islev"] for k in kayitlar
                                          if k["prototipsiz"]["hukum"] == O.FARK_VAR and k["sonra"]["hukum"] != O.FARK_VAR],
            "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI},
            "kod_sha256": {p: _sha((DEPO / p).read_bytes())[:16] for p in (
                "karadul/reconstruction/gerikurma/oykun.py", "karadul/reconstruction/gerikurma/yerlestir.py",
                "karadul/reconstruction/gerikurma/goruntu.py", "scripts/arge/gerikurma/k2_aday_olc.py")},
            "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(), "kayitlar": kayitlar}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({x: ozet[x] for x in ("cift", "gecis", "prototipsiz_gecis", "dort", "yeni_fark_var",
                                "prototipsiz_yeni_fark_var", "sure_sn")})
    return 0


def komut_k1_dort(a: argparse.Namespace) -> int:
    """Hüküm 6 (yalnız kayıt): dört işlev, yeni GK-0 önsözü + GKD birim önsözü, beş profil, ``bayt_eş``."""
    KA, CK, D = _k2_modulleri()
    K1 = KA.K1
    kk = KA.kk
    kok = Path(a.kok).expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    yeni_onsoz = kok / "gk0_onsoz_yeni.h"
    yeni_onsoz.write_text(D.ONSOZ_METNI, encoding="utf-8")
    sonuc = []
    for e, islev in DORT_CIFT:
        c = KA.Cikti(e)
        k = next(x for x in c.kayitlar if x["islev"] == islev)
        birim = KA.birim_adi(k["dosya"])
        macho = c.ozgun.bicim == "macho"
        uclu = "arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"
        cozucu = kk.BagliCozucu(c.ozgun, c.ad_adresi, simge_oneki=c.onek)
        ozgun_komut = kk.objdump_coz(c.ham, c.ozgun)
        og = c.ozgun.bagli_goruntu(int(k["adres"], 16) - cozucu.fark, k["boyut"], ozgun_komut)
        profiller = {}
        for p in K1.DERLEME_PROFILLERI:
            hedef = kok / "k1" / e.replace("/", "__") / p.lstrip("-") / f"{birim}.o"
            ek = [f"--target={uclu}", *([] if macho else K1.ELF_EK_BAYRAKLARI), f"-I{c.proje / 'include'}",
                  f"-D{D.TYPES_H_KORUMASI}", "-include", str(yeni_onsoz),
                  "-include", str(c.a_kok / "onsoz" / f"{birim}.h"), "-std=c11"]
            tamam, hata, _ = CK.derle(kok, c.proje, CK.CLANG, p, [], k["dosya"], hedef, tuple(ek))
            if not tamam:
                profiller[p] = {"hukum": "derlenmedi", "neden": hata[:200]}
                continue
            ag = kk.Nesne.oku(hedef).islev(c.onek + islev)
            if ag is None or og is None:
                profiller[p] = {"hukum": kk.HUKUMSUZ, "neden": "aday simgesi yok" if ag is None else "özgün yok"}
                continue
            h = kk.bayt_es_bagli(ag, og, cozucu)
            profiller[p] = {"hukum": h.hukum, "neden": h.neden}
        gecen = [p for p, h in profiller.items() if h["hukum"] == kk.GECTI]
        sonuc.append({"cikti": e, "islev": islev, "once": k["bayt_eş"]["hukum"],
                      "sonra": kk.GECTI if gecen else kk.GECMEDI, "gecen_profil": gecen, "profiller": profiller})
        print(e, islev, k["bayt_eş"]["hukum"], "→", sonuc[-1]["sonra"], gecen,
              {p: h["neden"][:40] for p, h in profiller.items()}, flush=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ GK-TK2: davranış (hüküm 5; P3)
DAV_TOHUM = 20261202
DAV_EN_AZ = 100


class UrunCiktisi:
    """Bugünkü S8 tabanının bir çıktısı: özgün ikili (salt okunur) + verilen proje ağacının ad haritası."""

    def __init__(self, e: str, taban: Path, proje: Path, K1) -> None:
        from karadul.reconstruction.gerikurma import goruntu as G
        from karadul.reconstruction.gerikurma import karsilastir_komut as kk
        an = S8_ANAHTARLARI[e]
        statik = sorted((taban / an).glob("ws/workspaces/*/*/static"))
        assert len(statik) == 1, statik
        ham = [p for p in (statik[0].parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
        assert len(ham) == 1, ham
        self.etiket, self.proje, self.ham = e, proje, ham[0]
        self.ozgun = kk.Nesne.oku(self.ham)
        self.goruntu = G.Goruntu(self.ozgun)
        self.onek = "_" if self.ozgun.bicim == "macho" else ""
        self.macho = self.ozgun.bicim == "macho"
        self.uclu = "arm64-apple-macos" if self.macho else "aarch64-unknown-linux-gnu"
        ad_adresi: dict[str, int] = {}
        cakisan: set[str] = set()
        for p in sorted((proje / "src").rglob("*.c")):
            for m in K1._ISLEV_BASLIGI.finditer(p.read_text(encoding="utf-8", errors="replace")):
                ad, adres = m.group(1), int(m.group(2), 16)
                if ad_adresi.setdefault(ad, adres) != adres:
                    cakisan.add(ad)
        for ad in cakisan:
            del ad_adresi[ad]
        self.ad_adresi = ad_adresi


def _gecenler(derlen: Path, e: str) -> dict[str, bool]:
    return {k["dosya"]: _gecti(k) for k in _jsonl(derlen / "K2" / e.replace("/", "__") / "dosyalar.jsonl")}


def komut_dav_sec(a: argparse.Namespace) -> int:
    """Örneklem: T2'de T0'a göre yeni geçen dosyaların BÜTÜN işlevleri + T0'da ve T2'de geçen, ``code``
    çağrısı taşıyan dosyaların işlevlerinden tohumlu örneklem (toplam en az ``DAV_EN_AZ``)."""
    import random
    K1 = _betik("k1_olc", "gktk2_k1_olc")
    t0d, t2d = Path(a.t0), Path(a.t2)
    proje_kok = Path(a.proje).expanduser().resolve()
    yeni, havuz = [], []
    for e, an in S8_ANAHTARLARI.items():
        g0, g2 = _gecenler(t0d, e), _gecenler(t2d, e)
        proje = proje_kok / an / "out" / "src"
        for dosya in sorted(g2):
            ilk = g0.get(dosya, False)
            if not g2[dosya]:
                continue
            metin = (proje / dosya).read_text(encoding="utf-8", errors="replace")
            islevler = [{"cikti": e, "dosya": dosya, "islev": m.group(1), "adres": m.group(2),
                         "boyut": int(m.group(3))} for m in K1._ISLEV_BASLIGI.finditer(metin)]
            if not ilk:
                cagri = code_cagrilari(metin)
                for x in islevler:
                    x.update(sinif="yeni_gecen", code_cagrisi=len(cagri),
                             argumanli_code_cagrisi=sum(1 for c in cagri if c["arguman"]))
                yeni += islevler
            elif code_cagrilari(metin):
                for x in islevler:
                    x["sinif"] = "ortak_code"
                havuz += islevler
    ek = max(a.en_az - len(yeni), a.ortak_en_az)
    ornek = random.Random(DAV_TOHUM).sample(havuz, min(ek, len(havuz)))
    secim = yeni + sorted(ornek, key=lambda x: (x["cikti"], x["dosya"], x["islev"]))
    ozet = {"tohum": DAV_TOHUM, "yeni_gecen_islev": len(yeni),
            "yeni_gecen_dosya": len({(x["cikti"], x["dosya"]) for x in yeni}),
            "ortak_code_havuzu_islev": len(havuz),
            "ortak_code_havuzu_dosya": len({(x["cikti"], x["dosya"]) for x in havuz}),
            "ortak_code_ornek": len(ornek), "toplam": len(secim), "secim": secim}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: v for k, v in ozet.items() if k != "secim"})
    return 0


def _onsoz(derlen: Path, e: str, dosya: str) -> Path:
    return derlen / "K2" / e.replace("/", "__") / "onsoz" / (hashlib.sha1(dosya.encode("utf-8")).hexdigest()[:20] + ".h")


def komut_dav_derle(a: argparse.Namespace) -> int:
    """K2 profili nesneleri (T0 ve T2; ürün kipi içerme düzeni) + K1'in beş profili (T2) ve
    ``bayt_es_bagli`` hükmü. Yazma yalnız ``--kok`` altına (korumalı düzen)."""
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    KA, CK, _ = _k2_modulleri()
    K1 = KA.K1
    secim = json.loads(Path(a.secim).read_text(encoding="utf-8"))["secim"]
    kok = Path(a.kok).expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    taban = Path(a.taban).expanduser().resolve()
    kollar = {"T0": (Path(a.t0_proje).expanduser().resolve(), Path(a.t0)),
              "T2": (Path(a.t2_proje).expanduser().resolve(), Path(a.t2))}
    ciktilar: dict[str, UrunCiktisi] = {}
    birimler: dict[tuple[str, str], dict] = {}
    t0 = time.time()
    for x in secim:
        anahtar = (x["cikti"], x["dosya"])
        if anahtar in birimler:
            continue
        e, dosya = anahtar
        kayit: dict = {"cikti": e, "dosya": dosya}
        for kol, (pk, dk) in kollar.items():
            proje = pk / S8_ANAHTARLARI[e] / "out" / "src"
            ek = [f"--target={'arm64-apple-macos' if e.startswith('mac/') else 'aarch64-unknown-linux-gnu'}",
                  *([] if e.startswith("mac/") else K1.ELF_EK_BAYRAKLARI), *KA.K2_PROFILI[1:],
                  *KA.kk.TANIMSIZ_DAVRANIS_BAYRAKLARI, f"-I{proje / 'include'}",
                  "-include", str(proje / "include" / "types.h"), "-include", str(_onsoz(dk, e, dosya)), "-std=c11"]
            hedef = kok / "k2" / kol / e.replace("/", "__") / f"{KA.birim_adi(dosya)}.o"
            tamam, hata, _ = CK.derle(kok, proje, CK.CLANG, KA.K2_PROFILI[0], [], dosya, hedef, tuple(ek))
            kayit[kol] = {"derlendi": tamam, "hata": hata[:300], "nesne": str(hedef),
                          "sha256": _sha(hedef.read_bytes()) if tamam else None}
        kayit["T0_T2_bayt_esit"] = kayit["T0"]["sha256"] is not None and kayit["T0"]["sha256"] == kayit["T2"]["sha256"]
        # K1: T2'nin beş profili
        proje = kollar["T2"][0] / S8_ANAHTARLARI[e] / "out" / "src"
        k1 = {}
        for p in K1.DERLEME_PROFILLERI:
            hedef = kok / "k1" / e.replace("/", "__") / p.lstrip("-") / f"{KA.birim_adi(dosya)}.o"
            ek = [f"--target={'arm64-apple-macos' if e.startswith('mac/') else 'aarch64-unknown-linux-gnu'}",
                  *([] if e.startswith("mac/") else K1.ELF_EK_BAYRAKLARI), f"-I{proje / 'include'}",
                  "-include", str(proje / "include" / "types.h"), "-include", str(_onsoz(kollar["T2"][1], e, dosya)),
                  "-std=c11"]
            tamam, hata, _ = CK.derle(kok, proje, CK.CLANG, p, [], dosya, hedef, tuple(ek))
            k1[p] = {"derlendi": tamam, "nesne": str(hedef), "hata": hata[:200]}
        kayit["k1_nesne"] = k1
        birimler[anahtar] = kayit
        print(f"{e} {dosya} T0={kayit['T0']['derlendi']} T2={kayit['T2']['derlendi']} "
              f"eşit={kayit['T0_T2_bayt_esit']} k1={sum(1 for v in k1.values() if v['derlendi'])}", flush=True)
    # K1 hükmü (işlev başına)
    k1_hukum = []
    for x in secim:
        e = x["cikti"]
        if e not in ciktilar:
            ciktilar[e] = UrunCiktisi(e, taban, kollar["T2"][0] / S8_ANAHTARLARI[e] / "out" / "src", K1)
        c = ciktilar[e]
        cozucu = kk.BagliCozucu(c.ozgun, c.ad_adresi, simge_oneki=c.onek)
        if not hasattr(c, "ozgun_komut"):
            c.ozgun_komut = kk.objdump_coz(c.ham, c.ozgun)
        og = c.ozgun.bagli_goruntu(int(x["adres"], 16) - cozucu.fark, x["boyut"], c.ozgun_komut)
        profiller = {}
        for p, v in birimler[(e, x["dosya"])]["k1_nesne"].items():
            if not v["derlendi"]:
                profiller[p] = {"hukum": "derlenmedi"}
                continue
            ag = kk.Nesne.oku(Path(v["nesne"])).islev(c.onek + x["islev"])
            if ag is None or og is None:
                profiller[p] = {"hukum": kk.HUKUMSUZ, "neden": "aday simgesi yok" if ag is None else "özgün yok"}
                continue
            h = kk.bayt_es_bagli(ag, og, cozucu)
            profiller[p] = {"hukum": h.hukum, "neden": h.neden}
        gecen = [p for p, h in profiller.items() if h["hukum"] == kk.GECTI]
        k1_hukum.append({**{k: x[k] for k in ("cikti", "dosya", "islev", "adres", "sinif")},
                         "k1": kk.GECTI if gecen else (kk.GECMEDI if any(h["hukum"] == kk.GECMEDI for h in profiller.values())
                                                      else "hükümsüz"),
                         "gecen_profil": gecen, "profiller": profiller})
    sayim = collections.Counter(f"{k['sinif']}:{k['k1']}" for k in k1_hukum)
    ozet = {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "birim": len(birimler),
            "T2_derlendi": sum(1 for b in birimler.values() if b["T2"]["derlendi"]),
            "T0_derlendi": sum(1 for b in birimler.values() if b["T0"]["derlendi"]),
            "T0_T2_bayt_esit": sum(1 for b in birimler.values() if b["T0_T2_bayt_esit"]),
            "k1": dict(sayim), "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(),
            "birimler": list(birimler.values()), "k1_hukum": k1_hukum}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: v for k, v in ozet.items() if k not in ("birimler", "k1_hukum")})
    return 0


def komut_dav_olc(a: argparse.Namespace) -> int:
    """K2 öykünmesi (Ghidra kuyruğundan): seçilen her işlev, T2 nesnesi ve (varsa) T0 nesnesi."""
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    KA, _, _ = _k2_modulleri()
    O = KA.O
    secim = json.loads(Path(a.secim).read_text(encoding="utf-8"))["secim"]
    derleme = json.loads(Path(a.derleme).read_text(encoding="utf-8"))
    nesne_yolu = {(b["cikti"], b["dosya"]): b for b in derleme["birimler"]}
    taban = Path(a.taban).expanduser().resolve()
    proje_kok = Path(a.t2_proje).expanduser().resolve()
    oyk = O.Oykunucu()
    ciktilar: dict[str, UrunCiktisi] = {}
    nesneler: dict[str, object] = {}
    kayitlar = []
    t0 = time.time()
    for x in secim:
        e = x["cikti"]
        if e not in ciktilar:
            ciktilar[e] = UrunCiktisi(e, taban, proje_kok / S8_ANAHTARLARI[e] / "out" / "src", KA.K1)
        c = ciktilar[e]
        b = nesne_yolu[(e, x["dosya"])]
        kayit = {k: x[k] for k in ("cikti", "dosya", "islev", "adres", "boyut", "sinif")}
        for kol in ("T0", "T2"):
            if not b[kol]["derlendi"]:
                kayit[kol] = {"hukum": None, "neden": "derlenmedi"}
                continue
            yol = b[kol]["nesne"]
            if yol not in nesneler:
                nesneler[yol] = kk.Nesne.oku(Path(yol))
            try:
                h, _ = O.urun_cifti(oyk, nesneler[yol], c.onek + x["islev"], c.goruntu, c.ad_adresi, c.onek,
                                    int(x["adres"], 16), x["boyut"])
            except Exception as exc:  # noqa: BLE001 — kayda geçer, sayımda "istisna" olarak ayrı
                h = O.CiftHukmu(O.HUKUMSUZ, f"istisna: {type(exc).__name__}: {exc}"[:200])
            s = h.sozluk()
            kayit[kol] = {k: s.get(k) for k in ("hukum", "neden", "kanal", "girdi", "ayrinti")}
        kayit["degisti"] = (kayit["T0"]["hukum"] is not None and kayit["T0"]["hukum"] != kayit["T2"]["hukum"])
        kayitlar.append(kayit)
        print(f"{e} {x['islev']} [{x['sinif']}] T0={kayit['T0']['hukum']} T2={kayit['T2']['hukum']} "
              f"{(kayit['T2'].get('neden') or '')[:70]}", flush=True)
    sayim = collections.Counter(f"{k['sinif']}:{k['T2']['hukum']}" for k in kayitlar)
    ozet = {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "islev": len(kayitlar),
            "T2_hukum": dict(sorted(sayim.items())),
            "T0_hukum_ortak": dict(collections.Counter(k["T0"]["hukum"] for k in kayitlar if k["sinif"] == "ortak_code")),
            "degisen": [{k: x[k] for k in ("cikti", "dosya", "islev")} | {"T0": x["T0"]["hukum"], "T2": x["T2"]["hukum"]}
                        for x in kayitlar if x["degisti"]],
            "fark_var": [{k: x[k] for k in ("cikti", "dosya", "islev", "sinif")} | {"neden": x["T2"]["neden"],
                                                                                   "ayrinti": x["T2"]["ayrinti"]}
                         for x in kayitlar if x["T2"]["hukum"] == O.FARK_VAR],
            "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI},
            "kod_sha256": {p: _sha((DEPO / p).read_bytes())[:16] for p in (
                "karadul/reconstruction/gerikurma/oykun.py", "karadul/reconstruction/gerikurma/yerlestir.py",
                "karadul/reconstruction/gerikurma/goruntu.py", "scripts/arge/gerikurma/k2_aday_olc.py")},
            "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(), "kayitlar": kayitlar}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: ozet[k] for k in ("islev", "T2_hukum", "T0_hukum_ortak", "degisen", "sure_sn")})
    print("fark_var:", [(f["cikti"], f["islev"], f["sinif"]) for f in ozet["fark_var"]])
    return 0


def komut_deney(a: argparse.Namespace) -> int:
    """P3 DUR incelemesi: ``fark_var`` veren işlevin tek değişkenli varyantları (``.c`` ya da birim
    önsözünde metin değişikliği), aynı K2 profili ve içerme düzeniyle derlenir ve öykünülür (Ghidra
    kuyruğundan). Varyant yalnız ``--kok`` altına yazılır; girdi ağaçları değişmez."""
    KA, CK, _ = _k2_modulleri()
    K1 = KA.K1
    O = KA.O
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    tanimlar = json.loads(Path(a.tanim).read_text(encoding="utf-8"))
    kok = Path(a.kok).expanduser().resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    taban = Path(a.taban).expanduser().resolve()
    proje_kok = Path(a.t2_proje).expanduser().resolve()
    derlen = Path(a.t2)
    oyk = O.Oykunucu()
    ciktilar: dict[str, UrunCiktisi] = {}
    sonuc = []
    for t in tanimlar:
        e, dosya = t["cikti"], t["dosya"]
        proje = proje_kok / S8_ANAHTARLARI[e] / "out" / "src"
        if e not in ciktilar:
            ciktilar[e] = UrunCiktisi(e, taban, proje, K1)
        c = ciktilar[e]
        metin = (proje / dosya).read_text(encoding="utf-8")
        onsoz = _onsoz(derlen, e, dosya).read_text(encoding="utf-8")
        for f, r in t.get("c", []):
            assert metin.count(f) == 1, (t["ad"], f)
            metin = metin.replace(f, r)
        for f, r in t.get("onsoz", []):
            assert onsoz.count(f) == 1, (t["ad"], f)
            onsoz = onsoz.replace(f, r)
        d = kok / t["ad"]
        d.mkdir(parents=True, exist_ok=True)
        (d / Path(dosya).name).write_text(metin, encoding="utf-8")
        (d / "onsoz.h").write_text(onsoz, encoding="utf-8")
        ek = [f"--target={c.uclu}", *([] if c.macho else K1.ELF_EK_BAYRAKLARI), *KA.K2_PROFILI[1:],
              *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI, f"-I{proje / 'include'}",
              "-include", str(proje / "include" / "types.h"), "-include", str(d / "onsoz.h"), "-std=c11"]
        hedef = d / "aday.o"
        tamam, hata, _ = CK.derle(kok, proje, CK.CLANG, KA.K2_PROFILI[0], [], str(d / Path(dosya).name), hedef,
                                  tuple(ek))
        kayit = {k: t[k] for k in ("ad", "cikti", "dosya", "islev", "aciklama")}
        if not tamam:
            kayit.update(hukum=None, neden=f"derlenmedi: {hata[:200]}")
        else:
            h, _ = O.urun_cifti(oyk, kk.Nesne.oku(hedef), c.onek + t["islev"], c.goruntu, c.ad_adresi, c.onek,
                                int(t["adres"], 16), t["boyut"])
            s = h.sozluk()
            kayit.update({k: s.get(k) for k in ("hukum", "neden", "kanal", "ayrinti")})
        sonuc.append(kayit)
        print(f"{t['ad']}: {kayit.get('hukum')} | {kayit.get('neden')} | {(kayit.get('ayrinti') or '')[:120]}",
              flush=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ GK-TK2: yükseltme sınıfı (P5)
_DAR = re.compile(r"^(?:unsigned |signed )?(?:char|short|_Bool|bool)$|^(?:u?int(?:8|16)_t)$")


def _ast_yurut(dugum, goruldu: set, sonuc: collections.Counter, ornek: list, dosya: str) -> None:
    if not isinstance(dugum, dict):
        return
    if dugum.get("kind") == "CallExpr" and dugum.get("inner"):
        cagrilan = dugum["inner"][0]
        konum = (((dugum.get("range") or {}).get("begin") or {}).get("offset"),
                 ((dugum.get("range") or {}).get("end") or {}).get("offset"))
        yeni = konum not in goruldu or konum == (None, None)
        goruldu.add(konum)
        if yeni and _code_tipli(cagrilan):
            args = dugum["inner"][1:]
            sonuc["cagri"] += 1
            sonuc["argumanli_cagri"] += bool(args)
            sinif = set()
            for arg in args:
                sonuc["arguman"] += 1
                if arg.get("kind") == "ImplicitCastExpr" and arg.get("inner"):
                    ic = arg["inner"][0]
                    ict = (ic.get("type") or {})
                    tip = ict.get("desugaredQualType") or ict.get("qualType") or ""
                    hedef = (arg.get("type") or {}).get("qualType", "")
                    if arg.get("castKind") == "FloatingCast" and tip == "float" and hedef == "double":
                        sonuc["float_arguman"] += 1
                        sinif.add("float")
                    elif arg.get("castKind") == "IntegralCast" and hedef == "int" and _DAR.match(tip.strip()):
                        sonuc["dar_tamsayi_arguman"] += 1
                        sinif.add("dar")
                        sonuc[f"dar:{ict.get('qualType')}"] += 1
            for s in sinif:
                sonuc[f"{s}_cagri"] += 1
                if len(ornek) < 40:
                    ornek.append({"dosya": dosya, "sinif": s,
                                  "satir": ((dugum.get("range") or {}).get("begin") or {}).get("line")})
    for alt_ in dugum.get("inner", []) or []:
        _ast_yurut(alt_, goruldu, sonuc, ornek, dosya)


def _code_tipli(d) -> bool:
    """Çağrılan ifadenin alt ağacında ``code`` adlı typedef'li bir tip var mı (``code *``, ``code **``)."""
    yigin = [d]
    while yigin:
        x = yigin.pop()
        if not isinstance(x, dict):
            continue
        q = (x.get("type") or {}).get("qualType", "")
        if re.search(r"\bcode\b", q):
            return True
        yigin.extend(x.get("inner", []) or [])
    return False


def komut_ast_say(a: argparse.Namespace) -> int:
    """T1 ürün kipi zincirinde (``types.h`` + K2 birim önsözü) argümanlı ``code`` çağrısı taşıyan
    dosyalar: derleyicinin eklediği örtük yükseltmeler. Yalnız ``-fsyntax-only``; çıktı saklanmaz."""
    proje_kok = Path(a.proje).expanduser().resolve()
    derlen = Path(a.derlen)
    top = collections.Counter()
    ornek: list = []
    sonuc = {"proje": str(proje_kok), "derlen": str(derlen), "ciktilar": {}}
    t0 = time.time()
    for e, an in S8_ANAHTARLARI.items():
        proje = proje_kok / an / "out" / "src"
        c = collections.Counter()
        for p in sorted((proje / "src").rglob("*.c")):
            metin = p.read_text(encoding="utf-8", errors="replace")
            if "code" not in metin or not any(x["arguman"] for x in code_cagrilari(metin)):
                continue
            dosya = p.relative_to(proje).as_posix()
            c["dosya"] += 1
            # İşlev başına süzgeç (dosyanın `// Function:` başlıkları; types.h / önsöz ağacı basılmaz);
            # aynı CallExpr iki süzgeçte görünürse (ad alt dizgisi) konumuyla bir kez sayılır.
            goruldu: set = set()
            for ad in sorted(set(_ISLEV_BASI.findall(metin))) or [""]:
                komut = ["/usr/bin/clang", "-fsyntax-only", "-std=c11", "-w", "-ferror-limit=0",
                         f"-I{proje / 'include'}", "-include", str(proje / "include" / "types.h"),
                         "-include", str(_onsoz(derlen, e, dosya)), "-Xclang", "-ast-dump=json",
                         *(["-Xclang", f"-ast-dump-filter={ad}"] if ad else []), str(p)]
                s = subprocess.run(komut, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
                                   cwd=str(proje), check=False)
                # -ast-dump-filter birden çok kök basar: ardışık JSON nesneleri
                dec = json.JSONDecoder()
                i, metin_ = 0, s.stdout
                while True:
                    while i < len(metin_) and metin_[i] not in "{":
                        i += 1
                    if i >= len(metin_):
                        break
                    try:
                        kok, i = dec.raw_decode(metin_, i)
                    except json.JSONDecodeError:
                        c["ayristirilamayan"] += 1
                        break
                    _ast_yurut(kok, goruldu, c, ornek, f"{e}:{dosya}")
        sonuc["ciktilar"][e] = dict(c)
        top.update({k: v for k, v in c.items() if not k.startswith("dar:")})
        top.update({k: v for k, v in c.items() if k.startswith("dar:")})
        print(e, dict(c), flush=True)
    sonuc["toplam"] = dict(top)
    sonuc["ornek"] = ornek
    sonuc["sure_sn"] = round(time.time() - t0, 1)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print("TOPLAM", dict(top))
    return 0


# ------------------------------------------------------------------ yoklama (hüküm 7; salt okunur)
_OLU_YORUM = re.compile(r"/\* OPAQUE_PRED: always-(?P<yon>true|false) \((?P<kural>\w+)\) — (?P<son>[^*]*)\*/")
_KOSUL = re.compile(r"\b(?:if|while)\s*\((.+?)\)\s*\{")


def _sol_belirtec(kosul: str, bas: int) -> tuple[str, str]:
    """Eşleşmenin başladığı yerdeki tam belirteç ve önündeki işleç bağlamı."""
    i = bas
    while i > 0 and (kosul[i - 1].isalnum() or kosul[i - 1] == "_"):
        i -= 1
    j = bas
    while j < len(kosul) and (kosul[j].isalnum() or kosul[j] == "_"):
        j += 1
    onu = kosul[max(0, i - 2):i]
    return kosul[i:j], onu


def _belirtec_sinifi(ad: str, onu: str) -> str:
    if re.match(r"^(DAT_|PTR_|_DAT_|UNK_)", ad):
        return "veri_simgesi"
    if onu.endswith("->") or onu.endswith("."):
        return "bellek_okumasi:uye"
    if onu.rstrip().endswith("*") or onu.endswith(")"):
        return "bellek_okumasi:dolayli"
    if re.match(r"^(local_|param_|[a-z]{1,3}Var\d|[a-z]{1,3}Stack_|in_|unaff_|extraout_)", ad):
        return "yerel_parametre_yazmac"
    if re.fullmatch(r"\d+|0x[0-9a-fA-F]+", ad):
        return "sabit"
    return "adli_tanimlayici"


def komut_yokla(a: argparse.Namespace) -> int:
    """S8 çıktısında "OPAQUE_PRED … DEAD CODE" yorumları: kural, eşleşmenin yeri, koşulun dayandığı değer.

    Ürün kodu değişmez; ``opaque_predicate.OpaquePredicateDetector``'ın kalıpları yalnız okunur."""
    from karadul.deobfuscators.opaque_predicate import OpaquePredicateDetector as Det
    kaliplar = {ad: k for k, ad in (*Det.ALWAYS_TRUE_PATTERNS, *Det.ALWAYS_FALSE_PATTERNS)}
    kok = Path(a.kok).expanduser()
    kayitlar = []
    for e, an in S8_ANAHTARLARI.items():
        proje = kok / an / "out" / "src"
        for p in sorted((proje / "src").rglob("*.c")):
            metin = p.read_text(encoding="utf-8", errors="replace")
            if "OPAQUE_PRED" not in metin:
                continue
            for no, satir in enumerate(metin.splitlines(), 1):
                m = _OLU_YORUM.search(satir)
                if not m:
                    continue
                kod = satir[:m.start()]
                k = _KOSUL.search(kod)
                kosul = k.group(1) if k else ""
                km = kaliplar[m.group("kural")].search(kosul) if kosul else None
                kayit = {"cikti": e, "dosya": p.relative_to(proje).as_posix(), "satir": no,
                         "yon": m.group("yon"), "kural": m.group("kural"), "kod": kod.strip()[:200]}
                if km is None:
                    kayit["eslesme"] = None
                else:
                    tam, onu = _sol_belirtec(kosul, km.start())
                    ad_ortasi = km.start() > 0 and (kosul[km.start() - 1].isalnum() or kosul[km.start() - 1] == "_")
                    kayit.update({"eslesme": km.group(0), "ad_ortasi": ad_ortasi, "tam_belirtec": tam,
                                  "belirtec_sinifi": _belirtec_sinifi(tam, onu)})
                kayitlar.append(kayit)
    olu = [k for k in kayitlar if k["yon"] == "false"]
    sonuc = {"kok": str(kok), "toplam_yorum": len(kayitlar),
             "yon_kural": dict(collections.Counter(f"{k['yon']}:{k['kural']}" for k in kayitlar)),
             "olu_kod": len(olu),
             "olu_kod_dosya": len({(k["cikti"], k["dosya"]) for k in olu}),
             "olu_kod_cikti": dict(collections.Counter(k["cikti"] for k in olu)),
             "olu_ad_ortasi": sum(1 for k in olu if k.get("ad_ortasi")),
             "olu_tam_belirtec": sum(1 for k in olu if k.get("ad_ortasi") is False),
             "olu_eslesmesiz": sum(1 for k in olu if k.get("eslesme") is None),
             "olu_belirtec_sinifi": dict(collections.Counter(k.get("belirtec_sinifi") for k in olu)),
             "olu_kural_ad_ortasi": dict(collections.Counter(f"{k['kural']}:{k.get('ad_ortasi')}" for k in olu)),
             "dogru_yorum_tam_belirtec": dict(collections.Counter(
                 f"{k['kural']}:{k.get('ad_ortasi')}" for k in kayitlar if k["yon"] == "true")),
             "kayitlar": kayitlar}
    import random
    orneklem = random.Random(20261202).sample(olu, min(20, len(olu)))
    sonuc["orneklem_20"] = orneklem
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({x: sonuc[x] for x in sonuc if x not in ("kayitlar", "orneklem_20")}, ensure_ascii=False))
    for k in orneklem:
        print(f"- {k['cikti']} {k['dosya']}:{k['satir']} [{k['kural']}] eşleşme={k.get('eslesme')!r} "
              f"belirteç={k.get('tam_belirtec')!r} ({k.get('belirtec_sinifi')}) :: {k['kod'][:150]}")
    return 0


# ------------------------------------------------------------------ GK-A kapısı (T5)
def komut_kapi(a: argparse.Namespace) -> int:
    """Önsöz kipi ölçümleri ↔ kapının tabanı, birim düzeyinde.

    Kapının kendi ``karsilastir``'ı önsöz metninin sha256'sı farklı olduğu için "karşılaştırılamaz"
    (2) döner. Burada koşulun ÖBÜR alanlarının eşitliği denetlenir; yalnız ``onsoz_sha256`` farklıysa
    aynı işlevle (``karsilastir_birimler``) geriye giden / kayıp / ilerleyen birimler sayılır."""
    spec = importlib.util.spec_from_file_location("gktk_gk_derlenebilirlik", Path(a.arac).expanduser())
    G = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(G)
    tb = json.loads(Path(a.taban).expanduser().read_text(encoding="utf-8"))["olcumler"]
    yeni: dict[str, dict] = {}
    for yol in a.olcum:
        yeni.update(G.olcum_birimleri(Path(yol).expanduser().resolve()))
    sonuc = {"taban": a.taban, "olcumler": a.olcum, "anahtarlar": {}}
    for an in sorted(k for k in tb if "|onsoz|" in k):
        if an not in yeni:
            sonuc["anahtarlar"][an] = {"durum": "ölçülmedi"}
            continue
        kt, ky = dict(tb[an]["kosul"]), dict(yeni[an]["kosul"])
        farkli_alan = sorted(x for x in set(kt) | set(ky) if kt.get(x) != ky.get(x))
        r = G.karsilastir_birimler(tb[an]["birimler"], yeni[an]["birimler"])
        tsay = collections.Counter(tb[an]["birimler"].values())
        ysay = collections.Counter(yeni[an]["birimler"].values())
        sonuc["anahtarlar"][an] = {
            "kosulun_farkli_alanlari": farkli_alan, "geriye": r["geriye"], "kayip": r["kayip"],
            "ilerleme": r["ilerleme"], "yeni_birim": r["yeni_birim"],
            "basamak_taban": dict(tsay), "basamak_yeni": dict(ysay),
            "dosya_gecen_K": [tb[an]["dosya_gecen_K"], yeni[an]["dosya_gecen_K"]]}
        print(f"{an}: koşul farkı {farkli_alan} · geriye {len(r['geriye'])} · kayıp {len(r['kayip'])} · "
              f"ilerleme {r['ilerleme']} · geçen K {tb[an]['dosya_gecen_K']} → {yeni[an]['dosya_gecen_K']}",
              flush=True)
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
    o = alt.add_parser("oynat")
    o.add_argument("--agac", required=True, help="ürün kodunun ağacı (karadul buradan yüklenir)")
    o.add_argument("--taban", required=True, help="S8 kökü (çalışma alanı + out/src; salt okunur)")
    o.add_argument("--kok", required=True, help="çıktı kökü")
    o.add_argument("--cikti", required=True)
    o.add_argument("--yalniz", action="append")
    o.add_argument("--klon", action="store_true")
    o.set_defaults(islem=komut_oynat)
    g = alt.add_parser("agac_kiyas")
    g.add_argument("--taban", required=True)
    g.add_argument("--yeni", required=True)
    g.add_argument("--cikti", required=True)
    g.set_defaults(islem=komut_agac_kiyas)
    d = alt.add_parser("derlen")
    d.add_argument("--kok", required=True, help="proje kökü: <kok>/<anahtar>/out/src")
    d.add_argument("--ws-kok", required=True, help="Ghidra dökümleri: <ws-kok>/<anahtar>/ws/workspaces/*/*/static")
    d.add_argument("--cikti", required=True)
    d.add_argument("--kol", default="K2")
    d.add_argument("--yalniz", action="append")
    d.add_argument("--is", dest="is_sayisi", type=int, default=4)
    d.add_argument("--dosya-zaman-asimi", type=int, default=60)
    d.add_argument("--ek-bayrak", action="append", help="yalnız ölçüm: temel bayraklara eklenir")
    d.set_defaults(islem=komut_derlen)
    for ad, islem in (("k2_derle", komut_k2_derle), ("k1_dort", komut_k1_dort)):
        x = alt.add_parser(ad)
        x.add_argument("--kok", required=True, help="derleme kökü (yazma yalnız buraya)")
        x.add_argument("--cikti", required=True)
        x.set_defaults(islem=islem)
    x = alt.add_parser("kapi")
    x.add_argument("--arac", required=True, help="gk_derlenebilirlik.py (dondurulmuş kopya)")
    x.add_argument("--taban", required=True)
    x.add_argument("--olcum", action="append", required=True)
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_kapi)
    x = alt.add_parser("dav_sec")
    x.add_argument("--t0", required=True, help="derlen T0 çıktısı")
    x.add_argument("--t2", required=True, help="derlen T2 çıktısı")
    x.add_argument("--proje", required=True, help="T2 klon kökü")
    x.add_argument("--en-az", type=int, default=DAV_EN_AZ)
    x.add_argument("--ortak-en-az", type=int, default=30)
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_dav_sec)
    x = alt.add_parser("dav_derle")
    x.add_argument("--secim", required=True)
    x.add_argument("--kok", required=True, help="nesne kökü (yazma yalnız buraya)")
    x.add_argument("--taban", required=True, help="S8 tabanı (özgün ikili; salt okunur)")
    x.add_argument("--t0-proje", required=True)
    x.add_argument("--t0", required=True, help="derlen T0 çıktısı (birim önsözleri)")
    x.add_argument("--t2-proje", required=True)
    x.add_argument("--t2", required=True, help="derlen T2 çıktısı (birim önsözleri)")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_dav_derle)
    x = alt.add_parser("dav_olc")
    x.add_argument("--secim", required=True)
    x.add_argument("--derleme", required=True)
    x.add_argument("--taban", required=True)
    x.add_argument("--t2-proje", required=True)
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_dav_olc)
    x = alt.add_parser("deney")
    x.add_argument("--tanim", required=True, help="varyant tanımları (JSON listesi)")
    x.add_argument("--kok", required=True)
    x.add_argument("--taban", required=True)
    x.add_argument("--t2-proje", required=True)
    x.add_argument("--t2", required=True, help="derlen T2 çıktısı (birim önsözleri)")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_deney)
    x = alt.add_parser("ast_say")
    x.add_argument("--proje", required=True, help="T1 klon kökü")
    x.add_argument("--derlen", required=True, help="derlen T1 çıktısı (birim önsözleri)")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_ast_say)
    x = alt.add_parser("donustur")
    x.add_argument("--kaynak", required=True, help="T1 klon kökü (<kok>/<anahtar>/out/src)")
    x.add_argument("--hedef", required=True, help="T2 klon kökü")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_donustur)
    x = alt.add_parser("cagri_say")
    x.add_argument("--kok", required=True, help="S8 kökü")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_cagri_say)
    x = alt.add_parser("yokla")
    x.add_argument("--kok", required=True, help="S8 kökü")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_yokla)
    x = alt.add_parser("k2_olc")
    x.add_argument("--kok", required=True)
    x.add_argument("--derleme", required=True, help="k2_derle çıktısı")
    x.add_argument("--cikti", required=True)
    x.set_defaults(islem=komut_k2_olc)
    k = alt.add_parser("kiyas")
    k.add_argument("--once", required=True)
    k.add_argument("--sonra", required=True)
    k.add_argument("--kol", default="K2")
    k.add_argument("--cikti", required=True)
    k.set_defaults(islem=komut_kiyas)
    a = ap.parse_args(argv)
    return a.islem(a)


if __name__ == "__main__":
    sys.exit(main())
