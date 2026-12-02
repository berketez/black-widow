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
    kok = Path(a.kok).expanduser().resolve()
    ws_kok = Path(a.ws_kok).expanduser().resolve()
    cikti = Path(a.cikti).expanduser().resolve()
    for girdi in (kok, ws_kok):
        if cikti == girdi or girdi in cikti.parents:
            raise SystemExit("çıktı girdi kökünün içinde olamaz")
    cikti.mkdir(parents=True, exist_ok=True)
    args = SimpleNamespace(is_sayisi=a.is_sayisi, dosya_zaman_asimi=a.dosya_zaman_asimi)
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
    d.set_defaults(islem=komut_derlen)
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
