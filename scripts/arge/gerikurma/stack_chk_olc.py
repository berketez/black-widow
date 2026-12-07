#!/usr/bin/env python3
"""S-1 ölçüm betiği: ``__stack_chk_fail`` çağrı metni, derlenebilirlik ve decompile metni farkı.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/S1.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/S-1_on_kayit.md``. Var olan ölçüm betikleri YALNIZ içe aktarılır
(``urun_onsoz_olc.py`` kolları ve girdileri, ``temel_kitaplik_olc.py``'nin sınıflayıcıları).

Alt komutlar (girdi kökleri salt okunur; çıktı ``--cikti`` altında; çıktı kökü girdi köklerinin ve
``ANA/``'nın içinde olamaz):

* ``kalip --kol AD=<S8 kökü> …``: ham decompile'da (``static/ghidra_output/decompiled``) ve ürün
  kodunda (``out/src``) ``__stack_chk_fail`` çağrı deyimleri: argüman sayısı, biçimlenmiş kalıp, ELF /
  Mach-O ayrı. Kendi denetimi: koşunun dar kapı raporu (``ghidra_output/stack_chk_imzasi.json``) ve
  ``ghidra_imza_isleme.json``'ın YOKLUĞU (o raporun varlığı ``c_namer``'da imza işleme kipini açar).
* ``donmez --kok <S8 kökü>``: öneri sayımı — tablodaki öbür dönmez adlara giden çağrı deyimlerinde
  argüman sayısı ↔ belgeli parametre sayısı (aynı artık argüman kalıbı başka adda var mı).
* ``tek --olcum <urun_onsoz_olc çıktısı> --s8-taban <T>``: K4P / K5P'de bütün hataları ``__stack_chk_fail``
  argüman fazlası olan ve ilk hatası bu olan dosyalar (GK-KT2'nin tanımı + çağrı satırı tanımı).
* ``kiyas --once <kök> --sonra <kök>``: K4P / K5P (ya da ``urun`` kayıtları) önce → sonra: kazanılan ve
  DÜŞEN dosyalar; düşenin ilk hatası.
* ``metin --a <S8 kökü> --b <S8 kökü>``: ham decompile işlev işlev: işlev kümesi / boy farkı; metni
  eşit, yalnız ``__stack_chk_fail`` çağrı satırı farklı, başka satır da farklı (sınıf ve örnek adres).
* ``donus --a <S8 kökü> --b <S8 kökü>``: Debian ikililerinde dönüş tipi değişen işlevler ↔ kaynaktaki
  dönüş (dbgsym DWARF; ``imza_isleme_olc.dwarf_donusleri``): ``void`` → değer doğru mu, 16 baytlık dönüş
  kaynakta 16 bayt mı.
* ``urun --kok <S8 kökü> --kip onsoz|donusum --hedef <dizin>``: ürünün ``geri_kurma`` adımının
  (``birim.yaz``) APFS klonunda Ghidra'sız yeniden oynatması (GK-M2'nin ``yeniden_m2.py`` düzeni) ve
  ürünün ``compile_commands.json`` komutlarıyla (``-c`` → ``-fsyntax-only``) derlenen dosya.

Hiçbir hedef ikili çalıştırılmaz; derleyici yalnız ``-fsyntax-only``.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

_TKO = DEPO / "scripts" / "arge" / "gerikurma" / "temel_kitaplik_olc.py"
_spec = importlib.util.spec_from_file_location("s1_tko", _TKO)
TK = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = TK
assert _spec.loader is not None
_spec.loader.exec_module(TK)
U = TK.U   # urun_onsoz_olc (aynı modül nesnesi)

DALGA1 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23"
ANA = DALGA1 / "ANA"
S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")
KIYAS_KOLLARI = ("K4P", "K5P")
STACK_CHK_RAPORU = "stack_chk_imzasi.json"       # karadul.ghidra.imza_isleme.STACK_CHK_RAPORU
IMZA_ISLEME_RAPORU = "ghidra_imza_isleme.json"   # karadul.reconstruction.c_namer.IMZA_ISLEME_RAPORU
ES_ZAMANLI_DERLEME = TK.IS_SAYISI   # eşzamanlı clang en çok 4 (temel_kitaplik_olc ile aynı)

CAGRI_RE = re.compile(r"(?<![\w])(_{2,3}stack_chk_fail)\s*\(")
GUARD_RE = re.compile(r"_*_stack_chk_guard\b")


# ---------------------------------------------------------------------------
# ortak
# ---------------------------------------------------------------------------
class CiktiHatasi(SystemExit):
    """Çıktı / hedef denetimi hatası: ileti stderr'e, çıkış kodu açıkça 2 (S-2c hüküm 8: sıfır dışı).

    ``SystemExit(<ileti>)`` de 1 ile çıkar; kod burada sabitlenir ki betiği ``main()`` ile çağıran ya da
    ``SystemExit``'i yakalayan sarmalayıcı (``code``'u sayı bekleyen) da başarısız sonuç görsün.
    """

    CIKIS_KODU = 2

    def __init__(self, ileti: str) -> None:
        print(ileti, file=sys.stderr, flush=True)
        super().__init__(self.CIKIS_KODU)
        self.ileti = ileti

    def __str__(self) -> str:
        return self.ileti


def cikti_denetle(cikti: Path, *girdiler: Path) -> Path:
    """Çıktı kökü ``ANA/``'nın ve girdi köklerinin dışında olmalı (§14); değilse ``CiktiHatasi``."""
    c = Path(cikti).expanduser().resolve()
    for g in (ANA, *girdiler):
        g = Path(g).expanduser().resolve()
        if c == g or g in c.parents:
            raise CiktiHatasi(f"çıktı dizini girdi kökünün içinde olamaz: {c} ({g})")
    return c


def _yaz(cikti: Path, ad: str, veri, uzerine: bool) -> Path:
    yol = cikti / "ozet" / ad
    if yol.exists() and not uzerine:
        raise CiktiHatasi(f"dosya var, üstüne yazılmadı (--uzerine-yaz): {yol}")
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return yol


def kunye() -> dict:
    def git(*a):
        return subprocess.run(["git", "-C", str(DEPO), *a], capture_output=True, text=True).stdout.strip()
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "git_head": git("rev-parse", "HEAD"),
            "git_temiz": git("status", "--porcelain", "--untracked-files=no") == "",
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip()}


def statik_dizin(kok: Path, a: str) -> Path | None:
    adaylar = sorted((kok / a / "ws").glob("workspaces/*/*/static"))
    return adaylar[0] if adaylar else None


def bicim(a: str) -> str:
    return "macho" if a.startswith("mac/") else "elf"


# ---------------------------------------------------------------------------
# çağrı deyimleri
# ---------------------------------------------------------------------------
def argumanlar(metin: str, ac: int) -> list[str] | None:
    """``metin[ac] == '('``; üst düzey virgülle bölünmüş argümanlar (kapanmazsa None)."""
    d, cur, parca = 0, "", []
    for i in range(ac, len(metin)):
        ch = metin[i]
        if ch in "([{":
            d += 1
            if d == 1:
                continue
        elif ch in ")]}":
            d -= 1
            if d == 0:
                if cur.strip() or parca:
                    parca.append(cur.strip())
                return parca
        if ch == "," and d == 1:
            parca.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return None


def arguman_bicimi(x: str) -> str:
    if x == "void":
        return "void"
    if re.fullmatch(r"&\s*" + GUARD_RE.pattern, x):
        return "&G"
    if re.fullmatch(r"0|0x0|\(\w+\)0", x):
        return "0"
    if re.search(r"-\s*" + GUARD_RE.pattern + r"\s*$", x):
        return "L - G"
    if GUARD_RE.search(x):
        return "G~"
    return "V"


def cagri_deyimleri(metin: str) -> list[tuple[int, list[str] | None, str]]:
    """(satır no, argümanlar, satır) — satırı adla başlayan çağrı deyimleri (tanım / bildirim değil)."""
    sonuc = []
    satir_bas = [0]
    for m in re.finditer("\n", metin):
        satir_bas.append(m.end())
    import bisect
    for m in CAGRI_RE.finditer(metin):
        no = bisect.bisect_right(satir_bas, m.start()) - 1
        bas = satir_bas[no]
        if metin[bas:m.start()].strip():
            continue   # satır adla başlamıyor: tanım, bildirim ya da ifade içi
        son = metin.find("\n", m.start())
        satir = metin[bas:son if son >= 0 else len(metin)]
        sonuc.append((no + 1, argumanlar(metin, m.end() - 1), satir))
    return sonuc


def _c_dosyalari(dizin: Path) -> list[Path]:
    return sorted(dizin.rglob("*.c")) if dizin.is_dir() else []


def kalip_say(kok: Path, a: str) -> dict:
    st = statik_dizin(kok, a)
    sonuc: dict = {"bicim": bicim(a), "statik": str(st) if st else None}
    for yer, dizin in (("ham", st / "ghidra_output" / "decompiled" if st else None),
                       ("urun", kok / a / "out" / "src")):
        argc = collections.Counter()
        kalip = collections.Counter()
        dosya = 0
        for p in _c_dosyalari(dizin) if dizin else []:
            dz = cagri_deyimleri(p.read_text(encoding="utf-8", errors="replace"))
            if dz:
                dosya += 1
            for _, args, _s in dz:
                n = None if args is None else len([x for x in args if x != "void"])
                argc["?" if n is None else (str(n) if n < 4 else "4+")] += 1
                kalip["(" + ",".join(arguman_bicimi(x) for x in args) + ")" if args is not None else "?"] += 1
        sonuc[yer] = {"cagri": sum(argc.values()), "argumanli": sum(v for k, v in argc.items() if k != "0"),
                      "arguman_sayisi": dict(sorted(argc.items())), "kalip": dict(kalip.most_common(12)),
                      "dosya": dosya}
    rap = st / "ghidra_output" / STACK_CHK_RAPORU if st else None
    sonuc["kapi_raporu"] = json.loads(rap.read_text(encoding="utf-8")) if rap and rap.is_file() else None
    sonuc["imza_isleme_raporu_var"] = bool(st and (st / IMZA_ISLEME_RAPORU).exists())
    return sonuc


def komut_donmez(args) -> int:
    """Öneri sayımı: tablodaki öbür dönmez adlara giden çağrı deyimlerinde argüman sayısı ↔ tablo kaydı."""
    from karadul.reconstruction.gerikurma import imza_tablosu as T

    kok = args.kok.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, kok)
    adlar = sorted(T.DONMEYEN_ADLAR - {"__stack_chk_fail"})
    sonuc: dict = {"kunye": kunye(), "kok": str(kok), "adlar": {}}
    for ad in adlar:
        k = T.TABLO[ad]
        sayac = collections.Counter()
        tasiyan = collections.Counter()
        for a in args.yalniz or S8:
            st = statik_dizin(kok, a)
            if st is None:
                continue
            yazim = "_" + ad if bicim(a) == "macho" else ad
            desen = re.compile(r"(?<![\w])" + re.escape(yazim) + r"\s*\(")
            for p in _c_dosyalari(st / "ghidra_output" / "decompiled"):
                s = p.read_text(encoding="utf-8", errors="replace")
                for m in desen.finditer(s):
                    bas = s.rfind("\n", 0, m.start()) + 1
                    if s[bas:m.start()].strip() not in ("",):
                        continue
                    args_ = argumanlar(s, m.end() - 1)
                    if args_ is None:
                        continue
                    n = len([x for x in args_ if x != "void"])
                    sinif = ("degisken" if k.degisken and n >= k.parametre_sayisi else
                             "esit" if n == k.parametre_sayisi else
                             "fazla" if n > k.parametre_sayisi else "eksik")
                    sayac[sinif] += 1
                    if sinif == "fazla":
                        tasiyan[a] += 1
        sonuc["adlar"][ad] = {"belgeli_parametre": k.parametre_sayisi, "degisken": k.degisken,
                              "cagri": dict(sayac), "fazla_ikili": dict(tasiyan)}
        if sum(sayac.values()):
            print(ad, dict(sayac), flush=True)
    sonuc["fazla_toplam"] = sum(v["cagri"].get("fazla", 0) for v in sonuc["adlar"].values())
    print("fazla argümanlı dönmez çağrı (stack_chk dışı):", sonuc["fazla_toplam"], flush=True)
    _yaz(cikti, f"donmez_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


def tanim_donusu(c: str) -> str | None:
    """Ham decompile tanımının dönüş tipi metni (boşluklar tekleştirilmiş); bulunamazsa None."""
    i = c.find("\n{")
    bas = c[:i] if i >= 0 else c
    satirlar = [s for s in bas.splitlines() if s.strip() and not s.startswith(("//", "/*", " ", "\t"))]
    t = next((s for s in satirlar if "(" in s), None)
    if t is None:
        return None
    on = t[:t.find("(")].strip()
    return " ".join(on.rsplit(None, 1)[0].split()) if " " in on else None


def donus_degisimi_sinifi(once: str | None, sonra: str | None, dw: dict | None) -> str:
    """K → A dönüş tipi değişiminin DWARF'a göre sınıfı (ölçüt: void mi, boy)."""
    if dw is None:
        return "dwarf_yok"
    if dw.get("void") is None:
        return "dwarf_kopuk"
    if sonra and "[16]" in sonra:
        if dw["void"]:
            return "16:kaynak_void"
        return "16:dogru" if dw.get("boy") == 16 else f"16:kaynak_boy_{dw.get('boy')}"
    if once == "void" and sonra != "void":
        return "void_to_deger:dogru" if not dw["void"] else "void_to_deger:kaynak_void"
    if sonra == "void" and once != "void":
        return "deger_to_void:dogru" if dw["void"] else "deger_to_void:kaynak_deger"
    return "deger_to_deger"


def komut_donus(args) -> int:
    """Debian ikililerinde K → A dönüş tipi değişen işlevler ↔ kaynaktaki dönüş (dbgsym DWARF)."""
    io = importlib.util.spec_from_file_location("s1_io", DEPO / "scripts" / "arge" / "gerikurma" / "imza_isleme_olc.py")
    IO = importlib.util.module_from_spec(io)
    sys.modules[io.name] = IO
    io.loader.exec_module(IO)
    ka, kb = args.a.expanduser().resolve(), args.b.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, ka, kb)
    esleme = json.loads(Path(IO.DBGSYM_ESLEME).read_text(encoding="utf-8"))
    sonuc: dict = {"kunye": kunye(), "a": str(ka), "b": str(kb), "ikili": {}}
    top = collections.Counter()
    for a in args.yalniz or [x for x in S8 if x.startswith("debian/")]:
        sa, sb = statik_dizin(ka, a), statik_dizin(kb, a)
        if sa is None or sb is None or a not in esleme:
            continue
        (ma, _), (mb, _) = _islevler(sa), _islevler(sb)
        dw_ham = IO.dwarf_donusleri(Path(esleme[a]["debug"]))
        adresler = {int(x, 16) for x in ma}
        ofset = max((0, 0x100000), key=lambda o: sum(1 for x in dw_ham if x + o in adresler))
        dw = {x + ofset: g for x, g in dw_ham.items()}
        sinif = collections.Counter()
        for ad in sorted(set(ma) & set(mb)):
            x, y = tanim_donusu(ma[ad]), tanim_donusu(mb[ad])
            if x == y:
                continue
            sinif[donus_degisimi_sinifi(x, y, dw.get(int(ad, 16)))] += 1
        sonuc["ikili"][a] = dict(sinif)
        top.update(sinif)
        print(a, dict(sinif), flush=True)
    sonuc["toplam"] = dict(sorted(top.items()))
    print("TOPLAM", sonuc["toplam"], flush=True)
    _yaz(cikti, f"donus_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


def komut_kalip(args) -> int:
    girdiler = [(k.split("=", 1)[0], Path(k.split("=", 1)[1]).expanduser().resolve()) for k in args.kol]
    cikti = cikti_denetle(args.cikti, *(p for _, p in girdiler))
    sonuc = {"kunye": kunye(), "kollar": {}}
    for ad, kok in girdiler:
        ik = {a: kalip_say(kok, a) for a in (args.yalniz or S8) if (kok / a).is_dir()}
        top = {}
        for b in ("elf", "macho"):
            for yer in ("ham", "urun"):
                v = [x[yer] for x in ik.values() if x["bicim"] == b]
                top[f"{b}_{yer}"] = {"cagri": sum(x["cagri"] for x in v), "argumanli": sum(x["argumanli"] for x in v)}
        kalip_top = collections.Counter()
        for x in ik.values():
            if x["bicim"] == "elf":
                kalip_top.update(x["ham"]["kalip"])
        top["elf_ham_kalip"] = dict(kalip_top.most_common(12))
        top["kapi_raporu_olan"] = sum(1 for x in ik.values() if x["kapi_raporu"])
        top["imza_isleme_raporu_olan"] = sum(1 for x in ik.values() if x["imza_isleme_raporu_var"])
        sonuc["kollar"][ad] = {"kok": str(kok), "ikili": ik, "toplam": top}
        print(ad, json.dumps(top, ensure_ascii=False), flush=True)
    _yaz(cikti, f"kalip_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


# ---------------------------------------------------------------------------
# tek: bütün / ilk hatası __stack_chk_fail argüman fazlası olan dosyalar
# ---------------------------------------------------------------------------
def hata_sinifi(satir: str, h: dict) -> str:
    if CAGRI_RE.search(satir) and h.get("sinif") == "cagri_tip" and h.get("kalip", "").startswith("too many arguments"):
        return "fail_arguman_fazlasi"
    if TK.GUARD_RE.search(satir):
        return "guard:" + TK.guard_sinifi(satir, h)
    return "diger"


def komut_tek(args) -> int:
    olcum = args.olcum.expanduser().resolve()
    taban = args.s8_taban.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, olcum, taban)
    sonuc = {"kunye": kunye(), "olcum": str(olcum), "s8_taban": str(taban), "kollar": {}}
    for kol in KIYAS_KOLLARI:
        tek, ilk, satir_say, kesik = collections.Counter(), collections.Counter(), collections.Counter(), 0
        for g in U.girdiler(Path("/yok"), None, taban):
            birimler = U.OO.birimleri_oku(g.proje)
            kayitlar, _, kd = TK.kol_kaydi(olcum, kol, g.etiket)
            for r in kayitlar:
                if r.get("durum") != "tamam" or not r.get("hata_K"):
                    continue
                if r["hata_K"] > len(r.get("hatalar", [])):
                    kesik += 1
                    continue
                satirlar = TK.birim_metni(birimler, kd, r["dosya"]).splitlines()
                sn = []
                for h in r["hatalar"]:
                    s = satirlar[h["satir"] - 1] if h.get("yer") == "kendi" and 0 < h.get("satir", 0) <= len(satirlar) else ""
                    sn.append(hata_sinifi(s, h))
                satir_say.update(sn)
                if sn and all(c == "fail_arguman_fazlasi" for c in sn):
                    tek[g.etiket] += 1
                if sn and sn[0] == "fail_arguman_fazlasi":
                    ilk[g.etiket] += 1
        sonuc["kollar"][kol] = {"butun_hatalari_fail_argumani": dict(tek), "toplam": sum(tek.values()),
                                "ilk_hatasi_fail_argumani": dict(ilk), "ilk_toplam": sum(ilk.values()),
                                "hata_satiri_sinifi": dict(satir_say.most_common()), "hata_listesi_kesik_dosya": kesik}
        print(kol, sum(tek.values()), sum(ilk.values()), satir_say.get("fail_arguman_fazlasi"), flush=True)
    _yaz(cikti, f"tek_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


# ---------------------------------------------------------------------------
# kiyas: kazanılan / düşen dosyalar
# ---------------------------------------------------------------------------
def _gecen_kol(kok: Path, kol: str) -> dict[str, set[str]]:
    sonuc = {}
    for d in sorted((kok / kol).iterdir()) if (kok / kol).is_dir() else []:
        if (d / "dosyalar.jsonl").is_file():
            sonuc[d.name] = TK.gecen(TK._jsonl(d / "dosyalar.jsonl"))
    return sonuc


def _gecen_urun(json_yolu: Path) -> dict[str, set[str]]:
    v = json.loads(json_yolu.read_text(encoding="utf-8"))
    return {a: set(x["gecen_dosyalar"]) for a, x in v["ikili"].items()}


def komut_kiyas(args) -> int:
    once, sonra = args.once.expanduser().resolve(), args.sonra.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, once, sonra)
    sonuc = {"kunye": kunye(), "once": str(once), "sonra": str(sonra), "kollar": {}}
    kollar = [("urun", None)] if once.suffix == ".json" else [(k, k) for k in KIYAS_KOLLARI]
    for ad, kol in kollar:
        g1 = _gecen_urun(once) if kol is None else _gecen_kol(once, kol)
        g2 = _gecen_urun(sonra) if kol is None else _gecen_kol(sonra, kol)
        ikili = {}
        for a in sorted(set(g1) | set(g2)):
            x, y = g1.get(a, set()), g2.get(a, set())
            ikili[a] = {"once": len(x), "sonra": len(y), "kazanilan": sorted(y - x), "dusen": sorted(x - y)}
        top = {k: sum(v[k] for v in ikili.values()) for k in ("once", "sonra")}
        top["kazanilan"] = sum(len(v["kazanilan"]) for v in ikili.values())
        top["dusen"] = sum(len(v["dusen"]) for v in ikili.values())
        sonuc["kollar"][ad] = {"toplam": top, "ikili": ikili}
        print(ad, top, flush=True)
    _yaz(cikti, f"kiyas_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


# ---------------------------------------------------------------------------
# metin: __stack_chk_fail dışındaki decompile metni farkı
# ---------------------------------------------------------------------------
def _islevler(st: Path) -> tuple[dict[str, str], dict[str, int]]:
    metin = {}
    for p in sorted((st / "ghidra_output" / "decompiled").glob("*.c")):
        s = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^// Address:\s+(\S+)", s, re.M)
        if m:
            metin[m.group(1)] = s
    boy = {}
    for f in json.loads((st / "ghidra_functions.json").read_text(encoding="utf-8"))["functions"]:
        boy[f["address"]] = f.get("size")
    return metin, boy


def cagrisiz(s: str) -> str:
    """``__stack_chk_fail`` çağrı deyimlerinin argüman listesi boşaltılmış metin."""
    parcalar, son = [], 0
    for m in CAGRI_RE.finditer(s):
        bas = s.rfind("\n", 0, m.start()) + 1
        if s[bas:m.start()].strip():
            continue
        ac = m.end() - 1
        d, i = 0, ac
        while i < len(s):
            d += s[i] == "("
            d -= s[i] == ")"
            if d == 0:
                break
            i += 1
        parcalar.append(s[son:ac] + "()")
        son = i + 1
    parcalar.append(s[son:])
    return "".join(parcalar)


def _satir_farki(a: str, b: str) -> int:
    import difflib
    return sum(1 for x in difflib.ndiff(a.splitlines(), b.splitlines()) if x[:1] in "+-")


#: Koruma karşılaştırmasının iki yazımı: ``X - ___stack_chk_guard == 0`` ↔ ``X == ___stack_chk_guard``
#: (fark değeri çağrının argümanı olmayınca decompile çıkarmayı sadeleştiriyor; anlam aynı).
_KORUMA_RE = re.compile(r"([\w\[\]\.>-]+?)\s+-\s+(_*_stack_chk_guard)\s*(==|!=)\s*0\b")


def kanonik(s: str) -> str:
    """Çağrı argümanları boşaltılmış, koruma karşılaştırması tek yazıma indirilmiş metin."""
    s = cagrisiz(s)
    s = re.sub(r"(_{2,3}stack_chk_fail\(\))\s*;", r"\1;", s)
    return _KORUMA_RE.sub(lambda m: f"{m.group(1)} {m.group(3)} {m.group(2)}", s)


def satir_sinifi(satir: str) -> str:
    """Değişen satırın sınıfı: tanım satırı, ``return``, yerel bildirim ya da öbürü."""
    t = satir.strip()
    if not t:
        return "bos"
    if not satir.startswith((" ", "\t")) and "(" in t and not t.endswith(";"):
        return "tanim_satiri"
    if t.startswith("return"):
        return "return"
    if re.fullmatch(r"[\w\s\*\[\]]+\s\**\w+(\s*\[\w*\])?;", t) and "=" not in t:
        return "yerel_bildirim"
    if t.startswith(("/*", "//")):
        return "yorum"
    return "diger"


def fark_siniflari(a: str, b: str) -> list[str]:
    import difflib
    return sorted({satir_sinifi(x[2:]) for x in difflib.ndiff(a.splitlines(), b.splitlines())
                   if x[:1] in "+-"} - {"bos"})


def komut_metin(args) -> int:
    ka, kb = args.a.expanduser().resolve(), args.b.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, ka, kb)
    sonuc = {"kunye": kunye(), "a": str(ka), "b": str(kb), "ikili": {}}
    for a in args.yalniz or S8:
        sa, sb = statik_dizin(ka, a), statik_dizin(kb, a)
        if sa is None or sb is None:
            continue
        (ma, ba), (mb, bb) = _islevler(sa), _islevler(sb)
        ortak = sorted(set(ma) & set(mb))
        sinif = collections.Counter()
        fark_bilesimi = collections.Counter()
        baska = []
        for ad in ortak:
            x, y = ma[ad], mb[ad]
            if x == y:
                sinif["esit"] += 1
            elif cagrisiz(x) == cagrisiz(y):
                sinif["yalniz_cagri_satiri"] += 1
            elif kanonik(x) == kanonik(y):
                sinif["yalniz_cagri_ve_koruma_karsilastirmasi"] += 1
            else:
                sinif["baska_satir"] += 1
                fs = fark_siniflari(kanonik(x), kanonik(y))
                fark_bilesimi["+".join(fs)] += 1
                baska.append({"adres": ad, "satir_farki": _satir_farki(kanonik(x), kanonik(y)), "siniflar": fs,
                              "stack_chk_var": bool(CAGRI_RE.search(x) or CAGRI_RE.search(y))})
        sinif.update({"fark_bilesimi:" + k: v for k, v in fark_bilesimi.items()})
        ortak_boy = set(ba) & set(bb)
        sonuc["ikili"][a] = {
            "islev_a": len(ba), "islev_b": len(bb), "yalniz_a": len(set(ba) - set(bb)), "yalniz_b": len(set(bb) - set(ba)),
            "boy_degisen": sum(1 for x in ortak_boy if ba[x] != bb[x]), "decompile_ortak": len(ortak),
            "decompile_yalniz_a": len(set(ma) - set(mb)), "decompile_yalniz_b": len(set(mb) - set(ma)),
            "sinif": dict(sinif), "baska_satir": baska}
        print(a, {k: v for k, v in sonuc["ikili"][a].items() if k != "baska_satir"}, flush=True)
    top = collections.Counter()
    for v in sonuc["ikili"].values():
        for k in ("islev_a", "islev_b", "yalniz_a", "yalniz_b", "boy_degisen", "decompile_ortak",
                  "decompile_yalniz_a", "decompile_yalniz_b"):
            top[k] += v[k]
        top.update(v["sinif"])
        top["baska_satir_stack_chk_var"] += sum(1 for x in v["baska_satir"] if x["stack_chk_var"])
    sonuc["toplam"] = dict(top)
    print("TOPLAM", dict(top), flush=True)
    _yaz(cikti, f"metin_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


# ---------------------------------------------------------------------------
# urun: ürünün geri_kurma adımı (yeniden oynatma) + ürünün derleme komutları
# ---------------------------------------------------------------------------
def _soz_dizimi(k: dict) -> list[str]:
    arg = list(k["arguments"]) if "arguments" in k else k["command"].split()
    arg = ["-fsyntax-only" if x == "-c" else x for x in arg]
    if "-o" in arg:
        i = arg.index("-o")
        del arg[i:i + 2]
    return arg


def _derle(k: dict) -> tuple[str, bool]:
    """(dosyanın mutlak yolu, geçti mi); ``file`` göreliyse ``directory``'ye göre."""
    yol = os.path.normpath(os.path.join(k["directory"], k["file"]))
    try:
        r = subprocess.run(_soz_dizimi(k), cwd=k["directory"], capture_output=True, timeout=120)
        return yol, r.returncode == 0
    except subprocess.TimeoutExpired:
        return yol, False


def komut_urun(args) -> int:
    from karadul.reconstruction.gerikurma import birim as BR

    assert Path(BR.__file__).resolve().is_relative_to(DEPO), BR.__file__
    kok = args.kok.expanduser().resolve()
    hedef = cikti_denetle(args.hedef, kok)
    cikti = cikti_denetle(args.cikti, kok)
    sonuc = {"kunye": kunye(), "kok": str(kok), "kip": args.kip, "birim_py": BR.__file__, "ikili": {}}
    for a in args.yalniz or S8:
        st = statik_dizin(kok, a)
        h = hedef / a
        hs = h / "ws" / "workspaces" / "x" / "1" / "static"
        if (h / "out").exists():
            raise CiktiHatasi(f"hedef var: {h / 'out'}")
        (h / "out").mkdir(parents=True)
        hs.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(kok / a / "out" / "src"), str(h / "out" / "src")], check=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(st), str(hs)], check=True)
        proje = h / "out" / "src"
        t0 = time.monotonic()
        ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul()) if args.kip == "donusum" else None
        kayit = BR.yaz(proje, BR.girdi_oku(proje, hs), ayar)
        sure_yaz = time.monotonic() - t0
        cc = json.loads((proje / BR.DIZIN / BR.KOMUT_DOSYASI).read_text(encoding="utf-8"))
        t1 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI_DERLEME) as ex:
            gec = dict(ex.map(_derle, cc))
        # Dosya kimliği: dönüşümlü birimde geri_kurma/birim/<yol> → <yol> (kol ile aynı anahtar).
        def anahtar(f: str) -> str:
            r = os.path.relpath(f, os.path.realpath(proje))
            on = BR.DIZIN + "/birim/"
            return r[len(on):] if r.startswith(on) else r
        gecen = sorted(anahtar(f) for f, ok in gec.items() if ok)
        sonuc["ikili"][a] = {"birim": len(cc), "gecen": len(gecen), "gecen_dosyalar": gecen,
                             "donusumlu": sum(1 for k in cc if "/birim/" in k["file"]),
                             "yaz_sn": round(sure_yaz, 2), "derle_sn": round(time.monotonic() - t1, 1)}
        print(a, len(gecen), "/", len(cc), flush=True)
    sonuc["toplam"] = {"birim": sum(v["birim"] for v in sonuc["ikili"].values()),
                       "gecen": sum(v["gecen"] for v in sonuc["ikili"].values())}
    print("TOPLAM", sonuc["toplam"], flush=True)
    _yaz(cikti, f"urun_{args.ad}.json", sonuc, args.uzerine_yaz)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("kalip")
    p.add_argument("--kol", action="append", required=True, help="AD=<S8 kökü>")
    p = alt.add_parser("donmez")
    p.add_argument("--kok", type=Path, required=True)
    p = alt.add_parser("tek")
    p.add_argument("--olcum", type=Path, required=True)
    p.add_argument("--s8-taban", type=Path, required=True)
    p = alt.add_parser("kiyas")
    p.add_argument("--once", type=Path, required=True)
    p.add_argument("--sonra", type=Path, required=True)
    for ad in ("metin", "donus"):
        p = alt.add_parser(ad)
        p.add_argument("--a", type=Path, required=True)
        p.add_argument("--b", type=Path, required=True)
    p = alt.add_parser("urun")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--kip", choices=("onsoz", "donusum"), required=True)
    p.add_argument("--hedef", type=Path, required=True)
    for q in alt.choices.values():
        q.add_argument("--cikti", type=Path, required=True)
        q.add_argument("--ad", required=True)
        q.add_argument("--yalniz", action="append", default=None)
        q.add_argument("--uzerine-yaz", action="store_true")
    args = ap.parse_args(argv)
    return {"kalip": komut_kalip, "donmez": komut_donmez, "tek": komut_tek, "kiyas": komut_kiyas, "metin": komut_metin, "donus": komut_donus,
            "urun": komut_urun}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
