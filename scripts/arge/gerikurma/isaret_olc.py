#!/usr/bin/env python3
"""V-İ: önsözde işaret kaybı — `dokum_boylu` (`undefinedN`) veri bildiriminin işareti.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/VI.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/V-I_on_kayit.md``.

Alt komutlar
------------
``say``     Hüküm 1 (keşif; ürün kodu değişmeden): S8 çıktısında `dokum_boylu` / `dokum_erisim` bildirimleri
            (boya göre), işarete duyarlı kullanımları (karşılaştırma, sağa kaydırma, bölme, genişletme), C
            metnindeki yazım biçimi (çıplak / `(int)` / `(uint)` / başka dönüşüm) ve özgün komut dökümündeki
            dalın işareti (mekanik iz: aynı sabitle `cmp` ve hemen ardından koşullu komut). Yerel değişken ve
            parametrelerde aynı kayıp (yalnız sayım; o alan T-3'ün).
``urun``    Ürünün ``geri_kurma`` adımının (``geri_kurma.agaci_yaz``) APFS klonunda Ghidra'sız yeniden oynatması
            (bayrak ``analysis.geri_kurma_isaret`` kapalı / açık) ve ürünün ``compile_commands.json`` komutlarıyla
            (``-c`` → ``-fsyntax-only``) derlenen dosya (``stack_chk_olc.py urun``'un düzeni).
``fark``    İki ``urun`` kökünün önsözleri ve ``src/`` metni arasında fark (bayt eşitlik, işareti değişen bildirim).
``k2hazirla`` GK-E5'in GK-VT3 örnekleminin (131 kimlik) aday nesnelerini bayrak açık önsözle yeniden derler.

Hiçbir hedef ikili çalıştırılmaz; derleyici yalnız ``-fsyntax-only`` / ``-c`` (nesne, çalıştırılmaz).
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import birim as BR  # noqa: E402
from karadul.pipeline.steps import geri_kurma as GK  # noqa: E402

def _betik(ad: str):
    import importlib.util
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"vi_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


SC = _betik("stack_chk_olc")   # ürün yeniden oynatması + derleme sayımı düzeni (S-1)
DALGA1 = SC.DALGA1
S8 = SC.S8

# ---------------------------------------------------------------------------
# C metni: işarete duyarlı kullanımlar
# ---------------------------------------------------------------------------
_SAYI = r"-?(?:0x[0-9a-fA-F]+|\d+)"
_DONUSUM = r"\(\s*([A-Za-z_][\w ]*?\s*\**)\s*\)"
#: Karşılaştırma işleci: `<<`, `>>`, `->`, `<=>` dışı.
_KIYAS_SOL = r"(<=|>=|<(?![<=])|>(?![>=]))"
ISARETLI_KOSUL = frozenset({"gt", "le", "lt", "ge"})
ISARETSIZ_KOSUL = frozenset({"hi", "ls", "hs", "lo", "cs", "cc"})
_KOMUT_RE = re.compile(r"^// [0-9a-f]{6,16}  (\S+)(?:\s+(.*))?$")
_CMP_RE = re.compile(r"^(cmp|cmn)$")
_IMM_RE = re.compile(r"^[wx]\d+,#(-?(?:0x[0-9a-f]+|\d+))$")
_DOKUM_BASI = "// --- DISASSEMBLY"


def _sayi(m: str) -> int:
    m = m.rstrip("UuLl")
    return int(m, 0) if not m.startswith("-") else -int(m[1:], 0)


def islev_parcalari(metin: str) -> list[tuple[str, list[tuple[str, str]]]]:
    """Birim → [(gövde metni, [(komut, işlenenler)])]: `// Address:` satırlarında bölünür; her parçada
    `// --- DISASSEMBLY` öncesi gövde, sonrası komut dökümü."""
    sinirlar = [m.start() for m in re.finditer(r"^// Address:", metin, re.M)]
    if not sinirlar:
        sinirlar = [0]
    parcalar = []
    for i, bas in enumerate(sinirlar):
        son = sinirlar[i + 1] if i + 1 < len(sinirlar) else len(metin)
        parca = metin[(0 if i == 0 else bas):son]
        govde, _, dokum = parca.partition(_DOKUM_BASI)
        komutlar = []
        for satir in dokum.splitlines():
            m = _KOMUT_RE.match(satir.strip())
            if m:
                komutlar.append((m.group(1), (m.group(2) or "").replace(" ", "")))
        parcalar.append((govde, komutlar))
    return parcalar


def kosul_sinifi(komut: str, islenen: str) -> str | None:
    """Koşullu komutun işaret sınıfı: ``isaretli`` / ``isaretsiz`` / None (eşitlik, koşulsuz, başka)."""
    if komut.startswith("b."):
        k = komut[2:]
    elif komut in ("cset", "csetm", "csel", "csinc", "csinv", "csneg", "ccmp", "ccmn", "cinc", "cneg"):
        k = islenen.rsplit(",", 1)[-1] if islenen else ""
    else:
        return None
    if k in ISARETLI_KOSUL:
        return "isaretli"
    if k in ISARETSIZ_KOSUL:
        return "isaretsiz"
    return None


def makine_izi(komutlar: list[tuple[str, str]], sabit: int) -> str:
    """Aynı sabitle (K-1, K, K+1) `cmp` / `cmn` ve hemen ardından koşullu komut: sınıflar."""
    siniflar: set[str] = set()
    for i, (k, isl) in enumerate(komutlar[:-1]):
        if not _CMP_RE.match(k):
            continue
        m = _IMM_RE.match(isl)
        if not m:
            continue
        deger = _sayi(m.group(1))
        if k == "cmn":
            deger = -deger
        if deger not in (sabit - 1, sabit, sabit + 1):
            continue
        s = kosul_sinifi(*komutlar[i + 1])
        if s:
            siniflar.add(s)
    if sabit in (0, -1):
        for k, isl in komutlar:
            if k in ("tbnz", "tbz") and re.match(r"^w\d+,#0x1f,|^x\d+,#0x3f,", isl):
                siniflar.add("isaretli")
    if not siniflar:
        return "eslesme_yok"
    return siniflar.pop() if len(siniflar) == 1 else "karisik_eslesme"


def bicim_sinifi(donusum: str | None) -> str:
    if donusum is None:
        return "ciplak"
    d = " ".join(donusum.split())
    if d in ("int", "int32_t", "short", "char", "long", "longlong", "int64_t", "int16_t", "int8_t", "sbyte", "sword",
             "sdword", "sqword", "signed char"):
        return "isaretli_donusum"
    if d in ("uint", "uint32_t", "ushort", "uchar", "ulong", "ulonglong", "uint64_t", "uint16_t", "uint8_t", "byte",
             "word", "dword", "qword", "size_t", "unsigned int", "unsigned char"):
        return "isaretsiz_donusum"
    return "baska_donusum"


@dataclasses.dataclass
class Kullanim:
    ad: str
    tur: str          # kiyas | saga_kaydirma | bolme | genisletme
    bicim: str        # ciplak | isaretli_donusum | isaretsiz_donusum | baska_donusum
    sabit: int | None
    makine: str       # isaretli | isaretsiz | karisik_eslesme | eslesme_yok | sabit_yok


_GENIS = frozenset({"long", "ulong", "longlong", "ulonglong", "int64_t", "uint64_t", "size_t", "ssize_t", "double",
                    "float", "undefined8", "qword", "sqword"})


def kullanimlar(govde: str, komutlar: list[tuple[str, str]], adlar: set[str]) -> list[Kullanim]:
    """Gövdede `adlar`'ın işarete duyarlı kullanımları (yorum / dizgi boşaltılmış metinde)."""
    kod = B.kod_metni(govde)
    sonuc: list[Kullanim] = []
    for m in re.finditer(r"[A-Za-z_]\w*", kod):
        ad = m.group()
        if ad not in adlar:
            continue
        bas, son = m.start(), m.end()
        on = kod[max(0, bas - 64):bas]
        arka = kod[son:son + 64]
        md = re.search(_DONUSUM + r"\s*$", on)
        donusum = md.group(1) if md else None
        on_kalan = on[: md.start()] if md else on
        # ad sonrası işleç
        ma = re.match(r"\s*" + _KIYAS_SOL + r"\s*(" + _SAYI + r")?(?![\w.])", arka)
        mo = re.search(r"(?:(" + _SAYI + r")[UuLl]*\s*)?" + r"(<=|>=|(?<![<\-])<(?!<)|(?<![>\-])>(?!>))\s*$", on_kalan)
        if ma or mo:
            sabit = None
            if ma and ma.group(2):
                sabit = _sayi(ma.group(2))
            elif mo and mo.group(1) and not re.search(r"[\w.)\]]\s*$", on_kalan[: mo.start(1)] if mo.start(1) else ""):
                sabit = _sayi(mo.group(1))
            mk = makine_izi(komutlar, sabit) if sabit is not None else "sabit_yok"
            sonuc.append(Kullanim(ad, "kiyas", bicim_sinifi(donusum), sabit, mk))
            continue
        if re.match(r"\s*>>(?!=)", arka) or re.match(r"\s*>>=", arka):
            sonuc.append(Kullanim(ad, "saga_kaydirma", bicim_sinifi(donusum), None, "olculmedi"))
            continue
        if re.match(r"\s*[/%](?![/*=])", arka) or re.search(r"[/%]\s*$", on_kalan) and not re.search(r"[/*]\s*/\s*$", on_kalan):
            sonuc.append(Kullanim(ad, "bolme", bicim_sinifi(donusum), None, "olculmedi"))
            continue
        if donusum is not None and " ".join(donusum.split()) in _GENIS:
            sonuc.append(Kullanim(ad, "genisletme", bicim_sinifi(donusum), None, "olculmedi"))
    return sonuc


# ---------------------------------------------------------------------------
# yardımcılar
# ---------------------------------------------------------------------------
def statik_dizin(kok: Path, a: str) -> Path:
    s = sorted((kok / a).glob("ws/workspaces/*/*/static"))
    assert len(s) == 1, s
    return s[0]


def kunye() -> dict:
    def git(*a):
        return subprocess.run(["git", "-C", str(DEPO), *a], capture_output=True, text=True).stdout.strip()
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "depo": str(DEPO),
            "commit": git("rev-parse", "HEAD"), "kirli": bool(git("status", "--porcelain", "--untracked-files=no")),
            "yuk": os.getloadavg(), "bildirim_sha256": hashlib.sha256(Path(B.__file__).read_bytes()).hexdigest()[:16]}


def cikti_denetle(cikti: Path, *girdiler: Path) -> Path:
    c = cikti.expanduser().resolve()
    for g in girdiler:
        g = g.expanduser().resolve()
        if c == g or c.is_relative_to(g) or g.is_relative_to(c):
            raise SystemExit(f"çıktı kökü girdi kökünün içinde / üstünde: {c} ↔ {g}")
    return c


_BILDIRIM_RE = re.compile(r"^extern (\S+) (\S+?)(\[\])?; /\* (\S+) \*/$")
_YEREL_RE = re.compile(r"^\s+(undefined[1248])\s+\**([A-Za-z_]\w*)\s*;", re.M)


def _parametreler(govde: str) -> dict[str, str]:
    m = re.search(r"^[^\n/#][^\n]*?\b[A-Za-z_]\w*\s*\(([^)]*)\)\s*\n\s*\{", govde, re.M)
    if not m:
        return {}
    sonuc = {}
    for p in m.group(1).split(","):
        mp = re.match(r"^\s*(undefined[1248])\s+([A-Za-z_]\w*)\s*$", p)
        if mp:
            sonuc[mp.group(2)] = mp.group(1)
    return sonuc


def komut_say(args) -> int:
    kok = args.kok.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, kok)
    cikti.mkdir(parents=True, exist_ok=True)
    rapor = {"kunye": kunye(), "kok": str(kok), "ikili": {}}
    toplam = collections.Counter()
    for a in args.yalniz or S8:
        proje = kok / a / "out" / "src"
        girdi = BR.girdi_oku(proje, statik_dizin(kok, a))
        _evren, onsozler = BR.onsozler(girdi)
        bildirilen: dict[str, tuple[str, str, bool]] = {}   # ad → (tip, kaynak, dizi)
        for k in sorted(onsozler):
            for b in onsozler[k].bildirimler:
                if b.tur != "veri":
                    continue
                m = _BILDIRIM_RE.match(f"{b.satir} /* {b.kaynak} */")
                if m and b.kaynak in (B.KAYNAK_DOKUM_BOYLU, B.KAYNAK_DOKUM_ERISIM):
                    bildirilen[b.ad] = (m.group(1), b.kaynak, bool(m.group(3)))
        adlar = set(bildirilen)
        sayac = collections.Counter()
        for ad, (tip, kaynak, dizi) in bildirilen.items():
            sayac[f"bildirim:{kaynak}:{tip}{'[]' if dizi else ''}"] += 1
        veri_kullanim: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        yerel = collections.Counter()
        for k in sorted(girdi.birimler):
            for govde, komutlar in islev_parcalari(girdi.birimler[k]):
                for u in kullanimlar(govde, komutlar, adlar):
                    tip, kaynak, dizi = bildirilen[u.ad]
                    sayac[f"kullanim:{kaynak}:{u.tur}:{u.bicim}:{u.makine}"] += 1
                    veri_kullanim[u.ad][f"{u.tur}:{u.bicim}:{u.makine}"] += 1
                # (iv) yerel değişken ve parametre (yalnız sayım)
                yereller = {m.group(2): m.group(1) for m in _YEREL_RE.finditer(govde)}
                yereller.update(_parametreler(govde))
                if yereller:
                    for u in kullanimlar(govde, komutlar, set(yereller)):
                        yerel[f"{'param' if u.ad.startswith('param_') else 'yerel'}:{u.tur}:{u.bicim}:{u.makine}"] += 1
                    yerel["undefinedN_ad"] += len(yereller)
        # yazmaç izi kanıtı (kuralın kanıtı: bildirim.isaret_kanitlari; GOT yuvaları özgün ikiliden)
        st = statik_dizin(kok, a)
        g2 = GK.isaret_girdisi_ekle(girdi, st.parent / "raw", st, GK.ISARET_KANIT)
        yuvalar = (g2.veri_dokumu or {}).get(B.ISARET_ANAHTARI, {}).get("yuvalar", {})
        kanit = B.isaret_kanitlari(girdi.birimler, yuvalar)
        indeks = B.veri_dokumu_indeksi(girdi.veri_dokumu or {})
        iz_sinifi = collections.Counter()
        # veri başına sınıf (karşılaştırmaların makine izi)
        veri_sinifi = collections.Counter()
        veri_ayrinti = {}
        for ad in sorted(adlar):
            _e, kayit = B.dokum_kaydi(ad, indeks)
            adres = int(kayit["adres"], 16) if kayit and kayit.get("adres") else None
            ks = kanit.get(adres) if adres is not None else None
            izk = B.isaret_karari(ks)
            tip_, kaynak_, dizi_ = bildirilen[ad]
            duyarli_c = bool(veri_kullanim.get(ad))
            iz_sinifi[f"{kaynak_}:{tip_}{'[]' if dizi_ else ''}:{'c_duyarli' if duyarli_c else 'c_duyarsiz'}:{izk}"] += 1
            c = veri_kullanim.get(ad, collections.Counter())
            duyarli = sum(c.values())
            isaretli = sum(v for kk, v in c.items() if kk.startswith("kiyas:") and kk.endswith(":isaretli"))
            isaretsiz = sum(v for kk, v in c.items() if kk.startswith("kiyas:") and kk.endswith(":isaretsiz"))
            if not duyarli:
                s = "duyarli_kullanim_yok"
            elif isaretli and isaretsiz:
                s = "karisik"
            elif isaretli:
                s = "hepsi_isaretli"
            elif isaretsiz:
                s = "hepsi_isaretsiz"
            else:
                s = "izsiz"
            tip, kaynak, dizi = bildirilen[ad]
            veri_sinifi[f"{kaynak}:{tip}{'[]' if dizi else ''}:{s}"] += 1
            veri_ayrinti[ad] = {"tip": tip, "kaynak": kaynak, "dizi": dizi, "sinif": s, "kullanim": dict(c),
                                "adres": None if adres is None else f"{adres:x}", "yazmac_izi": dict(ks or {}),
                                "yazmac_karari": izk}
        # C'deki her karşılaştırma biçimi × verinin yazmaç izi kararı (hüküm 1 (ii))
        for ad, c in veri_kullanim.items():
            izk = veri_ayrinti[ad]["yazmac_karari"]
            for kk, v in c.items():
                tur, bicim, _mk = kk.split(":")
                sayac[f"bicim_x_iz:{bildirilen[ad][1]}:{tur}:{bicim}:{izk}"] += v
        rapor["ikili"][a] = {"sayac": dict(sorted(sayac.items())), "veri_sinifi": dict(sorted(veri_sinifi.items())),
                             "iz_sinifi": dict(sorted(iz_sinifi.items())), "yuva_sayisi": len(yuvalar),
                             "yerel_parametre": dict(sorted(yerel.items())), "veri": veri_ayrinti}
        toplam.update({f"sayac|{k}": v for k, v in sayac.items()})
        toplam.update({f"veri_sinifi|{k}": v for k, v in veri_sinifi.items()})
        toplam.update({f"yerel|{k}": v for k, v in yerel.items()})
        toplam.update({f"iz_sinifi|{k}": v for k, v in iz_sinifi.items()})
        print(a, len(adlar), dict(iz_sinifi), flush=True)
    rapor["toplam"] = dict(sorted(toplam.items()))
    (cikti / f"say_{args.ad}.json").write_text(json.dumps(rapor, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# urun: ürünün geri_kurma adımı (agaci_yaz; yeniden oynatma) + ürünün derleme komutları
# ---------------------------------------------------------------------------
def komut_urun(args) -> int:
    assert Path(GK.__file__).resolve().is_relative_to(DEPO), GK.__file__
    kok = args.kok.expanduser().resolve()
    hedef = cikti_denetle(args.hedef, kok)
    cikti = cikti_denetle(args.cikti, kok)
    cikti.mkdir(parents=True, exist_ok=True)
    sonuc = {"kunye": kunye(), "kok": str(kok), "kip": args.kip, "isaret": args.isaret, "geri_kurma_py": GK.__file__,
             "derle": not args.derleme_yok, "ikili": {}}
    for a in args.yalniz or S8:
        st = statik_dizin(kok, a)
        h = hedef / a
        hs = h / "ws" / "workspaces" / "x" / "1" / "static"
        if (h / "out").exists():
            raise SystemExit(f"hedef var: {h / 'out'}")
        (h / "out").mkdir(parents=True)
        hs.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(kok / a / "out" / "src"), str(h / "out" / "src")], check=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(st), str(hs)], check=True)
        # ham dizin: özgün ikili + hedef bilgisi (GOT yuvaları için; yalnız okunur, çalıştırılmaz)
        subprocess.run(["/bin/cp", "-c", "-R", str(st.parent / "raw"), str(hs.parent / "raw")], check=True)
        proje = h / "out" / "src"
        t0 = time.monotonic()
        ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul()) if args.kip == "donusum" else None
        kayit = GK.agaci_yaz(proje, hs, hs.parent / "raw", ayar, GK.VERI_KAPALI, args.isaret)
        sure_yaz = time.monotonic() - t0
        cc = json.loads((proje / BR.DIZIN / BR.KOMUT_DOSYASI).read_text(encoding="utf-8"))
        kararlar = collections.Counter()
        satir = {"birim": len(cc), "yaz_sn": round(sure_yaz, 2),
                 "donusumlu": sum(1 for k in cc if "/birim/" in k["file"]), "kayit_veri_dokumu": kayit["veri_dokumu"]}
        if not args.derleme_yok:
            t1 = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=SC.ES_ZAMANLI_DERLEME) as ex:
                gec = dict(ex.map(SC._derle, cc))

            def anahtar(f: str) -> str:
                r = os.path.relpath(f, os.path.realpath(proje))
                on = BR.DIZIN + "/birim/"
                return r[len(on):] if r.startswith(on) else r
            gecen = sorted(anahtar(f) for f, ok in gec.items() if ok)
            satir.update({"gecen": len(gecen), "gecen_dosyalar": gecen, "derle_sn": round(time.monotonic() - t1, 1)})
        # önsözlerdeki V-İ satırları
        for p in sorted((proje / BR.DIZIN).rglob("*.h")):
            for s in p.read_text(encoding="utf-8").splitlines():
                if s.endswith(f"/* {B.KAYNAK_DOKUM_ISARETLI} */"):
                    kararlar[s.split()[2].rstrip(";")] += 1
        satir["isaretli_ad"] = len(kararlar)
        satir["isaretli_ad_birim"] = dict(sorted(kararlar.items()))
        sonuc["ikili"][a] = satir
        print(a, satir.get("gecen"), "/", len(cc), "işaretli ad", len(kararlar), f"{sure_yaz:.1f} sn", flush=True)
    sonuc["toplam"] = {"birim": sum(v["birim"] for v in sonuc["ikili"].values()),
                       "gecen": sum(v.get("gecen", 0) for v in sonuc["ikili"].values()) if not args.derleme_yok else None,
                       "isaretli_ad": sum(v["isaretli_ad"] for v in sonuc["ikili"].values())}
    print("TOPLAM", sonuc["toplam"], flush=True)
    (cikti / f"urun_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n",
                                               encoding="utf-8")
    return 0


def _agac_ozeti(kok: Path) -> dict[str, str]:
    """Kök altındaki her dosyanın sha256'sı (göreli yol → özet)."""
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file() and not p.is_symlink()}


def komut_fark(args) -> int:
    """İki ``urun`` hedef kökü: ikili başına ``geri_kurma/`` ve ``src/`` (geri_kurma hariç) dosya dosya eşitlik."""
    a_kok, b_kok = args.a.expanduser().resolve(), args.b.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, a_kok, b_kok)
    cikti.mkdir(parents=True, exist_ok=True)
    sonuc = {"kunye": kunye(), "a": str(a_kok), "b": str(b_kok), "ikili": {}}
    for a in args.yalniz or S8:
        pa, pb = a_kok / a / "out" / "src", b_kok / a / "out" / "src"
        oa, ob = _agac_ozeti(pa), _agac_ozeti(pb)
        gk = BR.DIZIN + "/"
        farkli = sorted(k for k in set(oa) | set(ob) if oa.get(k) != ob.get(k))
        sonuc["ikili"][a] = {
            "dosya_a": len(oa), "dosya_b": len(ob),
            "geri_kurma_farkli": len([k for k in farkli if k.startswith(gk)]),
            "geri_kurma_onsoz_farkli": len([k for k in farkli if k.startswith(gk) and k.endswith(".h")]),
            "geri_kurma_birim_farkli": len([k for k in farkli if k.startswith(gk + "birim/")]),
            "geri_kurma_diger_farkli": sorted(k for k in farkli if k.startswith(gk) and not k.endswith(".h")
                                              and not k.startswith(gk + "birim/"))[:20],
            "src_disi_farkli": sorted(k for k in farkli if not k.startswith(gk))[:20],
        }
        kayit_yolu = gk + BR.KAYIT_DOSYASI
        if kayit_yolu in farkli and (pa / kayit_yolu).is_file() and (pb / kayit_yolu).is_file():
            ka = json.loads((pa / kayit_yolu).read_text(encoding="utf-8"))
            kb = json.loads((pb / kayit_yolu).read_text(encoding="utf-8"))
            ma, mb = ka.pop("modul_surumleri", {}), kb.pop("modul_surumleri", {})
            sonuc["ikili"][a]["kayit_modul_surumleri_disi_esit"] = ka == kb
            sonuc["ikili"][a]["kayit_modul_farki"] = sorted(k for k in set(ma) | set(mb) if ma.get(k) != mb.get(k))
            if ka != kb:
                sonuc["ikili"][a]["kayit_farkli_alan"] = sorted(k for k in set(ka) | set(kb) if ka.get(k) != kb.get(k))
        print(a, {k: v for k, v in sonuc["ikili"][a].items() if not isinstance(v, list)},
              "src/ad farkı:", len(sonuc["ikili"][a]["src_disi_farkli"]), flush=True)
    (cikti / f"fark_{args.ad}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n",
                                               encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# k2hazirla: GK-E5'in GK-VT3 örneklemi (131 kimlik) — aday nesneleri bayrak açık K4 önsözüyle
# ---------------------------------------------------------------------------
GKE5_OZET = DALGA1 / "GKE5" / "ozet"
GKE5_S8 = DALGA1 / "ANA" / "s8_taban_9f346e41"   # GK-E5'in tabanı (vt3_aday_saklanan.json'daki)


def komut_k2hazirla(args) -> int:
    """Önce kolunun önsözünü (bayrak kapalı K4) GK-E5'in saklı önsözüyle bayt bayt karşılaştırır; sonra bayrak
    ``kanit`` K4 önsözüyle aynı kaynaklardan (ürünün dosyası ya da saklı K5 gölgesi; GK-E5'in kuralı) ``k2``
    profilinde nesne derler ve ``donusum_olc.py k2``'nin girdisini yazar. Hiçbir şey çalıştırılmaz."""
    DO = _betik("donusum_olc")
    K2, CK, UO = DO._k2_betigi(), DO._betik("cift_kumesi"), DO.UO
    kok = args.kok.expanduser().resolve()
    cikti = cikti_denetle(args.cikti, GKE5_OZET, GKE5_S8)
    kok = cikti_denetle(kok, GKE5_OZET, GKE5_S8)
    cikti.mkdir(parents=True, exist_ok=True)
    girdi = json.loads((GKE5_OZET / "vt3_aday_saklanan.json").read_text(encoding="utf-8"))
    assert Path(girdi["s8_taban"]) == GKE5_S8, girdi["s8_taban"]
    kayitlar = [dict(k) for k in girdi["kayitlar"]]
    saklanan = GKE5_OZET / "tanik" / "vt3_kaynak"
    t0 = time.time()
    esitlik = collections.Counter()
    onsozler: dict[tuple[str, str], tuple[str, str]] = {}   # (çıktı, dosya) → (kapalı metin, kanıt metni)
    isaretli_ad: dict[str, list[str]] = {}
    orjinal_vd = UO.veri_dokumu
    for e in sorted({k["cikti"] for k in kayitlar}):
        (g,) = UO.girdiler(DALGA1 / "ANA", [e], GKE5_S8)
        birimler = UO.OO.birimleri_oku(g.proje)
        u0 = UO.uret("K4", g, birimler)
        gerek = {k["dosya"] for k in kayitlar if k["cikti"] == e}
        # V-İ girdisi: ürünün yolu (geri_kurma.isaret_girdisi_ekle) — GOT yuvaları özgün ikiliden
        sahte = dataclasses.make_dataclass("G", [("veri_dokumu", object)], frozen=True)(orjinal_vd(g))
        g2 = GK.isaret_girdisi_ekle(sahte, g.statik.parent / "raw", g.statik, GK.ISARET_KANIT)
        UO.veri_dokumu = lambda _g, _d=g2.veri_dokumu: _d
        try:
            u1 = UO.uret("K4", g, birimler)
        finally:
            UO.veri_dokumu = orjinal_vd
        isaretli_ad[e] = sorted(a for a, v in u1.evren.veri_kararlari.items() if v.kural == B.KURAL_ISARETLI)
        a_ = e.replace("/", "__")
        for d in sorted(gerek):
            m0, m1 = u0.onsozler[d].metin, u1.onsozler[d].metin
            sak = UO._onsoz_yolu(saklanan / "K4" / a_ / "onsoz", d)
            esitlik["kapali_saklanan_ile_esit" if sak.is_file() and sak.read_text(encoding="utf-8") == m0
                    else "kapali_saklanan_ile_FARKLI"] += 1
            esitlik["kanit_farkli" if m1 != m0 else "kanit_ayni"] += 1
            onsozler[(e, d)] = (m0, m1)
    # derleme (kanıt önsözü); kaynak GK-E5'in kuralı: gölge (saklı K5 kopyası) ya da ürünün dosyası
    ciktilar: dict[str, object] = {}
    derleme: dict[tuple[str, str], dict] = {}
    for k in kayitlar:
        e, dosya = k["cikti"], k["dosya"]
        if e not in ciktilar:
            ciktilar[e] = DO.Cikti(e, GKE5_S8, K2)
        c = ciktilar[e]
        if (e, dosya) not in derleme:
            a_ = e.replace("/", "__")
            onsoz = UO._onsoz_yolu(kok / "onsoz" / a_, dosya)
            onsoz.parent.mkdir(parents=True, exist_ok=True)
            onsoz.write_text(onsozler[(e, dosya)][1], encoding="utf-8")
            kaynak = (saklanan / "K5" / a_ / "golge" / dosya) if k.get("golge") else c.proje / dosya
            assert kaynak.is_file(), kaynak
            derleme[(e, dosya)] = DO.birimi_derle(CK, K2, c, kok, "vi_kanit", dosya, kaynak, onsoz, ("k2",))
        d = derleme[(e, dosya)]
        k["kume"] = "vi_kanit"
        k["gke5_nesne_k2"] = k.pop("nesne_k2", None)
        k["nesne_k2"] = d["nesne"].get("k2")
        k["derleme_hatasi"] = d["hata"]
        k["onsoz_degisti"] = onsozler[(e, dosya)][0] != onsozler[(e, dosya)][1]
    ozet = {"kunye": kunye(), "kaynak": "GKE5/ozet/vt3_aday_saklanan.json", "s8_taban": str(GKE5_S8),
            "onsoz": "K4 + V-İ (bayrak kanit)", "esitlik": dict(esitlik), "isaretli_ad": isaretli_ad,
            "cift": len(kayitlar), "birim": len(derleme),
            "birim_derlenen": sum(1 for d in derleme.values() if d["nesne"].get("k2")),
            "onsozu_degisen_cift": sum(1 for k in kayitlar if k["onsoz_degisti"]),
            "sure_sn": round(time.time() - t0, 1), "kayitlar": kayitlar}
    (cikti / f"k2_aday_{args.ad}.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1) + "\n",
                                                  encoding="utf-8")
    print({x: ozet[x] for x in ("esitlik", "cift", "birim", "birim_derlenen", "onsozu_degisen_cift", "sure_sn")})
    print("işaretli ad:", isaretli_ad)
    return 0


# ---------------------------------------------------------------------------
# kol: ölçüm kolu (urun_onsoz_olc.py olc --kol K4P / K5P --hedef urun), bayrak kapalı / kanıt
# ---------------------------------------------------------------------------
def komut_kol(args) -> int:
    """``urun_onsoz_olc.py olc``'u (değiştirmeden) koşar; ``kanit``'ta veri dökümüne ürünün yoluyla
    (``geri_kurma.isaret_girdisi_ekle``) V-İ girdisi eklenir (``UO.veri_dokumu`` sarmalanır)."""
    UO = _betik("urun_onsoz_olc")
    if args.isaret == GK.ISARET_KANIT:
        orjinal = UO.veri_dokumu
        sahte_tip = dataclasses.make_dataclass("G", [("veri_dokumu", object)], frozen=True)
        onbellek: dict[str, object] = {}

        def veri_dokumu(g):
            anahtar = str(g.statik)
            if anahtar not in onbellek:
                d = orjinal(g)
                onbellek[anahtar] = None if d is None else GK.isaret_girdisi_ekle(
                    sahte_tip(d), g.statik.parent / "raw", g.statik, GK.ISARET_KANIT).veri_dokumu
            return onbellek[anahtar]
        UO.veri_dokumu = veri_dokumu
    argv = ["olc", "--kol", args.kol, "--ana", str(DALGA1 / "ANA"), "--s8-taban", str(args.kok.expanduser().resolve()),
            "--cikti", str(cikti_denetle(args.cikti, args.kok)), "--hedef", "urun", "--ad", args.ad]
    for y in args.yalniz or ():
        argv += ["--yalniz", y]
    return UO.main(argv)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("say")
    p.add_argument("--kok", type=Path, required=True)
    p = alt.add_parser("urun")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--kip", choices=("onsoz", "donusum"), required=True)
    p.add_argument("--isaret", choices=GK.ISARET_DEGERLERI, required=True)
    p.add_argument("--hedef", type=Path, required=True)
    p.add_argument("--derleme-yok", action="store_true")
    p = alt.add_parser("fark")
    p.add_argument("--a", type=Path, required=True)
    p.add_argument("--b", type=Path, required=True)
    p = alt.add_parser("k2hazirla")
    p.add_argument("--kok", type=Path, required=True, help="nesnelerin ve önsözlerin yazılacağı kök (kendi koşu kökün)")
    p = alt.add_parser("kol")
    p.add_argument("--kok", type=Path, required=True, help="S8 tabanı (urun_onsoz_olc --s8-taban)")
    p.add_argument("--kol", choices=("K4P", "K5P"), required=True)
    p.add_argument("--isaret", choices=GK.ISARET_DEGERLERI, required=True)
    for q in alt.choices.values():
        q.add_argument("--cikti", type=Path, required=True)
        q.add_argument("--ad", required=True)
        q.add_argument("--yalniz", action="append", default=None)
    args = ap.parse_args(argv)
    return {"say": komut_say, "urun": komut_urun, "fark": komut_fark, "k2hazirla": komut_k2hazirla,
            "kol": komut_kol}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
