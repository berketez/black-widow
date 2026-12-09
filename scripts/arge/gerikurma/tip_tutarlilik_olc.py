#!/usr/bin/env python3
"""T-2: XTRIDE'ın değiştirdiği bildirimlerde kullanım tutarlılığı — iki bağımsız yolla ölçüm.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/T2.md``; ön kayıt ``gerikurma/T-2_on_kayit.md``.
Ürün koşusu yapmaz, Ghidra başlatmaz, hiçbir hedef ikiliyi çalıştırmaz: hazır S8 köklerini okur ve
yalnız ``/usr/bin/clang -fsyntax-only`` çağırır. Girdi köklerine yazılmaz; depoya yalnız sayı girer
(ad / tip / satır dökümü koşu kökünde kalır).

Bir S8 kökünün bir ikilisinde XTRIDE değişikliği: ``src`` (c_namer çıktısı) ile ``typed`` arasında
``long`` / ``ulong`` bildiriminin işaretçiye dönmesi. ``typed``'da bu bildirimler geri alınınca elde
edilen metin (``R'``) üstünde ürünün dosya işlevi (``xtride_dosya_uygula``, ``eski``) yeniden
oynatılır; ``typed``'ı bayt bayt vermesi sayılır (``oynatma_esit``).

İki yol
-------
* **Derleyici hakem** (``hakem``): ürünün son çıktısındaki birim (``out/src/src/**/<işlev>.c``),
  ölçüm kolunun önsözü ve bayraklarıyla (K4P, ``--hedef urun``; ``urun_onsoz_olc``'un işlevleri)
  üç biçimde derlenir: ``taban`` (dosyadaki bütün XTRIDE bildirimleri geri alınmış), ``tek:<ad>``
  (yalnız o değişkenin bildirimi yeni tipte), ``hepsi`` (ürünün yazdığı). Değişiklik **tutarlı** ⇔
  ``tek`` biçimin hata sayısı ``taban``'ınkini aşmıyor.
* **Sözdizimsel kural** (``kural``): ürünün saf işlevi (``xtride_typer.kullanim_tutarliligi``)
  ``typed`` aşamasının metninde (ürünün kararı verdiği yerde) koşturulur.

Alt komutlar
------------
* ``hakem``: değişiklik başına hakem hükmü + kullanım satırları (koşu köküne).
* ``kural``: hakem kaydına kuralın hükmünü ekler; uyuşma tablosu (2 × 2) ve "doğru ama kırıyor".
* ``oynat``: bir kip için gölge S8 kökü üretir (son çıktıda, kuralın öneriye indirdiği bildirimler
  geri alınır); ``urun_onsoz_olc olc --s8-taban <gölge>`` ile K4P / K5P ölçülür.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: T-1'in tip betiği (bildirim ayrıştırma, çalışma alanı, DWARF yargısı): içe aktarılır.
TA = _modul("tip_adimi_olc_t2", DEPO / "scripts" / "arge" / "gerikurma" / "tip_adimi_olc.py")
#: Ölçüm kolu (önsöz üretimi, hedef bayrakları, derleme sarmalayıcısı): içe aktarılır.
UO = _modul("urun_onsoz_olc_t2", DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py")
OO, D = UO.OO, UO.D

from karadul.pipeline.steps import _feedback_typing_extras as FX  # noqa: E402
from karadul.reconstruction.c_type_recoverer import mask_noncode  # noqa: E402

#: XTRIDE'ın bildirim deseninin dokunduğu Ghidra tamsayıları (T-1: bütün değişiklikler bu ikisinden).
ESKI_TIPLER = ("long", "ulong")
HAKEM_TUTARLI, HAKEM_TUTARSIZ, HAKEM_OLCULEMEDI = "tutarli", "tutarsiz", "olculemedi"
#: Hakemin ölçüm kolu (önsöz K4 + P-code başlığı) ve hedefi: T-1 / GK-M2'nin K4P'siyle aynı.
HAKEM_ONSOZ_KOLU, HAKEM_HEDEF = "K4", UO.HEDEF_URUN


# ---------------------------------------------------------------------------
# saf işlevler
# ---------------------------------------------------------------------------
def bildirim_deseni(ad: str, tip: str | None = None) -> re.Pattern[str]:
    """``ad``'ın bildirim satırı (``tip`` verilirse yalnız o tiple): girinti, tip, ad, ``;`` / ``=``."""
    t = r"(?P<tip>[A-Za-z_][\w \t\*]*?[ \t\*])" if tip is None else \
        r"(?P<tip>" + r"\s*".join(re.escape(p) for p in re.findall(r"\w+|\*", tip)) + r"\s*)"
    return re.compile(r"^(?P<gir>[ \t]+)" + t + r"(?<![\w])" + re.escape(ad) + r"(?P<son>\s*[;=])",
                      re.MULTILINE)


def bildirimi_degistir(metin: str, ad: str, eski: str | None, yeni: str) -> tuple[str, bool]:
    """``ad``'ın (tipi ``eski`` olan) ilk bildirimini ``yeni`` tiple yaz: (metin, değişti mi)."""
    for m in bildirim_deseni(ad, eski).finditer(metin):
        satir_sonu = metin.find("\n", m.start())
        satir = metin[m.start():satir_sonu if satir_sonu >= 0 else len(metin)]
        if TA.bildirim_coz(satir) is None and "=" not in m.group("son"):
            continue
        yeni_satir = f"{m.group('gir')}{yeni} {ad}{m.group('son')}"
        return metin[:m.start()] + yeni_satir + metin[m.end():], True
    return metin, False


def xtride_adaylari(s_metin: str, x_metin: str) -> dict[str, tuple[str, str]]:
    """``src`` → ``typed`` arasında ``long`` / ``ulong``'dan işaretçiye dönen bildirimler: ad → (eski, yeni)."""
    sb, _ = TA.bildirimler(s_metin)
    xb, _ = TA.bildirimler(x_metin)
    return {v: (t, xb[v]) for v, t in sb.items()
            if t in ESKI_TIPLER and v in xb and xb[v] != t and xb[v].endswith("*")}


def geri_al(metin: str, adaylar: dict[str, tuple[str, str]], haric: str | None = None) -> tuple[str, int]:
    """Adayların bildirimini eski tipe döndür (``haric`` olan kalır): (metin, bulunamayan sayısı)."""
    yok = 0
    for v, (eski, yeni) in adaylar.items():
        if v == haric:
            continue
        metin, oldu = bildirimi_degistir(metin, v, yeni, eski)
        yok += 0 if oldu else 1
    return metin, yok


def kullanim_satirlari(metin: str, ad: str) -> list[str]:
    """``ad``'ın geçtiği kod satırları (yorum ve dizgi içi örtülü; bildirim satırı hariç)."""
    pat = re.compile(r"(?<![\w.>])" + re.escape(ad) + r"(?!\w)")
    sonuc = []
    for satir in mask_noncode(metin).splitlines():
        if pat.search(satir) and TA.bildirim_coz(satir) is None:
            sonuc.append(satir.strip())
    return sonuc


def hata_farki(taban: dict, tek: dict) -> tuple[int, int]:
    """(yeni, giderilen) hata sayısı: (yer, satır, sınıf) çoklu kümelerinin farkı.

    Yalnız toplam hata sayısına bakmak yetmez: tip değişikliği bir hatayı giderip bir başkasını
    doğurabilir (toplam aynı kalır). Değişiklik tek bir bildirim satırında ve satır sayısı aynıdır:
    satır numaraları iki biçimde örtüşür.
    """
    a = collections.Counter(tuple(h) for h in taban.get("hatalar") or [])
    b = collections.Counter(tuple(h) for h in tek.get("hatalar") or [])
    return sum((b - a).values()), sum((a - b).values())


def hakem_hukmu(taban: dict | None, tek: dict | None) -> str:
    """Hakem: ``tek`` biçim ``taban``'da olmayan hata doğurmuyorsa tutarlı (giderdiği hata sayılmaz)."""
    if not taban or not tek or taban.get("durum") != "tamam" or tek.get("durum") != "tamam":
        return HAKEM_OLCULEMEDI
    if taban.get("kesik") or tek.get("kesik"):
        return HAKEM_TUTARLI if tek["hata_K"] <= taban["hata_K"] else HAKEM_TUTARSIZ
    return HAKEM_TUTARLI if hata_farki(taban, tek)[0] == 0 else HAKEM_TUTARSIZ


def uyusma_tablosu(kayitlar: list[dict]) -> dict:
    """Kural × hakem 2 × 2 tablosu (hakemi ölçülemeyen ayrı)."""
    t = collections.Counter()
    for k in kayitlar:
        if k.get("hakem") not in (HAKEM_TUTARLI, HAKEM_TUTARSIZ) or k.get("kural") is None:
            t["disarida"] += 1
            continue
        t[f"kural_{'tutarli' if k['kural'] else 'tutarsiz'}__hakem_{k['hakem']}"] += 1
    n = sum(v for a, v in t.items() if a != "disarida")
    uyusan = t["kural_tutarli__hakem_tutarli"] + t["kural_tutarsiz__hakem_tutarsiz"]
    return {"tablo": dict(t), "n": n, "uyusan": uyusan, "uyusma": round(uyusan / n, 4) if n else None}


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
def _oku(p: Path) -> str | None:
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _cikti_denetle(cikti: Path, kokler: list[Path]) -> Path:
    """Çıktı kökü hiçbir girdi kökünün kendisi ya da içi olamaz (ORTAK §5)."""
    cikti = cikti.expanduser().resolve()
    for k in kokler:
        k = k.expanduser().resolve()
        if cikti == k or k in cikti.parents:
            raise SystemExit(f"çıktı dizini girdi kökünün içinde olamaz: {cikti} ⊂ {k}")
    cikti.mkdir(parents=True, exist_ok=True)
    return cikti


def oneri_adaylari(ws: Path) -> dict[str, dict[str, tuple[str, str]]]:
    """T-2b: kökün kipi ``eski`` değilse ilk yinelemenin öneri kaydındaki adaylar: dosya → ad → (eski, yeni)."""
    k = ws / "reconstructed" / f"{FX.XTRIDE_ONERI_DOSYASI}.json"
    if not k.is_file():
        return {}
    veri = json.loads(k.read_text(encoding="utf-8"))
    return {d: {o["ad"]: (o["eski"], o["yeni"]) for o in liste if o.get("eski") in ESKI_TIPLER
                and str(o.get("yeni", "")).endswith("*")}
            for d, liste in (veri.get("dosyalar") or {}).items()}


def degisiklikleri_topla(ws: Path, typer, taban_kip: str = "eski") -> tuple[list[dict], collections.Counter]:
    """Bir çalışma alanının XTRIDE değişiklikleri (dosya başına): R', X, adaylar, oynatma kaydı.

    T-2b: kök ``eski`` dışında bir kipte koşulmuşsa (``taban_kip``) adaylar = ``typed``'a yazılanlar
    ∪ ilk yinelemenin öneri kaydı; oynatma o kiple yapılır ve ``typed``'ı vermesi sayılır.
    """
    S, X = ws / "reconstructed" / "src", ws / "reconstructed" / "typed"
    sayim = collections.Counter()
    dosyalar = []
    oneri = oneri_adaylari(ws) if taban_kip != "eski" else {}
    imzalar = FX.xtride_cagri_imzalari(X, ws / "static") if taban_kip == "tutarli2" else None
    for xs in sorted(X.glob("*.c")):
        sayim["dosya"] += 1
        x_m = xs.read_text(encoding="utf-8", errors="replace")
        s_m = _oku(S / xs.name)
        if s_m is None:
            sayim["dosya_srcde_yok"] += 1
            continue
        aday = xtride_adaylari(s_m, x_m)
        yazilan = dict(aday)
        for v, t in (oneri.get(xs.stem) or {}).items():
            aday.setdefault(v, t)
        if not aday:
            continue
        r_m, yok = geri_al(x_m, yazilan)
        sayim["geri_alinamayan_bildirim"] += yok
        sonuc = FX.xtride_dosya_uygula(r_m, typer, kip=taban_kip, dosya_adi=xs.stem, cagri_imzalari=imzalar)
        sayim["oynatma_esit" if sonuc.metin == x_m else "oynatma_farkli"] += 1
        oyn = {d["ad"]: d for d in sonuc.degisiklikler}
        if taban_kip != "eski":
            oyn.update({o["ad"]: o for o in sonuc.oneriler if o["ad"] not in oyn})
        sayim["aday"] += len(aday)
        sayim["oynatmada_olmayan_aday"] += len(set(aday) - set(oyn))
        dosyalar.append({"dosya": xs.stem, "R": r_m, "X": x_m, "aday": aday, "oynatma": oyn,
                         "imzalar": imzalar})
    return dosyalar, sayim


class Derleyici:
    """Bir ikilinin ölçüm kolu ortamı: birimler, önsözler, bayraklar; gölge projede derleme."""

    def __init__(self, etiket: str, kok: Path, ana: Path, cikti: Path, zaman_asimi: int) -> None:
        (self.g,) = UO.girdiler(ana, [etiket], kok)
        self.birimler = OO.birimleri_oku(self.g.proje)
        u = UO.uret(HAKEM_ONSOZ_KOLU, self.g, self.birimler)
        self.u = UO.pcode_uret(u, self.g)
        self.types_h = self.g.proje / "include" / "types.h"
        self.hedef_ek = UO.hedef_bayraklari(self.g, HAKEM_HEDEF)
        self.kok = cikti / "golge" / etiket.replace("/", "__")
        self.zaman_asimi = zaman_asimi
        self.kok_bul: dict[str, list[str]] = collections.defaultdict(list)
        for anahtar in self.birimler:
            self.kok_bul[Path(anahtar).stem].append(anahtar)

    def birim(self, kok_ad: str) -> str | None:
        a = self.kok_bul.get(kok_ad) or []
        return a[0] if len(a) == 1 else None

    def derle(self, bicim: str, anahtar: str, metin: str) -> dict:
        proje = self.kok / bicim
        dosya = proje / anahtar
        dosya.parent.mkdir(parents=True, exist_ok=True)
        bag = proje / "include"
        if not bag.exists():
            try:
                bag.symlink_to(self.g.proje / "include", target_is_directory=True)
            except FileExistsError:
                pass
        dosya.write_text(metin, encoding="utf-8")
        oy = self.kok / "onsoz" / (anahtar.replace("/", "__") + ".h")
        if not oy.exists():
            oy.parent.mkdir(parents=True, exist_ok=True)
            oy.write_text(self.u.onsozler[anahtar].metin, encoding="utf-8")
        ek = [*self.hedef_ek, "-include", str(self.types_h), "-include", str(oy)]
        kayit = D.dosyayi_olc(dosya, proje, ek, self.zaman_asimi, False)
        with OO._HAM_KILIT:
            OO._HAM.pop(str(dosya), None)
        hatalar = kayit.get("hatalar", [])
        return {"durum": kayit.get("durum"), "hata_K": kayit.get("hata_K"),
                "hatalar": [[h["yer"], h["satir"], h["sinif"]] for h in hatalar],
                "kesik": (kayit.get("hata_K") or 0) > len(hatalar)}


def _etiketler(yalniz: list[str] | None) -> list[str]:
    return [e for e in UO.S8_ANAHTARLARI if not yalniz or e in yalniz]


# ---------------------------------------------------------------------------
# hakem
# ---------------------------------------------------------------------------
def hakem_ikili(etiket: str, kok: Path, ana: Path, cikti: Path, typer, args) -> tuple[dict, list[dict]]:
    anahtar = UO.S8_ANAHTARLARI[etiket]
    ws = TA.calisma_alani(kok, anahtar)
    if ws is None:
        return {"durum": "calisma_alani_yok"}, []
    dosyalar, sayim = degisiklikleri_topla(ws, typer, args.taban_kip)
    der = Derleyici(etiket, kok, ana, cikti, args.dosya_zaman_asimi)
    isler: list[tuple[str, str, str, str]] = []      # (dosya, biçim, birim anahtarı, metin)
    plan: dict[str, dict] = {}
    for d in dosyalar:
        birim = der.birim(d["dosya"])
        if birim is None:
            sayim["cikti_birimi_yok"] += 1
            sayim["cikti_birimi_yok_degisiklik"] += len(d["aday"])
            continue
        ham = der.birimler[birim]
        taban, yok = geri_al(ham, d["aday"])
        if yok:
            sayim["cikti_bildirimi_yok"] += yok
        bulunan = {}
        for v, (eski, yeni) in d["aday"].items():
            # T-2b: tek biçim = taban + yalnız v yeni tipte (aday ham metinde eski tipte de olabilir:
            # ``tutarli`` kökünde öneriye inenler).
            tek, oldu = bildirimi_degistir(taban, v, eski, yeni)
            if oldu:
                bulunan[v] = tek
        plan[d["dosya"]] = {"birim": birim, "bulunan": bulunan, "ham": ham, "taban": taban}
        isler.append((d["dosya"], "taban", birim, taban))
        isler.append((d["dosya"], "hepsi", birim, ham))
        for v, tek in bulunan.items():
            isler.append((d["dosya"], f"tek_{v}", birim, tek))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as havuz:
        sonuclar = list(havuz.map(lambda i: der.derle(i[1], i[2], i[3]), isler))
    derleme = {(i[0], i[1]): s for i, s in zip(isler, sonuclar)}
    kayitlar = []
    for d in dosyalar:
        p = plan.get(d["dosya"])
        if p is None:
            continue
        taban, hepsi = derleme[(d["dosya"], "taban")], derleme[(d["dosya"], "hepsi")]
        sayim["dosya_degisiklikli"] += 1
        if taban.get("durum") == "tamam" and hepsi.get("durum") == "tamam":
            t_gec, h_gec = taban["hata_K"] == 0, hepsi["hata_K"] == 0
            sayim[f"dosya:taban_{'gecer' if t_gec else 'kalir'}__hepsi_{'gecer' if h_gec else 'kalir'}"] += 1
        for v, (eski, yeni) in d["aday"].items():
            o = d["oynatma"].get(v) or {}
            tek = derleme.get((d["dosya"], f"tek_{v}"))
            h = hakem_hukmu(taban, tek) if v in p["bulunan"] else HAKEM_OLCULEMEDI
            sayim[f"hakem:{h}"] += 1
            kayitlar.append({
                "ikili": anahtar, "dosya": d["dosya"], "birim": p["birim"], "ad": v, "eski": eski, "yeni": yeni,
                "kaynak": o.get("kaynak"), "guven": o.get("guven"), "hakem": h,
                "hata_taban": taban.get("hata_K"), "hata_tek": (tek or {}).get("hata_K"),
                "hata_hepsi": hepsi.get("hata_K"),
                "yeni_hata": hata_farki(taban, tek)[0] if tek else None,
                "giderilen_hata": hata_farki(taban, tek)[1] if tek else None,
                "yeni_siniflar": sorted({h[2] for h in ((collections.Counter(map(tuple, tek["hatalar"]))
                                                         - collections.Counter(map(tuple, taban["hatalar"])))
                                                        if tek else {})}),
                "taban_gecer": taban.get("hata_K") == 0,
                "dosyadaki_aday": len(d["aday"]),
                "kullanim": kullanim_satirlari(p["taban"] if "taban" in p else p["ham"], v)})
    return {"durum": "tamam", "sayim": dict(sayim)}, kayitlar


def komut_hakem(args) -> int:
    from karadul.reconstruction.xtride_typer import XTrideTyper
    ad, kok = args.kok.split("=", 1)
    kok = Path(kok)
    cikti = _cikti_denetle(args.cikti, [kok, args.ana])
    typer = XTrideTyper()
    ozet, hepsi = {}, []
    toplam = collections.Counter()
    for etiket in _etiketler(args.yalniz):
        o, k = hakem_ikili(etiket, kok, args.ana, cikti, typer, args)
        ozet[etiket] = o
        hepsi.extend(k)
        toplam.update(o.get("sayim") or {})
        print(etiket, json.dumps(o.get("sayim") or o, ensure_ascii=False, sort_keys=True), flush=True)
    _yaz(cikti / f"hakem_{args.ad}.json", {"kok": args.kok, "toplam": dict(toplam), "ikili": ozet})
    _yaz(cikti / f"hakem_{args.ad}_kayit.json", hepsi)   # ad / satır dökümü: yalnız koşu kökünde
    print("TOPLAM", json.dumps(dict(toplam), ensure_ascii=False, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# kural: ürünün kararı (typed aşaması) ↔ hakem
# ---------------------------------------------------------------------------
KIP_KAPALI = "kapali"     # yalnız bu betikte: XTRIDE kapalı kolun öykünmesi (bütün bildirimler geri alınır)


def urun_kararlari(d: dict, typer, kip: str, imzalar: dict | None = None) -> dict[str, dict]:
    """Bir dosyanın adayları için ürünün ``kip``'teki kararı: ad → {yazildi, neden, kullanim}.

    T-2b: ``tutarli2``'de ``imzalar`` (``FX.xtride_cagri_imzalari``) ürünün adımındaki gibi verilir;
    kabulün dayanağı ``kanit`` alanında."""
    if kip == KIP_KAPALI:
        return {v: {"yazildi": False, "neden": KIP_KAPALI, "kullanim": None} for v in d["aday"]}
    sonuc = FX.xtride_dosya_uygula(d["R"], typer, kip=kip, dosya_adi=d["dosya"], cagri_imzalari=imzalar)
    karar = {x["ad"]: {"yazildi": True, "neden": None, "kullanim": None,
                       "kanit": x.get("kullanim_kaniti")} for x in sonuc.degisiklikler}
    for o in sonuc.oneriler:
        karar[o["ad"]] = {"yazildi": False, "neden": o.get("neden") or "olcum",
                          "kullanim": (o.get("kullanim") or {}).get("neden")}
    return {v: karar.get(v, {"yazildi": False, "neden": "kararda_yok", "kullanim": None}) for v in d["aday"]}


def komut_kural(args) -> int:
    from karadul.reconstruction.xtride_typer import XTrideTyper
    ad, kok = args.kok.split("=", 1)
    kok = Path(kok)
    cikti = _cikti_denetle(args.cikti, [kok])
    typer = XTrideTyper()
    hakem = {(k["ikili"], k["dosya"], k["ad"]): k for k in json.loads(args.hakem.read_text(encoding="utf-8"))}
    yargi = {}
    sayim_yargi: collections.Counter = collections.Counter()
    for yp in args.yargi or []:
        for y in json.loads(yp.read_text(encoding="utf-8")):
            # T-1'in yargı kaydı: yalnız DWARF'la eşlenen değişkende ``yargi`` var (sınıf düzeyi göz).
            if y.get("adim") == TA.ADIM_XTRIDE and y.get("durum") == "eslendi" and y.get("yargi"):
                yargi[(y["ikili"], y["dosya"], y["ad"])] = TA.goz(
                    bool(y["yargi"]["eski"]["sinif"]), bool(y["yargi"]["yeni"]["sinif"]))
            sayim_yargi[y.get("durum") or "?"] += 1
    kayitlar, sayim = [], collections.Counter()
    for etiket in _etiketler(args.yalniz):
        anahtar = UO.S8_ANAHTARLARI[etiket]
        ws = TA.calisma_alani(kok, anahtar)
        if ws is None:
            continue
        dosyalar, _ = degisiklikleri_topla(ws, typer, args.taban_kip)
        imzalar = (FX.xtride_cagri_imzalari(ws / "reconstructed" / "typed", ws / "static")
                   if args.kip == "tutarli2" else None)
        for d in dosyalar:
            for v, k in urun_kararlari(d, typer, args.kip, imzalar).items():
                h = hakem.get((anahtar, d["dosya"], v)) or {}
                goz = yargi.get((anahtar, d["dosya"], v))
                kayitlar.append({"ikili": anahtar, "dosya": d["dosya"], "ad": v, "eski": d["aday"][v][0],
                                 "yeni": d["aday"][v][1], "yazildi": k["yazildi"], "neden": k["neden"],
                                 "kullanim_nedeni": k["kullanim"], "hakem": h.get("hakem"),
                                 "taban_gecer": h.get("taban_gecer"), "goz": goz, "kanit": k.get("kanit"),
                                 # kural hükmü yalnız kullanım ölçütünden: isabet tablosunun elediği ayrı
                                 "kural": None if k["neden"] in ("olcum", "kararda_yok") else k["yazildi"]})
                sayim["degisiklik"] += 1
                sayim["bildirime_yazilan" if k["yazildi"] else f"oneriye_inen:{k['neden']}"] += 1
                if k["kullanim"]:
                    sayim[f"kullanim_nedeni:{k['kullanim']}"] += 1
                if k.get("kanit"):
                    # T-2b: t2/2'nin genişlemesiyle yazılan (değişiklik başına bir kez) ve kanıt biçimi
                    sayim["t2_2_ile_yazilan"] += 1
                    for kn in k["kanit"]:
                        sayim[f"kanit:{kn['bicim']}:{kn.get('kaynak', '-')}"] += 1
                if goz:
                    dogru = goz in ("yd", "dd")
                    sayim[f"isabet:{'yazilan' if k['yazildi'] else 'oneri'}:{'dogru' if dogru else 'yanlis'}"] += 1
                    if dogru and h.get("hakem"):
                        sayim[f"dogru_degisiklik:hakem_{h['hakem']}:kural_{'yazar' if k['yazildi'] else 'oneri'}"] += 1
    yazilan_d, yazilan_y = sayim["isabet:yazilan:dogru"], sayim["isabet:yazilan:yanlis"]
    n = yazilan_d + yazilan_y
    w = TA.wilson_alt(yazilan_d, n) if n else None
    ikili_bazinda = collections.defaultdict(collections.Counter)
    for k in kayitlar:
        ikili_bazinda[k["ikili"]]["degisiklik"] += 1
        ikili_bazinda[k["ikili"]]["yazilan" if k["yazildi"] else "oneri"] += 1
        if k["hakem"]:
            ikili_bazinda[k["ikili"]][f"hakem_{k['hakem']}"] += 1
    eslenen_yargi = sum(1 for k in kayitlar if k["goz"])
    ozet = {"kok": args.kok, "kip": args.kip, "sayim": dict(sayim), "uyusma": uyusma_tablosu(kayitlar),
            # Hakemin "tutarlı" hükmü tabanı zaten derlenmeyen birimde daha zayıf tanıktır (ör. bildirimi
            # olmayan işlevin sonucunun ataması yeni hata doğurmaz): iki katman ayrı verilir.
            "uyusma_taban_gecen": uyusma_tablosu([k for k in kayitlar if k["taban_gecer"] is True]),
            "uyusma_taban_kalan": uyusma_tablosu([k for k in kayitlar if k["taban_gecer"] is False]),
            "yargi_kaydi": {"durum": dict(sayim_yargi), "goz_tasiyan": len(yargi),
                            "bu_kokte_eslenen": eslenen_yargi},
            "ikili": {a: dict(c) for a, c in sorted(ikili_bazinda.items())},
            "yazilan_isabet": {"dogru": yazilan_d, "yargilanan": n,
                               "kesinlik": round(yazilan_d / n, 4) if n else None,
                               "wilson_alt": None if w is None else round(w, 4)}}
    _yaz(cikti / f"kural_{args.ad}.json", ozet)
    _yaz(cikti / f"kural_{args.ad}_kayit.json", kayitlar)
    print(json.dumps(ozet, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# oynat: bir kipin gölge S8 kökü (son çıktıda bildirim düzeyinde öykünme)
# ---------------------------------------------------------------------------
def komut_oynat(args) -> int:
    """Taban kökün (``eski`` kipte koşulmuş) ``out/src``'unu klonla; ``--kip``'in öneriye indirdiği
    bildirimleri son çıktıda geri al. Çıkarım: ``typed``'dan sonraki adımlar bildirim tipinden
    bağımsız (T-1: T0 ↔ T1 son aşama farkı yalnız XTRIDE bildirimleri). Ürün koşusunun yerine geçmez."""
    import subprocess
    from karadul.reconstruction.xtride_typer import XTrideTyper
    ad, kok = args.kok.split("=", 1)
    kok = Path(kok)
    cikti = _cikti_denetle(args.cikti, [kok])
    typer = XTrideTyper()
    toplam = collections.Counter()
    for etiket in _etiketler(args.yalniz):
        anahtar = UO.S8_ANAHTARLARI[etiket]
        ws = TA.calisma_alani(kok, anahtar)
        if ws is None:
            toplam["calisma_alani_yok"] += 1
            continue
        hedef = cikti / anahtar
        if (hedef / "out").exists():
            raise SystemExit(f"gölge kök zaten var (üstüne yazılmaz): {hedef}")
        (hedef / "out").mkdir(parents=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(kok / anahtar / "out" / "src"), str(hedef / "out" / "src")],
                       check=True)
        os.symlink(kok / anahtar / "ws", hedef / "ws", target_is_directory=True)
        proje = hedef / "out" / "src"
        birim_bul: dict[str, list[Path]] = collections.defaultdict(list)
        for p in sorted((proje / "src").rglob("*.c")):
            birim_bul[p.stem].append(p)
        dosyalar, _ = degisiklikleri_topla(ws, typer, args.taban_kip)
        imzalar = (FX.xtride_cagri_imzalari(ws / "reconstructed" / "typed", ws / "static")
                   if args.kip == "tutarli2" else None)
        for d in dosyalar:
            kararlar = urun_kararlari(d, typer, args.kip, imzalar)
            geri = {v: d["aday"][v] for v, k in kararlar.items() if not k["yazildi"]}
            toplam["degisiklik"] += len(kararlar)
            toplam["bildirimde_kalan"] += len(kararlar) - len(geri)
            toplam["geri_alinan"] += len(geri)
            if not geri:
                continue
            yollar = birim_bul.get(d["dosya"]) or []
            if len(yollar) != 1:
                toplam["cikti_birimi_yok"] += 1
                continue
            metin = yollar[0].read_text(encoding="utf-8", errors="replace")
            yeni, yok = geri_al(metin, geri)
            toplam["cikti_bildirimi_yok"] += yok
            if yeni != metin:
                yollar[0].write_text(yeni, encoding="utf-8")
                toplam["degisen_birim"] += 1
        print(etiket, json.dumps(dict(toplam), ensure_ascii=False, sort_keys=True), flush=True)
    _yaz(cikti / f"oynat_{args.ad}.json", {"kok": args.kok, "kip": args.kip, "toplam": dict(toplam)})
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    q = alt.add_parser("hakem")
    q.add_argument("--kok", required=True, help="ad=<S8 kökü> (src, typed, out)")
    q.add_argument("--ana", required=True, type=Path, help="ana oturumun koşu kökü (…/ANA)")
    q.add_argument("--is", dest="is_sayisi", type=int, default=D.ONTANIM_IS)
    q.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    from karadul.reconstruction.xtride_typer import TIP_KAPISI_KIPLERI, TIP_KAPISI_TUTARLI
    q = alt.add_parser("kural")
    q.add_argument("--kok", required=True, help="ad=<S8 kökü> (src, typed)")
    q.add_argument("--hakem", required=True, type=Path, help="hakem_<ad>_kayit.json")
    q.add_argument("--yargi", action="append", type=Path, help="T-1'in isabet_<ad>_yargi.json'ı (DWARF)")
    q.add_argument("--kip", default=TIP_KAPISI_TUTARLI, choices=TIP_KAPISI_KIPLERI)
    q = alt.add_parser("oynat")
    q.add_argument("--kok", required=True, help="ad=<S8 kökü> (eski kipte koşulmuş taban)")
    q.add_argument("--kip", required=True, choices=(*TIP_KAPISI_KIPLERI, KIP_KAPALI))
    for q in alt.choices.values():
        # T-2b: kökün koşulduğu kip (``eski`` dışıysa adaylar öneri kaydından da okunur).
        q.add_argument("--taban-kip", default="eski", choices=TIP_KAPISI_KIPLERI)
        q.add_argument("--cikti", required=True, type=Path)
        q.add_argument("--ad", required=True)
        q.add_argument("--yalniz", action="append", help="yalnız bu etiket (ör. debian/htop)")
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if getattr(args, "is_sayisi", 1) > UO.EN_COK_IS:
        raise SystemExit(f"eşzamanlı clang en çok {UO.EN_COK_IS}")
    return {"hakem": komut_hakem, "kural": komut_kural, "oynat": komut_oynat}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
