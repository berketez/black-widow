#!/usr/bin/env python3
"""F-1: bildirim ↔ çağrı yeri arite / tip uzlaşması — sayım, tanık ve kol ölçümü.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/F1.md``. İlerleme:
``docs/arge/2026-11-19_mythos/gerikurma/F-1.md``; tasarım ``F-1_TASARIM.md``.

Girdi her zaman bir "yeniden oynatma kökü"dür (``kismi_erisim_olc.py yeniden``'in ürettiği düzen:
``<kök>/<ikili>/out/src`` + ``ws/workspaces/x/1/static``; ürünün ``geri_kurma/`` ağacı içinde). Hiçbir
hedef ikili çalıştırılmaz: derleyici yalnız ``/usr/bin/clang -fsyntax-only`` (ürünün kendi
``compile_commands.json`` komutu), makine kodu yalnız OKUNUR (lief + Capstone), DWARF yalnız okunur.
Çıktılarda üçüncü taraf adı bulunur: yalnız koşu köküne yazılır, depoya girmez.

Komutlar::

    dok       her birimi ürünün komutuyla derler; bütün hataları (ileti, yer, not) döker
    say       dökümden dosya düzeyi sayım: ilk hata sınıfı, F-1 alt türleri, "yalnız bu kalksa geçer"
    envanter  çağrı yeri envanteri: çağrılan başına bildirim aritesi ↔ çağrı yerindeki argüman sayısı
    tanik     tohumlu örneklemde makine kodu + DWARF tanığı: hangi taraf yanlış
    kiyas     iki döküm (önce / sonra): kazanılan, düşen, alt tür başına hata
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import importlib.util
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import birim as BR  # noqa: E402
from karadul.reconstruction.gerikurma import donusum as DN  # noqa: E402

_DER = Path(__file__).resolve().parent / "derlenebilirlik.py"
_spec = importlib.util.spec_from_file_location("gk_derlenebilirlik_f1", _DER)
D = importlib.util.module_from_spec(_spec)
sys.modules["gk_derlenebilirlik_f1"] = D
_spec.loader.exec_module(D)

S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")
IS_SAYISI = D.ONTANIM_IS
DOSYA_SURESI_SN = D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN
ORNEK_TOHUMU = 20261211
ORNEK_N = 160


def _betik(ad: str):
    """Komşu ölçüm betiğini modül olarak yükle (tek tanım: sabitler oradan okunur)."""
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    sp = importlib.util.spec_from_file_location(f"f1_{ad}", yol)
    m = importlib.util.module_from_spec(sp)
    sys.modules[f"f1_{ad}"] = m
    sp.loader.exec_module(m)
    return m


VAO = _betik("degisken_arguman_olc")    # dbgsym eşlemesi ve ELF taban kayması (GK-VA1'in tanımları)

# ---------------------------------------------------------------------------
# F-1 alt türleri (derleyici iletisinden)
# ---------------------------------------------------------------------------
TUR_AZ = "az_arguman"                 # too few arguments to function call
TUR_COK = "cok_arguman"               # too many arguments to function call
TUR_DONUSUM = "tamsayi_isaretci"      # -Wint-conversion argümanı: GK-DÖ1'in işi (ayrılır, F-1'e sayılmaz)
TUR_TIP = "arguman_tipi"              # passing … to parameter of incompatible type (yapı / kayan nokta / dizi)
TUR_ISLEV_ISARETCISI = "islev_isaretcisi"   # incompatible function pointer types passing
TUR_NESNE = "cagrilan_nesne"          # called object type … is not a function or function pointer
TUR_DIGER = "diger"
F1_TURLERI = (TUR_AZ, TUR_COK, TUR_TIP, TUR_ISLEV_ISARETCISI, TUR_NESNE)
ARITE_TURLERI = (TUR_AZ, TUR_COK)

_ARITE_RE = re.compile(r"^too (?:few|many) arguments to function call, expected (at least |at most )?(\d+), have (\d+)")
_TEK_FAZLA_RE = re.compile(r"^too many arguments to function call, expected single argument .*, have (\d+) arguments?")
_TEK_EKSIK_RE = re.compile(r"^too few arguments to function call, single argument .* was not specified")
_BILDIRILDI_RE = re.compile(r"^'([^']+)' declared here")


def f1_turu(ileti: str, secenek: str) -> str:
    """Bir hata iletisinin F-1 alt türü (``TUR_*``). ``TUR_DIGER``: sınıfın dışında."""
    if ileti.startswith("too few arguments to function call"):
        return TUR_AZ
    if ileti.startswith("too many arguments to function call"):
        return TUR_COK
    if secenek == DN.SECENEK_DONUSUM and " passing " in ileti:
        return TUR_DONUSUM
    if "incompatible function pointer types passing" in ileti:
        return TUR_ISLEV_ISARETCISI
    if ileti.startswith("passing ") and " to parameter of incompatible type " in ileti:
        return TUR_TIP
    if ileti.startswith("called object type"):
        return TUR_NESNE
    return TUR_DIGER


def arite_oku(ileti: str) -> tuple[int | None, int | None, bool]:
    """(beklenen, verilen, en_az) — clang'ın dört biçimi: "expected N, have M", "expected at least N,
    have M" (değişken argümanlı), "single argument 'x' was not specified" (1 ↔ 0), "expected single
    argument 'x', have M arguments" (1 ↔ M)."""
    if _TEK_EKSIK_RE.match(ileti):
        return 1, 0, False
    m = _TEK_FAZLA_RE.match(ileti)
    if m:
        return 1, int(m.group(1)), False
    m = _ARITE_RE.match(ileti)
    if not m:
        return None, None, False
    return int(m.group(2)), int(m.group(3)), (m.group(1) or "").strip() == "at least"


# ---------------------------------------------------------------------------
# dok: ürünün komutuyla derle, bütün hataları dök
# ---------------------------------------------------------------------------
_KUYRUK_RE = re.compile(r"\s\[([^\[\]]+)\]$")


def proje_dizini(kok: Path, a: str) -> Path:
    return kok / a / "out" / "src"


def statik_dizini(kok: Path, a: str) -> Path:
    s = sorted((kok / a).glob("ws/workspaces/*/*/static"))
    if len(s) != 1:
        raise SystemExit(f"{kok / a}: {len(s)} static dizini (tam bir tane olmalı)")
    return s[0]


def _yer(yol: str, dosya: str, onsoz: str) -> str:
    y = yol[2:] if yol.startswith("./") else yol
    if y.endswith(dosya):
        return "kendi"
    if y.endswith(onsoz):
        return "onsoz"
    if y.endswith(BR.TYPES_H):
        return "types_h"
    return "diger"


def ham_coz(ham: str, dosya: str, birim: str) -> list[dict]:
    """Ham tanı metni → hata kayıtları (yalnız ``error``; ardından gelen notlar ``notlar``'da)."""
    onsoz = BR.onsoz_yolu(birim)
    hatalar: list[dict] = []
    son: dict | None = None
    for s in ham.splitlines():
        m = DN._TANI_RE.match(s)
        if not m:
            continue
        ileti, secenek, kategori = m["ileti"], "", ""
        k = _KUYRUK_RE.search(ileti)
        if k:
            ileti = ileti[: k.start()]
            parcalar = [x.strip() for x in k.group(1).split(",")]
            for p in parcalar:
                if p.startswith("-W"):
                    secenek = p
            kategori = parcalar[-1]
        if m["tur"] == "note":
            if son is not None:
                son["notlar"].append({"yer": _yer(m["yol"], dosya, onsoz), "satir": int(m["satir"]),
                                      "ileti": ileti[:200]})
            continue
        if "error" not in m["tur"]:
            son = None
            continue
        son = {"yer": _yer(m["yol"], dosya, onsoz), "satir": int(m["satir"]), "sutun": int(m["sutun"]),
               "ileti": ileti[:400], "secenek": secenek, "sinif": D._sinif(ileti, kategori),
               "f1": f1_turu(ileti, secenek),
               "aralik": [[int(x) for x in a] for a in DN._ARALIK_RE.findall(m["aralik"])], "notlar": []}
        hatalar.append(son)
    return hatalar


def _derle_tek(proje: Path, kayit: dict) -> dict:
    arg = list(kayit["arguments"])
    i = arg.index(BR.DERLE_BAYRAGI)
    dosya = arg[-1]
    arg = ["/usr/bin/clang", *arg[1:i], BR.SOZDIZIMI_BAYRAGI, *BR.TANI_BAYRAKLARI, BR.ARALIK_BAYRAGI, dosya]
    birim = BR.kopyadan_birim(dosya)
    try:
        s = subprocess.run(arg, cwd=str(proje), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=DOSYA_SURESI_SN, check=False)
        kod, ham = s.returncode, s.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        kod, ham = None, ""
    return {"birim": birim, "kopya": dosya != birim, "gecti": kod == 0, "zaman_asimi": kod is None,
            "hatalar": ham_coz(ham, dosya, birim)}


def dok(kok: Path, a: str, cikti: Path) -> dict:
    proje = proje_dizini(kok, a)
    komutlar = json.loads((proje / BR.DIZIN / BR.KOMUT_DOSYASI).read_text(encoding="utf-8"))
    komutlar = [k for k in komutlar if k["file"].endswith(".c") and f"/{BR.VERI_DIZINI}/" not in k["file"]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as h:
        sonuc = list(h.map(lambda k: _derle_tek(proje, k), komutlar))
    cikti.mkdir(parents=True, exist_ok=True)
    with (cikti / f"{a.replace('/', '__')}.jsonl").open("w", encoding="utf-8") as f:
        for r in sorted(sonuc, key=lambda r: r["birim"]):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"ikili": a, "dosya": len(sonuc), "gecen": sum(r["gecti"] for r in sonuc),
            "zaman_asimi": sum(r["zaman_asimi"] for r in sonuc),
            "hata": sum(len(r["hatalar"]) for r in sonuc)}


def dok_oku(dizin: Path, a: str) -> list[dict]:
    f = dizin / f"{a.replace('/', '__')}.jsonl"
    return [json.loads(s) for s in f.read_text(encoding="utf-8").splitlines() if s.strip()]


# ---------------------------------------------------------------------------
# Evren ve çağrı yeri taraması
# ---------------------------------------------------------------------------
_CAGRI_RE = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
_CAGRI_OLMAYAN = B.C_ANAHTAR_SOZCUKLER | frozenset({"__attribute__", "_Static_assert", "__builtin_va_arg"})

CAGRILAN_TANIM = "program_tanimdan"
CAGRILAN_TASLAK_GHIDRA = "taslak_ghidra_imzasi"
CAGRILAN_TABLO = "kitaplik_tablosu"
CAGRILAN_BILDIRIMSIZ = "bildirimsiz"
CAGRILAN_DOLAYLI = "dolayli"


@dataclasses.dataclass(frozen=True)
class CagriYeri:
    birim: str
    cagiran: str
    cagrilan: str
    satir: int
    bas: int            # `ad(`'in açılış parantezi (metin konumu)
    son: int            # kapanış parantezi
    arguman: int        # argüman sayısı (üst düzey virgül + 1; boş → 0)


def arguman_say(metin: str, maske: str, ac: int, kapa: int) -> int:
    """``(`` … ``)`` arasındaki üst düzey argüman sayısı. Virgüller maskeden (dizgi içindeki virgül
    sayılmaz), boşluk denetimi özgün metinden (tamamı dizgi olan argüman maskede boştur)."""
    ic = metin[ac + 1:kapa].strip()
    if not ic or ic == "void":
        return 0
    derinlik = n = 0
    for c in maske[ac + 1:kapa]:
        if c in "([{":
            derinlik += 1
        elif c in ")]}":
            derinlik -= 1
        elif c == "," and derinlik == 0:
            n += 1
    return n + 1


_BASLIK_ADI_RE = re.compile(r"([A-Za-z_]\w*)\s*\($")


def islev_adi(maske: str, isl) -> str:
    """Tanım başlığındaki işlev adı: parametre listesinin açılış parantezinden önceki belirteç."""
    baslik = maske[isl.bas:isl.govde].rstrip()
    if not baslik.endswith(")"):
        return ""
    d = 0
    for j in range(len(baslik) - 1, -1, -1):
        d += baslik[j] == ")"
        d -= baslik[j] == "("
        if d == 0:
            m = _BASLIK_ADI_RE.search(baslik[:j + 1])
            return m.group(1) if m else ""
    return ""


def cagri_yerleri(metin: str, birim: str, adlar) -> list[CagriYeri]:
    """Birimin işlev gövdelerindeki ``ad(…)`` çağrıları (``ad ∈ adlar``). Dizgi ve yorum maskeli.

    Dizgi sabiti maskede boşluktur: yalnız dizgiden oluşan argüman özgün metinden sayılır."""
    maske = DN.kod_maskesi(metin)
    sonuc: list[CagriYeri] = []
    for isl in DN.islevleri_bul(metin, maske):
        cagiran = islev_adi(maske, isl)
        for m in _CAGRI_RE.finditer(maske, isl.govde, isl.son):
            ad = m.group(1)
            if ad in _CAGRI_OLMAYAN or ad not in adlar:
                continue
            ac = m.end() - 1
            kapa = DN._eslesen(maske, ac)
            if kapa < 0:
                continue
            sonuc.append(CagriYeri(birim, cagiran, ad, metin.count("\n", 0, m.start()) + 1, ac, kapa,
                                   arguman_say(metin, maske, ac, kapa)))
    return sonuc


def bildirim_aritesi(karar: B.IslevKarari) -> tuple[int | None, bool]:
    """(parametre sayısı, ``...``) — bildirimi yazılan işlev için; yazılmıyorsa (None, False)."""
    if karar.bildirim is None:
        return None, False
    imza = B.imza_ayristir(karar.bildirim.rstrip().rstrip(";"), karar.ad)
    if imza is None:
        return None, False
    return len(imza.parametreler), imza.degisken


def cagrilan_turu(karar: B.IslevKarari | None) -> str:
    if karar is None or karar.bildirim is None:
        return CAGRILAN_BILDIRIMSIZ
    return {B.KAYNAK_TANIM: CAGRILAN_TANIM, B.KAYNAK_GHIDRA: CAGRILAN_TASLAK_GHIDRA,
            B.KAYNAK_IMZA_TABLOSU: CAGRILAN_TABLO}.get(karar.kaynak, CAGRILAN_BILDIRIMSIZ)


def evren_yukle(kok: Path, a: str):
    proje = proje_dizini(kok, a)
    girdi = BR.girdi_oku(proje, statik_dizini(kok, a))
    return girdi, BR.evren_kur(girdi)


def envanter(kok: Path, a: str) -> dict:
    """Çağrılan başına: bildirim aritesi, çağrı yerlerindeki argüman sayılarının dağılımı."""
    girdi, evren = evren_yukle(kok, a)
    adlar = evren.islevler
    cagrilanlar: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    yerler = 0
    for k in sorted(girdi.birimler):
        for c in cagri_yerleri(girdi.birimler[k], k, adlar):
            cagrilanlar[c.cagrilan][c.arguman] += 1
            yerler += 1
    satirlar = []
    for ad in sorted(cagrilanlar):
        karar = adlar[ad]
        n, degisken = bildirim_aritesi(karar)
        dag = cagrilanlar[ad]
        satirlar.append({"ad": ad, "tur": cagrilan_turu(karar), "taslak": ad.startswith("thunk_"),
                         "bildirim": n, "degisken": degisken, "neden": karar.neden,
                         "dagilim": {str(x): c for x, c in sorted(dag.items())},
                         "farkli": len(dag), "yer": sum(dag.values()),
                         "uyusmayan": (sum(c for x, c in dag.items()
                                           if (x < n if degisken else x != n)) if n is not None else None)})
    return {"ikili": a, "cagri_yeri": yerler, "cagrilan": len(satirlar), "satirlar": satirlar}


def envanter_ozeti(e: dict) -> dict:
    oz: dict = {"ikili": e["ikili"], "cagri_yeri": e["cagri_yeri"], "cagrilan": e["cagrilan"]}
    tur: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for s in e["satirlar"]:
        t = s["tur"] + ("|degisken" if s["degisken"] else "")
        c = tur[t]
        c["cagrilan"] += 1
        c["yer"] += s["yer"]
        if s["bildirim"] is None:
            continue
        n = s["bildirim"]
        az = sum(v for k, v in s["dagilim"].items() if int(k) < n)
        cok = sum(v for k, v in s["dagilim"].items() if int(k) > n and not s["degisken"])
        c["az_yer"] += az
        c["cok_yer"] += cok
        if az or cok:
            c["uyusmayan_cagrilan"] += 1
            # çağrı yerleri kendi aralarında tutarlı mı
            c["uyusmayan_tek_arite" if s["farkli"] == 1 else "uyusmayan_cok_arite"] += 1
            if s["farkli"] == 1:
                c["tek_arite_yer"] += s["yer"]
            # çoğunluk: uyuşmayan çağrı yerlerinin hepsi aynı sayıda mı ve bildirime uyan çağrı yeri var mı
            uyan = s["dagilim"].get(str(n), 0)
            c["uyan_yeri_olmayan" if not uyan else "uyan_yeri_olan"] += 1
    oz["tur"] = {k: dict(v) for k, v in sorted(tur.items())}
    return oz


def tanim_adresleri(girdi) -> dict[str, int]:
    """Çıktıdaki işlev adı → adres (tanımın ``// Address:`` satırı; ad haritası adı değiştirmiş olabilir)."""
    adres: dict[str, int] = {}
    for k in sorted(girdi.birimler):
        for t in B.birim_tanimlari(girdi.birimler[k], k):
            if t.adres is not None:
                adres.setdefault(t.ad, t.adres)
    return adres


def tanim_adresleri_hepsi(girdi) -> dict[str, set[int]]:
    """Çıktıdaki işlev adı → tanımlandığı BÜTÜN adresler (ELF'te içe aktarım adı PLT taslağı + dış yer tutucu)."""
    adres: dict[str, set[int]] = {}
    for k in sorted(girdi.birimler):
        for t in B.birim_tanimlari(girdi.birimler[k], k):
            if t.adres is not None:
                adres.setdefault(t.ad, set()).add(t.adres)
    return adres


def ham_ikili(taban: Path, a: str) -> Path:
    st = statik_dizini(taban, a)
    hamlar = [p for p in sorted((st.parent / "raw").iterdir()) if p.is_file() and p.name != "target_info.json"]
    if len(hamlar) != 1:
        raise SystemExit(f"{st.parent / 'raw'}: {len(hamlar)} girdi dosyası")
    return hamlar[0]


def degisken_tanimlar(taban: Path, a: str, girdi) -> tuple[set[str], set[str], bool]:
    """Değişken argümanlı tanımlar: (makine tanıyıcısının dedikleri, DWARF'ın dedikleri, DWARF var mı).

    Makine: ``karadul.ghidra.degisken_arguman.tani`` (GK-VA1'in ölçütü; ürünün kendi tanıyıcısı).
    DWARF: ``DW_TAG_unspecified_parameters`` (yalnız Debian ikilileri; ikinci tanık)."""
    st = statik_dizini(taban, a)
    abi, kodlar, _ = VAO.islev_kodlari(ham_ikili(taban, a), st / BR.ISLEV_DOKUMU)
    adres = tanim_adresleri(girdi)
    makine = set()
    for ad, adr in adres.items():
        kod = kodlar.get(adr)
        if kod is None:
            continue
        try:
            if VAO.VA.tani(kod, adr, abi).degisken:
                makine.add(ad)
        except Exception:  # noqa: BLE001
            continue
    dwarf: set[str] = set()
    esleme = json.loads(VAO.DBGSYM_ESLEME.read_text(encoding="utf-8")) if VAO.DBGSYM_ESLEME.is_file() else {}
    var = abi == VAO.VA.ABI_AAPCS64 and a in esleme
    if var:
        zemin, _simge = dwarf_oku(Path(esleme[a]["debug"]))
        for ad, adr in adres.items():
            z = zemin.get(adr - VAO.ELF_GHIDRA_TABANI)
            if z is not None and z["degisken"]:
                dwarf.add(ad)
    return makine, dwarf, var


def hata_cagrilani(h: dict) -> str | None:
    """Arite hatasının çağrılanı: derleyicinin "'ad' declared here" notundan (dolaylı çağrıda not yok)."""
    return next((m.group(1) for n in h["notlar"] for m in [_BILDIRILDI_RE.match(n["ileti"])] if m), None)


def alt_sinif(h: dict, evren, makine: set[str], dwarf: set[str]) -> str:
    """Bir hatanın F-1 alt sınıfı: alt tür × çağrılanın türü (değişken argümanlılar ayrı)."""
    t = h["f1"]
    if t not in ARITE_TURLERI or h["yer"] != "kendi":
        return t if t != TUR_DIGER else "diger:" + h["sinif"]
    ad = hata_cagrilani(h)
    if ad is None:
        return f"{t}|{CAGRILAN_DOLAYLI}"
    karar = evren.islevler.get(ad)
    tur = cagrilan_turu(karar)
    if karar is not None and karar.bildirim and "..." in karar.bildirim:
        tur += "|degisken"
    elif ad in makine or ad in dwarf:
        tur += "|degisken_taninan"
    if ad.startswith("thunk_"):
        tur += "|taslak"
    return f"{t}|{tur}"


# ---------------------------------------------------------------------------
# say: dosya düzeyi
# ---------------------------------------------------------------------------
def say(dok_dizini: Path, ikililer) -> dict:
    top: collections.Counter = collections.Counter()
    ilk_sinif: collections.Counter = collections.Counter()
    ilk_f1: collections.Counter = collections.Counter()
    icinde: collections.Counter = collections.Counter()
    hata_tur: collections.Counter = collections.Counter()
    yalniz: collections.Counter = collections.Counter()
    ikili_basina = {}
    cagrilan_notu: collections.Counter = collections.Counter()
    for a in ikililer:
        R = dok_oku(dok_dizini, a)
        ib: collections.Counter = collections.Counter()
        for r in R:
            ib["dosya"] += 1
            if r["gecti"]:
                ib["gecen"] += 1
                continue
            hs = r["hatalar"]
            if not hs:
                ib["hatasiz_gecmeyen"] += 1
                continue
            ilk = hs[0]
            ilk_sinif[f"{ilk['yer']}:{ilk['sinif']}"] += 1
            ib[f"ilk_sinif:{ilk['sinif']}"] += 1
            if ilk["sinif"] == "cagri_tip":
                ilk_f1[ilk["f1"]] += 1
                ib[f"ilk_cagri_tip:{ilk['f1']}"] += 1
            turler = [h["f1"] for h in hs]
            for t in set(turler):
                icinde[t] += 1
            for h in hs:
                hata_tur[h["f1"]] += 1
                if h["f1"] in ARITE_TURLERI:
                    ad = next((m.group(1) for n in h["notlar"]
                               for m in [_BILDIRILDI_RE.match(n["ileti"])] if m), None)
                    cagrilan_notu["adli" if ad else "adsiz (dolaylı / işaretçi)"] += 1
            kume = frozenset(turler)
            if TUR_DIGER not in kume:
                anahtar = "+".join(sorted(kume))
                yalniz[anahtar] += 1
                if kume <= set(F1_TURLERI):
                    ib["yalniz_f1"] += 1
                if kume <= set(ARITE_TURLERI):
                    ib["yalniz_arite"] += 1
            ib["ilk_f1_sinifi"] += ilk["f1"] in F1_TURLERI
            ib["icinde_f1"] += bool(set(turler) & set(F1_TURLERI))
            ib["icinde_arite"] += bool(set(turler) & set(ARITE_TURLERI))
        ikili_basina[a] = dict(sorted(ib.items()))
        top.update({k: v for k, v in ib.items() if not k.startswith("ilk_")})
        top["ilk_f1_sinifi"] += ib["ilk_f1_sinifi"]
    return {"toplam": dict(sorted(top.items())), "ilk_sinif": dict(ilk_sinif.most_common()),
            "ilk_cagri_tip_alt_tur": dict(ilk_f1.most_common()),
            "icinde_gectigi_dosya": dict(icinde.most_common()), "hata": dict(hata_tur.most_common()),
            "yalniz_bu_turlerle_kalan_dosya": dict(yalniz.most_common()),
            "arite_hatasinda_cagrilan": dict(cagrilan_notu), "ikili_basina": ikili_basina}


# ---------------------------------------------------------------------------
# hata_ayrinti: arite hatalarının çağrılan türü / yön / fark dağılımı (envanterle birleştirir)
# ---------------------------------------------------------------------------
def hata_ayrinti(kok: Path, dok_dizini: Path, a: str, taban: Path | None = None) -> dict:
    girdi, evren = evren_yukle(kok, a)
    makine, dwarf, dwarf_var = degisken_tanimlar(taban, a, girdi) if taban else (set(), set(), False)
    R = dok_oku(dok_dizini, a)
    c: collections.Counter = collections.Counter()
    fark: collections.Counter = collections.Counter()
    cagrilan_hata: collections.Counter = collections.Counter()
    kume: collections.Counter = collections.Counter()
    for r in R:
        siniflar = set()
        for h in r["hatalar"]:
            x = alt_sinif(h, evren, makine, dwarf)
            siniflar.add(x)
            if h["f1"] not in ARITE_TURLERI or h["yer"] != "kendi":
                continue
            ad = hata_cagrilani(h)
            bek, ver, _ = arite_oku(h["ileti"])
            c[x] += 1
            if ad is not None:
                cagrilan_hata[(x.split("|", 1)[1], ad)] += 1
            if bek is not None and ver is not None:
                fark[f"{x}|{ver - bek:+d}"] += 1
        if not r["gecti"] and siniflar:
            kume["+".join(sorted(siniflar))] += 1
    en_cok = collections.defaultdict(list)
    for (tur, ad), n in cagrilan_hata.most_common():
        if len(en_cok[tur]) < 8:
            en_cok[tur].append([ad, n])
    adres = tanim_adresleri(girdi)
    return {"ikili": a, "tur": dict(sorted(c.items())), "fark": dict(sorted(fark.items())),
            "hatali_cagrilan": dict(collections.Counter(t for (t, _a) in cagrilan_hata)),
            "degisken_tanim": {"makine": len(makine), "dwarf": len(dwarf) if dwarf_var else None,
                               "ikisi": len(makine & dwarf) if dwarf_var else None,
                               "tanim": len(adres)},
            "dosya_kumesi": dict(kume.most_common()), "en_cok": dict(en_cok)}


def kume_alt(kume: dict, izin: set[str]) -> int:
    """Hata kümesi ``izin``'in alt kümesi olan (yalnız bu alt sınıflar kalksa geçecek) dosya sayısı."""
    return sum(c for k, c in kume.items() if set(k.split("+")) <= izin)


# ---------------------------------------------------------------------------
# tanik: makine kodu (Capstone) + DWARF
# ---------------------------------------------------------------------------
ARG_N = 8
# Yazmaç durumu: olası değer kaynaklarının bit kümesi (birleşim = VEYA).
D_GIRIS = 1       # işlev girişindeki değer (çağıranın kendi parametresi olabilir)
D_YAZILDI = 2     # girişten / son çağrıdan beri yazıldı
D_DONUS = 4       # önceki çağrının dönüş değeri (x0)
D_BOZUK = 8       # önceki çağrı bozdu, sonra yazılmadı (çöp)


def _capstone():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    return md


def _x_no(i, reg_id: int) -> int | None:
    ad = i.reg_name(reg_id)
    if ad and len(ad) >= 2 and ad[0] in "xw" and ad[1:].isdigit():
        return int(ad[1:])
    return None


def _v_no(i, reg_id: int) -> int | None:
    ad = i.reg_name(reg_id)
    if ad and len(ad) >= 2 and ad[0] in "qdshbv" and ad[1:].isdigit():
        return int(ad[1:])
    return None


_DAL_KOSULLU = ("cbz", "cbnz", "tbz", "tbnz")
_BITIREN = ("ret", "br", "retaa", "retab", "braa", "brab", "udf", "brk")
_CAGRI = ("bl", "blr", "blraa", "blrab", "blraaz", "blrabz")


def islev_coz(md, kod: bytes, adres: int) -> list:
    return list(md.disasm(kod, adres))


def dal_hedefi(i) -> int | None:
    """``b`` / ``bl`` / ``b.<koşul>`` / ``cbz`` ailesinin hedef adresi (son anlık işlenen)."""
    import capstone.arm64 as A
    mn = i.mnemonic
    if not (mn in ("b", "bl") or mn.startswith("b.") or mn in _DAL_KOSULLU):
        return None
    hedef = None
    for op in i.operands:
        if op.type == A.ARM64_OP_IMM:
            hedef = op.imm
    return hedef


def akis_cozumle(komutlar: list, bas: int, son: int):
    """İleri "olabilir" veri akışı (işlev içi): her komutun GİRİŞİNDE x0–x7'nin olası durumları.

    Dönen: (giris: adres → (x durumu[8], v girişte mi[8]), okunan: bir yolda giriş değeriyle okunan
    x numaraları, gecis: bir yolda giriş değeriyle çağrıya / kuyruk çağrısına ulaşan x numaraları,
    v_okunan: giriş değeriyle okunan v0–v7). Çağrı x0–x18'i bozar; x0 dönüş değeridir.
    Sınır: dolaylı dal (``br``) hedefleri izlenmez (atlama tablosu); çağrılan işlev dönmüyorsa
    (``noreturn``) düşen akış yine izlenir."""
    if not komutlar:
        return {}, set(), set(), set()
    sira = {i.address: n for n, i in enumerate(komutlar)}
    ilk = komutlar[0].address
    giris: dict[int, tuple] = {ilk: ((D_GIRIS,) * ARG_N, (True,) * ARG_N)}
    okunan: set[int] = set()
    gecis: set[int] = set()
    v_okunan: set[int] = set()
    isler = [ilk]
    while isler:
        adr = isler.pop()
        n = sira[adr]
        i = komutlar[n]
        durum = list(giris[adr][0])
        vdurum = list(giris[adr][1])
        try:
            okur, yazar = i.regs_access()
        except Exception:  # noqa: BLE001
            okur, yazar = [], []
        mn = i.mnemonic
        cagri = mn in _CAGRI
        hedef = dal_hedefi(i)
        kuyruk = (mn == "b" and hedef is not None and not (bas <= hedef < son)) or mn in ("br", "braa", "brab")
        for r in okur:
            x = _x_no(i, r)
            if x is not None and x < ARG_N and durum[x] & D_GIRIS:
                okunan.add(x)
            v = _v_no(i, r)
            if v is not None and v < ARG_N and vdurum[v]:
                v_okunan.add(v)
        if cagri or kuyruk:
            gecis.update(x for x in range(ARG_N) if durum[x] & D_GIRIS)
        if cagri:
            durum = [D_BOZUK] * ARG_N
            durum[0] = D_DONUS
            vdurum = [False] * ARG_N
        else:
            for r in yazar:
                x = _x_no(i, r)
                if x is not None and x < ARG_N:
                    durum[x] = D_YAZILDI
                v = _v_no(i, r)
                if v is not None and v < ARG_N:
                    vdurum[v] = False
        ardillar: list[int] = []
        if mn in _BITIREN or kuyruk:
            pass
        elif mn == "b":
            if hedef in sira:
                ardillar.append(hedef)
        else:
            if (mn.startswith("b.") or mn in _DAL_KOSULLU) and hedef in sira:
                ardillar.append(hedef)
            if n + 1 < len(komutlar):
                ardillar.append(komutlar[n + 1].address)
        cikis = (tuple(durum), tuple(vdurum))
        for s_ in ardillar:
            eski = giris.get(s_)
            if eski is None:
                yeni = cikis
            else:
                yeni = (tuple(x | y for x, y in zip(eski[0], cikis[0])),
                        tuple(x or y for x, y in zip(eski[1], cikis[1])))
            if yeni != eski:
                giris[s_] = yeni
                isler.append(s_)
    return giris, okunan, gecis, v_okunan


def onde_gelen(durum: tuple, yasak: int) -> int:
    """Baştan itibaren, olası durumlarında ``yasak`` biti bulunmayan yazmaç sayısı."""
    n = 0
    for x in durum:
        if x & yasak:
            break
        n += 1
    return n


def dwarf_oku(debug: Path) -> tuple[dict[int, dict], dict[int, str]]:
    """dbgsym → (low_pc → {adli, degisken}, adres → simge adı). Adlar yalnız klon eki için okunur."""
    from elftools.elf.elffile import ELFFile
    zemin: dict[int, dict] = {}
    simge: dict[int, str] = {}
    with open(debug, "rb") as f:
        elf = ELFFile(f)
        st = elf.get_section_by_name(".symtab")
        if st is not None:
            for s in st.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
                    simge.setdefault(int(s["st_value"]), s.name)
        dw = elf.get_dwarf_info(follow_links=False)
        for cu in dw.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in die.attributes:
                    continue
                cocuk = list(die.iter_children())
                zemin[int(die.attributes["DW_AT_low_pc"].value)] = {
                    "degisken": any(c.tag == "DW_TAG_unspecified_parameters" for c in cocuk),
                    "adli": sum(1 for c in cocuk if c.tag == "DW_TAG_formal_parameter"),
                    "konumlu": sum(1 for c in cocuk if c.tag == "DW_TAG_formal_parameter"
                                   and "DW_AT_location" in c.attributes)}
    return zemin, simge


_KLON_RE = re.compile(r"\.(isra|constprop|part|cold|lto_priv)\b")


def tanik(kok: Path, taban: Path, dok_dizini: Path, a: str, esleme: dict, n_ornek: int, tohum: int) -> dict:
    """Arite hatası veren çağrı yerlerinden tohumlu örneklem; her biri için makine + DWARF tanığı.

    Eşleme kuralı (sınır): çağıran işlevde çağrılana giden TEK makine çağrısı (``bl`` / kuyruk ``b``)
    ve TEK metin çağrısı varsa çağrı yeri eşlenir; değilse ``eslenemedi`` (sayılır)."""
    import lief

    girdi, evren = evren_yukle(kok, a)
    st = statik_dizini(taban, a)
    ikili = lief.parse(str(ham_ikili(taban, a)))
    elf = isinstance(ikili, lief.ELF.Binary)
    kayma = VAO.ELF_GHIDRA_TABANI if elf else 0
    islevler = json.loads((st / BR.ISLEV_DOKUMU).read_text(encoding="utf-8"))["functions"]
    ada = {}
    adrese = {}
    for f in islevler:
        adr = int(f["address"], 16)
        adrese[adr] = f
        ada.setdefault(f["name"], adr)
    tanim_adresi = tanim_adresleri(girdi)
    makine_degisken, _dw, _var = degisken_tanimlar(taban, a, girdi)
    md = _capstone()
    onbellek: dict[int, tuple] = {}

    def coz(adr: int):
        if adr in onbellek:
            return onbellek[adr]
        f = adrese.get(adr)
        boy = int(f.get("size") or 0) if f else 0
        sonuc = None
        if boy >= 4:
            try:
                kod = bytes(ikili.get_content_from_virtual_address(adr - kayma, boy))
            except Exception:  # noqa: BLE001
                kod = b""
            if len(kod) >= 4:
                komutlar = islev_coz(md, kod, adr)
                if komutlar:
                    sonuc = (komutlar, *akis_cozumle(komutlar, adr, adr + boy))
        onbellek[adr] = sonuc
        return sonuc

    zemin, simge = ({}, {})
    if elf and a in esleme:
        zemin, simge = dwarf_oku(Path(esleme[a]["debug"]))

    # aday çağrı yerleri: dökümdeki arite hataları (kendi satırında, adlı çağrılan, program tanımı)
    R = dok_oku(dok_dizini, a)
    adaylar = []
    for r in R:
        metin = girdi.birimler.get(r["birim"])
        if metin is None:
            continue
        yerler = None
        for h in r["hatalar"]:
            if h["f1"] not in ARITE_TURLERI or h["yer"] != "kendi":
                continue
            ad = next((m.group(1) for n in h["notlar"] for m in [_BILDIRILDI_RE.match(n["ileti"])] if m), None)
            if ad is None:
                continue
            karar = evren.islevler.get(ad)
            if cagrilan_turu(karar) != CAGRILAN_TANIM or ad.startswith("thunk_"):
                continue
            bek, ver, _ = arite_oku(h["ileti"])
            if bek is None:
                continue
            if yerler is None:
                yerler = cagri_yerleri(metin, r["birim"], evren.islevler)
            ayni = [c for c in yerler if c.cagrilan == ad and c.satir == h["satir"]]
            cagiran = ayni[0].cagiran if ayni else None
            adaylar.append({"birim": r["birim"], "satir": h["satir"], "cagrilan": ad, "cagiran": cagiran,
                            "tur": h["f1"], "D": bek, "C": ver,
                            "metin_cagri": sum(1 for c in yerler if c.cagrilan == ad and c.cagiran == cagiran)})
    rng = random.Random(f"{tohum}:{a}")
    rng.shuffle(adaylar)
    secilen = adaylar[:n_ornek]
    sonuc = []
    for x in secilen:
        k = dict(x)
        cagiran_adr = tanim_adresi.get(x["cagiran"]) if x["cagiran"] else None
        cagrilan_adr = tanim_adresi.get(x["cagrilan"])
        k["hukum"] = "yargilanamaz"
        k["neden"] = None
        if cagiran_adr is None or cagrilan_adr is None:
            k["neden"] = "adres_yok"
            sonuc.append(k)
            continue
        cc = coz(cagiran_adr)
        ce = coz(cagrilan_adr)
        if cc is None or ce is None:
            k["neden"] = "kod_yok"
            sonuc.append(k)
            continue
        komutlar, giris, _ok, _gc, _vo = cc
        makine = [i for i in komutlar if i.mnemonic in ("bl", "b") and dal_hedefi(i) == cagrilan_adr]
        k["makine_cagri"] = len(makine)
        k["makine_kuyruk"] = sum(1 for i in makine if i.mnemonic == "b")
        k["degisken_makine"] = x["cagrilan"] in makine_degisken
        _k2, _g2, okunan, gecis, v_okunan = ce
        L = max(okunan) + 1 if okunan else 0
        U_cagrilan = max(okunan | gecis) + 1 if (okunan | gecis) else 0
        k["cagrilan_okunan"] = sorted(okunan)
        k["cagrilan_gecis"] = sorted(gecis)
        k["cagrilan_v_okunan"] = sorted(v_okunan)
        k["L"] = L
        k["U_cagrilan"] = U_cagrilan
        # DWARF
        dz = zemin.get(cagrilan_adr - kayma)
        sad = simge.get(cagrilan_adr - kayma, "")
        k["dwarf"] = dz
        k["klon"] = bool(_KLON_RE.search(sad))
        # çağrı yeri (tek ↔ tek eşleme)
        if len(makine) == 1 and x["metin_cagri"] == 1 and makine[0].address in giris:
            durum = giris[makine[0].address][0]
            k["yer_durum"] = list(durum)
            k["U_yer"] = onde_gelen(durum, D_BOZUK)                 # hiçbir yolda çöp olmayan önek
            k["yer_yazildi"] = onde_gelen(durum, D_BOZUK | D_GIRIS)   # her yolda yazılmış önek
        else:
            k["neden"] = "eslenemedi"
        # doğru sayı T
        T = None
        kaynak = None
        if v_okunan:
            k["kayan_nokta"] = True
        if dz is not None and not dz["degisken"] and not k["klon"] and not v_okunan:
            T, kaynak = dz["adli"], "dwarf"
            if T < L:
                T, kaynak = None, "dwarf_makine_celiski"
        elif not v_okunan and "U_yer" in k and L == min(U_cagrilan, k["U_yer"]) and not (dz and dz["degisken"]):
            T, kaynak = L, "makine_kesin"
        elif not v_okunan and L == U_cagrilan and not (dz and dz["degisken"]):
            T, kaynak = L, "makine_cagrilan_kesin"
        k["T"] = T
        k["T_kaynak"] = kaynak
        if (dz and dz["degisken"]) or k["degisken_makine"]:
            k["neden"] = "degisken_argumanli"
            T = None
            k["T"] = None
        if T is not None:
            if x["D"] == T and x["C"] != T:
                k["hukum"] = "tanim_dogru"
            elif x["C"] == T and x["D"] != T:
                k["hukum"] = "cagri_dogru"
            elif x["C"] != T and x["D"] != T:
                k["hukum"] = "ikisi_de_yanlis"
            else:
                k["hukum"] = "ikisi_de_dogru?"
        elif k["neden"] is None:
            k["neden"] = "T_bilinmiyor" + ("_kayan" if v_okunan else "") + ("_klon" if k["klon"] else "")
        sonuc.append(k)
    oz: collections.Counter = collections.Counter()
    for k in sonuc:
        oz[f"{k['tur']}|{k['hukum']}" + (f"|{k['neden']}" if k["hukum"] == "yargilanamaz" else f"|{k['T_kaynak']}")] += 1
    return {"ikili": a, "aday": len(adaylar), "orneklem": len(sonuc), "ozet": dict(sorted(oz.items())),
            "kayitlar": sonuc}


# ---------------------------------------------------------------------------
# capraz: ürünün metin tabanlı tüketim kararı ↔ Capstone (özgün ikili) + değişken / DWARF denetimi
# ---------------------------------------------------------------------------
#: Capstone 5.0.7 ``regs_access`` düzeltmeleri (ölçüldü: S8'de komut komut karşılaştırma, ``komut_capraz``):
#: (1) UBFM / SBFM takma adlarında hedef yazmaç "okunan" da sayılıyor; anlamı hedefi okumaz
#:     (Ghidra 12.1.2 ``AARCH64base.sinc``: ``sxtw``: ``Rd = sext(Rn)``; ``lsr``: ``Rd = Rn >> imm``; BFM okur).
#: (2) bayrak kuran ``adds`` / ``subs`` … bazı kodlamalarda hedef yazmaç "yazılan"da yok (yalnız ``nzcv``).
_CS_BIT_ALANI = frozenset("sxtw sxtb sxth uxtw uxtb uxth lsl lsr asr ubfx sbfx ubfiz sbfiz ubfm sbfm".split())
_CS_BAYRAKLI = frozenset("adds subs ands bics adcs sbcs negs ngcs".split())
#: (3) aynı hata bayraklı aritmetikte ve anlık değerli kayan / vektör taşımada da görüldü (ör.
#:     ``adds w1,w11,#1``: w1 "okunan"; ``fmov d0,#10.0``, ``mvni v0.2s,#0x80``: hedef "okunan"). Bu
#:     komutların hiçbiri hedefini okumaz (hedef ayrıca kaynak işleneni değilse).
_CS_HEDEF_OKUMAZ = _CS_BIT_ALANI | _CS_BAYRAKLI | frozenset("fmov movi mvni".split())


def capstone_etkisi(i) -> tuple[int, int]:
    """Capstone'dan (okunan, yazılan) argüman yazmacı bitleri (x0–x7 → 0–7, v0–v7 → 8–15), düzeltmeli."""
    import capstone.arm64 as A

    okur, yazar = i.regs_access()

    def maske(kume) -> int:
        m = 0
        for r in kume:
            x = _x_no(i, r)
            if x is not None and x < ARG_N:
                m |= 1 << x
            v = _v_no(i, r)
            if v is not None and v < ARG_N:
                m |= 1 << (ARG_N + v)
        return m

    oku, yaz = maske(okur), maske(yazar)
    ops = list(i.operands)
    if ops and ops[0].type == A.ARM64_OP_REG:
        hedef = maske([ops[0].reg])
        obur = maske([o.reg for o in ops[1:] if o.type == A.ARM64_OP_REG])
        if i.mnemonic in _CS_HEDEF_OKUMAZ:
            oku &= ~(hedef & ~obur)
        if i.mnemonic in _CS_BAYRAKLI:
            yaz |= hedef
    return oku, yaz


def komut_capraz(kok: Path, taban: Path, a: str) -> dict:
    """Ürünün metin tabanlı komut modeli ↔ Capstone, dökümdeki HER komutta.

    Güvensiz yön (kuralı yanlış kabule götürebilir): ürünün KAÇIRDIĞI okuma, ürünün FAZLADAN saydığı
    yazma. Güvenli yön (kural yalnız susar): ürünün fazladan okuması, eksik yazması."""
    import lief

    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    girdi, _evren = evren_yukle(kok, a)
    ikili = lief.parse(str(ham_ikili(taban, a)))
    kayma = VAO.ELF_GHIDRA_TABANI if isinstance(ikili, lief.ELF.Binary) else 0
    md = _capstone()
    c: collections.Counter = collections.Counter()
    kacan: collections.Counter = collections.Counter()
    fazla: collections.Counter = collections.Counter()
    gorulen: set[int] = set()
    for anahtar in sorted(girdi.birimler):
        metin = girdi.birimler[anahtar]
        if B._DOKUM_BASI not in metin:
            continue
        for d in CU.dokumleri_oku(metin):
            for k in d.komutlar:
                if k.adres in gorulen:
                    continue
                gorulen.add(k.adres)
                c["komut"] += 1
                try:
                    b = bytes(ikili.get_content_from_virtual_address(k.adres - kayma, 4))
                except Exception:  # noqa: BLE001
                    b = b""
                ins = list(md.disasm(b, k.adres)) if len(b) == 4 else []
                if len(ins) != 1:
                    c["capstone_cozemedi"] += 1
                    continue
                try:
                    co, cy = capstone_etkisi(ins[0])
                except Exception:  # noqa: BLE001
                    c["capstone_erisim_yok"] += 1
                    continue
                uo, uy = CU.komut_etkisi(k)
                c["karsilastirilan"] += 1
                if co & ~uo:
                    c["GUVENSIZ_okuma_kacti"] += 1
                    kacan[k.ad] += 1
                if uy & ~cy:
                    c["GUVENSIZ_fazla_yazma"] += 1
                    fazla[k.ad] += 1
                c["guvenli_fazla_okuma"] += bool(uo & ~co)
                c["guvenli_eksik_yazma"] += bool(cy & ~uy)
    return {"ikili": a, "sayac": dict(sorted(c.items())), "okuma_kacan_komut": dict(kacan.most_common()),
            "fazla_yazma_komut": dict(fazla.most_common())}


def capstone_akisi(md, ikili, kayma: int, dokum) -> "object":
    """Ürünün dökümündeki adreslerin ÖZGÜN İKİLİDEN Capstone ile çözümü → ``cagri_uzlasma.IslevAkisi``.

    Bağımsız olan: baytların kaynağı (ikili, Ghidra'nın metni değil) ve komut etkisi (Capstone
    ``regs_access``; ürünün metin modeli değil). Akış kuralları (çağrı / kuyruk / dışarı düşme) ürünle aynı."""
    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    komutlar = []
    for k in dokum.komutlar:
        try:
            b = bytes(ikili.get_content_from_virtual_address(k.adres - kayma, 4))
        except Exception:  # noqa: BLE001
            b = b""
        d = list(md.disasm(b, k.adres)) if len(b) == 4 else []
        if len(d) != 1:
            return CU.IslevAkisi(CU.TUM, (), belirsiz=True)
        komutlar.append(d[0])
    if not komutlar or komutlar[0].address != dokum.adres:
        return CU.IslevAkisi(CU.TUM, (), belirsiz=True)
    sira = {i.address: n for n, i in enumerate(komutlar)}
    giris = {0: CU.TUM}
    okunan = 0
    cagrilar: dict = {}
    isler = [0]

    def gec(n, hedef, durum):
        if durum:
            cagrilar[(n, hedef)] = cagrilar.get((n, hedef), 0) | durum

    while isler:
        n = isler.pop()
        i = komutlar[n]
        durum = giris[n]
        try:
            oku, yaz = capstone_etkisi(i)
        except Exception:  # noqa: BLE001
            return CU.IslevAkisi(CU.TUM, (), belirsiz=True)
        okunan |= oku & durum
        mn = i.mnemonic
        hedef = dal_hedefi(i)
        ardil = []
        dusen = True
        if mn in _CAGRI or mn in ("svc", "hvc", "smc"):
            gec(n, hedef if mn == "bl" else None, durum)
            durum = 0
        elif mn in ("br", "braa", "brab", "braaz", "brabz"):
            gec(n, None, durum)
            dusen = False
        elif mn in ("ret", "retaa", "retab", "udf", "brk"):
            dusen = False
        elif mn == "b":
            dusen = False
            if hedef in sira:
                ardil.append(sira[hedef])
            else:
                gec(n, hedef, durum)
        elif mn.startswith("b.") or mn in _DAL_KOSULLU:
            if hedef in sira:
                ardil.append(sira[hedef])
            else:
                gec(n, hedef, durum)
        else:
            durum &= ~yaz
        if dusen:
            if n + 1 < len(komutlar) and komutlar[n + 1].address == i.address + 4:
                ardil.append(n + 1)
            else:
                gec(n, None, durum)
        for j in ardil:
            eski = giris.get(j)
            yeni = durum if eski is None else (eski | durum)
            if yeni != eski:
                giris[j] = yeni
                isler.append(j)
    return CU.IslevAkisi(okunan, tuple((h, m) for (_n, h), m in sorted(
        cagrilar.items(), key=lambda x: (x[0][0], -1 if x[0][1] is None else x[0][1]))))


def capraz(kok: Path, taban: Path, a: str, tohum: int, n_ornek: int) -> dict:
    """M kolunun (``fazla``) yeniden oynatma kökünde: uzlaşma yazılan program çağrılanları için

    * P6: Capstone kapanışı "fazladan yazmaç tüketiliyor" diyor mu (beklenti 0);
    * P5: çağrılan değişken argümanlı mı (makine tanıyıcısı ∪ DWARF; beklenti 0);
    * P7: DWARF parametre sayısı ↔ bildirim (tanım doğru / çağrı doğru), tohumlu örneklem."""
    import lief

    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    girdi, evren = evren_yukle(kok, a)
    proje = CU.baglam_kur(CU.CAGRI_MAKINE, evren, girdi.birimler, girdi.islevler, girdi.program_bilgisi)
    kayit = json.loads((proje_dizini(kok, a) / BR.DIZIN / BR.KAYIT_DOSYASI).read_text(encoding="utf-8"))
    yazilan = [k for b in kayit["donusum"]["birimler"].values() for k in (b.get("cagri") or {}).get("kayitlar", [])]
    ikili = lief.parse(str(ham_ikili(taban, a)))
    elf = isinstance(ikili, lief.ELF.Binary)
    kayma = VAO.ELF_GHIDRA_TABANI if elf else 0
    md = _capstone()
    adres = tanim_adresleri(girdi)
    # Capstone akışları: ürünün gördüğü bütün dökümler (aynı adres kümesi)
    akis_c: dict[int, object] = {}
    akis_u: dict[int, object] = {}
    for anahtar in sorted(girdi.birimler):
        metin = girdi.birimler[anahtar]
        if B._DOKUM_BASI not in metin:
            continue
        for d in CU.dokumleri_oku(metin):
            if d.adres in akis_c:
                continue
            akis_u[d.adres] = CU.akis_cozumle(d)
            akis_c[d.adres] = capstone_akisi(md, ikili, kayma, d)
    taslak = CU._taslak_adresleri(girdi.islevler)
    imzalar = {ad: CU.bildirim_imzasi(k.bildirim, ad) for ad, k in evren.islevler.items()}

    hepsi = tanim_adresleri_hepsi(girdi)

    def sabitler(akislar) -> dict[int, int]:
        sabit: dict[int, int] = {}
        for ad in sorted(hepsi):
            for adr in sorted(hepsi[ad]):
                ak = akislar.get(adr)
                if adr not in taslak or ak is None:
                    continue
                if ak.belirsiz or any(h is None for h, _m in ak.cagrilar):
                    kr = evren.islevler.get(ad)
                    guvenilir = kr is not None and kr.bildirim is not None and kr.kaynak in (
                        B.KAYNAK_GHIDRA, B.KAYNAK_IMZA_TABLOSU)
                    sabit[adr] = sabit.get(adr, 0) | (CU.imza_maskesi(imzalar.get(ad)) if guvenilir else CU.TUM)
        return sabit

    t_c = CU.tuketim_kapanisi(akis_c, sabitler(akis_c))
    t_u = CU.tuketim_kapanisi(akis_u, sabitler(akis_u))
    makine_deg, dwarf_deg, dwarf_var = degisken_tanimlar(taban, a, girdi)
    esleme = json.loads(VAO.DBGSYM_ESLEME.read_text(encoding="utf-8")) if VAO.DBGSYM_ESLEME.is_file() else {}
    zemin, simge = dwarf_oku(Path(esleme[a]["debug"])) if (elf and a in esleme) else ({}, {})

    c: collections.Counter = collections.Counter()
    ihlal = []
    # çağrılan düzeyi: ürünün KANIT_MAKINE dediği bütün işlevler
    for ad, kr in proje.kararlar.items():
        if kr.kanit != CU.KANIT_MAKINE:
            if kr.neden == CU.RET_TUKETIYOR and ad in adres:
                ust = ~((1 << kr.d) - 1)
                c["urun_tuketiyor"] += 1
                c["urun_tuketiyor_capstone_tuketmiyor"] += not (t_c.get(adres[ad], CU.TUM) & ust)
            continue
        ust = ~((1 << kr.d) - 1)
        c["urun_kanit_makine"] += 1
        if t_c.get(adres[ad], CU.TUM) & ust:
            c["P6_ihlal_cagrilan"] += 1
            ihlal.append({"ad": ad, "d": kr.d, "capstone": t_c.get(adres[ad], CU.TUM), "urun": t_u.get(adres[ad])})
        if ad in makine_deg or ad in dwarf_deg:
            c["kanit_makine_ama_degisken_tanim"] += 1
    # çağrı yeri düzeyi: yazılan uzlaşmalar
    makine_yazilan = [k for k in yazilan if k["kanit"] == CU.KANIT_MAKINE]
    c["yazilan"] = len(yazilan)
    c["yazilan_makine"] = len(makine_yazilan)
    c["yazilan_tablo"] = len(yazilan) - len(makine_yazilan)
    for k in yazilan:
        ad = k["cagrilan"]
        if ad in makine_deg or ad in dwarf_deg:
            c["P5_ihlal_yazilan_degisken"] += 1
        if k["kanit"] == CU.KANIT_MAKINE and t_c.get(adres.get(ad, -1), CU.TUM) & ~((1 << k["sonra"]) - 1):
            c["P6_ihlal_yazilan"] += 1
    # P7: DWARF örneklemi (yalnız makine kanıtlı; klon ve değişken hariç)
    rng = random.Random(f"{tohum}:{a}")
    sirali = sorted(makine_yazilan, key=lambda k: (k["dosya"], k["satir"], k["sutun"]))
    rng.shuffle(sirali)
    p7: collections.Counter = collections.Counter()
    ornek = 0
    for k in sirali:
        if ornek >= n_ornek:
            break
        ad = k["cagrilan"]
        adr = adres.get(ad)
        z = zemin.get(adr - kayma) if adr is not None else None
        if not zemin:
            p7["dwarf_yok (mac)"] += 1
            ornek += 1
            continue
        if z is None:
            p7["dwarf_kaydi_yok"] += 1
        elif z["degisken"]:
            p7["degisken"] += 1
        elif _KLON_RE.search(simge.get(adr - kayma, "")):
            p7["klon"] += 1
        elif z["adli"] == k["sonra"]:
            p7["tanim_dogru"] += 1
        elif z["adli"] > k["sonra"]:
            p7["cagri_dogru (kaynakta parametre var, makinede tüketilmiyor)" if z["adli"] >= k["once"]
               else "kaynak_arada (D < T < C)"] += 1
        else:
            p7["kaynak_az (T < D)"] += 1
        # makinede okunan yazmacı atılan (Capstone: doğrudan okuma)
        ak = akis_c.get(adr)
        if ak is not None and not ak.belirsiz and ak.okunan & CU.X_MASKESI & ~((1 << k["sonra"]) - 1):
            p7["MAKINEDE_OKUNAN_ATILDI"] += 1
        ornek += 1
    return {"ikili": a, "sayac": dict(sorted(c.items())), "p7": dict(sorted(p7.items())), "p7_orneklem": ornek,
            "ihlal": ihlal[:20], "dokumlu_islev": len(akis_c),
            "capstone_belirsiz": sum(1 for x in akis_c.values() if x.belirsiz),
            "urun_belirsiz": sum(1 for x in akis_u.values() if x.belirsiz)}


# ---------------------------------------------------------------------------
# k2_aday: K2 örneklemi (uzlaşma yazılan ve yeni derlenen işlevler) + N1 (bir argüman fazla atılmış mutant)
# ---------------------------------------------------------------------------
KUME_YENI = "f1_yeni"
KUME_N1 = "f1_n1_mutant"
KUME_KONTROL = "f1_kontrol"
K2_TOHUM = "f1-k2-20261211"
K2_TABLO_N = 30


KIP_N1 = "n1"            # bir argüman DAHA atılmış (negatif kontrol)
KIP_KONTROL = "kontrol"  # atılan argümanlar geri konmuş (işlev işaretçisi dönüşümüyle çağrı): kurala bağlı farkı ayırır


def cagriyi_degistir(metin: str, kayit: dict, kip: str) -> str | None:
    """Uzlaşmalı kopyada kaydın çağrısını (``ad(a1 … aD)``) prototipsiz işlev işaretçisiyle yeniden yazar:

    * ``KIP_N1``: ``((__typeof__(ad(a1 … aD)) (*)())ad)(a1 … a(D−1))`` — son argümanın yazmacı YAZILMAZ
      (D = 0 ise None);
    * ``KIP_KONTROL``: ``((__typeof__(ad(a1 … aD)) (*)())ad)(a1 … aD, <atılanlar>)`` — Ghidra'nın yazdığı
      bütün argümanlar yazmaçlarına yazılır (uzlaşma YOKMUŞ gibi; derlenir).

    Çağrı satırında ``ad(`` ve argüman sayısı ``sonra`` olan ilk çağrı; bulunamazsa None."""
    if kip == KIP_N1 and kayit["sonra"] < 1:
        return None
    satirlar = metin.split("\n")
    if not (1 <= kayit["satir"] <= len(satirlar)):
        return None
    bas = sum(len(x) + 1 for x in satirlar[: kayit["satir"] - 1])
    maske = DN.kod_maskesi(metin)
    for m in re.finditer(r"(?<![\w.>])" + re.escape(kayit["cagrilan"]) + r"\s*\(", maske[bas:]):
        ac = bas + m.end() - 1
        if maske.count("\n", bas, ac) > 0:
            break
        kapa = DN._eslesen(maske, ac)
        if kapa < 0 or arguman_say(metin, maske, ac, kapa) != kayit["sonra"]:
            continue
        virgul, d = [], 0
        for j in range(ac + 1, kapa):
            ch = maske[j]
            d += ch in "([{"
            d -= ch in ")]}"
            if ch == "," and d == 0:
                virgul.append(j)
        cagri = metin[bas + m.start(): kapa + 1]
        if kip == KIP_N1:
            arg = metin[ac + 1: virgul[-1]] if virgul else ""
        else:
            kalan = metin[ac + 1: kapa].strip()
            arg = ",".join(([kalan] if kayit["sonra"] else []) + list(kayit["atilan"]))
        yeni = f"((__typeof__({cagri}) (*)()){kayit['cagrilan']})({arg})"
        return metin[: bas + m.start()] + yeni + metin[kapa + 1:]
    return None


def n1_mutant(metin: str, kayit: dict) -> str | None:
    return cagriyi_degistir(metin, kayit, KIP_N1)


def kontrol_metni(metin: str, kayitlar: list[dict]) -> str | None:
    """Birimin BÜTÜN uzlaşmaları geri konmuş kontrol metni (sondan başa; biri bulunamazsa None)."""
    for k in sorted(kayitlar, key=lambda k: (k["satir"], k["sutun"]), reverse=True):
        yeni = cagriyi_degistir(metin, k, KIP_KONTROL)
        if yeni is None:
            return None
        metin = yeni
    return metin


def k2_aday(m_kok: Path, dok_k: Path, dok_m: Path, s8_taban: Path, kok: Path, cikti: Path) -> dict:
    """K2 girdisi: M kolunda (``fazla``) yeni derlenen birimlerin işlevleri. Makine kanıtlı uzlaşması olan
    birimlerin HEPSİ + yalnız tablo kanıtlı olanlardan tohumlu ``K2_TABLO_N``. Nesneler K2 profiliyle derlenir
    (çalıştırılmaz). N1: makine kanıtlı (D ≥ 1) her birimde ilk uygun kayıttan bir mutant."""
    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    KO = _betik("kismi_erisim_olc")
    DO = _betik("donusum_olc")
    K2, CK, UO = DO._k2_betigi(), DO._betik("cift_kumesi"), DO.UO
    KO._cikti_denetle(s8_taban, kok)
    etiket = {v: k for k, v in UO.S8_ANAHTARLARI.items()}
    havuz_makine, havuz_tablo = [], []
    sayac: dict = {}
    for a in S8:
        k0 = {r["birim"]: r for r in dok_oku(dok_k, a)}
        k1 = {r["birim"]: r for r in dok_oku(dok_m, a)}
        yeni = sorted(b for b, r in k1.items() if r["gecti"] and not k0[b]["gecti"])
        kayit = json.loads((proje_dizini(m_kok, a) / BR.DIZIN / BR.KAYIT_DOSYASI).read_text(encoding="utf-8"))
        sayac[a] = {"yeni": len(yeni), "makine": 0, "tablo": 0}
        for b in yeni:
            ks = (kayit["donusum"]["birimler"].get(b, {}).get("cagri") or {}).get("kayitlar", [])
            if not ks:
                continue
            if any(k["kanit"] == CU.KANIT_MAKINE for k in ks):
                havuz_makine.append((a, b, ks))
                sayac[a]["makine"] += 1
            else:
                havuz_tablo.append((a, b, ks))
                sayac[a]["tablo"] += 1
    rnd = random.Random(K2_TOHUM)
    havuz_tablo.sort(key=lambda t: (t[0], t[1]))
    rnd.shuffle(havuz_tablo)
    secilen = sorted(havuz_makine + havuz_tablo[:K2_TABLO_N], key=lambda t: (t[0], t[1]))
    ciktilar: dict[str, object] = {}
    kayitlar: list[dict] = []
    n1: list[dict] = []
    kontrol: list[dict] = []
    for a, b, ks in secilen:
        e = etiket[a]
        if e not in ciktilar:
            ciktilar[e] = DO.Cikti(e, s8_taban, K2)
        c = ciktilar[e]
        proje = proje_dizini(m_kok, a)
        kaynak = proje / BR.kopya_yolu(b)
        onsoz = proje / BR.onsoz_yolu(b)
        d = DO.birimi_derle(CK, K2, c, kok, KUME_YENI, b, kaynak, onsoz, ("k2",))
        kanitlar = sorted({k["kanit"] for k in ks})
        for ad, adres, boyut in c.basliklar.get(b, []):
            kayitlar.append({"kume": KUME_YENI, "cikti": e, "dosya": b, "islev": ad, "adres": f"{adres:x}",
                             "boyut": boyut, "nesne_k2": d["nesne"].get("k2"), "derleme_hatasi": d["hata"],
                             "donusum": len(ks), "dallar": kanitlar})
        metin = kaynak.read_text(encoding="utf-8")
        kt = kontrol_metni(metin, ks)
        if kt is not None:
            yol = kok / KUME_KONTROL / e.replace("/", "__") / b
            yol.parent.mkdir(parents=True, exist_ok=True)
            yol.write_text(kt, encoding="utf-8")
            dk = DO.birimi_derle(CK, K2, c, kok, KUME_KONTROL, b, yol, onsoz, ("k2",))
            for ad, adres, boyut in c.basliklar.get(b, []):
                kontrol.append({"kume": KUME_KONTROL, "cikti": e, "dosya": b, "islev": ad, "adres": f"{adres:x}",
                                "boyut": boyut, "nesne_k2": dk["nesne"].get("k2"), "derleme_hatasi": dk["hata"],
                                "donusum": len(ks), "dallar": kanitlar})
        for k in ks:
            mt = n1_mutant(metin, k)
            if mt is None:
                continue
            yol = kok / KUME_N1 / e.replace("/", "__") / b
            yol.parent.mkdir(parents=True, exist_ok=True)
            yol.write_text(mt, encoding="utf-8")
            dm = DO.birimi_derle(CK, K2, c, kok, KUME_N1, b, yol, onsoz, ("k2",))
            if dm["nesne"].get("k2"):
                for ad, adres, boyut in c.basliklar.get(b, []):
                    n1.append({"kume": KUME_N1, "cikti": e, "dosya": b, "islev": ad, "adres": f"{adres:x}",
                               "boyut": boyut, "nesne_k2": dm["nesne"]["k2"], "derleme_hatasi": {},
                               "donusum": len(ks), "dallar": kanitlar,
                               "zorlanan": f"{k['cagrilan']}: {k['sonra']} → {k['sonra'] - 1} argüman (satır {k['satir']})"})
                break
    ozet = {"sayac": sayac, "havuz_makine": len(havuz_makine), "havuz_tablo": len(havuz_tablo),
            "secilen_birim": len(secilen), "yeni_islev": len(kayitlar),
            "yeni_derlenen_k2": sum(1 for k in kayitlar if k["nesne_k2"]), "n1": len(n1),
            "kontrol": len(kontrol), "kontrol_derlenen_k2": sum(1 for k in kontrol if k["nesne_k2"]),
            "kayitlar": kayitlar + kontrol + n1}
    _yaz(cikti, ozet)
    return ozet


# ---------------------------------------------------------------------------
# yeniden: Ghidra'sız yeniden oynatma (ürünün `geri_kurma` adımı; kip donusum + F-1 bayrağı)
# ---------------------------------------------------------------------------
def yeniden(taban: Path, hedef: Path, cagri: str, a: str) -> dict:
    """S8 tabanının ``out/src`` + ``static``'i APFS klonuyla ``hedef``'e kopyalanır ve ürünün adımı
    (``birim.yaz``; ``geri_kurma = donusum``, ``geri_kurma_cagri = cagri``) orada koşulur. Tabana yazılmaz."""
    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    KO = _betik("kismi_erisim_olc")
    KO._cikti_denetle(taban, hedef)
    statik = statik_dizini(taban, a)
    h = hedef / a
    hs = h / "ws" / "workspaces" / "x" / "1" / "static"
    if not (h / "out" / "src").exists():
        (h / "out").mkdir(parents=True, exist_ok=True)
        hs.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(taban / a / "out" / "src"), str(h / "out" / "src")], check=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(statik), str(hs)], check=True)
    proje = h / "out" / "src"
    once = KO._agac(proje, BR.DIZIN)
    t0 = time.monotonic()
    kayit = BR.yaz(proje, BR.girdi_oku(proje, hs), BR.DonusumAyari(derleyici=BR.derleyici_bul(), cagri=cagri))
    d = kayit.get("donusum") or {}
    return {"ikili": a, "cagri": cagri, "birim": kayit["birim_sayisi"], "sure_sn": round(time.monotonic() - t0, 2),
            "src_esit": once == KO._agac(proje, BR.DIZIN) == KO._agac(taban / a / "out" / "src", BR.DIZIN),
            "geri_kurma_ozeti": KO._agac(proje / BR.DIZIN, None), "birim_py": BR.__file__,
            "cagri_kaydi": d.get("cagri"), "kural_surumu": CU.CAGRI_SURUMU,
            "donusum": {k: v for k, v in d.items() if k in ("durum", "denenen_dosya", "etiketli_dosya",
                                                            "donusum_toplam", "geri_alinan_dosya", "atlanan")}}


# ---------------------------------------------------------------------------
# nesne: çağrı öbeğinde yazılan argüman yazmaçları — özgün ↔ aday nesne (yalnız ELF; hiçbir şey çalıştırılmaz)
# ---------------------------------------------------------------------------
_AKIS_KESEN = frozenset({"b", "bl", "blr", "br", "ret", "cbz", "cbnz", "tbz", "tbnz", "retaa", "retab",
                         "blraa", "blrab", "braa", "brab"})


def obek_yazmalari(komutlar: list, i: int) -> int:
    """``komutlar[i]`` çağrısından geriye, bir önceki akış komutuna kadar (çağrının düz öbeği) yazılan
    argüman yazmaçları (bit 0–7 x). Yaklaşım: dal HEDEFLERİ öbeği bölmez (yalnız dal komutları)."""
    m = 0
    j = i - 1
    while j >= 0 and not (komutlar[j].mnemonic in _AKIS_KESEN or komutlar[j].mnemonic.startswith("b.")):
        try:
            m |= capstone_etkisi(komutlar[j])[1]
        except Exception:  # noqa: BLE001
            pass
        j -= 1
    return m & ((1 << ARG_N) - 1)


def nesne_cagrilari(nesne: Path, islev: str, cagrilanlar: set[str], md) -> list[tuple[str, int]] | None:
    """ELF nesnesinde ``islev``'in ``cagrilanlar``'a giden çağrıları: (çağrılan, öbekte yazılan yazmaçlar)."""
    import lief

    o = lief.parse(str(nesne))
    if not isinstance(o, lief.ELF.Binary):
        return None
    sim = next((x for x in o.symbols if x.name == islev and x.size), None)
    metin = next((x for x in o.sections if x.name == ".text"), None)
    if sim is None or metin is None:
        return None
    kod = bytes(metin.content)[sim.value: sim.value + sim.size]
    komutlar = list(md.disasm(kod, sim.value))
    sira = {k.address: n for n, k in enumerate(komutlar)}
    sonuc = []
    for r in o.relocations:
        if not (r.has_symbol and r.has_section and r.section.name == ".text" and r.symbol.name in cagrilanlar):
            continue
        if "CALL26" not in str(r.type) and "JUMP26" not in str(r.type):
            continue
        n = sira.get(r.address)
        if n is not None:
            sonuc.append((r.symbol.name, obek_yazmalari(komutlar, n)))
    return sonuc


def nesne_kiyas(m_kok: Path, taban: Path, aday_json: Path) -> dict:
    """``k2_aday.json``'daki Debian işlevleri: uzlaşma yazılan çağrılanlara giden çağrıların öbeğinde yazılan
    argüman yazmaçları — özgün ikili ↔ uzlaşmalı aday ↔ kontrol (atılan argümanlar geri konmuş).

    Ölçü: çağrı başına "D ve üstü (atılan konumlardaki) yazmaçlardan öbekte yazılan var mı". Çağrılar sıra ile
    eşlenmez; işlev başına çoklu küme olarak sayılır."""
    import lief

    DO = _betik("donusum_olc")
    d = json.loads(aday_json.read_text(encoding="utf-8"))
    md = _capstone()
    onbellek: dict[str, tuple] = {}
    c: collections.Counter = collections.Counter()
    for k in [x for x in d["kayitlar"] if x["kume"] == KUME_YENI]:
        e = k["cikti"]
        a = DO.UO.S8_ANAHTARLARI[e]
        if e not in onbellek:
            girdi, _ev = evren_yukle(m_kok, a)
            ikili = lief.parse(str(ham_ikili(taban, a)))
            kayit = json.loads((proje_dizini(m_kok, a) / BR.DIZIN / BR.KAYIT_DOSYASI).read_text(encoding="utf-8"))
            onbellek[e] = (tanim_adresleri(girdi), ikili, kayit)
        adres, ikili, kayit = onbellek[e]
        if not isinstance(ikili, lief.ELF.Binary):
            c["mac_olculmedi"] += 1
            continue
        ks = (kayit["donusum"]["birimler"].get(k["dosya"], {}).get("cagri") or {}).get("kayitlar", [])
        dler = {x["cagrilan"]: x["sonra"] for x in ks}
        kanitlar = {x["cagrilan"]: x["kanit"] for x in ks}
        kontrol = next((x for x in d["kayitlar"] if x["kume"] == KUME_KONTROL and x["cikti"] == e
                        and x["dosya"] == k["dosya"] and x["islev"] == k["islev"]), None)
        # özgün
        bas, boy = int(k["adres"], 16), k["boyut"]
        kod = bytes(ikili.get_content_from_virtual_address(bas - VAO.ELF_GHIDRA_TABANI, boy))
        komutlar = list(md.disasm(kod, bas))
        ters = {adres[ad]: ad for ad in dler if ad in adres}
        ozgun = [(ters[dal_hedefi(i)], obek_yazmalari(komutlar, n)) for n, i in enumerate(komutlar)
                 if i.mnemonic in ("bl", "b") and dal_hedefi(i) in ters]
        yeni = nesne_cagrilari(Path(k["nesne_k2"]), k["islev"], set(dler), md) if k["nesne_k2"] else None
        kont = nesne_cagrilari(Path(kontrol["nesne_k2"]), k["islev"], set(dler), md) \
            if kontrol and kontrol["nesne_k2"] else None
        c["islev"] += 1
        for etiket_, liste in (("ozgun", ozgun), ("uzlasmali", yeni), ("kontrol", kont)):
            if liste is None:
                c[f"{etiket_}:nesne_yok"] += 1
                continue
            for ad, m in liste:
                ust = m & ~((1 << dler[ad]) - 1)
                for on in (etiket_, f"{etiket_}|{kanitlar[ad]}"):
                    c[f"{on}:cagri"] += 1
                    c[f"{on}:atilan_konumda_yazma_var"] += bool(ust)
                c[f"{etiket_}:atilan_konumda_yazilan_yazmac"] += bin(ust).count("1")
        if yeni is not None:
            c["cagri_sayisi_esit (ozgun = uzlasmali)"] += len(ozgun) == len(yeni)
    return dict(sorted(c.items()))


# ---------------------------------------------------------------------------
# olcum_kolu: ürün bağlamasından BAĞIMSIZ kol (saf modül + dönüşüm; birim kabulü / geri alma yok)
# ---------------------------------------------------------------------------
def olcum_kolu(k_kok: Path, hedef: Path, a: str, kip: str, dok_k: Path) -> dict:
    """K kolunun (``geri_kurma = donusum``) çıktısına saf modül doğrudan uygulanır: ``uzlastir`` → dönüşüm
    turu → derleme. Ürünün ``birim.py``'deki kabul / geri alma mantığı YOKTUR (uzlaşma yazıldıysa tutulur).
    Uzlaşma yazılmayan birimin sonucu K dökümünden alınır. Girdi köküne yazılmaz (APFS klonu ``hedef``'te)."""
    from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

    KO = _betik("kismi_erisim_olc")
    KO._cikti_denetle(k_kok, hedef)
    h = hedef / a
    if not (h / "out" / "src").exists():
        (h / "out").mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(k_kok / a / "out" / "src"), str(h / "out" / "src")], check=True)
    proje = h / "out" / "src"
    girdi = BR.girdi_oku(proje, statik_dizini(k_kok, a))
    evren, onsozler = BR.onsozler(girdi)
    proje_b = CU.baglam_kur(kip, evren, girdi.birimler, girdi.islevler, girdi.program_bilgisi)
    bilgi = girdi.program_bilgisi or {}
    model = DN.veri_modeli(bilgi.get("address_size"), bilgi.get("executable_format"))
    uclu = BR.hedef_uclusu(girdi)
    clang = "/usr/bin/clang"
    taban = {r["birim"]: r["gecti"] for r in dok_oku(dok_k, a)}

    def derle(k: str, dosya: str | None) -> str:
        return BR.clang_kos(BR.tani_argumanlari(clang, k, uclu, dosya), proje, 120.0, BR.CIKTI_SINIRI_BAYT)

    def tek(k: str) -> dict:
        metin = girdi.birimler[k]
        tanilar = DN.tanilari_coz(derle(k, None), k)
        uz = CU.uzlastir(metin, tanilar, proje_b, onsozler[k], k)
        if not uz.kayitlar:
            return {"birim": k, "gecti": taban.get(k, False), "yazilan": 0}
        kopya_rel = BR.kopya_yolu(k)
        kopya = proje / kopya_rel

        def kopyada(m: str) -> str:
            kopya.parent.mkdir(parents=True, exist_ok=True)
            kopya.write_text(m, encoding="utf-8")
            return derle(k, kopya_rel)

        sn = DN.turlu_donustur(uz.metin, kopyada, k, DN.baglam_kur(evren, onsozler[k], model), birim=k)
        son = kopyada(sn.metin)
        return {"birim": k, "gecti": not ham_coz(son, kopya_rel, k), "yazilan": len(uz.kayitlar),
                "donusum_geri": sn.geri_alindi}

    with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as havuz:
        sonuc = list(havuz.map(tek, sorted(girdi.birimler)))
    return {"ikili": a, "kip": kip, "dosya": len(sonuc), "gecen": sum(r["gecti"] for r in sonuc),
            "gecen_taban": sum(taban.values()), "uzlasmali_dosya": sum(1 for r in sonuc if r["yazilan"]),
            "yazilan": sum(r["yazilan"] for r in sonuc),
            "gecenler": sorted(r["birim"] for r in sonuc if r["gecti"])}


# ---------------------------------------------------------------------------
# kiyas: iki döküm
# ---------------------------------------------------------------------------
def kiyas(once: Path, sonra: Path, ikililer) -> dict:
    sonuc: dict = {}
    top: collections.Counter = collections.Counter()
    for a in ikililer:
        if not (once / f"{a.replace('/', '__')}.jsonl").is_file() or \
                not (sonra / f"{a.replace('/', '__')}.jsonl").is_file():
            continue
        A = {r["birim"]: r for r in dok_oku(once, a)}
        Bk = {r["birim"]: r for r in dok_oku(sonra, a)}
        r = {"dosya": len(A), "gecen_once": sum(x["gecti"] for x in A.values()),
             "gecen_sonra": sum(x["gecti"] for x in Bk.values()),
             "kazanilan": sorted(b for b in Bk if Bk[b]["gecti"] and not A[b]["gecti"]),
             "dusen": sorted(b for b in Bk if not Bk[b]["gecti"] and A[b]["gecti"]),
             "hata_once": sum(len(x["hatalar"]) for x in A.values()),
             "hata_sonra": sum(len(x["hatalar"]) for x in Bk.values())}
        for ad, K in (("once", A), ("sonra", Bk)):
            c: collections.Counter = collections.Counter(h["f1"] for x in K.values() for h in x["hatalar"])
            r[f"tur_{ad}"] = dict(sorted(c.items()))
            for t, n in c.items():
                top[f"tur_{ad}:{t}"] += n
        sonuc[a] = r
        for k in ("dosya", "gecen_once", "gecen_sonra", "hata_once", "hata_sonra"):
            top[k] += r[k]
        top["kazanilan"] += len(r["kazanilan"])
        top["dusen"] += len(r["dusen"])
    sonuc["toplam"] = dict(sorted(top.items()))
    return sonuc


# ---------------------------------------------------------------------------
def _yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("dok")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("say")
    p.add_argument("--dok", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("envanter")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True, help="dizin: ikili başına tam envanter + ozet.json")
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("ayrinti")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--taban", type=Path, help="S8 tabanı (ham ikili); verilirse değişken argümanlı tanımlar ayrılır")
    p.add_argument("--dok", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("tanik")
    p.add_argument("--kok", type=Path, required=True, help="yeniden oynatma kökü (birimler)")
    p.add_argument("--taban", type=Path, required=True, help="S8 tabanı (ham ikili: ws/…/raw)")
    p.add_argument("--dok", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--n", type=int, default=ORNEK_N, help="ikili başına örneklem")
    p.add_argument("--tohum", type=int, default=ORNEK_TOHUMU)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("nesne")
    p.add_argument("--m-kok", type=Path, required=True)
    p.add_argument("--taban", type=Path, required=True)
    p.add_argument("--aday", type=Path, required=True, help="k2_aday.json")
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("olcum_kolu")
    p.add_argument("--k-kok", type=Path, required=True, help="K kolunun (donusum) yeniden oynatma / koşu kökü")
    p.add_argument("--dok-k", type=Path, required=True)
    p.add_argument("--hedef", type=Path, required=True)
    p.add_argument("--kip", required=True, choices=("fazla_tablo", "fazla"))
    p.add_argument("--dok-urun", type=Path, help="ürünün aynı kipteki dökümü (karşılaştırma)")
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("k2_aday")
    p.add_argument("--m-kok", type=Path, required=True, help="`fazla` kolunun kökü")
    p.add_argument("--dok-k", type=Path, required=True)
    p.add_argument("--dok-m", type=Path, required=True)
    p.add_argument("--s8-taban", type=Path, required=True)
    p.add_argument("--kok", type=Path, required=True, help="nesnelerin yazılacağı kök")
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("komut_capraz")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--taban", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("capraz")
    p.add_argument("--kok", type=Path, required=True, help="`fazla` kolunun yeniden oynatma / koşu kökü")
    p.add_argument("--taban", type=Path, required=True, help="S8 tabanı (ham ikili)")
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--n", type=int, default=100000, help="P7 örneklemi (ikili başına; öntanım hepsi)")
    p.add_argument("--tohum", type=int, default=20261212)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("yeniden")
    p.add_argument("--taban", type=Path, required=True)
    p.add_argument("--hedef", type=Path, required=True)
    p.add_argument("--cagri", required=True, help="analysis.geri_kurma_cagri değeri (kapali | fazla_tablo | fazla)")
    p.add_argument("--ozet", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("kiyas")
    p.add_argument("--once", type=Path, required=True)
    p.add_argument("--sonra", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    args = ap.parse_args(argv)
    ikililer = getattr(args, "yalniz", None) or list(S8)
    if args.komut == "dok":
        oz = []
        for a in ikililer:
            o = dok(args.kok, a, args.cikti)
            print(json.dumps(o, ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti / "ozet.json", oz)
    elif args.komut == "say":
        s = say(args.dok, ikililer)
        _yaz(args.cikti, s)
        print(json.dumps({k: v for k, v in s.items() if k != "ikili_basina"}, ensure_ascii=False, indent=1))
    elif args.komut == "envanter":
        oz = []
        for a in ikililer:
            e = envanter(args.kok, a)
            _yaz(args.cikti / f"{a.replace('/', '__')}.json", e)
            o = envanter_ozeti(e)
            print(json.dumps(o, ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti / "ozet.json", oz)
    elif args.komut == "ayrinti":
        oz = []
        for a in ikililer:
            o = hata_ayrinti(args.kok, args.dok, a, args.taban)
            print(json.dumps({k: v for k, v in o.items() if k not in ("en_cok", "dosya_kumesi")},
                             ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti, oz)
    elif args.komut == "tanik":
        esleme = json.loads(VAO.DBGSYM_ESLEME.read_text(encoding="utf-8")) if VAO.DBGSYM_ESLEME.is_file() else {}
        oz = []
        for a in ikililer:
            t = tanik(args.kok, args.taban, args.dok, a, esleme, args.n, args.tohum)
            _yaz(args.cikti / f"{a.replace('/', '__')}.json", t)
            print(json.dumps({k: v for k, v in t.items() if k != "kayitlar"}, ensure_ascii=False), flush=True)
            oz.append({k: v for k, v in t.items() if k != "kayitlar"})
        _yaz(args.cikti / "ozet.json", oz)
    elif args.komut == "nesne":
        o = nesne_kiyas(args.m_kok, args.taban, args.aday)
        _yaz(args.cikti, o)
        print(json.dumps(o, ensure_ascii=False, indent=1))
    elif args.komut == "olcum_kolu":
        oz = []
        for a in ikililer:
            o = olcum_kolu(args.k_kok, args.hedef, a, args.kip, args.dok_k)
            if args.dok_urun:
                urun = {r["birim"] for r in dok_oku(args.dok_urun, a) if r["gecti"]}
                o["urun_gecen"] = len(urun)
                o["yalniz_olcum_kolu"] = sorted(set(o["gecenler"]) - urun)
                o["yalniz_urun"] = sorted(urun - set(o["gecenler"]))
            print(json.dumps({k: v for k, v in o.items() if k != "gecenler"}, ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti, oz)
    elif args.komut == "k2_aday":
        o = k2_aday(args.m_kok, args.dok_k, args.dok_m, args.s8_taban, args.kok, args.cikti)
        print(json.dumps({k: v for k, v in o.items() if k != "kayitlar"}, ensure_ascii=False))
    elif args.komut == "komut_capraz":
        oz = []
        for a in ikililer:
            o = komut_capraz(args.kok, args.taban, a)
            print(json.dumps(o, ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti, oz)
    elif args.komut == "capraz":
        oz = []
        for a in ikililer:
            o = capraz(args.kok, args.taban, a, args.tohum, args.n)
            print(json.dumps(o, ensure_ascii=False), flush=True)
            oz.append(o)
        _yaz(args.cikti, oz)
    elif args.komut == "yeniden":
        oz = json.loads(args.ozet.read_text(encoding="utf-8")) if args.ozet.is_file() else []
        for a in ikililer:
            o = yeniden(args.taban, args.hedef, args.cagri, a)
            print(json.dumps(o, ensure_ascii=False), flush=True)
            oz = [x for x in oz if x["ikili"] != a] + [o]
        _yaz(args.ozet, oz)
    elif args.komut == "kiyas":
        s = kiyas(args.once, args.sonra, ikililer)
        _yaz(args.cikti, s)
        print(json.dumps(s["toplam"], ensure_ascii=False))
        for a, r in s.items():
            if a != "toplam":
                print(a, r["gecen_once"], "->", r["gecen_sonra"], "kaz", len(r["kazanilan"]), "dus", r["dusen"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
