#!/usr/bin/env python3
"""GK-H0: bağlama (B2) yoklaması — derlenen birimler birbirine bağlanıyor mu, neye takılıyor.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKH0.md``. Ön kayıt (sabitler, sınıf kuralları,
H1–H8): ``docs/arge/2026-11-19_mythos/gerikurma/GK-H0_on_kayit.md``.

Bu betik YOKLAMADIR: ürün koduna dokunmaz, hiçbir şey çalıştırmaz, çalıştırılabilir dosya
üretmez (A-23). Ürettiği tek şey nesne dosyaları (``clang -c``) ve ``ld -r``'nin yine nesne olan
çıktısıdır; okuduğu simge tabloları ``/usr/bin/nm -P``'den.

Akış (program başına)
---------------------
1. K4 kolu (``urun_onsoz_olc.koku_olc``; değiştirilmez, içe aktarılır): ``-fsyntax-only`` ile
   geçen dosyalar ve her birimin önsözü.
2. K4'te geçen her dosya ``cift_kumesi.korumali`` altında (ağ kapalı, yazma yalnız koşu köküne)
   hedefin üçlüsüyle ``-c`` derlenir. Düşen dosya için aynı bayraklarla ``-fsyntax-only``
   (hedef üçlüsü mü, kod üretimi mi).
3. Simge mutabakatı (bağlayıcı çağırmadan): çift tanım, çözülmeyen başvuru (sınıf sınıf),
   imza tutarlılığı (B2 c; ``bildirim`` evreninden), bağlanabilir çekirdek, üst sınır.

Komutlar::

    python scripts/arge/gerikurma/baglama_yokla.py olc --s8-taban <ANA>/s8_taban_82595172 \
        --kosu <GKH0>/kosu1 [--yalniz debian/cat ...]
    python scripts/arge/gerikurma/baglama_yokla.py ldr --kosu <GKH0>/kosu1 --etiket mac/tmux
    python scripts/arge/gerikurma/baglama_yokla.py tablo --kosu <GKH0>/kosu1 --cikti <GKH0>/ozet
    python scripts/arge/gerikurma/baglama_yokla.py esit --a <GKH0>/kosu1 --b <GKH0>/kosu2
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import datetime
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Iterable, Mapping

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import imza_tablosu as I  # noqa: E402
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)
from karadul.reconstruction.gerikurma.karsilastir_komut import TANIMSIZ_DAVRANIS_BAYRAKLARI  # noqa: E402

KOK = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/GKH0"
CLANG, NM, LD = "/usr/bin/clang", "/usr/bin/nm", "/usr/bin/ld"
#: Hedef üçlüsü ikilinin biçiminden (Ghidra ``program_info.executable_format``; ön kayıt §1).
UCLU = {I.BICIM_MACHO: "arm64-apple-macos", I.BICIM_ELF: "aarch64-unknown-linux-gnu"}
PROFIL = "-O0"
EN_COK_DERLEME = 3
DERLEME_ZAMAN_ASIMI_SN = 120
KOL = "K4"

#: nm türleri. Büyük harf = dış; ``w`` / ``v`` = zayıf tanımsız (dış). Küçük harfli öbürleri yerel.
DIS_TANIMLI = frozenset("TDBSCRVWGAI")
DIS_TANIMSIZ = frozenset("Uwv")
ORTAK = "C"
#: Özgün ikilinin ``symbols.json``'unda içe aktarım sayılan türler (ELF'te B / D kopyalanan içe aktarım).
ITHAL_TURLERI = frozenset("UwvBDVC")

# Çözülmeyen başvuru sınıfları (ön kayıt §1; sıra = karar sırası)
S_ITHAL = "i_ice_aktarim"
S_MACHO_ONEK = "i_b_onek"
S_EKSIK = "ii_eksik_birim"
S_ARTIK = "v_ghidra_artigi"
S_CIFT_AD = "iv_cift_ad"
S_VERI = "iii_veri_adresli"
S_DERLEYICI = "vi_derleyici"
S_DIGER = "vi_diger"
COZULMEYEN_SINIFLARI = (S_ITHAL, S_MACHO_ONEK, S_EKSIK, S_ARTIK, S_CIFT_AD, S_VERI, S_DERLEYICI, S_DIGER)

# Çift tanım sınıfları
C_IKI_GOVDE = "ayni_islev_iki_govde"
C_TYPES_H = "types_h"
C_ONSOZ = "onsoz"
C_DIGER = "diger"

# İmza farkı sınıfları
F_AYNI = "ayni"
F_DONUS = "donus"
F_SAYI = "parametre_sayisi"
F_TIP = "parametre_tipi"
F_DEGISKEN = "degisken"
F_AYRISMAZ = "ayristirilamadi"
F_TANIM_YOK = "tanim_yok"
F_COK_TANIM = "cok_tanim"

_GHIDRA_ARTIGI_RE = re.compile(
    r"^_?[a-z]{1,4}Ram[0-9a-fA-F]{6,}$|^_?UNK_\w*$|^func_0x[0-9a-fA-F]+$|^_?LAB_[0-9a-fA-F]+$"
    r"|^switchD_\w+$|^halt_baddata$|^(?:in|unaff|extraout)_\w+$")
_DERLEYICI_RE = re.compile(
    r"^__stack_chk_\w+$|^__chkstk_darwin$|^__[a-z]+[sdt]i[0-9]$|^__[a-z]+[sdtx]f[0-9]$")
_LD_CIFT_RE = re.compile(r"^duplicate symbol '([^']+)'")
_TANIMLAYICI_RE = re.compile(r"[A-Za-z_]\w*")


# ---------------------------------------------------------------------------
# Saf sayım işlevleri (testli)
# ---------------------------------------------------------------------------
def c_adi(ham: str, macho: bool) -> str:
    """Nesne / tablo simge adından C adı: Mach-O'da baştaki TEK ``_`` atılır."""
    return ham[1:] if macho and ham.startswith("_") else ham


@dataclasses.dataclass(frozen=True)
class BirimSimgeleri:
    tanimli: Mapping[str, str]      # C adı → nm türü (dış, tanımlı)
    tanimsiz: frozenset[str]        # C adı (dış, tanımsız)


def nm_ayristir(metin: str, macho: bool) -> BirimSimgeleri:
    """``nm -P`` çıktısı → dış tanımlı / tanımsız simgeler (yereller sayılmaz)."""
    tanimli: dict[str, str] = {}
    tanimsiz: set[str] = set()
    for satir in metin.splitlines():
        parca = satir.split()
        if len(parca) < 2 or len(parca[1]) != 1:
            continue
        ad, tur = c_adi(parca[0], macho), parca[1]
        if tur in DIS_TANIMSIZ:
            tanimsiz.add(ad)
        elif tur in DIS_TANIMLI:
            tanimli[ad] = tur
    return BirimSimgeleri(tanimli=tanimli, tanimsiz=frozenset(tanimsiz - set(tanimli)))


def ithal_kumesi(semboller: Iterable[Mapping], macho: bool) -> frozenset[str]:
    """Özgün ikilinin içe aktarım tablosu (``symbols.json``) → C adları."""
    return frozenset(c_adi(str(s.get("name") or ""), macho) for s in semboller
                     if isinstance(s, Mapping) and str(s.get("type") or "") in ITHAL_TURLERI
                     and s.get("name"))


def tanimlayanlar(simgeler: Mapping[str, BirimSimgeleri]) -> dict[str, list[str]]:
    """C adı → onu (dış) tanımlayan birimler (sıralı)."""
    t: dict[str, list[str]] = {}
    for birim in sorted(simgeler):
        for ad in simgeler[birim].tanimli:
            t.setdefault(ad, []).append(birim)
    return t


def cift_tanimlar(simgeler: Mapping[str, BirimSimgeleri]) -> dict[str, list[str]]:
    """≥ 2 birimde tanımlı ad (hepsi ortak ``C`` ise bağlayıcı birleştirir: sayılmaz)."""
    sonuc = {}
    for ad, birimler in tanimlayanlar(simgeler).items():
        if len(birimler) < 2:
            continue
        if all(simgeler[b].tanimli[ad] == ORTAK for b in birimler):
            continue
        sonuc[ad] = birimler
    return sonuc


def cift_sinifi(ad: str, proje_tanim_sayisi: Mapping[str, int], types_h_adlari: frozenset[str],
                onsoz_tanimlari: frozenset[str]) -> str:
    if proje_tanim_sayisi.get(ad, 0) >= 2:
        return C_IKI_GOVDE
    if ad in types_h_adlari:
        return C_TYPES_H
    if ad in onsoz_tanimlari:
        return C_ONSOZ
    return C_DIGER


def cozulmeyenler(simgeler: Mapping[str, BirimSimgeleri]) -> dict[str, list[str]]:
    """Hiçbir derlenen birimde tanımlı olmayan tanımsız ad → ona başvuran birimler."""
    tanimli = set(tanimlayanlar(simgeler))
    c: dict[str, list[str]] = {}
    for birim in sorted(simgeler):
        for ad in sorted(simgeler[birim].tanimsiz):
            if ad not in tanimli:
                c.setdefault(ad, []).append(birim)
    return c


def veri_adresli_mi(ad: str) -> bool:
    return bool(B._VERI_ADI_RE.match(ad))


def ghidra_artigi_mi(ad: str) -> bool:
    return bool(_GHIDRA_ARTIGI_RE.match(ad) or B._PCODE_RE.match(ad))


@dataclasses.dataclass(frozen=True)
class Baglam:
    ithal: frozenset[str]            # içe aktarım tablosu (C adları)
    macho: bool
    proje_islevleri: frozenset[str]  # projede bir `.c` biriminde işlev olarak tanımlı adlar
    program_adlari: frozenset[str]   # derlenen nesnelerde başvurulan ya da tanımlı bütün adlar


def cozulmeyen_sinifi(ad: str, b: Baglam) -> str:
    """Ön kayıt §1'in sırası; ilk tutan sınıf."""
    if ad in b.ithal:
        return S_ITHAL
    if b.macho and ad.startswith("_") and ad[1:] in b.ithal:
        return S_MACHO_ONEK
    if ad in b.proje_islevleri:
        return S_EKSIK
    if ghidra_artigi_mi(ad):
        return S_ARTIK
    if ad.startswith("_") and veri_adresli_mi(ad[1:]) and ad[1:] in b.program_adlari:
        return S_CIFT_AD
    if veri_adresli_mi(ad):
        return S_VERI
    if _DERLEYICI_RE.match(ad):
        return S_DERLEYICI
    return S_DIGER


def cift_ad_sayisi(adlar: Iterable[str]) -> int:
    """``_X`` ve ``X`` ikisi de kümede, ``X`` adresi adında veri adı: aynı nesnenin iki adı."""
    kume = set(adlar)
    return sum(1 for a in kume if a.startswith("_") and a[1:] in kume and veri_adresli_mi(a[1:]))


def cekirdek(simgeler: Mapping[str, BirimSimgeleri], cozulur: Callable[[str], bool]) -> frozenset[str]:
    """Bütün tanımsız dış simgeleri (``cozulur`` ∪ kümede tanımlı) çözülen EN BÜYÜK birim kümesi.

    En büyük sabit nokta: kapalı kümelerin birleşimi de kapalıdır, en büyüğü tektir. Başta bütün
    birimler; çözülemeyen simgesi olan birim çıkar; değişmeyene kadar.
    """
    kume = set(simgeler)
    while True:
        tanimli = {ad for b in kume for ad in simgeler[b].tanimli}
        dusen = {b for b in kume
                 if any(a not in tanimli and not cozulur(a) for a in simgeler[b].tanimsiz)}
        if not dusen:
            return frozenset(kume)
        kume -= dusen


def imza_farki(bildirim_imzasi: B.Imza | None, tanim_imzasi: B.Imza | None) -> str:
    if bildirim_imzasi is None or tanim_imzasi is None:
        return F_AYRISMAZ
    if bildirim_imzasi.donus != tanim_imzasi.donus:
        return F_DONUS
    if len(bildirim_imzasi.parametreler) != len(tanim_imzasi.parametreler):
        return F_SAYI
    if bildirim_imzasi.parametreler != tanim_imzasi.parametreler:
        return F_TIP
    if bildirim_imzasi.degisken != tanim_imzasi.degisken:
        return F_DEGISKEN
    return F_AYNI


def bildirim_imzasi(satir: str, ad: str) -> B.Imza | None:
    s = satir.strip()
    if s.endswith(";"):
        s = s[:-1].rstrip()
    if s.startswith("extern "):
        s = s[len("extern "):]
    return B.imza_ayristir(s, ad)


def imza_tutarliligi(derlenen: Iterable[str], bildirimler: Mapping[str, Iterable[B.Bildirim]],
                     tanim_derlenen: Mapping[str, list[B.Tanim]],
                     tanim_proje: Mapping[str, list[B.Tanim]]) -> dict:
    """B2 (c): derlenen birimlerin işlev bildirimleri ↔ tanım başlığı.

    Dönüş: ``bildirim`` (birim × ad sınıf sayacı), ``ad`` (ad başına en kötü sınıf sayacı;
    ``ayni`` < ``tanim_yok`` < öbürleri), ``tutarsiz_ad`` (fark sınıfı taşıyan ad sayısı).
    """
    bil = collections.Counter()
    ad_sinifi: dict[str, str] = {}
    ayrinti: list[dict] = []
    sira = {F_AYNI: 0, F_TANIM_YOK: 1}
    for birim in sorted(derlenen):
        for bd in bildirimler.get(birim, ()):
            if bd.tur != "islev":
                continue
            tanimlar = tanim_derlenen.get(bd.ad) or tanim_proje.get(bd.ad) or []
            if not tanimlar:
                sinif = F_TANIM_YOK
            else:
                esaslar = {(t.esas, t.degisken) for t in
                           (B.imza_ayristir(x.imza, bd.ad) for x in tanimlar) if t is not None}
                if len(esaslar) > 1:
                    sinif = F_COK_TANIM
                else:
                    sinif = imza_farki(bildirim_imzasi(bd.satir, bd.ad),
                                       B.imza_ayristir(tanimlar[0].imza, bd.ad))
            bil[sinif] += 1
            if sinif not in (F_AYNI, F_TANIM_YOK):
                ayrinti.append({"birim": birim, "ad": bd.ad, "sinif": sinif, "kaynak": bd.kaynak,
                                "bildirim": bd.satir, "tanim": [t.imza for t in tanimlar]})
            eski = ad_sinifi.get(bd.ad)
            if eski is None or sira.get(sinif, 2) > sira.get(eski, 2):
                ad_sinifi[bd.ad] = sinif
    ad_sayac = collections.Counter(ad_sinifi.values())
    tutarsiz = sum(n for s, n in ad_sayac.items() if s not in (F_AYNI, F_TANIM_YOK))
    return {"bildirim": dict(sorted(bil.items())), "ad": dict(sorted(ad_sayac.items())),
            "tutarsiz_ad": tutarsiz, "ayrinti": ayrinti}


def veri_satiri_farkli_ad(derlenen: Iterable[str], bildirimler: Mapping[str, Iterable[B.Bildirim]]) -> int:
    """Derlenen birimlerde farklı satırla bildirilen veri adı sayısı (D4'ün veri yanı)."""
    satirlar: dict[str, set[str]] = {}
    for birim in derlenen:
        for bd in bildirimler.get(birim, ()):
            if bd.tur == "veri":
                satirlar.setdefault(bd.ad, set()).add(bd.satir.strip())
    return sum(1 for s in satirlar.values() if len(s) > 1)


def onsoz_tanimlari(metin: str) -> frozenset[str]:
    """Önsöz metninde TANIM olan adlar: ``extern`` olmayan ve ``=`` ya da ``{`` taşıyan satır."""
    adlar = set()
    for satir in metin.splitlines():
        s = satir.strip()
        if not s or s.startswith(("extern", "/*", "//", "#", "typedef")):
            continue
        if "=" in s or "{" in s:
            adlar.update(_TANIMLAYICI_RE.findall(s))
    return frozenset(adlar)


def ld_hatalari(metin: str, macho: bool = True) -> dict:
    """``ld -r`` stderr'i → çift tanımlı adlar (C adı) ve öbür hata satırları."""
    cift = []
    diger = []
    for satir in metin.splitlines():
        m = _LD_CIFT_RE.match(satir.strip())
        if m:
            cift.append(c_adi(m.group(1), macho))
        elif satir.startswith("ld:") and not re.match(r"^ld: \d+ duplicate symbols?", satir):
            diger.append(satir.strip())
    return {"cift": sorted(set(cift)), "cift_satiri": len(cift), "diger": diger}


def ust_sinir(cozulmeyen: Mapping[str, list[str]], sinif: Mapping[str, str],
              senaryolar: Mapping[str, Iterable[str]]) -> dict:
    """Sınıf kümesi kalkarsa çözülmeyen ayrı ad ve (birim × ad) başvuru ne kadar azalır."""
    toplam_ad = len(cozulmeyen)
    toplam_bv = sum(len(v) for v in cozulmeyen.values())
    sonuc = {}
    for ad_, siniflar in senaryolar.items():
        s = set(siniflar)
        ad_azal = sum(1 for a in cozulmeyen if sinif[a] in s)
        bv_azal = sum(len(v) for a, v in cozulmeyen.items() if sinif[a] in s)
        sonuc[ad_] = {"ad_azalir": ad_azal, "ad_kalan": toplam_ad - ad_azal,
                      "basvuru_azalir": bv_azal, "basvuru_kalan": toplam_bv - bv_azal}
    return sonuc


#: Üst sınır senaryoları (ön kayıt §1).
SENARYOLAR = {
    "eksik_birim": (S_EKSIK,),
    "veri_bolumleri_D8": (S_VERI, S_CIFT_AD),
    "cift_ad": (S_CIFT_AD,),
    "ghidra_artigi": (S_ARTIK,),
    "macho_onek": (S_MACHO_ONEK,),
    "hepsi": (S_EKSIK, S_VERI, S_CIFT_AD, S_ARTIK, S_MACHO_ONEK),
}


def hata_kalibi(stderr: str) -> str:
    """İlk hata satırının kalıbı (tırnak içi ve sayılar soyulur)."""
    for satir in stderr.splitlines():
        m = re.search(r"\b(?:fatal error|error): (.*)$", satir)
        if m:
            k = re.sub(r"'[^']*'", "'_'", m.group(1))
            return re.sub(r"\b\d+\b", "N", k)
    return "(hata satırı yok)"


def sha_json(veri) -> str:
    return hashlib.sha256(json.dumps(veri, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Ölçüm (yan etkili; içe aktarılan araçlar burada yüklenir)
# ---------------------------------------------------------------------------
def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[ad] = m   # dataclass'ın modül araması için
    spec.loader.exec_module(m)
    return m


_YUKLU: dict[str, object] = {}


def _u():
    if "U" not in _YUKLU:
        _YUKLU["U"] = _modul("gkh0_urun_onsoz_olc", DEPO / "scripts/arge/gerikurma/urun_onsoz_olc.py")
    return _YUKLU["U"]


def _ck():
    if "CK" not in _YUKLU:
        _YUKLU["CK"] = _modul("gkh0_cift_kumesi", DEPO / "scripts/arge/gerikurma/cift_kumesi.py")
    return _YUKLU["CK"]


def _sha_dosya(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def nesne_bayraklari(uclu: str, proje: Path, onsoz: Path) -> list[str]:
    return [f"--target={uclu}", "-ffreestanding", DIL_BAYRAGI, PROFIL, *TANIMSIZ_DAVRANIS_BAYRAKLARI,
            "-fno-color-diagnostics", f"-I{proje / 'include'}", "-include", str(proje / "include" / "types.h"),
            "-include", str(onsoz)]


def derle(kok: Path, proje: Path, dosya: str, onsoz: Path, uclu: str, cikti: Path) -> dict:
    """Korumalı düzende ``clang -c``; düşerse aynı bayraklarla ``-fsyntax-only``."""
    cikti.parent.mkdir(parents=True, exist_ok=True)
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    ortam = dict(os.environ, TMPDIR=str(kok / "tmp"), LC_ALL="C")
    bay = nesne_bayraklari(uclu, proje, onsoz)
    komut = [*_ck().korumali(kok), CLANG, "-c", *bay, "-o", str(cikti), dosya]
    t = time.monotonic()
    try:
        s = subprocess.run(komut, cwd=str(proje), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", env=ortam, timeout=DERLEME_ZAMAN_ASIMI_SN, check=False)
        kod, hata = s.returncode, s.stderr
    except subprocess.TimeoutExpired:
        kod, hata = None, "error: zaman aşımı"
    sonuc = {"dosya": dosya, "tamam": kod == 0 and cikti.is_file(), "sure_sn": round(time.monotonic() - t, 3)}
    if not sonuc["tamam"]:
        sonuc["kalip"] = hata_kalibi(hata)
        sz = subprocess.run([*_ck().korumali(kok), CLANG, "-fsyntax-only", *bay, dosya], cwd=str(proje),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                            env=ortam, timeout=DERLEME_ZAMAN_ASIMI_SN, check=False)
        sonuc["hedefle_sozdizimi_gecti"] = sz.returncode == 0
        sonuc["hedefle_kalip"] = hata_kalibi(sz.stderr) if sz.returncode else None
    return sonuc


def nm_oku(nesne: Path) -> str:
    return subprocess.run([NM, "-P", str(nesne)], capture_output=True, text=True, errors="replace",
                          check=True).stdout


def _nesne_yolu(kok_kosu: Path, etiket: str, dosya: str) -> Path:
    return (kok_kosu / "nesne" / etiket.replace("/", "__")
            / (hashlib.sha1(dosya.encode("utf-8")).hexdigest()[:20] + ".o"))


def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def program_olc(g, kok_kosu: Path, is_sayisi: int) -> dict:
    U = _u()
    t0 = time.monotonic()
    # ALT: öntanım `urun`a döndü; GK-H0 K4 ölçümü konak hedefliydi (açık)
    ns = SimpleNamespace(is_sayisi=is_sayisi, dosya_zaman_asimi=U.D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN,
                         hedef=U.HEDEF_KONAK)
    U.koku_olc(g, KOL, kok_kosu / "k4", ns)
    k4_kok = kok_kosu / "k4" / KOL / g.etiket.replace("/", "__")
    kayitlar = _jsonl(k4_kok / "dosyalar.jsonl")
    gecen = sorted(r["dosya"] for r in kayitlar if r.get("durum") == "tamam" and r.get("hata_K") == 0)
    islev_sayisi = {r["dosya"]: int(r.get("islev_sayisi") or 0) for r in kayitlar}
    t_k4 = time.monotonic() - t0

    bicim = U.bicim(g)
    if bicim not in UCLU:
        raise SystemExit(f"biçim bilinmiyor (DUR, bildir): {g.etiket} {bicim}")
    macho = bicim == I.BICIM_MACHO
    uclu = UCLU[bicim]

    def tek(dosya: str) -> dict:
        return derle(kok_kosu, g.proje, dosya, U._onsoz_yolu(k4_kok / "onsoz", dosya), uclu,
                     _nesne_yolu(kok_kosu, g.etiket, dosya))

    t1 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=is_sayisi) as havuz:
        derlemeler = list(havuz.map(tek, gecen))
    t_derle = time.monotonic() - t1
    derlenen = sorted(d["dosya"] for d in derlemeler if d["tamam"])
    simgeler = {d: nm_ayristir(nm_oku(_nesne_yolu(kok_kosu, g.etiket, d)), macho) for d in derlenen}

    # Bildirim evreni (K4; aynı girdi, aynı kod): tanımlar ve önsözler
    birimler = U.OO.birimleri_oku(g.proje)
    uretim = U.uret(KOL, g, birimler)
    tanim_proje: dict[str, list[B.Tanim]] = {}
    tanim_derlenen: dict[str, list[B.Tanim]] = {}
    kume_derlenen = set(derlenen)
    for k in sorted(birimler):
        for t in B.birim_tanimlari(birimler[k], k):
            tanim_proje.setdefault(t.ad, []).append(t)
            if k in kume_derlenen:
                tanim_derlenen.setdefault(t.ad, []).append(t)
    _islevler, semboller = U._dokumler(g)
    ithal = ithal_kumesi(semboller, macho)
    program_adlari = frozenset(a for s in simgeler.values() for a in (*s.tanimli, *s.tanimsiz))
    baglam = Baglam(ithal=ithal, macho=macho, proje_islevleri=frozenset(tanim_proje),
                    program_adlari=program_adlari)

    cift = cift_tanimlar(simgeler)
    types_h_adlari = frozenset(_TANIMLAYICI_RE.findall(
        (g.proje / "include" / "types.h").read_text(encoding="utf-8", errors="replace")))
    onsoz_tanim = frozenset().union(*(onsoz_tanimlari(uretim.onsozler[d].metin) for d in derlenen)) \
        if derlenen else frozenset()
    proje_tanim_sayisi = {a: len(v) for a, v in tanim_proje.items()}
    cift_sinif = {a: cift_sinifi(a, proje_tanim_sayisi, types_h_adlari, onsoz_tanim) for a in cift}
    tanimli_hepsi = tanimlayanlar(simgeler)
    golge = sorted(a for a in tanimli_hepsi if a in ithal)
    golge_taslak = sorted(a for a in golge if any("import_thunks/" in b for b in tanimli_hepsi[a]))

    coz = cozulmeyenler(simgeler)
    sinif = {a: cozulmeyen_sinifi(a, baglam) for a in coz}
    ad_sayac = collections.Counter(sinif.values())
    bv_sayac = collections.Counter()
    for a, birimler_ in coz.items():
        bv_sayac[sinif[a]] += len(birimler_)

    imza = imza_tutarliligi(derlenen, {d: uretim.onsozler[d].bildirimler for d in derlenen},
                            tanim_derlenen, tanim_proje)
    imza_ayr = imza.pop("ayrinti")
    veri_farkli = veri_satiri_farkli_ad(derlenen, {d: uretim.onsozler[d].bildirimler for d in derlenen})

    def cozulur_taban(a: str) -> bool:
        return a in ithal

    def senaryo_cozulur(siniflar: Iterable[str]) -> Callable[[str], bool]:
        s = set(siniflar)
        return lambda a: a in ithal or (a in sinif and sinif[a] in s)

    ckr = cekirdek(simgeler, cozulur_taban)
    toplam_islev = sum(islev_sayisi.values())
    ckr_islev = sum(islev_sayisi.get(d, 0) for d in ckr)
    ckr_cift = sum(1 for a, bs in cift.items() if sum(1 for b in bs if b in ckr) >= 2)
    senaryo_cekirdek = {ad_: len(cekirdek(simgeler, senaryo_cozulur(s))) for ad_, s in SENARYOLAR.items()}
    senaryo_cekirdek_islev = {
        ad_: sum(islev_sayisi.get(d, 0) for d in cekirdek(simgeler, senaryo_cozulur(s)))
        for ad_, s in SENARYOLAR.items()}

    dusen = [d for d in derlemeler if not d["tamam"]]
    ozet = {
        "etiket": g.etiket, "bicim": bicim, "uclu": uclu,
        "c_dosyasi": len(kayitlar), "islev_toplam": toplam_islev,
        "k4_gecen": len(gecen), "nesne_derlenen": len(derlenen),
        "derlenen_islev": sum(islev_sayisi.get(d, 0) for d in derlenen),
        "c_de_dusen": len(dusen),
        "c_de_dusen_kalip": dict(collections.Counter(d["kalip"] for d in dusen).most_common()),
        "c_de_dusen_hedefle_sozdizimi_gecti": sum(1 for d in dusen if d.get("hedefle_sozdizimi_gecti")),
        "ithal_tablosu": len(ithal),
        "dis_tanimli_ad": len(tanimli_hepsi),
        "cift_tanim": len(cift),
        "cift_tanim_sinif": dict(sorted(collections.Counter(cift_sinif.values()).items())),
        "cift_tanim_islev_veri": dict(sorted(collections.Counter(
            "islev" if all(simgeler[b].tanimli[a] in "Tt" for b in bs) else "veri_ya_da_karisik"
            for a, bs in cift.items()).items())),
        "ithali_golgeleyen_tanim": len(golge), "ithali_golgeleyen_taslak": len(golge_taslak),
        "cozulmeyen_ad": len(coz), "cozulmeyen_basvuru": sum(len(v) for v in coz.values()),
        "cozulmeyen_ad_sinif": {s: ad_sayac.get(s, 0) for s in COZULMEYEN_SINIFLARI},
        "cozulmeyen_basvuru_sinif": {s: bv_sayac.get(s, 0) for s in COZULMEYEN_SINIFLARI},
        "cift_ad_cifti": cift_ad_sayisi(program_adlari),
        "diger_alt": dict(sorted(collections.Counter(
            "onek_ithal" if a.startswith("_") and a[1:] in ithal else "diger"
            for a, s_ in sinif.items() if s_ == S_DIGER).items())),
        "imza_kaynak": dict(sorted(collections.Counter(x["kaynak"] + "|" + x["sinif"] for x in imza_ayr).items())),
        "imza": imza, "veri_satiri_farkli_ad": veri_farkli,
        "cekirdek_birim": len(ckr), "cekirdek_islev": ckr_islev,
        "cekirdek_islev_payi": round(ckr_islev / toplam_islev, 4) if toplam_islev else None,
        "cekirdek_ici_cift_tanim": ckr_cift,
        "ust_sinir": ust_sinir(coz, sinif, SENARYOLAR),
        "senaryo_cekirdek_birim": senaryo_cekirdek, "senaryo_cekirdek_islev": senaryo_cekirdek_islev,
    }
    ozet["sayim_sha256"] = sha_json(ozet)
    ozet["sure_sn"] = {"k4": round(t_k4, 1), "derleme": round(t_derle, 1), "toplam": round(time.monotonic() - t0, 1)}
    # ad düzeyindeki ayrıntı (üçüncü taraf adları) yalnız koşu kökünde; depoya girmez
    ayr = kok_kosu / "ayrinti"
    ayr.mkdir(parents=True, exist_ok=True)
    (ayr / f"{g.etiket.replace('/', '__')}.json").write_text(json.dumps({
        "derlemeler": derlemeler, "cift": cift, "cift_sinif": cift_sinif, "golge": golge,
        "cozulmeyen": coz, "sinif": sinif, "cekirdek": sorted(ckr), "derlenen": derlenen,
        "imza_ayrinti": imza_ayr,
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def _kunye() -> dict:
    git = subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=False).stdout.strip()
    surum = subprocess.run([CLANG, "--version"], capture_output=True, text=True, check=False).stdout.splitlines()
    return {"betik_sha256": _sha_dosya(Path(__file__)), "git_head": git,
            "urun_onsoz_olc_sha256": _sha_dosya(DEPO / "scripts/arge/gerikurma/urun_onsoz_olc.py"),
            "bildirim_sha256": _sha_dosya(Path(B.__file__)),
            "clang_surumu": surum[0] if surum else "?", "profil": PROFIL, "uclu": UCLU,
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout.strip(),
            "zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}


def komut_olc(a: argparse.Namespace) -> int:
    U = _u()
    kok_kosu = a.kosu.expanduser().resolve()
    if a.s8_taban.resolve() in kok_kosu.parents:
        raise SystemExit("koşu kökü girdi kökünün içinde olamaz")
    kok_kosu.mkdir(parents=True, exist_ok=True)
    kunye = _kunye()
    ozetler = []
    for g in U.girdiler(a.s8_taban, a.yalniz, a.s8_taban):
        print(f"[{datetime.datetime.now():%H:%M:%S}] {g.etiket}", flush=True)
        o = program_olc(g, kok_kosu, a.is_sayisi)
        print(f"    K4 {o['k4_gecen']} → nesne {o['nesne_derlenen']} (düşen {o['c_de_dusen']}); çift "
              f"{o['cift_tanim']}; çözülmeyen {o['cozulmeyen_ad']} ad / {o['cozulmeyen_basvuru']} başvuru; "
              f"imza tutarsız {o['imza']['tutarsiz_ad']}; çekirdek {o['cekirdek_birim']}; {o['sure_sn']}",
              flush=True)
        (kok_kosu / f"ozet_{g.etiket.replace('/', '__')}.json").write_text(
            json.dumps(o, ensure_ascii=False, indent=1), encoding="utf-8")
        ozetler.append(o)
    kunye["bitis_uptime"] = subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout.strip()
    (kok_kosu / f"ozet_{a.ad}.json").write_text(json.dumps({"kunye": kunye, "ozetler": ozetler},
                                                            ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_ldr(a: argparse.Namespace) -> int:
    """mac/tmux: ``ld -r`` (çıktı yine nesne; çalıştırılabilir değil) ve sayımla karşılaştırma."""
    kok_kosu = a.kosu.expanduser().resolve()
    et = a.etiket.replace("/", "__")
    ayr = json.loads((kok_kosu / "ayrinti" / f"{et}.json").read_text(encoding="utf-8"))
    nesneler = [str(_nesne_yolu(kok_kosu, a.etiket, d)) for d in ayr["derlenen"]]
    cikti = kok_kosu / "ldr" / f"{et}_birlesik.o"
    cikti.parent.mkdir(parents=True, exist_ok=True)
    liste = cikti.with_suffix(".liste")
    liste.write_text("\n".join(nesneler) + "\n", encoding="utf-8")
    komut = [*_ck().korumali(kok_kosu), LD, "-r", "-arch", "arm64", "-o", str(cikti), "-filelist", str(liste)]
    t = time.monotonic()
    s = subprocess.run(komut, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       env=dict(os.environ, TMPDIR=str(kok_kosu / "tmp")), check=False)
    (cikti.parent / f"{et}_ld_stderr.txt").write_text(s.stderr, encoding="utf-8")
    h = ld_hatalari(s.stderr, macho=True)
    sayim_cift = set(ayr["cift"])
    sonuc = {"etiket": a.etiket, "nesne": len(nesneler), "ld_cikis": s.returncode,
             "sure_sn": round(time.monotonic() - t, 2),
             "ld_cift": len(h["cift"]), "ld_cift_satiri": h["cift_satiri"], "ld_diger_hata": len(h["diger"]),
             "ld_diger_kalip": dict(collections.Counter(hata_kalibi("error: " + x) for x in h["diger"])),
             "sayim_cift": len(sayim_cift),
             "cift_simetrik_fark": len(sayim_cift ^ set(h["cift"]))}
    if s.returncode == 0 and cikti.is_file():
        bs = nm_ayristir(nm_oku(cikti), macho=True)
        sayim_coz = set(ayr["cozulmeyen"])
        sonuc.update({"ld_tanimsiz": len(bs.tanimsiz), "sayim_cozulmeyen": len(sayim_coz),
                      "tanimsiz_simetrik_fark": len(sayim_coz ^ set(bs.tanimsiz)),
                      "ld_tanimli": len(bs.tanimli)})
    print(json.dumps(sonuc, ensure_ascii=False, indent=1))
    (kok_kosu / f"ldr_{et}.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def _ozetler(kok_kosu: Path) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(kok_kosu.glob("ozet_*__*.json"))
            + sorted(kok_kosu.glob("ozet_mac__*.json")) if p.name.count("__") >= 1]


def komut_esit(a: argparse.Namespace) -> int:
    """H7: iki koşunun program başına sayım özeti (sha256) eşit mi."""
    def oku(k: Path) -> dict:
        return {p.name: json.loads(p.read_text(encoding="utf-8"))["sayim_sha256"]
                for p in sorted(k.glob("ozet_*.json")) if "__" in p.name}
    x, y = oku(a.a), oku(a.b)
    sonuc = {"a": x, "b": y, "esit": x == y and bool(x)}
    print(json.dumps(sonuc, indent=1))
    if a.cikti:
        a.cikti.mkdir(parents=True, exist_ok=True)
        (a.cikti / "h7_esitlik.json").write_text(json.dumps(sonuc, indent=1), encoding="utf-8")
    return 0 if sonuc["esit"] else 1


def _y(n) -> str:
    return "ölçülmedi" if n is None else f"{n:,}".replace(",", " ")


def tablo_md(ozetler: list[dict]) -> str:
    out = ["# GK-H0 — bağlama yoklaması (sayım tablosu)\n",
           "| Çıktı | `.c` | K4 geçen | nesne | `-c`'de düşen | çift tanım | ithali gölgeleyen tanım | "
           "çözülmeyen ad / başvuru | imza tutarsız ad | çekirdek birim | çekirdek işlev (pay) |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    top = collections.Counter()
    for o in ozetler:
        out.append(f"| {o['etiket']} | {_y(o['c_dosyasi'])} | {_y(o['k4_gecen'])} | {_y(o['nesne_derlenen'])} | "
                   f"{_y(o['c_de_dusen'])} | {_y(o['cift_tanim'])} | {_y(o['ithali_golgeleyen_tanim'])} | "
                   f"{_y(o['cozulmeyen_ad'])} / {_y(o['cozulmeyen_basvuru'])} | {_y(o['imza']['tutarsiz_ad'])} | "
                   f"{_y(o['cekirdek_birim'])} | {_y(o['cekirdek_islev'])} / {_y(o['islev_toplam'])} "
                   f"(%{100 * (o['cekirdek_islev_payi'] or 0):.1f}) |".replace(".", ",", 0))
        for k in ("c_dosyasi", "k4_gecen", "nesne_derlenen", "c_de_dusen", "cift_tanim", "ithali_golgeleyen_tanim",
                  "cozulmeyen_ad", "cozulmeyen_basvuru", "cekirdek_birim", "cekirdek_islev", "islev_toplam"):
            top[k] += o[k]
        top["imza"] += o["imza"]["tutarsiz_ad"]
    out.append(f"| **S8 toplam** | {_y(top['c_dosyasi'])} | {_y(top['k4_gecen'])} | **{_y(top['nesne_derlenen'])}** | "
               f"{_y(top['c_de_dusen'])} | **{_y(top['cift_tanim'])}** | {_y(top['ithali_golgeleyen_tanim'])} | "
               f"**{_y(top['cozulmeyen_ad'])} / {_y(top['cozulmeyen_basvuru'])}** | {_y(top['imza'])} | "
               f"**{_y(top['cekirdek_birim'])}** | {_y(top['cekirdek_islev'])} / {_y(top['islev_toplam'])} |")
    out.append("\n## Çözülmeyen başvuru, sınıf sınıf (ayrı ad; parantezde birim × ad)\n")
    out.append("| Çıktı | " + " | ".join(COZULMEYEN_SINIFLARI) + " |")
    out.append("|---|" + "---|" * len(COZULMEYEN_SINIFLARI))
    ts_ad, ts_bv = collections.Counter(), collections.Counter()
    for o in ozetler:
        out.append(f"| {o['etiket']} | " + " | ".join(
            f"{_y(o['cozulmeyen_ad_sinif'][s])} ({_y(o['cozulmeyen_basvuru_sinif'][s])})" for s in COZULMEYEN_SINIFLARI) + " |")
        ts_ad.update(o["cozulmeyen_ad_sinif"])
        ts_bv.update(o["cozulmeyen_basvuru_sinif"])
    tad, tbv = sum(ts_ad.values()), sum(ts_bv.values())
    out.append("| **S8 toplam** | " + " | ".join(
        f"{_y(ts_ad[s])} (%{100 * ts_ad[s] / tad if tad else 0:.1f}) / {_y(ts_bv[s])} "
        f"(%{100 * ts_bv[s] / tbv if tbv else 0:.1f})" for s in COZULMEYEN_SINIFLARI) + " |")
    out.append("\n## Üst sınır (sınıf kalkarsa; S8 toplamı) ve çekirdek\n")
    out.append("| Senaryo | ayrı ad azalır | kalan | başvuru azalır | kalan | çekirdek birim | çekirdek işlev |")
    out.append("|---|---|---|---|---|---|---|")
    for sen in SENARYOLAR:
        t = collections.Counter()
        for o in ozetler:
            t.update(o["ust_sinir"][sen])
            t["ckr"] += o["senaryo_cekirdek_birim"][sen]
            t["ckr_i"] += o["senaryo_cekirdek_islev"][sen]
        out.append(f"| {sen} | {_y(t['ad_azalir'])} | {_y(t['ad_kalan'])} | {_y(t['basvuru_azalir'])} | "
                   f"{_y(t['basvuru_kalan'])} | {_y(t['ckr'])} | {_y(t['ckr_i'])} |")
    out.append("\n## İmza tutarlılığı (B2 c; birim × bildirim, S8 toplamı)\n")
    ib, ia = collections.Counter(), collections.Counter()
    for o in ozetler:
        ib.update(o["imza"]["bildirim"])
        ia.update(o["imza"]["ad"])
    out.append(f"- bildirim: {json.dumps(dict(sorted(ib.items())), ensure_ascii=False)}")
    out.append(f"- ad (en kötü sınıf): {json.dumps(dict(sorted(ia.items())), ensure_ascii=False)}")
    out.append(f"- birimler arası farklı satırla bildirilen veri adı: {sum(o['veri_satiri_farkli_ad'] for o in ozetler)}")
    out.append("\n## Çift tanım sınıfları ve `-c`'de düşenler\n")
    for o in ozetler:
        out.append(f"- {o['etiket']}: çift {o['cift_tanim_sinif']} {o['cift_tanim_islev_veri']}; `_X`↔`X` çifti "
                   f"{o['cift_ad_cifti']}; `-c`'de düşen kalıp {o['c_de_dusen_kalip']} (hedefle sözdizimi geçen "
                   f"{o['c_de_dusen_hedefle_sozdizimi_gecti']}); süre {o['sure_sn']}")
    return "\n".join(out) + "\n"


def komut_tablo(a: argparse.Namespace) -> int:
    kok_kosu = a.kosu.expanduser().resolve()
    sira = list(_u().S8_ANAHTARLARI)
    ozetler = []
    for et in sira:
        p = kok_kosu / f"ozet_{et.replace('/', '__')}.json"
        if p.is_file():
            ozetler.append(json.loads(p.read_text(encoding="utf-8")))
    a.cikti.mkdir(parents=True, exist_ok=True)
    (a.cikti / f"tablo_{a.ad}.md").write_text(tablo_md(ozetler), encoding="utf-8")
    (a.cikti / f"sayim_{a.ad}.json").write_text(json.dumps(ozetler, ensure_ascii=False, indent=1), encoding="utf-8")
    print(tablo_md(ozetler))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("olc")
    o.add_argument("--s8-taban", type=Path, required=True)
    o.add_argument("--kosu", type=Path, required=True)
    o.add_argument("--yalniz", nargs="*")
    o.add_argument("--is-sayisi", type=int, default=EN_COK_DERLEME)
    o.add_argument("--ad", default="s8")
    r = alt.add_parser("ldr")
    r.add_argument("--kosu", type=Path, required=True)
    r.add_argument("--etiket", default="mac/tmux")
    t = alt.add_parser("tablo")
    t.add_argument("--kosu", type=Path, required=True)
    t.add_argument("--cikti", type=Path, required=True)
    t.add_argument("--ad", default="s8")
    e = alt.add_parser("esit")
    e.add_argument("--a", type=Path, required=True)
    e.add_argument("--b", type=Path, required=True)
    e.add_argument("--cikti", type=Path, default=None)
    a = p.parse_args(argv)
    if getattr(a, "is_sayisi", 1) > EN_COK_DERLEME:
        raise SystemExit(f"eşzamanlı derleme en çok {EN_COK_DERLEME}")
    return {"olc": komut_olc, "ldr": komut_ldr, "tablo": komut_tablo, "esit": komut_esit}[a.komut](a)


if __name__ == "__main__":
    sys.exit(main())
