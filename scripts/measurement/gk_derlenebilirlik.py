#!/usr/bin/env python3
"""GK-A: geri kurma hattının derlenebilirlik ölçüm aracı, tabanı ve kapısı (A-41).

Kaynağı ``scripts/arge/gerikurma/derlenebilirlik.py`` (GK-0 keşif betiği,
commit ``0cbac05c``, sha256 ``f30a2753…``). O betik ortak araçtır ve
DEĞİŞMEZ; bu araç onu içe aktarmaz, ölçüm çekirdeğini kopyalar ve sınar
(``tests/test_gk_derlenebilirlik.py``). Ana makine üçlüsünde ve aynı clang
sürümünde iki aracın her dosyada aynı hükmü vermesi beklenir (ön kayıt H1).

Hiçbir şey çalıştırılmaz: araç yalnız derler (``-fsyntax-only``; nesne
kipinde ``-c``). Üretilen nesne dosyası bağlanmaz, çalıştırılmaz; koşu
kökünde kalır. Girdi köklerine yazılmaz. Derleyici yoksa araç
"derleyici yok" der ve hiçbir sayı üretmez (çıkış kodu 3).

Alt komutlar
------------
``olc``          her ``.c`` dosyasını derleyip sayar (GK-0 ile aynı sayımlar
                 + adres anahtarı, hedef üçlüsü kipi, nesne kipi,
                 ``definition_signatures`` işlev sayımı, kesilmeyen sınıf sayımı).
``taban``        bir ya da daha çok ``olc`` özetinden ``gk_taban.json`` yazar:
                 (çıktı, kip, üçlü kipi) başına adres → basamak.
``karsilastir``  yeni ölçümü tabanla karşılaştırır: "geçen birim kümesi
                 tabanın üst kümesi mi" (geriye gitme yok kapısı).

Kipler
------
``K`` (katı): derleyicinin öntanımlı hata kümesi. ``G`` (gevşek; türetilmiş):
``K`` koşusunda ``[-W…]`` etiketi taşıyan hatalar sayılmaz.
``--onsoz``: projenin ``types.h``'si ``-D_TYPES_H_`` ile devre dışı, yerine
GK-0'nun Ghidra temel tip önsözü (karşı olgu; ürün çıktısının
derlenebilirliği DEĞİLDİR).
``--uclu ana``: ana makine üçlüsü (GK-0'nun ölçümü). ``--uclu hedef``:
çıktının ``report.json``'ındaki biçim / mimariden ``--target=<üçlü>`` +
``-ffreestanding``. İkisi aynı koşuda yan yana verilebilir.
``--nesne``: ``-fsyntax-only`` yerine ``-c -o <koşu kökü>/nesne/…``; B1'in
tam tanımı: hata 0 + nesne üretildi + dosyadaki işlevlerin simgesi nesnede
tanımlı (``/usr/bin/nm --defined-only``).

Birimin basamağı (kapı için): ``B1`` (K ile hata 0; nesne kipinde ek olarak
simgeler tanımlı) > ``B0`` (ayrıştırma hatası 0) > ``yok``. Birim anahtarı
dosyadaki ``// Address:`` satırlarıdır (dosya yolu ikincil; adres satırı
olmayan dosya ``yol:<göreli yol>`` anahtarını alır).

Kapı çıkış kodları (``karsilastir``)
-----------------------------------
0 geriye gitme yok · 1 geriye gitme var · 2 kullanım / girdi hatası
(taban okunamadı, çıktı eksik, derleyici sürümü ya da bayraklar farklı) ·
3 derleyici yok.

Örnek::

    python scripts/measurement/gk_derlenebilirlik.py olc \\
        --kok debian/cat=<...>/cat/out/src --cikti <GKA>/kos --uclu ana --uclu hedef --is 4
    python scripts/measurement/gk_derlenebilirlik.py taban \\
        --olcum <GKA>/kos/ozet/derlenebilirlik.json --yaz <GKA>/ozet/gk_taban.json
    python scripts/measurement/gk_derlenebilirlik.py karsilastir \\
        --taban <GKA>/ozet/gk_taban.json --olcum <yeni>/ozet/derlenebilirlik.json
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

C_DERLEYICISI = "/usr/bin/clang"
NM = "/usr/bin/nm"
TEMEL_BAYRAKLAR = ["-fsyntax-only", "-std=c11"]
NESNE_BAYRAKLARI = ["-c", "-std=c11"]
TANI_BAYRAKLARI = [
    "-ferror-limit=0",
    "-fno-color-diagnostics",
    "-fno-caret-diagnostics",
    "-fno-diagnostics-fixit-info",
    "-fdiagnostics-show-category=name",
]
HEDEF_EK_BAYRAKLARI = ["-ffreestanding"]
#: Bir dosyadan saklanan en çok hata kaydı (sayım hepsini kapsar).
DOSYA_BASINA_SAKLANAN = 400
ONTANIM_IS = 4
ONTANIM_TOHUM = 20261124
ONTANIM_DOSYA_ZAMAN_ASIMI_SN = 60
#: types.h'nin başlık koruması (``--onsoz`` bununla başlığı devre dışı bırakır).
TYPES_H_KORUMASI = "_TYPES_H_"
#: ``--onsoz`` kipinin önsözü: GK-0 betiğinin ``ONSOZ_METNI``'si bayt bayt aynı
#: (testte iki metnin eşitliği sınanır). Yalnız Ghidra'nın temel tip adları.
ONSOZ_METNI = """\
/* GK-0 karşı olgu önsözü: derlenebilirlik.py --onsoz üretir. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef uint8_t undefined; typedef uint8_t undefined1; typedef uint16_t undefined2;
typedef uint32_t undefined3; typedef uint32_t undefined4; typedef uint64_t undefined5;
typedef uint64_t undefined6; typedef uint64_t undefined7; typedef uint64_t undefined8;
typedef void (*code)(void);
typedef intptr_t addr; typedef uintptr_t uaddr;
typedef uint8_t byte; typedef int8_t sbyte; typedef uint8_t uchar;
typedef uint16_t word; typedef int16_t sword; typedef uint16_t ushort;
typedef uint32_t dword; typedef int32_t sdword; typedef uint32_t uint;
typedef uint64_t qword; typedef int64_t sqword; typedef unsigned long ulong;
typedef long long longlong; typedef unsigned long long ulonglong;
typedef float float4; typedef double float8; typedef long double float10;
typedef int32_t int3; typedef uint32_t uint3; typedef int64_t int5; typedef uint64_t uint5;
typedef int64_t int6; typedef uint64_t uint6; typedef int64_t int7; typedef uint64_t uint7;
typedef __int128 int16; typedef unsigned __int128 uint16;
typedef void *pointer;
"""

#: (biçim, mimari) → clang hedef üçlüsü. Biçim ``report.json``'daki
#: ``target_type``'tan, mimari ``universal_slice``'tan ya da anti-debug
#: özetindeki ``(<biçim>/<mimari>:`` künyesinden.
UCLU_ESLEME: dict[tuple[str, str], str] = {
    ("elf", "arm64"): "aarch64-unknown-linux-gnu",
    ("elf", "x86_64"): "x86_64-unknown-linux-gnu",
    ("macho", "arm64"): "arm64-apple-macos",
    ("macho", "x86_64"): "x86_64-apple-macos",
}
_BICIM_ADLARI = {
    "elf_binary": "elf", "elf": "elf",
    "macho_binary": "macho", "universal_binary": "macho", "macho": "macho",
}
_MIMARI_ADLARI = {
    "arm64": "arm64", "aarch64": "arm64", "arm64e": "arm64",
    "x86_64": "x86_64", "x86-64": "x86_64", "amd64": "x86_64", "x86_64h": "x86_64",
}
_ANTIDEBUG_KUNYESI = re.compile(r"\((elf|macho|pe)/([A-Za-z0-9_\-]+):")

_TANI = re.compile(
    r"^(?P<yol>.+?):(?P<satir>\d+):(?P<sutun>\d+): "
    r"(?P<tur>fatal error|error|warning|note): (?P<ileti>.*)$"
)
_YOLSUZ_TANI = re.compile(r"^(?:clang: )?(?P<tur>fatal error|error): (?P<ileti>.*)$")
_KUYRUK = re.compile(r"\s\[([^\[\]]+)\]$")
_TIRNAK = re.compile(r"'[^']*'")
_SAYI = re.compile(r"\b\d+\b")
_ADRES_SATIRI = re.compile(r"^//\s*Address:\s*(?:0x)?([0-9A-Fa-f]+)\s*$", re.MULTILINE)
_AYRISTIRMA_KATEGORILERI = ("Parse Issue", "Lexical or Preprocessor Issue")
SDK_ETIKETI = "+sdk_cakismasi"

# Kaba sınıflar: (ad, düzenli ifade). İlk eşleşen kazanır; sıra önemlidir.
_SINIFLAR: list[tuple[str, re.Pattern[str]]] = [
    ("onislemci_dosya_yok", re.compile(r"file not found")),
    ("eksik_bildirim_islev", re.compile(
        r"call to undeclared (library )?function|implicit declaration of function"
        r"|implicitly declaring library function")),
    ("eksik_bildirim_tanimlayici", re.compile(r"use of undeclared identifier|undeclared label")),
    ("bilinmeyen_tip_adi", re.compile(r"unknown type name|must use '(struct|union|enum)' tag")),
    ("tip_celiskisi_bildirim", re.compile(
        r"conflicting types for|redefinition of .* with a different type"
        r"|redefinition with different types|redeclared as different kind"
        r"|redefinition of .* as different kind|different kind of symbol"
        r"|static declaration of .* follows non-static|non-static declaration of .* follows static")),
    ("yeniden_tanim", re.compile(r"redefinition of|duplicate member|duplicate case")),
    ("tamamlanmamis_tip", re.compile(
        r"incomplete (type|definition of type)|has incomplete type"
        r"|incomplete result type|sizeof.* to an incomplete type|tentative definition has type")),
    ("uye_yok", re.compile(r"no member named")),
    ("uye_erisimi_tip", re.compile(
        r"member reference (base )?type|is not a (structure or union|pointer)"
        r"|subscripted value|indirection requires pointer|cannot take the address")),
    ("cagri_tip", re.compile(
        r"too (many|few) arguments|called object type|passing .* to parameter"
        r"|incompatible function pointer")),
    ("deger_tip_uyusmazligi", re.compile(
        r"incompatible|invalid operands|assigning to|initializing|returning"
        r"|cannot be (cast|converted|assigned)|used type|not assignable"
        r"|pointer cannot be cast|arithmetic on|operand of type|array type"
        r"|void function .* should not return|non-void function .* should return"
        r"|expression is not|is not a constant|not an integer constant"
        r"|statement requires expression of|variable-sized object")),
    ("ortuk_int", re.compile(r"type specifier missing|defaults to 'int'|implicit int")),
    ("sozdizimi_beklenen", re.compile(r"^expected |^extraneous |^unexpected ")),
    ("gecersiz_bildirim", re.compile(
        r"cannot combine with previous|declaration of|a parameter list without types"
        r"|function cannot return|array has|field has|illegal|invalid|not allowed")),
]

# Tanımsız ad aileleri (tırnak içindeki ilk ada bakılır). Sıra önemlidir.
_AD_AILELERI: list[tuple[str, re.Pattern[str]]] = [
    ("ghidra_pcode_isleci", re.compile(
        r"^(CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|CARRY\d+|SCARRY\d+|SBORROW\d+|LZCOUNT|POPCOUNT"
        r"|NAN|ABS|SQRT|ROUND|CEIL|FLOOR|TRUNC|FLOAT2FLOAT|INT2FLOAT|CONCAT|SUB|ZEXT|SEXT)$")),
    ("ghidra_undefined_tipi", re.compile(r"^(undefined\d*|code|byte|word|dword|qword|uint|ulong|ushort|uchar|longlong|ulonglong|bool\d|float\d+|int\d+|uint\d+)$")),
    ("ghidra_DAT_PTR", re.compile(r"^(DAT_|PTR_|_DAT_|UNK_|s_[A-Za-z0-9_]*_[0-9a-fA-F]{6,}$)")),
    ("ghidra_LAB_switch", re.compile(r"^(LAB_|switchD_|caseD_|joined_r0x|code_r0x|UNRECOVERED_JUMPTABLE)")),
    ("ghidra_FUN_thunk", re.compile(r"^(FUN_|thunk_|_?func_0x|SUB_)")),
    ("ghidra_yazmac_degiskeni", re.compile(
        r"^(in_|unaff_|extraout_|register0x|tpidr|[xwvqdsb]\d{1,2}$|sp$|pc$|lr$)")),
    ("ghidra_yigin_degiskeni", re.compile(r"^(local_|param_\d|[a-z]{1,3}Stack_|[a-z]{1,3}Var\d|auStack|stack0x)")),
    ("objc_cxx_adi", re.compile(r"^(_?objc_|_OBJC_|__Z|_Z[A-Z0-9]|__swift|_\$s|\$s)")),
]


# ---------------------------------------------------------------------------
# Derleyici
# ---------------------------------------------------------------------------

def derleyici_kunyesi(clang: str) -> dict | None:
    """Derleyici varsa sürüm künyesi; yoksa (ya da sürüm alınamazsa) None.

    None dönerse hiçbir sayı üretilmez ("derleyici yok").
    """
    yol = Path(clang)
    if not yol.is_file() or not os.access(yol, os.X_OK):
        return None
    try:
        s = subprocess.run([clang, "--version"], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    satirlar = s.stdout.splitlines()
    if s.returncode != 0 or not satirlar:
        return None
    return {"clang": clang, "clang_surumu": satirlar[0],
            "clang_hedef": satirlar[1] if len(satirlar) > 1 else "?"}


# ---------------------------------------------------------------------------
# Hedef üçlüsü
# ---------------------------------------------------------------------------

def report_json_bul(proje: Path) -> Path | None:
    """Çıktının ``report.json``'ı: kök ``out/src`` ise ``out/report.json``."""
    for aday in (proje / "report.json", proje.parent / "report.json"):
        if aday.is_file():
            return aday
    return None


def bicim_mimari(report: dict) -> tuple[str | None, str | None, str]:
    """``report.json``'dan (biçim, mimari, mimarinin kaynağı)."""
    stages = report.get("pipeline", {}).get("stages", {}) if isinstance(report, dict) else {}
    ham_bicim = (stages.get("identify", {}).get("stats", {}) or {}).get("target_type")
    bicim = _BICIM_ADLARI.get(str(ham_bicim).lower()) if ham_bicim else None
    dilim = (stages.get("static", {}).get("stats", {}) or {}).get("universal_slice")
    if isinstance(dilim, str) and dilim.lower() in _MIMARI_ADLARI:
        return bicim, _MIMARI_ADLARI[dilim.lower()], "universal_slice"
    ozet = ((report.get("report_sections", {}) or {}).get("anti_debug", {}) or {}).get("summary")
    if isinstance(ozet, str):
        m = _ANTIDEBUG_KUNYESI.search(ozet)
        if m and m.group(2).lower() in _MIMARI_ADLARI:
            if bicim is None:
                bicim = _BICIM_ADLARI.get(m.group(1).lower())
            return bicim, _MIMARI_ADLARI[m.group(2).lower()], "anti_debug_ozeti"
    return bicim, None, "yok"


def hedef_uclusu(proje: Path) -> dict:
    """Çıktının hedef üçlüsü; bulunamazsa ``uclu`` None (o kip sayı üretmez)."""
    rj = report_json_bul(proje)
    if rj is None:
        return {"uclu": None, "neden": "report.json yok", "report_json": None}
    try:
        report = json.loads(rj.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return {"uclu": None, "neden": f"report.json okunamadı: {type(e).__name__}", "report_json": str(rj)}
    bicim, mimari, kaynak = bicim_mimari(report)
    uclu = UCLU_ESLEME.get((bicim, mimari)) if bicim and mimari else None
    return {"uclu": uclu, "bicim": bicim, "mimari": mimari, "mimari_kaynagi": kaynak,
            "report_json": str(rj), "neden": None if uclu else "biçim / mimari eşlenemedi"}


# ---------------------------------------------------------------------------
# Tanı ayrıştırma ve sınıflama (GK-0 ile aynı)
# ---------------------------------------------------------------------------

def _kalip(ileti: str) -> str:
    """İletiyi ad ve sayıdan arındır: mekanik hata kalıbı."""
    return _SAYI.sub("N", _TIRNAK.sub("'…'", ileti))


def _sinif(ileti: str, kategori: str) -> str:
    for ad, desen in _SINIFLAR:
        if desen.search(ileti):
            return ad
    if kategori == "Parse Issue":
        return "sozdizimi_diger"
    if kategori == "Lexical or Preprocessor Issue":
        return "onislemci_diger"
    return "diger_anlamsal"


def _ad_ailesi(ileti: str) -> str:
    m = _TIRNAK.search(ileti)
    if not m:
        return "adsiz"
    ad = m.group(0)[1:-1].split(" ")[-1].lstrip("*&")
    for aile, desen in _AD_AILELERI:
        if desen.search(ad):
            return aile
    return "diger_ad"


def islev_araliklari(metin: str) -> list[tuple[int, int]]:
    """Üst düzey işlev gövdelerinin (başlangıç, bitiş) satır aralıkları (1 tabanlı).

    Sezgisel (GK-0 ile aynı): yorum, dizgi ve karakter sabitleri atlanır;
    derinlik 0'da ``)`` ardından gelen ``{`` bir işlev gövdesi açar.
    """
    araliklar: list[tuple[int, int]] = []
    i, n = 0, len(metin)
    satir = 1
    derinlik = 0
    onceki = ""  # derinlik 0'daki son boşluk olmayan karakter
    bildirim_basi: int | None = None
    acik: int | None = None
    satir_basi = True
    while i < n:
        c = metin[i]
        if c == "\n":
            satir += 1
            satir_basi = True
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if satir_basi and c == "#":  # önişlemci satırı (devam satırlarıyla)
            while i < n and metin[i] != "\n":
                if metin[i] == "\\" and i + 1 < n and metin[i + 1] == "\n":
                    satir += 1
                    i += 1
                i += 1
            continue
        satir_basi = False
        if c == "/" and i + 1 < n and metin[i + 1] == "/":
            while i < n and metin[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and metin[i + 1] == "*":
            j = metin.find("*/", i + 2)
            j = n - 2 if j < 0 else j
            satir += metin.count("\n", i, j + 2)
            i = j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and metin[j] != c:
                if metin[j] == "\\":
                    j += 1
                elif metin[j] == "\n":
                    break
                j += 1
            i = j + 1
            if derinlik == 0:
                onceki = c
            continue
        if derinlik == 0 and bildirim_basi is None:
            bildirim_basi = satir
        if c == "{":
            if derinlik == 0 and onceki == ")":
                acik = bildirim_basi if bildirim_basi is not None else satir
            derinlik += 1
        elif c == "}":
            derinlik = max(0, derinlik - 1)
            if derinlik == 0:
                if acik is not None:
                    araliklar.append((acik, satir))
                    acik = None
                bildirim_basi = None
                onceki = "}"
                i += 1
                continue
        elif c == ";" and derinlik == 0:
            bildirim_basi = None
            onceki = ";"
            i += 1
            continue
        if derinlik == 0:
            onceki = c
        i += 1
    return araliklar


def adres_anahtarlari(metin: str) -> list[str]:
    """Dosyadaki ``// Address:`` satırlarının kanonik adresleri (küçük harf, baş sıfırsız)."""
    return [format(int(m.group(1), 16), "x") for m in _ADRES_SATIRI.finditer(metin)]


def _tanim_sayaci() -> Callable[[str], list[tuple[str, str]]] | None:
    """``c_project_builder.definition_signatures``; içe aktarılamazsa None (sayım "ölçülmedi")."""
    try:
        from karadul.reconstruction.c_project_builder import definition_signatures
    except Exception:  # noqa: BLE001 — araç karadul'suz da koşar; sayım yazılmaz
        return None
    return definition_signatures


def _tanilari_ayir(cikti: str, dosya: Path, proje: Path) -> list[dict]:
    hatalar: list[dict] = []
    son: dict | None = None
    for satir in cikti.splitlines():
        m = _TANI.match(satir)
        if not m:
            y = _YOLSUZ_TANI.match(satir)
            if y:
                hatalar.append({"yer": "komut", "baslik": "", "satir": 0, "ileti": y["ileti"],
                                "kategori": "", "secenek": "", "sdk_notu": False})
            continue
        tur = m["tur"]
        if tur == "note":
            if son is not None and "/SDKs/" in m["yol"]:
                son["sdk_notu"] = True
            continue
        if tur == "warning":
            son = None
            continue
        ileti = m["ileti"]
        kategori, secenek = "", ""
        k = _KUYRUK.search(ileti)
        if k:
            parcalar = [p.strip() for p in k.group(1).split(",")]
            if any(p.startswith("-W") or p in ("Semantic Issue", "Parse Issue") or "Issue" in p
                   for p in parcalar):
                ileti = ileti[: k.start()]
                for p in parcalar:
                    if p.startswith("-W"):
                        secenek = p
                    else:
                        kategori = p
        yol = Path(m["yol"])
        if not yol.is_absolute():
            yol = proje / yol
        try:
            ayni = yol.resolve() == dosya.resolve()
        except OSError:
            ayni = False
        if ayni:
            yer, baslik = "kendi", ""
        elif "/SDKs/" in str(yol) or "/lib/clang/" in str(yol):
            yer, baslik = "sistem_basligi", yol.name
        else:
            yer, baslik = "proje_basligi", yol.name
        son = {"yer": yer, "baslik": baslik, "satir": int(m["satir"]), "ileti": ileti,
               "kategori": kategori, "secenek": secenek, "sdk_notu": False}
        hatalar.append(son)
    return hatalar


def siniflandir(hatalar: list[dict]) -> None:
    """Her hata kaydına ``sinif``, ``kalip``, ``aile`` ekler (yerinde)."""
    for h in hatalar:
        h["sinif"] = _sinif(h["ileti"], h["kategori"])
        h["kalip"] = _kalip(h["ileti"])
        if h["sinif"] in ("eksik_bildirim_islev", "eksik_bildirim_tanimlayici", "bilinmeyen_tip_adi"):
            h["aile"] = _ad_ailesi(h["ileti"])
        else:
            h["aile"] = ""
        if h["sdk_notu"]:
            h["sinif"] += SDK_ETIKETI


def sinif_anahtari(h: dict) -> str:
    """Özet tablolarındaki ``yer:sınıf[aile]`` anahtarı."""
    return f"{h['yer']}:{h['sinif']}" + (f"[{h['aile']}]" if h["aile"] else "")


# ---------------------------------------------------------------------------
# Dosya ölçümü
# ---------------------------------------------------------------------------

def _clang(komut: list[str], proje: Path, zaman_asimi: int) -> tuple[int | None, str, float]:
    t0 = time.monotonic()
    try:
        s = subprocess.run(
            komut, cwd=str(proje), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, timeout=zaman_asimi, check=False,
        )
        return s.returncode, s.stderr.decode("utf-8", "replace"), time.monotonic() - t0
    except subprocess.TimeoutExpired:
        return None, "", time.monotonic() - t0


def derleme_komutu(clang: str, dosya: Path, proje: Path, ek: list[str], nesne: Path | None) -> list[str]:
    """Bir dosyanın clang komutu. ``nesne`` None ise ``-fsyntax-only`` (GK-0'nun komutu)."""
    temel = TEMEL_BAYRAKLAR if nesne is None else NESNE_BAYRAKLARI
    komut = [clang, *temel, f"-I{proje / 'include'}", *TANI_BAYRAKLARI, *ek]
    if nesne is not None:
        komut += ["-o", str(nesne)]
    return [*komut, str(dosya)]


def nesne_simgeleri(nesne: Path, nm: str = NM) -> set[str] | None:
    """Nesne dosyasında tanımlı metin simgeleri (``T`` / ``t``); okunamazsa None."""
    if not Path(nm).is_file():
        return None
    try:
        s = subprocess.run([nm, "--defined-only", str(nesne)], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if s.returncode != 0:
        return None
    simgeler: set[str] = set()
    for satir in s.stdout.splitlines():
        p = satir.split()
        if len(p) >= 3 and p[-2] in ("T", "t"):
            simgeler.add(p[-1])
    return simgeler


def dosyayi_olc(dosya: Path, proje: Path, ek: list[str], zaman_asimi: int, *,
                clang: str = C_DERLEYICISI, nesne: Path | None = None, macho: bool = False,
                tanim_sayaci: Callable[[str], list[tuple[str, str]]] | None = None) -> dict:
    """Bir ``.c`` dosyasını derleyip sayar. Girdi dosyasına yazmaz."""
    if nesne is not None:
        nesne.parent.mkdir(parents=True, exist_ok=True)
        nesne.unlink(missing_ok=True)
    kod, cikti, sure = _clang(derleme_komutu(clang, dosya, proje, ek, nesne), proje, zaman_asimi)
    try:
        ham = dosya.read_bytes()
    except OSError:
        ham = b""
    # GK-0 ``read_text`` kullanıyordu (evrensel satır sonu): aynı çeviri.
    metin = ham.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    araliklar = islev_araliklari(metin)
    tanimlar = tanim_sayaci(metin) if tanim_sayaci is not None else None
    kayit: dict = {
        "dosya": str(dosya.relative_to(proje)),
        "sha256": hashlib.sha256(ham).hexdigest(),
        "adresler": adres_anahtarlari(metin),
        "satir_sayisi": metin.count("\n") + 1,
        "islev_sayisi": len(araliklar),
        "ds_islev_sayisi": None if tanimlar is None else len(tanimlar),
        "sure_sn": round(sure, 4),
    }
    if kod is None:
        kayit["durum"] = "zaman_asimi"
        return kayit
    hatalar = _tanilari_ayir(cikti, dosya, proje)
    siniflandir(hatalar)
    kati = list(hatalar)
    gevsek = [h for h in hatalar if not h["secenek"]]
    kendi = [h for h in kati if h["yer"] == "kendi"]
    hatali_islev_k: set[int] = set()
    hatali_islev_g: set[int] = set()
    for h in kendi:
        for no, (b, s) in enumerate(araliklar):
            if b <= h["satir"] <= s:
                hatali_islev_k.add(no)
                if not h["secenek"]:
                    hatali_islev_g.add(no)
                break
    kayit.update({
        "durum": "tamam",
        "cikis_kodu": kod,
        "hata_K": len(kati),
        "hata_G": len(gevsek),
        "hata_kendi_K": len(kendi),
        "hata_kendi_G": len([h for h in kendi if not h["secenek"]]),
        "hata_baslik_K": len([h for h in kati if h["yer"] != "kendi"]),
        "hata_baslik_G": len([h for h in gevsek if h["yer"] != "kendi"]),
        "ayristirma_hatasi": len([h for h in kati if h["kategori"] in _AYRISTIRMA_KATEGORILERI]),
        "ayristirma_hatasi_kendi": len([h for h in kendi if h["kategori"] in _AYRISTIRMA_KATEGORILERI]),
        "govdesi_temiz_islev_K": len(araliklar) - len(hatali_islev_k),
        "govdesi_temiz_islev_G": len(araliklar) - len(hatali_islev_g),
        "hatalar": [
            {a: h[a] for a in ("yer", "baslik", "satir", "sinif", "aile", "kalip", "kategori", "secenek")}
            for h in kati[:DOSYA_BASINA_SAKLANAN]
        ],
        "sinif_sayim": dict(collections.Counter(sinif_anahtari(h) for h in kati)),
    })
    if nesne is not None:
        uretildi = kod == 0 and nesne.is_file()
        kayit["nesne_uretildi"] = uretildi
        beklenen = [ad for ad, _ in tanimlar] if tanimlar is not None else None
        kayit["nesne_simge_beklenen"] = None if beklenen is None else len(beklenen)
        if uretildi and beklenen is not None:
            simgeler = nesne_simgeleri(nesne)
            if simgeler is None:
                kayit["nesne_simge_tanimli"] = None
            else:
                onek = "_" if macho else ""
                kayit["nesne_simge_tanimli"] = sum(1 for ad in beklenen if onek + ad in simgeler)
        else:
            kayit["nesne_simge_tanimli"] = 0 if beklenen is not None else None
    return kayit


def birim_basamagi(kayit: dict) -> str:
    """Kapının basamağı: ``B1`` > ``B0`` > ``yok``; ölçülmeyen dosya ``olculmedi``."""
    if kayit.get("durum") != "tamam":
        return "olculmedi"
    if kayit["hata_K"] == 0:
        if "nesne_uretildi" in kayit:
            beklenen = kayit.get("nesne_simge_beklenen")
            tanimli = kayit.get("nesne_simge_tanimli")
            if not kayit["nesne_uretildi"] or beklenen is None or tanimli is None or tanimli < beklenen:
                return "B0" if kayit["ayristirma_hatasi"] == 0 else "yok"
        return "B1"
    if kayit["ayristirma_hatasi"] == 0:
        return "B0"
    return "yok"


BASAMAK_SIRASI = {"yok": 0, "B0": 1, "B1": 2}


def birim_anahtarlari(kayit: dict) -> list[str]:
    """Dosyanın birim anahtarları: adresleri; adres yoksa göreli yol."""
    adresler = kayit.get("adresler") or []
    if adresler:
        return [f"adr:{a}" for a in adresler]
    return [f"yol:{kayit['dosya']}"]


# ---------------------------------------------------------------------------
# Kök ölçümü ve özet
# ---------------------------------------------------------------------------

def c_dosyalari(proje: Path) -> list[Path]:
    """GK-0 ile aynı sıra: ``src/`` varsa onun altı, yoksa kökün altı; sıralı."""
    if (proje / "src").is_dir():
        return sorted((proje / "src").rglob("*.c"))
    return sorted(proje.rglob("*.c"))


def orneklem_sec(dosyalar: list[Path], tohum: int, etiket: str, orneklem: int) -> list[Path]:
    """GK-0'nun belirlenimci örneklemi: ``Random("<tohum>:<etiket>")`` ile karıştır, ilk N."""
    sira = list(dosyalar)
    random.Random(f"{tohum}:{etiket}").shuffle(sira)
    if orneklem and orneklem < len(sira):
        sira = sira[:orneklem]
    return sira


def koku_olc(etiket: str, proje: Path, cikti: Path, args: argparse.Namespace, bitis: float | None,
             uclu_kipi: str, ek: list[str], macho: bool, tanim_sayaci) -> dict:
    dosyalar = c_dosyalari(proje)
    toplam = len(dosyalar)
    sira = orneklem_sec(dosyalar, args.tohum, etiket, args.orneklem)
    kok_cikti = cikti / etiket.replace("/", "__") / uclu_kipi
    kok_cikti.mkdir(parents=True, exist_ok=True)
    nesne_kok = (cikti / "nesne" / etiket.replace("/", "__") / uclu_kipi) if args.nesne else None
    kayitlar: list[dict] = []
    t0 = time.monotonic()
    atlanan = 0

    def _sinirli(d: Path) -> dict | None:
        if bitis is not None and time.monotonic() > bitis:
            return None
        nesne = None
        if nesne_kok is not None:
            nesne = nesne_kok / (str(d.relative_to(proje)) + ".o")
        return dosyayi_olc(d, proje, ek, args.dosya_zaman_asimi, clang=args.clang, nesne=nesne,
                           macho=macho, tanim_sayaci=tanim_sayaci)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as havuz:
        bekleyen = [havuz.submit(_sinirli, d) for d in sira]
        for f in bekleyen:
            k = f.result()
            if k is None:
                atlanan += 1
            else:
                kayitlar.append(k)
    sure = time.monotonic() - t0
    jsonl = kok_cikti / "dosyalar.jsonl"
    with jsonl.open("w", encoding="utf-8") as fh:
        for k in kayitlar:
            fh.write(json.dumps(k, ensure_ascii=False) + "\n")
    ozet = _ozetle(etiket, proje, toplam, len(sira), atlanan, kayitlar, sure, args)
    ozet["uclu_kipi"] = uclu_kipi
    ozet["kip"] = "onsoz" if args.onsoz else "urun"
    ozet["nesne"] = bool(args.nesne)
    ozet["ek_bayrak"] = ek
    ozet["dosyalar_jsonl"] = str(jsonl)
    ozet["dosyalar_jsonl_sha256"] = hashlib.sha256(jsonl.read_bytes()).hexdigest()
    types_h = proje / "include" / "types.h"
    ozet["types_h_sha256"] = hashlib.sha256(types_h.read_bytes()).hexdigest() if types_h.is_file() else None
    (kok_cikti / "ozet.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def _ozetle(etiket: str, proje: Path, toplam: int, secilen: int, atlanan: int,
            kayitlar: list[dict], sure: float, args: argparse.Namespace) -> dict:
    tamam = [k for k in kayitlar if k["durum"] == "tamam"]
    n = len(tamam)
    islev = sum(k["islev_sayisi"] for k in tamam)
    sinif_hata: collections.Counter = collections.Counter()
    sinif_dosya: collections.Counter = collections.Counter()
    sinif_ilk: collections.Counter = collections.Counter()
    kalip_hata: collections.Counter = collections.Counter()
    kalip_dosya: collections.Counter = collections.Counter()
    yer_hata: collections.Counter = collections.Counter()
    baslik_hata: collections.Counter = collections.Counter()
    tam_hata: collections.Counter = collections.Counter()
    tam_dosya: collections.Counter = collections.Counter()
    kesik = 0
    for k in tamam:
        gorulen_sinif, gorulen_kalip = set(), set()
        if k["hata_K"] > len(k["hatalar"]):
            kesik += 1
        for sira, h in enumerate(k["hatalar"]):
            anahtar = sinif_anahtari(h)
            sinif_hata[anahtar] += 1
            kalip_hata[(h["yer"], h["kalip"])] += 1
            yer_hata[h["yer"]] += 1
            if h["yer"] != "kendi":
                baslik_hata[_baslik_sinifi(h["baslik"])] += 1
            gorulen_sinif.add(anahtar)
            gorulen_kalip.add((h["yer"], h["kalip"]))
            if sira == 0:
                sinif_ilk[anahtar] += 1
        for a in gorulen_sinif:
            sinif_dosya[a] += 1
        for a in gorulen_kalip:
            kalip_dosya[a] += 1
        for a, c in k.get("sinif_sayim", {}).items():
            tam_hata[a] += c
            tam_dosya[a] += 1
    ds = [k.get("ds_islev_sayisi") for k in kayitlar]
    ds_olculdu = bool(kayitlar) and all(x is not None for x in ds)
    ozet = {
        "etiket": etiket,
        "proje": str(proje),
        "c_dosyasi_toplam": toplam,
        "secilen": secilen,
        "olculen": n,
        "sure_sinirinda_atlanan": atlanan,
        "zaman_asimi": len([k for k in kayitlar if k["durum"] == "zaman_asimi"]),
        "sure_sn": round(sure, 1),
        "islev_toplam": islev,
        "dosya_gecen_K": sum(1 for k in tamam if k["hata_K"] == 0),
        "dosya_gecen_G": sum(1 for k in tamam if k["hata_G"] == 0),
        "dosya_kendi_hatasiz_K": sum(1 for k in tamam if k["hata_kendi_K"] == 0),
        "dosya_kendi_hatasiz_G": sum(1 for k in tamam if k["hata_kendi_G"] == 0),
        "dosya_baslik_hatasiz_K": sum(1 for k in tamam if k["hata_baslik_K"] == 0),
        "dosya_baslik_hatasiz_G": sum(1 for k in tamam if k["hata_baslik_G"] == 0),
        "dosya_ayristirma_hatasiz": sum(1 for k in tamam if k["ayristirma_hatasi"] == 0),
        "dosya_ayristirma_hatasiz_kendi": sum(1 for k in tamam if k["ayristirma_hatasi_kendi"] == 0),
        "islev_dosyasi_gecen_K": sum(k["islev_sayisi"] for k in tamam if k["hata_K"] == 0),
        "islev_dosyasi_gecen_G": sum(k["islev_sayisi"] for k in tamam if k["hata_G"] == 0),
        "islev_govdesi_temiz_K": sum(k["govdesi_temiz_islev_K"] for k in tamam),
        "islev_govdesi_temiz_G": sum(k["govdesi_temiz_islev_G"] for k in tamam),
        "hata_toplam_K": sum(k["hata_K"] for k in tamam),
        "hata_toplam_G": sum(k["hata_G"] for k in tamam),
        "hata_kendi_K": sum(k["hata_kendi_K"] for k in tamam),
        "hata_baslik_K": sum(k["hata_baslik_K"] for k in tamam),
        "hata_listesi_kesilen_dosya": kesik,
        "yer_hata": dict(yer_hata),
        "baslik_hata": dict(baslik_hata.most_common(12)),
        "sinif": [
            {"sinif": a, "hata": c, "dosya": sinif_dosya[a], "ilk_hata_oldugu_dosya": sinif_ilk[a]}
            for a, c in sinif_hata.most_common(40)
        ],
        "kalip": [
            {"yer": a[0], "kalip": a[1], "hata": c, "dosya": kalip_dosya[a]}
            for a, c in kalip_hata.most_common(40)
        ],
        # GK-A ekleri: kesilmeyen sınıf sayımı, SDK çakışması, işlev sayımı karşılaştırması.
        "sinif_tam": [{"sinif": a, "hata": c, "dosya": tam_dosya[a]} for a, c in sorted(tam_hata.items())],
        "sdk_cakismasi_hata": sum(c for a, c in tam_hata.items() if SDK_ETIKETI in a),
        "sdk_cakismasi_dosya": sum(1 for k in tamam if any(SDK_ETIKETI in a for a in k.get("sinif_sayim", {}))),
        "islev_sezgisel_tum": sum(k["islev_sayisi"] for k in kayitlar),
        "islev_ds_tum": sum(x for x in ds if x is not None) if ds_olculdu else None,
        "islev_sayisi_farkli_dosya": (sum(1 for k in kayitlar if k["islev_sayisi"] != k["ds_islev_sayisi"])
                                      if ds_olculdu else None),
        "adressiz_dosya": sum(1 for k in kayitlar if not k.get("adresler")),
        "adres_toplam": sum(len(k.get("adresler") or []) for k in kayitlar),
        "basamak": dict(collections.Counter(birim_basamagi(k) for k in kayitlar)),
    }
    if ds_olculdu and ozet["islev_ds_tum"]:
        ozet["islev_sayisi_fark_orani"] = round(
            abs(ozet["islev_sezgisel_tum"] - ozet["islev_ds_tum"]) / ozet["islev_ds_tum"], 6)
    else:
        ozet["islev_sayisi_fark_orani"] = None
    if getattr(args, "nesne", False):
        ozet["nesne_uretilen_dosya"] = sum(1 for k in tamam if k.get("nesne_uretildi"))
        ozet["nesne_B1_dosya"] = sum(1 for k in kayitlar if birim_basamagi(k) == "B1")
        ozet["nesne_simge_beklenen"] = sum(k.get("nesne_simge_beklenen") or 0 for k in tamam if k.get("nesne_uretildi"))
        ozet["nesne_simge_tanimli"] = sum(k.get("nesne_simge_tanimli") or 0 for k in tamam if k.get("nesne_uretildi"))
    return ozet


def _baslik_sinifi(ad: str) -> str:
    if ad == "types.h":
        return "types.h"
    if ad.startswith("subsystem_") or ad == "import_thunks.h":
        return "alt sistem başlığı"
    return "öbür başlık"


def _oran(pay: int, payda: int) -> str:
    return "—" if payda == 0 else f"{100.0 * pay / payda:.1f}"


def _md(ozetler: list[dict], kunye: dict) -> str:
    s: list[str] = []
    s.append("# GK-A derlenebilirlik ölçümü\n")
    s.append(f"Üretildi: {kunye['bitis']} · derleyici: `{kunye['clang_surumu']}` · tohum {kunye['tohum']} · "
             f"eşzamanlı iş {kunye['is']} · kip: {'önsöz (karşı olgu)' if kunye['onsoz'] else 'ürün'}"
             f"{' · nesne (-c)' if kunye['nesne'] else ''} · yük {kunye['yuk_basta']} → {kunye['yuk_sonda']}\n")
    s.append("K = derleyicinin öntanımlı hata kümesi; G = `[-W…]` etiketli hatalar sayılmaz (türetilmiş). "
             "Oranlar ölçülen dosya / işlev üstünden, yüzde.\n")
    if kunye.get("onsoz"):
        s.append("**KARŞI OLGU KİPİ (`--onsoz`):** projenin `types.h` başlığı devre dışı, yerine yalnız "
                 "Ghidra temel tip önsözü. Bu tablo ürün çıktısının derlenebilirliği değildir.\n")
    s.append("| Çıktı | üçlü | .c (ölçülen / toplam) | işlev | dosya geçer K | G | B0 | işlev: dosyası geçer K | "
             "işlev: gövdesi temiz K | G | hata K | başlıkta | SDK çakışması (hata) | işlev sezgisel / ds |")
    s.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for o in ozetler:
        if o.get("durum") == "hedef_bilinmiyor":
            s.append(f"| {o['etiket']} | {o['uclu_kipi']}: hedef bilinmiyor ({o.get('neden')}) | ölçülmedi "
                     "| | | | | | | | | | | |")
            continue
        n, f = o["olculen"], o["islev_toplam"]
        s.append(
            f"| {o['etiket']} | {o['uclu_kipi']} (`{o.get('uclu') or 'ana makine'}`) | {n} / {o['c_dosyasi_toplam']} | {f} | "
            f"{o['dosya_gecen_K']} (%{_oran(o['dosya_gecen_K'], n)}) | "
            f"{o['dosya_gecen_G']} (%{_oran(o['dosya_gecen_G'], n)}) | "
            f"{o['dosya_ayristirma_hatasiz']} (%{_oran(o['dosya_ayristirma_hatasiz'], n)}) | "
            f"{o['islev_dosyasi_gecen_K']} (%{_oran(o['islev_dosyasi_gecen_K'], f)}) | "
            f"{o['islev_govdesi_temiz_K']} (%{_oran(o['islev_govdesi_temiz_K'], f)}) | "
            f"{o['islev_govdesi_temiz_G']} (%{_oran(o['islev_govdesi_temiz_G'], f)}) | "
            f"{o['hata_toplam_K']} | {o['hata_baslik_K']} (%{_oran(o['hata_baslik_K'], o['hata_toplam_K'])}) | "
            f"{o['sdk_cakismasi_hata']} | {o['islev_sezgisel_tum']} / "
            f"{'ölçülmedi' if o['islev_ds_tum'] is None else o['islev_ds_tum']} |"
        )
    for o in ozetler:
        if o.get("durum") == "hedef_bilinmiyor":
            continue
        s.append(f"\n## {o['etiket']} · {o['uclu_kipi']}\n")
        s.append(f"Süre {o['sure_sn']} sn; süre sınırında atlanan {o['sure_sinirinda_atlanan']}; "
                 f"dosya zaman aşımı {o['zaman_asimi']}; hata listesi kesilen dosya "
                 f"{o['hata_listesi_kesilen_dosya']}; adressiz dosya {o['adressiz_dosya']}; "
                 f"basamak {json.dumps(o['basamak'], ensure_ascii=False)}.\n")
        if "nesne_uretilen_dosya" in o:
            s.append(f"Nesne kipi: nesne üretilen dosya {o['nesne_uretilen_dosya']}, B1 (simgeler tanımlı) "
                     f"{o['nesne_B1_dosya']}; simge {o['nesne_simge_tanimli']} / {o['nesne_simge_beklenen']}.\n")
        s.append("| Sıra | Sınıf (yer:sınıf[ad ailesi]) | hata | pay % | görüldüğü dosya | dosya % | ilk hata olduğu dosya |")
        s.append("|---|---|---|---|---|---|---|")
        siniflanan = sum(x["hata"] for x in o["sinif"]) or 1
        for i, x in enumerate(o["sinif"][:20], 1):
            s.append(f"| {i} | `{x['sinif']}` | {x['hata']} | {_oran(x['hata'], siniflanan)} | "
                     f"{x['dosya']} | {_oran(x['dosya'], o['olculen'])} | {x['ilk_hata_oldugu_dosya']} |")
    return "\n".join(s) + "\n"


def _yuk() -> str:
    try:
        return " / ".join(f"{x:.2f}" for x in os.getloadavg())
    except OSError:
        return "?"


def _kokleri_ayir(degerler: list[str]) -> list[tuple[str, Path]] | str:
    kokler: list[tuple[str, Path]] = []
    for k in degerler:
        etiket, _, yol = k.partition("=")
        if not etiket or not yol:
            return f"--kok ETİKET=YOL biçiminde olmalı: {k}"
        p = Path(yol).expanduser().resolve()
        if not p.is_dir():
            return f"kök yok: {p}"
        kokler.append((etiket, p))
    return kokler


def olc(args: argparse.Namespace) -> int:
    cikti: Path = args.cikti.expanduser().resolve()
    kokler = _kokleri_ayir(args.kok)
    if isinstance(kokler, str):
        print(kokler, file=sys.stderr)
        return 2
    for _, p in kokler:
        if cikti == p or p in cikti.parents or cikti in p.parents:
            print(f"çıktı dizini ile girdi kökü iç içe olamaz: {cikti} ↔ {p}", file=sys.stderr)
            return 2
    derleyici = derleyici_kunyesi(args.clang)
    if derleyici is None:
        print(f"derleyici yok: {args.clang} — sayı üretilmedi", file=sys.stderr)
        return 3
    elle_hedef: dict[str, str] = {}
    for h in args.hedef:
        e, _, u = h.partition("=")
        elle_hedef[e] = u
    uclu_kipleri = args.uclu or ["ana"]
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / "ozet").mkdir(exist_ok=True)
    ek_taban = list(args.ek_bayrak)
    if args.onsoz:
        onsoz = cikti / "onsoz" / "gk0_onsoz.h"
        onsoz.parent.mkdir(exist_ok=True)
        onsoz.write_text(ONSOZ_METNI, encoding="utf-8")
        ek_taban = [*ek_taban, f"-D{TYPES_H_KORUMASI}", "-include", str(onsoz)]
    tanim_sayaci = None if args.ds_yok else _tanim_sayaci()
    baslangic = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    yuk_basta = _yuk()
    bitis = time.monotonic() + args.sure_siniri if args.sure_siniri else None
    ozetler = []
    hedefler: dict[str, dict] = {}
    for etiket, p in kokler:
        hedef = hedef_uclusu(p)
        if etiket in elle_hedef:
            hedef = {**hedef, "uclu": elle_hedef[etiket], "mimari_kaynagi": "elle", "neden": None}
        hedefler[etiket] = hedef
        macho = hedef.get("bicim") == "macho" or (hedef.get("uclu") or "").endswith("-macos")
        for uclu_kipi in uclu_kipleri:
            if uclu_kipi == "ana":
                ek = ek_taban
                uclu = None
            else:
                uclu = hedef.get("uclu")
                if not uclu:
                    print(f"[{datetime.datetime.now():%H:%M:%S}] {etiket} · hedef: hedef bilinmiyor "
                          f"({hedef.get('neden')}) — sayı üretilmedi", flush=True)
                    ozetler.append({"etiket": etiket, "uclu_kipi": uclu_kipi, "durum": "hedef_bilinmiyor",
                                    "neden": hedef.get("neden")})
                    continue
                ek = [*ek_taban, f"--target={uclu}", *HEDEF_EK_BAYRAKLARI]
            print(f"[{datetime.datetime.now():%H:%M:%S}] {etiket} · {uclu_kipi}: {p}", flush=True)
            o = koku_olc(etiket, p, cikti, args, bitis, uclu_kipi, ek,
                         macho=macho if uclu_kipi == "hedef" else sys.platform == "darwin",
                         tanim_sayaci=tanim_sayaci)
            o["uclu"] = uclu
            o["durum"] = "tamam"
            print(f"    ölçülen {o['olculen']} / {o['c_dosyasi_toplam']}; geçen K {o['dosya_gecen_K']}, "
                  f"G {o['dosya_gecen_G']}; {o['sure_sn']} sn", flush=True)
            ozetler.append(o)
    betik = Path(__file__).resolve()
    kunye = {
        "betik": str(betik),
        "betik_sha256": hashlib.sha256(betik.read_bytes()).hexdigest(),
        **derleyici,
        "nm": NM,
        "temel_bayraklar": NESNE_BAYRAKLARI if args.nesne else TEMEL_BAYRAKLAR,
        "tani_bayraklari": TANI_BAYRAKLARI,
        "ek_bayrak_taban": ek_taban,
        "onsoz_sha256": hashlib.sha256(ONSOZ_METNI.encode("utf-8")).hexdigest() if args.onsoz else None,
        "uclu_kipleri": uclu_kipleri,
        "hedefler": hedefler,
        "is": args.is_sayisi,
        "tohum": args.tohum,
        "orneklem": args.orneklem,
        "sure_siniri_sn": args.sure_siniri,
        "onsoz": args.onsoz,
        "nesne": args.nesne,
        "ds_olculdu": tanim_sayaci is not None,
        "baslangic": baslangic,
        "bitis": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "yuk_basta": yuk_basta,
        "yuk_sonda": _yuk(),
        "kokler": {e: str(p) for e, p in kokler},
        "pid": os.getpid(),
    }
    (cikti / "ozet" / f"{args.ad}.json").write_text(
        json.dumps({"kunye": kunye, "ozetler": ozetler}, ensure_ascii=False, indent=1), encoding="utf-8")
    (cikti / "ozet" / f"{args.ad}.md").write_text(_md(ozetler, kunye), encoding="utf-8")
    print(f"özet: {cikti / 'ozet' / (args.ad + '.md')}")
    return 0


# ---------------------------------------------------------------------------
# Taban ve kapı
# ---------------------------------------------------------------------------

def _kosul(kunye: dict, ozet: dict) -> dict:
    """Karşılaştırılabilirlik koşulu: aynı derleyici, bayraklar, kip, üçlü."""
    ek = [b for b in ozet.get("ek_bayrak", []) if not b.endswith(".h")]
    return {"clang_surumu": kunye.get("clang_surumu"), "temel_bayraklar": kunye.get("temel_bayraklar"),
            "tani_bayraklari": kunye.get("tani_bayraklari"), "ek_bayrak": ek,
            "onsoz_sha256": kunye.get("onsoz_sha256"), "uclu": ozet.get("uclu"),
            "nesne": bool(ozet.get("nesne"))}


def olcum_birimleri(olcum_json: Path) -> dict[str, dict]:
    """Bir ``olc`` özetinden (çıktı | kip | üçlü kipi | nesne) → birimler + koşul."""
    veri = json.loads(olcum_json.read_text(encoding="utf-8"))
    kunye = veri["kunye"]
    sonuc: dict[str, dict] = {}
    for o in veri["ozetler"]:
        if o.get("durum") != "tamam":
            continue
        anahtar = f"{o['etiket']}|{o['kip']}|{o['uclu_kipi']}|{'nesne' if o.get('nesne') else 'sozdizimi'}"
        birimler: dict[str, str] = {}
        yinelenen = 0
        with open(o["dosyalar_jsonl"], encoding="utf-8") as fh:
            for satir in fh:
                k = json.loads(satir)
                b = birim_basamagi(k)
                for a in birim_anahtarlari(k):
                    if a in birimler:
                        yinelenen += 1
                        # Aynı adres iki dosyada: düşük basamak tutulur (iyimser değil).
                        if BASAMAK_SIRASI.get(b, -1) < BASAMAK_SIRASI.get(birimler[a], -1):
                            birimler[a] = b
                    else:
                        birimler[a] = b
        sonuc[anahtar] = {
            "kosul": _kosul(kunye, o),
            "orneklem": kunye.get("orneklem"),
            "c_dosyasi_toplam": o["c_dosyasi_toplam"],
            "olculen": o["olculen"],
            "dosya_gecen_K": o["dosya_gecen_K"],
            "dosya_ayristirma_hatasiz": o["dosya_ayristirma_hatasiz"],
            "yinelenen_adres": yinelenen,
            "basamak_sayim": dict(collections.Counter(birimler.values())),
            "birimler": birimler,
            "kaynak": str(olcum_json),
            "kaynak_sha256": hashlib.sha256(olcum_json.read_bytes()).hexdigest(),
            "dosyalar_jsonl_sha256": o.get("dosyalar_jsonl_sha256"),
        }
    return sonuc


def taban(args: argparse.Namespace) -> int:
    tum: dict[str, dict] = {}
    for yol in args.olcum:
        p = Path(yol).expanduser().resolve()
        try:
            birimler = olcum_birimleri(p)
        except (OSError, ValueError, KeyError) as e:
            print(f"ölçüm okunamadı: {p}: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        for a, v in birimler.items():
            if a in tum:
                print(f"aynı (çıktı, kip, üçlü) iki ölçümde: {a}", file=sys.stderr)
                return 2
            tum[a] = v
    if not tum:
        print("tabana girecek ölçüm yok", file=sys.stderr)
        return 2
    yaz = Path(args.yaz).expanduser().resolve()
    yaz.parent.mkdir(parents=True, exist_ok=True)
    belge = {"surum": 1, "uretildi": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
             "betik_sha256": hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
             "basamak_sirasi": BASAMAK_SIRASI, "olcumler": tum}
    yaz.write_text(json.dumps(belge, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    print(f"taban: {yaz} ({len(tum)} ölçüm)")
    return 0


def karsilastir_birimler(taban_b: dict[str, str], yeni_b: dict[str, str]) -> dict:
    """Geriye gitme: tabanda Bk'de olan birimin yeni ölçümde daha düşük basamakta ya da yok olması."""
    geriye: list[tuple[str, str, str]] = []
    kayip: list[str] = []
    ilerleme = 0
    for a, eski in taban_b.items():
        if a not in yeni_b:
            if BASAMAK_SIRASI.get(eski, 0) > 0:
                kayip.append(a)
            continue
        yeni = yeni_b[a]
        if yeni == "olculmedi" or eski == "olculmedi":
            if eski != "olculmedi" and BASAMAK_SIRASI.get(eski, 0) > 0:
                geriye.append((a, eski, yeni))
            continue
        if BASAMAK_SIRASI[yeni] < BASAMAK_SIRASI[eski]:
            geriye.append((a, eski, yeni))
        elif BASAMAK_SIRASI[yeni] > BASAMAK_SIRASI[eski]:
            ilerleme += 1
    yeni_birim = sum(1 for a in yeni_b if a not in taban_b)
    return {"geriye": sorted(geriye), "kayip": sorted(kayip), "ilerleme": ilerleme, "yeni_birim": yeni_birim}


def karsilastir(args: argparse.Namespace) -> int:
    if derleyici_kunyesi(args.clang) is None:
        print(f"derleyici yok: {args.clang} — karşılaştırma yapılmadı", file=sys.stderr)
        return 3
    try:
        tb = json.loads(Path(args.taban).expanduser().read_text(encoding="utf-8"))["olcumler"]
    except (OSError, ValueError, KeyError) as e:
        print(f"taban okunamadı: {args.taban}: {type(e).__name__}", file=sys.stderr)
        return 2
    yeni: dict[str, dict] = {}
    for yol in args.olcum:
        try:
            yeni.update(olcum_birimleri(Path(yol).expanduser().resolve()))
        except (OSError, ValueError, KeyError) as e:
            print(f"ölçüm okunamadı: {yol}: {type(e).__name__}", file=sys.stderr)
            return 2
    secili = [a for a in tb if not args.yalniz or any(a.startswith(y) for y in args.yalniz)]
    if not secili:
        print("karşılaştırılacak taban ölçümü yok", file=sys.stderr)
        return 2
    kod = 0
    rapor: dict[str, dict] = {}
    for a in secili:
        if a not in yeni:
            print(f"EKSİK: yeni ölçümde yok: {a}", file=sys.stderr)
            return 2
        if yeni[a]["kosul"] != tb[a]["kosul"]:
            print(f"KOŞUL FARKLI (karşılaştırılamaz): {a}\n  taban {tb[a]['kosul']}\n  yeni  {yeni[a]['kosul']}",
                  file=sys.stderr)
            return 2
        r = karsilastir_birimler(tb[a]["birimler"], yeni[a]["birimler"])
        rapor[a] = {"geriye": len(r["geriye"]), "kayip": len(r["kayip"]), "ilerleme": r["ilerleme"],
                    "yeni_birim": r["yeni_birim"]}
        durum = "geriye gitme yok" if not r["geriye"] and not r["kayip"] else "GERİYE GİTME"
        print(f"{a}: {durum} · geriye {len(r['geriye'])} · kayıp {len(r['kayip'])} · ilerleme {r['ilerleme']} "
              f"· yeni birim {r['yeni_birim']}")
        for b, eski, yen in r["geriye"][: args.goster]:
            print(f"    {b}: {eski} → {yen}")
        for b in r["kayip"][: args.goster]:
            print(f"    {b}: {tb[a]['birimler'][b]} → (yok)")
        if r["geriye"] or r["kayip"]:
            kod = 1
    if args.rapor:
        Path(args.rapor).expanduser().write_text(json.dumps(rapor, ensure_ascii=False, indent=1), encoding="utf-8")
    return kod


# ---------------------------------------------------------------------------
# Komut satırı
# ---------------------------------------------------------------------------

def ayristirici() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)

    o = alt.add_parser("olc", help="derle ve say")
    o.add_argument("--kok", action="append", required=True, metavar="ETİKET=YOL",
                   help="çıktı projesi kökü (içinde src/ ve include/); yinelenebilir")
    o.add_argument("--cikti", required=True, type=Path, help="çıktı dizini (girdi köklerine yazılmaz)")
    o.add_argument("--is", dest="is_sayisi", type=int, default=ONTANIM_IS, help="eşzamanlı clang sayısı")
    o.add_argument("--orneklem", type=int, default=0, help="kök başına en çok dosya (0 = hepsi)")
    o.add_argument("--tohum", type=int, default=ONTANIM_TOHUM)
    o.add_argument("--sure-siniri", type=int, default=0, help="toplam süre sınırı, sn (0 = yok)")
    o.add_argument("--dosya-zaman-asimi", type=int, default=ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    o.add_argument("--ek-bayrak", action="append", default=[], help="clang'a eklenecek bayrak; yinelenebilir")
    o.add_argument("--onsoz", action="store_true",
                   help="karşı olgu kipi: types.h devre dışı, yerine Ghidra temel tip önsözü")
    o.add_argument("--uclu", action="append", choices=("ana", "hedef"), default=[],
                   help="ana makine üçlüsü ve / veya hedef üçlüsü (yinelenebilir; öntanım: ana)")
    o.add_argument("--hedef", action="append", default=[], metavar="ETİKET=ÜÇLÜ",
                   help="hedef üçlüsünü elle ver (report.json'dan çıkarılamıyorsa)")
    o.add_argument("--nesne", action="store_true", help="nesne kipi: -c ile derle, simgeleri nm ile denetle")
    o.add_argument("--ds-yok", action="store_true", help="definition_signatures sayımını yapma")
    o.add_argument("--clang", default=C_DERLEYICISI, help="derleyici yolu (öntanım /usr/bin/clang)")
    o.add_argument("--ad", default="derlenebilirlik", help="özet dosyalarının adı")
    o.set_defaults(islev=olc)

    t = alt.add_parser("taban", help="ölçüm özetlerinden gk_taban.json yaz")
    t.add_argument("--olcum", action="append", required=True, help="olc özet JSON'u; yinelenebilir")
    t.add_argument("--yaz", required=True, help="taban dosyasının yolu")
    t.set_defaults(islev=taban)

    k = alt.add_parser("karsilastir", help="geriye gitme yok kapısı")
    k.add_argument("--taban", required=True)
    k.add_argument("--olcum", action="append", required=True, help="yeni olc özet JSON'u; yinelenebilir")
    k.add_argument("--yalniz", action="append", default=[], help="yalnız bu önekle başlayan taban ölçümleri")
    k.add_argument("--goster", type=int, default=20, help="basılacak en çok geriye giden birim")
    k.add_argument("--rapor", default="", help="karşılaştırma özetinin yazılacağı JSON")
    k.add_argument("--clang", default=C_DERLEYICISI)
    k.set_defaults(islev=karsilastir)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = ayristirici().parse_args(argv)
    return args.islev(args)


if __name__ == "__main__":
    raise SystemExit(main())
