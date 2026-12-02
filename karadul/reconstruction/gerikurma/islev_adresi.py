"""GK-TK2: işlev adresinin ``code *`` yuvasına açık dönüşümle yazımı (ürün dışı saf işlev).

Ghidra'nın ``code`` tipi prototipsiz bir işlev tipidir (ürün ``types.h``: ``typedef void code();``).
Decompile çıktısı işlevin adresini ``code *`` yuvasına dönüşümsüz yazar::

    *(code **)(ctx + 0x60) = FUN_00113420;

``FUN_00113420`` ``void`` döndürmüyorsa (bildirimi birim önsözünde) bu atama C'de iki uyumsuz
işlev işaretçisi tipi arasındadır; clang'da öntanımlı HATA (``-Wincompatible-function-pointer-types``).
Yazılan değer doğru adrestir; eksik olan dönüşümdür. Bu modül yalnız o dönüşümü yazar::

    *(code **)(ctx + 0x60) = (code *)FUN_00113420;

Kural dardır: sağ taraf **yalnız** projede tanımlı bir işlevin çıplak adı (ya da ``&ad``) ve hedef
``code *`` tipli bir yuva ya da parametre olmalı. Yuvalar:

* ``dolayli_yuva``     ``*(code **)E = ad;`` (``E`` tek ayraç grubu ya da tek tanımlayıcı)
* ``dolayli_degisken`` ``*v = ad;`` (``v`` birimde yalnız ``code **`` bildirilmiş)
* ``degisken``         ``v = ad;`` (``v`` birimde yalnız ``code *`` bildirilmiş)
* ``ilk_deger``        ``code *v = ad;``
* ``parametre``        ``f(…, ad, …)`` (``f``'nin bu birimde görünen prototipinde o konum ``code *``)

Başka hiçbir ifadeye dokunulmaz: sağ taraf bir ifadeyse, zaten dönüşümlüyse, ad işlev kümesinde
yoksa, işleç ``==`` ya da bileşik atamaysa, hedef yapı alanıysa ya da tipi birimden kesin
çıkmıyorsa metin olduğu gibi kalır. Yorum ve dizgi içi eşleşmez. Metnin geri kalanı bayt bayt
korunur (yalnız ``(code *)`` eklenir).

Ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi). Tamsayı ↔ işaretçi dönüşümü ayrı modülün
(GK-DÖ1, ``donusum.py``) işidir; bu modül yalnız işlev işaretçisi uyumsuzluğunu ele alır.
"""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Collection

#: Eklenen dönüşüm.
DONUSUM = "(code *)"

BICIM_DOLAYLI_YUVA = "dolayli_yuva"
BICIM_DOLAYLI_DEGISKEN = "dolayli_degisken"
BICIM_DEGISKEN = "degisken"
BICIM_ILK_DEGER = "ilk_deger"
BICIM_PARAMETRE = "parametre"

_YORUM_DIZGI = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
_AD = r"[A-Za-z_]\w*"
#: ``= ad;`` / ``= &ad;`` — sağ tarafın tamamı bir ad.
_ATAMA_SAG = re.compile(r"=\s*(&\s*)?(" + _AD + r")\s*;")
#: ``*(code **)`` ve ardından gelen işlenen.
_DOLAYLI_KALIP = re.compile(r"^\*\s*\(\s*code\s*\*\s*\*\s*\)\s*(.+)$", re.S)
_ILK_DEGER_KALIP = re.compile(
    r"^(?:(?:static|const|volatile|register|auto)\s+)*code\s*\*\s*(?:const\s+)?(" + _AD + r")$")
#: Bildirim: ``TIP *…ad`` ardından ``; , = ) [``. Yalnız ``code`` için yıldız sayısı ayrılır.
_BILDIRIM = re.compile(r"\b(" + _AD + r")\s*(\**)\s*\b(" + _AD + r")\s*(?=[;,=)\[])")
#: Tip olmayan anahtar sözcükler (``return x;`` bir bildirim değildir).
_TIP_DEGIL = frozenset({
    "return", "else", "goto", "case", "sizeof", "do", "break", "continue", "default", "if", "while",
    "for", "switch", "typedef", "struct", "union", "enum",
})
_ONCEKI_ISLEC = set("=!<>+-*/%&|^")
#: Ayraç alan ama işlev olmayan işleç adları.
_ISLEC_ADLARI = frozenset({"typeof", "__typeof__", "__typeof", "_Alignof", "__alignof__", "alignof",
                           "_Generic", "__extension__"})


@dataclasses.dataclass(frozen=True)
class Donusum:
    """Yazılan tek dönüşüm."""

    satir: int
    ad: str
    bicim: str
    once: str
    sonra: str


@dataclasses.dataclass(frozen=True)
class Sonuc:
    metin: str
    donusumler: tuple[Donusum, ...]


def _temizle(metin: str) -> str:
    """Yorum ve dizgiyi aynı uzunlukta boşlukla değiştirir (konumlar korunur)."""
    return _YORUM_DIZGI.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), metin)


def _kapanis(metin: str, ac: int) -> int:
    derinlik = 0
    for i in range(ac, len(metin)):
        if metin[i] == "(":
            derinlik += 1
        elif metin[i] == ")":
            derinlik -= 1
            if derinlik == 0:
                return i
    return -1


def _tek_islenen(metin: str) -> bool:
    """``(…)`` tek ayraç grubu ya da tek tanımlayıcı mı."""
    metin = metin.strip()
    if re.fullmatch(_AD, metin):
        return True
    return metin.startswith("(") and _kapanis(metin, 0) == len(metin) - 1


def _bildirimler(temiz: str) -> tuple[dict[str, set[str]], set[str], set[str]]:
    """Ad → birimdeki bildirim tipleri (``code`` için ``code*`` / ``code**``); yalnız ``code *`` ve
    yalnız ``code **`` bildirilmiş adlar."""
    tipler: dict[str, set[str]] = {}
    for m in _BILDIRIM.finditer(temiz):
        tip, yildiz, ad = m.group(1), m.group(2), m.group(3)
        if tip in _TIP_DEGIL or ad in _TIP_DEGIL:
            continue
        anahtar = f"code{yildiz}" if tip == "code" else tip
        tipler.setdefault(ad, set()).add(anahtar)
    tek = {ad for ad, t in tipler.items() if t == {"code*"}}
    cift = {ad for ad, t in tipler.items() if t == {"code**"}}
    return tipler, tek, cift


def _deyim_basi(temiz: str, konum: int) -> int:
    """``konum``'dan geriye, aynı ayraç derinliğindeki deyim başı (``; { }`` ya da açılan ``(``)."""
    derinlik = 0
    i = konum - 1
    while i >= 0:
        c = temiz[i]
        if c == ")":
            derinlik += 1
        elif c == "(":
            if derinlik == 0:
                return i + 1
            derinlik -= 1
        elif c in ";{}" and derinlik == 0:
            return i + 1
        i -= 1
    return 0


def _argumanlar(govde: str, bas: int) -> list[tuple[int, int]]:
    """Ayraç içi metin → üst düzey argümanların (başlangıç, bitiş) konumları (``bas``'a göre)."""
    sonuc, derinlik, onceki = [], 0, 0
    for i, c in enumerate(govde):
        if c in "([{":
            derinlik += 1
        elif c in ")]}":
            derinlik -= 1
        elif c == "," and derinlik == 0:
            sonuc.append((bas + onceki, bas + i))
            onceki = i + 1
    sonuc.append((bas + onceki, bas + len(govde)))
    return sonuc


def _prototipler(temiz: str) -> dict[str, set[int]]:
    """Birimde görünen prototiplerden: işlev adı → ``code *`` tipli parametre konumları.

    Bir ayraç listesinde ``code *[ad]`` biçiminde öğe varsa liste bildirimdir (çağrı argümanı bu
    biçimde olamaz). Aynı ad farklı konumlarla görünürse ad bırakılır (belirsiz)."""
    sonuc: dict[str, set[int]] = {}
    belirsiz: set[str] = set()
    for m in re.finditer(r"\b(" + _AD + r")\s*\(", temiz):
        ac = m.end() - 1
        kap = _kapanis(temiz, ac)
        if kap < 0:
            continue
        konumlar = {i for i, (b, s) in enumerate(_argumanlar(temiz[ac + 1:kap], ac + 1))
                    if re.fullmatch(r"\s*(?:const\s+)?code\s*\*\s*(?:const\s+)?(?:" + _AD + r")?\s*", temiz[b:s])}
        if not konumlar:
            continue
        ad = m.group(1)
        if ad in _TIP_DEGIL or ad in _ISLEC_ADLARI or ad.startswith("__builtin"):
            continue          # ``sizeof(code *)``, ``typeof(…)`` … bir prototip değildir
        if ad in sonuc and sonuc[ad] != konumlar:
            belirsiz.add(ad)
        sonuc[ad] = konumlar
    return {ad: k for ad, k in sonuc.items() if ad not in belirsiz}


def islev_adreslerini_donustur(metin: str, islev_adlari: Collection[str]) -> Sonuc:
    """Birim metninde ``code *`` yuvasına yazılan çıplak işlev adlarına ``(code *)`` ekler.

    ``islev_adlari``: projede tanımlı işlevlerin adları. Saf işlev: girdiyi değiştirmez, dosya
    okumaz / yazmaz. Çıktı metni girdiden yalnız eklenen ``(code *)`` dizgileriyle ayrılır."""
    adlar = frozenset(islev_adlari)
    temiz = _temizle(metin)
    tipler, code_tek, code_cift = _bildirimler(temiz)
    # Yeniden tanımlanan işlev adı (yerel değişken gölgesi) dönüştürülmez.
    golgeli = {ad for ad in adlar if ad in tipler}
    ekler: dict[int, tuple[str, str, str]] = {}   # sağ tarafın başlangıç konumu → (ad, biçim, önce)

    def ekle(bas: int, ad: str, bicim: str, once: str) -> None:
        if ad in adlar and ad not in golgeli:
            ekler.setdefault(bas, (ad, bicim, once))

    for m in _ATAMA_SAG.finditer(temiz):
        esit = m.start()
        if esit > 0 and temiz[esit - 1] in _ONCEKI_ISLEC:
            continue          # ``==``, ``<=``, ``+=`` …
        ad = m.group(2)
        bas = m.start(1) if m.group(1) else m.start(2)
        once = metin[bas:m.end(2)]
        sol = temiz[_deyim_basi(temiz, esit):esit].strip()
        d = _DOLAYLI_KALIP.match(sol)
        if d and _tek_islenen(d.group(1)):
            ekle(bas, ad, BICIM_DOLAYLI_YUVA, once)
            continue
        if re.fullmatch(_AD, sol) and sol in code_tek:
            ekle(bas, ad, BICIM_DEGISKEN, once)
            continue
        dv = re.fullmatch(r"\*\s*(" + _AD + r")", sol)
        if dv and dv.group(1) in code_cift:
            ekle(bas, ad, BICIM_DOLAYLI_DEGISKEN, once)
            continue
        if _ILK_DEGER_KALIP.match(sol):
            ekle(bas, ad, BICIM_ILK_DEGER, once)

    prototip = _prototipler(temiz)
    for f, konumlar in prototip.items():
        for m in re.finditer(r"\b" + re.escape(f) + r"\s*\(", temiz):
            ac = m.end() - 1
            kap = _kapanis(temiz, ac)
            if kap < 0:
                continue
            for i, (b, s) in enumerate(_argumanlar(temiz[ac + 1:kap], ac + 1)):
                if i not in konumlar:
                    continue
                a = re.fullmatch(r"(\s*)(&\s*)?(" + _AD + r")\s*", temiz[b:s])
                if a is None:
                    continue
                bas = b + len(a.group(1))
                ekle(bas, a.group(3), BICIM_PARAMETRE, metin[bas:b + a.end(3)])

    parcalar: list[str] = []
    donusumler: list[Donusum] = []
    son = 0
    for bas in sorted(ekler):
        ad, bicim, once = ekler[bas]
        parcalar.append(metin[son:bas])
        parcalar.append(DONUSUM)
        son = bas
        donusumler.append(Donusum(satir=metin.count("\n", 0, bas) + 1, ad=ad, bicim=bicim, once=once,
                                  sonra=DONUSUM + once))
    parcalar.append(metin[son:])
    return Sonuc(metin="".join(parcalar), donusumler=tuple(donusumler))
