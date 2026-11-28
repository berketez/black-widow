"""GK-D — C kaynak satırı üstünde tek mutasyon üreten işleçler (N1 kümesi).

İşleçler (tasarım §3.4): ``karsilastirma`` (karşılaştırma işleci), ``sinir``
(sınır: ``<`` ↔ ``<=``), ``sabit`` (tamsayı sabiti ±1), ``arguman_sirasi``
(çağrının ilk iki argümanı yer değiştirir), ``isaret_genislik`` (tip adında
işaret / genişlik), ``atama_silme`` (bir atama deyimi silinir), ``kosul_degil``
(dal koşulu değillenir).

Her mutasyon tek satırda, tek yerde. Dizgi / karakter sabitlerinin ve
açıklamaların içine dokunulmaz; önişlemci satırları ve devam satırları
(``\\`` ile biten) atlanır. Mutantın derlenip derlenmediğine ve eşdeğer olup
olmadığına burada bakılmaz: onu ``cift_kumesi.py`` derleyerek ayıklar.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

ISLECLER = ("karsilastirma", "sinir", "sabit", "arguman_sirasi", "isaret_genislik", "atama_silme",
            "kosul_degil")


@dataclass(frozen=True)
class Mutasyon:
    islec: str
    sutun: int
    eski: str
    yeni: str
    satir: str          # mutasyon uygulanmış satır


def kod_maskesi(satir: str) -> str:
    """Dizgi, karakter sabiti ve açıklama içerikleri boşlukla değiştirilmiş satır (aynı uzunlukta)."""
    cikti = []
    i, n = 0, len(satir)
    while i < n:
        c = satir[i]
        if c in "\"'":
            j = i + 1
            while j < n and satir[j] != c:
                j += 2 if satir[j] == "\\" else 1
            j = min(j, n - 1)
            cikti.append(c + " " * (j - i - 1) + (satir[j] if j > i else ""))
            i = j + 1
        elif satir.startswith("//", i):
            cikti.append(" " * (n - i))
            break
        elif satir.startswith("/*", i):
            j = satir.find("*/", i + 2)
            j = n if j < 0 else j + 2
            cikti.append(" " * (j - i))
            i = j
        else:
            cikti.append(c)
            i += 1
    return "".join(cikti)[:n].ljust(n)


def _uygula(satir: str, bas: int, son: int, yeni: str) -> str:
    return satir[:bas] + yeni + satir[son:]


_ILISKI = re.compile(r"(?<![<>=!\-+*/%&|^])(<=|>=|==|!=|<|>)(?![<>=])")
_KARSILASTIRMA = {"==": "!=", "!=": "==", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
_SINIR = {"<": "<=", "<=": "<", ">": ">=", ">=": ">"}
_ONLUK = re.compile(r"(?<![\w.])(\d+)(?![\w.])")
_ONALTILIK = re.compile(r"(?<![\w.])0[xX]([0-9a-fA-F]+)(?![\w.])")
_CAGRI = re.compile(r"\b([A-Za-z_]\w*)\s*\(\s*([\w.\->\[\]*&]+)\s*,\s*([\w.\->\[\]*&]+)\s*(?=[,)])")
_ANAHTAR = frozenset({"if", "while", "for", "switch", "return", "sizeof", "defined", "typeof", "__typeof__"})
_TIP = (
    (re.compile(r"\bunsigned\s+int\b"), "int"),
    (re.compile(r"\bunsigned\s+long\b"), "long"),
    (re.compile(r"\bunsigned\s+char\b"), "signed char"),
    (re.compile(r"\bunsigned\s+short\b"), "short"),
    (re.compile(r"\bunsigned\b(?!\s+(?:int|long|char|short)\b)"), "int"),
    (re.compile(r"\bsize_t\b"), "int"),
    (re.compile(r"\buint(8|16|32|64)_t\b"), r"int\1_t"),
    (re.compile(r"(?<!u)\bint(16|32|64)_t\b"), "int8_t"),
    (re.compile(r"(?<!unsigned )(?<!long )(?<!short )\bint\b"), "unsigned"),
    (re.compile(r"(?<!unsigned )(?<!long )\blong\b(?!\s+(?:long|double)\b)"), "int"),
)
_DEYIM_DISI = (r"return|if|else|for|while|do|switch|case|default|goto|break|continue|typedef|static|const|"
               r"struct|union|enum|unsigned|signed|int|long|short|char|float|double|void|size_t|register|"
               r"volatile|extern|inline")
_ATAMA = re.compile(
    r"^(\s*)(?!(?:" + _DEYIM_DISI + r")\b)[A-Za-z_*(][^;{}=]*?(?<![=!<>+\-*/%&|^])"
    r"(?:=|\+=|-=|\*=|/=|%=|\|=|&=|\^=|<<=|>>=)(?!=)[^;{}]*;(\s*)$")
_ARTIRMA = re.compile(r"^(\s*)(?:\+\+|--)?[A-Za-z_*(][\w.\->\[\]()*]*(?:\+\+|--)?\s*;(\s*)$")
_KOSUL = re.compile(r"\b(if|while)\s*\(")


def _dengeli_son(maske: str, ac: int) -> int:
    """``maske[ac]`` açan ayraçsa eşleşen kapananın dizini; yoksa -1."""
    derinlik = 0
    for i in range(ac, len(maske)):
        if maske[i] == "(":
            derinlik += 1
        elif maske[i] == ")":
            derinlik -= 1
            if derinlik == 0:
                return i
    return -1


def adaylar(satir: str) -> list[Mutasyon]:
    """Satıra uygulanabilecek bütün tek mutasyonlar (belirlenimci sırayla)."""
    cizgi = satir.rstrip("\n")
    govde = cizgi.strip()
    if not govde or govde.startswith("#") or govde.endswith("\\"):
        return []
    maske = kod_maskesi(cizgi)
    sonuc: list[Mutasyon] = []

    def ekle(islec: str, bas: int, son: int, yeni: str) -> None:
        eski = cizgi[bas:son]
        if yeni != eski:
            sonuc.append(Mutasyon(islec, bas, eski, yeni, _uygula(cizgi, bas, son, yeni)))

    for m in _ILISKI.finditer(maske):
        ekle("karsilastirma", m.start(1), m.end(1), _KARSILASTIRMA[m.group(1)])
        if m.group(1) in _SINIR:
            ekle("sinir", m.start(1), m.end(1), _SINIR[m.group(1)])
    for m in _ONLUK.finditer(maske):
        if m.group(1).startswith("0") and len(m.group(1)) > 1:
            continue                                   # sekizlik
        deger = int(m.group(1))
        ekle("sabit", m.start(1), m.end(1), str(deger + 1 if m.start(1) % 2 == 0 or deger == 0 else deger - 1))
    for m in _ONALTILIK.finditer(maske):
        deger = int(m.group(1), 16)
        ekle("sabit", m.start(0), m.end(0), hex(deger + 1 if m.start(0) % 2 == 0 or deger == 0 else deger - 1))
    for m in _CAGRI.finditer(maske):
        if m.group(1) in _ANAHTAR or m.group(2) == m.group(3):
            continue
        a, b = cizgi[m.start(2):m.end(2)], cizgi[m.start(3):m.end(3)]
        ekle("arguman_sirasi", m.start(2), m.end(3), b + cizgi[m.end(2):m.start(3)] + a)
    for kalip, yeni in _TIP:
        for m in kalip.finditer(maske):
            ekle("isaret_genislik", m.start(0), m.end(0), m.expand(yeni))
    m = _ATAMA.match(maske) or _ARTIRMA.match(maske)
    if m:
        bas = len(m.group(1))
        son = len(cizgi) - len(m.group(2))
        ekle("atama_silme", bas, son, ";")
    for m in _KOSUL.finditer(maske):
        ac = m.end(0) - 1
        kapa = _dengeli_son(maske, ac)
        if kapa > ac + 1:
            ekle("kosul_degil", ac, kapa + 1, "(!(" + cizgi[ac + 1:kapa] + "))")
    return sonuc
