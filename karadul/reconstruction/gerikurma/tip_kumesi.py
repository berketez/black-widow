"""GK-C2: ``types.h`` metninin tanımladığı tip adları (birim önsözünün bilinen tip kümesi).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKC2.md`` hüküm 3. GK-C'nin
``bildirim.evren_kur`` işlevi bir "bilinen tip kümesi" bekler: bildirimde bu
kümenin dışında bir tip adı geçiyorsa bildirim yazılmaz (``tip_eksik``). GK-C
bu kümeyi karşı olgu önsözünden kurmuştu; ürün kipinde küme projenin kendi
``include/types.h`` başlığından gelir. Bu modül o kümeyi çıkarır.

Bu modül SAF'tır: dosya okumaz, süreç başlatmaz; girdisi başlığın metnidir.
Ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi).

Kümeye giren adlar (C'nin dosya kapsamında bir tipi gösteren adlar)
------------------------------------------------------------------
* ``typedef`` ile bildirilen her ad (tipi eksik bir yapıyı gösterse de: ad bir
  tip adıdır; eksikliği ``etiket_eksik`` ile ayrıca bilinir);
* nesne benzeri makro, yerine geçen metin yalnız C tip sözcüklerinden oluşuyorsa
  (``#define bool _Bool``);
* ``struct X`` / ``union X`` / ``enum X`` etiketleri, GK-C'nin yazımıyla
  (``"struct X"``): gövdeli tanımı olan (``etiket_tam``) ya da dosya kapsamında
  yalnız anılan / ileri bildirilen (``etiket_eksik``; ``typedef struct X X;``).
  İşlev parametre listesinde anılan etiket dosya kapsamında değildir, girmez.

Girmeyenler
-----------
* Yorumlardaki ve dizgilerdeki adlar. GK-B tanımı olmayan tipleri yalnız
  yorumla yazar ("tanımsız tip"): onların tanımı yok, kümeye girmez.
* Enum sabitleri, makrolar (tip makrosu dışında), yapı üyesi adları, işlev /
  nesne adları: tip değildir; ``ad_alani`` bunları ayrıca verir (önsöz
  bildirimiyle çakışma sayımı için), tip kümesine katmaz.

Koşullu derleme (``#if`` …) değerlendirilmez: GK-B'nin ürettiği başlıkta
yalnız başlık koruması var. Kümenin doğruluğu bu yüzden ölçümde derleyiciyle
sınanır (``scripts/arge/gerikurma/urun_onsoz_olc.py tipler``): her ad, başlığı
içeren tek satırlık bir dosyada tip olarak kullanılır ve ``clang
-fsyntax-only``'den geçmelidir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

# ---------------------------------------------------------------------------
# Tür adları (rapor sütunları bunlardan dolar)
# ---------------------------------------------------------------------------
TUR_TYPEDEF = "typedef"
TUR_MAKRO = "tip_makrosu"
TUR_ETIKET_TAM = "etiket_tam"
TUR_ETIKET_EKSIK = "etiket_eksik"

ETIKET_SOZCUKLERI = ("struct", "union", "enum")

#: Tip belirteci olan C sözcükleri (yerleşik tipler; derleyici uzantıları dahil).
TIP_SOZCUKLERI = frozenset({
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "_Bool", "_Complex", "_Imaginary", "__int128", "_BitInt", "_Float16", "__fp16",
    "_Float32", "_Float64", "_Float128", "__float128", "__bf16", "__builtin_va_list",
    "typeof", "__typeof__", "__typeof",
})
#: Tip makrosunun yerine geçen metninde izin verilen sözcükler.
MAKRO_TIP_SOZCUKLERI = frozenset({
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "_Bool", "_Complex", "__int128", "const", "volatile",
})
#: Tip belirtmeyen bildirim belirteçleri (saklama sınıfı, niteleyici, işlev belirteci).
NITELEYICILER = frozenset({
    "typedef", "extern", "static", "auto", "register", "inline", "__inline", "__inline__",
    "_Noreturn", "_Thread_local", "__thread", "const", "volatile", "restrict", "__restrict",
    "__restrict__", "__extension__", "_Atomic", "__unaligned",
})
#: Ardından ayraçlı bir bölüm gelen, atlanacak belirteçler.
_AYRACLI = frozenset({
    "__attribute__", "__declspec", "__asm__", "__asm", "asm", "_Alignas", "_BitInt",
    "typeof", "__typeof__", "__typeof", "_Atomic",
})

_YORUM_DIZGI_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
_ONISLEMCI_RE = re.compile(r"^[ \t]*#(?:[^\n\\]|\\.|\\\n)*", re.MULTILINE)
_DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\()?(.*)$", re.S)
_BELIRTEC_RE = re.compile(r"[A-Za-z_]\w*|\d\w*|\.\.\.|->|\S")
_AD_RE = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True)
class AdAlani:
    """``types.h``'nin bildirdiği adlar."""

    tipler: Mapping[str, str]          # ad ("struct X" biçimi dahil) → TUR_*
    enum_sabitleri: frozenset[str]
    makrolar: frozenset[str]           # bütün makro adları (tip makroları dahil)
    nesneler: frozenset[str]           # typedef olmayan dosya kapsamı bildirimleri (işlev / nesne)

    @property
    def tip_kumesi(self) -> frozenset[str]:
        return frozenset(self.tipler)

    @property
    def siradan_adlar(self) -> Mapping[str, str]:
        """Sıradan ad alanındaki adlar → sınıf (önsöz bildirimiyle çakışma sayımı için).

        Sınıflar: ``tip`` (typedef / tip makrosu), ``enum_sabiti``, ``makro``, ``nesne``.
        Etiketler (``struct X``) ayrı ad alanındadır; burada yoktur.
        """
        s: dict[str, str] = {}
        for ad in sorted(self.nesneler):
            s[ad] = "nesne"
        for ad in sorted(self.makrolar):
            s[ad] = "makro"
        for ad in sorted(self.enum_sabitleri):
            s[ad] = "enum_sabiti"
        for ad, tur in sorted(self.tipler.items()):
            if " " not in ad:
                s[ad] = "tip"
        return s


# ---------------------------------------------------------------------------
# Metin
# ---------------------------------------------------------------------------
def _bosalt(m: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", m.group())


def yorumsuz(metin: str) -> str:
    """Yorum, dizgi ve karakter sabitlerini aynı uzunlukta boşlukla değiştir (satırlar korunur)."""
    return _YORUM_DIZGI_RE.sub(_bosalt, metin)


def _makrolar(yorumsuz_metin: str) -> tuple[set[str], dict[str, str]]:
    adlar: set[str] = set()
    tipler: dict[str, str] = {}
    for m in _ONISLEMCI_RE.finditer(yorumsuz_metin):
        satir = m.group().replace("\\\n", " ")
        d = _DEFINE_RE.match(satir)
        if not d:
            continue
        ad, islev_gibi, govde = d.group(1), d.group(2), d.group(3)
        adlar.add(ad)
        if islev_gibi:
            continue
        sozcukler = _BELIRTEC_RE.findall(govde)
        if sozcukler and all(s in MAKRO_TIP_SOZCUKLERI for s in sozcukler):
            tipler[ad] = TUR_MAKRO
    return adlar, tipler


# ---------------------------------------------------------------------------
# Ayrıştırıcı (yalnız bildirim düzeyi: tanımlanan adlar için yeterli olan kadar)
# ---------------------------------------------------------------------------
class _Toplayici:
    def __init__(self) -> None:
        self.typedefler: set[str] = set()
        self.etiket_tam: set[str] = set()
        self.etiket_anilan: set[str] = set()
        self.enum_sabitleri: set[str] = set()
        self.nesneler: set[str] = set()


def _eslesen(bt: list[str], i: int, ac: str, kapa: str) -> int:
    """``bt[i] == ac`` iken eşleşen kapanışın dizini (yoksa son belirteç)."""
    derinlik = 0
    for j in range(i, len(bt)):
        if bt[j] == ac:
            derinlik += 1
        elif bt[j] == kapa:
            derinlik -= 1
            if derinlik == 0:
                return j
    return len(bt) - 1


def _ust_duzey_bol(bt: list[str], ayirici: str) -> list[list[str]]:
    parcalar: list[list[str]] = [[]]
    derinlik = 0
    for t in bt:
        if t in "([{":
            derinlik += 1
        elif t in ")]}":
            derinlik -= 1
        if t == ayirici and derinlik == 0:
            parcalar.append([])
            continue
        parcalar[-1].append(t)
    return [p for p in parcalar if p]


def _bildirimci_adi(bt: list[str]) -> str | None:
    """Bildirimcinin (declarator) adı: işaretçi, niteleyici ve gruplama ayracı atlanır."""
    i = 0
    while i < len(bt):
        t = bt[i]
        if t in ("*", "(", "^") or t in NITELEYICILER:
            i += 1
            continue
        if t in _AYRACLI and i + 1 < len(bt) and bt[i + 1] == "(":
            i = _eslesen(bt, i + 1, "(", ")") + 1
            continue
        if _AD_RE.fullmatch(t):
            return t
        return None   # `[`, `)`, `:` … : adsız bildirimci
    return None


def _bildirim(bt: list[str], top: _Toplayici, uye: bool) -> None:
    """Tek bildirim (sonundaki `;` olmadan). ``uye``: yapı gövdesindeki üye bildirimi."""
    i = 0
    typedef_mi = False
    tip_goruldu = False
    while i < len(bt):
        t = bt[i]
        if t == "typedef":
            typedef_mi = True
            i += 1
        elif t in _AYRACLI and i + 1 < len(bt) and bt[i + 1] == "(":
            if t not in ("__attribute__", "__declspec", "__asm__", "__asm", "asm", "_Alignas"):
                tip_goruldu = True
            i = _eslesen(bt, i + 1, "(", ")") + 1
        elif t in NITELEYICILER:
            i += 1
        elif t in TIP_SOZCUKLERI:
            tip_goruldu = True
            i += 1
        elif t in ETIKET_SOZCUKLERI:
            tip_goruldu = True
            i = _etiketli(bt, i, top)
        elif _AD_RE.fullmatch(t) and not tip_goruldu:
            tip_goruldu = True   # typedef adı belirteç olarak (bildirilen ad değil)
            i += 1
        else:
            break
    if uye:
        return
    for parca in _ust_duzey_bol(bt[i:], ","):
        ad = _bildirimci_adi(parca)
        if ad is None:
            continue
        (top.typedefler if typedef_mi else top.nesneler).add(ad)


def _etiketli(bt: list[str], i: int, top: _Toplayici) -> int:
    """``bt[i]`` ∈ {struct, union, enum}: etiketi ve gövdesini işle; sonraki dizini döndür."""
    sozcuk = bt[i]
    i += 1
    while i < len(bt) and bt[i] in _AYRACLI and i + 1 < len(bt) and bt[i + 1] == "(":
        i = _eslesen(bt, i + 1, "(", ")") + 1
    etiket = None
    if i < len(bt) and _AD_RE.fullmatch(bt[i]):
        etiket = f"{sozcuk} {bt[i]}"
        i += 1
    if i < len(bt) and bt[i] == "{":
        son = _eslesen(bt, i, "{", "}")
        govde = bt[i + 1:son]
        if etiket:
            top.etiket_tam.add(etiket)
        if sozcuk == "enum":
            for oge in _ust_duzey_bol(govde, ","):
                if oge and _AD_RE.fullmatch(oge[0]):
                    top.enum_sabitleri.add(oge[0])
        else:
            # C'de yapı gövdesi kapsam açmaz: iç içe etiket ve enum sabiti dosya kapsamındadır.
            for uye_bt in _ust_duzey_bol(govde, ";"):
                _bildirim(uye_bt, top, uye=True)
        return son + 1
    if etiket:
        top.etiket_anilan.add(etiket)
    return i


def ad_alani(metin: str) -> AdAlani:
    """``types.h`` metninin bildirdiği adlar (tip kümesi + sıradan ad alanı)."""
    temiz = yorumsuz(metin)
    makro_adlari, tipler = _makrolar(temiz)
    kod = _ONISLEMCI_RE.sub(_bosalt, temiz)
    bt = _BELIRTEC_RE.findall(kod)
    top = _Toplayici()
    for bildirim_bt in _ust_duzey_bol(bt, ";"):
        # Üst düzeyde `;` ile bitmeyen gövdeli tanım (işlev tanımı) beklenmez; yine de
        # `}` ardından gelen bildirim ayrı işlenir.
        bas = 0
        derinlik = 0
        for j, t in enumerate(bildirim_bt):
            if t in "([{":
                derinlik += 1
            elif t in ")]}":
                derinlik -= 1
                if t == "}" and derinlik == 0 and j + 1 < len(bildirim_bt) and _islev_govdesi_mi(bildirim_bt, bas, j):
                    _bildirim(bildirim_bt[bas:j + 1], top, uye=False)
                    bas = j + 1
        _bildirim(bildirim_bt[bas:], top, uye=False)
    for ad in sorted(top.typedefler):
        tipler[ad] = TUR_TYPEDEF
    for etiket in sorted(top.etiket_tam):
        tipler[etiket] = TUR_ETIKET_TAM
    for etiket in sorted(top.etiket_anilan - top.etiket_tam):
        tipler[etiket] = TUR_ETIKET_EKSIK
    nesneler = top.nesneler - top.typedefler
    return AdAlani(
        tipler=dict(sorted(tipler.items())),
        enum_sabitleri=frozenset(top.enum_sabitleri),
        makrolar=frozenset(makro_adlari),
        nesneler=frozenset(nesneler),
    )


def _islev_govdesi_mi(bt: list[str], bas: int, kapa: int) -> bool:
    """``bt[bas:kapa+1]`` üst düzey bir işlev tanımı mı (`) {` … `}`)."""
    acilis = _ac_bul(bt, bas, kapa)
    return acilis is not None and acilis > bas and bt[acilis - 1] == ")"


def _ac_bul(bt: list[str], bas: int, kapa: int) -> int | None:
    derinlik = 0
    for j in range(kapa, bas - 1, -1):
        if bt[j] == "}":
            derinlik += 1
        elif bt[j] == "{":
            derinlik -= 1
            if derinlik == 0:
                return j
    return None


def tip_kumesi(metin: str) -> frozenset[str]:
    """``types.h`` metninin tanımladığı tip adları (``bildirim.evren_kur``'un ``bilinen_tipler`` girdisi)."""
    return ad_alani(metin).tip_kumesi
