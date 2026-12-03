"""GK-G1: Ghidra P-code işleçleri için C başlığı (birim önsözüne eklenir).

Tasarım: ``docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md`` §2.1 E satırı, §4 D3, §8.4
(GK-G). Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKG1.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-G1_on_kayit.md``.

Ghidra'nın decompile çıktısı C'de karşılığı olmayan P-code işlemlerini işlev sözdizimiyle yazar
(``CONCAT44(a, b)``, ``SUB84(x, 4)``, ``ZEXT816(x)``, ``CARRY8(a, b)``, ``LZCOUNT(x)`` …). Bu modül
yalnız birimde ÇAĞRILAN ve ``bildirim.birim_onsozu``'nun ``pcode_isleci`` dediği (yani programın
kendi işlevi OLMAYAN) adlar için tanım yazar. Anlam kaynağı kurulu Ghidra 12.1.2'dir (bellekten değil):

* ad ve genişlik ekinin biçimi: ``Ghidra/Features/Decompiler/src/decompile/cpp/typeop.cc``
  (``TypeOpPiece::getOperatorName``: ``CONCAT`` + girdi0 boyu + girdi1 boyu; ``TypeOpSubpiece``:
  ``SUB`` + girdi boyu + çıktı boyu; ``TypeOpIntZext`` / ``TypeOpIntSext``: girdi + çıktı boyu;
  ``TypeOpIntCarry`` / ``Scarry`` / ``Sborrow``: girdi boyu; ``LZCOUNT`` eksiz);
* anlam: ``…/cpp/opbehavior.cc`` (``OpBehaviorPiece``, ``OpBehaviorSubpiece``, ``OpBehaviorIntZext``,
  ``OpBehaviorIntSext``, ``OpBehaviorIntCarry``, ``OpBehaviorIntScarry``, ``OpBehaviorIntSborrow``,
  ``OpBehaviorLzcount``) ve ``docs/languages/html/pcodedescription.html`` (PIECE, SUBPIECE,
  INT_ZEXT, INT_SEXT, INT_CARRY, INT_SCARRY, INT_SBORROW, LZCOUNT);
* dönüş tipinin işareti: ``typeop.cc`` (``TypeOpFunc`` çıktı metatipi: ZEXT ``TYPE_UINT``, SEXT
  ``TYPE_INT``, CARRY / SCARRY / SBORROW ``TYPE_BOOL``, LZCOUNT ``TYPE_INT``;
  ``TypeOpPiece::getOutputToken``: tipsiz düğümde ``TYPE_UINT``; ``TypeOpSubpiece::getOutputToken``:
  tipsiz düğümde ``TYPE_INT``). CONCAT / SUB'da düğümün kendi tipi adda yazmaz: Ghidra'nın tipsiz
  düğüm için kullandığı öntanım seçildi (kalan risk ön kayıtta; K2 örnekleminde ölçülür).

Biçim seçimi: anlam ``static inline`` işlevde (``always_inline``: K2'nin ``-fno-inline`` profilinde de
gömülür, nesnede yardımcı simge kalmaz), ad ise ince bir işlev biçimli makro:

* parametreler sabit genişlikli İŞARETSİZ tiplerdir; değer önce düğüm genişliğine maskelenir
  (işaretli değerin dönüşümü modulo 2^n: tanımlı), kaydırmalar her zaman tip genişliğinin altında
  (SUB'da kaydırma ≥ girdi boyu ise 0: ``OpBehaviorSubpiece``);
* makro argümanı ``__GKG1_TAM`` süzgecinden geçer: kayan nokta tipli argüman (``float`` / ``double`` /
  ``long double``) DERLEME HATASIDIR (işlev parametresine örtük dönüşüm değeri sessizce keserdi);
  işaretçi / dizi / yapı argümanı da derleyicinin kendi hatasıdır (``-Wint-conversion`` …). Yani
  başlık bir dosyayı ancak argümanlar tamsayıysa derlenir kılar;
* ``LZCOUNT``'ın girdi genişliği adda yoktur: C ifadesinin tipinin boyundan (``sizeof``) okunur ve
  yalnız 4 / 8 bayt kabul edilir (başka boy derleme hatası: tamsayı yükseltmesi 1 / 2 baytlık
  düğümü 4 bayt gösterebilir; AArch64'te ``clz`` yalnız 32 / 64 bit).

Yazılmayan (sayılır): eksiz aile adı (``CONCAT``, ``SUB`` …), çözümü birden çok olan ek
(``CONCAT112`` = 1+12 mi 11+2 mi), 16 baytı aşan genişlik ya da hedefte ``__int128`` yoksa 8 baytı
aşan genişlik, bu pakette yazılmayan aileler (``POPCOUNT``; kayan nokta ``NAN`` / ``ABS`` / ``SQRT`` …).

Saf: derleyici çağırmaz, hiçbir şey çalıştırmaz.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any, Iterable, Mapping

BASLIK_SURUMU = "gk-g1/1"
BASLIK_BASI = "/* GK-G1 P-code işleç başlığı (karadul.reconstruction.gerikurma.pcode_baslik) */"

#: Bayt cinsinden en büyük düğüm (``__int128``); hedefte yoksa 8.
EN_BUYUK_BOY = 16
INT128_SIZ_EN_BUYUK_BOY = 8
#: ``__int128`` için gereken adres genişliği (Ghidra ``program_info.address_size``).
INT128_ADRES_GENISLIGI = 64
#: LZCOUNT'ın kabul ettiği girdi boyları (bayt).
LZCOUNT_BOYLARI = (4, 8)

AILE_CONCAT = "CONCAT"
AILE_SUB = "SUB"
AILE_ZEXT = "ZEXT"
AILE_SEXT = "SEXT"
AILE_CARRY = "CARRY"
AILE_SCARRY = "SCARRY"
AILE_SBORROW = "SBORROW"
AILE_LZCOUNT = "LZCOUNT"
#: Bu pakette yazılan aileler (sıra: başlıktaki tanım sırası değil; o ada göre).
YAZILAN_AILELER = (AILE_CONCAT, AILE_SUB, AILE_ZEXT, AILE_SEXT, AILE_CARRY, AILE_SCARRY, AILE_SBORROW,
                   AILE_LZCOUNT)
#: Tanınan ama yazılmayan aileler (bildirim._PCODE_RE ile aynı kökler).
YAZILMAYAN_AILELER = ("POPCOUNT", "NAN", "ABS", "SQRT", "ROUND", "CEIL", "FLOOR", "TRUNC", "FLOAT2FLOAT",
                      "INT2FLOAT")

NEDEN_EK_YOK = "ek_yok"                  # eksiz aile adı (genişlik bilinmiyor)
NEDEN_BELIRSIZ_EK = "belirsiz_ek"        # ekin birden çok geçerli bölünüşü var
NEDEN_GENISLIK = "genislik_desteklenmiyor"   # 16 baytı (ya da int128 yoksa 8 baytı) aşıyor / geçersiz
NEDEN_AILE = "aile_yazilmadi"            # bu pakette yazılmayan aile
NEDEN_DESEN_DISI = "desen_disi"          # işleç adı değil

_AD_RE = re.compile(r"^(CONCAT|SUB|ZEXT|SEXT|CARRY|SCARRY|SBORROW|LZCOUNT|POPCOUNT|NAN|ABS|SQRT|ROUND|CEIL"
                    r"|FLOOR|TRUNC|FLOAT2FLOAT|INT2FLOAT)(\d*)$")
_IKI_BOYLU = (AILE_CONCAT, AILE_SUB, AILE_ZEXT, AILE_SEXT)
_TEK_BOYLU = (AILE_CARRY, AILE_SCARRY, AILE_SBORROW)


@dataclasses.dataclass(frozen=True)
class Islec:
    ad: str
    aile: str
    boy0: int | None = None     # girdi0 boyu (CONCAT: en anlamlı parça)
    boy1: int | None = None     # CONCAT: girdi1 boyu; SUB / ZEXT / SEXT: çıktı boyu

    @property
    def cikti(self) -> int | None:
        if self.aile == AILE_CONCAT:
            return self.boy0 + self.boy1
        if self.aile in (AILE_SUB, AILE_ZEXT, AILE_SEXT):
            return self.boy1
        return None

    @property
    def en_genis(self) -> int:
        return max(b for b in (self.boy0, self.boy1, self.cikti) if b is not None) \
            if self.aile != AILE_LZCOUNT else max(LZCOUNT_BOYLARI)


@dataclasses.dataclass(frozen=True)
class Baslik:
    metin: str                                 # "" = yazılacak işleç yok
    yazilan: tuple[str, ...]
    yazilmayan: tuple[tuple[str, str], ...]    # (ad, neden)


def _bolunusler(ek: str, kosul) -> list[tuple[int, int]]:
    out = []
    for i in range(1, len(ek)):
        a, b = ek[:i], ek[i:]
        if a.startswith("0") or b.startswith("0"):
            continue
        x, y = int(a), int(b)
        if kosul(x, y):
            out.append((x, y))
    return out


def cozumle(ad: str, en_buyuk: int = EN_BUYUK_BOY) -> tuple[Islec | None, str | None]:
    """Adı işleç + genişliklere çözer: (işleç, None) ya da (None, yazılmama nedeni)."""
    m = _AD_RE.match(ad)
    if m is None:
        return None, NEDEN_DESEN_DISI
    aile, ek = m.group(1), m.group(2)
    if aile not in YAZILAN_AILELER:
        return None, NEDEN_AILE
    if aile == AILE_LZCOUNT:
        return (Islec(ad, aile), None) if ek == "" else (None, NEDEN_DESEN_DISI)
    if ek == "":
        return None, NEDEN_EK_YOK
    if aile in _TEK_BOYLU:
        if ek.startswith("0"):
            return None, NEDEN_GENISLIK
        x = int(ek)
        return (Islec(ad, aile, x), None) if 1 <= x <= en_buyuk else (None, NEDEN_GENISLIK)
    if aile == AILE_CONCAT:
        kosul = lambda x, y: x + y <= EN_BUYUK_BOY  # noqa: E731
    elif aile == AILE_SUB:
        kosul = lambda x, y: y < x <= EN_BUYUK_BOY  # noqa: E731
    else:   # ZEXT / SEXT: çıktı girdiden kesin büyük (pcodedescription.html)
        kosul = lambda x, y: x < y <= EN_BUYUK_BOY  # noqa: E731
    adaylar = _bolunusler(ek, kosul)
    if len(adaylar) > 1:
        return None, NEDEN_BELIRSIZ_EK
    if not adaylar:
        return None, NEDEN_GENISLIK
    x, y = adaylar[0]
    isl = Islec(ad, aile, x, y)
    if isl.en_genis > en_buyuk:
        return None, NEDEN_GENISLIK
    return isl, None


def int128_var(program_bilgisi: Mapping[str, Any] | None) -> bool:
    """Hedefte ``__int128`` var mı: Ghidra'nın adres genişliği 64 ise (clang'ın 64 bit hedefleri)."""
    if not isinstance(program_bilgisi, Mapping):
        return False
    a = program_bilgisi.get("address_size")
    return isinstance(a, int) and not isinstance(a, bool) and a == INT128_ADRES_GENISLIGI


# ---------------------------------------------------------------------------
# C metni
# ---------------------------------------------------------------------------
_ISARETSIZ = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long",
              16: "unsigned __int128"}
_ISARETLI = {1: "signed char", 2: "short", 4: "int", 8: "long long", 16: "__int128"}
_TAM_SUZGECI = ("#define __GKG1_TAM(x) _Generic((x), float: (void)0, double: (void)0, "
                "long double: (void)0, default: (x))")
_NITELIK = "static inline __attribute__((always_inline, unused))"


def _kap(n: int) -> int:
    """n baytı taşıyan en küçük C tamsayı boyu."""
    for k in (1, 2, 4, 8, 16):
        if n <= k:
            return k
    raise ValueError(n)


def isaretsiz(n: int) -> str:
    return _ISARETSIZ[_kap(n)]


def isaretli(n: int) -> str:
    return _ISARETLI[_kap(n)]


def genis(n: int) -> str:
    """Hesap tipi: ≤ 8 bayt ``unsigned long long``, üstü ``unsigned __int128``."""
    return _ISARETSIZ[8] if n <= 8 else _ISARETSIZ[16]


def maske(n: int) -> str:
    """n baytlık maske (C sabit ifadesi; tipi ``genis(n)``)."""
    if n == 8:
        return "(~0ULL)"
    if n == 16:
        return "(~(unsigned __int128)0)"
    if n < 8:
        return f"0x{(1 << (8 * n)) - 1:X}ULL"
    return f"((((unsigned __int128)1) << {8 * n}) - 1)"


def _tanim(isl: Islec) -> list[str]:
    a, x, y = isl.ad, isl.boy0, isl.boy1
    f = f"__gkg1_{a}"
    if isl.aile == AILE_CONCAT:
        w = genis(x + y)
        return [f"{_NITELIK} {isaretsiz(x + y)} {f}({genis(x)} a, {genis(y)} b) {{ "
                f"return ({isaretsiz(x + y)})((({w})(a & {maske(x)}) << {8 * y}) | ({w})(b & {maske(y)})); }}",
                f"#define {a}(a, b) {f}(__GKG1_TAM(a), __GKG1_TAM(b))"]
    if isl.aile == AILE_SUB:
        # Çıktı Ghidra'nın tipsiz SUB öntanımıyla işaretli (y baytlık); y bayttan işaretle genişletilir.
        w = genis(y)
        return [f"{_NITELIK} {isaretli(y)} {f}({genis(x)} v, unsigned long long c) {{ "
                f"{w} u = ({w})(c >= {x} ? 0 : ((v & {maske(x)}) >> (8 * c)) & {maske(y)}); "
                f"{w} s = ({w})1 << {8 * y - 1}; return ({isaretli(y)})({isaretli(8 if y <= 8 else 16)})"
                f"((u ^ s) - s); }}",
                f"#define {a}(v, c) {f}(__GKG1_TAM(v), __GKG1_TAM(c))"]
    if isl.aile == AILE_ZEXT:
        return [f"{_NITELIK} {isaretsiz(y)} {f}({genis(x)} v) {{ return ({isaretsiz(y)})(v & {maske(x)}); }}",
                f"#define {a}(v) {f}(__GKG1_TAM(v))"]
    if isl.aile == AILE_SEXT:
        w = genis(y)
        # (m ^ s) - s: işaret biti s'den yukarısı işaretle dolar (hesap tipinin tamamında, modulo);
        # hesap tipinin işaretli eşine dönüşüm ikiye tümleyende değeri korur, sonra çıktı tipine daralır.
        return [f"{_NITELIK} {isaretli(y)} {f}({genis(x)} v) {{ {w} m = ({w})(v & {maske(x)}); "
                f"{w} s = ({w})1 << {8 * x - 1}; return ({isaretli(y)})({isaretli(8 if y <= 8 else 16)})"
                f"((m ^ s) - s); }}",
                f"#define {a}(v) {f}(__GKG1_TAM(v))"]
    if isl.aile in _TEK_BOYLU:
        w, b = genis(x), 8 * x - 1
        govde = {
            AILE_CARRY: "return (_Bool)(((a + b) & m) < a);",
            AILE_SCARRY: (f"{w} r = (a + b) & m; return (_Bool)(((a >> {b}) & 1) == ((b >> {b}) & 1) && "
                          f"((r >> {b}) & 1) != ((a >> {b}) & 1));"),
            AILE_SBORROW: (f"{w} r = (a - b) & m; return (_Bool)(((a >> {b}) & 1) != ((b >> {b}) & 1) && "
                           f"((r >> {b}) & 1) != ((a >> {b}) & 1));"),
        }[isl.aile]
        return [f"{_NITELIK} _Bool {f}({w} a, {w} b) {{ {w} m = {maske(x)}; a &= m; b &= m; {govde} }}",
                f"#define {a}(a, b) {f}(__GKG1_TAM(a), __GKG1_TAM(b))"]
    if isl.aile == AILE_LZCOUNT:
        kosul = " || ".join(f"sizeof(x) == {n}" for n in LZCOUNT_BOYLARI)
        return [f"{_NITELIK} int {f}(unsigned long long v, unsigned long long n) {{ "
                f"v &= (n >= 8 ? (~0ULL) : ((1ULL << (8 * n)) - 1)); "
                f"return v == 0 ? (int)(8 * n) : __builtin_clzll(v) - (int)(64 - 8 * n); }}",
                f"#define {a}(x) ((void)sizeof(char[({kosul}) ? 1 : -1]), {f}(__GKG1_TAM(x), sizeof(x)))"]
    raise ValueError(isl.aile)


def baslik(adlar: Iterable[str], int128: bool = True) -> Baslik:
    """Verilen işleç adları için başlık metni (ada göre sıralı; yinelenen ad bir kez)."""
    en_buyuk = EN_BUYUK_BOY if int128 else INT128_SIZ_EN_BUYUK_BOY
    yazilan: list[Islec] = []
    yazilmayan: list[tuple[str, str]] = []
    for ad in sorted(set(adlar)):
        isl, neden = cozumle(ad, en_buyuk)
        if isl is None:
            yazilmayan.append((ad, neden))
        else:
            yazilan.append(isl)
    if not yazilan:
        return Baslik(metin="", yazilan=(), yazilmayan=tuple(yazilmayan))
    satirlar = [BASLIK_BASI, _TAM_SUZGECI]
    for isl in yazilan:
        satirlar.extend(_tanim(isl))
    return Baslik(metin="\n".join(satirlar) + "\n", yazilan=tuple(i.ad for i in yazilan),
                  yazilmayan=tuple(yazilmayan))


def birim_basligi(yazilmayan: Iterable[tuple[str, str]], neden_pcode: str, int128: bool = True) -> Baslik:
    """Birim önsözünün ``pcode_isleci`` dediği çağrılar için başlık (``bildirim.NEDEN_PCODE``)."""
    return baslik((ad for ad, n in yazilmayan if n == neden_pcode), int128)
