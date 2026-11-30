"""GK-E1 — K2 öykünme motorunun ilk dilimi (A-41, A-46, A-47; tasarım ``GK-E_ON_TASARIM.md`` §9).

İki işlevi Ghidra'nın P-code YORUMLAYICISINDA (``ghidra.pcode.emu.PcodeEmulator``; program
yok, yalnız dil + bayt) aynı girdilerle yürütür ve gözlenebilirleri kanal kanal karşılaştırır.
K2 bu dilimde damga yazmaz (A-47): çıktılar ``fark_var`` (karşı örnek girdiyle; kesin kanal),
``fark_var_arayuz`` (yalnız argüman / dönüş yazmacında fark; arayüz bilinmeden kesin değil),
``fark_yok`` (kanıt satırı; "eşdeğer" demek DEĞİLDİR) ve ``hükümsüz`` (nedeniyle).

A-46'nın beş koşulu:
1. yalnız yorumlama: JVM bayt koduna / yerel koda çeviren öykünücü, QEMU / Unicorn, hata
   ayıklayıcı içe aktarılmaz (durağan test);
2. tek işlev, yalıtılmış: öykünme yalnız işlevin girişinden başlar;
3. çağrı ve sistem çağrısı yürütülmez: ``bl`` / ``blr`` / birim dışına ``b`` / ``br`` olaydır;
   ``svc`` / ``hvc`` / ``smc`` görülünce komut yürütülmeden ``hükümsüz``;
4. bütçe: çalıştırma başına adım ve bellek sayfası, çift başına süre; aşım ``hükümsüz``;
5. bu modül süreç başlatmaz (``subprocess`` yok); JVM'i ürünün yolu başlatır
   (``karadul.ghidra.headless._ensure_pyghidra_started``).

Saf kısımlar (komut sınıflaması, üreteç, hüküm) Ghidra'sız sınanır.
"""
from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from karadul.reconstruction.gerikurma import yerlestir as Y

# ---------------------------------------------------------------- sabitler (ön kayıtta)
N_GIRDI = 64
K2_TOHUM = 20261130
ADIM_BUTCESI = 5_000            # çalıştırma başına yürütülen komut
SAYFA_BUTCESI = 64              # çalıştırma başına dokunulan 4 KB'lik sayfa (kod / sabit dışı)
SURE_BUTCESI_SN = 60.0          # çift başına duvar saati
ORTUSME_ARALIGI = 4             # her 4 girdiden biri (i % 4 == 3) örtüşen işaretçi taşır
# Çağrıyla yenilenmeyen dış veri: yığın koruyucu bekçisi (ABI gereği süreç başında bir kez kurulur,
# program yazmaz). Yenilenirse korumalı her işlev ilk çağrıdan sonra ``__stack_chk_fail``'e gider.
YENILENMEYEN_DIS_ADLAR = ("___stack_chk_guard", "__stack_chk_guard")
DIL_KIMLIGI = "AARCH64:LE:64:v8A"
GHIDRA_DIZINI = Path.home() / "Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC"

FARK_VAR = "fark_var"
FARK_VAR_ARAYUZ = "fark_var_arayuz"
FARK_YOK = "fark_yok"
HUKUMSUZ = "hükümsüz"

MASKE64 = (1 << 64) - 1
MASKE128 = (1 << 128) - 1

# karışım: (sınıf, pay / 100)
KARISIM = (("sifir", 8), ("bir", 8), ("eksi_bir", 6), ("kucuk", 14), ("sinir", 14),
           ("sabit", 14), ("isaretci", 26), ("rastgele", 10))
SINIR_DEGERLERI = (0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000,
                   0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASKE64)
KAYAN_DEGERLER = (0.0, -0.0, 1.0, -1.0, 0.5, 2.0, 3.0, -2.5, 100.0, 1e-300, 1e300,
                  float("inf"), float("-inf"), float("nan"), 5e-324)

ARGUMAN_X = tuple(f"x{i}" for i in range(8))
ARGUMAN_V = tuple(f"d{i}" for i in range(8))
KORUNAN = tuple(f"x{i}" for i in range(19, 30)) + ("sp",) + tuple(f"d{i}" for i in range(8, 16))
BOZULAN_X = tuple(f"x{i}" for i in range(2, 18))          # x18 platform yazmacı: dokunulmaz
BOZULAN_Q = tuple(f"q{i}" for i in (*range(1, 8), *range(16, 32)))

# ---------------------------------------------------------------- komut sınıflaması (tek yer)
# Olay sınıfları (yürütülmez ya da özel işlenir)
OLAY_BL, OLAY_BLR, OLAY_B, OLAY_BR = "bl", "blr", "b", "br"
SISTEM_CAGRISI, TUZAK_BRK, TUZAK_UDF, ISLEMSIZ, GUVENILIR = "sistem_çağrısı", "brk", "udf", "işlemsiz", "güvenilir"


def _fp(ad: str, deger: int, maske: int = 0xFF20FC00) -> list[tuple[int, int, str]]:
    # tek (00) ve çift (01) duyarlık
    return [(maske, deger, ad), (maske, deger | 0x00400000, ad)]


GUVENILIR_KUME: tuple[tuple[int, int, str], ...] = (
    (0x1F000000, 0x10000000, "adr/adrp"),
    (0x1F800000, 0x11000000, "toplama/çıkarma (anlık)"),
    (0x1F800000, 0x12000000, "mantık (anlık)"),
    (0x1F800000, 0x12800000, "geniş taşıma"),
    (0x1F800000, 0x13000000, "bit alanı"),
    (0x1F800000, 0x13800000, "extr"),
    (0x7C000000, 0x14000000, "b/bl"),
    (0x7E000000, 0x34000000, "cbz/cbnz"),
    (0x7E000000, 0x36000000, "tbz/tbnz"),
    (0xFF000010, 0x54000000, "b.koşul"),
    (0xFFFFFC1F, 0xD61F0000, "br"),
    (0xFFFFFC1F, 0xD63F0000, "blr"),
    (0xFFFFFC1F, 0xD65F0000, "ret"),
    (0xFFFFFFFF, 0xD503201F, "nop"),
    (0x3B000000, 0x39000000, "yükleme/saklama (işaretsiz ofset)"),
    (0x3B200C00, 0x38000000, "yükleme/saklama (ölçeksiz)"),
    (0x3B200C00, 0x38000400, "yükleme/saklama (sonra artır)"),
    (0x3B200C00, 0x38000C00, "yükleme/saklama (önce artır)"),
    (0x3B200C00, 0x38200800, "yükleme/saklama (yazmaç ofset)"),
    (0x3B000000, 0x18000000, "değişmez yükleme"),
    (0x3A000000, 0x28000000, "çiftli yükleme/saklama"),
    (0x1F000000, 0x0A000000, "mantık (yazmaç)"),
    (0x1F200000, 0x0B000000, "toplama/çıkarma (kaydırmalı)"),
    (0x1F200000, 0x0B200000, "toplama/çıkarma (genişletmeli)"),
    (0x1FE0FC00, 0x1A000000, "eldeli toplama/çıkarma"),
    (0x3FE00410, 0x3A400000, "koşullu karşılaştırma"),
    (0x3FE00800, 0x1A800000, "koşullu seçim"),
    (0x7F000000, 0x1B000000, "çarpma (3 kaynak)"),
    (0x7FE0F800, 0x1AC00800, "bölme"),
    (0x7FE0F000, 0x1AC02000, "değişken kaydırma"),
    (0x7FFFE000, 0x5AC00000, "bit sırası / sayım (rbit, rev, clz, cls)"),
    *_fp("kayan: taşıma (fmov yazmaç)", 0x1E204000, 0xFF3FFC00),
    *_fp("kayan: çarpma", 0x1E200800),
    *_fp("kayan: bölme", 0x1E201800),
    *_fp("kayan: toplama", 0x1E202800),
    *_fp("kayan: çıkarma", 0x1E203800),
    *_fp("kayan: karşılaştırma", 0x1E202000, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202008, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202010, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202018, 0xFF20FC07),
    *_fp("kayan: koşullu karşılaştırma", 0x1E200400, 0xFF200C00),
    *_fp("kayan: koşullu seçim", 0x1E200C00, 0xFF200C00),
    *_fp("kayan: anlık taşıma", 0x1E201000, 0xFF201FE0),
    (0x7F3FFC00, 0x1E380000, "kayan → tamsayı (fcvtzs)"),
    (0x7F3FFC00, 0x1E390000, "kayan → tamsayı (fcvtzu)"),
    (0x7F3FFC00, 0x1E220000, "tamsayı → kayan (scvtf)"),
    (0x7F3FFC00, 0x1E230000, "tamsayı → kayan (ucvtf)"),
    (0x7F3FFC00, 0x1E260000, "kayan ↔ genel taşıma (fmov)"),
    (0x7F3FFC00, 0x1E270000, "kayan ↔ genel taşıma (fmov)"),
)

# küme içinde olsa da dışarıda sayılanlar (ön getirme)
_ON_GETIRME = ((0xFFC00000, 0xF9800000), (0xFFE00C00, 0xF8800000), (0xFFE00C00, 0xF8A00800),
               (0xFF000000, 0xD8000000))


def disarida_aile(w: int) -> str:
    """Küme dışı komutun ailesi (sayım için)."""
    if any((w & m) == d for m, d in _ON_GETIRME):
        return "ön getirme"
    if (w & 0x1E000000) == 0x0E000000 or (w & 0xBF000000) == 0x0C000000 or (w & 0xBF000000) == 0x0D000000:
        return "SIMD (vektör)"
    if (w & 0x5F000000) == 0x1F000000:
        return "kayan: çarp-topla (fma)"
    if (w & 0x5F200C00) == 0x1E200800:
        op = (w >> 12) & 0xF
        return "kayan: fmax / fmin ailesi" if 4 <= op <= 7 else "kayan: 2 kaynak (diğer)"
    if (w & 0x5F207C00) == 0x1E204000:
        op = (w >> 15) & 0x3F
        if op >= 8:
            return "kayan: yuvarlama (frint)"
        if 4 <= op <= 7:
            return "kayan: kesinlik dönüşümü (fcvt)"
        return "kayan: fabs / fneg / fsqrt"
    if (w & 0x5F200000) == 0x1E200000 or (w & 0x5F200000) == 0x1E000000:
        return "kayan: yuvarlamalı / sabit noktalı dönüşüm ve diğer"
    if (w & 0x3F000000) == 0x08000000 or (w & 0x3B200C00) == 0x38200000 or (w & 0x3B200C00) == 0x19000000:
        return "atomik / özel erişim"
    if (w & 0xFFFFF01F) == 0xD503301F:
        return "bariyer"
    if (w & 0xFFFFF01F) == 0xD503201F:
        return "işaretçi doğrulama / ipucu"
    if (w & 0xFE000000) == 0xD6000000:
        return "işaretçi doğrulamalı dal"
    if (w & 0xFFC00000) == 0xD5000000 or (w & 0xFF000000) == 0xD4000000:
        return "sistem"
    return "diğer"


def komut_sinifi(w: int) -> str:
    """Komut sözcüğünün sınıfı: olay, tuzak, işlemsiz, güvenilir ya da ``dışarıda:<aile>``."""
    if (w & 0xFC000000) == 0x94000000:
        return OLAY_BL
    if (w & 0xFC000000) == 0x14000000:
        return OLAY_B
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return OLAY_BLR
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return OLAY_BR
    if (w & 0xFFE0001C) == 0xD4000000 and w & 3:
        return SISTEM_CAGRISI                       # svc / hvc / smc
    if (w & 0xFFE0001F) == 0xD4200000:
        return TUZAK_BRK
    if (w & 0xFFFF0000) == 0:
        return TUZAK_UDF
    if w in (0xD503233F, 0xD50323BF) or (w & 0xFFFFFF3F) == 0xD503241F:
        return ISLEMSIZ                             # paciasp / autiasp / bti
    if any((w & m) == d for m, d in _ON_GETIRME):
        return "dışarıda:ön getirme"
    for m, d, _ in GUVENILIR_KUME:
        if (w & m) == d:
            return GUVENILIR
    return "dışarıda:" + disarida_aile(w)


# ---------------------------------------------------------------- üreteç (belirlenimci)
def _h(*parca) -> int:
    return int.from_bytes(hashlib.blake2b(repr(parca).encode(), digest_size=8).digest(), "little")


def bolge_isaretcisi(j: int, ofset: int = 0) -> int:
    return Y.BOLGE_TABANI + (j % Y.BOLGE_SAYISI) * Y.BOLGE_BOYU + Y.BOLGE_BOYU // 2 + ofset


def sabitleri_topla(baytlar: bytes) -> tuple[int, ...]:
    """Koddaki anlık sabitler (add / sub / cmp, movz / movn, koşullu karşılaştırma)."""
    s: set[int] = set()
    for i in range(0, len(baytlar) - 3, 4):
        w = int.from_bytes(baytlar[i:i + 4], "little")
        if (w & 0x1F800000) == 0x11000000:
            s.add(((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0))
        elif (w & 0x1F800000) == 0x12800000:
            deger = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            opc = (w >> 29) & 3
            if opc == 0:
                s.add((~deger) & (MASKE64 if w >> 31 else 0xFFFFFFFF))
            elif opc == 2:
                s.add(deger)
        elif (w & 0x3FE00410) == 0x3A400000 and (w >> 11) & 1:
            s.add((w >> 16) & 0x1F)
    return tuple(sorted(s))


def karisim(tohum: int, anahtar: tuple, sabitler: tuple[int, ...]) -> int:
    """Karışımdan 64 bitlik değer (sınıf seçimi ve değer ayrı özetten)."""
    secim = _h(tohum, anahtar, "s") % 100
    v = _h(tohum, anahtar, "v")
    for sinif, pay in KARISIM:
        if secim < pay:
            break
        secim -= pay
    if sinif == "sifir":
        return 0
    if sinif == "bir":
        return 1
    if sinif == "eksi_bir":
        return MASKE64
    if sinif == "kucuk":
        k = 2 + v % 15
        return (-k) & MASKE64 if (v >> 8) & 1 else k
    if sinif == "sinir":
        return SINIR_DEGERLERI[v % len(SINIR_DEGERLERI)]
    if sinif == "sabit" and sabitler:
        return (sabitler[v % len(sabitler)] + (v >> 16) % 3 - 1) & MASKE64
    if sinif == "isaretci" or sinif == "sabit":
        return bolge_isaretcisi(v % Y.BOLGE_SAYISI, ((v >> 8) % 64) * 8)
    return v


def kayan_karisim(tohum: int, anahtar: tuple, sabitler: tuple[int, ...]) -> int:
    """v yazmacı için 128 bitlik değer: çift ya da tek duyarlıklı kayan sayı (üst bitler sıfır)."""
    v = _h(tohum, anahtar, "f")
    secim = v % 4
    if secim == 3 and sabitler:
        x = float(sabitler[(v >> 8) % len(sabitler)])
    else:
        x = KAYAN_DEGERLER[(v >> 8) % len(KAYAN_DEGERLER)]
    if (v >> 40) & 1:
        try:
            return struct.unpack("<I", struct.pack("<f", x))[0]
        except OverflowError:
            return 0x7F800000
    return struct.unpack("<Q", struct.pack("<d", x))[0]


@dataclass(frozen=True)
class Girdi:
    dizin: int
    tohum: int
    yazmaclar: tuple[tuple[str, int], ...]      # (ad, değer): x0–x30, sp, q0–q31
    ortusme: str = ""                           # "x0=x1" / "x1=x0+8" …


def girdiler_uret(sabitler: tuple[int, ...], n: int = N_GIRDI, tohum: int = K2_TOHUM) -> list[Girdi]:
    """Çiftin iki tarafına birebir aynı verilen N girdi (G-6: bir kısmı örtüşen işaretçi taşır)."""
    sonuc = []
    ciftler = ((0, 1), (0, 2), (1, 2), (2, 3))
    for i in range(n):
        t = _h(tohum, "girdi", i)
        x = [karisim(tohum, ("x", i, r), sabitler) for r in range(8)]
        ortusme = ""
        if i % ORTUSME_ARALIGI == ORTUSME_ARALIGI - 1:
            a, b = ciftler[(i // ORTUSME_ARALIGI) % len(ciftler)]
            x[a] = bolge_isaretcisi(0)
            kayma = 0 if (i // ORTUSME_ARALIGI) % 2 == 0 else 8
            x[b] = x[a] + kayma
            ortusme = f"x{b}=x{a}" + (f"+{kayma}" if kayma else "")
        yaz = [(f"x{r}", x[r]) for r in range(8)]
        yaz += [(f"x{r}", _h(tohum, "r", i, r)) for r in range(8, 30)]
        yaz += [("x30", Y.DONUS_ADRESI), ("sp", Y.YIGIN_UST)]
        yaz += [(f"q{r}", kayan_karisim(tohum, ("v", i, r), sabitler)) for r in range(8)]
        yaz += [(f"q{r}", (_h(tohum, "q", i, r) << 64 | _h(tohum, "q2", i, r)) & MASKE128) for r in range(8, 32)]
        sonuc.append(Girdi(i, t, tuple(yaz), ortusme))
    return sonuc


def bellek_sozcugu(tohum: int, devir: int, adres: int, sabitler: tuple[int, ...]) -> int:
    """Tembel belleğin 8 baytlık hizalı sözcüğü: (girdi tohumu, çağrı devri, adres)'ten."""
    return karisim(tohum, ("bellek", devir, adres & ~7), sabitler)


def cagri_etkisi(tohum: int, sira: int, sabitler: tuple[int, ...]) -> list[tuple[str, int]]:
    """Çağrı olayından sonra yazmaçlar: dönüş x0 / x1 / v0 ve bozulan çağrıda korunmayanlar."""
    yaz = [("x0", karisim(tohum, ("dönüş", sira, "x0"), sabitler)),
           ("x1", karisim(tohum, ("dönüş", sira, "x1"), sabitler)),
           ("q0", kayan_karisim(tohum, ("dönüş", sira, "v0"), sabitler))]
    yaz += [(r, _h(tohum, "boz", sira, r)) for r in BOZULAN_X if r not in ("x0", "x1")]
    yaz += [(r, (_h(tohum, "boz", sira, r) << 64 | _h(tohum, "boz2", sira, r)) & MASKE128) for r in BOZULAN_Q]
    return yaz


# ---------------------------------------------------------------- gözlem
@dataclass(frozen=True)
class Olay:
    tur: str                                    # çağrı | kuyruk | tuzak | dönüş
    hedef: str = ""                             # çağrı hedefinin kimliği ya da tuzak türü
    argumanlar: tuple[tuple[str, int], ...] = ()
    yazmalar: tuple[tuple[int, int], ...] = ()  # çerçeve dışı yazmalar (adres, bayt); önceki olaydan beri


@dataclass
class Gozlem:
    olaylar: list[Olay] = field(default_factory=list)
    son: str = ""                               # dönüş | tuzak | hükümsüz
    neden: str = ""
    donus: tuple[tuple[str, int], ...] = ()     # x0, x0_32, x1, x1_32, v0, v0_64, v0_32
    korunan: tuple[tuple[str, int], ...] = ()
    adim: int = 0
    disarida: tuple[str, ...] = ()              # küme dışı komut aileleri (hükümsüz nedeni)


def donus_kayitlari(x0: int, x1: int, q0: int) -> tuple[tuple[str, int], ...]:
    return (("x0", x0), ("x0_32", x0 & 0xFFFFFFFF), ("x1", x1), ("x1_32", x1 & 0xFFFFFFFF),
            ("v0", q0), ("v0_64", q0 & MASKE64), ("v0_32", q0 & 0xFFFFFFFF))


# ---------------------------------------------------------------- hüküm (saf)
@dataclass(frozen=True)
class Fark:
    kanal: str                                  # a | b | c | d | e
    olay: int                                   # farkın ilk görüldüğü olay dizini (dönüş = olay sayısı)
    ayrinti: str = ""


def gozlem_karsilastir(a: Gozlem, b: Gozlem) -> list[Fark]:
    """Aynı girdideki iki gözlemin kanal kanal farkları (ilk kesin fark ve bütün arayüz farkları)."""
    farklar: list[Fark] = []
    for i, (oa, ob) in enumerate(zip(a.olaylar, b.olaylar)):
        if (oa.tur, oa.hedef) != (ob.tur, ob.hedef):
            return farklar + [Fark("a", i, f"{oa.tur}:{oa.hedef} ↔ {ob.tur}:{ob.hedef}")]
        if oa.yazmalar != ob.yazmalar:
            return farklar + [Fark("c", i, f"{len(oa.yazmalar)} ↔ {len(ob.yazmalar)} bayt")]
        ya, yb = dict(oa.argumanlar), dict(ob.argumanlar)
        fark = [r for r in ya if ya[r] != yb.get(r)]
        if fark:
            farklar.append(Fark("b", i, f"{oa.hedef}:" + ",".join(fark)))
    if len(a.olaylar) != len(b.olaylar) or a.son != b.son:
        i = min(len(a.olaylar), len(b.olaylar))
        uzun = a.olaylar if len(a.olaylar) > len(b.olaylar) else b.olaylar
        fazla = f"; fazla: {uzun[i].tur}:{uzun[i].hedef}" if i < len(uzun) else ""
        return farklar + [Fark("a", i, f"olay sayısı {len(a.olaylar)} ↔ {len(b.olaylar)}; son {a.son} ↔ {b.son}"
                                       + fazla)]
    n = len(a.olaylar)
    if a.son == "dönüş":
        ka, kb = dict(a.korunan), dict(b.korunan)
        fark = [r for r in ka if ka[r] != kb.get(r)]
        if fark:
            return farklar + [Fark("e", n, ",".join(fark))]
        da, db = dict(a.donus), dict(b.donus)
        fark = [r for r in da if da[r] != db.get(r)]
        if fark:
            farklar.append(Fark("d", n, ",".join(fark)))
    return farklar


KESIN_KANALLAR = frozenset("ace")


@dataclass
class CiftHukmu:
    hukum: str
    neden: str = ""
    kanal: str = ""
    girdi: int | None = None                    # karşı örnek girdinin dizini
    olay: int | None = None
    ayrinti: str = ""
    arayuz: list = field(default_factory=list)  # [(girdi, kanal, ayrıntı)] — fark_var_arayuz kayıtları
    girdi_sayisi: int = 0
    adim: int = 0
    sure_sn: float = 0.0
    disarida: tuple[str, ...] = ()

    def sozluk(self) -> dict:
        return {"hukum": self.hukum, "neden": self.neden, "kanal": self.kanal, "girdi": self.girdi,
                "olay": self.olay, "ayrinti": self.ayrinti, "arayuz": self.arayuz[:8],
                "arayuz_sayisi": len(self.arayuz), "girdi_sayisi": self.girdi_sayisi, "adim": self.adim,
                "sure_sn": round(self.sure_sn, 3), "disarida": list(self.disarida)}


class HukumBirikimi:
    """Girdiler sırayla eklenir; ilk hükümsüz ya da ilk kesin fark hükmü verir (belirlenimci)."""

    def __init__(self) -> None:
        self.arayuz: list = []
        self.girdi = 0
        self.adim = 0
        self.bitti: CiftHukmu | None = None

    def ekle(self, dizin: int, a: Gozlem, b: Gozlem | None) -> CiftHukmu | None:
        self.adim += a.adim + (b.adim if b else 0)
        for g in (a, b):
            if g is not None and g.son == HUKUMSUZ:
                self.bitti = CiftHukmu(HUKUMSUZ, g.neden, girdi=dizin, disarida=g.disarida)
                return self.bitti
        self.girdi += 1
        for f in gozlem_karsilastir(a, b):
            if f.kanal in KESIN_KANALLAR:
                self.bitti = CiftHukmu(FARK_VAR, f"kanal {f.kanal}", f.kanal, dizin, f.olay, f.ayrinti)
                return self.bitti
            self.arayuz.append((dizin, f.kanal, f.ayrinti))
        return None

    def sonuc(self) -> CiftHukmu:
        h = self.bitti
        if h is None:
            if self.arayuz:
                d, k, ayr = self.arayuz[0]
                h = CiftHukmu(FARK_VAR_ARAYUZ, f"kanal {k}", k, d, None, ayr)
            else:
                h = CiftHukmu(FARK_YOK, f"{self.girdi} girdi, fark bulunamadı")
        h.arayuz = self.arayuz
        h.girdi_sayisi = self.girdi
        h.adim = self.adim
        return h


# ---------------------------------------------------------------- bellek sınıfları
KOD, SABIT, CERCEVE, TEMBEL, BOS, ESLENMEMIS = "kod", "sabit", "çerçeve", "tembel", "boş_sayfa", "eşlenmemiş"


def bellek_sinifi(adres: int, yer: Y.Yerlesim, sabitler: list[tuple[int, int]]) -> str:
    if adres < Y.BOS_SAYFA_SINIRI:
        return BOS
    if yer.taban <= adres < yer.son:
        return KOD
    if Y.SABIT_TABANI <= adres < Y.GOT_SINIRI:
        for bas, son in sabitler:
            if bas <= adres < son:
                return SABIT
        return ESLENMEMIS
    if Y.YIGIN_ALT <= adres < Y.YIGIN_UST:
        return CERCEVE
    if (Y.DIS_TABANI <= adres < Y.DIS_SINIRI or Y.YEREL_VERI_TABANI <= adres < Y.YEREL_VERI_SINIRI
            or Y.BOLGE_TABANI <= adres < Y.BOLGE_SINIRI or Y.YIGIN_UST <= adres < Y.GELEN_ARGUMAN_SINIRI):
        return TEMBEL
    return ESLENMEMIS


# ---------------------------------------------------------------- Ghidra (PyGhidra) tarafı
class OykunucuYok(RuntimeError):
    """PyGhidra / Ghidra yok: öykünme yapılamaz (uydurma sonuç verilmez)."""


class _Durdur(Exception):
    pass


def oykunucu_var() -> bool:
    try:
        import pyghidra  # noqa: F401
    except Exception:
        return False
    return GHIDRA_DIZINI.is_dir()


_DIL = None
_GERI_SINIFI = None


def _baslat():
    """JVM'i ürünün yoluyla başlatır (``_ensure_pyghidra_started``); dili ve geri çağrı sınıfını kurar."""
    global _DIL, _GERI_SINIFI
    if _DIL is not None:
        return _DIL
    if not oykunucu_var():
        raise OykunucuYok("PyGhidra ya da Ghidra yok")
    from karadul.ghidra.headless import _ensure_pyghidra_started
    _ensure_pyghidra_started(GHIDRA_DIZINI, heap_mb=2048)
    import jpype
    from jpype import JImplements, JOverride
    from ghidra.program.util import DefaultLanguageService
    from ghidra.program.model.lang import LanguageID

    @JImplements("ghidra.pcode.emu.PcodeEmulationCallbacks", deferred=False)
    class Geri:
        """Bütün yöntemler açıkça yazılı (JPype vekili arayüzün default yöntemini çağıramıyor)."""

        def __init__(self) -> None:
            self.kosu = None

        @JOverride
        def emulatorCreated(self, *a): pass
        @JOverride
        def sharedStateCreated(self, *a): pass
        @JOverride
        def threadCreated(self, *a): pass
        @JOverride
        def getInject(self, *a): return None
        @JOverride
        def beforeExecuteInject(self, *a): pass
        @JOverride
        def afterExecuteInject(self, *a): pass
        @JOverride
        def beforeDecodeInstruction(self, *a): pass
        @JOverride
        def beforeExecuteInstruction(self, *a): pass
        @JOverride
        def afterExecuteInstruction(self, *a): pass
        @JOverride
        def beforeStepOp(self, *a): pass
        @JOverride
        def afterStepOp(self, *a): pass

        @JOverride
        def beforeLoad(self, thread, op, space, offset, size):
            self.kosu.yukleme(int(thread.getArithmetic().toLong(offset, _AMAC_YUKLE)), int(size))

        @JOverride
        def afterLoad(self, *a): pass

        @JOverride
        def beforeStore(self, thread, op, space, offset, size, value):
            self.kosu.saklama(int(thread.getArithmetic().toLong(offset, _AMAC_SAKLA)), int(size),
                              bytes(int(x) & 0xFF for x in value))

        @JOverride
        def afterStore(self, *a): pass
        @JOverride
        def afterBranch(self, *a): pass
        @JOverride
        def handleMissingUserop(self, *a): return False
        @JOverride
        def dataWritten(self, *a): pass
        @JOverride
        def delegateDataWritten(self, *a): pass

        @JOverride
        def readUninitialized(self, *a):
            return 0 if len(a) == 6 else a[2]

        @JOverride
        def delegateReadUninitialized(self, *a):
            return 0 if len(a) == 6 else a[2]

        @JOverride
        def wrapFor(self, thread):
            return jpype.JClass("ghidra.pcode.emu.PcodeEmulationCallbacks$Wrapper")(thread, self)

    from ghidra.pcode.exec import PcodeArithmetic
    global _AMAC_YUKLE, _AMAC_SAKLA, _NEDEN_BAK
    _AMAC_YUKLE = PcodeArithmetic.Purpose.LOAD
    _AMAC_SAKLA = PcodeArithmetic.Purpose.STORE
    _NEDEN_BAK = PcodeArithmetic.Purpose.INSPECT.reason()
    _GERI_SINIFI = Geri
    _DIL = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(DIL_KIMLIGI))
    return _DIL


_AMAC_YUKLE = _AMAC_SAKLA = _NEDEN_BAK = None


class _Kosu:
    """Tek çalıştırma (bir taraf, bir girdi): bellek modeli, olaylar, bütçe."""

    def __init__(self, oyk: "Oykunucu", yer: Y.Yerlesim, cozucu, girdi: Girdi, sabitler: tuple[int, ...]):
        self.o = oyk
        self.yer = yer
        self.cozucu = cozucu
        self.girdi = girdi
        self.sabitler = sabitler
        self.sabit_araliklari = [(a, a + len(b)) for a, b in cozucu.sabit_bolgeler()]
        self.yenilenmeyen = [(a, a + Y.DIS_ADIMI) for a in (cozucu.ad_adresi(ad) for ad in YENILENMEYEN_DIS_ADLAR)
                             if a is not None]
        self.devir = 0
        self.cerceve: dict[int, int] = {}       # birimin çerçeveye yazdığı baytlar
        self.dis_yazilan: dict[int, int] = {}        # bu devirde birimin çerçeve dışına yazdığı baytlar
        self.kesit: dict[int, int] = {}         # önceki olaydan beri çerçeve dışı yazmalar
        self.sayfalar: set[int] = set()
        self.tuzak = ""
        self.asim = ""

    def _sinif(self, adres: int, boyut: int) -> str:
        s1 = bellek_sinifi(adres, self.yer, self.sabit_araliklari)
        s2 = bellek_sinifi(adres + boyut - 1, self.yer, self.sabit_araliklari)
        if s1 != s2:
            return BOS if BOS in (s1, s2) else ESLENMEMIS
        return s1

    def _sayfa(self, adres: int) -> None:
        self.sayfalar.add(adres >> 12)
        if len(self.sayfalar) > SAYFA_BUTCESI:
            self.asim = "bütçe: bellek sayfası"
            raise _Durdur(self.asim)

    def yukleme(self, adres: int, boyut: int) -> None:
        s = self._sinif(adres, boyut)
        if s in (BOS, ESLENMEMIS):
            self.tuzak = f"{s}:okuma"
            raise _Durdur(self.tuzak)
        if s in (KOD, SABIT):
            return
        self._sayfa(adres)
        kaynak = self.cerceve if s == CERCEVE else self.dis_yazilan
        if all(adres + k in kaynak for k in range(boyut)):
            return
        b = bytearray(boyut)
        for k in range(boyut):
            a = adres + k
            if a in kaynak:
                b[k] = kaynak[a]
            elif s == TEMBEL:
                devir = 0 if any(x <= a < y for x, y in self.yenilenmeyen) else self.devir
                b[k] = (bellek_sozcugu(self.girdi.tohum, devir, a, self.sabitler) >> (8 * (a & 7))) & 0xFF
        self.o._bellek_yaz(adres, bytes(b))

    def saklama(self, adres: int, boyut: int, deger: bytes) -> None:
        s = self._sinif(adres, boyut)
        if s in (BOS, ESLENMEMIS):
            self.tuzak = f"{s}:yazma"
            raise _Durdur(self.tuzak)
        if s in (KOD, SABIT):
            self.tuzak = "salt_okunur:yazma"
            raise _Durdur(self.tuzak)
        self._sayfa(adres)
        for k in range(boyut):
            if s == CERCEVE:
                self.cerceve[adres + k] = deger[k]
            else:
                self.dis_yazilan[adres + k] = deger[k]
                self.kesit[adres + k] = deger[k]

    def kesit_al(self) -> tuple[tuple[int, int], ...]:
        k = tuple(sorted(self.kesit.items()))
        self.kesit = {}
        return k

    def cagri_sonrasi(self) -> None:
        self.devir += 1
        self.dis_yazilan = {}                        # çerçeve dışı bellek "bilinmiyor"


class Oykunucu:
    """PcodeEmulator üstünde tek işlev çalıştırıcısı (her çalıştırmada taze makine)."""

    def __init__(self) -> None:
        self.dil = _baslat()
        import jpype
        self._jpype = jpype
        self._jbayt = jpype.JArray(jpype.JByte)
        self._uzay = self.dil.getDefaultSpace()
        self._yazmac = {}
        self.geri = _GERI_SINIFI()
        from ghidra.pcode.emu import PcodeEmulator
        self._Emu = PcodeEmulator
        self.emu = None
        self.th = None

    def _r(self, ad: str):
        r = self._yazmac.get(ad)
        if r is None:
            r = self._yazmac[ad] = self.dil.getRegister(ad)
        return r

    def _bellek_yaz(self, adres: int, b: bytes) -> None:
        self.emu.getSharedState().setVar(self._uzay.getAddress(adres), len(b), True, self._jbayt(b))

    def yaz(self, ad: str, deger: int) -> None:
        r = self._r(ad)
        n = r.getNumBytes()
        self.th.getState().setVar(r, self._jbayt((deger & ((1 << (8 * n)) - 1)).to_bytes(n, "little")))

    def oku(self, ad: str) -> int:
        v = self.th.getState().getVar(self._r(ad), _NEDEN_BAK)
        return int.from_bytes(bytes(int(x) & 0xFF for x in v), "little")

    def _kimlik(self, adres: int, yer: Y.Yerlesim, cozucu) -> str:
        if yer.taban <= adres < yer.son:
            return f"öz+{adres - yer.taban:#x}"
        ad = cozucu.ad_bul(adres)
        return ad if ad is not None else f"değer:{adres:#x}"

    def calistir(self, yer: Y.Yerlesim, cozucu, girdi: Girdi, sabitler: tuple[int, ...],
                 bitis: float | None = None) -> Gozlem:
        """Bir tarafı bir girdiyle çalıştırır. Çağrı ve sistem çağrısı hiçbir zaman yürütülmez."""
        g = Gozlem()
        kosu = _Kosu(self, yer, cozucu, girdi, sabitler)
        self.geri.kosu = kosu
        self.emu = self._Emu(self.dil, self.geri)
        self._bellek_yaz(yer.taban, yer.baytlar)
        for adres, icerik in cozucu.sabit_bolgeler():
            if icerik:
                self._bellek_yaz(adres, icerik)
        self.th = self.emu.newThread()
        for ad, deger in girdi.yazmaclar:
            self.yaz(ad, deger)
        self.th.overrideCounter(self._uzay.getAddress(yer.taban))
        self.th.overrideContextWithDefault()
        cagri = 0
        siniflar: dict[int, str] = {}

        def bitir(son: str, neden: str = "") -> Gozlem:
            g.son, g.neden = son, neden
            return g

        def olay_ekle(tur: str, hedef: str) -> None:
            arg = tuple((r, self.oku(r)) for r in ARGUMAN_X) + tuple((r, self.oku(r)) for r in ARGUMAN_V)
            g.olaylar.append(Olay(tur, hedef, arg, kosu.kesit_al()))

        def cagri_uygula() -> None:
            nonlocal cagri
            for ad, deger in cagri_etkisi(girdi.tohum, cagri, sabitler):
                self.yaz(ad, deger)
            q = [(f"q{i}", self.oku(f"q{i}")) for i in range(8, 16)]
            for ad, deger in q:                 # v8–v15'in yalnız alt 64 biti korunur
                self.yaz(ad, (deger & MASKE64) | (_h(girdi.tohum, "boz_ust", cagri, ad) << 64))
            cagri += 1
            kosu.cagri_sonrasi()

        def donus_kaydet() -> None:
            g.donus = donus_kayitlari(self.oku("x0"), self.oku("x1"), self.oku("q0"))
            g.korunan = tuple((r, self.oku(r)) for r in KORUNAN)
            g.olaylar.append(Olay("dönüş", "", (), kosu.kesit_al()))

        try:
            while True:
                pc = int(self.th.getCounter().getOffset())
                if pc == Y.DONUS_ADRESI:
                    donus_kaydet()
                    return bitir("dönüş")
                if g.adim >= ADIM_BUTCESI:
                    return bitir(HUKUMSUZ, "bütçe: adım")
                if bitis is not None and g.adim % 256 == 0 and time.monotonic() > bitis:
                    return bitir(HUKUMSUZ, "bütçe: süre")
                if not yer.taban <= pc < yer.son:
                    return bitir(HUKUMSUZ, "birim dışına sapma")
                w = int.from_bytes(yer.baytlar[pc - yer.taban:pc - yer.taban + 4], "little")
                s = siniflar.get(pc)
                if s is None:
                    s = siniflar[pc] = komut_sinifi(w)
                g.adim += 1
                if s == SISTEM_CAGRISI:
                    return bitir(HUKUMSUZ, "sistem çağrısı (yürütülmedi)")
                if s in (TUZAK_BRK, TUZAK_UDF):
                    g.olaylar.append(Olay("tuzak", s, (), kosu.kesit_al()))
                    return bitir("tuzak", s)
                if s.startswith("dışarıda:"):
                    g.disarida = (s[9:],)
                    return bitir(HUKUMSUZ, "küme dışı komut: " + s[9:])
                if s == ISLEMSIZ:
                    self.th.overrideCounter(self._uzay.getAddress(pc + 4))
                    continue
                if s in (OLAY_BL, OLAY_BLR):
                    if s == OLAY_BLR and (w >> 5) & 31 == 31:
                        return bitir(HUKUMSUZ, "dolaylı çağrı xzr üstünden")
                    hedef = Y.dal26_hedef(w, pc) if s == OLAY_BL else self.oku(f"x{(w >> 5) & 31}")
                    olay_ekle("çağrı", self._kimlik(hedef, yer, cozucu))
                    cagri_uygula()
                    if pc + 4 >= yer.son:
                        # dönüş adresi birimin dışında: derleyici çağrılanı dönmez saydı (abort,
                        # __stack_chk_fail …); iz çağrıda biter
                        g.olaylar.append(Olay("dönmez", "", (), kosu.kesit_al()))
                        return bitir("dönmez")
                    self.yaz("x30", pc + 4)
                    self.th.overrideCounter(self._uzay.getAddress(pc + 4))
                    continue
                if s in (OLAY_B, OLAY_BR):
                    if s == OLAY_BR and (w >> 5) & 31 == 31:
                        return bitir(HUKUMSUZ, "dolaylı dal xzr üstünden")
                    hedef = Y.dal26_hedef(w, pc) if s == OLAY_B else self.oku(f"x{(w >> 5) & 31}")
                    if not yer.taban <= hedef < yer.son:
                        olay_ekle("kuyruk", self._kimlik(hedef, yer, cozucu))
                        cagri_uygula()
                        donus_kaydet()
                        return bitir("dönüş")
                try:
                    self.th.stepInstruction()
                except Exception as e:     # noqa: BLE001 — Java istisnası
                    try:
                        self.th.dropInstruction()
                    except Exception:      # noqa: BLE001
                        pass
                    if kosu.asim:
                        return bitir(HUKUMSUZ, kosu.asim)
                    if kosu.tuzak:
                        g.olaylar.append(Olay("tuzak", kosu.tuzak.split(":")[0], (), kosu.kesit_al()))
                        return bitir("tuzak", kosu.tuzak)
                    return bitir(HUKUMSUZ, "öykünücü hatası: " + type(e).__name__)
        finally:
            self.geri.kosu = None
            self.th = None
            self.emu = None


def cift_hukmu(oyk: Oykunucu, ya: Y.Yerlesim, yb: Y.Yerlesim, cozucu, n: int = N_GIRDI,
               tohum: int = K2_TOHUM) -> CiftHukmu:
    """İki tarafı aynı N girdiyle sırayla yürütür; ilk kesin fark ya da ilk hükümsüz hükmü verir."""
    t0 = time.monotonic()
    for y in (ya, yb):
        if y.hukumsuz:
            return CiftHukmu(HUKUMSUZ, "yerleştirme: " + y.hukumsuz)
    sabitler = tuple(sorted(set(sabitleri_topla(ya.baytlar)) | set(sabitleri_topla(yb.baytlar))))
    bitis = t0 + SURE_BUTCESI_SN
    b = HukumBirikimi()
    for girdi in girdiler_uret(sabitler, n, tohum):
        ga = oyk.calistir(ya, cozucu, girdi, sabitler, bitis)
        gb = None if ga.son == HUKUMSUZ else oyk.calistir(yb, cozucu, girdi, sabitler, bitis)
        if b.ekle(girdi.dizin, ga, gb) is not None:
            break
    h = b.sonuc()
    h.sure_sn = time.monotonic() - t0
    return h


def nesne_cifti(oyk: Oykunucu, nesne_a, ad_a: str, nesne_b, ad_b: str, n: int = N_GIRDI,
                tohum: int = K2_TOHUM) -> CiftHukmu:
    """Nesne ↔ nesne kipi: iki işlevi ortak çözücüyle aynı adrese yerleştirip karşılaştırır."""
    cozucu = Y.NesneCozucu()
    ya = Y.yerlestir(nesne_a, ad_a, Y.KOD_TABANI, cozucu)
    yb = Y.yerlestir(nesne_b, ad_b, Y.KOD_TABANI, cozucu)
    return cift_hukmu(oyk, ya, yb, cozucu, n, tohum)
