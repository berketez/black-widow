"""K-E — Ghidra'nın kısmi erişim yazımı (``x._O_S_``) → geçerli C (saf modül; dönüşüm katmanı).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/KE.md``. Ön kayıt ve anlamın kaynak künyesi:
``docs/arge/2026-11-19_mythos/gerikurma/K-E_on_kayit.md``.

Anlam (Ghidra 12.1.2 kaynağından; satır künyesi ön kayıtta):

* ``PrintLanguage::unnamedField(off, size)`` (``printlanguage.cc`` 723–728) adı ``_<off>_<size>_``
  biçiminde yazar (ondalık). Tek çağıranı ``PrintC::pushPartialSymbol`` (``printc.cc`` 2009–2135):
  bir sembolün türünde yapı / dizi / birlik alanı bulunamayınca "yapay alan" ekler; ``off`` o düzeydeki
  türün içindeki BAYT ofseti, ``size`` çıkarılan değerin bayt boyudur (``sz == 0`` ise tür boyu − off).
* Ofset bellek düzenindedir: SUBPIECE için ``TypeOpSubpiece::computeByteOffsetForComposite``
  (``typeop.cc`` 2197–2209) küçük sonlu alanda en anlamsız bayt ofsetini aynen, büyük sonlu alanda
  ``boy − çıktı − lsb`` alır. Yani ``x._O_S_`` = x'in deposunun [O, O+S) baytları.
* Yapay alan zincirin SONUNDADIR (``ct = 0`` döngüyü bitirir) ve taban her zaman bir sembol adıdır
  (ardından ``.alan`` / ``[i]``): ``pushSymbol(sym, …)``. Taban C'de adreslenebilir bir nesnedir.

Çeviri (aday A, bellek görünümü; seçimin gerekçesi ön kayıtta): ``(*({ _Static_assert(sizeof(B) >=
O + S, …); typedef T __attribute__((__may_alias__, __aligned__(1))) karadul_kismi_t;
(karadul_kismi_t *)((unsigned char *)&(B) + O); }))`` — sol değer olarak da geçerli, takma ad kuralı
(``may_alias``) ve hizalama (``aligned(1)``) tanımlı; taban C'de ofset + boydan kısaysa derleme hatası
(sessizce sınır dışı erişim üretilmez). ``T`` S baytlık İŞARETLİ tamsayı: Ghidra tipi bilinmeyen parçayı
``int`` sayar (``TypeOpSubpiece::getOutputToken``, ``typeop.cc`` 2158–2160: "If output is unknown, treat as
cast to int") ve dönüşüm basma kararlarını bu tipe göre verir (ke-1 işaretsizdi; K2 mac/tmux
``FUN_10002a218``'de ``param_9._4_4_``'ün işaretli bölmesini ``sdiv``-benzeri ``asr`` ile gösterdi:
``K-E.md``). Satır sayısı değişmez (yeni satır yazılmaz).

Saf: dosya okumaz, süreç başlatmaz; yorum / dizgi maskesini çağıran verir. Belirlenimci.
"""
from __future__ import annotations

import collections
import dataclasses
import re
from typing import Iterable

KISMI_SURUMU = "ke-2"     # ke-2: parça tipi işaretli (ke-1: işaretsiz)

#: S (bayt) → C tipi (işaretli; Ghidra'nın tipsiz parça öntanımı TYPE_INT). 16 bayt yalnız hedefte ``__int128`` varsa.
_TIPLER = {1: "signed char", 2: "short", 4: "int", 8: "long long"}
TIP_16 = "__int128"
TIP_ADI = "karadul_kismi_t"
ASSERT_ILETISI = '"karadul-kismi: taban ofset + boydan kisa"'

#: Kayıtta kural adı (``donusum.DonusumKaydi.kural``) ve sınıflar.
KISMI_KURAL = "KE_kismi_bellek_gorunumu"
YER_SOL = "sol_deger"          # atama / bileşik atama / ++ / -- hedefi
YER_SAG = "sag_deger"
YER_ADRES = "adres"            # `&x._O_S_`

CEVRILDI = "cevrildi"
RET_BOY = "boy_c_tipi_yok"                 # S ∉ {1,2,4,8} (16: int128 yoksa)
RET_TABAN_IFADE = "taban_ifade"            # taban bir sembol zinciri değil (ör. `)` ile biter)
RET_IC_ICE = "ic_ice"                      # tabanında başka bir kısmi erişim var
RET_SIFIR_BOY = "sifir_boy"

#: `._O_S_` (ondalık; ardından ad karakteri gelmez). Grup 1 = O, grup 2 = S. Ghidra satırı `.`'dan
#: sonra kırabilir (`x.\n      _4_2_`; zstd'nin SIMD işlevlerinde): `.` ile ad arasında boşluk / satır sonu olabilir.
_SITE_RE = re.compile(r"\.\s*_(\d+)_(\d+)_(?![A-Za-z0-9_])")
_BOSLUK = " \t\r\n"
_AD_KAR = re.compile(r"[A-Za-z0-9_]")
_BILESIK = ("<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=")


@dataclasses.dataclass(frozen=True)
class Site:
    """Bir kısmi erişim geçişi (konumlar metin içi, bitiş hariç)."""

    bas: int            # tabanın ilk karakteri (taban bulunamadıysa `.`'nın yeri)
    nokta: int          # `._O_S_`'deki `.`
    son: int            # `_O_S_`'nin bitişi
    satir: int          # 1 tabanlı
    ofset: int
    boy: int
    taban: str          # taban metni ("" taban bulunamadıysa)
    yer: str            # YER_*
    durum: str          # CEVRILDI | RET_*

    @property
    def cevrilir(self) -> bool:
        return self.durum == CEVRILDI


def c_tipi(boy: int, int128: bool) -> str | None:
    if boy == 16:
        return TIP_16 if int128 else None
    return _TIPLER.get(boy)


def _koseli_ac(maske: str, kapa: int) -> int:
    """``maske[kapa] == ']'`` için eşleşen ``[``'nin yeri; yoksa -1."""
    derinlik = 0
    t = kapa
    while t >= 0:
        c = maske[t]
        if c == "]":
            derinlik += 1
        elif c == "[":
            derinlik -= 1
            if derinlik == 0:
                return t
        elif c in ";{}":
            return -1
        t -= 1
    return -1


def _bosluk_atla(maske: str, k: int) -> int:
    """``k``'den (hariç) geriye boşlukları atlar."""
    while k > 0 and maske[k - 1] in _BOSLUK:
        k -= 1
    return k


def taban_basi(maske: str, nokta: int) -> int:
    """``maske[nokta] == '.'`` için tabanın (sembol zinciri: ad, ``.ad``, ``->ad``, ``[…]``; öğeler arasında
    boşluk / satır sonu olabilir) ilk karakteri; yoksa -1."""
    k = _bosluk_atla(maske, nokta)
    while True:
        while k > 0 and maske[k - 1] == "]":
            t = _koseli_ac(maske, k - 1)
            if t < 0:
                return -1
            k = _bosluk_atla(maske, t)
        t = k
        while t > 0 and _AD_KAR.match(maske[t - 1]):
            t -= 1
        if t == k or maske[t].isdigit():
            return -1
        k = t
        j = _bosluk_atla(maske, k)
        if j > 0 and maske[j - 1] == ".":
            k = _bosluk_atla(maske, j - 1)
            continue
        if j > 1 and maske[j - 2:j] == "->":
            k = _bosluk_atla(maske, j - 2)
            continue
        return k


def _sonraki(maske: str, i: int) -> int:
    n = len(maske)
    while i < n and maske[i] in " \t\r\n":
        i += 1
    return i


def _onceki(maske: str, i: int) -> int:
    """``i``'den önceki ilk boşluk dışı karakterin yeri (yoksa -1)."""
    i -= 1
    while i >= 0 and maske[i] in " \t\r\n":
        i -= 1
    return i


def yer_turu(maske: str, bas: int, son: int) -> str:
    j = _sonraki(maske, son)
    kuyruk = maske[j:j + 3]
    if kuyruk.startswith(("++", "--")) or any(kuyruk.startswith(b) for b in _BILESIK):
        return YER_SOL
    if kuyruk.startswith("=") and not kuyruk.startswith("=="):
        return YER_SOL
    i = _onceki(maske, bas)
    if i >= 1 and maske[i - 1:i + 1] in ("++", "--"):
        return YER_SOL
    if i >= 0 and maske[i] == "&" and not (i >= 1 and maske[i - 1] == "&"):
        # tekli `&` (ikili `&` önünde ifade biter: ad / `)` / `]`)
        p = _onceki(maske, i)
        if p < 0 or not (_AD_KAR.match(maske[p]) or maske[p] in ")]"):
            return YER_ADRES
    return YER_SAG


def bul(metin: str, maske: str, int128: bool) -> list[Site]:
    """Metindeki bütün ``._O_S_`` geçişleri (maskede yorum / dizgi dışında), metin sırasıyla."""
    assert len(maske) == len(metin)
    ham: list[tuple[int, int, int, int, int]] = []
    for m in _SITE_RE.finditer(maske):
        nokta = m.start()
        bas = taban_basi(maske, nokta)
        ham.append((bas, nokta, m.end(), int(m.group(1)), int(m.group(2))))
    # iç içe: bir geçişin tabanı başka bir geçişi içeriyorsa dıştaki çevrilmez
    noktalar = [h[1] for h in ham]
    sonuc: list[Site] = []
    for bas, nokta, son, o, s in ham:
        satir = metin.count("\n", 0, nokta) + 1
        if bas < 0:
            sonuc.append(Site(nokta, nokta, son, satir, o, s, "", YER_SAG, RET_TABAN_IFADE))
            continue
        taban = " ".join(metin[bas:nokta].split())       # satır sonları tek boşluk (çeviri satır eklemez)
        yer = yer_turu(maske, bas, son)
        if s <= 0:
            durum = RET_SIFIR_BOY
        elif c_tipi(s, int128) is None:
            durum = RET_BOY
        elif any(bas <= n < nokta for n in noktalar):
            durum = RET_IC_ICE
        else:
            durum = CEVRILDI
        sonuc.append(Site(bas, nokta, son, satir, o, s, taban, yer, durum))
    return sonuc


def ifade(taban: str, ofset: int, boy: int, tip: str) -> str:
    """Çevrilmiş ifade (tek satır; sol değer)."""
    return (f"(*({{ _Static_assert(sizeof({taban}) >= {ofset + boy}, {ASSERT_ILETISI}); "
            f"typedef {tip} __attribute__((__may_alias__, __aligned__(1))) {TIP_ADI}; "
            f"({TIP_ADI} *)((unsigned char *)&({taban}) + {ofset}); }}))")


@dataclasses.dataclass(frozen=True)
class Ceviri:
    metin: str
    siteler: tuple[Site, ...]       # bütün geçişler (çevrilen + çevrilmeyen)

    @property
    def cevrilen(self) -> tuple[Site, ...]:
        return tuple(s for s in self.siteler if s.cevrilir)

    def sayaclar(self) -> dict:
        return ozet(self.siteler)


def cevir(metin: str, maske: str, int128: bool) -> Ceviri:
    """Çevrilebilen her geçişi ``ifade`` ile değiştirir (satır sayısı aynı kalır)."""
    siteler = bul(metin, maske, int128)
    secilen = [s for s in siteler if s.cevrilir]
    if not secilen:
        return Ceviri(metin, tuple(siteler))
    parcalar: list[str] = []
    onceki = 0
    for s in secilen:          # metin sırasıyla; iç içe olanlar elendiği için aralıklar çakışmaz
        tip = c_tipi(s.boy, int128)
        assert tip is not None and s.bas >= onceki
        parcalar.append(metin[onceki:s.bas])
        parcalar.append(ifade(s.taban, s.ofset, s.boy, tip))
        parcalar.append("\n" * metin.count("\n", s.bas, s.son))   # geçişin içindeki satır sonları sonra
        onceki = s.son
    parcalar.append(metin[onceki:])
    yeni = "".join(parcalar)
    assert yeni.count("\n") == metin.count("\n")
    return Ceviri(yeni, tuple(siteler))


def ozet(siteler: Iterable[Site]) -> dict:
    siteler = list(siteler)
    return {
        "gecis": len(siteler),
        "cevrilen": sum(1 for s in siteler if s.cevrilir),
        "durum": dict(sorted(collections.Counter(s.durum for s in siteler).items())),
        "yer": dict(sorted(collections.Counter(s.yer for s in siteler).items())),
        "boy": {str(k): v for k, v in sorted(collections.Counter(s.boy for s in siteler).items())},
    }
