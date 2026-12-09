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
from typing import Iterable, Mapping

KISMI_SURUMU = "ke-2"     # ke-2: parça tipi işaretli (ke-1: işaretsiz)
#: K-E3 (``geri_kurma_kismi = acik2``): S ∉ {1,2,4,8,16} bayt görünümü, dizi dönen işlev, dizi ataması.
KE3_SURUMU = "ke-3"

#: S (bayt) → C tipi (işaretli; Ghidra'nın tipsiz parça öntanımı TYPE_INT). 16 bayt yalnız hedefte ``__int128`` varsa.
_TIPLER = {1: "signed char", 2: "short", 4: "int", 8: "long long"}
TIP_16 = "__int128"
#: K-E3: dizinin bütün baytlarının görünümü (işaretsiz; Ghidra'nın `undefinedN` / `uint8_t [N]`'i işaretsiz bayt).
_ISARETSIZ = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long",
              16: "unsigned __int128"}
#: K-E3: S ∉ {1,2,4,8,16} için bit alanının taban tipi (işaretli: K-E'nin tipsiz parça öntanımı).
BIT_ALANI_8 = "long long"
BIT_ALANI_16 = "__int128"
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


def bayt_gorunumu_var(boy: int, int128: bool) -> bool:
    """K-E3: S ∉ {1,2,4,8,16} için bit alanı görünümü yazılabilir mi (0 < S < 16; S > 8 ise ``__int128``)."""
    return 0 < boy < 16 and c_tipi(boy, int128) is None and (boy < 8 or int128)


def isaretsiz_tip(boy: int, int128: bool) -> str | None:
    """K-E3: N baytlık dizinin bütün görünümünün tipi (N ∈ {1,2,4,8}; 16 yalnız ``__int128``'li hedefte)."""
    if boy == 16 and not int128:
        return None
    return _ISARETSIZ.get(boy)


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


def bul(metin: str, maske: str, int128: bool, bayt: bool = False) -> list[Site]:
    """Metindeki bütün ``._O_S_`` geçişleri (maskede yorum / dizgi dışında), metin sırasıyla.

    K-E3: ``bayt=True`` iken S ∉ {1,2,4,8,16} geçişi de çevrilir (``bayt_gorunumu_var``; bit alanı
    görünümü), adres alan (``&x._O_S_``) geçiş hariç (bit alanının adresi alınamaz)."""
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
        elif c_tipi(s, int128) is None and not (bayt and yer != YER_ADRES and bayt_gorunumu_var(s, int128)):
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


def ifade_bayt(taban: str, ofset: int, boy: int) -> str:
    """K-E3: S ∉ {1,2,4,8,16} geçişinin görünümü (tek satır; sol değer): S baytlık paketli yapıda 8·S bitlik
    işaretli bit alanı. Küçük sonlu hedefte alan baytların [O, O+S) aralığını değer sırasıyla kaplar; okuma
    işaretle genişletir, yazma yalnız bu S baytı değiştirir (yapı ``packed`` + ``aligned(1)``: boyu tam S)."""
    tip = BIT_ALANI_8 if boy < 8 else BIT_ALANI_16
    return (f"(*({{ _Static_assert(sizeof({taban}) >= {ofset + boy}, {ASSERT_ILETISI}); "
            f"typedef struct __attribute__((__packed__, __may_alias__, __aligned__(1))) "
            f"{{ {tip} v : {8 * boy}; }} {TIP_ADI}; "
            f"({TIP_ADI} *)((unsigned char *)&({taban}) + {ofset}); }})).v")


@dataclasses.dataclass(frozen=True)
class Ceviri:
    metin: str
    siteler: tuple[Site, ...]       # bütün geçişler (çevrilen + çevrilmeyen)

    @property
    def cevrilen(self) -> tuple[Site, ...]:
        return tuple(s for s in self.siteler if s.cevrilir)

    def sayaclar(self) -> dict:
        return ozet(self.siteler)


def cevir(metin: str, maske: str, int128: bool, bayt: bool = False) -> Ceviri:
    """Çevrilebilen her geçişi ``ifade`` ile değiştirir (satır sayısı aynı kalır). K-E3: ``bayt=True`` iken
    S ∉ {1,2,4,8,16} geçişleri ``ifade_bayt`` ile."""
    siteler = bul(metin, maske, int128, bayt)
    secilen = [s for s in siteler if s.cevrilir]
    if not secilen:
        return Ceviri(metin, tuple(siteler))
    parcalar: list[str] = []
    onceki = 0
    for s in secilen:          # metin sırasıyla; iç içe olanlar elendiği için aralıklar çakışmaz
        tip = c_tipi(s.boy, int128)
        assert (tip is not None or bayt) and s.bas >= onceki
        parcalar.append(metin[onceki:s.bas])
        parcalar.append(ifade(s.taban, s.ofset, s.boy, tip) if tip is not None
                        else ifade_bayt(s.taban, s.ofset, s.boy))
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


# ---------------------------------------------------------------------------
# K-E3: dizi dönen işlev, dizi ataması (``geri_kurma_kismi = acik2``)
# ---------------------------------------------------------------------------
#: Kayıtta kural adı ve değişim türleri.
DIZI_KURAL = "KE3_dizi_gorunumu"
DIZI_DONUS = "donus_tipi"          # `T [N] ad(` → `<N baytlık işaretsiz tamsayı> ad(`
DIZI_ATAMA_SOL = "atama_sol"       # `dizi = …` → görünüm = …
DIZI_ATAMA_SAG = "atama_sag"       # `… = dizi` / `… = *(T (*) [N])(…)` → görünüm
DIZI_RETURN = "return"             # `return dizi;` / `return *p;` (dizi dönen işlevde)

#: Dizi öğe tipinin bayt boyu (yalnız boyu hedeften bağımsız adlar).
_OGE_BOYU = {
    **{t: 1 for t in ("uint8_t", "int8_t", "undefined1", "undefined", "byte", "uchar", "char", "unsigned char",
                      "signed char", "bool")},
    **{t: 2 for t in ("uint16_t", "int16_t", "undefined2", "ushort", "short", "unsigned short", "word")},
    **{t: 4 for t in ("uint32_t", "int32_t", "undefined4", "uint", "int", "unsigned int", "dword")},
    **{t: 8 for t in ("uint64_t", "int64_t", "undefined8", "ulonglong", "longlong", "long long",
                      "unsigned long long", "qword")},
}
_DIZI_DONUS_RE = re.compile(r"^(?P<tip>[A-Za-z_][\w ]*?)[ \t]*\[[ \t]*(?P<n>\d+)[ \t]*\][ \t]+(?P<ad>[A-Za-z_]\w*)[ \t]*\(",
                            re.M)
_DIZI_YEREL_RE = re.compile(r"^[ \t]*(?P<tip>[A-Za-z_][\w ]*?)[ \t]+(?P<ad>[A-Za-z_]\w*)[ \t]*\[[ \t]*(?P<n>\d+)[ \t]*\]"
                            r"[ \t]*;", re.M)
_DIZI_ISARETCI_RE = re.compile(r"(?P<tip>[A-Za-z_][\w ]*?)\s*\(\s*\*\s*(?P<ad>[A-Za-z_]\w*)\s*\)\s*\[\s*(?P<n>\d+)\s*\]")
_DEREF_RE = re.compile(r"\*\s*\(\s*(?P<tip>[A-Za-z_][\w ]*?)\s*\(\s*\*\s*\)\s*\[\s*(?P<n>\d+)\s*\]\s*\)\s*\(")
_ANAHTAR_ONCE = ("else", "do")


#: Karadul'un birim sonuna eklediği özgün makine kodu dökümü (``// --- DISASSEMBLY (N instructions) ---``
#: ardından ``// <adres>  <komut> <işlenenler>``): dönüş yazmacının kanıtı.
_DOKUM_RE = re.compile(r"^// [0-9a-fA-F]{6,16}[ \t]+(?P<op>[a-z][\w.]*)[ \t]*(?P<islenen>[^\n]*)$", re.M)
#: Hedef yazmaç yazmayan komutlar (ilk işlenen kaynak ya da yok): saklama, karşılaştırma, dallanma.
_HEDEFSIZ_RE = re.compile(r"^(st|cmp|cmn|tst|ccm|fcmp|fccmp|b|bl|blr|br|ret|cb|tb|prfm|dmb|dsb|isb|nop|hint|bti|pac|aut"
                          r"|xpac|brk|hlt|svc|udf|msr|sys)")
_SIMD0_RE = re.compile(r"^[qdshbvz]0(?![0-9])")


def donus_yazmaci_x01(metin: str, boy: int) -> bool:
    """K-E3: dizi dönüşünün yeri x0 (:x1) mi; kanıt birimin özgün makine kodu dökümü (hesaplama, varsayım değil).

    Ghidra dizi dönüşünü iki yerde görebilir (``AARCH64.cspec`` ``<output>``): kayan noktalı / SIMD ``q0``
    (ör. htop ``sumPositiveValues``: ``RETURN`` girdisi ``(register, 0x5000, 16)``) ya da x0:x1 birleşimi
    (``join``; ör. zstd ``FUN_0011962c``). Tamsayı dönüşü yalnız ikincisinde doğru. Kural: dökümde v0 ailesine
    (``q0``/``d0``/``s0``/``h0``/``b0``/``v0``) yazan komut YOK ve (16 baytta) ``x1``/``w1``'e yazan komut VAR.
    Döküm yoksa False (çevrilmez)."""
    hedefler: list[str] = []
    for m in _DOKUM_RE.finditer(metin):
        if _HEDEFSIZ_RE.match(m["op"]):
            continue
        islenen = [x.strip() for x in m["islenen"].split(",")]
        hedefler += islenen[:2] if m["op"].startswith(("ldp", "ldnp", "ldxp", "ldaxp")) else islenen[:1]
    if not hedefler or any(_SIMD0_RE.match(h) for h in hedefler):
        return False
    return boy <= 8 or any(h in ("x1", "w1") for h in hedefler)


def x01_donuslu_islevler(birimler: Mapping[str, str], int128: bool) -> frozenset[str]:
    """K-E3: projede tanımı dizi dönüşlü (``T [N] ad(``) ve dönüşü x0 (:x1)'de olan işlevlerin adları
    (``donus_yazmaci_x01``; önsöz bildirimi yalnız bunlar için değişir)."""
    adlar = set()
    for metin in birimler.values():
        if "[" not in metin:
            continue
        for m in _DIZI_DONUS_RE.finditer(metin):
            boy = dizi_boyu(m["tip"], int(m["n"]))
            if boy and isaretsiz_tip(boy, int128) and donus_yazmaci_x01(metin, boy):
                adlar.add(m["ad"])
    return frozenset(adlar)


def dizi_boyu(tip: str, n: int) -> int | None:
    """``tip [n]`` dizisinin bayt boyu (öğe tipi biliniyorsa)."""
    o = _OGE_BOYU.get(" ".join(tip.split()))
    return None if o is None else o * n


def dizi_donus_basligi(satir: str, int128: bool) -> str | None:
    """Satır ``T [N] ad(`` ile başlıyorsa (Ghidra'nın dizi dönüşlü başlığı; ``printc.cc``
    ``emitPrototypeOutput`` + ``pushTypeEnd``) dönüş tipi N baytlık işaretsiz tamsayıyla değişmiş satır;
    değilse None. ABI: AArch64'te ≤ 16 bayt dönüş x0:x1 (``AARCH64.cspec`` ``<output>`` ``<join/>``);
    ``unsigned __int128`` aynı yazmaçlarda döner (``K-E3_on_kayit.md`` §2)."""
    m = _DIZI_DONUS_RE.match(satir)
    if not m:
        return None
    boy = dizi_boyu(m["tip"], int(m["n"]))
    tip = isaretsiz_tip(boy, int128) if boy else None
    if tip is None:
        return None
    return f"{tip} {m['ad']}" + satir[m.end("ad"):]


@dataclasses.dataclass(frozen=True)
class DiziDegisim:
    bas: int
    son: int
    satir: int          # 1 tabanlı
    tur: str            # DIZI_*
    ad: str             # dizi / işlev adı (ya da sağ yan ifadesi)
    boy: int
    tip: str
    yeni: str


@dataclasses.dataclass(frozen=True)
class DiziCeviri:
    metin: str
    degisimler: tuple[DiziDegisim, ...]

    def sayaclar(self) -> dict:
        return {"degisim": len(self.degisimler),
                "tur": dict(sorted(collections.Counter(d.tur for d in self.degisimler).items()))}


def _onceki_belirtec(maske: str, i: int) -> str:
    """``i``'den önceki boşluk dışı karakter; ad karakteriyse bütün ad ("" yoksa)."""
    j = _onceki(maske, i)
    if j < 0:
        return ""
    if _AD_KAR.match(maske[j]):
        k = j
        while k > 0 and _AD_KAR.match(maske[k - 1]):
            k -= 1
        return maske[k:j + 1]
    return maske[j]


def _parantez_sonu(maske: str, ac: int) -> int:
    """``maske[ac] == '('`` için eşleşen ``)``'den sonraki yer; yoksa -1."""
    d = 0
    for t in range(ac, len(maske)):
        if maske[t] == "(":
            d += 1
        elif maske[t] == ")":
            d -= 1
            if d == 0:
                return t + 1
    return -1


def _gorunum(taban: str, boy: int, tip: str) -> str:
    return ifade(" ".join(taban.split()), 0, boy, tip)


def _ardindan(maske: str, i: int) -> str:
    j = _sonraki(maske, i)
    return maske[j:j + 1]


def dizi_cevir(metin: str, maske: str, int128: bool) -> DiziCeviri:
    """K-E3: (1) dizi dönen tanım başlığı → N baytlık işaretsiz tamsayı; (2) dizi adına atama → bütün dizinin
    bellek görünümüne atama (sağ yan dizi değerliyse o da görünümle okunur: bayt kopyası); (3) dizi dönen
    işlevde ``return dizi;`` / ``return *p;`` → görünüm. Satır sayısı değişmez. Anlam: ``K-E3_on_kayit.md`` §2."""
    assert len(maske) == len(metin)
    degisim: list[DiziDegisim] = []

    def ekle(bas: int, son: int, tur: str, ad: str, boy: int, tip: str, yeni: str) -> None:
        degisim.append(DiziDegisim(bas, son, metin.count("\n", 0, bas) + 1, tur, ad, boy, tip, yeni))

    donus_boylari: set[int] = set()
    for m in _DIZI_DONUS_RE.finditer(maske):
        boy = dizi_boyu(m["tip"], int(m["n"]))
        tip = isaretsiz_tip(boy, int128) if boy else None
        if tip is None or not donus_yazmaci_x01(metin, boy):      # dönüş q0'da ya da kanıt yok: çevrilmez
            continue
        donus_boylari.add(boy)
        ekle(m.start(), m.end("ad"), DIZI_DONUS, m["ad"], boy, tip, f"{tip} {m['ad']}")
    diziler: dict[str, int | None] = {}
    for m in _DIZI_YEREL_RE.finditer(maske):
        boy = dizi_boyu(m["tip"], int(m["n"]))
        diziler[m["ad"]] = boy if diziler.get(m["ad"], boy) == boy else None     # çelişen boy: çevrilmez
    isaretciler: dict[str, int | None] = {}
    for m in _DIZI_ISARETCI_RE.finditer(maske):
        boy = dizi_boyu(m["tip"], int(m["n"]))
        isaretciler[m["ad"]] = boy if isaretciler.get(m["ad"], boy) == boy else None
    for ad, boy in diziler.items():
        tip = isaretsiz_tip(boy, int128) if boy else None
        if tip is None:
            continue
        for m in re.finditer(r"(?<![A-Za-z0-9_])" + re.escape(ad) + r"(?![A-Za-z0-9_])", maske):
            j = _sonraki(maske, m.end())
            if not (maske.startswith("=", j) and not maske.startswith("==", j)):
                continue
            once = _onceki_belirtec(maske, m.start())
            if once and ((_AD_KAR.match(once[0]) and once not in _ANAHTAR_ONCE) or once in ".>*&]-+"):
                continue
            ekle(m.start(), m.end(), DIZI_ATAMA_SOL, ad, boy, tip, _gorunum(ad, boy, tip))
            r = _sonraki(maske, j + 1)
            a = re.match(r"[A-Za-z_]\w*", maske[r:])
            if a and diziler.get(a.group()) == boy and _ardindan(maske, r + a.end()) in (";", ",", ")"):
                ekle(r, r + a.end(), DIZI_ATAMA_SAG, a.group(), boy, tip, _gorunum(a.group(), boy, tip))
                continue
            d = _DEREF_RE.match(maske, r)
            if d and dizi_boyu(d["tip"], int(d["n"])) == boy:
                son = _parantez_sonu(maske, d.end() - 1)
                if son > 0 and _ardindan(maske, son) in (";", ",", ")"):
                    ifd = metin[r:son]
                    ekle(r, son, DIZI_ATAMA_SAG, " ".join(ifd.split()), boy, tip,
                         _gorunum(ifd, boy, tip) + "\n" * ifd.count("\n"))
    if donus_boylari:
        for m in re.finditer(r"(?<![A-Za-z0-9_])return\s+(?P<y>\*\s*)?(?P<ad>[A-Za-z_]\w*)\s*;", maske):
            boy = isaretciler.get(m["ad"]) if m["y"] else diziler.get(m["ad"])
            if boy not in donus_boylari:
                continue
            tip = isaretsiz_tip(boy, int128)
            bas = m.start("y") if m["y"] else m.start("ad")
            taban = metin[bas:m.end("ad")]
            ekle(bas, m.end("ad"), DIZI_RETURN, " ".join(taban.split()), boy, tip,
                 _gorunum(taban, boy, tip) + "\n" * taban.count("\n"))
    degisim.sort(key=lambda x: x.bas)
    parcalar: list[str] = []
    onceki = 0
    secilen: list[DiziDegisim] = []
    for d in degisim:
        if d.bas < onceki:          # çakışan değişim yazılmaz
            continue
        parcalar.append(metin[onceki:d.bas])
        parcalar.append(d.yeni)
        onceki = d.son
        secilen.append(d)
    parcalar.append(metin[onceki:])
    yeni = "".join(parcalar)
    assert yeni.count("\n") == metin.count("\n")
    return DiziCeviri(yeni, tuple(secilen))
