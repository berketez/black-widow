"""GK-DÖ1 — tamsayı ↔ işaretçi açık dönüşümü: sınıflama, dar kural, metin geçişi (ürün DIŞI).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKDO1.md``. Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-DO1_on_kayit.md`` (kuralın tam metni orada).

Derleyici ``long`` ile ``char *``'ı birbirinin yerine kabul etmez (``-Wint-conversion``); makine
için ikisi aynı genişlikte yazmaç değeridir. Açık dönüşüm derlemeyi açar ama **her dönüşüm bir
iddiadır**. Bu modül derleyicinin tanılarını (çağıranın verdiği) eksenlere ayırır (yer, yön,
genişlik, kaynak ifadenin türü, çağrılanın türü), dar kuralı uygular ve kabul edilen geçişlere
``(HEDEF)(ifade)`` yazar; reddedileni yazmaz, sayar. Her yazılan dönüşüm kayda girer.

Saf modül: dosya okumaz, süreç başlatmaz, ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi).
Derleme, çağıranın verdiği ``derle(metin) -> ham tanı metni`` işleviyle yapılır. Hedef tip
derleyicinin iletisinden gelir, uydurulmaz. Belirlenimci.

Veri modeli (işaretçi ve ``long`` genişliği) ikilinin program bilgisinden okunur
(``veri_modeli``); genişlik tablosu yalnız burada tanımlıdır.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Callable, Mapping

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import kismi_erisim as KE
from karadul.reconstruction.gerikurma import pcode_baslik as PB

# ---------------------------------------------------------------------------
# Sabitler (tek tanım)
# ---------------------------------------------------------------------------
DONUSUM_KURAL_SURUMU = "gkdo1-1"

# K-E: Ghidra'nın kısmi erişim yazımı (``x._O_S_``) → geçerli C (``kismi_erisim``). Bayrak
# ``analysis.geri_kurma_kismi`` = ``kapali`` (öntanım; çıktı bayt eşit) | ``acik``; yalnız dönüşüm
# katmanında (``geri_kurma = donusum``) etkili. Alan yoksa (yamasız config) ``kapali``.
KISMI_ALANI = "geri_kurma_kismi"
KISMI_KAPALI = "kapali"
KISMI_ACIK = "acik"
#: K-E3: ``acik`` + S ∉ {1,2,4,8,16} bayt görünümü + dizi dönen işlev + dizi ataması (``acik`` bayt eşit kalır).
KISMI_ACIK2 = "acik2"
KISMI_DEGERLERI = (KISMI_KAPALI, KISMI_ACIK, KISMI_ACIK2)
KISMI_ACIKLAR = (KISMI_ACIK, KISMI_ACIK2)
#: Kayıtta kısmi erişim çevirisinin yönü (``DonusumKaydi.yon``).
YON_KISMI = "kismi_erisim"
#: K-E3: dizi görünümü değişiminin yönü.
YON_DIZI = "dizi_gorunumu"
#: Yeniden derlemede yeni tanı çıkarsa en çok bu kadar tur (gönderim hüküm 4).
EN_COK_TUR = 2
#: Dönüşüm tanısının derleyici seçeneği (hataya yükseltilmiş uyarı).
SECENEK_DONUSUM = "-Wint-conversion"
#: Akraba tanılar (yalnız sayılır; hiçbiri dönüştürülmez).
AKRABA_SECENEKLER = (
    "-Wincompatible-pointer-types", "-Wincompatible-function-pointer-types",
    "-Wpointer-integer-compare", "-Wconditional-type-mismatch",
    "-Wint-to-pointer-cast", "-Wpointer-to-int-cast",
)
BAYT_BIT = 8

YON_TI = "tamsayi_isaretci"     # tamsayı → işaretçi
YON_IT = "isaretci_tamsayi"     # işaretçi → tamsayı

YER_ARGUMAN = "cagri_argumani"
YER_ATAMA = "atama"
YER_ILKLEME = "ilkleme"
YER_DONUS = "donus"
YER_KARSILASTIRMA = "karsilastirma"   # yalnız akraba uyarı (hata değil)

GEN_AYNI = "ayni"
GEN_DAR_GENIS = "dar_genis"
GEN_GENIS_DAR = "genis_dar"
GEN_BILINMIYOR = "bilinmiyor"

IFADE_YEREL = "yerel_parametre"
IFADE_YEREL_DIZI = "yerel_dizi"            # yerel dizinin adı (yığın adresi)
IFADE_CAGRI = "cagri_sonucu"
IFADE_BELLEK = "bellek_okumasi"
IFADE_VERI_DEGERI = "veri_simgesi_degeri"  # tekil bildirilmiş veri simgesi (bellekten okunan değer)
IFADE_VERI_ADI_DIZI = "veri_simgesi_adi"   # dizi biçiminde bildirilmiş veri simgesinin adı (adres)
IFADE_ISLEV_ADI = "islev_adi"
IFADE_ADRES = "adres_alma"                 # `&x`
IFADE_DIZGI = "dizgi_sabiti"
IFADE_SABIT_SIFIR = "sabit_0"
IFADE_SABIT = "sabit_0_disi"
IFADE_ARITMETIK = "aritmetik"
IFADE_DIGER = "diger"

CAGRILAN_TANIM = "program_tanimdan"
CAGRILAN_TABLO = "ice_aktarilan_tablodan"
CAGRILAN_GHIDRA = "ice_aktarilan_ghidra_imzasi"
CAGRILAN_DOLAYLI = "dolayli"
CAGRILAN_BILINMIYOR = "bilinmiyor"

KARAR_KABUL = "kabul"
KARAR_RET = "ret"
KARAR_AYRI = "ayri_karar"   # kural dışı: yalnız sayılır, yazılmaz

DAL_YAZMAC = "K1_ayni_genislik_yazmac_degeri"
DAL_ADRES = "K2_ayni_genislik_simgesel_adres"
DAL_SIFIR = "K3_sifir_sabiti"
DAL_RET_VERI_ADI = "R1_veri_simgesi_adi_dizi"
DAL_RET_SABIT = "R2_sifir_disi_sabit"
DAL_RET_GENISLIK = "R3_genislik_bilinmiyor"
DAL_RET_IFADE = "R4_ifade_turu_belirsiz"
DAL_RET_HEDEF = "R5_hedef_tip_yazilamaz"
DAL_RET_ARALIK = "R6_kaynak_araligi_yok"
DAL_AYRI_GENISLIK = "A1_genislik_farkli"

#: Kuralın "yazmaç değeri taşıyan" saydığı kaynak ifade türleri (dal K1).
YAZMAC_DEGERI_TURLERI = frozenset({IFADE_YEREL, IFADE_CAGRI, IFADE_BELLEK, IFADE_ARITMETIK,
                                   IFADE_VERI_DEGERI})
#: Simgesel adres üreten kaynak ifade türleri (dal K2; yalnız işaretçi → tamsayı yönünde çıkar).
SIMGESEL_ADRES_TURLERI = frozenset({IFADE_ADRES, IFADE_DIZGI, IFADE_ISLEV_ADI, IFADE_YEREL_DIZI})

GERI_ALMA_YAKINSAMADI = "yakinsamadi"
GERI_ALMA_YENI_HATA = "yeni_hata"

ETIKET_ONEKI = "/* karadul-donusum: açık dönüşümle ("


# ---------------------------------------------------------------------------
# Veri modeli
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class VeriModeli:
    """Hedefin veri modeli (bayt): ikilinin program bilgisinden (``veri_modeli``)."""

    isaretci: int
    long: int
    ad: str


def veri_modeli(adres_bit: int | None, bicim: str | None) -> VeriModeli | None:
    """Ghidra program bilgisinden (``address_size``, yürütülebilir biçim) veri modeli.

    64 bit ELF / Mach-O → LP64; 64 bit PE → LLP64; 32 bit → ILP32. Bilinmiyorsa None (kural
    genişlik bilgisi olmadan hiçbir dönüşümü kabul etmez).
    """
    if not adres_bit or adres_bit % BAYT_BIT:
        return None
    isaretci = adres_bit // BAYT_BIT
    b = (bicim or "").lower()
    if isaretci == 8 and ("elf" in b or "mach" in b):
        return VeriModeli(isaretci=8, long=8, ad="LP64")
    if isaretci == 8 and ("pe" in b.split() or "portable executable" in b):
        return VeriModeli(isaretci=8, long=4, ad="LLP64")
    if isaretci == 4:
        return VeriModeli(isaretci=4, long=4, ad="ILP32")
    return None


#: Kurallı (aka) tip adı → (genişlik bayt | "long" | "isaretci", işaretli mi). Tek tanım.
_TAMSAYI_TIPLERI: Mapping[str, tuple[object, bool]] = {
    "char": (1, True), "signed char": (1, True), "unsigned char": (1, False),
    "short": (2, True), "unsigned short": (2, False),
    "int": (4, True), "unsigned int": (4, False),
    "long": ("long", True), "unsigned long": ("long", False),
    "long long": (8, True), "unsigned long long": (8, False),
}
_NITELEYICI_RE = re.compile(r"\b(?:const|volatile|restrict|__restrict|_Nullable|_Nonnull|_Null_unspecified)\b")


@dataclasses.dataclass(frozen=True)
class TipBilgisi:
    ad: str                 # iletideki ilk ad (dönüşümde yazılan)
    kurallı: str            # `aka` varsa o, yoksa ad (niteleyicisiz)
    isaretci: bool
    dizi: bool
    genislik: int | None    # bayt; bilinmiyorsa None
    isaretli: bool | None


def tip_bilgisi(ad: str, aka: str | None, model: VeriModeli | None) -> TipBilgisi:
    k = " ".join(_NITELEYICI_RE.sub(" ", aka or ad).split())
    dizi = bool(re.search(r"\[[^\]]*\]$", k))
    islev = k.endswith(")") and "(*" not in k and "(^" not in k     # işlev tipi: adı adresine bozunur
    isaretci = dizi or islev or k.endswith("*") or "(*" in k or "(^" in k
    if isaretci:
        return TipBilgisi(ad, k, True, dizi, model.isaretci if model else None, None)
    g = _TAMSAYI_TIPLERI.get(k)
    if g is None or model is None:
        return TipBilgisi(ad, k, False, False, None, None)
    gen = model.long if g[0] == "long" else int(g[0])   # type: ignore[arg-type]
    return TipBilgisi(ad, k, False, False, gen, g[1])


# ---------------------------------------------------------------------------
# Tanılar (çağıranın verdiği ham derleyici çıktısından)
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Tani:
    satir: int
    sutun: int
    araliklar: tuple[tuple[int, int, int, int], ...]   # (s1, k1, s2, k2); bitiş hariç; bayt sütunu
    tur: str            # "error" | "warning"
    ileti: str          # kuyruk etiketi atılmış
    secenek: str        # `-W…` (yoksa "")
    not_dosyasi: str = ""   # ardından gelen "passing argument to parameter" notunun dosyası
    not_satiri: int = 0
    kendi: bool = True      # birimin kendi satırında mı (False: başlıkta; yalnız ``hepsi=True`` ile döner)


_TANI_RE = re.compile(
    r"^(?P<yol>.+?):(?P<satir>\d+):(?P<sutun>\d+):(?P<aralik>(?:\{\d+:\d+-\d+:\d+\})*):? "
    r"(?P<tur>fatal error|error|warning|note): (?P<ileti>.*)$")
_ARALIK_RE = re.compile(r"\{(\d+):(\d+)-(\d+):(\d+)\}")
_KUYRUK_RE = re.compile(r"\s\[([^\[\]]+)\]$")


def tanilari_coz(ham: str, dosya_adi: str, hepsi: bool = False) -> list[Tani]:
    """``-fdiagnostics-print-source-range-info`` biçimindeki ham çıktı → birimin kendi tanıları.

    Yalnız yolu ``dosya_adi`` ile biten (birimin kendisi) hata ve uyarılar döner; başlıktaki
    tanılar atlanır (``hepsi=True`` ise ``kendi=False`` ile döner; yalnız sayım içindir).
    "passing argument to parameter" notunun yeri bir önceki tanıya eklenir.
    """
    sonuc: list[Tani] = []
    son_kendi = False
    for s in ham.splitlines():
        m = _TANI_RE.match(s)
        if not m:
            continue
        tur = m["tur"]
        if tur == "note":
            if son_kendi and sonuc and "passing argument to parameter" in m["ileti"] and not sonuc[-1].not_dosyasi:
                sonuc[-1] = dataclasses.replace(sonuc[-1], not_dosyasi=m["yol"], not_satiri=int(m["satir"]))
            continue
        son_kendi = m["yol"].endswith(dosya_adi)
        if not son_kendi:
            if hepsi:
                sonuc.append(Tani(int(m["satir"]), int(m["sutun"]), (), "error" if "error" in tur else "warning",
                                  m["ileti"], "", kendi=False))
            continue
        ileti, secenek = m["ileti"], ""
        k = _KUYRUK_RE.search(ileti)
        if k:
            ileti = ileti[: k.start()]
            for p in (x.strip() for x in k.group(1).split(",")):
                if p.startswith("-W"):
                    secenek = p
        sonuc.append(Tani(int(m["satir"]), int(m["sutun"]),
                          tuple(tuple(int(x) for x in a) for a in _ARALIK_RE.findall(m["aralik"])),  # type: ignore[misc]
                          "error" if "error" in tur else "warning", ileti, secenek))
    return sonuc


_TIP = r"'(?P<{0}>[^']*)'(?: \(aka '(?P<{0}_aka>[^']*)'\))?"
_ILETI_RELERI: tuple[tuple[str, re.Pattern[str]], ...] = (
    (YER_ARGUMAN, re.compile(r"conversion passing " + _TIP.format("k") + r" to parameter of type " + _TIP.format("h"))),
    (YER_ATAMA, re.compile(r"conversion assigning to " + _TIP.format("h") + r" from " + _TIP.format("k"))),
    (YER_ILKLEME, re.compile(r"conversion initializing " + _TIP.format("h") + r" with an expression of type " + _TIP.format("k"))),
    (YER_DONUS, re.compile(r"conversion returning " + _TIP.format("k") + r" from a function with result type " + _TIP.format("h"))),
)
_YON_RE = re.compile(r"^incompatible (integer to pointer|pointer to integer) conversion ")


# ---------------------------------------------------------------------------
# Birim metni üstünde hafif tarama (yorum / dizgi maskesi, işlevler, yerel adlar)
# ---------------------------------------------------------------------------
def kod_maskesi(metin: str) -> str:
    """Aynı uzunlukta metin: yorumlar boşluk, dizgi / karakter sabitlerinin içi ``x``."""
    cikti = list(metin)
    i, n = 0, len(metin)
    while i < n:
        c = metin[i]
        if c == "/" and i + 1 < n and metin[i + 1] == "/":
            j = metin.find("\n", i)
            j = n if j < 0 else j
            for t in range(i, j):
                cikti[t] = " "
            i = j
        elif c == "/" and i + 1 < n and metin[i + 1] == "*":
            j = metin.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for t in range(i, j):
                if metin[t] != "\n":
                    cikti[t] = " "
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and metin[j] != c and metin[j] != "\n":
                j += 2 if metin[j] == "\\" else 1
            for t in range(i + 1, min(j, n)):
                cikti[t] = "x"
            i = min(j, n - 1) + 1
        else:
            i += 1
    return "".join(cikti)


@dataclasses.dataclass(frozen=True)
class Islev:
    bas: int            # başlığın ilk karakteri
    govde: int          # `{`
    son: int            # kapanan `}`
    yereller: frozenset[str]
    yerel_diziler: frozenset[str]


_BILDIRIM_RE = re.compile(
    r"^[ \t]*((?:[A-Za-z_]\w*[ \t\*]+)+)([A-Za-z_]\w*)[ \t]*((?:\[[^\]\n]*\][ \t]*)*)(?:=[^;\n]*)?;", re.M)
_BILDIRIM_OLMAYAN = frozenset({"return", "goto", "else", "case", "do", "sizeof", "typedef", "break", "continue"})
_AD_RE = re.compile(r"[A-Za-z_]\w*")


def _parametre_adlari(baslik: str) -> set[str]:
    ac = baslik.rfind(")")
    if ac < 0:
        return set()
    derinlik, i = 0, ac
    while i >= 0:
        if baslik[i] == ")":
            derinlik += 1
        elif baslik[i] == "(":
            derinlik -= 1
            if derinlik == 0:
                break
        i -= 1
    adlar: set[str] = set()
    parca, d = [], 0
    for c in baslik[i + 1: ac] + ",":
        if c == "," and d == 0:
            p = "".join(parca)
            parca = []
            m = re.search(r"\(\s*\*+\s*([A-Za-z_]\w*)\s*\)", p)
            bulunan = _AD_RE.findall(re.sub(r"\[[^\]]*\]", "", p))
            if m:
                adlar.add(m.group(1))
            elif len(bulunan) >= 2:
                adlar.add(bulunan[-1])
            continue
        d += c in "(["
        d -= c in ")]"
        parca.append(c)
    return adlar


def islevleri_bul(metin: str, maske: str | None = None) -> list[Islev]:
    """Üst düzey işlev gövdeleri; parametre ve gövdede bildirilen yerel adlarıyla."""
    maske = kod_maskesi(metin) if maske is None else maske
    sonuc: list[Islev] = []
    derinlik, bildirim_basi, govde = 0, 0, -1
    onceki = ""
    for i, c in enumerate(maske):
        if c == "{":
            if derinlik == 0 and onceki == ")":
                govde = i
            derinlik += 1
        elif c == "}":
            derinlik = max(0, derinlik - 1)
            if derinlik == 0:
                if govde >= 0:
                    adlar = _parametre_adlari(maske[bildirim_basi:govde])
                    diziler: set[str] = set()
                    for m in _BILDIRIM_RE.finditer(maske, govde, i):
                        ilk = _AD_RE.match(m.group(1).strip())
                        if ilk and ilk.group(0) in _BILDIRIM_OLMAYAN:
                            continue
                        adlar.add(m.group(2))
                        if m.group(3).strip():
                            diziler.add(m.group(2))
                    sonuc.append(Islev(bildirim_basi, govde, i, frozenset(adlar), frozenset(diziler)))
                govde = -1
                bildirim_basi = i + 1
        elif c == ";" and derinlik == 0:
            bildirim_basi = i + 1
        if not c.isspace():
            onceki = c
    return sonuc


# ---------------------------------------------------------------------------
# Bağlam (bildirim evreninden) ve ifade türü
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Baglam:
    """Dönüşüm kararının bildirim evreninden gelen girdisi (birim başına)."""

    model: VeriModeli | None
    islev_kaynagi: Mapping[str, str]      # ad → bildirim.KAYNAK_* (evren)
    veri_dizi: frozenset[str]             # birimin önsözünde dizi biçiminde bildirilen veri adları
    veri_tekil: frozenset[str]            # tekil bildirilen veri adları
    veri_adlari: frozenset[str] = frozenset()   # evrenin bildiği öbür veri adları (bildirimi yazılmamış)


def baglam_kur(evren: B.Evren, onsoz: B.BirimOnsozu, model: VeriModeli | None) -> Baglam:
    dizi = {b.ad for b in onsoz.bildirimler if b.tur == "veri" and b.satir.rstrip().endswith("[];")}
    tekil = {b.ad for b in onsoz.bildirimler if b.tur == "veri"} - dizi
    return Baglam(model=model,
                  islev_kaynagi={ad: k.kaynak for ad, k in evren.islevler.items()},
                  veri_dizi=frozenset(dizi), veri_tekil=frozenset(tekil),
                  veri_adlari=frozenset(v.ad for v in onsoz.veri_kullanimi) | evren.veri_adlari)


_SAYI_RE = re.compile(r"^[-+~]?\s*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*$")
_TIP_GORUNUMU_RE = re.compile(
    r"^(?:(?:const|volatile|unsigned|signed|struct|union|enum)\s+)*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*(?:\*\s*(?:const\s*)?)*$"
    r"|\(\s*\*\s*\)")
_GHIDRA_VERI_ONEKI = re.compile(r"^(?:_?DAT_|PTR_|UNK_|s_\w*_[0-9a-fA-F]{6,}$|switchD_|caseD_)")
_GHIDRA_ISLEV_ONEKI = re.compile(r"^(?:FUN_|thunk_|LAB_)")
_IKILI_ISLECLER = set("+-*/%&|^<>=?:!~")


def _soy(ifade: str, maske: str) -> tuple[str, str]:
    """Baştaki / sondaki boşlukları ve bütünü saran ayraçları at."""
    while True:
        b = len(ifade) - len(ifade.lstrip())
        s = len(ifade.rstrip())
        ifade, maske = ifade[b:s], maske[b:s]
        if not (ifade.startswith("(") and ifade.endswith(")")):
            return ifade, maske
        d = 0
        for i, c in enumerate(maske):
            d += c == "("
            d -= c == ")"
            if d == 0 and i < len(maske) - 1:
                return ifade, maske
        ifade, maske = ifade[1:-1], maske[1:-1]


def _eslesen(maske: str, i: int) -> int:
    d = 0
    for j in range(i, len(maske)):
        d += maske[j] in "(["
        d -= maske[j] in ")]"
        if d == 0:
            return j
    return -1


def _donusum_mu(maske: str, i: int, deger_adlari: frozenset[str]) -> int:
    """``maske[i]`` = ``(``: bu ayraç bir açık dönüşümün ``(T)``'si ise kapanan ayracın dizini, değilse -1.

    Tip gibi görünen (ad / niteleyici / yıldız dizisi) ve bilinen bir değer adı olmayan ayraç içi,
    ardından bir işlenen başlıyorsa dönüşüm sayılır. Kör nokta: tek tanımlayıcılı ayraç bilinmeyen
    bir değişkense ``(a) * b`` dönüşüm sanılır (Ghidra çıktısında tek adı ayraca almak görülmedi).
    """
    j = _eslesen(maske, i)
    if j <= i:
        return -1
    ic = maske[i + 1: j].strip()
    kalan = maske[j + 1:].lstrip()
    if not kalan or kalan[0] in "/%|^<>=?:.,[)];":
        return -1
    if not _TIP_GORUNUMU_RE.search(ic) or ic in deger_adlari:
        return -1
    return j


def _ust_duzey_islec(maske: str, deger_adlari: frozenset[str]) -> str:
    """Ayraç derinliği 0'da ikili / üçlü işleç ya da virgül var mı: "ikili" | "virgul" | ""."""
    onceki = ""   # "" = işlenen bekleniyor (baş ya da işleçten sonra); "deger" = bir işlenen bitti
    i, n = 0, len(maske)
    while i < n:
        c = maske[i]
        if c.isspace():
            i += 1
            continue
        if c in "([":
            if c == "(" and onceki == "":
                j = _donusum_mu(maske, i, deger_adlari)
                if j > 0:               # açık dönüşüm: önek işleci gibi davranır
                    i = j + 1
                    continue
            j = _eslesen(maske, i)
            if j < 0:
                return ""
            i, onceki = j + 1, "deger"
            continue
        if c == ",":
            return "virgul"
        if c == "-" and maske[i + 1: i + 2] == ">" or c == ".":
            i += 2 if c == "-" else 1
            onceki = ""                 # üye adı bekleniyor (işlenenin devamı)
            continue
        if c in _IKILI_ISLECLER:
            if c in "!~" or (onceki == "" and c in "+-*&"):
                i += 1
                continue
            return "ikili"
        onceki = "deger"
        i += 1
    return ""


def ifade_turu(ifade: str, yereller: frozenset[str], yerel_diziler: frozenset[str], baglam: Baglam) -> str:
    """Kaynak ifadenin türü (belirteçlerden; tip bilgisi kullanılmaz)."""
    maske = kod_maskesi(ifade)
    ifade, maske = _soy(ifade, maske)
    if not ifade:
        return IFADE_DIGER
    m = _SAYI_RE.match(ifade)
    if m:
        return IFADE_SABIT_SIFIR if int(m.group(1), 16 if m.group(1).lower().startswith("0x") else 10) == 0 else IFADE_SABIT
    if ifade[0] == '"':
        return IFADE_DIZGI if re.fullmatch(r'(?:"x*"\s*)+', maske) else IFADE_DIGER
    if ifade[0] == "'":
        return IFADE_SABIT if re.fullmatch(r"'x*'", maske) else IFADE_DIGER
    if ifade.startswith("sizeof"):
        return IFADE_SABIT
    deger_adlari = yereller | baglam.veri_dizi | baglam.veri_tekil | frozenset(baglam.islev_kaynagi)
    islec = _ust_duzey_islec(maske, deger_adlari)
    if islec == "virgul":
        return IFADE_DIGER
    if islec == "ikili":
        return IFADE_ARITMETIK
    if ifade[0] == "(":
        j = _donusum_mu(maske, 0, deger_adlari)
        if j > 0:   # açık dönüşüm `(T)e`: türü içteki ifadeninkidir
            return ifade_turu(ifade[j + 1:], yereller, yerel_diziler, baglam)
    if ifade[0] == "*":
        return IFADE_BELLEK
    if ifade[0] == "&":
        return IFADE_ADRES
    if ifade[0] in "-+~!":
        ic = ifade_turu(ifade[1:], yereller, yerel_diziler, baglam)
        return ic if ic in (IFADE_SABIT, IFADE_SABIT_SIFIR) else IFADE_ARITMETIK
    if ifade.startswith(("++", "--")) or ifade.endswith(("++", "--")):
        return IFADE_ARITMETIK
    if re.fullmatch(r"[A-Za-z_]\w*", ifade):
        if ifade in yerel_diziler:
            return IFADE_YEREL_DIZI
        if ifade in yereller:
            return IFADE_YEREL
        if ifade in baglam.veri_dizi:
            return IFADE_VERI_ADI_DIZI
        if ifade in baglam.veri_tekil:
            return IFADE_VERI_DEGERI
        if ifade in baglam.islev_kaynagi or _GHIDRA_ISLEV_ONEKI.match(ifade):
            return IFADE_ISLEV_ADI
        if ifade in baglam.veri_adlari or _GHIDRA_VERI_ONEKI.match(ifade):
            return IFADE_VERI_ADI_DIZI    # bildirimi görülmeyen veri adı: dar kal (adres sayılır)
        return IFADE_DIGER
    if ifade.endswith(")"):
        # sondaki ayraç bir çağrının argüman listesi mi
        d = 0
        for i in range(len(maske) - 1, -1, -1):
            d += maske[i] == ")"
            d -= maske[i] == "("
            if d == 0:
                bas = ifade[:i].rstrip()
                return IFADE_CAGRI if bas and (bas[-1].isalnum() or bas[-1] in "_)]") else IFADE_DIGER
        return IFADE_DIGER
    if ifade.endswith("]"):
        return IFADE_BELLEK
    ad = re.fullmatch(r"([A-Za-z_]\w*)((?:\s*(?:\.|->)\s*[A-Za-z_]\w*)+)", ifade)
    if ad:
        if "->" not in ad.group(2) and ad.group(1) in yereller:
            return IFADE_YEREL       # yerel yapının alanı (Ghidra: `local_38._0_8_`)
        return IFADE_BELLEK
    if "->" in maske or "." in maske:
        return IFADE_BELLEK
    return IFADE_DIGER


def _dizi_adi_iceriyor(ifade: str, baglam: Baglam, yereller: frozenset[str]) -> bool:
    """Aritmetik ifadede dizi biçimli veri adı ADRES olarak geçiyor mu (``&AD`` ve ``AD[`` hariç)."""
    maske = kod_maskesi(ifade)
    for m in _AD_RE.finditer(maske):
        ad = m.group(0)
        if ad in yereller or not (ad in baglam.veri_dizi or
                                  (ad not in baglam.veri_tekil and ad not in baglam.islev_kaynagi
                                   and _GHIDRA_VERI_ONEKI.match(ad))):
            continue
        once = maske[: m.start()].rstrip()[-1:]
        sonra = maske[m.end():].lstrip()[:1]
        if once != "&" and sonra != "[":
            return True
    return False


# ---------------------------------------------------------------------------
# Geçiş (bir tanının eksenleri) ve karar
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Gecis:
    satir: int
    sutun: int
    yer: str
    yon: str
    kaynak_tip: str
    hedef_tip: str
    kaynak_genislik: int | None
    hedef_genislik: int | None
    genislik: str            # GEN_*
    kaynak_isaretli: bool | None
    ifade_turu: str
    cagrilan: str            # çağrı argümanında çağrılanın adı (yoksa "")
    cagrilan_turu: str       # CAGRILAN_* (argüman değilse "")
    karar: str               # KARAR_*
    dal: str                 # DAL_*
    bas: int = -1            # kaynak ifadenin metindeki aralığı (karakter); yoksa -1
    son: int = -1


def karar_ver(yon: str, genislik: str, tur: str, hedef_yazilabilir: bool, aralik_var: bool) -> tuple[str, str]:
    """Dar kural (ön kayıt §2). Sıra bağlayıcıdır: önce retler, sonra genişlik, sonra kabul."""
    if not aralik_var:
        return KARAR_RET, DAL_RET_ARALIK
    if not hedef_yazilabilir:
        return KARAR_RET, DAL_RET_HEDEF
    if tur == IFADE_VERI_ADI_DIZI:
        return KARAR_RET, DAL_RET_VERI_ADI
    if tur == IFADE_SABIT:
        return KARAR_RET, DAL_RET_SABIT
    if genislik == GEN_BILINMIYOR:
        return KARAR_RET, DAL_RET_GENISLIK
    if genislik != GEN_AYNI:
        return KARAR_AYRI, DAL_AYRI_GENISLIK
    if tur == IFADE_SABIT_SIFIR:
        return KARAR_KABUL, DAL_SIFIR
    if tur in YAZMAC_DEGERI_TURLERI:
        return KARAR_KABUL, DAL_YAZMAC
    if tur in SIMGESEL_ADRES_TURLERI and yon == YON_IT:
        return KARAR_KABUL, DAL_ADRES
    return KARAR_RET, DAL_RET_IFADE


def _hedef_yazilabilir(tip: str) -> bool:
    return bool(tip) and not any(x in tip for x in ("(unnamed", "(anonymous", "<", "[")) and "'" not in tip


class _Konum:
    """Derleyicinin (satır, bayt sütunu) konumunu metindeki karakter dizinine çevirir."""

    def __init__(self, metin: str) -> None:
        self.satirlar = metin.split("\n")
        self.bas = [0]
        for s in self.satirlar:
            self.bas.append(self.bas[-1] + len(s) + 1)

    def dizin(self, satir: int, sutun: int) -> int | None:
        if not (1 <= satir <= len(self.satirlar)) or sutun < 1:
            return None
        s = self.satirlar[satir - 1]
        if s.isascii():
            return self.bas[satir - 1] + min(sutun - 1, len(s))
        ham = s.encode("utf-8")
        return self.bas[satir - 1] + len(ham[: sutun - 1].decode("utf-8", errors="ignore"))


def _cagrilan(maske: str, bas: int, baglam: Baglam) -> tuple[str, str]:
    """Argümanın başından geriye: saran çağrının çağrılanı ve türü."""
    d, i = 0, bas - 1
    while i >= 0:
        c = maske[i]
        if c in ")]":
            d += 1
        elif c in "([":
            if d == 0:
                break
            d -= 1
        elif c in ";{}" and d == 0:
            return "", CAGRILAN_BILINMIYOR
        i -= 1
    if i < 0 or maske[i] != "(":
        return "", CAGRILAN_BILINMIYOR
    once = maske[:i].rstrip()
    m = re.search(r"([A-Za-z_]\w*)$", once)
    if not m:
        return "", CAGRILAN_DOLAYLI
    ad = m.group(1)
    kaynak = baglam.islev_kaynagi.get(ad)
    if kaynak == B.KAYNAK_TANIM:
        return ad, CAGRILAN_TANIM
    if kaynak == B.KAYNAK_IMZA_TABLOSU:
        return ad, CAGRILAN_TABLO
    if kaynak in (B.KAYNAK_GHIDRA, B.KAYNAK_UST_VERI):
        return ad, CAGRILAN_GHIDRA
    return ad, CAGRILAN_BILINMIYOR


def gecisleri_cikar(metin: str, tanilar: list[Tani], baglam: Baglam) -> list[Gecis]:
    """Birimin ``-Wint-conversion`` tanıları → eksenleri ve kararı çıkarılmış geçişler (sıralı)."""
    maske = kod_maskesi(metin)
    islevler = islevleri_bul(metin, maske)
    konum = _Konum(metin)
    sonuc: list[Gecis] = []
    for t in tanilar:
        if t.secenek != SECENEK_DONUSUM or t.tur != "error" or not t.kendi:
            continue
        y = _YON_RE.match(t.ileti)
        yon = YON_TI if (y and y.group(1) == "integer to pointer") else YON_IT
        yer, e = "", None
        for ad, desen in _ILETI_RELERI:
            e = desen.search(t.ileti)
            if e:
                yer = ad
                break
        if not y or e is None:
            sonuc.append(Gecis(t.satir, t.sutun, "", yon if y else "", "", "", None, None, GEN_BILINMIYOR, None,
                               IFADE_DIGER, "", "", KARAR_RET, DAL_RET_ARALIK))
            continue
        kt = tip_bilgisi(e["k"], e["k_aka"], baglam.model)
        ht = tip_bilgisi(e["h"], e["h_aka"], baglam.model)
        if kt.genislik is None or ht.genislik is None:
            gen = GEN_BILINMIYOR
        elif kt.genislik == ht.genislik:
            gen = GEN_AYNI
        else:
            gen = GEN_DAR_GENIS if kt.genislik < ht.genislik else GEN_GENIS_DAR
        bas = son = None
        if len(t.araliklar) == 1:
            s1, k1, s2, k2 = t.araliklar[0]
            bas, son = konum.dizin(s1, k1), konum.dizin(s2, k2)
        aralik_var = False
        if bas is not None and son is not None and bas < son:
            parca = maske[bas:son]
            aralik_var = (parca.count("(") == parca.count(")") and parca.count("[") == parca.count("]")
                          and not any(c in parca for c in ";{}"))
        isl =next((f for f in islevler if bas is not None and f.bas <= bas <= f.son), None)
        yereller = isl.yereller if isl else frozenset()
        yerel_diziler = isl.yerel_diziler if isl else frozenset()
        tur = IFADE_DIGER
        if aralik_var:
            tur = ifade_turu(metin[bas:son], yereller, yerel_diziler, baglam)
            if tur == IFADE_VERI_DEGERI and kt.dizi:
                tur = IFADE_VERI_ADI_DIZI          # derleyici diziyi görüyor: bildirim dizi biçiminde
            if tur == IFADE_YEREL and kt.dizi:
                tur = IFADE_YEREL_DIZI
            if tur == IFADE_ARITMETIK and _dizi_adi_iceriyor(metin[bas:son], baglam, yereller):
                tur = IFADE_VERI_ADI_DIZI
        cag, cag_turu = ("", "")
        if yer == YER_ARGUMAN and bas is not None:
            cag, cag_turu = _cagrilan(maske, bas, baglam)
        karar, dal = karar_ver(yon, gen, tur, _hedef_yazilabilir(ht.ad), bool(aralik_var))
        sonuc.append(Gecis(t.satir, t.sutun, yer, yon, kt.ad, ht.ad, kt.genislik, ht.genislik, gen, kt.isaretli,
                           tur, cag, cag_turu, karar, dal,
                           bas if aralik_var else -1, son if aralik_var else -1))
    return sorted(sonuc, key=lambda g: (g.satir, g.sutun, g.yer, g.hedef_tip))


# ---------------------------------------------------------------------------
# Dönüşüm (tek tur) ve turlu sürüm
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class DonusumKaydi:
    """Yazılan bir dönüşüm (iddia): gönderim hüküm 4'ün kaydı."""

    dosya: str
    satir: int
    sutun: int
    yer: str
    yon: str
    ifade_turu: str
    kaynak_tip: str
    hedef_tip: str
    kural: str      # DAL_*
    tur: int        # kaçıncı turda yazıldı (1 tabanlı)
    cagrilan: str = ""
    cagrilan_turu: str = ""


@dataclasses.dataclass(frozen=True)
class TekTur:
    metin: str
    gecisler: tuple[Gecis, ...]        # bütün dönüşüm tanıları (kabul + ret + ayrı)
    uygulanan: tuple[Gecis, ...]


def donustur(metin: str, tanilar: list[Tani], baglam: Baglam,
             zorla: Callable[[Gecis], bool] | None = None) -> TekTur:
    """Tek tur: kabul edilen geçişlere ``(HEDEF)(ifade)`` yaz.

    ``zorla`` yalnız ölçüm içindir (gönderim hüküm 7): kuralın REDDETTİĞİ geçişlerden seçilenleri
    de yazar; ürün yolunda verilmez.
    """
    gecisler = gecisleri_cikar(metin, tanilar, baglam)
    secilen = [g for g in gecisler if g.bas >= 0 and (
        g.karar == KARAR_KABUL or (zorla is not None and g.karar != KARAR_KABUL
                                   and _hedef_yazilabilir(g.hedef_tip) and zorla(g)))]
    # aynı aralığa iki tanı (aynı ifade iki kez bildirildiyse) tek dönüşüm
    tekil: dict[tuple[int, int], Gecis] = {}
    for g in secilen:
        tekil.setdefault((g.bas, g.son), g)
    olaylar: list[tuple[int, int, int, str]] = []
    for (bas, son), g in tekil.items():
        uz = son - bas
        olaylar.append((bas, 1, -uz, f"({g.hedef_tip})("))   # aynı yerde: dıştaki önce açılır
        olaylar.append((son, 0, uz, ")"))                     # aynı yerde: içteki önce kapanır
    olaylar.sort()
    parcalar: list[str] = []
    onceki = 0
    for yer, _, _, ek in olaylar:
        parcalar.append(metin[onceki:yer])
        parcalar.append(ek)
        onceki = yer
    parcalar.append(metin[onceki:])
    uygulanan = tuple(sorted(tekil.values(), key=lambda g: (g.satir, g.sutun)))
    return TekTur("".join(parcalar) if tekil else metin, tuple(gecisler), uygulanan)


@dataclasses.dataclass(frozen=True)
class Sonuc:
    metin: str                              # dönüşümlü metin (geri alındıysa özgün metin)
    kayitlar: tuple[DonusumKaydi, ...]      # yazılan dönüşümler (geri alındıysa boş)
    reddedilen: tuple[Gecis, ...]           # son durumda yazılmayan dönüşüm tanıları (ret + ayrı karar)
    ilk_gecisler: tuple[Gecis, ...]         # ilk derlemenin bütün dönüşüm tanıları (sınıflama)
    tur: int                                # yapılan tur sayısı
    geri_alindi: str | None                 # GERI_ALMA_* ya da None
    geri_alinan: int                        # geri alınan dönüşüm sayısı
    etiket: str | None                      # "açık dönüşümle (N)"; dönüşüm yoksa None
    kalan_tanilar: tuple[Tani, ...]         # son metnin tanıları (çağıran ölçümde kullanır)
    kismi: dict | None = None               # K-E: kısmi erişim sayaçları (yalnız ``kismi=True`` iken)


def kismi_bayragi(config: object) -> str:
    """``analysis.geri_kurma_kismi``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    deger = getattr(getattr(config, "analysis", None), KISMI_ALANI, KISMI_KAPALI)
    if deger not in KISMI_DEGERLERI:
        raise ValueError(f"analysis.{KISMI_ALANI} bilinmeyen değer: {deger!r} (izinli: {KISMI_DEGERLERI})")
    return deger


def kismi_int128(baglam: Baglam) -> bool:
    """16 baytlık kısmi erişim yalnız ``__int128``'li hedefte (adres genişliği 64; ``pcode_baslik`` ile aynı)."""
    return baglam.model is not None and baglam.model.isaretci * BAYT_BIT == PB.INT128_ADRES_GENISLIGI


def kismi_gecisi_var(metin: str, baglam: Baglam, kip: str = KISMI_ACIK) -> bool:
    """Metinde çevrilebilen bir ``x._O_S_`` geçişi var mı (birimin denenme kapısı). K-E3 (``kip = acik2``):
    S ∉ {1,2,4,8,16} geçişi ya da bir dizi görünümü değişimi (``kismi_erisim.dizi_cevir``) de sayılır."""
    ke3 = kip == KISMI_ACIK2
    if "._" in metin and any(s.cevrilir for s in KE.bul(metin, kod_maskesi(metin), kismi_int128(baglam), ke3)):
        return True
    return ke3 and "[" in metin and bool(KE.dizi_cevir(metin, kod_maskesi(metin), kismi_int128(baglam)).degisimler)


def _kismi_kayitlari(metin: str, ceviri: KE.Ceviri, birim: str) -> list[DonusumKaydi]:
    kayitlar = []
    for s in ceviri.cevrilen:
        sutun = s.bas - (metin.rfind("\n", 0, s.bas) + 1) + 1
        kayitlar.append(DonusumKaydi(birim, s.satir, sutun, s.yer, YON_KISMI, f"_{s.ofset}_{s.boy}_",
                                     s.taban, KE.c_tipi(s.boy, True) or "", KE.KISMI_KURAL, 0))
    return kayitlar


def _dizi_kayitlari(metin: str, ceviri: KE.DiziCeviri, birim: str) -> list[DonusumKaydi]:
    kayitlar = []
    for d in ceviri.degisimler:
        sutun = d.bas - (metin.rfind("\n", 0, d.bas) + 1) + 1
        kayitlar.append(DonusumKaydi(birim, d.satir, sutun, d.tur, YON_DIZI, f"[{d.boy}]", d.ad, d.tip,
                                     KE.DIZI_KURAL, 0))
    return kayitlar


def etiket_metni(n: int) -> str:
    return f"açık dönüşümle ({n})"


def _diger_hata(tanilar: list[Tani]) -> int:
    return sum(1 for t in tanilar if t.tur == "error" and t.secenek != SECENEK_DONUSUM)


def turlu_donustur(metin: str, derle: Callable[[str], str], dosya_adi: str, baglam: Baglam,
                   en_cok_tur: int = EN_COK_TUR,
                   zorla: Callable[[Gecis], bool] | None = None, birim: str | None = None,
                   kismi: bool = False, ke3: bool = False) -> Sonuc:
    """En çok ``en_cok_tur`` tur: derle → dönüştür → yeniden derle.

    ``derle(metin)`` çağıranın işlevidir (ham tanı metni döndürür; bu modül süreç başlatmaz).
    ``dosya_adi`` tanıların yol eşlemesi içindir; ``birim`` kayda yazılan addır (öntanım ``dosya_adi``).
    Yakınsama: son derlemede kuralın kabul ettiği dönüşüm tanısı kalmaması VE dönüşüm dışı hata
    sayısının ilk derlemedekini aşmaması. Yakınsamayan birim geri alınır (özgün metin) ve sayılır.
    Yazılan dönüşüm varsa metnin sonuna etiket satırı eklenir (satır numaraları kaymaz).

    K-E: ``kismi=True`` ise ilk derlemeden (özgün metin; "yeni hata" eşiği onun sayısı) sonra kısmi
    erişim geçişleri ``kismi_erisim.cevir`` ile çevrilir (tur 0 kayıtları) ve turlar çevrilmiş metinle
    sürer. ``kismi=False`` iken davranış K-E öncesiyle aynı.

    K-E3: ``ke3=True`` (yalnız ``kismi=True`` ile) iken çeviri S ∉ {1,2,4,8,16} geçişlerini de kapsar ve ardından
    dizi görünümü değişimleri (``kismi_erisim.dizi_cevir``) yazılır. Yakınsamazsa önce yalnız K-E çevirisiyle
    (``ke3=False``), o da olmazsa çevirisiz yeniden denenir: ``acik2`` birimi ``acik``'takinden kötü olamaz.
    """
    ozgun = metin
    tanilar = tanilari_coz(derle(metin), dosya_adi)
    ilk_diger = _diger_hata(tanilar)
    kayitlar: list[DonusumKaydi] = []
    kismi_ozet: dict | None = None
    ke3 = ke3 and kismi
    if kismi:
        ceviri = KE.cevir(metin, kod_maskesi(metin), kismi_int128(baglam), ke3)
        kismi_ozet = ceviri.sayaclar()
        if ceviri.cevrilen:
            kayitlar += _kismi_kayitlari(metin, ceviri, birim or dosya_adi)
            metin = ceviri.metin
        if ke3:
            dizi = KE.dizi_cevir(metin, kod_maskesi(metin), kismi_int128(baglam))
            kismi_ozet["dizi"] = dizi.sayaclar()
            if dizi.degisimler:
                kayitlar += _dizi_kayitlari(metin, dizi, birim or dosya_adi)
                metin = dizi.metin
        if kayitlar:
            tanilar = tanilari_coz(derle(metin), dosya_adi)
    ilk = tuple(gecisleri_cikar(metin, tanilar, baglam))
    tur = 0
    while tur < en_cok_tur:
        t = donustur(metin, tanilar, baglam, zorla)
        if not t.uygulanan:
            break
        tur += 1
        metin = t.metin
        kayitlar += [DonusumKaydi(birim or dosya_adi, g.satir, g.sutun, g.yer, g.yon, g.ifade_turu, g.kaynak_tip,
                                  g.hedef_tip, g.dal, tur, g.cagrilan, g.cagrilan_turu) for g in t.uygulanan]
        tanilar = tanilari_coz(derle(metin), dosya_adi)
    son = gecisleri_cikar(metin, tanilar, baglam)
    neden = None
    if kayitlar:
        if any(g.karar == KARAR_KABUL or (zorla is not None and g.bas >= 0 and zorla(g)) for g in son):
            neden = GERI_ALMA_YAKINSAMADI
        elif _diger_hata(tanilar) > ilk_diger:
            neden = GERI_ALMA_YENI_HATA
    if neden is not None:
        if ke3 and (kismi_ozet["cevrilen"] or kismi_ozet["dizi"]["degisim"]):
            # K-E3: yalnız K-E çevirisiyle yeniden denenir (``acik2`` ``acik``'tan kötü olamaz)
            s = turlu_donustur(ozgun, derle, dosya_adi, baglam, en_cok_tur, zorla, birim, kismi=True)
            return dataclasses.replace(s, kismi={**(s.kismi or {}), "ke3_geri_alindi": neden,
                                                 "ke3": {k: kismi_ozet[k] for k in ("cevrilen", "dizi")}})
        if kismi_ozet is not None and kismi_ozet["cevrilen"]:
            # K-E: çeviri yüzünden geri alınan birim çevirisiz yeniden denenir (bayrak açıkken
            # sonuç bayrak kapalıdakinden kötü olamaz: düşen dosya yok)
            s = turlu_donustur(ozgun, derle, dosya_adi, baglam, en_cok_tur, zorla, birim, kismi=False)
            return dataclasses.replace(s, kismi={**kismi_ozet, "geri_alindi": neden})
        return Sonuc(ozgun, (), tuple(g for g in ilk if g.karar != KARAR_KABUL), ilk, tur, neden,
                     len(kayitlar), None, (), kismi_ozet)
    etiket = etiket_metni(len(kayitlar)) if kayitlar else None
    if etiket:
        metin = metin + ("" if metin.endswith("\n") else "\n") + f"{ETIKET_ONEKI}{len(kayitlar)}) */\n"
    return Sonuc(metin, tuple(kayitlar), tuple(son), ilk, tur, None, 0, etiket, tuple(tanilar), kismi_ozet)
