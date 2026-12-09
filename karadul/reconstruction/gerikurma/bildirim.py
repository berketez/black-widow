"""GK-C: derleme birimi önsözü — birimin kullandığı işlev ve veri simgelerinin bildirimleri.

Tasarım: ``docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md`` §8.3 (A-41).
Bu modül SAF'tır: dosya okumaz, süreç başlatmaz; girdiler bellekteki metin ve
dökümlerdir. Ürünün hiçbir yerinden çağrılmaz (bağlama GK-M'in işi).

Akış
----
1. ``evren_kur``: projenin bütün birimlerinden ve statik dökümlerden (Ghidra işlev
   listesi, dinamik simge tablosu) bir "evren" kurulur: her işlev adı için ya
   yazılacak bildirim satırı ya da yazılmama nedeni; ayrıca adlı veri simgeleri.
2. ``birim_onsozu``: tek birimin metni belirteç taramasıyla okunur (derleyicinin
   iletilerinden DEĞİL); yalnız o birimin kullandığı adların bildirimleri yazılır.

Uydurma yok (tasarım §9.2 risk 2; gönderim hükmü 2)
--------------------------------------------------
* Kaynağı olmayan bildirim yazılmaz; ``int f()`` biçiminde örtük dolgu yoktur.
* İşlev bildiriminin kaynağı (a) projedeki tanım (``tanimdan``; P18'in kuralı:
  bildirim tanımın başlığının kopyası) ya da (b) taslak (thunk) işlevlerde
  Ghidra'nın imzası (``ghidra_imzasi``; tanımla karşılaştırılır).
* Aynı ad için iki kaynak farklı imza söylüyorsa bildirim yazılmaz ve
  ``celiski`` diye sayılır: projede farklı imzalı iki tanım (P18) ya da tanım ↔
  Ghidra imzası farkı.
* GK-C3: tanım ↔ Ghidra imzası farkında Ghidra tarafı ``undefined`` ailesinden olan
  konum (``undefinedN``: "N bayt, türü bilinmiyor") bilgisizdir ve çelişki üretmez;
  koşullar: işaretçi derinliği eşit, ``undefinedN``'de tanım tipinin boyu çıkarılabilir
  ve N'ye eşit, dizi / işlev işaretçisi yok, dönüşte ``void`` ↔ değer yok; parametre
  sayısı farkı her zaman çelişki (``konum_karsilastir``; GK-C3_on_kayit.md §2). Çelişki
  böyle kalkınca bildirim yine tanımın başlığının kopyasıdır (kaynak ``tanimdan``).
  S-2d (E): Ghidra'da tam olarak ``undefined8`` ↔ tanımda tek düzeyli işaretçi ya da
  ``long`` / ``size_t`` … de bilgisizdir (aynı decompile'ın 8 baytlık yuvası; S-2d_on_kayit.md §6).
* Ghidra'nın imzayı bilmediği taslak (dönüş ``undefined``, parametre yok) için
  bildirim yazılmaz (``imza_bilinmiyor``): taslağın ``void f(void)`` gösterimi
  bilgi değil, öntanımdır.
* İmzasında kipte tanımlı olmayan bir tip adı geçen bildirim yazılmaz
  (``tip_eksik``): tip uydurulmaz; bilinen tip kümesi çağıranın verdiği girdidir.
* Veri simgesinin tipi bilinmiyorsa (bugünkü dökümlerde hiçbirinin tipi yok)
  yalnız ``extern undefined1 AD[];`` yazılır ve ayrı sınıfta sayılır
  (``tipi_bilinmeyen_veri``); kullanım biçimi (adres alma / dizinleme / değer)
  birim başına sayılır.
* GK-VT2: çağıran GK-VT1'in veri dökümünü (``static/ghidra_data.json``) verirse
  (``evren_kur(…, veri_dokumu=…)``) veri bildiriminin biçimi (tekil / eksik boyutlu
  dizi) ve tipi dökümden ve adın projedeki kullanım biçiminden seçilir
  (``veri_karari``; karar tablosu ``gerikurma/GK-VT2_on_kayit.md`` §2). Tipi
  dökümden gelmeyen ve değer olarak kullanılan ad için bildirim yazılmaz
  (``veri_bicimi_belirsiz``). Döküm verilmezse önsöz bugünküyle bayt eşittir.
* GK-VT3: içe aktarılan kitaplık VERİSİNİN (``symbols.json``'da ``U``) koddaki yazımı
  (``stderr``; ELF'te ``_stderr``; Mach-O'da ham simge ya da C adı) ve simgenin C adı
  belgeli veri tablosundaysa (``imza_tablosu.VERI_TABLOSU``; çağıranın ``imza_tablosu``
  aracının ``veri`` arayüzü) bildirim tablodan yazılır (``extern FILE *_stderr;``, kaynak
  ``veri_tablosu``: işlev tablosunun ``imza_tablosu`` etiketinden ayrı, çünkü o etiketi okuyan
  araçlar satırı işlev kaydı sayar); döküm verilsin verilmesin aynı satır. Yuva yazımı (``PTR_<simge>_…``)
  ve programın kendi verisi kural dışı (ön kayıt ``gerikurma/GK-VT3_on_kayit.md`` §2).

Belirlenimcilik: aynı girdiden aynı metin (bildirimler ada göre sıralı).
"""
from __future__ import annotations

import collections
import dataclasses
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from karadul.reconstruction.c_project_builder import definition_signatures
from karadul.reconstruction.gerikurma import kismi_erisim as KE

# ---------------------------------------------------------------------------
# Kaynak ve neden adları (rapor sütunları bunlardan dolar)
# ---------------------------------------------------------------------------
KAYNAK_TANIM = "tanimdan"            # projedeki tanımın başlığı (P18)
KAYNAK_GHIDRA = "ghidra_imzasi"      # taslak işlev: Ghidra'nın imzası (tanımla aynı)
KAYNAK_UST_VERI = "ust_veri"         # dinamik simge tablosundaki ad (symbols.json)
KAYNAK_VERI_ADI = "ghidra_veri_adi"  # adresi adında taşıyan Ghidra veri adı (DAT_<adres> …)
KAYNAK_IMZA_TABLOSU = "imza_tablosu"  # GK-KT: belgeli kitaplık imza tablosu (yalnız `imza_bilinmiyor` yerine)
KAYNAK_VERI_TABLOSU = "veri_tablosu"  # GK-VT3: imza_tablosu.VERI_TABLOSU (içe aktarılan kitaplık verisi)

NEDEN_CELISKI = "celiski"                  # iki kaynak farklı imza söylüyor
NEDEN_IMZA_BILINMIYOR = "imza_bilinmiyor"  # taslak; Ghidra imzayı bilmiyor
NEDEN_TIP_EKSIK = "tip_eksik"              # imzadaki bir tip kipte tanımlı değil
NEDEN_NITELIKLI_AD = "nitelikli_ad"        # C++ nitelikli ad: C bildirimi olamaz (P18)
NEDEN_KAYNAK_YOK = "kaynak_yok"            # çağrılıyor ama hiçbir kaynakta yok
NEDEN_PCODE = "pcode_isleci"               # Ghidra p-code işleci (GK-G'nin işi)

SINIF_TIPI_BILINMEYEN_VERI = "tipi_bilinmeyen_veri"

#: Tipi bilinmeyen veri simgesinin TEK biçimi (tasarım §8.3 kalem 4).
VERI_BICIMI = "extern undefined1 {ad}[];"

# GK-VT2: veri dökümünden bildirim (karar tablosu: GK-VT2_on_kayit.md §2)
KAYNAK_DOKUM_TIPLI = "dokum_tipli"    # dökümdeki tip (işaretçi, temel, dizi öğesi …) kipte C tipine çözüldü
KAYNAK_DOKUM_BOYLU = "dokum_boylu"    # tanımlı `undefinedN` (N ∈ {1, 2, 4, 8})
KAYNAK_DOKUM_ERISIM = "dokum_erisim"  # tanımsız adreste tek erişim genişliği N (N ∈ {1, 2, 4, 8})
NEDEN_VERI_BICIMI_BELIRSIZ = "veri_bicimi_belirsiz"   # değer olarak kullanılan ad; tip dökümden gelmiyor

BICIM_TEKIL = "tekil"
KURAL_VERI_TABLOSU = "tablo"   # GK-VT3: veri bildirimi kitaplık veri tablosundan (karar tablosunun önünde)
BICIM_DIZI = "dizi"
BICIM_YAZILMADI = "yazilmadi"

ESLESME_BIREBIR = "birebir"
ESLESME_ONEK = "onek"            # `_AD` → dökümde `AD` (Ghidra'nın erişim genişliği öneki)
ESLESME_YOK = "yok"
ESLESME_COK_KAYIT = "cok_kayit"  # aynı ada farklı kayıtlar: kayıt yok sayılır
ESLESME_KESILDI = "dokum_kesildi"

#: `undefinedN` yalnız bu boylarla (types.h'de tanımlı; 16 bayt SIMD erişimine tip uydurulmaz).
UNDEFINED_BOYLARI = frozenset({1, 2, 4, 8})
#: Ghidra'nın genel işaretçisi (`pointer`): gösterdiği tip bilinmiyor → `undefined *`.
GENEL_ISARETCI = "pointer"
_DIZGI_TIPLERI = frozenset({"string", "TerminatedCString"})
_DIZI_TIPI_RE = re.compile(r"^(.*\S)\s*\[\d+\]$")
_BASIT_TIP_RE = re.compile(r"^[A-Za-z_]\w*(?: [A-Za-z_]\w*)*(?: ?\*)*$")

ONSOZ_BASLIGI = "/* GK-C birim önsözü (karadul.reconstruction.gerikurma.bildirim) */"

# ---------------------------------------------------------------------------
# C sözcükleri
# ---------------------------------------------------------------------------
C_TIP_SOZCUKLERI = frozenset({
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "_Bool", "_Complex", "__int128", "const", "volatile", "restrict", "__restrict",
    "struct", "union", "enum",
})
C_ANAHTAR_SOZCUKLER = C_TIP_SOZCUKLERI | frozenset({
    "auto", "break", "case", "continue", "default", "do", "else", "extern", "for",
    "goto", "if", "inline", "register", "return", "sizeof", "static", "switch",
    "typedef", "while", "_Alignas", "_Alignof", "_Atomic", "_Generic", "_Noreturn",
    "_Static_assert", "_Thread_local", "__attribute__", "__asm__", "asm", "__inline",
    "__extension__", "__typeof__", "typeof", "__builtin_va_list",
})
_ETIKET_SOZCUKLERI = frozenset({"struct", "union", "enum"})

# Ghidra p-code işleçleri (derlenebilirlik.py'nin ad ailesiyle aynı küme).
_PCODE_RE = re.compile(
    r"^(CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|CARRY\d+|SCARRY\d+|SBORROW\d+|LZCOUNT|POPCOUNT"
    r"|NAN|ABS|SQRT|ROUND|CEIL|FLOOR|TRUNC|FLOAT2FLOAT|INT2FLOAT|CONCAT|SUB|ZEXT|SEXT)$")
# NANABS: Ghidra'nın kayan nokta sabit belirteçleri (``printc.cc`` ``PrintC::push_float`` 1454–1465: sonsuz →
# ``INFINITY``, NaN → ``NAN``). Çağrısız geçtiklerinde de işleç başlığının işi (``pcode_baslik``).
_PCODE_SABIT_RE = re.compile(r"^(NAN|INFINITY)$")

# Adresi adında taşıyan Ghidra veri adları. Ghidra'nın "_" öneki (küçük simgeyle
# örtüşen genel değişken uyarısı) dahil.
_VERI_ADI_RE = re.compile(
    r"^_?(?:DAT|PTR|UNK|BYTE|WORD|DWORD|QWORD)_[0-9A-Za-z_]*[0-9a-fA-F]{6,}$"
    r"|^_?[a-z]{1,4}Ram[0-9a-fA-F]{6,}$"
    r"|^_?[su]_[0-9A-Za-z_]*_[0-9a-fA-F]{6,}$")

_YORUM_DIZGI_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
_ONISLEMCI_RE = re.compile(r"^[ \t]*#[^\n]*", re.MULTILINE)
_ADRES_SATIRI_RE = re.compile(r"^// Address:\s+(\S+)\s*$", re.MULTILINE)
_BELIRTEC_RE = re.compile(r"[A-Za-z_]\w*")
_AD_RE = re.compile(r"[A-Za-z_]\w*")


# ---------------------------------------------------------------------------
# Veri yapıları
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Tanim:
    """Projedeki bir işlev tanımı."""

    ad: str
    imza: str               # tanımın `{`'den önceki başlığı (definition_signatures)
    adres: int | None       # tanımın önündeki `// Address:` satırı
    birim: str


@dataclass(frozen=True)
class IslevKarari:
    """Bir işlev adı için evrenin kararı: bildirim satırı ya da yazılmama nedeni."""

    ad: str
    kaynak: str                 # KAYNAK_TANIM | KAYNAK_GHIDRA | "" (yazılmayan, kaynak yok)
    bildirim: str | None        # `...;` satırı; None = yazılmaz
    neden: str | None           # yazılmadıysa NEDEN_*
    tip_eksik: tuple[str, ...] = ()   # NEDEN_TIP_EKSIK ise eksik tip adları
    #: GK-C3 sayacı: tanım ↔ Ghidra imzasında bilgisiz sayılan konumların sınıfları (önsözü değiştirmez).
    bilgisiz_konumlar: tuple[str, ...] = ()


@dataclass(frozen=True)
class VeriKarari:
    """GK-VT2: bir veri adı için proje düzeyindeki karar (bütün birimlerde aynı satır).

    ``deger_satiri``: adı değer isteyen biçimde kullanan birimde yazılacak satır (None =
    yazılmaz, ``veri_bicimi_belirsiz``); ``adres_satiri``: yalnız adres alan / dizinleyen
    birimde. ``kural``: karar tablosunun satırı (``1``, ``1b``, ``2`` … ``7``, ``kesildi``).
    """

    ad: str
    eslesme: str
    tur: str | None                  # kaydın türü (yoksa None)
    tip: str | None                  # kaydın tipi (Ghidra gösterimi)
    kural: str
    deger_satiri: str | None
    deger_kaynagi: str | None        # None = eski kaynak (ghidra_veri_adi / ust_veri)
    adres_satiri: str
    adres_kaynagi: str | None
    dizin_deger: bool                # dizinleme değer isteyen kullanım mı (kayıt var, dizi tipli değil)
    neden: str | None = None         # tekil yazılamıyorsa nedeni (kayit_yok, onek_tanimli …)
    karisik: bool = False            # projede hem değer isteyen hem yalnız adres alan birim var

    def deger_istiyor(self, kullanim: "VeriKullanimi") -> bool:
        return kullanim.deger > 0 or (self.dizin_deger and kullanim.dizin > 0)


@dataclass(frozen=True)
class Evren:
    """Projenin bildirim evreni (``evren_kur``)."""

    islevler: Mapping[str, IslevKarari]
    veri_adlari: frozenset[str]          # dinamik simge tablosundaki işlev olmayan adlar
    bilinen_tipler: frozenset[str]
    tanim_sayisi: int
    ghidra_disi_ad: int                  # Ghidra listesinde olup projede tanımı olmayan ad
    #: GK-VT2: veri dökümü verildiyse ad → karar; boşsa veri bildirimi bugünkü biçim.
    veri_kararlari: Mapping[str, VeriKarari] = dataclasses.field(default_factory=dict)
    veri_dokumu_durumu: str | None = None   # None = döküm verilmedi; "tamam" / "kesildi"
    #: GK-VT3: koddaki yazım → veri tablosunun cevabı (``imza_tablosu.VeriCevabi``); tablo kapalıysa boş.
    veri_tablosu: Mapping[str, Any] = dataclasses.field(default_factory=dict)


@dataclass(frozen=True)
class Bildirim:
    ad: str
    tur: str        # "islev" | "veri"
    kaynak: str
    satir: str


@dataclass(frozen=True)
class VeriKullanimi:
    """Tipi bilinmeyen veri simgesinin birimdeki kullanım biçimleri."""

    ad: str
    adres: int      # `&AD` (tekli)
    dizin: int      # `AD[`
    deger: int      # öbürleri (değer olarak okuma / yazma, işaretçi gibi kullanma)


@dataclass(frozen=True)
class VeriBicimi:
    """GK-VT2: birimdeki bir veri adının sonucu (döküm verildiyse)."""

    ad: str
    bicim: str               # BICIM_TEKIL | BICIM_DIZI | BICIM_YAZILMADI
    kaynak: str | None       # yazıldıysa bildirimin kaynağı
    kural: str
    deger_istiyor: bool


@dataclass(frozen=True)
class BirimOnsozu:
    metin: str
    bildirimler: tuple[Bildirim, ...]
    yazilmayan: tuple[tuple[str, str], ...]        # (ad, neden), ada göre sıralı
    veri_kullanimi: tuple[VeriKullanimi, ...]
    cagrilan_adlar: tuple[str, ...] = ()           # birimde `ad(` biçiminde geçen adlar
    veri_bicimleri: tuple[VeriBicimi, ...] = ()    # GK-VT2: döküm verildiyse, veri adı başına

    @property
    def bos(self) -> bool:
        return not self.bildirimler


# ---------------------------------------------------------------------------
# Metin yardımcıları
# ---------------------------------------------------------------------------
def kod_metni(metin: str) -> str:
    """Yorum, dizgi, karakter sabiti ve önişlemci satırlarını aynı uzunlukta boşlukla değiştir.

    Satır sonları korunur; konum hesabı özgün metinle aynı kalır.
    """
    def bosalt(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group())

    return _ONISLEMCI_RE.sub(bosalt, _YORUM_DIZGI_RE.sub(bosalt, metin))


def birim_tanimlari(metin: str, birim: str = "") -> list[Tanim]:
    """Birimin dosya kapsamındaki işlev tanımları; her tanım önündeki `// Address:` ile.

    Birim `// Address:` satırlarında parçalanır (taslak dosyasında her işlevin kendi
    başlığı var); her parçada ``definition_signatures`` (P18) koşar.
    """
    sinirlar = [(m.start(), m.group(1)) for m in _ADRES_SATIRI_RE.finditer(metin)]
    parcalar: list[tuple[str, int | None]] = []
    if not sinirlar:
        parcalar.append((metin, None))
    else:
        parcalar.append((metin[: sinirlar[0][0]], None))
        for i, (bas, adres_metni) in enumerate(sinirlar):
            son = sinirlar[i + 1][0] if i + 1 < len(sinirlar) else len(metin)
            parcalar.append((metin[bas:son], _onaltilik(adres_metni)))
    sonuc: list[Tanim] = []
    for parca, adres in parcalar:
        for ad, imza in definition_signatures(parca):
            sonuc.append(Tanim(ad=ad, imza=imza, adres=adres, birim=birim))
    return sonuc


def _onaltilik(metin: str) -> int | None:
    try:
        return int(metin, 16)
    except (TypeError, ValueError):
        return None


def _ust_duzey_bol(metin: str) -> list[str]:
    """Parametre listesini üst düzey virgüllerden böl."""
    parcalar, derinlik, bas = [], 0, 0
    for i, c in enumerate(metin):
        if c in "([":
            derinlik += 1
        elif c in ")]":
            derinlik -= 1
        elif c == "," and derinlik == 0:
            parcalar.append(metin[bas:i])
            bas = i + 1
    parcalar.append(metin[bas:])
    return [p.strip() for p in parcalar]


def _belirtecler(metin: str) -> list[str]:
    return re.findall(r"[A-Za-z_]\w*|\d+|\.\.\.|\S", metin)


def parametre_tipi(parametre: str) -> str:
    """Parametre bildiriminden adı at: `char *__s` → `char *`; `void (*f)(int)` → `void (*)(int)`."""
    p = parametre.strip()
    if p in ("", "void", "..."):
        return p
    if "(" in p:
        p = re.sub(r"\(\s*(\*+)\s*[A-Za-z_]\w*\s*\)", r"(\1)", p, count=1)
        return " ".join(_belirtecler(p))
    bt = _belirtecler(p)
    # Dizi parametresi: `char buf[16]` → adı `[`'den önceki son tanımlayıcı.
    kes = bt.index("[") if "[" in bt else len(bt)
    on, arka = bt[:kes], bt[kes:]
    adlar = [t for t in on if _AD_RE.fullmatch(t)]
    if len(adlar) >= 2 and _AD_RE.fullmatch(on[-1]) and on[-1] not in C_TIP_SOZCUKLERI:
        on = on[:-1]
    return " ".join(on + arka)


@dataclass(frozen=True)
class Imza:
    donus: str
    parametreler: tuple[str, ...]   # adsız tipler; `(void)` → ()
    degisken: bool                  # `...`

    @property
    def esas(self) -> tuple[str, tuple[str, ...]]:
        """Karşılaştırma anahtarı: dönüş + sabit parametre tipleri (`...` hariç)."""
        return (self.donus, self.parametreler)


def imza_ayristir(imza: str, ad: str) -> Imza | None:
    """Tanım başlığını dönüş tipi + parametre tiplerine ayır; ayrılamazsa None."""
    s = imza.strip()
    if not s.endswith(")"):
        return None
    derinlik = 0
    acilis = -1
    for i in range(len(s) - 1, -1, -1):
        if s[i] == ")":
            derinlik += 1
        elif s[i] == "(":
            derinlik -= 1
            if derinlik == 0:
                acilis = i
                break
    if acilis < 0:
        return None
    on = s[:acilis].rstrip()
    if not on.endswith(ad):
        return None
    donus = " ".join(_belirtecler(on[: len(on) - len(ad)]))
    if not donus:
        return None
    ham = _ust_duzey_bol(s[acilis + 1:-1])
    degisken = bool(ham) and ham[-1] == "..."
    sabit = ham[:-1] if degisken else ham
    tipler = tuple(parametre_tipi(p) for p in sabit)
    if tipler in ((), ("",), ("void",)):
        tipler = ()
    return Imza(donus=donus, parametreler=tipler, degisken=degisken)


def ghidra_tipi(tip: str) -> str:
    """Ghidra döküm tipini C gösterimine indir: `typedef size_t ulong` → `size_t`."""
    t = " ".join(str(tip).split())
    if t.startswith("typedef "):
        parca = t.split()
        if len(parca) >= 2:
            return parca[1]
    return " ".join(_belirtecler(t))


def ghidra_imzasi_bilgili(kayit: Mapping) -> bool:
    """Ghidra'nın imzası bilgi taşıyor mu (öntanım: dönüş `undefined`, parametre yok)."""
    return str(kayit.get("return_type", "undefined")) != "undefined" or bool(kayit.get("parameters"))


def ghidra_imzasi(kayit: Mapping) -> Imza:
    parametreler = sorted(
        (p for p in kayit.get("parameters") or [] if isinstance(p, Mapping)),
        key=lambda p: int(p.get("ordinal", 0)))
    return Imza(
        donus=ghidra_tipi(kayit.get("return_type", "undefined")),
        parametreler=tuple(ghidra_tipi(p.get("type", "")) for p in parametreler),
        degisken=False,
    )


# ---------------------------------------------------------------------------
# GK-C3: tanım ↔ Ghidra imzası — `undefined…` konumları bilgisiz (GK-C3_on_kayit.md §2)
# ---------------------------------------------------------------------------
KONUM_ESIT = "esit"
KONUM_BILGISIZ_BOY = "bilgisiz_boy_esit"       # `undefinedN` ↔ N baytlık tip (derinlik eşit)
KONUM_BILGISIZ_BOYSUZ = "bilgisiz_boysuz"      # çıplak `undefined` (genişlik iddiası yok), derinlik eşit
KONUM_VOID_DEGER = "void_deger"                # dönüşte bir yan `void`, öbürü değil
KONUM_DIZI = "dizi"                            # bir yanda dizi gösterimi
KONUM_ISLEV_ISARETCISI = "islev_isaretcisi"    # tanım tipi işlev işaretçisi
KONUM_DERINLIK_G = "derinlik_g_fazla"          # `undefined8 *` ↔ `uint64_t`
KONUM_DERINLIK_T = "derinlik_t_fazla"          # `undefined8` ↔ `char *`
KONUM_BOY_FARKI = "boy_farki"                  # `undefinedN` ↔ N'den farklı boylu tip
KONUM_BOY_BILINMIYOR = "boy_bilinmiyor"        # tanım tipinin boyu çıkarılamıyor
KONUM_BILGILI_FARK = "bilgili_fark"            # Ghidra tipi `undefined` ailesinden değil
# S-2d hüküm 5 (E; ``gerikurma/S-2d_on_kayit.md`` §6): kilitli `undefined8` yuvasını decompiler yalnız 8 baytlık
# bir tiple gösterir (iki taraf aynı decompile'ın iki görünümü), yani tanımdaki tek düzeyli işaretçi ya da
# `long` / `size_t` … o programda 8 bayttır; veri modeli ayrıca varsayılmaz. Ghidra'da işaretçi ↔ tanımda
# tamsayı (`derinlik_g_fazla`) ve öbür sınıflar çelişki kalır.
KONUM_BILGISIZ_ISARETCI = "bilgisiz_isaretci"  # E1: `undefined8` ↔ tek düzeyli işaretçi (`char *`)
KONUM_BILGISIZ_LP64 = "bilgisiz_lp64"          # E2: `undefined8` ↔ 8 baytlık veri modeli tipi (`long`)
#: E'nin Ghidra tarafı: yalnız tam olarak bu tip (``undefined`` / ``undefined4`` … değil).
E_GHIDRA_TIPI = "undefined8"
#: E2: boyu veri modeline bağlı (``TIP_BOYLARI``'nda olmayan), `undefined8` yuvasında 8 bayt görünen temel tipler.
E2_TEMEL_TIPLER = frozenset({"long", "long int", "signed long", "signed long int", "unsigned long",
                             "unsigned long int", "ulong", "size_t", "ssize_t", "intptr_t", "uintptr_t",
                             "ptrdiff_t", "off_t"})
#: Kuralın çelişki saymadığı konum sınıfları.
BILGISIZ_KONUMLAR = frozenset({KONUM_BILGISIZ_BOY, KONUM_BILGISIZ_BOYSUZ, KONUM_BILGISIZ_ISARETCI,
                               KONUM_BILGISIZ_LP64})

_C3_NITELEYICILER = frozenset({"const", "volatile", "restrict", "__restrict", "__restrict__"})
_UNDEFINED_AILESI_RE = re.compile(r"^undefined(\d*)$")
_DIZI_GOSTERIMI_RE = re.compile(r"\[\s*\d*\s*\]")

#: Yalnız veri modelinden (ILP32 / LP64 / LLP64) bağımsız boylar. `long`, `size_t`, işaretçi,
#: `struct` … YOK: boyları çıkarılamaz, o konum çelişki kalır (ön kayıt §2).
TIP_BOYLARI: Mapping[str, int] = {
    ad: boy for boy, adlar in {
        1: ("char", "signed char", "unsigned char", "int8_t", "uint8_t", "_Bool", "bool", "byte", "sbyte",
            "uchar", "undefined1", "int_least8_t", "uint_least8_t"),
        2: ("short", "short int", "signed short", "signed short int", "unsigned short", "unsigned short int",
            "int16_t", "uint16_t", "word", "sword", "ushort", "wchar16", "undefined2", "int_least16_t",
            "uint_least16_t"),
        4: ("int", "signed", "signed int", "unsigned", "unsigned int", "int32_t", "uint32_t", "dword", "sdword",
            "uint", "wchar32", "float", "undefined4", "int_least32_t", "uint_least32_t"),
        8: ("long long", "long long int", "signed long long", "signed long long int", "unsigned long long",
            "unsigned long long int", "int64_t", "uint64_t", "qword", "sqword", "longlong", "ulonglong",
            "double", "undefined8", "int_least64_t", "uint_least64_t"),
        16: ("__int128", "unsigned __int128"),
    }.items() for ad in adlar
}


def tip_parcalari(tip: str) -> tuple[str, int, bool, bool]:
    """(temel tip, işaretçi derinliği, dizi mi, işlev işaretçisi mi); niteleyiciler atılır."""
    t = " ".join(str(tip).split())
    islev = "(" in t
    dizi = bool(_DIZI_GOSTERIMI_RE.search(t))
    t = _DIZI_GOSTERIMI_RE.sub(" ", t)
    sozcukler = [s for s in _AD_RE.findall(t) if s not in _C3_NITELEYICILER]
    return " ".join(sozcukler), t.count("*"), dizi, islev


def tip_boyu(temel: str, tipler: frozenset[str]) -> int | None:
    """Temel tipin bayt boyu; adı kipte tanımlı değilse ya da tabloda yoksa None (uydurma yok)."""
    adlar = temel.split()
    if not adlar or not all(a in C_TIP_SOZCUKLERI or a in tipler for a in adlar):
        return None
    return TIP_BOYLARI.get(temel)


def konum_karsilastir(tanim_tipi: str, ghidra_tipi_: str, donus: bool, tipler: frozenset[str]) -> str:
    """Tek konumun (dönüş ya da parametre) sınıfı; ``BILGISIZ_KONUMLAR`` dışındakiler çelişkidir."""
    if tanim_tipi == ghidra_tipi_:
        return KONUM_ESIT
    gt, gd, gdizi, _ = tip_parcalari(ghidra_tipi_)
    tt, td, tdizi, tislev = tip_parcalari(tanim_tipi)
    m = _UNDEFINED_AILESI_RE.match(gt)
    t_void = tt == "void" and td == 0
    if m is None:
        if donus and (gt == "void" and gd == 0) != t_void:
            return KONUM_VOID_DEGER
        return KONUM_BILGILI_FARK
    if donus and t_void:
        return KONUM_VOID_DEGER
    if gdizi or tdizi:
        return KONUM_DIZI
    if tislev:
        return KONUM_ISLEV_ISARETCISI
    if not tt:
        return KONUM_BILGILI_FARK
    if gd > td:
        return KONUM_DERINLIK_G
    if gd < td:
        if gt == E_GHIDRA_TIPI and gd == 0 and td == 1:
            return KONUM_BILGISIZ_ISARETCI   # S-2d E1
        return KONUM_DERINLIK_T
    if not m.group(1):
        return KONUM_BILGISIZ_BOYSUZ
    boy = tip_boyu(tt, tipler)
    if boy is None:
        if gt == E_GHIDRA_TIPI and td == 0 and tt in E2_TEMEL_TIPLER:
            return KONUM_BILGISIZ_LP64       # S-2d E2
        return KONUM_BOY_BILINMIYOR
    return KONUM_BILGISIZ_BOY if boy == int(m.group(1)) else KONUM_BOY_FARKI


def imza_uyumu(tanim: Imza, ghidra: Imza, tipler: frozenset[str]) -> tuple[bool, tuple[str, ...]]:
    """Tanım ↔ Ghidra imzası uyumlu mu; uyumluysa bilgisiz sayılan konumların sınıfları.

    Parametre sayısı farkı her zaman çelişkidir. Farklı her konum ``BILGISIZ_KONUMLAR``'da olmalı.
    """
    if len(tanim.parametreler) != len(ghidra.parametreler):
        return False, ()
    siniflar = []
    for i, (t, g) in enumerate(zip((tanim.donus, *tanim.parametreler), (ghidra.donus, *ghidra.parametreler))):
        s = konum_karsilastir(t, g, i == 0, tipler)
        if s == KONUM_ESIT:
            continue
        if s not in BILGISIZ_KONUMLAR:
            return False, ()
        siniflar.append(s)
    return True, tuple(siniflar)


def imzadaki_tip_adlari(imza: str, ad: str) -> tuple[str, ...]:
    """Bildirimde geçen tip adları (anahtar sözcükler, işlev adı ve parametre adları hariç).

    `struct X` / `union X` / `enum X` etiketleri `struct X` biçiminde döner.
    """
    ayrik = imza_ayristir(imza, ad)
    if ayrik is None:
        return ()
    parcalar = [ayrik.donus, *ayrik.parametreler]
    adlar: list[str] = []
    for parca in parcalar:
        bt = _belirtecler(parca)
        i = 0
        while i < len(bt):
            t = bt[i]
            if t in _ETIKET_SOZCUKLERI and i + 1 < len(bt) and _AD_RE.fullmatch(bt[i + 1]):
                adlar.append(f"{t} {bt[i + 1]}")
                i += 2
                continue
            if _AD_RE.fullmatch(t) and t not in C_TIP_SOZCUKLERI:
                adlar.append(t)
            i += 1
    return tuple(sorted(set(adlar)))


# ---------------------------------------------------------------------------
# Evren
# ---------------------------------------------------------------------------
def _nitelikli_mi(ad: str, imza: str) -> bool:
    return re.search(r"(?:::|~)\s*%s\s*\(" % re.escape(ad), imza) is not None


def evren_kur(
    birimler: Mapping[str, str],
    ghidra_islevleri: Iterable[Mapping],
    semboller: Iterable[Mapping],
    bilinen_tipler: Iterable[str],
    imza_tablosu: Callable[[str, frozenset[str]], Any] | None = None,
    veri_dokumu: Mapping | None = None,
) -> Evren:
    """Projenin bildirim evreni.

    ``birimler``: birim anahtarı → metin (bütün ``.c`` birimleri).
    ``ghidra_islevleri``: ``static/ghidra_functions.json`` ``functions`` listesi.
    ``semboller``: ``static/symbols.json`` ``symbols`` listesi.
    ``bilinen_tipler``: bildirimin yazılacağı kipte tanımlı tip adları
    (`struct X` biçimi dahil); dışındaki bir tipi anan bildirim yazılmaz.
    ``imza_tablosu``: GK-KT; ``(koddaki ad, bilinen tipler) → TabloCevabi | None``
    (``imza_tablosu.Arayici``). Yalnız ``imza_bilinmiyor`` kararında sorulur; öntanım
    ``None`` = kapalı (önsöz bugünküyle aynı).
    ``veri_dokumu``: GK-VT2; ``static/ghidra_data.json``'un içeriği (sözlük). Verilirse veri
    adları birimlerde taranır ve her ad için ``VeriKarari`` kurulur; öntanım ``None`` =
    kapalı (veri bildirimi bugünkü biçim, önsöz bayt eşit).
    """
    tipler = frozenset(bilinen_tipler)
    semboller = list(semboller)   # GK-VT3: iki kez okunur (veri adları + içe aktarılan veri)
    tanimlar: dict[str, list[Tanim]] = {}
    for anahtar in sorted(birimler):
        for t in birim_tanimlari(birimler[anahtar], anahtar):
            tanimlar.setdefault(t.ad, []).append(t)

    adrese: dict[int, Mapping] = {}
    ada: dict[str, list[Mapping]] = {}
    for k in ghidra_islevleri:
        if not isinstance(k, Mapping):
            continue
        a = _onaltilik(str(k.get("address", "")))
        if a is not None and a not in adrese:
            adrese[a] = k
        ada.setdefault(str(k.get("name", "")), []).append(k)

    kararlar: dict[str, IslevKarari] = {}
    for ad in sorted(tanimlar):
        kararlar[ad] = _islev_karari(ad, tanimlar[ad], adrese, ada, tipler, imza_tablosu)

    ghidra_disi = 0
    for ad in sorted(ada):
        if ad and ad not in kararlar:
            ghidra_disi += 1
            # Ghidra listesinde var, projede tanımı yok: döküm `...`'yı taşımıyor,
            # tek başına bildirim kaynağı sayılmaz (yazılmaz, sayılır).
            kararlar[ad] = IslevKarari(ad=ad, kaynak="", bildirim=None, neden=NEDEN_KAYNAK_YOK)

    islev_adlari = set(kararlar)
    veri: set[str] = set()
    for s in semboller:
        if not isinstance(s, Mapping):
            continue
        ad = str(s.get("name", "") or "")
        if not _AD_RE.fullmatch(ad):
            continue
        adaylar = {ad}
        if ad.startswith("_") and len(ad) > 1:   # Mach-O: `_ad` simgesi C'de `ad`
            adaylar.add(ad[1:])
        if adaylar & islev_adlari:
            continue
        veri |= {a for a in adaylar if a not in C_ANAHTAR_SOZCUKLER and a not in tipler}
    evren = Evren(
        islevler=kararlar, veri_adlari=frozenset(veri), bilinen_tipler=tipler,
        tanim_sayisi=sum(len(v) for v in tanimlar.values()), ghidra_disi_ad=ghidra_disi,
        veri_tablosu=veri_tablosu_kur(semboller, frozenset(veri), islev_adlari, tipler, imza_tablosu),
    )
    if veri_dokumu is None:
        return evren
    return dataclasses.replace(
        evren, veri_kararlari=veri_kararlari_kur(birimler, evren, veri_dokumu),
        veri_dokumu_durumu=str(veri_dokumu.get("durum", "")))


def veri_tablosu_kur(semboller: Iterable[Mapping], veri_adlari: frozenset[str], islev_adlari: Iterable[str],
                     tipler: frozenset[str], imza_tablosu: Any) -> dict[str, Any]:
    """GK-VT3: koddaki veri yazımı → veri tablosunun cevabı (ön kayıt §2 madde 1–3).

    Yalnız içe aktarılan (``U``) simgeler; aynı ad programda ``U`` dışı türle de varsa simge ve
    yazım kural dışı (programın kendi verisi). Yazım adayları simge, ``_`` + simge, simge[1:];
    eşlemeyi ve tabloyu çağıranın aracı (``imza_tablosu.Arayici.veri``; biçime bağlı) verir.
    Bir yazım birden çok farklı kayda eşleniyorsa yazılmaz. Araç ``veri`` arayüzü taşımıyorsa boş.
    """
    sorgu = getattr(imza_tablosu, "veri", None)
    if sorgu is None:
        return {}
    ice: set[str] = set()
    tanimli: set[str] = set()
    for s in semboller:
        if not isinstance(s, Mapping):
            continue
        ad = str(s.get("name", "") or "")
        if _AD_RE.fullmatch(ad):
            (ice if s.get("type") == "U" else tanimli).add(ad)
    islevler = frozenset(islev_adlari)
    adaylar: dict[str, dict[str, Any]] = {}
    for simge in sorted(ice - tanimli - islevler):
        for yazim in sorted({simge, "_" + simge, simge[1:]}):
            if not yazim or yazim in tanimli or yazim in islevler:
                continue
            if yazim not in veri_adlari and not (yazim.startswith("_") and yazim[1:] in veri_adlari):
                continue   # önsözün `ust_veri` dalının görmediği yazım (`_veri_adi_mi`)
            cevap = sorgu(yazim, simge, tipler)
            if cevap is not None:
                adaylar.setdefault(yazim, {})[cevap.kayit.ad] = cevap
    return {y: next(iter(c.values())) for y, c in sorted(adaylar.items()) if len(c) == 1}


# ---------------------------------------------------------------------------
# GK-VT2: veri dökümünden bildirim
# ---------------------------------------------------------------------------
def veri_dokumu_indeksi(veri_dokumu: Mapping) -> dict[str, list[Mapping]]:
    """Döküm kayıtları ``ad`` → kayıtlar (döküm sırasında)."""
    indeks: dict[str, list[Mapping]] = {}
    for k in veri_dokumu.get("kayitlar") or []:
        if isinstance(k, Mapping) and k.get("ad"):
            indeks.setdefault(str(k["ad"]), []).append(k)
    return indeks


def _kayit_imzasi(k: Mapping) -> tuple:
    gen = k.get("erisim_genislikleri") or {}
    return (k.get("tur"), k.get("boyut"), k.get("tip"), k.get("oge_tipi"),
            tuple(sorted((y, tuple(sorted((gen.get(y) or {}).items()))) for y in ("okuma", "yazma"))))


def dokum_kaydi(ad: str, indeks: Mapping[str, list[Mapping]]) -> tuple[str, Mapping | None]:
    """Önsöz adının döküm kaydı: önce birebir, yoksa `_` öneki atılarak (GK-VT1 notu 1)."""
    if ad in indeks:
        eslesme, kayitlar = ESLESME_BIREBIR, indeks[ad]
    elif ad.startswith("_") and ad[1:] in indeks:
        eslesme, kayitlar = ESLESME_ONEK, indeks[ad[1:]]
    else:
        return ESLESME_YOK, None
    if len({_kayit_imzasi(k) for k in kayitlar}) > 1:
        return ESLESME_COK_KAYIT, None
    return eslesme, kayitlar[0]


def dizi_tipli(kayit: Mapping | None) -> bool:
    """Kaydın tipi dizi mi (`dizi`, `dizgi` ya da `X[N]` gösterimi)."""
    if kayit is None:
        return False
    return kayit.get("tur") in ("dizi", "dizgi") or bool(_DIZI_TIPI_RE.match(str(kayit.get("tip") or "")))


def dokum_c_tipi(tip: str | None, tipler: frozenset[str]) -> str | None:
    """Ghidra tip gösterimi → kipte yazılabilen C tipi; çözülemezse None (uydurma yok).

    Yalnız düz biçim: adlar (+ sondaki `*`'lar). Her ad C tip sözcüğü ya da kipin tip
    kümesinde olmalı. Ghidra'nın genel işaretçisi (`pointer`) → `undefined *`.
    """
    t = " ".join(str(tip or "").split())
    if t == GENEL_ISARETCI:
        t = "undefined *"
    if not t or not _BASIT_TIP_RE.match(t):
        return None
    adlar = re.findall(r"[A-Za-z_]\w*", t)
    if any(a not in C_TIP_SOZCUKLERI and a not in tipler for a in adlar):
        return None
    yildiz = t.count("*")
    return " ".join(adlar) + (" " + "*" * yildiz if yildiz else "")


def _dizi_ogesi(kayit: Mapping, tipler: frozenset[str]) -> str | None:
    if kayit.get("tur") == "dizgi":
        return "char" if str(kayit.get("tip")) in _DIZGI_TIPLERI else None
    if kayit.get("tur") == "dizi" and kayit.get("oge_tipi"):
        return dokum_c_tipi(str(kayit["oge_tipi"]), tipler)
    m = _DIZI_TIPI_RE.match(str(kayit.get("tip") or ""))
    return dokum_c_tipi(m.group(1), tipler) if m else None


def veri_satiri(tip: str, ad: str, dizi: bool) -> str:
    ek = "[]" if dizi else ""
    return f"extern {tip}{ad}{ek};" if tip.endswith("*") else f"extern {tip} {ad}{ek};"


def _tekil_tipi(eslesme: str, kayit: Mapping | None, tipler: frozenset[str]) -> tuple[str | None, str | None, str]:
    """(C tipi, kaynak, neden): tekil bildirim yazılabiliyorsa tipi ve kaynağı; yoksa nedeni."""
    if kayit is None:
        return None, None, {ESLESME_COK_KAYIT: "cok_kayit"}.get(eslesme, "kayit_yok")
    tur = kayit.get("tur")
    boyut = kayit.get("boyut")
    if tur != "tanimsiz":
        if eslesme != ESLESME_BIREBIR:
            return None, None, "onek_tanimli"
        tip = dokum_c_tipi(kayit.get("tip"), tipler)
        return (tip, KAYNAK_DOKUM_TIPLI, "") if tip else (None, None, "tip_cozulmez")
    if boyut is not None:
        if eslesme != ESLESME_BIREBIR:
            return None, None, "onek_tanimli"
        tip = f"undefined{boyut}"
        if boyut in UNDEFINED_BOYLARI and str(kayit.get("tip")) == tip and tip in tipler:
            return tip, KAYNAK_DOKUM_BOYLU, ""
        return None, None, "boyut_kapsam_disi"
    gen = kayit.get("erisim_genislikleri") or {}
    genislikler = {int(g) for y in ("okuma", "yazma") for g in (gen.get(y) or {})}
    if not genislikler:
        return None, None, "erisim_yok"
    if len(genislikler) > 1:
        return None, None, "erisim_cok"
    (n,) = genislikler
    tip = f"undefined{n}"
    if n in UNDEFINED_BOYLARI and tip in tipler:
        return tip, KAYNAK_DOKUM_ERISIM, ""
    return None, None, "erisim_kapsam_disi"


def veri_karari(ad: str, veri_dokumu: Mapping, indeks: Mapping[str, list[Mapping]],
                tipler: frozenset[str], deger_var: bool, karisik: bool = False) -> VeriKarari:
    """Bir veri adının kararı (karar tablosu, GK-VT2_on_kayit.md §2)."""
    eski = VERI_BICIMI.format(ad=ad)
    if veri_dokumu.get("durum") != "tamam":
        return VeriKarari(ad=ad, eslesme=ESLESME_KESILDI, tur=None, tip=None, kural="kesildi",
                          deger_satiri=eski, deger_kaynagi=None, adres_satiri=eski, adres_kaynagi=None,
                          dizin_deger=False, neden="kesildi", karisik=karisik)
    eslesme, kayit = dokum_kaydi(ad, indeks)
    tur = None if kayit is None else kayit.get("tur")
    tip_g = None if kayit is None else kayit.get("tip")
    ortak = dict(ad=ad, eslesme=eslesme, tur=tur, tip=tip_g, karisik=karisik)
    if eslesme == ESLESME_BIREBIR and dizi_tipli(kayit):
        assert kayit is not None
        oge = _dizi_ogesi(kayit, tipler)
        if oge is None:   # 1b: dizi, öğe tipi kipte çözülmüyor → bugünkü satır
            return VeriKarari(**ortak, kural="1b", deger_satiri=eski, deger_kaynagi=None,
                              adres_satiri=eski, adres_kaynagi=None, dizin_deger=False, neden="tip_cozulmez")
        satir = veri_satiri(oge, ad, True)
        return VeriKarari(**ortak, kural="1", deger_satiri=satir, deger_kaynagi=KAYNAK_DOKUM_TIPLI,
                          adres_satiri=satir, adres_kaynagi=KAYNAK_DOKUM_TIPLI, dizin_deger=False)
    tip, kaynak, neden = _tekil_tipi(eslesme, kayit, tipler)
    dizin_deger = kayit is not None
    if deger_var:
        if tip is not None:
            satir = veri_satiri(tip, ad, False)
            kural = {KAYNAK_DOKUM_TIPLI: "2", KAYNAK_DOKUM_BOYLU: "3", KAYNAK_DOKUM_ERISIM: "4"}[kaynak]
            return VeriKarari(**ortak, kural=kural, deger_satiri=satir, deger_kaynagi=kaynak,
                              adres_satiri=satir, adres_kaynagi=kaynak, dizin_deger=dizin_deger)
        return VeriKarari(**ortak, kural="7", deger_satiri=None, deger_kaynagi=None,
                          adres_satiri=eski, adres_kaynagi=None, dizin_deger=dizin_deger, neden=neden)
    if tip is not None and kaynak in (KAYNAK_DOKUM_TIPLI, KAYNAK_DOKUM_BOYLU):
        satir = veri_satiri(tip, ad, True)
        return VeriKarari(**ortak, kural="5", deger_satiri=satir, deger_kaynagi=kaynak,
                          adres_satiri=satir, adres_kaynagi=kaynak, dizin_deger=dizin_deger)
    return VeriKarari(**ortak, kural="6", deger_satiri=eski, deger_kaynagi=None, adres_satiri=eski,
                      adres_kaynagi=None, dizin_deger=dizin_deger, neden=neden or "erisim_degersiz")


def veri_kararlari_kur(birimler: Mapping[str, str], evren: Evren,
                       veri_dokumu: Mapping) -> dict[str, VeriKarari]:
    """Projenin bütün birimlerinde veri adlarının kullanımı toplanır; ad başına tek karar."""
    indeks = veri_dokumu_indeksi(veri_dokumu)
    kullanimlar: dict[str, list[VeriKullanimi]] = {}
    for anahtar in sorted(birimler):
        for v in birim_onsozu(birimler[anahtar], evren).veri_kullanimi:
            kullanimlar.setdefault(v.ad, []).append(v)
    sonuc: dict[str, VeriKarari] = {}
    for ad in sorted(kullanimlar):
        eslesme, kayit = dokum_kaydi(ad, indeks)
        dizin_deger = kayit is not None and not dizi_tipli(kayit)
        istekler = [v.deger > 0 or (dizin_deger and v.dizin > 0) for v in kullanimlar[ad]]
        sonuc[ad] = veri_karari(ad, veri_dokumu, indeks, evren.bilinen_tipler, any(istekler),
                                karisik=any(istekler) and not all(istekler))
    isaret = isaret_girdisi(veri_dokumu)
    if isaret is not None and veri_dokumu.get("durum") == "tamam":
        kanit = isaret_kanitlari(birimler, isaret.get("yuvalar") or {})
        for ad in sorted(sonuc):
            sonuc[ad] = isaret_uygula(sonuc[ad], indeks, kanit, evren.bilinen_tipler)
    return sonuc


# ---------------------------------------------------------------------------
# V-İ: `dokum_boylu` veri bildiriminin işareti (ön kayıt gerikurma/V-I_on_kayit.md §2)
# ---------------------------------------------------------------------------
#: Çağıranın (``geri_kurma`` adımı, ölçüm kolu) veri dökümüne eklediği anahtar: ``{"kip": ..., "yuvalar": ...}``.
#: Anahtar yoksa (öntanım) önsöz bugünküyle bayt eşittir. ``yuvalar``: GOT / ``__got`` yuva adresi → hedef adres
#: (``veri_birimi.ikili_oku``'nun program içi yuvaları); yoksa yalnız doğrudan adresleme izlenir.
ISARET_ANAHTARI = "_vi_isaret"
ISARET_KAPALI = "kapali"
ISARET_KANIT = "kanit"
ISARET_DEGERLERI = (ISARET_KAPALI, ISARET_KANIT)
KAYNAK_DOKUM_ISARETLI = "dokum_boylu_isaretli"   # `undefinedN` → işaretli N baytlık tip (makine kanıtıyla)
KURAL_ISARETLI = "3i"
#: `undefinedN`'in işaretli karşılığı (types.h'de tanımlı olmalı; değilse kural ateşlemez).
ISARETLI_KARSILIK = {"undefined1": "int8_t", "undefined2": "int16_t", "undefined4": "int32_t", "undefined8": "int64_t"}
ISARETLI = "isaretli"
ISARETSIZ = "isaretsiz"
KARISIK = "karisik"
IZSIZ = "izsiz"

_DOKUM_BASI = "// --- DISASSEMBLY"
_KOMUT_RE = re.compile(r"^// [0-9a-fA-F]{6,16}  (\S+)(?:[ \t]+(.*?))?[ \t]*$", re.MULTILINE)
_ISARETLI_KOSUL = frozenset({"gt", "le", "lt", "ge"})
_ISARETSIZ_KOSUL = frozenset({"hi", "ls", "hs", "lo", "cs", "cc"})
_KOSULLU_SECIM = frozenset({"cset", "csetm", "csel", "csinc", "csinv", "csneg", "ccmp", "ccmn", "cinc", "cneg"})
_YAZMAC_RE = re.compile(r"^([wx])(\d+)$")
_SAYI_RE = r"(-?(?:0x[0-9a-fA-F]+|\d+))"
_YUKLEME_RE = re.compile(r"^([wx])(\d+),\[x(\d+)(?:,#" + _SAYI_RE + r")?\]$")
_ADD_RE = re.compile(r"^x(\d+),x(\d+),#" + _SAYI_RE + r"$")
_ADRP_RE = re.compile(r"^x(\d+),(0x[0-9a-fA-F]+)$")
#: Yükleme komutu → genişletmenin işareti (``ldr`` / ``ldur``: genişletme yok, kanıt değil).
_YUKLEMELER = {"ldr": None, "ldur": None, "ldrsw": ISARETLI, "ldrsb": ISARETLI, "ldrsh": ISARETLI,
               "ldursw": ISARETLI, "ldursb": ISARETLI, "ldursh": ISARETLI,
               "ldrb": ISARETSIZ, "ldrh": ISARETSIZ, "ldurb": ISARETSIZ, "ldurh": ISARETSIZ}
#: Kaynak yazmacı işaretle yorumlayan komutlar (hedef yazmacı yazar).
_ISARETLI_ISLEM = {"asr": ISARETLI, "sdiv": ISARETLI, "sxtw": ISARETLI, "sxtb": ISARETLI, "sxth": ISARETLI,
                   "scvtf": ISARETLI, "smull": ISARETLI, "smulh": ISARETLI,
                   "lsr": ISARETSIZ, "udiv": ISARETSIZ, "uxtb": ISARETSIZ, "uxth": ISARETSIZ,
                   "ucvtf": ISARETSIZ, "umull": ISARETSIZ, "umulh": ISARETSIZ}
#: Hedef yazmaç yazmayan komutlar (ilk işlenen okunur).
_YAZMAYAN = frozenset({"cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "ccmp", "ccmn", "prfm", "b", "bl", "br",
                       "blr", "ret", "nop", "paciasp", "autiasp", "bti", "hint", "dmb", "dsb", "isb"})
_CAGRI_BOZAR = tuple(range(19))   # AAPCS64: x0–x18 çağrıda bozulur


def isaret_girdisi(veri_dokumu: Mapping | None) -> Mapping | None:
    """Döküme eklenen V-İ girdisi; kip ``kanit`` değilse None (kural kapalı)."""
    if not veri_dokumu:
        return None
    g = veri_dokumu.get(ISARET_ANAHTARI)
    if not isinstance(g, Mapping) or g.get("kip") != ISARET_KANIT:
        return None
    return g


def _sayi(metin: str) -> int:
    return -int(metin[1:], 0) if metin.startswith("-") else int(metin, 0)


def kosul_sinifi(komut: str, islenen: str) -> str | None:
    """Koşullu komutun işaret sınıfı (ARM64): işaretli / işaretsiz / None (eşitlik, koşulsuz, başka)."""
    if komut.startswith("b."):
        k = komut[2:]
    elif komut in _KOSULLU_SECIM:
        k = islenen.rsplit(",", 1)[-1] if islenen else ""
    else:
        return None
    if k in _ISARETLI_KOSUL:
        return ISARETLI
    if k in _ISARETSIZ_KOSUL:
        return ISARETSIZ
    return None


def komut_dokumu(metin: str) -> list[list[tuple[str, str]]]:
    """Birimin `// --- DISASSEMBLY` bloklarındaki komutlar (blok başına liste; işlenen boşluksuz)."""
    bloklar: list[list[tuple[str, str]]] = []
    parcalar = metin.split(_DOKUM_BASI)
    for parca in parcalar[1:]:
        komutlar = []
        for satir in parca.splitlines()[1:]:
            m = _KOMUT_RE.match(satir.strip())
            if m is None:
                if satir.strip() and not satir.lstrip().startswith("//"):
                    break   # blok bitti (kod satırı)
                continue
            komutlar.append((m.group(1).lower(), (m.group(2) or "").replace(" ", "").lower()))
        bloklar.append(komutlar)
    return bloklar


def blok_kanitlari(komutlar: list[tuple[str, str]], yuvalar: Mapping[int, int]) -> list[tuple[int, str]]:
    """Tek komut bloğu: (veri adresi, işaret sınıfı) kanıtları — doğrusal yazmaç izi (ARM64).

    İzlenen: ``adrp`` / ``add #`` ile kurulan adres, GOT yuvasından yüklenen işaretçi (``yuvalar``), o adresten
    yüklenen değer. Kanıt: değerin ``cmp`` / ``cmn`` sonrası koşullu komutu, işaret bitinin sınanması
    (``tbz`` / ``tbnz`` #31 / #63), işaretle genişleten / sıfırla genişleten yükleme, işaretli / işaretsiz işlem.
    Çağrı x0–x18'i, koşulsuz dal değer yazmaçlarını siler."""
    adres: dict[int, int] = {}    # yazmaç → gösterdiği adres
    deger: dict[int, int] = {}    # yazmaç → değerini taşıdığı veri adresi
    kanit: list[tuple[int, str]] = []

    def sil(n: int) -> None:
        adres.pop(n, None)
        deger.pop(n, None)

    def yazmac(x: str) -> int | None:
        m = _YAZMAC_RE.match(x)
        return int(m.group(2)) if m else None

    for i, (k, isl) in enumerate(komutlar):
        ops = isl.split(",") if isl else []
        if k == "adrp":
            m = _ADRP_RE.match(isl)
            if m:
                sil(int(m.group(1)))
                adres[int(m.group(1))] = int(m.group(2), 16)
                continue
        if k == "add":
            m = _ADD_RE.match(isl)
            if m:
                hedef, kaynak, ek = int(m.group(1)), int(m.group(2)), _sayi(m.group(3))
                taban = adres.get(kaynak)
                sil(hedef)
                if taban is not None:
                    adres[hedef] = taban + ek
                continue
        if k in _YUKLEMELER:
            m = _YUKLEME_RE.match(isl)
            if m:
                hedef, taban_y = int(m.group(2)), int(m.group(3))
                taban = adres.get(taban_y)
                sil(hedef)
                if taban is not None:
                    a = taban + (_sayi(m.group(4)) if m.group(4) else 0)
                    if k == "ldr" and m.group(1) == "x" and a in yuvalar:
                        adres[hedef] = yuvalar[a]
                    else:
                        deger[hedef] = a
                        if _YUKLEMELER[k] is not None:
                            kanit.append((a, _YUKLEMELER[k]))
                continue
        if k in ("cmp", "cmn") and len(ops) >= 2:
            sinif = kosul_sinifi(*komutlar[i + 1]) if i + 1 < len(komutlar) else None
            if sinif is not None:
                for x in ops[:2]:
                    n = yazmac(x)
                    if n is not None and n in deger:
                        kanit.append((deger[n], sinif))
            continue
        if k in ("tbz", "tbnz") and len(ops) >= 2:
            n = yazmac(ops[0])
            if n is not None and n in deger and ops[1] in ("#0x1f", "#31", "#0x3f", "#63"):
                kanit.append((deger[n], ISARETLI))
            continue
        if k in ("bl", "blr"):
            for n in _CAGRI_BOZAR:
                sil(n)
            continue
        if k in ("b", "br", "ret"):
            deger.clear()
            continue
        if k == "mov" and len(ops) == 2:
            h, s = yazmac(ops[0]), yazmac(ops[1])
            if h is not None:
                kopya_a, kopya_d = adres.get(s) if s is not None else None, deger.get(s) if s is not None else None
                sil(h)
                if kopya_a is not None:
                    adres[h] = kopya_a
                if kopya_d is not None:
                    deger[h] = kopya_d
            continue
        if k in _ISARETLI_ISLEM and len(ops) >= 2:
            for x in ops[1:3]:
                n = yazmac(x)
                if n is not None and n in deger:
                    kanit.append((deger[n], _ISARETLI_ISLEM[k]))
        if k in _YAZMAYAN or k.startswith("b.") or k.startswith("st"):
            continue
        # öbür komutlar: ilk işlenen (ve `ldp` ikincisi) yazılır
        for x in ops[: 2 if k.startswith("ldp") else 1]:
            n = yazmac(x)
            if n is not None:
                sil(n)
    return kanit


def isaret_kanitlari(birimler: Mapping[str, str], yuvalar: Mapping[int, int]) -> dict[int, collections.Counter]:
    """Projenin bütün birimlerinin komut dökümlerinden veri adresi → {işaretli: n, işaretsiz: n}."""
    sonuc: dict[int, collections.Counter] = {}
    yuva = {int(a): int(h) for a, h in yuvalar.items()}
    for anahtar in sorted(birimler):
        for blok in komut_dokumu(birimler[anahtar]):
            for a, s in blok_kanitlari(blok, yuva):
                sonuc.setdefault(a, collections.Counter())[s] += 1
    return sonuc


def isaret_karari(sayac: Mapping[str, int] | None) -> str:
    """Karar tablosu (ön kayıt §2, kural (a)): kanıtın hepsi işaretli → işaretli; hepsi işaretsiz → işaretsiz;
    ikisi de → karışık (bugünkü yazım kalır); kanıt yok → izsiz (bugünkü yazım kalır)."""
    i = (sayac or {}).get(ISARETLI, 0)
    u = (sayac or {}).get(ISARETSIZ, 0)
    if i and u:
        return KARISIK
    if i:
        return ISARETLI
    if u:
        return ISARETSIZ
    return IZSIZ


def isaret_uygula(karar: VeriKarari, indeks: Mapping[str, list[Mapping]], kanit: Mapping[int, Mapping[str, int]],
                  tipler: frozenset[str]) -> VeriKarari:
    """Kural 3 (`dokum_boylu`, değer olarak kullanılan tekil bildirim) kararını makine kanıtıyla işaretliye çevir.

    Yalnız kanıtın hepsi işaretliyse ve işaretli karşılık tip kipte tanımlıysa; öbür her durumda karar aynen."""
    if karar.kural != "3" or karar.deger_kaynagi != KAYNAK_DOKUM_BOYLU or karar.eslesme != ESLESME_BIREBIR:
        return karar
    _, kayit = dokum_kaydi(karar.ad, indeks)
    adres = _onaltilik(str((kayit or {}).get("adres", "")))
    tip = ISARETLI_KARSILIK.get(str(karar.tip))
    if adres is None or tip is None or tip not in tipler:
        return karar
    if isaret_karari(kanit.get(adres)) != ISARETLI:
        return karar
    satir = veri_satiri(tip, karar.ad, False)
    return dataclasses.replace(karar, kural=KURAL_ISARETLI, deger_satiri=satir, deger_kaynagi=KAYNAK_DOKUM_ISARETLI,
                               adres_satiri=satir, adres_kaynagi=KAYNAK_DOKUM_ISARETLI)


def _islev_karari(
    ad: str, tanimlar: list[Tanim], adrese: Mapping[int, Mapping],
    ada: Mapping[str, list[Mapping]], tipler: frozenset[str],
    imza_tablosu: Callable[[str, frozenset[str]], Any] | None = None,
) -> IslevKarari:
    def yazilmaz(neden: str, kaynak: str = "", eksik: tuple[str, ...] = ()) -> IslevKarari:
        return IslevKarari(ad=ad, kaynak=kaynak, bildirim=None, neden=neden, tip_eksik=eksik)

    if any(_nitelikli_mi(ad, t.imza) for t in tanimlar):
        return yazilmaz(NEDEN_NITELIKLI_AD)
    ayrik = [imza_ayristir(t.imza, ad) for t in tanimlar]
    if any(a is None for a in ayrik):
        return yazilmaz(NEDEN_KAYNAK_YOK)
    esaslar = {(a.esas, a.degisken) for a in ayrik if a is not None}
    if len(esaslar) > 1:
        return yazilmaz(NEDEN_CELISKI, KAYNAK_TANIM)

    # Ghidra kaydı: tanımın adresindeki kayıt; adres yoksa ada göre kayıtlar.
    kayitlar: list[Mapping] = []
    for t in tanimlar:
        if t.adres is not None and t.adres in adrese:
            kayitlar.append(adrese[t.adres])
    if not kayitlar:
        kayitlar = list(ada.get(ad, []))
    taslak = bool(kayitlar) and all(bool(k.get("is_thunk")) for k in kayitlar)
    bilgili = [k for k in kayitlar if ghidra_imzasi_bilgili(k)]
    tanim_imzasi = ayrik[0]
    assert tanim_imzasi is not None
    bilgisiz: tuple[str, ...] = ()
    if bilgili:
        ghidra_esaslari = {ghidra_imzasi(k).esas for k in bilgili}
        if len(ghidra_esaslari) > 1:
            return yazilmaz(NEDEN_CELISKI, KAYNAK_GHIDRA if taslak else KAYNAK_TANIM)
        if tanim_imzasi.esas not in ghidra_esaslari:
            # GK-C3: Ghidra'nın `undefined…` konumu tip iddiası değildir; yalnız bilgisiz
            # konumlardan oluşan fark çelişki sayılmaz (kural: GK-C3_on_kayit.md §2).
            uyumlu, bilgisiz = imza_uyumu(tanim_imzasi, ghidra_imzasi(bilgili[0]), tipler)
            if not uyumlu:
                return yazilmaz(NEDEN_CELISKI, KAYNAK_GHIDRA if taslak else KAYNAK_TANIM)
    kaynak = KAYNAK_TANIM
    if taslak:
        if not bilgili:
            # GK-KT bağlanma noktası: Ghidra imzayı bilmiyor; belgeli tablo kaydı varsa
            # bildirim tablodan yazılır (tip kuralı tablonun cevabında), yoksa eskisi gibi.
            cevap = imza_tablosu(ad, tipler) if imza_tablosu is not None else None
            if cevap is None:
                return yazilmaz(NEDEN_IMZA_BILINMIYOR, KAYNAK_GHIDRA)
            if cevap.tip_eksik:
                return yazilmaz(NEDEN_TIP_EKSIK, KAYNAK_IMZA_TABLOSU, tuple(cevap.tip_eksik))
            return IslevKarari(ad=ad, kaynak=KAYNAK_IMZA_TABLOSU, bildirim=cevap.satir, neden=None)
        # GK-C3: çelişki bilgisiz konumlarla kalktıysa bildirimin kaynağı tanımdır, Ghidra'nın imzası değil.
        kaynak = KAYNAK_TANIM if bilgisiz else KAYNAK_GHIDRA
    imza = tanimlar[0].imza
    eksik = tuple(a for a in imzadaki_tip_adlari(imza, ad) if a not in tipler)
    if eksik:
        return dataclasses.replace(yazilmaz(NEDEN_TIP_EKSIK, kaynak, eksik), bilgisiz_konumlar=bilgisiz)
    return IslevKarari(ad=ad, kaynak=kaynak, bildirim=f"{imza};", neden=None, bilgisiz_konumlar=bilgisiz)


# ---------------------------------------------------------------------------
# Birim önsözü
# ---------------------------------------------------------------------------
def _veri_adi_mi(ad: str, evren: Evren) -> str | None:
    """Ad bir veri simgesiyse kaynağı; değilse None."""
    if _VERI_ADI_RE.match(ad):
        return KAYNAK_VERI_ADI
    if ad in evren.veri_adlari:
        return KAYNAK_UST_VERI
    if ad.startswith("_") and ad[1:] in evren.veri_adlari:   # Ghidra'nın örtüşme öneki
        return KAYNAK_UST_VERI
    return None


def _onceki_karakter(kod: str, i: int) -> tuple[str, int]:
    j = i - 1
    while j >= 0 and kod[j] in " \t\r\n":
        j -= 1
    return (kod[j] if j >= 0 else ""), j


def _sonraki_karakter(kod: str, i: int) -> str:
    j = i
    while j < len(kod) and kod[j] in " \t\r\n":
        j += 1
    return kod[j] if j < len(kod) else ""


def birim_onsozu(metin: str, evren: Evren) -> BirimOnsozu:
    """Birimin önsözü: kullandığı adların bildirimleri (ada göre sıralı)."""
    kod = kod_metni(metin)
    kullanim: dict[str, list[tuple[int, int]]] = {}
    cagrilan: set[str] = set()
    for m in _BELIRTEC_RE.finditer(kod):
        ad = m.group()
        if ad in C_ANAHTAR_SOZCUKLER:
            continue
        onceki, j = _onceki_karakter(kod, m.start())
        if onceki == "." or (onceki == ">" and j > 0 and kod[j - 1] == "-"):
            continue   # üye adı
        if m.start() > 0 and (kod[m.start() - 1].isdigit()):
            continue   # sayı sonekinin parçası değil (ör. 0x10ULL zaten tek belirteç)
        kullanim.setdefault(ad, []).append((m.start(), m.end()))
        if _sonraki_karakter(kod, m.end()) == "(":
            cagrilan.add(ad)

    bildirimler: list[Bildirim] = []
    yazilmayan: list[tuple[str, str]] = []
    veri_kullanimi: list[VeriKullanimi] = []
    veri_bicimleri: list[VeriBicimi] = []
    for ad in sorted(kullanim):
        if ad in evren.bilinen_tipler:
            continue
        karar = evren.islevler.get(ad)
        if karar is not None:
            if karar.bildirim is not None:
                bildirimler.append(Bildirim(ad=ad, tur="islev", kaynak=karar.kaynak,
                                            satir=karar.bildirim))
            elif karar.neden is not None:
                yazilmayan.append((ad, karar.neden))
            continue
        if ad in cagrilan and _PCODE_RE.match(ad):
            yazilmayan.append((ad, NEDEN_PCODE))
            continue
        if ad not in cagrilan and _PCODE_SABIT_RE.match(ad):
            yazilmayan.append((ad, NEDEN_PCODE))
            continue
        kaynak = _veri_adi_mi(ad, evren)
        if kaynak is not None:
            vk = _veri_kullanimi(ad, kullanim[ad], kod)
            vkarar = evren.veri_kararlari.get(ad) if evren.veri_kararlari else None
            tablo = evren.veri_tablosu.get(ad) if kaynak == KAYNAK_UST_VERI else None
            if tablo is not None and tablo.satir is not None:
                # GK-VT3: içe aktarılan kitaplık verisi, tipi belgeli tablodan (kullanım biçimi satırı değiştirmez).
                bildirimler.append(Bildirim(ad=ad, tur="veri", kaynak=KAYNAK_VERI_TABLOSU, satir=tablo.satir))
                if vkarar is not None:
                    veri_bicimleri.append(VeriBicimi(ad=ad, bicim=BICIM_TEKIL, kaynak=KAYNAK_VERI_TABLOSU,
                                                     kural=KURAL_VERI_TABLOSU,
                                                     deger_istiyor=vkarar.deger_istiyor(vk)))
            elif vkarar is None:
                bildirimler.append(Bildirim(ad=ad, tur="veri", kaynak=kaynak,
                                            satir=VERI_BICIMI.format(ad=ad)))
            else:
                # GK-VT2: proje düzeyindeki karar; birimin kullanımı hangi satırın yazılacağını seçer.
                istek = vkarar.deger_istiyor(vk)
                satir, kk = ((vkarar.deger_satiri, vkarar.deger_kaynagi) if istek
                             else (vkarar.adres_satiri, vkarar.adres_kaynagi))
                if satir is None:
                    yazilmayan.append((ad, NEDEN_VERI_BICIMI_BELIRSIZ))
                    bicim = BICIM_YAZILMADI
                else:
                    bildirimler.append(Bildirim(ad=ad, tur="veri", kaynak=kk or kaynak, satir=satir))
                    bicim = BICIM_DIZI if satir.endswith("[];") else BICIM_TEKIL
                veri_bicimleri.append(VeriBicimi(ad=ad, bicim=bicim, kaynak=None if satir is None else (kk or kaynak),
                                                 kural=vkarar.kural, deger_istiyor=istek))
            veri_kullanimi.append(vk)
            continue
        if ad in cagrilan:
            yazilmayan.append((ad, NEDEN_KAYNAK_YOK))

    satirlar = [ONSOZ_BASLIGI]
    for b in bildirimler:
        satirlar.append(f"{b.satir} /* {b.kaynak} */")
    return BirimOnsozu(
        metin="\n".join(satirlar) + "\n",
        bildirimler=tuple(bildirimler),
        yazilmayan=tuple(yazilmayan),
        veri_kullanimi=tuple(veri_kullanimi),
        cagrilan_adlar=tuple(sorted(cagrilan)),
        veri_bicimleri=tuple(veri_bicimleri),
    )


def dizi_donen_onsoz(onsoz: BirimOnsozu, int128: bool, izinli: frozenset[str] | None = None) -> BirimOnsozu:
    """K-E3 (``geri_kurma_kismi = acik2``; yalnız bu kipte çağrılır): dizi dönen işlevin bildirimi
    (``T [N] ad(…)``; Ghidra'nın yazımı, geçerli C değil) N baytlık işaretsiz tamsayı dönüşüyle yazılır
    (``kismi_erisim.dizi_donus_basligi``; ABI gerekçesi ``K-E3_on_kayit.md`` §2). ``izinli`` verilirse yalnız
    bu adlar (dönüşü x0:x1'de olanlar: ``kismi_erisim.x01_donuslu_islevler``). Başka satır değişmez."""
    metin = onsoz.metin
    yeni: list[Bildirim] = []
    for b in onsoz.bildirimler:
        s = (KE.dizi_donus_basligi(b.satir, int128)
             if b.tur == "islev" and (izinli is None or b.ad in izinli) else None)
        if s is not None:
            eski = f"{b.satir} /* {b.kaynak} */\n"
            if eski in metin:
                metin = metin.replace(eski, f"{s} /* {b.kaynak} */\n", 1)
                b = dataclasses.replace(b, satir=s)
        yeni.append(b)
    return dataclasses.replace(onsoz, metin=metin, bildirimler=tuple(yeni))


def _veri_kullanimi(ad: str, konumlar: list[tuple[int, int]], kod: str) -> VeriKullanimi:
    adres = dizin = deger = 0
    for bas, son in konumlar:
        onceki, j = _onceki_karakter(kod, bas)
        if onceki == "&" and not (j > 0 and kod[j - 1] == "&"):
            on2, _ = _onceki_karakter(kod, j)
            if not (on2.isalnum() or on2 in "_)]"):
                adres += 1
                continue
        if _sonraki_karakter(kod, son) == "[":
            dizin += 1
            continue
        deger += 1
    return VeriKullanimi(ad=ad, adres=adres, dizin=dizin, deger=deger)
