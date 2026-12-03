"""GK-V1 — veri birimi: özgün ikilinin veri bölümleri tek C nesnesi olarak (PLAN G-2; A-41, A-42).

Tasarım ``docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md`` (V-A katmanı); başvuru
uygulaması ``scripts/arge/gerikurma/veri_tasima_yokla.py`` (ürün dışı yoklama). Bu modül yoklamanın
ürettiğini ürünün içe aktaracağı SAF bir biçime taşır. Ürüne bağlanması GK-V2'nin işidir.

Saf: süreç başlatmaz, dosya yazmaz (yazımı çağıran yapar), Ghidra istemez, hiçbir şey çalıştırmaz.
İkili yalnız OKUNUR: ``karsilastir_komut.Nesne`` + ``goruntu.Goruntu`` (bölümler, baytlar,
``duzeltmeler``). ``Nesne.Bolum`` hizalamayı, ELF bölüm türünü / bayraklarını ve Mach-O bölüm türünü
taşımadığı için bu alanlar aynı baytlardan, bölüm başlığından okunur; içe aktarılan simgenin zayıflığı
da öyle (ELF ``.dynsym`` bağlama türü, Mach-O zincirli düzeltme içe aktarma kaydının ``weak_import``
biti). ``lief`` kullanılmaz.

Temsil (tasarım §3.1, V-A): taşınan her bölüm TEK C nesnesidir: paketlenmiş yapı, alanları özgün
sırayla bayt koşuları (``kv_bayt bN[n]``) ve işaretçi yuvaları (``const void *pN``), özgün bölüm
hizasıyla. Koddaki adresli adlar nesnenin içine birleştirici takma adıyla bağlanır
(``.set AD, nesne + ofset``; Mach-O'da ayrıca ``.alt_entry``). Sıfır bölüm açık ilk değerle
(``= {0}``; Mach-O'da ilk değersiz dizi ortak simge olur ve takma ad bağlanamaz). GOT yuva bölümü
öntanımda yalnız başvuruluyorsa taşınır (tasarım §2.2).

Arayüz::

    plan = plan_kur(ikili_yolu, adlar, islevler, dokum, secenekler)
    kaynak(plan) -> str          # veri.c
    harita(plan) -> dict         # veri_haritasi.json (şema SEMA; belirlenimci)
    oz_denetim(plan) -> dict     # derleyicisiz denetim (A-50: ürün nesne derleyemez)

Girdi yardımcıları: ``kod_adlari(metinler)`` (decompile metninden adresli veri adları),
``islev_adlari(function_index)`` (işlev başı adresi → C adı).
"""
from __future__ import annotations

import collections
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import karsilastir_komut as kk

SEMA = "karadul-veri-haritasi/1"
KAYNAK_BASLIGI = "/* Karadul veri birimi (GK-V1): özgün ikilinin veri bölümleri; üretilmiştir, elle düzenlenmez. */"

# ---------------------------------------------------------------- bölüm sınıfları (tek tablo)
S_SALT_OKUNUR = "salt_okunur"                # .rodata, __TEXT,__const, __cstring
S_RELRO = "yukleme_sonrasi_salt_okunur"      # .data.rel.ro, __DATA_CONST,__const
S_YAZILABILIR = "yazilabilir"                # .data, __DATA,__data
S_SIFIR = "sifir"                            # .bss, __bss, __common
S_YUVA = "yuva"                              # .got, __got, __la_symbol_ptr
S_KURUCU = "kurucu"                          # .init_array, __mod_init_func …
S_TLS = "is_parcacigi_yerel"
S_KOD = "kod"
S_YUKLEYICI = "yukleyici"                    # .dynsym, .dynamic, .eh_frame, __unwind_info …
S_DIL = "dil_ust_verisi"                     # __objc_*, __swift*, Go bölümleri
TASINAN_SINIFLAR: frozenset[str] = frozenset({S_SALT_OKUNUR, S_RELRO, S_YAZILABILIR, S_SIFIR, S_YUVA})
#: Kapsam dışı (hüküm 8): görülürse sayılır, taşınmaz.
KAPSAM_DISI_SINIFLAR: tuple[tuple[str, str], ...] = (
    (S_TLS, "is_parcacigi_yerel"), (S_KURUCU, "kurucu_dizisi"), (S_DIL, "dil_ust_verisi"))

#: ELF ve Mach-O bölüm sınıflamasının bütün girdileri. Kuralların SIRASI ``elf_bolum_sinifi`` /
#: ``macho_bolum_sinifi``'dadır (yoklamadaki sıra). Sayılar biçim belgelerindeki değerlerdir.
SINIF_TABLOSU: dict[str, dict] = {
    "elf": {
        "bayrak_yazma": 0x1, "bayrak_ayrilmis": 0x2, "bayrak_kod": 0x4, "bayrak_tls": 0x400,
        "tur_progbits": 1, "tur_nobits": 8, "tur_dynsym": 11,
        "yuva_adlari": frozenset({".got", ".got.plt"}),
        "kurucu_adlari": frozenset({".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors"}),
        "yukleyici_adlari": frozenset({".interp", ".dynsym", ".dynstr", ".dynamic", ".hash"}),
        "yukleyici_onekleri": (".note", ".gnu", ".rela", ".rel.", ".eh_frame", ".gcc_except_table"),
        "dil_onekleri": (".go", ".typelink", ".itablink", ".noptr", ".swift"),
        "relro_oneki": ".data.rel.ro",
    },
    "macho": {
        # bölüm türü = section.flags & 0xFF
        "tur_sifir": 1, "tur_saplama": 8,
        "tls_turleri": frozenset({17, 18, 19, 20, 21}),          # THREAD_LOCAL_*
        "yuva_turleri": frozenset({6, 7}),                        # (NON_)LAZY_SYMBOL_POINTERS
        "kurucu_turleri": frozenset({9, 10, 22}),                 # MOD_INIT / MOD_TERM / INIT_FUNC_OFFSETS
        "kod_adlari": frozenset({"__text", "__stubs", "__stub_helper", "__auth_stubs"}),
        "yukleyici_adlari": frozenset({"__unwind_info", "__eh_frame", "__gcc_except_tab", "__info_plist"}),
        "dil_onekleri": ("__objc_", "__swift", "__go", "__rodata", "__typelink", "__itablink", "__noptr"),
        "relro_kesimi": "__DATA_CONST", "salt_okunur_kesimi": "__TEXT", "yazilabilir_kesim_oneki": "__DATA",
    },
}


def elf_bolum_sinifi(ad: str, tur: int, bayrak: int) -> str:
    """ELF bölümünün taşıma sınıfı (``sh_type``, ``sh_flags`` sayı olarak)."""
    t = SINIF_TABLOSU["elf"]
    if bayrak & t["bayrak_tls"]:
        return S_TLS
    if bayrak & t["bayrak_kod"]:
        return S_KOD
    if ad in t["yuva_adlari"]:
        return S_YUVA
    if ad in t["kurucu_adlari"]:
        return S_KURUCU
    if ad in t["yukleyici_adlari"] or ad.startswith(t["yukleyici_onekleri"]):
        return S_YUKLEYICI
    if ad.startswith(t["dil_onekleri"]):
        return S_DIL
    if tur == t["tur_nobits"]:
        return S_SIFIR
    if tur != t["tur_progbits"]:
        return S_YUKLEYICI
    if bayrak & t["bayrak_yazma"]:
        return S_RELRO if ad.startswith(t["relro_oneki"]) else S_YAZILABILIR
    return S_SALT_OKUNUR


def macho_bolum_sinifi(kesim: str, ad: str, tur: int) -> str:
    """Mach-O bölümünün taşıma sınıfı (``tur`` = bölüm bayraklarının alt sekiz biti)."""
    t = SINIF_TABLOSU["macho"]
    if tur in t["tls_turleri"]:
        return S_TLS
    if ad in t["kod_adlari"] or tur == t["tur_saplama"]:
        return S_KOD
    if tur in t["yuva_turleri"]:
        return S_YUVA
    if tur in t["kurucu_turleri"]:
        return S_KURUCU
    if ad.startswith(t["dil_onekleri"]):
        return S_DIL
    if ad in t["yukleyici_adlari"]:
        return S_YUKLEYICI
    if tur == t["tur_sifir"]:
        return S_SIFIR
    if kesim == t["relro_kesimi"]:
        return S_RELRO
    if kesim == t["salt_okunur_kesimi"]:
        return S_SALT_OKUNUR
    if kesim.startswith(t["yazilabilir_kesim_oneki"]):
        return S_YAZILABILIR
    return S_YUKLEYICI


# ---------------------------------------------------------------- C adı ↔ simge adı (tek yer)
_SIMGE_ONEKI = {"macho": "_", "elf": ""}


def c_adi_simge(ad: str, bicim: str) -> str:
    """C belirtecinin nesne dosyasındaki simge adı (Mach-O'da ``_`` öneki)."""
    return _SIMGE_ONEKI[bicim] + ad


def simge_c_adi(simge: str, bicim: str) -> str:
    """``c_adi_simge``'nin tersi: nesne simgesinin C adı (önek yoksa ad olduğu gibi)."""
    onek = _SIMGE_ONEKI[bicim]
    return simge[len(onek):] if onek and simge.startswith(onek) else simge


# ---------------------------------------------------------------- ikili
@dataclass(frozen=True)
class Bolum:
    ad: str            # ELF: ".rodata"; Mach-O: "__TEXT,__const"
    adres: int         # Ghidra adresi
    boy: int
    sinif: str
    hiza: int
    icerik: bytes      # sıfır bölümde boş

    @property
    def son(self) -> int:
        return self.adres + self.boy


@dataclass(frozen=True)
class Yuva:
    """Yeniden yerleştirme kaydı olan 8 baytlık sözcük: program içi ``hedef`` ya da içe aktarılan ``simge``."""
    adres: int
    hedef: int | None
    simge: str | None    # içe aktarılan simgenin HAM adı
    ek: int = 0
    zayif: bool = False


@dataclass
class Ikili:
    bicim: str                                    # "elf" / "macho"
    fark: int                                     # Ghidra adresi − dosyadaki sanal adres
    bolumler: list[Bolum]
    yuvalar: dict[int, Yuva]
    cozulemeyen: frozenset[int] = frozenset()     # çözülemeyen yuva adresleri (Goruntu)
    cozulemeyen_sayfa: frozenset[int] = frozenset()   # çözülemeyen sayfalar (adres >> 12)

    def bolum(self, adres: int) -> Bolum | None:
        for b in self.bolumler:
            if b.adres <= adres < b.son:
                return b
        return None

    def bolum_ya_da_son(self, adres: int) -> Bolum | None:
        """``adres`` bir bölümün içinde ya da tam SONUNDA (bir-sonrası işaretçisi) ise o bölüm."""
        b = self.bolum(adres)
        if b is not None:
            return b
        for c in self.bolumler:
            if adres == c.son and c.boy:
                return c
        return None


def _metin(v: bytes, bas: int) -> str:
    son = v.find(b"\0", bas)
    return v[bas:son if son >= 0 else len(v)].decode("utf-8", "replace")


def _elf_basliklari(v: bytes) -> list[tuple]:
    shoff, = struct.unpack_from("<Q", v, 0x28)
    shentsize, shnum, _ = struct.unpack_from("<HHH", v, 0x3A)
    return [struct.unpack_from("<IIQQQQIIQQ", v, shoff + i * shentsize) for i in range(shnum)]


def _elf_zayif(v: bytes, basliklar: list[tuple]) -> frozenset[str]:
    """``.dynsym``'de tanımsız ve zayıf bağlanan simgelerin adları."""
    out: set[str] = set()
    for h in basliklar:
        if h[1] != SINIF_TABLOSU["elf"]["tur_dynsym"] or not 0 <= h[6] < len(basliklar):
            continue
        dizgi = basliklar[h[6]][4]
        for j in range(h[5] // 24):
            ad, bilgi, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", v, h[4] + 24 * j)
            if bilgi >> 4 == 2 and shndx == 0:          # STB_WEAK, SHN_UNDEF
                out.add(_metin(v, dizgi + ad))
    return frozenset(out)


def _macho_komutlari(v: bytes) -> Iterable[tuple[int, int]]:
    _, _, _, _, ncmds, _, _, _ = struct.unpack_from("<8I", v, 0)
    o = 32
    for _ in range(ncmds):
        cmd, boyut = struct.unpack_from("<II", v, o)
        yield cmd, o
        o += boyut


def _macho_basliklari(v: bytes) -> list[tuple[int, int]]:
    """Mach-O bölümleri ``Nesne.bolumler`` sırasıyla: (bölüm türü, hizanın ikili logaritması)."""
    out: list[tuple[int, int]] = []
    for cmd, o in _macho_komutlari(v):
        if cmd != 0x19:                                   # LC_SEGMENT_64
            continue
        nsects = struct.unpack_from("<QQQQiiII", v, o + 24)[6]
        p = o + 72
        for _ in range(nsects):
            _, _, _, hiza, _, _, bayrak, _, _, _ = struct.unpack_from("<QQIIIIIIII", v, p + 32)
            out.append((bayrak & 0xFF, hiza))
            p += 80
    return out


def _macho_zayif(v: bytes) -> frozenset[str]:
    """Zincirli düzeltmelerin içe aktarma kayıtlarında ``weak_import`` biti açık adlar."""
    out: set[str] = set()
    for cmd, o in _macho_komutlari(v):
        if cmd != G.KOMUT_ZINCIRLI:
            continue
        dataoff, datasize = struct.unpack_from("<II", v, o + 8)
        if not datasize:
            continue
        _, _, imp, sym, n, bicim, _ = struct.unpack_from("<7I", v, dataoff)
        for i in range(n):
            if bicim in (1, 2):
                ham, = struct.unpack_from("<I", v, dataoff + imp + (4 if bicim == 1 else 8) * i)
                zayif, ad_ofs = (ham >> 8) & 1, ham >> 9
            elif bicim == 3:
                ham, = struct.unpack_from("<Q", v, dataoff + imp + 16 * i)
                zayif, ad_ofs = (ham >> 16) & 1, ham >> 32
            else:
                break
            if zayif:
                out.add(_metin(v, dataoff + sym + ad_ofs))
    return frozenset(out)


def ikili_oku(veri: bytes, yol: str = "") -> Ikili:
    """Bağlı ikiliyi ürünün saf okuyucusuyla okur (yalnız okuma)."""
    n = kk.Nesne(veri, yol)
    g = G.Goruntu(n)                       # bağlı değilse BicimHatasi
    bolumler: list[Bolum] = []
    if n.bicim == "elf":
        t = SINIF_TABLOSU["elf"]
        basliklar = _elf_basliklari(veri)
        for i, b in enumerate(n.bolumler):
            _, tur, bayrak, _, _, _, _, _, hiza, _ = basliklar[i]
            if not bayrak & t["bayrak_ayrilmis"] or b.boyut == 0:
                continue
            icerik = b"" if tur == t["tur_nobits"] else bytes(b.veri)
            bolumler.append(Bolum(b.ad, b.adres + n.adres_farki, b.boyut, elf_bolum_sinifi(b.ad, tur, bayrak),
                                  max(1, hiza), icerik))
        zayif = _elf_zayif(veri, basliklar)
    else:
        basliklar_m = _macho_basliklari(veri)
        for i, b in enumerate(n.bolumler):
            if b.boyut == 0:
                continue
            tur, hiza = basliklar_m[i]
            kesim, _, ad = b.ad.partition(",")
            sinif = macho_bolum_sinifi(kesim, ad, tur)
            bolumler.append(Bolum(b.ad, b.adres + n.adres_farki, b.boyut, sinif, 1 << hiza,
                                  b"" if sinif == S_SIFIR else bytes(b.veri)))
        zayif = _macho_zayif(veri)
    yuvalar: dict[int, Yuva] = {}
    for a, d in g.duzeltmeler.items():
        if d.ad:
            yuvalar[a] = Yuva(a, None, d.ad, d.ek, d.ad in zayif)
        else:
            yuvalar[a] = Yuva(a, d.deger, None)
    return Ikili(n.bicim, n.adres_farki, bolumler, yuvalar, frozenset(g.cozulemeyen),
                 frozenset(g.cozulemeyen_sayfa))


# ---------------------------------------------------------------- girdi yardımcıları
_BELIRTEC = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_C_BELIRTECI = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ADRES_SONU = re.compile(r"([0-9a-fA-F]{6,16})$")
_YORUM = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_AD_KALIPLARI: tuple[tuple[str, re.Pattern], ...] = (
    ("DAT", re.compile(r"^_?DAT_[0-9a-fA-F]{6,16}$")),
    ("PTR", re.compile(r"^_?PTR_[0-9A-Za-z_]*[0-9a-fA-F]{6,16}$")),
    ("UNK", re.compile(r"^_?UNK_[0-9a-fA-F]{6,16}$")),
    ("s", re.compile(r"^_?[su]_[0-9A-Za-z_]*_[0-9a-fA-F]{6,16}$")),
    ("Ram", re.compile(r"^_?[a-z]{1,4}Ram[0-9a-fA-F]{6,16}$")),
    ("genislik", re.compile(r"^_?(?:BYTE|WORD|DWORD|QWORD)_[0-9a-fA-F]{6,16}$")),
)


def veri_adi_sinifi(ad: str) -> tuple[str, int, bool] | None:
    """Adresini adında taşıyan Ghidra veri adı → (sınıf, adres, ``_`` önekli mi); değilse ``None``."""
    for sinif, kalip in _AD_KALIPLARI:
        if kalip.match(ad):
            m = _ADRES_SONU.search(ad)
            if not m:
                return None
            return sinif, int(m.group(1), 16), ad.startswith("_")
    return None


def kod_adlari(metinler: Iterable[str]) -> dict[str, int]:
    """Decompile metinlerinden (yorumlar atılarak) adresli veri adı → Ghidra adresi."""
    out: dict[str, int] = {}
    for metin in metinler:
        for m in _BELIRTEC.finditer(_YORUM.sub(" ", metin)):
            a = m.group(0)
            if len(a) >= 9 and a not in out:
                s = veri_adi_sinifi(a)
                if s is not None:
                    out[a] = s[1]
    return out


def islev_adlari(function_index: Mapping) -> dict[int, str]:
    """İşlev başı adresi → çıktıdaki C adı (``function_index.json``: ``ad`` yoksa ``birim``)."""
    out: dict[int, str] = {}
    for f in function_index.get("fonksiyonlar", []):
        try:
            a = int(str(f["adres"]), 16)
        except (KeyError, ValueError):
            continue
        ad = f.get("ad") or f.get("birim")
        if ad and _C_BELIRTECI.fullmatch(ad):
            out.setdefault(a, ad)
    return out


# ---------------------------------------------------------------- plan
YUVA_HEPSI = "hepsi"            # yuva bölümü (.got / __got) her zaman taşınır
YUVA_BASVURULAN = "basvurulan"  # yalnız koddaki bir ad ya da taşınan başka bir yuva onu gösteriyorsa
YUVA_KIPLERI = (YUVA_HEPSI, YUVA_BASVURULAN)
DOKUM_ADLI = "adli"             # dökümden yalnız adı adresli OLMAYAN kayıtlar (öntanım; ön kayıt §2)
DOKUM_HEPSI = "hepsi"           # dökümde koddan başvurulan, taşınan bölümdeki bütün kayıtlar
DOKUM_YOK = "yok"               # yalnız koddaki adlar (yoklamanın kümesi)
DOKUM_KIPLERI = (DOKUM_ADLI, DOKUM_HEPSI, DOKUM_YOK)


@dataclass(frozen=True)
class Secenekler:
    yuva_kipi: str = YUVA_BASVURULAN
    dokum_takma_ad: str = DOKUM_ADLI

    def __post_init__(self) -> None:
        if self.yuva_kipi not in YUVA_KIPLERI:
            raise ValueError("bilinmeyen yuva kipi: %r" % (self.yuva_kipi,))
        if self.dokum_takma_ad not in DOKUM_KIPLERI:
            raise ValueError("bilinmeyen döküm takma ad kipi: %r" % (self.dokum_takma_ad,))


@dataclass(frozen=True)
class Hedef:
    """Yuvanın C ifadesi için çözülmüş hedef."""
    tur: str            # "ithal" / "islev" / "bolum" / "tasinmayan" (çözüm sırası)
    simge: str = ""     # C tarafındaki belirteç (bölüm nesnesi, işlev adı ya da ithal etiketi)
    ofset: int = 0


@dataclass(frozen=True)
class Parca:
    """Bölüm nesnesinin bir alanı: bayt koşusu (``yuva`` yok) ya da işaretçi yuvası."""
    ofset: int
    boy: int
    yuva: Yuva | None = None
    hedef: Hedef | None = None


@dataclass(frozen=True)
class TakmaAd:
    ad: str             # C adı
    bolum: str          # özgün bölüm adı
    ofset: int
    adres: int          # Ghidra adresi
    kaynak: str         # "kod" / "dokum"


@dataclass
class Plan:
    bicim: str
    secenekler: Secenekler
    bolumler: list[Bolum]                       # taşınan bölümler, özgün sırayla
    parcalar: dict[str, list[Parca]]            # bölüm adı → alanlar (sıfır bölümde yok)
    ithal: dict[str, str]                       # ham simge → C etiketi (ilk görülme sırası)
    ithal_zayif: frozenset[str]
    islevler: dict[int, str]                    # yuva hedefi işlev başı → C adı (kullanılanlar)
    takma_adlar: list[TakmaAd]                  # ada göre sıralı
    tasinmayan: list[tuple[str, str]]           # (ad, neden), sıralı
    kapsam_disi: dict
    sayaclar: dict
    ikili: Ikili | None = field(default=None, repr=False)   # öz denetimin özgün kaynağı


def tasinan_bolumler(ik: Ikili, adlar: Mapping[str, int], yuva_kipi: str = YUVA_BASVURULAN) -> dict[str, Bolum]:
    """Taşınan bölümler. ``basvurulan`` kipinde yuva bölümü, içine koddaki bir ad ya da taşınan başka
    bir bölümdeki yuvanın hedefi düşmüyorsa taşınmaz (bağlayıcı onu yeniden üretir)."""
    if yuva_kipi not in YUVA_KIPLERI:
        raise ValueError("bilinmeyen yuva kipi: %r" % (yuva_kipi,))
    out = {b.ad: b for b in ik.bolumler if b.sinif in TASINAN_SINIFLAR}
    if yuva_kipi == YUVA_HEPSI:
        return out
    hedefler = set(adlar.values())
    for a, y in ik.yuvalar.items():
        kaynak_b = ik.bolum(a)
        if y.hedef is not None and kaynak_b is not None and kaynak_b.sinif in TASINAN_SINIFLAR \
                and kaynak_b.sinif != S_YUVA:
            hedefler.add(y.hedef)
    for ad in [k for k, b in out.items() if b.sinif == S_YUVA]:
        b = out[ad]
        if not any(b.adres <= h < b.son for h in hedefler):
            del out[ad]
    return out


def bolum_simgesi(b: Bolum) -> str:
    return "kv_" + re.sub(r"[^A-Za-z0-9]", "_", b.ad).strip("_") + "_%x" % b.adres


def parcala(b: Bolum, yuvalar: Mapping[int, Yuva]) -> list[Parca]:
    """Bölümü bayt koşularına ve 8 baytlık yuvalara böler; örtüşen / taşan yuva bayt sayılır."""
    ic = sorted(a for a in yuvalar if b.adres <= a and a + 8 <= b.son)
    out: list[Parca] = []
    konum = 0
    for a in ic:
        o = a - b.adres
        if o < konum:
            continue  # önceki yuvayla örtüşüyor: bayt olarak kalır
        if o > konum:
            out.append(Parca(konum, o - konum))
        out.append(Parca(o, 8, yuvalar[a]))
        konum = o + 8
    if konum < b.boy:
        out.append(Parca(konum, b.boy - konum))
    return out


def hedef_coz(y: Yuva, ik: Ikili, tasinan: Mapping[str, Bolum], islevler: Mapping[int, str],
              ithal: dict[str, str]) -> Hedef:
    """Yuvanın hedefini simgeye çevirir; sıra: içe aktarılan simge, işlev başı, taşınan bölüm içi
    (ya da tam sonu), taşınmayan. ``ithal``: ham simge → C etiketi (doldurulur)."""
    if y.simge is not None:
        etiket = ithal.setdefault(y.simge, "kv_ithal_%d" % len(ithal))
        return Hedef("ithal", etiket, y.ek)
    if y.hedef is None:
        return Hedef("tasinmayan")
    if y.hedef in islevler:
        return Hedef("islev", islevler[y.hedef], 0)
    b = ik.bolum_ya_da_son(y.hedef)
    if b is not None and b.ad in tasinan:
        return Hedef("bolum", bolum_simgesi(b), y.hedef - b.adres)
    return Hedef("tasinmayan")


def _ad_nedeni(ik: Ikili, adres: int) -> str:
    b = ik.bolum(adres)
    if b is None:
        return "bolum_disi"
    if b.sinif == S_KOD:
        return "kod_bolumunde"
    return "tasinmayan_bolumde:" + b.sinif


def plan_kur_ikili(ik: Ikili, adlar: Mapping[str, int], islevler: Mapping[int, str],
                   dokum: Mapping | None = None, secenekler: Secenekler | None = None) -> Plan:
    """Okunmuş ikiliden üretim planı. ``adlar``: koddaki adresli veri adı → Ghidra adresi;
    ``islevler``: işlev başı → C adı; ``dokum``: ``static/ghidra_data.json`` içeriği (yoksa ``None``)."""
    sec = secenekler or Secenekler()
    tasinan = tasinan_bolumler(ik, adlar, sec.yuva_kipi)
    ithal: dict[str, str] = {}
    parcalar: dict[str, list[Parca]] = {}
    kullanilan_islev: dict[int, str] = {}
    tasinmayan: list[tuple[str, str]] = []
    hedef_sinifi: collections.Counter = collections.Counter()
    for b in tasinan.values():
        if b.sinif == S_SIFIR:
            continue
        satir: list[Parca] = []
        for p in parcala(b, ik.yuvalar):
            if p.yuva is not None:
                h = hedef_coz(p.yuva, ik, tasinan, islevler, ithal)
                hedef_sinifi[h.tur] += 1
                if h.tur == "islev":
                    kullanilan_islev[p.yuva.hedef] = h.simge
                elif h.tur == "tasinmayan":
                    tasinmayan.append(("yuva_%x" % p.yuva.adres, "hedef_tasinmayan"))
                p = Parca(p.ofset, p.boy, p.yuva, h)
            satir.append(p)
        parcalar[b.ad] = satir
    zayif_adlar = {y.simge for y in ik.yuvalar.values() if y.simge is not None and y.zayif}
    ithal_zayif = frozenset(s for s in ithal if s in zayif_adlar)

    # takma adlar: koddaki adresli adlar
    takma: dict[str, TakmaAd] = {}
    for ad in sorted(adlar):
        adres = adlar[ad]
        b = ik.bolum_ya_da_son(adres)
        if b is None or b.ad not in tasinan:
            tasinmayan.append((ad, _ad_nedeni(ik, adres)))
            continue
        takma[ad] = TakmaAd(ad, b.ad, adres - b.adres, adres, "kod")
    # takma adlar: döküm (hüküm 4; ön kayıt §2)
    dokum_sayac: collections.Counter = collections.Counter()
    if dokum is not None and sec.dokum_takma_ad != DOKUM_YOK:
        islev_c = set(islevler.values())
        ithal_c = {simge_c_adi(y.simge, ik.bicim) for y in ik.yuvalar.values() if y.simge is not None}
        for k in dokum.get("kayitlar", []):
            if not k.get("basvuru_sayisi"):
                continue
            ad = str(k.get("ad") or "")
            try:
                adres = int(str(k.get("adres")), 16)
            except ValueError:
                dokum_sayac["adressiz"] += 1
                continue
            b = ik.bolum_ya_da_son(adres)
            if b is None or b.ad not in tasinan:
                dokum_sayac["tasinan_bolum_disi"] += 1
                continue
            if sec.dokum_takma_ad == DOKUM_ADLI and veri_adi_sinifi(ad) is not None:
                dokum_sayac["adresli_ad_atlandi"] += 1
                continue
            var = takma.get(ad)
            if var is not None:
                if var.adres == adres:
                    dokum_sayac["zaten_var"] += 1
                else:
                    tasinmayan.append((ad, "dokum:" + ("kodda_baska_adreste" if var.kaynak == "kod"
                                                       else "dokumde_iki_adres")))
                continue
            if not _C_BELIRTECI.fullmatch(ad):
                neden = "c_belirteci_degil"
            elif ad in islev_c:
                neden = "islev_adiyla_cakisma"
            elif ad in ithal_c:
                neden = "ithal_adiyla_cakisma"
            else:
                takma[ad] = TakmaAd(ad, b.ad, adres - b.adres, adres, "dokum")
                dokum_sayac["takma_ad"] += 1
                continue
            tasinmayan.append((ad or "(adsız)", "dokum:" + neden))

    takma_adlar = [takma[a] for a in sorted(takma)]
    plan = Plan(ik.bicim, sec, list(tasinan.values()), parcalar, ithal, ithal_zayif,
                dict(sorted(kullanilan_islev.items())), takma_adlar, sorted(tasinmayan),
                _kapsam_disi(ik, tasinan, adlar, dokum), {}, ik)
    plan.sayaclar = {
        "bolum": len(plan.bolumler),
        "sifir_bolum": sum(1 for b in plan.bolumler if b.sinif == S_SIFIR),
        "bayt": sum(p.boy for ps in parcalar.values() for p in ps if p.yuva is None or _bayt_mi(p)),
        "yuva": sum(1 for ps in parcalar.values() for p in ps if p.yuva is not None and not _bayt_mi(p)),
        "hedef_sinifi": dict(sorted(hedef_sinifi.items())),
        "ithal_simge": len(ithal), "ithal_zayif": len(ithal_zayif),
        "takma_ad": len(takma_adlar),
        "takma_ad_kod": sum(1 for t in takma_adlar if t.kaynak == "kod"),
        "takma_ad_dokum": sum(1 for t in takma_adlar if t.kaynak == "dokum"),
        "kod_adi_tasinan_bolum_disi": sum(1 for a, n in tasinmayan if not a.startswith("yuva_")
                                          and not n.startswith("dokum:")),
        "dokum": dict(sorted(dokum_sayac.items())),
    }
    return plan


def _bayt_mi(p: Parca) -> bool:
    """Taşınmayan hedefli yuva bayt olarak yazılır."""
    return p.hedef is not None and p.hedef.tur == "tasinmayan"


def _kapsam_disi(ik: Ikili, tasinan: Mapping[str, Bolum], adlar: Mapping[str, int], dokum: Mapping | None) -> dict:
    """Hüküm 8: kapsam dışı sınıflar yalnız sayılır."""
    out: dict = {}
    for sinif, anahtar in KAPSAM_DISI_SINIFLAR:
        bs = [b for b in ik.bolumler if b.sinif == sinif]
        out[anahtar] = {"bolum": len(bs), "bayt": sum(b.boy for b in bs)}
    out["kod_bolumundeki_ad"] = sum(1 for a in adlar.values() if (b := ik.bolum(a)) is not None and b.sinif == S_KOD)
    out["kayitsiz_ikili"] = int(not ik.yuvalar)
    sonlar = {b.son for b in tasinan.values()}
    out["bitisik_tasinan_bolum_cifti"] = sum(1 for b in tasinan.values() if b.adres in sonlar)
    out["cozulemeyen_yeniden_yerlestirme"] = sum(
        1 for a in ik.cozulemeyen if (b := ik.bolum(a)) is not None and b.ad in tasinan) + sum(
        1 for s in ik.cozulemeyen_sayfa
        if any(b.adres < (s + 1) << 12 and (s << 12) < b.son for b in tasinan.values()))
    if dokum is not None:
        hedefler = {y.hedef for y in ik.yuvalar.values() if y.hedef is not None}
        n = 0
        for k in dokum.get("kayitlar", []):
            if k.get("tur") != "dizgi" or not k.get("basvuru_sayisi"):
                continue
            try:
                if int(str(k.get("adres")), 16) in hedefler:
                    n += 1
            except ValueError:
                continue
        out["dizgi_iki_kopya_riski"] = n
    return out


def plan_kur(ikili_yolu: str | Path, adlar: Mapping[str, int], islevler: Mapping[int, str],
             dokum: Mapping | None = None, secenekler: Secenekler | None = None) -> Plan:
    """İkiliyi okur ve üretim planını kurar (yalnız okuma; dosya yazmaz)."""
    yol = Path(ikili_yolu)
    return plan_kur_ikili(ikili_oku(yol.read_bytes(), str(yol)), adlar, islevler, dokum, secenekler)


# ---------------------------------------------------------------- C kaynağı
def _bayt_dizisi(veri: bytes) -> str:
    satirlar = []
    for i in range(0, len(veri), 16):
        satirlar.append("    " + ",".join("0x%02x" % x for x in veri[i:i + 16]))
    return "{\n" + ",\n".join(satirlar) + "\n  }"


def kaynak(plan: Plan) -> str:
    """Veri biriminin C kaynağı (``veri.c``)."""
    bas = [KAYNAK_BASLIGI, "typedef unsigned char kv_bayt;"]
    for f in sorted(set(plan.islevler.values())):
        bas.append(f"extern void {f}();")
    for ham, etiket in sorted(plan.ithal.items(), key=lambda kv: kv[1]):
        bas.append("extern char %s[] __asm__(\"%s\")%s;" % (
            etiket, ham, " __attribute__((weak))" if ham in plan.ithal_zayif else ""))
    for b in plan.bolumler:
        s = bolum_simgesi(b)
        if b.sinif == S_SIFIR:
            bas.append(f"extern kv_bayt {s}[{b.boy}];")
        else:
            # ileri bildirim: bir bölümün yuvası daha sonra tanımlanan bölümü gösterebilir
            sabit = "const " if b.sinif == S_SALT_OKUNUR else ""
            bas.append(f"struct {s}_t;")
            bas.append(f"extern {sabit}struct {s}_t {s};")
    govde: list[str] = []
    for b in plan.bolumler:
        s = bolum_simgesi(b)
        if b.sinif == S_SIFIR:
            # açık ilk değer: Mach-O'da ilk değersiz dizi ORTAK simge olur ve takma ad bağlanamaz
            govde.append(f"__attribute__((aligned({b.hiza}))) kv_bayt {s}[{b.boy}] = {{0}};")
            continue
        alanlar, ilk = [], []
        for i, p in enumerate(plan.parcalar[b.ad]):
            h = p.hedef
            if p.yuva is None or h is None or h.tur == "tasinmayan":
                alanlar.append(f"  kv_bayt b{i}[{p.boy}];")
                ilk.append("  " + _bayt_dizisi(b.icerik[p.ofset:p.ofset + p.boy]))
                continue
            alanlar.append(f"  const void *p{i};")
            if h.tur == "bolum":
                ifade = f"(const char *)&{h.simge} + {h.ofset}" if h.ofset else f"(const char *)&{h.simge}"
            elif h.tur == "islev":
                ifade = f"(const void *){h.simge}"
            else:
                ifade = f"(const char *){h.simge} + {h.ofset}" if h.ofset else f"(const char *){h.simge}"
            ilk.append("  " + ifade)
        sabit = "const " if b.sinif == S_SALT_OKUNUR else ""
        govde.append(f"struct {s}_t {{\n" + "\n".join(alanlar) + "\n} __attribute__((packed));")
        govde.append(f"__attribute__((aligned({b.hiza}))) {sabit}struct {s}_t {s} = {{\n"
                     + ",\n".join(ilk) + "\n};")
    simgeler = {b.ad: bolum_simgesi(b) for b in plan.bolumler}
    asm: list[str] = []
    for t in plan.takma_adlar:
        sa = c_adi_simge(t.ad, plan.bicim)
        asm.append(f".globl {sa}")
        if plan.bicim == "macho":
            asm.append(f".alt_entry {sa}")
        asm.append(f".set {sa}, {c_adi_simge(simgeler[t.bolum], plan.bicim)} + {t.ofset}")
    kuyruk = []
    if asm:
        kuyruk.append("__asm__(\n" + "\n".join('  "%s\\n"' % s for s in asm) + "\n);")
    return "\n".join(bas + [""] + govde + [""] + kuyruk) + "\n"


# ---------------------------------------------------------------- veri haritası
def harita(plan: Plan) -> dict:
    """``veri_haritasi.json`` içeriği (şema ``SEMA``). Belirlenimci: aynı plan → aynı sözlük."""
    simgeler = {b.ad: bolum_simgesi(b) for b in plan.bolumler}
    bolumler = []
    for b in plan.bolumler:
        ps = plan.parcalar.get(b.ad, [])
        bolumler.append({
            "simge": simgeler[b.ad], "ad": b.ad, "sinif": b.sinif, "adres": "%x" % b.adres, "boy": b.boy,
            "hiza": b.hiza,
            "bayt": sum(p.boy for p in ps if p.yuva is None or _bayt_mi(p)),
            "yuva": sum(1 for p in ps if p.yuva is not None and not _bayt_mi(p))})
    nedenler = collections.Counter(n for _a, n in plan.tasinmayan)
    return {
        "sema": SEMA,
        "bicim": plan.bicim,
        "secenekler": {"yuva_kipi": plan.secenekler.yuva_kipi, "dokum_takma_ad": plan.secenekler.dokum_takma_ad},
        "bolumler": bolumler,
        "adlar": {t.ad: {"bolum": simgeler[t.bolum], "ofset": t.ofset, "adres": "%x" % t.adres, "kaynak": t.kaynak}
                  for t in plan.takma_adlar},
        "hedef_sinifi": dict(plan.sayaclar.get("hedef_sinifi", {})),
        "ithal": {"simge": len(plan.ithal), "zayif": len(plan.ithal_zayif)},
        "tasinmayan": [{"ad": a, "neden": n} for a, n in plan.tasinmayan],
        "tasinmayan_neden": dict(sorted(nedenler.items())),
        "kapsam_disi": plan.kapsam_disi,
        "sayaclar": {k: v for k, v in plan.sayaclar.items() if k != "hedef_sinifi"},
    }


# ---------------------------------------------------------------- derleyicisiz öz denetim
def oz_denetim(plan: Plan) -> dict:
    """Üretim planı ↔ özgün ikili: her bölümün her baytı tam bir kez (bayt koşusu ya da yuva) yazıldı mı;
    alan boyları toplamı bölüm boyuna eşit mi; bayt koşuları özgün baytla aynı mı; her yuvanın hedefi
    çözüldü ve özgün hedefle tutarlı mı; her takma adın ofseti [0, bölüm boyu] içinde mi."""
    hata: collections.Counter = collections.Counter()
    ik = plan.ikili
    ozgun = {b.ad: b for b in ik.bolumler} if ik is not None else {}
    if ik is None:
        hata["ozgun_ikili_yok"] += 1
    simgeler = {bolum_simgesi(b): b for b in plan.bolumler}
    adla = {b.ad: b for b in plan.bolumler}
    bayt = yuva = 0
    for b in plan.bolumler:
        o = ozgun.get(b.ad)
        if ik is not None and (o is None or (o.adres, o.boy, o.icerik, o.sinif) != (b.adres, b.boy, b.icerik, b.sinif)):
            hata["bolum_ozgunle_farkli"] += 1
        if b.sinif not in TASINAN_SINIFLAR:
            hata["tasinmayan_sinif"] += 1
        if b.sinif == S_SIFIR:
            if b.icerik or b.ad in plan.parcalar:
                hata["sifir_bolumde_alan"] += 1
            continue
        ps = plan.parcalar.get(b.ad)
        if ps is None:
            hata["alansiz_bolum"] += 1
            continue
        if sum(p.boy for p in ps) != b.boy:
            hata["alan_boyu_toplami"] += 1
        konum = 0
        for p in sorted(ps, key=lambda x: x.ofset):
            if p.ofset < konum:
                hata["ortusen_alan"] += 1
            elif p.ofset > konum:
                hata["yazilmayan_bayt"] += 1
            konum = max(konum, p.ofset + p.boy)
            if p.boy <= 0 or p.ofset + p.boy > b.boy:
                hata["alan_sinir_disi"] += 1
                continue
            if p.yuva is None or _bayt_mi(p):
                if len(b.icerik) < p.ofset + p.boy:
                    hata["bayt_kosusu_ozgun_disi"] += 1
                bayt += p.boy
                if _bayt_mi(p):
                    hata["hedefi_cozulmeyen_yuva"] += 1
                continue
            yuva += 1
            if p.boy != 8 or (ik is not None and ik.yuvalar.get(b.adres + p.ofset) != p.yuva):
                hata["yuva_ozgunde_yok"] += 1
                continue
            hata.update(_hedef_denetimi(plan, p.yuva, p.hedef, simgeler))
        if konum != b.boy:
            hata["yazilmayan_bayt"] += 1
        if ik is not None:
            # özgündeki her yuva (örtüşmeyen, bölüme sığan) planda yuva alanı olmalı
            beklenen, serbest = set(), 0
            for a in sorted(a for a in ik.yuvalar if b.adres <= a and a + 8 <= b.son):
                if a - b.adres >= serbest:
                    beklenen.add(a - b.adres)
                    serbest = a - b.adres + 8
            if beklenen != {p.ofset for p in ps if p.yuva is not None}:
                hata["eksik_yuva_alani"] += 1
    adlar_gorulen: set[str] = set()
    for t in plan.takma_adlar:
        if t.ad in adlar_gorulen:
            hata["takma_ad_iki_kez"] += 1
        adlar_gorulen.add(t.ad)
        b = adla.get(t.bolum)
        if b is None:
            hata["takma_ad_bolumu_yok"] += 1
        elif not 0 <= t.ofset <= b.boy:
            hata["takma_ad_ofseti_sinir_disi"] += 1
        elif b.adres + t.ofset != t.adres:
            hata["takma_ad_adresi_tutarsiz"] += 1
    return {"temiz": not hata, "hata": dict(sorted(hata.items())), "bolum": len(plan.bolumler),
            "bayt": bayt, "yuva": yuva, "takma_ad": len(plan.takma_adlar)}


def _hedef_denetimi(plan: Plan, y: Yuva, h: Hedef | None, simgeler: Mapping[str, Bolum]) -> collections.Counter:
    hata: collections.Counter = collections.Counter()
    if h is None:
        hata["hedefi_cozulmeyen_yuva"] += 1
    elif h.tur == "ithal":
        if y.simge is None or plan.ithal.get(y.simge) != h.simge or h.ofset != y.ek:
            hata["hedef_tutarsiz"] += 1
    elif h.tur == "islev":
        if y.simge is not None or not h.simge or plan.islevler.get(y.hedef) != h.simge:
            hata["hedef_tutarsiz"] += 1
    elif h.tur == "bolum":
        b = simgeler.get(h.simge)
        if y.simge is not None or b is None or not 0 <= h.ofset <= b.boy or b.adres + h.ofset != y.hedef:
            hata["hedef_tutarsiz"] += 1
    else:
        hata["hedefi_cozulmeyen_yuva"] += 1
    return hata
