#!/usr/bin/env python
"""GK-V0 — veri taşıma yoklaması: S8 envanteri + küçük sınama (ürün DIŞI; A-41, A-42).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKV0.md``; tasarım
``docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md``.

Hiçbir hedef ikili çalıştırılmaz: özgün ikili yalnız OKUNUR (``lief``); süreç başlatan çağrılar
``clang -c`` (kendi ürettiğimiz C), ``/usr/bin/nm`` ve isteğe bağlı ``/usr/bin/ld -r``'dir.
Biçim ayrıntısı (yeniden yerleştirme türü, zincirli düzeltme) bellekten yazılmaz: ``lief``'in
verdiği tür ADI ve alanlar kullanılır (``lief`` sürümü künyeye yazılır).

Alt komutlar::

    envanter --s8-taban KÖK --cikti DİZİN [--yalniz ANAHTAR …]
    uret     --s8-taban KÖK --anahtar debian/coreutils/cat --cikti DİZİN
    dogrula  --s8-taban KÖK --anahtar … --cikti DİZİN            (derle + (a) ölçütü)
    baglama  --nesneler DİZİN --veri-nesnesi kv.o --cikti DOSYA   ((b) ölçütü: önce → sonra)

Temsil (tasarım §3): taşınan her bölüm TEK C nesnesidir (paketlenmiş yapı: bayt koşuları +
işaretçi yuvaları); koddaki adresli adlar (``DAT_…``, ``PTR_…``) o nesnenin içine birleştirici
takma adıyla (``.set``) bağlanır. Böylece bölüm içi her işaretçi aritmetiği korunur ve nesne
sınırı bilgisi gerekmez.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Sequence

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import karsilastir_komut as kk  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: Araç yolları ve hedef üçlüleri TEK yerde: GK-H0'ın yoklaması (değiştirilmez, içe aktarılır).
BY = _modul("gkv0_baglama_yokla", DEPO / "scripts/arge/gerikurma/baglama_yokla.py")
OTOOL = str(Path(BY.NM).with_name("otool"))   # /usr/bin/otool (ORTAK_D1 §3: tam yol)

ANAHTARLAR: tuple[str, ...] = (
    "debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
    "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux",
)

# ---------------------------------------------------------------- bölüm sınıfları
S_SALT_OKUNUR = "salt_okunur"      # .rodata, __TEXT,__const, __cstring
S_RELRO = "yukleme_sonrasi_salt_okunur"  # .data.rel.ro, __DATA_CONST,__const
S_YAZILABILIR = "yazilabilir"      # .data, __DATA,__data
S_SIFIR = "sifir"                  # .bss, __bss, __common
S_YUVA = "yuva"                    # .got, __got, __la_symbol_ptr
S_KURUCU = "kurucu"                # .init_array, __mod_init_func …
S_TLS = "is_parcacigi_yerel"
S_KOD = "kod"
S_YUKLEYICI = "yukleyici"          # .dynsym, .dynamic, .eh_frame, __unwind_info …
S_DIL = "dil_ust_verisi"           # __objc_*, __swift*, Go bölümleri
TASINAN_SINIFLAR: frozenset[str] = frozenset({S_SALT_OKUNUR, S_RELRO, S_YAZILABILIR, S_SIFIR, S_YUVA})

_ELF_YUVA = frozenset({".got", ".got.plt"})
_ELF_KURUCU = frozenset({".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors"})
_ELF_YUKLEYICI_ONEK = (".note", ".gnu", ".rela", ".rel.", ".eh_frame", ".gcc_except_table")
_ELF_YUKLEYICI = frozenset({".interp", ".dynsym", ".dynstr", ".dynamic", ".hash"})
_ELF_DIL_ONEK = (".go", ".typelink", ".itablink", ".noptr", ".swift")
_MACHO_KOD = frozenset({"__text", "__stubs", "__stub_helper", "__auth_stubs"})
_MACHO_YUKLEYICI = frozenset({"__unwind_info", "__eh_frame", "__gcc_except_tab", "__info_plist"})
_MACHO_DIL_ONEK = ("__objc_", "__swift", "__go", "__rodata", "__typelink", "__itablink", "__noptr")


def elf_bolum_sinifi(ad: str, tur: str, bayraklar: Iterable[str]) -> str:
    """ELF bölümünün taşıma sınıfı. ``tur`` / ``bayraklar`` ``lief``'in adlarıdır (``NOBITS``, ``WRITE`` …)."""
    b = {x.rsplit(".", 1)[-1] for x in bayraklar}
    t = tur.rsplit(".", 1)[-1]
    if "TLS" in b:
        return S_TLS
    if "EXECINSTR" in b:
        return S_KOD
    if ad in _ELF_YUVA:
        return S_YUVA
    if ad in _ELF_KURUCU:
        return S_KURUCU
    if ad in _ELF_YUKLEYICI or ad.startswith(_ELF_YUKLEYICI_ONEK):
        return S_YUKLEYICI
    if ad.startswith(_ELF_DIL_ONEK):
        return S_DIL
    if t == "NOBITS":
        return S_SIFIR
    if t != "PROGBITS":
        return S_YUKLEYICI
    if "WRITE" in b:
        return S_RELRO if ad.startswith(".data.rel.ro") else S_YAZILABILIR
    return S_SALT_OKUNUR


def macho_bolum_sinifi(segment: str, ad: str, tur: str) -> str:
    """Mach-O bölümünün taşıma sınıfı. ``tur`` ``lief``'in bölüm türü adıdır."""
    t = tur.rsplit(".", 1)[-1]
    if t.startswith("THREAD_LOCAL"):
        return S_TLS
    if ad in _MACHO_KOD or t == "SYMBOL_STUBS":
        return S_KOD
    if t in ("NON_LAZY_SYMBOL_POINTERS", "LAZY_SYMBOL_POINTERS"):
        return S_YUVA
    if t in ("MOD_INIT_FUNC_POINTERS", "MOD_TERM_FUNC_POINTERS", "INIT_FUNC_OFFSETS"):
        return S_KURUCU
    if ad.startswith(_MACHO_DIL_ONEK):
        return S_DIL
    if ad in _MACHO_YUKLEYICI:
        return S_YUKLEYICI
    if t == "ZEROFILL":
        return S_SIFIR
    if segment == "__DATA_CONST":
        return S_RELRO
    if segment == "__TEXT":
        return S_SALT_OKUNUR
    if segment.startswith("__DATA"):
        return S_YAZILABILIR
    return S_YUKLEYICI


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
    """Yeniden yerleştirme kaydı olan 8 baytlık sözcük."""
    adres: int               # Ghidra adresi
    tur: str                 # lief'in tür adı (yazıldığı gibi)
    hedef: int | None        # program içi hedefin Ghidra adresi
    simge: str | None        # içe aktarılan (ikilide tanımsız) simgenin HAM adı
    ek: int = 0
    simge_turu: str = ""     # lief: FUNC / OBJECT / NOTYPE …; Mach-O'da boş
    zayif: bool = False


@dataclass
class Ikili:
    bicim: str                               # "elf" / "macho"
    fark: int                                # Ghidra adresi − dosyadaki sanal adres
    bolumler: list[Bolum]
    yuvalar: dict[int, Yuva]
    desteklenmeyen: collections.Counter = field(default_factory=collections.Counter)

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


def ikili_oku(yol: Path) -> Ikili:
    """Özgün ikiliyi ``lief`` ile okur (yalnız okuma)."""
    import lief
    b = lief.parse(str(yol))
    if b is None:
        raise SystemExit(f"okunamadı: {yol}")
    if isinstance(b, lief.ELF.Binary):
        fark = kk.Nesne(yol.read_bytes(), str(yol)).adres_farki  # Ghidra adresi − dosya adresi (tek tanım)
        bolumler = []
        for s in b.sections:
            bayrak = [str(f) for f in s.flags_list]
            if not any(x.endswith("ALLOC") for x in bayrak) or s.size == 0:
                continue
            sinif = elf_bolum_sinifi(s.name, str(s.type), bayrak)
            icerik = b"" if str(s.type).endswith("NOBITS") else bytes(s.content)
            bolumler.append(Bolum(s.name, s.virtual_address + fark, s.size, sinif, max(1, s.alignment), icerik))
        yuvalar: dict[int, Yuva] = {}
        ik = Ikili("elf", fark, bolumler, yuvalar)
        for r in b.relocations:
            tur = str(r.type).rsplit(".", 1)[-1]
            adres = r.address + fark
            s = r.symbol if r.has_symbol else None
            ad = s.name if s is not None else ""
            if tur.endswith("_RELATIVE"):
                yuvalar[adres] = Yuva(adres, tur, r.addend + fark, None)
            elif ad and tur.endswith(("_GLOB_DAT", "_JUMP_SLOT", "_ABS64")):
                st = str(s.type).rsplit(".", 1)[-1]
                zayif = str(s.binding).endswith("WEAK")
                if s.shndx != 0 and s.value != 0:
                    yuvalar[adres] = Yuva(adres, tur, s.value + fark + r.addend, None, 0, st, zayif)
                else:
                    yuvalar[adres] = Yuva(adres, tur, None, ad, r.addend, st, zayif)
            else:
                ik.desteklenmeyen[tur] += 1
        return ik
    if isinstance(b, lief.MachO.Binary):
        bolumler = []
        for s in b.sections:
            if s.size == 0:
                continue
            sinif = macho_bolum_sinifi(s.segment_name, s.name, str(s.type))
            icerik = b"" if sinif == S_SIFIR else bytes(s.content)
            bolumler.append(Bolum(f"{s.segment_name},{s.name}", s.virtual_address, s.size, sinif,
                                  1 << s.alignment, icerik))
        yuvalar = {}
        ik = Ikili("macho", 0, bolumler, yuvalar)
        for r in b.relocations:
            if type(r).__name__ == "RelocationFixup":
                yuvalar[r.address] = Yuva(r.address, "zincirli_yeniden_konum", r.target, None)
            else:
                ik.desteklenmeyen[type(r).__name__] += 1
        if b.has_dyld_chained_fixups:
            for x in b.dyld_chained_fixups.bindings:
                ad = x.symbol.name if x.has_symbol else ""
                yuvalar[x.address] = Yuva(x.address, "zincirli_baglama", None, ad or None, x.addend,
                                          "", bool(getattr(x, "weak_import", False)))
        elif b.has_dyld_info:
            for x in b.dyld_info.bindings:
                ad = x.symbol.name if x.has_symbol else ""
                yuvalar[x.address] = Yuva(x.address, "dyld_bilgisi_baglama", None, ad or None, x.addend)
        return ik
    raise SystemExit(f"biçim desteklenmiyor: {yol} ({type(b).__name__})")


# ---------------------------------------------------------------- decompile metnindeki veri adları
_BELIRTEC = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ONALTILIK = re.compile(r"\b0x([0-9a-fA-F]{5,16})\b")
_ADRES_SONU = re.compile(r"([0-9a-fA-F]{6,16})$")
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


_YORUM = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_ISARETCI_SABITI = re.compile(r"\*\s*\)\s*0x([0-9a-fA-F]{5,16})\b")


def yorumsuz(metin: str) -> str:
    """C yorumlarını atar (çıktıdaki ``// adres  adrp x0,0x…`` satırları kod değildir)."""
    return _YORUM.sub(" ", metin)


def metni_tara(metin: str) -> tuple[collections.Counter, collections.Counter, collections.Counter]:
    """Decompile metninden (yorumlar atılarak): veri adı → geçiş; onaltılık sabit → geçiş;
    işaretçiye dönüştürülen onaltılık sabit (``(T *)0x…``) → geçiş."""
    metin = yorumsuz(metin)
    adlar: collections.Counter = collections.Counter()
    for m in _BELIRTEC.finditer(metin):
        a = m.group(0)
        if len(a) >= 9 and veri_adi_sinifi(a) is not None:
            adlar[a] += 1
    sabitler: collections.Counter = collections.Counter()
    for m in _ONALTILIK.finditer(metin):
        sabitler[int(m.group(1), 16)] += 1
    isaretci: collections.Counter = collections.Counter()
    for m in _ISARETCI_SABITI.finditer(metin):
        isaretci[int(m.group(1), 16)] += 1
    return adlar, sabitler, isaretci


def kapsam_sonu(adres: int, sinirlar: Sequence[int], bolum_sonu: int) -> int:
    """``adres``'ten sonraki ilk sınır (sıralı ``sinirlar``) ya da bölüm sonu."""
    i = bisect.bisect_right(sinirlar, adres)
    return min(sinirlar[i], bolum_sonu) if i < len(sinirlar) else bolum_sonu


# ---------------------------------------------------------------- temsil: bölüm nesnesi + takma ad
YUVA_HEPSI = "hepsi"            # yuva bölümü (.got / __got) her zaman taşınır (ön kayıttaki biçim)
YUVA_BASVURULAN = "basvurulan"  # yalnız koddaki bir ad ya da başka bir yuva onu gösteriyorsa
YUVA_KIPLERI = (YUVA_HEPSI, YUVA_BASVURULAN)


def tasinan_bolumler(ik: "Ikili", adlar: Mapping[str, int], yuva_kipi: str = YUVA_HEPSI) -> dict[str, "Bolum"]:
    """Taşınan bölümler. ``basvurulan`` kipinde yuva bölümü, içine koddaki bir ad ya da taşınan başka
    bir bölümdeki yuvanın hedefi düşmüyorsa taşınmaz (bağlayıcı onu yeniden üretir)."""
    if yuva_kipi not in YUVA_KIPLERI:
        raise ValueError("bilinmeyen yuva kipi: %r" % (yuva_kipi,))
    out = {b.ad: b for b in ik.bolumler if b.sinif in TASINAN_SINIFLAR}
    if yuva_kipi == YUVA_HEPSI:
        return out
    hedefler = set(adlar.values())
    for a, y in ik.yuvalar.items():
        kaynak = ik.bolum(a)
        if y.hedef is not None and kaynak is not None and kaynak.sinif in TASINAN_SINIFLAR \
                and kaynak.sinif != S_YUVA:
            hedefler.add(y.hedef)
    for ad in [k for k, b in out.items() if b.sinif == S_YUVA]:
        b = out[ad]
        if not any(b.adres <= h < b.son for h in hedefler):
            del out[ad]
    return out


def bolum_simgesi(b: Bolum) -> str:
    return "kv_" + re.sub(r"[^A-Za-z0-9]", "_", b.ad).strip("_") + "_%x" % b.adres


@dataclass(frozen=True)
class Parca:
    """Bölüm nesnesinin bir alanı: bayt koşusu (``yuva`` yok) ya da işaretçi yuvası."""
    ofset: int
    boy: int
    yuva: Yuva | None = None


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


@dataclass(frozen=True)
class Hedef:
    """Yuvanın C ifadesi için çözülmüş hedef."""
    tur: str            # "bolum" / "islev" / "ithal" / "tasinmayan"
    simge: str = ""     # C tarafındaki belirteç (bölüm nesnesi, işlev adı ya da ithal etiketi)
    ofset: int = 0


def hedef_coz(y: Yuva, ik: Ikili, tasinan: Mapping[str, Bolum], islevler: Mapping[int, str],
              ithal: dict[str, str]) -> Hedef:
    """Yuvanın hedefini simgeye çevirir. ``ithal``: ham simge → C etiketi (doldurulur)."""
    if y.simge is not None:
        etiket = ithal.setdefault(y.simge, "kv_ithal_%d" % len(ithal))
        return Hedef("ithal", etiket, y.ek)
    assert y.hedef is not None
    if y.hedef in islevler:
        return Hedef("islev", islevler[y.hedef], 0)
    b = ik.bolum_ya_da_son(y.hedef)
    if b is not None and b.ad in tasinan:
        return Hedef("bolum", bolum_simgesi(b), y.hedef - b.adres)
    return Hedef("tasinmayan", "", 0)


def _bayt_dizisi(veri: bytes) -> str:
    satirlar = []
    for i in range(0, len(veri), 16):
        satirlar.append("    " + ",".join("0x%02x" % x for x in veri[i:i + 16]))
    return "{\n" + ",\n".join(satirlar) + "\n  }"


def c_adi_simge(ad: str, bicim: str) -> str:
    """C belirtecinin nesne dosyasındaki simge adı (Mach-O'da ``_`` öneki)."""
    return "_" + ad if bicim == "macho" else ad


def veri_birimi_uret(ik: Ikili, adlar: Mapping[str, int], islevler: Mapping[int, str],
                     yuva_kipi: str = YUVA_HEPSI) -> tuple[str, dict]:
    """Veri biriminin C kaynağı + üretim kaydı (sayılar; ad listesi kayda girmez).

    ``adlar``: koddaki adresli veri adı → Ghidra adresi. ``islevler``: işlev başı adresi → C adı.
    """
    tasinan = tasinan_bolumler(ik, adlar, yuva_kipi)
    ithal: dict[str, str] = {}
    govde: list[str] = []
    kayit = {"bolum": [], "yuva_hedefi": collections.Counter(), "tasinmayan_hedefli_yuva": 0}
    islev_bildirimleri: set[str] = set()
    plan: dict[str, list[tuple[Parca, Hedef | None]]] = {}
    for b in tasinan.values():
        if b.sinif == S_SIFIR:
            continue
        satir = []
        for p in parcala(b, ik.yuvalar):
            h = None
            if p.yuva is not None:
                h = hedef_coz(p.yuva, ik, tasinan, islevler, ithal)
                kayit["yuva_hedefi"][h.tur] += 1
                if h.tur == "islev":
                    islev_bildirimleri.add(h.simge)
            satir.append((p, h))
        plan[b.ad] = satir
    bas = ["/* GK-V0 yoklaması: veri birimi (üretilmiştir; elle düzenlenmez). */",
           "typedef unsigned char kv_bayt;"]
    for f in sorted(islev_bildirimleri):
        bas.append(f"extern void {f}();")
    for ham, etiket in sorted(ithal.items(), key=lambda kv: kv[1]):
        zayif = any(y.simge == ham and y.zayif for y in ik.yuvalar.values())
        bas.append("extern char %s[] __asm__(\"%s\")%s;" % (
            etiket, ham, " __attribute__((weak))" if zayif else ""))
    for b in tasinan.values():
        s = bolum_simgesi(b)
        if b.sinif == S_SIFIR:
            bas.append(f"extern kv_bayt {s}[{b.boy}];")
        else:
            # ileri bildirim: bir bölümün yuvası daha sonra tanımlanan bölümü gösterebilir
            sabit = "const " if b.sinif == S_SALT_OKUNUR else ""
            bas.append(f"struct {s}_t;")
            bas.append(f"extern {sabit}struct {s}_t {s};")
    for b in tasinan.values():
        s = bolum_simgesi(b)
        if b.sinif == S_SIFIR:
            # açık ilk değer: Mach-O'da ilk değersiz dizi ORTAK simge olur ve takma ad bağlanamaz
            # (mac/tmux'ta ölçüldü: sıfır bölümlerdeki 286 takma adın 286'sı tanımsız kaldı)
            govde.append(f"__attribute__((aligned({b.hiza}))) kv_bayt {s}[{b.boy}] = {{0}};")
            kayit["bolum"].append({"sinif": b.sinif, "boy": b.boy, "yuva": 0, "bayt": 0})
            continue
        alanlar, ilk = [], []
        n_yuva = n_bayt = 0
        for i, (p, h) in enumerate(plan[b.ad]):
            if h is None or h.tur == "tasinmayan":
                if h is not None:
                    kayit["tasinmayan_hedefli_yuva"] += 1
                alanlar.append(f"  kv_bayt b{i}[{p.boy}];")
                ilk.append("  " + _bayt_dizisi(b.icerik[p.ofset:p.ofset + p.boy]))
                n_bayt += p.boy
            else:
                alanlar.append(f"  const void *p{i};")
                if h.tur == "bolum":
                    ifade = f"(const char *)&{h.simge} + {h.ofset}" if h.ofset else f"(const char *)&{h.simge}"
                elif h.tur == "islev":
                    ifade = f"(const void *){h.simge}"
                else:
                    ifade = f"(const char *){h.simge} + {h.ofset}" if h.ofset else f"(const char *){h.simge}"
                ilk.append("  " + ifade)
                n_yuva += 1
        sabit = "const " if b.sinif == S_SALT_OKUNUR else ""
        govde.append(f"struct {s}_t {{\n" + "\n".join(alanlar) + "\n} __attribute__((packed));")
        govde.append(f"__attribute__((aligned({b.hiza}))) {sabit}struct {s}_t {s} = {{\n"
                     + ",\n".join(ilk) + "\n};")
        kayit["bolum"].append({"sinif": b.sinif, "boy": b.boy, "yuva": n_yuva, "bayt": n_bayt})
    # takma adlar
    asm: list[str] = []
    n_takma = n_disarida = 0
    for ad in sorted(adlar):
        adres = adlar[ad]
        b = ik.bolum_ya_da_son(adres)
        if b is None or b.ad not in tasinan:
            n_disarida += 1
            continue
        sa = c_adi_simge(ad, ik.bicim)
        sb = c_adi_simge(bolum_simgesi(b), ik.bicim)
        o = adres - b.adres
        asm.append(f".globl {sa}")
        if ik.bicim == "macho":
            asm.append(f".alt_entry {sa}")
        asm.append(f".set {sa}, {sb} + {o}")
        n_takma += 1
    kuyruk = []
    if asm:
        kuyruk.append("__asm__(\n" + "\n".join('  "%s\\n"' % s for s in asm) + "\n);")
    kayit["takma_ad"] = n_takma
    kayit["tasinan_bolum_disi_ad"] = n_disarida
    kayit["ithal_simge"] = len(ithal)
    kayit["yuva_hedefi"] = dict(sorted(kayit["yuva_hedefi"].items()))
    return "\n".join(bas + [""] + govde + [""] + kuyruk) + "\n", kayit


# ---------------------------------------------------------------- (a) ölçütü: nesne ↔ özgün
def nm_ayristir(metin: str) -> tuple[dict[str, tuple[str, int]], set[str]]:
    """``nm -P`` çıktısı → (tanımlı ad → (tür harfi, değer)), tanımsız adlar."""
    tanimli: dict[str, tuple[str, int]] = {}
    tanimsiz: set[str] = set()
    for satir in metin.splitlines():
        p = satir.split()
        if len(p) < 2:
            continue
        ad, tur = p[0], p[1]
        if tur in ("U", "w", "v"):
            tanimsiz.add(ad)
        elif len(p) >= 3:
            try:
                tanimli[ad] = (tur, int(p[2], 16))
            except ValueError:
                continue
    return tanimli, tanimsiz


def nm_oku(nesne: Path) -> str:
    return subprocess.run([BY.NM, "-P", str(nesne)], capture_output=True, text=True, errors="replace",
                          check=True).stdout


def bayt_karsilastir(ozgun: bytes, aday: bytes, yuva_ofsetleri: Iterable[int]) -> dict:
    """Yuva dışı baytların eşitliği (yuvanın 8 baytı karşılaştırmaya girmez)."""
    maske = bytearray(len(ozgun))
    for o in yuva_ofsetleri:
        for i in range(o, min(o + 8, len(ozgun))):
            maske[i] = 1
    toplam = esit = 0
    for i in range(len(ozgun)):
        if maske[i]:
            continue
        toplam += 1
        if i < len(aday) and aday[i] == ozgun[i]:
            esit += 1
    return {"bayt": toplam, "esit": esit, "boy_esit": len(ozgun) == len(aday)}


def elf_nesne_oku(yol: Path) -> dict:
    """Derlenen ELF nesnesi: simge → (bölüm dizini, değer, boy), bölüm içerikleri, yeniden yerleştirmeler."""
    import lief
    o = lief.parse(str(yol))
    bolumler = list(o.sections)
    dizin = {id_: i for i, id_ in enumerate(s.name for s in bolumler)}
    simgeler: dict[str, tuple[int, int, int]] = {}
    bolum_simgeleri: dict[int, str] = {}
    for s in o.symtab_symbols:
        if str(s.type).endswith("SECTION"):
            continue
        if s.name and s.shndx != 0:
            simgeler[s.name] = (s.shndx, s.value, s.size)
    yer = []
    for r in o.relocations:
        s = r.symbol if r.has_symbol else None
        sec = r.section if hasattr(r, "section") and r.section is not None else None
        hedef_bolum = None
        if s is not None and str(s.type).endswith("SECTION"):
            hedef_bolum = s.shndx
        ad = s.name if s is not None else ""
        yer.append({"bolum": dizin.get(sec.name) if sec is not None else None, "ofset": r.address,
                    "tur": str(r.type).rsplit(".", 1)[-1], "simge": ad, "simge_c": ad,
                    "simge_bolumu": hedef_bolum, "ek": r.addend})
    icerik = {i: (b"" if str(s.type).endswith("NOBITS") else bytes(s.content)) for i, s in enumerate(bolumler)}
    adlar = {i: s.name for i, s in enumerate(bolumler)}
    turler = {i: str(s.type).rsplit(".", 1)[-1] for i, s in enumerate(bolumler)}
    return {"simge": simgeler, "icerik": icerik, "bolum_adi": adlar, "bolum_turu": turler, "yer": yer,
            "dizin": dizin, "bolum_simgesi": bolum_simgeleri}


_OTOOL_BASLIK = re.compile(r"^Relocation information \(([^)]+)\) \d+ entries")


def otool_r_ayristir(metin: str) -> list[tuple[str, int, str, bool, str]]:
    """``otool -rv`` çıktısı → [(bölüm "SEG,SECT", bölüm içi ofset, tür, dış simgeli mi, simge / değer)]."""
    out: list[tuple[str, int, str, bool, str]] = []
    bolum = ""
    for satir in metin.splitlines():
        m = _OTOOL_BASLIK.match(satir)
        if m:
            bolum = m.group(1)
            continue
        p = satir.split()
        if not bolum or len(p) < 7 or p[0] == "address":
            continue
        try:
            ofset = int(p[0], 16)
        except ValueError:
            continue
        # sütunlar: address pcrel length extern type scattered symbolnum/value (length "?( 3)" iki parça
        # olabilir): sondan sayılır
        out.append((bolum, ofset, p[-3], p[-4] == "True", p[-1]))
    return out


def macho_nesne_oku(yol: Path) -> dict:
    """Derlenen Mach-O nesnesi, ``elf_nesne_oku`` ile aynı biçimde.

    Simge anahtarı C adıdır (baştaki ``_`` atılır); yeniden yerleştirmede ``simge`` HAM addır. Ek,
    yuvanın yerindeki 8 bayttır (``lief``'in verdiği kayıt eki taşımıyor; nesnede yerinde yazılı).
    Simge boyu Mach-O'da yoktur (0 yazılır; boy karşılaştırması yapılmaz).
    """
    import lief
    o = lief.parse(str(yol))
    bolumler = list(o.sections)
    simgeler: dict[str, tuple[int, int, int]] = {}
    for s in o.symbols:
        ns = s.numberof_sections
        if not s.name or not ns or ns > len(bolumler):
            continue
        sec = bolumler[ns - 1]
        ad = s.name[1:] if s.name.startswith("_") else s.name
        simgeler[ad] = (ns - 1, s.value - sec.virtual_address, 0)
    turler = {i: ("NOBITS" if str(sec.type).endswith("ZEROFILL") else "PROGBITS") for i, sec in enumerate(bolumler)}
    icerik = {i: (b"" if turler[i] == "NOBITS" else bytes(sec.content)) for i, sec in enumerate(bolumler)}
    # Yeniden yerleştirme kayıtları ``/usr/bin/otool -rv``'den: ``lief``'in ``address`` alanı nesnede
    # bölümün dosya ofsetini de içeriyor (kv.o'da ölçüldü: 181616 = ``__data``'nın dosya ofseti).
    dizin = {f"{x.segment_name},{x.name}": i for i, x in enumerate(bolumler)}
    cikti = subprocess.run([OTOOL, "-rv", str(yol)], capture_output=True, text=True, errors="replace",
                           check=True).stdout
    yer = []
    for bolum_adi, ofset, tur, dis, ham in otool_r_ayristir(cikti):
        i = dizin.get(bolum_adi)
        if i is None:
            continue
        ek = int.from_bytes(icerik[i][ofset:ofset + 8], "little") if icerik[i] else 0
        yer.append({"bolum": i, "ofset": ofset, "tur": tur, "simge": ham if dis else "",
                    "simge_c": (ham[1:] if ham.startswith("_") else ham) if dis else "",
                    "simge_bolumu": None if dis else -1, "ek": ek})
    return {"simge": simgeler, "icerik": icerik, "bolum_adi": {i: f"{x.segment_name},{x.name}" for i, x in enumerate(bolumler)},
            "bolum_turu": turler, "yer": yer, "dizin": {}, "bolum_simgesi": {}}


def dogrula_elf(ik: Ikili, adlar: Mapping[str, int], islevler: Mapping[int, str], nesne: Path,
                yuva_kipi: str = YUVA_HEPSI) -> dict:
    """(a) ölçütü, ELF: bayt + işaretçi sözcüğü + takma ad ofseti, bölüm bölüm."""
    n = elf_nesne_oku(nesne) if ik.bicim == "elf" else macho_nesne_oku(nesne)
    tasinan = tasinan_bolumler(ik, adlar, yuva_kipi)
    islev_adi_adres = {v: k for k, v in islevler.items()}
    ithal_adlari = {y.simge for y in ik.yuvalar.values() if y.simge is not None}
    # nesnedeki yeniden yerleştirmeler: (bölüm adı, ofset) → kayıt
    yer = {(r["bolum"], r["ofset"]): r for r in n["yer"]}
    sonuc_tur = collections.Counter(r["tur"] for r in n["yer"])
    blob = {}  # simge → (shndx, değer, Bolum)
    for b in tasinan.values():
        s = n["simge"].get(bolum_simgesi(b))
        if s is not None:
            blob[bolum_simgesi(b)] = (s[0], s[1], b)

    def geri_coz(r: dict) -> tuple | None:
        """Nesnedeki yeniden yerleştirmenin hedefi → özgün anlamda ("adres", a) / ("ithal", ad, ek)."""
        ad = r["simge_c"]
        if r["simge_bolumu"] is not None:
            for sh, deger, b in blob.values():
                if sh == r["simge_bolumu"] and deger <= r["ek"] <= deger + b.boy:
                    return ("adres", b.adres + r["ek"] - deger)
            return None
        if r["simge"] in ithal_adlari:
            return ("ithal", r["simge"], r["ek"])
        if ad in blob:
            return ("adres", blob[ad][2].adres + r["ek"])
        # İçe aktarılan ad önce: çıktıda içe aktarım taslağı (PLT saplaması) içe aktarılan işlevle AYNI
        # adı taşır (``function_index.json``); ad özgün ikilide içe aktarılan simgeyse hedef odur.
        if ad in islev_adi_adres:
            return ("adres", islev_adi_adres[ad] + r["ek"])
        if ad in n["simge"]:
            return None
        return ("ithal", r["simge"], r["ek"])

    sonuc = {"bolum": [], "bayt": 0, "bayt_esit": 0, "yuva": 0, "yuva_esit": 0,
             "yuva_farki": collections.Counter(), "bolum_nesnesi": 0, "bolum_nesnesi_eksik": 0}
    for b in tasinan.values():
        s = n["simge"].get(bolum_simgesi(b))
        if s is None:
            sonuc["bolum_nesnesi_eksik"] += 1
            continue
        sonuc["bolum_nesnesi"] += 1
        sh, deger, boy = s
        satir = {"sinif": b.sinif, "boy": b.boy, "nesne_boyu": boy,
                 "nesne_bolumu_turu": n["bolum_turu"].get(sh), "hiza_tutuyor": deger % b.hiza == 0}
        if ik.bicim != "elf":
            satir["nesne_boyu"] = None      # Mach-O simgesi boy taşımaz
            satir["hiza_tutuyor"] = None    # nesne içi adres bölüm tabanına göre; ölçülmedi
        if b.sinif == S_SIFIR:
            satir.update({"bayt": 0, "esit": 0, "sifir_bolumde": n["bolum_turu"].get(sh) == "NOBITS",
                          "boy_esit": (boy == b.boy) if ik.bicim == "elf" else None})
            sonuc["bolum"].append(satir)
            continue
        aday = n["icerik"][sh][deger:deger + b.boy]
        parcalar = parcala(b, ik.yuvalar)
        yuva_ofsetleri = [p.ofset for p in parcalar if p.yuva is not None]
        k = bayt_karsilastir(b.icerik, aday, yuva_ofsetleri)
        ithal_sayaci: dict[str, str] = {}
        y_esit = 0
        for p in parcalar:
            if p.yuva is None:
                continue
            h = hedef_coz(p.yuva, ik, tasinan, islevler, ithal_sayaci)
            r = yer.get((sh, deger + p.ofset))
            if h.tur == "tasinmayan":
                # bayt olarak taşındı: özgün baytla eşit mi (yeniden yerleştirme beklenmez)
                ayni = r is None and aday[p.ofset:p.ofset + 8] == b.icerik[p.ofset:p.ofset + 8]
                sonuc["yuva_farki"]["tasinmayan_hedef"] += 1
                if not ayni:
                    sonuc["yuva_farki"]["tasinmayan_hedef_bayti_farkli"] += 1
                continue
            if r is None:
                sonuc["yuva_farki"]["nesnede_kayit_yok"] += 1
                continue
            g = geri_coz(r)
            if p.yuva.simge is not None:
                beklenen: tuple = ("ithal", p.yuva.simge, p.yuva.ek)
            else:
                beklenen = ("adres", p.yuva.hedef)
            if g == beklenen:
                y_esit += 1
            else:
                sonuc["yuva_farki"]["hedef_farkli"] += 1
        satir.update(k)
        satir.update({"yuva": len(yuva_ofsetleri), "yuva_esit": y_esit})
        sonuc["bolum"].append(satir)
        sonuc["bayt"] += k["bayt"]
        sonuc["bayt_esit"] += k["esit"]
        sonuc["yuva"] += len(yuva_ofsetleri)
        sonuc["yuva_esit"] += y_esit
    # takma adlar
    takma = takma_esit = takma_yok = 0
    for ad, adres in adlar.items():
        b = ik.bolum_ya_da_son(adres)
        if b is None or b.ad not in tasinan:
            continue
        takma += 1
        s = n["simge"].get(ad)
        bs = n["simge"].get(bolum_simgesi(b))
        if s is None or bs is None:
            takma_yok += 1
        elif s[0] == bs[0] and s[1] - bs[1] == adres - b.adres:
            takma_esit += 1
    sonuc.update({"takma_ad": takma, "takma_ad_esit": takma_esit, "takma_ad_nesnede_yok": takma_yok})
    sonuc["yuva_farki"] = dict(sonuc["yuva_farki"])
    sonuc["nesne_yeniden_yerlestirme_turu"] = dict(sorted(sonuc_tur.items()))
    return sonuc


# ---------------------------------------------------------------- girdiler (S8 tabanı)
@dataclass(frozen=True)
class Girdi:
    anahtar: str
    ikili: Path
    statik: Path
    proje: Path


def girdi_bul(taban: Path, anahtar: str) -> Girdi:
    kok = taban / anahtar
    alanlar = sorted((kok / "ws" / "workspaces").glob("*/*"))
    if not alanlar:
        raise SystemExit(f"çalışma alanı yok: {kok}")
    alan = alanlar[-1]
    ham = [p for p in (alan / "raw").iterdir() if p.suffix != ".json"]
    if len(ham) != 1:
        raise SystemExit(f"özgün ikili tekil değil: {alan / 'raw'}")
    return Girdi(anahtar, ham[0], alan / "static", kok / "out" / "src")


def _json(yol: Path):
    return json.loads(yol.read_text(encoding="utf-8"))


def islev_haritasi(g: Girdi) -> dict[int, str]:
    """İşlev başı adresi → çıktıdaki C adı (``function_index.json``: ``ad`` yoksa ``birim``)."""
    out: dict[int, str] = {}
    for f in _json(g.proje / "function_index.json").get("fonksiyonlar", []):
        try:
            a = int(str(f["adres"]), 16)
        except (KeyError, ValueError):
            continue
        ad = f.get("ad") or f.get("birim")
        if ad and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ad):
            out.setdefault(a, ad)
    return out


def metin_adlari(g: Girdi) -> tuple[collections.Counter, collections.Counter, collections.Counter, int]:
    adlar: collections.Counter = collections.Counter()
    sabitler: collections.Counter = collections.Counter()
    isaretci: collections.Counter = collections.Counter()
    n = 0
    for c in sorted((g.proje / "src").rglob("*.c")):
        a, s, i = metni_tara(c.read_text(encoding="utf-8", errors="replace"))
        adlar.update(a)
        sabitler.update(s)
        isaretci.update(i)
        n += 1
    return adlar, sabitler, isaretci, n


def dokum_dizini(g: Girdi) -> tuple[dict, dict[int, dict]]:
    d = _json(g.statik / "ghidra_data.json")
    idx: dict[int, dict] = {}
    for k in d.get("kayitlar", []):
        try:
            idx.setdefault(int(k["adres"], 16), k)
        except ValueError:
            continue  # EXTERNAL:… gibi adresler
    return d, idx


# ---------------------------------------------------------------- envanter
def sezgi_olc(ik: Ikili) -> dict:
    """Kayıtsız (PIE olmayan) ikili için sezgi kuralının ölçümü: 8'e hizalı sözcüğün değeri görüntüde
    bir bölüme düşüyor mu ↔ gerçek yeniden yerleştirme kaydı (program içi hedefli)."""
    aralik = [(b.adres, b.son) for b in ik.bolumler]
    aday = dogru = 0
    gercek = 0
    for b in ik.bolumler:
        if b.sinif not in (S_SALT_OKUNUR, S_RELRO, S_YAZILABILIR):
            continue
        ic = {a for a, y in ik.yuvalar.items() if b.adres <= a < b.son and y.hedef is not None}
        gercek += len(ic)
        bas = (-b.adres) % 8
        for o in range(bas, b.boy - 7, 8):
            v = int.from_bytes(b.icerik[o:o + 8], "little")
            if v == 0:
                continue
            w = v + ik.fark
            if any(x <= w < y for x, y in aralik):
                aday += 1
                if b.adres + o in ic:
                    dogru += 1
    return {"gercek_program_ici_yuva": gercek, "sezgi_adayi": aday, "sezgi_dogru": dogru,
            "sezgi_yanlis_alarm": aday - dogru, "sezgi_kacan": gercek - dogru}


def envanter_tek(g: Girdi) -> dict:
    ik = ikili_oku(g.ikili)
    adlar, sabitler, isaretci_sabitleri, n_dosya = metin_adlari(g)
    dokum, idx = dokum_dizini(g)
    islevler = islev_haritasi(g)
    ad_adres = {a: veri_adi_sinifi(a) for a in adlar}
    adresler: dict[int, set[str]] = collections.defaultdict(set)
    for a, (sinif, adres, _onek) in ad_adres.items():
        adresler[adres].add(a)
    out: dict = {"anahtar": g.anahtar, "bicim": ik.bicim, "c_dosya": n_dosya,
                 "ikili_sha256": hashlib.sha256(g.ikili.read_bytes()).hexdigest(),
                 "dokum_durum": dokum.get("durum"), "dokum_kayit": dokum.get("kayit_sayisi"),
                 "desteklenmeyen_yeniden_yerlestirme": dict(ik.desteklenmeyen)}
    # 1) adlar, sınıf sınıf
    sinif_ad = collections.Counter(v[0] + ("_onekli" if v[2] else "") for v in ad_adres.values())
    sinif_gecis = collections.Counter()
    for a, v in ad_adres.items():
        sinif_gecis[v[0] + ("_onekli" if v[2] else "")] += adlar[a]
    out["ad_sinifi"] = dict(sorted(sinif_ad.items()))
    out["ad_gecisi"] = dict(sorted(sinif_gecis.items()))
    out["ayri_ad"] = len(adlar)
    out["ayri_adres"] = len(adresler)
    out["cift_yazimli_adres"] = sum(
        1 for s in adresler.values() if any(x.startswith("_") for x in s) and any(not x.startswith("_") for x in s))
    # 2) bölüm, 3) döküm karşılığı, 4) işaretçi
    sinirlar_bolum: dict[str, list[int]] = collections.defaultdict(list)
    for a in set(adresler) | set(idx):
        b = ik.bolum(a)
        if b is not None:
            sinirlar_bolum[b.ad].append(a)
    for v in sinirlar_bolum.values():
        v.sort()
    yuva_sirali = sorted(ik.yuvalar)
    bolum_say = collections.Counter()
    sinif_say = collections.Counter()
    dokum_tur = collections.Counter()
    boy_bilinen = ilk_yuva = kapsam_yuva = sinir_adi = bolum_disi = 0
    for a in adresler:
        b = ik.bolum(a)
        if b is None:
            c = ik.bolum_ya_da_son(a)
            if c is not None:
                sinir_adi += 1
                bolum_say[c.ad + " (son)"] += 1
                sinif_say[c.sinif] += 1
            else:
                bolum_disi += 1
                bolum_say["(bölüm dışı)"] += 1
                sinif_say["bolum_disi"] += 1
        else:
            bolum_say[b.ad] += 1
            sinif_say[b.sinif] += 1
        k = idx.get(a)
        dokum_tur[k["tur"] if k else "dokumde_yok"] += 1
        if k and k.get("boyut"):
            boy_bilinen += 1
        if b is None:
            continue
        if a in ik.yuvalar:
            ilk_yuva += 1
        son = kapsam_sonu(a, sinirlar_bolum[b.ad], b.son)
        i = bisect.bisect_left(yuva_sirali, a)
        if i < len(yuva_sirali) and yuva_sirali[i] < son:
            kapsam_yuva += 1
    out["adres_bolumu"] = dict(sorted(bolum_say.items()))
    out["adres_sinifi"] = dict(sorted(sinif_say.items()))
    out["adres_dokum_turu"] = dict(sorted(dokum_tur.items()))
    out["adres_boyu_bilinen"] = boy_bilinen
    out["adres_ilk_sozcugu_yuva"] = ilk_yuva
    out["adres_kapsaminda_yuva"] = kapsam_yuva
    out["adres_bolum_sonunda"] = sinir_adi
    out["adres_bolum_disi"] = bolum_disi
    # 5) yuvalar: bölüm sınıfı × hedef sınıfı
    yuva_tablo = collections.Counter()
    yuva_tur = collections.Counter()
    for a, y in ik.yuvalar.items():
        b = ik.bolum(a)
        kaynak = b.sinif if b is not None else "bolum_disi"
        yuva_tur[y.tur] += 1
        if y.simge is not None:
            hedef = "ithal_" + (y.simge_turu.lower() or "simge")
        else:
            hb = ik.bolum_ya_da_son(y.hedef)
            if y.hedef in islevler:
                hedef = "islev_basi"
            elif hb is None:
                hedef = "bolum_disi"
            elif hb.sinif == S_KOD:
                hedef = "kod_ici"
            elif hb.sinif in TASINAN_SINIFLAR:
                hedef = "veri"
            else:
                hedef = "tasinmayan_" + hb.sinif
        yuva_tablo[kaynak + " -> " + hedef] += 1
    out["yuva"] = len(ik.yuvalar)
    out["yuva_turu"] = dict(sorted(yuva_tur.items()))
    out["yuva_kaynak_hedef"] = dict(sorted(yuva_tablo.items()))
    out["sezgi"] = sezgi_olc(ik)
    # 6) bölüm çizelgesi (taşınan / taşınmayan bayt)
    bolum_ozet = collections.defaultdict(lambda: {"bolum": 0, "bayt": 0})
    for b in ik.bolumler:
        bolum_ozet[b.sinif]["bolum"] += 1
        bolum_ozet[b.sinif]["bayt"] += b.boy
    out["bolum_sinifi"] = {k: v for k, v in sorted(bolum_ozet.items())}
    out["bolumler"] = [{"ad": b.ad, "sinif": b.sinif, "boy": b.boy, "hiza": b.hiza} for b in ik.bolumler]
    # 7) döküm: koddan başvurulan kayıtlar (metinde adı geçmeyenler dahil), anahtar tablosu izi
    basvurulan = [k for k in dokum.get("kayitlar", []) if k.get("basvuru_sayisi")]
    out["dokum_basvurulan_kayit"] = len(basvurulan)
    out["dokum_basvurulan_tur"] = dict(sorted(collections.Counter(k["tur"] for k in basvurulan).items()))
    out["dokum_basvurulan_boyutsuz"] = sum(1 for k in basvurulan if not k.get("boyut"))
    out["dokum_anahtar_tablosu"] = sum(
        1 for k in dokum.get("kayitlar", [])
        if str(k.get("ghidra_adi") or k.get("ad")).startswith(("switchdataD_", "switchD_")))
    out["dokum_kume"] = dokum.get("kume_sayilari")
    # 7b) dizgi kimliği riski: hem koddan başvurulan (kodda dizgi sabiti olarak yazılır) hem de bir
    # veri yuvasının gösterdiği dizgi kaydı → taşınınca iki ayrı kopya (işaretçi eşitliği bozulabilir)
    yuva_hedefleri = collections.Counter(y.hedef for y in ik.yuvalar.values() if y.hedef is not None)
    dizgi_kod = {a for a, k in idx.items() if k["tur"] == "dizgi" and k.get("basvuru_sayisi")}
    out["dizgi_koddan_basvurulan"] = len(dizgi_kod)
    out["dizgi_hem_kod_hem_yuva"] = sum(1 for a in dizgi_kod if a in yuva_hedefleri)
    out["dizgi_yuva_hedefi"] = sum(1 for a, k in idx.items() if k["tur"] == "dizgi" and a in yuva_hedefleri)
    # 7c) bitişik bölüm sınırı: önceki taşınan bölümün sonuyla aynı adreste başlayan bölümün başındaki ad
    # (özgünde "öncekinin bir-sonrası" ile "sonrakinin başı" aynı adres; taşınınca ayrışır)
    sonlar = {b.son for b in ik.bolumler if b.sinif in TASINAN_SINIFLAR}
    out["adres_bitisik_bolum_basinda"] = sum(
        1 for a in adresler
        if (bb := ik.bolum(a)) is not None and bb.adres == a and a in sonlar)
    out["bitisik_tasinan_bolum_cifti"] = sum(
        1 for b in ik.bolumler if b.sinif in TASINAN_SINIFLAR and b.adres in sonlar)
    # 8) doğrudan adres sabiti adayı: onaltılık sabit, taşınan bir bölümün içinde (yorumlar hariç)
    def say(c: collections.Counter) -> dict:
        ayri = gecis = 0
        for v, n in c.items():
            b = ik.bolum(v)
            if b is not None and b.sinif in TASINAN_SINIFLAR:
                ayri += 1
                gecis += n
        return {"ayri_deger": ayri, "gecis": gecis}
    out["adres_sabiti_adayi"] = say(sabitler)
    out["adres_sabiti_isaretci_donusumlu"] = say(isaretci_sabitleri)
    return out


def _kunye() -> dict:
    import lief
    def sha(yol: Path) -> str:
        return hashlib.sha256(yol.read_bytes()).hexdigest()
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
            "betik_sha256": sha(Path(__file__)), "lief": lief.__version__, "python": sys.version.split()[0],
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout.strip(),
            "clang": subprocess.run([BY.CLANG, "--version"], capture_output=True, text=True,
                                    check=False).stdout.splitlines()[:1]}


def komut_envanter(a: argparse.Namespace) -> int:
    a.cikti.mkdir(parents=True, exist_ok=True)
    out = {"kunye": _kunye(), "s8_taban": str(a.s8_taban), "ikililer": []}
    for anahtar in (a.yalniz or ANAHTARLAR):
        g = girdi_bul(a.s8_taban, anahtar)
        e = envanter_tek(g)
        out["ikililer"].append(e)
        print(f"{anahtar}: ad {e['ayri_ad']}, adres {e['ayri_adres']}, yuva {e['yuva']}", flush=True)
    (a.cikti / "envanter.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def _hazirla(a: argparse.Namespace):
    g = girdi_bul(a.s8_taban, a.anahtar)
    ik = ikili_oku(g.ikili)
    adlar, _s, _i, _n = metin_adlari(g)
    ad_adres = {ad: veri_adi_sinifi(ad)[1] for ad in adlar}
    return g, ik, ad_adres, islev_haritasi(g)


def komut_uret(a: argparse.Namespace) -> int:
    g, ik, ad_adres, islevler = _hazirla(a)
    kaynak, kayit = veri_birimi_uret(ik, ad_adres, islevler, a.yuva)
    kayit["yuva_kipi"] = a.yuva
    a.cikti.mkdir(parents=True, exist_ok=True)
    (a.cikti / "kv.c").write_text(kaynak, encoding="utf-8")
    kayit["kaynak_sha256"] = hashlib.sha256(kaynak.encode("utf-8")).hexdigest()
    kayit["kaynak_bayt"] = len(kaynak.encode("utf-8"))
    (a.cikti / "uretim.json").write_text(json.dumps(kayit, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(kayit, ensure_ascii=False))
    return 0


def derle(kaynak: Path, nesne: Path, bicim: str) -> subprocess.CompletedProcess:
    return subprocess.run([BY.CLANG, "-c", f"--target={BY.UCLU[bicim]}", "-ffreestanding", BY.PROFIL, "-w",
                           str(kaynak), "-o", str(nesne)], capture_output=True, text=True, check=False)


def komut_dogrula(a: argparse.Namespace) -> int:
    g, ik, ad_adres, islevler = _hazirla(a)
    kaynak = a.cikti / "kv.c"
    nesne = a.cikti / "kv.o"
    r = derle(kaynak, nesne, ik.bicim)
    out: dict = {"kunye": _kunye(), "anahtar": a.anahtar, "bicim": ik.bicim,
                 "derleme": {"cikis": r.returncode, "stderr_satir": len(r.stderr.splitlines())}}
    if r.returncode != 0:
        (a.cikti / "derleme_stderr.txt").write_text(r.stderr, encoding="utf-8")
        out["hukum"] = "derlenmedi"
    else:
        out["a"] = dogrula_elf(ik, ad_adres, islevler, nesne, a.yuva)
        # bağımsız okuyucuyla çapraz denetim (ELF) / Mach-O'nun tek ölçütü: nm
        out["nm"] = dogrula_nm(ik, ad_adres, nesne, a.yuva)
        out.setdefault("a", out["nm"])
    out["yuva_kipi"] = a.yuva
    (a.cikti / "dogrula.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.get("a", out).items() if k != "bolum"}, ensure_ascii=False))
    if "nm" in out:
        print("nm:", json.dumps(out["nm"], ensure_ascii=False))
    return 0 if r.returncode == 0 else 1


def dogrula_nm(ik: Ikili, adlar: Mapping[str, int], nesne: Path, yuva_kipi: str = YUVA_HEPSI) -> dict:
    """Dar ölçüt (``nm``; biçimden bağımsız): yalnız takma ad ofsetleri; bayt ve yuva karşılaştırması YOK."""
    tanimli, _t = nm_ayristir(nm_oku(nesne))
    tasinan = tasinan_bolumler(ik, adlar, yuva_kipi)
    takma = esit = yok = 0
    for ad, adres in adlar.items():
        b = ik.bolum_ya_da_son(adres)
        if b is None or b.ad not in tasinan:
            continue
        takma += 1
        s = tanimli.get(c_adi_simge(ad, ik.bicim))
        bs = tanimli.get(c_adi_simge(bolum_simgesi(b), ik.bicim))
        if s is None or bs is None:
            yok += 1
        elif s[1] - bs[1] == adres - b.adres:
            esit += 1
    return {"olcut": "yalniz_takma_ad (bayt ve yuva ölçülmedi)", "takma_ad": takma, "takma_ad_esit": esit,
            "takma_ad_nesnede_yok": yok,
            "bolum_nesnesi": sum(1 for b in tasinan.values() if c_adi_simge(bolum_simgesi(b), ik.bicim) in tanimli),
            "bolum_nesnesi_beklenen": len(tasinan)}


# ---------------------------------------------------------------- (b) ölçütü: tanımsız veri simgesi
def baglama_say(birimler: Mapping[str, tuple[dict, set[str]]], veri: tuple[dict, set[str]] | None,
                macho: bool = False) -> dict:
    """Birim nesnelerinin çözülmeyen adları; ``veri`` verilirse veri nesnesi eklenmiş hâliyle."""
    tanimli: set[str] = set()
    tanimsiz: set[str] = set()
    for t, u in birimler.values():
        tanimli |= set(t)
        tanimsiz |= u
    if veri is not None:
        tanimli |= set(veri[0])
        tanimsiz |= veri[1]
    kalan = tanimsiz - tanimli

    def c(ad: str) -> str:
        return ad[1:] if macho and ad.startswith("_") else ad

    veri_adi = {x for x in kalan if veri_adi_sinifi(c(x)) is not None}
    return {"cozulmeyen": len(kalan), "cozulmeyen_veri_adi": len(veri_adi),
            "cozulmeyen_diger": len(kalan) - len(veri_adi)}


def komut_baglama(a: argparse.Namespace) -> int:
    birimler = {}
    for o in sorted(a.nesneler.rglob("*.o")):
        birimler[str(o)] = nm_ayristir(nm_oku(o))
    veri = nm_ayristir(nm_oku(a.veri_nesnesi))
    once = baglama_say(birimler, None, a.macho)
    sonra = baglama_say(birimler, veri, a.macho)
    birim_tanimli = set().union(*[set(t) for t, _u in birimler.values()]) if birimler else set()
    birim_tanimsiz = set().union(*[u for _t, u in birimler.values()]) if birimler else set()
    yeni = veri[1] - birim_tanimli - birim_tanimsiz
    out = {"kunye": _kunye(), "birim_nesnesi": len(birimler), "once": once, "sonra": sonra,
           "veri_nesnesinin_getirdigi_yeni_tanimsiz": len(yeni),
           "veri_nesnesi_tanimli": len(veri[0]), "veri_nesnesi_tanimsiz": len(veri[1])}
    a.cikti.parent.mkdir(parents=True, exist_ok=True)
    a.cikti.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "kunye"}, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    e = alt.add_parser("envanter")
    e.add_argument("--s8-taban", type=Path, required=True)
    e.add_argument("--cikti", type=Path, required=True)
    e.add_argument("--yalniz", nargs="*")
    for ad in ("uret", "dogrula"):
        u = alt.add_parser(ad)
        u.add_argument("--s8-taban", type=Path, required=True)
        u.add_argument("--anahtar", required=True)
        u.add_argument("--cikti", type=Path, required=True)
        u.add_argument("--yuva", choices=YUVA_KIPLERI, default=YUVA_HEPSI)
    b = alt.add_parser("baglama")
    b.add_argument("--nesneler", type=Path, required=True)
    b.add_argument("--veri-nesnesi", type=Path, required=True)
    b.add_argument("--cikti", type=Path, required=True)
    b.add_argument("--macho", action="store_true")
    a = p.parse_args(argv)
    return {"envanter": komut_envanter, "uret": komut_uret, "dogrula": komut_dogrula,
            "baglama": komut_baglama}[a.komut](a)


if __name__ == "__main__":
    sys.exit(main())
