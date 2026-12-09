"""PK-5 (kimlik PLAN O8): GNU build-id ile ayrık hata ayıklama dosyasından işlev adları.

Dağıtım ikilisi soyulmuştur; aynı derlemenin ayrık ``.debug`` dosyası (Debian ``-dbgsym``, Fedora
``-debuginfo``; ``objcopy --only-keep-debug``) ikilinin GNU build-id'siyle bulunur. Analist bu dosyaları
``debug_file_dirs`` ayarıyla (``binary_reconstruction`` bölümü) verirse işlev adları eşlemesiz, aynı
derlemeden okunur.

Kurallar (ön kayıt ``docs/arge/2026-11-19_mythos/kimlik/PK-5_on_kayit.md`` §2):

- build-id: ``.note.gnu.build-id`` (yalnız sahibi ``GNU`` olan tür 3 notu; ``stapsdt`` gibi başka sahipli
  notlar sayılmaz); bölüm başlığı yoksa ``PT_NOTE`` bölütleri.
- arama, her dizinde sırayla: ``<d>/.build-id/xx/yyyy.debug``, ``<d>/usr/lib/debug/.build-id/xx/yyyy.debug``,
  aynı iki düzen bir alt dizin düzeyinde (açılmış dbgsym paketleri), düz eşleşme ``<d>/<build-id>.debug`` ve
  ``<d>/<ikili adı>.debug``, son olarak ``<d>/*.debug`` (özyinelemesiz, en çok ``DUZ_TARAMA_SINIRI`` dosya).
  Her adayın kendi build-id'si okunur; ikilininkine eşit olmayan reddedilir.
- dosya boyu en çok ``DOSYA_BOYU_SINIRI``; ``.debug``'ın bağlama tabanı (en küçük ``PT_LOAD``, sayfaya hizalı)
  ikilininkiyle aynı olmalı.
- adlar: ``.symtab`` (birincil; ``STT_FUNC`` / ``STT_GNU_IFUNC``, yürütülebilir bölüm, adres ≠ 0, eşleme simgesi
  değil; aynı adreste ``GLOBAL`` önce, sonra alfabetik; derleyici eki soyulur) ve DWARF
  (``DwarfExtractor``; ``.symtab``'ın adlandırmadığı adresler). İkilinin yürütülebilir aralığı dışındaki adres
  atlanır; ``AD_EN_UZUN``'dan uzun ad atlanır.

``.debug`` dosyası güvenilmez girdidir: ayrıştırıcı saf Python'dur (yalnız ``struct``), her okuma dosya
sınırına karşı denetlenir; bozuk dosya ``AyrikDebugHatasi`` verir, çağıran kanal ``hata`` yazar ve akış sürer.
Ağ yok (debuginfod ayrı karar); ikili çalıştırılmaz.
"""

from __future__ import annotations

import logging
import re
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

logger = logging.getLogger(__name__)

# Sınırlar (ön kayıt §2)
DOSYA_BOYU_SINIRI = 512 * 1024 * 1024      # bayt; daha büyük .debug okunmaz
DUZ_TARAMA_SINIRI = 4096                   # <d>/*.debug taramasında en çok bu kadar dosya denenir
AD_EN_UZUN = 512                           # karakter; daha uzun ad atlanır
DWARF_SURE_SINIRI_SN = 60.0                # DwarfExtractor'ın süre sınırı (iş parçacığı beklemesi)
_BOLUM_SAYISI_SINIRI = 1 << 16
_SIMGE_SAYISI_SINIRI = 1 << 24

# Durum / neden sözlüğü (kanal P-S1 durumuna çevirir)
NEDEN_BUILD_ID_YOK = "build_id_yok"
NEDEN_DOSYA_YOK = "dosya_yok"
NEDEN_BUILD_ID_UYUSMUYOR = "build_id_uyusmuyor"
NEDEN_DOSYA_COK_BUYUK = "dosya_cok_buyuk"
NEDEN_BAG_TABANI_UYUSMUYOR = "bag_tabani_uyusmuyor"
NEDEN_AYRISTIRILAMADI = "ayristirilamadi"
NEDEN_DIZIN_YOK = "dizin_yok"

KAYNAK_SYMTAB = "symtab"
KAYNAK_DWARF = "dwarf"

# Derleyici ekleri (GCC / LLVM klon, soğuk parça): ``foo.part.0`` → ``foo``
KLON_EKI_RE = re.compile(r"\.(?:isra|constprop|part|cold|lto_priv|clone|llvm|__uniq)(?:\.\d+)*$")
# ARM / AArch64 eşleme simgeleri ($x, $d, $a, $t …): işlev değil
ESLEME_SIMGESI_RE = re.compile(r"^\$[adtx](?:\..*)?$")
# Kanal yalnız C tanımlayıcısı olan adı yazar (bağlayıcı kaplaması ``e843419@…`` gibi adlar atlanır)
C_TANIMLAYICI_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_ELF_MAGIC = b"\x7fELF"
_SHT_SYMTAB = 2
_SHT_NOTE = 7
_SHT_NOBITS = 8
_PT_LOAD = 1
_PT_NOTE = 4
_SHF_EXECINSTR = 0x4
_PF_X = 0x1
_STT_FUNC = 2
_STT_GNU_IFUNC = 10
_STB_GLOBAL = 1
_NT_GNU_BUILD_ID = 3
_SAYFA_MASKESI = ~0xFFF


class AyrikDebugHatasi(Exception):
    """``.debug`` ya da ikili ELF olarak okunamadı (bozuk / kesik / sınır dışı)."""


@dataclass
class _Bolum:
    ad: str
    tur: int
    bayrak: int
    adres: int
    ofset: int
    boy: int
    bag: int
    oge_boyu: int


@dataclass
class _Bolut:
    tur: int
    bayrak: int
    ofset: int
    adres: int
    dosya_boyu: int


@dataclass
class ElfBilgisi:
    """Bir ELF dosyasının bu paketin gerektirdiği bilgileri."""

    yol: Path
    build_id: str | None
    bag_tabani: int | None
    yurutulebilir_araliklar: list[tuple[int, int]]
    symtab_var: bool


class _Elf:
    """Sınır denetimli asgari ELF okuyucusu (başlık, bölümler, bölütler, notlar, ``.symtab``)."""

    def __init__(self, f: BinaryIO, boy: int) -> None:
        self.f = f
        self.boy = boy
        kimlik = self._oku(0, 16)
        if kimlik[:4] != _ELF_MAGIC:
            raise AyrikDebugHatasi("ELF değil")
        sinif, veri = kimlik[4], kimlik[5]
        if sinif not in (1, 2) or veri not in (1, 2):
            raise AyrikDebugHatasi("ELF sınıfı / bayt sırası tanınmadı")
        self.b64 = sinif == 2
        self.son = "<" if veri == 1 else ">"
        if self.b64:
            alan = struct.unpack(self.son + "HHIQQQIHHHHHH", self._oku(16, 48))
        else:
            alan = struct.unpack(self.son + "HHIIIIIHHHHHH", self._oku(16, 36))
        (_tip, _mak, _sur, _giris, self.phoff, self.shoff, _bay, _ehs,
         self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstrndx) = alan
        self.bolumler = self._bolumleri_oku()
        self.bolutler = self._bolutleri_oku()

    # -- düşük düzey ------------------------------------------------------------------------
    def _oku(self, ofset: int, n: int) -> bytes:
        if ofset < 0 or n < 0 or ofset + n > self.boy:
            raise AyrikDebugHatasi("dosya sınırı dışında okuma (kesik dosya)")
        self.f.seek(ofset)
        veri = self.f.read(n)
        if len(veri) != n:
            raise AyrikDebugHatasi("kesik dosya")
        return veri

    def _bolumleri_oku(self) -> list[_Bolum]:
        if not self.shoff:
            return []
        boy = 64 if self.b64 else 40
        if self.shentsize != boy:
            raise AyrikDebugHatasi("bölüm başlığı boyu tanınmadı")
        sayi = self.shnum
        if sayi == 0:  # genişletilmiş sayı: 0. bölümün sh_size'ı
            sayi = self._ham_bolum(0)[5]
        if sayi > _BOLUM_SAYISI_SINIRI:
            raise AyrikDebugHatasi("bölüm sayısı sınırı aştı")
        ham = [self._ham_bolum(i) for i in range(sayi)]
        ad_tablosu = b""
        if 0 < self.shstrndx < len(ham):
            st = ham[self.shstrndx]
            if st[1] != _SHT_NOBITS and st[5] <= self.boy:
                ad_tablosu = self._oku(st[4], st[5])
        bolumler = []
        for h in ham:
            ad = ""
            if ad_tablosu and h[0] < len(ad_tablosu):
                son = ad_tablosu.find(b"\x00", h[0])
                ad = ad_tablosu[h[0]:son if son >= 0 else len(ad_tablosu)].decode("utf-8", "replace")
            bolumler.append(_Bolum(ad=ad, tur=h[1], bayrak=h[2], adres=h[3], ofset=h[4], boy=h[5],
                                   bag=h[6], oge_boyu=h[9]))
        return bolumler

    def _ham_bolum(self, i: int) -> tuple[int, ...]:
        boy = 64 if self.b64 else 40
        ham = self._oku(self.shoff + i * boy, boy)
        if self.b64:
            return struct.unpack(self.son + "IIQQQQIIQQ", ham)
        return struct.unpack(self.son + "IIIIIIIIII", ham)

    def _bolutleri_oku(self) -> list[_Bolut]:
        if not self.phoff or not self.phnum:
            return []
        boy = 56 if self.b64 else 32
        if self.phentsize != boy:
            raise AyrikDebugHatasi("bölüt başlığı boyu tanınmadı")
        bolutler = []
        for i in range(self.phnum):
            ham = self._oku(self.phoff + i * boy, boy)
            if self.b64:
                tur, bayrak, ofset, adres, _fiz, dboy, _bboy, _hiza = struct.unpack(
                    self.son + "IIQQQQQQ", ham)
            else:
                tur, ofset, adres, _fiz, dboy, _bboy, bayrak, _hiza = struct.unpack(
                    self.son + "IIIIIIII", ham)
            bolutler.append(_Bolut(tur=tur, bayrak=bayrak, ofset=ofset, adres=adres, dosya_boyu=dboy))
        return bolutler

    # -- üst düzey --------------------------------------------------------------------------
    def build_id(self) -> str | None:
        alanlar = [(b.ofset, b.boy) for b in self.bolumler if b.tur == _SHT_NOTE]
        if not alanlar:
            alanlar = [(p.ofset, p.dosya_boyu) for p in self.bolutler if p.tur == _PT_NOTE]
        hiza = 4
        for ofset, boy in alanlar:
            if boy <= 0 or ofset + boy > self.boy:
                continue
            veri = self._oku(ofset, boy)
            i = 0
            while i + 12 <= len(veri):
                adboy, tanimboy, tur = struct.unpack(self.son + "III", veri[i:i + 12])
                ad_bas = i + 12
                tanim_bas = ad_bas + ((adboy + hiza - 1) // hiza) * hiza
                tanim_son = tanim_bas + tanimboy
                if tanim_son > len(veri):
                    break
                ad = veri[ad_bas:ad_bas + adboy].rstrip(b"\x00")
                if tur == _NT_GNU_BUILD_ID and ad == b"GNU" and tanimboy > 0:
                    return veri[tanim_bas:tanim_son].hex()
                i = tanim_bas + ((tanimboy + hiza - 1) // hiza) * hiza
        return None

    def bag_tabani(self) -> int | None:
        yukler = [p.adres for p in self.bolutler if p.tur == _PT_LOAD]
        return (min(yukler) & _SAYFA_MASKESI) if yukler else None

    def yurutulebilir_araliklar(self) -> list[tuple[int, int]]:
        araliklar = [(b.adres, b.adres + b.boy) for b in self.bolumler
                     if b.bayrak & _SHF_EXECINSTR and b.boy]
        if not araliklar:  # bölüm başlığı yok (sstrip): yürütülebilir PT_LOAD
            araliklar = [(p.adres, p.adres + p.dosya_boyu) for p in self.bolutler
                         if p.tur == _PT_LOAD and p.bayrak & _PF_X and p.dosya_boyu]
        return sorted(araliklar)

    def islev_simgeleri(self, son_an: float | None = None) -> list[tuple[int, str, bool]]:
        """``.symtab``'taki işlev simgeleri: (adres, ad, GLOBAL mi). ``.symtab`` yoksa boş."""
        tablo = next((b for b in self.bolumler if b.tur == _SHT_SYMTAB), None)
        if tablo is None or tablo.tur == _SHT_NOBITS:
            return []
        oge = 24 if self.b64 else 16
        if tablo.oge_boyu not in (0, oge):
            raise AyrikDebugHatasi(".symtab öğe boyu tanınmadı")
        if not 0 <= tablo.bag < len(self.bolumler):
            raise AyrikDebugHatasi(".symtab dizgi tablosu yok")
        dizgi = self.bolumler[tablo.bag]
        if dizgi.tur == _SHT_NOBITS:
            raise AyrikDebugHatasi(".strtab dosyada yok")
        sayi = tablo.boy // oge
        if sayi > _SIMGE_SAYISI_SINIRI:
            raise AyrikDebugHatasi("simge sayısı sınırı aştı")
        ham = self._oku(tablo.ofset, sayi * oge)
        adlar = self._oku(dizgi.ofset, dizgi.boy)
        bicim = self.son + ("IBBHQQ" if self.b64 else "IIIBBH")
        cikti: list[tuple[int, str, bool]] = []
        for i in range(sayi):
            if son_an is not None and i % 4096 == 0 and time.monotonic() > son_an:
                raise AyrikDebugHatasi("süre sınırı aşıldı (.symtab)")
            parca = ham[i * oge:(i + 1) * oge]
            if self.b64:
                ad_of, bilgi, _diger, shndx, deger, _boy = struct.unpack(bicim, parca)
            else:
                ad_of, deger, _boy, bilgi, _diger, shndx = struct.unpack(bicim, parca)
            if (bilgi & 0xF) not in (_STT_FUNC, _STT_GNU_IFUNC) or not deger:
                continue
            if not 0 < shndx < len(self.bolumler) or not self.bolumler[shndx].bayrak & _SHF_EXECINSTR:
                continue
            if ad_of >= len(adlar):
                continue
            son = adlar.find(b"\x00", ad_of)
            ad = adlar[ad_of:son if son >= 0 else len(adlar)].decode("utf-8", "replace")
            if not ad or ESLEME_SIMGESI_RE.match(ad):
                continue
            cikti.append((int(deger), ad, (bilgi >> 4) == _STB_GLOBAL))
        return cikti


def _ac(yol: Path) -> tuple[BinaryIO, int]:
    boy = Path(yol).stat().st_size
    return open(yol, "rb"), boy


def elf_bilgisi(yol: Path | str) -> ElfBilgisi:
    """ELF dosyasının build-id'si, bağlama tabanı, yürütülebilir aralıkları. Okunamazsa ``AyrikDebugHatasi``."""
    yol = Path(yol)
    try:
        f, boy = _ac(yol)
    except OSError as exc:
        raise AyrikDebugHatasi(f"açılamadı: {type(exc).__name__}") from exc
    with f:
        elf = _Elf(f, boy)
        return ElfBilgisi(yol=yol, build_id=elf.build_id(), bag_tabani=elf.bag_tabani(),
                          yurutulebilir_araliklar=elf.yurutulebilir_araliklar(),
                          symtab_var=any(b.tur == _SHT_SYMTAB for b in elf.bolumler))


def build_id(yol: Path | str) -> str | None:
    """ELF'in GNU build-id'si (küçük harf onaltılık); ELF değilse ya da not yoksa ``None``."""
    try:
        return elf_bilgisi(yol).build_id
    except AyrikDebugHatasi:
        return None


@dataclass
class Bulma:
    """``debug_dosyasi_bul`` sonucu: eşleşen dosya ve sayaçlar."""

    yol: Path | None = None
    denenen: int = 0
    # build-id'ye göre adlandırılmış (yolu bu ikiliyi gösteren) ama içi uyuşmayan dosyalar
    uyusmayan: list[Path] = field(default_factory=list)
    # düz taramada (<d>/*.debug) denenip uyuşmayan dosya sayısı (bu ikiliyi iddia etmiyorlar)
    duz_uyusmayan: int = 0
    okunamayan: int = 0
    buyuk: list[Path] = field(default_factory=list)
    duzen: str | None = None


def _aday_yollar(bid: str, dizin: Path, ikili_adi: str | None) -> list[tuple[str, Path]]:
    """Bir dizinde build-id'yi iddia eden aday yollar (düzen adıyla), sırayla."""
    bas, kalan = bid[:2], bid[2:]
    goreli = (Path(".build-id") / bas / f"{kalan}.debug",
              Path("usr/lib/debug/.build-id") / bas / f"{kalan}.debug")
    yollar: list[tuple[str, Path]] = [("build_id", dizin / g) for g in goreli]
    try:
        altlar = sorted(p for p in dizin.iterdir() if p.is_dir() and not p.name.startswith("."))
    except OSError:
        altlar = []
    for alt in altlar[:DUZ_TARAMA_SINIRI]:
        yollar.extend(("paket_dizini", alt / g) for g in goreli)
    yollar.append(("duz_build_id", dizin / f"{bid}.debug"))
    if ikili_adi:
        yollar.append(("duz_ad", dizin / f"{ikili_adi}.debug"))
    return yollar


def _dosya_build_id(yol: Path, bulma: Bulma) -> str | None:
    try:
        boy = yol.stat().st_size
    except OSError:
        bulma.okunamayan += 1
        return None
    if boy > DOSYA_BOYU_SINIRI:
        bulma.buyuk.append(yol)
        return None
    try:
        return elf_bilgisi(yol).build_id
    except AyrikDebugHatasi:
        bulma.okunamayan += 1
        return None


def debug_dosyasi_bul(bid: str | None, dizinler: Iterable[Path | str],
                      ikili_adi: str | None = None) -> Bulma:
    """Build-id'si ``bid`` olan ``.debug`` dosyasını analistin dizinlerinde ara (ağ yok).

    Build-id'yi yolu ya da adıyla iddia eden aday (``.build-id/xx/yyyy.debug``, paket dizini, ``<bid>.debug``,
    ``<ikili>.debug``) içindeki build-id uyuşmazsa ``uyusmayan``'a yazılır; düz taramadaki (``<d>/*.debug``)
    uyuşmazlık yalnız sayılır. İlk eşleşen döner.
    """
    bulma = Bulma()
    if not bid:
        return bulma
    bid = bid.lower()
    for ham in dizinler:
        dizin = Path(str(ham)).expanduser()
        if not dizin.is_dir():
            continue
        gorulen: set[Path] = set()
        for duzen, aday in _aday_yollar(bid, dizin, ikili_adi):
            if not aday.is_file() or aday in gorulen:
                continue
            gorulen.add(aday)
            bulma.denenen += 1
            aday_bid = _dosya_build_id(aday, bulma)
            if aday_bid == bid:
                bulma.yol, bulma.duzen = aday, duzen
                return bulma
            if aday_bid is not None:
                bulma.uyusmayan.append(aday)
        try:
            duzler = sorted(p for p in dizin.glob("*.debug") if p.is_file() and p not in gorulen)
        except OSError:
            duzler = []
        for aday in duzler[:DUZ_TARAMA_SINIRI]:
            bulma.denenen += 1
            aday_bid = _dosya_build_id(aday, bulma)
            if aday_bid == bid:
                bulma.yol, bulma.duzen = aday, "duz_tarama"
                return bulma
            if aday_bid is not None:
                bulma.duz_uyusmayan += 1
    return bulma


def klon_tabani(ad: str) -> str:
    """Derleyici eklerini soy (``foo.part.0`` → ``foo``); ek yoksa ad aynen."""
    cur = ad
    while True:
        yeni = KLON_EKI_RE.sub("", cur)
        if yeni == cur or not yeni:
            return cur
        cur = yeni


@dataclass
class IslevAdi:
    """Ayrık dosyadan okunan bir işlev adı (adres ikilinin bağlama adresidir)."""

    adres: int
    ad: str            # kanala giden ad (klon eki soyulmuş)
    ozgun_ad: str      # dosyadaki ad
    kaynak: str        # KAYNAK_SYMTAB | KAYNAK_DWARF
    konum: str = ""    # DWARF: kaynak dosya:satır


@dataclass
class AyrikDebugSonucu:
    """``ayrik_debug_oku`` sonucu. ``neden`` None ise okuma başarılı."""

    neden: str | None
    build_id: str | None = None
    dosya: Path | None = None
    duzen: str | None = None
    adlar: list[IslevAdi] = field(default_factory=list)
    sayac: dict[str, Any] = field(default_factory=dict)
    sure_sn: float = 0.0


def _aralikta(adres: int, araliklar: list[tuple[int, int]]) -> bool:
    return any(bas <= adres < son for bas, son in araliklar)


def _dwarf_islevleri(yol: Path, sure_sn: float) -> tuple[list[Any], str | None]:
    """``DwarfExtractor(yol).extract_functions()`` süre sınırıyla. Dönen: (kayıtlar, hata nedeni)."""
    try:
        from karadul.analyzers.dwarf_extractor import DwarfExtractor
    except ImportError:
        return [], "dwarf_extractor_yok"
    sonuc: dict[str, Any] = {}

    def _calis() -> None:
        try:
            sonuc["k"] = DwarfExtractor(yol).extract_functions()
        except Exception as exc:  # bozuk dosya: dwarfdump çökmesi / ayrıştırma hatası
            sonuc["h"] = type(exc).__name__

    is_ = threading.Thread(target=_calis, name="ayrik-debug-dwarf", daemon=True)
    is_.start()
    is_.join(sure_sn)
    if is_.is_alive():
        return [], "dwarf_zaman_asimi"
    if "h" in sonuc:
        return [], f"dwarf_hata:{sonuc['h']}"
    return list(sonuc.get("k") or []), None


def ayrik_debug_oku(ikili: Path | str, dizinler: Iterable[Path | str], *,
                    dwarf: bool = True, dwarf_sure_sn: float = DWARF_SURE_SINIRI_SN) -> AyrikDebugSonucu:
    """İkilinin build-id'siyle eşleşen ``.debug`` dosyasından işlev adlarını oku.

    Build-id yoksa / dosya yoksa / uyuşmuyorsa ad dönmez (``neden`` dolu, sayaçlar ``sayac``'ta).
    """
    t0 = time.monotonic()
    ikili = Path(ikili)
    dizin_listesi = [Path(str(d)).expanduser() for d in dizinler if str(d).strip()]
    sayac: dict[str, Any] = {}

    def _bitir(neden: str | None, **alan: Any) -> AyrikDebugSonucu:
        return AyrikDebugSonucu(neden=neden, sayac=sayac, sure_sn=round(time.monotonic() - t0, 3), **alan)

    if not any(d.is_dir() for d in dizin_listesi):
        return _bitir(NEDEN_DIZIN_YOK)
    try:
        hedef = elf_bilgisi(ikili)
    except AyrikDebugHatasi:
        return _bitir(NEDEN_BUILD_ID_YOK)
    if not hedef.build_id:
        return _bitir(NEDEN_BUILD_ID_YOK)
    bulma = debug_dosyasi_bul(hedef.build_id, dizin_listesi, ikili.name)
    sayac.update(denenen=bulma.denenen, build_id_uyusmuyor=len(bulma.uyusmayan),
                 duz_taramada_uyusmayan=bulma.duz_uyusmayan, okunamayan=bulma.okunamayan,
                 dosya_cok_buyuk=len(bulma.buyuk))
    if bulma.yol is None:
        if bulma.uyusmayan:
            return _bitir(NEDEN_BUILD_ID_UYUSMUYOR, build_id=hedef.build_id)
        if bulma.buyuk:
            return _bitir(NEDEN_DOSYA_COK_BUYUK, build_id=hedef.build_id)
        return _bitir(NEDEN_DOSYA_YOK, build_id=hedef.build_id)
    son_an = time.monotonic() + max(dwarf_sure_sn, 1.0)
    try:
        f, boy = _ac(bulma.yol)
        with f:
            dbg = _Elf(f, boy)
            if dbg.build_id() != hedef.build_id:  # bulma ile okuma arasında değişmiş
                sayac["build_id_uyusmuyor"] = sayac.get("build_id_uyusmuyor", 0) + 1
                return _bitir(NEDEN_BUILD_ID_UYUSMUYOR, build_id=hedef.build_id, dosya=bulma.yol)
            dbg_taban = dbg.bag_tabani()
            if dbg_taban is not None and hedef.bag_tabani is not None and dbg_taban != hedef.bag_tabani:
                return _bitir(NEDEN_BAG_TABANI_UYUSMUYOR, build_id=hedef.build_id, dosya=bulma.yol)
            simgeler = dbg.islev_simgeleri(son_an)
    except (OSError, AyrikDebugHatasi) as exc:
        sayac["ayristirma_hatasi"] = str(exc) if isinstance(exc, AyrikDebugHatasi) else type(exc).__name__
        return _bitir(NEDEN_AYRISTIRILAMADI, build_id=hedef.build_id, dosya=bulma.yol)

    araliklar = hedef.yurutulebilir_araliklar
    adresler: dict[int, list[tuple[str, bool]]] = {}
    for adres, ad, glob in simgeler:
        adresler.setdefault(adres, []).append((ad, glob))
    adlar: list[IslevAdi] = []
    sayac.update(symtab_islev=len(adresler), aralik_disi=0, ad_cok_uzun=0, klon_eki_soyuldu=0,
                 tanimlayici_degil=0, dwarf_kayit=0, dwarf_eklenen=0, dwarf_symtab_ayni=0, dwarf_symtab_farkli=0)

    def _ekle(adres: int, ozgun: str, kaynak: str, konum: str = "") -> bool:
        if araliklar and not _aralikta(adres, araliklar):
            sayac["aralik_disi"] += 1
            return False
        if len(ozgun) > AD_EN_UZUN:
            sayac["ad_cok_uzun"] += 1
            return False
        ad = klon_tabani(ozgun)
        if not C_TANIMLAYICI_RE.fullmatch(ad):
            # C'de yazılamayan ad (AArch64 bağlayıcısının Cortex-A53 kaplaması ``e843419@…``, sürümlü
            # simge ``foo@@VER``): dönüştürülmüş ad derleyicinin adı olmaz; yazılmaz (sayaç)
            sayac["tanimlayici_degil"] += 1
            return False
        if ad != ozgun:
            sayac["klon_eki_soyuldu"] += 1
        adlar.append(IslevAdi(adres=adres, ad=ad, ozgun_ad=ozgun, kaynak=kaynak, konum=konum))
        return True

    for adres in sorted(adresler):
        secim = sorted(adresler[adres], key=lambda t: (not t[1], t[0]))
        _ekle(adres, secim[0][0], KAYNAK_SYMTAB)
    if dwarf:
        kalan = max(son_an - time.monotonic(), 1.0)
        kayitlar, dwarf_hata = _dwarf_islevleri(bulma.yol, kalan)
        if dwarf_hata:
            sayac["dwarf_durum"] = dwarf_hata
        symtab_ad = {a: klon_tabani(sorted(v, key=lambda t: (not t[1], t[0]))[0][0])
                     for a, v in adresler.items()}
        for k in kayitlar:
            ad = getattr(k, "name", None)
            adres = getattr(k, "address", None)
            if not isinstance(ad, str) or not ad or not isinstance(adres, int) or not adres:
                continue
            sayac["dwarf_kayit"] += 1
            if adres in symtab_ad:
                anahtar = "dwarf_symtab_ayni" if klon_tabani(ad) == symtab_ad[adres] else "dwarf_symtab_farkli"
                sayac[anahtar] += 1
                continue
            konum = f"{getattr(k, 'source_file', '?')}:{getattr(k, 'line_number', '?')}"
            if _ekle(adres, ad, KAYNAK_DWARF, konum):
                symtab_ad[adres] = klon_tabani(ad)
                sayac["dwarf_eklenen"] += 1
    return _bitir(None, build_id=hedef.build_id, dosya=bulma.yol, duzen=bulma.duzen, adlar=adlar)
