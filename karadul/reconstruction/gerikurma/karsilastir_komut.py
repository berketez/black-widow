"""K1 karşılaştırıcısı (GK-D): ``bayt_eş`` ve ``komut_eş``.

Soru: yeniden derlenen işlevin makine kodu özgün işlevinkiyle aynı mı?
Üç cevap vardır: ``geçti``, ``geçmedi``, ``hükümsüz``. ``hükümsüz`` hiçbir
sayımda ``geçti`` değildir.

``bayt_eş``
    İşlevin baytları eşit. Yeniden yerleştirme (başvuru) alanları maskelenir
    ve HEDEFLERİ ayrıca eşlenir: çağrı hedefi, veri simgesi, sabit havuzu
    içeriği. Hedefi eşlenemeyen başvuru ``hükümsüz`` verir.

``komut_eş`` (A-43 Ç-1)
    ``bayt_eş`` + aşağıdaki kurallar; başka hiçbir fark eşit sayılmaz.

    ``gecici_tamsayi_yazmac`` (K4)
        x9–x15 (ve w biçimleri) işlev boyunca tutarlı bire bir eşlemeyle
        yeniden adlandırılabilir.
    ``gecici_vektor_yazmac`` (K5)
        v16–v31 (b/h/s/d/q biçimleri dahil) aynı koşulla.

    İki kuralın ortak koşulları: (i) çağrı düzeninin gözlenebilir yazmaçları
    (x0–x8, x16–x18, x19–x30, sp, v0–v15) yeniden adlandırılamaz; (ii) işlev
    çağrı ya da dolaylı dal içeriyorsa kural uygulanmaz (çağrının ötesinde
    yaşayan geçici yazmaç, çağrılanın bozma kümesine bağlıdır); (iii) metin
    eşlemesi kodlamayla çapraz denetlenir: iki komut sözcüğü yalnız 5 bitlik
    yazmaç alanlarında ve yalnız eşlemenin öngördüğü biçimde ayrışabilir.

    "Eşdeğer komut seçimi" kuralı YOKTUR: iki taraf aynı çözücüyle çözülür ve
    karşılaştırma kodlama üstündedir; anlamca eşdeğer ama baytı farklı komut
    çiftleri eşit sayılmaz (o iş K3'ün).

Hiçbir şey çalıştırılmaz: nesne dosyaları ve ikililer yalnız okunur; komut
metni ``/usr/bin/objdump`` ile durağan çözülür.
"""
from __future__ import annotations

import bisect
import re
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from karadul.reconstruction.gerikurma import imza_tablosu

GECTI = "geçti"
GECMEDI = "geçmedi"
HUKUMSUZ = "hükümsüz"

OBJDUMP = "/usr/bin/objdump"

KURAL_TAMSAYI = "gecici_tamsayi_yazmac"
KURAL_VEKTOR = "gecici_vektor_yazmac"
TUM_KURALLAR = frozenset({KURAL_TAMSAYI, KURAL_VEKTOR})

# K1'in derleyici profili kümesi (hüküm 7, K-4) ve makine anlamına en yakın C için
# tanımsız davranış bayrakları (tasarım §3.2 madde 4). Ölçülen hata oranı bu kümeyle
# birlikte geçerlidir; betikler buradan içe aktarır.
DERLEME_PROFILLERI = ("-O0", "-O1", "-O2", "-Os", "-O3")
TANIMSIZ_DAVRANIS_BAYRAKLARI = ("-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks")

GECICI_TAMSAYI = frozenset(range(9, 16))
GECICI_VEKTOR = frozenset(range(16, 32))
# Rd / Rt [4:0], Rn [9:5], Rt2 / Ra [14:10], Rm / Rs [20:16]
YAZMAC_ALAN_KAYMALARI = (0, 5, 10, 16)
YAZMAC_ALANLARI = sum(0x1F << k for k in YAZMAC_ALAN_KAYMALARI)

# Başvuru (yeniden yerleştirme) türleri: biçimden bağımsız adlar.
DAL26 = "dal26"
SAYFA21 = "sayfa21"
SAYFA_ICI12 = "sayfa_ici12"
GOT_SAYFA21 = "got_sayfa21"
GOT_SAYFA_ICI12 = "got_sayfa_ici12"
TLV_SAYFA21 = "tlv_sayfa21"
TLV_SAYFA_ICI12 = "tlv_sayfa_ici12"
MUTLAK = "mutlak"
DESTEKSIZ = "desteksiz"

# Komut sözcüğünde başvurunun yazdığı bitler.
BASVURU_MASKESI = {
    DAL26: 0x03FFFFFF,
    SAYFA21: 0x60FFFFE0,
    SAYFA_ICI12: 0x003FFC00,
    GOT_SAYFA21: 0x60FFFFE0,
    GOT_SAYFA_ICI12: 0x003FFC00,
    TLV_SAYFA21: 0x60FFFFE0,
    TLV_SAYFA_ICI12: 0x003FFC00,
}

# Hedef sınıfları.
ADLI_GENEL = "adlı_genel"   # dış bağlantılı ad (tanımsız, ortak ya da tanımlı): ad eşitliği
YEREL = "yerel"             # birim içi adlı simge (static): ad + (veri ise) içerik
OZEL = "özel"               # derleyicinin özel etiketi (sabit havuzu, dizgi): yalnız içerik
BILINMIYOR = "bilinmiyor"

ES, FARKLI, BELIRSIZ = "eş", "farklı", "belirsiz"

_ICERIK_DERINLIGI = 4
OKUNMAYAN_BASVURU_TURLERI = (9, 19, 0x40000014)   # ELF SHT_REL, SHT_RELR, SHT_CREL (İ-4)
DIZGI_OGELERI = (1, 2, 4)    # dizgi bölümünde desteklenen öğe genişlikleri (İ-2)


class BicimHatasi(ValueError):
    """Okunamayan / desteklenmeyen nesne biçimi."""


# ---------------------------------------------------------------- veri yapıları
@dataclass(frozen=True)
class Hedef:
    sinif: str
    ad: str = ""
    ek: int = 0
    bolum: str = ""                      # hedefin bölüm türü
    icerik: bytes | None = None          # YEREL / OZEL veri hedefinin içeriği
    ic: tuple = ()                       # içerikteki başvurular: ((ofset, tür, Hedef), …)
    eksik: bool = False                  # içerik çıkarılamadı / derinlik sınırı
    yazilabilir: bool = False            # veri hedefi yazılabilir bölümde (İ-9)
    # tanımsız (içe aktarılan) simge ve C adı belgeli dönmezler kümesinde (``imza_tablosu.DONMEYEN_ADLAR``;
    # ad biçimi nesneden). Yalnız sonlandırıcı kuralı okur (GK-D4); hedef eşlemesi bu alana bakmaz.
    donmez_ice_aktarim: bool = False


@dataclass(frozen=True)
class Basvuru:
    ofset: int                           # işlev başına göre
    tur: str
    hedef: Hedef
    uzunluk: int = 4


@dataclass(frozen=True)
class IslevGoruntusu:
    ad: str
    baytlar: bytes
    basvurular: tuple[Basvuru, ...] = ()
    komutlar: tuple[str | None, ...] = ()   # sözcük başına çözülmüş metin (yoksa None)
    adres: int = 0
    # derleyicinin işlevden ayırdığı parçalar: ((dalın işlev içi ofseti, parçanın görüntüsü), …)
    parcalar: tuple = ()
    okunmayan_basvuru: bool = False       # bölümüne okunmayan biçimde başvuru uygulanıyor (İ-4)


@dataclass(frozen=True)
class Hukum:
    hukum: str
    neden: str = ""
    kural: tuple[str, ...] = ()          # kabulde devreye giren ``komut_eş`` kuralları

    @property
    def gecti(self) -> bool:
        return self.hukum == GECTI


@dataclass
class Bolum:
    ad: str
    adres: int
    boyut: int
    tur: str                              # metin | dizgi | sabit4 | sabit8 | sabit16 | sifir | veri | saplama | isaretci
    yazilabilir: bool
    veri: bytes
    ek1: int = 0
    ek2: int = 0
    basvurular: list = field(default_factory=list)   # [(adres, tür, simge_no | None, ek, uzunluk)]
    oge: int = 1                          # dizgi bölümünde öğe genişliği (ELF ``sh_entsize``; İ-2)
    okunmayan_basvuru: bool = False       # okunmayan biçimde başvuru bölümü uygulanıyor (İ-4)

    def icerir(self, adres: int) -> bool:
        return self.adres <= adres < self.adres + self.boyut


@dataclass(frozen=True)
class Simge:
    ad: str
    adres: int
    bolum: int          # bölüm dizini; tanımsızsa -1
    genel: bool         # dış bağlantılı
    ozel: bool          # derleyicinin özel etiketi
    islev: bool = False
    boyut: int = 0
    bolum_simgesi: bool = False   # ELF bölüm simgesi (STT_SECTION): nesnenin başı değil, bölümün başı
    tanimsiz: bool = False        # içe aktarılan: Mach-O N_UNDF (değer 0; ortak simge değil), ELF SHN_UNDEF (GK-D4)


# ---------------------------------------------------------------- nesne okuyucu
def _metin(veri: bytes, bas: int) -> str:
    son = veri.find(b"\0", bas)
    return veri[bas:son if son >= 0 else len(veri)].decode("utf-8", "replace")


class Nesne:
    """Mach-O 64 / ELF64 (AArch64, küçük uçlu) nesne dosyası ya da bağlı ikili."""

    def __init__(self, veri: bytes, yol: str = ""):
        self.veri = veri
        self.yol = yol
        self.bolumler: list[Bolum] = []
        self.simgeler: list[Simge] = []
        self.bagli = False
        self.bicim = ""
        self.dolayli: list[int] = []      # Mach-O dolaylı simge çizelgesi
        self.yuva_adlari: dict[int, str] = {}   # GOT / PLT yuvası adresi → içe aktarılan ad
        self.adres_farki = 0              # Ghidra adresi − dosyadaki sanal adres
        self._hedef_onbellegi: dict[tuple, Hedef] = {}
        self._sinirlar: dict[str, tuple[int, int, int]] | None = None
        if len(veri) >= 4 and struct.unpack_from("<I", veri, 0)[0] == 0xFEEDFACF:
            self._macho()
        elif veri[:4] == b"\x7fELF":
            self._elf()
        else:
            raise BicimHatasi(f"desteklenmeyen biçim: {yol}")
        self._bolum_adresleri: dict[int, list[int]] = {}
        for s in self.simgeler:
            if s.bolum >= 0:
                self._bolum_adresleri.setdefault(s.bolum, []).append(s.adres)
        for adresler in self._bolum_adresleri.values():
            adresler.sort()

    @classmethod
    def oku(cls, yol: str | Path) -> "Nesne":
        return cls(Path(yol).read_bytes(), str(yol))

    # -- Mach-O
    _MACHO_TUR = {0: MUTLAK, 2: DAL26, 3: SAYFA21, 4: SAYFA_ICI12, 5: GOT_SAYFA21, 6: GOT_SAYFA_ICI12,
                  8: TLV_SAYFA21, 9: TLV_SAYFA_ICI12}
    _MACHO_BOLUM = {1: "sifir", 2: "dizgi", 3: "sabit4", 4: "sabit8", 14: "sabit16",
                    6: "isaretci", 7: "isaretci", 8: "saplama"}

    def _macho(self) -> None:
        v = self.veri
        self.bicim = "macho"
        _, cpu, _, dosya_turu, ncmds, _, _, _ = struct.unpack_from("<8I", v, 0)
        if cpu != 0x0100000C:
            raise BicimHatasi("Mach-O: yalnız arm64")
        self.bagli = dosya_turu != 1
        o = 32
        symtab = None
        ham: list[tuple[int, int, int]] = []     # (bölüm dizini, reloff, nreloc)
        for _ in range(ncmds):
            cmd, boyut = struct.unpack_from("<II", v, o)
            if cmd == 0x19:
                _, _, _, _, _, ilk_koruma, nsects, _ = struct.unpack_from("<QQQQiiII", v, o + 24)
                p = o + 72
                for _ in range(nsects):
                    ad = v[p:p + 16].split(b"\0")[0].decode()
                    kesim = v[p + 16:p + 32].split(b"\0")[0].decode()
                    adres, sboyut, ofset, _, reloff, nreloc, bayrak, r1, r2, _ = struct.unpack_from(
                        "<QQIIIIIIII", v, p + 32)
                    tip = bayrak & 0xFF
                    if bayrak & 0x80000400 and tip == 0:
                        tur = "metin"
                    else:
                        tur = self._MACHO_BOLUM.get(tip, "veri")
                    icerik = b"" if tur == "sifir" or ofset == 0 else v[ofset:ofset + sboyut]
                    if self.bagli:
                        yaz = bool(ilk_koruma & 2)       # bağlı ikilide kesimin ilk koruması (İ-9)
                    else:
                        yaz = kesim in ("__DATA", "__DATA_DIRTY") or (kesim == "" and bool(ilk_koruma & 2))
                    self.bolumler.append(Bolum(f"{kesim},{ad}", adres, sboyut, tur, yaz, icerik, r1, r2))
                    ham.append((len(self.bolumler) - 1, reloff, nreloc))
                    p += 80
            elif cmd == 0x2:
                symtab = struct.unpack_from("<IIII", v, o + 8)
            elif cmd == 0xB:
                alan = struct.unpack_from("<18I", v, o + 8)
                self.dolayli = list(struct.unpack_from(f"<{alan[13]}I", v, alan[12])) if alan[13] else []
            o += boyut
        if symtab:
            symoff, nsyms, stroff, _ = symtab
            for i in range(nsyms):
                strx, tip, sect, _, deger = struct.unpack_from("<IBBHQ", v, symoff + 16 * i)
                ad = _metin(v, stroff + strx)
                if tip & 0xE0:                       # hata ayıklama kaydı
                    self.simgeler.append(Simge(ad, 0, -1, False, False))
                    continue
                tanimli = (tip & 0x0E) == 0x0E and sect > 0
                genel = bool(tip & 0x01)
                bolum = sect - 1 if tanimli else -1
                ozel = tanimli and not genel and ad[:1] in ("l", "L")
                islev = tanimli and self.bolumler[bolum].tur == "metin" and not ozel
                tanimsiz = (tip & 0x0E) == 0 and deger == 0   # N_UNDF; değeri olan N_UNDF ortak simgedir
                self.simgeler.append(Simge(ad, deger if tanimli else 0, bolum, genel or not tanimli, ozel, islev,
                                           tanimsiz=tanimsiz))
        for dizin, reloff, nreloc in ham:
            b = self.bolumler[dizin]
            bekleyen = 0
            for i in range(nreloc):
                r_adres, bilgi = struct.unpack_from("<iI", v, reloff + 8 * i)
                no, uz, dis, tip = bilgi & 0xFFFFFF, 1 << ((bilgi >> 25) & 3), (bilgi >> 27) & 1, bilgi >> 28
                if tip == 10:                        # ARM64_RELOC_ADDEND: sonraki kaydın eki
                    bekleyen = no - (1 << 24) if no & 0x800000 else no
                    continue
                tur = self._MACHO_TUR.get(tip, DESTEKSIZ)
                ek = bekleyen
                bekleyen = 0
                simge: int | None = no
                if tur == MUTLAK and r_adres >= 0 and r_adres + uz <= len(b.veri):
                    yerinde = int.from_bytes(b.veri[r_adres:r_adres + uz], "little", signed=True)
                    ek += yerinde
                if not dis:
                    # bölüm numaralı kayıt: hedef adresi yerinde yazılı; simgesiz
                    simge = None
                    if tur != MUTLAK:
                        tur = DESTEKSIZ
                b.basvurular.append((b.adres + r_adres, tur, simge, ek, uz))
            b.basvurular.sort(key=lambda k: k[0])
        if self.bagli:
            self._macho_yuvalar()

    def _macho_yuvalar(self) -> None:
        for b in self.bolumler:
            if b.tur == "saplama" and b.ek2:
                adim = b.ek2
            elif b.tur == "isaretci":
                adim = 8
            else:
                continue
            for i in range(b.boyut // adim):
                d = b.ek1 + i
                if d < len(self.dolayli) and self.dolayli[d] < len(self.simgeler):
                    self.yuva_adlari[b.adres + i * adim] = self.simgeler[self.dolayli[d]].ad

    # -- ELF
    _ELF_TUR = {283: DAL26, 282: DAL26, 275: SAYFA21, 276: SAYFA21, 277: SAYFA_ICI12, 278: SAYFA_ICI12,
                284: SAYFA_ICI12, 285: SAYFA_ICI12, 286: SAYFA_ICI12, 299: SAYFA_ICI12,
                311: GOT_SAYFA21, 312: GOT_SAYFA_ICI12, 257: MUTLAK}

    def _elf(self) -> None:
        v = self.veri
        self.bicim = "elf"
        if v[4] != 2 or v[5] != 1:
            raise BicimHatasi("ELF: yalnız 64 bit küçük uçlu")
        e_type, makine = struct.unpack_from("<HH", v, 16)
        if makine != 183:
            raise BicimHatasi("ELF: yalnız aarch64")
        self.bagli = e_type != 1
        shoff, = struct.unpack_from("<Q", v, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", v, 0x3A)
        basliklar = [struct.unpack_from("<IIQQQQIIQQ", v, shoff + i * shentsize) for i in range(shnum)]
        adlar_ofseti = basliklar[shstrndx][4] if shnum else 0
        for i, (ad, tip, bayrak, adres, ofset, boyut, _, _, _, parca) in enumerate(basliklar):
            adi = _metin(v, adlar_ofseti + ad)
            if not self.bagli:
                adres = i << 32                      # nesne dosyasında bölümler ayrı adres uzayında
            if bayrak & 4:
                tur = "metin"
            elif tip == 8:
                tur = "sifir"
            elif bayrak & 0x10 and bayrak & 0x20:
                tur = "dizgi"
            elif bayrak & 0x10 and parca in (4, 8, 16):
                tur = f"sabit{parca}"
            else:
                tur = "veri"
            if adi.startswith(".plt"):
                tur = "saplama"
            icerik = b"" if tip == 8 or not bayrak & 2 else v[ofset:ofset + boyut]
            self.bolumler.append(Bolum(adi, adres, boyut if bayrak & 2 else 0, tur, bool(bayrak & 1), icerik,
                                       oge=parca if tur == "dizgi" else 1))
        simge_tablosu = next((i for i, b in enumerate(basliklar) if b[1] == 2), None)
        if simge_tablosu is not None:
            self._elf_simgeler(basliklar, simge_tablosu)
        for i, b in enumerate(basliklar):
            if b[1] in OKUNMAYAN_BASVURU_TURLERI:
                # SHT_REL / SHT_RELR / SHT_CREL okunmuyor: uygulandığı ayrılmış bölüm işaretlenir (İ-4)
                if 0 < b[7] < len(basliklar) and basliklar[b[7]][2] & 2:
                    self.bolumler[b[7]].okunmayan_basvuru = True
                continue
            if b[1] != 4:
                continue
            if self.bagli:
                self._elf_yuvalar(basliklar, b)
                continue
            hedef = self.bolumler[b[7]]
            for j in range(b[5] // 24):
                r_ofset, bilgi, ek = struct.unpack_from("<QQq", v, b[4] + 24 * j)
                tur = self._ELF_TUR.get(bilgi & 0xFFFFFFFF, DESTEKSIZ)
                hedef.basvurular.append((hedef.adres + r_ofset, tur, bilgi >> 32, ek, 8 if tur == MUTLAK else 4))
            hedef.basvurular.sort(key=lambda k: k[0])
        if self.bagli:
            phoff, = struct.unpack_from("<Q", v, 0x20)
            phentsize, phnum = struct.unpack_from("<HH", v, 0x36)
            taban = [struct.unpack_from("<Q", v, phoff + i * phentsize + 16)[0] for i in range(phnum)
                     if struct.unpack_from("<I", v, phoff + i * phentsize)[0] == 1]
            if e_type == 3 and taban and min(taban) == 0:
                self.adres_farki = 0x100000         # Ghidra'nın PIE taban adresi

    def _elf_simgeler(self, basliklar, dizin: int) -> None:
        v = self.veri
        b = basliklar[dizin]
        dizgi = basliklar[b[6]][4]
        for i in range(b[5] // 24):
            ad, bilgi, _, shndx, deger, boyut = struct.unpack_from("<IBBHQQ", v, b[4] + 24 * i)
            adi = _metin(v, dizgi + ad)
            bag, tip = bilgi >> 4, bilgi & 0xF
            tanimli = 0 < shndx < 0xFF00 and shndx < len(self.bolumler)
            bolum = shndx if tanimli else -1
            adres = (self.bolumler[bolum].adres + deger if not self.bagli else deger) if tanimli else 0
            if tip == 3 and tanimli:
                adi = adi or self.bolumler[bolum].ad
            ozel = tanimli and bag == 0 and (tip == 3 or adi.startswith(".L") or adi.startswith("$"))
            self.simgeler.append(Simge(adi, adres, bolum, bag != 0, ozel, tanimli and tip == 2, boyut, tip == 3,
                                       shndx == 0 and bool(adi)))   # SHN_UNDEF (GK-D4)

    def _elf_yuvalar(self, basliklar, b) -> None:
        """Bağlı ELF: GOT yuvası → içe aktarılan ad (JUMP_SLOT, GLOB_DAT)."""
        v = self.veri
        sim = basliklar[b[6]] if b[6] < len(basliklar) else None
        if sim is None or sim[1] not in (2, 11):
            return
        dizgi = basliklar[sim[6]][4]
        for j in range(b[5] // 24):
            r_ofset, bilgi, ek = struct.unpack_from("<QQq", v, b[4] + 24 * j)
            if bilgi & 0xFFFFFFFF not in (1025, 1026):
                continue
            if ek != 0:
                continue                             # ekli yuva simgenin kendisini göstermez: adlandırılmaz (İ-8)
            ad, = struct.unpack_from("<I", v, sim[4] + 24 * (bilgi >> 32))
            self.yuva_adlari[r_ofset] = _metin(v, dizgi + ad)

    # -- ortak erişim
    def bolum_bul(self, adres: int) -> int:
        for i, b in enumerate(self.bolumler):
            if b.boyut and b.icerir(adres):
                return i
        return -1

    def bayt_oku(self, adres: int, n: int) -> bytes | None:
        i = self.bolum_bul(adres)
        if i < 0:
            return None
        b = self.bolumler[i]
        if b.tur == "sifir":
            return bytes(n) if adres + n <= b.adres + b.boyut else None
        bas = adres - b.adres
        parca = b.veri[bas:bas + n]
        return parca if len(parca) == n else None

    def _sonraki_sinir(self, bolum: int, adres: int) -> int:
        b = self.bolumler[bolum]
        son = b.adres + b.boyut
        adresler = self._bolum_adresleri.get(bolum, [])
        k = bisect.bisect_right(adresler, adres)
        return min(adresler[k], son) if k < len(adresler) else son

    def _onceki_sinir(self, bolum: int, adres: int) -> int:
        """Simgesiz başvuruda (ya da bölüm simgesinde) ``adres``i içeren nesnenin başı (İ-1).

        Dizgi bölümünde: ``adres``ten önceki son sonlandırıcının ardı; sabit bölümünde: öğe
        sınırı; öbür bölümlerde: ``adres``e eşit ya da ondan küçük son simge adresi.
        """
        b = self.bolumler[bolum]
        bas = adres - b.adres
        if b.tur == "dizgi":
            n = b.oge if b.oge in DIZGI_OGELERI else 1
            k = (bas // n) * n
            while k >= n and b.veri[k - n:k] != bytes(n):
                k -= n
            return b.adres + k
        if b.tur.startswith("sabit"):
            n = int(b.tur[5:])
            return b.adres + (bas // n) * n
        adresler = self._bolum_adresleri.get(bolum, [])
        k = bisect.bisect_right(adresler, adres)
        return max(adresler[k - 1], b.adres) if k else b.adres

    def _icerik(self, bolum: int, adres: int, derinlik: int, nesne_basi: int | None = None
                ) -> tuple[bytes | None, tuple, bool, int]:
        """(içerik, iç başvurular, eksik, ek). ``adres`` bölüm içinde olmalı.

        İçerik nesnenin başından (``nesne_basi``; verilmezse önceki sınır) sıradaki sınıra
        kadardır; ``ek`` = ``adres`` − nesnenin başı ve ayrıca karşılaştırılır (İ-1). Ek
        negatifse ya da nesnenin dışına düşüyorsa ``eksik``. Dilimle kısmen örtüşen iç
        başvuru ``eksik`` yapar.
        """
        b = self.bolumler[bolum]
        if not b.icerir(adres) or b.okunmayan_basvuru:
            return None, (), True, 0
        bas_adres = self._onceki_sinir(bolum, adres) if nesne_basi is None else nesne_basi
        ek = adres - bas_adres
        if not b.icerir(bas_adres) or ek < 0:
            return None, (), True, ek
        bas = bas_adres - b.adres
        if b.tur == "sifir":
            boy = self._sonraki_sinir(bolum, bas_adres) - bas_adres
            return bytes(boy), (), not 0 <= ek < boy, ek
        if b.tur == "dizgi":
            # sonlandırıcı: öğe genişliğinde ve o genişliğe hizalı sıfır öğe (İ-2)
            n = b.oge
            if n not in DIZGI_OGELERI or bas % n:
                return None, (), True, ek
            son = bas
            while son + n <= len(b.veri) and b.veri[son:son + n] != bytes(n):
                son += n
            if son + n > len(b.veri):
                return None, (), True, ek
            son += n
        elif b.tur.startswith("sabit"):
            n = int(b.tur[5:])
            son = (bas // n + 1) * n
        else:
            son = self._sonraki_sinir(bolum, bas_adres) - b.adres
        govde = bytearray(b.veri[bas:son])
        if len(govde) != son - bas:
            return None, (), True, ek
        ic = []
        eksik = not 0 <= ek < son - bas
        for r_adres, tur, simge, r_ek, uz in b.basvurular:
            if r_adres + uz <= b.adres + bas or r_adres >= b.adres + son:
                continue
            if not (b.adres + bas <= r_adres and r_adres + uz <= b.adres + son):
                eksik = True                         # dilimle kısmen örtüşen başvuru
                continue
            if derinlik <= 0 or tur != MUTLAK:
                eksik = True
                continue
            yer = r_adres - b.adres - bas
            govde[yer:yer + uz] = bytes(uz)
            ic.append((yer, tur, self.hedef_kur(simge, r_ek, derinlik - 1)))
        return bytes(govde), tuple(ic), eksik, ek

    def hedef_kur(self, simge_no: int | None, ek: int, derinlik: int = _ICERIK_DERINLIGI) -> Hedef:
        anahtar = (simge_no, ek, derinlik)
        if anahtar not in self._hedef_onbellegi:
            self._hedef_onbellegi[anahtar] = self._hedef_kur(simge_no, ek, derinlik)
        return self._hedef_onbellegi[anahtar]

    def _metin_ici(self, bolum: int, adres: int) -> Hedef:
        """Metin bölümündeki özel etiket (atlama çizelgesi, işlev içi etiket) → (kapsayan işlev, ofset)."""
        for ad, (bi, bas, son) in self.islev_sinirlari().items():
            if bi == bolum and bas <= adres < son:
                genel = any(s.ad == ad and s.genel for s in self.simgeler if s.bolum == bolum and s.adres == bas)
                return Hedef(ADLI_GENEL if genel else YEREL, ad, adres - bas, "" if genel else "metin")
        return Hedef(BILINMIYOR, eksik=True)

    def _hedef_kur(self, simge_no: int | None, ek: int, derinlik: int) -> Hedef:
        if simge_no is None:
            # simgesiz (bölüm numaralı) kayıt: ``ek`` nesne içi mutlak adrestir
            bolum = self.bolum_bul(ek)
            if bolum < 0 or self.bolumler[bolum].tur == "metin":
                return Hedef(BILINMIYOR, eksik=True)
            icerik, ic, eksik, ofset = self._icerik(bolum, ek, derinlik)
            return self._ozel_hedef(self.bolumler[bolum], ofset, icerik, ic, eksik)
        if not 0 <= simge_no < len(self.simgeler):
            return Hedef(BILINMIYOR, eksik=True)
        s = self.simgeler[simge_no]
        if s.bolum < 0 or s.genel:
            return Hedef(ADLI_GENEL, s.ad, ek,
                         donmez_ice_aktarim=s.tanimsiz and belgeli_donmez_ad(s.ad, self.bicim))
        b = self.bolumler[s.bolum]
        if b.tur == "metin":
            if s.ozel:
                return self._metin_ici(s.bolum, s.adres + ek)
            return Hedef(YEREL, s.ad, ek, "metin")
        # içerik nesnenin başından (simgenin adresi; bölüm simgesinde önceki sınır), ek ayrıca (İ-1)
        icerik, ic, eksik, ofset = self._icerik(s.bolum, s.adres + ek, derinlik,
                                                None if s.bolum_simgesi else s.adres)
        if self.bicim == "elf" and s.ozel and b.tur in ("veri", "sifir"):
            eksik = True                             # bölüm + ofset: nesnenin sınırı bilinmiyor
        if s.ozel:
            return self._ozel_hedef(b, ofset, icerik, ic, eksik)
        return Hedef(YEREL, s.ad, ek, b.tur, icerik, ic, eksik or icerik is None, b.yazilabilir)

    @staticmethod
    def _ozel_hedef(b: Bolum, ofset: int, icerik: bytes | None, ic: tuple, eksik: bool) -> Hedef:
        # yalnız içerikle eşlenen hedef yazılabilir bölümde ya da sıfır dolu bölümdeyse kimliği
        # içerikle kurulamaz: iki ayrı yazılabilir nesne aynı ilk değeri taşıyabilir (İ-9)
        kimliksiz = b.yazilabilir or b.tur == "sifir"
        return Hedef(OZEL, "", ofset, b.tur, icerik, ic, eksik or icerik is None or kimliksiz, b.yazilabilir)

    def islev_sinirlari(self) -> dict[str, tuple[int, int, int]]:
        """ad → (bölüm dizini, başlangıç adresi, bitiş adresi); yalnız nesne dosyası."""
        if self._sinirlar is None:
            self._sinirlar = self._islev_sinirlari()
        return self._sinirlar

    def _islev_sinirlari(self) -> dict[str, tuple[int, int, int]]:
        sonuc: dict[str, tuple[int, int, int]] = {}
        for bi, b in enumerate(self.bolumler):
            if b.tur != "metin":
                continue
            baslar = sorted({(s.adres, s.ad) for s in self.simgeler if s.bolum == bi and s.islev
                             and not s.ad.startswith("ltmp")})
            if self.bicim == "elf":
                for s in self.simgeler:
                    if s.bolum == bi and s.islev and s.boyut:
                        sonuc.setdefault(s.ad, (bi, s.adres, s.adres + s.boyut))
                continue
            adresler = sorted({a for a, _ in baslar})
            for a, ad in baslar:
                k = adresler.index(a)
                bitis = adresler[k + 1] if k + 1 < len(adresler) else b.adres + b.boyut
                sonuc.setdefault(ad, (bi, a, bitis))
        return sonuc

    def goruntu(self, ad: str, bolum: int, bas: int, son: int, komutlar: dict[int, str] | None = None,
                derinlik: int = 2) -> IslevGoruntusu:
        b = self.bolumler[bolum]
        baytlar = b.veri[bas - b.adres:son - b.adres]
        basv = tuple(
            Basvuru(r_adres - bas, tur, self.hedef_kur(simge, ek), uz)
            for r_adres, tur, simge, ek, uz in b.basvurular if bas <= r_adres < son
        )
        metin: tuple[str | None, ...] = ()
        if komutlar is not None:
            metin = tuple(komutlar.get(a) for a in range(bas, son - 3, 4))
        # işlevden ayrılmış parçalar (sıcak / soğuk bölme, dışarı çıkarma) işlevle birlikte taşınır
        parcalar = []
        if derinlik > 0:
            sinirlar = self.islev_sinirlari()
            for r in basv:
                if (r.tur == DAL26 and r.hedef.ek == 0 and r.hedef.ad != ad and parca_adi_mi(ad, r.hedef.ad)
                        and r.hedef.ad in sinirlar):
                    parcalar.append((r.ofset, self.goruntu(r.hedef.ad, *sinirlar[r.hedef.ad], None, derinlik - 1)))
        return IslevGoruntusu(ad, baytlar, basv, metin, bas, tuple(parcalar), b.okunmayan_basvuru)

    def islev(self, ad: str, komutlar: dict[int, str] | None = None) -> IslevGoruntusu | None:
        sinir = self.islev_sinirlari().get(ad)
        return None if sinir is None else self.goruntu(ad, *sinir, komutlar)

    def islevler(self, coz: bool = True) -> dict[str, IslevGoruntusu]:
        """Nesne dosyasındaki bütün işlevler (``coz``: objdump metniyle)."""
        komutlar = objdump_coz(self.yol, self) if coz and self.yol else None
        return {ad: self.goruntu(ad, bi, bas, son, komutlar)
                for ad, (bi, bas, son) in self.islev_sinirlari().items()}

    def bagli_goruntu(self, adres: int, boyut: int, komutlar: dict[int, str] | None = None
                      ) -> IslevGoruntusu | None:
        """Bağlı ikilide [adres, adres + boyut) aralığındaki işlev (başvuru kaydı yoktur)."""
        baytlar = self.bayt_oku(adres, boyut)
        if baytlar is None:
            return None
        metin: tuple[str | None, ...] = ()
        if komutlar is not None:
            metin = tuple(komutlar.get(a) for a in range(adres, adres + boyut - 3, 4))
        okunmayan = self.bolumler[self.bolum_bul(adres)].okunmayan_basvuru
        return IslevGoruntusu(f"{adres:x}", baytlar, (), metin, adres, (), okunmayan)


# ---------------------------------------------------------------- çözme (objdump)
_SATIR = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S.*)$")
_BOLUM_SATIRI = re.compile(r"^Disassembly of section (\S+?):?$")


def objdump_metni_ayristir(cikti: str, nesne: Nesne | None = None) -> dict[int, str]:
    """objdump ``-d`` çıktısı → adres → ham komut metni (yalnız 4 baytlık sözcükler).

    Ham metin ``<komutun basılan adresi>:<sözcük>\\t<metin>`` biçimindedir: adres,
    çıplak adres işlenenlerini (dal hedefi) komuta göre bağıl yazmak için saklanır.

    ELF nesne dosyasında bölümler aynı adresten başlar: ``nesne`` verilirse
    adresler okuyucunun bölüm tabanına taşınır.
    """
    sonuc: dict[int, str] = {}
    taban = 0
    for satir in cikti.splitlines():
        m = _SATIR.match(satir)
        if m:
            sonuc[taban + int(m.group(1), 16)] = m.group(1) + ":" + m.group(2) + "\t" + m.group(3)
            continue
        m = _BOLUM_SATIRI.match(satir.strip())
        if m and nesne is not None and nesne.bicim == "elf" and not nesne.bagli:
            taban = next((b.adres for b in nesne.bolumler if b.ad == m.group(1)), 0)
    return sonuc


def objdump_coz(yol: str | Path, nesne: Nesne | None = None,
                aralik: tuple[int, int] | None = None) -> dict[int, str]:
    """Durağan çözme. ``aralik`` (başlangıç, bitiş adresi) verilirse yalnız o aralık (Mach-O)."""
    komut = [OBJDUMP, "-d"]
    if aralik is not None and (nesne is None or nesne.bicim == "macho"):
        komut += [f"--start-address={aralik[0]:#x}", f"--stop-address={aralik[1]:#x}"]
    s = subprocess.run([*komut, str(yol)], stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, errors="replace", check=False)
    return objdump_metni_ayristir(s.stdout, nesne)


# ---------------------------------------------------------------- karşılaştırma
def _maskeli(g: IslevGoruntusu, basvurular: Iterable[Basvuru]) -> tuple[bytes, bool]:
    """Başvuru alanları sıfırlanmış baytlar ve "desteklenmeyen başvuru var mı"."""
    b = bytearray(g.baytlar)
    desteksiz = False
    for r in basvurular:
        if r.ofset < 0 or r.ofset + r.uzunluk > len(b):
            desteksiz = True
            continue
        maske = BASVURU_MASKESI.get(r.tur)
        if maske is None:
            if r.tur != MUTLAK:
                desteksiz = True
            b[r.ofset:r.ofset + r.uzunluk] = bytes(r.uzunluk)
            continue
        soz = int.from_bytes(b[r.ofset:r.ofset + 4], "little") & ~maske & 0xFFFFFFFF
        b[r.ofset:r.ofset + 4] = soz.to_bytes(4, "little")
    return bytes(b), desteksiz


def hedef_karsilastir(a: Hedef, b: Hedef) -> str:
    """İki nesne dosyasındaki hedefler aynı şeyi mi gösteriyor: eş / farklı / belirsiz."""
    if BILINMIYOR in (a.sinif, b.sinif):
        return BELIRSIZ
    if a.sinif != b.sinif:
        return FARKLI
    if a.sinif == ADLI_GENEL:
        return ES if (a.ad, a.ek) == (b.ad, b.ek) else FARKLI
    if a.sinif == YEREL:
        if (a.ad, a.ek) != (b.ad, b.ek) or (a.bolum == "metin") != (b.bolum == "metin"):
            return FARKLI
        if a.bolum == "metin":
            return ES
        if a.yazilabilir != b.yazilabilir:          # biri yazılabilir, öbürü değil (İ-9)
            return FARKLI
    if a.bolum != b.bolum or a.ek != b.ek:          # ek: başvurunun nesne içindeki yeri (İ-1)
        return FARKLI
    if a.icerik is None or b.icerik is None:
        return BELIRSIZ
    if a.icerik != b.icerik or len(a.ic) != len(b.ic):
        return FARKLI
    sonuc = ES
    for (oa, ta, ha), (ob, tb, hb) in zip(a.ic, b.ic):
        if (oa, ta) != (ob, tb):
            return FARKLI
        alt = hedef_karsilastir(ha, hb)
        if alt == FARKLI:
            return FARKLI
        if alt == BELIRSIZ:
            sonuc = BELIRSIZ
    if a.eksik or b.eksik:
        return BELIRSIZ
    return sonuc


def _yerlesim(g: IslevGoruntusu) -> list[tuple[int, str, int]]:
    return [(r.ofset, r.tur, r.uzunluk) for r in g.basvurular]


def _hedefler(a: IslevGoruntusu, b: IslevGoruntusu) -> tuple[str, str]:
    belirsiz = ""
    for ra, rb in zip(a.basvurular, b.basvurular):
        s = hedef_karsilastir(ra.hedef, rb.hedef)
        if s == FARKLI:
            return FARKLI, f"hedef farklı (+{ra.ofset:#x})"
        if s == BELIRSIZ and not belirsiz:
            belirsiz = f"hedef eşlenemedi (+{ra.ofset:#x})"
    return (BELIRSIZ, belirsiz) if belirsiz else (ES, "")


def bayt_es(a: IslevGoruntusu, b: IslevGoruntusu) -> Hukum:
    """İki nesne dosyasındaki işlev bayt eşit mi (başvuru alanları maskeli, hedefler eşli)."""
    if len(a.baytlar) != len(b.baytlar):
        return Hukum(GECMEDI, "boyut farklı")
    if not a.baytlar:
        return Hukum(HUKUMSUZ, "boş işlev")
    if _yerlesim(a) != _yerlesim(b):
        return Hukum(GECMEDI, "başvuru yerleşimi farklı")
    ma, da = _maskeli(a, a.basvurular)
    mb, db = _maskeli(b, b.basvurular)
    if ma != mb:
        return Hukum(GECMEDI, "bayt farklı")
    durum, neden = _hedefler(a, b)
    if durum == FARKLI:
        return Hukum(GECMEDI, neden)
    if da or db:
        return Hukum(HUKUMSUZ, "desteklenmeyen başvuru türü")
    if durum == BELIRSIZ:
        return Hukum(HUKUMSUZ, neden)
    parca = _parcalari_karsilastir(a, b)
    if parca is not None:
        return parca
    if a.okunmayan_basvuru or b.okunmayan_basvuru:
        return Hukum(HUKUMSUZ, _OKUNMAYAN)
    if not sonlandiriciyla_biter(a) or not sonlandiriciyla_biter(b):
        return Hukum(HUKUMSUZ, _SONLANDIRICISIZ)
    if disari_dal(a) or disari_dal(b):
        return Hukum(HUKUMSUZ, _DISARI_DAL)
    return Hukum(GECTI, "bayt eşit")


# -- komut_eş
_YAZMAC = re.compile(r"(?<![\w.#])([xwvbhsdq])(\d{1,2})\b")
_ADRES = re.compile(r"(?<![\w#.\-])0x[0-9a-f]+\b")
_HAM_ONEK = re.compile(r"^(?:([0-9a-f]+):)?[0-9a-f]{8}\t")
_ACIKLAMA = re.compile(r"<[^>]*>")


def komut_ayristir(ham: str, basvurulu: bool = False) -> tuple[str, list[tuple[str, int]]]:
    """Ham objdump metni → (iskelet, yazmaçlar). İskelette yazmaç numarası yoktur.

    Çıplak adres işlenenleri (dal, ``adr``, değişmez yükleme hedefi) komutun kendi
    adresine göre bağıl yazılır: kodlamadaki değer budur ve iskelette KALIR (dal
    ofsetinin bitleri yazmaç alanlarıyla çakışır; yalnız kodlama denetimine
    bırakılamaz). Başvuru kaydı taşıyan komutta (``basvurulu``) adres işleneni
    anlamsızdır, hedefi başvuru eşlemesi denetler: ``@B``. Komutun adresi
    bilinmiyorsa adres olduğu gibi kalır (iki ayrı adres eşit sayılmaz).
    """
    onek = _HAM_ONEK.match(ham)
    pc = int(onek.group(1), 16) if onek and onek.group(1) else None
    metin = ham[onek.end():] if onek else ham
    metin = metin.split(";")[0]
    metin = _ACIKLAMA.sub("", metin)
    parcalar = metin.split(None, 1)
    ad = parcalar[0] if parcalar else ""
    islenen = parcalar[1] if len(parcalar) > 1 else ""

    def bagil(m: re.Match[str]) -> str:
        if basvurulu:
            return "@B"
        if pc is None:
            return m.group(0)
        return f"@{int(m.group(0), 16) - pc:+#x}"

    islenen = _ADRES.sub(bagil, islenen)
    yazmaclar: list[tuple[str, int]] = []

    def yerine(m: re.Match[str]) -> str:
        yazmaclar.append((m.group(1), int(m.group(2))))
        return m.group(1) + "%"

    iskelet = ad + " " + " ".join(_YAZMAC.sub(yerine, islenen).split())
    return iskelet.strip(), yazmaclar


def cagri_iceriyor(g: IslevGoruntusu) -> bool:
    """İşlev çağrı, dolaylı dal ya da kuyruk çağrısı içeriyor mu (kodlamadan)."""
    if any(r.tur == DAL26 for r in g.basvurular):
        return True
    for i in range(0, len(g.baytlar) - 3, 4):
        w = int.from_bytes(g.baytlar[i:i + 4], "little")
        if (w & 0xFC000000) == 0x94000000:           # bl
            return True
        if (w & 0xFE1F0000) == 0xD61F0000 and (w >> 21) & 3 != 2:   # br / blr / braa / blraa (ret hariç)
            return True
        if (w & 0xFFE0001F) == 0xD4000001:           # svc
            return True
    return False


def disari_dal(g: IslevGoruntusu) -> bool:
    """Başvuru kaydı taşımayan doğrudan dal / çağrı, ``adr`` ya da değişmez yüklemesi (``ldr`` /
    ``ldrsw`` / ``prfm``; İ-6) işlevin bayt aralığının dışını gösteriyor mu. Başvurusuz ``adrp`` → ``True``.

    Böyle bir dalın hedefi (aynı bölümdeki başka işlev, işlevin başka yere konmuş
    parçası) bayt eşitliğiyle denetlenemez: hüküm ``hükümsüz`` olur.
    """
    basvurulu = {r.ofset for r in g.basvurular}
    n = len(g.baytlar)
    for i in range(0, n - 3, 4):
        if i in basvurulu:
            continue
        w = int.from_bytes(g.baytlar[i:i + 4], "little")
        if (w & 0x7C000000) == 0x14000000:                                       # b / bl
            imm = w & 0x03FFFFFF
            imm -= (imm & 0x02000000) << 1
        elif (w & 0xFF000000) == 0x54000000 or (w & 0x7E000000) == 0x34000000:   # b.koşul / cbz / cbnz
            imm = (w >> 5) & 0x7FFFF
            imm -= (imm & 0x40000) << 1
        elif (w & 0x7E000000) == 0x36000000:                                     # tbz / tbnz
            imm = (w >> 5) & 0x3FFF
            imm -= (imm & 0x2000) << 1
        elif (w & 0x9F000000) == 0x10000000:                                     # adr (İ-6)
            # 0 immlo[30:29] 10000 immhi[23:5] Rd: bayt ofseti = immhi:immlo (21 bit, işaretli)
            imm = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
            imm -= (imm & 0x100000) << 1
            if not 0 <= i + imm < n:
                return True
            continue
        elif (w & 0x9F000000) == 0x90000000:                                     # adrp: başvurusuz olmaz
            return True
        elif (w & 0x3B000000) == 0x18000000:                                     # ldr / ldrsw / prfm (değişmez)
            # opc[31:30] 011 V[26] 00 imm19[23:5] Rt: hedef = komut + 4 × imm19 (işaretli)
            imm = (w >> 5) & 0x7FFFF
            imm -= (imm & 0x40000) << 1
            boy = _DEGISMEZ_BOYU.get(((w >> 26) & 1, w >> 30))
            hedef = i + 4 * imm
            if boy is None or not (0 <= hedef and hedef + max(boy, 1) <= n):
                return True
            continue
        else:
            continue
        if not 0 <= i + 4 * imm < n:
            return True
    return False


# PC'ye bağıl değişmez yüklemesinin okuduğu bayt: (V, opc) → boy (PRFM 0; V=1, opc=11 ayrılmamış)
_DEGISMEZ_BOYU = {(0, 0): 4, (0, 1): 8, (0, 2): 4, (0, 3): 0, (1, 0): 4, (1, 1): 8, (1, 2): 16}


_DISARI_DAL = "işlev dışına başvurusuz dal: hedef karşılaştırılamaz"
_SONLANDIRICISIZ = "işlev sonlandırıcıyla bitmiyor"


def sonlandirici_mi(w: int) -> bool:
    """Sözcük, akışı sıradaki koda düşürmeyen bir komut mu (İ-5).

    ``ret`` ailesi, koşulsuz ``b``, ``br`` ailesi, ``brk``, ``udf``. Çağrı (``bl``, ``blr``) ve
    koşullu dal sonlandırıcı DEĞİLDİR: dönen (ya da dönmez sanılan) çağrıdan sonra akış
    sıradaki koda düşer ve o kod karşılaştırılmaz.
    """
    return ((w & 0xFFFFFC1F) == 0xD65F0000              # ret Xn
            or w in (0xD65F0BFF, 0xD65F0FFF)             # retaa / retab
            or (w & 0xFFFFFC1F) == 0xD61F0000            # br Xn
            or (w & 0xFFFFF81F) == 0xD61F081F            # braaz / brabz Xn
            or (w & 0xFFFFF800) == 0xD71F0800            # braa / brab Xn, Xm
            or (w & 0xFC000000) == 0x14000000            # b imm26
            or (w & 0xFFE0001F) == 0xD4200000            # brk #imm16
            or (w & 0xFFFF0000) == 0x00000000)           # udf #imm16


_NESNE_IMZA_BICIMI = {"macho": imza_tablosu.BICIM_MACHO, "elf": imza_tablosu.BICIM_ELF}


def belgeli_donmez_ad(ham_ad: str, bicim: str) -> bool:
    """Ham simge adı, nesnenin biçimine göre ``imza_tablosu.DONMEYEN_ADLAR``'daki bir C adına mı karşılık
    geliyor (GK-D4). Ad eşlemesi tablonun kendi işleviyle (``c_adi``; Mach-O'da simge = ``_`` + C adı);
    biçim nesneden (``Nesne.bicim``) gelir, addan tahmin edilmez. Biçim bilinmiyorsa ``False``."""
    tablo_bicimi = _NESNE_IMZA_BICIMI.get(bicim)
    if tablo_bicimi is None:
        return False
    c = imza_tablosu.c_adi(ham_ad, tablo_bicimi)
    return c is not None and c in imza_tablosu.DONMEYEN_ADLAR


def _son_sozcuk(g: IslevGoruntusu) -> int | None:
    n = len(g.baytlar)
    return int.from_bytes(g.baytlar[n - 4:], "little") if n >= 4 and n % 4 == 0 else None


def donmez_cagriyla_biter(g: IslevGoruntusu) -> Basvuru | None:
    """Görüntünün son sözcüğü belgeli dönmez bir içe aktarıma ``bl`` mi (GK-D4); öyleyse o başvuru.

    Koşullar: son sözcük ``bl``; o sözcüğe dokunan tek başvuru var ve türü ``dal26``; hedefi
    ``adlı_genel``, eki 0 ve ``donmez_ice_aktarim`` (nesnede tanımsız simge, C adı belgeli dönmez).
    Kabul edilmez: ``blr``, program içi işleve ``bl`` (tanımlı ya da ``static``), tabloda olmayan
    içe aktarım, ekli hedef. Bağlı kipte özgün taraf ayrıca denetlenir (``_bagli_sonlandiriciyla_biter``).
    """
    w = _son_sozcuk(g)
    if w is None or (w & 0xFC000000) != 0x94000000:
        return None
    n = len(g.baytlar)
    son = [r for r in g.basvurular if r.ofset < n and r.ofset + r.uzunluk > n - 4]
    if len(son) != 1:
        return None
    r = son[0]
    if r.ofset != n - 4 or r.tur != DAL26 or r.uzunluk != 4:
        return None
    h = r.hedef
    if h.sinif != ADLI_GENEL or h.ek != 0 or not h.donmez_ice_aktarim:
        return None
    return r


def sonlandiriciyla_biter(g: IslevGoruntusu) -> bool:
    """İşlevin son sözcüğü sonlandırıcı mı (İ-5) ya da belgeli dönmez bir içe aktarıma ``bl`` mi (GK-D4)."""
    w = _son_sozcuk(g)
    if w is None:
        return False
    return sonlandirici_mi(w) or donmez_cagriyla_biter(g) is not None


def _bagli_sonlandiriciyla_biter(aday: IslevGoruntusu, ozgun: IslevGoruntusu, cozucu: "BagliCozucu") -> bool:
    """Bağlı kipte iki taraf sonlandırıcıyla bitiyor mu (İ-5, GK-D4).

    Ya iki tarafın son sözcüğü de sonlandırıcıdır ya da aday belgeli dönmez bir içe aktarıma ``bl`` ile
    biter VE özgündeki aynı son ``bl``'nin gittiği saplama / yuva adayın HAM simge adına bağlıdır (İ-3'ün
    kuralı). Çıktının ad haritası (``ad_adresi``, ``addan_adres``) burada kanıt değildir: yalnız özgün
    ikilinin içe aktarım yuvası.
    """
    wa, wo = _son_sozcuk(aday), _son_sozcuk(ozgun)
    if wa is None or wo is None or len(aday.baytlar) != len(ozgun.baytlar):
        return False
    if sonlandirici_mi(wa) and sonlandirici_mi(wo):
        return True
    r = donmez_cagriyla_biter(aday)
    if r is None or (wo & 0xFC000000) != 0x94000000:
        return False
    imm = wo & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    yuva = cozucu.yuva_adi(ozgun.adres + r.ofset + 4 * imm)
    return yuva is not None and cozucu._yuva_es(yuva, r.hedef.ad)


_SOGUK_PARCA = "işlevin ayrılmış parçası karşılaştırılmadı"
_OKUNMAYAN = "okunmayan başvuru biçimi"


def parca_adi_mi(islev_adi: str, hedef_adi: str) -> bool:
    """``hedef_adi`` derleyicinin ``islev_adi`` işlevinden ayırdığı bir parça mı.

    Sıcak / soğuk bölme (``<ad>.cold.N``), kısmi satır içine alma (``<ad>.part.N``) ve
    makine kodu dışarı çıkarma (``OUTLINED_FUNCTION_N``) işlevin kodunun bir kısmını başka
    simgeye taşır.
    """
    return hedef_adi.startswith(islev_adi + ".") or "OUTLINED_FUNCTION" in hedef_adi


def _parca_ofsetleri(g: IslevGoruntusu) -> set[int]:
    return {r.ofset for r in g.basvurular if r.tur == DAL26 and parca_adi_mi(g.ad, r.hedef.ad)}


def _soguk_parca(g: IslevGoruntusu) -> bool:
    """İşlev, derleyicinin ondan ayırdığı bir parçaya dallanıyor mu.

    Çağrı hedefi ad eşitliğiyle "eş" görünür ama taşınan kod işlevin baytlarında değildir:
    ya parça da karşılaştırılır (``_parcalari_karsilastir``) ya da hüküm ``hükümsüz`` olur.
    """
    return bool(_parca_ofsetleri(g))


def _parcalari_karsilastir(a: IslevGoruntusu, b: IslevGoruntusu) -> Hukum | None:
    """İki nesne dosyasındaki işlevin ayrılmış parçaları da bayt eş mi.

    ``None``: parça yok ya da hepsi eş. Parçanın görüntüsü yoksa (başka birimde, derinlik
    sınırı) ``hükümsüz``; bir parça farklıysa ``geçmedi``.
    """
    oa, ob = _parca_ofsetleri(a), _parca_ofsetleri(b)
    if not oa and not ob:
        return None
    pa, pb = dict(a.parcalar), dict(b.parcalar)
    if oa != ob or set(pa) != oa or set(pb) != ob:
        return Hukum(HUKUMSUZ, _SOGUK_PARCA)
    # bir parçanın ``hükümsüz``lüğü sonraki parçanın farkını gizlemez: önce bütün parçalarda ``geçmedi``
    # aranır (GK-D3: İ-5'le sonlandırıcısız parça çoğaldı; bugün ``geçmedi`` olan çift ``geçmedi`` kalır)
    hukumsuz = None
    for ofset in sorted(oa):
        h = bayt_es(pa[ofset], pb[ofset])
        if h.hukum == GECMEDI:
            return Hukum(GECMEDI, f"ayrılmış parça farklı (+{ofset:#x}): {h.neden}")
        if h.hukum == HUKUMSUZ and hukumsuz is None:
            hukumsuz = Hukum(HUKUMSUZ, f"ayrılmış parça hükümsüz: {h.neden}")
    return hukumsuz


def _aile(harf: str) -> str:
    return "t" if harf in "xw" else "v"


def komut_es(a: IslevGoruntusu, b: IslevGoruntusu, kurallar: Iterable[str] = TUM_KURALLAR) -> Hukum:
    """``bayt_eş`` + geçici yazmaçların tutarlı bire bir yeniden adlandırılması."""
    taban = bayt_es(a, b)
    if taban.hukum != GECMEDI or taban.neden != "bayt farklı":
        return taban
    kurallar = frozenset(kurallar)
    gecici = {}
    if KURAL_TAMSAYI in kurallar:
        gecici["t"] = GECICI_TAMSAYI
    if KURAL_VEKTOR in kurallar:
        gecici["v"] = GECICI_VEKTOR
    if not gecici:
        return taban
    n = len(a.baytlar) // 4
    if len(a.baytlar) % 4 or len(a.komutlar) != n or len(b.komutlar) != n:
        return taban
    if cagri_iceriyor(a) or cagri_iceriyor(b):
        return Hukum(GECMEDI, "bayt farklı; çağrı içeren işlevde yazmaç kuralı uygulanmaz")
    ma, da = _maskeli(a, a.basvurular)
    mb, db = _maskeli(b, b.basvurular)
    basvurulu = {r.ofset for r in a.basvurular}
    ileri: dict[tuple[str, int], int] = {}
    geri: dict[tuple[str, int], int] = {}
    kullanilan: set[str] = set()
    for i in range(n):
        wa = int.from_bytes(ma[4 * i:4 * i + 4], "little")
        wb = int.from_bytes(mb[4 * i:4 * i + 4], "little")
        ta, tb = a.komutlar[i], b.komutlar[i]
        if ta is None or tb is None:
            if wa != wb:
                return Hukum(GECMEDI, f"bayt farklı (+{4 * i:#x}; çözülmemiş sözcük)")
            continue
        ia, ya = komut_ayristir(ta, 4 * i in basvurulu)
        ib, yb = komut_ayristir(tb, 4 * i in basvurulu)
        if ia != ib or len(ya) != len(yb):
            return Hukum(GECMEDI, f"komut farklı (+{4 * i:#x})")
        eslenen: list[tuple[int, int]] = []
        for (ha, na), (hb, nb) in zip(ya, yb):
            if ha != hb:
                return Hukum(GECMEDI, f"komut farklı (+{4 * i:#x})")
            aile = _aile(ha)
            kume = gecici.get(aile, frozenset())
            if na not in kume:
                if na != nb:
                    return Hukum(GECMEDI, f"gözlenebilir yazmaç farklı (+{4 * i:#x})")
                continue
            if nb not in kume:
                return Hukum(GECMEDI, f"gözlenebilir yazmaç farklı (+{4 * i:#x})")
            if ileri.setdefault((aile, na), nb) != nb or geri.setdefault((aile, nb), na) != na:
                return Hukum(GECMEDI, f"yazmaç eşlemesi tutarsız (+{4 * i:#x})")
            eslenen.append((na, nb))
            if na != nb:
                kullanilan.add(KURAL_TAMSAYI if aile == "t" else KURAL_VEKTOR)
        # kodlama çapraz denetimi
        fark = wa ^ wb
        if fark & ~YAZMAC_ALANLARI & 0xFFFFFFFF:
            return Hukum(GECMEDI, f"kodlama yazmaç alanı dışında farklı (+{4 * i:#x})")
        for kayma in YAZMAC_ALAN_KAYMALARI:
            fa, fb = (wa >> kayma) & 0x1F, (wb >> kayma) & 0x1F
            if fa != fb and (fa, fb) not in eslenen:
                return Hukum(GECMEDI, f"kodlama eşlemeyle uyuşmuyor (+{4 * i:#x})")
    durum, neden = _hedefler(a, b)
    if durum == FARKLI:
        return Hukum(GECMEDI, neden)
    if da or db:
        return Hukum(HUKUMSUZ, "desteklenmeyen başvuru türü")
    if durum == BELIRSIZ:
        return Hukum(HUKUMSUZ, neden)
    if _soguk_parca(a) or _soguk_parca(b):
        return Hukum(HUKUMSUZ, _SOGUK_PARCA)
    if disari_dal(a) or disari_dal(b):
        return Hukum(HUKUMSUZ, _DISARI_DAL)
    if not kullanilan:
        # bayt farkı vardı ama hiçbir yazmaç yeniden adlandırılmadı: kodlama denetimi
        # bunu zaten reddeder; buraya düşmek uygulama hatasıdır.
        return Hukum(GECMEDI, "bayt farklı")
    return Hukum(GECTI, "komut eşit", tuple(sorted(kullanilan)))


# ---------------------------------------------------------------- nesne ↔ bağlı ikili
_ADRESLI_SON = re.compile(r"_([0-9a-fA-F]{5,16})$")


def addan_adres(ad: str) -> int | None:
    """Ghidra'nın adres taşıyan öntanımlı adı (``FUN_…``, ``DAT_…``, ``PTR_…_<adres>``) → adres."""
    cekirdek = ad[1:] if ad.startswith("_") else ad
    if not re.match(r"^(FUN|DAT|PTR|LAB|SUB|thunk_FUN)_", cekirdek):
        return None
    m = _ADRESLI_SON.search(cekirdek)
    return int(m.group(1), 16) if m else None


class BagliCozucu:
    """Adayın (nesne dosyası) hedeflerini özgün ikilinin adresleriyle eşler.

    ``ad_adresi``: programın işlev / veri adı → Ghidra adresi (çıktının kendi
    kayıtlarından). İçe aktarılan adlar özgün ikilinin saplama / GOT
    yuvalarından çözülür. Eşlenemeyen hedef ``belirsiz`` (→ ``hükümsüz``).
    """

    def __init__(self, ozgun: Nesne, ad_adresi: dict[str, int] | None = None, adres_farki: int | None = None,
                 simge_oneki: str = ""):
        self.ozgun = ozgun
        self.ad_adresi = ad_adresi or {}
        self.fark = ozgun.adres_farki if adres_farki is None else adres_farki
        self.onek = simge_oneki

    def _ciplak(self, ad: str) -> str:
        return ad[len(self.onek):] if self.onek and ad.startswith(self.onek) else ad

    @staticmethod
    def _yuva_es(yuva: str, ham_ad: str) -> bool:
        """Yuvanın bağlı olduğu simge adayın HAM simge adıyla aynı mı (İ-3).

        İki yönlü kabul yoktur: Mach-O'da C'deki ``_bzero`` ``__bzero`` simgesine bağlanır,
        özgünün çağırdığı ``_bzero`` (C'de ``bzero``) değildir; ``_exit`` / ``exit`` gibi iki
        biçimi de kitaplıkta bulunan adlar ayrı işlevlerdir. ``_ciplak`` yalnız ad haritası
        (``ad_adresi``) ve ``addan_adres`` aramasında kullanılır.
        """
        return yuva == ham_ad

    def yuva_adi(self, adres: int) -> str | None:
        """Saplama ya da GOT yuvası adresinin bağlı olduğu içe aktarılan ad."""
        ad = self.ozgun.yuva_adlari.get(adres)
        if ad is not None:
            return ad
        bi = self.ozgun.bolum_bul(adres)
        if bi < 0 or self.ozgun.bolumler[bi].tur != "saplama":
            return None
        # saplamayı çöz: adrp x16 + ldr x17 / x16, [x16, #ofset] → yuva. Tarama ilk dalda
        # (br / blr / ret ailesi) durur; ldr'nin tabanı adrp'nin hedef yazmacı olmalı (İ-8).
        # adrp ile ldr arasında sayfa yazmacına dokunan komut (arm64e: add x17, x17, #ofset)
        # varsa yuva sayfa + ofsetten okunamaz: None (GK-D4).
        sayfa = sayfa_yazmaci = None
        for k in range(4):
            ham = self.ozgun.bayt_oku(adres + 4 * k, 4)
            if ham is None:
                return None
            w = int.from_bytes(ham, "little")
            if (w & 0xFE000000) == 0xD6000000:       # koşulsuz dal (yazmaç): saplama bitti
                return None
            if (w & 0x9F000000) == 0x90000000:
                imm = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
                if imm & 0x100000:
                    imm -= 0x200000
                sayfa = ((adres + 4 * k) & ~0xFFF) + (imm << 12)
                sayfa_yazmaci = w & 0x1F
            elif sayfa is not None and (w & 0xFFC00000) == 0xF9400000:
                if (w >> 5) & 0x1F != sayfa_yazmaci:
                    return None
                return self.ozgun.yuva_adlari.get(sayfa + ((w >> 10) & 0xFFF) * 8)
            elif sayfa is not None and sayfa_yazmaci in (w & 0x1F, (w >> 5) & 0x1F):
                # Rd [4:0] ya da Rn [9:5] sayfa yazmacı: yazan (add, sub, mov, ldr) ya da geri
                # yazmalı adresleme olabilir; ihtiyatla çözülmez (yalnız güvenli yön: None)
                return None
        return None

    def esle(self, hedef: Hedef, adres: int, got: bool = False) -> str:
        """Adayın hedefi özgün ikilide ``adres``i mi gösteriyor."""
        if hedef.sinif == BILINMIYOR or hedef.eksik:
            return BELIRSIZ
        if hedef.sinif in (ADLI_GENEL, YEREL) and (hedef.bolum == "metin" or hedef.sinif == ADLI_GENEL):
            ad = self._ciplak(hedef.ad)
            yuva = self.yuva_adi(adres)
            if got:
                # GOT üstünden yükleme: yuva aynı ada bağlı olmalı
                if yuva is None:
                    return BELIRSIZ
                return ES if self._yuva_es(yuva, hedef.ad) and hedef.ek == 0 else FARKLI
            beklenen = addan_adres(ad)
            if beklenen is None:
                beklenen = self.ad_adresi.get(ad)
            if beklenen is not None:
                return ES if beklenen - self.fark + hedef.ek == adres else FARKLI
            if yuva is not None:
                return ES if self._yuva_es(yuva, hedef.ad) and hedef.ek == 0 else FARKLI
            return BELIRSIZ
        if hedef.icerik is None or hedef.ic:
            return BELIRSIZ
        if hedef.sinif == OZEL and hedef.bolum in ("dizgi", "sabit4", "sabit8", "sabit16", "veri"):
            # özgün, nesnenin başından (adres − ek) içeriğin tam boyuyla okunur (İ-1)
            bas = adres - hedef.ek
            bi = self.ozgun.bolum_bul(bas)
            if hedef.ek < 0 or bi < 0 or self.ozgun.bolumler[bi].yazilabilir or self.ozgun.bolumler[bi].tur == "sifir":
                return BELIRSIZ
            ozgun = self.ozgun.bayt_oku(bas, len(hedef.icerik))
            if ozgun is None:
                return BELIRSIZ
            return ES if ozgun == hedef.icerik else FARKLI
        return BELIRSIZ


def _sayfa(w: int, adres: int) -> int | None:
    if (w & 0x9F000000) != 0x90000000:
        return None
    imm = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
    if imm & 0x100000:
        imm -= 0x200000
    return (adres & ~0xFFF) + (imm << 12)


def _sayfa_ici(w: int) -> int | None:
    imm = (w >> 10) & 0xFFF
    if (w & 0x7F800000) == 0x11000000:               # add (anlık); kaydırmasız olmalı
        return imm if not (w >> 22) & 1 else None
    if (w & 0x3B000000) == 0x39000000:               # ldr / str (işaretsiz anlık ofset)
        olcek = w >> 30
        if (w >> 26) & 1 and (w >> 23) & 1:          # 128 bit SIMD
            olcek = 4
        return imm << olcek
    return None


def _bagli_hedefler(aday: IslevGoruntusu, ozgun: IslevGoruntusu, cozucu: BagliCozucu) -> tuple[str, str]:
    sayfalar: dict[tuple, int] = {}
    # adrp'lerin hedef yazmaçları (Rd): sayfa içi başvurunun tabanı bunlardan biri olmalı (İ-7)
    yazmaclar: dict[tuple, set[int]] = {}
    # aynı simgenin başka ekli (ofsetli) sayfa içi başvurusu aynı adrp'yi paylaşabilir: {(sayfa, Rd)}
    ad_sayfalari: dict[tuple, set[tuple[int, int]]] = {}
    for r in aday.basvurular:
        if r.tur in (SAYFA21, GOT_SAYFA21) and r.ofset + 4 <= len(ozgun.baytlar):
            w = int.from_bytes(ozgun.baytlar[r.ofset:r.ofset + 4], "little")
            s = _sayfa(w, ozgun.adres + r.ofset)
            if s is None:
                return FARKLI, f"özgünde adrp yok (+{r.ofset:#x})"
            anahtar = (r.tur == GOT_SAYFA21, r.hedef)
            if sayfalar.setdefault(anahtar, s) != s:
                return BELIRSIZ, f"aynı hedef iki ayrı sayfada (+{r.ofset:#x})"
            yazmaclar.setdefault(anahtar, set()).add(w & 0x1F)
            if r.hedef.ad:
                ad_sayfalari.setdefault((anahtar[0], r.hedef.sinif, r.hedef.ad), set()).add((s, w & 0x1F))
    belirsiz = ""
    for r in aday.basvurular:
        if r.ofset + 4 > len(ozgun.baytlar):
            return FARKLI, "başvuru işlevin dışında"
        w = int.from_bytes(ozgun.baytlar[r.ofset:r.ofset + 4], "little")
        yer = ozgun.adres + r.ofset
        got = False
        if r.tur == DAL26:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            adres = yer + 4 * imm
        elif r.tur in (SAYFA21, GOT_SAYFA21):
            continue                                  # sayfa içi başvuruyla birlikte denetlenir
        elif r.tur in (SAYFA_ICI12, GOT_SAYFA_ICI12):
            got = r.tur == GOT_SAYFA_ICI12
            taban = (w >> 5) & 0x1F                   # Rn: add / ldr / str'nin taban yazmacı
            s = sayfalar.get((got, r.hedef))
            if s is not None:
                if taban not in yazmaclar[(got, r.hedef)]:
                    s = None                          # taban, eşlenen adrp'nin hedef yazmacı değil (İ-7)
            elif r.hedef.ad:
                ortak = ad_sayfalari.get((got, r.hedef.sinif, r.hedef.ad), set())
                if len({x for x, _ in ortak}) == 1 and taban in {y for _, y in ortak}:
                    s = next(iter(ortak))[0]
            ic = _sayfa_ici(w)
            if s is None or ic is None:
                belirsiz = belirsiz or f"sayfa çifti kurulamadı (+{r.ofset:#x})"
                continue
            adres = s + ic
            if adres & ~0xFFF != s:
                # adrp'nin sayfası hesaplanan (beklenen) adresin sayfası değil (İ-7)
                belirsiz = belirsiz or f"sayfa çifti tutarsız (+{r.ofset:#x})"
                continue
        else:
            belirsiz = belirsiz or f"desteklenmeyen başvuru türü (+{r.ofset:#x})"
            continue
        durum = cozucu.esle(r.hedef, adres, got)
        if durum == FARKLI:
            return FARKLI, f"hedef farklı (+{r.ofset:#x})"
        if durum == BELIRSIZ:
            belirsiz = belirsiz or f"hedef eşlenemedi (+{r.ofset:#x})"
    # sayfa başvurusu olup sayfa içi eşi olmayan hedef denetlenmemiş kalır
    for (got, hedef), _ in sayfalar.items():
        if not any(r.tur in (SAYFA_ICI12, GOT_SAYFA_ICI12)
                   and (r.hedef == hedef or (hedef.ad and (r.hedef.sinif, r.hedef.ad) == (hedef.sinif, hedef.ad)))
                   for r in aday.basvurular):
            belirsiz = belirsiz or "sayfa başvurusunun sayfa içi eşi yok"
    return (BELIRSIZ, belirsiz) if belirsiz else (ES, "")


def bagli_goruntule(aday: IslevGoruntusu, ozgun: IslevGoruntusu) -> IslevGoruntusu:
    """Özgün (bağlı) işleve adayın başvuru yerleşimini giydirir: maskeler aynı yerlere düşer."""
    return IslevGoruntusu(ozgun.ad, ozgun.baytlar, aday.basvurular, ozgun.komutlar, ozgun.adres)


def bayt_es_bagli(aday: IslevGoruntusu, ozgun: IslevGoruntusu, cozucu: BagliCozucu) -> Hukum:
    """Aday (nesne dosyası) ↔ özgün (bağlı ikili): maskeli bayt eşitliği + hedeflerin adres eşlemesi."""
    if len(aday.baytlar) != len(ozgun.baytlar):
        return Hukum(GECMEDI, "boyut farklı")
    if not aday.baytlar:
        return Hukum(HUKUMSUZ, "boş işlev")
    ma, da = _maskeli(aday, aday.basvurular)
    mo, _ = _maskeli(ozgun, aday.basvurular)
    if ma != mo:
        return Hukum(GECMEDI, "bayt farklı")
    durum, neden = _bagli_hedefler(aday, ozgun, cozucu)
    if durum == FARKLI:
        return Hukum(GECMEDI, neden)
    if da:
        return Hukum(HUKUMSUZ, "desteklenmeyen başvuru türü")
    if durum == BELIRSIZ:
        return Hukum(HUKUMSUZ, neden)
    if _soguk_parca(aday):
        return Hukum(HUKUMSUZ, _SOGUK_PARCA)
    if aday.okunmayan_basvuru or ozgun.okunmayan_basvuru:
        return Hukum(HUKUMSUZ, _OKUNMAYAN)
    if not _bagli_sonlandiriciyla_biter(aday, ozgun, cozucu):
        return Hukum(HUKUMSUZ, _SONLANDIRICISIZ)
    if disari_dal(aday):
        return Hukum(HUKUMSUZ, _DISARI_DAL)
    return Hukum(GECTI, "bayt eşit")


def komut_es_bagli(aday: IslevGoruntusu, ozgun: IslevGoruntusu, cozucu: BagliCozucu,
                   kurallar: Iterable[str] = TUM_KURALLAR) -> Hukum:
    """``bayt_es_bagli`` + geçici yazmaç kuralları (hedefler yine adresle eşlenir)."""
    taban = bayt_es_bagli(aday, ozgun, cozucu)
    if taban.hukum != GECMEDI or taban.neden != "bayt farklı":
        return taban
    giydirilmis = bagli_goruntule(aday, ozgun)
    # hedef eşlemesi ayrı yapılır: önce yalnız komut dizisi (hedefler kendisiyle eş)
    h = komut_es(IslevGoruntusu(aday.ad, aday.baytlar, aday.basvurular, aday.komutlar, aday.adres),
                 IslevGoruntusu(giydirilmis.ad, giydirilmis.baytlar, aday.basvurular, giydirilmis.komutlar,
                                giydirilmis.adres), kurallar)
    if h.hukum != GECTI:
        return Hukum(GECMEDI, h.neden) if h.hukum == GECMEDI else h
    durum, neden = _bagli_hedefler(aday, ozgun, cozucu)
    if durum == FARKLI:
        return Hukum(GECMEDI, neden)
    if durum == BELIRSIZ:
        return Hukum(HUKUMSUZ, neden)
    return Hukum(GECTI, "komut eşit", h.kural)


HedefEsleyici = Callable[[Hedef, int, bool], str]

__all__ = [
    "GECTI", "GECMEDI", "HUKUMSUZ", "DERLEME_PROFILLERI", "TANIMSIZ_DAVRANIS_BAYRAKLARI", "KURAL_TAMSAYI", "KURAL_VEKTOR", "TUM_KURALLAR",
    "Hedef", "Basvuru", "IslevGoruntusu", "Hukum", "Nesne", "BagliCozucu", "BicimHatasi",
    "bayt_es", "komut_es", "bayt_es_bagli", "komut_es_bagli", "hedef_karsilastir",
    "komut_ayristir", "cagri_iceriyor", "disari_dal", "objdump_coz", "objdump_metni_ayristir", "addan_adres",
]
