"""GK-E2 — özgün bağlı ikilinin öykünücü belleğindeki görüntüsü (A-41, A-46; ``GK-E2.md`` kalem 1).

Saf Python; hiçbir şey çalıştırılmaz: ikili yalnız OKUNUR (``karsilastir_komut.Nesne``), yüklenmez
(``dlopen`` yok), hata ayıklayıcıya bağlanmaz. Öykünücü (``oykun``) bölümleri kendi adreslerinde
TEMBEL yazar: bir sayfaya ilk erişimde bu modülün verdiği baytlarla.

Adres: öykünücü adresi = Ghidra adresi = dosyadaki sanal adres + ``Nesne.adres_farki`` (ELF PIE'de
0x100000, Mach-O'da 0). Böylece çıktının ``// Address`` başlıkları ve ``FUN_…`` adları doğrudan
öykünücü adresidir.

Bölüm sınıfları: ``KOD`` (metin ve saplama; okunur, yazma tuzak), ``SABIT`` (salt okunur veri ve
yüklemeden sonra salt okunur olan veri: Mach-O ``__DATA_CONST``, ELF ``.got`` / ``.data.rel.ro`` /
``.init_array`` …; yazma tuzak), ``VERI`` (yazılabilir veri; sıfır dolu bölümler sıfır).

Yeniden yerleştirme gerektiren veri (8 baytlık işaretçi yuvaları):

* ELF: ``.rela.dyn`` / ``.rela.plt`` uygulanır. ``R_AARCH64_RELATIVE`` → ek + yükleme farkı;
  ``GLOB_DAT`` / ``JUMP_SLOT`` / ``ABS64`` → simge ikilide tanımlıysa adresi + ek, değilse içe
  aktarılan adın ortak yapay adresi + ek (``baglan``'a verilen eşleme; ad HAM simge adıdır).
  Başka tür (TLS, ``IRELATIVE``, ``COPY`` …) → o yuva ``çözülemeyen``.
* Mach-O: zincirli düzeltmeler (``LC_DYLD_CHAINED_FIXUPS``), ``DYLD_CHAINED_PTR_64`` ve
  ``DYLD_CHAINED_PTR_64_OFFSET`` biçimleri çözülür (yeniden konumlama → hedef adres; bağlama →
  içe aktarılan adın yapay adresi + ek). Başka işaretçi biçimi (arm64e …) ya da eski biçim
  (``LC_DYLD_INFO`` bağlama / konumlama kodları) → o sayfalar ``çözülemeyen``.

``çözülemeyen`` yuvadan / sayfadan okuma öykünücüde tuzak DEĞİL ``hükümsüz``dür ("yeniden
yerleştirme gerektiren veri").
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Callable

from karadul.reconstruction.gerikurma import karsilastir_komut as kk

KOD = "görüntü_kod"
SABIT = "görüntü_sabit"
VERI = "görüntü_veri"
SAYFA = 0x1000

# ELF: yüklemeden sonra salt okunur (RELRO) bölümler
ELF_SALT_OKUNUR = frozenset({".got", ".got.plt", ".data.rel.ro", ".dynamic", ".init_array", ".fini_array",
                             ".preinit_array"})
MACHO_SALT_OKUNUR_BOLUM = frozenset({"__got", "__la_symbol_ptr", "__auth_got", "__auth_ptr", "__const"})

# ELF yeniden yerleştirme türleri
R_ABS64, R_GLOB_DAT, R_JUMP_SLOT, R_RELATIVE = 257, 1025, 1026, 1027

# Mach-O zincirli işaretçi biçimleri (çözülenler)
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_64_OFFSET = 6
# yükleme komutları: zincirli düzeltmeler (0x34 | LC_REQ_DYLD), eski bağlama bilgisi (0x22 ve 0x22 | LC_REQ_DYLD)
KOMUT_ZINCIRLI = 0x34 | 0x80000000
KOMUT_ESKI_BILGI = (0x22, 0x22 | 0x80000000)


@dataclass(frozen=True)
class Bolge:
    bas: int
    son: int
    sinif: str
    bolum: int                                  # ``Nesne.bolumler`` dizini


@dataclass(frozen=True)
class Duzeltme:
    """8 baytlık yuva: ``ad`` boşsa değer ``deger``; doluysa içe aktarılan adın yapay adresi + ``ek``."""
    deger: int = 0
    ad: str = ""
    ek: int = 0


# ---------------------------------------------------------------- Mach-O zincirli düzeltmeler (saf)
def zincir_coz(veri: bytes, dataoff: int, segmentler: list[tuple[str, int, int, int]], taban: int,
               oku: Callable[[int], int | None]
               ) -> tuple[dict[int, Duzeltme], set[int], str]:
    """``LC_DYLD_CHAINED_FIXUPS`` yükünü çözer.

    ``segmentler``: [(ad, vmaddr, vmsize, fileoff)], ``taban``: ``__TEXT`` vmaddr, ``oku(vmaddr)``:
    yuvadaki 8 bayt (dosyadan; yoksa None). Dönüş: (vmaddr → Duzeltme, çözülemeyen sayfalar
    (vmaddr), not). Desteklenmeyen işaretçi biçiminin bütün sayfaları çözülemeyen sayılır.
    """
    duz: dict[int, Duzeltme] = {}
    cozulemeyen: set[int] = set()
    _, starts_off, imports_off, symbols_off, imports_count, imports_format, _ = struct.unpack_from(
        "<7I", veri, dataoff)
    ice: list[tuple[str, int]] = []
    for i in range(imports_count):
        if imports_format == 1:
            ham, = struct.unpack_from("<I", veri, dataoff + imports_off + 4 * i)
            ad_ofs, ek = ham >> 9, 0
        elif imports_format == 2:
            ham, ek = struct.unpack_from("<Ii", veri, dataoff + imports_off + 8 * i)
            ad_ofs = ham >> 9
        elif imports_format == 3:
            ham, ek = struct.unpack_from("<Qq", veri, dataoff + imports_off + 16 * i)
            ad_ofs = ham >> 32
        else:
            return {}, {s[1] + k for s in segmentler for k in range(0, s[2], SAYFA)}, "desteklenmeyen içe aktarma biçimi"
        bas = dataoff + symbols_off + ad_ofs
        son = veri.find(b"\0", bas)
        ice.append((veri[bas:son].decode("utf-8", "replace"), ek))
    bas_img = dataoff + starts_off
    seg_count, = struct.unpack_from("<I", veri, bas_img)
    notlar = []
    for s in range(seg_count):
        ofs, = struct.unpack_from("<I", veri, bas_img + 4 + 4 * s)
        if ofs == 0:
            continue
        p = bas_img + ofs
        _, page_size, fmt, seg_ofs, _, page_count = struct.unpack_from("<IHHQIH", veri, p)
        sayfalar = struct.unpack_from(f"<{page_count}H", veri, p + 22)
        seg_bas = taban + seg_ofs
        if fmt not in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
            notlar.append(f"işaretçi biçimi {fmt}")
            for k in range(page_count):
                cozulemeyen.add(seg_bas + k * page_size)
            continue
        for k, ilk in enumerate(sayfalar):
            if ilk == 0xFFFF:
                continue
            adres = seg_bas + k * page_size + ilk
            for _ in range(page_size // 4 + 1):
                v = oku(adres)
                if v is None:
                    cozulemeyen.add(seg_bas + k * page_size)
                    break
                if v >> 63:
                    sira, ek = v & 0xFFFFFF, (v >> 24) & 0xFF
                    if sira >= len(ice):
                        cozulemeyen.add(seg_bas + k * page_size)
                        break
                    ad, ek2 = ice[sira]
                    duz[adres] = Duzeltme(ad=ad, ek=ek + ek2)
                else:
                    hedef = v & 0xFFFFFFFFF
                    ust = (v >> 36) & 0xFF
                    if fmt == DYLD_CHAINED_PTR_64_OFFSET:
                        hedef += taban
                    duz[adres] = Duzeltme(deger=hedef | (ust << 56))
                sonraki = (v >> 51) & 0xFFF
                if sonraki == 0:
                    break
                adres += 4 * sonraki
    return duz, cozulemeyen, "; ".join(notlar)


# ---------------------------------------------------------------- ELF yeniden yerleştirme (saf)
def elf_rela_coz(kayitlar: list[tuple[int, int, int]], simgeler: list[tuple[str, int, int]]
                 ) -> tuple[dict[int, Duzeltme], set[int]]:
    """``(r_offset, r_info, r_addend)`` kayıtları + dinamik simgeler ``(ad, shndx, değer)`` →
    (vaddr → Duzeltme, çözülemeyen yuvalar). Değerler dosya sanal adresindedir (fark eklenmemiş);
    ``Duzeltme.deger`` için ``Goruntu`` farkı ekler (``ad`` boşsa)."""
    duz: dict[int, Duzeltme] = {}
    cozulemeyen: set[int] = set()
    for r_ofset, bilgi, ek in kayitlar:
        tur, no = bilgi & 0xFFFFFFFF, bilgi >> 32
        if tur == R_RELATIVE:
            duz[r_ofset] = Duzeltme(deger=ek)
        elif tur in (R_GLOB_DAT, R_JUMP_SLOT, R_ABS64) and 0 < no < len(simgeler):
            ad, shndx, deger = simgeler[no]
            if shndx != 0:
                duz[r_ofset] = Duzeltme(deger=deger + ek)
            elif ad:
                duz[r_ofset] = Duzeltme(ad=ad, ek=ek)
            else:
                cozulemeyen.add(r_ofset)
        else:
            cozulemeyen.add(r_ofset)
    return duz, cozulemeyen


STT_OBJECT = 1


def elf_simge_adlari(v: bytes, basliklar: list[tuple]) -> tuple[frozenset[str], frozenset[str]]:
    """GK-E5 (b): ELF simge tablolarından (``.symtab`` + ``.dynsym``) iki ad kümesi (saf):
    (içe aktarılan VERİ adları: tanımsız ve türü ``STT_OBJECT``; ikilideki bütün simge adları)."""
    veri: set[str] = set()
    hepsi: set[str] = set()
    for h in basliklar:
        if h[1] not in (2, 11) or h[6] >= len(basliklar):
            continue
        dizgi = basliklar[h[6]][4]
        for j in range(h[5] // 24):
            ad, bilgi, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", v, h[4] + 24 * j)
            son = v.find(b"\0", dizgi + ad)
            adi = v[dizgi + ad:son].decode("utf-8", "replace")
            if not adi:
                continue
            hepsi.add(adi)
            if shndx == 0 and bilgi & 0xF == STT_OBJECT:
                veri.add(adi)
    return frozenset(veri), frozenset(hepsi)


# ---------------------------------------------------------------- GK-E5b (c-i): yerel dönmez çıkarımı (saf)
# Özgün ikilideki bir yerel işlevin (içe aktarılmayan kod) HİÇBİR yoldan dönmediğinin yapısal kanıtı:
# girişten erişilebilen bütün komutlar taranır (öykünme yok). Yol ancak şunlarla biter: belgeli dönmez içe
# aktarıma çağrı / dal (``karsilastir_komut.belgeli_donmez_ad``), aynı yolla dönmez bulunan yerel işleve
# çağrı, tuzak (``brk`` / ``udf``). ``ret`` / ``br`` ailesi, ``svc``, tanınmayan dal öbeği komutu, kod dışına
# taşma, çözülemeyen sayfa, komut sınırı → "döner" (kural ateşlemez). Bilinmeyen çağrı (``blr``, dönmezliği
# gösterilemeyen işlev) dönüyor sayılır ve tarama çağrının ardından sürer: fazla yol yalnız reddettirir.
DONMEZ_KOMUT_SINIRI = 4096      # bir işlevin taramasında en çok komut (aşılırsa "döner")
DONMEZ_DERINLIK = 4             # çağrılanın dönmezliği için iç içe tarama derinliği (aşılırsa "döner")
AKIS_DUZ, AKIS_BL, AKIS_B, AKIS_KOSULLU, AKIS_BLR, AKIS_TUZAK, AKIS_BILINMIYOR = (
    "düz", "bl", "b", "koşullu", "blr", "tuzak", "bilinmiyor")


def akis_turu(w: int) -> str:
    """Komut sözcüğünün denetim akışı sınıfı. Dal / istisna / sistem öbeğinin (bit 28–26 = 101) tanınmayan
    her üyesi ``bilinmiyor``dur (``ret`` / ``br`` ailesi, ``svc``, işaretçi doğrulamalı dallar, ``bc.koşul`` …)."""
    if (w & 0xFFFF0000) == 0:
        return AKIS_TUZAK                           # udf
    if (w & 0x1C000000) != 0x14000000:
        return AKIS_DUZ
    if (w & 0xFC000000) == 0x94000000:
        return AKIS_BL
    if (w & 0xFC000000) == 0x14000000:
        return AKIS_B
    if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) in (0x34000000, 0x36000000):
        return AKIS_KOSULLU                         # b.koşul, cbz / cbnz, tbz / tbnz
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return AKIS_BLR
    if (w & 0xFFE0001F) == 0xD4200000:
        return AKIS_TUZAK                           # brk
    if (w & 0xFFC00000) == 0xD5000000:
        return AKIS_DUZ                             # sistem (ipucu, bariyer, msr / mrs, sys): akış değişmez
    return AKIS_BILINMIYOR


def dal_hedefi(w: int, pc: int) -> int:
    """``b`` / ``bl`` (26 bit), ``b.koşul`` / ``cbz`` / ``cbnz`` (19 bit), ``tbz`` / ``tbnz`` (14 bit) hedefi."""
    if (w & 0x7C000000) == 0x14000000:
        imm, bit = w & 0x03FFFFFF, 26
    elif (w & 0x7E000000) == 0x36000000:
        imm, bit = (w >> 5) & 0x3FFF, 14
    else:
        imm, bit = (w >> 5) & 0x7FFFF, 19
    imm -= (imm & (1 << (bit - 1))) << 1
    return pc + 4 * imm


def donmez_tara(oku: Callable[[int], int | None], saplama: Callable[[int], str | None],
                donmez_ad: Callable[[str], bool], adres: int, kalici: dict[int, bool],
                yolda: set[int] | None = None, derinlik: int = 0) -> tuple[bool, bool]:
    """``(dönmez mi, kesin mi)``. ``oku(pc)`` kod sözcüğünü verir (kod değilse / okunamıyorsa ``None``);
    ``saplama(pc)`` içe aktarılan adın saplamasıysa adı. "Kesin değil": derinlik sınırı ya da özyineleme
    yüzünden bir çağrılan "döner" VARSAYILDI (temkinli yön); böyle bir ``False`` kalıcı belleğe yazılmaz,
    sonuç sorgu sırasına bağlı olmasın diye. ``True`` her zaman kesindir (varsayım yalnız yol ekler)."""
    if adres in kalici:
        return kalici[adres], True
    yolda = set() if yolda is None else yolda
    if adres in yolda or derinlik > DONMEZ_DERINLIK:
        return False, False
    yolda.add(adres)
    kesin, sonuc = True, True
    is_listesi, gorulen = [adres], set()
    while is_listesi:
        pc = is_listesi.pop()
        if pc in gorulen:
            continue
        gorulen.add(pc)
        if len(gorulen) > DONMEZ_KOMUT_SINIRI:
            sonuc = False
            break
        ad = saplama(pc)
        if ad is not None:                          # içe aktarılana dal (kuyruk) ya da saplamaya düşme
            if donmez_ad(ad):
                continue
            sonuc = False
            break
        w = oku(pc) if pc % 4 == 0 else None
        if w is None:
            sonuc = False
            break
        tur = akis_turu(w)
        if tur == AKIS_TUZAK:
            continue
        if tur == AKIS_BILINMIYOR:
            sonuc = False
            break
        if tur == AKIS_B:
            is_listesi.append(dal_hedefi(w, pc))
            continue
        if tur == AKIS_BL:
            hedef = dal_hedefi(w, pc)
            h_ad = saplama(hedef)
            if h_ad is not None:
                biter = donmez_ad(h_ad)
            else:
                biter, k = donmez_tara(oku, saplama, donmez_ad, hedef, kalici, yolda, derinlik + 1)
                kesin = kesin and (biter or k)
            if biter:
                continue
        elif tur == AKIS_KOSULLU:
            is_listesi.append(dal_hedefi(w, pc))
        is_listesi.append(pc + 4)                   # düz, dönen bl, blr (dönüyor sayılır), koşullunun düşen yolu
    yolda.discard(adres)
    if sonuc or kesin:
        kalici[adres] = sonuc
    return sonuc, sonuc or kesin


# ---------------------------------------------------------------- GK-E5b (d) b-2: çağrılan girişinde canlılık (saf)
# Soru: özgün ikilideki YEREL bir işlev (ve çağırdıkları), bir argüman yazmacının GİRİŞTEKİ değerini herhangi bir
# yoldan okuyabilir mi? "Okumaz" kanıtı: girişten erişilebilen her yolda yazmaç okunmadan önce tümüyle yazılır,
# ya da yol biter (``ret``, tuzak, belgeli içe aktarılana — yazmacı argüman almayan — çağrı / kuyruk dalı).
# Komutun okuduğu / yazdığı yazmaçlar ``kullanim(w)`` ile verilir (ürün yolunda P-code'dan; ``oykun``).
# Temkinli yön "okur"dur: ``blr``, ``br`` ailesi, ``svc``, tanınmayan komut, çözülemeyen komut, kod dışına taşma,
# değişken argümanlı / belgesiz içe aktarılan, komut sınırı, derinlik sınırı, özyineleme.
# Dış (içe aktarılan) çağrıdan sonra çağıran-kaydeden yazmaç giriş değerini taşımaz sayılır (ABI: derleyici o
# değere güvenemez); YEREL çağrıdan sonra tarama SÜRER (derleyici çağrılanın bozmadığı yazmacı kullanabilir).
CANLILIK_KOMUT_SINIRI = 4096
CANLILIK_DERINLIK = 4


def canlilik_tara(oku: Callable[[int], int | None], saplama: Callable[[int], str | None],
                  kullanim: Callable[[int], tuple[frozenset, frozenset] | None],
                  ice_arguman: Callable[[str], tuple[str, ...] | None], adres: int, yazmac: str,
                  kalici: dict[tuple[int, str], bool], yolda: set | None = None,
                  derinlik: int = 0) -> tuple[bool, bool]:
    """``(giriş değeri okunabilir mi, kesin mi)``. ``kullanim(w)``: komutun (okuduğu, TÜMÜYLE yazdığı) yazmaç
    adları ya da ``None`` (çözülemedi). ``ice_arguman(ad)``: belgeli içe aktarılanın argüman yazmaçları ya da
    ``None`` (bilinmiyor). "Kesin değil" yalnız özyineleme / derinlik varsayımıyla verilen "okur"dur ve kalıcı
    belleğe yazılmaz; "okumaz" her zaman kesindir (varsayımlar yalnız "okur" üretir)."""
    anahtar = (adres, yazmac)
    if anahtar in kalici:
        return kalici[anahtar], True
    yolda = set() if yolda is None else yolda
    if anahtar in yolda or derinlik > CANLILIK_DERINLIK:
        return True, False
    yolda.add(anahtar)
    canli, kesin = False, True
    is_listesi, gorulen = [adres], set()
    while is_listesi and not canli:
        pc = is_listesi.pop()
        if pc in gorulen:
            continue
        gorulen.add(pc)
        if len(gorulen) > CANLILIK_KOMUT_SINIRI:
            canli = True
            break
        ad = saplama(pc)
        if ad is not None:                          # içe aktarılana kuyruk dalı (ya da saplamaya düşme)
            arguman = ice_arguman(ad)
            canli = arguman is None or yazmac in arguman
            continue
        w = oku(pc) if pc % 4 == 0 else None
        k = None if w is None else kullanim(w)
        if k is None or yazmac in k[0]:
            canli = True
            break
        tur = akis_turu(w)
        if tur == AKIS_TUZAK:
            continue
        if tur == AKIS_BILINMIYOR:
            canli = (w & 0xFFFFFC1F) != 0xD65F0000   # ret: çağrılan döndü, giriş değeri okunmadı; öbürü bilinmiyor
            continue
        if yazmac in k[1]:
            continue                                # tümüyle yazıldı: giriş değeri bu yolda öldü
        if tur == AKIS_BLR:
            canli = True
            break
        if tur == AKIS_B:
            is_listesi.append(dal_hedefi(w, pc))
            continue
        if tur == AKIS_BL:
            hedef = dal_hedefi(w, pc)
            h_ad = saplama(hedef)
            if h_ad is not None:
                arguman = ice_arguman(h_ad)
                canli = arguman is None or yazmac in arguman
                continue                            # okumuyorsa: dış çağrıdan sonra giriş değeri taşınmaz (ABI)
            c, ks = canlilik_tara(oku, saplama, kullanim, ice_arguman, hedef, yazmac, kalici, yolda, derinlik + 1)
            if c:
                canli, kesin = True, ks
                break
        elif tur == AKIS_KOSULLU:
            is_listesi.append(dal_hedefi(w, pc))
        is_listesi.append(pc + 4)                   # düz, koşullunun düşen yolu, okumayan yerel çağrının ardı
    yolda.discard(anahtar)
    if not canli or kesin:
        kalici[anahtar] = canli
    return canli, (not canli) or kesin


# ---------------------------------------------------------------- görüntü
class Goruntu:
    """Bağlı ikilinin bölümleri, düzeltmeleri, saplamaları ve GOT yuvaları (öykünücü adresinde)."""

    def __init__(self, nesne: kk.Nesne) -> None:
        if not nesne.bagli:
            raise kk.BicimHatasi("görüntü yalnız bağlı ikiliden kurulur")
        self.nesne = nesne
        self.fark = nesne.adres_farki
        self.bolgeler: list[Bolge] = []
        for i, b in enumerate(nesne.bolumler):
            if not b.boyut or b.adres <= 0:
                continue
            self.bolgeler.append(Bolge(b.adres + self.fark, b.adres + self.fark + b.boyut, self._sinifla(b), i))
        self.bolgeler.sort(key=lambda x: x.bas)
        self._baslar = [b.bas for b in self.bolgeler]
        self.duzeltmeler: dict[int, Duzeltme] = {}     # öykünücü adresi → düzeltme
        self.cozulemeyen: set[int] = set()              # çözülemeyen 8 baytlık yuvalar (adres)
        self.cozulemeyen_sayfa: set[int] = set()        # çözülemeyen sayfalar (adres >> 12)
        self.yol = ""                                   # seçilen çözüm yolunun adı
        self.not_ = ""
        # GK-E5 (b): ELF'te içe aktarılan VERİ adları (tanımsız + STT_OBJECT) ve ikilideki bütün simge adları
        # (``yerlestir.UrunCozucu``'nun `_X` → `X` eşlemesinin koşulları; Mach-O'da boş)
        self.ice_veri_adlari: frozenset[str] = frozenset()
        self.simge_adlari: frozenset[str] = frozenset()
        if nesne.bicim == "elf":
            self._elf()
        else:
            self._macho()
        self.ice_adlar: frozenset[str] = frozenset(d.ad for d in self.duzeltmeler.values() if d.ad)
        # içe aktarılan adın GOT yuvası (eksiz bağlanan ilk yuva) ve saplaması
        self.got: dict[str, int] = {}
        for a in sorted(self.duzeltmeler):
            d = self.duzeltmeler[a]
            if d.ad and d.ek == 0 and self.sinif(a) in (SABIT, VERI):
                self.got.setdefault(d.ad, a)
        self.saplama: dict[int, str] = {}
        coz = kk.BagliCozucu(nesne)
        for b in self.bolgeler:
            if nesne.bolumler[b.bolum].tur != "saplama":
                continue
            for a in range(b.bas, b.son, 4):
                # saplama girişi adrp ile (ya da bti + adrp ile) başlar; ara sözcükler giriş değildir
                ham = nesne.bayt_oku(a - self.fark, 8)
                if ham is None:
                    continue
                w0, w1 = struct.unpack("<II", ham)
                if not ((w0 & 0x9F000000) == 0x90000000
                        or ((w0 & 0xFFFFFF3F) == 0xD503241F and (w1 & 0x9F000000) == 0x90000000)):
                    continue
                ad = coz.yuva_adi(a - self.fark)
                if ad is not None:
                    self.saplama[a] = ad
        self.saplama_adres: dict[str, int] = {}
        for a in sorted(self.saplama):
            self.saplama_adres.setdefault(self.saplama[a], a)
        self._ice_adresi: Callable[[str], int | None] | None = None
        self._yamali: dict[int, bytes] = {}
        self._duz_adres = sorted(self.duzeltmeler)
        self._harita: dict[str, int] | None = None
        self._bagsiz: set[int] = set()          # yapay adresi olmayan içe aktarılan adın yuvaları

    # -- sınıflama
    def _sinifla(self, b: kk.Bolum) -> str:
        if b.tur in ("metin", "saplama"):
            return KOD
        if self.nesne.bicim == "elf":
            return SABIT if not b.yazilabilir or b.ad in ELF_SALT_OKUNUR else VERI
        kesim, _, bolum = b.ad.partition(",")
        if not b.yazilabilir or kesim == "__DATA_CONST" or bolum in MACHO_SALT_OKUNUR_BOLUM:
            return SABIT
        return VERI

    def bolge(self, adres: int) -> Bolge | None:
        k = bisect.bisect_right(self._baslar, adres) - 1
        if k >= 0 and self.bolgeler[k].bas <= adres < self.bolgeler[k].son:
            return self.bolgeler[k]
        return None

    def sinif(self, adres: int) -> str | None:
        b = self.bolge(adres)
        return b.sinif if b else None

    @property
    def son(self) -> int:
        return max(b.son for b in self.bolgeler)

    # -- düzeltmeler
    def _elf(self) -> None:
        v = self.nesne.veri
        shoff, = struct.unpack_from("<Q", v, 0x28)
        shentsize, shnum, _ = struct.unpack_from("<HHH", v, 0x3A)
        bas = [struct.unpack_from("<IIQQQQIIQQ", v, shoff + i * shentsize) for i in range(shnum)]
        simge_onbellek: dict[int, list[tuple[str, int, int]]] = {}
        kayitlar: list[tuple[int, int, int, int]] = []
        self.ice_veri_adlari, self.simge_adlari = elf_simge_adlari(v, bas)
        for h in bas:
            if h[1] in kk.OKUNMAYAN_BASVURU_TURLERI:
                self.not_ = "okunmayan yeniden yerleştirme bölümü (REL / RELR / CREL)"
                hedef = bas[h[7]] if 0 < h[7] < len(bas) else None
                if hedef is not None and hedef[2] & 2:
                    for a in range(hedef[3], hedef[3] + hedef[5], SAYFA):
                        self.cozulemeyen_sayfa.add((a + self.fark) >> 12)
                if h[1] == 19:                       # RELR: bütün yazılabilir bölümler
                    for b in self.bolgeler:
                        if b.sinif != KOD:
                            for a in range(b.bas, b.son, SAYFA):
                                self.cozulemeyen_sayfa.add(a >> 12)
                continue
            if h[1] != 4:
                continue
            link = h[6]
            if link not in simge_onbellek:
                sim = bas[link] if link < len(bas) else None
                liste: list[tuple[str, int, int]] = []
                if sim is not None and sim[1] in (2, 11):
                    dizgi = bas[sim[6]][4]
                    for j in range(sim[5] // 24):
                        ad, _, _, shndx, deger, _ = struct.unpack_from("<IBBHQQ", v, sim[4] + 24 * j)
                        son = v.find(b"\0", dizgi + ad)
                        liste.append((v[dizgi + ad:son].decode("utf-8", "replace"), shndx, deger))
                simge_onbellek[link] = liste
            for j in range(h[5] // 24):
                r_ofset, bilgi, ek = struct.unpack_from("<QQq", v, h[4] + 24 * j)
                kayitlar.append((r_ofset, bilgi, ek, link))
        duz: dict[int, Duzeltme] = {}
        for link in {k[3] for k in kayitlar}:
            d, c = elf_rela_coz([(a, b, e) for a, b, e, l in kayitlar if l == link], simge_onbellek[link])
            duz.update(d)
            self.cozulemeyen.update(a + self.fark for a in c)
        for a, d in duz.items():
            self.duzeltmeler[a + self.fark] = d if d.ad else Duzeltme(deger=d.deger + self.fark)
        self.yol = "ELF .rela (RELATIVE + GLOB_DAT / JUMP_SLOT / ABS64)"

    def _macho(self) -> None:
        v = self.nesne.veri
        _, _, _, _, ncmds, _, _, _ = struct.unpack_from("<8I", v, 0)
        o = 32
        segmentler: list[tuple[str, int, int, int]] = []
        zincir = None
        eski = False
        for _ in range(ncmds):
            cmd, boyut = struct.unpack_from("<II", v, o)
            if cmd == 0x19:
                ad = v[o + 8:o + 24].split(b"\0")[0].decode()
                vmaddr, vmsize, fileoff, _ = struct.unpack_from("<QQQQ", v, o + 24)
                segmentler.append((ad, vmaddr, vmsize, fileoff))
            elif cmd == KOMUT_ZINCIRLI:
                zincir = struct.unpack_from("<II", v, o + 8)
            elif cmd in KOMUT_ESKI_BILGI:
                alan = struct.unpack_from("<10I", v, o + 8)
                eski = any(alan[k] for k in (1, 3, 5))      # rebase / bind / weak bind boyutu
            o += boyut
        taban = next((s[1] for s in segmentler if s[0] == "__TEXT"), 0)
        if zincir is not None and zincir[1]:
            def oku(adres: int) -> int | None:
                ham = self.nesne.bayt_oku(adres, 8)
                return None if ham is None else int.from_bytes(ham, "little")

            duz, coz, not_ = zincir_coz(v, zincir[0], segmentler, taban, oku)
            self.duzeltmeler.update({a + self.fark: d if d.ad else Duzeltme(deger=d.deger + self.fark)
                                     for a, d in duz.items()})
            self.cozulemeyen_sayfa.update((a + self.fark) >> 12 for a in coz)
            self.yol = "Mach-O zincirli düzeltmeler (DYLD_CHAINED_PTR_64 / 64_OFFSET)"
            self.not_ = not_
        if eski:
            # eski biçim (bağlama / konumlama kodları) çözülmüyor: işaretçi taşıyabilecek her sayfa hükümsüz
            for b in self.bolgeler:
                if b.sinif != KOD:
                    for a in range(b.bas, b.son, SAYFA):
                        self.cozulemeyen_sayfa.add(a >> 12)
            self.yol = (self.yol + " + " if self.yol else "") + "eski biçim (LC_DYLD_INFO) çözülmedi: hükümsüz"

    # -- içe aktarılan adların bağlanması ve yamalı baytlar
    def baglan(self, harita: dict[str, int]) -> None:
        """İçe aktarılan ad → ortak yapay adres eşlemesi; eşleme değişirse yamalı baytlar yeniden kurulur."""
        if harita == self._harita:
            return
        self._harita = dict(harita)
        self._ice_adresi = self._harita.get
        self._yamali = {}
        self.cozulemeyen -= self._bagsiz
        self._bagsiz = set()

    def _bolum_baytlari(self, b: Bolge) -> bytes:
        y = self._yamali.get(b.bolum)
        if y is None:
            bol = self.nesne.bolumler[b.bolum]
            ham = bytearray(bol.boyut) if bol.tur == "sifir" or not bol.veri else bytearray(bol.veri[:bol.boyut])
            if len(ham) < bol.boyut:
                ham.extend(bytes(bol.boyut - len(ham)))
            k = bisect.bisect_left(self._duz_adres, b.bas)
            while k < len(self._duz_adres) and self._duz_adres[k] + 8 <= b.son:
                a = self._duz_adres[k]
                d = self.duzeltmeler[a]
                k += 1
                if d.ad:
                    yapay = self._ice_adresi(d.ad) if self._ice_adresi else None
                    if yapay is None:
                        self.cozulemeyen.add(a)      # yapay adresi olmayan içe aktarılan ad
                        self._bagsiz.add(a)
                        continue
                    deger = yapay + d.ek
                else:
                    deger = d.deger
                ham[a - b.bas:a - b.bas + 8] = (deger & ((1 << 64) - 1)).to_bytes(8, "little")
            y = self._yamali[b.bolum] = bytes(ham)
        return y

    def baytlar(self, adres: int, n: int) -> bytes | None:
        """[adres, adres + n) yamalı içerik (tek bölge içinde); yoksa None."""
        b = self.bolge(adres)
        if b is None or adres + n > b.son:
            return None
        y = self._bolum_baytlari(b)
        return y[adres - b.bas:adres - b.bas + n]

    def sayfa_parcalari(self, adres: int) -> list[tuple[int, bytes]]:
        """``adres``in 4 KB'lik sayfasındaki bütün bölge parçaları (yamalı)."""
        s_bas = adres & ~(SAYFA - 1)
        s_son = s_bas + SAYFA
        sonuc = []
        for b in self.bolgeler:
            if b.son <= s_bas or b.bas >= s_son:
                continue
            bas, son = max(b.bas, s_bas), min(b.son, s_son)
            y = self._bolum_baytlari(b)
            sonuc.append((bas, y[bas - b.bas:son - b.bas]))
        return sonuc

    # -- GK-E5b (c-i): yerel dönmez
    def kod_sozcugu(self, adres: int) -> int | None:
        """Kod bölgesindeki komut sözcüğü; kod değilse, çözülemeyen yuvaya değiyorsa ya da okunamıyorsa ``None``."""
        if self.sinif(adres) != KOD or self.hukumsuz_mu(adres, 4):
            return None
        b = self.baytlar(adres, 4)
        return None if b is None else int.from_bytes(b, "little")

    def yerel_donmez(self, adres: int) -> bool:
        """``adres``teki YEREL işlev (saplama değil) hiçbir yoldan dönmüyor mu (``donmez_tara``; bellekli)."""
        if adres in self.saplama or self.sinif(adres) != KOD:
            return False
        bicim = self.nesne.bicim
        return donmez_tara(self.kod_sozcugu, self.saplama.get, lambda ad: kk.belgeli_donmez_ad(ad, bicim),
                           adres, self.__dict__.setdefault("_donmez", {}))[0]

    # -- GK-E5b (d) b-2: çağrılan girişinde canlılık
    def yerel_canli(self, adres: int, yazmac: str, kullanim, ice_arguman) -> bool:
        """``adres``teki YEREL işlev ``yazmac``'ın giriş değerini okuyabilir mi (``canlilik_tara``; bellekli).
        Saplama (içe aktarılan), kod olmayan adres: ``True`` (kural ateşlemez)."""
        if adres in self.saplama or self.sinif(adres) != KOD:
            return True
        return canlilik_tara(self.kod_sozcugu, self.saplama.get, kullanim, ice_arguman, adres, yazmac,
                             self.__dict__.setdefault("_canlilik", {}))[0]

    def hukumsuz_mu(self, adres: int, n: int) -> bool:
        """[adres, adres + n) çözülemeyen bir yuvaya ya da sayfaya değiyor mu."""
        if self.cozulemeyen_sayfa and any(((adres + k) >> 12) in self.cozulemeyen_sayfa for k in (0, n - 1)):
            return True
        if not self.cozulemeyen:
            return False
        return any(a in self.cozulemeyen for a in range(adres - 7, adres + n))

    # -- içerik arama (adayın değişmez verisi)
    def bul(self, icerik: bytes, hiza: int = 1, en_cok: int = 2) -> list[int]:
        """``icerik``in salt okunur veri bölümlerindeki (metin dışı) yerleri; en çok ``en_cok`` tane."""
        if not icerik:
            return []
        yerler: list[int] = []
        for b in self.bolgeler:
            if b.sinif != SABIT:
                continue
            y = self._bolum_baytlari(b)
            k = y.find(icerik)
            while k >= 0:
                a = b.bas + k
                if a % hiza == 0 and not self.hukumsuz_mu(a, len(icerik)):
                    yerler.append(a)
                    if len(yerler) >= en_cok:
                        return yerler
                k = y.find(icerik, k + 1)
        return yerler

    def payi(self) -> dict:
        """Yükleme yolunun özeti: düzeltme sayısı, çözülemeyen yuva / sayfa ve veri baytına oranı."""
        veri = sum(b.son - b.bas for b in self.bolgeler if b.sinif != KOD)
        coz_bayt = 8 * len(self.cozulemeyen) + SAYFA * len(self.cozulemeyen_sayfa)
        return {"yol": self.yol, "not": self.not_, "duzeltme": len(self.duzeltmeler),
                "baglama": sum(1 for d in self.duzeltmeler.values() if d.ad),
                "cozulemeyen_yuva": len(self.cozulemeyen), "cozulemeyen_sayfa": len(self.cozulemeyen_sayfa),
                "veri_bayt": veri, "cozulemeyen_bayt_ust_sinir": coz_bayt,
                "ice_ad": len(self.ice_adlar), "saplama": len(self.saplama), "got": len(self.got)}
