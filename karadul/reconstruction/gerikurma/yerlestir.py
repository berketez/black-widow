"""GK-E1 — yerleştirici: nesne dosyasındaki tek işlevi öykünücü belleğine yerleştirir.

Saf Python (Ghidra'sız sınanır). Girdi: ``Nesne`` (``karsilastir_komut``), işlev adı,
yükleme adresi ve hedef çözücü. Çıktı: başvuruları çözülmüş baytlar + işlevin kendi
değişmez verisi (dizgi, sabit havuzu) için ayrılan bölgeler + GOT yuvaları.

Desteklenen başvurular (Mach-O ve ELF): dal (26 bit), sayfa / sayfa içi, GOT sayfa /
sayfa içi. Desteklenmeyen tür, eşlenemeyen hedef, işlevden ayrılmış parça (``.cold``,
``OUTLINED_FUNCTION``) → ``hükümsüz`` (``Yerlesim.hukumsuz`` dolu).

Dış simgeler (çağrılan işlev, genel veri) iki tarafta AYNI yapay adrese çözülür: çözücü
iki tarafta ortaktır ve adı anahtar alır. Değişmez veri içeriğe göre anahtarlanır: aynı
içerik iki tarafta aynı adrese düşer (işaretçiler eşit olur); içerik farklıysa adres de
farklıdır.

Hedef çözücü bir arayüzdür (``HedefCozucu``): ürün yolu (nesne ↔ bağlı ikili; GK-E2)
özgün ikilinin adreslerini veren ``UrunCozucu`` ile aynı yerleştiriciyi kullanır.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import karsilastir_komut as kk

# ---------------------------------------------------------------- bellek düzeni (tek yer)
BOS_SAYFA_SINIRI = 0x10000                   # bu adresin altı: boş sayfa (tuzak)
KOD_TABANI = 0x0010_0000                     # birimin yükleme adresi (iki tarafta aynı)
KOD_SINIRI = 0x0100_0000
DIS_TABANI = 0x0400_0000                     # adlı dış simgeler (işlev + genel veri); dal menzilinde
DIS_ADIMI = 0x1_0000                         # her ada 64 KB
DIS_SINIRI = 0x0800_0000
SABIT_TABANI = 0x0800_0000                   # değişmez veri (içerik anahtarlı)
SABIT_SINIRI = 0x0C00_0000
GOT_TABANI = 0x0C00_0000                     # GOT yuvaları (hedef adresi anahtarlı)
GOT_SINIRI = 0x0D00_0000
YEREL_VERI_TABANI = 0x2000_0000              # yazılabilir birim içi veri (ad anahtarlı)
YEREL_VERI_SINIRI = 0x2800_0000
BOLGE_TABANI = 0x3000_0000                   # üretecin bölgeleri
BOLGE_BOYU = 0x10_0000
BOLGE_SAYISI = 8
BOLGE_SINIRI = BOLGE_TABANI + BOLGE_SAYISI * BOLGE_BOYU
YIGIN_ALT = 0x7000_0000                      # birimin çerçevesi: [YIGIN_ALT, YIGIN_UST)
YIGIN_UST = 0x7010_0000                      # girişteki sp
GELEN_ARGUMAN_SINIRI = YIGIN_UST + 0x1000    # [sp0, sp0 + 4 KB): çağıranın alanı (çerçeve dışı)
DONUS_ADRESI = 0x7E00_0000                   # x30: birimin dönüşü bu adrese varınca biter

HIZA = 16

# GK-E5 (b): ürün yolunda ELF'te `_X` → içe aktarılan veri `X` eşlemesi (``UrunCozucu.veri_adi_esle``)
VERI_ADI_ESLEME = True
VERI_ADI_YOLU = "içe aktarılan veri adı (_X → X)"


class HedefCozucu(Protocol):
    """Başvuru hedefini yapay adrese çözen arayüz (iki tarafta ortak)."""

    def dis_adres(self, ad: str) -> int | None: ...
    def yerel_veri_adresi(self, ad: str) -> int | None: ...
    def sabit_adres(self, anahtar: tuple, icerik: bytes) -> int | None: ...
    def got_yuvasi(self, hedef_adresi: int) -> int | None: ...
    def ad_adresi(self, ad: str) -> int | None: ...
    def ad_bul(self, adres: int) -> str | None: ...
    def sabit_bolgeler(self) -> list[tuple[int, bytes]]: ...


class NesneCozucu:
    """Nesne ↔ nesne kipi: adlar ve içerik üstünden ortak yapay adresler."""

    def __init__(self) -> None:
        self._dis: dict[str, int] = {}
        self._yerel: dict[str, int] = {}
        self._sabit: dict[tuple, int] = {}
        self._sabit_icerik: list[tuple[int, bytes]] = []
        self._got: dict[int, int] = {}
        self._sabit_ucu = SABIT_TABANI

    def dis_adres(self, ad: str) -> int | None:
        if ad not in self._dis:
            adres = DIS_TABANI + len(self._dis) * DIS_ADIMI
            if adres >= DIS_SINIRI:
                return None
            self._dis[ad] = adres
        return self._dis[ad]

    def yerel_veri_adresi(self, ad: str) -> int | None:
        if ad not in self._yerel:
            adres = YEREL_VERI_TABANI + len(self._yerel) * DIS_ADIMI
            if adres >= YEREL_VERI_SINIRI:
                return None
            self._yerel[ad] = adres
        return self._yerel[ad]

    def sabit_adres(self, anahtar: tuple, icerik: bytes) -> int | None:
        tam = (anahtar, icerik)
        if tam not in self._sabit:
            adres = self._sabit_ucu
            son = adres + max(len(icerik), 1)
            if son > SABIT_SINIRI:
                return None
            self._sabit[tam] = adres
            self._sabit_icerik.append((adres, icerik))
            self._sabit_ucu = (son + HIZA - 1) // HIZA * HIZA + HIZA   # bölgeler arası boşluk
        return self._sabit[tam]

    def got_yuvasi(self, hedef_adresi: int) -> int | None:
        if hedef_adresi not in self._got:
            adres = GOT_TABANI + 8 * len(self._got)
            if adres + 8 > GOT_SINIRI:
                return None
            self._got[hedef_adresi] = adres
        return self._got[hedef_adresi]

    def ad_adresi(self, ad: str) -> int | None:
        """Kayıtlı dış adın adresi (kaydetmeden)."""
        return self._dis.get(ad)

    def ad_bul(self, adres: int) -> str | None:
        for ad, a in self._dis.items():
            if a <= adres < a + DIS_ADIMI:
                return ad if adres == a else f"{ad}+{adres - a:#x}"
        return None

    def sabit_bolgeler(self) -> list[tuple[int, bytes]]:
        got = [(yuva, hedef.to_bytes(8, "little")) for hedef, yuva in self._got.items()]
        return list(self._sabit_icerik) + got


@dataclass(frozen=True)
class Yerlesim:
    ad: str
    taban: int
    baytlar: bytes = b""
    hukumsuz: str = ""                       # dolu: yerleştirilemedi (nedeniyle)
    # GK-E2 ürün yolu: özgün taraf (bağlı ikilideki işlev). Gövdenin dışına çıkan doğrudan dal,
    # hedef ``kuyruk_hedefleri``nde (adayın da başvurduğu çağrılan girişleri) ise kuyruk çağrısı
    # olayıdır; değilse yürütme özgün görüntüde sürer (soğuk parça, paylaşılan kuyruk).
    ozgun: bool = False
    kuyruk_hedefleri: frozenset = frozenset()

    @property
    def son(self) -> int:
        return self.taban + len(self.baytlar)


class _Hata(Exception):
    pass


# ---------------------------------------------------------------- kodlama yardımcıları
def dal26_yaz(w: int, pc: int, hedef: int) -> int:
    fark = hedef - pc
    if fark % 4 or not -(1 << 27) <= fark < (1 << 27):
        raise _Hata("dal hedefi menzil dışında")
    return (w & 0xFC000000) | ((fark >> 2) & 0x03FFFFFF)


def sayfa21_yaz(w: int, pc: int, hedef: int) -> int:
    fark = (hedef >> 12) - (pc >> 12)
    if not -(1 << 20) <= fark < (1 << 20):
        raise _Hata("sayfa hedefi menzil dışında")
    return (w & 0x9F00001F) | ((fark & 3) << 29) | (((fark >> 2) & 0x7FFFF) << 5)


def sayfa_ici12_olcek(w: int) -> int | None:
    """Sayfa içi başvurunun yazıldığı komutun ölçeği (bayt kaydırması); bilinmeyen komut: None."""
    if (w & 0x1F000000) == 0x11000000:          # add / sub (anlık)
        return 0
    if (w & 0x3B000000) == 0x39000000:          # yükleme / saklama (işaretsiz ofset)
        olcek = w >> 30
        if (w >> 26) & 1 and (w >> 23) & 1 and olcek == 0:
            olcek = 4                            # 128 bit (q)
        return olcek
    return None


def sayfa_ici12_yaz(w: int, hedef: int) -> int:
    olcek = sayfa_ici12_olcek(w)
    if olcek is None:
        raise _Hata("sayfa içi başvuru tanınmayan komutta")
    ofset = hedef & 0xFFF
    if ofset % (1 << olcek):
        raise _Hata("sayfa içi hedef hizasız")
    return (w & ~(0xFFF << 10) & 0xFFFFFFFF) | ((ofset >> olcek) << 10)


def dal26_hedef(w: int, pc: int) -> int:
    imm = w & 0x03FFFFFF
    imm -= (imm & 0x02000000) << 1
    return pc + 4 * imm


def sayfa21_hedef(w: int, pc: int) -> int:
    imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
    imm -= (imm & 0x100000) << 1
    return ((pc >> 12) << 12) + (imm << 12)


# ---------------------------------------------------------------- yerleştirme
def _simge_no(nesne: kk.Nesne, ad: str) -> int | None:
    for i, s in enumerate(nesne.simgeler):
        if s.ad == ad and s.bolum >= 0 and not s.genel:
            return i
    return None


def _icerik_coz(nesne: kk.Nesne, h: kk.Hedef, cozucu: HedefCozucu, islev: str, taban: int) -> bytes:
    """Veri hedefinin içeriği; içindeki mutlak işaretçiler çözülmüş adresle yazılır."""
    if h.icerik is None or h.eksik:
        raise _Hata("hedef içeriği çıkarılamadı")
    govde = bytearray(h.icerik)
    for ofset, tur, ic in h.ic:
        if tur != kk.MUTLAK:
            raise _Hata("veri içinde desteklenmeyen başvuru")
        govde[ofset:ofset + 8] = hedef_adresi(nesne, ic, cozucu, islev, taban).to_bytes(8, "little")
    return bytes(govde)


def hedef_adresi(nesne: kk.Nesne, h: kk.Hedef, cozucu: HedefCozucu, islev: str, taban: int) -> int:
    """Başvuru hedefinin yapay adresi (``_Hata``: eşlenemedi)."""
    if h.sinif == kk.BILINMIYOR:
        raise _Hata("hedef eşlenemedi")
    if h.sinif == kk.ADLI_GENEL or (h.sinif == kk.YEREL and h.bolum == "metin"):
        if h.ad == islev:
            return taban + h.ek
        adres = cozucu.dis_adres(h.ad)
        if adres is None:
            raise _Hata("dış simge alanı doldu")
        return adres + h.ek
    if h.sinif == kk.YEREL:
        no = _simge_no(nesne, h.ad)
        if no is None:
            raise _Hata("yerel simge bulunamadı")
        bolum = nesne.bolumler[nesne.simgeler[no].bolum]
        if bolum.yazilabilir:
            adres = cozucu.yerel_veri_adresi(h.ad)
            if adres is None:
                raise _Hata("yerel veri alanı doldu")
            return adres + h.ek
        butun = nesne.hedef_kur(no, 0)
        icerik = _icerik_coz(nesne, butun, cozucu, islev, taban)
        adres = cozucu.sabit_adres(("yerel", h.ad, butun.bolum), icerik)
        if adres is None:
            raise _Hata("sabit alanı doldu")
        return adres + h.ek
    # OZEL: derleyicinin özel etiketi (dizgi, sabit havuzu): içerik anahtarlı
    icerik = _icerik_coz(nesne, h, cozucu, islev, taban)
    adres = cozucu.sabit_adres(("özel", h.bolum), icerik)
    if adres is None:
        raise _Hata("sabit alanı doldu")
    return adres


def yerlestir(nesne: kk.Nesne, islev: str, taban: int, cozucu: HedefCozucu) -> Yerlesim:
    """``islev``'i ``taban`` adresine yerleştirir; başvuruları ``cozucu`` ile çözer."""
    sinir = nesne.islev_sinirlari().get(islev)
    if sinir is None:
        return Yerlesim(islev, taban, hukumsuz="işlev simgesi yok")
    g = nesne.goruntu(islev, *sinir, None, 0)
    if not g.baytlar or len(g.baytlar) % 4:
        return Yerlesim(islev, taban, hukumsuz="işlev boş ya da hizasız")
    if any(r.tur == kk.DAL26 and kk.parca_adi_mi(islev, r.hedef.ad) and r.hedef.ad != islev
           for r in g.basvurular):
        return Yerlesim(islev, taban, hukumsuz="işlevden ayrılmış parça")
    if kk.disari_dal(g):
        return Yerlesim(islev, taban, hukumsuz="işlev dışına başvurusuz dal")
    b = bytearray(g.baytlar)
    try:
        for r in g.basvurular:
            if r.ofset < 0 or r.ofset + 4 > len(b) or r.ofset % 4:
                raise _Hata("başvuru işlev sınırı dışında")
            pc = taban + r.ofset
            w = int.from_bytes(b[r.ofset:r.ofset + 4], "little")
            if r.tur in (kk.GOT_SAYFA21, kk.GOT_SAYFA_ICI12):
                hedef = hedef_adresi(nesne, r.hedef, cozucu, islev, taban)
                yuva = cozucu.got_yuvasi(hedef)
                if yuva is None:
                    raise _Hata("GOT alanı doldu")
                if r.tur == kk.GOT_SAYFA21:
                    w = sayfa21_yaz(w, pc, yuva)
                else:
                    if sayfa_ici12_olcek(w) != 3:
                        raise _Hata("GOT sayfa içi başvurusu 64 bit yükleme değil")
                    w = sayfa_ici12_yaz(w, yuva)
            elif r.tur == kk.DAL26:
                w = dal26_yaz(w, pc, hedef_adresi(nesne, r.hedef, cozucu, islev, taban))
            elif r.tur == kk.SAYFA21:
                w = sayfa21_yaz(w, pc, hedef_adresi(nesne, r.hedef, cozucu, islev, taban))
            elif r.tur == kk.SAYFA_ICI12:
                w = sayfa_ici12_yaz(w, hedef_adresi(nesne, r.hedef, cozucu, islev, taban))
            else:
                raise _Hata(f"desteklenmeyen başvuru türü: {r.tur}")
            b[r.ofset:r.ofset + 4] = w.to_bytes(4, "little")
    except _Hata as e:
        return Yerlesim(islev, taban, hukumsuz=str(e))
    return Yerlesim(islev, taban, bytes(b))


# ---------------------------------------------------------------- ürün yolu (GK-E2): aday ↔ özgün ikili
def aday_tabani(goruntu: G.Goruntu) -> int:
    """Adayın yükleme adresi: özgün görüntünün hemen ardı (dal ±128 MB ve sayfa ±4 GB menzilinde)."""
    return (goruntu.son + 0xFFFF) // 0x10000 * 0x10000 + 0x10000


class UrunCozucu:
    """Ürün yolu: adayın başvurularını özgün bağlı ikilinin adreslerine çözer (iki tarafta ortak).

    * Program işlevi / veri simgesi: adres taşıyan ad (``FUN_…``, ``DAT_…``; ``kk.addan_adres``) ya
      da çıktının ad haritası (``ad_adresi``; çakışan ad haritadan önceden düşer) → özgün adres.
    * İçe aktarılan ad: özgün ikilinin yuvasına; İ-3 gereği HAM simge eşitliğiyle (Mach-O'da önekli
      ad). İşlev → özgünün saplaması, GOT üstünden erişim → özgünün GOT yuvası (içeriği adın ortak
      yapay adresi), veri → yapay adres. Eşlenemeyen ad → ``hükümsüz: içe aktarılan ad eşlenemedi``.
    * Adayın kendi değişmez verisi: özgün görüntüde aynı içerikle TEK yerde varsa o adres; yoksa
      ya da birden çok yerdeyse ayrılan bölgeye konur ve bölge ``kopyalar``a yazılır (öykünücü o
      işaretçi bir gözlenebilire ulaşırsa çifti ``hükümsüz`` yapar).
    """

    def __init__(self, goruntu: G.Goruntu, ad_adresi: dict[str, int] | None = None, simge_oneki: str = ""):
        self.goruntu = goruntu
        self.ad_haritasi = dict(ad_adresi or {})
        self.onek = simge_oneki
        adlar = sorted(goruntu.ice_adlar)
        self._yapay: dict[str, int] = {}
        for i, ad in enumerate(adlar):
            adres = DIS_TABANI + i * DIS_ADIMI
            if adres >= DIS_SINIRI:
                break
            self._yapay[ad] = adres
        self._yapay_ad = {a: ad for ad, a in self._yapay.items()}
        goruntu.baglan(self._yapay)
        self._yerel: dict[str, int] = {}
        self._sabit: dict[tuple, int] = {}
        self._sabit_icerik: list[tuple[int, bytes]] = []
        self._got: dict[int, int] = {}
        self._sabit_ucu = SABIT_TABANI
        self.kopyalar: list[tuple[int, int]] = []
        self.cagrilan_girisleri: set[int] = set()
        self.cozum: dict[str, int] = {}             # sayım: hangi yol kaç başvuruyu çözdü

    def _say(self, yol: str) -> None:
        self.cozum[yol] = self.cozum.get(yol, 0) + 1

    def _ciplak(self, ad: str) -> str:
        return ad[len(self.onek):] if self.onek and ad.startswith(self.onek) else ad

    def dis_adres(self, ad: str) -> int | None:
        c = self._ciplak(ad)
        adres = kk.addan_adres(c)
        yol = "adres taşıyan ad"
        if adres is None:
            adres = self.ad_haritasi.get(c)
            yol = "ad haritası"
        if adres is not None:
            sinif = self.goruntu.sinif(adres)
            if sinif is None:
                raise _Hata("program adresi özgün görüntüde yok")
            if sinif == G.KOD:
                self.cagrilan_girisleri.add(adres)
            self._say(yol)
            return adres
        if ad in self._yapay:                    # İ-3: ham simge eşitliği
            s = self.goruntu.saplama_adres.get(ad)
            self._say("içe aktarılan ad")
            if s is not None:
                self.cagrilan_girisleri.add(s)
                return s
            return self._yapay[ad]
        veri = self.veri_adi_esle(ad)
        if veri is not None:                     # GK-E5 (b): ELF'te `_X` → içe aktarılan veri `X`
            self._say(VERI_ADI_YOLU)
            return self._yapay[veri]
        raise _Hata("içe aktarılan ad eşlenemedi")

    def veri_adi_esle(self, ad: str) -> str | None:
        """GK-E5 (b) — ürünün ELF'te `_` önekiyle yazdığı içe aktarılan VERİ adının özgündeki karşılığı.

        `_X` → `X` yalnız şu koşulların hepsi tutuyorsa (ön kayıt §2); biri tutmazsa ``None`` (çift
        ``hükümsüz`` kalır): özgün ELF; `X` özgünde tanımsız ``STT_OBJECT`` simge ve yeniden yerleştirmeyle
        bağlı (yapay adresi var); özgünde `_X` adında hiçbir simge yok; `X`'in işlev saplaması yok. Tek
        alt çizgi soyulur; işlev adlarına dokunulmaz. Geçici: ürün adı C adıyla yazınca (PLAN E-2) hiç
        ateşlemez; o zaman bu dal, anahtar ve ``Goruntu.ice_veri_adlari`` / ``simge_adlari`` silinir."""
        if not VERI_ADI_ESLEME or self.onek or not ad.startswith("_"):
            return None
        g = self.goruntu
        if getattr(getattr(g, "nesne", None), "bicim", None) != "elf":
            return None
        x = ad[1:]
        if x not in getattr(g, "ice_veri_adlari", ()) or x not in self._yapay:
            return None
        if ad in getattr(g, "simge_adlari", ()) or x in g.saplama_adres:
            return None
        return x

    def yerel_veri_adresi(self, ad: str) -> int | None:
        if ad not in self._yerel:
            adres = YEREL_VERI_TABANI + len(self._yerel) * DIS_ADIMI
            if adres >= YEREL_VERI_SINIRI:
                return None
            self._yerel[ad] = adres
        return self._yerel[ad]

    def sabit_adres(self, anahtar: tuple, icerik: bytes) -> int | None:
        tam = (anahtar, icerik)
        if tam in self._sabit:
            return self._sabit[tam]
        bolum = anahtar[-1] if anahtar else ""
        hiza = int(bolum[5:]) if isinstance(bolum, str) and bolum.startswith("sabit") and bolum[5:].isdigit() else 1
        yerler = self.goruntu.bul(icerik, hiza)
        if len(yerler) == 1:
            self._sabit[tam] = yerler[0]
            self._say("değişmez veri: özgünde tek yer")
            return yerler[0]
        adres = self._sabit_ucu
        son = adres + max(len(icerik), 1)
        if son > SABIT_SINIRI:
            return None
        self._sabit[tam] = adres
        self._sabit_icerik.append((adres, icerik))
        self.kopyalar.append((adres, son))
        self._sabit_ucu = (son + HIZA - 1) // HIZA * HIZA + HIZA
        self._say("değişmez veri: kopya (" + ("özgünde yok" if not yerler else "özgünde birden çok") + ")")
        return adres

    def got_yuvasi(self, hedef_adresi: int) -> int | None:
        ad = self.goruntu.saplama.get(hedef_adresi) or self._yapay_ad.get(hedef_adresi)
        if ad is not None and ad in self.goruntu.got:
            return self.goruntu.got[ad]          # özgünün kendi GOT yuvası
        if hedef_adresi not in self._got:
            adres = GOT_TABANI + 8 * len(self._got)
            if adres + 8 > GOT_SINIRI:
                return None
            self._got[hedef_adresi] = adres
        return self._got[hedef_adresi]

    def ad_adresi(self, ad: str) -> int | None:
        """İçe aktarılan adın yapay adresi (yenilenmeyen dış adlar için)."""
        return self._yapay.get(ad)

    def ad_bul(self, adres: int) -> str | None:
        ad = self.goruntu.saplama.get(adres)
        if ad is not None:
            return ad
        if DIS_TABANI <= adres < DIS_SINIRI:
            taban = DIS_TABANI + (adres - DIS_TABANI) // DIS_ADIMI * DIS_ADIMI
            ad = self._yapay_ad.get(taban)
            if ad is not None:
                return ad if adres == taban else f"{ad}+{adres - taban:#x}"
        return None

    def sabit_bolgeler(self) -> list[tuple[int, bytes]]:
        got = [(yuva, hedef.to_bytes(8, "little")) for hedef, yuva in self._got.items()]
        return list(self._sabit_icerik) + got

    def kopya_mi(self, deger: int) -> bool:
        return any(a <= deger < b for a, b in self.kopyalar)


def ozgun_yerlesim(cozucu: UrunCozucu, adres: int, boyut: int, ad: str = "") -> Yerlesim:
    """Özgün taraf: bağlı ikilideki [adres, adres + boyut) (Ghidra'nın adres + boyutu)."""
    ad = ad or f"{adres:x}"
    if boyut <= 0 or boyut % 4:
        return Yerlesim(ad, adres, hukumsuz="özgün işlev boş ya da hizasız")
    if cozucu.goruntu.sinif(adres) != G.KOD:
        return Yerlesim(ad, adres, hukumsuz="özgün adres metin bölümünde değil")
    b = cozucu.goruntu.baytlar(adres, boyut)
    if b is None:
        return Yerlesim(ad, adres, hukumsuz="özgün baytlar okunamadı")
    return Yerlesim(ad, adres, b, ozgun=True, kuyruk_hedefleri=frozenset(cozucu.cagrilan_girisleri))
