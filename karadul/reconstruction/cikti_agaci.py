"""Çıktı ağacı (ÇA-A): yol türetme, çakışma çözümü, dizin dosyası şeması — saf çekirdek.

Kural: ``docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md`` §3–§6 (kural sürümü 1;
KARARLAR A-39, A-44). Dosya adı kurtarılan addan, dizin adın geldiği üst verinin kendi yapısından
(Go paket yolu, ObjC sınıfı, Swift modülü) gelir; adı uygun olmayan fonksiyon bugünkü yolunda
kalır. Uydurma hiyerarşi yok: adsız fonksiyon çağıranına bakılarak pakete konmaz, C'de yeni dizin
açılmaz, RTTI dizine girmez (§3.4).

Modül saftır: dosya okumaz, dosya yazmaz, saat ve ``hash()`` kullanmaz; karma olarak yalnız sha1.
Sıralama her yerde açık anahtarla (adres ya da yol); çıktı girdi sırasından ve karma tohumundan
bağımsızdır. Ürüne bağlama: ÇA-B'den beri proje kurucusu (``c_project_builder.py``) ``kume``
düzeninde ``function_index.json``'ı bu modülle yazar (köken kaydını ``koken_kayitlari_kur``
birleştirir; dosyaları kurucu okur); ``ad`` düzeni ÇA-C'nin.

Girdi:
- ``kume_yollari``: adres → fonksiyonun bugünkü (``kume`` düzenindeki) yolu, proje köküne göre
  (``src/subsystem_misc/FUN_1000.c``); birleşik dosyadaki fonksiyonların yolu aynıdır;
- ``kayitlar``: adres → ``AdKaydi`` (koddaki ad, etiket, güven, kanal, özgün ad);
- ``ana_modul``: Go ``buildinfo``'daki ana modül (yoksa ``None``).

Çıktı: adres → ``YolKarari`` (yol, yol kaynağı, dönüşüm listesi) + sayım; ``dizin_kur`` bunlardan
``function_index.json`` şemasını (§6) kurar, ``dizin_metni`` onun bayt kararlı metnini verir.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, fields, replace
from typing import Any, Iterable, Mapping

from karadul.analyzers.ustveri.go_pclntab import SINIF_DERLEYICI, paket_adi, paket_sinifi
from karadul.core.naming_labels import (
    AD_ESIGI,
    EXACT_NAME_PATTERN,
    LABEL_CERTAIN,
    LABEL_METADATA,
    LABEL_VERIFIED,
    METADATA_CHANNEL_FIELD,
    ORIGINAL_NAME_FIELD,
    SOURCE_C_NAMER,
    SOURCE_GO_PCLNTAB,
    SOURCE_METADATA,
    SOURCE_OBJC_METHOD,
    SOURCE_SWIFT_TYPE,
    provenance_channel,
    provenance_confidence,
    provenance_label,
)
from karadul.core.tembel_secim import GO_SINIF_ESLEME, SECIM_BILINMIYOR
from karadul.pipeline.steps._feedback_naming_candidates import c_identifier

# --- Kuralın sabitleri (§3–§6). Başka dosya bu değerleri yazmaz, buradan içe aktarır. ----------
KURAL_SURUMU = 1
SEMA = "karadul-function-index/1"
DUZEN_KUME = "kume"           # bugünkü ağaç (öntanım; K-12)
DUZEN_AD = "ad"               # yeni ağaç: dosya adı addan, dizin üst verinin yapısından
DUZENLER = (DUZEN_KUME, DUZEN_AD)

UYGUN_ETIKETLER = (LABEL_CERTAIN, LABEL_VERIFIED, LABEL_METADATA)   # §4 (K-3)
GOVDE_SINIRI = 120            # §5.3: dosya gövdesi (uzantısız) en çok bu kadar karakter
YOL_SINIRI = 200              # §5.3: ``src/`` ile başlayan göreli yol en çok bu kadar karakter
OZET_BOYU = 8                 # §5.3: kısaltılan gövdenin sonuna eklenen sha1 öneki
DIZIN_OZET_BOYU = 4           # §5.2: harfle çakışan dizin parçasına eklenen sha1 öneki
KATEGORI_ONEKI = "cat-"       # §3.2: ObjC kategorisinin alt dizini
KAYNAK_KOKU = "src"
UZANTI = ".c"
DIL_GO, DIL_OBJC, DIL_SWIFT = "go", "objc", "swift"
# §3.1: Go sınıf dizinleri OL10A'nın seçim sınıflarıyla aynı sözcükler (tek sözlük, iki kullanım).
GO_SINIF_DIZINI: Mapping[str, str] = {
    sinif: secim.lower() for sinif, secim in sorted(GO_SINIF_ESLEME.items())}
GO_BILINMIYOR_DIZINI = SECIM_BILINMIYOR.lower()   # paketsiz / sınıfı çıkmayan
GO_DERLEYICI_AYIRACI = ":"    # ``type:.eq.…`` → ad alanı ``type:`` (§3.1)

# Kurucunun kendi adları (``c_project_builder.py``: ``_ENTRY_FILE_STEM``, ``_MERGED_FILE_STEM``,
# ``_RESERVED_FILE_STEM_RE``, ``_THUNK_DIR``, ``_UNSAFE_FILENAME_RE``). Kurucu ileride bu modülü
# içe aktaracağı için (ÇA-C) buradan kurucuya bağımlılık kurulmaz (döngüsel içe aktarma); eşitlik
# ``tests/test_ca_a_yol.py``'de kilitli. Tek tanıma indirmek ÇA-C'nin kalemi.
GIRIS_GOVDESI = "main"
BIRLESIK_GOVDESI = "thunks_and_stubs"
TASLAK_DIZIN_ADI = "import_thunks"
GIRIS_YOLU = f"{KAYNAK_KOKU}/{GIRIS_GOVDESI}{UZANTI}"
TASLAK_DIZINI = f"{KAYNAK_KOKU}/{TASLAK_DIZIN_ADI}"
KURUCU_GOVDE_RE = re.compile(r"^(?:%s|%s(?:_part\d+)?)$" % (GIRIS_GOVDESI, BIRLESIK_GOVDESI))
BIRLESIK_RE = re.compile(r"^(?:%s|%s)(?:_part\d+)?$" % (BIRLESIK_GOVDESI, TASLAK_DIZIN_ADI))
TASINABILIR_DISI_RE = re.compile(r"[^A-Za-z0-9_.\-]")   # §5.1: POSIX taşınabilir ad kümesi dışı
YER_TUTUCU_RE = re.compile(r"^(?:thunk_)?(?:FUN|SUB|LAB|DAT)_[0-9a-fA-F]+$")
NOKTA_DIZISI_RE = re.compile(r"\.{2,}")
WINDOWS_AYRILMIS_RE = re.compile(r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$", re.IGNORECASE)
TANIMLAYICI_RE = re.compile(rf"^{EXACT_NAME_PATTERN}$")
OBJC_RE = re.compile(r"^([+-])\[(\S+?)(?:\(([^)]*)\))?\s+(.+)\]$")
SWIFT_ERISIM_RE = re.compile(r"^type metadata accessor for (.+)$")
SWIFT_MODUL_SONU_RE = re.compile(r"[.<(\s]")

# Yol kaynağı (§6 ``yol_kaynagi``).
KAYNAK_GIRIS = "giris"
KAYNAK_TASLAK = "taslak"
KAYNAK_GO = "go_paket"
KAYNAK_OBJC = "objc_sinif"
KAYNAK_SWIFT = "swift_modul"
KAYNAK_KUME_AD = "kume_ad"    # C: ad dosya adında, dizin küme
KAYNAK_KUME = "kume"          # yerinde
YERINDE_KAYNAKLAR = (KAYNAK_GIRIS, KAYNAK_TASLAK, KAYNAK_KUME)

# Dönüşümler (§5.4; tersinirlik dizin dosyasından).
DONUSUM_DIZIN_KARAKTERI = "dizin_karakteri"
DONUSUM_AYRILMIS_AD = "ayrilmis_ad"          # Windows'un ayrılmış adları (§5.1)
DONUSUM_KISALTMA = "kisaltma"                # gövde sınırı (§5.3)
DONUSUM_CAKISMA_EKI = "cakisma_eki"          # §5.2 (K-8)
DONUSUM_KURUCU_ADI = "kurucu_adi"            # kurucunun kendi adı (§5.1): adres eki
DONUSUM_DIZIN_HARF_EKI = "dizin_harf_eki"    # harfle çakışan dizin parçası (§5.2)
DONUSUM_YOL_SINIRI = "yol_siniri"            # toplam yol sınırı (§5.3)

NEDEN_AGACTA_YOK = "agacta_adres_basligi_yok"


@dataclass(frozen=True)
class AdKaydi:
    """Bir fonksiyonun ad kararı (çekirdeğin girdisi; köken kaydının ya da ad haritasının özü).

    - ``ad``: koda yazılan ad (ad haritasında ``new_name``, birleştiricide ``applied_name``);
    - ``etiket``: ``kesin`` / ``doğrulandı`` / ``doğrulanmadı`` / ``üst veriden`` (``label``);
    - ``guven``: kaydın ölçülmüş güveni (``confidence``); yoksa ``None``;
    - ``kaynak``: adı yazan kanal (``go_pclntab`` / ``objc_method`` / ``swift_type_accessor`` /
      ``c_namer`` …; ad haritasında ``source``, birleştiricide ``ust_veri_kanali``);
    - ``kanal``: ``provenance_channel`` biçimi (``ust_veri:go_pclntab``, ``ks1:func_kalibi``);
      yalnız dizin dosyasına yazılır, yolu etkilemez;
    - ``ozgun_ad``: derleyicinin yazdığı ad (üst veri kanallarında; dizinin kaynağı).
    """

    ad: str | None
    etiket: str | None
    guven: float | None
    kaynak: str | None = None
    kanal: str | None = None
    ozgun_ad: str | None = None


@dataclass(frozen=True)
class YolKarari:
    """Bir fonksiyonun yol kararı."""

    adres: int
    kume_yolu: str
    yol: str
    yol_kaynagi: str
    birlesik: bool = False
    ad: str | None = None                # koddaki ad (kısaltma özetinin girdisi)
    dizin: tuple[str, ...] = ()          # addan türemiş yolun dizin parçaları (``src`` dahil)
    govde: str = ""                      # addan türemiş yolun gövdesi (ek ve uzantı hariç)
    ham_govde: str = ""                  # önek düşülmüş, kısaltılmamış gövde (yol sınırı için)
    donusum: tuple[str, ...] = ()
    paket: str | None = None             # Go: ``paket_adi`` (özgün addan)
    okuyucu_sinifi: str | None = None    # Go: ``paket_sinifi``
    sinif_dizini: str | None = None      # Go: ``kendi`` / ``bagimlilik`` / ``standart`` / ``bilinmiyor``
    objc: tuple[str, str, str | None] | None = None   # (yöntem türü, sınıf, kategori)

    @property
    def turemis(self) -> bool:
        """Yol addan mı türedi (yerinde kalmadı mı)."""
        return self.yol_kaynagi not in YERINDE_KAYNAKLAR


# --- Ad uygunluğu (§4) ----------------------------------------------------------------------------

def uygun(kayit: AdKaydi | None) -> bool:
    """Ad dosya adına / dizine girebilir mi (K-3).

    Etiket ``kesin`` / ``doğrulandı`` / ``üst veriden`` VE güven ≥ ``AD_ESIGI`` (A-13 / A-25).
    Koddaki ad C tanımlayıcısı değilse girmez (gövde böylece hep taşınabilir kümede kalır).
    """
    if kayit is None or kayit.etiket not in UYGUN_ETIKETLER:
        return False
    guven = kayit.guven
    if isinstance(guven, bool) or not isinstance(guven, (int, float)) or not guven >= AD_ESIGI:
        return False
    return isinstance(kayit.ad, str) and bool(TANIMLAYICI_RE.match(kayit.ad))


# --- Parça ve gövde dönüşümleri (§5.1, §5.3) ------------------------------------------------------

def _ekle(donusum: list[str], ad: str) -> None:
    if ad not in donusum:
        donusum.append(ad)


def parca(metin: str, donusum: list[str]) -> str:
    """Dizin parçasını taşınabilir karakter kümesine indir (§5.1)."""
    s = metin.replace("%2e", ".").replace("%2E", ".")
    temiz = NOKTA_DIZISI_RE.sub(".", TASINABILIR_DISI_RE.sub("_", s)).strip(".")
    if not temiz:
        temiz = "_"
    if WINDOWS_AYRILMIS_RE.match(temiz):
        temiz += "_"
        _ekle(donusum, DONUSUM_AYRILMIS_AD)
    if temiz != metin:
        _ekle(donusum, DONUSUM_DIZIN_KARAKTERI)
    return temiz


def _ozet(metin: str, boy: int) -> str:
    return hashlib.sha1(metin.encode("utf-8", "surrogatepass")).hexdigest()[:boy]


def _kes(govde: str, tam_ad: str, sinir: int) -> str:
    """Gövdeyi ``sinir`` karaktere indir: baş + ``-`` + koddaki tam adın sha1 öneki (§5.3)."""
    return f"{govde[:sinir - OZET_BOYU - 1]}-{_ozet(tam_ad, OZET_BOYU)}"


def govde_kisalt(govde: str, tam_ad: str, donusum: list[str]) -> str:
    """Windows'un ayrılmış adı ``_`` alır; gövde sınırı aşılıyorsa kısaltılır (§5.1, §5.3)."""
    if WINDOWS_AYRILMIS_RE.match(govde):
        govde += "_"
        _ekle(donusum, DONUSUM_AYRILMIS_AD)
    if len(govde) <= GOVDE_SINIRI:
        return govde
    _ekle(donusum, DONUSUM_KISALTMA)
    return _kes(govde, tam_ad, GOVDE_SINIRI)


def onek_dus(ad: str, onek_kaynagi: str | None) -> str:
    """Koddaki addan dizine giden öneki düş (``net_http_Serve`` − ``net/http`` → ``Serve``)."""
    onek = c_identifier(onek_kaynagi) if onek_kaynagi else None
    if onek and ad.startswith(onek + "_") and len(ad) > len(onek) + 1:
        return ad[len(onek) + 1:]
    return ad


def grup(yol: str | None) -> str | None:
    """Dosyanın ``src/``'ye göre dizini (§6 ``grup``); ``src`` kökü ``.``."""
    if yol is None:
        return None
    dizin = yol.rpartition("/")[0]
    if dizin == KAYNAK_KOKU:
        return "."
    onek = KAYNAK_KOKU + "/"
    return dizin[len(onek):] if dizin.startswith(onek) else dizin


# --- Yol türetme (§3) -----------------------------------------------------------------------------

def yol_turet(adres: int, kume_yolu: str, kayit: AdKaydi | None, ana_modul: str | None, *,
              birlesik: bool = False, go_sinif_dizini: bool = True) -> YolKarari:
    """Fonksiyonun çakışma çözümünden önceki yolu (§3.0 adım 1–4).

    ``go_sinif_dizini``: Go'da ``kendi`` / ``bagimlilik`` / ``standart`` düzeyi (K-2); ``False``
    belgenin "sınıf dizinsiz" kolu.
    """
    temel = YolKarari(adres=adres, kume_yolu=kume_yolu, yol=kume_yolu, yol_kaynagi=KAYNAK_KUME,
                      birlesik=birlesik)
    if kume_yolu == GIRIS_YOLU:
        return replace(temel, yol_kaynagi=KAYNAK_GIRIS)
    if kume_yolu.startswith(TASLAK_DIZINI + "/"):
        return replace(temel, yol_kaynagi=KAYNAK_TASLAK)
    if kayit is None or not uygun(kayit):
        return temel
    ad = str(kayit.ad)
    ozgun = kayit.ozgun_ad if isinstance(kayit.ozgun_ad, str) and kayit.ozgun_ad else None
    donusum: list[str] = []
    dizin: list[str] | None = None
    onek: str | None = None
    ek: dict[str, Any] = {}
    kaynak = KAYNAK_KUME_AD
    if kayit.kaynak == SOURCE_GO_PCLNTAB and ozgun:
        paket = paket_adi(ozgun)
        okuyucu = paket_sinifi(paket, ana_modul)
        dizin_paketi = paket
        if okuyucu == SINIF_DERLEYICI:
            # ``type:.eq.net/http.T``: ``paket_adi`` ``type:.eq.net/http`` verir; derleyicinin
            # ürettiği adlar tek ad alanında toplanır, tipin paketine yerleştirilmez (§3.1).
            dizin_paketi = paket.split(GO_DERLEYICI_AYIRACI, 1)[0] + GO_DERLEYICI_AYIRACI
        sinif_dizini = GO_SINIF_DIZINI.get(okuyucu, GO_BILINMIYOR_DIZINI)
        dizin = [KAYNAK_KOKU, DIL_GO] + ([sinif_dizini] if go_sinif_dizini else [])
        if dizin_paketi:
            dizin += [parca(p, donusum) for p in dizin_paketi.split("/")]
        onek, kaynak = dizin_paketi, KAYNAK_GO
        ek = {"paket": paket, "okuyucu_sinifi": okuyucu, "sinif_dizini": sinif_dizini}
    elif kayit.kaynak == SOURCE_OBJC_METHOD and ozgun:
        m = OBJC_RE.match(ozgun)
        if m:
            tur, sinif, kategori, _secici = m.groups()
            dizin = [KAYNAK_KOKU, DIL_OBJC, parca(sinif, donusum)]
            if kategori:
                dizin.append(KATEGORI_ONEKI + parca(kategori, donusum))
            onek, kaynak = sinif, KAYNAK_OBJC
            ek = {"objc": (tur, sinif, kategori or None)}
    elif kayit.kaynak == SOURCE_SWIFT_TYPE and ozgun:
        m = SWIFT_ERISIM_RE.match(ozgun)
        if m:
            modul = SWIFT_MODUL_SONU_RE.split(m.group(1), maxsplit=1)[0]
            dizin = [KAYNAK_KOKU, DIL_SWIFT, parca(modul, donusum)]
            kaynak = KAYNAK_SWIFT
    if dizin is None:
        # Dilin hiyerarşisi yok (C) ya da özgün ad çözülemedi: bugünkü küme dizini, ad dosya adında.
        dizin = kume_yolu.split("/")[:-1]
        kaynak = KAYNAK_KUME_AD
    ham = onek_dus(ad, onek)
    govde = govde_kisalt(ham, ad, donusum)
    if WINDOWS_AYRILMIS_RE.match(ham):
        ham += "_"
    return replace(temel, yol="/".join([*dizin, govde + UZANTI]), yol_kaynagi=kaynak, ad=ad,
                   dizin=tuple(dizin), govde=govde, ham_govde=ham, donusum=tuple(donusum), **ek)


# --- Çakışma çözümü (§5.2, §5.3) ------------------------------------------------------------------

def _dizin_harf_coz(sabit: set[tuple[str, ...]], turemis: set[tuple[str, ...]]
                    ) -> tuple[dict[tuple[str, ...], tuple[str, ...]], int]:
    """Harf duyarsız çakışan dizin parçalarına ``-<sha1[:4]>`` eki (§5.2).

    ``sabit``: bugünkü ağaçta da olan dizinler (yerinde kalan dosyaların dizini); bunların ve
    öneklerinin adı değişmez, adsız fonksiyonun yolu iki düzende aynı kalır (§3.0). Aynı üst
    dizindeki harfle çakışan kardeşlerden sabit olan eksiz kalır; sabit üye yoksa yazımca ilk gelen
    eksiz kalır; öbürleri ``-<dizin yolunun (src/'den, özgün yazımla) sha1'inin ilk 4 hanesi>`` alır.
    Döner: özgün önek → yeni önek ve çözülemeyen grup sayısı (iki sabit üye harfle çakışıyorsa).
    """
    onekler: set[tuple[str, ...]] = set()
    sabit_onek: set[tuple[str, ...]] = set()
    for d in sabit:
        for i in range(1, len(d) + 1):
            sabit_onek.add(d[:i])
    for d in turemis:
        for i in range(1, len(d) + 1):
            onekler.add(d[:i])
    onekler |= sabit_onek
    yeni: dict[tuple[str, ...], tuple[str, ...]] = {(): ()}
    cozulemeyen = 0
    for derinlik in sorted({len(o) for o in onekler}):
        kardesler: dict[tuple[tuple[str, ...], str], list[tuple[str, ...]]] = defaultdict(list)
        for o in sorted(o for o in onekler if len(o) == derinlik):
            kardesler[(yeni[o[:-1]], o[-1].casefold())].append(o)
        for (ust, _), uyeler in sorted(kardesler.items()):
            sabitler = [o for o in uyeler if o in sabit_onek]
            serbest = [o for o in uyeler if o not in sabit_onek]
            eksiz = sabitler if sabitler else serbest[:1]
            if len(sabitler) > 1:
                cozulemeyen += 1
            for o in uyeler:
                if o in eksiz:
                    yeni[o] = ust + (o[-1],)
                else:
                    yeni[o] = ust + (f"{o[-1]}-{_ozet('/'.join(o), DIZIN_OZET_BOYU)}",)
    return yeni, cozulemeyen


@dataclass(frozen=True)
class CakismaSayimi:
    """Çakışma çözümünün sayımı."""

    grup: int = 0                         # aynı yola inen addan türemiş dosya grubu (§5.2)
    uye: int = 0                          # o grupların üyesi (hepsi ek alır; K-8)
    yalniz_harf_farki_olan_grup: int = 0
    eski_yolla_cakisan_grup: int = 0      # yerinde kalan dosyanın yoluna inen
    kurucu_adi: int = 0                   # kurucunun kendi adına inen gövde (§5.1)
    dizin_harf_eki: int = 0               # harfle çakıştığı için ek alan dizin parçası (§5.2)
    cozulemeyen_dizin_grubu: int = 0
    yol_siniri: int = 0                   # toplam yol sınırı yüzünden kısaltılan (§5.3)
    yol_siniri_asilan: int = 0            # dizin yolu tek başına sınırı aşıyor: kısaltılamadı
    cozumden_sonra_cakisan_yol: int = 0   # değişmez: 0

    def sozluk(self) -> dict[str, int]:
        return {f.name: getattr(self, f.name) for f in fields(self)}


def cakisma_coz(kararlar: Iterable[YolKarari]) -> tuple[dict[int, YolKarari], CakismaSayimi]:
    """Çakışmaları çöz (§5.2, §5.3); adrese göre yeni kararlar ve sayım döner (girdi değişmez).

    Sıra: (1) harfle çakışan dizin parçaları; (2) aynı yola (harf duyarsız) inen addan türemiş
    dosyaların hepsi ``_<adres>`` eki alır (K-8), yerinde kalan dosyanın yoluna inen yalnız kendisi;
    kurucunun kendi adına (``main``, ``thunks_and_stubs[_partN]``) inen gövde de ek alır; (3) yol
    ``YOL_SINIRI``'nı aşarsa gövde ekten önce kesilir (ek korunur, tekillik bozulmaz).
    """
    liste = sorted(kararlar, key=lambda k: k.adres)
    sabit = {tuple(k.yol.split("/")[:-1]) for k in liste if not k.turemis}
    harita, cozulemeyen = _dizin_harf_coz(sabit, {k.dizin for k in liste if k.turemis})
    dizin_harf = sum(1 for o, y in harita.items() if o and o[-1] != y[-1])

    ara: dict[int, YolKarari] = {}
    for k in liste:
        if k.turemis and harita[k.dizin] != k.dizin:
            donusum = list(k.donusum)
            _ekle(donusum, DONUSUM_DIZIN_HARF_EKI)
            k = replace(k, dizin=harita[k.dizin], donusum=tuple(donusum),
                        yol="/".join([*harita[k.dizin], k.govde + UZANTI]))
        ara[k.adres] = k

    eski_yollar = {k.yol.casefold() for k in ara.values() if not k.turemis}
    gruplar: dict[str, list[YolKarari]] = defaultdict(list)
    for k in ara.values():
        if k.turemis:
            gruplar[k.yol.casefold()].append(k)
    ek_nedeni: dict[int, list[str]] = defaultdict(list)
    grup_n = uye_n = yalniz_harf = eskiyle = 0
    for anahtar, uyeler in sorted(gruplar.items()):
        eski_ile = anahtar in eski_yollar
        if len(uyeler) < 2 and not eski_ile:
            continue
        grup_n += 1
        uye_n += len(uyeler)
        eskiyle += int(eski_ile)
        if len({u.yol for u in uyeler}) > 1:
            yalniz_harf += 1
        for u in uyeler:
            ek_nedeni[u.adres].append(DONUSUM_CAKISMA_EKI)
    kurucu = 0
    for adres in sorted(ara):
        k = ara[adres]
        if k.turemis and KURUCU_GOVDE_RE.match(k.govde.casefold()):
            ek_nedeni[adres].append(DONUSUM_KURUCU_ADI)
            kurucu += 1

    sinir = sinir_asilan = 0
    sonuc: dict[int, YolKarari] = {}
    for adres in sorted(ara):
        k = ara[adres]
        if not k.turemis:
            sonuc[adres] = k
            continue
        donusum = list(k.donusum)
        sonek = f"_{adres:x}" if ek_nedeni.get(adres) else ""
        for d in ek_nedeni.get(adres, ()):
            _ekle(donusum, d)
        dizin = "/".join(k.dizin)
        govde = k.govde
        fazla = len(dizin) + 1 + len(govde) + len(sonek) + len(UZANTI) - YOL_SINIRI
        if fazla > 0:
            butce = len(govde) - fazla
            if butce >= OZET_BOYU + 2:
                govde = _kes(k.ham_govde or govde, k.ad or govde, butce)
                _ekle(donusum, DONUSUM_YOL_SINIRI)
                sinir += 1
            else:
                sinir_asilan += 1
        sonuc[adres] = replace(k, govde=govde, donusum=tuple(donusum),
                               yol=f"{dizin}/{govde}{sonek}{UZANTI}")

    sayac: Counter[str] = Counter(k.yol.casefold() for k in sonuc.values() if k.turemis)
    cakisan = sum(1 for y, n in sayac.items() if n + int(y in eski_yollar) > 1)
    return sonuc, CakismaSayimi(
        grup=grup_n, uye=uye_n, yalniz_harf_farki_olan_grup=yalniz_harf,
        eski_yolla_cakisan_grup=eskiyle, kurucu_adi=kurucu, dizin_harf_eki=dizin_harf,
        cozulemeyen_dizin_grubu=cozulemeyen, yol_siniri=sinir, yol_siniri_asilan=sinir_asilan,
        cozumden_sonra_cakisan_yol=cakisan)


# --- Plan, sayım, dizin dosyası (§6) --------------------------------------------------------------

def dosya_govdesi(yol: str) -> str:
    """Yolun dosya adı, uzantısız (``src/a/FUN_1.c`` → ``FUN_1``)."""
    dosya = yol.rpartition("/")[2]
    return dosya[:-len(UZANTI)] if dosya.endswith(UZANTI) else dosya


def birlesik_adresler(kume_yollari: Mapping[int, str]) -> frozenset[int]:
    """Birden çok fonksiyon taşıyan ya da adı birleşik dosya adı olan dosyadaki fonksiyonlar."""
    sayi = Counter(kume_yollari.values())
    return frozenset(a for a, y in kume_yollari.items()
                     if sayi[y] > 1 or BIRLESIK_RE.match(dosya_govdesi(y)))


def yol_plani(kume_yollari: Mapping[int, str], kayitlar: Mapping[int, AdKaydi],
              ana_modul: str | None, *, go_sinif_dizini: bool = True
              ) -> tuple[dict[int, YolKarari], CakismaSayimi]:
    """Bütün fonksiyonların ``ad`` düzenindeki yolu (§3 + §5); adrese göre."""
    birlesik = birlesik_adresler(kume_yollari)
    kararlar = [yol_turet(a, kume_yollari[a], kayitlar.get(a), ana_modul,
                          birlesik=a in birlesik, go_sinif_dizini=go_sinif_dizini)
                for a in sorted(kume_yollari)]
    return cakisma_coz(kararlar)


def agac_sayimi(yollar: Mapping[str, int]) -> dict[str, Any]:
    """``yol → o dosyadaki fonksiyon sayısı`` sözlüğünden ağaç sayımı (sıra bağımsız)."""
    dizin_dosya: Counter[str] = Counter()
    adli = birlesik = 0
    for yol in sorted(yollar):
        n = yollar[yol]
        dizin_dosya[yol.rpartition("/")[0]] += 1
        govde = dosya_govdesi(yol)
        if n > 1 or BIRLESIK_RE.match(govde):
            birlesik += 1
        elif not YER_TUTUCU_RE.match(govde):
            adli += 1
    harf: dict[str, set[str]] = defaultdict(set)
    for dizin in dizin_dosya:
        harf[dizin.casefold()].add(dizin)
    kalabalik = sorted(dizin_dosya.items(), key=lambda x: (-x[1], x[0]))
    return {
        "dosya": len(yollar),
        "dizin": len(dizin_dosya),
        "en_kalabalik_10": [[d, n] for d, n in kalabalik[:10]],
        "adi_addan_gelen_dosya": adli,
        "birlesik_dosya": birlesik,
        "yer_tutucu_adli_dosya": len(yollar) - adli - birlesik,
        "en_uzun_yol": max((len(y) for y in yollar), default=0),
        "harf_duyarsiz_cakisan_dizin": sum(1 for v in harf.values() if len(v) > 1),
        "en_derin": max((y.count("/") for y in yollar), default=0),
    }


def _kayit_alanlari(kayit: AdKaydi | None) -> dict[str, Any]:
    if kayit is None or not isinstance(kayit.ad, str) or not kayit.ad:
        return {}
    alan: dict[str, Any] = {"ad": kayit.ad}
    if kayit.ozgun_ad is not None:
        alan["ozgun_ad"] = kayit.ozgun_ad
    alan["etiket"] = kayit.etiket
    alan["guven"] = kayit.guven
    alan["kanal"] = kayit.kanal
    return alan


def _dil_alanlari(k: YolKarari, go_ek: Mapping[str, Any] | None) -> dict[str, Any]:
    alan: dict[str, Any] = {}
    if k.yol_kaynagi == KAYNAK_GO:
        alan["sinif"] = k.okuyucu_sinifi
        alan["sinif_dizini"] = k.sinif_dizini
        alan["paket"] = k.paket
        if go_ek is not None:
            alan["kaynak_dosya"] = go_ek.get("kaynak_dosya")
            alan["satir"] = go_ek.get("satir")
    elif k.yol_kaynagi == KAYNAK_OBJC and k.objc is not None:
        tur, sinif, kategori = k.objc
        alan["sinif_adi"] = sinif
        alan["kategori"] = kategori
        alan["yontem_turu"] = tur
    return alan


def dizin_kur(kume_yollari: Mapping[int, str], kayitlar: Mapping[int, AdKaydi],
              ana_modul: str | None, *, program: str, duzen: str = DUZEN_AD,
              go_sinif_dizini: bool = True, birimler: Mapping[int, str] | None = None,
              go_ek: Mapping[int, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """``function_index.json`` (§6). Her düzende yazılır (K-7): ``kume`` düzeninde yollar bugünkü
    yollardır; ``ad`` düzeninde ``yol_plani``'nın yollarıdır.

    - ``birimler``: adres → ham dökümdeki dosya gövdesi (arayüzün düğüm kimliği); verilmezse
      ``birim`` alanı ``None`` (uydurulmaz).
    - ``go_ek``: adres → ``{"kaynak_dosya", "satir"}`` (Go okuyucusundan; yola girmez).
    - Adı uygun olup ağaçta adresi olmayan kayıt ``dosya: None`` ve nedeniyle listelenir.
    """
    if duzen not in DUZENLER:
        raise ValueError(f"bilinmeyen düzen: {duzen!r}")
    plan, cakisma = yol_plani(kume_yollari, kayitlar, ana_modul, go_sinif_dizini=go_sinif_dizini)
    birimler = birimler or {}
    go_ek = go_ek or {}
    kayitlar_listesi: list[tuple[int, dict[str, Any]]] = []
    yollar: Counter[str] = Counter()
    for adres in sorted(plan):
        k = plan[adres]
        if duzen == DUZEN_KUME:
            dosya, kaynak, donusum = k.kume_yolu, (
                k.yol_kaynagi if not k.turemis else KAYNAK_KUME), []
        else:
            dosya, kaynak, donusum = k.yol, k.yol_kaynagi, list(k.donusum)
        yollar[dosya] += 1
        kayit = {"adres": f"{adres:x}", "birim": birimler.get(adres), "dosya": dosya,
                 "grup": grup(dosya), "yol_kaynagi": kaynak, "kume": grup(k.kume_yolu),
                 "kume_yolu": k.kume_yolu}
        kayit.update(_kayit_alanlari(kayitlar.get(adres)))
        kayit["birlesik"] = k.birlesik
        kayit["donusum"] = donusum
        kayit.update(_dil_alanlari(k, go_ek.get(adres)))
        kayitlar_listesi.append((adres, kayit))
    dosyasiz = 0
    for adres in sorted(set(kayitlar) - set(plan)):
        if not uygun(kayitlar[adres]):
            continue
        dosyasiz += 1
        kayit = {"adres": f"{adres:x}", "birim": birimler.get(adres), "dosya": None,
                 "neden": NEDEN_AGACTA_YOK}
        kayit.update(_kayit_alanlari(kayitlar[adres]))
        kayitlar_listesi.append((adres, kayit))
    kayitlar_listesi.sort(key=lambda x: x[0])

    agac = agac_sayimi(yollar)
    turemis = [k for k in plan.values() if k.turemis] if duzen == DUZEN_AD else []
    donusum_sayimi: Counter[str] = Counter(d for k in turemis for d in k.donusum)
    sayim = {
        "fonksiyon": len(plan),
        "dosya": agac["dosya"],
        "dizin": agac["dizin"],
        "adi_addan_gelen_dosya": agac["adi_addan_gelen_dosya"],
        "birlesik_dosya": agac["birlesik_dosya"],
        "cakisma_eki": donusum_sayimi.get(DONUSUM_CAKISMA_EKI, 0),
        "kisaltma": donusum_sayimi.get(DONUSUM_KISALTMA, 0),
        "en_uzun_yol": agac["en_uzun_yol"],
        "en_kalabalik_dizin": agac["en_kalabalik_10"][0] if agac["en_kalabalik_10"] else None,
        "yolu_degisen": sum(1 for k in turemis if k.yol != k.kume_yolu),
        "dosyasiz_uygun_kayit": dosyasiz,
        "yol_kaynagi": dict(sorted(Counter(r["yol_kaynagi"] for _, r in kayitlar_listesi
                                           if r.get("dosya") is not None).items())),
        "donusum": dict(sorted(donusum_sayimi.items())),
        "cakisma": cakisma.sozluk() if duzen == DUZEN_AD else CakismaSayimi().sozluk(),
    }
    return {
        "sema": SEMA,
        "duzen": duzen,
        "kural_surumu": KURAL_SURUMU,
        "program": program,
        "go_sinif_dizini": go_sinif_dizini,
        "sayim": sayim,
        "fonksiyonlar": [r for _, r in kayitlar_listesi],
    }


def dizin_metni(dizin: Mapping[str, Any]) -> str:
    """Dizin dosyasının bayt kararlı metni (UTF-8; alan sırası ``dizin_kur``'unki)."""
    return json.dumps(dizin, ensure_ascii=False, indent=1) + "\n"


# --- Girdi uyarlayıcıları (saf; dosya okumaz) -----------------------------------------------------

def adres_coz(deger: Any) -> int | None:
    """``0x100…`` / ``100…`` / ``FUN_100…`` → tamsayı; çevrilemezse ``None``."""
    if not isinstance(deger, str):
        return None
    s = deger.strip().lower()
    if s.startswith("fun_"):
        s = s[4:]
    if s.startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def _sayi(deger: Any) -> float | None:
    if isinstance(deger, bool) or not isinstance(deger, (int, float)):
        return None
    return float(deger)


def _metin(deger: Any) -> str | None:
    return deger if isinstance(deger, str) and deger else None


def ad_haritasi_kaydi(kayit: Mapping[str, Any]) -> AdKaydi:
    """``out/naming_map.json`` ``mappings`` kaydı → ``AdKaydi`` (alanlar: ``new_name``, ``label``,
    ``confidence``, ``source``, ``channel``, ``ozgun_ad``)."""
    return AdKaydi(ad=_metin(kayit.get("new_name")), etiket=_metin(kayit.get("label")),
                   guven=_sayi(kayit.get("confidence")), kaynak=_metin(kayit.get("source")),
                   kanal=_metin(kayit.get("channel")), ozgun_ad=_metin(kayit.get("ozgun_ad")))


def ad_haritasi_kayitlari(mappings: Mapping[str, Any]) -> dict[int, AdKaydi]:
    """Ad haritası kayıtları adrese göre (``address`` alanı ya da ``FUN_<adres>`` anahtarı).

    Adresi çıkmayan kayıt alınmaz (adı Ghidra'nın verdiği ve adres alanı taşımayan kayıt).
    Aynı adrese iki kayıt düşerse anahtar sırasında sonuncusu (girdi sırasından bağımsız).
    """
    kayitlar: dict[int, AdKaydi] = {}
    for anahtar in sorted(mappings):
        kayit = mappings[anahtar]
        if not isinstance(kayit, Mapping):
            continue
        adres = adres_coz(kayit.get("address"))
        if adres is None and anahtar.startswith("FUN_"):
            adres = adres_coz(anahtar)
        if adres is not None:
            kayitlar[adres] = ad_haritasi_kaydi(kayit)
    return kayitlar


def c_namer_kaydi(yeni_ad: str, koken: Mapping[str, Any] | None) -> AdKaydi:
    """c_namer'ın genel ad haritası satırı (``global[anahtar] = yeni_ad``) + aynı dizindeki köken
    kaydının ``global[anahtar]`` kaydı → ``AdKaydi`` (ÇA-B'nin girdisi; ``output_formatter``'ın
    ad haritası kuralıyla aynı: köken kaydındaki ad haritadakiyle aynı değilse güven bilinmez)."""
    if not isinstance(koken, Mapping) or koken.get("new_name") != yeni_ad:
        koken = None
    return AdKaydi(ad=yeni_ad, etiket=provenance_label(koken), guven=provenance_confidence(koken),
                   kaynak=SOURCE_C_NAMER, kanal=provenance_channel(koken))


def karar_kaydi(anahtar: str, karar: Mapping[str, Any]) -> AdKaydi | None:
    """Birleştiricinin kararı (``name_merger.decisions[anahtar]``) → ``AdKaydi``; yalnız koda giden
    (``applied_name`` dolu ve anahtardan farklı) ``üst veriden`` kararı, değilse ``None``. Adres
    kararın ``adres`` alanındadır (``adres_coz``)."""
    if karar.get("label") != LABEL_METADATA:
        return None
    uygulanan = karar.get("applied_name")
    if not isinstance(uygulanan, str) or not uygulanan or uygulanan == anahtar:
        return None
    return AdKaydi(ad=uygulanan, etiket=LABEL_METADATA, guven=provenance_confidence(karar),
                   kaynak=_metin(karar.get(METADATA_CHANNEL_FIELD)) or SOURCE_METADATA,
                   kanal=provenance_channel(karar), ozgun_ad=_metin(karar.get(ORIGINAL_NAME_FIELD)))


# --- Köken kaydının birleştirilmesi (ÇA-B; saf: dosya okumaz) ----------------------------------
# Köken kaydının alan adları. ``global`` ``naming_labels.PROVENANCE_GLOBAL``'dan; ``name_merger`` /
# ``decisions`` / ``adres`` için ``naming_labels``'ta sabit yok (``output_formatter``
# ``_merger_metadata_records`` de aynı yazımı kullanır): tek yerde burada.
KOKEN_BIRLESTIRICI = "name_merger"
KOKEN_KARARLAR = "decisions"
KARAR_ADRES = "adres"
# c_namer'ın genel ad haritasında adres taşıyabilecek yer tutucu anahtar önekleri
# (``output_formatter._build_naming_map``'in c_namer adımıyla aynı; adres yalnız ``FUN_``'dan).
C_NAMER_YER_TUTUCU_ONEKLERI = ("FUN_", "DAT_", "sub_", "thunk_")
ADRESLI_ANAHTAR_ONEKI = "FUN_"


def koken_kayitlari_kur(c_namer_katmanlari: Iterable[tuple[Any, Any]],
                        karar_bolumleri: Iterable[Any]) -> dict[int, AdKaydi]:
    """Köken kaydından adres → ``AdKaydi`` (ÇA-B'nin girdisi; CA-A "ÇA-B için notlar" 2).

    - ``c_namer_katmanlari``: sırayla (``src``, ``src_iter1``, …) her c_namer katmanının
      ``naming_map.json`` ``global`` sözlüğü ve kardeş köken kaydının ``global`` sözlüğü;
    - ``karar_bolumleri``: sırayla birleştiricinin ``name_merger.decisions`` sözlükleri.

    Sonraki katman / karar aynı anahtarı ezer; birleştirici kararı c_namer kaydını ezer. Aynı
    adrese iki anahtar düşerse anahtarın sözlük sırasında sonuncusu kalır (girdi sırasından
    bağımsız). Ölçüm betiğindeki tarif (``scripts/measurement/agac_olc.py`` ``koken_kayitlari``)
    ile aynı kural; eşitlik testle ve ölçümle gösterilir.
    """
    anahtarli: dict[str, tuple[int | None, AdKaydi]] = {}
    for genel, koken_genel in c_namer_katmanlari:
        koken_genel = koken_genel if isinstance(koken_genel, Mapping) else {}
        for anahtar, yeni in (genel.items() if isinstance(genel, Mapping) else ()):
            if (not isinstance(anahtar, str) or not isinstance(yeni, str) or not yeni
                    or yeni == anahtar or not anahtar.startswith(C_NAMER_YER_TUTUCU_ONEKLERI)):
                continue
            adres = adres_coz(anahtar) if anahtar.startswith(ADRESLI_ANAHTAR_ONEKI) else None
            anahtarli[anahtar] = (adres, c_namer_kaydi(yeni, koken_genel.get(anahtar)))
    for kararlar in karar_bolumleri:
        for anahtar, karar in (kararlar.items() if isinstance(kararlar, Mapping) else ()):
            if not isinstance(anahtar, str) or not isinstance(karar, Mapping):
                continue
            kayit = karar_kaydi(anahtar, karar)
            if kayit is None:
                continue
            adres = adres_coz(karar.get(KARAR_ADRES))
            if adres is None and anahtar.startswith(ADRESLI_ANAHTAR_ONEKI):
                adres = adres_coz(anahtar)
            anahtarli[anahtar] = (adres, kayit)
    sonuc: dict[int, AdKaydi] = {}
    for anahtar in sorted(anahtarli):
        adres, kayit = anahtarli[anahtar]
        if adres is not None:
            sonuc[adres] = kayit
    return sonuc
