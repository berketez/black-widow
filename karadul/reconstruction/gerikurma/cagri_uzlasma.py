"""F-1 (ilk dilim): çağrı yerindeki FAZLA argümanın kanıtla atılması.

Tasarım: ``docs/arge/2026-11-19_mythos/gerikurma/F-1_TASARIM.md`` §5. Ön kayıt: ``F-1_on_kayit.md``.

Sorun: Ghidra her işlevi ayrı çözümler; tanımın başlığındaki parametre listesi ile çağrı yerinde yazılan
argüman listesi bağımsız iki tahmindir. Önsöz bildirimi başlığın kopyası olduğu için ikisi uyuşmayınca
derleyici çağrıyı reddeder ("too many arguments to function call"). Bu modül yalnız FAZLA argüman alt
sınıfını ele alır ve yalnız kanıt varken yazar (uydurma yok: kanıtsız argüman atılmaz):

* ``fazla_tablo`` — çağrılanın bildirimi belgeli kitaplık imza tablosundan (``imza_tablosu``), ``...`` yok:
  tablodaki D parametreden sonraki argümanlar atılır (S8'de neredeyse hepsi ``__stack_chk_fail``).
* ``fazla`` — ek olarak çağrılan programın kendi işleviyse ve özgün makine kodu (birimin ``DISASSEMBLY``
  dökümü) fazladan yazmaçları TÜKETMEDİĞİNİ gösteriyorsa (okumuyor ve tüketen bir iç çağrıya geçirmiyor).

Modül saftır: süreç başlatmaz, dosya okumaz / yazmaz. Yazım dönüşüm katmanındadır (çağıran ``birim.py``
metni ``geri_kurma/birim/`` kopyasına yazar); ``src/`` ve ad haritası değişmez. Her uzlaşma bir iddiadır ve
``CagriKaydi`` olarak kayda girer. Değişken argümanlı çağrılana kural yazılmaz (GK-VA2'nin işi).

Makine modeli güvenli yöne yuvarlar: yazma EKSİK, okuma FAZLA sayılır; hedefi bilinmeyen çağrı, dolaylı
dal ve döküm dışına düşen akış giriş değerindeki her yazmacı tüketir. Hata yalnız "tüketiyor" yönünde
olabilir (kural susar).
"""
from __future__ import annotations

import collections
import dataclasses
import re
from typing import Any, Iterable, Mapping

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import donusum as DN

CAGRI_SURUMU = "f1/1"

#: Ayar alanı (``analysis.geri_kurma_cagri``; yama ``F1__config.py.patch``) ve değerleri.
CAGRI_ALANI = "geri_kurma_cagri"
CAGRI_KAPALI = "kapali"
CAGRI_TABLO = "fazla_tablo"     # yalnız belgeli imza tablosu kanıtı
CAGRI_MAKINE = "fazla"          # tablo + makine kodu kanıtı
CAGRI_DEGERLERI = (CAGRI_KAPALI, CAGRI_TABLO, CAGRI_MAKINE)
CAGRI_ACIKLAR = (CAGRI_TABLO, CAGRI_MAKINE)

KANIT_TABLO = "belgeli_imza_tablosu"
KANIT_MAKINE = "makine_kodu_tuketim"

# Çağrılan düzeyinde ret nedenleri
RET_BILDIRIM_YOK = "bildirim_yok"
RET_DEGISKEN = "degisken"                   # `...` (GK-VA2)
RET_KAYNAK = "kaynak_kapsam_disi"           # bildirimin kaynağı bu kipte kanıt sayılmıyor
RET_PARAMETRE = "parametre_yalin_degil"     # kayan nokta / yapı / bilinmeyen tip (yazmaç eşlemesi belirsiz)
RET_MIMARI = "mimari_kapsam_disi"
RET_DOKUM_YOK = "dokum_yok"
RET_COK_TANIM = "cok_tanimli_ad"            # aynı ad birden çok adreste tanımlı: hangi kodun çağrıldığı addan bilinmez
RET_YIGIN_IZI = "yigin_izi"                 # gövdede giriş yığını adresi (`stack0x`): değişken argüman / yığın parametresi
RET_TUKETIYOR = "tuketiyor"
# Çağrı yeri düzeyinde ret nedenleri
RET_YIGIN = "yigin"                         # makine kanıtında argüman sayısı yazmaç sayısını aşıyor
RET_SAF_DEGIL = "saf_degil"
RET_HIZALAMA = "hizalama"
RET_TANI_YOK = "tani_yok"

ETIKET_ONEKI = "/* karadul-cagri: fazla argüman atıldı ("
TANI_FAZLA = "too many arguments to function call"

#: AAPCS64 / Apple arm64: tamsayı ve kayan nokta argüman yazmacı sayısı (x0–x7, v0–v7). ``karadul.ghidra.
#: degisken_arguman.ARG_YAZMAC_N`` ile aynı olgu; o modül ``karadul.ghidra`` paketini (Ghidra köprüsü)
#: yüklediği için saf modülden içe aktarılmıyor (eşitliği ``tests/test_f1_cagri_uzlasma.py`` denetler).
YAZMAC_N = 8
X_MASKESI = (1 << YAZMAC_N) - 1
V_MASKESI = X_MASKESI << YAZMAC_N
TUM = X_MASKESI | V_MASKESI
MIMARI_AARCH64 = "AARCH64"
YIGIN_IZI = "stack0x"


def cagri_bayragi(config: object) -> str:
    """``analysis.geri_kurma_cagri``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    deger = getattr(getattr(config, "analysis", None), CAGRI_ALANI, CAGRI_KAPALI)
    if deger not in CAGRI_DEGERLERI:
        raise ValueError(f"analysis.{CAGRI_ALANI} bilinmeyen değer: {deger!r} (izinli: {CAGRI_DEGERLERI})")
    return deger


# ---------------------------------------------------------------------------
# Tip sınıfı (bildirim metninden; tip çıkarımı değil, sözcük denetimi)
# ---------------------------------------------------------------------------
KAYAN_SOZCUKLER = frozenset({"float", "double", "float4", "float8", "float10", "float16", "longdouble",
                             "_Float16", "__float128", "_Complex"})
_NITELEYICI = frozenset({"const", "volatile", "restrict", "__restrict", "__restrict__", "register"})
TAMSAYI_SOZCUKLER = frozenset({
    "char", "short", "int", "long", "signed", "unsigned", "_Bool", "bool",
    "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "off_t", "wchar_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "uint", "ulong", "ushort", "uchar", "byte", "sbyte", "word", "dword", "qword", "longlong", "ulonglong",
    "undefined", "undefined1", "undefined2", "undefined4", "undefined8",
    "pid_t", "uid_t", "gid_t", "mode_t", "time_t", "socklen_t", "va_list", "__gnuc_va_list",
})
SINIF_TAMSAYI = "tamsayi"
SINIF_KAYAN = "kayan"
SINIF_BILINMIYOR = "bilinmiyor"
_SOZCUK_RE = re.compile(r"[A-Za-z_]\w*")


def tip_sinifi(tip: str) -> str:
    """Parametre tipinin argüman sınıfı: işaretçi ve tamsayı → tek x yazmacı; kayan → v yazmacı;
    yapı / birleşim / bilinmeyen ad / dizi → bilinmiyor (kaç yazmaç tuttuğu söylenemez)."""
    t = " ".join(str(tip).split())
    if not t or "[" in t:
        return SINIF_BILINMIYOR
    if "*" in t:
        return SINIF_TAMSAYI
    sozcukler = [s for s in _SOZCUK_RE.findall(t) if s not in _NITELEYICI]
    if not sozcukler:
        return SINIF_BILINMIYOR
    if any(s in KAYAN_SOZCUKLER for s in sozcukler):
        return SINIF_KAYAN
    if all(s in TAMSAYI_SOZCUKLER for s in sozcukler):
        return SINIF_TAMSAYI
    return SINIF_BILINMIYOR


@dataclasses.dataclass(frozen=True)
class BildirimImzasi:
    d: int                      # sabit parametre sayısı
    degisken: bool
    siniflar: tuple[str, ...]   # parametre başına SINIF_*


def bildirim_imzasi(bildirim: str | None, ad: str) -> BildirimImzasi | None:
    """Önsöz bildirimi satırı → parametre sayısı ve sınıfları; ayrıştırılamazsa None."""
    if not bildirim:
        return None
    imza = B.imza_ayristir(bildirim.strip().rstrip(";").rstrip(), ad)
    if imza is None:
        return None
    return BildirimImzasi(len(imza.parametreler), imza.degisken,
                          tuple(tip_sinifi(p) for p in imza.parametreler))


def imza_maskesi(imza: BildirimImzasi | None) -> int:
    """İmzası güvenilir bir işlevin tükettiği argüman yazmaçları (bit 0–7: x, 8–15: v).

    ``...`` / bilinmeyen sınıf → hepsi (``TUM``). Kayan parametre varsa v'nin tamamı; x tarafında
    parametre sayısı kadar yazmaç (kayan parametreler x tüketmez: fazla sayım güvenli yönde)."""
    if imza is None or imza.degisken or SINIF_BILINMIYOR in imza.siniflar or imza.d > YAZMAC_N:
        return TUM
    return ((1 << imza.d) - 1) | (V_MASKESI if SINIF_KAYAN in imza.siniflar else 0)


# ---------------------------------------------------------------------------
# Makine kodu dökümü (birim metnindeki `// --- DISASSEMBLY` bloğu)
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Komut:
    adres: int
    ad: str
    islenenler: tuple[str, ...]


_KOMUT_SATIRI_RE = re.compile(r"// ([0-9a-fA-F]{6,16})  (\S+)(?:[ \t]+(.*?))?[ \t]*$")
_DOKUM_SAYISI_RE = re.compile(r"\((\d+) instructions\)")


def islenenleri_bol(metin: str) -> tuple[str, ...]:
    """İşlenen metnini köşeli parantez dışındaki virgüllerden böl."""
    if not metin:
        return ()
    parcalar, derinlik, bas = [], 0, 0
    for i, c in enumerate(metin):
        if c == "[":
            derinlik += 1
        elif c == "]":
            derinlik -= 1
        elif c == "," and derinlik == 0:
            parcalar.append(metin[bas:i].strip())
            bas = i + 1
    parcalar.append(metin[bas:].strip())
    return tuple(p for p in parcalar if p)


@dataclasses.dataclass(frozen=True)
class Dokum:
    adres: int                    # tanımın `// Address:` satırı
    komutlar: tuple[Komut, ...]
    tam: bool                     # başlıktaki komut sayısı = okunan satır sayısı
    yigin_izi: bool               # işlevin C metninde `stack0x`


def dokumleri_oku(metin: str) -> list[Dokum]:
    """Birimin her tanımı için (``// Address:`` parçası) makine kodu dökümü. Dökümü olmayan tanım atlanır."""
    sinirlar = [(m.start(), m.group(1)) for m in B._ADRES_SATIRI_RE.finditer(metin)]
    sonuc: list[Dokum] = []
    for i, (bas, adres_metni) in enumerate(sinirlar):
        son = sinirlar[i + 1][0] if i + 1 < len(sinirlar) else len(metin)
        parca = metin[bas:son]
        adres = B._onaltilik(adres_metni)
        j = parca.find(B._DOKUM_BASI)
        if adres is None or j < 0:
            continue
        satirlar = parca[j:].split("\n")
        m = _DOKUM_SAYISI_RE.search(satirlar[0])
        komutlar: list[Komut] = []
        for s in satirlar[1:]:
            k = _KOMUT_SATIRI_RE.fullmatch(s)
            if not k:
                break
            komutlar.append(Komut(int(k.group(1), 16), k.group(2), islenenleri_bol(k.group(3) or "")))
        sonuc.append(Dokum(adres, tuple(komutlar), bool(m) and int(m.group(1)) == len(komutlar),
                           YIGIN_IZI in parca[:j]))
    return sonuc


# --- komut modeli (AArch64; metinden) --------------------------------------
#: İlk işleneni YAZMAYAN komutlar (hepsi okunur).
_HEDEFSIZ = frozenset("""
cmp cmn tst ccmp ccmn fcmp fcmpe fccmp fccmpe cbz cbnz tbz tbnz b bl br blr ret
blraa blrab blraaz blrabz braa brab braaz brabz retaa retab
str strb strh stur sturb sturh stp stnp stlr stlrb stlrh prfm prfum
nop bti paciasp autiasp pacibsp autibsp paciaz autiaz pacibz autibz xpaclri hint svc brk udf msr
""".split())
#: İlk işleneni yalnız yazan (okumayan) komutlar.
_HEDEF_1 = frozenset("""
mov movz movn mvn add adds sub subs adc adcs sbc sbcs neg negs ngc ngcs and ands orr orn eor eon bic bics
lsl lsr asr ror mul madd msub mneg smull umull smulh umulh smaddl umaddl smsubl umsubl smnegl umnegl
sdiv udiv adr adrp ldr ldrb ldrh ldrsb ldrsh ldrsw ldur ldurb ldurh ldursb ldursh ldursw
ldar ldarb ldarh ldxr ldxrb ldxrh ldaxr ldaxrb ldaxrh
csel cset csetm csinc csinv csneg cinc cinv cneg sxtw sxtb sxth uxtw uxtb uxth
ubfx sbfx ubfiz sbfiz ubfm sbfm extr clz cls rbit rev rev16 rev32 mrs
fmov fcvtzs fcvtzu fcvtas fcvtau fcvtms fcvtmu fcvtns fcvtnu fcvtps fcvtpu scvtf ucvtf fcvt
fadd fsub fmul fdiv fnmul fabs fneg fsqrt fmadd fmsub fnmadd fnmsub fmax fmin fmaxnm fminnm fcsel
frinta frinti frintm frintn frintp frintx frintz movi mvni umov smov
""".split())
#: İlk İKİ işleneni yazan yüklemeler.
_HEDEF_2 = frozenset("ldp ldpsw ldnp ldxp ldaxp".split())
#: Dolaylı dal / çağrı ve bitiren komutlar.
_CAGRI_DOGRUDAN = "bl"
_CAGRI_DOLAYLI = frozenset("blr blraa blrab blraaz blrabz".split())
_DAL_DOLAYLI = frozenset("br braa brab braaz brabz".split())
_DONUS = frozenset("ret retaa retab".split())
_TUZAK = frozenset("udf brk".split())
#: Sistem çağrısı: argüman yazmaçlarını ÖRTÜK okur (işlenende görünmez) → bilinmeyen çağrı gibi.
_SISTEM_CAGRISI = frozenset("svc hvc smc".split())
_DAL_KOSULLU = frozenset("cbz cbnz tbz tbnz".split())
COZULMEMIS = "??"

_X_RE = re.compile(r"(?<![\w.#])[xw](\d{1,2})(?![\w])")
_V_RE = re.compile(r"(?<![\w.#])[qdshbv](\d{1,2})(?![\w])")
_YALIN_X_RE = re.compile(r"[xw](\d{1,2})")
_YALIN_V_RE = re.compile(r"(?:[qdshb](\d{1,2})|v(\d{1,2})(?:\.\d*[A-Za-z]+)?)")
_ADRES_ISLENENI_RE = re.compile(r"0x([0-9a-fA-F]+)")


def _bitler(islenen: str) -> int:
    """İşlenende adı geçen argüman yazmaçları (x0–x7 → bit 0–7, v0–v7 → bit 8–15)."""
    m = 0
    for g in _X_RE.findall(islenen):
        if int(g) < YAZMAC_N:
            m |= 1 << int(g)
    for g in _V_RE.findall(islenen):
        if int(g) < YAZMAC_N:
            m |= 1 << (YAZMAC_N + int(g))
    return m


def _yalin_yazmac(islenen: str) -> int:
    """İşlenen TAM bir yazmaçsa (``x3`` / ``w3`` / ``d1`` / ``v2.16B``) biti; değilse 0 (kesin yazma yok)."""
    m = _YALIN_X_RE.fullmatch(islenen)
    if m:
        return (1 << int(m.group(1))) if int(m.group(1)) < YAZMAC_N else 0
    m = _YALIN_V_RE.fullmatch(islenen)
    if m:
        n = int(m.group(1) or m.group(2))
        return (1 << (YAZMAC_N + n)) if n < YAZMAC_N else 0
    return 0


def komut_etkisi(k: Komut) -> tuple[int, int]:
    """(okunan, kesin yazılan) argüman yazmacı bitleri. Tanınmayan komut: hepsi okunur, hiçbiri yazılmaz."""
    ad = k.ad
    if ad in _HEDEF_1:
        n = 1
    elif ad in _HEDEF_2:
        n = 2
    else:
        n = 0     # hedefsiz, `b.<koşul>` ya da tanınmayan: bütün işlenenler okunur
    okunan = yazilan = 0
    for i, o in enumerate(k.islenenler):
        if i < n:
            y = _yalin_yazmac(o)
            if y:
                yazilan |= y
                continue
        okunan |= _bitler(o)
    return okunan, yazilan


def dal_hedefi(k: Komut) -> int | None:
    """Doğrudan dalın / çağrının hedef adresi (son işlenendeki ``0x…``)."""
    if not k.islenenler:
        return None
    m = _ADRES_ISLENENI_RE.fullmatch(k.islenenler[-1])
    return int(m.group(1), 16) if m else None


@dataclasses.dataclass(frozen=True)
class IslevAkisi:
    """Tek işlevin akış özeti: giriş değeriyle okunan yazmaçlar ve çağrılara giriş değeriyle ulaşanlar."""

    okunan: int                                   # bit 0–7 x, 8–15 v
    cagrilar: tuple[tuple[int | None, int], ...]  # (hedef adresi ya da None = bilinmiyor, geçen yazmaçlar)
    belirsiz: bool = False                        # döküm eksik / çözülmemiş birim: tüketim bilinmiyor


def akis_cozumle(dokum: Dokum) -> IslevAkisi:
    """İleri "olabilir" veri akışı: durum = hâlâ giriş değeri taşıyabilen argüman yazmaçları (bit kümesi).

    Okuma: yazmaç giriş değeri taşırken okunuyorsa tüketilir. Çağrı (``bl``, dolaylı ``blr``, işlev dışına
    ``b`` / koşullu dal, dolaylı ``br``, dökümün dışına düşen akış): o anda giriş değeri taşıyanlar çağrıya
    "geçer"; çağrıdan sonra hiçbir argüman yazmacı giriş değeri taşımaz (AAPCS64: x0–x18, v0–v7 bozulur)."""
    komutlar = dokum.komutlar
    if (not komutlar or not dokum.tam or komutlar[0].adres != dokum.adres
            or any(k.ad == COZULMEMIS for k in komutlar)):
        return IslevAkisi(TUM, (), belirsiz=True)
    sira = {k.adres: i for i, k in enumerate(komutlar)}
    giris: dict[int, int] = {0: TUM}
    okunan = 0
    cagrilar: dict[tuple[int, int | None], int] = {}
    isler = [0]

    def gec(i: int, hedef: int | None, durum: int) -> None:
        if durum:
            cagrilar[(i, hedef)] = cagrilar.get((i, hedef), 0) | durum

    while isler:
        i = isler.pop()
        k = komutlar[i]
        durum = giris[i]
        oku, yaz = komut_etkisi(k)
        okunan |= oku & durum
        ad = k.ad
        hedef = dal_hedefi(k)
        ardillar: list[int] = []
        dusen = True
        if ad == _CAGRI_DOGRUDAN or ad in _CAGRI_DOLAYLI or ad in _SISTEM_CAGRISI:
            gec(i, hedef if ad == _CAGRI_DOGRUDAN else None, durum)
            durum = 0
        elif ad in _DAL_DOLAYLI:
            gec(i, None, durum)
            dusen = False
        elif ad in _DONUS or ad in _TUZAK:
            dusen = False
        elif ad == "b":
            dusen = False
            if hedef is not None and hedef in sira:
                ardillar.append(sira[hedef])
            else:
                gec(i, hedef, durum)          # kuyruk çağrısı (hedef dökümün dışında)
        elif ad.startswith("b.") or ad in _DAL_KOSULLU:
            if hedef is not None and hedef in sira:
                ardillar.append(sira[hedef])
            else:
                gec(i, hedef, durum)          # koşullu kuyruk çağrısı
        else:
            durum &= ~yaz
        if dusen:
            if i + 1 < len(komutlar) and komutlar[i + 1].adres == k.adres + 4:
                ardillar.append(i + 1)
            else:
                gec(i, None, durum)           # akış dökümün dışına düşüyor: bilinmeyen kod
        for j in ardillar:
            eski = giris.get(j)
            yeni = durum if eski is None else (eski | durum)
            if yeni != eski:
                giris[j] = yeni
                isler.append(j)
    return IslevAkisi(okunan, tuple((h, m) for (_i, h), m in sorted(
        cagrilar.items(), key=lambda x: (x[0][0], -1 if x[0][1] is None else x[0][1]))))


def tuketim_kapanisi(akislar: Mapping[int, IslevAkisi], sabit: Mapping[int, int]) -> dict[int, int]:
    """Çağrı çizgesinde en küçük sabit nokta: ``T(f) = okunan(f) ∪ ⋃ (geçiş(f, c) ∩ T(hedef(c)))``.

    ``sabit``: tüketimi imzadan bilinen adresler (içe aktarım taslakları); akıştan hesaplananın yerine geçer.
    Hedefi bilinmeyen (None) ya da ne akışı ne sabiti olan çağrı, geçen her yazmacı tüketir."""
    t: dict[int, int] = {}
    for a, ak in akislar.items():
        t[a] = TUM if ak.belirsiz else ak.okunan
    t.update(sabit)
    degisti = True
    while degisti:
        degisti = False
        for a in sorted(akislar):
            ak = akislar[a]
            if a in sabit or ak.belirsiz:
                continue
            yeni = t[a]
            for hedef, gecen in ak.cagrilar:
                th = t.get(hedef) if hedef is not None else None
                yeni |= gecen if th is None else (gecen & th)
            if yeni != t[a]:
                t[a] = yeni
                degisti = True
    return t


# ---------------------------------------------------------------------------
# Proje bağlamı: çağrılan başına karar
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class CagrilanKarari:
    ad: str
    d: int | None            # bildirimdeki sabit parametre sayısı
    kanit: str | None        # KANIT_*; None = fazla argüman atılamaz
    neden: str | None        # kanit None ise RET_*


@dataclasses.dataclass(frozen=True)
class ProjeBaglami:
    kip: str
    kararlar: Mapping[str, CagrilanKarari]
    bilinen_tipler: frozenset[str]
    makine: bool                 # makine kanıtı hesaplandı mı (kip ve mimari)
    islev_sayisi: int = 0        # akışı çözülen işlev


def _mimari(program_bilgisi: Mapping[str, Any] | None) -> str | None:
    if not isinstance(program_bilgisi, Mapping):
        return None
    p = program_bilgisi.get("processor")
    return str(p) if p else None


def _taslak_adresleri(islev_dokumu: Iterable[Mapping]) -> frozenset[int]:
    adresler = set()
    for k in islev_dokumu:
        if isinstance(k, Mapping) and k.get("is_thunk"):
            a = B._onaltilik(str(k.get("address", "")))
            if a is not None:
                adresler.add(a)
    return frozenset(adresler)


def baglam_kur(kip: str, evren: B.Evren, birimler: Mapping[str, str], islev_dokumu: Iterable[Mapping],
               program_bilgisi: Mapping[str, Any] | None) -> ProjeBaglami:
    """Projenin her bildirimli işlevi için "fazla argüman atılabilir mi" kararı.

    ``kip``: ``CAGRI_TABLO`` (yalnız tablo kanıtı) | ``CAGRI_MAKINE`` (tablo + makine kodu). Makine kanıtı
    yalnız ``AARCH64`` programda hesaplanır (yazmaç modeli o mimarinin); başka mimaride program tanımlı
    çağrılanların hepsi ``mimari_kapsam_disi``."""
    if kip not in CAGRI_ACIKLAR:
        raise ValueError(f"cagri_uzlasma kipi açık değil: {kip!r}")
    imzalar = {ad: bildirim_imzasi(k.bildirim, ad) for ad, k in evren.islevler.items()}
    makine = kip == CAGRI_MAKINE and _mimari(program_bilgisi) == MIMARI_AARCH64
    tuketim: dict[int, int] = {}
    adresler: dict[str, set[int]] = {}      # ad → tanımlandığı BÜTÜN adresler (içe aktarımda taslak + dış yer tutucu)
    yigin_izi: set[int] = set()
    dokumlu: set[int] = set()
    islev_sayisi = 0
    if makine:
        taslaklar = _taslak_adresleri(islev_dokumu)
        akislar: dict[int, IslevAkisi] = {}
        for anahtar in sorted(birimler):
            metin = birimler[anahtar]
            for t in B.birim_tanimlari(metin, anahtar):
                if t.adres is not None:
                    adresler.setdefault(t.ad, set()).add(t.adres)
            if B._DOKUM_BASI not in metin:
                continue
            for d in dokumleri_oku(metin):
                if d.adres in akislar:
                    continue
                akislar[d.adres] = akis_cozumle(d)
                dokumlu.add(d.adres)
                if d.yigin_izi:
                    yigin_izi.add(d.adres)
        islev_sayisi = len(akislar)
        # içe aktarım taslağı: dolaylı dalla biter (akış göremez); bildirimi güvenilir kaynaktansa imzadan
        # (adın her adresi için: ELF'te aynı ad hem PLT taslağında hem dış yer tutucuda tanımlıdır)
        sabit: dict[int, int] = {}
        for ad in sorted(adresler):
            for a in sorted(adresler[ad]):
                ak = akislar.get(a)
                if a not in taslaklar or ak is None:
                    continue
                if ak.belirsiz or any(h is None for h, _m in ak.cagrilar):
                    karar = evren.islevler.get(ad)
                    guvenilir = karar is not None and karar.bildirim is not None and karar.kaynak in (
                        B.KAYNAK_GHIDRA, B.KAYNAK_IMZA_TABLOSU)
                    yeni = imza_maskesi(imzalar.get(ad)) if guvenilir else TUM
                    sabit[a] = sabit.get(a, 0) | yeni      # aynı adres iki adla tanımlıysa birleşim (güvenli yön)
        tuketim = tuketim_kapanisi(akislar, sabit)

    kararlar: dict[str, CagrilanKarari] = {}
    for ad in sorted(evren.islevler):
        karar = evren.islevler[ad]
        imza = imzalar[ad]

        def ret(neden: str, d: int | None = None, ad: str = ad) -> CagrilanKarari:
            return CagrilanKarari(ad, d, None, neden)

        if karar.bildirim is None or imza is None:
            kararlar[ad] = ret(RET_BILDIRIM_YOK)
        elif imza.degisken:
            kararlar[ad] = ret(RET_DEGISKEN, imza.d)
        elif karar.kaynak == B.KAYNAK_IMZA_TABLOSU:
            kararlar[ad] = CagrilanKarari(ad, imza.d, KANIT_TABLO, None)
        elif karar.kaynak != B.KAYNAK_TANIM or kip != CAGRI_MAKINE:
            kararlar[ad] = ret(RET_KAYNAK, imza.d)
        elif not makine:
            kararlar[ad] = ret(RET_MIMARI, imza.d)
        elif any(s != SINIF_TAMSAYI for s in imza.siniflar) or imza.d > YAZMAC_N:
            kararlar[ad] = ret(RET_PARAMETRE, imza.d)
        elif len(adresler.get(ad, ())) > 1:
            kararlar[ad] = ret(RET_COK_TANIM, imza.d)
        elif ad not in adresler or not (adresler[ad] <= dokumlu):
            kararlar[ad] = ret(RET_DOKUM_YOK, imza.d)
        elif adresler[ad] & yigin_izi:
            kararlar[ad] = ret(RET_YIGIN_IZI, imza.d)
        elif tuketim.get(next(iter(adresler[ad])), TUM) & ~((1 << imza.d) - 1):
            kararlar[ad] = ret(RET_TUKETIYOR, imza.d)
        else:
            kararlar[ad] = CagrilanKarari(ad, imza.d, KANIT_MAKINE, None)
    return ProjeBaglami(kip, kararlar, evren.bilinen_tipler, makine, islev_sayisi)


def karar_ozeti(proje: ProjeBaglami) -> dict:
    """Çağrılan kararlarının sayacı (kayıt için): kanıt / ret nedeni başına işlev."""
    return dict(sorted(collections.Counter(k.kanit or f"ret:{k.neden}" for k in proje.kararlar.values()).items()))


# ---------------------------------------------------------------------------
# Çağrı yeri: bulma, saflık, hizalama, yazım
# ---------------------------------------------------------------------------
_CAGRI_RE = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
_CAGRI_OLMAYAN = B.C_ANAHTAR_SOZCUKLER
_ATAMA_RE = re.compile(r"(?<![=!<>])=(?!=)")
_AD_RE = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
_USLU_SAYI_RE = re.compile(r"(?<![\w.])\d+[eE][-+]?\d")
_IC_CAGRI_RE = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
#: ``donusum.kod_maskesi`` dizgi / karakter sabitinin içini ``x`` yapar, tırnakları bırakır.
_SABIT_DIZGI_RE = re.compile(r"\"x*\"|'x*'")


@dataclasses.dataclass(frozen=True)
class CagriYeri:
    ad: str
    ac: int                       # açılış parantezi
    kapa: int                     # kapanış parantezi
    virguller: tuple[int, ...]    # üst düzey virgül konumları
    bos: bool                     # argümansız (`()` ya da `(void)`)

    @property
    def arguman(self) -> int:
        return 0 if self.bos else len(self.virguller) + 1


def cagri_yerleri(metin: str, maske: str) -> list[CagriYeri]:
    """İşlev gövdelerindeki bütün ``ad(…)`` biçimli çağrılar (anahtar sözcükler hariç), metin sırasıyla."""
    sonuc: list[CagriYeri] = []
    for isl in DN.islevleri_bul(metin, maske):
        for m in _CAGRI_RE.finditer(maske, isl.govde, isl.son):
            if m.group(1) in _CAGRI_OLMAYAN:
                continue
            ac = m.end() - 1
            kapa = DN._eslesen(maske, ac)
            if kapa < 0:
                continue
            virguller, derinlik = [], 0
            for j in range(ac + 1, kapa):
                c = maske[j]
                if c in "([{":
                    derinlik += 1
                elif c in ")]}":
                    derinlik -= 1
                elif c == "," and derinlik == 0:
                    virguller.append(j)
            ic = metin[ac + 1:kapa].strip()
            sonuc.append(CagriYeri(m.group(1), ac, kapa, tuple(virguller), not ic or ic == "void"))
    return sonuc


def arguman_araliklari(y: CagriYeri) -> list[tuple[int, int]]:
    if y.bos:
        return []
    sinirlar = [y.ac, *y.virguller, y.kapa]
    return [(sinirlar[i] + 1, sinirlar[i + 1]) for i in range(len(sinirlar) - 1)]


_TIP_PARANTEZI_RE = re.compile(r"\s*((?:[A-Za-z_]\w*\s*)+)(\**)\s*")
_ETIKET_SOZCUKLERI = frozenset({"struct", "union", "enum", "void"})


def _donusum_parantezi(m: str, kapa: int, tipler: frozenset[str]) -> bool:
    """``m[kapa] == ')'`` ile kapanan parantez bir tip dönüşümü mü: içi yalnız tip sözcükleri (+ ``*``)."""
    d = 0
    for i in range(kapa, -1, -1):
        d += m[i] == ")"
        d -= m[i] == "("
        if d == 0:
            e = _TIP_PARANTEZI_RE.fullmatch(m[i + 1:kapa])
            if not e:
                return False
            sozcukler = e.group(1).split()
            return all(x in TAMSAYI_SOZCUKLER or x in KAYAN_SOZCUKLER or x in _NITELEYICI
                       or x in _ETIKET_SOZCUKLERI or x in tipler for x in sozcukler)
    return False


def saf_mi(maske_parcasi: str, tipler: frozenset[str] = frozenset()) -> bool:
    """Atılacak argüman yan etkisiz mi: çağrı (``ad(`` ya da dönüşüm olmayan ``)(``), atama, ``++`` / ``--`` yok.

    ``(tip)(ifade)`` çağrı değildir: parantezin içi yalnız bilinen tip sözcükleriyse dönüşüm sayılır."""
    m = maske_parcasi
    if "++" in m or "--" in m or _ATAMA_RE.search(m):
        return False
    if re.search(r"[A-Za-z_]\w*\s*\(", m):
        return False
    for e in re.finditer(r"\)\s*\(", m):
        if not _donusum_parantezi(m, e.start(), tipler):
            return False
    return True


def yerel_tipler(metin: str, maske: str, isl: DN.Islev) -> dict[str, str]:
    """İşlevin parametre ve yerel adları → bildirim tipi metni (sözcük denetimi için)."""
    tipler: dict[str, str] = {}
    baslik = maske[isl.bas:isl.govde]
    ac = baslik.find("(")
    kapa = baslik.rfind(")")
    if 0 <= ac < kapa:
        for p in B._ust_duzey_bol(baslik[ac + 1:kapa]):
            adlar = _SOZCUK_RE.findall(p)
            if len(adlar) >= 2:
                tipler[adlar[-1]] = p
    for m in DN._BILDIRIM_RE.finditer(maske, isl.govde, isl.son):
        ilk = _SOZCUK_RE.match(m.group(1).strip())
        if ilk and ilk.group(0) in DN._BILDIRIM_OLMAYAN:
            continue
        tipler[m.group(2)] = m.group(1)
    return tipler


def kayan_olamaz(maske_parcasi: str, ozgun: str, yereller: Mapping[str, str],
                 onsoz_satirlari: Mapping[str, str], bilinen_tipler: frozenset[str]) -> bool:
    """Argüman ifadesi sözdizimsel kanıtla kayan noktalı DEĞİL mi (tip çıkarımı değil; emin değilse False).

    Kabul: tamamı dizgi / karakter sabiti; ya da üye erişimi (``.`` / ``->``) ve üslü sayı içermeyen,
    içindeki her çağrının çağrılanı önsözde kayan sözcüksüz bildirilmiş ve (çağrıların dışındaki) her ad (a) tamsayı tip sözcüğü / niteleyici / ``struct`` vb., (b) bildirimi kayan
    sözcük anmayan yerel ya da parametre, (c) önsöz bildirimi kayan sözcük anmayan ad, (d) kipte bilinen ve
    kayan olmayan tip adı olan ifade."""
    m = _SABIT_DIZGI_RE.sub(" ", maske_parcasi).strip()   # maskede dizgi içi `x`: ad sanılmasın
    if not m:
        return bool(ozgun.strip())      # yalnız dizgi / karakter sabiti
    # Çağrı: çağrılanın önsöz bildirimi kayan sözcük anmıyorsa sonucu kayan değildir; çağrının kendi
    # argümanları dış ifadenin tipini etkilemez (yerine `0` konur). Bildirimi görülmeyen çağrı: emin değil.
    while True:
        c = _IC_CAGRI_RE.search(m)
        if not c:
            break
        satir = onsoz_satirlari.get(c.group(1))
        kapa = DN._eslesen(m, c.end() - 1)
        if satir is None or kapa < 0 or any(x in KAYAN_SOZCUKLER for x in _SOZCUK_RE.findall(satir)):
            return False
        m = m[:c.start()] + "0" + m[kapa + 1:]
    if "." in m or "->" in m or _USLU_SAYI_RE.search(m):
        return False
    for ad in _AD_RE.findall(m):
        if ad in KAYAN_SOZCUKLER:
            return False
        if ad in TAMSAYI_SOZCUKLER or ad in _NITELEYICI or ad in ("struct", "union", "enum", "void"):
            continue
        tip = yereller.get(ad)
        if tip is None:
            tip = onsoz_satirlari.get(ad)
        if tip is not None:
            if any(s in KAYAN_SOZCUKLER for s in _SOZCUK_RE.findall(tip)):
                return False
            continue
        if ad in bilinen_tipler:
            continue
        return False
    return True


@dataclasses.dataclass(frozen=True)
class CagriKaydi:
    """Yazılan bir uzlaşma (iddia): yer, önce, sonra, kanıt."""

    dosya: str
    satir: int
    sutun: int
    cagrilan: str
    kanit: str
    once: int                    # çağrı yerindeki argüman sayısı
    sonra: int                   # bildirimin parametre sayısı
    atilan: tuple[str, ...]      # atılan argüman ifadeleri (metin)


@dataclasses.dataclass(frozen=True)
class Sonuc:
    metin: str
    kayitlar: tuple[CagriKaydi, ...]
    reddedilen: tuple[tuple[str, str], ...]     # (çağrılan, RET_*): fazla argümanlı ama yazılmayan çağrı yerleri

    @property
    def etiket(self) -> str | None:
        return etiket_metni(len(self.kayitlar)) if self.kayitlar else None


def etiket_metni(n: int) -> str:
    return f"fazla argüman atıldı ({n})"


def etiketle(metin: str, n: int) -> str:
    """Kopyanın sonuna etiket satırı (satır numaraları kaymaz)."""
    return metin + ("" if metin.endswith("\n") else "\n") + f"{ETIKET_ONEKI}{n}) */\n"


def uzlastir(metin: str, tanilar: Iterable[DN.Tani], proje: ProjeBaglami, onsoz: B.BirimOnsozu,
             birim: str) -> Sonuc:
    """Birimin fazla argümanlı çağrı yerlerinden kanıtı olanlara uzlaşma yaz.

    ``tanilar``: birimin özgün metninin derleyici tanıları (``donusum.tanilari_coz``); yalnız "too many
    arguments to function call" hatası verilen çağrıya dokunulur (tanının konumu çağrının parantezleri
    içinde; en içteki çağrı). Metin değişirken satır sonları korunur."""
    fazla_tanilar = [t for t in tanilar if t.tur == "error" and t.ileti.startswith(TANI_FAZLA)]
    if not fazla_tanilar:
        return Sonuc(metin, (), ())
    maske = DN.kod_maskesi(metin)
    yerler = cagri_yerleri(metin, maske)
    konum = DN._Konum(metin)
    tanili: set[int] = set()            # tanısı olan çağrı yerlerinin dizini
    for t in fazla_tanilar:
        d = konum.dizin(t.satir, t.sutun)
        if d is None:
            continue
        en_ic = None
        for i, y in enumerate(yerler):
            if y.ac < d < y.kapa and (en_ic is None or y.ac > yerler[en_ic].ac):
                en_ic = i
        if en_ic is not None:
            tanili.add(en_ic)
    islevler = DN.islevleri_bul(metin, maske)
    onsoz_satirlari = {b.ad: b.satir for b in onsoz.bildirimler}
    yerel_onbellek: dict[int, dict[str, str]] = {}

    def yerelleri(konum_: int) -> dict[str, str]:
        for isl in islevler:
            if isl.govde <= konum_ <= isl.son:
                if isl.bas not in yerel_onbellek:
                    yerel_onbellek[isl.bas] = yerel_tipler(metin, maske, isl)
                return yerel_onbellek[isl.bas]
        return {}

    kayitlar: list[CagriKaydi] = []
    reddedilen: list[tuple[str, str]] = []
    silinecek: list[tuple[int, int]] = []
    for i, y in enumerate(yerler):
        karar = proje.kararlar.get(y.ad)
        if karar is None or karar.d is None or y.arguman <= karar.d:
            continue
        if i not in tanili:
            # derleyici bu çağrıya "too many arguments" demedi: aday değil (değişken argümanlıda C > D
            # olağandır). Kanıtı olduğu hâlde tanısı olmayan çağrı yeri sayılır, yazılmaz.
            if karar.kanit is not None:
                reddedilen.append((y.ad, RET_TANI_YOK))
            continue
        if karar.kanit is None:
            reddedilen.append((y.ad, karar.neden or RET_BILDIRIM_YOK))
            continue
        if karar.kanit == KANIT_MAKINE and y.arguman > YAZMAC_N:
            reddedilen.append((y.ad, RET_YIGIN))
            continue
        araliklar = arguman_araliklari(y)
        if not all(saf_mi(maske[a:b], proje.bilinen_tipler) for a, b in araliklar[karar.d:]):
            reddedilen.append((y.ad, RET_SAF_DEGIL))
            continue
        if karar.d >= 1:
            yereller = yerelleri(y.ac)
            if not all(kayan_olamaz(maske[a:b], metin[a:b], yereller, onsoz_satirlari, proje.bilinen_tipler)
                       for a, b in araliklar[:karar.d]):
                reddedilen.append((y.ad, RET_HIZALAMA))
                continue
        bas = y.ac + 1 if karar.d == 0 else y.virguller[karar.d - 1]
        silinecek.append((bas, y.kapa))
        satir = metin.count("\n", 0, y.ac) + 1
        sutun = y.ac - (metin.rfind("\n", 0, y.ac) + 1) + 1
        kayitlar.append(CagriKaydi(birim, satir, sutun, y.ad, karar.kanit, y.arguman, karar.d,
                                   tuple(" ".join(metin[a:b].split()) for a, b in araliklar[karar.d:])))
    if not silinecek:
        return Sonuc(metin, (), tuple(reddedilen))
    # Silinecek aralıklar ayrıktır (dıştaki çağrının atılan argümanı çağrı içeremez: saflık; kalan
    # argümandaki iç çağrı dıştakinin aralığından önce biter). Örtüşme çıkarsa hiçbir şey yazılmaz.
    sirali = sorted(silinecek)
    if any(sirali[i][1] > sirali[i + 1][0] for i in range(len(sirali) - 1)):
        return Sonuc(metin, (), tuple(reddedilen) + tuple((k.cagrilan, RET_SAF_DEGIL) for k in kayitlar))
    parcalar: list[str] = []
    onceki = 0
    for bas, bit in sirali:
        parcalar.append(metin[onceki:bas])
        parcalar.append("".join(c for c in metin[bas:bit] if c == "\n"))
        onceki = bit
    parcalar.append(metin[onceki:])
    return Sonuc("".join(parcalar), tuple(kayitlar), tuple(reddedilen))
