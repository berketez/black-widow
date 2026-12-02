"""GK-AS1: imza işleme geçişinin karar işlevi (saf Python; Ghidra'sız sınanır).

Girdi: geçiş 1'in (bütün işlevlerin decompile'ı, salt okur) işlev başına kaydı; yalnız sayılar.
Çıktı: işlev başına karar: işle (geçiş 1'in parametre sayısıyla), genişlet (çağıranların
ortak sayısına), işlenmez (nedeniyle). Kararı yalnız geçiş 1'in verisi belirler: işleme
sırası sonucu değiştirmez (ön tasarım ``GK-AS1_ON_TASARIM.md`` §2.3).

Politikalar (``POLITIKALAR``):

* ``hepsi``: işlenebilir her işlev geçiş 1'in sayısıyla işlenir (GK-AS0'ın ölçtüğü İ1).
* ``kanit`` (ön tasarım §2.1 "e5"; bayrak açıkken öntanım): D = tanımın geçiş 1'deki parametre
  sayısı, c_i = çağıranların geçirdiği sayılar.
  - D ≥ max c_i (çağıran yoksa da) → D işlenir;
  - D < max c_i, bütün c_i eşit (= c) ve işlev değişken argümanlı değil → tanım c'ye genişletilir
    (eklenen parametrelerin tipi işlemede ``undefined8``);
  - öbürleri işlenmez (``tutarsiz``): tutarsızlık hata olarak kalır ve sayılır.

İki politikada da **dönüşte ``void`` engeli**: geçiş 1'in prototipi ``void`` dönüyorsa dönüş
yalnız hiçbir çağıran dönüş yazmacını okumuyorsa işlenir; okuyan varsa parametreler işlenir,
işlevin var olan dönüşü korunur. Değişken argümanlı işlev genişletilmez.

* ``kanit_v1`` (GK-AS2; V1): ``kanit``'in aynısı, tek fark ``void`` engelinde: geçiş 1 ``void``
  bulduysa ve en az bir çağıran dönüş yazmacını okuyorsa dönüş, okuyan çağıranların okuduğu **en
  geniş** boyda ``undefined<boy>`` olarak işlenir (``Karar.donus_boy``; tip iddiası değil, boy).
  Okunan boy bilinmiyorsa (0) ya da ``V1_EN_BUYUK_BOY``'dan genişse engel ``kanit``'teki gibi
  kalır. Çağıranlar farklı boy okuyorsa ``Karar.okuma_farkli`` işaretlenir ve sayılır. İkinci
  işlemede (tip kilidi) dönüş, geçiş 2'nin tipi ``void`` değil ve boyu aynıysa o tiple işlenir
  (``imza_isleme``). Öntanım (``OLAGAN_POLITIKA``) değişmez.
* ``kanit_v2`` (GK-VA1): ``kanit_v1``'in aynısı + **değişken argüman kuralı**: makine kodundan
  değişken argümanlı tanınan işlev (``degisken_arguman.tani``; ``IslevOzeti.degisken_kanit``)
  adlandırılmış parametre sayısıyla ve ``...`` ile işlenir (``Karar.degisken``). AAPCS64: sayı
  çağrılandan (``k``; geçiş 1'in ilk ``k`` parametresi ``x0 … x(k−1)`` olmalı, adlandırılmış kayan
  nokta parametresi izi olmamalı). Apple arm64: sayı geçiş 1'in ``D``'si (hepsi sıralı genel amaçlı
  yazmaçta; yığında adlandırılmış yuva yok); çağıranların ortak yazmaç argümanı sayısı ``D``'den
  farklıysa işlenmez (``degisken_adli_celiski``). Kural uymazsa işlev işlenmez ve sayılır (yanlış
  sayıyla ``...`` işlenmez). Çağrı yeri (Apple; ``cagri_yeri_karari``): yalnız kesin kanıtlı çağrı
  yerinde adlandırılmış + giden yuva sayısı kadar parametreli özel imza; **argüman uydurulmaz**.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

POLITIKA_HEPSI = "hepsi"
POLITIKA_KANIT = "kanit"
#: GK-AS2 V1: ``kanit`` + ``void`` engelinde dönüş, çağıranların okuduğu en geniş boyda.
POLITIKA_KANIT_V1 = "kanit_v1"
#: V1'in uygulandığı en geniş okuma (bayt). Ghidra'nın skaler ``undefined`` tipleri 1 … 8 bayt;
#: daha genişi ``undefined1[n]`` dizisi olur ve C'de dizi dönülemez (EV: zstd'de 23 dosya düştü).
V1_EN_BUYUK_BOY = 8
#: GK-VA1: ``kanit_v1`` + değişken argüman kuralı (tanıma makine kodundan).
POLITIKA_KANIT_V2 = "kanit_v2"
#: ``void`` engelinde V1 kuralını uygulayan politikalar.
_V1_POLITIKALARI = (POLITIKA_KANIT_V1, POLITIKA_KANIT_V2)
POLITIKALAR: tuple[str, ...] = (POLITIKA_HEPSI, POLITIKA_KANIT, POLITIKA_KANIT_V1,
                                POLITIKA_KANIT_V2)
#: Bayrak açıkken öntanımlı politika (tasarım §3.1).
OLAGAN_POLITIKA = POLITIKA_KANIT

EYLEM_ISLE = "isle"
EYLEM_GENISLET = "genislet"
EYLEM_ISLENMEZ = "islenmez"

#: İşlenmeme nedenleri (karar işlevinin kendisinin verdikleri; işlenebilirlik nedenleri kayıttan gelir).
NEDEN_TUTARSIZ = "tutarsiz"
NEDEN_DECOMPILE_YOK = "decompile_yok"
#: GK-VA1: değişken argüman kararının nedeni ve tanınan ama işlenmeyen işlevin nedenleri.
NEDEN_DEGISKEN = "degisken_arguman"
NEDEN_DEGISKEN_DEPOLAMA = "degisken_adli_depolama"
NEDEN_DEGISKEN_FP = "degisken_adli_fp"
NEDEN_DEGISKEN_YIGIN = "degisken_adli_yigin"
NEDEN_DEGISKEN_CELISKI = "degisken_adli_celiski"
#: ABI adları (``degisken_arguman.ABI_*`` ile aynı dizgiler; karar işlevi o modüle bağlanmaz).
ABI_APPLE = "apple_arm64"
ABI_AAPCS64 = "aapcs64"
#: AAPCS64'te değişken argümanlı işlevin adlandırılmış genel amaçlı parametre sayısı aralığı.
AAPCS64_EN_AZ_ADLI = 1
AAPCS64_EN_COK_ADLI = 7


@dataclass(frozen=True)
class Cagri:
    """Geçiş 1'de bir işlevin gövdesindeki doğrudan çağrı."""

    hedef: str            # çağrılan işlevin giriş adresi (``str(Address)``)
    arg_n: int            # çağrı noktasındaki argüman sayısı
    donus_okundu: bool    # çağrıdan sonra dönüş yazmacı okunuyor mu
    donus_boy: int = 0    # okunan dönüş değerinin bayt sayısı (CALL çıkışının boyu; okunmuyorsa 0)


@dataclass(frozen=True)
class DegiskenKanit:
    """GK-VA1: ``degisken_arguman.tani``'nın karar işlevine giren kısmı (yalnız sayılar)."""

    abi: str                       # ABI_APPLE | ABI_AAPCS64
    adli_gp: int | None = None     # AAPCS64: k (adlandırılmış genel amaçlı parametre)
    yigin_adli: int | None = None  # Apple: yığındaki adlandırılmış yuva sayısı
    fp_adsiz: bool = True          # AAPCS64: adlandırılmış kayan nokta parametresi izi yok


@dataclass(frozen=True)
class IslevOzeti:
    """Karar işlevinin gördüğü işlev kaydı (yalnız sayılar).

    ``atlama``: işlenebilirlik nedeni (``thunk``, ``dis``, ``yapistirici_blok``,
    ``imza_kaynagi_<kaynak>``); None ise işlenebilir. ``param_n`` None: geçiş 1'de prototip yok
    (decompile hatası ya da zaman aşımı, seri yeniden denemede de).
    """

    adres: str
    param_n: int | None
    varargs: bool = False
    donus_void: bool = False
    atlama: str | None = None
    cagrilar: tuple[Cagri, ...] = ()
    degisken_kanit: DegiskenKanit | None = None   # GK-VA1 (yalnız ``kanit_v2`` doldurur)
    gp_sirali_n: int = 0   # geçiş 1'in baştan kaç parametresi sırayla x0, x1, … yazmacında


@dataclass(frozen=True)
class Karar:
    eylem: str                  # EYLEM_*
    param_n: int | None         # işlenecek parametre sayısı (işlenmezse None)
    donus_isle: bool            # dönüş işlenir mi (void engeli)
    neden: str                  # karar nedeni (sayım anahtarı)
    donus_boy: int | None = None   # V1: dönüş bu boyda ``undefined<boy>`` işlenir (None: geçiş 1'inki)
    okuma_farkli: bool = False     # V1: okuyan çağıranlar farklı boy okuyor (en geniş seçildi)
    degisken: bool = False         # GK-VA1: imza ``...`` ile işlenir (param_n = adlandırılmış sayı)


def cagri_haritasi(ozetler: Iterable[IslevOzeti]) -> dict[str, list[Cagri]]:
    """Çağrılan adresi → o adrese yapılan bütün doğrudan çağrılar (çağıran adres sırasıyla)."""
    harita: dict[str, list[Cagri]] = {}
    for oz in sorted(ozetler, key=lambda o: o.adres):
        for c in oz.cagrilar:
            harita.setdefault(c.hedef, []).append(c)
    return harita


def degisken_karari(oz: IslevOzeti, gelen: list[Cagri]) -> tuple[int | None, str]:
    """GK-VA1: değişken argümanlı tanınan işlevin adlandırılmış sayısı ya da işlenmeme nedeni.

    ``(sayı, NEDEN_DEGISKEN)`` ya da ``(None, neden)``. ``oz.degisken_kanit`` dolu olmalı.
    """
    kanit = oz.degisken_kanit
    d = int(oz.param_n or 0)
    if kanit.abi == ABI_AAPCS64:
        k = kanit.adli_gp
        if k is None or not AAPCS64_EN_AZ_ADLI <= k <= AAPCS64_EN_COK_ADLI:
            return None, NEDEN_DEGISKEN_DEPOLAMA
        if not kanit.fp_adsiz:
            return None, NEDEN_DEGISKEN_FP
        if oz.gp_sirali_n < k:
            return None, NEDEN_DEGISKEN_DEPOLAMA
        return k, NEDEN_DEGISKEN
    if kanit.yigin_adli:
        return None, NEDEN_DEGISKEN_YIGIN
    if oz.gp_sirali_n != d:
        return None, NEDEN_DEGISKEN_DEPOLAMA
    sayilar = {c.arg_n for c in gelen}
    if len(sayilar) == 1 and sayilar != {d}:
        return None, NEDEN_DEGISKEN_CELISKI
    return d, NEDEN_DEGISKEN


def cagri_yeri_karari(adli: int, yuva_n: int, kesin: bool) -> int | None:
    """GK-VA1 (Apple): çağrı yerine özel imzanın parametre sayısı; kanıt kesin değilse None.

    Argüman uydurulmaz: sayı yalnız çağıranın aynı düz akışta giden argüman alanına yazdığı
    bitişik yuvalardan gelir (``degisken_arguman.cagri_yerleri``).
    """
    if not kesin or adli < 0 or yuva_n < 0:
        return None
    return adli + yuva_n


def karar_ver(oz: IslevOzeti, gelen: list[Cagri], politika: str) -> Karar:
    """Tek işlevin kararı. ``gelen``: bu işleve yapılan bütün doğrudan çağrılar."""
    if politika not in POLITIKALAR:
        raise ValueError(f"bilinmeyen politika: {politika!r} (geçerli: {POLITIKALAR})")
    if oz.atlama is not None:
        return Karar(EYLEM_ISLENMEZ, None, False, oz.atlama)
    if oz.param_n is None:
        return Karar(EYLEM_ISLENMEZ, None, False, NEDEN_DECOMPILE_YOK)
    okuyan_boylar = [int(c.donus_boy) for c in gelen if c.donus_okundu]
    donus_isle = not (oz.donus_void and okuyan_boylar)
    v1 = {}
    if (politika in _V1_POLITIKALARI and not donus_isle
            and 0 < max(okuyan_boylar) <= V1_EN_BUYUK_BOY):
        # V1: dönüş, okuyan çağıranların en geniş okumasında undefined<boy> olarak işlenir.
        donus_isle = True
        v1 = {"donus_boy": max(okuyan_boylar), "okuma_farkli": len(set(okuyan_boylar)) > 1}
    d = oz.param_n
    if politika == POLITIKA_KANIT_V2 and oz.degisken_kanit is not None:
        adli, neden = degisken_karari(oz, gelen)
        if adli is None:
            return Karar(EYLEM_ISLENMEZ, None, False, neden)
        return Karar(EYLEM_ISLE, adli, donus_isle, neden, degisken=True, **v1)
    if politika == POLITIKA_HEPSI:
        return Karar(EYLEM_ISLE, d, donus_isle, "hepsi")
    sayilar = [c.arg_n for c in gelen]
    if not sayilar or d >= max(sayilar):
        return Karar(EYLEM_ISLE, d, donus_isle, "tanim_yeter", **v1)
    if not oz.varargs and len(set(sayilar)) == 1:
        return Karar(EYLEM_GENISLET, sayilar[0], donus_isle, "cagiranlar_ortak", **v1)
    return Karar(EYLEM_ISLENMEZ, None, False, NEDEN_TUTARSIZ)


def kararlar(ozetler: Mapping[str, IslevOzeti], politika: str) -> dict[str, Karar]:
    """Bütün işlevlerin kararı; anahtar adres. Sonuç girdinin sırasından bağımsızdır."""
    harita = cagri_haritasi(ozetler.values())
    return {adres: karar_ver(ozetler[adres], harita.get(adres, []), politika)
            for adres in sorted(ozetler)}


def void_engeli_islevleri(ozetler: Mapping[str, IslevOzeti],
                          kararlar_: Mapping[str, Karar]) -> list[dict]:
    """Geçiş 1'in ``void`` bulduğu ve en az bir çağıranın dönüş yazmacını okuduğu işlevler.

    Adres sırasıyla; her biri: adres, karar eylemi, okuyan / bütün çağıran sayısı, okunan boylar
    (bayt; küçükten büyüğe, tekil). Ölçüm kaydıdır (GK-AS2): kararı değiştirmez.
    """
    harita = cagri_haritasi(ozetler.values())
    sonuc = []
    for adres in sorted(ozetler):
        oz = ozetler[adres]
        if not oz.donus_void or oz.atlama is not None or oz.param_n is None:
            continue
        gelen = harita.get(adres, [])
        okuyan = [c for c in gelen if c.donus_okundu]
        if not okuyan:
            continue
        sonuc.append({"adres": adres, "eylem": kararlar_[adres].eylem, "okuyan": len(okuyan),
                      "cagiran": len(gelen),
                      "okuma_boylari": sorted({int(c.donus_boy) for c in okuyan})})
    return sonuc


def sayim(kararlar_: Mapping[str, Karar]) -> dict[str, dict[str, int]]:
    """Eylem ve neden sayımı (``islenen`` / ``genisletilen`` / ``islenmeyen`` nedenine göre)."""
    eylem: dict[str, int] = {}
    neden: dict[str, int] = {}
    donus_engeli = 0
    v1_boy: dict[str, int] = {}
    v1_farkli = 0
    for k in kararlar_.values():
        eylem[k.eylem] = eylem.get(k.eylem, 0) + 1
        if k.eylem == EYLEM_ISLENMEZ:
            neden[k.neden] = neden.get(k.neden, 0) + 1
        elif not k.donus_isle:
            donus_engeli += 1
        elif k.donus_boy is not None:
            v1_boy[str(k.donus_boy)] = v1_boy.get(str(k.donus_boy), 0) + 1
            v1_farkli += k.okuma_farkli
    void = {"donus_islenmedi": donus_engeli}
    if v1_boy:   # yalnız V1 kararı varsa (``kanit`` / ``hepsi`` raporu değişmez)
        void.update({"v1_boyla_islenen": dict(sorted(v1_boy.items())), "v1_okuma_farkli": v1_farkli})
    sonuc = {"eylem": dict(sorted(eylem.items())), "islenmeyen_neden": dict(sorted(neden.items())),
             "void_engeli": void}
    degisken = sum(1 for k in kararlar_.values() if k.degisken)
    if degisken:   # yalnız değişken argüman kararı varsa (``kanit`` / ``kanit_v1`` raporu değişmez)
        sonuc["degisken_islenen"] = degisken
    return sonuc
