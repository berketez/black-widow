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
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

POLITIKA_HEPSI = "hepsi"
POLITIKA_KANIT = "kanit"
POLITIKALAR: tuple[str, ...] = (POLITIKA_HEPSI, POLITIKA_KANIT)
#: Bayrak açıkken öntanımlı politika (tasarım §3.1).
OLAGAN_POLITIKA = POLITIKA_KANIT

EYLEM_ISLE = "isle"
EYLEM_GENISLET = "genislet"
EYLEM_ISLENMEZ = "islenmez"

#: İşlenmeme nedenleri (karar işlevinin kendisinin verdikleri; işlenebilirlik nedenleri kayıttan gelir).
NEDEN_TUTARSIZ = "tutarsiz"
NEDEN_DECOMPILE_YOK = "decompile_yok"


@dataclass(frozen=True)
class Cagri:
    """Geçiş 1'de bir işlevin gövdesindeki doğrudan çağrı."""

    hedef: str            # çağrılan işlevin giriş adresi (``str(Address)``)
    arg_n: int            # çağrı noktasındaki argüman sayısı
    donus_okundu: bool    # çağrıdan sonra dönüş yazmacı okunuyor mu
    donus_boy: int = 0    # okunan dönüş değerinin bayt sayısı (CALL çıkışının boyu; okunmuyorsa 0)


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


@dataclass(frozen=True)
class Karar:
    eylem: str                  # EYLEM_*
    param_n: int | None         # işlenecek parametre sayısı (işlenmezse None)
    donus_isle: bool            # dönüş işlenir mi (void engeli)
    neden: str                  # karar nedeni (sayım anahtarı)


def cagri_haritasi(ozetler: Iterable[IslevOzeti]) -> dict[str, list[Cagri]]:
    """Çağrılan adresi → o adrese yapılan bütün doğrudan çağrılar (çağıran adres sırasıyla)."""
    harita: dict[str, list[Cagri]] = {}
    for oz in sorted(ozetler, key=lambda o: o.adres):
        for c in oz.cagrilar:
            harita.setdefault(c.hedef, []).append(c)
    return harita


def karar_ver(oz: IslevOzeti, gelen: list[Cagri], politika: str) -> Karar:
    """Tek işlevin kararı. ``gelen``: bu işleve yapılan bütün doğrudan çağrılar."""
    if politika not in POLITIKALAR:
        raise ValueError(f"bilinmeyen politika: {politika!r} (geçerli: {POLITIKALAR})")
    if oz.atlama is not None:
        return Karar(EYLEM_ISLENMEZ, None, False, oz.atlama)
    if oz.param_n is None:
        return Karar(EYLEM_ISLENMEZ, None, False, NEDEN_DECOMPILE_YOK)
    donus_isle = not (oz.donus_void and any(c.donus_okundu for c in gelen))
    d = oz.param_n
    if politika == POLITIKA_HEPSI:
        return Karar(EYLEM_ISLE, d, donus_isle, "hepsi")
    sayilar = [c.arg_n for c in gelen]
    if not sayilar or d >= max(sayilar):
        return Karar(EYLEM_ISLE, d, donus_isle, "tanim_yeter")
    if not oz.varargs and len(set(sayilar)) == 1:
        return Karar(EYLEM_GENISLET, sayilar[0], donus_isle, "cagiranlar_ortak")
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
    for k in kararlar_.values():
        eylem[k.eylem] = eylem.get(k.eylem, 0) + 1
        if k.eylem == EYLEM_ISLENMEZ:
            neden[k.neden] = neden.get(k.neden, 0) + 1
        elif not k.donus_isle:
            donus_engeli += 1
    return {"eylem": dict(sorted(eylem.items())), "islenmeyen_neden": dict(sorted(neden.items())),
            "void_engeli": {"donus_islenmedi": donus_engeli}}
