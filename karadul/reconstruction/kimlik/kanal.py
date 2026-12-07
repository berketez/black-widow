"""PK-4 — çapalı başvuru eşleme kanalı (ürün yolu; bayrak arkasında, öntanım kapalı).

Analist sembollü bir başvuru çalışma alanı verdiğinde (``binary_reconstruction.reference_binary``) hedefin jenerik
fonksiyonlarına ad, PK-2'nin çapalı eşleyicisinden gelir (``esleyici.esle``); ``BinaryDiffer`` yerine. Bağlayan
yer ``karadul/pipeline/steps/_feedback_naming_bindiff.py`` (bayrak ``enable_anchored_reference_matching``).

Karar kuralı (KARARLAR A-2, A-13, A-14): aşamanın ölçülmüş kesinliğinin Wilson %95 alt sınırı ≥ ``AD_ESIGI``
ise o aşamanın eşlemeleri **ad** yazar; değilse **kanıt satırı**. Ölçülmüş değerler
``naming_labels.MEASURED_PRE_NAME_PRECISION``'ın ``basvuru:*`` (sürüm bilinmiyor / farklı) ve ``basvuru_esli:*``
(sürüm eşli) satırları (``kimlik/PK-4_on_kayit.md``). Sürüm etiketi PK-9'un ``surum.surum_etiketi``'nden
(program sürümü; ``kimlik/PK-9.md``): iki taraf okunup aynıysa ad kaydında ``basvuru_surumu_farkli_olabilir: false``;
okunamazsa ``VersionDetector``'ın kitaplık sürümü künyede kalır. Ölçülmüş satır seçimi (``esli``) yalnız çağıranın
doğrulamasıyla değişir: öntanımda tutucu satırlar.

Ad aileleri, tek adaylar ve belirsizlik kapısında kalan en iyi aday ad haritasına GİRMEZ: kanıt satırıdır
(``reference_evidence``; PK-1'in bölümü). Başvuru adı jenerikse (``FUN_…``) ad aktarılmaz.

"Bilinen ad" ölçüm tanımıyla (``olgu.jenerik_ad``; PK-2 notu 5): sorgunun Ghidra'nın adlandırdığı (jenerik olmayan)
fonksiyonuna ad yazılmaz. Ürünün ``_is_unnamed`` tanımıyla farkı bağlayan adımda sayılır (birleştirme yok).

Saf modül: dosya okur (iki çalışma alanının ``static/`` dizini ve ikililer), yazmaz.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from karadul.core.naming_labels import AD_ESIGI, MEASURED_PRE_NAME_PRECISION
from karadul.reconstruction.kimlik import ad_ailesi as _aile
from karadul.reconstruction.kimlik import esleyici as _es
from karadul.reconstruction.kimlik import olgu as _olgu
from karadul.reconstruction.kimlik import surum as _surum
from karadul.reconstruction.tarif.baglama import wilson

# ---- durum sözlüğü (P-S1: ``tamam`` / ``veri_yok``) ----
DURUM_TAMAM = "tamam"
DURUM_VERI_YOK = "veri_yok"

# Tablo yuvası kanıtının durumu (``TUTUCU_V2`` ister; okunamazsa ``TUTUCU``'ya iner, sessiz değil)
TABLO_TAMAM = "tamam"
TABLO_ARAC_YOK = "arac_yok"
TABLO_DESTEKLENMIYOR = "desteklenmiyor"

# ---- sürüm durumu ----
SURUM_ESLI = "esli"
SURUM_FARKLI = "farkli"
SURUM_BILINMIYOR = "bilinmiyor"

# ---- yöntem adları (``bindiff_confidence_map``'teki üçüncü alan; birleştiricide kaynak ``bindiff_<yöntem>``) ----
YONTEM_DIZGI = "basvuru_dizgi"
YONTEM_YAYILIM = "basvuru_yayilim"
YONTEM_ESLI_DIZGI = "basvuru_esli_dizgi"
YONTEM_ESLI_YAYILIM = "basvuru_esli_yayilim"

# Yöntem → ölçülmüş güven satırı (``naming_labels.MEASURED_PRE_NAME_PRECISION`` anahtarı)
YONTEM_KANALI: dict[str, str] = {
    YONTEM_DIZGI: "basvuru:dizgi",
    YONTEM_YAYILIM: "basvuru:yayilim",
    YONTEM_ESLI_DIZGI: "basvuru_esli:dizgi",
    YONTEM_ESLI_YAYILIM: "basvuru_esli:yayilim",
}

# Aşama → yöntem (sürüm durumuna göre); ad çapası (``ASAMA_AD``) yeni ad değildir, yazılmaz
_ASAMA_YONTEMI: dict[tuple[str, bool], str] = {
    (_es.ASAMA_DIZGI, False): YONTEM_DIZGI,
    (_es.ASAMA_YAYILIM, False): YONTEM_YAYILIM,
    (_es.ASAMA_DIZGI, True): YONTEM_ESLI_DIZGI,
    (_es.ASAMA_YAYILIM, True): YONTEM_ESLI_YAYILIM,
}

# Kanıt satırı türleri ve nedenleri
KANIT_AILE = "aile"
KANIT_TEK_ADAY = "tek_aday"
KANIT_KAPIDA = "kapida_kalan"
KANIT_ESIK_ALTI = "esik_alti"
NEDEN_AILE = "ad_ailesi"
NEDEN_KARSILIKLILIK = "karsiliklilik"
NEDEN_BELIRSIZLIK = "belirsizlik_kapisi"
NEDEN_ESIK = "esik_alti_kesinlik"

KAYNAK = "basvuru"

# ``static/`` dizininde eşleyicinin okuduğu dosyalar (``olgu.calisma_alanindan``)
GEREKLI_DOSYALAR = ("ghidra_functions.json", "ghidra_call_graph.json", "ghidra_strings.json",
                    "ghidra_xrefs.json", "ghidra_cfg.json")


def yontem_sayimi(yontem: Optional[str]) -> Optional[tuple[int, int]]:
    """Yöntemin ölçülmüş (doğru, ad verilen) sayısı; ölçülmemişse ``None``."""
    kanal = YONTEM_KANALI.get(yontem) if yontem else None
    satir = MEASURED_PRE_NAME_PRECISION.get(kanal) if kanal else None
    return (satir[0], satir[1]) if satir else None


def yontem_guveni(yontem: Optional[str]) -> Optional[float]:
    """Yöntemin güveni: ölçülmüş satırın Wilson alt sınırı (tablodaki değer); ölçülmemişse ``None``."""
    kanal = YONTEM_KANALI.get(yontem) if yontem else None
    satir = MEASURED_PRE_NAME_PRECISION.get(kanal) if kanal else None
    return satir[2] if satir else None


def yontem_ad_yazar(yontem: Optional[str]) -> bool:
    """Karar kuralı: ölçülmüş Wilson alt sınırı (yuvarlamasız) ≥ ``AD_ESIGI``; ölçülmemiş yöntem ``False``."""
    sayim = yontem_sayimi(yontem)
    return sayim is not None and wilson(*sayim)[0] >= AD_ESIGI


def surum_durumu(hedef: Optional[str], basvuru: Optional[str], esli: bool = False) -> str:
    """Sürüm durumu. ``esli`` yalnız çağıran program sürümünü doğruladıysa (PK-9) verilir; iki tarafın dizgisi
    varsa ve farklıysa ``farkli``; aksi hâlde ``bilinmiyor`` (aynı dizgi program sürümünün kanıtı sayılmaz)."""
    if esli:
        return SURUM_ESLI
    if hedef and basvuru and hedef != basvuru:
        return SURUM_FARKLI
    return SURUM_BILINMIYOR


def basvuru_konumu(reference_binary: Path | str) -> tuple[Optional[Path], Optional[Path], str]:
    """``reference_binary``'den başvurunun ``static/`` dizini ve ikilisi: (static, ikili, neden).

    - Çalışma alanının ``raw/<ad>`` yolu → ``../static``;
    - değilse bugünkü düzen: ikilinin yanındaki Ghidra JSON'ları (``static`` = ikilinin dizini).
    Gerekli dosyalardan biri yoksa ``static`` ``None``, neden eksik dosyaları sayar.
    """
    yol = Path(reference_binary)
    adaylar = []
    if yol.parent.name == "raw":
        adaylar.append(yol.parent.parent / "static")
    adaylar.append(yol.parent)
    for st in adaylar:
        if (st / GEREKLI_DOSYALAR[0]).is_file():
            eksik = [d for d in GEREKLI_DOSYALAR if not (st / d).is_file()]
            if eksik:
                return None, None, f"eksik: {','.join(eksik)} ({st})"
            return st, (yol if yol.is_file() else None), ""
    return None, None, f"static_yok: {yol}"


@dataclass
class KanalAdi:
    anahtar: str          # hedefteki Ghidra adı (``FUN_…``); ad haritasının anahtarı
    adres: int
    ad: str               # başvurudaki ad (normalleştirilmiş)
    asama: str
    yontem: str
    guven: Optional[float]
    tur: int


@dataclass
class KanalSonucu:
    durum: str
    neden: str = ""
    adlar: list[KanalAdi] = field(default_factory=list)
    kanitlar: list[dict[str, Any]] = field(default_factory=list)
    sayaclar: dict[str, Any] = field(default_factory=dict)
    kunye: dict[str, Any] = field(default_factory=dict)


def _tablo_kaniti(Q: _olgu.IkiliOlgusu, R: _olgu.IkiliOlgusu) -> str:
    """İki tarafın tablo yuvası okumasını dener; ikisi de ``tamam`` ise ``tamam``, değilse nedeni."""
    for o in (Q, R):
        _olgu.yuva_komsulari(o)
        if o.yuva_durumu != _olgu.YUVA_TAMAM:
            if o.yuva_durumu == _olgu.YUVA_IKILI_YOK:
                return f"{TABLO_ARAC_YOK}: {o.kimlik} ikili_yok"
            return f"{TABLO_DESTEKLENMIYOR}: {o.kimlik} {o.yuva_durumu}"
    return TABLO_TAMAM


def _kanit(tur: str, neden: str, anahtar: str, adres: int, **ek: Any) -> dict[str, Any]:
    satir: dict[str, Any] = {"kaynak": KAYNAK, "tur": tur, "anahtar": anahtar, "adres": f"0x{adres:x}",
                             "nedenler": [neden]}
    satir.update(ek)
    return satir


def basvuru_esle(hedef_static: Path | str, hedef_ikili: Optional[Path | str], basvuru_static: Path | str,
                 basvuru_ikili: Optional[Path | str], nokta: _es.Param = _es.TUTUCU_V2, *,
                 surum_esli: bool = False, hedef_surum: Optional[str] = None,
                 basvuru_surum: Optional[str] = None) -> KanalSonucu:
    """Hedef ↔ başvuru çapalı eşlemesi → kanal sonucu (adlar, kanıt satırları, sayaçlar, künye).

    Eşleme ``esleyici.esle`` (``nokta`` öntanımı ``TUTUCU_V2``); tablo yuvası okunamazsa ``TUTUCU``'ya iner ve
    künyede ``tablo_kaniti`` nedeni yazar.
    """
    hs, bs = Path(hedef_static), Path(basvuru_static)
    for st, ad in ((hs, "hedef"), (bs, "basvuru")):
        eksik = [d for d in GEREKLI_DOSYALAR if not (st / d).is_file()]
        if eksik:
            return KanalSonucu(DURUM_VERI_YOK, f"{ad} eksik: {','.join(eksik)}")
    Q = _olgu.calisma_alanindan(hs, Path(hedef_ikili) if hedef_ikili else None, kimlik="hedef")
    R = _olgu.calisma_alanindan(bs, Path(basvuru_ikili) if basvuru_ikili else None, kimlik="basvuru")

    p = nokta
    tablo = "kullanilmiyor"
    if "t" in p.turler or "k" in p.turler:
        tablo = _tablo_kaniti(Q, R)
        if tablo != TABLO_TAMAM:
            p = _es.TUTUCU
    s = _es.esle(Q, R, p)

    # PK-9: iki tarafın PROGRAM sürümü (Ghidra dizgileri + ikilinin C dizgileri). Okunduysa künyedeki sürüm
    # dizgileri program sürümüdür (VersionDetector'ın kitaplık sürümünün yerine); okunamadıysa eski davranış.
    # Yalnız etiket: ``esli`` (ölçülmüş satır seçimi, dolayısıyla güven) DEĞİŞMEZ — o çağıranın doğrulamasıdır.
    pk9 = _surum.surum_etiketi(hs, Q.ikili_yolu, bs, R.ikili_yolu)
    if pk9["hukum"] != _surum.BILINMIYOR:
        hedef_surum, basvuru_surum = pk9["hedef"]["surum"], pk9["basvuru"]["surum"]
    surum = surum_durumu(hedef_surum, basvuru_surum, surum_esli)
    esli = surum == SURUM_ESLI
    say: dict[str, Any] = {"esleme": len(s.esler), "tur": s.tur_sayisi,
                           "asama": {_es.ASAMA_AD: 0, _es.ASAMA_DIZGI: 0, _es.ASAMA_YAYILIM: 0},
                           "ad": 0, "bilinen_sorgu": 0, "basvuru_adi_jenerik": 0, "esik_alti": 0,
                           "aile": 0, "tek_aday": 0, "kapida_kalan": 0, "yinelenen_ad": 0}
    out = KanalSonucu(DURUM_TAMAM, sayaclar=say)
    gorulen_ad: dict[str, int] = {}
    for q in sorted(s.esler):
        e = s.esler[q]
        say["asama"][e.asama] = say["asama"].get(e.asama, 0) + 1
        if e.asama == _es.ASAMA_AD:
            continue                       # ad çapası: sorgu zaten adlı
        fq = Q.fonk[q]
        if fq.bilinen:
            say["bilinen_sorgu"] += 1      # Ghidra'nın adlandırdığı fonksiyona ad yazılmaz
            continue
        adlar = R.fonk[e.r].adlar
        if not adlar:
            say["basvuru_adi_jenerik"] += 1
            continue
        yontem = _ASAMA_YONTEMI[(e.asama, esli)]
        if not yontem_ad_yazar(yontem):
            say["esik_alti"] += 1
            out.kanitlar.append(_kanit(KANIT_ESIK_ALTI, NEDEN_ESIK, fq.ghidra_adi, q, ozgun_ad=adlar[0],
                                       yontem=yontem, puan=round(e.puan, 4)))
            continue
        ad = adlar[0]
        gorulen_ad[ad] = gorulen_ad.get(ad, 0) + 1
        out.adlar.append(KanalAdi(fq.ghidra_adi, q, ad, e.asama, yontem, yontem_guveni(yontem), e.tur))
    say["yinelenen_ad"] = sum(n - 1 for n in gorulen_ad.values() if n > 1)
    say["ad"] = len(out.adlar)

    # Kapıda kalanlar: aile (≥ 2 üye) / tek aday / en iyi aday — hepsi kanıt satırı, ad değil
    aile = _aile.aileler(Q, R, s)
    for q in sorted(s.adaylar):
        fq = Q.fonk[q]
        if fq.bilinen:
            continue
        a = aile.get(q)
        if a is not None and a.tek_aday:
            say["tek_aday"] += 1
            out.kanitlar.append(_kanit(KANIT_TEK_ADAY, NEDEN_KARSILIKLILIK, fq.ghidra_adi, q,
                                       ozgun_ad=a.adlar[0]))
        elif a is not None:
            say["aile"] += 1
            out.kanitlar.append(_kanit(KANIT_AILE, NEDEN_AILE, fq.ghidra_adi, q, ozgun_ad=None,
                                       adlar=list(a.adlar), onek=a.onek, sonek=a.sonek, uye_sayisi=a.boy))
        else:
            liste = s.adaylar[q]
            puan, _m, r = liste[0]
            if not R.fonk[r].adlar:
                continue
            say["kapida_kalan"] += 1
            out.kanitlar.append(_kanit(KANIT_KAPIDA, NEDEN_BELIRSIZLIK, fq.ghidra_adi, q,
                                       ozgun_ad=R.fonk[r].adlar[0], puan=round(puan, 4),
                                       ikinci=round(liste[1][0], 4) if len(liste) > 1 else 0.0))

    out.kunye = {"hedef": Q.kunye, "basvuru": R.kunye, "nokta": _nokta_adi(p), "istenen_nokta": _nokta_adi(nokta),
                 "tablo_kaniti": tablo, "surum": {"durum": surum, "hedef": hedef_surum, "basvuru": basvuru_surum},
                 "surum_pk9": pk9,
                 # PK-9 iki tarafın program sürümünü okuyup AYNI dediyse etiket düşer (ad kaydında "başvurunun
                 # sürümündeki ad" uyarısı gerekmez); okunamazsa ya da farklıysa eskisi gibi ``true``
                 "basvuru_surumu_farkli_olabilir": not esli and pk9["hukum"] != _surum.AYNI}
    return out


def _nokta_adi(p: _es.Param) -> str:
    for ad, q in _es.NOKTALAR.items():
        if q == p:
            return ad
    return "ozel"
