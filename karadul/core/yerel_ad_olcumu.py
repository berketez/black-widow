"""GK-AD4 (PLAN B-3; KARARLAR A-13, A-14, A-50 madde 3): yerel değişken / parametre adlarının
ölçülmüş isabet tablosu, karar kuralı ve öneri satırı.

Bayrak ``analysis.yerel_ad_esigi``:

* ``kapali`` (öntanım): bugünkü davranış; bu modülün hiçbir işlevi çağrılmaz, çıktı bayt eşit.
* ``a14``: bir yerel / parametre adı koda ancak ölçülmüş satırı A-14'ü sağlıyorsa yazılır (Wilson
  %95 alt sınırı ≥ ``AD_ESIGI`` ve ≥ ``A14_EN_AZ_PROGRAM`` bağımsız program). Sağlamayan ad koda
  yazılmaz; işlevin belge bloğuna **öneri satırı** olarak iner (kanal, ölçülen isabet). Kodda
  Ghidra'nın yansız adı kalır. Ad silinmez, yeri değişir (A-50).

Karar kuralı TABLODAN hesaplanır; "şu kanal kapalı" diye elle liste yoktur. Bir kanal yarın eşiği
geçerse (ya da yeni bir kanıt koşulu yeni bir satır getirirse) tabloya satır eklemek yeter.

Tablo kaynağı: GK-AD2 (``docs/arge/2026-11-19_mythos/gerikurma/GK-AD2.md`` §3 kanal tablosu ve §4
uzlaşma tablosu; birleşik 7 bağımsız program: Debian 6 + redis; değişken = DWARF'la eşlenen bağ;
gevşek ölçüt; sayımın ham hâli ``GKAD2/ozet/tam1/uzlasma_tam1.json``). Satır anahtarı:

* kanal satırı ``kanal:<strateji>`` (adın kanalı; bileşim satırı yoksa bu kullanılır);
* bileşim satırı ``<sınıf>:<k1>+<k2>`` ya da ``tek:<k>`` (GK-AD2 ``bilesim_etiketi`` biçimi).

Değer: (doğru, n, bağımsız program sayısı). Wilson alt sınırı tabloya YAZILMAZ, ``baglama.wilson``
ile hesaplanır (tek tanım). Tabloda olmayan satır ölçülmemiştir: ad koda yazılmaz.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from karadul.core.naming_labels import A14_EN_AZ_PROGRAM, AD_ESIGI

# --- bayrak ---------------------------------------------------------------------------------
YEREL_AD_ESIGI_KAPALI = "kapali"
YEREL_AD_ESIGI_A14 = "a14"
YEREL_AD_ESIGI_KIPLERI: tuple[str, ...] = (YEREL_AD_ESIGI_KAPALI, YEREL_AD_ESIGI_A14)


def yerel_ad_esigi_kipi(config: Any) -> str:
    """Ayardaki kip (``config.analysis.yerel_ad_esigi``); alan yoksa ``kapali``.

    Bilinmeyen dizgi açık hata verir (sessizce kapalıya düşmez). Dizgi olmayan değer (sınama
    taklidi ``Mock`` ayarı) alan yokmuş gibi ``kapali`` sayılır.
    """
    kip = getattr(getattr(config, "analysis", None), "yerel_ad_esigi", YEREL_AD_ESIGI_KAPALI)
    if not isinstance(kip, str):
        return YEREL_AD_ESIGI_KAPALI
    if kip not in YEREL_AD_ESIGI_KIPLERI:
        raise ValueError(
            f"analysis.yerel_ad_esigi: bilinmeyen değer {kip!r} (geçerli: {YEREL_AD_ESIGI_KIPLERI})")
    return str(kip)


# --- ölçülmüş tablo ---------------------------------------------------------------------------
TUR_PARAM = "param"
TUR_YEREL = "yerel"
_PARAM_ADI = re.compile(r"^param_\d+$")

YEREL_AD_OLCUM_KAYNAGI = (
    "docs/arge/2026-11-19_mythos/gerikurma/GK-AD2.md §3-§4 (birleşik 7 program; 0d4634c5; 2026-12-03)")

#: (tür, satır anahtarı) → (doğru, n, bağımsız program sayısı). Kaynak: ``YEREL_AD_OLCUM_KAYNAGI``.
YEREL_AD_OLCUMU: dict[tuple[str, str], tuple[int, int, int]] = {
    # kanal satırları (GK-AD2 §3; R2 c_namer, R1 semantic_namer)
    (TUR_PARAM, "kanal:api_param"): (156, 832, 7),
    (TUR_YEREL, "kanal:api_param"): (31, 190, 7),
    (TUR_PARAM, "kanal:passthrough"): (85, 537, 7),
    # R1 yayılımı: yalnız a14'te öneriye iner ve a14'te R1-K2 K2a ile ölçüldü (R1-K2 §10, Debian 7:
    # 53 / 408, %13,0); bayrak kapalı popülasyonun değeri (GK-AD2: 74 / 1 135, %6,5) belge bloğunda
    # gösterilen popülasyonun değeri değildi (B2I2 kapsama aldı; R1-K2 "kalan" (1)).
    (TUR_PARAM, "kanal:call_graph_propagation"): (53, 408, 7),
    (TUR_PARAM, "kanal:body_param"): (565, 8425, 7),
    (TUR_YEREL, "kanal:dataflow"): (22, 407, 7),
    (TUR_PARAM, "kanal:type_heuristic"): (5, 70, 7),
    (TUR_YEREL, "kanal:local_var"): (57, 3774, 7),
    (TUR_PARAM, "kanal:call_context"): (0, 6, 3),
    # bileşim satırları (GK-AD2 §4; R2 adayları)
    (TUR_PARAM, "ayni_ad:api_param+body_param"): (9, 9, 4),
    (TUR_PARAM, "ayni_rol:api_param+body_param"): (4, 5, 1),
    (TUR_PARAM, "celiski:api_param+body_param"): (69, 671, 7),
    (TUR_PARAM, "tek:api_param"): (74, 147, 7),
    (TUR_PARAM, "tek:body_param"): (565, 8425, 7),
    (TUR_PARAM, "tek:passthrough"): (85, 537, 7),
    (TUR_YEREL, "ayni_ad:api_param+dataflow"): (2, 7, 4),
    (TUR_YEREL, "ayni_ad:dataflow+local_var"): (0, 4, 2),
    (TUR_YEREL, "ayni_rol:api_param+dataflow"): (2, 2, 1),
    (TUR_YEREL, "ayni_rol:dataflow+local_var"): (1, 351, 6),
    (TUR_YEREL, "celiski:api_param+dataflow"): (9, 150, 7),
    (TUR_YEREL, "celiski:dataflow+local_var"): (23, 1838, 7),
    (TUR_YEREL, "tek:api_param"): (18, 31, 6),
    (TUR_YEREL, "tek:dataflow"): (22, 377, 7),
    (TUR_YEREL, "tek:local_var"): (33, 1611, 7),
}

SINIF_TEK = "tek"
SINIF_AYNI_AD = "ayni_ad"
SINIF_CELISKI = "celiski"


def ad_turu(ghidra_adi: str) -> str:
    """Ghidra adından tür: ``param_N`` → ``param``; öbürü ``yerel`` (``ad_bagi_olc.tur`` ile aynı)."""
    return TUR_PARAM if _PARAM_ADI.match(ghidra_adi or "") else TUR_YEREL


def wilson_alt(dogru: int, n: int) -> Optional[float]:
    """Wilson %95 alt sınırı (``baglama.wilson``; tek tanım); n = 0 → ``None``."""
    if n <= 0:
        return None
    from karadul.reconstruction.tarif.baglama import wilson
    return wilson(dogru, n)[0]


def satir_gecer(satir: Optional[tuple[int, int, int]]) -> bool:
    """A-14: Wilson alt ≥ ``AD_ESIGI`` ve ≥ ``A14_EN_AZ_PROGRAM`` program; satır yoksa ``False``."""
    if not satir:
        return False
    dogru, n, program = satir
    alt = wilson_alt(dogru, n)
    return alt is not None and alt >= AD_ESIGI and program >= A14_EN_AZ_PROGRAM


def aday_kanallari(adaylar: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """[(strateji, ad)] güven sırasında → strateji başına ilk aday (GK-AD2 ``aday_listesi``)."""
    gorulen: set[str] = set()
    cikti: list[tuple[str, str]] = []
    for strateji, ad in adaylar:
        if not strateji or not ad or strateji in gorulen:
            continue
        gorulen.add(strateji)
        cikti.append((str(strateji), str(ad)))
    return cikti


def uzlasma_sinifi(adaylar: list[tuple[str, str]]) -> tuple[str, tuple[str, ...]]:
    """Strateji başına adaylar (kazanan önce) → (sınıf, kanallar).

    ``tek``: tek strateji; ``ayni_ad``: kazananın adını başka bir strateji de veriyor (yalnız eşler);
    ``celiski``: başka strateji farklı ad veriyor. Ürün "aynı rol"ü hesaplayamaz (gevşek ölçüt GT
    ister): o durum ``celiski`` sayılır.
    """
    if not adaylar:
        return SINIF_TEK, ()
    if len(adaylar) == 1:
        return SINIF_TEK, (adaylar[0][0],)
    for i, (s0, a0) in enumerate(adaylar):
        grup = [s0] + [s for j, (s, a) in enumerate(adaylar) if j != i and a == a0]
        if len(grup) > 1:
            return SINIF_AYNI_AD, tuple(sorted(grup))
    return SINIF_CELISKI, tuple(sorted(s for s, _a in adaylar))


def olcum_satiri(tur: str, kanal: str, sinif: str = SINIF_TEK,
                 kanallar: tuple[str, ...] = ()) -> tuple[Optional[str], Optional[tuple[int, int, int]]]:
    """Adın ölçülmüş satırı: önce bileşim satırı, yoksa kanal satırı; yoksa (None, None)."""
    if kanallar:
        anahtar = f"{sinif}:{'+'.join(kanallar)}"
        satir = YEREL_AD_OLCUMU.get((tur, anahtar))
        if satir is not None:
            return anahtar, satir
    anahtar = f"kanal:{kanal}"
    satir = YEREL_AD_OLCUMU.get((tur, anahtar))
    return (anahtar, satir) if satir is not None else (None, None)


def yazim_karari(tur: str, kanal: str, sinif: str = SINIF_TEK,
                 kanallar: tuple[str, ...] = ()) -> dict[str, Any]:
    """Tek adın kararı: ``yazim`` (``kod`` | ``oneri``), satır anahtarı, doğru, n, Wilson alt."""
    anahtar, satir = olcum_satiri(tur, kanal, sinif, kanallar)
    kayit: dict[str, Any] = {"yazim": YAZIM_KOD if satir_gecer(satir) else YAZIM_ONERI,
                             "olcum_satiri": anahtar}
    if satir is not None:
        dogru, n, program = satir
        alt = wilson_alt(dogru, n)
        kayit.update({"dogru": dogru, "n": n, "program": program,
                      "wilson_alt": None if alt is None else round(alt, 4)})
    return kayit


# --- köken kaydı ve öneri dosyası -------------------------------------------------------------
YAZIM_ALANI = "yazim"
YAZIM_KOD = "kod"
YAZIM_ONERI = "oneri"
#: c_namer'ın çıktı dizinine (``naming_map.json``'ın yanına) yazdığı öneri dosyası (yalnız ``a14``).
ONERI_DOSYASI = "yerel_ad_onerileri.json"
#: R1'in (``semantic_namer``) ``param_naming_map.json``'ın yanına yazdığı öneri dosyası.
ONERI_DOSYASI_R1 = "yerel_ad_onerileri_r1.json"
ONERI_SEMASI = "karadul.yerel_ad_onerileri"
ONERI_SEMA_SURUMU = 1

#: Belge bloğunda işlev başına öneri satırı üst sınırı. Gerekçe (ölçüldü; ``GK-AD4_on_kayit.md``):
#: bayrak kapalı üründe işlev başına koda yazılan yerel / parametre adı (Debian 7, 4 080 işlev)
#: ortanca 4, p95 23, en çok 80; 24'te sınırı aşan işlev %4,7, kesilen satır %8,3. Kesilen
#: satırlar isabeti en düşük olanlardır; tam liste öneri dosyasında ve köken kaydında durur.
ONERI_UST_SINIRI = 24


def oneri_kaydi(ghidra_adi: str, ad: str, kanal: str, karar: Mapping[str, Any],
                rakip: Optional[tuple[str, str]] = None, sinif: str = SINIF_TEK) -> dict[str, Any]:
    """Öneri dosyasındaki tek kayıt."""
    kayit: dict[str, Any] = {"ghidra_adi": ghidra_adi, "ad": ad, "kanal": kanal, "sinif": sinif,
                             "olcum_satiri": karar.get("olcum_satiri")}
    for alan in ("dogru", "n", "wilson_alt"):
        if alan in karar:
            kayit[alan] = karar[alan]
    if rakip is not None:
        kayit["rakip_ad"], kayit["rakip_kanal"] = rakip[1], rakip[0]
    return kayit


def oneri_dosyasi_yaz(yol: Path, uretici: str, islevler: Mapping[str, list[dict[str, Any]]],
                      islenen: Iterable[str]) -> None:
    """Öneri dosyasını yaz (belirlenimci: anahtarlar sıralı). ``islenen``: bu koşuda işlenen
    dosya adları (uzantısız; yinelemede önceki listenin yerine geçer, boş liste dahil)."""
    veri = {"schema": ONERI_SEMASI, "schema_version": ONERI_SEMA_SURUMU, "uretici": uretici,
            "kaynak": YEREL_AD_OLCUM_KAYNAGI, "islenen": sorted(set(islenen)),
            "islevler": {k: list(v) for k, v in sorted(islevler.items()) if v}}
    yol.write_text(json.dumps(veri, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")


def _iterasyon_sirasi(yol: Path) -> int:
    ek = yol.name[len("src_iter"):]
    return int(ek) if ek.isdigit() else -1


def onerileri_topla(reconstructed_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """Belge bloğunun okuduğu öneriler: dosya adı (uzantısız) → öneri listesi.

    c_namer: ``src`` sonra artan ``src_iterN`` (çıktı biçimlendiricisinin sırası); her yinelemede
    işlenen dosyanın listesi öncekinin yerine geçer. R1 (``yerel_ad_onerileri_r1.json``) aynı
    işlevin listesine eklenir; aynı Ghidra adına iki öneri gelirse ikisi de kalır.
    """
    sonuc: dict[str, list[dict[str, Any]]] = {}
    dizinler = [reconstructed_dir / "src"] + sorted(
        (d for d in reconstructed_dir.glob("src_iter*") if _iterasyon_sirasi(d) >= 0),
        key=_iterasyon_sirasi)
    for d in dizinler:
        veri = _oku(d / ONERI_DOSYASI)
        if veri is None:
            continue
        islevler = veri.get("islevler") or {}
        for kok in veri.get("islenen") or []:
            sonuc[kok] = list(islevler.get(kok) or [])
    r1 = _oku(reconstructed_dir / ONERI_DOSYASI_R1)
    if r1 is not None:
        for kok, liste in sorted((r1.get("islevler") or {}).items()):
            sonuc.setdefault(kok, []).extend(liste)
    return {k: v for k, v in sonuc.items() if v}


def r2_oneri_haritasi(reconstructed_dir: Path) -> dict[str, dict[str, dict[str, Any]]]:
    """R1-K: c_namer'ın (R2) öneri kayıtları, dosya adı (uzantısız) → Ghidra adı → kayıt.

    Yalnız okur. Yineleme kuralı ``onerileri_topla``'nınkiyle aynıdır (``src`` sonra artan
    ``src_iterN``; işlenen dosyanın listesi öncekinin yerine geçer): R1'in yayılımı belge
    bloğunun gösterdiği R2 önerisini okur. R1'in kendi dosyası (``ONERI_DOSYASI_R1``) okunmaz.
    c_namer'da (işlev, Ghidra adı) tekildir; yine de aynı Ghidra adına ikinci kayıt gelirse ilki
    kalır (dosyadaki sıra).
    """
    sonuc: dict[str, dict[str, dict[str, Any]]] = {}
    dizinler = [reconstructed_dir / "src"] + sorted(
        (d for d in reconstructed_dir.glob("src_iter*") if _iterasyon_sirasi(d) >= 0),
        key=_iterasyon_sirasi)
    for d in dizinler:
        veri = _oku(d / ONERI_DOSYASI)
        if veri is None:
            continue
        islevler = veri.get("islevler") or {}
        for kok in veri.get("islenen") or []:
            harita: dict[str, dict[str, Any]] = {}
            for kayit in islevler.get(kok) or []:
                if isinstance(kayit, dict) and kayit.get("ghidra_adi") and kayit.get("ad"):
                    harita.setdefault(str(kayit["ghidra_adi"]), kayit)
            sonuc[kok] = harita
    return {k: v for k, v in sonuc.items() if v}


def _oku(yol: Path) -> Optional[dict[str, Any]]:
    if not yol.is_file():
        return None
    try:
        veri = json.loads(yol.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return veri if isinstance(veri, dict) and veri.get("schema") == ONERI_SEMASI else None


_DOGAL = re.compile(r"(\d+)")


def _dogal_anahtar(ad: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in _DOGAL.split(ad or ""))


def _isabet_metni(kayit: Mapping[str, Any]) -> str:
    dogru, n = kayit.get("dogru"), kayit.get("n")
    if not isinstance(dogru, int) or not isinstance(n, int) or n <= 0:
        return "ölçülmedi"
    yuzde = f"{100.0 * dogru / n:.1f}".replace(".", ",")
    return f"%{yuzde} ({dogru} / {n})"


def _oneri_sirasi(kayit: Mapping[str, Any]) -> tuple:
    dogru, n = kayit.get("dogru"), kayit.get("n")
    oran = dogru / n if isinstance(dogru, int) and isinstance(n, int) and n > 0 else -1.0
    return (-oran, _dogal_anahtar(str(kayit.get("ghidra_adi", ""))), str(kayit.get("ad", "")),
            str(kayit.get("kanal", "")))


def oneri_satirlari(oneriler: Iterable[Mapping[str, Any]],
                    ust_sinir: int = ONERI_UST_SINIRI) -> list[str]:
    """Belge bloğu alanları (``@oneri …``): ölçülen isabet azalan, eşitlikte Ghidra adı (doğal
    sıra); en çok ``ust_sinir`` satır, aşanında ``… N öneri daha`` satırı."""
    sirali = sorted(oneriler, key=_oneri_sirasi)
    satirlar: list[str] = []
    for kayit in sirali[:max(0, ust_sinir)]:
        metin = (f"@oneri {kayit.get('ghidra_adi')} -> {kayit.get('ad')} "
                 f"(kanal {kayit.get('kanal')}, ölçülen isabet {_isabet_metni(kayit)}")
        if kayit.get("rakip_ad"):
            metin += f"; çelişkili: {kayit['rakip_ad']} ({kayit.get('rakip_kanal')})"
        satirlar.append(metin + ")")
    kalan = len(sirali) - len(satirlar)
    if kalan > 0:
        satirlar.append(f"@oneri … {kalan} öneri daha (tam liste: {ONERI_DOSYASI})")
    return satirlar
