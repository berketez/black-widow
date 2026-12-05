"""Ürünün koda yazdığı SON işlev adı: koddaki tanım adı (PK-4b; yöntem PK-4'ün ``kod_adi_olc.py``'sinden).

Neden: ``urun_olc`` adları ``reconstructed/src/naming_map.json``'dan (Faz 2'nin İLK yinelemesinde c_namer'ın
haritası) okuyordu. Birleştiricinin uyguladığı adlar (BinDiff / başvuru eşleme) o haritada yok ama koda
gidiyor; sonraki yinelemelerin haritaları da ilk haritada yok. Ürünün kullanıcıya verdiği kod "son ad"dır.

Tanım (ön kayıt ``docs/arge/2026-11-19_mythos/kimlik/PK-4b_on_kayit.md`` §1):

- Koşunun çıktı dizini ``<ikili dizini>/out`` (``urun_kos`` / kol düzeni: çalışma alanı
  ``<ikili dizini>/ws/workspaces/<ad>/<zaman>``). Adres → dosya ``out/src/function_index.json``'dan.
- Dosyanın tanım adı (``tanim_adi``): ilk tek başına ``{`` satırından önceki imza bloğundaki (en çok
  ``IMZA_SATIR_SINIRI`` dolu satır; yorum / önişlemci satırında ya da ``*/``, ``;``, ``}`` ile biten satırda
  durur; çok satırlı imza birleştirilir) ilk ``ad(``. Bulunamazsa işlev ölçüye girmez, ``tanim_bulunamadi``
  sayılır (ad uydurulmaz).
- Birleşik dosyadaki işlevler (``birlesik``: içe aktarım thunk'ları) ve dosyası olmayan kayıtlar ölçüye
  girmez; ayrı sayılır.
- Anahtar ``FUN_<adres:08x>`` (c_namer'ın yer tutucu anahtarıyla aynı biçim); hüküm ``urun_olc.degerlendir_elf``
  ile verilir (aynı GT, nüfus ve atlama kuralları).

Köken kaydı (etiket, kanal; karar ölçüsü değil, kırılım): adın ilk göründüğü kayıt, sırayla c_namer
katmanı (``src``, ``src_iter1``, …; o katmanın haritasındaki ad = kod adı ise o katmanın köken kaydı) ve
aynı yinelemenin birleştirici kararları (``applied_name`` = kod adı; kanal ``birlestirici:<kaynaklar>``).
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional

CIKTI_DIZINI = "out"
DIZIN_REL = Path("src") / "function_index.json"
HARITA_ADI = "naming_map.json"
KOKEN_ADI = "naming_provenance.json"
YINELEME_ONEKI = "src_iter"
BIRLESTIRICI_KOKENI = "name_merger_provenance*.json"
KOKEN_GENEL = "global"
KOKEN_BIRLESTIRICI = "name_merger"
KOKEN_KARARLAR = "decisions"
IMZA_SATIR_SINIRI = 8
KANAL_BIRLESTIRICI = "birlestirici"
YER_TUTUCU_ONEKI = "FUN_"

# Sayaç anahtarları (``kod_adlari``)
D_TANIM = "tanim_okundu"
D_BIRLESIK = "birlesik_dosya"
D_DOSYASIZ = "dosyasiz_kayit"
D_DOSYA_YOK = "dosya_yok"
D_TANIM_YOK = "tanim_bulunamadi"
D_ADRES_YOK = "adres_cozulemedi"

_AD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_DURAK_BASLARI = ("//", "*", "/*", "#")
_DURAK_SONLARI = ("*/", ";", "}")


def tanim_adi_metinden(metin: str) -> Optional[str]:
    """Tek işlevlik dosya metninde tanımın adı (yöntem modül belgesinde); yoksa ``None``."""
    satirlar = metin.splitlines()
    for i, sat in enumerate(satirlar):
        if sat.strip() != "{":
            continue
        imza: list[str] = []
        j = i - 1
        while j >= 0 and len(imza) < IMZA_SATIR_SINIRI:
            s = satirlar[j].strip()
            if s.startswith(_DURAK_BASLARI) or s.endswith(_DURAK_SONLARI):
                break
            if s:
                imza.insert(0, s)
            j -= 1
        m = _AD_RE.search(" ".join(imza))
        return m.group(1) if m else None
    return None


def tanim_adi(yol: Path) -> Optional[str]:
    return tanim_adi_metinden(Path(yol).read_text(encoding="utf-8", errors="replace"))


def cikti_dizini(kosu: Path) -> Path:
    """Çalışma alanından (``<ikili dizini>/ws/workspaces/<ad>/<zaman>``) koşunun çıktı dizini."""
    return Path(kosu).parents[3] / CIKTI_DIZINI


def dizin_yolu(kosu: Path) -> Path:
    return cikti_dizini(kosu) / DIZIN_REL


def yer_tutucu(adres: int) -> str:
    return f"{YER_TUTUCU_ONEKI}{adres:08x}"


def _adres(deger: Any) -> Optional[int]:
    if not isinstance(deger, str):
        return None
    try:
        return int(deger, 16)
    except ValueError:
        return None


def kod_adlari(dizin_dosyasi: Path) -> tuple[dict[int, str], Counter]:
    """``function_index.json`` → (adres → koddaki tanım adı, sayaç). Dosya yolları dizinin yanına göre."""
    dizin_dosyasi = Path(dizin_dosyasi)
    belge = json.loads(dizin_dosyasi.read_text(encoding="utf-8"))
    adlar: dict[int, str] = {}
    sayac: Counter = Counter()
    for kayit in belge.get("fonksiyonlar") or []:
        adres = _adres(kayit.get("adres"))
        if adres is None:
            sayac[D_ADRES_YOK] += 1
            continue
        if kayit.get("birlesik"):
            sayac[D_BIRLESIK] += 1
            continue
        dosya = kayit.get("dosya")
        if not isinstance(dosya, str) or not dosya:
            sayac[D_DOSYASIZ] += 1
            continue
        yol = dizin_dosyasi.parent / dosya
        if not yol.is_file():
            sayac[D_DOSYA_YOK] += 1
            continue
        ad = tanim_adi(yol)
        if ad is None:
            sayac[D_TANIM_YOK] += 1
            continue
        adlar[adres] = ad
        sayac[D_TANIM] += 1
    return adlar, sayac


def _json(yol: Path) -> Any:
    try:
        return json.loads(Path(yol).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _bolum(veri: Any, *anahtarlar: str) -> Any:
    for a in anahtarlar:
        veri = veri.get(a) if isinstance(veri, dict) else None
    return veri


def katman_dizinleri(reconstructed: Path) -> list[Path]:
    """c_namer katmanları sırayla: ``src``, ``src_iter1``, … (sayısal sıra; haritası olanlar)."""
    reconstructed = Path(reconstructed)
    sonuc = [reconstructed / "src"] if (reconstructed / "src" / HARITA_ADI).is_file() else []
    yinelemeler = [p for p in reconstructed.glob(f"{YINELEME_ONEKI}*") if (p / HARITA_ADI).is_file()]
    yinelemeler.sort(key=lambda p: (int(p.name[len(YINELEME_ONEKI):])
                                    if p.name[len(YINELEME_ONEKI):].isdigit() else -1, p.name))
    return sonuc + yinelemeler


def kaynak_katmanlari(reconstructed: Path) -> list[tuple[str, dict[str, str], dict[str, Any]]]:
    """Kronolojik ad kaynakları: her yineleme için c_namer katmanı (``harita``: genel ad haritası + köken
    kaydı) ve birleştirici kararları (``karar``: anahtar → uygulanan ad + karar); en sonda c_namer'sız
    koşunun ``name_merger_provenance*.json`` kararları."""
    katmanlar: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def kararlar(veri: Any) -> None:
        bolum = _bolum(veri, KOKEN_BIRLESTIRICI, KOKEN_KARARLAR)
        if not isinstance(bolum, dict):
            return
        adlar: dict[str, str] = {}
        kayit: dict[str, Any] = {}
        for k, d in bolum.items():
            if not isinstance(d, dict):
                continue
            uygulanan = d.get("applied_name")
            if isinstance(uygulanan, str) and uygulanan and uygulanan != k:
                adlar[k] = uygulanan
                kanal = f"{KANAL_BIRLESTIRICI}:{'+'.join(str(s) for s in d.get('sources') or [])}"
                kayit[k] = {**d, "strategy": d.get("strategy") or kanal}
        katmanlar.append(("karar", adlar, kayit))

    for dizin in katman_dizinleri(reconstructed):
        harita = _bolum(_json(dizin / HARITA_ADI), KOKEN_GENEL)
        koken = _json(dizin / KOKEN_ADI)
        genel = _bolum(koken, KOKEN_GENEL)
        katmanlar.append(("harita", {k: v for k, v in (harita or {}).items()
                                     if isinstance(k, str) and isinstance(v, str)},
                          genel if isinstance(genel, dict) else {}))
        kararlar(koken)
    for yol in sorted(Path(reconstructed).glob(BIRLESTIRICI_KOKENI)):
        kararlar(_json(yol))
    return katmanlar


def koken_sec(anahtar: str, ad: str, katmanlar: list[tuple[str, dict[str, str], dict[str, Any]]]
              ) -> Optional[dict[str, Any]]:
    """Kod adının ilk göründüğü kaynağın kaydı (c_namer katmanında o katmanın köken kaydı, kayıttaki adla
    karşılaştırılmadan: ``urun_olc.haritayi_oku`` ile aynı; birleştirici kararında kararın kendisi)."""
    for tur, adlar, kayitlar in katmanlar:
        if adlar.get(anahtar) == ad:
            kayit = kayitlar.get(anahtar)
            return kayit if isinstance(kayit, dict) else None
    return None


def son_ad_haritasi(kosu: Path, ghidra_adlari: Optional[dict[int, str]] = None
                    ) -> tuple[dict[str, str], dict[str, Any], Counter]:
    """(genel ad haritası ``FUN_<adres>`` → koddaki tanım adı, köken kayıtları, sayaç).

    ``ghidra_adlari`` verilirse (adres → Ghidra adı) kod adı Ghidra'nın adıyla aynı olan işlev haritaya
    yazılmaz (ad verilmemiş; ``urun_olc`` zaten ``ozdes`` / ``ghidra_adli`` sayardı, burada ``kod=ghidra``).
    """
    adlar, sayac = kod_adlari(dizin_yolu(kosu))
    katmanlar = kaynak_katmanlari(Path(kosu) / "reconstructed")
    genel: dict[str, str] = {}
    koken: dict[str, Any] = {}
    for adres in sorted(adlar):
        ad = adlar[adres]
        anahtar = yer_tutucu(adres)
        if ghidra_adlari is not None and ghidra_adlari.get(adres) == ad:
            sayac["kod=ghidra"] += 1
            continue
        genel[anahtar] = ad
        kayit = koken_sec(anahtar, ad, katmanlar)
        if kayit is not None:
            koken[anahtar] = kayit
        sayac["koken_var" if kayit is not None else "koken_yok"] += 1
    return genel, koken, sayac
