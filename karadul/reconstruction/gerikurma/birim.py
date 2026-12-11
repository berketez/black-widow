"""GK-M1: derleme birimi — proje çıktısından birim önsözü, derleme komutu ve özet kayıt.

Tasarım: ``docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md`` §4 (ilke 4: okunan çıktı
``src/`` olduğu gibi kalır; derleme iskelesi ayrı ağaçtadır), §8 (GK-M). Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-M1_on_kayit.md``.

Bu modül YENİ KURAL YAZMAZ: önsözü ölçüm kolunun (``scripts/arge/gerikurma/urun_onsoz_olc.py``
K4; veri dökümü yoksa K3) kurduğu gibi kurar — evren ``bildirim.evren_kur``, tip kümesi
``tip_kumesi.tip_kumesi(include/types.h)``, imza tablosu ``imza_tablosu.Arayici(biçim, C adları)``,
veri dökümü ``static/ghidra_data.json``. Kabul ölçütü "ürünün önsözü = K4 önsözü, bayt bayt".

GK-G1: önsözün sonuna birimin çağırdığı Ghidra P-code işleçlerinin (``CONCAT44``, ``SUB84`` …)
başlığı eklenir (``pcode_baslik``; yalnız ``bildirim``'in ``pcode_isleci`` dediği adlar). Ölçüm
kolu K4P aynı işlevi (``pcode_basligi_ekle``) çağırır: ürünün önsözü = K4P önsözü. ``src/`` değişmez.

Önsöz kipi (``yaz(..., donusum=None)``) saftır: derleyici çağırmaz, hiçbir şey çalıştırmaz; yalnız
dosya okur ve ``geri_kurma/`` altına yazar. Proje ağacının geri kalanına (``src/``, ``include/``, ad
haritaları) dokunmaz.

GK-M2 (A-50 madde 1, K-5): dönüşüm kipi (``yaz(..., donusum=DonusumAyari(...))``). Önsözler
yazıldıktan sonra her birim ürünün kendi derleme komutuyla (``-c`` yerine ``-fsyntax-only`` + ölçüm
aracının tanı bayrakları + kaynak aralığı; hedef üçlüsü dahil) tanı için derlenir; kendi satırında
``-Wint-conversion`` tanısı veren birimde ``donusum.turlu_donustur`` uygulanır (kural GK-DÖ1'in;
burada DEĞİŞMEZ). Dönüşüm yazılan birimin metni ``src/``'ye DEĞİL ``geri_kurma/birim/<aynı göreli
yol>``'a yazılır ve ``compile_commands.json``'da o birimin ``file`` alanı kopyayı gösterir (ilke 4).
Derleyici çağrısının sınırı (``clang_kos``): yalnız ``clang``, yalnız ``-fsyntax-only``, yalnız
``geri_kurma/`` ya da ``src/`` altındaki (ürünün yazdığı) birim; kabuk yok, argüman listesi,
``safe_subprocess.safe_env`` ortamı, süre ve çıktı boyu sınırı. Hiçbir şey çalıştırılmaz; nesne
dosyası üretilmez. Derleyici yoksa dönüşüm "atlandı: derleyici yok" (hata değil); önsöz yine yazılır.

F-1 (``DonusumAyari.cagri``; ``analysis.geri_kurma_cagri``): dönüşüm kipinde, derleyicinin "too many
arguments to function call" dediği çağrılardan KANITI olanlarda fazla argüman atılır (``cagri_uzlasma``;
kanıt belgeli imza tablosu ya da çağrılanın makine kodu). Uzlaşma dönüşümden ÖNCE uygulanır; uzlaşmalı
metin dönüşüm dışı hata sayısını azaltmıyorsa ya da dönüşüm turu geri alınıyorsa uzlaşma geri alınır ve
birim bugünkü yoldan işlenir. ``kapali`` (öntanım) iken hiçbir kod yolu değişmez: çıktı bayt eşit.
"""
from __future__ import annotations

import collections
import concurrent.futures
import dataclasses
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from karadul.core.safe_subprocess import safe_env
from karadul.reconstruction.c_project_builder import C_STANDARD_FLAG
from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import cagri_uzlasma as CU
from karadul.reconstruction.gerikurma import donusum as DN
from karadul.reconstruction.gerikurma import imza_tablosu as I
from karadul.reconstruction.gerikurma import pcode_baslik as PB
from karadul.reconstruction.gerikurma import tip_kumesi as T

logger = logging.getLogger(__name__)

BIRIM_SURUMU = "gk-m1/2"     # gk-m1/2: önsöze P-code işleç başlığı (GK-G1)

#: Proje kökünde adımın yazdığı tek ağaç ve içindeki adlar.
DIZIN = "geri_kurma"
ONSOZ_DIZINI = "onsoz"
ONSOZ_UZANTISI = ".h"
KOMUT_DOSYASI = "compile_commands.json"
KAYIT_DOSYASI = "geri_kurma.json"

#: Proje kökündeki girdiler.
KAYNAK_DIZINI = "src"
BIRIM_DESENI = "*.c"
TYPES_H = "include/types.h"
BASLIK_DIZINI = "include"
FUNCTION_INDEX = "function_index.json"

#: Çalışma alanının ``static`` dizinindeki dökümler (ölçüm kolu da bunları okur).
ISLEV_DOKUMU = "ghidra_functions.json"
SEMBOL_DOKUMU = "symbols.json"
PROGRAM_DOKUMU = "ghidra_combined_results.json"
VERI_DOKUMU = "ghidra_data.json"

#: Önsöz kipi: K4 = K3 + veri dökümü; döküm yoksa K3 (uydurma veri bildirimi yok).
KIP_VERILI = "K4"
KIP_VERISIZ = "K3"
DOKUM_VAR = "var"
DOKUM_YOK = "yok"

#: Derleme komutu: ölçüm kolunun bayrakları (``derlenebilirlik.TEMEL_BAYRAKLAR``'ın dili ve
#: ``-I<proje>/include``; iki ``-include``). Ölçüm ``-c`` yerine ``-fsyntax-only`` koyar.
#: Dil bayrağının tek tanımı kurucuda (``c_project_builder.C_STANDARD_FLAG``; ALT, CLAUDE.md §11).
DERLEYICI = "clang"
DIL_BAYRAGI = C_STANDARD_FLAG
DERLE_BAYRAGI = "-c"
METIN_KODLAMASI = "utf-8"

# ---------------------------------------------------------------------------
# GK-M2: dönüşüm kipi (tanı derlemesi; A-50 madde 1)
# ---------------------------------------------------------------------------
DONUSUM_SURUMU = "gk-m2/1"
#: Dönüşümlü birim kopyalarının ağacı: ``geri_kurma/birim/<birim yolu>``.
BIRIM_DIZINI = "birim"
#: Tanı derlemesi: ``-c`` yerine yalnız sözdizimi denetimi (nesne yok).
SOZDIZIMI_BAYRAGI = "-fsyntax-only"
#: Ölçüm aracının tanı bayrakları (``scripts/arge/gerikurma/derlenebilirlik.TANI_BAYRAKLARI``; eşitliği
#: ``tests/test_gk_m2_donusum_adimi.py`` denetler) + kaynak aralığı (``urun_onsoz_olc.ARALIK_BAYRAGI``):
#: K5P'nin tanıları aynı bayraklarla alınır (``-ferror-limit=0`` olmazsa 20 hatadan sonrası kaybolur).
TANI_BAYRAKLARI = (
    "-ferror-limit=0",
    "-fno-color-diagnostics",
    "-fno-caret-diagnostics",
    "-fno-diagnostics-fixit-info",
    "-fdiagnostics-show-category=name",
)
ARALIK_BAYRAGI = "-fdiagnostics-print-source-range-info"
#: Birim başına süre sınırı (sn; birimin bütün tanı derlemeleri birlikte) ve tek derlemenin çıktı sınırı.
BIRIM_SURE_SINIRI_SN = 60.0
CIKTI_SINIRI_BAYT = 32 * 2**20
#: Eşzamanlı tanı derlemesi üst sınırı (iş parçacığı; süreç havuzu değil).
EN_COK_IS = 4
#: Derleyicinin adı (yol değil): ``clang`` ya da ``clang-<sürüm>``; başka program çağrılmaz.
_CLANG_ADI = re.compile(r"^clang(?:-\d+(?:\.\d+)*)?$")

DURUM_CALISTI = "calisti"
ATLANDI_DERLEYICI_YOK = "atlandı: derleyici yok"
ATLANDI_SURE = "atlandı: süre"
ATLANDI_CIKTI = "atlandı: çıktı boyu"
#: F-1: uzlaşmanın birim düzeyinde geri alınma nedenleri.
CAGRI_GERI_DONUSUM = "donusum_geri_alindi"     # uzlaşmalı metinle dönüşüm turu geri alındı
CAGRI_GERI_HATA = "hata_azalmadi"              # dönüşüm dışı hata sayısı özgün metninkinden küçük değil


@dataclasses.dataclass(frozen=True)
class Girdi:
    """Bir proje çıktısının önsöz için okunan her şeyi (okuma ``girdi_oku``'da, kurma ayrı)."""
    birimler: Mapping[str, str]          # proje köküne göreli birim yolu → metin
    types_h: str
    islevler: tuple
    semboller: tuple
    program_bilgisi: Mapping[str, Any] | None
    veri_dokumu: Mapping | None
    function_index: Any = None


def _json(yol: Path) -> Any:
    return json.loads(yol.read_text(encoding=METIN_KODLAMASI))


def _liste(veri: Any, alan: str) -> tuple:
    return tuple(veri.get(alan, []) if isinstance(veri, dict) else (veri or []))


def birimleri_oku(proje: Path) -> dict[str, str]:
    """``src/**/*.c`` birimleri, proje köküne göreli yol → metin (sıralı; ölçüm koluyla aynı okuma)."""
    return {str(p.relative_to(proje)): p.read_text(encoding=METIN_KODLAMASI, errors="replace")
            for p in sorted((proje / KAYNAK_DIZINI).rglob(BIRIM_DESENI))}


def girdi_oku(proje: Path, statik: Path) -> Girdi:
    """Proje kökü (``src/``, ``include/types.h``, ``function_index.json``) + çalışma alanı ``static``."""
    program = _json(statik / PROGRAM_DOKUMU) if (statik / PROGRAM_DOKUMU).is_file() else None
    bilgi = program.get("program_info") if isinstance(program, dict) else None
    veri_yolu = statik / VERI_DOKUMU
    dizin_yolu = proje / FUNCTION_INDEX
    return Girdi(
        birimler=birimleri_oku(proje),
        types_h=(proje / TYPES_H).read_text(encoding=METIN_KODLAMASI, errors="replace"),
        islevler=_liste(_json(statik / ISLEV_DOKUMU), "functions"),
        semboller=_liste(_json(statik / SEMBOL_DOKUMU), "symbols"),
        program_bilgisi=bilgi if isinstance(bilgi, dict) else None,
        veri_dokumu=_json(veri_yolu) if veri_yolu.is_file() else None,
        function_index=_json(dizin_yolu) if dizin_yolu.is_file() else None,
    )


def bicim(girdi: Girdi) -> str | None:
    """Mach-O / ELF, Ghidra'nın program bilgisinden (addan tahmin edilmez)."""
    if girdi.program_bilgisi is None:
        return None
    return I.bicim_oku(girdi.program_bilgisi.get("executable_format"))


def kip(girdi: Girdi) -> str:
    return KIP_VERILI if girdi.veri_dokumu is not None else KIP_VERISIZ


def evren_kur(girdi: Girdi) -> B.Evren:
    """K4 evreni (döküm yoksa K3): tip kümesi ``types.h``'tan, imza tablosu biçim + C adlarıyla."""
    c_adlari = I.cikti_c_adlari(girdi.function_index) if girdi.function_index is not None else frozenset()
    return B.evren_kur(
        girdi.birimler, girdi.islevler, girdi.semboller, T.tip_kumesi(girdi.types_h),
        imza_tablosu=I.Arayici(bicim(girdi), c_adlari), veri_dokumu=girdi.veri_dokumu)


def pcode_basligi_ekle(o: B.BirimOnsozu, int128: bool) -> tuple[B.BirimOnsozu, PB.Baslik]:
    """GK-G1: önsözün sonuna birimin çağırdığı P-code işleçlerinin başlığı (yoksa önsöz aynen).

    Tek tanım: ürün (``onsozler``) ve ölçüm kolu K4P / K5P bunu çağırır."""
    b = PB.birim_basligi(o.yazilmayan, B.NEDEN_PCODE, int128)
    return (dataclasses.replace(o, metin=o.metin + b.metin) if b.metin else o), b


def int128_var(girdi: Girdi) -> bool:
    """Hedefte ``__int128`` var mı (Ghidra'nın adres genişliği; 8 baytı aşan işleçler buna bağlı)."""
    return PB.int128_var(girdi.program_bilgisi)


def onsozler(girdi: Girdi) -> tuple[B.Evren, dict[str, B.BirimOnsozu]]:
    evren = evren_kur(girdi)
    i128 = int128_var(girdi)
    return evren, {k: pcode_basligi_ekle(B.birim_onsozu(girdi.birimler[k], evren), i128)[0]
                   for k in sorted(girdi.birimler)}


def pcode_ozeti(onsozler_: Mapping[str, B.BirimOnsozu], int128: bool) -> dict:
    """GK-G1 sayacı: başlıklı birim, yazılan işleç (ad → birim), yazılmayan (neden → ad-birim)."""
    yazilan: collections.Counter = collections.Counter()
    yazilmayan: collections.Counter = collections.Counter()
    baslikli = 0
    for k in sorted(onsozler_):
        b = PB.birim_basligi(onsozler_[k].yazilmayan, B.NEDEN_PCODE, int128)
        baslikli += bool(b.metin)
        yazilan.update(b.yazilan)
        yazilmayan.update(n for _, n in b.yazilmayan)
    return {"surum": PB.BASLIK_SURUMU, "int128": int128, "baslikli_birim": baslikli,
            "yazilan_islec": dict(sorted(yazilan.items())), "yazilmayan_islec": dict(sorted(yazilmayan.items()))}


def onsoz_kume_ozeti(onsozler_: Mapping[str, B.BirimOnsozu]) -> str:
    """Önsöz kümesinin özeti; ölçüm kolunun ``onsoz_olc.onsoz_kume_ozeti`` tanımıyla aynı bayt dizisi."""
    h = hashlib.sha256()
    for k in sorted(onsozler_):
        h.update(k.encode("utf-8") + b"\0" + onsozler_[k].metin.encode("utf-8") + b"\0")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Yol ve komut
# ---------------------------------------------------------------------------
def onsoz_yolu(birim: str) -> str:
    """``src/a/b.c`` → ``geri_kurma/onsoz/src/a/b.c.h`` (birim yolu ÇA'nın kurallarıyla çakışmasız;
    yalnız önek ve uzantı eklenir, eşleme birebir)."""
    if not birim or birim.startswith("/") or ".." in Path(birim).parts:
        raise ValueError(f"birim yolu proje köküne göreli olmalı: {birim!r}")
    return f"{DIZIN}/{ONSOZ_DIZINI}/{birim}{ONSOZ_UZANTISI}"


def kopya_yolu(birim: str) -> str:
    """GK-M2: ``src/a/b.c`` → ``geri_kurma/birim/src/a/b.c`` (dönüşümlü birimin kopyası)."""
    onsoz_yolu(birim)   # aynı yol denetimi
    return f"{DIZIN}/{BIRIM_DIZINI}/{birim}"


def kopyadan_birim(dosya: str) -> str:
    """``compile_commands.json``'ın ``file`` alanı → birim yolu (kopya ise öneki atılır; değilse aynen)."""
    onek = f"{DIZIN}/{BIRIM_DIZINI}/"
    return dosya[len(onek):] if dosya.startswith(onek) else dosya


def hedef_bayraklari(uclu: str | None) -> list[str]:
    """Derleme komutunun hedef bayrağı (üçlü yoksa yok). Ölçüm kolu ``--hedef urun`` bunu kullanır."""
    return [f"--target={uclu}"] if uclu else []


def derleme_argumanlari(birim: str, uclu: str | None, dosya: str | None = None) -> list[str]:
    """Ürünün derleme komutu. ``dosya`` verilirse derlenen dosya odur (dönüşümlü kopya); önsöz birimin."""
    return [DERLEYICI, *hedef_bayraklari(uclu), DIL_BAYRAGI, f"-I{BASLIK_DIZINI}",
            "-include", TYPES_H, "-include", onsoz_yolu(birim), DERLE_BAYRAGI, dosya or birim]


def derleme_kaydi(proje_koku: Path, birim: str, uclu: str | None, dosya: str | None = None) -> dict:
    return {"directory": str(proje_koku), "file": dosya or birim,
            "arguments": derleme_argumanlari(birim, uclu, dosya)}


# GK-V2: veri ve saplama birimi (``geri_kurma/veri/``; yazımı ``pipeline/steps/geri_kurma.py``'de).
VERI_DIZINI = "veri"
VERI_BIRIMI = "veri.c"
SAPLAMA_BIRIMI = "eksik_islev.c"
VERI_HARITASI = "veri_haritasi.json"


def veri_yolu(ad: str) -> str:
    """``veri.c`` → ``geri_kurma/veri/veri.c`` (proje köküne göreli)."""
    if ad not in (VERI_BIRIMI, SAPLAMA_BIRIMI, VERI_HARITASI):
        raise ValueError(f"bilinmeyen veri dosyası: {ad!r}")
    return f"{DIZIN}/{VERI_DIZINI}/{ad}"


def veri_derleme_argumanlari(dosya: str, uclu: str | None) -> list[str]:
    """Veri / saplama biriminin derleme komutu: birimlerle aynı hedef ve bayraklar, önsöz ``-include``'u YOK."""
    return [DERLEYICI, *hedef_bayraklari(uclu), DIL_BAYRAGI, f"-I{BASLIK_DIZINI}", DERLE_BAYRAGI, dosya]


def veri_derleme_kaydi(proje_koku: Path, dosya: str, uclu: str | None) -> dict:
    return {"directory": str(proje_koku), "file": dosya, "arguments": veri_derleme_argumanlari(dosya, uclu)}


def hedef_uclusu_bilgiden(program_bilgisi: Any) -> str | None:
    """Kurucunun (Makefile / CMake / compile_commands) kullandığı üçlü: tek tanım orada."""
    from karadul.reconstruction.c_project_builder import target_triple
    return target_triple(program_bilgisi)


def hedef_uclusu(girdi: Girdi) -> str | None:
    return hedef_uclusu_bilgiden(girdi.program_bilgisi)


# ---------------------------------------------------------------------------
# Kayıt
# ---------------------------------------------------------------------------
def birim_sayaclari(o: B.BirimOnsozu) -> dict:
    """Birimin önsöz kararları: yazılan bildirim kaynak başına, yazılmayan neden başına."""
    return {
        "bildirim": dict(sorted(collections.Counter(f"{b.tur}|{b.kaynak}" for b in o.bildirimler).items())),
        "yazilmadi": dict(sorted(collections.Counter(n for _, n in o.yazilmayan).items())),
    }


def _topla(sayaclar: list[dict], alan: str) -> dict:
    c: collections.Counter = collections.Counter()
    for s in sayaclar:
        c.update(s[alan])
    return dict(sorted(c.items()))


def _modul_surumleri() -> dict:
    return {Path(m.__file__).name: hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest()
            for m in (B, T, I, PB)} | {
        Path(__file__).name: hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def kayit_kur(girdi: Girdi, evren: B.Evren, onsozler_: Mapping[str, B.BirimOnsozu],
              uclu: str | None) -> dict:
    birimler = {k: birim_sayaclari(onsozler_[k]) for k in sorted(onsozler_)}
    return {
        "surum": BIRIM_SURUMU,
        "kip": kip(girdi),
        "veri_dokumu": DOKUM_VAR if girdi.veri_dokumu is not None else DOKUM_YOK,
        "bicim": bicim(girdi),
        "hedef_uclusu": uclu,
        "birim_sayisi": len(birimler),
        "onsoz_kume_sha256": onsoz_kume_ozeti(onsozler_),
        "modul_surumleri": _modul_surumleri(),
        "pcode_baslik": pcode_ozeti(onsozler_, int128_var(girdi)),
        "evren": {
            "islev_karari": dict(sorted(collections.Counter(
                f"{k.kaynak or '-'}|{k.neden or 'yazilir'}" for k in evren.islevler.values()).items())),
            "veri_karari": dict(sorted(collections.Counter(
                f"{k.eslesme}|{k.kural}" for k in evren.veri_kararlari.values()).items())),
            "tip_kumesi_boyu": len(evren.bilinen_tipler),
        },
        "toplam": {"bildirim": _topla(list(birimler.values()), "bildirim"),
                   "yazilmadi": _topla(list(birimler.values()), "yazilmadi")},
        "birimler": birimler,
    }


# ---------------------------------------------------------------------------
# GK-M2: dönüşüm kipi
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class DonusumAyari:
    """Dönüşüm kipinin ayarı. ``derleyici`` None → "atlandı: derleyici yok" (önsöz yine yazılır)."""
    derleyici: str | None
    birim_sure_siniri_sn: float = BIRIM_SURE_SINIRI_SN
    cikti_siniri_bayt: int = CIKTI_SINIRI_BAYT
    is_sayisi: int = EN_COK_IS
    #: K-E: ``analysis.geri_kurma_kismi`` (``donusum.kismi_bayragi``); ``acik``'ta kısmi erişim çevirisi.
    kismi: str = DN.KISMI_KAPALI
    #: F-1: ``analysis.geri_kurma_cagri`` (``cagri_uzlasma.cagri_bayragi``); ``kapali`` dışında fazla argüman uzlaşması.
    cagri: str = CU.CAGRI_KAPALI


def derleyici_bul(ayar: Any = None) -> str | None:
    """Derleyicinin tam yolu: ayar (``tools.clang``; ad ya da yol) yoksa ``clang``, ``shutil.which`` ile.

    Bulunamazsa None (dönüşüm atlanır). Adı ``clang`` olmayan program (ayar başka bir şeyi
    gösteriyorsa) kabul edilmez: hata (A-50: yalnız ``clang``)."""
    ad = str(ayar) if ayar not in (None, "") else DERLEYICI
    yol = shutil.which(ad)
    if yol is None:
        return None
    if not _CLANG_ADI.match(Path(yol).name):
        raise ValueError(f"derleyici clang değil: {yol!r} (A-50: yalnız clang -fsyntax-only)")
    return yol


class SureAsimi(Exception):
    """Birimin süre sınırı aşıldı."""


class CiktiAsimi(Exception):
    """Tanı çıktısı sınırı aşıldı."""


def tani_argumanlari(derleyici: str, birim: str, uclu: str | None, dosya: str | None = None) -> list[str]:
    """Ürünün derleme komutu → tanı derlemesi: ``-c`` yerine ``-fsyntax-only`` + tanı bayrakları.

    Komutun gövdesi (hedef, dil, başlık dizini, iki ``-include``) ``derleme_argumanlari``'nınkidir."""
    arg = derleme_argumanlari(birim, uclu, dosya)
    i = arg.index(DERLE_BAYRAGI)
    return [derleyici, *arg[1:i], SOZDIZIMI_BAYRAGI, *TANI_BAYRAKLARI, ARALIK_BAYRAGI, *arg[i + 1:]]


def _izinli_dosya(proje: Path, dosya: str) -> bool:
    """Derlenecek dosya ürünün yazdığı birim mi: ``src/**.c`` ya da ``geri_kurma/birim/**.c``."""
    p = Path(dosya)
    if p.is_absolute() or ".." in p.parts or p.suffix != ".c":
        return False
    return p.parts[:1] == (KAYNAK_DIZINI,) or p.parts[:2] == (DIZIN, BIRIM_DIZINI)


def clang_kos(arg: list[str], proje: Path, sure_sn: float, cikti_siniri: int) -> str:
    """Tek tanı derlemesi; ham tanı metni (stderr). Kabuk yok; stdout atılır; hiçbir şey çalıştırılmaz.

    Yalnız ``clang``, yalnız ``-fsyntax-only`` (``-c`` / ``-o`` yok), son argüman ürünün birimi.
    Süre aşımında ``SureAsimi``, çıktı ``cikti_siniri``'nı aşarsa ``CiktiAsimi`` (süreç öldürülür)."""
    if (not arg or not _CLANG_ADI.match(Path(arg[0]).name) or SOZDIZIMI_BAYRAGI not in arg
            or DERLE_BAYRAGI in arg or "-o" in arg or not _izinli_dosya(proje, arg[-1])):
        raise ValueError(f"izinsiz derleyici çağrısı: {arg!r}")
    if sure_sn <= 0:
        raise SureAsimi(arg[-1])
    p = subprocess.Popen([str(x) for x in arg], cwd=str(proje), env=safe_env(), shell=False,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    parcalar: list[bytes] = []
    durum = {"boy": 0, "asti": False}

    def oku() -> None:
        assert p.stderr is not None
        while True:
            b = p.stderr.read(1 << 16)
            if not b:
                return
            if durum["boy"] + len(b) > cikti_siniri:
                durum["asti"] = True
                p.kill()
                return
            parcalar.append(b)
            durum["boy"] += len(b)

    okuyucu = threading.Thread(target=oku, daemon=True)
    okuyucu.start()
    try:
        p.wait(timeout=sure_sn)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        okuyucu.join()
        raise SureAsimi(arg[-1]) from None
    finally:
        okuyucu.join()
        if p.stderr is not None:
            p.stderr.close()
    if durum["asti"]:
        raise CiktiAsimi(arg[-1])
    return b"".join(parcalar).decode("utf-8", "replace")


def gecis_anahtari(x: DN.Gecis) -> str:
    """Sınıflama anahtarı: yer | yön | genişlik | kaynak ifade türü | çağrılanın türü (K5 koluyla aynı)."""
    return "|".join((x.yer or "-", x.yon or "-", x.genislik, x.ifade_turu, x.cagrilan_turu or "-"))


def donusum_ozeti(s: DN.Sonuc | None) -> dict:
    """Birim başına dönüşüm kaydı; alan adları ve değerleri K5 kolunun ``donusum_ozeti``'yle aynı."""
    if s is None:
        return {"denendi": False, "uygulanan": 0}
    return {
        "denendi": True, "uygulanan": len(s.kayitlar), "tur": s.tur, "etiket": s.etiket,
        "geri_alindi": s.geri_alindi, "geri_alinan": s.geri_alinan,
        "kayitlar": [dataclasses.asdict(k) for k in s.kayitlar],
        "ilk": dict(collections.Counter(f"{gecis_anahtari(x)}|{x.karar}|{x.dal}" for x in s.ilk_gecisler)),
        "reddedilen": dict(collections.Counter(f"{x.karar}|{x.dal}" for x in s.reddedilen)),
    } | ({"kismi": s.kismi} if s.kismi is not None else {})


@dataclasses.dataclass(frozen=True)
class BirimDonusumu:
    birim: str
    durum: str                      # DURUM_CALISTI | ATLANDI_SURE | ATLANDI_CIKTI
    sonuc: DN.Sonuc | None = None   # None: dönüşüm tanısı yok (denenmedi) ya da atlandı
    metin: str | None = None        # dönüşümlü metin (yazılan dönüşüm varsa)
    cagri: CU.Sonuc | None = None   # F-1: uzlaşma sonucu (bayrak kapalıyken hep None)
    cagri_geri: str | None = None   # F-1: uzlaşma geri alındıysa nedeni (CAGRI_GERI_*)


def _bos_dizinleri_sil(dizin: Path, kok: Path) -> None:
    while dizin != kok and dizin.is_dir() and not any(dizin.iterdir()):
        dizin.rmdir()
        dizin = dizin.parent


def birim_donustur(proje: Path, birim: str, metin: str, baglam: DN.Baglam, uclu: str | None,
                   ayar: DonusumAyari, kilit: threading.Lock,
                   cagri: tuple[CU.ProjeBaglami, B.BirimOnsozu] | None = None) -> BirimDonusumu:
    """Tek birim: tanı derlemesi; kendi satırında ``-Wint-conversion`` varsa ``turlu_donustur``.

    Ara metinler ve son metin ``geri_kurma/birim/<birim>``'e yazılır ve orada derlenir; yazılan
    dönüşüm kalmazsa (yok / geri alındı / atlandı) kopya silinir. ``src/`` okunur, yazılmaz.

    F-1: ``cagri`` verilirse (bayrak açık) ilk tanıdan sonra fazla argüman uzlaşması denenir; kabul
    edilmezse birim ``cagri=None`` ile aynı yoldan işlenir (sonuca yalnız uzlaşma kaydı eklenir)."""
    assert ayar.derleyici is not None
    son_an = time.monotonic() + ayar.birim_sure_siniri_sn
    kopya_rel = kopya_yolu(birim)
    kopya = proje / kopya_rel

    def kos(dosya: str) -> str:
        return clang_kos(tani_argumanlari(ayar.derleyici, birim, uclu, None if dosya == birim else dosya),
                         proje, son_an - time.monotonic(), ayar.cikti_siniri_bayt)

    def kopyayi_sil() -> None:
        if kopya.is_file():
            kopya.unlink()
        with kilit:
            _bos_dizinleri_sil(kopya.parent, proje / DIZIN / BIRIM_DIZINI)

    def kopyada_derle(m: str) -> str:
        with kilit:
            kopya.parent.mkdir(parents=True, exist_ok=True)
        kopya.write_text(m, encoding=METIN_KODLAMASI)
        return kos(kopya_rel)

    try:
        # İlk tanı: ``src/``'deki birim (okunan metin diskteki baytlarla aynıysa; değilse, ör. geçersiz
        # UTF-8 değiştirildiyse, okunan metin kopyada derlenir: dönüşüm hep okunan metnin konumlarıyla).
        ozgun_esit = (proje / birim).read_bytes() == metin.encode(METIN_KODLAMASI)
        ham = kos(birim) if ozgun_esit else kopyada_derle(metin)
        # Tanının yolu birim yoluyla biter: ``src/x.c`` ve kopya ``geri_kurma/birim/src/x.c``
        # (önsöz ``….c.h`` ile biter, eşleşmez).
        kismi = ayar.kismi in DN.KISMI_ACIKLAR
        ilk_tanilar = DN.tanilari_coz(ham, birim)
        uz: CU.Sonuc | None = None
        uz_geri: str | None = None
        if cagri is not None:
            # F-1: uzlaşma dönüşümden önce; uzlaşmalı metin kopyada derlenir (özgün metnin tanısı `ham`)
            uz = CU.uzlastir(metin, ilk_tanilar, cagri[0], cagri[1], birim)
            if uz.kayitlar:
                s1 = DN.turlu_donustur(uz.metin, kopyada_derle, birim, baglam, birim=birim, kismi=kismi,
                                       ke3=ayar.kismi == DN.KISMI_ACIK2)
                if s1.geri_alindi is not None:
                    uz_geri = CAGRI_GERI_DONUSUM
                elif DN._diger_hata(list(s1.kalan_tanilar)) >= DN._diger_hata(ilk_tanilar):
                    uz_geri = CAGRI_GERI_HATA
                else:
                    son_metin = CU.etiketle(s1.metin, len(uz.kayitlar))
                    kopya.write_text(son_metin, encoding=METIN_KODLAMASI)
                    return BirimDonusumu(birim, DURUM_CALISTI, s1, son_metin, uz)
        if not any(t.secenek == DN.SECENEK_DONUSUM for t in ilk_tanilar) and not (
                kismi and DN.kismi_gecisi_var(metin, baglam, ayar.kismi)):
            kopyayi_sil()
            return BirimDonusumu(birim, DURUM_CALISTI, cagri=uz, cagri_geri=uz_geri)
        ilk = [ham]

        def derle(m: str) -> str:
            if ilk and m == metin:          # ilk derleme yukarıda yapıldı (aynı metin, aynı komut)
                return ilk.pop()
            return kopyada_derle(m)

        s = DN.turlu_donustur(metin, derle, birim, baglam, birim=birim, kismi=kismi,
                              ke3=ayar.kismi == DN.KISMI_ACIK2)
    except SureAsimi:
        kopyayi_sil()
        return BirimDonusumu(birim, ATLANDI_SURE)
    except CiktiAsimi:
        kopyayi_sil()
        return BirimDonusumu(birim, ATLANDI_CIKTI)
    if s.kayitlar:
        kopya.write_text(s.metin, encoding=METIN_KODLAMASI)
        return BirimDonusumu(birim, DURUM_CALISTI, s, s.metin, uz, uz_geri)
    kopyayi_sil()
    return BirimDonusumu(birim, DURUM_CALISTI, s, cagri=uz, cagri_geri=uz_geri)


def cagri_baglami(girdi: Girdi, evren: B.Evren, ayar: DonusumAyari) -> CU.ProjeBaglami | None:
    """F-1: çağrılan kararları (program düzeyinde bir kez). ``kapali`` iken None (hiçbir şey hesaplanmaz)."""
    if ayar.cagri not in CU.CAGRI_ACIKLAR:
        return None
    return CU.baglam_kur(ayar.cagri, evren, girdi.birimler, girdi.islevler, girdi.program_bilgisi)


def cagri_ozeti(r: BirimDonusumu) -> dict:
    """F-1: birimin uzlaşma kaydı (yazılanlar iddia olarak tek tek; reddedilenler neden başına)."""
    assert r.cagri is not None
    yazildi = r.metin is not None and r.cagri_geri is None and bool(r.cagri.kayitlar)
    return {"yazilan": len(r.cagri.kayitlar) if yazildi else 0,
            "etiket": r.cagri.etiket if yazildi else None,
            "geri_alindi": r.cagri_geri,
            "geri_alinan": len(r.cagri.kayitlar) if r.cagri_geri else 0,
            "kayitlar": [dataclasses.asdict(k) for k in r.cagri.kayitlar] if yazildi else [],
            "reddedilen": dict(sorted(collections.Counter(n for _a, n in r.cagri.reddedilen).items()))}


def cagri_kaydi(ayar: DonusumAyari, sonuclar: Mapping[str, BirimDonusumu], proje_b: CU.ProjeBaglami | None) -> dict:
    """Kaydın ``donusum.cagri`` bölümü (yalnız bayrak açıkken yazılır)."""
    ozetler = {k: cagri_ozeti(r) for k, r in sonuclar.items() if r.cagri is not None}
    kanit: collections.Counter = collections.Counter()
    red: collections.Counter = collections.Counter()
    for o in ozetler.values():
        kanit.update(x["kanit"] for x in o["kayitlar"])
        red.update(o["reddedilen"])
    return {"surum": CU.CAGRI_SURUMU, "kip": ayar.cagri,
            "makine_kaniti": bool(proje_b and proje_b.makine),
            "akisi_cozulen_islev": proje_b.islev_sayisi if proje_b else 0,
            "cagrilan_karari": CU.karar_ozeti(proje_b) if proje_b else {},
            "uzlasmali_dosya": sum(1 for o in ozetler.values() if o["yazilan"]),
            "yazilan": sum(o["yazilan"] for o in ozetler.values()),
            "yazilan_kanit": dict(sorted(kanit.items())),
            "reddedilen": dict(sorted(red.items())),
            "geri_alinan_dosya": dict(sorted(collections.Counter(
                o["geri_alindi"] for o in ozetler.values() if o["geri_alindi"]).items()))}


def donusturulenler(proje: Path, girdi: Girdi, evren: B.Evren, onsozler_: Mapping[str, B.BirimOnsozu],
                    uclu: str | None, ayar: DonusumAyari,
                    cagri_b: CU.ProjeBaglami | None = None) -> dict[str, BirimDonusumu]:
    """Bütün birimler (iş parçacığı havuzu, en çok ``min(EN_COK_IS, çekirdek)``); sonuç birim sırasıyla.

    ``cagri_b``: F-1 çağrılan kararları (``yaz`` kayda da yazdığı için dışarıdan verir); verilmezse ve bayrak
    açıksa burada kurulur."""
    bilgi = girdi.program_bilgisi or {}
    model = DN.veri_modeli(bilgi.get("address_size"), bilgi.get("executable_format"))
    kilit = threading.Lock()
    is_sayisi = max(1, min(ayar.is_sayisi, EN_COK_IS, os.cpu_count() or 1))
    anahtarlar = sorted(onsozler_)
    if cagri_b is None:
        cagri_b = cagri_baglami(girdi, evren, ayar)      # F-1; bayrak kapalıyken None

    def tek(k: str) -> BirimDonusumu:
        return birim_donustur(proje, k, girdi.birimler[k], DN.baglam_kur(evren, onsozler_[k], model),
                              uclu, ayar, kilit, None if cagri_b is None else (cagri_b, onsozler_[k]))

    with concurrent.futures.ThreadPoolExecutor(max_workers=is_sayisi) as havuz:
        return dict(zip(anahtarlar, havuz.map(tek, anahtarlar)))


def donusum_kaydi(ayar: DonusumAyari, sonuclar: Mapping[str, BirimDonusumu] | None,
                  model: DN.VeriModeli | None) -> dict:
    """Kaydın ``donusum`` bölümü: durum, sayaçlar (K5 kolunun ``donusum_kol_ozeti`` adlarıyla),
    birim başına özet (yalnız denenen ya da atlanan birimler)."""
    if sonuclar is None:
        return {"surum": DONUSUM_SURUMU, "kural_surumu": DN.DONUSUM_KURAL_SURUMU,
                "durum": ATLANDI_DERLEYICI_YOK}
    def icerikli(r: BirimDonusumu) -> bool:     # F-1: uzlaşması yazılan / reddedilen birim de kayda girer
        return r.cagri is not None and bool(r.cagri.kayitlar or r.cagri.reddedilen)

    birimler = {k: {"durum": r.durum, **donusum_ozeti(r.sonuc)} | ({"cagri": cagri_ozeti(r)} if icerikli(r) else {})
                for k, r in sonuclar.items()
                if r.durum != DURUM_CALISTI or r.sonuc is not None or icerikli(r)}
    ds = list(birimler.values())
    ilk: collections.Counter = collections.Counter()
    red: collections.Counter = collections.Counter()
    dal: collections.Counter = collections.Counter()
    for d in ds:
        ilk.update(d.get("ilk") or {})
        red.update(d.get("reddedilen") or {})
        dal.update(x["kural"] for x in d.get("kayitlar") or [])
    kismi = {}
    if ayar.kismi in DN.KISMI_ACIKLAR:
        km = [d["kismi"] for d in ds if d.get("kismi")]
        durum: collections.Counter = collections.Counter()
        for k in km:
            durum.update(k["durum"])
        kismi = {"kismi": {
            "surum": DN.KE.KISMI_SURUMU, "gecisli_dosya": sum(1 for k in km if k["gecis"]),
            "gecis": sum(k["gecis"] for k in km), "cevrilen": sum(k["cevrilen"] for k in km),
            "durum": dict(sorted(durum.items())),
            "geri_alinan_dosya": dict(sorted(collections.Counter(
                k["geri_alindi"] for k in km if k.get("geri_alindi")).items())),
            "yazilan": sum(1 for d in ds for x in d.get("kayitlar") or [] if x["yon"] == DN.YON_KISMI)}}
        if ayar.kismi == DN.KISMI_ACIK2:     # K-E3: dizi görünümü ve geri alma sayaçları
            dizi: collections.Counter = collections.Counter()
            for d in ds:
                dizi.update(x["yer"] for x in d.get("kayitlar") or []
                            if x["yon"] == DN.YON_DIZI)
            kismi["kismi"]["surum"] = DN.KE.KE3_SURUMU
            kismi["kismi"]["dizi_yazilan"] = dict(sorted(dizi.items()))
            kismi["kismi"]["ke3_geri_alinan_dosya"] = dict(sorted(collections.Counter(
                k["ke3_geri_alindi"] for k in km if k.get("ke3_geri_alindi")).items()))
    return {
        "surum": DONUSUM_SURUMU, "kural_surumu": DN.DONUSUM_KURAL_SURUMU, "durum": DURUM_CALISTI,
        "derleyici": ayar.derleyici,
        "veri_modeli": dataclasses.asdict(model) if model else None,
        "birim_sure_siniri_sn": ayar.birim_sure_siniri_sn, "cikti_siniri_bayt": ayar.cikti_siniri_bayt,
        "atlanan": dict(sorted(collections.Counter(r.durum for r in sonuclar.values()
                                                   if r.durum != DURUM_CALISTI).items())),
        "denenen_dosya": sum(1 for d in ds if d.get("denendi")),
        "etiketli_dosya": sum(1 for d in ds if d.get("uygulanan")),
        "donusum_toplam": sum(d.get("uygulanan", 0) for d in ds),
        "dosya_basina_dagilim": {str(n): c for n, c in sorted(collections.Counter(
            d.get("uygulanan", 0) for d in ds if d.get("uygulanan")).items())},   # JSON anahtarı metin
        "ikinci_tur_dosya": sum(1 for d in ds if d.get("tur", 0) > 1),
        "geri_alinan_dosya": dict(sorted(collections.Counter(
            d["geri_alindi"] for d in ds if d.get("geri_alindi")).items())),
        "uygulanan_dal": dict(sorted(dal.items())),
        "ilk_gecis": dict(sorted(ilk.items())),
        "reddedilen": dict(sorted(red.items())),
        "birimler": dict(sorted(birimler.items())),
    } | kismi


def yaz(proje_koku: Path, girdi: Girdi, donusum: DonusumAyari | None = None,
        ek_kayitlar: tuple[dict, ...] = (), ek_bolum: Mapping[str, Any] | None = None) -> dict:
    """``geri_kurma/`` ağacını yazar (önsözler, komutlar, kayıt) ve kaydı döner.

    Proje kökünün başka hiçbir yerine yazmaz; ağaç önceden varsa yalnız bu üç türden dosyalar
    üzerine yazılır (eski birimin önsözü kalmaz: ağaç baştan kurulur).

    GK-M2: ``donusum`` verilirse (kip ``donusum``) önsözlerden sonra tanı derlemesi ve açık dönüşüm;
    dönüşümlü birimler ``geri_kurma/birim/`` altına, komutları o kopyayı gösterir. ``donusum=None``
    (kip ``onsoz``) davranışı GK-M1 / GK-G1'inkiyle bayt eşit.

    GK-V2: ``ek_kayitlar`` birim kayıtlarından SONRA ``compile_commands.json``'a eklenir (veri ve saplama
    birimi); ``ek_bolum`` kaydın ``"veri"`` bölümü olur. İkisi de boşken çıktı GK-M2'ninkiyle bayt eşit.
    """
    t0 = time.monotonic()
    proje_koku = Path(proje_koku)
    evren, onsozler_ = onsozler(girdi)
    if donusum is not None and donusum.kismi == DN.KISMI_ACIK2:
        # K-E3: dizi dönen işlev bildirimi yalnız ``acik2``'de N baytlık tamsayı dönüşüyle (bayrak geçişi)
        i128 = int128_var(girdi)
        x01 = DN.KE.x01_donuslu_islevler(girdi.birimler, i128)
        onsozler_ = {k: B.dizi_donen_onsoz(v, i128, x01) for k, v in onsozler_.items()}
    uclu = hedef_uclusu(girdi)
    kok = proje_koku / DIZIN
    if kok.is_symlink() or (kok.exists() and not kok.is_dir()):
        raise ValueError(f"{kok} dizin değil")
    if kok.exists():
        shutil.rmtree(kok)
    for k in sorted(onsozler_):
        hedef = proje_koku / onsoz_yolu(k)
        hedef.parent.mkdir(parents=True, exist_ok=True)
        hedef.write_text(onsozler_[k].metin, encoding=METIN_KODLAMASI)
    sonuclar: dict[str, BirimDonusumu] | None = None
    cagri_b: CU.ProjeBaglami | None = None
    if donusum is not None:
        if donusum.derleyici is None:
            logger.warning("geri_kurma: dönüşüm %s", ATLANDI_DERLEYICI_YOK)
        else:
            cagri_b = cagri_baglami(girdi, evren, donusum)      # F-1; bayrak kapalıyken None
            sonuclar = donusturulenler(proje_koku, girdi, evren, onsozler_, uclu, donusum, cagri_b)
            _bos_dizinleri_sil(kok / BIRIM_DIZINI, kok)
    kopyali = {k for k, r in (sonuclar or {}).items() if r.metin is not None}
    komutlar = [derleme_kaydi(proje_koku, k, uclu, kopya_yolu(k) if k in kopyali else None)
                for k in sorted(onsozler_)] + list(ek_kayitlar)
    (kok / KOMUT_DOSYASI).write_text(json.dumps(komutlar, ensure_ascii=False, indent=1) + "\n",
                                     encoding=METIN_KODLAMASI)
    kayit = kayit_kur(girdi, evren, onsozler_, uclu)
    if donusum is not None:
        bilgi = girdi.program_bilgisi or {}
        kayit["donusum"] = donusum_kaydi(donusum, sonuclar, DN.veri_modeli(
            bilgi.get("address_size"), bilgi.get("executable_format")))
        kayit["modul_surumleri"][Path(DN.__file__).name] = hashlib.sha256(
            Path(DN.__file__).read_bytes()).hexdigest()
        if donusum.kismi in DN.KISMI_ACIKLAR:
            kayit["modul_surumleri"][Path(DN.KE.__file__).name] = hashlib.sha256(
                Path(DN.KE.__file__).read_bytes()).hexdigest()
        if donusum.cagri in CU.CAGRI_ACIKLAR and sonuclar is not None:     # F-1 (kapalıyken kayıt aynen)
            kayit["donusum"]["cagri"] = cagri_kaydi(donusum, sonuclar, cagri_b)
            kayit["modul_surumleri"][Path(CU.__file__).name] = hashlib.sha256(
                Path(CU.__file__).read_bytes()).hexdigest()
    if ek_bolum is not None:
        kayit["veri"] = dict(ek_bolum)
    # Süre kayda yazılmaz (belirlenimcilik: iki koşu bayt eşit); adım onu kendi sayacına yazar.
    (kok / KAYIT_DOSYASI).write_text(json.dumps(kayit, ensure_ascii=False, indent=1) + "\n",
                                     encoding=METIN_KODLAMASI)
    kayit = dict(kayit)
    kayit["sure_sn"] = round(time.monotonic() - t0, 3)
    return kayit
