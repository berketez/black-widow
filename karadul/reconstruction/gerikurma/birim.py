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

Saf: derleyici çağırmaz, hiçbir şey çalıştırmaz; yalnız dosya okur ve (``yaz``) ``geri_kurma/``
altına yazar. Proje ağacının geri kalanına (``src/``, ``include/``, ad haritaları) dokunmaz.
"""
from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Mapping

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import imza_tablosu as I
from karadul.reconstruction.gerikurma import pcode_baslik as PB
from karadul.reconstruction.gerikurma import tip_kumesi as T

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
DERLEYICI = "clang"
DIL_BAYRAGI = "-std=c11"
DERLE_BAYRAGI = "-c"
METIN_KODLAMASI = "utf-8"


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


def derleme_argumanlari(birim: str, uclu: str | None) -> list[str]:
    hedef = [f"--target={uclu}"] if uclu else []
    return [DERLEYICI, *hedef, DIL_BAYRAGI, f"-I{BASLIK_DIZINI}",
            "-include", TYPES_H, "-include", onsoz_yolu(birim), DERLE_BAYRAGI, birim]


def derleme_kaydi(proje_koku: Path, birim: str, uclu: str | None) -> dict:
    return {"directory": str(proje_koku), "file": birim, "arguments": derleme_argumanlari(birim, uclu)}


def hedef_uclusu(girdi: Girdi) -> str | None:
    """Kurucunun (Makefile / CMake / compile_commands) kullandığı üçlü: tek tanım orada."""
    from karadul.reconstruction.c_project_builder import target_triple
    return target_triple(girdi.program_bilgisi)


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


def yaz(proje_koku: Path, girdi: Girdi) -> dict:
    """``geri_kurma/`` ağacını yazar (önsözler, komutlar, kayıt) ve kaydı döner.

    Proje kökünün başka hiçbir yerine yazmaz; ağaç önceden varsa yalnız bu üç türden dosyalar
    üzerine yazılır (eski birimin önsözü kalmaz: ağaç baştan kurulur).
    """
    t0 = time.monotonic()
    proje_koku = Path(proje_koku)
    evren, onsozler_ = onsozler(girdi)
    uclu = hedef_uclusu(girdi)
    kok = proje_koku / DIZIN
    if kok.is_symlink() or (kok.exists() and not kok.is_dir()):
        raise ValueError(f"{kok} dizin değil")
    if kok.exists():
        import shutil
        shutil.rmtree(kok)
    for k in sorted(onsozler_):
        hedef = proje_koku / onsoz_yolu(k)
        hedef.parent.mkdir(parents=True, exist_ok=True)
        hedef.write_text(onsozler_[k].metin, encoding=METIN_KODLAMASI)
    komutlar = [derleme_kaydi(proje_koku, k, uclu) for k in sorted(onsozler_)]
    (kok / KOMUT_DOSYASI).write_text(json.dumps(komutlar, ensure_ascii=False, indent=1) + "\n",
                                     encoding=METIN_KODLAMASI)
    kayit = kayit_kur(girdi, evren, onsozler_, uclu)
    # Süre kayda yazılmaz (belirlenimcilik: iki koşu bayt eşit); adım onu kendi sayacına yazar.
    (kok / KAYIT_DOSYASI).write_text(json.dumps(kayit, ensure_ascii=False, indent=1) + "\n",
                                     encoding=METIN_KODLAMASI)
    kayit = dict(kayit)
    kayit["sure_sn"] = round(time.monotonic() - t0, 3)
    return kayit
