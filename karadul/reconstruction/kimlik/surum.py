"""PK-9 — başvuru seçici: ikilinin program sürümünü dizgilerden okumak ve aday başvurular arasından seçmek.

Öğrenme yok; kural listesi küçük ve yazılı (``docs/arge/2026-11-19_mythos/kimlik/PK-9_on_kayit.md``). Program adına
özel kural yoktur: program adı bir GİRDİDİR (hedefin dosya adı), kurallar her programa aynı uygulanır.

Sürüm biçimi ``SURUM_DESENI``: ``\\d+\\.\\d+(\\.\\d+)?[a-z]?`` (``3.5a``, ``9.7``, ``1.5.7``).

Dizgi kuralları (``surum_dizgileri`` yalnız bu biçimlerdeki dizgileri döndürür; ``program_surumu`` sırayla dener):

- **B (birleşik):** ``<ad> <sürüm>``, ``<ad> v<sürüm>``, ``<ad>-<sürüm>``, ``<ad>-v<sürüm>``, ``<ad> version <sürüm>``.
  ``<ad>`` harfle başlayan sözcük (iç tire parçaları olabilir); öncesinde sözcük / ``. / -`` karakteri, sürümden
  sonra sözcük karakteri ya da nokta olmamalı (``libfoo-2.1.so.7``, ``ISO-8859-1-Windows-3.1`` sürüm DEĞİL).
  Program sürümü sayılması için ``<ad>`` program adına eşit olmalı (büyük / küçük harf duyarsız).
- **V (``v`` önekli):** tek başına ``v<sürüm>`` dizgisi (``v`` öneki bağlamdır).
- **Y (yalın):** tek başına ``<sürüm>`` dizgisi. **Bağlamsız yalın sayı sürüm SAYILMAZ** (``1.3.1`` gibi gömülü
  kitaplık sürümleri yalın durur). Bağlam (kural Y-B): ikilide program adını taşıyan bir sürüm biçim dizgisi
  (``<program> %s``, sözcük sınırlı) VAR ve ikilide yalnız BİR farklı yalın sürüm dizgisi var.

``program_surumu`` sırası: B → V → Y-B; bir kuralın hükmü tek bir farklı sürüm değilse ``belirsiz`` (sonraki
kurala geçilmez: çelişen kanıt varken daha zayıf kurala inilmez); hiçbir kural bir şey bulmazsa ``yok``.

Seçici (``basvuru_sec``): aday başına çapa sayısı = hedefle ortak dizgi sayısı (en az ``DIZGI_EN_KISA``
karakter; fonksiyon bağı biliniyorsa yalnız tek fonksiyonda geçen = "tekil" dizgiler); puan = çapa / hedefin dizgi
sayısı. Hedefin program sürümü biliniyor ve tek bir adayınkiyle aynıysa o aday doğrudan seçilir (``surum``).
En iyi ile ikinci arasındaki çapa farkı ``SECIM_MARJI``'nın altındaysa ``belirsiz``.

Kurallar ve seçici saftır: dosya okumaz, süreç başlatmaz; dizgiler çağırandan gelir (Ghidra ``ghidra_strings.json``
dökümü ya da ``c_dizgileri`` ile ikilinin baytları). Tek okuyan yer ``calisma_alani_dizgileri`` /
``surum_etiketi`` (PK-4 köken kaydının etiketi; ikili çalıştırılmaz, yalnız okunur). Ad kararını etkilemez.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

SURUM_DESENI = r"\d+\.\d+(?:\.\d+)?[a-z]?"
_SURUM_SONU = r"(?![\w.])"
_AD_DESENI = r"[A-Za-z][A-Za-z0-9_+]*(?:-[A-Za-z][A-Za-z0-9_+]*)*"

_YALIN = re.compile(rf"^{SURUM_DESENI}$")
_V_ONEKLI = re.compile(rf"^v({SURUM_DESENI})$")
_BIRLESIK = re.compile(
    rf"(?<![\w./-])({_AD_DESENI})(?: version | v| |-v?)({SURUM_DESENI}){_SURUM_SONU}")

# Kural adları (köken kaydı / ölçüm)
KURAL_B = "B"
KURAL_V = "V"
KURAL_YB = "Y-B"

# program_surumu durumları
OKUMA_TAMAM = "tamam"
OKUMA_BELIRSIZ = "belirsiz"
OKUMA_YOK = "yok"

# Karşılaştırma hükümleri
AYNI = "ayni"
FARKLI = "farkli"
BILINMIYOR = "bilinmiyor"

# Seçici
DIZGI_EN_KISA = 4        # çapa sayılan en kısa dizgi (eşleyicinin ``Param.dizgi_min`` öntanımıyla aynı değer)
SECIM_MARJI = 1          # en iyi − ikinci çapa sayısı bundan küçükse ``belirsiz``
SECIM_SURUM = "surum"
SECIM_CAPA = "capa"
SECIM_BELIRSIZ = "belirsiz"
SECIM_ADAY_YOK = "aday_yok"

# ``c_dizgileri``: yazdırılabilir ASCII (sekme dahil) ve en kısa uzunluk (``/usr/bin/strings -n 3`` ile aynı eşik)
C_DIZGI_EN_KISA = 3


@dataclass(frozen=True)
class SurumDizgisi:
    kural: str               # ``KURAL_B`` / ``KURAL_V`` / ``KURAL_YB`` adayı (yalın dizgi için ``"Y"``)
    surum: str
    ad: Optional[str] = None  # B kuralında ``<ad>``


@dataclass(frozen=True)
class ProgramSurumu:
    durum: str                       # ``OKUMA_TAMAM`` / ``OKUMA_BELIRSIZ`` / ``OKUMA_YOK``
    surum: Optional[str] = None
    kural: Optional[str] = None
    adaylar: tuple[str, ...] = ()    # belirsizlikte çelişen sürümler (sıralı)


def dizgi_degerleri(strings: Any) -> list[str]:
    """Ghidra ``ghidra_strings.json`` sözlüğü (``{"strings": [{"value": …}]}``) ya da düz dizgi listesi → liste."""
    if isinstance(strings, dict):
        return [s.get("value") or "" for s in strings.get("strings") or [] if isinstance(s, dict)]
    if isinstance(strings, (list, tuple, set, frozenset)):
        return [s for s in strings if isinstance(s, str)]
    return []


def c_dizgileri(veri: bytes, en_kisa: int = C_DIZGI_EN_KISA) -> list[str]:
    """İkilinin baytlarındaki NUL ile sınırlı yazdırılabilir ASCII dizgileri (C dizgileri), dosya sırasıyla.

    ``/usr/bin/strings -a -n <en_kisa>`` çıktısının, iki ucu NUL (ya da dosya başı) olan alt kümesi: kod baytlarının
    rastgele yazdırılabilir parçaları elenir. İkili çalıştırılmaz; yalnız okunmuş baytlar.
    """
    out: list[str] = []
    for m in re.finditer(rb"(?:(?<=\x00)|^)([\t\x20-\x7e]{%d,})\x00" % en_kisa, veri):
        out.append(m.group(1).decode("ascii"))
    return out


def surum_dizgileri(strings: Any) -> list[SurumDizgisi]:
    """Sürüm biçimli dizgiler (kural adaylarıyla). Yalın dizgi ``"Y"`` etiketiyle döner (tek başına sürüm değil)."""
    out: list[SurumDizgisi] = []
    for d in dizgi_degerleri(strings):
        s = d.strip()
        if not s:
            continue
        if _YALIN.match(s):
            out.append(SurumDizgisi("Y", s))
            continue
        m = _V_ONEKLI.match(s)
        if m:
            out.append(SurumDizgisi(KURAL_V, m.group(1)))
            continue
        for b in _BIRLESIK.finditer(s):
            out.append(SurumDizgisi(KURAL_B, b.group(2), b.group(1)))
    return out


def _bicim_baglami(degerler: Iterable[str], program: str) -> bool:
    """İkilide ``<program> %s`` biçim dizgisi var mı (program adı sözcük sınırlı, büyük / küçük harf duyarsız)."""
    d = re.compile(rf"(?<![\w-]){re.escape(program)} %s", re.IGNORECASE)
    return any(d.search(v) for v in degerler)


def _tek(surumler: Iterable[str]) -> list[str]:
    return sorted({s.lower() for s in surumler})


def program_surumu(strings: Any, program: Optional[str]) -> ProgramSurumu:
    """İkilinin program sürümü (kural sırası B → V → Y-B). ``program`` hedefin adı (dosya adı); yoksa B ve Y-B
    uygulanamaz, yalnız V."""
    degerler = dizgi_degerleri(strings)
    adaylar = surum_dizgileri(degerler)
    prog = (program or "").strip().lower()

    if prog:
        b = _tek(a.surum for a in adaylar if a.kural == KURAL_B and (a.ad or "").lower() == prog)
        if len(b) == 1:
            return ProgramSurumu(OKUMA_TAMAM, b[0], KURAL_B)
        if len(b) > 1:
            return ProgramSurumu(OKUMA_BELIRSIZ, None, KURAL_B, tuple(b))

    v = _tek(a.surum for a in adaylar if a.kural == KURAL_V)
    if len(v) == 1:
        return ProgramSurumu(OKUMA_TAMAM, v[0], KURAL_V)
    if len(v) > 1:
        return ProgramSurumu(OKUMA_BELIRSIZ, None, KURAL_V, tuple(v))

    if prog and _bicim_baglami(degerler, prog):
        y = _tek(a.surum for a in adaylar if a.kural == "Y")
        if len(y) == 1:
            return ProgramSurumu(OKUMA_TAMAM, y[0], KURAL_YB)
        if len(y) > 1:
            return ProgramSurumu(OKUMA_BELIRSIZ, None, KURAL_YB, tuple(y))
    return ProgramSurumu(OKUMA_YOK)


def surum_karsilastir(hedef: Optional[str], basvuru: Optional[str]) -> str:
    """İki program sürümünün hükmü: ikisi de biliniyorsa ``AYNI`` / ``FARKLI``, değilse ``BILINMIYOR``."""
    if not hedef or not basvuru:
        return BILINMIYOR
    return AYNI if hedef.lower() == basvuru.lower() else FARKLI


@dataclass
class DizgiOlgusu:
    """Seçicinin girdisi: bir ikilinin dizgi kümesi ve (biliniyorsa) program sürümü."""
    kimlik: str
    dizgiler: frozenset[str]
    surum: Optional[str] = None
    surum_kurali: Optional[str] = None


def dizgi_olgusu(kimlik: str, strings: Any, program: Optional[str] = None,
                 tekil: Optional[Iterable[str]] = None) -> DizgiOlgusu:
    """Seçici girdisi kur. ``tekil`` verilirse (fonksiyon bağı biliniyor: yalnız tek fonksiyonda geçen dizgiler)
    çapa kümesi odur; verilmezse bütün dizgiler. Sürüm ``program_surumu`` ile bütün dizgilerden okunur."""
    degerler = dizgi_degerleri(strings)
    ps = program_surumu(degerler, program)
    kume = tekil if tekil is not None else degerler
    return DizgiOlgusu(kimlik, frozenset(s for s in kume if len(s) >= DIZGI_EN_KISA),
                       ps.surum if ps.durum == OKUMA_TAMAM else None,
                       ps.kural if ps.durum == OKUMA_TAMAM else None)


@dataclass
class Secim:
    aday: Optional[str]                  # seçilen adayın kimliği; ``belirsiz`` / ``aday_yok`` ise ``None``
    puan: float                          # seçilenin (belirsizde en iyinin) puanı
    ikinci: float                        # ikinci adayın puanı (tek aday varsa 0)
    durum: str                           # ``SECIM_SURUM`` / ``SECIM_CAPA`` / ``SECIM_BELIRSIZ`` / ``SECIM_ADAY_YOK``
    capalar: dict[str, int] = field(default_factory=dict)    # aday → çapa sayısı
    puanlar: dict[str, float] = field(default_factory=dict)  # aday → puan


def capa_sayisi(hedef: DizgiOlgusu, aday: DizgiOlgusu) -> int:
    """Hedefle adayın ortak (çapa) dizgi sayısı."""
    return len(hedef.dizgiler & aday.dizgiler)


def basvuru_sec(hedef: DizgiOlgusu, adaylar: Sequence[DizgiOlgusu]) -> Secim:
    """Aday başvurular arasından seçim (öğrenme yok). Dönüş: ``Secim`` (aday, puan, ikinci, durum)."""
    if not adaylar:
        return Secim(None, 0.0, 0.0, SECIM_ADAY_YOK)
    payda = len(hedef.dizgiler)
    capalar = {a.kimlik: capa_sayisi(hedef, a) for a in adaylar}
    puanlar = {k: (c / payda if payda else 0.0) for k, c in capalar.items()}

    havuz = list(adaylar)
    durum = SECIM_CAPA
    if hedef.surum:
        esli = [a for a in adaylar if a.surum and a.surum.lower() == hedef.surum.lower()]
        if len(esli) == 1:
            k = esli[0].kimlik
            ikinci = max((p for kk, p in puanlar.items() if kk != k), default=0.0)
            return Secim(k, puanlar[k], ikinci, SECIM_SURUM, capalar, puanlar)
        if len(esli) > 1:
            havuz = esli

    sira = sorted(havuz, key=lambda a: (-capalar[a.kimlik], a.kimlik))
    en_iyi = sira[0]
    ikinci_c = capalar[sira[1].kimlik] if len(sira) > 1 else 0
    ikinci_p = puanlar[sira[1].kimlik] if len(sira) > 1 else 0.0
    if len(sira) > 1 and capalar[en_iyi.kimlik] - ikinci_c < SECIM_MARJI:
        return Secim(None, puanlar[en_iyi.kimlik], ikinci_p, SECIM_BELIRSIZ, capalar, puanlar)
    if payda == 0 or capalar[en_iyi.kimlik] == 0:
        return Secim(None, 0.0, ikinci_p, SECIM_BELIRSIZ, capalar, puanlar)
    return Secim(en_iyi.kimlik, puanlar[en_iyi.kimlik], ikinci_p, durum, capalar, puanlar)


# ---------------------------------------------------------------- PK-4 köken kaydı etiketi (okuyan tek yer)
ETIKET_KAYNAGI = "pk9"


def calisma_alani_dizgileri(static: Optional[Path | str], ikili: Optional[Path | str]) -> list[str]:
    """Çalışma alanının Ghidra dizgi dökümü (``static/ghidra_strings.json``) + ikilinin C dizgileri.

    Ölçüm A'nın "Ghidra + bayt" girdisi. Okunamayan parça atlanır (hata yükseltmez; boş liste olabilir).
    """
    out: list[str] = []
    if static is not None:
        try:
            out += dizgi_degerleri(json.loads((Path(static) / "ghidra_strings.json")
                                              .read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError):
            pass
    if ikili is not None:
        try:
            out += c_dizgileri(Path(ikili).read_bytes())
        except OSError:
            pass
    return out


def _okuma_kaydi(ps: ProgramSurumu, program: Optional[str]) -> dict[str, Any]:
    return {"program": program, "durum": ps.durum, "surum": ps.surum, "kural": ps.kural,
            "celisen": len(ps.adaylar)}


def surum_etiketi(hedef_static: Optional[Path | str], hedef_ikili: Optional[Path | str],
                  basvuru_static: Optional[Path | str], basvuru_ikili: Optional[Path | str]) -> dict[str, Any]:
    """İki tarafın program sürümü ve hükmü (``AYNI`` / ``FARKLI`` / ``BILINMIYOR``): PK-4 köken kaydına etiket.

    Program adı ikilinin dosya adıdır (ikili yoksa ad yok: yalnız V kuralı). Ad kararını etkilemez.
    """
    taraflar = []
    for st, ik in ((hedef_static, hedef_ikili), (basvuru_static, basvuru_ikili)):
        program = Path(ik).name if ik is not None else None
        taraflar.append((program_surumu(calisma_alani_dizgileri(st, ik), program), program))
    (ph, hp), (pb, bp) = taraflar
    hukum = surum_karsilastir(ph.surum if ph.durum == OKUMA_TAMAM else None,
                              pb.surum if pb.durum == OKUMA_TAMAM else None)
    return {"kaynak": ETIKET_KAYNAGI, "hukum": hukum, "hedef": _okuma_kaydi(ph, hp),
            "basvuru": _okuma_kaydi(pb, bp)}
