#!/usr/bin/env python
"""KİMLİK hattı — ölçüm verisi: kimlik → (ürün olgusu + GT), PK-3.

Araştırma betiği ``scripts/arge/kimlik/veri.py``'nin GT bağlama kısmının kalıcı karşılığı:
  - olgu çıkarımı YALNIZ ürün modülünden (``karadul.reconstruction.kimlik.olgu.calisma_alanindan``); burada
    olgu okuyucusu yok;
  - GT, ``ks1_olc`` yardımcılarıyla (``gt_elf``, ``gt_mac``; içe aktarılır, kopyalanmaz) Ghidra adres uzayında
    bağlanır ve ölçünün tam eşitlik tanımına indirilir (``norm_gt``: Mach-O ``_`` soyulur, derleyici klonu
    tabanına iner);
  - başvuru tarafında eşleyicinin okuduğu adlar (``Fonksiyon.adlar``) GT'den yazılır (araştırma turunun
    "başvuru adları GT'den" düzeni; ``adlar_gt=False`` ürünün kendi öntanımını, yani sembollü başvurunun Ghidra
    adını bırakır).

Kimlik sözdizimi (araştırmayla aynı): ``debian/<program>[/<ikili>]``, ``mac/<program>``, ``macgnu/<ad>``,
``macgnu2/<ad>``, ``macgcc/<ad>``, ``macsym/<ad>``, ``korpus/<korpus>/<ad>``; ek olarak ``s8/debian/<program>[/<ikili>]``
(bugünkü S8 ürün tabanı; PK-4 ön işi).

Kökler TEK yerde: ``KOKLER``. Öntanımlar ``varsayilan_kokler()``'de; ezme sırası: öntanım < ortam değişkeni
``KARADUL_KIMLIK_<AD>`` (ör. ``KARADUL_KIMLIK_GIRDI``) < ``kokleri_ayarla(ad=yol)`` (``kimlik_olc --kok AD=YOL``).
``girdi`` kökü araştırma kökünün (silinen ``runs/arge-2026-11-19/kimlik``) yerini tutan ortak girdi köküdür
(``gcc/``, ``ek/macsym/``, ``onarim18/``); ``onarim18`` ayrıca verilmezse ``<girdi>/onarim18`` olur.
Yeni kök eklemek için ``KOKLER``'e bir anahtar eklenir.

Bu modül hiçbir yere yazmaz; Ghidra koşusu yapmaz.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

_BURASI = Path(__file__).resolve().parent
REPO = _BURASI.parents[1]
for _y in (str(_BURASI), str(REPO)):
    if _y not in sys.path:
        sys.path.insert(0, _y)

import ks1_olc as ks1  # noqa: E402
from karadul.reconstruction.kimlik import olgu as OLGU  # noqa: E402

ORTAM_ONEKI = "KARADUL_KIMLIK_"


def varsayilan_kokler() -> dict[str, Path]:
    """Öntanım kökler + ortam değişkeni ezmesi (``KARADUL_KIMLIK_<AD büyük harf>``)."""
    olcum = Path.home() / "karadul_olcum"
    kok = {
        "taban": olcum / "runs" / "urun-onarim-a62f15e",          # 119'luk birleşik ölçüm (debian/, mac/)
        "girdi": olcum / "kimlik_girdi_v2",                        # gcc/, ek/macsym/, onarim18/ (PK-3)
        "debian_indir": olcum / "downloads" / "debian13",          # dbgsym (ks1.gt_elf)
        "mac_veri": REPO / "workspaces" / "olcum_mac",             # Mac GT (ks1.gt_mac)
        "korpus": olcum / "corpus",                                # korpus GT
        "korpus_kosu": olcum / "runs" / "aday-f893d72",            # korpus koşuları
        "s8": olcum / "runs" / "dalga1-2026-11-23" / "ANA" / "s8_taban_716ae688",
        "n2_tabaka": olcum / "n2_tabaka",                          # tabaka verisi (kimlik sözdizimi PK-6'da)
        "olgu": olcum / "runs" / "arge-2026-11-19" / "olgu" / "olgu.jsonl.gz",   # OLGU kaynak sınıfı tablosu
    }
    for ad in list(kok):
        deger = os.environ.get(ORTAM_ONEKI + ad.upper())
        if deger:
            kok[ad] = Path(deger).expanduser()
    onarim = os.environ.get(ORTAM_ONEKI + "ONARIM18")
    kok["onarim18"] = Path(onarim).expanduser() if onarim else kok["girdi"] / "onarim18"
    return kok


KOKLER: dict[str, Path] = varsayilan_kokler()


def kokleri_ayarla(**ezme: Any) -> dict[str, Path]:
    """Kökleri çalışma anında ez (``kimlik_olc --kok``). Önbelleği boşaltır. ``girdi`` değişip ``onarim18``
    verilmediyse ``onarim18`` = ``<girdi>/onarim18``."""
    for ad, yol in ezme.items():
        if ad not in KOKLER:
            raise KeyError(f"bilinmeyen kök: {ad} (bilinenler: {', '.join(sorted(KOKLER))})")
        KOKLER[ad] = Path(yol).expanduser()
    if "girdi" in ezme and "onarim18" not in ezme:
        KOKLER["onarim18"] = KOKLER["girdi"] / "onarim18"
    _ONBELLEK.clear()
    return dict(KOKLER)


def kok_ezmesi_coz(satirlar: list[str]) -> dict[str, str]:
    """``["girdi=/yol", …]`` → sözlük (argüman ayrıştırma)."""
    out: dict[str, str] = {}
    for s in satirlar:
        ad, esit, yol = s.partition("=")
        if not esit or not ad or not yol:
            raise ValueError(f"--kok AD=YOL bekleniyor: {s!r}")
        out[ad.strip()] = yol.strip()
    return out


def norm_gt(adlar: list[str], platform: str) -> tuple[str, ...]:
    """GT adlarını ölçünün tam eşitlik tanımına indir: Mach-O ``_`` soyulur, derleyici klonu tabana iner.

    Makine dışlayıcısı parçası (``OUTLINED_FUNCTION_N``; taban boş) ad sayılmaz.
    """
    out = []
    for a in adlar:
        a = ks1.platform_adi(a, platform)
        t = ks1.klon_tabani(a)
        if t == "":
            continue
        out.append(t if t is not None else a)
    return tuple(sorted(set(out)))


def _json(yol: Path) -> Any:
    with open(yol, encoding="utf-8") as f:
        return json.load(f)


def spec(kimlik: str) -> dict[str, Any]:
    """Kimlik → (platform, program, ad, koşu kökü, GT kaynağı). Kökler ``KOKLER``'den."""
    p = kimlik.split("/")
    K = KOKLER
    if p[0] == "s8" and len(p) >= 3 and p[1] == "debian":
        s = spec("/".join(p[1:]))
        return dict(s, kok=K["s8"] / s["kok"].relative_to(K["taban"]))
    if p[0] == "debian" and len(p) == 2:
        return dict(platform="debian", program=p[1], ad=p[1], kok=K["taban"] / "debian" / p[1] / p[1])
    if p[0] == "debian" and len(p) == 3:
        return dict(platform="debian", program=p[1], ad=p[2], kok=K["taban"] / "debian" / p[1] / p[2])
    if p[0] == "mac" and len(p) == 2:
        return dict(platform="mac", program=p[1], ad=p[1], kok=K["taban"] / "mac" / p[1], mac_veri=K["mac_veri"])
    if p[0] == "macgnu" and len(p) == 2:
        if p[1] == "gcat":
            return dict(platform="mac", program="gcat", ad="gcat",
                        kok=K["onarim18"] / "P-S3" / "A" / "macgnu" / "gcat",
                        mac_veri=K["onarim18"] / "P-S3" / "mac_gnulib")
        return dict(platform="mac", program=p[1], ad=p[1], kok=K["onarim18"] / "P-S3b" / "A" / "macgnu" / p[1],
                    mac_veri=K["onarim18"] / "P-S3b" / "mac_kabul")
    if p[0] == "macgcc" and len(p) == 2:
        # aynı sürümün Homebrew GCC 16 derlemesi (DEFTER.md §5.9; PK-3 girdi kökü ``gcc/``)
        return dict(platform="mac", program=p[1], ad=p[1], kok=K["girdi"] / "gcc" / "kosu" / p[1],
                    mac_veri=K["girdi"] / "gcc")
    if p[0] == "macgnu2" and len(p) == 2:
        eski = spec("macgnu/" + p[1])
        return dict(eski, kok=K["girdi"] / "ek" / "macgnu2" / p[1])
    if p[0] == "macsym" and len(p) == 2:
        # Mac ikilisinin SEMBOLLÜ analizi (başvuru olarak). GT adresleri soyulmuş kopyayla aynı.
        return dict(platform="mac", program=p[1], ad=p[1], kok=K["girdi"] / "ek" / "macsym" / p[1],
                    mac_veri=K["mac_veri"], sembollu=True)
    if p[0] == "korpus" and len(p) == 3:
        return dict(platform="debian", program=p[1], ad=p[2], kok=K["korpus_kosu"] / p[1] / p[2], korpus=p[1])
    raise ValueError(f"bilinmeyen kimlik: {kimlik}")


def girdi_var_mi(kimlik: str) -> tuple[bool, str]:
    """Kimliğin çalışma alanı diskte mi (tek ``static/``)? (var, neden)."""
    try:
        s = spec(kimlik)
        ks1._tek_static(s["kok"])
    except (ValueError, OSError) as h:
        return False, str(h)
    return True, "tamam"


def _gt_korpus(e: ks1.Elf, korpus: str) -> ks1.GtBirimi:
    """``corpus/<korpus>/gt/<ad>.gt.json`` (``function_f1.extract_gt`` çıktısı) → Ghidra adres uzayı.

    ``ks1.gt_elf``'in aynısı; tek fark GT'nin hazır JSON'dan okunması (dbgsym paketi yerine).
    """
    f1 = ks1._f1()
    gt = _json(KOKLER["korpus"] / korpus / "gt" / f"{e.ad}.gt.json")
    soyulmus = KOKLER["korpus"] / korpus / "bin" / e.ad
    if f1.sha256_file(soyulmus) != gt["stripped_sha256"]:
        raise ks1.OnkosulHatasi(f"{e.ad}: korpus ikilisinin sha256'sı GT ile uyuşmuyor")
    gfonk = f1.load_ghidra_functions(Path(e.static) / "ghidra_functions.json")
    giris = int(gt["entry"], 16)
    entry_ofseti, entry_kaynagi = f1.derive_image_offset(gfonk, giris, gt["elf_type"])
    ofset, kaynak = ks1.elf_ofseti(e.ad, Path(e.static), soyulmus, gfonk, giris, entry_ofseti, entry_kaynagi)
    turler = f1.classify_detected(gfonk, gt["exec_sections"], ofset)
    adsiz = {g["addr"] - ofset for g in gfonk if not g["is_thunk"]
             and turler.get(g["addr"] - ofset) == "code"
             and f1.is_generic_name(g["name"], [g["addr"] - ofset, g["addr"]])}
    adlar: dict[int, list[str]] = {}
    nufus: set[int] = set()
    export_gt: set[int] = set()
    for fn in gt["functions"]:
        dosya = int(fn["addr"], 16)
        adlar[dosya + ofset] = list(fn["names"])
        if fn.get("exported"):
            export_gt.add(dosya + ofset)
        elif not fn["crt"] and dosya in adsiz and not ks1.gt_klon_mu(fn["names"], ks1.PLATFORM_DEBIAN):
            nufus.add(dosya + ofset)
    return ks1.GtBirimi(adlar, nufus, export_gt, {"gt": "korpus", "ofset": f"0x{ofset:x}", "ofset_kaynagi": kaynak,
                                                  "gt_fonksiyon": len(gt["functions"])})


def _gt_mac_sembollu(e: ks1.Elf, mac_veri: Path) -> ks1.GtBirimi:
    """Sembollü (soyulmamış) Mach-O koşusu için GT: adresler soyulmuş kopyanın GT'siyle aynıdır. Koşulan dosya
    GT'nin ÖZGÜN ikilisi olmalı (sha256 denetlenir). Nüfus boş: bu ikili yalnız başvuru olarak kullanılır."""
    import macho_measure as mm
    belge = _json(mm.gt_path(Path(mac_veri), e.program))
    hedef = _json(e.kosu / "raw" / "target_info.json")
    if hedef.get("file_hash") != belge.get("orig_sha256"):
        raise ks1.OnkosulHatasi(f"{e.program}: analiz edilen dosya GT'nin özgün (sembollü) ikilisi değil")
    adlar = ks1._mf().gt_from_json(belge)
    return ks1.GtBirimi(adlar, set(), set(), {"gt": "sembollu", "gt_fonksiyon": len(adlar)})


def gt_bagla(s: dict[str, Any], e: ks1.Elf) -> ks1.GtBirimi:
    if "korpus" in s:
        return _gt_korpus(e, s["korpus"])
    if s.get("sembollu"):
        return _gt_mac_sembollu(e, s["mac_veri"])
    if s["platform"] == ks1.PLATFORM_MAC:
        return ks1.gt_mac(e, s["mac_veri"])
    return ks1.gt_elf(e, KOKLER["debian_indir"])


@dataclass
class Ikili:
    """Ölçüm birimi: ürün olgusu (GT'siz) + GT (ölçüm tarafı)."""
    kimlik: str
    platform: str                               # ölçüm platformu: "debian" / "mac" (GT normalleştirmesi)
    olgu: OLGU.IkiliOlgusu
    gt: dict[int, tuple[str, ...]]              # adres → normalleştirilmiş GT adları (yalnız olgudaki fonksiyonlar)
    nufus_k: frozenset[int]                     # ad bekleyen (ks1 nüfus tanımı), olgudaki fonksiyonlarla kesişim
    kunye: dict[str, Any] = field(default_factory=dict)

    @property
    def fonk(self) -> dict[int, OLGU.Fonksiyon]:
        return self.olgu.fonk

    @property
    def static(self) -> Path:
        return self.olgu.static

    @property
    def nufus(self) -> list[int]:
        return sorted(self.nufus_k)

    def ad(self, a: int) -> tuple[str, ...]:
        return self.gt.get(a, ())

    def nufusta(self, a: int) -> bool:
        return a in self.nufus_k


def ikili_kur(kimlik: str, platform: str, olgu: OLGU.IkiliOlgusu, gt_adlar: dict[int, list[str]],
              nufus: set[int], kunye: Optional[dict[str, Any]] = None, adlar_gt: bool = True) -> Ikili:
    """Olgu + ham GT → ölçüm birimi (sınamalar sentetik olguyla da buradan kurar)."""
    gt = {a: norm_gt(list(n), platform) for a, n in gt_adlar.items() if a in olgu.fonk}
    if adlar_gt:
        for a, f in olgu.fonk.items():
            f.adlar = gt.get(a, ())
    nk = frozenset(a for a in nufus if a in olgu.fonk)
    k = dict(kunye or {})
    k.update(gt_adres=len(gt_adlar), nufus=len(nufus), nufus_fonkta=len(nk), fonk=len(olgu.fonk),
             adlar_kaynagi="gt" if adlar_gt else "urun")
    return Ikili(kimlik, platform, olgu, gt, nk, k)


_ONBELLEK: dict[tuple[str, bool, bool], Ikili] = {}


def yukle(kimlik: str, pcode: bool = True, adlar_gt: bool = True) -> Ikili:
    """Kimlik → ölçüm birimi (süreç içi önbellekli)."""
    anahtar = (kimlik, pcode, adlar_gt)
    if anahtar in _ONBELLEK:
        return _ONBELLEK[anahtar]
    s = spec(kimlik)
    static = ks1._tek_static(s["kok"])
    e = ks1.Elf(s["platform"], s["program"], s["ad"], static, static.parent)
    gt = gt_bagla(s, e)
    P = OLGU.calisma_alanindan(static, kimlik=kimlik, pcode=pcode)
    I = ikili_kur(kimlik, s["platform"], P, gt.adlar, gt.nufus, dict(gt.kunye, static=str(static)), adlar_gt)
    _ONBELLEK[anahtar] = I
    return I


def main(argv: list[str]) -> int:
    for k in argv:
        ik = yukle(k)
        print(k, json.dumps({"fonk": len(ik.fonk), "gt_li": sum(1 for a in ik.fonk if ik.ad(a)),
                             "nufus": len(ik.nufus_k), "bilinen": sum(1 for f in ik.fonk.values() if f.bilinen),
                             "kunye": ik.kunye}, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
