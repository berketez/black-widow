"""PK-2 — kimlik hattının olgu çıkarımı: bir çalışma alanının Ghidra dökümünden fonksiyon başına olgu (GT'siz).

Kaynak: araştırma yükleyicisi ``scripts/arge/kimlik/veri.py`` (``Fonk``, ``yukle``'nin GT'siz kısmı,
``isaretci_yuvalari``, ``yuva_komsulari``); davranış aynıdır, eşdeğerliği ``scripts/arge/kimlik/esdegerlik.py``
ölçer (``kimlik/PK-2.md``). Ürüne bağlı değildir: hiçbir akış bu modülü çağırmaz (PK-4 bağlar).

Girdi: çalışma alanının ``static/`` dizini (``ghidra_functions.json``, ``ghidra_call_graph.json``,
``ghidra_strings.json``, ``ghidra_xrefs.json``, ``ghidra_cfg.json``, ``ghidra_output/pcode.jsonl``) ve isteğe
bağlı olarak analiz edilen ikilinin yolu (yalnız tablo yuvaları için).

- **Bilinen ad** (``jenerik_ad``): ölçümdeki tanım (``scripts/measurement/function_f1.is_generic_name``) esas alınır
  (plan PK-2 adım 1). Ürünün ``_feedback_naming_candidates._is_unnamed``'i dört çalışma alanında farklı küme verdi
  (``_INIT_`` / ``_FINI_`` / ``entry`` ürün tanımında jenerik değil; ``kimlik/PK-2_on_kayit.md`` E4). Ürün kodu ölçüm
  betiğini içe aktaramadığı için tanım burada yazılı; ``tests/test_pk2_kimlik_esleyici.py`` aynılığı sınar.
- **Tablo yuvaları** (``isaretci_yuvalari``): ikinci bir yer değiştirme okuyucusu yazılmaz (ÖK-4a). Main'deki okuyucu
  ``karadul.reconstruction.gerikurma.goruntu.Goruntu`` (GK-E2) kullanılır: konumlamalar (``Duzeltme.ad`` boş;
  ELF ``R_AARCH64_RELATIVE``, Mach-O zincirli düzeltmelerin taban kaydırmaları), Ghidra adres uzayında
  (``Nesne.adres_farki``). Yedi ikilide araştırma okuyucusunun (lief) kümesiyle aynı (PK-2 ön kaydı E5).
  Okunamayan biçimde liste boştur ve ``yuva_durumu`` nedeni taşır (uydurma yok).
"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

# Biçim adları tek yerde (``gerikurma.imza_tablosu``; ``karsilastir_komut.Nesne.bicim`` ile aynı değerler)
from karadul.reconstruction.gerikurma.imza_tablosu import BICIM_ELF as ELF
from karadul.reconstruction.gerikurma.imza_tablosu import BICIM_MACHO as MACHO

BILINMIYOR = "bilinmiyor"

# P-code varnode uzay kodları (``pcode.jsonl``): 0 geçici, 1 yazmaç, 2 sabit, 3 bellek adresi
UZAY_SABIT = 2
# İşaretçi boyu (AArch64 / arm64) ve tablo komşuluğunun üst penceresi (yuva sayısı; eşleyici daha dar seçer)
YUVA_BOYU = 8
YUVA_PENCERE_UST = 16
# Thunk zincirinde en çok bu kadar adım izlenir
THUNK_DERINLIK = 4

# Yuva okuma durumları
YUVA_TAMAM = "tamam"
YUVA_IKILI_YOK = "ikili_yok"
YUVA_DESTEKLENMIYOR = "desteklenmiyor"

# ---- jenerik ad (ölçümdeki tanım: function_f1.is_generic_name = AccuracyCalculator._is_unnamed + ek desenler
# + kendi adresini taşıyan yapısal ad) ----
_YER_TUTUCU = (
    re.compile(r"^FUN_[0-9a-fA-F]+$"),
    re.compile(r"^sub_[0-9a-fA-F]+$"),
    re.compile(r"^var_[0-9a-fA-F]+$"),
    re.compile(r"^local_[0-9a-fA-F]+$"),
    re.compile(r"^param_\d+$"),
    re.compile(r"^DAT_[0-9a-fA-F]+$"),
    re.compile(r"^field_0x[0-9a-fA-F]+$"),
    re.compile(r"^PTR_[0-9a-fA-F]+$"),
    re.compile(r"^[a-z]Var\d+$"),
)
_EK_JENERIK = (
    re.compile(r"^thunk_FUN_[0-9a-fA-F]+$"),
    re.compile(r"^(?:LAB|caseD|switchD)_[0-9a-fA-F]+"),
    re.compile(r"^_(?:INIT|FINI)_\d+$"),
    re.compile(r"^_DT_(?:INIT|FINI)$"),
    re.compile(r"^entry$"),
)
_ONALTILIK_PARCA = re.compile(r"^[0-9a-f]{4,}$")

# ---- ad normalleştirmesi (ölçümün tam eşitlik tanımı: ``ks1_olc.platform_adi`` + ``klon_tabani``) ----
_KLON_EKI = re.compile(r"\.(?:isra|constprop|part|cold|lto_priv|clone|llvm|__uniq)(?:\.\d+)*$")
_DIS_PARCA = re.compile(r"^_?OUTLINED_FUNCTION_\d+$")


def _kendi_adresini_tasir(ad: str, adresler: list[int]) -> bool:
    """Ad, fonksiyonun kendi adresinin son onaltılık hanelerini parça olarak taşıyor mu (``leaf_2de0``)."""
    onaltilik = [f"{a:x}" for a in adresler if a]
    if not onaltilik:
        return False
    for parca in re.split(r"[_.]", ad.lower()):
        if not _ONALTILIK_PARCA.match(parca):
            continue
        for h in onaltilik:
            if h.zfill(len(parca)).endswith(parca):
                return True
    return False


def jenerik_ad(ad: Optional[str], adresler: tuple[int, ...] | list[int] = ()) -> bool:
    """Ad bir kimlik iddiası DEĞİL mi (yer tutucu / oto ad / adres etiketi)?"""
    if not ad or not ad.strip():
        return True
    if any(d.match(ad) for d in _YER_TUTUCU):
        return True
    if any(d.match(ad) for d in _EK_JENERIK):
        return True
    return _kendi_adresini_tasir(ad, list(adresler))


def platform_adi(ad: str, platform: str) -> str:
    """Mach-O simgesinin baştaki tek ``_``'ı C adına ait değildir; soyulur."""
    if platform == MACHO and ad.startswith("_"):
        return ad[1:]
    return ad


def ad_normal(ad: str, platform: str) -> str:
    """Ölçünün tam eşitlik tanımı: Mach-O ``_`` soyulur, derleyici klonu tabana iner; makine dışlayıcısı
    parçası (``OUTLINED_FUNCTION_N``) ad sayılmaz (boş dizgi)."""
    a = platform_adi(ad, platform)
    if _DIS_PARCA.match(a):
        return ""
    cur = a
    while True:
        yeni = _KLON_EKI.sub("", cur)
        if yeni == cur or not yeni:
            break
        cur = yeni
    return cur


@dataclass
class Fonksiyon:
    """Bir (thunk olmayan) fonksiyonun GT'siz olguları."""
    adres: int
    ghidra_adi: str
    bilinen: bool                      # Ghidra'nın verdiği ad jenerik değil (``jenerik_ad``)
    boyut: int
    dizgiler: set[str] = field(default_factory=set)
    iceaktarim: set[str] = field(default_factory=set)     # çağrılan içe aktarımların HAM adları
    cagrilan: set[int] = field(default_factory=set)       # iç (thunk olmayan) fonksiyon adresleri
    cagiran: set[int] = field(default_factory=set)
    sabitler: set[int] = field(default_factory=set)
    blok: int = 0
    kenar: int = 0
    komutlar: tuple[tuple[str, int], ...] = ()            # (komut adı, adet), sıralı
    cfg_kenarlari: tuple[tuple[int, int], ...] = ()       # blok sıra numaralarıyla kenarlar
    # Başvuru tarafında eşleyicinin okuduğu adlar (normalleştirilmiş). Öntanım: bilinen Ghidra adı
    # (sembollü başvuru); jenerikse boş. Eşleyici sorgunun adını buradan değil ``ghidra_adi``'ndan okur.
    adlar: tuple[str, ...] = ()


@dataclass
class IkiliOlgusu:
    kimlik: str
    platform: str                      # ``ELF`` / ``MACHO`` / ``BILINMIYOR``
    static: Path
    ikili_yolu: Optional[Path]
    fonk: dict[int, Fonksiyon]
    kunye: dict[str, Any]
    # tablo yuvası komşuları (``yuva_komsulari`` doldurur): fonksiyon → [(yuva farkı, tür, hedef)];
    # tür "d" (hedef = dizgi değeri) ya da "f" (hedef = fonksiyon adresi)
    yuva_komsu: Optional[dict[int, list[tuple[int, str, Any]]]] = None
    yuva_durumu: str = ""


def _json(yol: Path) -> Any:
    with open(yol, encoding="utf-8") as f:
        return json.load(f)


def ikili_yolunu_bul(static: Path) -> Optional[Path]:
    """Çalışma alanının analiz ettiği ikili: ``raw/target_info.json``'daki yol; yoksa ``raw/``'daki tek kopya."""
    raw = Path(static).parent / "raw"
    try:
        yol = Path(_json(raw / "target_info.json")["path"])
    except (OSError, KeyError, ValueError):
        yol = None
    if yol is not None and yol.is_file():
        return yol
    adaylar = [p for p in raw.iterdir() if p.is_file() and p.name != "target_info.json"] if raw.is_dir() else []
    return adaylar[0] if len(adaylar) == 1 else None


def _platform_tani(ikili_yolu: Optional[Path]) -> str:
    if ikili_yolu is None:
        return BILINMIYOR
    try:
        with open(ikili_yolu, "rb") as f:
            bas = f.read(4)
    except OSError:
        return BILINMIYOR
    if bas == b"\x7fELF":
        return ELF
    if bas == b"\xcf\xfa\xed\xfe":
        return MACHO
    return BILINMIYOR


def calisma_alanindan(static_dizini: Path, ikili_yolu: Optional[Path] = None, *, kimlik: str = "",
                      platform: Optional[str] = None, pcode: bool = True) -> IkiliOlgusu:
    """``static/`` dizininden olgu çıkar (GT okunmaz). ``ikili_yolu`` verilmezse çalışma alanından bulunur."""
    static = Path(static_dizini)
    if ikili_yolu is None:
        ikili_yolu = ikili_yolunu_bul(static)
    if platform is None:
        platform = _platform_tani(ikili_yolu)

    ham = _json(static / "ghidra_functions.json")["functions"]
    thunk: dict[int, str] = {}
    fonk: dict[int, Fonksiyon] = {}
    for g in ham:
        a = int(g["address"], 16)
        if g["is_thunk"]:
            thunk[a] = g["name"]
            continue
        bilinen = not jenerik_ad(g["name"], [a])
        adlar: tuple[str, ...] = ()
        if bilinen:
            n = ad_normal(g["name"], platform)
            adlar = (n,) if n else ()
        fonk[a] = Fonksiyon(a, g["name"], bilinen, int(g.get("size") or 0), adlar=adlar)

    cg = _json(static / "ghidra_call_graph.json")
    kenarlar: dict[int, set[int]] = {}
    for k in cg["edges"]:
        kenarlar.setdefault(int(k["from"], 16), set()).add(int(k["to"], 16))

    def coz(a: int, derinlik: int = 0) -> tuple[Optional[int], Optional[str]]:
        """Çağrı hedefi → (iç fonksiyon adresi, içe aktarım adı). Thunk zinciri izlenir."""
        if a in fonk:
            return a, None
        if a in thunk:
            ad = thunk[a]
            hedefler = kenarlar.get(a, set())
            if hedefler and derinlik < THUNK_DERINLIK:
                # iç fonksiyona atlayan thunk (``thunk_FUN_…``) ya da PLT → dış thunk zinciri
                ic = [coz(h, derinlik + 1) for h in sorted(hedefler)]
                icler = [x for x in ic if x[0] is not None]
                if icler:
                    return icler[0]
                dis_adlar = [x[1] for x in ic if x[1]]
                if dis_adlar and jenerik_ad(ad, [a]):
                    return None, dis_adlar[0]
            if not jenerik_ad(ad, [a]):
                return None, ad
        return None, None

    for a, hedefler in kenarlar.items():
        if a not in fonk:
            continue
        for h in hedefler:
            ic, dis = coz(h)
            if ic is not None and ic != a:
                fonk[a].cagrilan.add(ic)
                fonk[ic].cagiran.add(a)
            elif dis:
                fonk[a].iceaktarim.add(dis)

    for d in _json(static / "ghidra_strings.json")["strings"]:
        deger = d.get("value")
        if not deger:
            continue
        for x in d.get("xrefs") or []:
            fa = x.get("from_func_addr")
            if fa:
                a = int(fa, 16)
                if a in fonk:
                    fonk[a].dizgiler.add(deger)

    # Eski koşu kuşaklarında dizgi → fonksiyon bağı yalnız ``ghidra_xrefs.json``'da (``strings_used``);
    # iki kaynak birleştirilir ki kuşaklar arası kıyas aynı tanımla yapılsın.
    for fa, x in _json(static / "ghidra_xrefs.json").get("function_xrefs", {}).items():
        a = int(fa, 16)
        if a in fonk:
            for d in x.get("strings_used") or []:
                if d.get("value"):
                    fonk[a].dizgiler.add(d["value"])

    for g in _json(static / "ghidra_cfg.json")["functions"]:
        a = int(g["address"], 16)
        if a not in fonk:
            continue
        f = fonk[a]
        f.blok, f.kenar = int(g["block_count"]), int(g["edge_count"])
        say: dict[str, int] = {}
        sira = {}
        for i, b in enumerate(g.get("blocks") or []):
            sira[b["start_address"]] = i
            for m in b.get("mnemonics") or []:
                say[m] = say.get(m, 0) + 1
        f.komutlar = tuple(sorted(say.items()))
        f.cfg_kenarlari = tuple(sorted((sira[k["from_block"]], sira[k["to_block"]]) for k in g.get("edges") or []
                                       if k["from_block"] in sira and k["to_block"] in sira))

    pj = static / "ghidra_output" / "pcode.jsonl"
    if pcode and pj.is_file():
        with open(pj, encoding="utf-8") as fh:
            for satir in fh:
                kay = json.loads(satir)
                a = int(kay["a"], 16)
                if a not in fonk:
                    continue
                sab = fonk[a].sabitler
                for op in kay.get("ops") or []:
                    ad, _cikis, girdiler = op[0], op[1], op[2] or []
                    if ad in ("LOAD", "STORE"):
                        girdiler = girdiler[1:]      # ilk girdi uzay kimliği
                    for v in girdiler:
                        if v and v[0] == UZAY_SABIT:
                            sab.add(int(v[1]))

    kunye = {"static": str(static), "ikili": str(ikili_yolu) if ikili_yolu else None, "platform": platform,
             "thunk": len(thunk), "fonk": len(fonk), "bilinen": sum(1 for f in fonk.values() if f.bilinen)}
    return IkiliOlgusu(kimlik or static.parent.parent.name, platform, static, ikili_yolu, fonk, kunye)


def isaretci_yuvalari(olgu: IkiliOlgusu) -> list[tuple[int, int]]:
    """Veri bölümlerindeki işaretçi yuvaları: [(yuva adresi, hedef adres)], Ghidra adres uzayında, sıralı.

    Okuyucu ``gerikurma.goruntu.Goruntu`` (ikinci okuyucu yok); yalnız konumlamalar. Okunamazsa boş liste,
    nedeni ``olgu.yuva_durumu``'nda.
    """
    from karadul.reconstruction.gerikurma import goruntu as gr
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk

    if olgu.ikili_yolu is None or not Path(olgu.ikili_yolu).is_file():
        olgu.yuva_durumu = YUVA_IKILI_YOK
        return []
    try:
        g = gr.Goruntu(kk.Nesne.oku(olgu.ikili_yolu))
    except (kk.BicimHatasi, struct.error, ValueError, IndexError, OSError) as e:   # bağlı olmayan / tanınmayan / kesik
        olgu.yuva_durumu = f"{YUVA_DESTEKLENMIYOR}: {type(e).__name__}"
        return []
    olgu.yuva_durumu = YUVA_TAMAM
    return sorted({(adres, d.deger) for adres, d in g.duzeltmeler.items() if not d.ad})


def yuva_komsulari(olgu: IkiliOlgusu) -> dict[int, list[tuple[int, str, Any]]]:
    """Fonksiyon → aynı tabloda (± ``YUVA_PENCERE_UST`` yuva) duran dizgi ve fonksiyon komşuları.

    Yuvalar arası boşluk ``YUVA_PENCERE_UST`` yuvayı geçerse tablo kesilmiş sayılır (komşuluk kurulmaz).
    Sonuç ``olgu.yuva_komsu``'da saklanır.
    """
    if olgu.yuva_komsu is not None:
        return olgu.yuva_komsu
    dizgi_adres = {int(d["address"], 16): d["value"] for d in _json(olgu.static / "ghidra_strings.json")["strings"]
                   if d.get("value") and ":" not in d["address"]}
    yuvalar = isaretci_yuvalari(olgu)
    tur: list[tuple[int, str, Any]] = []
    for yuva, hedef in yuvalar:
        if hedef in olgu.fonk:
            tur.append((yuva, "f", hedef))
        elif hedef in dizgi_adres:
            tur.append((yuva, "d", dizgi_adres[hedef]))
    out: dict[int, list[tuple[int, str, Any]]] = {}
    ust = YUVA_PENCERE_UST * YUVA_BOYU
    for i, (yuva, t, hedef) in enumerate(tur):
        if t != "f":
            continue
        komsu = out.setdefault(hedef, [])
        for yon in (-1, 1):
            j = i + yon
            while 0 <= j < len(tur) and abs(tur[j][0] - yuva) <= ust:
                fark = (tur[j][0] - yuva) // YUVA_BOYU
                komsu.append((fark, tur[j][1], tur[j][2]))
                j += yon
    olgu.yuva_komsu = out
    olgu.kunye["yuva"] = len(yuvalar)
    olgu.kunye["yuva_fonk"] = sum(1 for _, t, _ in tur if t == "f")
    olgu.kunye["yuva_dizgi"] = sum(1 for _, t, _ in tur if t == "d")
    olgu.kunye["yuva_durumu"] = olgu.yuva_durumu
    return out
