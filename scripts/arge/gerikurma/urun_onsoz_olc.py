#!/usr/bin/env python3
"""GK-C2: ürün kipinde birleşik ölçüm — onarılmış ``types.h`` + GK-C birim önsözü.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKC2.md``. Ön kayıt:
``docs/arge/2026-11-19_mythos/gerikurma/GK-C2_on_kayit.md``.

Ölçüm aracı ``scripts/arge/gerikurma/derlenebilirlik.py``'dir (DEĞİŞTİRİLMEZ); GK-C'nin
``onsoz_olc.py``'si üzerinden yüklenir (aynı modül nesnesi, aynı ham tanı sarmalayıcısı).
Her dosya ``dosyayi_olc`` ile ölçülür; sınıflama kuralları GK-B ve GK-C'nin ölçümleriyle
aynıdır. GK-A'nın ``scripts/measurement/gk_derlenebilirlik.py``'si kullanılmaz: K0 ve K1'in
sağlaması GK-B / GK-C'nin bu araçla ölçtüğü sayılara karşıdır.

Kollar (üçü de ürün kipi: projenin ``types.h``'si ETKİN, GK-0 önsözü YOK)
-----------------------------------------------------------------------
* ``K0``: yalnız ürün (``.c`` dosyası olduğu gibi; GK-B'nin ölçümü).
* ``K0i``: denetim kolu — ``-include types.h`` (önsözsüz). K0 ile aynı sonucu vermeli:
  K1 / K2'de başlığın ``-include`` ile önce verilmesinin etkisiz olduğunu gösterir.
* ``K1``: + GK-C birim önsözü; bilinen tip kümesi GK-C'deki gibi (önsöz kipinin kümesi).
* ``K2``: + birim önsözü; bilinen tip kümesi o çıktının ``types.h``'sinden
  (``karadul.reconstruction.gerikurma.tip_kumesi``).
* ``K3`` (GK-KT): K2 + kitaplık imza tablosu (``karadul.reconstruction.gerikurma.imza_tablosu``):
  Ghidra'nın imzasını bilmediği taslakta belgeli tablo kaydı varsa bildirim tablodan yazılır.
  Biçim (Mach-O / ELF) dökümden okunur (``ghidra_combined_results.json``). Ön kayıt
  ``docs/arge/2026-11-19_mythos/gerikurma/GK-KT_on_kayit.md``.

* ``K4`` (GK-VT2): K3 + veri dökümü (``static/ghidra_data.json``, GK-VT1): veri bildiriminin
  biçimi ve tipi dökümden ve adın projedeki kullanım biçiminden (``bildirim.veri_karari``).
  Ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/GK-VT2_on_kayit.md``. Döküm yalnız bugünkü
  S8 tabanında var: ``--s8-taban <ANA>/s8_taban_82595172`` (girdi o kökün ``out/src``'u ve
  çalışma alanı; Ollama yok). ``vt2`` alt komutu K3 → K4 kıyasını yazar.

* ``K5`` (GK-DÖ1): K4 + tamsayı ↔ işaretçi açık dönüşümü (``karadul.reconstruction.gerikurma.donusum``):
  K4'te ``-Wint-conversion`` hatası veren birim gölge projeye kopyalanır, kaynak aralıklı tanılarla
  (``-fdiagnostics-print-source-range-info``) dar kuralın kabul ettiği geçişlere açık dönüşüm yazılır
  (en çok iki tur; yakınsamayan birim geri alınır) ve dönüşümlü metin aynı araçla ölçülür. Bayrak
  gevşetilmez; B1'in tanımı değişmez: K5 AYRI koldur. Girdi köküne yazılmaz (gölge ``--cikti`` altında).
  Ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/GK-DO1_on_kayit.md``.

K1 / K2 / K3 / K4 / K5'te dosya başına bayraklar ``-include <proje>/include/types.h -include <önsöz>``:
önsöz bildirimleri ``types.h``'nin tiplerini anar, başlık önce gelmelidir; ``.c``
dosyasının kendi ``#include "types.h"`` satırı başlık korumasıyla boşa düşer.

Hiçbir şey çalıştırılmaz: yalnız ``/usr/bin/clang -fsyntax-only``. Girdi köklerine yazılmaz.

Komutlar::

    python scripts/arge/gerikurma/urun_onsoz_olc.py tipler --ana <ANA> --cikti <GKC2>/tipler
    python scripts/arge/gerikurma/urun_onsoz_olc.py olc --kol K2 --ana <ANA> --yalniz debian/cat --cikti <GKC2>/olcum
    python scripts/arge/gerikurma/urun_onsoz_olc.py belirlenimci --ana <ANA> --cikti <GKC2>/belirlenimcilik
    python scripts/arge/gerikurma/urun_onsoz_olc.py kiyas --olcum <GKC2>/olcum --gkb <GKB> --gkc <GKC> --cikti <GKC2>/ozet
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import birim as BR  # noqa: E402
from karadul.reconstruction.gerikurma import donusum as DN  # noqa: E402
from karadul.reconstruction.gerikurma import imza_tablosu as I  # noqa: E402
from karadul.reconstruction.gerikurma import tip_kumesi as T  # noqa: E402

_OO_YOLU = DEPO / "scripts" / "arge" / "gerikurma" / "onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gk_c_onsoz_olc_gkc2", _OO_YOLU)
OO = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(OO)
D = OO.D   # derlenebilirlik.py (onsoz_olc'nin yüklediği nesne; ham tanı sarmalayıcısı kurulu)

OLCUM_KOLLARI = ("K0", "K0i", "K1", "K2", "K3", "K4", "K5")
ONSOZLU_KOLLAR = ("K1", "K2", "K3", "K4")
#: Önsözünde imza tablosu açık olan kollar (GK-KT; K4 = K3 + veri dökümü).
TABLOLU_KOLLAR = ("K3", "K4")
#: Önsözünde veri dökümü açık olan kollar (GK-VT2).
VERILI_KOLLAR = ("K4",)
#: Açık dönüşüm uygulanan kollar (GK-DÖ1): K5 = K4 + ``donusum``; önsözü K4'ünkiyle aynıdır
#: (bu yüzden önsöz listelerinde yer almaz: ``koku_olc`` önsözü ``DONUSUM_TABAN_KOLU`` ile üretir).
DONUSUMLU_KOLLAR = ("K5",)
DONUSUM_TABAN_KOLU = "K4"
#: GK-G1: önsözüne P-code işleç başlığı eklenen kollar → taban kolu (K4P = K4 + başlık; K5P = K5'in
#: dönüşümü, önsözü K4P'ninki ve taban kaydı aynı ``--cikti`` altındaki K4P). Başlığı ürünle aynı işlev
#: (``birim.pcode_basligi_ekle``) ekler. ``OLCUM_KOLLARI`` / önsöz listelerinde yer almazlar: eski
#: kolların üretimi ve raporu değişmez.
PCODE_KOLLARI = {"K4P": "K4", "K5P": "K5"}
PCODE_DONUSUM_TABAN_KOLU = "K4P"
KOL_SECENEKLERI = (*OLCUM_KOLLARI, *PCODE_KOLLARI)
#: GK-M2: derleme hedefi. ``konak`` (hedef üçlüsü verilmez, clang konak hedefiyle derler; 9 Aralık'a
#: kadar öntanım) | ``urun`` (ürünün ``compile_commands.json``'ındaki üçlü: ``birim.hedef_bayraklari``).
HEDEF_KONAK = "konak"
HEDEF_URUN = "urun"
HEDEF_SECENEKLERI = (HEDEF_KONAK, HEDEF_URUN)
#: ALT kalem 2 (karar verildi; ORTAK §5: ölçüm kolları ``--hedef urun``): öntanım ürünün üçlüsü. Hem
#: ``--hedef`` verilmeyen komut satırı hem ``hedef`` alanı olmayan ad alanıyla içe aktaran betik bunu
#: alır; eski (konak) ölçümü yeniden üreten çağıran ``hedef`` / ``--hedef konak``'ı açıkça verir.
HEDEF_ONTANIM = HEDEF_URUN
#: Derleyicinin tanıya kaynak aralığı yazdıran bayrağı (dönüşümün yeri buradan okunur).
ARALIK_BAYRAGI = "-fdiagnostics-print-source-range-info"
GOLGE_DIZINI = "golge"
VERI_DOKUMU = "ghidra_data.json"
#: Veri imza tablosundan (bu pakette YOK; GK-VT1 notu 3) yararlanabilecek libc / POSIX veri adları.
#: Yalnız sayım içindir (gönderim hükmü 8): K4'te tipli yazılmayan bu adlar sayılır.
VERI_IMZA_ADAYLARI = frozenset({
    "stderr", "stdout", "stdin", "__stderrp", "__stdoutp", "__stdinp", "optind", "optarg", "opterr",
    "optopt", "environ", "__environ", "program_invocation_name", "program_invocation_short_name",
    "__progname", "__stack_chk_guard", "errno", "_DefaultRuneLocale", "__mb_cur_max", "timezone",
    "daylight", "tzname", "signgam", "h_errno", "sys_errlist", "sys_nerr",
})
EN_COK_IS = D.ONTANIM_IS   # eşzamanlı clang üst sınırı (ORTAK_D1 §9: 4; GK-0 öntanımıyla aynı)

#: Girdi kökleri (gönderim hüküm 1; ORTAK_D1 §9): etiket → (proje, özgün çalışma alanı kökü).
S8_ANAHTARLARI = {
    "debian/cat": "debian/coreutils/cat", "debian/sort": "debian/coreutils/sort",
    "debian/tree": "debian/tree/tree", "debian/sqlite3": "debian/sqlite3/sqlite3",
    "debian/htop": "debian/htop/htop", "debian/tmux": "debian/tmux/tmux",
    "debian/zstd": "debian/zstd/zstd", "mac/tmux": "mac/tmux",
}
S8_ETIKETLERI = OO.S8_ETIKETLERI
assert set(S8_ETIKETLERI) == set(S8_ANAHTARLARI)
OLLAMA = "mac/Ollama"
#: GK-B'nin ürün kipi sayıları (GK-B.md tablosu; H1'in eşiği).
GKB_GECEN_K = {"debian/cat": 5, "debian/sort": 32, "debian/tree": 8, "debian/htop": 69,
               "debian/sqlite3": 57, "debian/zstd": 164, "debian/tmux": 243, "mac/tmux": 299,
               OLLAMA: 887}
H3_ESIK = 0.10


@dataclasses.dataclass(frozen=True)
class Girdi:
    etiket: str
    proje: Path      # içinde src/ ve include/types.h
    statik: Path     # ghidra_functions.json, symbols.json


def girdiler(ana: Path, yalniz: list[str] | None = None, s8_taban: Path | None = None) -> list[Girdi]:
    sonuc = []
    adaylar = [(e, ana / "dogrulama" / "gkb" / "s8" / a / "out" / "src",
                ana / "s8_taban_534e252b" / a) for e, a in S8_ANAHTARLARI.items()]
    adaylar.append((OLLAMA, ana / "dogrulama" / "gkb" / "sonra" / "mac" / "Ollama" / "out" / "src",
                    ana / "ollama_ba_kapali"))
    if s8_taban is not None:
        # GK-VT2: bugünkü S8 ürün tabanı (veri dökümü yalnız orada); proje ve çalışma alanı aynı kökte.
        adaylar = [(e, s8_taban / a / "out" / "src", s8_taban / a) for e, a in S8_ANAHTARLARI.items()]
    for etiket, proje, alan in adaylar:
        if yalniz and etiket not in yalniz:
            continue
        statik = sorted(alan.glob("ws/workspaces/*/*/static"))
        if not (proje / "src").is_dir() or not (proje / "include" / "types.h").is_file():
            raise SystemExit(f"girdi yok (DUR, bildir): {proje}")
        if len(statik) != 1:
            raise SystemExit(f"tek çalışma alanı beklenirdi, {len(statik)} bulundu: {alan}")
        sonuc.append(Girdi(etiket, proje, statik[0]))
    if yalniz and len(sonuc) != len(set(yalniz)):
        raise SystemExit(f"bilinmeyen etiket: {sorted(set(yalniz) - {g.etiket for g in sonuc})}")
    return sonuc


def _cikti_denetle(cikti: Path, ana: Path) -> Path:
    cikti = cikti.expanduser().resolve()
    ana = ana.expanduser().resolve()
    if cikti == ana or ana in cikti.parents:
        raise SystemExit(f"çıktı dizini girdi kökünün içinde olamaz: {cikti}")
    cikti.mkdir(parents=True, exist_ok=True)
    return cikti


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _kunye(args: argparse.Namespace) -> dict:
    import karadul
    surum = subprocess.run([D.C_DERLEYICISI, "--version"], capture_output=True, text=True,
                           check=False).stdout.splitlines()
    git = subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True,
                         text=True, check=False).stdout.strip()
    return {
        "betik_sha256": _sha(Path(__file__).read_bytes()),
        "tip_kumesi_sha256": _sha(Path(T.__file__).read_bytes()),
        "bildirim_sha256": _sha(Path(B.__file__).read_bytes()),
        "imza_tablosu_sha256": _sha(Path(I.__file__).read_bytes()),
        "onsoz_olc_sha256": _sha(_OO_YOLU.read_bytes()),
        "olcum_araci": str(DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py"),
        "olcum_araci_sha256": _sha((DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py").read_bytes()),
        "karadul_dosyasi": karadul.__file__,
        "git_head": git,
        "clang": D.C_DERLEYICISI,
        "clang_surumu": surum[0] if surum else "?",
        "clang_hedef": surum[1] if len(surum) > 1 else "?",
        "is": getattr(args, "is_sayisi", None),
        "zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Tip kümesi ve derleyici sağlaması (H5)
# ---------------------------------------------------------------------------
def tip_satiri(ad: str) -> str:
    """Adı tip olarak kullanan tek satır: typedef adı / tip makrosu ya da etiket."""
    if " " in ad:
        # `struct X`: dosya kapsamında görünmüyorsa parametre listesinde yeni (prototip kapsamlı)
        # etiket bildirilir; clang bunu -Wvisibility ile uyarır. Uyarı yalnız bu satırda hataya
        # yükseltilir (başlığın kendi uyarıları etkilenmez).
        return f'_Pragma("clang diagnostic error \\"-Wvisibility\\"") void __gkc2_sina({ad} *);'
    return f"typedef {ad} __gkc2_sina;"


def tamlik_satiri(ad: str) -> str:
    """Etiketin tam (tanımlı) olduğunu sınayan satır: eksik tipte ``sizeof`` hatadır."""
    return f"typedef char __gkc2_sina[sizeof({ad})];"


def _tip_bayraklari(baslik: Path) -> list[str]:
    return [D.C_DERLEYICISI, *D.TEMEL_BAYRAKLAR, *D.TANI_BAYRAKLARI, "-include", str(baslik)]


def tip_sina(baslik: Path, satir: str, dizin: Path) -> tuple[int, list[str]]:
    """``baslik``'ı içeren tek satırlık dosyayı derle: (çıkış kodu, hata iletileri)."""
    dizin.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".c", dir=dizin, delete=False, encoding="utf-8") as fh:
        fh.write(satir + "\n")
        yol = Path(fh.name)
    try:
        r = subprocess.run([*_tip_bayraklari(baslik), str(yol)], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, check=False, timeout=60)
    finally:
        yol.unlink(missing_ok=True)
    return r.returncode, [s for s in r.stderr.splitlines() if ": error: " in s]


def _aday_olmayanlar(metin: str, alan: T.AdAlani) -> tuple[list[str], list[str]]:
    """Kümede olmayan, başlıkta geçen tanımlayıcılar ve etiketler (geri çağırma denetimi)."""
    kod = T._ONISLEMCI_RE.sub(T._bosalt, T.yorumsuz(metin))
    yasak = B.C_ANAHTAR_SOZCUKLER | T.TIP_SOZCUKLERI | T.NITELEYICILER | {"__gkc2_sina"}
    adlar = sorted({a for a in re.findall(r"[A-Za-z_]\w*", kod)
                    if a not in yasak and a not in alan.tipler and a not in alan.makrolar})
    etiketler = sorted({f"{s} {a}" for s, a in re.findall(r"\b(struct|union|enum)\s+([A-Za-z_]\w*)", kod)}
                       - set(alan.tipler))
    return adlar, etiketler


def _toplu_sina(baslik: Path, satirlar: list[str], dizin: Path) -> set[int]:
    """Satır başına bir sınama; hata vermeyen satırların dizinleri (0 tabanlı)."""
    if not satirlar:
        return set()
    dizin.mkdir(parents=True, exist_ok=True)
    yol = dizin / "toplu.c"
    yol.write_text("".join(f"{s.replace('__gkc2_sina', f'__gkc2_n{i}')}\n" for i, s in enumerate(satirlar)),
                   encoding="utf-8")
    r = subprocess.run([*_tip_bayraklari(baslik), str(yol)], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, check=False, timeout=600)
    hatali = set()
    for s in r.stderr.splitlines():
        m = re.match(re.escape(str(yol)) + r":(\d+):\d+: (?:fatal )?error: ", s)
        if m:
            hatali.add(int(m.group(1)) - 1)
    return set(range(len(satirlar))) - hatali


def tipleri_sina(g: Girdi, cikti: Path, is_sayisi: int) -> dict:
    baslik = g.proje / "include" / "types.h"
    metin = baslik.read_text(encoding="utf-8", errors="replace")
    alan = T.ad_alani(metin)
    gecici = cikti / "gecici" / g.etiket.replace("/", "__")
    isler = [(ad, tip_satiri(ad)) for ad in alan.tipler]
    isler += [(ad + "#tam", tamlik_satiri(ad)) for ad, tur in alan.tipler.items()
              if tur in (T.TUR_ETIKET_TAM, T.TUR_ETIKET_EKSIK)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=is_sayisi) as havuz:
        sonuc = dict(zip([a for a, _ in isler],
                         havuz.map(lambda x: tip_sina(baslik, x[1], gecici), isler)))
    gecmeyen = sorted(a for a in alan.tipler if sonuc[a][0] != 0)
    tam_gecmeyen = sorted(a for a, t in alan.tipler.items() if t == T.TUR_ETIKET_TAM and sonuc[a + "#tam"][0] != 0)
    eksik_gecen = sorted(a for a, t in alan.tipler.items() if t == T.TUR_ETIKET_EKSIK and sonuc[a + "#tam"][0] == 0)
    adlar, etiketler = _aday_olmayanlar(metin, alan)
    gecen_ad = _toplu_sina(baslik, [tip_satiri(a) for a in adlar], gecici / "ad")
    gecen_etiket = _toplu_sina(baslik, [tip_satiri(a) for a in etiketler], gecici / "etiket")
    kacan = [adlar[i] for i in sorted(gecen_ad)] + [etiketler[i] for i in sorted(gecen_etiket)]
    derleyici_makrosu = [a for a in kacan if re.fullmatch(r"__\w+__", a)]
    for p in sorted(gecici.rglob("*"), reverse=True):
        p.unlink() if p.is_file() else p.rmdir()
    gecici.rmdir()
    return {
        "etiket": g.etiket,
        "types_h_sha256": _sha(baslik.read_bytes()),
        "tip_kumesi_sha256": _sha("\n".join(sorted(alan.tipler)).encode("utf-8")),
        "ad": len(alan.tipler),
        "tur": dict(collections.Counter(alan.tipler.values())),
        "enum_sabiti": len(alan.enum_sabitleri), "makro": len(alan.makrolar), "nesne": len(alan.nesneler),
        "sinanan": len(alan.tipler), "gecen": len(alan.tipler) - len(gecmeyen), "gecmeyen": gecmeyen,
        "etiket_tam_sizeof_gecmeyen": tam_gecmeyen, "etiket_eksik_sizeof_gecen": eksik_gecen,
        "geri_cagirma_aday_ad": len(adlar), "geri_cagirma_aday_etiket": len(etiketler),
        "kumede_olmayan_ama_tip": sorted(set(kacan) - set(derleyici_makrosu)),
        "kumede_olmayan_derleyici_makrosu": len(derleyici_makrosu),
    }


def komut_tipler(args: argparse.Namespace) -> int:
    cikti = _cikti_denetle(args.cikti, args.ana)
    sonuc = []
    for g in girdiler(args.ana, args.yalniz):
        t0 = time.monotonic()
        s = tipleri_sina(g, cikti, args.is_sayisi)
        s["sure_sn"] = round(time.monotonic() - t0, 1)
        print(f"{g.etiket}: ad {s['ad']} {s['tur']}, geçen {s['gecen']} / {s['sinanan']}, "
              f"kümede olmayan ama tip {len(s['kumede_olmayan_ama_tip'])} ({s['sure_sn']} sn)", flush=True)
        sonuc.append(s)
    (cikti / f"tipler_{args.ad}.json").write_text(json.dumps(
        {"kunye": _kunye(args), "tipler": sonuc}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if all(not s["gecmeyen"] for s in sonuc) else 1


# ---------------------------------------------------------------------------
# Evren ve önsöz (K1 / K2)
# ---------------------------------------------------------------------------
def _json(yol: Path):
    return json.loads(yol.read_text(encoding="utf-8"))


def _dokumler(g: Girdi) -> tuple[list, list]:
    islevler = _json(g.statik / "ghidra_functions.json")
    semboller = _json(g.statik / "symbols.json")
    return (islevler.get("functions", []) if isinstance(islevler, dict) else islevler,
            semboller.get("symbols", []) if isinstance(semboller, dict) else semboller)


def bicim(g: Girdi) -> str | None:
    """Çıktının biçimi (Mach-O / ELF), Ghidra'nın program bilgisinden (addan tahmin edilmez)."""
    yol = g.statik / "ghidra_combined_results.json"
    if not yol.is_file():
        return None
    bilgi = _json(yol).get("program_info") or {}
    return I.bicim_oku(bilgi.get("executable_format"))


def bilinen_tipler(kol: str, g: Girdi) -> frozenset[str]:
    if kol == "K1":
        return OO.onsoz_kipi_tipleri()
    if kol == "K2":
        return T.tip_kumesi((g.proje / "include" / "types.h").read_text(encoding="utf-8", errors="replace"))
    if kol in TABLOLU_KOLLAR:   # K3: K2'nin tip kümesi (GK-KT)
        return bilinen_tipler("K2", g)
    raise ValueError(kol)


@dataclasses.dataclass
class Uretim:
    evren: B.Evren
    onsozler: dict[str, B.BirimOnsozu]
    atlanmasiz: dict[str, B.BirimOnsozu]   # aynı evren, tip kümesi atlaması kapalı (sessiz çakışma)


def program_bilgisi(g: Girdi) -> dict | None:
    yol = g.statik / "ghidra_combined_results.json"
    if not yol.is_file():
        return None
    bilgi = _json(yol).get("program_info")
    return bilgi if isinstance(bilgi, dict) else None


def pcode_int128(g: Girdi) -> bool:
    return BR.PB.int128_var(program_bilgisi(g))


def pcode_uret(u: Uretim, g: Girdi) -> Uretim:
    """GK-G1: önsözlere P-code işleç başlığı (ürünle aynı işlev; ``atlanmasiz`` yalnız sayım, değişmez)."""
    i128 = pcode_int128(g)
    return dataclasses.replace(u, onsozler={k: BR.pcode_basligi_ekle(o, i128)[0] for k, o in u.onsozler.items()})


def hedef_bayraklari(g: Girdi, hedef: str) -> list[str]:
    """GK-M2: ``urun`` → ürünün derleme komutundaki hedef bayrağı (tek tanım ``birim``); ``konak`` → yok."""
    if hedef == HEDEF_KONAK:
        return []
    if hedef != HEDEF_URUN:
        raise ValueError(f"bilinmeyen hedef: {hedef!r}")
    return BR.hedef_bayraklari(BR.hedef_uclusu_bilgiden(program_bilgisi(g)))


def veri_modeli_oku(g: Girdi) -> DN.VeriModeli | None:
    """GK-DÖ1: hedefin veri modeli, Ghidra'nın program bilgisinden (koda sabit yazılmaz)."""
    yol = g.statik / "ghidra_combined_results.json"
    if not yol.is_file():
        return None
    bilgi = _json(yol).get("program_info") or {}
    return DN.veri_modeli(bilgi.get("address_size"), bilgi.get("executable_format"))


def aralikli_derle(dosya: Path, proje: Path, ek: list[str], zaman_asimi: int) -> str:
    """Ölçüm aracının bayraklarıyla + kaynak aralığı: ham tanı metni (zaman aşımında boş)."""
    komut = [D.C_DERLEYICISI, *D.TEMEL_BAYRAKLAR, f"-I{proje / 'include'}", *D.TANI_BAYRAKLARI,
             ARALIK_BAYRAGI, *ek, str(dosya)]
    try:
        return subprocess.run(komut, cwd=str(proje), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, timeout=zaman_asimi, check=False
                              ).stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return ""


def golge_proje(kok_cikti: Path, g: Girdi) -> Path:
    """Dönüşümlü birimlerin yazıldığı gölge proje: ``include`` özgün başlık dizinine bağdır."""
    golge = kok_cikti / GOLGE_DIZINI
    golge.mkdir(parents=True, exist_ok=True)
    bag = golge / "include"
    if not bag.exists():
        bag.symlink_to(g.proje / "include", target_is_directory=True)
    return golge


def gecis_anahtari(x: DN.Gecis) -> str:
    """Sınıflama tablosunun anahtarı: yer | yön | genişlik | kaynak ifade türü | çağrılanın türü."""
    return "|".join((x.yer or "-", x.yon or "-", x.genislik, x.ifade_turu, x.cagrilan_turu or "-"))


def donusum_ozeti(s: DN.Sonuc | None) -> dict:
    """K5: birim başına dönüşüm kaydı ve sınıf sayımları (``dosyalar.jsonl``'e yazılır)."""
    if s is None:
        return {"denendi": False, "uygulanan": 0}
    return {
        "denendi": True, "uygulanan": len(s.kayitlar), "tur": s.tur, "etiket": s.etiket,
        "geri_alindi": s.geri_alindi, "geri_alinan": s.geri_alinan,
        "kayitlar": [dataclasses.asdict(k) for k in s.kayitlar],
        "ilk": dict(collections.Counter(f"{gecis_anahtari(x)}|{x.karar}|{x.dal}" for x in s.ilk_gecisler)),
        "reddedilen": dict(collections.Counter(f"{x.karar}|{x.dal}" for x in s.reddedilen)),
    }


def donusum_dene(anahtar: str, metin: str, baglam: DN.Baglam, golge: Path, ek: list[str],
                 zaman_asimi: int, zorla=None) -> tuple[DN.Sonuc, Path]:
    """K5: birimi gölgeye yazar ve ``donusum.turlu_donustur`` uygular (derleme burada, modülde değil)."""
    hedef = golge / anahtar
    hedef.parent.mkdir(parents=True, exist_ok=True)

    def derle(m: str) -> str:
        hedef.write_text(m, encoding="utf-8")
        return aralikli_derle(hedef, golge, ek, zaman_asimi)

    s = DN.turlu_donustur(metin, derle, str(hedef), baglam, birim=anahtar, zorla=zorla)
    hedef.write_text(s.metin, encoding="utf-8")
    return s, hedef


def donusum_kol_ozeti(kayitlar: list[dict]) -> dict:
    """K5: kol düzeyinde dönüşüm sayımları (gönderim hüküm 5)."""
    ds = [k.get("donusum") or {} for k in kayitlar]
    gecen = [k for k in kayitlar if k.get("durum") == "tamam" and k.get("hata_K") == 0]
    ilk: collections.Counter = collections.Counter()
    red: collections.Counter = collections.Counter()
    dal: collections.Counter = collections.Counter()
    for d in ds:
        ilk.update(d.get("ilk") or {})
        red.update(d.get("reddedilen") or {})
        dal.update(x["kural"] for x in d.get("kayitlar") or [])
    return {
        "denenen_dosya": sum(1 for d in ds if d.get("denendi")),
        "etiketli_dosya": sum(1 for d in ds if d.get("uygulanan")),
        "etiketli_gecen_dosya": sum(1 for k in gecen if (k.get("donusum") or {}).get("uygulanan")),
        "donusum_toplam": sum(d.get("uygulanan", 0) for d in ds),
        "dosya_basina_dagilim": dict(sorted(collections.Counter(
            d.get("uygulanan", 0) for d in ds if d.get("uygulanan")).items())),
        "ikinci_tur_dosya": sum(1 for d in ds if d.get("tur", 0) > 1),
        "geri_alinan_dosya": dict(collections.Counter(d["geri_alindi"] for d in ds if d.get("geri_alindi"))),
        "uygulanan_dal": dict(dal.most_common()),
        "ilk_gecis": dict(ilk.most_common()),
        "reddedilen": dict(red.most_common()),
    }


def veri_dokumu(g: Girdi) -> dict | None:
    """GK-VT2: çalışma alanının veri dökümü (``static/ghidra_data.json``); yoksa None."""
    yol = g.statik / VERI_DOKUMU
    return _json(yol) if yol.is_file() else None


def c_adlari(g: Girdi) -> frozenset[str]:
    """GK-MÖ1: çıktının C adıyla yazdığı içe aktarım adları (proje ``function_index.json``)."""
    yol = g.proje / "function_index.json"
    return I.cikti_c_adlari(_json(yol)) if yol.is_file() else frozenset()


def uret(kol: str, g: Girdi, birimler: dict[str, str]) -> Uretim:
    islevler, semboller = _dokumler(g)
    tipler = bilinen_tipler(kol, g)
    tablo = I.Arayici(bicim(g), c_adlari(g)) if kol in TABLOLU_KOLLAR else None
    dokum = None
    if kol in VERILI_KOLLAR:
        dokum = veri_dokumu(g)
        if dokum is None:
            raise SystemExit(f"{kol}: veri dökümü yok (DUR, bildir): {g.statik / VERI_DOKUMU}")
    evren = B.evren_kur(birimler, islevler, semboller, tipler, imza_tablosu=tablo, veri_dokumu=dokum)
    # Sessiz çakışma: bildirim.py tip kümesindeki adı bildirmez (`birim_onsozu`) ve veri
    # simgesi saymaz (`evren_kur`). Aynı kararlarla, yalnız bu iki atlama kapalıyken ne
    # yazılacağını görmek için ikinci bir önsöz üretilir (ölçülmez; yalnız sayılır).
    # Veri süzmesi kapalı evren AYNI işlev adı kümesiyle kurulur (evren_kur, `_ad` simgesinin
    # iki adayından biri işlev adıysa ikisini de dışlar); işlev kararları ilk evrenden kalır.
    ham_veri = B.evren_kur(birimler, islevler, semboller, frozenset()).veri_adlari
    acik = dataclasses.replace(evren, bilinen_tipler=frozenset(), veri_adlari=ham_veri)
    return Uretim(evren=evren,
                  onsozler={k: B.birim_onsozu(birimler[k], evren) for k in sorted(birimler)},
                  atlanmasiz={k: B.birim_onsozu(birimler[k], acik) for k in sorted(birimler)})


def cakisma_sinifi(bildirim_turu: str, ad: str, siradan: dict[str, str]) -> str | None:
    s = siradan.get(ad)
    return None if s is None else f"{bildirim_turu}~{s}"


def cakismalar(o: B.BirimOnsozu, acik: B.BirimOnsozu, siradan: dict[str, str]) -> dict:
    """Önsöz bildirimi ↔ types.h tanımı çakışmaları (sınıflı; hiçbiri giderilmez).

    * ``yazilan``: önsözde yazılan bildirimin adı types.h'de sıradan bir ad (tip, enum
      sabiti, makro, nesne): derleyici önsözde hata verir (ya da makro açılır).
    * ``sessiz``: bildirim.py'nin tip kümesi yüzünden yazmadığı bildirim (aynı ad hem tip
      hem işlev / veri; GK-B'nin `stat` örneği).
    """
    yazilan = collections.Counter()
    for b in o.bildirimler:
        s = cakisma_sinifi(b.tur, b.ad, siradan)
        if s:
            yazilan[s] += 1
    var = {b.ad for b in o.bildirimler}
    sessiz = collections.Counter()
    sessiz_adlar = []
    for b in acik.bildirimler:
        if b.ad not in var:
            sessiz[f"{b.tur}~{siradan.get(b.ad, 'tip_kumesi')}"] += 1
            sessiz_adlar.append(b.ad)
    return {"yazilan": dict(yazilan), "sessiz": dict(sessiz), "sessiz_adlar": sorted(sessiz_adlar)}


def onsoz_ozeti(o: B.BirimOnsozu) -> dict:
    cagri = set(o.cagrilan_adlar)
    return {
        "sha256": _sha(o.metin.encode("utf-8")),
        "bildirim": dict(collections.Counter(f"{b.tur}:{b.kaynak}" for b in o.bildirimler)),
        "yazilmayan": dict(collections.Counter(n for _, n in o.yazilmayan)),
        "yazilmayan_cagrilan": dict(collections.Counter(n for a, n in o.yazilmayan if a in cagri)),
        "veri_deger_kullanimi": sum(v.deger for v in o.veri_kullanimi),
        "veri_dizin_kullanimi": sum(v.dizin for v in o.veri_kullanimi),
        "veri_adres_kullanimi": sum(v.adres for v in o.veri_kullanimi),
        "veri_simgesi": len(o.veri_kullanimi),
    }


def veri_ozeti(o: B.BirimOnsozu, indeks: dict) -> dict:
    """GK-VT2 (K3 ve K4; döküm varsa): birimdeki veri bildirimlerinin sayımı.

    ``v1``: dizi bildirilip (``…[];``) değer isteyen biçimde kullanılan, dökümde dizi tipli
    OLMAYAN ad (ön kayıt V1; yanlış davranış adayı). ``v1_ham``: dizi tipli olanlar dahil.
    ``bicim``: K4'ün kararı (biçim | kaynak | kural); ``eslesme``: dökümde eşleşme sınıfı.
    """
    kul = {v.ad: v for v in o.veri_kullanimi}
    v1: list[str] = []
    v1_ham = 0
    for b in o.bildirimler:
        if b.tur != "veri" or not b.satir.endswith("[];") or b.ad not in kul:
            continue
        es, kayit = B.dokum_kaydi(b.ad, indeks)
        v = kul[b.ad]
        if v.deger > 0 or (kayit is not None and not B.dizi_tipli(kayit) and v.dizin > 0):
            v1_ham += 1
            if not (es == B.ESLESME_BIREBIR and B.dizi_tipli(kayit)):
                v1.append(b.ad)
    return {
        "v1": len(v1), "v1_ham": v1_ham, "v1_adlar": sorted(v1),
        "bicim": dict(collections.Counter(f"{x.bicim}|{x.kaynak or '-'}|{x.kural}" for x in o.veri_bicimleri)),
        "eslesme": dict(collections.Counter(B.dokum_kaydi(v.ad, indeks)[0] for v in o.veri_kullanimi)),
    }


def veri_karar_ozeti(u: Uretim, onsozler: dict[str, B.BirimOnsozu]) -> dict:
    """GK-VT2 (K4): ad düzeyinde kararlar, karışık kullanım ve birimler arası farklı satır."""
    satirlar: dict[str, set[str]] = collections.defaultdict(set)
    for o in onsozler.values():
        for b in o.bildirimler:
            if b.tur == "veri":
                satirlar[b.ad].add(b.satir)
    kararlar = u.evren.veri_kararlari
    tabanlar = {a.lstrip("_") for a in VERI_IMZA_ADAYLARI}   # `_stderr`, Mach-O `___stack_chk_guard` …
    imza_adayi = {ad: k.kural for ad, k in kararlar.items() if ad.lstrip("_") in tabanlar}
    return {
        "dokum_durumu": u.evren.veri_dokumu_durumu,
        "ad": len(kararlar),
        "kural": dict(collections.Counter(f"{k.kural}|{k.neden or '-'}" for k in kararlar.values())),
        "eslesme": dict(collections.Counter(k.eslesme for k in kararlar.values())),
        "karisik_ad": sum(1 for k in kararlar.values() if k.karisik),
        "farkli_satirli_ad": sorted(a for a, s in satirlar.items() if len(s) > 1),
        "veri_imza_adayi": imza_adayi,
        "veri_imza_adayi_tipsiz": sum(1 for a, kural in imza_adayi.items() if kural not in ("1", "2")),
    }


def tip_eksik_adlari(u: Uretim) -> collections.Counter:
    """Çağrılan ve ``tip_eksik`` yüzünden yazılmayan çiftlerde eksik tip adı sayımı."""
    c: collections.Counter = collections.Counter()
    for o in u.onsozler.values():
        cagri = set(o.cagrilan_adlar)
        for ad, neden in o.yazilmayan:
            if neden == B.NEDEN_TIP_EKSIK and ad in cagri:
                c.update(u.evren.islevler[ad].tip_eksik)
    return c


def tablo_ozeti(u: Uretim, bicim_: str | None, c_adlari_: frozenset[str] = frozenset()) -> dict:
    """GK-KT (K3): tablodan yazılan / tablo yüzünden ``tip_eksik`` kalan / hâlâ ``imza_bilinmiyor`` olan
    ÇAĞRI çiftleri (birim × ad), aile başına; tamamlanmamış etiket bildirimi sayısı."""
    kapanan: collections.Counter = collections.Counter()
    kapanan_ad: collections.Counter = collections.Counter()
    tip_eksik_aile: collections.Counter = collections.Counter()
    tip_eksik_tip: collections.Counter = collections.Counter()
    etiket: collections.Counter = collections.Counter()
    kalan: collections.Counter = collections.Counter()
    etiketli_bildirim = 0
    for o in u.onsozler.values():
        cagri = set(o.cagrilan_adlar)
        for b in o.bildirimler:
            if b.kaynak != B.KAYNAK_IMZA_TABLOSU:
                continue
            k = I.ara_cikti(b.ad, bicim_, c_adlari_)
            c = I.cevap(k, b.ad, u.evren.bilinen_tipler)
            if c.eksik_etiketler:
                etiketli_bildirim += 1
                etiket.update(c.eksik_etiketler)
            if b.ad in cagri:
                kapanan[k.aile] += 1
                kapanan_ad[k.ad] += 1
        for ad, neden in o.yazilmayan:
            if ad not in cagri:
                continue
            karar = u.evren.islevler.get(ad)
            if neden == B.NEDEN_TIP_EKSIK and karar is not None and karar.kaynak == B.KAYNAK_IMZA_TABLOSU:
                tip_eksik_aile[I.ara_cikti(ad, bicim_, c_adlari_).aile] += 1
                tip_eksik_tip.update(karar.tip_eksik)
            elif neden == B.NEDEN_IMZA_BILINMIYOR:
                kalan[ad] += 1
    return {
        "bicim": bicim_,
        "kapanan_cift_aile": dict(sorted(kapanan.items())),
        "kapanan_cift_ad": dict(kapanan_ad.most_common()),
        "tip_eksik_cift_aile": dict(sorted(tip_eksik_aile.items())),
        "tip_eksik_tip": dict(tip_eksik_tip.most_common()),
        "eksik_etiketli_bildirim": etiketli_bildirim,
        "eksik_etiket": dict(etiket.most_common()),
        "imza_bilinmiyor_kalan_ad": dict(kalan.most_common()),
    }


# ---------------------------------------------------------------------------
# Ölçüm
# ---------------------------------------------------------------------------
def _onsoz_yolu(kok: Path, anahtar: str) -> Path:
    return kok / (hashlib.sha1(anahtar.encode("utf-8")).hexdigest()[:20] + ".h")


def _hata_yerleri(ham: str, dosya: Path, proje: Path, onsoz_yolu: Path | None) -> dict:
    """Ham tanılardan: types.h'deki, önsözdeki ve öbür başlıklardaki hatalar (sınıflı)."""
    c: collections.Counter = collections.Counter()
    for h in D._tanilari_ayir(ham, dosya, proje):
        if h["yer"] == "kendi":
            continue
        if onsoz_yolu is not None and h["baslik"] == onsoz_yolu.name:
            yer = "onsoz"
        elif h["baslik"] == "types.h":
            yer = "types_h"
        else:
            yer = h["yer"] + ":" + h["baslik"]
        c[f"{yer}:{D._sinif(h['ileti'], h['kategori'])}"] += 1
    return dict(c)


def koku_olc(g: Girdi, kol: str, cikti: Path, args: argparse.Namespace) -> dict:
    birimler = OO.birimleri_oku(g.proje)
    kok_cikti = cikti / kol / g.etiket.replace("/", "__")
    kok_cikti.mkdir(parents=True, exist_ok=True)
    types_h = g.proje / "include" / "types.h"
    u: Uretim | None = None
    siradan: dict[str, str] = {}
    onsoz_dizini = kok_cikti / "onsoz"
    temel = PCODE_KOLLARI.get(kol, kol)                               # GK-G1: K4P → K4, K5P → K5
    okol = DONUSUM_TABAN_KOLU if temel in DONUSUMLU_KOLLAR else temel   # GK-DÖ1: K5'in önsözü K4'ünküdür
    dokum = veri_dokumu(g) if okol in ONSOZLU_KOLLAR else None
    dokum_indeksi = B.veri_dokumu_indeksi(dokum) if dokum is not None else None   # GK-VT2 sayımı
    if okol in ONSOZLU_KOLLAR:
        u = uret(okol, g, birimler)
        if kol in PCODE_KOLLARI:
            u = pcode_uret(u, g)
        siradan = dict(T.ad_alani(types_h.read_text(encoding="utf-8", errors="replace")).siradan_adlar)
        onsoz_dizini.mkdir(exist_ok=True)
        for k, o in u.onsozler.items():
            _onsoz_yolu(onsoz_dizini, k).write_text(o.metin, encoding="utf-8")
    donusumlu = temel in DONUSUMLU_KOLLAR
    model = veri_modeli_oku(g) if donusumlu else None
    golge = golge_proje(kok_cikti, g) if donusumlu else None
    hedef = getattr(args, "hedef", HEDEF_ONTANIM)
    hedef_ek = hedef_bayraklari(g, hedef)            # GK-M2: `konak` → [] (eski komut aynen)
    taban: dict[str, dict] = {}
    if donusumlu:
        # K5: K4 aynı --cikti kökünde ölçüldüyse (ve önsöz kümesi ve hedef aynıysa) dönüşüm yalnız orada
        # `-Wint-conversion` hatası veren birimlerde denenir; öbür birimlerin K4 kaydı aynen alınır.
        taban_kolu = PCODE_DONUSUM_TABAN_KOLU if kol in PCODE_KOLLARI else DONUSUM_TABAN_KOLU
        taban_kok = cikti / taban_kolu / g.etiket.replace("/", "__")
        if (taban_kok / "ozet.json").is_file() and (taban_kok / "dosyalar.jsonl").is_file() and \
                _json(taban_kok / "ozet.json").get("onsoz_kume_sha256") == OO.onsoz_kume_ozeti(u.onsozler) and \
                _json(taban_kok / "ozet.json").get("hedef", HEDEF_KONAK) == hedef:
            taban = {r["dosya"]: r for r in _jsonl(taban_kok / "dosyalar.jsonl")}

    def tek(anahtar: str) -> dict:
        dosya = g.proje / anahtar
        proje = g.proje
        ek: list[str] = list(hedef_ek)
        oy = None
        if kol != "K0":
            ek += ["-include", str(types_h)]
        if u is not None:
            oy = _onsoz_yolu(onsoz_dizini, anahtar)
            ek += ["-include", str(oy)]
        ds: DN.Sonuc | None = None
        if donusumlu:
            t = taban.get(anahtar)
            aday = t is None or (t.get("durum") == "tamam" and t["hata_K"] > 0 and (
                t["hata_K"] > len(t.get("hatalar", []))
                or any(h.get("secenek") == DN.SECENEK_DONUSUM for h in t.get("hatalar", []))))
            if aday:
                ds, hedef = donusum_dene(anahtar, birimler[anahtar],
                                         DN.baglam_kur(u.evren, u.onsozler[anahtar], model),
                                         golge, ek, args.dosya_zaman_asimi)
                if ds.kayitlar:
                    dosya, proje = hedef, golge
            if t is not None and not (ds is not None and ds.kayitlar):
                kayit = dict(t)        # dönüşüm yazılmadı: K4 kaydı (özgün metin) aynen
                kayit["donusum"] = donusum_ozeti(ds)
                return kayit
        kayit = D.dosyayi_olc(dosya, proje, ek, args.dosya_zaman_asimi, False)
        with OO._HAM_KILIT:
            ham = OO._HAM.pop(str(dosya), "")
        if donusumlu:
            kayit["donusum"] = donusum_ozeti(ds)
        if kayit.get("durum") == "tamam":
            kayit["hata_yeri"] = _hata_yerleri(ham, dosya, proje, oy)
        if u is not None:
            o = u.onsozler[anahtar]
            kayit["onsoz"] = onsoz_ozeti(o)
            if dokum_indeksi is not None:
                kayit["veri"] = veri_ozeti(o, dokum_indeksi)
            kayit["cakisma"] = cakismalar(o, u.atlanmasiz[anahtar], siradan)
            if kayit.get("durum") == "tamam":
                satirlar = (ds.metin if ds is not None and ds.kayitlar else birimler[anahtar]).splitlines()
                kayit.update(OO._ek_atif(ham, dosya, proje, oy, {v.ad for v in o.veri_kullanimi}, satirlar))
        return kayit

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.is_sayisi) as havuz:
        kayitlar = list(havuz.map(tek, sorted(birimler)))
    sure = time.monotonic() - t0
    with (kok_cikti / "dosyalar.jsonl").open("w", encoding="utf-8") as fh:
        for k in kayitlar:
            fh.write(json.dumps(k, ensure_ascii=False) + "\n")
    ozet = D._ozetle(g.etiket, g.proje, len(birimler), len(birimler), 0, kayitlar, sure,
                     SimpleNamespace(dogrula_w=False))
    ozet["kol"] = kol
    if hedef != HEDEF_KONAK:     # GK-M2: `konak` koşusunun özeti eskisiyle aynı kalır (alan yok = konak)
        ozet["hedef"] = hedef
        ozet["hedef_bayraklari"] = hedef_ek
    ozet["types_h_sha256"] = _sha(types_h.read_bytes())
    ozet["sinif_tam"] = OO.sinif_tam(kayitlar)
    if u is not None:
        ozet["onsoz_kume_sha256"] = OO.onsoz_kume_ozeti(u.onsozler)
        if kol in PCODE_KOLLARI:
            ozet["pcode_baslik"] = BR.pcode_ozeti(u.onsozler, pcode_int128(g))
        ozet["tip_kumesi_boyu"] = len(u.evren.bilinen_tipler)
        ozet["tip_eksik_adlari"] = dict(tip_eksik_adlari(u).most_common())
        ozet["evren_karar"] = dict(collections.Counter(
            f"{k.kaynak or '-'}|{k.neden or 'yazilir'}" for k in u.evren.islevler.values()))
        if okol in TABLOLU_KOLLAR:
            ozet["tablo"] = tablo_ozeti(u, bicim(g), c_adlari(g))
        if okol in VERILI_KOLLAR:
            vk = veri_karar_ozeti(u, u.onsozler)
            # ad düzeyindeki ayrıntı (üçüncü taraf adları) yalnız koşu kökünde
            (kok_cikti / "veri_kararlari.json").write_text(json.dumps(
                {"ozet": vk, "kararlar": {a: dataclasses.asdict(k) for a, k in u.evren.veri_kararlari.items()}},
                ensure_ascii=False, indent=1), encoding="utf-8")
            ozet["veri_karar"] = {k: v for k, v in vk.items() if k not in ("farkli_satirli_ad", "veri_imza_adayi")}
            ozet["veri_karar"]["farkli_satirli_ad"] = len(vk["farkli_satirli_ad"])
            ozet["veri_karar"]["veri_imza_adayi"] = len(vk["veri_imza_adayi"])
        if dokum is not None:
            ozet["veri_dokumu_sha256"] = _sha((g.statik / VERI_DOKUMU).read_bytes())
        if donusumlu:
            ozet["donusum"] = donusum_kol_ozeti(kayitlar)
            ozet["donusum"]["veri_modeli"] = dataclasses.asdict(model) if model else None
            ozet["donusum"]["taban_kaydi_kullanildi"] = bool(taban)
            ozet["donusum"]["kural_surumu"] = DN.DONUSUM_KURAL_SURUMU
            ozet["donusum"]["donusum_sha256"] = _sha(Path(DN.__file__).read_bytes())
    (kok_cikti / "ozet.json").write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    return ozet


def komut_olc(args: argparse.Namespace) -> int:
    cikti = _cikti_denetle(args.cikti, args.ana)
    ozetler = []
    for g in girdiler(args.ana, args.yalniz, args.s8_taban):
        print(f"[{datetime.datetime.now():%H:%M:%S}] {args.kol} {g.etiket}", flush=True)
        o = koku_olc(g, args.kol, cikti, args)
        print(f"    {o['olculen']} / {o['c_dosyasi_toplam']}; geçen K {o['dosya_gecen_K']}, "
              f"G {o['dosya_gecen_G']}; hata K {o['hata_toplam_K']}; başlıkta {o['hata_baslik_K']}; "
              f"{o['sure_sn']} sn", flush=True)
        ozetler.append(o)
    kunye = _kunye(args)
    kunye["kol"] = args.kol
    kunye["hedef"] = getattr(args, "hedef", HEDEF_ONTANIM)
    (cikti / f"ozet_{args.kol}_{args.ad}.json").write_text(json.dumps(
        {"kunye": kunye, "ozetler": ozetler}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def komut_belirlenimci(args: argparse.Namespace) -> int:
    """H6: tip kümesi ve iki kolun önsözleri iki kez üretilir (ayrı okuma ve evren); özetler eşit mi."""
    cikti = _cikti_denetle(args.cikti, args.ana)
    sonuc = {}
    for g in girdiler(args.ana, args.yalniz, args.s8_taban):
        ozler = []
        for _ in range(2):
            birimler = OO.birimleri_oku(g.proje)
            tk = T.ad_alani((g.proje / "include" / "types.h").read_text(encoding="utf-8", errors="replace"))
            ozler.append({
                "tip_kumesi": _sha(json.dumps(tk.tipler, sort_keys=True).encode("utf-8")),
                "K1": OO.onsoz_kume_ozeti(uret("K1", g, birimler).onsozler),
                "K2": OO.onsoz_kume_ozeti(uret("K2", g, birimler).onsozler),
                "K3": OO.onsoz_kume_ozeti(uret("K3", g, birimler).onsozler),
            })
            if veri_dokumu(g) is not None:   # GK-VT2 (V7)
                ozler[-1]["K4"] = OO.onsoz_kume_ozeti(uret("K4", g, birimler).onsozler)
        sonuc[g.etiket] = {"birinci": ozler[0], "ikinci": ozler[1], "esit": ozler[0] == ozler[1]}
        print(g.etiket, sonuc[g.etiket]["esit"], flush=True)
    (cikti / f"belirlenimcilik_{args.ad}.json").write_text(json.dumps(sonuc, indent=1), encoding="utf-8")
    return 0 if all(v["esit"] for v in sonuc.values()) else 1


# ---------------------------------------------------------------------------
# Kıyas (ön kayıt H1–H6, E-sütunları)
# ---------------------------------------------------------------------------
def _jsonl(yol: Path) -> list[dict]:
    return [json.loads(s) for s in yol.read_text(encoding="utf-8").splitlines() if s.strip()]


def _gecen(kayitlar: list[dict]) -> set[str]:
    return {r["dosya"] for r in kayitlar if r.get("durum") == "tamam" and r["hata_K"] == 0}


def _olcu(kayitlar: list[dict]) -> dict:
    t = [r for r in kayitlar if r.get("durum") == "tamam"]
    yer: collections.Counter = collections.Counter()
    for r in t:
        for a, n in (r.get("hata_yeri") or {}).items():
            yer[a.split(":", 1)[0]] += n
    return {
        "dosya": len(t), "zaman_asimi": len(kayitlar) - len(t),
        "gecen_K": sum(r["hata_K"] == 0 for r in t), "gecen_G": sum(r["hata_G"] == 0 for r in t),
        "hata_K": sum(r["hata_K"] for r in t), "hata_baslik_K": sum(r["hata_baslik_K"] for r in t),
        "hata_types_h": yer.get("types_h", 0), "hata_onsoz": yer.get("onsoz", 0),
        "islev": sum(r["islev_sayisi"] for r in t),
        "islev_dosyasi_gecen_K": sum(r["islev_sayisi"] for r in t if r["hata_K"] == 0),
        "islev_govdesi_temiz_K": sum(r["govdesi_temiz_islev_K"] for r in t),
    }


def _e1(kayitlar: list[dict]) -> dict:
    e1: collections.Counter = collections.Counter()
    for r in kayitlar:
        if r.get("durum") != "tamam" or r["hata_K"] != 0:
            continue
        on = r.get("onsoz") or {}
        if not on.get("veri_simgesi"):
            e1["veri_yok"] += 1
        elif on.get("veri_deger_kullanimi", 0) + on.get("veri_dizin_kullanimi", 0) == 0:
            e1["yalniz_adres"] += 1
        else:
            e1["dizin_ya_da_deger"] += 1
    return dict(e1)


def _toplam_sayac(kayitlar: list[dict], alan: str, alt: str | None = None) -> dict:
    c: collections.Counter = collections.Counter()
    for r in kayitlar:
        v = r.get(alan) or {}
        if alt is not None:
            v = v.get(alt) or {}
        c.update(v)
    return dict(sorted(c.items()))


def _gerileme(once: list[dict], sonra: list[dict]) -> list[dict]:
    """K0'da geçip kolda düşen dosyalar: hata yeri / sınıfı ve çakışma sınıfı ile."""
    k0 = _gecen(once)
    out = []
    for r in sonra:
        if r["dosya"] in k0 and not (r.get("durum") == "tamam" and r["hata_K"] == 0):
            out.append({"dosya": r["dosya"], "durum": r.get("durum"), "hata_K": r.get("hata_K"),
                        "hata_yeri": r.get("hata_yeri"),
                        "kendi_sinif": dict(collections.Counter(
                            h["sinif"] for h in r.get("hatalar", []) if h["yer"] == "kendi")),
                        "cakisma": {k: v for k, v in (r.get("cakisma") or {}).items() if k != "sessiz_adlar"}})
    return out


def kiyas(olcum: Path, gkb: Path, gkc: Path) -> dict:
    gkc_k = {x["etiket"]: x for x in json.loads((gkc / "ozet" / "gkc_kiyas.json").read_text(encoding="utf-8"))["ciktilar"]}
    gkc_sha = {}
    for p in sorted((gkc / "ozet").glob("ozet_bildirimli_*.json")):
        for o in json.loads(p.read_text(encoding="utf-8"))["ozetler"]:
            gkc_sha[o["etiket"]] = o.get("onsoz_kume_sha256")
    sonuc = []
    for etiket in (*S8_ETIKETLERI, OLLAMA):
        ad = etiket.replace("/", "__")
        kol = {k: _jsonl(olcum / k / ad / "dosyalar.jsonl") for k in OLCUM_KOLLARI
               if (olcum / k / ad / "dosyalar.jsonl").is_file()}
        if "K0" not in kol:
            continue
        ozet = {k: json.loads((olcum / k / ad / "ozet.json").read_text(encoding="utf-8")) for k in kol}
        gkb_yol = gkb / "olcum_urun" / ad / "dosyalar.jsonl"
        gkb_k = _jsonl(gkb_yol) if gkb_yol.is_file() else []
        k0 = kol["K0"]
        x: dict = {"etiket": etiket, "olcu": {k: _olcu(v) for k, v in kol.items()}}
        k0_hata = {r["dosya"]: r.get("hata_K") for r in k0}
        x["H1"] = {
            "gecen_K": x["olcu"]["K0"]["gecen_K"], "gkb_gecen_K": GKB_GECEN_K.get(etiket),
            "baslik_hatasi": x["olcu"]["K0"]["hata_baslik_K"],
            "gkb_dosya_dosya_esit": (bool(gkb_k) and {r["dosya"]: r.get("hata_K") for r in gkb_k} == k0_hata),
        }
        x["H1"]["tuttu"] = (x["H1"]["gecen_K"] == x["H1"]["gkb_gecen_K"] and x["H1"]["baslik_hatasi"] == 0)
        if "K0i" in kol:
            x["K0i_esit"] = {r["dosya"]: (r.get("hata_K"), r.get("hata_G")) for r in kol["K0i"]} == \
                {r["dosya"]: (r.get("hata_K"), r.get("hata_G")) for r in k0}
        gc = gkc_k.get(etiket, {})
        for k in ONSOZLU_KOLLAR:
            if k not in kol:
                continue
            kk = kol[k]
            x[k] = {
                "onsoz_kume_sha256": ozet[k].get("onsoz_kume_sha256"),
                "E1": _e1(kk),
                "bildirim": _toplam_sayac(kk, "onsoz", "bildirim"),
                "yazilmayan_cagrilan": _toplam_sayac(kk, "onsoz", "yazilmayan_cagrilan"),
                "cakisma_yazilan": _toplam_sayac(kk, "cakisma", "yazilan"),
                "cakisma_sessiz": _toplam_sayac(kk, "cakisma", "sessiz"),
                "cakisma_birim": sum(bool((r.get("cakisma") or {}).get("yazilan") or
                                          (r.get("cakisma") or {}).get("sessiz")) for r in kk),
                "hata_onsoz_sinif": collections.Counter(),
                "hata_types_h_sinif": collections.Counter(),
                "tipi_bilinmeyen_veriye_atfedilen_hata": sum(r.get("hata_tipi_bilinmeyen_veri", 0) for r in kk),
                "gerileme": _gerileme(k0, kk),
                "yeni_gecen": len(_gecen(kk) - _gecen(k0)),
                "sinif_tam": ozet[k].get("sinif_tam", {}),
                "tip_eksik_adlari": ozet[k].get("tip_eksik_adlari", {}),
                "tip_kumesi_boyu": ozet[k].get("tip_kumesi_boyu"),
            }
            for r in kk:
                for a, n in (r.get("hata_yeri") or {}).items():
                    yer, _, sinif = a.partition(":")
                    if yer == "onsoz":
                        x[k]["hata_onsoz_sinif"][sinif] += n
                    elif yer == "types_h":
                        x[k]["hata_types_h_sinif"][sinif] += n
            x[k]["hata_onsoz_sinif"] = dict(x[k]["hata_onsoz_sinif"])
            x[k]["hata_types_h_sinif"] = dict(x[k]["hata_types_h_sinif"])
        if "K1" in x:
            x["K1_saglama"] = {
                "gkc_onsoz_kume_sha256": gkc_sha.get(etiket),
                "sha_esit": gkc_sha.get(etiket) == x["K1"]["onsoz_kume_sha256"],
                "gkc_yazilmayan_cagrilan": (gc.get("E2") or {}).get("yazilmayan_cagrilan"),
                "yazilmayan_esit": (gc.get("E2") or {}).get("yazilmayan_cagrilan") == x["K1"]["yazilmayan_cagrilan"],
            }
        if "K2" in x:
            esik = (gc.get("bildirimli") or {}).get("gecen_K")
            x["H2"] = {"K2_gecen_K": x["olcu"]["K2"]["gecen_K"], "gkc_bildirimli_gecen_K": esik,
                       "tuttu": esik is not None and x["olcu"]["K2"]["gecen_K"] >= esik}
            x["H3"] = {"K1_tip_eksik_cagri": x.get("K1", {}).get("yazilmayan_cagrilan", {}).get(B.NEDEN_TIP_EKSIK),
                       "K2_tip_eksik_cagri": x["K2"]["yazilmayan_cagrilan"].get(B.NEDEN_TIP_EKSIK, 0),
                       "gkc_tip_eksik_cagri": ((gc.get("E2") or {}).get("yazilmayan_cagrilan") or {}).get(B.NEDEN_TIP_EKSIK)}
        x["H4"] = {k: len(x[k]["gerileme"]) for k in ONSOZLU_KOLLAR if k in x}
        if "K2" in x and "K3" in x:
            x["KT"] = kt_kiyas(kol["K2"], kol["K3"], x, ozet["K3"])
        sonuc.append(x)
    return {"ciktilar": sonuc}


def kt_kiyas(k2: list[dict], k3: list[dict], x: dict, ozet_k3: dict) -> dict:
    """GK-KT: K2 → K3 (imza tablosu) — H1 çağrı çifti, H2 geçen, geriye gitme, sınıf farkı (H3)."""
    y2, y3 = x["K2"]["yazilmayan_cagrilan"], x["K3"]["yazilmayan_cagrilan"]
    s2 = collections.Counter(x["K2"]["sinif_tam"])
    s3 = collections.Counter(x["K3"]["sinif_tam"])
    fark = {a: s3.get(a, 0) - s2.get(a, 0) for a in sorted(set(s2) | set(s3)) if s3.get(a, 0) != s2.get(a, 0)}
    return {
        "imza_bilinmiyor": [y2.get(B.NEDEN_IMZA_BILINMIYOR, 0), y3.get(B.NEDEN_IMZA_BILINMIYOR, 0)],
        "tip_eksik": [y2.get(B.NEDEN_TIP_EKSIK, 0), y3.get(B.NEDEN_TIP_EKSIK, 0)],
        "gecen_K": [x["olcu"]["K2"]["gecen_K"], x["olcu"]["K3"]["gecen_K"]],
        "hata_K": [x["olcu"]["K2"]["hata_K"], x["olcu"]["K3"]["hata_K"]],
        "hata_onsoz": [x["olcu"]["K2"]["hata_onsoz"], x["olcu"]["K3"]["hata_onsoz"]],
        "gerileme_K2_K3": _gerileme(k2, k3),
        "yeni_gecen_K2_K3": len(_gecen(k3) - _gecen(k2)),
        "sinif_farki": fark,
        "tablo": ozet_k3.get("tablo"),
    }


def _y(n) -> str:
    return "—" if n is None else format(n, ",").replace(",", " ")


def _p(a, b) -> str:
    return "—" if not b else f"%{100.0 * a / b:.1f}".replace(".", ",")


def _topla(xs: list[dict], kol: str, alan: str) -> int | None:
    v = [x["olcu"][kol][alan] for x in xs if kol in x["olcu"]]
    return sum(v) if len(v) == len(xs) else None


def kiyas_md(r: dict) -> str:
    c = r["ciktilar"]
    s8 = [x for x in c if x["etiket"] in S8_ETIKETLERI]
    out = ["# GK-C2 ölçümü — ürün kipinde birleşik (types.h + birim önsözü)\n",
           "K0 = yalnız ürün; K1 = + GK-C önsözü (önsöz kipinin tip kümesi); K2 = + önsöz, tip kümesi "
           "o çıktının types.h'sinden. Hepsi ürün kipi (types.h etkin).\n",
           "| Çıktı | dosya | geçen K: K0 → K1 → K2 | işlev: dosyası geçer K0 → K1 → K2 | işlev: gövdesi temiz "
           "K0 → K1 → K2 | hata K: K0 → K1 → K2 | types.h hatası K0 / K1 / K2 | önsözde hata K1 / K2 | "
           "K2 E1: veri yok / yalnız `&AD` / dizin-değer | geriye giden K1 / K2 |",
           "|---|---|---|---|---|---|---|---|---|---|"]

    def satir(et, xs):
        def u(kol, alan):
            return _y(_topla(xs, kol, alan))
        n = _topla(xs, "K0", "dosya")
        e1: collections.Counter = collections.Counter()
        for x in xs:
            e1.update(x.get("K2", {}).get("E1", {}))
        g = {k: sum(x["H4"].get(k, 0) for x in xs) for k in ONSOZLU_KOLLAR}
        out.append(
            f"| {et} | {_y(n)} | {u('K0', 'gecen_K')} → {u('K1', 'gecen_K')} → **{u('K2', 'gecen_K')}** "
            f"({_p(_topla(xs, 'K2', 'gecen_K') or 0, n)}) | {u('K0', 'islev_dosyasi_gecen_K')} → "
            f"{u('K1', 'islev_dosyasi_gecen_K')} → {u('K2', 'islev_dosyasi_gecen_K')} / {u('K0', 'islev')} | "
            f"{u('K0', 'islev_govdesi_temiz_K')} → {u('K1', 'islev_govdesi_temiz_K')} → "
            f"{u('K2', 'islev_govdesi_temiz_K')} | {u('K0', 'hata_K')} → {u('K1', 'hata_K')} → {u('K2', 'hata_K')} | "
            f"{u('K0', 'hata_types_h')} / {u('K1', 'hata_types_h')} / {u('K2', 'hata_types_h')} | "
            f"{u('K1', 'hata_onsoz')} / {u('K2', 'hata_onsoz')} | "
            f"{_y(e1['veri_yok'])} / {_y(e1['yalniz_adres'])} / {_y(e1['dizin_ya_da_deger'])} | "
            f"{_y(g['K1'])} / {_y(g['K2'])} |")

    for x in c:
        satir(x["etiket"], [x])
    if len(s8) > 1:
        satir("**S8 toplam**", s8)
    out.append("\n## Hipotezler ve sağlamalar\n")
    out.append("| Çıktı | H1: K0 geçen ↔ GK-B (başlık hatası) | K0 dosya dosya = GK-B | K0i = K0 | "
               "K1 önsöz kümesi = GK-C | H2: K2 geçen ↔ GK-C bildirimli | H3: `tip_eksik` çağrı GK-C → K1 → K2 |")
    out.append("|---|---|---|---|---|---|---|")
    for x in c:
        h1 = x["H1"]
        h2, h3 = x.get("H2", {}), x.get("H3", {})
        s = x.get("K1_saglama", {})
        out.append(
            f"| {x['etiket']} | {_y(h1['gecen_K'])} ↔ {_y(h1['gkb_gecen_K'])} ({_y(h1['baslik_hatasi'])}; "
            f"{'tuttu' if h1['tuttu'] else 'TUTMADI'}) | {'eşit' if h1['gkb_dosya_dosya_esit'] else 'FARKLI'} | "
            f"{'—' if 'K0i_esit' not in x else ('eşit' if x['K0i_esit'] else 'FARKLI')} | "
            f"{'—' if not s else ('eşit' if s['sha_esit'] else 'FARKLI')} | "
            f"{_y(h2.get('K2_gecen_K'))} ↔ {_y(h2.get('gkc_bildirimli_gecen_K'))} "
            f"({'—' if not h2 else ('tuttu' if h2['tuttu'] else 'tutmadı')}) | "
            f"{_y(h3.get('gkc_tip_eksik_cagri'))} → {_y(h3.get('K1_tip_eksik_cagri'))} → {_y(h3.get('K2_tip_eksik_cagri'))} |")
    for ad, xs in (("S8 toplam", s8), (OLLAMA, [x for x in c if x["etiket"] == OLLAMA])):
        h3 = h3_toplam(xs)
        if h3:
            out.append(f"\nH3 ({ad}): K2'de `tip_eksik` yüzünden yazılmayan çağrı çifti {_y(h3['K2'])} / GK-C "
                       f"{_y(h3['gkc'])} = {_p(h3['K2'], h3['gkc'])} (eşik ≤ %{int(H3_ESIK * 100)}; "
                       f"{'tuttu' if h3['tuttu'] else 'tutmadı'}).")
    out.append("\n## Çakışmalar (önsöz bildirimi ↔ types.h; birim × ad)\n")
    out.append("| Çıktı | kol | yazılan (önsözde, types.h'de sıradan ad) | sessiz (tip kümesi yüzünden yazılmayan) | "
               "çakışmalı birim | önsözde hata sınıfı | types.h'de hata sınıfı |")
    out.append("|---|---|---|---|---|---|---|")
    for x in c:
        for k in ONSOZLU_KOLLAR:
            if k in x:
                y = x[k]
                out.append(f"| {x['etiket']} | {k} | {json.dumps(y['cakisma_yazilan'], ensure_ascii=False)} | "
                           f"{json.dumps(y['cakisma_sessiz'], ensure_ascii=False)} | {_y(y['cakisma_birim'])} | "
                           f"{json.dumps(y['hata_onsoz_sinif'], ensure_ascii=False)} | "
                           f"{json.dumps(y['hata_types_h_sinif'], ensure_ascii=False)} |")
    out.append("\n## Bildirimler ve yazılmayan çağrılar (birim × ad)\n")
    out.append("| Çıktı | kol | işlev: tanımdan / Ghidra imzası | veri: Ghidra veri adı / üst veri | "
               "yazılmayan çağrı: imza bilinmiyor / tip eksik / çelişki / nitelikli / p-code / kaynak yok | "
               "tipi bilinmeyen veriye atfedilen hata |")
    out.append("|---|---|---|---|---|---|")
    for x in c:
        for k in ONSOZLU_KOLLAR:
            if k in x:
                b, yz = x[k]["bildirim"], x[k]["yazilmayan_cagrilan"]
                out.append(
                    f"| {x['etiket']} | {k} | {_y(b.get('islev:tanimdan', 0))} / {_y(b.get('islev:ghidra_imzasi', 0))} | "
                    f"{_y(b.get('veri:ghidra_veri_adi', 0))} / {_y(b.get('veri:ust_veri', 0))} | "
                    f"{_y(yz.get('imza_bilinmiyor', 0))} / {_y(yz.get('tip_eksik', 0))} / {_y(yz.get('celiski', 0))} / "
                    f"{_y(yz.get('nitelikli_ad', 0))} / {_y(yz.get('pcode_isleci', 0))} / {_y(yz.get('kaynak_yok', 0))} | "
                    f"{_y(x[k]['tipi_bilinmeyen_veriye_atfedilen_hata'])} |")
    kt = [x for x in c if "KT" in x]
    if kt:
        out.append("\n## GK-KT: K2 → K3 (imza tablosu)\n")
        out.append("| Çıktı | `imza_bilinmiyor` çağrı K2 → K3 | `tip_eksik` çağrı K2 → K3 | geçen K2 → K3 | "
                   "hata K2 → K3 | önsözde hata K2 → K3 | K2'de geçip K3'te düşen | tablodan kapanan çift (aile) |")
        out.append("|---|---|---|---|---|---|---|---|")

        def kt_satir(et, xs):
            def t(alan, i):
                return sum(x["KT"][alan][i] for x in xs)
            aile: collections.Counter = collections.Counter()
            for x in xs:
                aile.update((x["KT"].get("tablo") or {}).get("kapanan_cift_aile", {}))
            out.append(f"| {et} | {_y(t('imza_bilinmiyor', 0))} → **{_y(t('imza_bilinmiyor', 1))}** | "
                       f"{_y(t('tip_eksik', 0))} → {_y(t('tip_eksik', 1))} | {_y(t('gecen_K', 0))} → "
                       f"**{_y(t('gecen_K', 1))}** | {_y(t('hata_K', 0))} → {_y(t('hata_K', 1))} | "
                       f"{_y(t('hata_onsoz', 0))} → {_y(t('hata_onsoz', 1))} | "
                       f"{_y(sum(len(x['KT']['gerileme_K2_K3']) for x in xs))} | "
                       f"{json.dumps(dict(sorted(aile.items())), ensure_ascii=False)} |")
        for x in kt:
            kt_satir(x["etiket"], [x])
        s8kt = [x for x in kt if x["etiket"] in S8_ETIKETLERI]
        if len(s8kt) > 1:
            kt_satir("**S8 toplam**", s8kt)
    for ad, xs in (("S8 havuzu", s8), (OLLAMA, [x for x in c if x["etiket"] == OLLAMA])):
        if not xs or not all("K2" in x for x in xs):
            continue
        kalan: collections.Counter = collections.Counter()
        for x in xs:
            kalan.update(OO._kaba(collections.Counter(x["K2"]["sinif_tam"])))
        toplam = sum(kalan.values())
        out.append(f"\n## Kalan hata sınıfları — {ad} (K2; hata {_y(toplam)})\n")
        out.append("| Sınıf (yer:sınıf) | hata | pay |")
        out.append("|---|---|---|")
        for a, n in kalan.most_common(16):
            out.append(f"| `{a}` | {_y(n)} | {_p(n, toplam)} |")
    return "\n".join(out) + "\n"


def h3_toplam(xs: list[dict]) -> dict | None:
    """H3: K2'de ``tip_eksik`` yüzünden yazılmayan çağrı çifti, GK-C'ninkinin ≤ %10'u (toplamda)."""
    if not xs or not all("H3" in x and x["H3"]["gkc_tip_eksik_cagri"] is not None for x in xs):
        return None
    k2 = sum(x["H3"]["K2_tip_eksik_cagri"] for x in xs)
    gkc = sum(x["H3"]["gkc_tip_eksik_cagri"] for x in xs)
    return {"K2": k2, "gkc": gkc, "tuttu": bool(gkc) and k2 <= H3_ESIK * gkc}


def komut_kiyas(args: argparse.Namespace) -> int:
    r = kiyas(args.olcum.expanduser().resolve(), args.gkb.expanduser().resolve(), args.gkc.expanduser().resolve())
    hedef = args.cikti.expanduser().resolve()
    hedef.mkdir(parents=True, exist_ok=True)
    (hedef / f"gkc2_kiyas_{args.ad}.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (hedef / f"gkc2_kiyas_{args.ad}.md").write_text(kiyas_md(r), encoding="utf-8")
    print(f"kıyas: {hedef / f'gkc2_kiyas_{args.ad}.md'}")
    return 0


def _kendi_siniflari(r: dict) -> collections.Counter:
    return collections.Counter(h["sinif"] for h in r.get("hatalar", []) if h.get("yer") == "kendi")


def vt2_kiyas(olcum: Path) -> dict:
    """GK-VT2: K3 → K4 (aynı girdi). V1 (dizi + değer geçişi), V2 (geçen / düşen / yeni geçen),
    V3 (K4 bildirim kaynağı), düşen dosyaların nedeni, ad düzeyinde karar sayımları."""
    sonuc = []
    for etiket in S8_ETIKETLERI:
        ad = etiket.replace("/", "__")
        yol3, yol4 = olcum / "K3" / ad / "dosyalar.jsonl", olcum / "K4" / ad / "dosyalar.jsonl"
        if not (yol3.is_file() and yol4.is_file()):
            continue
        k3 = {r["dosya"]: r for r in _jsonl(yol3)}
        k4 = {r["dosya"]: r for r in _jsonl(yol4)}
        o4 = json.loads((olcum / "K4" / ad / "ozet.json").read_text(encoding="utf-8"))
        s3 = json.loads((olcum / "K3" / ad / "ozet.json").read_text(encoding="utf-8")).get("sinif_tam", {})
        s4 = o4.get("sinif_tam", {})
        g3, g4 = _gecen(list(k3.values())), _gecen(list(k4.values()))
        dusen = []
        for d in sorted(g3 - g4):
            r3, r4 = k3[d], k4[d]
            yz = (r4.get("onsoz") or {}).get("yazilmayan") or {}
            neden = "veri_bicimi_belirsiz" if yz.get(B.NEDEN_VERI_BICIMI_BELIRSIZ) else "tekil_bildirimle_hata"
            dusen.append({"dosya": d, "neden": neden, "k3_v1": (r3.get("veri") or {}).get("v1", 0),
                          "k4_sinif": dict(_kendi_siniflari(r4)), "k4_hata_yeri": r4.get("hata_yeri")})
        bicim: collections.Counter = collections.Counter()
        eslesme: collections.Counter = collections.Counter()
        for r in k4.values():
            bicim.update((r.get("veri") or {}).get("bicim") or {})
            eslesme.update((r.get("veri") or {}).get("eslesme") or {})
        v1 = {k: sum((r.get("veri") or {}).get("v1", 0) for r in kk.values()) for k, kk in (("K3", k3), ("K4", k4))}
        v1_ham = {k: sum((r.get("veri") or {}).get("v1_ham", 0) for r in kk.values()) for k, kk in (("K3", k3), ("K4", k4))}
        v1_gecen = {k: sum(1 for d in gg if ((kk[d].get("veri") or {}).get("v1", 0)) > 0)
                    for k, kk, gg in (("K3", k3, g3), ("K4", k4, g4))}
        veri3 = sum(sum(v for kk, v in ((r.get("onsoz") or {}).get("bildirim") or {}).items() if kk.startswith("veri:"))
                    for r in k3.values())
        sonuc.append({
            "etiket": etiket, "dosya": len(k3), "gecen": [len(g3), len(g4)],
            "dusen": dusen, "dusen_sayisi": len(dusen),
            "dusen_neden": dict(collections.Counter(x["neden"] for x in dusen)),
            "dusen_k3_v1_tasiyan": sum(1 for x in dusen if x["k3_v1"] > 0),
            "dusen_k4_sinif": dict(sum((collections.Counter(x["k4_sinif"]) for x in dusen), collections.Counter())),
            "yeni_gecen": sorted(g4 - g3),
            "hata_K": [sum(r.get("hata_K", 0) for r in k3.values() if r.get("durum") == "tamam"),
                       sum(r.get("hata_K", 0) for r in k4.values() if r.get("durum") == "tamam")],
            "V1": v1, "V1_ham": v1_ham, "V1_gecen_dosya": v1_gecen,
            "K3_veri_bildirimi": veri3,
            "K4_bicim": dict(sorted(bicim.items())), "K4_eslesme": dict(sorted(eslesme.items())),
            "K4_veri_karar": o4.get("veri_karar"),
            "sinif_farki": {a: s4.get(a, 0) - s3.get(a, 0) for a in sorted(set(s3) | set(s4))
                            if s4.get(a, 0) != s3.get(a, 0)},
        })
    return {"ciktilar": sonuc}


def _kaynak_dagilimi(bicim: dict) -> collections.Counter:
    """K4 bildirim biçimi sayacı (biçim|kaynak|kural) → kaynak sınıfı."""
    c: collections.Counter = collections.Counter()
    for k, n in bicim.items():
        b, kaynak, _ = k.split("|")
        if b == B.BICIM_YAZILMADI:
            c["yazilmayan"] += n
        elif kaynak in (B.KAYNAK_DOKUM_TIPLI, B.KAYNAK_DOKUM_BOYLU, B.KAYNAK_DOKUM_ERISIM):
            c[kaynak] += n
        else:
            c["eski"] += n
    return c


def vt2_md(r: dict) -> str:
    c = r["ciktilar"]
    out = ["# GK-VT2 — K3 → K4 (veri dökümünden bildirim)\n",
           "| Çıktı | `.c` | geçen K3 → **K4** | düşen (V1 taşıyan) | yeni geçen | V1 dizi+değer geçişi K3 → K4 | "
           "V1'li geçen dosya K3 → K4 | hata K3 → K4 | K4 kaynak: tipli / boylu / erişim / eski / yazılmayan |",
           "|---|---|---|---|---|---|---|---|---|"]

    def satir(et, xs):
        t = lambda f: sum(f(x) for x in xs)  # noqa: E731
        kd: collections.Counter = collections.Counter()
        for x in xs:
            kd.update(_kaynak_dagilimi(x["K4_bicim"]))
        out.append(
            f"| {et} | {_y(t(lambda x: x['dosya']))} | {_y(t(lambda x: x['gecen'][0]))} → "
            f"**{_y(t(lambda x: x['gecen'][1]))}** | {_y(t(lambda x: x['dusen_sayisi']))} "
            f"({_y(t(lambda x: x['dusen_k3_v1_tasiyan']))}) | {_y(t(lambda x: len(x['yeni_gecen'])))} | "
            f"{_y(t(lambda x: x['V1']['K3']))} → **{_y(t(lambda x: x['V1']['K4']))}** | "
            f"{_y(t(lambda x: x['V1_gecen_dosya']['K3']))} → {_y(t(lambda x: x['V1_gecen_dosya']['K4']))} | "
            f"{_y(t(lambda x: x['hata_K'][0]))} → {_y(t(lambda x: x['hata_K'][1]))} | "
            f"{_y(kd['dokum_tipli'])} / {_y(kd['dokum_boylu'])} / {_y(kd['dokum_erisim'])} / {_y(kd['eski'])} / "
            f"{_y(kd['yazilmayan'])} |")

    for x in c:
        satir(x["etiket"], [x])
    if len(c) > 1:
        satir("**S8 toplam**", c)
    out.append("\n## Düşen dosyaların nedeni (K4'ün kendi hata sınıfları, toplam)\n")
    neden: collections.Counter = collections.Counter()
    sinif: collections.Counter = collections.Counter()
    for x in c:
        neden.update(x["dusen_neden"])
        sinif.update(x["dusen_k4_sinif"])
    out.append(f"- neden: {json.dumps(dict(neden), ensure_ascii=False)}")
    out.append(f"- K4 hata sınıfı (düşen dosyalarda): {json.dumps(dict(sinif.most_common(12)), ensure_ascii=False)}")
    out.append("\n## Ad düzeyinde kararlar (K4)\n")
    out.append("| Çıktı | ad | kural / neden | karışık kullanımlı ad | farklı satırla yazılan ad | "
               "veri imza tablosu adayı (tipsiz) |")
    out.append("|---|---|---|---|---|---|")
    for x in c:
        vk = x["K4_veri_karar"] or {}
        out.append(f"| {x['etiket']} | {_y(vk.get('ad'))} | {json.dumps(vk.get('kural'), ensure_ascii=False)} | "
                   f"{_y(vk.get('karisik_ad'))} | {_y(vk.get('farkli_satirli_ad'))} | "
                   f"{_y(vk.get('veri_imza_adayi'))} ({_y(vk.get('veri_imza_adayi_tipsiz'))}) |")
    return "\n".join(out) + "\n"


def komut_vt2(args: argparse.Namespace) -> int:
    r = vt2_kiyas(args.olcum.expanduser().resolve())
    hedef = args.cikti.expanduser().resolve()
    hedef.mkdir(parents=True, exist_ok=True)
    (hedef / f"vt2_kiyas_{args.ad}.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (hedef / f"vt2_kiyas_{args.ad}.md").write_text(vt2_md(r), encoding="utf-8")
    print(f"kıyas: {hedef / f'vt2_kiyas_{args.ad}.md'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("tipler", "olc", "belirlenimci"):
        p = alt.add_parser(ad)
        p.add_argument("--ana", required=True, type=Path, help="ana oturumun koşu kökü (…/dalga1-2026-11-23/ANA)")
        p.add_argument("--yalniz", action="append", help="yalnız bu etiket (yinelenebilir)")
        p.add_argument("--cikti", required=True, type=Path)
        p.add_argument("--is", dest="is_sayisi", type=int, default=D.ONTANIM_IS)
        p.add_argument("--ad", default="olcum")
        p.add_argument("--s8-taban", type=Path, default=None,
                       help="GK-VT2: bugünkü S8 ürün tabanı (…/ANA/s8_taban_82595172); verilirse yalnız S8")
        if ad == "olc":
            p.add_argument("--kol", choices=KOL_SECENEKLERI, required=True)
            p.add_argument("--dosya-zaman-asimi", type=int, default=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
            p.add_argument("--hedef", choices=HEDEF_SECENEKLERI, default=HEDEF_ONTANIM,
                           help="GK-M2: urun (öntanım; ürünün hedef üçlüsüyle) | konak (üçlüsüz)")
    k = alt.add_parser("kiyas")
    k.add_argument("--olcum", required=True, type=Path)
    k.add_argument("--gkb", required=True, type=Path, help="GK-B koşu kökü (olcum_urun/)")
    k.add_argument("--gkc", required=True, type=Path, help="GK-C koşu kökü (ozet/)")
    k.add_argument("--cikti", required=True, type=Path)
    k.add_argument("--ad", default="olcum")
    v = alt.add_parser("vt2", help="GK-VT2: K3 → K4 kıyası (V1–V3, düşen dosyaların nedeni)")
    v.add_argument("--olcum", required=True, type=Path)
    v.add_argument("--cikti", required=True, type=Path)
    v.add_argument("--ad", default="olcum")
    args = ap.parse_args(argv)
    if getattr(args, "is_sayisi", 1) > EN_COK_IS:
        raise SystemExit(f"eşzamanlı clang en çok {EN_COK_IS} (ORTAK_D1 §9)")
    return {"tipler": komut_tipler, "olc": komut_olc, "belirlenimci": komut_belirlenimci,
            "kiyas": komut_kiyas, "vt2": komut_vt2}[args.komut](args)


if __name__ == "__main__":
    raise SystemExit(main())
