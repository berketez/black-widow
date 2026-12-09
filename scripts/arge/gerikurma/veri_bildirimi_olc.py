#!/usr/bin/env python3
"""GK-VT2 — veri bildiriminin doğruluğu (V4), döküm yokken bayt eşitliği (V6) ve K2 denetimi (V5).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKVT2.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-VT2_on_kayit.md``.

``esitlik``   V6: döküm verilmeden bu dalın ``bildirim.py``'si ↔ taban ``bildirim.py``'si
              (dosyadan yüklenir), K3 evreniyle önsöz kümesi özeti; S8 çıktıları.
``dogruluk``  V4: kendi derlediğimiz tree (GK-VT1'in simgesiz kopyasının ürün çıktısı + ``.dSYM``):
              K4'ün yazdığı veri bildiriminin biçimi ve tipi DWARF'taki gerçek tanıma karşı.
``k2_derle``  V5 hazırlık: GK-E2 Ölçüm 2'nin 200 çiftinin birimlerinden önsözü (veri dökümüyle)
              değişenleri GK-E2'nin K2 profiliyle derler (yalnız ``--kok`` altına; süreç başlatan tek
              şey derleyicidir, ``cift_kumesi.derle``'nin korumalı düzeniyle).
``k2_olc``    V5: aynı çiftlerde K2 önce (GK-E2'nin aday nesnesi) ve sonra (bu dalın önsözüyle derlenen
              nesne), aynı motorla. Ghidra kuyruğundan: ``~/karadul_olcum/ghidra_kuyruk.sh GKVT2 …``.

A-46: yalnız P-code yorumlama; hiçbir ikili ya da nesne işlemcide çalıştırılmaz, yüklenmez, hata
ayıklayıcıya bağlanmaz. A-47: K2 damga yazmaz (``fark_yok`` bir kanıt satırıdır, "eşdeğer" değildir).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import bildirim as B  # noqa: E402
from karadul.reconstruction.gerikurma import imza_tablosu as I  # noqa: E402
from karadul.reconstruction.gerikurma import tip_kumesi as T  # noqa: E402
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)

KOSU = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23"
S8_BUGUN = KOSU / "ANA/s8_taban_82595172"
DWARFDUMP = "/usr/bin/dwarfdump"


def _betik(ad: str, yol: Path | None = None):
    yol = yol or Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gkvt2_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _json(yol: Path):
    return json.loads(Path(yol).read_text(encoding="utf-8"))


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _liste(veri, alan: str) -> list:
    return veri.get(alan, []) if isinstance(veri, dict) else veri


class Cikti:
    """Bir ürün çıktısı: proje (``out/src``), çalışma alanının statik dökümleri, birimler."""

    def __init__(self, dizin: Path) -> None:
        self.dizin = dizin
        self.proje = dizin / "out" / "src"
        statik = sorted(dizin.glob("ws/workspaces/*/*/static"))
        assert len(statik) == 1, (dizin, statik)
        self.statik = statik[0]
        self.birimler = {str(p.relative_to(self.proje)): p.read_text(encoding="utf-8", errors="replace")
                         for p in sorted((self.proje / "src").rglob("*.c"))}

    def dokumler(self) -> tuple[list, list]:
        return (_liste(_json(self.statik / "ghidra_functions.json"), "functions"),
                _liste(_json(self.statik / "symbols.json"), "symbols"))

    def k3_ortami(self) -> tuple[frozenset[str], object]:
        tipler = T.tip_kumesi((self.proje / "include" / "types.h").read_text(encoding="utf-8", errors="replace"))
        yol = self.statik / "ghidra_combined_results.json"
        bilgi = (_json(yol).get("program_info") or {}) if yol.is_file() else {}
        dizin = self.proje / "function_index.json"   # GK-MÖ1: C adıyla yazılmış içe aktarım adları
        c_adlari = I.cikti_c_adlari(_json(dizin)) if dizin.is_file() else frozenset()
        return tipler, I.Arayici(I.bicim_oku(bilgi.get("executable_format")), c_adlari)

    def veri_dokumu(self) -> dict:
        return _json(self.statik / "ghidra_data.json")


def _kume_ozeti(onsozler: dict[str, "B.BirimOnsozu"]) -> str:
    h = hashlib.sha256()
    for k in sorted(onsozler):
        h.update(k.encode("utf-8") + b"\0" + onsozler[k].metin.encode("utf-8") + b"\0")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# V6 — döküm yokken bayt eşitliği
# ---------------------------------------------------------------------------
def komut_esitlik(a: argparse.Namespace) -> int:
    taban = _betik("bildirim_taban", Path(a.taban_bildirim))
    sonuc = {}
    for etiket, yol in _s8_yollari(a.s8).items():
        c = Cikti(yol)
        isl, sem = c.dokumler()
        tipler, tablo = c.k3_ortami()
        ozler = {}
        for ad, mod in (("bu_dal", B), ("taban", taban)):
            ev = mod.evren_kur(c.birimler, isl, sem, tipler, imza_tablosu=tablo)
            ozler[ad] = _kume_ozeti({k: mod.birim_onsozu(v, ev) for k, v in c.birimler.items()})
        sonuc[etiket] = {**ozler, "esit": ozler["bu_dal"] == ozler["taban"]}
        print(etiket, sonuc[etiket]["esit"], flush=True)
    kunye = {"taban_bildirim_sha256": _sha(Path(a.taban_bildirim).read_bytes()),
             "bildirim_sha256": _sha(Path(B.__file__).read_bytes())}
    Path(a.cikti).write_text(json.dumps({"kunye": kunye, "sonuc": sonuc}, indent=1), encoding="utf-8")
    return 0 if all(v["esit"] for v in sonuc.values()) else 1


def _s8_yollari(kok: str) -> dict[str, Path]:
    anahtar = {"debian/cat": "debian/coreutils/cat", "debian/sort": "debian/coreutils/sort",
               "debian/tree": "debian/tree/tree", "debian/sqlite3": "debian/sqlite3/sqlite3",
               "debian/htop": "debian/htop/htop", "debian/tmux": "debian/tmux/tmux",
               "debian/zstd": "debian/zstd/zstd", "mac/tmux": "mac/tmux"}
    return {e: Path(kok) / a for e, a in anahtar.items()}


# ---------------------------------------------------------------------------
# V4 — doğruluk (DWARF)
# ---------------------------------------------------------------------------
def dwarf_gercek(dsym: Path) -> dict[int, dict]:
    """Adresli DWARF değişkenleri: adres → {ad, ust_etiket, boyut, isaretci, ilk_oge}."""
    V = _betik("veri_dokumu_olc")
    metin = subprocess.run([DWARFDUMP, "--debug-info", str(dsym)], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, check=False).stdout
    dies = V.dwarf_dies(metin)
    gercek: dict[int, dict] = {}
    for konum, die in dies.items():
        if die["etiket"] != "DW_TAG_variable":
            continue
        m = V._KONUM.match(die["oz"].get("DW_AT_location", "").strip())
        if not m:
            continue
        tip_die = die
        spec = die["oz"].get("DW_AT_specification")
        if V._tip_ref(die) is None and spec:
            r = V._REF.match(spec)
            if r and int(r.group(1), 16) in dies:
                tip_die = dies[int(r.group(1), 16)]
        ust = V._soy(dies, V._tip_ref(tip_die))
        boyut, isaretci = V.tip_cozumu(dies, V._tip_ref(tip_die))
        gercek[int(m.group(1), 16)] = {
            "ad": (die["oz"].get("DW_AT_name") or "").strip('"'),
            "ust_etiket": dies[ust]["etiket"] if ust in dies else None,
            "boyut": boyut, "isaretci": isaretci,
            "ilk_oge": [list(z) for z in V.ilk_oge_zinciri(dies, V._tip_ref(tip_die))],
        }
    return gercek


def _undefined_n(satir: str) -> int | None:
    for n in (1, 2, 4, 8):
        if satir.startswith(f"extern undefined{n} "):
            return n
    return None


def bildirim_hukmu(b: "B.Bildirim", kayit: dict | None, gercek: dict | None) -> dict:
    """Bir veri bildirimi (K4) ↔ DWARF gerçeği: biçim ve tip hükmü."""
    bicim = B.BICIM_DIZI if b.satir.endswith("[];") else B.BICIM_TEKIL
    h = {"ad": b.ad, "kaynak": b.kaynak, "bicim": bicim, "satir": b.satir}
    if kayit is None:
        return {**h, "bicim_hukmu": "kayit_yok", "tip_hukmu": "kayit_yok"}
    if gercek is None:
        return {**h, "bicim_hukmu": "gercek_yok", "tip_hukmu": "gercek_yok"}
    gercek_dizi = gercek["ust_etiket"] == "DW_TAG_array_type"
    h["gercek"] = {k: gercek[k] for k in ("ust_etiket", "boyut", "isaretci", "ilk_oge")}
    h["bicim_hukmu"] = "dogru" if (bicim == B.BICIM_DIZI) == gercek_dizi else "yanlis"
    if b.kaynak == B.KAYNAK_DOKUM_TIPLI and "*" in b.satir and bicim == B.BICIM_TEKIL:
        if gercek["isaretci"]:
            h["tip_hukmu"] = "dogru"
        elif any(z[1] for z in gercek["ilk_oge"]):   # nesnenin başındaki öğe zincirinde işaretçi
            h["tip_hukmu"] = "ilk_oge"
        else:
            h["tip_hukmu"] = "yanlis"
    elif b.kaynak in (B.KAYNAK_DOKUM_BOYLU, B.KAYNAK_DOKUM_ERISIM) and bicim == B.BICIM_TEKIL:
        n = _undefined_n(b.satir)
        if not gercek["ilk_oge"] and n == gercek["boyut"]:
            h["tip_hukmu"] = "dogru"
        elif gercek["ilk_oge"] and any(n == z[0] for z in gercek["ilk_oge"]):
            h["tip_hukmu"] = "ilk_oge"
        else:
            h["tip_hukmu"] = "yanlis"
        h["undefined_n"] = n
    else:
        h["tip_hukmu"] = "yargilanmadi"
    return h


def komut_dogruluk(a: argparse.Namespace) -> int:
    c = Cikti(Path(a.cikti_dizini))
    isl, sem = c.dokumler()
    tipler, tablo = c.k3_ortami()
    dokum = c.veri_dokumu()
    ev = B.evren_kur(c.birimler, isl, sem, tipler, imza_tablosu=tablo, veri_dokumu=dokum)
    indeks = B.veri_dokumu_indeksi(dokum)
    gercek = dwarf_gercek(Path(a.dsym))
    satirlar = []
    ad_hukmu: dict[str, dict] = {}
    for k, metin in sorted(c.birimler.items()):
        o = B.birim_onsozu(metin, ev)
        for b in o.bildirimler:
            if b.tur != "veri":
                continue
            _, kayit = B.dokum_kaydi(b.ad, indeks)
            adres = int(str(kayit["adres"]), 16) if kayit and str(kayit.get("adres", "")).isalnum() else None
            h = bildirim_hukmu(b, kayit, gercek.get(adres) if adres is not None else None)
            satirlar.append({"birim": k, **h})
            ad_hukmu.setdefault(b.ad, h)
        for ad, neden in o.yazilmayan:
            if neden == B.NEDEN_VERI_BICIMI_BELIRSIZ:
                satirlar.append({"birim": k, "ad": ad, "bicim": B.BICIM_YAZILMADI})

    def say(xs):
        return {
            "bildirim": len([x for x in xs if x.get("bicim") != B.BICIM_YAZILMADI]),
            "yazilmayan": len([x for x in xs if x.get("bicim") == B.BICIM_YAZILMADI]),
            "bicim": dict(collections.Counter(f"{x['bicim']}|{x['bicim_hukmu']}" for x in xs if "bicim_hukmu" in x)),
            "tip": dict(collections.Counter(f"{x['kaynak']}|{x['tip_hukmu']}" for x in xs if "tip_hukmu" in x)),
        }

    sonuc = {"kunye": {"cikti": str(c.dizin), "dsym": str(a.dsym), "bildirim_sha256": _sha(Path(B.__file__).read_bytes()),
                       "dokum_sha256": _sha((c.statik / "ghidra_data.json").read_bytes()),
                       "dwarf_degisken": len(gercek)},
             "birim_x_ad": say(satirlar), "ad": say(list(ad_hukmu.values())),
             "satirlar": satirlar}
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: sonuc[k] for k in ("birim_x_ad", "ad")}, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# V5 — K2 denetimi (GK-E2 Ölçüm 2'nin 200 çifti)
# ---------------------------------------------------------------------------
def _k2():
    return _betik("k2_aday_olc")


def _olc2_ciftleri(yol: Path) -> list[dict]:
    return _json(yol)["kayitlar"]


def _onsozler_k1_kipi(K2, etiket: str, dokum: dict | None) -> tuple[dict, object]:
    """GK-E2'nin aday önsözünü üreten evren (``onsoz_olc.evren_yukle``: GK-0 kipinin tip kümesi,
    tablo yok) + isteğe bağlı veri dökümü; birimler GK-E2'nin kökünden."""
    ON = _betik("onsoz_olc")
    dizin = K2.S8 / K2.S8_YOLLARI[etiket]
    c = Cikti(dizin)
    isl, sem = c.dokumler()
    ev = B.evren_kur(c.birimler, isl, sem, ON.onsoz_kipi_tipleri(), veri_dokumu=dokum)
    return c.birimler, ev


def komut_k2_derle(a: argparse.Namespace) -> int:
    K2 = _k2()
    CK = _betik("cift_kumesi")
    ON = _betik("onsoz_olc")
    kok = Path(a.kok).resolve()
    (kok / "tmp").mkdir(parents=True, exist_ok=True)
    ciftler = _olc2_ciftleri(Path(a.olc2))
    etiketler = sorted({x["cikti"] for x in ciftler})
    t0 = time.time()
    kayitlar = []
    for e in etiketler:
        bugun = Cikti(S8_BUGUN / K2.S8_YOLLARI[e])
        dokum = bugun.veri_dokumu()
        birimler, ev0 = _onsozler_k1_kipi(K2, e, None)
        _, ev4 = _onsozler_k1_kipi(K2, e, dokum)
        a_kok = K2.A_KUMESI / e.replace("/", "__")
        macho = e.startswith("mac/")
        proje = K2.S8 / K2.S8_YOLLARI[e] / "out" / "src"
        for dosya in sorted({x["dosya"] for x in ciftler if x["cikti"] == e}):
            ad = K2.birim_adi(dosya)
            eski_yol = a_kok / "onsoz" / f"{ad}.h"
            eski = eski_yol.read_text(encoding="utf-8") if eski_yol.is_file() else None
            o0 = B.birim_onsozu(birimler[dosya], ev0)
            o4 = B.birim_onsozu(birimler[dosya], ev4)
            kayit = {"cikti": e, "dosya": dosya, "birim": ad, "onsoz_yeniden_uretim_esit": eski == o0.metin,
                     "degisti": o4.metin != o0.metin,
                     "veri": [(v.ad, v.bicim, v.kaynak, v.kural) for v in o4.veri_bicimleri]}
            if kayit["degisti"]:
                onsoz = kok / "onsoz" / e.replace("/", "__") / f"{ad}.h"
                onsoz.parent.mkdir(parents=True, exist_ok=True)
                onsoz.write_text(o4.metin, encoding="utf-8")
                hedef = kok / e.replace("/", "__") / "obj" / f"{ad}.o"
                ek = ["--target=" + ("arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"),
                      *([] if macho else K2.K1.ELF_EK_BAYRAKLARI), *K2.K2_PROFILI[1:], *K2.kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
                      f"-I{proje / 'include'}", f"-D{ON.D.TYPES_H_KORUMASI}",
                      "-include", str(a_kok / "gk0_onsoz.h"), "-include", str(onsoz), DIL_BAYRAGI]
                tamam, hata, sure = CK.derle(kok, proje, CK.CLANG, K2.K2_PROFILI[0], [], dosya, hedef, tuple(ek))
                kayit.update({"derlendi": tamam, "hata": hata, "sure_sn": round(sure, 2), "nesne": str(hedef)})
            kayitlar.append(kayit)
    ozet = {"birim": len(kayitlar), "degisen": sum(k["degisti"] for k in kayitlar),
            "derlenen": sum(1 for k in kayitlar if k.get("derlendi")),
            "derlenmeyen": sum(1 for k in kayitlar if k["degisti"] and not k.get("derlendi")),
            "onsoz_yeniden_uretim_esit": sum(k["onsoz_yeniden_uretim_esit"] for k in kayitlar),
            "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(),
            "bildirim_sha256": _sha(Path(B.__file__).read_bytes()), "kayitlar": kayitlar}
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: ozet[k] for k in ("birim", "degisen", "derlenen", "derlenmeyen", "onsoz_yeniden_uretim_esit", "sure_sn")})
    return 0


def komut_k2_olc(a: argparse.Namespace) -> int:
    """Önsözü değişen birimlerin çiftleri: önce (GK-E2 nesnesi) ve sonra (bu dalın nesnesi), aynı motor."""
    K2 = _k2()
    O = K2.O
    derleme = _json(Path(a.derleme))
    birim = {(k["cikti"], k["dosya"]): k for k in derleme["kayitlar"]}
    ciftler = [x for x in _olc2_ciftleri(Path(a.olc2)) if birim.get((x["cikti"], x["dosya"]), {}).get("degisti")]
    if a.yalniz:
        ciftler = [x for x in ciftler if x["islev"] in a.yalniz]
    t0, yuk0 = time.time(), os.getloadavg()
    ciktilar = {e: K2.Cikti(e) for e in sorted({x["cikti"] for x in ciftler})}
    oyk = O.Oykunucu()
    nesneler: dict[str, object] = {}

    def nesne(yol: Path):
        if str(yol) not in nesneler:
            nesneler[str(yol)] = K2.kk.Nesne.oku(yol) if yol.is_file() else None
        return nesneler[str(yol)]

    kayitlar = []
    for x in ciftler:
        c = ciktilar[x["cikti"]]
        k = {"islev": x["islev"], "adres": x["adres"], "boyut": x["boyut"], "dosya": x["dosya"]}
        satir = {"cikti": x["cikti"], "dosya": x["dosya"], "islev": x["islev"], "gke2_hukum": x["hukum"]}
        for taraf, yol in (("once", K2.ADAY_KOKU / x["cikti"].replace("/", "__") / "obj" / f"{K2.birim_adi(x['dosya'])}.o"),
                           ("sonra", Path(birim[(x["cikti"], x["dosya"])].get("nesne", "/yok")))):
            n = nesne(yol)
            if n is None:
                h = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok (derlenmedi)")
            else:
                h, _ = O.urun_cifti(oyk, n, c.onek + k["islev"], c.goruntu, c.ad_adresi, c.onek,
                                    int(k["adres"], 16), k["boyut"])
            d = h.sozluk()
            satir[taraf] = {"hukum": d["hukum"], "neden": d["neden"][:120], "kanal": d.get("kanal"),
                            "girdi": d.get("girdi"), "ayrinti": str(d.get("ayrinti"))[:200]}
        satir["degisti"] = satir["once"]["hukum"] != satir["sonra"]["hukum"]
        kayitlar.append(satir)
        print(f"{x['cikti']} {x['islev']} {satir['once']['hukum']} → {satir['sonra']['hukum']}", flush=True)
    ozet = {
        "cift": len(kayitlar),
        "once": dict(collections.Counter(k["once"]["hukum"] for k in kayitlar)),
        "sonra": dict(collections.Counter(k["sonra"]["hukum"] for k in kayitlar)),
        "gke2_kaydi": dict(collections.Counter(k["gke2_hukum"] for k in kayitlar)),
        "once_gke2_ile_ayni": sum(1 for k in kayitlar if k["once"]["hukum"] == k["gke2_hukum"]),
        "hukmu_degisen": [k for k in kayitlar if k["degisti"]],
        "yeni_fark_var": [k for k in kayitlar if k["sonra"]["hukum"] == O.FARK_VAR and k["once"]["hukum"] != O.FARK_VAR],
        "sure_sn": round(time.time() - t0, 1), "yuk_bas": yuk0, "yuk_son": os.getloadavg(),
        "kayitlar": kayitlar,
    }
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: ozet[k] for k in ("cift", "once", "sonra", "once_gke2_ile_ayni")},
          "değişen:", len(ozet["hukmu_degisen"]), "yeni fark_var:", len(ozet["yeni_fark_var"]))
    return 2 if ozet["yeni_fark_var"] else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    e = alt.add_parser("esitlik")
    e.add_argument("--taban-bildirim", required=True, help="taban commit'in bildirim.py'si (git show ile çıkarılmış)")
    e.add_argument("--s8", default=str(S8_BUGUN))
    e.add_argument("--cikti", required=True)
    d = alt.add_parser("dogruluk")
    d.add_argument("--cikti-dizini", required=True, help="ürün çıktısı kökü (out/ ve ws/ içeren)")
    d.add_argument("--dsym", required=True)
    d.add_argument("--cikti", required=True)
    k = alt.add_parser("k2_derle")
    k.add_argument("--olc2", required=True, help="GK-E2 Ölçüm 2 sonucu (olc2_100.json)")
    k.add_argument("--kok", required=True, help="derleme kökü (yazma yalnız burada)")
    k.add_argument("--cikti", required=True)
    o = alt.add_parser("k2_olc")
    o.add_argument("--olc2", required=True)
    o.add_argument("--derleme", required=True, help="k2_derle çıktısı")
    o.add_argument("--yalniz", action="append", help="yalnız bu işlev (küçük sınama)")
    o.add_argument("--cikti", required=True)
    a = ap.parse_args(argv)
    return {"esitlik": komut_esitlik, "dogruluk": komut_dogruluk, "k2_derle": komut_k2_derle,
            "k2_olc": komut_k2_olc}[a.komut](a)


if __name__ == "__main__":
    raise SystemExit(main())
