#!/usr/bin/env python3
"""GK-AS0: argüman sayısı tutarlılığı yoklaması — iki geçişli decompile (T / İ1 / İ2).

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/GKAS0.md``; ilerleme
``docs/arge/2026-11-19_mythos/gerikurma/GK-AS0.md``. Ürün koduna dokunmaz.

Ghidra tarafı ``imza_isle_ghidra.py``'dedir (kuyruktan koşulur, ham JSON yazar). Bu betik
yalnız ham JSON'ları, ürünün S8 taban çıktısını ve clang tanılarını okur:

* ``taban``: T kolunun (geçiş 1) her işlev gövdesi, S8 tabanının ham decompile dökümüyle
  (``static/ghidra_output/decompiled/*.c``; başlık ve çözümleme dökümü atılarak) aynı mı.
  Eşit değilse çıkış kodu 1 (yoklamanın tabanı ürünle aynı değil).
* ``olc``: her kol için aynı ölçüm zinciri. Yöntem (üç kolda AYNI):
  ham decompile gövdeleri işlev başına bir dosya (yalnız thunk ve dış olmayan, gövdesi
  olan işlevler; dosya adı adres), birim önsözü GK-C'nin ``bildirim.py``'siyle
  (``onsoz_olc.py`` ``bildirimli`` kolu, aynen içe aktarılır: GK-0 önsöz kipi
  ``-D_TYPES_H_ -include gk0_onsoz.h`` + birim başına ``-include <önsöz>.h``), Ghidra
  işlev listesi o kolun veritabanından (``_extract_functions``), simge tablosu S8
  tabanının ``symbols.json``'u (aynı ikili). Her dosya ``derlenebilirlik.dosyayi_olc``
  ile (``clang -fsyntax-only``).
* ``islev``: kollar arası işlev düzeyi farklar (parametre sayısı, dönüş tipi, gövde,
  tanımlayıcı kümesi).
* ``dogruluk``: kendi derlediğimiz tree (simgesiz kopya Ghidra'da; gerçek parametre
  sayısı simgeli kopyanın DWARF'ından; eşleme adresle).
* ``tablo``: sonuç tablosu (MD + JSON).

Hiçbir şey çalıştırılmaz: yalnız ``/usr/bin/clang -fsyntax-only`` ve
``/usr/bin/dwarfdump`` / ``/usr/bin/otool`` (okuma).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

_ONSOZ_YOLU = DEPO / "scripts" / "arge" / "gerikurma" / "onsoz_olc.py"
_spec = importlib.util.spec_from_file_location("gkas0_onsoz_olc", _ONSOZ_YOLU)
O = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(O)
D = O.D  # derlenebilirlik.py (aynı modül nesnesi)

KOK = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS0"
S8 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "ANA" / "s8_taban_534e252b"
GKAS0_CIKTILARI = {  # etiket -> (S8 alt dizini, ham dizin adı)
    "debian/cat": ("debian/coreutils/cat", "cat"),
    "debian/tree": ("debian/tree/tree", "tree"),
}
GKAS0_KOLLARI = ("T", "I1", "I2")
ARG_SAYISI = ("too few arguments", "too many arguments")
INT_CONV = "-Wint-conversion"


def _json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1), encoding="utf-8")


def _statik(s8_alt: str) -> Path:
    s = sorted((S8 / s8_alt).glob("ws/workspaces/*/*/static"))
    if len(s) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {s8_alt} ({len(s)})")
    return s[0]


def kol_verisi(ham_dizin: Path, kol: str) -> tuple[dict, dict]:
    """(geçiş kaydı adres -> kayıt, işlev listesi) — kolun decompile'ı ve veritabanı imzaları."""
    if kol == "T":
        h = _json(ham_dizin / "T_I1.json")
        return h["gecis_1"], h["islevler_1"]
    if kol == "I1":
        h = _json(ham_dizin / "T_I1.json")
        return h["gecis_2"], h["islevler_2"]
    h = _json(ham_dizin / "I2.json")
    return h["gecis_1"], h["islevler_1"]


def birim_mi(k: dict) -> bool:
    return (not k.get("thunk")) and (not k.get("dis")) and bool(k.get("c"))


# ---------------------------------------------------------------------------
# taban
# ---------------------------------------------------------------------------
def taban_govdeleri(decompiled: Path) -> dict[str, str]:
    """Ürünün dosyası = başlık + "\\n\\n" + C + ["\\n\\n// --- DISASSEMBLY (…"]; C'yi ayır."""
    out: dict[str, str] = {}
    for p in sorted(decompiled.glob("*.c")):
        t = p.read_text(encoding="utf-8")
        m = re.search(r"^// Address:  (\S+)$", t, re.M)
        if not m:
            raise SystemExit(f"adres satırı yok: {p}")
        govde = t[t.index("\n\n") + 2:]
        j = govde.rfind("\n\n// --- DISASSEMBLY (")
        if j >= 0:
            govde = govde[:j]
        if m.group(1) in out:
            raise SystemExit(f"aynı adres iki dosyada: {m.group(1)}")
        out[m.group(1)] = govde
    return out


def komut_taban(args) -> int:
    rc = 0
    sonuc = {}
    for etiket in args.etiket:
        s8_alt, ad = GKAS0_CIKTILARI[etiket]
        g1, _ = kol_verisi(KOK / "ham" / ad, "T")
        taban = taban_govdeleri(_statik(s8_alt) / "ghidra_output" / "decompiled")
        ortak = sorted(set(g1) & set(taban))
        esit = [a for a in ortak if g1[a].get("c") == taban[a]]
        farkli = [a for a in ortak if g1[a].get("c") != taban[a]]
        r = {"taban_islev": len(taban), "t_islev": len(g1),
             "yalniz_tabanda": sorted(set(taban) - set(g1)), "yalniz_t": sorted(set(g1) - set(taban)),
             "esit": len(esit), "farkli": farkli,
             "t_decompile_hatasi": sorted(a for a, k in g1.items() if "c" not in k)}
        r["tamam"] = (not farkli and not r["yalniz_tabanda"] and not r["yalniz_t"]
                      and not r["t_decompile_hatasi"])
        rc |= 0 if r["tamam"] else 1
        sonuc[etiket] = r
        print(f"{etiket}: taban {len(taban)}, T {len(g1)}, eşit {len(esit)}, farklı {len(farkli)}, "
              f"yalnız tabanda {len(r['yalniz_tabanda'])}, yalnız T {len(r['yalniz_t'])}", flush=True)
    _yaz(KOK / "ozet" / f"taban_esitlik_{args.ad}.json", sonuc)
    return rc


# ---------------------------------------------------------------------------
# olc
# ---------------------------------------------------------------------------
def proje_kur(etiket: str, kol: str) -> Path:
    s8_alt, ad = GKAS0_CIKTILARI[etiket]
    gecis, islevler = kol_verisi(KOK / "ham" / ad, kol)
    dizin = KOK / "proje" / kol / ad
    if dizin.exists():
        shutil.rmtree(dizin)
    src = dizin / "out" / "src" / "src"
    src.mkdir(parents=True)
    (dizin / "out" / "src" / "include").mkdir()
    for adres, k in sorted(gecis.items()):
        if birim_mi(k):
            (src / f"f_{adres}.c").write_text(k["c"], encoding="utf-8")
    statik = dizin / "ws" / "workspaces" / ad / kol / "static"
    statik.mkdir(parents=True)
    _yaz(statik / "ghidra_functions.json", islevler)
    shutil.copyfile(_statik(s8_alt) / "symbols.json", statik / "symbols.json")
    return dizin


def dosya_sayimi(dosyalar: Path) -> dict:
    n = gecen = arg_dosya = arg_hata = conv_dosya = kesik = 0
    arg_yalniz = 0
    for s in dosyalar.read_text(encoding="utf-8").splitlines():
        k = json.loads(s)
        n += 1
        if k.get("durum") != "tamam":
            continue
        if k["hata_K"] == 0:
            gecen += 1
            continue
        hs = k.get("hatalar", [])
        if len(hs) < k["hata_K"]:
            kesik += 1
        a = [h for h in hs if h["kalip"].startswith(ARG_SAYISI)]
        if a:
            arg_dosya += 1
            arg_hata += len(a)
            if len(a) == len(hs) == k["hata_K"]:
                arg_yalniz += 1
        if any(h.get("secenek") == INT_CONV for h in hs):
            conv_dosya += 1
    return {"dosya": n, "gecen_K": gecen, "arg_sayisi_dosya": arg_dosya,
            "arg_sayisi_hata": arg_hata, "yalniz_arg_sayisi_dosya": arg_yalniz,
            "int_conversion_dosya": conv_dosya, "hata_listesi_kesik_dosya": kesik}


def komut_olc(args) -> int:
    cikti = KOK / "olcum"
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / "gk0_onsoz.h").write_text(D.ONSOZ_METNI, encoding="utf-8")
    ns = SimpleNamespace(is_sayisi=args.is_sayisi, dosya_zaman_asimi=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    sonuc = {}
    for etiket in args.etiket:
        for kol in args.kol:
            dizin = proje_kur(etiket, kol)
            t0 = time.monotonic()
            o = O.koku_olc(etiket, dizin, "bildirimli", cikti / kol, ns)
            say = dosya_sayimi(cikti / kol / "bildirimli" / etiket.replace("/", "__") / "dosyalar.jsonl")
            say.update({"hata_toplam_K": o["hata_toplam_K"], "dosya_gecen_G": o["dosya_gecen_G"],
                        "onsoz_kume_sha256": o.get("onsoz_kume_sha256"),
                        "sure_sn": round(time.monotonic() - t0, 1)})
            if say["gecen_K"] != o["dosya_gecen_K"]:
                raise SystemExit(f"geçen sayısı tutmuyor: {say['gecen_K']} != {o['dosya_gecen_K']}")
            sonuc.setdefault(etiket, {})[kol] = say
            print(f"{etiket} {kol}: {say}", flush=True)
    kunye = O._kunye(SimpleNamespace(is_sayisi=args.is_sayisi), [])
    kunye["betik_gkas0"] = str(Path(__file__).resolve())
    kunye["betik_gkas0_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    _yaz(KOK / "ozet" / f"olcum_{args.ad}.json", {"kunye": kunye, "sonuc": sonuc})
    return 0


# ---------------------------------------------------------------------------
# islev
# ---------------------------------------------------------------------------
_TANIMLAYICI = re.compile(r"[A-Za-z_]\w*")


def islev_farki(a: dict, b: dict) -> dict:
    """a, b: adres -> geçiş kaydı. Ortak birimler üstünde sayım."""
    ortak = sorted(x for x in set(a) & set(b) if birim_mi(a[x]) and birim_mi(b[x]))
    p = r = g = t = 0
    p_artan = p_azalan = 0
    for x in ortak:
        ha, hb = a[x].get("hf") or {}, b[x].get("hf") or {}
        if ha.get("param_n") != hb.get("param_n"):
            p += 1
            if (hb.get("param_n") or 0) > (ha.get("param_n") or 0):
                p_artan += 1
            else:
                p_azalan += 1
        if ha.get("ret") != hb.get("ret"):
            r += 1
        if a[x]["c"] != b[x]["c"]:
            g += 1
        if set(_TANIMLAYICI.findall(a[x]["c"])) != set(_TANIMLAYICI.findall(b[x]["c"])):
            t += 1
    return {"ortak_islev": len(ortak), "param_sayisi_degisen": p, "param_artan": p_artan,
            "param_azalan": p_azalan, "donus_tipi_degisen": r, "govdesi_degisen": g,
            "tanimlayici_kumesi_degisen": t}


def komut_islev(args) -> int:
    sonuc = {}
    for etiket in args.etiket:
        _, ad = GKAS0_CIKTILARI[etiket]
        kol = {k: kol_verisi(KOK / "ham" / ad, k)[0] for k in GKAS0_KOLLARI
               if (KOK / "ham" / ad / ("I2.json" if k == "I2" else "T_I1.json")).exists()}
        r = {}
        for b in ("I1", "I2"):
            if b in kol:
                r[f"T_{b}"] = islev_farki(kol["T"], kol[b])
        h = _json(KOK / "ham" / ad / "T_I1.json")
        r["isle"] = {"sayim": h["isle"]["sayim"], "hata": len(h["isle"]["hatalar"])}
        r["sureler"] = {"T_I1": h["sureler"], "T_I1_uptime": [h["uptime_basta"], h["uptime_sonda"]]}
        if "I2" in kol:
            h2 = _json(KOK / "ham" / ad / "I2.json")
            r["sureler"]["I2"] = h2["sureler"]
            r["sureler"]["I2_uptime"] = [h2["uptime_basta"], h2["uptime_sonda"]]
            r["param_id"] = h2.get("param_id")
            r["I2_analiz_param_id_sn"] = (h2["analiz"].get("analyzer_times") or {}).get(
                "Decompiler Parameter ID")
        sonuc[etiket] = r
        print(etiket, json.dumps(r, ensure_ascii=False), flush=True)
    _yaz(KOK / "ozet" / f"islev_{args.ad}.json", sonuc)
    return 0


# ---------------------------------------------------------------------------
# dogruluk (kendi derlediğimiz tree)
# ---------------------------------------------------------------------------
_DIE = re.compile(r"^(0x[0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)")
_ATTR = re.compile(r"^\s+(DW_AT_\w+)\s+\((.*)\)\s*$")


def dwarf_islevleri(dsym: Path) -> dict[int, dict]:
    """DWARF'tan kod üreten (low_pc'li) işlevler: adres -> {ad, param_n, varargs, dis}."""
    metin = subprocess.run(["/usr/bin/dwarfdump", "--debug-info", str(dsym)], capture_output=True,
                           text=True, check=True).stdout
    dieler: dict[str, dict] = {}
    yigin: list[tuple[int, str]] = []
    son = None
    for satir in metin.splitlines():
        m = _DIE.match(satir)
        if m:
            off, girinti, tag = m.group(1), len(m.group(2)), m.group(3)
            while yigin and yigin[-1][0] >= girinti:
                yigin.pop()
            if tag == "NULL":
                son = None
                continue
            ust = yigin[-1][1] if yigin else None
            dieler[off] = {"tag": tag, "attr": {}, "cocuk": [], "ust": ust}
            if ust:
                dieler[ust]["cocuk"].append(off)
            yigin.append((girinti, off))
            son = off
            continue
        a = _ATTR.match(satir)
        if a and son is not None:
            dieler[son]["attr"].setdefault(a.group(1), a.group(2))

    def param(off: str) -> tuple[int, bool]:
        d = dieler[off]
        n = sum(1 for c in d["cocuk"] if dieler[c]["tag"] == "DW_TAG_formal_parameter")
        va = any(dieler[c]["tag"] == "DW_TAG_unspecified_parameters" for c in d["cocuk"])
        return n, va

    sonuc: dict[int, dict] = {}
    for off, d in dieler.items():
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attr"]:
            continue
        kaynak = off
        for anahtar in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if anahtar in d["attr"]:
                kaynak = "0x%08x" % int(d["attr"][anahtar].split()[0], 16)
        k = dieler[kaynak]
        ad = (k["attr"].get("DW_AT_name") or d["attr"].get("DW_AT_name") or "?").strip('"')
        n, va = param(kaynak)
        dis = "DW_AT_external" in k["attr"] or "DW_AT_external" in d["attr"]
        sonuc[int(d["attr"]["DW_AT_low_pc"], 16)] = {"ad": ad, "param_n": n, "varargs": va, "dis": dis,
                                                      "kaynak_die": kaynak}
    return sonuc


def _text_ozeti(ikili: Path) -> tuple[str, int, int]:
    """__TEXT,__text bölümünün (adres, boyut, sha256)."""
    out = subprocess.run(["/usr/bin/otool", "-l", str(ikili)], capture_output=True, text=True,
                         check=True).stdout
    m = re.search(r"sectname __text\n\s+segname __TEXT\n\s+addr (0x[0-9a-f]+)\n\s+size (0x[0-9a-f]+)\n"
                  r"\s+offset (\d+)", out)
    if not m:
        raise SystemExit(f"__text bulunamadı: {ikili}")
    adres, boyut, ofset = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3))
    veri = ikili.read_bytes()[ofset:ofset + boyut]
    return hashlib.sha256(veri).hexdigest(), adres, boyut


def _sinif(bulunan: int, gercek: int) -> str:
    return "dogru" if bulunan == gercek else ("fazla" if bulunan > gercek else "eksik")


def komut_dogruluk(args) -> int:
    b = KOK / "tree_derleme"
    simgeli, simgesiz = b / "tree_simgeli", b / "tree_simgesiz"
    t1, t2 = _text_ozeti(simgeli), _text_ozeti(simgesiz)
    if t1 != t2:
        raise SystemExit(f"__text farklı: {t1} != {t2} (adres eşlemesi geçersiz)")
    gercek = dwarf_islevleri(b / "tree_simgeli.dSYM")
    h = _json(KOK / "ham" / "tree_kendi" / "T_I1.json")
    h2p = KOK / "ham" / "tree_kendi" / "I2.json"
    h2 = _json(h2p) if h2p.exists() else None
    isl2 = {f["address"]: f for f in h["islevler_2"]["functions"]}
    islenen = set(h["isle"]["islenen"])
    i2db = {f["address"]: f for f in h2["islevler_1"]["functions"]} if h2 else {}
    satirlar = []
    eslesmeyen_ghidra = 0
    for adres, k in sorted(h["gecis_1"].items()):
        if not birim_mi(k):
            continue
        a = int(adres, 16)
        g = gercek.get(a)
        if g is None:
            eslesmeyen_ghidra += 1
            continue
        s = {"adres": adres, "gercek": g["param_n"], "varargs": g["varargs"], "dis": g["dis"],
             "T": (k.get("hf") or {}).get("param_n"),
             "islendi": adres in islenen,
             "I1_db": isl2[adres]["param_count"] if adres in isl2 else None,
             "I1_hf": ((h["gecis_2"].get(adres) or {}).get("hf") or {}).get("param_n")}
        if h2:
            s["I2_db"] = i2db[adres]["param_count"] if adres in i2db else None
            s["I2_hf"] = ((h2["gecis_1"].get(adres) or {}).get("hf") or {}).get("param_n")
        satirlar.append(s)

    def tablo(alt: list[dict], alan: str) -> dict:
        c = collections.Counter(_sinif(s[alan], s["gercek"]) for s in alt if s.get(alan) is not None)
        return {"dogru": c["dogru"], "fazla": c["fazla"], "eksik": c["eksik"],
                "olculen": sum(c.values())}

    kume = {"hepsi": satirlar, "dis_baglantili": [s for s in satirlar if s["dis"]],
            "ic_baglantili_static": [s for s in satirlar if not s["dis"]],
            "islenen": [s for s in satirlar if s["islendi"]]}
    alanlar = ["T", "I1_db", "I1_hf"] + (["I2_db", "I2_hf"] if h2 else [])
    sonuc = {
        "text_ozeti": {"sha256": t1[0], "adres": hex(t1[1]), "boyut": t1[2]},
        "dwarf_kodlu_islev": len(gercek),
        "ghidra_birim": sum(1 for k in h["gecis_1"].values() if birim_mi(k)),
        "eslesen": len(satirlar), "dwarf_eslesmeyen_ghidra_birimi": eslesmeyen_ghidra,
        "dwarf_olup_ghidra_birimi_olmayan": len(set(gercek) - {int(s["adres"], 16) for s in satirlar}),
        "tablolar": {kn: {a: tablo(v, a) for a in alanlar} for kn, v in kume.items()},
        "isle_sayim": h["isle"]["sayim"],
        "T_I1_degisim": {
            "dogru_to_yanlis": sum(1 for s in satirlar if s["T"] == s["gercek"] and s["I1_hf"] != s["gercek"]),
            "yanlis_to_dogru": sum(1 for s in satirlar if s["T"] != s["gercek"] and s["I1_hf"] == s["gercek"]),
        },
        "satirlar": satirlar,
    }
    _yaz(KOK / "ozet" / "dogruluk_tree_kendi.json", sonuc)
    print(json.dumps({k: v for k, v in sonuc.items() if k != "satirlar"}, ensure_ascii=False, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("taban", "olc", "islev"):
        p = alt.add_parser(ad)
        p.add_argument("--etiket", nargs="+", default=list(GKAS0_CIKTILARI), choices=list(GKAS0_CIKTILARI))
        p.add_argument("--ad", default="tum")
        if ad == "olc":
            p.add_argument("--kol", nargs="+", default=list(GKAS0_KOLLARI), choices=GKAS0_KOLLARI)
            p.add_argument("--is", dest="is_sayisi", type=int, default=4)
    alt.add_parser("dogruluk")
    args = ap.parse_args()
    if args.komut == "olc" and not 1 <= args.is_sayisi <= 4:
        raise SystemExit("eşzamanlı clang işi 1–4")
    return {"taban": komut_taban, "olc": komut_olc, "islev": komut_islev,
            "dogruluk": komut_dogruluk}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
