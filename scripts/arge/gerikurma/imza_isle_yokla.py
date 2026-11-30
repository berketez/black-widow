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
EK_KOLLAR = ("I1b",)  # ön kayıtta yok: ikinci işleme + geçiş 3
HAM_DOSYASI = {"T": "T_I1.json", "I1": "T_I1.json", "I2": "I2.json", "I1b": "I1b.json"}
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
    if kol == "I1b":  # ek kol (ön kayıtta yok): ikinci işleme + geçiş 3
        h = _json(ham_dizin / "I1b.json")
        return h["gecis_3"], h["islevler_3"]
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
#: Ek ölçümde (ön kayıtta YOK) bütün thunk gövdeleri tek birimde (ürünün `import_thunks`
#: dosyalarına benzer): içe aktarılan işlevlerin bildirimi `tanimdan` gelir.
THUNK_BIRIMI = "src/thunks.c"


def _koku(ek: bool, ad: str) -> Path:
    return KOK / (ad + "_ek" if ek else ad)


def proje_kur(etiket: str, kol: str, thunk_birimi: bool = False) -> Path:
    s8_alt, ad = GKAS0_CIKTILARI[etiket]
    gecis, islevler = kol_verisi(KOK / "ham" / ad, kol)
    dizin = _koku(thunk_birimi, "proje") / kol / ad
    if dizin.exists():
        shutil.rmtree(dizin)
    src = dizin / "out" / "src" / "src"
    src.mkdir(parents=True)
    (dizin / "out" / "src" / "include").mkdir()
    thunklar = []
    for adres, k in sorted(gecis.items()):
        if birim_mi(k):
            (src / f"f_{adres}.c").write_text(k["c"], encoding="utf-8")
        elif thunk_birimi and k.get("thunk") and not k.get("dis") and k.get("c"):
            thunklar.append(k["c"])
    if thunk_birimi:
        (dizin / "out" / "src" / THUNK_BIRIMI).write_text("\n".join(thunklar), encoding="utf-8")
    statik = dizin / "ws" / "workspaces" / ad / kol / "static"
    statik.mkdir(parents=True)
    _yaz(statik / "ghidra_functions.json", islevler)
    shutil.copyfile(_statik(s8_alt) / "symbols.json", statik / "symbols.json")
    return dizin


def dosya_sayimi(dosyalar: Path) -> dict:
    n = gecen = arg_dosya = arg_hata = conv_dosya = kesik = 0
    arg_yalniz = 0
    yazilmayan_cagri: collections.Counter = collections.Counter()
    eksik_bildirim_dosya = 0
    thunk_birimi = None
    for s in dosyalar.read_text(encoding="utf-8").splitlines():
        k = json.loads(s)
        if k["dosya"] == THUNK_BIRIMI:  # ek ölçüm: thunk birimi sayılmaz, durumu ayrı yazılır
            thunk_birimi = {"durum": k.get("durum"), "hata_K": k.get("hata_K")}
            continue
        n += 1
        yazilmayan_cagri.update((k.get("onsoz") or {}).get("yazilmayan_cagrilan") or {})
        if k.get("durum") != "tamam":
            continue
        if any(h["sinif"] == "eksik_bildirim_islev" for h in k.get("hatalar", [])):
            eksik_bildirim_dosya += 1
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
            "int_conversion_dosya": conv_dosya, "hata_listesi_kesik_dosya": kesik,
            "eksik_bildirim_islev_dosya": eksik_bildirim_dosya,
            "onsoz_yazilmayan_cagri_cifti": dict(sorted(yazilmayan_cagri.items())),
            **({"thunk_birimi": thunk_birimi} if thunk_birimi is not None else {})}


def komut_olc(args) -> int:
    cikti = _koku(args.thunk_birimi, "olcum")
    for kol in args.kol:  # koku_olc önsözü <cikti>/<kol>/gk0_onsoz.h'de arar
        (cikti / kol).mkdir(parents=True, exist_ok=True)
        (cikti / kol / "gk0_onsoz.h").write_text(D.ONSOZ_METNI, encoding="utf-8")
    ns = SimpleNamespace(is_sayisi=args.is_sayisi, dosya_zaman_asimi=D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN)
    sonuc = {}
    for etiket in args.etiket:
        for kol in args.kol:
            dizin = proje_kur(etiket, kol, args.thunk_birimi)
            t0 = time.monotonic()
            o = O.koku_olc(etiket, dizin, "bildirimli", cikti / kol, ns)
            say = dosya_sayimi(cikti / kol / "bildirimli" / etiket.replace("/", "__") / "dosyalar.jsonl")
            say.update({"hata_toplam_K": o["hata_toplam_K"], "dosya_gecen_G": o["dosya_gecen_G"],
                        "onsoz_kume_sha256": o.get("onsoz_kume_sha256"),
                        "sure_sn": round(time.monotonic() - t0, 1)})
            yok = o.get("sinif_tam", {})
            if any("onislemci_dosya_yok" in s for s in yok):
                raise SystemExit(f"önişlemci 'dosya yok' hatası: ölçüm geçersiz ({etiket} {kol})")
            tb = say.get("thunk_birimi") or {}
            beklenen = o["dosya_gecen_K"] - (1 if tb.get("durum") == "tamam" and tb.get("hata_K") == 0 else 0)
            if say["gecen_K"] != beklenen:
                raise SystemExit(f"geçen sayısı tutmuyor: {say['gecen_K']} != {beklenen}")
            sonuc.setdefault(etiket, {})[kol] = say
            print(f"{etiket} {kol}: {say}", flush=True)
    kunye = O._kunye(SimpleNamespace(is_sayisi=args.is_sayisi), [])
    kunye["betik_gkas0"] = str(Path(__file__).resolve())
    kunye["betik_gkas0_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    kunye["thunk_birimi_ek_olcum"] = bool(args.thunk_birimi)
    on_ek = "olcum_ek" if args.thunk_birimi else "olcum"
    _yaz(KOK / "ozet" / f"{on_ek}_{args.ad}.json", {"kunye": kunye, "sonuc": sonuc})
    return 0


def _dosyalar(kol: str, etiket: str, ek: bool = False) -> dict[str, dict]:
    yol = _koku(ek, "olcum") / kol / "bildirimli" / etiket.replace("/", "__") / "dosyalar.jsonl"
    return {k["dosya"]: k for k in map(json.loads, yol.read_text(encoding="utf-8").splitlines())}


def komut_dosya_fark(args) -> int:
    """T'ye göre geriye giden / yeni geçen dosyalar, kalan argüman sayısı hataları."""
    sonuc: dict = {}
    for etiket in args.etiket:
        t = _dosyalar("T", etiket, args.thunk_birimi)
        r: dict = {}
        for kol in [k for k in ("I1", "I2", "I1b") if _koku(args.thunk_birimi, "olcum").joinpath(k).is_dir()]:
            x = _dosyalar(kol, etiket, args.thunk_birimi)
            gt = {d for d, k in t.items() if k.get("durum") == "tamam" and k["hata_K"] == 0}
            gx = {d for d, k in x.items() if k.get("durum") == "tamam" and k["hata_K"] == 0}
            r[kol] = {
                "geriye_giden": {d: [(h["sinif"], h["kalip"], h["secenek"], h["yer"], h["baslik"])
                                     for h in x[d]["hatalar"]] for d in sorted(gt - gx)},
                "yeni_gecen": {d: sorted({(h["sinif"], h["kalip"], h["secenek"]) for h in t[d]["hatalar"]})
                               for d in sorted(gx - gt)},
                "kalan_arg_sayisi": [(d, h["kalip"], h["satir"]) for d, k in sorted(x.items())
                                     for h in k.get("hatalar", []) if h["kalip"].startswith(ARG_SAYISI)],
            }
            print(f"{etiket} {kol}: geriye giden {len(r[kol]['geriye_giden'])}, yeni geçen "
                  f"{len(r[kol]['yeni_gecen'])}, kalan arg {len(r[kol]['kalan_arg_sayisi'])}", flush=True)
            for d, hs in r[kol]["geriye_giden"].items():
                print("   GERİ", d, hs[:6], flush=True)
            for satir in r[kol]["kalan_arg_sayisi"]:
                print("   KALAN", satir, flush=True)
        sonuc[etiket] = r
    _yaz(KOK / "ozet" / f"dosya_fark{'_ek' if args.thunk_birimi else ''}_{args.ad}.json", sonuc)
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
        kol = {k: kol_verisi(KOK / "ham" / ad, k)[0] for k in GKAS0_KOLLARI + EK_KOLLAR
               if (KOK / "ham" / ad / HAM_DOSYASI[k]).exists()}
        r = {}
        for b in ("I1", "I2", "I1b"):
            if b in kol:
                r[f"T_{b}"] = islev_farki(kol["T"], kol[b])
        h = _json(KOK / "ham" / ad / "T_I1.json")
        r["isle"] = {"sayim": h["isle"]["sayim"], "hata": len(h["isle"]["hatalar"])}
        # İşlenen imza (veritabanı, işlemeden sonra) ↔ geçiş 2'nin tanımı (decompiler prototipi):
        # önsözdeki "çelişki"nin kaynağı (ölçümden sonra eklendi; ön kayıtta yok).
        db2 = {f["address"]: f for f in h["islevler_2"]["functions"]}
        say = collections.Counter()
        for a in h["isle"]["islenen"]:
            hf = (h["gecis_2"].get(a) or {}).get("hf") or {}
            f = db2.get(a)
            if not hf or f is None:
                say["eksik_kayit"] += 1
                continue
            say["islenen"] += 1
            if hf["param_n"] != f["param_count"]:
                say["sayi_farkli"] += 1
            elif [str(p["type"]) for p in f["parameters"]] != hf["params"]:
                say["yalniz_param_tipi_farkli"] += 1
            if hf["ret"] != f["return_type"]:
                say["donus_tipi_farkli"] += 1
            if (hf["param_n"] == f["param_count"]
                    and [str(p["type"]) for p in f["parameters"]] == hf["params"]
                    and hf["ret"] == f["return_type"]):
                say["ayni"] += 1
        r["isle_db_gecis2"] = dict(say)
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
_ATTR = re.compile(r"^\s+(DW_AT_\w+)\s+\((.*?)\)?\s*$")  # çok satırlı değerde ilk satır
#: Kaynakta karşılığı olmayan, derleyicinin ürettiği işlevler (sıcak / soğuk bölme, makine
#: dışlayıcısı): DWARF'taki parametre sayısı (0) kaynak gerçeği değildir.
_DERLEYICI_URETIMI = re.compile(r"\.cold\.\d+$|^OUTLINED_FUNCTION_\d+$")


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
        # Kod üreten örnekte konumu (ya da sabit değeri) olan parametre: gövdede kullanılan.
        konumlu = sum(1 for c in d["cocuk"] if dieler[c]["tag"] == "DW_TAG_formal_parameter"
                      and ("DW_AT_location" in dieler[c]["attr"]
                           or "DW_AT_const_value" in dieler[c]["attr"]))
        uretim = bool(_DERLEYICI_URETIMI.search(ad)) or "DW_AT_artificial" in d["attr"]
        sonuc[int(d["attr"]["DW_AT_low_pc"], 16)] = {"ad": ad, "param_n": n, "varargs": va, "dis": dis,
                                                      "konumlu_param_n": konumlu,
                                                      "derleyici_uretimi": uretim,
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
        s = {"adres": adres, "ad": g["ad"], "uretim": g["derleyici_uretimi"],
             "gercek": g["param_n"], "varargs": g["varargs"], "dis": g["dis"],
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

    # Ana küme: kaynakta karşılığı olan işlevler (derleyici üretimi .cold / OUTLINED hariç).
    kaynakli = [s for s in satirlar if not s["uretim"]]
    kume = {"kaynak_islevleri": kaynakli,
            "dis_baglantili": [s for s in kaynakli if s["dis"]],
            "ic_baglantili_static": [s for s in kaynakli if not s["dis"]],
            "islenen_kaynakli": [s for s in kaynakli if s["islendi"]],
            "derleyici_uretimi": [s for s in satirlar if s["uretim"]],
            "hepsi_uretim_dahil": satirlar}
    alanlar = ["T", "I1_db", "I1_hf"] + (["I2_db", "I2_hf"] if h2 else [])
    # Betik içi denetim (ön kayıt H7): işlenen her işlevde İ1 veritabanı sayısı = T prototipi.
    isle_esit_degil = [s["adres"] for s in satirlar if s["islendi"] and s["I1_db"] != s["T"]]
    isle_esit_degil_tum = [a for a in islenen
                           if (h["gecis_1"][a].get("hf") or {}).get("param_n") != isl2[a]["param_count"]]

    # Çağrı noktası düzeyi (ön kayıt H8): her kolun gövdelerindeki doğrudan çağrılar.
    kollar = {"T": (h["gecis_1"], h["islevler_1"]), "I1": (h["gecis_2"], h["islevler_2"])}
    if h2:
        kollar["I2"] = (h2["gecis_1"], h2["islevler_1"])
    h1b_yol = KOK / "ham" / "tree_kendi" / "I1b.json"
    if h1b_yol.exists():  # ek kol (ön kayıtta yok)
        h1b = _json(h1b_yol)
        kollar["I1b"] = (h1b["gecis_3"], h1b["islevler_3"])
    cagri: dict = {}
    cagri_kayit: dict = {}
    for kol, (gecis, islevler) in kollar.items():
        ad_adres = collections.defaultdict(list)
        for f in islevler["functions"]:
            ad_adres[f["name"]].append(f["address"])
        c_dis = collections.Counter()
        c_hepsi = collections.Counter()
        c_static = collections.Counter()
        c_uretim_dahil = collections.Counter()  # ön kayıttaki tanım (derleyici üretimi dahil)
        atlanan = collections.Counter()
        kayitlar = []
        for adres, k in sorted(gecis.items()):
            if not birim_mi(k):
                continue
            for ad, argc in cagri_noktalari(k["c"]):
                adresler = ad_adres.get(ad)
                if not adresler:
                    atlanan["ad_islev_degil"] += 1
                    continue
                if len(adresler) != 1:
                    atlanan["ad_tekil_degil"] += 1
                    continue
                g = gercek.get(int(adresler[0], 16))
                if g is None:
                    atlanan["cagrilanin_dwarf_kaydi_yok"] += 1
                    continue
                if g["varargs"]:
                    atlanan["cagrilan_varargs"] += 1
                    continue
                c_uretim_dahil[_sinif(argc, g["param_n"])] += 1
                if g["derleyici_uretimi"]:
                    atlanan["cagrilan_derleyici_uretimi"] += 1
                    continue
                sinif = _sinif(argc, g["param_n"])
                c_hepsi[sinif] += 1
                (c_dis if g["dis"] else c_static)[sinif] += 1
                kayitlar.append((adres, adresler[0], argc, g["param_n"]))

        def _t(c):
            return {"dogru": c["dogru"], "fazla": c["fazla"], "eksik": c["eksik"],
                    "olculen": sum(c.values())}
        cagri[kol] = {"hepsi": _t(c_hepsi), "dis_baglantili_cagrilan": _t(c_dis),
                      "ic_baglantili_cagrilan": _t(c_static), "atlanan": dict(atlanan),
                      "uretim_dahil": _t(c_uretim_dahil)}
        cagri_kayit[kol] = kayitlar

    # Hizalı çağrı noktası karşılaştırması: (çağıran, çağrılan, sıra) anahtarı T ↔ kol.
    def _hizala(kayitlar):
        sira = collections.Counter()
        out = {}
        for cagiran, cagrilan, argc, gercek_n in kayitlar:
            anahtar = (cagiran, cagrilan, sira[(cagiran, cagrilan)])
            sira[(cagiran, cagrilan)] += 1
            out[anahtar] = (argc, gercek_n)
        return out

    hiza = {}
    t_h = _hizala(cagri_kayit["T"])
    for kol in [k for k in cagri_kayit if k != "T"]:
        x_h = _hizala(cagri_kayit[kol])
        ortak = set(t_h) & set(x_h)
        hiza[kol] = {
            "ortak_cagri": len(ortak), "yalniz_T": len(set(t_h) - set(x_h)),
            "yalniz_kol": len(set(x_h) - set(t_h)),
            "dogru_to_yanlis": sum(1 for a in ortak if t_h[a][0] == t_h[a][1] and x_h[a][0] != x_h[a][1]),
            "yanlis_to_dogru": sum(1 for a in ortak if t_h[a][0] != t_h[a][1] and x_h[a][0] == x_h[a][1]),
            "yanlis_to_baska_yanlis": sum(1 for a in ortak if t_h[a][0] != t_h[a][1]
                                          and x_h[a][0] != x_h[a][1] and x_h[a][0] != t_h[a][0]),
        }
    cagri["hizali_T_karsi"] = hiza

    sonuc = {
        "text_ozeti": {"sha256": t1[0], "adres": hex(t1[1]), "boyut": t1[2]},
        "dwarf_kodlu_islev": len(gercek),
        "ghidra_birim": sum(1 for k in h["gecis_1"].values() if birim_mi(k)),
        "eslesen": len(satirlar), "dwarf_eslesmeyen_ghidra_birimi": eslesmeyen_ghidra,
        "dwarf_olup_ghidra_birimi_olmayan": len(set(gercek) - {int(s["adres"], 16) for s in satirlar}),
        "tablolar": {kn: {a: tablo(v, a) for a in alanlar} for kn, v in kume.items()},
        "isle_sayim": h["isle"]["sayim"],
        "isle_T_esit_degil_eslesen": isle_esit_degil,
        "isle_T_esit_degil_tum": sorted(isle_esit_degil_tum),
        "T_I1_degisim": {
            "dogru_to_yanlis": sum(1 for s in satirlar if s["T"] == s["gercek"] and s["I1_hf"] != s["gercek"]),
            "yanlis_to_dogru": sum(1 for s in satirlar if s["T"] != s["gercek"] and s["I1_hf"] == s["gercek"]),
        },
        "cagri_noktasi": cagri,
        "satirlar": satirlar,
        "cagri_kayitlari": cagri_kayit,
    }
    _yaz(KOK / "ozet" / "dogruluk_tree_kendi.json", sonuc)
    print(json.dumps({k: v for k, v in sonuc.items() if k not in ("satirlar", "cagri_kayitlari")},
                     ensure_ascii=False, indent=1))
    return 0


_ANAHTAR = frozenset({"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case"})
_CAGRI = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
_SABIT = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')


def cagri_noktalari(c: str) -> list[tuple[str, int]]:
    """Ghidra C gövdesindeki doğrudan çağrılar: (çağrılan adı, argüman sayısı).

    Tanım satırı atlanır (gövde ilk satır başı ``{``'den sonra başlar). Argümanlar en dış
    düzeydeki virgüllerle sayılır; dizgi ve karakter sabitleri atlanır; ``()`` 0 argüman.
    İşaretçi üstünden çağrı (``(*…)(…)``) sayılmaz.
    """
    i = c.find("\n{")
    govde = c[i + 2:] if i >= 0 else c
    govde = _SABIT.sub(lambda m: '""' if m.group(0)[0] == '"' else "'x'", govde)
    sonuc = []
    for m in _CAGRI.finditer(govde):
        ad = m.group(1)
        if ad in _ANAHTAR:
            continue
        j = m.end()
        derinlik, virgul, bos = 1, 0, True
        while j < len(govde) and derinlik:
            ch = govde[j]
            if ch in "\"'":
                son = govde.find(ch, j + 1)
                while son > 0 and govde[son - 1] == "\\" and govde[son - 2] != "\\":
                    son = govde.find(ch, son + 1)
                j = son if son > 0 else len(govde)
                bos = False
            elif ch in "([{":
                derinlik += 1
                bos = False
            elif ch in ")]}":
                derinlik -= 1
            elif ch == "," and derinlik == 1:
                virgul += 1
            elif not ch.isspace():
                bos = False
            j += 1
        sonuc.append((ad, 0 if bos else virgul + 1))
    return sonuc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    for ad in ("taban", "olc", "islev", "dosya_fark"):
        p = alt.add_parser(ad)
        p.add_argument("--etiket", nargs="+", default=list(GKAS0_CIKTILARI), choices=list(GKAS0_CIKTILARI))
        p.add_argument("--ad", default="tum")
        if ad == "olc":
            p.add_argument("--kol", nargs="+", default=list(GKAS0_KOLLARI), choices=GKAS0_KOLLARI + EK_KOLLAR)
            p.add_argument("--is", dest="is_sayisi", type=int, default=4)
        if ad in ("olc", "dosya_fark"):
            p.add_argument("--thunk-birimi", action="store_true",
                           help="ek ölçüm (ön kayıtta yok): thunk gövdeleri tek birimde")
    alt.add_parser("dogruluk")
    args = ap.parse_args()
    if args.komut == "olc" and not 1 <= args.is_sayisi <= 4:
        raise SystemExit("eşzamanlı clang işi 1–4")
    return {"taban": komut_taban, "olc": komut_olc, "islev": komut_islev,
            "dogruluk": komut_dogruluk, "dosya_fark": komut_dosya_fark}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
