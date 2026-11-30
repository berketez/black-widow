#!/usr/bin/env python3
"""GK-AS1 ölçüm betiği: benzetim, ürün koşusu (bayraklı kollar), eşitlik, sayımlar, doğruluk.

Alt komutlar
------------
* ``benzetim``: ön tasarımın politika benzetimini (``GK-AS1_ON_TASARIM.md`` §2.1) ÜRÜNÜN karar
  işleviyle (``karadul.ghidra.imza_karari``) GK-AS0'ın kendi derlediğimiz tree kayıtları üstünde
  yeniden üretir (``GKAS0/ozet/dogruluk_tree_kendi.json`` + ``GKAS0/ham/tree_kendi/T_I1.json``).
  Varsayım (ön tasarımınki): işlenen / genişletilen tanımın çağrı noktaları işlenen sayıya çıkar.
* ``kos``: ``urun_kos.py`` ile aynı komut, bayraklar ``AnalysisConfig`` sınıf özniteliğiyle
  (``config.py``'ye yazılmadan): ``--kol H|E|ET``. İkili başına bir çağrı (Ghidra kuyruğu dışarıda).
* ``baslat``: ``kos``'un alt sürecinin başlatıcısı (bayrakları kurar, ``python -m karadul`` koşar).
* ``esitlik``: iki koşu kökünün ham dökümlerini (``static/ghidra_*.json``, ``symbols.json``,
  ``ghidra_output/*.json``, ``decompiled/*.c``) ve ad haritasını karşılaştırır
  (``s8_esitlik.HARIC_ALANLAR``'daki zaman / mutlak yol alanları hariç).
* ``sayim``: kol başına imza raporu (``static/ghidra_imza_isleme.json``) ve süre oranı.
* ``ad``: K ↔ kol ``naming_map.json`` farkı (işlev adı değişen; yerel ad kümesi değişen işlev).
* ``dogruluk``: tanım ve çağrı noktası düzeyinde doğruluk (DWARF), K ↔ kol hizalı geçişler.

Hiçbir hedef ikili çalıştırılmaz.
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import os
import re
import runpy
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.ghidra import imza_karari as K  # noqa: E402

KOK = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS1"
GKAS0 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23" / "GKAS0"
KOLLAR = {
    "H": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_HEPSI,
          "imza_tablosu_ghidra": False},
    "E": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
          "imza_tablosu_ghidra": False},
    "ET": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": True},
    # Yalnız H2'nin paralel ↔ seri sınaması: geçiş 2 seri.
    "ES": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": False, "imza_isleme_gecis2_seri": True},
}


def _json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def _yaz(p: Path, veri) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


# ---------------------------------------------------------------------------
# benzetim
# ---------------------------------------------------------------------------
def benzetim(dogruluk: dict, ham: dict) -> dict:
    """Politika başına: doğru / bozulan / düzelen / tutarsız (ön tasarımın tanımlarıyla)."""
    satir = {s["adres"]: s for s in dogruluk["satirlar"] if not s["uretim"]}
    kayitlar = dogruluk["cagri_kayitlari"]["T"]
    # Karar işlevine verilen kayıt: ölçülen çağrılanların geçiş 1 sayısı + bu çağrı noktaları.
    gelen: dict[str, list[K.Cagri]] = collections.defaultdict(list)
    for cagiran, cagrilan, argc, _g in kayitlar:
        gelen[cagrilan].append(K.Cagri(hedef=cagrilan, arg_n=int(argc), donus_okundu=False))
    g1 = ham["gecis_1"]
    sonuc = {}
    for politika in (None,) + K.POLITIKALAR:
        dogru = bozulan = duzelen = tutarsiz = 0
        karar_sayim: collections.Counter = collections.Counter()
        for cagiran, cagrilan, argc, gercek in kayitlar:
            s = satir[cagrilan]
            d = s["T"]
            if politika is None:
                yeni, tanim = argc, d
            else:
                hf = (g1.get(cagrilan) or {}).get("hf") or {}
                oz = K.IslevOzeti(adres=cagrilan, param_n=d, varargs=bool(hf.get("varargs")))
                kr = K.karar_ver(oz, gelen[cagrilan], politika)
                karar_sayim[kr.eylem] += 1
                if kr.eylem == K.EYLEM_ISLENMEZ:
                    yeni, tanim = argc, d
                else:
                    yeni = tanim = kr.param_n
            onceki_dogru = argc == gercek
            simdi_dogru = yeni == gercek
            dogru += simdi_dogru
            bozulan += onceki_dogru and not simdi_dogru
            duzelen += (not onceki_dogru) and simdi_dogru
            tutarsiz += yeni != tanim
        sonuc[politika or "T"] = {"dogru": dogru, "dogru_to_yanlis": bozulan,
                                  "yanlis_to_dogru": duzelen, "tutarsiz_kalan": tutarsiz,
                                  "olculen": len(kayitlar),
                                  "karar_cagri_basina": dict(karar_sayim)}
    cagrilanlar = sorted({k[1] for k in kayitlar})
    return {"cagri_noktasi": len(kayitlar), "cagrilan": len(cagrilanlar), "politikalar": sonuc,
            "beklenen_on_tasarim": {"T": [233, 0, 0, 39], "hepsi": [244, 14, 25, 0],
                                    "kanit": [253, 5, 25, 0]}}


def komut_benzetim(args) -> int:
    d = _json(GKAS0 / "ozet" / "dogruluk_tree_kendi.json")
    h = _json(GKAS0 / "ham" / "tree_kendi" / "T_I1.json")
    s = benzetim(d, h)
    _yaz(KOK / "ozet" / "benzetim_tree_kendi.json", s)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# kos / baslat
# ---------------------------------------------------------------------------
def komut_baslat(args) -> int:
    import karadul.config as C

    for alan, deger in KOLLAR[args.kol].items():
        setattr(C.AnalysisConfig, alan, deger)
    sys.argv = ["karadul", *args.geri]
    runpy.run_module("karadul", run_name="__main__", alter_sys=True)
    return 0


def komut_kos(args) -> int:
    uk = _modul("urun_kos_gkas1", DEPO / "scripts" / "measurement" / "urun_kos.py")
    asil = uk.calistir

    def calistir(is_, agac, kok, zaman_asimi):
        import signal
        import subprocess
        import time

        hedef = kok / is_["anahtar"]
        hedef.mkdir(parents=True, exist_ok=True)
        if uk._sha(is_["girdi"]) != is_["sha256"]:
            return {"anahtar": is_["anahtar"], "durum": "girdi_degismis", "sure_sn": 0.0}
        ortam = dict(os.environ, GHIDRA_INSTALL_DIR=str(uk.GHIDRA), PYTHONPATH=str(agac))
        komut = [sys.executable, str(Path(__file__).resolve()), "baslat", "--kol", args.kol, "--",
                 "analyze", str(is_["girdi"]), "--skip-dynamic",
                 "--output-dir", str(hedef / "ws"), "--output", str(hedef / "out")]
        t0 = time.monotonic()
        with open(hedef / "kosu.log", "w", encoding="utf-8") as gunluk:
            surec = subprocess.Popen(komut, cwd=agac, env=ortam, stdout=gunluk,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            try:
                kod = surec.wait(timeout=zaman_asimi)
                durum = {0: "tamam", 3: "kismi"}.get(kod, f"cikis_{kod}")
            except subprocess.TimeoutExpired:
                os.killpg(surec.pid, signal.SIGKILL)
                surec.wait()
                durum = "zaman_asimi"
        if durum in ("tamam", "kismi"):
            (hedef / uk.BITTI).write_text("0\n" if durum == "tamam" else "3\n", encoding="utf-8")
        return {"anahtar": is_["anahtar"], "durum": durum, "sure_sn": round(time.monotonic() - t0, 1),
                "kol": args.kol}

    _ = asil
    uk.calistir = calistir
    argv = ["--agac", str(DEPO), "--kok", str(args.kok), "--paralel", "1",
            "--zaman-asimi", str(args.zaman_asimi),
            "--taban-debian", str(Path.home() / "karadul_olcum/runs/urun-onarim-a62f15e/debian"),
            "--taban-mac", str(Path.home() / "karadul_olcum/runs/urun-onarim-a62f15e/mac")]
    for y in args.yalniz:
        argv += ["--yalniz", y]
    return uk.main(argv)


# ---------------------------------------------------------------------------
# esitlik
# ---------------------------------------------------------------------------
def _statik_dizin(kok: Path, anahtar: str) -> Path | None:
    adaylar = sorted((kok / anahtar / "ws").glob("workspaces/*/*/static"))
    if not adaylar:
        adaylar = sorted((kok / anahtar / "ws").glob("**/static"))
    return adaylar[0] if adaylar else None


def _naming_map(kok: Path, anahtar: str) -> Path | None:
    for yer in ("out/naming_map.json", "ws/reconstructed/src/naming_map.json"):
        if (kok / anahtar / yer).is_file():
            return kok / anahtar / yer
    adaylar = sorted((kok / anahtar).glob("out/**/naming_map.json"))
    return adaylar[0] if adaylar else None


def _esit_mi(a: Path, b: Path, haric) -> bool:
    ba, bb = a.read_bytes(), b.read_bytes()
    if ba == bb:
        return True
    if a.suffix != ".json":
        return False
    try:
        ja, jb = json.loads(ba), json.loads(bb)
    except ValueError:
        return False
    if "imza_isleme" in a.name:   # geçişin kendi raporu: süre / bellek / kip alanları hariç
        return _rapor_temiz(ja) == _rapor_temiz(jb)
    return haric(ja) == haric(jb)


#: İmza raporunda koşudan koşuya değişen (ölçüm) alanları; eşitlikte dışarıda.
RAPOR_HARIC = ("sure_sn", "bellek_mb", "gecis_2_seri")


def _rapor_temiz(j):
    if isinstance(j, dict):
        return {k: _rapor_temiz(v) for k, v in j.items() if k not in RAPOR_HARIC}
    if isinstance(j, list):
        return [_rapor_temiz(v) for v in j]
    return j


def esitlik(kok_a: Path, kok_b: Path, anahtar: str, s8e) -> dict:
    sa, sb = _statik_dizin(kok_a, anahtar), _statik_dizin(kok_b, anahtar)
    if sa is None or sb is None:
        return {"anahtar": anahtar, "durum": "statik_yok"}

    def haric(j):
        return s8e._temizle(j, s8e.HARIC_ALANLAR)

    dosyalar_a = {p.relative_to(sa).as_posix(): p for p in sa.rglob("*") if p.is_file()
                  and (p.suffix in (".json", ".c"))}
    dosyalar_b = {p.relative_to(sb).as_posix(): p for p in sb.rglob("*") if p.is_file()
                  and (p.suffix in (".json", ".c"))}
    ilgili = lambda r: ((r.startswith("ghidra_") or r == "symbols.json"  # noqa: E731
                         or r.startswith("ghidra_output/")) and r != "ghidra_status.json")
    ra = {r for r in dosyalar_a if ilgili(r)}
    rb = {r for r in dosyalar_b if ilgili(r)}
    yeni = sorted(rb - ra)
    farkli = []
    ortak = sorted(ra & rb)
    for r in ortak:
        if not _esit_mi(dosyalar_a[r], dosyalar_b[r], haric):
            farkli.append(r)
    na, nb = _naming_map(kok_a, anahtar), _naming_map(kok_b, anahtar)
    nm = None if na is None or nb is None else _esit_mi(na, nb, haric)
    return {"anahtar": anahtar, "ortak": len(ortak), "c_dosyasi": sum(1 for r in ortak if r.endswith(".c")),
            "farkli": farkli, "yalniz_a": sorted(ra - rb), "yalniz_b": yeni, "naming_map_esit": nm}


S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")


def komut_esitlik(args) -> int:
    s8e = _modul("s8_esitlik_gkas1", DEPO / "scripts" / "arge" / "hiz" / "s8_esitlik.py")
    sonuc = [esitlik(args.a, args.b, k, s8e) for k in (args.yalniz or S8)
             if (args.a / k).exists() and (args.b / k).exists()]
    ozet = {"a": str(args.a), "b": str(args.b), "ikili": sonuc,
            "esit_ikili": sum(1 for s in sonuc if not s.get("farkli") and s.get("naming_map_esit")
                              and not s.get("yalniz_a")),
            "olculen_ikili": len(sonuc)}
    _yaz(KOK / "ozet" / f"esitlik_{args.ad}.json", ozet)
    print(json.dumps({k: v for k, v in ozet.items() if k != "ikili"}, ensure_ascii=False))
    for s in sonuc:
        print(s["anahtar"], "ortak", s.get("ortak"), "farkli", len(s.get("farkli", [])),
              (s.get("farkli") or [])[:5], "yalniz_a", s.get("yalniz_a"), "yalniz_b", s.get("yalniz_b"),
              "nm", s.get("naming_map_esit"))
    return 0


# ---------------------------------------------------------------------------
# derle (hüküm 7 a): GK-C2'nin K2 zinciri, kol kökünün ürün çıktısı üstünde
# ---------------------------------------------------------------------------
ARG_SAYISI = ("too few arguments", "too many arguments")
INT_CONV = "-Wint-conversion"
_UO: list = []


def _uo():
    """GK-C2'nin ``urun_onsoz_olc.py``'si (K2 zinciri; değiştirilmez, içe aktarılır)."""
    if not _UO:
        _UO.append(_modul("urun_onsoz_olc_gkas1",
                          DEPO / "scripts" / "arge" / "gerikurma" / "urun_onsoz_olc.py"))
    return _UO[0]


def _etiket(anahtar: str) -> str:
    """S8 anahtarı (``debian/coreutils/cat``) → GK-C2 etiketi (``debian/cat``)."""
    return {a: e for e, a in _uo().S8_ANAHTARLARI.items()}[anahtar]


def dosya_sayimi(dosyalar: Path) -> tuple[dict, dict[str, dict]]:
    """GK-AS0'ın ``dosya_sayimi`` kuralı (+ dosya başına durum, kol kıyası için)."""
    n = gecen = arg_dosya = arg_hata = conv_dosya = kesik = arg_yalniz = 0
    dosya: dict[str, dict] = {}
    for s in dosyalar.read_text(encoding="utf-8").splitlines():
        k = json.loads(s)
        n += 1
        hs = k.get("hatalar", [])
        a = [h for h in hs if h["kalip"].startswith(ARG_SAYISI)]
        dosya[k["dosya"]] = {"durum": k.get("durum"), "hata_K": k.get("hata_K"),
                             "arg": len(a), "siniflar": sorted({h["sinif"] for h in hs})[:6],
                             "ilk": [h["kalip"] for h in hs[:3]]}
        if k.get("durum") != "tamam":
            continue
        if k["hata_K"] == 0:
            gecen += 1
            continue
        if len(hs) < k["hata_K"]:
            kesik += 1
        if a:
            arg_dosya += 1
            arg_hata += len(a)
            if len(a) == len(hs) == k["hata_K"]:
                arg_yalniz += 1
        if any(h.get("secenek") == INT_CONV for h in hs):
            conv_dosya += 1
    return ({"dosya": n, "gecen_K": gecen, "arg_sayisi_dosya": arg_dosya,
             "arg_sayisi_hata": arg_hata, "yalniz_arg_sayisi_dosya": arg_yalniz,
             "int_conversion_dosya": conv_dosya, "hata_listesi_kesik_dosya": kesik}, dosya)


def komut_derle(args) -> int:
    uo = _uo()
    cikti = (KOK / "olcum" / args.ad).resolve()
    cikti.mkdir(parents=True, exist_ok=True)
    ns = argparse.Namespace(dosya_zaman_asimi=uo.D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN,
                            is_sayisi=min(4, uo.EN_COK_IS))
    toplam: dict = {}
    for anahtar in (args.yalniz or S8):
        proje = args.kok / anahtar / "out" / "src"
        statik = sorted((args.kok / anahtar).glob("ws/workspaces/*/*/static"))
        if not (proje / "include" / "types.h").is_file() or len(statik) != 1:
            print("girdi yok:", anahtar, flush=True)
            continue
        g = uo.Girdi(_etiket(anahtar), proje, statik[0])
        o = uo.koku_olc(g, "K2", cikti, ns)
        say, _ = dosya_sayimi(cikti / "K2" / g.etiket.replace("/", "__") / "dosyalar.jsonl")
        toplam[anahtar] = {**say, "sure_sn": o.get("sure_sn")}
        print(anahtar, say, flush=True)
    t = {k: sum(v[k] for v in toplam.values()) for k in
         ("dosya", "gecen_K", "arg_sayisi_dosya", "arg_sayisi_hata", "int_conversion_dosya",
          "yalniz_arg_sayisi_dosya", "hata_listesi_kesik_dosya")}
    _yaz(KOK / "ozet" / f"derle_{args.ad}.json", {"kok": str(args.kok), "ikili": toplam, "toplam": t})
    print("TOPLAM", t, flush=True)
    return 0


def komut_dosya_fark(args) -> int:
    """K'da geçip kolda düşen ve tersi (dosya dosya, nedeniyle)."""
    sonuc = {}
    for anahtar in (args.yalniz or S8):
        e = _etiket(anahtar).replace("/", "__")
        pa = KOK / "olcum" / args.a / "K2" / e / "dosyalar.jsonl"
        pb = KOK / "olcum" / args.b / "K2" / e / "dosyalar.jsonl"
        if not pa.exists() or not pb.exists():
            continue
        _, da = dosya_sayimi(pa)
        _, db = dosya_sayimi(pb)
        gec = lambda x: x is not None and x["durum"] == "tamam" and x["hata_K"] == 0  # noqa: E731
        dusen = {d: {"once": da[d], "sonra": db.get(d)} for d in sorted(da) if gec(da[d]) and not gec(db.get(d))}
        yeni = sorted(d for d in db if gec(db[d]) and not gec(da.get(d)))
        sonuc[anahtar] = {"dusen": dusen, "yeni_gecen_sayisi": len(yeni),
                          "yalniz_a": len(set(da) - set(db)), "yalniz_b": len(set(db) - set(da))}
    t = {"dusen": sum(len(v["dusen"]) for v in sonuc.values()),
         "yeni_gecen": sum(v["yeni_gecen_sayisi"] for v in sonuc.values())}
    _yaz(KOK / "ozet" / f"dosya_fark_{args.a}_{args.b}.json", {"ikili": sonuc, "toplam": t})
    print("TOPLAM", t)
    for k, v in sonuc.items():
        for d, x in list(v["dusen"].items())[:8]:
            print(k, d, x["sonra"])
    return 0


# ---------------------------------------------------------------------------
# sayim (hüküm 7 d, e): imza raporu ve süre
# ---------------------------------------------------------------------------
def komut_sayim(args) -> int:
    sonuc = {}
    for anahtar in (args.yalniz or S8):
        st = _statik_dizin(args.kok, anahtar)
        if st is None:
            continue
        rp = st / "ghidra_imza_isleme.json"
        if not rp.exists():
            rp = st / "ghidra_output" / "imza_isleme.json"
        durum = _json(st / "ghidra_status.json") if (st / "ghidra_status.json").exists() else {}
        adimlar = durum.get("adim_sureleri") or {}
        ghidra_sn = round(sum(float(v) for v in adimlar.values()), 3)
        r = _json(rp) if rp.exists() else None
        g = (r or {}).get("gecis") or {}
        sonuc[anahtar] = {
            "ghidra_adim_toplam_sn": ghidra_sn,
            "imza_gecisi_sn": g.get("sure_sn"),
            "oran": (round((ghidra_sn + g["sure_sn"]) / ghidra_sn, 3)
                     if g.get("sure_sn") is not None and ghidra_sn else None),
            "decompile_sn": adimlar.get("ghidra.decompile"),
            "karar": g.get("karar"), "isleme_1": g.get("isleme_1"), "isleme_2": g.get("isleme_2"),
            "gecis_1": g.get("gecis_1"), "gecis_2": g.get("gecis_2"),
            "islenmedi_zaman_asimi": g.get("islenmedi_zaman_asimi"),
            "bellek_mb": g.get("bellek_mb"), "tablo": (r or {}).get("tablo"),
            "step_errors": durum.get("step_errors"),
        }
    _yaz(KOK / "ozet" / f"sayim_{args.ad}.json", sonuc)
    for k, v in sonuc.items():
        print(k, json.dumps({x: v[x] for x in ("ghidra_adim_toplam_sn", "imza_gecisi_sn", "oran", "karar",
                                                "isleme_1", "isleme_2", "islenmedi_zaman_asimi", "bellek_mb")},
                            ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# dogruluk (hüküm 7 b)
# ---------------------------------------------------------------------------
_YK: list = []


def _yokla():
    """GK-AS0'ın ``imza_isle_yokla.py``'si (DWARF okuyucu, çağrı noktası kuralı; değiştirilmez)."""
    if not _YK:
        _YK.append(_modul("imza_isle_yokla_gkas1",
                          DEPO / "scripts" / "arge" / "gerikurma" / "imza_isle_yokla.py"))
    return _YK[0]


def tanim_param_n(c: str) -> int | None:
    """Decompile metnindeki tanım satırının parametre sayısı (``(void)`` → 0; ``...`` sayılmaz)."""
    i = c.find("\n{")
    bas = c[:i] if i >= 0 else c
    j = bas.rfind(")")
    if j < 0:
        return None
    derinlik, k = 0, j
    while k >= 0:
        if bas[k] == ")":
            derinlik += 1
        elif bas[k] == "(":
            derinlik -= 1
            if derinlik == 0:
                break
        k -= 1
    ic = bas[k + 1:j].strip()
    if ic in ("", "void"):
        return 0
    parcalar, d, cur = [], 0, ""
    for ch in ic:
        if ch in "([":
            d += 1
        elif ch in ")]":
            d -= 1
        if ch == "," and d == 0:
            parcalar.append(cur.strip())
            cur = ""
        else:
            cur += ch
    parcalar.append(cur.strip())
    return sum(1 for p in parcalar if p and p != "...")


def _govde(metin: str) -> str:
    """Ürün .c dosyasından başlık yorumları ve sondaki çözümleme dökümü atılmış C metni."""
    satirlar = metin.split("\n")
    i = 0
    while i < len(satirlar) and (satirlar[i].startswith("//") or not satirlar[i].strip()):
        i += 1
    c = "\n".join(satirlar[i:])
    k = c.find("\n\n// --- DISASSEMBLY")
    return c[:k] if k >= 0 else c


def kol_verisi(statik: Path) -> tuple[dict, dict]:
    """(adres → {ad, tanim_n, c}, ad → [adres]) — ham decompile dökümünden."""
    fonk = _json(statik / "ghidra_functions.json")["functions"]
    ad_adres = collections.defaultdict(list)
    for f in fonk:
        ad_adres[f["name"]].append(f["address"])
    islev = {}
    for p in sorted((statik / "ghidra_output" / "decompiled").glob("*.c")):
        metin = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^// Address:\s+(\S+)", metin, re.M)
        if not m:
            continue
        c = _govde(metin)
        islev[m.group(1)] = {"tanim_n": tanim_param_n(c), "c": c}
    return islev, ad_adres


def _derleyici_simgeleri(dosya: Path, ofset: int) -> set[int]:
    """ELF simge tablosunda adı ``.`` içeren işlevler (GCC klonları: ``.part`` / ``.constprop`` …)."""
    import subprocess

    out = subprocess.run(["/usr/bin/nm", "-n", str(dosya)], capture_output=True, text=True).stdout
    s = set()
    for satir in out.splitlines():
        p = satir.split()
        if len(p) == 3 and p[1] in "tT" and "." in p[2]:
            s.add(int(p[0], 16) + ofset)
    return s


def dogruluk(gercek_dosya: Path, kollar: dict[str, Path], elf: bool) -> dict:
    Y = _yokla()
    gercek_ham = Y.dwarf_islevleri(gercek_dosya)
    k_islev, _ = kol_verisi(kollar["K"])
    adresler = {int(a, 16) for a in k_islev}
    # Ofset: Ghidra'nın ELF PIE taban adresi (0x100000) ya da 0; çok eşleşen seçilir.
    ofset = max((0, 0x100000), key=lambda o: sum(1 for a in gercek_ham if a + o in adresler))
    gercek = {a + ofset: g for a, g in gercek_ham.items()}
    if elf:
        for a in _derleyici_simgeleri(gercek_dosya, ofset):
            if a in gercek:
                gercek[a] = {**gercek[a], "derleyici_uretimi": True}

    def sinif(b, g):
        return "dogru" if b == g else ("fazla" if b > g else "eksik")

    sonuc: dict = {"ofset": hex(ofset), "dwarf_kodlu": len(gercek), "kollar": {}}
    kayitlar: dict[str, dict] = {}
    for kol, statik in kollar.items():
        islev, ad_adres = kol_verisi(statik)
        tanim = collections.Counter()
        tanim_k: dict[str, str] = {}
        for adres, x in islev.items():
            g = gercek.get(int(adres, 16))
            if g is None or g["derleyici_uretimi"] or g["varargs"] or x["tanim_n"] is None:
                continue
            s = sinif(x["tanim_n"], g["param_n"])
            tanim[s] += 1
            tanim_k[adres] = s
        cagri = collections.Counter()
        atlanan = collections.Counter()
        kayit = {}
        sira = collections.Counter()
        for adres in sorted(islev):
            for ad, argc in Y.cagri_noktalari(islev[adres]["c"]):
                hedefler = ad_adres.get(ad)
                if not hedefler or len(hedefler) != 1:
                    atlanan["ad_islev_degil_ya_da_tekil_degil"] += 1
                    continue
                g = gercek.get(int(hedefler[0], 16))
                if g is None:
                    atlanan["cagrilanin_dwarf_kaydi_yok"] += 1
                    continue
                if g["varargs"] or g["derleyici_uretimi"]:
                    atlanan["cagrilan_varargs_ya_da_uretim"] += 1
                    continue
                s = sinif(argc, g["param_n"])
                cagri[s] += 1
                anahtar = (adres, hedefler[0], sira[(kol, adres, hedefler[0])])
                sira[(kol, adres, hedefler[0])] += 1
                kayit[anahtar] = s
        kayitlar[kol] = {"cagri": kayit, "tanim": tanim_k}
        t = lambda c: {"dogru": c["dogru"], "fazla": c["fazla"], "eksik": c["eksik"],  # noqa: E731
                       "olculen": sum(c.values())}
        sonuc["kollar"][kol] = {"tanim": t(tanim), "cagri_noktasi": t(cagri), "atlanan": dict(atlanan)}
    for kol in [k for k in kollar if k != "K"]:
        for duzey in ("cagri", "tanim"):
            a, b = kayitlar["K"][duzey], kayitlar[kol][duzey]
            ortak = set(a) & set(b)
            sonuc["kollar"][kol][f"{duzey}_K_karsi"] = {
                "ortak": len(ortak), "yalniz_K": len(set(a) - set(b)), "yalniz_kol": len(set(b) - set(a)),
                "dogru_to_yanlis": sum(1 for x in ortak if a[x] == "dogru" and b[x] != "dogru"),
                "yanlis_to_dogru": sum(1 for x in ortak if a[x] != "dogru" and b[x] == "dogru"),
            }
    return sonuc


def komut_dogruluk(args) -> int:
    kollar = {}
    for k in args.kol:
        ad, yol = k.split("=", 1)
        st = sorted(Path(yol).glob("ws/workspaces/*/*/static"))
        if len(st) != 1:
            raise SystemExit(f"{yol}: tek çalışma alanı yok")
        kollar[ad] = st[0]
    s = dogruluk(args.gercek, kollar, args.elf)
    _yaz(KOK / "ozet" / f"dogruluk_{args.ad}.json", s)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# ad (hüküm 7 c) ve __stack_chk_fail (tablo kolu)
# ---------------------------------------------------------------------------
_TANIMLAYICI = re.compile(r"[A-Za-z_]\w*")
_STACK_CHK = re.compile(r"(?<![\w])_{2,3}stack_chk_fail\s*\(")


def _yeniden_kurulan(kok: Path, anahtar: str) -> Path | None:
    st = _statik_dizin(kok, anahtar)
    return None if st is None else st.parent / "reconstructed"


def ad_farki(kok_a: Path, kok_b: Path, anahtar: str) -> dict:
    na, nb = _naming_map(kok_a, anahtar), _naming_map(kok_b, anahtar)
    ma = (_json(na).get("mappings") or {}) if na else {}
    mb = (_json(nb).get("mappings") or {}) if nb else {}
    ad = lambda m, k: (m.get(k) or {}).get("new_name")  # noqa: E731
    islev_adi_degisen = sorted(k for k in set(ma) | set(mb) if ad(ma, k) != ad(mb, k))
    ra, rb = _yeniden_kurulan(kok_a, anahtar), _yeniden_kurulan(kok_b, anahtar)
    pa = (_json(ra / "param_naming_map.json").get("functions") or {}) if ra and (ra / "param_naming_map.json").exists() else {}
    pb = (_json(rb / "param_naming_map.json").get("functions") or {}) if rb and (rb / "param_naming_map.json").exists() else {}
    yerel = sorted(k for k in set(pa) | set(pb)
                   if (pa.get(k) or {}).get("renames") != (pb.get(k) or {}).get("renames"))
    ornek = [{"islev": k, "K": (pa.get(k) or {}).get("renames"), "kol": (pb.get(k) or {}).get("renames")}
             for k in yerel[:3]]
    # Ham decompile: gövde tanımlayıcı kümesi değişen işlev (GK-AS0'ın tanımı).
    ia, _ = kol_verisi(_statik_dizin(kok_a, anahtar))
    ib, _ = kol_verisi(_statik_dizin(kok_b, anahtar))
    ortak = set(ia) & set(ib)
    kume = sum(1 for a in ortak if set(_TANIMLAYICI.findall(ia[a]["c"])) != set(_TANIMLAYICI.findall(ib[a]["c"])))
    govde = sum(1 for a in ortak if ia[a]["c"] != ib[a]["c"])
    return {"anahtar": anahtar, "islev_adi_kaydi": [len(ma), len(mb)],
            "islev_adi_degisen": len(islev_adi_degisen), "islev_adi_degisen_ornek": islev_adi_degisen[:5],
            "yerel_ad_kaydi_olan_islev": [len(pa), len(pb)], "yerel_ad_kaydi_degisen_islev": len(yerel),
            "yerel_ornek": ornek, "ortak_islev": len(ortak), "govde_degisen": govde,
            "tanimlayici_kumesi_degisen": kume}


def komut_ad(args) -> int:
    s = [ad_farki(args.a, args.b, k) for k in (args.yalniz or S8)
         if (args.a / k).exists() and (args.b / k).exists()]
    t = {x: sum(v[x] for v in s) for x in ("islev_adi_degisen", "yerel_ad_kaydi_degisen_islev",
                                           "ortak_islev", "govde_degisen", "tanimlayici_kumesi_degisen")}
    _yaz(KOK / "ozet" / f"ad_{args.ad}.json", {"ikili": s, "toplam": t})
    print("TOPLAM", t)
    for v in s:
        print(v["anahtar"], v["islev_adi_degisen"], v["yerel_ad_kaydi_olan_islev"], v["yerel_ad_kaydi_degisen_islev"],
              v["govde_degisen"], v["tanimlayici_kumesi_degisen"])
    return 0


def komut_stack_chk(args) -> int:
    """Ham decompile'da ``__stack_chk_fail`` çağrıları ve argüman sayısı 0 olmayanlar (kol başına)."""
    Y = _yokla()
    sonuc = {}
    for k in args.kol:
        ad, yol = k.split("=", 1)
        toplam = uyusmaz = 0
        for anahtar in S8:
            st = _statik_dizin(Path(yol), anahtar)
            if st is None:
                continue
            islev, _ = kol_verisi(st)
            for x in islev.values():
                for cad, argc in Y.cagri_noktalari(x["c"]):
                    if cad.lstrip("_") == "stack_chk_fail":
                        toplam += 1
                        uyusmaz += argc != 0
        sonuc[ad] = {"cagri": toplam, "arguman_sayisi_uyusmaz": uyusmaz}
    _yaz(KOK / "ozet" / f"stack_chk_{args.ad}.json", sonuc)
    print(sonuc)
    return 0


def komut_dogruluk_topla(args) -> int:
    """``ozet/dogruluk_<ad>__*.json``'ları kol kol toplar (ikili başına satır + toplam)."""
    satir, toplam = {}, {}
    for p in sorted((KOK / "ozet").glob(f"dogruluk_{args.ad}__*.json")):
        d = _json(p)
        ikili = p.stem.split("__", 1)[1]
        satir[ikili] = {}
        for kol, v in d["kollar"].items():
            s = {"tanim": v["tanim"], "cagri": v["cagri_noktasi"]}
            for duzey in ("cagri", "tanim"):
                if f"{duzey}_K_karsi" in v:
                    s[f"{duzey}_gecis"] = {x: v[f"{duzey}_K_karsi"][x] for x in ("dogru_to_yanlis", "yanlis_to_dogru")}
            satir[ikili][kol] = s
            t = toplam.setdefault(kol, {})
            for alan, deger in s.items():
                tt = t.setdefault(alan, {})
                for x, y in deger.items():
                    tt[x] = tt.get(x, 0) + y
    _yaz(KOK / "ozet" / f"dogruluk_{args.ad}_toplam.json", {"ikili": satir, "toplam": toplam})
    for ikili, s in satir.items():
        print(ikili, json.dumps(s, ensure_ascii=False))
    print("TOPLAM", json.dumps(toplam, ensure_ascii=False))
    return 0


def komut_govde(args) -> int:
    """İki kökte işlev kümesi ve gövde boyu (``ghidra_functions.json``: adres → boy) farkı.

    Tablo kolunun "gövde adres kümesi değişen işlev" sayısının yaklaşığı: aynı adreste boyu değişen
    ya da yalnız bir kolda olan işlev (gövdenin adres kümesi dökümde yok; boy değişmeden küme
    değişen işlev bu sayıma girmez).
    """
    sonuc = {}
    for anahtar in S8:
        sa, sb = _statik_dizin(args.a, anahtar), _statik_dizin(args.b, anahtar)
        if sa is None or sb is None:
            continue
        fa = {f["address"]: f.get("size") for f in _json(sa / "ghidra_functions.json")["functions"]}
        fb = {f["address"]: f.get("size") for f in _json(sb / "ghidra_functions.json")["functions"]}
        sonuc[anahtar] = {"islev": [len(fa), len(fb)],
                          "boyu_degisen": sum(1 for a in set(fa) & set(fb) if fa[a] != fb[a]),
                          "yalniz_a": len(set(fa) - set(fb)), "yalniz_b": len(set(fb) - set(fa))}
    _yaz(KOK / "ozet" / f"govde_{args.ad}.json", sonuc)
    for k, v in sonuc.items():
        print(k, v)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    alt.add_parser("benzetim")
    p = alt.add_parser("kos")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("--kok", required=True, type=Path)
    p.add_argument("--zaman-asimi", type=int, default=1800)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("baslat")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("geri", nargs=argparse.REMAINDER)
    p = alt.add_parser("esitlik")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    for ad in ("derle", "sayim"):
        p = alt.add_parser(ad)
        p.add_argument("--kok", required=True, type=Path)
        p.add_argument("--ad", required=True)
        p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("dogruluk")
    p.add_argument("--gercek", required=True, type=Path, help="dSYM ya da ELF .debug dosyası")
    p.add_argument("--kol", action="append", required=True, help="AD=<ikili koşu dizini>; ilki K")
    p.add_argument("--ad", required=True)
    p.add_argument("--elf", action="store_true")
    p = alt.add_parser("ad")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("dogruluk_topla")
    p.add_argument("--ad", required=True)
    p = alt.add_parser("govde")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p = alt.add_parser("stack_chk")
    p.add_argument("--kol", action="append", required=True, help="AD=<S8 kökü>")
    p.add_argument("--ad", required=True)
    p = alt.add_parser("dosya_fark")
    p.add_argument("--a", required=True)
    p.add_argument("--b", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    args = ap.parse_args()
    if args.komut == "baslat" and args.geri and args.geri[0] == "--":
        args.geri = args.geri[1:]
    return {"benzetim": komut_benzetim, "kos": komut_kos, "baslat": komut_baslat,
            "esitlik": komut_esitlik, "derle": komut_derle, "sayim": komut_sayim,
            "dosya_fark": komut_dosya_fark, "dogruluk": komut_dogruluk, "ad": komut_ad,
            "stack_chk": komut_stack_chk, "govde": komut_govde,
            "dogruluk_topla": komut_dogruluk_topla}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
