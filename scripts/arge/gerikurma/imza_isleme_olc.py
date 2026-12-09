#!/usr/bin/env python3
"""GK-AS1 ölçüm betiği: benzetim, ürün koşusu (bayraklı kollar), eşitlik, sayımlar, doğruluk.

Alt komutlar
------------
* ``benzetim``: ön tasarımın politika benzetimini (``GK-AS1_ON_TASARIM.md`` §2.1) ÜRÜNÜN karar
  işleviyle (``karadul.ghidra.imza_karari``) GK-AS0'ın kendi derlediğimiz tree kayıtları üstünde
  yeniden üretir (``GKAS0/ozet/dogruluk_tree_kendi.json`` + ``GKAS0/ham/tree_kendi/T_I1.json``).
  Varsayım (ön tasarımınki): işlenen / genişletilen tanımın çağrı noktaları işlenen sayıya çıkar.
* ``kos``: ``urun_kos.py`` ile aynı komut, bayraklar ürünün kendi ayar yolundan
  (``analyze --config <yaml>``; ``config.py``'ye yazılmadan): ``--kol K|H|E|ET|ES``. İkili başına bir
  çağrı (Ghidra kuyruğu dışarıda). **Kendini denetler** (GK-AS2): her koşunun sonunda geçişin
  gerçekten koştuğunun kanıtını (``static/ghidra_imza_isleme.json`` ve içindeki politika adı;
  bayrak kapalı kolda raporun YOKLUĞU) arar; yoksa koşu ``bayrak_uygulanmadi`` olur, ``BITTI``
  yazılmaz, çıkış kodu ≠ 0.
* ``baslat``: ``kos``'un alt sürecinin başlatıcısı: ayar dosyasını yazar, ürünün kuracağı ``Config``
  örneğini aynı yoldan kurup alanları denetler (sapma → çıkış ``BAYRAK_UYGULANMADI_KODU``),
  sonra ``python -m karadul analyze --config <yaml> …`` koşar. GK-AS1'in başlatıcısı bayrağı
  ``AnalysisConfig`` sınıf özniteliğiyle veriyordu; alanlar dataclass alanı olunca (main
  ``30af2fac``) örnek kendi öntanımını aldı ve bayrak sessizce etkisiz kaldı.

Dosya yazan her alt komut ``--cikti <dizin>`` ister (öntanım yok); özetler ``<dizin>/ozet/``'e, ara
ürünler ``<dizin>/olcum/``'a yazılır; var olan dosyanın üstüne ``--uzerine-yaz`` olmadan yazılmaz.
GK-AS1'in, GK-AS0'ın ve ana oturumun kökleri salt okunurdur (``SALT_OKUNUR_KOKLER``).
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

DALGA1 = Path.home() / "karadul_olcum" / "runs" / "dalga1-2026-11-23"
#: GK-AS1'in koşu kökü (salt okunur: 30 Kasım'da ``derle`` sabit köke yazdığı için üstüne yazıldı).
GKAS1_KOK = DALGA1 / "GKAS1"
GKAS0 = DALGA1 / "GKAS0"
#: Bu betiğin hiçbir alt komutunun yazamayacağı kökler.
SALT_OKUNUR_KOKLER: tuple[Path, ...] = (GKAS1_KOK, GKAS0, DALGA1 / "ANA")
#: Debian ikililerinin dbgsym eşlemesi (GK-AS1'in ölçtüğü; salt okunur girdi).
DBGSYM_ESLEME = GKAS1_KOK / "ozet" / "dbgsym_esleme.json"
#: ``baslat``'ın, kurulan örnekte bayrak beklenen değerde değilse döndüğü çıkış kodu.
BAYRAK_UYGULANMADI_KODU = 4
BAYRAK_UYGULANMADI = "bayrak_uygulanmadi"
#: Ölçüm koşusunun ayar dosyası (koşu dizininde; ``analyze --config``).
AYAR_DOSYASI = "gkas2_ayar.yaml"
#: Koşunun kendi denetiminin kaydı (koşu dizininde).
KANIT_DOSYASI = "bayrak_kaniti.json"
#: Ayar alanı → geçiş raporundaki (``gecis``) karşılığı (kendi denetimi bunlara bakar).
RAPOR_KARSILIGI = {"imza_isleme_politikasi": "politika", "imza_isleme_gecis2_seri": "gecis_2_seri"}
KOLLAR = {
    # Bayraklar kapalı (ürün olduğu gibi; ayar dosyası yok). Kendi denetimi: geçiş raporu YOK.
    "K": {},
    "H": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_HEPSI,
          "imza_tablosu_ghidra": False},
    "E": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
          "imza_tablosu_ghidra": False},
    "ET": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": True},
    # GK-AS2: E + V1 (void engelinde dönüş, çağıranların okuduğu en geniş boyda undefined<boy>).
    "EV": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT_V1,
           "imza_tablosu_ghidra": False},
    # GK-VA1: EV + değişken argüman kuralı (tanıma makine kodundan; Apple'da çağrı yeri imzası).
    "EV3": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT_V2,
            "imza_tablosu_ghidra": False},
    # Yalnız H2'nin paralel ↔ seri sınaması: geçiş 2 seri.
    "ES": {"imza_isleme": "acik", "imza_isleme_politikasi": K.POLITIKA_KANIT,
           "imza_tablosu_ghidra": False, "imza_isleme_gecis2_seri": True},
}


def _json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


class CiktiHatasi(SystemExit):
    """Çıktı kökü salt okunur ya da dosya var (``--uzerine-yaz`` yok)."""


def cikti_koku(yol: Path) -> Path:
    """``--cikti`` dizini; salt okunur köklerin içindeyse ya da onlardan biriyse ``CiktiHatasi``."""
    k = Path(yol).expanduser().resolve()
    for s in SALT_OKUNUR_KOKLER:
        s = s.expanduser().resolve()
        if k == s or s in k.parents:
            raise CiktiHatasi(f"çıktı kökü salt okunur: {k} ({s} altında)")
    return k


def _yaz(p: Path, veri, uzerine: bool = False) -> None:
    """JSON yaz; dosya varsa ``uzerine`` olmadan yazmaz (30 Kasım'daki üstüne yazma)."""
    p = Path(p)
    for s in SALT_OKUNUR_KOKLER:
        s = s.expanduser().resolve()
        if s == p.resolve() or s in p.resolve().parents:
            raise CiktiHatasi(f"salt okunur köke yazılmaz: {p}")
    if p.exists() and not uzerine:
        raise CiktiHatasi(f"dosya var, üstüne yazılmadı (--uzerine-yaz): {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(veri, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def _ozet(args, ad: str) -> Path:
    """``<--cikti>/ozet/<ad>``."""
    return cikti_koku(args.cikti) / "ozet" / ad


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
    _yaz(_ozet(args, "benzetim_tree_kendi.json"), s, args.uzerine_yaz)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    return 0


# ---------------------------------------------------------------------------
# kos / baslat
# ---------------------------------------------------------------------------
def kol_ayari(kol: str) -> tuple[dict, dict]:
    """``(ayar dosyasına giden AnalysisConfig dataclass alanları, örneğe yazılacak öbür alanlar)``.

    Dataclass alanı olmayan anahtar (``imza_isleme_gecis2_seri``) YAML'da "bilinmeyen anahtar"
    hatası verir; o, ``Config.load``'ın kurduğu örneğe yazılır (sınıfa DEĞİL).
    """
    import dataclasses

    import karadul.config as C

    alanlar = {f.name for f in dataclasses.fields(C.AnalysisConfig)}
    ayar = KOLLAR[kol]
    return ({k: v for k, v in ayar.items() if k in alanlar},
            {k: v for k, v in ayar.items() if k not in alanlar})


def ayar_dosyasi_yaz(kol: str, yol: Path) -> Path | None:
    """Kolun dataclass alanlarını ürünün ayar dosyası biçiminde yazar (``analysis:`` bölümü)."""
    import yaml

    alanlar, _ = kol_ayari(kol)
    if not alanlar:
        return None
    yol = Path(yol)
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(yaml.safe_dump({"analysis": alanlar}, allow_unicode=True, sort_keys=True),
                   encoding="utf-8")
    return yol


def _ornege_yaz(cfg, ek: dict):
    for alan, deger in ek.items():
        setattr(cfg.analysis, alan, deger)
    return cfg


def ornek_kur(kol: str, ayar: Path | None):
    """Ürünün ``analyze``'da kuracağı ``Config`` örneği, aynı yoldan (``Config.load``) + ek alanlar."""
    import karadul.config as C

    _, ek = kol_ayari(kol)
    return _ornege_yaz(C.Config.load(ayar), ek)


def ornek_denetle(cfg, kol: str) -> dict:
    """Kurulan örnekte kolun her alanı beklenen değerde mi; sapan alanlar ``{alan: (beklenen, olan)}``.

    Bayrak kapalı kolda (``K``) üç imza alanı öntanımda (kapalı) olmalı.
    """
    import karadul.config as C

    beklenen = dict(KOLLAR[kol])
    if not beklenen:
        o = C.AnalysisConfig()
        beklenen = {a: getattr(o, a) for a in ("imza_isleme", "imza_tablosu_ghidra")}
    sapma = {}
    for alan, deger in beklenen.items():
        olan = getattr(cfg.analysis, alan, "<yok>")
        if olan != deger:
            sapma[alan] = (deger, olan)
    return sapma


def _yukleyiciye_ek_kur(ek: dict) -> None:
    """``Config.load``'ı sarar: kurulan ÖRNEĞE ek alanları yazar (yalnız bu süreçte)."""
    import karadul.config as C

    if not ek:
        return
    asil = C.Config.load.__func__

    def load(cls, path=None):
        return _ornege_yaz(asil(cls, path), ek)

    C.Config.load = classmethod(load)


def analyze_argv(geri: list[str], ayar: Path | None) -> list[str]:
    """``analyze`` argümanlarına ``--config <ayar>`` ekler (ayar varsa; ``analyze``'dan hemen sonra)."""
    geri = list(geri)
    if ayar is None:
        return geri
    if "--config" in geri:
        raise SystemExit("başlatıcı: --config zaten verilmiş; kolun ayar dosyası kullanılamaz")
    i = geri.index("analyze")
    return geri[:i + 1] + ["--config", str(ayar)] + geri[i + 1:]


def komut_baslat(args) -> int:
    _, ek = kol_ayari(args.kol)
    ayar = ayar_dosyasi_yaz(args.kol, Path(args.ayar)) if args.ayar else None
    if ayar is None and kol_ayari(args.kol)[0]:
        print("başlatıcı: kolun ayar alanları var ama --ayar verilmedi", file=sys.stderr)
        return BAYRAK_UYGULANMADI_KODU
    sapma = ornek_denetle(ornek_kur(args.kol, ayar), args.kol)
    if sapma:
        print(f"başlatıcı: {BAYRAK_UYGULANMADI}: kurulan örnekte sapan alanlar {sapma}",
              file=sys.stderr)
        return BAYRAK_UYGULANMADI_KODU
    _yukleyiciye_ek_kur(ek)
    sys.argv = ["karadul", *analyze_argv(args.geri, ayar)]
    runpy.run_module("karadul", run_name="__main__", alter_sys=True)
    return 0


def imza_raporu_yolu(statik: Path) -> Path | None:
    for p in (statik / "ghidra_imza_isleme.json", statik / "ghidra_output" / "imza_isleme.json"):
        if p.is_file():
            return p
    return None


def kanit_denetle(hedef: Path, kol: str) -> dict:
    """Koşunun kendi denetimi: bayrak gerçekten uygulandı mı (geçişin kendi raporundan).

    Açık kolda rapor, ``gecis`` bölümü ve içinde kolun politika adı (ve ek alanların karşılığı)
    olmalı; tablo kolu açıksa ``tablo`` bölümü; bayrak kapalı kolda rapor OLMAMALI.
    """
    ayar = KOLLAR[kol]
    statik = sorted((Path(hedef) / "ws").glob("workspaces/*/*/static"))
    if len(statik) != 1:
        return {"tamam": False, "neden": f"statik_dizini_{len(statik)}", "kol": kol}
    rp = imza_raporu_yolu(statik[0])
    r = _json(rp) if rp else None
    acik = ayar.get("imza_isleme") == "acik"
    tablo = bool(ayar.get("imza_tablosu_ghidra"))
    nedenler = []
    if not acik and not tablo:
        if r is not None:
            nedenler.append("bayrak_kapali_ama_rapor_var")
    elif r is None:
        nedenler.append("rapor_yok")
    else:
        g = r.get("gecis")
        if acik and not g:
            nedenler.append("gecis_yok")
        if not acik and g:
            nedenler.append("gecis_beklenmiyordu")
        if g:
            for alan, karsilik in RAPOR_KARSILIGI.items():
                if alan in ayar and g.get(karsilik) != ayar[alan]:
                    nedenler.append(f"{karsilik}_farkli:{g.get(karsilik)!r}")
        if tablo != ("tablo" in r):
            nedenler.append("tablo_beklenmiyordu" if not tablo else "tablo_yok")
    return {"tamam": not nedenler, "neden": nedenler, "kol": kol,
            "rapor": str(rp) if rp else None,
            "politika": ((r or {}).get("gecis") or {}).get("politika")}


def kosu_sonu(kod: int | None, hedef: Path, kol: str, bitti: str = "BITTI") -> tuple[str, dict | None]:
    """Alt sürecin çıkış kodundan (None: zaman aşımı) koşunun durumu + kendi denetimi.

    Ürün ``tamam`` / ``kismi`` dese bile kanıt yoksa durum ``bayrak_uygulanmadi`` olur ve
    ``BITTI`` yazılmaz (``urun_kos.main`` bu koşuyu bitmeyen sayar: çıkış kodu ≠ 0).
    """
    if kod is None:
        durum = "zaman_asimi"
    else:
        durum = {0: "tamam", 3: "kismi",
                 BAYRAK_UYGULANMADI_KODU: BAYRAK_UYGULANMADI}.get(kod, f"cikis_{kod}")
    kanit = None
    if durum in ("tamam", "kismi"):
        kanit = kanit_denetle(hedef, kol)
        (Path(hedef) / KANIT_DOSYASI).write_text(json.dumps(kanit, ensure_ascii=False, indent=1) + "\n",
                                                 encoding="utf-8")
        if not kanit["tamam"]:
            durum = BAYRAK_UYGULANMADI
    if durum in ("tamam", "kismi"):
        (Path(hedef) / bitti).write_text("0\n" if durum == "tamam" else "3\n", encoding="utf-8")
    return durum, kanit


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
        komut = [sys.executable, str(Path(__file__).resolve()), "baslat", "--kol", args.kol,
                 "--ayar", str(hedef / AYAR_DOSYASI), "--",
                 "analyze", str(is_["girdi"]), "--skip-dynamic",
                 "--output-dir", str(hedef / "ws"), "--output", str(hedef / "out")]
        t0 = time.monotonic()
        with open(hedef / "kosu.log", "w", encoding="utf-8") as gunluk:
            # P0: cwd = koşu dizini (ağaç yalnız PYTHONPATH'te): pyghidra'nın sildiği cwd kaydı ağaç olamaz.
            surec = subprocess.Popen(komut, cwd=hedef, env=ortam, stdout=gunluk,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            try:
                kod = surec.wait(timeout=zaman_asimi)
            except subprocess.TimeoutExpired:
                os.killpg(surec.pid, signal.SIGKILL)
                surec.wait()
                kod = None
        durum, kanit = kosu_sonu(kod, hedef, args.kol, uk.BITTI)
        return {"anahtar": is_["anahtar"], "durum": durum, "sure_sn": round(time.monotonic() - t0, 1),
                "kol": args.kol, "kanit": kanit}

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
    _yaz(_ozet(args, f"esitlik_{args.ad}.json"), ozet, args.uzerine_yaz)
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
    cikti = cikti_koku(args.cikti) / "olcum" / args.ad
    if cikti.exists() and not args.uzerine_yaz:
        raise CiktiHatasi(f"ölçüm dizini var, üstüne yazılmadı (--uzerine-yaz): {cikti}")
    hedef_ozet = _ozet(args, f"derle_{args.ad}.json")
    if hedef_ozet.exists() and not args.uzerine_yaz:
        raise CiktiHatasi(f"dosya var, üstüne yazılmadı (--uzerine-yaz): {hedef_ozet}")
    cikti.mkdir(parents=True, exist_ok=True)
    # ALT: öntanım `urun`a döndü; GK-AS1 K2 ölçümü konak hedefliydi (açık)
    ns = argparse.Namespace(dosya_zaman_asimi=uo.D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN,
                            is_sayisi=min(4, uo.EN_COK_IS), hedef=uo.HEDEF_KONAK)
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
    _yaz(hedef_ozet, {"kok": str(args.kok), "ikili": toplam, "toplam": t}, args.uzerine_yaz)
    print("TOPLAM", t, flush=True)
    return 0


def komut_dosya_fark(args) -> int:
    """K'da geçip kolda düşen ve tersi (dosya dosya, nedeniyle)."""
    sonuc = {}
    for anahtar in (args.yalniz or S8):
        e = _etiket(anahtar).replace("/", "__")
        pa = cikti_koku(args.cikti) / "olcum" / args.a / "K2" / e / "dosyalar.jsonl"
        pb = cikti_koku(args.cikti) / "olcum" / args.b / "K2" / e / "dosyalar.jsonl"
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
    _yaz(_ozet(args, f"dosya_fark_{args.a}_{args.b}.json"), {"ikili": sonuc, "toplam": t}, args.uzerine_yaz)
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
    _yaz(_ozet(args, f"sayim_{args.ad}.json"), sonuc, args.uzerine_yaz)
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
        islev[m.group(1)] = {"tanim_n": tanim_param_n(c), "donus": tanim_donusu(c), "c": c}
    return islev, ad_adres


def tanim_donusu(c: str) -> str | None:
    """Decompile metnindeki tanım satırının dönüş tipi metni (``void``, ``undefined8``, ``char *``).

    İmza satırı, parametre listesinin açılan parantezinin bulunduğu satırdır; işlev adı (son
    belirteç) atılır. Bulunamazsa None.
    """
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
    if k < 0:
        return None
    satir = bas[bas.rfind("\n", 0, k) + 1:k].strip()
    parca = satir.rsplit(None, 1)
    if len(parca) != 2:
        return None
    return " ".join(parca[0].split())


def donus_void_mu(metin: str | None) -> bool | None:
    return None if metin is None else metin == "void"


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


_DWARF_NITELEYICI = ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                     "DW_TAG_restrict_type", "DW_TAG_atomic_type")
#: AArch64 LP64 işaretçi boyu (``DW_AT_byte_size`` yazılmamış işaretçi DIE'si için; ABI değeri).
ISARETCI_BOYU = 8


def _dwarf_dieleri(dsym: Path) -> dict[str, dict]:
    """``dwarfdump --debug-info`` → DIE ofseti → {tag, attr, cocuk, ust} (GK-AS0'ın ayrıştırması)."""
    import subprocess

    Y = _yokla()
    metin = subprocess.run(["/usr/bin/dwarfdump", "--debug-info", str(dsym)], capture_output=True,
                           text=True, check=True).stdout
    dieler: dict[str, dict] = {}
    yigin: list[tuple[int, str]] = []
    son = None
    for satir in metin.splitlines():
        m = Y._DIE.match(satir)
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
        a = Y._ATTR.match(satir)
        if a and son is not None:
            dieler[son]["attr"].setdefault(a.group(1), a.group(2))
    return dieler


def _ref(deger: str, uzay: str = "") -> tuple[str, str] | None:
    """DIE başvurusu → (uzay, ofset). ``<alt 0x…>``: dwz'nin ek dosyası (``alt``); öbürü aynı uzay."""
    s = deger.strip()
    if s.startswith("<alt"):
        m = re.match(r"<alt\s+(0x[0-9a-fA-F]+)>", s)
        return ("alt", "0x%08x" % int(m.group(1), 16)) if m else None
    try:
        return (uzay, "0x%08x" % int(s.split()[0], 16))
    except (ValueError, IndexError):
        return None


def _die(uzaylar: dict[str, dict], ref: tuple[str, str] | None) -> dict | None:
    if ref is None:
        return None
    return (uzaylar.get(ref[0]) or {}).get(ref[1])


def _tip_boyu(uzaylar: dict[str, dict], ref: tuple[str, str] | None, derinlik: int = 0) -> int | None:
    d = _die(uzaylar, ref)
    if d is None or derinlik > 16:
        return None
    if "DW_AT_byte_size" in d["attr"]:
        try:
            return int(d["attr"]["DW_AT_byte_size"].split()[0], 0)
        except ValueError:
            return None
    if d["tag"] in _DWARF_NITELEYICI and "DW_AT_type" in d["attr"]:
        return _tip_boyu(uzaylar, _ref(d["attr"]["DW_AT_type"], ref[0]), derinlik + 1)
    if d["tag"] in ("DW_TAG_pointer_type", "DW_TAG_reference_type"):
        return ISARETCI_BOYU
    return None


def donus_dieleri(dieler: dict[str, dict], alt: dict[str, dict] | None = None) -> dict[int, dict]:
    """Kod üreten (low_pc'li) her işlevin kaynaktaki dönüşü: adres → {ad, void, boy, tip}.

    ``DW_AT_type`` işlev DIE'sinde ya da ``DW_AT_abstract_origin`` / ``DW_AT_specification``
    zincirinde aranır (dwz'nin ek dosyası ``alt`` dahil); hiçbirinde yoksa kaynak dönüşü
    ``void``'dir. ``boy``: tipin bayt sayısı (typedef / niteleyici zinciri izlenir; çözülemezse —
    ör. ek dosya yoksa — None). Zincir ek dosyada kopuyorsa ``void`` iddia edilmez: ``bilinmiyor``.
    """
    uzaylar = {"": dieler, "alt": alt or {}}
    sonuc: dict[int, dict] = {}
    for off, d in dieler.items():
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attr"]:
            continue
        zincir = [d]
        refler: list[tuple[str, str]] = [("", off)]
        kopuk = False
        for _ in range(4):
            attr = zincir[-1]["attr"]
            sonraki = next((attr[a] for a in ("DW_AT_abstract_origin", "DW_AT_specification")
                            if a in attr), None)
            if sonraki is None:
                break
            ref = _ref(sonraki, refler[-1][0])
            dd = _die(uzaylar, ref)
            if dd is None:
                kopuk = True
                break
            zincir.append(dd)
            refler.append(ref)
        tip_i = next((i for i, z in enumerate(zincir) if "DW_AT_type" in z["attr"]), None)
        ad = next((z["attr"]["DW_AT_name"] for z in zincir if "DW_AT_name" in z["attr"]),
                  "?").strip('"')
        try:
            adres = int(d["attr"]["DW_AT_low_pc"].split()[0], 16)
        except ValueError:
            continue
        if tip_i is None:
            sonuc[adres] = ({"ad": ad, "void": None, "boy": None, "tip": "bilinmiyor"} if kopuk
                            else {"ad": ad, "void": True, "boy": None, "tip": "void"})
            continue
        # Tip başvurusunun uzayı: tipi taşıyan DIE'nin bulunduğu uzay.
        uzay = refler[tip_i][0]
        tip = zincir[tip_i]["attr"]["DW_AT_type"]
        m = re.search(r'"(.*)"', tip)
        sonuc[adres] = {"ad": ad, "void": False, "boy": _tip_boyu(uzaylar, _ref(tip, uzay)),
                        "tip": m.group(1) if m else "?"}
    return sonuc


def dwz_ek_dosyasi(dsym: Path) -> Path | None:
    """Debian dbgsym'in dwz ek dosyası (``usr/lib/debug/.dwz/<üçlü>/<paket>.debug``); tekse."""
    p = Path(dsym)
    kok = next((u for u in p.parents if u.name == ".build-id"), None)
    if kok is None:
        return None
    adaylar = sorted(kok.parent.glob(".dwz/*/*.debug"))
    return adaylar[0] if len(adaylar) == 1 else None


def dwarf_donusleri(dsym: Path) -> dict[int, dict]:
    ek = dwz_ek_dosyasi(dsym)
    return donus_dieleri(_dwarf_dieleri(dsym), _dwarf_dieleri(ek) if ek else None)


def _gecisler(a: dict, b: dict) -> dict:
    ortak = set(a) & set(b)
    return {"ortak": len(ortak), "yalniz_K": len(set(a) - set(b)), "yalniz_kol": len(set(b) - set(a)),
            "dogru_to_yanlis": sum(1 for x in ortak if a[x] == "dogru" and b[x] != "dogru"),
            "yanlis_to_dogru": sum(1 for x in ortak if a[x] != "dogru" and b[x] == "dogru")}


def donus_sinifi(tanim_void: bool, kaynak_void: bool) -> str:
    """``dogru``; ``fazla`` (tanım değer döndürüyor, kaynak ``void``); ``eksik`` (tanım ``void``)."""
    if tanim_void == kaynak_void:
        return "dogru"
    return "eksik" if tanim_void else "fazla"


def dogruluk(gercek_dosya: Path, kollar: dict[str, Path], elf: bool,
             karsi: list[tuple[str, str]] | None = None) -> dict:
    """Tanım, çağrı noktası ve (GK-AS2) dönüş düzeyinde doğruluk; ``karsi`` çiftlerinin geçişleri.

    Dönüş düzeyi: tanım satırının dönüşü ``void`` mu ↔ DWARF'ta dönüş tipi var mı
    (``donus_sinifi``). ``karsi`` verilmezse ilk kola göre her kol (``<düzey>_K_karsi``); verilirse
    ``A:B`` çifti için B'de ``<düzey>_karsi_A``.
    """
    Y = _yokla()
    gercek_ham = Y.dwarf_islevleri(gercek_dosya)
    donus_ham = dwarf_donusleri(gercek_dosya)
    ilk = next(iter(kollar))
    k_islev, _ = kol_verisi(kollar[ilk])
    adresler = {int(a, 16) for a in k_islev}
    # Ofset: Ghidra'nın ELF PIE taban adresi (0x100000) ya da 0; çok eşleşen seçilir.
    ofset = max((0, 0x100000), key=lambda o: sum(1 for a in gercek_ham if a + o in adresler))
    gercek = {a + ofset: g for a, g in gercek_ham.items()}
    donus_g = {a + ofset: g for a, g in donus_ham.items()}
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
        donus = collections.Counter()
        donus_k: dict[str, str] = {}
        for adres, x in islev.items():
            g = gercek.get(int(adres, 16))
            if g is None or g["derleyici_uretimi"]:
                continue
            dg = donus_g.get(int(adres, 16))
            dv = donus_void_mu(x["donus"])
            if dg is not None and dg["void"] is not None and dv is not None:
                s = donus_sinifi(dv, dg["void"])
                donus[s] += 1
                donus_k[adres] = s
            if g["varargs"] or x["tanim_n"] is None:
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
        kayitlar[kol] = {"cagri": kayit, "tanim": tanim_k, "donus": donus_k}
        t = lambda c: {"dogru": c["dogru"], "fazla": c["fazla"], "eksik": c["eksik"],  # noqa: E731
                       "olculen": sum(c.values())}
        sonuc["kollar"][kol] = {"tanim": t(tanim), "cagri_noktasi": t(cagri), "donus": t(donus),
                                "atlanan": dict(atlanan)}
    ciftler = list(karsi) if karsi else [(ilk, k) for k in kollar if k != ilk]
    for a_kol, b_kol in ciftler:
        alan = "K_karsi" if not karsi else f"karsi_{a_kol}"
        for duzey in ("cagri", "tanim", "donus"):
            sonuc["kollar"][b_kol][f"{duzey}_{alan}"] = _gecisler(kayitlar[a_kol][duzey],
                                                                 kayitlar[b_kol][duzey])
    return sonuc


def komut_dogruluk(args) -> int:
    kollar = {}
    for k in args.kol:
        ad, yol = k.split("=", 1)
        st = sorted(Path(yol).glob("ws/workspaces/*/*/static"))
        if len(st) != 1:
            raise SystemExit(f"{yol}: tek çalışma alanı yok")
        kollar[ad] = st[0]
    karsi = [tuple(x.split(":", 1)) for x in args.karsi]
    s = dogruluk(args.gercek, kollar, args.elf, karsi or None)
    _yaz(_ozet(args, f"dogruluk_{args.ad}.json"), s, args.uzerine_yaz)
    for kol, v in s["kollar"].items():
        print(kol, json.dumps({x: y for x, y in v.items() if x != "atlanan"}, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# void_donus (GK-AS2 Y3): ``void`` engeline takılan işlevlerin kaynaktaki gerçek dönüşü
# ---------------------------------------------------------------------------
S8_DEBIAN = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree",
             "debian/sqlite3/sqlite3", "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd")


def void_donus_ikili(liste: list[dict], fonk_adresleri: set[int], donus_ham: dict[int, dict],
                     uretim_ham: set[int]) -> dict:
    """Bir ikilinin ``void`` engeli işlevleri (geçiş raporundan) ↔ kaynaktaki dönüş (dbgsym).

    Sınıflar: ``kaynak_void`` (DWARF'ta dönüş tipi yok), ``deger`` (boyuna göre ayrıca),
    ``dwarf_yok`` (adreste kod üreten DWARF işlevi yok), ``derleyici_uretimi_{void,deger}`` (GCC
    klonu; dönüşü kaynağınkinden farklı olabilir, ayrı sayılır). ``okuma_kaynak``: çağıranların
    okuduğu en geniş boy ↔ kaynak boyu. İşlenmeyen (``islenmez``) işlevler sayılmaz.
    """
    ofset = max((0, 0x100000), key=lambda o: sum(1 for a in donus_ham if a + o in fonk_adresleri))
    donus = {a + ofset: g for a, g in donus_ham.items()}
    uretim = {a + ofset for a in uretim_ham}
    sinif = collections.Counter()
    boy = collections.Counter()
    okuma_kaynak = collections.Counter()
    satirlar = []
    for x in liste:
        if x.get("eylem") == K.EYLEM_ISLENMEZ:
            continue
        a = int(x["adres"], 16)
        g = donus.get(a)
        if g is None:
            s = "dwarf_yok"
        elif g["void"] is None:
            s = "dwarf_zinciri_kopuk"
        elif a in uretim:
            s = "derleyici_uretimi_" + ("void" if g["void"] else "deger")
        elif g["void"]:
            s = "kaynak_void"
        else:
            s = "deger"
            boy[str(g["boy"])] += 1
            okuma_kaynak[f"oku{max(x.get('okuma_boylari') or [0])}_kaynak{g['boy']}"] += 1
        sinif[s] += 1
        satirlar.append({"adres": x["adres"], "sinif": s, "okuma_boylari": x.get("okuma_boylari"),
                         "kaynak_boy": (g or {}).get("boy")})
    return {"ofset": hex(ofset), "void_engeli": len(satirlar), "sinif": dict(sorted(sinif.items())),
            "deger_boy": dict(sorted(boy.items())), "okuma_kaynak": dict(sorted(okuma_kaynak.items())),
            "satirlar": satirlar}


def _derleyici_simgeleri_ham(dosya: Path) -> set[int]:
    return _derleyici_simgeleri(dosya, 0)


def komut_void_donus(args) -> int:
    esleme = _json(DBGSYM_ESLEME)
    sonuc, toplam = {}, collections.Counter()
    boy_t, ok_t = collections.Counter(), collections.Counter()
    for anahtar in (args.yalniz or S8_DEBIAN):
        st = _statik_dizin(args.kok, anahtar)
        if st is None or anahtar not in esleme:
            print("girdi yok:", anahtar, flush=True)
            continue
        rp = imza_raporu_yolu(st)
        if rp is None:
            raise SystemExit(f"{anahtar}: geçiş raporu yok (bayrak uygulanmamış koşu)")
        liste = (_json(rp).get("gecis") or {}).get("void_engeli_islevler")
        if liste is None:
            raise SystemExit(f"{anahtar}: raporda void_engeli_islevler yok (GK-AS2 öncesi ürün)")
        dbg = Path(esleme[anahtar]["debug"])
        fonk = {int(f["address"], 16) for f in _json(st / "ghidra_functions.json")["functions"]}
        r = void_donus_ikili(liste, fonk, dwarf_donusleri(dbg), _derleyici_simgeleri_ham(dbg))
        sonuc[anahtar] = r
        toplam.update(r["sinif"])
        boy_t.update(r["deger_boy"])
        ok_t.update(r["okuma_kaynak"])
        print(anahtar, r["void_engeli"], r["sinif"], r["deger_boy"], flush=True)
    t = {"void_engeli": sum(v["void_engeli"] for v in sonuc.values()), "sinif": dict(sorted(toplam.items())),
         "deger_boy": dict(sorted(boy_t.items())), "okuma_kaynak": dict(sorted(ok_t.items()))}
    _yaz(_ozet(args, f"void_donus_{args.ad}.json"), {"kok": str(args.kok), "ikili": sonuc, "toplam": t},
         args.uzerine_yaz)
    print("TOPLAM", json.dumps(t, ensure_ascii=False))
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
    _yaz(_ozet(args, f"ad_{args.ad}.json"), {"ikili": s, "toplam": t}, args.uzerine_yaz)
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
    _yaz(_ozet(args, f"stack_chk_{args.ad}.json"), sonuc, args.uzerine_yaz)
    print(sonuc)
    return 0


def komut_dogruluk_topla(args) -> int:
    """``ozet/dogruluk_<ad>__*.json``'ları kol kol toplar (ikili başına satır + toplam)."""
    satir, toplam = {}, {}
    for p in sorted((cikti_koku(args.cikti) / "ozet").glob(f"dogruluk_{args.ad}__*.json")):
        d = _json(p)
        ikili = p.stem.split("__", 1)[1]
        satir[ikili] = {}
        for kol, v in d["kollar"].items():
            s = {"tanim": v["tanim"], "cagri": v["cagri_noktasi"]}
            if "donus" in v:
                s["donus"] = v["donus"]
            for alan, deger in v.items():
                if "_karsi" in alan and isinstance(deger, dict):
                    s[alan.replace("_K_karsi", "_gecis")] = {
                        x: deger[x] for x in ("dogru_to_yanlis", "yanlis_to_dogru")}
            satir[ikili][kol] = s
            t = toplam.setdefault(kol, {})
            for alan, deger in s.items():
                tt = t.setdefault(alan, {})
                for x, y in deger.items():
                    tt[x] = tt.get(x, 0) + y
    _yaz(_ozet(args, f"dogruluk_{args.ad}_toplam.json"), {"ikili": satir, "toplam": toplam}, args.uzerine_yaz)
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
    _yaz(_ozet(args, f"govde_{args.ad}.json"), sonuc, args.uzerine_yaz)
    for k, v in sonuc.items():
        print(k, v)
    return 0


#: Dosya yazan alt komutlar: hepsi ``--cikti`` (zorunlu) ve ``--uzerine-yaz`` alır.
YAZAN_KOMUTLAR: tuple[str, ...] = ("benzetim", "esitlik", "derle", "sayim", "dogruluk", "ad",
                                   "dogruluk_topla", "govde", "stack_chk", "dosya_fark", "void_donus")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    alt_p: dict[str, argparse.ArgumentParser] = {}
    alt_p["benzetim"] = alt.add_parser("benzetim")
    p = alt.add_parser("kos")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("--kok", required=True, type=Path)
    p.add_argument("--zaman-asimi", type=int, default=1800)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("baslat")
    p.add_argument("--kol", required=True, choices=sorted(KOLLAR))
    p.add_argument("--ayar", type=Path, default=None,
                   help="kolun ayar dosyasının yazılacağı yol (bayraklı kolda zorunlu)")
    p.add_argument("geri", nargs=argparse.REMAINDER)
    p = alt_p["esitlik"] = alt.add_parser("esitlik")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    for ad in ("derle", "sayim"):
        p = alt_p[ad] = alt.add_parser(ad)
        p.add_argument("--kok", required=True, type=Path)
        p.add_argument("--ad", required=True)
        p.add_argument("--yalniz", action="append", default=[])
    p = alt_p["dogruluk"] = alt.add_parser("dogruluk")
    p.add_argument("--gercek", required=True, type=Path, help="dSYM ya da ELF .debug dosyası")
    p.add_argument("--kol", action="append", required=True, help="AD=<ikili koşu dizini>; ilki K")
    p.add_argument("--karsi", action="append", default=[],
                   help="A:B — A koluna göre B'nin geçişleri (öntanım: ilk kola göre her kol)")
    p.add_argument("--ad", required=True)
    p.add_argument("--elf", action="store_true")
    p = alt_p["ad"] = alt.add_parser("ad")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt_p["dogruluk_topla"] = alt.add_parser("dogruluk_topla")
    p.add_argument("--ad", required=True)
    p = alt_p["govde"] = alt.add_parser("govde")
    p.add_argument("--a", required=True, type=Path)
    p.add_argument("--b", required=True, type=Path)
    p.add_argument("--ad", required=True)
    p = alt_p["stack_chk"] = alt.add_parser("stack_chk")
    p.add_argument("--kol", action="append", required=True, help="AD=<S8 kökü>")
    p.add_argument("--ad", required=True)
    p = alt_p["dosya_fark"] = alt.add_parser("dosya_fark")
    p.add_argument("--a", required=True)
    p.add_argument("--b", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    p = alt_p["void_donus"] = alt.add_parser("void_donus")
    p.add_argument("--kok", required=True, type=Path, help="bayraklı kolun S8 kökü (geçiş raporu)")
    p.add_argument("--ad", required=True)
    p.add_argument("--yalniz", action="append", default=[])
    for ad in YAZAN_KOMUTLAR:
        alt_p[ad].add_argument("--cikti", required=True, type=Path,
                               help="çıktı kökü (özetler <kök>/ozet/, ara ürün <kök>/olcum/)")
        alt_p[ad].add_argument("--uzerine-yaz", action="store_true",
                               help="var olan çıktı dosyasının üstüne yaz")
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if args.komut == "baslat" and args.geri and args.geri[0] == "--":
        args.geri = args.geri[1:]
    return {"benzetim": komut_benzetim, "kos": komut_kos, "baslat": komut_baslat,
            "esitlik": komut_esitlik, "derle": komut_derle, "sayim": komut_sayim,
            "dosya_fark": komut_dosya_fark, "dogruluk": komut_dogruluk, "ad": komut_ad,
            "stack_chk": komut_stack_chk, "govde": komut_govde,
            "dogruluk_topla": komut_dogruluk_topla, "void_donus": komut_void_donus}[args.komut](args)


if __name__ == "__main__":
    sys.exit(main())
