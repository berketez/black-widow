#!/usr/bin/env python3
"""K-E ölçümleri: Ghidra'nın kısmi erişim yazımı (``x._O_S_``) — sayım, yeniden oynatma, derleme.

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/KE.md``; ön kayıt ``gerikurma/K-E_on_kayit.md``.

Alt komutlar (girdi kökleri salt okunur; çıktı kökü girdiden ayrı ve dışında olmalı):

* ``say --taban <S8 kök> --cikti <json>``: ``out/src`` metninde geçiş sayımı (dosya / işlev, boy,
  sol / sağ değer, tabanın türü, O + S ≤ taban boyu). Kod değişmez; yalnız okur.
* ``yeniden --taban <S8 kök> --hedef <kök> --kip donusum|kismi|kismi2 [--yalniz a]``: ürün adımının
  Ghidra'sız yeniden oynatması (GK-M2 düzeni): ``out/src`` ve ``static`` APFS klonuyla hedefe,
  ``geri_kurma.agaci_yaz`` ile aynı ``birim.yaz`` çağrısı. ``kismi`` kipi ``DonusumAyari``'na
  ``kismi="acik"`` verir (yalnız yamalı ``birim.py``'de var; ``--kod`` ile yamalı ağacın kökü).
* ``derle --kok <yeniden kökü> --cikti <dizin> [--yalniz a]``: ürünün ``compile_commands.json``
  komutları ``-c`` → ``-fsyntax-only`` + ölçüm aracının tanı bayrakları; dosya başına geçti / kaldı,
  ilk hata sınıfı, ``uye_erisimi_tip`` sayısı, kısmi erişim satırındaki hata sayısı.

Hiçbir hedef ikili çalıştırılmaz; derleyici yalnız ``-fsyntax-only``.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import re
import resource
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(os.environ.get("KE_KOD_KOKU") or Path(__file__).resolve().parents[3])
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import donusum as DN  # noqa: E402
from karadul.reconstruction.gerikurma import kismi_erisim as KE  # noqa: E402

_DER = Path(__file__).resolve().parent / "derlenebilirlik.py"
_spec = importlib.util.spec_from_file_location("ke_derlenebilirlik", _DER)
D = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = D
assert _spec.loader is not None
_spec.loader.exec_module(D)

S8 = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree", "debian/sqlite3/sqlite3",
      "debian/htop/htop", "debian/tmux/tmux", "debian/zstd/zstd", "mac/tmux")
IS_SAYISI = D.ONTANIM_IS
DOSYA_SURESI_SN = D.ONTANIM_DOSYA_ZAMAN_ASIMI_SN
SINIF = "uye_erisimi_tip"

#: Sayım için taban tipi boyu (bayt); yalnız keşif (ürün kodu ``_Static_assert`` ile denetler).
_TIP_BOYU = {
    **{t: 1 for t in ("uint8_t", "int8_t", "char", "uchar", "byte", "undefined1", "undefined", "bool",
                      "unsigned char", "signed char")},
    **{t: 2 for t in ("uint16_t", "int16_t", "short", "ushort", "undefined2", "unsigned short")},
    **{t: 4 for t in ("uint32_t", "int32_t", "int", "uint", "undefined4", "float", "unsigned int")},
    **{t: 8 for t in ("uint64_t", "int64_t", "long", "ulong", "undefined8", "double", "size_t", "longlong",
                      "ulonglong", "unsigned long", "long long", "unsigned long long")},
}
_BILDIRIM = r"(?m)^\s*(?P<tip>[A-Za-z_][\w ]*?)\s*(?P<yildiz>\*+)?\s*\b{ad}\b\s*(?:\[\s*(?P<n>0x[0-9a-fA-F]+|\d+)\s*\])?\s*;"


def proje_dizini(kok: Path, a: str) -> Path:
    return kok / a / "out" / "src"


def _islev_adi(metin: str, bas: int) -> str:
    m = re.search(r"([A-Za-z_]\w*)\s*\([^;{]*\)\s*$", metin[:bas].rstrip()[-400:], re.S)
    return m.group(1) if m else "?"


def _taban_boyu(govde: str, ad: str) -> tuple[str, int | None]:
    m = re.search(_BILDIRIM.format(ad=re.escape(ad)), govde)
    if not m:
        return "bildirim_yok", None
    if m["yildiz"]:
        return "isaretci", 8
    tip = " ".join(m["tip"].split())
    b = _TIP_BOYU.get(tip)
    n = int(m["n"], 0) if m["n"] else None
    if b is None:
        return "tip_bilinmiyor", None
    return ("dizi" if n else "tekil"), (b * n if n else b)


def say(taban: Path, cikti: Path) -> dict:
    sonuc: dict = {"taban": str(taban), "ikili": {}}
    toplam: collections.Counter = collections.Counter()
    for a in S8:
        proje = proje_dizini(taban, a)
        sy: collections.Counter = collections.Counter()
        dosyalar: dict[str, dict] = {}
        for yol in sorted((proje / "src").rglob("*.c")):
            metin = yol.read_text(encoding="utf-8", errors="replace")
            if "._" not in metin:
                continue
            maske = DN.kod_maskesi(metin)
            siteler = KE.bul(metin, maske, int128=True)
            if not siteler:
                continue
            islevler = DN.islevleri_bul(metin, maske)
            d = dosyalar.setdefault(str(yol.relative_to(proje)), {"gecis": 0, "islev": set()})
            for s in siteler:
                d["gecis"] += 1
                isl = next((f for f in islevler if f.govde <= s.nokta <= f.son), None)
                d["islev"].add(_islev_adi(metin, isl.govde) if isl else "?")
                sy["gecis"] += 1
                sy[f"durum:{s.durum}"] += 1
                sy[f"yer:{s.yer}"] += 1
                sy[f"boy:{s.boy}"] += 1
                if not s.taban:
                    sy["taban:ifade"] += 1
                    continue
                ad = re.match(r"[A-Za-z_]\w*", s.taban).group(0)
                zincir = s.taban != ad
                if isl is None:
                    sy["taban:islev_disi"] += 1
                    continue
                if ad in isl.yereller or ad in isl.yerel_diziler:
                    govde = metin[isl.bas:isl.son]
                    basligi = metin[isl.bas:isl.govde]
                    tur = "parametre" if re.search(rf"\b{re.escape(ad)}\b", basligi) else "yerel"
                else:
                    govde, tur = "", "kuresel_ya_da_bilinmeyen"
                sy[f"taban:{tur}{'_zincir' if zincir else ''}"] += 1
                if zincir or not govde:
                    sy["boy_denetimi:bilinmiyor"] += 1
                    continue
                bicim, boy = _taban_boyu(govde, ad)
                sy[f"taban_bicim:{bicim}"] += 1
                if boy is None:
                    sy["boy_denetimi:bilinmiyor"] += 1
                else:
                    sy[f"taban_boyu:{boy}"] += 1
                    sy["boy_denetimi:" + ("sigar" if s.ofset + s.boy <= boy else "asar")] += 1
        sy["dosya"] = len(dosyalar)
        sy["islev"] = sum(len(d["islev"]) for d in dosyalar.values())
        toplam.update(sy)
        sonuc["ikili"][a] = {"sayac": dict(sorted(sy.items())),
                             "dosyalar": {k: {"gecis": v["gecis"], "islev": sorted(v["islev"])}
                                          for k, v in sorted(dosyalar.items())}}
    sonuc["toplam"] = dict(sorted(toplam.items()))
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return sonuc


def _agac(kok: Path, dislanan: str | None) -> str:
    h = hashlib.sha256()
    for p in sorted(kok.rglob("*")):
        r = p.relative_to(kok)
        if dislanan and r.parts and r.parts[0] == dislanan:
            continue
        if p.is_file():
            h.update(str(r).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def _cikti_denetle(girdi: Path, cikti: Path) -> None:
    g, c = girdi.resolve(), cikti.resolve()
    if c == g or g in c.parents or c in g.parents:
        raise SystemExit(f"çıktı kökü girdi kökünden ayrı ve dışında olmalı: {c} ↔ {g}")


def yeniden(taban: Path, hedef: Path, kip: str, a: str) -> dict:
    from karadul.reconstruction.gerikurma import birim as BR
    _cikti_denetle(taban, hedef)
    statik = sorted((taban / a).glob("ws/workspaces/*/*/static"))
    assert len(statik) == 1, a
    h = hedef / a
    hs = h / "ws" / "workspaces" / "x" / "1" / "static"
    if not (h / "out" / "src").exists():
        (h / "out").mkdir(parents=True, exist_ok=True)
        hs.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(taban / a / "out" / "src"), str(h / "out" / "src")], check=True)
        subprocess.run(["/bin/cp", "-c", "-R", str(statik[0]), str(hs)], check=True)
    proje = h / "out" / "src"
    once = _agac(proje, BR.DIZIN)
    t0 = time.monotonic()
    if kip == "donusum":
        ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul())
    elif kip == "kismi":
        ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul(), kismi=DN.KISMI_ACIK)
    elif kip == "kismi2":      # K-E3
        ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul(), kismi=DN.KISMI_ACIK2)
    else:
        raise SystemExit(f"bilinmeyen kip {kip}")
    kayit = BR.yaz(proje, BR.girdi_oku(proje, hs), ayar)
    d = kayit.get("donusum") or {}
    sonuc = {"ikili": a, "kip": kip, "birim": kayit["birim_sayisi"], "sure_sn": round(time.monotonic() - t0, 2),
             "maxrss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20, 1),
             "src_esit": once == _agac(proje, BR.DIZIN) == _agac(taban / a / "out" / "src", BR.DIZIN),
             "geri_kurma_ozeti": _agac(proje / BR.DIZIN, None), "birim_py": BR.__file__,
             "donusum": {k: v for k, v in d.items() if k not in ("birimler", "ilk_gecis", "reddedilen")}}
    return sonuc


def _derle_tek(proje: Path, kayit: dict, siteli: dict[str, set[int]]) -> dict:
    arg = list(kayit["arguments"])
    i = arg.index("-c")
    arg[i] = "-fsyntax-only"
    dosya = arg[-1]
    arg = arg[:-1] + list(D.TANI_BAYRAKLARI) + [dosya]
    arg[0] = "/usr/bin/clang"
    birim = dosya[len("geri_kurma/birim/"):] if dosya.startswith("geri_kurma/birim/") else dosya
    try:
        s = subprocess.run(arg, cwd=str(proje), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=DOSYA_SURESI_SN, check=False)
        kod, cikti = s.returncode, s.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        kod, cikti = None, ""
    hatalar = [h for h in D._tanilari_ayir(cikti, proje / dosya, proje) if h["yer"] == "kendi"
               or h["yer"] == "komut"]
    siniflar = [D._sinif(h["ileti"], h["kategori"]) for h in hatalar]
    satirlar = siteli.get(birim, set())
    return {"birim": birim, "kopya": dosya != birim, "gecti": kod == 0, "zaman_asimi": kod is None,
            "hata": len(hatalar), "ilk": siniflar[0] if siniflar else None,
            "uye": sum(1 for c in siniflar if c == SINIF),
            "site_satirinda": sum(1 for h in hatalar if h["satir"] in satirlar),
            "hepsi_site_satirinda": bool(hatalar) and all(h["satir"] in satirlar for h in hatalar)}


def derle(kok: Path, a: str, taban: Path | None, cikti: Path) -> dict:
    proje = proje_dizini(kok, a)
    komutlar = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))
    komutlar = [k for k in komutlar if k["file"].endswith(".c") and "/veri/" not in k["file"]]
    siteli: dict[str, set[int]] = {}
    kaynak = proje_dizini(taban, a) if taban else proje
    for k in komutlar:
        f = k["file"]
        b = f[len("geri_kurma/birim/"):] if f.startswith("geri_kurma/birim/") else f
        metin = (kaynak / b).read_text(encoding="utf-8", errors="replace")
        satirlar = {s.satir for s in KE.bul(metin, DN.kod_maskesi(metin), True)} if "._" in metin else set()
        if satirlar:
            siteli[b] = satirlar
    with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as h:
        sonuc = list(h.map(lambda k: _derle_tek(proje, k, siteli), komutlar))
    cikti.mkdir(parents=True, exist_ok=True)
    with (cikti / f"{a.replace('/', '__')}.jsonl").open("w", encoding="utf-8") as f:
        for r in sorted(sonuc, key=lambda r: r["birim"]):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    ozet = {"ikili": a, "dosya": len(sonuc), "gecen": sum(r["gecti"] for r in sonuc),
            "zaman_asimi": sum(r["zaman_asimi"] for r in sonuc),
            "hata": sum(r["hata"] for r in sonuc), "uye_erisimi_tip": sum(r["uye"] for r in sonuc),
            "siteli_dosya": len(siteli),
            "siteli_kalan": sum(1 for r in sonuc if r["birim"] in siteli and not r["gecti"]),
            "ilk_uye_siteli": sum(1 for r in sonuc if r["birim"] in siteli and r["ilk"] == SINIF),
            "hepsi_site_satirinda": sum(1 for r in sonuc if r["hepsi_site_satirinda"]),
            "kopya": sum(r["kopya"] for r in sonuc)}
    return ozet


# ---------------------------------------------------------------------------
# K2 örneklemi ve N1 (bilerek yanlış ofsetli mutant)
# ---------------------------------------------------------------------------
KUME_YENI = "kismi_yeni"
KUME_N1 = "n1_mutant"
N1_TOHUM = "ke-n1-20261207"
N1_EN_AZ = 8
#: Çevrilmiş ifadedeki (boy denetimi, ofset) çifti: ``kismi_erisim.ifade``'nin biçimi.
_CEVRILMIS_RE = re.compile(r"_Static_assert\(sizeof\((?P<taban>[^;]*?)\) >= (?P<son>\d+), "
                           + re.escape(KE.ASSERT_ILETISI) + r"\); typedef (?P<tip>[^;]*?) __attribute__"
                           r"[^;]*; \([^;]*\)\(\(unsigned char \*\)&\((?P=taban)\) \+ (?P<o>\d+)\); \}\)\)")
_TIP_BOY = {"signed char": 1, "short": 2, "int": 4, "long long": 8, "__int128": 16,
             "unsigned char": 1, "unsigned short": 2, "unsigned int": 4, "unsigned long long": 8, "unsigned __int128": 16}


def _jsonl(yol: Path) -> dict[str, dict]:
    return {r["birim"]: r for r in (json.loads(x) for x in yol.read_text(encoding="utf-8").splitlines() if x.strip())}


def n1_mutant(metin: str, sira: int, o_yeni: int) -> str:
    """``sira``'ncı çevrilmiş ifadenin ofsetini ``o_yeni`` yapar (boy denetimi de ona göre); başka değişiklik yok."""
    m = list(_CEVRILMIS_RE.finditer(metin))[sira]
    s = _TIP_BOY[m["tip"]]
    yeni = (m.group(0).replace(f"sizeof({m['taban']}) >= {m['son']},", f"sizeof({m['taban']}) >= {o_yeni + s},", 1)
            .replace(f"&({m['taban']}) + {m['o']}); }}))", f"&({m['taban']}) + {o_yeni}); }}))", 1))
    assert yeni != m.group(0)
    return metin[:m.start()] + yeni + metin[m.end():]


def aday(acik: Path, kapali_derle: Path, acik_derle: Path, s8_taban: Path, kok: Path, cikti: Path) -> dict:
    import random
    DO = _betik_yukle("donusum_olc")
    K2, CK, UO = DO._k2_betigi(), DO._betik("cift_kumesi"), DO.UO
    from karadul.reconstruction.gerikurma import birim as BR
    _cikti_denetle(s8_taban, kok)
    etiket = {v: k for k, v in UO.S8_ANAHTARLARI.items()}
    kayitlar: list[dict] = []
    n1_aday: list[tuple] = []
    sayac: dict = {}
    for a in S8:
        k0, k1 = _jsonl(kapali_derle / f"{a.replace('/', '__')}.jsonl"), _jsonl(acik_derle / f"{a.replace('/', '__')}.jsonl")
        yeni = sorted(b for b, r in k1.items() if r["gecti"] and not k0[b]["gecti"])
        dusen = sorted(b for b, r in k1.items() if not r["gecti"] and k0[b]["gecti"])
        sayac[a] = {"yeni": len(yeni), "dusen": len(dusen)}
        if not yeni:
            continue
        e = etiket[a]
        c = DO.Cikti(e, s8_taban, K2)
        proje = proje_dizini(acik, a)
        for b in yeni:
            kaynak = proje / BR.kopya_yolu(b)
            metin = kaynak.read_text(encoding="utf-8")
            n_cev = len(_CEVRILMIS_RE.findall(metin))
            onsoz = proje / BR.onsoz_yolu(b)
            d = DO.birimi_derle(CK, K2, c, kok, KUME_YENI, b, kaynak, onsoz, ("k2",))
            for ad, adres, boyut in c.basliklar.get(b, []):
                kayitlar.append({"kume": KUME_YENI, "cikti": e, "dosya": b, "islev": ad, "adres": f"{adres:x}",
                                 "boyut": boyut, "nesne_k2": d["nesne"].get("k2"), "derleme_hatasi": d["hata"],
                                 "donusum": n_cev, "dallar": [KE.KISMI_KURAL] if n_cev else []})
                if n_cev:
                    n1_aday.append((e, b, ad, adres, boyut, kaynak, onsoz, n_cev))
    # N1: tohumlu sıra; her işlevde tek geçiş; en az N1_EN_AZ mutant (işlev azsa işlev başına birden çok geçiş)
    rnd = random.Random(N1_TOHUM)
    sira = sorted(n1_aday, key=lambda t: (t[0], t[1], t[2]))
    rnd.shuffle(sira)
    adaylar = [(tur, t) for tur in range(4) for t in sira if tur < t[7]]
    n1: list[dict] = []
    for tur, (e, b, ad, adres, boyut, kaynak, onsoz, n_cev) in adaylar:
        if len(n1) >= N1_EN_AZ:
            break
        metin = kaynak.read_text(encoding="utf-8")
        secim = sorted(range(n_cev), key=lambda i: random.Random(f"{N1_TOHUM}:{b}:{i}").random())[tur]
        m = list(_CEVRILMIS_RE.finditer(metin))[secim]
        o, s = int(m["o"]), _TIP_BOY[m["tip"]]
        c = DO.Cikti(e, s8_taban, K2)
        for o2 in (o + s, o - s, o + 1, o - 1):
            if o2 < 0:
                continue
            yol = kok / KUME_N1 / f"{tur}_{o2}" / e.replace("/", "__") / b
            yol.parent.mkdir(parents=True, exist_ok=True)
            yol.write_text(n1_mutant(metin, secim, o2), encoding="utf-8")
            d = DO.birimi_derle(CK, K2, c, kok, f"{KUME_N1}_{tur}_{o2}", b, yol, onsoz, ("k2",))
            if d["nesne"].get("k2"):
                n1.append({"kume": KUME_N1, "cikti": e, "dosya": b, "islev": ad, "adres": f"{adres:x}",
                           "boyut": boyut, "nesne_k2": d["nesne"]["k2"], "derleme_hatasi": {},
                           "donusum": n_cev, "zorlanan": f"gecis {secim}: O {o} -> {o2} (S {s}, taban {m['taban']})",
                           "dallar": [KE.KISMI_KURAL]})
                break
    ozet = {"sayac": sayac, "yeni_islev": len(kayitlar),
            "yeni_derlenen_k2": sum(1 for k in kayitlar if k["nesne_k2"]), "n1": len(n1),
            "n1_liste": [k["zorlanan"] + f" | {k['cikti']} {k['islev']}" for k in n1],
            "kayitlar": kayitlar + n1}
    cikti.parent.mkdir(parents=True, exist_ok=True)
    cikti.write_text(json.dumps(ozet, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return ozet


def kol(kapali: Path, kapali_derle: Path, hedef: Path, a: str) -> dict:
    """Ölçüm kolu (ürünün birim / kapı / geri alma yolundan bağımsız): bayrak kapalı ürün çıktısındaki her
    geçişli birimin metnine (dönüşüm kopyası varsa o, yoksa ``src``) yalnız ``kismi_erisim.cevir`` uygulanır;
    ürünün komutuyla (önsöz, hedef; yalnız dosya değişir) ``-fsyntax-only``. Çevrilmeyen birimin sonucu
    kapalı kolun derlemesinden. Ek GK-DÖ1 turu YOK (ürün çeviriden sonra tur yapar: fark bu)."""
    from karadul.reconstruction.gerikurma import birim as BR
    _cikti_denetle(kapali, hedef)
    proje = proje_dizini(kapali, a)
    komutlar = {k["file"]: k for k in json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))}
    k0 = _jsonl(kapali_derle / f"{a.replace('/', '__')}.jsonl")
    bilgi = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    int128 = (bilgi.get("donusum") or {}).get("veri_modeli", {}).get("isaretci") == 8
    isler = []
    for f, k in komutlar.items():
        if not f.endswith(".c") or "/veri/" in f:
            continue
        b = f[len("geri_kurma/birim/"):] if f.startswith("geri_kurma/birim/") else f
        metin = (proje / f).read_text(encoding="utf-8", errors="replace")
        if "._" not in metin:
            continue
        c = KE.cevir(metin, DN.kod_maskesi(metin), int128)
        if not c.cevrilen:
            continue
        yol = hedef / a / b
        yol.parent.mkdir(parents=True, exist_ok=True)
        yol.write_text(c.metin, encoding="utf-8")
        arg = list(k["arguments"])
        arg[-1] = str(yol)
        isler.append((b, {"arguments": arg}))
    siteli = {b: set() for b, _ in isler}
    with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as h:
        sonuc = dict(zip([b for b, _ in isler], h.map(lambda t: _derle_tek(proje, t[1], siteli), isler)))
    gecen = sum(1 for b, r in k0.items() if (sonuc[b]["gecti"] if b in sonuc else r["gecti"]))
    return {"ikili": a, "cevrilen_birim": len(isler), "gecen_kapali": sum(r["gecti"] for r in k0.values()),
            "gecen_kol": gecen, "yeni": sorted(b for b, r in sonuc.items() if r["gecti"] and not k0[b]["gecti"]),
            "dusen": sorted(b for b, r in sonuc.items() if not r["gecti"] and k0[b]["gecti"]),
            "uye_kapali": sum(r["uye"] for r in k0.values()),
            "uye_kol": sum((sonuc[b]["uye"] if b in sonuc else r["uye"]) for b, r in k0.items())}


def kol2(kapali: Path, kapali_derle: Path, hedef: Path, a: str) -> dict:
    """K-E3 ölçüm kolu (``acik2``; ürünün birim / kapı / geri alma yolundan bağımsız): bayrak kapalı ürün
    çıktısındaki her birimin metnine (dönüşüm kopyası varsa o) yalnız ``cevir(bayt=True)`` + ``dizi_cevir``;
    önsözdeki dizi dönen bildirim ``bildirim.dizi_donen_onsoz`` ile (x0:x1 kanıtlı adlar, kapalı ağacın
    ``src/``'sinden). Metni ya da önsözü değişen birim ürünün komutuyla (önsöz yolu yenisiyle) ``-fsyntax-only``;
    öbürlerinin sonucu kapalı kolun derlemesinden. Ek GK-DÖ1 turu ve geri alma YOK."""
    from karadul.reconstruction.gerikurma import bildirim as BL
    from karadul.reconstruction.gerikurma import birim as BR
    _cikti_denetle(kapali, hedef)
    proje = proje_dizini(kapali, a)
    komutlar = {k["file"]: k for k in json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))}
    k0 = _jsonl(kapali_derle / f"{a.replace('/', '__')}.jsonl")
    bilgi = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    int128 = (bilgi.get("donusum") or {}).get("veri_modeli", {}).get("isaretci") == 8
    x01 = KE.x01_donuslu_islevler(BR.birimleri_oku(proje), int128)
    isler = []
    for f, k in komutlar.items():
        if not f.endswith(".c") or "/veri/" in f:
            continue
        b = f[len("geri_kurma/birim/"):] if f.startswith("geri_kurma/birim/") else f
        metin = (proje / f).read_text(encoding="utf-8", errors="replace")
        yeni = KE.cevir(metin, DN.kod_maskesi(metin), int128, bayt=True).metin if "._" in metin else metin
        yeni = KE.dizi_cevir(yeni, DN.kod_maskesi(yeni), int128).metin if "[" in yeni else yeni
        onsoz_yolu = proje / BR.onsoz_yolu(b)
        onsoz = onsoz_yolu.read_text(encoding="utf-8")
        satirlar = []
        for satir in onsoz.splitlines(keepends=True):
            m = KE._DIZI_DONUS_RE.match(satir)
            s = KE.dizi_donus_basligi(satir, int128) if m and m["ad"] in x01 else None
            satirlar.append(satir if s is None else s)
        yeni_onsoz = "".join(satirlar)
        if yeni == metin and yeni_onsoz == onsoz:
            continue
        arg = list(k["arguments"])
        if yeni_onsoz != onsoz:
            yo = hedef / a / "onsoz" / (b + ".h")
            yo.parent.mkdir(parents=True, exist_ok=True)
            yo.write_text(yeni_onsoz, encoding="utf-8")
            arg[[i for i, x in enumerate(arg) if str(x).endswith(".c.h")][0]] = str(yo)
        yol = hedef / a / b
        yol.parent.mkdir(parents=True, exist_ok=True)
        yol.write_text(yeni, encoding="utf-8")
        arg[-1] = str(yol)
        isler.append((b, {"arguments": arg}))
    siteli = {b: set() for b, _ in isler}
    with concurrent.futures.ThreadPoolExecutor(max_workers=IS_SAYISI) as h:
        sonuc = dict(zip([b for b, _ in isler], h.map(lambda t: _derle_tek(proje, t[1], siteli), isler)))
    gecen = sum(1 for b, r in k0.items() if (sonuc[b]["gecti"] if b in sonuc else r["gecti"]))
    return {"ikili": a, "degisen_birim": len(isler), "gecen_kapali": sum(r["gecti"] for r in k0.values()),
            "gecen_kol": gecen, "yeni": sorted(b for b, r in sonuc.items() if r["gecti"] and not k0[b]["gecti"]),
            "dusen": sorted(b for b, r in sonuc.items() if not r["gecti"] and k0[b]["gecti"]),
            "uye_kapali": sum(r["uye"] for r in k0.values()),
            "uye_kol": sum((sonuc[b]["uye"] if b in sonuc else r["uye"]) for b, r in k0.items())}


def _betik_yukle(ad: str):
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"ke_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    p = alt.add_parser("say")
    p.add_argument("--taban", type=Path, required=True)
    p.add_argument("--cikti", type=Path, required=True)
    p = alt.add_parser("yeniden")
    p.add_argument("--taban", type=Path, required=True)
    p.add_argument("--hedef", type=Path, required=True)
    p.add_argument("--kip", required=True, choices=("donusum", "kismi", "kismi2"))
    p.add_argument("--yalniz", action="append", default=[])
    p.add_argument("--ozet", type=Path, required=True)
    p = alt.add_parser("aday")
    p.add_argument("--acik", type=Path, required=True, help="bayrak açık yeniden oynatma kökü")
    p.add_argument("--kapali-derle", type=Path, required=True)
    p.add_argument("--acik-derle", type=Path, required=True)
    p.add_argument("--s8-taban", type=Path, required=True)
    p.add_argument("--kok", type=Path, required=True, help="nesnelerin yazılacağı kök")
    p.add_argument("--cikti", type=Path, required=True)
    for ad in ("kol", "kol2"):
        p = alt.add_parser(ad)
        p.add_argument("--kapali", type=Path, required=True, help="bayrak kapalı yeniden oynatma kökü")
        p.add_argument("--kapali-derle", type=Path, required=True)
        p.add_argument("--hedef", type=Path, required=True)
        p.add_argument("--ozet", type=Path, required=True)
        p.add_argument("--yalniz", action="append", default=[])
    p = alt.add_parser("derle")
    p.add_argument("--kok", type=Path, required=True)
    p.add_argument("--taban", type=Path)
    p.add_argument("--cikti", type=Path, required=True)
    p.add_argument("--yalniz", action="append", default=[])
    args = ap.parse_args(argv)
    if args.komut == "say":
        _cikti_denetle(args.taban, args.cikti.parent)
        s = say(args.taban, args.cikti)
        print(json.dumps(s["toplam"], ensure_ascii=False))
        return 0
    if args.komut == "aday":
        o = aday(args.acik, args.kapali_derle, args.acik_derle, args.s8_taban, args.kok, args.cikti)
        print(json.dumps({k: v for k, v in o.items() if k != "kayitlar"}, ensure_ascii=False, indent=1))
        return 0
    ikililer = args.yalniz or list(S8)
    ozetler = []
    for a in ikililer:
        if args.komut == "yeniden":
            r = yeniden(args.taban, args.hedef, args.kip, a)
            out = args.ozet
        elif args.komut == "kol":
            r = kol(args.kapali, args.kapali_derle, args.hedef, a)
            out = args.ozet
        elif args.komut == "kol2":      # K-E3
            r = kol2(args.kapali, args.kapali_derle, args.hedef, a)
            out = args.ozet
        else:
            _cikti_denetle(args.kok, args.cikti) if args.taban is None else None
            r = derle(args.kok, a, args.taban, args.cikti)
            out = args.cikti / "ozet.json"
        print(json.dumps(r, ensure_ascii=False), flush=True)
        ozetler.append(r)
    out.parent.mkdir(parents=True, exist_ok=True)
    eski = json.loads(out.read_text(encoding="utf-8")) if out.exists() else []
    adlar = {o["ikili"] for o in ozetler}
    out.write_text(json.dumps([o for o in eski if o["ikili"] not in adlar] + ozetler, ensure_ascii=False,
                              indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
