#!/usr/bin/env python
"""GK-V2 — veri ve saplama biriminin ürüne bağlanmasının ölçümü (ürün dışı; A-41, A-42, A-50).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKV2.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-V2_on_kayit.md`` (W1–W13).

Hiçbir hedef ikili çalıştırılmaz; özgün ikili yalnız OKUNUR. Süreç başlatan çağrılar: ``clang -c`` (ürünün
yazdığı birimler, ürünün ``compile_commands.json`` komutuyla; ``-o`` eklenir; korumalı düzende: ağ kapalı,
yazma yalnız koşu köküne), ``/usr/bin/nm``, ``/usr/bin/otool`` (yoklamanın okuyucusu), yalnız Mach-O'da
``/usr/bin/ld -r`` (çıktısı nesnedir, çalıştırılmaz). Ürün kodu yeniden oynatmada ayrı süreçte, seçilen
ağaçtan (``--agac``) yüklenir.

Alt komutlar::

    yeniden --s8-taban KÖK --kok DİZİN --agac AĞAÇ --kip onsoz|donusum --veri kapali|bolum|yok [--yalniz …]
        S8 tabanının APFS klonunda adımın üretim işlevi (``geri_kurma.agaci_yaz``; ``--veri yok`` = GK-V2
        öncesi ağacın ``birim.yaz``'ı). İkili başına ayrı süreç: süre ve tepe bellek.
    derle --kok DİZİN [--onbellek DİZİN] [--yalniz …]        ürünün komutlarıyla ``-c`` (W3; nesneler)
    say --s8-taban KÖK --kok DİZİN [--yalniz …]               (b): W5–W9
    a --s8-taban KÖK --kok DİZİN [--yalniz …]                 (a): W4 (+ ölçüm kolu ↔ ürün kaynağı)
    ldr --s8-taban KÖK --kok DİZİN                            (a') ve ``-dead_strip`` (mac/tmux): W10, W11
    agac --a DİZİN --b DİZİN [--yalniz …]                     W1 / W2: iki yeniden oynatmanın ``out/src`` farkı
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import importlib.util
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]

ESZAMANLI_DERLEME = 4               # gönderim (5 Aralık): eşzamanlı derleme işi en çok 4
VERI_DOSYALARI = ("geri_kurma/veri/veri.c", "geri_kurma/veri/eksik_islev.c")


def _depo_yolu() -> None:
    if str(DEPO) not in sys.path:
        sys.path.insert(0, str(DEPO))


def _modul(ad: str, yol: Path):
    if ad in sys.modules:
        return sys.modules[ad]
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


def _olc_modulleri():
    """GK-V1'in ölçüm betiği (``Girdiler``, takma ad denetimi) ve onun yüklediği GK-V0 yoklaması
    (S8 anahtarları, ``lief`` okuyucusu, (a) doğrulayıcısı) ve GK-H0 yoklaması (araç yolları, nm, çekirdek).
    Tembel: ``_tek`` alt komutu ürün kodunu başka ağaçtan yükler."""
    _depo_yolu()
    VO = _modul("gkv2_veri_birimi_olc", DEPO / "scripts/arge/gerikurma/veri_birimi_olc.py")
    return VO, VO.V, VO.V.BY


def _anahtarlar(yalniz: list[str] | None) -> list[str]:
    return [a for a in _olc_modulleri()[1].ANAHTARLAR if not yalniz or a in yalniz]


DERLEME_ZAMAN_ASIMI_SN = 120
#: Ana oturumun salt okunur girdi kökü adı (``runs/<dalga>/ANA/``; ORTAK_D1 §14): çıktı onun altında olamaz.
SALT_OKUNUR_KOK_ADI = "ANA"


def cikti_denetle(cikti: Path, girdi: Path | None = None) -> Path:
    """Çıktı kökü (silinen / üstüne yazılan) girdi kökünden farklı ve onun DIŞINDA olmalı; ``ANA/`` altında
    da olamaz (ORTAK_D1 §14). Aynıysa ya da içindeyse açık hata (``SystemExit``); hiçbir şey silinmez."""
    c = Path(cikti).expanduser().resolve()
    if girdi is not None:
        g = Path(girdi).expanduser().resolve()
        if c == g or g in c.parents:
            raise SystemExit(f"çıktı kökü girdi kökünün kendisi ya da içinde olamaz: {c} (girdi {g})")
        if c in g.parents:
            raise SystemExit(f"çıktı kökü girdi kökünü kapsayamaz: {c} (girdi {g})")
    if SALT_OKUNUR_KOK_ADI in c.parts:
        raise SystemExit(f"çıktı kökü salt okunur {SALT_OKUNUR_KOK_ADI}/ altında olamaz: {c}")
    return c


def _alan(taban: Path, anahtar: str) -> Path:
    alanlar = sorted((taban / anahtar / "ws" / "workspaces").glob("*/*"))
    if len(alanlar) != 1:
        raise SystemExit(f"tek çalışma alanı beklenirdi: {taban / anahtar} ({len(alanlar)})")
    return alanlar[0]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _kunye() -> dict:
    return {"zaman": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout.strip(),
            "betik_sha256": _sha(Path(__file__).read_bytes()),
            "commit": subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True,
                                     text=True, check=False).stdout.strip()}


def _yaz(yol: Path, veri: dict) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps({"kunye": _kunye(), **veri}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- yeniden oynatma
def komut_tek(a: argparse.Namespace) -> int:
    """Ayrı süreç: ürün kodu ``--agac``'tan; çıktı JSON (stdout son satır)."""
    sys.path.insert(0, str(a.agac))
    from karadul.reconstruction.gerikurma import birim
    import karadul
    if Path(karadul.__file__).resolve().parents[1] != a.agac.resolve():
        raise SystemExit(f"karadul yanlış ağaçtan: {karadul.__file__}")
    ayar = birim.DonusumAyari(derleyici=birim.derleyici_bul(None)) if a.kip == "donusum" else None
    t0 = time.monotonic()
    if a.veri == "yok":
        kayit = birim.yaz(a.proje, birim.girdi_oku(a.proje, a.statik), ayar)
    else:
        from karadul.pipeline.steps import geri_kurma as GK
        kayit = GK.agaci_yaz(a.proje, a.statik, a.ham, ayar, a.veri)
    sure = time.monotonic() - t0
    v = kayit.get("veri") or {}
    print(json.dumps({"sure_sn": round(sure, 3), "maxrss_mb": round(resource.getrusage(
        resource.RUSAGE_SELF).ru_maxrss / 2**20, 1), "karadul": karadul.__file__, "birim": kayit["birim_sayisi"],
        "veri_durum": v.get("durum"), "oz_denetim": v.get("oz_denetim"),
        "saplama": {k: x for k, x in (v.get("saplama") or {}).items() if k != "baglama_disi"},
        "veri_sayaclari": {k: x for k, x in (v.get("sayaclar") or {}).items()
                           if k in ("bolum", "bayt", "yuva", "takma_ad", "takma_ad_kod", "takma_ad_dokum",
                                    "veri_bayti", "ithal_simge")}}, ensure_ascii=False))
    return 0


def komut_yeniden(a: argparse.Namespace) -> int:
    a.kok = cikti_denetle(a.kok, a.s8_taban)    # rmtree'den ÖNCE: taban silinmez
    sonuc = {}
    for anahtar in _anahtarlar(a.yalniz):
        alan = _alan(a.s8_taban, anahtar)
        hedef = a.kok / anahtar / "out"
        if hedef.exists():
            shutil.rmtree(hedef)
        hedef.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "-cR", str(a.s8_taban / anahtar / "out"), str(hedef)], check=True)
        r = subprocess.run([sys.executable, str(Path(__file__).resolve()), "_tek", "--agac", str(a.agac),
                            "--proje", str(hedef / "src"), "--statik", str(alan / "static"),
                            "--ham", str(alan / "raw"), "--kip", a.kip, "--veri", a.veri],
                           capture_output=True, text=True, check=False, cwd=str(a.kok),
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0"))
        if r.returncode != 0:
            raise SystemExit(f"{anahtar}: {r.stderr[-2000:]}")
        sonuc[anahtar] = json.loads(r.stdout.strip().splitlines()[-1])
        print(anahtar, sonuc[anahtar]["sure_sn"], sonuc[anahtar]["veri_durum"], flush=True)
    _yaz(a.kok / "yeniden.json", {"agac": str(a.agac), "kip": a.kip, "veri": a.veri,
                                  "s8_taban": str(a.s8_taban), "sonuc": sonuc})
    return 0


# ---------------------------------------------------------------- W1 / W2: ağaç farkı
def _agac(kok: Path) -> dict[str, bytes]:
    return {str(p.relative_to(kok)): p.read_bytes() for p in sorted(kok.rglob("*")) if p.is_file()}


def agac_kiyas(pa: Path, pb: Path) -> dict:
    """İki proje kökü (``out/src``): dosya farkı; ``compile_commands.json`` ve ``geri_kurma.json`` ayrıca."""
    ta, tb = _agac(pa), _agac(pb)
    farkli = sorted(k for k in set(ta) & set(tb) if ta[k] != tb[k])
    out: dict = {"dosya_a": len(ta), "dosya_b": len(tb), "yalniz_a": sorted(set(ta) - set(tb)),
                 "yalniz_b": sorted(set(tb) - set(ta)), "farkli": farkli}
    cc = "geri_kurma/compile_commands.json"
    if cc in ta and cc in tb:
        ca = json.loads(ta[cc].decode().replace(str(pa), "KOK"))
        cb = json.loads(tb[cc].decode().replace(str(pb), "KOK"))
        n = min(len(ca), len(cb))
        out["komut"] = {"a": len(ca), "b": len(cb), "ortak_onek_esit": ca[:n] == cb[:n],
                        "fazla_b": [c["file"] for c in cb[n:]], "fazla_a": [c["file"] for c in ca[n:]]}
    kj = "geri_kurma/geri_kurma.json"
    if kj in ta and kj in tb:
        ja, jb = json.loads(ta[kj]), json.loads(tb[kj])
        ana, anb = dict(ja), dict(jb)
        va, vb = ana.pop("veri", None), anb.pop("veri", None)
        ms = "modul_surumleri"
        out["kayit"] = {"veri_disi_esit": ana == anb,
                        "veri_disi_modul_surumu_haric_esit": {k: v for k, v in ana.items() if k != ms}
                        == {k: v for k, v in anb.items() if k != ms},
                        "modul_surumu_farki": sorted(k for k in set(ana.get(ms, {})) | set(anb.get(ms, {}))
                                                     if ana.get(ms, {}).get(k) != anb.get(ms, {}).get(k)),
                        "veri_a": va is not None, "veri_b": vb is not None}
    disari = [k for k in farkli + out["yalniz_a"] + out["yalniz_b"]
              if not k.startswith("geri_kurma/veri/") and k not in (cc, kj)]
    out["veri_disi_dosya_farki"] = disari
    out["src_include_ad_hatti_esit"] = not any(
        k.startswith(("src/", "include/")) or k in ("naming_map.json", "function_index.json")
        for k in farkli + out["yalniz_a"] + out["yalniz_b"])
    return out


def komut_agac(a: argparse.Namespace) -> int:
    a.cikti = cikti_denetle(a.cikti)
    sonuc = {}
    for anahtar in _anahtarlar(a.yalniz):
        sonuc[anahtar] = agac_kiyas(a.a / anahtar / "out" / "src", a.b / anahtar / "out" / "src")
        s = sonuc[anahtar]
        print(anahtar, "farklı", s["farkli"][:6], "yalnız_b", s["yalniz_b"][:4], "veri dışı",
              s["veri_disi_dosya_farki"][:4], "komut", s.get("komut", {}).get("fazla_b"),
              s.get("kayit"), flush=True)
    _yaz(a.cikti, {"a": str(a.a), "b": str(a.b), "sonuc": sonuc})
    return 0


# ---------------------------------------------------------------- derleme (W3)
def _korumali(kok: Path) -> list[str]:
    return _olc_modulleri()[2]._ck().korumali(kok)


def _nesne_anahtari(proje: Path, kayit: dict) -> str:
    """Önbellek anahtarı: komut (göreli) + derlenen dosyanın ve ``-include`` dosyalarının baytı."""
    arg = kayit["arguments"]
    h = hashlib.sha256(json.dumps(arg).encode())
    dahil = [arg[i + 1] for i, x in enumerate(arg) if x == "-include"] + [arg[-1]]
    for d in dahil:
        h.update((proje / d).read_bytes())
    return h.hexdigest()[:32]


def derle_tek(proje: Path, kayit: dict, nesne: Path, kok: Path, korumali: list[str]) -> dict:
    arg = kayit["arguments"]
    if arg.count("-c") != 1 or arg[0] != "clang":
        raise ValueError(f"beklenmeyen komut: {arg}")
    nesne.parent.mkdir(parents=True, exist_ok=True)
    komut = [*korumali, _olc_modulleri()[2].CLANG, *arg[1:], "-o", str(nesne)]
    ortam = dict(os.environ, TMPDIR=str(kok / "tmp"), LC_ALL="C")
    try:
        s = subprocess.run(komut, cwd=str(proje), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", env=ortam, timeout=DERLEME_ZAMAN_ASIMI_SN, check=False)
        tamam = s.returncode == 0 and nesne.is_file()
        hata = "" if tamam else next((x for x in s.stderr.splitlines() if "error" in x), s.stderr[:200])
    except subprocess.TimeoutExpired:
        tamam, hata = False, "zaman aşımı"
    return {"dosya": kayit["file"], "tamam": tamam, "hata": hata[:300]}


def komut_derle(a: argparse.Namespace) -> int:
    a.kok = cikti_denetle(a.kok)                # derleme.json / nesneler yazılır: ANA/ altında olamaz
    if a.onbellek:
        a.onbellek = cikti_denetle(a.onbellek)
    onbellek = a.onbellek or (a.kok / "nesne_onbellek")
    (a.kok / "tmp").mkdir(parents=True, exist_ok=True)
    korumali = _korumali(onbellek.parent if a.onbellek else a.kok)
    toplam = {}
    for anahtar in _anahtarlar(a.yalniz):
        proje = a.kok / anahtar / "out" / "src"
        kayitlar = json.loads((proje / "geri_kurma/compile_commands.json").read_text(encoding="utf-8"))
        t0 = time.monotonic()

        def tek(k: dict) -> dict:
            n = onbellek / anahtar.replace("/", "__") / (_nesne_anahtari(proje, k) + ".o")
            if n.is_file():
                return {"dosya": k["file"], "tamam": True, "hata": "", "nesne": str(n), "onbellek": True}
            r = derle_tek(proje, k, n, onbellek.parent if a.onbellek else a.kok, korumali)
            r["nesne"] = str(n)
            return r

        with concurrent.futures.ThreadPoolExecutor(max_workers=ESZAMANLI_DERLEME) as havuz:
            sonuc = list(havuz.map(tek, kayitlar))
        birim = [r for r in sonuc if r["dosya"] not in VERI_DOSYALARI]
        veri = {r["dosya"]: r["tamam"] for r in sonuc if r["dosya"] in VERI_DOSYALARI}
        toplam[anahtar] = {"kayit": len(kayitlar), "birim_kaydi": len(birim),
                           "birim_derlenen": sum(r["tamam"] for r in birim), "veri_kayitlari": veri,
                           "onbellekten": sum(1 for r in sonuc if r.get("onbellek")),
                           "sure_sn": round(time.monotonic() - t0, 1)}
        (a.kok / anahtar / "derleme.json").write_text(json.dumps(sonuc, ensure_ascii=False, indent=0),
                                                      encoding="utf-8")
        print(anahtar, {k: v for k, v in toplam[anahtar].items()}, flush=True)
    _yaz(a.kok / "derle.json", {"onbellek": str(onbellek), "sonuc": toplam})
    return 0


# ---------------------------------------------------------------- (b) sayım (W5–W9)
def _nm(nesne: str) -> str:
    return subprocess.run([_olc_modulleri()[2].NM, "-P", nesne], capture_output=True, text=True, errors="replace", check=True).stdout


def _zayif_sayisi(nesne: str, macho: bool) -> tuple[int, int]:
    """(zayıf dış tanım, bütün dış tanım): ELF ``nm -P`` türü ``W``/``V``; Mach-O ``nm -m`` "weak external"."""
    if not macho:
        t = [s.split()[1] for s in _nm(nesne).splitlines() if len(s.split()) >= 2]
        return sum(1 for x in t if x in "WV"), sum(1 for x in t if x in "TDBSRVWGCAI")
    m = subprocess.run([_olc_modulleri()[2].NM, "-m", nesne], capture_output=True, text=True, errors="replace", check=True).stdout
    sat = [s for s in m.splitlines() if " external " in s and "(undefined)" not in s]
    return sum(1 for s in sat if "weak external" in s), len(sat)


def say_tek(taban: Path, kok: Path, anahtar: str) -> dict:
    BY = _olc_modulleri()[2]
    from karadul.reconstruction.gerikurma import birim as BR
    from karadul.reconstruction.gerikurma import veri_birimi as VB
    proje = kok / anahtar / "out" / "src"
    kayit = json.loads((proje / "geri_kurma/geri_kurma.json").read_text(encoding="utf-8"))
    macho = kayit.get("bicim") == "macho"
    derleme = json.loads((kok / anahtar / "derleme.json").read_text(encoding="utf-8"))
    baglama_disi = set(((kayit.get("veri") or {}).get("saplama") or {}).get("baglama_disi") or [])
    birimler = {BR.kopyadan_birim(r["dosya"]): r["nesne"] for r in derleme
                if r["tamam"] and r["dosya"] not in VERI_DOSYALARI}
    dislanan = sorted(b for b in birimler if b in baglama_disi)
    birimler = {b: n for b, n in birimler.items() if b not in baglama_disi}
    simge = {b: BY.nm_ayristir(_nm(n), macho) for b, n in sorted(birimler.items())}
    veri_n = {r["dosya"]: r["nesne"] for r in derleme if r["dosya"] in VERI_DOSYALARI and r["tamam"]}
    vs = BY.nm_ayristir(_nm(veri_n[VERI_DOSYALARI[0]]), macho) if VERI_DOSYALARI[0] in veri_n else None
    ss = BY.nm_ayristir(_nm(veri_n[VERI_DOSYALARI[1]]), macho) if VERI_DOSYALARI[1] in veri_n else None
    semboller = json.loads((_alan(taban, anahtar) / "static" / "symbols.json").read_text(encoding="utf-8"))
    ithal = BY.ithal_kumesi(semboller.get("symbols", []) if isinstance(semboller, dict) else semboller, macho)

    def veri_adi(x: str) -> bool:
        return VB.veri_adi_sinifi(x) is not None

    tanimli_b = {x for s in simge.values() for x in s.tanimli}
    tanimsiz_b = {x for s in simge.values() for x in s.tanimsiz}
    kalan_once = tanimsiz_b - tanimli_b
    guclu = set(tanimli_b) | (set(vs.tanimli) if vs else set())
    zayif = set(ss.tanimli) if ss else set()
    tanimsiz = tanimsiz_b | (set(vs.tanimsiz) if vs else set()) | (set(ss.tanimsiz) if ss else set())
    kalan_veri = tanimsiz - guclu                                  # yalnız veri (saplamasız)
    kalan_sonra = tanimsiz - guclu - zayif                          # veri + saplama
    saplamada_kalan = (zayif - guclu) & tanimsiz
    # çift tanım: yalnız güçlü tanımlar (birimler + veri); hepsi ortak ``C`` ise sayılmaz
    tanimlayan: dict[str, list[str]] = collections.defaultdict(list)
    for b, s in simge.items():
        for x, t in s.tanimli.items():
            tanimlayan[x].append(t)
    if vs:
        for x, t in vs.tanimli.items():
            tanimlayan[x].append(t)
    cift = sorted(x for x, ts in tanimlayan.items() if len(ts) >= 2 and not all(t == "C" for t in ts))

    def sinif(x: str) -> str:
        if x in ithal:
            return "ice_aktarim"
        if macho and x.startswith("_") and x[1:] in ithal:
            return "macho_onek"
        if veri_adi(x):
            return "veri_adresli"
        if x.startswith("_") and x[1:] in ithal:
            return "alt_cizgi_ice_aktarim"
        return "diger"

    ck_once = BY.cekirdek(simge, lambda x: x in ithal)
    veri_tanimli = set(vs.tanimli) if vs else set()
    ck_sonra = BY.cekirdek(simge, lambda x: x in ithal or x in veri_tanimli)
    ck_saplamali = BY.cekirdek(simge, lambda x: x in ithal or x in veri_tanimli or x in zayif)
    zs = _zayif_sayisi(veri_n[VERI_DOSYALARI[1]], macho) if ss else None
    return {
        "bicim": "macho" if macho else "elf",
        "birim_nesnesi": len(simge), "baglama_disi_dislanan_derlenen": len(dislanan),
        "baglama_disi_liste": len(baglama_disi),
        "veri_nesnesi": vs is not None, "saplama_nesnesi": ss is not None,
        "once": {"cozulmeyen": len(kalan_once), "cozulmeyen_veri_adi": sum(map(veri_adi, kalan_once)),
                 "sinif": dict(collections.Counter(map(sinif, kalan_once)))},
        "yalniz_veri": {"cozulmeyen": len(kalan_veri), "cozulmeyen_veri_adi": sum(map(veri_adi, kalan_veri)),
                        "veri_nesnesinin_getirdigi_yeni_tanimsiz":
                            len((set(vs.tanimsiz) if vs else set()) - tanimli_b - tanimsiz_b)},
        "saplamali_sonra": {"cozulmeyen": len(kalan_sonra), "cozulmeyen_veri_adi": sum(map(veri_adi, kalan_sonra)),
                            "sinif": dict(collections.Counter(map(sinif, kalan_sonra)))},
        "cift_tanim_guclu": len(cift),
        "saplama": {"urunun_yazdigi": len(zayif), "saplamada_kalan_basvurulan": len(saplamada_kalan),
                    "saplamada_kalan_basvurulmayan": len(zayif - guclu - tanimsiz),
                    "gercek_tanimli_saplama": len(zayif & guclu),
                    "zayif_dis_tanim_nesnede": zs[0] if zs else None, "dis_tanim_nesnede": zs[1] if zs else None},
        "cekirdek": {"once": len(ck_once), "sonra_veri": len(ck_sonra), "saplamali": len(ck_saplamali)},
    }


def komut_say(a: argparse.Namespace) -> int:
    a.cikti = cikti_denetle(a.cikti, a.s8_taban)
    sonuc = {}
    for anahtar in _anahtarlar(a.yalniz):
        sonuc[anahtar] = say_tek(a.s8_taban, a.kok, anahtar)
        s = sonuc[anahtar]
        print(anahtar, s["birim_nesnesi"], "önce", s["once"]["cozulmeyen"], s["once"]["cozulmeyen_veri_adi"],
              "sonra(saplamalı)", s["saplamali_sonra"]["cozulmeyen"], s["saplamali_sonra"]["cozulmeyen_veri_adi"],
              "çift", s["cift_tanim_guclu"], "saplamada kalan", s["saplama"]["saplamada_kalan_basvurulan"],
              "çekirdek", s["cekirdek"], flush=True)
    top: dict = collections.Counter()
    for s in sonuc.values():
        top["birim_nesnesi"] += s["birim_nesnesi"]
        top["once_cozulmeyen"] += s["once"]["cozulmeyen"]
        top["once_veri_adi"] += s["once"]["cozulmeyen_veri_adi"]
        top["yalniz_veri_cozulmeyen"] += s["yalniz_veri"]["cozulmeyen"]
        top["yalniz_veri_yeni_tanimsiz"] += s["yalniz_veri"]["veri_nesnesinin_getirdigi_yeni_tanimsiz"]
        top["sonra_cozulmeyen"] += s["saplamali_sonra"]["cozulmeyen"]
        top["sonra_veri_adi"] += s["saplamali_sonra"]["cozulmeyen_veri_adi"]
        top["cift_tanim_guclu"] += s["cift_tanim_guclu"]
        top["saplama_urunun_yazdigi"] += s["saplama"]["urunun_yazdigi"]
        top["saplamada_kalan_basvurulan"] += s["saplama"]["saplamada_kalan_basvurulan"]
        top["gercek_tanimli_saplama"] += s["saplama"]["gercek_tanimli_saplama"]
        top["cekirdek_once"] += s["cekirdek"]["once"]
        top["cekirdek_sonra_veri"] += s["cekirdek"]["sonra_veri"]
        top["cekirdek_saplamali"] += s["cekirdek"]["saplamali"]
        for k, v in s["saplamali_sonra"]["sinif"].items():
            top["sonra_sinif_" + k] += v
    print("TOPLAM", dict(top))
    _yaz(a.cikti, {"kok": str(a.kok), "s8_taban": str(a.s8_taban), "toplam": dict(top), "sonuc": sonuc})
    return 0


# ---------------------------------------------------------------- (a) W4, (a') W10, W11
def a_tek(taban: Path, kok: Path, anahtar: str, nesne: Path | None = None) -> dict:
    from karadul.reconstruction.gerikurma import veri_birimi as VB
    VO, V, _BY = _olc_modulleri()
    proje = kok / anahtar / "out" / "src"
    derleme = json.loads((kok / anahtar / "derleme.json").read_text(encoding="utf-8"))
    veri_o = Path(next(r["nesne"] for r in derleme if r["dosya"] == VERI_DOSYALARI[0] and r["tamam"]))
    gd = VO.Girdiler(taban, anahtar)
    plan, kaynak, harita = gd.uret()                               # ölçüm kolu (GK-V1'in üretimi)
    urun_kaynak = (proje / VERI_DOSYALARI[0]).read_text(encoding="utf-8")
    urun_harita = (proje / "geri_kurma/veri/veri_haritasi.json").read_text(encoding="utf-8")
    ik_l = V.ikili_oku(gd.g.ikili)
    adlar = VB.kod_adlari(gd.metinler)
    islevler = VB.islev_adlari(gd.function_index)
    hedef = nesne or veri_o
    d = V.dogrula_elf(ik_l, adlar, islevler, hedef, V.YUVA_BASVURULAN)
    return {"kol_urun_kaynak_esit": kaynak == urun_kaynak,
            "kol_urun_harita_esit": VO._harita_metni(harita) == urun_harita,
            "bayt": d["bayt"], "bayt_esit": d["bayt_esit"], "yuva": d["yuva"], "yuva_esit": d["yuva_esit"],
            "yuva_farki": d["yuva_farki"], "takma_ad": d["takma_ad"], "takma_ad_esit": d["takma_ad_esit"],
            "takma_ad_nesnede_yok": d["takma_ad_nesnede_yok"], "bolum_nesnesi": d["bolum_nesnesi"],
            "bolum_nesnesi_eksik": d["bolum_nesnesi_eksik"],
            "dokum_takma_ad": VO.dokum_takma_ad_denetle(VO._nesne_oku(hedef, plan.bicim), plan),
            "oz_denetim": VB.oz_denetim(plan)["temiz"]}


def komut_a(a: argparse.Namespace) -> int:
    a.cikti = cikti_denetle(a.cikti, a.s8_taban)
    _depo_yolu()
    sonuc = {}
    for anahtar in _anahtarlar(a.yalniz):
        sonuc[anahtar] = a_tek(a.s8_taban, a.kok, anahtar)
        print(anahtar, {k: v for k, v in sonuc[anahtar].items() if k != "yuva_farki"}, flush=True)
    top = collections.Counter()
    for s in sonuc.values():
        for k in ("bayt", "bayt_esit", "yuva", "yuva_esit", "takma_ad", "takma_ad_esit"):
            top[k] += s[k]
        top["dokum_takma_ad"] += s["dokum_takma_ad"].get("takma_ad", 0)
        top["dokum_takma_ad_esit"] += s["dokum_takma_ad"].get("esit", 0)
        top["kol_urun_kaynak_esit"] += int(s["kol_urun_kaynak_esit"])
        top["kol_urun_harita_esit"] += int(s["kol_urun_harita_esit"])
    print("TOPLAM", dict(top))
    _yaz(a.cikti, {"kok": str(a.kok), "toplam": dict(top), "sonuc": sonuc})
    return 0


def komut_ldr(a: argparse.Namespace) -> int:
    a.kok = cikti_denetle(a.kok, a.s8_taban)    # ``ldr/`` alt dizini yazılır
    a.cikti = cikti_denetle(a.cikti, a.s8_taban)
    _depo_yolu()
    from karadul.reconstruction.gerikurma import birim as BR
    anahtar = "mac/tmux"
    proje = a.kok / anahtar / "out" / "src"
    kayit = json.loads((proje / "geri_kurma/geri_kurma.json").read_text(encoding="utf-8"))
    baglama_disi = set(kayit["veri"]["saplama"]["baglama_disi"])
    derleme = json.loads((a.kok / anahtar / "derleme.json").read_text(encoding="utf-8"))
    nesneler = [r["nesne"] for r in derleme if r["tamam"] and BR.kopyadan_birim(r["dosya"]) not in baglama_disi]
    d = a.kok / anahtar / "ldr"
    d.mkdir(parents=True, exist_ok=True)
    (d / "liste.txt").write_text("\n".join(nesneler) + "\n", encoding="utf-8")
    out: dict = {"nesne": len(nesneler), "not": "yalnız ld -r (nesne üretir); çıktı çalıştırılmadı"}
    for ad, ek in (("ld_r", []), ("ld_r_dead_strip", ["-dead_strip"])):
        hedef = d / f"{ad}.o"
        r = subprocess.run([_olc_modulleri()[2].LD, "-r", "-arch", "arm64", *ek, "-o", str(hedef), "-filelist", str(d / "liste.txt")],
                           capture_output=True, text=True, check=False)
        s: dict = {"cikis": r.returncode, "stderr": r.stderr.strip().splitlines()[:5]}
        if r.returncode == 0:
            s["a"] = {k: v for k, v in a_tek(a.s8_taban, a.kok, anahtar, hedef).items()
                      if not k.startswith("kol_")}
            BY = _olc_modulleri()[2]
            from karadul.reconstruction.gerikurma import veri_birimi as VB
            ns = BY.nm_ayristir(_nm(str(hedef)), True)
            s["tanimsiz"] = len(ns.tanimsiz)
            s["tanimsiz_veri_adi"] = sum(1 for x in ns.tanimsiz if VB.veri_adi_sinifi(x) is not None)
            s["dis_tanimli"] = len(ns.tanimli)
            s["zayif_dis_tanim"], _t = _zayif_sayisi(str(hedef), True)
        out[ad] = s
        print(ad, json.dumps({k: v for k, v in s.items() if k != "a"}, ensure_ascii=False),
              {k: v for k, v in (s.get("a") or {}).items() if k != "yuva_farki"}, flush=True)
    _yaz(a.cikti, out)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    t = alt.add_parser("_tek")
    for x in ("agac", "proje", "statik", "ham"):
        t.add_argument("--" + x, type=Path, required=True)
    t.add_argument("--kip", choices=("onsoz", "donusum"), required=True)
    t.add_argument("--veri", choices=("kapali", "bolum", "yok"), required=True)
    y = alt.add_parser("yeniden")
    y.add_argument("--s8-taban", type=Path, required=True)
    y.add_argument("--kok", type=Path, required=True)
    y.add_argument("--agac", type=Path, required=True)
    y.add_argument("--kip", choices=("onsoz", "donusum"), required=True)
    y.add_argument("--veri", choices=("kapali", "bolum", "yok"), required=True)
    y.add_argument("--yalniz", action="append", default=[])
    g = alt.add_parser("agac")
    g.add_argument("--a", type=Path, required=True)
    g.add_argument("--b", type=Path, required=True)
    g.add_argument("--cikti", type=Path, required=True)
    g.add_argument("--yalniz", action="append", default=[])
    d = alt.add_parser("derle")
    d.add_argument("--kok", type=Path, required=True)
    d.add_argument("--onbellek", type=Path)
    d.add_argument("--yalniz", action="append", default=[])
    for ad in ("say", "a", "ldr"):
        s = alt.add_parser(ad)
        s.add_argument("--s8-taban", type=Path, required=True)
        s.add_argument("--kok", type=Path, required=True)
        s.add_argument("--cikti", type=Path, required=True)
        s.add_argument("--yalniz", action="append", default=[])
    a = p.parse_args(argv)
    return {"_tek": komut_tek, "yeniden": komut_yeniden, "agac": komut_agac, "derle": komut_derle,
            "say": komut_say, "a": komut_a, "ldr": komut_ldr}[a.komut](a)


if __name__ == "__main__":
    sys.exit(main())
