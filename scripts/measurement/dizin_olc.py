#!/usr/bin/env python
"""ÇA-B ölçümü: proje kurucusunu (``CProjectBuilder``) Ghidra'sız yeniden oynat, ``function_index.json``'ı
denetle ve kolları karşılaştır.

Girdi kökleri SALT OKUNUR; her şey ``--kok`` altına yazılır. Hiçbir ikili ve Ghidra çalıştırılmaz.

Alt komutlar (worktree kökünden; ``PYTHONPATH=.`` şart: betik yoluyla çalıştırılınca ``karadul``
düzenlenebilir kurulumdan, yani ana ağaçtan yüklenebilir)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/measurement/dizin_olc.py \
        --kok <çıktı kökü> oynat --kol taban [anahtar ...]
    ... kiyas --taban taban --sonra sonra [--ikinci sonra2] [anahtar ...]
    ... okuyucu --kosu ad=<koşu kökü> ...

- ``oynat``: her girdiyi AYNI çalışma yoluna (``<kök>/oynat/<anahtar>/proje``) kurar, sonra
  ``<kök>/<kol>/<anahtar>/proje``'ye taşır. Böylece mutlak yol taşıyan dosyalar
  (``compile_commands.json``, ``.vscode/c_cpp_properties.json``) kollar arasında aynı kalır ve kıyası
  kirletmez. Kurulumun sonucu ``<kök>/<kol>/<anahtar>/sonuc.json``.
- ``kiyas``: H1 (``function_index.json`` dışında değişen dosya), H2 (dizindeki işlev sayısı =
  ``functions_total``; her ``dosya`` diskte ve adres başlığını taşıyor), H3 (iki koşuda dizin
  bayt eşit), H4 (``agac_olc.agac_oku`` + çekirdeğin ``agac_sayimi`` ile çapraz denetim), H5
  (``ad_kodda_yok``), ``dosya: null`` sayıları, dizin boyutu.
- ``okuyucu``: ürünün köken kaydı okuyucusu (``c_project_builder._read_name_records``) ile
  ``agac_olc.koken_kayitlari`` adres adres aynı mı (H-ek-1).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

B = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23"
S8 = B / "ANA/s8_taban_534e252b"
OLLAMA = B / "ANA/ollama_kabul"
S8_ANAHTAR = ("debian/coreutils/cat", "debian/coreutils/sort", "debian/tree/tree",
              "debian/sqlite3/sqlite3", "debian/htop/htop", "debian/tmux/tmux",
              "debian/zstd/zstd", "mac/tmux")
OLLAMA_ANAHTAR = "mac/Ollama"
TUM_ANAHTAR = S8_ANAHTAR + (OLLAMA_ANAHTAR,)
INDEKS_DOSYASI = "function_index.json"


def girdi_koku(anahtar: str) -> Path:
    """``ad=<koşu kökü>`` biçiminde verilen ek girdi (ÇA-A'nın öbür girdileri) ya da S8 / Ollama."""
    if "=" in anahtar:
        return Path(anahtar.partition("=")[2]).expanduser()
    return OLLAMA if anahtar == OLLAMA_ANAHTAR else S8 / anahtar


def calisma_alani(anahtar: str) -> Path:
    """Girdinin tek çalışma alanı (``reports/pipeline_result.json`` taşıyan)."""
    adaylar = [p for p in sorted((girdi_koku(anahtar) / "ws" / "workspaces").glob("*/*"))
               if (p / "reports" / "pipeline_result.json").is_file()]
    if len(adaylar) != 1:
        raise SystemExit(f"{anahtar}: çalışma alanı tek değil: {adaylar}")
    return adaylar[0]


def dilim(anahtar: str) -> str:
    return anahtar.partition("=")[0].replace("/", "__")


def girdi_dizini(ws: Path) -> Path:
    """Kurucunun girdisi: ``annotated``; blok açıklaması kapalı koşuda ``commented`` (GK-B notu 6)."""
    rec = ws / "reconstructed"
    if (rec / "annotated").is_dir() and any((rec / "annotated").rglob("*.c")):
        return rec / "annotated"
    return rec / "commented"


class SaltOkurAlan:
    """Çalışma alanını yalnız okuyan vekil (``get_stage_dir`` dizin yaratmaz)."""

    def __init__(self, kok: Path) -> None:
        self.kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self.kok / ad


def _koru(kok: Path) -> None:
    for girdi in (S8, OLLAMA):
        g = girdi.resolve()
        if kok == g or g in kok.parents:
            raise SystemExit("çıktı kökü girdi kökünün içinde olamaz")


def oynat(kok: Path, kol: str, anahtarlar: list[str],
          duzen: str | None = None) -> list[dict[str, Any]]:
    """``duzen`` (ÇA-C): verilirse kurucunun yapılandırmasında
    ``binary_reconstruction.cikti_agaci_duzeni`` (``config.py`` yaması uygulanmamış olsa da);
    verilmezse yapılandırmanın öntanımı."""
    import karadul
    from karadul.config import Config
    from karadul.reconstruction.c_project_builder import CProjectBuilder

    yapilandirma = Config()
    if duzen is not None:
        setattr(yapilandirma.binary_reconstruction, "cikti_agaci_duzeni", duzen)
    sonuclar = []
    for an in anahtarlar:
        ws = calisma_alani(an)
        girdi = girdi_dizini(ws)
        if not any(girdi.rglob("*.c")):
            raise SystemExit(f"{an}: {girdi} boş")
        is_yolu = kok / "oynat" / dilim(an) / "proje"
        hedef = kok / kol / dilim(an) / "proje"
        for p in (is_yolu, hedef):
            if p.exists():
                shutil.rmtree(p)
        t0 = time.monotonic()
        r = CProjectBuilder(yapilandirma).build(girdi, is_yolu, workspace=SaltOkurAlan(ws))
        sure = round(time.monotonic() - t0, 2)
        hedef.parent.mkdir(parents=True, exist_ok=True)
        os.rename(is_yolu, hedef)
        kayit = {"anahtar": an, "kol": kol, "karadul": karadul.__file__,
                 "pythonhashseed": os.environ.get("PYTHONHASHSEED"), "basari": r.success,
                 "girdi": str(girdi.relative_to(ws)),
                 "files_written": r.files_written, "functions_total": r.functions_total,
                 "functions_placed": r.functions_placed, "hata": r.errors[:5], "sn": sure,
                 "index_functions": getattr(r, "index_functions", None),
                 "named_files": getattr(r, "named_files", None)}
        if duzen is not None:
            kayit["duzen"] = duzen
        (hedef.parent / "sonuc.json").write_text(
            json.dumps(kayit, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(json.dumps(kayit, ensure_ascii=False), flush=True)
        sonuclar.append(kayit)
    return sonuclar


def ozetler(kok: Path) -> dict[str, str]:
    return {p.relative_to(kok).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()}


def indeks_denetle(proje: Path, functions_total: int | None) -> dict[str, Any]:
    """H2 + H4 + H5: dizin dosyasını diskteki ağaçla ve çekirdeğin sayımıyla karşılaştır."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from agac_olc import ADRES_RE, agac_oku  # noqa: E402

    from karadul.reconstruction import cikti_agaci as ca

    yol = proje / INDEKS_DOSYASI
    if not yol.is_file():
        return {"indeks": "yok"}
    metin = yol.read_bytes()
    dizin = json.loads(metin)
    kayitlar = dizin["fonksiyonlar"]
    dosyali = [k for k in kayitlar if k.get("dosya") is not None]
    dosyasiz = [k for k in kayitlar if k.get("dosya") is None]
    adresler = [k["adres"] for k in kayitlar]
    diskte_yok = baslik_tutmuyor = 0
    ornek: list[str] = []
    baslik_onbellek: dict[str, set[int | None]] = {}
    for k in dosyali:
        p = proje / k["dosya"]
        if not p.is_file():
            diskte_yok += 1
            ornek.append(k["adres"])
            continue
        if k["dosya"] not in baslik_onbellek:
            baslik_onbellek[k["dosya"]] = {
                ca.adres_coz(m) for m in ADRES_RE.findall(p.read_text(errors="replace"))}
        if int(k["adres"], 16) not in baslik_onbellek[k["dosya"]]:
            baslik_tutmuyor += 1
            ornek.append(k["adres"])
    # H4: agac_olc'un ağaç okuyucusu (adres başlıklarından) ↔ dizin.
    agac, adressiz, tekrar = agac_oku(proje)
    dizin_yollari = {int(k["adres"], 16): k["dosya"] for k in dosyali}
    farkli = sorted(a for a in set(agac) | set(dizin_yollari) if agac.get(a) != dizin_yollari.get(a))
    from collections import Counter
    sayim = ca.agac_sayimi(Counter(agac.values()))
    s = dizin["sayim"]
    sayim_farki = {alan: [s.get(alan), sayim.get(alan)] for alan in
                   ("dosya", "dizin", "adi_addan_gelen_dosya", "birlesik_dosya", "en_uzun_yol")
                   if s.get(alan) != sayim.get(alan)}
    if s.get("fonksiyon") != len(agac):
        sayim_farki["fonksiyon"] = [s.get("fonksiyon"), len(agac)]
    nedenler = Counter(k.get("neden") for k in dosyasiz)
    return {
        "indeks_bayt": len(metin),
        "indeks_sha256": hashlib.sha256(metin).hexdigest(),
        "sema": dizin.get("sema"), "duzen": dizin.get("duzen"),
        "kayit": len(kayitlar), "dosyali_kayit": len(dosyali), "dosyasiz_kayit": len(dosyasiz),
        "dosyasiz_neden": dict(sorted((str(n), c) for n, c in nedenler.items())),
        "tekrarlanan_adres": len(adresler) - len(set(adresler)),
        "adres_sirali": adresler == sorted(adresler, key=lambda x: int(x, 16)),
        "functions_total": functions_total,
        "h2_sayi_esit": functions_total is not None and s.get("fonksiyon") == functions_total
        and len(dosyali) == functions_total,
        "diskte_yok": diskte_yok, "baslik_tutmuyor": baslik_tutmuyor, "ornek": ornek[:5],
        "h4_agac_adres": len(agac), "h4_adressiz_dosya": adressiz, "h4_iki_dosyada_adres": tekrar,
        "h4_yolu_farkli_adres": len(farkli), "h4_ornek": [f"{a:x}" for a in farkli[:5]],
        "h4_sayim_farki": sayim_farki,
        "ad_kodda_yok": s.get("ad_kodda_yok"),
        "ad_kodda_yok_uygun": s.get("ad_kodda_yok_uygun"),
        "adi_yazilan_kayit": sum(1 for k in dosyali if k.get("ad")),
        "sayim": s,
    }


def bicimleyici_kiyasi(anahtar: str, proje: Path) -> dict[str, Any]:
    """``ad_kodda_yok`` adresleri ↔ girdinin ``out/naming_map.json``'ında biçimleyicinin
    ``candidates`` / ``not_in_code`` dediği adresler (bilgi; biçimleyici kodu proje genelinde,
    dizin birim başına denetler)."""
    from karadul.reconstruction import cikti_agaci as ca

    yol = proje / INDEKS_DOSYASI
    harita = girdi_koku(anahtar) / "out" / "naming_map.json"
    if not yol.is_file() or not harita.is_file():
        return {"bicimleyici_kiyasi": "ölçülmedi"}
    dizin = json.loads(yol.read_text(encoding="utf-8"))
    bizim = {int(k["adres"], 16) for k in dizin["fonksiyonlar"] if k.get("ad_yazilmadi")}
    adaylar = json.loads(harita.read_text(encoding="utf-8")).get("candidates") or {}
    kodda_yok: set[int] = set()
    for anahtar_, kayit in adaylar.items():
        if not isinstance(kayit, dict) or kayit.get("reason") != "not_in_code":
            continue
        adres = ca.adres_coz(kayit.get("address"))
        if adres is None and anahtar_.startswith("FUN_"):
            adres = ca.adres_coz(anahtar_)
        if adres is not None:
            kodda_yok.add(adres)
    return {"ad_kodda_yok_bicimleyicide_de_not_in_code": len(bizim & kodda_yok),
            "ad_kodda_yok_bicimleyicide_baska": sorted(f"{a:x}" for a in bizim - kodda_yok)[:10]}


def kiyas(kok: Path, taban: str, sonra: str, ikinci: str | None,
          anahtarlar: list[str]) -> list[dict[str, Any]]:
    sonuclar = []
    for an in anahtarlar:
        t = kok / taban / dilim(an) / "proje"
        s = kok / sonra / dilim(an) / "proje"
        to, so = ozetler(t), ozetler(s)
        degisen = sorted(k for k in set(to) & set(so) if to[k] != so[k])
        yalniz_taban = sorted(set(to) - set(so))
        yalniz_sonra = sorted(set(so) - set(to))
        sonuc_s = json.loads((s.parent / "sonuc.json").read_text(encoding="utf-8"))
        kayit: dict[str, Any] = {
            "anahtar": an, "taban_dosya": len(to), "sonra_dosya": len(so),
            "h1_degisen": degisen, "h1_yalniz_taban": yalniz_taban,
            "h1_yalniz_sonra": yalniz_sonra,
            "h1_tuttu": not degisen and not yalniz_taban and yalniz_sonra == [INDEKS_DOSYASI],
            "sonra_basari": sonuc_s["basari"], "sonra_hata": sonuc_s["hata"],
            "files_written_taban_sonra": [
                json.loads((t.parent / "sonuc.json").read_text())["files_written"],
                sonuc_s["files_written"]],
            "index_functions": sonuc_s.get("index_functions"),
            "named_files": sonuc_s.get("named_files"),
        }
        kayit.update(indeks_denetle(s, sonuc_s.get("functions_total")))
        kayit.update(bicimleyici_kiyasi(an, s))
        if ikinci:
            i = kok / ikinci / dilim(an) / "proje" / INDEKS_DOSYASI
            kayit["h3_ikinci_sha256"] = (hashlib.sha256(i.read_bytes()).hexdigest()
                                         if i.is_file() else None)
            kayit["h3_bayt_esit"] = kayit["h3_ikinci_sha256"] == kayit.get("indeks_sha256")
            kayit["h3_ikinci_tohum"] = json.loads(
                (i.parent.parent / "sonuc.json").read_text())["pythonhashseed"] if i.is_file() else None
        print(json.dumps({k: v for k, v in kayit.items() if k != "sayim"}, ensure_ascii=False),
              flush=True)
        sonuclar.append(kayit)
    return sonuclar


def okuyucu(kosular: list[str]) -> list[dict[str, Any]]:
    """H-ek-1: ürün okuyucusu ↔ ``agac_olc.koken_kayitlari`` (adres başına aynı kayıt)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from agac_olc import koken_kayitlari  # noqa: E402

    from karadul.reconstruction.c_project_builder import _read_name_records

    sonuclar = []
    for girdi in kosular:
        ad, _, yol = girdi.partition("=")
        kosu = Path(yol).expanduser()
        betik = koken_kayitlari(kosu)
        rec = sorted(kosu.glob("ws/workspaces/*/*/reconstructed"))
        urun = _read_name_records(rec[0]) if rec else None
        if betik is None or urun is None:
            sonuclar.append({"kosu": ad, "olculmedi": "reconstructed/ yok"})
            continue
        farkli = sorted(a for a in set(betik) | set(urun) if betik.get(a) != urun.get(a))
        kayit = {"kosu": ad, "betik_kayit": len(betik), "urun_kayit": len(urun),
                 "farkli_adres": len(farkli), "ornek": [f"{a:x}" for a in farkli[:5]]}
        print(json.dumps(kayit, ensure_ascii=False), flush=True)
        sonuclar.append(kayit)
    return sonuclar


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--kok", required=True, type=Path)
    ap.add_argument("--ozet", type=Path, default=None, help="sonuç listesini bu JSON'a yaz")
    alt = ap.add_subparsers(dest="komut", required=True)
    o = alt.add_parser("oynat")
    o.add_argument("--kol", required=True)
    o.add_argument("--duzen", choices=("kume", "ad"), default=None,
                   help="binary_reconstruction.cikti_agaci_duzeni (ÇA-C); verilmezse öntanım")
    o.add_argument("anahtar", nargs="*")
    k = alt.add_parser("kiyas")
    k.add_argument("--taban", required=True)
    k.add_argument("--sonra", required=True)
    k.add_argument("--ikinci", default=None)
    k.add_argument("anahtar", nargs="*")
    d = alt.add_parser("denetle", help="tek kolda dizin denetimi (H2, H4, H5; taban kıyası yok)")
    d.add_argument("--kol", required=True)
    d.add_argument("anahtar", nargs="+")
    r = alt.add_parser("okuyucu")
    r.add_argument("--kosu", action="append", required=True, metavar="AD=KÖK")
    args = ap.parse_args(argv)

    kok = args.kok.expanduser().resolve()
    _koru(kok)
    kok.mkdir(parents=True, exist_ok=True)
    if args.komut == "oynat":
        sonuc: Any = oynat(kok, args.kol, list(args.anahtar) or list(TUM_ANAHTAR), args.duzen)
    elif args.komut == "kiyas":
        sonuc = kiyas(kok, args.taban, args.sonra, args.ikinci,
                      list(args.anahtar) or list(TUM_ANAHTAR))
    elif args.komut == "denetle":
        sonuc = []
        for an in args.anahtar:
            proje = kok / args.kol / dilim(an) / "proje"
            s = json.loads((proje.parent / "sonuc.json").read_text(encoding="utf-8"))
            kayit = {"anahtar": an, "girdi": s.get("girdi"), "basari": s["basari"]}
            kayit.update(indeks_denetle(proje, s.get("functions_total")))
            kayit.update(bicimleyici_kiyasi(an, proje))
            print(json.dumps({k: v for k, v in kayit.items() if k != "sayim"}, ensure_ascii=False))
            sonuc.append(kayit)
    else:
        sonuc = okuyucu(args.kosu)
    if args.ozet is not None:
        args.ozet.parent.mkdir(parents=True, exist_ok=True)
        args.ozet.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n",
                             encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
