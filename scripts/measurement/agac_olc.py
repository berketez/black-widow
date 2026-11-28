#!/usr/bin/env python
"""ÇA-A ölçümü: çıktı ağacı çekirdeğini (``karadul/reconstruction/cikti_agaci.py``) VAR OLAN bir
koşu çıktısına uygular ve sayar; ``scripts/arge/cikti/kuru_agac.py``'nin çekirdeği kullanan sürümü.

Salt okur: koşu köklerine hiçbir şey yazmaz, hiçbir dosya taşımaz, Ghidra ve ikili çalıştırmaz.
Kural çekirdektedir; bu betik yalnız okur, çekirdeği çağırır, sayar.

Girdi (koşu kökü başına):
- ``out/src/src/**/*.c``: bugünkü ağaç; fonksiyon kimliği dosyadaki ``// Address:`` başlığı
  (birleşik dosyada birden çok başlık);
- ``out/naming_map.json`` ``mappings``: koda yazılmış adlar (``ad_haritasi_kayitlari``);
- ``ws/workspaces/*/*/static/go_functions.json`` (varsa): ``buildinfo`` (ana modül) ve fonksiyon
  başına kaynak dosyası / satır (dizin dosyasına yazılır, yola girmez).

Kullanım (worktree kökünden; ``PYTHONPATH=.`` şart: betik yoluyla çalıştırılınca ``karadul``
düzenlenebilir kurulumdan, yani ana ağaçtan yüklenebilir)::

    PYTHONHASHSEED=0 PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python scripts/measurement/agac_olc.py \
        --kosu ollama=<kök> --kosu tmux=<kök> --cikti <dizin> [--dizin-yaz] [--kiyas kuru_agac.json]

Çıktı: ``<dizin>/agac_olc[_sinifsiz][_karisik<T>].json`` (koşu başına sayım), ``.md`` (tablo);
``--dizin-yaz`` ile ``<dizin>/indeks<ek>/<ad>.function_index.json`` (``ad`` düzeni). Dizin
dosyaları ad taşır: depoya girmez, koşu kökünde kalır. ``--kiyas`` ile ``kuru_agac.json``'ın ortak
sayılarıyla alan alan karşılaştırma (``kiyas<ek>.json``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from karadul.analyzers.ustveri.go_pclntab import ana_modul_bul, fonksiyon_paketi
from karadul.reconstruction import cikti_agaci as ca

ADRES_RE = re.compile(r"^// Address:\s+(\S+)\s*$", re.MULTILINE)
# ``kuru_agac.py``'nin yol kaynağı adı → çekirdeğin adı (§6). Yalnız karşılaştırma için.
KURU_KAYNAK_ADI = {"eski": ca.KAYNAK_KUME}
KIYAS_ALANLARI = (
    "fonksiyon", "tekil_adres", "adres_basliksiz_dosya", "ad_haritasi_kaydi", "uygun_kayit",
    "uygun_ama_agacta_adresi_yok", "yolu_degisen_fonksiyon", "birlesik_dosyadan_cikan_fonksiyon",
    "uyesi_degisen_birlesik_dosya", "cozumden_sonra_cakisan_yol", "go_sinif_dizini",
    "ana_modul_var")
KIYAS_CAKISMA = ("grup", "uye", "yalniz_harf_farki_olan_grup", "eski_yolla_cakisan_grup")


def agac_oku(out_src: Path) -> tuple[dict[int, str], int, int]:
    """Bugünkü ağaç: adres → ``src/…`` yolu; adres başlığı taşımayan ``.c`` sayısı; iki dosyada
    birden geçen adres sayısı (yol sözlükte yazım sırasıyla ilk dosyanınki kalır)."""
    yollar: dict[int, str] = {}
    adressiz = tekrar = 0
    for dosya in sorted((out_src / "src").rglob("*.c")):
        goreli = dosya.relative_to(out_src).as_posix()
        adresler = [ca.adres_coz(m) for m in ADRES_RE.findall(dosya.read_text(errors="replace"))]
        adresler = [a for a in adresler if a is not None]
        if not adresler:
            adressiz += 1
            continue
        for a in adresler:
            if a in yollar:
                tekrar += 1
                continue
            yollar[a] = goreli
    return yollar, adressiz, tekrar


def go_oku(kosu: Path) -> dict[str, Any] | None:
    """Çalışma alanındaki ``go_functions.json`` (yazım sırasında ilk okunabilen)."""
    for yol in sorted(kosu.glob("ws/workspaces/*/*/static/go_functions.json")):
        try:
            return json.loads(yol.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
    return None


def go_ek_kur(go: dict[str, Any] | None) -> dict[int, dict[str, Any]]:
    """Adres → ``{"kaynak_dosya", "satir"}`` (okuyucunun ``giris`` adresiyle)."""
    ek: dict[int, dict[str, Any]] = {}
    for g in (go or {}).get("fonksiyonlar") or []:
        adres = ca.adres_coz(g.get("giris"))
        if adres is not None:
            ek[adres] = {"kaynak_dosya": g.get("dosya"), "satir": g.get("baslangic_satiri")}
    return ek


# ``output_formatter._build_naming_map``'in c_namer adımındaki yer tutucu önekleri (orada yerel
# değişken; içe aktarılamıyor). Yalnız köken kaydı kıyası için.
C_NAMER_YER_TUTUCU_ONEKLERI = ("FUN_", "DAT_", "sub_", "thunk_")


def _json(yol: Path) -> Any:
    try:
        return json.loads(yol.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def koken_kayitlari(kosu: Path) -> dict[int, ca.AdKaydi] | None:
    """Ad haritası yerine köken kaydından kurulan girdi (ÇA-B'nin okuyacağı kaynak; §1.3).

    Okuma ``output_formatter``'ın iki adımını izler: (6) c_namer'ın ``reconstructed/src[_iterN]/
    naming_map.json`` ``global`` satırları + kardeş ``naming_provenance.json`` ``global`` kaydı
    (sonraki yineleme kazanır); (7) aynı köken kayıtlarının ve ``name_merger_provenance*.json``'ın
    ``name_merger.decisions`` bölümündeki koda giden ``üst veriden`` kararları. ``_separate_candidates``
    (kodda uygulanmış mı denetimi) YAPILMAZ: kurucu ad haritasından önce koşar.
    """
    kokler = sorted(kosu.glob("ws/workspaces/*/*/reconstructed"))
    if not kokler:
        return None
    rec = kokler[0]
    haritalar = [rec / "src" / "naming_map.json"] if (rec / "src" / "naming_map.json").is_file() else []
    yinelemeler = sorted(
        (p for p in rec.glob("src_iter*") if (p / "naming_map.json").is_file()),
        key=lambda p: int(p.name[len("src_iter"):]) if p.name[len("src_iter"):].isdigit() else -1)
    haritalar += [p / "naming_map.json" for p in yinelemeler]
    anahtarli: dict[str, tuple[int | None, ca.AdKaydi]] = {}
    for harita in haritalar:
        veri = _json(harita)
        genel = veri.get("global") if isinstance(veri, dict) else None
        koken = _json(harita.parent / "naming_provenance.json")
        koken_genel = koken.get("global") if isinstance(koken, dict) else None
        koken_genel = koken_genel if isinstance(koken_genel, dict) else {}
        for anahtar, yeni in (genel or {}).items() if isinstance(genel, dict) else ():
            if (not isinstance(anahtar, str) or not isinstance(yeni, str) or not yeni
                    or yeni == anahtar or not anahtar.startswith(C_NAMER_YER_TUTUCU_ONEKLERI)):
                continue
            adres = ca.adres_coz(anahtar) if anahtar.startswith("FUN_") else None
            anahtarli[anahtar] = (adres, ca.c_namer_kaydi(yeni, koken_genel.get(anahtar)))
    karar_yollari = [h.parent / "naming_provenance.json" for h in haritalar]
    karar_yollari += sorted(rec.glob("name_merger_provenance*.json"))
    for yol in karar_yollari:
        veri = _json(yol)
        bolum = veri.get("name_merger") if isinstance(veri, dict) else None
        kararlar = bolum.get("decisions") if isinstance(bolum, dict) else None
        for anahtar, karar in (kararlar or {}).items() if isinstance(kararlar, dict) else ():
            if not isinstance(anahtar, str) or not isinstance(karar, dict):
                continue
            kayit = ca.karar_kaydi(anahtar, karar)
            if kayit is None:
                continue
            adres = ca.adres_coz(karar.get("adres"))
            if adres is None and anahtar.startswith("FUN_"):
                adres = ca.adres_coz(anahtar)
            anahtarli[anahtar] = (adres, kayit)
    sonuc: dict[int, ca.AdKaydi] = {}
    for anahtar in sorted(anahtarli):
        adres, kayit = anahtarli[anahtar]
        if adres is not None:
            sonuc[adres] = kayit
    return sonuc


def koken_kiyasi(kume_yollari: dict[int, str], harita_kayitlari: dict[int, ca.AdKaydi],
                 koken: dict[int, ca.AdKaydi], ana_modul: str | None, go_sinif_dizini: bool,
                 harita_plani: dict[int, ca.YolKarari]) -> dict[str, Any]:
    """Köken kaydından kurulan girdiyle yol kararları ad haritasınınkiyle aynı mı."""
    plan, _ = ca.yol_plani(kume_yollari, koken, ana_modul, go_sinif_dizini=go_sinif_dizini)
    h_uygun = {a: (k.ad, k.kaynak, k.ozgun_ad) for a, k in harita_kayitlari.items() if ca.uygun(k)}
    k_uygun = {a: (k.ad, k.kaynak, k.ozgun_ad) for a, k in koken.items() if ca.uygun(k)}
    return {
        "kayit": len(koken),
        "uygun_kayit": len(k_uygun),
        "yalniz_ad_haritasinda_uygun": len(set(h_uygun) - set(k_uygun)),
        "yalniz_koken_kaydinda_uygun": len(set(k_uygun) - set(h_uygun)),
        "iki_tarafta_uygun_ama_farkli": sum(1 for a in set(h_uygun) & set(k_uygun)
                                           if h_uygun[a] != k_uygun[a]),
        "yolu_farkli_fonksiyon": sum(1 for a in plan if plan[a].yol != harita_plani[a].yol),
    }


def karistir(sozluk: dict[Any, Any], tohum: int | None) -> dict[Any, Any]:
    """H-ek-1: girdi sözlüğünün sırasını tohumlu karıştır (``None`` → olduğu gibi)."""
    if tohum is None:
        return sozluk
    ogeler = list(sozluk.items())
    random.Random(tohum).shuffle(ogeler)
    return dict(ogeler)


def kosu_say(kosu: Path, ad: str, go_sinif_dizini: bool, tohum: int | None,
             dizin_yolu: Path | None, koken: bool = False) -> dict[str, Any]:
    """Bir koşu kökünün sayımı (bugün ↔ çekirdeğin kuralı)."""
    out = kosu / "out"
    kume_yollari, adressiz, tekrar = agac_oku(out / "src")
    harita = json.loads((out / "naming_map.json").read_text(encoding="utf-8"))
    mappings = harita.get("mappings") or {}
    kayitlar = ca.ad_haritasi_kayitlari(mappings)
    adres_sayisi: Counter[int] = Counter()
    for anahtar, k in mappings.items():
        if isinstance(k, dict):
            a = ca.adres_coz(k.get("address"))
            if a is None and anahtar.startswith("FUN_"):
                a = ca.adres_coz(anahtar)
            if a is not None:
                adres_sayisi[a] += 1
    go = go_oku(kosu)
    ana_modul = ana_modul_bul(go.get("buildinfo")) if go else None
    go_ek = go_ek_kur(go)

    girdi_yollar = karistir(kume_yollari, tohum)
    girdi_kayitlar = karistir(kayitlar, None if tohum is None else tohum + 1)
    plan, cakisma = ca.yol_plani(girdi_yollar, girdi_kayitlar, ana_modul,
                                 go_sinif_dizini=go_sinif_dizini)
    dizin = ca.dizin_kur(girdi_yollar, girdi_kayitlar, ana_modul, program=ad,
                         go_sinif_dizini=go_sinif_dizini, go_ek=karistir(go_ek, tohum))
    metin = ca.dizin_metni(dizin)
    kume_metni = ca.dizin_metni(ca.dizin_kur(girdi_yollar, girdi_kayitlar, ana_modul, program=ad,
                                             duzen=ca.DUZEN_KUME, go_sinif_dizini=go_sinif_dizini,
                                             go_ek=go_ek))
    if dizin_yolu is not None:
        dizin_yolu.mkdir(parents=True, exist_ok=True)
        (dizin_yolu / f"{ad}.function_index.json").write_text(metin, encoding="utf-8")

    bugun: Counter[str] = Counter(kume_yollari.values())
    yeni: Counter[str] = Counter(k.yol for k in plan.values())
    tasinan = [k for k in plan.values() if k.yol != k.kume_yolu]
    uygunlar = {a: k for a, k in kayitlar.items() if ca.uygun(k)}
    etiketli_guvenli = [k for k in kayitlar.values()
                        if k.etiket in ca.UYGUN_ETIKETLER and isinstance(k.guven, float)
                        and k.guven >= ca.AD_ESIGI]
    go_tasinan = [k for k in tasinan if k.yol_kaynagi == ca.KAYNAK_GO]
    sonuc: dict[str, Any] = {
        "kosu": str(kosu),
        "go_sinif_dizini": go_sinif_dizini,
        "girdi_karistirma_tohumu": tohum,
        "ana_modul_var": ana_modul is not None,
        "fonksiyon": len(kume_yollari),
        "tekil_adres": len(kume_yollari),
        "iki_dosyada_gecen_adres": tekrar,
        "adres_basliksiz_dosya": adressiz,
        "ad_haritasi_kaydi": len(kayitlar),
        "ayni_adrese_birden_cok_kayit": sum(1 for n in adres_sayisi.values() if n > 1),
        "uygun_kayit": len(uygunlar),
        "tanimlayici_olmayan_icin_dusen": len(etiketli_guvenli) - len(uygunlar),
        "uygun_ama_agacta_adresi_yok": sum(1 for a in uygunlar if a not in kume_yollari),
        "bugun": ca.agac_sayimi(bugun),
        "yeni": ca.agac_sayimi(yeni),
        "yolu_degisen_fonksiyon": len(tasinan),
        "birlesik_dosyadan_cikan_fonksiyon": sum(1 for k in tasinan if k.birlesik),
        "uyesi_degisen_birlesik_dosya": len({k.kume_yolu for k in tasinan if k.birlesik}),
        "yol_kaynagi": dict(sorted(Counter(k.yol_kaynagi for k in plan.values()).items())),
        "go_sinif_fonksiyon": dict(sorted(Counter(
            k.sinif_dizini for k in plan.values() if k.yol_kaynagi == ca.KAYNAK_GO).items())),
        "cakisma": cakisma.sozluk(),
        "donusum": dict(sorted(Counter(d for k in plan.values() for d in k.donusum).items())),
        "cozumden_sonra_cakisan_yol": cakisma.cozumden_sonra_cakisan_yol,
        # ÇA-C için bilgi: P-ÜV6c'nin ürün paketi kuralı (``fonksiyon_paketi``) ile tasarımın
        # ``paket_adi``'sı bu fonksiyonlarda farklı paket veriyor (yola girmez; yalnız sayı).
        "paket_adi_fonksiyon_paketi_farkli": sum(
            1 for k in go_tasinan
            if kayitlar[k.adres].ozgun_ad and fonksiyon_paketi(kayitlar[k.adres].ozgun_ad) != k.paket),
        "go_ek_adresi_eslesen": sum(1 for k in go_tasinan if k.adres in go_ek),
        "dizin_sayim": dizin["sayim"],
        "dizin_sha256": hashlib.sha256(metin.encode("utf-8")).hexdigest(),
        "dizin_bayt": len(metin.encode("utf-8")),
        "kume_duzeni_dizin_sha256": hashlib.sha256(kume_metni.encode("utf-8")).hexdigest(),
    }
    if koken:
        koken_girdisi = koken_kayitlari(kosu)
        sonuc["koken_kiyasi"] = ("veri yok (reconstructed/ bulunamadı)" if koken_girdisi is None
                                 else koken_kiyasi(kume_yollari, kayitlar, koken_girdisi, ana_modul,
                                                   go_sinif_dizini, plan))
    return sonuc


def kiyasla(bizim: dict[str, dict[str, Any]], kuru: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """``kuru_agac.json``'ın ortak sayılarıyla alan alan karşılaştırma."""
    farklar: list[dict[str, Any]] = []
    sira_farki: list[dict[str, Any]] = []
    kiyaslanan = 0

    def es(kosu: str, alan: str, k: Any, b: Any) -> None:
        nonlocal kiyaslanan
        kiyaslanan += 1
        if k != b:
            farklar.append({"kosu": kosu, "alan": alan, "kuru_agac": k, "agac_olc": b})

    for ad in sorted(set(bizim) & set(kuru)):
        b, k = bizim[ad], kuru[ad]
        if "olculmedi" in k or "olculmedi" in b:
            continue
        for alan in KIYAS_ALANLARI:
            es(ad, alan, k.get(alan), b.get(alan))
        for taraf in ("bugun", "yeni"):
            for alan, deger in sorted(k[taraf].items()):
                if alan == "en_kalabalik_10":
                    # ``kuru_agac`` eşitleri dosya okuma sırasıyla (``most_common``), çekirdek
                    # yazımla sıralar (açık anahtar): sayı dizisi kıyaslanır, ad sırası ayrıca.
                    es(ad, f"{taraf}.{alan}.sayilar", [n for _, n in deger],
                       [n for _, n in b[taraf][alan]])
                    if deger != b[taraf][alan]:
                        sira_farki.append({"kosu": ad, "alan": f"{taraf}.{alan}"})
                    continue
                es(ad, f"{taraf}.{alan}", deger, b[taraf].get(alan))
        es(ad, "yol_kaynagi", dict(sorted(Counter(
            {KURU_KAYNAK_ADI.get(x, x): n for x, n in k["yol_kaynagi"].items()}).items())),
            b["yol_kaynagi"])
        es(ad, "go_sinif_fonksiyon", dict(sorted(k["go_sinif_fonksiyon"].items())),
           b["go_sinif_fonksiyon"])
        for alan in KIYAS_CAKISMA:
            es(ad, f"cakisma.{alan}", k["cakisma"].get(alan), b["cakisma"].get(alan))
        for alan in sorted(set(k["donusum"]) | {ca.DONUSUM_DIZIN_KARAKTERI, ca.DONUSUM_AYRILMIS_AD,
                                                 ca.DONUSUM_KISALTMA, ca.DONUSUM_CAKISMA_EKI}):
            es(ad, f"donusum.{alan}", k["donusum"].get(alan, 0), b["donusum"].get(alan, 0))
    ek_kural = {ad: {d: n for d, n in b["donusum"].items()
                     if d in (ca.DONUSUM_KURUCU_ADI, ca.DONUSUM_DIZIN_HARF_EKI, ca.DONUSUM_YOL_SINIRI)}
                for ad, b in sorted(bizim.items()) if "olculmedi" not in b}
    return {"kiyaslanan_alan": kiyaslanan, "fark": farklar,
            "esitlerde_ad_sirasi_farkli": sira_farki,
            "yalniz_cekirdekte_olan_dallar": ek_kural}


def tablo(sonuclar: dict[str, dict[str, Any]]) -> str:
    """Koşu başına özet tablo (Markdown; ``kuru_agac.md`` ile aynı sütunlar + ek sütunlar)."""
    satirlar = [
        "| Koşu | Fonksiyon | Dosya bugün → yeni | Dizin bugün → yeni | En kalabalık dizin bugün → yeni "
        "| Adı addan gelen dosya bugün → yeni | Yolu değişen fonksiyon | Çakışma grubu / üye "
        "| En uzun yol bugün → yeni | Kısaltılan | Kurucu adı | Çözümden sonra çakışan |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for ad, s in sonuclar.items():
        b, y = s["bugun"], s["yeni"]
        satirlar.append(
            f"| {ad} | {s['fonksiyon']} | {b['dosya']} → {y['dosya']} | {b['dizin']} → {y['dizin']} "
            f"| {b['en_kalabalik_10'][0][1]} → {y['en_kalabalik_10'][0][1]} "
            f"| {b['adi_addan_gelen_dosya']} → {y['adi_addan_gelen_dosya']} "
            f"| {s['yolu_degisen_fonksiyon']} | {s['cakisma']['grup']} / {s['cakisma']['uye']} "
            f"| {b['en_uzun_yol']} → {y['en_uzun_yol']} | {s['donusum'].get('kisaltma', 0)} "
            f"| {s['cakisma']['kurucu_adi']} | {s['cozumden_sonra_cakisan_yol']} |")
    return "\n".join(satirlar) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--kosu", action="append", required=True, metavar="AD=KÖK",
                    help="koşu kökü (içinde out/ ve ws/); birden çok verilebilir")
    ap.add_argument("--cikti", required=True, type=Path, help="sayım dosyalarının dizini")
    ap.add_argument("--go-sinif-dizini", choices=("evet", "hayir"), default="evet",
                    help="Go ağacında kendi / bagimlilik / standart düzeyi (karar K-2)")
    ap.add_argument("--karistir", type=int, default=None, metavar="TOHUM",
                    help="girdi sözlüklerinin sırasını tohumlu karıştır (H-ek-1)")
    ap.add_argument("--dizin-yaz", action="store_true",
                    help="koşu başına function_index.json'ı --cikti altına yaz")
    ap.add_argument("--kiyas", type=Path, default=None, help="kuru_agac.json ile karşılaştır")
    ap.add_argument("--koken", action="store_true",
                    help="girdiyi köken kaydından da kur ve yol kararlarını karşılaştır (ÇA-B)")
    args = ap.parse_args(argv)

    sinifli = args.go_sinif_dizini == "evet"
    ek = ("" if sinifli else "_sinifsiz") + (
        "" if args.karistir is None else f"_karisik{args.karistir}")
    dizin_yolu = args.cikti / f"indeks{ek}" if args.dizin_yaz else None
    sonuclar: dict[str, dict[str, Any]] = {}
    for girdi in args.kosu:
        ad, _, kok = girdi.partition("=")
        kosu = Path(kok).expanduser()
        if not (kosu / "out" / "naming_map.json").is_file() or not (kosu / "out" / "src" / "src").is_dir():
            print(f"{ad}: ölçülmedi ({kosu}/out eksik)", file=sys.stderr)
            sonuclar[ad] = {"olculmedi": f"{kosu}/out eksik"}
            continue
        sonuclar[ad] = kosu_say(kosu, ad, sinifli, args.karistir, dizin_yolu, args.koken)
        if args.koken:
            print(f"{ad}: köken kıyası {sonuclar[ad]['koken_kiyasi']}")
    olculen = {a: s for a, s in sonuclar.items() if "olculmedi" not in s}
    args.cikti.mkdir(parents=True, exist_ok=True)
    kural = {"kural_surumu": ca.KURAL_SURUMU, "govde_siniri": ca.GOVDE_SINIRI,
             "yol_siniri": ca.YOL_SINIRI, "ad_esigi": ca.AD_ESIGI,
             "uygun_etiketler": list(ca.UYGUN_ETIKETLER), "go_sinif_dizini": args.go_sinif_dizini}
    (args.cikti / f"agac_olc{ek}.json").write_text(
        json.dumps({"kural": kural, "kosular": sonuclar}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    metin = tablo(olculen)
    (args.cikti / f"agac_olc{ek}.md").write_text(metin, encoding="utf-8")
    print(metin)
    if args.kiyas is not None:
        kuru = json.loads(args.kiyas.read_text(encoding="utf-8"))["kosular"]
        sonuc = kiyasla(olculen, kuru)
        (args.cikti / f"kiyas{ek}.json").write_text(
            json.dumps(sonuc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"kıyas: {sonuc['kiyaslanan_alan']} alan, {len(sonuc['fark'])} fark")
        for f in sonuc["fark"]:
            print(f"  FARK {f['kosu']} {f['alan']}: kuru_agac={f['kuru_agac']} agac_olc={f['agac_olc']}")
        print(f"  en kalabalık listesinde eşitlerin ad sırası farklı: "
              f"{len(sonuc['esitlerde_ad_sirasi_farkli'])} liste")
        print(f"  yalnız çekirdekte olan dallar: {sonuc['yalniz_cekirdekte_olan_dallar']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
