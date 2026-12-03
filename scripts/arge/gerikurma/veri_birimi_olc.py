#!/usr/bin/env python
"""GK-V1 — ``karadul/reconstruction/gerikurma/veri_birimi.py``'nin ölçümü (ürün dışı; A-41, A-42).

Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/GKV1.md``; ön kayıt
``docs/arge/2026-11-19_mythos/gerikurma/GK-V1_on_kayit.md``.

Hiçbir hedef ikili çalıştırılmaz: özgün ikili yalnız OKUNUR. Süreç başlatan çağrılar yoklamanın
yardımcılarıdır: ``clang -c`` (kendi ürettiğimiz C), ``/usr/bin/nm``, ``/usr/bin/otool``; ``ldr`` alt
komutunda bir kez ``/usr/bin/ld -r`` (yalnız Mach-O; çıktısı çalıştırılmaz). Bağımsız okuyucu ``lief``
yalnız burada (yoklamanın ``ikili_oku`` / ``dogrula_elf``'i). İkililer SIRAYLA işlenir (yük kısıtı).

Alt komutlar::

    kos --s8-taban KÖK --cikti DİZİN [--yalniz ANAHTAR …]    V1–V9 (+ "hepsi" kipinin sayımı)
    ldr --s8-taban KÖK --cikti DİZİN                          mac/tmux: ``ld -r`` sonrası (a)
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))

from karadul.reconstruction.gerikurma import veri_birimi as VB  # noqa: E402


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


#: Başvuru uygulaması (yoklama; değiştirilmez, içe aktarılır): girdi bulma, lief okuyucu, (a) doğrulayıcı.
V = _modul("gkv1_veri_tasima_yokla", DEPO / "scripts/arge/gerikurma/veri_tasima_yokla.py")


def _sha(metin: str) -> str:
    return hashlib.sha256(metin.encode("utf-8")).hexdigest()


def _kunye() -> dict:
    import lief
    return {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
            "betik_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "modul_sha256": hashlib.sha256(Path(VB.__file__).read_bytes()).hexdigest(),
            "yoklama_sha256": hashlib.sha256(Path(V.__file__).read_bytes()).hexdigest(),
            "commit": subprocess.run(["git", "-C", str(DEPO), "rev-parse", "HEAD"], capture_output=True,
                                     text=True, check=False).stdout.strip(),
            "lief": lief.__version__, "python": sys.version.split()[0],
            "uptime": subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout.strip()}


class Girdiler:
    """Bir ikilinin ölçüm girdileri (ürün çıktısından; salt okunur)."""

    def __init__(self, taban: Path, anahtar: str) -> None:
        self.g = V.girdi_bul(taban, anahtar)
        self.metinler = [c.read_text(encoding="utf-8", errors="replace")
                         for c in sorted((self.g.proje / "src").rglob("*.c"))]
        self.function_index = json.loads((self.g.proje / "function_index.json").read_text(encoding="utf-8"))
        self.dokum = json.loads((self.g.statik / "ghidra_data.json").read_text(encoding="utf-8"))

    def uret(self, kip: str = VB.DOKUM_ADLI) -> tuple[VB.Plan, str, dict]:
        """Modülün baştan üretimi (ikili yeniden okunur)."""
        adlar = VB.kod_adlari(self.metinler)
        islevler = VB.islev_adlari(self.function_index)
        plan = VB.plan_kur(self.g.ikili, adlar, islevler, self.dokum, VB.Secenekler(dokum_takma_ad=kip))
        return plan, VB.kaynak(plan), VB.harita(plan)


def _harita_metni(h: dict) -> str:
    return json.dumps(h, ensure_ascii=False, sort_keys=True, indent=1) + "\n"


# ---------------------------------------------------------------- V6: modül ↔ yoklama
def modul_yoklama(ik_l, plan: VB.Plan, kaynak_yok: str, adlar: dict, islevler: dict) -> dict:
    """Aynı girdide modül ↔ yoklama: bölümler, yuva hedefleri, koddaki adların ofsetleri, kaynak metni."""
    tas_l = V.tasinan_bolumler(ik_l, adlar, V.YUVA_BASVURULAN)
    k_l, _r = V.veri_birimi_uret(ik_l, adlar, islevler, V.YUVA_BASVURULAN)
    out = collections.Counter()
    b_l = [(b.ad, b.sinif, b.boy, b.hiza, b.icerik, b.adres) for b in tas_l.values()]
    b_m = [(b.ad, b.sinif, b.boy, b.hiza, b.icerik, b.adres) for b in plan.bolumler]
    out["bolum"] = len(b_m)
    out["bolum_esit"] = sum(1 for x, y in zip(b_l, b_m) if x == y) if len(b_l) == len(b_m) else 0
    out["bolum_bayti"] = sum(b.boy for b in plan.bolumler if b.sinif != VB.S_SIFIR)
    out["bolum_bayti_esit"] = sum(b.boy for b in plan.bolumler if b.sinif != VB.S_SIFIR
                                  and b.ad in tas_l and tas_l[b.ad].icerik == b.icerik)
    ithal_l: dict = {}
    etiket_m = {v: k for k, v in plan.ithal.items()}
    for b in plan.bolumler:
        if b.sinif == VB.S_SIFIR:
            continue
        for p in plan.parcalar[b.ad]:
            if p.yuva is None:
                continue
            out["yuva"] += 1
            y_l = ik_l.yuvalar.get(p.yuva.adres)
            if y_l is None:
                out["yuva_yoklamada_yok"] += 1
                continue
            h_l = V.hedef_coz(y_l, ik_l, tas_l, islevler, ithal_l)
            h_m = p.hedef
            if h_l.tur == "ithal":
                ayni = h_m.tur == "ithal" and etiket_m.get(h_m.simge) == y_l.simge and h_m.ofset == h_l.ofset
            else:
                ayni = (h_l.tur, h_l.simge, h_l.ofset) == (h_m.tur, h_m.simge, h_m.ofset)
            out["yuva_hedefi_esit"] += int(ayni)
    kod = {t.ad: (t.bolum, t.ofset) for t in plan.takma_adlar if t.kaynak == "kod"}
    for ad, adres in adlar.items():
        b = ik_l.bolum_ya_da_son(adres)
        if b is None or b.ad not in tas_l:
            continue
        out["kod_adi"] += 1
        out["kod_adi_ofseti_esit"] += int(kod.get(ad) == (b.ad, adres - b.adres))
    out["kod_adi_modulde_fazla"] = len(set(kod) - {a for a in adlar if (b := ik_l.bolum_ya_da_son(adlar[a]))
                                                    is not None and b.ad in tas_l})
    out["kaynak_metni_esit"] = int(kaynak_yok.split("\n", 1)[1] == k_l.split("\n", 1)[1])
    return dict(out)


# ---------------------------------------------------------------- V7: iki okuyucu
def okuyucu_capraz(ik_m: VB.Ikili, ik_l) -> dict:
    l, u = set(ik_l.yuvalar), set(ik_m.yuvalar)
    esit = 0
    sinif = collections.Counter()
    for a in l & u:
        y, d = ik_l.yuvalar[a], ik_m.yuvalar[a]
        ayni = (y.simge, y.ek) == (d.simge, d.ek) if y.simge is not None else (d.simge is None and d.hedef == y.hedef)
        esit += int(ayni)
        if not ayni:
            sinif[y.tur] += 1
    z_l = {y.simge for y in ik_l.yuvalar.values() if y.simge and y.zayif}
    z_m = {y.simge for y in ik_m.yuvalar.values() if y.simge and y.zayif}
    bl = [(b.ad, b.adres, b.boy, b.sinif, b.hiza, b.icerik) for b in ik_l.bolumler]
    bm = [(b.ad, b.adres, b.boy, b.sinif, b.hiza, b.icerik) for b in ik_m.bolumler]
    return {"lief": len(l), "urun": len(u), "ortak": len(l & u), "hedef_esit": esit,
            "fark_sinifi": dict(sinif), "bolum_lief": len(bl), "bolum_urun": len(bm),
            "bolum_esit": int(bl == bm), "zayif_lief": len(z_l), "zayif_urun": len(z_m),
            "zayif_esit": int(z_l == z_m)}


# ---------------------------------------------------------------- V5: döküm takma adları nesnede
def dokum_takma_ad_denetle(nesne_okuma: dict, plan: VB.Plan) -> dict:
    """Döküm kaynaklı takma adların nesnedeki ofseti ↔ özgün ofset (yoklamanın nesne okuyucusuyla)."""
    s = nesne_okuma["simge"]
    simgeler = {b.ad: VB.bolum_simgesi(b) for b in plan.bolumler}
    out = collections.Counter()
    for t in plan.takma_adlar:
        if t.kaynak != "dokum":
            continue
        out["takma_ad"] += 1
        a, b = s.get(t.ad), s.get(simgeler[t.bolum])
        if a is None or b is None:
            out["nesnede_yok"] += 1
        elif a[0] == b[0] and a[1] - b[1] == t.ofset:
            out["esit"] += 1
        else:
            out["ofset_farkli"] += 1
    return dict(out)


def _nesne_oku(nesne: Path, bicim: str) -> dict:
    return V.elf_nesne_oku(nesne) if bicim == "elf" else V.macho_nesne_oku(nesne)


# ---------------------------------------------------------------- kos
def kos_tek(taban: Path, anahtar: str, kok: Path) -> dict:
    t0 = time.time()
    gd = Girdiler(taban, anahtar)
    etiket = anahtar.replace("/", "__")
    d = kok / etiket
    d.mkdir(parents=True, exist_ok=True)
    plan, kaynak, harita = gd.uret()
    plan2, kaynak2, harita2 = gd.uret()                     # V9: ikinci üretim, baştan
    (d / "veri.c").write_text(kaynak, encoding="utf-8")
    (d / "veri_haritasi.json").write_text(_harita_metni(harita), encoding="utf-8")
    out: dict = {"anahtar": anahtar, "bicim": plan.bicim, "sayaclar": plan.sayaclar,
                 "kapsam_disi": plan.kapsam_disi, "tasinmayan_neden": harita["tasinmayan_neden"],
                 "kaynak_bayt": len(kaynak.encode("utf-8"))}
    out["V9"] = {"kaynak_sha_esit": int(_sha(kaynak) == _sha(kaynak2)),
                 "harita_sha_esit": int(_sha(_harita_metni(harita)) == _sha(_harita_metni(harita2))),
                 "kaynak_sha256": _sha(kaynak), "harita_sha256": _sha(_harita_metni(harita))}
    out["V8"] = VB.oz_denetim(plan)
    # V1: derleme
    r = V.derle(d / "veri.c", d / "veri.o", plan.bicim)
    out["V1"] = {"cikis": r.returncode, "stderr_satir": len(r.stderr.splitlines())}
    if r.returncode != 0:
        (d / "derleme_stderr.txt").write_text(r.stderr, encoding="utf-8")
    # bağımsız okuyucu (lief) ve yoklamanın girdileri
    ik_l = V.ikili_oku(gd.g.ikili)
    adlar = VB.kod_adlari(gd.metinler)
    islevler = VB.islev_adlari(gd.function_index)
    if r.returncode == 0:
        a = V.dogrula_elf(ik_l, adlar, islevler, d / "veri.o", V.YUVA_BASVURULAN)
        out["V2"] = {"bayt": a["bayt"], "esit": a["bayt_esit"]}
        out["V3"] = {"yuva": a["yuva"], "esit": a["yuva_esit"], "fark": a["yuva_farki"],
                     "tasinmayan_hedef": plan.sayaclar["hedef_sinifi"].get("tasinmayan", 0)}
        out["V4"] = {"takma_ad": a["takma_ad"], "esit": a["takma_ad_esit"], "nesnede_yok": a["takma_ad_nesnede_yok"],
                     "tasinan_bolum_disi": plan.sayaclar["kod_adi_tasinan_bolum_disi"]}
        out["bolum_nesnesi"] = {"var": a["bolum_nesnesi"], "eksik": a["bolum_nesnesi_eksik"]}
        out["V5"] = dokum_takma_ad_denetle(_nesne_oku(d / "veri.o", plan.bicim), plan)
        tum = {t.ad: t.adres for t in plan.takma_adlar}
        out["nm_tum_takma_ad"] = V.dogrula_nm(ik_l, tum, d / "veri.o", V.YUVA_BASVURULAN)
    # V6: modül ↔ yoklama (döküm adları kapalı kipte kaynak metni dahil)
    plan_yok = VB.plan_kur_ikili(VB.ikili_oku(gd.g.ikili.read_bytes(), str(gd.g.ikili)), adlar, islevler,
                                 gd.dokum, VB.Secenekler(dokum_takma_ad=VB.DOKUM_YOK))
    out["V6"] = modul_yoklama(ik_l, plan_yok, VB.kaynak(plan_yok), adlar, islevler)
    out["V6"]["adli_kip_kaynak_farki_yalniz_dokum_takma_adi"] = int(
        _takma_adsiz(kaynak, plan) == _takma_adsiz(VB.kaynak(plan_yok), plan_yok))
    # V7: iki okuyucu
    out["V7"] = okuyucu_capraz(plan.ikili, ik_l)
    # "hepsi" kipi: sayım + derleme + nm
    p_h, k_h, _h = gd.uret(VB.DOKUM_HEPSI)
    (d / "veri_hepsi.c").write_text(k_h, encoding="utf-8")
    r_h = V.derle(d / "veri_hepsi.c", d / "veri_hepsi.o", plan.bicim)
    hep = {"takma_ad": p_h.sayaclar["takma_ad"], "takma_ad_dokum": p_h.sayaclar["takma_ad_dokum"],
           "dokum": p_h.sayaclar["dokum"], "derleme_cikis": r_h.returncode,
           "kaynak_bayt": len(k_h.encode("utf-8"))}
    if r_h.returncode == 0:
        hep["nm"] = V.dogrula_nm(ik_l, {t.ad: t.adres for t in p_h.takma_adlar}, d / "veri_hepsi.o",
                                 V.YUVA_BASVURULAN)
    out["hepsi_kipi"] = hep
    out["sure_sn"] = round(time.time() - t0, 1)
    return out


def _takma_adsiz(kaynak: str, plan: VB.Plan) -> str:
    """Kaynaktan döküm kaynaklı takma ad satırları ve ilk satır çıkarılmış hâli."""
    dok = {VB.c_adi_simge(t.ad, plan.bicim) for t in plan.takma_adlar if t.kaynak == "dokum"}
    satirlar = []
    for s in kaynak.split("\n")[1:]:
        p = s.strip().strip('"').replace("\\n", "").split()
        if len(p) >= 2 and p[0] in (".globl", ".alt_entry", ".set") and p[1].rstrip(",") in dok:
            continue
        satirlar.append(s)
    return "\n".join(satirlar)


TOPLANAN = (("V2", "bayt"), ("V2", "esit"), ("V3", "yuva"), ("V3", "esit"), ("V3", "tasinmayan_hedef"),
            ("V4", "takma_ad"), ("V4", "esit"), ("V4", "tasinan_bolum_disi"), ("V5", "takma_ad"), ("V5", "esit"),
            ("V7", "lief"), ("V7", "urun"), ("V7", "hedef_esit"), ("V6", "bolum"), ("V6", "bolum_esit"),
            ("V6", "yuva"), ("V6", "yuva_hedefi_esit"), ("V6", "kod_adi"), ("V6", "kod_adi_ofseti_esit"),
            ("V6", "kaynak_metni_esit"), ("V6", "adli_kip_kaynak_farki_yalniz_dokum_takma_adi"),
            ("V9", "kaynak_sha_esit"), ("V9", "harita_sha_esit"), ("bolum_nesnesi", "var"))


def komut_kos(a: argparse.Namespace) -> int:
    a.cikti.mkdir(parents=True, exist_ok=True)
    ozet = a.cikti / "ozet"
    (ozet / "ikili").mkdir(parents=True, exist_ok=True)
    out = {"kunye_basta": _kunye(), "s8_taban": str(a.s8_taban), "ikililer": []}
    top = collections.Counter()
    for anahtar in (a.yalniz or V.ANAHTARLAR):
        s = kos_tek(a.s8_taban, anahtar, a.cikti / "uretim")
        out["ikililer"].append(s)
        (ozet / "ikili" / (anahtar.replace("/", "__") + ".json")).write_text(
            json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
        for k1, k2 in TOPLANAN:
            v = s.get(k1, {}).get(k2)
            if isinstance(v, int):
                top[f"{k1}.{k2}"] += v
        top["V1.derlendi"] += int(s["V1"]["cikis"] == 0)
        top["V8.temiz"] += int(s["V8"]["temiz"])
        top["takma_ad_toplam"] += s["sayaclar"]["takma_ad"]
        top["hepsi.takma_ad"] += s["hepsi_kipi"]["takma_ad"]
        top["hepsi.derlendi"] += int(s["hepsi_kipi"]["derleme_cikis"] == 0)
        top["hepsi.nm_esit"] += s["hepsi_kipi"].get("nm", {}).get("takma_ad_esit", 0)
        print(f"{anahtar}: V1 {s['V1']['cikis']} V2 {s.get('V2')} V3 {s.get('V3', {}).get('esit')}/"
              f"{s.get('V3', {}).get('yuva')} V4 {s.get('V4', {}).get('esit')}/{s.get('V4', {}).get('takma_ad')} "
              f"V5 {s.get('V5')} V8 {s['V8']['temiz']} ({s['sure_sn']} sn)", flush=True)
    out["toplam"] = dict(sorted(top.items()))
    out["ikili_sayisi"] = len(out["ikililer"])
    out["kunye_sonda"] = _kunye()
    (ozet / "kos_ozet.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(out["toplam"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------- ldr (mac/tmux; bir kez)
def komut_ldr(a: argparse.Namespace) -> int:
    anahtar = "mac/tmux"
    d = a.cikti / "uretim" / anahtar.replace("/", "__")
    gd = Girdiler(a.s8_taban, anahtar)
    plan, kaynak, _h = gd.uret()
    if not (d / "veri.o").is_file() or (d / "veri.c").read_text(encoding="utf-8") != kaynak:
        raise SystemExit("önce kos (mac/tmux) — veri.o yok ya da kaynak değişmiş")
    r = subprocess.run([V.BY.LD, "-r", str(d / "veri.o"), "-o", str(d / "veri_r.o")], capture_output=True,
                       text=True, check=False)
    out: dict = {"kunye": _kunye(), "ld_cikis": r.returncode, "ld_stderr_satir": len(r.stderr.splitlines()),
                 "not": "yalnız veri nesnesi (birimler bağlanmadı; yük kısıtı); çıktı çalıştırılmadı"}
    if r.returncode == 0:
        ik_l = V.ikili_oku(gd.g.ikili)
        adlar = VB.kod_adlari(gd.metinler)
        islevler = VB.islev_adlari(gd.function_index)
        s = V.dogrula_elf(ik_l, adlar, islevler, d / "veri_r.o", V.YUVA_BASVURULAN)
        out["a_sonra"] = {k: s[k] for k in ("bayt", "bayt_esit", "yuva", "yuva_esit", "yuva_farki", "takma_ad",
                                            "takma_ad_esit", "takma_ad_nesnede_yok", "bolum_nesnesi")}
        out["V5_sonra"] = dokum_takma_ad_denetle(_nesne_oku(d / "veri_r.o", "macho"), plan)
    (a.cikti / "ozet" / "mactmux_ldr.json").write_text(json.dumps(out, ensure_ascii=False, indent=1),
                                                       encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "kunye"}, ensure_ascii=False))
    return 0 if r.returncode == 0 else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    for ad in ("kos", "ldr"):
        k = alt.add_parser(ad)
        k.add_argument("--s8-taban", type=Path, required=True)
        k.add_argument("--cikti", type=Path, required=True)
        if ad == "kos":
            k.add_argument("--yalniz", nargs="*")
    a = p.parse_args(argv)
    return {"kos": komut_kos, "ldr": komut_ldr}[a.komut](a)


if __name__ == "__main__":
    sys.exit(main())
