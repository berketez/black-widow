"""GK-E2 — K2 (öykünme) ürün yolunda: aday nesnesi ↔ özgün bağlı ikili (A-41, A-46, A-47).

``derle``  K1'in ``geçmedi`` verdiği derlenebilen işlevlerin birimlerini K2 profiliyle derler
           (GK-D'nin korumalı düzeni: ağ kapalı, yazma yalnız ``GKD/gke2_aday/`` altına). Derleme
           ``cift_kumesi.derle`` üstünden yapılır: bu betik süreç başlatmaz.
``olc1``   Ölçüm 1 — iç tutarlılık: K1'in ``geçti`` verdiği işlevler (bayt eşit kod; nesne,
           K1'in geçtiği ilk profilin GK-D nesnesi, salt okunur). K2 bunlarda ``fark_var`` veremez.
``olc2``   Ölçüm 2 — gerçek adaylar: K1'in ``geçmedi`` verdiği derlenebilen işlevler (K2 profili).
``n1``     GK-E1'in N1 kümesinde (nesne ↔ nesne) bir kuralın etkisi (açık / kapalı): ``--kural kuyruk``
           (GK-E2) ya da ``--kural e3`` (GK-E3: dönmez çağrı + bellek tuzağı).
``kiyas``  İki ölçüm çıktısının çift çift kıyası (önce → sonra; GK-E3): hüküm geçişleri ve kuralları.

GK-E3: ``olc1`` / ``olc2`` ``--kurallar kapali`` ile GK-E3 kurallarını kapatır (önce koşusu).

Hiçbir ikili ya da nesne işlemcide çalıştırılmaz: özgün ikili ve aday nesne OKUNUR, işlevler
Ghidra'nın P-code yorumlayıcısında yürütülür (``oykun``). K2 damga yazmaz: ``fark_yok`` "eşdeğer"
demek değildir. Ghidra kuyruğundan: ``~/karadul_olcum/ghidra_kuyruk.sh GKE2 <etiket> python …``.

Kullanım (worktree kökünden):
  python scripts/arge/gerikurma/k2_aday_olc.py olc1 --n 100 --cikti <json>
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import os
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from karadul.reconstruction.gerikurma import goruntu as G  # noqa: E402
from karadul.reconstruction.gerikurma import karsilastir_komut as kk  # noqa: E402
from karadul.reconstruction.gerikurma import oykun as O  # noqa: E402
from karadul.reconstruction.gerikurma import yerlestir as Y  # noqa: E402
from karadul.reconstruction.gerikurma.birim import DIL_BAYRAGI  # noqa: E402  (ALT: -std tek tanım)

KOSU = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23"
S8 = KOSU / "ANA/s8_taban_534e252b"
A_KUMESI = KOSU / "GKD/ana_dogrulama_gkd3"
ADAY_KOKU = KOSU / "GKD/gke2_aday"
# k1_kabul_yollari.py ile aynı sekiz çıktı (o betik içe aktarılınca koşuyor; göreli yol olarak yinelendi)
S8_YOLLARI = {
    "mac/tmux": "mac/tmux", "debian/cat": "debian/coreutils/cat", "debian/sort": "debian/coreutils/sort",
    "debian/tree": "debian/tree/tree", "debian/htop": "debian/htop/htop", "debian/sqlite3": "debian/sqlite3/sqlite3",
    "debian/zstd": "debian/zstd/zstd", "debian/tmux": "debian/tmux/tmux",
}
# K2 profili (ön kayıt §1): bölme / dışarı çıkarma kapalı; satır içine alma ve kitaplık çağrısı
# dönüştürmesi kapalı (decompile çıktısındaki çağrılar olduğu gibi kalsın); yığın koruyucu kapalı
# (çıktı özgünün bekçi denetimini zaten açıkça yazar)
K2_PROFILI = ("-O1", "-fno-inline", "-fno-builtin", "-fno-stack-protector", "-mno-outline")
ORNEK_TOHUM = 20261130
N_ORNEK = 100
SONUCLAR = (O.FARK_VAR, O.FARK_VAR_ARAYUZ, O.FARK_YOK, O.FARK_YOK_TUZAK, O.HUKUMSUZ)
KABUL = (O.FARK_YOK, O.FARK_YOK_TUZAK)


def kurallari_ayarla(durum: str) -> None:
    """GK-E3 kuralları (önce → sonra kıyası için aynı süreçte kapatılabilir)."""
    O.DONMEZ_CAGRI_KURALI = O.BELLEK_TUZAGI_KURALI = durum == "acik"


# GK-E5: kural başına anahtar (ana oturumun tek tek doğrulaması için). ``--e5 a`` gibi virgüllü liste;
# ``kapali`` hepsini kapatır. Ortam değişkeni ``KARADUL_K2_E5`` bu betiği içe aktaran öbür ölçüm
# betiklerinde (``donusum_olc.py k2``) aynı anahtarları ayarlar (öntanım: hepsi açık).
E5_ANAHTARLARI = {"a": (O, "ADIM_BUTCELI"), "b": (Y, "VERI_ADI_ESLEME")}
# GK-E5b: kabul yönlü kurallar (öntanım KAPALI): ``c1`` = yerel dönmez, ``d`` = arayüz kanalı b (belgeli içe
# aktarılan), ``d2`` = arayüz kanalı b (yerel çağrılanın okumadığı yazmaç). Aynı ``--e5`` / ``KARADUL_K2_E5``
# listesinde verilir; listede olmayan anahtar kapanır: ``--e5 a,b`` GK-E5'in motorunu verir (GK-E5'in kayıtlı
# komutları değişmedi).
E5B_ANAHTARLARI = {"c1": (O, "YEREL_DONMEZ_KURALI"), "d": (O, "ARAYUZ_B_KURALI"), "d2": (O, "ARAYUZ_YEREL_KURALI")}
E5_ORTAM = "KARADUL_K2_E5"


def e5_ayarla(deger: str) -> dict[str, bool]:
    acik = set() if deger == "kapali" else {x.strip() for x in deger.split(",") if x.strip()}
    hepsi = {**E5_ANAHTARLARI, **E5B_ANAHTARLARI}
    bilinmeyen = acik - set(hepsi)
    if bilinmeyen:
        raise SystemExit(f"bilinmeyen GK-E5 anahtarı: {sorted(bilinmeyen)} (geçerli: {sorted(hepsi)}, kapali)")
    for ad, (modul, alan) in hepsi.items():
        setattr(modul, alan, ad in acik)
    return e5_durumu()


def e5_durumu() -> dict[str, bool]:
    return {alan: bool(getattr(modul, alan)) for modul, alan in E5_ANAHTARLARI.values()}


def e5b_durumu() -> dict[str, bool]:
    return {alan: bool(getattr(modul, alan)) for modul, alan in E5B_ANAHTARLARI.values()}


if os.environ.get(E5_ORTAM):
    e5_ayarla(os.environ[E5_ORTAM])


def _betik(ad: str):
    yol = Path(__file__).resolve().parent / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gke2_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


K1 = _betik("k1_olc")


def birim_adi(dosya: str) -> str:
    return hashlib.sha1(dosya.encode()).hexdigest()[:20]


class Cikti:
    """Bir S8 çıktısı: özgün ikili + görüntü, ad haritası, K1 kayıtları."""

    def __init__(self, etiket: str) -> None:
        self.etiket = etiket
        self.dizin = S8 / S8_YOLLARI[etiket]
        self.proje = self.dizin / "out" / "src"
        statik = sorted(self.dizin.glob("ws/workspaces/*/*/static"))
        assert len(statik) == 1, statik
        ham = [p for p in (statik[0].parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
        assert len(ham) == 1, ham
        self.ham = ham[0]
        self.ozgun = kk.Nesne.oku(self.ham)
        self.goruntu = G.Goruntu(self.ozgun)
        self.onek = "_" if self.ozgun.bicim == "macho" else ""
        self.ad_adresi, self.cakisan = self._ad_haritasi()
        self.a_kok = A_KUMESI / etiket.replace("/", "__")
        self.kayitlar = [json.loads(s) for s in (self.a_kok / "islevler.jsonl").read_text(encoding="utf-8").splitlines()]

    def _ad_haritasi(self) -> tuple[dict[str, int], set[str]]:
        """``k1_olc.aday_koku``'ndaki kural: bütün birimlerin başlıkları; çakışan ad haritadan düşer."""
        ad_adresi: dict[str, int] = {}
        cakisan: set[str] = set()
        for p in sorted((self.proje / "src").rglob("*.c")):
            metin = p.read_text(encoding="utf-8", errors="replace")
            for m in K1._ISLEV_BASLIGI.finditer(metin):
                ad, adres = m.group(1), int(m.group(2), 16)
                if ad_adresi.setdefault(ad, adres) != adres:
                    cakisan.add(ad)
        for ad in cakisan:
            del ad_adresi[ad]
        return ad_adresi, cakisan

    def k1_nesnesi(self, k: dict) -> tuple[Path, str]:
        p = k["bayt_eş"]["gecen_profil"][0]
        return self.a_kok / "obj" / p.lstrip("-") / f"{birim_adi(k['dosya'])}.o", p

    def k2_nesnesi(self, k: dict) -> Path:
        return ADAY_KOKU / self.etiket.replace("/", "__") / "obj" / f"{birim_adi(k['dosya'])}.o"


def orneklem(ciktilar: dict[str, Cikti], secici, n: int, tohum: int = ORNEK_TOHUM) -> list[tuple[str, dict]]:
    """Tohumlu, ikililere orantılı (en büyük kalan) örneklem."""
    havuz = {e: sorted((k for k in c.kayitlar if secici(k)), key=lambda k: (k["dosya"], k["islev"], k["adres"]))
             for e, c in ciktilar.items()}
    toplam = sum(len(v) for v in havuz.values())
    if toplam == 0:
        return []
    n = min(n, toplam)
    pay = {e: n * len(v) / toplam for e, v in havuz.items()}
    adet = {e: int(p) for e, p in pay.items()}
    for e in sorted(pay, key=lambda e: (-(pay[e] - adet[e]), e))[:n - sum(adet.values())]:
        adet[e] += 1
    secilen = []
    for e in sorted(havuz):
        rng = random.Random(f"{tohum}:{e}")
        secilen += [(e, k) for k in rng.sample(havuz[e], adet[e])]
    return secilen


def gecti(k: dict) -> bool:
    return k["derlenebilen"] and k["bayt_eş"]["hukum"] == kk.GECTI


def gecmedi(k: dict) -> bool:
    return k["derlenebilen"] and k["bayt_eş"]["hukum"] == kk.GECMEDI


def gruplar(etiketler: list[str]) -> dict[str, list[str]]:
    return {"mac": [e for e in etiketler if e.startswith("mac/")],
            "debian": [e for e in etiketler if e.startswith("debian/")]}


# ---------------------------------------------------------------- derleme (K2 profili)
def derle(a: argparse.Namespace) -> None:
    """Ölçüm 2'nin örneklemindeki birimleri K2 profiliyle derler (yalnız ``GKD/gke2_aday/``)."""
    CK = _betik("cift_kumesi")
    ON = _betik("onsoz_olc")
    t0 = time.time()
    ciktilar = {e: Cikti(e) for e in S8_YOLLARI}
    secilen = []
    for g, ets in gruplar(list(S8_YOLLARI)).items():
        secilen += orneklem({e: ciktilar[e] for e in ets}, gecmedi, a.n)
    (ADAY_KOKU / "tmp").mkdir(parents=True, exist_ok=True)
    sonuc = []
    goruldu: set[tuple[str, str]] = set()
    for e, k in secilen:
        if (e, k["dosya"]) in goruldu:
            continue
        goruldu.add((e, k["dosya"]))
        c = ciktilar[e]
        hedef = c.k2_nesnesi(k)
        macho = c.ozgun.bicim == "macho"
        ek = ["--target=" + ("arm64-apple-macos" if macho else "aarch64-unknown-linux-gnu"),
              *([] if macho else K1.ELF_EK_BAYRAKLARI), *K2_PROFILI[1:], *kk.TANIMSIZ_DAVRANIS_BAYRAKLARI,
              f"-I{c.proje / 'include'}", f"-D{ON.D.TYPES_H_KORUMASI}",
              "-include", str(c.a_kok / "gk0_onsoz.h"),
              "-include", str(c.a_kok / "onsoz" / f"{birim_adi(k['dosya'])}.h"), DIL_BAYRAGI]
        tamam, hata, sure = CK.derle(ADAY_KOKU, c.proje, CK.CLANG, K2_PROFILI[0], [], k["dosya"], hedef, tuple(ek))
        kayit = {"cikti": e, "dosya": k["dosya"], "nesne": str(hedef), "derlendi": tamam, "hata": hata,
                 "sure_sn": round(sure, 2)}
        if tamam:
            n = kk.Nesne.oku(hedef)
            beklenen = {c.onek + ad for ad in (m.group(1) for m in K1._ISLEV_BASLIGI.finditer(
                (c.proje / k["dosya"]).read_text(encoding="utf-8", errors="replace")))}
            metin = {s.ad for s in n.simgeler if s.islev}
            kayit["fazla_metin_simgesi"] = sorted(metin - beklenen)[:20]
            kayit["fazla_metin_simgesi_sayisi"] = len(metin - beklenen)
            kayit["bicim"] = n.bicim
        sonuc.append(kayit)
    ozet = {"profil": K2_PROFILI, "birim": len(sonuc), "derlendi": sum(1 for s in sonuc if s["derlendi"]),
            "fazla_metin_simgeli_birim": sum(1 for s in sonuc if s.get("fazla_metin_simgesi_sayisi")),
            "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(), "kayitlar": sonuc}
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: ozet[k] for k in ("birim", "derlendi", "fazla_metin_simgeli_birim", "sure_sn")})


# ---------------------------------------------------------------- ölçüm
def _ozet(kayitlar: list[dict]) -> dict:
    say = collections.Counter(k["hukum"] for k in kayitlar)
    n = len(kayitlar)
    neden = collections.Counter(k["neden"].split(" (")[0] for k in kayitlar if k["hukum"] == O.HUKUMSUZ)
    kanal = collections.Counter(f'{k["hukum"]}:{k["kanal"]}' for k in kayitlar
                                if k["hukum"] in (O.FARK_VAR, O.FARK_VAR_ARAYUZ))
    yok = [k for k in kayitlar if k["hukum"] == O.FARK_YOK]

    def dagilim(alan: str, taraf: str) -> dict:
        d = sorted(k["kapsam"][taraf][alan] for k in yok if k.get("kapsam") and k["kapsam"][taraf][alan] is not None)
        if not d:
            return {"n": 0}
        q = statistics.quantiles(d, n=4) if len(d) > 1 else [d[0]] * 3
        return {"n": len(d), "en_az": d[0], "ceyrek1": round(q[0], 3), "ortanca": round(q[1], 3),
                "ceyrek3": round(q[2], 3), "en_cok": d[-1], "tam": sum(1 for x in d if x >= 1.0)}

    sure = [k["sure_sn"] for k in kayitlar]
    kural = collections.Counter(r for k in kayitlar for r, s in (k.get("kural") or {}).items() if s)
    return {"cift": n, **{h: say.get(h, 0) for h in SONUCLAR}, "kural_cift": dict(kural.most_common()),
            "oran": {h: K1.oran(say.get(h, 0), n) for h in SONUCLAR},
            "hukumsuz_neden": dict(neden.most_common()), "kanal": dict(kanal.most_common()),
            "fark_yok_kapsam": {f"{t}_{a}": dagilim(a, t) for t in ("a", "b") for a in ("komut", "dal")},
            "sure_sn": {"ortanca": round(statistics.median(sure), 3) if sure else None,
                        "yuzde95": round(sorted(sure)[int(0.95 * (len(sure) - 1))], 3) if sure else None,
                        "en_cok": round(max(sure), 3) if sure else None}}


def olc(a: argparse.Namespace, olcum: int) -> None:
    kurallari_ayarla(a.kurallar)
    O.uretec_ayarla(a.uretec)
    if a.e5 is not None:
        e5_ayarla(a.e5)
    t0 = time.time()
    yuk0 = os.getloadavg()
    ciktilar = {e: Cikti(e) for e in S8_YOLLARI}
    secici = gecti if olcum == 1 else gecmedi
    secilen = []
    for g, ets in gruplar(list(S8_YOLLARI)).items():
        secilen += [(g, e, k) for e, k in orneklem({e: ciktilar[e] for e in ets}, secici, a.n)]
    if a.ilk:
        secilen = [x for x in secilen if x[0] == "mac"][:a.ilk] + [x for x in secilen if x[0] == "debian"][:a.ilk]
    oyk = O.Oykunucu()
    nesneler: dict[str, kk.Nesne | None] = {}
    kayitlar = []
    for g, e, k in secilen:
        c = ciktilar[e]
        if olcum == 1:
            yol, profil = c.k1_nesnesi(k)
        else:
            yol, profil = c.k2_nesnesi(k), " ".join(K2_PROFILI)
        if str(yol) not in nesneler:
            nesneler[str(yol)] = kk.Nesne.oku(yol) if yol.is_file() else None
        n = nesneler[str(yol)]
        if n is None:
            h, coz = O.CiftHukmu(O.HUKUMSUZ, "aday nesnesi yok"), None
        else:
            h, coz = O.urun_cifti(oyk, n, c.onek + k["islev"], c.goruntu, c.ad_adresi, c.onek,
                                  int(k["adres"], 16), k["boyut"])
        kayitlar.append({"grup": g, "cikti": e, "dosya": k["dosya"], "islev": k["islev"], "adres": k["adres"],
                         "boyut": k["boyut"], "kova": k["kova"], "profil": profil, **h.sozluk(),
                         "cozum": dict(coz.cozum) if coz else {}, "kopya": len(coz.kopyalar) if coz else 0})
        print(f"{e} {k['islev']} {h.hukum} {h.neden[:60]} ({h.sure_sn:.2f} sn)", flush=True)
    imza = json.dumps([(k["cikti"], k["dosya"], k["islev"], k["hukum"], k["neden"], k["kanal"], k["girdi"],
                        k["olay"], k["ayrinti"]) for k in kayitlar], ensure_ascii=False)
    sonuc = {
        "olcum": olcum, "n": a.n, "ilk": a.ilk, "tohum": ORNEK_TOHUM, "k2_profili": K2_PROFILI,
        "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI,
                     "SAYFA_BUTCESI": O.SAYFA_BUTCESI, "SURE_BUTCESI_SN": O.SURE_BUTCESI_SN,
                     "KUYRUK_CAGRI_KURALI": O.KUYRUK_CAGRI_KURALI,
                     "DONMEZ_CAGRI_KURALI": O.DONMEZ_CAGRI_KURALI, "BELLEK_TUZAGI_KURALI": O.BELLEK_TUZAGI_KURALI,
                     "CIFT_ADIM_BUTCESI": O.CIFT_ADIM_BUTCESI, **e5_durumu(), **e5b_durumu()},
        "girdi_imzasi_sha256": hashlib.sha256(json.dumps(
            [(k["cikti"], k["dosya"], k["islev"], k["girdi_sayisi"]) for k in kayitlar]).encode()).hexdigest(),
        "sure_nedenli_hukumsuz": sum(1 for k in kayitlar if k["hukum"] == O.HUKUMSUZ and k["neden"].startswith(O.SURE_NEDENI)),
        "butce_dolan_cift": sum(1 for k in kayitlar if ((k.get("kapsam") or {}).get("uretec") or {}).get("butce_doldu")),
        "goruntu": {e: c.goruntu.payi() for e, c in ciktilar.items()},
        "kod_sha256": {p: hashlib.sha256((Path(__file__).resolve().parents[3] / p).read_bytes()).hexdigest()[:16]
                       for p in ("karadul/reconstruction/gerikurma/oykun.py",
                                 "karadul/reconstruction/gerikurma/yerlestir.py",
                                 "karadul/reconstruction/gerikurma/goruntu.py",
                                 "scripts/arge/gerikurma/k2_aday_olc.py")},
        "grup": {g: _ozet([k for k in kayitlar if k["grup"] == g]) for g in ("mac", "debian")},
        "hukum_imzasi_sha256": hashlib.sha256(imza.encode()).hexdigest(),
        "kayitlar": kayitlar, "sure_sn": round(time.time() - t0, 1), "yuk_bas": yuk0, "yuk_son": os.getloadavg(),
    }
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    for g, o in sonuc["grup"].items():
        print(g, {h: o[h] for h in ("cift", *SONUCLAR)}, "hükümsüz:", o["hukumsuz_neden"], "kanal:", o["kanal"])
    print("imza", sonuc["hukum_imzasi_sha256"][:16], "süre", sonuc["sure_sn"], "sn")


# ---------------------------------------------------------------- N1: bir kuralın etkisi
def _kural_ayarla(kural: str, deger: bool) -> None:
    if kural == "kuyruk":
        O.KUYRUK_CAGRI_KURALI = deger
    elif kural.startswith("e5"):                # GK-E5: tek anahtar (e5a …); öbür anahtarlar öntanımda
        modul, alan = {**E5_ANAHTARLARI, **E5B_ANAHTARLARI}[kural[2:]]
        setattr(modul, alan, deger)
    elif kural == "e4a":                        # GK-E4a: üreteç + kapsam kapısı (GK-E3 kuralları açık kalır)
        O.uretec_ayarla("kapi" if deger else "once")
    else:
        O.DONMEZ_CAGRI_KURALI = O.BELLEK_TUZAGI_KURALI = deger


def n1(a: argparse.Namespace) -> None:
    """GK-E1 N1 kümesi (ilk ``--islev`` işlevin mutantları, −O1 / −O2): kural açık ve kapalı."""
    t0 = time.time()
    kume_yolu = Path(a.kume)
    kume = json.loads(kume_yolu.read_text(encoding="utf-8"))
    dizin = kume_yolu.parent
    secili = {(e["dosya"], e["islev"]) for e in kume["secilen"][:a.islev]}
    mutantlar = [m for m in kume["n1"] if (m["dosya"], m["islev"]) in secili]
    oyk = O.Oykunucu()
    nesneler: dict[str, kk.Nesne | None] = {}

    def nesne(yol: Path):
        if str(yol) not in nesneler:
            nesneler[str(yol)] = kk.Nesne.oku(yol) if yol.is_file() else None
        return nesneler[str(yol)]

    sonuc: dict[str, list] = {"acik": [], "kapali": []}
    for kip, deger in (("kapali", False), ("acik", True)):
        _kural_ayarla(a.kural, deger)
        for m in mutantlar:
            for p in ("-O1", "-O2"):
                na = nesne(dizin / "nesne" / "A" / p.lstrip("-") / (m["dosya"].replace("/", "__") + ".o"))
                nb = nesne(dizin / "mut" / m["kimlik"] / (p.lstrip("-") + ".o"))
                h = (O.CiftHukmu(O.HUKUMSUZ, "nesne dosyası yok") if na is None or nb is None
                     else O.nesne_cifti(oyk, na, m["islev"], nb, m["islev"]))
                sonuc[kip].append({"mutant": m["kimlik"], "profil": p, "islec": m["islec"], **h.sozluk()})
    _kural_ayarla(a.kural, True)
    degisen = [(x["mutant"], x["profil"], x["hukum"], y["hukum"], x["ayrinti"][:80], y.get("kural", {}))
               for x, y in zip(sonuc["kapali"], sonuc["acik"]) if x["hukum"] != y["hukum"]]
    ozet = {"kume": str(kume_yolu), "islev": a.islev, "mutant": len(mutantlar), "kural": a.kural,
            "fark_var_kabul": sum(1 for d in degisen if d[2] == O.FARK_VAR and d[3] in KABUL),
            "kapali": dict(collections.Counter(x["hukum"] for x in sonuc["kapali"])),
            "acik": dict(collections.Counter(x["hukum"] for x in sonuc["acik"])),
            "degisen": degisen, "sure_sn": round(time.time() - t0, 1), "yuk": os.getloadavg(), "kayitlar": sonuc}
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(ozet, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: ozet[k] for k in ("mutant", "kapali", "acik", "sure_sn")}, "değişen:", degisen)


# ---------------------------------------------------------------- kıyas: önce → sonra (GK-E3)
_ANAHTAR = ("kume", "grup", "cikti", "dosya", "islev", "profil", "mutant")


def kiyas_kayitlari(once: list[dict], sonra: list[dict]) -> dict:
    """İki koşunun kayıtlarını çift çift eşler; hüküm geçişlerini ve sonranın kuralını yazar."""
    def anahtar(k: dict) -> tuple:
        return tuple(k.get(x) for x in _ANAHTAR)
    o = {anahtar(k): k for k in once}
    s = {anahtar(k): k for k in sonra}
    assert len(o) == len(once) and len(s) == len(sonra) and o.keys() == s.keys(), "kayıtlar eşleşmiyor"
    gecis = collections.Counter()
    degisen = []
    for a, ko in o.items():
        ks = s[a]
        gecis[f'{ko["hukum"]} → {ks["hukum"]}'] += 1
        if ko["hukum"] != ks["hukum"]:
            degisen.append({**{x: ko.get(x) for x in _ANAHTAR if ko.get(x) is not None},
                            "once": ko["hukum"], "sonra": ks["hukum"], "kural": ks.get("kural", {}),
                            "once_ayrinti": ko["ayrinti"][:100], "sonra_ayrinti": ks["ayrinti"][:100],
                            "once_girdi": ko["girdi"], "sonra_girdi": ks["girdi"]})
    return {"cift": len(o), "gecis": dict(sorted(gecis.items())),
            "fark_var_kabul": sum(1 for d in degisen if d["once"] == O.FARK_VAR and d["sonra"] in KABUL),
            "fark_var_arayuz": sum(1 for d in degisen if d["once"] == O.FARK_VAR and d["sonra"] == O.FARK_VAR_ARAYUZ),
            "degisen": degisen}


def kiyas(a: argparse.Namespace) -> None:
    once = json.loads(Path(a.once).read_text(encoding="utf-8"))
    sonra = json.loads(Path(a.sonra).read_text(encoding="utf-8"))
    sonuc = {"once": a.once, "sonra": a.sonra, **kiyas_kayitlari(once["kayitlar"], sonra["kayitlar"])}
    Path(a.cikti).parent.mkdir(parents=True, exist_ok=True)
    Path(a.cikti).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
    print({k: sonuc[k] for k in ("cift", "gecis", "fark_var_kabul", "fark_var_arayuz")})
    for d in sonuc["degisen"]:
        print(" ", d.get("cikti") or d.get("kume"), d["islev"], d.get("profil"), d.get("mutant") or "",
              d["once"], "→", d["sonra"], d["kural"])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    d = alt.add_parser("derle")
    d.add_argument("--n", type=int, default=N_ORNEK)
    d.add_argument("--cikti", required=True)
    d.set_defaults(islem=derle)
    for ad, no in (("olc1", 1), ("olc2", 2)):
        o = alt.add_parser(ad)
        o.add_argument("--n", type=int, default=N_ORNEK)
        o.add_argument("--ilk", type=int, default=0, help="grup başına ilk k (küçük sınama)")
        o.add_argument("--cikti", required=True)
        o.add_argument("--kurallar", choices=("acik", "kapali"), default="acik", help="GK-E3 kuralları")
        o.add_argument("--uretec", choices=tuple(O.URETEC_ADIMLARI), default="kapi",
                       help="GK-E4a üreteci ve kapsam kapısı (once = GK-E3 motoru; tuzak = üreteç, kapı kapalı)")
        o.add_argument("--e5", default=None,
                       help="GK-E5 anahtarları: açık olanların virgüllü listesi (a = adım bütçesi, b = veri adı eşlemesi) "
                            "ya da 'kapali'; verilmezse öntanım (hepsi açık)")
        o.set_defaults(islem=lambda a, no=no: olc(a, no))
    m = alt.add_parser("n1")
    m.add_argument("--kume", required=True)
    m.add_argument("--islev", type=int, default=100)
    m.add_argument("--cikti", required=True)
    m.add_argument("--kural", choices=("kuyruk", "e3", "e4a", *(f"e5{x}" for x in (*E5_ANAHTARLARI, *E5B_ANAHTARLARI))),
                   default="kuyruk")
    m.set_defaults(islem=n1)
    k = alt.add_parser("kiyas")
    k.add_argument("--once", required=True)
    k.add_argument("--sonra", required=True)
    k.add_argument("--cikti", required=True)
    k.set_defaults(islem=kiyas)
    a = ap.parse_args()
    a.islem(a)


if __name__ == "__main__":
    main()
