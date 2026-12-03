"""GK-Z1 — K2'nin bağımsız ölçüm zemini (A-49): yoklama, kapsam, tanık üretimi, K2 / K1 hükmü.

Tanık = testin öldürdüğü tek mutasyonlu mutant: program kendi test takımında başka sonuç veriyorsa
işlevin özgünü ile mutantı gerçekten farklı davranıyordur. Bu tanık öykünücüden ve K2'nin gözlem
modelinden bağımsızdır; K2 aynı çifte ``fark_yok`` diyorsa bu, bağımsız zeminde görülmüş bir
yanlış kabuldür.

A-49'un altı koşulu bu betikte:
  (1) yalnız kaynağından burada derlenen tree 2.2.1, zstd 1.5.7, sqlite3 3.46.1 (``A49_PROGRAMLARI``);
  (2)(6) süreç başlatan TEK yol ``zemin_korumali.calistir`` (derleyici, ``cp -c``, derleme aracı ve
      test takımı hep korumalı kabukta); bu modül ``subprocess`` içe aktarmaz (durağan test);
      öykünme Ghidra'nın yorumlayıcısında, JVM ürünün yoluyla (``oykun``), süreç başlatmaz;
  (3) yalnız ölçüm: ürün yolunda hiçbir şey çalıştırılmaz, ``karadul/`` altına yazılmaz;
  (4) ağ / kök / kurulum isteyen test koşulmaz, sayılır;
  (5) paket kurulmaz, ağa çıkılmaz.

Alt komutlar (worktree kökünden ``python scripts/arge/gerikurma/zemin_olc.py <komut>``):
  klon      kaynak ağacını koşu köküne APFS klonuyla alır (``cp -c -R``, korumalı kabukta)
  kur       zstd: test derlemesi (-O2), K2'nin -O1 nesneleri, kapsam derlemesi
  yoklama   test takımı komutlarını iki kez koşar (kararlılık), süre ve sayılar
  kapsam    kapsam derlemesiyle işlev kapsamı (llvm-profdata / llvm-cov, korumalı kabukta)
  tanik     tohumlu işlev örneklemi, işlev başına tek mutasyon (``mutasyon_c``), test, sınıflama
  k2        tanıklarda K2 (``oykun.nesne_cifti``) ve K1 (``bayt_es``) hükmü; Ghidra kuyruğundan
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import math
import os
import queue
import random
import re
import shutil
import stat
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import mutasyon_c  # noqa: E402  (GK-D'nin N1 üreteci; değiştirilmeden içe aktarılır)
import zemin_korumali as Z  # noqa: E402
from karadul.reconstruction.gerikurma.karsilastir_komut import TANIMSIZ_DAVRANIS_BAYRAKLARI  # noqa: E402

# Koşu kökü (GK-E4a): ortam değişkeni ya da ``--kok``; öntanım GK-E4a'nın kökü. ``GKZ1/`` salt okunurdur
# (GK-Z1'in özetleri oradan yalnız okunur: ``GKZ1_OZET``).
KOK_DEGISKENI = "KARADUL_ZEMIN_KOKU"
OLCUM_KOKU = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23"
GKZ1_OZET = OLCUM_KOKU / "GKZ1" / "ozet"
KOK = Path(os.environ.get(KOK_DEGISKENI) or OLCUM_KOKU / "GKE4A")
OZET = KOK / "ozet"
KAYNAK_KOKU = Path.home() / "karadul_olcum/kimlik_v1"
A49_PROGRAMLARI = {"tree": "x_tree/tree-2.2.1", "zstd": "x_libzstd/zstd-1.5.7", "sqlite3": "x_sqlite3/sqlite3-3.46.1"}
CLANG = Z.CLANG
CP = "/bin/cp"
LLVM_PROFDATA = "/Library/Developer/CommandLineTools/usr/bin/llvm-profdata"
LLVM_COV = "/Library/Developer/CommandLineTools/usr/bin/llvm-cov"
UCLU = "arm64-apple-macos"
ZEMIN_ES_ZAMANLI = 3                       # eşzamanlı derleme / test işi (GK-E4a gönderimi: en çok 3; GK-Z1'de 4)
GKZ1_TOHUM = 20261202                     # ön kayıtta (GK-Z1; GK-E4a'nın GELİŞTİRME kümesi)
GKE4A_SINAMA_TOHUMU = 20261207            # GK-E4a ön kaydında: SINAMA kümesi (dondurmadan sonra, bir kez)
SQLITE_DOSYA_MB = 256                # sqlite3 testlerinde dosya boyu sınırı (GK-Z1'in önerisi; 5 GB olayı)
SQLITE_ERKEN_KES = 3                 # ilk bu kadar test dosyasının hepsi zaman aşımıysa mutantın kalanı koşulmaz
                                     # (GK-Z1'de tek mutant 15 dosyada 933 sn tuttu; sınıfı değişmez)
TEST_PROFILI = "-O2"                 # test takımının koştuğu derleme = K2'nin -O2 nesnesi
K2_PROFILLERI = ("-O1", "-O2")       # = k2_kucuk_olc.N1_PROFILLERI (GK-E1'in N1 hücreleri)
# k2 / incele / ozet alt komutlarının programları (GK-Z2: redis; tanıkları ve nesneleri zemin_redis.py yazar,
# özgün nesne adı sqlite3 kuralıyla: dosya adı + .o)
PROGRAMLAR = ("zstd", "sqlite3", "redis")
DENEME = 4                           # işlev başına denenen aday mutasyon (cift_kumesi'nin öntanımı)

# ------------------------------------------------------------- zstd derleme tanımı (tests/Makefile'dan)
ZSTD_LIB_KALIP = ("lib/common/*.c", "lib/compress/*.c", "lib/decompress/*.c", "lib/legacy/*.c",
                  "lib/dictBuilder/*.c")
ZSTD_PRG = ("programs/util.c", "programs/timefn.c", "programs/datagen.c")
ZSTD_CPP = ("-Ilib", "-Ilib/common", "-Ilib/compress", "-Ilib/legacy", "-Ilib/dictBuilder", "-Ilib/deprecated",
            "-Iprograms", "-DZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY=1", "-DXXH_NAMESPACE=ZSTD_",
            "-DDEBUGLEVEL=2", "-DZSTD_LEGACY_SUPPORT=5", "-DZSTD_MULTITHREAD", "-Wno-deprecated-declarations",
            "-w")
ZSTD_TESTLER = {
    "fuzzer": ("tests/fuzzer.c",),
    "zstreamtest": ("tests/zstreamtest.c", "tests/seqgen.c", "tests/external_matchfinder.c"),
    "invalidDictionaries": ("tests/invalidDictionaries.c",),
    "decodecorpus": ("tests/decodecorpus.c",),
    "poolTests": ("tests/poolTests.c",),
}
# tests/Makefile'daki dışlama: decodecorpus.c zstd_compress.c'yi kendisi içerir
ZSTD_BAGLAMA_DISI = {"decodecorpus": ("lib/compress/zstd_compress.c",)}
# test takımının mutant başına koşan komutları (ön kayıtta): belirlenimci tohum ve yineleme sayısı.
# Takımın kendi hedefleri (tests/Makefile ``test-fuzzer``, ``test-zstream``) süre tabanlıdır (-T200s,
# -T90s); burada aynı programlar tohum + yineleme ile koşar (sonuç makinenin hızına bağlı değil).
ZSTD_TANIK_KOMUTLARI = {
    "fuzzer": ["fuzzer", "-v", "-s20261202", "-i60"],
    "zstreamtest": ["zstreamtest", "-v", "-s20261202", "-i60"],
    "zstreamtest_yeni": ["zstreamtest", "-v", "--newapi", "-t1", "-s20261202", "-i60"],
}
# yoklamada ek olarak koşulan komutlar (mutant başına koşmaz)
ZSTD_YOKLAMA_EK = {
    "invalidDictionaries": ["invalidDictionaries"],
    "decodecorpus": ["decodecorpus", "-t", "-s20261202", "-n200"],
    "poolTests": ["poolTests"],
}


def _kayit(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    gecici = yol.with_suffix(yol.suffix + ".yazilan")
    gecici.write_text(json.dumps(veri, ensure_ascii=False, indent=1), encoding="utf-8")
    gecici.replace(yol)


def sha256_dosya(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def yuk() -> str:
    a, b, c = os.getloadavg()
    return f"{a:.2f} {b:.2f} {c:.2f}"


def program_koku(program: str) -> Path:
    return KOK / program


# ------------------------------------------------------------- klon
def klon(a: argparse.Namespace) -> None:
    if a.program not in A49_PROGRAMLARI:
        raise SystemExit(f"A-49 koşul 1: yalnız {sorted(A49_PROGRAMLARI)}")
    hedef = program_koku(a.program) / (a.ad or "kaynak")
    if hedef.exists():
        print("var:", hedef)
        return
    hedef.parent.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(KOK, [CP, "-c", "-R", str(KAYNAK_KOKU / A49_PROGRAMLARI[a.program]), str(hedef)], KOK, sure_sn=300)
    if s.kod != 0:
        raise SystemExit(f"klon olmadı: {s}")
    print("klon:", hedef, s.sure_sn, "sn")


# ------------------------------------------------------------- derleme (korumalı kabukta)
def derle(kaynak_dizini: Path, dosya: str, cikti: Path, profil: str, ek: tuple[str, ...] = (),
          sure_sn: float = 600) -> tuple[bool, float, str]:
    cikti.parent.mkdir(parents=True, exist_ok=True)
    komut = [CLANG, f"--target={UCLU}", "-c", profil, *TANIMSIZ_DAVRANIS_BAYRAKLARI, *ZSTD_CPP, *ek,
             "-o", str(cikti), dosya]
    s = Z.calistir(KOK, komut, kaynak_dizini, sure_sn=sure_sn, cikti_oneki=cikti.with_suffix(".derle"))
    tamam = s.kod == 0 and cikti.is_file()
    hata = "" if tamam else Path(s.stderr).read_text(errors="replace")[:300]
    return tamam, s.sure_sn, hata


def bagla(kaynak_dizini: Path, nesneler: list[Path], cikti: Path, ek: tuple[str, ...] = ()) -> tuple[bool, str]:
    cikti.parent.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(KOK, [CLANG, f"--target={UCLU}", *ek, "-pthread", "-o", str(cikti), *map(str, nesneler)],
                   kaynak_dizini, sure_sn=300, cikti_oneki=cikti.with_suffix(".bagla"))
    tamam = s.kod == 0 and cikti.is_file()
    return tamam, "" if tamam else Path(s.stderr).read_text(errors="replace")[:300]


def zstd_lib_dosyalari(kaynak: Path) -> list[str]:
    return sorted(str(p.relative_to(kaynak)) for k in ZSTD_LIB_KALIP for p in kaynak.glob(k))


def nesne_adi(dosya: str) -> str:
    return dosya.replace("/", "__") + ".o"


def kur(a: argparse.Namespace) -> None:
    pk = program_koku("zstd")
    kaynak = pk / "kaynak"
    lib = zstd_lib_dosyalari(kaynak)
    yardimci = list(ZSTD_PRG) + sorted({d for v in ZSTD_TESTLER.values() for d in v})
    isler = []
    for d in lib + yardimci:
        isler.append((d, pk / "nesne" / "O2" / nesne_adi(d), TEST_PROFILI, ()))
        isler.append((d, pk / "nesne" / "kapsam" / nesne_adi(d), TEST_PROFILI,
                      ("-fprofile-instr-generate", "-fcoverage-mapping")))
    for d in lib:
        isler.append((d, pk / "nesne" / "O1" / nesne_adi(d), "-O1", ()))
    t0 = time.time()
    hatalar = {}
    sureler = {}

    def is_(x):
        d, c, p, ek = x
        if c.is_file():
            return d, c, True, 0.0, ""
        tamam, sure, hata = derle(kaynak, d, c, p, ek)
        return d, c, tamam, sure, hata

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        for d, c, tamam, sure, hata in havuz.map(is_, isler):
            sureler[str(c.relative_to(pk))] = round(sure, 2)
            if not tamam:
                hatalar[str(c.relative_to(pk))] = hata
    print("derleme", len(isler), "iş,", len(hatalar), "hata,", round(time.time() - t0), "sn", flush=True)
    for c, h in list(hatalar.items())[:5]:
        print(" ", c, h[:200])
    baglama = {}
    for tur, ek in (("O2", ()), ("kapsam", ("-fprofile-instr-generate",))):
        nesneler = [pk / "nesne" / tur / nesne_adi(d) for d in lib + list(ZSTD_PRG)]
        for test, dosyalar in ZSTD_TESTLER.items():
            tn = [pk / "nesne" / tur / nesne_adi(d) for d in dosyalar]
            disi = {pk / "nesne" / tur / nesne_adi(d) for d in ZSTD_BAGLAMA_DISI.get(test, ())}
            tamam, hata = bagla(kaynak, [n for n in nesneler if n not in disi] + tn, pk / ("bin" if tur == "O2" else "bin_kapsam") / test, ek)
            baglama[f"{tur}/{test}"] = tamam if tamam else hata
    print(json.dumps(baglama, ensure_ascii=False, indent=1))
    _kayit(OZET / "zstd_kur.json", {"lib_dosya": len(lib), "is": len(isler), "hata": hatalar,
                                     "derleme_sure_sn": sureler, "baglama": baglama,
                                     "bayrak": [TEST_PROFILI, *TANIMSIZ_DAVRANIS_BAYRAKLARI, *ZSTD_CPP],
                                     "sure_sn": round(time.time() - t0, 1), "yuk": yuk(),
                                     "zaman": time.strftime("%Y-%m-%dT%H:%M:%S")})


# ------------------------------------------------------------- test koşusu ve sınıflama
OLDU, YASADI, ZAMAN_ASIMI, COKME, DERLENMEDI = "öldü", "yaşadı", "zaman_aşımı", "çökme", "derlenmedi"
SINIFLAR = (OLDU, YASADI, ZAMAN_ASIMI, COKME, DERLENMEDI)


def komut_sonucu(kod: int | None, zaman_asimi: bool, bellek_asimi: bool, kota_asimi: str = "") -> str:
    """Tek test komutunun sonucu: ``gecti`` / ``kaldi`` (takımın kendi bildirdiği başarısızlık) /
    ``sinyal`` (işaretle sonlandı: çökme, assert) / ``zaman_asimi`` / ``bellek_asimi`` / ``kota_asimi``."""
    if zaman_asimi:
        return "zaman_asimi"
    if bellek_asimi:
        return "bellek_asimi"
    if kota_asimi:
        return "kota_asimi"
    if kod is None or kod < 0:
        return "sinyal"
    return "gecti" if kod == 0 else "kaldi"


def mutant_sinifi(sonuclar: dict[str, str], taban: dict[str, str], kararli: set[str]) -> str:
    """Dört sonuç (hüküm 4). Yalnız kararlı testler sayılır (taban iki koşuda aynı sonuç).

    öldü: kararlı bir test tabandan farklı sonuç verdi ve bu sonuç takımın kendi bildirdiği başarısızlık
    (``kaldi``); zaman aşımı / çökme: farklılık yalnız zaman aşımı, bellek aşımı ya da işaretle
    sonlanmadan ibaret (bu dilimde tanık sayılmaz); yaşadı: kararlı testlerin hepsi tabanla aynı."""
    farkli = {t: s for t, s in sonuclar.items() if t in kararli and s != taban.get(t)}
    if not farkli:
        return YASADI
    if any(s == "kaldi" for s in farkli.values()):
        return OLDU
    if any(s in ("zaman_asimi", "bellek_asimi", "kota_asimi") for s in farkli.values()):
        return ZAMAN_ASIMI
    return COKME


def olduren_testler(sonuclar: dict[str, str], taban: dict[str, str], kararli: set[str]) -> list[str]:
    """Mutantı öldüren kararlı testler: tabandan farklı ve takımın kendi bildirdiği başarısızlık."""
    return sorted(t for t, s in sonuclar.items() if t in kararli and s != taban.get(t) and s == "kaldi")


def iki_kosuda_oldu(ilk: dict[str, str], ikinci: dict[str, str], taban: dict[str, str], kararli: set[str]) -> bool:
    """GK-E4a'nın sıkı tanık tanımı: mutant iki koşunun ikisinde de AYNI kararlı testle ölmeli."""
    return bool(set(olduren_testler(ilk, taban, kararli)) & set(olduren_testler(ikinci, taban, kararli)))


def agaci_sil(yol: Path) -> None:
    """Koşu kökünün içindeki bir ara ürün dizinini siler (süreç başlatmaz). sqlite3'ün bir testi dosyaya
    değişmezlik bayrağı koyuyor (GK-Z1): bayrak kaldırılıp yeniden denenir."""
    yol = Path(os.path.realpath(yol))
    if KOK.resolve() not in yol.parents:
        raise ValueError(f"kök dışı silme reddedildi: {yol}")

    def hata(islev, hedef, _bilgi):
        try:
            os.chflags(hedef, 0, follow_symlinks=False)
            os.chflags(os.path.dirname(hedef), 0, follow_symlinks=False)
            os.chmod(hedef, stat.S_IRWXU)
            islev(hedef)
        except OSError:
            pass
    if yol.exists():
        shutil.rmtree(yol, onerror=hata)


def testi_kos(calisma: Path, bin_dizini: Path, ad: str, komut: list[str], sure_sn: float, bellek_mb: int,
              ortam: dict | None = None) -> dict:
    calisma.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(KOK, [str(bin_dizini / komut[0]), *komut[1:]], calisma, sure_sn=sure_sn, bellek_mb=bellek_mb,
                   ortam=ortam, cikti_oneki=calisma / ad)
    cikti = Path(s.stdout).read_text(errors="replace") + Path(s.stderr).read_text(errors="replace")
    return {"komut": komut, "kod": s.kod,
            "sonuc": komut_sonucu(s.kod, s.zaman_asimi, s.bellek_asimi, s.kota_asimi),
            "yazilan_mb": s.yazilan_mb,
            "sure_sn": s.sure_sn, "tepe_bellek_mb": s.tepe_bellek_mb, "kalan_surec": len(s.kalan_surec),
            "test_satiri": len(re.findall(r"(?m)^test\s*\d+\s*:", cikti)),
            "son_satir": cikti.strip().splitlines()[-1][:200] if cikti.strip() else ""}


# ------------------------------------------------------------- yoklama
def yoklama(a: argparse.Namespace) -> None:
    pk = program_koku("zstd")
    komutlar = {**ZSTD_TANIK_KOMUTLARI, **ZSTD_YOKLAMA_EK}
    sonuc: dict = {"program": "zstd", "yuk_bas": yuk(), "zaman": time.strftime("%Y-%m-%dT%H:%M:%S"), "kosu": {}}
    t0 = time.time()

    def is_(x):
        tekrar, ad = x
        return tekrar, ad, testi_kos(pk / "yoklama" / f"k{tekrar}" / ad, pk / "bin", ad, komutlar[ad],
                                     sure_sn=a.sure, bellek_mb=a.bellek)

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        for tekrar, ad, r in havuz.map(is_, [(t, ad) for t in (1, 2) for ad in komutlar]):
            sonuc["kosu"].setdefault(ad, {})[f"k{tekrar}"] = r
            print(tekrar, ad, r["sonuc"], r["sure_sn"], "sn", r["test_satiri"], "test satırı", r["son_satir"][:80],
                  flush=True)
    sonuc["kararli"] = sorted(ad for ad, k in sonuc["kosu"].items() if k["k1"]["sonuc"] == k["k2"]["sonuc"])
    sonuc["sure_sn"] = round(time.time() - t0, 1)
    sonuc["yuk_son"] = yuk()
    _kayit(OZET / "zstd_yoklama.json", sonuc)


# ------------------------------------------------------------- kapsam
def kapsam(a: argparse.Namespace) -> None:
    pk = program_koku("zstd")
    kaynak = pk / "kaynak"
    prof = pk / "kapsam"
    prof.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    kosu = {}
    for ad, komut in ZSTD_TANIK_KOMUTLARI.items():
        r = testi_kos(prof / ad, pk / "bin_kapsam", ad, komut, sure_sn=a.sure, bellek_mb=a.bellek,
                      ortam={"LLVM_PROFILE_FILE": str(prof / ad / "%p.profraw")})
        kosu[ad] = r
        print(ad, r["sonuc"], r["sure_sn"], flush=True)
    ham = sorted(str(p) for p in prof.glob("*/*.profraw"))
    s = Z.calistir(KOK, [LLVM_PROFDATA, "merge", "-sparse", "-o", str(prof / "birlesik.profdata"), *ham], prof,
                   sure_sn=600, cikti_oneki=prof / "profdata")
    if s.kod != 0:
        raise SystemExit("profdata: " + Path(s.stderr).read_text()[:500])
    disari = prof / "kapsam.json"
    s = Z.calistir(KOK, ["/bin/sh", "-c", f'"{LLVM_COV}" export -format=text -skip-expansions '
                         f'-instr-profile="{prof / "birlesik.profdata"}" "{pk / "bin_kapsam" / "zstreamtest"}" '
                         f'-object "{pk / "bin_kapsam" / "fuzzer"}" > "{disari}"'],
                   kaynak, sure_sn=600, cikti_oneki=prof / "cov")
    if s.kod != 0:
        raise SystemExit("llvm-cov: " + Path(s.stderr).read_text()[:500])
    veri = json.loads(disari.read_text())
    lib = set(zstd_lib_dosyalari(kaynak))
    islevler: dict[str, dict] = {}
    for f in veri["data"][0]["functions"]:
        dosya = os.path.relpath(f["filenames"][0], kaynak) if f["filenames"][0].startswith("/") else f["filenames"][0]
        if dosya not in lib:
            continue
        ad = f["name"].rsplit(":", 1)[-1]
        anahtar = f"{dosya}:{ad}"
        satirlar = set()
        kapsanan = set()
        for r in f["regions"]:
            if r[5] == 0 and r[7] == 0:
                satirlar.update(range(r[0], r[2] + 1))
                if r[4] > 0:
                    kapsanan.update(range(r[0], r[2] + 1))
        k = islevler.setdefault(anahtar, {"dosya": dosya, "islev": ad, "sayim": 0, "satirlar": set(),
                                          "kapsanan": set()})
        k["sayim"] = max(k["sayim"], f["count"])
        k["satirlar"] |= satirlar
        k["kapsanan"] |= kapsanan
    # birden çok işleve düşen satır belirsizdir: çıkar (cift_kumesi.satir_haritasi'ndaki gibi)
    sayac = collections.Counter((k["dosya"], s) for k in islevler.values() for s in k["satirlar"])
    for k in islevler.values():
        k["satirlar"] = sorted(s for s in k["satirlar"] if sayac[(k["dosya"], s)] == 1)
        k["kapsanan"] = sorted(s for s in k["kapsanan"] if sayac[(k["dosya"], s)] == 1)
    # K2'nin görebildiği işlev: -O1 ve -O2 nesnesinde simgesi olan (satır içine alınmış işlev yok)
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    simgeler: dict[tuple[str, str], set[str]] = {}
    for p in ("O1", "O2"):
        for dosya in lib:
            y = pk / "nesne" / p / nesne_adi(dosya)
            simgeler[(p, dosya)] = set(kk.Nesne.oku(y).islev_sinirlari()) if y.is_file() else set()
    for k in islevler.values():
        k["simge"] = all("_" + k["islev"] in simgeler[(p, k["dosya"])] for p in ("O1", "O2"))
    kapsanan = [k for k in islevler.values() if k["sayim"] > 0]
    ozet = {"islev_toplam": len(islevler), "kapsanan": len(kapsanan),
            "kapsam_payi": round(len(kapsanan) / len(islevler), 4) if islevler else None,
            "kapsanan_simgeli": sum(1 for k in kapsanan if k["simge"]),
            "simgeli": sum(1 for k in islevler.values() if k["simge"]),
            "dosya_basina": {}, "kosu": kosu, "sure_sn": round(time.time() - t0, 1), "yuk": yuk(),
            "not": "işlev kapsamı: lib/*.c'de tanımlı işlevler; üç tanık komutunun (fuzzer, zstreamtest ×2) "
                   "kapsam derlemesiyle (-fprofile-instr-generate -fcoverage-mapping, -O2) en az bir kez çalıştırdığı"}
    for k in islevler.values():
        d = ozet["dosya_basina"].setdefault(k["dosya"], [0, 0])
        d[0] += 1
        d[1] += k["sayim"] > 0
    _kayit(OZET / "zstd_kapsam_ozet.json", ozet)
    _kayit(pk / "islevler.json", sorted(({**k} for k in islevler.values()), key=lambda k: (k["dosya"], k["islev"])))
    disari.unlink()
    print({k: v for k, v in ozet.items() if k not in ("dosya_basina", "kosu")})


# ------------------------------------------------------------- tanık üretimi
def secim_sirasi(islevler: list[dict], tohum: int, program: str = "zstd",
                 disla: frozenset[tuple[str, str]] = frozenset()) -> list[dict]:
    """Kapsanan + simgeli işlevlerin tohumlu sırası (ön kayıt): işlev adına göre sıralı, sonra karışık.
    ``disla``: (dosya, işlev) çiftleri sıradan çıkarılır (sınama kümesi geliştirme örneklemine girmez)."""
    uygun = sorted((k for k in islevler if k["sayim"] > 0 and k["simge"] and k["satirlar"]),
                   key=lambda k: (k["dosya"], k["islev"]))
    random.Random(f"{tohum}:gkz1:{program}").shuffle(uygun)
    return [k for k in uygun if (k["dosya"], k["islev"]) not in disla]


def dislanacaklar(yollar: list[str]) -> frozenset[tuple[str, str]]:
    """Verilen tanık dosyalarında (``*_tanik_*.json``) denenmiş her işlev: (dosya, işlev)."""
    kume = set()
    for y in yollar or []:
        for m in json.loads(Path(y).read_text())["mutant"]:
            kume.add((m["dosya"], m["islev"]))
    return frozenset(kume)


def aday_sirasi(metin: list[str], dosya: str, islev: str, satirlar: list[int], tohum: int) -> list:
    """``cift_kumesi.kur`` içindeki ``mutantlar``'ın seçim sırası (aynı tohum biçimi, aynı karışım)."""
    hepsi: dict[str, list] = {}
    for no in satirlar:
        if 0 < no <= len(metin):
            for m in mutasyon_c.adaylar(metin[no - 1]):
                hepsi.setdefault(m.islec, []).append((no, m))
    rng3 = random.Random(f"{tohum}:n1:{dosya}:{islev}")
    islecler = sorted(hepsi)
    rng3.shuffle(islecler)
    for i in islecler:
        rng3.shuffle(hepsi[i])
    sira = []
    while any(hepsi[i] for i in islecler):
        for i in islecler:
            if hepsi[i]:
                sira.append(hepsi[i].pop())
    return sira


def tanik(a: argparse.Namespace) -> None:
    pk = program_koku("zstd")
    kaynak = pk / "kaynak"
    lib = zstd_lib_dosyalari(kaynak)
    yok = json.loads((OZET / "zstd_yoklama.json").read_text())
    kararli = set(yok["kararli"]) & set(ZSTD_TANIK_KOMUTLARI)
    taban = {ad: yok["kosu"][ad]["k1"]["sonuc"] for ad in ZSTD_TANIK_KOMUTLARI}
    taban_sure = {ad: max(yok["kosu"][ad]["k1"]["sure_sn"], yok["kosu"][ad]["k2"]["sure_sn"])
                  for ad in ZSTD_TANIK_KOMUTLARI}
    sure_siniri = {ad: round(max(5 * s + 20, 60), 1) for ad, s in taban_sure.items()}
    islevler = json.loads((pk / "islevler.json").read_text())
    sira = secim_sirasi(islevler, a.tohum, "zstd", dislanacaklar(a.disla))[a.bas:a.bas + a.adet]
    cikti_yolu = OZET / f"zstd_tanik_{a.etiket}.json"
    onceki = json.loads(cikti_yolu.read_text()) if cikti_yolu.exists() else {"mutant": []}
    bitmis = {(m["dosya"], m["islev"]) for m in onceki["mutant"]}
    isciler: queue.Queue = queue.Queue()
    for i in range(ZEMIN_ES_ZAMANLI):
        w = pk / f"w{i}"
        if not w.exists():
            s = Z.calistir(KOK, [CP, "-c", "-R", str(kaynak), str(w)], KOK, sure_sn=300)
            if s.kod != 0:
                raise SystemExit("işçi klonu olmadı")
        isciler.put(w)
    taban_nesne = {d: pk / "nesne" / "O2" / nesne_adi(d) for d in lib + list(ZSTD_PRG)}
    kilit = threading.Lock()
    kayitlar = list(onceki["mutant"])
    t_bas = time.time()

    def bir_islev(k: dict) -> dict:
        dosya, islev = k["dosya"], k["islev"]
        metin = (kaynak / dosya).read_text(errors="surrogateescape").split("\n")
        adaylar = aday_sirasi(metin, dosya, islev, k["satirlar"], a.tohum)
        kayit = {"dosya": dosya, "islev": islev, "aday_sayisi": len(adaylar), "deneme": []}
        if not adaylar:
            kayit["sinif"] = "aday_yok"
            return kayit
        w = isciler.get()
        try:
            for no, m in adaylar[:DENEME]:
                kimlik = hashlib.sha256(f"{dosya}:{islev}:{no}:{m.sutun}:{m.islec}:{m.yeni}".encode()).hexdigest()[:12]
                md = pk / "mut" / kimlik
                t0 = time.time()
                yol = w / dosya
                ozgun = yol.read_bytes()
                yeni = list(metin)
                yeni[no - 1] = m.satir
                yol.write_bytes("\n".join(yeni).encode(errors="surrogateescape"))
                try:
                    tamam, d_sure, hata = derle(w, dosya, md / "O2.o", TEST_PROFILI)
                finally:
                    yol.write_bytes(ozgun)
                d = {"kimlik": kimlik, "satir": no, "sutun": m.sutun, "islec": m.islec, "eski": m.eski,
                     "yeni": m.yeni, "derleme_sn": round(d_sure, 2)}
                if not tamam:
                    d["sinif"] = DERLENMEDI
                    kayit["deneme"].append(d)
                    continue
                if sha256_dosya(md / "O2.o") == sha256_dosya(taban_nesne[dosya]):
                    d["sinif"] = "bayt_es_atildi"        # Ç-3: -O2'de özgünüyle aynı nesne → eşdeğer
                    kayit["deneme"].append(d)
                    continue
                nesneler = [md / "O2.o" if x == dosya else taban_nesne[x] for x in lib + list(ZSTD_PRG)]
                bin_dizini = md / "bin"
                bag = {}
                for test in ("fuzzer", "zstreamtest"):
                    ok, _ = bagla(w, nesneler + [pk / "nesne" / "O2" / nesne_adi(x) for x in ZSTD_TESTLER[test]],
                                  bin_dizini / test)
                    bag[test] = ok
                if not all(bag.values()):
                    d["sinif"] = DERLENMEDI
                    d["baglama"] = bag
                    kayit["deneme"].append(d)
                    continue
                sonuclar = {}
                kosular = {}
                for ad, komut in ZSTD_TANIK_KOMUTLARI.items():
                    r = testi_kos(md / "kosu" / ad, bin_dizini, ad, komut, sure_sn=sure_siniri[ad],
                                  bellek_mb=a.bellek)
                    sonuclar[ad] = r["sonuc"]
                    kosular[ad] = {x: r[x] for x in ("kod", "sonuc", "sure_sn", "son_satir")}
                d["test"] = kosular
                d["sinif"] = mutant_sinifi(sonuclar, taban, kararli)
                if d["sinif"] == OLDU:
                    # sıkı tanık tanımı (GK-E4a): öldüren kararlı testler bir kez daha koşar
                    ikinci = {ad: testi_kos(md / "kosu2" / ad, bin_dizini, ad, ZSTD_TANIK_KOMUTLARI[ad],
                                            sure_sn=sure_siniri[ad], bellek_mb=a.bellek)["sonuc"]
                              for ad in olduren_testler(sonuclar, taban, kararli)}
                    d["ikinci"] = ikinci
                    d["iki_kosu"] = iki_kosuda_oldu(sonuclar, ikinci, taban, kararli)
                    # K2'nin -O1 hücresi: mutant metin yeniden uygulanır, -O1 nesnesi derlenir, geri alınır
                    yol.write_bytes("\n".join(yeni).encode(errors="surrogateescape"))
                    try:
                        ok, _, _ = derle(w, dosya, md / "O1.o", "-O1")
                    finally:
                        yol.write_bytes(ozgun)
                    d["o1_derlendi"] = ok
                d["maliyet_sn"] = round(time.time() - t0, 1)
                for ara in ("bin", "kosu", "kosu2"):          # ara ürün: yalnız K2'nin nesneleri kalır
                    agaci_sil(md / ara)
                if d["sinif"] != OLDU:
                    agaci_sil(md)
                kayit["deneme"].append(d)
                break
        finally:
            isciler.put(w)
        son = kayit["deneme"][-1] if kayit["deneme"] else None
        kayit["sinif"] = son["sinif"] if son and son["sinif"] in (OLDU, YASADI, ZAMAN_ASIMI, COKME) else (
            DERLENMEDI if son and son["sinif"] == DERLENMEDI else "bayt_es_atildi" if son else "aday_yok")
        if kayit["sinif"] == OLDU:
            kayit["kimlik"] = son["kimlik"]
            kayit["iki_kosu"] = son["iki_kosu"]
        return kayit

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        isler = [k for k in sira if (k["dosya"], k["islev"]) not in bitmis]
        for kayit in havuz.map(bir_islev, isler):
            with kilit:
                kayitlar.append(kayit)
                sayim = collections.Counter(x["sinif"] for x in kayitlar)
                _kayit(cikti_yolu, {"etiket": a.etiket, "tohum": a.tohum, "bas": a.bas, "adet": a.adet,
                                    "taban": taban, "kararli": sorted(kararli), "sure_siniri": sure_siniri,
                                    "sayim": dict(sayim), "mutant": kayitlar, "yuk": yuk(),
                                    "sure_sn": round(time.time() - t_bas, 1)})
                print(len(kayitlar), kayit["dosya"], kayit["islev"], kayit["sinif"], dict(sayim), flush=True)


# ------------------------------------------------------------- ikinci koşu (Z7): testler yeniden
def tekrar(a: argparse.Namespace) -> None:
    """Tanıkların (ilk ``--adet``) bağlı ikilileriyle üç test komutu yeniden koşar; sınıf aynı mı?"""
    pk = program_koku("zstd")
    veri = json.loads((OZET / f"zstd_tanik_{a.etiket}.json").read_text())
    yok = json.loads((OZET / "zstd_yoklama.json").read_text())
    kararli = set(yok["kararli"]) & set(ZSTD_TANIK_KOMUTLARI)
    taban = veri["taban"]
    taniklar = [m for m in veri["mutant"] if m["sinif"] == OLDU][:a.adet]

    def is_(m: dict) -> dict:
        md = pk / "mut" / m["kimlik"]
        sonuclar = {}
        for ad, komut in ZSTD_TANIK_KOMUTLARI.items():
            r = testi_kos(md / "kosu2" / ad, md / "bin", ad, komut, sure_sn=veri["sure_siniri"][ad], bellek_mb=a.bellek)
            sonuclar[ad] = r["sonuc"]
        ilk = next(d for d in m["deneme"] if d["kimlik"] == m["kimlik"])
        return {"kimlik": m["kimlik"], "ilk": {k: v["sonuc"] for k, v in ilk["test"].items()}, "ikinci": sonuclar,
                "sinif2": mutant_sinifi(sonuclar, taban, kararli)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(a.isci, ZEMIN_ES_ZAMANLI)) as havuz:
        sonuc = list(havuz.map(is_, taniklar))
    ayni = sum(1 for r in sonuc if r["sinif2"] == OLDU and r["ilk"] == r["ikinci"])
    _kayit(OZET / f"zstd_tekrar_{a.etiket}.json", {"tanik": len(sonuc), "yine_oldu_ayni_sonuc": ayni,
                                                     "kayit": sonuc, "yuk": yuk()})
    print("tekrar:", len(sonuc), "tanık;", ayni, "yine öldü ve test sonuçları birebir aynı")


# ------------------------------------------------------------- K2 / K1 hükmü (Ghidra kuyruğundan)
def ust_sinir_95(k: int, n: int) -> float | None:
    """Tek taraflı %95 üst sınır (Clopper–Pearson): P(X ≤ k; n, p) = 0,05 olan p (ikiye bölme)."""
    if n == 0:
        return None
    if k >= n:
        return 1.0

    def cdf(p: float) -> float:
        return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))
    alt, ust = k / n, 1.0
    for _ in range(80):
        orta = (alt + ust) / 2
        if cdf(orta) > 0.05:
            alt = orta
        else:
            ust = orta
    return round(ust, 4)


def _fark_ofsetleri(a: bytes, b: bytes) -> tuple[set[int], set[int]]:
    """İki gövdenin 4 baytlık sözcük dizisinde eşleşmeyen konumlar (a'da, b'de; ofset)."""
    import difflib
    sa = [a[i:i + 4] for i in range(0, len(a) - 3, 4)]
    sb = [b[i:i + 4] for i in range(0, len(b) - 3, 4)]
    fa, fb = set(range(len(sa))), set(range(len(sb)))
    for blok in difflib.SequenceMatcher(a=sa, b=sb, autojunk=False).get_matching_blocks():
        fa -= set(range(blok.a, blok.a + blok.size))
        fb -= set(range(blok.b, blok.b + blok.size))
    return {4 * i for i in fa}, {4 * i for i in fb}


def k2(a: argparse.Namespace) -> None:
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    from karadul.reconstruction.gerikurma import oykun as O
    from karadul.reconstruction.gerikurma import yerlestir as Y
    pk = program_koku(a.program)
    veri = json.loads((OZET / f"{a.program}_tanik_{a.etiket}.json").read_text())
    # sıkı tanık tanımı (GK-E4a): iki koşunun ikisinde de aynı kararlı testle ölen mutant
    taniklar = [m for m in veri["mutant"] if m["sinif"] == OLDU and m.get("iki_kosu", True)]
    O.uretec_ayarla(a.adim)
    oyk = O.Oykunucu()

    def ozgun_yolu(p: str, dosya: str) -> Path:
        ad_ = nesne_adi(dosya) if a.program == "zstd" else Path(dosya).name + ".o"
        return pk / "nesne" / p.lstrip("-") / ad_
    nesneler: dict[str, kk.Nesne] = {}

    def nesne(yol: Path) -> kk.Nesne:
        if str(yol) not in nesneler:
            nesneler[str(yol)] = kk.Nesne.oku(yol)
        return nesneler[str(yol)]

    sonuclar = ("fark_var", "fark_var_arayuz", "fark_yok", "hükümsüz")
    t0 = time.time()
    kayitlar = []
    for m in taniklar:
        md = pk / "mut" / m["kimlik"]
        ad = "_" + m["islev"]
        hucre = {}
        for p in K2_PROFILLERI:
            ya = ozgun_yolu(p, m["dosya"])
            yb = md / (p.lstrip("-") + ".o")
            if not yb.is_file():
                hucre[p] = {"hukum": O.HUKUMSUZ, "neden": "mutant nesnesi yok", "k1": None}
                continue
            na, nb = nesne(ya), nesne(yb)
            h = O.nesne_cifti(oyk, na, ad, nb, ad)
            ga, gb = na.islev(ad), nb.islev(ad)
            k1 = kk.bayt_es(ga, gb) if ga is not None and gb is not None else kk.Hukum(kk.HUKUMSUZ, "işlev simgesi yok")
            kayit = {**h.sozluk(), "k1": k1.hukum, "k1_neden": k1.neden}
            if h.hukum.startswith(O.FARK_YOK) or h.neden.startswith("kapsam"):
                # inceleme: iki gövdenin farklı komutları bütün girdilerde (ek girdiler dahil) yürütüldü mü
                O.KAPSAM_AYRINTISI = True
                try:
                    h2 = O.nesne_cifti(oyk, na, ad, nb, ad)
                finally:
                    O.KAPSAM_AYRINTISI = False
                cozucu = Y.NesneCozucu()
                ya_y = Y.yerlestir(na, ad, Y.KOD_TABANI, cozucu)
                yb_y = Y.yerlestir(nb, ad, Y.KOD_TABANI, cozucu)
                fa, fb = _fark_ofsetleri(ya_y.baytlar, yb_y.baytlar)
                ka_, kb_ = set(h2.kapsam["a"].get("kosulan", ())), set(h2.kapsam["b"].get("kosulan", ()))
                kayit["fark_komutu"] = {"a": len(fa), "b": len(fb), "yurutulen_a": len(fa & ka_),
                                        "yurutulen_b": len(fb & kb_), "ayni_hukum": h2.hukum == h.hukum}
            if h.hukum == O.FARK_YOK and a.inceleme:
                cozucu = Y.NesneCozucu()
                ya_y = Y.yerlestir(na, ad, Y.KOD_TABANI, cozucu)
                yb_y = Y.yerlestir(nb, ad, Y.KOD_TABANI, cozucu)
                fa, fb = _fark_ofsetleri(ya_y.baytlar, yb_y.baytlar)
                sabitler = tuple(sorted(set(O.sabitleri_topla(ya_y.baytlar)) | set(O.sabitleri_topla(yb_y.baytlar))))
                bitis = time.monotonic() + O.SURE_BUTCESI_SN
                ka, kb = set(), set()
                for girdi in O.girdiler_uret(sabitler, O.N_GIRDI, O.K2_TOHUM):
                    g1 = oyk.calistir(ya_y, cozucu, girdi, sabitler, bitis)
                    ka |= g1.kosulan
                    if g1.son != O.HUKUMSUZ:
                        kb |= oyk.calistir(yb_y, cozucu, girdi, sabitler, bitis).kosulan
                kayit["inceleme"] = {
                    "fark_a": sorted(fa), "fark_b": sorted(fb), "boy_a": len(ya_y.baytlar), "boy_b": len(yb_y.baytlar),
                    "yurutulen_fark_a": sorted(o for o in fa if ya_y.taban + o in ka),
                    "yurutulen_fark_b": sorted(o for o in fb if yb_y.taban + o in kb)}
            hucre[p] = kayit
        duzey = next((s for s in sonuclar if any(c["hukum"] == s for c in hucre.values())), O.HUKUMSUZ)
        kayitlar.append({"kimlik": m["kimlik"], "dosya": m["dosya"], "islev": m["islev"],
                         "islec": next(d["islec"] for d in m["deneme"] if d["kimlik"] == m["kimlik"]),
                         "hucre": hucre, "mutant_duzeyi": duzey})
        print(len(kayitlar), m["dosya"], m["islev"], duzey, {p: c["hukum"] for p, c in hucre.items()},
              {p: c.get("k1") for p, c in hucre.items()}, f"{time.time() - t0:.0f} sn", flush=True)
    sayim = collections.Counter(k["mutant_duzeyi"] for k in kayitlar)
    hucre_sayim = collections.Counter(c["hukum"] for k in kayitlar for c in k["hucre"].values())
    k1_gecti = [(k["kimlik"], p) for k in kayitlar for p, c in k["hucre"].items() if c.get("k1") == kk.GECTI]
    hukumlu = sum(v for s, v in sayim.items() if s != O.HUKUMSUZ)
    imza = hashlib.sha256(json.dumps([(k["kimlik"], p, c["hukum"], c.get("kanal"), c.get("girdi"), c.get("ayrinti"))
                                      for k in kayitlar for p, c in sorted(k["hucre"].items())],
                                     ensure_ascii=False).encode()).hexdigest()
    ozet = {"motor": f"oykun.py sha256 {sha256_dosya(Path(O.__file__))[:16]}; adım {a.adim} "
                     f"{dict(zip(('yapili', 'kiyas', 'tuzak', 'kapi'), O.URETEC_ADIMLARI[a.adim]))}; "
                     f"GK-E3 kuralları {'açık' if O.DONMEZ_CAGRI_KURALI and O.BELLEK_TUZAGI_KURALI else 'kapalı'}",
            "adim": a.adim, "etiket": a.etiket,
            "tanik": len(kayitlar), "mutant_duzeyi": {s: sayim.get(s, 0) for s in sonuclar},
            "hucre": {s: hucre_sayim.get(s, 0) for s in sonuclar},
            "fark_yok_payi_hukumlu": {"sayi": sayim.get(O.FARK_YOK, 0), "payda": hukumlu,
                                      "oran": round(sayim.get(O.FARK_YOK, 0) / hukumlu, 4) if hukumlu else None,
                                      "ust_95_tek": ust_sinir_95(sayim.get(O.FARK_YOK, 0), hukumlu)},
            "fark_yok_payi_tum": {"sayi": sayim.get(O.FARK_YOK, 0), "payda": len(kayitlar),
                                  "ust_95_tek": ust_sinir_95(sayim.get(O.FARK_YOK, 0), len(kayitlar))},
            "k1_gecti": k1_gecti, "hukum_imzasi_sha256": imza,
            "sabitler": {"N_GIRDI": O.N_GIRDI, "K2_TOHUM": O.K2_TOHUM, "ADIM_BUTCESI": O.ADIM_BUTCESI,
                         "SAYFA_BUTCESI": O.SAYFA_BUTCESI, "SURE_BUTCESI_SN": O.SURE_BUTCESI_SN,
                         "N_YAPILI": O.N_YAPILI, "N_YONLU": O.N_YONLU, "HEDEF_DENEME": O.HEDEF_DENEME,
                         "TUZAK_DENEME": O.TUZAK_DENEME, "KAPSAM_KOMUT_ESIGI": O.KAPSAM_KOMUT_ESIGI,
                         "KAPSAM_DAL_ESIGI": O.KAPSAM_DAL_ESIGI},
            "oykun_sha256": sha256_dosya(Path(O.__file__)), "sure_sn": round(time.time() - t0, 1), "yuk": yuk(),
            "hucre_sure_sn": sorted(round(c.get("sure_sn", 0.0), 3) for k in kayitlar for c in k["hucre"].values()),
            "kayitlar": kayitlar}
    ozet["program"] = a.program
    _kayit(OZET / f"{a.program}_k2_{a.etiket}_{a.kosu}.json", ozet)
    print(json.dumps({k: v for k, v in ozet.items() if k != "kayitlar"}, ensure_ascii=False, indent=1))


# ------------------------------------------------------------- sqlite3 yoklaması
# Tcl: test takımının yorumlayıcısı (araç; hedef ikili değil). Sistemin Tcl 8.5.9'u ``exec`` hata dosyasını
# TMPDIR'e bakmadan /tmp'ye açıyor ve korumalı kabukta reddediliyor (08:34 denemesi); anaconda'nın Tcl 8.6'sı.
SQLITE_TCL = "/opt/anaconda3/lib"
SQLITE_TCLSH = "/opt/anaconda3/bin/tclsh8.6"
SQLITE_CFLAGS = f"{TEST_PROFILI} " + " ".join(TANIMSIZ_DAVRANIS_BAYRAKLARI)
# küçük, sabit test dosyası kümesi (ön kayıt): çekirdek SQL; ağ / kök / kurulum istemez
SQLITE_TESTLER = ("select1", "insert", "update", "delete", "expr", "func", "where", "index", "join", "trigger1",
                  "rollback", "vacuum", "types", "collate1", "limit")


def sqlite_yoklama(a: argparse.Namespace) -> None:
    pk = program_koku("sqlite3")
    kaynak = pk / "kaynak"
    insa = pk / "insa"
    insa.mkdir(parents=True, exist_ok=True)
    sonuc: dict = {"program": "sqlite3", "yuk_bas": yuk(), "zaman": time.strftime("%Y-%m-%dT%H:%M:%S")}
    t0 = time.time()
    if not (insa / "Makefile").exists():
        s = Z.calistir(KOK, [str(kaynak / "configure"), f"--with-tcl={SQLITE_TCL}", "--disable-shared",
                             "--disable-amalgamation"], insa, sure_sn=600,
                       ortam={"CC": CLANG, "CFLAGS": SQLITE_CFLAGS, "TCLSH_CMD": SQLITE_TCLSH,
                              "LDFLAGS": f"-Wl,-rpath,{SQLITE_TCL}"},
                       cikti_oneki=insa / "configure")
        sonuc["configure"] = {"kod": s.kod, "sure_sn": s.sure_sn,
                              "son": Path(s.stdout).read_text(errors="replace").strip().splitlines()[-3:]}
        if s.kod != 0:
            sonuc["hata"] = Path(s.stderr).read_text(errors="replace")[-800:]
            _kayit(OZET / "sqlite3_yoklama.json", sonuc)
            raise SystemExit("configure olmadı")
    s = Z.calistir(KOK, ["/usr/bin/make", f"-j{ZEMIN_ES_ZAMANLI}", "testfixture"], insa, sure_sn=1500,
                   cikti_oneki=insa / "make")
    sonuc["make"] = {"kod": s.kod, "sure_sn": s.sure_sn,
                     "son": Path(s.stderr).read_text(errors="replace").strip().splitlines()[-5:]}
    if s.kod != 0:
        _kayit(OZET / "sqlite3_yoklama.json", sonuc)
        raise SystemExit("testfixture derlenmedi")
    sonuc["kosu"] = {}

    def is_(x):
        tekrar, ad = x
        calisma = pk / "yoklama" / f"k{tekrar}" / ad
        calisma.mkdir(parents=True, exist_ok=True)
        s = Z.calistir(KOK, [str(insa / "testfixture"), str(kaynak / "test" / f"{ad}.test")], calisma,
                       sure_sn=a.sure, bellek_mb=a.bellek, cikti_oneki=calisma / ad, dosya_mb=SQLITE_DOSYA_MB)
        cikti = Path(s.stdout).read_text(errors="replace") + Path(s.stderr).read_text(errors="replace")
        m = re.search(r"(\d+) errors out of (\d+) tests", cikti)
        return tekrar, ad, {"kod": s.kod, "sonuc": komut_sonucu(s.kod, s.zaman_asimi, s.bellek_asimi, s.kota_asimi),
                            "yazilan_mb": s.yazilan_mb,
                            "sure_sn": s.sure_sn, "hata": int(m.group(1)) if m else None,
                            "test": int(m.group(2)) if m else None,
                            "son_satir": cikti.strip().splitlines()[-1][:200] if cikti.strip() else ""}

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        for tekrar, ad, r in havuz.map(is_, [(t, ad) for t in (1, 2) for ad in SQLITE_TESTLER]):
            sonuc["kosu"].setdefault(ad, {})[f"k{tekrar}"] = r
            print(tekrar, ad, r, flush=True)
    sonuc["kararli"] = sorted(ad for ad, k in sonuc["kosu"].items()
                              if (k["k1"]["sonuc"], k["k1"]["hata"]) == (k["k2"]["sonuc"], k["k2"]["hata"]))
    sonuc["sure_sn"] = round(time.time() - t0, 1)
    sonuc["yuk_son"] = yuk()
    _kayit(OZET / "sqlite3_yoklama.json", sonuc)


# ------------------------------------------------------------- sqlite3 tanık sürücüsü
# ``make testfixture``'ın bağlama komutu (``insa/make.out``) 142 kaynak dosyasını (test*.c + SQLITE_TEST
# bayraklarıyla yeniden derlenen kitaplık dosyaları) tek clang çağrısında derleyip bağlar. Mutantta yalnız
# değişen dosyanın yolu işçi kopyasındakiyle değiştirilir; komutun geri kalanı aynen.
def sqlite_bag_komutu() -> dict:
    import shlex
    pk = program_koku("sqlite3")
    satir = next(s for s in (pk / "insa" / "make.out").read_text(errors="replace").splitlines()
                 if s.startswith("libtool: link: ") and " -o testfixture " in s)
    parca = shlex.split(satir[len("libtool: link: "):])
    o = parca.index("-o")
    kaynaklar = [p for p in parca[o + 2:] if p.endswith(".c")]
    son = [p for p in parca[o + 2:] if not p.endswith(".c")]
    derleme_bayragi = [p for p in parca[1:o] if not p.startswith("-Wl,") and p != "-Wl"]
    return {"derleyici": parca[0], "bayrak": parca[1:o], "derleme_bayragi": derleme_bayragi,
            "kaynak": kaynaklar, "son": son}


def sqlite_bagla(bag: dict, cikti: Path, degisen: dict[str, str] | None = None, ek: tuple[str, ...] = ()
                 ) -> tuple[bool, float, str]:
    pk = program_koku("sqlite3")
    kaynaklar = [(degisen or {}).get(k, k) for k in bag["kaynak"]]
    cikti.parent.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(KOK, [bag["derleyici"], *bag["bayrak"], *ek, "-o", str(cikti), *kaynaklar, *bag["son"]],
                   pk / "insa", sure_sn=900, cikti_oneki=cikti.with_suffix(".bagla"))
    tamam = s.kod == 0 and cikti.is_file()
    return tamam, s.sure_sn, "" if tamam else Path(s.stderr).read_text(errors="replace")[-300:]


def sqlite_derle(bag: dict, dosya: str, cikti: Path, profil: str, ek: tuple[str, ...] = ()) -> bool:
    pk = program_koku("sqlite3")
    bayrak = [b for b in bag["derleme_bayragi"] if b not in ("-O2", "-O1", "-O0", "-O3", "-Os")]
    cikti.parent.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(KOK, [bag["derleyici"], "-c", profil, *bayrak, *ek, "-o", str(cikti), dosya], pk / "insa",
                   sure_sn=600, cikti_oneki=cikti.with_suffix(".derle"))
    return s.kod == 0 and cikti.is_file()


def sqlite_testleri(bin_yolu: Path, calisma: Path, sure_siniri: dict | None, bellek_mb: int,
                    ortam: dict | None = None, testler: tuple[str, ...] | list[str] | None = None) -> dict:
    pk = program_koku("sqlite3")
    sonuc = {}
    for ad in (SQLITE_TESTLER if testler is None else testler):
        c = calisma / ad
        c.mkdir(parents=True, exist_ok=True)
        s = Z.calistir(KOK, [str(bin_yolu), str(pk / "kaynak" / "test" / f"{ad}.test")], c,
                       sure_sn=(sure_siniri or {}).get(ad, 600), bellek_mb=bellek_mb, ortam=ortam, cikti_oneki=c / ad,
                       dosya_mb=SQLITE_DOSYA_MB)
        cikti = Path(s.stdout).read_text(errors="replace") + Path(s.stderr).read_text(errors="replace")
        m = re.search(r"(\d+) errors out of (\d+) tests", cikti)
        r = komut_sonucu(s.kod, s.zaman_asimi, s.bellek_asimi, s.kota_asimi)
        if r == "gecti" and (m is None or int(m.group(1)) > 0):
            r = "kaldi"
        sonuc[ad] = {"sonuc": r, "kod": s.kod, "sure_sn": s.sure_sn, "yazilan_mb": s.yazilan_mb,
                     "hata": int(m.group(1)) if m else None, "test": int(m.group(2)) if m else None}
        agaci_sil(c)                                   # test veritabanları ara üründür (GK-Z1: 12 GB olayı)
        if testler is None and len(sonuc) == SQLITE_ERKEN_KES and all(
                v["sonuc"] == "zaman_asimi" for v in sonuc.values()):
            break                                      # ilk üç dosyanın üçü de zaman aşımı: kalanı koşulmaz
    return sonuc


def sqlite_kapsam(a: argparse.Namespace) -> None:
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    pk = program_koku("sqlite3")
    kaynak = pk / "kaynak"
    bag = sqlite_bag_komutu()
    _kayit(pk / "bag.json", bag)
    t0 = time.time()
    tamam, sure, hata = sqlite_bagla(bag, pk / "kapsam" / "testfixture", ek=("-fprofile-instr-generate",
                                                                            "-fcoverage-mapping"))
    if not tamam:
        raise SystemExit("kapsam derlemesi: " + hata)
    prof = pk / "kapsam"
    kosu = sqlite_testleri(prof / "testfixture", prof / "kosu", None, a.bellek,
                           ortam={"LLVM_PROFILE_FILE": str(prof / "ham" / "%p.profraw")})
    ham = sorted(str(p) for p in (prof / "ham").glob("*.profraw"))
    s = Z.calistir(KOK, [LLVM_PROFDATA, "merge", "-sparse", "-o", str(prof / "birlesik.profdata"), *ham], prof,
                   sure_sn=600, cikti_oneki=prof / "profdata")
    if s.kod != 0:
        raise SystemExit("profdata")
    disari = prof / "kapsam.json"
    s = Z.calistir(KOK, ["/bin/sh", "-c", f'"{LLVM_COV}" export -format=text -skip-expansions '
                         f'-instr-profile="{prof / "birlesik.profdata"}" "{prof / "testfixture"}" > "{disari}"'],
                   pk / "insa", sure_sn=600, cikti_oneki=prof / "cov")
    if s.kod != 0:
        raise SystemExit("llvm-cov")
    veri = json.loads(disari.read_text())
    lib = {k for k in bag["kaynak"] if k.startswith(str(kaynak / "src") + "/")
           and not re.match(r".*/(test\w*|tclsqlite)\.c$", k)}
    islevler: dict[str, dict] = {}
    for f in veri["data"][0]["functions"]:
        dosya = f["filenames"][0]
        if dosya not in lib:
            continue
        ad = f["name"].rsplit(":", 1)[-1]
        k = islevler.setdefault(f"{dosya}:{ad}", {"dosya": dosya, "islev": ad, "sayim": 0, "satirlar": set()})
        k["sayim"] = max(k["sayim"], f["count"])
        for r in f["regions"]:
            if r[5] == 0 and r[7] == 0:
                k["satirlar"].update(range(r[0], r[2] + 1))
    sayac = collections.Counter((k["dosya"], s) for k in islevler.values() for s in k["satirlar"])
    for k in islevler.values():
        k["satirlar"] = sorted(s for s in k["satirlar"] if sayac[(k["dosya"], s)] == 1)
    # K2 nesneleri (özgün): kapsanan işlevi olan dosyalar, −O1 ve −O2
    dosyalar = sorted({k["dosya"] for k in islevler.values() if k["sayim"] > 0})
    simge: dict[tuple[str, str], set[str]] = {}

    def nesne_is(x):
        dosya, p = x
        y = pk / "nesne" / p.lstrip("-") / (Path(dosya).name + ".o")
        ok = y.is_file() or sqlite_derle(bag, dosya, y, p)
        return dosya, p, set(kk.Nesne.oku(y).islev_sinirlari()) if ok else set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        for dosya, p, sm in havuz.map(nesne_is, [(d, p) for d in dosyalar for p in K2_PROFILLERI]):
            simge[(p, dosya)] = sm
    for k in islevler.values():
        k["simge"] = all("_" + k["islev"] in simge.get((p, k["dosya"]), set()) for p in K2_PROFILLERI)
        k["dosya"] = os.path.relpath(k["dosya"], kaynak)
    kapsanan = [k for k in islevler.values() if k["sayim"] > 0]
    ozet = {"islev_toplam": len(islevler), "kapsanan": len(kapsanan),
            "kapsam_payi": round(len(kapsanan) / len(islevler), 4) if islevler else None,
            "kapsanan_simgeli": sum(1 for k in kapsanan if k["simge"]), "kosu": kosu,
            "sure_sn": round(time.time() - t0, 1), "yuk": yuk(),
            "not": "sqlite3: testfixture'ın bağlama komutunda yeniden derlenen src/*.c (test*.c, tclsqlite.c "
                   "hariç) işlevleri; 15 test dosyasının kapsam derlemesiyle en az bir kez çalıştırdığı"}
    _kayit(OZET / "sqlite3_kapsam_ozet.json", ozet)
    _kayit(pk / "islevler.json", sorted(islevler.values(), key=lambda k: (k["dosya"], k["islev"])))
    disari.unlink()
    print({k: v for k, v in ozet.items() if k != "kosu"})


def sqlite_tanik(a: argparse.Namespace) -> None:
    pk = program_koku("sqlite3")
    kaynak = pk / "kaynak"
    bag = json.loads((pk / "bag.json").read_text())
    yok = json.loads((OZET / "sqlite3_yoklama.json").read_text())
    kararli = set(yok["kararli"])
    taban = {ad: "gecti" for ad in SQLITE_TESTLER}
    sure_siniri = {ad: round(max(5 * max(k["k1"]["sure_sn"], k["k2"]["sure_sn"]) + 20, 60), 1)
                   for ad, k in yok["kosu"].items()}
    islevler = json.loads((pk / "islevler.json").read_text())
    sira = secim_sirasi(islevler, a.tohum, "sqlite3", dislanacaklar(a.disla))[a.bas:a.bas + a.adet]
    cikti_yolu = OZET / f"sqlite3_tanik_{a.etiket}.json"
    onceki = json.loads(cikti_yolu.read_text()) if cikti_yolu.exists() else {"mutant": []}
    bitmis = {(m["dosya"], m["islev"]) for m in onceki["mutant"]}
    isciler: queue.Queue = queue.Queue()
    for i in range(ZEMIN_ES_ZAMANLI):
        w = pk / f"w{i}"
        if not w.exists():
            s = Z.calistir(KOK, [CP, "-c", "-R", str(kaynak), str(w)], KOK, sure_sn=300)
            if s.kod != 0:
                raise SystemExit("işçi klonu olmadı")
        isciler.put(w)
    kilit = threading.Lock()
    kayitlar = list(onceki["mutant"])
    t_bas = time.time()

    def bir_islev(k: dict) -> dict:
        dosya, islev = k["dosya"], k["islev"]
        metin = (kaynak / dosya).read_text(errors="surrogateescape").split("\n")
        adaylar = aday_sirasi(metin, dosya, islev, k["satirlar"], a.tohum)
        kayit = {"dosya": dosya, "islev": islev, "aday_sayisi": len(adaylar), "deneme": []}
        if not adaylar:
            kayit["sinif"] = "aday_yok"
            return kayit
        ozgun_o2 = pk / "nesne" / "O2" / (Path(dosya).name + ".o")
        w = isciler.get()
        try:
            for no, m in adaylar[:DENEME]:
                kimlik = hashlib.sha256(f"sqlite3:{dosya}:{islev}:{no}:{m.sutun}:{m.islec}:{m.yeni}".encode()
                                        ).hexdigest()[:12]
                md = pk / "mut" / kimlik
                t0 = time.time()
                yol = w / dosya
                ozgun = yol.read_bytes()
                yeni = list(metin)
                yeni[no - 1] = m.satir
                yol.write_bytes("\n".join(yeni).encode(errors="surrogateescape"))
                try:
                    # __FILE__ özgününkiyle aynı kalsın (işçi kopyasının yolu nesneye girmesin)
                    harita = (f"-ffile-prefix-map={w}={kaynak}",)
                    ok2 = sqlite_derle(bag, str(yol), md / "O2.o", TEST_PROFILI, harita)
                    d = {"kimlik": kimlik, "satir": no, "sutun": m.sutun, "islec": m.islec, "eski": m.eski,
                         "yeni": m.yeni}
                    if not ok2:
                        d["sinif"] = DERLENMEDI
                    elif sha256_dosya(md / "O2.o") == sha256_dosya(ozgun_o2):
                        d["sinif"] = "bayt_es_atildi"
                    else:
                        tamam, sure, _ = sqlite_bagla(bag, md / "testfixture", {str(kaynak / dosya): str(yol)},
                                                      harita)
                        d["baglama_sn"] = round(sure, 1)
                        if not tamam:
                            d["sinif"] = DERLENMEDI
                        else:
                            sqlite_derle(bag, str(yol), md / "O1.o", "-O1", harita)
                finally:
                    yol.write_bytes(ozgun)
                if "sinif" in d:
                    kayit["deneme"].append(d)
                    continue
                r = sqlite_testleri(md / "testfixture", md / "kosu", sure_siniri, a.bellek)
                d["test"] = {x: {"sonuc": v["sonuc"], "kod": v["kod"], "hata": v["hata"], "sure_sn": v["sure_sn"]}
                             for x, v in r.items()}
                ilk = {x: v["sonuc"] for x, v in r.items()}
                d["sinif"] = mutant_sinifi(ilk, taban, kararli)
                if d["sinif"] == OLDU:
                    # sıkı tanık tanımı (GK-E4a): öldüren kararlı testlerin en çok ikisi bir kez daha koşar
                    r2 = sqlite_testleri(md / "testfixture", md / "kosu2", sure_siniri, a.bellek,
                                         testler=olduren_testler(ilk, taban, kararli)[:2])
                    d["ikinci"] = {x: v["sonuc"] for x, v in r2.items()}
                    d["iki_kosu"] = iki_kosuda_oldu(ilk, d["ikinci"], taban, kararli)
                d["maliyet_sn"] = round(time.time() - t0, 1)
                (md / "testfixture").unlink(missing_ok=True)       # 10+ MB; tekrar için yeniden bağlanır
                for ara in ("kosu", "kosu2"):
                    agaci_sil(md / ara)
                if d["sinif"] != OLDU:
                    agaci_sil(md)
                kayit["deneme"].append(d)
                break
        finally:
            isciler.put(w)
        son = kayit["deneme"][-1] if kayit["deneme"] else None
        kayit["sinif"] = son["sinif"] if son else "aday_yok"
        if kayit["sinif"] == OLDU:
            kayit["kimlik"] = son["kimlik"]
            kayit["iki_kosu"] = son["iki_kosu"]
        return kayit

    with concurrent.futures.ThreadPoolExecutor(max_workers=ZEMIN_ES_ZAMANLI) as havuz:
        for kayit in havuz.map(bir_islev, [k for k in sira if (k["dosya"], k["islev"]) not in bitmis]):
            with kilit:
                kayitlar.append(kayit)
                sayim = collections.Counter(x["sinif"] for x in kayitlar)
                _kayit(cikti_yolu, {"etiket": a.etiket, "tohum": a.tohum, "bas": a.bas, "adet": a.adet,
                                    "taban": taban, "kararli": sorted(kararli), "sure_siniri": sure_siniri,
                                    "sayim": dict(sayim), "mutant": kayitlar, "yuk": yuk(),
                                    "sure_sn": round(time.time() - t_bas, 1)})
                print(len(kayitlar), kayit["dosya"], kayit["islev"], kayit["sinif"], dict(sayim), flush=True)


# ------------------------------------------------------------- fark_yok incelemesi (elle sınıflama için döküm)
def incele(a: argparse.Namespace) -> None:
    """Her ``fark_yok`` tanık hücresi için: iki tarafın komut dökümü (objdump, korumalı kabukta), her komutun
    64 girdinin kaçında yürütüldüğü (öykünme yeniden; Ghidra kuyruğundan) ve ilk 8 argüman yazmacının küçük
    değerleri. Çıktı ``ozet/incele/<program>_<kimlik>_<profil>.txt``; sınıflamayı ana metin elle yapar."""
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    from karadul.reconstruction.gerikurma import oykun as O
    from karadul.reconstruction.gerikurma import yerlestir as Y
    pk = program_koku(a.program)
    rapor = json.loads((OZET / f"{a.program}_rapor_{a.etiket}.json").read_text())
    oyk = O.Oykunucu()
    hedef = OZET / "incele"
    hedef.mkdir(parents=True, exist_ok=True)
    for f in rapor["fark_yok"]:
        md = pk / "mut" / f["kimlik"]
        ad = "_" + f["islev"]
        for p, c in f["hucre"].items():
            if c["hukum"] != "fark_yok":
                continue
            ad_ = nesne_adi(f["dosya"]) if a.program == "zstd" else Path(f["dosya"]).name + ".o"
            yollar = {"a": pk / "nesne" / p.lstrip("-") / ad_, "b": md / (p.lstrip("-") + ".o")}
            cozucu = Y.NesneCozucu()
            nes = {t: kk.Nesne.oku(y) for t, y in yollar.items()}
            yer = {t: Y.yerlestir(nes[t], ad, Y.KOD_TABANI, cozucu) for t in yollar}
            sabitler = tuple(sorted(set(O.sabitleri_topla(yer["a"].baytlar)) | set(O.sabitleri_topla(yer["b"].baytlar))))
            bitis = time.monotonic() + O.SURE_BUTCESI_SN
            sayac = {"a": collections.Counter(), "b": collections.Counter()}
            kucuk = collections.Counter()
            for girdi in O.girdiler_uret(sabitler, O.N_GIRDI, O.K2_TOHUM):
                for r, v in girdi.yazmaclar[:8]:
                    if v < 64:
                        kucuk[(r, v)] += 1
                for t in ("a", "b"):
                    g = oyk.calistir(yer[t], cozucu, girdi, sabitler, bitis)
                    for adr in g.kosulan:
                        sayac[t][adr - yer[t].taban] += 1
            satirlar = [f"# {a.program} {f['kimlik']} {f['dosya']}:{f['satir']} {f['islev']} {p}",
                        f"# mutasyon {f['islec']}: {f['eski']!r} -> {f['yeni']!r}", f"# kaynak: {f['kaynak_satiri']}",
                        f"# öldüren: {f['olduren']}", f"# sabitler: {[hex(x) for x in sabitler[:24]]}",
                        f"# 64 girdide küçük argüman değerleri (yazmaç, değer): sayı → "
                        f"{sorted(kucuk.items())[:40]}"]
            for t in ("a", "b"):
                bas = nes[t].islev_sinirlari()[ad][1]
                s = Z.calistir(KOK, ["/usr/bin/objdump", "-d", "--no-show-raw-insn", f"--disassemble-symbols={ad}",
                                     str(yollar[t])], hedef, sure_sn=120,
                               cikti_oneki=hedef / f".{a.program}_{f['kimlik']}_{p.lstrip('-')}_{t}")
                satirlar.append(f"## taraf {t} ({'özgün' if t == 'a' else 'mutant'}): {yollar[t]}")
                for sat in Path(s.stdout).read_text(errors="replace").splitlines():
                    m = re.match(r"^\s*([0-9a-f]+):\s+(.*)$", sat)
                    if m:
                        ofs = int(m.group(1), 16) - bas
                        satirlar.append(f"{sayac[t].get(ofs, 0):3d}/64 {ofs:5d}: {m.group(2)}")
            (hedef / f"{a.program}_{f['kimlik']}_{p.lstrip('-')}.txt").write_text("\n".join(satirlar), encoding="utf-8")
            print("yazıldı", f["kimlik"], p, flush=True)


# ------------------------------------------------------------- özet (rapor tabloları)
def ozet(a: argparse.Namespace) -> None:
    """Tanık dosyası + K2 dosyası → sınıf dağılımı (ilk n ve hepsi), maliyet, K2 hükmü, fark_yok listesi."""
    import statistics
    veri = json.loads((OZET / f"{a.program}_tanik_{a.etiket}.json").read_text())
    k2v = json.loads((OZET / f"{a.program}_k2_{a.etiket}_{a.kosu}.json").read_text())
    k2_ad = {k["kimlik"]: k for k in k2v["kayitlar"]}
    sira = {}
    islevler = json.loads((program_koku(a.program) / "islevler.json").read_text())
    uygun = sorted((k for k in islevler if k["sayim"] > 0 and k["simge"] and k["satirlar"]),
                   key=lambda k: (k["dosya"], k["islev"]))
    random.Random(f"{veri['tohum']}:gkz1:{a.program}").shuffle(uygun)
    for i, k in enumerate(uygun):
        sira[(k["dosya"], k["islev"])] = i
    sonuc = {"program": a.program}
    for etiket, sinir in (("ilk", a.ilk), ("hepsi", 10 ** 9)):
        ms = [m for m in veri["mutant"] if sira[(m["dosya"], m["islev"])] < sinir]
        sinif = collections.Counter(m["sinif"] for m in ms)
        test_edilen = sum(sinif.get(s, 0) for s in (OLDU, YASADI, ZAMAN_ASIMI, COKME))
        t = [m["kimlik"] for m in ms if m["sinif"] == OLDU]
        duzey = collections.Counter(k2_ad[x]["mutant_duzeyi"] for x in t if x in k2_ad)
        hukumlu = sum(v for s, v in duzey.items() if s != "hükümsüz")
        fy = duzey.get("fark_yok", 0)
        sonuc[etiket] = {"islev": len(ms), "sinif": dict(sinif), "test_edilen": test_edilen,
                         "oldu_payi": round(sinif.get(OLDU, 0) / test_edilen, 4) if test_edilen else None,
                         "zaman_cokme_payi": round((sinif.get(COKME, 0) + sinif.get(ZAMAN_ASIMI, 0)) / test_edilen, 4)
                         if test_edilen else None,
                         "tanik": len(t), "k2_mutant_duzeyi": dict(duzey),
                         "fark_yok_hukumlu": [fy, hukumlu, round(fy / hukumlu, 4) if hukumlu else None,
                                              ust_sinir_95(fy, hukumlu)],
                         "fark_yok_tum": [fy, len(t), round(fy / len(t), 4) if t else None, ust_sinir_95(fy, len(t))]}
    maliyet = [d["maliyet_sn"] for m in veri["mutant"] for d in m["deneme"] if "maliyet_sn" in d]
    deneme = [len(m["deneme"]) for m in veri["mutant"]]
    sonuc["maliyet_sn"] = {"n": len(maliyet), "ortanca": statistics.median(maliyet) if maliyet else None,
                           "yuzde90": sorted(maliyet)[int(0.9 * (len(maliyet) - 1))] if maliyet else None,
                           "toplam_duvar_sn": veri.get("sure_sn"), "islev_basina_deneme_ort": round(
                               sum(deneme) / len(deneme), 2) if deneme else None}
    hukumsuz_neden = collections.Counter(c["neden"].split(":")[0] if c["neden"].startswith(("yerleştirme",
                                         "küme dışı")) else c["neden"][:60]
                                         for k in k2v["kayitlar"] for c in k["hucre"].values()
                                         if c["hukum"] == "hükümsüz")
    sonuc["hukumsuz_neden_hucre"] = dict(hukumsuz_neden.most_common())
    kanal = collections.Counter(f'{c["hukum"]}:{c.get("kanal")}' for k in k2v["kayitlar"] for c in k["hucre"].values()
                                if c["hukum"].startswith("fark_var"))
    sonuc["kanal_hucre"] = dict(kanal)
    fy_liste = []
    for k in k2v["kayitlar"]:
        if k["mutant_duzeyi"] != "fark_yok":
            continue
        m = next(x for x in veri["mutant"] if x.get("kimlik") == k["kimlik"])
        d = next(x for x in m["deneme"] if x["kimlik"] == k["kimlik"])
        metin = (program_koku(a.program) / "kaynak" / m["dosya"]).read_text(errors="replace").split("\n")
        fy_liste.append({"kimlik": k["kimlik"], "dosya": m["dosya"], "islev": m["islev"], "satir": d["satir"],
                         "islec": d["islec"], "eski": d["eski"], "yeni": d["yeni"],
                         "kaynak_satiri": metin[d["satir"] - 1].strip()[:160],
                         "olduren": {x: v["sonuc"] for x, v in d["test"].items() if v["sonuc"] != "gecti"},
                         "hucre": {p: {"hukum": c["hukum"], "k1": c.get("k1"), "kapsam": c.get("kapsam"),
                                       "inceleme": c.get("inceleme")} for p, c in k["hucre"].items()},
                         "ilk_orneklemde": sira[(m["dosya"], m["islev"])] < a.ilk})
    sonuc["fark_yok"] = fy_liste
    sonuc["k1_gecti"] = k2v["k1_gecti"]
    _kayit(OZET / f"{a.program}_rapor_{a.etiket}.json", sonuc)
    print(json.dumps({k: v for k, v in sonuc.items() if k != "fark_yok"}, ensure_ascii=False, indent=1))
    for f in fy_liste:
        print(json.dumps(f, ensure_ascii=False)[:1500])


# ------------------------------------------------------------- GK-E4a: adım adım rapor (iki program, tek tablo)
def hukumsuz_sinifi(neden: str) -> str:
    """Hükümsüz hücrenin neden sınıfı (döküm için)."""
    for onek, ad in (("kapsam", "kapsam kapısı"), ("tek taraf hükümsüz", "tek taraf hükümsüz (ek girdi)"),
                     ("yerleştirme: işlevden ayrılmış parça", "yerleştirme: ayrılmış parça"),
                     ("yerleştirme", "yerleştirme: diğer"), ("küme dışı komut: SIMD", "küme dışı: SIMD"),
                     ("küme dışı komut", "küme dışı: diğer"), ("bütçe", "bütçe"), ("mutant nesnesi yok", "nesne yok")):
        if neden.startswith(onek):
            return ad
    return neden[:40]


def tanik_ozeti(kayitlar: list[dict]) -> dict:
    """Mutant düzeyi dağılım + yanlış kabul payı (hükümlülerde ve bütün tanıklarda; tek taraflı %95 üst sınır)."""
    sayim = collections.Counter(k["mutant_duzeyi"] for k in kayitlar)
    n = len(kayitlar)
    fy = sum(v for s_, v in sayim.items() if s_.startswith("fark_yok"))
    hukumlu = n - sayim.get("hükümsüz", 0)
    neden = collections.Counter()
    for k in kayitlar:
        if k["mutant_duzeyi"] == "hükümsüz":           # mutantın bütün hücreleri hükümsüz: sınıflar hücre hücre
            neden.update({hukumsuz_sinifi(c["neden"]) for c in k["hucre"].values()})
    return {"tanik": n, "fark_var": sayim.get("fark_var", 0), "arayuz": sayim.get("fark_var_arayuz", 0),
            "fark_yok": fy, "hukumsuz": sayim.get("hükümsüz", 0),
            "yanlis_kabul_hukumlu": [fy, hukumlu, round(fy / hukumlu, 4) if hukumlu else None, ust_sinir_95(fy, hukumlu)],
            "yanlis_kabul_tum": [fy, n, round(fy / n, 4) if n else None, ust_sinir_95(fy, n)],
            "hukumsuz_payi": round(sayim.get("hükümsüz", 0) / n, 4) if n else None,
            "hukumsuz_neden_mutant": dict(neden.most_common())}


def rapor(a: argparse.Namespace) -> None:
    """``<program>_k2_<etiket>_<adım>.json`` dosyalarından: adım × (yalnız zstd, sqlite3, zstd + sqlite3) tablosu,
    kalan ``fark_yok`` tanıkları, süre (hücre başına ortanca ve %95)."""
    sonuc: dict = {"etiket": a.etiket, "adim": {}}
    for adim in a.adim:
        parca = {}
        for prog in ("zstd", "sqlite3"):
            yol = OZET / f"{prog}_k2_{a.etiket}_{adim}.json"
            if yol.exists():
                parca[prog] = json.loads(yol.read_text())
        if not parca:
            continue
        satir = {}
        for ad, progs in (("zstd", ("zstd",)), ("sqlite3", ("sqlite3",)), ("zstd+sqlite3", ("zstd", "sqlite3"))):
            if all(p in parca for p in progs):
                satir[ad] = tanik_ozeti([k for p in progs for k in parca[p]["kayitlar"]])
        sureler = sorted(x for v in parca.values() for x in v.get("hucre_sure_sn", []))
        satir["sure_hucre_sn"] = {"n": len(sureler), "ortanca": sureler[len(sureler) // 2] if sureler else None,
                                  "yuzde95": sureler[int(0.95 * (len(sureler) - 1))] if sureler else None,
                                  "kosu_sn": {p: v["sure_sn"] for p, v in parca.items()},
                                  "yuk": {p: v["yuk"] for p, v in parca.items()}}
        satir["imza"] = {p: v["hukum_imzasi_sha256"][:16] for p, v in parca.items()}
        satir["oykun_sha256"] = sorted({v["oykun_sha256"][:16] for v in parca.values()})
        satir["fark_yok_tanik"] = [
            {"program": p, "kimlik": k["kimlik"], "dosya": k["dosya"], "islev": k["islev"], "islec": k["islec"],
             "hucre": {pr: {"hukum": c["hukum"], "neden": c["neden"][:80], "girdi_sayisi": c.get("girdi_sayisi"),
                            "kapsam": {t: c.get("kapsam", {}).get(t) for t in ("a", "b")},
                            "fark_komutu": c.get("fark_komutu"),
                            "uretec": c.get("kapsam", {}).get("uretec")} for pr, c in k["hucre"].items()}}
            for p, v in parca.items() for k in v["kayitlar"] if k["mutant_duzeyi"].startswith("fark_yok")]
        sonuc["adim"][adim] = satir
        for ad in ("zstd", "sqlite3", "zstd+sqlite3"):
            if ad in satir:
                o = satir[ad]
                print(f"{adim:8s} {ad:13s} tanık {o['tanik']:3d}  fark_var {o['fark_var']:3d}  arayüz {o['arayuz']:3d}  "
                      f"fark_yok {o['fark_yok']:3d}  hükümsüz {o['hukumsuz']:3d}  yanlış kabul hükümlü "
                      f"{o['yanlis_kabul_hukumlu']}  tüm {o['yanlis_kabul_tum']}")
        print(f"{adim:8s} süre {satir['sure_hucre_sn']}  imza {satir['imza']}")
    _kayit(OZET / f"rapor_{a.etiket}.json", sonuc)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    k = alt.add_parser("klon")
    k.add_argument("--program", required=True)
    k.add_argument("--ad", default="")
    k.set_defaults(islem=klon)
    k = alt.add_parser("kur")
    k.set_defaults(islem=kur)
    k = alt.add_parser("yoklama")
    k.add_argument("--sure", type=float, default=900)
    k.add_argument("--bellek", type=int, default=8192)
    k.set_defaults(islem=yoklama)
    k = alt.add_parser("tekrar")
    k.add_argument("--etiket", required=True)
    k.add_argument("--adet", type=int, default=1000)
    k.add_argument("--bellek", type=int, default=8192)
    k.add_argument("--isci", type=int, default=ZEMIN_ES_ZAMANLI, help="eşzamanlı iş (başka iş sürerken toplam ≤ 4)")
    k.set_defaults(islem=tekrar)
    k = alt.add_parser("k2")
    k.add_argument("--etiket", required=True)
    k.add_argument("--kosu", default="k1")
    k.add_argument("--program", default="zstd", choices=PROGRAMLAR)
    k.add_argument("--adim", default="kapi", choices=("once", "yapili", "kiyas", "tuzak", "kapi"),
                   help="üretecin adım adım katkısı: once = GK-E3 motoru … kapi = hepsi (oykun.URETEC_ADIMLARI)")
    k.add_argument("--inceleme", action="store_true", help="fark_yok hücrelerinde değişen komutların yürütülmesi")
    k.set_defaults(islem=k2)
    k = alt.add_parser("rapor")
    k.add_argument("--etiket", required=True)
    k.add_argument("--adim", nargs="+", default=["once", "yapili", "kiyas", "tuzak", "kapi"])
    k.set_defaults(islem=rapor)
    k = alt.add_parser("incele")
    k.add_argument("--program", default="zstd", choices=PROGRAMLAR)
    k.add_argument("--etiket", required=True)
    k.set_defaults(islem=incele)
    k = alt.add_parser("ozet")
    k.add_argument("--program", default="zstd", choices=PROGRAMLAR)
    k.add_argument("--etiket", required=True)
    k.add_argument("--kosu", default="k1")
    k.add_argument("--ilk", type=int, default=160)
    k.set_defaults(islem=ozet)
    k = alt.add_parser("sqlite-kapsam")
    k.add_argument("--bellek", type=int, default=8192)
    k.set_defaults(islem=sqlite_kapsam)
    k = alt.add_parser("sqlite-tanik")
    k.add_argument("--etiket", required=True)
    k.add_argument("--tohum", type=int, default=GKZ1_TOHUM)
    k.add_argument("--bas", type=int, default=0)
    k.add_argument("--adet", type=int, default=10)
    k.add_argument("--bellek", type=int, default=8192)
    k.add_argument("--disla", action="append", default=[], help="bu tanık dosyalarındaki işlevler sıradan çıkar")
    k.set_defaults(islem=sqlite_tanik)
    k = alt.add_parser("sqlite-yoklama")
    k.add_argument("--sure", type=float, default=600)
    k.add_argument("--bellek", type=int, default=8192)
    k.set_defaults(islem=sqlite_yoklama)
    k = alt.add_parser("kapsam")
    k.add_argument("--sure", type=float, default=900)
    k.add_argument("--bellek", type=int, default=8192)
    k.set_defaults(islem=kapsam)
    k = alt.add_parser("tanik")
    k.add_argument("--etiket", required=True)
    k.add_argument("--tohum", type=int, default=GKZ1_TOHUM)
    k.add_argument("--bas", type=int, default=0)
    k.add_argument("--adet", type=int, default=10)
    k.add_argument("--bellek", type=int, default=8192)
    k.add_argument("--disla", action="append", default=[], help="bu tanık dosyalarındaki işlevler sıradan çıkar")
    k.set_defaults(islem=tanik)
    a = ap.parse_args()
    a.islem(a)


if __name__ == "__main__":
    main()
