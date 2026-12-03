"""GK-Z2 — K2'nin bağımsız zemininde üçüncü program: redis 8.0.2'nin süreç içi birim testleri (yoklama).

A-49'un altı koşulu (A-50 (2) ile redis'e genişletildi; YALNIZ süreç içi birim testleri):
  (1) yalnız kaynağından bu makinede derlediğimiz redis 8.0.2 (``REDIS_KAYNAK``); çalışan tek ikili
      kendi derlediğimiz ``redis-server`` (ve mutantları), yalnız ``redis-server test <ad>`` biçiminde,
      ad ``REDIS_BIRIM_TESTLERI`` listesinden; sunucu açan Tcl bütünleşik testleri koşulmaz, sayılır;
  (2)(6) süreç başlatan TEK yol ``zemin_korumali.calistir`` (derleyici, ``make``, ``cp -c``, llvm araçları,
      birim testler hep korumalı kabukta: ağ kapalı, yazma yalnız koşu kökünde, kota); bu modül
      ``subprocess`` içe aktarmaz (durağan test ``tests/test_gk_z2_redis.py``);
  (3) yalnız ölçüm: ürün yolunda hiçbir şey çalıştırılmaz, ``karadul/`` altına yazılmaz;
  (4) ağ / kök / kurulum isteyen test koşulmaz, sayılır;
  (5) paket kurulmaz, ağa çıkılmaz; bağımlılıklar ağaçla gelen ``deps/``'tan.

Ortak düzenek ``zemin_olc`` (GK-Z1 / GK-E4a): sınıflama, tohumlu sıra, aday sırası, sıkı tanık tanımı, kota,
ara ürün silme. K2 hükmü ``zemin_olc.py k2 --program redis`` ile (Ghidra kuyruğundan) verilir: bu betik tanık
dosyasını (``ozet/redis_tanik_<etiket>.json``) ve nesneleri (``redis/nesne/{O1,O2}/<dosya>.o``,
``redis/mut/<kimlik>/{O1,O2}.o``) o alt komutun beklediği yere yazar.

Alt komutlar (worktree kökünden ``python scripts/arge/gerikurma/zemin_redis.py <komut>``):
  klon      kaynak ağacını koşu köküne APFS klonuyla alır (``cp -c -R``, korumalı kabukta)
  kur       ``make redis-server`` (REDIS_TEST, -O2 profili, ``V=1``); derleme ve bağlama komutları
            ``redis/bag.json``'a; K2'nin özgün nesneleri (-O2 = make'in nesnesi, -O1 aynı komutla)
  yoklama   15 birim testi iki kez (süre, sonuç, belirlenimcilik, dosya / süreç davranışı)
  denetim   kabuğun denetim kipinde (ret = SIGKILL) olumlu denetimler + 15 birim testi (ağa çıkan test 0)
  kapsam    kapsam derlemesi + test başına llvm-profdata / llvm-cov: işlev evreni ve test başına kapsam
  tanik     tohumlu işlev örneklemi, işlev başına tek mutasyon (``mutasyon_c``), kapsayan testler, sınıflama
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import queue
import re
import shlex
import shutil
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import zemin_korumali as Z  # noqa: E402
import zemin_olc as ZO  # noqa: E402  (GK-Z1 / GK-E4a'nın düzeneği; değiştirilmeden kullanılır)
from karadul.reconstruction.gerikurma.karsilastir_komut import TANIMSIZ_DAVRANIS_BAYRAKLARI  # noqa: E402

GKZ2_KOKU = ZO.OLCUM_KOKU / "GKZ2"
REDIS_SURUMU = "x_redis/redis-8.0.2"
REDIS_KAYNAK = ZO.KAYNAK_KOKU / REDIS_SURUMU
# A-50 (2): yalnız süreç içi birim testleri (server.c ``redisTests[]``; kaynaktaki adlar: "sha1" değil "sha1test")
REDIS_BIRIM_TESTLERI = ("ziplist", "quicklist", "intset", "zipmap", "sha1test", "util", "endianconv", "crc64",
                        "zmalloc", "sds", "mstr", "dict", "listpack", "kvstore", "ebuckets")
MAKE = "/usr/bin/make"
CLANGXX = "/usr/bin/clang++"
ES_ZAMANLI = 4                       # eşzamanlı derleme / test işi (gönderim: en çok 4)
REDIS_TOHUM = 20261203               # GK-Z2 ön kaydında
# derleme profili (GK-Z1 / GK-E4a ilkesi): -O2 + tanımsız davranış bayrakları + hedef üçlüsü; -g yok (zstd gibi)
REDIS_OPTIMIZATION = " ".join([ZO.TEST_PROFILI, *TANIMSIZ_DAVRANIS_BAYRAKLARI, f"--target={ZO.UCLU}"])
# redis 8.0.2'nin rdb.c'si (yalnız RDB dosyası açılamayınca günlük yazan hata yolu) GNU'ya özgü
# ``get_current_dir_name()``'i bildirimsiz çağırıyor; macOS'ta yok ve clang bildirimsiz çağrıyı hata sayıyor
# (08:14 ilk derleme). Kaynağa yazmadan, derleme bayrağıyla POSIX eşdeğeri (macOS getcwd(NULL, 0) belleği
# kendisi ayırır, aynı sözleşme). Birim testlerin hiçbiri bu yola girmez (rdbSave başarısızlığı).
UYUMLULUK_TANIMI = "-Dget_current_dir_name()=getcwd(NULL,0)"
MAKE_DEGISKENLERI = (f"CC={ZO.CLANG}", f"CXX={CLANGXX}", "MALLOC=libc", f"OPTIMIZATION={REDIS_OPTIMIZATION}",
                     "DEBUG=", f"REDIS_CFLAGS=-DREDIS_TEST '{UYUMLULUK_TANIMI}'", "BUILD_TLS=no", "V=1")
TEST_BELLEK_MB = 4096
# tanık üretimi bu kök boyunda yeni işleve başlamaz (gönderim: 5 GB'a yaklaşınca DUR; kabuğun kök kotası 4 096 MB)
KOK_DURMA_MB = 3584
SONUC_SATIRI = re.compile(r"(\d+) tests, (\d+) passed, (\d+) failed")
ASSERT_IZI = "ASSERTION FAILED"      # redis'in kendi assert'i (redisassert.h → _serverAssert)


def kok_ayarla(kok: Path) -> None:
    """``zemin_olc``'un kökünü bu paketin köküne çevirir (içe aktarmada değil, komut başında)."""
    ZO.KOK = kok
    ZO.OZET = kok / "ozet"


def pk() -> Path:
    return ZO.KOK / "redis"


def yuk() -> str:
    return ZO.yuk()


# ------------------------------------------------------------- klon
def klon(a: argparse.Namespace) -> None:
    hedef = pk() / (a.ad or "kaynak")
    if hedef.exists():
        print("var:", hedef)
        return
    hedef.parent.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(ZO.KOK, [ZO.CP, "-c", "-R", str(REDIS_KAYNAK), str(hedef)], ZO.KOK, sure_sn=300)
    if s.kod != 0:
        raise SystemExit(f"klon olmadı: {s}")
    print("klon:", hedef, s.sure_sn, "sn")


# ------------------------------------------------------------- derleme komutları (make V=1 çıktısından)
def derleme_satirlari(metin: str) -> tuple[dict[str, list[str]], list[str] | None]:
    """``make V=1`` çıktısı → (kaynak dosya → derleme argv'si, redis-server bağlama argv'si).

    Yalnız redis'in kendi dosyaları (``-MMD`` ve ``-DREDIS_TEST`` taşıyan satırlar; deps/ ayrı)."""
    derleme: dict[str, list[str]] = {}
    baglama = None
    for satir in metin.splitlines():
        s = satir.strip()
        if not s.startswith(ZO.CLANG):
            continue
        argv = shlex.split(s)
        if "-MMD" in argv and "-DREDIS_TEST" in argv and "-c" in argv:
            derleme[argv[argv.index("-c") + 1]] = argv
        elif "-o" in argv and argv[argv.index("-o") + 1] == "redis-server":
            baglama = argv
    return derleme, baglama


def nesne_argv(argv: list[str], cikti: Path, profil: str | None = None, ek: tuple[str, ...] = ()) -> list[str]:
    """Derleme argv'sinden: ``-MMD`` düşer, ``-o`` hedefi değişir, istenirse düzey (-O2 → profil), ek bayrak."""
    yeni = []
    atla = False
    for i, x in enumerate(argv):
        if atla:
            atla = False
            continue
        if x == "-MMD":
            continue
        if x == "-o":
            yeni += ["-o", str(cikti)]
            atla = True
            continue
        if profil is not None and x == ZO.TEST_PROFILI:
            x = profil
        yeni.append(x)
    i = yeni.index("-c")
    return yeni[:i] + list(ek) + yeni[i:]


def baglama_argv(argv: list[str], cikti: Path, degisen: dict[str, str] | None = None, ek: tuple[str, ...] = ()
                 ) -> list[str]:
    o = argv.index("-o")
    yeni = [argv[0], *ek, *argv[1:o], "-o", str(cikti)]
    for x in argv[o + 2:]:
        yeni.append((degisen or {}).get(x, x))
    return yeni


def nesne_adi(dosya: str) -> str:
    """K2'nin özgün nesne adı (``zemin_olc.k2``'nin redis / sqlite3 kuralı: dosya adı + .o)."""
    return Path(dosya).name + ".o"


def kur(a: argparse.Namespace) -> None:
    kaynak = pk() / "kaynak"
    insa = pk() / "insa"
    insa.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    s = Z.calistir(ZO.KOK, [MAKE, f"-j{ES_ZAMANLI}", *MAKE_DEGISKENLERI, "redis-server"], kaynak / "src",
                   sure_sn=2400, bellek_mb=8192, cikti_oneki=insa / "make")
    ozet: dict = {"make": {"kod": s.kod, "sure_sn": s.sure_sn, "yuk": yuk(),
                           "son": Path(s.stderr).read_text(errors="replace").strip().splitlines()[-5:]},
                  "make_degiskenleri": list(MAKE_DEGISKENLERI)}
    if s.kod != 0:
        ZO._kayit(ZO.OZET / "redis_kur.json", ozet)
        raise SystemExit("make olmadı: " + "\n".join(ozet["make"]["son"]))
    derleme, baglama = derleme_satirlari(Path(s.stdout).read_text(errors="replace"))
    if baglama is None or not derleme:
        raise SystemExit("make çıktısında derleme / bağlama satırı yok")
    ZO._kayit(pk() / "bag.json", {"derleme": derleme, "baglama": baglama})
    # K2'nin özgün nesneleri: -O2 = make'in nesnesi (kopya), -O1 = aynı komut, yalnız düzey farklı
    isler = []
    for dosya, argv in derleme.items():
        o2 = kaynak / "src" / argv[argv.index("-o") + 1]
        (pk() / "nesne" / "O2").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(o2, pk() / "nesne" / "O2" / nesne_adi(dosya))
        isler.append((dosya, nesne_argv(argv, pk() / "nesne" / "O1" / nesne_adi(dosya), "-O1")))
    (pk() / "nesne" / "O1").mkdir(parents=True, exist_ok=True)

    def is_(x):
        dosya, argv = x
        r = Z.calistir(ZO.KOK, argv, kaynak / "src", sure_sn=600,
                       cikti_oneki=pk() / "nesne" / "O1" / (nesne_adi(dosya) + ".derle"))
        return dosya, r.kod == 0

    hata = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for dosya, ok in havuz.map(is_, isler):
            if not ok:
                hata.append(dosya)
    # sağlama: değişmemiş bir dosyanın işçi kopyasında yeniden derlenmesi make'in nesnesiyle bayt bayt aynı mı
    ornek = "ziplist.c"
    w = pk() / "saglama"
    if not w.exists():
        Z.calistir(ZO.KOK, [ZO.CP, "-c", "-R", str(REDIS_KAYNAK), str(w)], ZO.KOK, sure_sn=300)
    Z.calistir(ZO.KOK, nesne_argv(derleme[ornek], w / "saglama.o"), w / "src", sure_sn=600,
               cikti_oneki=w / "saglama")
    ayni = (w / "saglama.o").is_file() and ZO.sha256_dosya(w / "saglama.o") == ZO.sha256_dosya(
        pk() / "nesne" / "O2" / nesne_adi(ornek))
    ZO.agaci_sil(w)
    ozet.update({"dosya": len(derleme), "o1_hata": hata, "sure_sn": round(time.time() - t0, 1),
                 "saglama_isci_kopyasi_bayt_es": ayni, "baglama_argv_uzunlugu": len(baglama),
                 "redis_server_sha256": ZO.sha256_dosya(kaynak / "src" / "redis-server"),
                 "zaman": time.strftime("%Y-%m-%dT%H:%M:%S")})
    ZO._kayit(ZO.OZET / "redis_kur.json", ozet)
    print(json.dumps({k: v for k, v in ozet.items() if k != "make_degiskenleri"}, ensure_ascii=False, indent=1))


# ------------------------------------------------------------- birim test koşusu
def birim_test(bin_yolu: Path, calisma: Path, ad: str, sure_sn: float, bellek_mb: int = TEST_BELLEK_MB,
               ortam: dict | None = None, denetim: bool = False) -> dict:
    """``redis-server test <ad>`` korumalı kabukta; sonuç ``zemin_olc.komut_sonucu`` sınıflarıyla.

    Dosya davranışı: test bitince çalışma dizininde kalan (çıktı dosyaları dışındaki) girdiler sayılır."""
    if ad not in REDIS_BIRIM_TESTLERI:
        raise ValueError(f"A-50 (2): yalnız süreç içi birim testleri: {ad}")
    calisma.mkdir(parents=True, exist_ok=True)
    s = Z.calistir(ZO.KOK, [str(bin_yolu), "test", ad], calisma, sure_sn=sure_sn, bellek_mb=bellek_mb,
                   ortam=ortam, cikti_oneki=calisma / f"_{ad}", denetim=denetim)
    cikti = Path(s.stdout).read_text(errors="replace") + Path(s.stderr).read_text(errors="replace")
    m = SONUC_SATIRI.findall(cikti)
    yeni_dosya = sorted(p.name for p in calisma.iterdir() if not p.name.startswith(f"_{ad}."))
    return {"sonuc": ZO.komut_sonucu(s.kod, s.zaman_asimi, s.bellek_asimi, s.kota_asimi), "kod": s.kod,
            "sure_sn": s.sure_sn, "tepe_bellek_mb": s.tepe_bellek_mb, "yazilan_mb": s.yazilan_mb,
            "kalan_surec": len(s.kalan_surec), "oldurulen": len(s.oldurulen),
            "test_cond": [list(map(int, x)) for x in m], "assert": ASSERT_IZI in cikti,
            "yeni_dosya": yeni_dosya,
            "cikti_sha": hashlib.sha256(cikti.encode()).hexdigest()[:16],
            "cikti_sha_rakamsiz": hashlib.sha256(re.sub(r"\d+", "#", cikti).encode()).hexdigest()[:16],
            "cikti_satir": len(cikti.splitlines()),
            "son_satir": cikti.strip().splitlines()[-1][:200] if cikti.strip() else ""}


def kabuk_izleri() -> dict:
    """Kabuğun ev / geçici dizinine yazılan dosyalar (kök dışı yazma girişimi ret kaydı değil; ayrıca sayılır)."""
    ev, gecici = ZO.KOK / ".kabuk" / "ev", ZO.KOK / ".kabuk" / "tmp"
    return {"ev": sorted(str(p.relative_to(ev)) for p in ev.rglob("*")) if ev.exists() else [],
            "tmp": sorted(str(p.relative_to(gecici)) for p in gecici.rglob("*")) if gecici.exists() else []}


def yoklama(a: argparse.Namespace) -> None:
    bin_yolu = pk() / "kaynak" / "src" / "redis-server"
    sonuc: dict = {"program": "redis", "yuk_bas": yuk(), "zaman": time.strftime("%Y-%m-%dT%H:%M:%S"), "kosu": {},
                   "redis_server_sha256": ZO.sha256_dosya(bin_yolu)}
    t0 = time.time()

    def is_(x):
        tekrar, ad = x
        return tekrar, ad, birim_test(bin_yolu, pk() / "yoklama" / f"k{tekrar}" / ad, ad, a.sure)

    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for tekrar, ad, r in havuz.map(is_, [(t, ad) for t in (1, 2) for ad in REDIS_BIRIM_TESTLERI]):
            sonuc["kosu"].setdefault(ad, {})[f"k{tekrar}"] = r
            print(tekrar, ad, r["sonuc"], r["kod"], r["sure_sn"], "sn", r["test_cond"], r["son_satir"][:70],
                  flush=True)
    k = sonuc["kosu"]
    sonuc["kararli"] = sorted(ad for ad in k if k[ad]["k1"]["sonuc"] == k[ad]["k2"]["sonuc"])
    sonuc["cikti_ayni"] = sorted(ad for ad in k if k[ad]["k1"]["cikti_sha"] == k[ad]["k2"]["cikti_sha"])
    sonuc["cikti_ayni_rakamsiz"] = sorted(ad for ad in k if k[ad]["k1"]["cikti_sha_rakamsiz"]
                                          == k[ad]["k2"]["cikti_sha_rakamsiz"])
    sonuc["kabuk_izleri"] = kabuk_izleri()
    sonuc["sure_sn"] = round(time.time() - t0, 1)
    sonuc["yuk_son"] = yuk()
    ZO._kayit(ZO.OZET / "redis_yoklama.json", sonuc)
    print("kararlı", len(sonuc["kararli"]), "/", len(k), "; çıktı birebir", len(sonuc["cikti_ayni"]),
          "; rakamsız", len(sonuc["cikti_ayni_rakamsiz"]))


# ------------------------------------------------------------- denetim kipi: ağa / kök dışına uzanan test var mı
NC = "/usr/bin/nc"


def denetim(a: argparse.Namespace) -> None:
    """Hüküm 1'in doğrulaması: kabuğun denetim kipinde (her ret süreci SIGKILL ile öldürür) önce olumlu
    denetimler (kök dışına yazma, geri döngüye bağlanma: ikisi de ölmeli; kök içine yazma: ölmemeli), sonra
    15 birim testi. Ret kaydı sistem günlüğüne düşmüyor (08:16 sınaması); ret = ölüm bunun yerine geçer."""
    bin_yolu = pk() / "kaynak" / "src" / "redis-server"
    d = ZO.KOK / "denetim"
    d.mkdir(parents=True, exist_ok=True)
    # iki kök dışı yer: /private/tmp (sistem geçici dizini) ve kökün kardeşi (/Users altında). 08:2x sınaması:
    # /private/tmp'de ret süreci öldürüyor; /Users altında ret yalnız EPERM (işaret iletilmiyor; profilin
    # cift_kumesi'nden gelen süzgeçli kuralı öne geçiyor olabilir; neden ölçülmedi). İkisi de kayda geçer.
    disari = {"kok_disina_yazma_tmp": Path("/private/tmp") / f"gkz2_denetim_{os.getpid()}",
              "kok_disina_yazma_kardes": ZO.KOK.parent / f"GKZ2_DENETIM_DISARI_{os.getpid()}"}
    olumlu = {}
    for ad, komut in (("kok_disina_yazma_tmp", ["/bin/sh", "-c", f'echo x > "{disari["kok_disina_yazma_tmp"]}"']),
                      ("kok_disina_yazma_kardes",
                       ["/bin/sh", "-c", f'echo x > "{disari["kok_disina_yazma_kardes"]}"']),
                      ("geri_donguye_baglanma", [NC, "-z", "-w", "1", "127.0.0.1", "9"]),
                      ("kok_ici_yazma", ["/bin/sh", "-c", f'echo x > "{d / "ic.txt"}"'])):
        s = Z.calistir(ZO.KOK, komut, d, sure_sn=30, cikti_oneki=d / ad, denetim=True)
        olumlu[ad] = {"kod": s.kod, "stderr": Path(s.stderr).read_text(errors="replace")[:200]}
    for ad, y in disari.items():
        olumlu[ad]["dosya_olustu"] = y.exists()
    olumlu["kok_ici_yazma"]["dosya_olustu"] = (d / "ic.txt").exists()
    tuttu = (olumlu["kok_disina_yazma_tmp"]["kod"] == -9 and not olumlu["kok_disina_yazma_tmp"]["dosya_olustu"]
             and not olumlu["kok_disina_yazma_kardes"]["dosya_olustu"]
             and olumlu["geri_donguye_baglanma"]["kod"] == -9 and olumlu["kok_ici_yazma"]["kod"] == 0
             and olumlu["kok_ici_yazma"]["dosya_olustu"])
    testler = {}
    for ad in REDIS_BIRIM_TESTLERI:
        r = birim_test(bin_yolu, d / "test" / ad, ad, 120, denetim=True)
        testler[ad] = {x: r[x] for x in ("sonuc", "kod", "sure_sn", "yeni_dosya", "kalan_surec", "yazilan_mb")}
        print(ad, r["sonuc"], r["kod"], flush=True)
    ozet = {"olumlu_denetim": olumlu, "kabuk_denetimi_tuttu": tuttu, "test": testler,
            "ret_ile_olen_test": sorted(ad for ad, r in testler.items() if r["kod"] == -9),
            "gecen_test": sorted(ad for ad, r in testler.items() if r["sonuc"] == "gecti"),
            "kabuk_izleri": kabuk_izleri(), "zaman": time.strftime("%Y-%m-%dT%H:%M:%S"), "yuk": yuk(),
            "profil_ek": f"(with send-signal {Z.RET_ISARETI})"}
    ZO._kayit(ZO.OZET / "redis_denetim.json", ozet)
    print(json.dumps({k: v for k, v in ozet.items() if k != "test"}, ensure_ascii=False, indent=1))


# ------------------------------------------------------------- REDIS_TEST bloklarındaki işlevler (evren dışı)
def test_bloklari(metin: list[str]) -> list[tuple[int, int]]:
    """``#ifdef REDIS_TEST`` … eşleşen ``#endif`` satır aralıkları (1 tabanlı, kapalı); iç içe ``#if`` sayılır."""
    bloklar = []
    i = 0
    while i < len(metin):
        if re.match(r"\s*#\s*if(def)?\s+\(?\s*(defined\s*\(\s*)?REDIS_TEST\b", metin[i]):
            d, j = 1, i + 1
            while j < len(metin) and d > 0:
                if re.match(r"\s*#\s*if", metin[j]):
                    d += 1
                elif re.match(r"\s*#\s*endif", metin[j]):
                    d -= 1
                j += 1
            bloklar.append((i + 1, j))
            i = j
        else:
            i += 1
    return bloklar


HARNESS_ISLEVLERI = frozenset({"main", "getTestProcByName"})   # test dağıtıcısı (server.c): evren dışı


# ------------------------------------------------------------- kapsam
def kapsam(a: argparse.Namespace) -> None:
    from karadul.reconstruction.gerikurma import karsilastir_komut as kk
    kaynak = pk() / "kaynak"
    bag = json.loads((pk() / "bag.json").read_text())
    prof = pk() / "kapsam"
    (prof / "nesne").mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    ek = ("-fprofile-instr-generate", "-fcoverage-mapping")

    def derle_is(x):
        dosya, argv = x
        c = prof / "nesne" / nesne_adi(dosya)
        r = Z.calistir(ZO.KOK, nesne_argv(argv, c, ek=ek), kaynak / "src", sure_sn=900,
                       cikti_oneki=prof / "nesne" / (nesne_adi(dosya) + ".derle"))
        return argv[argv.index("-o") + 1], str(c), r.kod == 0

    degisen = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for asil, yeni, ok in havuz.map(derle_is, list(bag["derleme"].items())):
            if not ok:
                raise SystemExit(f"kapsam derlemesi olmadı: {asil}")
            degisen[asil] = yeni
    r = Z.calistir(ZO.KOK, baglama_argv(bag["baglama"], prof / "redis-server", degisen, ("-fprofile-instr-generate",)),
                   kaynak / "src", sure_sn=600, cikti_oneki=prof / "bagla")
    if r.kod != 0:
        raise SystemExit("kapsam bağlaması: " + Path(r.stderr).read_text(errors="replace")[-500:])
    yok = json.loads((ZO.OZET / "redis_yoklama.json").read_text())
    kaynaklar = sorted(str(kaynak / "src" / d) for d in bag["derleme"] if "/" not in d)
    test_kapsami: dict[str, list[str]] = {}
    islevler: dict[str, dict] = {}
    kosu = {}
    for ad in REDIS_BIRIM_TESTLERI:
        if ad not in yok["kararli"] or yok["kosu"][ad]["k1"]["sonuc"] != "gecti":
            continue
        d = prof / "test" / ad
        sure = max(5 * max(yok["kosu"][ad]["k1"]["sure_sn"], yok["kosu"][ad]["k2"]["sure_sn"]) + 20, 60)
        kosu[ad] = birim_test(prof / "redis-server", d, ad, sure,
                              ortam={"LLVM_PROFILE_FILE": str(d / "ham" / "%p.profraw")})
        ham = sorted(str(p) for p in (d / "ham").glob("*.profraw"))
        s = Z.calistir(ZO.KOK, [ZO.LLVM_PROFDATA, "merge", "-sparse", "-o", str(d / "t.profdata"), *ham], d,
                       sure_sn=600, cikti_oneki=d / "profdata")
        if s.kod != 0:
            raise SystemExit("profdata " + ad)
        disari = d / "kapsam.json"
        komut = (f'"{ZO.LLVM_COV}" export -format=text -skip-expansions -instr-profile="{d / "t.profdata"}" '
                 f'"{prof / "redis-server"}" ' + " ".join(f'"{k}"' for k in kaynaklar) + f' > "{disari}"')
        s = Z.calistir(ZO.KOK, ["/bin/sh", "-c", komut], kaynak / "src", sure_sn=900, cikti_oneki=d / "cov")
        if s.kod != 0:
            raise SystemExit("llvm-cov " + ad + Path(s.stderr).read_text(errors="replace")[:300])
        veri = json.loads(disari.read_text())
        disari.unlink()
        kapsanan_bu = []
        for f in veri["data"][0]["functions"]:
            dosya = os.path.relpath(f["filenames"][0], kaynak)
            isim = f["name"].rsplit(":", 1)[-1]
            anahtar = f"{dosya}:{isim}"
            k = islevler.setdefault(anahtar, {"dosya": dosya, "islev": isim, "sayim": 0, "satirlar": set(),
                                              "testler": set(), "ilk_satir": 10 ** 9})
            for reg in f["regions"]:
                if reg[5] == 0 and reg[7] == 0:
                    k["satirlar"].update(range(reg[0], reg[2] + 1))
                    k["ilk_satir"] = min(k["ilk_satir"], reg[0])
            if f["count"] > 0:
                k["sayim"] += f["count"]
                k["testler"].add(ad)
                kapsanan_bu.append(anahtar)
        test_kapsami[ad] = kapsanan_bu
        ZO.agaci_sil(d / "ham")
        print(ad, kosu[ad]["sonuc"], len(kapsanan_bu), "işlev", flush=True)
    sayac = collections.Counter((k["dosya"], s) for k in islevler.values() for s in k["satirlar"])
    bloklar = {}
    for k in islevler.values():
        k["satirlar"] = sorted(s for s in k["satirlar"] if sayac[(k["dosya"], s)] == 1)
        if k["dosya"] not in bloklar:
            bloklar[k["dosya"]] = test_bloklari((kaynak / k["dosya"]).read_text(errors="replace").split("\n"))
        k["test_kodu"] = k["islev"] in HARNESS_ISLEVLERI or any(
            b0 <= k["ilk_satir"] <= b1 for b0, b1 in bloklar[k["dosya"]])
        k["testler"] = sorted(k["testler"])
    # K2'nin görebildiği işlev: -O1 ve -O2 nesnesinde simgesi olan
    simge: dict[tuple[str, str], set[str]] = {}
    for p in ("O1", "O2"):
        for dosya in {k["dosya"] for k in islevler.values()}:
            y = pk() / "nesne" / p / nesne_adi(dosya)
            simge[(p, dosya)] = set(kk.Nesne.oku(y).islev_sinirlari()) if y.is_file() else set()
    for k in islevler.values():
        k["simge"] = all("_" + k["islev"] in simge[(p, k["dosya"])] for p in ("O1", "O2"))
    kapsanan = [k for k in islevler.values() if k["sayim"] > 0]
    kutuphane = [k for k in kapsanan if not k["test_kodu"]]
    evren = [k for k in kutuphane if k["simge"] and k["satirlar"]]
    dosya_basina = collections.Counter(k["dosya"] for k in evren)
    ozet = {"islev_toplam_src": len(islevler), "kapsanan": len(kapsanan),
            "kapsanan_test_kodu": len(kapsanan) - len(kutuphane), "kapsanan_kutuphane": len(kutuphane),
            "kapsanan_kutuphane_simgeli": sum(1 for k in kutuphane if k["simge"]),
            "evren_olcute_uyan": len(evren), "evren_dosya_basina": dict(dosya_basina.most_common()),
            "test_basina_kapsanan": {ad: len(v) for ad, v in test_kapsami.items()},
            "test_basina_evren": {ad: sum(1 for k in evren if ad in k["testler"]) for ad in test_kapsami},
            "kosu": kosu, "sure_sn": round(time.time() - t0, 1), "yuk": yuk(),
            "not": "redis: src/*.c (deps/ ve modules/ hariç) işlevleri; kararlı ve geçen birim testlerin kapsam "
                   "derlemesiyle (-fprofile-instr-generate -fcoverage-mapping) en az bir kez çalışan; test kodu = "
                   "#ifdef REDIS_TEST blokları + main / getTestProcByName; evren = kapsanan, test kodu değil, "
                   "-O1 ve -O2'de simgeli, en az bir belirsiz olmayan satırı olan (GK-Z1 / GK-E4a ölçütü)"}
    ZO._kayit(ZO.OZET / "redis_kapsam_ozet.json", ozet)
    # seçim girdisi: test kodu dışındaki kapsanan işlevler (``zemin_olc.secim_sirasi`` / ``ozet``'in süzgeci
    # (kapsanan + simgeli + satırlı) bunun üstünde ``evren`` ile aynı kümeyi verir)
    ZO._kayit(pk() / "islevler.json", sorted(({**k, "satirlar": k["satirlar"]} for k in kutuphane),
                                             key=lambda k: (k["dosya"], k["islev"])))
    ZO._kayit(ZO.OZET / "redis_islevler.json",
              sorted(({x: k[x] for x in ("dosya", "islev", "sayim", "simge", "test_kodu", "testler")}
                      | {"satir_sayisi": len(k["satirlar"])} for k in kapsanan), key=lambda k: (k["dosya"], k["islev"])))
    print(json.dumps({k: v for k, v in ozet.items() if k != "kosu"}, ensure_ascii=False, indent=1))


# ------------------------------------------------------------- tanık üretimi
def evren(islevler: list[dict]) -> list[dict]:
    """Seçim evreni: kapsanan, test kodu değil (``test_kodu``), simgeli, belirsiz olmayan satırı olan."""
    return [k for k in islevler if k["sayim"] > 0 and not k["test_kodu"] and k["simge"] and k["satirlar"]]


def cokme_testleri(sonuclar: dict[str, str], taban: dict[str, str], kararli: set[str]) -> list[str]:
    """Kararlı, tabanda geçen ve mutantta işaretle sonlanan testler (ek küme: çökme tanığı adayı)."""
    return sorted(t for t, s in sonuclar.items() if t in kararli and s != taban.get(t) and s == "sinyal")


def cokme_kumesi(a: argparse.Namespace) -> None:
    """Ek küme: iki koşuda aynı testte işaretle sonlanan mutantlar, ``zemin_olc.py k2``'nin okuyacağı biçimde
    (``redis_tanik_<etiket>_cokme.json``; sınıf ``öldü`` olarak yeniden etiketli, özgün sınıf ``asil_sinif``)."""
    veri = json.loads((ZO.OZET / f"redis_tanik_{a.etiket}.json").read_text())
    ek = []
    for m in veri["mutant"]:
        if m.get("iki_kosu_cokme"):
            ek.append({**m, "asil_sinif": m["sinif"], "sinif": ZO.OLDU, "iki_kosu": True})
    ZO._kayit(ZO.OZET / f"redis_tanik_{a.etiket}_cokme.json",
              {**{k: v for k, v in veri.items() if k != "mutant"}, "etiket": f"{a.etiket}_cokme",
               "not": "ek küme (ön kayıt): çökme tanıkları; ana sayıya girmez", "mutant": ek})
    print("çökme tanığı:", len(ek))


def tanik(a: argparse.Namespace) -> None:
    kaynak = pk() / "kaynak"
    bag = json.loads((pk() / "bag.json").read_text())
    yok = json.loads((ZO.OZET / "redis_yoklama.json").read_text())
    kararli = set(yok["kararli"])
    taban = {ad: yok["kosu"][ad]["k1"]["sonuc"] for ad in REDIS_BIRIM_TESTLERI}
    sure_siniri = {ad: round(max(5 * max(k["k1"]["sure_sn"], k["k2"]["sure_sn"]) + 20, 60), 1)
                   for ad, k in yok["kosu"].items()}
    disla = set(a.disla_test or ())
    islevler = json.loads((pk() / "islevler.json").read_text())
    assert not any(k["test_kodu"] for k in islevler)            # kapsam test kodunu seçim girdisine yazmaz
    sira = ZO.secim_sirasi(islevler, a.tohum, "redis", ZO.dislanacaklar(a.disla))[a.bas:a.bas + a.adet]
    assert all(k in evren(islevler) for k in sira)
    cikti_yolu = ZO.OZET / f"redis_tanik_{a.etiket}.json"
    onceki = json.loads(cikti_yolu.read_text()) if cikti_yolu.exists() else {"mutant": []}
    bitmis = {(m["dosya"], m["islev"]) for m in onceki["mutant"]}
    isciler: queue.Queue = queue.Queue()
    for i in range(a.isci):
        w = pk() / f"w{i}"
        if not w.exists():
            s = Z.calistir(ZO.KOK, [ZO.CP, "-c", "-R", str(REDIS_KAYNAK), str(w)], ZO.KOK, sure_sn=300)
            if s.kod != 0:
                raise SystemExit("işçi klonu olmadı")
        isciler.put(w)
    kilit = threading.Lock()
    kayitlar = list(onceki["mutant"])
    t_bas = time.time()
    tepe = {"kok_mb": 0.0}

    bitis = None
    if a.bitis:
        sa, dk = (int(x) for x in a.bitis.split(":"))
        bitis = datetime.datetime.now().replace(hour=sa, minute=dk, second=0, microsecond=0).timestamp()

    def bir_islev(k: dict) -> dict | None:
        # bütçe ve disk: başlamamış işlev atlanır (kayda girmez; tamamlanan küme tohumlu sıranın bir öneki kalır)
        if bitis is not None and time.time() >= bitis:
            return None
        if Z.kok_boyu(ZO.KOK) / 2 ** 20 >= KOK_DURMA_MB:
            print("DUR: koşu kökü", KOK_DURMA_MB, "MB sınırında", flush=True)
            return None
        dosya, islev = k["dosya"], k["islev"]
        kisa = os.path.relpath(dosya, "src")
        argv = bag["derleme"][kisa]
        metin = (kaynak / dosya).read_text(errors="surrogateescape").split("\n")
        adaylar = ZO.aday_sirasi(metin, dosya, islev, k["satirlar"], a.tohum)
        testler = [t for t in k["testler"] if t in kararli and taban[t] == "gecti" and t not in disla]
        kayit = {"dosya": dosya, "islev": islev, "aday_sayisi": len(adaylar), "testler": testler, "deneme": []}
        if not adaylar:
            kayit["sinif"] = "aday_yok"
            return kayit
        if not testler:
            kayit["sinif"] = "test_yok"
            return kayit
        ozgun_o2 = pk() / "nesne" / "O2" / nesne_adi(dosya)
        w = isciler.get()
        try:
            for no, m in adaylar[:ZO.DENEME]:
                kimlik = hashlib.sha256(f"redis:{dosya}:{islev}:{no}:{m.sutun}:{m.islec}:{m.yeni}".encode()
                                        ).hexdigest()[:12]
                # ``zemin_olc.py k2`` nesneleri ``redis/mut/<kimlik>``'ten okur; ikinci üretim (R7) ayrı dizine
                # yazar ki birincinin tanık nesneleri K2 okurken ezilmesin / silinmesin
                md = pk() / a.mut_dizini / kimlik
                md.mkdir(parents=True, exist_ok=True)
                t0 = time.time()
                yol = w / dosya
                ozgun = yol.read_bytes()
                yeni = list(metin)
                yeni[no - 1] = m.satir
                d = {"kimlik": kimlik, "satir": no, "sutun": m.sutun, "islec": m.islec, "eski": m.eski,
                     "yeni": m.yeni}
                yol.write_bytes("\n".join(yeni).encode(errors="surrogateescape"))
                try:
                    r = Z.calistir(ZO.KOK, nesne_argv(argv, md / "O2.o"), w / "src", sure_sn=600,
                                   cikti_oneki=md / "O2.derle")
                    ok2 = r.kod == 0 and (md / "O2.o").is_file()
                    d["derleme_sn"] = round(r.sure_sn, 2)
                    if not ok2:
                        d["sinif"] = ZO.DERLENMEDI
                    elif ZO.sha256_dosya(md / "O2.o") == ZO.sha256_dosya(ozgun_o2):
                        d["sinif"] = "bayt_es_atildi"
                    else:
                        d["o2_sha"] = ZO.sha256_dosya(md / "O2.o")[:16]
                        nesne = argv[argv.index("-o") + 1]
                        (md / "bin").mkdir(exist_ok=True)        # bağlayıcı çıktı dizinini kendisi açmaz
                        r = Z.calistir(ZO.KOK, baglama_argv(bag["baglama"], md / "bin" / "redis-server",
                                                            {nesne: str(md / "O2.o")}),
                                       kaynak / "src", sure_sn=600, cikti_oneki=md / "bagla")
                        d["baglama_sn"] = round(r.sure_sn, 2)
                        if r.kod != 0:
                            d["sinif"] = ZO.DERLENMEDI
                        else:
                            Z.calistir(ZO.KOK, nesne_argv(argv, md / "O1.o", "-O1"), w / "src", sure_sn=600,
                                       cikti_oneki=md / "O1.derle")
                finally:
                    yol.write_bytes(ozgun)
                if "sinif" in d:
                    ZO.agaci_sil(md)
                    kayit["deneme"].append(d)
                    continue
                bin_yolu = md / "bin" / "redis-server"
                sonuclar, ayrinti = {}, {}
                for t in testler:
                    r = birim_test(bin_yolu, md / "kosu" / t, t, sure_siniri[t])
                    sonuclar[t] = r["sonuc"]
                    ayrinti[t] = {x: r[x] for x in ("sonuc", "kod", "sure_sn", "test_cond", "assert", "yeni_dosya",
                                                    "son_satir")}
                    tepe["kok_mb"] = max(tepe["kok_mb"], Z.kok_boyu(ZO.KOK) / 2 ** 20)
                d["test"] = ayrinti
                d["sinif"] = ZO.mutant_sinifi(sonuclar, taban, kararli)
                if d["sinif"] == ZO.OLDU:
                    # sıkı tanık tanımı (GK-E4a): öldüren kararlı testler bir kez daha koşar
                    d["ikinci"] = {t: birim_test(bin_yolu, md / "kosu2" / t, t, sure_siniri[t])["sonuc"]
                                   for t in ZO.olduren_testler(sonuclar, taban, kararli)}
                    d["iki_kosu"] = ZO.iki_kosuda_oldu(sonuclar, d["ikinci"], taban, kararli)
                elif d["sinif"] == ZO.COKME:
                    # ek küme (ön kayıt): redis'in assert'i test kipinde günlük yazarken SIGSEGV'e dönüyor;
                    # takımın kendi başarısızlığı çökmeden ayrılamıyor. İşaretle sonlanan kararlı testler
                    # bir kez daha koşar; iki koşuda aynı testte işaret = "çökme tanığı" (ana sayıya girmez)
                    cokenler = cokme_testleri(sonuclar, taban, kararli)
                    d["ikinci"] = {t: birim_test(bin_yolu, md / "kosu2" / t, t, sure_siniri[t])["sonuc"]
                                   for t in cokenler}
                    d["iki_kosu_cokme"] = bool(set(cokenler) & {t for t, s in d["ikinci"].items() if s == "sinyal"})
                d["maliyet_sn"] = round(time.time() - t0, 1)
                for ara in ("bin", "kosu", "kosu2"):          # ara ürün: yalnız K2'nin nesneleri kalır
                    ZO.agaci_sil(md / ara)
                for p in md.glob("*.derle.*"):
                    p.unlink()
                for p in md.glob("bagla.*"):
                    p.unlink()
                if not (d["sinif"] == ZO.OLDU or d.get("iki_kosu_cokme")):
                    ZO.agaci_sil(md)                     # yalnız tanıkların (ana ve ek küme) nesneleri kalır
                kayit["deneme"].append(d)
                break
        finally:
            isciler.put(w)
        son = kayit["deneme"][-1] if kayit["deneme"] else None
        kayit["sinif"] = son["sinif"] if son else "aday_yok"
        if kayit["sinif"] == ZO.OLDU:
            kayit["kimlik"] = son["kimlik"]
            kayit["iki_kosu"] = son["iki_kosu"]
        elif son and son.get("iki_kosu_cokme"):
            kayit["kimlik"] = son["kimlik"]
            kayit["iki_kosu_cokme"] = True
        return kayit

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.isci) as havuz:
        for kayit in havuz.map(bir_islev, [k for k in sira if (k["dosya"], k["islev"]) not in bitmis]):
            if kayit is None:
                continue
            with kilit:
                kayitlar.append(kayit)
                sayim = collections.Counter(x["sinif"] for x in kayitlar)
                ZO._kayit(cikti_yolu, {"etiket": a.etiket, "tohum": a.tohum, "bas": a.bas, "adet": a.adet,
                                       "taban": taban, "kararli": sorted(kararli), "sure_siniri": sure_siniri,
                                       "sayim": dict(sayim), "mutant": kayitlar, "yuk": yuk(),
                                       "tepe_kok_mb": round(tepe["kok_mb"], 1),
                                       "sure_sn": round(time.time() - t_bas, 1)})
                print(len(kayitlar), kayit["dosya"], kayit["islev"], kayit["sinif"], dict(sayim),
                      f"kök {tepe['kok_mb']:.0f} MB", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--kok", default=str(GKZ2_KOKU), help="koşu kökü (öntanım GKZ2)")
    alt = ap.add_subparsers(dest="komut", required=True)
    k = alt.add_parser("klon")
    k.add_argument("--ad", default="")
    k.set_defaults(islem=klon)
    k = alt.add_parser("kur")
    k.set_defaults(islem=kur)
    k = alt.add_parser("yoklama")
    k.add_argument("--sure", type=float, default=600)
    k.set_defaults(islem=yoklama)
    k = alt.add_parser("denetim")
    k.set_defaults(islem=denetim)
    k = alt.add_parser("kapsam")
    k.set_defaults(islem=kapsam)
    k = alt.add_parser("tanik")
    k.add_argument("--etiket", required=True)
    k.add_argument("--tohum", type=int, default=REDIS_TOHUM)
    k.add_argument("--bas", type=int, default=0)
    k.add_argument("--adet", type=int, default=10)
    k.add_argument("--isci", type=int, default=ES_ZAMANLI)
    k.add_argument("--bitis", default="", help="SS:DD; bu saatten sonra yeni işleve başlanmaz (bütçe)")
    k.add_argument("--mut-dizini", default="mut", help="mutant nesnelerinin dizini (redis/ altında; R7 için ayrı)")
    k.add_argument("--disla", action="append", default=[], help="bu tanık dosyalarındaki işlevler sıradan çıkar")
    k.add_argument("--disla-test", action="append", default=[], help="bu birim testleri mutantta koşulmaz")
    k.set_defaults(islem=tanik)
    k = alt.add_parser("cokme-kumesi")
    k.add_argument("--etiket", required=True)
    k.set_defaults(islem=cokme_kumesi)
    a = ap.parse_args()
    kok_ayarla(Path(a.kok))
    a.islem(a)


if __name__ == "__main__":
    main()
