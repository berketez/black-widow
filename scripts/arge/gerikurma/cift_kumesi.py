"""GK-D — etiketli çift kümesini kurar (P, N1, N2); K1'in hata oranı bunun üstünde ölçülür.

Kaynağı elde olan bir programı (A-23; ``~/karadul_olcum/kimlik_v1/``) koşu köküne
kopyalar ve yalnız ``clang -c`` / ``gcc -c`` ile nesne dosyalarına derler. Hiçbir
derleme çıktısı ÇALIŞTIRILMAZ; programın kendi derleme düzeneği (configure / make)
koşturulmaz. Derleme ``sandbox-exec`` altında: ağ kapalı, yazma yalnız koşu köküne.

Kümeler (tasarım §3.4):
  P(c)  aynı derleyici, aynı bayrak, iki ayrı derleme (A ↔ B)
  P(a)  aynı derleyici, farklı düzey (A/p ↔ A/q)
  P(b)  clang ↔ gcc-16 (A/p ↔ G/q)
  N1    kaynak işlevine tek mutasyon (``mutasyon_c``); mutant, profil kümesinin
        HERHANGİ bir düzeyinde bozulmamış hâliyle aynıysa atılır (A-43 Ç-3)
  N2    aynı imzalı başka işlev; komut dizisi aynı olan çiftler dışlanır

Ayıklama (Ç-3, N2 dışlaması) karşılaştırıcıdan BAĞIMSIZ bir yoldan yapılır:
``/usr/bin/nm`` + ``/usr/bin/objdump -d -r`` / ``-s`` metni (``parmak_izi``).

Kullanım (worktree kökünden):
  python scripts/arge/gerikurma/cift_kumesi.py kur --program tree --etiket kucuk --islev 100 \\
      --mutant 1 --tohum 20261128
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import hashlib
import json
import os
import queue
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import mutasyon_c  # noqa: E402
from karadul.reconstruction.gerikurma.karsilastir_komut import (  # noqa: E402
    DERLEME_PROFILLERI, TANIMSIZ_DAVRANIS_BAYRAKLARI)

KOK = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/GKD"
KAYNAK_KOKU = Path.home() / "karadul_olcum/kimlik_v1"
CLANG, GCC = "/usr/bin/clang", "/opt/homebrew/bin/gcc-16"
NM, OBJDUMP, DWARFDUMP = "/usr/bin/nm", "/usr/bin/objdump", "/usr/bin/dwarfdump"
UCLU = "arm64-apple-macos"
ES_ZAMANLI = 4

# program → kaynak dizini, derlenecek dosya kalıpları, ek bayraklar, dışarıda kalan yollar, rol
KAYNAK_PROGRAMLARI = {
    "tree": {"kok": "x_tree/tree-2.2.1", "kalip": ["*.c"], "bayrak": ["-std=c11"], "haric": [],
             "rol": "geliştirme"},
    "libzstd": {"kok": "x_libzstd/zstd-1.5.7",
                "kalip": ["lib/common/*.c", "lib/compress/*.c", "lib/decompress/*.c", "lib/dictBuilder/*.c"],
                "bayrak": ["-Ilib", "-Ilib/common"], "haric": [], "rol": "geliştirme"},
    # sqlite3'ün dört başlığı üreteçle (tclsh, lemon, mkkeywordhash) üretilir; bu pakette üreteç
    # ÇALIŞTIRILMAZ: başlıklar PK-6'nın 20 Kasım'daki izinli derleme ağacından salt okunur kopyalanır.
    "sqlite3": {"kok": "x_sqlite3/sqlite3-3.46.1", "kalip": ["src/*.c", "ext/misc/*.c"],
                "bayrak": ["-Isrc", "-Igkd_uretilmis"], "haric": ["src/test", "src/tcl"], "rol": "sınama",
                "ek_dosya": [str(Path.home() / "karadul_olcum/runs/dalga0-2026-11-20/KIMLIK/v1/src/clang/sqlite3" / ad)
                             for ad in ("sqlite3.h", "opcodes.h", "parse.h", "keywordhash.h")]},
    "redis": {"kok": "x_redis/redis-8.0.2", "kalip": ["src/*.c", "deps/hiredis/*.c", "deps/linenoise/*.c"],
              "bayrak": ["-std=gnu11", "-Isrc", "-Ideps/hiredis", "-Ideps/linenoise", "-Ideps/hdr_histogram",
                         "-Ideps/fpconv", "-Ideps/fast_float"],
              "haric": ["deps/lua"], "rol": "sınama"},
}


def sha256_dosya(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def korumali(kok: Path) -> list[str]:
    """PK-6 "V1 derlemesi" düzeni: ağ kapalı; yazma yalnız koşu köküne."""
    profil = ("(version 1)(allow default)(deny network*)"
              '(deny file-write* (subpath "/Users") (subpath "/opt") (subpath "/usr") (subpath "/Library"))'
              f'(allow file-write* (subpath "{kok}"))')
    return ["/usr/bin/sandbox-exec", "-p", profil]


def derle(kok: Path, cwd: Path, derleyici: str, profil: str, bayrak: list[str], dosya: str, cikti: Path,
          ek: tuple[str, ...] = ()) -> tuple[bool, str, float]:
    cikti.parent.mkdir(parents=True, exist_ok=True)
    komut = [*korumali(kok), derleyici, "-c", profil, *TANIMSIZ_DAVRANIS_BAYRAKLARI, *bayrak, *ek, "-o", str(cikti), dosya]
    if derleyici == CLANG:
        komut.insert(komut.index(derleyici) + 1, f"--target={UCLU}")
    ortam = dict(os.environ, TMPDIR=str(kok / "tmp"), LC_ALL="C")
    t = time.time()
    s = subprocess.run(komut, cwd=str(cwd), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       errors="replace", env=ortam, check=False)
    tamam = s.returncode == 0 and cikti.is_file()
    hata = "" if tamam else next((x for x in s.stderr.splitlines() if "error" in x), s.stderr[:200])
    return tamam, hata, time.time() - t


# ------------------------------------------------------------- bağımsız parmak izi
_KOMUT = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2,8} ?)+)\s")
_YER = re.compile(r"^\s+([0-9a-f]{8,16}):\s+(ARM64_RELOC_\w+|R_AARCH64_\w+)\s+(\S.*)$")
_DOKUM = re.compile(r"^\s*([0-9a-f]+) ((?:[0-9a-f]+ ?)+) ")


def _calistir(*komut: str) -> str:
    return subprocess.run(list(komut), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          errors="replace", check=False).stdout


def parmak_izi(nesne: Path) -> dict[str, str]:
    """İşlev adı → parmak izi. Karşılaştırıcıdan bağımsız yol: nm + objdump metni.

    İz: işlev başına göre (ofset, sözcük) dizisi + (ofset, başvuru türü, hedef).
    Hedef: genel simgede ad; birim içi veri simgesinde ad + içerik özeti; özel
    etikette (``l…``) yalnız içerik özeti (etiket numarası derlemeye bağlıdır).
    """
    simgeler = []            # (adres, tip, ad)
    for satir in _calistir(NM, "-n", str(nesne)).splitlines():
        p = satir.split()
        if len(p) == 3 and p[1] not in "Uu":
            simgeler.append((int(p[0], 16), p[1], p[2]))
    simgeler.sort()
    adresler = [a for a, _, _ in simgeler]
    bellek: dict[int, int] = {}
    for satir in _calistir(OBJDUMP, "-s", str(nesne)).splitlines():
        m = _DOKUM.match(satir)
        if not m:
            continue
        a = int(m.group(1), 16)
        for k, b in enumerate(bytes.fromhex(m.group(2).replace(" ", ""))):
            bellek[a + k] = b
    tum_son = max(bellek) + 1 if bellek else 0

    def icerik_ozeti(ad: str) -> str:
        yer = next((a for a, _, n in simgeler if n == ad), None)
        if yer is None:
            return "?"
        k = bisect.bisect_right(adresler, yer)
        son = adresler[k] if k < len(adresler) else tum_son
        return hashlib.sha256(bytes(bellek.get(x, 0) for x in range(yer, son))).hexdigest()[:16] + f":{son - yer}"

    tipler = {n: t for _, t, n in simgeler}
    baslar = sorted({(a, n) for a, t, n in simgeler if t in "Tt" and not n.startswith(("ltmp", "l", "L"))})
    bas_adres = sorted({a for a, _ in baslar})
    govde: dict[int, list] = {a: [] for a in bas_adres}
    for satir in _calistir(OBJDUMP, "-d", "-r", str(nesne)).splitlines():
        m = _YER.match(satir)
        if m:
            a = int(m.group(1), 16)
            k = bisect.bisect_right(bas_adres, a) - 1
            if k < 0:
                continue
            hedef = m.group(3).strip()
            ad = hedef.split("+")[0].split("-")[0].strip()
            tip = tipler.get(ad, "U")
            if ad.startswith(("l", "L")) and tip != "U":
                hedef = "özel:" + icerik_ozeti(ad) + hedef[len(ad):]
            elif tip in "sdb":
                hedef = hedef + "=" + icerik_ozeti(ad)
            govde[bas_adres[k]].append((a - bas_adres[k], m.group(2), hedef))
            continue
        m = _KOMUT.match(satir)
        if m:
            a = int(m.group(1), 16)
            k = bisect.bisect_right(bas_adres, a) - 1
            if k >= 0:
                govde[bas_adres[k]].append((a - bas_adres[k], m.group(2).strip()))
    ad_govdesi = {ad: govde[a] for a, ad in baslar}

    def tam(ad: str, derinlik: int = 2) -> list:
        # derleyicinin işlevden ayırdığı parçalar (``<ad>.cold.N``, ``OUTLINED_FUNCTION_N``) işlevin
        # izine girer: yoksa yalnız parçası değişen mutant "aynı" görünür
        icerik = [ad_govdesi[ad]]
        hedefler = sorted({k[2].split("+")[0].strip() for k in ad_govdesi[ad] if len(k) == 3})
        for h in hedefler:
            if derinlik > 0 and h != ad and h in ad_govdesi and (h.startswith(ad + ".") or "OUTLINED_FUNCTION" in h):
                icerik.append([h if h.startswith(ad + ".") else "", tam(h, derinlik - 1)])
        return icerik

    return {ad: hashlib.sha256(json.dumps(tam(ad)).encode()).hexdigest() for ad in ad_govdesi}


# ------------------------------------------------------------- satır ve imza bilgisi
def satir_haritasi(nesne: Path, kaynak: str) -> dict[str, list[int]]:
    """``-O0 -g`` nesnesinden: işlev → o işlevde kod üreten kaynak satırları (yalnız ana dosya)."""
    baslar = []
    for satir in _calistir(NM, "-n", str(nesne)).splitlines():
        p = satir.split()
        if len(p) == 3 and p[1] in "Tt" and not p[2].startswith(("ltmp", "l", "L")):
            baslar.append((int(p[0], 16), p[2]))
    baslar.sort()
    adresler = [a for a, _ in baslar]
    sonuc: dict[str, set[int]] = {ad: set() for _, ad in baslar}
    etkin = None
    son_ek = "/" + kaynak
    for satir in _calistir(OBJDUMP, "-d", "-l", "--no-show-raw-insn", str(nesne)).splitlines():
        if satir.startswith("; "):
            m = re.match(r"^; (.+):(\d+)$", satir)
            if m:
                etkin = int(m.group(2)) if (m.group(1).endswith(son_ek) or m.group(1) == kaynak) else None
            continue
        m = re.match(r"^\s*([0-9a-f]+):\s", satir)
        if m and etkin:
            k = bisect.bisect_right(adresler, int(m.group(1), 16)) - 1
            if k >= 0:
                sonuc[baslar[k][1]].add(etkin)
    # birden çok işleve düşen satırlar (makro, satır içine alınan yardımcı) belirsizdir: çıkar
    sayac: dict[int, int] = {}
    for kume in sonuc.values():
        for s in kume:
            sayac[s] = sayac.get(s, 0) + 1
    return {ad: sorted(s for s in kume if sayac[s] == 1) for ad, kume in sonuc.items()}


def imzalar(nesne: Path) -> dict[str, str]:
    """``-g`` nesnesinden: işlev → "dönüş(parametre tipleri)" (DWARF tip adlarıyla)."""
    kayitlar: list[dict] = []
    etkin: dict | None = None
    alan: dict | None = None
    for satir in _calistir(DWARFDUMP, "--debug-info", str(nesne)).splitlines():
        m = re.match(r"^0x[0-9a-f]+:(\s+)(DW_TAG_\w+|NULL)", satir)
        if m:
            girinti, etiket = len(m.group(1)), m.group(2)
            if etiket == "DW_TAG_subprogram":
                etkin = {"girinti": girinti, "ad": None, "tip": "void", "param": [], "pc": False}
                kayitlar.append(etkin)
                alan = etkin
            elif etiket == "DW_TAG_formal_parameter" and etkin and girinti == etkin["girinti"] + 2:
                alan = {"tip": "?"}
                etkin["param"].append(alan)
            else:
                if etkin and girinti <= etkin["girinti"]:
                    etkin = None
                alan = None
            continue
        m = re.match(r"^\s+(DW_AT_\w+)\s+\((.*)\)$", satir)
        if m and alan is not None:
            oznitelik, deger = m.group(1), m.group(2)
            if oznitelik == "DW_AT_type":
                t = re.search(r'"(.*)"', deger)
                alan["tip"] = t.group(1) if t else "?"
            elif alan is etkin and oznitelik == "DW_AT_name":
                etkin["ad"] = deger.strip('"')
            elif alan is etkin and oznitelik == "DW_AT_low_pc":
                etkin["pc"] = True
    return {"_" + k["ad"]: f'{k["tip"]}({", ".join(p["tip"] for p in k["param"])})'
            for k in kayitlar if k["pc"] and k["ad"]}


# ------------------------------------------------------------- kurulum
def nesne_yolu(kume: Path, derleme: str, profil: str, dosya: str) -> Path:
    return kume / "nesne" / derleme / profil.lstrip("-") / (dosya.replace("/", "__") + ".o")


def kur(a: argparse.Namespace) -> None:
    ayar = KAYNAK_PROGRAMLARI.get(a.program)
    if a.kaynak:      # betiğin kendi duman sınaması için: küme dışı küçük bir kaynak dizini
        ayar = {"kok": a.kaynak, "kalip": ["*.c"], "bayrak": [], "haric": [], "rol": "duman"}
    if ayar is None:
        raise SystemExit(f"bilinmeyen program: {a.program}")
    kume = KOK / a.etiket / a.program
    if (kume / "kume.json").exists():
        raise SystemExit(f"küme zaten var (dondurulmuş): {kume}")
    (KOK / "tmp").mkdir(parents=True, exist_ok=True)
    kume.mkdir(parents=True, exist_ok=True)
    kaynak_koku = KAYNAK_KOKU / ayar["kok"]
    t0 = time.time()

    def yoksay(dizin: str, adlar: list[str]) -> list[str]:
        goreli = os.path.relpath(dizin, kaynak_koku)
        return [n for n in adlar if n == ".git" or any(
            os.path.normpath(os.path.join(goreli, n)) == h for h in ayar["haric"])]

    kopyalar = [kume / "kaynak"] + [kume / f"w{i}" for i in range(ES_ZAMANLI)]
    for k in kopyalar:
        if not k.exists():
            shutil.copytree(kaynak_koku, k, ignore=yoksay, symlinks=True)
            for ek_dosya in ayar.get("ek_dosya", []):
                (k / "gkd_uretilmis").mkdir(exist_ok=True)
                shutil.copy2(ek_dosya, k / "gkd_uretilmis" / Path(ek_dosya).name)
    kaynak = kume / "kaynak"
    dosyalar = sorted({str(p.relative_to(kaynak)) for kalip in ayar["kalip"] for p in kaynak.glob(kalip)
                       if not any(str(p.relative_to(kaynak)).startswith(h) for h in ayar["haric"])})
    if a.dosya and len(dosyalar) > a.dosya:
        # süre bütçesi: dosyaların tohumlu alt kümesi
        karisik = list(dosyalar)
        random.Random(f"{a.tohum}:dosya:{a.program}").shuffle(karisik)
        dosyalar = sorted(karisik[:a.dosya])
    bayrak = ayar["bayrak"]
    gunluk: dict = {"dosya": {}, "derlenmeyen": {}}

    # 1) taban derlemeleri: A, B (clang, iki ayrı derleme), G (gcc-16), satir (-O0 -g)
    def taban(dosya: str) -> tuple[str, dict]:
        kayit: dict = {"sure": {}, "gcc": True}
        tamam, hata, sure = derle(KOK, kaynak, CLANG, "-O2", bayrak, dosya, nesne_yolu(kume, "A", "-O2", dosya))
        if not tamam:
            return dosya, {"hata": hata}
        kayit["sure"]["-O2"] = round(sure, 2)
        if sure > a.dosya_siniri:
            return dosya, {"hata": f"derleme süresi bütçesi ({sure:.1f} sn > {a.dosya_siniri})"}
        for p in DERLEME_PROFILLERI:
            if p != "-O2":
                tamam, hata, sure = derle(KOK, kaynak, CLANG, p, bayrak, dosya, nesne_yolu(kume, "A", p, dosya))
                if not tamam:
                    return dosya, {"hata": hata}
                kayit["sure"][p] = round(sure, 2)
            tamam, hata, _ = derle(KOK, kaynak, CLANG, p, bayrak, dosya, nesne_yolu(kume, "B", p, dosya))
            if not tamam:
                return dosya, {"hata": "B: " + hata}
            if a.gcc:
                tamam, hata, _ = derle(KOK, kaynak, GCC, p, bayrak, dosya, nesne_yolu(kume, "G", p, dosya))
                if not tamam:
                    kayit["gcc"] = False
                    kayit["gcc_hata"] = hata
        tamam, hata, _ = derle(KOK, kaynak, CLANG, "-O0", bayrak, dosya, nesne_yolu(kume, "satir", "-O0", dosya),
                               ek=("-g",))
        if not tamam:
            return dosya, {"hata": "satır: " + hata}
        return dosya, kayit

    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for dosya, kayit in havuz.map(taban, dosyalar):
            if "hata" in kayit:
                gunluk["derlenmeyen"][dosya] = kayit["hata"]
            else:
                gunluk["dosya"][dosya] = kayit
    derlenen = sorted(gunluk["dosya"])
    print(f"[{a.program}] dosya {len(dosyalar)}, derlenen {len(derlenen)}, taban {time.time() - t0:.0f} sn",
          flush=True)

    # 2) işlev evreni: beş düzeyin hepsinde simgesi olan, kod üreten satırı bilinen işlevler
    izler: dict[tuple[str, str, str], dict[str, str]] = {}

    def iz(derleme: str, profil: str, dosya: str) -> dict[str, str]:
        anahtar = (derleme, profil, dosya)
        if anahtar not in izler:
            izler[anahtar] = parmak_izi(nesne_yolu(kume, derleme, profil, dosya))
        return izler[anahtar]

    def dosya_bilgisi(dosya: str) -> tuple[str, dict, dict, dict]:
        g = nesne_yolu(kume, "satir", "-O0", dosya)
        return dosya, satir_haritasi(g, dosya), imzalar(g), {p: iz("A", p, dosya) for p in DERLEME_PROFILLERI}

    evren: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for dosya, satirlar, imza, a_izleri in havuz.map(dosya_bilgisi, derlenen):
            for ad in sorted(satirlar):
                if all(ad in a_izleri[p] for p in DERLEME_PROFILLERI) and satirlar[ad]:
                    evren.append({"dosya": dosya, "islev": ad, "satirlar": satirlar[ad],
                                  "imza": imza.get(ad, "")})
    rng = random.Random(f"{a.tohum}:{a.program}")
    sirali = sorted(evren, key=lambda e: (e["dosya"], e["islev"]))
    rng.shuffle(sirali)
    secilen = sirali[:a.islev]
    print(f"[{a.program}] işlev evreni {len(evren)}, seçilen {len(secilen)}", flush=True)

    # 3) N2 eşleri: aynı imzalı başka işlev; komut dizisi herhangi bir düzeyde aynıysa dışlanır
    imza_grubu: dict[str, list[dict]] = {}
    for e in evren:
        if e["imza"]:
            imza_grubu.setdefault(e["imza"], []).append(e)
    n2: list[dict] = []
    n2_sayim = {"es_yok": 0, "dizi_ayni_dislandi": 0}
    for e in secilen:
        adaylar = [g for g in imza_grubu.get(e["imza"], []) if (g["dosya"], g["islev"]) != (e["dosya"], e["islev"])]
        rng2 = random.Random(f"{a.tohum}:n2:{e['dosya']}:{e['islev']}")
        rng2.shuffle(adaylar)
        es = None
        for g in adaylar[:5]:
            ayni = any(iz("A", p, e["dosya"])[e["islev"]] == iz("A", p, g["dosya"]).get(g["islev"])
                       for p in DERLEME_PROFILLERI)
            if ayni:
                n2_sayim["dizi_ayni_dislandi"] += 1
                continue
            es = g
            break
        if es is None:
            n2_sayim["es_yok"] += 1
            continue
        n2.append({"dosya": e["dosya"], "islev": e["islev"], "es_dosya": es["dosya"], "es_islev": es["islev"],
                   "imza": e["imza"]})

    # 4) N1: işlev başına tek mutasyonlu mutantlar
    isci_kuyrugu: queue.Queue = queue.Queue()
    for i in range(ES_ZAMANLI):
        isci_kuyrugu.put(kume / f"w{i}")
    islec_sayimi: dict[str, dict[str, int]] = {i: {"denenen": 0, "derlenmedi": 0, "simge_yok": 0,
                                                    "atildi_bayt_es": 0, "kalan": 0}
                                               for i in mutasyon_c.ISLECLER}

    def mutantlar(e: dict) -> list[dict]:
        dosya, islev = e["dosya"], e["islev"]
        metin = (kaynak / dosya).read_text(errors="surrogateescape").split("\n")
        hepsi: dict[str, list] = {}
        for no in e["satirlar"]:
            if 0 < no <= len(metin):
                for m in mutasyon_c.adaylar(metin[no - 1]):
                    hepsi.setdefault(m.islec, []).append((no, m))
        rng3 = random.Random(f"{a.tohum}:n1:{dosya}:{islev}")
        islecler = sorted(hepsi)
        rng3.shuffle(islecler)
        for i in islecler:
            rng3.shuffle(hepsi[i])
        sira = []
        while any(hepsi[i] for i in islecler):
            for i in islecler:
                if hepsi[i]:
                    sira.append(hepsi[i].pop())
        kalan: list[dict] = []
        olay: list[tuple[str, str]] = []
        for no, m in sira[:a.deneme]:
            if len(kalan) >= a.mutant:
                break
            kimlik = hashlib.sha256(f"{dosya}:{islev}:{no}:{m.sutun}:{m.islec}:{m.yeni}".encode()).hexdigest()[:12]
            hedef_dizin = kume / "mut" / kimlik
            isci = isci_kuyrugu.get()
            try:
                yol = isci / dosya
                ozgun = yol.read_bytes()
                yeni = list(metin)
                yeni[no - 1] = m.satir
                yol.write_bytes("\n".join(yeni).encode(errors="surrogateescape"))
                try:
                    tamam = all(derle(KOK, isci, CLANG, p, bayrak, dosya, hedef_dizin / (p.lstrip("-") + ".o"))[0]
                                for p in DERLEME_PROFILLERI)
                finally:
                    yol.write_bytes(ozgun)
            finally:
                isci_kuyrugu.put(isci)
            if not tamam:
                olay.append((m.islec, "derlenmedi"))
                shutil.rmtree(hedef_dizin, ignore_errors=True)
                continue
            m_izleri = {p: parmak_izi(hedef_dizin / (p.lstrip("-") + ".o")) for p in DERLEME_PROFILLERI}
            if not all(islev in m_izleri[p] for p in DERLEME_PROFILLERI):
                olay.append((m.islec, "simge_yok"))
                continue
            if any(m_izleri[p][islev] == iz("A", p, dosya)[islev] for p in DERLEME_PROFILLERI):
                olay.append((m.islec, "atildi_bayt_es"))
                continue
            olay.append((m.islec, "kalan"))
            kalan.append({"kimlik": kimlik, "dosya": dosya, "islev": islev, "islec": m.islec, "satir": no,
                          "sutun": m.sutun, "eski": m.eski, "yeni": m.yeni,
                          "nesne_sha256": {p: sha256_dosya(hedef_dizin / (p.lstrip("-") + ".o"))
                                           for p in DERLEME_PROFILLERI}})
        return [{"olay": olay, "kalan": kalan}]

    n1: list[dict] = []
    t1 = time.time()
    uygun = [e for e in secilen if sum(gunluk["dosya"][e["dosya"]]["sure"].values()) <= a.mutant_butcesi]
    with concurrent.futures.ThreadPoolExecutor(max_workers=ES_ZAMANLI) as havuz:
        for parca in havuz.map(mutantlar, uygun):
            for p in parca:
                for islec, durum in p["olay"]:
                    islec_sayimi[islec]["denenen"] += 1
                    islec_sayimi[islec][durum] += 1
                n1.extend(p["kalan"])
    print(f"[{a.program}] N1 {len(n1)} mutant ({len(uygun)} işlev), {time.time() - t1:.0f} sn", flush=True)

    kume_kaydi = {
        "program": a.program, "rol": ayar["rol"], "etiket": a.etiket, "tohum": a.tohum,
        "kaynak": str(kaynak_koku), "derleyici": {"clang": _calistir(CLANG, "--version").splitlines()[0],
                                                  "gcc": _calistir(GCC, "--version").splitlines()[0] if a.gcc else None},
        "uclu": UCLU, "profiller": list(DERLEME_PROFILLERI), "td_bayraklari": list(TANIMSIZ_DAVRANIS_BAYRAKLARI), "bayrak": bayrak,
        "ek_dosya_sha256": {Path(e).name: sha256_dosya(Path(e)) for e in ayar.get("ek_dosya", [])},
        "dosya_sayisi": len(dosyalar), "derlenen_dosya": len(derlenen), "derlenmeyen": gunluk["derlenmeyen"],
        "gcc_derlenmeyen": sorted(d for d, k in gunluk["dosya"].items() if not k["gcc"]),
        "islev_evreni": len(evren), "secilen": [{k: e[k] for k in ("dosya", "islev", "imza")} for e in secilen],
        "mutant_icin_uygun_islev": len(uygun), "n1": n1, "n2": n2, "n2_sayim": n2_sayim,
        "islec_sayimi": islec_sayimi,
        "nesne_sha256": {f"{d}/{p}/{dosya}": sha256_dosya(nesne_yolu(kume, d, p, dosya))
                         for dosya in derlenen for d in ("A", "B", "G") for p in DERLEME_PROFILLERI
                         if nesne_yolu(kume, d, p, dosya).is_file()},
        "kaynak_sha256": {dosya: sha256_dosya(kaynak / dosya) for dosya in derlenen},
        "sure_sn": round(time.time() - t0, 1), "uptime": _calistir("/usr/bin/uptime").strip(),
        "parametre": {"dosya": a.dosya, "islev": a.islev, "mutant": a.mutant, "deneme": a.deneme, "dosya_siniri": a.dosya_siniri,
                      "mutant_butcesi": a.mutant_butcesi, "gcc": a.gcc},
    }
    (kume / "kume.json").write_text(json.dumps(kume_kaydi, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"kume": str(kume / "kume.json"), "sha256": sha256_dosya(kume / "kume.json"),
                      "derlenen": len(derlenen), "evren": len(evren), "secilen": len(secilen), "n1": len(n1),
                      "n2": len(n2), "islec": islec_sayimi, "sure_sn": kume_kaydi["sure_sn"]},
                     ensure_ascii=False, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    k = alt.add_parser("kur")
    k.add_argument("--program", required=True)
    k.add_argument("--kaynak", default="", help="yalnız duman sınaması: küme dışı kaynak dizini (mutlak yol)")
    k.add_argument("--etiket", required=True)
    k.add_argument("--tohum", type=int, default=20261128)
    k.add_argument("--dosya", type=int, default=0, help="en çok bu kadar kaynak dosyası (tohumlu alt küme; 0 = hepsi)")
    k.add_argument("--islev", type=int, default=100, help="tohumla seçilen işlev sayısı (en çok)")
    k.add_argument("--mutant", type=int, default=1, help="işlev başına tutulan mutant (her biri tek mutasyon)")
    k.add_argument("--deneme", type=int, default=4, help="işlev başına denenen aday mutasyon (en çok)")
    k.add_argument("--dosya-siniri", type=float, default=30.0, help="-O2 derlemesi bundan uzun süren dosya atılır (sn)")
    k.add_argument("--mutant-butcesi", type=float, default=15.0,
                   help="beş düzeyin toplam derleme süresi bundan uzun olan dosyanın işlevine mutant üretilmez (sn)")
    k.add_argument("--gcc", action=argparse.BooleanOptionalAction, default=True)
    k.set_defaults(islem=kur)
    a = ap.parse_args()
    a.islem(a)


if __name__ == "__main__":
    main()
