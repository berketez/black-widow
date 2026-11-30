"""Ana oturum (2026-11-30): GK-C2'nin K2 kolunda (ürün + önsöz + tip kümesi) derlenmeyen dosyaları
"hangi hata kalıbı kalksa geçer" diye sayar. Salt okur (GKC2/olcum/K2/*/dosyalar.jsonl).

Dosya başına kayıtlı hata listesi kesik olabilir (ilk N hata); kesik dosyalar ayrı sayılır.
"""
import collections, json, sys
from pathlib import Path

KOK = Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/GKC2/olcum/K2")
S8 = ["debian__cat", "debian__sort", "debian__tree", "debian__htop", "debian__sqlite3", "debian__zstd", "debian__tmux", "mac__tmux"]


def say(dizinler):
    dosya = gecen = kesik = 0
    tek = collections.Counter()        # dosyada yalnız bu kalıp var
    kume = collections.Counter()       # dosyadaki kalıp kümesi
    icinde = collections.Counter()     # kalıbın görüldüğü (geçmeyen) dosya
    hata = collections.Counter()
    for d in dizinler:
        for s in (KOK / d / "dosyalar.jsonl").read_text(encoding="utf-8").splitlines():
            k = json.loads(s)
            dosya += 1
            if k["hata_K"] == 0 and k["durum"] == "tamam":
                gecen += 1
                continue
            hs = k.get("hatalar", [])
            if len(hs) < k["hata_K"]:
                kesik += 1
            anahtarlar = {(h["sinif"], h["kalip"][:70], h.get("secenek", "")) for h in hs}
            for a in anahtarlar:
                icinde[a] += 1
            for h in hs:
                hata[(h["sinif"], h["kalip"][:70], h.get("secenek", ""))] += 1
            if len(anahtarlar) == 1 and len(hs) == k["hata_K"]:
                tek[next(iter(anahtarlar))] += 1
            kume[frozenset(a[0] for a in anahtarlar)] += 1
    return dosya, gecen, kesik, tek, kume, icinde, hata


for ad, dz in (("S8", S8), ("Ollama", ["mac__Ollama"])):
    dosya, gecen, kesik, tek, kume, icinde, hata = say(dz)
    print(f"== {ad}: dosya {dosya}, geçen {gecen}, geçmeyen {dosya - gecen}, hata listesi kesik {kesik}")
    print("-- kalıp: görüldüğü dosya | yalnız bu kalıp yüzünden geçmeyen dosya | hata sayısı")
    for a, n in icinde.most_common(22):
        print(f"  {n:6d} | {tek[a]:5d} | {hata[a]:7d} | {a[0]} | {a[1]} | {a[2]}")
    print("-- en sık sınıf kümeleri (dosya)")
    for kk, n in kume.most_common(12):
        print(f"  {n:6d} {sorted(kk)}")
    # sınıf kümesi kaldırılınca geçecek dosya (üst sınır; kesik dosyalar hariç tutulmadı)
    for ad2, kaldir in (("imza/dönüşüm (cagri_tip + deger_tip + eksik_bildirim_islev)", {"cagri_tip", "deger_tip_uyusmazligi", "eksik_bildirim_islev"}),
                        ("+ eksik_bildirim_tanimlayici", {"cagri_tip", "deger_tip_uyusmazligi", "eksik_bildirim_islev", "eksik_bildirim_tanimlayici"}),
                        ("+ uye_erisimi_tip", {"cagri_tip", "deger_tip_uyusmazligi", "eksik_bildirim_islev", "eksik_bildirim_tanimlayici", "uye_erisimi_tip"})):
        n = sum(c for kk, c in kume.items() if kk <= kaldir)
        print(f"  kalkarsa geçer (üst sınır): {ad2}: +{n}")


def bayrak_sayimi(dizinler):
    """Bütün hataları verilen sınıfa düşen (tam listeli) dosyalar."""
    s = collections.Counter()
    for d in dizinler:
        for satir in (KOK / d / "dosyalar.jsonl").read_text(encoding="utf-8").splitlines():
            k = json.loads(satir)
            hs = k.get("hatalar", [])
            if k["hata_K"] == 0 or len(hs) < k["hata_K"]:
                continue
            def tur(h):
                if h.get("secenek") == "-Wint-conversion": return "donusum"
                if h.get("secenek") == "-Wimplicit-function-declaration": return "bildirim"
                if h["kalip"].startswith("too few arguments") or h["kalip"].startswith("too many arguments"): return "arguman_sayisi"
                if h.get("secenek"): return "diger_uyari:" + h["secenek"]
                return "diger"
            t = frozenset(tur(h) for h in hs)
            s[t] += 1
    return s


for ad, dz in (("S8", S8), ("Ollama", ["mac__Ollama"])):
    s = bayrak_sayimi(dz)
    def alt(izin): return sum(c for t, c in s.items() if t <= izin)
    print(f"== {ad}: yalnız şu türler kalkarsa geçecek dosya (üst sınır)")
    print("   dönüşüm (-Wint-conversion):", alt({"donusum"}))
    print("   bildirim (-Wimplicit-function-declaration):", alt({"bildirim"}))
    print("   argüman sayısı:", alt({"arguman_sayisi"}))
    print("   dönüşüm + bildirim:", alt({"donusum", "bildirim"}))
    print("   dönüşüm + argüman sayısı:", alt({"donusum", "arguman_sayisi"}))
    print("   dönüşüm + bildirim + argüman sayısı:", alt({"donusum", "bildirim", "arguman_sayisi"}))
    print("   öbür uyarı sınıfları:", collections.Counter(x for t, c in s.items() for x in t if x.startswith("diger_uyari")).most_common(6))
