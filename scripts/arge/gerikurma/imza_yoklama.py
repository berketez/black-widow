"""GK-KT yoklaması (ana oturum, 2026-11-30): S8 çıktılarında önsözün `imza_bilinmiyor` diye yazmadığı çağrıların ada göre sayımı. Salt okur."""
import collections, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3])); sys.path.insert(0, str(Path(__file__).resolve().parent))
import k1_olc
from karadul.reconstruction.gerikurma import bildirim as B
O = k1_olc._betik_yukle("onsoz_olc")
S = Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b")
K = {"mac/tmux": S/"mac/tmux", "debian/cat": S/"debian/coreutils/cat", "debian/sort": S/"debian/coreutils/sort", "debian/tree": S/"debian/tree/tree",
     "debian/htop": S/"debian/htop/htop", "debian/sqlite3": S/"debian/sqlite3/sqlite3", "debian/zstd": S/"debian/zstd/zstd", "debian/tmux": S/"debian/tmux/tmux"}
top = collections.Counter(); cikti_sayisi = collections.Counter(); per = {}
for e, d in K.items():
    proje, statik = O.proje_bul(d); birimler = O.birimleri_oku(proje)
    ons = O.onsozleri_uret(birimler, O.evren_yukle(proje, statik, birimler))
    c = collections.Counter()
    for o in ons.values():
        for ad, neden in o.yazilmayan:
            if neden == B.NEDEN_IMZA_BILINMIYOR:
                c[ad] += 1
    per[e] = (sum(c.values()), len(c))
    top.update(c)
    for ad in c: cikti_sayisi[ad] += 1
print(per)
n = sum(top.values()); print("toplam çift", n, "tekil ad", len(top))
kum = 0
for i, (ad, s) in enumerate(top.most_common(), 1):
    kum += s
    if i in (10, 25, 50, 100, 200, 400): print(f"ilk {i} ad: %{100*kum/n:.1f}")
print([ (a, s, cikti_sayisi[a]) for a, s in top.most_common(60)])

Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/imza_yoklama/ad_siklik.json").write_text(json.dumps({"cikti": {e: {"cift": a, "tekil_ad": b} for e, (a, b) in per.items()}, "toplam_cift": n, "tekil_ad": len(top), "adlar": [{"ad": a, "cift": c, "cikti_sayisi": cikti_sayisi[a]} for a, c in top.most_common()]}, ensure_ascii=False, indent=1))
