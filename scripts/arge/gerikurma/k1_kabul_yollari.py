"""K1 bağımsız incelemesi (ana oturum): A kümesinde `geçti` alan işlevlerin kabul yolları.
Salt okur: ana_dogrulama_aday'ın nesnelerini ve özgün ikilileri yeniden karşılaştırır; hiçbir şey derlemez / çalıştırmaz."""
import collections, hashlib, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
import k1_olc

K = Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/GKD/ana_dogrulama_aday")
S = Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b")
KOKLER = {"mac/tmux": S / "mac/tmux", "debian/cat": S / "debian/coreutils/cat", "debian/sort": S / "debian/coreutils/sort",
          "debian/tree": S / "debian/tree/tree", "debian/htop": S / "debian/htop/htop",
          "debian/sqlite3": S / "debian/sqlite3/sqlite3", "debian/zstd": S / "debian/zstd/zstd",
          "debian/tmux": S / "debian/tmux/tmux"}
O = k1_olc._betik_yukle("onsoz_olc")


class Izleyen(kk.BagliCozucu):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.iz = []

    def esle(self, hedef, adres, got=False):
        s = super().esle(hedef, adres, got)
        yol = "?"
        if hedef.sinif in (kk.ADLI_GENEL, kk.YEREL) and (hedef.bolum == "metin" or hedef.sinif == kk.ADLI_GENEL):
            ad = self._ciplak(hedef.ad)
            yuva = self.yuva_adi(adres)
            bek = kk.addan_adres(ad)
            if got:
                yol = "got:yuva==ad" if yuva == ad else ("got:yuva==onek+ad" if yuva == self.onek + ad else "got:diger")
            elif bek is not None:
                yol = "addan_adres"
            elif self.ad_adresi.get(ad) is not None:
                yol = "ad_adresi"
            elif yuva is not None:
                yol = "yuva==ad" if yuva == ad else ("yuva==onek+ad" if yuva == self.onek + ad else "yuva:diger")
            self.iz.append((yol, s, ad, yuva, hedef.ek))
        else:
            self.iz.append(("icerik:" + hedef.bolum, s, "", None, hedef.ek))
        return s


def son_sozcuk(w):
    if (w & 0xFFFFFC1F) == 0xD65F0000 or w in (0xD65F0BFF, 0xD65F0FFF):
        return "ret"
    if (w & 0xFC000000) == 0x14000000:
        return "b"
    if (w & 0xFC000000) == 0x94000000:
        return "bl"
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return "br"
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return "blr"
    if (w & 0xFFE0001F) == 0xD4200000:
        return "brk"
    if (w >> 16) == 0:
        return "udf"
    return "diger"


genel = {}
for etiket, dizin in KOKLER.items():
    proje, statik = O.proje_bul(dizin)
    birimler = O.birimleri_oku(proje)
    ham = [p for p in (statik.parent / "raw").iterdir() if p.is_file() and p.suffix != ".json"]
    ozgun = kk.Nesne.oku(ham[0])
    onek = "_" if ozgun.bicim == "macho" else ""
    ad_adresi, cak = {}, set()
    for v in birimler.values():
        for m in k1_olc._ISLEV_BASLIGI.finditer(v):
            if ad_adresi.setdefault(m.group(1), int(m.group(2), 16)) != int(m.group(2), 16):
                cak.add(m.group(1))
    for a in cak:
        del ad_adresi[a]
    kok = K / etiket.replace("/", "__")
    kayitlar = [json.loads(s) for s in (kok / "islevler.jsonl").read_text().splitlines()]
    gecen = [k for k in kayitlar if k.get("bayt_eş", {}).get("hukum") == kk.GECTI]
    yollar = collections.Counter()
    islev_yol = collections.Counter()
    son = collections.Counter()
    bl_son = collections.Counter()
    ozel_ekli = 0
    yeniden = collections.Counter()
    ornek = collections.defaultdict(list)
    onbellek = {}
    for k in gecen:
        p = k["bayt_eş"]["gecen_profil"][0]
        yol = kok / "obj" / p.lstrip("-") / (hashlib.sha1(k["dosya"].encode()).hexdigest()[:20] + ".o")
        if yol not in onbellek:
            onbellek[yol] = kk.Nesne.oku(yol)
        n = onbellek[yol]
        ag = n.islev(onek + k["islev"])
        cz = Izleyen(ozgun, ad_adresi, simge_oneki=onek)
        og = ozgun.bagli_goruntu(int(k["adres"], 16) - cz.fark, k["boyut"])
        h = kk.bayt_es_bagli(ag, og, cz)
        yeniden[h.hukum] += 1
        gorulen = set()
        for y, s, ad, yuva, ek in cz.iz:
            yollar[y] += 1
            gorulen.add(y)
            if y in ("yuva==onek+ad", "got:yuva==onek+ad", "yuva==ad", "got:yuva==ad") and len(ornek[y]) < 12 and (ad, yuva) not in ornek[y]:
                ornek[y].append((ad, yuva))
        for y in gorulen:
            islev_yol[y] += 1
        w = int.from_bytes(ag.baytlar[-4:], "little")
        t = son_sozcuk(w)
        son[t] += 1
        if t in ("bl", "blr", "diger"):
            hedef = next((r.hedef.ad for r in ag.basvurular if r.ofset == len(ag.baytlar) - 4), f"{w:08x}")
            bl_son[(t, hedef)] += 1
        # ekli özel hedef: ham başvuru kayıtlarından
        bi, bas, bitis = n.islev_sinirlari()[onek + k["islev"]]
        for r_adres, tur, simge, ek, uz in n.bolumler[bi].basvurular:
            if bas <= r_adres < bitis and simge is not None and 0 <= simge < len(n.simgeler):
                sm = n.simgeler[simge]
                if sm.ozel and ek != 0 and n.bolumler[sm.bolum].tur != "metin":
                    ozel_ekli += 1
    genel[etiket] = {"gecen": len(gecen), "yeniden": dict(yeniden), "basvuru_yolu": dict(yollar),
                     "islev_yolu": dict(islev_yol), "son_sozcuk": dict(son),
                     "cagriyla_biten": {f"{t}:{h}": c for (t, h), c in bl_son.most_common(30)},
                     "ozel_ekli_basvuru": ozel_ekli, "ornek": {y: v for y, v in ornek.items()},
                     "cakisan_ad": len(cak)}
    print(etiket, json.dumps(genel[etiket], ensure_ascii=False), flush=True)
Path("/Users/apple/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/k1_inceleme/kabul_yollari.json").write_text(json.dumps(genel, ensure_ascii=False, indent=1))
