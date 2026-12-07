"""GK-E5b — ölçüm betiğinin (``scripts/arge/gerikurma/k2_e5b_olc.py``) saf yardımcıları.

Öykünücü ve ölçüm kökü gerekmez; hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

KOK = Path(__file__).resolve().parents[1]


def _betik():
    yol = KOK / "scripts/arge/gerikurma/k2_e5b_olc.py"
    spec = importlib.util.spec_from_file_location("gke5b_olcum_testi", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


M = _betik()
KABUL_HUKUMLERI = ("fark_yok", "fark_yok:iki_taraf_tuzak")


def _h(hukum: str, ayrinti: str = "", girdi_sayisi: int = 3) -> dict:
    return {"hukum": hukum, "neden": "n", "kanal": "a", "girdi": 1, "olay": 0, "ayrinti": ayrinti,
            "girdi_sayisi": girdi_sayisi}


def test_kollar_ve_anahtar_listesi():
    assert M.anahtar_listesi(" c1 , d,,d2 ") == ["c1", "d", "d2"]
    assert M.kollar(["c1"]) == {"acik": "a,b,c1", "kapali": "a,b"}             # tek anahtar: tek kolu yok
    assert M.kollar(["c1", "d"]) == {"acik": "a,b,c1,d", "kapali": "a,b", "tek:c1": "a,b,c1", "tek:d": "a,b,d"}
    assert M.TABAN_ANAHTARLAR == "a,b"                                         # kapalı kol = GK-E5'in motoru


def test_atesleyen_yalniz_e5b_kurallari():
    kural = {"dönmez_yerel": 4, "dönmez_son": 2, "arayüz_b_belgeli": 0}
    assert M.atesleyen(kural, ("dönmez_yerel", "arayüz_b_belgeli", "arayüz_b_yerel")) == {"dönmez_yerel": 4}


def test_imza_formulu_onceki_betiklerle_ayni():
    k = [{"kume": "x", "cikti": "debian/cat", "dosya": "src/a.c", "islev": "f", "kapali": _h("fark_var", "p ↔ q")}]
    beklenen_olc = json.dumps([("debian/cat", "src/a.c", "f", "fark_var", "n", "a", 1, 0, "p ↔ q")], ensure_ascii=False)
    assert M.imza(k, "kapali", "olc2") == hashlib.sha256(beklenen_olc.encode()).hexdigest()
    beklenen_aday = json.dumps([("x", "debian/cat", "src/a.c", "f", "fark_var", "n", "a", 1, 0, "p ↔ q")],
                               ensure_ascii=False)
    assert M.imza(k, "kapali", "aday") == hashlib.sha256(beklenen_aday.encode()).hexdigest()
    assert M.imza(k, "kapali", "aday") != M.imza(k, "kapali", "olc1")
    assert M.girdi_imzasi(k, "kapali") == hashlib.sha256(json.dumps([("debian/cat", "src/a.c", "f", 3)]).encode()).hexdigest()


def test_gecis_ozeti_kabul_sayimlari():
    def k(once, sonra, ad):
        return {"cikti": "c", "islev": ad, "kapali": _h(once), "acik": _h(sonra), "atesleyen": {"r": 1}}
    kayitlar = [k("fark_var", "fark_yok", "f1"), k("fark_var", "fark_var_arayuz", "f2"),
                k("fark_var_arayuz", "fark_yok:iki_taraf_tuzak", "f3"), k("hükümsüz", "fark_yok", "f4"),
                k("fark_yok", "fark_yok", "f5")]
    o = M.gecis_ozeti(kayitlar, "kapali", "acik", KABUL_HUKUMLERI)
    assert o["fark_var_kabul"] == 1 and o["hukumlu_kabul"] == 2                # hükümsüz → fark_yok sayılmaz
    assert o["gecis"]["fark_yok → fark_yok"] == 1 and len(o["degisen"]) == 4
    assert [d["islev"] for d in o["degisen"]] == ["f1", "f2", "f3", "f4"]


def test_tuzak_kokeni_oncelik_ve_aralik():
    girdi = SimpleNamespace(yazmaclar=tuple((f"x{i}", 0x1000 * (i + 1)) for i in range(8)) + (("x8", 0x77),))
    iz = SimpleNamespace(yukleme=[(0, 0x30000000, 8, 0x5000), (1, 0x30000010, 8, 0x9000)], donus=[(0, 0x7000, 0x8000)])
    alt, ust = -256, 4096
    assert M.tuzak_kokeni(0x9010, girdi, iz, alt, ust) == (M.KOKEN_BELLEK, 0x30000010)
    assert M.tuzak_kokeni(0x5000 - 8, girdi, iz, alt, ust) == (M.KOKEN_BELLEK, 0x30000000)   # negatif ofset aralıkta
    assert M.tuzak_kokeni(0x8004, girdi, iz, alt, ust)[0] == M.KOKEN_DONUS
    assert M.tuzak_kokeni(0x3008, girdi, iz, alt, ust) == (M.KOKEN_ARGUMAN, None)
    assert M.tuzak_kokeni(0x77, girdi, iz, alt, ust)[0] == M.KOKEN_BILINMIYOR               # x8 argüman değil
    assert M.tuzak_kokeni(0x9000 + ust - 1, girdi, iz, alt, ust)[0] == M.KOKEN_BELLEK
    assert M.tuzak_kokeni(0x9000 + ust, girdi, iz, alt, ust)[0] == M.KOKEN_BILINMIYOR       # üst sınır dışarıda


def test_onceki_fark_var_iki_kayit_bicimi(tmp_path):
    eski = {"kayitlar": [{"cikti": "c", "dosya": "d1", "islev": "f", "hukum": "fark_var"},
                         {"cikti": "c", "dosya": "d2", "islev": "g", "hukum": "fark_yok"}]}
    yeni = {"kayitlar": [{"cikti": "c", "dosya": "d1", "islev": "f", "kapali": {"hukum": "fark_yok"}, "acik": {"hukum": "fark_var"}},
                         {"cikti": "c", "dosya": "d2", "islev": "g", "kapali": {"hukum": "fark_var"}, "acik": {"hukum": "fark_yok"}}]}
    (tmp_path / "e.json").write_text(json.dumps(eski), encoding="utf-8")
    (tmp_path / "y.json").write_text(json.dumps(yeni), encoding="utf-8")
    assert M.onceki_fark_var(tmp_path / "e.json") == {("c", "d1", "f")}
    assert M.onceki_fark_var(tmp_path / "y.json") == {("c", "d2", "g")}                    # KAPALI kolun hükmü
