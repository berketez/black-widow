"""ÇA-B: ``function_index.json`` her düzende (tasarım §6, §9.2; KARARLAR A-39, A-44).

Kurucu (``CProjectBuilder.build``) bugünkü (``kume``) ağacın yanına adres ↔ dosya dizinini yazar;
ağaçtaki hiçbir dosya değişmez. Ad kaydı köken kaydından okunur (``_read_name_records``) ve
ölçüm betiğinin tarifiyle (``agac_olc.koken_kayitlari``) aynı sonucu verir; dizine yazılan ad o
birimin kodundaki işlev adı değilse yazılmaz (``ad_kodda_yok``); ``_check_placement`` dizini de
denetler.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from karadul.reconstruction import cikti_agaci as ca
from karadul.reconstruction.c_project_builder import (
    FUNCTION_INDEX_NAME,
    INDEX_NAME_NOT_IN_CODE,
    CProjectBuilder,
    _BuildLedger,
    _read_lazy_states,
    _read_name_records,
)

KOK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KOK / "scripts" / "measurement"))
from agac_olc import agac_oku, koken_kayitlari  # noqa: E402


def _kaynak(ad: str, adres: str, satir: int = 12) -> str:
    return (f"// Function: {ad}\n// Address:  {adres}\n\n"
            f"void {ad}(void)\n{{\n" + f"  adim_{adres}();\n" * satir + "}\n")


class _Alan:
    def __init__(self, kok: Path) -> None:
        self._kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self._kok / ad


def _json_yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False), encoding="utf-8")


def _kur(kok: Path, birimler: dict[str, str], cikti: str = "proje"):
    for ad, icerik in birimler.items():
        yol = kok / "kaynak" / f"{ad}.c"
        yol.parent.mkdir(parents=True, exist_ok=True)
        yol.write_text(icerik)
    sonuc = CProjectBuilder(None).build(kok / "kaynak", kok / cikti, workspace=_Alan(kok))
    return sonuc, kok / cikti


def _dizin(proje: Path) -> dict:
    return json.loads((proje / FUNCTION_INDEX_NAME).read_text(encoding="utf-8"))


def _kayit(dizin: dict, adres: str) -> dict:
    (k,) = [k for k in dizin["fonksiyonlar"] if k["adres"] == adres]
    return k


# ---------------------------------------------------------------------------
# 1. Dizin dosyası: şema, sayı, yol, adres yazımı
# ---------------------------------------------------------------------------

class TestDizinYazimi:
    def test_her_birim_tam_bir_kez_dosyasi_diskte_ve_basligi_tutuyor(self, tmp_path):
        birimler = {f"FUN_0010{i}000": _kaynak(f"FUN_0010{i}000", f"0010{i}000") for i in range(1, 5)}
        birimler["kucuk"] = "// Function: kucuk\n// Address:  00109000\nvoid kucuk(void) {}\n"
        birimler["entry"] = _kaynak("entry", "00108000")
        sonuc, proje = _kur(tmp_path, birimler)
        assert sonuc.success, sonuc.errors
        d = _dizin(proje)
        assert (d["sema"], d["duzen"], d["kural_surumu"]) == (ca.SEMA, ca.DUZEN_KUME, 1)
        dosyali = [k for k in d["fonksiyonlar"] if k["dosya"] is not None]
        assert len(dosyali) == sonuc.functions_total == d["sayim"]["fonksiyon"] == 6
        assert sonuc.index_functions == 6
        for k in dosyali:
            metin = (proje / k["dosya"]).read_text()
            assert f"// Address:  {k['adres']}\n" in metin
        assert _kayit(d, "00108000")["dosya"] == "src/main.c"
        assert _kayit(d, "00108000")["yol_kaynagi"] == ca.KAYNAK_GIRIS
        assert _kayit(d, "00109000")["birlesik"] is True        # thunks_and_stubs.c
        assert _kayit(d, "00101000")["birim"] == "FUN_00101000"
        # agac_olc'un ağaç okuyucusu ile adres adres aynı (çekirdekle çapraz denetim)
        agac, adressiz, tekrar = agac_oku(proje)
        assert {int(k["adres"], 16): k["dosya"] for k in dosyali} == agac
        assert (adressiz, tekrar) == (0, 0)

    def test_adres_basliktaki_yazimla_bas_sifirlar_korunur(self, tmp_path):
        """K-10 d: ``adres`` ``// Address:`` başlığındaki yazımdır (küçük harf, ``0x``'siz)."""
        _, proje = _kur(tmp_path, {
            "FUN_00103340": _kaynak("FUN_00103340", "00103340"),
            "FUN_100ABC": _kaynak("FUN_100ABC", "0x100ABC"),
        })
        adresler = [k["adres"] for k in _dizin(proje)["fonksiyonlar"]]
        assert adresler == ["100abc", "00103340"]      # adres sırası, yazım başlıktan

    def test_agacin_geri_kalani_dizinden_bagimsiz(self, tmp_path):
        """Dizin dosyası defterden yazılır; dosya sayısı diskle aynı, kaynaklar dizini anmaz."""
        sonuc, proje = _kur(tmp_path, {"FUN_00101000": _kaynak("FUN_00101000", "00101000")})
        assert sonuc.files_written == sum(1 for p in proje.rglob("*") if p.is_file())
        assert (proje / FUNCTION_INDEX_NAME).is_file()
        for p in proje.rglob("*"):
            if p.is_file() and p.name != FUNCTION_INDEX_NAME:
                assert FUNCTION_INDEX_NAME not in p.read_text(errors="replace"), p

    def test_girdi_sirasindan_bagimsiz_bayt_esit(self, tmp_path):
        birimler = {f"FUN_00{i:02d}1000": _kaynak(f"FUN_00{i:02d}1000", f"00{i:02d}1000")
                    for i in range(1, 12)}
        _, p1 = _kur(tmp_path / "a", birimler)
        _, p2 = _kur(tmp_path / "b", dict(reversed(list(birimler.items()))))
        assert (p1 / FUNCTION_INDEX_NAME).read_bytes() == (p2 / FUNCTION_INDEX_NAME).read_bytes()

    def test_calisma_alani_yoksa_ad_yok_dizin_yine_yazilir(self, tmp_path):
        (tmp_path / "kaynak").mkdir()
        (tmp_path / "kaynak" / "FUN_00101000.c").write_text(_kaynak("FUN_00101000", "00101000"))
        sonuc = CProjectBuilder(None).build(tmp_path / "kaynak", tmp_path / "proje")
        d = _dizin(tmp_path / "proje")
        assert sonuc.success and d["sayim"]["fonksiyon"] == 1
        assert "ad" not in d["fonksiyonlar"][0] and d["program"] == "unknown"

    def test_adressiz_birim_sayilir_ihlal_degil(self, tmp_path):
        sonuc, proje = _kur(tmp_path, {
            "FUN_00101000": _kaynak("FUN_00101000", "00101000"),
            "adsiz": "void adsiz(void)\n{\n" + "  x();\n" * 12 + "}\n",
        })
        assert sonuc.success, sonuc.errors
        d = _dizin(proje)
        assert d["sayim"]["adressiz_birim"] == 1 and d["sayim"]["fonksiyon"] == 1


# ---------------------------------------------------------------------------
# 2. Köken kaydı: okuyucu, ölçüm betiğiyle eşitlik, "kodda uygulanmış mı"
# ---------------------------------------------------------------------------

def _koken_kur(ws: Path) -> None:
    rec = ws / "reconstructed"
    # c_namer: src, src_iter2, src_iter10 (sayısal sıra: 10 en son kazanır)
    _json_yaz(rec / "src" / "naming_map.json", {"global": {
        "FUN_00101000": "ilk_ad", "FUN_00102000": "kesin_ad", "DAT_00200000": "veri",
        "sym_x": "baska", "FUN_00104000": "FUN_00104000"}})
    _json_yaz(rec / "src" / "naming_provenance.json", {"global": {
        "FUN_00102000": {"new_name": "kesin_ad", "label": "kesin", "confidence": 0.95,
                         "strategy": "ks1", "ks1": {"satirlar": ["func_kalibi"]}}}})
    _json_yaz(rec / "src_iter2" / "naming_map.json", {"global": {"FUN_00101000": "ara_ad"}})
    _json_yaz(rec / "src_iter10" / "naming_map.json", {"global": {"FUN_00101000": "son_ad"}})
    _json_yaz(rec / "src_iter10" / "naming_provenance.json", {"name_merger": {"decisions": {
        "FUN_00103000": {"label": "üst veriden", "applied_name": "runtime_main",
                         "confidence": 0.9999, "ust_veri_kanali": "go_pclntab",
                         "ozgun_ad": "runtime.main", "adres": "0x103000"},
        "FUN_00105000": {"label": "doğrulanmadı", "applied_name": "yazilmaz"}}}})
    _json_yaz(rec / "name_merger_provenance_iter3.json", {"name_merger": {"decisions": {
        "sym_y": {"label": "üst veriden", "applied_name": "main_main", "confidence": 0.9999,
                  "ust_veri_kanali": "go_pclntab", "ozgun_ad": "main.main", "adres": "106000"}}}})


class TestKokenOkuyucu:
    def test_olcum_betigiyle_adres_basina_ayni_kayit(self, tmp_path):
        ws = tmp_path / "ws" / "workspaces" / "p" / "1"
        _koken_kur(ws)
        urun = _read_name_records(ws / "reconstructed")
        betik = koken_kayitlari(tmp_path)
        assert urun == betik
        assert sorted(urun) == [0x101000, 0x102000, 0x103000, 0x106000]
        assert urun[0x101000].ad == "son_ad"                  # src_iter10 > src_iter2 > src
        assert urun[0x102000].etiket == "kesin" and urun[0x102000].guven == 0.95
        assert urun[0x103000].ozgun_ad == "runtime.main"
        assert urun[0x106000].kaynak == "go_pclntab"         # adres kararın alanından

    def test_koken_yoksa_bos(self, tmp_path):
        assert _read_name_records(tmp_path / "yok") == {}

    def test_ad_kodda_yoksa_yazilmaz_sayilir(self, tmp_path):
        _koken_kur(tmp_path)
        sonuc, proje = _kur(tmp_path, {
            # kod son_ad'ı değil Ghidra adını taşıyor: ad uygulanmamış
            "FUN_00101000": _kaynak("FUN_00101000", "00101000"),
            # kod kesin_ad'ı taşıyor: ad uygulanmış
            "kesin_ad": _kaynak("kesin_ad", "00102000"),
            "runtime_main": _kaynak("runtime_main", "00103000"),
        })
        assert sonuc.success, sonuc.errors
        d = _dizin(proje)
        k1 = _kayit(d, "00101000")
        assert k1["ad_yazilmadi"] == INDEX_NAME_NOT_IN_CODE and "ad" not in k1
        k2 = _kayit(d, "00102000")
        assert (k2["ad"], k2["etiket"], k2["guven"], k2["kanal"]) == (
            "kesin_ad", "kesin", 0.95, "ks1:func_kalibi")
        assert "ad_yazilmadi" not in k2
        k3 = _kayit(d, "00103000")
        assert (k3["ad"], k3["ozgun_ad"], k3["sinif"]) == ("runtime_main", "runtime.main",
                                                           "calisma_zamani")
        assert d["sayim"][INDEX_NAME_NOT_IN_CODE] == 1
        assert d["sayim"][f"{INDEX_NAME_NOT_IN_CODE}_uygun"] == 0
        # Ağaçta adresi olmayan uygun kayıt: dosya null + neden (kaybolmaz)
        k6 = _kayit(d, "106000")
        assert k6["dosya"] is None and k6["neden"] == ca.NEDEN_AGACTA_YOK
        assert k6["ad"] == "main_main"
        assert d["sayim"]["dosyasiz_uygun_kayit"] == 1

    def test_uygun_ad_kodda_yoksa_uygun_sayacina_girer(self, tmp_path):
        _koken_kur(tmp_path)
        _, proje = _kur(tmp_path, {"FUN_00103000": _kaynak("FUN_00103000", "00103000")})
        d = _dizin(proje)
        assert d["sayim"][f"{INDEX_NAME_NOT_IN_CODE}_uygun"] == 1
        assert "ad" not in _kayit(d, "00103000")

    def test_go_ek_alanlari_ve_ana_modul(self, tmp_path):
        _koken_kur(tmp_path)
        _json_yaz(tmp_path / "static" / "go_functions.json", {
            "buildinfo": {"main": {"path": "example.com/uyg"}},
            "fonksiyonlar": [{"giris": "0x103000", "dosya": "runtime/proc.go",
                              "baslangic_satiri": 145}]})
        _, proje = _kur(tmp_path, {"runtime_main": _kaynak("runtime_main", "00103000")})
        k = _kayit(_dizin(proje), "00103000")
        assert (k["kaynak_dosya"], k["satir"]) == ("runtime/proc.go", 145)


# ---------------------------------------------------------------------------
# 3. Tembel kip (ÖL-10)
# ---------------------------------------------------------------------------

class TestTembelKip:
    def test_decompile_edilmeyen_dosya_null_ve_neden(self, tmp_path):
        st = tmp_path / "static"
        _json_yaz(st / "tembel_durum.json", {"surum": 1, "kip": "tembel",
                                             "sira_dosyasi": "tembel_sira.jsonl"})
        satirlar = [{"a": "00101000", "b": "B1", "s": "KENDI", "d": "decompile_edildi"},
                    {"a": "00107000", "b": "B3", "s": "KENDI", "d": "ertelendi:secilmedi"},
                    {"a": 0x108000, "b": "B3", "s": "KENDI", "d": "ertelendi:butce"},
                    {"a": "00109000", "b": "B1", "s": "KENDI", "d": "decompile_edildi"},
                    {"a": "00101000", "d": "ertelendi:butce"}]
        (st / "tembel_sira.jsonl").write_text(
            "\n".join(json.dumps(s) for s in satirlar) + "\nbozuk satır\n", encoding="utf-8")
        sonuc, proje = _kur(tmp_path, {"FUN_00101000": _kaynak("FUN_00101000", "00101000")})
        assert sonuc.success, sonuc.errors
        d = _dizin(proje)
        assert _kayit(d, "107000") == {"adres": "107000", "birim": None, "dosya": None,
                                       "neden": "ertelendi:secilmedi"}
        assert _kayit(d, "108000")["neden"] == "ertelendi:butce"
        assert _kayit(d, "00101000")["dosya"] == "src/subsystem_misc/FUN_00101000.c"
        assert d["sayim"]["tembel_dosyasiz"] == 2 and d["sayim"]["fonksiyon"] == 1
        # decompile edilmiş satır dosyasız listelenmez (gövdesi ağaçta değilse bile)
        assert 0x109000 not in _read_lazy_states(st)
        assert not [k for k in d["fonksiyonlar"] if int(k["adres"], 16) == 0x109000]

    def test_tembel_durum_yoksa_kayit_yok(self, tmp_path):
        (tmp_path / "static").mkdir()
        (tmp_path / "static" / "tembel_sira.jsonl").write_text(
            json.dumps({"a": "107000", "d": "ertelendi:secilmedi"}) + "\n")
        assert _read_lazy_states(tmp_path / "static") == {}
        assert _read_lazy_states(None) == {}


# ---------------------------------------------------------------------------
# 4. Değişmez: _check_placement dizini de denetler
# ---------------------------------------------------------------------------

def _defter(tmp_path: Path):
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    defter = _BuildLedger(tmp_path)
    birimler = {"f1": _kaynak("f1", "00001000"), "f2": _kaynak("f2", "00002000")}
    defter.write(src / "a" / "f1.c", birimler["f1"], ("f1",))
    defter.write(src / "a" / "f2.c", birimler["f2"], ("f2",))
    return birimler, defter, src


def _dz(*kayitlar):
    return {"fonksiyonlar": [{"adres": a, "dosya": d} for a, d in kayitlar]}


class TestDizinDegismezi:
    def test_dogru_dizin_ihlalsiz(self, tmp_path):
        birimler, defter, src = _defter(tmp_path)
        dizin = _dz(("00001000", "src/a/f1.c"), ("00002000", "src/a/f2.c"), ("3000", None))
        assert CProjectBuilder(None)._check_placement(birimler, defter, src, dizin) == ([], [], [])

    @pytest.mark.parametrize("dizin, parca", [
        (_dz(("00001000", "src/a/f1.c")), "dizin dosyasında yok"),
        (_dz(("00001000", "src/a/f1.c"), ("00002000", "src/a/f2.c"), ("2000", "src/a/f2.c")),
         "birden çok kez"),
        (_dz(("00001000", "src/a/f2.c"), ("00002000", "src/a/f2.c")), "başka bir dosyayla"),
        (_dz(("00001000", "src/a/f1.c"), ("00002000", "src/a/f2.c"), ("9000", "src/a/f1.c")),
         "yerleştirmediği"),
    ])
    def test_ihlal_bildirilir(self, tmp_path, dizin, parca):
        birimler, defter, src = _defter(tmp_path)
        eksik, cift, iletiler = CProjectBuilder(None)._check_placement(
            birimler, defter, src, dizin)
        assert (eksik, cift) == ([], [])
        assert len(iletiler) == 1 and parca in iletiler[0] and "Değişmez ihlali" in iletiler[0]

    def test_dizin_yazilamazsa_agac_durur_hata_kayitta(self, tmp_path, monkeypatch):
        def patla(*_a, **_k):
            raise RuntimeError("deneme")
        monkeypatch.setattr(CProjectBuilder, "_build_function_index", patla)
        sonuc, proje = _kur(tmp_path, {"FUN_00101000": _kaynak("FUN_00101000", "00101000")})
        assert sonuc.success is True and sonuc.functions_placed == 1
        assert not (proje / FUNCTION_INDEX_NAME).exists()
        assert sonuc.index_functions is None and sonuc.named_files is None
        assert any(FUNCTION_INDEX_NAME in e and "deneme" in e for e in sonuc.errors)

    def test_kurulum_dizin_ihlalini_basarisiz_sayar(self, tmp_path, monkeypatch):
        gercek = CProjectBuilder._build_function_index

        def eksik_dizin(self, *a, **k):
            d = gercek(self, *a, **k)
            d["fonksiyonlar"] = d["fonksiyonlar"][1:]
            return d
        monkeypatch.setattr(CProjectBuilder, "_build_function_index", eksik_dizin)
        sonuc, _ = _kur(tmp_path, {"FUN_00101000": _kaynak("FUN_00101000", "00101000"),
                                   "FUN_00102000": _kaynak("FUN_00102000", "00102000")})
        assert sonuc.success is False
        assert any("dizin dosyasında yok" in e for e in sonuc.errors)


# ---------------------------------------------------------------------------
# 5. Adım sayaçları
# ---------------------------------------------------------------------------

class TestAdimSayaclari:
    def test_iki_sayac_rapora_gecer(self):
        from types import SimpleNamespace

        from karadul.pipeline.steps.project_build import _record_build_report
        ctx = SimpleNamespace(stats={}, errors=[])
        _record_build_report(ctx, SimpleNamespace(
            functions_total=3, functions_placed=3, functions_missing=0, functions_duplicated=0,
            index_functions=3, named_files=2, errors=[]))
        assert ctx.stats["project_index_functions"] == 3
        assert ctx.stats["project_named_files"] == 2

    def test_dizin_yoksa_sayac_yazilmaz(self):
        from types import SimpleNamespace

        from karadul.pipeline.steps.project_build import _record_build_report
        ctx = SimpleNamespace(stats={}, errors=[])
        _record_build_report(ctx, SimpleNamespace(index_functions=None, named_files=None,
                                                  errors=[]))
        assert "project_index_functions" not in ctx.stats
        assert "project_named_files" not in ctx.stats

    def test_adli_dosya_sayaci_dizin_sayimiyla_ayni(self, tmp_path):
        sonuc, proje = _kur(tmp_path, {
            "FUN_00101000": _kaynak("FUN_00101000", "00101000"),
            "parse_args": _kaynak("parse_args", "00102000"),
        })
        d = _dizin(proje)
        assert sonuc.named_files == d["sayim"]["adi_addan_gelen_dosya"] == 1


# ---------------------------------------------------------------------------
# 6. Ölçüm betiği (scripts/measurement/dizin_olc.py)
# ---------------------------------------------------------------------------

class TestOlcumBetigi:
    def test_indeks_denetle_dogru_dizinde_fark_yok(self, tmp_path):
        import dizin_olc
        sonuc, proje = _kur(tmp_path, {
            "FUN_00101000": _kaynak("FUN_00101000", "00101000"),
            "kucuk": "// Function: kucuk\n// Address:  00109000\nvoid kucuk(void) {}\n",
        })
        r = dizin_olc.indeks_denetle(proje, sonuc.functions_total)
        assert r["h2_sayi_esit"] is True
        assert (r["diskte_yok"], r["baslik_tutmuyor"], r["h4_yolu_farkli_adres"]) == (0, 0, 0)
        assert r["h4_sayim_farki"] == {} and r["adres_sirali"] is True

    def test_indeks_denetle_bozuk_dizini_yakalar(self, tmp_path):
        import dizin_olc
        sonuc, proje = _kur(tmp_path, {
            "FUN_00101000": _kaynak("FUN_00101000", "00101000"),
            "FUN_00102000": _kaynak("FUN_00102000", "00102000"),
        })
        d = _dizin(proje)
        d["fonksiyonlar"][0]["dosya"] = d["fonksiyonlar"][1]["dosya"]   # yanlış dosya
        (proje / FUNCTION_INDEX_NAME).write_text(json.dumps(d), encoding="utf-8")
        r = dizin_olc.indeks_denetle(proje, sonuc.functions_total)
        assert r["baslik_tutmuyor"] == 1 and r["h4_yolu_farkli_adres"] == 1
        assert r["indeks_bayt"] > 0 and r["sema"] == ca.SEMA
