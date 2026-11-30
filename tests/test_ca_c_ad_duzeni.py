"""ÇA-C: ``ad`` düzeni bayrak arkasında (tasarım §3, §6, §7, §9.3; KARARLAR A-39, A-44).

Bayrak ``binary_reconstruction.cikti_agaci_duzeni``: ``kume`` (öntanım; ÇA-B'nin ağacı bayt eşit) |
``ad`` (yol planı çekirdekten: dosya adı addan, dizin üst verinin yapısından). İçerik iki düzende
aynıdır, yalnız yol değişir; ``kume_yolu`` iki düzende de ``kume`` yoludur; plan kurulamazsa
kurulum ``kume``'ye düşer ve dizin bunu ``dusus_nedeni`` ile söyler.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction import cikti_agaci as ca
from karadul.reconstruction.c_project_builder import FUNCTION_INDEX_NAME, CProjectBuilder


def _birim(ad: str, adres: str, satir: int = 12) -> str:
    """Ham döküm birimi: ``// Address:`` başlığı + ``ad`` adlı tanım (c_namer'ın yazdığı ad)."""
    return (f"// Function: {ad}\n// Address:  {adres}\n\n"
            f"void {ad}(void)\n{{\n" + f"  adim_{adres}();\n" * satir + "}\n")


def _kucuk(ad: str, adres: str) -> str:
    return f"// Function: {ad}\n// Address:  {adres}\nvoid {ad}(void) {{}}\n"


class _Alan:
    def __init__(self, kok: Path) -> None:
        self._kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self._kok / ad


def _json_yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri, ensure_ascii=False), encoding="utf-8")


def _yapilandirma(duzen):
    if duzen is None:
        return None
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(cikti_agaci_duzeni=duzen))


# Yapay çalışma alanı: c_namer'ın iki kesin adı (biri küçük işlev), Go üst veri kararı (üç),
# doğrulanmamış bir ad, adsız işlevler, giriş noktası.
ORNEK_BIRIMLER = {
    "FUN_00101000": _birim("FUN_00101000", "00101000"),            # adsız, yerinde
    "FUN_00102000": _birim("kesin_ad", "00102000"),                # C kesin ad -> kume_ad
    "FUN_00103000": _birim("runtime_gcStart", "00103000"),         # Go -> go/standart/runtime
    "FUN_00104000": _birim("runtime_main", "00104000"),            # Go, gövde kurucunun adı
    "FUN_00105000": _birim("supheli_ad", "00105000"),              # doğrulanmadı -> yerinde
    "FUN_00109000": _kucuk("kucuk_ad", "00109000"),                # küçük + kesin ad -> çıkar
    "FUN_0010a000": _kucuk("FUN_0010a000", "0010a000"),            # küçük, adsız -> birleşik
    "entry": _birim("entry", "00108000"),                          # giriş -> main.c
}


def _koken(ws: Path) -> None:
    rec = ws / "reconstructed"
    kesin = {"label": "kesin", "confidence": 0.95, "strategy": "ks1",
             "ks1": {"satirlar": ["func_kalibi"]}}
    _json_yaz(rec / "src" / "naming_map.json", {"global": {
        "FUN_00102000": "kesin_ad", "FUN_00109000": "kucuk_ad", "FUN_00105000": "supheli_ad"}})
    _json_yaz(rec / "src" / "naming_provenance.json", {
        "global": {
            "FUN_00102000": dict(kesin, new_name="kesin_ad"),
            "FUN_00109000": dict(kesin, new_name="kucuk_ad"),
            "FUN_00105000": {"new_name": "supheli_ad", "label": "doğrulanmadı",
                             "confidence": 0.99}},
        "name_merger": {"decisions": {
            "FUN_00103000": {"label": "üst veriden", "applied_name": "runtime_gcStart",
                             "confidence": 0.9999, "ust_veri_kanali": "go_pclntab",
                             "ozgun_ad": "runtime.gcStart", "adres": "0x103000"},
            "FUN_00104000": {"label": "üst veriden", "applied_name": "runtime_main",
                             "confidence": 0.9999, "ust_veri_kanali": "go_pclntab",
                             "ozgun_ad": "runtime.main", "adres": "0x104000"}}}})


def _kur(kok: Path, duzen, birimler=None, cikti: str = "proje"):
    kaynak = kok / "kaynak"
    for ad, icerik in (birimler or ORNEK_BIRIMLER).items():
        yol = kaynak / f"{ad}.c"
        yol.parent.mkdir(parents=True, exist_ok=True)
        yol.write_text(icerik)
    sonuc = CProjectBuilder(_yapilandirma(duzen)).build(kaynak, kok / cikti, workspace=_Alan(kok))
    return sonuc, kok / cikti


def _dizin(proje: Path) -> dict:
    return json.loads((proje / FUNCTION_INDEX_NAME).read_text(encoding="utf-8"))


def _kayit(dizin: dict, adres: str) -> dict:
    (k,) = [k for k in dizin["fonksiyonlar"] if k["adres"] == adres]
    return k


# Proje kökünün mutlak yolunu taşıyan dosyalar (farklı çıktı dizinlerinde doğal olarak farklı).
MUTLAK_YOLLU = {"compile_commands.json", ".vscode/c_cpp_properties.json"}


def _agac(proje: Path) -> dict[str, bytes]:
    return {p.relative_to(proje).as_posix(): p.read_bytes()
            for p in sorted(proje.rglob("*"))
            if p.is_file() and p.relative_to(proje).as_posix() not in MUTLAK_YOLLU}


def _icerik_ozeti(proje: Path) -> dict[str, str]:
    """Adres -> dosyanın sha256'sı (tasarım §7: adrese göre içerik özeti)."""
    return {k["adres"]: hashlib.sha256((proje / k["dosya"]).read_bytes()).hexdigest()
            for k in _dizin(proje)["fonksiyonlar"] if k.get("dosya")}


@pytest.fixture()
def alan(tmp_path: Path) -> Path:
    _koken(tmp_path)
    return tmp_path


# ---------------------------------------------------------------------------
# 1. Bayrak: öntanım `kume`, bilinmeyen değer
# ---------------------------------------------------------------------------

class TestBayrak:
    def test_bayrak_yok_ya_da_kume_ayni_agac(self, alan):
        _, p_yok = _kur(alan, None, cikti="yok")
        _, p_alansiz = _kur(alan, "kume", cikti="kume")
        alansiz = CProjectBuilder(SimpleNamespace(binary_reconstruction=SimpleNamespace()))
        alansiz.build(alan / "kaynak", alan / "bos", workspace=_Alan(alan))
        assert _agac(p_yok) == _agac(p_alansiz) == _agac(alan / "bos")
        d = _dizin(p_yok)
        assert d["duzen"] == ca.DUZEN_KUME and "dusus_nedeni" not in d
        assert "birlesik_dosyadan_cikan" not in d["sayim"]

    def test_bilinmeyen_deger_kume_ve_hata_kaydi(self, alan):
        sonuc, proje = _kur(alan, "adres", cikti="x")
        _, kume = _kur(alan, "kume", cikti="k")
        assert sonuc.success
        assert any("bilinmeyen_duzen" in e for e in sonuc.errors), sonuc.errors
        d = _dizin(proje)
        assert d["duzen"] == ca.DUZEN_KUME and d["dusus_nedeni"] == "bilinmeyen_duzen:'adres'"
        assert list(d)[:3] == ["sema", "duzen", "dusus_nedeni"]
        agac, kume_agac = _agac(proje), _agac(kume)
        assert {k for k in agac if k != FUNCTION_INDEX_NAME} == set(kume_agac) - {FUNCTION_INDEX_NAME}
        assert all(agac[k] == kume_agac[k] for k in agac if k != FUNCTION_INDEX_NAME)


# ---------------------------------------------------------------------------
# 2. `ad` düzeni: yol, içerik, dizin
# ---------------------------------------------------------------------------

class TestAdDuzeni:
    def test_yollar_cekirdegin_plani(self, alan):
        sonuc, proje = _kur(alan, "ad")
        assert sonuc.success, sonuc.errors
        assert sonuc.functions_placed == sonuc.functions_total == len(ORNEK_BIRIMLER)
        d = _dizin(proje)
        assert d["duzen"] == ca.DUZEN_AD and "dusus_nedeni" not in d
        beklenen = {
            "00101000": "src/subsystem_misc/FUN_00101000.c",
            "00102000": "src/subsystem_misc/kesin_ad.c",
            "00103000": "src/go/standart/runtime/gcStart.c",
            "00104000": "src/go/standart/runtime/main_104000.c",      # kurucu adı: adres eki
            "00105000": "src/subsystem_misc/FUN_00105000.c",
            "00108000": "src/main.c",
            "00109000": "src/subsystem_misc/kucuk_ad.c",
            "0010a000": "src/subsystem_misc/thunks_and_stubs.c",
        }
        assert {k["adres"]: k["dosya"] for k in d["fonksiyonlar"]} == beklenen
        for adres, yol in beklenen.items():
            assert f"// Address:  {adres}\n" in (proje / yol).read_text()
        # kume_yolu iki düzende de kume yolu (hüküm 5); çakışma eki sayısal adres (hüküm 6)
        assert _kayit(d, "00103000")["kume_yolu"] == "src/subsystem_misc/FUN_00103000.c"
        assert _kayit(d, "00109000")["kume_yolu"] == "src/subsystem_misc/thunks_and_stubs.c"
        assert _kayit(d, "00104000")["donusum"] == [ca.DONUSUM_KURUCU_ADI]
        # içe koyulmayan yol yok: diskteki kaynaklar = dizindeki dosyalar
        disk = sorted(p.relative_to(proje).as_posix() for p in (proje / "src").rglob("*.c"))
        assert disk == sorted(set(beklenen.values()))

    def test_icerik_degismez_yalniz_yol(self, alan):
        _, kume = _kur(alan, "kume", cikti="k")
        _, ad = _kur(alan, "ad", cikti="a")
        ik, ia = _icerik_ozeti(kume), _icerik_ozeti(ad)
        # Tek istisna: içinden işlev çekilen birleşik dosya (dosya düzeyinde)
        farkli = sorted(a for a in ik if ik[a] != ia[a])
        assert farkli == ["00109000", "0010a000"]
        # çekilen birimin dosyası birimin kendisi; kalan birleşik dosyada yalnız adsız küçük işlev
        assert (ad / "src/subsystem_misc/kucuk_ad.c").read_text() == ORNEK_BIRIMLER["FUN_00109000"]
        kalan = (ad / "src/subsystem_misc/thunks_and_stubs.c").read_text()
        assert "kucuk_ad" not in kalan and "FUN_0010a000" in kalan
        for adres in ik:
            if adres not in farkli:
                assert ik[adres] == ia[adres]

    def test_birlesik_dosyadan_cikan_sayilir(self, alan):
        sonuc, proje = _kur(alan, "ad")
        d = _dizin(proje)
        assert d["sayim"]["birlesik_dosyadan_cikan"] == 1
        assert _kayit(d, "00109000")["birlesik"] is True
        assert sonuc.functions_merged == 1                 # kume'de 2

    def test_belirlenimci_girdi_sirasindan_bagimsiz(self, alan):
        _, p1 = _kur(alan, "ad", cikti="a")
        (alan / "kaynak").rename(alan / "eski")
        _, p2 = _kur(alan, "ad", birimler=dict(reversed(list(ORNEK_BIRIMLER.items()))), cikti="b")
        assert _agac(p1) == _agac(p2)

    def test_derleme_dosyalari_yeni_yollari_listeler(self, alan):
        _, kume = _kur(alan, "kume", cikti="k")
        _, ad = _kur(alan, "ad", cikti="a")
        cc = json.loads((ad / "compile_commands.json").read_text())
        disk = sorted(p.relative_to(ad).as_posix() for p in (ad / "src").rglob("*.c"))
        assert sorted(e["file"] for e in cc) == disk
        assert "src/go/standart/runtime/gcStart.c" in disk
        for ad_ in ("Makefile", "CMakeLists.txt"):
            assert (kume / ad_).read_bytes() == (ad / ad_).read_bytes()


# ---------------------------------------------------------------------------
# 3. Dizin başına başlık, harita, README (hüküm 9, 10)
# ---------------------------------------------------------------------------

class TestBaslikHaritaReadme:
    def test_dizin_basina_baslik(self, alan):
        _, proje = _kur(alan, "ad")
        basliklar = sorted(p.name for p in (proje / "include").glob("*.h"))
        assert basliklar == ["go__standart__runtime.h", "subsystem_misc.h", "types.h"]
        go = (proje / "include" / "go__standart__runtime.h").read_text()
        assert "#ifndef _SUBSYSTEM_GO__STANDART__RUNTIME_H_" in go   # başlığın dosya adından
        assert "// Forward declarations for directory: src/go/standart/runtime" in go
        assert "void runtime_gcStart(void);  // @00103000" in go
        assert "void runtime_main(void);  // @00104000" in go
        misc = (proje / "include" / "subsystem_misc.h").read_text()
        assert "// Forward declarations for subsystem: misc" in misc
        assert "void kesin_ad(void);" in misc and "runtime_gcStart" not in misc
        # hiçbir kaynak başlık içermez (bugünkü gibi)
        for p in (proje / "src").rglob("*.c"):
            assert "subsystem_" not in p.read_text() and "go__" not in p.read_text()

    def test_koruma_makrosu_tanimlayici_ve_baslik_adi_cakismasi(self):
        b = CProjectBuilder(None)
        yollar = {"u1": "src/go/kendi/example.com/a__b/f.c", "u2": "src/go/kendi/example.com/a/b/g.c",
                  "u3": "src/subsystem_misc/x.c", "u4": "src/main.c"}
        cikti = b._directory_headers(yollar)
        adlar = [c[0] for c in cikti]
        assert "subsystem_misc.h" in adlar and len(adlar) == 3       # src kökü başlık almaz
        cakisan = [c for c in cikti if c[0].startswith("go__kendi__example.com__a__b")]
        assert len(cakisan) == 2 and len({c[0] for c in cakisan}) == 2
        for ad_, _etiket, _dizin, _ in cakisan:
            assert ad_.endswith(".h") and "-" in ad_                 # ikisi de ek aldı
        metin = b._build_subsystem_header("go/kendi/example.com/a-b", [], {}, directory="src/x")
        assert "#ifndef _SUBSYSTEM_GO_KENDI_EXAMPLE_COM_A_B_H_" in metin

    def test_harita_ve_readme_dizinden(self, alan):
        _, proje = _kur(alan, "ad")
        harita = (proje / "analysis" / "subsystem_map.md").read_text()
        assert "## src/go/standart/runtime (2 functions)" in harita
        assert "- `runtime_gcStart`" in harita
        assert "| src/go/standart/runtime | 2 | 2 | go_paket 2 |" in harita
        readme = (proje / "README.md").read_text()
        assert "## Layout" in readme and "Layout: `ad`" in readme
        assert "- **Functions moved from the default layout:** 4" in readme
        assert "go/<class>/<package>/" in readme and "objc/<Class>/" not in readme

    def test_tasinan_yoksa_metinler_kume_ile_ayni(self, tmp_path):
        birimler = {k: v for k, v in ORNEK_BIRIMLER.items()}
        _, kume = _kur(tmp_path, "kume", birimler, cikti="k")     # köken kaydı yok: ad yok
        _, ad = _kur(tmp_path, "ad", birimler, cikti="a")
        a1, a2 = _agac(kume), _agac(ad)
        assert set(a1) == set(a2)
        farkli = sorted(k for k in a1 if a1[k] != a2[k])
        assert farkli == [FUNCTION_INDEX_NAME]
        assert _dizin(ad)["sayim"]["yolu_degisen"] == 0

    def test_bos_kalan_kume_dizini_acilmaz(self, alan):
        birimler = {"FUN_00103000": ORNEK_BIRIMLER["FUN_00103000"], "entry": ORNEK_BIRIMLER["entry"]}
        sonuc, proje = _kur(alan, "ad", birimler)
        assert sonuc.success, sonuc.errors
        assert not (proje / "src" / "subsystem_misc").exists()
        assert not (proje / "include" / "subsystem_misc.h").exists()
        assert sonuc.subsystems_found == 0
        readme = (proje / "README.md").read_text()
        assert "- **Subsystems detected:** 0" in readme and "- `misc`" not in readme


# ---------------------------------------------------------------------------
# 4. Düşüş (hüküm 7)
# ---------------------------------------------------------------------------

class TestDusus:
    def test_cekirdek_hata_verirse_kume_duzeni(self, alan, monkeypatch):
        gercek = ca.dizin_kur

        def bozuk(*args, **kwargs):
            if kwargs.get("duzen") == ca.DUZEN_AD:
                raise RuntimeError("yapay çekirdek hatası")
            return gercek(*args, **kwargs)

        monkeypatch.setattr(ca, "dizin_kur", bozuk)
        sonuc, proje = _kur(alan, "ad", cikti="a")
        monkeypatch.setattr(ca, "dizin_kur", gercek)
        _, kume = _kur(alan, "kume", cikti="k")
        assert sonuc.success and sonuc.functions_missing == 0
        assert any("kume düzenine düşüldü" in e and "yapay çekirdek hatası" in e
                   for e in sonuc.errors), sonuc.errors
        d = _dizin(proje)
        assert d["duzen"] == ca.DUZEN_KUME
        assert d["dusus_nedeni"].startswith("ad_plani_kurulamadi:RuntimeError")
        a, k = _agac(proje), _agac(kume)
        assert {x: v for x, v in a.items() if x != FUNCTION_INDEX_NAME} == {
            x: v for x, v in k.items() if x != FUNCTION_INDEX_NAME}

    def test_cekirdegin_gormedigi_cakisma_kume_duzeni(self, alan):
        # Adressiz birim `kesin_ad` (çekirdek göremez: anahtar adres) `kume` düzeninde
        # src/subsystem_misc/kesin_ad.c'de; FUN_00102000'ın addan türemiş yolu oraya iner.
        birimler = dict(ORNEK_BIRIMLER)
        birimler["kesin_ad"] = "void kesin_ad2(void)\n{\n" + "  x();\n" * 12 + "}\n"
        sonuc, proje = _kur(alan, "ad", birimler)
        assert sonuc.success, sonuc.errors
        d = _dizin(proje)
        assert d["duzen"] == ca.DUZEN_KUME and "ValueError" in d["dusus_nedeni"]
        assert _kayit(d, "00102000")["dosya"] == "src/subsystem_misc/FUN_00102000.c"
        assert (proje / "src/subsystem_misc/kesin_ad.c").read_text() == birimler["kesin_ad"]
        assert not (proje / "src" / "go").exists()


class TestTasinanBirimDenetimi:
    def test_tasinabilir_olmayan_yol(self):
        dizin = {"fonksiyonlar": [{"birim": "u", "dosya": "src/go/a b/x.c", "kume_yolu": "src/k/u.c"}]}
        with pytest.raises(ValueError, match="taşınabilir"):
            CProjectBuilder._moved_units(dizin, {"u": "src/k/u.c"})

    def test_kume_yolu_uyusmazsa(self):
        dizin = {"fonksiyonlar": [{"birim": "u", "dosya": "src/go/x.c", "kume_yolu": "src/a/u.c"}]}
        with pytest.raises(ValueError, match="kume_yolu"):
            CProjectBuilder._moved_units(dizin, {"u": "src/k/u.c"})

    def test_dosya_dizin_cakismasi_ve_harf(self):
        dizin = {"fonksiyonlar": [{"birim": "u", "dosya": "src/go/X/x.c", "kume_yolu": "src/k/u.c"}]}
        with pytest.raises(ValueError, match="dizin"):
            CProjectBuilder._moved_units(dizin, {"u": "src/k/u.c", "v": "src/go/x/y.c"})

    def test_yolu_degismeyen_tasinmaz(self):
        dizin = {"fonksiyonlar": [{"birim": "u", "dosya": "src/k/u.c", "kume_yolu": "src/k/u.c"},
                                  {"birim": None, "dosya": None}]}
        assert CProjectBuilder._moved_units(dizin, {"u": "src/k/u.c"}) == {}
