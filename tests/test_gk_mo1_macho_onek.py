"""GK-MÖ1: Mach-O çıktısında içe aktarılan adın C adıyla yazılması (`_free` → `free`).

Kural: docs/arge/2026-11-19_mythos/gerikurma/GK-MO1_on_kayit.md §2. Yalnız Mach-O; yalnız içe aktarım
tablosundaki (`symbols.json`, `U`) `_X`; çakışmada dönüşüm yok; yorum / dizgi / üye / etiket değişmez.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from karadul.reconstruction import c_project_builder as cpb
from karadul.reconstruction.c_project_builder import (
    FUNCTION_INDEX_NAME,
    IMPORT_CONFLICT_CODE_NAME,
    IMPORT_CONFLICT_NO_C_NAME,
    IMPORT_CONFLICT_RESERVED,
    INDEX_C_NAME_FIELD,
    INDEX_IMPORT_RENAME_COUNT,
    CProjectBuilder,
    code_identifiers,
    import_symbols,
    plan_import_renames,
    rename_identifiers,
)
from karadul.reconstruction.gerikurma import imza_tablosu

MACHO = imza_tablosu.BICIM_MACHO
ELF = imza_tablosu.BICIM_ELF
MACHO_BICIMI = "Mac OS X Mach-O"
ELF_BICIMI = "Executable and Linking Format (ELF)"


def _adlar(metin: str) -> list[str]:
    return [ad for ad, _b, _s in code_identifiers(metin)]


# ---------------------------------------------------------------------------
# 1. Kod belirteci
# ---------------------------------------------------------------------------

class TestKodBelirteci:
    def test_yorum_dizgi_onislemci_uye_ve_etiket_belirtec_degil(self):
        metin = ('// Function: _free\n#include "_free.h"\n/* _free */\n'
                 'void f(struct _free *p) { p->_free = 1; q._free = 2; _free("_free"); }\n')
        adlar = _adlar(metin)
        assert adlar.count("_free") == 1          # yalnız çağrı
        assert "struct" in adlar and "p" in adlar

    def test_ok_isareti_ile_cikarma_ayrilir(self):
        # `a - >` değil `->`: yalnız bitişik `->` üye erişimidir; `a > _x` karşılaştırması belirteçtir
        assert _adlar("int g(int a) { return a > _x; }").count("_x") == 1
        assert _adlar("int g(S *a) { return a->_x; }").count("_x") == 0

    def test_etiket_yalniz_hemen_sonraki_ad(self):
        # `struct S _x` : `S` etikettir, `_x` değişkendir
        assert _adlar("struct S _x;") == ["struct", "_x"]


# ---------------------------------------------------------------------------
# 2. İçe aktarım tablosu
# ---------------------------------------------------------------------------

class TestIceAktarimTablosu:
    def test_yalniz_U_turu(self):
        s = {"symbols": [{"name": "_free", "type": "U"}, {"name": "__mh_execute_header", "type": "T"},
                         {"name": "_x", "type": "w"}, {"name": "", "type": "U"}, {"type": "U"}, "bozuk"]}
        assert import_symbols(s) == frozenset({"_free"})

    def test_liste_bicimi_ve_bozuk_girdi(self):
        assert import_symbols([{"name": "_free", "type": "U"}]) == frozenset({"_free"})
        assert import_symbols(None) == frozenset()
        assert import_symbols({"symbols": "x"}) == frozenset()


# ---------------------------------------------------------------------------
# 3. Plan (saf kural)
# ---------------------------------------------------------------------------

MO1_BIRIMLER = {
    "a": "void a(void) { _free(p); _strlen(s); }",
    "b": "void b(void) { _helper(); }",
}


class TestPlan:
    def test_macho_ice_aktarim_c_adina(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free", "_strlen"}), MACHO, frozenset())
        assert p.renames == {"_free": "free", "_strlen": "strlen"}
        assert p.conflicts == {}

    @pytest.mark.parametrize("bicim", [ELF, None, "pe"])
    def test_macho_degilse_plan_bos(self, bicim):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free", "_strlen"}), bicim, frozenset())
        assert p.renames == {} and p.conflicts == {}

    def test_tablo_bossa_plan_bos(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset(), MACHO, frozenset())
        assert p.renames == {} and p.conflicts == {}

    def test_tabloda_olmayan_programin_kendi_adi_degismez(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free"}), MACHO, frozenset())
        assert "_helper" not in p.renames and p.renames == {"_free": "free"}

    def test_kodda_gecmeyen_tablo_adi_planda_yok(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free", "_abort"}), MACHO, frozenset())
        assert "_abort" not in p.renames and "_abort" not in p.conflicts

    def test_cakisma_kodda_ad(self):
        birimler = {**MO1_BIRIMLER, "c": "void c(void) { int free = 0; _free(&free); }"}
        p = plan_import_renames(birimler, frozenset({"_free", "_strlen"}), MACHO, frozenset())
        assert p.conflicts == {"_free": IMPORT_CONFLICT_CODE_NAME}
        assert p.renames == {"_strlen": "strlen"}

    def test_cakisma_ayrilmis_ad(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free", "_strlen"}), MACHO, frozenset({"strlen"}))
        assert p.conflicts == {"_strlen": IMPORT_CONFLICT_RESERVED}
        assert p.renames == {"_free": "free"}

    def test_cakisma_ghidra_islev_adi(self):
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free"}), MACHO, frozenset(), frozenset({"free"}))
        assert p.conflicts == {"_free": IMPORT_CONFLICT_RESERVED} and p.renames == {}

    def test_c_adi_vermeyen_ad(self):
        # Mach-O'da `_` ile başlamayan simge C simgesi değildir (`c_adi` None)
        birimler = {"a": "void a(void) { odd(); }"}
        p = plan_import_renames(birimler, frozenset({"odd"}), MACHO, frozenset())
        assert p.conflicts == {"odd": IMPORT_CONFLICT_NO_C_NAME} and p.renames == {}

    def test_zincir_birlikte_donusur(self):
        # C `exit` → `_exit`, C `_exit` → `__exit`: ikisi aynı anda dönüşür (hedef `_exit` serbest kalır)
        birimler = {"a": "void a(void) { _exit(1); __exit(2); }"}
        p = plan_import_renames(birimler, frozenset({"_exit", "__exit"}), MACHO, frozenset())
        assert p.renames == {"_exit": "exit", "__exit": "_exit"}

    def test_zincir_sabit_noktada_duser(self):
        # `_exit` düşerse (hedef `exit` ayrılmış) `_exit` kodda kalır: `__exit`'in hedefi çakışır
        birimler = {"a": "void a(void) { _exit(1); __exit(2); }"}
        p = plan_import_renames(birimler, frozenset({"_exit", "__exit"}), MACHO, frozenset({"exit"}))
        assert p.renames == {}
        assert p.conflicts == {"_exit": IMPORT_CONFLICT_RESERVED, "__exit": IMPORT_CONFLICT_CODE_NAME}

    def test_sabit_nokta_ikinci_tur(self):
        # 1. tur: `_a` → `a` kodda yerel ad: düşer; 2. tur: `_a` artık kalıyor, `__a` → `_a` de düşer
        birimler = {"f": "void f(void) { int a = 0; _a(a); __a(); }"}
        p = plan_import_renames(birimler, frozenset({"_a", "__a"}), MACHO, frozenset())
        assert p.renames == {}
        assert p.conflicts == {"_a": IMPORT_CONFLICT_CODE_NAME, "__a": IMPORT_CONFLICT_CODE_NAME}

    def test_c_adi_tek_tanim(self, monkeypatch):
        cagrilar = []

        def sahte(ad, bicim):
            cagrilar.append((ad, bicim))
            return "yeni_" + ad.lstrip("_")
        monkeypatch.setattr(imza_tablosu, "c_adi", sahte)
        p = plan_import_renames(MO1_BIRIMLER, frozenset({"_free"}), MACHO, frozenset())
        assert p.renames == {"_free": "yeni_free"}
        assert cagrilar == [("_free", MACHO)]


# ---------------------------------------------------------------------------
# 4. Metin dönüşümü
# ---------------------------------------------------------------------------

class TestDonusum:
    def test_yalniz_kod_belirteci_degisir(self):
        metin = ('// Function: _free\n// Address:  1000a7000\n'
                 'void _free(void *p)\n{\n  /* _free */ s->_free = 0; _free_ok(); _free(p); puts("_free");\n}\n')
        yeni = rename_identifiers(metin, {"_free": "free"})
        assert yeni == metin.replace("void _free(", "void free(").replace("; _free(p)", "; free(p)")

    def test_bos_plan_ayni_nesne(self):
        metin = "void a(void) { _free(p); }"
        assert rename_identifiers(metin, {}) is metin
        assert rename_identifiers(metin, {"_x": "x"}) == metin

    def test_satir_sayisi_degismez(self):
        metin = "void a(void)\n{\n  _free(p);\n  _free(q);\n}\n"
        yeni = rename_identifiers(metin, {"_free": "free"})
        assert yeni.count("\n") == metin.count("\n") and "_free" not in yeni


# ---------------------------------------------------------------------------
# 5. Kurucu (uçtan uca): Mach-O'da dönüşür, ELF'te bayt eşit
# ---------------------------------------------------------------------------

class _Alan:
    def __init__(self, kok: Path) -> None:
        self._kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self._kok / ad


def _json_yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri), encoding="utf-8")


TASLAK = ("// Function: _free\n// Address:  1000a7000\n\nvoid _free(void *p)\n{\n"
          "  (*(code *)PTR__free_1000f0000)(p);\n  return;\n}\n")
CAGIRAN = ("// Function: FUN_100001000\n// Address:  100001000\n\nvoid FUN_100001000(void *p)\n{\n"
           + "  _free(p);\n" * 12 + "  _sigaction(1);\n}\n")


def _kur(kok: Path, bicim_metni: str | None, semboller: list | None, cikti: str = "proje"):
    (kok / "kaynak").mkdir(parents=True, exist_ok=True)
    (kok / "kaynak" / "_free.c").write_text(TASLAK)
    (kok / "kaynak" / "FUN_100001000.c").write_text(CAGIRAN)
    statik = kok / "static"
    _json_yaz(statik / "ghidra_functions.json", {"functions": [
        {"name": "_free", "address": "1000a7000", "size": 12, "is_thunk": True},
        {"name": "FUN_100001000", "address": "100001000", "size": 64, "is_thunk": False}]})
    if bicim_metni is not None:
        _json_yaz(statik / "ghidra_combined_results.json", {"program_info": {
            "processor": "AARCH64", "address_size": 64, "executable_format": bicim_metni}})
    if semboller is not None:
        _json_yaz(statik / "symbols.json", {"symbols": semboller})
    # `sigaction` types.h'ta tip adı: `_sigaction` çakışır (ayrılmış ad)
    (kok / "reconstructed" / "typed").mkdir(parents=True, exist_ok=True)
    (kok / "reconstructed" / "typed" / "types.h").write_text("typedef struct sigaction sigaction;\n")
    sonuc = CProjectBuilder(None).build(kok / "kaynak", kok / cikti, workspace=_Alan(kok))
    return sonuc, kok / cikti


MO1_SEMBOLLER = [{"name": "_free", "type": "U"}, {"name": "_sigaction", "type": "U"},
             {"name": "__mh_execute_header", "type": "T"}]


def _metinler(proje: Path) -> dict[str, str]:
    return {p.relative_to(proje).as_posix(): p.read_text() for p in sorted(proje.rglob("*")) if p.is_file()}


class TestKurucu:
    def test_macho_cagri_taslak_ve_baslik_c_adiyla(self, tmp_path):
        sonuc, proje = _kur(tmp_path, MACHO_BICIMI, MO1_SEMBOLLER)
        assert sonuc.success, sonuc.errors
        m = _metinler(proje)
        kod = "".join(v for k, v in m.items() if k.endswith(".c"))
        assert "free(p);" in kod and "_free(p);" not in kod
        assert "void free(void *p)" in kod
        assert "// Function: _free\n" in kod                 # Ghidra adı başlıkta kalır
        assert "PTR__free_1000f0000" in kod                  # başka ad değişmez
        assert "_sigaction(1);" in kod                       # çakışan ad dönüşmez
        assert "free(void *p);" in m["include/import_thunks.h"]
        assert "_free" not in m["include/import_thunks.h"].split("// Forward")[1].split("@")[0]

    def test_macho_dizin_kaydi(self, tmp_path):
        _sonuc, proje = _kur(tmp_path, MACHO_BICIMI, MO1_SEMBOLLER)
        d = json.loads((proje / FUNCTION_INDEX_NAME).read_text(encoding="utf-8"))
        (taslak,) = [k for k in d["fonksiyonlar"] if k["adres"] == "1000a7000"]
        assert taslak["birim"] == "_free" and taslak[INDEX_C_NAME_FIELD] == "free"
        (cagiran,) = [k for k in d["fonksiyonlar"] if k["adres"] == "100001000"]
        assert INDEX_C_NAME_FIELD not in cagiran
        assert d["sayim"][INDEX_IMPORT_RENAME_COUNT] == {
            "c_adiyla_yazilan": 1, "cakisan": 1, "cakisma_nedeni": {IMPORT_CONFLICT_RESERVED: 1}}

    @pytest.mark.parametrize("bicim_metni", [ELF_BICIMI, None])
    def test_macho_degilse_bayt_esit(self, tmp_path, bicim_metni):
        _s1, proje1 = _kur(tmp_path / "a", bicim_metni, MO1_SEMBOLLER)
        _s2, proje2 = _kur(tmp_path / "b", bicim_metni, None)
        m1, m2 = _metinler(proje1), _metinler(proje2)
        yol = str(tmp_path / "a")
        m1 = {k: v.replace(yol, "<K>") for k, v in m1.items()}
        m2 = {k: v.replace(str(tmp_path / "b"), "<K>") for k, v in m2.items()}
        assert m1 == m2
        assert "_free(p);" in "".join(m1.values())
        d = json.loads(m1[FUNCTION_INDEX_NAME])
        assert INDEX_IMPORT_RENAME_COUNT not in d["sayim"]

    def test_symbols_yoksa_macho_da_degismez(self, tmp_path):
        _s, proje = _kur(tmp_path, MACHO_BICIMI, None)
        kod = "".join(v for k, v in _metinler(proje).items() if k.endswith(".c"))
        assert "_free(p);" in kod and "void _free(" in kod
        d = json.loads((proje / FUNCTION_INDEX_NAME).read_text(encoding="utf-8"))
        assert INDEX_IMPORT_RENAME_COUNT not in d["sayim"]

    def test_tablo_disi_sembol_turu_donusmez(self, tmp_path):
        _s, proje = _kur(tmp_path, MACHO_BICIMI, [{"name": "_free", "type": "T"}])
        kod = "".join(v for k, v in _metinler(proje).items() if k.endswith(".c"))
        assert "_free(p);" in kod

    def test_types_h_bir_kez_kurulur(self, tmp_path, monkeypatch):
        sayac = []
        asil = CProjectBuilder._build_types_h

        def say(self, *a, **k):
            sayac.append(1)
            return asil(self, *a, **k)
        monkeypatch.setattr(CProjectBuilder, "_build_types_h", say)
        _s, proje = _kur(tmp_path, MACHO_BICIMI, MO1_SEMBOLLER)
        assert len(sayac) == 1
        assert "typedef struct sigaction sigaction;" in (proje / "include" / "types.h").read_text()


def test_modul_sabitleri():
    assert cpb._IMPORT_SYMBOL_TYPE == "U"
    assert cpb._SYMBOLS_JSON_CANDIDATES == ("symbols.json",)
