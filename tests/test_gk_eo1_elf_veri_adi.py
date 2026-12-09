"""GK-EÖ1: ELF çıktısında `_` önekli içe aktarılan veri adının C adıyla yazılması (`_stderr` → `stderr`).

Kural: docs/arge/2026-11-19_mythos/gerikurma/GK-EO1_on_kayit.md §2. Yalnız ELF; yalnız içe aktarım
tablosunda (`symbols.json`, `U`) olup Ghidra'nın işlev adı olmayan `X` (veri); `_X` programın kendi adıysa,
`X` ayrılmış adsa ya da kodda `&X` dışında geçiyorsa dönüşüm yok. Bayrak arkasında
(`binary_reconstruction.elf_ice_veri_adi`; öntanım / alan yokken kapalı, çıktı bayt eşit).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction import c_project_builder as cpb
from karadul.reconstruction.c_project_builder import (
    ELF_DATA_NAME_C,
    ELF_DATA_NAME_OFF,
    ELF_DATA_NAME_SETTING,
    FORMAT_ELF,
    FUNCTION_INDEX_NAME,
    IMPORT_CONFLICT_PLAIN_USE,
    IMPORT_CONFLICT_PROGRAM_NAME,
    IMPORT_CONFLICT_RESERVED,
    INDEX_ELF_DATA_RENAME_COUNT,
    INDEX_IMPORT_RENAME_COUNT,
    CProjectBuilder,
    elf_import_data_names,
    plan_elf_data_renames,
)
from karadul.reconstruction.gerikurma import imza_tablosu

ELF_BICIMI = "Executable and Linking Format (ELF)"
MACHO_BICIMI = "Mac OS X Mach-O"

ICE = frozenset({"stderr", "stdout", "__stack_chk_guard", "fileno", "optind"})
VERI = frozenset({"stderr", "stdout", "__stack_chk_guard", "optind"})


def _plan(metin: str, *, ice=ICE, veri=VERI, bicim=FORMAT_ELF, ayrilmis=frozenset(), program=frozenset()):
    return plan_elf_data_renames({"u": metin}, ice, veri, bicim, ayrilmis, program)


# ---------------------------------------------------------------------------
# 1. Plan (saf)
# ---------------------------------------------------------------------------

class TestPlan:
    def test_ice_aktarilan_veri_c_adina(self):
        p = _plan("void f(void) { fwrite(s, 1, 2, _stderr); g = ___stack_chk_guard; }")
        assert p.renames == {"_stderr": "stderr", "___stack_chk_guard": "__stack_chk_guard"}
        assert p.conflicts == {}

    def test_adres_kullanimi_ayni_nesne(self):
        # Ghidra aynı nesnenin adresini `&X`, değerini `_X` diye yazar: `&X` çakışma değildir
        p = _plan("void f(void) { p = &stderr; h(_stderr); q = & __stack_chk_guard; r = ___stack_chk_guard; }")
        assert p.renames == {"_stderr": "stderr", "___stack_chk_guard": "__stack_chk_guard"}

    @pytest.mark.parametrize("bicim", [imza_tablosu.BICIM_MACHO, None, "pe"])
    def test_elf_degilse_plan_bos(self, bicim):
        p = _plan("void f(void) { h(_stderr); }", bicim=bicim)
        assert p.renames == {} and p.conflicts == {}

    def test_veri_kumesi_bossa_plan_bos(self):
        p = _plan("void f(void) { h(_stderr); }", veri=frozenset())
        assert p.renames == {} and p.conflicts == {}

    def test_tabloda_olmayan_veri_adi_donusmez(self):
        p = _plan("void f(void) { h(_stderr); }", ice=frozenset({"stdout"}))
        assert p.renames == {} and p.conflicts == {}

    def test_ice_aktarilan_islev_donusmez(self):
        # `fileno` tabloda ama işlev (veri kümesinde yok): `_fileno` olduğu gibi kalır
        p = _plan("void f(void) { k = _fileno; h(_stderr); }")
        assert p.renames == {"_stderr": "stderr"}

    def test_onekli_ad_programin_kendi_adi(self):
        # yerel `_stdout` statik değişkeni (simge tablosunda / Ghidra'nın veri adı): dokunulmaz
        p = _plan("void f(void) { h(_stdout); h(_stderr); }", program=frozenset({"_stdout"}))
        assert p.renames == {"_stderr": "stderr"}
        assert p.conflicts == {"_stdout": IMPORT_CONFLICT_PROGRAM_NAME}

    def test_onekli_ad_tablonun_kendisi(self):
        p = _plan("void f(void) { h(_stderr); }", ice=ICE | {"_stderr"})
        assert p.conflicts == {"_stderr": IMPORT_CONFLICT_PROGRAM_NAME} and p.renames == {}

    def test_ayrilmis_ad(self):
        p = _plan("void f(void) { h(_stderr); h(_stdout); }", ayrilmis=frozenset({"stdout"}))
        assert p.renames == {"_stderr": "stderr"}
        assert p.conflicts == {"_stdout": IMPORT_CONFLICT_RESERVED}

    @pytest.mark.parametrize("kullanim", [
        "int stderr = 0;", "x = stderr;", "x = a && stderr;", "y = *stderr;", "g(stderr);",
    ])
    def test_adres_disi_kullanim_cakisir(self, kullanim):
        p = _plan("void f(void) { h(_stderr); " + kullanim + " h(_stdout); }")
        assert p.renames == {"_stdout": "stdout"}
        assert p.conflicts == {"_stderr": IMPORT_CONFLICT_PLAIN_USE}

    def test_yalniz_tek_alt_cizgi_soyulur(self):
        # `__stderr` → `_stderr` olurdu; `_stderr` veri değil: dönüşüm yok (`stderr`'e iki alt çizgi soyulmaz)
        p = _plan("void f(void) { h(__stderr); }")
        assert p.renames == {} and p.conflicts == {}

    def test_yorum_dizgi_uye_plan_disi(self):
        p = _plan('void f(S *p) { /* _stderr */ puts("_stderr"); p->_stdout = 1; }')
        assert p.renames == {} and p.conflicts == {}

    def test_kodda_gecmeyen_veri_planda_yok(self):
        p = _plan("void f(void) { h(_stderr); }")
        assert set(p.renames) == {"_stderr"}


def test_veri_adlari_islev_adlarini_dislar():
    assert elf_import_data_names(ICE, frozenset({"fileno", "main"})) == ICE - {"fileno"}


def test_bicim_sabiti_tek_tanimla_esit():
    assert FORMAT_ELF == imza_tablosu.BICIM_ELF
    assert imza_tablosu.bicim_oku(ELF_BICIMI) == FORMAT_ELF


def test_metin_donusumu_satir_sayisini_korur():
    metin = "void f(void)\n{\n  fwrite(s,1,2,_stderr); // _stderr\n  p = &stderr;\n}\n"
    p = plan_elf_data_renames({"u": metin}, ICE, VERI, FORMAT_ELF, frozenset())
    yeni = cpb.rename_identifiers(metin, p.renames)
    assert yeni == "void f(void)\n{\n  fwrite(s,1,2,stderr); // _stderr\n  p = &stderr;\n}\n"


# ---------------------------------------------------------------------------
# 2. Kurucu (uçtan uca): bayrak kapalıyken bayt eşit, açıkken ELF'te dönüşür
# ---------------------------------------------------------------------------

class _Alan:
    def __init__(self, kok: Path) -> None:
        self._kok = kok

    def get_stage_dir(self, ad: str) -> Path:
        return self._kok / ad


def _json_yaz(yol: Path, veri) -> None:
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(json.dumps(veri), encoding="utf-8")


EO1_BIRIM = ("// Function: FUN_00101000\n// Address:  00101000\n\nvoid FUN_00101000(long x)\n{\n"
         "  long local_8 = ___stack_chk_guard;\n"
         "  fwrite(\"_stderr\",1,8,_stderr); /* _stderr */\n"
         "  pcVar = &stderr;\n  _fileno = x;\n  g = _program_static;\n"
         "  if (local_8 - ___stack_chk_guard != 0) __stack_chk_fail(&__stack_chk_guard);\n}\n")
EO1_TASLAK = ("// Function: fwrite\n// Address:  00100800\n\nvoid fwrite(void)\n{\n"
          "  (*(code *)PTR_fwrite_00120000)();\n  return;\n}\n")
EO1_SEMBOLLER = [{"name": "fwrite", "type": "U"}, {"name": "stderr", "type": "U"},
             {"name": "__stack_chk_guard", "type": "U"}, {"name": "__stack_chk_fail", "type": "U"},
             {"name": "fileno", "type": "U"}, {"name": "program_static", "type": "U"}]


def _kur(kok: Path, ayar, bicim_metni: str = ELF_BICIMI, veri_dokumu: bool = True):
    (kok / "kaynak").mkdir(parents=True, exist_ok=True)
    (kok / "kaynak" / "FUN_00101000.c").write_text(EO1_BIRIM)
    (kok / "kaynak" / "fwrite.c").write_text(EO1_TASLAK)
    statik = kok / "static"
    _json_yaz(statik / "ghidra_functions.json", {"functions": [
        {"name": "fwrite", "address": "00100800", "size": 12, "is_thunk": True},
        {"name": "__stack_chk_fail", "address": "00100810", "size": 12, "is_thunk": True},
        {"name": "fileno", "address": "00100820", "size": 12, "is_thunk": True},
        {"name": "FUN_00101000", "address": "00101000", "size": 64, "is_thunk": False}]})
    _json_yaz(statik / "ghidra_combined_results.json", {"program_info": {
        "processor": "AARCH64", "address_size": 64, "executable_format": bicim_metni}})
    _json_yaz(statik / "symbols.json", {"symbols": EO1_SEMBOLLER})
    if veri_dokumu:
        # `_program_static` programın kendi verisi (Ghidra'nın veri dökümünde): dokunulmaz
        _json_yaz(statik / "ghidra_data.json", {"kayitlar": [
            {"ad": "stderr", "blok": "EXTERNAL"}, {"ad": "_program_static", "blok": ".bss"}]})
    sonuc = CProjectBuilder(ayar).build(kok / "kaynak", kok / "proje", workspace=_Alan(kok))
    return sonuc, kok / "proje"


def _ayar(deger):
    return SimpleNamespace(binary_reconstruction=SimpleNamespace(**{ELF_DATA_NAME_SETTING: deger}))


def _metinler(proje: Path, kok: Path) -> dict[str, str]:
    return {p.relative_to(proje).as_posix(): p.read_text().replace(str(kok), "<K>")
            for p in sorted(proje.rglob("*")) if p.is_file()}


def _kod(proje: Path) -> str:
    return "".join(p.read_text() for p in sorted(proje.rglob("*.c")))


class TestKurucu:
    def test_acik_elf_c_adiyla(self, tmp_path):
        sonuc, proje = _kur(tmp_path, _ayar(ELF_DATA_NAME_C))
        assert sonuc.success, sonuc.errors
        kod = _kod(proje)
        assert "fwrite(\"_stderr\",1,8,stderr); /* _stderr */" in kod      # dizgi / yorum aynen
        assert "long local_8 = __stack_chk_guard;" in kod                   # tek alt çizgi soyuldu
        assert "local_8 - __stack_chk_guard != 0" in kod
        assert "__stack_chk_fail(&__stack_chk_guard)" in kod                 # adres aynı nesne
        assert "pcVar = &stderr;" in kod
        assert "_fileno = x;" in kod                                        # içe aktarılan işlev
        assert "g = _program_static;" in kod                                # programın kendi verisi
        assert "// Function: FUN_00101000\n" in kod and "void FUN_00101000(long x)" in kod

    def test_acik_dizin_sayimi(self, tmp_path):
        _s, proje = _kur(tmp_path, _ayar(ELF_DATA_NAME_C))
        d = json.loads((proje / FUNCTION_INDEX_NAME).read_text(encoding="utf-8"))
        assert d["sayim"][INDEX_ELF_DATA_RENAME_COUNT] == {
            "c_adiyla_yazilan": 2, "cakisan": 1, "cakisma_nedeni": {IMPORT_CONFLICT_PROGRAM_NAME: 1}}
        assert INDEX_IMPORT_RENAME_COUNT not in d["sayim"]
        assert all("c_adi" not in k for k in d["fonksiyonlar"])

    def test_acik_satir_sayisi_ve_dosyalar_ayni(self, tmp_path):
        _s1, p1 = _kur(tmp_path / "a", _ayar(ELF_DATA_NAME_OFF))
        _s2, p2 = _kur(tmp_path / "b", _ayar(ELF_DATA_NAME_C))
        m1, m2 = _metinler(p1, tmp_path / "a"), _metinler(p2, tmp_path / "b")
        assert m1.keys() == m2.keys()
        for k in m1:
            if k.endswith(".c"):
                assert m1[k].count("\n") == m2[k].count("\n"), k
        degisen = sorted(k for k in m1 if m1[k] != m2[k])
        assert degisen == [FUNCTION_INDEX_NAME, "src/" + next(
            k.split("src/", 1)[1] for k in m1 if k.endswith("FUN_00101000.c"))]

    @pytest.mark.parametrize("ayar", [
        None, SimpleNamespace(), SimpleNamespace(binary_reconstruction=SimpleNamespace()),
        "kapali",
    ])
    def test_kapali_bayt_esit(self, tmp_path, ayar):
        ayar = _ayar(ELF_DATA_NAME_OFF) if ayar == "kapali" else ayar
        _s1, p1 = _kur(tmp_path / "a", ayar)
        _s2, p2 = _kur(tmp_path / "b", None, veri_dokumu=False)
        m1, m2 = _metinler(p1, tmp_path / "a"), _metinler(p2, tmp_path / "b")
        assert m1 == m2
        assert "fwrite(\"_stderr\",1,8,_stderr);" in _kod(p1)
        d = json.loads(m1[FUNCTION_INDEX_NAME])
        assert INDEX_ELF_DATA_RENAME_COUNT not in d["sayim"]

    def test_ontanimli_gercek_ayar_kapali(self, tmp_path):
        from karadul.config import Config

        ayar = Config()
        _s1, p1 = _kur(tmp_path / "a", ayar)
        _s2, p2 = _kur(tmp_path / "b", None)
        assert _metinler(p1, tmp_path / "a") == _metinler(p2, tmp_path / "b")
        alan = getattr(ayar.binary_reconstruction, ELF_DATA_NAME_SETTING, ELF_DATA_NAME_OFF)
        assert alan == ELF_DATA_NAME_OFF

    def test_macho_da_acik_ayar_etkisiz(self, tmp_path):
        _s1, p1 = _kur(tmp_path / "a", _ayar(ELF_DATA_NAME_C), MACHO_BICIMI)
        _s2, p2 = _kur(tmp_path / "b", _ayar(ELF_DATA_NAME_OFF), MACHO_BICIMI)
        assert _metinler(p1, tmp_path / "a") == _metinler(p2, tmp_path / "b")

    def test_veri_dokumu_yoksa_plan_bos(self, tmp_path):
        _s1, p1 = _kur(tmp_path / "a", _ayar(ELF_DATA_NAME_C), veri_dokumu=False)
        _s2, p2 = _kur(tmp_path / "b", None, veri_dokumu=False)
        assert _metinler(p1, tmp_path / "a") == _metinler(p2, tmp_path / "b")

    def test_bilinmeyen_deger_hata(self, tmp_path):
        with pytest.raises(ValueError, match=ELF_DATA_NAME_SETTING):
            _kur(tmp_path, _ayar("acik"))


def test_modul_sabitleri():
    assert cpb.ELF_DATA_NAME_MODES == (ELF_DATA_NAME_OFF, ELF_DATA_NAME_C)
    assert ELF_DATA_NAME_OFF == "kapali" and ELF_DATA_NAME_C == "c_adi"
    assert INDEX_ELF_DATA_RENAME_COUNT == "elf_ice_veri_adi"
