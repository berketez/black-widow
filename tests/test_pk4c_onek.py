"""PK-4c — eski ``BinaryDiffer`` yolunun başvuru adları koda C adıyla gider (hata onarımı; bayrak yok).

Sorun (PK-4 hüküm 5, PK-4b hüküm 5): başvuru verilip çapalı kanal bayrağı kapalıyken kaynak (a)'nın
``BinaryDiffer`` yolu başvurunun Ghidra adını olduğu gibi yazıyordu. Mach-O başvuruda bu simge adıdır
(``_foo``); ELF hedefin C koduna ``_foo`` gidiyordu (Debian tmux ← Mac tmux: kodda 100 önekli ad, 0 doğru).

Kural: yöntem kapısından geçen ad ``olgu.ad_normal(ad, başvurunun biçimi)`` ile C adına iner (çapalı kanalın
kuralı). Kod her hedefte C adı taşır (Mach-O hedefte de ürün adları öneksiz), bu yüzden kural hedefin
biçimine bağlı değildir. ELF başvurunun ``_`` ile başlayan adları (``_start``, ``__libc_…``) adın parçasıdır,
korunur. Kanıt satırları başvurudaki özgün adı taşır. Başvuru verilmeyen koşuda yol çalışmaz.

Mutasyon koruması: ``scripts/measurement/mutation_specs_pk4c.json``.
"""
from __future__ import annotations

import argparse
import importlib.util
import inspect
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.analyzers.bindiff import BinaryDiffer, DiffMatch, DiffResult
from karadul.config import Config
from karadul.pipeline.steps import _feedback_naming_bindiff as FB
from karadul.pipeline.steps import _feedback_naming_candidates as FC
from karadul.reconstruction.kimlik import olgu

MACHO_BAS = b"\xcf\xfa\xed\xfe" + b"\0" * 28
ELF_BAS = b"\x7fELF" + b"\0" * 28


def _pc(tmp_path: Path, **br) -> SimpleNamespace:
    cfg = Config()
    for k, v in br.items():
        setattr(cfg.binary_reconstruction, k, v)
    ws = SimpleNamespace(get_stage_dir=lambda name: tmp_path / "ws" / name)
    return SimpleNamespace(config=cfg, workspace=ws)


def _match(t: str, r: str, conf: float, method: str, addr: str) -> DiffMatch:
    return DiffMatch(ref_name=r, ref_address="0x" + addr, target_name=t, target_address="0x" + addr,
                     confidence=conf, method=method)


def _sahte_differ(matches: list[DiffMatch]) -> BinaryDiffer:
    differ = BinaryDiffer()
    differ.compare = lambda **kw: DiffResult(matches=list(matches), matched=len(matches), match_rate=0.5)
    return differ


def _ref_binary(tmp_path: Path, bas: bytes, ad: str = "ref_bin") -> Path:
    d = tmp_path / "ref"
    d.mkdir(exist_ok=True)
    (d / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    ref = d / ad
    ref.write_bytes(bas)
    return ref


def _config_source(tmp_path: Path, bas: bytes, matches: list[DiffMatch]) -> tuple[dict, dict, dict]:
    pc = _pc(tmp_path, reference_binary=str(_ref_binary(tmp_path, bas)))
    conf_map: dict = {}
    names: dict = {}
    stats: dict = {}
    FB._config_source(pc=pc, differ=_sahte_differ(matches), target_func_data={"functions": [1]},
                      target_str_data=None, bindiff_confidence_map=conf_map,
                      bindiff_names=names, stats=stats)
    return conf_map, names, stats


# ---------------------------------------------------------------------------
# (a) Başvurunun biçimi
# ---------------------------------------------------------------------------


def test_basvuru_bicimi_sihirli_baytlardan(tmp_path):
    assert FB.reference_platform(_ref_binary(tmp_path, MACHO_BAS, "m")) == olgu.MACHO
    assert FB.reference_platform(_ref_binary(tmp_path, ELF_BAS, "e")) == olgu.ELF
    assert FB.reference_platform(_ref_binary(tmp_path, b"MZ\0\0", "p")) == olgu.BILINMIYOR
    assert FB.reference_platform(tmp_path / "yok") == olgu.BILINMIYOR


# ---------------------------------------------------------------------------
# (b) Ad kuralı: olgu.ad_normal (kopya kural yok)
# ---------------------------------------------------------------------------


def _bir(ad: str, platform: str) -> tuple[dict, dict]:
    stats: dict = {}
    out = FB.normalize_reference_names({"FUN_1": (ad, 0.9, "string_refs")}, platform, stats=stats)
    return out, stats[FB.NAME_NORMALIZATION_STAT]


@pytest.mark.parametrize("ad, beklenen", [
    ("_window_add_ref", "window_add_ref"),     # Mach-O simge öneki → C adı
    ("__foo", "_foo"),                         # C adının kendi alt çizgisi korunur (yalnız TEK önek)
    ("___libc_x", "__libc_x"),
    ("_foo.cold.1", "foo"),                    # önek + klon eki
    ("noprefix", "noprefix"),                  # öneksiz Mach-O adı olduğu gibi
])
def test_macho_basvuru_c_adina_iner(ad, beklenen):
    out, _ = _bir(ad, olgu.MACHO)
    assert out == {"FUN_1": (beklenen, 0.9, "string_refs")}
    assert out["FUN_1"][0] == olgu.ad_normal(ad, olgu.MACHO)


@pytest.mark.parametrize("ad", ["_start", "_init", "__libc_csu_init", "__do_global_dtors_aux", "plain"])
def test_elf_basvurunun_alt_cizgili_adi_korunur(ad):
    out, sayac = _bir(ad, olgu.ELF)
    assert out == {"FUN_1": (ad, 0.9, "string_refs")}
    assert sayac == {"platform": olgu.ELF, "ayni": 1, "onek": 0, "klon": 0, "ad_degil": 0, "hedef_adi": 0}


def test_bicim_bilinmiyorsa_onek_soyulmaz():
    out, sayac = _bir("_foo", olgu.BILINMIYOR)
    assert out["FUN_1"][0] == "_foo" and sayac["ayni"] == 1 and sayac["onek"] == 0


def test_elf_klon_eki_tabana_iner_sayaci_ayri():
    out, sayac = _bir("foo.isra.0", olgu.ELF)
    assert out["FUN_1"][0] == "foo"
    assert sayac == {"platform": olgu.ELF, "ayni": 0, "onek": 0, "klon": 1, "ad_degil": 0, "hedef_adi": 0}


def test_onek_ve_klon_sayaclari():
    stats: dict = {}
    FB.normalize_reference_names({
        "FUN_1": ("_a", 0.9, "string_refs"),
        "FUN_2": ("_b.cold.1", 0.9, "string_refs"),
        "FUN_3": ("c", 0.9, "string_refs"),
    }, olgu.MACHO, stats=stats)
    assert stats[FB.NAME_NORMALIZATION_STAT] == {
        "platform": olgu.MACHO, "ayni": 1, "onek": 2, "klon": 1, "ad_degil": 0, "hedef_adi": 0}


@pytest.mark.parametrize("ad, platform", [("_OUTLINED_FUNCTION_3", olgu.MACHO), ("OUTLINED_FUNCTION_0", olgu.ELF)])
def test_makine_dislayici_parcasi_ad_yazmaz(ad, platform):
    out, sayac = _bir(ad, platform)
    assert out == {} and sayac["ad_degil"] == 1


# ---------------------------------------------------------------------------
# (c) Yolun kendisi: _config_source / run_bindiff
# ---------------------------------------------------------------------------

MATCHES = [
    _match("FUN_00101000", "_parse_args", 0.85, "string_refs", "101000"),
    _match("FUN_00102000", "_yanlis_ad", 0.76, "size_params", "102000"),
    _match("FUN_00103000", "__priv", 0.85, "string_refs", "103000"),
]


@pytest.fixture
def yon_olculmemis(monkeypatch):
    # PK-4d: Mach-O başvurunun iki ölçülmüş yönü yön kapısında (ad kanıt satırına). PK-4c'nin C adı kuralı yön
    # kapısı açık bir yönde sınanır: ölçüm tablosu boş = ölçülmemiş yön = ad yazılır (kapı: test_pk4d_kapi.py).
    monkeypatch.setattr(FB, "YON_OLCUMU", {})


def test_macho_basvuru_koda_c_adi_kanitta_ozgun_ad(tmp_path, yon_olculmemis):
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, MATCHES)
    assert names == {"FUN_00101000": "parse_args", "FUN_00103000": "_priv"}
    assert {k: v[0] for k, v in conf_map.items()} == names
    assert conf_map["FUN_00101000"][2] == "string_refs"
    (kanit,) = stats["bindiff_evidence"]
    assert kanit["anahtar"] == "FUN_00102000" and kanit["ozgun_ad"] == "_yanlis_ad"
    assert stats[FB.NAME_NORMALIZATION_STAT] == {
        "platform": olgu.MACHO, "ayni": 0, "onek": 2, "klon": 0, "ad_degil": 0, "hedef_adi": 0}
    # yöntem kapısının sayaçları değişmez
    assert stats["bindiff_method_gate"]["string_refs"] == {"ad": 2, "kanit": 0}
    assert stats["bindiff_config_matches"] == 3


def test_hedefin_kendi_adi_yazilmaz(tmp_path, yon_olculmemis):
    # ELF hedefte Ghidra'nın adlı bulduğu işlev (dışa aktarılan) ↔ Mach-O başvurunun aynı adı: yazılacak ad yok,
    # ön ad sözlüğüne de girmez (PK-4c htop: girince ikinci yinelemede başka biçime dönüyordu)
    m = [_match("Settings_write", "_Settings_write", 0.85, "string_refs", "101000"),
         _match("FUN_00102000", "_Settings_read", 0.85, "string_refs", "102000")]
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, m)
    assert names == {"FUN_00102000": "Settings_read"} and set(conf_map) == {"FUN_00102000"}
    # PK-4d: Ghidra'nın adlı bulduğu işlev normalleştirmeden önce düşer (hedef_adi sınıfını kapsar)
    assert stats[FB.KNOWN_TARGET_STAT] == {"bilinen_sorgu": 1, "ayni_ad": 1, "jenerik": 1}
    assert stats[FB.NAME_NORMALIZATION_STAT]["hedef_adi"] == 0
    # normalleştiricinin kendi kuralı (yolda artık PK-4d'nin süzgecinden sonra; doğrudan çağrıda sınanır)
    st2: dict = {}
    out = FB.normalize_reference_names({"Settings_write": ("_Settings_write", 0.85, "string_refs")},
                                       olgu.MACHO, stats=st2)
    assert out == {} and st2[FB.NAME_NORMALIZATION_STAT]["hedef_adi"] == 1
    assert stats[FB.NAME_NORMALIZATION_STAT]["onek"] == 1


def test_elf_basvuru_ad_degismez(tmp_path):
    m = [_match("FUN_00101000", "_start", 0.85, "string_refs", "101000"),
         _match("FUN_00102000", "__libc_csu_init", 0.85, "string_refs", "102000")]
    _, names, stats = _config_source(tmp_path, ELF_BAS, m)
    assert names == {"FUN_00101000": "_start", "FUN_00102000": "__libc_csu_init"}
    assert stats[FB.NAME_NORMALIZATION_STAT]["ayni"] == 2


def test_run_bindiff_on_ad_ve_aday_c_adiyla(tmp_path, monkeypatch, yon_olculmemis):
    ref = _ref_binary(tmp_path, MACHO_BAS)
    pc = _pc(tmp_path, reference_binary=str(ref), reference_db_path=str(tmp_path / "yok"))
    ctx = SimpleNamespace(pipeline_context=pc, artifacts={})
    monkeypatch.setattr(BinaryDiffer, "compare", lambda self, **kw: DiffResult(matches=list(MATCHES)))
    extracted: dict = {}
    conf_map: dict = {}
    stats: dict = {}
    errors: list = []
    FB.run_bindiff(ctx=ctx, func_data={"functions": [1]}, string_data={"strings": []},
                   functions_json=tmp_path / "f.json", strings_json=tmp_path / "s.json",
                   call_graph_json=tmp_path / "cg.json", bindiff_confidence_map=conf_map,
                   bindiff_names={}, extracted_names=extracted, stats=stats, errors=errors)
    assert errors == []
    assert extracted == {"FUN_00101000": "parse_args", "FUN_00103000": "_priv"}
    adaylar: dict = {}
    FC._add_bindiff(conf_map, adaylar)
    assert {k: [c.name for c in v] for k, v in adaylar.items()} == {
        "FUN_00101000": ["parse_args"], "FUN_00103000": ["_priv"]}
    # kanıt satırı köken kaydında özgün adla
    yedek = tmp_path / "ws" / "reconstructed" / FB.REFERENCE_EVIDENCE_FALLBACK_FILE
    satirlar = json.loads(yedek.read_text(encoding="utf-8"))[FB.REFERENCE_EVIDENCE_SECTION]
    assert [r["ozgun_ad"] for r in satirlar] == ["_yanlis_ad"]


def test_basvurusuz_kosuda_yol_calismaz(tmp_path, monkeypatch):
    def patla(*a, **kw):
        raise AssertionError("başvuru yokken normalleştirme çağrılmamalı")

    monkeypatch.setattr(FB, "normalize_reference_names", patla)
    monkeypatch.setattr(FB, "reference_platform", patla)
    pc = _pc(tmp_path, reference_db_path=str(tmp_path / "yok"))     # reference_binary boş (öntanım)
    ctx = SimpleNamespace(pipeline_context=pc, artifacts={})
    stats: dict = {}
    errors: list = []
    FB.run_bindiff(ctx=ctx, func_data={"functions": [1]}, string_data=None,
                   functions_json=tmp_path / "f.json", strings_json=tmp_path / "s.json",
                   call_graph_json=tmp_path / "cg.json", bindiff_confidence_map={},
                   bindiff_names={}, extracted_names={}, stats=stats, errors=errors)
    assert stats == {} and errors == []


def test_eslesme_yoksa_sayac_yazilmaz(tmp_path):
    _, names, stats = _config_source(tmp_path, MACHO_BAS, [])
    assert names == {} and FB.NAME_NORMALIZATION_STAT not in stats


# ---------------------------------------------------------------------------
# (d) Hüküm 6: haritayı doğrudan okuyan ölçüm betikleri ürünün SON adını okur (açık ``--harita``, öntanım son)
# ---------------------------------------------------------------------------


def _yukle(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_KOK = Path(__file__).resolve().parents[1]
uo = _yukle("urun_olc_pk4c", _KOK / "scripts" / "measurement" / "urun_olc.py")
taban_dok = _yukle("taban_dok_pk4c", _KOK / "scripts" / "arge" / "olcu" / "taban_dok.py")
ZAMAN = "20261110_000000"


def _kosu_kur(kok: Path) -> Path:
    """Debian düzeninde tek ikili: ilk harita (c_namer) ``alpha``; kodda ``alpha`` + birleştiricinin ``gamma``'sı."""
    taban = kok / "prog" / "elf"
    ws = taban / "ws" / "workspaces" / "elf" / ZAMAN
    (ws / "static").mkdir(parents=True)
    (ws / "reconstructed" / "src").mkdir(parents=True)
    (ws / "reconstructed" / "src" / "naming_map.json").write_text(
        json.dumps({"global": {"FUN_00001010": "alpha"}}))
    (ws / "reconstructed" / "src" / "naming_provenance.json").write_text(json.dumps({
        "global": {"FUN_00001010": {"new_name": "alpha", "strategy": "string_context", "sub_channel": "oz_ad"}},
        "name_merger": {"decisions": {"FUN_00001030": {
            "name": "gamma", "applied_name": "gamma", "sources": ["bindiff_string_refs"], "confidence": 0.92,
            "method": "bayesian_single", "dropped": None}}}}))
    src = taban / "out" / "src"
    src.mkdir(parents=True)
    kayitlar = []
    for a, ad in ((0x1010, "alpha"), (0x1030, "gamma")):
        (src / "src").mkdir(exist_ok=True)       # dizindeki ``dosya`` ``out/src``'ye göre (PK-4b sınamasıyla aynı)
        (src / "src" / f"u{a:x}.c").write_text(f"void {ad}(void)\n{{\n}}\n")
        kayitlar.append({"adres": f"{a:x}", "dosya": f"src/u{a:x}.c", "birlesik": False})
    (src / "function_index.json").write_text(json.dumps({
        "sema": "karadul-function-index/1", "duzen": "kume", "sayim": {}, "fonksiyonlar": kayitlar}))
    return ws


def test_harita_oku_son_ve_ilk(tmp_path):
    ws = _kosu_kur(tmp_path)
    assert uo.harita_oku(ws, uo.HARITA_ILK) == uo.haritayi_oku(ws)
    genel, koken, kimlik = uo.harita_oku(ws)                        # öntanım son
    s_genel, s_koken, s_kimlik = uo.son_haritayi_oku(ws)
    assert genel == s_genel and genel["FUN_00001030"] == "gamma"
    assert koken == s_koken
    assert kimlik["harita"] == uo.HARITA_SON and "_sayac" not in kimlik
    assert kimlik["kod_sayaci"] == s_kimlik["_sayac"]
    assert "FUN_00001030" not in uo.haritayi_oku(ws)[0]              # ilk: birleştiricinin adını görmez
    with pytest.raises(ValueError):
        uo.harita_oku(ws, "baska")


def test_olc_kitaplik_oentanimi_son():
    # PK-4d hüküm 2: kitaplık öntanımı da ``son`` (CLI ile aynı); sentetik kökler açık ``harita=ilk`` verir
    assert inspect.signature(uo.olc).parameters["harita"].default == uo.HARITA_SON


def test_cagiran_betik_harita_secimi(tmp_path):
    cagri: list = []
    yeni = SimpleNamespace(haritayi_oku=lambda k: cagri.append(("ilk", k)) or "ilk",
                           harita_oku=lambda k, h: cagri.append((h, k)) or "son",
                           haritasizlari_isaretle=lambda e, h=None: cagri.append(("isaret", h)) or e)
    assert taban_dok.harita_oku(yeni, tmp_path, "son") == "son"
    assert taban_dok.harita_oku(yeni, tmp_path, "ilk") == "ilk"
    taban_dok.haritasizlari_isaretle(yeni, [], "son")
    taban_dok.haritasizlari_isaretle(yeni, [], "ilk")
    assert cagri == [("son", tmp_path), ("ilk", tmp_path), ("isaret", "son"), ("isaret", None)]
    eski = SimpleNamespace(haritayi_oku=lambda k: "ilk")              # PK-4c öncesi ürün ağacı
    assert taban_dok.harita_oku(eski, tmp_path, "ilk") == "ilk"
    with pytest.raises(SystemExit):
        taban_dok.harita_oku(eski, tmp_path, "son")


def test_cagiran_betik_cli_oentanimi_son():
    ap = argparse.ArgumentParser()
    taban_dok.harita_secenegi(ap)
    assert ap.parse_args([]).harita == "son"
    assert ap.parse_args(["--harita", "ilk"]).harita == "ilk"
    for yol in ("scripts/arge/olcu/taban_dok.py", "scripts/arge/olcu/catisma.py",
                "scripts/arge/olgu/olgu_tablosu.py", "scripts/measurement/ustveri_olc.py",
                "scripts/measurement/ustveri_urun.py"):
        metin = (_KOK / yol).read_text(encoding="utf-8")
        assert "haritayi_oku(e.kosu)" not in metin and "uo.haritayi_oku(ws)" not in metin, yol
        assert ('default="son"' in metin or "default=HARITA_SON" in metin
                or "taban_dok.harita_secenegi(ap)" in metin), yol
