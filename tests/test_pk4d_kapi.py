"""PK-4d hüküm 3 ve 4 — eski ``BinaryDiffer`` yolunun yön kapısı ve Ghidra adlı işlev kuralı.

Hüküm 3 (KARARLAR A-14, A-50 madde 3): eski yolun adı ölçülmüş yön A-14'ü sağlamıyorsa koda değil kanıt satırına
(köken kaydı ``reference_evidence``, neden ``yon_kapisi``) yazılır. PK-4c ölçümü: ELF hedef ← Mach-O başvuru üç
program havuzu 113 / 119 (Wilson alt 0,894 < 0,909); Mach-O ← Mach-O 281 / 285 (0,965) ama tek program (A-14: en
az 3). İkisi de kapıda. Ölçülmemiş yön (ELF ← ELF, Mach-O ← ELF) bugünkü gibi ad yazar.

Hüküm 4: eski yol Ghidra'nın adlı bulduğu (jenerik olmayan; ``olgu.jenerik_ad``) işlevi yeniden adlandırmaz
(çapalı kanalın kuralı).

Başvuru verilmeyen koşuda ikisi de çalışmaz. Mutasyon koruması: ``scripts/measurement/mutation_specs_pk4d.json``.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.analyzers.bindiff import BinaryDiffer, DiffMatch, DiffResult
from karadul.config import Config
from karadul.core.naming_labels import AD_ESIGI
from karadul.core.target import TargetType
from karadul.pipeline.steps import _feedback_naming_bindiff as FB
from karadul.pipeline.steps import _feedback_naming_candidates as FC
from karadul.reconstruction.kimlik import olgu
from karadul.reconstruction.tarif.baglama import wilson

MACHO_BAS = b"\xcf\xfa\xed\xfe" + b"\0" * 28
ELF_BAS = b"\x7fELF" + b"\0" * 28


def _pc(tmp_path: Path, hedef: TargetType | None = None, **br) -> SimpleNamespace:
    cfg = Config()
    for k, v in br.items():
        setattr(cfg.binary_reconstruction, k, v)
    ws = SimpleNamespace(get_stage_dir=lambda name: tmp_path / "ws" / name)
    pc = SimpleNamespace(config=cfg, workspace=ws)
    if hedef is not None:
        pc.target = SimpleNamespace(target_type=hedef, path=tmp_path / "hedef_yok")
    return pc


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


def _config_source(tmp_path: Path, bas: bytes, matches: list[DiffMatch], hedef: TargetType | None,
                   kip: str | None = FB.YON_KAPISI_ACIK):
    # ``kip``: ``binary_reconstruction.bindiff_yon_kapisi`` (``None`` = alan yok; alan ``config.py`` yamasıyla gelir)
    br = {} if kip is None else {FB.YON_KAPISI_ALANI: kip}
    pc = _pc(tmp_path, hedef, reference_binary=str(_ref_binary(tmp_path, bas)), **br)
    conf_map: dict = {}
    names: dict = {}
    stats: dict = {}
    FB._config_source(pc=pc, differ=_sahte_differ(matches), target_func_data={"functions": [1]},
                      target_str_data=None, bindiff_confidence_map=conf_map,
                      bindiff_names=names, stats=stats)
    return conf_map, names, stats


MATCHES = [
    _match("FUN_00101000", "_parse_args", 0.85, "string_refs", "101000"),
    _match("FUN_00102000", "_yanlis_ad", 0.76, "size_params", "102000"),
    _match("FUN_00103000", "__priv", 0.85, "string_refs", "103000"),
]


# ---------------------------------------------------------------------------
# (a) Yön tablosu ve karar kuralı (A-14 tablodan hesaplanır)
# ---------------------------------------------------------------------------


def test_tablo_pk4c_ve_pk4d_olcumu():
    # ELF ← Mach-O PK-4c (3 program); Mach-O ← Mach-O PK-4c tmux 281 / 285 + PK-4d hüküm 5 htop 56 / 59 (2 program)
    assert FB.YON_OLCUMU == {(olgu.ELF, olgu.MACHO): (113, 119, 3), (olgu.MACHO, olgu.MACHO): (337, 344, 2)}
    assert wilson(113, 119)[0] < AD_ESIGI <= wilson(337, 344)[0]


@pytest.mark.parametrize("hedef, basvuru, izin, satir", [
    (olgu.ELF, olgu.MACHO, False, 1),          # Wilson alt 0,894 < 0,909
    (olgu.MACHO, olgu.MACHO, False, 1),        # alt 0,965 ama tek program
    (olgu.BILINMIYOR, olgu.MACHO, False, 2),   # hedef biçimi bilinmiyor: başvurunun bütün satırları
    (olgu.ELF, olgu.ELF, True, 0),             # ölçülmemiş yön: bugünkü davranış
    (olgu.MACHO, olgu.ELF, True, 0),
    (olgu.ELF, olgu.BILINMIYOR, True, 0),
])
def test_yon_karari(hedef, basvuru, izin, satir):
    ok, satirlar = FB.direction_allows_names(hedef, basvuru)
    assert ok is izin and len(satirlar) == satir
    for s in satirlar:
        assert s["wilson_alt"] == round(wilson(s["dogru"], s["n"])[0], 4)


def test_program_sarti_ayri(monkeypatch):
    # Aynı sayılar üç programdan gelseydi Mach-O ← Mach-O kapıdan çıkardı (kural tablodan, elle liste yok)
    monkeypatch.setitem(FB.YON_OLCUMU, (olgu.MACHO, olgu.MACHO), (281, 285, 3))
    assert FB.direction_allows_names(olgu.MACHO, olgu.MACHO)[0] is True
    monkeypatch.setitem(FB.YON_OLCUMU, (olgu.MACHO, olgu.MACHO), (281, 285, 2))
    assert FB.direction_allows_names(olgu.MACHO, olgu.MACHO)[0] is False


def test_esik_karsilastirmasi_yuvarlamasiz(monkeypatch):
    # 10 / 10: Wilson alt 0,7225 (eşik altı); 50 / 50: 0,9287 (üstü)
    monkeypatch.setitem(FB.YON_OLCUMU, (olgu.ELF, olgu.ELF), (10, 10, 3))
    assert FB.direction_allows_names(olgu.ELF, olgu.ELF)[0] is False
    monkeypatch.setitem(FB.YON_OLCUMU, (olgu.ELF, olgu.ELF), (50, 50, 3))
    assert FB.direction_allows_names(olgu.ELF, olgu.ELF)[0] is True


@pytest.mark.parametrize("tur, beklenen", [
    (TargetType.ELF_BINARY, olgu.ELF), (TargetType.MACHO_BINARY, olgu.MACHO),
    (TargetType.UNIVERSAL_BINARY, olgu.MACHO), (TargetType.PE_BINARY, olgu.BILINMIYOR)])
def test_hedef_bicimi(tmp_path, tur, beklenen):
    assert FB.target_platform(_pc(tmp_path, tur)) == beklenen


def test_hedef_bicimi_dosyadan_ve_yoksa(tmp_path):
    ikili = tmp_path / "h"
    ikili.write_bytes(ELF_BAS)
    pc = _pc(tmp_path)
    assert FB.target_platform(pc) == olgu.BILINMIYOR
    pc.target = SimpleNamespace(target_type=TargetType.UNKNOWN, path=ikili)
    assert FB.target_platform(pc) == olgu.ELF


# ---------------------------------------------------------------------------
# (b) Yön kapısı yolda: _config_source
# ---------------------------------------------------------------------------


def test_elf_hedef_macho_basvuru_ad_kanit_satirina(tmp_path):
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, MATCHES, TargetType.ELF_BINARY)
    assert names == {} and conf_map == {}
    kanitlar = stats["bindiff_evidence"]
    yon = [k for k in kanitlar if k["nedenler"] == [FB.NEDEN_YON_KAPISI]]
    assert sorted((k["anahtar"], k["ozgun_ad"], k["c_adi"]) for k in yon) == [
        ("FUN_00101000", "_parse_args", "parse_args"), ("FUN_00103000", "__priv", "_priv")]
    assert {k["yon"] for k in yon} == {"elf<-macho"}
    assert all(k["adres"] and k["yontem"] == "string_refs" and k["basvuru"] == "ref_bin" for k in yon)
    (olcum,) = yon[0]["yon_olcumu"]
    assert (olcum["dogru"], olcum["n"], olcum["program"], olcum["a14"]) == (113, 119, 3, False)
    # yöntem kapısının satırı ve sayaçları değişmez
    assert [k["anahtar"] for k in kanitlar if k["nedenler"] != [FB.NEDEN_YON_KAPISI]] == ["FUN_00102000"]
    assert stats["bindiff_method_gate"]["string_refs"] == {"ad": 2, "kanit": 0}
    st = stats[FB.DIRECTION_GATE_STAT]
    assert (st["kip"], st["hedef"], st["basvuru"], st["ad_verebilir"], st["ad"], st["kanit"],
            st["kapida_kalacakti"]) == (FB.YON_KAPISI_ACIK, olgu.ELF, olgu.MACHO, False, 0, 2, 2)
    assert stats["bindiff_config_matches"] == 3


def test_macho_hedef_macho_basvuru_kapida(tmp_path):
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, MATCHES, TargetType.MACHO_BINARY)
    assert names == {} and conf_map == {}
    assert stats[FB.DIRECTION_GATE_STAT]["kanit"] == 2
    assert {k.get("yon") for k in stats["bindiff_evidence"]} == {"macho<-macho", None}


def test_olculmemis_yon_ad_yazar(tmp_path):
    m = [_match("FUN_00101000", "_start", 0.85, "string_refs", "101000"),
         _match("FUN_00102000", "parse_args", 0.85, "string_refs", "102000")]
    conf_map, names, stats = _config_source(tmp_path, ELF_BAS, m, TargetType.ELF_BINARY)
    assert names == {"FUN_00101000": "_start", "FUN_00102000": "parse_args"}
    assert set(conf_map) == set(names)
    st = stats[FB.DIRECTION_GATE_STAT]
    assert (st["ad_verebilir"], st["ad"], st["kanit"], st["olcum"]) == (True, 2, 0, [])
    assert stats.get("bindiff_evidence") == []


# ---------------------------------------------------------------------------
# (c) Hüküm 4: Ghidra'nın adlı bulduğu işlev
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("anahtar, adres, kalir", [
    ("FUN_00101000", "0x101000", True),
    ("thunk_FUN_00101000", "0x101000", True),
    ("entry", "0x101000", True),              # ölçümün jenerik tanımı (``olgu.jenerik_ad``)
    ("_INIT_0", "0x101000", True),
    ("leaf_1000", "0x1000", True),            # kendi adresini taşıyan yapısal ad
    ("Settings_write", "0x101000", False),    # Ghidra'nın adlı bulduğu (dışa aktarılan) işlev
    ("main", "0x101000", False),
    ("thunk_malloc", "0x101000", False),
])
def test_bilinen_ad_duser(anahtar, adres, kalir):
    stats: dict = {}
    m = [DiffMatch(ref_name="_x", ref_address="0x1", target_name=anahtar, target_address=adres,
                   confidence=0.9, method="string_refs")]
    out = FB.drop_known_targets({anahtar: ("_x", 0.9, "string_refs")}, m, stats=stats)
    assert (anahtar in out) is kalir
    assert stats[FB.KNOWN_TARGET_STAT]["bilinen_sorgu"] == int(not kalir)


def test_bilinen_ad_yolda_ve_sayac(tmp_path, monkeypatch):
    monkeypatch.setattr(FB, "YON_OLCUMU", {})     # yön kapısı açık: yalnız hüküm 4 sınanır
    m = [_match("Settings_write", "_Settings_write", 0.85, "string_refs", "101000"),   # no-op
         _match("Settings_read", "_baska_ad", 0.85, "string_refs", "102000"),          # yeniden adlandırma
         _match("FUN_00103000", "_Settings_free", 0.85, "string_refs", "103000")]
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, m, TargetType.ELF_BINARY)
    assert names == {"FUN_00103000": "Settings_free"} and set(conf_map) == {"FUN_00103000"}
    assert stats[FB.KNOWN_TARGET_STAT] == {"bilinen_sorgu": 2, "ayni_ad": 1, "jenerik": 1}


def test_bilinen_ad_kapidan_once(tmp_path):
    # Ghidra adlı işlev yön kapısının kanıt satırına da girmez (adı yeniden yazılacak işlev değil)
    m = [_match("Settings_read", "_baska_ad", 0.85, "string_refs", "102000"),
         _match("FUN_00103000", "_Settings_free", 0.85, "string_refs", "103000")]
    _, names, stats = _config_source(tmp_path, MACHO_BAS, m, TargetType.ELF_BINARY)
    assert names == {}
    assert [k["anahtar"] for k in stats["bindiff_evidence"]] == ["FUN_00103000"]


# ---------------------------------------------------------------------------
# (d) Uçtan uca ve başvurusuz koşu
# ---------------------------------------------------------------------------


def _run(tmp_path, monkeypatch, pc, matches):
    ctx = SimpleNamespace(pipeline_context=pc, artifacts={})
    monkeypatch.setattr(BinaryDiffer, "compare", lambda self, **kw: DiffResult(matches=list(matches)))
    extracted: dict = {}
    conf_map: dict = {}
    stats: dict = {}
    errors: list = []
    FB.run_bindiff(ctx=ctx, func_data={"functions": [1]}, string_data={"strings": []},
                   functions_json=tmp_path / "f.json", strings_json=tmp_path / "s.json",
                   call_graph_json=tmp_path / "cg.json", bindiff_confidence_map=conf_map,
                   bindiff_names={}, extracted_names=extracted, stats=stats, errors=errors)
    assert errors == []
    return extracted, conf_map, stats


def test_run_bindiff_on_ad_yok_koken_kaydinda_kanit(tmp_path, monkeypatch):
    ref = _ref_binary(tmp_path, MACHO_BAS)
    pc = _pc(tmp_path, TargetType.ELF_BINARY, reference_binary=str(ref), bindiff_yon_kapisi=FB.YON_KAPISI_ACIK,
             reference_db_path=str(tmp_path / "yok"))
    extracted, conf_map, stats = _run(tmp_path, monkeypatch, pc, MATCHES)
    assert extracted == {} and conf_map == {}
    adaylar: dict = {}
    FC._add_bindiff(conf_map, adaylar)
    assert adaylar == {}
    yedek = tmp_path / "ws" / "reconstructed" / FB.REFERENCE_EVIDENCE_FALLBACK_FILE
    satirlar = json.loads(yedek.read_text(encoding="utf-8"))[FB.REFERENCE_EVIDENCE_SECTION]
    assert [(r["anahtar"], r["nedenler"]) for r in satirlar] == [
        ("FUN_00101000", ["yon_kapisi"]), ("FUN_00102000", ["yontem_kapisi"]), ("FUN_00103000", ["yon_kapisi"])]
    assert [r.get("c_adi") for r in satirlar] == ["parse_args", None, "_priv"]


def test_basvurusuz_kosuda_kapilar_calismaz(tmp_path, monkeypatch):
    def patla(*a, **k):
        raise AssertionError("başvurusuz koşuda çağrılmamalı")
    for ad in ("drop_known_targets", "direction_gate", "target_platform", "direction_allows_names"):
        monkeypatch.setattr(FB, ad, patla)
    pc = _pc(tmp_path, TargetType.ELF_BINARY, reference_db_path=str(tmp_path / "yok"))
    extracted, conf_map, stats = _run(tmp_path, monkeypatch, pc, MATCHES)
    assert extracted == {} and conf_map == {}
    assert FB.DIRECTION_GATE_STAT not in stats and FB.KNOWN_TARGET_STAT not in stats
    assert not (tmp_path / "ws").exists()


# ---------------------------------------------------------------------------
# (e) Bayrak (ana oturumun düzeltmesi; A-50 madde 3): ``binary_reconstruction.bindiff_yon_kapisi``
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kip", [None, FB.YON_KAPISI_KAPALI])
def test_kapali_kipte_ad_koda_sayac_dolu(tmp_path, kip):
    # Alan yokken (yama uygulanmamış) ve "kapali"da: adlar PK-4c'deki gibi koda; kapının kararı yalnız sayaçta
    conf_map, names, stats = _config_source(tmp_path, MACHO_BAS, MATCHES, TargetType.ELF_BINARY, kip=kip)
    assert names == {"FUN_00101000": "parse_args", "FUN_00103000": "_priv"}
    assert {k: v[0] for k, v in conf_map.items()} == names
    assert [k["anahtar"] for k in stats["bindiff_evidence"]] == ["FUN_00102000"]   # yalnız yöntem kapısı
    st = stats[FB.DIRECTION_GATE_STAT]
    assert (st["kip"], st["ad_verebilir"], st["ad"], st["kanit"], st["kapida_kalacakti"]) == (
        FB.YON_KAPISI_KAPALI, False, 2, 0, 2)
    assert st["olcum"][0]["yon"] == "elf<-macho" and st["olcum"][0]["a14"] is False


def test_kapali_kip_olculmemis_yonde_sayac(tmp_path):
    m = [_match("FUN_00101000", "parse_args", 0.85, "string_refs", "101000")]
    _, names, stats = _config_source(tmp_path, ELF_BAS, m, TargetType.ELF_BINARY, kip=None)
    assert names == {"FUN_00101000": "parse_args"}
    st = stats[FB.DIRECTION_GATE_STAT]
    assert (st["ad_verebilir"], st["ad"], st["kapida_kalacakti"], st["olcum"]) == (True, 1, 0, [])


def test_kip_okuyucu(tmp_path):
    assert FB.direction_gate_mode(_pc(tmp_path)) == FB.YON_KAPISI_KAPALI          # alan yok
    assert FB.direction_gate_mode(SimpleNamespace()) == FB.YON_KAPISI_KAPALI      # ayar yok
    assert FB.direction_gate_mode(_pc(tmp_path, bindiff_yon_kapisi="acik")) == FB.YON_KAPISI_ACIK
    assert FB.direction_gate_mode(_pc(tmp_path, bindiff_yon_kapisi="kapali")) == FB.YON_KAPISI_KAPALI
    assert FB.direction_gate_mode(_pc(tmp_path, bindiff_yon_kapisi=object())) == FB.YON_KAPISI_KAPALI
    with pytest.raises(ValueError, match="bindiff_yon_kapisi"):
        FB.direction_gate_mode(_pc(tmp_path, bindiff_yon_kapisi="a14"))
    assert FB.YON_KAPISI_KIPLERI == ("kapali", "acik")


def test_bilinmeyen_kip_hata_ad_yazilmaz(tmp_path, monkeypatch):
    ref = _ref_binary(tmp_path, MACHO_BAS)
    pc = _pc(tmp_path, TargetType.ELF_BINARY, reference_binary=str(ref), bindiff_yon_kapisi="evet",
             reference_db_path=str(tmp_path / "yok"))
    ctx = SimpleNamespace(pipeline_context=pc, artifacts={})
    monkeypatch.setattr(BinaryDiffer, "compare", lambda self, **kw: DiffResult(matches=list(MATCHES)))
    extracted: dict = {}
    conf_map: dict = {}
    errors: list = []
    FB.run_bindiff(ctx=ctx, func_data={"functions": [1]}, string_data={"strings": []},
                   functions_json=tmp_path / "f.json", strings_json=tmp_path / "s.json",
                   call_graph_json=tmp_path / "cg.json", bindiff_confidence_map=conf_map,
                   bindiff_names={}, extracted_names=extracted, stats={}, errors=errors)
    assert extracted == {} and conf_map == {}
    assert len(errors) == 1 and "bindiff_yon_kapisi" in errors[0] and "'evet'" in errors[0]


def test_kip_yalniz_basvurulu_kosuda_okunur(tmp_path):
    # Başvuru yokken bilinmeyen değer bile okunmaz (başvurusuz koşu bayt eşit kalır)
    pc = _pc(tmp_path, TargetType.ELF_BINARY, bindiff_yon_kapisi="evet", reference_db_path=str(tmp_path / "yok"))
    stats: dict = {}
    FB._config_source(pc=pc, differ=_sahte_differ(MATCHES), target_func_data={"functions": [1]},
                      target_str_data=None, bindiff_confidence_map={}, bindiff_names={}, stats=stats)
    assert stats == {}
