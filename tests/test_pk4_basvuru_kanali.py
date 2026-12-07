"""PK-4 — çapalı başvuru eşleme kanalı ve ürün bağlantısı (``kimlik/kanal.py``, ``_feedback_naming_bindiff``).

Plan ``kimlik/PLAN.md`` §3 PK-4 "Sınama": (a) bayrak kapalı → ``BinaryDiffer`` yolu aynen; (b) bayrak açık + iki
çalışma alanı → ad ``bindiff_confidence_map``'te, yöntem ``basvuru_<aşama>``; (c) korunan ön ad ezilmez; (d) aile ad
haritasına girmez, ``reference_evidence``'a girer; (e) başvuru ``static/`` yoksa durum ``veri_yok``; (f) güven
``naming_labels`` satırından. Ekler: jenerik başvuru adı aktarılmaz, bilinen sorguya ad yazılmaz, sürüm etiketi,
eşik altı yöntem kanıt satırı, tablo kanıtı okunamazsa ``TUTUCU`` + neden.

Sentetik çalışma alanları (ikili yok): hedef soyulmuş (``FUN_…``), başvuru adlı.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.analyzers.bindiff import BinaryDiffer, DiffMatch, DiffResult
from karadul.config import Config
from karadul.core import naming_labels as nl
from karadul.pipeline.steps import _feedback_naming_bindiff as FB
from karadul.reconstruction.kimlik import esleyici as E
from karadul.reconstruction.kimlik import kanal as KN
from karadul.reconstruction.tarif import baglama

# (adres, ad, dizgiler, çağrılanlar)
HEDEF = [
    (0x1000, "FUN_00001000", ["alpha unique"], []),
    (0x2000, "FUN_00002000", ["beta unique"], []),
    (0x3000, "FUN_00003000", [], [0x1000]),
    (0x4000, "FUN_00004000", ["shared delta"], []),
    (0x5000, "FUN_00005000", ["eps one"], []),
    (0x6000, "FUN_00006000", ["eps one"], []),
    (0x7000, "helper_known", ["zeta unique"], []),
    (0x8000, "entry", ["theta unique"], []),
]
BASVURU = [
    (0x11000, "parse_alpha", ["alpha unique"], []),
    (0x12000, "FUN_00012000", ["beta unique"], []),
    (0x13000, "run_gamma", [], [0x11000]),
    (0x14000, "cmd_a_exec", ["shared delta"], []),
    (0x15000, "cmd_b_exec", ["shared delta"], []),
    (0x16000, "eps_handler", ["eps one"], []),
    (0x17000, "zeta_impl", ["zeta unique"], []),
    (0x18000, "start_theta", ["theta unique"], []),
]


def _yaz(d: Path, ad: str, icerik) -> None:
    (d / ad).write_text(json.dumps(icerik), encoding="utf-8")


def calisma_alani(kok: Path, fonklar, ikili_adi: str = "prog") -> Path:
    """``kok/raw/<ikili_adi>`` + ``kok/static/``; dönen: ``raw/<ikili_adi>`` yolu."""
    st = kok / "static"
    (st / "ghidra_output").mkdir(parents=True)
    (kok / "raw").mkdir()
    ikili = kok / "raw" / ikili_adi
    ikili.write_bytes(b"\0\0\0\0")      # tanınmayan biçim: platform bilinmiyor, yuva okunamaz
    _yaz(st, "ghidra_functions.json", {"functions": [
        {"address": hex(a), "name": ad, "is_thunk": False, "size": 8} for a, ad, _d, _c in fonklar]})
    _yaz(st, "ghidra_call_graph.json", {"edges": [
        {"from": hex(a), "to": hex(c)} for a, _ad, _d, cs in fonklar for c in cs]})
    _yaz(st, "ghidra_strings.json", {"strings": [
        {"address": hex(0x90000 + 0x10 * i), "value": d, "xrefs": [{"from_func_addr": hex(a)}]}
        for i, (a, _ad, ds, _c) in enumerate(fonklar) for d in ds]})
    _yaz(st, "ghidra_xrefs.json", {"function_xrefs": {}})
    _yaz(st, "ghidra_cfg.json", {"functions": []})
    return ikili


@pytest.fixture
def iki_alan(tmp_path: Path) -> tuple[Path, Path]:
    """(hedef static, başvuru raw/<ad>)."""
    hedef = calisma_alani(tmp_path / "hedef_ws", HEDEF, "hedef")
    ref = calisma_alani(tmp_path / "ref_ws", BASVURU, "refprog")
    return hedef.parent.parent / "static", ref


def _adlar(sonuc: KN.KanalSonucu) -> dict[str, tuple[str, str]]:
    return {a.anahtar: (a.ad, a.yontem) for a in sonuc.adlar}


# ---------------------------------------------------------------------------
# kanal.py
# ---------------------------------------------------------------------------


def test_kanal_dizgi_ve_yayilim_adlari(iki_alan):
    hs, ref = iki_alan
    bs, bi, neden = KN.basvuru_konumu(ref)
    assert neden == "" and bs == ref.parent.parent / "static" and bi == ref
    s = KN.basvuru_esle(hs, None, bs, bi)
    assert s.durum == KN.DURUM_TAMAM
    adlar = _adlar(s)
    assert adlar["FUN_00001000"] == ("parse_alpha", KN.YONTEM_DIZGI)
    assert adlar["FUN_00003000"] == ("run_gamma", KN.YONTEM_YAYILIM)
    assert adlar["entry"] == ("start_theta", KN.YONTEM_DIZGI)
    assert s.sayaclar["asama"][E.ASAMA_DIZGI] >= 3 and s.sayaclar["asama"][E.ASAMA_YAYILIM] == 1


def test_kanal_jenerik_basvuru_adi_aktarilmaz(iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    assert "FUN_00002000" not in _adlar(s)
    assert s.sayaclar["basvuru_adi_jenerik"] == 1
    assert all(not a.ad.startswith("FUN_") for a in s.adlar)


def test_kanal_bilinen_sorguya_ad_yazmaz(iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    assert "helper_known" not in _adlar(s)
    assert s.sayaclar["bilinen_sorgu"] == 1


def test_kanal_aile_ve_tek_aday_kanit_satiri_ad_degil(iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    adlar = _adlar(s)
    for anahtar in ("FUN_00004000", "FUN_00005000", "FUN_00006000"):
        assert anahtar not in adlar
    kanit = {(r["anahtar"], r["tur"]): r for r in s.kanitlar}
    aile = kanit[("FUN_00004000", KN.KANIT_AILE)]
    assert aile["adlar"] == ["cmd_a_exec", "cmd_b_exec"] and aile["uye_sayisi"] == 2
    assert aile["onek"] == "cmd" and aile["sonek"] == "exec" and aile["nedenler"] == [KN.NEDEN_AILE]
    tek = kanit[("FUN_00005000", KN.KANIT_TEK_ADAY)]
    assert tek["ozgun_ad"] == "eps_handler" and tek["nedenler"] == [KN.NEDEN_KARSILIKLILIK]
    assert s.sayaclar["aile"] == 1 and s.sayaclar["tek_aday"] == 2


def test_kanal_guven_naming_labels_satirindan(iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    for a in s.adlar:
        assert a.guven == nl.measured_channel_confidence(KN.YONTEM_KANALI[a.yontem])
        assert a.guven != 0.95
    assert KN.yontem_guveni(KN.YONTEM_DIZGI) == nl.MEASURED_PRE_NAME_PRECISION["basvuru:dizgi"][2]


def test_kanal_tablo_kaniti_okunamazsa_tutucu_ve_neden(iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    assert s.kunye["istenen_nokta"] == "tutucu_v2" and s.kunye["nokta"] == "tutucu"
    assert s.kunye["tablo_kaniti"].startswith(KN.TABLO_DESTEKLENMIYOR)


def test_kanal_surum_etiketi():
    assert KN.surum_durumu(None, None) == KN.SURUM_BILINMIYOR
    assert KN.surum_durumu("zlib 1.3", "zlib 1.3") == KN.SURUM_BILINMIYOR    # aynı dizgi eşlik kanıtı değil
    assert KN.surum_durumu("zlib 1.2", "zlib 1.3") == KN.SURUM_FARKLI
    assert KN.surum_durumu(None, None, esli=True) == KN.SURUM_ESLI


def test_kanal_surum_esli_ise_esli_satirlar(iki_alan):
    hs, ref = iki_alan
    bs, bi, _ = KN.basvuru_konumu(ref)
    s = KN.basvuru_esle(hs, None, bs, bi, surum_esli=True)
    assert _adlar(s)["FUN_00001000"] == ("parse_alpha", KN.YONTEM_ESLI_DIZGI)
    assert s.kunye["basvuru_surumu_farkli_olabilir"] is False
    s2 = KN.basvuru_esle(hs, None, bs, bi)
    assert s2.kunye["basvuru_surumu_farkli_olabilir"] is True
    assert s2.kunye["surum"]["durum"] == KN.SURUM_BILINMIYOR


def _pk9_sahte(hukum, hedef=None, basvuru=None):
    return lambda *a, **k: {"kaynak": "pk9", "hukum": hukum,
                            "hedef": {"program": "prog", "durum": "tamam" if hedef else "yok", "surum": hedef,
                                      "kural": None, "celisen": 0},
                            "basvuru": {"program": "prog", "durum": "tamam" if basvuru else "yok", "surum": basvuru,
                                        "kural": None, "celisen": 0}}


def test_kanal_pk9_etiketi_kunyede_ve_ontanimda_bilinmiyor(iki_alan):
    """PK-9 yaması (ana oturum, 7 Aralık): künye ``surum_pk9`` taşır; sürüm okunamayan alanda eski davranış."""
    hs, ref = iki_alan
    bs, bi, _ = KN.basvuru_konumu(ref)
    s = KN.basvuru_esle(hs, None, bs, bi)
    assert s.kunye["surum_pk9"]["kaynak"] == "pk9" and s.kunye["surum_pk9"]["hukum"] == "bilinmiyor"
    assert s.kunye["basvuru_surumu_farkli_olabilir"] is True
    assert s.kunye["surum"] == {"durum": KN.SURUM_BILINMIYOR, "hedef": None, "basvuru": None}


def test_kanal_pk9_ayni_etiketi_dusurur_satir_secimini_degistirmez(iki_alan, monkeypatch):
    hs, ref = iki_alan
    bs, bi, _ = KN.basvuru_konumu(ref)
    once = KN.basvuru_esle(hs, None, bs, bi)
    monkeypatch.setattr(KN._surum, "surum_etiketi", _pk9_sahte("ayni", "3.8", "3.8"))
    s = KN.basvuru_esle(hs, None, bs, bi)
    assert s.kunye["basvuru_surumu_farkli_olabilir"] is False
    assert s.kunye["surum"] == {"durum": KN.SURUM_BILINMIYOR, "hedef": "3.8", "basvuru": "3.8"}
    # ölçülmüş satır seçimi (yöntem → güven) çağıranın ``surum_esli`` bayrağına bağlı kalır: adlar ve yöntemler aynı
    assert _adlar(s) == _adlar(once)
    assert _adlar(s)["FUN_00001000"][1] != KN.YONTEM_ESLI_DIZGI
    assert [a.guven for a in s.adlar] == [a.guven for a in once.adlar]


def test_kanal_pk9_farkli_ve_bilinmiyor(iki_alan, monkeypatch):
    hs, ref = iki_alan
    bs, bi, _ = KN.basvuru_konumu(ref)
    monkeypatch.setattr(KN._surum, "surum_etiketi", _pk9_sahte("farkli", "3.5a", "3.8"))
    s = KN.basvuru_esle(hs, None, bs, bi)
    assert s.kunye["basvuru_surumu_farkli_olabilir"] is True
    assert s.kunye["surum"] == {"durum": KN.SURUM_FARKLI, "hedef": "3.5a", "basvuru": "3.8"}
    # hüküm bilinmiyorsa PK-9'un tek taraflı okuması künyedeki sürüm dizgilerinin yerine GEÇMEZ
    monkeypatch.setattr(KN._surum, "surum_etiketi", _pk9_sahte("bilinmiyor", "3.5a", None))
    s2 = KN.basvuru_esle(hs, None, bs, bi)
    assert s2.kunye["surum"] == {"durum": KN.SURUM_BILINMIYOR, "hedef": None, "basvuru": None}
    assert s2.kunye["basvuru_surumu_farkli_olabilir"] is True


def test_kanal_esik_alti_yontem_kanit_satiri(iki_alan, monkeypatch):
    hs, ref = iki_alan
    tablo = dict(nl.MEASURED_PRE_NAME_PRECISION)
    tablo["basvuru:dizgi"] = (80, 100, round(baglama.wilson(80, 100)[0], 3))
    monkeypatch.setattr(KN, "MEASURED_PRE_NAME_PRECISION", tablo)
    s = KN.basvuru_esle(hs, None, *KN.basvuru_konumu(ref)[:2])
    adlar = _adlar(s)
    assert "FUN_00001000" not in adlar and adlar["FUN_00003000"][1] == KN.YONTEM_YAYILIM
    esik = [r for r in s.kanitlar if r["tur"] == KN.KANIT_ESIK_ALTI]
    assert {r["anahtar"] for r in esik} >= {"FUN_00001000"}
    assert all(r["nedenler"] == [KN.NEDEN_ESIK] for r in esik)


def test_yontem_ad_yazar_yuvarlamasiz_ve_olculmemis():
    assert KN.yontem_ad_yazar(KN.YONTEM_DIZGI) is True
    assert KN.yontem_ad_yazar("basvuru_bilinmeyen") is False
    assert KN.yontem_ad_yazar(None) is False
    for y, kanal in KN.YONTEM_KANALI.items():
        assert kanal in nl.MEASURED_REFERENCE_CHANNELS, y


def test_basvuru_konumu_yanindaki_json_ve_eksik(tmp_path):
    d = tmp_path / "duz"
    d.mkdir()
    (d / "bin").write_bytes(b"\0")
    st, ikili, neden = KN.basvuru_konumu(d / "bin")
    assert st is None and neden.startswith("static_yok")
    _yaz(d, "ghidra_functions.json", {"functions": []})
    st, ikili, neden = KN.basvuru_konumu(d / "bin")
    assert st is None and "ghidra_call_graph.json" in neden
    for ad in KN.GEREKLI_DOSYALAR[1:]:
        _yaz(d, ad, {})
    st, ikili, neden = KN.basvuru_konumu(d / "bin")
    assert st == d and ikili == d / "bin" and neden == ""


def test_kanal_eksik_static_veri_yok(tmp_path, iki_alan):
    hs, ref = iki_alan
    s = KN.basvuru_esle(hs, None, tmp_path / "yok", None)
    assert s.durum == KN.DURUM_VERI_YOK and "basvuru" in s.neden and s.adlar == []


# ---------------------------------------------------------------------------
# _feedback_naming_bindiff bağlantısı
# ---------------------------------------------------------------------------


def _pc(tmp_path: Path, **br) -> SimpleNamespace:
    cfg = Config()
    for k, v in br.items():
        setattr(cfg.binary_reconstruction, k, v)
    ws = SimpleNamespace(get_stage_dir=lambda name: tmp_path / "ws" / name)
    return SimpleNamespace(config=cfg, workspace=ws)


def _kos(tmp_path, hs, ref, *, acik, meta=None, extracted=None, monkeypatch=None):
    pc = _pc(tmp_path, reference_binary=str(ref), reference_db_path=str(tmp_path / "refdb_yok"),
             enable_anchored_reference_matching=acik)
    ctx = SimpleNamespace(pipeline_context=pc, artifacts={"pre_name_meta": meta or {}})
    conf_map: dict = {}
    names: dict = {}
    stats: dict = {}
    errors: list = []
    extracted = dict(extracted or {})
    fj = hs / "ghidra_functions.json"
    FB.run_bindiff(ctx=ctx, func_data=json.loads(fj.read_text()), string_data=None,
                   functions_json=fj, strings_json=hs / "ghidra_strings.json",
                   call_graph_json=hs / "ghidra_call_graph.json", bindiff_confidence_map=conf_map,
                   bindiff_names=names, extracted_names=extracted, stats=stats, errors=errors)
    return conf_map, names, extracted, stats, errors


def test_bayrak_kapali_binarydiffer_yolu_aynen(tmp_path, iki_alan, monkeypatch):
    hs, ref = iki_alan
    monkeypatch.setattr(KN, "basvuru_esle", lambda *a, **k: (_ for _ in ()).throw(AssertionError("çağrıldı")))
    monkeypatch.setattr(BinaryDiffer, "compare", lambda self, **kw: DiffResult(matches=[
        DiffMatch(ref_name="parse_alpha", ref_address="0x11000", target_name="FUN_00001000",
                  target_address="0x1000", confidence=0.85, method="string_refs")]))
    # BinaryDiffer başvurunun yanındaki JSON'ları okur: raw/ yanına koy
    (ref.parent / "ghidra_functions.json").write_text(
        (ref.parent.parent / "static" / "ghidra_functions.json").read_text())
    conf_map, names, _ex, stats, errors = _kos(tmp_path, hs, ref, acik=False)
    assert errors == []
    assert conf_map == {"FUN_00001000": ("parse_alpha", 0.85, "string_refs")}
    assert "anchored_reference" not in stats
    assert not (tmp_path / "ws" / "reconstructed").exists() or not any(
        "basvuru" in p.read_text() for p in (tmp_path / "ws" / "reconstructed").rglob("*.json"))


@pytest.mark.parametrize("deger", ["true", 1, "1", None])
def test_bayrak_yalniz_gercek_true_acar(deger):
    pc = SimpleNamespace(config=SimpleNamespace(binary_reconstruction=SimpleNamespace(
        enable_anchored_reference_matching=deger)))
    assert FB.anchored_enabled(pc) is False


def test_bayrak_ontanimi_kapali():
    assert Config().binary_reconstruction.enable_anchored_reference_matching is False
    assert FB.anchored_enabled(SimpleNamespace(config=Config())) is False


def test_bayrak_acik_adlar_haritada_yontem_basvuru(tmp_path, iki_alan):
    hs, ref = iki_alan
    conf_map, names, extracted, stats, errors = _kos(tmp_path, hs, ref, acik=True)
    assert errors == []
    assert conf_map["FUN_00001000"] == ("parse_alpha", nl.measured_channel_confidence("basvuru:dizgi"),
                                        KN.YONTEM_DIZGI)
    assert conf_map["FUN_00003000"] == ("run_gamma", nl.measured_channel_confidence("basvuru:yayilim"),
                                        KN.YONTEM_YAYILIM)
    assert names["FUN_00001000"] == "parse_alpha" and extracted["FUN_00003000"] == "run_gamma"
    # jenerik başvuru adı, aile, tek aday, bilinen sorgu: ad haritasında yok
    for anahtar in ("FUN_00002000", "FUN_00004000", "FUN_00005000", "FUN_00006000", "helper_known"):
        assert anahtar not in conf_map
    st = stats["anchored_reference"]
    assert st["durum"] == KN.DURUM_TAMAM and st["ad_verilen"] == len(conf_map)
    assert st["urun_bilinen_farki"] == 1           # "entry": ölçüm tanımında jenerik, ürünün _is_unnamed'inde değil
    assert stats["bindiff_matches"] == len(conf_map)
    # geçici satır listeleri stats'ta kalmaz
    assert not any(k.startswith("_anchored") for k in stats)


def test_bayrak_acik_kanit_ve_ad_kaydi_koken_kaydina(tmp_path, iki_alan):
    hs, ref = iki_alan
    src = tmp_path / "ws" / "reconstructed" / "src"
    src.mkdir(parents=True)
    (src / nl.NAMING_PROVENANCE_FILE).write_text(json.dumps({"global": {"x": 1}}), encoding="utf-8")
    _kos(tmp_path, hs, ref, acik=True)
    data = json.loads((src / nl.NAMING_PROVENANCE_FILE).read_text(encoding="utf-8"))
    assert data["global"] == {"x": 1}
    kanit = data[FB.REFERENCE_EVIDENCE_SECTION]
    assert {r["tur"] for r in kanit} == {KN.KANIT_AILE, KN.KANIT_TEK_ADAY}
    assert all(r["kaynak"] == FB.KAYNAK_BASVURU and r["basvuru"] == "refprog" for r in kanit)
    adlar = {r["anahtar"]: r for r in data[FB.REFERENCE_NAMES_SECTION]}
    r = adlar["FUN_00001000"]
    assert r["ozgun_ad"] == "parse_alpha" and r["yontem"] == KN.YONTEM_DIZGI
    assert r["basvuru_surumu_farkli_olabilir"] is True and r["surum_durumu"] == KN.SURUM_BILINMIYOR
    assert "FUN_00004000" not in adlar


def test_bayrak_acik_korunan_on_ad_ezilmez(tmp_path, iki_alan):
    hs, ref = iki_alan
    meta = {"FUN_00001000": {"kind": baglama.KIND_MAIN, "name": "main"}}
    _c, _n, extracted, stats, errors = _kos(tmp_path, hs, ref, acik=True, meta=meta,
                                            extracted={"FUN_00001000": "main"})
    assert errors == []
    assert extracted["FUN_00001000"] == "main"
    assert stats["bindiff_protected_pre_names"] == 1


def test_bayrak_acik_basvuru_static_yoksa_veri_yok(tmp_path, iki_alan):
    hs, _ref = iki_alan
    d = tmp_path / "duz"
    d.mkdir()
    (d / "bin").write_bytes(b"\0")
    conf_map, _n, _e, stats, errors = _kos(tmp_path, hs, d / "bin", acik=True)
    assert conf_map == {} and errors == []
    assert stats["anchored_reference"]["durum"] == KN.DURUM_VERI_YOK
    assert stats["anchored_reference"]["neden"].startswith("static_yok")


def test_hedef_static_calisma_alanindan_deobfuscated_kopyasindan_degil(tmp_path, iki_alan):
    """Ürün koşusunda ``functions_json`` ``deobfuscated/`` kopyasıdır (yanında xref / CFG yok); hedef ``static/``
    çalışma alanının aşama dizininden alınır (ilk ürün koşusunda kanal bu yüzden ``veri_yok`` vermişti)."""
    hs, ref = iki_alan
    deob = tmp_path / "deob"
    deob.mkdir()
    (deob / "ghidra_functions.json").write_text((hs / "ghidra_functions.json").read_text())
    pc = _pc(tmp_path, reference_binary=str(ref), reference_db_path=str(tmp_path / "refdb_yok"),
             enable_anchored_reference_matching=True)
    pc.workspace = SimpleNamespace(get_stage_dir=lambda name: hs if name == "static" else tmp_path / "ws" / name)
    conf_map: dict = {}
    stats: dict = {}
    FB.run_bindiff(ctx=SimpleNamespace(pipeline_context=pc, artifacts={}),
                   func_data=json.loads((deob / "ghidra_functions.json").read_text()), string_data=None,
                   functions_json=deob / "ghidra_functions.json", strings_json=deob / "s.json",
                   call_graph_json=deob / "cg.json", bindiff_confidence_map=conf_map, bindiff_names={},
                   extracted_names={}, stats=stats, errors=[])
    assert stats["anchored_reference"]["durum"] == KN.DURUM_TAMAM
    assert conf_map["FUN_00001000"][0] == "parse_alpha"


def test_bayrak_acik_eslesici_hatasi_ad_yazdirmaz(tmp_path, iki_alan, monkeypatch):
    hs, ref = iki_alan

    def patla(*a, **k):
        raise ValueError("bozuk")
    monkeypatch.setattr(KN, "basvuru_esle", patla)
    conf_map, _n, _e, stats, errors = _kos(tmp_path, hs, ref, acik=True)
    assert conf_map == {} and stats["anchored_reference"]["durum"] == "hata"
