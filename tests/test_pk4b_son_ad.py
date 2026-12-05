"""PK-4b: ürünün koda yazdığı SON işlev adı — ölçüm aracı (``kod_adi``, ``urun_olc --harita``) ve temiz
çıktının ad haritası / dizini (``output_formatter``).

Sentetik veriyle koşar (gerçek GT, Ghidra ya da ürün koşusu yok). Kilitlenen davranışlar:
  (a) tanım adı kuralı: tek başına ``{`` satırı, çok satırlı imza, yorum / önişlemci / ``;`` durağı, en çok
      ``IMZA_SATIR_SINIRI`` satır; bulunamazsa ``None``;
  (b) dizin okuma: birleşik dosya, dosyasız kayıt, diskte olmayan dosya, tanımı okunamayan dosya ayrı sayılır,
      ölçüye girmez; anahtar ``FUN_<adres:08x>``; çıktı dizini ``<ikili dizini>/out``;
  (c) köken seçimi: adın ilk göründüğü kaynak (c_namer katmanı, sonra o yinelemenin kararı);
  (d) ``urun_olc``: ``--harita`` öntanımı ``son``; ``son``da birleştiricinin uyguladığı ad ölçülür, ``ilk``
      ölçmez; iki yöntemin farkı sınıflarıyla (Mach-O ``_`` öneki ayrı) yazılır; ``ilk``in JSON'u alan eklemez;
  (e) biçimleyici: birleştiricinin uyguladığı (koddaki) ad ``mappings``'e ve dizinin ``ad``'ına girer; kararı
      olmayan çıktı bayt eşit kalır.
Mutasyon koruması: ``scripts/measurement/mutation_specs_pk4b.json``.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_KOK = Path(__file__).resolve().parents[1]
_OLCUM = _KOK / "scripts" / "measurement"
_spec = importlib.util.spec_from_file_location("urun_olc_pk4b", _OLCUM / "urun_olc.py")
uo = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = uo
_spec.loader.exec_module(uo)
ks1 = uo.ks1
ka = uo.kod_adi

ZAMAN = "20261110_000000"


# ---------------------------------------------------------------------------------------------
# (a) tanım adı


def test_tanim_adi_tek_satir_ve_cok_satir():
    assert ka.tanim_adi_metinden("/* yorum */\nint foo(int a)\n{\n  return a;\n}\n") == "foo"
    metin = "// @calls bar\nundefined8\nbaz(long param_1,\n    char *param_2)\n{\n  bar();\n}\n"
    assert ka.tanim_adi_metinden(metin) == "baz"


def test_tanim_adi_duraklar_ve_yokluk():
    # önişlemci satırı imza bloğunu keser: yalnız altındaki satır imzadır
    assert ka.tanim_adi_metinden("#include \"types.h\"\nvoid qux(void)\n{\n}\n") == "qux"
    # ``;`` ile biten bildirim satırı imza değildir
    assert ka.tanim_adi_metinden("int bar(int);\n{\n}\n") is None
    assert ka.tanim_adi_metinden("int foo(void) {\n}\n") is None       # tek başına ``{`` yok
    assert ka.tanim_adi_metinden("") is None
    # imza bloğu en çok 8 dolu satır (ön kayıt; sabit sayıyla sınanır): sınırın ötesindeki ad görülmez
    assert ka.IMZA_SATIR_SINIRI == 8
    uzun = "void uzak(\n" + "".join(f"  int p{i},\n" for i in range(8)) + "  int z)\n{\n}\n"
    assert ka.tanim_adi_metinden(uzun) is None
    kisa = "void yakin(\n" + "".join(f"  int p{i},\n" for i in range(6)) + "  int z)\n{\n}\n"
    assert ka.tanim_adi_metinden(kisa) == "yakin"


# ---------------------------------------------------------------------------------------------
# (b) dizin okuma


def _birim(src: Path, dosya: str, ad: str) -> None:
    yol = src / dosya
    yol.parent.mkdir(parents=True, exist_ok=True)
    yol.write_text(f"// Function: {ad}\n#include \"types.h\"\n\nvoid {ad}(void)\n{{\n  return;\n}}\n",
                   encoding="utf-8")


def _dizin(src: Path, kayitlar: list[dict]) -> Path:
    src.mkdir(parents=True, exist_ok=True)
    yol = src / "function_index.json"
    yol.write_text(json.dumps({"sema": "karadul-function-index/1", "duzen": "kume", "sayim": {},
                               "fonksiyonlar": kayitlar}), encoding="utf-8")
    return yol


def test_kod_adlari_sayaclar(tmp_path):
    src = tmp_path / "out" / "src"
    _birim(src, "src/a.c", "alpha")
    _birim(src, "src/b.c", "FUN_00001020")
    (src / "src" / "bos.c").write_text("int x;\n", encoding="utf-8")
    dizin = _dizin(src, [
        {"adres": "1010", "dosya": "src/a.c", "birlesik": False},
        {"adres": "1020", "dosya": "src/b.c", "birlesik": False},
        {"adres": "1030", "dosya": "src/thunks.c", "birlesik": True},
        {"adres": "1040", "dosya": None, "neden": "agacta_yok"},
        {"adres": "1050", "dosya": "src/yok.c", "birlesik": False},
        {"adres": "1060", "dosya": "src/bos.c", "birlesik": False},
        {"adres": "zz", "dosya": "src/a.c"},
    ])
    adlar, sayac = ka.kod_adlari(dizin)
    assert adlar == {0x1010: "alpha", 0x1020: "FUN_00001020"}
    assert sayac == {ka.D_TANIM: 2, ka.D_BIRLESIK: 1, ka.D_DOSYASIZ: 1, ka.D_DOSYA_YOK: 1,
                     ka.D_TANIM_YOK: 1, ka.D_ADRES_YOK: 1}


def test_cikti_dizini_ve_anahtar(tmp_path):
    kosu = tmp_path / "kol" / "debian" / "p" / "e" / "ws" / "workspaces" / "e" / ZAMAN
    assert ka.cikti_dizini(kosu) == tmp_path / "kol" / "debian" / "p" / "e" / "out"
    assert ka.dizin_yolu(kosu) == tmp_path / "kol" / "debian" / "p" / "e" / "out" / "src" / "function_index.json"
    assert ka.yer_tutucu(0x1149) == "FUN_00001149"
    assert ka.yer_tutucu(0x100003F00) == "FUN_100003f00"


# ---------------------------------------------------------------------------------------------
# (c) köken seçimi


def _rec(ws: Path, katman: str, harita: dict, koken: dict | None = None, kararlar: dict | None = None) -> None:
    d = ws / "reconstructed" / katman
    d.mkdir(parents=True, exist_ok=True)
    (d / "naming_map.json").write_text(json.dumps({"global": harita, "per_function": {}}), encoding="utf-8")
    veri = {"global": koken or {}}
    if kararlar is not None:
        veri["name_merger"] = {"decisions": kararlar}
    (d / "naming_provenance.json").write_text(json.dumps(veri), encoding="utf-8")


def _karar(ad, kaynaklar=("bindiff_string_refs",), uygulandi=True):
    return {"name": ad, "applied_name": ad if uygulandi else None, "confidence": 0.85,
            "sources": list(kaynaklar), "method": "bayesian_single", "dropped": None if uygulandi else "x"}


def test_kaynak_katmanlari_ve_koken_secimi(tmp_path):
    ws = tmp_path / "ws"
    _rec(ws, "src", {"FUN_00001010": "c0"}, {"FUN_00001010": {"new_name": "c0", "strategy": "s0"}},
         {"FUN_00001020": _karar("_ref"), "FUN_00001030": _karar("dusen", uygulandi=False)})
    _rec(ws, "src_iter1", {"FUN_00001010": "c0", "FUN_00001020": "ref"},
         {"FUN_00001010": {"new_name": "c0", "strategy": "s1"}, "FUN_00001020": {"strategy": "on_ad"}})
    (ws / "reconstructed" / "name_merger_provenance_iter1.json").write_text(json.dumps(
        {"name_merger": {"decisions": {"FUN_00001040": _karar("son_karar", ("bindiff_basvuru_dizgi",))}}}))
    kat = ka.kaynak_katmanlari(ws / "reconstructed")
    # karar bölümü olmayan köken kaydı karar katmanı vermez (src_iter1)
    assert [t for t, _, _ in kat] == ["harita", "karar", "harita", "karar"]
    assert kat[1][1] == {"FUN_00001020": "_ref"}                 # uygulanmayan karar alınmaz
    # adın ilk göründüğü katman: c0 ilk katmanda (strateji s0), sonraki katmandaki aynı ad değil
    assert ka.koken_sec("FUN_00001010", "c0", kat)["strategy"] == "s0"
    assert ka.koken_sec("FUN_00001020", "_ref", kat)["strategy"] == "birlestirici:bindiff_string_refs"
    assert ka.koken_sec("FUN_00001020", "ref", kat)["strategy"] == "on_ad"
    assert ka.koken_sec("FUN_00001040", "son_karar", kat)["strategy"] == "birlestirici:bindiff_basvuru_dizgi"
    assert ka.koken_sec("FUN_00001050", "hic", kat) is None


# ---------------------------------------------------------------------------------------------
# (d) urun_olc --harita


def _ikili_kur(kok: Path, fonksiyonlar: list[tuple[int, str]], kod: dict[int, str], ilk: dict[str, str],
               kararlar: dict | None = None) -> Path:
    """Debian düzeninde tek ikili: Ghidra fonksiyonları, ilk harita, (birleştirici kararı), out/src + dizin."""
    taban = kok / "prog" / "elf"
    ws = taban / "ws" / "workspaces" / "elf" / ZAMAN
    (ws / "static").mkdir(parents=True)
    (ws / "static" / "ghidra_functions.json").write_text(json.dumps({"functions": [
        {"name": ad, "address": f"{a:08x}", "is_thunk": False, "is_external": False, "size": 4}
        for a, ad in fonksiyonlar]}))
    (ws / "static" / "ghidra_strings.json").write_text(json.dumps({"strings": []}))
    (ws / "raw").mkdir()
    (ws / "raw" / "target_info.json").write_text(json.dumps({"file_hash": "sha-1"}))
    (ws / "reports").mkdir()
    (ws / "reports" / "report.json").write_text(json.dumps({"environment": {"ghidra": {"version": "12.1.2"}}}))
    _rec(ws, "src", ilk, {k: {"new_name": v, "strategy": "string_context", "sub_channel": "oz_ad",
                              "label": "doğrulanmadı"} for k, v in ilk.items()}, kararlar)
    src = taban / "out" / "src"
    kayitlar = []
    for a, ad in sorted(kod.items()):
        _birim(src, f"src/u{a:x}.c", ad)
        kayitlar.append({"adres": f"{a:x}", "dosya": f"src/u{a:x}.c", "birlesik": False})
    _dizin(src, kayitlar)
    (taban / "BITTI").write_text("0\n")
    return taban


@pytest.fixture
def ikili(tmp_path, monkeypatch):
    kok = tmp_path / "debian"
    _ikili_kur(kok, [(0x1010, "FUN_00001010"), (0x1020, "FUN_00001020"), (0x1030, "FUN_00001030"),
                     (0x1040, "main")],
               kod={0x1010: "alpha", 0x1020: "_beta", 0x1030: "gamma", 0x1040: "main"},
               ilk={"FUN_00001010": "alpha", "FUN_00001020": "beta"},
               kararlar={"FUN_00001020": _karar("_beta"), "FUN_00001030": _karar("gamma")})
    gt_ = ks1.GtBirimi(adlar={0x1010: ["alpha"], 0x1020: ["beta"], 0x1030: ["gamma"], 0x1040: ["main"]},
                       nufus={0x1010, 0x1020, 0x1030}, export_gt=set(), kunye={"gt": "sentetik"})
    monkeypatch.setattr(ks1, "gt_elf", lambda e, indir: gt_)
    monkeypatch.setattr(ks1, "BEKLENEN_ELF", {"debian/prog": 1})
    return kok


def test_olc_son_ve_ilk(ikili):
    elfler = ks1.elfleri_topla(None, ikili)
    son = uo.olc(elfler, None, None, beklenen={"debian/prog": 1}, harita=uo.HARITA_SON)
    ilk = uo.olc(elfler, None, None, beklenen={"debian/prog": 1}, harita=uo.HARITA_ILK)
    vs, vi = son["birimler"]["debian/prog"]["elfler"]["elf"], ilk["birimler"]["debian/prog"]["elfler"]["elf"]
    # son: koddaki üç ad (alpha doğru, _beta ELF'te yanlış, gamma doğru); ilk: c_namer'ın iki adı
    assert (vs["ad_verilen"], vs["dogru"], vs["nufusta_dogru"]) == (3, 2, 2)
    assert (vi["ad_verilen"], vi["dogru"]) == (2, 2)
    assert vs["yontem_farki"]["siniflar"] == {uo.FARK_AYNI: 1, uo.FARK_YALNIZ_SON: 1, uo.FARK_YALNIZ_ILK: 0,
                                              uo.FARK_ALT_CIZGI: 1, uo.FARK_AD_FARKLI: 0}
    assert vs["yontem_farki"]["ilk"] == {"ad_verilen": 2, "dogru": 2, "nufusta_dogru": 2}
    assert son["harita"] == uo.HARITA_SON and son["yontem_farki"]["olculemedi"] == 0
    assert son["yontem_farki"]["son"]["nufusta_dogru"] == 2
    # ilk'in JSON'u PK-4b öncesi alanları taşır (yeni alan yok)
    assert not {"harita", "yontem_farki", "kod_adi_sha256"} & set(ilk)
    assert not {"yontem_farki", "kod_sayaci", "nufusta_dogru"} & set(vi)
    # köken: birleştiricinin adı kanal ``birlestirici:<kaynak>`` ile
    kanallar = son["toplam"]["kanal"]
    assert "birlestirici:bindiff_string_refs" in kanallar


def test_son_dizinsiz_kosu_bitmemis(ikili):
    (ikili / "prog" / "elf" / "out" / "src" / "function_index.json").unlink()
    elfler = ks1.elfleri_topla(None, ikili)
    with pytest.raises(uo.OnkosulHatasi):
        uo.olc(elfler, None, None, beklenen={"debian/prog": 1}, harita=uo.HARITA_SON)
    # ilk haritası duruyor: eski yöntem ölçer
    assert uo.olc(elfler, None, None, beklenen={"debian/prog": 1}, harita=uo.HARITA_ILK)["birimler"]
    with pytest.raises(ValueError):
        uo.olc(elfler, None, None, harita="baska")


def test_cli_harita_oentanimi_son(ikili, tmp_path):
    cikti = tmp_path / "olcum.json"
    md = tmp_path / "olcum.md"
    assert uo.main(["olc", "--kok-debian", str(ikili), "--json", str(cikti), "--md", str(md)]) == 0
    belge = json.loads(cikti.read_text(encoding="utf-8"))
    assert belge["harita"] == uo.HARITA_SON
    assert "Yöntem farkı (son ↔ ilk harita)" in md.read_text(encoding="utf-8")
    assert uo.main(["olc", "--kok-debian", str(ikili), "--harita", "ilk", "--json", str(cikti)]) == 0
    assert "harita" not in json.loads(cikti.read_text(encoding="utf-8"))


def test_yontem_farki_siniflari():
    k = lambda a, ad: {"adres": a, "ad": ad, "durum": "dogru", "nufusta": True}   # noqa: E731
    f = uo.yontem_farki([k(1, "a"), k(2, "_b"), k(3, "c"), k(5, "e")], [k(1, "a"), k(2, "b"), k(3, "x"), k(4, "d")])
    assert f["siniflar"] == {uo.FARK_AYNI: 1, uo.FARK_ALT_CIZGI: 1, uo.FARK_AD_FARKLI: 1, uo.FARK_YALNIZ_ILK: 1,
                             uo.FARK_YALNIZ_SON: 1}


# ---------------------------------------------------------------------------------------------
# (e) biçimleyici: temiz ad haritası ve dizinin ``ad``'ı

from karadul.core.output_formatter import SOURCE_NAME_MERGER, OutputFormatter  # noqa: E402
from karadul.core.result import PipelineResult  # noqa: E402
from karadul.core.workspace import Workspace  # noqa: E402
from karadul.reconstruction import cikti_agaci as ca  # noqa: E402


def _bicimleyici(tmp_path: Path, kararlar: dict | None, ilk: dict, iter1: dict | None = None,
                 karar_iter1: dict | None = None) -> tuple[OutputFormatter, Path]:
    ws = tmp_path / "ws"
    (ws / "static").mkdir(parents=True)
    (ws / "static" / "ghidra_functions.json").write_text(json.dumps({"functions": [
        {"name": f"FUN_{a:08x}", "address": f"{a:08x}"} for a in (0x1010, 0x1020, 0x1030, 0x1040)]}))
    _rec(ws, "src", ilk, {k: {"new_name": v, "strategy": "s"} for k, v in ilk.items()}, kararlar)
    if iter1 is not None:
        _rec(ws, "src_iter1", iter1, {k: {"new_name": v, "strategy": "s"} for k, v in iter1.items()},
             karar_iter1)
    w = Workspace(tmp_path, "t", workspace_dir=ws)
    f = OutputFormatter(w, PipelineResult(target_name="t", target_hash=""))
    f._warnings = []
    return f, tmp_path / "out" / "src"


def _temiz_dizin(src: Path, birimler: dict[int, str], ad: dict[int, str] | None = None,
                 yazilmadi: frozenset = frozenset(), birlesik: frozenset = frozenset()) -> Path:
    kayitlar = []
    for a, tanim in sorted(birimler.items()):
        dosya = "src/thunks.c" if a in birlesik else f"src/u{a:x}.c"
        _birim(src, dosya, tanim)      # birleşik dosya da karar adını tanımlar: atlama kuralı sınanır
        k = {"adres": f"{a:x}", "birim": f"FUN_{a:08x}", "dosya": dosya, "grup": "src",
             "yol_kaynagi": "kume", "kume": "src", "kume_yolu": dosya}
        if ad and a in ad:
            k.update({"ad": ad[a], "etiket": "doğrulanmadı", "guven": None, "kanal": "s"})
        k["birlesik"] = a in birlesik
        k["donusum"] = []
        if a in yazilmadi:
            k["ad_yazilmadi"] = "ad_kodda_yok"
        kayitlar.append(k)
    src.mkdir(parents=True, exist_ok=True)
    yol = src / "function_index.json"
    yol.write_text(ca.dizin_metni({"sema": ca.SEMA, "duzen": "kume",
                                   "sayim": {"ad_kodda_yok": len(yazilmadi), "ad_kodda_yok_uygun": 0},
                                   "fonksiyonlar": kayitlar}), encoding="utf-8")
    return yol


def test_birlestirici_kayitlari_yalniz_uygulanan_ust_veri_disi(tmp_path):
    ust = {**_karar("objc_ad"), "label": "üst veriden"}
    f, _ = _bicimleyici(tmp_path, {"FUN_00001020": _karar("_beta"), "FUN_00001030": _karar("x", uygulandi=False),
                                   "FUN_00001040": ust}, {"FUN_00001010": "alpha"},
                        iter1={"FUN_00001010": "alpha"}, karar_iter1={"FUN_00001020": _karar("beta2")})
    rec = f._workspace.get_stage_dir("reconstructed")
    kayit = f._merger_applied_records(rec, [rec / "src" / "naming_map.json", rec / "src_iter1" / "naming_map.json"])
    assert sorted(kayit) == ["FUN_00001020"]
    assert [r["new_name"] for r in kayit["FUN_00001020"]] == ["_beta", "beta2"]       # kronolojik
    r = kayit["FUN_00001020"][0]
    assert (r["source"], r["channel"], r["confidence"], r["label"]) == (
        SOURCE_NAME_MERGER, "bindiff_string_refs", 0.85, "doğrulanmadı")


def test_harita_birlestirici_adini_kod_denetimiyle_alir(tmp_path):
    # c_namer'ın sonraki yinelemesi ön eksiz adı yazmış (koda gitmemiş); kodda birleştiricinin adı
    f, src = _bicimleyici(tmp_path, {"FUN_00001020": _karar("_beta"), "FUN_00001030": _karar("gamma")},
                          {"FUN_00001010": "alpha"}, iter1={"FUN_00001010": "alpha", "FUN_00001020": "beta"})
    _temiz_dizin(src, {0x1010: "alpha", 0x1020: "_beta", 0x1030: "FUN_00001030"})
    nm = f._build_naming_map(src, "c")
    assert nm["mappings"]["FUN_00001020"]["new_name"] == "_beta"
    assert nm["mappings"]["FUN_00001020"]["source"] == SOURCE_NAME_MERGER
    assert "FUN_00001020" not in nm["candidates"]
    assert "FUN_00001030" not in nm["mappings"]       # kodda olmayan karar (kod hâlâ FUN_) girmez
    assert nm["sources"][-1] == SOURCE_NAME_MERGER
    assert nm["total_mappings"] == len(nm["mappings"]) == 2


def test_harita_ve_dizin_kararsiz_degismez(tmp_path):
    f, src = _bicimleyici(tmp_path, None, {"FUN_00001010": "alpha", "FUN_00001020": "beta"})
    yol = _temiz_dizin(src, {0x1010: "alpha", 0x1020: "FUN_00001020"}, ad={0x1010: "alpha"},
                       yazilmadi=frozenset({0x1020}))
    once = yol.read_bytes()
    assert f._align_index_names(src) == 0
    assert yol.read_bytes() == once
    nm = f._build_naming_map(src, "c")
    assert nm["sources"] == ["c_namer"]
    assert sorted(nm["mappings"]) == ["FUN_00001010"] and nm["candidates"]["FUN_00001020"]["reason"] == "not_in_code"


def test_dizin_ad_hizalama(tmp_path):
    f, src = _bicimleyici(tmp_path, {"FUN_00001020": _karar("_beta"), "FUN_00001030": _karar("gamma"),
                                     "FUN_00001040": _karar("delta")},
                          {"FUN_00001010": "alpha"}, iter1={"FUN_00001010": "alpha", "FUN_00001020": "beta"})
    yol = _temiz_dizin(src, {0x1010: "alpha", 0x1020: "_beta", 0x1030: "FUN_00001030", 0x1040: "delta"},
                       ad={0x1010: "alpha"}, yazilmadi=frozenset({0x1020}), birlesik=frozenset({0x1040}))
    assert f._align_index_names(src) == 1
    d = json.loads(yol.read_text(encoding="utf-8"))
    k = {r["adres"]: r for r in d["fonksiyonlar"]}
    assert k["1020"]["ad"] == "_beta" and "ad_yazilmadi" not in k["1020"]
    assert (k["1020"]["etiket"], k["1020"]["guven"], k["1020"]["kanal"]) == (
        "doğrulanmadı", 0.85, "bindiff_string_refs")
    # alan sırası kurucununki (ad alanları ``birlesik``ten önce); dosya / birim değişmez
    assert list(k["1020"]) == ["adres", "birim", "dosya", "grup", "yol_kaynagi", "kume", "kume_yolu", "ad",
                               "etiket", "guven", "kanal", "birlesik", "donusum"]
    assert (k["1020"]["dosya"], k["1020"]["birim"]) == ("src/u1020.c", "FUN_00001020")
    assert "ad" not in k["1030"]                  # kod hâlâ FUN_: karar kodda yok
    assert "ad" not in k["1040"]                  # birleşik dosya: dokunulmaz
    assert k["1010"]["ad"] == "alpha"
    assert d["sayim"]["ad_kodda_yok"] == 0 and d["sayim"]["ad_kodda_yok_uygun"] == 0
    assert yol.read_text(encoding="utf-8") == ca.dizin_metni(d)
