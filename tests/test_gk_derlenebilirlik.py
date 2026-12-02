"""GK-A: derlenebilirlik ölçüm aracının sınaması (``scripts/measurement/gk_derlenebilirlik.py``).

Yapay C dosyaları (her hata sınıfına bir örnek) geçici bir projede derlenir;
hiçbir şey çalıştırılmaz (``-fsyntax-only``; nesne kipinde ``-c``, nesne
bağlanmaz). clang yoksa derleyici isteyen testler görünür biçimde atlanır.

Gerçek veri testi (GK-0'nun 24 Kasım çıktısıyla dosya düzeyinde eşitlik)
yalnız ölçüm kökleri bu makinede varsa koşar; yoksa atlanır.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

KOK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KOK / "scripts" / "measurement"))

import gk_derlenebilirlik as G  # noqa: E402
from tests._dis_ornek import ornek  # noqa: E402

CLANG_VAR = G.derleyici_kunyesi(G.C_DERLEYICISI) is not None
clang_gerek = pytest.mark.skipif(not CLANG_VAR, reason=f"derleyici yok: {G.C_DERLEYICISI} (sayı üretilmez)")

ARGE_BETIGI = KOK / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py"
# TS-1: kalıcı örnek kökü (tests/_dis_ornek.py): cat_src = S8 tabanı 534e252b'nin cat out/src klonu;
# gk0/{onsoz,urun_s8}/debian__cat/dosyalar.jsonl = GK-0'nun 24 Kasım kayıtları (30 Kasım'da silindi, kopyası yok).
CAT_SRC = ornek("gk0", "cat_src")
GK0 = ornek("gk0")


def _arge_modulu():
    spec = importlib.util.spec_from_file_location("gk0_derlenebilirlik", ARGE_BETIGI)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Yapay proje
# ---------------------------------------------------------------------------

YAPAY_BASLIK_METNI = """\
#ifndef _TYPES_H_
#define _TYPES_H_
#include <stdint.h>
typedef uint32_t uint;
struct full { int a; };
struct incomplete;
#endif
"""

#: dosya adı → (gövde, beklenen ilk hata sınıfı ya da None = geçer)
ORNEKLER: dict[str, tuple[str, str | None]] = {
    "gecer": ("int gecer(int a) { return a + 1; }\n", None),
    "eksik_islev": ("int f1(void) { return undeclared_fn(1); }\n", "eksik_bildirim_islev"),
    "eksik_tanimlayici": ("int f2(void) { return DAT_00401000; }\n", "eksik_bildirim_tanimlayici"),
    "bilinmeyen_tip": ("int f3(undefined4 x) { return (int)x; }\n", "bilinmeyen_tip_adi"),
    "tip_celiskisi": ("int g(int);\nlong g(int a) { return a; }\n", "tip_celiskisi_bildirim"),
    "yeniden_tanim": ("int h(void) { return 0; }\nint h(void) { return 1; }\n", "yeniden_tanim"),
    "tamamlanmamis": ("int f4(struct incomplete *p) { return (int)sizeof(*p); }\n", "tamamlanmamis_tip"),
    "uye_yok": ("int f5(struct full *p) { return p->b; }\n", "uye_yok"),
    "uye_erisimi": ("int f6(int x) { return x.a; }\n", "uye_erisimi_tip"),
    "cagri_tip": ("static int k(int a) { return a; }\nint f7(void) { return k(1, 2); }\n", "cagri_tip"),
    "deger_tip": ("struct full v;\nint f8(void) { int x = v; return x; }\n", "deger_tip_uyusmazligi"),
    "ortuk_int": ("f9(void) { return 0; }\n", "ortuk_int"),
    "sozdizimi": ("int f10(void) { return 0 }\n", "sozdizimi_beklenen"),
    "dosya_yok": ("#include \"yok_boyle.h\"\nint f11(void) { return 0; }\n", "onislemci_dosya_yok"),
    "baslik": ("#include \"bozuk.h\"\nint f12(void) { return 0; }\n", "sozdizimi_beklenen"),
}


def _proje(kok: Path, ornekler: dict[str, tuple[str, str | None]] = ORNEKLER, report: dict | None = None) -> Path:
    """``kok/out/src`` altında include/ + src/ kurar; ``report.json`` ``kok/out``'a."""
    proje = kok / "out" / "src"
    (proje / "include").mkdir(parents=True)
    (proje / "src" / "alt").mkdir(parents=True)
    (proje / "include" / "types.h").write_text(YAPAY_BASLIK_METNI, encoding="utf-8")
    (proje / "include" / "bozuk.h").write_text("int bozuk_x = ;\n", encoding="utf-8")
    for i, (ad, (govde, _)) in enumerate(ornekler.items()):
        metin = f'#include "types.h"\n\n// Function: {ad}\n// Address:  {0x00100000 + 0x10 * i:08x}\n\n{govde}'
        (proje / "src" / "alt" / f"{ad}.c").write_text(metin, encoding="utf-8")
    if report is not None:
        (kok / "out" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return proje


ELF_REPORT = {
    "pipeline": {"stages": {"identify": {"stats": {"target_type": "elf_binary"}}, "static": {"stats": {}}}},
    "report_sections": {"anti_debug": {"summary": "scanned (bytes layer desteklenmiyor (elf/arm64: x86 ...)"}},
}


def _olc(proje: Path, cikti: Path, *ek: str, ad: str = "o") -> dict:
    kod = G.main(["olc", "--kok", f"yapay={proje}", "--cikti", str(cikti), "--is", "2", "--ad", ad, *ek])
    assert kod == 0
    return json.loads((cikti / "ozet" / f"{ad}.json").read_text(encoding="utf-8"))


def _kayitlar(ozet: dict) -> dict[str, dict]:
    with open(ozet["dosyalar_jsonl"], encoding="utf-8") as fh:
        return {Path(json.loads(s)["dosya"]).stem: json.loads(s) for s in fh}


def _agac_ozeti(kok: Path) -> dict[str, str]:
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()}


# ---------------------------------------------------------------------------
# Kopya çekirdek GK-0 ile aynı (derleyici gerekmez)
# ---------------------------------------------------------------------------

def test_cekirdek_gk0_ile_ayni():
    eski = _arge_modulu()
    assert G.ONSOZ_METNI == eski.ONSOZ_METNI
    assert G.TEMEL_BAYRAKLAR == eski.TEMEL_BAYRAKLAR
    assert G.TANI_BAYRAKLARI == eski.TANI_BAYRAKLARI
    assert G.TYPES_H_KORUMASI == eski.TYPES_H_KORUMASI
    assert G.DOSYA_BASINA_SAKLANAN == eski.DOSYA_BASINA_SAKLANAN
    assert G.ONTANIM_TOHUM == eski.ONTANIM_TOHUM
    assert [(a, d.pattern) for a, d in G._SINIFLAR] == [(a, d.pattern) for a, d in eski._SINIFLAR]
    assert [(a, d.pattern) for a, d in G._AD_AILELERI] == [(a, d.pattern) for a, d in eski._AD_AILELERI]
    metin = (KOK / "karadul" / "reconstruction" / "c_project_builder.py").read_text(encoding="utf-8")
    assert G.islev_araliklari(metin) == eski.islev_araliklari(metin)


def test_arge_betigini_ice_aktarmaz():
    kaynak = (KOK / "scripts" / "measurement" / "gk_derlenebilirlik.py").read_text(encoding="utf-8")
    assert "import derlenebilirlik" not in kaynak
    assert "scripts.arge" not in kaynak and "spec_from_file_location" not in kaynak


@pytest.mark.parametrize("ileti, kategori, sinif", [
    ("call to undeclared function 'x'; ISO C99 and later do not support implicit function declarations",
     "Semantic Issue", "eksik_bildirim_islev"),
    ("use of undeclared identifier 'DAT_1'", "Semantic Issue", "eksik_bildirim_tanimlayici"),
    ("unknown type name 'undefined4'", "Parse Issue", "bilinmeyen_tip_adi"),
    ("conflicting types for 'g'", "Semantic Issue", "tip_celiskisi_bildirim"),
    ("redefinition of 'h'", "Semantic Issue", "yeniden_tanim"),
    ("no member named 'b' in 'struct full'", "Semantic Issue", "uye_yok"),
    ("too many arguments to function call, expected 1, have 2", "Semantic Issue", "cagri_tip"),
    ("expected ';' after return statement", "Parse Issue", "sozdizimi_beklenen"),
    ("'a.h' file not found", "Lexical or Preprocessor Issue", "onislemci_dosya_yok"),
    ("bir şey", "Parse Issue", "sozdizimi_diger"),
    ("bir şey", "Lexical or Preprocessor Issue", "onislemci_diger"),
    ("bir şey", "Semantic Issue", "diger_anlamsal"),
])
def test_sinif(ileti, kategori, sinif):
    assert G._sinif(ileti, kategori) == sinif


@pytest.mark.parametrize("ileti, aile", [
    ("use of undeclared identifier 'DAT_00401000'", "ghidra_DAT_PTR"),
    ("call to undeclared function 'FUN_00102000'", "ghidra_FUN_thunk"),
    ("call to undeclared function 'CONCAT44'", "ghidra_pcode_isleci"),
    ("use of undeclared identifier 'in_x8'", "ghidra_yazmac_degiskeni"),
    ("unknown type name 'undefined4'", "ghidra_undefined_tipi"),
    ("use of undeclared identifier 'errno_ad'", "diger_ad"),
    ("bir şey", "adsiz"),
])
def test_ad_ailesi(ileti, aile):
    assert G._ad_ailesi(ileti) == aile


def test_tanilari_ayir_sdk_notu_ve_secenek(tmp_path):
    proje = tmp_path
    dosya = proje / "a.c"
    dosya.write_text("x", encoding="utf-8")
    cikti = "\n".join([
        f"{dosya}:3:5: error: typedef redefinition with different types ('int' vs 'long') [Semantic Issue]",
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/arm/_types.h:70:3: note: previous "
        "definition is here [Semantic Issue]",
        f"{dosya}:4:1: error: call to undeclared function 'f'; ISO C99 and later do not support implicit "
        "function declarations [-Wimplicit-function-declaration,Semantic Issue]",
        f"{proje / 'include' / 'types.h'}:1:1: error: expected ';' after top level declarator [Parse Issue]",
        f"{dosya}:9:1: warning: bir uyarı [-Wfoo,Semantic Issue]",
        "clang: error: no such file or directory: 'x.c'",
    ])
    hatalar = G._tanilari_ayir(cikti, dosya, proje)
    assert [h["yer"] for h in hatalar] == ["kendi", "kendi", "proje_basligi", "komut"]
    assert [h["sdk_notu"] for h in hatalar] == [True, False, False, False]
    assert hatalar[1]["secenek"] == "-Wimplicit-function-declaration"
    assert hatalar[2]["kategori"] == "Parse Issue" and hatalar[2]["baslik"] == "types.h"
    G.siniflandir(hatalar)
    assert hatalar[0]["sinif"] == "tip_celiskisi_bildirim" + G.SDK_ETIKETI


def test_islev_araliklari_ve_adres():
    metin = ('#include "types.h"\n// Address:  001025E0\n/* { */\nint f(int a)\n{\n  char *s = "}{";\n'
             "  return a;\n}\nstruct s { int a; };\n// Address: 0x2000\nvoid g(void) { }\n")
    assert G.islev_araliklari(metin) == [(4, 8), (11, 11)]
    assert G.adres_anahtarlari(metin) == ["1025e0", "2000"]
    assert G.adres_anahtarlari("int f(void) { return 0; }\n") == []


@pytest.mark.parametrize("report, beklenen", [
    (ELF_REPORT, ("elf", "arm64", "anti_debug_ozeti")),
    ({"pipeline": {"stages": {"identify": {"stats": {"target_type": "universal_binary"}},
                              "static": {"stats": {"universal_slice": "arm64"}}}}},
     ("macho", "arm64", "universal_slice")),
    ({"pipeline": {"stages": {"identify": {"stats": {"target_type": "macho_binary"}}}},
      "report_sections": {"anti_debug": {"summary": "x (macho/x86_64: y"}}}, ("macho", "x86_64", "anti_debug_ozeti")),
    ({"pipeline": {"stages": {"identify": {"stats": {"target_type": "pe_binary"}}}}}, (None, None, "yok")),
])
def test_bicim_mimari(report, beklenen):
    assert G.bicim_mimari(report) == beklenen


def test_hedef_uclusu(tmp_path):
    (tmp_path / "out" / "src").mkdir(parents=True)
    assert G.hedef_uclusu(tmp_path / "out" / "src")["uclu"] is None
    (tmp_path / "out" / "report.json").write_text(json.dumps(ELF_REPORT), encoding="utf-8")
    h = G.hedef_uclusu(tmp_path / "out" / "src")
    assert h["uclu"] == "aarch64-unknown-linux-gnu" and h["mimari_kaynagi"] == "anti_debug_ozeti"
    assert G.UCLU_ESLEME[("macho", "arm64")] == "arm64-apple-macos"
    assert G.UCLU_ESLEME[("elf", "x86_64")] == "x86_64-unknown-linux-gnu"


def test_birim_basamagi():
    temel = {"durum": "tamam", "hata_K": 0, "ayristirma_hatasi": 0}
    assert G.birim_basamagi(temel) == "B1"
    assert G.birim_basamagi({**temel, "hata_K": 1}) == "B0"
    assert G.birim_basamagi({**temel, "hata_K": 2, "ayristirma_hatasi": 1}) == "yok"
    assert G.birim_basamagi({"durum": "zaman_asimi"}) == "olculmedi"
    nesne = {**temel, "nesne_uretildi": True, "nesne_simge_beklenen": 2, "nesne_simge_tanimli": 2}
    assert G.birim_basamagi(nesne) == "B1"
    assert G.birim_basamagi({**nesne, "nesne_simge_tanimli": 1}) == "B0"
    assert G.birim_basamagi({**nesne, "nesne_uretildi": False}) == "B0"
    assert G.birim_anahtarlari({"adresler": ["10", "20"], "dosya": "a.c"}) == ["adr:10", "adr:20"]
    assert G.birim_anahtarlari({"adresler": [], "dosya": "src/a.c"}) == ["yol:src/a.c"]


def test_karsilastir_birimler():
    taban = {"adr:1": "B1", "adr:2": "B0", "adr:3": "yok", "adr:4": "B1", "adr:5": "B0"}
    ayni = G.karsilastir_birimler(taban, dict(taban))
    assert ayni == {"geriye": [], "kayip": [], "ilerleme": 0, "yeni_birim": 0}
    yeni = {"adr:1": "B0", "adr:2": "B1", "adr:3": "yok", "adr:5": "olculmedi", "adr:9": "B1"}
    r = G.karsilastir_birimler(taban, yeni)
    assert r["geriye"] == [("adr:1", "B1", "B0"), ("adr:5", "B0", "olculmedi")]
    assert r["kayip"] == ["adr:4"]
    assert r["ilerleme"] == 1 and r["yeni_birim"] == 1
    # Basamağı "yok" olan birimin kaybolması geriye gitme değildir.
    assert G.karsilastir_birimler({"adr:3": "yok"}, {})["kayip"] == []


def test_orneklem_gk0_ile_ayni():
    eski = _arge_modulu()
    dosyalar = [Path(f"src/x/f{i:04d}.c") for i in range(500)]
    secilen = G.orneklem_sec(dosyalar, 20261124, "mac/Ollama", 100)
    sira = list(dosyalar)
    eski.random.Random(f"{20261124}:mac/Ollama").shuffle(sira)
    assert secilen == sira[:100]


# ---------------------------------------------------------------------------
# Derleyiciyle (clang yoksa atlanır)
# ---------------------------------------------------------------------------

def test_derleyici_yok_sayi_uretmez(tmp_path):
    proje = _proje(tmp_path / "girdi")
    cikti = tmp_path / "cikti"
    kod = G.main(["olc", "--kok", f"yapay={proje}", "--cikti", str(cikti), "--clang", str(tmp_path / "yok" / "clang")])
    assert kod == 3
    assert not (cikti / "ozet").exists()
    assert G.main(["karsilastir", "--taban", str(tmp_path / "t.json"), "--olcum", str(tmp_path / "o.json"),
                   "--clang", str(tmp_path / "yok" / "clang")]) == 3


def test_cikti_girdi_icinde_olamaz(tmp_path):
    proje = _proje(tmp_path / "girdi")
    assert G.main(["olc", "--kok", f"yapay={proje}", "--cikti", str(proje / "x")]) == 2
    assert G.main(["olc", "--kok", f"yapay={proje / 'src'}", "--cikti", str(proje)]) == 2


@clang_gerek
def test_her_hata_sinifi_bir_ornek(tmp_path):
    proje = _proje(tmp_path / "girdi")
    veri = _olc(proje, tmp_path / "cikti")
    o = veri["ozetler"][0]
    kayit = _kayitlar(o)
    assert set(kayit) == set(ORNEKLER)
    for ad, (_, sinif) in ORNEKLER.items():
        k = kayit[ad]
        if sinif is None:
            assert k["hata_K"] == 0, ad
            continue
        assert k["hata_K"] > 0, ad
        assert k["hatalar"][0]["sinif"] == sinif, (ad, k["hatalar"][0])
    assert kayit["baslik"]["hatalar"][0]["yer"] == "proje_basligi"
    assert kayit["baslik"]["hata_baslik_K"] > 0 and kayit["baslik"]["hata_kendi_K"] == 0
    assert kayit["eksik_tanimlayici"]["hatalar"][0]["aile"] == "ghidra_DAT_PTR"
    assert kayit["bilinmeyen_tip"]["hatalar"][0]["aile"] == "ghidra_undefined_tipi"
    # G (gevşek): yalnız [-W…] etiketli hatası olan dosyalar G ile geçer.
    assert kayit["eksik_islev"]["hata_G"] == 0 and kayit["ortuk_int"]["hata_G"] == 0
    assert kayit["sozdizimi"]["hata_G"] > 0
    # B0: ayrıştırma hatası olanlar düşer.
    assert kayit["sozdizimi"]["ayristirma_hatasi"] > 0 and kayit["dosya_yok"]["ayristirma_hatasi"] > 0
    assert kayit["eksik_islev"]["ayristirma_hatasi"] == 0
    assert o["dosya_gecen_K"] == 1 and o["dosya_gecen_G"] == 3
    assert o["basamak"]["B1"] == 1
    assert kayit["gecer"]["adresler"] == ["100000"]
    # İşlev sayımı: sezgisel ↔ definition_signatures (yapay dosyalarda aynı).
    assert o["islev_ds_tum"] == o["islev_sezgisel_tum"] and o["islev_sayisi_fark_orani"] == 0
    assert o["sdk_cakismasi_hata"] == 0


@clang_gerek
def test_islev_sayimi_farki_raporlanir(tmp_path):
    ornekler = {"denetim": ("int a1(void) { return 0; }\nwhile (1) { }\n", "sozdizimi_beklenen")}
    proje = _proje(tmp_path / "girdi", ornekler)
    o = _olc(proje, tmp_path / "cikti")["ozetler"][0]
    assert o["islev_sezgisel_tum"] == 2 and o["islev_ds_tum"] == 1
    assert o["islev_sayisi_farkli_dosya"] == 1 and o["islev_sayisi_fark_orani"] == 1.0


@clang_gerek
def test_hedef_uclusu_kipi(tmp_path):
    proje = _proje(tmp_path / "girdi", report=ELF_REPORT)
    veri = _olc(proje, tmp_path / "cikti", "--uclu", "ana", "--uclu", "hedef")
    ana, hedef = veri["ozetler"]
    assert (ana["uclu_kipi"], ana["uclu"]) == ("ana", None)
    assert (hedef["uclu_kipi"], hedef["uclu"]) == ("hedef", "aarch64-unknown-linux-gnu")
    assert "--target=aarch64-unknown-linux-gnu" in hedef["ek_bayrak"] and "-ffreestanding" in hedef["ek_bayrak"]
    # -ffreestanding olmadan Linux hedefinde <stdint.h> bulunamaz; ile geçer.
    assert _kayitlar(hedef)["gecer"]["hata_K"] == 0
    assert hedef["dosya_gecen_K"] == ana["dosya_gecen_K"] == 1
    assert veri["kunye"]["hedefler"]["yapay"]["mimari_kaynagi"] == "anti_debug_ozeti"


@clang_gerek
def test_hedef_bilinmiyorsa_sayi_yok(tmp_path):
    proje = _proje(tmp_path / "girdi")  # report.json yok
    veri = _olc(proje, tmp_path / "cikti", "--uclu", "hedef")
    assert veri["ozetler"] == [{"etiket": "yapay", "uclu_kipi": "hedef", "durum": "hedef_bilinmiyor",
                                "neden": "report.json yok"}]
    veri = _olc(proje, tmp_path / "cikti2", "--uclu", "hedef", "--hedef", "yapay=aarch64-unknown-linux-gnu")
    assert veri["ozetler"][0]["dosya_gecen_K"] == 1


@clang_gerek
def test_nesne_kipi_simge_denetimi(tmp_path):
    ornekler = {k: ORNEKLER[k] for k in ("gecer", "sozdizimi", "eksik_islev")}
    proje = _proje(tmp_path / "girdi", ornekler, report=ELF_REPORT)
    cikti = tmp_path / "cikti"
    veri = _olc(proje, cikti, "--uclu", "ana", "--uclu", "hedef", "--nesne")
    for o in veri["ozetler"]:
        assert o["nesne_uretilen_dosya"] == 1 and o["nesne_B1_dosya"] == 1
        assert (o["nesne_simge_tanimli"], o["nesne_simge_beklenen"]) == (1, 1)
        k = _kayitlar(o)["gecer"]
        assert G.birim_basamagi(k) == "B1"
    nesneler = sorted(p.relative_to(cikti) for p in cikti.rglob("*.o"))
    assert nesneler == [Path("nesne/yapay/ana/src/alt/gecer.c.o"), Path("nesne/yapay/hedef/src/alt/gecer.c.o")]
    assert G.nesne_simgeleri(cikti / nesneler[1]) == {"gecer"}
    assert "_gecer" in G.nesne_simgeleri(cikti / nesneler[0])
    assert not list(proje.rglob("*.o"))


@clang_gerek
def test_salt_okunur_girdiye_yazmaz(tmp_path):
    girdi = tmp_path / "girdi"
    proje = _proje(girdi, report=ELF_REPORT)
    once = _agac_ozeti(girdi)
    yollar = [girdi, *girdi.rglob("*")]
    for p in yollar:
        p.chmod(p.stat().st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    try:
        veri = _olc(proje, tmp_path / "cikti", "--uclu", "ana", "--uclu", "hedef", "--nesne")
        assert all(o["olculen"] == len(ORNEKLER) for o in veri["ozetler"])
        veri = _olc(proje, tmp_path / "cikti2", "--onsoz")
        assert veri["ozetler"][0]["olculen"] == len(ORNEKLER)
    finally:
        for p in yollar:
            p.chmod(p.stat().st_mode | stat.S_IWUSR)
    assert _agac_ozeti(girdi) == once


@clang_gerek
def test_taban_ve_kapi(tmp_path, capsys):
    girdi = tmp_path / "girdi"
    proje = _proje(girdi)
    _olc(proje, tmp_path / "o1", "--onsoz")
    taban = tmp_path / "gk_taban.json"
    assert G.main(["taban", "--olcum", str(tmp_path / "o1" / "ozet" / "o.json"), "--yaz", str(taban)]) == 0
    belge = json.loads(taban.read_text(encoding="utf-8"))
    tb = belge["olcumler"]["yapay|onsoz|ana|sozdizimi"]
    assert tb["birimler"]["adr:100000"] == "B1"
    # Aynı girdi → geriye gitme yok (0).
    _olc(proje, tmp_path / "o2", "--onsoz")
    assert G.main(["karsilastir", "--taban", str(taban), "--olcum", str(tmp_path / "o2" / "ozet" / "o.json")]) == 0
    # Geçen dosya bozulur → geriye gitme (1), birim adresiyle basılır.
    hedef = proje / "src" / "alt" / "gecer.c"
    hedef.write_text(hedef.read_text(encoding="utf-8").replace("a + 1;", "a + 1"), encoding="utf-8")
    _olc(proje, tmp_path / "o3", "--onsoz")
    capsys.readouterr()
    assert G.main(["karsilastir", "--taban", str(taban), "--olcum", str(tmp_path / "o3" / "ozet" / "o.json")]) == 1
    assert "adr:100000: B1 → yok" in capsys.readouterr().out
    # Dosya silinir → kayıp birim de geriye gitmedir (1).
    hedef.unlink()
    _olc(proje, tmp_path / "o4", "--onsoz")
    assert G.main(["karsilastir", "--taban", str(taban), "--olcum", str(tmp_path / "o4" / "ozet" / "o.json")]) == 1
    # Koşul farklı (ek bayrak) → karşılaştırılamaz (2); ölçüm eksik → 2; taban okunamaz → 2.
    _olc(proje, tmp_path / "o5", "--onsoz", "--ek-bayrak=-DGK_A_FARK")
    assert G.main(["karsilastir", "--taban", str(taban), "--olcum", str(tmp_path / "o5" / "ozet" / "o.json")]) == 2
    _olc(proje, tmp_path / "o6")
    assert G.main(["karsilastir", "--taban", str(taban), "--olcum", str(tmp_path / "o6" / "ozet" / "o.json")]) == 2
    assert G.main(["karsilastir", "--taban", str(tmp_path / "yok.json"),
                   "--olcum", str(tmp_path / "o2" / "ozet" / "o.json")]) == 2


def test_komut_satiri_alt_komutlari():
    sonuc = subprocess.run([sys.executable, str(KOK / "scripts" / "measurement" / "gk_derlenebilirlik.py"), "--help"],
                           capture_output=True, text=True, check=False, cwd=str(KOK),
                           env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert sonuc.returncode == 0
    for alt in ("olc", "taban", "karsilastir"):
        assert alt in sonuc.stdout


# ---------------------------------------------------------------------------
# Gerçek veri (yalnız ölçüm kökleri bu makinede varsa)
# ---------------------------------------------------------------------------

_GERCEK = [(CAT_SRC, GK0 / "onsoz" / "debian__cat" / "dosyalar.jsonl", ["--onsoz"]),
           (CAT_SRC, GK0 / "urun_s8" / "debian__cat" / "dosyalar.jsonl", [])]
_ALANLAR = ("durum", "satir_sayisi", "islev_sayisi", "hata_K", "hata_G", "hata_kendi_K", "hata_kendi_G",
            "hata_baslik_K", "hata_baslik_G", "ayristirma_hatasi", "ayristirma_hatasi_kendi",
            "govdesi_temiz_islev_K", "govdesi_temiz_islev_G")


@clang_gerek
@pytest.mark.parametrize("kok, eski_jsonl, ek", _GERCEK, ids=["onsoz", "urun"])
def test_gercek_cat_gk0_ile_dosya_dosya_ayni(tmp_path, kok, eski_jsonl, ek):
    if not kok.is_dir() or not eski_jsonl.is_file():
        pytest.skip(f"GK-0'nun 24 Kasım dosya kayıtları silindi (30 Kasım; GK0/ozet'te kopyası yok); aynı clang ile "
                    f"yeniden üretmek kendisiyle karşılaştırma olur (TS-1): {eski_jsonl}" if not eski_jsonl.is_file()
                    else f"ölçüm girdisi yok: {kok} (kurmak için: bash scripts/measurement/test_ornekleri_kur.sh gk0)")
    surum = G.derleyici_kunyesi(G.C_DERLEYICISI)["clang_surumu"]
    if surum != "Apple clang version 21.0.0 (clang-2100.4.1.1)":
        pytest.skip(f"GK-0'nun clang sürümü değil: {surum}")
    veri = G.main(["olc", "--kok", f"debian/cat={kok}", "--cikti", str(tmp_path), "--is", "4", "--ad", "g", *ek])
    assert veri == 0
    o = json.loads((tmp_path / "ozet" / "g.json").read_text(encoding="utf-8"))["ozetler"][0]
    with open(o["dosyalar_jsonl"], encoding="utf-8") as fh:
        yeni = {json.loads(s)["dosya"]: json.loads(s) for s in fh}
    with open(eski_jsonl, encoding="utf-8") as fh:
        eski = {json.loads(s)["dosya"]: json.loads(s) for s in fh}
    assert set(yeni) == set(eski) and len(yeni) == 109
    for d in eski:
        assert {a: yeni[d][a] for a in _ALANLAR} == {a: eski[d][a] for a in _ALANLAR}, d
