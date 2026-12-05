"""GK-V2: veri biriminin ürüne bağlanması + saplama birimi (``gerikurma/saplama.py``,
``pipeline/steps/geri_kurma.py`` bayrak ``analysis.geri_kurma_veri``, ``birim.py`` derleme kaydı).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/GK-V2_on_kayit.md``. Özgün ikili birim sınamalarında
yapaydır (``veri_birimi.ikili_oku`` yerine elle kurulmuş ``Ikili``; test altyapısı). Derleyici / bağlayıcı
isteyen sınamalar kendi yazdığımız iki satırlık C'yi nesneye derler; hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from karadul.pipeline.context import StepContext
from karadul.pipeline.steps import geri_kurma as ADIM
from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import saplama as SP
from karadul.reconstruction.gerikurma import veri_birimi as VB
from tests.test_gk_m1_birim import _yapay
from tests.test_gk_v1_veri_birimi import _ikili

CLANG = Path("/usr/bin/clang")
NM = Path("/usr/bin/nm")
LD = Path("/usr/bin/ld")

FI = {"fonksiyonlar": [
    {"adres": "00001000", "birim": "f", "dosya": "src/a.c", "grup": "g0", "yol_kaynagi": "kume"},
    {"adres": "00002000", "birim": "h", "ad": "h", "dosya": "src/alt/b.c", "grup": "g0", "yol_kaynagi": "kume"},
    {"adres": "00003000", "birim": "g", "dosya": "src/alt/c.c", "grup": "g0", "yol_kaynagi": "kume"},
    {"adres": "00005000", "birim": "FUN_00005000", "dosya": "src/yok.c", "grup": "g1", "yol_kaynagi": "kume"},
    {"adres": "00006000", "birim": "strlen", "dosya": "src/import_thunks/t.c", "grup": "import_thunks",
     "yol_kaynagi": "taslak"},
    {"adres": "00006010", "birim": "puts", "dosya": "src/import_thunks/t.c", "grup": "import_thunks",
     "yol_kaynagi": "taslak"},
    # yalnız grup işareti (yol kaynağı başka): yine taslak (mutasyon gkv2_saplama_taslak_grup_dislanmaz)
    {"adres": "00006018", "birim": "free", "dosya": "src/import_thunks/t.c", "grup": "import_thunks",
     "yol_kaynagi": "kume"},
    {"adres": "00006020", "birim": "malloc", "dosya": "src/karisik.c", "grup": "g2", "yol_kaynagi": "taslak"},
    {"adres": "00006030", "birim": "yerel", "dosya": "src/karisik.c", "grup": "g2", "yol_kaynagi": "kume"},
    {"adres": "00007000", "birim": "operator<<", "dosya": "src/cpp.c", "grup": "g3", "yol_kaynagi": "kume"},
    {"adres": "00007010", "birim": "g", "dosya": "src/alt/c2.c", "grup": "g0", "yol_kaynagi": "kume"},
    {"adres": "00008000", "birim": "FUN_00008000", "ad": "ana_dongu", "dosya": "src/d.c", "grup": "g0",
     "yol_kaynagi": "kume"},
]}


def _agac(kok: Path) -> dict[str, str]:
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()}


def _kur(tmp_path: Path, ikili: bool = True, bicim: str = "elf") -> tuple[Path, Path, Path]:
    program = None if bicim is None else (
        {"processor": "AARCH64", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
        if bicim == "elf" else
        {"processor": "AARCH64", "address_size": 64, "executable_format": "Mac OS X Mach-O"})
    proje, statik = _yapay(tmp_path, program=program, function_index=FI)
    ham = statik.parent / "raw"
    ham.mkdir()
    if ikili:
        (ham / "hedef").write_bytes(b"\x7fELF yapay")
        (ham / "target_info.json").write_text(json.dumps({"name": "hedef", "path": "/dis/hedef"}), encoding="utf-8")
    return proje, statik, ham


@pytest.fixture
def yapay_ikili(monkeypatch):
    """``ikili_oku`` yerine elle kurulmuş dört bölümlü ``Ikili`` (``test_gk_v1``'in yapay ikilisi)."""
    def oku(_veri: bytes, _yol: str = ""):
        return _ikili("elf")
    monkeypatch.setattr(VB, "ikili_oku", oku)


def _ctx(tmp_path: Path, proje, geri_kurma="onsoz", veri="bolum", stat=None, ham=None):
    pc = MagicMock()
    analysis = SimpleNamespace(geri_kurma=geri_kurma)
    if veri is not None:
        analysis.geri_kurma_veri = veri
    pc.config = SimpleNamespace(analysis=analysis)
    statik = stat or tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    ham = ham or statik.parent / "raw"
    pc.workspace.get_stage_dir = MagicMock(side_effect=lambda ad: {"static": statik, "raw": ham}[ad])
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": proje})
    return ctx


# ---------------------------------------------------------------------------
# saplama.py
# ---------------------------------------------------------------------------
def test_saplama_kumesi_taslaklari_dislar_ad_kurali_tekil():
    s = SP.kume(FI)
    # taslak (grup ya da yol_kaynagi) dışarıda; ``ad`` yoksa ``birim``; aynı ad tek; geçersiz ad sayılır
    assert s.adlar == ("FUN_00005000", "ana_dongu", "f", "g", "h", "yerel")
    assert s.sayaclar["taslak_islev"] == 4 and s.sayaclar["gecersiz_ad"] == 1
    assert s.sayaclar["saplama"] == 6 and s.sayaclar["islev_kaydi"] == 12


def test_saplama_baglama_disi_yalniz_taslak_birimler():
    s = SP.kume(FI)
    assert s.baglama_disi == ("src/import_thunks/t.c",)
    assert s.sayaclar["baglama_disi_birim"] == 1 and s.sayaclar["karisik_birim"] == 1
    k = SP.kayit(s)
    assert k["baglama_disi"] == ["src/import_thunks/t.c"] and k["surum"] == SP.SAPLAMA_SURUMU


def test_saplama_bos_ve_bozuk_dizin():
    assert SP.kume({}).adlar == () and SP.kume({"fonksiyonlar": [None, 3]}).sayaclar["islev_kaydi"] == 0


@pytest.mark.parametrize("bicim,onek", [("elf", ""), ("macho", "_")])
def test_saplama_kaynagi_zayif_tuzak_ve_simge(bicim, onek):
    k = SP.kaynak(SP.kume(FI), bicim)
    satirlar = k.splitlines()
    assert satirlar[0] == SP.SAPLAMA_BASLIGI and k.endswith("\n")
    assert f'__attribute__((weak)) void kx_0(void) __asm__("{onek}FUN_00005000");' in satirlar
    assert "void kx_0(void) { __builtin_trap(); }" in satirlar
    assert sum(1 for s in satirlar if "__attribute__((weak))" in s) == 6
    assert sum(1 for s in satirlar if "__builtin_trap()" in s) == 6
    assert "void main(" not in k and k == SP.kaynak(SP.kume(FI), bicim)


def test_saplama_modulu_saf():
    metin = Path(SP.__file__).read_text(encoding="utf-8")
    for yasak in ("subprocess", "open(", "write_text", "os.system", "Popen", "read_bytes"):
        assert yasak not in metin


@pytest.mark.skipif(not (CLANG.is_file() and NM.is_file()), reason="clang / nm yok")
def test_saplama_elf_nesnesinde_zayif(tmp_path):
    (tmp_path / "s.c").write_text(SP.kaynak(SP.Saplama(("main", "memcpy", "f"), (), {}), "elf"), encoding="utf-8")
    r = subprocess.run([str(CLANG), "--target=aarch64-unknown-linux-gnu", "-std=c11", "-c", "s.c", "-o", "s.o"],
                       cwd=tmp_path, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    nm = subprocess.run([str(NM), "-P", str(tmp_path / "s.o")], capture_output=True, text=True, check=True).stdout
    turler = {s.split()[0]: s.split()[1] for s in nm.splitlines() if s.strip()}
    assert turler == {"main": "W", "memcpy": "W", "f": "W"}


@pytest.mark.skipif(not (CLANG.is_file() and LD.is_file() and NM.is_file()), reason="clang / ld / nm yok")
@pytest.mark.parametrize("sira", ["guclu_once", "zayif_once"])
def test_saplama_macho_ld_r_gercek_tanimi_tutar(tmp_path, sira):
    (tmp_path / "s.c").write_text(SP.kaynak(SP.Saplama(("f",), (), {}), "macho"), encoding="utf-8")
    (tmp_path / "g.c").write_text("int f(void) { return 7; }\n", encoding="utf-8")
    for ad in ("s", "g"):
        subprocess.run([str(CLANG), "--target=arm64-apple-macos", "-c", f"{ad}.c", "-o", f"{ad}.o"],
                       cwd=tmp_path, check=True, capture_output=True)
    nesneler = ["g.o", "s.o"] if sira == "guclu_once" else ["s.o", "g.o"]
    r = subprocess.run([str(LD), "-r", "-arch", "arm64", *nesneler, "-o", "r.o"], cwd=tmp_path,
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0 and "duplicate" not in r.stderr
    nm = subprocess.run([str(NM), "-P", str(tmp_path / "r.o")], capture_output=True, text=True, check=True).stdout
    f = [s.split() for s in nm.splitlines() if s.split() and s.split()[0] == "_f"]
    assert len(f) == 1 and f[0][1] == "T"          # güçlü tanım (zayıf olan atıldı)
    # gövde güçlü tanımınki: tuzak komutu (brk) birleşik nesnede kalmamış olmalı
    dis = subprocess.run(["/usr/bin/otool", "-tv", str(tmp_path / "r.o")], capture_output=True, text=True,
                         check=True).stdout
    assert "brk" not in dis


# ---------------------------------------------------------------------------
# birim.py: derleme kaydı
# ---------------------------------------------------------------------------
def test_veri_derleme_kaydi_birimlerle_ayni_hedef_onsozsuz(tmp_path):
    k = BR.veri_derleme_kaydi(tmp_path, BR.veri_yolu(BR.VERI_BIRIMI), "aarch64-unknown-linux-gnu")
    assert k == {"directory": str(tmp_path), "file": "geri_kurma/veri/veri.c",
                 "arguments": ["clang", "--target=aarch64-unknown-linux-gnu", "-std=c11", "-Iinclude", "-c",
                               "geri_kurma/veri/veri.c"]}
    birim = BR.derleme_argumanlari("src/a.c", "aarch64-unknown-linux-gnu")
    assert k["arguments"][:4] == birim[:4] and "-include" not in k["arguments"]
    assert BR.veri_derleme_argumanlari("x.c", None)[:2] == ["clang", "-std=c11"]


def test_veri_yolu_yalniz_uc_dosya():
    assert BR.veri_yolu(BR.SAPLAMA_BIRIMI) == "geri_kurma/veri/eksik_islev.c"
    assert BR.veri_yolu(BR.VERI_HARITASI) == "geri_kurma/veri/veri_haritasi.json"
    with pytest.raises(ValueError):
        BR.veri_yolu("../x.c")


# ---------------------------------------------------------------------------
# Bayrak ve özgün ikili
# ---------------------------------------------------------------------------
def test_veri_bayragi():
    assert ADIM.veri_bayragi(None) == "kapali"
    assert ADIM.veri_bayragi(SimpleNamespace(analysis=SimpleNamespace())) == "kapali"
    assert ADIM.veri_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_veri="bolum"))) == "bolum"
    with pytest.raises(ValueError):
        ADIM.veri_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_veri="acik")))


def test_ozgun_ikili_bul_sirasi_ve_sinir(tmp_path):
    ham, statik = tmp_path / "raw", tmp_path / "static"
    ham.mkdir()
    statik.mkdir()
    assert ADIM.ozgun_ikili_bul(ham, statik) is None
    dis = tmp_path / "dis_ikili"
    dis.write_bytes(b"x")
    (ham / "target_info.json").write_text(json.dumps({"name": "yok", "path": str(dis)}), encoding="utf-8")
    assert ADIM.ozgun_ikili_bul(ham, statik) is None           # çalışma alanı dışındaki yol kullanılmaz
    (ham / "yok").write_bytes(b"x")
    assert ADIM.ozgun_ikili_bul(ham, statik) == ham / "yok"
    (ham / "hedef_arm64").write_bytes(b"y")
    (statik / "universal_slice.json").write_text(json.dumps({"path": "hedef_arm64"}), encoding="utf-8")
    assert ADIM.ozgun_ikili_bul(ham, statik) == ham / "hedef_arm64"   # evrensel dilim önce
    (statik / "universal_slice.json").write_text(json.dumps({"path": "../dis_ikili"}), encoding="utf-8")
    assert ADIM.ozgun_ikili_bul(ham, statik) == ham / "yok"          # yalnız ad: raw/ dışına çıkılmaz
    (ham / "bag").symlink_to(dis)
    (ham / "target_info.json").write_text(json.dumps({"name": "bag"}), encoding="utf-8")
    assert ADIM.ozgun_ikili_bul(ham, statik) is None


# ---------------------------------------------------------------------------
# Ağaç: kapalı bayt eşit, açık yalnız veri farkı
# ---------------------------------------------------------------------------
def test_kapali_birim_yaz_ile_bayt_esit(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    once = _agac(proje / "geri_kurma")
    ADIM.agaci_yaz(proje, statik, ham, None, "kapali")
    assert _agac(proje / "geri_kurma") == once


def test_acik_fark_yalniz_veri_iki_kayit_ve_bolum(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    ADIM.agaci_yaz(proje, statik, ham, None, "kapali")
    kapali = _agac(proje)
    cc_k = json.loads((proje / "geri_kurma/compile_commands.json").read_text(encoding="utf-8"))
    kay_k = json.loads((proje / "geri_kurma/geri_kurma.json").read_text(encoding="utf-8"))
    kayit = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    acik = _agac(proje)
    yeni = sorted(set(acik) - set(kapali))
    assert yeni == ["geri_kurma/veri/eksik_islev.c", "geri_kurma/veri/veri.c", "geri_kurma/veri/veri_haritasi.json"]
    assert sorted(k for k in kapali if kapali[k] != acik.get(k)) == [
        "geri_kurma/compile_commands.json", "geri_kurma/geri_kurma.json"]
    cc_a = json.loads((proje / "geri_kurma/compile_commands.json").read_text(encoding="utf-8"))
    assert cc_a[:len(cc_k)] == cc_k and [c["file"] for c in cc_a[len(cc_k):]] == [
        "geri_kurma/veri/veri.c", "geri_kurma/veri/eksik_islev.c"]
    kay_a = json.loads((proje / "geri_kurma/geri_kurma.json").read_text(encoding="utf-8"))
    assert {k: v for k, v in kay_a.items() if k != "veri"} == kay_k
    v = kay_a["veri"]
    assert v["durum"] == "calisti" and v["oz_denetim"]["temiz"] is True
    assert v["ozgun_ikili"] == {"ad": "hedef", "sha256": hashlib.sha256(b"\x7fELF yapay").hexdigest()}
    assert set(v["modul_surumleri"]) == {"veri_birimi.py", "saplama.py"} and "sure_sn" not in v
    assert v["saplama"]["saplama"] == 6 and v["saplama"]["baglama_disi"] == ["src/import_thunks/t.c"]
    assert "saplamalı" in v["not"]
    sy = v["sayaclar"]
    # GOT'a kodda ad ya da taşınan yuva yok: taşınmaz (yuva kipi ``basvurulan``); kodun iki adı bölüm dışı
    assert (sy["bolum"], sy["bayt"], sy["yuva"]) == (3, 40 + 48 - 24, 3)
    assert sy["veri_bayti"] == 40 + 48 and sy["tasinmayan_neden"] == {"bolum_disi": 2} and kayit["veri"] == v
    # veri birimi ve harita = saf modülün çıktısı (GK-V1), sıralı JSON
    plan = VB.plan_kur(ham / "hedef", VB.kod_adlari(BR.birimleri_oku(proje).values()),
                       VB.islev_adlari(FI), json.loads((statik / "ghidra_data.json").read_text()))
    assert (proje / "geri_kurma/veri/veri.c").read_text(encoding="utf-8") == VB.kaynak(plan)
    assert (proje / "geri_kurma/veri/veri_haritasi.json").read_text(encoding="utf-8") == json.dumps(
        VB.harita(plan), ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    assert (proje / "geri_kurma/veri/eksik_islev.c").read_text(encoding="utf-8") == SP.kaynak(SP.kume(FI), "elf")


def test_acik_belirlenimci(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    ilk = _agac(proje / "geri_kurma")
    ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert _agac(proje / "geri_kurma") == ilk


def test_ozgun_ikili_yoksa_veri_atlanir_saplama_yazilir(tmp_path):
    proje, statik, ham = _kur(tmp_path, ikili=False)
    k = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert k["veri"]["durum"] == "atlandı: özgün ikili yok" and "ozgun_ikili" not in k["veri"]
    assert sorted(p.name for p in (proje / "geri_kurma/veri").iterdir()) == ["eksik_islev.c"]
    cc = json.loads((proje / "geri_kurma/compile_commands.json").read_text(encoding="utf-8"))
    assert [c["file"] for c in cc if c["file"].startswith("geri_kurma/veri/")] == ["geri_kurma/veri/eksik_islev.c"]


def test_buyuk_ikili_kapisi(tmp_path, yapay_ikili, monkeypatch):
    proje, statik, ham = _kur(tmp_path)
    monkeypatch.setattr(ADIM, "VERI_BAYT_SINIRI", 40 + 48 - 1)
    k = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert k["veri"]["durum"] == "atlandı: veri büyük" and k["veri"]["bayt_siniri"] == 40 + 48 - 1
    assert not (proje / "geri_kurma/veri/veri.c").exists() and not (proje / "geri_kurma/veri/veri_haritasi.json").exists()
    monkeypatch.setattr(ADIM, "VERI_BAYT_SINIRI", 40 + 48)
    assert ADIM.agaci_yaz(proje, statik, ham, None, "bolum")["veri"]["durum"] == "calisti"   # sınır dahil


def test_oz_denetim_temiz_degilse_veri_yazilmaz(tmp_path, yapay_ikili, monkeypatch):
    proje, statik, ham = _kur(tmp_path)
    monkeypatch.setattr(VB, "oz_denetim", lambda _p: {"temiz": False, "hata": {"yazilmayan_bayt": 1}})
    k = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert k["veri"]["durum"] == "atlandı: öz denetim temiz değil"
    assert k["veri"]["oz_denetim"]["hata"] == {"yazilmayan_bayt": 1}
    assert sorted(p.name for p in (proje / "geri_kurma/veri").iterdir()) == ["eksik_islev.c"]


def test_bicim_bilinmiyorsa_ikisi_de_atlanir(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path, bicim=None)
    k = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert k["veri"]["durum"] == "atlandı: biçim bilinmiyor"
    assert k["veri"]["saplama"] == {"durum": "atlandı: biçim bilinmiyor"}
    assert not (proje / "geri_kurma/veri").exists()


def test_function_index_yoksa_saplama_atlanir(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    (proje / "function_index.json").unlink()
    k = ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert k["veri"]["saplama"] == {"durum": "atlandı: function_index.json yok"}
    assert not (proje / "geri_kurma/veri/eksik_islev.c").exists()


def test_macho_saplama_oneki(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path, bicim="macho")
    ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    assert '__asm__("_FUN_00005000")' in (proje / "geri_kurma/veri/eksik_islev.c").read_text(encoding="utf-8")


def test_veri_yaz_dizin_disina_yazmaz(tmp_path):
    with pytest.raises(ValueError):
        ADIM.veri_yaz(tmp_path, {"geri_kurma/x.c": "y"})
    with pytest.raises(ValueError):
        ADIM.veri_yaz(tmp_path, {"geri_kurma/veri/../../x.c": "y"})
    assert not (tmp_path / "x.c").exists() and not (tmp_path / "geri_kurma/x.c").exists()


# ---------------------------------------------------------------------------
# Adım
# ---------------------------------------------------------------------------
def test_adim_acik_sayaclar(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    ctx = _ctx(tmp_path, proje)
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": proje / "geri_kurma"}
    s = ctx.stats
    assert s["geri_kurma_status"] == "calisti" and s["geri_kurma_veri"] == "calisti"
    assert (s["geri_kurma_veri_bolum"], s["geri_kurma_veri_yuva"], s["geri_kurma_veri_tasinmayan_ad"]) == (3, 3, 2)
    assert s["geri_kurma_veri_bayt"] == 64 and s["geri_kurma_veri_takma_ad"] == 0
    assert (s["geri_kurma_saplama"], s["geri_kurma_baglama_disi"]) == (6, 1)
    assert ctx.errors == []


def test_adim_veri_kapaliyken_veri_sayaci_yok(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    for veri in (None, "kapali"):
        ctx = _ctx(tmp_path, proje, veri=veri)
        ADIM.GeriKurmaStep().run(ctx)
        # ``geri_kurma_veri_dokumu`` GK-M1'in sayacı (veri dökümü var / yok); GK-V2'ninkiler yok
        assert not any(k.startswith(("geri_kurma_veri_", "geri_kurma_saplama", "geri_kurma_baglama"))
                       for k in ctx.stats if k != "geri_kurma_veri_dokumu") and "geri_kurma_veri" not in ctx.stats
        assert not (proje / "geri_kurma/veri").exists()


def test_adim_geri_kurma_kapaliyken_veri_bayragi_etkisiz(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    once = _agac(proje)
    ctx = _ctx(tmp_path, proje, geri_kurma="kapali", veri="bolum")
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert _agac(proje) == once and ctx.stats == {}


def test_adim_bilinmeyen_veri_degeri_hata_ve_yarim_agac_yok(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    ctx = _ctx(tmp_path, proje, veri="acik")
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "hata" and "geri_kurma_veri" in ctx.stats["geri_kurma_status_reason"]
    assert not (proje / "geri_kurma").exists()


def test_adim_saplama_atlaninca_sayac_durum(tmp_path, yapay_ikili):
    proje, statik, ham = _kur(tmp_path)
    (proje / "function_index.json").unlink()
    ctx = _ctx(tmp_path, proje)
    ADIM.GeriKurmaStep().run(ctx)
    assert ctx.stats["geri_kurma_saplama"] == "atlandı: function_index.json yok"
    assert ctx.stats["geri_kurma_baglama_disi"] == 0


@pytest.mark.skipif(not CLANG.is_file() or shutil.which("clang") is None, reason="clang yok")
def test_urun_komutlariyla_veri_ve_saplama_derlenir(tmp_path, yapay_ikili):
    """Ürünün yazdığı iki kayıt, ürünün komutuyla (``-c`` korunur, ``-o`` eklenir) nesneye derlenir."""
    proje, statik, ham = _kur(tmp_path)
    ADIM.agaci_yaz(proje, statik, ham, None, "bolum")
    cc = json.loads((proje / "geri_kurma/compile_commands.json").read_text(encoding="utf-8"))
    for c in cc[-2:]:
        arg = [str(CLANG), *c["arguments"][1:], "-o", str(tmp_path / (Path(c["file"]).stem + ".o"))]
        r = subprocess.run(arg, cwd=c["directory"], capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr


# ---------------------------------------------------------------------------
# Ölçüm betiği: çıktı kökü girdi tabanını silemez (ORTAK_D1 §14; inceleme bulgusu)
# ---------------------------------------------------------------------------
def _olc_betigi():
    import importlib.util
    import sys
    ad = "gkv2_test_veri_baglama_olc"
    if ad in sys.modules:
        return sys.modules[ad]
    yol = Path(__file__).resolve().parents[1] / "scripts/arge/gerikurma/veri_baglama_olc.py"
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


def test_olcum_cikti_koku_denetimi(tmp_path):
    O = _olc_betigi()
    taban = tmp_path / "runs" / "taban"
    taban.mkdir(parents=True)
    for kotu, girdi in ((taban, taban), (taban / "alt", taban), (tmp_path / "runs", taban),
                        (tmp_path / "runs" / "ANA" / "benim", None), (tmp_path / "ANA", taban)):
        with pytest.raises(SystemExit):
            O.cikti_denetle(kotu, girdi)
    assert O.cikti_denetle(tmp_path / "runs" / "kol", taban) == (tmp_path / "runs" / "kol").resolve()
    # sembolik bağla tabanı gösteren çıktı kökü de reddedilir (yol çözülerek karşılaştırılır)
    (tmp_path / "bag").symlink_to(taban)
    with pytest.raises(SystemExit):
        O.cikti_denetle(tmp_path / "bag", taban)


def test_olcum_yeniden_tabani_silmez(tmp_path):
    """``yeniden --kok <taban>``: rmtree'den ÖNCE açık hata; tabanın çıktısı yerinde kalır."""
    O = _olc_betigi()
    taban = tmp_path / "taban"
    cikti = taban / "debian/coreutils/cat/out/src/a.c"
    cikti.parent.mkdir(parents=True)
    cikti.write_text("int a;\n", encoding="utf-8")
    # çalışma alanı da var: denetim olmasa betik rmtree'ye ulaşırdı (mutasyon gkv2_olcum_yeniden_denetimsiz)
    (taban / "debian/coreutils/cat/ws/workspaces/x/1").mkdir(parents=True)
    for kok in (taban, taban / "debian"):
        with pytest.raises(SystemExit):
            O.main(["yeniden", "--s8-taban", str(taban), "--kok", str(kok), "--agac", str(tmp_path),
                    "--kip", "onsoz", "--veri", "kapali", "--yalniz", "debian/coreutils/cat"])
        assert cikti.read_text(encoding="utf-8") == "int a;\n"
    for alt in (["say"], ["a"]):
        with pytest.raises(SystemExit):
            O.main([*alt, "--s8-taban", str(taban), "--kok", str(tmp_path / "k"),
                    "--cikti", str(taban / "x.json")])
    assert not (taban / "x.json").exists()
