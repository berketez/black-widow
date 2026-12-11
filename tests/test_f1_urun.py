"""F-1 (ilk dilim): fazla argüman uzlaşmasının ürün adımına bağlanması (``birim.yaz`` dönüşüm kipi).

Ön kayıt: ``docs/arge/2026-11-19_mythos/gerikurma/F-1_on_kayit.md``. Gerçek derleyici isteyen sınamalar
``clang`` yoksa atlanır (yalnız ``-fsyntax-only``). Hiçbir hedef ikili çalıştırılmaz.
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
from karadul.reconstruction.gerikurma import cagri_uzlasma as CU

CLANG = shutil.which("clang")
clang_gerek = pytest.mark.skipif(CLANG is None, reason="clang yok")

F1_TYPES_H = ("#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char undefined;\n"
              "typedef unsigned long undefined8;\nstruct S { long a; long b; long c; };\n#endif\n")
F1_PROGRAM = {"processor": "AARCH64", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
F1_ISLEVLER = [{"name": "__stack_chk_fail", "address": "00009000", "is_thunk": True, "return_type": "undefined",
                "parameters": []}]


def _birim(ad: str, adres: int, baslik: str, govde: str, komutlar: list[str] | None) -> str:
    m = f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres:08x}\n\n{baslik}\n{{\n{govde}}}\n'
    if komutlar is not None:
        m += f"\n\n// --- DISASSEMBLY ({len(komutlar)} instructions) ---\n"
        for i, k in enumerate(komutlar):
            m += f"// {adres + 4 * i:08x}  {k}\n"
    return m


#: Taslak: `__stack_chk_fail` (bildirimi imza tablosundan: `void __stack_chk_fail(void)`).
B_TASLAK = _birim("__stack_chk_fail", 0x9000, "void __stack_chk_fail(void)", "  return;\n",
                  ["adrp x16,0x20000", "ldr x17,[x16, #0x8]", "br x17"])
#: g yalnız x0'ı okur; h x1'i de okur (Ghidra başlığı eksik); q işaretçi parametreli, yalnız x0.
B_G = _birim("g", 0x2000, "long g(long x)", "  return x + 1;\n", ["add x0,x0,#0x1", "ret"])
B_H = _birim("h", 0x3000, "long h(long x)", "  return x;\n", ["add x0,x0,x1", "ret"])
B_Q = _birim("q", 0x4000, "long q(long *p)", "  return *p;\n", ["ldr x0,[x0]", "ret"])
#: a: tablo kanıtı (D = 0); b: makine kanıtı (g) + reddedilen (h); c: uzlaşma + açığa çıkan dönüşüm (q);
#: e: uzlaşma yeni dönüşüm DIŞI hata açığa çıkarır (yapı → işaretçi): geri alınır; t: temiz.
B_A = _birim("fa", 0x1000, "long fa(long a)",
             "  long local_8;\n  if (a != 0) {\n    __stack_chk_fail(a,&local_8,0);\n  }\n  return a + 1;\n", ["ret"])
B_B = _birim("fb", 0x1100, "long fb(long a,long b)", "  return g(a,b) + h(a,b);\n", ["ret"])
B_C = _birim("fc", 0x1200, "long fc(long a,long b)", "  return q(a,b);\n", ["ret"])
B_E = _birim("fe", 0x1300, "long fe(long a)", "  struct S s;\n  s.a = a;\n  return q(s,a);\n", ["ret"])
B_T = _birim("ft", 0x1400, "long ft(long a)", "  return g(a);\n", ["ret"])


def _yapay(tmp_path: Path, program=F1_PROGRAM) -> tuple[Path, Path]:
    proje = tmp_path / "out" / "src"
    (proje / "src" / "import_thunks").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(F1_TYPES_H, encoding="utf-8")
    for ad, metin in (("import_thunks/import_thunks.c", B_TASLAK), ("g.c", B_G), ("h.c", B_H), ("q.c", B_Q),
                      ("a.c", B_A), ("b.c", B_B), ("c.c", B_C), ("e.c", B_E), ("t.c", B_T)):
        (proje / "src" / ad).write_text(metin, encoding="utf-8")
    (proje / "naming_map.json").write_text("{}\n", encoding="utf-8")
    statik = tmp_path / "ws" / "workspaces" / "x" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": F1_ISLEVLER}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": program}), encoding="utf-8")
    return proje, statik


def _agac(kok: Path, dislanan: str | None = None) -> dict[str, str]:
    return {str(p.relative_to(kok)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(kok.rglob("*")) if p.is_file()
            and not (dislanan and str(p.relative_to(kok)).startswith(dislanan + "/"))}


def _yaz(proje: Path, statik: Path, cagri: str | None) -> dict:
    """Adımı koşar; kaydı DİSKTEN (``geri_kurma.json``) döner: ürünün yazdığı biçim."""
    ayar = BR.DonusumAyari(derleyici=BR.derleyici_bul()) if cagri is None else \
        BR.DonusumAyari(derleyici=BR.derleyici_bul(), cagri=cagri)
    BR.yaz(proje, BR.girdi_oku(proje, statik), ayar)
    return json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))


def _derlenir(proje: Path, birim: str) -> bool:
    """Ürünün ``compile_commands.json`` komutuyla (``-c`` → ``-fsyntax-only``) derlenir mi."""
    for k in json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8")):
        if BR.kopyadan_birim(k["file"]) == birim:
            arg = [CLANG, *k["arguments"][1:]]
            arg[arg.index("-c")] = "-fsyntax-only"
            return subprocess.run(arg, cwd=str(proje), capture_output=True, check=False).returncode == 0
    raise AssertionError(birim)


# ---------------------------------------------------------------------------
# Bayrak kapalı: çıktı aynen
# ---------------------------------------------------------------------------
def test_ayar_ontanimi_kapali():
    assert BR.DonusumAyari(derleyici=None).cagri == CU.CAGRI_KAPALI


@clang_gerek
def test_kapali_iken_cikti_bayragin_olmadigi_cikti(tmp_path):
    p1, s1 = _yapay(tmp_path / "a")
    p2, s2 = _yapay(tmp_path / "b")
    k1 = _yaz(p1, s1, None)
    k2 = _yaz(p2, s2, CU.CAGRI_KAPALI)
    assert "cagri" not in k1["donusum"] and "cagri" not in k2["donusum"]
    assert "cagri_uzlasma.py" not in k1["modul_surumleri"]
    assert all("cagri" not in b for b in k2["donusum"]["birimler"].values())
    a1, a2 = _agac(p1), _agac(p2)
    a1.pop("geri_kurma/compile_commands.json"), a2.pop("geri_kurma/compile_commands.json")   # mutlak `directory`
    assert a1 == a2
    assert not (p2 / "geri_kurma" / "birim" / "src" / "a.c").exists()      # uzlaşma yazılmadı
    assert _derlenir(p2, "src/a.c") is False                                # bayraksız: derlenmiyor


def test_kapali_iken_baglam_kurulmaz(tmp_path, monkeypatch):
    monkeypatch.setattr(CU, "baglam_kur", MagicMock(side_effect=AssertionError("çağrılmamalı")))
    monkeypatch.setattr(CU, "uzlastir", MagicMock(side_effect=AssertionError("çağrılmamalı")))
    proje, statik = _yapay(tmp_path)
    girdi = BR.girdi_oku(proje, statik)
    assert BR.cagri_baglami(girdi, BR.evren_kur(girdi), BR.DonusumAyari(derleyici=None)) is None
    if CLANG:
        _yaz(proje, statik, CU.CAGRI_KAPALI)


# ---------------------------------------------------------------------------
# fazla_tablo
# ---------------------------------------------------------------------------
@clang_gerek
def test_tablo_kipi_stack_chk_fail_argumanlari_atilir(tmp_path):
    proje, statik = _yapay(tmp_path)
    once = _agac(proje, "geri_kurma")
    kayit = _yaz(proje, statik, CU.CAGRI_TABLO)
    assert _agac(proje, "geri_kurma") == once                      # src/, include/, ad haritası değişmedi
    kopya = (proje / "geri_kurma" / "birim" / "src" / "a.c").read_text(encoding="utf-8")
    assert "__stack_chk_fail();" in kopya and "__stack_chk_fail(a,&local_8,0)" not in kopya
    assert kopya.endswith("/* karadul-cagri: fazla argüman atıldı (1) */\n")
    assert kopya.count("\n") == B_A.count("\n") + 1                # satır numaraları kaymadı
    assert _derlenir(proje, "src/a.c") is True
    c = kayit["donusum"]["cagri"]
    assert (c["kip"], c["yazilan"], c["uzlasmali_dosya"]) == (CU.CAGRI_TABLO, 1, 1)
    assert c["yazilan_kanit"] == {CU.KANIT_TABLO: 1} and c["makine_kaniti"] is False
    # g, h (b.c) ve q (c.c, e.c) çağrıları: bu kipte kanıt yok
    assert c["reddedilen"] == {CU.RET_KAYNAK: 4} and c["geri_alinan_dosya"] == {}
    b = kayit["donusum"]["birimler"]["src/a.c"]["cagri"]
    assert b["yazilan"] == 1 and b["etiket"] == "fazla argüman atıldı (1)"
    assert b["kayitlar"] == [{"dosya": "src/a.c", "satir": 10, "sutun": 21, "cagrilan": "__stack_chk_fail",
                             "kanit": CU.KANIT_TABLO, "once": 3, "sonra": 0, "atilan": ["a", "&local_8", "0"]}]
    assert "cagri_uzlasma.py" in kayit["modul_surumleri"]
    # program tanımlı çağrılana bu kipte dokunulmaz
    assert not (proje / "geri_kurma" / "birim" / "src" / "b.c").exists()
    komutlar = {BR.kopyadan_birim(k["file"]): k["file"] for k in json.loads(
        (proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))}
    assert komutlar["src/a.c"] == "geri_kurma/birim/src/a.c" and komutlar["src/b.c"] == "src/b.c"


# ---------------------------------------------------------------------------
# fazla (makine kanıtı)
# ---------------------------------------------------------------------------
@clang_gerek
def test_makine_kipi_tuketmeyen_cagrilanda_atilir_tuketende_atilmaz(tmp_path):
    proje, statik = _yapay(tmp_path)
    kayit = _yaz(proje, statik, CU.CAGRI_MAKINE)
    c = kayit["donusum"]["cagri"]
    assert c["makine_kaniti"] is True and c["cagrilan_karari"][CU.KANIT_MAKINE] >= 2
    kopya_b = (proje / "geri_kurma" / "birim" / "src" / "b.c").read_text(encoding="utf-8")
    assert "g(a) + h(a,b)" in kopya_b                 # g: yalnız x0 → atıldı; h: x1'i okuyor → kaldı
    b = kayit["donusum"]["birimler"]["src/b.c"]["cagri"]
    assert b["yazilan"] == 1 and b["reddedilen"] == {CU.RET_TUKETIYOR: 1}
    assert b["kayitlar"][0]["kanit"] == CU.KANIT_MAKINE and b["kayitlar"][0]["atilan"] == ["b"]
    assert _derlenir(proje, "src/b.c") is False       # h(a,b) hâlâ fazla argümanlı: birim derlenmiyor
    assert c["yazilan_kanit"] == {CU.KANIT_MAKINE: 2, CU.KANIT_TABLO: 1}


@clang_gerek
def test_makine_kipi_uzlasmadan_sonra_aciga_cikan_donusum_yazilir(tmp_path):
    # q(a,b): fazla b atılınca derleyici a'nın tipini denetler (long → long *): GK-DÖ1 dönüşümü aynı turda
    proje, statik = _yapay(tmp_path)
    kayit = _yaz(proje, statik, CU.CAGRI_MAKINE)
    kopya = (proje / "geri_kurma" / "birim" / "src" / "c.c").read_text(encoding="utf-8")
    assert "q((long *)(a))" in kopya
    assert "karadul-donusum: açık dönüşümle (1)" in kopya and "karadul-cagri: fazla argüman atıldı (1)" in kopya
    b = kayit["donusum"]["birimler"]["src/c.c"]
    assert b["uygulanan"] == 1 and b["cagri"]["yazilan"] == 1 and b["cagri"]["geri_alindi"] is None
    assert _derlenir(proje, "src/c.c") is True


@clang_gerek
def test_makine_kipi_hata_azalmiyorsa_uzlasma_geri_alinir(tmp_path):
    # q(s,a): fazla a atılınca "passing 'struct S' to parameter of incompatible type" görünür (dönüşüm dışı
    # hata sayısı azalmadı): uzlaşma geri alınır, kopya yazılmaz, kayıtta nedeni durur
    proje, statik = _yapay(tmp_path)
    kayit = _yaz(proje, statik, CU.CAGRI_MAKINE)
    assert not (proje / "geri_kurma" / "birim" / "src" / "e.c").exists()
    b = kayit["donusum"]["birimler"]["src/e.c"]["cagri"]
    assert (b["yazilan"], b["geri_alindi"], b["geri_alinan"], b["kayitlar"]) == (0, BR.CAGRI_GERI_HATA, 1, [])
    assert kayit["donusum"]["cagri"]["geri_alinan_dosya"] == {BR.CAGRI_GERI_HATA: 1}
    komutlar = {BR.kopyadan_birim(k["file"]): k["file"] for k in json.loads(
        (proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))}
    assert komutlar["src/e.c"] == "src/e.c"


@clang_gerek
def test_makine_kipi_aarch64_disinda_program_cagrilanina_dokunmaz(tmp_path):
    proje, statik = _yapay(tmp_path, {"processor": "x86", "address_size": 64,
                                      "executable_format": "Executable and Linking Format (ELF)"})
    kayit = _yaz(proje, statik, CU.CAGRI_MAKINE)
    c = kayit["donusum"]["cagri"]
    assert c["makine_kaniti"] is False and c["yazilan_kanit"] == {CU.KANIT_TABLO: 1}
    assert c["reddedilen"] == {CU.RET_MIMARI: 4}
    assert not (proje / "geri_kurma" / "birim" / "src" / "b.c").exists()


@clang_gerek
def test_belirlenimci_iki_kosu_ayni(tmp_path):
    p1, s1 = _yapay(tmp_path / "a")
    p2, s2 = _yapay(tmp_path / "b")
    _yaz(p1, s1, CU.CAGRI_MAKINE)
    _yaz(p2, s2, CU.CAGRI_MAKINE)
    _yaz(p2, s2, CU.CAGRI_MAKINE)      # aynı ağaçta ikinci koşu (ağaç baştan kurulur)
    a1, a2 = _agac(p1), _agac(p2)
    a1.pop("geri_kurma/compile_commands.json"), a2.pop("geri_kurma/compile_commands.json")
    assert a1 == a2


# ---------------------------------------------------------------------------
# Adım: bayrak okuması
# ---------------------------------------------------------------------------
def _ctx(tmp_path: Path, proje: Path, **analiz):
    pc = MagicMock()
    pc.config = SimpleNamespace(analysis=SimpleNamespace(geri_kurma="donusum", **analiz),
                                tools=SimpleNamespace(clang=None))
    pc.workspace.get_stage_dir = MagicMock(return_value=tmp_path / "ws" / "workspaces" / "x" / "1" / "static")
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": proje})
    return ctx


@clang_gerek
def test_adim_bayragi_okur_alan_yokken_kapali(tmp_path):
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, proje)                                  # yamasız config: alan yok
    ADIM.GeriKurmaStep().run(ctx)
    assert ctx.stats["geri_kurma_status"] == "calisti" and "geri_kurma_cagri_yazilan" not in ctx.stats
    assert not (proje / "geri_kurma" / "birim" / "src" / "a.c").exists()
    ctx = _ctx(tmp_path, proje, geri_kurma_cagri="fazla")
    ADIM.GeriKurmaStep().run(ctx)
    assert ctx.stats["geri_kurma_cagri_yazilan"] == 3 and ctx.errors == []
    assert (proje / "geri_kurma" / "birim" / "src" / "a.c").exists()


def test_adim_bilinmeyen_bayrak_degeri_hata(tmp_path):
    proje, _ = _yapay(tmp_path)
    ctx = _ctx(tmp_path, proje, geri_kurma_cagri="hepsi")
    assert ADIM.GeriKurmaStep().run(ctx) == {"geri_kurma_dir": None}
    assert ctx.stats["geri_kurma_status"] == "hata" and "geri_kurma_cagri" in ctx.stats["geri_kurma_status_reason"]
    assert not (proje / "geri_kurma").exists()
