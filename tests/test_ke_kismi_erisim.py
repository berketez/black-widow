"""K-E: Ghidra'nın kısmi erişim yazımı (``x._O_S_``) → geçerli C (``gerikurma.kismi_erisim``).

Anlam sınaması: çeviri kendi C programımıza girer (``x._O_S_`` yazılı şablon → ``kismi_erisim.cevir``),
``clang`` ile UBSan açık derlenir ve ÇALIŞTIRILIR (hedef ikili değil); başvuru ``memcpy`` ile bayt
[O, O+S) okuma / yazma (Ghidra'nın tanımı: ``printc.cc`` ``pushPartialSymbol``, ``printlanguage.cc``
``unnamedField``). clang yoksa atlanır.
"""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import donusum as DN
from karadul.reconstruction.gerikurma import kismi_erisim as KE


def _bul(metin: str, int128: bool = True) -> list[KE.Site]:
    return KE.bul(metin, DN.kod_maskesi(metin), int128)


# ---------------------------------------------------------------------------
# Bulma ve sınıflama
# ---------------------------------------------------------------------------
def test_taban_zinciri_ve_konum():
    m = "x = a._14_2_ + s.b[2]._1_2_ + p->f._0_4_ + q[i][j]._4_4_;\n"
    s = _bul(m)
    assert [x.taban for x in s] == ["a", "s.b[2]", "p->f", "q[i][j]"]
    assert [(x.ofset, x.boy) for x in s] == [(14, 2), (1, 2), (0, 4), (4, 4)]
    assert all(x.durum == KE.CEVRILDI for x in s)
    assert m[s[0].bas:s[0].son] == "a._14_2_"


def test_satir_kirilimli_gecis():
    """Ghidra satırı `.`'dan sonra kırabiliyor (zstd SIMD: ``NEON_sri_ret.\\n      _4_2_``)."""
    m = "x = CONCAT11((char)(NEON_sri_ret.\n                    _4_2_ >> 4), s.\n  b [1]\n ._0_2_);\ny = 1;\n"
    s = _bul(m)
    assert [(x.taban, x.ofset, x.boy, x.satir) for x in s] == [("NEON_sri_ret", 4, 2, 1), ("s. b [1]", 0, 2, 4)]
    c = KE.cevir(m, DN.kod_maskesi(m), True)
    assert c.metin.count("\n") == m.count("\n") and c.metin.splitlines()[-1] == "y = 1;"
    assert "._" not in c.metin and "&(NEON_sri_ret) + 4)" in c.metin and "&(s. b [1]) + 0)" in c.metin


def test_sol_sag_adres_ayrimi():
    m = "p._4_4_ = 3; p._0_4_++; --p._0_2_; p._0_8_ |= 1; q = &p._4_4_; r = x & p._0_1_; c = p._0_4_ == 1;"
    assert [x.yer for x in _bul(m)] == [KE.YER_SOL, KE.YER_SOL, KE.YER_SOL, KE.YER_SOL, KE.YER_ADRES,
                                        KE.YER_SAG, KE.YER_SAG]


def test_yorum_ve_dizgi_atlanir_ad_eki_gecis_degil():
    m = '/* a._0_4_ */ s = "b._0_4_"; // c._0_4_\n x = d._0_4_x + e._0_4_;'
    s = _bul(m)
    assert [x.taban for x in s] == ["e"]


def test_cevrilmeyen_siniflar():
    m = "a = x._0_7_; b = g(z)._0_4_; c = arr[k._0_4_]._8_8_; d = v._0_16_; e = w._0_3_;"
    durum = {x.taban or "ifade": x.durum for x in _bul(m, int128=False)}
    assert durum == {"x": KE.RET_BOY, "ifade": KE.RET_TABAN_IFADE, "arr[k._0_4_]": KE.RET_IC_ICE,
                     "k": KE.CEVRILDI, "v": KE.RET_BOY, "w": KE.RET_BOY}
    assert {x.taban: x.durum for x in _bul("d = v._0_16_;", int128=True)} == {"v": KE.CEVRILDI}


def test_cevir_satir_sayisi_ve_ic_ice_ici_cevrilir():
    m = "void f(void) {\n  t = arr[k._0_4_]._8_8_;\n  u = a._0_7_;\n}\n"
    c = KE.cevir(m, DN.kod_maskesi(m), True)
    assert c.metin.count("\n") == m.count("\n")
    assert "k._0_4_" not in c.metin and "]._8_8_" in c.metin and "a._0_7_" in c.metin
    assert c.sayaclar()["cevrilen"] == 1 and c.sayaclar()["gecis"] == 3


def test_ifade_bicimi():
    e = KE.ifade("a", 14, 2, "unsigned short")
    assert e.startswith("(*({ _Static_assert(sizeof(a) >= 16,")
    assert "__may_alias__" in e and "__aligned__(1)" in e and "(unsigned char *)&(a) + 14)" in e
    assert "\n" not in e


def test_c_tipi():
    """İşaretli: Ghidra tipi bilinmeyen parçayı int sayar (typeop.cc TypeOpSubpiece::getOutputToken)."""
    assert [KE.c_tipi(s, True) for s in (1, 2, 4, 8, 16)] == [
        "signed char", "short", "int", "long long", "__int128"]
    assert KE.c_tipi(16, False) is None and KE.c_tipi(3, True) is None


@pytest.mark.skipif(shutil.which("clang") is None and not os.path.exists("/usr/bin/clang"), reason="clang yok")
def test_isaret_ghidra_ontanimi_bolme(tmp_path):
    """mac/tmux FUN_10002a218 biçimi: ``(x._4_4_ - (int)x) / 2`` özgünde işaretli bölme (asr)."""
    m = ("#include <stdio.h>\nint main(void) {\n  unsigned long long x = 0x0000000100000005ULL;\n"
         "  int r = (x._4_4_ - (int)x) / 2;\n  signed char c = 0; unsigned long long y = 0x80;\n"
         "  long long w = y._0_1_;\n  printf(\"%d %lld\\n\", r, w);\n  return 0;\n}\n")
    c = KE.cevir(m, DN.kod_maskesi(m), True)
    kaynak = tmp_path / "isaret.c"
    kaynak.write_text(c.metin, encoding="utf-8")
    exe = tmp_path / "isaret"
    clang = shutil.which("clang") or "/usr/bin/clang"
    d = subprocess.run([clang, "-O1", "-std=c11", "-Wno-gnu-statement-expression", str(kaynak), "-o", str(exe)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert d.returncode == 0, d.stderr
    r = subprocess.run([str(exe)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert r.stdout.split() == ["-2", "-128"]


# ---------------------------------------------------------------------------
# Bayrak ve dönüşüm katmanı (``donusum.turlu_donustur``)
# ---------------------------------------------------------------------------
def test_kismi_bayragi():
    assert DN.kismi_bayragi(SimpleNamespace()) == DN.KISMI_KAPALI                     # analysis yok
    assert DN.kismi_bayragi(SimpleNamespace(analysis=SimpleNamespace())) == DN.KISMI_KAPALI   # alan yok
    assert DN.kismi_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_kismi="acik"))) == DN.KISMI_ACIK
    with pytest.raises(ValueError):
        DN.kismi_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_kismi="evet")))


def _baglam(isaretci: int = 8) -> DN.Baglam:
    model = DN.VeriModeli(isaretci=isaretci, long=isaretci, ad="LP64" if isaretci == 8 else "ILP32")
    return DN.Baglam(model, {}, frozenset(), frozenset())


def test_int128_ve_gecis_kapisi():
    assert DN.kismi_int128(_baglam(8)) and not DN.kismi_int128(_baglam(4))
    assert DN.kismi_gecisi_var("x = a._0_4_;", _baglam())
    assert not DN.kismi_gecisi_var("x = a._0_3_; /* b._0_4_ */", _baglam())
    assert not DN.kismi_gecisi_var("x = v._0_16_;", _baglam(4))


_ORNEK = "void f(void) {\n  unsigned long p;\n  x = p._4_4_;\n}\n"
_HATA = "src/a.c:3:8: error: member reference base type 'unsigned long' is not a structure or union\n"
_YENI = "src/a.c:2:1: error: unknown type name 'zz'\nsrc/a.c:2:5: error: unknown type name 'yy'\n"


def _derleyici(cevap: dict[str, str]):
    cagri: list[str] = []

    def derle(m: str) -> str:
        cagri.append(m)
        return _HATA if "._4_4_" in m else cevap.get("ceviri", "")
    return derle, cagri


def test_kapali_iken_davranis_aynı():
    d1, c1 = _derleyici({})
    d2, c2 = _derleyici({})
    a = DN.turlu_donustur(_ORNEK, d1, "src/a.c", _baglam())
    b = DN.turlu_donustur(_ORNEK, d2, "src/a.c", _baglam(), kismi=False)
    assert a == b and a.kismi is None and a.metin == _ORNEK and c1 == c2 == [_ORNEK]


def test_acikken_cevirir_tur_sifir_kaydi():
    d, cagri = _derleyici({})
    s = DN.turlu_donustur(_ORNEK, d, "src/a.c", _baglam(), birim="src/a.c", kismi=True)
    assert len(cagri) == 2 and cagri[0] == _ORNEK and "._4_4_" not in cagri[1]
    assert len(s.kayitlar) == 1
    k = s.kayitlar[0]
    assert (k.kural, k.yon, k.tur, k.satir, k.ifade_turu, k.kaynak_tip) == (
        KE.KISMI_KURAL, DN.YON_KISMI, 0, 3, "_4_4_", "p")
    assert s.geri_alindi is None and s.etiket == DN.etiket_metni(1)
    assert s.kismi["cevrilen"] == 1 and "(unsigned char *)&(p) + 4)" in s.metin
    assert s.metin.count("\n") == _ORNEK.count("\n") + 1      # yalnız etiket satırı


def test_yeni_hata_verirse_cevirisiz_yeniden_denenir():
    d, cagri = _derleyici({"ceviri": _YENI})
    s = DN.turlu_donustur(_ORNEK, d, "src/a.c", _baglam(), kismi=True)
    assert s.metin == _ORNEK and s.kayitlar == () and s.geri_alindi is None
    assert s.kismi["geri_alindi"] == DN.GERI_ALMA_YENI_HATA and s.kismi["cevrilen"] == 1
    kapali = DN.turlu_donustur(_ORNEK, _derleyici({})[0], "src/a.c", _baglam())
    assert dataclasses.replace(s, kismi=None) == kapali


def test_gecis_yoksa_kismi_sayaci_bos():
    m = "void f(void) { x = 1; }\n"
    s = DN.turlu_donustur(m, lambda _m: "", "src/a.c", _baglam(), kismi=True)
    assert s.kismi == {"gecis": 0, "cevrilen": 0, "durum": {}, "yer": {}, "boy": {}} and s.metin == m


# ---------------------------------------------------------------------------
# Anlam sınaması (clang ile derlenir, UBSan açık, çalıştırılır)
# ---------------------------------------------------------------------------
_CLANG = shutil.which("clang") or ("/usr/bin/clang" if os.path.exists("/usr/bin/clang") else None)
_TABANLAR = (   # (bildirim, ad, boy)
    ("unsigned char v[16];", "v", 16),
    ("unsigned long long u;", "u", 8),
    ("unsigned int w;", "w", 4),
    ("struct { unsigned int a; unsigned short b[6]; } s;", "s.b[1]", 2),
    ("struct { unsigned int a; unsigned char b[12]; } t;", "t.b", 12),
)


def _anlam_programi() -> tuple[str, int]:
    govde = ["#include <string.h>", "#include <stdio.h>", "static int hata;",
             "static void doldur(unsigned char *p, int n, int t) { for (int i = 0; i < n; i++) p[i] = (unsigned char)(i * 37 + t * 11 + 1); }",
             "#define DENE(c) do { if (!(c)) { printf(\"FAIL %d\\n\", __LINE__); hata++; } } while (0)"]
    n = 0
    for k, (bildirim, ad, boy) in enumerate(_TABANLAR):
        for s in (1, 2, 4, 8, 16):
            tip = KE.c_tipi(s, True)
            for o in range(0, boy - s + 1):
                n += 1
                govde += [f"static void s{n}(void) {{", f"  {bildirim}", f"  unsigned char *b = (unsigned char *)&({ad});",
                          f"  doldur(b, {boy}, {n});", f"  {tip} r; memcpy(&r, b + {o}, {s});",
                          f"  DENE({ad}._{o}_{s}_ == r);",                               # sağ değer
                          f"  unsigned char once[{boy}]; memcpy(once, b, {boy});",
                          f"  {tip} y = ({tip})~r; {ad}._{o}_{s}_ = y;",                 # sol değer
                          f"  memcpy(once + {o}, &y, {s}); DENE(memcmp(once, b, {boy}) == 0);",
                          f"  {ad}._{o}_{s}_ += 1; y += 1; memcpy(once + {o}, &y, {s}); DENE(memcmp(once, b, {boy}) == 0);",
                          f"  DENE(&{ad}._{o}_{s}_ == ({tip} *)(b + {o}));",            # adres
                          "}"]
    govde += ["int main(void) {"] + [f"  s{i}();" for i in range(1, n + 1)] + [
        f'  printf("TAMAM %d %d\\n", {n}, hata); return hata != 0;', "}"]
    return "\n".join(govde) + "\n", n


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_anlam_sinamasi_clang_ile_calistirilir(tmp_path, opt):
    sablon, n = _anlam_programi()
    c = KE.cevir(sablon, DN.kod_maskesi(sablon), True)
    assert "._" not in "".join(ln for ln in c.metin.splitlines() if "DENE" in ln or "= y;" in ln)
    assert c.sayaclar()["cevrilen"] == 4 * n
    kaynak = tmp_path / "anlam.c"
    kaynak.write_text(c.metin, encoding="utf-8")
    exe = tmp_path / "anlam"
    d = subprocess.run([_CLANG, opt, "-std=c11", "-Wall", "-Wextra", "-Wno-gnu-statement-expression",
                        "-fsanitize=undefined,alignment", "-fno-sanitize-recover=all", str(kaynak), "-o", str(exe)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    assert d.returncode == 0, d.stderr[-2000:]
    r = subprocess.run([str(exe)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert r.returncode == 0 and r.stdout.strip() == f"TAMAM {n} 0", (r.stdout[-2000:], r.stderr[-2000:])


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_kisa_tabanda_derleme_hatasi(tmp_path):
    m = "unsigned int f(void) { unsigned int v = 0; return v._2_4_; }\n"
    c = KE.cevir(m, DN.kod_maskesi(m), True)
    kaynak = tmp_path / "kisa.c"
    kaynak.write_text(c.metin, encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", str(kaynak)], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode != 0 and "karadul-kismi" in d.stderr


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_hedefinde_uyarisiz_derlenir(tmp_path):
    m = ("typedef unsigned char uint8_t;\nunsigned long long f(uint8_t *in) {\n  uint8_t a[16];\n"
         "  unsigned long long p = 0;\n  for (int i = 0; i < 16; i++) a[i] = in[i];\n"
         "  p._4_4_ = a._12_4_;\n  return p + a._0_8_ + (unsigned long long)a._0_16_;\n}\n")
    c = KE.cevir(m, DN.kod_maskesi(m), True)
    kaynak = tmp_path / "hedef.c"
    kaynak.write_text(c.metin, encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", "-Wall", "-Wextra", "--target=aarch64-unknown-linux-gnu",
                        str(kaynak)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode == 0 and "warning" not in d.stderr, d.stderr


# ---------------------------------------------------------------------------
# Ürün yolu (``birim.yaz``): bayrak kapalıyken birim denenmez; yama uygulanmışsa açık kip
# (``yamalar/KE__birim.py.patch``: ``DonusumAyari.kismi``; yamasız ağaçta atlanır)
# ---------------------------------------------------------------------------
_TYPES_H = "#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned long undefined8;\n#endif\n"
_ELF = {"processor": "AARCH64", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
_BIRIM_K = ('#include "types.h"\n\n// Function: k\n// Address:  00001000\n\nunsigned int k(undefined8 a)\n{\n'
            '  undefined8 v;\n  v = a;\n  v._4_4_ = 7;\n  return v._0_4_ + v._4_4_;\n}\n')
_yamali = pytest.mark.skipif("kismi" not in {f.name for f in dataclasses.fields(BR.DonusumAyari)},
                             reason="KE__birim.py.patch uygulanmamış")


def _proje(tmp_path: Path) -> tuple[Path, Path]:
    proje = tmp_path / "out" / "src"
    (proje / "src").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(_TYPES_H, encoding="utf-8")
    (proje / "src" / "k.c").write_text(_BIRIM_K, encoding="utf-8")
    (proje / "naming_map.json").write_text("{}\n", encoding="utf-8")
    statik = tmp_path / "static"
    statik.mkdir()
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": _ELF}), encoding="utf-8")
    return proje, statik


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_bayrak_kapali_birim_denenmez(tmp_path):
    proje, statik = _proje(tmp_path)
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik), BR.DonusumAyari(_CLANG))
    assert not (proje / "geri_kurma" / "birim").exists()
    assert kayit["donusum"]["birimler"] == {} and "kismi" not in kayit["donusum"]
    assert (proje / "src" / "k.c").read_text(encoding="utf-8") == _BIRIM_K


@_yamali
@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_bayrak_acik_kopya_derlenir_src_degismez(tmp_path):
    proje, statik = _proje(tmp_path)
    ayar = BR.DonusumAyari(_CLANG, kismi=DN.KISMI_ACIK)        # type: ignore[call-arg]
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik), ayar)
    assert (proje / "src" / "k.c").read_text(encoding="utf-8") == _BIRIM_K
    kopya = (proje / BR.kopya_yolu("src/k.c")).read_text(encoding="utf-8")
    assert "._" not in kopya.split("/* karadul-donusum")[0] and kopya.count("\n") == _BIRIM_K.count("\n") + 1
    d = kayit["donusum"]
    assert d["kismi"]["cevrilen"] == 3 and d["kismi"]["yazilan"] == 3 and d["etiketli_dosya"] == 1
    yazili = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    assert "kismi_erisim.py" in yazili["modul_surumleri"]
    r = subprocess.run(BR.tani_argumanlari(_CLANG, "src/k.c", "aarch64-unknown-linux-gnu", BR.kopya_yolu("src/k.c")),
                       cwd=proje, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert r.returncode == 0, r.stderr


# ---------------------------------------------------------------------------
# KE2: bağlama yamaları koda uygulandı (birim.py, pipeline/steps/geri_kurma.py). Config alanı
# (``KE__config.py.patch``) yine yama: adım alanı ``getattr(…, "kapali")`` ile okur; alan yokken ve
# varken (``kapali`` / ``acik``) ve bilinmeyen değerde sınanır.
# ---------------------------------------------------------------------------
_BIRIM_S3 = ('#include "types.h"\n\n// Function: u\n// Address:  00002000\n\nunsigned int u(undefined8 a)\n{\n'
             '  undefined8 v;\n  v = a;\n  return v._1_3_;\n}\n')


def _adim_ctx(proje: Path, statik: Path, **analysis):
    from unittest.mock import MagicMock

    from karadul.pipeline.context import StepContext
    pc = MagicMock()
    pc.config = SimpleNamespace(analysis=SimpleNamespace(**analysis), tools=SimpleNamespace(clang=_CLANG))
    pc.workspace.get_stage_dir = MagicMock(return_value=statik)
    ctx = StepContext(pipeline_context=pc)
    ctx._write_artifacts({"project_dir": proje})
    return ctx


def _adim_kos(tmp_path: Path, ad: str, **analysis):
    from karadul.pipeline.steps import geri_kurma as ADIM
    kok = tmp_path / ad
    kok.mkdir()
    proje, statik = _proje(kok)
    ctx = _adim_ctx(proje, statik, **analysis)
    sonuc = ADIM.GeriKurmaStep().run(ctx)
    return ctx, sonuc, proje


def _agac_baytlari(kok: Path) -> dict[str, bytes]:
    """Ağacın dosyaları; ``compile_commands.json``'daki mutlak proje yolu (``directory``) normalleşir."""
    proje = str(kok.parent).encode()
    return {str(p.relative_to(kok)): p.read_bytes().replace(proje, b"<proje>")
            for p in sorted(kok.rglob("*")) if p.is_file()}


def test_ayar_kismi_ontanimi_kapali():
    assert BR.DonusumAyari(None).kismi == DN.KISMI_KAPALI


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_adim_alan_yokken_ve_kapaliyken_bayt_esit(tmp_path):
    ctx0, _, p0 = _adim_kos(tmp_path, "yok", geri_kurma="donusum")
    ctx1, _, p1 = _adim_kos(tmp_path, "kapali", geri_kurma="donusum", geri_kurma_kismi="kapali")
    assert ctx0.stats["geri_kurma_status"] == ctx1.stats["geri_kurma_status"] == "calisti"
    assert "geri_kurma_kismi_cevrilen" not in ctx0.stats and "geri_kurma_kismi_cevrilen" not in ctx1.stats
    a0, a1 = _agac_baytlari(p0 / "geri_kurma"), _agac_baytlari(p1 / "geri_kurma")
    assert a0 == a1 and a0                           # kapalı: alan yokken ve varken aynı ağaç
    kayit = json.loads(a0["geri_kurma.json"])
    assert "kismi" not in kayit["donusum"] and "kismi_erisim.py" not in kayit["modul_surumleri"]
    assert not (p0 / "geri_kurma" / "birim").exists()       # kısmi geçiş tek başına birimi denetmez


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_adim_acik_cevirir_ve_sayar(tmp_path):
    ctx, sonuc, proje = _adim_kos(tmp_path, "acik", geri_kurma="donusum", geri_kurma_kismi="acik")
    assert sonuc == {"geri_kurma_dir": proje / "geri_kurma"} and ctx.errors == []
    assert ctx.stats["geri_kurma_kismi_cevrilen"] == 3 and ctx.stats["geri_kurma_donusum_birim"] == 1
    assert (proje / "src" / "k.c").read_text(encoding="utf-8") == _BIRIM_K       # src/ değişmez
    kayit = json.loads((proje / "geri_kurma" / "geri_kurma.json").read_text(encoding="utf-8"))
    k = kayit["donusum"]["kismi"]
    assert (k["gecisli_dosya"], k["gecis"], k["cevrilen"], k["yazilan"]) == (1, 3, 3, 3)
    assert k["surum"] == KE.KISMI_SURUMU and k["geri_alinan_dosya"] == {}
    assert "kismi_erisim.py" in kayit["modul_surumleri"]


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_adim_onsoz_kipinde_kismi_etkisiz(tmp_path):
    _, _, p0 = _adim_kos(tmp_path, "onsoz", geri_kurma="onsoz")
    _, _, p1 = _adim_kos(tmp_path, "onsoz_acik", geri_kurma="onsoz", geri_kurma_kismi="acik")
    assert _agac_baytlari(p0 / "geri_kurma") == _agac_baytlari(p1 / "geri_kurma")
    assert not (p1 / "geri_kurma" / "birim").exists()


def test_adim_bilinmeyen_deger_hata_yarim_agac_yok(tmp_path):
    ctx, sonuc, proje = _adim_kos(tmp_path, "evet", geri_kurma="donusum", geri_kurma_kismi="evet")
    assert sonuc == {"geri_kurma_dir": None} and ctx.stats["geri_kurma_status"] == "hata"
    assert "geri_kurma_kismi" in ctx.stats["geri_kurma_status_reason"]
    assert not (proje / "geri_kurma").exists()


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_birim_acikken_cevrilemeyen_gecis_birimi_denetmez(tmp_path):
    proje, statik = _proje(tmp_path)
    (proje / "src" / "k.c").write_text(_BIRIM_S3, encoding="utf-8")         # S = 3: C tipi yok
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik), BR.DonusumAyari(_CLANG, kismi=DN.KISMI_ACIK))
    assert kayit["donusum"]["birimler"] == {} and not (proje / "geri_kurma" / "birim").exists()
    assert kayit["donusum"]["kismi"]["gecis"] == 0 and kayit["donusum"]["kismi"]["yazilan"] == 0


def test_gercek_config_ile_bayrak_kapali():
    from karadul.config import Config
    c = Config()
    assert DN.kismi_bayragi(c) == DN.KISMI_KAPALI       # alan yokken (yamasız) ve yamalı öntanımda
    assert getattr(c.analysis, DN.KISMI_ALANI, None) in (None, DN.KISMI_KAPALI)
