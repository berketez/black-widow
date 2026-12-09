"""K-E3 (``analysis.geri_kurma_kismi = acik2``): S ∉ {1,2,4,8,16} bayt görünümü, dizi dönen işlev, dizi ataması.

Anlam sınaması K-E'ninki gibi: çeviri kendi C programımıza girer, ``clang`` ile UBSan açık derlenir ve
ÇALIŞTIRILIR (hedef ikili değil); başvuru ``memcpy`` ile bayt kopyası. clang yoksa atlanır.
Gönderim ``docs/arge/2026-11-23_dalga1/gonderim/KE3.md``; anlam ve ABI künyesi ``gerikurma/K-E3_on_kayit.md`` §2.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import donusum as DN
from karadul.reconstruction.gerikurma import kismi_erisim as KE

_CLANG = shutil.which("clang") or ("/usr/bin/clang" if os.path.exists("/usr/bin/clang") else None)
_UBSAN = ["-fsanitize=undefined,alignment", "-fno-sanitize-recover=all"]


def _bul(m: str, bayt: bool = True, int128: bool = True) -> list[KE.Site]:
    return KE.bul(m, DN.kod_maskesi(m), int128, bayt)


def _dizi(m: str, int128: bool = True) -> KE.DiziCeviri:
    return KE.dizi_cevir(m, DN.kod_maskesi(m), int128)


def _derle_kos(tmp_path: Path, kaynak: str, ad: str, opt: str = "-O1") -> str:
    k = tmp_path / f"{ad}.c"
    k.write_text(kaynak, encoding="utf-8")
    exe = tmp_path / ad
    d = subprocess.run([_CLANG, opt, "-std=gnu11", "-Wall", "-Wno-unused-variable", *_UBSAN, str(k), "-o", str(exe)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    assert d.returncode == 0, d.stderr[-3000:]
    r = subprocess.run([str(exe)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    assert r.returncode == 0, (r.stdout[-2000:], r.stderr[-2000:])
    return r.stdout.strip()


# ---------------------------------------------------------------------------
# Bayrak
# ---------------------------------------------------------------------------
def test_bayrak_acik2_ve_degerler():
    ns = SimpleNamespace(analysis=SimpleNamespace(geri_kurma_kismi="acik2"))
    assert DN.kismi_bayragi(ns) == DN.KISMI_ACIK2
    assert DN.KISMI_DEGERLERI == ("kapali", "acik", "acik2") and DN.KISMI_ACIKLAR == ("acik", "acik2")
    assert BR.DonusumAyari(None).kismi == DN.KISMI_KAPALI


# ---------------------------------------------------------------------------
# S ∉ {1,2,4,8,16}: bayt görünümü
# ---------------------------------------------------------------------------
def test_bayt_gorunumu_yalniz_ke3te():
    m = "x = CONCAT31(a._1_3_, b); c._0_10_ = 0; q = &d._0_3_; e._0_12_ = f; g._0_10_ = 1;\n"
    eski = [s.durum for s in _bul(m, bayt=False)]
    assert eski == [KE.RET_BOY] * 5                                        # acik: değişmez
    yeni = [(s.boy, s.yer, s.durum) for s in _bul(m)]
    assert yeni == [(3, KE.YER_SAG, KE.CEVRILDI), (10, KE.YER_SOL, KE.CEVRILDI), (3, KE.YER_ADRES, KE.RET_BOY),
                    (12, KE.YER_SOL, KE.CEVRILDI), (10, KE.YER_SOL, KE.CEVRILDI)]
    assert [s.durum for s in _bul("h._0_10_ = 1;", int128=False)] == [KE.RET_BOY]    # 10 bayt: __int128 yok
    assert [s.durum for s in _bul("h._0_6_ = 1;", int128=False)] == [KE.CEVRILDI]
    assert [s.durum for s in _bul("h._0_16_ = 1; k._0_17_ = 2;", int128=True)] == [KE.CEVRILDI, KE.RET_BOY]


def test_bayt_ifadesi_bicimi_ve_satir_sayisi():
    e = KE.ifade_bayt("a", 4, 3)
    assert e == ('(*({ _Static_assert(sizeof(a) >= 7, "karadul-kismi: taban ofset + boydan kisa"); '
                 'typedef struct __attribute__((__packed__, __may_alias__, __aligned__(1))) '
                 '{ long long v : 24; } karadul_kismi_t; (karadul_kismi_t *)((unsigned char *)&(a) + 4); })).v')
    assert "__int128 v : 80;" in KE.ifade_bayt("a", 0, 10)
    m = "x = s.\n   _2_6_;\ny = s._0_8_;\n"
    c = KE.cevir(m, DN.kod_maskesi(m), True, bayt=True)
    assert c.metin.count("\n") == m.count("\n") and "._" not in c.metin and c.metin.endswith("y = " + KE.ifade(
        "s", 0, 8, "long long") + ";\n")


def _bayt_programi() -> tuple[str, int]:
    g = ["#include <string.h>", "#include <stdio.h>", "static int hata;",
         "static void doldur(unsigned char *p, int n, int t) { for (int i = 0; i < n; i++) p[i] = (unsigned char)(i * 53 + t * 7 + 3); }",
         "#define DENE(c) do { if (!(c)) { printf(\"FAIL %d\\n\", __LINE__); hata++; } } while (0)"]
    n = 0
    for s in (3, 5, 6, 7, 10, 12, 14):
        tip = "long long" if s < 8 else "__int128"
        for o in sorted({0, 1, 16 - s}):
            n += 1
            g += [f"static void s{n}(void) {{", "  unsigned char v[16];", f"  doldur(v, 16, {n});",
                  f"  unsigned {tip} u = 0; memcpy(&u, v + {o}, {s});",
                  f"  {tip} r = ({tip})(u << (8 * (sizeof(u) - {s}))) >> (8 * (sizeof(u) - {s}));",   # işaretle genişlet
                  f"  DENE(v._{o}_{s}_ == r);",                                                         # sağ değer
                  "  unsigned char once[16]; memcpy(once, v, 16);",
                  f"  {tip} y = ~r; v._{o}_{s}_ = y;",                                                 # sol değer
                  f"  memcpy(once + {o}, &y, {s}); DENE(memcmp(once, v, 16) == 0);",
                  f"  v._{o}_{s}_ += 1; y += 1; memcpy(once + {o}, &y, {s}); DENE(memcmp(once, v, 16) == 0);",
                  "}"]
    g += ["int main(void) {"] + [f"  s{i}();" for i in range(1, n + 1)] + [
        f'  printf("TAMAM %d %d\\n", {n}, hata); return hata != 0;', "}"]
    return "\n".join(g) + "\n", n


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_bayt_anlami_clang_ile_calistirilir(tmp_path, opt):
    sablon, n = _bayt_programi()
    c = KE.cevir(sablon, DN.kod_maskesi(sablon), True, bayt=True)
    assert c.sayaclar()["durum"] == {KE.CEVRILDI: 3 * n}
    assert _derle_kos(tmp_path, c.metin, "bayt", opt) == f"TAMAM {n} 0"


# ---------------------------------------------------------------------------
# Dizi dönen işlev ve dizi ataması
# ---------------------------------------------------------------------------
def test_dizi_donus_basligi():
    assert KE.dizi_donus_basligi("uint8_t [16] FUN_1(uint len); /* tanimdan */", True) == \
        "unsigned __int128 FUN_1(uint len); /* tanimdan */"
    assert KE.dizi_donus_basligi("uint8_t  [16] FUN_1(void)", True) == "unsigned __int128 FUN_1(void)"
    assert KE.dizi_donus_basligi("uint16_t [4] g(void);", True) == "unsigned long long g(void);"
    assert KE.dizi_donus_basligi("uint8_t [16] FUN_1(void);", False) is None            # __int128 yok
    assert KE.dizi_donus_basligi("uint8_t [12] FUN_1(void);", True) is None             # 12 bayt tamsayı yok
    assert KE.dizi_donus_basligi("ulong FUN_1(uint8_t (*buf) [16]);", True) is None
    assert KE.dizi_donus_basligi("struct x [16] FUN_1(void);", True) is None            # öğe boyu bilinmiyor


_DONEN = """uint8_t  [16] FUN_a(uint len)

{
  ulong uVar1;
  uint8_t result [16];
  uint8_t result_2 [16];
  if (len == 1) {
    result._0_8_ = (ulong)len << 3;
    result._8_8_ = 7;
    return result;
  }
  result_2._8_8_ = 9;
  result_2._0_8_ = len;
  return result_2;
}


// --- DISASSEMBLY (4 instructions) ---
// 00001000  lsl x0,x0,#0x3
// 00001004  mov x1,#0x7
// 00001008  stp x0,x1,[sp]
// 0000100c  ret
"""

#: htop ``sumPositiveValues`` biçimi: Ghidra dizi dönüşünü q0'da görüyor (``RETURN`` girdisi ``(register, 0x5000, 16)``).
_DONEN_Q0 = """uint8_t  [16] FUN_q(double *buf,long n)

{
  double accumulator;
  uint8_t result [16];
  accumulator = *buf;
  result._8_8_ = 0;
  result._0_8_ = accumulator;
  return result;
}


// --- DISASSEMBLY (3 instructions) ---
// 00002000  movi d0,#0x0
// 00002004  fadd d0,d0,d31
// 00002008  ret
"""

_CAGIRAN = """ulong FUN_b(uint8_t (*buf) [16], uint8_t *p)

{
  uint8_t auVar4 [16];
  uint8_t auVar5 [16];
  uint8_t auVar6 [12];
  auVar4 = FUN_a(1);
  if ((auVar4._0_8_ == 8) && (auVar5 = auVar4, auVar5._8_4_ == 7)) {
    auVar6[0] = 1;
  }
  auVar5 =
       *(uint8_t (*) [16])(p + 1);
  auVar4[3] = 2; *auVar4 = 3; x.auVar4 = 1; y = auVar4 == 0;
  return auVar4._0_8_ + auVar5._8_8_ + (*buf)[0];
}
"""


def test_donus_yazmaci_kaniti():
    d = "// --- DISASSEMBLY (2 instructions) ---\n"
    assert KE.donus_yazmaci_x01(d + "// 00001000  mov x1,#0x7\n// 00001004  ret\n", 16)
    assert KE.donus_yazmaci_x01(d + "// 00001000  ldp x0,x1,[x0]\n// 00001004  ret\n", 16)
    assert KE.donus_yazmaci_x01(d + "// 00001000  str q0,[sp]\n// 00001004  mov w1,w2\n", 16)   # saklama hedef değil
    assert not KE.donus_yazmaci_x01(d + "// 00001000  movi d0,#0x0\n// 00001004  mov x1,#0x7\n", 16)
    assert not KE.donus_yazmaci_x01(d + "// 00001000  mov x0,#0x7\n// 00001004  ret\n", 16)       # x1 yazılmıyor
    assert KE.donus_yazmaci_x01(d + "// 00001000  mov x0,#0x7\n// 00001004  ret\n", 8)
    assert not KE.donus_yazmaci_x01("uint8_t [16] f(void) { }\n", 16)                                  # döküm yok
    assert KE.x01_donuslu_islevler({"a.c": _DONEN, "q.c": _DONEN_Q0, "b.c": _CAGIRAN}, True) == {"FUN_a"}
    assert KE.x01_donuslu_islevler({"a.c": _DONEN}, False) == frozenset()


def test_dizi_cevir_q0_donusu_cevrilmez():
    c = _dizi(_DONEN_Q0)
    assert c.degisimler == () and c.metin == _DONEN_Q0


def test_dizi_cevir_donen_islev():
    c = _dizi(_DONEN)
    assert [(d.tur, d.ad, d.boy) for d in c.degisimler] == [
        (KE.DIZI_DONUS, "FUN_a", 16), (KE.DIZI_RETURN, "result", 16), (KE.DIZI_RETURN, "result_2", 16)]
    assert c.metin.startswith("unsigned __int128 FUN_a(uint len)\n")
    assert c.metin.count("\n") == _DONEN.count("\n") and "return " + KE.ifade(
        "result", 0, 16, "unsigned __int128") + ";" in c.metin
    assert _dizi(_DONEN, int128=False).degisimler == ()


def test_dizi_cevir_atama():
    c = _dizi(_CAGIRAN)
    assert [(d.satir, d.tur, d.ad) for d in c.degisimler] == [
        (7, KE.DIZI_ATAMA_SOL, "auVar4"), (8, KE.DIZI_ATAMA_SOL, "auVar5"), (8, KE.DIZI_ATAMA_SAG, "auVar4"),
        (11, KE.DIZI_ATAMA_SOL, "auVar5"), (12, KE.DIZI_ATAMA_SAG, "*(uint8_t (*) [16])(p + 1)")]
    assert c.metin.count("\n") == _CAGIRAN.count("\n")
    assert "auVar4[3] = 2; *auVar4 = 3; x.auVar4 = 1; y = auVar4 == 0;" in c.metin    # dokunulmaz
    assert "auVar6[0] = 1;" in c.metin and "return auVar4._0_8_" in c.metin             # [12] ve return değil


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_dizi_anlami_clang_ile_calistirilir(tmp_path, opt):
    """Dizi dönen işlev + dizi ataması: çevrilmiş metin derlenir; dönüş değeri ve atanan dizi bayt bayt
    başvuruyla (``memcpy``) aynı (K-E çevirisi de açık: ``acik2`` sırası)."""
    on = ("#include <string.h>\n#include <stdio.h>\ntypedef unsigned char uint8_t;\ntypedef unsigned int uint;\n"
          "typedef unsigned long ulong;\nunsigned __int128 FUN_a(uint len);\n")
    govde = _DONEN + _CAGIRAN.replace("auVar4[3] = 2; *auVar4 = 3; x.auVar4 = 1; y = auVar4 == 0;", "auVar6[1] = 2;")
    k = KE.cevir(govde, DN.kod_maskesi(govde), True, bayt=True)
    d = KE.dizi_cevir(k.metin, DN.kod_maskesi(k.metin), True)
    ana = """
int main(void) {
  uint8_t p[17]; for (int i = 0; i < 17; i++) p[i] = (uint8_t)(i * 29 + 5);
  uint8_t buf[16]; memset(buf, 0, 16); buf[0] = 4;
  unsigned __int128 r = FUN_a(1), r2 = FUN_a(2);
  uint8_t b[16]; memcpy(b, &r, 16);
  unsigned long lo, hi; memcpy(&lo, b, 8); memcpy(&hi, b + 8, 8);
  unsigned long lo2 = (unsigned long)r2, hi2 = (unsigned long)(r2 >> 64);
  unsigned long w; memcpy(&w, p + 1 + 8, 8);
  ulong s = FUN_b(&buf, p);
  printf("%lu %lu %lu %lu %d\\n", lo, hi, lo2, hi2, s == 8 + w + 4);
  return 0;
}
"""
    assert _derle_kos(tmp_path, on + d.metin + ana, "dizi", opt) == "8 7 2 9 1"


# ---------------------------------------------------------------------------
# Dönüşüm katmanı (turlu_donustur) ve önsöz
# ---------------------------------------------------------------------------
def _baglam() -> DN.Baglam:
    return DN.Baglam(DN.VeriModeli(isaretci=8, long=8, ad="LP64"), {}, frozenset(), frozenset())


def test_gecis_kapisi_acik2():
    assert not DN.kismi_gecisi_var("x = a._0_3_;", _baglam())
    assert DN.kismi_gecisi_var("x = a._0_3_;", _baglam(), DN.KISMI_ACIK2)
    assert not DN.kismi_gecisi_var(_CAGIRAN.replace("._", "."), _baglam())
    assert DN.kismi_gecisi_var(_CAGIRAN.replace("._", "."), _baglam(), DN.KISMI_ACIK2)


def test_turlu_donustur_ke3_kayitlari_ve_geri_alma():
    m = "void f(void) {\n  uint8_t a [16];\n  a = g();\n  x = p._4_4_ + q._0_3_;\n}\n"
    cagri: list[str] = []

    def derle(t: str) -> str:
        cagri.append(t)
        return ""
    s = DN.turlu_donustur(m, derle, "src/a.c", _baglam(), birim="src/a.c", kismi=True, ke3=True)
    assert len(cagri) == 2 and s.geri_alindi is None
    assert sorted((k.yon, k.yer) for k in s.kayitlar) == [
        (DN.YON_DIZI, KE.DIZI_ATAMA_SOL), (DN.YON_KISMI, KE.YER_SAG), (DN.YON_KISMI, KE.YER_SAG)]
    assert s.kismi["cevrilen"] == 2 and s.kismi["dizi"] == {"degisim": 1, "tur": {KE.DIZI_ATAMA_SOL: 1}}
    # ke3 çevirisi yeni hata verirse yalnız K-E çevirisiyle yeniden denenir
    yeni = "src/a.c:2:1: error: unknown type name 'zz'\n"
    s2 = DN.turlu_donustur(m, lambda t: yeni if "unsigned __int128" in t else "", "src/a.c", _baglam(),
                           birim="src/a.c", kismi=True, ke3=True)
    acik = DN.turlu_donustur(m, lambda t: "", "src/a.c", _baglam(), birim="src/a.c", kismi=True)
    assert s2.kismi["ke3_geri_alindi"] == DN.GERI_ALMA_YENI_HATA and s2.metin == acik.metin
    assert s2.kayitlar == acik.kayitlar and "a = g();" in s2.metin
    # ke3 kapalıyken (acik) davranış aynı
    s3 = DN.turlu_donustur(m, lambda t: "", "src/a.c", _baglam(), birim="src/a.c", kismi=True, ke3=False)
    assert s3 == acik and "dizi" not in acik.kismi


def test_onsoz_dizi_donen_bildirim():
    o = B.BirimOnsozu(metin="/* GK-C */\nuint8_t [16] FUN_a(uint len); /* tanimdan */\nint g(void); /* tanimdan */\n"
                            "extern int v; /* x */\n",
                      bildirimler=(B.Bildirim("FUN_a", "islev", "tanimdan", "uint8_t [16] FUN_a(uint len);"),
                                   B.Bildirim("g", "islev", "tanimdan", "int g(void);"),
                                   B.Bildirim("v", "veri", "x", "extern int v;")),
                      yazilmayan=(), veri_kullanimi=())
    assert B.dizi_donen_onsoz(o, True, frozenset({"g"})) == o          # izinli değil: değişmez
    y = B.dizi_donen_onsoz(o, True, frozenset({"FUN_a"}))
    assert y == B.dizi_donen_onsoz(o, True)
    assert y.metin == ("/* GK-C */\nunsigned __int128 FUN_a(uint len); /* tanimdan */\nint g(void); /* tanimdan */\n"
                       "extern int v; /* x */\n")
    assert y.bildirimler[0].satir == "unsigned __int128 FUN_a(uint len);" and y.bildirimler[1:] == o.bildirimler[1:]
    assert B.dizi_donen_onsoz(o, False) == o


# ---------------------------------------------------------------------------
# Ürün yolu (``birim.yaz``)
# ---------------------------------------------------------------------------
_TYPES_H = ("#ifndef _TYPES_H_\n#define _TYPES_H_\ntypedef unsigned char uint8_t;\ntypedef unsigned int uint;\n"
            "typedef unsigned long ulong;\n#endif\n")
_ELF = {"processor": "AARCH64", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}


def _proje(tmp_path: Path) -> tuple[Path, Path]:
    proje = tmp_path / "out" / "src"
    (proje / "src").mkdir(parents=True)
    (proje / "include").mkdir()
    (proje / "include" / "types.h").write_text(_TYPES_H, encoding="utf-8")
    (proje / "src" / "FUN_a.c").write_text('#include "types.h"\n\n' + _DONEN, encoding="utf-8")
    (proje / "src" / "FUN_b.c").write_text('#include "types.h"\n\n' + _CAGIRAN.replace(
        "x.auVar4 = 1; y = auVar4 == 0;", ""), encoding="utf-8")
    (proje / "src" / "FUN_q.c").write_text('#include "types.h"\n\n' + _DONEN_Q0, encoding="utf-8")
    (proje / "naming_map.json").write_text("{}\n", encoding="utf-8")
    statik = tmp_path / "static"
    statik.mkdir()
    (statik / "ghidra_functions.json").write_text(json.dumps({"functions": []}), encoding="utf-8")
    (statik / "symbols.json").write_text(json.dumps({"symbols": []}), encoding="utf-8")
    (statik / "ghidra_combined_results.json").write_text(json.dumps({"program_info": _ELF}), encoding="utf-8")
    return proje, statik


def _agac(kok: Path) -> dict[str, bytes]:
    proje = str(kok.parent).encode()
    return {str(p.relative_to(kok)): p.read_bytes().replace(proje, b"<proje>")
            for p in sorted(kok.rglob("*")) if p.is_file()}


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_acik2_derler_acik_ve_kapali_degismez(tmp_path):
    sonuc = {}
    for kip in (DN.KISMI_KAPALI, DN.KISMI_ACIK, DN.KISMI_ACIK2):
        proje, statik = _proje(tmp_path / kip)
        kayit = BR.yaz(proje, BR.girdi_oku(proje, statik), BR.DonusumAyari(_CLANG, kismi=kip))
        sonuc[kip] = (proje, kayit, _agac(proje / "geri_kurma"))
    p2, k2, a2 = sonuc[DN.KISMI_ACIK2]
    onsoz_b = a2["onsoz/src/FUN_b.c.h"].decode()
    assert "unsigned __int128 FUN_a(uint len); /* tanimdan */" in onsoz_b and "[16] FUN_a" not in onsoz_b
    for kip in (DN.KISMI_KAPALI, DN.KISMI_ACIK):
        assert "uint8_t [16] FUN_a(uint len); /* tanimdan */" in sonuc[kip][2]["onsoz/src/FUN_b.c.h"].decode()
    onsoz_q = a2["onsoz/src/FUN_q.c.h"].decode()          # q0 dönüşü: bildirim acik2'de de değişmez
    assert "[16] FUN_q(double *buf,long n);" in onsoz_q and "__int128 FUN_q" not in onsoz_q
    assert onsoz_q == sonuc[DN.KISMI_ACIK][2]["onsoz/src/FUN_q.c.h"].decode()
    k = k2["donusum"]["kismi"]
    assert k["surum"] == KE.KE3_SURUMU and k["ke3_geri_alinan_dosya"] == {}
    assert k["dizi_yazilan"] == {KE.DIZI_ATAMA_SAG: 2, KE.DIZI_ATAMA_SOL: 3, KE.DIZI_DONUS: 1, KE.DIZI_RETURN: 2}
    assert sonuc[DN.KISMI_ACIK][1]["donusum"]["kismi"]["surum"] == KE.KISMI_SURUMU
    assert "dizi_yazilan" not in sonuc[DN.KISMI_ACIK][1]["donusum"]["kismi"]
    # acik2'nin ürün komutlarıyla iki birim derlenir; src/ değişmez
    for k_ in json.loads(a2["compile_commands.json"]):
        if k_["file"].endswith("FUN_q.c"):
            continue                                         # q0 dönüşlü işlev çevrilmez (derlenmez)
        arg = list(k_["arguments"])
        arg[arg.index("-c")] = "-fsyntax-only"
        arg[0] = _CLANG
        d = subprocess.run(arg, cwd=str(p2), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        assert d.returncode == 0, (k_["file"], d.stderr[-2000:])
    assert (p2 / "src" / "FUN_a.c").read_text(encoding="utf-8").count("[16] FUN_a") == 1
