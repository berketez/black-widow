"""GK-E1 — K2 öykünme motoru testleri.

Ghidra'sız kısımlar (komut sınıflaması, üreteç, hüküm, bellek sınıfı, durağan A-46 sınamaları)
her zaman koşar. Motor testleri gerçek P-code yorumlayıcısını kullanır: PyGhidra / Ghidra
yoksa ya da ``KARADUL_OYKUN_TESTI=1`` verilmemişse "öykünücü yok" gerekçesiyle atlanır (tam
takım sürecinde JVM başlatılmaz; uydurma sonuç verilmez). Hiçbir nesne işlemcide
çalıştırılmaz: ``clang -c`` çıktısı yalnız okunur ve yorumlanır.
"""
from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

KOK = Path(__file__).resolve().parents[1]
MOTOR = (KOK / "karadul/reconstruction/gerikurma/oykun.py", KOK / "karadul/reconstruction/gerikurma/yerlestir.py")
OLCUM = KOK / "scripts/arge/gerikurma/k2_kucuk_olc.py"
CLANG = Path("/usr/bin/clang")

OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")


# ---------------------------------------------------------------- A-46 (1) ve (5): durağan
def _kaynaklar():
    return [p for p in (*MOTOR, OLCUM) if p.is_file()]


def test_a46_1_yalniz_yorumlayici():
    """Çeviren öykünücü (Ghidra jit), QEMU / Unicorn, hata ayıklayıcı içe aktarılmaz / anılmaz."""
    yasak = ("jit", "qemu", "unicorn", "lldb", "gdb", "debugger", "ptrace")
    for p in _kaynaklar():
        agac = ast.parse(p.read_text(encoding="utf-8"))
        for d in ast.walk(agac):
            adlar = []
            if isinstance(d, ast.Import):
                adlar = [a.name for a in d.names]
            elif isinstance(d, ast.ImportFrom):
                adlar = [d.module or ""] + [a.name for a in d.names]
            elif isinstance(d, ast.Constant) and isinstance(d.value, str) and d.value.startswith("ghidra."):
                adlar = [d.value]
            for ad in adlar:
                parcalar = ad.lower().replace(".", " ").replace("_", " ").split()
                assert not any(y in parcalar or y in ad.lower().split(".") for y in yasak), (p.name, ad)
                assert "JitPcodeEmulator" not in ad, (p.name, ad)
    metin = MOTOR[0].read_text(encoding="utf-8")
    assert "from ghidra.pcode.emu import PcodeEmulator" in metin
    assert "Jit" not in metin.replace("JIT", "")


def test_a46_5_surec_baslatan_yok():
    """Motor ve ölçüm betiği süreç başlatmaz (derleyici çağrısı yok; JVM'i ürün yolu başlatır)."""
    for p in _kaynaklar():
        agac = ast.parse(p.read_text(encoding="utf-8"))
        kullanim = []
        for d in ast.walk(agac):
            if isinstance(d, (ast.Import, ast.ImportFrom)):
                adlar = [a.name for a in d.names] + ([d.module] if isinstance(d, ast.ImportFrom) else [])
                kullanim += [a for a in adlar if a and a.split(".")[0] in ("subprocess", "multiprocessing", "pty")]
            if isinstance(d, ast.Attribute) and d.attr in ("system", "popen", "spawnv", "execv", "Popen", "fork"):
                kullanim.append(d.attr)
        assert kullanim == [], (p.name, kullanim)


def test_a46_jvm_urun_yoluyla():
    metin = MOTOR[0].read_text(encoding="utf-8")
    assert "_ensure_pyghidra_started" in metin
    assert "HeadlessPyGhidraLauncher(" not in metin and "startJVM" not in metin


# ---------------------------------------------------------------- komut sınıflaması
SOZ = {
    "bl": 0x94000000, "b": 0x17FFFFFF, "blr": 0xD63F0100, "br": 0xD61F0120, "ret": 0xD65F03C0,
    "svc": 0xD4001001, "hvc": 0xD4000002, "smc": 0xD4000003, "brk": 0xD4200020, "udf": 0x00000000,
    "paciasp": 0xD503233F, "autiasp": 0xD50323BF, "bti_c": 0xD503245F, "nop": 0xD503201F,
    "add": 0x91001020, "ldr": 0xF9400420, "stp": 0xA9BF7BFD, "csel": 0x9A820020, "fadd": 0x1E622820,
    "fmul_s": 0x1E220820, "fcvtzs": 0x1E780000, "scvtf": 0x9E620020, "fcmp": 0x1E612000,
    "udiv": 0x9AC20820, "madd": 0x9B020C20, "ccmp": 0xFA431800, "ldr_q": 0x3DC00020, "adrp": 0x90000000,
    "movz": 0xD2A24680, "movn": 0x128000A0,
    "fmax": 0x1E624820, "fmaxnm": 0x1E626820, "frintx": 0x1E674020, "fmadd": 0x1F420C20,
    "ldxr": 0xC85F7C20, "ldar": 0xC8DFFC20, "dmb": 0xD5033BBF, "mrs": 0xD53BD040, "add_v": 0x4EA28420,
    "pacibsp": 0xD503237F, "prfm": 0xF9800000, "fneg": 0x1E614020, "fcvt": 0x1E624000,
    "movi": 0x6F00E400, "ldadd": 0xF8200041,
}


def test_olay_ayrimi():
    assert O.komut_sinifi(SOZ["bl"]) == O.OLAY_BL
    assert O.komut_sinifi(SOZ["b"]) == O.OLAY_B
    assert O.komut_sinifi(SOZ["blr"]) == O.OLAY_BLR
    assert O.komut_sinifi(SOZ["br"]) == O.OLAY_BR
    for k in ("svc", "hvc", "smc"):
        assert O.komut_sinifi(SOZ[k]) == O.SISTEM_CAGRISI, k
    assert O.komut_sinifi(SOZ["brk"]) == O.TUZAK_BRK
    assert O.komut_sinifi(SOZ["udf"]) == O.TUZAK_UDF
    for k in ("paciasp", "autiasp", "bti_c"):
        assert O.komut_sinifi(SOZ[k]) == O.ISLEMSIZ, k
    assert O.komut_sinifi(SOZ["ret"]) == O.GUVENILIR


def test_guvenilir_kume_icinde():
    for k in ("nop", "add", "ldr", "stp", "csel", "fadd", "fmul_s", "fcvtzs", "scvtf", "fcmp", "udiv", "madd",
              "ccmp", "ldr_q", "adrp", "movz", "movn"):
        assert O.komut_sinifi(SOZ[k]) == O.GUVENILIR, k


@pytest.mark.parametrize("k,aile", [
    ("fmax", "kayan: fmax / fmin ailesi"), ("fmaxnm", "kayan: fmax / fmin ailesi"),
    ("frintx", "kayan: yuvarlama (frint)"), ("fmadd", "kayan: çarp-topla (fma)"),
    ("ldxr", "atomik / özel erişim"), ("ldar", "atomik / özel erişim"), ("ldadd", "atomik / özel erişim"),
    ("dmb", "bariyer"), ("mrs", "sistem"), ("add_v", "SIMD (vektör)"), ("movi", "SIMD (vektör)"),
    ("pacibsp", "işaretçi doğrulama / ipucu"), ("prfm", "ön getirme"), ("fneg", "kayan: fabs / fneg / fsqrt"),
    ("fcvt", "kayan: kesinlik dönüşümü (fcvt)"),
])
def test_guvenilir_kume_disinda(k, aile):
    assert O.komut_sinifi(SOZ[k]) == "dışarıda:" + aile


# ---------------------------------------------------------------- üreteç
def test_uretec_belirlenimci_ve_ortusme():
    s = (5, 100)
    a = O.girdiler_uret(s)
    b = O.girdiler_uret(s)
    assert a == b and len(a) == O.N_GIRDI
    assert O.girdiler_uret(s, tohum=O.K2_TOHUM + 1) != a
    for g in a:
        y = dict(g.yazmaclar)
        assert y["x30"] == Y.DONUS_ADRESI and y["sp"] == Y.YIGIN_UST
        assert len(y) == 31 + 1 + 32
    ortusen = [g for g in a if g.ortusme]
    assert len(ortusen) == O.N_GIRDI // O.ORTUSME_ARALIGI
    g3 = dict(a[3].yazmaclar)
    assert a[3].ortusme == "x1=x0" and g3["x0"] == g3["x1"] and Y.BOLGE_TABANI <= g3["x0"] < Y.BOLGE_SINIRI
    g7 = dict(a[7].yazmaclar)
    assert g7["x2"] == g7["x0"] + 8


def test_uretec_karisim_siniflari():
    degerler = {O.karisim(O.K2_TOHUM, ("t", i), (77,)) for i in range(2000)}
    assert {0, 1, O.MASKE64, 0x80000000, 76, 77, 78} <= degerler
    assert any(Y.BOLGE_TABANI <= v < Y.BOLGE_SINIRI for v in degerler)


def test_sabitleri_topla():
    baytlar = b"".join(SOZ[k].to_bytes(4, "little") for k in ("add", "movz", "movn", "ccmp"))
    s = O.sabitleri_topla(baytlar)
    assert 4 in s and 0x12340000 in s and 0xFFFFFFFA in s and 3 in s


def test_bellek_ve_cagri_belirlenimci():
    assert O.bellek_sozcugu(1, 0, 0x30000008, ()) == O.bellek_sozcugu(1, 0, 0x3000000F, ())
    assert O.cagri_etkisi(9, 2, ()) == O.cagri_etkisi(9, 2, ())
    adlar = [a for a, _ in O.cagri_etkisi(9, 2, ())]
    assert adlar[:3] == ["x0", "x1", "q0"] and "x18" not in adlar and "x19" not in adlar


# ---------------------------------------------------------------- bellek sınıfı ve bütçe
def test_bellek_sinifi():
    yer = Y.Yerlesim("_f", Y.KOD_TABANI, b"\0" * 16)
    sab = [(Y.SABIT_TABANI, Y.SABIT_TABANI + 4)]
    assert O.bellek_sinifi(0, yer, sab) == O.BOS
    assert O.bellek_sinifi(0xFFF8, yer, sab) == O.BOS
    assert O.bellek_sinifi(Y.KOD_TABANI + 8, yer, sab) == O.KOD
    assert O.bellek_sinifi(Y.KOD_TABANI + 16, yer, sab) == O.ESLENMEMIS
    assert O.bellek_sinifi(Y.SABIT_TABANI + 2, yer, sab) == O.SABIT
    assert O.bellek_sinifi(Y.SABIT_TABANI + 4, yer, sab) == O.ESLENMEMIS
    assert O.bellek_sinifi(Y.YIGIN_UST - 8, yer, sab) == O.CERCEVE
    assert O.bellek_sinifi(Y.YIGIN_UST, yer, sab) == O.TEMBEL
    assert O.bellek_sinifi(Y.BOLGE_TABANI + 5, yer, sab) == O.TEMBEL
    assert O.bellek_sinifi(Y.DIS_TABANI + 5, yer, sab) == O.TEMBEL
    assert O.bellek_sinifi(0x6000_0000, yer, sab) == O.ESLENMEMIS


class _SahteOyk:
    def __init__(self):
        self.yazilan = []

    def _bellek_yaz(self, a, b):
        self.yazilan.append((a, b))


def _kosu():
    yer = Y.Yerlesim("_f", Y.KOD_TABANI, b"\0" * 16)
    return O._Kosu(_SahteOyk(), yer, Y.NesneCozucu(), O.girdiler_uret(())[0], ())


def test_tuzak_bos_sayfa_ve_eslenmemis():
    k = _kosu()
    with pytest.raises(O._Durdur):
        k.yukleme(0x10, 8)
    assert k.tuzak == "boş_sayfa:okuma"
    k = _kosu()
    with pytest.raises(O._Durdur):
        k.saklama(0x6000_0000, 4, b"\1\2\3\4")
    assert k.tuzak == "eşlenmemiş:yazma"
    k = _kosu()
    with pytest.raises(O._Durdur):
        k.saklama(Y.KOD_TABANI, 4, b"\1\2\3\4")
    assert k.tuzak == "salt_okunur:yazma"


def test_butce_sayfa():
    k = _kosu()
    for i in range(O.SAYFA_BUTCESI):
        k.yukleme(Y.BOLGE_TABANI + i * 0x1000, 8)
    with pytest.raises(O._Durdur):
        k.yukleme(Y.BOLGE_TABANI + O.SAYFA_BUTCESI * 0x1000, 8)
    assert k.asim == "bütçe: bellek sayfası"


def test_tembel_bellek_cagri_sonrasi_yenilenir_cerceve_dokunulmaz():
    k = _kosu()
    a = Y.BOLGE_TABANI + 0x80000
    k.saklama(a, 8, bytes(range(8)))
    k.yukleme(a, 8)                                  # birim yazdı: yeniden yazılmaz
    assert k.o.yazilan == []
    c = Y.YIGIN_UST - 16
    k.saklama(c, 8, b"\7" * 8)
    assert k.kesit_al() == tuple((a + i, i) for i in range(8))   # çerçeve yazması kesite girmez
    k.cagri_sonrasi()
    k.yukleme(a, 8)                                  # çağrıdan sonra bilinmiyor: tembel değer
    (adres, deger), = k.o.yazilan
    beklenen = O.bellek_sozcugu(k.girdi.tohum, 1, a, ()).to_bytes(8, "little")
    assert adres == a and deger == beklenen
    k.yukleme(c, 8)                                  # çerçeve yenilenmez
    assert len(k.o.yazilan) == 1


def test_yigin_koruyucu_bekcisi_yenilenmez():
    yer = Y.Yerlesim("_f", Y.KOD_TABANI, b"\0" * 16)
    c = Y.NesneCozucu()
    bekci = c.dis_adres("___stack_chk_guard")
    genel = c.dis_adres("_g")
    k = O._Kosu(_SahteOyk(), yer, c, O.girdiler_uret(())[0], ())
    k.cagri_sonrasi()
    k.yukleme(bekci, 8)
    k.yukleme(genel, 8)
    (a1, d1), (a2, d2) = k.o.yazilan
    assert d1 == O.bellek_sozcugu(k.girdi.tohum, 0, bekci, ()).to_bytes(8, "little")
    assert d2 == O.bellek_sozcugu(k.girdi.tohum, 1, genel, ()).to_bytes(8, "little")


# ---------------------------------------------------------------- hüküm (kanal sınıflaması)
def _g(olaylar=(), son="dönüş", donus=(("x0", 1),), korunan=(("x19", 5),)):
    return O.Gozlem(list(olaylar), son, "", donus, korunan)


def test_kanal_siniflamasi():
    c = O.Olay("çağrı", "_dis", (("x0", 1), ("x1", 2)), ())
    assert O.gozlem_karsilastir(_g([c]), _g([c])) == []
    f = O.gozlem_karsilastir(_g([c]), _g([O.Olay("çağrı", "_baska", c.argumanlar, ())]))
    assert [x.kanal for x in f] == ["a"]
    f = O.gozlem_karsilastir(_g([c]), _g([O.Olay("çağrı", "_dis", c.argumanlar, ((0x30000000, 1),))]))
    assert [x.kanal for x in f] == ["c"]
    f = O.gozlem_karsilastir(_g([c]), _g([O.Olay("çağrı", "_dis", (("x0", 1), ("x1", 3)), ())]))
    assert [(x.kanal, x.ayrinti) for x in f] == [("b", "_dis:x1")]
    f = O.gozlem_karsilastir(_g([c]), _g([c], donus=(("x0", 2),)))
    assert [x.kanal for x in f] == ["d"]
    f = O.gozlem_karsilastir(_g([c]), _g([c], korunan=(("x19", 6),)))
    assert [x.kanal for x in f] == ["e"]
    f = O.gozlem_karsilastir(_g([c]), _g([c, O.Olay("tuzak", "boş_sayfa")], son="tuzak"))
    assert [x.kanal for x in f] == ["a"]


def test_hukum_birikimi():
    c = O.Olay("çağrı", "_dis", (("x0", 1),), ())
    b = O.HukumBirikimi()
    assert b.ekle(0, _g([c]), _g([c])) is None
    assert b.ekle(1, _g([c]), _g([c], donus=(("x0", 9),))) is None
    h = b.sonuc()
    assert h.hukum == O.FARK_VAR_ARAYUZ and h.girdi == 1 and h.kanal == "d"
    b = O.HukumBirikimi()
    b.ekle(0, _g([c]), _g([c], donus=(("x0", 9),)))
    h = b.ekle(1, _g([c]), _g([c], korunan=(("x19", 0),)))
    assert h.hukum == O.FARK_VAR and h.kanal == "e" and h.girdi == 1
    b = O.HukumBirikimi()
    bos = O.Gozlem(son=O.HUKUMSUZ, neden="bütçe: adım")
    assert b.ekle(0, bos, None).hukum == O.HUKUMSUZ
    b = O.HukumBirikimi()
    assert b.ekle(0, _g([c]), bos).neden == "bütçe: adım"
    b = O.HukumBirikimi()
    b.ekle(0, _g([c]), _g([c]))
    assert b.sonuc().hukum == O.FARK_YOK


# ---------------------------------------------------------------- motor (gerçek yorumlayıcı)
def _derle(tmp: Path, kaynak: str, ad: str, profil: str = "-O1") -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", "--target=arm64-apple-macos", profil, "-fno-stack-protector",
                    "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


@pytest.fixture(scope="module")
def oyk():
    if not OYKUNUCU:
        pytest.skip("öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
    return O.Oykunucu()


def _tek(oyk, n: kk.Nesne, ad: str, girdi_no: int = 0, x0: int | None = None) -> O.Gozlem:
    c = Y.NesneCozucu()
    y = Y.yerlestir(n, ad, Y.KOD_TABANI, c)
    assert not y.hukumsuz, y.hukumsuz
    g = O.girdiler_uret(O.sabitleri_topla(y.baytlar))[girdi_no]
    if x0 is not None:
        g = O.Girdi(g.dizin, g.tohum, tuple((a, x0 if a == "x0" else d) for a, d in g.yazmaclar))
    return oyk.calistir(y, c, g, O.sabitleri_topla(y.baytlar))


@oykunucu_gerek
@clang_gerek
def test_a46_3_svc_yurutulmez(oyk, tmp_path):
    n = _derle(tmp_path, 'extern int g; int s(int x){ g = 1; __asm__ volatile("svc #0x80"); g = 2; return x; }',
               "s")
    gz = _tek(oyk, n, "_s")
    assert gz.son == O.HUKUMSUZ and gz.neden == "sistem çağrısı (yürütülmedi)"
    # svc'den sonraki saklama hiç yürümedi: olay yok, kesit dökülmedi
    assert gz.olaylar == []
    h = O.nesne_cifti(oyk, n, "_s", n, "_s")
    assert h.hukum == O.HUKUMSUZ and "sistem çağrısı" in h.neden


@oykunucu_gerek
@clang_gerek
def test_a46_3_cagri_olay_yurutulmez(oyk, tmp_path):
    n = _derle(tmp_path, "extern int dis(int,int); extern int g; int f(int x,int y){ g = x; return dis(x+1,y)*2; }",
               "f")
    gz = _tek(oyk, n, "_f", x0=41)
    assert gz.son == "dönüş"
    cagri = [o for o in gz.olaylar if o.tur == "çağrı"]
    assert [o.hedef for o in cagri] == ["_dis"]
    assert dict(cagri[0].argumanlar)["x0"] == 42
    assert cagri[0].yazmalar                      # g = x çağrıdan önce kesitte
    # dönüş, çağrının yapay dönüş değerinden türer (çağrı yürütülmedi)
    x0 = dict(O.cagri_etkisi(O.girdiler_uret(O.sabitleri_topla(Y.yerlestir(n, "_f", Y.KOD_TABANI, Y.NesneCozucu()).baytlar))[0].tohum, 0, O.sabitleri_topla(Y.yerlestir(n, "_f", Y.KOD_TABANI, Y.NesneCozucu()).baytlar)))["x0"]
    assert dict(gz.donus)["x0_32"] == (x0 * 2) & 0xFFFFFFFF


@oykunucu_gerek
@clang_gerek
def test_a46_2_giristen_baslar_ve_tuzak(oyk, tmp_path):
    n = _derle(tmp_path, "int t(int x){ __builtin_trap(); }\nint r(int *p){ return *p; }", "t")
    gz = _tek(oyk, n, "_t")
    assert gz.son == "tuzak" and gz.adim == 1 and gz.olaylar[-1].hedef == O.TUZAK_BRK
    gz = _tek(oyk, n, "_r", x0=0)
    assert gz.son == "tuzak" and gz.olaylar[-1].hedef == O.BOS


@oykunucu_gerek
@clang_gerek
def test_donmeyen_cagri_izde_biter(oyk, tmp_path):
    n = _derle(tmp_path, "extern void die(void) __attribute__((noreturn));\n"
               "int f(int x){ if (x == 3) die(); return x + 1; }", "d")
    gz = _tek(oyk, n, "_f", x0=3)
    assert gz.son == "dönmez" and [o.tur for o in gz.olaylar] == ["çağrı", "dönmez"]
    assert gz.olaylar[0].hedef == "_die"
    gz = _tek(oyk, n, "_f", x0=4)
    assert gz.son == "dönüş" and dict(gz.donus)["x0_32"] == 5


@oykunucu_gerek
@clang_gerek
def test_a46_4_butce_adim(oyk, tmp_path, monkeypatch):
    # GK-E5: emniyet süresi 600 sn oldu; adım bütçesi bozulursa (mutant) sonsuz döngüyü yalnız emniyet keser.
    # Test o durumda 10 dakika beklemesin diye emniyet burada 20 sn (adım bütçesi sağlamken hiç devreye girmez).
    monkeypatch.setattr(O, "SURE_BUTCESI_SN", 20.0)
    n = _derle(tmp_path, "void l(volatile int *p){ for(;;) *p += 1; }", "l")
    h = O.nesne_cifti(oyk, n, "_l", n, "_l")
    assert h.hukum == O.HUKUMSUZ and h.neden == "bütçe: adım"


@oykunucu_gerek
@clang_gerek
def test_ayni_derleme_fark_yok_ve_belirlenimci(oyk, tmp_path, monkeypatch):
    kaynak = ("extern int dis(const char*, int); struct s { int a; long b; };\n"
              "int f(struct s *p, int n){ int t = 0; for (int i = 0; i < n && i < 9; i++) t += p->a * i;"
              " p->b = t; return dis(\"x\", t) + (int)p->b; }")
    a = _derle(tmp_path, kaynak, "a", "-O2")
    b = _derle(tmp_path, kaynak, "b", "-O2")

    def patla(*a, **k):
        raise AssertionError("öykünme sırasında süreç başlatıldı (A-46 5)")
    monkeypatch.setattr(subprocess, "run", patla)
    monkeypatch.setattr(subprocess, "Popen", patla)
    h1 = O.nesne_cifti(oyk, a, "_f", b, "_f")
    h2 = O.nesne_cifti(oyk, a, "_f", b, "_f")
    assert h1.hukum == O.FARK_YOK, h1.sozluk()
    d1, d2 = h1.sozluk(), h2.sozluk()
    d1.pop("sure_sn"), d2.pop("sure_sn")
    assert d1 == d2


# S1–S6 (GK-E_ONUNCU_ADAM.md). Beklentiler ön kayıtta (GK-E1_on_kayit.md §5).
S_CIFTLERI = {
    "S1": ("extern long write(int, const void*, unsigned long);\n"
           "long f(int fd){ char buf[2]; buf[0]='a'; buf[1]='b'; return write(fd, buf, 2); }",
           "extern long write(int, const void*, unsigned long);\n"
           "long f(int fd){ char buf[2]; buf[0]='a'; buf[1]='c'; return write(fd, buf, 2); }"),
    "S2": ("extern void h(int*);\nint f(void){ int x = 0; int y = 7; h(&x); return y; }",
           "extern void h(int*);\nint f(void){ int x = 0; int y = 9; h(&x); return y; }"),
    "S3y": ("extern int g9(int,int,int,int,int,int,int,int,int);\nint f(int a){ return g9(a,a,a,a,a,a,a,a,7); }",
            "extern int g9(int,int,int,int,int,int,int,int,int);\nint f(int a){ return g9(a,a,a,a,a,a,a,a,9); }"),
    "S3x": ("extern int g1(int, ...);\nint f(int a, int b){ return ((int(*)(int,int))g1)(a, 5); }",
            "extern int g1(int, ...);\nint f(int a, int b){ return ((int(*)(int))g1)(a); }"),
    "S4": ("struct p { int len; };\nint f(struct p *p){ if (!p) return -1; int n = p->len; return n; }",
           "struct p { int len; };\nint f(struct p *p){ int n = p->len; if (!p) return -1; return n; }"),
    "S5": ("int f(int *p, int *q){ *p = 1; *q = 2; return *p; }",
           "int f(int *p, int *q){ *p = 1; *q = 2; return 1; }"),
    "S6": ("double f(double a, double b){ return __builtin_fmax(a, b); }",
           "double f(double a, double b){ double r; __asm__(\"fmax %d0, %d1, %d2\" : \"=w\"(r) : \"w\"(a), \"w\"(b));"
           " return r; }"),
}
S_BEKLENEN = {"S1": O.FARK_YOK, "S2": O.FARK_VAR_ARAYUZ, "S3y": O.FARK_YOK, "S3x": O.FARK_VAR_ARAYUZ,
              "S4": O.FARK_VAR, "S5": O.FARK_VAR_ARAYUZ, "S6": O.HUKUMSUZ}


def s_cifti_hukmu(oyk, tmp: Path, ad: str) -> O.CiftHukmu:
    ka, kb = S_CIFTLERI[ad]
    a = _derle(tmp, ka, f"{ad}_a")
    b = _derle(tmp, kb, f"{ad}_b")
    return O.nesne_cifti(oyk, a, "_f", b, "_f")


@oykunucu_gerek
@clang_gerek
@pytest.mark.parametrize("ad", sorted(S_CIFTLERI))
def test_s_ciftleri(oyk, tmp_path, ad):
    """S1 ve S3y bilinen açıklardır (G-1): ``fark_yok`` beklenir; açık kapanınca bu test kırmızıya
    döner ve beklenti güncellenir. S2 / S5'te fark yalnız dönüş yazmacında: E1 kuralıyla arayüz."""
    h = s_cifti_hukmu(oyk, tmp_path, ad)
    assert h.hukum == S_BEKLENEN[ad], h.sozluk()
    if ad == "S4":
        assert h.kanal == "a" and "tuzak" in h.ayrinti
    if ad == "S5":
        assert h.girdi is not None and h.girdi % O.ORTUSME_ARALIGI == O.ORTUSME_ARALIGI - 1
    if ad == "S6":
        assert "fmax" in h.neden
