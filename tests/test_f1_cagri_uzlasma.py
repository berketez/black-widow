"""F-1 (ilk dilim): ``gerikurma/cagri_uzlasma.py`` — fazla argümanın kanıtla atılması (saf modül).

Tasarım ``docs/arge/2026-11-19_mythos/gerikurma/F-1_TASARIM.md`` §5; ön kayıt ``F-1_on_kayit.md``.
Derleyici gerekmez: tanılar elle kurulur. Hiçbir hedef ikili çalıştırılmaz.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import cagri_uzlasma as CU
from karadul.reconstruction.gerikurma import donusum as DN
from karadul.reconstruction.gerikurma import imza_tablosu as I

AARCH64 = {"processor": "AARCH64", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
X86 = {"processor": "x86", "address_size": 64, "executable_format": "Executable and Linking Format (ELF)"}
TIPLER = frozenset({"undefined8", "uint64_t", "FILE", "code"})


def _birim(ad: str, adres: int, baslik: str, govde: str, komutlar: list[str] | None) -> str:
    """Ürünün birim biçimi: künye, tanım, isteğe bağlı makine kodu dökümü (4 baytlık ardışık adresler)."""
    m = f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres:08x}\n\n{baslik}\n{{\n{govde}}}\n'
    if komutlar is not None:
        m += f"\n\n// --- DISASSEMBLY ({len(komutlar)} instructions) ---\n"
        for i, k in enumerate(komutlar):
            m += f"// {adres + 4 * i:08x}  {k}\n"
    return m


def _dokum(komutlar: list[str], adres: int = 0x1000, **kw) -> CU.Dokum:
    ks = tuple(CU.Komut(adres + 4 * i, k.split(None, 1)[0], CU.islenenleri_bol(k.split(None, 1)[1] if " " in k else ""))
               for i, k in enumerate(komutlar))
    return CU.Dokum(adres, ks, kw.get("tam", True), kw.get("yigin_izi", False))


def _x(*n: int) -> int:
    return sum(1 << i for i in n)


def _v(*n: int) -> int:
    return sum(1 << (CU.YAZMAC_N + i) for i in n)


# ---------------------------------------------------------------------------
# Bayrak ve sabitler
# ---------------------------------------------------------------------------
def test_bayrak_ontanim_kapali_ve_degerler():
    assert CU.CAGRI_DEGERLERI == ("kapali", "fazla_tablo", "fazla")
    assert CU.cagri_bayragi(SimpleNamespace(analysis=SimpleNamespace())) == "kapali"   # yamasız config
    assert CU.cagri_bayragi(SimpleNamespace()) == "kapali"
    for d in CU.CAGRI_DEGERLERI:
        assert CU.cagri_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_cagri=d))) == d
    with pytest.raises(ValueError):
        CU.cagri_bayragi(SimpleNamespace(analysis=SimpleNamespace(geri_kurma_cagri="acik")))
    assert CU.CAGRI_KAPALI not in CU.CAGRI_ACIKLAR


def test_yazmac_sayisi_degisken_arguman_moduluyle_ayni():
    from karadul.ghidra import degisken_arguman as VA
    assert CU.YAZMAC_N == VA.ARG_YAZMAC_N == 8
    assert CU.X_MASKESI == 0xFF and CU.V_MASKESI == 0xFF00 and CU.TUM == 0xFFFF


# ---------------------------------------------------------------------------
# Tip sınıfı ve imza maskesi
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("tip,sinif", [
    ("long", "tamsayi"), ("unsigned int", "tamsayi"), ("char *", "tamsayi"), ("const char *", "tamsayi"),
    ("double *", "tamsayi"), ("struct x *", "tamsayi"), ("undefined8", "tamsayi"), ("size_t", "tamsayi"),
    ("double", "kayan"), ("float", "kayan"), ("long double", "kayan"), ("float8", "kayan"),
    ("struct x", "bilinmiyor"), ("mystery_t", "bilinmiyor"), ("uint8_t [16]", "bilinmiyor"), ("", "bilinmiyor"),
])
def test_tip_sinifi(tip, sinif):
    assert CU.tip_sinifi(tip) == sinif


def test_bildirim_imzasi_ve_maske():
    im = CU.bildirim_imzasi("size_t strlcat(char *, const char *, size_t);", "strlcat")
    assert (im.d, im.degisken, im.siniflar) == (3, False, ("tamsayi",) * 3)
    assert CU.imza_maskesi(im) == _x(0, 1, 2)
    assert CU.imza_maskesi(CU.bildirim_imzasi("void __stack_chk_fail(void);", "__stack_chk_fail")) == 0
    # `...`: hepsi; kayan parametre: v'nin tamamı; bilinmeyen sınıf: hepsi; imza yok: hepsi
    assert CU.imza_maskesi(CU.bildirim_imzasi("int printf(const char *, ...);", "printf")) == CU.TUM
    assert CU.imza_maskesi(CU.bildirim_imzasi("double pow(double, double);", "pow")) == _x(0, 1) | CU.V_MASKESI
    assert CU.imza_maskesi(CU.bildirim_imzasi("int f(struct s);", "f")) == CU.TUM
    assert CU.imza_maskesi(None) == CU.TUM
    assert CU.bildirim_imzasi(None, "f") is None and CU.bildirim_imzasi("bozuk", "f") is None


# ---------------------------------------------------------------------------
# Makine kodu dökümü ve komut modeli
# ---------------------------------------------------------------------------
def test_dokumleri_oku_tanim_basina():
    m = (_birim("f", 0x1000, "long f(long a)", "  return a;\n", ["mov x1,x0", "ret"])
         + _birim("g", 0x2000, "long g(void)", "  return (long)&stack0x00000000;\n", ["ret"])
         + _birim("h", 0x3000, "void h(void)", "", None))
    ds = CU.dokumleri_oku(m)
    assert [(d.adres, len(d.komutlar), d.tam, d.yigin_izi) for d in ds] == [
        (0x1000, 2, True, False), (0x2000, 1, True, True)]
    assert ds[0].komutlar[0] == CU.Komut(0x1000, "mov", ("x1", "x0"))
    # başlıktaki sayı ile satır sayısı tutmuyorsa döküm tam değildir
    eksik = m.replace("(2 instructions)", "(3 instructions)")
    assert CU.dokumleri_oku(eksik)[0].tam is False


def test_islenenleri_bol_koseli_parantez():
    assert CU.islenenleri_bol("x0,[x1, #0x8]") == ("x0", "[x1, #0x8]")
    assert CU.islenenleri_bol("x29,x30,[sp], #0x20") == ("x29", "x30", "[sp]", "#0x20")
    assert CU.islenenleri_bol("") == ()


@pytest.mark.parametrize("komut,okunan,yazilan", [
    ("mov x1,x0", _x(0), _x(1)),
    ("mov w2,#0x7", 0, _x(2)),
    ("cmp x0,x1", _x(0, 1), 0),                    # karşılaştırma yazmaz
    ("str x0,[x1, #0x8]", _x(0, 1), 0),            # saklama yazmaz
    ("ldr x0,[x0, #0x320]", _x(0), _x(0)),         # taban okunur, hedef yazılır
    ("ldp x1,x2,[sp, #0x10]", 0, _x(1, 2)),
    ("movk x0,#0x1, LSL #16", _x(0), 0),           # hedefi de okur: yazma sayılmaz
    ("add x0,x0,x1, LSL #0x2", _x(0, 1), _x(0)),
    ("csel x0,x1,x2,ne", _x(1, 2), _x(0)),
    ("fmov d0,x1", _x(1), _v(0)),
    ("fcvtzs w0,d1", _v(1), _x(0)),
    ("movi v0.2D,#0x0", 0, _v(0)),
    ("frobnicate x3,x4", _x(3, 4), 0),             # tanınmayan komut: hepsi okunur, hiçbiri yazılmaz
    ("cbz x5,0x00001040", _x(5), 0),
    ("tbz w6,#0x3,0x00001040", _x(6), 0),
    ("adrp x4,0x11f000", 0, _x(4)),
    ("mov x9,x10", 0, 0),                          # argüman yazmacı değil
    ("ld1 {v0.16B},[x1]", _x(1) | _v(0), 0),
    ("mov v1.D[1],x2", _x(2) | _v(1), 0),          # öğe yazımı: tam yazma değil
])
def test_komut_etkisi(komut, okunan, yazilan):
    d = _dokum([komut])
    assert CU.komut_etkisi(d.komutlar[0]) == (okunan, yazilan)


def test_akis_giris_degeriyle_okuma_ve_yazmayla_olme():
    # x0 okunur; x1 önce yazılır sonra okunur (tüketim değil); x2 hiç geçmez
    a = CU.akis_cozumle(_dokum(["mov x1,#0x1", "add x0,x0,x1", "ret"]))
    assert a.okunan == _x(0) and a.cagrilar == () and not a.belirsiz


def test_akis_cagriya_gecis_ve_cagridan_sonra_giris_degeri_yok():
    # bl'den önce x0 yazıldı: geçenler x0 dışındakiler; çağrıdan sonra x3 okunsa da giriş değeri değil
    a = CU.akis_cozumle(_dokum(["mov x0,#0x0", "bl 0x00009000", "mov x8,x3", "ret"]))
    assert a.okunan == 0
    assert a.cagrilar == ((0x9000, CU.TUM & ~_x(0)),)


def test_akis_dallarda_birlesim_olabilir():
    # bir yolda x1 yazılıyor, öbüründe yazılmıyor: birleşimde x1 hâlâ giriş değeri taşıyabilir → okuma tüketim
    a = CU.akis_cozumle(_dokum(["cbz x0,0x0000100c", "mov x1,#0x2", "b 0x0000100c", "mov x8,x1", "ret"]))
    assert a.okunan == _x(0, 1)


def test_akis_kuyruk_cagrisi_dolayli_dal_ve_disari_dusme():
    kuyruk = CU.akis_cozumle(_dokum(["mov x1,#0x0", "b 0x00008000"]))
    assert kuyruk.cagrilar == ((0x8000, CU.TUM & ~_x(1)),)
    dolayli = CU.akis_cozumle(_dokum(["mov x16,x9", "br x16"]))
    assert dolayli.cagrilar == ((None, CU.TUM),)
    blr = CU.akis_cozumle(_dokum(["blr x2", "ret"]))
    assert blr.okunan == _x(2) and blr.cagrilar == ((None, CU.TUM),)
    # son komut bitirmiyor: akış dökümün dışına düşer → bilinmeyen kod her şeyi tüketebilir
    dusen = CU.akis_cozumle(_dokum(["mov x0,#0x1"]))
    assert dusen.cagrilar == ((None, CU.TUM & ~_x(0)),)
    # sistem çağrısı yazmaçları örtük okur
    svc = CU.akis_cozumle(_dokum(["svc #0x0", "ret"]))
    assert svc.cagrilar == ((None, CU.TUM),)


def test_akis_belirsiz_dokum():
    for d in (_dokum(["??", "ret"]), _dokum(["ret"], tam=False), CU.Dokum(0x1000, (), True, False),
              CU.Dokum(0x2000, _dokum(["ret"]).komutlar, True, False)):   # ilk komut tanımın adresinde değil
        a = CU.akis_cozumle(d)
        assert a.belirsiz and a.okunan == CU.TUM


def test_kapanis_zincir_ozyineleme_ve_bilinmeyen():
    f = CU.IslevAkisi(_x(0), ((0x2000, _x(1, 2)),))          # x1, x2 g'ye geçiyor
    g = CU.IslevAkisi(_x(1), ((0x3000, _x(2)),))             # g x1'i okur, x2'yi h'ye geçirir
    h = CU.IslevAkisi(0, ((0x3000, _x(2)),))                 # h kendini çağırır, x2'yi hiç okumaz
    t = CU.tuketim_kapanisi({0x1000: f, 0x2000: g, 0x3000: h}, {})
    assert t == {0x1000: _x(0, 1), 0x2000: _x(1), 0x3000: 0}  # özyinelemede okunmayan tüketilmez
    # bilinmeyen hedef (None ya da tabloda olmayan adres) geçen her şeyi tüketir
    assert CU.tuketim_kapanisi({1: CU.IslevAkisi(0, ((None, _x(3)),))}, {})[1] == _x(3)
    assert CU.tuketim_kapanisi({1: CU.IslevAkisi(0, ((0x77, _x(3)),))}, {})[1] == _x(3)
    # sabit (imzadan) akışın yerine geçer
    t = CU.tuketim_kapanisi({1: CU.IslevAkisi(0, ((2, _x(0, 1, 2)),)), 2: CU.IslevAkisi(0, ((None, CU.TUM),))},
                            {2: _x(0)})
    assert t[1] == _x(0) and t[2] == _x(0)
    # belirsiz işlev her şeyi tüketir
    assert CU.tuketim_kapanisi({1: CU.IslevAkisi(0, ((2, _x(5)),)), 2: CU.IslevAkisi(CU.TUM, (), True)}, {})[1] == _x(5)


# ---------------------------------------------------------------------------
# Proje bağlamı
# ---------------------------------------------------------------------------
F1_TASLAK_ISLEVLERI = [{"name": "__stack_chk_fail", "address": "00009000", "is_thunk": True, "return_type": "undefined",
           "parameters": []},
          {"name": "printf", "address": "00009100", "is_thunk": True, "return_type": "undefined", "parameters": []}]


def _proje(kip: str, bilgi=AARCH64, ek: dict[str, str] | None = None):
    birimler = {
        "src/t.c": (_birim("__stack_chk_fail", 0x9000, "void __stack_chk_fail(void)", "  halt_baddata();\n",
                           ["adrp x16,0x20000", "ldr x17,[x16, #0x8]", "br x17"])
                    + _birim("printf", 0x9100, "int printf(char *__format,...)", "  return 0;\n",
                             ["adrp x16,0x20000", "ldr x17,[x16, #0x10]", "br x17"])),
        # g: yalnız x0'ı okur; iç çağrısı __stack_chk_fail (imzası 0 parametre: hiçbir şey tüketmez)
        "src/g.c": _birim("g", 0x2000, "long g(long x)", "  return x + 1;\n",
                          ["cbz x0,0x0000200c", "add x0,x0,#0x1", "ret", "bl 0x00009000"]),
        # h: x1'i okur ama Ghidra başlığı tek parametre (tanım yanlış): argüman ATILAMAZ
        "src/h.c": _birim("h", 0x3000, "long h(long x)", "  return x;\n", ["add x0,x0,x1", "ret"]),
        # k: okumaz ama printf'e (değişken argümanlı) geçirir: tüketilmiş sayılır
        "src/k.c": _birim("k", 0x4000, "void k(long x)", "  return;\n", ["b 0x00009100"]),
        # y: gövdede giriş yığını izi
        "src/y.c": _birim("y", 0x5000, "long y(long x)", "  return (long)&stack0x00000000;\n", ["ret"]),
        # p: kayan parametreli; d: dökümsüz
        "src/p.c": _birim("p", 0x6000, "long p(double x)", "  return 0;\n", ["ret"]),
        "src/d.c": _birim("d", 0x7000, "long d(long x)", "  return 0;\n", None),
    }
    birimler.update(ek or {})
    evren = B.evren_kur(birimler, F1_TASLAK_ISLEVLERI, [], TIPLER, imza_tablosu=I.Arayici(I.BICIM_ELF))
    return evren, birimler, CU.baglam_kur(kip, evren, birimler, F1_TASLAK_ISLEVLERI, bilgi)


def test_baglam_tablo_kipi_yalniz_tablo_kaniti():
    evren, _b, p = _proje(CU.CAGRI_TABLO)
    assert evren.islevler["__stack_chk_fail"].kaynak == B.KAYNAK_IMZA_TABLOSU
    k = p.kararlar
    assert (k["__stack_chk_fail"].d, k["__stack_chk_fail"].kanit) == (0, CU.KANIT_TABLO)
    assert k["g"].kanit is None and k["g"].neden == CU.RET_KAYNAK and p.makine is False
    assert k["printf"].kanit is None and k["printf"].neden == CU.RET_DEGISKEN


def test_baglam_makine_kipi_kararlar():
    _e, _b, p = _proje(CU.CAGRI_MAKINE)
    k = p.kararlar
    assert p.makine is True and p.islev_sayisi == 7
    assert (k["g"].d, k["g"].kanit) == (1, CU.KANIT_MAKINE)
    assert k["h"].neden == CU.RET_TUKETIYOR            # çağrılan x1'i okuyor
    assert k["k"].neden == CU.RET_TUKETIYOR            # değişken argümanlı içe aktarıma geçiyor
    assert k["y"].neden == CU.RET_YIGIN_IZI
    assert k["p"].neden == CU.RET_PARAMETRE
    assert k["d"].neden == CU.RET_DOKUM_YOK
    assert k["__stack_chk_fail"].kanit == CU.KANIT_TABLO
    assert CU.karar_ozeti(p)[CU.KANIT_MAKINE] == 1


def test_baglam_mimari_kapisi():
    # AArch64 dışında yazmaç modeli geçersiz: program tanımlı çağrılana makine kanıtı YOK (tablo kanıtı sürer)
    _e, _b, p = _proje(CU.CAGRI_MAKINE, X86)
    assert p.makine is False and p.kararlar["g"].neden == CU.RET_MIMARI
    assert p.kararlar["__stack_chk_fail"].kanit == CU.KANIT_TABLO
    _e, _b, p = _proje(CU.CAGRI_MAKINE, None)
    assert p.kararlar["g"].neden == CU.RET_MIMARI


def test_baglam_cok_tanimli_ad_makine_kaniti_almaz():
    # aynı ad iki adreste tanımlı (aynı başlık): hangisinin çağrıldığı addan bilinmez → makine kanıtı yok
    ek = {"src/g2.c": _birim("g", 0x2800, "long g(long x)", "  return x + 2;\n", ["add x0,x0,#0x2", "ret"])}
    _e, _b, p = _proje(CU.CAGRI_MAKINE, ek=ek)
    assert p.kararlar["g"].kanit is None and p.kararlar["g"].neden == CU.RET_COK_TANIM


def test_baglam_tasl_imzasi_adin_her_adresinde():
    # ELF: aynı içe aktarım adı hem dış yer tutucuda (`??`; burada daha küçük adres) hem PLT taslağında tanımlı. İmzadan tüketim PLT
    # adresine de uygulanmalı: `r` __stack_chk_fail'in PLT taslağına (0x9000) kuyruk çağrısı yapıyor, tüketmez.
    yer_tutucu = _birim("__stack_chk_fail", 0x800, "void __stack_chk_fail(void)", "  halt_baddata();\n", ["?? ??"])
    ek = {"src/a_dis.c": yer_tutucu,      # ada göre sıralamada `src/t.c`'den (PLT taslağı) ÖNCE
          "src/r.c": _birim("r", 0x8000, "void r(long x)", "  __stack_chk_fail();\n", ["b 0x00009000"])}
    islevler = F1_TASLAK_ISLEVLERI + [{"name": "__stack_chk_fail", "address": "00000800", "is_thunk": True,
                                       "return_type": "undefined", "parameters": []}]
    evren, birimler, _p = _proje(CU.CAGRI_MAKINE, ek=ek)
    p = CU.baglam_kur(CU.CAGRI_MAKINE, evren, birimler, islevler, AARCH64)
    assert p.kararlar["r"].kanit == CU.KANIT_MAKINE


def test_baglam_kapali_kip_hata():
    evren, birimler, _p = _proje(CU.CAGRI_TABLO)
    with pytest.raises(ValueError):
        CU.baglam_kur(CU.CAGRI_KAPALI, evren, birimler, F1_TASLAK_ISLEVLERI, AARCH64)


def test_baglam_ic_cagri_tuketimi_cagirana_tasinir():
    # m: x1'i okumaz, h'ye (x1'i okuyan) kuyruk çağrısıyla geçirir → m de x1'i tüketir
    ek = {"src/m.c": _birim("m", 0x8000, "long m(long x)", "  return h(x);\n", ["b 0x00003000"])}
    _e, _b, p = _proje(CU.CAGRI_MAKINE, ek=ek)
    assert p.kararlar["m"].neden == CU.RET_TUKETIYOR
    # n: g'ye (yalnız x0) geçirir → tüketmez
    ek = {"src/n.c": _birim("n", 0x8000, "long n(long x)", "  return g(x);\n", ["b 0x00002000"])}
    _e, _b, p = _proje(CU.CAGRI_MAKINE, ek=ek)
    assert p.kararlar["n"].kanit == CU.KANIT_MAKINE


# ---------------------------------------------------------------------------
# Çağrı yeri: sayım, saflık, hizalama
# ---------------------------------------------------------------------------
def test_cagri_yerleri_dizgi_ve_ic_ice():
    m = 'void f(void)\n{\n  g("a,b(",1,h(2,3));\n  if (x) { k(); }\n  w(void);\n}\n'
    ys = CU.cagri_yerleri(m, DN.kod_maskesi(m))
    assert [(y.ad, y.arguman) for y in ys] == [("g", 3), ("h", 2), ("k", 0), ("w", 0)]
    assert [m[a:b] for a, b in CU.arguman_araliklari(ys[0])] == ['"a,b("', "1", "h(2,3)"]


@pytest.mark.parametrize("ifade,saf", [
    ("0", True), ("&local_8", True), ("local_58 - ___stack_chk_guard", True), ("(ulong)*param_1", True),
    ("(ulong)(uint)x", True), ("(long)(a + b)", True), ("*(long *)(ctx + 0x28)", True),
    ("a == b", True), ("a <= b", True), ("a != b", True),
    ("g(x)", False), ("(*p)(x)", False), ("(p)(x)", False), ("x = 1", False), ("i++", False), ("--i", False),
    ("x += 2", False), ("sizeof(x)", False),
])
def test_saf_mi(ifade, saf):
    assert CU.saf_mi(ifade, frozenset()) is saf


def test_kayan_olamaz():
    yerel = {"a": "long ", "d": "double ", "p": "char *", "f8": "float8 "}
    onsoz = {"DAT_1": "extern long DAT_1;", "DAT_2": "extern double DAT_2;"}

    def k(ifade: str) -> bool:
        return CU.kayan_olamaz(DN.kod_maskesi(ifade), ifade, yerel, onsoz, TIPLER)

    assert k("a") and k("0x10") and k('"dizgi"') and k("&a") and k("(long)a + 1") and k("p") and k("DAT_1")
    assert k("*(uint64_t *)(a + 8)") and k("(FILE *)a")
    assert not k("d") and not k("f8") and not k("DAT_2") and not k("1.5") and not k("1e5")
    assert not k("(double)a")            # kayan sözcük
    assert not k("s->alan") and not k("s.alan")   # üye erişimi: tipi bilinmiyor
    assert not k("g(a)")                 # çağrı: çağrılanın bildirimi görülmüyor
    onsoz["g"] = "long g(double);"       # bildirimi kayan sözcük anıyor: emin değil
    assert not k("g(a)")
    onsoz["g"] = "long g(long);"         # kayan sözcüksüz bildirim: sonuç kayan değil; iç argüman önemsiz
    assert k("g(a)") and k("g(d) + 1") and k("g(bilinmeyen)") and not k("g(a) + d")
    assert not k("s->f(a)")              # üye üzerinden çağrı
    assert not k("bilinmeyen")           # bildirimi görülmeyen ad
    assert not k("")                     # boş argüman


# ---------------------------------------------------------------------------
# uzlastir
# ---------------------------------------------------------------------------
def _tani(metin: str, isaret: str, ileti: str = "too many arguments to function call, expected 0, have 3") -> DN.Tani:
    """``isaret`` metninin başladığı konumda hata tanısı (derleyici ilk FAZLA argümanı gösterir)."""
    i = metin.index(isaret)
    satir = metin.count("\n", 0, i) + 1
    sutun = i - (metin.rfind("\n", 0, i) + 1) + 1
    return DN.Tani(satir, sutun, (), "error", ileti, "")


def _proje_b(kararlar: dict[str, tuple[int, str | None, str | None]], kip: str = CU.CAGRI_MAKINE) -> CU.ProjeBaglami:
    return CU.ProjeBaglami(kip, {a: CU.CagrilanKarari(a, d, k, n) for a, (d, k, n) in kararlar.items()}, TIPLER, True)


ONSOZ = B.BirimOnsozu("", (), (), ())


def test_uzlastir_d0_hepsi_atilir_kayit_ve_etiket():
    m = "long f(long a)\n{\n  long local_8;\n  __stack_chk_fail(a,&local_8,0);\n  return a;\n}\n"
    p = _proje_b({"__stack_chk_fail": (0, CU.KANIT_TABLO, None)})
    s = CU.uzlastir(m, [_tani(m, "a,&local_8")], p, ONSOZ, "src/a.c")
    assert s.metin == m.replace("(a,&local_8,0)", "()")
    assert s.kayitlar == (CU.CagriKaydi("src/a.c", 4, 19, "__stack_chk_fail", CU.KANIT_TABLO, 3, 0,
                                        ("a", "&local_8", "0")),)
    assert s.reddedilen == () and s.etiket == "fazla argüman atıldı (1)"
    son = CU.etiketle(s.metin, 1)
    assert son.endswith("/* karadul-cagri: fazla argüman atıldı (1) */\n") and son.count("\n") == m.count("\n") + 1


def test_uzlastir_d_kadar_kalir_satir_sonlari_korunur():
    m = "long f(long a)\n{\n  long b;\n  return g(a,\n           b,\n           7);\n}\n"
    p = _proje_b({"g": (1, CU.KANIT_MAKINE, None)})
    s = CU.uzlastir(m, [_tani(m, "b,\n")], p, ONSOZ, "x.c")
    assert s.metin == "long f(long a)\n{\n  long b;\n  return g(a\n\n);\n}\n"
    assert s.metin.count("\n") == m.count("\n")           # satır numaraları kaymaz
    assert (s.kayitlar[0].once, s.kayitlar[0].sonra, s.kayitlar[0].atilan) == (3, 1, ("b", "7"))


def test_uzlastir_tani_yoksa_yazilmaz():
    m = "long f(long a)\n{\n  return g(a,1) + g(a,2);\n}\n"
    p = _proje_b({"g": (1, CU.KANIT_MAKINE, None)})
    # tanı yalnız ikinci çağrıda: birincisi yazılmaz, sayılır
    s = CU.uzlastir(m, [_tani(m, "2);")], p, ONSOZ, "x.c")
    assert s.metin == "long f(long a)\n{\n  return g(a,1) + g(a);\n}\n"
    assert s.reddedilen == (("g", CU.RET_TANI_YOK),)
    # hiç "too many" tanısı yoksa metin aynen (başka hata türü kuralı tetiklemez)
    baska = DN.Tani(3, 12, (), "error", "too few arguments to function call, expected 3, have 2", "")
    assert CU.uzlastir(m, [baska], p, ONSOZ, "x.c") == CU.Sonuc(m, (), ())
    uyari = DN.Tani(3, 14, (), "warning", "too many arguments to function call, expected 1, have 2", "")
    assert CU.uzlastir(m, [uyari], p, ONSOZ, "x.c").kayitlar == ()


def test_uzlastir_kanitsiz_cagrilan_reddedilir():
    m = "long f(long a)\n{\n  return h(a,1) + v(a,2);\n}\n"
    p = _proje_b({"h": (1, None, CU.RET_TUKETIYOR), "v": (1, None, CU.RET_DEGISKEN)})
    s = CU.uzlastir(m, [_tani(m, "1)"), _tani(m, "2)")], p, ONSOZ, "x.c")
    assert s.metin == m and s.kayitlar == ()
    assert sorted(s.reddedilen) == [("h", CU.RET_TUKETIYOR), ("v", CU.RET_DEGISKEN)]


def test_uzlastir_saf_olmayan_arguman_atilmaz():
    m = "long f(long a)\n{\n  return g(a,k(a)) + g(a,a = 3) + g(a,a++);\n}\n"
    p = _proje_b({"g": (1, CU.KANIT_MAKINE, None), "k": (1, CU.KANIT_MAKINE, None)})
    s = CU.uzlastir(m, [_tani(m, "k(a))"), _tani(m, "a = 3"), _tani(m, "a++")], p, ONSOZ, "x.c")
    assert s.metin == m and [n for _a, n in s.reddedilen] == [CU.RET_SAF_DEGIL] * 3


def test_uzlastir_hizalama_kalan_arguman_kayan_olamaz():
    m = "long f(long a)\n{\n  double d;\n  long b;\n  return g(d,a,b) + g(a,b,b);\n}\n"
    p = _proje_b({"g": (2, CU.KANIT_MAKINE, None)})
    s = CU.uzlastir(m, [_tani(m, "b) +"), _tani(m, "b);")], p, ONSOZ, "x.c")
    # birinci çağrıda kalan ilk argüman kayan olabilir: yazılmaz; ikincisi yazılır
    assert s.metin == m.replace("g(a,b,b)", "g(a,b)")
    assert s.reddedilen == (("g", CU.RET_HIZALAMA),)
    # D = 0'da hizalama sorusu yok: kayan argüman da atılır
    m0 = "long f(long a)\n{\n  double d;\n  z(d,a);\n  return a;\n}\n"
    s0 = CU.uzlastir(m0, [_tani(m0, "d,a")], _proje_b({"z": (0, CU.KANIT_TABLO, None)}), ONSOZ, "x.c")
    assert s0.metin == m0.replace("z(d,a)", "z()")


def test_uzlastir_makine_kanitinda_yigin_siniri():
    args = ",".join(f"a{i}" for i in range(9))
    m = f"long f(long a0,long a1,long a2,long a3,long a4,long a5,long a6,long a7,long a8)\n{{\n  return g({args});\n}}\n"
    t = _tani(m, "a1,a2,a3,a4,a5,a6,a7,a8);")
    s = CU.uzlastir(m, [t], _proje_b({"g": (1, CU.KANIT_MAKINE, None)}), ONSOZ, "x.c")
    assert s.metin == m and s.reddedilen == (("g", CU.RET_YIGIN),)
    # tablo kanıtında sınır yok (belgeli imza: C düzeyinde D parametre)
    s = CU.uzlastir(m, [t], _proje_b({"g": (1, CU.KANIT_TABLO, None)}), ONSOZ, "x.c")
    assert s.metin == m.replace(f"g({args})", "g(a0)")


def test_uzlastir_ic_ice_cagri_en_icteki_taniya_baglanir():
    m = "long f(long a)\n{\n  long b;\n  return g(k(a,b),7);\n}\n"
    p = _proje_b({"g": (1, CU.KANIT_MAKINE, None), "k": (1, CU.KANIT_MAKINE, None)})
    onsoz = B.BirimOnsozu("", (B.Bildirim("k", "islev", B.KAYNAK_TANIM, "long k(long);"),), (), ())
    # iki tanı: içteki k (fazla b) ve dıştaki g (fazla 7); ikisi de yazılır, aralıklar ayrık
    s = CU.uzlastir(m, [_tani(m, "b),7"), _tani(m, "7);")], p, onsoz, "x.c")
    assert s.metin == m.replace("g(k(a,b),7)", "g(k(a))")
    assert [k.cagrilan for k in s.kayitlar] == ["g", "k"]
    # yalnız içteki tanı: dıştaki g'ye yazılmaz (tanı k'nın parantezleri içinde)
    s = CU.uzlastir(m, [_tani(m, "b),7")], p, onsoz, "x.c")
    assert s.metin == m.replace("k(a,b)", "k(a)")
    # k'nın bildirimi görülmüyorsa dıştaki çağrının kalan argümanı için kanıt yok: g yazılmaz
    s = CU.uzlastir(m, [_tani(m, "b),7"), _tani(m, "7);")], p, ONSOZ, "x.c")
    assert s.metin == m.replace("k(a,b)", "k(a)") and ("g", CU.RET_HIZALAMA) in s.reddedilen


def test_uzlastir_argumani_bildirime_esit_ya_da_az_cagriya_dokunmaz():
    m = "long f(long a)\n{\n  return g(a) + g();\n}\n"
    s = CU.uzlastir(m, [_tani(m, "a) +")], _proje_b({"g": (1, CU.KANIT_MAKINE, None)}), ONSOZ, "x.c")
    assert s == CU.Sonuc(m, (), ())
