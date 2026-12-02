"""GK-VA1: değişken argümanlı işlevin makine kodundan tanınması ve ``kanit_v2`` kararı.

Makine kodu örnekleri bu paketin kendi yazdığı kaynaktan üretildi (üçüncü taraf değil):
``APPLE`` / ``LINUX`` aynı C kaynağının ``clang -O2`` çıktısı (Apple arm64 ve
``-target aarch64-linux-gnu``), ``ELLE`` elle yazılmış komut dizileri. Ghidra gerekmez.
"""
from __future__ import annotations

import types

import pytest

pytest.importorskip("capstone")

from karadul.ghidra import degisken_arguman as VA  # noqa: E402
from karadul.ghidra import imza_isleme as I  # noqa: E402
from karadul.ghidra import imza_karari as K  # noqa: E402

KOD_ADRESI = 0x1000

APPLE = {
    # int wrap1(const char *fmt, ...)
    "wrap1": "ff8300d1fd7b01a9fd430091a8430091e80700f9a143009100000094fd7b41a9ff830091c0035fd6",
    # int wrap3(int a, void *b, const char *fmt, ...)
    "wrap3": ("ffc300d1f44f01a9fd7b02a9fd830091f30300aaa8430091e80700f908000090080140f9010100f9"
              "a1430091e00302aa000000940000130bfd7b42a9f44f41a9ffc30091c0035fd6"),
    # int duz8(int, …, int): sekiz parametre, yerel dizi, değişken argümansız
    "duz8": ("ff8302d1fa6705a9f85f06a9f65707a9f44f08a9fd7b09a9fd430291f30307aaf40306aaf50305aa"
             "f60304aaf70303aaf80302aaf90301aa08000090080140f9080140f9e82700f9e0230039e0230091"
             "010080d200000094e82740f909000090290140f9290140f93f0108ebe10100540803190be902160b"
             "0801090ba902140b2901130b0801090b0001000bfd7b49a9f44f48a9f65747a9f85f46a9fa6745a9"
             "ff830291c0035fd600000094"),
    # long duz_yerel(long a): adresi alınan yerel dizi + sink("y")
    "duz_yerel": ("ff0301d1fd7b03a9fdc3009108000090080140f9080140f9a8831ff8e00700f908000090"
                  "080140f9e9230091090100f9000000900000009100000094e80b40f9a9835ff80a000090"
                  "4a0140f94a0140f95f0109eba100005400c1208bfd7b43a9ff030191c0035fd600000094"),
    # int cagiran2(long a, long b) { return sink("%ld %ld", a, b); }
    "cagiran2": "ff8300d1fd7b01a9fd430091e00700a9000000900000009100000094fd7b41a9ff830091c0035fd6",
    # sink("%ld", a) sonra sink3(1, g, "%ld %ld %ld", a, b, a + b)
    "cagiran_iki": ("ff4301d1f65702a9f44f03a9fd7b04a9fd030191f30301aaf40300aae00300f900000090"
                    "0000009100000094f50300aa08000090080140f9010140f96802148bf3a300a9f40300f9"
                    "020000904200009120008052000000940000150bfd7b44a9f44f43a9f65742a9ff430191"
                    "c0035fd6"),
    # if (a > b) sink("%ld", a); else sink("%ld %ld", b, a);  — yazmalar öncül öbeklerde
    "cagiran_kosul": ("ff8300d1fd7b01a9fd4300911f0001ebad000054e00300f900000090000000910400001"
                      "4e10300a9000000900000009100000094fd7b41a9ff830091c0035fd6"),
}
LINUX = {
    "wrap1": ("ff8304d1fd7b10a9fd030491e8068092e903009108f0dff2aae301d129010291a18b38a9a10301d1"
              "a9233fa948e10091a9830091a9233ea9a39339a9e00700ada003de3ca103df3cfc8b00f9a59b3aa9"
              "a7831bf8e20f01ade41702ade61f03ada0073ead00000094fd7b50a9fc8b40f9ff830491c0035fd6"),
    "wrap3": ("ff4304d1fd7b0fa9fdc30391ea030091a8a301d1a9830091a39339a908a10091e00700ada9233ea9"
              "e80480924901029108f0dff2fc4f10a9f303002aa9233fa908000090e00302aaa0077fad010100f9"
              "a10301d1a59b3aa9a7831bf8e20f01ade41702ade61f03ada0073ead000000940000130bfc4f50a9"
              "fd7b4fa9ff430491c0035fd6"),
    "wrap7": ("ff4304d1fd7b0ca9fd030391e8008092e903009108f0dff2aa63009129010291e00700ada9233fa9"
              "48210091a9430191a9233ea9a103df3ca003de3cf85f0ea9f70301aaf80300aaa10301d1e00306aa"
              "fc6b00f9f6570fa9f50303aaf60302aaf44f10a9f30305aaf40304aaa70f00f9e20f01ade41702ad"
              "e61f03ada0073ead00000094e802180bc902150bfc6b40f90801090b8902130bf44f50a90801090b"
              "f6574fa90000080bf85f4ea9fd7b4ca9ff430491c0035fd6"),
    "duz8": ("ff4302d1f92b00f9f903012ae1031faae0030039e0030091fd7b04a9fd030191f85f06a9f703032a"
             "f803022af65707a9f503052af603042af44f08a9f303072af403062a000000940803190be902160b"
             "aa02140b0801090b4901130bf92b40f9f44f48a90801090bf65747a90001000bf85f46a9fd7b44a9"
             "ff430291c0035fd6"),
}
ELLE = {
    "aday_l1": "ff8301d1fd7b01a9e18b02a9e39303a9e59b04a9e72f00f9faffff97fd7b41a9ff830191c0035fd6",
    "k_sifir": ("ff8301d1fd7b01a9e00702a9e20f03a9e41704a9e61f05a9e8078012f9ffff97fd7b41a9ff830191"
                "c0035fd6"),
    "ezilmis": ("ff8301d1fd7b01a9e70300aae18b02a9e39303a9e59b04a9e72f00f9e8068012f8ffff97fd7b41a9"
                "ff830191c0035fd6"),
    "cagridan_sonra": ("ff8301d1fd7b01a9feffff97e18b02a9e39303a9e59b04a9e72f00f9e8068012fd7b41a9"
                       "ff830191c0035fd6"),
    "tam_l": ("ff8301d1fd7b01a9e18b02a9e39303a9e59b04a9e72f00f9e8068012e90d8012ea830191ea1300f9"
              "f6ffff97fd7b41a9ff830191c0035fd6"),
    "kacmayan": "ff8300d1e88300911f0008ebe0279f1aff830091c0035fd6",
    "yigin_adli": "ff8300d1fd7b01a9fd430091a8830091e80700f9fd7b41a9ff830091c0035fd6",
    "izlenemez": "fd7bbfa9fd030091ff6320cbe8430091280000f9bf030091fd7bc1a8c0035fd6",
    "yerel_yuva": "ff8300d1fd7b01a9e00300f9fdffff97e80340f90000088bfd7b41a9ff830091c0035fd6",
    "dolayli": "ff8300d1fd7b01a9e10b00a900013fd6fd7b41a9ff830091c0035fd6",
}


ELLE.update({
    # x0 bitişik olmayan bir yuvaya, x1 … x7 bitişik saklanır: k = 1 (x0 öbeğe girmez)
    "bitisik_degil": ("ff8301d1fdfb00a9e00f00f9e18b02a9e39303a9e59b04a9e72f00f9e8068012f8ffff97"
                      "fdfb40a9ff830191c0035fd6"),
    # [sp] yazılır, sonra sp'nin adresi argüman olarak geçer: [sp] yerel, giden yuva değil
    "adres_yerel": "ff8300d1fd7b01a9e00300f9e0030091fcffff97fd7b41a9ff830091c0035fd6",
})


def _tani(kume: dict, ad: str, abi: str) -> VA.Tani:
    return VA.tani(bytes.fromhex(kume[ad]), KOD_ADRESI, abi)


def test_aapcs64_bitisik_olmayan_x0_obege_girmez():
    t = _tani(ELLE, "bitisik_degil", VA.ABI_AAPCS64)
    assert t.degisken and t.adli_gp == 1


def test_cagri_yeri_sonraki_cagri_onceki_yuvalari_devralmaz():
    # stp x1,x2,[sp]; bl; bl — ikinci çağrıdan önce yazma yok (çağrılan gelen yuvayı ezebilir)
    kod = bytes.fromhex("ff8300d1fd7b01a9e10b00a9fdffff97fcffff97fd7b41a9ff830091c0035fd6")
    c1, c2 = VA.cagri_yerleri(kod, KOD_ADRESI)
    assert (c1.yuva_n, c2.yuva_n) == (2, 0) and c2.kesin


def test_cagri_yeri_sp_adresi_gecen_yerel_giden_degildir():
    (c,) = VA.cagri_yerleri(bytes.fromhex(ELLE["adres_yerel"]), KOD_ADRESI)
    assert c.yuva_n == 0


def _cagrilar(kume: dict, ad: str) -> list[VA.CagriYeri]:
    return VA.cagri_yerleri(bytes.fromhex(kume[ad]), KOD_ADRESI)


# --- tanıma: Apple arm64 (A1) -------------------------------------------------
@pytest.mark.parametrize("ad", ["wrap1", "wrap3"])
def test_apple_va_start_adresi_kacinca_degisken(ad):
    t = _tani(APPLE, ad, VA.ABI_APPLE)
    assert t.degisken and t.yigin_adli == 0 and t.adli_gp is None
    assert t.kanit == ("A1:bellek:c=0", "A1:cagri:c=0")


@pytest.mark.parametrize("ad", ["duz8", "duz_yerel", "cagiran2"])
def test_apple_degisken_argumansiz_islev_taninmaz(ad):
    t = _tani(APPLE, ad, VA.ABI_APPLE)
    assert not t.degisken and not t.cfa_kacti and t.kanit == ()


def test_apple_adres_kurulur_ama_kacmazsa_taninmaz():
    assert not _tani(ELLE, "kacmayan", VA.ABI_APPLE).degisken


def test_apple_yigindaki_adlandirilmis_yuva_sayisi():
    t = _tani(ELLE, "yigin_adli", VA.ABI_APPLE)
    assert t.degisken and t.yigin_adli == 2 and t.kanit == ("A1:bellek:c=16",)


def test_sp_izlenemezse_olcut_susar():
    t = _tani(ELLE, "izlenemez", VA.ABI_APPLE)
    assert t.izlenemedi and not t.degisken


# --- tanıma: AAPCS64 (L1 ∧ L2) ------------------------------------------------
@pytest.mark.parametrize("ad,k", [("wrap1", 1), ("wrap3", 3), ("wrap7", 7)])
def test_aapcs64_saklama_alani_ve_gr_offs(ad, k):
    t = _tani(LINUX, ad, VA.ABI_AAPCS64)
    assert t.degisken and not t.aday and t.adli_gp == k
    assert t.kanit == ("L1:k=%d" % k, "L2:gr_offs=%d" % VA.gr_offs(k))
    assert t.cfa_kacti   # __stack alanı: giriş sp'si adresi de kaçar (ek kanıt)


def test_aapcs64_sekiz_parametreli_duz_islev_taninmaz():
    t = _tani(LINUX, "duz8", VA.ABI_AAPCS64)
    assert not t.degisken and not t.aday


def test_aapcs64_yalniz_l1_adaydir_karar_vermez():
    t = _tani(ELLE, "aday_l1", VA.ABI_AAPCS64)
    assert t.aday and not t.degisken and t.adli_gp == 1 and t.kanit == ("L1:k=1",)


def test_aapcs64_tam_olcut_ve_ek_kanit():
    t = _tani(ELLE, "tam_l", VA.ABI_AAPCS64)
    assert t.degisken and t.adli_gp == 1 and t.ust_bitisik
    assert t.vr_offs == -112   # adlandırılmış bir kayan nokta parametresi izi (−16·7)


def test_aapcs64_sekiz_yazmacin_hepsi_saklanirsa_k_sifir_karar_yok():
    t = _tani(ELLE, "k_sifir", VA.ABI_AAPCS64)
    assert not t.degisken and not t.aday and t.kanit == ("L1:k=0",)


def test_aapcs64_ezilmis_yazmac_giris_degeri_sayilmaz():
    t = _tani(ELLE, "ezilmis", VA.ABI_AAPCS64)
    assert not t.degisken and not t.aday


def test_aapcs64_saklama_ilk_cagridan_sonraysa_sayilmaz():
    t = _tani(ELLE, "cagridan_sonra", VA.ABI_AAPCS64)
    assert not t.degisken and not t.aday


def test_gr_offs_ve_sabitler():
    assert [VA.gr_offs(k) for k in (1, 2, 7)] == [-56, -48, -8]
    assert VA.VR_OFFS_ADSIZ == -128
    assert (VA.ABI_APPLE, VA.ABI_AAPCS64) == (K.ABI_APPLE, K.ABI_AAPCS64)


def test_bilinmeyen_abi_hata():
    with pytest.raises(ValueError):
        VA.tani(b"\xc0\x03\x5f\xd6", KOD_ADRESI, "x86_64")


def test_pencere_en_fazla_komutla_sinirli(monkeypatch):
    monkeypatch.setattr(VA, "EN_FAZLA_KOMUT", 4)
    t = _tani(APPLE, "wrap1", VA.ABI_APPLE)   # va_start izi 4. komuttan sonra
    assert t.komut == 4 and not t.degisken


# --- çağrı yeri kanıtı (Apple; seçenek c) --------------------------------------
def test_cagri_yeri_iki_giden_yuva():
    (c,) = _cagrilar(APPLE, "cagiran2")
    assert (c.yuva_n, c.kesin, c.kuyruk) == (2, True, False)


def test_cagri_yeri_ardisik_iki_cagri_ayri_sayilir():
    c1, c2 = _cagrilar(APPLE, "cagiran_iki")
    assert (c1.yuva_n, c1.kesin) == (1, True)
    assert (c2.yuva_n, c2.kesin) == (3, True)


def test_cagri_yeri_oncul_obekte_yazma_belirsizdir():
    (c,) = _cagrilar(APPLE, "cagiran_kosul")
    assert c.yuva_n == 0 and not c.kesin   # sayı kanıtlanamaz: argüman uydurulmaz


def test_cagri_yeri_okunan_yuva_giden_degildir():
    (c,) = _cagrilar(ELLE, "yerel_yuva")
    assert c.yuva_n == 0 and c.kesin


def test_cagri_yeri_adresi_alinan_yerel_giden_degildir():
    c1, _ = _cagrilar(APPLE, "duz_yerel")
    assert c1.yuva_n == 0


def test_cagri_yeri_dolayli_cagrida_hedef_yok():
    (c,) = _cagrilar(ELLE, "dolayli")
    assert c.hedef is None and c.yuva_n == 2


# --- karar (saf): kanit_v2 ------------------------------------------------------
def _oz(param_n=8, kanit=None, gp=None, **kw):
    return K.IslevOzeti(adres="0010", param_n=param_n, degisken_kanit=kanit,
                        gp_sirali_n=param_n if gp is None else gp, **kw)


def _linux(k, fp_adsiz=True):
    return K.DegiskenKanit(abi=K.ABI_AAPCS64, adli_gp=k, fp_adsiz=fp_adsiz)


def _apple(yigin=0):
    return K.DegiskenKanit(abi=K.ABI_APPLE, yigin_adli=yigin)


def _cagri(n):
    return K.Cagri(hedef="0010", arg_n=n, donus_okundu=False)


def test_v2_aapcs64_adlandirilmis_sayiyla_islenir():
    kr = K.karar_ver(_oz(8, _linux(2)), [_cagri(4), _cagri(3)], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.param_n, kr.degisken, kr.neden) == (K.EYLEM_ISLE, 2, True, K.NEDEN_DEGISKEN)


def test_v2_aapcs64_depolama_uymazsa_islenmez():
    kr = K.karar_ver(_oz(8, _linux(3), gp=2), [], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden, kr.degisken) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_DEPOLAMA, False)


def test_v2_aapcs64_adlandirilmis_kayan_nokta_izi_islenmez():
    kr = K.karar_ver(_oz(8, _linux(1, fp_adsiz=False)), [], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_FP)


@pytest.mark.parametrize("k", [0, 8, None])
def test_v2_aapcs64_aralik_disi_sayi_islenmez(k):
    kr = K.karar_ver(_oz(8, _linux(k)), [], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_DEPOLAMA)


def test_v2_apple_gecis_1_sayisiyla_islenir():
    kr = K.karar_ver(_oz(2, _apple()), [_cagri(2), _cagri(2)], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.param_n, kr.degisken) == (K.EYLEM_ISLE, 2, True)


def test_v2_apple_cagiranlarin_ortak_sayisi_celisirse_islenmez():
    kr = K.karar_ver(_oz(1, _apple()), [_cagri(2), _cagri(2)], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_CELISKI)


def test_v2_apple_cagiranlar_karisiksa_gecis_1_sayisi():
    kr = K.karar_ver(_oz(1, _apple()), [_cagri(1), _cagri(3)], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.param_n, kr.degisken) == (K.EYLEM_ISLE, 1, True)


def test_v2_apple_yiginda_adlandirilmis_yuva_islenmez():
    kr = K.karar_ver(_oz(2, _apple(yigin=2)), [], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_YIGIN)


def test_v2_apple_parametre_yazmacta_degilse_islenmez():
    kr = K.karar_ver(_oz(3, _apple(), gp=2), [], K.POLITIKA_KANIT_V2)
    assert (kr.eylem, kr.neden) == (K.EYLEM_ISLENMEZ, K.NEDEN_DEGISKEN_DEPOLAMA)


@pytest.mark.parametrize("politika", [K.POLITIKA_KANIT, K.POLITIKA_KANIT_V1, K.POLITIKA_HEPSI])
def test_eski_politikalar_kaniti_gormez(politika):
    # VA6'nın saf karşılığı: kanıt dolu olsa da eski politikaların kararı değişmez.
    kanitli = K.karar_ver(_oz(8, _linux(2)), [_cagri(4)], politika)
    kanitsiz = K.karar_ver(_oz(8), [_cagri(4)], politika)
    assert kanitli == kanitsiz and not kanitli.degisken and kanitli.param_n == 8


def test_v2_kanit_yoksa_v1_gibi_davranir():
    oz = K.IslevOzeti(adres="0010", param_n=1, donus_void=True)
    gelen = [K.Cagri(hedef="0010", arg_n=1, donus_okundu=True, donus_boy=4)]
    v2 = K.karar_ver(oz, gelen, K.POLITIKA_KANIT_V2)
    assert v2 == K.karar_ver(oz, gelen, K.POLITIKA_KANIT_V1) and v2.donus_boy == 4


def test_v2_degisken_kararinda_v1_donusu_korunur():
    oz = _oz(8, _linux(1), donus_void=True)
    gelen = [K.Cagri(hedef="0010", arg_n=3, donus_okundu=True, donus_boy=4)]
    kr = K.karar_ver(oz, gelen, K.POLITIKA_KANIT_V2)
    assert kr.degisken and kr.param_n == 1 and kr.donus_isle and kr.donus_boy == 4


def test_cagri_yeri_karari_yalniz_kesin_kanitta():
    assert K.cagri_yeri_karari(1, 3, True) == 4
    assert K.cagri_yeri_karari(2, 0, True) == 2
    assert K.cagri_yeri_karari(1, 3, False) is None
    assert K.cagri_yeri_karari(-1, 3, True) is None and K.cagri_yeri_karari(1, -1, True) is None


def test_sayimda_degisken_yalniz_varsa_yazilir():
    kararlar = K.kararlar({"0010": _oz(8, _linux(2))}, K.POLITIKA_KANIT_V2)
    assert K.sayim(kararlar)["degisken_islenen"] == 1
    eski = K.kararlar({"0010": _oz(8, _linux(2))}, K.POLITIKA_KANIT_V1)
    assert "degisken_islenen" not in K.sayim(eski)


# --- işleme tarafının saf parçaları ---------------------------------------------
class _Depo:
    def __init__(self, ad, yazmac=True):
        self._ad, self._yazmac = ad, yazmac

    def isRegisterStorage(self):
        return self._yazmac

    def getRegister(self):
        taban = types.SimpleNamespace(getName=lambda: self._ad)
        return types.SimpleNamespace(getBaseRegister=lambda: taban)


def test_gp_sirali_n_sirayi_ve_yazmaci_denetler():
    p = lambda *adlar: [("p", None, _Depo(a)) for a in adlar]  # noqa: E731
    assert I.gp_sirali_n(p("x0", "x1", "x2")) == 3
    assert I.gp_sirali_n(p("x0", "x2")) == 1
    assert I.gp_sirali_n(p("x1")) == 0
    assert I.gp_sirali_n([("p", None, _Depo("x0")), ("q", None, _Depo("x1", yazmac=False))]) == 1
    assert I.gp_sirali_n([("p", None, None)]) == 0


def test_ozet_kaniti_ve_sirali_sayiyi_tasir():
    kayit = I.IslevKaydi(adres="0010", sira=0, atlama=None, durum="tamam",
                         parametreler=[("a", None, _Depo("x0")), ("b", None, _Depo("x1"))],
                         degisken_kanit=_apple())
    oz = kayit.ozet()
    assert oz.degisken_kanit == _apple() and oz.gp_sirali_n == 2
    kayit.degisken_kanit = None
    assert kayit.ozet().gp_sirali_n == 0   # kanıt yokken özet eskisiyle aynı


def test_bayrak_v2_politikasini_kabul_eder():
    cfg = types.SimpleNamespace(analysis=types.SimpleNamespace(
        imza_isleme="acik", imza_isleme_politikasi="kanit_v2", imza_tablosu_ghidra=False))
    assert I.bayraklari_oku(cfg) == (True, K.POLITIKA_KANIT_V2, False)


def test_program_abi_bicime_ve_islemciye_bakar():
    def prog(islemci, bicim):
        return types.SimpleNamespace(
            getLanguage=lambda: types.SimpleNamespace(getProcessor=lambda: islemci),
            getExecutableFormat=lambda: bicim)

    assert I.program_abi(prog("AARCH64", "Mac OS X Mach-O")) == VA.ABI_APPLE
    assert I.program_abi(prog("AARCH64", "Executable and Linking Format (ELF)")) == VA.ABI_AAPCS64
    assert I.program_abi(prog("x86", "Executable and Linking Format (ELF)")) is None
    assert I.program_abi(prog("AARCH64", "Portable Executable (PE)")) is None
