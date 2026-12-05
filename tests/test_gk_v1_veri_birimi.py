"""GK-V1 — ``karadul/reconstruction/gerikurma/veri_birimi.py`` (saf veri birimi modülü).

Birim sınamaları ``Ikili`` nesnelerini elle kurar (test altyapısı; özgün ikili okunmaz). Bütünleşik
sınamalar kendi ürettiğimiz C'yi ``clang -c`` ile nesneye derler ve yoklamanın bağımsız doğrulayıcısıyla
(``lief``) okur; gerçek ikili isteyenler ölçüm kökü yoksa atlanır. Hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import dataclasses
import glob
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import veri_birimi as VB

DEPO = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")
S8 = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_46847c4f"


def _yoklama():
    ad = "gkv1_test_veri_tasima_yokla"
    if ad in sys.modules:
        return sys.modules[ad]
    spec = importlib.util.spec_from_file_location(ad, DEPO / "scripts/arge/gerikurma/veri_tasima_yokla.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


def _lief_var() -> bool:
    return importlib.util.find_spec("lief") is not None


clang_gerek = pytest.mark.skipif(not CLANG.is_file() or not _lief_var(), reason="clang ya da lief yok")


def _ikili(bicim: str = "elf") -> VB.Ikili:
    """Dört bölümlü yapay ikili: salt okunur, yazılabilir (üç yuvalı), yuva bölümü, sıfır."""
    ro = bytes(range(40))
    veri = bytearray(48)
    veri[0:4] = b"\x01\x02\x03\x04"
    veri[24:28] = b"\xaa\xbb\xcc\xdd"
    adlar = ({"ro": ".rodata", "da": ".data", "got": ".got", "bss": ".bss"} if bicim == "elf" else
             {"ro": "__TEXT,__const", "da": "__DATA,__data", "got": "__DATA_CONST,__got", "bss": "__DATA,__bss"})
    bolumler = [
        VB.Bolum(adlar["ro"], 0x1000, 40, VB.S_SALT_OKUNUR, 8, ro),
        VB.Bolum(adlar["da"], 0x2000, 48, VB.S_YAZILABILIR, 16, bytes(veri)),
        VB.Bolum(adlar["got"], 0x3000, 16, VB.S_YUVA, 8, bytes(16)),
        VB.Bolum(adlar["bss"], 0x4000, 64, VB.S_SIFIR, 16, b""),
    ]
    yuvalar = {
        0x2008: VB.Yuva(0x2008, 0x1010, None),                 # veri → salt okunur + 16
        0x2010: VB.Yuva(0x2010, 0x5000, None),                 # veri → işlev başı
        0x2020: VB.Yuva(0x2020, None, "dis_veri"),             # veri → içe aktarılan
        0x3000: VB.Yuva(0x3000, None, "dis_islev", 0, True),   # GOT → zayıf içe aktarılan
        0x3008: VB.Yuva(0x3008, 0x4000 + 64, None),            # GOT → sıfır bölümün bir-sonrası
    }
    return VB.Ikili(bicim, 0, bolumler, yuvalar)


GKV1_ADLAR = {"DAT_00001004": 0x1004, "DAT_00002018": 0x2018, "_DAT_00002018": 0x2018, "DAT_00004020": 0x4020}
GKV1_ISLEVLER = {0x5000: "FUN_00005000"}


def _dokum(*kayitlar: tuple[str, int, int]) -> dict:
    return {"kayitlar": [{"ad": ad, "adres": "%x" % adres, "basvuru_sayisi": n, "tur": "tanimsiz"}
                         for ad, adres, n in kayitlar]}


# ---------------------------------------------------------------- sınıflama (tek tablo)
def test_elf_bolum_sinifi_tablosu():
    f = VB.elf_bolum_sinifi
    A, W, X, TLS = 0x2, 0x1, 0x4, 0x400
    assert f(".rodata", 1, A) == VB.S_SALT_OKUNUR
    assert f(".data", 1, A | W) == VB.S_YAZILABILIR
    assert f(".data.rel.ro", 1, A | W) == VB.S_RELRO
    assert f(".bss", 8, A | W) == VB.S_SIFIR
    assert f(".tbss", 8, A | W | TLS) == VB.S_TLS
    assert f(".got", 1, A | W) == VB.S_YUVA
    assert f(".got.plt", 1, A | W) == VB.S_YUVA
    assert f(".init_array", 14, A | W) == VB.S_KURUCU
    assert f(".text", 1, A | X) == VB.S_KOD
    assert f(".eh_frame", 1, A) == VB.S_YUKLEYICI
    assert f(".rela.dyn", 4, A) == VB.S_YUKLEYICI
    assert f(".dynsym", 11, A) == VB.S_YUKLEYICI
    assert f(".dynamic", 6, A | W) == VB.S_YUKLEYICI
    assert f(".gopclntab", 1, A) == VB.S_DIL
    assert f(".tuhaf", 7, A) == VB.S_YUKLEYICI          # PROGBITS / NOBITS dışı tür
    assert set(VB.SINIF_TABLOSU) == {"elf", "macho"}


def test_macho_bolum_sinifi_tablosu():
    f = VB.macho_bolum_sinifi
    assert f("__TEXT", "__cstring", 2) == VB.S_SALT_OKUNUR
    assert f("__TEXT", "__const", 0) == VB.S_SALT_OKUNUR
    assert f("__TEXT", "__text", 0) == VB.S_KOD
    assert f("__TEXT", "__stubs", 8) == VB.S_KOD
    assert f("__DATA_CONST", "__const", 0) == VB.S_RELRO
    assert f("__DATA_CONST", "__got", 6) == VB.S_YUVA
    assert f("__DATA", "__la_symbol_ptr", 7) == VB.S_YUVA
    assert f("__DATA", "__data", 0) == VB.S_YAZILABILIR
    assert f("__DATA", "__bss", 1) == VB.S_SIFIR
    assert f("__DATA", "__common", 1) == VB.S_SIFIR
    assert f("__DATA", "__objc_selrefs", 5) == VB.S_DIL
    assert f("__DATA", "__thread_vars", 19) == VB.S_TLS
    assert f("__DATA", "__thread_bss", 18) == VB.S_TLS
    assert f("__DATA_CONST", "__mod_init_func", 9) == VB.S_KURUCU
    assert f("__TEXT", "__init_offsets", 22) == VB.S_KURUCU
    assert f("__TEXT", "__unwind_info", 0) == VB.S_YUKLEYICI
    assert f("__LINKEDIT", "__x", 0) == VB.S_YUKLEYICI
    assert VB.TASINAN_SINIFLAR == {VB.S_SALT_OKUNUR, VB.S_RELRO, VB.S_YAZILABILIR, VB.S_SIFIR, VB.S_YUVA}


def test_c_adi_simge_tek_yer():
    assert VB.c_adi_simge("x", "macho") == "_x" and VB.c_adi_simge("x", "elf") == "x"
    assert VB.simge_c_adi("_x", "macho") == "x" and VB.simge_c_adi("_x", "elf") == "_x"
    assert VB.simge_c_adi("x", "macho") == "x"
    for ad in ("DAT_1", "_DAT_1", "a"):
        assert VB.simge_c_adi(VB.c_adi_simge(ad, "macho"), "macho") == ad


# ---------------------------------------------------------------- girdi yardımcıları
def test_kod_adlari_yorumlari_atar():
    metin = """
// 00107e04  adrp x2,0x120000  DAT_00999999
/* PTR_x_00888888 yorumda */
int f(void) { return DAT_00120168 + _DAT_00120168 + uRam0000000000120170 + FUN_00103f00(); }
"""
    assert VB.kod_adlari([metin, "int g = PTR_s_ab_0011f9c0;"]) == {
        "DAT_00120168": 0x120168, "_DAT_00120168": 0x120168, "uRam0000000000120170": 0x120170,
        "PTR_s_ab_0011f9c0": 0x11f9c0}
    assert VB.veri_adi_sinifi("DAT_12") is None and VB.veri_adi_sinifi("stderr") is None


def test_islev_adlari():
    fi = {"fonksiyonlar": [{"adres": "00105000", "ad": "main"}, {"adres": "00105010", "birim": "FUN_00105010"},
                           {"adres": "00105000", "ad": "ikinci"}, {"adres": "zz", "ad": "x"},
                           {"adres": "00105020", "ad": "a.b"}]}
    assert VB.islev_adlari(fi) == {0x105000: "main", 0x105010: "FUN_00105010"}


def test_zayif_okuyucular_yapay_baytlarda():
    # ELF: .dynsym (iki tanımsız: biri zayıf; bir tanımlı zayıf) + dizgi çizelgesi
    dizgi = b"\0w\0g\0d\0"
    sim = b"".join(struct.pack("<IBBHQQ", ad, bilgi, 0, shndx, 0, 0)
                   for ad, bilgi, shndx in ((1, (2 << 4) | 1, 0), (3, (1 << 4) | 1, 0), (5, (2 << 4) | 1, 7)))
    v = sim + dizgi
    basliklar = [(0, 11, 2, 0, 0, len(sim), 1, 0, 8, 24), (0, 3, 2, 0, len(sim), len(dizgi), 0, 0, 1, 0)]
    assert VB._elf_zayif(v, basliklar) == {"w"}
    # Mach-O: LC_DYLD_CHAINED_FIXUPS, içe aktarma biçimi 1 ve 3
    for bicim, kayit in ((1, lambda ofs, z: struct.pack("<I", (ofs << 9) | (z << 8) | 1)),
                         (3, lambda ofs, z: struct.pack("<Qq", (ofs << 32) | (z << 16) | 1, 0))):
        boy = len(kayit(0, 0))
        adlar = b"_w\0_s\0"
        yuk = struct.pack("<7I", 0, 0, 28, 28 + 2 * boy, 2, bicim, 0) + kayit(0, 1) + kayit(3, 0) + adlar
        v = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0) \
            + struct.pack("<IIII", 0x80000034, 16, 48, len(yuk)) + yuk
        assert VB._macho_zayif(v) == {"_w"}, bicim


# ---------------------------------------------------------------- parçalama, hedef, taşınan küme
def test_parcala_sinirlari():
    ik = _ikili()
    p = VB.parcala(ik.bolumler[1], ik.yuvalar)
    assert [(x.ofset, x.boy, x.yuva is not None) for x in p] == [
        (0, 8, False), (8, 8, True), (16, 8, True), (24, 8, False), (32, 8, True), (40, 8, False)]
    b = VB.Bolum(".data", 0x2000, 20, VB.S_YAZILABILIR, 8, bytes(20))
    yuvalar = {0x2000: VB.Yuva(0x2000, 0x1000, None), 0x2004: VB.Yuva(0x2004, 0x1000, None),
               0x200C: VB.Yuva(0x200C, 0x1000, None), 0x2010: VB.Yuva(0x2010, 0x1000, None)}
    # 0x2004 örtüşür; 0x200C tam sığar (son 8 bayt); 0x2010 bölümden taşar
    assert [(x.ofset, x.boy, x.yuva is not None) for x in VB.parcala(b, yuvalar)] == [
        (0, 8, True), (8, 4, False), (12, 8, True)]


def test_hedef_coz_sirasi():
    ik = _ikili()
    tas = VB.tasinan_bolumler(ik, GKV1_ADLAR)
    ithal: dict = {}
    h = VB.hedef_coz(ik.yuvalar[0x2008], ik, tas, GKV1_ISLEVLER, ithal)
    assert (h.tur, h.simge, h.ofset) == ("bolum", "kv_rodata_1000", 16)
    assert VB.hedef_coz(ik.yuvalar[0x2010], ik, tas, GKV1_ISLEVLER, ithal) == VB.Hedef("islev", "FUN_00005000", 0)
    h = VB.hedef_coz(ik.yuvalar[0x2020], ik, tas, GKV1_ISLEVLER, ithal)
    assert (h.tur, h.simge) == ("ithal", "kv_ithal_0") and ithal == {"dis_veri": "kv_ithal_0"}
    h = VB.hedef_coz(ik.yuvalar[0x3008], ik, tas, GKV1_ISLEVLER, ithal)          # bölümün tam sonu
    assert (h.tur, h.simge, h.ofset) == ("bolum", "kv_bss_4000", 64)
    # işlev başı bölüm içinden önce: aynı adres hem işlev başı hem taşınan bölüm içi
    assert VB.hedef_coz(VB.Yuva(1, 0x1004, None), ik, tas, {0x1004: "f"}, {}).tur == "islev"
    # içe aktarılan ad önce (adı işlevle aynı olsa da)
    assert VB.hedef_coz(VB.Yuva(1, None, "f", 3), ik, tas, {0x1004: "f"}, {}) == VB.Hedef("ithal", "kv_ithal_0", 3)
    assert VB.hedef_coz(VB.Yuva(1, 0x9000, None), ik, tas, GKV1_ISLEVLER, ithal).tur == "tasinmayan"


def test_tasinan_bolumler_yuva_kipi():
    ik = _ikili()
    assert set(VB.tasinan_bolumler(ik, GKV1_ADLAR, VB.YUVA_HEPSI)) == {".rodata", ".data", ".got", ".bss"}
    assert set(VB.tasinan_bolumler(ik, GKV1_ADLAR, VB.YUVA_BASVURULAN)) == {".rodata", ".data", ".bss"}
    assert ".got" in VB.tasinan_bolumler(ik, {**GKV1_ADLAR, "PTR_dis_islev_00003000": 0x3000})
    ik.yuvalar[0x2028] = VB.Yuva(0x2028, 0x3008, None)
    assert ".got" in VB.tasinan_bolumler(ik, GKV1_ADLAR)
    with pytest.raises(ValueError):
        VB.tasinan_bolumler(ik, GKV1_ADLAR, "olmayan")
    with pytest.raises(ValueError):
        VB.Secenekler(yuva_kipi="olmayan")
    with pytest.raises(ValueError):
        VB.Secenekler(dokum_takma_ad="olmayan")
    assert VB.Secenekler() == VB.Secenekler(VB.YUVA_BASVURULAN, VB.DOKUM_ADLI)


# ---------------------------------------------------------------- plan + kaynak
def test_kaynak_elf():
    pl = VB.plan_kur_ikili(_ikili(), GKV1_ADLAR, GKV1_ISLEVLER, None, VB.Secenekler(VB.YUVA_HEPSI))
    k = VB.kaynak(pl)
    assert k.splitlines()[0] == VB.KAYNAK_BASLIGI
    assert ".set DAT_00001004, kv_rodata_1000 + 4" in k
    assert ".set _DAT_00002018, kv_data_2000 + 24" in k
    assert ".set DAT_00004020, kv_bss_4000 + 32" in k
    assert ".alt_entry" not in k
    assert "__attribute__((aligned(16))) kv_bayt kv_bss_4000[64] = {0};" in k
    assert "__attribute__((aligned(8))) const struct kv_rodata_1000_t kv_rodata_1000 = {" in k
    assert "__attribute__((aligned(16))) struct kv_data_2000_t kv_data_2000 = {" in k
    assert '__asm__("dis_islev") __attribute__((weak))' in k and '__asm__("dis_veri");' in k
    assert "(const char *)&kv_rodata_1000 + 16" in k and "(const void *)FUN_00005000" in k
    assert "(const char *)&kv_bss_4000 + 64" in k
    assert "extern void FUN_00005000();" in k
    assert "} __attribute__((packed));" in k
    assert pl.sayaclar["hedef_sinifi"] == {"bolum": 2, "islev": 1, "ithal": 2}
    assert (pl.sayaclar["bayt"], pl.sayaclar["yuva"]) == (40 + 24, 5)


def test_kaynak_macho_onek_ve_alt_entry():
    k = VB.kaynak(VB.plan_kur_ikili(_ikili("macho"), GKV1_ADLAR, GKV1_ISLEVLER))
    assert ".globl _DAT_00001004\n" in k.replace('\\n"\n  "', "\n")
    assert ".alt_entry _DAT_00001004" in k
    assert ".set _DAT_00001004, _kv_TEXT___const_1000 + 4" in k
    assert ".set __DAT_00002018, _kv_DATA___data_2000 + 24" in k


def test_tasinmayan_hedef_bayt_ve_liste():
    ik = _ikili()
    ik.yuvalar[0x2028] = VB.Yuva(0x2028, 0x9000, None)
    pl = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER)
    assert pl.sayaclar["hedef_sinifi"]["tasinmayan"] == 1
    assert ("yuva_2028", "hedef_tasinmayan") in pl.tasinmayan
    assert "kv_bayt b5[8];" in VB.kaynak(pl)
    oz = VB.oz_denetim(pl)
    assert not oz["temiz"] and oz["hata"] == {"hedefi_cozulmeyen_yuva": 1}


def test_tasinan_bolum_disi_kod_adi_nedenli():
    ik = _ikili()
    ik.bolumler.append(VB.Bolum(".text", 0x6000, 32, VB.S_KOD, 4, bytes(32)))
    ik.bolumler.append(VB.Bolum(".init_array", 0x7000, 16, VB.S_KURUCU, 8, bytes(16)))
    adlar = {**GKV1_ADLAR, "DAT_00009000": 0x9000, "DAT_00006004": 0x6004, "DAT_00007000": 0x7000}
    pl = VB.plan_kur_ikili(ik, adlar, GKV1_ISLEVLER)
    assert ("DAT_00009000", "bolum_disi") in pl.tasinmayan
    assert ("DAT_00006004", "kod_bolumunde") in pl.tasinmayan
    assert ("DAT_00007000", "tasinmayan_bolumde:kurucu") in pl.tasinmayan
    assert pl.sayaclar["takma_ad"] == 4 and pl.sayaclar["kod_adi_tasinan_bolum_disi"] == 3
    assert pl.kapsam_disi["kod_bolumundeki_ad"] == 1
    assert pl.kapsam_disi["kurucu_dizisi"] == {"bolum": 1, "bayt": 16}


# ---------------------------------------------------------------- döküm takma adları (hüküm 4)
def test_dokum_takma_ad_kipleri_ve_suzgec():
    ik = _ikili()
    ik.yuvalar[0x2028] = VB.Yuva(0x2028, None, "ortak_ad")
    dokum = _dokum(("genel_sayac", 0x2004, 2),          # adlı, taşınan bölümde → takma ad
                   ("bos_kayit", 0x2006, 0),            # koddan başvurulmuyor → yok
                   ("dis_kayit", 0x9000, 1),            # taşınan bölüm dışı
                   ("DAT_00001008", 0x1008, 1),         # adresli ad: yalnız "hepsi" kipinde
                   ("DAT_00001004", 0x1004, 1),         # kodda aynı adres: zaten var
                   ("DAT_00002018", 0x2000, 1),         # kodda başka adreste → reddedilir
                   ("FUN_00005000", 0x2030, 1),         # işlev adıyla çakışma
                   ("ortak_ad", 0x2002, 1),             # içe aktarılan adla çakışma
                   ("a.b", 0x1010, 1),                  # C belirteci değil
                   ("son_ad", 0x4040, 1))               # sıfır bölümün tam sonu: takma ad
    pl = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, dokum)
    dok = {t.ad: (t.bolum, t.ofset) for t in pl.takma_adlar if t.kaynak == "dokum"}
    assert dok == {"genel_sayac": (".data", 4), "son_ad": (".bss", 64)}
    nedenler = dict(pl.tasinmayan)
    assert "DAT_00002018" not in nedenler            # "adli" kipinde adresli ad süzgeçte atlanır
    assert nedenler["FUN_00005000"] == "dokum:islev_adiyla_cakisma"
    assert nedenler["ortak_ad"] == "dokum:ithal_adiyla_cakisma"
    assert nedenler["a.b"] == "dokum:c_belirteci_degil"
    assert pl.sayaclar["dokum"] == {"adresli_ad_atlandi": 3, "takma_ad": 2, "tasinan_bolum_disi": 1}
    hepsi = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, dokum, VB.Secenekler(dokum_takma_ad=VB.DOKUM_HEPSI))
    assert {t.ad for t in hepsi.takma_adlar if t.kaynak == "dokum"} == {"genel_sayac", "son_ad", "DAT_00001008"}
    assert dict(hepsi.tasinmayan)["DAT_00002018"] == "dokum:kodda_baska_adreste"
    assert hepsi.sayaclar["dokum"]["zaten_var"] == 1
    yok = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, dokum, VB.Secenekler(dokum_takma_ad=VB.DOKUM_YOK))
    assert {t.kaynak for t in yok.takma_adlar} == {"kod"} and len(yok.takma_adlar) == 4
    assert ".set genel_sayac, kv_data_2000 + 4" in VB.kaynak(pl)


def test_dokum_ithal_cakismasi_macho_c_adiyla():
    ik = _ikili("macho")
    ik.yuvalar[0x2028] = VB.Yuva(0x2028, None, "_environ")
    pl = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, _dokum(("environ", 0x2004, 1), ("_environ", 0x2006, 1)))
    assert dict(pl.tasinmayan)["environ"] == "dokum:ithal_adiyla_cakisma"
    assert [t.ad for t in pl.takma_adlar if t.kaynak == "dokum"] == ["_environ"]


def test_dokum_adi_got_tasinma_kararini_degistirmez():
    ik = _ikili()
    pl = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, _dokum(("got_adi", 0x3000, 5)))
    assert ".got" not in {b.ad for b in pl.bolumler}
    assert pl.sayaclar["dokum"] == {"tasinan_bolum_disi": 1}


# ---------------------------------------------------------------- harita, belirlenimcilik
def test_harita_semasi_ve_belirlenimcilik():
    dokum = _dokum(("genel_sayac", 0x2004, 2))
    h1 = VB.harita(VB.plan_kur_ikili(_ikili(), GKV1_ADLAR, GKV1_ISLEVLER, dokum))
    h2 = VB.harita(VB.plan_kur_ikili(_ikili(), dict(reversed(list(GKV1_ADLAR.items()))), GKV1_ISLEVLER, dokum))
    assert json.dumps(h1, sort_keys=True) == json.dumps(h2, sort_keys=True)
    assert h1["sema"] == VB.SEMA == "karadul-veri-haritasi/1"
    assert h1["adlar"]["DAT_00002018"] == {"bolum": "kv_data_2000", "ofset": 24, "adres": "2018", "kaynak": "kod"}
    assert h1["adlar"]["genel_sayac"]["kaynak"] == "dokum"
    assert [(b["simge"], b["boy"], b["bayt"], b["yuva"]) for b in h1["bolumler"]] == [
        ("kv_rodata_1000", 40, 40, 0), ("kv_data_2000", 48, 24, 3), ("kv_bss_4000", 64, 0, 0)]
    assert h1["hedef_sinifi"] == {"bolum": 1, "islev": 1, "ithal": 1}
    assert h1["ithal"] == {"simge": 1, "zayif": 0}
    assert h1["secenekler"] == {"yuva_kipi": "basvurulan", "dokum_takma_ad": "adli"}
    k1 = VB.kaynak(VB.plan_kur_ikili(_ikili(), GKV1_ADLAR, GKV1_ISLEVLER, dokum))
    k2 = VB.kaynak(VB.plan_kur_ikili(_ikili(), dict(reversed(list(GKV1_ADLAR.items()))), GKV1_ISLEVLER, dokum))
    assert k1 == k2


def test_kapsam_disi_sayimlari():
    ik = _ikili()
    ik.bolumler += [VB.Bolum(".tbss", 0x8000, 8, VB.S_TLS, 8, b""),
                    VB.Bolum(".gopclntab", 0x8100, 32, VB.S_DIL, 8, bytes(32)),
                    VB.Bolum(".data2", 0x2030, 16, VB.S_YAZILABILIR, 8, bytes(16))]   # .data'ya bitişik
    ik.cozulemeyen = frozenset({0x2000})
    dokum = {"kayitlar": [{"ad": "s_a_00001010", "adres": "1010", "tur": "dizgi", "basvuru_sayisi": 1},
                          {"ad": "s_b_00001020", "adres": "1020", "tur": "dizgi", "basvuru_sayisi": 1}]}
    kd = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, dokum).kapsam_disi
    assert kd["is_parcacigi_yerel"] == {"bolum": 1, "bayt": 8}
    assert kd["dil_ust_verisi"] == {"bolum": 1, "bayt": 32}
    assert kd["bitisik_tasinan_bolum_cifti"] == 1
    assert kd["dizgi_iki_kopya_riski"] == 1           # 0x1010 bir yuvanın hedefi
    assert kd["cozulemeyen_yeniden_yerlestirme"] == 1
    assert kd["kayitsiz_ikili"] == 0
    bos = VB.Ikili("elf", 0, [VB.Bolum(".data", 0x10, 8, VB.S_YAZILABILIR, 8, bytes(8))], {})
    assert VB.plan_kur_ikili(bos, {}, {}).kapsam_disi["kayitsiz_ikili"] == 1


# ---------------------------------------------------------------- öz denetim
def _plan():
    return VB.plan_kur_ikili(_ikili(), GKV1_ADLAR, GKV1_ISLEVLER, _dokum(("genel_sayac", 0x2004, 2)),
                             VB.Secenekler(VB.YUVA_HEPSI))


def test_oz_denetim_temiz():
    oz = VB.oz_denetim(_plan())
    assert oz == {"temiz": True, "hata": {}, "bolum": 4, "bayt": 64, "yuva": 5, "takma_ad": 5}


def test_oz_denetim_bozuk_alanlari_yakalar():
    pl = _plan()
    ps = pl.parcalar[".data"]
    pl.parcalar[".data"] = ps[:-1]                                  # son bayt koşusu düştü
    assert VB.oz_denetim(pl)["hata"] == {"alan_boyu_toplami": 1, "yazilmayan_bayt": 1}
    pl = _plan()
    ps = pl.parcalar[".data"]
    pl.parcalar[".data"] = [ps[0], dataclasses.replace(ps[1], ofset=4)] + ps[2:]   # örtüşme + boşluk
    h = VB.oz_denetim(pl)["hata"]
    assert h["ortusen_alan"] == 1 and h["yazilmayan_bayt"] >= 1
    pl = _plan()
    ps = pl.parcalar[".data"]
    pl.parcalar[".data"] = [ps[0], VB.Parca(8, 8)] + ps[2:]        # yuva bayt koşusuna dönmüş
    assert VB.oz_denetim(pl)["hata"] == {"eksik_yuva_alani": 1}
    pl = _plan()
    pl.parcalar[".rodata"] = [VB.Parca(0, 40), VB.Parca(40, 8)]     # bölümden taşan alan
    h = VB.oz_denetim(pl)["hata"]
    assert h["alan_sinir_disi"] == 1 and h["alan_boyu_toplami"] == 1


def test_oz_denetim_bozuk_hedef_ve_takma_adi_yakalar():
    pl = _plan()
    ps = pl.parcalar[".data"]
    pl.parcalar[".data"] = [ps[0], dataclasses.replace(ps[1], hedef=VB.Hedef("bolum", "kv_rodata_1000", 17))] + ps[2:]
    assert VB.oz_denetim(pl)["hata"] == {"hedef_tutarsiz": 1}
    pl = _plan()
    ps = pl.parcalar[".data"]
    pl.parcalar[".data"] = ps[:2] + [dataclasses.replace(ps[2], hedef=VB.Hedef("islev", "baska", 0))] + ps[3:]
    assert VB.oz_denetim(pl)["hata"] == {"hedef_tutarsiz": 1}
    pl = _plan()
    t = pl.takma_adlar[0]
    pl.takma_adlar[0] = dataclasses.replace(t, ofset=t.ofset + 100)
    assert VB.oz_denetim(pl)["hata"] == {"takma_ad_ofseti_sinir_disi": 1}
    pl = _plan()
    pl.takma_adlar[0] = dataclasses.replace(pl.takma_adlar[0], ofset=pl.takma_adlar[0].ofset + 1)
    assert VB.oz_denetim(pl)["hata"] == {"takma_ad_adresi_tutarsiz": 1}
    pl = _plan()
    pl.takma_adlar.append(pl.takma_adlar[0])
    assert VB.oz_denetim(pl)["hata"] == {"takma_ad_iki_kez": 1}
    pl = _plan()
    b = pl.bolumler[0]
    pl.bolumler[0] = dataclasses.replace(b, icerik=b"\xff" + b.icerik[1:])
    assert VB.oz_denetim(pl)["hata"] == {"bolum_ozgunle_farkli": 1}


# ---------------------------------------------------------------- saflık (durağan)
def test_modul_saf():
    metin = (DEPO / "karadul/reconstruction/gerikurma/veri_birimi.py").read_text(encoding="utf-8")
    kod = "\n".join(s for s in metin.splitlines() if not s.lstrip().startswith("#"))
    for yasak in ("import lief", "subprocess", "os.system", "Popen", "write_text", "write_bytes",
                  "open(", "pyghidra", "import os"):
        assert yasak not in kod, yasak


# ---------------------------------------------------------------- bütünleşik: derle → bağımsız okuyucu
def _derle(tmp_path: Path, kaynak: str, bicim: str) -> Path:
    V = _yoklama()
    (tmp_path / "kv.c").write_text(kaynak, encoding="utf-8")
    r = V.derle(tmp_path / "kv.c", tmp_path / "kv.o", bicim)
    assert r.returncode == 0, r.stderr
    return tmp_path / "kv.o"


def _yoklama_ikilisi(ik: VB.Ikili):
    V = _yoklama()
    bol = [V.Bolum(b.ad, b.adres, b.boy, b.sinif, b.hiza, b.icerik) for b in ik.bolumler]
    yuv = {a: V.Yuva(a, "t", y.hedef, y.simge, y.ek, "", y.zayif) for a, y in ik.yuvalar.items()}
    return V.Ikili(ik.bicim, ik.fark, bol, yuv)


@clang_gerek
@pytest.mark.parametrize("bicim", ["elf", "macho"])
def test_butunlesik_derle_ve_dogrula(tmp_path, bicim):
    V = _yoklama()
    ik = _ikili(bicim)
    dokum = _dokum(("genel_sayac", 0x2004, 2), ("son_ad", 0x4040, 1))
    pl = VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER, dokum, VB.Secenekler(VB.YUVA_HEPSI))
    nesne = _derle(tmp_path, VB.kaynak(pl), bicim)
    tum = {t.ad: t.adres for t in pl.takma_adlar}
    s = V.dogrula_elf(_yoklama_ikilisi(ik), tum, GKV1_ISLEVLER, nesne, V.YUVA_HEPSI)
    assert (s["bayt"], s["bayt_esit"]) == (64, 64)
    assert (s["yuva"], s["yuva_esit"], s["yuva_farki"]) == (5, 5, {})
    assert (s["takma_ad"], s["takma_ad_esit"]) == (6, 6)
    nm = V.dogrula_nm(_yoklama_ikilisi(ik), tum, nesne, V.YUVA_HEPSI)
    assert (nm["takma_ad"], nm["takma_ad_esit"], nm["takma_ad_nesnede_yok"]) == (6, 6, 0)


@clang_gerek
def test_butunlesik_bozuk_ozgunu_dogrulayici_gorur(tmp_path):
    V = _yoklama()
    ik = _ikili()
    nesne = _derle(tmp_path, VB.kaynak(VB.plan_kur_ikili(ik, GKV1_ADLAR, GKV1_ISLEVLER)), "elf")
    bozuk = _yoklama_ikilisi(ik)
    b = bozuk.bolumler[0]
    bozuk.bolumler[0] = V.Bolum(b.ad, b.adres, b.boy, b.sinif, b.hiza, b"\xff" + b.icerik[1:])
    bozuk.yuvalar[0x2008] = V.Yuva(0x2008, "t", 0x1018, None)
    s = V.dogrula_elf(bozuk, GKV1_ADLAR, GKV1_ISLEVLER, nesne, V.YUVA_BASVURULAN)
    assert s["bayt_esit"] == s["bayt"] - 1 and s["yuva_farki"] == {"hedef_farkli": 1}


# ---------------------------------------------------------------- gerçek ikili (ölçüm kökü varsa)
def _gercek(anahtar: str):
    alan = sorted(glob.glob(str(S8 / anahtar / "ws/workspaces/*/*")))
    if not alan:
        return None
    ham = [p for p in (Path(alan[-1]) / "raw").iterdir() if p.suffix != ".json"]
    return (ham[0], Path(alan[-1]) / "static", S8 / anahtar / "out/src") if len(ham) == 1 else None


@pytest.mark.skipif(not _lief_var(), reason="lief yok")
@pytest.mark.parametrize("anahtar", ["debian/coreutils/cat", "mac/tmux"])
def test_gercek_ikili_okuyucu_ve_kaynak_yoklamayla_ayni(anahtar):
    g = _gercek(anahtar)
    if g is None:
        pytest.skip(f"ölçüm kökü yok: {S8 / anahtar}")
    V = _yoklama()
    ikili, statik, proje = g
    ik = VB.ikili_oku(ikili.read_bytes(), str(ikili))
    il = V.ikili_oku(ikili)
    assert [(b.ad, b.adres, b.boy, b.sinif, b.hiza, b.icerik) for b in ik.bolumler] == \
           [(b.ad, b.adres, b.boy, b.sinif, b.hiza, b.icerik) for b in il.bolumler]
    assert {a: (y.hedef, y.simge, y.ek if y.simge else 0) for a, y in ik.yuvalar.items()} == \
           {a: (y.hedef, y.simge, y.ek if y.simge else 0) for a, y in il.yuvalar.items()}
    metinler = [c.read_text(encoding="utf-8", errors="replace") for c in sorted((proje / "src").rglob("*.c"))]
    adlar = VB.kod_adlari(metinler)
    islevler = VB.islev_adlari(json.loads((proje / "function_index.json").read_text(encoding="utf-8")))
    dokum = json.loads((statik / "ghidra_data.json").read_text(encoding="utf-8"))
    yok = VB.plan_kur_ikili(ik, adlar, islevler, dokum, VB.Secenekler(dokum_takma_ad=VB.DOKUM_YOK))
    k_l, _r = V.veri_birimi_uret(il, adlar, islevler, V.YUVA_BASVURULAN)
    assert VB.kaynak(yok).split("\n", 1)[1] == k_l.split("\n", 1)[1]
    pl = VB.plan_kur_ikili(ik, adlar, islevler, dokum)
    oz = VB.oz_denetim(pl)
    assert oz["temiz"], oz["hata"]
    assert pl.sayaclar["takma_ad_dokum"] > 0 and pl.sayaclar["hedef_sinifi"].get("tasinmayan", 0) == 0
    assert re.search(r"\.set \S+, \S+ \+ \d+", VB.kaynak(pl))
