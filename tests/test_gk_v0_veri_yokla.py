"""GK-V0 — ``scripts/arge/gerikurma/veri_tasima_yokla.py``'nin saf kısımları (ürün dışı yoklama).

Özgün ikili okunmaz: ``Ikili`` nesneleri elle kurulur (test altyapısı). Bütünleşik testler kendi
ürettiğimiz C'yi ``clang -c`` ile nesneye derler; hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import collections
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

DEPO = Path(__file__).resolve().parents[1]


def _yukle():
    ad = "gkv0_veri_tasima_yokla_test"
    if ad in sys.modules:
        return sys.modules[ad]
    spec = importlib.util.spec_from_file_location(ad, DEPO / "scripts/arge/gerikurma/veri_tasima_yokla.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


V = _yukle()


def _ikili(bicim: str = "elf") -> "V.Ikili":
    """Dört bölümlü yapay ikili: salt okunur, yazılabilir (iki yuvalı), yuva bölümü, sıfır."""
    ro = bytes(range(40))
    veri = bytearray(48)
    veri[0:4] = b"\x01\x02\x03\x04"
    veri[24:28] = b"\xaa\xbb\xcc\xdd"
    adlar = ({"ro": ".rodata", "da": ".data", "got": ".got", "bss": ".bss"} if bicim == "elf" else
             {"ro": "__TEXT,__const", "da": "__DATA,__data", "got": "__DATA_CONST,__got", "bss": "__DATA,__bss"})
    bolumler = [
        V.Bolum(adlar["ro"], 0x1000, 40, V.S_SALT_OKUNUR, 8, ro),
        V.Bolum(adlar["da"], 0x2000, 48, V.S_YAZILABILIR, 16, bytes(veri)),
        V.Bolum(adlar["got"], 0x3000, 16, V.S_YUVA, 8, bytes(16)),
        V.Bolum(adlar["bss"], 0x4000, 64, V.S_SIFIR, 16, b""),
    ]
    yuvalar = {
        0x2008: V.Yuva(0x2008, "X_RELATIVE", 0x1010, None),            # veri → salt okunur + 16
        0x2010: V.Yuva(0x2010, "X_RELATIVE", 0x5000, None),            # veri → işlev başı
        0x2020: V.Yuva(0x2020, "X_GLOB_DAT", None, "dis_veri", 0, "OBJECT"),
        0x3000: V.Yuva(0x3000, "X_GLOB_DAT", None, "dis_islev", 0, "FUNC", True),
        0x3008: V.Yuva(0x3008, "X_RELATIVE", 0x4000 + 64, None),       # yuva → sıfır bölümün bir-sonrası
    }
    return V.Ikili(bicim, 0, bolumler, yuvalar)


GKV0_ADLAR = {"DAT_00001004": 0x1004, "DAT_00002018": 0x2018, "_DAT_00002018": 0x2018, "DAT_00004020": 0x4020}
GKV0_ISLEVLER = {0x5000: "FUN_00005000"}


# ---------------------------------------------------------------- sınıflama
def test_elf_bolum_sinifi():
    f = V.elf_bolum_sinifi
    assert f(".rodata", "TYPE.PROGBITS", ["FLAGS.ALLOC"]) == V.S_SALT_OKUNUR
    assert f(".data", "TYPE.PROGBITS", ["FLAGS.WRITE", "FLAGS.ALLOC"]) == V.S_YAZILABILIR
    assert f(".data.rel.ro", "TYPE.PROGBITS", ["FLAGS.WRITE", "FLAGS.ALLOC"]) == V.S_RELRO
    assert f(".bss", "TYPE.NOBITS", ["FLAGS.WRITE", "FLAGS.ALLOC"]) == V.S_SIFIR
    assert f(".tbss", "TYPE.NOBITS", ["FLAGS.WRITE", "FLAGS.ALLOC", "FLAGS.TLS"]) == V.S_TLS
    assert f(".got", "TYPE.PROGBITS", ["FLAGS.WRITE", "FLAGS.ALLOC"]) == V.S_YUVA
    assert f(".init_array", "TYPE.INIT_ARRAY", ["FLAGS.WRITE", "FLAGS.ALLOC"]) == V.S_KURUCU
    assert f(".text", "TYPE.PROGBITS", ["FLAGS.ALLOC", "FLAGS.EXECINSTR"]) == V.S_KOD
    assert f(".eh_frame", "TYPE.PROGBITS", ["FLAGS.ALLOC"]) == V.S_YUKLEYICI
    assert f(".dynsym", "TYPE.DYNSYM", ["FLAGS.ALLOC"]) == V.S_YUKLEYICI
    assert f(".gopclntab", "TYPE.PROGBITS", ["FLAGS.ALLOC"]) == V.S_DIL


def test_macho_bolum_sinifi():
    f = V.macho_bolum_sinifi
    assert f("__TEXT", "__cstring", "TYPE.CSTRING_LITERALS") == V.S_SALT_OKUNUR
    assert f("__TEXT", "__const", "TYPE.REGULAR") == V.S_SALT_OKUNUR
    assert f("__TEXT", "__text", "TYPE.REGULAR") == V.S_KOD
    assert f("__TEXT", "__stubs", "TYPE.SYMBOL_STUBS") == V.S_KOD
    assert f("__DATA_CONST", "__const", "TYPE.REGULAR") == V.S_RELRO
    assert f("__DATA_CONST", "__got", "TYPE.NON_LAZY_SYMBOL_POINTERS") == V.S_YUVA
    assert f("__DATA", "__data", "TYPE.REGULAR") == V.S_YAZILABILIR
    assert f("__DATA", "__bss", "TYPE.ZEROFILL") == V.S_SIFIR
    assert f("__DATA", "__objc_selrefs", "TYPE.LITERAL_POINTERS") == V.S_DIL
    assert f("__DATA", "__thread_vars", "TYPE.THREAD_LOCAL_VARIABLES") == V.S_TLS
    assert f("__DATA", "__mod_init_func", "TYPE.MOD_INIT_FUNC_POINTERS") == V.S_KURUCU
    assert f("__TEXT", "__unwind_info", "TYPE.REGULAR") == V.S_YUKLEYICI


def test_veri_adi_sinifi():
    f = V.veri_adi_sinifi
    assert f("DAT_00120168") == ("DAT", 0x120168, False)
    assert f("_DAT_00120168") == ("DAT", 0x120168, True)
    assert f("PTR_s_number_nonblank_0011f9c0") == ("PTR", 0x11f9c0, False)
    assert f("PTR__environ_1000f0b78") == ("PTR", 0x1000f0b78, False)
    assert f("UNK_1000d1f7e") == ("UNK", 0x1000d1f7e, False)
    assert f("uRam0000000000120168") == ("Ram", 0x120168, False)
    assert f("s__1000c8fb4") == ("s", 0x1000c8fb4, False)
    assert f("FUN_00103f00") is None
    assert f("LAB_00107958") is None
    assert f("stderr") is None
    assert f("DAT_12") is None


def test_metni_tara_yorumlari_atar_ve_isaretci_sabitini_sayar():
    metin = """
// 00107e04  adrp x2,0x120000
/* DAT_00999999 yorumda */
int f(void) {
  if (p < (uint64_t *)0x120011) return DAT_00120168 + _DAT_00120168 + DAT_00120168;
  return x & 0x100000;
}
"""
    adlar, sabitler, isaretci = V.metni_tara(metin)
    assert adlar == collections.Counter({"DAT_00120168": 2, "_DAT_00120168": 1})
    assert sabitler == collections.Counter({0x120011: 1, 0x100000: 1})
    assert isaretci == collections.Counter({0x120011: 1})


def test_kapsam_sonu():
    assert V.kapsam_sonu(10, [0, 10, 24, 40], 64) == 24
    assert V.kapsam_sonu(40, [0, 10, 24, 40], 64) == 64
    assert V.kapsam_sonu(10, [0, 10, 100], 64) == 64


# ---------------------------------------------------------------- parçalama ve hedef
def test_parcala_bayt_kosusu_ve_yuva():
    ik = _ikili()
    p = V.parcala(ik.bolumler[1], ik.yuvalar)
    assert [(x.ofset, x.boy, x.yuva is not None) for x in p] == [
        (0, 8, False), (8, 8, True), (16, 8, True), (24, 8, False), (32, 8, True), (40, 8, False)]
    assert sum(x.boy for x in p) == 48


def test_parcala_ortusen_ve_tasan_yuva_bayt_kalir():
    b = V.Bolum(".data", 0x2000, 20, V.S_YAZILABILIR, 8, bytes(20))
    yuvalar = {0x2000: V.Yuva(0x2000, "t", 0x1000, None), 0x2004: V.Yuva(0x2004, "t", 0x1000, None),
               0x2010: V.Yuva(0x2010, "t", 0x1000, None)}  # 0x2004 örtüşür, 0x2010 bölümden taşar
    p = V.parcala(b, yuvalar)
    assert [(x.ofset, x.boy, x.yuva is not None) for x in p] == [(0, 8, True), (8, 12, False)]


def test_hedef_coz_dort_sinif_ve_bir_sonrasi():
    ik = _ikili()
    tas = V.tasinan_bolumler(ik, GKV0_ADLAR)
    ithal: dict = {}
    h = V.hedef_coz(ik.yuvalar[0x2008], ik, tas, GKV0_ISLEVLER, ithal)
    assert (h.tur, h.simge, h.ofset) == ("bolum", "kv_rodata_1000", 16)
    assert V.hedef_coz(ik.yuvalar[0x2010], ik, tas, GKV0_ISLEVLER, ithal).tur == "islev"
    h = V.hedef_coz(ik.yuvalar[0x2020], ik, tas, GKV0_ISLEVLER, ithal)
    assert (h.tur, h.simge) == ("ithal", "kv_ithal_0") and ithal == {"dis_veri": "kv_ithal_0"}
    h = V.hedef_coz(ik.yuvalar[0x3008], ik, tas, GKV0_ISLEVLER, ithal)          # bölümün tam sonu
    assert (h.tur, h.simge, h.ofset) == ("bolum", "kv_bss_4000", 64)
    disari = V.Yuva(0x2028, "t", 0x9000, None)
    assert V.hedef_coz(disari, ik, tas, GKV0_ISLEVLER, ithal).tur == "tasinmayan"


def test_tasinan_bolumler_yuva_kipi():
    ik = _ikili()
    assert set(V.tasinan_bolumler(ik, GKV0_ADLAR, V.YUVA_HEPSI)) == {".rodata", ".data", ".got", ".bss"}
    # koddan ad yok, başka bölümden gösteren yuva yok → yuva bölümü taşınmaz
    assert set(V.tasinan_bolumler(ik, GKV0_ADLAR, V.YUVA_BASVURULAN)) == {".rodata", ".data", ".bss"}
    # koddaki ad yuva bölümüne düşüyorsa taşınır
    assert ".got" in V.tasinan_bolumler(ik, {**GKV0_ADLAR, "PTR_dis_islev_00003000": 0x3000}, V.YUVA_BASVURULAN)
    # taşınan bir bölümdeki yuva onu gösteriyorsa taşınır
    ik.yuvalar[0x2028] = V.Yuva(0x2028, "t", 0x3008, None)
    assert ".got" in V.tasinan_bolumler(ik, GKV0_ADLAR, V.YUVA_BASVURULAN)
    with pytest.raises(ValueError):
        V.tasinan_bolumler(ik, GKV0_ADLAR, "olmayan")


# ---------------------------------------------------------------- üretim
def test_veri_birimi_uret_belirlenimci_ve_sayimli():
    ik = _ikili()
    k1, r1 = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    k2, r2 = V.veri_birimi_uret(_ikili(), dict(reversed(list(GKV0_ADLAR.items()))), GKV0_ISLEVLER)
    assert k1 == k2 and r1 == r2
    assert r1["takma_ad"] == 4 and r1["tasinan_bolum_disi_ad"] == 0
    assert r1["yuva_hedefi"] == {"bolum": 2, "islev": 1, "ithal": 2}
    assert r1["ithal_simge"] == 2 and r1["tasinmayan_hedefli_yuva"] == 0
    assert [b["yuva"] for b in r1["bolum"]] == [0, 3, 2, 0]
    assert [b["bayt"] for b in r1["bolum"]] == [40, 24, 0, 0]
    assert ".set DAT_00001004, kv_rodata_1000 + 4" in k1
    assert ".set _DAT_00002018, kv_data_2000 + 24" in k1
    assert "kv_bayt kv_bss_4000[64] = {0};" in k1            # açık ilk değer (Mach-O ortak simge tuzağı)
    assert '__asm__("dis_islev") __attribute__((weak))' in k1
    assert "(const char *)&kv_rodata_1000 + 16" in k1 and "(const void *)FUN_00005000" in k1


def test_veri_birimi_uret_macho_onek_ve_alt_entry():
    k, _r = V.veri_birimi_uret(_ikili("macho"), GKV0_ADLAR, GKV0_ISLEVLER)
    assert ".alt_entry _DAT_00001004" in k
    assert ".set _DAT_00001004, _kv_TEXT___const_1000 + 4" in k
    assert ".set __DAT_00002018, _kv_DATA___data_2000 + 24" in k
    assert V.c_adi_simge("x", "macho") == "_x" and V.c_adi_simge("x", "elf") == "x"


def test_tasinmayan_hedefli_yuva_bayt_olarak_kalir():
    ik = _ikili()
    ik.yuvalar[0x2028] = V.Yuva(0x2028, "t", 0x9000, None)
    _k, r = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    assert r["tasinmayan_hedefli_yuva"] == 1
    assert r["yuva_hedefi"]["tasinmayan"] == 1


def test_bolum_disi_ad_takma_ad_almaz():
    _k, r = V.veri_birimi_uret(_ikili(), {**GKV0_ADLAR, "DAT_00009000": 0x9000}, GKV0_ISLEVLER)
    assert r["takma_ad"] == 4 and r["tasinan_bolum_disi_ad"] == 1


# ---------------------------------------------------------------- karşılaştırma yardımcıları
def test_bayt_karsilastir_yuvayi_maskeler():
    ozgun = bytes(range(32))
    aday = bytearray(ozgun)
    aday[8:16] = b"\0" * 8          # yuva: fark sayılmaz
    aday[20] ^= 0xFF                # gerçek fark
    r = V.bayt_karsilastir(ozgun, bytes(aday), [8])
    assert r == {"bayt": 24, "esit": 23, "boy_esit": True}
    assert V.bayt_karsilastir(ozgun, ozgun[:30], [])["esit"] == 30


def test_nm_ayristir():
    metin = "kv_a D 10 8\nDAT_1 D 14 0\nmemcpy U\nzayif w\n_x T 0 4\n"
    tanimli, tanimsiz = V.nm_ayristir(metin)
    assert tanimli == {"kv_a": ("D", 0x10), "DAT_1": ("D", 0x14), "_x": ("T", 0)}
    assert tanimsiz == {"memcpy", "zayif"}


def test_baglama_say_once_sonra():
    birimler = {"a.o": ({"f": ("T", 0)}, {"DAT_00120168", "memcpy", "g"}),
                "b.o": ({"g": ("T", 0)}, {"PTR_x_0011f9c0", "DAT_00120168"})}
    once = V.baglama_say(birimler, None)
    assert once == {"cozulmeyen": 3, "cozulmeyen_veri_adi": 2, "cozulmeyen_diger": 1}
    veri = ({"DAT_00120168": ("D", 0), "PTR_x_0011f9c0": ("D", 8)}, {"h", "memcpy"})
    sonra = V.baglama_say(birimler, veri)
    assert sonra == {"cozulmeyen": 2, "cozulmeyen_veri_adi": 0, "cozulmeyen_diger": 2}
    macho = {"a.o": ({}, {"_DAT_100001000", "__DAT_100001000", "_free"})}
    assert V.baglama_say(macho, None, macho=True)["cozulmeyen_veri_adi"] == 2


def test_otool_r_ayristir():
    metin = """a.o:
Relocation information (__DATA,__data) 2 entries
address  pcrel length extern type    scattered symbolnum/value
0001cad0 False ?( 3)  True   UNSIGND False     _kv_x
00000010 False quad   False  UNSIGND False     2 (__DATA,__data)
"""
    r = V.otool_r_ayristir(metin)
    assert r[0] == ("__DATA,__data", 0x1cad0, "UNSIGND", True, "_kv_x")
    assert len(r) == 1 or r[1][0] == "__DATA,__data"


def test_sezgi_olc_yapay_ikilide():
    r = V.sezgi_olc(_ikili())
    # program içi gerçek yuva: 0x2008 ve 0x2010 (yazılabilir bölümde); yuva bölümü sayıma girmez
    assert r["gercek_program_ici_yuva"] == 2
    assert r["sezgi_dogru"] == 0 and r["sezgi_kacan"] == 2   # dosya sözcükleri sıfır: sezgi göremez


# ---------------------------------------------------------------- bütünleşik: üret → derle → doğrula
@pytest.mark.skipif(shutil.which(V.BY.CLANG) is None and not Path(V.BY.CLANG).exists(), reason="clang yok")
def test_butunlesik_elf_uret_derle_dogrula(tmp_path):
    ik = _ikili()
    kaynak, _r = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    (tmp_path / "kv.c").write_text(kaynak, encoding="utf-8")
    r = V.derle(tmp_path / "kv.c", tmp_path / "kv.o", "elf")
    assert r.returncode == 0, r.stderr
    s = V.dogrula_elf(ik, GKV0_ADLAR, GKV0_ISLEVLER, tmp_path / "kv.o")
    assert (s["bayt"], s["bayt_esit"]) == (40 + 24, 40 + 24)
    assert (s["yuva"], s["yuva_esit"], s["yuva_farki"]) == (5, 5, {})
    assert (s["takma_ad"], s["takma_ad_esit"]) == (4, 4)
    assert s["bolum_nesnesi"] == 4
    sifir = [b for b in s["bolum"] if b["sinif"] == V.S_SIFIR][0]
    assert sifir["sifir_bolumde"] and sifir["boy_esit"]
    assert all(b["hiza_tutuyor"] for b in s["bolum"])
    nm = V.dogrula_nm(ik, GKV0_ADLAR, tmp_path / "kv.o")
    assert (nm["takma_ad"], nm["takma_ad_esit"]) == (4, 4)


@pytest.mark.skipif(shutil.which(V.BY.CLANG) is None and not Path(V.BY.CLANG).exists(), reason="clang yok")
def test_butunlesik_dogrulayici_bozuk_bayti_ve_yuvayi_yakalar(tmp_path):
    ik = _ikili()
    kaynak, _r = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    (tmp_path / "kv.c").write_text(kaynak, encoding="utf-8")
    assert V.derle(tmp_path / "kv.c", tmp_path / "kv.o", "elf").returncode == 0
    # özgün tarafı değiştir: bir bayt ve bir yuva hedefi farklı olsun → doğrulayıcı görmeli
    bozuk = _ikili()
    b = bozuk.bolumler[0]
    bozuk.bolumler[0] = V.Bolum(b.ad, b.adres, b.boy, b.sinif, b.hiza, b"\xff" + b.icerik[1:])
    bozuk.yuvalar[0x2008] = V.Yuva(0x2008, "X_RELATIVE", 0x1018, None)
    s = V.dogrula_elf(bozuk, {**GKV0_ADLAR, "DAT_00001008": 0x1008}, GKV0_ISLEVLER, tmp_path / "kv.o")
    assert s["bayt_esit"] == s["bayt"] - 1
    assert s["yuva_esit"] == s["yuva"] - 1 and s["yuva_farki"] == {"hedef_farkli": 1}
    assert s["takma_ad_nesnede_yok"] == 1


@pytest.mark.skipif(shutil.which(V.BY.CLANG) is None and not Path(V.BY.CLANG).exists(), reason="clang yok")
def test_butunlesik_macho_takma_ad_sifir_bolumde_tanimli(tmp_path):
    ik = _ikili("macho")
    kaynak, _r = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    (tmp_path / "kv.c").write_text(kaynak, encoding="utf-8")
    r = V.derle(tmp_path / "kv.c", tmp_path / "kv.o", "macho")
    assert r.returncode == 0, r.stderr
    nm = V.dogrula_nm(ik, GKV0_ADLAR, tmp_path / "kv.o")
    assert (nm["takma_ad"], nm["takma_ad_esit"], nm["takma_ad_nesnede_yok"]) == (4, 4, 0)
    s = V.dogrula_elf(ik, GKV0_ADLAR, GKV0_ISLEVLER, tmp_path / "kv.o")
    assert (s["yuva"], s["yuva_esit"]) == (5, 5)
    assert s["bayt"] == s["bayt_esit"] == 64


@pytest.mark.skipif(shutil.which(V.BY.CLANG) is None and not Path(V.BY.CLANG).exists(), reason="clang yok")
def test_butunlesik_tasinmayan_hedefli_yuva_bayt_olarak_dogrulanir(tmp_path):
    ik = _ikili()
    b = ik.bolumler[1]
    icerik = bytearray(b.icerik)
    icerik[40:48] = (0x9000).to_bytes(8, "little")          # dosyadaki sözcük: taşınmayan hedefin adresi
    ik.bolumler[1] = V.Bolum(b.ad, b.adres, b.boy, b.sinif, b.hiza, bytes(icerik))
    ik.yuvalar[0x2028] = V.Yuva(0x2028, "t", 0x9000, None)
    kaynak, _r = V.veri_birimi_uret(ik, GKV0_ADLAR, GKV0_ISLEVLER)
    (tmp_path / "kv.c").write_text(kaynak, encoding="utf-8")
    assert V.derle(tmp_path / "kv.c", tmp_path / "kv.o", "elf").returncode == 0
    s = V.dogrula_elf(ik, GKV0_ADLAR, GKV0_ISLEVLER, tmp_path / "kv.o")
    assert s["yuva_farki"] == {"tasinmayan_hedef": 1}       # bayt eşit: "bayti_farkli" yok
    assert s["yuva_esit"] == s["yuva"] - 1
    # özgün tarafta o sözcük başka olsaydı doğrulayıcı görmeliydi
    icerik[40] ^= 0xFF
    ik.bolumler[1] = V.Bolum(b.ad, b.adres, b.boy, b.sinif, b.hiza, bytes(icerik))
    s = V.dogrula_elf(ik, GKV0_ADLAR, GKV0_ISLEVLER, tmp_path / "kv.o")
    assert s["yuva_farki"] == {"tasinmayan_hedef": 1, "tasinmayan_hedef_bayti_farkli": 1}


def test_betik_surec_baslatan_cagrilar_sinirli():
    """Durağan sınama: betikte süreç başlatan çağrıların ilk argümanı yalnız derleyici, nm, otool, uptime."""
    metin = (DEPO / "scripts/arge/gerikurma/veri_tasima_yokla.py").read_text(encoding="utf-8")
    import re
    cagri = re.findall(r"subprocess\.run\(\[([^,\]]+)", metin)
    assert cagri and set(cagri) <= {"BY.NM", "BY.CLANG", "OTOOL", '"uptime"'}
    assert "os.system" not in metin and "Popen" not in metin
