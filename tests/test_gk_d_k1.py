"""GK-D — K1 karşılaştırıcısı (``bayt_eş``, ``komut_eş``), mutasyon işleçleri ve ölçüm yardımcıları.

Yapay testler elle kurulmuş AArch64 sözcükleriyle çalışır (derleyici gerekmez).
``TestDerleyiciyle`` sınıfı gerçek nesne dosyası üretir (``/usr/bin/clang -c``);
hiçbir çıktı çalıştırılmaz. clang yoksa o sınıf atlanır.
"""
from __future__ import annotations

import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import karsilastir_komut as kk

KOK = Path(__file__).resolve().parents[1]
CLANG = Path("/usr/bin/clang")


def _betik(ad: str):
    yol = KOK / "scripts" / "arge" / "gerikurma" / f"{ad}.py"
    spec = importlib.util.spec_from_file_location(f"gk_d_{ad}", yol)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


mutasyon_c = _betik("mutasyon_c")
k1_olc = _betik("k1_olc")
cift_kumesi = _betik("cift_kumesi")

# AArch64 sözcükleri
ADD_X9 = 0x8B010009      # add x9, x0, x1
ADD_X10 = 0x8B01000A     # add x10, x0, x1
ADD_X11 = 0x8B01000B
ADD_X19 = 0x8B010013
ADD_X20 = 0x8B010014
MOV_X0_X9 = 0xAA0903E0   # mov x0, x9
MOV_X0_X10 = 0xAA0A03E0
MOV_X0_X11 = 0xAA0B03E0
MOV_X1_X9 = 0xAA0903E1
RET = 0xD65F03C0
BL = 0x94000000
B = 0x14000000
ADRP_X8 = 0x90000008
ADD_X8_0 = 0x91000108
FADD_D16 = 0x1E612810    # fadd d16, d0, d1
FADD_D17 = 0x1E612811
FMOV_D0_D16 = 0x1E604200
FMOV_D0_D17 = 0x1E604220

METIN = {
    ADD_X9: "add\tx9, x0, x1", ADD_X10: "add\tx10, x0, x1", ADD_X11: "add\tx11, x0, x1",
    ADD_X19: "add\tx19, x0, x1", ADD_X20: "add\tx20, x0, x1",
    MOV_X0_X9: "mov\tx0, x9", MOV_X0_X10: "mov\tx0, x10", MOV_X0_X11: "mov\tx0, x11", MOV_X1_X9: "mov\tx1, x9",
    RET: "ret", BL: "bl\t0x0 <_f>", B: "b\t0x0 <_f>",
    FADD_D16: "fadd\td16, d0, d1", FADD_D17: "fadd\td17, d0, d1",
    FMOV_D0_D16: "fmov\td0, d16", FMOV_D0_D17: "fmov\td0, d17",
}


def goruntu(sozcukler, basvurular=(), metinler=None, ad="_f", adres=0):
    bayt = b"".join(struct.pack("<I", w) for w in sozcukler)
    if metinler is None:
        metinler = [METIN.get(w) for w in sozcukler]
    # objdump_metni_ayristir'ın biçimi: "<komutun adresi>:<sözcük>\t<metin>"
    komutlar = tuple(None if m is None else f"{adres + 4 * i:x}:{w:08x}\t{m}"
                     for i, (w, m) in enumerate(zip(sozcukler, metinler)))
    return kk.IslevGoruntusu(ad, bayt, tuple(basvurular), komutlar, adres)


def genel(ad, ek=0):
    return kk.Hedef(kk.ADLI_GENEL, ad, ek)


def ozel(icerik, bolum="dizgi"):
    return kk.Hedef(kk.OZEL, "", 0, bolum, icerik)


class TestBaytEs:
    def test_ayni_baytlar_gecer(self):
        h = kk.bayt_es(goruntu([ADD_X9, RET]), goruntu([ADD_X9, RET]))
        assert h.hukum == kk.GECTI and h.gecti

    def test_boyut_farki_gecmez(self):
        assert kk.bayt_es(goruntu([ADD_X9, RET]), goruntu([ADD_X9, MOV_X0_X9, RET])).hukum == kk.GECMEDI

    def test_bayt_farki_gecmez(self):
        h = kk.bayt_es(goruntu([ADD_X9, RET]), goruntu([ADD_X10, RET]))
        assert (h.hukum, h.neden) == (kk.GECMEDI, "bayt farklı")

    def test_bos_islev_hukumsuz(self):
        assert kk.bayt_es(goruntu([]), goruntu([])).hukum == kk.HUKUMSUZ

    def test_basvuru_alani_maskelenir(self):
        a = goruntu([BL | 0x10, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        b = goruntu([BL | 0x2345, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        assert kk.bayt_es(a, b).hukum == kk.GECTI

    def test_maske_islem_kodunu_ortmez(self):
        # bl ↔ b: fark başvuru alanının dışında (bit 31)
        a = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        b = goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_sayfa_maskesi_yazmaci_ortmez(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, genel("_v"))])
        b = goruntu([ADRP_X8 | 1, RET], [kk.Basvuru(0, kk.SAYFA21, genel("_v"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_sayfa_ici_maskesi(self):
        a = goruntu([ADD_X8_0, RET], [kk.Basvuru(0, kk.SAYFA_ICI12, genel("_v"))])
        b = goruntu([ADD_X8_0 | (0x123 << 10), RET], [kk.Basvuru(0, kk.SAYFA_ICI12, genel("_v"))])
        assert kk.bayt_es(a, b).hukum == kk.GECTI

    def test_cagri_hedefi_adi_farkliysa_gecmez(self):
        a = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        b = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, genel("_h"))])
        h = kk.bayt_es(a, b)
        assert h.hukum == kk.GECMEDI and h.neden.startswith("hedef farklı")

    def test_hedef_eki_farkliysa_gecmez(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, genel("_v", 0))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, genel("_v", 8))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_sabit_havuzu_icerigi_farkliysa_gecmez(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, ozel(b"merhaba\0"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, ozel(b"merhabb\0"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_ozel_etiketin_adi_onemsiz_icerik_ayniysa_gecer(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.OZEL, "l_.str.1", 0, "dizgi", b"a\0"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.OZEL, "l_.str.7", 0, "dizgi", b"a\0"))])
        assert kk.bayt_es(a, b).hukum == kk.GECTI

    def test_ozel_bolum_turu_farkliysa_gecmez(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, ozel(b"abcd", "sabit4"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, ozel(b"abcd", "veri"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_yerel_veri_ayni_ad_farkli_icerik_gecmez(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.YEREL, "_f.t", 0, "veri", b"\1\0\0\0"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.YEREL, "_f.t", 0, "veri", b"\2\0\0\0"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_yerel_metin_hedefinin_eki_farkliysa_gecmez(self):
        # atlama çizelgesi: (kapsayan işlev, ofset); ofset farklıysa hedef farklıdır
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.YEREL, "_f", 476, "metin"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, kk.Hedef(kk.YEREL, "_f", 480, "metin"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI
        assert kk.bayt_es(a, a).hukum == kk.GECTI

    def test_ic_basvuru_hedefi_farkliysa_gecmez(self):
        def tablo(ad):
            return kk.Hedef(kk.YEREL, "_t", 0, "veri", bytes(8), ((0, kk.MUTLAK, genel(ad)),))
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, tablo("_g"))])
        b = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, tablo("_h"))])
        c = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, tablo("_g"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI
        assert kk.bayt_es(a, c).hukum == kk.GECTI

    def test_eslenemeyen_hedef_hukumsuz(self):
        a = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.BILINMIYOR, eksik=True))])
        h = kk.bayt_es(a, a)
        assert h.hukum == kk.HUKUMSUZ and not h.gecti

    def test_eksik_icerik_hukumsuz(self):
        hedef = kk.Hedef(kk.OZEL, "", 0, "veri", b"\0" * 8, (), True)
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, hedef)])
        assert kk.bayt_es(a, a).hukum == kk.HUKUMSUZ

    def test_desteklenmeyen_basvuru_hukumsuz(self):
        a = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.DESTEKSIZ, genel("_v"))])
        assert kk.bayt_es(a, a).hukum == kk.HUKUMSUZ

    def test_desteklenmeyen_basvuru_olsa_da_bayt_farki_gecmez(self):
        a = goruntu([ADRP_X8, ADD_X9, RET], [kk.Basvuru(0, kk.DESTEKSIZ, genel("_v"))])
        b = goruntu([ADRP_X8, ADD_X10, RET], [kk.Basvuru(0, kk.DESTEKSIZ, genel("_v"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_basvuru_yerlesimi_farkliysa_gecmez(self):
        a = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        b = goruntu([BL, RET])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_sinif_farki_gecmez(self):
        a = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        b = goruntu([BL, RET], [kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.YEREL, "_g", 0, "metin"))])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI

    def test_isleve_disari_basvurusuz_dal_hukumsuz(self):
        # b +0x40 (işlev 8 bayt): hedef işlevin dışında ve başvuru kaydı yok → karşılaştırılamaz
        disari = goruntu([B | 0x10, RET])
        assert kk.disari_dal(disari)
        assert kk.bayt_es(disari, disari).hukum == kk.HUKUMSUZ
        iceri = goruntu([B | 1, RET])
        assert not kk.disari_dal(iceri) and kk.bayt_es(iceri, iceri).hukum == kk.GECTI
        # aynı dal başvuru kaydı taşıyorsa hedefi eşlemeyle denetlenir
        kayitli = goruntu([B | 0x10, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))])
        assert not kk.disari_dal(kayitli) and kk.bayt_es(kayitli, kayitli).hukum == kk.GECTI
        # koşullu dal ve geriye dal
        assert kk.disari_dal(goruntu([0x54000400, RET]))            # b.eq +0x80
        assert kk.disari_dal(goruntu([RET, 0x17FFFFF0]))            # b -0x40
        assert kk.disari_dal(goruntu([0x36000409, RET]))            # tbz w9, #0, +0x80
        assert not kk.disari_dal(goruntu([0xB4000029, RET]))        # cbz x9, +4

    def test_ayrilmis_soguk_parca_hukumsuz(self):
        def dallanan(hedef_adi):
            return goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.YEREL, hedef_adi, 0, "metin"))])
        assert kk.bayt_es(dallanan("_f.cold.1"), dallanan("_f.cold.1")).hukum == kk.HUKUMSUZ
        assert kk.bayt_es(dallanan("_f.part.0"), dallanan("_f.part.0")).hukum == kk.HUKUMSUZ
        assert kk.bayt_es(dallanan("_OUTLINED_FUNCTION_3"), dallanan("_OUTLINED_FUNCTION_3")).hukum == kk.HUKUMSUZ
        assert kk.bayt_es(dallanan("_g"), dallanan("_g")).hukum == kk.GECTI
        assert kk.bayt_es(dallanan("_fx"), dallanan("_fx")).hukum == kk.GECTI
        # birim içi veri (işlev içi static: ``_f.sayac``) parça değildir
        veri = kk.Hedef(kk.YEREL, "_f.sayac", 0, "veri", b"\0\0\0\0")
        g = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, veri)])
        assert kk.bayt_es(g, g).hukum == kk.GECTI
        assert kk.bayt_es(dallanan("_f.cold.1"), dallanan("_g")).hukum == kk.GECMEDI

    def test_ayrilmis_parca_isleviyle_birlikte_karsilastirilir(self):
        def islev(parca_sozcukleri, parca_var=True):
            parca = goruntu(parca_sozcukleri, ad="_f.cold.1")
            hedef = kk.Hedef(kk.YEREL, "_f.cold.1", 0, "metin")
            ana = goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, hedef)])
            return kk.IslevGoruntusu(ana.ad, ana.baytlar, ana.basvurular, ana.komutlar, 0,
                                     ((0, parca),) if parca_var else ())
        assert kk.bayt_es(islev([ADD_X9, RET]), islev([ADD_X9, RET])).hukum == kk.GECTI
        h = kk.bayt_es(islev([ADD_X9, RET]), islev([ADD_X10, RET]))       # ana gövde aynı, parça farklı
        assert h.hukum == kk.GECMEDI and h.neden.startswith("ayrılmış parça farklı")
        assert kk.bayt_es(islev([ADD_X9, RET]), islev([ADD_X9, RET], parca_var=False)).hukum == kk.HUKUMSUZ
        # parçanın kendisi hükümsüzse işlev de hükümsüz
        assert kk.bayt_es(islev([B | 0x10, RET]), islev([B | 0x10, RET])).hukum == kk.HUKUMSUZ

    def test_hukumsuz_gecti_degildir(self):
        assert not kk.Hukum(kk.HUKUMSUZ, "x").gecti
        assert not kk.Hukum(kk.GECMEDI, "x").gecti


class TestKomutEs:
    def test_bayt_esit_ise_kuralsiz_gecer(self):
        h = kk.komut_es(goruntu([ADD_X9, MOV_X0_X9, RET]), goruntu([ADD_X9, MOV_X0_X9, RET]))
        assert h.hukum == kk.GECTI and h.kural == ()

    def test_gecici_tamsayi_yazmaci_tutarli_esleme_gecer(self):
        h = kk.komut_es(goruntu([ADD_X9, MOV_X0_X9, RET]), goruntu([ADD_X10, MOV_X0_X10, RET]))
        assert h.hukum == kk.GECTI and h.kural == (kk.KURAL_TAMSAYI,)

    def test_tutarsiz_esleme_gecmez(self):
        h = kk.komut_es(goruntu([ADD_X9, MOV_X0_X9, RET]), goruntu([ADD_X10, MOV_X0_X11, RET]))
        assert h.hukum == kk.GECMEDI

    def test_bire_bir_olmayan_esleme_gecmez(self):
        # x9 → x11 ve x10 → x11: iki yazmaç tek yazmaca düşemez
        h = kk.komut_es(goruntu([ADD_X9, ADD_X10, RET]), goruntu([ADD_X11, ADD_X11, RET]))
        assert h.hukum == kk.GECMEDI

    def test_cagrida_korunan_yazmac_yeniden_adlandirilamaz(self):
        assert kk.komut_es(goruntu([ADD_X19, RET]), goruntu([ADD_X20, RET])).hukum == kk.GECMEDI

    def test_arguman_donus_yazmaci_yeniden_adlandirilamaz(self):
        assert kk.komut_es(goruntu([MOV_X0_X9, RET]), goruntu([MOV_X1_X9, RET])).hukum == kk.GECMEDI

    def test_kural_kapaliyken_gecmez(self):
        a, b = goruntu([ADD_X9, MOV_X0_X9, RET]), goruntu([ADD_X10, MOV_X0_X10, RET])
        assert kk.komut_es(a, b, ()).hukum == kk.GECMEDI
        assert kk.komut_es(a, b, (kk.KURAL_VEKTOR,)).hukum == kk.GECMEDI
        assert kk.komut_es(a, b, (kk.KURAL_TAMSAYI,)).hukum == kk.GECTI

    def test_gecici_vektor_yazmaci(self):
        a, b = goruntu([FADD_D16, FMOV_D0_D16, RET]), goruntu([FADD_D17, FMOV_D0_D17, RET])
        h = kk.komut_es(a, b)
        assert h.hukum == kk.GECTI and h.kural == (kk.KURAL_VEKTOR,)
        assert kk.komut_es(a, b, (kk.KURAL_TAMSAYI,)).hukum == kk.GECMEDI

    def test_cagri_iceren_islevde_kural_uygulanmaz(self):
        cagri = [kk.Basvuru(8, kk.DAL26, genel("_g"))]
        a = goruntu([ADD_X9, MOV_X0_X9, BL, RET], cagri)
        b = goruntu([ADD_X10, MOV_X0_X10, BL, RET], cagri)
        assert kk.komut_es(a, b).hukum == kk.GECMEDI

    def test_basvurusuz_cagri_sozcugu_de_cagridir(self):
        a = goruntu([ADD_X9, MOV_X0_X9, BL | 4, RET])
        b = goruntu([ADD_X10, MOV_X0_X10, BL | 4, RET])
        assert kk.komut_es(a, b).hukum == kk.GECMEDI

    def test_anlik_sabit_farki_gecmez(self):
        a = goruntu([0x91000529, RET], metinler=["add\tx9, x9, #0x1", "ret"])
        b = goruntu([0x9100094A, RET], metinler=["add\tx10, x10, #0x2", "ret"])
        assert kk.komut_es(a, b).hukum == kk.GECMEDI

    def test_kodlama_yazmac_alani_disinda_farkliysa_gecmez(self):
        # metin yalan söylüyor (sub'ı add diye basıyor): kodlama denetimi yakalar
        a = goruntu([ADD_X9, RET])
        b = goruntu([0xCB01000A, RET], metinler=["add\tx10, x0, x1", "ret"])
        h = kk.komut_es(a, b)
        assert h.hukum == kk.GECMEDI and "kodlama" in h.neden

    def test_kodlama_eslemeyle_uyusmuyorsa_gecmez(self):
        # metin x10 diyor, sözcükte x11 var
        a = goruntu([ADD_X9, RET])
        b = goruntu([ADD_X11, RET], metinler=["add\tx10, x0, x1", "ret"])
        h = kk.komut_es(a, b)
        assert h.hukum == kk.GECMEDI and "kodlama" in h.neden

    def test_cozulmemis_sozcuk_bayt_esit_olmali(self):
        a = goruntu([ADD_X9, 0x00000011, RET], metinler=["add\tx9, x0, x1", None, "ret"])
        b = goruntu([ADD_X10, 0x00000012, RET], metinler=["add\tx10, x0, x1", None, "ret"])
        c = goruntu([ADD_X10, 0x00000011, RET], metinler=["add\tx10, x0, x1", None, "ret"])
        assert kk.komut_es(a, b).hukum == kk.GECMEDI
        assert kk.komut_es(a, c).hukum == kk.GECTI

    def test_metin_yoksa_bayt_esin_hukmu_kalir(self):
        a = kk.IslevGoruntusu("_f", struct.pack("<II", ADD_X9, RET))
        b = kk.IslevGoruntusu("_f", struct.pack("<II", ADD_X10, RET))
        assert kk.komut_es(a, b).hukum == kk.GECMEDI

    def test_yeniden_adlandirmada_hedef_yine_eslenir(self):
        def cift(yazmac, hedef):
            adrp, ldr = 0x90000000 | yazmac, 0xB9400000 | yazmac << 5
            return goruntu([adrp, ldr, RET],
                           [kk.Basvuru(0, kk.SAYFA21, hedef), kk.Basvuru(4, kk.SAYFA_ICI12, hedef)],
                           [f"adrp\tx{yazmac}, 0x0 <_f>", f"ldr\tw0, [x{yazmac}]", "ret"])
        assert kk.komut_es(cift(9, genel("_v")), cift(10, genel("_v"))).hukum == kk.GECTI
        assert kk.komut_es(cift(9, genel("_v")), cift(10, genel("_w"))).hukum == kk.GECMEDI
        bilinmeyen = kk.Hedef(kk.BILINMIYOR, eksik=True)
        assert kk.komut_es(cift(9, bilinmeyen), cift(10, bilinmeyen)).hukum == kk.HUKUMSUZ


class TestYardimcilar:
    def test_komut_ayristir_yazmaclar(self):
        iskelet, y = kk.komut_ayristir("b940012a\tldr\tw10, [x9, #0x1b]")
        assert y == [("w", 10), ("x", 9)] and "#0x1b" in iskelet and "10" not in iskelet

    def test_komut_ayristir_dal_hedefi_komuta_gore_bagil(self):
        # kodlamadaki değer hedef − komutun adresidir; işlevin nesne içindeki yeri önemsiz
        assert kk.komut_ayristir("38:5400018b\tb.lt\t0x68 <_f+0x48>") == ("b.lt @+0x30", [])
        assert kk.komut_ayristir("138:5400018b\tb.lt\t0x168 <_g+0x48>") == ("b.lt @+0x30", [])
        assert kk.komut_ayristir("70:54fffc61\tb.ne\t0x4c <_f+0x2c>") == ("b.ne @-0x24", [])
        # başvuru kaydı taşıyan komutta adres işleneni anlamsız: hedefi başvuru eşlemesi denetler
        assert kk.komut_ayristir("3c:9000000a\tadrp\tx10, 0x0 <ltmp0>", True) == ("adrp x%, @B", [("x", 10)])
        # komutun adresi bilinmiyorsa adres olduğu gibi kalır (iki farklı adres eşit sayılmaz)
        assert kk.komut_ayristir("5400018b\tb.lt\t0x68 <_f+0x48>") == ("b.lt 0x68", [])

    def test_dal_ofseti_yazmac_alanina_denk_gelse_de_gecmez(self):
        # cbz x9, +0x24 ↔ cbz x10, +0x28: dal ofsetinin düşük 5 biti (9 ↔ 10) yazmaç eşlemesiyle
        # aynı; kodlama denetimi tek başına ayıramaz. Dal hedefi iskelette kalmalı.
        kuyruk, kuyruk_metni = [RET] * 9, ["ret"] * 9          # dal hedefleri işlevin içinde kalsın
        a = goruntu([0xB4000129, ADD_X9, *kuyruk], metinler=["cbz\tx9, 0x24 <_f+0x24>", METIN[ADD_X9], *kuyruk_metni])
        b = goruntu([0xB400014A, ADD_X10, *kuyruk],
                    metinler=["cbz\tx10, 0x28 <_f+0x28>", METIN[ADD_X10], *kuyruk_metni])
        assert not kk.disari_dal(a) and not kk.disari_dal(b)
        assert kk.komut_es(a, b).hukum == kk.GECMEDI
        # aynı hedef, yalnız yazmaç farklı: geçer (işlevin nesnedeki adresi farklı olsa da)
        c = goruntu([0xB400012A, ADD_X10, *kuyruk],
                    metinler=["cbz\tx10, 0x124 <_g+0x24>", METIN[ADD_X10], *kuyruk_metni], adres=0x100)
        h = kk.komut_es(a, c)
        assert h.hukum == kk.GECTI and h.kural == (kk.KURAL_TAMSAYI,)

    def test_komut_ayristir_negatif_anlik_korunur(self):
        iskelet, y = kk.komut_ayristir("mov\tx9, #-0x24             ; =-36")
        assert "#-0x24" in iskelet and y == [("x", 9)]

    def test_komut_ayristir_vektor(self):
        assert kk.komut_ayristir("movi\tv16.16b, #0x1")[1] == [("v", 16)]
        assert kk.komut_ayristir("fmov\td2, #3.25000000")[1] == [("d", 2)]
        assert kk.komut_ayristir("csel\tw9, w10, w11, hs")[1] == [("w", 9), ("w", 10), ("w", 11)]

    def test_cagri_iceriyor(self):
        assert not kk.cagri_iceriyor(goruntu([ADD_X9, RET]))
        assert kk.cagri_iceriyor(goruntu([BL, RET]))
        assert kk.cagri_iceriyor(goruntu([0xD61F0200]))            # br x16
        assert kk.cagri_iceriyor(goruntu([0xD63F0120, RET]))       # blr x9
        assert kk.cagri_iceriyor(goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, genel("_g"))]))

    def test_addan_adres(self):
        assert kk.addan_adres("_FUN_100003f20") == 0x100003F20
        assert kk.addan_adres("DAT_0010a010") == 0x10A010
        assert kk.addan_adres("PTR_stdout_00120f80") == 0x120F80
        assert kk.addan_adres("printf") is None
        assert kk.addan_adres("deadbeef_100003f20") is None

    def test_objdump_metni_ayristir(self):
        cikti = ("\nt.o:\tfile format mach-o arm64\n\nDisassembly of section __TEXT,__text:\n\n"
                 "0000000000000000 <ltmp0>:\n       0: d10083ff     \tsub\tsp, sp, #0x20\n"
                 "       4: 94000000     \tbl\t0x4 <ltmp0+0x4>\n       8: 1c 00\t.short\t0x001c\n")
        assert kk.objdump_metni_ayristir(cikti) == {0: "0:d10083ff\tsub\tsp, sp, #0x20",
                                                    4: "4:94000000\tbl\t0x4 <ltmp0+0x4>"}

    def test_wilson(self):
        assert k1_olc.wilson(0, 0) == (0.0, 1.0)
        alt, ust = k1_olc.wilson(0, 90)
        assert alt == 0.0 and 0.040 < ust < 0.042
        alt, ust = k1_olc.wilson(500, 500)
        assert ust == 1.0 and 0.992 < alt < 0.993


def _sahte_ikili(bolumler, yuvalar=None, fark=0):
    n = object.__new__(kk.Nesne)
    n.veri, n.yol, n.bolumler, n.simgeler = b"", "", bolumler, []
    n.bagli, n.bicim, n.dolayli = True, "macho", []
    n.yuva_adlari, n.adres_farki = dict(yuvalar or {}), fark
    return n


class TestBagli:
    """Aday (nesne dosyası) ↔ özgün (bağlı ikili): hedefler adresle eşlenir."""

    TABAN = 0x100001000

    def _ozgun(self, veri=b"abc\0", yazilabilir=False, yuvalar=None, fark=0):
        # bl 0x100002000; adrp x8, 0x100004000; add x8, x8, #0x10; ret
        sozcukler = [0x94000400, 0xF0000008, 0x91004108, RET]
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        bolumler = [
            kk.Bolum("__TEXT,__text", self.TABAN, len(metin), "metin", False, metin),
            kk.Bolum("__TEXT,__stubs", 0x100002000, 24, "saplama", False, bytes(24)),
            kk.Bolum("__TEXT,__cstring", 0x100004000, 0x20, "veri" if yazilabilir else "dizgi", yazilabilir,
                     bytes(0x10) + veri + bytes(0x10 - len(veri))),
        ]
        ikili = _sahte_ikili(bolumler, yuvalar, fark)
        return ikili, ikili.bagli_goruntu(self.TABAN, 16)

    def _aday(self, cagri="_FUN_100002000", icerik=b"abc\0"):
        dizgi = ozel(icerik)
        return goruntu([BL, ADRP_X8, ADD_X8_0, RET],
                       [kk.Basvuru(0, kk.DAL26, genel(cagri)), kk.Basvuru(4, kk.SAYFA21, dizgi),
                        kk.Basvuru(8, kk.SAYFA_ICI12, dizgi)])

    def test_adresli_ad_ve_icerik_tutarsa_gecer(self):
        ikili, ozgun = self._ozgun()
        assert kk.bayt_es_bagli(self._aday(), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECTI

    def test_cagri_adresi_tutmazsa_gecmez(self):
        ikili, ozgun = self._ozgun()
        h = kk.bayt_es_bagli(self._aday(cagri="_FUN_100002004"), ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.GECMEDI

    def test_icerik_tutmazsa_gecmez(self):
        ikili, ozgun = self._ozgun()
        assert kk.bayt_es_bagli(self._aday(icerik=b"abd\0"), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECMEDI

    def test_bilinmeyen_ad_hukumsuz(self):
        ikili, ozgun = self._ozgun()
        assert kk.bayt_es_bagli(self._aday(cagri="_bilinmeyen"), ozgun, kk.BagliCozucu(ikili)).hukum == kk.HUKUMSUZ

    def test_ad_haritasi_ve_adres_farki(self):
        ikili, ozgun = self._ozgun(fark=0x1000)
        cozucu = kk.BagliCozucu(ikili, {"islev": 0x100003000}, simge_oneki="_")
        assert kk.bayt_es_bagli(self._aday(cagri="_islev"), ozgun, cozucu).hukum == kk.GECTI
        cozucu = kk.BagliCozucu(ikili, {"islev": 0x100002000}, simge_oneki="_")
        assert kk.bayt_es_bagli(self._aday(cagri="_islev"), ozgun, cozucu).hukum == kk.GECMEDI

    def test_ice_aktarilan_ad_saplamadan_eslenir(self):
        ikili, ozgun = self._ozgun(yuvalar={0x100002000: "_printf"})
        assert kk.bayt_es_bagli(self._aday(cagri="_printf"), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECTI
        assert kk.bayt_es_bagli(self._aday(cagri="_puts"), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECMEDI

    def test_yazilabilir_bolumdeki_icerik_hukumsuz(self):
        ikili, ozgun = self._ozgun(yazilabilir=True)
        assert kk.bayt_es_bagli(self._aday(), ozgun, kk.BagliCozucu(ikili)).hukum == kk.HUKUMSUZ

    def test_bayt_farki_gecmez(self):
        ikili, ozgun = self._ozgun()
        aday = self._aday()
        bozuk = kk.IslevGoruntusu(aday.ad, aday.baytlar[:12] + struct.pack("<I", ADD_X9), aday.basvurular)
        assert kk.bayt_es_bagli(bozuk, ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECMEDI

    def test_boyut_farki_gecmez(self):
        ikili, _ = self._ozgun()
        kisa = ikili.bagli_goruntu(self.TABAN, 12)
        assert kk.bayt_es_bagli(self._aday(), kisa, kk.BagliCozucu(ikili)).hukum == kk.GECMEDI

    def test_komut_es_bagli_bayt_esitte_gecer(self):
        ikili, ozgun = self._ozgun()
        assert kk.komut_es_bagli(self._aday(), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECTI

    def test_paylasilan_adrp_farkli_ekli_basvurular(self):
        # adrp x8, sayfa; ldr w0, [x8, #0x10]; ldr w1, [x8, #0x14]; ret — tek adrp, iki ofset
        sozcukler = [0xF0000008, 0xB9401100, 0xB9401501, RET]
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", self.TABAN, 16, "metin", False, metin),
                              kk.Bolum("__DATA,__data", 0x100004000, 0x20, "veri", True, bytes(0x20))])
        ozgun = ikili.bagli_goruntu(self.TABAN, 16)

        def aday(ikinci_ek):
            return goruntu([ADRP_X8, 0xB9400100, 0xB9400101, RET],
                           [kk.Basvuru(0, kk.SAYFA21, genel("_DAT_100004010")),
                            kk.Basvuru(4, kk.SAYFA_ICI12, genel("_DAT_100004010")),
                            kk.Basvuru(8, kk.SAYFA_ICI12, genel("_DAT_100004010", ikinci_ek))])
        cozucu = kk.BagliCozucu(ikili)
        assert kk.bayt_es_bagli(aday(4), ozgun, cozucu).hukum == kk.GECTI
        assert kk.bayt_es_bagli(aday(8), ozgun, cozucu).hukum == kk.GECMEDI

    def test_komut_es_bagli_yaprakta_yeniden_adlandirma(self):
        sozcukler = [ADD_X10, MOV_X0_X10, RET]
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", self.TABAN, 12, "metin", False, metin)])
        komutlar = {self.TABAN + 4 * i: f"{self.TABAN + 4 * i:x}:{w:08x}\t{METIN[w]}"
                    for i, w in enumerate(sozcukler)}
        ozgun = ikili.bagli_goruntu(self.TABAN, 12, komutlar)
        aday = goruntu([ADD_X9, MOV_X0_X9, RET])
        cozucu = kk.BagliCozucu(ikili)
        assert kk.bayt_es_bagli(aday, ozgun, cozucu).hukum == kk.GECMEDI
        h = kk.komut_es_bagli(aday, ozgun, cozucu)
        assert h.hukum == kk.GECTI and h.kural == (kk.KURAL_TAMSAYI,)
        assert kk.komut_es_bagli(aday, ozgun, cozucu, ()).hukum == kk.GECMEDI


class TestMutasyonIslecleri:
    def _islecler(self, satir):
        return {(m.islec, m.eski, m.yeni) for m in mutasyon_c.adaylar(satir)}

    def test_karsilastirma_ve_sinir(self):
        s = self._islecler("    if (a < b) return 1;")
        assert ("karsilastirma", "<", ">") in s and ("sinir", "<", "<=") in s
        assert ("kosul_degil", "(a < b)", "(!(a < b))") in s

    def test_ok_ve_kaydirma_islecleri_karsilastirma_degil(self):
        s = self._islecler("    x = p->alan << 2;")
        assert not any(i in ("karsilastirma", "sinir") for i, _, _ in s)

    def test_sabit(self):
        s = self._islecler("    t = t + 10;")
        assert ("sabit", "10", "9") in s or ("sabit", "10", "11") in s

    def test_dizgi_ve_aciklama_icine_dokunulmaz(self):
        s = self._islecler('    yaz("a < b ve 10", n); // 7 > 3')
        assert not any(i in ("karsilastirma", "sinir", "sabit") for i, _, _ in s)

    def test_onislemci_satiri_atlanir(self):
        assert mutasyon_c.adaylar("#define N 10") == []
        assert mutasyon_c.adaylar("    x = y + 1; \\") == []

    def test_arguman_sirasi(self):
        s = self._islecler("    n = kopyala(hedef, kaynak, 8);")
        assert ("arguman_sirasi", "hedef, kaynak", "kaynak, hedef") in s
        assert not any(i == "arguman_sirasi" for i, _, _ in self._islecler("    if (a, b) x();"))

    def test_isaret_genislik(self):
        assert ("isaret_genislik", "unsigned int", "int") in self._islecler("    unsigned int h = 5381;")
        assert ("isaret_genislik", "size_t", "int") in self._islecler("    size_t n = 0;")
        assert ("isaret_genislik", "int", "unsigned") in self._islecler("    int t = a - b;")

    def test_atama_silme(self):
        s = self._islecler("    toplam += dizi[i];")
        assert ("atama_silme", "toplam += dizi[i];", ";") in s
        assert not any(i == "atama_silme" for i, _, _ in self._islecler("    int t = a - b;"))
        assert not any(i == "atama_silme" for i, _, _ in self._islecler("    if (a == b) x = 1;"))

    def test_her_mutasyon_satiri_degistirir(self):
        satir = "    for (i = 0; i < n; i++) t += f(a, b) * 3;"
        for m in mutasyon_c.adaylar(satir):
            assert m.satir != satir and m.islec in mutasyon_c.ISLECLER

    def test_kod_maskesi_uzunlugu_korur(self):
        satir = 'x = "a\\"b" + \'c\'; /* y */ z // w'
        maske = mutasyon_c.kod_maskesi(satir)
        assert len(maske) == len(satir) and "y" not in maske and "w" not in maske and "z" in maske


KAYNAK = r"""
static const int tablo[] = {3, 5, 7, 11, 13, 17, 19, 23, 29};
extern int dis(int, const char *);
int genel;
__attribute__((noinline)) static int yardimci(int a) { return a * 3 + genel; }
int dizgili(int t) { return dis(t, "merhaba"); }
void vektorlu(int *a) { for (int i = 0; i < 4; i++) a[i] = i + 5; }
int tablolu(int i) { return tablo[i] + yardimci(i); }
int secmeli(int b) {
    switch (b) { case 0: return dis(4, "a"); case 1: return dis(9, "b"); case 2: return dis(17, "c");
                 case 3: return dis(1, "d"); case 4: return dis(22, "e"); default: break; }
    return 0;
}
int yaprak(int a, int b) { return a * b + 7; }
"""


@pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")
class TestDerleyiciyle:
    """Gerçek nesne dosyaları (yalnız ``clang -c``; hiçbir çıktı çalıştırılmaz)."""

    def _derle(self, dizin: Path, ad: str, kaynak: str, profil="-O2", uclu="arm64-apple-macos", ek=()):
        c = dizin / f"{ad}.c"
        c.write_text(kaynak)
        o = dizin / f"{ad}.o"
        subprocess.run([str(CLANG), "-c", f"--target={uclu}", profil, *ek, "-o", str(o), str(c)], check=True,
                       stdin=subprocess.DEVNULL, capture_output=True, cwd=str(dizin))
        return kk.Nesne.oku(o)

    def test_iki_ayri_derleme_bayt_esit(self, tmp_path):
        for profil in ("-O0", "-O2"):
            a = self._derle(tmp_path, f"a{profil}", KAYNAK, profil).islevler()
            b = self._derle(tmp_path, f"b{profil}", KAYNAK, profil).islevler()
            assert set(a) == set(b) and len(a) >= 6
            for ad in a:
                assert kk.bayt_es(a[ad], b[ad]).hukum == kk.GECTI, (profil, ad)

    def test_atlama_cizelgesi_etiketi_eslenir(self, tmp_path):
        # tur 1'in bulgusu: -O0'da switch'in çizelgesi metin bölümünde özel etiket
        kaynak = ("extern int dis(int, const char *);\nint secmeli(int b) {\n    int x = 0;\n    switch (b) {\n"
                  + "".join(f'    case {k}: x = dis({k * 7 + 1}, "s{k}"); break;\n' for k in range(16))
                  + "    default: break;\n    }\n    return x;\n}\n")
        a = self._derle(tmp_path, "a", kaynak, "-O0").islevler()
        b = self._derle(tmp_path, "b", kaynak, "-O0").islevler()
        assert any(r.hedef.ad == "_secmeli" and r.hedef.ek > 0 for r in a["_secmeli"].basvurular)
        assert kk.bayt_es(a["_secmeli"], b["_secmeli"]).hukum == kk.GECTI

    @pytest.mark.parametrize("islev, eski, yeni", [
        ("_dizgili", '"merhaba"', '"merhabb"'),          # dizgi sabiti: kod aynı, içerik farklı
        ("_vektorlu", "i + 5", "i + 6"),                 # sabit havuzu (literal16)
        ("_tablolu", "{3, 5, 7,", "{3, 5, 8,"),          # birim içi adlı veri
        ("_dizgili", "dis(t,", "genel_dis(t,"),          # çağrı hedefi
    ])
    def test_yalniz_hedefi_degisen_islev_gecmez(self, tmp_path, islev, eski, yeni):
        assert eski in KAYNAK
        degisik = KAYNAK.replace(eski, yeni).replace("extern int dis(", "extern int genel_dis(int, const char *);\nextern int dis(")
        a = self._derle(tmp_path, "a", KAYNAK).islevler()
        b = self._derle(tmp_path, "b", degisik).islevler()
        assert a[islev].baytlar == b[islev].baytlar          # fark kodda değil, hedefte
        h = kk.bayt_es(a[islev], b[islev])
        assert h.hukum == kk.GECMEDI and h.neden.startswith("hedef farklı")
        assert kk.komut_es(a[islev], b[islev]).hukum == kk.GECMEDI
        assert kk.bayt_es(a["_yaprak"], b["_yaprak"]).hukum == kk.GECTI

    SOGUK = r"""
extern void hata(const char *, int) __attribute__((noreturn, cold));
extern int is(int);
int f(int a) {
    if (__builtin_expect(a < 0, 0)) {
        int t = a * 31 + 7;
        t = is(t) + is(t + 1) + is(t + 2) + is(t * 3) + is(t - 9);
        t = is(t) * is(t + 4) - is(t + 11);
        hata("olumsuz", t + 5);
    }
    return is(a) + 1;
}
"""

    def test_soguk_parcasi_degisen_islev_gecmez(self, tmp_path):
        # Apple clang -O2'de seyrek yolu ayrı simgeye taşır (_f.cold.1): işlevin kendi baytları
        # aynı kalır, değişiklik yalnız parçadadır. Parça karşılaştırılmazsa bu bir yanlış kabuldür.
        a_nesne = self._derle(tmp_path, "a", self.SOGUK)
        if "_f.cold.1" not in a_nesne.islev_sinirlari():
            pytest.skip("bu derleyici soğuk parça ayırmadı")
        a = a_nesne.islevler(coz=False)["_f"]
        b = self._derle(tmp_path, "b", self.SOGUK).islevler(coz=False)["_f"]
        c = self._derle(tmp_path, "c", self.SOGUK.replace("t + 5)", "t + 6)")).islevler(coz=False)["_f"]
        assert len(a.parcalar) == 1 and a.parcalar[0][1].ad == "_f.cold.1"
        # GK-D3 İ-5: soğuk parça dönmez çağrıyla (``bl _hata``) bitiyor → aynı derleme de ``hükümsüz``
        h = kk.bayt_es(a, b)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "ayrılmış parça hükümsüz: işlev sonlandırıcıyla bitmiyor"
        assert a.baytlar == c.baytlar and a.parcalar[0][1].baytlar != c.parcalar[0][1].baytlar
        h = kk.bayt_es(a, c)
        assert h.hukum == kk.GECMEDI and h.neden.startswith("ayrılmış parça farklı")
        assert kk.komut_es(a, c).hukum == kk.GECMEDI
        # bağımsız parmak izi yolu da parçayı görür (Ç-3 ayıklaması kör kalmasın)
        ia, ic = (cift_kumesi.parmak_izi(tmp_path / f"{x}.o") for x in "ac")
        assert ia["_f"] != ic["_f"]

    def test_komut_metni_sozcuklerle_ortusur(self, tmp_path):
        g = self._derle(tmp_path, "a", KAYNAK).islevler()["_tablolu"]
        assert len(g.komutlar) == len(g.baytlar) // 4
        for i, ham in enumerate(g.komutlar):
            assert ham is not None
            adres, _, kalan = ham.partition(":")
            assert int(adres, 16) == g.adres + 4 * i
            assert int(kalan[:8], 16) == int.from_bytes(g.baytlar[4 * i:4 * i + 4], "little")

    def test_elf_nesnesi(self, tmp_path):
        govde = "extern int dis(int, const char *);\nint f(int t) { return dis(t, \"merhaba\"); }\nint g(int a) { return a + 1; }\n"
        ek = ("-ffreestanding",)
        a = self._derle(tmp_path, "a", govde, uclu="aarch64-unknown-linux-gnu", ek=ek).islevler()
        b = self._derle(tmp_path, "b", govde, uclu="aarch64-unknown-linux-gnu", ek=ek).islevler()
        c = self._derle(tmp_path, "c", govde.replace("merhaba", "merhabb"), uclu="aarch64-unknown-linux-gnu",
                        ek=ek).islevler()
        assert set(a) == {"f", "g"}
        assert kk.bayt_es(a["f"], b["f"]).hukum == kk.GECTI
        assert kk.bayt_es(a["g"], c["g"]).hukum == kk.GECTI
        assert a["f"].baytlar == c["f"].baytlar
        assert kk.bayt_es(a["f"], c["f"]).hukum == kk.GECMEDI

    def test_parmak_izi_bagimsiz_yol(self, tmp_path):
        a = self._derle(tmp_path, "a", KAYNAK)
        b = self._derle(tmp_path, "b", KAYNAK)
        c = self._derle(tmp_path, "c", KAYNAK.replace('"merhaba"', '"merhabb"'))
        ia, ib, ic = (cift_kumesi.parmak_izi(Path(n.yol)) for n in (a, b, c))
        assert ia == ib and set(ia) == set(a.islevler(coz=False))
        assert ia["_dizgili"] != ic["_dizgili"] and ia["_yaprak"] == ic["_yaprak"]


# ---------------------------------------------------------------- GK-D3: bağımsız incelemenin sekiz durumu
# K1_INCELEME.md "Yeniden üretme kaynakları": davranışı farklı iki işlev; GK-D3'ten önce sekizi de ``geçti`` alıyordu.
# Yalnız ``clang -c`` ve ``-dynamiclib`` bağlama; hiçbir çıktı çalıştırılmaz.
INCELEME_ORTAK = ("-O2", "-std=c11", "-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks")
INCELEME_ELF = ("--target=aarch64-unknown-linux-gnu", "-ffreestanding", "-mbranch-protection=standard")
INCELEME_MACHO = ("--target=arm64-apple-macos",)
INCELEME_KAYNAK = {
    "a": "static const int tab[4] = {1, 2, 3, 4};\nconst int *f(void) { return &tab[2]; }\n"
         "const char *s(void) { return \"abcdef\" + 2; }\n",
    "b": "static const int tab[4] = {9, 9, 3, 4};\nconst int *f(void) { return &tab[2]; }\n"
         "const char *s(void) { return \"XYcdef\" + 2; }\n",
    "wa": "typedef unsigned short char16;\nconst int *w(void) { return (const int *)L\"AB\"; }\n"
          "const char16 *u(void) { return (const char16 *)u\"AB\"; }\n",
    "wb": "typedef unsigned short char16;\nconst int *w(void) { return (const int *)L\"AC\"; }\n"
          "const char16 *u(void) { return (const char16 *)u\"AC\"; }\n",
    "ea": "_Noreturn void exit(int);\nint tolower(int);\nvoid g(void) { exit(3); }\n"
          "int t(int c) { return tolower(c); }\n",
    "eb": "_Noreturn void _exit(int);\nint _tolower(int);\nvoid g(void) { _exit(3); }\n"
          "int t(int c) { return _tolower(c); }\n",
}
INCELEME_DURUMLARI = ("İ-1 nesne/macho _f", "İ-1 nesne/macho _s", "İ-1 nesne/elf s", "İ-2 nesne/elf w",
                      "İ-2 nesne/elf u", "İ-1 bağlı/macho _s", "İ-3 bağlı/macho _g", "İ-3 bağlı/macho _t")


def _inceleme_derle(dizin: Path, ad: str, bayraklar, cikti: str, bagla=False) -> Path:
    c = dizin / f"{ad}.c"
    c.write_text(INCELEME_KAYNAK[ad])
    o = dizin / cikti
    komut = [str(CLANG), *bayraklar, *INCELEME_ORTAK, "-o", str(o), str(c)]
    komut.insert(1, "-dynamiclib" if bagla else "-c")
    subprocess.run(komut, check=True, stdin=subprocess.DEVNULL, capture_output=True, cwd=str(dizin))
    return o


def _bagli_islev(ikili: kk.Nesne, aday: kk.IslevGoruntusu, ad: str):
    adres = next(s.adres for s in ikili.simgeler if s.ad == ad and s.bolum >= 0)
    return ikili.bagli_goruntu(adres, len(aday.baytlar))


@pytest.fixture(scope="module")
def inceleme(tmp_path_factory):
    """Sekiz durumun hükmü: ad → Hukum (bugünkü karşılaştırıcıyla)."""
    if not CLANG.is_file():
        pytest.skip("clang yok")
    d = tmp_path_factory.mktemp("k1_inceleme")
    sonuc = {}
    try:
        am = kk.Nesne.oku(_inceleme_derle(d, "a", INCELEME_MACHO, "a-macho.o"))
        bm = kk.Nesne.oku(_inceleme_derle(d, "b", INCELEME_MACHO, "b-macho.o"))
        ae = kk.Nesne.oku(_inceleme_derle(d, "a", INCELEME_ELF, "a-elf.o"))
        be = kk.Nesne.oku(_inceleme_derle(d, "b", INCELEME_ELF, "b-elf.o"))
        wa = kk.Nesne.oku(_inceleme_derle(d, "wa", INCELEME_ELF, "wa-elf.o"))
        wb = kk.Nesne.oku(_inceleme_derle(d, "wb", INCELEME_ELF, "wb-elf.o"))
        oa = kk.Nesne.oku(_inceleme_derle(d, "a", INCELEME_MACHO, "ozgun_a.dylib", bagla=True))
        oe = kk.Nesne.oku(_inceleme_derle(d, "ea", INCELEME_MACHO, "ozgun_e.dylib", bagla=True))
        eb = kk.Nesne.oku(_inceleme_derle(d, "eb", INCELEME_MACHO, "eb-macho.o"))
    except subprocess.CalledProcessError as e:
        pytest.skip(f"derleme / bağlama olmadı: {e.stderr[-200:]!r}")
    sonuc["İ-1 nesne/macho _f"] = kk.bayt_es(am.islev("_f"), bm.islev("_f"))
    sonuc["İ-1 nesne/macho _s"] = kk.bayt_es(am.islev("_s"), bm.islev("_s"))
    sonuc["İ-1 nesne/elf s"] = kk.bayt_es(ae.islev("s"), be.islev("s"))
    sonuc["İ-2 nesne/elf w"] = kk.bayt_es(wa.islev("w"), wb.islev("w"))
    sonuc["İ-2 nesne/elf u"] = kk.bayt_es(wa.islev("u"), wb.islev("u"))
    for ikili, aday, ad in ((oa, bm, "_s"), (oe, eb, "_g"), (oe, eb, "_t")):
        cozucu = kk.BagliCozucu(ikili, {}, simge_oneki="_")
        ag = aday.islev(ad)
        anahtar = next(k for k in INCELEME_DURUMLARI if k.endswith(f"bağlı/macho {ad}"))
        sonuc[anahtar] = kk.bayt_es_bagli(ag, _bagli_islev(ikili, ag, ad), cozucu)
    return sonuc


class TestK1Inceleme:
    """H1: bağımsız incelemenin sekiz durumunun hiçbiri ``geçti`` almaz (her biri kendi kalemiyle ``geçmedi``)."""

    @pytest.mark.parametrize("durum", INCELEME_DURUMLARI)
    def test_durum_gecmez(self, inceleme, durum):
        h = inceleme[durum]
        assert not h.gecti, (durum, h)
        assert h.hukum == kk.GECMEDI, (durum, h)


def _sahte_nesne(bolumler, simgeler=(), bicim="macho"):
    """Nesne dosyası okuyucusunun elle kurulmuş hâli (bölümler + simgeler)."""
    n = object.__new__(kk.Nesne)
    n.veri, n.yol, n.bolumler, n.simgeler = b"", "", list(bolumler), list(simgeler)
    n.bagli, n.bicim, n.dolayli, n.yuva_adlari, n.adres_farki = False, bicim, [], {}, 0
    n._hedef_onbellegi, n._sinirlar, n._bolum_adresleri = {}, None, {}
    for s in n.simgeler:
        if s.bolum >= 0:
            n._bolum_adresleri.setdefault(s.bolum, []).append(s.adres)
    for adresler in n._bolum_adresleri.values():
        adresler.sort()
    return n


TABLO = struct.pack("<4i", 1, 2, 3, 4)


class TestGKD3Icerik:
    """İ-1: veri hedefinin içeriği nesnenin başından; ek ayrıca karşılaştırılır."""

    def test_derlenmis_durumlar_icerik_farkiyla_gecmez(self, inceleme):
        for durum in ("İ-1 nesne/macho _f", "İ-1 nesne/macho _s", "İ-1 nesne/elf s"):
            assert inceleme[durum].hukum == kk.GECMEDI, (durum, inceleme[durum])

    def test_icerik_simgenin_adresinden(self):
        n = _sahte_nesne([kk.Bolum("__TEXT,__const", 0x100, 32, "veri", False, TABLO + bytes(16))],
                         [kk.Simge("_tab", 0x100, 0, False, False), kk.Simge("_diger", 0x110, 0, False, False)])
        h = n.hedef_kur(0, 8)
        assert (h.sinif, h.ek, h.icerik, h.eksik) == (kk.YEREL, 8, TABLO, False)
        # ek nesnenin dışında (bölümün içinde: sıradaki nesnenin başı) ya da negatif
        assert n.hedef_kur(0, 16).eksik and n.hedef_kur(1, -4).eksik

    def test_simgesiz_dizgi_onceki_sinirdan(self):
        n = _sahte_nesne([kk.Bolum("__TEXT,__cstring", 0x200, 10, "dizgi", False, b"xy\0abcdef\0")])
        h = n.hedef_kur(None, 0x205)
        assert (h.sinif, h.ek, h.icerik, h.eksik) == (kk.OZEL, 2, b"abcdef\0", False)

    def test_kismen_ortusen_ic_basvuru_eksik(self):
        b = kk.Bolum("__DATA,__const", 0x100, 16, "veri", False, bytes(16))
        b.basvurular.append((0x104, kk.MUTLAK, 1, 0, 8))                     # 0x104–0x10c: A'yı aşıyor
        n = _sahte_nesne([b], [kk.Simge("_a", 0x100, 0, False, False), kk.Simge("_g", 0, -1, True, False),
                               kk.Simge("_b", 0x108, 0, False, False)])
        assert n.hedef_kur(0, 0).eksik and n.hedef_kur(2, 0).eksik

    def test_ozel_hedefte_ek_karsilastirilir(self):
        a = kk.Hedef(kk.OZEL, "", 2, "dizgi", b"abcdef\0")
        b = kk.Hedef(kk.OZEL, "", 3, "dizgi", b"abcdef\0")
        assert kk.hedef_karsilastir(a, b) == kk.FARKLI and kk.hedef_karsilastir(a, a) == kk.ES

    def test_bagli_kipte_ozgun_nesnenin_basindan_okunur(self):
        # özgün: adrp x8, 0x100004000; add x8, x8, #0x12 → "abcdef" + 2 (dizgi 0x100004010'da)
        sozcukler = [0xF0000008, 0x91004908, RET]
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        taban = TestBagli.TABAN
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", taban, len(metin), "metin", False, metin),
                              kk.Bolum("__TEXT,__cstring", 0x100004000, 0x20, "dizgi", False,
                                       bytes(0x10) + b"abcdef\0" + bytes(9))])
        ozgun = ikili.bagli_goruntu(taban, 12)

        def aday(icerik, ek):
            h = kk.Hedef(kk.OZEL, "", ek, "dizgi", icerik)
            return goruntu([ADRP_X8, ADD_X8_0, RET], [kk.Basvuru(0, kk.SAYFA21, h), kk.Basvuru(4, kk.SAYFA_ICI12, h)])
        cozucu = kk.BagliCozucu(ikili)
        assert kk.bayt_es_bagli(aday(b"abcdef\0", 2), ozgun, cozucu).hukum == kk.GECTI
        assert kk.bayt_es_bagli(aday(b"XYcdef\0", 2), ozgun, cozucu).hukum == kk.GECMEDI
        # içerik aynı, ek farklı: özgün bir bayt önceden okunur ("\0abcdef") → farklı
        assert kk.bayt_es_bagli(aday(b"abcdef\0", 3), ozgun, cozucu).hukum == kk.GECMEDI


class TestGKD3Dizgi:
    """İ-2: ELF dizgi bölümünde sonlandırıcı, öğe genişliğinde ve hizalı sıfır öğedir."""

    def test_derlenmis_genis_dizgi_gecmez(self, inceleme):
        for durum in ("İ-2 nesne/elf w", "İ-2 nesne/elf u"):
            assert inceleme[durum].hukum == kk.GECMEDI, (durum, inceleme[durum])

    def test_iki_baytlik_oge(self):
        # u"ĀB": ilk öğenin düşük baytı sıfır; bayt bayt arayan ilk sıfırda keserdi
        veri = b"\x00\x01B\x00\x00\x00"
        n = _sahte_nesne([kk.Bolum(".rodata.str2.2", 0x300, 6, "dizgi", False, veri, oge=2)], bicim="elf")
        h = n.hedef_kur(None, 0x302)
        assert (h.icerik, h.ek, h.eksik) == (veri, 2, False)

    def test_desteklenmeyen_genislik_ve_hizasizlik_eksik(self):
        veri = b"AB\0\0\0\0"
        n = _sahte_nesne([kk.Bolum(".rodata.str3.3", 0x300, 6, "dizgi", False, veri, oge=3)], bicim="elf")
        assert n.hedef_kur(None, 0x300).eksik
        m = _sahte_nesne([kk.Bolum(".rodata.str4.4", 0x300, 6, "dizgi", False, veri + bytes(2), oge=4)], bicim="elf")
        assert not m.hedef_kur(None, 0x300).eksik
        h = m._icerik(0, 0x302, 1, 0x302)                     # hizasız başlangıç
        assert h[0] is None and h[2]


class TestGKD3IceAktarilan:
    """İ-3: içe aktarılan adda yuvanın simgesi adayın ham simge adına eşit olmalı."""

    def test_derlenmis_durumlar_gecmez(self, inceleme):
        for durum in ("İ-3 bağlı/macho _g", "İ-3 bağlı/macho _t"):
            h = inceleme[durum]
            assert h.hukum == kk.GECMEDI and h.neden.startswith("hedef farklı"), (durum, h)

    def test_onekli_ad_ayni_sayilmaz(self):
        t = TestBagli()
        ikili, ozgun = t._ozgun(yuvalar={0x100002000: "_tolower"})
        cozucu = kk.BagliCozucu(ikili, simge_oneki="_")
        assert kk.bayt_es_bagli(t._aday(cagri="_tolower"), ozgun, cozucu).hukum == kk.GECTI
        # C'de ``_tolower`` → simge ``__tolower``: özgünün çağırdığı ``_tolower`` değil
        assert kk.bayt_es_bagli(t._aday(cagri="__tolower"), ozgun, cozucu).hukum == kk.GECMEDI
        # öbür yön: yuva ``__tolower``, aday C'de ``tolower`` (simge ``_tolower``)
        ikili, ozgun = t._ozgun(yuvalar={0x100002000: "__tolower"})
        cozucu = kk.BagliCozucu(ikili, simge_oneki="_")
        assert kk.bayt_es_bagli(t._aday(cagri="_tolower"), ozgun, cozucu).hukum == kk.GECMEDI


def _elf_bolum_turu_degistir(yol: Path, bolum_adi: str, yeni_tur: int) -> None:
    """ELF64 nesnesinde adı verilen bölümün ``sh_type``ını yerinde değiştirir (yalnız okunacak kopya)."""
    v = bytearray(yol.read_bytes())
    shoff, = struct.unpack_from("<Q", v, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", v, 0x3A)
    adlar = struct.unpack_from("<Q", v, shoff + shstrndx * shentsize + 24)[0]
    for i in range(shnum):
        o = shoff + i * shentsize
        ad = struct.unpack_from("<I", v, o)[0]
        if v[adlar + ad:].split(b"\0", 1)[0].decode() == bolum_adi:
            struct.pack_into("<I", v, o + 4, yeni_tur)
            yol.write_bytes(bytes(v))
            return
    raise AssertionError(bolum_adi)


class TestGKD3OkunmayanBasvuru:
    """İ-4: SHT_RELA dışındaki başvuru bölümü ayrılmış bölüme uygulanıyorsa o bölümün işlevleri hükümsüz."""

    def test_sahte_bolum_isaretli_islev_hukumsuz(self):
        metin = struct.pack("<II", ADD_X9, RET)
        b = kk.Bolum(".text", 0, 8, "metin", False, metin, okunmayan_basvuru=True)
        n = _sahte_nesne([b], [kk.Simge("f", 0, 0, True, False, True, 8)], bicim="elf")
        g = n.islev("f")
        assert g.okunmayan_basvuru
        h = kk.bayt_es(g, g)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "okunmayan başvuru biçimi"
        d = kk.Bolum(".data", 0x100, 8, "veri", False, bytes(8), okunmayan_basvuru=True)
        m = _sahte_nesne([d], [kk.Simge("v", 0x100, 0, False, False)], bicim="elf")
        assert m.hedef_kur(0, 0).eksik                       # içerik de eksik

    @pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")
    @pytest.mark.parametrize("tur", [9, 19, 0x40000014])
    def test_derlenmis_elf_okunmayan_tur(self, tmp_path, tur):
        c = tmp_path / "r.c"
        c.write_text("extern int g(int);\nint f(int a) { return g(a) + 1; }\n")
        o = tmp_path / "r.o"
        subprocess.run([str(CLANG), "-c", *INCELEME_ELF, *INCELEME_ORTAK, "-o", str(o), str(c)], check=True,
                       stdin=subprocess.DEVNULL, capture_output=True)
        assert kk.bayt_es(kk.Nesne.oku(o).islev("f"), kk.Nesne.oku(o).islev("f")).hukum == kk.GECTI
        _elf_bolum_turu_degistir(o, ".rela.text", tur)
        g = kk.Nesne.oku(o).islev("f")
        assert g.okunmayan_basvuru and kk.bayt_es(g, g).hukum == kk.HUKUMSUZ


NOP = 0xD503201F


class TestGKD3Sonlandirici:
    """İ-5: işlev (ve her ayrılmış parçası) sonlandırıcıyla bitmeli; iki kipte de."""

    @pytest.mark.parametrize("son", [RET, 0xD65F0BFF, 0xD65F0FFF, 0xD61F0200, 0xD61F0A1F, 0xD71F0A11,
                                     B | 0x7, 0x17FFFFFF, 0xD4200020, 0x00000000, 0x0000BEEF])
    def test_sonlandiricilar_gecer(self, son):
        # ret, retaa, retab, br x16, braaz x16, braa x16 x17, b +0x1c, b -4, brk #1, udf #0, udf #0xbeef
        assert kk.sonlandirici_mi(son)
        g = goruntu([ADD_X9, son])
        assert kk.bayt_es(g, g).hukum == kk.GECTI or kk.disari_dal(g)

    @pytest.mark.parametrize("son", [BL, 0x94000010, 0xD63F0200, 0xD73F0A11, NOP, ADD_X9, 0x54000040,
                                     0xB4000049, 0x36000049, 0xD4000001, 0x00010000])
    def test_sonlandirici_olmayanlar_hukumsuz(self, son):
        # bl, bl +0x40, blr x16, blraa x16 x17, nop, add, b.eq, cbz, tbz, svc #0, (udf değil)
        assert not kk.sonlandirici_mi(son)
        g = goruntu([ADD_X9, RET, son])
        h = kk.bayt_es(g, g)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"

    def test_cagriyla_biten_islev_ve_parca(self):
        cagri = [kk.Basvuru(4, kk.DAL26, genel("_abort"))]
        g = goruntu([ADD_X9, BL], cagri)
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ
        parca = goruntu([ADD_X9, BL], cagri, ad="_f.cold.1")
        hedef = kk.Hedef(kk.YEREL, "_f.cold.1", 0, "metin")
        ana = goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, hedef)])
        f = kk.IslevGoruntusu(ana.ad, ana.baytlar, ana.basvurular, ana.komutlar, 0, ((0, parca),))
        h = kk.bayt_es(f, f)
        assert h.hukum == kk.HUKUMSUZ and h.neden.endswith("işlev sonlandırıcıyla bitmiyor")

    def test_hukumsuz_parca_sonraki_parcanin_farkini_gizlemez(self):
        # iki parça: birincisi çağrıyla bitiyor (hükümsüz), ikincisi iki tarafta farklı → geçmedi
        # (İ-5'ten önce geçmedi olan çift geçmedi kalır; bilgi kaybı yok)
        def islev(ikinci):
            p1 = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, genel("_abort"))], ad="_f.cold.1")
            p2 = goruntu([ikinci, RET], ad="_f.cold.2")
            h1, h2 = kk.Hedef(kk.YEREL, "_f.cold.1", 0, "metin"), kk.Hedef(kk.YEREL, "_f.cold.2", 0, "metin")
            ana = goruntu([B, B, RET], [kk.Basvuru(0, kk.DAL26, h1), kk.Basvuru(4, kk.DAL26, h2)])
            return kk.IslevGoruntusu(ana.ad, ana.baytlar, ana.basvurular, ana.komutlar, 0, ((0, p1), (4, p2)))
        h = kk.bayt_es(islev(ADD_X9), islev(ADD_X10))
        assert h.hukum == kk.GECMEDI and h.neden.startswith("ayrılmış parça farklı (+0x4)")
        h = kk.bayt_es(islev(ADD_X9), islev(ADD_X9))
        assert h.hukum == kk.HUKUMSUZ and h.neden.endswith("işlev sonlandırıcıyla bitmiyor")

    def test_bagli_kipte_de(self):
        sozcukler = [ADD_X9, BL]
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        taban = TestBagli.TABAN
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", taban, 8, "metin", False, metin)])
        ozgun = ikili.bagli_goruntu(taban, 8)
        aday = goruntu([ADD_X9, BL | 0x10], [kk.Basvuru(4, kk.DAL26, genel("_FUN_100001004"))])
        h = kk.bayt_es_bagli(aday, ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"


class TestGKD3Degismez:
    """İ-6: başvurusuz ``adr`` / ``ldr`` (değişmez) işlev dışını gösteriyorsa hükümsüz; başvurusuz ``adrp`` hükümsüz."""

    @staticmethod
    def _disari(w, basvurular=()):
        return kk.disari_dal(goruntu([w, RET, 0, 0], basvurular))      # 16 bayt: [0, 16)

    def test_adr(self):
        assert not self._disari(0x10000049)            # adr x9, +8
        assert self._disari(0x10000209)                # adr x9, +0x40
        assert self._disari(0x10FFFFE9)                # adr x9, -4
        assert not self._disari(0x70000009)            # adr x9, +3 (immlo = 3): içeride
        assert kk.disari_dal(goruntu([RET, 0x70FFFFC9]))   # adr x9, -5 (+4'ten): dışarıda
        assert self._disari(0x10000089 | 0x60000000)   # adr x9, +0x13: bayt ofseti 16 + 3 → dışarıda

    def test_adrp_basvurusuz_hukumsuz(self):
        assert self._disari(ADRP_X8)
        assert not self._disari(ADRP_X8, [kk.Basvuru(0, kk.SAYFA21, genel("_v"))])
        g = goruntu([ADRP_X8, RET])
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    @pytest.mark.parametrize("taban, boy", [(0x18000009, 4), (0x58000009, 8), (0x98000009, 4), (0xD8000000, 0),
                                            (0x1C000009, 4), (0x5C000009, 8), (0x9C000009, 16)])
    def test_degismez_yukleme(self, taban, boy):
        # ldr w / x, ldrsw, prfm, ldr s / d / q (değişmez); +8'den boy kadar okunur
        icerde = taban | (2 << 5)
        assert self._disari(icerde) == (8 + max(boy, 1) > 16)
        assert self._disari(taban | (4 << 5))             # +16: işlevin sonu
        assert self._disari(taban | (0x7FFFF << 5))       # -4
        g = goruntu([taban | (0x10 << 5), RET, 0, 0])
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ
        assert not self._disari(taban | (2 << 5), [kk.Basvuru(0, kk.DESTEKSIZ, genel("_v"))])

    def test_ayrilmamis_degismez_hukumsuz(self):
        assert self._disari(0xDC000049)                    # V=1, opc=11: ayrılmamış


class TestGKD3SayfaCifti:
    """İ-7: bağlı kipte sayfa içi başvurunun tabanı eşlenen adrp'nin hedef yazmacı; sayfa beklenen adresin sayfası."""

    TABAN = TestBagli.TABAN

    def _ikili(self, sozcukler):
        metin = b"".join(struct.pack("<I", w) for w in sozcukler)
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", self.TABAN, len(metin), "metin", False, metin),
                              kk.Bolum("__TEXT,__cstring", 0x100004000, 0x20, "dizgi", False,
                                       bytes(0x10) + b"abc\0" + bytes(0xC)),
                              kk.Bolum("__DATA,__data", 0x100005000, 0x1000, "veri", True, bytes(0x1000))])
        return ikili, ikili.bagli_goruntu(self.TABAN, len(metin))

    def test_taban_yazmaci_adrp_hedefi_olmali(self):
        dizgi = ozel(b"abc\0")
        basv = [kk.Basvuru(0, kk.SAYFA21, dizgi), kk.Basvuru(4, kk.SAYFA_ICI12, dizgi)]
        # adrp x8, 0x100004000; add x8, x8|x9, #0x10; ret
        ikili, ozgun = self._ikili([0xF0000008, 0x91004108, RET])
        assert kk.bayt_es_bagli(goruntu([ADRP_X8, ADD_X8_0, RET], basv), ozgun, kk.BagliCozucu(ikili)).gecti
        ikili, ozgun = self._ikili([0xF0000008, 0x91004128, RET])
        h = kk.bayt_es_bagli(goruntu([ADRP_X8, 0x91000128, RET], basv), ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden.startswith("sayfa çifti kurulamadı")

    def test_ad_tabanli_yedekte_de_taban_denetlenir(self):
        # adrp x8, 0x100005000; ldr w0, [x8, #0x10]; ldr w1, [x8|x9, #0x14]; ret — ikinci başvuru yedekle eşlenir
        def aday(ikinci):
            return goruntu([ADRP_X8, 0xB9400100, ikinci, RET],
                           [kk.Basvuru(0, kk.SAYFA21, genel("_DAT_100005010")),
                            kk.Basvuru(4, kk.SAYFA_ICI12, genel("_DAT_100005010")),
                            kk.Basvuru(8, kk.SAYFA_ICI12, genel("_DAT_100005010", 4))])
        ikili, ozgun = self._ikili([0x90000028, 0xB9401100, 0xB9401501, RET])
        assert kk.bayt_es_bagli(aday(0xB9400101), ozgun, kk.BagliCozucu(ikili)).gecti
        ikili, ozgun = self._ikili([0x90000028, 0xB9401100, 0xB9401521, RET])
        h = kk.bayt_es_bagli(aday(0xB9400121), ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden.startswith("sayfa çifti kurulamadı")

    def test_sayfa_beklenen_adresin_sayfasi_olmali(self):
        # adrp x8, 0x100004000; ldr x0, [x8, #0x1800] → 0x100005800: sayfa içi ofset sayfayı aşıyor
        hedef = genel("_DAT_100005800")
        basv = [kk.Basvuru(0, kk.SAYFA21, hedef), kk.Basvuru(4, kk.SAYFA_ICI12, hedef)]
        ikili, ozgun = self._ikili([0xF0000008, 0xF9400100 | (0x300 << 10), RET])
        h = kk.bayt_es_bagli(goruntu([ADRP_X8, 0xF9400100, RET], basv), ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden.startswith("sayfa çifti tutarsız")


class TestGKD3Yuva:
    """İ-8: ELF GLOB_DAT / JUMP_SLOT eki sıfır değilse yuva adlandırılmaz; saplama taraması ilk br'de durur."""

    def test_elf_ekli_yuva_adlandirilmaz(self):
        dizgi = b"\0puts\0exit\0".ljust(16, b"\0")
        simgeler = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 6, 0x12, 0, 0, 0, 0)
        rela = (struct.pack("<QQq", 0x1000, (1 << 32) | 1026, 0) + struct.pack("<QQq", 0x1008, (2 << 32) | 1025, 8)
                + struct.pack("<QQq", 0x1010, (2 << 32) | 1025, 0))
        n = _sahte_nesne([], bicim="elf")
        n.veri = dizgi + simgeler + rela
        basliklar = [(0, 3, 2, 0, 0, 16, 0, 0, 1, 0), (0, 11, 2, 0, 16, 72, 0, 1, 8, 24),
                     (0, 4, 2, 0, 88, 72, 1, 0, 8, 24)]
        n._elf_yuvalar(basliklar, basliklar[2])
        assert n.yuva_adlari == {0x1000: "puts", 0x1010: "exit"}

    @staticmethod
    def _cozucu(sozcukler):
        saplama = b"".join(struct.pack("<I", w) for w in sozcukler)
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__stubs", 0x100002000, len(saplama), "saplama", False, saplama),
                              kk.Bolum("__DATA_CONST,__got", 0x100008000, 0x10, "isaretci", False, bytes(0x10))],
                             yuvalar={0x100008008: "_puts"})
        return kk.BagliCozucu(ikili)

    def test_saplama_taramasi(self):
        adrp_x16 = 0xD0000030                               # adrp x16, 0x100008000
        ldr_x16_x16 = 0xF9400610                            # ldr x16, [x16, #0x8]
        br_x16 = 0xD61F0200
        assert self._cozucu([adrp_x16, ldr_x16_x16, br_x16]).yuva_adi(0x100002000) == "_puts"
        # ldr'nin tabanı adrp'nin yazmacı değil (x17)
        assert self._cozucu([adrp_x16, 0xF9400630, br_x16]).yuva_adi(0x100002000) is None
        # br'den sonra gelen ldr saplamanın parçası değil
        assert self._cozucu([adrp_x16, br_x16, ldr_x16_x16]).yuva_adi(0x100002000) is None
        # GK-D4: br x16 sayfa yazmacını da okuduğu için yukarıdaki satırı kalem 4'ün ara komut denetimi de
        # yakalıyor; br'nin kendi denetimi, sayfa yazmacına dokunmayan br x17 ile ayrıca sınanır
        assert self._cozucu([adrp_x16, 0xD61F0220, ldr_x16_x16]).yuva_adi(0x100002000) is None


class TestGKD3Yazilabilirlik:
    """İ-9: Hedef yazılabilirlik taşır; yazılabilir / sıfır dolu özel hedef eksik; YEREL'de fark farklı."""

    def test_ozel_hedef_yazilabilir_ya_da_sifirsa_eksik(self):
        n = _sahte_nesne([kk.Bolum("__DATA,__data", 0x100, 8, "veri", True, b"abcdefgh"),
                          kk.Bolum("__DATA,__bss", 0x200, 8, "sifir", True, b""),
                          kk.Bolum("__TEXT,__const", 0x300, 8, "veri", False, b"abcdefgh")],
                         [kk.Simge("l_.yaz", 0x100, 0, False, True), kk.Simge("l_.sif", 0x200, 1, False, True),
                          kk.Simge("l_.oku", 0x300, 2, False, True)])
        h = n.hedef_kur(0, 0)
        assert h.sinif == kk.OZEL and h.yazilabilir and h.eksik
        assert n.hedef_kur(1, 0).eksik
        h = n.hedef_kur(2, 0)
        assert not h.yazilabilir and not h.eksik
        assert n.hedef_kur(None, 0x104).eksik                 # simgesiz kayıt da
        g = goruntu([ADRP_X8, RET], [kk.Basvuru(0, kk.SAYFA21, n.hedef_kur(0, 0))])
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_yerel_yazilabilirlik_farki(self):
        def yerel(yaz):
            return kk.Hedef(kk.YEREL, "_t", 0, "veri", b"\1\0\0\0", (), False, yaz)
        assert kk.hedef_karsilastir(yerel(True), yerel(False)) == kk.FARKLI
        assert kk.hedef_karsilastir(yerel(True), yerel(True)) == kk.ES
        n = _sahte_nesne([kk.Bolum("__DATA,__data", 0x100, 4, "veri", True, b"\1\0\0\0")],
                         [kk.Simge("_t", 0x100, 0, False, False)])
        assert n.hedef_kur(0, 0).yazilabilir

    @pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")
    def test_macho_bagli_ikilide_ilk_koruma(self, tmp_path):
        c = tmp_path / "v.c"
        c.write_text('int sayac = 3;\nconst char *const ad = "ab";\nint *const gosterge = &sayac;\n'
                     "int f(void) { return sayac + ad[0] + *gosterge; }\n")
        o = tmp_path / "v.dylib"
        try:
            subprocess.run([str(CLANG), "-dynamiclib", *INCELEME_MACHO, "-O2", "-o", str(o), str(c)], check=True,
                           stdin=subprocess.DEVNULL, capture_output=True)
        except subprocess.CalledProcessError:
            pytest.skip("bağlanamadı")
        n = kk.Nesne.oku(o)
        kesimler = {b.ad.split(",")[0]: b.yazilabilir for b in n.bolumler}
        assert kesimler["__TEXT"] is False and kesimler["__DATA"] is True
        if "__DATA_CONST" not in kesimler:
            pytest.skip("bağlayıcı __DATA_CONST üretmedi")
        assert kesimler["__DATA_CONST"] is True         # ilk koruma rw: adla değil korumayla


# ---------------------------------------------------------------- GK-D4
class TestGKD4Saplama:
    """GK-D4 kalem 4: arm64e saplaması (``adrp`` + ``add`` + ``ldr``) çözülmez; ``add`` yok sayılıp
    sayfanın ilk yuvası okunmaz."""

    ADRP_X17 = 0xD0000031                                    # adrp x17, 0x100008000
    ADD_X17_8 = 0x91002231                                   # add x17, x17, #0x8
    LDR_X16_X17 = 0xF9400230                                 # ldr x16, [x17]
    BRAA = 0xD71F0A11                                        # braa x16, x17

    @staticmethod
    def _cozucu(sozcukler):
        saplama = b"".join(struct.pack("<I", w) for w in sozcukler)
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__auth_stubs", 0x100002000, len(saplama), "saplama", False, saplama),
                              kk.Bolum("__DATA_CONST,__auth_got", 0x100008000, 0x10, "isaretci", False,
                                       bytes(0x10))],
                             yuvalar={0x100008000: "_exit", 0x100008008: "_abort"})
        return kk.BagliCozucu(ikili)

    def test_arm64e_saplamasi_cozulmez(self):
        # GK-D3'ün taraması add'i yok sayıp sayfa + 0'ı okurdu: "_exit" (yanlış ad)
        c = self._cozucu([self.ADRP_X17, self.ADD_X17_8, self.LDR_X16_X17, self.BRAA])
        assert c.yuva_adi(0x100002000) is None
        assert c.esle(genel("_exit"), 0x100002000) == kk.BELIRSIZ
        assert c.esle(genel("_abort"), 0x100002000) == kk.BELIRSIZ

    @pytest.mark.parametrize("ara", [0xD1002231, 0xAA0103F1, 0xB9400011, 0xF8408E3F])
    def test_sayfa_yazmacina_dokunan_ara_komut(self, ara):
        # sub x17, x17, #8; mov x17, x1; ldr w17, [x0]; ldr xzr, [x17, #8]! (geri yazmalı)
        assert self._cozucu([self.ADRP_X17, ara, self.LDR_X16_X17, self.BRAA]).yuva_adi(0x100002000) is None

    def test_baska_yazmaca_dokunan_ara_komut_engellemez(self):
        # add x9, x0, x1 sayfa yazmacına dokunmuyor: düz saplama gibi çözülür (ldr x16, [x17, #8])
        c = self._cozucu([self.ADRP_X17, ADD_X9, 0xF9400630, self.BRAA])
        assert c.yuva_adi(0x100002000) == "_abort"
        c = self._cozucu([self.ADRP_X17, 0xF9400630, self.BRAA])
        assert c.yuva_adi(0x100002000) == "_abort"


def donmez(ad="_abort", ek=0, sinif=kk.ADLI_GENEL, bolum=""):
    """Belgeli dönmez içe aktarım hedefi (okuyucunun ``donmez_ice_aktarim`` işaretlediği hâl)."""
    return kk.Hedef(sinif, ad, ek, bolum, donmez_ice_aktarim=True)


BLR_X16 = 0xD63F0200


class TestGKD4DonmezHedef:
    """GK-D4 kalem 1: belgeli dönmez içe aktarıma ``bl`` ile biten işlev sonlandırıcıyla bitmiş sayılır;
    öbür her durum ``hükümsüz`` kalır (nesne ↔ nesne kipi, sentetik)."""

    def test_ad_eslemesi_tablonun_islevi_ve_nesnenin_bicimi(self):
        from karadul.reconstruction.gerikurma import imza_tablosu
        assert len(imza_tablosu.DONMEYEN_ADLAR) == 12
        for c in imza_tablosu.DONMEYEN_ADLAR:
            assert kk.belgeli_donmez_ad("_" + c, "macho") and kk.belgeli_donmez_ad(c, "elf")
        assert kk.belgeli_donmez_ad("___stack_chk_fail", "macho")
        assert kk.belgeli_donmez_ad("__exit", "macho")            # C _exit
        assert not kk.belgeli_donmez_ad("abort", "macho")          # Mach-O'da "_" öneksiz simge C adı değil
        assert not kk.belgeli_donmez_ad("_abort", "elf")           # ELF'te simge = C adı
        assert not kk.belgeli_donmez_ad("_abort", "")              # biçim bilinmiyor
        for ad in ("_hata", "_FUN_100001234", "_serverPanic", "_siglongjmp", "_abort2"):
            assert not kk.belgeli_donmez_ad(ad, "macho"), ad

    def test_kabul(self):
        g = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez())])
        assert kk.donmez_cagriyla_biter(g) is not None and kk.sonlandiriciyla_biter(g)
        assert kk.bayt_es(g, g).hukum == kk.GECTI

    def test_isaretsiz_ice_aktarim_kabul_edilmez(self):
        # tabloda olmayan / tanımlı simge: okuyucu işaretlemez
        g = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, genel("_abort"))])
        h = kk.bayt_es(g, g)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"

    def test_ekli_hedef_kabul_edilmez(self):
        g = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez(ek=4))])
        assert kk.donmez_cagriyla_biter(g) is None
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_yerel_hedef_kabul_edilmez(self):
        g = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez(sinif=kk.YEREL, bolum="metin"))])
        assert kk.donmez_cagriyla_biter(g) is None
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_blr_kabul_edilmez(self):
        for basv in ((), (kk.Basvuru(4, kk.DAL26, donmez()),)):
            g = goruntu([ADD_X9, BLR_X16], basv)
            assert kk.donmez_cagriyla_biter(g) is None and not kk.sonlandiriciyla_biter(g)

    def test_basvuru_turu_ve_yeri(self):
        # son sözcükte başvuru yok / türü dal26 değil / iki başvuru / bl son sözcük değil
        assert kk.donmez_cagriyla_biter(goruntu([ADD_X9, BL])) is None
        assert kk.donmez_cagriyla_biter(goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.SAYFA_ICI12, donmez())])) is None
        iki = [kk.Basvuru(4, kk.DAL26, donmez()), kk.Basvuru(4, kk.MUTLAK, donmez())]
        assert kk.donmez_cagriyla_biter(goruntu([ADD_X9, BL], iki)) is None
        g = goruntu([BL, NOP], [kk.Basvuru(0, kk.DAL26, donmez())])
        assert kk.donmez_cagriyla_biter(g) is None
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_geçmedi_kural_oncesinde_verilir(self):
        # çağrıdan önceki kod farklı: dönmez kuralı geçmediyi örtmez
        a = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez())])
        b = goruntu([ADD_X10, BL], [kk.Basvuru(4, kk.DAL26, donmez())])
        assert kk.bayt_es(a, b).hukum == kk.GECMEDI
        c = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez("_exit"))])
        assert kk.bayt_es(a, c).hukum == kk.GECMEDI

    def test_parca_donmez_cagriyla_biterse_parca_gecer(self):
        parca = goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, donmez())], ad="_f.cold.1")
        hedef = kk.Hedef(kk.YEREL, "_f.cold.1", 0, "metin")
        ana = goruntu([B, RET], [kk.Basvuru(0, kk.DAL26, hedef)])
        f = kk.IslevGoruntusu(ana.ad, ana.baytlar, ana.basvurular, ana.komutlar, 0, ((0, parca),))
        assert kk.bayt_es(f, f).hukum == kk.GECTI


class TestGKD4Bagli:
    """GK-D4 kalem 1, bağlı kip: özgündeki son ``bl``'nin saplaması adayın ham simgesine bağlı olmalı;
    çıktının ad haritası kanıt değildir."""

    TABAN = TestBagli.TABAN

    def _ikili(self, son, yuvalar):
        # işlev [TABAN, TABAN + 8): add x9; son. TABAN + 8: program içi işlev (ret). 0x100002000: saplama
        metin = b"".join(struct.pack("<I", w) for w in (ADD_X9, son, RET))
        saplama = b"".join(struct.pack("<I", w) for w in (0xD0000030, 0xF9400610, 0xD61F0200))
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", self.TABAN, len(metin), "metin", False, metin),
                              kk.Bolum("__TEXT,__stubs", 0x100002000, len(saplama), "saplama", False, saplama),
                              kk.Bolum("__DATA_CONST,__got", 0x100008000, 0x10, "isaretci", False, bytes(0x10))],
                             yuvalar)
        return ikili, ikili.bagli_goruntu(self.TABAN, 8)

    SAPLAMAYA = 0x940003FF                                  # bl 0x100002000 (TABAN + 4'ten)
    ICERIYE = 0x94000001                                    # bl TABAN + 8

    def _aday(self, hedef=None):
        return goruntu([ADD_X9, BL], [kk.Basvuru(4, kk.DAL26, hedef or donmez())])

    def test_kabul(self):
        ikili, ozgun = self._ikili(self.SAPLAMAYA, {0x100008008: "_abort"})
        assert kk.bayt_es_bagli(self._aday(), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECTI

    def test_isaretsiz_aday_kabul_edilmez(self):
        ikili, ozgun = self._ikili(self.SAPLAMAYA, {0x100008008: "_abort"})
        h = kk.bayt_es_bagli(self._aday(genel("_abort")), ozgun, kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"

    def test_ad_haritasindan_gelen_ad_kanit_degil(self):
        # çıktı program içi işleve (TABAN + 8) "abort" adını vermiş: hedef eşlemesi adresle eş der,
        # ama özgünde o bl bir içe aktarım yuvasına gitmiyor → hükümsüz
        ikili, ozgun = self._ikili(self.ICERIYE, {0x100008008: "_abort"})
        cozucu = kk.BagliCozucu(ikili, {"abort": self.TABAN + 8}, simge_oneki="_")
        assert cozucu.esle(donmez(), self.TABAN + 8) == kk.ES
        h = kk.bayt_es_bagli(self._aday(), ozgun, cozucu)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"

    def test_ad_haritasi_saplamayi_gosterse_de_yuva_adi_denetlenir(self):
        # ad haritası "abort"u saplamanın adresine eşlemiş (hedef eşlemesi adresle eş der); saplama ise _exit'e bağlı
        ikili, ozgun = self._ikili(self.SAPLAMAYA, {0x100008008: "_exit"})
        cozucu = kk.BagliCozucu(ikili, {"abort": 0x100002000}, simge_oneki="_")
        assert cozucu.esle(donmez(), 0x100002000) == kk.ES
        h = kk.bayt_es_bagli(self._aday(), ozgun, cozucu)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"

    def test_yuva_baska_ada_bagliysa_gecmez(self):
        ikili, ozgun = self._ikili(self.SAPLAMAYA, {0x100008008: "_exit"})
        assert kk.bayt_es_bagli(self._aday(), ozgun, kk.BagliCozucu(ikili)).hukum == kk.GECMEDI

    def test_yuva_ham_adla_aynı_olmali(self):
        # özgün C "exit"i (simge _exit) çağırıyor; aday C "_exit"i (simge __exit): ikisi de dönmez ama ayrı işlev
        ikili, ozgun = self._ikili(self.SAPLAMAYA, {0x100008008: "_exit"})
        cozucu = kk.BagliCozucu(ikili, simge_oneki="_")
        assert kk.bayt_es_bagli(self._aday(donmez("__exit")), ozgun, cozucu).hukum == kk.GECMEDI
        assert kk.bayt_es_bagli(self._aday(donmez("_exit")), ozgun, cozucu).hukum == kk.GECTI

    def test_arm64e_saplamasinda_hukumsuz(self):
        # kalem 4 ile birlikte: adrp + add + ldr saplaması çözülmez; yanlış yuva adıyla kabul yok
        metin = b"".join(struct.pack("<I", w) for w in (ADD_X9, self.SAPLAMAYA))
        saplama = b"".join(struct.pack("<I", w) for w in (0xD0000031, 0x91002231, 0xF9400230, 0xD71F0A11))
        ikili = _sahte_ikili([kk.Bolum("__TEXT,__text", self.TABAN, 8, "metin", False, metin),
                              kk.Bolum("__TEXT,__auth_stubs", 0x100002000, 16, "saplama", False, saplama),
                              kk.Bolum("__DATA_CONST,__auth_got", 0x100008000, 0x10, "isaretci", False, bytes(0x10))],
                             {0x100008000: "_abort", 0x100008008: "_exit"})
        h = kk.bayt_es_bagli(self._aday(), ikili.bagli_goruntu(self.TABAN, 8), kk.BagliCozucu(ikili))
        assert h.hukum == kk.HUKUMSUZ and h.neden.startswith("hedef eşlenemedi")


DONMEZ_KAYNAK = r"""
_Noreturn void abort(void);
_Noreturn void exit(int);
_Noreturn void hata(int);
_Noreturn void FUN_100001234(int);
extern int is(int);
void ab(int a) { is(a); abort(); }
void ex(int a) { is(a); exit(a + 3); }
void ha(int a) { is(a); hata(a + 3); }
void fu(int a) { is(a); FUN_100001234(a + 3); }
int ss(int a) { char t[64]; for (int i = 0; i < 64; i++) t[i] = (char)(a + i); return is(t[a & 63]); }
int so(int a) {
    if (__builtin_expect(a < 0, 0)) {
        int t = a * 31 + 7;
        t = is(t) + is(t + 1) + is(t + 2) + is(t * 3) + is(t - 9);
        t = is(t) * is(t + 4) - is(t + 11);
        is(t + 5);
        abort();
    }
    return is(a) + 1;
}
"""


@pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")
class TestGKD4Derleyiciyle:
    """GK-D4 kalem 1, gerçek nesneler (yalnız ``clang -c`` / ``-dynamiclib``; hiçbir çıktı çalıştırılmaz)."""

    @staticmethod
    def _derle(dizin: Path, ad: str, kaynak: str, uclu="arm64-apple-macos", ek=("-fstack-protector-all",),
               bagla=False):
        c = dizin / f"{ad}.c"
        c.write_text(kaynak)
        o = dizin / (f"{ad}.dylib" if bagla else f"{ad}.o")
        komut = [str(CLANG), "-dynamiclib" if bagla else "-c", f"--target={uclu}", "-O2", *ek, "-o", str(o), str(c)]
        try:
            subprocess.run(komut, check=True, stdin=subprocess.DEVNULL, capture_output=True, cwd=str(dizin))
        except subprocess.CalledProcessError as e:
            pytest.skip(f"derleme / bağlama olmadı: {e.stderr[-200:]!r}")
        return kk.Nesne.oku(o)

    def test_macho_kabul_ve_ret(self, tmp_path):
        a = self._derle(tmp_path, "a", DONMEZ_KAYNAK).islevler(coz=False)
        b = self._derle(tmp_path, "b", DONMEZ_KAYNAK).islevler(coz=False)
        # dönmez içe aktarımla biten: _abort, _exit, ___stack_chk_fail; parça (_so.cold.1) _abort ile
        for ad, son in (("_ab", "_abort"), ("_ex", "_exit"), ("_ss", "___stack_chk_fail"),
                        ("_so", "___stack_chk_fail")):
            r = kk.donmez_cagriyla_biter(a[ad])
            assert r is not None and r.hedef.ad == son, ad
            assert kk.bayt_es(a[ad], b[ad]).hukum == kk.GECTI, ad
        if a["_so"].parcalar:
            assert kk.donmez_cagriyla_biter(a["_so"].parcalar[0][1]).hedef.ad == "_abort"
        # tabloda olmayan içe aktarım (program içi dönmez işlev, FUN_ adı): hükümsüz kalır
        for ad in ("_ha", "_fu"):
            h = kk.bayt_es(a[ad], b[ad])
            assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor", ad

    def test_cagri_oncesi_fark_gecmez(self, tmp_path):
        a = self._derle(tmp_path, "a", DONMEZ_KAYNAK).islevler(coz=False)
        c = self._derle(tmp_path, "c", DONMEZ_KAYNAK.replace("{ is(a); abort(); }", "{ is(a + 1); abort(); }")
                        ).islevler(coz=False)
        assert kk.bayt_es(a["_ab"], c["_ab"]).hukum == kk.GECMEDI

    @pytest.mark.parametrize("uclu, onek", [("arm64-apple-macos", "_"), ("aarch64-unknown-linux-gnu", "")])
    def test_ayni_birimde_tanimli_abort_kabul_edilmez(self, tmp_path, uclu, onek):
        kaynak = ("extern int is(int);\n__attribute__((noreturn, noinline)) void abort(void) { for (;;) is(0); }\n"
                  "void f(int a) { is(a); abort(); }\n")
        n = self._derle(tmp_path, "t", kaynak, uclu, ek=("-Wno-everything", "-ffreestanding"))
        assert next(s for s in n.simgeler if s.ad == onek + "abort").tanimsiz is False
        g = n.islevler(coz=False)[onek + "f"]
        assert g.basvurular[-1].hedef.ad == onek + "abort"
        assert kk.donmez_cagriyla_biter(g) is None
        assert kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_macho_oneksiz_simge_kabul_edilmez(self, tmp_path):
        kaynak = ('extern int is(int);\n_Noreturn void k(void) __asm__("abort");\n'
                  "void f(int a) { is(a); k(); }\n")
        n = self._derle(tmp_path, "k", kaynak, ek=())
        g = n.islevler(coz=False)["_f"]
        assert g.basvurular[-1].hedef.ad == "abort"
        assert kk.donmez_cagriyla_biter(g) is None and kk.bayt_es(g, g).hukum == kk.HUKUMSUZ

    def test_ortak_simge_tanimsiz_sayilmaz(self, tmp_path):
        n = self._derle(tmp_path, "o", "int ortak;\nint f(void) { return ortak; }\n", ek=("-fcommon",))
        s = next(s for s in n.simgeler if s.ad == "_ortak")
        assert s.bolum < 0 and s.tanimsiz is False

    def test_elf(self, tmp_path):
        ek = ("-ffreestanding", "-fstack-protector-all")
        a = self._derle(tmp_path, "a", DONMEZ_KAYNAK, "aarch64-unknown-linux-gnu", ek).islevler(coz=False)
        b = self._derle(tmp_path, "b", DONMEZ_KAYNAK, "aarch64-unknown-linux-gnu", ek).islevler(coz=False)
        for ad in ("ab", "ex"):
            assert kk.donmez_cagriyla_biter(a[ad]) is not None, ad
            assert kk.bayt_es(a[ad], b[ad]).hukum == kk.GECTI, ad
        assert kk.bayt_es(a["ha"], b["ha"]).hukum == kk.HUKUMSUZ
        # ELF'te "_abort" simgesi C adı "_abort"tır (tabloda yok)
        kaynak = "extern int is(int);\n_Noreturn void _abort(void);\nvoid f(int a) { is(a); _abort(); }\n"
        g = self._derle(tmp_path, "u", kaynak, "aarch64-unknown-linux-gnu", ("-ffreestanding",)).islev("f")
        assert g.basvurular[-1].hedef.ad == "_abort" and kk.donmez_cagriyla_biter(g) is None

    def test_bagli_kabul_ve_ad_haritasi(self, tmp_path):
        # özgün dylib: son çağrı abort (saplama) ya da program içi dönmez işlev; aday nesne: abort
        ortak = "_Noreturn void abort(void);\n_Noreturn void exit(int);\n"
        ozgun = self._derle(tmp_path, "oz", ortak + "void ab(int a) { if (a) exit(a); abort(); }\n"
                            "__attribute__((noinline)) _Noreturn void ic(void) { for (;;) exit(1); }\n"
                            "void ia(void) { ic(); }\n", ek=(), bagla=True)
        aday = self._derle(tmp_path, "ad", ortak + "void ab(int a) { if (a) exit(a); abort(); }\n"
                           "void ia(void) { abort(); }\n", ek=())
        cozucu = kk.BagliCozucu(ozgun, {}, simge_oneki="_")
        ag = aday.islev("_ab")
        assert kk.donmez_cagriyla_biter(ag) is not None
        assert kk.bayt_es_bagli(ag, _bagli_islev(ozgun, ag, "_ab"), cozucu).hukum == kk.GECTI
        # çıktı ozgun'un ic işlevine "abort" adını vermiş olsun: ad haritası kanıt değil
        ag = aday.islev("_ia")
        og = _bagli_islev(ozgun, ag, "_ia")
        if ag.baytlar[:-4] != og.baytlar[:-4]:
            pytest.skip("derleyici iki işlevi farklı derledi")
        ic = next(s.adres for s in ozgun.simgeler if s.ad == "_ic" and s.bolum >= 0)
        cozucu = kk.BagliCozucu(ozgun, {"abort": ic}, simge_oneki="_")
        h = kk.bayt_es_bagli(ag, og, cozucu)
        assert h.hukum == kk.HUKUMSUZ and h.neden == "işlev sonlandırıcıyla bitmiyor"
