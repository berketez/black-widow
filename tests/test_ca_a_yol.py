"""ÇA-A: çıktı ağacının saf çekirdeği (``karadul/reconstruction/cikti_agaci.py``).

Tasarım: ``docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md`` §3–§6. Her dal için yapay
girdili test; gerçek çıktılarda 0 örnekli dallar (ObjC kategorisi, dizin adı harf çakışması, 200
karakterlik yol sınırı, Windows'un ayrılmış adları, kurucunun kendi adları) yalnız burada sınanır.
Adlar Go standart kitaplığından ve tasarım belgesindeki örneklerden (üçüncü taraf adı yok).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

from karadul.core.naming_labels import (
    AD_ESIGI,
    LABEL_CERTAIN,
    LABEL_METADATA,
    LABEL_UNVERIFIED,
    LABEL_VERIFIED,
    SOURCE_GO_PCLNTAB,
    SOURCE_OBJC_METHOD,
    SOURCE_SWIFT_TYPE,
)
from karadul.core.tembel_secim import GO_SINIF_ESLEME
from karadul.pipeline.steps._feedback_naming_candidates import c_identifier
from karadul.reconstruction import cikti_agaci as ca
from karadul.reconstruction.cikti_agaci import AdKaydi

KOK = Path(__file__).resolve().parents[1]
ORNEK_ANA_MODULU = "example.com/app"


def go(ozgun: str, guven: float = 0.9999, etiket: str = LABEL_METADATA) -> AdKaydi:
    """Go üst veri kaydı: koddaki ad ürünün kuralıyla (``c_identifier``)."""
    return AdKaydi(ad=c_identifier(ozgun), etiket=etiket, guven=guven, kaynak=SOURCE_GO_PCLNTAB,
                   kanal="ust_veri:go_pclntab", ozgun_ad=ozgun)


def objc(ozgun: str) -> AdKaydi:
    return AdKaydi(ad=c_identifier(ozgun), etiket=LABEL_METADATA, guven=0.9909,
                   kaynak=SOURCE_OBJC_METHOD, kanal="ust_veri:objc_method", ozgun_ad=ozgun)


def swift(ozgun: str, ad: str) -> AdKaydi:
    return AdKaydi(ad=ad, etiket=LABEL_METADATA, guven=0.9985, kaynak=SOURCE_SWIFT_TYPE,
                   kanal="ust_veri:swift_type_accessor", ozgun_ad=ozgun)


def c(ad: str, etiket: str = LABEL_CERTAIN, guven: float | None = 0.916) -> AdKaydi:
    return AdKaydi(ad=ad, etiket=etiket, guven=guven, kaynak="c_namer", kanal="ks1:func_kalibi")


def kume(adres: int, dizin: str = "subsystem_misc") -> str:
    return f"src/{dizin}/FUN_{adres:x}.c"


def plan(kume_yollari, kayitlar, ana_modul=ORNEK_ANA_MODULU, **kw):
    return ca.yol_plani(kume_yollari, kayitlar, ana_modul, **kw)


def tek(kayit, kume_yolu=None, adres=0x1000, ana_modul=ORNEK_ANA_MODULU, **kw) -> ca.YolKarari:
    sonuc, _ = plan({adres: kume_yolu or kume(adres)}, {adres: kayit}, ana_modul, **kw)
    return sonuc[adres]


# --- §4: hangi ad girer -------------------------------------------------------------------------

class TestUygun:
    def test_uc_etiket_girer(self):
        for etiket in (LABEL_CERTAIN, LABEL_VERIFIED, LABEL_METADATA):
            assert ca.uygun(c("foo", etiket=etiket, guven=0.95))

    def test_dogrulanmadi_yuksek_guvenle_de_girmez(self):
        assert not ca.uygun(c("foo", etiket=LABEL_UNVERIFIED, guven=0.992))

    def test_esik_tam_degerinde_girer_altinda_girmez(self):
        assert ca.uygun(c("foo", guven=AD_ESIGI))
        assert not ca.uygun(c("foo", guven=AD_ESIGI - 1e-9))
        assert not ca.uygun(c("foo", guven=0.896))      # ks1:func_aktarma

    def test_guven_yok_ya_da_sayi_degil(self):
        for guven in (None, True, "0.99", float("nan")):
            assert not ca.uygun(AdKaydi(ad="foo", etiket=LABEL_CERTAIN, guven=guven))

    def test_ad_tanimlayici_degilse_girmez(self):
        for ad in (None, "", "1foo", "a.b", "a b", "a/b"):
            assert not ca.uygun(c(ad))
        assert not ca.uygun(None)

    def test_uygun_olmayan_yerinde_kalir(self):
        k = tek(c("foo", etiket=LABEL_UNVERIFIED, guven=0.99), adres=0x2a)
        assert (k.yol, k.yol_kaynagi, k.donusum) == ("src/subsystem_misc/FUN_2a.c", "kume", ())

    def test_kayitsiz_yerinde_kalir(self):
        sonuc, _ = plan({0x10: kume(0x10)}, {})
        assert sonuc[0x10].yol == "src/subsystem_misc/FUN_10.c"


# --- §3.0: giriş, taslak, birleşik ----------------------------------------------------------------

class TestGenelKural:
    def test_giris_ve_taslak_yerinde_adli_olsa_bile(self):
        sonuc, _ = plan({1: "src/main.c", 2: "src/import_thunks/import_thunks.c"},
                        {1: go("main.main"), 2: c("strlen")})
        assert (sonuc[1].yol, sonuc[1].yol_kaynagi) == ("src/main.c", "giris")
        assert (sonuc[2].yol, sonuc[2].yol_kaynagi) == ("src/import_thunks/import_thunks.c",
                                                         "taslak")

    def test_uygun_adli_birlesik_dosyadan_cikar_kalan_yerinde(self):
        yollar = {1: "src/subsystem_misc/thunks_and_stubs.c", 2: "src/subsystem_misc/thunks_and_stubs.c"}
        sonuc, _ = plan(yollar, {1: c("foo")})
        assert sonuc[1].birlesik and sonuc[1].yol == "src/subsystem_misc/foo.c"
        assert sonuc[2].yol == "src/subsystem_misc/thunks_and_stubs.c"

    def test_birlesik_tanimi(self):
        yollar = {1: "src/a/x.c", 2: "src/a/x.c", 3: "src/a/thunks_and_stubs_part2.c",
                  4: "src/import_thunks/import_thunks.c", 5: "src/a/FUN_5.c"}
        assert ca.birlesik_adresler(yollar) == {1, 2, 3, 4}


# --- §3.1: Go -------------------------------------------------------------------------------------

class TestGo:
    def test_standart_calisma_zamani(self):
        assert tek(go("runtime.sigprocmask_trampoline")).yol == \
            "src/go/standart/runtime/sigprocmask_trampoline.c"

    def test_gosterici_alici_dosya_adinda(self):
        k = tek(go("net/http.(*http2bufferedWriter).Write"))
        assert k.yol == "src/go/standart/net/http/http2bufferedWriter_Write.c"
        assert (k.paket, k.okuyucu_sinifi, k.sinif_dizini) == ("net/http", "standart", "standart")

    def test_derleyici_ad_alani_tek_dizin(self):
        k = tek(go("type:.eq.syscall.SockaddrUnix"))
        assert k.yol == "src/go/standart/type_/eq_syscall_SockaddrUnix.c"
        assert ca.DONUSUM_DIZIN_KARAKTERI in k.donusum
        # tipin paketine yerleştirilmez (``type:.eq.net/http.T`` → ``type_``)
        assert tek(go("type:.eq.net/http.Header")).yol.startswith("src/go/standart/type_/")

    def test_sinif_dizinleri(self):
        assert tek(go("example.com/app/cmd.Run")).yol == "src/go/kendi/example.com/app/cmd/Run.c"
        assert tek(go("main.run")).yol == "src/go/kendi/main/run.c"
        assert tek(go("golang.org/x/sync/errgroup.(*Group).Wait")).yol == \
            "src/go/bagimlilik/golang.org/x/sync/errgroup/Group_Wait.c"
        assert tek(go("example.com/app/vendor/golang.org/x/text.F")).yol.startswith(
            "src/go/bagimlilik/example.com/app/vendor/")
        assert tek(go("vendor/golang.org/x/net/dns/dnsmessage.F")).yol.startswith(
            "src/go/standart/vendor/golang.org/")
        assert tek(go("go_buildid_like")).yol == "src/go/bilinmiyor/go_buildid_like.c"   # paketsiz

    def test_ana_modul_yoksa_kendi_kod_bagimliliga_duser(self):
        # §10 madde 1: buildinfo soyulmuşsa sınıf kural tabanlıdır (ölçümü ÇA-C / ÇA-H).
        assert tek(go("example.com/app/cmd.Run"), ana_modul=None).yol.startswith("src/go/bagimlilik/")

    def test_sinif_dizinsiz_kol_tek_parametre(self):
        k = tek(go("runtime.sigprocmask_trampoline"), go_sinif_dizini=False)
        assert k.yol == "src/go/runtime/sigprocmask_trampoline.c"
        assert k.sinif_dizini == "standart"

    def test_sinif_dizini_adlari_tek_sozlukten(self):
        assert ca.GO_SINIF_DIZINI == {k: v.lower() for k, v in GO_SINIF_ESLEME.items()}
        assert set(ca.GO_SINIF_DIZINI.values()) == {"kendi", "bagimlilik", "standart"}
        assert ca.GO_BILINMIYOR_DIZINI == "bilinmiyor"

    def test_kapanis_ust_fonksiyonun_yaninda(self):
        sonuc, _ = plan({1: kume(1), 2: kume(2)},
                        {1: go("database/sql.(*DB).openNewConnection"),
                         2: go("database/sql.(*DB).openNewConnection.deferwrap1")})
        assert sonuc[1].yol == "src/go/standart/database/sql/DB_openNewConnection.c"
        assert sonuc[2].yol == "src/go/standart/database/sql/DB_openNewConnection_deferwrap1.c"

    def test_yuzde_2e_kacisi_noktaya_doner(self):
        k = tek(go("example.com/app/gopkg%2ein/yaml.Unmarshal"))
        assert k.yol == "src/go/kendi/example.com/app/gopkg.in/yaml/Unmarshal.c"

    def test_onek_dusulemiyorsa_ad_oldugu_gibi(self):
        assert ca.onek_dus("net_http_Serve", "net/http") == "Serve"
        assert ca.onek_dus("Serve", "net/http") == "Serve"
        assert ca.onek_dus("net_http_", "net/http") == "net_http_"
        assert ca.onek_dus("runtime_x", None) == "runtime_x"

    def test_ozgun_adsiz_go_kaydi_kume_dizininde(self):
        k = tek(AdKaydi(ad="runtime_x", etiket=LABEL_METADATA, guven=0.9999,
                        kaynak=SOURCE_GO_PCLNTAB), adres=0x7)
        assert (k.yol, k.yol_kaynagi) == ("src/subsystem_misc/runtime_x.c", "kume_ad")


# --- §3.2 ObjC, §3.3 Swift, §3.4 RTTI, §3.5 C ----------------------------------------------------

class TestDiller:
    def test_objc_sinif_dizin_yontem_dosya(self):
        k = tek(objc("-[AppDelegate applicationDidFinishLaunching:]"))
        assert k.yol == "src/objc/AppDelegate/applicationDidFinishLaunching.c"
        assert k.objc == ("-", "AppDelegate", None)

    def test_objc_kategori_alt_dizini(self):
        # Gerçek ikilide ölçülmedi (Ek A: kategorili kayıt 0 / 151, 0 / 32, 0 / 127).
        k = tek(objc("+[NSString(KaradulEk) stringWithX:]"))
        assert k.yol == "src/objc/NSString/cat-KaradulEk/KaradulEk_stringWithX.c"
        assert k.objc == ("+", "NSString", "KaradulEk")

    def test_objc_arti_eksi_ayni_govdede_adres_eki(self):
        sonuc, say = plan({1: kume(1), 2: kume(2)},
                          {1: AdKaydi("A_x", LABEL_METADATA, 0.99, SOURCE_OBJC_METHOD, None, "+[A x]"),
                           2: AdKaydi("A_x", LABEL_METADATA, 0.99, SOURCE_OBJC_METHOD, None, "-[A x]")})
        assert (sonuc[1].yol, sonuc[2].yol) == ("src/objc/A/x_1.c", "src/objc/A/x_2.c")
        assert (say.grup, say.uye) == (1, 2)

    def test_objc_cozulemeyen_ozgun_ad_kume_dizininde(self):
        k = tek(objc("not_an_objc_name"), adres=0x9)
        assert (k.yol, k.yol_kaynagi) == ("src/subsystem_misc/not_an_objc_name.c", "kume_ad")

    def test_swift_modul_dizin_govde_tam_ad(self):
        k = tek(swift("type metadata accessor for KaradulApp.WindowManager",
                      "type_metadata_accessor_for_KaradulApp_WindowManager"))
        assert k.yol == "src/swift/KaradulApp/type_metadata_accessor_for_KaradulApp_WindowManager.c"
        assert tek(swift("type metadata accessor for __C.CGRect", "tma_C_CGRect")).yol == \
            "src/swift/__C/tma_C_CGRect.c"
        assert tek(swift("type metadata accessor for M<A>", "tma_M")).yol == "src/swift/M/tma_M.c"

    def test_rtti_ve_bilinmeyen_kanal_dizine_girmez(self):
        k = tek(AdKaydi("ns_Cls_m", LABEL_METADATA, 0.99, "rtti", None, "ns::Cls::m"), adres=0xb)
        assert (k.yol, k.yol_kaynagi) == ("src/subsystem_misc/ns_Cls_m.c", "kume_ad")

    def test_c_kume_dizininde_ad_dosya_adinda(self):
        k = tek(c("cmd_find_target"), kume_yolu="src/subsystem_group_3/FUN_10.c", adres=0x10)
        assert (k.yol, k.yol_kaynagi) == ("src/subsystem_group_3/cmd_find_target.c", "kume_ad")


# --- §5: karakter kümesi, ayrılmış adlar, uzunluk ------------------------------------------------

class TestDosyaSistemi:
    def test_parca_kirpma_ve_bos(self):
        d: list[str] = []
        assert ca.parca("..a..b.", d) == "a.b" and d == ["dizin_karakteri"]
        assert ca.parca("", []) == "_"
        assert ca.parca("a b:c*", []) == "a_b_c_"
        assert ca.parca("plain", d2 := []) == "plain" and d2 == []

    def test_windows_ayrilmis_adlar(self):
        # Gerçek ikilide ölçülmedi.
        for ad in ("con", "PRN", "aux", "nul", "com1", "LPT9", "con.x"):
            d: list[str] = []
            assert ca.parca(ad, d) == ad + "_"
            assert d == ["ayrilmis_ad", "dizin_karakteri"]
        assert ca.parca("com0", []) == "com0" and ca.parca("console", []) == "console"
        k = tek(go("example.com/app/aux.con"))
        assert k.yol == "src/go/kendi/example.com/app/aux_/con_.c"
        assert ca.DONUSUM_AYRILMIS_AD in k.donusum

    def test_kurucunun_kendi_adi_adres_eki_alir(self):
        # Gerçek ikilide: ön kayıt §4 madde 1 (Go ``main.main``).
        sonuc, say = plan({0x70: kume(0x70), 0x71: kume(0x71), 0x72: kume(0x72)},
                          {0x70: go("main.main"), 0x71: c("Thunks_And_Stubs_part12"),
                           0x72: c("mainx")})
        assert sonuc[0x70].yol == "src/go/kendi/main/main_70.c"
        assert sonuc[0x71].yol == "src/subsystem_misc/Thunks_And_Stubs_part12_71.c"
        assert sonuc[0x72].yol == "src/subsystem_misc/mainx.c"
        assert say.kurucu_adi == 2 and (say.grup, say.uye) == (0, 0)
        assert ca.DONUSUM_KURUCU_ADI in sonuc[0x70].donusum
        assert ca.DONUSUM_CAKISMA_EKI not in sonuc[0x70].donusum

    def test_govde_siniri_120(self):
        uzun = "example.com/app/p.F" + "x" * 200
        k = tek(go(uzun))
        tam = c_identifier(uzun)
        beklenen = tam[len("example_com_app_p_"):][:111] + "-" + hashlib.sha1(
            tam.encode()).hexdigest()[:8]
        assert k.govde == beklenen and len(k.govde) == ca.GOVDE_SINIRI
        assert ca.DONUSUM_KISALTMA in k.donusum
        tam_sinir = "example.com/app/p." + "y" * ca.GOVDE_SINIRI
        assert len(tek(go(tam_sinir)).govde) == ca.GOVDE_SINIRI
        assert ca.DONUSUM_KISALTMA not in tek(go(tam_sinir)).donusum
        assert ca.DONUSUM_KISALTMA in tek(go(tam_sinir + "y")).donusum

    def test_yol_siniri_200(self):
        # Gerçek ikilide ölçülmedi (Ek A: en uzun yol 180).
        paket = "example.com/app/" + "/".join(["d" * 20] * 6)
        k = tek(go(paket + ".Fonksiyon_" + "z" * 80))
        assert len(k.yol) == ca.YOL_SINIRI
        assert ca.DONUSUM_YOL_SINIRI in k.donusum
        assert re.fullmatch(r".*-[0-9a-f]{8}\.c", k.yol)

    def test_yol_siniri_ekten_once_keser_ek_korunur(self):
        paket = "example.com/app/" + "/".join(["e" * 20] * 6)
        ad = paket + ".Ayni_" + "w" * 80
        sonuc, say = plan({0xa1: kume(0xa1), 0xa2: kume(0xa2)}, {0xa1: go(ad), 0xa2: go(ad)})
        assert sonuc[0xa1].yol.endswith("_a1.c") and sonuc[0xa2].yol.endswith("_a2.c")
        assert len(sonuc[0xa1].yol) == len(sonuc[0xa2].yol) == ca.YOL_SINIRI
        assert say.cozumden_sonra_cakisan_yol == 0 and say.yol_siniri == 2

    def test_dizin_tek_basina_sinirdan_uzunsa_sayilir(self):
        paket = "example.com/app/" + "/".join(["f" * 60] * 4)
        sonuc, say = plan({1: kume(1)}, {1: go(paket + ".G")})
        assert say.yol_siniri_asilan == 1 and len(sonuc[1].yol) > ca.YOL_SINIRI


# --- §5.2: çakışma --------------------------------------------------------------------------------

class TestCakisma:
    def test_yalniz_harf_farki_hepsi_ek_alir(self):
        sonuc, say = plan({0x20: kume(0x20), 0x10: kume(0x10)},
                          {0x20: go("time.NewTimer"), 0x10: go("time.newTimer")})
        assert sonuc[0x20].yol == "src/go/standart/time/NewTimer_20.c"
        assert sonuc[0x10].yol == "src/go/standart/time/newTimer_10.c"
        assert (say.grup, say.uye, say.yalniz_harf_farki_olan_grup) == (1, 2, 1)
        assert say.cozumden_sonra_cakisan_yol == 0

    def test_uclu_grup(self):
        sonuc, say = plan({1: kume(1), 2: kume(2), 3: kume(3)},
                          {1: c("Foo"), 2: c("foo"), 3: c("FOO")})
        assert sorted(k.yol for k in sonuc.values()) == [
            "src/subsystem_misc/FOO_3.c", "src/subsystem_misc/Foo_1.c", "src/subsystem_misc/foo_2.c"]
        assert (say.grup, say.uye) == (1, 3)

    def test_yerinde_kalan_dosyayla_cakisan_yalniz_kendisi_ek_alir(self):
        yollar = {1: "src/subsystem_misc/cmd_x.c", 2: kume(2)}
        sonuc, say = plan(yollar, {2: c("cmd_x")})
        assert sonuc[1].yol == "src/subsystem_misc/cmd_x.c"
        assert sonuc[2].yol == "src/subsystem_misc/cmd_x_2.c"
        assert (say.grup, say.uye, say.eski_yolla_cakisan_grup) == (1, 1, 1)

    def test_bosalan_yol_baskasina_verilebilir(self):
        # 1 Ghidra adlıydı (foo.c), ad alıp taşınır; 2'nin adı foo: boşalan yola iner, ek yok.
        sonuc, say = plan({1: "src/a/foo.c", 2: "src/a/FUN_2.c"}, {1: c("bar"), 2: c("foo")})
        assert (sonuc[1].yol, sonuc[2].yol) == ("src/a/bar.c", "src/a/foo.c")
        assert say.grup == 0

    def test_tekillik_dizin_basina(self):
        sonuc, say = plan({1: kume(1), 2: kume(2)}, {1: go("net/http.init"), 2: go("os.init")})
        assert (sonuc[1].yol, sonuc[2].yol) == ("src/go/standart/net/http/init.c",
                                                 "src/go/standart/os/init.c")
        assert say.grup == 0

    def test_dizin_adi_harf_cakismasi(self):
        # Gerçek ikilide ölçülmedi (yedi çıktıda 0 örnek).
        sonuc, say = plan({1: kume(1), 2: kume(2), 3: kume(3)},
                          {1: go("example.com/app/Pkg.F"), 2: go("example.com/app/pkg.G"),
                           3: go("example.com/app/pkg/sub.H")})
        ozet = hashlib.sha1(b"src/go/kendi/example.com/app/pkg").hexdigest()[:4]
        assert sonuc[1].yol == "src/go/kendi/example.com/app/Pkg/F.c"
        assert sonuc[2].yol == f"src/go/kendi/example.com/app/pkg-{ozet}/G.c"
        assert sonuc[3].yol == f"src/go/kendi/example.com/app/pkg-{ozet}/sub/H.c"
        assert ca.DONUSUM_DIZIN_HARF_EKI in sonuc[2].donusum
        assert ca.DONUSUM_DIZIN_HARF_EKI in sonuc[3].donusum
        assert ca.DONUSUM_DIZIN_HARF_EKI not in sonuc[1].donusum
        assert say.dizin_harf_eki == 1
        assert ca.agac_sayimi({k.yol: 1 for k in sonuc.values()})["harf_duyarsiz_cakisan_dizin"] == 0

    def test_dizin_harf_cakismasinda_bugunku_dizin_sabit(self):
        # ``src/Go`` bugünkü ağaçta var (yerinde kalan dosya): addan türemiş ``src/go`` ek alır.
        sonuc, _ = plan({1: "src/Go/FUN_1.c", 2: kume(2)}, {2: go("os.Exit")})
        assert sonuc[1].yol == "src/Go/FUN_1.c"
        ozet = hashlib.sha1(b"src/go").hexdigest()[:4]
        assert sonuc[2].yol == f"src/go-{ozet}/standart/os/Exit.c"


# --- Özellikler -----------------------------------------------------------------------------------

def _karisik_girdi(tohum: int, n: int = 400):
    rnd = random.Random(tohum)
    paketler = ["runtime", "net/http", "Net/http", "time", "example.com/app/cmd", "main", "aux",
                "golang.org/x/sync/errgroup", "type:.eq.os", "example.com/app/" + "p" * 70]
    yollar, kayitlar = {}, {}
    for i in range(n):
        adres = 0x100000 + i * 16
        yollar[adres] = (f"src/subsystem_group_{i % 7}/FUN_{adres:x}.c" if i % 11
                         else "src/subsystem_misc/thunks_and_stubs.c")
        tur = rnd.randrange(6)
        if tur == 0:
            continue
        if tur == 1:
            kayitlar[adres] = c(rnd.choice(["Foo", "foo", "bar", "main", "con", "x" * 150]),
                                guven=rnd.choice([0.916, 0.5, None]))
        elif tur == 2:
            kayitlar[adres] = objc(rnd.choice(["-[A x]", "+[A x]", "-[B(C) y:]", "-[b z]"]))
        else:
            p = rnd.choice(paketler)
            kayitlar[adres] = go(f"{p}.{rnd.choice(['F', 'f', 'init', 'G' * 130, 'main'])}")
    return yollar, kayitlar


class TestOzellikler:
    @pytest.mark.parametrize("tohum", [0, 1, 2])
    def test_girdi_sirasi_karisinca_dizin_bayt_esit(self, tohum):
        yollar, kayitlar = _karisik_girdi(tohum)
        metin = ca.dizin_metni(ca.dizin_kur(yollar, kayitlar, ORNEK_ANA_MODULU, program="t"))
        rnd = random.Random(tohum + 100)
        for _ in range(3):
            a = list(yollar.items())
            b = list(kayitlar.items())
            rnd.shuffle(a)
            rnd.shuffle(b)
            assert ca.dizin_metni(ca.dizin_kur(dict(a), dict(b), ORNEK_ANA_MODULU, program="t")) == metin

    @pytest.mark.parametrize("tohum", [0, 1, 2])
    def test_iki_fonksiyon_ayni_yola_inmez_parcalar_tasinabilir_sinirlar(self, tohum):
        yollar, kayitlar = _karisik_girdi(tohum)
        sonuc, say = plan(yollar, kayitlar)
        turemis = [k for k in sonuc.values() if k.turemis]
        assert turemis, "girdi addan türemiş yol üretmeli"
        katlanmis = [k.yol.casefold() for k in turemis]
        assert len(katlanmis) == len(set(katlanmis))
        eski = {k.yol.casefold() for k in sonuc.values() if not k.turemis}
        assert not set(katlanmis) & eski
        assert say.cozumden_sonra_cakisan_yol == 0
        for k in turemis:
            parcalar = k.yol.split("/")
            assert all(p and re.fullmatch(r"[A-Za-z0-9_.\-]+", p) for p in parcalar), k.yol
            assert all(not p.startswith(".") and ".." not in p for p in parcalar), k.yol
            assert len(ca.dosya_govdesi(k.yol)) <= ca.GOVDE_SINIRI + 1 + 16
            assert len(k.yol) <= ca.YOL_SINIRI
            assert not ca.KURUCU_GOVDE_RE.match(ca.dosya_govdesi(k.yol).casefold())
        for k in sonuc.values():
            if not k.turemis:
                assert k.yol == k.kume_yolu      # adsız fonksiyonun yolu değişmez

    def test_iki_karma_tohumunda_bayt_esit(self, tmp_path):
        betik = (
            "import sys; sys.path.insert(0, %r)\n"
            "from tests.test_ca_a_yol import _karisik_girdi, ORNEK_ANA_MODULU\n"
            "from karadul.reconstruction import cikti_agaci as ca\n"
            "y, k = _karisik_girdi(5)\n"
            "sys.stdout.write(ca.dizin_metni(ca.dizin_kur(y, k, ORNEK_ANA_MODULU, program='t')))\n"
        ) % str(KOK)
        ciktilar = []
        for tohum in ("0", "12345"):
            ortam = dict(os.environ, PYTHONHASHSEED=tohum, PYTHONDONTWRITEBYTECODE="1")
            ciktilar.append(subprocess.run([sys.executable, "-c", betik], cwd=KOK, env=ortam,
                                           capture_output=True, check=True).stdout)
        assert ciktilar[0] == ciktilar[1] and len(ciktilar[0]) > 1000


# --- §6: dizin dosyası şeması --------------------------------------------------------------------

class TestDizinDosyasi:
    def _girdi(self):
        yollar = {0x100084fb0: "src/subsystem_concurrency/FUN_100084fb0.c",
                  0x10: "src/main.c", 0x20: "src/subsystem_misc/FUN_20.c",
                  0x30: "src/subsystem_misc/thunks_and_stubs.c",
                  0x31: "src/subsystem_misc/thunks_and_stubs.c",
                  0x40: "src/subsystem_misc/FUN_40.c"}
        kayitlar = {0x100084fb0: go("runtime.sigprocmask_trampoline"),
                    0x20: c("foo", etiket=LABEL_UNVERIFIED, guven=0.8),
                    0x40: objc("-[AppDelegate applicationDidFinishLaunching:]"),
                    0x99: go("os.Exit")}           # ağaçta adresi yok
        return yollar, kayitlar

    def test_sema_ve_alanlar(self):
        yollar, kayitlar = self._girdi()
        d = ca.dizin_kur(yollar, kayitlar, ORNEK_ANA_MODULU, program="Ollama_arm64",
                         birimler={0x100084fb0: "FUN_100084fb0"},
                         go_ek={0x100084fb0: {"kaynak_dosya": "runtime/sys.s", "satir": 12}})
        assert (d["sema"], d["duzen"], d["kural_surumu"], d["program"]) == (
            "karadul-function-index/1", "ad", 1, "Ollama_arm64")
        adresler = [int(f["adres"], 16) for f in d["fonksiyonlar"]]
        assert adresler == sorted(adresler)
        f = next(f for f in d["fonksiyonlar"] if f["adres"] == "100084fb0")
        assert f == {
            "adres": "100084fb0", "birim": "FUN_100084fb0",
            "dosya": "src/go/standart/runtime/sigprocmask_trampoline.c",
            "grup": "go/standart/runtime", "yol_kaynagi": "go_paket",
            "kume": "subsystem_concurrency",
            "kume_yolu": "src/subsystem_concurrency/FUN_100084fb0.c",
            "ad": "runtime_sigprocmask_trampoline", "ozgun_ad": "runtime.sigprocmask_trampoline",
            "etiket": "üst veriden", "guven": 0.9999, "kanal": "ust_veri:go_pclntab",
            "birlesik": False, "donusum": [], "sinif": "calisma_zamani",
            "sinif_dizini": "standart", "paket": "runtime", "kaynak_dosya": "runtime/sys.s",
            "satir": 12}
        o = next(f for f in d["fonksiyonlar"] if f["adres"] == "40")
        assert (o["sinif_adi"], o["kategori"], o["yontem_turu"]) == ("AppDelegate", None, "-")
        giris = next(f for f in d["fonksiyonlar"] if f["adres"] == "10")
        assert (giris["grup"], giris["yol_kaynagi"], giris["birim"]) == (".", "giris", None)
        assert "ad" not in giris
        adsiz = next(f for f in d["fonksiyonlar"] if f["adres"] == "20")
        assert adsiz["dosya"] == "src/subsystem_misc/FUN_20.c" and adsiz["etiket"] == "doğrulanmadı"
        yok = next(f for f in d["fonksiyonlar"] if f["adres"] == "99")
        assert (yok["dosya"], yok["neden"]) == (None, "agacta_adres_basligi_yok")
        s = d["sayim"]
        assert (s["fonksiyon"], s["dosya"], s["dosyasiz_uygun_kayit"], s["yolu_degisen"]) == (6, 5, 1, 2)
        assert s["yol_kaynagi"] == {"giris": 1, "go_paket": 1, "kume": 3, "objc_sinif": 1}

    def test_kume_duzeninde_yollar_bugunku(self):
        yollar, kayitlar = self._girdi()
        d = ca.dizin_kur(yollar, kayitlar, ORNEK_ANA_MODULU, program="p", duzen="kume")
        agacta = [f for f in d["fonksiyonlar"] if f["dosya"] is not None]
        assert {int(f["adres"], 16): f["dosya"] for f in agacta} == yollar
        assert all(f["donusum"] == [] and f["yol_kaynagi"] in ("kume", "giris") for f in agacta)
        assert d["sayim"]["yolu_degisen"] == 0 and d["sayim"]["cakisma"]["grup"] == 0

    def test_bilinmeyen_duzen_reddedilir(self):
        with pytest.raises(ValueError):
            ca.dizin_kur({}, {}, None, program="p", duzen="baska")

    def test_metin_json_ve_utf8(self):
        yollar, kayitlar = self._girdi()
        metin = ca.dizin_metni(ca.dizin_kur(yollar, kayitlar, ORNEK_ANA_MODULU, program="p"))
        assert json.loads(metin)["sema"] == ca.SEMA and "üst veriden" in metin
        assert metin.endswith("\n")

    def test_agac_sayimi_esitlerde_sira_yazimdan(self):
        say = ca.agac_sayimi({"src/b/x.c": 1, "src/a/y.c": 1, "src/a/thunks_and_stubs.c": 3,
                              "src/b/FUN_1.c": 1})
        assert say["en_kalabalik_10"] == [["src/a", 2], ["src/b", 2]]
        assert (say["adi_addan_gelen_dosya"], say["birlesik_dosya"], say["yer_tutucu_adli_dosya"]) \
            == (2, 1, 1)


# --- Girdi uyarlayıcıları ------------------------------------------------------------------------

class TestUyarlayici:
    def test_ad_haritasi_kaydi_adrese_gore(self):
        mappings = {
            "FUN_100084d20": {"new_name": "runtime_x", "source": "go_pclntab", "confidence": 0.9999,
                              "label": "üst veriden", "channel": "ust_veri:go_pclntab",
                              "ozgun_ad": "runtime.x", "address": "0x100084d20"},
            "selector:": {"new_name": "A_sel", "source": "objc_method", "confidence": 0.9998,
                          "label": "üst veriden", "address": "0x10"},
            "FUN_20": {"new_name": "foo", "confidence": None, "label": "doğrulanmadı"},
            "ghidra_adli": {"new_name": "bar"},     # adres çıkmıyor: alınmaz
            "bozuk": "x",
        }
        k = ca.ad_haritasi_kayitlari(mappings)
        assert sorted(k) == [0x10, 0x20, 0x100084d20]
        assert k[0x100084d20] == AdKaydi("runtime_x", "üst veriden", 0.9999, "go_pclntab",
                                         "ust_veri:go_pclntab", "runtime.x")
        assert k[0x20].guven is None and k[0x10].kaynak == "objc_method"

    def test_adres_coz(self):
        assert ca.adres_coz("0x10") == ca.adres_coz("FUN_10") == ca.adres_coz("10") == 16
        assert ca.adres_coz("xyz") is None and ca.adres_coz(16) is None


# --- Saflık ve tek tanım --------------------------------------------------------------------------

class TestSaflik:
    def test_dosya_saat_hash_yok(self):
        kaynak = inspect.getsource(ca)
        govde = kaynak.split('"""', 2)[2]          # modül belgesi dışı
        for yasak in ("open(", "read_text", "write_text", "Path(", "import os", "import time",
                      "datetime", " hash(", "random"):
            assert yasak not in govde, yasak

    def test_kurucu_sabitleriyle_esit(self):
        # ÇA-C hükmü 8: tek tanım çekirdekte; kurucunun sabitleri çekirdeğin nesnelerinin kendisi,
        # kurucu kaynağında yeniden yazılmıyor; çekirdek kurucuyu içe aktarmıyor (döngü yok).
        from karadul.reconstruction import c_project_builder as cpb
        assert cpb._ENTRY_FILE_STEM is ca.GIRIS_GOVDESI
        assert cpb._MERGED_FILE_STEM is ca.BIRLESIK_GOVDESI
        assert cpb._THUNK_DIR is ca.TASLAK_DIZIN_ADI and cpb._THUNK_FILE_STEM is ca.TASLAK_DIZIN_ADI
        assert cpb._RESERVED_FILE_STEM_RE is ca.KURUCU_GOVDE_RE
        assert cpb._UNSAFE_FILENAME_RE is ca.TASINABILIR_DISI_RE
        kaynak = inspect.getsource(cpb)
        for ad in ("_ENTRY_FILE_STEM", "_MERGED_FILE_STEM", "_RESERVED_FILE_STEM_RE", "_THUNK_DIR",
                   "_THUNK_FILE_STEM", "_UNSAFE_FILENAME_RE"):
            tanimlar = re.findall(rf"^{ad} = (.+)$", kaynak, re.MULTILINE)
            assert tanimlar and all(t.startswith("_ca.") for t in tanimlar), (ad, tanimlar)
        cikti = subprocess.run(
            [sys.executable, "-c",
             "import sys, karadul.reconstruction.cikti_agaci; "
             "print('karadul.reconstruction.c_project_builder' in sys.modules)"],
            capture_output=True, text=True, cwd=str(KOK), check=True)
        assert cikti.stdout.strip() == "False"

    def test_cekirdek_urunden_cagrilmiyor(self):
        # ÇA-B (2026-11-30): çekirdeği yalnız proje kurucusu çağırır (function_index.json);
        # başka hiçbir ürün dosyası çağırmaz. ÇA-C: ``config.py`` çekirdeği içe aktarmaz ama
        # bayrağın adını (``cikti_agaci_duzeni``) ve belge atfını taşır; orada yalnız içe
        # aktarma yasaktır. ÇA-D: biçimleyici dizin dosyasını okurken şema / düzen / dil dizini
        # sabitlerini çekirdekten alır (yol türetmez, çekirdeğin işlevlerini çağırmaz).
        izinli = {"cikti_agaci.py", "c_project_builder.py", "output_formatter.py"}
        for yol in (KOK / "karadul").rglob("*.py"):
            if yol.name in izinli:
                continue
            metin = yol.read_text(encoding="utf-8", errors="replace")
            if yol.name == "config.py":
                assert "import cikti_agaci" not in metin and "cikti_agaci import" not in metin, yol
                continue
            assert "cikti_agaci" not in metin, yol


class TestKokenUyarlayici:
    def test_c_namer_kaydi_koken_adi_ayniysa_guven_tasinir(self):
        koken = {"new_name": "cmd_find", "label": "kesin", "confidence": 0.916, "strategy": "ks1",
                 "ks1": {"satirlar": ["func_kalibi"]}}
        k = ca.c_namer_kaydi("cmd_find", koken)
        assert (k.ad, k.etiket, k.guven, k.kaynak, k.kanal) == (
            "cmd_find", "kesin", 0.916, "c_namer", "ks1:func_kalibi")
        assert ca.uygun(k)

    def test_c_namer_kaydi_koken_adi_farkliysa_guven_yok(self):
        k = ca.c_namer_kaydi("cmd_find", {"new_name": "baska", "label": "kesin", "confidence": 0.99})
        assert (k.etiket, k.guven) == ("doğrulanmadı", None) and not ca.uygun(k)
        assert ca.c_namer_kaydi("x", None).etiket == "doğrulanmadı"

    def test_karar_kaydi_yalniz_koda_giden_ust_veri(self):
        karar = {"label": "üst veriden", "applied_name": "runtime_x", "confidence": 0.9999,
                 "ust_veri_kanali": "go_pclntab", "ozgun_ad": "runtime.x", "adres": "0x10"}
        k = ca.karar_kaydi("FUN_10", karar)
        assert k == AdKaydi("runtime_x", "üst veriden", 0.9999, "go_pclntab",
                            "ust_veri:go_pclntab", "runtime.x")
        assert ca.karar_kaydi("FUN_10", dict(karar, label="kesin")) is None
        assert ca.karar_kaydi("runtime_x", karar) is None              # anahtarla aynı ad
        assert ca.karar_kaydi("FUN_10", dict(karar, applied_name="")) is None


# --- Ölçüm betiği (salt okur) --------------------------------------------------------------------

def _yapay_kosu(kok: Path) -> Path:
    """Yapay koşu kökü: out/src/src ağacı, out/naming_map.json, ws köken kaydı ve go_functions."""
    src = kok / "out" / "src" / "src"
    (src / "subsystem_misc").mkdir(parents=True)
    (src / "import_thunks").mkdir()
    dosyalar = {
        "main.c": ["10"], "import_thunks/import_thunks.c": ["20", "21"],
        "subsystem_misc/FUN_30.c": ["30"], "subsystem_misc/FUN_40.c": ["40"],
        "subsystem_misc/FUN_50.c": ["50"], "subsystem_misc/FUN_60.c": ["60"],
        "subsystem_misc/thunks_and_stubs.c": ["70", "71"],
    }
    for yol, adresler in dosyalar.items():
        (src / yol).write_text("".join(f"// Address: {a}\nint f{a}(void) {{ return 0; }}\n"
                                       for a in adresler), encoding="utf-8")
    (src / "subsystem_misc" / "adressiz.c").write_text("int g;\n", encoding="utf-8")
    mappings = {
        "FUN_30": {"new_name": "runtime_x", "source": "go_pclntab", "confidence": 0.9999,
                   "label": "üst veriden", "channel": "ust_veri:go_pclntab",
                   "ozgun_ad": "runtime.x", "address": "0x30"},
        "FUN_40": {"new_name": "time_NewTimer", "source": "go_pclntab", "confidence": 0.9999,
                   "label": "üst veriden", "ozgun_ad": "time.NewTimer", "address": "0x40"},
        "FUN_50": {"new_name": "time_newTimer", "source": "go_pclntab", "confidence": 0.9999,
                   "label": "üst veriden", "ozgun_ad": "time.newTimer", "address": "0x50"},
        "FUN_60": {"new_name": "foo", "source": "c_namer", "confidence": 0.8,
                   "label": "doğrulanmadı"},
    }
    (kok / "out" / "naming_map.json").write_text(json.dumps({"mappings": mappings}),
                                                 encoding="utf-8")
    rec = kok / "ws" / "workspaces" / "p" / "1" / "reconstructed" / "src"
    rec.mkdir(parents=True)
    (rec / "naming_map.json").write_text(json.dumps({"global": {"FUN_60": "foo"}}),
                                         encoding="utf-8")
    kararlar = {k: {"label": "üst veriden", "applied_name": v["new_name"], "confidence": 0.9999,
                    "ust_veri_kanali": "go_pclntab", "ozgun_ad": v["ozgun_ad"],
                    "adres": v["address"]}
                for k, v in mappings.items() if v["source"] == "go_pclntab"}
    (rec / "naming_provenance.json").write_text(json.dumps({
        "global": {"FUN_60": {"new_name": "foo", "label": "doğrulanmadı", "confidence": 0.8}},
        "name_merger": {"decisions": kararlar}}), encoding="utf-8")
    statik = kok / "ws" / "workspaces" / "p" / "1" / "static"
    statik.mkdir(parents=True)
    (statik / "go_functions.json").write_text(json.dumps({
        "buildinfo": {"mod": "example.com/app"},
        "fonksiyonlar": [{"giris": "0x30", "ad": "runtime.x", "dosya": "runtime/x.go",
                          "baslangic_satiri": 7}]}), encoding="utf-8")
    return kok


class TestAgacOlc:
    @pytest.fixture()
    def agac_olc(self):
        sys.path.insert(0, str(KOK / "scripts" / "measurement"))
        try:
            import agac_olc as modul
        finally:
            sys.path.pop(0)
        return modul

    def test_yapay_kosu_sayimi_ve_salt_okur(self, tmp_path, agac_olc):
        kosu = _yapay_kosu(tmp_path / "kosu")
        once = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in kosu.rglob("*") if p.is_file()}
        cikti = tmp_path / "cikti"
        assert agac_olc.main(["--kosu", f"yapay={kosu}", "--cikti", str(cikti), "--dizin-yaz",
                              "--koken"]) == 0
        sonra = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in kosu.rglob("*") if p.is_file()}
        assert once == sonra                                   # koşu köküne yazılmadı
        s = json.loads((cikti / "agac_olc.json").read_text(encoding="utf-8"))["kosular"]["yapay"]
        assert (s["fonksiyon"], s["adres_basliksiz_dosya"], s["uygun_kayit"]) == (9, 1, 3)
        assert s["yolu_degisen_fonksiyon"] == 3 and s["ana_modul_var"]
        assert (s["cakisma"]["grup"], s["cakisma"]["uye"]) == (1, 2)
        assert s["yol_kaynagi"] == {"giris": 1, "go_paket": 3, "kume": 3, "taslak": 2}
        assert s["koken_kiyasi"]["yolu_farkli_fonksiyon"] == 0
        assert s["koken_kiyasi"]["uygun_kayit"] == 3
        assert s["koken_kiyasi"]["yalniz_ad_haritasinda_uygun"] == 0
        dizin = json.loads((cikti / "indeks" / "yapay.function_index.json").read_text(
            encoding="utf-8"))
        f30 = next(f for f in dizin["fonksiyonlar"] if f["adres"] == "30")
        assert f30["dosya"] == "src/go/standart/runtime/x.c"
        assert (f30["kaynak_dosya"], f30["satir"]) == ("runtime/x.go", 7)

    def test_karistirma_dizini_degistirmez(self, tmp_path, agac_olc):
        kosu = _yapay_kosu(tmp_path / "kosu")
        for ek, arg in (("a", []), ("b", ["--karistir", "3"])):
            agac_olc.main(["--kosu", f"yapay={kosu}", "--cikti", str(tmp_path / ek),
                           "--dizin-yaz", *arg])
        a = (tmp_path / "a" / "indeks" / "yapay.function_index.json").read_bytes()
        b = (tmp_path / "b" / "indeks_karisik3" / "yapay.function_index.json").read_bytes()
        assert a == b

    def test_kiyas_ortak_alanlari_karsilastirir(self, tmp_path, agac_olc):
        kosu = _yapay_kosu(tmp_path / "kosu")
        agac_olc.main(["--kosu", f"yapay={kosu}", "--cikti", str(tmp_path / "a")])
        bizim = json.loads((tmp_path / "a" / "agac_olc.json").read_text(encoding="utf-8"))["kosular"]
        kuru = json.loads(json.dumps(bizim))
        kuru["yapay"]["yol_kaynagi"] = {("eski" if k == "kume" else k): v
                                        for k, v in kuru["yapay"]["yol_kaynagi"].items()}
        assert agac_olc.kiyasla(bizim, kuru)["fark"] == []
        kuru["yapay"]["yeni"]["dizin"] += 1
        assert [f["alan"] for f in agac_olc.kiyasla(bizim, kuru)["fark"]] == ["yeni.dizin"]

    def test_eksik_kosu_olculmedi_yazilir(self, tmp_path, agac_olc):
        assert agac_olc.main(["--kosu", f"yok={tmp_path / 'yok'}", "--cikti",
                              str(tmp_path / "c")]) == 0
        s = json.loads((tmp_path / "c" / "agac_olc.json").read_text(encoding="utf-8"))["kosular"]
        assert "olculmedi" in s["yok"]
