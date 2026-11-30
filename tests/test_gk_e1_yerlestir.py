"""GK-E1 — yerleştirici testleri (Ghidra'sız; clang gerektirenler clang yoksa atlanır).

Hiçbir nesne çalıştırılmaz: ``clang -c`` ile üretilen nesneler yalnız okunur.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import yerlestir as Y

CLANG = Path("/usr/bin/clang")
clang_var = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")


def derle(tmp: Path, kaynak: str, ad: str = "a", uclu: str = "arm64-apple-macos", profil: str = "-O1") -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", f"--target={uclu}", profil, "-fno-stack-protector", "-o", str(o), str(c)],
                   check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


def soz(y: Y.Yerlesim, ofset: int) -> int:
    return int.from_bytes(y.baytlar[ofset:ofset + 4], "little")


# ---------------------------------------------------------------- elle hesap
def test_dal26_elle():
    # pc 0x100000 → hedef 0x4000000: fark 0x3F00000, imm26 = 0xFC0000
    assert Y.dal26_yaz(0x94000000, 0x100000, 0x4000000) == 0x94FC0000
    assert Y.dal26_hedef(0x94FC0000, 0x100000) == 0x4000000
    # geri dal: pc 0x100010 → 0x100000: imm = -4 → 0x3FFFFFC
    assert Y.dal26_yaz(0x14000000, 0x100010, 0x100000) == 0x17FFFFFC
    assert Y.dal26_hedef(0x17FFFFFC, 0x100010) == 0x100000


def test_dal26_menzil_ve_hiza():
    with pytest.raises(Y._Hata):
        Y.dal26_yaz(0x94000000, 0x100000, 0x100000 + (1 << 27))
    with pytest.raises(Y._Hata):
        Y.dal26_yaz(0x94000000, 0x100000, 0x100002)


def test_sayfa21_elle():
    # adrp x8, sayfa: pc 0x100004 → hedef 0x8000123: sayfa farkı 0x8000 - 0x100 = 0x7F00
    w = Y.sayfa21_yaz(0x90000008, 0x100004, 0x8000123)
    fark = 0x7F00
    assert w == 0x90000008 | ((fark & 3) << 29) | ((fark >> 2) << 5)
    assert Y.sayfa21_hedef(w, 0x100004) == 0x8000000
    # negatif fark
    w2 = Y.sayfa21_yaz(0x90000000, 0x8000000, 0x100000)
    assert Y.sayfa21_hedef(w2, 0x8000000) == 0x100000


def test_sayfa_ici12_elle():
    # add x8, x8, #0 → #0x123
    assert Y.sayfa_ici12_yaz(0x91000108, 0x8000123) == 0x91000108 | (0x123 << 10)
    # ldr x0, [x8] (64 bit, ölçek 3): 0x128 → imm 0x25
    assert Y.sayfa_ici12_yaz(0xF9400100, 0x8000128) == 0xF9400100 | (0x25 << 10)
    # ldrb (ölçek 0)
    assert Y.sayfa_ici12_olcek(0x39400100) == 0
    # ldr q0 (128 bit, ölçek 4)
    assert Y.sayfa_ici12_olcek(0x3DC00100) == 4
    with pytest.raises(Y._Hata):
        Y.sayfa_ici12_yaz(0xF9400100, 0x8000124)          # 8'e hizasız
    with pytest.raises(Y._Hata):
        Y.sayfa_ici12_yaz(0xD503201F, 0x8000000)          # nop: tanınmayan komut


def test_cozucu_ortak_ve_icerik_anahtarli():
    c = Y.NesneCozucu()
    a = c.dis_adres("_puts")
    assert c.dis_adres("_puts") == a
    assert c.dis_adres("_printf") == a + Y.DIS_ADIMI
    assert c.ad_bul(a) == "_puts" and c.ad_bul(a + 8) == "_puts+0x8"
    s1 = c.sabit_adres(("özel", "dizgi"), b"ab\0")
    assert c.sabit_adres(("özel", "dizgi"), b"ab\0") == s1
    assert c.sabit_adres(("özel", "dizgi"), b"ac\0") != s1
    g = c.got_yuvasi(a)
    assert c.got_yuvasi(a) == g
    assert (g, a.to_bytes(8, "little")) in c.sabit_bolgeler()
    assert (s1, b"ab\0") in c.sabit_bolgeler()


def test_duzen_sinirlari_ayrik():
    araliklar = sorted([
        (Y.KOD_TABANI, Y.KOD_SINIRI), (Y.DIS_TABANI, Y.DIS_SINIRI), (Y.SABIT_TABANI, Y.SABIT_SINIRI),
        (Y.GOT_TABANI, Y.GOT_SINIRI), (Y.YEREL_VERI_TABANI, Y.YEREL_VERI_SINIRI),
        (Y.BOLGE_TABANI, Y.BOLGE_SINIRI), (Y.YIGIN_ALT, Y.GELEN_ARGUMAN_SINIRI)])
    for (a1, s1), (a2, _) in zip(araliklar, araliklar[1:]):
        assert s1 <= a2
    assert Y.BOS_SAYFA_SINIRI <= Y.KOD_TABANI
    # dış simgeler koddan dal menzilinde
    assert Y.DIS_SINIRI - Y.KOD_TABANI < (1 << 27)


# ---------------------------------------------------------------- clang ile
KAYNAK = r"""
extern int g_sayac;
extern int dis(int);
static const char *mesaj = "merhaba";
int f(int x) {
    g_sayac += x;
    return dis(x + 1) + mesaj[x & 3];
}
"""


@clang_var
@pytest.mark.parametrize("uclu", ["arm64-apple-macos", "aarch64-unknown-linux-gnu"])
def test_clang_dal_ve_sayfa_geri_okunur(tmp_path, uclu):
    n = derle(tmp_path, KAYNAK, uclu=uclu)
    ad = "_f" if n.bicim == "macho" else "f"
    c = Y.NesneCozucu()
    y = Y.yerlestir(n, ad, Y.KOD_TABANI, c)
    assert y.hukumsuz == "", y.hukumsuz
    g = n.islev(ad)
    dal = [r for r in g.basvurular if r.tur == kk.DAL26]
    assert dal
    for r in dal:
        assert Y.dal26_hedef(soz(y, r.ofset), y.taban + r.ofset) == c.dis_adres(r.hedef.ad)
    sayfalar = [r for r in g.basvurular if r.tur in (kk.SAYFA21, kk.GOT_SAYFA21)]
    assert sayfalar
    for r in sayfalar:
        hedef = Y.sayfa21_hedef(soz(y, r.ofset), y.taban + r.ofset)
        assert hedef % 0x1000 == 0
        assert Y.SABIT_TABANI <= hedef < Y.GOT_SINIRI or Y.DIS_TABANI <= hedef < Y.DIS_SINIRI \
            or Y.YEREL_VERI_TABANI <= hedef < Y.YEREL_VERI_SINIRI
    # g_sayac GOT üstünden ya da doğrudan: çözücüde adı kayıtlı
    assert c.ad_bul(c.dis_adres("_g_sayac" if n.bicim == "macho" else "g_sayac")) is not None
    # başvuru dışındaki baytlar değişmedi
    basvurulu = {r.ofset for r in g.basvurular}
    for i in range(0, len(g.baytlar), 4):
        if i not in basvurulu:
            assert y.baytlar[i:i + 4] == g.baytlar[i:i + 4]


@clang_var
def test_clang_iki_taraf_ayni_adres(tmp_path):
    a = derle(tmp_path, KAYNAK, "a", profil="-O1")
    b = derle(tmp_path, KAYNAK, "b", profil="-O2")
    c = Y.NesneCozucu()
    ya = Y.yerlestir(a, "_f", Y.KOD_TABANI, c)
    yb = Y.yerlestir(b, "_f", Y.KOD_TABANI, c)
    assert not ya.hukumsuz and not yb.hukumsuz
    # dizgi içeriği aynı → iki taraf tek bölge paylaşır
    dizgiler = [i for (a_, i) in c.sabit_bolgeler() if i == b"merhaba\0"]
    assert len(dizgiler) == 1


@clang_var
def test_clang_dizgi_farki_adres_farki(tmp_path):
    a = derle(tmp_path, 'extern int puts(const char*); int f(void){return puts("ab");}', "a")
    b = derle(tmp_path, 'extern int puts(const char*); int f(void){return puts("ac");}', "b")
    c = Y.NesneCozucu()
    ya = Y.yerlestir(a, "_f", Y.KOD_TABANI, c)
    yb = Y.yerlestir(b, "_f", Y.KOD_TABANI, c)
    assert not ya.hukumsuz and not yb.hukumsuz
    icerikler = {i for _, i in c.sabit_bolgeler()}
    assert b"ab\0" in icerikler and b"ac\0" in icerikler
    assert ya.baytlar != yb.baytlar


@clang_var
def test_clang_hukumsuz_simge_yok(tmp_path):
    n = derle(tmp_path, "int f(int x){return x+1;}")
    y = Y.yerlestir(n, "_yok", Y.KOD_TABANI, Y.NesneCozucu())
    assert y.hukumsuz == "işlev simgesi yok"


def test_hukumsuz_ayrilmis_parca_ve_desteksiz(monkeypatch):
    """Yapay görüntü: ``.cold`` parçasına dal ve desteklenmeyen tür ``hükümsüz``."""
    class SahteNesne:
        simgeler = []
        bolumler = []

        def __init__(self, basv):
            self.basv = basv

        def islev_sinirlari(self):
            return {"_f": (0, 0, 8)}

        def goruntu(self, ad, bi, bas, son, komutlar=None, derinlik=2):
            return kk.IslevGoruntusu(ad, bytes.fromhex("00000094c0035fd6"), self.basv)

    parca = (kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.YEREL, "_f.cold.1", 0, "metin")),)
    assert Y.yerlestir(SahteNesne(parca), "_f", Y.KOD_TABANI, Y.NesneCozucu()).hukumsuz == "işlevden ayrılmış parça"
    dis = (kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.YEREL, "OUTLINED_FUNCTION_3", 0, "metin")),)
    assert Y.yerlestir(SahteNesne(dis), "_f", Y.KOD_TABANI, Y.NesneCozucu()).hukumsuz == "işlevden ayrılmış parça"
    tlv = (kk.Basvuru(0, kk.TLV_SAYFA21, kk.Hedef(kk.ADLI_GENEL, "_t", 0)),)
    assert "desteklenmeyen" in Y.yerlestir(SahteNesne(tlv), "_f", Y.KOD_TABANI, Y.NesneCozucu()).hukumsuz
    bil = (kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.BILINMIYOR, eksik=True)),)
    assert Y.yerlestir(SahteNesne(bil), "_f", Y.KOD_TABANI, Y.NesneCozucu()).hukumsuz == "hedef eşlenemedi"
    tamam = (kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.ADLI_GENEL, "_g", 0)),)
    c = Y.NesneCozucu()
    y = Y.yerlestir(SahteNesne(tamam), "_f", Y.KOD_TABANI, c)
    assert not y.hukumsuz and Y.dal26_hedef(soz(y, 0), Y.KOD_TABANI) == c.dis_adres("_g")
    oz = (kk.Basvuru(0, kk.DAL26, kk.Hedef(kk.ADLI_GENEL, "_f", 4)),)
    y = Y.yerlestir(SahteNesne(oz), "_f", Y.KOD_TABANI, Y.NesneCozucu())
    assert Y.dal26_hedef(soz(y, 0), Y.KOD_TABANI) == Y.KOD_TABANI + 4
