"""GK-E2 — öykünmenin ürün yolu: özgün görüntü, ürün çözücüsü, kuyruk çağrısı kuralı, kapsam kaydı.

Ghidra'sız testler her koşuda; gerçek ikili isteyenler ölçüm kökü yoksa atlanır; öykünücülü
testler ``KARADUL_OYKUN_TESTI=1`` ile (GK-E1'deki gibi). Hiçbir ikili ya da nesne işlemcide
çalıştırılmaz: testler yalnız ``clang -c`` (derleyici) çağırır ve dosya okur.
"""
from __future__ import annotations

import ast
import glob
import os
import struct
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import oykun as O
from karadul.reconstruction.gerikurma import yerlestir as Y

KOK = Path(__file__).resolve().parents[1]
YENI = (KOK / "karadul/reconstruction/gerikurma/goruntu.py", KOK / "scripts/arge/gerikurma/k2_aday_olc.py")
CLANG = Path("/usr/bin/clang")
S8 = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b"
GKD3 = Path.home() / "karadul_olcum/runs/dalga1-2026-11-23/GKD/ana_dogrulama_gkd3"


def _ham(yol: str, ad: str) -> Path | None:
    p = glob.glob(str(S8 / yol / "ws/workspaces/*/*/raw" / ad))
    return Path(p[0]) if p else None


TMUX = _ham("mac/tmux", "tmux")
CAT = _ham("debian/coreutils/cat", "cat")
tmux_gerek = pytest.mark.skipif(TMUX is None, reason="ölçüm kökü yok (mac/tmux)")
cat_gerek = pytest.mark.skipif(CAT is None, reason="ölçüm kökü yok (debian/cat)")
OYKUNUCU = os.environ.get("KARADUL_OYKUN_TESTI") == "1" and O.oykunucu_var()
oykunucu_gerek = pytest.mark.skipif(not OYKUNUCU, reason="öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
clang_gerek = pytest.mark.skipif(not CLANG.is_file(), reason="clang yok")

_GORUNTU: dict[str, G.Goruntu] = {}


def _goruntu(yol: Path) -> G.Goruntu:
    if str(yol) not in _GORUNTU:
        _GORUNTU[str(yol)] = G.Goruntu(kk.Nesne.oku(yol))
    return _GORUNTU[str(yol)]


# ---------------------------------------------------------------- A-46 (1) ve (5): durağan
def test_a46_yeni_dosyalar_surec_baslatmaz_ve_yorumlar():
    yasak = ("jit", "qemu", "unicorn", "lldb", "gdb", "debugger", "ptrace", "dlopen", "ctypes", "cffi")
    for p in YENI:
        agac = ast.parse(p.read_text(encoding="utf-8"))
        for d in ast.walk(agac):
            adlar = []
            if isinstance(d, ast.Import):
                adlar = [a.name for a in d.names]
            elif isinstance(d, ast.ImportFrom):
                adlar = [d.module or ""] + [a.name for a in d.names]
            for ad in adlar:
                assert ad.split(".")[0] not in ("subprocess", "multiprocessing", "pty", "ctypes", "cffi"), (p.name, ad)
                assert not any(y in ad.lower().replace(".", " ").replace("_", " ").split() for y in yasak), (p.name, ad)
            if isinstance(d, ast.Attribute):
                assert d.attr not in ("system", "popen", "spawnv", "execv", "Popen", "fork", "dlopen", "CDLL"), (p.name, d.attr)


# ---------------------------------------------------------------- Mach-O zincirli düzeltmeler (saf)
def _zincir_blob(fmt: int, isaretciler: list[int], imports: list[str], ilk: int = 0) -> tuple[bytes, int]:
    """Tek segmentli (``__DATA``, vmaddr 0x100004000) yapay zincirli düzeltme yükü + segment verisi."""
    semboller = b"\0" + b"".join(a.encode() + b"\0" for a in imports)
    ofs = [1]
    for a in imports[:-1]:
        ofs.append(ofs[-1] + len(a) + 1)
    imp = b"".join(struct.pack("<I", (o << 9) | 1) for o in ofs)
    seg = struct.pack("<IHHQIH", 24, 0x4000, fmt, 0x4000, 0, 1) + struct.pack("<H", ilk)
    starts = struct.pack("<II", 1, 8) + seg
    hdr_boy = 28
    starts_off = hdr_boy
    imports_off = starts_off + len(starts)
    symbols_off = imports_off + len(imp)
    hdr = struct.pack("<7I", 0, starts_off, imports_off, symbols_off, len(imports), 1, 0)
    return hdr + starts + imp + semboller, 0


def test_zincir_coz_yeniden_konumlama_ve_baglama():
    taban = 0x100000000
    # yuva 0: rebase (64_OFFSET), hedef ofseti 0x3f10, sonraki 2 (×4 bayt = 8)
    r0 = 0x3F10 | (2 << 51)
    # yuva 1: bind, sıra 1 (_free), ek 0, son
    r1 = (1 << 63) | 1
    blob, _ = _zincir_blob(G.DYLD_CHAINED_PTR_64_OFFSET, [r0, r1], ["_malloc", "_free"])
    bellek = {taban + 0x4000: r0, taban + 0x4008: r1}
    duz, coz, not_ = G.zincir_coz(blob, 0, [("__DATA", taban + 0x4000, 0x4000, 0)], taban, bellek.get)
    assert coz == set() and not_ == ""
    assert duz[taban + 0x4000] == G.Duzeltme(deger=taban + 0x3F10)
    assert duz[taban + 0x4008] == G.Duzeltme(ad="_free")


def test_zincir_coz_ptr64_mutlak_hedef_ve_ust_bayt():
    taban = 0x100000000
    r0 = (taban + 0x10) | (0x7 << 36)            # PTR_64: hedef sanal adres; üst 8 bit 0x07
    blob, _ = _zincir_blob(G.DYLD_CHAINED_PTR_64, [r0], ["_x"])
    duz, coz, _ = G.zincir_coz(blob, 0, [("__DATA", taban + 0x4000, 0x4000, 0)], taban, {taban + 0x4000: r0}.get)
    assert duz[taban + 0x4000].deger == (taban + 0x10) | (0x7 << 56)


def test_zincir_coz_desteklenmeyen_bicim_sayfayi_cozulemeyen_yapar():
    taban = 0x100000000
    blob, _ = _zincir_blob(1, [0], ["_x"])          # 1 = DYLD_CHAINED_PTR_ARM64E
    duz, coz, not_ = G.zincir_coz(blob, 0, [("__DATA", taban + 0x4000, 0x4000, 0)], taban, {}.get)
    assert duz == {} and coz == {taban + 0x4000} and "biçimi 1" in not_


def test_zincir_coz_okunamayan_yuva_sayfayi_cozulemeyen_yapar():
    taban = 0x100000000
    blob, _ = _zincir_blob(G.DYLD_CHAINED_PTR_64_OFFSET, [0], ["_x"])
    duz, coz, _ = G.zincir_coz(blob, 0, [("__DATA", taban + 0x4000, 0x4000, 0)], taban, lambda a: None)
    assert duz == {} and coz == {taban + 0x4000}


# ---------------------------------------------------------------- ELF yeniden yerleştirme (saf)
def test_elf_rela_coz_turleri():
    simgeler = [("", 0, 0), ("stderr", 0, 0), ("yerel_tanimli", 12, 0x500), ("", 0, 0)]
    kayitlar = [
        (0x1000, G.R_RELATIVE, 0x2340),
        (0x1008, (1 << 32) | G.R_GLOB_DAT, 0),
        (0x1010, (2 << 32) | G.R_JUMP_SLOT, 4),
        (0x1018, (1 << 32) | G.R_ABS64, 8),
        (0x1020, 1032, 0x99),                       # IRELATIVE: çözülmez
        (0x1028, (1 << 32) | 1030, 0),              # TLS_TPREL: çözülmez
        (0x1030, (3 << 32) | G.R_GLOB_DAT, 0),      # adsız tanımsız simge
    ]
    duz, coz = G.elf_rela_coz(kayitlar, simgeler)
    assert duz[0x1000] == G.Duzeltme(deger=0x2340)
    assert duz[0x1008] == G.Duzeltme(ad="stderr")
    assert duz[0x1010] == G.Duzeltme(deger=0x504)
    assert duz[0x1018] == G.Duzeltme(ad="stderr", ek=8)
    assert coz == {0x1020, 0x1028, 0x1030}


# ---------------------------------------------------------------- gerçek ikililer (okunur)
@tmux_gerek
def test_tmux_goruntu_zincirli_duzeltmeler_eksiksiz():
    g = _goruntu(TMUX)
    p = g.payi()
    assert p["cozulemeyen_yuva"] == 0 and p["cozulemeyen_sayfa"] == 0 and p["duzeltme"] > 1000
    assert "zincirli" in g.yol
    # her yeniden konumlama hedefi görüntünün içinde
    for a, d in g.duzeltmeler.items():
        if not d.ad:
            assert g.sinif(d.deger & ((1 << 56) - 1)) is not None, hex(a)
    # sınıflar
    adlar = {g.nesne.bolumler[b.bolum].ad: b.sinif for b in g.bolgeler}
    assert adlar["__TEXT,__text"] == G.KOD and adlar["__TEXT,__stubs"] == G.KOD
    assert adlar["__TEXT,__cstring"] == G.SABIT and adlar["__DATA_CONST,__got"] == G.SABIT
    assert adlar["__DATA,__data"] == G.VERI and adlar["__DATA,__bss"] == G.VERI


@tmux_gerek
def test_tmux_got_ve_saplama_ayni_ada_bagli():
    g = _goruntu(TMUX)
    c = Y.UrunCozucu(g, {}, "_")
    yuva = g.got["_strlen"]
    assert int.from_bytes(g.baytlar(yuva, 8), "little") == c.ad_adresi("_strlen")
    s = g.saplama_adres["_strlen"]
    assert kk.BagliCozucu(g.nesne).yuva_adi(s) == "_strlen"
    assert c.ad_bul(s) == "_strlen" and c.ad_bul(c.ad_adresi("_strlen")) == "_strlen"


@cat_gerek
def test_cat_elf_rela_uygulanir():
    g = _goruntu(CAT)
    assert g.fark == 0x100000 and "ELF" in g.yol and g.payi()["cozulemeyen_yuva"] == 0
    c = Y.UrunCozucu(g, {}, "")
    yuva = g.got["strlen"]
    assert int.from_bytes(g.baytlar(yuva, 8), "little") == c.ad_adresi("strlen")
    goreli = [a for a, d in g.duzeltmeler.items() if not d.ad]
    assert goreli and all(g.sinif(int.from_bytes(g.baytlar(a, 8), "little")) is not None for a in goreli)
    adlar = {g.nesne.bolumler[b.bolum].ad: b.sinif for b in g.bolgeler}
    assert adlar[".got"] == G.SABIT and adlar[".data.rel.ro"] == G.SABIT and adlar[".data"] == G.VERI
    assert adlar[".plt"] == G.KOD and adlar[".rodata"] == G.SABIT
    # saplama girişi adrp (ya da bti + adrp) ile başlar
    s = g.saplama_adres["strlen"]
    w = int.from_bytes(g.baytlar(s, 4), "little")
    assert (w & 0x9F000000) == 0x90000000 or (w & 0xFFFFFF3F) == 0xD503241F


@cat_gerek
def test_cozulemeyen_yuva_hukumsuz_olur():
    g = G.Goruntu(kk.Nesne.oku(CAT))
    a = next(iter(g.got.values()))
    g.cozulemeyen.add(a)
    assert g.hukumsuz_mu(a, 8) and g.hukumsuz_mu(a + 4, 1) and g.hukumsuz_mu(a - 4, 8)
    assert not g.hukumsuz_mu(a + 8, 8) and not g.hukumsuz_mu(a - 8, 8)
    g.cozulemeyen_sayfa.add((a + 0x3000) >> 12)
    assert g.hukumsuz_mu(a + 0x3000, 1)


# ---------------------------------------------------------------- ürün çözücüsü (saf; gerçek görüntü)
@tmux_gerek
def test_cozucu_program_adi_ve_ad_haritasi():
    g = _goruntu(TMUX)
    c = Y.UrunCozucu(g, {"cmd_find_target": 0x100006c44, "yok_adres": 0x200000000}, "_")
    assert c.dis_adres("_FUN_100006c44") == 0x100006c44 and 0x100006c44 in c.cagrilan_girisleri
    assert c.dis_adres("_cmd_find_target") == 0x100006c44
    with pytest.raises(Y._Hata, match="görüntüde yok"):
        c.dis_adres("_yok_adres")
    assert c.cozum == {"adres taşıyan ad": 1, "ad haritası": 1}


@tmux_gerek
def test_cozucu_ice_aktarilan_ham_simge_esitligi():
    """İ-3: aday ``__bzero`` (C'de ``_bzero``) özgünün ``_bzero`` simgesine bağlanmaz."""
    g = _goruntu(TMUX)
    c = Y.UrunCozucu(g, {}, "_")
    assert c.dis_adres("_strlen") == g.saplama_adres["_strlen"]
    assert g.saplama_adres["_strlen"] in c.cagrilan_girisleri
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres("__bzero")
    with pytest.raises(Y._Hata, match="içe aktarılan ad eşlenemedi"):
        c.dis_adres("_strlen_yok")
    # GOT üstünden erişim özgünün kendi yuvasına
    assert c.got_yuvasi(c.dis_adres("_strlen")) == g.got["_strlen"]
    assert c.got_yuvasi(c.dis_adres("___stack_chk_guard")) == g.got["___stack_chk_guard"]
    # program verisi GOT üstünden: adayın kendi yuvası (GOT bölgesinde)
    y = c.got_yuvasi(0x1000f4010)
    assert Y.GOT_TABANI <= y < Y.GOT_SINIRI


@tmux_gerek
def test_cozucu_degismez_veri_tek_yer_ya_da_kopya():
    g = _goruntu(TMUX)
    c = Y.UrunCozucu(g, {}, "_")
    tek = g.bul(b"alerts_queue\0")
    assert len(tek) == 1
    assert c.sabit_adres(("özel", "dizgi"), b"alerts_queue\0") == tek[0] and not c.kopyalar
    a = c.sabit_adres(("özel", "dizgi"), b"gk-e2: \xc3\xb6zg\xc3\xbcnde yok\0")
    assert Y.SABIT_TABANI <= a < Y.SABIT_SINIRI and c.kopya_mi(a) and not c.kopya_mi(tek[0])
    b = c.sabit_adres(("özel", "dizgi"), b"\0")      # boş dizgi: birden çok yerde → kopya
    assert c.kopya_mi(b)
    assert any(k.startswith("değişmez veri: kopya") for k in c.cozum)


def test_aday_tabani_menzilde():
    class _G:
        son = 0x1000FE44C
    t = Y.aday_tabani(_G())
    assert t > _G.son and t % 0x10000 == 0
    Y.sayfa21_yaz(0x90000000, t, Y.SABIT_TABANI)     # ±4 GB içinde (yoksa _Hata)
    Y.dal26_yaz(0x94000000, t, _G.son - 0x100000)    # ±128 MB içinde


# ---------------------------------------------------------------- kuyruk çağrısı kuralı (saf; her dal)
def _iz(tur: str, hedef: str = "_g", yazma=(), donus=None, son_cagri=(1, 2, 3)):
    olaylar = [O.Olay(tur, hedef, (("x0", 5),)), O.Olay("dönüş", "", (), yazma)]
    d = donus if donus is not None else O.donus_kayitlari(*son_cagri)
    return O.Gozlem(olaylar, "dönüş", donus=d, son_cagri=son_cagri)


def test_kuyruk_cagri_kurali_dar():
    b, c = _iz("kuyruk"), _iz("çağrı")
    assert O.gozlem_karsilastir(b, c) == [] and O.gozlem_karsilastir(c, b) == []
    # farklı hedef
    assert O.gozlem_karsilastir(_iz("kuyruk", "_h"), c)[0].kanal == "a"
    # çağrıdan sonra çerçeve dışı yazma
    assert O.gozlem_karsilastir(b, _iz("çağrı", yazma=((0x30000000, 1),)))[0].kanal == "a"
    # dönüş değeri çağrınınki değil
    assert O.gozlem_karsilastir(b, _iz("çağrı", donus=O.donus_kayitlari(9, 2, 3)))[0].kanal == "a"
    # çağrıdan sonra başka olay
    c2 = _iz("çağrı")
    c2.olaylar.insert(1, O.Olay("çağrı", "_k"))
    assert O.gozlem_karsilastir(b, c2)[0].kanal == "a"
    # iki taraf da çağrı / kuyruk değil
    assert O.gozlem_karsilastir(_iz("tuzak"), c)[0].kanal == "a"
    # kural kapalı
    O.KUYRUK_CAGRI_KURALI = False
    try:
        assert O.gozlem_karsilastir(b, c)[0].kanal == "a"
    finally:
        O.KUYRUK_CAGRI_KURALI = True


# ---------------------------------------------------------------- kapsam kaydı (saf)
def test_kosullu_tur_ve_kosul_degeri():
    assert O.kosullu_tur(0x54000040) == "dal"            # b.eq
    assert O.kosullu_tur(0xB4000040) == "dal"            # cbz x0
    assert O.kosullu_tur(0x36000040) == "dal"            # tbz w0, #0
    assert O.kosullu_tur(0x9A820020) == "seçim"          # csel
    assert O.kosullu_tur(0x1A9F17E0) == "seçim"          # cset (csinc)
    assert O.kosullu_tur(0xFA431800) == "seçim"          # ccmp
    assert O.kosullu_tur(0x1E621C20) == "seçim"          # fcsel d0, d1, d2, ne
    assert O.kosullu_tur(0x14000001) == "" and O.kosullu_tur(0x91001020) == ""
    assert O.kosul_degeri(0x0, 0, 1, 0, 0) and not O.kosul_degeri(0x1, 0, 1, 0, 0)     # eq / ne
    assert O.kosul_degeri(0xB, 1, 0, 0, 0) and not O.kosul_degeri(0xA, 1, 0, 0, 0)     # lt / ge
    assert O.kosul_degeri(0x8, 0, 0, 1, 0) and not O.kosul_degeri(0x8, 0, 1, 1, 0)     # hi
    assert O.kosul_degeri(0xE, 0, 0, 0, 0) and O.kosul_degeri(0xF, 0, 0, 0, 0)         # al / nv


def test_kapsam_ozeti():
    baytlar = b"".join(w.to_bytes(4, "little") for w in (0x54000040, 0x9A820020, 0xD65F03C0, 0xD503201F))
    o = O.kapsam_ozeti(baytlar, 0x1000, {0x1000, 0x1004, 0x1008}, {0x1000: {True, False}, 0x1004: {True}})
    assert o == {"komut": 0.75, "komut_sayisi": 4, "dal": 0.5, "dal_sayisi": 2}
    assert O.kapsam_ozeti(b"\xc0\x03\x5f\xd6", 0, set(), {})["dal"] is None


# ---------------------------------------------------------------- öykünücülü (ürün yolu)
def _derle(tmp: Path, kaynak: str, ad: str, profil: str = "-O1", uclu: str = "arm64-apple-macos") -> kk.Nesne:
    c = tmp / f"{ad}.c"
    c.write_text(kaynak, encoding="utf-8")
    o = tmp / f"{ad}.o"
    subprocess.run([str(CLANG), "-c", f"--target={uclu}", profil, "-fno-stack-protector", "-fno-builtin",
                    "-o", str(o), str(c)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return kk.Nesne.oku(o)


@pytest.fixture(scope="module")
def oyk():
    if not OYKUNUCU:
        pytest.skip("öykünücü yok (KARADUL_OYKUN_TESTI=1 ve PyGhidra gerekir)")
    return O.Oykunucu()


def _aday_calistir(oyk, g: G.Goruntu, n: kk.Nesne, ad: str, girdi: int = 0) -> tuple[O.Gozlem, Y.UrunCozucu]:
    c = Y.UrunCozucu(g, {}, "_")
    y = Y.yerlestir(n, ad, Y.aday_tabani(g), c)
    assert not y.hukumsuz, y.hukumsuz
    s = O.sabitleri_topla(y.baytlar)
    return oyk.calistir(y, c, O.girdiler_uret(s)[girdi], s), c


@oykunucu_gerek
@clang_gerek
@tmux_gerek
def test_urun_goruntu_verisi_devir0_ilk_deger_cagridan_sonra_tembel(oyk, tmp_path):
    g = _goruntu(TMUX)
    n = _derle(tmp_path, "extern long DAT_1000f4010; extern unsigned long strlen(const char*);\n"
                         "long f(void){ return DAT_1000f4010; }\n"
                         "long h(void){ strlen(0); return DAT_1000f4010; }", "v")
    gz, _ = _aday_calistir(oyk, g, n, "_f")
    assert gz.son == "dönüş" and dict(gz.donus)["x0"] == int.from_bytes(g.baytlar(0x1000f4010, 8), "little")
    gz, _ = _aday_calistir(oyk, g, n, "_h")
    assert gz.son == "dönüş" and [o.hedef for o in gz.olaylar if o.tur == "çağrı"] == ["_strlen"]
    assert dict(gz.donus)["x0"] != 1                      # çağrıdan sonra bilinmiyor (tembel)


@oykunucu_gerek
@clang_gerek
@tmux_gerek
def test_urun_salt_okunur_goruntuye_yazma_tuzak(oyk, tmp_path):
    g = _goruntu(TMUX)
    n = _derle(tmp_path, "extern char DAT_1000a7f17[]; void f(void){ DAT_1000a7f17[0] = 1; }", "w")
    gz, _ = _aday_calistir(oyk, g, n, "_f")
    assert gz.son == "tuzak" and gz.neden == "salt_okunur:yazma"


@oykunucu_gerek
@clang_gerek
@tmux_gerek
def test_urun_dizgi_tek_yer_ve_kopya_hukumsuz(oyk, tmp_path):
    g = _goruntu(TMUX)
    n = _derle(tmp_path, 'extern unsigned long strlen(const char*);\n'
                         'unsigned long f(void){ return strlen("alerts_queue"); }\n'
                         'unsigned long k(void){ return strlen("gk-e2 ozgunde yok 917"); }', "d")
    gz, _ = _aday_calistir(oyk, g, n, "_f")
    assert gz.son == "dönüş" and dict(gz.olaylar[0].argumanlar)["x0"] == g.bul(b"alerts_queue\0")[0]
    gz, c = _aday_calistir(oyk, g, n, "_k")
    assert gz.son == O.HUKUMSUZ and gz.neden == "değişmez veri kopyası gözlenebilire ulaştı" and c.kopyalar


@oykunucu_gerek
@clang_gerek
@tmux_gerek
def test_urun_cozulemeyen_yuvadan_okuma_hukumsuz(oyk, tmp_path):
    g = G.Goruntu(kk.Nesne.oku(TMUX))
    n = _derle(tmp_path, "extern long DAT_1000f4010; long f(void){ return DAT_1000f4010; }", "c")
    g.cozulemeyen.add(0x1000f4010)
    gz, _ = _aday_calistir(oyk, g, n, "_f")
    assert gz.son == O.HUKUMSUZ and gz.neden == "yeniden yerleştirme gerektiren veri"


def _k1_gecen(etiket: str, adet: int = 2) -> list[tuple[Path, dict]]:
    import json
    yol = GKD3 / etiket.replace("/", "__") / "islevler.jsonl"
    if not yol.is_file():
        return []
    return [(yol.parent, k) for k in map(json.loads, yol.read_text(encoding="utf-8").splitlines())
            if k["derlenebilen"] and k["bayt_eş"]["hukum"] == kk.GECTI][:adet]


@oykunucu_gerek
@tmux_gerek
@cat_gerek
def test_urun_bayt_es_aday_fark_vermez_ve_belirlenimci(oyk):
    """K1'in ``geçti`` verdiği (bayt eşit) iki işlev her ikilide: ``fark_var`` yok, iki koşu birebir."""
    import hashlib
    for etiket, ham, onek in (("mac/tmux", TMUX, "_"), ("debian/cat", CAT, "")):
        secilen = _k1_gecen(etiket)
        if not secilen:
            pytest.skip("GK-D nesneleri yok")
        g = _goruntu(ham)
        for kok, k in secilen:
            p = k["bayt_eş"]["gecen_profil"][0]
            n = kk.Nesne.oku(kok / "obj" / p.lstrip("-") / (hashlib.sha1(k["dosya"].encode()).hexdigest()[:20] + ".o"))
            h1, _ = O.urun_cifti(oyk, n, onek + k["islev"], g, {}, onek, int(k["adres"], 16), k["boyut"])
            h2, _ = O.urun_cifti(oyk, n, onek + k["islev"], g, {}, onek, int(k["adres"], 16), k["boyut"])
            assert h1.hukum != O.FARK_VAR, (etiket, k["islev"], h1.sozluk())
            assert h1.sozluk() | {"sure_sn": 0} == h2.sozluk() | {"sure_sn": 0}


@oykunucu_gerek
@clang_gerek
def test_kuyruk_cagri_kurali_motorda(oyk, tmp_path):
    """−O1 ``b _g`` (kuyruk) ↔ −O0 ``bl _g`` + dönüş: kural açıkken ``fark_yok``, kapalıyken kanal a."""
    kaynak = "extern long g(long); long f(long x){ return g(x); }"   # tam yazmaç: kanal b karışmasın
    n1 = _derle(tmp_path, kaynak, "k1", "-O1")
    n0 = _derle(tmp_path, kaynak, "k0", "-O0")
    assert O.nesne_cifti(oyk, n1, "_f", n0, "_f").hukum == O.FARK_YOK
    O.KUYRUK_CAGRI_KURALI = False
    try:
        h = O.nesne_cifti(oyk, n1, "_f", n0, "_f")
    finally:
        O.KUYRUK_CAGRI_KURALI = True
    assert h.hukum == O.FARK_VAR and h.kanal == "a" and "kuyruk" in h.ayrinti


@oykunucu_gerek
@clang_gerek
def test_kapsam_kaydi_motorda(oyk, tmp_path):
    n = _derle(tmp_path, "int f(int x){ if (x > 5) return 1; return x * 3; }", "kp", "-O1")
    h = O.nesne_cifti(oyk, n, "_f", n, "_f")
    assert h.hukum == O.FARK_YOK
    assert h.kapsam["a"]["komut"] == 1.0 and h.kapsam["a"]["dal_sayisi"] >= 1 and h.kapsam["a"]["dal"] == 1.0
    assert h.kapsam["a"] == h.kapsam["b"]
