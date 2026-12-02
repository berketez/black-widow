"""GK-VT3: kitaplık verileri için imza tablosu (``imza_tablosu.VERI_TABLOSU``) ve önsözün tablo dalı.

Ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/GK-VT3_on_kayit.md``. ``sdk`` doğrulamalı her
kayıt, macOS SDK başlıklarından sonra yeniden bildirildiğinde ``clang -fsyntax-only``'den geçmelidir.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import imza_tablosu as I

DEPO = Path(__file__).resolve().parents[1]


def _derlenebilirlik():
    spec = importlib.util.spec_from_file_location(
        "gk_vt3_derlenebilirlik_sinama", DEPO / "scripts" / "arge" / "gerikurma" / "derlenebilirlik.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


CLANG = _derlenebilirlik().C_DERLEYICISI
VT3_SDK_BASLIKLARI = ("stdio.h", "stdlib.h", "unistd.h", "time.h", "errno.h")
_SDK_YOK = shutil.which(CLANG) is None or not Path(CLANG).exists()
TIPLER = frozenset({"FILE"})


def _derle(metin: str, dizin: Path, *ek: str) -> tuple[int, list[str]]:
    yol = dizin / "sina.c"
    yol.write_text(metin, encoding="utf-8")
    r = subprocess.run([CLANG, "-fsyntax-only", "-std=gnu11", "-fno-color-diagnostics", *ek, str(yol)],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=120)
    return r.returncode, [s for s in r.stderr.splitlines() if ": error: " in s]


def _on() -> str:
    return "".join(f"#include <{b}>\n" for b in VT3_SDK_BASLIKLARI)


# ---------------------------------------------------------------------------
# Tablonun yapısı
# ---------------------------------------------------------------------------
def test_veri_tablosu_alanlari_dolu_ve_tutarli():
    assert len(I.VERI_TABLOSU) == 14
    for ad, k in I.VERI_TABLOSU.items():
        assert ad == k.ad and k.tip and k.kaynak
        assert k.aile in I.VERI_AILELERI
        assert k.dogrulama in (I.DOGRULAMA_SDK, I.DOGRULAMA_BELGE)


def test_veri_tablosu_islev_tablosundan_ayri():
    assert not set(I.VERI_TABLOSU) & set(I.TABLO)
    assert all(isinstance(k, I.VeriKaydi) for k in I.VERI_TABLOSU.values())
    assert not any(isinstance(k, I.VeriKaydi) for k in I.TABLO.values())


def test_veri_olgulari():
    t = I.VERI_TABLOSU
    assert {a: t[a].tip for a in ("stdin", "stdout", "stderr", "__stdinp", "__stdoutp", "__stderrp")} == \
        dict.fromkeys(("stdin", "stdout", "stderr", "__stdinp", "__stdoutp", "__stderrp"), "FILE *")
    assert t["optarg"].tip == "char *"
    assert t["optind"].tip == t["opterr"].tip == t["optopt"].tip == "int"
    assert t["environ"].tip == "char **"
    assert t["program_invocation_name"].tip == t["program_invocation_short_name"].tip == "char *"
    assert t["__mb_cur_max"].tip == "int"
    # Makroyla sunulan glibc adları SDK'da makro: `belge`; macOS'un gerçek simgesi `sdk`.
    assert t["stderr"].dogrulama == I.DOGRULAMA_BELGE and t["__stderrp"].dogrulama == I.DOGRULAMA_SDK
    assert t["environ"].dogrulama == I.DOGRULAMA_BELGE


def test_girmeyenler_listelenir_ve_tabloda_yok():
    assert "__stack_chk_guard" in I.TABLOYA_GIRMEYEN_VERI
    assert "errno" in I.TABLOYA_GIRMEYEN_VERI
    assert not set(I.TABLOYA_GIRMEYEN_VERI) & set(I.VERI_TABLOSU)
    assert all(n for n in I.TABLOYA_GIRMEYEN_VERI.values())


def test_veri_bildirim_metni():
    t = I.VERI_TABLOSU
    assert I.veri_bildirim_metni(t["stderr"]) == "extern FILE *stderr;"
    assert I.veri_bildirim_metni(t["stderr"], "_stderr") == "extern FILE *_stderr;"
    assert I.veri_bildirim_metni(t["optind"]) == "extern int optind;"
    assert I.veri_bildirim_metni(t["environ"]) == "extern char **environ;"


def test_veri_ara_bicime_gore():
    assert I.veri_ara("stderr", I.BICIM_ELF).ad == "stderr"
    assert I.veri_ara("___stderrp", I.BICIM_MACHO).ad == "__stderrp"
    assert I.veri_ara("__stderrp", I.BICIM_MACHO) is None          # Mach-O'da C adı `_stderrp` değil
    assert I.veri_ara("stderr", I.BICIM_MACHO) is None             # Mach-O'da `_`'siz simge C simgesi değil
    assert I.veri_ara("_environ", I.BICIM_MACHO).ad == "environ"
    assert I.veri_ara("__stack_chk_guard", I.BICIM_ELF) is None


def test_yazim_eslemesi():
    E, M = I.BICIM_ELF, I.BICIM_MACHO
    assert I.yazim_eslemesi("stderr", "stderr", E) == I.YAZIM_SIMGE
    assert I.yazim_eslemesi("_stderr", "stderr", E) == I.YAZIM_ORTUSME
    assert I.yazim_eslemesi("_stderr", "stderr", None) == I.YAZIM_ORTUSME
    assert I.yazim_eslemesi("tderr", "stderr", E) is None
    assert I.yazim_eslemesi("PTR_stderr_0011ff98", "stderr", E) is None     # yuva: programın verisi
    assert I.yazim_eslemesi("___stderrp", "___stderrp", M) == I.YAZIM_SIMGE
    assert I.yazim_eslemesi("__stderrp", "___stderrp", M) == I.YAZIM_C
    assert I.yazim_eslemesi("____stderrp", "___stderrp", M) is None
    assert I.yazim_eslemesi("PTR____stderrp_1000f0a78", "___stderrp", M) is None


def test_arayici_veri_cevabi_ve_tip_kurali():
    a = I.Arayici(I.BICIM_ELF)
    c = a.veri("_stderr", "stderr", {"FILE"})
    assert c.satir == "extern FILE *_stderr;" and c.tip_eksik == () and c.kayit.ad == "stderr"
    e = a.veri("_stderr", "stderr", set())
    assert e.satir is None and e.tip_eksik == ("FILE",)
    assert a.veri("_optind", "optind", set()).satir == "extern int _optind;"
    assert a.veri("_cur_term", "cur_term", {"FILE"}) is None            # tablo dışı
    assert a.veri("PTR_stderr_0011ff98", "stderr", {"FILE"}) is None    # yuva
    m = I.Arayici(I.BICIM_MACHO)
    assert m.veri("___stderrp", "___stderrp", {"FILE"}).satir == "extern FILE *___stderrp;"
    assert m.veri("__stderrp", "___stderrp", {"FILE"}).satir == "extern FILE *__stderrp;"
    # İşlev arayüzü değişmedi.
    assert a("__stack_chk_fail", set()).satir == "_Noreturn void __stack_chk_fail(void);"


# ---------------------------------------------------------------------------
# SDK sınaması (V6)
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def onislenmis(tmp_path_factory) -> str:
    if _SDK_YOK:
        pytest.skip("clang yok")
    d = tmp_path_factory.mktemp("gkvt3_sdk")
    yol = d / "b.c"
    yol.write_text(_on(), encoding="utf-8")
    r = subprocess.run([CLANG, "-E", "-P", "-std=gnu11", str(yol)], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, check=False, timeout=120)
    if r.returncode != 0:
        pytest.skip(f"SDK başlıkları önişlenemedi: {r.stderr[:200]}")
    return r.stdout


def _sdk_bildiriyor(ad: str, metin: str) -> bool:
    return re.search(r"\bextern\b[^;(]*(?<![A-Za-z0-9_])%s\b[^;]*;" % re.escape(ad), metin) is not None


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_etiketi_sdk_bildirimiyle_tutarli(onislenmis):
    for ad, k in I.VERI_TABLOSU.items():
        assert _sdk_bildiriyor(ad, onislenmis) == (k.dogrulama == I.DOGRULAMA_SDK), ad


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_yeniden_bildirim_gecer(tmp_path):
    sdk = [k for k in I.VERI_TABLOSU.values() if k.dogrulama == I.DOGRULAMA_SDK]
    assert len(sdk) == 8
    metin = _on() + "".join(I.veri_bildirim_metni(k) + "\n" for k in sdk)
    kod, hatalar = _derle(metin, tmp_path)
    assert kod == 0, hatalar


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_sdk_sinamasi_uyumsuz_veri_bildirimini_yakalar(tmp_path):
    kod, hatalar = _derle(_on() + "extern long __stderrp;\n", tmp_path)
    assert kod != 0 and hatalar
    kod, _ = _derle(_on() + "extern char *optind;\n", tmp_path)
    assert kod != 0


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_belge_kayitlari_kendi_basina_derlenir(tmp_path):
    belge = [k for k in I.VERI_TABLOSU.values() if k.dogrulama == I.DOGRULAMA_BELGE]
    metin = "typedef struct _IO_FILE FILE;\n" + "".join(I.veri_bildirim_metni(k) + "\n" for k in belge)
    kod, hatalar = _derle(metin, tmp_path)
    assert kod == 0, hatalar


# ---------------------------------------------------------------------------
# Önsözün tablo dalı (bildirim.py)
# ---------------------------------------------------------------------------
def _birim(govde: str, adres: str = "00001000", ad: str = "FUN_00001000") -> str:
    return f"// Address: {adres}\nvoid {ad}(void)\n{{\n{govde}\n}}\n"


def _evren(birimler, semboller, arac, tipler=TIPLER, dokum=None):
    return B.evren_kur(birimler, [], semboller, tipler, imza_tablosu=arac, veri_dokumu=dokum)


ELF_SEMBOLLER = [{"type": "U", "name": "stderr", "address": None},
                 {"type": "U", "name": "optind", "address": None},
                 {"type": "U", "name": "cur_term", "address": None}]


def test_tablo_kapali_bugunku_satir():
    birimler = {"src/a.c": _birim("  x(_stderr);")}
    o = B.birim_onsozu(birimler["src/a.c"], _evren(birimler, ELF_SEMBOLLER, None))
    assert [b.satir for b in o.bildirimler if b.tur == "veri"] == ["extern undefined1 _stderr[];"]


def test_islev_arayuzu_tek_basina_veri_tablosunu_acmaz():
    birimler = {"src/a.c": _birim("  x(_stderr);")}
    duz = lambda ad, tipler: None   # noqa: E731  (veri arayüzü yok: GK-KT öncesi araçlar)
    ev = _evren(birimler, ELF_SEMBOLLER, duz)
    assert ev.veri_tablosu == {}
    assert B.birim_onsozu(birimler["src/a.c"], ev).metin == \
        B.birim_onsozu(birimler["src/a.c"], _evren(birimler, ELF_SEMBOLLER, None)).metin


def test_elf_onek_ve_dogrudan_yazim_tablodan():
    birimler = {"src/a.c": _birim("  x(_stderr);\n  p = &stderr;\n  i = _optind;\n  t = _cur_term;")}
    ev = _evren(birimler, ELF_SEMBOLLER, I.Arayici(I.BICIM_ELF))
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    satir = {b.ad: (b.satir, b.kaynak) for b in o.bildirimler if b.tur == "veri"}
    assert satir["_stderr"] == ("extern FILE *_stderr;", B.KAYNAK_VERI_TABLOSU)
    assert satir["stderr"] == ("extern FILE *stderr;", B.KAYNAK_VERI_TABLOSU)
    assert satir["_optind"] == ("extern int _optind;", B.KAYNAK_VERI_TABLOSU)
    assert satir["_cur_term"] == ("extern undefined1 _cur_term[];", B.KAYNAK_UST_VERI)   # tablo dışı
    assert "extern FILE *_stderr; /* veri_tablosu */" in o.metin
    # Kullanım sayımı tablo dalında da sürer.
    assert {v.ad for v in o.veri_kullanimi} == {"_stderr", "stderr", "_optind", "_cur_term"}


def test_programin_kendi_verisi_tablodan_yazilmaz():
    semboller = [{"type": "T", "name": "stderr", "address": "00002000"},
                 {"type": "U", "name": "stderr", "address": None}]
    birimler = {"src/a.c": _birim("  x(_stderr);\n  y(stderr);")}
    ev = _evren(birimler, semboller, I.Arayici(I.BICIM_ELF))
    assert ev.veri_tablosu == {}
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    assert all(b.kaynak != B.KAYNAK_VERI_TABLOSU for b in o.bildirimler)


def test_yuva_yazimi_kural_disi():
    birimler = {"src/a.c": _birim("  x(*(FILE **)PTR_stderr_0011ff98);")}
    ev = _evren(birimler, ELF_SEMBOLLER, I.Arayici(I.BICIM_ELF))
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    (b,) = [b for b in o.bildirimler if b.tur == "veri"]
    assert b.ad == "PTR_stderr_0011ff98" and b.kaynak == B.KAYNAK_VERI_ADI


def test_tip_eksikse_bugunku_kurala_duser():
    birimler = {"src/a.c": _birim("  x(_stderr);\n  i = _optind;")}
    ev = _evren(birimler, ELF_SEMBOLLER, I.Arayici(I.BICIM_ELF), tipler=frozenset())
    assert ev.veri_tablosu["_stderr"].tip_eksik == ("FILE",)
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    satir = {b.ad: b.satir for b in o.bildirimler if b.tur == "veri"}
    assert satir == {"_stderr": "extern undefined1 _stderr[];", "_optind": "extern int _optind;"}


def test_macho_ham_simge_ve_c_adi():
    semboller = [{"type": "U", "name": "___stderrp", "address": None},
                 {"type": "U", "name": "_environ", "address": None}]
    birimler = {"src/a.c": _birim("  x(___stderrp);\n  y(__stderrp);\n  e = _environ;\n  f = environ;")}
    ev = _evren(birimler, semboller, I.Arayici(I.BICIM_MACHO))
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    satir = {b.ad: b.satir for b in o.bildirimler if b.tur == "veri"}
    assert satir == {"___stderrp": "extern FILE *___stderrp;", "__stderrp": "extern FILE *__stderrp;",
                     "_environ": "extern char **_environ;", "environ": "extern char **environ;"}


def test_dokumle_kural_tablo_ve_satir_aynidir():
    dokum = {"durum": "tamam", "kayitlar": [
        {"ad": "stderr", "adres": "00121050", "boyut": None, "tip": "undefined", "tur": "tanimsiz",
         "blok": "EXTERNAL", "erisim_genislikleri": {"okuma": {"8": 3}}}]}
    birimler = {"src/a.c": _birim("  x(_stderr);"), "src/b.c": _birim("  p = &_stderr;", "00001100", "FUN_00001100")}
    ara = I.Arayici(I.BICIM_ELF)
    ev_d = _evren(birimler, ELF_SEMBOLLER, ara, tipler=frozenset({"FILE", "undefined8"}), dokum=dokum)
    ev = _evren(birimler, ELF_SEMBOLLER, ara, tipler=frozenset({"FILE", "undefined8"}))
    for k in birimler:
        od, o = B.birim_onsozu(birimler[k], ev_d), B.birim_onsozu(birimler[k], ev)
        assert od.metin == o.metin
        assert [(v.ad, v.kural, v.kaynak, v.bicim) for v in od.veri_bicimleri] == \
            [("_stderr", B.KURAL_VERI_TABLOSU, B.KAYNAK_VERI_TABLOSU, B.BICIM_TEKIL)]
    # Tablo kapalıyken GK-VT2'nin kararı (kural 4: `undefined8`) duruyor.
    kapali = _evren(birimler, ELF_SEMBOLLER, None, tipler=frozenset({"FILE", "undefined8"}), dokum=dokum)
    assert "extern undefined8 _stderr;" in B.birim_onsozu(birimler["src/a.c"], kapali).metin


def test_belirlenimci():
    birimler = {"src/a.c": _birim("  x(_stderr);\n  i = _optind;")}
    a = [B.birim_onsozu(birimler["src/a.c"], _evren(birimler, list(ELF_SEMBOLLER), I.Arayici(I.BICIM_ELF))).metin
         for _ in range(2)]
    assert a[0] == a[1]


@pytest.mark.skipif(_SDK_YOK, reason="clang yok")
def test_uctan_uca_tamsayi_isaretci_hatasi_kalkar(tmp_path):
    """Önce `undefined8` bildirimi `FILE *` parametresine hata verir; tablo dalıyla derlenir."""
    birimler = {"src/a.c": _birim("  fputs(\"x\", _stderr);")}
    on = ("typedef unsigned long undefined8;\ntypedef unsigned char undefined1;\n"
          "typedef struct _IO_FILE FILE;\nint fputs(const char *, FILE *);\n")
    dokum = {"durum": "tamam", "kayitlar": [
        {"ad": "stderr", "adres": "00121050", "boyut": None, "tip": "undefined", "tur": "tanimsiz",
         "blok": "EXTERNAL", "erisim_genislikleri": {"okuma": {"8": 1}}}]}
    tipler = frozenset({"FILE", "undefined8", "undefined1"})
    for arac, beklenen in ((None, False), (I.Arayici(I.BICIM_ELF), True)):
        o = B.birim_onsozu(birimler["src/a.c"], _evren(birimler, ELF_SEMBOLLER, arac, tipler, dokum))
        kod, hatalar = _derle(on + o.metin + birimler["src/a.c"], tmp_path, "-Werror=int-conversion")
        assert (kod == 0) == beklenen, (o.metin, hatalar)


def test_yazim_programin_tanimli_simgesiyse_tablo_yok():
    """`_stderr` programın kendi (T) simgesiyse içe aktarılan `stderr`'in örtüşme yazımı sayılmaz."""
    semboller = [{"type": "U", "name": "stderr", "address": None},
                 {"type": "T", "name": "_stderr", "address": "00002000"}]
    birimler = {"src/a.c": _birim("  x(_stderr);\n  y(stderr);")}
    ev = _evren(birimler, semboller, I.Arayici(I.BICIM_ELF))
    assert set(ev.veri_tablosu) == {"stderr"}
    o = B.birim_onsozu(birimler["src/a.c"], ev)
    kaynak = {b.ad: b.kaynak for b in o.bildirimler if b.tur == "veri"}
    assert kaynak == {"_stderr": B.KAYNAK_UST_VERI, "stderr": B.KAYNAK_VERI_TABLOSU}
