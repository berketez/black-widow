"""GK-C: birim önsözü (``karadul.reconstruction.gerikurma.bildirim``) sınamaları.

Kurallar: ``docs/arge/2026-11-19_mythos/gerikurma/GK-C_on_kayit.md`` §2. Girdiler
yapay (elle yazılmış birim metinleri ve döküm kayıtları); üçüncü taraf çıktı yok.
"""
from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

from karadul.reconstruction.gerikurma import bildirim as B

DEPO = Path(__file__).resolve().parents[1]

TIPLER = frozenset({
    "undefined", "undefined1", "undefined4", "undefined8", "code", "uint", "byte",
    "size_t", "uint64_t", "int64_t", "uint8_t",
})


def _birim(ad: str, adres: str, govde: str) -> str:
    return f'#include "types.h"\n\n// Function: {ad}\n// Address:  {adres}\n\n{govde}\n'


def _ghidra(ad, adres, donus="undefined", parametreler=(), thunk=False):
    return {
        "name": ad, "address": adres, "return_type": donus, "is_thunk": thunk,
        "is_external": False, "param_count": len(parametreler),
        "parameters": [{"name": f"p{i}", "type": t, "ordinal": i} for i, t in enumerate(parametreler)],
    }


def _evren(birimler, ghidra=(), semboller=(), tipler=TIPLER):
    return B.evren_kur(birimler, list(ghidra), list(semboller), tipler)


def _satirlar(onsoz: B.BirimOnsozu) -> list[str]:
    return [b.satir for b in onsoz.bildirimler]


def _yabanci(onsoz: B.BirimOnsozu, kendi: str) -> tuple[B.Bildirim, ...]:
    """Birimin kendi tanımı dışındaki bildirimler (kendi tanımı da bildirilir: ileri başvuru)."""
    return tuple(b for b in onsoz.bildirimler if b.ad != kendi)


# ---------------------------------------------------------------------------
# İşlev bildirimi: kaynak ve çelişki
# ---------------------------------------------------------------------------
class TestIslevKaynagi:
    def test_tanimdan_kopya(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "uint64_t FUN_1000(long param_1,byte *buf)\n{\n  return 0;\n}"),
            "src/b.c": _birim("caller", "00002000", "void caller(void)\n{\n  FUN_1000(1, 0);\n}"),
        }
        evren = _evren(birimler)
        o = B.birim_onsozu(birimler["src/b.c"], evren)
        assert "uint64_t FUN_1000(long param_1,byte *buf);" in _satirlar(o)
        kayit = {b.ad: b for b in o.bildirimler}
        assert kayit["FUN_1000"].kaynak == B.KAYNAK_TANIM
        assert kayit["FUN_1000"].tur == "islev"

    def test_iki_farkli_tanim_celiski_yazilmaz(self):
        birimler = {
            "src/a.c": _birim("dup", "00001000", "int dup(int a)\n{\n  return a;\n}"),
            "src/b.c": _birim("dup", "00001100", "int dup(long a,int b)\n{\n  return 0;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  dup(1);\n}"),
        }
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler))
        assert not any(b.ad == "dup" for b in o.bildirimler)
        assert ("dup", B.NEDEN_CELISKI) in o.yazilmayan

    def test_parametre_adi_farki_celiski_degil(self):
        birimler = {
            "src/a.c": _birim("same", "00001000", "int same(int a)\n{\n  return a;\n}"),
            "src/b.c": _birim("same", "00001100", "int same(int other)\n{\n  return 0;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  same(1);\n}"),
        }
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler))
        assert "int same(int a);" in _satirlar(o)

    def test_ghidra_bilgili_imza_tanimla_celisirse_yazilmaz(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "int FUN_1000(int a)\n{\n  return a;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  FUN_1000(1);\n}"),
        }
        ghidra = [_ghidra("FUN_1000", "00001000", "int", ("int", "int"))]
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler, ghidra))
        assert ("FUN_1000", B.NEDEN_CELISKI) in o.yazilmayan
        assert _yabanci(o, "c") == ()

    def test_ghidra_bilgisiz_imza_program_islevinde_engel_degil(self):
        birimler = {
            "src/a.c": _birim("FUN_1000", "00001000", "int FUN_1000(int a)\n{\n  return a;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  FUN_1000(1);\n}"),
        }
        ghidra = [_ghidra("FUN_1000", "00001000")]   # undefined, parametresiz: bilgi yok
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler, ghidra))
        assert "int FUN_1000(int a);" in _satirlar(o)


class TestTaslak:
    THUNKS = (
        "// --- memcpy ---\n#include \"types.h\"\n// Function: memcpy\n// Address:  00000b30\n"
        "void * memcpy(void *__dest,void *__src,size_t __n)\n{\n  return 0;\n}\n\n"
        "// --- bindtextdomain ---\n#include \"types.h\"\n// Function: bindtextdomain\n// Address:  00000cc8\n"
        "void bindtextdomain(void)\n{\n  return;\n}\n\n"
        "// --- open ---\n#include \"types.h\"\n// Function: open\n// Address:  00000c98\n"
        "int open(char *__file,int __oflag,...)\n{\n  return 0;\n}\n"
    )
    TASLAK_KAYITLARI = [
        _ghidra("memcpy", "00000b30", "void *", ("void *", "void *", "typedef size_t ulong"), thunk=True),
        _ghidra("bindtextdomain", "00000cc8", thunk=True),
        _ghidra("open", "00000c98", "int", ("char *", "int"), thunk=True),
    ]
    CALLER = _birim("caller", "00002000",
                    "void caller(void)\n{\n  memcpy(0,0,1);\n  bindtextdomain(\"a\",\"b\");\n  open(\"x\",0,1);\n}")

    def _o(self, ghidra=None):
        birimler = {"src/import_thunks/import_thunks_part1.c": self.THUNKS, "src/c.c": self.CALLER}
        return B.birim_onsozu(self.CALLER, _evren(birimler, self.TASLAK_KAYITLARI if ghidra is None else ghidra))

    def test_bilgili_taslak_ghidra_imzasi(self):
        o = self._o()
        kayit = {b.ad: b for b in o.bildirimler}
        assert kayit["memcpy"].satir == "void * memcpy(void *__dest,void *__src,size_t __n);"
        assert kayit["memcpy"].kaynak == B.KAYNAK_GHIDRA

    def test_degisken_parametre_dokumde_yok_celiski_sayilmaz(self):
        kayit = {b.ad: b for b in self._o().bildirimler}
        assert kayit["open"].satir == "int open(char *__file,int __oflag,...);"

    def test_bilgisiz_taslak_yazilmaz(self):
        o = self._o()
        assert ("bindtextdomain", B.NEDEN_IMZA_BILINMIYOR) in o.yazilmayan
        assert not any("bindtextdomain" in s for s in _satirlar(o))

    def test_her_tanim_kendi_adresine_baglanir(self):
        # memcpy'nin Ghidra kaydı parametre sayısında çelişirse yalnız memcpy düşer.
        ghidra = [dict(k) for k in self.TASLAK_KAYITLARI]
        ghidra[0] = _ghidra("memcpy", "00000b30", "void *", ("void *",), thunk=True)
        o = self._o(ghidra)
        assert ("memcpy", B.NEDEN_CELISKI) in o.yazilmayan
        assert "int open(char *__file,int __oflag,...);" in _satirlar(o)

    def test_ortuk_dolgu_yok(self):
        for s in _satirlar(self._o()):
            assert not s.startswith("int bindtextdomain")
            assert "()" not in s


class TestYazilmayanlar:
    def test_tip_eksik(self):
        birimler = {
            "src/a.c": _birim("fclose", "00001000", "int fclose(FILE *__stream)\n{\n  return 0;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  fclose(0);\n}"),
        }
        evren = _evren(birimler)
        assert evren.islevler["fclose"].tip_eksik == ("FILE",)
        o = B.birim_onsozu(birimler["src/c.c"], evren)
        assert ("fclose", B.NEDEN_TIP_EKSIK) in o.yazilmayan
        o2 = B.birim_onsozu(birimler["src/c.c"], _evren(birimler, tipler=TIPLER | {"FILE"}))
        assert "int fclose(FILE *__stream);" in _satirlar(o2)

    def test_struct_etiketi_tip_eksik(self):
        birimler = {
            "src/a.c": _birim("f", "00001000", "int f(struct stat *s)\n{\n  return 0;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  f(0);\n}"),
        }
        assert _evren(birimler).islevler["f"].tip_eksik == ("struct stat",)

    def test_nitelikli_ad(self):
        birimler = {
            "src/a.c": _birim("push", "00001000", "void std::vector::push(int x)\n{\n  return;\n}"),
            "src/c.c": _birim("c", "00001200", "void c(void)\n{\n  push(1);\n}"),
        }
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler))
        assert ("push", B.NEDEN_NITELIKLI_AD) in o.yazilmayan

    def test_yalniz_ghidra_listesinde_olan_ad_yazilmaz(self):
        birimler = {"src/c.c": _birim("c", "00001200", "void c(void)\n{\n  ext(1);\n}")}
        ghidra = [_ghidra("ext", "00009000", "int", ("int",))]
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler, ghidra))
        assert ("ext", B.NEDEN_KAYNAK_YOK) in o.yazilmayan
        assert _yabanci(o, "c") == ()

    def test_kaynaksiz_cagri_ve_pcode(self):
        birimler = {"src/c.c": _birim("c", "00001200",
                                      "void c(void)\n{\n  mystery(1);\n  x = CONCAT44(1,2);\n}")}
        o = B.birim_onsozu(birimler["src/c.c"], _evren(birimler))
        assert ("mystery", B.NEDEN_KAYNAK_YOK) in o.yazilmayan
        assert ("CONCAT44", B.NEDEN_PCODE) in o.yazilmayan
        assert _yabanci(o, "c") == ()


# ---------------------------------------------------------------------------
# Kullanım kümesi: belirteç taraması
# ---------------------------------------------------------------------------
class TestKullanimKumesi:
    def _evren(self):
        birimler = {
            "src/a.c": _birim("read_cfg", "00001000", "int read_cfg(int a)\n{\n  return a;\n}"),
            "src/b.c": _birim("zeta", "00001100", "int zeta(void)\n{\n  return 0;\n}"),
            "src/c.c": _birim("alpha", "00001200", "int alpha(void)\n{\n  return 0;\n}"),
        }
        return birimler, _evren(birimler)

    def test_uye_adi_kullanim_sayilmaz(self):
        birimler, evren = self._evren()
        metin = _birim("u", "00002000", "void u(long p)\n{\n  ((T*)p)->read_cfg = 1;\n  s.zeta = 2;\n}")
        assert B.birim_onsozu(metin, evren).bildirimler == ()   # `u` bu evrende tanımlı değil

    def test_yorum_ve_dizgi_kullanim_sayilmaz(self):
        _, evren = self._evren()
        metin = _birim("u", "00002000",
                       "// calls read_cfg\nvoid u(void)\n{\n  /* zeta() */\n  puts(\"alpha()\");\n}")
        assert not any(b.ad in ("read_cfg", "zeta", "alpha") for b in B.birim_onsozu(metin, evren).bildirimler)

    def test_deger_olarak_islev_adi_bildirilir(self):
        _, evren = self._evren()
        metin = _birim("u", "00002000", "void u(void)\n{\n  register_cb(read_cfg);\n}")
        assert "int read_cfg(int a);" in _satirlar(B.birim_onsozu(metin, evren))

    def test_ada_gore_sirali_ve_belirlenimci(self):
        birimler, evren = self._evren()
        metin = _birim("u", "00002000", "void u(void)\n{\n  zeta();\n  DAT_00401000 = 1;\n  alpha();\n}")
        o1 = B.birim_onsozu(metin, evren)
        o2 = B.birim_onsozu(metin, _evren(dict(birimler)))
        assert [b.ad for b in o1.bildirimler] == ["DAT_00401000", "alpha", "zeta"]
        assert o1.metin == o2.metin
        assert o1.metin.splitlines()[0] == B.ONSOZ_BASLIGI


# ---------------------------------------------------------------------------
# Veri simgeleri
# ---------------------------------------------------------------------------
class TestVeri:
    SEMBOLLER = [
        {"name": "stderr", "type": "U", "address": None},
        {"name": "optind", "type": "U", "address": None},
        {"name": "_environ", "type": "U", "address": None},      # Mach-O biçimi
        {"name": "memcpy", "type": "U", "address": None},        # işlev: veri değil
    ]

    def _o(self, govde):
        birimler = {
            "src/t.c": _birim("memcpy", "00000b30", "void * memcpy(void *d,void *s,size_t n)\n{\n  return d;\n}"),
            "src/u.c": _birim("u", "00002000", govde),
        }
        evren = _evren(birimler, semboller=self.SEMBOLLER)
        return B.birim_onsozu(birimler["src/u.c"], evren), evren

    def test_bicim_ve_kaynak(self):
        o, _ = self._o("void u(void)\n{\n  f(&DAT_00401000);\n  g(_stderr, optind, environ, PTR_s_abc_00402000);\n}")
        kayit = {b.ad: b for b in o.bildirimler}
        assert kayit["DAT_00401000"].satir == "extern undefined1 DAT_00401000[];"
        assert kayit["DAT_00401000"].kaynak == B.KAYNAK_VERI_ADI
        assert kayit["PTR_s_abc_00402000"].kaynak == B.KAYNAK_VERI_ADI
        assert kayit["_stderr"].kaynak == B.KAYNAK_UST_VERI      # Ghidra örtüşme öneki
        assert kayit["optind"].kaynak == B.KAYNAK_UST_VERI
        assert kayit["environ"].kaynak == B.KAYNAK_UST_VERI      # Mach-O `_environ`
        assert all(b.tur == "veri" for b in _yabanci(o, "u"))
        assert kayit["u"].satir == "void u(void);"     # kendi tanımı: ileri başvuru

    def test_islev_olan_simge_veri_sayilmaz(self):
        _, evren = self._o("void u(void)\n{\n}")
        assert "memcpy" not in evren.veri_adlari

    def test_kullanim_bicimleri(self):
        o, _ = self._o(
            "void u(long a)\n{\n  f(&DAT_00401000);\n  x = DAT_00401000[2];\n  DAT_00401000 = 1;\n"
            "  y = *(long *)DAT_00401000;\n  z = a & DAT_00401000;\n  w = a && DAT_00401000;\n}")
        (v,) = o.veri_kullanimi
        assert (v.ad, v.adres, v.dizin, v.deger) == ("DAT_00401000", 1, 1, 4)

    def test_adsiz_tanimlayici_veri_sayilmaz(self):
        o, _ = self._o("void u(void)\n{\n  x = uStack_1b0 + local_10;\n}")
        assert _yabanci(o, "u") == ()


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------
class TestYardimci:
    @pytest.mark.parametrize("giris,beklenen", [
        ("char *__s", "char *"),
        ("unsigned int", "unsigned int"),
        ("int", "int"),
        ("void (*cb)(int)", "void ( * ) ( int )"),
        ("char buf[16]", "char [ 16 ]"),
        ("uint64_t **buf", "uint64_t * *"),
        ("...", "..."),
    ])
    def test_parametre_tipi(self, giris, beklenen):
        assert B.parametre_tipi(giris) == beklenen

    def test_ghidra_tipi(self):
        assert B.ghidra_tipi("typedef size_t ulong") == "size_t"
        assert B.ghidra_tipi("typedef __compar_fn_t __compar_fn_t *") == "__compar_fn_t"
        assert B.ghidra_tipi("void *") == "void *"

    def test_imza_ayristir(self):
        i = B.imza_ayristir("int open(char *__file,int __oflag,...)", "open")
        assert (i.donus, i.parametreler, i.degisken) == ("int", ("char *", "int"), True)
        assert B.imza_ayristir("void f(void)", "f").parametreler == ()

    def test_adres_parcalama(self):
        tanimlar = B.birim_tanimlari(TestTaslak.THUNKS, "t")
        assert [(t.ad, t.adres) for t in tanimlar] == [
            ("memcpy", 0xB30), ("bindtextdomain", 0xCC8), ("open", 0xC98)]

    def test_kod_metni_uzunluk_ve_satir_korunur(self):
        metin = 'a /* x\ny */ "s()" // z\n#define Q 1\nb'
        kod = B.kod_metni(metin)
        assert len(kod) == len(metin) and kod.count("\n") == metin.count("\n")
        assert "x" not in kod and "s()" not in kod and "define" not in kod


# ---------------------------------------------------------------------------
# Ölçüm betiği ve clang ile uçtan uca (clang yoksa atlanır)
# ---------------------------------------------------------------------------
def _onsoz_olc():
    yol = DEPO / "scripts" / "arge" / "gerikurma" / "onsoz_olc.py"
    spec = importlib.util.spec_from_file_location("gk_c_onsoz_olc_sinama", yol)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


OLC = _onsoz_olc()
DERLEYICI = OLC.D.C_DERLEYICISI   # ölçüm aracının derleyicisi (tek tanım derlenebilirlik.py'de)


def test_onsoz_kipi_tipleri():
    tipler = OLC.onsoz_kipi_tipleri()
    assert {"undefined8", "code", "longlong", "size_t", "uint64_t", "bool"} <= tipler
    assert "FILE" not in tipler and "ssize_t" not in tipler


@pytest.mark.skipif(not Path(DERLEYICI).exists(), reason="clang yok")
def test_clang_onsozle_derlenir_bilgisiz_taslak_derlenmez(tmp_path):
    olc = OLC
    birimler = {
        "src/a.c": _birim("FUN_1000", "00001000", "uint64_t FUN_1000(long param_1)\n{\n  return 0;\n}"),
        "src/b.c": _birim("caller", "00002000",
                          "uint64_t caller(void)\n{\n  f2(&DAT_00401000, 0, 1);\n  return FUN_1000(1);\n}"),
        "src/d.c": _birim("other", "00003000", "void other(void)\n{\n  bindtextdomain(\"a\",\"b\");\n}"),
        "src/import_thunks/t.c": TestTaslak.THUNKS.replace("void * memcpy", "void * f2").replace(
            "// Function: memcpy", "// Function: f2"),
    }
    ghidra = [_ghidra("f2", "00000b30", "void *", ("void *", "void *", "typedef size_t ulong"), thunk=True),
              _ghidra("bindtextdomain", "00000cc8", thunk=True),
              _ghidra("open", "00000c98", "int", ("char *", "int"), thunk=True)]
    evren = B.evren_kur(birimler, ghidra, [], olc.onsoz_kipi_tipleri())
    gk0 = tmp_path / "gk0.h"
    gk0.write_text(olc.D.ONSOZ_METNI, encoding="utf-8")

    def derle(anahtar, onsozlu):
        c = tmp_path / anahtar.replace("/", "_")
        c.write_text(birimler[anahtar].replace('#include "types.h"', ""), encoding="utf-8")
        ek = ["-include", str(gk0)]
        if onsozlu:
            h = tmp_path / (c.name + ".h")
            h.write_text(B.birim_onsozu(birimler[anahtar], evren).metin, encoding="utf-8")
            ek += ["-include", str(h)]
        r = subprocess.run([DERLEYICI, "-fsyntax-only", "-std=c11", *ek, str(c)],
                           capture_output=True, text=True, check=False)
        return r.returncode, r.stderr

    assert derle("src/b.c", False)[0] != 0
    kod, cikti = derle("src/b.c", True)
    assert kod == 0, cikti
    kod, cikti = derle("src/d.c", True)
    assert kod != 0 and "bindtextdomain" in cikti
