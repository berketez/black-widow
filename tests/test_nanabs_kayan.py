"""NANABS: P-code başlığında kayan nokta aileleri (``NAN``, ``ABS``) ve sabitleri (``NAN``, ``INFINITY``).

Beklenen değerler bu dosyadaki BAĞIMSIZ Python başvurusundan gelir (bit düzeyinde IEEE 754; başlığa bakmaz).
Kaynak kurulu Ghidra 12.1.2: ``float.cc`` 228–254 ``getHostFloat`` (sınıflama: üs en büyük + kesir ≠ 0 → NaN,
kesir 0 → sonsuz), 521–528 ``opNan``, 590–596 ``opAbs`` (``fabs``); ``pcodedescription.html`` FLOAT_NAN (çıktı
1 bayt), FLOAT_ABS (girdi = çıktı boyu; NaN → NaN); ``printc.cc`` 1454–1465 (``NAN`` / ``-NAN`` /
``INFINITY`` / ``-INFINITY``: işaret biti). Başlık kendi C sınama programımıza girer, ``clang`` ile UBSan açık
derlenir ve ÇALIŞTIRILIR (hedef ikili değil); clang yoksa atlanır.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess

import pytest

from karadul.reconstruction.gerikurma import bildirim as B
from karadul.reconstruction.gerikurma import birim as BR
from karadul.reconstruction.gerikurma import pcode_baslik as P

# ---------------------------------------------------------------------------
# Başvuru (IEEE 754 ikili biçimleri; boy → (üs bit, kesir bit))
# ---------------------------------------------------------------------------
BICIM = {4: (8, 23), 8: (11, 52)}


def _alanlar(bits: int, boy: int) -> tuple[int, int, int]:
    us, kesir = BICIM[boy]
    return bits >> (us + kesir), (bits >> kesir) & ((1 << us) - 1), bits & ((1 << kesir) - 1)


def ref_nan_mi(bits: int, boy: int) -> int:
    """``getHostFloat``: üs hep 1 ve kesir ≠ 0 → NaN."""
    _s, e, f = _alanlar(bits, boy)
    return int(e == (1 << BICIM[boy][0]) - 1 and f != 0)


def ref_sonsuz_mu(bits: int, boy: int) -> bool:
    _s, e, f = _alanlar(bits, boy)
    return e == (1 << BICIM[boy][0]) - 1 and f == 0


def ref_abs(bits: int, boy: int) -> int:
    """``fabs``: işaret biti 0, gerisi aynı (NaN'da yük korunur ya da kanonikleşir: sınamada yalnız sınıf + işaret)."""
    return bits & ((1 << (8 * boy - 1)) - 1)


def ref_isaret(bits: int, boy: int) -> int:
    return bits >> (8 * boy - 1)


def ref_sessiz_nan_mi(bits: int, boy: int) -> bool:
    return bool(ref_nan_mi(bits, boy)) and bool((bits >> (BICIM[boy][1] - 1)) & 1)


#: Sınır değerleri: ±0, ±1, en küçük / en büyük alt normal, en küçük normal, en büyük, ±∞, sessiz / sinyalli NaN
#: (iki işaret, farklı yük).
DESENLER = {
    4: [0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x00000001, 0x80000001, 0x007FFFFF, 0x807FFFFF,
        0x00800000, 0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC00000, 0x7FA00000,
        0x7F800001, 0xFFFFFFFF, 0x7FFFFFFF, 0x40490FDB],
    8: [0x0, 0x8000000000000000, 0x3FF0000000000000, 0xBFF0000000000000, 0x1, 0x8000000000000001,
        0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF, 0x0010000000000000, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF,
        0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0xFFF8000000000000, 0x7FF4000000000000,
        0x7FF0000000000001, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0xC00921FB54442D18],
}

# ---------------------------------------------------------------------------
# Sınama tablosu: (aile, C ifadesi, sonucun okunuşu, beklenen kontrol)
#   okunuş "deger": tamsayı değeri; "bit4" / "bit8": sonucun bitleri (float / double); "boy": sizeof
# Beklenen kontrol: ("esit", v) | ("nan_isaret", işaret) (NaN sınıfı + işaret; yük serbest)
# ---------------------------------------------------------------------------
_C_TIP = {4: "float", 8: "double"}


def _beklenen_bitler(bits: int, boy: int) -> tuple[str, int]:
    return ("nan_isaret", 0) if ref_nan_mi(bits, boy) else ("esit", ref_abs(bits, boy))


def tablo() -> list[tuple[str, str, str, tuple[str, int]]]:
    t: list[tuple[str, str, str, tuple[str, int]]] = []
    for boy, desenler in DESENLER.items():
        yap = f"b{boy}(0x{{:X}}ULL)"
        for d in desenler:
            x = yap.format(d)
            t.append(("NAN", f"NAN({x})", "deger", ("esit", ref_nan_mi(d, boy))))
            t.append(("NAN", f"sizeof(NAN({x}))", "deger", ("esit", 1)))              # FLOAT_NAN çıktısı 1 bayt
            t.append(("ABS", f"ABS({x})", f"bit{boy}", _beklenen_bitler(d, boy)))
            t.append(("ABS", f"sizeof(ABS({x}))", "deger", ("esit", boy)))           # FLOAT_ABS: girdi = çıktı boyu
            # long double: double değerinden (dönüşüm değeri korur); sonuç double'a geri (|x| temsil edilir)
            if boy == 8:
                t.append(("NAN", f"NAN((long double){x})", "deger", ("esit", ref_nan_mi(d, boy))))
                t.append(("ABS", f"(double)ABS((long double){x})", "bit8", _beklenen_bitler(d, boy)))
                t.append(("ABS", f"sizeof(ABS((long double){x}))", "deger", ("esit_ld", 0)))
    # Sabitler (printc.cc push_float): NAN sessiz NaN işaret 0, -NAN işaret 1; INFINITY +∞, -INFINITY −∞.
    for boy in (4, 8):
        tip = _C_TIP[boy]
        t.append(("SABIT", f"({tip})NAN", f"bit{boy}", ("sessiz_nan_isaret", 0)))
        t.append(("SABIT", f"({tip})-NAN", f"bit{boy}", ("sessiz_nan_isaret", 1)))
        t.append(("SABIT", f"({tip})INFINITY", f"bit{boy}", ("esit", 0x7F800000 if boy == 4 else 0x7FF0000000000000)))
        t.append(("SABIT", f"({tip})-INFINITY", f"bit{boy}", ("esit", 0xFF800000 if boy == 4 else 0xFFF0000000000000)))
    # İki biçim bir arada: içteki çıplak NAN sabittir, dıştaki işleç.
    t += [("SABIT", "NAN(NAN)", "deger", ("esit", 1)), ("SABIT", "NAN(-NAN)", "deger", ("esit", 1)),
          ("SABIT", "NAN(INFINITY)", "deger", ("esit", 0)), ("SABIT", "NAN(-INFINITY)", "deger", ("esit", 0)),
          ("SABIT", "ABS(-INFINITY)", "bit4", ("esit", 0x7F800000)), ("SABIT", "NAN(ABS(-NAN))", "deger", ("esit", 1)),
          ("SABIT", "NAN(NAN - NAN)", "deger", ("esit", 1)), ("SABIT", "NAN(INFINITY - INFINITY)", "deger", ("esit", 1)),
          ("SABIT", "(NAN == NAN)", "deger", ("esit", 0))]
    return t


# ---------------------------------------------------------------------------
# C programı
# ---------------------------------------------------------------------------
_CLANG = shutil.which("clang") or ("/usr/bin/clang" if os.path.exists("/usr/bin/clang") else None)
_BAYRAKLAR = ("-std=c11", "-O1", "-Wall", "-Werror=int-conversion", "-Werror=implicit-function-declaration",
              "-fsanitize=undefined", "-fno-sanitize-recover=all")
_AILE_ADLARI = ("NAN", "ABS", "INFINITY")


def _program(t: list, baslik: str) -> str:
    satir = []
    for i, (_aile, ifade, okunus, _b) in enumerate(t):
        if okunus == "deger":
            satir.append(f'  printf("{i} d %llu\\n", (unsigned long long)({ifade}));')
        elif okunus == "bit4":
            satir.append(f'  {{ float v = {ifade}; unsigned u; memcpy(&u, &v, 4); printf("{i} b %llu\\n", (unsigned long long)u); }}')
        else:
            satir.append(f'  {{ double v = {ifade}; unsigned long long u; memcpy(&u, &v, 8); printf("{i} b %llu\\n", u); }}')
    return ("#include <stdio.h>\n#include <string.h>\n" + baslik
            + "static float b4(unsigned long long u) { unsigned v = (unsigned)u; float f; memcpy(&f, &v, 4); return f; }\n"
            + "static double b8(unsigned long long u) { double d; memcpy(&d, &u, 8); return d; }\n"
            + "int main(void) {\n" + f'  printf("LD %llu\\n", (unsigned long long)sizeof(long double));\n'
            + "\n".join(satir) + "\n  return 0;\n}\n")


def _derle_calistir(kaynak: str, dizin) -> tuple[int, str, str]:
    c = dizin / "s.c"
    c.write_text(kaynak, encoding="utf-8")
    exe = dizin / "s"
    d = subprocess.run([_CLANG, *_BAYRAKLAR, str(c), "-o", str(exe)], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=300)
    if d.returncode != 0:
        return d.returncode, "", d.stderr
    r = subprocess.run([str(exe)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    return r.returncode, r.stdout, r.stderr


def _uyar(beklenen: tuple[str, int], okunus: str, v: int, ld: int) -> bool:
    tur, deger = beklenen
    if tur == "esit":
        return v == deger
    if tur == "esit_ld":
        return v == ld
    boy = 4 if okunus == "bit4" else 8
    if tur == "nan_isaret":
        return bool(ref_nan_mi(v, boy)) and ref_isaret(v, boy) == deger
    if tur == "sessiz_nan_isaret":
        return ref_sessiz_nan_mi(v, boy) and ref_isaret(v, boy) == deger
    raise ValueError(tur)


def anlam_sinamasi(baslik_metni: str, dizin) -> tuple[dict, dict]:
    """(aile → geçen, aile → kalan örnekleri). Mutasyon ölçümü de bunu kullanır."""
    t = tablo()
    kod, cikti, hata = _derle_calistir(_program(t, baslik_metni), dizin)
    if kod != 0:
        return {}, {"derleme_ya_da_calisma": [hata[-2000:]]}
    satirlar = cikti.splitlines()
    ld = int(satirlar[0].split()[1])
    gecen: dict[str, int] = {}
    kalan: dict[str, list] = {}
    for s, (aile, ifade, okunus, beklenen) in zip(satirlar[1:], t):
        v = int(s.split()[2])
        if _uyar(beklenen, okunus, v, ld):
            gecen[aile] = gecen.get(aile, 0) + 1
        else:
            kalan.setdefault(aile, []).append((ifade, beklenen, hex(v)))
    if len(satirlar) - 1 != len(t):
        kalan.setdefault("satir_sayisi", []).append((len(satirlar) - 1, len(t)))
    return gecen, kalan


def test_baslik_kaynagi_ve_cozumleme():
    assert P.cozumle("NAN")[0] == P.Islec("NAN", P.AILE_NAN)
    assert P.cozumle("ABS")[0] == P.Islec("ABS", P.AILE_ABS)
    assert P.cozumle("INFINITY")[0] == P.Islec("INFINITY", P.AILE_INFINITY)
    assert P.cozumle("NAN4") == (None, P.NEDEN_DESEN_DISI)
    assert P.cozumle("ABS8") == (None, P.NEDEN_DESEN_DISI)
    for ad in ("SQRT", "CEIL", "FLOOR", "ROUND", "POPCOUNT", "TRUNC", "INT2FLOAT", "FLOAT2FLOAT"):
        assert P.cozumle(ad) == (None, P.NEDEN_AILE), ad
    assert set(P.KAYAN_AILELER) <= set(P.YAZILAN_AILELER)
    assert not set(P.KAYAN_AILELER) & set(P.YAZILMAYAN_AILELER)
    # int128'siz hedefte de yazılır (genişlik argümanın C tipinden)
    assert P.baslik(["NAN", "ABS"], int128=False).yazilan == ("ABS", "NAN")


def test_nan_hem_islec_hem_sabit_yazilir():
    m = P.baslik(["NAN"]).metin
    assert "static const float NAN __attribute__((unused)) = __builtin_nanf(\"\");" in m
    assert "#define NAN(x) _Generic((x), float: __gkg1_NAN_f, double: __gkg1_NAN_d, long double: __gkg1_NAN_l)(x)" in m
    assert "default" not in m.split("\n", 2)[2]      # kayan nokta seçicisinde öntanımlı dal yok
    assert P.baslik(["INFINITY"]).metin.count("INFINITY") == 1
    assert "#define ABS(x)" in P.baslik(["ABS"]).metin


#: GK-G1'in yazdığı makroların altın özeti (NANABS öncesi kodla, ``31a95d8a``; S8'in 37 tamsayı işleci).
ALTIN_S8_ADLARI = (
    "CARRY4", "CARRY8", "CONCAT11", "CONCAT12", "CONCAT13", "CONCAT14", "CONCAT15", "CONCAT16", "CONCAT17",
    "CONCAT18", "CONCAT19", "CONCAT21", "CONCAT22", "CONCAT24", "CONCAT25", "CONCAT26", "CONCAT31", "CONCAT41",
    "CONCAT44", "CONCAT53", "CONCAT62", "CONCAT71", "CONCAT84", "LZCOUNT", "SBORROW4", "SBORROW8", "SCARRY4",
    "SCARRY8", "SEXT816", "SUB168", "SUB81", "SUB84", "SUB85", "SUB86", "ZEXT216", "ZEXT812", "ZEXT816")
ALTIN_INT128 = "f30b9b7b71da68f27332364dda8a9e586dfb1a9d1145150d47aa6b62d1e40a92"
ALTIN_INT128SIZ = "fe10e693abb058cb771a0bb08c604da2b3750f5ad43119814fecf4bbf2f5989a"


def test_var_olan_makrolar_bayt_esit():
    sha = lambda m: hashlib.sha256(m.encode("utf-8")).hexdigest()  # noqa: E731
    assert sha(P.baslik(ALTIN_S8_ADLARI).metin) == ALTIN_INT128
    assert sha(P.baslik(ALTIN_S8_ADLARI, int128=False).metin) == ALTIN_INT128SIZ
    # Kayan nokta adları eklenince tamsayı işleçlerinin satırları aynen kalır (yalnız araya yeni satır girer)
    eski = P.baslik(ALTIN_S8_ADLARI).metin.splitlines()
    yeni = P.baslik(ALTIN_S8_ADLARI + _AILE_ADLARI).metin.splitlines()
    assert [s for s in yeni if s in set(eski)] == eski


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_anlam_sinamasi_clang_ile_calistirilir(tmp_path):
    t = tablo()
    gecen, kalan = anlam_sinamasi(P.baslik(_AILE_ADLARI).metin, tmp_path)
    assert not kalan, {k: v[:3] for k, v in kalan.items()}
    assert sum(gecen.values()) == len(t)
    assert set(gecen) == {"NAN", "ABS", "SABIT"}


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("ifade", [
    "NAN(1)",                     # tamsayı argüman: derleme hatası (değer kayan noktaya sessizce dönüşmez)
    "NAN(1ULL)",
    "NAN((char)1)",
    "NAN((double *)0)",           # işaretçi
    "ABS(1)",
    "ABS(-1LL)",
    "ABS((float *)0)",
])
def test_kayan_olmayan_argumanda_derleme_hatasi(tmp_path, ifade):
    kaynak = P.baslik(_AILE_ADLARI).metin + f"double f(void) {{ return (double)({ifade}); }}\n"
    c = tmp_path / "h.c"
    c.write_text(kaynak, encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", str(c)], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode != 0
    assert "generic association" in d.stderr, d.stderr


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
@pytest.mark.parametrize("hedef", ["aarch64-unknown-linux-gnu", "arm64-apple-macos11", "x86_64-unknown-linux-gnu"])
def test_baslik_temel_bayraklarla_uyarisiz_derlenir(tmp_path, hedef):
    govde = ("double g(double a, float b, double *p) {\n"
             "  double d = NAN; float f = -NAN; p[0] = -INFINITY;\n"
             "  if (NAN(a) || !NAN(b)) return ABS(a - d) + ABS(b) + f;\n  return INFINITY;\n}\n")
    c = tmp_path / "w.c"
    c.write_text(P.baslik(ALTIN_S8_ADLARI + _AILE_ADLARI).metin + govde, encoding="utf-8")
    d = subprocess.run([_CLANG, "-fsyntax-only", "-std=c11", "-Wall", "-Wextra", f"--target={hedef}", str(c)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode == 0 and "warning" not in d.stderr, d.stderr


# ---------------------------------------------------------------------------
# Ürün bağlaması (birim.py) ve ölçüm kolu K4P
# ---------------------------------------------------------------------------
from tests.test_gk_m1_birim import _betik, _birim, _yapay  # noqa: E402

GOVDE_K = ("double k(double a, double *p)\n{\n  if (NAN(a)) {\n    *p = NAN;\n    return -NAN;\n  }\n"
           "  return ABS(a);\n}")
GOVDE_SABIT = "void s(double *p)\n{\n  *p = NAN;\n  p[1] = -INFINITY;\n}"


def _kayan_projesi(tmp_path):
    proje, statik = _yapay(tmp_path)
    (proje / "src" / "k.c").write_text(_birim("k", "00005000", GOVDE_K), encoding="utf-8")
    (proje / "src" / "s.c").write_text(_birim("s", "00006000", GOVDE_SABIT), encoding="utf-8")
    return proje, statik


def test_urun_onsozune_kayan_baslik(tmp_path):
    proje, statik = _kayan_projesi(tmp_path)
    girdi = BR.girdi_oku(proje, statik)
    evren, on = BR.onsozler(girdi)
    ham_k = B.birim_onsozu(girdi.birimler["src/k.c"], evren)
    b = P.birim_basligi(ham_k.yazilmayan, B.NEDEN_PCODE)
    # Çağrılan NAN ve ABS yazılır; NAN'ın sabit biçimi de aynı tanımla gelir.
    assert {"ABS", "NAN"} <= set(b.yazilan)
    assert on["src/k.c"].metin == ham_k.metin + b.metin
    assert "static const float NAN" in on["src/k.c"].metin
    # Yalnız sabit geçen birim: bildirim yaması varsa başlık yazılır, yoksa birim olduğu gibi kalır.
    ham_s = B.birim_onsozu(girdi.birimler["src/s.c"], evren)
    if hasattr(B, "_PCODE_SABIT_RE"):
        assert ("INFINITY", "NAN") == P.birim_basligi(ham_s.yazilmayan, B.NEDEN_PCODE).yazilan
        assert "static const float INFINITY" in on["src/s.c"].metin
    else:
        assert on["src/s.c"] == ham_s
    for k in ("src/a.c", "src/alt/b.c", "src/alt/c.c"):
        assert on[k] == B.birim_onsozu(girdi.birimler[k], evren)


def test_k4p_kolu_urunle_bayt_esit(tmp_path):
    U = _betik()
    proje, statik = _kayan_projesi(tmp_path)
    g = U.Girdi("debian/htop", proje, statik)
    k4p = U.pcode_uret(U.uret("K4", g, U.OO.birimleri_oku(proje)), g)
    _, on = BR.onsozler(BR.girdi_oku(proje, statik))
    assert list(on) == list(k4p.onsozler)
    assert all(on[k].metin == k4p.onsozler[k].metin for k in on)


def test_kayit_sayaci_kayan(tmp_path):
    proje, statik = _kayan_projesi(tmp_path)
    kayit = BR.yaz(proje, BR.girdi_oku(proje, statik))
    s = kayit["pcode_baslik"]
    assert s["surum"] == P.BASLIK_SURUMU == "gk-g1/2"
    assert s["yazilan_islec"].get("NAN", 0) >= 1 and s["yazilan_islec"].get("ABS") == 1
    assert P.NEDEN_AILE not in s["yazilmayan_islec"]


@pytest.mark.skipif(_CLANG is None, reason="clang yok")
def test_urun_komutuyla_kayan_birim_derlenir(tmp_path):
    """Ürünün ``compile_commands.json`` komutu (``-c`` → ``-fsyntax-only``): çağrılan NAN, çıplak NAN / -NAN ve ABS taşıyan birim geçer; yalnız sabit taşıyan birim yalnız bildirim yamasıyla."""
    proje, statik = _kayan_projesi(tmp_path)
    BR.yaz(proje, BR.girdi_oku(proje, statik))
    komutlar = json.loads((proje / "geri_kurma" / "compile_commands.json").read_text(encoding="utf-8"))
    k = next(c for c in komutlar if c["file"] == "src/k.c")
    arg = [_CLANG if a == "clang" else ("-fsyntax-only" if a == "-c" else a) for a in k["arguments"]]
    d = subprocess.run(arg, cwd=k["directory"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert d.returncode == 0, d.stderr
    s = next(c for c in komutlar if c["file"] == "src/s.c")
    arg = [_CLANG if a == "clang" else ("-fsyntax-only" if a == "-c" else a) for a in s["arguments"]]
    d = subprocess.run(arg, cwd=s["directory"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    if hasattr(B, "_PCODE_SABIT_RE"):
        assert d.returncode == 0, d.stderr
    else:   # yamasız: tek hata kaynağı çıplak sabitler
        hatalar = [x for x in d.stderr.splitlines() if "error:" in x]
        assert hatalar and all("'NAN'" in x or "'INFINITY'" in x for x in hatalar), d.stderr
