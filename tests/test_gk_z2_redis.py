"""GK-Z2 — redis 8.0.2'nin süreç içi birim testleri (K2'nin bağımsız zemininde üçüncü program).

Bu dosya hiçbir program çalıştırmaz: kaynak kodun sözdizimi ağacı, profil metni ve saf yardımcılar denetlenir
(A-49 koşul 6'nın durağan sınaması; A-50 (2): yalnız süreç içi birim testleri).
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

KOK = Path(__file__).resolve().parents[1]
BETIK = KOK / "scripts/arge/gerikurma"
sys.path.insert(0, str(BETIK))

import zemin_korumali as Z  # noqa: E402

YASAK_MODULLER = {"subprocess", "pty", "multiprocessing", "pexpect", "sh", "plumbum"}
SUREC_OS_CAGRILARI = {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "startfile",
                      "execv", "execve", "execl", "execle", "execlp", "execlpe", "execvp", "execvpe",
                      "spawnv", "spawnve", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnvp", "spawnvpe"}
REDIS_SERVER_C = Path.home() / "karadul_olcum/kimlik_v1/x_redis/redis-8.0.2/src/server.c"


def _r():
    import zemin_redis
    return zemin_redis


def _agac(ad: str) -> ast.Module:
    return ast.parse((BETIK / ad).read_text(encoding="utf-8"))


def _cagrilar(agac: ast.AST) -> list[tuple[str, str]]:
    return [(d.func.value.id, d.func.attr) for d in ast.walk(agac)
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and isinstance(d.func.value, ast.Name)]


def _iceaktarilan(agac: ast.AST) -> set[str]:
    adlar = set()
    for d in ast.walk(agac):
        if isinstance(d, ast.Import):
            adlar |= {a.name.split(".")[0] for a in d.names}
        elif isinstance(d, ast.ImportFrom) and d.module:
            adlar.add(d.module.split(".")[0])
    return adlar


# ------------------------------------------------------------- durağan sınama (A-49 koşul 6)
def test_redis_betigi_surec_baslatmaz():
    """Her dış komut zemin_korumali.calistir'dan geçer; betik süreç başlatan modül içe aktarmaz."""
    agac = _agac("zemin_redis.py")
    assert not (_iceaktarilan(agac) & YASAK_MODULLER)
    assert "cift_kumesi" not in _iceaktarilan(agac)
    cagri = _cagrilar(agac)
    assert not [a for m, a in cagri if m == "os" and a in SUREC_OS_CAGRILARI]
    # korumalı kabuktan yalnız çalıştırma ve kök boyu ölçümü (süreç başlatmaz)
    assert {a for m, a in cagri if m == "Z"} <= {"calistir", "kok_boyu"}, {a for m, a in cagri if m == "Z"}
    assert ("Z", "calistir") in cagri


def test_ice_aktarmada_kok_degismez():
    """zemin_redis içe aktarılınca zemin_olc'un kökü değişmez (kök yalnız komut başında ayarlanır)."""
    import zemin_olc
    once = zemin_olc.KOK
    _r()
    assert zemin_olc.KOK == once


# ------------------------------------------------------------- A-50 (2): yalnız süreç içi birim testleri
def test_birim_test_listesi_on_bes():
    R = _r()
    assert len(R.REDIS_BIRIM_TESTLERI) == 15 and len(set(R.REDIS_BIRIM_TESTLERI)) == 15
    assert "all" not in R.REDIS_BIRIM_TESTLERI


@pytest.mark.skipif(not REDIS_SERVER_C.is_file(), reason="redis kaynağı bu makinede yok")
def test_birim_test_listesi_kaynaktaki_tabloyla_ayni():
    import re
    metin = REDIS_SERVER_C.read_text(errors="replace")
    tablo = metin[metin.index("} redisTests[] = {"):]
    tablo = tablo[:tablo.index("};")]
    assert tuple(re.findall(r'\{"(\w+)",\s*\w+\}', tablo)) == _r().REDIS_BIRIM_TESTLERI


def test_listede_olmayan_test_reddedilir(tmp_path):
    R = _r()
    for ad in ("all", "server", "../x", "sha1"):
        with pytest.raises(ValueError):
            R.birim_test(tmp_path / "yok", tmp_path / "c", ad, 1.0)
    assert not (tmp_path / "c").exists()          # süreç başlatılmadan reddedildi


def test_a49_listesi_degismedi():
    import zemin_olc
    assert "redis" not in zemin_olc.A49_PROGRAMLARI   # redis A-50 (2) ile, ayrı listeyle (zemin_redis)
    assert "redis" in zemin_olc.PROGRAMLAR             # k2 / incele / ozet alt komutları redis'i tanır


# ------------------------------------------------------------- derleme profili ve komutlar
def test_derleme_profili_gkz1_ilkesinde():
    R = _r()
    from karadul.reconstruction.gerikurma.karsilastir_komut import TANIMSIZ_DAVRANIS_BAYRAKLARI
    opt = R.REDIS_OPTIMIZATION.split()
    assert opt[0] == "-O2" and set(TANIMSIZ_DAVRANIS_BAYRAKLARI) <= set(opt)
    assert "--target=arm64-apple-macos" in opt and "-flto" not in opt
    deg = dict(x.split("=", 1) for x in R.MAKE_DEGISKENLERI)
    assert deg["OPTIMIZATION"] == R.REDIS_OPTIMIZATION and deg["DEBUG"] == "" and deg["MALLOC"] == "libc"
    assert "-DREDIS_TEST" in deg["REDIS_CFLAGS"] and deg["V"] == "1"


ORNEK_MAKE = """\
    MAKE hiredis
/usr/bin/clang -O2 -fwrapv -c -o net.o net.c
/usr/bin/clang -pedantic -DREDIS_STATIC='' -O2 -fwrapv -DREDIS_TEST '-Dget_current_dir_name()=getcwd(NULL,0)' -I../deps/hiredis -MMD -o ziplist.o -c ziplist.c
/usr/bin/clang -pedantic -O2 -DREDIS_TEST -MMD -o hnsw.o -c ../modules/vector-sets/hnsw.c
/usr/bin/clang  -O2 -fwrapv -o redis-server adlist.o ziplist.o hnsw.o ../deps/lua/src/liblua.a -lm -lstdc++
"""


def test_derleme_satirlari_yalniz_redis_dosyalari():
    R = _r()
    derleme, baglama = R.derleme_satirlari(ORNEK_MAKE)
    assert set(derleme) == {"ziplist.c", "../modules/vector-sets/hnsw.c"}      # deps/ satırı alınmaz
    assert "-DREDIS_STATIC=" in derleme["ziplist.c"]
    assert "-Dget_current_dir_name()=getcwd(NULL,0)" in derleme["ziplist.c"]
    assert baglama[baglama.index("-o") + 1] == "redis-server"


def test_nesne_argv_ve_baglama_argv(tmp_path):
    R = _r()
    derleme, baglama = R.derleme_satirlari(ORNEK_MAKE)
    a = R.nesne_argv(derleme["ziplist.c"], tmp_path / "O1.o", "-O1", ("-fprofile-instr-generate",))
    assert "-MMD" not in a and "-O2" not in a and "-O1" in a
    assert a[a.index("-o") + 1] == str(tmp_path / "O1.o") and a[-2:] == ["-c", "ziplist.c"]
    assert a.index("-fprofile-instr-generate") < a.index("-c")
    b = R.nesne_argv(derleme["ziplist.c"], tmp_path / "O2.o")
    assert "-O2" in b and "-O1" not in b
    c = R.baglama_argv(baglama, tmp_path / "bin" / "redis-server", {"ziplist.o": "/m/O2.o"})
    assert c[c.index("-o") + 1] == str(tmp_path / "bin" / "redis-server")
    assert "/m/O2.o" in c and "ziplist.o" not in c and "adlist.o" in c and c[-2:] == ["-lm", "-lstdc++"]


def test_test_bloklari_ic_ice():
    R = _r()
    metin = ["int a;", "#ifdef REDIS_TEST", "#if defined(__linux__)", "x", "#endif", "int t(void){}",
             "#endif", "int b;", "#ifdef REDIS_TEST", "y", "#endif"]
    assert R.test_bloklari(metin) == [(2, 7), (9, 11)]


def test_evren_test_kodunu_ve_simgesizi_dislar():
    R = _r()
    k = [{"sayim": 3, "test_kodu": False, "simge": True, "satirlar": [5]},
         {"sayim": 3, "test_kodu": True, "simge": True, "satirlar": [5]},
         {"sayim": 0, "test_kodu": False, "simge": True, "satirlar": [5]},
         {"sayim": 3, "test_kodu": False, "simge": False, "satirlar": [5]},
         {"sayim": 3, "test_kodu": False, "simge": True, "satirlar": []}]
    assert R.evren(k) == [k[0]]
    assert "main" in R.HARNESS_ISLEVLERI


# ------------------------------------------------------------- korumalı kabuğun denetim kipi
def test_profil_ontanim_degismedi(tmp_path):
    p = Z.profil(tmp_path)
    assert "send-signal" not in p and p == Z.profil(tmp_path, denetim=False)
    assert Z.komut_dizisi(tmp_path, ["/usr/bin/true"])[2] == p


def test_profil_denetim_kipi_ret_isaretli(tmp_path):
    p = Z.profil(tmp_path, denetim=True)
    ek = f"(with send-signal {Z.RET_ISARETI})"
    assert Z.RET_ISARETI == "SIGKILL"
    assert f"(deny network* {ek})" in p and f"(deny file-write* {ek})" in p
    oku = p[p.index("(deny file-read*"):]
    assert oku.endswith(f"{ek})")
    # kök izni yine en sonda, ret kuralından sonra (sonraki kural öncekini geçer)
    gercek = str(tmp_path.resolve())
    assert p.rindex(f"(deny file-write* {ek})") < p.rindex(f'(allow file-write* (subpath "{gercek}")')
    assert Z.komut_dizisi(tmp_path, ["/usr/bin/true"], True)[2] == p
