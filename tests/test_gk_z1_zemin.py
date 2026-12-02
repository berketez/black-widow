"""GK-Z1 — korumalı kabuk sarmalayıcısının profili, durağan sınama (A-49 koşul 6), sonuç sınıflaması.

Bu dosya hiçbir program çalıştırmaz: profil metni ve kaynak kodun sözdizimi ağacı denetlenir.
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


def _agac(ad: str) -> ast.Module:
    return ast.parse((BETIK / ad).read_text(encoding="utf-8"))


def _cagrilar(agac: ast.AST) -> list[tuple[str, str, ast.Call]]:
    """(modül, öznitelik, çağrı) — yalnız ``modül.öznitelik(...)`` biçimi."""
    sonuc = []
    for d in ast.walk(agac):
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and isinstance(d.func.value, ast.Name):
            sonuc.append((d.func.value.id, d.func.attr, d))
    return sonuc


def _iceaktarilan(agac: ast.AST) -> set[str]:
    adlar = set()
    for d in ast.walk(agac):
        if isinstance(d, ast.Import):
            adlar |= {a.name.split(".")[0] for a in d.names}
        elif isinstance(d, ast.ImportFrom) and d.module:
            adlar.add(d.module.split(".")[0])
    return adlar


# ------------------------------------------------------------- profil
def test_profil_ag_kapali_yazma_yalniz_kok(tmp_path):
    p = Z.profil(tmp_path)
    gercek = str(tmp_path.resolve())
    assert "(deny network*)" in p
    # sonraki kural öncekini geçer: genel yazma yasağı, kök izninden ÖNCE gelmeli
    assert p.index("(deny file-write*)") < p.rindex(f'(allow file-write* (subpath "{gercek}")')
    assert p.rindex("(deny file-write*)") < p.rindex(f'(allow file-write* (subpath "{gercek}")')
    # /private/tmp ve /private/var için ayrı izin yok (cift_kumesi'nin profilinde bu ikisi açıktı)
    kalan = p.replace(gercek, "<kok>")
    assert "/private/tmp" not in kalan and "/private/var" not in kalan
    # izinli tek dış yazma: aygıt dosyaları
    izin = p[p.rindex("(allow file-write*"):]
    izin = izin[:izin.index("))") + 2]
    for parca in izin.split("(literal ")[1:]:
        assert parca.startswith('"/dev/')


def test_profil_cift_kumesi_profilinden_turer(tmp_path):
    import cift_kumesi
    temel = cift_kumesi.korumali(tmp_path.resolve())[2]
    assert Z.profil(tmp_path).startswith(temel)


def test_profil_gizli_dizinleri_okutmaz(tmp_path):
    p = Z.profil(tmp_path)
    oku = p[p.index("(deny file-read*"):]
    for ad in (".ssh", ".aws", ".config/gh", ".codex", ".claude"):
        assert f'(subpath "{Path.home() / ad}")' in oku


def test_komut_dizisi_sandbox_exec_ile_baslar(tmp_path):
    k = Z.komut_dizisi(tmp_path, ["/usr/bin/true", "a"])
    assert k[:2] == ["/usr/bin/sandbox-exec", "-p"] and k[3:] == ["/usr/bin/true", "a"]
    assert k[2] == Z.profil(tmp_path)


def test_sbpl_tirnak_kacisi():
    assert Z._sbpl('a"b\\c') == '"a\\"b\\\\c"'


def test_calistir_cwd_kok_disinda_reddeder(tmp_path):
    with pytest.raises(ValueError):
        Z.calistir(tmp_path / "kok", ["/usr/bin/true"], tmp_path)


# ------------------------------------------------------------- durağan sınama (A-49 koşul 6)
def test_sarmalayicida_tek_surec_baslatma_noktasi():
    agac = _agac("zemin_korumali.py")
    cagri = _cagrilar(agac)
    sp = [(m, a) for m, a, _ in cagri if m == "subprocess"]
    assert sp == [("subprocess", "Popen")], sp
    popen = next(c for m, a, c in cagri if (m, a) == ("subprocess", "Popen"))
    ilk = popen.args[0]
    assert isinstance(ilk, ast.Call) and isinstance(ilk.func, ast.Name) and ilk.func.id == "komut_dizisi"
    assert not [a for m, a, _ in cagri if m == "os" and a in SUREC_OS_CAGRILARI]
    assert not (_iceaktarilan(agac) & (YASAK_MODULLER - {"subprocess"}))
    # cift_kumesi'nin süreç başlatan işlevleri (derle, parmak_izi, _calistir, kur …) çağrılmaz
    ck = {a for m, a, _ in cagri if m == "cift_kumesi"}
    assert ck <= {"korumali"}, ck


def test_komut_dizisi_ilk_ogesi_sabit():
    agac = _agac("zemin_korumali.py")
    fn = next(d for d in ast.walk(agac) if isinstance(d, ast.FunctionDef) and d.name == "komut_dizisi")
    don = next(d for d in ast.walk(fn) if isinstance(d, ast.Return))
    assert isinstance(don.value, ast.List) and isinstance(don.value.elts[0], ast.Name)
    assert don.value.elts[0].id == "SANDBOX_EXEC" and Z.SANDBOX_EXEC == "/usr/bin/sandbox-exec"


def _olcum_betigi_var() -> bool:
    return (BETIK / "zemin_olc.py").is_file()


@pytest.mark.skipif(not _olcum_betigi_var(), reason="zemin_olc.py henüz yok")
def test_olcum_betigi_surec_baslatmaz():
    """Ölçüm betiği süreç başlatmaz: her dış komut zemin_korumali.calistir'dan geçer; JVM ürün yoluyla."""
    agac = _agac("zemin_olc.py")
    assert not (_iceaktarilan(agac) & YASAK_MODULLER), _iceaktarilan(agac) & YASAK_MODULLER
    cagri = _cagrilar(agac)
    assert not [a for m, a, _ in cagri if m == "os" and a in SUREC_OS_CAGRILARI]
    assert "cift_kumesi" not in _iceaktarilan(agac)
    assert not [a for m, a, _ in cagri if m == "Z" and a not in {"calistir", "sina", "profil"}]


# ------------------------------------------------------------- sonuç sınıflaması (hüküm 4)
def _olc():
    import zemin_olc
    return zemin_olc


def test_komut_sonucu():
    O = _olc()
    assert O.komut_sonucu(0, False, False) == "gecti"
    assert O.komut_sonucu(1, False, False) == "kaldi"
    assert O.komut_sonucu(-6, False, False) == "sinyal"          # assert / abort
    assert O.komut_sonucu(None, True, False) == "zaman_asimi"
    assert O.komut_sonucu(None, False, True) == "bellek_asimi"


def test_mutant_sinifi_dort_sonuc():
    O = _olc()
    taban = {"a": "gecti", "b": "gecti", "c": "gecti"}
    kararli = {"a", "b", "c"}
    assert O.mutant_sinifi({"a": "gecti", "b": "gecti", "c": "gecti"}, taban, kararli) == O.YASADI
    assert O.mutant_sinifi({"a": "kaldi", "b": "gecti", "c": "gecti"}, taban, kararli) == O.OLDU
    # takımın kendi bildirdiği başarısızlık, aynı anda çökme olsa da öldü sayılır
    assert O.mutant_sinifi({"a": "kaldi", "b": "sinyal", "c": "gecti"}, taban, kararli) == O.OLDU
    assert O.mutant_sinifi({"a": "sinyal", "b": "gecti", "c": "gecti"}, taban, kararli) == O.COKME
    assert O.mutant_sinifi({"a": "zaman_asimi", "b": "sinyal", "c": "gecti"}, taban, kararli) == O.ZAMAN_ASIMI
    assert O.mutant_sinifi({"a": "bellek_asimi", "b": "gecti", "c": "gecti"}, taban, kararli) == O.ZAMAN_ASIMI


def test_kararsiz_test_sayilmaz():
    O = _olc()
    taban = {"a": "gecti", "b": "gecti"}
    assert O.mutant_sinifi({"a": "kaldi", "b": "gecti"}, taban, {"b"}) == O.YASADI


def test_ust_sinir_95():
    O = _olc()
    assert abs(O.ust_sinir_95(0, 268) - (1 - 0.05 ** (1 / 268))) < 1e-3   # 0 / n kapalı biçim
    assert O.ust_sinir_95(0, 268) <= 0.0112
    u = O.ust_sinir_95(5, 50)
    assert 0.19 < u < 0.21                                                # tablo değeri ≈ 0,197
    assert O.ust_sinir_95(3, 3) == 1.0 and O.ust_sinir_95(0, 0) is None


def test_fark_ofsetleri():
    O = _olc()
    a = b"AAAA" + b"BBBB" + b"CCCC" + b"DDDD"
    b = b"AAAA" + b"XXXX" + b"CCCC" + b"DDDD"
    assert O._fark_ofsetleri(a, b) == ({4}, {4})
    c = b"AAAA" + b"YYYY" + b"BBBB" + b"CCCC" + b"DDDD"                  # araya komut girdi
    assert O._fark_ofsetleri(a, c) == (set(), {4})


def test_aday_sirasi_n1_ureteci_ve_belirlenimci():
    O = _olc()
    metin = ["int f(int a, int b) {", "  if (a < b) return a + 1;", "  return b;", "}"]
    s1 = O.aday_sirasi(metin, "x.c", "f", [2, 3], 7)
    s2 = O.aday_sirasi(metin, "x.c", "f", [2, 3], 7)
    assert [(n, m.islec, m.yeni) for n, m in s1] == [(n, m.islec, m.yeni) for n, m in s2]
    import mutasyon_c
    beklenen = {(2, m.islec, m.satir) for m in mutasyon_c.adaylar(metin[1])} | \
               {(3, m.islec, m.satir) for m in mutasyon_c.adaylar(metin[2])}
    assert {(n, m.islec, m.satir) for n, m in s1} == beklenen
    # round-robin: ilk iki aday farklı işleçten
    assert s1[0][1].islec != s1[1][1].islec


def test_a49_program_listesi():
    O = _olc()
    assert set(O.A49_PROGRAMLARI) == {"tree", "zstd", "sqlite3"}       # redis YOK (A-49 koşul 1)
    assert all("redis" not in v for v in O.A49_PROGRAMLARI.values())
