"""KR-2: kripto tanımanın onarımı, ilk dilim.

Kilitlenen davranışlar (sentetik C metniyle; gerçek ikili çıktısına bağlı değil):

1. İddia düzeyi: sabit kanıtı "X'in çekirdeği" (core) ya da "X kullanır / başlatır" (uses) verir;
   hangi grubun hangi iddiayı verdiği tek tabloda (CONST_GROUP_CLAIM). "uses" adı ad kanalına
   (algoritma şablonu) eşlenmez.
2. Yanlış aile: ortak sabit sahipleri (BLAKE2s = SHA-256 H, RIPEMD-160 = SHA-1 H, MD4 = MD5
   init) ve baskınlık; ayırt edici kanıt yoksa ortak ad.
3. Yeni aileler (SM3, SipHash, xxHash32/64, CRC-32C, CRC-64, MT19937/-64, BLAKE2s, RIPEMD-160,
   MD4): her tablo tanımından yeniden hesaplanır (formül, standart örnek çıktısı ya da asallık).
4. Gövde kesmesi: sabit taraması tam gövdede; yapı / API taramaları gövde başında.
5. Görünürlük: işlev başlığı deseni (uint64_t, ayrı satırda dönüş tipi, bölünmüş parametre
   listesi), adresle eşleme (dosya başlığı), yorum metninde iddia.
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from karadul.reconstruction import c_comment_generator as ccg
from karadul.reconstruction.c_algorithm_id import (
    ALGORITHM_SIGNATURES,
    CLAIM_CORE,
    CLAIM_USES,
    CLAIM_USES_NAME_SUFFIX,
    CONST_GROUP_CLAIM,
    STRUCT_API_BODY_MAX_CHARS,
    AlgorithmMatch,
    CAlgorithmIdentifier,
    _header_address_before,
    _is_weak_constant,
    _name_address_index,
    describe_algorithm,
)

M32 = (1 << 32) - 1
M64 = (1 << 64) - 1
SIG = ALGORITHM_SIGNATURES


def _fn(lines: list[str], name: str = "FUN_00101000", ret: str = "void") -> str:
    body = "\n".join(f"  {line}" for line in lines)
    return f"{ret} {name}(long *param_1)\n\n{{\n{body}\n  return;\n}}\n"


def _scan(text: str) -> list[AlgorithmMatch]:
    return CAlgorithmIdentifier()._scan_constants(text, "FUN_00101000", "0x101000")


def _names(text: str) -> set[str]:
    return {m.name for m in _scan(text)}


def _assign(values: list[int]) -> list[str]:
    return [f"uVar{i} = uVar{i} ^ 0x{v:x};" for i, v in enumerate(values)]


def _icbrt(n: int) -> int:
    x = int(round(n ** (1 / 3)))
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _primes(n: int) -> list[int]:
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def _rotl32(x: int, r: int) -> int:
    r %= 32
    return ((x << r) | (x >> (32 - r))) & M32 if r else x


# ---------------------------------------------------------------------------
# 1. İddia tablosu ve iddia dalları
# ---------------------------------------------------------------------------


class TestIddiaTablosu:
    def test_her_grubun_iddiasi_var(self) -> None:
        """İddia tablosu imza tablosuyla birebir: eksik ya da fazla grup yok."""
        assert set(CONST_GROUP_CLAIM) == set(SIG)
        for algo, groups in SIG.items():
            assert set(CONST_GROUP_CLAIM[algo]) == set(groups), algo
            assert set(CONST_GROUP_CLAIM[algo].values()) <= {CLAIM_CORE, CLAIM_USES}

    def test_baslangic_degerleri_kullanir(self) -> None:
        (m,) = _scan(_fn(_assign(SIG["SHA-256"]["h_init"][:4] + SIG["SHA-256"]["k_constants"][:0])))
        assert m.claim == CLAIM_USES
        assert m.name.endswith(CLAIM_USES_NAME_SUFFIX)

    def test_tur_sabiti_cekirdek(self) -> None:
        (m,) = _scan(_fn(_assign(SIG["SHA-256"]["k_constants"][:4])))
        assert (m.name, m.claim, m.candidates) == ("SHA-256", CLAIM_CORE, ["SHA-256"])

    def test_baslangic_ve_tur_sabiti_cekirdek(self) -> None:
        """Başlangıç + tur sabiti birlikte: çekirdek (tek sabit tur grubundan yeter)."""
        vals = SIG["SHA-256"]["h_init"][:4] + SIG["SHA-256"]["k_constants"][:1]
        (m,) = _scan(_fn(_assign(vals)))
        assert (m.name, m.claim) == ("SHA-256", CLAIM_CORE)

    def test_ortak_etikette_cekirdek(self) -> None:
        """MD4 tur sabitleri (√2, √3) SHA-1 ve RIPEMD-160 ile ortak: ortak ad, çekirdek."""
        (m,) = _scan(_fn(_assign(SIG["MD4"]["k_constants"])))
        assert m.name == "MD4/RIPEMD-160/SHA-1"
        assert m.claim == CLAIM_CORE
        assert m.candidates == ["MD4", "RIPEMD-160", "SHA-1"]

    def test_ortak_etikette_bir_aday_baslangic_ise_kullanir(self) -> None:
        """MD5 init: dört adayın hepsinde başlangıç grubu: kullanır."""
        (m,) = _scan(_fn(_assign(SIG["MD5"]["init"])))
        assert m.claim == CLAIM_USES
        assert m.name == "MD4/MD5/RIPEMD-160/SHA-1" + CLAIM_USES_NAME_SUFFIX

    def test_ortak_etikette_karisik_iddia_kullanir(self, monkeypatch) -> None:
        """Aynı sabit bir sahipte çekirdek, öbüründe başlangıç grubundaysa ortak etiket 'uses'
        (çekirdek iddiası her adayda çekirdek kanıtı ister; sentetik tablo)."""
        from karadul.reconstruction import c_algorithm_id as cai

        monkeypatch.setitem(cai.CONST_GROUP_CLAIM, "AlgA", {"g": CLAIM_CORE})
        monkeypatch.setitem(cai.CONST_GROUP_CLAIM, "AlgB", {"h": CLAIM_USES})
        ident = CAlgorithmIdentifier()
        vals = [0x5A5AC3E1D2B4F607, 0x13579BDF2468ACE1]
        ident._const_groups, ident._const_owners = cai._build_const_index(
            {"AlgA": {"g": vals}, "AlgB": {"h": vals}},
        )
        (m,) = ident._scan_constants(_fn(_assign(vals)), "f", "0x1")
        assert m.candidates == ["AlgA", "AlgB"]
        assert m.claim == CLAIM_USES

    def test_ad_kanalina_yalniz_cekirdek(self) -> None:
        """Algoritma şablonlu ad önerisi yalnız tam aile adını tanır."""
        from karadul.reconstruction.engineering.semantic_namer import _normalize_algo_name

        assert _normalize_algo_name("SHA-256") == "SHA-256"
        assert _normalize_algo_name("SHA-256" + CLAIM_USES_NAME_SUFFIX) is None
        assert _normalize_algo_name("BLAKE2s/SHA-256") is None

    def test_yapi_ve_api_iddiasiz(self, tmp_path: Path) -> None:
        d = tmp_path / "d"
        d.mkdir()
        (d / "FUN_1.c").write_text(_fn(["CC_SHA256(param_1, 3, local_10);"], name="FUN_00001000"))
        res = CAlgorithmIdentifier().identify(d)
        (m,) = res.algorithms
        assert m.detection_method == "api" and m.claim == "" and m.candidates == []
        assert describe_algorithm(m) == m.name


class TestYorumMetni:
    def _m(self, claim: str, cands: list[str], name: str = "x") -> AlgorithmMatch:
        return AlgorithmMatch(name, "hash", 0.9, "constant", [], "f", "0x1", claim, cands)

    def test_cekirdek(self) -> None:
        assert describe_algorithm(self._m(CLAIM_CORE, ["SHA-256"])) == "SHA-256 core"

    def test_kullanir(self) -> None:
        assert describe_algorithm(self._m(CLAIM_USES, ["SHA-1"])) == (
            "uses/initializes SHA-1 (initial values only)"
        )

    def test_belirsiz(self) -> None:
        assert describe_algorithm(self._m(CLAIM_USES, ["BLAKE2s", "SHA-256"])) == (
            "uses/initializes BLAKE2s or SHA-256 (initial values only; shared constants)"
        )
        assert describe_algorithm(self._m(CLAIM_CORE, ["MD4", "SHA-1"])) == (
            "MD4 or SHA-1 core (shared constants)"
        )


# ---------------------------------------------------------------------------
# 2. Yanlış aile: ortak sahipler, ayırt edici kanıt, baskınlık
# ---------------------------------------------------------------------------


class TestOrtakSahip:
    def test_blake2s_ya_da_sha256(self) -> None:
        assert _names(_fn(_assign(SIG["BLAKE2s"]["iv"]))) == {
            "BLAKE2s/SHA-256" + CLAIM_USES_NAME_SUFFIX
        }

    def test_sha256_k_ayirt_eder(self) -> None:
        vals = SIG["BLAKE2s"]["iv"] + SIG["SHA-256"]["k_constants"][:2]
        # tek eşleşme: kesin sahip ortak adayı bastırır (ikinci bir "SHA-256" kaydı yok)
        assert [(m.name, m.claim) for m in _scan(_fn(_assign(vals)))] == [("SHA-256", CLAIM_CORE)]

    def test_sha1_baslangici_md5_degil(self) -> None:
        """Baskınlık: beş sabitin dördünü açıklayan MD5 / MD4 etikete girmez."""
        assert _names(_fn(_assign(SIG["SHA-1"]["h_init"]))) == {
            "RIPEMD-160/SHA-1" + CLAIM_USES_NAME_SUFFIX
        }

    def test_sha1_k_ayirt_eder(self) -> None:
        assert _names(_fn(_assign(SIG["SHA-1"]["k_constants"]))) == {"SHA-1"}

    def test_ripemd160_sag_k_ayirt_eder(self) -> None:
        vals = SIG["RIPEMD-160"]["h_init"] + SIG["RIPEMD-160"]["k_right"][:2]
        assert _names(_fn(_assign(vals))) == {"RIPEMD-160"}

    def test_ripemd160_sol_k_ayirt_eder(self) -> None:
        assert _names(_fn(_assign(SIG["RIPEMD-160"]["k_left"]))) == {"RIPEMD-160"}

    def test_md4_init_tek_aile_uydurulmaz(self) -> None:
        names = _names(_fn(_assign(SIG["MD4"]["init"])))
        assert names == {"MD4/MD5/RIPEMD-160/SHA-1" + CLAIM_USES_NAME_SUFFIX}


# ---------------------------------------------------------------------------
# 3. Yeni aileler: tablo tanımından yeniden hesaplanır + tespit
# ---------------------------------------------------------------------------


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small:  # 2^64'ün altında deterministik
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _sm3(msg: bytes, iv: list[int], t0: int, t1: int) -> bytes:
    """GB/T 32905-2016 SM3 (testte sabitleri doğrulamak için; ürün kodu değil)."""
    def p0(x: int) -> int:
        return x ^ _rotl32(x, 9) ^ _rotl32(x, 17)

    def p1(x: int) -> int:
        return x ^ _rotl32(x, 15) ^ _rotl32(x, 23)

    ln = len(msg) * 8
    msg = msg + b"\x80" + b"\x00" * ((56 - (len(msg) + 1) % 64) % 64) + ln.to_bytes(8, "big")
    v = list(iv)
    for off in range(0, len(msg), 64):
        w = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], "big") for i in range(16)]
        for j in range(16, 68):
            w.append(p1(w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15)) ^ _rotl32(w[j - 13], 7) ^ w[j - 6])
        w1 = [w[j] ^ w[j + 4] for j in range(64)]
        a, b, c, d, e, f, g, h = v
        for j in range(64):
            t = t0 if j < 16 else t1
            ss1 = _rotl32((_rotl32(a, 12) + e + _rotl32(t, j)) & M32, 7)
            ss2 = ss1 ^ _rotl32(a, 12)
            ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
            gg = (e ^ f ^ g) if j < 16 else ((e & f) | (~e & g))
            tt1 = (ff + d + ss2 + w1[j]) & M32
            tt2 = (gg + h + ss1 + w[j]) & M32
            d, c, b, a = c, _rotl32(b, 9), a, tt1
            h, g, f, e = g, _rotl32(f, 19), e, p0(tt2)
        v = [x ^ y for x, y in zip(v, [a, b, c, d, e, f, g, h])]
    return b"".join(x.to_bytes(4, "big") for x in v)


def _mt19937_10000(a: int, b: int, c: int, f: int) -> int:
    mt = [5489]
    for i in range(1, 624):
        mt.append((f * (mt[-1] ^ (mt[-1] >> 30)) + i) & M32)
    idx, y = 624, 0
    for _ in range(10000):
        if idx >= 624:
            for k in range(624):
                x = (mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7FFFFFFF)
                mt[k] = mt[(k + 397) % 624] ^ (x >> 1) ^ (a if x & 1 else 0)
            idx = 0
        y = mt[idx]
        idx += 1
        y ^= y >> 11
        y ^= (y << 7) & b
        y ^= (y << 15) & c
        y ^= y >> 18
    return y


def _mt19937_64_10000(a: int, b: int, c: int, f: int) -> int:
    nn, mm = 312, 156
    mt = [5489]
    for i in range(1, nn):
        mt.append((f * (mt[-1] ^ (mt[-1] >> 62)) + i) & M64)
    idx, x = nn, 0
    for _ in range(10000):
        if idx >= nn:
            for k in range(nn):
                y = (mt[k] & 0xFFFFFFFF80000000) | (mt[(k + 1) % nn] & 0x7FFFFFFF)
                mt[k] = mt[(k + mm) % nn] ^ (y >> 1) ^ (a if y & 1 else 0)
            idx = 0
        x = mt[idx]
        idx += 1
        x ^= (x >> 29) & 0x5555555555555555
        x ^= (x << 17) & b & M64
        x ^= (x << 37) & c & M64
        x ^= x >> 43
    return x


def _crc_reflected(data: bytes, poly: int, width: int, init: int, xorout: int) -> int:
    mask = (1 << width) - 1
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
    return (crc ^ xorout) & mask


def _reflect(value: int, width: int) -> int:
    return int(f"{value:0{width}b}"[::-1], 2)


class TestYeniAileTablolari:
    def test_blake2s_iv_asal_karekok(self) -> None:
        assert SIG["BLAKE2s"]["iv"] == [math.isqrt(p << 64) & M32 for p in _primes(8)]

    def test_ripemd160_k(self) -> None:
        assert SIG["RIPEMD-160"]["k_left"] == [math.isqrt(n << 60) for n in (2, 3, 5, 7)]
        assert SIG["RIPEMD-160"]["k_right"] == [_icbrt(n << 90) for n in (2, 3, 5, 7)]
        assert SIG["RIPEMD-160"]["h_init"] == SIG["SHA-1"]["h_init"]

    def test_md4(self) -> None:
        assert SIG["MD4"]["k_constants"] == [math.isqrt(n << 60) for n in (2, 3)]
        assert SIG["MD4"]["init"] == SIG["MD5"]["init"]

    def test_sm3_standart_ornegi(self) -> None:
        iv = SIG["SM3"]["iv"]
        t_rot = SIG["SM3"]["t_rotated"]
        t0, t1 = t_rot[0], _rotl32(t_rot[16], -16)
        # GB/T 32905-2016 Ek A, örnek 1
        assert _sm3(b"abc", iv, t0, t1).hex() == (
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        )
        rotated = [_rotl32(t0 if j < 16 else t1, j) for j in range(64)]
        assert t_rot == list(dict.fromkeys(rotated))

    def test_siphash_ascii(self) -> None:
        text = b"somepseudorandomlygeneratedbytes"
        assert SIG["SipHash"]["init"] == [
            int.from_bytes(text[i:i + 8], "big") for i in range(0, 32, 8)
        ]

    def test_xxhash_asallar(self) -> None:
        primes32 = SIG["xxHash32"]["primes"]
        primes64 = SIG["xxHash64"]["primes"]
        assert all(_is_prime(p) and p <= M32 for p in primes32)
        assert all(_is_prime(p) and M32 < p <= M64 for p in primes64)
        # belirtimdeki ondalık değerler (xxhash_spec.md)
        assert primes32[0] == 2654435761 and primes64[0] == 11400714785074694791

    def test_crc32c(self) -> None:
        normal, reflected = SIG["CRC-32C"]["polynomial"]
        assert _reflect(normal, 32) == reflected
        table = []
        for i in range(4):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ reflected if c & 1 else c >> 1
            table.append(c)
        assert SIG["CRC-32C"]["table_start"] == table
        # CRC-32C denetim değeri (RFC 3720 parametreleri)
        assert _crc_reflected(b"123456789", reflected, 32, M32, M32) == 0xE3069283

    def test_crc64(self) -> None:
        jones, jones_r, ecma, ecma_r = SIG["CRC-64"]["polynomial"]
        assert _reflect(jones, 64) == jones_r and _reflect(ecma, 64) == ecma_r
        # CRC-64/XZ (ECMA-182 yansıtılmış) ve redis CRC-64/Jones denetim değerleri
        assert _crc_reflected(b"123456789", ecma_r, 64, M64, M64) == 0x995DC9BBDF1939FA
        assert _crc_reflected(b"123456789", jones_r, 64, 0, 0) == 0xE9C6D914C4B8D9CA

    def test_mt19937(self) -> None:
        a, b, c = SIG["MT19937"]["matrix_tempering"]
        (f,) = SIG["MT19937"]["seed_multiplier"]
        assert _mt19937_10000(a, b, c, f) == 4123659995  # C++ [rand.predef]

    def test_mt19937_64(self) -> None:
        a, b, c = SIG["MT19937-64"]["matrix_tempering"]
        (f,) = SIG["MT19937-64"]["seed_multiplier"]
        assert _mt19937_64_10000(a, b, c, f) == 9981545732273789042  # C++ [rand.predef]

    def test_mt_kaydirilmis_karistirma_maskeleri(self) -> None:
        """Ek kayıt 2: (y << s) & M derlenince (y & (M >> s)) << s; maske tanımdan kaydırılır."""
        _, b32, c32 = SIG["MT19937"]["matrix_tempering"]
        assert SIG["MT19937"]["tempering_shifted"] == [b32 >> 7, c32 >> 15]
        _, b64, c64 = SIG["MT19937-64"]["matrix_tempering"]
        assert SIG["MT19937-64"]["tempering_shifted"] == [b64 >> 17, c64 >> 37]

    def test_mt64_derlenmis_karistirma(self) -> None:
        """redis genrand64_int64'ün Ghidra biçimi: kaydırılmış maskeler + tohum çarpanı."""
        text = _fn([
            "uVar1 = uVar1 >> 0x1d & 0x5555555555555555 ^ uVar1;",
            "uVar1 = (uVar1 & 0x38eb3ffff6d3) << 0x11 ^ uVar1;",
            "uVar1 = (uVar1 & 0x7ffbf77) << 0x25 ^ uVar1;",
        ])
        assert _names(text) == {"MT19937-64"}

    def test_yeni_degerler_zayif_degil(self) -> None:
        for algo in ("SM3", "SipHash", "xxHash32", "xxHash64", "CRC-32C", "CRC-64",
                     "MT19937", "MT19937-64", "RIPEMD-160"):
            for group, values in SIG[algo].items():
                strong = [v for v in values if v and not _is_weak_constant(v)]
                assert strong, (algo, group)


class TestYeniAileTespiti:
    @pytest.mark.parametrize("algo,group,n,name", [
        ("SM3", "t_rotated", 2, "SM3"),
        ("SM3", "iv", 2, "SM3" + CLAIM_USES_NAME_SUFFIX),
        ("SipHash", "init", 2, "SipHash" + CLAIM_USES_NAME_SUFFIX),
        ("xxHash32", "primes", 3, "xxHash32"),
        ("xxHash64", "primes", 2, "xxHash64"),
        ("MT19937", "matrix_tempering", 2, "MT19937"),
        ("MT19937-64", "matrix_tempering", 2, "MT19937-64"),
    ])
    def test_iki_sabit_etiket(self, algo: str, group: str, n: int, name: str) -> None:
        assert _names(_fn(_assign(SIG[algo][group][:n]))) == {name}

    @pytest.mark.parametrize("algo,group", [
        ("SM3", "t_rotated"), ("SipHash", "init"), ("xxHash32", "primes"),
        ("xxHash64", "primes"), ("MT19937", "matrix_tempering"),
    ])
    def test_tek_sabit_yetmez(self, algo: str, group: str) -> None:
        assert _names(_fn(_assign(SIG[algo][group][:1]))) == set()

    @pytest.mark.parametrize("value,name", [
        (0x82F63B78, "CRC-32C"), (0x1EDC6F41, "CRC-32C"),
        (0x95AC9329AC4BC9B5, "CRC-64"), (0xC96C5795D7870F42, "CRC-64"),
    ])
    def test_crc_tek_polinom(self, value: int, name: str) -> None:
        assert _names(_fn([f"uVar1 = uVar1 >> 1 ^ 0x{value:x};"])) == {name}

    def test_xxhash32_iki_asal_prng_cifti_yetmez(self) -> None:
        """Ek kayıt 1: PRIME32_1 * x ^ PRIME32_2 (zstd datagen / lorem PRNG'si) xxHash değil."""
        p1, p2 = SIG["xxHash32"]["primes"][:2]
        assert _names(_fn([f"uVar1 = uVar1 * 0x{p1:x} ^ 0x{p2:x};"])) == set()

    def test_mt_tohum_carpani_tek_basina_yetmez(self) -> None:
        """MT19937-64 tohum çarpanı PCG / LCG'lerde de geçer: tek başına etiket yok."""
        assert _names(_fn(["uVar1 = uVar1 * 0x5851f42d4c957f2d + 1;"])) == set()


# ---------------------------------------------------------------------------
# 4. Gövde kesmesi
# ---------------------------------------------------------------------------


class TestGovdeKesmesi:
    def test_sabit_taramasi_tam_govde(self, tmp_path: Path) -> None:
        pad = [f"uVar{i % 9} = param_1[{i}] + 0x{i:x};" for i in range(400)]
        lines = pad + _assign(SIG["SHA-1"]["k_constants"])
        text = _fn(lines, name="FUN_00002000")
        assert text.index("0x5a827999") > STRUCT_API_BODY_MAX_CHARS
        d = tmp_path / "d"
        d.mkdir()
        (d / "FUN_00002000.c").write_text(text)
        res = CAlgorithmIdentifier().identify(d)
        assert [(m.name, m.detection_method) for m in res.algorithms] == [("SHA-1", "constant")]

    def test_api_taramasi_govde_basinda_kalir(self, tmp_path: Path) -> None:
        pad = [f"uVar{i % 9} = param_1[{i}] + 0x{i:x};" for i in range(400)]
        text = _fn(pad + ["CC_SHA256(param_1, 3, local_10);"], name="FUN_00003000")
        d = tmp_path / "d"
        d.mkdir()
        (d / "FUN_00003000.c").write_text(text)
        assert CAlgorithmIdentifier().identify(d).algorithms == []

    def test_dizgi_ve_yorumdaki_ayrac_sayilmaz(self) -> None:
        content = 'void f(void)\n{\n  puts("}");\n  c = \'}\';\n  /* } */\n  x = 1;\n}\n// sonra { \n'
        body = CAlgorithmIdentifier._extract_body(content, content.index("{"))
        assert body.endswith("x = 1;\n}")

    def test_kapanmayan_govde_dosya_sonuna(self) -> None:
        content = "void f(void)\n{\n  x = 1;\n"
        assert CAlgorithmIdentifier._extract_body(content, content.index("{")) == content[content.index("{"):]


# ---------------------------------------------------------------------------
# 5. Görünürlük: başlık deseni, adres
# ---------------------------------------------------------------------------


_KR2_DOSYA_BASLIGI = "// Function: {name}\n// Address:  {addr}\n// Size:     24 bytes\n\n"


class TestBaslikDeseni:
    @pytest.mark.parametrize("ret", [
        "uint64_t", "uint8_t", "int32_t", "ulonglong", "__pid_t", "uint64_t *", "struct foo *",
        "unsigned long long", "undefined8",
    ])
    def test_algoritma_tanimada_her_donus_tipi(self, ret: str) -> None:
        text = _fn(["x = 1;"], ret=ret)
        funcs = CAlgorithmIdentifier()._extract_functions(text, {}, "f")
        assert [f[0] for f in funcs] == ["FUN_00101000"]

    def test_ayri_satirda_donus_tipi(self) -> None:
        text = "int32_t\nFUN_00101000(long *param_1,\n             int param_2)\n\n{\n  return 0;\n}\n"
        funcs = CAlgorithmIdentifier()._extract_functions(text, {}, "f")
        assert [f[0] for f in funcs] == ["FUN_00101000"]

    def test_ghidra_dizi_donusu_ve_alt_satirda_parantez(self) -> None:
        """Ek kayıt 3 (libcrypto): "uint8_t  [16]" dönüşü; ad ile "(" ayrı satırda."""
        # parametrede bir düzey iç içe ayraç: "uint8_t (*ctx) [16]" (libcrypto'daki biçim)
        dizi = ("uint8_t  [16]\n_ChaCha20_ctr32_sve(ulong *param_1,uint8_t (*ctx) [16],long len,\n"
                "                   ulong *buf)\n\n{\n  return 0;\n}\n")
        alt = ("ulong _ec_point_ladder_step\n                (EC_GROUP *param_1,EC_POINT *param_2,\n"
               "                BN_CTX *param_5)\n\n{\n  return 0;\n}\n")
        ident = CAlgorithmIdentifier()
        assert [f[0] for f in ident._extract_functions(dizi, {}, "x")] == ["_ChaCha20_ctr32_sve"]
        assert [f[0] for f in ident._extract_functions(alt, {}, "x")] == ["_ec_point_ladder_step"]
        assert ccg._match_signature(dizi.split("\n"), 0)[0::2] == ("_ChaCha20_ctr32_sve", 2)
        assert ccg._match_signature(alt.split("\n"), 0)[0::2] == ("_ec_point_ladder_step", 2)

    def test_anahtar_sozcuk_islev_degil(self) -> None:
        # tip yerinde de ad yerinde de anahtar sözcük olamaz ("static if", "WORD while")
        text = "else if (x) {\n  y = 1;\n}\nreturn f(x) {\n}\nstatic if (x) {\n}\nWORD while (y) {\n}\n"
        assert CAlgorithmIdentifier()._extract_functions(text, {}, "dosya") == [
            ("dosya", text, "unknown")
        ]

    def test_yorum_uretici_imza_deseni(self) -> None:
        assert ccg._FUNC_SIG_RE.match("uint64_t FUN_0010c8e0(long buf)").group(1) == "FUN_0010c8e0"
        assert ccg._FUNC_SIG_RE.match("  uint64_t x = f(y);") is None
        lines = ["int32_t", "FUN_001115a0(long buf,int32_t a,", "             uint64_t b)", "", "{"]
        assert ccg._match_signature(lines, 0) == (
            "FUN_001115a0", "long buf,int32_t a, uint64_t b", 2,
        )
        assert ccg._match_signature(["LAB_00101000:", "  x = 1;"], 0) is None


class TestAdres:
    def test_baslik_adresi(self) -> None:
        text = _KR2_DOSYA_BASLIGI.format(name="FUN_1", addr="00108110") + "/* WARNING: x */\n\nvoid foo(void)\n{\n}\n"
        start = text.index("void foo")
        assert _header_address_before(text, start) == "0x00108110"

    def test_arada_kod_varsa_baslik_baskasinin(self) -> None:
        text = _KR2_DOSYA_BASLIGI.format(name="FUN_1", addr="00108110") + "int g;\nvoid foo(void)\n{\n}\n"
        assert _header_address_before(text, text.index("void foo")) == ""

    def test_extract_functions_adres_sirasi(self) -> None:
        ident = CAlgorithmIdentifier()
        text = _KR2_DOSYA_BASLIGI.format(name="sha1_init", addr="00108110") + _fn(["x=1;"], name="sha1_init")
        assert ident._extract_functions(text, {}, "f")[0][2] == "0x00108110"
        bare = _fn(["x=1;"], name="sha1_init")
        meta = _name_address_index({"functions": [{"name": "sha1_init", "address": "00104000"}]})
        assert ident._extract_functions(bare, meta, "f")[0][2] == "00104000"
        assert ident._extract_functions(bare, {}, "f")[0][2] == "unknown"

    def test_ad_dizini_yalniz_tekil_adlar(self) -> None:
        meta = {"functions": [
            {"name": "memcpy", "address": "00103ce0"}, {"name": "memcpy", "address": "00135000"},
            {"name": "f", "address": "00101000"},
        ]}
        assert _name_address_index(meta) == {"f": "00101000"}
        assert _name_address_index({"g": {"address": "1"}}) == {"g": {"address": "1"}}


def _commented(content: str, algos: list[AlgorithmMatch], meta: dict | None = None) -> str:
    gen = ccg.CCommentGenerator()
    index = gen._index_algorithms(algos)
    out, _ = gen._annotate_file(content, meta or {}, {}, {}, index, "FUN_00108110.c")
    return out


def _match(fn: str, addr: str, claim: str = CLAIM_CORE) -> AlgorithmMatch:
    return AlgorithmMatch("SHA-256", "hash", 0.95, "constant", [], fn, addr, claim, ["SHA-256"])


class TestGorunurluk:
    BODY = "\n{\n  return 0;\n}\n"

    def test_yeniden_adlandirilan_islev_adresle_bulunur(self) -> None:
        content = _KR2_DOSYA_BASLIGI.format(name="FUN_00108110", addr="00108110") + "uint64_t sha256_block(long buf)\n" + self.BODY
        out = _commented(content, [_match("FUN_00108110", "0x00108110")])
        assert "ALGORITHM: SHA-256 core (confidence: 95%, via constant)" in out
        assert "@algorithm SHA-256 core (hash, confidence: 95%)" in out

    def test_bolunmus_imzada_yorum_imzanin_altinda(self) -> None:
        content = (_KR2_DOSYA_BASLIGI.format(name="FUN_00108110", addr="00108110")
                   + "int32_t\nFUN_00108110(long buf,\n             uint64_t n)\n" + self.BODY)
        out = _commented(content, [_match("FUN_00108110", "0x00108110")]).split("\n")
        i = next(k for k, s in enumerate(out) if "ALGORITHM:" in s)
        assert out[i - 1].strip() == "uint64_t n)"
        assert out[i - 3] == "int32_t"

    def test_adla_eslemede_baska_adresin_etiketi_alinmaz(self) -> None:
        content = _KR2_DOSYA_BASLIGI.format(name="f", addr="00108110") + "void f(void)\n" + self.BODY
        out = _commented(content, [_match("f", "0x00200000")])
        assert "ALGORITHM" not in out and "@algorithm" not in out

    def test_adres_bilinmiyorsa_adla(self) -> None:
        content = "void f(void)\n" + self.BODY
        out = _commented(content, [_match("f", "unknown", claim=CLAIM_USES)])
        assert "ALGORITHM: uses/initializes SHA-256 (initial values only)" in out

    def test_adres_dizini(self) -> None:
        index = ccg.CCommentGenerator._index_algorithms([
            _match("a", "0x00108110"), _match("b", "unknown"),
        ])
        assert set(index) == {"a", "b"}
        assert set(index.by_address) == {"108110"}


# ---------------------------------------------------------------------------
# 6. Ölçüm aracı (kripto_tanima_olc): aday aileleri, çağrı grafiği
# ---------------------------------------------------------------------------


class TestOlcumAraci:
    @pytest.fixture(scope="class")
    def olc(self):
        import importlib.util
        yol = Path(__file__).resolve().parents[1] / "scripts/measurement/kripto_tanima_olc.py"
        spec = importlib.util.spec_from_file_location("kripto_tanima_olc_kr2", yol)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_aday_aileleri(self, olc) -> None:
        esleme = olc.esleme_yukle()
        assert olc.aday_aileleri(["BLAKE2s", "SHA-256"], esleme) == (
            frozenset({"BLAKE2", "SHA-256"}), False,
        )
        assert olc.aday_aileleri(["RIPEMD-160", "SHA-1"], esleme)[0] == {
            "MD4/RIPEMD/Whirlpool/Tiger", "SHA-1",
        }
        for ad, aile in [("SM3", "SM3"), ("SipHash", "SipHash"), ("xxHash64", "xxHash"),
                         ("CRC-64", "CRC"), ("CRC-32C", "CRC"), ("MT19937-64", "PRNG (MT/xorshift)"),
                         ("MD4", "MD4/RIPEMD/Whirlpool/Tiger"), ("BLAKE2b", "BLAKE2")]:
            assert olc.aday_aileleri([ad], esleme)[0] == {aile}, ad

    def test_eski_etiketler_ayni_aileye(self, olc) -> None:
        """Aile eşlemesi değişmedi: eski ürün adları eskisi gibi çevrilir."""
        esleme = olc.esleme_yukle()
        assert olc.etiket_aileleri("MD5/SHA-1", esleme)[0] == {"MD5", "SHA-1"}
        assert olc.etiket_aileleri("BLAKE2", esleme)[0] == {"BLAKE2"}
        assert olc.etiket_aileleri("BLAKE2/SHA-512", esleme)[0] == {"BLAKE2", "SHA-512"}

    def test_cagri_grafigi(self, olc, tmp_path: Path) -> None:
        (tmp_path / "static").mkdir()
        (tmp_path / "static/ghidra_call_graph.json").write_text(
            '{"edges": [{"from": "00101000", "to": "00102000"}, {"from": "00101000", "to": "x"}]}',
        )
        assert olc.cagri_grafigi(tmp_path) == {0x101000: {0x102000}}
        assert olc.cagri_grafigi(tmp_path / "yok") == {}
