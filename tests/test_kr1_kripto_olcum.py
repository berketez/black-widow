"""KR-1 ölçüm aracının eşleme ve sayım işlevleri (ikili gerektirmez)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_YOL = Path(__file__).resolve().parents[1] / "scripts" / "measurement" / "kripto_tanima_olc.py"
_spec = importlib.util.spec_from_file_location("kripto_tanima_olc", _YOL)
kto = importlib.util.module_from_spec(_spec)
sys.modules["kripto_tanima_olc"] = kto
_spec.loader.exec_module(kto)


@pytest.fixture(scope="module")
def esleme():
    return kto.esleme_yukle()


@pytest.mark.parametrize("ad, beklenen", [
    ("sha256_process_block", {"SHA-256"}),
    ("sha224_init_ctx", {"SHA-256"}),
    ("sha384_finish_ctx", {"SHA-512"}),          # SHA-3'e düşmemeli
    ("sha512_process_block", {"SHA-512"}),
    ("KeccakF1600Step", {"SHA-3/Keccak"}),
    ("sha3QueryFunc", {"SHA-3/Keccak"}),
    ("SHA1Transform", {"SHA-1"}),
    ("md5_stream", {"MD5"}),
    ("blake2b_compress", {"BLAKE2"}),
    ("sm3_process_block", {"SM3"}),
    ("crc64_combine", {"CRC"}),
    ("siphash_nocase", {"SipHash"}),
    ("XXH64_digest", {"xxHash"}),
    ("HUF_decompress4X_usingDTable", {"Huffman/FSE"}),
    ("FSE_readNCount", {"Huffman/FSE"}),
    ("ZSTD_compressBlock_btlazy2", {"LZ ailesi"}),
    ("lzf_compress", {"LZ ailesi"}),
    ("zipfileDeflate.constprop.0", {"zlib/deflate"}),
    ("base64_encode_alloc", {"Base64"}),
    ("genrand64_int64", {"PRNG (MT/xorshift)"}),
    ("aes_encrypt", {"AES"}),
    ("AES_set_encrypt_key", {"AES"}),
])
def test_ad_aileleri_dogru_aile(esleme, ad, beklenen):
    assert set(kto.ad_aileleri(ad, esleme)) == beklenen


@pytest.mark.parametrize("ad", [
    "aeStop", "aeSetBeforeSleepProc",          # redis olay döngüsü, AES değil
    "zlibc_free",                              # redis zmalloc
    "dictStringHash",                          # GHASH değil
    "addReplyBigNumber",                       # RESP yanıtı, büyük sayı aritmetiği değil
    "main", "usage", "FUN_00101234", "",
    "string2ul_base16_async_signal_safe",
])
def test_ad_aileleri_aile_disi(esleme, ad):
    assert kto.ad_aileleri(ad, esleme) == frozenset()


def test_etiket_aileleri_kesin_ve_genel(esleme):
    aile, genel = kto.etiket_aileleri("SHA-256", esleme)
    assert aile == {"SHA-256"} and genel is False
    aile, genel = kto.etiket_aileleri("Hash function rounds (SHA, MD5)", esleme)
    assert genel is True and {"SHA-256", "SHA-1", "MD5", "SHA-3/Keccak"} <= aile
    aile, genel = kto.etiket_aileleri("BLAKE2/SHA-512", esleme)
    assert aile == {"BLAKE2", "SHA-512"} and genel is False
    aile, _ = kto.etiket_aileleri("zlib deflate", esleme)
    assert "zlib/deflate" in aile
    aile, genel = kto.etiket_aileleri("LZ-family compression (LZ77, LZW, zlib)", esleme)
    assert genel is True and {"LZ ailesi", "zlib/deflate"} <= aile
    aile, _ = kto.etiket_aileleri("Keccak/SHA-3", esleme)
    assert aile == {"SHA-3/Keccak"}


def test_siniflandir():
    s = kto.siniflandir
    assert s(frozenset({"SHA-256"}), False, frozenset({"SHA-256"}), "K1_sabit") == kto.KR_DOGRU
    assert s(frozenset({"SHA-256", "MD5"}), True, frozenset({"MD5"}), "K2_yapi") == kto.KR_DOGRU_GENEL
    assert s(frozenset({"AES"}), False, frozenset({"SHA-256"}), "K1_sabit") == kto.KR_YANLIS_AILE
    assert s(frozenset({"AES"}), False, frozenset(), "K2_yapi") == kto.KR_YANLIS_ALARM
    # K3 aile dışı işlevde "çağıran" (kullanır), yanlış alarm değil
    assert s(frozenset({"zlib/deflate"}), False, frozenset(), "K3_api") == kto.KR_CAGIRAN
    assert s(frozenset({"zlib/deflate"}), False, frozenset(), "K5_imza_vt") == kto.KR_YANLIS_ALARM
    assert s(frozenset({"AES"}), False, None, "K1_sabit") == kto.KR_DEGERLENDIRILEMEZ


def test_kacan_nedeni_sirasi():
    k = kto.kacan_nedeni
    assert k(False, False, False, True, 3, True) == "ghidra_islevi_yok"
    assert k(True, False, False, True, 3, True) == "katman_islevi_ayiklamiyor"
    assert k(True, True, True, True, 3, True) == "govde_5000_sinirinda_kesik"
    assert k(True, True, False, False, 2, False) == "katman_aileyi_bilmiyor_sabit_govdede"
    assert k(True, True, False, False, 0, True) == "katman_aileyi_bilmiyor_sabit_veride"
    assert k(True, True, False, False, 0, False) == "katman_aileyi_bilmiyor_sabit_yok"
    assert k(True, True, False, True, 1, True) == "sabit_govdede_esik_alti"
    assert k(True, True, False, True, 0, True) == "sabit_veride_tarayici_bakmiyor"
    assert k(True, True, False, True, 0, False) == "sabit_yok_sarmalayici_ya_da_yalniz_yapi"


def test_algoritma_yorum_adresleri():
    metin = (
        "// Function: FUN_00101000\n// Address:  00101000\n"
        " * @algorithm SHA-256 (hash)\nvoid FUN_00101000(void)\n"
        "    /* ALGORITHM: SHA-256 (confidence: 90%, via constant) */\n{\n}\n"
        "// Function: FUN_00102000\n// Address:  00102000\nvoid FUN_00102000(void)\n{\n}\n"
    )
    assert kto.algoritma_yorum_adresleri(metin) == {0x101000}
    # Başlıktan önceki iz hiçbir işleve bağlanmaz
    assert kto.algoritma_yorum_adresleri("/* ALGORITHM: X */\n// Address:  00103000\n") == set()


def test_son_adlar_haritadan():
    ghidra = {"FUN_00101000": 0x101000, "deflate": 0x108000}
    d = {"mappings": {"FUN_00101000": {"new_name": "sha256_block"}, "deflate": "deflate_x",
                      "FUN_00109999": {"new_name": "y"}, "bozuk": {"x": 1}}}
    assert kto.son_adlar_haritadan(d, ghidra) == {0x101000: "sha256_block", 0x108000: "deflate_x",
                                                  0x109999: "y"}


def test_tabloya_basvuruyor():
    govde = "x = *(uint *)(&DAT_00120040 + i * 4); y = PTR_DAT_00130000; z = FUN_00120050();"
    assert kto.govde_veri_basvurulari(govde) == {0x120040, 0x130000}
    assert kto.tabloya_basvuruyor(govde, [(0x120000, 0x120100)])
    assert not kto.tabloya_basvuruyor(govde, [(0x120041, 0x120100)])
    assert not kto.tabloya_basvuruyor("return 0;", [(0, 0xFFFFFFFF)])


def test_ozetle_kapsama_isabet_gorunurluk():
    kayit = {
        "etiketler": [
            {"katman": "K1_sabit", "sinif": "dogru", "ad_kullanir": False, "yorumda": True},
            {"katman": "K2_yapi", "sinif": "yanlis_alarm", "ad_kullanir": False, "yorumda": True},
            {"katman": "K2_yapi", "sinif": "dogru_genel", "ad_kullanir": True},
            {"katman": "K3_api", "sinif": "cagiran", "ad_kullanir": True},
            {"katman": "K3_api", "sinif": "gt_yok", "ad_kullanir": True},
        ],
        "islevler": [
            {"aileler": ["SHA-256"], "K1_sabit": "dogru", "K2_yapi": "yok", "K2_yapi_adsiz": "yok",
             "K3_api": "yok", "K4_muhendislik": "yok", "K5_imza_vt": "yok", "K9_son_ad": "yok",
             "yorumda": True, "belgede": True, "son_adda": False},
            {"aileler": ["MD5"], "K1_sabit": "yok", "K2_yapi": "dogru_genel", "K2_yapi_adsiz": "yok",
             "K3_api": "yok", "K4_muhendislik": "yok", "K5_imza_vt": "yok", "K9_son_ad": "yok",
             "kacan_nedeni": "sabit_yok_sarmalayici_ya_da_yalniz_yapi",
             "yorumda": False, "belgede": False, "son_adda": False},
            {"aileler": ["CRC"], "K1_sabit": "yok", "K2_yapi": "yok", "K2_yapi_adsiz": "yok",
             "K3_api": "yok", "K4_muhendislik": "yok", "K5_imza_vt": "yok", "K9_son_ad": "yok",
             "kacan_nedeni": "katman_aileyi_bilmiyor_sabit_veride"},
        ],
    }
    oz = kto.ozetle([kayit])
    assert oz["aile_islevi"] == 3
    assert oz["kapsama"]["K1_sabit"] == {"dogru": 1, "kesin_aile": 1, "oran": 0.333}
    assert oz["kapsama"]["K2_yapi"]["dogru"] == 1 and oz["kapsama"]["K2_yapi"]["kesin_aile"] == 0
    assert oz["ad_sizintisiz_kapsama"]["dogru"] == 1
    assert oz["isabet"]["K1_sabit"]["isabet"] == 1.0
    assert oz["isabet"]["K2_yapi"]["isabet"] == 0.5
    assert oz["isabet"]["K2_yapi"]["siniflar"]["yanlis_ve_ciktida_gorunen"] == 1
    assert oz["isabet"]["K2_yapi_adsiz"]["isabet"] == 0.0
    assert oz["isabet"]["K3_api"]["isabet"] is None      # çağıran ve gt yok payda dışı
    assert oz["kacan"] == {"sabit_yok_sarmalayici_ya_da_yalniz_yapi": 1,
                           "katman_aileyi_bilmiyor_sabit_veride": 1}
    assert oz["gorunurluk"] == {"dogru_k13": 2, "yorumda": 1, "belgede": 1, "son_adda": 0, "hicbiri": 1}
    assert oz["isabet"]["K2_yapi"]["etiket"] == 2       # görünürlük sayacı etiket sayısına girmez


def test_nm_simgeleri_ve_taban():
    nm = ("0000000000001000 T _SHA256_Init\n0000000000001040 t _sha256_block_data_order\n"
          "0000000000002000 S _veri\n0000000000001080 T _AES_encrypt\n0000000000001080 T _AES_kopya\n"
          "                 U _malloc\n")
    s = kto.nm_islev_simgeleri(nm)
    assert s == {0x1000: "SHA256_Init", 0x1040: "sha256_block_data_order", 0x1080: "AES_encrypt"}
    ghidra = {0x101000: "SHA256_Init", 0x101080: "AES_encrypt", 0x105000: "FUN_00105000",
              0x109999: "sha256_block_data_order_baska"}
    assert kto.ad_eslesmesinden_taban(s, ghidra) == 0x100000
    assert kto.ad_eslesmesinden_taban(s, {0x1: "yok"}) is None
    # Mach-O: Ghidra adı baştaki "_" ile
    assert kto.ad_eslesmesinden_taban(s, {0x1000: "_SHA256_Init", 0x1080: "_AES_encrypt"}) == 0
    # Simgesiz kopya: adres örtüşmesinden
    simgesiz = {0x101000: "FUN_00101000", 0x101040: "FUN_00101040", 0x101080: "FUN_00101080"}
    assert kto.adres_ortusmesinden_taban(s, simgesiz) == 0x100000
    assert kto.adres_ortusmesinden_taban(s, {0x5: "FUN_5"}) is None


def test_onek_yalniz_macho_da_soyulur(tmp_path):
    """ALT kalem 6: ``_`` öneki yalnız Mach-O'da soyulur; ELF'te ``_start`` adın kendisidir."""
    nm = "0000000000001000 T _start\n0000000000001040 T main\n"
    assert kto.nm_islev_simgeleri(nm, onek_soy=False) == {0x1000: "_start", 0x1040: "main"}
    assert kto.nm_islev_simgeleri(nm) == {0x1000: "start", 0x1040: "main"}
    assert kto.ad_eslesmesinden_taban({0x1000: "_start"}, {0x101000: "_start"}, onek_soy=False) == 0x100000
    assert kto.ad_eslesmesinden_taban({0x1000: "start"}, {0x101000: "_start"}, onek_soy=False) is None
    for ad, bas, beklenen in (("e", b"\x7fELF", False), ("m", b"\xcf\xfa\xed\xfe", True),
                              ("f", b"\xca\xfe\xba\xbe", True), ("b", b"\xfe\xed\xfa\xcf", True),
                              ("p", b"MZ\x90\x00", False)):
        (tmp_path / ad).write_bytes(bas + bytes(60))
        assert kto.macho_mi(tmp_path / ad) is beklenen, ad


_YOK = {k: "yok" for k in ("K1_sabit", "K2_yapi", "K2_yapi_adsiz", "K3_api",
                           "K4_muhendislik", "K5_imza_vt", "K9_son_ad")}


def test_yapi_kismi_ve_alt_doku(esleme):
    # Base64 deseni iki yapı türünü buluyor ama zorunlu alfabe dizgisi yok
    govde = "{ a = b >> 2; c = (d & 0x3f); e = f << 4; }"
    yk = kto.yapi_kismi(govde, {"Base64"}, esleme)
    assert yk["desen"] == "Base64 encoding/decoding" and yk["tur"] == 2 and yk["esik_tur"] == 2
    assert kto.yapi_kismi("{ return 0; }", {"Base64"}, esleme)["tur"] == 0
    # Yapısal deseni olmayan aile
    assert kto.yapi_kismi(govde, {"SipHash"}, esleme) is None
    esik_alti = {"desen": "x", "tur": 1, "eslesme": 1, "esik_tur": 2, "esik_eslesme": 2}
    kayit = {"etiketler": [], "islevler": [
        {"aileler": ["Base64"], **_YOK, "kacan_nedeni": "sabit_yok_sarmalayici_ya_da_yalniz_yapi",
         "yapi_kismi": yk},
        {"aileler": ["SipHash"], **_YOK, "kacan_nedeni": "katman_aileyi_bilmiyor_sabit_govdede",
         "yapi_kismi": None, "govdede_sabit": 2},
        {"aileler": ["SHA-1"], **dict(_YOK, K1_sabit="dogru"), "tabloya_basvuru": True},
        {"aileler": ["MD5"], **_YOK, "kacan_nedeni": "sabit_yok_sarmalayici_ya_da_yalniz_yapi",
         "yapi_kismi": esik_alti},
        {"aileler": ["MD5"], **_YOK, "kacan_nedeni": "sabit_yok_sarmalayici_ya_da_yalniz_yapi",
         "yapi_kismi": dict(esik_alti, tur=0, eslesme=0)},
    ]}
    oz = kto.ozetle([kayit])
    assert oz["kacan_yapi_alt"] == {"desen_esikte_baska_kosul": 1, "yapisal_desen_yok": 1,
                                    "desen_esik_alti": 1, "desen_var_iz_yok": 1}
    assert oz["sabit_tasiyan_islev"] == {"islev": 2, "K1_dogru": 1, "adsiz_dogru": 1}
